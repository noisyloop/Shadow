//! Shadow — at-rest encryption for the local store.
//!
//! Threat addressed: an attacker with read access to `~/.shadow` (stolen disk,
//! backup, other local user, malware without process access) must not obtain
//! identity keys, ratchet state, contacts or message history.
//!
//! Construction (key wrapping, so the passphrase can change without
//! re-encrypting every file):
//!
//! ```text
//!   passphrase --Argon2id(salt, m, t, p)--> KEK (32 bytes)
//!   master key  = 32 random bytes (OsRng)
//!   keystore    = XChaCha20-Poly1305(KEK, nonce, master key, aad = params||salt)
//!   file blob   = "SHDWv1" || nonce(24) || XChaCha20-Poly1305(master, nonce, pt, aad = "SHDWv1" || path)
//! ```
//!
//! * XChaCha20-Poly1305 has a 192-bit random nonce, so repeatedly rewriting
//!   files (every message) carries no practical nonce-collision risk.
//! * The file path is bound in as AAD, so a blob cannot be swapped to a
//!   different file (e.g. one session's state placed in another's slot).
//! * Argon2id defaults follow THREAT_MODEL 8.4: m=64 MiB, t=3, p=4.

use anyhow::{anyhow, bail, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 6] = b"SHDWv1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const SALT_LEN: usize = 16;
const KEYSTORE_VERSION: u32 = 1;
const KEYSTORE_AAD_PREFIX: &[u8] = b"shadow-keystore-v1";

/// Minimum passphrase length enforced when a passphrase is *set*.
pub const MIN_PASSPHRASE_CHARS: usize = 10;

// Small parameters under `cargo test` keep the suite fast; production uses
// the THREAT_MODEL 8.4 values.
pub const DEFAULT_M_KIB: u32 = if cfg!(test) { 64 } else { 65_536 };
pub const DEFAULT_T: u32 = if cfg!(test) { 1 } else { 3 };
pub const DEFAULT_P: u32 = 4;

// Upper bounds on parameters read from disk so a tampered keystore file
// cannot make us allocate gigabytes or spin forever.
const MAX_M_KIB: u32 = 1 << 20; // 1 GiB
const MAX_T: u32 = 16;
const MAX_P: u32 = 16;

/// On-disk keystore (`keystore.json`). Contains no secret in the clear.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeystoreFile {
    pub version: u32,
    pub kdf:     String, // always "argon2id"
    pub m_kib:   u32,
    pub t:       u32,
    pub p:       u32,
    pub salt:    String, // hex
    pub wrapped: String, // hex: nonce(24) || ct(32) || tag(16)
}

impl KeystoreFile {
    fn aad(&self, salt: &[u8]) -> Vec<u8> {
        let mut a = KEYSTORE_AAD_PREFIX.to_vec();
        a.extend_from_slice(&self.version.to_be_bytes());
        a.extend_from_slice(&self.m_kib.to_be_bytes());
        a.extend_from_slice(&self.t.to_be_bytes());
        a.extend_from_slice(&self.p.to_be_bytes());
        a.extend_from_slice(salt);
        a
    }
}

/// Holds the unwrapped master key in memory; zeroized on drop.
pub struct Vault {
    master: Zeroizing<[u8; 32]>,
}

fn derive_kek(
    passphrase: &str,
    salt: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    if m_kib > MAX_M_KIB || t > MAX_T || p > MAX_P || t == 0 || p == 0 {
        bail!("keystore KDF parameters out of range");
    }
    let params = Params::new(m_kib, t, p, Some(32))
        .map_err(|e| anyhow!("invalid Argon2 parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *kek)
        .map_err(|e| anyhow!("Argon2id failed: {e}"))?;
    Ok(kek)
}

fn check_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("passphrase must be at least {MIN_PASSPHRASE_CHARS} characters");
    }
    Ok(())
}

fn wrap(master: &[u8; 32], passphrase: &str) -> Result<KeystoreFile> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut ks = KeystoreFile {
        version: KEYSTORE_VERSION,
        kdf:     "argon2id".into(),
        m_kib:   DEFAULT_M_KIB,
        t:       DEFAULT_T,
        p:       DEFAULT_P,
        salt:    hex::encode(salt),
        wrapped: String::new(),
    };
    let kek = derive_kek(passphrase, &salt, ks.m_kib, ks.t, ks.p)?;
    let blob = seal_raw(&kek, &ks.aad(&salt), master)?;
    ks.wrapped = hex::encode(blob);
    Ok(ks)
}

/// XChaCha20-Poly1305 seal: returns nonce || ciphertext||tag.
fn seal_raw(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: pt, aad })
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_raw(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        bail!("ciphertext too short");
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(&blob[..NONCE_LEN]),
            Payload { msg: &blob[NONCE_LEN..], aad },
        )
        .map_err(|_| anyhow!("authentication failed"))?;
    Ok(Zeroizing::new(pt))
}

impl Vault {
    /// Create a brand-new vault protected by `passphrase`.
    pub fn create(passphrase: &str) -> Result<(Vault, KeystoreFile)> {
        check_new_passphrase(passphrase)?;
        let mut master = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *master);
        let ks = wrap(&master, passphrase)?;
        Ok((Vault { master }, ks))
    }

    /// Unwrap the master key. Fails on a wrong passphrase or a tampered file.
    pub fn unlock(ks: &KeystoreFile, passphrase: &str) -> Result<Vault> {
        if ks.version != KEYSTORE_VERSION || ks.kdf != "argon2id" {
            bail!("unsupported keystore version/kdf");
        }
        let salt = hex::decode(&ks.salt).map_err(|_| anyhow!("corrupt keystore salt"))?;
        let wrapped = hex::decode(&ks.wrapped).map_err(|_| anyhow!("corrupt keystore"))?;
        let kek = derive_kek(passphrase, &salt, ks.m_kib, ks.t, ks.p)?;
        let pt = open_raw(&kek, &ks.aad(&salt), &wrapped)
            .map_err(|_| anyhow!("wrong passphrase, or keystore is corrupted"))?;
        if pt.len() != 32 {
            bail!("corrupt keystore");
        }
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&pt);
        Ok(Vault { master })
    }

    /// Re-wrap the same master key under a new passphrase (fresh salt).
    /// Store files do not need to be re-encrypted.
    pub fn rewrap(&self, new_passphrase: &str) -> Result<KeystoreFile> {
        check_new_passphrase(new_passphrase)?;
        wrap(&self.master, new_passphrase)
    }

    /// Encrypt `plaintext` for the store file identified by `context`
    /// (its path relative to the store root).
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let body = seal_raw(&self.master, &file_aad(context), plaintext)?;
        let mut out = Vec::with_capacity(MAGIC.len() + body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn open(&self, context: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.len() < MAGIC.len() || &blob[..MAGIC.len()] != MAGIC {
            bail!("{context}: not a Shadow encrypted file");
        }
        open_raw(&self.master, &file_aad(context), &blob[MAGIC.len()..])
            .map_err(|_| anyhow!("{context}: decryption failed (corrupted or tampered)"))
    }
}

fn file_aad(context: &str) -> Vec<u8> {
    let mut a = MAGIC.to_vec();
    a.extend_from_slice(context.as_bytes());
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_context_binding() {
        let (v, _) = Vault::create("correct horse battery").unwrap();
        let blob = v.seal("sessions/a.enc", b"hello").unwrap();
        assert_eq!(&*v.open("sessions/a.enc", &blob).unwrap(), b"hello");
        // same blob, different file slot -> rejected
        assert!(v.open("sessions/b.enc", &blob).is_err());
    }

    #[test]
    fn nonces_are_fresh() {
        let (v, _) = Vault::create("correct horse battery").unwrap();
        assert_ne!(v.seal("x", b"same").unwrap(), v.seal("x", b"same").unwrap());
    }

    #[test]
    fn unlock_rejects_wrong_passphrase_and_tampered_params() {
        let (v, ks) = Vault::create("correct horse battery").unwrap();
        assert!(Vault::unlock(&ks, "wrong passphrase!!").is_err());
        let ok = Vault::unlock(&ks, "correct horse battery").unwrap();
        let blob = v.seal("f", b"data").unwrap();
        assert_eq!(&*ok.open("f", &blob).unwrap(), b"data");

        let mut bad = ks.clone();
        bad.t += 1; // params are authenticated via AAD
        assert!(Vault::unlock(&bad, "correct horse battery").is_err());
        let mut huge = ks.clone();
        huge.m_kib = u32::MAX;
        assert!(Vault::unlock(&huge, "correct horse battery").is_err());
    }

    #[test]
    fn short_passphrase_refused() {
        assert!(Vault::create("short").is_err());
    }

    #[test]
    fn rewrap_keeps_master_key() {
        let (v, ks) = Vault::create("old passphrase ok").unwrap();
        let blob = v.seal("f", b"data").unwrap();
        let v2 = Vault::unlock(&ks, "old passphrase ok").unwrap();
        let ks2 = v2.rewrap("new passphrase ok").unwrap();
        assert!(Vault::unlock(&ks2, "old passphrase ok").is_err());
        let v3 = Vault::unlock(&ks2, "new passphrase ok").unwrap();
        assert_eq!(&*v3.open("f", &blob).unwrap(), b"data");
    }
}
