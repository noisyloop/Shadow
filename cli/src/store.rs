//! Shadow — Local persistent store
//!
//! Layout: ~/.shadow/   (directories 0700, files 0600)
//!   keystore.json       — Argon2id-wrapped master key (no secrets in the clear)
//!   identity.enc        — device keypair + current SPK + OPK pool
//!   contacts.enc        — name → {ik_dh_pub, nostr_pub}
//!   sessions/<hex>.enc  — per-contact RatchetState
//!   messages/<hex>.enc  — per-contact message log
//!
//! Every `.enc` file is XChaCha20-Poly1305 encrypted under a master key that
//! is unlocked with the user's passphrase (see `vault.rs`). Stores written by
//! earlier versions (plaintext `.json`) are migrated automatically on first
//! unlock.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    identity::{DeviceIdentity, OneTimePreKey, SignedPreKey},
    ratchet::RatchetState,
};
use crate::vault::{KeystoreFile, Vault};

// ─────────────────────────────────────────────────────────────
// Shadow home directory
// ─────────────────────────────────────────────────────────────

pub fn shadow_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".shadow")
}

fn ensure_dirs(base: &Path) -> Result<()> {
    for d in [base.to_path_buf(), base.join("sessions"), base.join("messages")] {
        fs::create_dir_all(&d)?;
        restrict_dir(&d)?;
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_dir(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
#[cfg(not(unix))]
fn restrict_dir(_p: &Path) -> Result<()> { Ok(()) }

/// Write `data` atomically (temp file + fsync + rename) with 0600 permissions,
/// so a crash can never leave a half-written store file.
fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Best-effort overwrite-then-delete of a legacy plaintext file.
/// (Cannot guarantee erasure on SSDs / journaling or copy-on-write filesystems.)
fn wipe_file(path: &Path) -> Result<()> {
    if let Ok(len) = fs::metadata(path).map(|m| m.len() as usize) {
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.write_all(&vec![0u8; len]);
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path)?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────
// Passphrase prompting
// ─────────────────────────────────────────────────────────────

/// Source of the store passphrase. `confirm` is true when a *new* passphrase
/// is being chosen (ask twice).
pub type PassphraseFn<'a> = &'a mut dyn FnMut(PromptKind) -> Result<Zeroizing<String>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PromptKind {
    Unlock,
    New,
}

/// Interactive passphrase source. `SHADOW_PASSPHRASE` may be set for
/// non-interactive use (scripts/CI); note environment variables are visible
/// to other processes of the same user, so prefer the prompt.
pub fn prompt_passphrase(kind: PromptKind) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("SHADOW_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    match kind {
        PromptKind::Unlock => Ok(Zeroizing::new(
            rpassword::prompt_password("Shadow passphrase: ")?,
        )),
        PromptKind::New => {
            let a = Zeroizing::new(rpassword::prompt_password("Choose a Shadow passphrase: ")?);
            let b = Zeroizing::new(rpassword::prompt_password("Repeat passphrase: ")?);
            if *a != *b {
                bail!("passphrases do not match");
            }
            Ok(a)
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Identity store
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityStore {
    pub identity: DeviceIdentity,
    pub spk:      SignedPreKey,
    pub spk_gen:  u32,                   // SPK generation counter
    pub opks:     Vec<OneTimePreKey>,    // unspent OPK pool
    pub opk_counter: u32,
    /// Optional secp256k1 Nostr key (hex) for relay publishing
    pub nostr_priv: Option<String>,
    pub nostr_pub:  Option<String>,
}

impl IdentityStore {
    pub fn new() -> Self {
        let identity = DeviceIdentity::generate();
        let spk = identity.generate_spk(0);
        let opks = identity.generate_opks(10, 0);
        IdentityStore {
            identity,
            spk,
            spk_gen: 0,
            opk_counter: 10,
            opks,
            nostr_priv: None,
            nostr_pub: None,
        }
    }

    pub fn identity_pub_hex(&self) -> String {
        hex::encode(self.identity.ik_dh_pub)
    }

    pub fn rotate_spk(&mut self) {
        self.spk_gen += 1;
        self.spk = self.identity.generate_spk(self.spk_gen);
    }

    pub fn replenish_opks(&mut self, count: u32) -> Vec<OneTimePreKey> {
        let new_opks = self.identity.generate_opks(count, self.opk_counter);
        self.opk_counter += count;
        self.opks.extend(new_opks.iter().cloned());
        new_opks
    }

    pub fn pop_opk(&mut self) -> Option<OneTimePreKey> {
        if self.opks.is_empty() {
            None
        } else {
            Some(self.opks.remove(0))
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Contact
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub name:        String,
    pub ik_dh_pub:   [u8; 32],
    pub nostr_pub:   Option<String>,
    pub added_at:    i64,
}

impl Contact {
    pub fn pub_hex(&self) -> String {
        hex::encode(self.ik_dh_pub)
    }

    /// Short display ID (first 8 chars of hex key).
    pub fn short_id(&self) -> String {
        hex::encode(&self.ik_dh_pub[..4])
    }

    fn session_key(&self) -> String {
        hex::encode(&self.ik_dh_pub[..16])
    }
}

// ─────────────────────────────────────────────────────────────
// Message log
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub id:        u64,
    pub from_me:   bool,
    pub text:      String,
    pub timestamp: i64,
    pub delivered: bool,
}

// ─────────────────────────────────────────────────────────────
// Store — top-level API
// ─────────────────────────────────────────────────────────────

pub struct Store {
    base:  PathBuf,
    vault: Vault,
}

const KEYSTORE_FILE: &str = "keystore.json";

impl Store {
    /// True if a Shadow store (encrypted or legacy plaintext) exists.
    pub fn exists() -> bool {
        Self::exists_at(&shadow_dir())
    }

    fn exists_at(base: &Path) -> bool {
        base.join(KEYSTORE_FILE).exists() || base.join("identity.json").exists()
    }

    /// Open an existing store, prompting for the passphrase.
    /// Migrates a legacy plaintext store on first use.
    pub fn open() -> Result<Self> {
        Self::open_at(shadow_dir(), false, &mut prompt_passphrase)
    }

    /// Like `open`, but creates a fresh encrypted store if none exists
    /// (used by `shadow init`).
    pub fn open_or_create() -> Result<Self> {
        Self::open_at(shadow_dir(), true, &mut prompt_passphrase)
    }

    fn open_at(base: PathBuf, create: bool, pass: PassphraseFn) -> Result<Self> {
        let ks_path = base.join(KEYSTORE_FILE);
        let legacy  = base.join("identity.json").exists();

        let (vault, ks_new) = if ks_path.exists() {
            let ks: KeystoreFile = serde_json::from_slice(&fs::read(&ks_path)?)
                .context("parse keystore.json")?;
            let p = pass(PromptKind::Unlock)?;
            (Vault::unlock(&ks, &p)?, None)
        } else if legacy {
            eprintln!("Found an unencrypted Shadow store from an earlier version.");
            eprintln!("Choose a passphrase to encrypt it (min 10 characters).");
            let p = pass(PromptKind::New)?;
            let (v, ks) = Vault::create(&p)?;
            (v, Some(ks))
        } else if create {
            eprintln!("Choose a passphrase to protect your keys and messages on this device.");
            eprintln!("It cannot be recovered if lost.");
            let p = pass(PromptKind::New)?;
            let (v, ks) = Vault::create(&p)?;
            (v, Some(ks))
        } else {
            bail!("Shadow is not initialised — run `shadow init` first");
        };

        ensure_dirs(&base)?;
        if let Some(ks) = ks_new {
            write_atomic(&ks_path, serde_json::to_string_pretty(&ks)?.as_bytes())?;
        }

        let store = Store { base, vault };
        store.migrate_legacy()?;
        Ok(store)
    }

    /// Change the passphrase. Files are not re-encrypted (the master key is
    /// re-wrapped), so this is instant and crash-safe.
    pub fn change_passphrase(&self, new_pass: &str) -> Result<()> {
        let ks = self.vault.rewrap(new_pass)?;
        write_atomic(
            &self.base.join(KEYSTORE_FILE),
            serde_json::to_string_pretty(&ks)?.as_bytes(),
        )
    }

    // ── Encrypted file helpers ──────────────────────────────

    fn rel(&self, path: &Path) -> String {
        path.strip_prefix(&self.base)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/")
    }

    fn read_enc<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>> {
        if !path.exists() {
            return Ok(None);
        }
        let blob = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let pt = self.vault.open(&self.rel(path), &blob)?;
        Ok(Some(serde_json::from_slice(&pt)?))
    }

    fn write_enc<T: Serialize>(&self, path: &Path, value: &T) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(value)?);
        let blob = self.vault.seal(&self.rel(path), &pt)?;
        write_atomic(path, &blob)
    }

    /// Encrypt any plaintext `.json` files left by pre-encryption versions.
    /// Idempotent: safe to resume after a crash mid-migration.
    fn migrate_legacy(&self) -> Result<()> {
        let mut legacy: Vec<PathBuf> = vec![
            self.base.join("identity.json"),
            self.base.join("contacts.json"),
        ];
        for sub in ["sessions", "messages"] {
            if let Ok(rd) = fs::read_dir(self.base.join(sub)) {
                for e in rd.flatten() {
                    legacy.push(e.path());
                }
            }
        }
        let mut migrated = 0;
        for old in legacy {
            if old.extension().and_then(|e| e.to_str()) != Some("json") || !old.is_file() {
                continue;
            }
            let new = old.with_extension("enc");
            let pt = Zeroizing::new(fs::read(&old)?);
            // validate before destroying the original
            serde_json::from_slice::<serde_json::Value>(&pt)
                .map_err(|e| anyhow!("{}: not valid JSON, refusing to migrate: {e}", old.display()))?;
            let blob = self.vault.seal(&self.rel(&new), &pt)?;
            write_atomic(&new, &blob)?;
            // confirm the new file decrypts before wiping the plaintext
            self.vault.open(&self.rel(&new), &fs::read(&new)?)?;
            wipe_file(&old)?;
            migrated += 1;
        }
        if migrated > 0 {
            eprintln!("Encrypted {migrated} existing store file(s).");
        }
        Ok(())
    }

    // ── Identity ────────────────────────────────────────────

    pub fn save_identity(&self, id_store: &IdentityStore) -> Result<()> {
        self.write_enc(&self.base.join("identity.enc"), id_store)
            .context("write identity")
    }

    pub fn load_identity(&self) -> Result<IdentityStore> {
        let mut id: IdentityStore = self
            .read_enc(&self.base.join("identity.enc"))
            .context("read identity")?
            .ok_or_else(|| anyhow!("identity not found — run `shadow init` first"))?;
        // Stores created before post-quantum support have an SPK with no
        // ML-KEM key; add one in place so hybrid handshakes work.
        if id.identity.upgrade_spk_pq(&mut id.spk) {
            self.save_identity(&id)?;
        }
        Ok(id)
    }

    // ── Contacts ────────────────────────────────────────────

    pub fn load_contacts(&self) -> Result<HashMap<String, Contact>> {
        Ok(self.read_enc(&self.base.join("contacts.enc"))?.unwrap_or_default())
    }

    pub fn save_contacts(&self, contacts: &HashMap<String, Contact>) -> Result<()> {
        self.write_enc(&self.base.join("contacts.enc"), contacts)
    }

    pub fn get_contact(&self, name: &str) -> Result<Option<Contact>> {
        Ok(self.load_contacts()?.remove(name))
    }

    pub fn add_contact(&self, contact: Contact) -> Result<()> {
        let mut contacts = self.load_contacts()?;
        contacts.insert(contact.name.clone(), contact);
        self.save_contacts(&contacts)
    }

    // ── Sessions ────────────────────────────────────────────

    fn session_path(&self, contact: &Contact) -> PathBuf {
        self.base.join("sessions").join(format!("{}.enc", contact.session_key()))
    }

    pub fn load_session(&self, contact: &Contact) -> Result<Option<RatchetState>> {
        self.read_enc(&self.session_path(contact))
    }

    pub fn save_session(&self, contact: &Contact, state: &RatchetState) -> Result<()> {
        self.write_enc(&self.session_path(contact), state)
    }

    // ── Messages ────────────────────────────────────────────

    fn messages_path(&self, contact: &Contact) -> PathBuf {
        self.base.join("messages").join(format!("{}.enc", contact.session_key()))
    }

    pub fn load_messages(&self, contact: &Contact) -> Result<Vec<Message>> {
        Ok(self.read_enc(&self.messages_path(contact))?.unwrap_or_default())
    }

    pub fn append_message(&self, contact: &Contact, msg: Message) -> Result<()> {
        let mut msgs = self.load_messages(contact)?;
        msgs.push(msg);
        self.write_enc(&self.messages_path(contact), &msgs)
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ratchet::{ratchet_init_alice, generate_dh};

    const PASS: &str = "correct horse battery";

    fn pw(p: &'static str) -> impl FnMut(PromptKind) -> Result<Zeroizing<String>> {
        move |_| Ok(Zeroizing::new(p.to_string()))
    }

    fn open(dir: &Path, create: bool, p: &'static str) -> Result<Store> {
        Store::open_at(dir.to_path_buf(), create, &mut pw(p))
    }

    fn contact(n: u8) -> Contact {
        Contact { name: format!("c{n}"), ik_dh_pub: [n; 32], nostr_pub: None, added_at: 1 }
    }

    fn all_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = vec![];
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() { out.extend(all_files(&p)); } else { out.push(p); }
        }
        out
    }

    #[test]
    fn encrypted_roundtrip_leaves_no_plaintext_on_disk() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), true, PASS).unwrap();
        let id = IdentityStore::new();
        s.save_identity(&id).unwrap();
        let c = contact(7);
        s.add_contact(c.clone()).unwrap();
        let (_, bob_pub) = generate_dh();
        s.save_session(&c, &ratchet_init_alice(&[9u8; 32], &bob_pub)).unwrap();
        s.append_message(&c, Message {
            id: 1, from_me: true, text: "attack at dawn".into(), timestamp: 0, delivered: true,
        }).unwrap();

        // reopen with the passphrase
        drop(s);
        let s = open(d.path(), false, PASS).unwrap();
        assert_eq!(s.load_identity().unwrap().identity_pub_hex(), id.identity_pub_hex());
        assert_eq!(s.load_messages(&c).unwrap()[0].text, "attack at dawn");
        assert!(s.load_session(&c).unwrap().is_some());

        // nothing sensitive in the clear, and no .json other than the keystore
        let priv_hex = hex::encode(id.identity.ik_dh_priv);
        for f in all_files(d.path()) {
            let raw = fs::read(&f).unwrap();
            let txt = String::from_utf8_lossy(&raw);
            assert!(!txt.contains("attack at dawn"), "{f:?}");
            assert!(!txt.contains(&priv_hex), "{f:?}");
            if f.file_name().unwrap() != KEYSTORE_FILE {
                assert_eq!(f.extension().unwrap(), "enc", "{f:?}");
            }
        }
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        open(d.path(), true, PASS).unwrap().save_identity(&IdentityStore::new()).unwrap();
        assert!(open(d.path(), false, "not the passphrase").is_err());
    }

    #[test]
    fn tampering_and_file_swapping_are_detected() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), true, PASS).unwrap();
        let (a, b) = (contact(1), contact(2));
        let msg = |t: &str| Message { id: 1, from_me: true, text: t.into(), timestamp: 0, delivered: true };
        s.append_message(&a, msg("for a")).unwrap();
        s.append_message(&b, msg("for b")).unwrap();

        // swap the two ciphertexts
        let (pa, pb) = (s.messages_path(&a), s.messages_path(&b));
        let (ba, bb) = (fs::read(&pa).unwrap(), fs::read(&pb).unwrap());
        fs::write(&pa, &bb).unwrap();
        fs::write(&pb, &ba).unwrap();
        assert!(s.load_messages(&a).is_err());
        assert!(s.load_messages(&b).is_err());

        // bit-flip
        let mut bad = ba.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        fs::write(&pa, &bad).unwrap();
        assert!(s.load_messages(&a).is_err());
    }

    #[test]
    fn legacy_plaintext_store_is_migrated() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        ensure_dirs(base).unwrap();
        let id = IdentityStore::new();
        fs::write(base.join("identity.json"), serde_json::to_string_pretty(&id).unwrap()).unwrap();
        let c = contact(3);
        let mut contacts = HashMap::new();
        contacts.insert(c.name.clone(), c.clone());
        fs::write(base.join("contacts.json"), serde_json::to_string(&contacts).unwrap()).unwrap();
        let msgs = vec![Message { id: 1, from_me: false, text: "old msg".into(), timestamp: 0, delivered: true }];
        fs::write(
            base.join("messages").join(format!("{}.json", c.session_key())),
            serde_json::to_string(&msgs).unwrap(),
        ).unwrap();

        let s = open(base, false, PASS).unwrap();
        assert_eq!(s.load_identity().unwrap().identity_pub_hex(), id.identity_pub_hex());
        assert!(s.get_contact("c3").unwrap().is_some());
        assert_eq!(s.load_messages(&c).unwrap()[0].text, "old msg");
        for f in all_files(base) {
            let is_json = f.extension().and_then(|e| e.to_str()) == Some("json");
            assert!(!is_json || f.file_name().unwrap() == KEYSTORE_FILE, "plaintext left behind: {f:?}");
        }
    }

    #[test]
    fn corrupt_legacy_file_is_not_destroyed() {
        let d = tempfile::tempdir().unwrap();
        ensure_dirs(d.path()).unwrap();
        fs::write(d.path().join("identity.json"), "{ not json").unwrap();
        assert!(open(d.path(), false, PASS).is_err());
        assert!(d.path().join("identity.json").exists());
    }

    #[test]
    fn passphrase_change_keeps_data() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), true, PASS).unwrap();
        let id = IdentityStore::new();
        s.save_identity(&id).unwrap();
        s.change_passphrase("a brand new passphrase").unwrap();
        drop(s);
        assert!(open(d.path(), false, PASS).is_err());
        let s = open(d.path(), false, "a brand new passphrase").unwrap();
        assert_eq!(s.load_identity().unwrap().identity_pub_hex(), id.identity_pub_hex());
    }

    #[test]
    fn pre_pq_identity_is_upgraded_in_place() {
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), true, PASS).unwrap();
        // Simulate an identity written before PQ support: no pq_* fields at all.
        let id = IdentityStore::new();
        let mut v = serde_json::to_value(&id).unwrap();
        let spk = v["spk"].as_object_mut().unwrap();
        for k in ["pq_priv", "pq_pub", "pq_signature"] { spk.remove(k); }
        let old: IdentityStore = serde_json::from_value(v).unwrap();
        assert!(old.spk.pq_priv.is_empty());
        s.write_enc(&s.base.join("identity.enc"), &old).unwrap();

        let up = s.load_identity().unwrap();
        assert_eq!(up.spk.pq_priv.len(), 64);
        assert_eq!(up.spk.pq_pub.len(), 1184);
        assert_eq!(up.spk.pub_key, old.spk.pub_key, "X25519 SPK must be unchanged");
        // persisted, so a second load keeps the same PQ key
        assert_eq!(s.load_identity().unwrap().spk.pq_pub, up.spk.pq_pub);
        // and the bundle verifies as hybrid
        let b = up.identity.build_bundle(&up.spk, None);
        crate::crypto::identity::verify_bundle(&b, true).unwrap();
    }

    #[test]
    fn open_without_init_fails_but_init_creates() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("fresh");
        assert!(open(&sub, false, PASS).is_err());
        assert!(open(&sub, true, PASS).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let s = open(d.path(), true, PASS).unwrap();
        s.save_identity(&IdentityStore::new()).unwrap();
        for f in all_files(d.path()) {
            assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600, "{f:?}");
        }
        assert_eq!(fs::metadata(d.path()).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
