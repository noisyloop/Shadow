//! Shadow — Device Identity (Rust port)

use anyhow::Result;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};

use super::pq::{generate_pq_keypair, PQ_PUB_LEN};
use super::ratchet::generate_dh;

/// Domain separation for the signature binding a PQ key to one X25519 SPK.
pub const PQ_SPK_SIG_CONTEXT: &[u8] = b"ShadowPQSPKv1";

/// Bytes signed by the identity key: context || spk_pub || pq_pub.
pub fn pq_spk_signed_body(spk_pub: &[u8; 32], pq_pub: &[u8]) -> Vec<u8> {
    let mut v = PQ_SPK_SIG_CONTEXT.to_vec();
    v.extend_from_slice(spk_pub);
    v.extend_from_slice(pq_pub);
    v
}

// ─────────────────────────────────────────────────────────────
// DeviceIdentity
// ─────────────────────────────────────────────────────────────

/// Full device identity. All private key bytes stored as raw 32-byte arrays.
/// Signatures use Vec<u8> for serde compatibility (serde doesn't derive
/// Serialize/Deserialize for [u8; 64] by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    /// X25519 DH private key — used in X3DH DH operations.
    pub ik_dh_priv:   [u8; 32],
    /// X25519 DH public key.
    pub ik_dh_pub:    [u8; 32],
    /// ed25519 signing key seed (32 bytes).
    pub ik_sign_priv: [u8; 32],
    /// ed25519 verifying key (32 bytes).
    pub ik_sign_pub:  [u8; 32],
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        let (ik_dh_priv, ik_dh_pub) = generate_dh();
        let signing_key = SigningKey::generate(&mut OsRng);
        let ik_sign_priv: [u8; 32] = signing_key.to_bytes();
        let ik_sign_pub:  [u8; 32] = signing_key.verifying_key().to_bytes();
        DeviceIdentity { ik_dh_priv, ik_dh_pub, ik_sign_priv, ik_sign_pub }
    }

    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let key = SigningKey::from_bytes(&self.ik_sign_priv);
        let sig: Signature = key.sign(data);
        sig.to_bytes().to_vec()
    }
}

// ─────────────────────────────────────────────────────────────
// Pre-keys
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPreKey {
    pub id:        u32,
    pub priv_key:  [u8; 32],
    pub pub_key:   [u8; 32],
    /// ed25519 signature of pub_key (64 bytes, stored as Vec<u8>)
    pub signature: Vec<u8>,
    /// ML-KEM-768 seed (64 bytes). Empty for stores created before PQ support;
    /// `DeviceIdentity::upgrade_spk_pq` fills it in.
    #[serde(default)]
    pub pq_priv:      Vec<u8>,
    /// ML-KEM-768 encapsulation key (1184 bytes), published in the bundle.
    #[serde(default)]
    pub pq_pub:       Vec<u8>,
    /// ed25519 signature over `pq_spk_signed_body(pub_key, pq_pub)`.
    #[serde(default)]
    pub pq_signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneTimePreKey {
    pub id:       u32,
    pub priv_key: [u8; 32],
    pub pub_key:  [u8; 32],
}

impl DeviceIdentity {
    pub fn generate_spk(&self, id: u32) -> SignedPreKey {
        let (priv_key, pub_key) = generate_dh();
        let signature = self.sign(&pub_key);
        let mut spk = SignedPreKey {
            id, priv_key, pub_key, signature,
            pq_priv: Vec::new(), pq_pub: Vec::new(), pq_signature: Vec::new(),
        };
        self.upgrade_spk_pq(&mut spk);
        spk
    }

    /// Give an SPK that has no ML-KEM key one (used for new SPKs and to
    /// upgrade stores written before PQ support). Returns true if changed.
    pub fn upgrade_spk_pq(&self, spk: &mut SignedPreKey) -> bool {
        if !spk.pq_priv.is_empty() && spk.pq_pub.len() == PQ_PUB_LEN {
            return false;
        }
        let (pq_priv, pq_pub) = generate_pq_keypair();
        spk.pq_signature = self.sign(&pq_spk_signed_body(&spk.pub_key, &pq_pub));
        spk.pq_priv = pq_priv;
        spk.pq_pub = pq_pub;
        true
    }

    pub fn generate_opks(&self, count: u32, start_id: u32) -> Vec<OneTimePreKey> {
        (0..count)
            .map(|i| {
                let (priv_key, pub_key) = generate_dh();
                OneTimePreKey { id: start_id + i, priv_key, pub_key }
            })
            .collect()
    }
}

// ─────────────────────────────────────────────────────────────
// PreKeyBundle — public half published to the server
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub identity_key:      [u8; 32],
    pub identity_sign_key: [u8; 32],
    pub spk_id:            u32,
    pub spk_public:        [u8; 32],
    /// ed25519 signature (64 bytes as Vec<u8>)
    pub spk_signature:     Vec<u8>,
    pub opk_id:            Option<u32>,
    pub opk_public:        Option<[u8; 32]>,
    /// ML-KEM-768 encapsulation key (1184 bytes); None for legacy bundles.
    #[serde(default)]
    pub pq_public:         Option<Vec<u8>>,
    /// ed25519 signature over `pq_spk_signed_body(spk_public, pq_public)`.
    #[serde(default)]
    pub pq_signature:      Option<Vec<u8>>,
}

impl DeviceIdentity {
    pub fn build_bundle(&self, spk: &SignedPreKey, opk: Option<&OneTimePreKey>) -> PreKeyBundle {
        PreKeyBundle {
            identity_key:      self.ik_dh_pub,
            identity_sign_key: self.ik_sign_pub,
            spk_id:            spk.id,
            spk_public:        spk.pub_key,
            spk_signature:     spk.signature.clone(),
            opk_id:            opk.map(|o| o.id),
            opk_public:        opk.map(|o| o.pub_key),
            pq_public:         (!spk.pq_pub.is_empty()).then(|| spk.pq_pub.clone()),
            pq_signature:      (!spk.pq_signature.is_empty()).then(|| spk.pq_signature.clone()),
        }
    }
}

fn verify_sig(vk: &VerifyingKey, msg: &[u8], sig: &[u8], what: &str) -> Result<()> {
    if sig.len() != 64 {
        return Err(anyhow::anyhow!("{what} signature wrong length"));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(sig);
    vk.verify(msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| anyhow::anyhow!("{what} signature verification failed"))
}

/// Verify the signatures in a bundle.
///
/// * The X25519 SPK signature is always checked.
/// * A PQ key, if present, must carry a valid signature that also binds it to
///   this exact SPK.
/// * With `require_pq` (the default policy), a bundle with no PQ key is
///   rejected so a malicious prekey server cannot force a classical handshake.
pub fn verify_bundle(bundle: &PreKeyBundle, require_pq: bool) -> Result<()> {
    let vk = VerifyingKey::from_bytes(&bundle.identity_sign_key)
        .map_err(|e| anyhow::anyhow!("Bad verify key: {e}"))?;
    verify_sig(&vk, &bundle.spk_public, &bundle.spk_signature, "SPK")?;

    match (&bundle.pq_public, &bundle.pq_signature) {
        (Some(pq_pub), Some(pq_sig)) => {
            if pq_pub.len() != PQ_PUB_LEN {
                return Err(anyhow::anyhow!(
                    "pq_public must be {PQ_PUB_LEN} bytes, got {}", pq_pub.len()
                ));
            }
            verify_sig(&vk, &pq_spk_signed_body(&bundle.spk_public, pq_pub), pq_sig, "PQ key")
        }
        _ if require_pq => Err(anyhow::anyhow!(
            "PreKeyBundle has no post-quantum key (possible downgrade); \
             refusing classical-only handshake"
        )),
        _ => Ok(()),
    }
}
