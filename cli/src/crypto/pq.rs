//! Shadow — post-quantum KEM helpers (ML-KEM-768, FIPS 203).
//!
//! Mirrors `core/identity.py` (`generate_pq_keypair`, `pq_encapsulate`,
//! `pq_decapsulate`). The private key is stored as its 64-byte seed.

use anyhow::{anyhow, bail, Result};
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    ml_kem_768::{DecapsulationKey, EncapsulationKey},
    Seed,
};
use rand_core::{OsRng, RngCore};

pub const PQ_SEED_LEN: usize = 64;
pub const PQ_PUB_LEN:  usize = 1184;
pub const PQ_CT_LEN:   usize = 1088;

/// Generate an ML-KEM-768 keypair. Returns (seed[64], encapsulation_key[1184]).
pub fn generate_pq_keypair() -> (Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; PQ_SEED_LEN];
    OsRng.fill_bytes(&mut seed);
    let pubkey = pq_public_from_seed(&seed).expect("fixed-size seed");
    (seed.to_vec(), pubkey)
}

/// Derive the encapsulation key from a stored seed.
pub fn pq_public_from_seed(seed: &[u8]) -> Result<Vec<u8>> {
    let dk = decapsulation_key(seed)?;
    Ok(dk.encapsulation_key().to_bytes().to_vec())
}

fn decapsulation_key(seed: &[u8]) -> Result<DecapsulationKey> {
    if seed.len() != PQ_SEED_LEN {
        bail!("ML-KEM-768 seed must be {PQ_SEED_LEN} bytes, got {}", seed.len());
    }
    let seed = Seed::try_from(seed).map_err(|_| anyhow!("bad ML-KEM seed"))?;
    Ok(DecapsulationKey::from_seed(seed))
}

/// Encapsulate to `pq_pub`. Returns (shared_secret[32], ciphertext[1088]).
pub fn pq_encapsulate(pq_pub: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    if pq_pub.len() != PQ_PUB_LEN {
        bail!("ML-KEM-768 public key must be {PQ_PUB_LEN} bytes, got {}", pq_pub.len());
    }
    let key = ml_kem::Key::<EncapsulationKey>::try_from(pq_pub)
        .map_err(|_| anyhow!("bad ML-KEM public key"))?;
    let ek = EncapsulationKey::new(&key).map_err(|_| anyhow!("invalid ML-KEM public key"))?;
    let (ct, ss) = ek.encapsulate();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_ref());
    let ct_bytes: &[u8] = ct.as_ref();
    Ok((out, ct_bytes.to_vec()))
}

/// Decapsulate. ML-KEM uses implicit rejection: a bad ciphertext yields an
/// unrelated secret rather than an error (so later AEAD verification fails).
pub fn pq_decapsulate(seed: &[u8], ct: &[u8]) -> Result<[u8; 32]> {
    if ct.len() != PQ_CT_LEN {
        bail!("ML-KEM-768 ciphertext must be {PQ_CT_LEN} bytes, got {}", ct.len());
    }
    let dk = decapsulation_key(seed)?;
    let ct = ml_kem::Ciphertext::<ml_kem::MlKem768>::try_from(ct)
        .map_err(|_| anyhow!("bad ML-KEM ciphertext"))?;
    let ss = dk.decapsulate(&ct);
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_ref());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sizes() {
        let (seed, pubkey) = generate_pq_keypair();
        assert_eq!(seed.len(), PQ_SEED_LEN);
        assert_eq!(pubkey.len(), PQ_PUB_LEN);
        let (ss, ct) = pq_encapsulate(&pubkey).unwrap();
        assert_eq!(ct.len(), PQ_CT_LEN);
        assert_eq!(pq_decapsulate(&seed, &ct).unwrap(), ss);
        // public key is reproducible from the seed
        assert_eq!(pq_public_from_seed(&seed).unwrap(), pubkey);
    }

    #[test]
    fn implicit_rejection_and_length_checks() {
        let (seed, pubkey) = generate_pq_keypair();
        let (ss, mut ct) = pq_encapsulate(&pubkey).unwrap();
        ct[0] ^= 1;
        assert_ne!(pq_decapsulate(&seed, &ct).unwrap(), ss);
        assert!(pq_decapsulate(&seed, &ct[..PQ_CT_LEN - 1]).is_err());
        assert!(pq_decapsulate(&seed[..63], &ct).is_err());
        assert!(pq_encapsulate(&pubkey[..PQ_PUB_LEN - 1]).is_err());
    }
}
