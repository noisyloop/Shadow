//! Shadow — X3DH Handshake (Rust port)
//! Reference: https://signal.org/docs/specifications/x3dh/

use anyhow::{bail, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    pq::{pq_decapsulate, pq_encapsulate},
    identity::{DeviceIdentity, OneTimePreKey, PreKeyBundle, SignedPreKey, verify_bundle},
    ratchet::{
        dh, ratchet_decrypt, ratchet_encrypt, ratchet_init_alice, ratchet_init_bob,
        Header, RatchetState,
    },
};

const X3DH_F:    &[u8] = &[0xff; 32];
const X3DH_INFO: &[u8] = b"ShadowX3DH";
const X3DH_SALT: &[u8] = &[0x00; 32];
/// Hybrid derivations use a distinct label so classical and hybrid SKs never collide.
const X3DH_INFO_PQ: &[u8] = b"ShadowX3DH-PQ1";

/// PQ inputs to the hybrid KDF: (kem shared secret, kem public key, kem ciphertext).
struct PqInput<'a> {
    ss: &'a [u8; 32],
    pk: &'a [u8],
    ct: &'a [u8],
}

// ─────────────────────────────────────────────────────────────
// KDF
// ─────────────────────────────────────────────────────────────

/// Classical:  KDF(F || DH1 || DH2 || DH3 [|| DH4])                 -> SK
/// Hybrid:     KDF(F || DH1 || DH2 || DH3 [|| DH4] || SS_pq)        -> SK
///             info = "ShadowX3DH-PQ1" || SHA256(pq_pub) || SHA256(pq_ct)
fn kdf_x3dh(dh_outputs: &[[u8; 32]], pq: Option<PqInput>) -> [u8; 32] {
    let mut ikm = X3DH_F.to_vec();
    for d in dh_outputs {
        ikm.extend_from_slice(d);
    }
    let mut info = X3DH_INFO.to_vec();
    if let Some(p) = pq {
        ikm.extend_from_slice(p.ss);
        info = X3DH_INFO_PQ.to_vec();
        info.extend_from_slice(&Sha256::digest(p.pk));
        info.extend_from_slice(&Sha256::digest(p.ct));
    }
    let hk = Hkdf::<Sha256>::new(Some(X3DH_SALT), &ikm);
    let mut sk = [0u8; 32];
    hk.expand(&info, &mut sk).expect("HKDF expand");
    sk
}

// ─────────────────────────────────────────────────────────────
// Wire format
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InitialMessage {
    pub ik_pub:       [u8; 32],
    pub ek_pub:       [u8; 32],
    pub spk_id:       u32,
    pub opk_id:       Option<u32>,
    pub header_bytes: Vec<u8>,
    pub ciphertext:   Vec<u8>,
    /// ML-KEM-768 ciphertext (1088 bytes). Empty = classical (legacy) message.
    #[serde(default)]
    pub pq_ct:        Vec<u8>,
}

impl InitialMessage {
    /// Binary wire format, byte-for-byte compatible with
    /// `InitialMessage.serialize()` in core/x3dh.py (see PROTOCOL 7.3):
    ///
    /// ik_pub(32) ek_pub(32) spk_id(4) has_opk(1) opk_id(4) pq_len(4) pq_ct
    /// hdr_len(4) header ct_len(4) ciphertext        (integers big-endian)
    pub fn serialize(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(85 + self.pq_ct.len() + self.header_bytes.len() + self.ciphertext.len());
        v.extend_from_slice(&self.ik_pub);
        v.extend_from_slice(&self.ek_pub);
        v.extend_from_slice(&self.spk_id.to_be_bytes());
        v.push(if self.opk_id.is_some() { 1 } else { 0 });
        v.extend_from_slice(&self.opk_id.unwrap_or(0xFFFF_FFFF).to_be_bytes());
        v.extend_from_slice(&(self.pq_ct.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.pq_ct);
        v.extend_from_slice(&(self.header_bytes.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.header_bytes);
        v.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.ciphertext);
        v
    }

    /// Parse the wire format. Every length is bounds-checked against the
    /// remaining buffer; hostile input returns an error, never panics.
    pub fn deserialize(data: &[u8]) -> Result<Self> {
        struct Cur<'a>(&'a [u8]);
        impl<'a> Cur<'a> {
            fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
                if n > self.0.len() {
                    bail!("InitialMessage truncated at {what}: need {n}, have {}", self.0.len());
                }
                let (a, b) = self.0.split_at(n);
                self.0 = b;
                Ok(a)
            }
            fn u32(&mut self, what: &str) -> Result<u32> {
                Ok(u32::from_be_bytes(self.take(4, what)?.try_into().unwrap()))
            }
        }
        let mut c = Cur(data);
        let ik_pub: [u8; 32] = c.take(32, "ik_pub")?.try_into().unwrap();
        let ek_pub: [u8; 32] = c.take(32, "ek_pub")?.try_into().unwrap();
        let spk_id = c.u32("spk_id")?;
        let has_opk = c.take(1, "has_opk")?[0] == 1;
        let opk_raw = c.u32("opk_id")?;
        let pq_len = c.u32("pq_len")? as usize;
        if pq_len != 0 && pq_len != super::pq::PQ_CT_LEN {
            bail!("InitialMessage pq_ct length {pq_len} invalid (expected 0 or {})", super::pq::PQ_CT_LEN);
        }
        let pq_ct = c.take(pq_len, "pq_ct")?.to_vec();
        let hdr_len = c.u32("hdr_len")? as usize;
        let header_bytes = c.take(hdr_len, "header")?.to_vec();
        let ct_len = c.u32("ct_len")? as usize;
        let ciphertext = c.take(ct_len, "ciphertext")?.to_vec();
        if !c.0.is_empty() {
            bail!("InitialMessage has {} trailing bytes", c.0.len());
        }
        Ok(InitialMessage {
            ik_pub,
            ek_pub,
            spk_id,
            opk_id: if has_opk { Some(opk_raw) } else { None },
            header_bytes,
            ciphertext,
            pq_ct,
        })
    }
}

// ─────────────────────────────────────────────────────────────
// Sender (Alice)
// ─────────────────────────────────────────────────────────────

pub fn x3dh_send(
    alice:      &DeviceIdentity,
    bob_bundle: &PreKeyBundle,
    plaintext:  &[u8],
    ad:         &[u8],
    allow_classical: bool,
) -> Result<(InitialMessage, RatchetState)> {
    // Hybrid is mandatory unless the caller explicitly allows a legacy peer.
    verify_bundle(bob_bundle, !allow_classical)?;

    let (ek_priv, ek_pub) = super::ratchet::generate_dh();

    let dh1 = dh(&alice.ik_dh_priv, &bob_bundle.spk_public);
    let dh2 = dh(&ek_priv,          &bob_bundle.identity_key);
    let dh3 = dh(&ek_priv,          &bob_bundle.spk_public);
    let mut outputs = vec![dh1, dh2, dh3];

    if let Some(opk_pub) = bob_bundle.opk_public {
        outputs.push(dh(&ek_priv, &opk_pub));
    }

    let (sk, pq_ct) = match &bob_bundle.pq_public {
        Some(pk) => {
            let (ss, ct) = pq_encapsulate(pk)?;
            (kdf_x3dh(&outputs, Some(PqInput { ss: &ss, pk, ct: &ct })), ct)
        }
        None => (kdf_x3dh(&outputs, None), Vec::new()),
    };
    let mut alice_state = ratchet_init_alice(&sk, &bob_bundle.spk_public);
    let (header, ct) = ratchet_encrypt(&mut alice_state, plaintext, ad)?;

    Ok((
        InitialMessage {
            ik_pub: alice.ik_dh_pub,
            ek_pub,
            spk_id: bob_bundle.spk_id,
            opk_id: bob_bundle.opk_id,
            header_bytes: header.serialize(),
            ciphertext: ct,
            pq_ct,
        },
        alice_state,
    ))
}

// ─────────────────────────────────────────────────────────────
// Receiver (Bob)
// ─────────────────────────────────────────────────────────────

pub fn x3dh_receive(
    bob:  &DeviceIdentity,
    spk:  &SignedPreKey,
    opk:  Option<&OneTimePreKey>,
    msg:  &InitialMessage,
    ad:   &[u8],
    allow_classical: bool,
) -> Result<(Vec<u8>, RatchetState)> {
    // An attacker must not be able to strip the PQ component.
    if msg.pq_ct.is_empty() && !allow_classical {
        bail!("classical-only InitialMessage rejected (post-quantum required)");
    }
    if !msg.pq_ct.is_empty() && spk.pq_priv.is_empty() {
        bail!("InitialMessage carries a PQ ciphertext but the SPK has no PQ key");
    }
    let dh1 = dh(&spk.priv_key,    &msg.ik_pub);
    let dh2 = dh(&bob.ik_dh_priv,  &msg.ek_pub);
    let dh3 = dh(&spk.priv_key,    &msg.ek_pub);
    let mut outputs = vec![dh1, dh2, dh3];

    if let Some(o) = opk {
        outputs.push(dh(&o.priv_key, &msg.ek_pub));
    }

    let sk = if msg.pq_ct.is_empty() {
        kdf_x3dh(&outputs, None)
    } else {
        let ss = pq_decapsulate(&spk.pq_priv, &msg.pq_ct)?;
        kdf_x3dh(&outputs, Some(PqInput { ss: &ss, pk: &spk.pq_pub, ct: &msg.pq_ct }))
    };
    let mut bob_state = ratchet_init_bob(&sk, &spk.priv_key, &spk.pub_key);
    let header = Header::deserialize(&msg.header_bytes)?;
    let plaintext = ratchet_decrypt(&mut bob_state, &header, &msg.ciphertext, ad)?;

    Ok((plaintext, bob_state))
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        identity::pq_spk_signed_body,
        pq::{generate_pq_keypair, pq_encapsulate, PQ_CT_LEN},
        ratchet::{ratchet_decrypt as rdec, ratchet_encrypt as renc},
    };

    const AD: &[u8] = b"shadow-pq-test-v0";

    struct World {
        alice: DeviceIdentity,
        bob:   DeviceIdentity,
        spk:   SignedPreKey,
        opk:   OneTimePreKey,
        bundle: PreKeyBundle,
    }

    fn world() -> World {
        let alice = DeviceIdentity::generate();
        let bob   = DeviceIdentity::generate();
        let spk   = bob.generate_spk(7);
        let opk   = bob.generate_opks(1, 0).remove(0);
        let bundle = bob.build_bundle(&spk, Some(&opk));
        World { alice, bob, spk, opk, bundle }
    }

    #[test]
    fn hybrid_handshake_end_to_end() {
        let w = world();
        let (init, mut a) = x3dh_send(&w.alice, &w.bundle, b"hello", AD, false).unwrap();
        assert_eq!(init.pq_ct.len(), PQ_CT_LEN);
        let (pt, mut b) = x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &init, AD, false).unwrap();
        assert_eq!(pt, b"hello");
        let (h, ct) = renc(&mut a, b"second", AD).unwrap();
        assert_eq!(rdec(&mut b, &h, &ct, AD).unwrap(), b"second");
        let (h, ct) = renc(&mut b, b"reply", AD).unwrap();
        assert_eq!(rdec(&mut a, &h, &ct, AD).unwrap(), b"reply");
    }

    #[test]
    fn works_without_opk() {
        let w = world();
        let bundle = w.bob.build_bundle(&w.spk, None);
        let (init, _) = x3dh_send(&w.alice, &bundle, b"no opk", AD, false).unwrap();
        let (pt, _) = x3dh_receive(&w.bob, &w.spk, None, &init, AD, false).unwrap();
        assert_eq!(pt, b"no opk");
    }

    #[test]
    fn kdf_binds_kem_secret_key_and_ciphertext() {
        let dhs = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let (pk, ct) = (vec![b'P'; 1184], vec![b'C'; 1088]);
        let base = kdf_x3dh(&dhs, Some(PqInput { ss: &[0xaa; 32], pk: &pk, ct: &ct }));
        assert_ne!(base, kdf_x3dh(&dhs, Some(PqInput { ss: &[0xab; 32], pk: &pk, ct: &ct })));
        assert_ne!(base, kdf_x3dh(&dhs, Some(PqInput { ss: &[0xaa; 32], pk: &vec![b'Q'; 1184], ct: &ct })));
        assert_ne!(base, kdf_x3dh(&dhs, Some(PqInput { ss: &[0xaa; 32], pk: &pk, ct: &vec![b'D'; 1088] })));
        assert_ne!(base, kdf_x3dh(&dhs, None));
    }

    #[test]
    fn tampered_or_foreign_kem_ciphertext_fails() {
        let w = world();
        let (init, _) = x3dh_send(&w.alice, &w.bundle, b"x", AD, false).unwrap();
        let mut bad = init.clone();
        bad.pq_ct[0] ^= 1;
        assert!(x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &bad, AD, false).is_err());

        let (_, other_pub) = generate_pq_keypair();
        let (_, foreign) = pq_encapsulate(&other_pub).unwrap();
        let mut f = init.clone();
        f.pq_ct = foreign;
        assert!(x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &f, AD, false).is_err());
    }

    #[test]
    fn downgrade_is_refused() {
        let w = world();
        // server strips the PQ key from the bundle
        let mut stripped = w.bundle.clone();
        stripped.pq_public = None;
        stripped.pq_signature = None;
        let err = x3dh_send(&w.alice, &stripped, b"x", AD, false).unwrap_err();
        assert!(err.to_string().contains("post-quantum"), "{err}");

        // explicit opt-in for legacy peers works, and Bob refuses it by default
        let (init, _) = x3dh_send(&w.alice, &stripped, b"legacy", AD, true).unwrap();
        assert!(init.pq_ct.is_empty());
        let err = x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &init, AD, false).unwrap_err();
        assert!(err.to_string().contains("classical-only"), "{err}");
        let (pt, _) = x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &init, AD, true).unwrap();
        assert_eq!(pt, b"legacy");

        // attacker strips pq_ct from a hybrid message
        let (hybrid, _) = x3dh_send(&w.alice, &w.bundle, b"x", AD, false).unwrap();
        let mut no_ct = hybrid.clone();
        no_ct.pq_ct.clear();
        assert!(x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &no_ct, AD, false).is_err());
        assert!(x3dh_receive(&w.bob, &w.spk, Some(&w.opk), &no_ct, AD, true).is_err());
    }

    #[test]
    fn pq_key_authenticity() {
        let w = world();
        // substituted PQ key
        let (_, evil) = generate_pq_keypair();
        let mut b = w.bundle.clone();
        b.pq_public = Some(evil);
        assert!(verify_bundle(&b, true).is_err());
        assert!(x3dh_send(&w.alice, &b, b"x", AD, false).is_err());

        // PQ signature bound to its own SPK: old PQ pair under a new valid SPK
        let other = w.bob.generate_spk(8);
        let mut mixed = w.bundle.clone();
        mixed.spk_public = other.pub_key;
        mixed.spk_signature = other.signature.clone();
        assert!(verify_bundle(&mixed, true).is_err());

        // SPK signature must not validate as a PQ signature (domain separation)
        assert_ne!(pq_spk_signed_body(&w.spk.pub_key, &w.spk.pq_pub), w.spk.pub_key.to_vec());
        let mut confused = w.bundle.clone();
        confused.pq_signature = Some(w.spk.signature.clone());
        assert!(verify_bundle(&confused, true).is_err());

        // wrong-length key
        let mut short = w.bundle.clone();
        short.pq_public.as_mut().unwrap().pop();
        assert!(verify_bundle(&short, true).is_err());
    }

    // ── Cross-implementation vector (generated by the Python reference) ──
    //
    // tests/vectors/pq_x3dh_v1.json holds Bob's keys and a real hybrid initial
    // message from the Python implementation. Rust must verify the bundle
    // signatures, derive the same SK, and decrypt it.

    fn hx(v: &serde_json::Value) -> Vec<u8> {
        hex::decode(v.as_str().expect("hex string")).expect("valid hex")
    }
    fn a32(v: &serde_json::Value) -> [u8; 32] {
        hx(v).try_into().expect("32 bytes")
    }

    #[test]
    fn python_interop_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/vectors/pq_x3dh_v1.json")).unwrap();
        let b = &v["bob"];
        let s = &b["spk"];
        let bob = DeviceIdentity {
            ik_dh_priv: a32(&b["ik_dh_priv"]), ik_dh_pub: a32(&b["ik_dh_pub"]),
            ik_sign_priv: a32(&b["ik_sign_priv"]), ik_sign_pub: a32(&b["ik_sign_pub"]),
        };
        let spk = SignedPreKey {
            id: s["id"].as_u64().unwrap() as u32,
            priv_key: a32(&s["priv"]), pub_key: a32(&s["pub"]), signature: hx(&s["signature"]),
            pq_priv: hx(&s["pq_priv"]), pq_pub: hx(&s["pq_pub"]), pq_signature: hx(&s["pq_signature"]),
        };
        let o = &b["opk"];
        let opk = OneTimePreKey {
            id: o["id"].as_u64().unwrap() as u32,
            priv_key: a32(&o["priv"]), pub_key: a32(&o["pub"]),
        };

        // 1. Ed25519 signatures (SPK + PQ key, incl. the PQ signed-body layout) verify
        let bd = &v["bundle"];
        let bundle = PreKeyBundle {
            identity_key: a32(&bd["identity_key"]),
            identity_sign_key: a32(&bd["identity_sign_key"]),
            spk_id: bd["spk_id"].as_u64().unwrap() as u32,
            spk_public: a32(&bd["spk_public"]),
            spk_signature: hx(&bd["spk_signature"]),
            opk_id: bd["opk_id"].as_u64().map(|x| x as u32),
            opk_public: Some(a32(&bd["opk_public"])),
            pq_public: Some(hx(&bd["pq_public"])),
            pq_signature: Some(hx(&bd["pq_signature"])),
        };
        verify_bundle(&bundle, true).expect("python-signed bundle must verify in rust");
        // ML-KEM: same seed -> same public key as Python
        assert_eq!(crate::crypto::pq::pq_public_from_seed(&spk.pq_priv).unwrap(), spk.pq_pub);

        // 2. HKDF layout: identical SK from Python's DH outputs + KEM secret
        let k = &v["kdf"];
        let dhs: Vec<[u8; 32]> = k["dh_outputs"].as_array().unwrap().iter().map(a32).collect();
        let im = &v["initial_message"];
        let pq_ct = hx(&im["pq_ct"]);
        let ss = a32(&k["pq_ss"]);
        let sk = kdf_x3dh(&dhs, Some(PqInput { ss: &ss, pk: &spk.pq_pub, ct: &pq_ct }));
        assert_eq!(hex::encode(sk), k["expected_sk"].as_str().unwrap());

        // 3. Full handshake: decapsulate, derive SK, decrypt Python's message
        let msg = InitialMessage {
            ik_pub: a32(&im["ik_pub"]), ek_pub: a32(&im["ek_pub"]),
            spk_id: im["spk_id"].as_u64().unwrap() as u32,
            opk_id: im["opk_id"].as_u64().map(|x| x as u32),
            header_bytes: hx(&im["header_bytes"]), ciphertext: hx(&im["ciphertext"]),
            pq_ct,
        };
        // Python's binary wire format parses here and re-serializes byte-for-byte
        let wire = hx(&im["wire"]);
        assert_eq!(InitialMessage::deserialize(&wire).unwrap().serialize(), wire);
        assert_eq!(msg.serialize(), wire, "rust and python serialise identically");

        let (pt, _) = x3dh_receive(&bob, &spk, Some(&opk), &msg, &hx(&v["ad"]), false)
            .expect("rust must decrypt python's hybrid message");
        assert_eq!(String::from_utf8(pt).unwrap(), v["plaintext"].as_str().unwrap());
    }

    #[test]
    fn initial_message_wire_roundtrip_and_hostile_input() {
        let w = world();
        let (init, _) = x3dh_send(&w.alice, &w.bundle, b"x", AD, false).unwrap();
        let wire = init.serialize();
        let back = InitialMessage::deserialize(&wire).unwrap();
        assert_eq!(back.serialize(), wire);
        assert_eq!(back.opk_id, init.opk_id);
        assert_eq!(back.pq_ct, init.pq_ct);

        // classical (no OPK) round trip
        let no_opk = InitialMessage { opk_id: None, ..init.clone() };
        assert_eq!(InitialMessage::deserialize(&no_opk.serialize()).unwrap().opk_id, None);

        // every truncation is an error, never a panic
        for n in 0..wire.len() {
            assert!(InitialMessage::deserialize(&wire[..n]).is_err(), "len {n}");
        }
        // trailing garbage
        let mut extra = wire.clone();
        extra.push(0);
        assert!(InitialMessage::deserialize(&extra).is_err());
        // hostile pq_len
        let off = 32 + 32 + 4 + 1 + 4;
        for bad in [PQ_CT_LEN as u32 + 1, u32::MAX] {
            let mut h = wire.clone();
            h[off..off + 4].copy_from_slice(&bad.to_be_bytes());
            assert!(InitialMessage::deserialize(&h).is_err());
        }
    }
}
