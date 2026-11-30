"""
Shadow — Hybrid post-quantum (X25519 + ML-KEM-768) test suite

Covers:
  1. Hybrid X3DH handshake works end to end and carries a PQ ciphertext
  2. The KEM secret really contributes to SK (wrong/tampered ct => no decrypt)
  3. Downgrade protection (stripped PQ key, stripped PQ ciphertext)
  4. PQ key authenticity (substitution and cross-SPK reuse are rejected)
  5. Wire/JSON formats round-trip and hostile lengths are rejected
  6. Hybrid sealed sender: round trip, tamper, wrong/rotated PQ key
"""

import os
import sys
import dataclasses

import pytest
from cryptography.exceptions import InvalidSignature

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core.identity import (
    DeviceIdentity, PrekeyServer, PreKeyBundle,
    generate_pq_keypair, PQ_PUB_LEN, PQ_CT_LEN, PQ_SEED_LEN,
    pq_encapsulate, pq_decapsulate, pq_spk_signed_body, verify_bundle,
)
from core.x3dh import x3dh_send, x3dh_receive, InitialMessage, _kdf_x3dh
from core.ratchet import ratchet_encrypt, ratchet_decrypt
from transport.sealed_sender import (
    seal_message, unseal_message, SealedEnvelope, _ecies_encrypt, SEALED_MAGIC,
)

AD = b"shadow-pq-test-v0"


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def setup(opk_count=1):
    alice  = DeviceIdentity.generate()
    bob    = DeviceIdentity.generate()
    spk    = bob.generate_spk(spk_id=7)
    opks   = bob.generate_opks(opk_count, start_id=0)
    server = PrekeyServer()
    server.publish(bob.build_bundle(spk, opks[0] if opks else None),
                   extra_opks=opks[1:])
    return alice, bob, spk, opks, server


def handshake(**send_kw):
    alice, bob, spk, opks, server = setup()
    bundle = server.fetch(bob.ik_dh_pub)
    init, a_state = x3dh_send(alice, bundle, b"hello", AD, **send_kw)
    opk = next((o for o in opks if o.id == bundle.opk_id), None)
    return alice, bob, spk, opk, bundle, init, a_state


# --------------------------------------------------------------------------- #
# 1. Handshake
# --------------------------------------------------------------------------- #

def test_pq_primitives_roundtrip_and_sizes():
    seed, pub = generate_pq_keypair()
    assert len(seed) == PQ_SEED_LEN and len(pub) == PQ_PUB_LEN
    ss, ct = pq_encapsulate(pub)
    assert len(ct) == PQ_CT_LEN and len(ss) == 32
    assert pq_decapsulate(seed, ct) == ss


def test_hybrid_handshake_end_to_end():
    alice, bob, spk, opk, bundle, init, a_state = handshake()
    assert bundle.pq_public == spk.pq_pub
    assert len(init.pq_ct) == PQ_CT_LEN

    pt, b_state = x3dh_receive(bob, spk, opk, init, AD)
    assert pt == b"hello"

    # ongoing ratchet traffic works in both directions
    h, ct = ratchet_encrypt(a_state, b"second", AD)
    assert ratchet_decrypt(b_state, h, ct, AD) == b"second"
    h, ct = ratchet_encrypt(b_state, b"reply", AD)
    assert ratchet_decrypt(a_state, h, ct, AD) == b"reply"


def test_handshake_without_opk_still_hybrid():
    alice, bob, spk, opks, server = setup(opk_count=0)
    bundle = server.fetch(bob.ik_dh_pub)
    assert bundle.opk_id is None and bundle.pq_public is not None
    init, _ = x3dh_send(alice, bundle, b"no opk", AD)
    pt, _ = x3dh_receive(bob, spk, None, init, AD)
    assert pt == b"no opk"


# --------------------------------------------------------------------------- #
# 2. The KEM secret contributes to SK
# --------------------------------------------------------------------------- #

def test_kdf_depends_on_kem_secret_and_labels():
    dhs = [b"\x01" * 32, b"\x02" * 32, b"\x03" * 32]
    pub, ct = b"P" * PQ_PUB_LEN, b"C" * PQ_CT_LEN
    base = _kdf_x3dh(dhs, b"\xaa" * 32, pub, ct)
    assert base != _kdf_x3dh(dhs, b"\xab" * 32, pub, ct)          # ss
    assert base != _kdf_x3dh(dhs, b"\xaa" * 32, b"Q" * PQ_PUB_LEN, ct)  # pk bound
    assert base != _kdf_x3dh(dhs, b"\xaa" * 32, pub, b"D" * PQ_CT_LEN)  # ct bound
    assert base != _kdf_x3dh(dhs)                                  # vs classical


def test_tampered_kem_ciphertext_breaks_session():
    alice, bob, spk, opk, bundle, init, _ = handshake()
    bad = bytearray(init.pq_ct)
    bad[0] ^= 0x01
    tampered = dataclasses.replace(init, pq_ct=bytes(bad))
    # ML-KEM implicit rejection => different secret => AEAD failure, no crash
    with pytest.raises(Exception):
        x3dh_receive(bob, spk, opk, tampered, AD)


def test_kem_ciphertext_for_a_different_key_fails():
    alice, bob, spk, opk, bundle, init, _ = handshake()
    _, other_pub = generate_pq_keypair()
    _, foreign_ct = pq_encapsulate(other_pub)
    with pytest.raises(Exception):
        x3dh_receive(bob, spk, opk, dataclasses.replace(init, pq_ct=foreign_ct), AD)


# --------------------------------------------------------------------------- #
# 3. Downgrade protection
# --------------------------------------------------------------------------- #

def test_alice_refuses_bundle_with_stripped_pq_key():
    alice, bob, spk, opks, server = setup()
    stripped = dataclasses.replace(
        server.fetch(bob.ik_dh_pub), pq_public=None, pq_signature=None
    )
    with pytest.raises(ValueError, match="post-quantum"):
        x3dh_send(alice, stripped, b"x", AD)


def test_classical_fallback_only_when_explicitly_allowed():
    alice, bob, spk, opks, server = setup()
    b = server.fetch(bob.ik_dh_pub)
    stripped = dataclasses.replace(b, pq_public=None, pq_signature=None)
    opk = next((o for o in opks if o.id == b.opk_id), None)

    init, _ = x3dh_send(alice, stripped, b"legacy", AD, allow_classical=True)
    assert init.pq_ct == b""
    # Bob also refuses by default ...
    with pytest.raises(ValueError, match="classical-only"):
        x3dh_receive(bob, spk, opk, init, AD)
    # ... and accepts only when he opts in
    pt, _ = x3dh_receive(bob, spk, opk, init, AD, allow_classical=True)
    assert pt == b"legacy"


def test_bob_rejects_initial_message_with_pq_ciphertext_stripped():
    """Active attacker removes pq_ct from a hybrid message."""
    alice, bob, spk, opk, bundle, init, _ = handshake()
    stripped = dataclasses.replace(init, pq_ct=b"")
    with pytest.raises(ValueError, match="classical-only"):
        x3dh_receive(bob, spk, opk, stripped, AD)
    # even if Bob allows classical, the SK differs so the message cannot decrypt
    with pytest.raises(Exception):
        x3dh_receive(bob, spk, opk, stripped, AD, allow_classical=True)


# --------------------------------------------------------------------------- #
# 4. PQ key authenticity
# --------------------------------------------------------------------------- #

def test_substituted_pq_key_rejected():
    alice, bob, spk, opks, server = setup()
    b = server.fetch(bob.ik_dh_pub)
    _, evil_pub = generate_pq_keypair()
    with pytest.raises(InvalidSignature):
        verify_bundle(dataclasses.replace(b, pq_public=evil_pub))
    with pytest.raises(InvalidSignature):
        x3dh_send(alice, dataclasses.replace(b, pq_public=evil_pub), b"x", AD)


def test_pq_signature_is_bound_to_its_spk():
    """A PQ signature from one SPK cannot be replayed under another SPK."""
    alice, bob, spk, opks, server = setup()
    other_spk = bob.generate_spk(spk_id=8)
    b = server.fetch(bob.ik_dh_pub)
    mixed = dataclasses.replace(
        b,
        spk_public=other_spk.pub, spk_signature=other_spk.signature,  # valid SPK
        pq_public=spk.pq_pub, pq_signature=spk.pq_signature,          # old PQ pair
    )
    with pytest.raises(InvalidSignature):
        verify_bundle(mixed)


def test_pq_signature_is_domain_separated_from_spk_signature():
    alice, bob, spk, *_ = setup()
    assert pq_spk_signed_body(spk.pub, spk.pq_pub) != spk.pub
    # the SPK signature must not validate as a PQ-key signature
    b = dataclasses.replace(
        PreKeyBundle(
            identity_key=bob.ik_dh_pub, identity_sign_key=bob.ik_sign_pub,
            spk_id=spk.id, spk_public=spk.pub, spk_signature=spk.signature,
            opk_id=None, opk_public=None,
        ),
        pq_public=spk.pq_pub, pq_signature=spk.signature,
    )
    with pytest.raises(InvalidSignature):
        verify_bundle(b)


def test_malformed_pq_public_length_rejected():
    alice, bob, spk, opks, server = setup()
    b = server.fetch(bob.ik_dh_pub)
    with pytest.raises(ValueError):
        verify_bundle(dataclasses.replace(b, pq_public=b.pq_public[:-1]))


# --------------------------------------------------------------------------- #
# 5. Serialization
# --------------------------------------------------------------------------- #

def test_initial_message_wire_and_json_roundtrip():
    *_, init, _ = handshake()
    assert InitialMessage.deserialize(init.serialize()) == init
    assert InitialMessage.from_json(init.to_json()) == init


def test_initial_message_rejects_hostile_pq_length():
    *_, init, _ = handshake()
    raw = bytearray(init.serialize())
    off = 32 + 32 + 4 + 1 + 4                      # position of pq_len
    raw[off:off + 4] = (PQ_CT_LEN + 1).to_bytes(4, "big")
    with pytest.raises(ValueError):
        InitialMessage.deserialize(bytes(raw))
    raw[off:off + 4] = (0xFFFFFFFF).to_bytes(4, "big")
    with pytest.raises(ValueError):
        InitialMessage.deserialize(bytes(raw))


def test_bundle_json_roundtrip_preserves_pq_fields():
    alice, bob, spk, opks, server = setup()
    b = server.fetch(bob.ik_dh_pub)
    b2 = PreKeyBundle.from_json(b.to_json())
    assert b2.pq_public == b.pq_public and b2.pq_signature == b.pq_signature
    verify_bundle(b2)


# --------------------------------------------------------------------------- #
# 6. Hybrid sealed sender
# --------------------------------------------------------------------------- #

def _sealed_pair():
    alice, bob, spk, opk, bundle, init, a_state = handshake()
    _, b_state = x3dh_receive(bob, spk, opk, init, AD)
    return alice, a_state, bob, b_state, spk


def _seal(alice, bob, spk, state, pt):
    return seal_message(alice, bob.ik_dh_pub, state, pt, AD,
                        recipient_pq_pub=spk.pq_pub, recipient_spk_id=spk.id)


def test_sealed_sender_hybrid_roundtrip():
    alice, a_state, bob, b_state, spk = _sealed_pair()
    env = _seal(alice, bob, spk, a_state, b"sealed hybrid")
    assert env.sealed_blob.startswith(SEALED_MAGIC)
    pt, cert = unseal_message(bob, b_state, env, AD, pq_keys={spk.id: spk.pq_priv})
    assert pt == b"sealed hybrid"
    assert cert.sender_ik_dh_pub == alice.ik_dh_pub


def test_sealed_blob_tampering_detected_in_every_region():
    alice, a_state, bob, b_state, spk = _sealed_pair()
    env = _seal(alice, bob, spk, a_state, b"x")
    blob = env.sealed_blob
    # magic, eph_pub, spk_id, pq_ct, nonce, ciphertext
    for idx in (2, 8, 38, 100, 5 + 32 + 4 + PQ_CT_LEN + 3, len(blob) - 1):
        bad = bytearray(blob)
        bad[idx] ^= 0x01
        e2 = SealedEnvelope(recipient_key_hint=env.recipient_key_hint,
                            sealed_blob=bytes(bad))
        with pytest.raises(Exception):
            unseal_message(bob, b_state, e2, AD, pq_keys={spk.id: spk.pq_priv})


def test_sealed_sender_needs_the_right_pq_key():
    alice, a_state, bob, b_state, spk = _sealed_pair()
    env = _seal(alice, bob, spk, a_state, b"x")
    wrong_seed, _ = generate_pq_keypair()
    with pytest.raises(Exception):   # right id, wrong key
        unseal_message(bob, b_state, env, AD, pq_keys={spk.id: wrong_seed})
    with pytest.raises(ValueError, match="id"):   # unknown / expired prekey id
        unseal_message(bob, b_state, env, AD, pq_keys={})


def test_sealed_sender_works_across_spk_rotation():
    """A blob addressed to the old PQ prekey decrypts while its key is retained."""
    alice, a_state, bob, b_state, spk = _sealed_pair()
    env = _seal(alice, bob, spk, a_state, b"in flight")
    new_spk = bob.generate_spk(spk_id=spk.id + 1)           # weekly rotation
    keys = {spk.id: spk.pq_priv, new_spk.id: new_spk.pq_priv}
    pt, _ = unseal_message(bob, b_state, env, AD, pq_keys=keys)
    assert pt == b"in flight"
    # after the grace period the old key is deleted -> cannot be opened
    with pytest.raises(ValueError):
        unseal_message(bob, b_state, env, AD, pq_keys={new_spk.id: new_spk.pq_priv})


def test_sealed_sender_rejects_legacy_classical_blob():
    alice, a_state, bob, b_state, spk = _sealed_pair()
    legacy = SealedEnvelope(recipient_key_hint=bob.ik_dh_pub[:8].hex(),
                            sealed_blob=os.urandom(200))
    with pytest.raises(ValueError):
        unseal_message(bob, b_state, legacy, AD, pq_keys={spk.id: spk.pq_priv})


def test_sealed_blobs_are_unlinkable_and_fresh():
    alice, a_state, bob, b_state, spk = _sealed_pair()
    e1 = _seal(alice, bob, spk, a_state, b"same")
    e2 = _seal(alice, bob, spk, a_state, b"same")
    assert e1.sealed_blob != e2.sealed_blob


# --------------------------------------------------------------------------- #
# 7. Cross-implementation vector (also replayed by Rust and TypeScript)
# --------------------------------------------------------------------------- #

def test_interop_vector_replays():
    """The committed vector must keep decrypting; Rust and TS replay the same file."""
    import json
    from core.identity import SignedPreKey, OneTimePreKey

    path = os.path.join(os.path.dirname(__file__), "vectors", "pq_x3dh_v1.json")
    v = json.load(open(path))
    x = bytes.fromhex
    b = v["bob"]
    bob = DeviceIdentity(
        ik_dh_priv=x(b["ik_dh_priv"]), ik_dh_pub=x(b["ik_dh_pub"]),
        ik_sign_priv=x(b["ik_sign_priv"]), ik_sign_pub=x(b["ik_sign_pub"]),
    )
    s = b["spk"]
    spk = SignedPreKey(
        id=s["id"], priv=x(s["priv"]), pub=x(s["pub"]), signature=x(s["signature"]),
        pq_priv=x(s["pq_priv"]), pq_pub=x(s["pq_pub"]), pq_signature=x(s["pq_signature"]),
    )
    o = b["opk"]
    opk = OneTimePreKey(id=o["id"], priv=x(o["priv"]), pub=x(o["pub"]))

    bd = v["bundle"]
    bundle = PreKeyBundle(
        identity_key=x(bd["identity_key"]), identity_sign_key=x(bd["identity_sign_key"]),
        spk_id=bd["spk_id"], spk_public=x(bd["spk_public"]),
        spk_signature=x(bd["spk_signature"]),
        opk_id=bd["opk_id"], opk_public=x(bd["opk_public"]),
        pq_public=x(bd["pq_public"]), pq_signature=x(bd["pq_signature"]),
    )
    verify_bundle(bundle)

    im = v["initial_message"]
    msg = InitialMessage(
        ik_pub=x(im["ik_pub"]), ek_pub=x(im["ek_pub"]), spk_id=im["spk_id"],
        opk_id=im["opk_id"], header_bytes=x(im["header_bytes"]),
        ciphertext=x(im["ciphertext"]), pq_ct=x(im["pq_ct"]),
    )
    pt, _ = x3dh_receive(bob, spk, opk, msg, x(v["ad"]))
    assert pt.decode() == v["plaintext"]

    k = v["kdf"]
    sk = _kdf_x3dh([x(d) for d in k["dh_outputs"]], x(k["pq_ss"]), spk.pq_pub, msg.pq_ct)
    assert sk.hex() == k["expected_sk"]
