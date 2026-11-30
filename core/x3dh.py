"""
Shadow — X3DH (Extended Triple Diffie-Hellman) Handshake
Reference: https://signal.org/docs/specifications/x3dh/

Alice (sender) and Bob (receiver) establish a shared secret asynchronously.
Bob does not need to be online when Alice initiates.

Hybrid post-quantum variant (protocol v0.2, modelled on Signal's PQXDH):
  Bob's signed prekey also carries an ML-KEM-768 encapsulation key. Alice
  encapsulates to it and mixes the KEM shared secret into the same HKDF as the
  DH outputs, so SK stays secret unless BOTH X25519 and ML-KEM-768 are broken.
  This defends recorded traffic against a future quantum adversary
  ("harvest now, decrypt later"). Hybrid is mandatory by default; a bundle
  without a PQ key is rejected to prevent downgrade by a malicious prekey server.

Flow:
  Alice fetches Bob's PreKeyBundle from the server.
  Alice verifies Bob's SPK signature (and the PQ key signature).
  Alice computes 3–4 DH outputs + one ML-KEM encapsulation and derives SK.
  Alice initialises her Double Ratchet state and encrypts an initial message.
  Bob receives Alice's initial message, recomputes SK, initialises his ratchet,
  and decrypts.
"""

import os
import json
import struct
import hashlib
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from .ratchet import (
    generate_dh, dh,
    ratchet_init_alice, ratchet_init_bob,
    ratchet_encrypt, ratchet_decrypt,
    Header, RatchetState,
)
from .identity import (
    DeviceIdentity, PreKeyBundle, SignedPreKey, OneTimePreKey, verify_bundle,
    pq_encapsulate, pq_decapsulate, PQ_CT_LEN,
)


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

# Signal spec §2.2 — 32 0xFF bytes prepended to DH concatenation
_X3DH_F    = b"\xff" * 32
_X3DH_INFO = b"ShadowX3DH"
_X3DH_SALT = b"\x00" * 32

# Hybrid (X25519 + ML-KEM-768) derivation uses a distinct label so a classical
# SK can never collide with a hybrid SK.
_X3DH_INFO_PQ = b"ShadowX3DH-PQ1"


# --------------------------------------------------------------------------- #
# KDF
# --------------------------------------------------------------------------- #

def _kdf_x3dh(
    dh_outputs: list[bytes],
    pq_ss: Optional[bytes] = None,
    pq_pub: Optional[bytes] = None,
    pq_ct: Optional[bytes] = None,
) -> bytes:
    """
    Classical:  KDF(F || DH1 || DH2 || DH3 [|| DH4])                    -> SK
    Hybrid:     KDF(F || DH1 || DH2 || DH3 [|| DH4] || SS_pq)           -> SK
                with info = "ShadowX3DH-PQ1" || SHA256(pq_pub) || SHA256(pq_ct)

    HKDF-SHA256, zero salt. Binding the KEM public key and ciphertext into
    `info` ties SK to the exact PQ key and encapsulation used.
    """
    ikm = _X3DH_F + b"".join(dh_outputs)
    if pq_ss is None:
        info = _X3DH_INFO
    else:
        if pq_pub is None or pq_ct is None:
            raise ValueError("hybrid KDF needs pq_pub and pq_ct")
        ikm += pq_ss
        info = (
            _X3DH_INFO_PQ
            + hashlib.sha256(pq_pub).digest()
            + hashlib.sha256(pq_ct).digest()
        )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_X3DH_SALT,
        info=info,
    ).derive(ikm)


# --------------------------------------------------------------------------- #
# Wire format for Alice's initial message
# --------------------------------------------------------------------------- #

@dataclass
class InitialMessage:
    """
    Alice's initial message to Bob.
    Sent over the transport layer; Bob uses this to reconstruct SK.
    """
    ik_pub:       bytes          # Alice's IK DH public key (32 bytes)
    ek_pub:       bytes          # Alice's ephemeral key public (32 bytes)
    spk_id:       int            # which SPK Bob should use
    opk_id:       Optional[int]  # which OPK was used, or None
    header_bytes: bytes          # serialized Double Ratchet header (40 bytes)
    ciphertext:   bytes          # AES-GCM encrypted initial message
    pq_ct:        bytes = b""    # ML-KEM-768 ciphertext (1088 bytes); empty = classical

    def serialize(self) -> bytes:
        """Compact binary serialization for transport."""
        opk_id_bytes = struct.pack(">I", self.opk_id if self.opk_id is not None else 0xFFFFFFFF)
        has_opk = b"\x01" if self.opk_id is not None else b"\x00"
        hdr_len = struct.pack(">I", len(self.header_bytes))
        ct_len  = struct.pack(">I", len(self.ciphertext))
        return (
            self.ik_pub
            + self.ek_pub
            + struct.pack(">I", self.spk_id)
            + has_opk
            + opk_id_bytes
            + struct.pack(">I", len(self.pq_ct)) + self.pq_ct
            + hdr_len
            + self.header_bytes
            + ct_len
            + self.ciphertext
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "InitialMessage":
        # Minimum: ik_pub(32) + ek_pub(32) + spk_id(4) + has_opk(1) + opk_id(4)
        #        + pq_len(4) + pq_ct(≥0) + hdr_len(4) + hdr(≥0) + ct_len(4) + ct(≥0)
        #        = 85 bytes
        _MIN_LEN = 32 + 32 + 4 + 1 + 4 + 4 + 4 + 4
        if len(data) < _MIN_LEN:
            raise ValueError(f"InitialMessage too short: {len(data)} bytes (need ≥{_MIN_LEN})")

        offset = 0
        ik_pub       = data[offset:offset+32];  offset += 32
        ek_pub       = data[offset:offset+32];  offset += 32
        spk_id       = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        has_opk      = data[offset:offset+1] == b"\x01";              offset += 1
        opk_id_raw   = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        opk_id       = opk_id_raw if has_opk else None

        pq_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        if pq_len not in (0, PQ_CT_LEN):
            raise ValueError(f"InitialMessage pq_ct length {pq_len} invalid (expected 0 or {PQ_CT_LEN})")
        if pq_len > len(data) - offset:
            raise ValueError(f"pq_len {pq_len} exceeds remaining buffer {len(data) - offset}")
        pq_ct = data[offset:offset+pq_len]; offset += pq_len

        if offset + 4 > len(data):
            raise ValueError("Truncated InitialMessage: missing hdr_len")
        hdr_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        if hdr_len > len(data) - offset:
            raise ValueError(f"hdr_len {hdr_len} exceeds remaining buffer {len(data) - offset}")
        header_bytes = data[offset:offset+hdr_len]; offset += hdr_len

        if offset + 4 > len(data):
            raise ValueError("Truncated InitialMessage: missing ct_len")
        ct_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        if ct_len > len(data) - offset:
            raise ValueError(f"ct_len {ct_len} exceeds remaining buffer {len(data) - offset}")
        ciphertext = data[offset:offset+ct_len]

        return cls(
            ik_pub=ik_pub,
            ek_pub=ek_pub,
            spk_id=spk_id,
            opk_id=opk_id,
            header_bytes=header_bytes,
            ciphertext=ciphertext,
            pq_ct=pq_ct,
        )

    def to_json(self) -> str:
        return json.dumps({
            "ik_pub":       self.ik_pub.hex(),
            "ek_pub":       self.ek_pub.hex(),
            "spk_id":       self.spk_id,
            "opk_id":       self.opk_id,
            "header_bytes": self.header_bytes.hex(),
            "ciphertext":   self.ciphertext.hex(),
            "pq_ct":        self.pq_ct.hex(),
        })

    @classmethod
    def from_json(cls, s: str) -> "InitialMessage":
        d = json.loads(s)
        return cls(
            ik_pub=bytes.fromhex(d["ik_pub"]),
            ek_pub=bytes.fromhex(d["ek_pub"]),
            spk_id=d["spk_id"],
            opk_id=d["opk_id"],
            header_bytes=bytes.fromhex(d["header_bytes"]),
            ciphertext=bytes.fromhex(d["ciphertext"]),
            pq_ct=bytes.fromhex(d.get("pq_ct", "")),
        )


# --------------------------------------------------------------------------- #
# X3DH sender (Alice)
# --------------------------------------------------------------------------- #

def x3dh_send(
    alice: DeviceIdentity,
    bob_bundle: PreKeyBundle,
    plaintext: bytes,
    AD: bytes,
    allow_classical: bool = False,
) -> tuple[InitialMessage, RatchetState]:
    """
    Alice initiates X3DH with Bob.

    1. Verify Bob's SPK signature and PQ key signature.
    2. Generate ephemeral key EK_A.
    3. Compute DH1..DH4, encapsulate to Bob's ML-KEM-768 key, derive SK.
    4. Initialise Double Ratchet and encrypt the initial plaintext.

    ``allow_classical=True`` permits a bundle with no PQ key (legacy peers).
    It is off by default so a prekey server cannot downgrade the handshake.

    Returns (InitialMessage, alice_ratchet_state).
    The caller keeps alice_ratchet_state for all subsequent messages.
    """
    # Step 1 — verify SPK signature (raises InvalidSignature on failure)
    verify_bundle(bob_bundle, require_pq=not allow_classical)

    # Step 2 — ephemeral key
    ek_priv, ek_pub = generate_dh()

    # Step 3 — DH outputs
    dh1 = dh(alice.ik_dh_priv, bob_bundle.spk_public)   # DH(IK_A, SPK_B)
    dh2 = dh(ek_priv, bob_bundle.identity_key)           # DH(EK_A, IK_B)
    dh3 = dh(ek_priv, bob_bundle.spk_public)             # DH(EK_A, SPK_B)
    dh_outputs = [dh1, dh2, dh3]

    if bob_bundle.opk_public is not None:
        dh4 = dh(ek_priv, bob_bundle.opk_public)         # DH(EK_A, OPK_B)
        dh_outputs.append(dh4)

    if bob_bundle.pq_public is not None:
        pq_ss, pq_ct = pq_encapsulate(bob_bundle.pq_public)
        SK = _kdf_x3dh(dh_outputs, pq_ss, bob_bundle.pq_public, pq_ct)
    else:
        pq_ct = b""
        SK = _kdf_x3dh(dh_outputs)

    # Step 4 — initialise ratchet and encrypt
    alice_state = ratchet_init_alice(SK, bob_bundle.spk_public)
    header, ct  = ratchet_encrypt(alice_state, plaintext, AD)

    return InitialMessage(
        ik_pub=alice.ik_dh_pub,
        ek_pub=ek_pub,
        spk_id=bob_bundle.spk_id,
        opk_id=bob_bundle.opk_id,
        header_bytes=header.serialize(),
        ciphertext=ct,
        pq_ct=pq_ct,
    ), alice_state


# --------------------------------------------------------------------------- #
# X3DH receiver (Bob)
# --------------------------------------------------------------------------- #

def x3dh_receive(
    bob: DeviceIdentity,
    spk: SignedPreKey,
    opk: Optional[OneTimePreKey],
    msg: InitialMessage,
    AD: bytes,
    allow_classical: bool = False,
) -> tuple[bytes, RatchetState]:
    """
    Bob receives Alice's initial message and decrypts it.

    Bob looks up the SPK and OPK (if any) by ID from his own key store,
    recomputes the same DH outputs as Alice, derives SK, initialises his
    Double Ratchet, and decrypts.

    A hybrid initial message is decapsulated with the SPK's ML-KEM key. A
    message with no PQ ciphertext is rejected unless ``allow_classical`` is set
    (an attacker must not be able to strip the PQ component).

    Returns (plaintext, bob_ratchet_state).
    The OPK should be deleted from Bob's store after this call.
    """
    if not msg.pq_ct and not allow_classical:
        raise ValueError("classical-only InitialMessage rejected (post-quantum required)")
    if msg.pq_ct and not spk.pq_priv:
        raise ValueError("InitialMessage carries a PQ ciphertext but the SPK has no PQ key")

    # DH outputs — same combination, reversed roles
    dh1 = dh(spk.priv, msg.ik_pub)         # DH(SPK_B, IK_A)
    dh2 = dh(bob.ik_dh_priv, msg.ek_pub)   # DH(IK_B, EK_A)
    dh3 = dh(spk.priv, msg.ek_pub)         # DH(SPK_B, EK_A)
    dh_outputs = [dh1, dh2, dh3]

    if opk is not None:
        dh4 = dh(opk.priv, msg.ek_pub)     # DH(OPK_B, EK_A)
        dh_outputs.append(dh4)

    if msg.pq_ct:
        pq_ss = pq_decapsulate(spk.pq_priv, msg.pq_ct)
        SK = _kdf_x3dh(dh_outputs, pq_ss, spk.pq_pub, msg.pq_ct)
    else:
        SK = _kdf_x3dh(dh_outputs)

    # Bob initialises with SPK as his current ratchet DH pair
    bob_state = ratchet_init_bob(SK, (spk.priv, spk.pub))
    header     = Header.deserialize(msg.header_bytes)
    plaintext  = ratchet_decrypt(bob_state, header, msg.ciphertext, AD)

    return plaintext, bob_state
