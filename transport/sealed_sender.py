"""
Shadow — Sealed Sender (Phase 3)

Hides metadata — who is messaging whom — from the relay.
The relay sees only the destination key, not the sender.

Design:
  Outer envelope (visible to relay):
    - recipient_key_hint: first 8 bytes of recipient IK DH pub, hex-encoded
      (enough for routing; not a full identifier)
    - sealed_blob: opaque bytes, ECIES-encrypted for the recipient

  Inside sealed_blob (decrypted only by recipient):
    - sender_certificate: sender's IK pub + signing pub + expiry + self-signature
    - ratchet_header: serialized Double Ratchet message header
    - ciphertext: Double Ratchet encrypted message body

Sender certificate:
  Short-lived credential that proves identity to the recipient only.
  The relay never sees it.

Hybrid post-quantum ECIES construction for sealed_blob (v2):
  1. Generate ephemeral X25519 key (eph_priv, eph_pub)
  2. ss_dh = DH(eph_priv, recipient_IK_dh_pub)
  3. (ss_pq, pq_ct) = ML-KEM-768.Encaps(recipient PQ signed prekey)
  4. enc_key = HKDF(ss_dh || ss_pq, salt=eph_pub || pq_ct,
                    info=b"ShadowSealedSender-PQ1")
  5. Encrypt with AES-256-GCM, AAD = header (magic..pq_ct)

Both secrets feed the KDF, so sender identity stays hidden unless BOTH X25519
and ML-KEM-768 are broken. The PQ key is the recipient's rotating signed
prekey, so the PQ half also has forward secrecy once that prekey is deleted.
Only v2 blobs are accepted (no classical fallback, so no downgrade).

Wire format (all big-endian lengths):
  sealed_blob = magic "SHSS\x02" (5) || eph_pub (32) || pq_spk_id (4)
                || pq_ct (1088) || nonce (12) || ciphertext+tag
  inner       = cert_len (4) || cert || hdr_len (4) || hdr || ct_len (4) || ct
"""

import os
import json
import time
import struct
from dataclasses import dataclass
from typing import Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey
)
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat, PrivateFormat, NoEncryption
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature

from core.ratchet import (
    RatchetState, Header,
    ratchet_encrypt, ratchet_decrypt,
)
from core.identity import DeviceIdentity, pq_encapsulate, pq_decapsulate, PQ_CT_LEN
from transport.nostr import (
    NostrEvent, build_event, decode_payload, LocalRelay,
    schnorr_keygen,
)


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

CERT_TTL_SECONDS   = 24 * 3600   # sender certificates valid for 24 hours
SEALED_SENDER_INFO = b"ShadowSealedSender-PQ1"
SEALED_MAGIC       = b"SHSS\x02"   # sealed blob format v2 (hybrid X25519 + ML-KEM-768)
_BLOB_HDR_LEN      = len(SEALED_MAGIC) + 32 + 4 + PQ_CT_LEN

# Allow small clock skew between sender/receiver when validating certificate
# expiry. Without this, normal NTP drift between devices can cause spurious
# rejection of just-issued certificates.
CERT_CLOCK_SKEW_SECONDS = 60


# --------------------------------------------------------------------------- #
# ECIES helpers
# --------------------------------------------------------------------------- #

def _derive_enc_key(ss_dh: bytes, ss_pq: bytes, eph_pub: bytes, pq_ct: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=eph_pub + pq_ct,
        info=SEALED_SENDER_INFO,
    ).derive(ss_dh + ss_pq)


def _ecies_encrypt(
    recipient_dh_pub: bytes,
    recipient_pq_pub: bytes,
    recipient_spk_id: int,
    plaintext: bytes,
) -> bytes:
    """
    Hybrid ECIES encrypt plaintext for recipient.
    Returns: magic || eph_pub (32) || pq_spk_id (4) || pq_ct (1088) || nonce (12) || ct+tag

    AAD is the whole header (magic..pq_ct), so swapping the ephemeral key, the
    KEM ciphertext or the prekey id is detected by GCM authentication.
    """
    eph_priv_obj = X25519PrivateKey.generate()
    eph_pub      = eph_priv_obj.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    ss_dh = eph_priv_obj.exchange(X25519PublicKey.from_public_bytes(recipient_dh_pub))
    ss_pq, pq_ct = pq_encapsulate(recipient_pq_pub)
    enc_key = _derive_enc_key(ss_dh, ss_pq, eph_pub, pq_ct)

    header = SEALED_MAGIC + eph_pub + struct.pack(">I", recipient_spk_id) + pq_ct
    nonce  = os.urandom(12)
    ct     = AESGCM(enc_key).encrypt(nonce, plaintext, header)
    return header + nonce + ct


def _ecies_decrypt(
    recipient_dh_priv: bytes,
    pq_keys: Mapping[int, bytes],
    blob: bytes,
) -> bytes:
    """
    Hybrid ECIES decrypt. ``pq_keys`` maps PQ signed-prekey id -> ML-KEM seed,
    so a blob addressed to a recently rotated (still retained) prekey decrypts.
    """
    if len(blob) < _BLOB_HDR_LEN + 12 + 16:   # header + nonce + GCM tag minimum
        raise ValueError("Sealed blob too short to be a valid hybrid ECIES envelope")
    if blob[:len(SEALED_MAGIC)] != SEALED_MAGIC:
        raise ValueError("Unsupported sealed blob version (hybrid v2 required)")

    o       = len(SEALED_MAGIC)
    eph_pub = blob[o:o+32];                         o += 32
    spk_id  = struct.unpack(">I", blob[o:o+4])[0];  o += 4
    pq_ct   = blob[o:o+PQ_CT_LEN];                  o += PQ_CT_LEN
    header  = blob[:o]
    nonce   = blob[o:o+12];                         o += 12
    ct      = blob[o:]

    pq_seed = pq_keys.get(spk_id)
    if pq_seed is None:
        raise ValueError(f"No post-quantum prekey with id {spk_id} (expired or unknown)")

    priv_obj = X25519PrivateKey.from_private_bytes(recipient_dh_priv)
    ss_dh    = priv_obj.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    ss_pq    = pq_decapsulate(pq_seed, pq_ct)
    enc_key  = _derive_enc_key(ss_dh, ss_pq, eph_pub, pq_ct)

    return AESGCM(enc_key).decrypt(nonce, ct, header)


# --------------------------------------------------------------------------- #
# Sender certificate
# --------------------------------------------------------------------------- #

@dataclass
class SenderCertificate:
    """
    Short-lived credential that authenticates the sender to the recipient.
    Never visible to the relay.
    """
    sender_ik_dh_pub:   bytes   # sender's X25519 IK DH public key (32 bytes)
    sender_sign_pub:    bytes   # sender's ed25519 signing public key (32 bytes)
    expires_at:         int     # unix timestamp

    # signature = ed25519_sign(ik_dh_pub || sign_pub || expires_at_bytes)
    signature:          bytes   # 64 bytes

    def serialize(self) -> bytes:
        body = (
            self.sender_ik_dh_pub
            + self.sender_sign_pub
            + struct.pack(">Q", self.expires_at)
        )
        return body + struct.pack(">I", len(self.signature)) + self.signature

    @classmethod
    def deserialize(cls, data: bytes) -> "SenderCertificate":
        # Fixed layout: ik_dh_pub(32) || sign_pub(32) || expires_at(8) || sig_len(4) || signature
        _HEADER_LEN = 32 + 32 + 8 + 4
        if len(data) < _HEADER_LEN:
            raise ValueError(
                f"SenderCertificate too short: {len(data)} bytes (need >={_HEADER_LEN})"
            )
        ik_dh_pub  = data[:32]
        sign_pub   = data[32:64]
        expires_at = struct.unpack(">Q", data[64:72])[0]
        sig_len    = struct.unpack(">I", data[72:76])[0]
        if sig_len > len(data) - _HEADER_LEN:
            raise ValueError(
                f"SenderCertificate sig_len {sig_len} exceeds remaining "
                f"buffer {len(data) - _HEADER_LEN}"
            )
        signature  = data[76:76+sig_len]
        return cls(
            sender_ik_dh_pub=ik_dh_pub,
            sender_sign_pub=sign_pub,
            expires_at=expires_at,
            signature=signature,
        )

    def verify(self) -> None:
        """
        Verify the certificate's self-signature.
        Raises InvalidSignature or ValueError on failure.
        """
        if int(time.time()) - CERT_CLOCK_SKEW_SECONDS > self.expires_at:
            raise ValueError("Sender certificate has expired")
        body = (
            self.sender_ik_dh_pub
            + self.sender_sign_pub
            + struct.pack(">Q", self.expires_at)
        )
        pub = Ed25519PublicKey.from_public_bytes(self.sender_sign_pub)
        pub.verify(self.signature, body)   # raises InvalidSignature on bad sig


def issue_certificate(identity: DeviceIdentity, ttl: int = CERT_TTL_SECONDS) -> SenderCertificate:
    """Issue a fresh sender certificate signed by the device identity."""
    expires_at = int(time.time()) + ttl
    body = (
        identity.ik_dh_pub
        + identity.ik_sign_pub
        + struct.pack(">Q", expires_at)
    )
    signature = identity.sign(body)
    return SenderCertificate(
        sender_ik_dh_pub=identity.ik_dh_pub,
        sender_sign_pub=identity.ik_sign_pub,
        expires_at=expires_at,
        signature=signature,
    )


# --------------------------------------------------------------------------- #
# Inner payload (inside sealed_blob)
# --------------------------------------------------------------------------- #

def _pack_inner(cert: SenderCertificate, header: Header, ciphertext: bytes) -> bytes:
    cert_bytes = cert.serialize()
    hdr_bytes  = header.serialize()
    return (
        struct.pack(">I", len(cert_bytes)) + cert_bytes
        + struct.pack(">I", len(hdr_bytes)) + hdr_bytes
        + struct.pack(">I", len(ciphertext)) + ciphertext
    )


def _unpack_inner(data: bytes) -> tuple[SenderCertificate, Header, bytes]:
    _MIN_INNER = 4 + 76 + 4 + 40 + 4 + 0   # cert_len_field + min_cert + hdr_len_field + hdr + ct_len_field
    if len(data) < _MIN_INNER:
        raise ValueError(f"Inner payload too short: {len(data)} bytes")

    offset = 0

    # Sender certificate
    if offset + 4 > len(data):
        raise ValueError("Truncated inner payload: missing cert_len")
    cert_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
    if cert_len > len(data) - offset:
        raise ValueError(f"cert_len {cert_len} exceeds remaining buffer {len(data) - offset}")
    cert = SenderCertificate.deserialize(data[offset:offset+cert_len]); offset += cert_len

    # Ratchet header
    if offset + 4 > len(data):
        raise ValueError("Truncated inner payload: missing hdr_len")
    hdr_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
    if hdr_len > len(data) - offset:
        raise ValueError(f"hdr_len {hdr_len} exceeds remaining buffer {len(data) - offset}")
    hdr = Header.deserialize(data[offset:offset+hdr_len]); offset += hdr_len

    # Ciphertext
    if offset + 4 > len(data):
        raise ValueError("Truncated inner payload: missing ct_len")
    ct_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
    if ct_len > len(data) - offset:
        raise ValueError(f"ct_len {ct_len} exceeds remaining buffer {len(data) - offset}")
    ct = data[offset:offset+ct_len]

    return cert, hdr, ct


# --------------------------------------------------------------------------- #
# Outer envelope
# --------------------------------------------------------------------------- #

@dataclass
class SealedEnvelope:
    """
    The full sealed sender envelope.
    Only recipient_key_hint is visible to the relay.
    sealed_blob is opaque.
    """
    recipient_key_hint: str    # hex of first 8 bytes of recipient IK DH pub
    sealed_blob: bytes         # ECIES-encrypted inner payload

    def serialize(self) -> bytes:
        hint_bytes = bytes.fromhex(self.recipient_key_hint)
        return (
            struct.pack(">I", len(hint_bytes)) + hint_bytes
            + struct.pack(">I", len(self.sealed_blob)) + self.sealed_blob
        )

    @classmethod
    def deserialize(cls, data: bytes) -> "SealedEnvelope":
        # Minimum: hint_len(4) + hint(>=0) + blob_len(4) + blob(>=0)
        if len(data) < 8:
            raise ValueError(f"SealedEnvelope too short: {len(data)} bytes (need >=8)")
        offset  = 0
        hint_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        if hint_len > len(data) - offset:
            raise ValueError(
                f"SealedEnvelope hint_len {hint_len} exceeds remaining "
                f"buffer {len(data) - offset}"
            )
        hint     = data[offset:offset+hint_len].hex();             offset += hint_len
        if offset + 4 > len(data):
            raise ValueError("Truncated SealedEnvelope: missing blob_len")
        blob_len = struct.unpack(">I", data[offset:offset+4])[0]; offset += 4
        if blob_len > len(data) - offset:
            raise ValueError(
                f"SealedEnvelope blob_len {blob_len} exceeds remaining "
                f"buffer {len(data) - offset}"
            )
        blob     = data[offset:offset+blob_len]
        return cls(recipient_key_hint=hint, sealed_blob=blob)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def seal_message(
    sender:          DeviceIdentity,
    recipient_ik_pub: bytes,
    ratchet_state:   RatchetState,
    plaintext:       bytes,
    AD:              bytes,
    *,
    recipient_pq_pub: bytes,
    recipient_spk_id: int,
) -> SealedEnvelope:
    """
    Encrypt a message using the Double Ratchet, then wrap it in a sealed sender
    envelope so the transport layer (relay) cannot determine the sender.

    ``recipient_pq_pub`` / ``recipient_spk_id`` are the recipient's ML-KEM-768
    signed-prekey encapsulation key and its id (from a verified PreKeyBundle).

    Returns a SealedEnvelope ready to be published over Nostr (or any transport).
    """
    cert   = issue_certificate(sender)
    header, ciphertext = ratchet_encrypt(ratchet_state, plaintext, AD)
    inner  = _pack_inner(cert, header, ciphertext)
    blob   = _ecies_encrypt(recipient_ik_pub, recipient_pq_pub, recipient_spk_id, inner)
    hint   = recipient_ik_pub[:8].hex()
    return SealedEnvelope(recipient_key_hint=hint, sealed_blob=blob)


def unseal_message(
    recipient:       DeviceIdentity,
    ratchet_state:   RatchetState,
    envelope:        SealedEnvelope,
    AD:              bytes,
    *,
    pq_keys:         Mapping[int, bytes],
) -> tuple[bytes, SenderCertificate]:
    """
    Decrypt a sealed sender envelope.

    ``pq_keys`` maps each retained PQ signed-prekey id to its ML-KEM seed.

    1. Hybrid-ECIES-decrypt the sealed_blob with the recipient's IK DH private
       key and the matching ML-KEM prekey.
    2. Extract and verify the sender certificate.
    3. Double Ratchet decrypt the message body.

    Returns (plaintext, sender_certificate).
    Raises on any authentication failure.
    """
    inner  = _ecies_decrypt(recipient.ik_dh_priv, pq_keys, envelope.sealed_blob)
    cert, header, ciphertext = _unpack_inner(inner)
    cert.verify()    # raises if expired or signature invalid
    plaintext = ratchet_decrypt(ratchet_state, header, ciphertext, AD)
    return plaintext, cert


# --------------------------------------------------------------------------- #
# Nostr integration helpers
# --------------------------------------------------------------------------- #

async def publish_sealed(
    relay,
    sender_nostr_priv: bytes,
    sender_nostr_pub:  bytes,
    recipient_nostr_pub: bytes,
    envelope: SealedEnvelope,
) -> None:
    """
    Publish a SealedEnvelope as a Nostr kind-14 event.
    The relay sees: sender Nostr pubkey, recipient Nostr pubkey, opaque payload.
    It does NOT see the Shadow identity keys.
    """
    event = build_event(
        priv=sender_nostr_priv,
        pub=sender_nostr_pub,
        recipient_pub=recipient_nostr_pub,
        payload=envelope.serialize(),
    )
    await relay.publish(event)


def parse_sealed_from_event(event: NostrEvent) -> SealedEnvelope:
    """Decode a SealedEnvelope from a Nostr event's content field."""
    raw = decode_payload(event.content)
    return SealedEnvelope.deserialize(raw)
