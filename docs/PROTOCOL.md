# Shadow Protocol Specification

**Version:** 0.2 (Research Draft) — hybrid post-quantum key agreement
**Date:** 2026-11-30
**Status:** Pre-audit. Suitable for cryptographic review.

---

## Table of Contents

1. [Overview and Design Goals](#1-overview-and-design-goals)
2. [Cryptographic Primitives](#2-cryptographic-primitives)
3. [Key Types and Identity Model](#3-key-types-and-identity-model)
4. [X3DH: Initial Key Agreement](#4-x3dh-initial-key-agreement) (incl. 4.6 hybrid post-quantum)
5. [Double Ratchet: Session Encryption](#5-double-ratchet-session-encryption)
6. [Sealed Sender](#6-sealed-sender) (incl. 6.7 prekey bundle events, 6.8 message framing)
7. [Message Wire Formats](#7-message-wire-formats)
8. [Key Rotation Policies](#8-key-rotation-policies)
9. [Session Initialization and Teardown](#9-session-initialization-and-teardown)
10. [Out-of-Order Delivery](#10-out-of-order-delivery)
11. [Forward Secrecy and Break-in Recovery](#11-forward-secrecy-and-break-in-recovery)
12. [References](#12-references)

---

## 1. Overview and Design Goals

Shadow is an end-to-end encrypted messaging protocol designed around three non-negotiable properties:

1. **No phone number required.** Identity is a device-generated keypair. There is no registration step, no KYC-linked identifier, and no centrally-issued account handle. A user's cryptographic identity is the 32-byte compressed public key of their identity keypair.

2. **End-to-end encryption with forward secrecy and break-in recovery.** Every message is encrypted with a unique per-message key derived from two ratchets running in parallel. Compromise of current key material does not reveal past messages (forward secrecy) and does not permanently compromise future messages (break-in recovery).

3. **Metadata reduction via sealed sender.** The relay layer learns the destination of a message (as a routing hint) but cannot determine the sender. Sender identity is encrypted inside the message envelope and is verifiable only by the recipient.

**Secondary design goals:**

- Minimal dependencies. Each cryptographic layer uses one well-specified primitive. No custom constructions.
- Auditability. A cryptographer familiar with the Signal specifications should be able to audit the full implementation in a single session.
- Transport-agnostic. The protocol layer is decoupled from the relay. The default transport is Nostr (kind-14 encrypted DMs), but nothing in the protocol requires it.
- Language portability. A reference Python implementation (`core/`) and a production Rust port (`cli/src/crypto/`) exist with identical semantics. Test vectors are shared.

Shadow deliberately does not provide:

- Anonymity at the network layer (no onion routing in this version).
- Group messaging (out of scope for v0.1).
- Deniability beyond what the Double Ratchet naturally provides.
- Post-quantum *break-in recovery*. Initial key agreement and the sealed-sender layer are hybrid post-quantum (Section 4.6), but the per-message DH ratchet remains X25519-only, so recovery after a compromise relies on classical assumptions. See THREAT_MODEL 8.11.

**Version history.** v0.2 adds the ML-KEM-768 hybrid to X3DH and sealed sender. It is a **breaking wire-format change**: v0.1 `InitialMessage`s and sealed blobs are not accepted (no classical fallback by default; see Section 4.6.3). Existing ratchet sessions keep working; only new sessions and the outer envelope change.

---

## 2. Cryptographic Primitives

### 2.1 Summary Table

| Purpose | Primitive | Parameters | Justification |
|---|---|---|---|
| Diffie-Hellman | X25519 | 255-bit curve, 32-byte keys | Constant-time, cofactor-safe, fast; standard for Noise/Signal |
| Identity signatures | Ed25519 | RFC 8032, 32-byte keys, 64-byte sigs | Widely reviewed; deterministic signing prevents nonce reuse |
| Key derivation (root/chain) | HKDF-SHA256 | 64-byte output, split to 2x32 | NIST-approved; PRF security under standard assumptions |
| Post-quantum KEM | ML-KEM-768 (FIPS 203) | 1184-byte encapsulation key, 1088-byte ciphertext, 32-byte secret; private key stored as 64-byte seed | NIST-standardised lattice KEM; hybridised with X25519 so security holds if either is broken |
| Symmetric encryption | AES-256-GCM | 256-bit key, 96-bit random nonce, 128-bit tag | NIST FIPS 197 + SP 800-38D; hardware acceleration on all target platforms |
| Chain ratchet | HMAC-SHA256 | NIST FIPS 198-1 | PRF with key separation via distinct 1-byte input constants |
| Transport signatures | Schnorr/secp256k1 | BIP340, x-only pubkeys | Nostr compatibility; Nostr identity is separate from Shadow identity |

### 2.2 X25519

X25519 (RFC 7748) is used for all Diffie-Hellman operations. Keys are 32 raw bytes representing the u-coordinate of a point on Curve25519. The field prime is `2^255 - 19`.

**Justification:** X25519's design enforces constant-time scalar multiplication via clamping (bits 0, 1, 2, 255 of the scalar are forced). This prevents timing side-channels in software implementations without requiring platform-specific countermeasures. The cofactor-8 design means small-subgroup attacks are neutralized by the clamping. All-zero output is checked and rejected at the library level in both the Python (`cryptography`) and Rust (`x25519-dalek`) implementations.

**Key representation:** Private keys are stored as 32 raw bytes. Public keys are stored as 32-byte little-endian u-coordinates (the standard X25519 encoding). No point compression or decompression is required.

### 2.3 Ed25519

Ed25519 (RFC 8032) is used exclusively for identity signing operations: signing the Signed Pre-Key public key, and self-signing sender certificates. Keys are 32 bytes (compressed Edwards y-coordinate). Signatures are 64 bytes.

**Justification:** Deterministic signature generation (the nonce is derived from the private key and message via a hash) eliminates the class of vulnerabilities caused by weak RNG at signing time (the ECDSA/Sony PlayStation failure mode). Ed25519 verification is constant-time in both reference implementations used.

**Domain separation:** Ed25519 is used only for authentication (SPK signature, sender certificate). It is never used for key agreement. The identity keypair has two independent sub-keys: `ik_dh` (X25519, for DH) and `ik_sign` (Ed25519, for signing). These are distinct keys generated independently, not derived from each other.

### 2.4 HKDF-SHA256

HKDF (RFC 5869) with SHA-256 is used for all key derivation that takes Diffie-Hellman output as input.

**KDF_RK construction (Double Ratchet root key step):**

```
KDF_RK(rk, dh_out) -> (new_rk, ck)

HKDF-Extract:  PRK = HMAC-SHA256(salt=rk, ikm=dh_out)
HKDF-Expand:   OKM = HKDF-Expand(PRK, info=b"ShadowRootKey", length=64)
new_rk = OKM[0:32]
ck     = OKM[32:64]
```

The root key serves as the HKDF salt, binding the new root key and chain key cryptographically to all prior DH ratchet steps.

**KDF_X3DH construction (initial key agreement):**

```
KDF_X3DH(DH1, DH2, DH3[, DH4]) -> SK

IKM = b"\xff" * 32 || DH1 || DH2 || DH3 [|| DH4]
PRK = HMAC-SHA256(salt=b"\x00" * 32, ikm=IKM)
SK  = HKDF-Expand(PRK, info=b"ShadowX3DH", length=32)
```

The 32-byte `0xFF` prefix (F) is the Signal X3DH spec's domain-separation constant. It prevents any single DH output from being trivially recognizable as the full IKM.

### 2.5 AES-256-GCM

AES-256-GCM (NIST SP 800-38D) is the AEAD used for all message encryption.

**Parameters:**
- Key: 32 bytes (256 bits), derived from the message key ratchet.
- Nonce: 12 bytes (96 bits), generated from `os.urandom(12)` (Python) or `OsRng` (Rust) for each encryption. Nonces are not reused because each message uses a fresh message key; the random nonce provides additional security margin against state duplication bugs.
- Tag: 128 bits (GCM default). Verification failure causes immediate rejection of the ciphertext.
- Associated Data: The outer AD passed by the application, concatenated with a 4-byte big-endian length prefix and the serialized ratchet header. See Section 5.5.

**Justification:** AES-256-GCM provides authenticated encryption. The GCM tag covers both the ciphertext and the associated data, meaning any modification to the header or ciphertext is detected before decryption proceeds. AES-NI instructions are available on all x86-64 and ARMv8 target platforms, eliminating timing channels in the AES core.

### 2.6 HMAC-SHA256

HMAC-SHA256 (NIST FIPS 198-1) is used for the symmetric chain ratchet step only.

**KDF_CK construction:**

```
KDF_CK(ck) -> (new_ck, mk)

new_ck = HMAC-SHA256(key=ck, msg=b"\x01")
mk     = HMAC-SHA256(key=ck, msg=b"\x02")
```

The 1-byte input constants `0x01` and `0x02` provide domain separation between the next chain key and the message key derived from the same chain key. This matches the Signal Double Ratchet specification Section 2.2.

### 2.7 ML-KEM-768

ML-KEM-768 (FIPS 203, formerly Kyber-768) is a key-encapsulation mechanism designed to resist quantum attack. It is used **only in combination with X25519**, never alone: both shared secrets feed the same HKDF, so an attacker must break *both* to recover a key. This protects recorded traffic against "harvest now, decrypt later" by a future quantum computer, while a flaw found in the (younger) lattice scheme cannot weaken the classical guarantee.

* `Encaps(ek) -> (ss[32], ct[1088])`; `Decaps(dk, ct) -> ss[32]`. Decapsulation uses *implicit rejection*: a malformed or foreign ciphertext yields an unrelated secret rather than an error, so the failure surfaces as an AEAD authentication failure.
* The private key is stored as its 64-byte seed `(d || z)` and re-expanded on use. A seed produces byte-identical public keys in all three implementations (checked by the interop vector, Section 4.6.5).
* Implementations: Python `cryptography` (OpenSSL), Rust `ml-kem` (RustCrypto), TypeScript `@noble/post-quantum`. The Rust and TypeScript libraries have not been independently audited; see THREAT_MODEL 8.9.

---

## 3. Key Types and Identity Model

### 3.1 Device Identity

A Shadow identity is a pair of independent keypairs generated on device:

```
DeviceIdentity:
  ik_dh_priv   [32 bytes]  X25519 private key  -- DH operations in X3DH
  ik_dh_pub    [32 bytes]  X25519 public key   -- published in prekey bundle
  ik_sign_priv [32 bytes]  Ed25519 seed        -- signs SPK, sender certificates
  ik_sign_pub  [32 bytes]  Ed25519 verifying key -- published in prekey bundle
```

These keys are generated once and stored on-device. They are the user's persistent identity. The 32-byte `ik_dh_pub` is the canonical user identifier for routing purposes.

### 3.2 Signed Pre-Key (SPK)

A medium-term X25519 keypair, signed by the identity signing key, plus an ML-KEM-768 keypair that rotates with it. Rotated weekly (see Section 8).

```
SignedPreKey:
  id            uint32       monotonically increasing identifier
  priv_key      [32 bytes]   X25519 private key (never leaves device)
  pub_key       [32 bytes]   X25519 public key (published in bundle)
  signature     [64 bytes]   Ed25519 signature of pub_key by ik_sign_priv
  pq_priv       [64 bytes]   ML-KEM-768 seed (never leaves device)
  pq_pub        [1184 bytes] ML-KEM-768 encapsulation key (published in bundle)
  pq_signature  [64 bytes]   Ed25519 signature of ("ShadowPQSPKv1" || pub_key || pq_pub)
```

The classical signature covers exactly `pub_key` (32 bytes), unchanged from v0.1. The PQ signature covers a domain-separated body that includes **both** `pub_key` and `pq_pub`: it authenticates the KEM key *and* binds it to this specific X25519 SPK, so a PQ key/signature pair cannot be replayed under a different SPK, and an SPK signature cannot be mistaken for a PQ signature. Verifiers check both before using the bundle.

### 3.3 One-Time Pre-Keys (OPK)

Ephemeral X25519 keypairs. Each OPK is consumed exactly once. The server removes it from the pool on fetch, and Bob's device deletes the private key after the X3DH receive.

```
OneTimePreKey:
  id       uint32     identifier (scoped to a device)
  priv_key [32 bytes] X25519 private key (never leaves device)
  pub_key  [32 bytes] X25519 public key (published in bundle)
```

OPKs are unsigned. Their authenticity is protected indirectly: if an OPK were substituted by a malicious server, the attacker would still need to possess the corresponding private key to complete the DH operation, which they do not. DH4 would produce the wrong value, SK would be wrong, and initial message decryption would fail, revealing the substitution.

When the OPK pool is exhausted, X3DH falls back to a 3-DH construction (DH1, DH2, DH3 only). This is a security degradation (no OPK forward secrecy) but not a protocol failure. See Section 11.3.

### 3.4 PreKey Bundle

The public bundle published to the prekey server:

```
PreKeyBundle:
  identity_key      [32 bytes]           IK DH public key
  identity_sign_key [32 bytes]           IK signing public key
  spk_id            uint32               current SPK identifier
  spk_public        [32 bytes]           current SPK public key
  spk_signature     [64 bytes]           Ed25519(ik_sign_priv, spk_public)
  opk_id            uint32 or absent     OPK identifier, if one is attached
  opk_public        [32 bytes] or absent OPK public key
  pq_public         [1184 bytes]         ML-KEM-768 encapsulation key (hybrid; required by default)
  pq_signature      [64 bytes]           Ed25519(ik_sign_priv, "ShadowPQSPKv1" || spk_public || pq_public)
```

The server stores the bundle without an attached OPK and dynamically attaches one OPK from the device's pool on each fetch request, then removes that OPK from the pool.

---

## 4. X3DH: Initial Key Agreement

Shadow's X3DH implementation follows the Signal X3DH specification (Marlinspike and Perrin, 2016) with minor adaptations. The protocol establishes a shared secret `SK` between Alice (initiator) and Bob (responder) without requiring Bob to be online.

### 4.1 Roles and Prerequisites

- **Alice** wants to send a message to Bob.
- **Bob** has published a PreKeyBundle to a prekey server.
- **Prekey server** is an untrusted store. It can withhold, delay, or replay bundles, but cannot forge the SPK signature.

### 4.2 Alice's Send Flow

```
Input:
  alice         -- Alice's DeviceIdentity
  bob_bundle    -- Bob's PreKeyBundle (fetched and verified)
  plaintext     -- the initial message body
  AD            -- application-level associated data

Steps:

1. Verify signatures:
   Ed25519_verify(bob_bundle.identity_sign_key,
                  bob_bundle.spk_public,
                  bob_bundle.spk_signature)
   Ed25519_verify(bob_bundle.identity_sign_key,
                  "ShadowPQSPKv1" || bob_bundle.spk_public || bob_bundle.pq_public,
                  bob_bundle.pq_signature)
   Abort if either fails, or if pq_public is absent (see 4.6.3).

2. Generate ephemeral key:
   EK_A = X25519_generate()

3. Compute DH outputs:
   DH1 = X25519(alice.ik_dh_priv, bob_bundle.spk_public)   // auth: IK_A <-> SPK_B
   DH2 = X25519(EK_A.priv,        bob_bundle.identity_key)  // auth: EK_A <-> IK_B
   DH3 = X25519(EK_A.priv,        bob_bundle.spk_public)    // forward secrecy
   DH4 = X25519(EK_A.priv,        bob_bundle.opk_public)    // one-time forward secrecy
         (DH4 included only if bob_bundle.opk_public is present)

4. Encapsulate and derive shared secret (hybrid, Section 4.6):
   (SS_pq, pq_ct) = ML-KEM-768.Encaps(bob_bundle.pq_public)
   SK = KDF_X3DH_PQ(DH1, DH2, DH3[, DH4], SS_pq, pq_public, pq_ct)

5. Initialize Double Ratchet:
   alice_state = RatchetInitAlice(SK, bob_bundle.spk_public)

6. Encrypt initial message:
   (header, ct) = RatchetEncrypt(alice_state, plaintext, AD)

Output:
  InitialMessage {
    ik_pub:       alice.ik_dh_pub,
    ek_pub:       EK_A.pub,
    spk_id:       bob_bundle.spk_id,
    opk_id:       bob_bundle.opk_id (or absent),
    pq_ct:        pq_ct (1088 bytes),
    header_bytes: header.serialize(),
    ciphertext:   ct,
  }
  alice_state  (retained for subsequent messages)
```

**Security properties provided by DH1 through DH4:**

| DH | Sender key | Receiver key | Contribution |
|---|---|---|---|
| DH1 | IK_A (long-term) | SPK_B (medium-term) | Mutual authentication: proves Alice knows IK_A; SPK_B is signed by IK_B |
| DH2 | EK_A (ephemeral) | IK_B (long-term) | Proves Bob's identity participated; contributes freshness |
| DH3 | EK_A (ephemeral) | SPK_B (medium-term) | Ephemeral-to-medium-term forward secrecy |
| DH4 | EK_A (ephemeral) | OPK_B (one-time) | One-time forward secrecy; limits key reuse window |

### 4.3 Bob's Receive Flow

```
Input:
  bob       -- Bob's DeviceIdentity
  spk       -- Bob's SignedPreKey (looked up by msg.spk_id)
  opk       -- Bob's OneTimePreKey (looked up by msg.opk_id, or None)
  msg       -- InitialMessage received from Alice
  AD        -- application-level associated data (must match Alice's)

Steps:

1. Recompute DH outputs (same values, reversed key roles):
   DH1 = X25519(spk.priv,         msg.ik_pub)   // SPK_B <-> IK_A
   DH2 = X25519(bob.ik_dh_priv,   msg.ek_pub)   // IK_B  <-> EK_A
   DH3 = X25519(spk.priv,         msg.ek_pub)   // SPK_B <-> EK_A
   DH4 = X25519(opk.priv,         msg.ek_pub)   // OPK_B <-> EK_A (if opk != None)

2. Reject if msg.pq_ct is absent (unless classical is explicitly allowed, 4.6.3).
   Decapsulate and derive shared secret:
   SS_pq = ML-KEM-768.Decaps(spk.pq_priv, msg.pq_ct)
   SK = KDF_X3DH_PQ(DH1, DH2, DH3[, DH4], SS_pq, spk.pq_pub, msg.pq_ct)

3. Initialize Double Ratchet:
   bob_state = RatchetInitBob(SK, spk_pair=(spk.priv, spk.pub))

4. Decrypt initial message:
   header    = Header.deserialize(msg.header_bytes)
   plaintext = RatchetDecrypt(bob_state, header, msg.ciphertext, AD)

5. Delete OPK private key from local store.

Output:
  plaintext
  bob_state  (retained for subsequent messages)
```

### 4.4 KDF Construction Detail

```
F    = b"\xff" * 32       (32-byte constant, domain separator)
SALT = b"\x00" * 32       (32-byte zero salt)
INFO = b"ShadowX3DH"      (10-byte ASCII context label)

IKM  = F || DH1 || DH2 || DH3 [|| DH4]
     = 32 + 32 + 32 + 32 [+ 32] bytes = 128 or 160 bytes total

PRK  = HMAC-SHA256(key=SALT, msg=IKM)            (HKDF-Extract)
SK   = HMAC-SHA256(key=PRK, msg=INFO || 0x01)    (HKDF-Expand, L=32, first block)
```

The `F` prefix ensures the full IKM is unambiguously distinguishable from any single DH output or partial concatenation. The zero salt is used rather than a random salt because HKDF-Extract with a zero salt degrades gracefully to HMAC with a standard key; the domain separation comes from `F` and `INFO`.

### 4.5 Associated Data

The associated data `AD` passed to the initial ratchet encryption must include both parties' long-term identity keys. Recommended construction:

```
AD = alice.ik_dh_pub || bob.identity_key
```

This binds the AEAD to the identity of both parties, preventing key-substitution attacks against the initial message.

### 4.6 Hybrid Post-Quantum Key Agreement (X25519 + ML-KEM-768)

Modelled on Signal's PQXDH. X3DH as described above is unchanged except that Alice also encapsulates to Bob's ML-KEM-768 prekey and the KEM secret is mixed into the key derivation.

#### 4.6.1 Hybrid KDF

```
IKM  = F || DH1 || DH2 || DH3 [|| DH4] || SS_pq
INFO = b"ShadowX3DH-PQ1" || SHA256(pq_pub) || SHA256(pq_ct)
SALT = b"\x00" * 32

PRK  = HMAC-SHA256(key=SALT, msg=IKM)               (HKDF-Extract)
SK   = HKDF-Expand(PRK, INFO, L=32)
```

* `SS_pq` is appended after the DH outputs, so SK depends on every input.
* The distinct `INFO` label guarantees a hybrid SK can never equal a classical SK derived from the same DH outputs.
* Hashing the KEM public key and ciphertext into `INFO` binds SK to the exact PQ key and encapsulation used, so tampering with either changes SK and decryption fails.
* The classical KDF (Section 4.4) is unchanged and used only when classical mode is explicitly allowed.

#### 4.6.2 Security argument

SK is an HKDF output over both the DH outputs and `SS_pq`. Recovering SK requires recovering the X25519-derived DH values **and** `SS_pq`: an adversary with a quantum computer who can compute discrete logs but not break ML-KEM-768 still lacks `SS_pq`; one who breaks ML-KEM-768 but not X25519 still lacks the DH outputs. Because the root key of the Double Ratchet is initialised from SK, every later chain and message key inherits this protection (later DH ratchet steps only add entropy). This gives confidentiality against harvest-now-decrypt-later for the whole session. It does **not** give post-quantum break-in recovery (Section 1, THREAT_MODEL 8.11).

#### 4.6.3 Downgrade protection

A prekey server is untrusted and could strip the PQ key from a bundle to force a classical handshake. Therefore:

* Alice **rejects** a bundle with no `pq_public`/`pq_signature` unless the caller explicitly opts in (`allow_classical`).
* Bob **rejects** an `InitialMessage` with no `pq_ct` unless he explicitly opts in. An attacker who strips `pq_ct` from an in-flight hybrid message cannot succeed even where classical is allowed: Alice derived SK with `SS_pq`, so Bob's classical SK differs and AEAD verification fails.
* Classical mode exists only for migrating legacy peers and is off by default in all three implementations.

#### 4.6.4 Prekey handling

The ML-KEM key is a *signed* prekey that rotates with the X25519 SPK (Section 8.1) and is deleted with it after the grace period. There are no one-time PQ prekeys in this version, so a PQ key is reusable by multiple initiators during its rotation window (like Signal's "last-resort" key). Stores created before v0.2 are upgraded in place: the existing SPK keeps its id and X25519 key and gains a freshly generated, freshly signed ML-KEM key on next load (Rust CLI, mobile).

#### 4.6.5 Interoperability vector

`tests/vectors/pq_x3dh_v1.json` (generated by `tests/vectors/gen_pq_vectors.py`) contains Bob's keys, a bundle, and a real hybrid `InitialMessage` produced by the Python reference. The Python, Rust and TypeScript test suites each load it as Bob and must (1) verify the Ed25519 signatures including the PQ signed body, (2) derive the identical SK from the recorded DH outputs and KEM secret, (3) reproduce the same ML-KEM public key from the seed, and (4) decrypt the message.

---

## 5. Double Ratchet: Session Encryption

Shadow's Double Ratchet follows the Signal Double Ratchet specification (Marlinspike and Perrin, 2016). The ratchet provides per-message key derivation, forward secrecy, and break-in recovery.

### 5.1 State

```
RatchetState:
  DHs        (priv: [32], pub: [32])   own current ratchet DH keypair
  DHr        [32] or None              remote party's current ratchet public key
  RK         [32]                      root key
  CKs        [32] or None              sending chain key
  CKr        [32] or None              receiving chain key
  Ns         uint32                    sending message counter
  Nr         uint32                    receiving message counter
  PN         uint32                    previous chain message count
  MKSKIPPED  Map<(dh_pub, n), [32]>    skipped message keys, bounded by MAX_SKIP=1000
```

All byte arrays are 32 bytes. Counters are unsigned 32-bit integers.

### 5.2 Initialization

**Alice (initiator), called after X3DH with SK and bob_spk_pub:**

```
RatchetInitAlice(SK, bob_spk_pub):
  DHs = X25519_generate()
  (RK, CKs) = KDF_RK(SK, X25519(DHs.priv, bob_spk_pub))
  DHr = bob_spk_pub
  CKr = None
  Ns = Nr = PN = 0
  MKSKIPPED = {}
```

Alice immediately performs a DH ratchet step, deriving the first sending chain key. She is ready to send.

**Bob (responder), called after X3DH with SK and his SPK pair:**

```
RatchetInitBob(SK, spk_pair):
  DHs = spk_pair    (Bob's SPK becomes his initial ratchet key)
  DHr = None
  RK  = SK
  CKs = CKr = None
  Ns = Nr = PN = 0
  MKSKIPPED = {}
```

Bob does not perform any DH step yet. His first receiving chain key is derived when he receives Alice's first message header.

### 5.3 KDF Functions

**KDF_RK** (HKDF-SHA256, produces 64 bytes split into two 32-byte keys):

```
KDF_RK(rk, dh_out):
  OKM = HKDF-SHA256(salt=rk, ikm=dh_out, info=b"ShadowRootKey", length=64)
  return (OKM[0:32], OKM[32:64])     // (new_rk, ck)
```

**KDF_CK** (HMAC-SHA256 with 1-byte constants):

```
KDF_CK(ck):
  new_ck = HMAC-SHA256(key=ck, msg=b"\x01")
  mk     = HMAC-SHA256(key=ck, msg=b"\x02")
  return (new_ck, mk)
```

### 5.4 Encrypt Algorithm

```
RatchetEncrypt(state, plaintext, AD):
  (state.CKs, mk) = KDF_CK(state.CKs)
  header = Header(dh=state.DHs.pub, pn=state.PN, n=state.Ns)
  state.Ns += 1
  aad = concat_AD(AD, header)
  ct  = AES256GCM_Encrypt(key=mk, nonce=random(12), pt=plaintext, aad=aad)
  return (header, nonce || ct)
```

### 5.5 Associated Data Construction

The message key's AEAD associated data binds the ratchet header to the ciphertext, preventing header substitution:

```
concat_AD(AD, header):
  hdr_bytes = header.serialize()   // 40 bytes
  return AD || BE32(len(hdr_bytes)) || hdr_bytes
```

`BE32` is a 4-byte big-endian unsigned integer. The outer `AD` is application-supplied. The full result is passed as the `aad` parameter to AES-256-GCM.

### 5.6 Decrypt Algorithm

```
RatchetDecrypt(state, header, ciphertext, AD):

  // Step 1: Try skipped message keys
  key = (header.dh, header.n)
  if key in state.MKSKIPPED:
    mk = state.MKSKIPPED.pop(key)
    aad = concat_AD(AD, header)
    return AES256GCM_Decrypt(key=mk, ct=ciphertext, aad=aad)

  // Step 2: DH ratchet if sender key has changed
  if state.DHr is None or header.dh != state.DHr:
    SkipMessageKeys(state, until=header.pn)
    DHRatchet(state, header)

  // Step 3: Skip within current receiving chain
  SkipMessageKeys(state, until=header.n)

  // Step 4: Decrypt
  (state.CKr, mk) = KDF_CK(state.CKr)
  state.Nr += 1
  aad = concat_AD(AD, header)
  return AES256GCM_Decrypt(key=mk, ct=ciphertext, aad=aad)
```

### 5.7 DH Ratchet Step

```
DHRatchet(state, header):
  state.PN = state.Ns
  state.Ns = 0
  state.Nr = 0
  state.DHr = header.dh

  // Derive receiving chain key using current DHs
  (state.RK, state.CKr) = KDF_RK(state.RK, X25519(state.DHs.priv, state.DHr))

  // Generate new DH keypair and derive sending chain key
  state.DHs = X25519_generate()
  (state.RK, state.CKs) = KDF_RK(state.RK, X25519(state.DHs.priv, state.DHr))
```

Each DH ratchet step advances the root key twice: once to derive the receiving chain, once to derive the sending chain. Both advances use the same remote key (`header.dh`) but different local private keys (old vs. newly generated DHs).

### 5.8 Skipped Message Key Handling

```
SkipMessageKeys(state, until):
  if state.Nr + MAX_SKIP < until:
    raise TooManySkippedMessages
  while state.Nr < until and state.CKr is not None:
    (state.CKr, mk) = KDF_CK(state.CKr)
    state.MKSKIPPED[(state.DHr, state.Nr)] = mk
    state.Nr += 1
```

`MAX_SKIP = 1000`. This bounds the number of message keys stored simultaneously. If more than 1000 messages arrive out of order or are lost, the session raises an error and must be re-established.

The `MKSKIPPED` map is keyed by `(dh_pub_bytes, message_number)`. Keys are removed from the map when successfully used for decryption. There is no TTL on skipped keys in the current implementation; a future version should expire skipped keys after a configurable window.

### 5.9 Message Header Format

```
Header (40 bytes, big-endian):
  dh   [32 bytes]  sender's current ratchet public key (X25519)
  pn   [4 bytes]   uint32, number of messages in previous sending chain
  n    [4 bytes]   uint32, message number in current sending chain
```

The header is authenticated as part of the AEAD associated data (see Section 5.5). It is transmitted in plaintext within the sealed sender inner payload. Header encryption (Signal spec Section 3.8) is a planned future feature.

### 5.10 Security Properties Summary

| Property | Mechanism |
|---|---|
| Forward secrecy | Chain keys advanced via HMAC one-way function; old values overwritten |
| Break-in recovery | DH ratchet introduces fresh entropy on each reply |
| Message key independence | Each message uses a unique AES-256-GCM key |
| Header integrity | Header serialized into AEAD associated data |
| Out-of-order delivery | MKSKIPPED stores up to 1000 pre-derived message keys |

---

## 6. Sealed Sender

Sealed sender hides sender identity from the relay. The relay can route a message to its destination but cannot determine who sent it.

### 6.1 Design

The sealed sender envelope has two layers:

```
Outer envelope (visible to relay):
  recipient_key_hint    8 bytes hex (first 8 bytes of recipient IK DH pub)
  sealed_blob           opaque bytes (hybrid X25519 + ML-KEM-768 ECIES, described below)

Inner payload (inside sealed_blob, visible only to recipient):
  sender_certificate    authenticates the sender to the recipient
  ratchet_header        the Double Ratchet message header
  ciphertext            the Double Ratchet encrypted message body
```

The `recipient_key_hint` is a 64-bit prefix of the recipient's IK DH public key, sufficient for relay routing. The sender's identity does not appear anywhere outside the `sealed_blob`.

### 6.2 Sender Certificate

A short-lived credential that authenticates the sender to the recipient only. Never visible to the relay.

```
SenderCertificate:
  sender_ik_dh_pub   [32 bytes]  sender's X25519 IK DH public key
  sender_sign_pub    [32 bytes]  sender's Ed25519 signing public key
  expires_at         [8 bytes]   uint64 big-endian Unix timestamp (seconds)
  sig_len            [4 bytes]   uint32 big-endian, always 64
  signature          [64 bytes]  Ed25519 signature (see below)

Signed body = sender_ik_dh_pub || sender_sign_pub || expires_at
Signature   = Ed25519_sign(sender.ik_sign_priv, signed_body)
```

Certificate TTL is 24 hours (`CERT_TTL_SECONDS = 86400`). The recipient verifies:
1. The current time is before `expires_at`.
2. The Ed25519 signature over the signed body is valid under `sender_sign_pub`.

### 6.3 Hybrid ECIES Encryption of the Sealed Blob (v2)

The sealed blob is encrypted to the recipient with **both** their identity DH key (X25519) and their current PQ signed prekey (ML-KEM-768). Both secrets feed the KDF, so the sender's identity stays hidden unless both are broken. Only this v2 format is accepted; there is no classical fallback (a downgrade would expose sender identity to harvest-now-decrypt-later).

```
HybridECIES_Encrypt(recipient_ik_dh_pub, recipient_pq_pub, recipient_spk_id, plaintext):

  1. EPH = X25519_generate()
  2. ss_dh = X25519(EPH.priv, recipient_ik_dh_pub)
  3. (ss_pq, pq_ct) = ML-KEM-768.Encaps(recipient_pq_pub)
  4. enc_key = HKDF-SHA256(
         salt = EPH.pub || pq_ct,
         ikm  = ss_dh || ss_pq,
         info = b"ShadowSealedSender-PQ1",
         length = 32
     )
  5. header = b"SHSS\x02" || EPH.pub (32) || BE32(recipient_spk_id) || pq_ct (1088)
  6. nonce  = random(12)
  7. ct     = AES256GCM_Encrypt(key=enc_key, nonce=nonce, pt=plaintext, aad=header)

  Output: header || nonce (12) || ct || tag (16)
```

```
HybridECIES_Decrypt(recipient_ik_dh_priv, pq_keys, blob):

  require blob[0:5] == b"SHSS\x02"            (otherwise reject: unsupported version)
  EPH_pub = blob[5:37];  spk_id = BE32(blob[37:41]);  pq_ct = blob[41:1129]
  header  = blob[0:1129];  nonce = blob[1129:1141];  ct = blob[1141:]

  pq_seed = pq_keys[spk_id]                    (reject if that prekey is unknown/deleted)
  ss_dh   = X25519(recipient_ik_dh_priv, EPH_pub)
  ss_pq   = ML-KEM-768.Decaps(pq_seed, pq_ct)
  enc_key = HKDF-SHA256(salt=EPH_pub || pq_ct, ikm=ss_dh || ss_pq,
                        info=b"ShadowSealedSender-PQ1", length=32)
  return AES256GCM_Decrypt(key=enc_key, nonce=nonce, ct=ct, aad=header)
```

* The whole header (version, ephemeral key, prekey id, KEM ciphertext) is the GCM associated data, so swapping any part of it is detected.
* `recipient_spk_id` lets the recipient select the matching PQ private key, so a blob addressed to a recently rotated prekey still decrypts during the grace period (Section 8.1). After that prekey is deleted the blob can no longer be opened, which gives the PQ half of this layer forward secrecy.
* The sender obtains `recipient_pq_pub` and `recipient_spk_id` from the recipient's verified prekey bundle (Section 4.2 step 1).
* **Size:** the KEM adds about 1.1 KB to every sealed blob (and 1184 + 64 bytes to each prekey bundle). Relays and clients must accept events of at least this size.

### 6.4 Inner Payload Serialization

```
inner = cert_len (4) || cert_bytes
     || hdr_len  (4) || hdr_bytes
     || ct_len   (4) || ct_bytes
```

All lengths are uint32 big-endian. `cert_bytes` is the serialized `SenderCertificate`. `hdr_bytes` is the serialized Double Ratchet header (40 bytes). `ct_bytes` is the AES-256-GCM ciphertext from the Double Ratchet encrypt step (nonce prepended).

### 6.5 Seal and Unseal Algorithms

**Seal (sender):**

```
SealMessage(sender, recipient_ik_pub, recipient_pq_pub, recipient_spk_id,
            ratchet_state, plaintext, AD):
  cert          = IssueCertificate(sender)
  (header, ct)  = RatchetEncrypt(ratchet_state, plaintext, AD)
  inner         = PackInner(cert, header, ct)
  sealed_blob   = HybridECIES_Encrypt(recipient_ik_pub, recipient_pq_pub,
                                      recipient_spk_id, inner)
  hint          = recipient_ik_pub[0:8].hex()
  return SealedEnvelope(recipient_key_hint=hint, sealed_blob=sealed_blob)
```

**Unseal (recipient):**

```
UnsealMessage(recipient, pq_keys, ratchet_state, envelope, AD):
  inner            = HybridECIES_Decrypt(recipient.ik_dh_priv, pq_keys, envelope.sealed_blob)
  (cert, hdr, ct)  = UnpackInner(inner)
  cert.verify()    // raises on expired or bad signature
  plaintext        = RatchetDecrypt(ratchet_state, hdr, ct, AD)
  return (plaintext, cert)
```

### 6.6 Nostr Transport Binding

Shadow messages are published as Nostr kind-14 events (NIP-17 sealed DMs). The sealed envelope is base64-encoded as the event `content` field.

```json
{
  "kind": 14,
  "pubkey": "<sender Nostr x-only secp256k1 pubkey hex>",
  "created_at": 1710000000,
  "tags": [["p", "<recipient Nostr x-only pubkey hex>"]],
  "content": "<base64(SealedEnvelope.serialize())>",
  "id": "<sha256 of canonical serialization>",
  "sig": "<BIP340 Schnorr signature>"
}
```

The Nostr keypair is entirely separate from the Shadow identity keypair. It is used only for Nostr relay-level event authentication (preventing event spoofing at the relay). A Nostr relay operator can observe the Nostr pubkeys of sender and recipient, but cannot link them to Shadow cryptographic identity keys.

### 6.7 Prekey Bundle Events (Nostr)

There is no prekey server. A user publishes their bundle as a **replaceable Nostr event** and a contact fetches it by author.

```
kind:    30078                      (NIP-78 application data; replaceable)
pubkey:  the publisher's Nostr key
tags:    [["d", "shadow-prekey-bundle-v1"]]
content: JSON
  {
    "v": 1,
    "identity_key":      hex(32),    // IK DH public
    "identity_sign_key": hex(32),    // IK Ed25519 public
    "spk_id":            uint32,
    "spk_public":        hex(32),
    "spk_signature":     hex(64),
    "pq_public":         hex(1184),  // ML-KEM-768 encapsulation key
    "pq_signature":      hex(64),    // over "ShadowPQSPKv1" || spk_public || pq_public
    "opks": [ {"id": uint32, "public": hex(32)}, ... ]   // one-time prekey pool, at most 200
  }
```

**Fetching.** The client queries `kinds=[30078]`, `authors=[contact_nostr_pub]`, `#d=[...]`, then *re-checks* every returned event: valid id and BIP340 signature, `pubkey == contact_nostr_pub`, correct kind and `d` tag, newest wins. It never relies on the relay's filtering.

**Authenticating the bundle.**
* The Nostr signature proves the bundle came from the holder of the contact's Nostr key; a relay can withhold or replay a bundle but cannot forge one.
* `identity_key` must equal the identity key the contact was added with. Otherwise the bundle is refused (a compromised or substituted Nostr key cannot change who the contact is).
* `identity_sign_key` is **pinned** the first time it is seen; a later bundle with a different signing key is refused until the user re-verifies the contact out of band.
* The SPK and PQ signatures are then verified as in Section 4.2.

**One-time prekeys on a serverless network.** Nostr cannot hand out each OPK exactly once. The bundle carries a pool; the sender picks one uniformly at random. The recipient removes an OPK when a handshake uses it, replenishes the pool when it falls below 5, and republishes the bundle. If two senders pick the same OPK the second handshake cannot be completed (the OPK is gone) and that sender must retry; an OPK is never reused, since reuse would only weaken the first-message forward secrecy it exists to provide.

**Staleness.** A relay may serve an *old* bundle. This is detected when the handshake fails: the old SPK private key has been deleted after the grace period (Section 8.1), so the recipient reports "unknown or expired signed prekey" and the sender retries after the recipient republishes.

### 6.8 Message Framing (Nostr kind 14)

The base64 `content` of a kind-14 event is a one-byte type followed by a body:

```
0x01  INITIAL   InitialMessage (Section 7.3): X3DH handshake + first message
0x02  MESSAGE   header (40 bytes, Section 7.1) || AEAD ciphertext (Section 7.2)
```

The event is signed with the sender's Nostr key. In this version **sealed sender is not applied to the CLI transport**: the relay sees the sender and recipient Nostr keys, and the sender's identity key inside an `INITIAL`. Session associated data is `"shadow-session-v1" || min(IK_A, IK_B) || max(IK_A, IK_B)`, identical on both sides.

**Receiving.** Everything from the relay is untrusted. An event is processed only if its id and signature verify and its author is a known contact. `INITIAL` events are handled before `MESSAGE` events, so a message is never examined before the session it depends on. An `INITIAL` must carry the identity key the contact was added with. Ratchet state is saved only after a successful decrypt: decrypting mutates the state even when it fails, so work happens on a copy, and forged or corrupted input cannot damage a session. Processed event ids are remembered (bounded) so re-fetched events are not re-processed; a replayed event is otherwise rejected because its message key is already spent.

**Sending.** The ratchet state is advanced and saved before publishing and rolled back if the relay does not acknowledge the event (`OK` true), so a failed send is simply retried and a message key is never used twice. A handshake whose first message could not be published leaves no session behind.

**Simultaneous initiation.** If both parties start a session before either reads the other's `INITIAL`, they converge deterministically: an `INITIAL` received while holding an established session is ignored; if instead we only initiated (no reply yet), the party with the **smaller identity key keeps its own session** and the other adopts the incoming one. The kept-session party still decrypts and displays the other side's first message, but anything the other party sent on its abandoned session after that first message cannot be decrypted. This is rare and reported to the user.

---

## 7. Message Wire Formats

All multi-byte integers are big-endian unless otherwise noted.

### 7.1 Double Ratchet Header (40 bytes)

```
Offset  Size    Field
     0    32    dh        sender's current ratchet public key (X25519)
    32     4    pn        uint32, messages sent in previous chain
    36     4    n         uint32, message number in current chain
Total: 40 bytes
```

### 7.2 AEAD Ciphertext (per message)

```
Offset  Size      Field
     0    12    nonce     random AES-GCM nonce
    12  var     ct+tag    AES-256-GCM ciphertext with appended 16-byte auth tag
Total: 12 + len(plaintext) + 16 bytes
```

### 7.3 X3DH Initial Message

```
Offset   Size     Field
     0     32     ik_pub        Alice's IK DH public key
    32     32     ek_pub        Alice's ephemeral public key
    64      4     spk_id        uint32, Bob's SPK identifier
    68      1     has_opk       0x01 if OPK used, 0x00 otherwise
    69      4     opk_id        uint32, Bob's OPK id (0xFFFFFFFF if none)
    73      4     pq_len        uint32, 1088 (hybrid) or 0 (classical, legacy only)
    77   p      pq_ct         ML-KEM-768 ciphertext (p = pq_len)
  77+p      4     hdr_len       uint32, length of header_bytes
  81+p   h      header_bytes  serialized ratchet header (normally 40 bytes)
81+p+h      4     ct_len        uint32, length of ciphertext
85+p+h  ct_len   ciphertext    AEAD ciphertext of initial message
Minimum total (hybrid): 85 + 1088 + 40 + 12 + 16 = 1241 bytes
v0.1 messages (no pq_len field) are not parseable by v0.2; see the version note in Section 1.
```

### 7.4 Sender Certificate (140 bytes fixed)

```
Offset  Size   Field
     0    32   sender_ik_dh_pub   X25519 public key
    32    32   sender_sign_pub    Ed25519 verifying key
    64     8   expires_at         uint64 Unix timestamp (seconds)
    72     4   sig_len            uint32, always 64
    76    64   signature          Ed25519 signature
Total: 140 bytes
```

### 7.5 Sealed Sender Inner Payload

```
Offset             Size      Field
              0      4       cert_len      uint32 (normally 140)
              4  cert_len    cert_bytes    serialized SenderCertificate
  4+cert_len         4       hdr_len       uint32 (normally 40)
  8+cert_len    hdr_len      hdr_bytes     serialized Header
  8+cert+hdr         4       ct_len        uint32
 12+cert+hdr   ct_len        ct_bytes      Double Ratchet ciphertext
```

### 7.6 Hybrid ECIES Sealed Blob (v2)

```
Offset  Size      Field
     0     5      magic       b"SHSS\x02" (format version 2)
     5    32      eph_pub     ephemeral X25519 public key
    37     4      pq_spk_id   uint32, id of the recipient's PQ signed prekey
    41  1088      pq_ct       ML-KEM-768 ciphertext
  1129    12      nonce       AES-GCM nonce
  1141  var       ct+tag      AES-256-GCM ciphertext of inner payload, tag appended
Total: 1141 + len(inner) + 16 bytes
AAD = bytes 0..1129 (everything before the nonce)
```

### 7.7 Sealed Envelope (outer, relay-visible)

```
Offset     Size      Field
        0      4     hint_len    uint32 (always 8)
        4      8     hint_bytes  first 8 bytes of recipient IK DH pub
       12      4     blob_len    uint32
       16  blob_len  sealed_blob ECIES-encrypted inner payload
Total: 16 + blob_len bytes
```

---

## 8. Key Rotation Policies

### 8.1 Signed Pre-Key (SPK)

**Rotation frequency:** Weekly (7 days, target interval).

**Procedure:**
1. Generate a new X25519 SPK keypair **and a new ML-KEM-768 keypair**.
2. Sign the new SPK public key with `ik_sign_priv`, and sign `"ShadowPQSPKv1" || spk_pub || pq_pub` (Section 3.2).
3. Publish the updated PreKeyBundle to the prekey server.
4. Retain the old SPK **and PQ** private keys for a 48-hour grace period to decrypt in-flight X3DH messages and sealed blobs addressed to them (sealed blobs select the key by `pq_spk_id`).
5. Delete the old SPK and PQ private keys after the grace period.

Frequent rotation limits the window during which a compromised SPK can be used to attack new sessions.

### 8.2 One-Time Pre-Keys (OPK)

**Replenishment trigger:** When the OPK pool on the server falls below a threshold (default: 10 keys), the device generates and publishes a new batch (default: 100 keys).

**Deletion:** The server deletes each OPK from its pool on fetch. The device deletes the OPK private key after X3DH receive completes. If deletion fails (e.g., process crash), the OPK must be deleted on next startup before accepting any new sessions.

**Exhaustion:** If no OPKs remain, X3DH proceeds without DH4. The Double Ratchet provides break-in recovery immediately after the first reply from Bob.

### 8.3 Ratchet DH Keys

The ratchet generates a new DH keypair on every DH ratchet step. Old private keys are deleted immediately. This is managed automatically by `DHRatchet` and requires no explicit application policy.

### 8.4 Identity Key (IK)

No automatic rotation. The identity key is the persistent identity. To change identity, the user must:
1. Generate a new `DeviceIdentity`.
2. Notify contacts out-of-band (re-establish sessions with the new key).
3. Destroy the old identity key material securely.

### 8.5 Sender Certificates

Sender certificates expire 24 hours after issuance. A new certificate is issued for each `SealMessage` call in the current implementation. Future versions may cache the certificate for its TTL.

---

## 9. Session Initialization and Teardown

### 9.1 Session Establishment

```
Preconditions:
  - Alice has fetched and verified Bob's PreKeyBundle.
  - Bob's SPK signature is valid.

Alice:
  1. (init_msg, alice_state) = x3dh_send(alice_identity, bob_bundle, initial_pt, AD)
  2. Store alice_state keyed by Bob's ik_dh_pub.
  3. Transmit init_msg via transport.

Bob:
  1. Receive InitialMessage.
  2. Look up spk by InitialMessage.spk_id.
  3. Look up opk by InitialMessage.opk_id (or None).
  4. (plaintext, bob_state) = x3dh_receive(bob_identity, spk, opk, init_msg, AD)
  5. Store bob_state keyed by Alice's ik_dh_pub (from InitialMessage.ik_pub).
  6. Delete OPK private key.
```

### 9.2 Ongoing Messaging

After session establishment, all subsequent messages use the Double Ratchet via Sealed Sender:

```
Sender:
  envelope = SealMessage(sender_identity, recipient_ik_pub,
                         ratchet_state, plaintext, AD)
  Transmit envelope via transport.

Recipient:
  (plaintext, cert) = UnsealMessage(recipient_identity,
                                    ratchet_state, envelope, AD)
  Verify cert.sender_ik_dh_pub == expected_sender_ik_pub.
```

### 9.3 Session Storage

The ratchet state must be persisted between messages. The CLI serializes state to JSON and stores it encrypted at `~/.shadow/sessions/<contact_ik_pub_hex>.enc`. All other local data (identity keys, OPK pool, Nostr key, contacts, message history) is stored the same way.

**At-rest encryption (CLI).**

```
KEK        = Argon2id(passphrase, salt[16], m=65536 KiB, t=3, p=4) -> 32 bytes
master     = 32 random bytes (OsRng)
keystore   = XChaCha20-Poly1305(KEK, nonce[24], master,
                                aad = "shadow-keystore-v1" || version || m || t || p || salt)
file blob  = "SHDWv1" || nonce[24] || XChaCha20-Poly1305(master, nonce, plaintext,
                                aad = "SHDWv1" || relative_path) || tag[16]
```

* The master key is wrapped, not derived, so the passphrase can change (`shadow key passwd`) without re-encrypting files.
* The 192-bit random nonce makes nonce collision negligible even though files are rewritten on every message.
* The relative path is authenticated, so a blob cannot be moved to a different file slot.
* KDF parameters in `keystore.json` are authenticated and bounded on load.
* Files are written atomically (temp + fsync + rename) with mode 0600; the directory is 0700. Secrets are zeroized after use.
* Stores from earlier versions (plaintext `.json`) are encrypted automatically on first unlock; the plaintext originals are overwritten then deleted (best effort; not guaranteed on SSD / copy-on-write filesystems).
* `SHADOW_PASSPHRASE` may supply the passphrase non-interactively. It is visible to same-user processes; prefer the prompt.

The mobile app relies on the platform secure store (Keychain / Keystore) and is unchanged.

### 9.4 Session Teardown

There is no explicit session teardown message in the current protocol. A session is considered closed when the ratchet state is deleted. To start a fresh session, Alice must perform a new X3DH with a fresh PreKeyBundle from Bob, deriving a different SK.

### 9.5 Duplicate Session Prevention

If Alice sends two X3DH InitialMessages (e.g., due to a retry), both carry different EK values and therefore derive different SK values, resulting in two independent ratchet sessions. Implementations should surface duplicate session establishment to the user for review.

---

## 10. Out-of-Order Delivery

### 10.1 Within-Chain Out-of-Order

If message N arrives before messages N-1, N-2, ..., the recipient calls `SkipMessageKeys(state, until=N)`, pre-deriving and storing the intermediate keys in `MKSKIPPED`. When those messages later arrive, their keys are found in the map.

### 10.2 Cross-Chain Out-of-Order

If the recipient has advanced to a new receiving chain before receiving all messages from the previous chain, `SkipMessageKeys(state, until=header.pn)` is called before the DH step. The `pn` field in the message header tells the recipient how many messages were sent on the previous chain.

### 10.3 Algorithm

```
RatchetDecrypt full path:

  // Check skipped keys first
  if (header.dh, header.n) in MKSKIPPED:
    mk = MKSKIPPED.pop((header.dh, header.n))
    return AEAD_decrypt(mk, ct, concat_AD(AD, header))

  // New DH key -> ratchet step
  if header.dh != state.DHr:
    SkipMessageKeys(state, until=header.pn)   // save tail of old receive chain
    DHRatchet(state, header)

  // In-order skip within current receive chain
  SkipMessageKeys(state, until=header.n)

  // Decrypt the current message
  (state.CKr, mk) = KDF_CK(state.CKr)
  state.Nr += 1
  return AEAD_decrypt(mk, ct, concat_AD(AD, header))
```

### 10.4 Limits

- `MAX_SKIP = 1000`: Attempting to store more than 1000 skipped keys in one step raises `TooManySkippedMessages`. The session must be re-established.
- No TTL on skipped keys: A delayed message will decrypt as long as the key remains in `MKSKIPPED`. A future version will add configurable TTL.

---

## 11. Forward Secrecy and Break-in Recovery

### 11.1 Forward Secrecy

**Claim:** If an adversary obtains the full ratchet state at time T, they cannot decrypt any message sent before T.

**Proof sketch:** Messages before T were encrypted with message keys `mk` derived from chain keys that have since been advanced. The chain key ratchet is a one-way function (HMAC-SHA256): given `CK_n`, an adversary can compute `CK_{n+k}` for k >= 0 but cannot invert to `CK_{n-1}`. The root key ratchet is similarly one-way via HKDF: given `RK_n`, computing `RK_{n-1}` requires the DH output used in that ratchet step, which requires a private key that has been deleted.

**Caveat:** Skipped message keys in `MKSKIPPED` are not subject to forward secrecy. A key for a skipped message remains in the map until consumed. If state is captured before a skipped message key is consumed, that specific message can be decrypted.

### 11.2 Break-in Recovery (Post-Compromise Security)

**Claim:** If an adversary obtains the full ratchet state at time T, there exists a time T' > T such that the adversary cannot decrypt messages sent at or after T'.

**Proof sketch:** The adversary holds the state at T, including `DHs`, `DHr`, `RK`, `CKs`, `CKr`. At each DH ratchet step after T:

1. The local party generates a new `DHs` keypair. The adversary does not know `DHs.priv`.
2. The new `RK` is derived from `HKDF(old_RK, X25519(new_DHs.priv, DHr))`. Without `new_DHs.priv`, the adversary cannot compute the new `RK`.
3. All chain keys and message keys derived from the new `RK` are unknown to the adversary.

Recovery requires at most one round-trip after compromise: every reply from the other party includes a new `DHs.pub` in the header, triggering a DH step at the receiver.

### 11.3 Post-Quantum Confidentiality

Sessions established under v0.2 derive SK from X25519 **and** ML-KEM-768 (Section 4.6). A quantum adversary who records traffic today and later breaks X25519 still cannot compute SK, hence cannot derive any chain or message key. The ML-KEM key is a rotating signed prekey that is deleted after the grace period, so compromise of a device later does not expose past sessions' KEM secrets. Limitations: (a) there is a single PQ prekey per rotation window rather than one-time PQ prekeys, so the PQ half of the handshake has the forward secrecy of a signed (not one-time) prekey; (b) the DH ratchet is not post-quantum, so post-compromise recovery assumes a classical adversary.

### 11.4 OPK Forward Secrecy

With an OPK present during X3DH, SK includes `DH4 = X25519(EK_A, OPK_B)`. An adversary who later compromises `bob.ik_dh_priv` and `spk.priv` cannot compute SK without `opk.priv`, which is deleted after X3DH receive. Sessions established with an OPK are therefore forward-secret with respect to long-term key compromise.

Without an OPK, SK is computed from DH1, DH2, DH3 only. Compromise of `spk.priv` and `alice.ik_dh_priv` is sufficient to compute SK for those sessions. This is a documented trade-off in the Signal X3DH specification.

---

## 12. References

1. Marlinspike, M. and Perrin, T. (2016). **The Double Ratchet Algorithm.** Signal Messenger. https://signal.org/docs/specifications/doubleratchet/

2. Marlinspike, M. and Perrin, T. (2016). **The X3DH Key Agreement Protocol.** Signal Messenger. https://signal.org/docs/specifications/x3dh/

3. Krawczyk, H. and Eronen, P. (2010). **HMAC-based Extract-and-Expand Key Derivation Function (HKDF).** RFC 5869. https://www.rfc-editor.org/rfc/rfc5869

4. Bernstein, D. J. (2006). **Curve25519: new Diffie-Hellman speed records.** PKC 2006. https://cr.yp.to/ecdh/curve25519-20060209.pdf

5. Langley, A., Hamburg, M., and Turner, S. (2016). **Elliptic Curves for Security.** RFC 7748. https://www.rfc-editor.org/rfc/rfc7748

6. Josefsson, S. and Liusvaara, I. (2017). **Edwards-Curve Digital Signature Algorithm (EdDSA).** RFC 8032. https://www.rfc-editor.org/rfc/rfc8032

7. Wuille, P., Nick, J., and Ruffing, T. (2020). **Schnorr Signatures for secp256k1.** BIP 340. https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki

8. Dworkin, M. (2007). **NIST Special Publication 800-38D: Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC.**

9. Cohn-Gordon, K., Cremers, C., Dowling, B., Garratt, L., and Stebila, D. (2016). **A Formal Security Analysis of the Signal Messaging Protocol.** EuroS&P 2017.

10. fiatjaf et al. **Nostr Protocol.** https://github.com/nostr-protocol/nostr

11. NIST (2024). **FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard.** https://csrc.nist.gov/pubs/fips/203/final

12. Kret, E. and Schmidt, R. (2023). **The PQXDH Key Agreement Protocol.** Signal Messenger. https://signal.org/docs/specifications/pqxdh/
