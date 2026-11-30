/**
 * Shadow — Device Identity
 *
 * Manages the device's long-lived cryptographic identity:
 *   - X25519 keypair  (ikDh*)    for Diffie-Hellman in X3DH and ratchet
 *   - ed25519 keypair (ikSign*)  for signing the Signed PreKey (SPK)
 *
 * All key material is represented as lowercase hex strings for safe
 * JSON serialisation. Binary operations use Uint8Array throughout.
 *
 * Exports:
 *   generateDeviceIdentity()          → DeviceIdentity
 *   generateSignedPreKey(id, identity) → SignedPreKey
 *   generateOneTimePreKey(id)          → OneTimePreKey
 *   signData(identity, data)           → Uint8Array  (ed25519 signature)
 *   verifySignature(pubHex, data, sig) → boolean
 *   verifyBundle(identitySignPub, spkPub, spkSig) → boolean
 *   generatePqKeypair() / pqEncapsulate() / pqDecapsulate()  — ML-KEM-768
 *   verifyPqKey(identitySignPub, spkPub, pqPub, pqSig)        → boolean
 *   upgradeSpkPq(identity, spk)  — add a PQ key to a pre-PQ stored SPK
 *   toHex(bytes)   / fromHex(hex)
 */

import { x25519, ed25519 } from '@noble/curves/ed25519';
import { randomBytes } from '@noble/hashes/utils';
import { ml_kem768 }   from '@noble/post-quantum/ml-kem.js';

// ─── Post-quantum (ML-KEM-768, FIPS 203) ──────────────────────────────────────

export const PQ_SEED_LEN = 64;     // private key stored as its 64-byte seed (d || z)
export const PQ_PUB_LEN  = 1184;   // encapsulation key
export const PQ_CT_LEN   = 1088;   // ciphertext

/** Domain separation for the signature binding a PQ key to one X25519 SPK. */
const PQ_SPK_SIG_CONTEXT = new TextEncoder().encode('ShadowPQSPKv1');

/** Bytes signed by the identity key: context || spkPub || pqPub. */
export function pqSpkSignedBody(spkPub: Uint8Array, pqPub: Uint8Array): Uint8Array {
  const out = new Uint8Array(PQ_SPK_SIG_CONTEXT.length + spkPub.length + pqPub.length);
  out.set(PQ_SPK_SIG_CONTEXT, 0);
  out.set(spkPub, PQ_SPK_SIG_CONTEXT.length);
  out.set(pqPub, PQ_SPK_SIG_CONTEXT.length + spkPub.length);
  return out;
}

/** Generate an ML-KEM-768 keypair. Returns the 64-byte seed and 1184-byte public key (hex). */
export function generatePqKeypair(): { seed: string; pub: string } {
  const seed = randomBytes(PQ_SEED_LEN);
  const { publicKey } = ml_kem768.keygen(seed);
  return { seed: toHex(seed), pub: toHex(publicKey) };
}

/** Encapsulate to a recipient's ML-KEM-768 public key. */
export function pqEncapsulate(pqPubHex: string): { ss: Uint8Array; ct: Uint8Array } {
  const pub = fromHex(pqPubHex);
  if (pub.length !== PQ_PUB_LEN) {
    throw new RangeError(`ML-KEM-768 public key must be ${PQ_PUB_LEN} bytes, got ${pub.length}`);
  }
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pub);
  return { ss: sharedSecret, ct: cipherText };
}

/**
 * Decapsulate with the stored seed. ML-KEM uses implicit rejection: a bad
 * ciphertext yields an unrelated secret (later AEAD verification then fails).
 */
export function pqDecapsulate(pqSeedHex: string, ct: Uint8Array): Uint8Array {
  const seed = fromHex(pqSeedHex);
  if (seed.length !== PQ_SEED_LEN) {
    throw new RangeError(`ML-KEM-768 seed must be ${PQ_SEED_LEN} bytes, got ${seed.length}`);
  }
  if (ct.length !== PQ_CT_LEN) {
    throw new RangeError(`ML-KEM-768 ciphertext must be ${PQ_CT_LEN} bytes, got ${ct.length}`);
  }
  const { secretKey } = ml_kem768.keygen(seed);
  return ml_kem768.decapsulate(ct, secretKey);
}

// ─── Public types ─────────────────────────────────────────────────────────────

/**
 * A device's long-lived cryptographic identity.
 * MUST be stored in hardware-backed secure storage (expo-secure-store).
 */
export interface DeviceIdentity {
  /** X25519 private scalar (32 bytes, hex) — used in X3DH and ratchet DH */
  ikDhPriv:   string;
  /** X25519 public key (32 bytes, hex) — shared with contacts */
  ikDhPub:    string;
  /** ed25519 private key seed (32 bytes, hex) — used to sign SPK */
  ikSignPriv: string;
  /** ed25519 public key (32 bytes, hex) — shared with contacts for SPK verification */
  ikSignPub:  string;
}

/**
 * A Signed PreKey: a fresh X25519 keypair signed by the identity signing key.
 * Rotated periodically (recommended: weekly).
 */
export interface SignedPreKey {
  /** Monotonically increasing ID (used to match Alice's bundle reference) */
  id:        number;
  /** X25519 private key (32 bytes, hex) */
  privKey:   string;
  /** X25519 public key (32 bytes, hex) */
  pubKey:    string;
  /** ed25519 signature of pubKey, produced by ikSignPriv (64 bytes, hex) */
  signature: string;
  /** ML-KEM-768 seed (64 bytes, hex). Empty/missing on SPKs stored before PQ support. */
  pqPriv:      string;
  /** ML-KEM-768 encapsulation key (1184 bytes, hex), published in the bundle */
  pqPub:       string;
  /** ed25519 signature over pqSpkSignedBody(pubKey, pqPub) (64 bytes, hex) */
  pqSignature: string;
}

/**
 * A One-Time PreKey: a single-use X25519 keypair.
 * Consumed during X3DH; the private key is deleted after use.
 */
export interface OneTimePreKey {
  /** Unique ID (used to match Alice's bundle reference) */
  id:      number;
  /** X25519 private key (32 bytes, hex) */
  privKey: string;
  /** X25519 public key (32 bytes, hex) */
  pubKey:  string;
}

// ─── Key generation ───────────────────────────────────────────────────────────

/**
 * Generate a fresh device identity.
 * Should only be called once per device installation.
 */
export function generateDeviceIdentity(): DeviceIdentity {
  const dhPrivBytes   = randomBytes(32);
  const dhPubBytes    = x25519.getPublicKey(dhPrivBytes);
  const signPrivBytes = ed25519.utils.randomPrivateKey();
  const signPubBytes  = ed25519.getPublicKey(signPrivBytes);

  return {
    ikDhPriv:   toHex(dhPrivBytes),
    ikDhPub:    toHex(dhPubBytes),
    ikSignPriv: toHex(signPrivBytes),
    ikSignPub:  toHex(signPubBytes),
  };
}

/**
 * Generate a new Signed PreKey, signed by the device identity.
 *
 * @param identity — device identity (needs ikSignPriv)
 * @param id       — monotonically increasing SPK id
 */
export function generateSignedPreKey(
  identity: DeviceIdentity,
  id: number,
): SignedPreKey {
  const privBytes = randomBytes(32);
  const pubBytes  = x25519.getPublicKey(privBytes);
  const sigBytes  = ed25519.sign(pubBytes, fromHex(identity.ikSignPriv));
  const pq        = generatePqKeypair();
  const pqSig     = ed25519.sign(
    pqSpkSignedBody(pubBytes, fromHex(pq.pub)),
    fromHex(identity.ikSignPriv),
  );

  return {
    id,
    privKey:   toHex(privBytes),
    pubKey:    toHex(pubBytes),
    signature: toHex(sigBytes),
    pqPriv:      pq.seed,
    pqPub:       pq.pub,
    pqSignature: toHex(pqSig),
  };
}

/**
 * Add an ML-KEM key to an SPK stored before post-quantum support, keeping the
 * X25519 key and id. Returns the upgraded SPK, or null if it already has one.
 */
export function upgradeSpkPq(
  identity: DeviceIdentity,
  spk:      SignedPreKey,
): SignedPreKey | null {
  if (spk.pqPriv && spk.pqPub && spk.pqPub.length === PQ_PUB_LEN * 2) return null;
  const pq    = generatePqKeypair();
  const pqSig = ed25519.sign(
    pqSpkSignedBody(fromHex(spk.pubKey), fromHex(pq.pub)),
    fromHex(identity.ikSignPriv),
  );
  return { ...spk, pqPriv: pq.seed, pqPub: pq.pub, pqSignature: toHex(pqSig) };
}

/**
 * Generate a fresh One-Time PreKey.
 *
 * @param id — unique identifier for this OPK
 */
export function generateOneTimePreKey(id: number): OneTimePreKey {
  const privBytes = randomBytes(32);
  const pubBytes  = x25519.getPublicKey(privBytes);

  return {
    id,
    privKey: toHex(privBytes),
    pubKey:  toHex(pubBytes),
  };
}

// ─── Signing ──────────────────────────────────────────────────────────────────

/**
 * Sign arbitrary data using the device's ed25519 identity signing key.
 * Returns a 64-byte signature.
 */
export function signData(
  identity: DeviceIdentity,
  data:     Uint8Array,
): Uint8Array {
  return ed25519.sign(data, fromHex(identity.ikSignPriv));
}

/**
 * Verify an ed25519 signature against a known public key.
 *
 * @param signPubHex — signer's ed25519 public key (hex)
 * @param data       — original data that was signed
 * @param signature  — 64-byte signature
 */
export function verifySignature(
  signPubHex: string,
  data:       Uint8Array,
  signature:  Uint8Array,
): boolean {
  try {
    return ed25519.verify(signature, data, fromHex(signPubHex));
  } catch {
    return false;
  }
}

/**
 * Verify that an SPK was signed by a given identity signing key.
 * Used by Alice when processing Bob's PreKeyBundle.
 *
 * @param identitySignPubHex — Bob's ikSignPub (hex)
 * @param spkPubHex          — Bob's SPK public key (hex)
 * @param spkSignatureHex    — signature of spkPub by identitySignPriv (hex)
 */
export function verifyBundle(
  identitySignPubHex: string,
  spkPubHex:          string,
  spkSignatureHex:    string,
): boolean {
  try {
    return ed25519.verify(
      fromHex(spkSignatureHex),
      fromHex(spkPubHex),
      fromHex(identitySignPubHex),
    );
  } catch {
    return false;
  }
}

/**
 * Verify a bundle's PQ key: its signature must cover (SPK pub || PQ pub), which
 * both authenticates the key and binds it to this exact SPK.
 */
export function verifyPqKey(
  identitySignPubHex: string,
  spkPubHex:          string,
  pqPubHex:           string,
  pqSignatureHex:     string,
): boolean {
  try {
    const pq = fromHex(pqPubHex);
    if (pq.length !== PQ_PUB_LEN) return false;
    return ed25519.verify(
      fromHex(pqSignatureHex),
      pqSpkSignedBody(fromHex(spkPubHex), pq),
      fromHex(identitySignPubHex),
    );
  } catch {
    return false;
  }
}

// ─── Encoding helpers ─────────────────────────────────────────────────────────

/** Convert a Uint8Array to a lowercase hex string */
export function toHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/** Convert a lowercase hex string to a Uint8Array */
export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new RangeError(`fromHex: odd-length hex string (${hex.length} chars)`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i >>> 1] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}
