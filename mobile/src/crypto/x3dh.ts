/**
 * Shadow — X3DH Key Agreement (TypeScript)
 *
 * Implements the Extended Triple Diffie-Hellman key agreement protocol
 * as specified in the Signal specification:
 *   https://signal.org/docs/specifications/x3dh/
 *
 * Roles:
 *   Alice (sender)   — initiates the session, sends InitialMessage
 *   Bob   (receiver) — derives the same session key from the initial message
 *
 * Hybrid post-quantum (protocol v0.2, modelled on Signal's PQXDH):
 *   Bob's signed prekey also carries an ML-KEM-768 key. Alice encapsulates to it
 *   and mixes the KEM secret into the same HKDF as the DH outputs, so SK stays
 *   secret unless BOTH X25519 and ML-KEM-768 are broken. Hybrid is mandatory by
 *   default; a bundle without a PQ key is rejected so a malicious prekey server
 *   cannot downgrade the handshake. Mirrors core/x3dh.py and cli/src/crypto/x3dh.rs.
 *
 * Primitives:
 *   DH  : X25519       via @noble/curves/ed25519
 *   Hash: SHA-256      via @noble/hashes/sha256
 *   HKDF: HKDF-SHA-256 via @noble/hashes/hkdf
 *   Sign: ed25519      via @noble/curves/ed25519 (SPK verification)
 */

import { x25519, ed25519 } from '@noble/curves/ed25519';
import { sha256 }     from '@noble/hashes/sha256';
import { hkdf }       from '@noble/hashes/hkdf';
import { randomBytes } from '@noble/hashes/utils';

import {
  fromHex,
  toHex,
  pqEncapsulate,
  pqDecapsulate,
  verifyPqKey,
  PQ_CT_LEN,
  type DeviceIdentity,
  type SignedPreKey,
  type OneTimePreKey,
} from './identity';
import {
  ratchetInitAlice,
  ratchetInitBob,
  type RatchetState,
} from './ratchet';

// ─── Constants ────────────────────────────────────────────────────────────────

/**
 * The 32-byte constant 0xFF...FF prepended to the KDF input per the X3DH spec.
 * This ensures the KDF input space is distinct from DH output space.
 */
const X3DH_F    = new Uint8Array(32).fill(0xff);
const X3DH_INFO = new TextEncoder().encode('ShadowX3DH');
/** Per RFC 5869: empty salt → all-zero salt of hash length */
const X3DH_SALT = new Uint8Array(32);
/** Hybrid derivations use a distinct label so classical and hybrid SKs never collide. */
const X3DH_INFO_PQ = new TextEncoder().encode('ShadowX3DH-PQ1');

/** Options for the handshake. */
export interface X3DHOptions {
  /**
   * Permit a handshake with no post-quantum component (legacy peers).
   * Off by default so a prekey server / network attacker cannot downgrade.
   */
  allowClassical?: boolean;
}

/** PQ inputs to the hybrid KDF. */
export interface PqInput {
  ss: Uint8Array;   // KEM shared secret (32 bytes)
  pk: Uint8Array;   // KEM public key (1184 bytes)
  ct: Uint8Array;   // KEM ciphertext (1088 bytes)
}

// ─── Public types ─────────────────────────────────────────────────────────────

/**
 * Bob's public key bundle. Transmitted out-of-band (QR code, server, etc.).
 * Alice uses this to initiate a session.
 */
export interface PreKeyBundle {
  /** Bob's X25519 identity key public (used in DH) */
  identityKey:     string;   // hex, 64 chars
  /** Bob's ed25519 identity key public (used to verify SPK sig) */
  identitySignKey: string;   // hex, 64 chars
  /** ID of the signed prekey used */
  spkId:           number;
  /** Bob's SPK public key */
  spkPublic:       string;   // hex, 64 chars
  /** ed25519 signature of spkPublic by identitySignKey */
  spkSignature:    string;   // hex, 128 chars (64 bytes)
  /** Optional one-time prekey ID; null if no OPK is being used */
  opkId:           number | null;
  /** Optional one-time prekey public; null if no OPK is being used */
  opkPublic:       string | null;  // hex, 64 chars
  /** ML-KEM-768 encapsulation key (1184 bytes); null for legacy bundles */
  pqPublic:        string | null;  // hex, 2368 chars
  /** ed25519 signature over ("ShadowPQSPKv1" || spkPublic || pqPublic) */
  pqSignature:     string | null;  // hex, 128 chars
}

/**
 * Alice's initial message to Bob. Sent alongside the first ciphertext so Bob
 * can reconstruct the shared secret and initialise his ratchet state.
 */
export interface InitialMessage {
  /** Alice's X25519 identity key public */
  ikPub:       string;   // hex
  /** Alice's ephemeral key public */
  ekPub:       string;   // hex
  /** SPK ID Alice used from Bob's bundle */
  spkId:       number;
  /** OPK ID Alice used, or null */
  opkId:       number | null;
  /** Serialised ratchet header bytes for the first encrypted message (hex) */
  headerBytes: string;   // hex
  /** First encrypted message ciphertext (hex); filled by caller after await */
  ciphertext:  string;   // hex
  /** ML-KEM-768 ciphertext (1088 bytes, hex). Empty string = classical (legacy). */
  pqCt:        string;   // hex, 2176 chars or ''
}

/**
 * The result of Alice running x3dhSend. Contains her initial ratchet state
 * and the partially-constructed InitialMessage (ciphertext is '' until
 * the caller resolves the async aeadEncrypt and fills it in).
 */
export interface X3DHSendResult {
  /** Alice's ratchet state, ready to call ratchetEncrypt on subsequent messages */
  aliceState: RatchetState;
  /** Partially-filled InitialMessage; caller must fill in .ciphertext after encrypt */
  initMsg: InitialMessage;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function dhRaw(privHex: string, pubHex: string): Uint8Array {
  return x25519.getSharedSecret(fromHex(privHex), fromHex(pubHex));
}

/**
 * Classical: HKDF-SHA256(F||DH1||DH2||DH3[||DH4], salt=0x00*32, info='ShadowX3DH')
 * Hybrid:    HKDF-SHA256(F||DH1||…||DHn||SS_pq, salt=0x00*32,
 *                        info='ShadowX3DH-PQ1' || SHA256(pq_pub) || SHA256(pq_ct))
 * Binding the KEM public key and ciphertext into `info` ties SK to the exact
 * PQ key and encapsulation used. Returns a 32-byte session key.
 */
/** @internal exported for cross-implementation test vectors */
export function kdfX3DH(dhOutputs: Uint8Array[], pq?: PqInput): Uint8Array {
  const parts: Uint8Array[] = [X3DH_F, ...dhOutputs];
  let info = X3DH_INFO;
  if (pq) {
    parts.push(pq.ss);
    const hp = sha256(pq.pk);
    const hc = sha256(pq.ct);
    info = new Uint8Array(X3DH_INFO_PQ.length + hp.length + hc.length);
    info.set(X3DH_INFO_PQ, 0);
    info.set(hp, X3DH_INFO_PQ.length);
    info.set(hc, X3DH_INFO_PQ.length + hp.length);
  }
  const ikm = new Uint8Array(parts.reduce((n, d) => n + d.length, 0));
  let offset = 0;
  for (const d of parts) {
    ikm.set(d, offset);
    offset += d.length;
  }
  return hkdf(sha256, ikm, X3DH_SALT, info, 32);
}

// ─── Bundle verification ──────────────────────────────────────────────────────

/**
 * Verify the signatures in a PreKeyBundle.
 *
 * - The X25519 SPK signature is always checked.
 * - A PQ key, if present, must carry a valid signature that also binds it to
 *   this exact SPK.
 * - With `requirePq` (default), a bundle with no PQ key is rejected so a
 *   malicious prekey server cannot force a classical-only handshake.
 *
 * Returns true iff the bundle is acceptable under that policy.
 */
export function verifyBundle(bundle: PreKeyBundle, requirePq = true): boolean {
  try {
    const spkOk = ed25519.verify(
      fromHex(bundle.spkSignature),
      fromHex(bundle.spkPublic),
      fromHex(bundle.identitySignKey),
    );
    if (!spkOk) return false;
  } catch {
    return false;
  }
  if (!bundle.pqPublic || !bundle.pqSignature) return !requirePq;
  return verifyPqKey(
    bundle.identitySignKey, bundle.spkPublic, bundle.pqPublic, bundle.pqSignature,
  );
}

// ─── Alice (sender) ───────────────────────────────────────────────────────────

/**
 * Alice initiates a session using Bob's PreKeyBundle.
 *
 * The returned `initMsg.ciphertext` is empty string — the caller MUST:
 *   1. Call `ratchetEncrypt(aliceState, plaintext, ad)` to get the first
 *      ciphertext Promise.
 *   2. Await it and set `initMsg.ciphertext = toHex(ciphertext)`.
 *   3. Send `initMsg` to Bob alongside the encrypted payload.
 *
 * @throws If the SPK signature in the bundle is invalid.
 */
export function x3dhSend(
  alice:  DeviceIdentity,
  bundle: PreKeyBundle,
  opts:   X3DHOptions = {},
): X3DHSendResult {
  const allowClassical = opts.allowClassical ?? false;
  if (!verifyBundle(bundle, !allowClassical)) {
    throw new Error(
      bundle.pqPublic
        ? 'X3DH: bundle signature verification failed — bundle is invalid'
        : 'X3DH: bundle has no post-quantum key (possible downgrade) — refusing classical-only handshake',
    );
  }

  // Generate Alice's ephemeral keypair
  const ekPrivBytes = randomBytes(32);
  const ekPubBytes  = x25519.getPublicKey(ekPrivBytes);
  const ekPrivHex   = toHex(ekPrivBytes);
  const ekPubHex    = toHex(ekPubBytes);

  // DH1 = DH(IK_A,  SPK_B)
  const dh1 = dhRaw(alice.ikDhPriv, bundle.spkPublic);
  // DH2 = DH(EK_A,  IK_B)
  const dh2 = dhRaw(ekPrivHex,      bundle.identityKey);
  // DH3 = DH(EK_A,  SPK_B)
  const dh3 = dhRaw(ekPrivHex,      bundle.spkPublic);

  const outputs: Uint8Array[] = [dh1, dh2, dh3];

  if (bundle.opkPublic !== null) {
    // DH4 = DH(EK_A, OPK_B)
    outputs.push(dhRaw(ekPrivHex, bundle.opkPublic));
  }

  let sk: Uint8Array;
  let pqCtHex = '';
  if (bundle.pqPublic) {
    const { ss, ct } = pqEncapsulate(bundle.pqPublic);
    sk = kdfX3DH(outputs, { ss, pk: fromHex(bundle.pqPublic), ct });
    pqCtHex = toHex(ct);
  } else {
    sk = kdfX3DH(outputs);
  }
  const aliceState  = ratchetInitAlice(sk, bundle.spkPublic);

  const initMsg: InitialMessage = {
    ikPub:       alice.ikDhPub,
    ekPub:       ekPubHex,
    spkId:       bundle.spkId,
    opkId:       bundle.opkId,
    headerBytes: '',   // not yet used — caller performs first ratchetEncrypt
    ciphertext:  '',   // filled in by caller after ratchetEncrypt
    pqCt:        pqCtHex,
  };

  return { aliceState, initMsg };
}

// ─── Bob (receiver) ───────────────────────────────────────────────────────────

/**
 * Bob derives the session key from Alice's InitialMessage.
 *
 * @param bob         Bob's device identity
 * @param bobSpk      Bob's signed prekey (must match initMsg.spkId)
 * @param bobOpk      Bob's one-time prekey (required iff initMsg.opkId !== null)
 * @param initMsg     Alice's initial message
 * @param opts        `allowClassical` accepts a message with no PQ ciphertext
 * @returns           Bob's initial RatchetState, ready to call ratchetDecrypt
 * @throws            If SPK ID mismatches, a required OPK is missing, or the PQ
 *                    component is missing/invalid (an attacker must not be able
 *                    to strip it)
 */
export function x3dhReceive(
  bob:      DeviceIdentity,
  bobSpk:   SignedPreKey,
  bobOpk:   OneTimePreKey | null,
  initMsg:  InitialMessage,
  opts:     X3DHOptions = {},
): RatchetState {
  const hasPq = initMsg.pqCt !== '';
  if (!hasPq && !opts.allowClassical) {
    throw new Error('X3DH: classical-only InitialMessage rejected (post-quantum required)');
  }
  if (hasPq && !bobSpk.pqPriv) {
    throw new Error('X3DH: InitialMessage carries a PQ ciphertext but the SPK has no PQ key');
  }
  if (hasPq && initMsg.pqCt.length !== PQ_CT_LEN * 2) {
    throw new Error(`X3DH: pqCt must be ${PQ_CT_LEN} bytes`);
  }
  if (bobSpk.id !== initMsg.spkId) {
    throw new Error(
      `X3DH: SPK ID mismatch — message uses ${initMsg.spkId}, ` +
      `but provided SPK has id ${bobSpk.id}`,
    );
  }
  if (initMsg.opkId !== null && bobOpk === null) {
    throw new Error(
      `X3DH: message requires OPK id=${initMsg.opkId} but none was provided`,
    );
  }

  // DH1 = DH(SPK_B,  IK_A)
  const dh1 = dhRaw(bobSpk.privKey,  initMsg.ikPub);
  // DH2 = DH(IK_B,   EK_A)
  const dh2 = dhRaw(bob.ikDhPriv,   initMsg.ekPub);
  // DH3 = DH(SPK_B,  EK_A)
  const dh3 = dhRaw(bobSpk.privKey,  initMsg.ekPub);

  const outputs: Uint8Array[] = [dh1, dh2, dh3];

  if (initMsg.opkId !== null && bobOpk !== null) {
    // DH4 = DH(OPK_B, EK_A)
    outputs.push(dhRaw(bobOpk.privKey, initMsg.ekPub));
  }

  let sk: Uint8Array;
  if (hasPq) {
    const ct = fromHex(initMsg.pqCt);
    const ss = pqDecapsulate(bobSpk.pqPriv, ct);
    sk = kdfX3DH(outputs, { ss, pk: fromHex(bobSpk.pqPub), ct });
  } else {
    sk = kdfX3DH(outputs);
  }
  return ratchetInitBob(sk, bobSpk.privKey, bobSpk.pubKey);
}

// ─── Utility ──────────────────────────────────────────────────────────────────

/**
 * Build a PreKeyBundle from locally held key material.
 * Useful for serialising own bundle for QR code display or server upload.
 */
export function buildPreKeyBundle(
  identity: DeviceIdentity,
  spk:      SignedPreKey,
  opk?:     OneTimePreKey,
): PreKeyBundle {
  return {
    identityKey:     identity.ikDhPub,
    identitySignKey: identity.ikSignPub,
    spkId:           spk.id,
    spkPublic:       spk.pubKey,
    spkSignature:    spk.signature,
    opkId:           opk?.id   ?? null,
    opkPublic:       opk?.pubKey ?? null,
    pqPublic:        spk.pqPub       || null,
    pqSignature:     spk.pqSignature || null,
  };
}
