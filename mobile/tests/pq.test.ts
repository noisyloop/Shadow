/**
 * Hybrid post-quantum (X25519 + ML-KEM-768) X3DH tests.
 * Mirrors tests/test_pq.py (Python) and cli/src/crypto/x3dh.rs (Rust).
 *
 * Run:  npm run test:crypto
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  generateDeviceIdentity, generateSignedPreKey, generateOneTimePreKey,
  generatePqKeypair, pqEncapsulate, pqDecapsulate, upgradeSpkPq,
  verifyPqKey, toHex, fromHex, PQ_PUB_LEN, PQ_CT_LEN, PQ_SEED_LEN,
} from '../src/crypto/identity';
import {
  x3dhSend, x3dhReceive, buildPreKeyBundle, verifyBundle, kdfX3DH,
  type PreKeyBundle, type InitialMessage,
} from '../src/crypto/x3dh';
import { ratchetEncrypt, ratchetDecrypt } from '../src/crypto/ratchet';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const AD = new TextEncoder().encode('shadow-pq-test-v0');

function world() {
  const alice = generateDeviceIdentity();
  const bob   = generateDeviceIdentity();
  const spk   = generateSignedPreKey(bob, 7);
  const opk   = generateOneTimePreKey(1);
  const bundle = buildPreKeyBundle(bob, spk, opk);
  return { alice, bob, spk, opk, bundle };
}

async function send(alice: ReturnType<typeof world>['alice'], bundle: PreKeyBundle, text: string, allowClassical = false) {
  const { aliceState, initMsg } = x3dhSend(alice, bundle, { allowClassical });
  const enc = ratchetEncrypt(aliceState, text, AD);
  initMsg.headerBytes = toHex(enc.header);
  initMsg.ciphertext  = toHex(await enc.ciphertext);
  return { aliceState: enc.newState, initMsg };
}

async function receive(w: ReturnType<typeof world>, initMsg: InitialMessage, allowClassical = false) {
  const bobState = x3dhReceive(w.bob, w.spk, w.opk, initMsg, { allowClassical });
  const r = await ratchetDecrypt(bobState, fromHex(initMsg.headerBytes), fromHex(initMsg.ciphertext), AD);
  return r;
}

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
function generatePqKeypairFromSeed(seedHex: string): string {
  return toHex(ml_kem768.keygen(fromHex(seedHex)).publicKey);
}

test('PQ primitives: sizes and roundtrip', () => {
  const { seed, pub } = generatePqKeypair();
  assert.equal(fromHex(seed).length, PQ_SEED_LEN);
  assert.equal(fromHex(pub).length, PQ_PUB_LEN);
  const { ss, ct } = pqEncapsulate(pub);
  assert.equal(ct.length, PQ_CT_LEN);
  assert.deepEqual(pqDecapsulate(seed, ct), ss);
  assert.throws(() => pqEncapsulate(pub.slice(2)));
  assert.throws(() => pqDecapsulate(seed, ct.slice(1)));
});

test('hybrid handshake end to end', async () => {
  const w = world();
  assert.ok(w.bundle.pqPublic && w.bundle.pqSignature);
  const { initMsg } = await send(w.alice, w.bundle, 'hello');
  assert.equal(initMsg.pqCt.length, PQ_CT_LEN * 2);
  const r = await receive(w, initMsg);
  assert.equal(r.plaintext, 'hello');
});

test('handshake without OPK is still hybrid', async () => {
  const w = world();
  const bundle = buildPreKeyBundle(w.bob, w.spk);
  const { aliceState, initMsg } = x3dhSend(w.alice, bundle);
  const enc = ratchetEncrypt(aliceState, 'no opk', AD);
  const bobState = x3dhReceive(w.bob, w.spk, null,
    { ...initMsg, headerBytes: toHex(enc.header), ciphertext: toHex(await enc.ciphertext) });
  const r = await ratchetDecrypt(bobState, enc.header, await enc.ciphertext, AD);
  assert.equal(r.plaintext, 'no opk');
});

test('tampered or foreign KEM ciphertext breaks the session', async () => {
  const w = world();
  const { initMsg } = await send(w.alice, w.bundle, 'x');
  const bad = fromHex(initMsg.pqCt); bad[0] ^= 1;
  await assert.rejects(receive(w, { ...initMsg, pqCt: toHex(bad) }));
  const other = generatePqKeypair();
  const foreign = pqEncapsulate(other.pub).ct;
  await assert.rejects(receive(w, { ...initMsg, pqCt: toHex(foreign) }));
});

test('downgrade: stripped PQ key in bundle is refused unless explicitly allowed', async () => {
  const w = world();
  const stripped: PreKeyBundle = { ...w.bundle, pqPublic: null, pqSignature: null };
  assert.throws(() => x3dhSend(w.alice, stripped), /post-quantum/);
  const { initMsg } = await send(w.alice, stripped, 'legacy', true);
  assert.equal(initMsg.pqCt, '');
  await assert.rejects(receive(w, initMsg), /classical-only/);
  assert.equal((await receive(w, initMsg, true)).plaintext, 'legacy');
});

test('downgrade: stripping pq_ct from a hybrid message fails', async () => {
  const w = world();
  const { initMsg } = await send(w.alice, w.bundle, 'x');
  const stripped = { ...initMsg, pqCt: '' };
  await assert.rejects(receive(w, stripped), /classical-only/);
  await assert.rejects(receive(w, stripped, true));   // SK differs -> AEAD fails
});

test('PQ key authenticity: substitution, cross-SPK reuse, domain separation, length', () => {
  const w = world();
  const evil = generatePqKeypair();
  assert.equal(verifyBundle({ ...w.bundle, pqPublic: evil.pub }), false);
  assert.throws(() => x3dhSend(w.alice, { ...w.bundle, pqPublic: evil.pub }));

  const other = generateSignedPreKey(w.bob, 8);
  const mixed: PreKeyBundle = {
    ...w.bundle, spkPublic: other.pubKey, spkSignature: other.signature,   // valid SPK
    pqPublic: w.spk.pqPub, pqSignature: w.spk.pqSignature,                 // old PQ pair
  };
  assert.equal(verifyBundle(mixed), false);

  // an SPK signature must not validate as a PQ signature
  assert.equal(verifyPqKey(w.bob.ikSignPub, w.spk.pubKey, w.spk.pqPub, w.spk.signature), false);
  assert.equal(verifyBundle({ ...w.bundle, pqPublic: w.spk.pqPub.slice(2) }), false);
  assert.equal(verifyBundle(w.bundle), true);
});

test('pre-PQ stored SPK is upgraded in place', () => {
  const w = world();
  const legacy = { ...w.spk, pqPriv: '', pqPub: '', pqSignature: '' };
  const up = upgradeSpkPq(w.bob, legacy);
  assert.ok(up);
  assert.equal(up!.id, legacy.id);
  assert.equal(up!.pubKey, legacy.pubKey, 'X25519 SPK must be unchanged');
  assert.equal(verifyBundle(buildPreKeyBundle(w.bob, up!)), true);
  assert.equal(upgradeSpkPq(w.bob, up!), null, 'already upgraded');
});

/**
 * Cross-implementation vector generated by the Python reference
 * (tests/vectors/pq_x3dh_v1.json). TypeScript acts as Bob: it must verify the
 * bundle signatures, derive the same SK, and decrypt Python's hybrid message.
 */
test('interop: decrypts a hybrid message produced by the Python implementation', async () => {
  const v = JSON.parse(readFileSync(join(__dirname, '../../tests/vectors/pq_x3dh_v1.json'), 'utf8'));
  const b = v.bob;
  const bob = {
    ikDhPriv: b.ik_dh_priv, ikDhPub: b.ik_dh_pub,
    ikSignPriv: b.ik_sign_priv, ikSignPub: b.ik_sign_pub,
  };
  const spk = {
    id: b.spk.id, privKey: b.spk.priv, pubKey: b.spk.pub, signature: b.spk.signature,
    pqPriv: b.spk.pq_priv, pqPub: b.spk.pq_pub, pqSignature: b.spk.pq_signature,
  };
  const opk = { id: b.opk.id, privKey: b.opk.priv, pubKey: b.opk.pub };

  // 1. Ed25519 signatures (SPK + PQ key, incl. the PQ signed-body layout) verify
  const bd = v.bundle;
  const bundle: PreKeyBundle = {
    identityKey: bd.identity_key, identitySignKey: bd.identity_sign_key,
    spkId: bd.spk_id, spkPublic: bd.spk_public, spkSignature: bd.spk_signature,
    opkId: bd.opk_id, opkPublic: bd.opk_public,
    pqPublic: bd.pq_public, pqSignature: bd.pq_signature,
  };
  assert.equal(verifyBundle(bundle), true);
  // ML-KEM: same seed -> same public key as Python
  assert.equal(generatePqKeypairFromSeed(spk.pqPriv), spk.pqPub);

  // 2. HKDF layout: identical SK from Python's DH outputs + KEM secret
  const im = v.initial_message;
  const sk = kdfX3DH(
    v.kdf.dh_outputs.map((d: string) => fromHex(d)),
    { ss: fromHex(v.kdf.pq_ss), pk: fromHex(spk.pqPub), ct: fromHex(im.pq_ct) },
  );
  assert.equal(toHex(sk), v.kdf.expected_sk);

  // 3. Full handshake: decapsulate, derive SK, decrypt Python's message
  const initMsg: InitialMessage = {
    ikPub: im.ik_pub, ekPub: im.ek_pub, spkId: im.spk_id, opkId: im.opk_id,
    headerBytes: im.header_bytes, ciphertext: im.ciphertext, pqCt: im.pq_ct,
  };
  const bobState = x3dhReceive(bob, spk, opk, initMsg);
  const r = await ratchetDecrypt(
    bobState, fromHex(initMsg.headerBytes), fromHex(initMsg.ciphertext), fromHex(v.ad),
  );
  assert.equal(r.plaintext, v.plaintext);
});
