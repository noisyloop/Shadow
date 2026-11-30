# Shadow

> End-to-end encrypted communications. No phone number. No central identity authority.

Shadow is an open-source, research-grade encrypted messaging protocol with reference implementations in Python, Rust and TypeScript. It implements the Signal Double Ratchet and an X3DH handshake from scratch, hardened with a hybrid post-quantum key agreement (X25519 + ML-KEM-768), with a focus on auditability, minimal dependencies, and a privacy model that does not require a phone number or any KYC-linked identifier.

> **⚠️ Status: research prototype. It is not yet a working messenger.**
> The cryptographic core is implemented and tested, but the pieces that connect two real people (prekey distribution, session setup, signed relay publishing, receive-and-decrypt) are not finished. See [What works today](#what-works-today) and [What is not built yet](#what-is-not-built-yet). Do not use Shadow to protect real secrets. It has had no independent audit.

---

## Why

Phone numbers are a legal handle, not a technical requirement. Every major encrypted messenger ties identity to a phone number, which is a government-accessible identifier by design. Shadow uses a device-generated keypair as the sole identity primitive. No registration. No account. No number.

This is also a response to ongoing 0-day vulnerabilities affecting encryption implementations, and to platforms removing end-to-end encryption from features that previously had it. Shadow is open source and auditable, and the encryption is the product, not a checkbox.

---

## What works today

| Component | Works | Does not work yet |
|---|---|---|
| **Python reference** (`core/`, `transport/`) | Full protocol as a library: hybrid X3DH, Double Ratchet, sealed sender, Nostr events. **44 tests pass**, including full two-party conversations over an in-process relay. | No command-line app or UI. Only exercised against the in-process `LocalRelay`, never against a live relay. |
| **Rust CLI** (`cli/`) | `init`, `add`, `key show/rotate/passwd`. Identity generation, contacts, and a **passphrase-encrypted local store** (Argon2id + XChaCha20-Poly1305). Crypto library (ratchet, hybrid X3DH) with 23 passing tests. | **Cannot exchange messages.** No command establishes a session, so `send` and the chat TUI refuse to run. `send` publishes *unsigned* Nostr events (public relays reject these). `recv` does not decrypt; it stores `<encrypted — N bytes>` placeholders. |
| **Mobile** (`mobile/`) | Identity and prekey generation, secure key storage, QR display/scan of identity keys, contact list, verification screen. Crypto layer (hybrid X3DH, ratchet) with 9 passing tests. | **Not connected to the network**: the Nostr client exists but nothing uses it. Chat without a session just stores plaintext locally. No handshake is ever started. UI has no automated tests. |
| **Cross-implementation** | A shared test vector proves Python, Rust and TypeScript derive the same session key and decrypt the same hybrid handshake message. | Rust and mobile have no sealed-sender code; wire formats outside X3DH are not cross-tested. |

In short: **the cryptography is real and verified; the application around it is a scaffold.**

## What is not built yet

These are the gaps between "tested crypto library" and "two people can talk":

1. **Prekey distribution.** Alice needs Bob's prekey bundle to start a session. There is no server or Nostr convention for publishing and fetching bundles (`PrekeyServer` is an in-memory stub), and `shadow add` takes only an identity key, not a bundle.
2. **Session establishment in the CLI and mobile app.** `x3dh_send` / `x3dh_receive` are not called from any command or screen.
3. **Signed Nostr events in Rust.** BIP340 Schnorr signing exists only in Python. The Rust `recv` checks the event id but not the signature.
4. **Receive-and-decrypt.** The Rust `recv` does not decrypt, and the mobile app never receives.
5. **Sealed sender outside Python.** Rust and mobile send raw ratchet ciphertext, not sealed envelopes.
6. **Mobile networking.** Wire `transport/nostr.ts` into the chat flow.

---

## Protocol overview

Shadow combines these systems (full specification in [`docs/PROTOCOL.md`](docs/PROTOCOL.md)):

**Hybrid X3DH** — the initial handshake. Establishes a shared secret asynchronously (Bob need not be online) from identity keys, signed prekeys and one-time prekeys. Alice also encapsulates to Bob's **ML-KEM-768** prekey and mixes the KEM secret into the same key derivation, so the session key is safe unless *both* X25519 and ML-KEM-768 are broken. This protects recorded traffic against "harvest now, decrypt later" by a future quantum computer. Hybrid is mandatory by default: a bundle or message without the PQ component is rejected, so a malicious prekey server cannot downgrade the handshake.

**Double Ratchet** — the ongoing session encryption. Every message uses a unique key derived from two ratchets: a Diffie-Hellman ratchet that rotates the root key on each reply, and a symmetric ratchet that derives per-message keys.

**Sealed Sender** — hides the sender's identity from the relay. The relay sees only an opaque blob addressed to an 8-byte key hint. The sender certificate and ratchet header are inside a hybrid (X25519 + ML-KEM-768) ECIES envelope visible only to the recipient.

**Nostr transport** — messages are published as kind-14 events to Nostr relays: no server to run, no registration.

Properties:
- Forward secrecy — past messages are safe even if current keys are compromised
- Break-in recovery — future messages are re-secured after the next DH ratchet step
- Post-quantum confidentiality of recorded sessions (hybrid handshake)
- Message key independence — each message uses a unique key
- Out-of-order delivery — skipped message keys are stored and used when late messages arrive
- Sender anonymity toward the relay (sealed sender)
- At-rest encryption of the Rust CLI's local store

**What the post-quantum upgrade does not cover:** the DH ratchet itself and the Ed25519 signatures are still classical, so post-compromise recovery assumes a classical attacker ([`THREAT_MODEL.md` 8.11](docs/THREAT_MODEL.md)).

Primitives: X25519 (DH), ML-KEM-768 (PQ KEM), HKDF-SHA256 (key derivation), AES-256-GCM (message AEAD), HMAC-SHA256 (chain ratchet), Ed25519 (identity signing), BIP340 Schnorr (Nostr events), Argon2id + XChaCha20-Poly1305 (CLI at-rest store).

> **Breaking change in protocol v0.2:** the hybrid upgrade changed the `InitialMessage` and sealed-blob wire formats. Older v0.1 messages are not accepted. Existing ratchet sessions are unaffected.

---

## Repository structure

```
Shadow/
├── core/                        # Python reference implementation
│   ├── ratchet.py               # Double Ratchet — KDF_RK, KDF_CK, encrypt, decrypt
│   ├── x3dh.py                  # Hybrid X3DH send/receive, InitialMessage wire format
│   └── identity.py              # DeviceIdentity, SPK (+ML-KEM key), OPK, PrekeyServer stub
├── transport/                   # Network / relay layer
│   ├── nostr.py                 # BIP340 Schnorr, NostrEvent, NostrRelay, LocalRelay
│   ├── sealed_sender.py         # Hybrid ECIES envelope, SenderCertificate, seal/unseal
│   └── relay_client.py          # ShadowRelayClient — send/receive over Nostr
├── tests/
│   ├── test_ratchet.py          # 8 tests — Double Ratchet properties
│   ├── test_x3dh.py             # 5 tests — X3DH handshake + OPK replenishment
│   ├── test_integration.py      # 8 tests — sealed sender + Nostr + wire-format hardening
│   ├── test_pq.py               # 23 tests — hybrid PQ, downgrade attacks, interop vector
│   └── vectors/                 # Cross-implementation test vector (Python → Rust/TS)
├── cli/                         # Rust CLI/TUI
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs              # clap CLI: init, add, send, recv, key
│       ├── commands/            # init, add, key, send, recv
│       ├── crypto/              # ratchet.rs, identity.rs, x3dh.rs, pq.rs (ML-KEM-768)
│       ├── transport/           # nostr.rs (tokio-tungstenite WebSocket)
│       ├── tui/                 # app.rs, ui.rs (ratatui TUI)
│       ├── store.rs             # ~/.shadow/ encrypted persistence
│       └── vault.rs             # Argon2id key wrapping + XChaCha20-Poly1305
├── mobile/                      # React Native / Expo app
│   ├── App.tsx
│   ├── package.json
│   ├── tests/pq.test.ts         # Hybrid X3DH tests + Python interop vector
│   └── src/
│       ├── crypto/              # identity.ts, ratchet.ts, x3dh.ts (@noble)
│       ├── store/               # keys.ts, messages.ts, contacts.ts (zustand)
│       ├── transport/           # nostr.ts (not yet wired into the UI)
│       ├── screens/             # Home, Chat, AddContact, Key, Verify
│       ├── components/          # MessageBubble, QRDisplay
│       └── navigation/          # index.tsx
└── docs/
    ├── PROTOCOL.md              # Cryptographic protocol specification (v0.2)
    └── THREAT_MODEL.md          # Trust model, threat actors, known weaknesses
```

---

## Status by phase

| Phase | Area | State |
|---|---|---|
| 0 | Double Ratchet (Python) | ✅ Done, 8 tests |
| 1 | X3DH handshake (Python) | ✅ Done, 5 tests |
| 2 | Nostr transport | 🟡 Python client + in-process relay tested; Rust publishes unsigned events; mobile client not wired in |
| 3 | Sealed sender | 🟡 Done and tested in Python only |
| 4 | Rust CLI/TUI | 🟡 Crypto, identity, contacts and encrypted store work; **no session setup, send/recv not functional** |
| 5 | Mobile app | 🟡 UI scaffold and key management; **not networked, no handshake** |
| 6 | Hardening | 🟡 In progress (below) |

### Phase 6 — Hardening

- [x] `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `CONTRIBUTING.md`
- [x] Hybrid post-quantum key agreement: X25519 + ML-KEM-768 in X3DH (Python, Rust, mobile) and sealed sender (Python)
- [x] Encrypted at-rest store in the CLI (Argon2id + XChaCha20-Poly1305, `shadow key passwd`)
- [x] Cross-implementation interop test vector
- [ ] Independent cryptographic audit (including the RustCrypto and noble ML-KEM libraries, which are themselves unaudited)
- [ ] Header encryption (Signal Double Ratchet §3.8)
- [ ] Message replay protection
- [ ] Post-quantum ratchet and post-quantum signatures
- [ ] FIPS 140-3 compliance research
- [ ] Conference submission (DEF CON / BSides)

---

## Getting started

### Python (reference implementation + tests)

```bash
git clone https://github.com/noisyloop/Shadow
cd Shadow
pip install "cryptography>=48" pytest websockets   # >=48 needed for ML-KEM-768
python -m pytest tests/ -v
```

Expected: `44 passed`

### Rust CLI

```bash
cd cli
cargo test                    # 23 tests
cargo build --release
./target/release/shadow init          # asks you to choose a passphrase (min 10 chars)
./target/release/shadow key show      # prompts for it, prints your identity key
./target/release/shadow add alice <64-hex-identity-key>
./target/release/shadow key passwd    # change the passphrase
```

Your keys, contacts and message history are encrypted under that passphrase. **It cannot be recovered if lost.** For scripts you may set `SHADOW_PASSPHRASE`, but that is visible to other processes of the same user. A store created by an older version (plaintext) is encrypted automatically the first time you unlock it.

`shadow send` and `shadow recv` currently cannot exchange messages; see [What is not built yet](#what-is-not-built-yet).

### Mobile (React Native / Expo)

```bash
cd mobile
npm install
npm run test:crypto           # hybrid X3DH tests (runs under Node)
npx expo start
```

The app builds a key identity and UI but does not send messages over the network yet.

---

## Security

Shadow has been reviewed for the following issues (fixed):

| Issue | Severity | Fixed |
|-------|----------|-------|
| ECIES AES-GCM called with `AAD=None` | Critical | ✓ Whole envelope header bound as AAD |
| `_unpack_inner` no bounds checks on length fields | High | ✓ Explicit checks added |
| `InitialMessage.deserialize` no bounds checks | High | ✓ Explicit checks added (incl. PQ ciphertext length) |
| `schnorr_sign` used `assert` (disabled by `-O`) | High | ✓ Replaced with `ValueError` |
| `_ecies_decrypt` no minimum-length check | High | ✓ Rejects blobs shorter than header + nonce + tag |
| `SealedEnvelope.deserialize` no bounds checks | High | ✓ Explicit checks added |
| `SenderCertificate.deserialize` no bounds checks | Medium | ✓ Explicit checks added |
| `Header.deserialize` no length check | Medium | ✓ Rejects < 40-byte input |
| `NostrEvent.from_dict` no schema validation | Medium | ✓ Type and presence checks |
| Sender cert verification too strict on clock skew | Low | ✓ 60s tolerance window |
| CLI keys, sessions and message history stored as plaintext JSON | High | ✓ Encrypted at rest (Argon2id + XChaCha20-Poly1305) |
| Initial key agreement vulnerable to harvest-now-decrypt-later | High | ✓ Hybrid X25519 + ML-KEM-768 with downgrade protection |

Known weaknesses are documented in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). They include: no header encryption, no replay protection, unbounded lifetime of skipped keys, classical (non-PQ) DH ratchet and signatures, and no independent audit. To report a vulnerability privately, see [`CONTRIBUTING.md`](CONTRIBUTING.md#9-security-vulnerability-disclosure).

---

## References

- [Signal Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/)
- [Signal X3DH specification](https://signal.org/docs/specifications/x3dh/)
- [Signal PQXDH specification](https://signal.org/docs/specifications/pqxdh/)
- [NIST FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [BIP340 Schnorr signatures](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- [Nostr Protocol](https://github.com/nostr-protocol/nostr)
- [Noise Protocol Framework](https://noiseprotocol.org/)

---

## License

MIT. Open source. Auditable. That is the point.
