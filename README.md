# Shadow

> End-to-end encrypted communications. No phone number. No central identity authority.

Shadow is an open-source, research-grade encrypted messaging protocol with reference implementations in Python, Rust and TypeScript. It implements the Signal Double Ratchet and an X3DH handshake from scratch, hardened with a hybrid post-quantum key agreement (X25519 + ML-KEM-768), with a focus on auditability, minimal dependencies, and a privacy model that does not require a phone number or any KYC-linked identifier.

> **⚠️ Status: research prototype.** Two `shadow` CLI instances can now exchange end-to-end encrypted messages through a Nostr relay, verified end to end against a local relay. It has **not been tested against public relays**, the mobile app is not networked yet, and it has had **no independent audit**. Do not use Shadow to protect real secrets. See [What works today](#what-works-today) and [What is not built yet](#what-is-not-built-yet).

---

## Why

Phone numbers are a legal handle, not a technical requirement. Every major encrypted messenger ties identity to a phone number, which is a government-accessible identifier by design. Shadow uses a device-generated keypair as the sole identity primitive. No registration. No account. No number.

This is also a response to ongoing 0-day vulnerabilities affecting encryption implementations, and to platforms removing end-to-end encryption from features that previously had it. Shadow is open source and auditable, and the encryption is the product, not a checkbox.

---

## What works today

| Component | Works | Does not work yet |
|---|---|---|
| **Python reference** (`core/`, `transport/`) | Full protocol as a library: hybrid X3DH, Double Ratchet, sealed sender, Nostr events. **44 tests pass**, including full two-party conversations over an in-process relay. | No command-line app or UI. Only exercised against the in-process `LocalRelay`, never against a live relay. |
| **Rust CLI** (`cli/`) | **Sends and receives messages.** `init`, `add`, `key show/publish/rotate/passwd`, `send`, `recv`, and an interactive chat TUI. Publishes a prekey bundle to a relay, starts a hybrid post-quantum session automatically on first send, signs events with BIP340 Schnorr, verifies and decrypts on `recv`. Keys, sessions and history are in a **passphrase-encrypted store**. 60 unit tests, plus 6 end-to-end tests that run two real CLI processes through a real WebSocket relay. | Not tested against public relays. No sealed sender (the relay sees both Nostr keys, and the sender's identity key on the first message). The TUI pauses while it talks to the relay; `r` refreshes, there is no live push. No contact verification UI beyond pinning. |
| **Mobile** (`mobile/`) | Identity and prekey generation, secure key storage, QR display/scan of identity keys, contact list, verification screen. Crypto layer (hybrid X3DH, ratchet) with 9 passing tests. | **Not connected to the network**: the Nostr client exists but nothing uses it. Chat without a session just stores plaintext locally. No handshake is ever started. UI has no automated tests. |
| **Cross-implementation** | Shared vectors prove Python, Rust and TypeScript derive the same session key and decrypt the same hybrid handshake message; Rust parses and re-emits Python's binary `InitialMessage` byte for byte; Rust verifies Python-signed Nostr events and Python's relay accepts Rust-signed ones. | The CLI's message framing and bundle event are Rust-only; the Python library cannot yet talk to the CLI. Rust and mobile have no sealed-sender code. |

In short: **the CLI is a working (local-relay-tested) messenger with real cryptography; mobile is still a scaffold.**

## What is not built yet

1. **Public-relay testing.** The CLI is verified against a strict local relay (`tests/tools/mini_relay.py`) but not against real public relays, which may rate-limit, require authentication, or drop kind-30078 events.
2. **Mobile networking and handshake.** Wire `transport/nostr.ts` and the existing X3DH code into the mobile chat flow, and publish/fetch prekey bundles there (the bundle format is specified in `docs/PROTOCOL.md` 6.7).
3. **Sealed sender outside Python.** The CLI sends ratchet messages in a plain signed Nostr event. The relay can see who talks to whom (Nostr keys) and the sender's identity key on the first message.
4. **Python library ↔ CLI interop.** The Python reference implements the handshake and sealed sender but not the CLI's framing or bundle events.
5. **Live receiving.** `recv` polls; the TUI refreshes on `r`.
6. **Smaller items:** replay of an *old* prekey bundle by a relay is detected only when the handshake fails; one-time prekeys come from a published pool, so two senders can occasionally pick the same one (the second must retry).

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
│   ├── test_e2e_cli.py          # 6 tests — two real CLI processes via a real relay
│   ├── tools/mini_relay.py      # Strict NIP-01 relay used by the e2e tests
│   └── vectors/                 # Cross-implementation vectors (Python → Rust/TS)
├── cli/                         # Rust CLI/TUI
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs              # clap CLI: init, add, send, recv, key
│       ├── commands/            # init, add, key, send, recv
│       ├── messaging.rs         # send (handshake or ratchet) / receive (verify, decrypt)
│       ├── prekeys.rs           # publish/fetch prekey bundles over Nostr
│       ├── crypto/              # ratchet.rs, identity.rs, x3dh.rs, pq.rs (ML-KEM-768)
│       ├── transport/           # nostr.rs (BIP340-signed events, WebSocket relay client)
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
| 2 | Nostr transport | 🟡 Signed events + relay client work in Python and Rust (tested against a local relay); not tested on public relays; mobile client not wired in |
| 3 | Sealed sender | 🟡 Done and tested in Python only |
| 4 | Rust CLI/TUI | ✅ Two instances exchange encrypted messages end to end (local relay); 🟡 no sealed sender, no public-relay testing |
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

Expected: `44 passed` (plus 6 end-to-end CLI tests, which run only after `cargo build --release` in `cli/`; they are skipped otherwise)

### Rust CLI

```bash
cd cli
cargo test                    # 60 tests
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

**Talking to someone** (both people run `shadow`; pick any Nostr relay URL you both can reach, shown here as `$RELAY`):

```bash
# each person, once
shadow init                           # choose a passphrase (min 10 chars)
shadow key show                       # prints your identity key and Nostr key, and the exact `add` command to share
shadow key publish --relay $RELAY     # publish your prekey bundle so others can start a session

# add each other (use the values from the other person's `key show`)
shadow add alice <identity-key> --nostr <nostr-key>

# talk
shadow send alice -m "hello" --relay $RELAY     # first send sets up a post-quantum secure session
shadow recv --relay $RELAY                      # fetch, verify and decrypt new messages
shadow send alice --relay $RELAY                # interactive chat (i: type, Enter: send, r: refresh, q: quit)
```

Your keys, contacts and message history are encrypted under your passphrase. **It cannot be recovered if lost.** For scripts you may set `SHADOW_PASSPHRASE`, but that is visible to other processes of the same user. A store created by an older version is upgraded automatically the first time you unlock it (plaintext is encrypted; a missing Nostr key or post-quantum prekey is generated).

To try it without a public relay, run the bundled test relay in another terminal and use `--relay ws://127.0.0.1:7777`:

```bash
python3 tests/tools/mini_relay.py 7777 /tmp/relay.log
```

### Mobile (React Native / Expo)

```bash
cd mobile
npm install
npm run test:crypto           # hybrid X3DH tests (runs under Node)
npx expo start
```

The app builds a key identity and UI but does not send messages over the network yet (the CLI does; see above).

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
