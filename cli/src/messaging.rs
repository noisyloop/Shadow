//! Shadow — sending and receiving messages.
//!
//! Ties together the store, the prekey bundle exchange, X3DH, the Double
//! Ratchet and the Nostr relay.
//!
//! Wire framing (the base64 payload of a kind-14 event), first byte = type:
//!   0x01  INITIAL   `InitialMessage::serialize()` (X3DH handshake + first message)
//!   0x02  MESSAGE   header (40 bytes) || AEAD ciphertext
//!
//! Sender anonymity: this version does not use sealed sender. The relay sees
//! the sender's and recipient's Nostr keys (as it always does for Nostr) and,
//! on the first message, the sender's Shadow identity key. See THREAT_MODEL 2.8.

use std::collections::HashSet;

use anyhow::{anyhow, bail, Context, Result};

use crate::{
    crypto::{
        ratchet::{ratchet_decrypt, ratchet_encrypt, Header, RatchetState},
        x3dh::{x3dh_receive, x3dh_send, InitialMessage},
    },
    prekeys::{fetch_bundle, publish_bundle},
    store::{Contact, Message, Store},
    transport::nostr::{
        build_message_event, decode_event_payload, now_unix, Filter, NostrPubKey, Relay,
        SHADOW_KIND,
    },
};

const TYPE_INITIAL: u8 = 0x01;
const TYPE_MESSAGE: u8 = 0x02;
const HEADER_LEN: usize = 40;

/// How far back `receive` looks by default. Already-processed events are
/// skipped via the persisted seen-set, so a generous window is cheap.
pub const DEFAULT_SINCE_SECS: u64 = 7 * 24 * 3600;
const FETCH_LIMIT: u32 = 500;

/// Derive session associated data from both parties' identity keys (sorted so
/// both sides compute the same value).
pub fn derive_ad(a: &[u8; 32], b: &[u8; 32]) -> Vec<u8> {
    let mut out = b"shadow-session-v1".to_vec();
    if a <= b {
        out.extend_from_slice(a);
        out.extend_from_slice(b);
    } else {
        out.extend_from_slice(b);
        out.extend_from_slice(a);
    }
    out
}

fn contact_nostr_pub(contact: &Contact) -> Result<NostrPubKey> {
    let h = contact.nostr_pub.as_deref().ok_or_else(|| {
        anyhow!(
            "contact '{}' has no Nostr public key; re-add with `shadow add {} <key> --nostr <nostr-key>`",
            contact.name, contact.name
        )
    })?;
    hex::decode(h)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("contact '{}' has an invalid Nostr public key", contact.name))
}

fn append_local(store: &Store, contact: &Contact, from_me: bool, text: String, ts: i64) -> Result<()> {
    let id = store.load_messages(contact)?.len() as u64;
    store.append_message(contact, Message { id, from_me, text, timestamp: ts, delivered: true })
}

// ─────────────────────────────────────────────────────────────
// Send
// ─────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
pub enum SendKind {
    /// A new session was established with an X3DH handshake.
    Handshake,
    /// Sent on an existing session.
    Message,
}

/// Send `text` to `contact`. Establishes a session first if there is none.
///
/// The ratchet state is advanced and saved *before* publishing and rolled back
/// if publishing fails, so a failed send can simply be retried and a message
/// key is never used twice.
pub async fn send_text<R: Relay>(
    store: &Store,
    relay: &R,
    contact: &Contact,
    text: &str,
) -> Result<SendKind> {
    let id = store.load_identity()?;
    let (nostr_priv, _) = id.nostr_keys()?;
    let recipient = contact_nostr_pub(contact)?;
    let ad = derive_ad(&id.identity.ik_dh_pub, &contact.ik_dh_pub);

    let (payload, kind, previous): (Vec<u8>, SendKind, Option<RatchetState>) =
        match store.load_session(contact)? {
            Some(mut state) => {
                let previous = state.clone();
                let (header, ct) = ratchet_encrypt(&mut state, text.as_bytes(), &ad)?;
                store.save_session(contact, &state)?;
                let mut p = vec![TYPE_MESSAGE];
                p.extend_from_slice(&header.serialize());
                p.extend_from_slice(&ct);
                (p, SendKind::Message, Some(previous))
            }
            None => {
                let fetched = fetch_bundle(relay, contact).await?;
                let (init, state) = x3dh_send(&id.identity, &fetched.bundle, text.as_bytes(), &ad, false)
                    .context("X3DH handshake failed")?;
                store.save_session(contact, &state)?;
                // Pin the contact's signing key the first time we see it.
                if contact.ik_sign_pub.is_none() {
                    let mut updated = contact.clone();
                    updated.ik_sign_pub = Some(fetched.bundle.identity_sign_key);
                    store.add_contact(updated)?;
                }
                let mut p = vec![TYPE_INITIAL];
                p.extend_from_slice(&init.serialize());
                (p, SendKind::Handshake, None)
            }
        };

    let event = build_message_event(&nostr_priv, &recipient, &payload)?;
    if let Err(e) = relay.publish(&event).await {
        // Nothing was delivered: undo the state change so a retry is clean.
        match previous {
            Some(prev) => store.save_session(contact, &prev)?,
            None => store.delete_session(contact)?,
        }
        return Err(e.context("failed to publish message"));
    }

    append_local(store, contact, true, text.to_string(), now_unix() as i64)?;
    Ok(kind)
}

// ─────────────────────────────────────────────────────────────
// Receive
// ─────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct Received {
    pub contact:   String,
    pub text:      String,
    pub timestamp: u64,
    /// True if this message established a new session.
    pub handshake: bool,
}

#[derive(Debug, Default)]
pub struct ReceiveReport {
    pub messages: Vec<Received>,
    /// Problems worth telling the user about (undecryptable, unknown sender, …).
    pub warnings: Vec<String>,
    /// A one-time prekey was consumed or the prekey set changed: the published
    /// bundle is stale and should be republished.
    pub bundle_dirty: bool,
}

/// Fetch, authenticate, decrypt and store new messages.
///
/// Everything from the relay is untrusted: events must carry a valid id and
/// BIP340 signature, come from a known contact, and decrypt under that
/// contact's session. Ratchet state is only saved when decryption succeeds, so
/// forged or corrupted input cannot damage a session.
pub async fn receive<R: Relay>(store: &Store, relay: &R, since: u64) -> Result<ReceiveReport> {
    let mut id = store.load_identity()?;
    let (_, my_nostr_pub) = id.nostr_keys()?;
    let contacts = store.load_contacts()?;
    let mut seen: Vec<String> = store.load_seen()?;
    let seen_set: HashSet<String> = seen.iter().cloned().collect();

    let events = relay
        .fetch(&Filter {
            kinds:  vec![SHADOW_KIND],
            p_tags: vec![hex::encode(my_nostr_pub)],
            since:  Some(since),
            limit:  Some(FETCH_LIMIT),
            ..Default::default()
        })
        .await
        .context("could not fetch messages from the relay")?;

    // Decode first, then handle handshakes before ordinary messages so a
    // message is never examined before the session it depends on exists.
    struct Item<'a> { ev: &'a crate::transport::nostr::NostrEvent, contact: &'a Contact, payload: Vec<u8> }
    let mut handshakes: Vec<Item> = Vec::new();
    let mut ordinary: Vec<Item> = Vec::new();
    let mut report = ReceiveReport::default();

    for ev in &events {
        if seen_set.contains(&ev.id) || !ev.verify() {
            continue;
        }
        let Some(contact) = contacts.values().find(|c| c.nostr_pub.as_deref() == Some(ev.pubkey.as_str()))
        else {
            // Not marked seen: if the user adds this sender later, it can still be read.
            report.warnings.push(format!(
                "ignored a message from unknown sender {}…; add them with `shadow add`",
                &ev.pubkey[..16]
            ));
            continue;
        };
        let payload = match decode_event_payload(ev) {
            Ok(p) if !p.is_empty() => p,
            _ => {
                seen.push(ev.id.clone());
                report.warnings.push(format!("dropped a malformed message from {}", contact.name));
                continue;
            }
        };
        match payload[0] {
            TYPE_INITIAL => handshakes.push(Item { ev, contact, payload }),
            TYPE_MESSAGE => ordinary.push(Item { ev, contact, payload }),
            t => {
                seen.push(ev.id.clone());
                report.warnings.push(format!("dropped a message of unknown type {t:#x} from {}", contact.name));
            }
        }
    }
    handshakes.sort_by_key(|i| i.ev.created_at);
    ordinary.sort_by_key(|i| i.ev.created_at);

    let mut identity_changed = false;

    for it in handshakes {
        seen.push(it.ev.id.clone());
        match handle_initial(store, &mut id, it.contact, &it.payload[1..], &mut identity_changed) {
            Ok(Some((text, adopted))) => {
                append_local(store, it.contact, false, text.clone(), it.ev.created_at as i64)?;
                report.messages.push(Received {
                    contact: it.contact.name.clone(), text, timestamp: it.ev.created_at,
                    handshake: adopted,
                });
                if !adopted {
                    report.warnings.push(format!(
                        "{} and you started a conversation at the same moment; kept your session. \
                         Their first message was delivered but anything they sent after it may not decrypt.",
                        it.contact.name
                    ));
                }
            }
            Ok(None) => report.warnings.push(format!(
                "ignored a handshake from {}: a session already exists",
                it.contact.name
            )),
            Err(e) => report.warnings.push(format!("handshake from {} failed: {e:#}", it.contact.name)),
        }
    }

    for it in ordinary {
        seen.push(it.ev.id.clone());
        match handle_message(store, &id, it.contact, &it.payload[1..]) {
            Ok(text) => {
                append_local(store, it.contact, false, text.clone(), it.ev.created_at as i64)?;
                report.messages.push(Received {
                    contact: it.contact.name.clone(), text, timestamp: it.ev.created_at, handshake: false,
                });
            }
            Err(e) => report.warnings.push(format!("could not decrypt a message from {}: {e:#}", it.contact.name)),
        }
    }

    if identity_changed {
        store.save_identity(&id)?;
        report.bundle_dirty = true;
    }
    store.save_seen(seen)?;
    Ok(report)
}

/// Returns Ok(Some((text, adopted))) when the handshake was read (`adopted` is
/// false if we kept our own session after a simultaneous initiation), or
/// Ok(None) if it was ignored as a duplicate.
fn handle_initial(
    store: &Store,
    id: &mut crate::store::IdentityStore,
    contact: &Contact,
    body: &[u8],
    identity_changed: &mut bool,
) -> Result<Option<(String, bool)>> {
    let msg = InitialMessage::deserialize(body)?;
    // The Nostr key vouches for the sender; the handshake must be from the
    // identity key we know that contact by.
    if msg.ik_pub != contact.ik_dh_pub {
        bail!("handshake identity key does not match the contact's; refusing");
    }

    // Existing session: ignore replays and duplicates. The one exception is
    // simultaneous initiation (both sides started a session before hearing
    // from each other); resolve it deterministically so both sides converge
    // on the same session: the party with the smaller identity key keeps its
    // own, the other adopts the incoming one.
    let mut adopt = true;
    if let Some(existing) = store.load_session(contact)? {
        let we_initiated_and_no_reply = existing.ckr.is_none();
        if !we_initiated_and_no_reply {
            return Ok(None); // established session: duplicate or replay
        }
        // Simultaneous initiation. The smaller identity key keeps its own
        // session; we still decrypt the other side's first message so its text
        // is not lost, but do not adopt that session.
        adopt = id.identity.ik_dh_pub > contact.ik_dh_pub;
    }

    let spk = id
        .find_spk(msg.spk_id)
        .ok_or_else(|| anyhow!("unknown or expired signed prekey {}", msg.spk_id))?
        .clone();
    // Do not remove the OPK from the pool until the handshake is verified, so
    // a bad message cannot burn our one-time prekeys.
    let opk = match msg.opk_id {
        Some(i) => Some(
            id.opks
                .iter()
                .find(|o| o.id == i)
                .cloned()
                .ok_or_else(|| anyhow!("one-time prekey {i} is unknown or already used"))?,
        ),
        None => None,
    };

    let ad = derive_ad(&id.identity.ik_dh_pub, &contact.ik_dh_pub);
    let (pt, state) = x3dh_receive(&id.identity, &spk, opk.as_ref(), &msg, &ad, false)
        .context("could not complete the handshake")?;
    let text = String::from_utf8(pt).unwrap_or_else(|_| "<non-text message>".into());

    if adopt {
        store.save_session(contact, &state)?;
    }
    if let Some(o) = &opk {
        id.consume_opk(o.id);
        // keep the pool topped up
        if id.opks.len() < 5 {
            id.replenish_opks(10);
        }
    }
    *identity_changed |= opk.is_some();
    Ok(Some((text, adopt)))
}

fn handle_message(
    store: &Store,
    id: &crate::store::IdentityStore,
    contact: &Contact,
    body: &[u8],
) -> Result<String> {
    if body.len() < HEADER_LEN {
        bail!("message too short");
    }
    let state = store
        .load_session(contact)?
        .ok_or_else(|| anyhow!("no session with this contact (handshake missing)"))?;
    let header = Header::deserialize(&body[..HEADER_LEN])?;
    let ad = derive_ad(&id.identity.ik_dh_pub, &contact.ik_dh_pub);

    // Work on a copy: ratchet_decrypt mutates state even when it fails.
    let mut working = state;
    let pt = ratchet_decrypt(&mut working, &header, &body[HEADER_LEN..], &ad)?;
    store.save_session(contact, &working)?;
    Ok(String::from_utf8(pt).unwrap_or_else(|_| "<non-text message>".into()))
}

/// Republish our prekey bundle after the one-time prekey pool changed.
pub async fn refresh_bundle<R: Relay>(store: &Store, relay: &R) -> Result<()> {
    let id = store.load_identity()?;
    publish_bundle(relay, &id).await
}


// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        prekeys::publish_bundle,
        store::{IdentityStore, PromptKind},
        transport::nostr::{build_signed_event, memory::MemoryRelay, NostrEvent},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use zeroize::Zeroizing;

    const PASS: &str = "messaging test passphrase";

    struct Person {
        store: Store,
        _dir:  tempfile::TempDir,
    }

    fn person() -> Person {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_at(
            dir.path().to_path_buf(),
            true,
            &mut |_: PromptKind| Ok(Zeroizing::new(PASS.to_string())),
        )
        .unwrap();
        store.save_identity(&IdentityStore::new()).unwrap();
        Person { store, _dir: dir }
    }

    fn contact_of(p: &Person, name: &str) -> Contact {
        let id = p.store.load_identity().unwrap();
        Contact {
            name: name.into(),
            ik_dh_pub: id.identity.ik_dh_pub,
            nostr_pub: id.nostr_pub.clone(),
            added_at: 0,
            ik_sign_pub: None,
        }
    }

    /// Alice and Bob know each other; Bob has published his prekey bundle.
    async fn world() -> (Person, Person, MemoryRelay, Contact, Contact) {
        let (alice, bob) = (person(), person());
        let relay = MemoryRelay::new();
        let bob_for_alice = contact_of(&bob, "bob");
        let alice_for_bob = contact_of(&alice, "alice");
        alice.store.add_contact(bob_for_alice.clone()).unwrap();
        bob.store.add_contact(alice_for_bob.clone()).unwrap();
        publish_bundle(&relay, &bob.store.load_identity().unwrap()).await.unwrap();
        (alice, bob, relay, bob_for_alice, alice_for_bob)
    }

    async fn publish_alice_bundle(alice: &Person, relay: &MemoryRelay) {
        publish_bundle(relay, &alice.store.load_identity().unwrap()).await.unwrap();
    }

    async fn recv(p: &Person, relay: &impl Relay) -> ReceiveReport {
        receive(&p.store, relay, 0).await.unwrap()
    }

    fn texts(r: &ReceiveReport) -> Vec<&str> {
        r.messages.iter().map(|m| m.text.as_str()).collect()
    }

    /// A relay that returns whatever it is given, with no validation (a
    /// malicious or buggy relay).
    struct StaticRelay(Vec<NostrEvent>);
    impl Relay for StaticRelay {
        async fn publish(&self, _: &NostrEvent) -> Result<()> { Ok(()) }
        async fn fetch(&self, _: &Filter) -> Result<Vec<NostrEvent>> { Ok(self.0.clone()) }
    }

    /// A relay that stores nothing and fails publishes on demand.
    struct FlakyRelay { inner: MemoryRelay, fail: AtomicBool }
    impl Relay for FlakyRelay {
        async fn publish(&self, e: &NostrEvent) -> Result<()> {
            if self.fail.load(Ordering::SeqCst) { bail!("relay unavailable") }
            self.inner.publish(e).await
        }
        async fn fetch(&self, f: &Filter) -> Result<Vec<NostrEvent>> { self.inner.fetch(f).await }
    }

    fn message_events(relay: &MemoryRelay) -> Vec<NostrEvent> {
        relay.events.lock().unwrap().iter().filter(|e| e.kind == SHADOW_KIND).cloned().collect()
    }

    // ── happy paths ─────────────────────────────────────────

    #[test]
    fn derive_ad_is_symmetric() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        assert_eq!(derive_ad(&a, &b), derive_ad(&b, &a));
    }

    #[tokio::test]
    async fn full_conversation_over_a_relay() {
        let (alice, bob, relay, bob_c, alice_c) = world().await;

        assert_eq!(send_text(&alice.store, &relay, &bob_c, "hi bob").await.unwrap(), SendKind::Handshake);
        let r = recv(&bob, &relay).await;
        assert_eq!(texts(&r), ["hi bob"]);
        assert!(r.messages[0].handshake && r.warnings.is_empty() && r.bundle_dirty);

        // Bob replies on the session the handshake created
        assert_eq!(send_text(&bob.store, &relay, &alice_c, "hello alice").await.unwrap(), SendKind::Message);
        assert_eq!(texts(&recv(&alice, &relay).await), ["hello alice"]);

        // a burst in both directions, across DH-ratchet steps
        for t in ["one", "two", "three"] {
            send_text(&alice.store, &relay, &bob_c, t).await.unwrap();
        }
        assert_eq!(texts(&recv(&bob, &relay).await), ["one", "two", "three"]);
        send_text(&bob.store, &relay, &alice_c, "four").await.unwrap();
        assert_eq!(texts(&recv(&alice, &relay).await), ["four"]);

        // local logs hold both sides of the conversation
        let log = alice.store.load_messages(&bob_c).unwrap();
        let got: Vec<(bool, &str)> = log.iter().map(|m| (m.from_me, m.text.as_str())).collect();
        assert_eq!(got, [(true, "hi bob"), (false, "hello alice"), (true, "one"), (true, "two"),
                         (true, "three"), (false, "four")]);

        // signing key pinned on first handshake
        let pinned = alice.store.get_contact("bob").unwrap().unwrap().ik_sign_pub;
        assert_eq!(pinned, Some(bob.store.load_identity().unwrap().identity.ik_sign_pub));
    }

    #[tokio::test]
    async fn messages_are_not_readable_on_the_relay() {
        let (alice, _bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "SECRET-PLAINTEXT-MARKER").await.unwrap();
        for ev in message_events(&relay) {
            let payload = decode_event_payload(&ev).unwrap();
            assert!(!String::from_utf8_lossy(&payload).contains("SECRET-PLAINTEXT-MARKER"));
            assert!(!ev.content.contains("SECRET"));
        }
    }

    #[tokio::test]
    async fn receiving_twice_does_not_duplicate_or_warn() {
        let (alice, bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "once").await.unwrap();
        assert_eq!(recv(&bob, &relay).await.messages.len(), 1);
        let again = recv(&bob, &relay).await;
        assert!(again.messages.is_empty() && again.warnings.is_empty());
        let alice_c = bob.store.get_contact("alice").unwrap().unwrap();
        assert_eq!(bob.store.load_messages(&alice_c).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn replayed_event_is_ignored() {
        let (alice, bob, relay, bob_c, alice_c) = world().await;
        send_text(&alice.store, &relay, &bob_c, "first").await.unwrap();
        recv(&bob, &relay).await;
        send_text(&alice.store, &relay, &bob_c, "second").await.unwrap();
        let ev = message_events(&relay).last().unwrap().clone();
        assert_eq!(texts(&recv(&bob, &relay).await), ["second"]);
        // relay replays the same event, and also re-serves the very first one
        relay.inject(ev);
        let r = recv(&bob, &relay).await;
        assert!(r.messages.is_empty() && r.warnings.is_empty(), "{r:?}");
        assert_eq!(bob.store.load_messages(&alice_c).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn handshake_uses_a_one_time_prekey_once() {
        let (alice, bob, relay, bob_c, _) = world().await;
        let before = bob.store.load_identity().unwrap().opks.len();
        send_text(&alice.store, &relay, &bob_c, "hi").await.unwrap();
        let r = recv(&bob, &relay).await;
        assert!(r.bundle_dirty);
        let after = bob.store.load_identity().unwrap().opks.len();
        assert_eq!(after, before - 1, "the used OPK is gone");

        // republishing drops it from the advertised pool
        refresh_bundle(&bob.store, &relay).await.unwrap();
        let fetched = fetch_bundle(&relay, &bob_c).await.unwrap();
        let live: Vec<u32> = bob.store.load_identity().unwrap().opks.iter().map(|o| o.id).collect();
        assert!(fetched.bundle.opk_id.map(|i| live.contains(&i)).unwrap_or(true));
    }

    #[tokio::test]
    async fn handshake_works_after_prekey_rotation_within_grace() {
        let (alice, bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "in flight").await.unwrap();
        // Bob rotates his signed prekey before reading the message
        let mut id = bob.store.load_identity().unwrap();
        id.rotate_spk();
        bob.store.save_identity(&id).unwrap();
        assert_eq!(texts(&recv(&bob, &relay).await), ["in flight"]);
    }

    // ── failure handling ────────────────────────────────────

    #[tokio::test]
    async fn handshake_after_the_grace_period_fails_cleanly() {
        let (alice, bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "too late").await.unwrap();
        let mut id = bob.store.load_identity().unwrap();
        id.rotate_spk();
        id.retired_spks.clear(); // grace period elapsed
        let opks = id.opks.len();
        bob.store.save_identity(&id).unwrap();

        let r = recv(&bob, &relay).await;
        assert!(r.messages.is_empty());
        assert!(r.warnings[0].contains("expired signed prekey"), "{:?}", r.warnings);
        let alice_c = bob.store.get_contact("alice").unwrap().unwrap();
        assert!(bob.store.load_session(&alice_c).unwrap().is_none());
        assert_eq!(bob.store.load_identity().unwrap().opks.len(), opks, "OPK not burned");
    }

    #[tokio::test]
    async fn sending_before_the_recipient_published_a_bundle_fails_cleanly() {
        let (alice, bob) = (person(), person());
        let relay = MemoryRelay::new();
        let bob_c = contact_of(&bob, "bob");
        alice.store.add_contact(bob_c.clone()).unwrap();
        let err = send_text(&alice.store, &relay, &bob_c, "hi").await.unwrap_err();
        assert!(err.to_string().contains("shadow key publish"), "{err:#}");
        assert!(alice.store.load_session(&bob_c).unwrap().is_none());
        assert!(alice.store.load_messages(&bob_c).unwrap().is_empty(), "nothing recorded as sent");
    }

    #[tokio::test]
    async fn failed_handshake_publish_leaves_no_session_and_can_be_retried() {
        let (alice, bob, relay, bob_c, _) = world().await;
        let flaky = FlakyRelay { inner: relay, fail: AtomicBool::new(true) };
        assert!(send_text(&alice.store, &flaky, &bob_c, "hi").await.is_err());
        assert!(alice.store.load_session(&bob_c).unwrap().is_none());
        assert!(alice.store.load_messages(&bob_c).unwrap().is_empty());

        flaky.fail.store(false, Ordering::SeqCst);
        assert_eq!(send_text(&alice.store, &flaky, &bob_c, "hi").await.unwrap(), SendKind::Handshake);
        assert_eq!(texts(&recv(&bob, &flaky.inner).await), ["hi"]);
    }

    #[tokio::test]
    async fn failed_publish_rolls_back_ratchet_state() {
        let (alice, bob, relay, bob_c, _) = world().await;
        let flaky = FlakyRelay { inner: relay, fail: AtomicBool::new(false) };
        send_text(&alice.store, &flaky, &bob_c, "first").await.unwrap();
        let ns_before = alice.store.load_session(&bob_c).unwrap().unwrap().ns;

        flaky.fail.store(true, Ordering::SeqCst);
        assert!(send_text(&alice.store, &flaky, &bob_c, "lost").await.is_err());
        assert_eq!(alice.store.load_session(&bob_c).unwrap().unwrap().ns, ns_before, "state rolled back");

        flaky.fail.store(false, Ordering::SeqCst);
        send_text(&alice.store, &flaky, &bob_c, "retry").await.unwrap();
        assert_eq!(texts(&recv(&bob, &flaky.inner).await), ["first", "retry"]);
    }

    // ── hostile input ───────────────────────────────────────

    #[tokio::test]
    async fn unknown_sender_is_ignored_then_readable_once_added() {
        let (alice, bob, relay, bob_c, alice_c) = world().await;
        send_text(&alice.store, &relay, &bob_c, "hello").await.unwrap();

        // Bob has not added Alice yet
        let mut contacts = bob.store.load_contacts().unwrap();
        contacts.clear();
        bob.store.save_contacts(&contacts).unwrap();
        let r = recv(&bob, &relay).await;
        assert!(r.messages.is_empty() && r.warnings[0].contains("unknown sender"), "{r:?}");

        // after adding her, the message is still there to read
        bob.store.add_contact(alice_c).unwrap();
        assert_eq!(texts(&recv(&bob, &relay).await), ["hello"]);
    }

    #[tokio::test]
    async fn events_with_bad_signatures_are_dropped_before_any_processing() {
        let (alice, bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "real").await.unwrap();
        let real = message_events(&relay)[0].clone();

        // content altered, id recomputed, signature no longer valid
        let mut forged = real.clone();
        forged.content = B64_FLIP(&forged.content);
        forged.id = forged.compute_id();
        let r = receive(&bob.store, &StaticRelay(vec![forged]), 0).await.unwrap();
        assert!(r.messages.is_empty() && r.warnings.is_empty());
        let alice_c = bob.store.get_contact("alice").unwrap().unwrap();
        assert!(bob.store.load_session(&alice_c).unwrap().is_none(), "no state created from a forgery");

        // the genuine event still works afterwards
        assert_eq!(texts(&recv(&bob, &relay).await), ["real"]);
    }

    #[allow(non_snake_case)]
    fn B64_FLIP(content: &str) -> String {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let mut raw = B64.decode(content).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        B64.encode(raw)
    }

    #[tokio::test]
    async fn authentic_but_corrupted_ciphertext_does_not_damage_the_session() {
        let (alice, bob, relay, bob_c, _) = world().await;
        send_text(&alice.store, &relay, &bob_c, "m1").await.unwrap();
        recv(&bob, &relay).await;

        send_text(&alice.store, &relay, &bob_c, "m2").await.unwrap();
        let genuine = message_events(&relay).last().unwrap().clone();

        // Someone holding Alice's Nostr key (validly signed) sends a corrupted copy
        let (a_priv, _) = alice.store.load_identity().unwrap().nostr_keys().unwrap();
        let bad = build_signed_event(
            &a_priv, SHADOW_KIND, genuine.tags.clone(), B64_FLIP(&genuine.content),
        ).unwrap();
        let r = receive(&bob.store, &StaticRelay(vec![bad]), 0).await.unwrap();
        assert!(r.messages.is_empty());
        assert!(r.warnings[0].contains("could not decrypt"), "{:?}", r.warnings);

        // the real m2 still decrypts: the failed attempt did not advance state
        let r = recv(&bob, &relay).await;
        assert_eq!(texts(&r), ["m2"], "{:?}", r.warnings);
    }

    #[tokio::test]
    async fn handshake_claiming_a_different_identity_is_rejected() {
        // Carol is a contact of Bob. Her Nostr key signs an INITIAL that
        // carries *Alice's* identity key.
        let (alice, bob, relay, bob_c, _) = world().await;
        let carol = person();
        let carol_c = contact_of(&carol, "carol");
        bob.store.add_contact(carol_c).unwrap();

        send_text(&alice.store, &relay, &bob_c, "hi").await.unwrap();
        let genuine = message_events(&relay)[0].clone();
        let (c_priv, _) = carol.store.load_identity().unwrap().nostr_keys().unwrap();
        let spoof = build_signed_event(&c_priv, SHADOW_KIND, genuine.tags.clone(), genuine.content.clone()).unwrap();

        let r = receive(&bob.store, &StaticRelay(vec![spoof]), 0).await.unwrap();
        assert!(r.messages.is_empty());
        assert!(r.warnings[0].contains("identity key does not match"), "{:?}", r.warnings);
    }

    #[tokio::test]
    async fn garbage_payloads_never_panic() {
        let (alice, bob, _relay, _, _) = world().await;
        let (a_priv, _) = alice.store.load_identity().unwrap().nostr_keys().unwrap();
        let b_nostr = bob.store.load_identity().unwrap().nostr_keys().unwrap().1;
        let payloads: Vec<Vec<u8>> = vec![
            vec![], vec![TYPE_INITIAL], vec![TYPE_MESSAGE], vec![0x7f, 1, 2, 3],
            [vec![TYPE_INITIAL], vec![0u8; 200]].concat(),
            [vec![TYPE_MESSAGE], vec![0u8; 39]].concat(),
            [vec![TYPE_MESSAGE], vec![0u8; 500]].concat(),
            [vec![TYPE_INITIAL], vec![0xff; 5000]].concat(),
        ];
        let evs: Vec<NostrEvent> = payloads.iter()
            .map(|p| build_message_event(&a_priv, &b_nostr, p).unwrap()).collect();
        let r = receive(&bob.store, &StaticRelay(evs), 0).await.unwrap();
        assert!(r.messages.is_empty());
    }

    // ── simultaneous initiation ─────────────────────────────

    #[tokio::test]
    async fn simultaneous_handshakes_converge_on_one_session() {
        let (alice, bob, relay, bob_c, alice_c) = world().await;
        publish_alice_bundle(&alice, &relay).await;

        // both start a conversation before either has read the other's message
        send_text(&alice.store, &relay, &bob_c, "alice first").await.unwrap();
        send_text(&bob.store, &relay, &alice_c, "bob first").await.unwrap();

        let ra = recv(&alice, &relay).await;
        let rb = recv(&bob, &relay).await;
        // neither first message is lost
        assert_eq!(texts(&ra), ["bob first"]);
        assert_eq!(texts(&rb), ["alice first"]);

        // and the conversation then works both ways
        let (small, large) = if alice.store.load_identity().unwrap().identity.ik_dh_pub
            < bob.store.load_identity().unwrap().identity.ik_dh_pub { (&alice, &bob) } else { (&bob, &alice) };
        let (small_c, large_c) = if std::ptr::eq(small, &alice) { (&bob_c, &alice_c) } else { (&alice_c, &bob_c) };

        send_text(&small.store, &relay, small_c, "from the smaller key").await.unwrap();
        assert_eq!(texts(&recv(large, &relay).await), ["from the smaller key"]);
        send_text(&large.store, &relay, large_c, "reply from the larger key").await.unwrap();
        assert_eq!(texts(&recv(small, &relay).await), ["reply from the larger key"]);
    }
}
