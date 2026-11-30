//! Shadow — Nostr relay transport (Rust)
//!
//! Signed Nostr events (BIP340 Schnorr on secp256k1, via `k256`) and a small
//! relay abstraction so the messaging logic can run against a real WebSocket
//! relay or an in-memory one in tests.
//!
//! Event kinds used by Shadow:
//!   * `SHADOW_KIND` (14)        — a Shadow message addressed to a recipient (`p` tag)
//!   * `BUNDLE_KIND` (30078)     — replaceable event holding a prekey bundle
//!                                 (`d` tag = `BUNDLE_D_TAG`); NIP-78 app data

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio_tungstenite::{connect_async, tungstenite::Message};

pub type NostrPrivKey = [u8; 32];
pub type NostrPubKey  = [u8; 32];

pub const DEFAULT_RELAY: &str = "wss://relay.damus.io";
pub const SHADOW_KIND: u32 = 14;
pub const BUNDLE_KIND: u32 = 30078;
pub const BUNDLE_D_TAG: &str = "shadow-prekey-bundle-v1";

const RELAY_TIMEOUT: Duration = Duration::from_secs(10);

// ─────────────────────────────────────────────────────────────
// Keys (BIP340)
// ─────────────────────────────────────────────────────────────

/// Generate a Nostr keypair. Returns (private key, x-only public key).
pub fn generate_nostr_keypair() -> (NostrPrivKey, NostrPubKey) {
    let sk = SigningKey::random(&mut OsRng);
    let mut priv_bytes = [0u8; 32];
    priv_bytes.copy_from_slice(&sk.to_bytes());
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&sk.verifying_key().to_bytes());
    (priv_bytes, pub_bytes)
}

/// x-only public key for a private key.
#[cfg(test)]
pub fn nostr_pub_from_priv(priv_key: &NostrPrivKey) -> Result<NostrPubKey> {
    let sk = SigningKey::from_bytes(priv_key).map_err(|_| anyhow!("invalid Nostr private key"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&sk.verifying_key().to_bytes());
    Ok(out)
}

// ─────────────────────────────────────────────────────────────
// Nostr event
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id:         String,
    pub pubkey:     String,
    pub created_at: u64,
    pub kind:       u32,
    pub tags:       Vec<Vec<String>>,
    pub content:    String,
    pub sig:        String,
}

impl NostrEvent {
    /// NIP-01 canonical serialisation that is hashed to form the event id.
    pub fn canonical(&self) -> String {
        json!([0, self.pubkey, self.created_at, self.kind, self.tags, self.content]).to_string()
    }

    pub fn compute_id(&self) -> String {
        hex::encode(Sha256::digest(self.canonical().as_bytes()))
    }

    pub fn verify_id(&self) -> bool {
        self.compute_id() == self.id
    }

    /// Verify the BIP340 signature over the event id. Does not check the id.
    pub fn verify_sig(&self) -> bool {
        let (Ok(id), Ok(pk), Ok(sig)) = (
            hex::decode(&self.id),
            hex::decode(&self.pubkey),
            hex::decode(&self.sig),
        ) else {
            return false;
        };
        let (Ok(vk), Ok(sig)) = (VerifyingKey::from_bytes(&pk), Signature::try_from(sig.as_slice()))
        else {
            return false;
        };
        vk.verify_prehash(&id, &sig).is_ok()
    }

    /// Both the id (content integrity) and the signature (authorship) hold.
    /// Anything received from a relay must pass this before it is trusted.
    pub fn verify(&self) -> bool {
        self.id.len() == 64 && self.verify_id() && self.verify_sig()
    }

    /// First tag value for `name` (e.g. "p", "d").
    pub fn tag_value(&self, name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some(name))
            .and_then(|t| t.get(1))
            .map(String::as_str)
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Build and sign an event.
pub fn build_signed_event(
    priv_key: &NostrPrivKey,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
) -> Result<NostrEvent> {
    let sk = SigningKey::from_bytes(priv_key).map_err(|_| anyhow!("invalid Nostr private key"))?;
    let mut ev = NostrEvent {
        id:         String::new(),
        pubkey:     hex::encode(sk.verifying_key().to_bytes()),
        created_at: now_unix(),
        kind,
        tags,
        content,
        sig:        String::new(),
    };
    ev.id = ev.compute_id();
    let mut aux = [0u8; 32];
    OsRng.fill_bytes(&mut aux);
    let id_bytes = hex::decode(&ev.id)?;
    let sig = sk.sign_raw(&id_bytes, &aux).map_err(|_| anyhow!("Schnorr signing failed"))?;
    ev.sig = hex::encode(sig.to_bytes());
    Ok(ev)
}

/// A signed kind-14 event carrying a Shadow message payload for `recipient_pub`.
pub fn build_message_event(
    priv_key: &NostrPrivKey,
    recipient_pub: &NostrPubKey,
    payload: &[u8],
) -> Result<NostrEvent> {
    build_signed_event(
        priv_key,
        SHADOW_KIND,
        vec![vec!["p".into(), hex::encode(recipient_pub)]],
        B64.encode(payload),
    )
}

pub fn decode_event_payload(event: &NostrEvent) -> Result<Vec<u8>> {
    B64.decode(&event.content).map_err(|e| anyhow!("Base64 decode: {e}"))
}

// ─────────────────────────────────────────────────────────────
// Filters
// ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub kinds:   Vec<u32>,
    pub authors: Vec<String>, // hex pubkeys
    pub p_tags:  Vec<String>, // "#p"
    pub d_tags:  Vec<String>, // "#d"
    pub since:   Option<u64>,
    pub limit:   Option<u32>,
}

impl Filter {
    pub fn to_json(&self) -> Value {
        let mut m = serde_json::Map::new();
        if !self.kinds.is_empty()   { m.insert("kinds".into(),   json!(self.kinds)); }
        if !self.authors.is_empty() { m.insert("authors".into(), json!(self.authors)); }
        if !self.p_tags.is_empty()  { m.insert("#p".into(),      json!(self.p_tags)); }
        if !self.d_tags.is_empty()  { m.insert("#d".into(),      json!(self.d_tags)); }
        if let Some(s) = self.since { m.insert("since".into(),   json!(s)); }
        if let Some(l) = self.limit { m.insert("limit".into(),   json!(l)); }
        Value::Object(m)
    }

    /// Does `ev` satisfy this filter? (Used by the in-memory relay and as a
    /// client-side check so a relay cannot hand us events we did not ask for.)
    pub fn matches(&self, ev: &NostrEvent) -> bool {
        let tag_in = |name: &str, wanted: &[String]| {
            wanted.is_empty()
                || ev.tags.iter().any(|t| {
                    t.first().map(String::as_str) == Some(name)
                        && t.get(1).map(|v| wanted.contains(v)).unwrap_or(false)
                })
        };
        (self.kinds.is_empty() || self.kinds.contains(&ev.kind))
            && (self.authors.is_empty() || self.authors.contains(&ev.pubkey))
            && tag_in("p", &self.p_tags)
            && tag_in("d", &self.d_tags)
            && self.since.map(|s| ev.created_at >= s).unwrap_or(true)
    }
}

// ─────────────────────────────────────────────────────────────
// Relay abstraction
// ─────────────────────────────────────────────────────────────

/// Minimal relay interface used by the messaging layer.
pub trait Relay {
    /// Publish a signed event. Errors if the relay rejects it or does not
    /// acknowledge it.
    fn publish(&self, event: &NostrEvent) -> impl std::future::Future<Output = Result<()>>;
    /// Fetch stored events matching `filter`. Implementations must only
    /// return events that pass `NostrEvent::verify` and match the filter.
    fn fetch(&self, filter: &Filter) -> impl std::future::Future<Output = Result<Vec<NostrEvent>>>;
}

/// WebSocket Nostr relay.
pub struct RelayClient {
    pub url: String,
}

impl RelayClient {
    pub fn new(url: &str) -> Self {
        RelayClient { url: url.to_string() }
    }
}

impl Relay for RelayClient {
    async fn publish(&self, event: &NostrEvent) -> Result<()> {
        let (mut ws, _) = connect_async(&self.url).await
            .map_err(|e| anyhow!("WebSocket connect to {} failed: {e}", self.url))?;
        ws.send(Message::Text(json!(["EVENT", event]).to_string().into())).await
            .map_err(|e| anyhow!("Send failed: {e}"))?;

        // Wait for ["OK", <id>, <accepted>, <message>] so a rejection is not silent.
        let result = tokio::time::timeout(RELAY_TIMEOUT, async {
            while let Some(msg) = ws.next().await {
                let Message::Text(raw) = msg.map_err(|e| anyhow!("Receive failed: {e}"))? else { continue };
                let Ok(v) = serde_json::from_str::<Value>(&raw) else { continue };
                let Some(arr) = v.as_array() else { continue };
                if arr.first().and_then(Value::as_str) == Some("OK")
                    && arr.get(1).and_then(Value::as_str) == Some(event.id.as_str())
                {
                    return if arr.get(2).and_then(Value::as_bool) == Some(true) {
                        Ok(())
                    } else {
                        let why = arr.get(3).and_then(Value::as_str).unwrap_or("no reason given");
                        Err(anyhow!("relay rejected event: {why}"))
                    };
                }
            }
            Err(anyhow!("relay closed the connection without acknowledging the event"))
        })
        .await;
        ws.close(None).await.ok();
        match result {
            Ok(r) => r,
            Err(_) => bail!("timed out waiting for the relay to acknowledge the event"),
        }
    }

    async fn fetch(&self, filter: &Filter) -> Result<Vec<NostrEvent>> {
        let (mut ws, _) = connect_async(&self.url).await
            .map_err(|e| anyhow!("WebSocket connect to {} failed: {e}", self.url))?;
        ws.send(Message::Text(json!(["REQ", "shadow", filter.to_json()]).to_string().into())).await?;

        let mut events = Vec::new();
        let _ = tokio::time::timeout(RELAY_TIMEOUT, async {
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Text(raw) = msg else { continue };
                let Ok(v) = serde_json::from_str::<Value>(&raw) else { continue };
                let Some(arr) = v.as_array() else { continue };
                match arr.first().and_then(Value::as_str) {
                    Some("EVENT") if arr.len() >= 3 => {
                        if let Ok(ev) = serde_json::from_value::<NostrEvent>(arr[2].clone()) {
                            // A relay is untrusted: only accept authentic events we asked for.
                            if ev.verify() && filter.matches(&ev) {
                                events.push(ev);
                            }
                        }
                    }
                    Some("EOSE") => break,
                    _ => {}
                }
            }
        })
        .await;
        ws.close(None).await.ok();
        Ok(events)
    }
}

// ─────────────────────────────────────────────────────────────
// In-memory relay (tests)
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
pub mod memory {
    use super::*;
    use std::sync::Mutex;

    /// An in-process relay with real Nostr semantics for the parts Shadow uses:
    /// signature checking, replaceable events (kinds 30000–39999 keyed by
    /// pubkey+kind+d), and filter matching.
    #[derive(Default)]
    pub struct MemoryRelay {
        pub events: Mutex<Vec<NostrEvent>>,
    }

    impl MemoryRelay {
        pub fn new() -> Self { Self::default() }

        /// Test hook: inject an arbitrary event, bypassing validation
        /// (models a malicious relay).
        pub fn inject(&self, ev: NostrEvent) {
            self.events.lock().unwrap().push(ev);
        }

        pub fn count(&self, kind: u32) -> usize {
            self.events.lock().unwrap().iter().filter(|e| e.kind == kind).count()
        }
    }

    impl Relay for MemoryRelay {
        async fn publish(&self, event: &NostrEvent) -> Result<()> {
            if !event.verify() {
                bail!("relay rejected event: invalid id or signature");
            }
            let mut evs = self.events.lock().unwrap();
            if (30000..40000).contains(&event.kind) {
                let d = event.tag_value("d").unwrap_or("").to_string();
                evs.retain(|e| {
                    !(e.kind == event.kind
                        && e.pubkey == event.pubkey
                        && e.tag_value("d").unwrap_or("") == d)
                });
            }
            evs.push(event.clone());
            Ok(())
        }

        async fn fetch(&self, filter: &Filter) -> Result<Vec<NostrEvent>> {
            let evs = self.events.lock().unwrap();
            let mut out: Vec<NostrEvent> = evs
                .iter()
                .filter(|e| e.verify() && filter.matches(e))
                .cloned()
                .collect();
            out.sort_by_key(|e| e.created_at);
            if let Some(l) = filter.limit {
                let l = l as usize;
                if out.len() > l { out = out.split_off(out.len() - l); }
            }
            Ok(out)
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn h32(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    /// Official BIP340 test vector #0 (bips/bip-0340/test-vectors.csv).
    #[test]
    fn bip340_official_vector() {
        let sk_bytes = h32("0000000000000000000000000000000000000000000000000000000000000003");
        let want_pk  = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
        let want_sig = "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0";

        let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
        assert_eq!(hex::encode(sk.verifying_key().to_bytes()), want_pk);
        assert_eq!(hex::encode(nostr_pub_from_priv(&sk_bytes).unwrap()), want_pk);

        let msg = [0u8; 32];
        let sig = sk.sign_raw(&msg, &[0u8; 32]).unwrap();
        assert_eq!(hex::encode(sig.to_bytes()), want_sig);
        let vk = VerifyingKey::from_bytes(&hex::decode(want_pk).unwrap()).unwrap();
        vk.verify_prehash(&msg, &sig).unwrap();
    }

    #[test]
    fn signed_event_roundtrip_and_tamper_detection() {
        let (sk, pk) = generate_nostr_keypair();
        let (_, other_pk) = generate_nostr_keypair();
        let ev = build_message_event(&sk, &other_pk, b"payload").unwrap();
        assert_eq!(ev.pubkey, hex::encode(pk));
        assert!(ev.verify());
        assert_eq!(decode_event_payload(&ev).unwrap(), b"payload");

        // content changed -> id mismatch
        let mut t = ev.clone();
        t.content = B64.encode(b"other");
        assert!(!t.verify());
        // content changed and id recomputed -> signature mismatch
        t.id = t.compute_id();
        assert!(t.verify_id() && !t.verify_sig() && !t.verify());
        // signature from a different key
        let (sk2, _) = generate_nostr_keypair();
        let forged = build_message_event(&sk2, &other_pk, b"payload").unwrap();
        let mut swapped = ev.clone();
        swapped.sig = forged.sig;
        assert!(!swapped.verify());
        // claimed author changed
        let mut spoof = ev.clone();
        spoof.pubkey = hex::encode(other_pk);
        spoof.id = spoof.compute_id();
        assert!(!spoof.verify());
        // garbage
        let mut junk = ev.clone();
        junk.sig = "zz".into();
        assert!(!junk.verify());
    }

    #[test]
    fn filter_matching() {
        let (sk, pk) = generate_nostr_keypair();
        let (_, rpk) = generate_nostr_keypair();
        let ev = build_message_event(&sk, &rpk, b"x").unwrap();
        let f = Filter { kinds: vec![14], p_tags: vec![hex::encode(rpk)], ..Default::default() };
        assert!(f.matches(&ev));
        assert!(!Filter { kinds: vec![1], ..f.clone() }.matches(&ev));
        assert!(!Filter { p_tags: vec![hex::encode(pk)], ..f.clone() }.matches(&ev));
        assert!(!Filter { authors: vec![hex::encode(rpk)], ..f.clone() }.matches(&ev));
        assert!(!Filter { since: Some(ev.created_at + 10), ..f.clone() }.matches(&ev));
        assert_eq!(f.to_json()["kinds"], json!([14]));
    }

    /// An event produced by the Python implementation (transport/nostr.py)
    /// must verify here, proving the two BIP340 implementations interoperate.
    /// See tests/vectors/gen_nostr_vector.py.
    #[test]
    fn python_signed_event_verifies() {
        let v: Value =
            serde_json::from_str(include_str!("../../../tests/vectors/nostr_event_v1.json")).unwrap();
        let ev: NostrEvent = serde_json::from_value(v["event"].clone()).unwrap();
        assert!(ev.verify(), "python-signed event must verify in rust");
        let mut bad = ev.clone();
        bad.content.push('A');
        assert!(!bad.verify());
    }
}
