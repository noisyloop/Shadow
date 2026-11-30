//! Shadow — prekey bundle publication over Nostr.
//!
//! There is no prekey server: a user publishes their bundle as a *replaceable*
//! Nostr event (kind 30078, `d` = `shadow-prekey-bundle-v1`), signed with their
//! Nostr key. A contact fetches it by author.
//!
//! Trust model (see docs/THREAT_MODEL.md 2.7, 5.1):
//!   * The relay is untrusted. The event signature proves the bundle came from
//!     the holder of the contact's Nostr key; a relay can withhold or replay an
//!     old bundle, but cannot forge one.
//!   * The bundle's identity key must equal the identity key we added the
//!     contact with, so even a compromised Nostr key cannot substitute a
//!     different identity.
//!   * The identity *signing* key is pinned on first fetch; a later change is
//!     refused.
//!
//! One-time prekeys: Nostr has no server that hands out each OPK once, so the
//! bundle carries a pool of OPK public keys and the sender picks one at random.
//! The recipient deletes an OPK when used and republishes the pool. Two senders
//! picking the same OPK is possible but unlikely; the second handshake then
//! cannot be completed and the sender must retry. (Reusing an OPK would only
//! weaken the first-message forward secrecy it exists to provide, so we refuse
//! instead.)

use anyhow::{anyhow, bail, Result};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::identity::PreKeyBundle,
    store::{Contact, IdentityStore},
    transport::nostr::{
        build_signed_event, Filter, NostrEvent, Relay, BUNDLE_D_TAG, BUNDLE_KIND,
    },
};

/// Upper bound on OPKs we will accept in a fetched bundle.
const MAX_OPKS: usize = 200;

#[derive(Debug, Serialize, Deserialize)]
struct OpkEntry {
    id:     u32,
    public: String, // hex, 32 bytes
}

/// JSON carried in the bundle event's `content`.
#[derive(Debug, Serialize, Deserialize)]
struct BundleDoc {
    v:                 u32,
    identity_key:      String,
    identity_sign_key: String,
    spk_id:            u32,
    spk_public:        String,
    spk_signature:     String,
    pq_public:         String,
    pq_signature:      String,
    opks:              Vec<OpkEntry>,
}

/// A fetched, validated bundle ready for `x3dh_send`.
pub struct FetchedBundle {
    pub bundle: PreKeyBundle,
}

fn hex_n<const N: usize>(s: &str, what: &str) -> Result<[u8; N]> {
    hex::decode(s)
        .map_err(|_| anyhow!("bundle field {what} is not valid hex"))?
        .try_into()
        .map_err(|_| anyhow!("bundle field {what} must be {N} bytes"))
}

fn hex_vec(s: &str, what: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|_| anyhow!("bundle field {what} is not valid hex"))
}

/// Build the signed bundle event for the local identity.
pub fn build_bundle_event(id: &IdentityStore) -> Result<NostrEvent> {
    let (nostr_priv, _) = id.nostr_keys()?;
    let spk = &id.spk;
    if spk.pq_pub.is_empty() || spk.pq_signature.is_empty() {
        bail!("signed prekey has no post-quantum key; run any command to upgrade the store first");
    }
    let doc = BundleDoc {
        v: 1,
        identity_key:      hex::encode(id.identity.ik_dh_pub),
        identity_sign_key: hex::encode(id.identity.ik_sign_pub),
        spk_id:            spk.id,
        spk_public:        hex::encode(spk.pub_key),
        spk_signature:     hex::encode(&spk.signature),
        pq_public:         hex::encode(&spk.pq_pub),
        pq_signature:      hex::encode(&spk.pq_signature),
        opks: id
            .opks
            .iter()
            .map(|o| OpkEntry { id: o.id, public: hex::encode(o.pub_key) })
            .collect(),
    };
    build_signed_event(
        &nostr_priv,
        BUNDLE_KIND,
        vec![vec!["d".into(), BUNDLE_D_TAG.into()]],
        serde_json::to_string(&doc)?,
    )
}

/// Publish (or replace) our prekey bundle.
pub async fn publish_bundle<R: Relay>(relay: &R, id: &IdentityStore) -> Result<()> {
    relay.publish(&build_bundle_event(id)?).await
}

/// Fetch and validate `contact`'s prekey bundle.
///
/// Errors if the contact has no Nostr key, the bundle is missing, the author or
/// identity key is not who we expect, or the pinned signing key changed.
pub async fn fetch_bundle<R: Relay>(relay: &R, contact: &Contact) -> Result<FetchedBundle> {
    let author = contact.nostr_pub.as_deref().ok_or_else(|| {
        anyhow!(
            "contact '{}' has no Nostr public key; re-add with `shadow add {} <key> --nostr <nostr-key>`",
            contact.name, contact.name
        )
    })?;

    let events = relay
        .fetch(&Filter {
            kinds:   vec![BUNDLE_KIND],
            authors: vec![author.to_string()],
            d_tags:  vec![BUNDLE_D_TAG.to_string()],
            limit:   Some(5),
            ..Default::default()
        })
        .await?;

    // Never trust the relay's filtering: the author must be the contact, and
    // the newest valid bundle wins.
    let ev = events
        .iter()
        .filter(|e| {
            e.pubkey == author
                && e.kind == BUNDLE_KIND
                && e.tag_value("d") == Some(BUNDLE_D_TAG)
                && e.verify()
        })
        .max_by_key(|e| e.created_at)
        .ok_or_else(|| {
            anyhow!(
                "no prekey bundle found for '{}'. They need to run `shadow key publish` first.",
                contact.name
            )
        })?;

    parse_bundle(&ev.content, contact)
}

fn parse_bundle(content: &str, contact: &Contact) -> Result<FetchedBundle> {
    let doc: BundleDoc =
        serde_json::from_str(content).map_err(|e| anyhow!("malformed prekey bundle: {e}"))?;
    if doc.v != 1 {
        bail!("unsupported prekey bundle version {}", doc.v);
    }
    if doc.opks.len() > MAX_OPKS {
        bail!("prekey bundle carries too many one-time prekeys ({})", doc.opks.len());
    }

    let identity_key: [u8; 32] = hex_n(&doc.identity_key, "identity_key")?;
    if identity_key != contact.ik_dh_pub {
        bail!(
            "prekey bundle identity key does not match the key '{}' was added with. \
             Refusing: possible impersonation.",
            contact.name
        );
    }
    let identity_sign_key: [u8; 32] = hex_n(&doc.identity_sign_key, "identity_sign_key")?;
    if let Some(pinned) = contact.ik_sign_pub {
        if pinned != identity_sign_key {
            bail!(
                "signing key for '{}' changed since it was first seen. Refusing: \
                 verify this contact out-of-band before trusting the new key.",
                contact.name
            );
        }
    }

    // pick one OPK at random (sender side; see module docs)
    let opk = if doc.opks.is_empty() {
        None
    } else {
        let i = (OsRng.next_u32() as usize) % doc.opks.len();
        let e = &doc.opks[i];
        Some((e.id, hex_n::<32>(&e.public, "opk public")?))
    };

    let bundle = PreKeyBundle {
        identity_key,
        identity_sign_key,
        spk_id:        doc.spk_id,
        spk_public:    hex_n(&doc.spk_public, "spk_public")?,
        spk_signature: hex_vec(&doc.spk_signature, "spk_signature")?,
        opk_id:        opk.map(|(id, _)| id),
        opk_public:    opk.map(|(_, p)| p),
        pq_public:     Some(hex_vec(&doc.pq_public, "pq_public")?),
        pq_signature:  Some(hex_vec(&doc.pq_signature, "pq_signature")?),
    };
    Ok(FetchedBundle { bundle })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity::verify_bundle;
    use crate::transport::nostr::{generate_nostr_keypair, memory::MemoryRelay};

    fn contact_for(id: &IdentityStore) -> Contact {
        Contact {
            name: "bob".into(),
            ik_dh_pub: id.identity.ik_dh_pub,
            nostr_pub: id.nostr_pub.clone(),
            added_at: 0,
            ik_sign_pub: None,
        }
    }

    #[tokio::test]
    async fn publish_then_fetch_yields_a_verifiable_hybrid_bundle() {
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        publish_bundle(&relay, &bob).await.unwrap();

        let got = fetch_bundle(&relay, &contact_for(&bob)).await.unwrap().bundle;
        verify_bundle(&got, true).unwrap();
        assert_eq!(got.identity_key, bob.identity.ik_dh_pub);
        assert_eq!(got.spk_id, bob.spk.id);
        // OPK is one from Bob's pool
        let id = got.opk_id.expect("pool had OPKs");
        assert!(bob.opks.iter().any(|o| o.id == id && Some(o.pub_key) == got.opk_public));
    }

    #[tokio::test]
    async fn republishing_replaces_the_old_bundle() {
        let relay = MemoryRelay::new();
        let mut bob = IdentityStore::new();
        publish_bundle(&relay, &bob).await.unwrap();
        bob.rotate_spk();
        let consumed: Vec<u32> = bob.opks.iter().map(|o| o.id).collect();
        for id in &consumed {
            bob.consume_opk(*id);
        }
        publish_bundle(&relay, &bob).await.unwrap();

        assert_eq!(relay.count(BUNDLE_KIND), 1, "replaceable: only the newest remains");
        let got = fetch_bundle(&relay, &contact_for(&bob)).await.unwrap().bundle;
        assert_eq!(got.spk_id, bob.spk.id);
        assert!(got.opk_id.is_none(), "empty pool => no OPK, still hybrid");
        verify_bundle(&got, true).unwrap();
    }

    #[tokio::test]
    async fn missing_bundle_is_a_clear_error() {
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        let err = fetch_bundle(&relay, &contact_for(&bob)).await.err().unwrap();
        assert!(err.to_string().contains("shadow key publish"), "{err}");
    }

    #[tokio::test]
    async fn contact_without_nostr_key_is_a_clear_error() {
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        let mut c = contact_for(&bob);
        c.nostr_pub = None;
        let err = fetch_bundle(&relay, &c).await.err().unwrap();
        assert!(err.to_string().contains("--nostr"), "{err}");
    }

    #[tokio::test]
    async fn bundle_for_a_different_identity_is_refused() {
        // Mallory controls the Nostr key we associated with Bob, but cannot
        // change the identity key we added Bob with.
        let relay = MemoryRelay::new();
        let mallory = IdentityStore::new();
        publish_bundle(&relay, &mallory).await.unwrap();

        let bob_ik = IdentityStore::new().identity.ik_dh_pub;
        let c = Contact {
            name: "bob".into(),
            ik_dh_pub: bob_ik,
            nostr_pub: mallory.nostr_pub.clone(),
            added_at: 0,
            ik_sign_pub: None,
        };
        let err = fetch_bundle(&relay, &c).await.err().unwrap();
        assert!(err.to_string().contains("impersonation"), "{err}");
    }

    #[tokio::test]
    async fn changed_signing_key_is_refused() {
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        publish_bundle(&relay, &bob).await.unwrap();
        let mut c = contact_for(&bob);
        c.ik_sign_pub = Some([7u8; 32]); // pinned earlier to something else
        let err = fetch_bundle(&relay, &c).await.err().unwrap();
        assert!(err.to_string().contains("signing key"), "{err}");
        // and the real pinned key is accepted
        c.ik_sign_pub = Some(bob.identity.ik_sign_pub);
        fetch_bundle(&relay, &c).await.unwrap();
    }

    #[tokio::test]
    async fn relay_cannot_substitute_another_authors_bundle() {
        // Malicious relay answers the query with a bundle authored by someone else.
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        let mallory = IdentityStore::new();
        relay.inject(build_bundle_event(&mallory).unwrap()); // wrong author
        let err = fetch_bundle(&relay, &contact_for(&bob)).await.err().unwrap();
        assert!(err.to_string().contains("no prekey bundle"), "{err}");
    }

    #[tokio::test]
    async fn forged_or_tampered_bundle_events_are_ignored() {
        let relay = MemoryRelay::new();
        let bob = IdentityStore::new();
        let mut ev = build_bundle_event(&bob).unwrap();
        ev.content = ev.content.replace(&hex::encode(bob.spk.pub_key), &"00".repeat(32));
        relay.inject(ev); // id/sig no longer match
        let err = fetch_bundle(&relay, &contact_for(&bob)).await.err().unwrap();
        assert!(err.to_string().contains("no prekey bundle"), "{err}");
    }

    #[tokio::test]
    async fn oversized_or_malformed_bundle_content_is_rejected() {
        let bob = IdentityStore::new();
        let c = contact_for(&bob);
        assert!(parse_bundle("not json", &c).is_err());
        assert!(parse_bundle("{}", &c).is_err());

        let ev = build_bundle_event(&bob).unwrap();
        let mut doc: BundleDoc = serde_json::from_str(&ev.content).unwrap();
        doc.v = 2;
        assert!(parse_bundle(&serde_json::to_string(&doc).unwrap(), &c).is_err());
        doc.v = 1;
        doc.opks = (0..MAX_OPKS as u32 + 1)
            .map(|i| OpkEntry { id: i, public: "00".repeat(32) })
            .collect();
        assert!(parse_bundle(&serde_json::to_string(&doc).unwrap(), &c).is_err());
        doc.opks.clear();
        doc.spk_public = "zz".into();
        assert!(parse_bundle(&serde_json::to_string(&doc).unwrap(), &c).is_err());
    }

    #[tokio::test]
    async fn signing_requires_a_nostr_key() {
        let mut id = IdentityStore::new();
        id.nostr_priv = None;
        assert!(build_bundle_event(&id).is_err());
        let _ = generate_nostr_keypair(); // keep import used
    }
}
