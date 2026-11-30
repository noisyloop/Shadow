//! `shadow recv` — fetch, verify and decrypt new messages from a Nostr relay

use anyhow::Result;

use crate::{
    messaging::{receive, refresh_bundle},
    store::Store,
    transport::nostr::{now_unix, RelayClient, DEFAULT_RELAY},
};

pub async fn run(relay_url: Option<&str>, since_hours: u64) -> Result<()> {
    let store = Store::open()?;
    let relay_url = relay_url.unwrap_or(DEFAULT_RELAY);
    let relay = RelayClient::new(relay_url);
    let since = now_unix().saturating_sub(since_hours.saturating_mul(3600));

    let report = receive(&store, &relay, since).await?;

    for m in &report.messages {
        let when = chrono::DateTime::from_timestamp(m.timestamp as i64, 0)
            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
            .unwrap_or_default();
        let note = if m.handshake { "  (new secure session)" } else { "" };
        println!("[{when}] {}: {}{note}", m.contact, m.text);
    }
    for w in &report.warnings {
        eprintln!("warning: {w}");
    }
    if report.messages.is_empty() {
        println!("No new messages.");
    } else {
        println!("\n{} new message(s).", report.messages.len());
    }

    // A one-time prekey was used up: advertise the refreshed pool.
    if report.bundle_dirty {
        match refresh_bundle(&store, &relay).await {
            Ok(()) => println!("Prekey bundle republished."),
            Err(e) => eprintln!("warning: could not republish your prekey bundle: {e:#}"),
        }
    }
    Ok(())
}
