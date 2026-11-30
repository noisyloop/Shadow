//! `shadow send <contact>` — open an interactive TUI session or send a single message

use anyhow::{anyhow, Result};

use crate::{
    messaging::{send_text, SendKind},
    store::Store,
    transport::nostr::{RelayClient, DEFAULT_RELAY},
    tui,
};

pub async fn run(contact_name: &str, message: Option<&str>, relay_url: Option<&str>) -> Result<()> {
    let store = Store::open()?;
    let contact = store
        .get_contact(contact_name)?
        .ok_or_else(|| anyhow!("Unknown contact '{}'. Use `shadow add` first.", contact_name))?;
    let relay_url = relay_url.unwrap_or(DEFAULT_RELAY);

    match message {
        Some(text) => {
            let relay = RelayClient::new(relay_url);
            match send_text(&store, &relay, &contact, text).await? {
                SendKind::Handshake => println!(
                    "Secure session established with '{}'. Message sent via {relay_url}.",
                    contact.name
                ),
                SendKind::Message => println!("Message sent via {relay_url}."),
            }
        }
        None => tui::run_session(store, contact, relay_url.to_string()).await?,
    }
    Ok(())
}
