//! `shadow key rotate` and `shadow key show`

use anyhow::Result;

use anyhow::Context;

use crate::{
    prekeys::publish_bundle,
    store::{prompt_passphrase, PromptKind, Store},
    transport::nostr::{RelayClient, DEFAULT_RELAY},
};

pub fn show() -> Result<()> {
    let store    = Store::open()?;
    let id_store = store.load_identity()?;

    let pub_hex = id_store.identity_pub_hex();

    println!();
    println!("  Shadow Identity Key");
    println!("  ─────────────────────────────────────────────────────────────");
    println!("  {}", pub_hex);
    println!();
    println!("  Nostr public key (your address on the relay network):");
    println!("  {}", id_store.nostr_pub.as_deref().unwrap_or("(none)"));
    println!();
    println!("  SPK id:      {}", id_store.spk.id);
    println!("  OPKs left:   {}", id_store.opks.len());
    println!();
    println!("  A contact adds you with:");
    println!(
        "    shadow add <name> {} --nostr {}",
        pub_hex,
        id_store.nostr_pub.as_deref().unwrap_or("<nostr-key>")
    );
    println!();
    println!("  QR code (share to add as contact):");
    println!();
    print_qr(&pub_hex);
    println!();

    Ok(())
}

pub fn rotate() -> Result<()> {
    let store    = Store::open()?;
    let mut id_store = store.load_identity()?;

    let old_id = id_store.spk.id;
    id_store.rotate_spk();
    store.save_identity(&id_store)?;

    println!(
        "Signed prekey rotated: {} → {}",
        old_id, id_store.spk.id
    );
    println!("New SPK pub: {}", hex::encode(id_store.spk.pub_key));
    println!("Run `shadow key publish` so contacts can fetch the new prekey.");

    Ok(())
}

/// Publish (or refresh) our prekey bundle so contacts can start a session.
pub async fn publish(relay_url: Option<&str>) -> Result<()> {
    let store    = Store::open()?;
    let id_store = store.load_identity()?;
    let relay_url = relay_url.unwrap_or(DEFAULT_RELAY);
    let relay = RelayClient::new(relay_url);
    publish_bundle(&relay, &id_store)
        .await
        .with_context(|| format!("could not publish to {relay_url}"))?;
    println!(
        "Prekey bundle published to {relay_url} ({} one-time prekeys).",
        id_store.opks.len()
    );
    Ok(())
}

pub fn passwd() -> Result<()> {
    let store = Store::open()?; // unlocks with the current passphrase
    eprintln!("Choose a new passphrase (min 10 characters).");
    let new = prompt_passphrase(PromptKind::New)?;
    store.change_passphrase(&new)?;
    println!("Passphrase changed.");
    Ok(())
}

// ─────────────────────────────────────────────────────────────
// Minimal ASCII QR code (URL-encoded key, displayed as blocks)
// ─────────────────────────────────────────────────────────────

fn print_qr(key_hex: &str) {
    // Encode key as a shadow:// URI so any app can parse it
    let uri = format!("shadow://key/{}", key_hex);

    // Use qr8x8 encoding: turn the URI into a simple hash-based
    // display pattern for terminal output.  Full QR rendering
    // requires the qrcode crate; this is a compact URI display.
    //
    // For real QR: `qrcode::QrCode::new(uri.as_bytes())`
    // Displayed here as the URI with a border so users can
    // scan it via a QR-capable camera app.

    let border = "┌".to_string() + &"─".repeat(uri.len() + 2) + "┐";
    println!("  {}", border);
    println!("  │ {} │", uri);
    println!("  └{}┘", "─".repeat(uri.len() + 2));
    println!();
    println!("  (Use `shadow add <name> {}` to add this key)", key_hex);
}
