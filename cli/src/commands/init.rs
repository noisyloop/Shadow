//! `shadow init` — generate device identity

use anyhow::Result;

use crate::store::{IdentityStore, Store};

pub fn run() -> Result<()> {
    if Store::exists() {
        eprintln!("Shadow is already initialised. To reset, remove ~/.shadow/");
        return Ok(());
    }
    let store = Store::open_or_create()?;

    let id_store = IdentityStore::new();
    let pub_hex  = id_store.identity_pub_hex();
    store.save_identity(&id_store)?;

    println!("Shadow identity initialised.");
    println!();
    println!("  Identity key (share this to receive messages):");
    println!("  {}", pub_hex);
    println!();
    println!("  Nostr public key (your relay address):");
    println!("  {}", id_store.nostr_pub.as_deref().unwrap_or("(none)"));
    println!();
    println!("  SPK id:   {}", id_store.spk.id);
    println!("  OPKs:     {} generated", id_store.opks.len());
    println!();
    println!("  Store:    {} (encrypted)", crate::store::shadow_dir().display());
    println!();
    println!("  Next: run `shadow key publish` so contacts can message you.");

    Ok(())
}
