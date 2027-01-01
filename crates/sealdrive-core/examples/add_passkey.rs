//! For the tests of the web app: adds a passkey to a vault. The web app opens vaults with passkeys, but no app adds them.
//!
//! `add_passkey VAULT_FOLDER PASSWORD RP_ID CREDENTIAL_ID PRF_SALT PRF_OUTPUT` (the last three in hexadecimal)

use std::sync::Arc;

use sealdrive_core::clock::SystemClock;
use sealdrive_core::hex;
use sealdrive_core::localstore::MemoryLocalStore;
use sealdrive_core::storage::LocalFsBackend;
use sealdrive_core::{Credential, LockedVault, SlotSpec, VaultOptions};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [folder, password, rp_id, credential_id, prf_salt, prf_output] = args.as_slice() else { return Err("6 arguments expected".into()) };
    let local = Arc::new(MemoryLocalStore::default());
    let locked = LockedVault::open(Arc::new(LocalFsBackend::new(folder))).await?;
    let vault = locked.unlock(Credential::Password(password.clone()), local, VaultOptions::new("Passkey", Arc::new(SystemClock))).await?;
    let slot = SlotSpec::Passkey {
        rp_id: rp_id.clone(),
        credential_id: hex::decode(credential_id).ok_or("invalid credential ID")?,
        prf_salt: hex::decode(prf_salt).ok_or("invalid salt")?.try_into().map_err(|_| "the salt must be 32 bytes")?,
        prf_output: hex::decode(prf_output).ok_or("invalid PRF output")?,
    };
    vault.add_key_slot(slot, None).await?;
    Ok(())
}
