//! Shared helpers for the fuzz targets.

use sealdrive_core::Id;
use sealdrive_core::crypto::{EpochVmk, VaultKeys};
use zeroize::Zeroizing;

/// Fixed vault keys: the targets decrypt what they encrypted, and fuzz inputs are tried against a real key.
pub fn keys() -> VaultKeys {
    let vmk = EpochVmk { epoch: 1, vmk: Zeroizing::new([7u8; 32]), dedup_only: false };
    VaultKeys::new(Id([1; 16]), vec![vmk], 1, 1).expect("valid key bundle")
}
