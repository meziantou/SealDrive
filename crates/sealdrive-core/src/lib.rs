//! `SealDrive` core: client-side encrypted vault engine.
//!
//! See the `specs/` folder at the repository root for the full specification.

// In the browser the storage traits are not `Send` (one thread, JS objects), yet the engine shares them with `Arc`
// because native builds need it. `Rc` would only be correct for wasm, so the lint does not apply there.
#![cfg_attr(target_arch = "wasm32", expect(clippy::arc_with_non_send_sync, reason = "Arc is needed by native builds"))]
#![cfg_attr(target_arch = "wasm32", expect(clippy::future_not_send, reason = "wasm32 runs on one thread: the JavaScript storage is not Send"))]
#![forbid(unsafe_code)]

pub mod chunker;
pub mod clock;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod format;
pub mod hex;
pub mod ids;
pub mod localstore;
pub mod padme;
pub mod password;
pub mod state;
pub mod storage;
pub mod view;

pub use engine::keys_api::new_prf_salt;
pub use engine::{
    Batch, CreateOptions, CreatedVault, Credential, DeviceInfo, DraftInfo, FileReader, LockedVault, MaintenanceOptions, MaintenanceReport, NewFile, NodeInfo,
    OnConflict, PublishedDraft, RestoreTarget, Rotation, SlotInfo, SlotSpec, SyncReport, TrashItem, Upload, UploadedVersion, Vault, VaultOptions, VaultStats,
    VerifyReport, VersionInfo, VersionPurge, WriteOptions, normalize_name,
};
#[cfg(not(target_arch = "wasm32"))]
pub use engine::{ReplicationReport, ReplicationStatus, SourceState};
pub use error::{Error, Result};
pub use ids::{ChunkId, Id};

/// Whether the shortcuts of the tests are on: password checks that take no time, faults and clocks set by variables.
///
/// Never in an application: only builds for tests have the feature `insecure-tests`, and they need the variable too.
#[cfg(not(target_arch = "wasm32"))]
pub fn insecure_tests() -> bool {
    cfg!(feature = "insecure-tests") && std::env::var("SEALDRIVE_INSECURE_TEST_KDF").is_ok_and(|v| v == "1")
}

/// Marker for types that must be `Send + Sync` on native targets but not on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> MaybeSend for T {}
#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}
