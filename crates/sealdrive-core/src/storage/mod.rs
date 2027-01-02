//! Storage abstraction: opaque, immutable, named objects (spec 07).

use std::sync::Arc;

use crate::MaybeSend;
use crate::crypto::{ct_eq, sha256};
use crate::format::{PREFIX_CHECKPOINTS, PREFIX_KEYS, PREFIX_LOGS, PREFIX_PACKS, id_from_name, max_object_len};

mod fault;
#[cfg(not(target_arch = "wasm32"))]
mod localfs;
mod memory;
#[cfg(not(target_arch = "wasm32"))]
mod replica;
mod sim;

pub use fault::FaultBackend;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use localfs::sync_dir;
#[cfg(not(target_arch = "wasm32"))]
pub use localfs::{LocalFsBackend, publish_file, sync_file};
pub use memory::MemoryBackend;
#[cfg(not(target_arch = "wasm32"))]
pub use replica::ReplicaBackend;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use replica::{FileLock, LOCK_DOWNLOAD, LOCK_LISTING, LOCK_SYNC, Listing};
pub use sim::{SimView, SimWorld};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum StorageError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("object already exists: {0}")]
    AlreadyExists(String),
    #[error("storage unavailable: {0}")]
    Unavailable(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("invalid object name: {0}")]
    InvalidName(String),
    #[error("I/O error: {0}")]
    Io(String),
    /// Longer than any object with this kind of name: damaged. It was not read.
    #[error("object too large: {0}")]
    TooLarge(String),
}

pub type StorageResult<T> = Result<T, StorageError>;

/// `TooLarge` if an object of this length can't be one with this name.
pub fn check_len(name: &str, len: u64) -> StorageResult<()> {
    if len > max_object_len(name) { Err(StorageError::TooLarge(name.to_string())) } else { Ok(()) }
}

/// Validates an object name: `/`-separated segments matching `^[a-z0-9][a-z0-9._-]{0,63}$`, at most 4 segments.
pub fn validate_name(name: &str) -> StorageResult<()> {
    let segs: Vec<&str> = name.split('/').collect();
    let ok = name.len() <= 255
        && !segs.is_empty()
        && segs.len() <= 4
        && segs.iter().all(|s| {
            s.len() <= 64
                && s.as_bytes().first().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-')
                && *s != "."
                && *s != ".."
        });
    if ok { Ok(()) } else { Err(StorageError::InvalidName(name.to_string())) }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait Backend: MaybeSend {
    /// Creates `name`. MUST NOT replace an existing object.
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()>;
    /// Like `put`, then reads the object back and compares it. `false` if it is not what was written: nothing may refer to it,
    /// and it may still be there. A backend that knows how to read from the storage itself, not from a cache, does it here.
    async fn put_verified(&self, name: &str, data: Vec<u8>) -> StorageResult<bool> {
        let expected = sha256(&data);
        self.put(name, data).await?;
        match self.get(name).await {
            Ok(stored) => Ok(ct_eq(&sha256(&stored), &expected)),
            Err(StorageError::TooLarge(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }
    /// Reads a whole object. One longer than `max_object_len` is `TooLarge`, without reading the rest in memory.
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>>;
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>>;
    async fn head(&self, name: &str) -> StorageResult<Option<u64>>;
    /// Lists every object whose name starts with `prefix` (recursively). Unordered.
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>>;
    /// Deleting a missing object is a success.
    async fn delete(&self, name: &str) -> StorageResult<()>;

    /// Deletes what interrupted writes have left, and that is no object. Best effort, called by maintenance.
    async fn delete_leftovers(&self) {}

    /// Whether objects of a vault are there, even without its marker: the marker was lost, or has not been synchronized
    /// yet. A vault created over them would treat them as its own leftovers.
    async fn holds_objects(&self) -> StorageResult<bool> {
        for prefix in OBJECT_PREFIXES {
            match self.list(prefix).await {
                Ok(objects) if has_objects(&objects) => return Ok(true),
                Ok(_) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }
}

/// Where a vault keeps its keys and its data.
const OBJECT_PREFIXES: [&str; 4] = [PREFIX_KEYS, PREFIX_LOGS, PREFIX_CHECKPOINTS, PREFIX_PACKS];

/// Not the files that something else keeps in a folder with the same name.
fn has_objects(listed: &[(String, u64)]) -> bool {
    listed.iter().any(|(name, _)| id_from_name(name).is_some())
}

pub type DynBackend = Arc<dyn Backend>;
