//! The marker of a vault is written once, but can be lost: deleted by mistake, or left out of a backup. The vault still opens
//! (`LockedVault::open`), and the marker is written again.

use super::{EngineState, Vault};
use crate::error::{Error, Result};
use crate::format::MARKER_NAME;
use crate::format::marker::{Marker, StoredMarker};
use crate::storage::{DynBackend, StorageError};

/// The time between two checks in an open session. A marker that is missing at two of them is written again: at once, that
/// could be in a folder that someone is deleting, file by file.
const CHECK_MS: u64 = 10 * 60_000;

/// What a session knows about the marker.
#[derive(Default)]
pub(crate) struct MarkerWatch {
    /// 0 before the first check.
    checked_ms: u64,
    /// Since when it is missing or damaged. 0 if it already was when the vault was opened: then it is written at once.
    missing_since: Option<u64>,
    /// A newer version of `SealDrive` has changed the layout of the vault.
    pub newer: bool,
}

impl MarkerWatch {
    pub(super) const fn missing(&self) -> bool {
        self.missing_since.is_some()
    }

    /// The next sync checks the marker, and writes it again if needed.
    pub(super) const fn reset(&mut self) {
        self.checked_ms = 0;
        self.missing_since = None;
    }
}

impl EngineState {
    /// Whether the checkpoint in use is in the storage: a marker is only written where the vault is, and not where a newer
    /// version may have removed it.
    fn may_restore_marker(&self) -> bool {
        !self.needs_update() && self.base.as_ref().is_some_and(|b| self.listed_checkpoints.contains(&b.id))
    }
}

impl Vault {
    /// Reads the marker again, once in a while. Returns it if it has to be written again. Fails if another vault took the
    /// place of this one, but not if the marker can't be read: the storage has just answered, and this session has no need
    /// for this file.
    pub(super) async fn check_marker(&self, now: u64) -> Result<Option<StoredMarker>> {
        // For an offline copy, `replicate` looks at the storage.
        if self.is_offline_copy() || {
            let checked = self.inner.st.lock().marker.checked_ms;
            checked != 0 && now.abs_diff(checked) < CHECK_MS
        } {
            return Ok(None);
        }
        match StoredMarker::from_read(self.inner.backend.get(MARKER_NAME).await) {
            Ok(found) => self.note_marker(found, now),
            Err(Error::UpdateRequired) => {
                self.inner.st.lock().marker = MarkerWatch { checked_ms: now, missing_since: None, newer: true };
                Ok(None)
            }
            // Not proof that it is lost.
            Err(_) => {
                self.inner.st.lock().marker.checked_ms = now;
                Ok(None)
            }
        }
    }

    pub(super) fn note_marker(&self, found: StoredMarker, now: u64) -> Result<Option<StoredMarker>> {
        let mut st = self.inner.st.lock();
        let first = st.marker.checked_ms == 0;
        let missing_since = match &found {
            StoredMarker::Valid(m) if m.vault_id == self.inner.vault_id => None,
            StoredMarker::Valid(_) => return Err(StorageError::Unavailable("another vault is at this location now".into()).into()),
            StoredMarker::Missing | StoredMarker::Damaged => Some(st.marker.missing_since.unwrap_or(if first { 0 } else { now })),
        };
        st.marker = MarkerWatch { checked_ms: now, missing_since, newer: false };
        Ok(missing_since.is_some_and(|since| now.saturating_sub(since) >= CHECK_MS).then_some(found))
    }

    /// Writes a lost marker again. A failure is not one of the sync: the vault works without it, and the report says it.
    pub(super) async fn restore_marker(&self, storage: &DynBackend, lost: &StoredMarker) {
        if !self.inner.st.lock().may_restore_marker() {
            return;
        }
        // `put` never replaces anything.
        if matches!(lost, StoredMarker::Damaged) && storage.delete(MARKER_NAME).await.is_err() {
            return;
        }
        let marker = Marker::restored(self.inner.vault_id).to_bytes();
        if matches!(storage.put(MARKER_NAME, marker).await, Ok(()) | Err(StorageError::AlreadyExists(_))) {
            self.inner.st.lock().marker.missing_since = None;
        }
    }
}
