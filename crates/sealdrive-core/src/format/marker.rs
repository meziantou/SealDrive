//! Plaintext marker `sealdrive.json` and optional public label `labels/<id>.json` (spec 05 §2).

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::format::MARKER_NAME;
use crate::ids::Id;
use crate::storage::{StorageError, StorageResult};

pub const FORMAT: &str = "sealdrive-vault";
pub const LAYOUT: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Marker {
    pub format: String,
    pub layout: u32,
    pub vault_id: Id,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// What is stored in place of the marker.
#[derive(Clone, Debug)]
pub(crate) enum StoredMarker {
    Valid(Marker),
    Missing,
    /// Cut short by a power loss, for example, or on a disk that can't read it any more.
    Damaged,
}

impl StoredMarker {
    /// From the result of reading it. `UpdateRequired` if a newer version changed the layout.
    pub(crate) fn from_read(result: StorageResult<Vec<u8>>) -> Result<Self> {
        match result.map(|bytes| Marker::parse(&bytes)) {
            Ok(Ok(marker)) => Ok(Self::Valid(marker)),
            Ok(Err(Error::Format(_))) | Err(StorageError::Io(_) | StorageError::TooLarge(_)) => Ok(Self::Damaged),
            Ok(Err(e)) => Err(e),
            Err(StorageError::NotFound(_)) => Ok(Self::Missing),
            Err(e) => Err(e.into()),
        }
    }
}

impl Marker {
    pub fn new(vault_id: Id) -> Self {
        Self { created_by: Some(format!("sealdrive/{}", env!("CARGO_PKG_VERSION"))), ..Self::restored(vault_id) }
    }

    /// Replaces a lost marker. Every device writes the same bytes: a synchronized folder gets no conflict copies.
    pub fn restored(vault_id: Id) -> Self {
        Self { format: FORMAT.into(), layout: LAYOUT, vault_id, created_by: None }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        /// What the marker of every layout has.
        #[derive(Deserialize)]
        struct Common {
            format: String,
            layout: u32,
        }
        let damaged = |e| Error::format(format!("{MARKER_NAME}: {e}"));
        let common: Common = serde_json::from_slice(bytes).map_err(damaged)?;
        // Not damage: whatever wrote this file may need it.
        if common.format != FORMAT {
            return Err(Error::Unsupported(format!("{MARKER_NAME} has the format {:?}", common.format)));
        }
        match common.layout {
            0 => Err(Error::format(format!("{MARKER_NAME}: layout 0"))),
            LAYOUT => serde_json::from_slice(bytes).map_err(damaged),
            _ => Err(Error::UpdateRequired),
        }
    }

    #[expect(clippy::expect_used, reason = "serializing strings and integers to JSON cannot fail")]
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).expect("marker json")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicLabel {
    pub label: String,
    pub updated: u64,
}

impl PublicLabel {
    pub fn validate(label: &str) -> Result<String> {
        use unicode_normalization::UnicodeNormalization;
        let l: String = label.nfc().collect();
        let n = l.chars().count();
        if n == 0 || n > 64 || l.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("label must be 1-64 characters without control characters".into()));
        }
        Ok(l)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let l: Self = serde_json::from_slice(bytes).ok()?;
        Self::validate(&l.label).ok().map(|label| Self { label, updated: l.updated })
    }
}
