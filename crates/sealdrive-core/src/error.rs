use crate::storage::StorageError;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("name conflict: {0}")]
    NameConflict(String),
    #[error("invalid name: {0}")]
    InvalidName(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("wrong password, recovery key or passkey")]
    WrongCredentials,
    #[error("storage error: {0}")]
    Storage(#[source] StorageError),
    #[error("integrity error: {0}")]
    Integrity(String),
    #[error("content is not available yet (sync in progress)")]
    ContentPending,
    /// One object, maybe damaged. For the whole vault, see `UpdateRequired`.
    #[error("a newer version of SealDrive is needed to read this: {0}")]
    Unsupported(String),
    #[error("format error: {0}")]
    Format(String),
    #[error("the vault's master key was changed on another device; lock the vault, then unlock it again with its new password")]
    UnknownKeyEpoch,
    /// This version could delete what it doesn't know, or lose it in its next checkpoint: it only reads (spec 02 §8).
    #[error("a newer version of SealDrive has changed this vault; update this app to go on")]
    UpdateRequired,
    #[error("the storage shows an older state of this vault than this device has already seen; check it, then accept the current state to continue")]
    RollbackSuspected,
    /// Half of a content and half of another would be saved as one version (spec 08 §3).
    #[error("the file changed while it was being read; it was not saved")]
    SourceChanged,
    /// The password check needs a fixed amount of memory (spec 04 §3).
    #[error(
        "this device doesn't have the {mib} MiB of free memory that checking a password needs; close other apps or tabs, or use the recovery key or a passkey"
    )]
    OutOfMemory { mib: u32 },
    #[error("{0}")]
    Other(String),
}

/// Appended to the message of a save that failed after it may have been stored (spec 08 §9).
const OUTCOME_UNKNOWN: &str = "; the change is kept on this device and may still be applied at the next sync: check before retrying";

impl Error {
    /// Marks the failure of a save that may still be applied later, from its local journal. The variant is kept, so that
    /// callers can still tell an unreachable storage from a refused change.
    pub(crate) fn outcome_unknown(self) -> Self {
        if self.is_outcome_unknown() {
            return self;
        }
        let note = |m: String| format!("{m}{OUTCOME_UNKNOWN}");
        match self {
            Self::Storage(s) => Self::Storage(match s {
                StorageError::NotFound(m) => StorageError::NotFound(note(m)),
                StorageError::AlreadyExists(m) => StorageError::AlreadyExists(note(m)),
                StorageError::Unavailable(m) => StorageError::Unavailable(note(m)),
                StorageError::PermissionDenied(m) => StorageError::PermissionDenied(note(m)),
                StorageError::InvalidName(m) => StorageError::InvalidName(note(m)),
                StorageError::Io(m) => StorageError::Io(note(m)),
                StorageError::TooLarge(m) => StorageError::TooLarge(note(m)),
            }),
            Self::Integrity(m) => Self::Integrity(note(m)),
            Self::Format(m) => Self::Format(note(m)),
            Self::Other(m) => Self::Other(note(m)),
            e => Self::Other(note(e.to_string())),
        }
    }

    /// The save failed, but may still be applied at the next sync: retrying it could make the change twice.
    pub fn is_outcome_unknown(&self) -> bool {
        self.to_string().ends_with(OUTCOME_UNKNOWN)
    }

    pub fn format(msg: impl Into<String>) -> Self {
        Self::Format(msg.into())
    }
    pub fn integrity(msg: impl Into<String>) -> Self {
        Self::Integrity(msg.into())
    }
}

impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        match e {
            // The object is damaged, like one that can't be parsed. The storage has no problem.
            StorageError::TooLarge(_) => Self::Format(e.to_string()),
            e => Self::Storage(e),
        }
    }
}

impl From<minicbor::decode::Error> for Error {
    fn from(e: minicbor::decode::Error) -> Self {
        Self::Format(format!("cbor: {e}"))
    }
}

impl<E: std::fmt::Display> From<minicbor::encode::Error<E>> for Error {
    fn from(e: minicbor::encode::Error<E>) -> Self {
        Self::Format(format!("cbor encode: {e}"))
    }
}
