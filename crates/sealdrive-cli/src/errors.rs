//! Stable error codes and exit codes, for scripts.

use std::fmt;

use sealdrive_core::Error;
use sealdrive_core::storage::StorageError;

/// The code in the JSON error, and the exit code of the process. 2 is a wrong usage (clap), 3 is `verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Kind {
    pub code: &'static str,
    pub exit: i32,
}

impl Kind {
    const fn new(code: &'static str, exit: i32) -> Self {
        Self { code, exit }
    }

    pub(crate) fn of(e: &anyhow::Error) -> Self {
        if let Some(e) = e.downcast_ref::<CliError>() {
            return e.kind();
        }
        if let Some(e) = e.downcast_ref::<Error>() {
            return Self::of_core(e);
        }
        if let Some(e) = e.downcast_ref::<std::io::Error>() {
            // A local file that `get` won't replace.
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                return Self::new("name_conflict", 5);
            }
            return Self::new("io", 1);
        }
        Self::new("error", 1)
    }

    const fn of_core(e: &Error) -> Self {
        match e {
            Error::NotFound(_) => Self::new("not_found", 4),
            Error::NameConflict(_) => Self::new("name_conflict", 5),
            Error::WrongCredentials => Self::new("wrong_credentials", 6),
            Error::Storage(StorageError::PermissionDenied(_)) => Self::new("permission_denied", 7),
            Error::Storage(StorageError::Unavailable(_)) => Self::new("storage_unavailable", 8),
            // A missing object is a damaged or incomplete vault, not a path that doesn't exist.
            Error::Storage(_) => Self::new("storage", 1),
            Error::InvalidName(_) => Self::new("invalid_name", 1),
            Error::InvalidArgument(_) => Self::new("invalid_argument", 1),
            Error::Integrity(_) | Error::Format(_) => Self::new("integrity", 1),
            Error::ContentPending => Self::new("content_pending", 1),
            Error::Unsupported(_) => Self::new("unsupported", 1),
            Error::UnknownKeyEpoch => Self::new("key_changed", 1),
            Error::UpdateRequired => Self::new("update_required", 1),
            Error::RollbackSuspected => Self::new("rollback_suspected", 1),
            Error::SourceChanged => Self::new("source_changed", 1),
            Error::OutOfMemory { .. } => Self::new("out_of_memory", 1),
            Error::Other(_) => Self::new("error", 1),
        }
    }
}

/// Errors of the command line itself.
#[derive(Debug)]
pub(crate) enum CliError {
    /// Not `not_found`, which tells scripts that a path doesn't exist in the vault.
    VaultNotFound(String),
    /// Some files of a transfer failed. `kind` is their common cause when nothing at all was transferred.
    Transfer { message: String, cause: Option<Kind> },
    /// A part of the maintenance could not be done.
    Maintenance(String),
}

impl CliError {
    fn kind(&self) -> Kind {
        match self {
            Self::VaultNotFound(_) => Kind::new("vault_not_found", 1),
            Self::Transfer { cause, .. } => cause.unwrap_or(Kind::new("partial", 1)),
            Self::Maintenance(_) => Kind::new("partial", 1),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VaultNotFound(message) | Self::Transfer { message, .. } | Self::Maintenance(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

/// For the first access to a vault.
pub(crate) fn opening_vault(e: Error) -> anyhow::Error {
    match e {
        Error::NotFound(message) => CliError::VaultNotFound(message).into(),
        e => e.into(),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context, anyhow};

    use super::*;

    #[test]
    fn codes_survive_added_context() {
        let kind = |e: Error| {
            let k = Kind::of(&Err::<(), _>(e).context("uploading a file").expect_err("still an error"));
            (k.code, k.exit)
        };
        assert_eq!(kind(Error::NotFound("/a".into())), ("not_found", 4));
        assert_eq!(kind(Error::NameConflict("a".into())), ("name_conflict", 5));
        assert_eq!(kind(Error::WrongCredentials), ("wrong_credentials", 6));
        assert_eq!(kind(StorageError::PermissionDenied("x".into()).into()), ("permission_denied", 7));
        assert_eq!(kind(StorageError::Unavailable("x".into()).into()), ("storage_unavailable", 8));
        assert_eq!(Kind::of(&anyhow!("anything")), Kind::new("error", 1));
    }

    #[test]
    fn only_a_missing_path_is_not_found() {
        assert_eq!(Kind::of(&Error::from(StorageError::NotFound("packs/x".into())).into()).exit, 1);
        let missing_vault = Kind::of(&opening_vault(Error::NotFound("no vault".into())));
        assert_eq!((missing_vault.code, missing_vault.exit), ("vault_not_found", 1));
    }
}
