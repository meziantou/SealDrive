//! The offline copy (`--offline-copy`): commands work on it, before and after being synchronized with the storage.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use sealdrive_core::storage::{ReplicaBackend, StorageError};
use sealdrive_core::{Error, ReplicationReport, ReplicationStatus, Vault};
use serde_json::json;

use crate::output::{Format, full_time, human_size, printable};
use crate::{Cli, warn_sync};

/// Copied before the progress is shown again.
const STEP: u64 = 256 << 20;

#[derive(Subcommand)]
pub(crate) enum OfflineCmd {
    /// What is not copied yet, in both directions. Doesn't use the storage.
    Status,
    /// Sends the changes made offline, gets those of the other devices, and copies the content of every file.
    Sync,
    /// Deletes the copy. The vault itself is not changed.
    Remove {
        /// Also when it has changes that the storage doesn't have: they are lost.
        #[arg(long)]
        discard_pending: bool,
    },
}

/// The state of this program for a copy. It is kept with it: deleting one without the other would look like lost changes.
pub(crate) fn state_dir(copy: &Path) -> PathBuf {
    copy.join("cli")
}

/// `None` if the storage can't be reached, which is not an error for a vault with a copy.
async fn replicate(v: &Vault, format: Format) -> Result<Option<ReplicationReport>> {
    match v.replicate().await {
        Ok(r) => {
            warn_sync(format, &r.sync);
            for path in &r.unrecoverable {
                format.warn(&format!("{}: this change can't be sent, as its content is nowhere any more", printable(path)));
            }
            if r.restored_items != 0 {
                format.warn(&format!("{} item(s) changed here were deleted permanently on another device: they were put in the recycle bin", r.restored_items));
            }
            if r.missing_packs != 0 {
                format.warn(&format!("the storage lost {} pack(s) that the vault uses. The offline copy keeps them; run `verify`.", r.missing_packs));
            }
            warn_unlock_methods(format, &r);
            Ok(Some(r))
        }
        Err(Error::Storage(StorageError::Unavailable(_))) => Ok(None),
        Err(e) => Err(anyhow::Error::from(e).context("synchronizing the offline copy")),
    }
}

fn warn_unlock_methods(format: Format, r: &ReplicationReport) {
    if r.unlock_methods_lost {
        format.warn(
            "the storage has no unlock method for this vault any more: only this offline copy can still be opened. \
             Keep it, and run `slots passwd` or `slots add-password` to repair the storage.",
        );
    }
}

/// Before a command. The ones about the copy itself do it when they need it.
pub(crate) async fn before(v: &Vault, format: Format) -> Result<()> {
    if replicate(v, format).await?.is_none() {
        format.warn(&format!("the storage can't be reached: using the offline copy of {}", full_time_of(v.replication_status()?.last_sync_ms)));
    }
    Ok(())
}

/// After a command: sends what it changed.
pub(crate) async fn after(v: &Vault, format: Format) -> Result<()> {
    if v.replication_status()?.pending_changes == 0 {
        return Ok(());
    }
    // The command itself has succeeded.
    let problem = match replicate(v, format).await {
        Ok(Some(_)) => None,
        Ok(None) => Some("the storage can't be reached".to_string()),
        Err(e) => Some(format!("{e:#}")),
    };
    let n = v.replication_status()?.pending_changes;
    if n != 0 {
        let why = problem.map_or_default(|p| format!(" ({p})"));
        format.warn(&format!("{n} change(s) are saved in the offline copy only{why}. Run `offline sync` when the storage is back."));
    }
    Ok(())
}

pub(crate) async fn run(cli: &Cli, v: Vault, cmd: &OfflineCmd) -> Result<()> {
    let format = cli.format;
    let Some(dir) = &cli.offline_copy else { bail!("--offline-copy <folder> is required") };
    match cmd {
        OfflineCmd::Status => print_status(format, &v.replication_status()?),
        OfflineCmd::Sync => sync(&v, format).await,
        OfflineCmd::Remove { discard_pending } => {
            let mut pending = v.replication_status()?.pending_changes;
            if pending != 0 && !discard_pending {
                replicate(&v, format).await?;
                pending = v.replication_status()?.pending_changes;
                if pending != 0 {
                    bail!("{pending} change(s) are not in the storage yet: run `offline sync` first, or add --discard-pending to lose them");
                }
            }
            drop(v);
            // The copy first: a failure leaves a state that is still right.
            ReplicaBackend::remove(dir).and_then(|()| remove_state(dir)).with_context(|| format!("deleting {}", dir.display()))?;
            format.print(json!({ "removed": true, "discarded_changes": pending }), || {
                format!("Deleted the offline copy in {}", printable(&dir.to_string_lossy()))
            })
        }
    }
}

fn remove_state(copy: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(state_dir(copy)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    match std::fs::remove_dir(copy) {
        // Something else is in the folder: it is not ours.
        Err(e) if !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty) => Err(e),
        _ => Ok(()),
    }
}

/// `offline sync`, and `sync` for a vault with a copy.
pub(crate) async fn sync(v: &Vault, format: Format) -> Result<()> {
    let mut r = v.replicate().await?;
    warn_sync(format, &r.sync);
    warn_unlock_methods(format, &r);
    let total = r.status.total_bytes;
    let mut remaining = r.status.missing_bytes;
    while remaining != 0 {
        format.progress(&format!("Copying: {} of {}", human_size(total.saturating_sub(remaining)), human_size(total)));
        let left = v.download_content(STEP).await?;
        // Lost by the storage, or being copied by another program.
        if left >= remaining {
            break;
        }
        remaining = left;
    }
    r.status = v.replication_status()?;
    format.print(json!(r), || format!("{} change(s) sent, {} received\n{}", r.sent, r.sync.new_logs, status_text(&r.status)))?;
    if !r.unrecoverable.is_empty() {
        bail!("some changes can't be sent, as their content is nowhere any more: {}", printable(&r.unrecoverable.join(", ")));
    }
    if r.blocked {
        bail!("nothing was sent");
    }
    Ok(())
}

fn print_status(format: Format, s: &ReplicationStatus) -> Result<()> {
    format.print(json!(s), || status_text(s))
}

fn status_text(s: &ReplicationStatus) -> String {
    let copied = if s.missing_bytes == 0 {
        format!("Every file is available offline ({})", human_size(s.total_bytes))
    } else {
        format!("{} of {} available offline", human_size(s.total_bytes.saturating_sub(s.missing_bytes)), human_size(s.total_bytes))
    };
    format!("{copied}\n{} change(s) waiting for the storage\nLast synchronized: {}", s.pending_changes, full_time_of(s.last_sync_ms))
}

fn full_time_of(ms: u64) -> String {
    full_time(i64::try_from(ms).unwrap_or(i64::MAX))
}
