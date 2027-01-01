//! `sealdrive` command-line client.
#![forbid(unsafe_code)]

mod errors;
mod files;
mod offline;
mod output;

use std::collections::HashMap;
use std::io::Read as _;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use sealdrive_core::clock::{Clock, DAY_MS, SystemClock, format_date};
use sealdrive_core::crypto::{Argon2Params, random_array};
use sealdrive_core::localstore::DirLocalStore;
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{DynBackend, LocalFsBackend, ReplicaBackend};
use sealdrive_core::view::{local_file_name, numbered_name};
use sealdrive_core::{
    CreateOptions, Credential, Error, Id, LockedVault, MaintenanceOptions, MaintenanceReport, NewFile, OnConflict, RestoreTarget, Rotation, SlotSpec,
    SourceState, Vault, VaultOptions, WriteOptions, insecure_tests, password,
};
use serde_json::json;

use crate::errors::{CliError, Kind, opening_vault};
use crate::files::{Source, checkpoint, ensure_folder, is_folder, resolve_file, walk};
use crate::offline::OfflineCmd;
use crate::output::{Format, printable, write_stdout};

#[derive(Parser)]
#[command(name = "sealdrive", version, about = "Client-side encrypted vaults")]
struct Cli {
    /// Vault folder (local or synced by a cloud client).
    #[arg(long, env = "SEALDRIVE_VAULT", global = true)]
    vault: Option<PathBuf>,
    /// Per-device state (device ID, journal). Defaults to ~/.sealdrive/cli.
    #[arg(long, env = "SEALDRIVE_STATE_DIR", global = true)]
    state_dir: Option<PathBuf>,
    /// Folder for a full, encrypted copy of the vault on this computer. Commands use it, so they also work when the storage
    /// can't be reached; it is synchronized with the storage before and after them. It also holds the per-device state.
    #[arg(long, env = "SEALDRIVE_OFFLINE_COPY", global = true, value_name = "DIR")]
    offline_copy: Option<PathBuf>,
    #[arg(long, env = "SEALDRIVE_DEVICE_NAME", global = true)]
    device_name: Option<String>,
    /// Output for people, or JSON for scripts. Errors and warnings are then JSON objects too, one per line on stderr.
    #[arg(long, value_enum, default_value_t, global = true)]
    format: Format,
    /// Accept a new password that is easy to guess. Whoever can read the vault's folder can try passwords on a copy of it.
    #[arg(long, global = true)]
    allow_weak_password: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Creates a vault.
    Create {
        #[arg(long)]
        name: String,
        /// Also create a recovery key (printed once).
        #[arg(long)]
        recovery_key: bool,
        /// Optional plaintext label, visible to the storage provider.
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        no_dedup: bool,
        #[arg(long)]
        grace_days: Option<u64>,
    },
    /// Vault summary. For a file or folder, use `stat`.
    Info,
    /// Lists a folder.
    Ls {
        #[arg(default_value = "/")]
        path: String,
        /// Also show the size and the last write.
        #[arg(short, long)]
        long: bool,
        /// Everything below the folder, with full paths.
        #[arg(short = 'R', long)]
        recursive: bool,
    },
    /// Shows everything about files or folders: size, last write, versions, ID...
    Stat {
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// Every path of the vault.
    Tree,
    /// Creates a folder, and its parents if needed.
    Mkdir {
        path: String,
    },
    /// Uploads files or folders into a vault folder.
    Put {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        dest: String,
        #[arg(long, value_enum, default_value_t = Conflict::Fail)]
        on_conflict: Conflict,
    },
    /// Writes one file at an exact path, from a local file or the standard input.
    ///
    /// Missing parent folders are created. To transform a file larger than 64 MiB in place, use `get` first: a pipe from
    /// another command that uses the same vault would never end.
    Write {
        path: String,
        /// Local file, or - for the standard input.
        #[arg(default_value = "-")]
        source: PathBuf,
        #[arg(long, value_enum, default_value_t = Conflict::Fail)]
        on_conflict: Conflict,
    },
    /// Downloads a file or folder. Existing local files are never replaced unless --overwrite is given.
    Get {
        path: String,
        dest: PathBuf,
        #[arg(long)]
        version: Option<String>,
        /// Replace local files that already exist.
        #[arg(short = 'f', long)]
        overwrite: bool,
    },
    /// Writes the content of a file to the standard output, whatever the format.
    Cat {
        path: String,
        #[arg(long)]
        version: Option<String>,
    },
    /// Renames or moves (into DEST if it is a folder).
    Mv {
        src: String,
        dest: String,
    },
    /// Copies a file or folder (into DEST if it is a folder).
    Cp {
        src: String,
        dest: String,
    },
    /// Moves items to the recycle bin.
    Rm {
        #[arg(required = true)]
        paths: Vec<String>,
        /// Delete them for good, without a confirmation. Their encrypted data leaves the storage during maintenance,
        /// after the grace period.
        #[arg(long)]
        permanent: bool,
    },
    /// Recycle bin.
    Trash {
        #[command(subcommand)]
        cmd: TrashCmd,
    },
    /// Lists the versions of a file.
    Versions {
        path: String,
    },
    /// Makes an old version of a file the current one.
    VersionRestore {
        path: String,
        version: String,
    },
    /// Deletes an old version of a file.
    VersionRm {
        path: String,
        version: String,
    },
    /// Deletes the old versions of files for good, without a confirmation.
    ///
    /// The encrypted data leaves the storage during maintenance, after the grace period. Files with an unresolved
    /// version conflict are skipped.
    Purge {
        /// Files, or folders with `--recursive`.
        #[arg(required_unless_present = "trash")]
        paths: Vec<String>,
        /// Process every file of the folders and of their subfolders.
        #[arg(short = 'R', long, requires = "paths")]
        recursive: bool,
        /// Versions to keep per file, including the current one.
        #[arg(long, value_name = "N", default_value = "1", requires = "paths")]
        max_versions: NonZeroU64,
        /// Also empty the recycle bin of the whole vault.
        #[arg(long)]
        trash: bool,
    },
    /// Keeps one version of a file with a version conflict.
    Resolve {
        path: String,
        #[arg(long)]
        keep: String,
    },
    /// Finds files and folders by name.
    Search {
        /// Text that the name contains, or a pattern for the whole name with `*` (any text) and `?` (any character).
        query: String,
    },
    Sync,
    /// The copy of the vault on this computer (needs --offline-copy).
    Offline {
        #[command(subcommand)]
        cmd: OfflineCmd,
    },
    Maintenance {
        #[arg(long)]
        no_gc: bool,
        #[arg(long)]
        no_compact: bool,
        /// Today's date is right on this computer: delete what is old enough now. Otherwise, after a long absence, deletions wait
        /// for the grace period, because a wrong clock would delete too much.
        #[arg(long)]
        confirm_date: bool,
    },
    /// Re-encrypts data written with an older key epoch or suite.
    Migrate,
    /// Checks the vault structure and pack sizes. Use --full to detect damage to file contents.
    Verify {
        /// Read and authenticate stored packs and check every retained file version.
        #[arg(long)]
        full: bool,
    },
    Stats,
    Checkpoint {
        #[arg(long)]
        force: bool,
    },
    Slots {
        #[command(subcommand)]
        cmd: SlotCmd,
    },
    Label {
        #[command(subcommand)]
        cmd: LabelCmd,
    },
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
    /// Generates a new master key epoch; every unlock method is replaced by a new password.
    ///
    /// Other devices must unlock the vault again with it. Someone who has the old master key and can write to the
    /// storage can still add changes to the vault: in that case, copy the files to a new vault.
    RotateKey {
        /// Also create a new recovery key (printed once). The old one stops working either way.
        #[arg(long)]
        recovery_key: bool,
    },
    /// Accepts the state the storage shows after a "this vault looks older" warning (a restored backup, for example).
    AcceptRollback,
    Devices,
}

#[derive(Subcommand)]
enum TrashCmd {
    Ls,
    Restore {
        item: String,
        #[arg(long)]
        to: Option<String>,
    },
    Purge {
        #[arg(required = true)]
        items: Vec<String>,
    },
    Empty,
}

#[derive(Subcommand)]
enum SlotCmd {
    Ls,
    AddPassword {
        #[arg(long)]
        label: Option<String>,
    },
    AddRecovery,
    /// Removes an unlock method.
    ///
    /// Without `--rotate`, a copy of it kept by the storage provider, a backup or a sync client still opens the vault.
    Rm {
        id: String,
        #[command(flatten)]
        rotation: RotateArgs,
    },
    /// Replaces the password slot used to unlock.
    ///
    /// Without `--rotate`, the old password still opens the vault for anyone who also has a copy of the old key file.
    Passwd {
        #[command(flatten)]
        rotation: RotateArgs,
    },
}

#[derive(clap::Args)]
struct RotateArgs {
    /// Also rotate the master key, so that the old unlock method, copies of it and keys remembered by devices stop
    /// working. Every unlock method is replaced by the new password (and a new recovery key with `--recovery-key`).
    #[arg(long)]
    rotate: bool,
    /// With `--rotate`, also create a new recovery key (printed once).
    #[arg(long, requires = "rotate")]
    recovery_key: bool,
}

#[derive(Subcommand)]
enum LabelCmd {
    Show,
    Set { label: String },
    Clear,
}

#[derive(Subcommand)]
enum SettingsCmd {
    Ls,
    Set { key: String, value: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Conflict {
    Fail,
    NewVersion,
    KeepBoth,
    Skip,
}

impl From<Conflict> for OnConflict {
    fn from(c: Conflict) -> Self {
        match c {
            Conflict::Fail => Self::Fail,
            Conflict::NewVersion => Self::NewVersion,
            Conflict::KeepBoth => Self::KeepBoth,
            Conflict::Skip => Self::Skip,
        }
    }
}

/// System clock with an optional offset (tests only: `SEALDRIVE_TEST_CLOCK_OFFSET_DAYS`).
struct OffsetClock(u64);
impl Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        SystemClock.now_ms().saturating_add(self.0)
    }
}

/// Test-only fault injection: aborts the process (like a crash or power loss) after N object writes.
struct CrashAfter {
    inner: DynBackend,
    left: std::sync::atomic::AtomicI64,
}

#[async_trait::async_trait]
impl sealdrive_core::storage::Backend for CrashAfter {
    async fn put(&self, name: &str, data: Vec<u8>) -> sealdrive_core::storage::StorageResult<()> {
        if self.left.fetch_sub(1, std::sync::atomic::Ordering::SeqCst) <= 0 {
            std::process::abort();
        }
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> sealdrive_core::storage::StorageResult<Vec<u8>> {
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> sealdrive_core::storage::StorageResult<Vec<u8>> {
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> sealdrive_core::storage::StorageResult<Option<u64>> {
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> sealdrive_core::storage::StorageResult<Vec<(String, u64)>> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> sealdrive_core::storage::StorageResult<()> {
        self.inner.delete(name).await
    }
    async fn holds_objects(&self) -> sealdrive_core::storage::StorageResult<bool> {
        self.inner.holds_objects().await
    }
}

fn backend(cli: &Cli) -> Result<DynBackend> {
    let b = backend_inner(cli)?;
    match std::env::var("SEALDRIVE_TEST_CRASH_AFTER_PUTS").ok().and_then(|v| v.parse::<i64>().ok()) {
        Some(n) if insecure_tests() => Ok(Arc::new(CrashAfter { inner: b, left: std::sync::atomic::AtomicI64::new(n) })),
        _ => Ok(b),
    }
}

fn backend_inner(cli: &Cli) -> Result<DynBackend> {
    let folder = cli.vault.as_ref().ok_or_else(|| anyhow!("give the vault's folder with --vault"))?;
    Ok(Arc::new(LocalFsBackend::new(folder)))
}

fn state_dir(cli: &Cli) -> Result<PathBuf> {
    // A new vault has no copy yet.
    if let Some(copy) = &cli.offline_copy
        && !matches!(cli.cmd, Cmd::Create { .. })
    {
        return Ok(offline::state_dir(copy));
    }
    match &cli.state_dir {
        Some(d) => Ok(d.clone()),
        // Never relative to the current folder: each folder would be a new device.
        None => Ok(std::env::home_dir()
            .filter(|h| h.is_absolute())
            .ok_or_else(|| anyhow!("the home folder is unknown; use --state-dir"))?
            .join(".sealdrive")
            .join("cli")),
    }
}

/// Makes the commands that use a vault from this state directory run one after the other. They share a device identity, a
/// clock and a journal: a second command would publish what the first one is still uploading.
fn lock_state(cli: &Cli, vault: Id) -> Result<()> {
    /// Locked until the process ends.
    static LOCK: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();
    let path = state_dir(cli)?.join(format!("{vault}.lock"));
    let file = std::fs::File::options().create(true).truncate(false).write(true).open(&path).with_context(|| path.display().to_string())?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            cli.format.warn("waiting for another sealdrive command to finish with this vault...");
            file.lock().context("locking the state directory")?;
        }
        // The file system has no locks.
        Err(std::fs::TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {}
        Err(std::fs::TryLockError::Error(e)) => return Err(e).context("locking the state directory"),
    }
    let _ = LOCK.set(file);
    Ok(())
}

/// The name of this computer. Shells know it, but few of them pass it on to programs.
fn host_name() -> Option<String> {
    let variable = |name| std::env::var(name).ok();
    let program = || {
        let o = std::process::Command::new("hostname").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
        String::from_utf8(o.stdout).ok()
    };
    let name = variable("HOSTNAME").or_else(|| variable("COMPUTERNAME")).or_else(program)?;
    // Without the network's domain: `mac.local`.
    name.trim().split('.').next().filter(|n| !n.is_empty()).map(str::to_string)
}

fn options(cli: &Cli) -> Result<(VaultOptions, Arc<DirLocalStore>)> {
    let local = Arc::new(DirLocalStore::new(state_dir(cli)?)?);
    let offset_days: u64 = if insecure_tests() { std::env::var("SEALDRIVE_TEST_CLOCK_OFFSET_DAYS").ok().and_then(|s| s.parse().ok()).unwrap_or(0) } else { 0 };
    let device = cli.device_name.clone().or_else(host_name).unwrap_or_else(|| "cli".into());
    let mut o = VaultOptions::new(device, Arc::new(OffsetClock(offset_days.saturating_mul(DAY_MS))));
    o.allow_weak_kdf = insecure_tests();
    o.allow_weak_password = cli.allow_weak_password || insecure_tests();
    Ok((o, local))
}

fn read_secret(env: &str, prompt: &str) -> Result<String> {
    if let Ok(v) = std::env::var(env) {
        return Ok(v);
    }
    prompt_secret(prompt)
}

fn prompt_secret(prompt: &str) -> Result<String> {
    rpassword::prompt_password(prompt).context("reading password")
}

/// Reads a password that is being set.
fn read_new_secret(cli: &Cli, env: &str, prompt: &str) -> Result<String> {
    let check = |p: &str| if cli.allow_weak_password || insecure_tests() { Ok(()) } else { password::check(p) };
    let secret = match std::env::var(env) {
        Ok(v) => {
            check(&v)?;
            v
        }
        Err(_) => ask_twice(prompt, prompt_secret, check)?,
    };
    if let Some(hint) = password::strength(&secret).hint.filter(|_| !insecure_tests()) {
        cli.format.warn(&format!("this password is not very strong. {hint}"));
    }
    Ok(secret)
}

/// Typed twice: nobody sees a mistake in a hidden prompt, and it could make the vault impossible to open.
fn ask_twice(prompt: &str, mut ask: impl FnMut(&str) -> Result<String>, check: impl Fn(&str) -> sealdrive_core::Result<()>) -> Result<String> {
    let first = ask(prompt)?;
    check(&first)?;
    if ask("Type it again: ")? != first {
        bail!("the two passwords are different; nothing was changed");
    }
    Ok(first)
}

/// Asks for some words of a recovery key that was just shown to someone: whoever didn't write it down finds out now, and not on
/// the day when the password is lost.
fn check_recovery_key(cli: &Cli, phrase: &str) {
    use std::io::{IsTerminal as _, stdin, stdout};
    if cli.format != Format::Human || !stdin().is_terminal() || !stdout().is_terminal() {
        return;
    }
    let words: Vec<&str> = phrase.split(' ').collect();
    let seed: [u8; 8] = random_array();
    let mut ask = |question: &str| {
        cli.format.progress(question);
        let mut line = String::new();
        stdin().read_line(&mut line).ok().filter(|n| *n > 0).map(|_| line)
    };
    if !ask_words(&words, u64::from_le_bytes(seed), &mut ask) {
        cli.format.warn("the recovery key was not checked. If it isn't written down, create another one with `sealdrive slots add-recovery`.");
    }
}

/// Whether three words, chosen from `seed`, were typed. An empty line gives up.
fn ask_words(words: &[&str], mut seed: u64, ask: &mut impl FnMut(&str) -> Option<String>) -> bool {
    let mut left: Vec<(usize, &str)> = (1..).zip(words.iter().copied()).collect();
    for _ in 0..3.min(words.len()) {
        let count = left.len() as u64;
        let (Some(next), Some(rest)) = (seed.checked_rem(count).and_then(|n| usize::try_from(n).ok()), seed.checked_div(count)) else { return false };
        let (position, word) = left.swap_remove(next);
        seed = rest;
        let mut question = format!("Check that you wrote it down. Word {position} of the recovery key (Enter to skip):");
        loop {
            match ask(&question).map(|a| a.trim().to_lowercase()) {
                None => return false,
                Some(a) if a.is_empty() => return false,
                Some(a) if a == word => break,
                Some(_) => question = format!("That is not word {position}. Look at the recovery key above, and type it again (Enter to skip):"),
            }
        }
    }
    true
}

fn argon() -> Argon2Params {
    if insecure_tests() { Argon2Params::TEST_ONLY } else { Argon2Params::DEFAULT }
}

async fn unlock(cli: &Cli) -> Result<Vault> {
    let backend = backend(cli)?;
    let locked = match &cli.offline_copy {
        Some(dir) => LockedVault::open_replica(ReplicaBackend::new(dir, backend).map_err(Error::from)?, SystemClock.now_ms()).await,
        None => LockedVault::open(backend).await,
    };
    let locked = locked.map_err(opening_vault)?;
    let (opts, local) = options(cli)?;
    let cred = if let Ok(r) = std::env::var("SEALDRIVE_RECOVERY_KEY") {
        Credential::Recovery(r)
    } else {
        Credential::Password(read_secret("SEALDRIVE_PASSWORD", "Vault password: ")?)
    };
    // Without `sealdrive.json`, only the unlock method knows which vault this is.
    let vault_id = match locked.vault_id() {
        Some(id) => id,
        None => locked.unlock_keys(&cred, insecure_tests())?.0.vault_id,
    };
    lock_state(cli, vault_id)?;
    let v = locked.unlock(cred, local, opts).await?;
    if !matches!(cli.cmd, Cmd::Sync) {
        warn_sync(cli.format, &v.last_sync_report());
    }
    if !matches!(cli.cmd, Cmd::Maintenance { .. }) && v.maintenance_overdue() {
        cli.format.warn("the recycle bin has items that should have been deleted by now. Run `sealdrive maintenance` from time to time.");
    }
    Ok(v)
}

fn warn_sync(format: Format, r: &sealdrive_core::SyncReport) {
    if r.rollback_suspected {
        format.warn(
            "this vault looks older than last time: your sync service may not be up to date, or the storage was restored from a backup. \
             Checkpoints and maintenance are blocked. If this state is the right one, run `sealdrive accept-rollback`.",
        );
    }
    if r.needs_reunlock {
        format.warn("the storage holds data encrypted with newer keys than this unlock method gives: the vault is read-only.");
    }
    if r.needs_update {
        format.warn("a newer version of SealDrive has changed this vault: it is read-only until you update this program.");
    }
    if r.marker_missing {
        format
            .warn("this vault has lost its sealdrive.json, and the file could not be written again. The vault still opens here, but not with older versions.");
    }
    if r.recovery_pending != 0 {
        format.warn(&format!(
            "{} interrupted save(s) are still pending on this device. Keep the local state and source files. Restore missing objects from backup and sync again.",
            r.recovery_pending
        ));
    }
    if let Some(error) = &r.recovery_error {
        format.warn(&format!("could not finish interrupted saves: {error}"));
    }
    if r.unreadable_logs != 0 || r.unreadable_checkpoints != 0 || r.pending_txns != 0 {
        format.warn(&format!(
            "the vault view is incomplete ({} unreadable log(s), {} unreadable checkpoint(s), {} incomplete transaction(s)).",
            r.unreadable_logs, r.unreadable_checkpoints, r.pending_txns
        ));
    }
    if !r.clock_skew_devices.is_empty() {
        format.warn(&format!("{} device(s) have changes dated in the future. Check their clocks.", r.clock_skew_devices.len()));
    }
    if r.maintenance_deferred {
        format.warn("automatic deletion is paused after a long absence. If this computer's date is right, run `sealdrive maintenance --confirm-date`.");
    }
}

fn split_parent(path: &str) -> (String, String) {
    let p = path.trim_end_matches('/');
    match p.rsplit_once('/') {
        Some(("", name)) => ("/".into(), name.to_string()),
        Some((parent, name)) => (parent.to_string(), name.to_string()),
        None => ("/".into(), p.to_string()),
    }
}

fn id_arg(s: &str) -> Result<Id> {
    Id::from_hex(s).ok_or_else(|| Error::InvalidArgument(format!("invalid ID: {s}")).into())
}

/// What a transfer of several files did. A file that can't be read doesn't stop the others.
struct Transfer {
    format: Format,
    files: usize,
    skipped: usize,
    failed: Vec<String>,
    kinds: Vec<Kind>,
}

impl Transfer {
    const fn new(format: Format) -> Self {
        Self { format, files: 0, skipped: 0, failed: Vec::new(), kinds: Vec::new() }
    }

    fn failed(&mut self, what: &str, e: &anyhow::Error) {
        let line = format!("{what}: {e:#}");
        let kind = Kind::of(e);
        self.format.error(&line, kind.code);
        self.failed.push(line);
        self.kinds.push(kind);
    }

    /// An error if a file is missing.
    fn result(&self, done: &str) -> Result<()> {
        match self.failed.len() {
            0 => Ok(()),
            n => {
                let nothing_done = self.files == 0 && self.skipped == 0;
                let cause = self.kinds.first().copied().filter(|k| nothing_done && self.kinds.iter().all(|x| x == k));
                Err(CliError::Transfer { message: format!("{n} item(s) could not be {done}, {} file(s) were", self.files), cause }.into())
            }
        }
    }
}

/// Whether every other file would fail too: the vault can't be reached any more, or the destination disk is full.
async fn is_fatal(v: &Vault, e: &anyhow::Error, writes_vault: bool) -> bool {
    use sealdrive_core::storage::StorageError;
    use std::io::ErrorKind;
    if e.downcast_ref::<std::io::Error>().is_some_and(|e| matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded | ErrorKind::ReadOnlyFilesystem))
    {
        return true;
    }
    match e.downcast_ref::<Error>() {
        Some(Error::Storage(StorageError::PermissionDenied(_)) | Error::UnknownKeyEpoch | Error::UpdateRequired) => writes_vault,
        // One object that can't be read, on a damaged disk for example, or no connection at all?
        Some(Error::Storage(StorageError::Unavailable(_))) => v.backend().list(sealdrive_core::format::PREFIX_KEYS).await.is_err(),
        _ => false,
    }
}

/// The context of an error that stops a whole import.
#[derive(Debug)]
struct Fatal(String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Uploads files and folders. Small files are saved together: see `Vault::write_files`.
struct Importer<'a> {
    v: &'a Vault,
    on_conflict: OnConflict,
    t: &'a mut Transfer,
    /// Read, but not saved yet.
    group: Vec<(PathBuf, NewFile)>,
    /// The size of `group`.
    size: usize,
    /// The folders already created in the vault.
    folders: HashMap<PathBuf, Id>,
}

impl Importer<'_> {
    /// Uploads a file, or a folder with everything in it. Links inside a folder are followed when they lead to a file; those
    /// to folders are not, as they may lead back to a parent of the folder.
    async fn put_path(&mut self, src: &Path, parent: Id) -> Result<()> {
        let name = src.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("invalid file name"))?;
        let meta = std::fs::metadata(src)?;
        if !meta.is_dir() {
            if !meta.is_file() {
                bail!("not a regular file");
            }
            return self.put_file(src, name, parent).await;
        }
        let folder = match self.folders.get(src) {
            Some(id) => *id,
            None => self.create_tree(src, name, parent).await?,
        };
        let mut entries = Vec::new();
        for e in std::fs::read_dir(src)? {
            match e {
                Ok(e) => entries.push(e.path()),
                Err(e) => self.t.failed(&src.display().to_string(), &e.into()),
            }
        }
        entries.sort();
        for e in entries {
            // Reading a pipe, a socket or a device would wait forever or never end.
            if std::fs::metadata(&e).is_ok_and(|m| !m.is_dir() && !m.is_file()) {
                self.t.format.warn(&format!("skipped {}: not a regular file", e.display()));
                self.t.skipped = self.t.skipped.saturating_add(1);
                continue;
            }
            if std::fs::symlink_metadata(&e).is_ok_and(|m| m.is_symlink()) {
                match std::fs::metadata(&e) {
                    Ok(m) if !m.is_dir() => {}
                    Ok(_) => {
                        self.t.format.warn(&format!("skipped {}: a link to a folder", e.display()));
                        continue;
                    }
                    Err(_) => {
                        self.t.format.warn(&format!("skipped {}: a link to a file that doesn't exist", e.display()));
                        continue;
                    }
                }
            }
            Box::pin(self.put_item(&e, folder)).await?;
        }
        Ok(())
    }

    /// Only fails if every other item would fail too.
    async fn put_item(&mut self, src: &Path, parent: Id) -> Result<()> {
        let Err(e) = self.put_path(src, parent).await else { return Ok(()) };
        // Already described where it happened.
        if e.is::<Fatal>() {
            return Err(e);
        }
        self.failed(src, e).await
    }

    async fn failed(&mut self, src: &Path, e: anyhow::Error) -> Result<()> {
        if is_fatal(self.v, &e, true).await {
            return Err(e.context(Fatal(format!("uploading {}", src.display()))));
        }
        self.t.failed(&src.display().to_string(), &e);
        Ok(())
    }

    /// Creates the folder `src` in the vault, and those below it: one by one, they would take longer than small files.
    async fn create_tree(&mut self, src: &Path, name: &str, parent: Id) -> Result<Id> {
        let mut found = vec![(src.to_path_buf(), vec![name.to_string()])];
        let mut next = 0;
        while let Some((dir, names)) = found.get(next).cloned() {
            next = next.saturating_add(1);
            // What can't be read here is reported when its turn comes.
            for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                // False for a link.
                if e.file_type().is_ok_and(|t| t.is_dir())
                    && let Ok(name) = e.file_name().into_string()
                {
                    found.push((e.path(), [names.as_slice(), &[name]].concat()));
                }
            }
        }
        for part in found.chunks(1000) {
            let names: Vec<_> = part.iter().map(|(_, names)| names.clone()).collect();
            for ((path, _), id) in part.iter().zip(self.v.create_folders(parent, &names).await?) {
                match id {
                    Ok(id) => drop(self.folders.insert(path.clone(), id)),
                    Err(e) if path == src => return Err(e.into()),
                    // The same: created on its own, it gives its own error.
                    Err(_) => {}
                }
            }
        }
        self.folders.get(src).copied().ok_or_else(|| anyhow!("the folder was not created"))
    }

    async fn put_file(&mut self, src: &Path, name: &str, parent: Id) -> Result<()> {
        if std::fs::metadata(src)?.len() > NewFile::MAX_SIZE as u64 {
            // The files read before don't wait for it.
            self.save().await?;
            return self.put_alone(src, name, parent).await;
        }
        let source = SourceFile::open(src)?;
        let opts = source.options(self.on_conflict);
        let mut data = Vec::new();
        // One more byte: the size check fails if it is there.
        (&source.file).take((NewFile::MAX_SIZE as u64).saturating_add(1)).read_to_end(&mut data)?;
        source.check(data.len() as u64)?;
        if self.group.len() >= NewFile::MAX_GROUP_FILES || self.size.saturating_add(data.len()) > NewFile::MAX_GROUP_SIZE {
            self.save().await?;
        }
        self.size = self.size.saturating_add(data.len());
        self.group.push((src.to_path_buf(), NewFile { parent, name: name.into(), data, opts }));
        Ok(())
    }

    async fn put_alone(&mut self, src: &Path, name: &str, parent: Id) -> Result<()> {
        let source = SourceFile::open(src)?;
        let opts = source.options(self.on_conflict);
        let saved = files::upload(self.v, &source.file, name, parent, opts, |read| source.check(read)).await?;
        self.count(saved.is_some());
        Ok(())
    }

    /// Saves the files read so far. Only fails if every other file would fail too.
    async fn save(&mut self) -> Result<()> {
        self.size = 0;
        let group = std::mem::take(&mut self.group);
        let sources: Vec<_> = group.iter().map(|(src, f)| (src.clone(), f.name.clone(), f.parent)).collect();
        let (Some((first, ..)), Some((last, ..))) = (sources.first(), sources.last()) else { return Ok(()) };
        match self.v.write_files(group.into_iter().map(|(_, f)| f).collect()).await {
            Ok(results) => {
                for ((src, ..), result) in sources.iter().zip(results) {
                    match result {
                        Ok(saved) => self.count(saved.is_some()),
                        Err(e) => self.t.failed(&src.display().to_string(), &e.into()),
                    }
                }
            }
            Err(e) => {
                let unknown = e.is_outcome_unknown();
                let e = anyhow::Error::from(e);
                if is_fatal(self.v, &e, true).await {
                    let what = match sources.len() {
                        1 => first.display().to_string(),
                        n => format!("{n} files, from {} to {}", first.display(), last.display()),
                    };
                    return Err(e.context(Fatal(format!("uploading {what}"))));
                }
                for (src, name, parent) in &sources {
                    if unknown {
                        // Not again: they may be saved, and there would be two of each.
                        self.t.failed(&src.display().to_string(), &e);
                    } else if let Err(e) = self.put_alone(src, name, *parent).await {
                        // One by one, the file that can't be saved doesn't stop the others.
                        self.failed(src, e).await?;
                    }
                }
            }
        }
        Ok(())
    }

    const fn count(&mut self, saved: bool) {
        let n = if saved { &mut self.t.files } else { &mut self.t.skipped };
        *n = n.saturating_add(1);
    }
}

/// A local file that is being uploaded.
struct SourceFile {
    file: std::fs::File,
    mtime: Option<i64>,
    before: SourceState,
}

impl SourceFile {
    fn open(path: &Path) -> Result<Self> {
        let file = std::fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            bail!("not a regular file");
        }
        Ok(Self { file, mtime: WriteOptions::source_mtime(&metadata)?, before: SourceState::new(&metadata) })
    }

    const fn options(&self, on_conflict: OnConflict) -> WriteOptions {
        WriteOptions { on_conflict, mtime: self.mtime, based_on: None }
    }

    /// Before the `read` bytes that it gave are saved.
    fn check(&self, read: u64) -> Result<()> {
        Ok(self.before.check(&self.file.metadata()?, read)?)
    }
}

async fn put_all(v: &Vault, sources: &[PathBuf], parent: Id, on_conflict: OnConflict, t: &mut Transfer) -> Result<()> {
    let mut importer = Importer { v, on_conflict, t, group: Vec::new(), size: 0, folders: HashMap::new() };
    for s in sources {
        importer.put_item(s, parent).await?;
    }
    importer.save().await
}

/// The file name to give a vault item on this system: always a single path component, so that a name chosen by another
/// client can never lead outside the destination. `used` holds the names already given in the same folder.
fn local_name(name: &str, used: &mut std::collections::HashSet<String>) -> String {
    let base = local_file_name(name, cfg!(windows));
    let mut n = base.clone();
    let mut i = 1;
    while !used.insert(n.to_lowercase()) {
        n = numbered_name(&base, false, "", i);
        i = i.saturating_add(1);
    }
    n
}

async fn get_path(v: &Vault, id: Id, dest: &Path, version: Option<Id>, overwrite: bool, t: &mut Transfer) -> Result<()> {
    let info = v.stat(id)?;
    if info.kind == "folder" {
        std::fs::create_dir_all(dest)?;
        let mut used = std::collections::HashSet::new();
        for c in v.list(id)? {
            if let Err(e) = Box::pin(get_path(v, c.id, &dest.join(local_name(&c.name, &mut used)), None, overwrite, t)).await {
                let path = v.path_of(c.id);
                if is_fatal(v, &e, false).await {
                    return Err(e.context(format!("exporting {path}")));
                }
                t.failed(&path, &e);
            }
        }
    } else {
        if !overwrite && dest.symlink_metadata().is_ok() {
            return Err(already_exists(dest).into());
        }
        let r = v.open_read(id, version).await?;
        // Next to the destination, so that the rename is atomic.
        let tmp = PartialFile(dest.with_file_name(format!(".{}.sealdrive-part", Id::random())));
        {
            let mut f = std::fs::File::options().write(true).create_new(true).open(&tmp.0).with_context(|| dest.display().to_string())?;
            copy_range(r.size(), |off, len| r.read_at(off, len), &mut f).await?;
            f.set_modified(r.modified()?)?;
            sealdrive_core::storage::sync_file(&f)?;
        }
        commit_file(&tmp.0, dest, overwrite).with_context(|| dest.display().to_string())?;
        sync_parent(dest)?;
        t.files = t.files.saturating_add(1);
    }
    Ok(())
}

/// Writes the `size` bytes that `read_at(offset, len)` returns, part by part, to `out`.
async fn copy_range<F, Fut>(size: u64, mut read_at: F, out: &mut impl std::io::Write) -> Result<()>
where
    F: FnMut(u64, u64) -> Fut,
    Fut: Future<Output = sealdrive_core::Result<Vec<u8>>>,
{
    let mut off = 0;
    while off < size {
        let part = read_at(off, 8 << 20).await?;
        if part.is_empty() {
            bail!("the file ended after {off} of {size} bytes");
        }
        out.write_all(&part)?;
        off = off.saturating_add(part.len() as u64);
    }
    Ok(())
}

/// Moves the finished file `tmp` to `dest`. Without `overwrite`, never replaces a file that appeared at `dest` meanwhile.
fn commit_file(tmp: &Path, dest: &Path, overwrite: bool) -> std::io::Result<()> {
    if overwrite {
        return std::fs::rename(tmp, dest);
    }
    // A hard link fails if `dest` exists, atomically; `tmp` is then deleted by its `PartialFile`.
    match std::fs::hard_link(tmp, dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(already_exists(dest)),
        // Some file systems (FAT, some network shares) have no hard links.
        Err(_) => {
            if dest.symlink_metadata().is_ok() {
                return Err(already_exists(dest));
            }
            std::fs::rename(tmp, dest)
        }
    }
}

fn already_exists(dest: &Path) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::AlreadyExists, format!("{} already exists; use --overwrite to replace it", dest.display()))
}

/// Makes the new name of a file durable, not only its content.
fn sync_parent(dest: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        match std::fs::File::open(parent).and_then(|d| sealdrive_core::storage::sync_file(&d)) {
            // Some file systems can't sync a folder.
            Err(e) if !matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) => {
                return Err(e);
            }
            _ => {}
        }
    }
    #[cfg(not(unix))]
    let _ = dest;
    Ok(())
}

/// A decrypted file being written, deleted unless it was renamed.
struct PartialFile(PathBuf);

impl Drop for PartialFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn find_trash_item(v: &Vault, item: &str) -> Result<Id> {
    let trash = v.list_trash();
    if let Some(id) = Id::from_hex(item)
        && trash.iter().any(|t| t.id == id)
    {
        return Ok(id);
    }
    let matches: Vec<_> = trash.iter().filter(|t| t.original_path == item || t.name == item).collect();
    match matches.as_slice() {
        [one] => Ok(one.id),
        [] => Err(Error::NotFound(format!("{item} (in the recycle bin)")).into()),
        _ => Err(Error::InvalidArgument(format!("several items match {item}; use the ID")).into()),
    }
}

fn parse_setting(key: &str, value: &str) -> SettingValue {
    if key == "vault.display_name" || key.starts_with("slots.") {
        SettingValue::Text(value.to_string())
    } else if let Ok(n) = value.parse::<u64>() {
        SettingValue::U64(n)
    } else if let Ok(b) = value.parse::<bool>() {
        SettingValue::Bool(b)
    } else if let Ok(f) = value.parse::<f64>() {
        SettingValue::F64(f)
    } else {
        SettingValue::Text(value.to_string())
    }
}

async fn run(cli: &Cli) -> Result<()> {
    let format = cli.format;
    match &cli.cmd {
        Cmd::Create { name, recovery_key, label, no_dedup, grace_days } => {
            let backend = backend(cli)?;
            let (opts, local) = options(cli)?;
            let mut c = CreateOptions::new(name, read_new_secret(cli, "SEALDRIVE_PASSWORD", "New vault password: ")?);
            c.recovery_key = *recovery_key;
            c.argon = argon();
            c.public_label = label.clone();
            if *no_dedup {
                c.settings.push(("dedup.enabled".into(), SettingValue::Bool(false)));
            }
            if let Some(g) = grace_days {
                c.settings.push(("gc.grace_days".into(), SettingValue::U64(*g)));
            }
            let c = Vault::create(backend, local, opts, c).await?;
            let id = c.vault.vault_id();
            if let Some(e) = &c.problem {
                format.warn(&format!("the vault was created, but its name, settings or label could not be saved: {e}"));
            }
            format.print(json!({ "vault_id": id, "recovery_key": c.recovery_phrase.as_deref() }), || {
                let mut s = format!("Created vault {id}");
                if let Some(p) = &c.recovery_phrase {
                    s.push_str("\nRecovery key (write it down, it is shown only once):\n");
                    s.push_str(p);
                }
                s
            })?;
            if let Some(p) = &c.recovery_phrase {
                check_recovery_key(cli, p);
            }
        }
        Cmd::Label { cmd: LabelCmd::Show } => {
            let locked = LockedVault::open(backend(cli)?).await.map_err(opening_vault)?;
            let l = locked.public_label().map(|l| l.label.clone());
            format.print(json!({ "vault_id": locked.vault_id(), "label": l }), || printable(l.as_deref().unwrap_or_default()))?;
        }
        Cmd::Offline { cmd } => {
            if cli.offline_copy.is_none() {
                bail!("--offline-copy <folder> is required");
            }
            offline::run(cli, unlock(cli).await?, cmd).await?;
        }
        Cmd::Sync if cli.offline_copy.is_some() => offline::sync(&unlock(cli).await?, format).await?,
        Cmd::Write { path, source, on_conflict } => {
            let source = Source::open(source)?;
            let v = unlock(cli).await?;
            prepare(&v, format).await?;
            let result = files::write(&v, format, path, source, (*on_conflict).into()).await;
            finish(&v, format, result).await?;
        }
        _ => {
            let v = unlock(cli).await?;
            prepare(&v, format).await?;
            let result = run_unlocked(cli, &v).await;
            finish(&v, format, result).await?;
        }
    }
    Ok(())
}

async fn prepare(v: &Vault, format: Format) -> Result<()> {
    if v.is_offline_copy() { offline::before(v, format).await } else { Ok(()) }
}

/// Also after a failure: a part of a transfer may have been saved.
async fn finish(v: &Vault, format: Format, result: Result<()>) -> Result<()> {
    if v.is_offline_copy() {
        offline::after(v, format).await?;
    }
    result
}

async fn run_unlocked(cli: &Cli, v: &Vault) -> Result<()> {
    let format = cli.format;
    match &cli.cmd {
        Cmd::Info => {
            let slots = v.key_slots().await?;
            let s = v.stats();
            format.print(json!({ "vault_id": v.vault_id(), "name": v.display_name(), "device_id": v.device_id(), "slots": slots, "stats": s }), || {
                format!(
                    "Vault {} \"{}\"\n{} files, {} folders, {} bytes\n{} unlock methods",
                    v.vault_id(),
                    printable(&v.display_name()),
                    s.files,
                    s.folders,
                    s.logical_bytes,
                    slots.len()
                )
            })?;
        }
        Cmd::Ls { path, long, recursive } => files::ls(v, format, path, *long, *recursive)?,
        Cmd::Stat { paths } => files::stat(v, format, paths)?,
        Cmd::Tree => {
            let nodes = walk(v, Id::ZERO)?;
            let lines = nodes.iter().map(|(path, n)| {
                if is_folder(n) {
                    json!({ "path": path, "kind": "folder", "id": n.id, "flags": n.flags })
                } else {
                    json!({ "path": path, "kind": "file", "size": n.size, "id": n.id, "flags": n.flags })
                }
            });
            format.print(lines.collect(), || nodes.iter().map(|(path, _)| printable(path)).collect::<Vec<_>>().join("\n"))?;
        }
        Cmd::Mkdir { path } => {
            let created = v.resolve_path(path).is_err();
            let id = v.mkdir_p(path).await?;
            let path = v.path_of(id);
            format.print(json!({ "id": id, "path": path, "created": created }), || {
                format!("{} {}", if created { "Created" } else { "Already exists:" }, printable(&path))
            })?;
        }
        Cmd::Put { sources, dest, on_conflict } => {
            let parent = ensure_folder(v, dest).await?;
            let mut t = Transfer::new(format);
            let interrupted = tokio::select! {
                r = put_all(v, sources, parent, (*on_conflict).into(), &mut t) => {
                    r?;
                    false
                }
                // What is not committed is not saved: the vault keeps only the files already counted.
                _ = tokio::signal::ctrl_c() => true,
            };
            if interrupted {
                bail!("interrupted: {} file(s) were uploaded; the others were not", t.files);
            }
            checkpoint(v, format).await;
            format.print(json!({ "files": t.files, "skipped": t.skipped, "failed": t.failed }), || {
                let mut summary = format!("Uploaded {} file(s)", t.files);
                if t.skipped > 0 {
                    summary.push_str(", skipped ");
                    summary.push_str(&t.skipped.to_string());
                }
                summary
            })?;
            t.result("uploaded")?;
        }
        Cmd::Get { path, dest, version, overwrite } => {
            let version = version.as_deref().map(id_arg).transpose()?;
            let id = if version.is_some() { resolve_file(v, path)? } else { v.resolve_path(path)? };
            let info = v.stat(id)?;
            // Like `cp`: a file goes into an existing folder, under its own name.
            let dest = if info.kind == "file" && dest.is_dir() { dest.join(local_file_name(&info.name, cfg!(windows))) } else { dest.clone() };
            let mut t = Transfer::new(format);
            tokio::select! {
                r = get_path(v, id, &dest, version, *overwrite, &mut t) => r?,
                // Ends here instead of in the middle: the unfinished file is deleted.
                _ = tokio::signal::ctrl_c() => bail!("interrupted"),
            }
            format.print(json!({ "files": t.files, "failed": t.failed, "dest": dest.to_string_lossy() }), || {
                format!("Downloaded {} file(s) to {}", t.files, printable(&dest.to_string_lossy()))
            })?;
            t.result("exported")?;
        }
        Cmd::Cat { path, version } => {
            let id = resolve_file(v, path)?;
            let version = version.as_deref().map(id_arg).transpose()?;
            write_stdout(&v.read_file(id, version).await?)?;
        }
        Cmd::Mv { src, dest } => {
            let id = v.resolve_path(src)?;
            match v.resolve_path(dest) {
                // The same item: only the case of its name changes.
                Ok(d) if d == id && !id.is_zero() => v.rename(id, &split_parent(dest).1).await?,
                Ok(d) if v.stat(d)?.kind == "folder" => v.move_node(id, d, None).await?,
                Ok(_) => return Err(Error::NameConflict(dest.clone()).into()),
                Err(_) => {
                    let (parent, name) = split_parent(dest);
                    let p = v.resolve_path(&parent)?;
                    v.move_node(id, p, Some(&name)).await?;
                }
            }
            let path = v.path_of(id);
            format.print(json!({ "id": id, "path": path }), || format!("Moved to {}", printable(&path)))?;
        }
        Cmd::Cp { src, dest } => {
            let id = v.resolve_path(src)?;
            let new = match v.resolve_path(dest) {
                Ok(d) if v.stat(d)?.kind == "folder" => v.copy(id, d, None).await?,
                Ok(_) => return Err(Error::NameConflict(dest.clone()).into()),
                Err(_) => {
                    let (parent, name) = split_parent(dest);
                    let p = v.resolve_path(&parent)?;
                    v.copy(id, p, Some(&name)).await?
                }
            };
            let path = v.path_of(new);
            format.print(json!({ "id": new, "path": path }), || format!("Copied to {}", printable(&path)))?;
        }
        Cmd::Rm { paths, permanent } => files::rm(v, format, paths, *permanent).await?,
        Cmd::Trash { cmd } => match cmd {
            TrashCmd::Ls => {
                let t = v.list_trash();
                format.print(json!(t), || t.iter().map(|t| format!("{}  {}  {}", t.id, t.kind, printable(&t.original_path))).collect::<Vec<_>>().join("\n"))?;
            }
            TrashCmd::Restore { item, to } => {
                let id = find_trash_item(v, item)?;
                let target = match to {
                    Some(p) => RestoreTarget::Folder(v.resolve_path(p)?),
                    None => RestoreTarget::Original,
                };
                v.restore(id, target).await?;
                let path = v.path_of(id);
                format.print(json!({ "id": id, "path": path }), || format!("Restored {}", printable(&path)))?;
            }
            TrashCmd::Purge { items } => {
                let ids: Vec<Id> = items.iter().map(|i| find_trash_item(v, i)).collect::<Result<_>>()?;
                v.purge(&ids).await?;
                let n = ids.len();
                format.print(json!({ "purged": n }), || format!("Deleted {n} item(s) permanently"))?;
            }
            TrashCmd::Empty => {
                let n = v.empty_trash().await?;
                format.print(json!({ "purged": n }), || format!("Deleted {n} item(s) permanently"))?;
            }
        },
        Cmd::Versions { path } => {
            let vs = v.versions(resolve_file(v, path)?)?;
            format.print(json!(vs), || {
                vs.iter()
                    .map(|x| {
                        format!(
                            "{}  {:>10}  {}{}{}",
                            x.id,
                            x.size,
                            printable(&x.device_name),
                            if x.current { "  current" } else { "" },
                            if x.conflict { "  CONFLICT" } else { "" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })?;
        }
        Cmd::VersionRestore { path, version } => {
            let id = resolve_file(v, path)?;
            let new = v.restore_version(id, id_arg(version)?).await?;
            format.print(json!({ "id": id, "version": new }), || format!("Restored as version {new}"))?;
        }
        Cmd::VersionRm { path, version } => {
            let (id, version) = (resolve_file(v, path)?, id_arg(version)?);
            if !v.versions(id)?.iter().any(|x| x.id == version) {
                return Err(Error::NotFound(format!("version {version}")).into());
            }
            v.delete_version(id, version).await?;
            format.print(json!({ "id": id, "version": version }), || format!("Deleted version {version}"))?;
        }
        Cmd::Purge { paths, recursive, max_versions, trash } => files::purge(v, format, paths, *recursive, *max_versions, *trash).await?,
        Cmd::Resolve { path, keep } => {
            let (id, version) = (resolve_file(v, path)?, id_arg(keep)?);
            v.resolve_conflict(id, version).await?;
            format.print(json!({ "id": id, "version": version }), || format!("Kept version {version}"))?;
        }
        Cmd::Search { query } => {
            let r = v.search(query, 1000);
            format.print(json!(r.iter().map(|(n, p)| json!({ "path": p, "id": n.id, "kind": n.kind })).collect::<Vec<_>>()), || {
                r.iter().map(|(_, p)| printable(p)).collect::<Vec<_>>().join("\n")
            })?;
        }
        Cmd::Sync => {
            let r = v.sync().await?;
            warn_sync(format, &r);
            format.print(json!(r), || format!("{} new log segment(s)", r.new_logs))?;
        }
        Cmd::Maintenance { no_gc, no_compact, confirm_date } => {
            if *confirm_date {
                v.confirm_date().await?;
            }
            let r = v.maintenance(MaintenanceOptions { gc: !no_gc, compact: !no_compact, ..Default::default() }).await?;
            if r.maintenance_deferred {
                format.warn(&format!(
                    "nothing old was deleted: this vault was not used here for a while, and a wrong date would delete too much. \
                     Today is {} on this computer. If that is right, run `sealdrive maintenance --confirm-date`.",
                    format_date(v.now_ms())
                ));
            }
            if r.orphan_cleanup_deferred {
                format.warn("orphan cleanup deferred because the fallback checkpoint is unavailable. Let storage sync and check the vault.");
            }
            format.print(json!(r), || format!("{r:?}"))?;
            complete(&r)?;
        }
        Cmd::Migrate => {
            let r = v.migrate().await?;
            format.print(json!(r), || format!("{} bytes left to migrate", r.migration_remaining_bytes))?;
            complete(&r)?;
        }
        Cmd::Verify { full } => {
            let r = v.verify(*full).await?;
            format.print(json!(r), || {
                let scope =
                    if r.full { "full check of stored packs and retained versions" } else { "structural check only; use --full to authenticate file contents" };
                let copy = match (r.copy_repaired, r.copy_damaged) {
                    (0, 0) => String::new(),
                    (n, 0) => format!("\nOffline copy: {n} damaged object(s) replaced by those of the storage."),
                    (n, bad) => format!("\nOffline copy: {n} damaged object(s) replaced by those of the storage, {bad} that the storage can't replace."),
                };
                let unchecked = match r.unchecked_unlock_methods {
                    0 => String::new(),
                    n => format!("\n{n} unlock method(s) could not be checked: they were added by an older version, or by a device that has not finished."),
                };
                if r.ok {
                    return format!("OK: {scope}{unchecked}{copy}");
                }
                let status = if r.incomplete { "INCOMPLETE" } else { "PROBLEMS" };
                let mut message = format!(
                    "{status}: {scope}\n{} missing pack(s), {} size mismatch(es), {} damaged blob(s) or pack(s), {} chunk(s) without a location.",
                    r.missing_packs.len(),
                    r.size_mismatches.len(),
                    r.damaged_blobs.len(),
                    r.chunks_without_location.len()
                );
                if !r.damaged_files.is_empty() {
                    message = format!("{message}\nFiles with unreadable versions: {:?}", r.damaged_files);
                } else if r.full && !r.incomplete && !r.rollback_suspected {
                    message.push_str("\nAll retained file versions were readable despite the storage damage.");
                }
                for (what, list) in [("damaged", &r.damaged_unlock_methods), ("missing", &r.missing_unlock_methods)] {
                    if !list.is_empty() {
                        message = format!(
                            "{message}\nUnlock methods that are {what}: {}. They no longer open the vault. Add a new one with `slots add-password` or \
                             `slots add-recovery`, then remove these with `slots rm`.",
                            list.iter().map(|s| printable(s)).collect::<Vec<_>>().join(", ")
                        );
                    }
                }
                message.push_str(&unchecked);
                message.push_str(&copy);
                message.push_str("\nUse --format json for object IDs and details.");
                message
            })?;
            if !r.ok {
                // Nothing to send: the check ran on the storage.
                #[expect(clippy::exit, reason = "exit code 3 tells scripts that the check found problems")]
                std::process::exit(3);
            }
        }
        Cmd::Stats => {
            let s = v.stats();
            format.print(json!(s), || format!("{s:#?}"))?;
        }
        Cmd::Checkpoint { force } => {
            let c = v.checkpoint(*force).await?;
            format.print(json!({ "checkpoint": c }), || c.map_or_else(|| "Not needed".into(), |c| format!("Checkpoint {c}")))?;
        }
        Cmd::Slots { cmd } => match cmd {
            SlotCmd::Ls => {
                let s = v.key_slots().await?;
                format.print(json!(s), || {
                    s.iter().map(|s| format!("{}  {}  {}", s.id, s.kind, printable(s.label.as_deref().unwrap_or_default()))).collect::<Vec<_>>().join("\n")
                })?;
            }
            SlotCmd::AddPassword { label } => {
                let pw = read_new_secret(cli, "SEALDRIVE_NEW_PASSWORD", "New password: ")?;
                let (id, _) = v.add_key_slot(SlotSpec::Password { password: pw, argon: argon() }, label.as_deref()).await?;
                format.print(json!({ "slot": id }), || format!("Added slot {id}"))?;
            }
            SlotCmd::AddRecovery => {
                let (id, phrase) = v.add_key_slot(SlotSpec::Recovery, None).await?;
                format.print(json!({ "slot": id, "recovery_key": phrase.as_deref() }), || {
                    format!("Recovery key (shown once):\n{}", phrase.as_deref().map_or("", String::as_str))
                })?;
                if let Some(p) = &phrase {
                    check_recovery_key(cli, p);
                }
            }
            SlotCmd::Rm { id, rotation } => {
                let id = id_arg(id)?;
                if rotation.rotate {
                    let pw = read_new_secret(cli, "SEALDRIVE_NEW_PASSWORD", "New password: ")?;
                    let r = v.remove_key_slot_and_rotate(id, rotation.slots(pw)).await?;
                    finish_rotation(v, format, r).await?;
                } else {
                    v.remove_key_slot(id).await?;
                    format.warn(
                        "a copy of the removed unlock method (kept by the storage provider, a backup or a sync client) still opens the vault, \
                         and so do devices that remember it. To cut it off, run `slots rm --rotate` or `rotate-key`.",
                    );
                    format.print(json!({ "slot": id }), || format!("Removed slot {id}"))?;
                }
            }
            SlotCmd::Passwd { rotation } => {
                let locked = LockedVault::open(v.backend().clone()).await?;
                let old = read_secret("SEALDRIVE_PASSWORD", "Current password: ")?;
                let (_, slot) = locked.unlock_keys(&Credential::Password(old), insecure_tests())?;
                let slot = slot.ok_or_else(|| anyhow!("no password slot"))?;
                let pw = read_new_secret(cli, "SEALDRIVE_NEW_PASSWORD", "New password: ")?;
                if rotation.rotate {
                    let others = if rotation.recovery_key { vec![SlotSpec::Recovery] } else { vec![] };
                    let r = v.change_password_and_rotate(&pw, argon(), others).await?;
                    finish_rotation(v, format, r).await?;
                } else {
                    let id = v.change_password(slot, &pw, argon()).await?;
                    format.warn(
                        "the old password still opens the vault for anyone who has it and a copy of the old key file \
                         (kept by the storage provider, a backup or a sync client), and devices that remember the vault still unlock it. \
                         If the old password may be known to someone else, run `slots passwd --rotate` or `rotate-key`.",
                    );
                    format.print(json!({ "slot": id }), || "Password changed".into())?;
                }
            }
        },
        Cmd::Label { cmd } => match cmd {
            LabelCmd::Set { label } => {
                v.set_public_label(Some(label)).await?;
                format.print(json!({ "vault_id": v.vault_id(), "label": label }), || "Label saved".into())?;
            }
            LabelCmd::Clear => {
                v.set_public_label(None).await?;
                format.print(json!({ "vault_id": v.vault_id(), "label": null }), || "Label removed".into())?;
            }
            #[expect(clippy::unreachable, reason = "handled before the vault is opened")]
            LabelCmd::Show => unreachable!(),
        },
        Cmd::Settings { cmd } => match cmd {
            SettingsCmd::Ls => {
                let s = v.settings();
                format
                    .print(json!(s.iter().map(|(k, v)| (k.clone(), serde_json::to_value(v).unwrap_or_default())).collect::<serde_json::Map<_, _>>()), || {
                        s.iter().map(|(k, v)| format!("{k} = {v:?}")).collect::<Vec<_>>().join("\n")
                    })?;
            }
            SettingsCmd::Set { key, value } => {
                let value = parse_setting(key, value);
                v.set_setting(key, value.clone()).await?;
                format.print(json!({ "key": key, "value": value }), || format!("{} = {value:?}", printable(key)))?;
            }
        },
        Cmd::RotateKey { recovery_key } => {
            let pw = read_new_secret(cli, "SEALDRIVE_NEW_PASSWORD", "New password: ")?;
            let r = v.rotate_master_key(RotateArgs { rotate: true, recovery_key: *recovery_key }.slots(pw)).await?;
            finish_rotation(v, format, r).await?;
        }
        Cmd::AcceptRollback => {
            let suspected = v.rollback_suspected();
            v.accept_rollback().await?;
            format.print(json!({ "accepted": suspected }), || if suspected { "The current state was accepted".into() } else { "Nothing to accept".into() })?;
        }
        Cmd::Devices => {
            let d = v.devices();
            format.print(json!(d), || d.iter().map(|d| format!("{}  {}", d.id, printable(&d.name))).collect::<Vec<_>>().join("\n"))?;
        }
        #[expect(clippy::unreachable, reason = "handled before the vault is opened")]
        Cmd::Create { .. } | Cmd::Write { .. } | Cmd::Offline { .. } => unreachable!(),
    }
    Ok(())
}

impl RotateArgs {
    /// The unlock methods of the new master key: the new password first.
    fn slots(&self, password: String) -> Vec<SlotSpec> {
        let mut slots = vec![SlotSpec::Password { password, argon: argon() }];
        if self.recovery_key {
            slots.push(SlotSpec::Recovery);
        }
        slots
    }
}

/// An error if a part of the maintenance could not be done. Its report is printed before.
fn complete(r: &MaintenanceReport) -> Result<()> {
    r.error().map_or(Ok(()), |e| Err(CliError::Maintenance(e.to_string()).into()))
}

/// After a master-key rotation: re-encrypts the vault and prints the new recovery key, which exists nowhere else.
async fn finish_rotation(v: &Vault, format: Format, rotation: Rotation) -> Result<()> {
    if let Some(e) = &rotation.problem {
        format.warn(&format!("the master key was changed, but an old unlock method may still be in the storage: {e}. Remove it with `slots rm`."));
    }
    let phrase = rotation.slots.into_iter().find_map(|(_, p)| p);
    let r = match v.migrate().await {
        Ok(r) => r,
        Err(e) => {
            if let Some(p) = &phrase {
                format.print(json!({ "recovery_key": p.as_str() }), || format!("Recovery key (shown once):\n{}", p.as_str()))?;
            }
            return Err(anyhow::Error::from(e).context("the master key was changed, but re-encrypting the vault failed; run `migrate` to continue"));
        }
    };
    for problem in &r.problems {
        format.warn(problem);
    }
    let mut value = json!(r);
    if let Some(o) = value.as_object_mut() {
        o.insert("recovery_key".into(), json!(phrase.as_deref()));
    }
    format.print(value, || {
        let mut t = format!(
            "New key epoch {}; {} bytes left to migrate. Unlock the vault again with the new password on your other devices, \
             and turn Touch ID or Windows Hello on again there. \
             If an old key was exposed, revoke storage access and move the files to a new vault.",
            v.write_epoch(),
            r.migration_remaining_bytes
        );
        if let Some(p) = &phrase {
            t.push_str("\nRecovery key (shown once):\n");
            t.push_str(p);
        }
        t
    })
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(&cli).await {
        let kind = Kind::of(&e);
        let outcome_unknown = e.chain().any(|c| c.downcast_ref::<Error>().is_some_and(Error::is_outcome_unknown));
        cli.format.error_with(&format!("{e:#}"), kind.code, outcome_unknown);
        std::process::exit(kind.exit);
    }
}

#[cfg(test)]
mod tests {
    use super::{ask_twice, commit_file, copy_range, local_name};

    #[tokio::test]
    async fn an_export_that_ends_early_is_an_error_not_a_loop() {
        let data: Vec<u8> = (0..100u8).collect();
        let part = |off: u64, len: u64| {
            let start = usize::try_from(off).unwrap_or(usize::MAX).min(data.len());
            let end = usize::try_from(off.saturating_add(len)).unwrap_or(usize::MAX).min(data.len());
            std::future::ready(Ok(data.get(start..end).unwrap_or_default().to_vec()))
        };
        // Parts shorter than asked for are fine.
        let mut out = Vec::new();
        copy_range(100, |off, len| part(off, len.min(7)), &mut out).await.expect("short parts");
        assert_eq!(out, data);
        let mut out = Vec::new();
        let r = copy_range(200, part, &mut out).await;
        assert!(r.expect_err("truncated").to_string().contains("ended after 100 of 200 bytes"));
    }

    #[test]
    fn a_file_that_appeared_is_not_replaced() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let (tmp, dest) = (dir.path().join("tmp"), dir.path().join("dest"));
        std::fs::write(&tmp, "new").expect("write test file");
        std::fs::write(&dest, "mine").expect("write test file");
        assert_eq!(commit_file(&tmp, &dest, false).expect_err("dest exists").kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&dest).expect("read test file"), "mine");
        commit_file(&tmp, &dest, true).expect("overwrite");
        assert_eq!(std::fs::read_to_string(&dest).expect("read test file"), "new");
    }

    #[test]
    fn a_new_password_must_be_typed_twice() {
        let typed = |answers: [&'static str; 2]| {
            let mut answers = answers.into_iter();
            ask_twice("New password: ", move |_| Ok(answers.next().expect("next password answer").to_string()), sealdrive_core::password::check)
        };
        assert_eq!(typed(["wander tulip", "wander tulip"]).expect("matching passwords are accepted"), "wander tulip");
        assert!(typed(["wander tulip", "wonder tulip"]).is_err());
        assert!(typed(["password1234", "password1234"]).is_err(), "too easy to guess");
    }

    #[test]
    fn some_words_of_the_recovery_key_are_asked_again() {
        let words: Vec<String> = (1..=24).map(|n| format!("word{n}")).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let position = |question: &str| {
            let digits = question.split_once("ord ").expect("a position").1;
            digits.chars().take_while(char::is_ascii_digit).collect::<String>()
        };
        for seed in [0, 1, 23, 24, 12_345, u64::MAX] {
            let mut asked = Vec::new();
            assert!(super::ask_words(&words, seed, &mut |q| {
                asked.push(position(q));
                Some(format!(" WORD{}\n", position(q)))
            }));
            asked.sort();
            asked.dedup();
            assert_eq!(asked.len(), 3, "three different words");
        }
        // Wrong once, then right; and someone who gives up.
        let mut wrong = true;
        assert!(super::ask_words(&words, 5, &mut |q| Some(if std::mem::take(&mut wrong) { "word".into() } else { format!("word{}", position(q)) })));
        for answer in [None, Some(String::from("\n"))] {
            assert!(!super::ask_words(&words, 5, &mut |_| answer.clone()));
        }
    }

    #[test]
    fn exported_names_stay_in_the_folder_and_do_not_collide() {
        let mut used = std::collections::HashSet::new();
        for hostile in ["..", ".", "", "../../escaped", "/etc/passwd", "a/b", "a\0b"] {
            let n = local_name(hostile, &mut used);
            let parts: Vec<_> = std::path::Path::new(&n).components().collect();
            assert!(matches!(parts[..], [std::path::Component::Normal(_)]), "{hostile:?} became {n:?}");
        }
        let mut used = std::collections::HashSet::new();
        let names: Vec<_> = ["a/b", "a_b", "A_B", "plain.txt"].iter().map(|n| local_name(n, &mut used)).collect();
        assert_eq!(names, ["a_b", "a_b (1)", "A_B (2)", "plain.txt"]);
        let base = "界".repeat(84);
        local_name(&format!("{base}_ab"), &mut used);
        let duplicate = local_name(&format!("{base}/ab"), &mut used);
        assert!(duplicate.len() <= 255 && duplicate.ends_with(" (1)"));
    }
}
