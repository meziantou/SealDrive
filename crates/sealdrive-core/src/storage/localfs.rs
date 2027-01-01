use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use super::{Backend, OBJECT_PREFIXES, StorageError, StorageResult, check_len, has_objects, validate_name};
use crate::format::{MARKER_NAME, PREFIX_KEYS, max_object_len};

/// No write takes that long, here or on another device that shares the folder.
pub(super) const LEFTOVER_AGE: Duration = Duration::from_hours(24);

/// Local folder backend with atomic, no-replace creation (spec 07 §3).
#[derive(Clone)]
pub struct LocalFsBackend {
    root: PathBuf,
}

fn io_err(e: &std::io::Error, name: &str) -> StorageError {
    match e.kind() {
        ErrorKind::NotFound => StorageError::NotFound(name.to_string()),
        ErrorKind::AlreadyExists => StorageError::AlreadyExists(name.to_string()),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => StorageError::PermissionDenied(name.to_string()),
        _ if is_disconnected(e) => StorageError::Unavailable(format!("{name}: {e}")),
        _ => StorageError::Io(format!("{name}: {e}")),
    }
}

/// Whether the folder is on a network share whose server no longer answers, or on a drive that was just unplugged: the share
/// can stay mounted for a while. It says nothing about the object.
fn is_disconnected(e: &std::io::Error) -> bool {
    let by_kind = matches!(
        e.kind(),
        ErrorKind::TimedOut
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::StaleNetworkFileHandle
    );
    // ENXIO, ENODEV and EHOSTDOWN have no kind of their own.
    let host_down = if cfg!(target_vendor = "apple") { 64 } else { 112 };
    by_kind || (cfg!(unix) && e.raw_os_error().is_some_and(|code| matches!(code, 6 | 19) || code == host_down))
}

impl LocalFsBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, name: &str) -> PathBuf {
        let mut p = self.root.clone();
        for seg in name.split('/') {
            p.push(seg);
        }
        p
    }

    /// Fails when the vault isn't there: its drive was unplugged or its network share disconnected, and what remains is no
    /// folder at all, or an empty mount point. A write would silently go to a new folder on the local disk, and a missing
    /// object would look deleted. The marker alone may be lost: the folder of the unlock methods says as much.
    fn check_present(&self) -> StorageResult<()> {
        for name in [MARKER_NAME, PREFIX_KEYS] {
            match fs::metadata(self.root.join(name)) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::Unavailable(format!("{}: {e}", self.root.display()))),
            }
        }
        Err(StorageError::Unavailable(format!("the vault's folder {} is not there; is its drive connected?", self.root.display())))
    }

    /// `check_present` for an operation on `name` that found nothing. The marker itself may be missing: that is how one
    /// finds out that there is no vault.
    fn missing(&self, name: &str) -> StorageResult<()> {
        if name == MARKER_NAME { Ok(()) } else { self.check_present() }
    }

    fn failed<T>(&self, e: &std::io::Error, name: &str) -> StorageResult<T> {
        if e.kind() == ErrorKind::NotFound {
            self.missing(name)?;
        }
        Err(io_err(e, name))
    }

    /// Deletes the temporary files older than `max_age` that interrupted writes have left.
    pub(super) fn cleanup_tmp(&self, max_age: Duration) {
        let Ok(entries) = fs::read_dir(self.root.join("tmp")) else { return };
        for e in entries.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "part")) {
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok()).is_some_and(|age| age > max_age);
            if old {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    /// Reads at most one byte more than what the object can have, even if the file grows meanwhile.
    pub(super) fn get_sync(&self, name: &str) -> StorageResult<Vec<u8>> {
        let f = File::open(self.path(name)).or_else(|e| self.failed(&e, name))?;
        let len = f.metadata().map_err(|e| io_err(&e, name))?.len();
        check_len(name, len)?;
        let mut data = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        f.take(max_object_len(name).saturating_add(1)).read_to_end(&mut data).map_err(|e| io_err(&e, name))?;
        check_len(name, data.len() as u64)?;
        Ok(data)
    }

    fn range_sync(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        let mut f = File::open(self.path(name)).or_else(|e| self.failed(&e, name))?;
        f.seek(SeekFrom::Start(offset)).map_err(|e| io_err(&e, name))?;
        let mut buf = vec![0u8; usize::try_from(len).map_err(|_e| StorageError::Io(format!("{name}: range out of bounds")))?];
        f.read_exact(&mut buf)
            .map_err(|e| if e.kind() == ErrorKind::UnexpectedEof { StorageError::Io(format!("{name}: short read")) } else { io_err(&e, name) })?;
        Ok(buf)
    }

    /// Reads on another thread: the folder may be on a network drive, and the reads that the engine starts together would wait
    /// for each other. Not for writes and deletions, which would go on after the operation that asked for them is dropped.
    async fn off_thread<T: Send + 'static>(&self, name: &str, read: impl FnOnce(&Self, &str) -> StorageResult<T> + Send + 'static) -> StorageResult<T> {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return read(self, name) };
        let (backend, object) = (self.clone(), name.to_string());
        runtime.spawn_blocking(move || read(&backend, &object)).await.map_err(|e| StorageError::Io(format!("{name}: {e}")))?
    }

    pub fn put_sync(&self, name: &str, data: &[u8]) -> StorageResult<()> {
        self.create(name, data, false).map(|_| ())
    }

    /// Creates a folder of the vault, but never the vault's own: if it went away since `check_present`, an object would go to
    /// a new folder in its place, and be lost when the vault comes back, after its write has succeeded.
    fn create_folder(&self, name: &str) -> std::io::Result<()> {
        let mut path = self.root.clone();
        for part in name.split('/') {
            path.push(part);
            // Some shares give another error than `AlreadyExists` for a folder that exists.
            if let Err(e) = fs::create_dir(&path)
                && !path.is_dir()
            {
                return Err(e);
            }
        }
        Ok(())
    }

    /// Creates an object. With `verify`, the file is read back first: if it is not `data`, the object is not created, and the
    /// result is `false`.
    fn create(&self, name: &str, data: &[u8], verify: bool) -> StorageResult<bool> {
        validate_name(name)?;
        self.missing(name)?; // Only creating a vault, which starts with its marker, may create its folder.
        let final_path = self.path(name);
        if final_path.exists() {
            return Err(StorageError::AlreadyExists(name.to_string()));
        }
        if name == MARKER_NAME {
            fs::create_dir_all(&self.root).map_err(|e| io_err(&e, name))?;
        }
        let tmp_dir = self.root.join("tmp");
        self.create_folder("tmp").or_else(|e| self.failed(&e, name))?;
        let tmp = tmp_dir.join(format!("{}.part", crate::ids::Id::random().to_hex()));
        let result = (|| {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp).or_else(|e| self.failed(&e, name))?;
            if verify {
                skip_cache(&f);
            }
            f.write_all(data).map_err(|e| io_err(&e, name))?;
            sync_file(&f).map_err(|e| io_err(&e, name))?;
            drop(f);
            if verify && !has_content(&tmp, data).map_err(|e| io_err(&e, name))? {
                return Ok(false);
            }
            let parent = final_path.parent().ok_or_else(|| StorageError::InvalidName(name.to_string()))?;
            if let Some((folder, _)) = name.rsplit_once('/')
                && !parent.exists()
            {
                self.create_folder(folder).or_else(|e| self.failed(&e, name))?;
                sync_dir(parent.parent().unwrap_or(parent));
            }
            publish_file(&tmp, &final_path).or_else(|e| self.failed(&e, name))?;
            sync_dir(parent);
            Ok(true)
        })();
        let _ = fs::remove_file(&tmp);
        result
    }

    pub(crate) fn list_sync(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.list_with(prefix, &HashMap::new())
    }

    /// Doesn't read the size of the objects in `known` again: they never change, and one request for each takes long.
    pub(crate) fn list_with(&self, prefix: &str, known: &HashMap<String, u64>) -> StorageResult<Vec<(String, u64)>> {
        self.walk(prefix, known, || self.check_present())
    }

    /// `missing` tells whether a folder that doesn't exist is an empty one, or an error.
    fn walk(&self, prefix: &str, known: &HashMap<String, u64>, missing: impl Fn() -> StorageResult<()>) -> StorageResult<Vec<(String, u64)>> {
        // Walk the deepest existing directory that covers the prefix.
        let dir_part = prefix.rsplit_once('/').map_or("", |(dir, _)| dir);
        let start = if dir_part.is_empty() { self.root.clone() } else { self.path(dir_part) };
        let mut out = Vec::new();
        let mut stack = vec![(start, dir_part.to_string())];
        while let Some((dir, rel)) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    missing()?;
                    continue;
                }
                Err(e) => return Err(io_err(&e, &rel)),
            };
            // An entry that can't be read is an error, not a missing object: the caller would act on part of the vault.
            // Only what was deleted since the folder was opened is skipped.
            for e in entries {
                let e = match e {
                    Ok(e) => e,
                    Err(e) => return Err(io_err(&e, &rel)),
                };
                let Some(fname) = e.file_name().to_str().map(str::to_string) else { continue };
                let rel_name = if rel.is_empty() { fname } else { format!("{rel}/{fname}") };
                if rel_name == "tmp" {
                    continue;
                }
                if let Some(size) = known.get(&rel_name) {
                    out.push((rel_name, *size));
                    continue;
                }
                let Some(ft) = unless_deleted(e.file_type(), &rel_name)? else { continue };
                if ft.is_dir() {
                    if prefix.starts_with(&format!("{rel_name}/")) || rel_name.starts_with(prefix) {
                        stack.push((e.path(), rel_name));
                    }
                } else if ft.is_file() && rel_name.starts_with(prefix) {
                    let Some(meta) = unless_deleted(e.metadata(), &rel_name)? else { continue };
                    out.push((rel_name, meta.len()));
                }
            }
        }
        Ok(out)
    }
}

/// `None` for a file that was deleted since its folder was read.
fn unless_deleted<T>(r: std::io::Result<T>, name: &str) -> StorageResult<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        // `NotFound` here would make a folder that can't be read look like one that doesn't exist.
        Err(e) => Err(io_err(&e, name)),
    }
}

/// Gives a complete temporary file its final name, and never replaces an existing file (`AlreadyExists`).
/// The temporary file may remain: the caller deletes it.
pub fn publish_file(tmp: &Path, target: &Path) -> std::io::Result<()> {
    publish_with(tmp, target, |tmp, target| fs::hard_link(tmp, target))
}

/// The errors with which file systems without hard links refuse one.
fn links_unsupported(e: &std::io::Error) -> bool {
    if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::PermissionDenied) {
        return true;
    }
    let code = e.raw_os_error();
    if cfg!(windows) {
        // ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED
        matches!(code, Some(1 | 50))
    } else if cfg!(any(target_os = "linux", target_os = "android")) {
        // EOPNOTSUPP, ENOSYS
        matches!(code, Some(95 | 38))
    } else {
        false
    }
}

fn publish_with(tmp: &Path, target: &Path, hard_link: impl Fn(&Path, &Path) -> std::io::Result<()>) -> std::io::Result<()> {
    // A hard link is atomic and fails if the target exists.
    match hard_link(tmp, target) {
        Ok(()) => return Ok(()),
        // exFAT, FAT and many network file systems have no hard links, and each reports it with its own error.
        Err(e) if links_unsupported(&e) => {}
        // A full disk or a failing drive: copying would fail too, or leave a damaged object.
        Err(e) => return Err(e),
    }
    // Creating the target exclusively never replaces anything either. The complete file then takes the place of this empty
    // one in one step. A crash in between leaves an empty object, which readers treat as not there yet, and which is
    // written again (a journaled log) or deleted by maintenance (a pack), but never a damaged one.
    drop(OpenOptions::new().write(true).create_new(true).open(target)?);
    let renamed = fs::rename(tmp, target);
    if renamed.is_err() {
        let _ = fs::remove_file(target);
    }
    renamed
}

/// Writes a file to disk, as completely as its file system can.
///
/// On macOS, `File::sync_all` also asks the drive to empty its own cache (`F_FULLFSYNC`), and fails with "Operation not
/// supported" where that doesn't exist, as on some network shares. `fsync` then does what is possible: on a share, it sends
/// the data to the server.
pub fn sync_file(file: &File) -> std::io::Result<()> {
    sync_with(file, File::sync_all)
}

fn sync_with(file: &File, full_sync: impl Fn(&File) -> std::io::Result<()>) -> std::io::Result<()> {
    match full_sync(file) {
        #[cfg(target_vendor = "apple")]
        Err(e) if e.kind() == ErrorKind::Unsupported => Ok(rustix::fs::fsync(file)?),
        synced => synced,
    }
}

/// Asks the system not to keep in memory what is read and written through `file`. Otherwise, reading a file that was just
/// written gives back what is in memory, and says nothing about the drive.
///
/// macOS still reads what it has in memory: the file must also be written that way. Linux forgets what it has already sent to
/// the drive. Best effort: some file systems ignore it. On Windows, the file must be opened in another way: see `has_content`.
#[cfg_attr(windows, expect(clippy::missing_const_for_fn, reason = "it does nothing on Windows only"))]
fn skip_cache(file: &File) {
    // Miri cannot emulate these calls.
    if cfg!(miri) {
        return;
    }
    #[cfg(target_vendor = "apple")]
    let _ = rustix::fs::fcntl_nocache(file, true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    let _ = file;
}

/// Whether the file holds exactly `data`, read from the drive if the system allows it.
fn has_content(path: &Path, data: &[u8]) -> std::io::Result<bool> {
    #[cfg(windows)]
    {
        const ERROR_INVALID_PARAMETER: i32 = 87;
        match open_unbuffered(path).and_then(|f| same_content(&f, data)) {
            // This drive or this share can't do it, or needs a larger alignment.
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER) => {}
            r => return r,
        }
    }
    let f = File::open(path)?;
    skip_cache(&f);
    same_content(&f, data)
}

/// Reads don't come from the memory of the system.
#[cfg(windows)]
fn open_unbuffered(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
    OpenOptions::new().read(true).custom_flags(FILE_FLAG_NO_BUFFERING).open(path)
}

fn same_content(mut f: &File, data: &[u8]) -> std::io::Result<bool> {
    const PART: usize = 1 << 20;
    // Windows only reads from the drive whole sectors, into memory aligned on them.
    const SECTOR: usize = 4096;
    if f.metadata()?.len() != data.len() as u64 {
        return Ok(false);
    }
    let mut memory = vec![0; PART + SECTOR];
    let start = memory.as_ptr().align_offset(SECTOR);
    let buffer = memory.get_mut(start..).and_then(|m| m.get_mut(..PART)).ok_or_else(|| std::io::Error::other("no aligned memory"))?;
    let mut rest = data;
    while !rest.is_empty() {
        let n = match f.read(buffer) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            r => r?,
        };
        match (rest.split_at_checked(n), buffer.get(..n)) {
            (Some((part, after)), Some(read)) if n > 0 && part == read => rest = after,
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// Makes a new directory entry durable. Best effort: some file systems cannot sync a directory.
pub(crate) fn sync_dir(dir: &Path) {
    // Miri (which checks the FFI tests for undefined behaviour) cannot emulate fsync on a directory.
    if cfg!(miri) {
        return;
    }
    if let Ok(f) = File::open(dir) {
        let _ = sync_file(&f);
    }
}

#[async_trait::async_trait]
impl Backend for LocalFsBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.put_sync(name, &data)
    }

    async fn put_verified(&self, name: &str, data: Vec<u8>) -> StorageResult<bool> {
        self.create(name, &data, true)
    }

    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        validate_name(name)?;
        self.off_thread(name, Self::get_sync).await
    }

    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        validate_name(name)?;
        self.off_thread(name, move |b, name| b.range_sync(name, offset, len)).await
    }

    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        validate_name(name)?;
        match fs::metadata(self.path(name)) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == ErrorKind::NotFound => self.missing(name).map(|()| None),
            Err(e) => Err(io_err(&e, name)),
        }
    }

    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.list_sync(prefix)
    }

    async fn delete(&self, name: &str) -> StorageResult<()> {
        validate_name(name)?;
        match fs::remove_file(self.path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => self.missing(name),
            Err(e) => Err(io_err(&e, name)),
        }
    }

    async fn delete_leftovers(&self) {
        self.cleanup_tmp(LEFTOVER_AGE);
    }

    /// `list` can't tell: without a marker, it refuses the folder.
    async fn holds_objects(&self) -> StorageResult<bool> {
        for prefix in OBJECT_PREFIXES {
            if has_objects(&self.walk(prefix, &HashMap::new(), || Ok(()))?) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The files take no space on the disk, except on Windows. Without a limit, reading them would take their size in memory.
    #[cfg(unix)]
    #[test]
    fn a_file_larger_than_its_object_can_be_is_refused() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let b = LocalFsBackend::new(dir.path());
        b.put_sync(MARKER_NAME, b"{}").expect("write stored object");
        for name in [MARKER_NAME, "labels/a.json", "keys/a.key", "logs/a", "checkpoints/a", "packs/ab/abcd"] {
            let path = b.path(name);
            fs::create_dir_all(path.parent().expect("parent folder")).expect("create folder");
            let max = max_object_len(name);
            let f = File::create(&path).expect("create file");
            f.set_len(max.saturating_add(1)).expect("set file size");
            assert_eq!(b.get_sync(name), Err(StorageError::TooLarge(name.to_string())));
            f.set_len(1 << 40).expect("set file size");
            assert_eq!(b.get_sync(name), Err(StorageError::TooLarge(name.to_string())));
            if max <= 8 * 1024 * 1024 {
                f.set_len(max).expect("set file size");
                assert_eq!(b.get_sync(name).map(|d| d.len() as u64), Ok(max));
            }
        }
    }

    /// Part of a folder must never pass for all of it: what is missing would look deleted.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_can_only_be_read_in_part_is_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("create temp directory");
        let b = LocalFsBackend::new(dir.path());
        b.put_sync(MARKER_NAME, b"{}").expect("write stored object");
        b.put_sync("logs/ab/abcd", b"log").expect("write stored object");
        assert_eq!(b.list_sync("logs/").expect("list stored objects"), [("logs/ab/abcd".to_string(), 3)]);
        // The names can be read, but nothing else.
        let sub = dir.path().join("logs/ab");
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o444)).expect("set test permissions");
        let listed = b.list_sync("logs/");
        let root = fs::metadata(sub.join("abcd")).is_ok(); // permissions don't stop the administrator
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).expect("set test permissions");
        assert!(root || matches!(listed, Err(StorageError::PermissionDenied(_))), "{listed:?}");

        assert!(unless_deleted::<()>(Err(ErrorKind::NotFound.into()), "x").expect("missing object is not an error").is_none());
        assert!(unless_deleted::<()>(Err(std::io::Error::other("the network share is gone")), "x").is_err());
    }

    /// "Offline" for the applications: the share is mounted, but its server doesn't answer.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn a_share_that_does_not_answer_is_unavailable() {
        let error = |code| io_err(&std::io::Error::from_raw_os_error(code), "keys");
        // ETIMEDOUT, ENOTCONN, EHOSTDOWN, EHOSTUNREACH, ENETDOWN, ENETUNREACH, ESTALE, ENXIO, ENODEV
        for code in [60, 57, 64, 65, 50, 51, 70, 6, 19] {
            assert!(matches!(error(code), StorageError::Unavailable(_)), "{code}: {:?}", error(code));
        }
        // EIO, ENOSPC: the disk answers.
        for code in [5, 28] {
            assert!(matches!(error(code), StorageError::Io(_)), "{code}: {:?}", error(code));
        }
    }

    #[tokio::test]
    async fn old_temporary_files_are_deleted() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let b = LocalFsBackend::new(dir.path());
        let tmp = dir.path().join("tmp");
        fs::create_dir_all(&tmp).expect("create test directory");
        let old = SystemTime::now() - Duration::from_hours(25);
        for (name, time) in [("old.part", old), ("new.part", SystemTime::now()), ("something else", old)] {
            let f = File::create(tmp.join(name)).expect("create test file");
            f.set_modified(time).expect("set test time");
        }
        b.delete_leftovers().await;
        assert!(!tmp.join("old.part").exists());
        assert!(tmp.join("new.part").exists() && tmp.join("something else").exists());
    }

    #[test]
    fn a_vault_that_went_away_is_not_created_again() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let root = dir.path().join("vault");
        let b = LocalFsBackend::new(&root);
        for folder in ["tmp", "packs/ab"] {
            assert_eq!(b.create_folder(folder).expect_err("there is no vault").kind(), ErrorKind::NotFound);
        }
        assert!(!root.exists());
        b.put_sync(MARKER_NAME, b"{}").expect("a new vault starts with its marker");
        for _ in 0..2 {
            b.create_folder("packs/ab").expect("create a folder");
        }
        assert!(root.join("packs/ab").is_dir());
    }

    /// A drive that is unplugged, or a share that is disconnected, at any step of a write.
    #[cfg(unix)]
    #[test]
    fn nothing_is_lost_when_the_vault_goes_away_during_a_write() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().expect("create temp directory");
        let (root, away) = (dir.path().join("vault"), dir.path().join("away"));
        let b = LocalFsBackend::new(&root);
        b.put_sync(MARKER_NAME, b"{}").expect("write stored object");
        let stop = AtomicBool::new(false);
        let written = std::thread::scope(|s| {
            let writer = s.spawn(|| {
                let names = (0_u32..).take_while(|_| !stop.load(Ordering::Relaxed)).map(|i| format!("packs/{i:08x}/{i:08x}"));
                names.filter(|name| b.put_sync(name, b"pack").is_ok()).collect::<Vec<_>>()
            });
            for i in 0..50 {
                std::thread::sleep(Duration::from_micros(5000 + i * 97));
                fs::rename(&root, &away).expect("disconnect");
                std::thread::sleep(Duration::from_millis(10));
                // Not `assert`: the writer must stop first.
                let created = root.exists();
                if created {
                    let _ = fs::remove_dir_all(&root);
                }
                let back = fs::rename(&away, &root);
                if created || back.is_err() {
                    stop.store(true, Ordering::Relaxed);
                    panic!("a write made the vault's folder again");
                }
            }
            stop.store(true, Ordering::Relaxed);
            writer.join().expect("write stored objects")
        });
        for name in written {
            assert!(root.join(&name).exists(), "{name} was written, and is not there");
        }
    }

    /// Some network shares refuse the full sync of macOS: ENOTSUP.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn files_are_synced_without_full_sync() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let file = File::create(dir.path().join("object")).expect("create test file");
        sync_with(&file, |_| Err(std::io::Error::from_raw_os_error(45))).expect("sync test file");
        // A failing drive or a full disk is not a reason to go on.
        for code in [5, 28] {
            let err = sync_with(&file, |_| Err(std::io::Error::from_raw_os_error(code))).expect_err("the failure is reported");
            assert_eq!(err.raw_os_error(), Some(code));
        }
        // Neither is a failure of `fsync` itself: a pipe has nothing to sync.
        let (_reader, writer) = std::io::pipe().expect("create test pipe");
        let pipe = File::from(std::os::fd::OwnedFd::from(writer));
        sync_with(&pipe, |_| Err(ErrorKind::Unsupported.into())).expect_err("the failure is reported");
    }

    #[tokio::test]
    async fn an_object_is_read_back_before_it_gets_its_name() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let b = LocalFsBackend::new(dir.path());
        b.put_sync(MARKER_NAME, b"{}").expect("write stored object");
        for (name, size) in [("packs/empty", 0), ("packs/small", 5000), ("packs/exact", 1 << 20), ("packs/large", (2 << 20) + 123)] {
            let data: Vec<u8> = (0..size).map(|i: u32| i.to_le_bytes()[i as usize % 3]).collect();
            assert!(b.put_verified(name, data.clone()).await.expect("write stored object"), "{name}");
            assert_eq!(b.get(name).await.expect("read stored object"), data, "{name}");
            assert!(matches!(b.put_verified(name, data).await, Err(StorageError::AlreadyExists(_))), "{name}");
        }
        assert_eq!(fs::read_dir(dir.path().join("tmp")).expect("list test directory").count(), 0);
    }

    /// Without the ordinary read that replaces it where it is refused.
    #[cfg(windows)]
    #[test]
    fn files_of_any_size_are_read_from_the_drive() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let path = dir.path().join("object");
        for size in [0, 1, 4096, 5000, 1 << 20, (2 << 20) + 123] {
            let data = vec![7; size];
            fs::write(&path, &data).expect("write test file");
            assert!(same_content(&open_unbuffered(&path).expect("open test file"), &data).expect("read test file"), "{size}");
        }
    }

    #[test]
    fn a_file_that_differs_is_noticed() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let path = dir.path().join("object");
        let data: Vec<u8> = (0..(1_u32 << 20) + 50).map(|i| i.to_le_bytes()[1]).collect();
        fs::write(&path, &data).expect("write test file");
        assert!(has_content(&path, &data).expect("read test file"));
        for at in [0, 1 << 20, data.len() - 1] {
            let mut other = data.clone();
            other[at] ^= 1;
            assert!(!has_content(&path, &other).expect("read test file"), "{at}");
        }
        assert!(!has_content(&path, &data[1..]).expect("read test file"), "longer");
        assert!(!has_content(&path, &[&data[..], b"x"].concat()).expect("read test file"), "cut short");
        has_content(&dir.path().join("none"), &data).expect_err("there is nothing to read");
    }

    #[test]
    fn objects_are_published_without_hard_links() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let (tmp, target) = (dir.path().join("tmp"), dir.path().join("object"));
        // What exFAT reports on Linux (EPERM) and Windows (ERROR_INVALID_FUNCTION), and on macOS (ENOTSUP) or Linux
        // (EOPNOTSUPP) for some network file systems.
        let codes: &[i32] = if cfg!(target_os = "macos") {
            &[1, 45]
        } else if cfg!(target_os = "linux") {
            &[1, 95]
        } else {
            &[1]
        };
        for &code in codes {
            fs::write(&tmp, format!("content {code}")).expect("write test file");
            let unsupported = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(code));
            publish_with(&tmp, &target, unsupported).expect("publish test object");
            assert_eq!(fs::read_to_string(&target).expect("read test file as text"), format!("content {code}"));
            fs::write(&tmp, "other").expect("write test file");
            let err = publish_with(&tmp, &target, unsupported).expect_err("publish must not replace an existing object");
            assert_eq!(err.kind(), ErrorKind::AlreadyExists, "never replaced");
            assert_eq!(fs::read_to_string(&target).expect("read test file as text"), format!("content {code}"));
            fs::remove_file(&target).expect("remove test file");
        }
        // One that fails after the name was taken leaves nothing under it.
        let gone = dir.path().join("gone");
        publish_with(&gone, &target, |_, _| Err(ErrorKind::Unsupported.into())).expect_err("there is nothing to publish");
        assert!(!target.exists());
        // Any other failure is not a reason to go on.
        let full = |_: &Path, _: &Path| Err(std::io::Error::from(ErrorKind::StorageFull));
        assert_eq!(publish_with(&tmp, &target, full).expect_err("the failure is reported").kind(), ErrorKind::StorageFull);
        assert!(!target.exists());
    }
}
