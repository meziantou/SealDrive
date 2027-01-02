//! A complete copy of a vault on this device, usable while its storage can't be reached (spec 07 §8).
//!
//! The engine only works on the copy. `Vault::replicate` (engine) exchanges objects with the storage.
//!
//! ```text
//! objects/   the encrypted objects, laid out as in any vault folder
//! listing    what the storage held at the last synchronization
//! pending/   one file per object that the storage may not have yet, created before the object. That of a log is empty until
//!            the log is first sent
//! carry      names of the items that pending changes need (sealed like a log, see the engine)
//! offline    present while the user works offline: the storage is not used, even if it can be reached
//! *.lock     locks between the processes that use the copy
//! ```

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;

use super::localfs::LEFTOVER_AGE;
use super::{Backend, DynBackend, LocalFsBackend, StorageError, StorageResult, check_len, sync_dir, sync_file, validate_name};
use crate::error::Result;
use crate::format::keyslot::KeySlot;
use crate::format::marker::{Marker, StoredMarker};
use crate::format::{MARKER_NAME, PREFIX_CHECKPOINTS, PREFIX_KEYS, PREFIX_LABELS, PREFIX_LOGS, PREFIX_PACKS, id_from_name};
use crate::ids::Id;

/// One process at a time exchanges metadata and changes with the storage.
pub(crate) const LOCK_SYNC: &str = "sync.lock";
/// Shared while a change is saved, exclusive while the listing changes or objects are removed.
pub(crate) const LOCK_LISTING: &str = "listing.lock";
/// One process at a time downloads the content of files.
pub(crate) const LOCK_DOWNLOAD: &str = "download.lock";

/// Created and deleted by the applications, for all the processes that use the copy.
const OFFLINE: &str = "offline";

const LISTING_HEADER: &str = "sealdrive-listing 1";

/// What the storage held at a synchronization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Listing {
    pub objects: BTreeMap<String, u64>,
    /// Incremented each time objects are gone from the storage: what was decided before may use data that is gone.
    pub removals: u64,
    /// The value of `removals` when the copy last removed its own objects.
    pub cleaned: u64,
    pub time_ms: u64,
}

impl Listing {
    fn to_bytes(&self) -> Vec<u8> {
        use std::fmt::Write;
        let mut s = format!("{LISTING_HEADER}\n{} {} {}\n", self.removals, self.cleaned, self.time_ms);
        for (name, size) in &self.objects {
            let _ = writeln!(s, "{size} {name}");
        }
        s
            // The last line proves that the file is whole.
            .into_bytes()
            .into_iter()
            .chain(*b"end\n")
            .collect()
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut lines = std::str::from_utf8(bytes).ok()?.strip_suffix("end\n")?.lines();
        if lines.next()? != LISTING_HEADER {
            return None;
        }
        let mut numbers = lines.next()?.split(' ').map(str::parse::<u64>);
        let mut number = || numbers.next()?.ok();
        let (removals, cleaned, time_ms) = (number()?, number()?, number()?);
        let objects = lines
            .map(|l| {
                let (size, name) = l.split_once(' ')?;
                validate_name(name).ok()?;
                Some((name.to_string(), size.parse().ok()?))
            })
            .collect::<Option<_>>()?;
        Some(Self { objects, removals, cleaned, time_ms })
    }
}

/// Released when it is dropped.
pub(crate) struct FileLock(#[expect(dead_code, reason = "closing the file releases the lock")] File);

type Stamp = (Option<SystemTime>, u64);

/// The storage of a copy, out of reach while the user works offline. An exchange in progress stops at its next request, as
/// when the connection is lost.
struct Switch {
    offline: PathBuf,
    storage: DynBackend,
}

impl Switch {
    fn storage(&self) -> StorageResult<&DynBackend> {
        match self.offline.try_exists() {
            Ok(false) => Ok(&self.storage),
            Ok(true) => Err(StorageError::Unavailable("working offline".into())),
            Err(e) => Err(io(&e, &self.offline)),
        }
    }
}

#[async_trait::async_trait]
impl Backend for Switch {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.storage()?.put(name, data).await
    }
    async fn put_verified(&self, name: &str, data: Vec<u8>) -> StorageResult<bool> {
        self.storage()?.put_verified(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.storage()?.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.storage()?.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.storage()?.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.storage()?.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.storage()?.delete(name).await
    }
    async fn delete_leftovers(&self) {
        if let Ok(storage) = self.storage() {
            storage.delete_leftovers().await;
        }
    }
}

/// The copy of a vault, and the storage it is a copy of.
pub struct ReplicaBackend {
    dir: PathBuf,
    local: LocalFsBackend,
    remote: DynBackend,
    cached: Mutex<Option<(Stamp, Arc<Listing>)>>,
    /// The packs that `pack_sizes` found whole last time.
    whole_packs: Mutex<HashMap<String, u64>>,
}

fn io(e: &std::io::Error, what: &Path) -> StorageError {
    StorageError::Io(format!("{}: {e}", what.display()))
}

impl ReplicaBackend {
    /// `dir` is the folder of the copy, created if needed. It is only for this copy.
    pub fn new(dir: impl Into<PathBuf>, remote: DynBackend) -> StorageResult<Arc<Self>> {
        let dir = dir.into();
        // Removing the copy deletes these folders: they must not be those of something else.
        if !dir.join("objects").exists() && !dir.join("listing").exists() && has_files(&dir)? {
            return Err(StorageError::Io(format!("{}: the folder of an offline copy must be empty", dir.display())));
        }
        for sub in ["objects", "pending"] {
            let p = dir.join(sub);
            fs::create_dir_all(&p).map_err(|e| io(&e, &p))?;
        }
        let remote = Arc::new(Switch { offline: dir.join(OFFLINE), storage: remote });
        let local = LocalFsBackend::new(dir.join("objects"));
        // Maintenance runs on the storage, not on the copy.
        local.cleanup_tmp(LEFTOVER_AGE);
        Ok(Arc::new(Self { local, dir, remote, cached: Mutex::new(None), whole_packs: Mutex::default() }))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The storage that this is a copy of. `Unavailable` while the user works offline.
    pub const fn remote(&self) -> &DynBackend {
        &self.remote
    }

    pub(crate) const fn local(&self) -> &LocalFsBackend {
        &self.local
    }

    /// The packs of the copy, with their sizes. The app asks every few seconds: those that were whole, as `listing` says, are not
    /// measured again.
    pub(crate) fn pack_sizes(&self, listing: &Listing) -> StorageResult<HashMap<String, u64>> {
        let mut known = self.whole_packs.lock();
        let found: HashMap<_, _> = self.local.list_with(PREFIX_PACKS, &known)?.into_iter().collect();
        *known = found.iter().filter(|(name, size)| listing.objects.get(*name) == Some(size)).map(|(name, size)| (name.clone(), *size)).collect();
        drop(known);
        Ok(found)
    }

    /// Deletes a copy, with the changes that the storage doesn't have. Other files in the folder are kept.
    pub fn remove(dir: &Path) -> std::io::Result<()> {
        // First the listing: what remains after an interruption is not taken for a usable copy.
        for f in ["listing", "carry", OFFLINE, LOCK_SYNC, LOCK_LISTING, LOCK_DOWNLOAD] {
            unless_missing(fs::remove_file(dir.join(f)))?;
        }
        for d in ["pending", "objects"] {
            unless_missing(fs::remove_dir_all(dir.join(d)))?;
        }
        match fs::remove_dir(dir) {
            Err(e) if !matches!(e.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty) => Err(e),
            _ => Ok(()),
        }
    }

    /// How many changes in the copy at `dir` are not in the storage yet.
    pub fn pending_changes_in(dir: &Path) -> StorageResult<usize> {
        Ok(pending_names(dir)?.iter().filter(|n| n.starts_with(PREFIX_LOGS)).count())
    }

    /// Whether the copy can be opened without the storage.
    pub fn is_ready(&self) -> bool {
        self.dir.join("listing").exists()
    }

    /// Waits for a lock without blocking the thread: on a single thread, the holder could never release it.
    pub(crate) async fn lock(&self, name: &str, shared: bool) -> StorageResult<FileLock> {
        let path = self.dir.join(name);
        let file = open_lock(&path)?;
        let tried = if shared { file.try_lock_shared() } else { file.try_lock() };
        match tried {
            Ok(()) => return Ok(FileLock(file)),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Error(e)) => return Err(io(&e, &path)),
        }
        let (tx, rx) = futures_channel::oneshot::channel();
        std::thread::spawn(move || {
            let locked = if shared { file.lock_shared() } else { file.lock() };
            // If nobody waits any more, the file is closed here.
            let _ = tx.send(locked.map(|()| file));
        });
        match rx.await {
            Ok(Ok(file)) => Ok(FileLock(file)),
            Ok(Err(e)) => Err(io(&e, &path)),
            Err(_) => Err(StorageError::Io(format!("{}: could not be locked", path.display()))),
        }
    }

    /// `None` if another process, or another task, holds it.
    pub(crate) fn try_lock(&self, name: &str) -> StorageResult<Option<FileLock>> {
        let path = self.dir.join(name);
        let file = open_lock(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(FileLock(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(io(&e, &path)),
        }
    }

    // ----- listing -----

    pub(crate) fn listing(&self) -> StorageResult<Arc<Listing>> {
        let path = self.dir.join("listing");
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Arc::default()),
            Err(e) => return Err(io(&e, &path)),
        };
        let stamp = (meta.modified().ok(), meta.len());
        let mut cached = self.cached.lock();
        if let Some((s, l)) = &*cached
            && *s == stamp
        {
            return Ok(l.clone());
        }
        let bytes = fs::read(&path).map_err(|e| io(&e, &path))?;
        // An empty listing would make the whole vault look deleted.
        let l = Arc::new(Listing::parse(&bytes).ok_or_else(|| StorageError::Io(format!("{}: damaged", path.display())))?);
        // The file may have been replaced since its metadata was read: then it is read again next time.
        *cached = Some((stamp, l.clone()));
        Ok(l)
    }

    pub(crate) fn save_listing(&self, l: &Listing) -> StorageResult<()> {
        self.write_atomic("listing", &l.to_bytes())?;
        *self.cached.lock() = None;
        Ok(())
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> StorageResult<()> {
        use std::io::Write;
        let path = self.dir.join(name);
        let tmp = self.dir.join(format!("{name}.{}.tmp", Id::random().short()));
        let write = || {
            let mut f = File::create(&tmp)?;
            f.write_all(bytes)?;
            sync_file(&f)?;
            drop(f);
            fs::rename(&tmp, &path)
        };
        write().map_err(|e| {
            let _ = fs::remove_file(&tmp);
            io(&e, &path)
        })?;
        sync_dir(&self.dir);
        Ok(())
    }

    pub(crate) fn carry(&self) -> StorageResult<Option<Vec<u8>>> {
        let path = self.dir.join("carry");
        match fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&e, &path)),
        }
    }

    pub(crate) fn set_carry(&self, bytes: Option<&[u8]>) -> StorageResult<()> {
        match bytes {
            Some(b) => self.write_atomic("carry", b),
            None => unless_missing(fs::remove_file(self.dir.join("carry"))).map_err(|e| io(&e, &self.dir)),
        }
    }

    // ----- pending objects -----

    fn marker(&self, name: &str) -> PathBuf {
        self.dir.join("pending").join(name.replace('/', "~"))
    }

    /// The objects of the copy that the storage may not have, with their sizes.
    pub(crate) fn pending(&self) -> StorageResult<BTreeMap<String, u64>> {
        let mut out = BTreeMap::new();
        for name in pending_names(&self.dir)? {
            // Without its object, the marker is of a save that is starting, or that was interrupted.
            if let Some(size) = self.local_size(&name)? {
                out.insert(name, size);
            }
        }
        Ok(out)
    }

    /// To call before a log is sent. Not flushed to the disk: a power loss at this very moment only has it sent twice.
    pub(crate) fn note_sending(&self, name: &str) -> StorageResult<()> {
        let p = self.marker(name);
        fs::write(&p, b"sent\n").map_err(|e| io(&e, &p))
    }

    /// Whether the storage may have a waiting log: the answer was lost.
    pub(crate) fn maybe_sent(&self, name: &str) -> bool {
        fs::metadata(self.marker(name)).is_ok_and(|m| m.len() != 0)
    }

    pub(crate) fn is_pending(&self, name: &str) -> bool {
        self.marker(name).exists()
    }

    pub(crate) fn pending_age(&self, name: &str) -> Option<Duration> {
        SystemTime::now().duration_since(fs::metadata(self.marker(name)).ok()?.modified().ok()?).ok()
    }

    pub(crate) fn clear_pending(&self, name: &str) -> StorageResult<()> {
        let p = self.marker(name);
        unless_missing(fs::remove_file(&p)).map_err(|e| io(&e, &p))
    }

    // ----- objects -----

    /// To call before an object that the storage doesn't have is written in the copy.
    fn add_pending(&self, name: &str) -> StorageResult<()> {
        validate_name(name)?;
        if self.listing()?.objects.contains_key(name) || self.local_size(name)?.is_some() {
            return Err(StorageError::AlreadyExists(name.to_string()));
        }
        let marker = self.marker(name);
        File::create(&marker).and_then(|f| sync_file(&f)).map_err(|e| io(&e, &marker))?;
        if let Some(dir) = marker.parent() {
            sync_dir(dir);
        }
        Ok(())
    }

    fn path(&self, name: &str) -> PathBuf {
        name.split('/').fold(self.local.root().to_path_buf(), |p, s| p.join(s))
    }

    pub(crate) fn local_size(&self, name: &str) -> StorageResult<Option<u64>> {
        let p = self.path(name);
        match fs::metadata(&p) {
            Ok(m) => Ok(Some(m.len())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&e, &p)),
        }
    }

    pub(crate) fn delete_local(&self, name: &str) -> StorageResult<()> {
        let p = self.path(name);
        unless_missing(fs::remove_file(&p)).map_err(|e| io(&e, &p))
    }

    /// Whether the copy has an object that takes `size` bytes in the storage. Nothing changes an object: of two sizes, the
    /// greatest is the right one, and the copy must not lose what the storage has cut short.
    pub(crate) fn has(&self, name: &str, size: u64) -> StorageResult<bool> {
        Ok(self.local_size(name)?.is_some_and(|s| s >= size))
    }

    /// Downloads an object, unless the copy has it. `false` if it is gone from the storage.
    pub(crate) async fn download(&self, name: &str, size: u64) -> StorageResult<bool> {
        if self.has(name, size)? || (self.is_pending(name) && self.local_size(name)?.is_some()) {
            return Ok(true);
        }
        // Damaged in the storage. It stays in the listing, and a shorter copy from before is kept: it may be the good one.
        if check_len(name, size).is_err() {
            return Ok(true);
        }
        let data = match self.remote.get(name).await {
            Ok(d) => d,
            Err(StorageError::TooLarge(_)) => return Ok(true),
            Err(StorageError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        // Cut short by an interrupted upload: read again once it is complete.
        self.delete_local(name)?;
        match self.local.put_sync(name, &data) {
            // Another process just downloaded it.
            Ok(()) | Err(StorageError::AlreadyExists(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// Replaces an object that is damaged here. If that is interrupted, the copy lacks it, and it is downloaded again.
    pub(crate) fn replace(&self, name: &str, data: &[u8]) -> StorageResult<()> {
        self.delete_local(name)?;
        match self.local.put_sync(name, data) {
            // Another process just did the same.
            Err(StorageError::AlreadyExists(_)) => Ok(()),
            r => r,
        }
    }

    /// Sends an object. One that an interrupted attempt left incomplete is replaced: its name is ours alone.
    ///
    /// With `verify`, it is read back. The result is `false` if the storage did not keep it as it was sent.
    pub(crate) async fn upload(&self, name: &str, verify: bool) -> StorageResult<bool> {
        let data = self.local.get_sync(name)?;
        // One from an earlier attempt is only compared: an object is never written over.
        let first = if verify && self.remote.head(name).await?.is_some() {
            Err(StorageError::AlreadyExists(name.to_string()))
        } else {
            self.send(name, data.clone(), verify).await
        };
        let intact = match first {
            Err(StorageError::AlreadyExists(_)) => {
                match self.remote.get(name).await {
                    Ok(stored) if stored == data => return Ok(true),
                    Ok(_) | Err(StorageError::TooLarge(_)) => {}
                    Err(e) => return Err(e),
                }
                self.remote.delete(name).await?;
                self.send(name, data, verify).await?
            }
            r => r?,
        };
        if !intact {
            // It can have the right size: the next attempt would take it for the right one.
            self.remote.delete(name).await?;
        }
        Ok(intact)
    }

    async fn send(&self, name: &str, data: Vec<u8>, verify: bool) -> StorageResult<bool> {
        if verify { self.remote.put_verified(name, data).await } else { self.remote.put(name, data).await.map(|()| true) }
    }

    // ----- exchanges that need no key -----

    /// Checks that the storage answers, and that it holds the vault of this copy: `vault`, if its ID is known. Returns the
    /// marker of the storage, which may be lost.
    pub(crate) async fn check_remote(&self, vault: Option<Id>) -> Result<StoredMarker> {
        let local = match self.local.get(MARKER_NAME).await {
            Err(StorageError::Unavailable(_)) => StoredMarker::Missing,
            r => StoredMarker::from_read(r)?,
        };
        let remote = StoredMarker::from_read(self.remote.get(MARKER_NAME).await)?;
        let id = match &remote {
            StoredMarker::Valid(m) => Some(m.vault_id),
            _ if self.is_still_there().await? => vault,
            // An empty mount point, for example.
            _ => return Err(StorageError::Unavailable("the vault is not at its location".into()).into()),
        };
        let expected = if let StoredMarker::Valid(m) = &local { Some(m.vault_id) } else { vault };
        if let (Some(id), Some(expected)) = (id, expected)
            && id != expected
        {
            return Err(StorageError::PermissionDenied("the storage holds another vault than this copy".into()).into());
        }
        if !matches!(local, StoredMarker::Valid(_))
            && let Some(id) = id
        {
            self.delete_local(MARKER_NAME)?;
            self.local.put_sync(MARKER_NAME, &Marker::restored(id).to_bytes())?;
        }
        Ok(remote)
    }

    /// Whether the storage has an unlock method or a checkpoint of this copy: their names are random.
    async fn is_still_there(&self) -> StorageResult<bool> {
        let known = self.listing()?;
        for prefix in [PREFIX_KEYS, PREFIX_CHECKPOINTS] {
            match self.remote.list(prefix).await {
                Ok(objects) if objects.iter().any(|(name, _)| known.objects.contains_key(name)) => return Ok(true),
                Ok(_) | Err(StorageError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Lists the storage and downloads everything but the packs. The result is not saved.
    pub(crate) async fn pull(&self) -> StorageResult<BTreeMap<String, u64>> {
        let mut objects = BTreeMap::new();
        // The packs last: those that a listed log or checkpoint needs are then listed too.
        for prefix in [PREFIX_KEYS, PREFIX_LABELS, PREFIX_LOGS, PREFIX_CHECKPOINTS, PREFIX_PACKS] {
            objects.extend(self.remote.list(prefix).await?.into_iter().filter(|(n, _)| validate_name(n).is_ok() && id_from_name(n).is_some()));
        }
        let mut gone = BTreeSet::new();
        for (name, size) in objects.iter().filter(|(n, _)| !n.starts_with(PREFIX_PACKS)) {
            if !self.download(name, *size).await? {
                gone.insert(name.clone());
            }
        }
        objects.retain(|n, _| !gone.contains(n));
        Ok(objects)
    }

    /// The listing that follows `self.listing()` when the storage holds `objects`.
    pub(crate) fn next_listing(&self, objects: BTreeMap<String, u64>, time_ms: u64) -> StorageResult<Listing> {
        let old = self.listing()?;
        let removed = old.objects.keys().any(|n| !objects.contains_key(n));
        Ok(Listing { objects, removals: old.removals.saturating_add(u64::from(removed)), cleaned: old.cleaned, time_ms })
    }

    /// The first download of the metadata, before the vault can be opened. Files are still read from the storage, until
    /// `Vault::download_content` has copied them.
    pub(crate) async fn initialize(&self, time_ms: u64) -> Result<()> {
        let _lock = self.lock(LOCK_SYNC, false).await?;
        if self.is_ready() {
            return Ok(());
        }
        self.check_remote(None).await?;
        let objects = self.pull().await?;
        Ok(self.save_listing(&self.next_listing(objects, time_ms)?)?)
    }

    /// Gets the current unlock methods: a password may have been changed on another device.
    pub(crate) async fn refresh_keys(&self) -> Result<()> {
        let _lock = self.lock(LOCK_SYNC, false).await?;
        self.check_remote(None).await?;
        let mut keys = BTreeMap::new();
        for (name, size) in self.remote.list(PREFIX_KEYS).await? {
            if validate_name(&name).is_ok() && id_from_name(&name).is_some() && self.download(&name, size).await? {
                keys.insert(name, size);
            }
        }
        self.keep_keys(&mut keys)?;
        let _listing = self.lock(LOCK_LISTING, false).await?;
        let mut l = (*self.listing()?).clone();
        l.objects.retain(|n, _| !n.starts_with(PREFIX_KEYS));
        l.objects.extend(keys);
        self.save_listing(&l)?;
        Ok(self.delete_old_keys(&l)?)
    }

    /// Adds the unlock methods of the copy to `objects`, what the storage holds, if none of those there can be used. Returns
    /// whether it did. A vault always has at least one: the storage has lost them, and the copy may have the last ones.
    pub(crate) fn keep_keys(&self, objects: &mut BTreeMap<String, u64>) -> StorageResult<bool> {
        let usable = |(name, size): (&String, &u64)| {
            // Read from the copy, which has just downloaded it. The storage may have cut it short since then.
            let slot = self.local.get_sync(name).ok().filter(|b| b.len() as u64 <= *size).and_then(|b| KeySlot::parse(&b).ok());
            slot.is_some_and(|s| Some(s.header.slot_id) == id_from_name(name))
        };
        if objects.iter().filter(|(n, _)| n.starts_with(PREFIX_KEYS)).any(usable) {
            return Ok(false);
        }
        objects.extend(self.listing()?.objects.iter().filter(|(n, _)| n.starts_with(PREFIX_KEYS)).map(|(n, s)| (n.clone(), *s)));
        Ok(true)
    }

    /// An unlock method removed from the storage must not open the copy any more.
    pub(crate) fn delete_old_keys(&self, l: &Listing) -> StorageResult<()> {
        for (name, _) in self.local.list_sync(PREFIX_KEYS)? {
            if !l.objects.contains_key(&name) {
                self.delete_local(&name)?;
            }
        }
        Ok(())
    }

    fn not_copied(name: &str, e: StorageError) -> StorageError {
        match e {
            StorageError::Unavailable(m) => StorageError::Unavailable(format!("{name} is not in the offline copy yet, and the storage can't be reached: {m}")),
            e => e,
        }
    }
}

fn has_files(dir: &Path) -> StorageResult<bool> {
    match fs::read_dir(dir) {
        // `.DS_Store` and the like.
        Ok(mut entries) => Ok(entries.any(|e| e.is_ok_and(|e| !e.file_name().as_encoded_bytes().starts_with(b".")))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io(&e, dir)),
    }
}

fn open_lock(path: &Path) -> StorageResult<File> {
    File::options().create(true).truncate(false).read(true).write(true).open(path).map_err(|e| io(&e, path))
}

fn unless_missing(r: std::io::Result<()>) -> std::io::Result<()> {
    match r {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

fn pending_names(dir: &Path) -> StorageResult<Vec<String>> {
    let dir = dir.join("pending");
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io(&e, &dir)),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e.map_err(|e| io(&e, &dir))?;
        if let Some(name) = e.file_name().to_str().map(|n| n.replace('~', "/"))
            && id_from_name(&name).is_some()
        {
            out.push(name);
        }
    }
    Ok(out)
}

#[async_trait::async_trait]
impl Backend for ReplicaBackend {
    /// Stores the object in the copy only.
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.add_pending(name)?;
        self.local.put_sync(name, &data)
    }

    /// Checks the copy only: `upload` checks what the storage gets.
    async fn put_verified(&self, name: &str, data: Vec<u8>) -> StorageResult<bool> {
        self.add_pending(name)?;
        self.local.put_verified(name, data).await
    }

    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        match self.local.get(name).await {
            Err(StorageError::NotFound(_)) => match self.listing()?.objects.get(name) {
                Some(size) => {
                    // Known to be damaged, also when the storage can't be reached.
                    check_len(name, *size)?;
                    self.remote.get(name).await.map_err(|e| Self::not_copied(name, e))
                }
                None => Err(StorageError::NotFound(name.to_string())),
            },
            r => r,
        }
    }

    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        match self.local.get_range(name, offset, len).await {
            Err(StorageError::NotFound(_)) if self.listing()?.objects.contains_key(name) => {
                self.remote.get_range(name, offset, len).await.map_err(|e| Self::not_copied(name, e))
            }
            r => r,
        }
    }

    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        validate_name(name)?;
        Ok(match self.local_size(name)? {
            Some(s) => Some(s),
            None => self.listing()?.objects.get(name).copied(),
        })
    }

    /// What the storage held at the last synchronization, and what it doesn't have yet. Not what is in the folder: the
    /// engine has to see what other devices delete.
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        let l = self.listing()?;
        let mut out: BTreeMap<String, u64> =
            l.objects.range(prefix.to_string()..).take_while(|(n, _)| n.starts_with(prefix)).map(|(n, s)| (n.clone(), *s)).collect();
        out.extend(self.pending()?.into_iter().filter(|(n, _)| n.starts_with(prefix)));
        Ok(out.into_iter().collect())
    }

    /// Only a torn write of this device is replaced. Nothing else is deleted here: maintenance runs on the storage.
    async fn delete(&self, name: &str) -> StorageResult<()> {
        validate_name(name)?;
        if !self.is_pending(name) {
            return Err(StorageError::PermissionDenied(format!("{name}: an offline copy only deletes what its storage deleted")));
        }
        self.delete_local(name)?;
        self.clear_pending(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_is_read_whole_or_refused() {
        let id = Id::random();
        let objects = BTreeMap::from([(crate::format::log_name(&id), 12), (crate::format::pack_name(&id), 34)]);
        let l = Listing { objects, removals: 3, cleaned: 2, time_ms: 5 };
        let bytes = l.to_bytes();
        assert_eq!(Listing::parse(&bytes), Some(l));
        for cut in 0..bytes.len() {
            assert_eq!(Listing::parse(&bytes[..cut]), None, "{cut}");
        }
        assert_eq!(Listing::parse(b"sealdrive-listing 1\n1 1 1\n5 ../../x\nend\n"), None);
    }
}
