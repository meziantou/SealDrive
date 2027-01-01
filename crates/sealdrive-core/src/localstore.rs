//! Per-device local store (spec 02 §5): device identity, HLC, journal, high-water marks.

use std::collections::BTreeMap;

use parking_lot::Mutex;

use crate::MaybeSend;
use crate::error::{Error, Result};

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait LocalStore: MaybeSend {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;

    /// The number of this device's next change, greater than `last` and than those that other sessions took with the same
    /// `key`. Two sessions can overlap: a vault that is locked during a long import, then unlocked before its end.
    async fn next_sequence(&self, _key: &str, last: u64) -> Result<u64> {
        following(last)
    }
}

fn following(last: u64) -> Result<u64> {
    last.checked_add(1).ok_or_else(|| Error::format("device sequence exhausted"))
}

#[derive(Default)]
pub struct MemoryLocalStore(Mutex<BTreeMap<String, Vec<u8>>>);

impl MemoryLocalStore {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl LocalStore for MemoryLocalStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().get(key).cloned())
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.0.lock().insert(key.to_string(), value);
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.0.lock().remove(key);
        Ok(())
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self.0.lock().keys().filter(|k| k.starts_with(prefix)).cloned().collect())
    }
}

/// Local store backed by files in a directory (native clients).
#[cfg(not(target_arch = "wasm32"))]
pub struct DirLocalStore {
    root: std::path::PathBuf,
}

/// An empty file, never changed: only its copies have another `Origin`.
#[cfg(not(target_arch = "wasm32"))]
const MARK: &str = "mark";
/// The `Origin` of `MARK` when the identity in this store was first used.
#[cfg(not(target_arch = "wasm32"))]
const MARK_ORIGIN: &str = "mark-origin";

/// What tells a file from its copies.
#[cfg(not(target_arch = "wasm32"))]
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, PartialEq, Eq)]
struct Origin {
    file: u64,
    changed: (i64, i64),
}

#[cfg(not(target_arch = "wasm32"))]
impl Origin {
    #[cfg(unix)]
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self { file: m.ino(), changed: (m.ctime(), m.ctime_nsec()) }
    }

    #[cfg(windows)]
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::windows::fs::MetadataExt;
        let created = m.creation_time();
        Self { file: created, changed: (created.cast_signed(), 0) }
    }

    /// Both must differ: some file systems number their files again each time they are mounted, and a change of permissions
    /// has a time too.
    fn is_copy_of(&self, other: &Self) -> bool {
        self.file != other.file && self.changed != other.changed
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn failed(e: &std::io::Error) -> Error {
    Error::Other(format!("local store: {e}"))
}

#[cfg(not(target_arch = "wasm32"))]
impl DirLocalStore {
    pub fn new(root: impl Into<std::path::PathBuf>) -> Result<Self> {
        let store = Self { root: root.into() };
        std::fs::create_dir_all(&store.root).map_err(|e| failed(&e))?;
        store.leave_copied_identity()?;
        Ok(store)
    }

    fn path(&self, key: &str) -> std::path::PathBuf {
        // Keys use [a-z0-9/_.-]; map '/' to "~" to keep a flat directory.
        self.root.join(key.replace('/', "~"))
    }

    /// A copy of a device's state (a restored backup, the migration to another computer) is for another device. With the same
    /// identity, both could give the same number to different changes, and one would pass for the other.
    fn leave_copied_identity(&self) -> Result<()> {
        let mark = self.path(MARK);
        let mark = match std::fs::metadata(&mark) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::File::options().create(true).append(true).open(&mark).and_then(|f| f.metadata()),
            m => m,
        };
        let now = Origin::of(&mark.map_err(|e| failed(&e))?);
        let copied = match self.read(MARK_ORIGIN)?.map(|b| serde_json::from_slice::<Origin>(&b)) {
            Some(Ok(o)) if !now.is_copy_of(&o) => return Ok(()),
            Some(_) => true,
            // A new state, or that of an older version.
            None => false,
        };
        if copied {
            for key in self.keys("")? {
                if key == "device" || key.ends_with("/device") {
                    self.remove(&key)?;
                }
            }
        }
        // Last: what is interrupted is done again.
        self.write(MARK_ORIGIN, &serde_json::to_vec(&now).map_err(|e| Error::Other(format!("local store: {e}")))?)
    }

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match std::fs::read(self.path(key)) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(failed(&e)),
        }
    }

    fn write(&self, key: &str, value: &[u8]) -> Result<()> {
        use std::io::Write;
        let p = self.path(key);
        // Written at every sync, mostly unchanged.
        if std::fs::read(&p).is_ok_and(|old| old == value) {
            return Ok(());
        }
        let tmp = p.with_extension(format!("tmp{}", crate::ids::Id::random().short()));
        let write = || {
            // On disk before the rename: a power loss would otherwise leave an empty file under the final name.
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(value)?;
            crate::storage::sync_file(&f)?;
            drop(f);
            std::fs::rename(&tmp, &p)
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(failed(&e));
        }
        crate::storage::sync_dir(&self.root);
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        match std::fs::remove_file(self.path(key)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(failed(&e)),
            _ => Ok(()),
        }
    }

    fn keys(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(&self.root).map_err(|e| failed(&e))? {
            let e = e.map_err(|e| failed(&e))?;
            if let Some(n) = e.file_name().to_str() {
                let k = n.replace('~', "/");
                if k.starts_with(prefix) && !n.contains(".tmp") {
                    out.push(k);
                }
            }
        }
        Ok(out)
    }

    /// `None`: no number is left.
    fn take_sequence(&self, key: &str, last: u64) -> std::io::Result<Option<u64>> {
        use std::io::{ErrorKind, Read, Seek, Write};
        let mut f = std::fs::File::options().create(true).truncate(false).read(true).write(true).open(self.path(key))?;
        match f.lock() {
            // The file system has no locks.
            Err(e) if e.kind() != ErrorKind::Unsupported => return Err(e),
            _ => {}
        }
        let mut taken = Vec::new();
        (&f).take(8).read_to_end(&mut taken)?;
        // Not written entirely, when the power failed: `last` is saved with every change.
        let taken = taken.try_into().map_or(0, u64::from_le_bytes);
        let Ok(next) = following(last.max(taken)) else { return Ok(None) };
        f.rewind()?;
        f.write_all(&next.to_le_bytes())?;
        Ok(Some(next))
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait::async_trait]
impl LocalStore for DirLocalStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.read(key)
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.write(key, &value)
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.remove(key)
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.keys(prefix)
    }
    async fn next_sequence(&self, key: &str, last: u64) -> Result<u64> {
        // The lock is only held for the time of this call.
        self.take_sequence(key, last).map_err(|e| failed(&e))?.map_or_else(|| following(u64::MAX), Ok)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn device(s: &DirLocalStore) -> Option<Vec<u8>> {
        s.read("device").expect("read the identity")
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("create folder");
        for e in std::fs::read_dir(from).expect("read folder") {
            let e = e.expect("read folder");
            std::fs::copy(e.path(), to.join(e.file_name())).expect("copy file");
        }
    }

    #[test]
    fn a_copied_state_has_no_identity() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let (original, copied, moved) = (dir.path().join("a"), dir.path().join("b"), dir.path().join("c"));
        let s = DirLocalStore::new(&original).expect("open state");
        for key in ["device", "direct/device", "hlc"] {
            s.write(key, key.as_bytes()).expect("write state");
        }
        assert!(device(&DirLocalStore::new(&original).expect("open state")).is_some());
        copy(&original, &copied);
        let c = DirLocalStore::new(&copied).expect("open state");
        assert_eq!((device(&c), c.read("direct/device").expect("read state")), (None, None));
        assert!(c.read("hlc").expect("read state").is_some(), "the rest is kept");
        // From then on, it is an original.
        c.write("device", b"new").expect("write state");
        assert!(device(&DirLocalStore::new(&copied).expect("open state")).is_some());
        // Moved, or with other permissions: not a copy.
        std::fs::rename(&original, &moved).expect("move state");
        let mark = moved.join(MARK);
        let mut p = std::fs::metadata(&mark).expect("read permissions").permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&mark, p.clone()).expect("change permissions");
        #[expect(clippy::permissions_set_readonly_false, reason = "a temporary file")]
        p.set_readonly(false);
        std::fs::set_permissions(&mark, p).expect("change permissions");
        assert!(device(&DirLocalStore::new(&moved).expect("open state")).is_some());
        // The state of an older version, which has no mark.
        std::fs::remove_file(&mark).expect("remove file");
        std::fs::remove_file(moved.join(MARK_ORIGIN)).expect("remove file");
        assert!(device(&DirLocalStore::new(&moved).expect("open state")).is_some());
    }

    #[test]
    fn sessions_never_take_the_same_number() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let take = |s: &DirLocalStore, last| s.take_sequence("n", last).expect("take a number");
        let open = || DirLocalStore::new(dir.path()).expect("open state");
        let (a, b) = (open(), open());
        assert_eq!([take(&a, 0), take(&b, 0), take(&b, 2), take(&a, 1), take(&a, 9)], [1, 2, 3, 4, 10].map(Some));
        assert_eq!(take(&a, u64::MAX), None);
        let mut all: Vec<u64> = std::thread::scope(|t| {
            #[expect(clippy::needless_collect, reason = "all of them start before the first one is waited for")]
            let threads: Vec<_> = (0..4).map(|_| t.spawn(|| (0..200).map(|_| take(&open(), 0).expect("a number")).collect::<Vec<_>>())).collect();
            threads.into_iter().flat_map(|t| t.join().expect("no panic")).collect()
        });
        all.sort_unstable();
        assert_eq!(all, (11..811).collect::<Vec<_>>());
    }
}
