//! Offline copies: work without the storage, then synchronize (spec 06 §13).
#![expect(
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "test code: fails loudly on unexpected values; short names and literals as in the scenarios"
)]

mod common;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{PASSWORD, clock, create, data, days, dump, open, opts};
use sealdrive_core::clock::{Clock, ManualClock};
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::localstore::{DirLocalStore, LocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, DynBackend, FaultBackend, MemoryBackend, ReplicaBackend, StorageError, StorageResult};
use sealdrive_core::{Credential, Error, Id, LockedVault, MaintenanceOptions, OnConflict, RestoreTarget, SlotSpec, Vault, WriteOptions};

/// A storage that can be disconnected.
struct Nas {
    inner: DynBackend,
    down: AtomicBool,
    /// The connection is lost while a log is sent: `before` it is stored, or before the answer.
    lost_before: AtomicBool,
    lost_after: AtomicBool,
    /// The next pack is not stored as it was sent.
    damage_pack: AtomicBool,
}

impl Nas {
    fn new(inner: DynBackend) -> Arc<Self> {
        let no = || AtomicBool::new(false);
        Arc::new(Self { inner, down: no(), lost_before: no(), lost_after: no(), damage_pack: no() })
    }
    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }
    fn check(&self) -> StorageResult<()> {
        if self.down.load(Ordering::SeqCst) { Err(StorageError::Unavailable("disconnected".into())) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl Backend for Nas {
    async fn put(&self, name: &str, mut data: Vec<u8>) -> StorageResult<()> {
        self.check()?;
        if name.starts_with("packs/") && self.damage_pack.swap(false, Ordering::SeqCst) {
            data[0] ^= 1;
        }
        let lost = || Err(StorageError::Unavailable("connection lost".into()));
        if name.starts_with("logs/") && self.lost_before.load(Ordering::SeqCst) {
            return lost();
        }
        self.inner.put(name, data).await?;
        if name.starts_with("logs/") && self.lost_after.load(Ordering::SeqCst) { lost() } else { Ok(()) }
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.check()?;
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.check()?;
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.check()?;
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.check()?;
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.check()?;
        self.inner.delete(name).await
    }
}

async fn try_open_copy(dir: &Path, role: &str, nas: DynBackend, clock: &Arc<ManualClock>, password: &str) -> sealdrive_core::Result<Vault> {
    let replica = ReplicaBackend::new(dir.join("copy"), nas)?;
    let local: Arc<dyn LocalStore> = Arc::new(DirLocalStore::new(dir.join(role))?);
    LockedVault::open_replica(replica, 1).await?.unlock(Credential::Password(password.into()), local, opts(role, clock.clone())).await
}

async fn open_copy(dir: &Path, role: &str, nas: DynBackend, clock: &Arc<ManualClock>) -> Vault {
    try_open_copy(dir, role, nas, clock, PASSWORD).await.expect("open the offline copy")
}

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

async fn finish(v: &Vault) {
    let r = v.replicate().await.expect("synchronize");
    assert!(!r.blocked && r.unrecoverable.is_empty(), "{r:?}");
    assert_eq!(r.status.pending_changes, 0, "{r:?}");
    assert_eq!(v.download_content(u64::MAX).await.expect("copy the content"), 0);
}

/// The other device, the copy, and a device that opens the vault for the first time show the same content.
async fn assert_same(mem: &Arc<MemoryBackend>, clock: &Arc<ManualClock>, a: &Vault, copy: &Vault) {
    finish(copy).await;
    a.sync().await.expect("sync vault");
    finish(copy).await;
    let fresh = open(mem.clone(), "fresh", clock.clone()).await;
    let expected = dump(&fresh).await;
    assert_eq!(dump(a).await, expected);
    assert_eq!(dump(copy).await, expected);
    let r = fresh.verify(true).await.expect("verify vault");
    assert!(r.ok, "{r:?}");
    assert_eq!(mem.overwrite_attempts.load(Ordering::SeqCst), 0);
}

struct World {
    dir: tempfile::TempDir,
    mem: Arc<MemoryBackend>,
    nas: Arc<Nas>,
    clock: Arc<ManualClock>,
    a: Vault,
}

async fn world() -> World {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let a = create(mem.clone(), clock.clone()).await;
    World { dir: tempfile::tempdir().expect("create temp directory"), nas: Nas::new(mem.clone()), mem, clock, a }
}

#[tokio::test]
async fn a_vault_is_used_without_its_storage() {
    let w = world().await;
    let folder = w.a.create_folder(Id::ZERO, "docs").await.expect("create folder");
    let big = data(1, 400_000);
    let f = w.a.write_file(folder, "big", &big, nv()).await.expect("write file");
    w.a.checkpoint(true).await.expect("checkpoint");
    let g = w.a.write_file(folder, "after checkpoint", b"x", nv()).await.expect("write file");
    {
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        assert_eq!(c.replication_status().expect("status").missing_bytes, 0);
    }
    w.nas.set_down(true);
    // Unlocked and read without the storage.
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert_eq!(c.read_file(f, None).await.expect("read offline"), big);
    // Changed too, and all of it survives a restart.
    let new = data(2, 300_000);
    let h = c.write_file(folder, "new", &new, nv()).await.expect("write offline");
    c.write_file(folder, "big", b"edited", nv()).await.expect("edit offline");
    c.rename(folder, "papers").await.expect("rename offline");
    c.trash(&[g]).await.expect("trash offline");
    assert!(matches!(c.replicate().await, Err(Error::Storage(StorageError::Unavailable(_)))));
    assert!(matches!(c.maintenance(MaintenanceOptions::default()).await, Err(Error::Storage(StorageError::Unavailable(_)))));
    assert!(c.checkpoint_if_due().await.is_ok());
    drop(c);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert_eq!(c.read_file(h, None).await.expect("read offline"), new);
    assert_eq!(c.replication_status().expect("status").pending_changes, 4);
    // Meanwhile, on the storage.
    w.a.write_file(folder, "from a", b"a", nv()).await.expect("write file");

    w.nas.set_down(false);
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(w.a.resolve_path("/papers/new").expect("resolve path"), h);
    assert_eq!(w.a.read_file(f, None).await.expect("read file"), b"edited");
    assert!(w.a.resolve_path("/papers/from a").is_ok());
}

/// The size of the object in the storage is the right one: only its content tells that it is damaged.
#[tokio::test]
async fn verified_writes_are_read_back_from_the_storage_before_the_change_is_sent() {
    let w = world().await;
    w.a.set_setting("writes.verify", SettingValue::Bool(true)).await.expect("set vault option");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let before = w.mem.names();
    let content = data(3, 300_000);
    let f = c.write_file(Id::ZERO, "f", &content, nv()).await.expect("write in the copy");

    w.nas.damage_pack.store(true, Ordering::SeqCst);
    assert!(matches!(c.replicate().await, Err(Error::Integrity(_))));
    assert_eq!(w.mem.names(), before, "neither the change nor its damaged data");
    assert_eq!(c.replication_status().expect("status").pending_changes, 1);

    // Damaged since an attempt that was interrupted before the change was sent.
    w.nas.lost_before.store(true, Ordering::SeqCst);
    assert!(matches!(c.replicate().await, Err(Error::Storage(StorageError::Unavailable(_)))));
    w.nas.lost_before.store(false, Ordering::SeqCst);
    let pack = w.mem.names().into_iter().find(|n| n.starts_with("packs/") && !before.contains(n)).expect("the pack was sent");
    w.mem.tamper(&pack, |d| d[0] ^= 1);

    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(w.a.read_file(f, None).await.expect("read file"), content);
}

#[tokio::test]
async fn the_storage_is_not_used_while_working_offline() {
    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 300_000), nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    let switch = w.dir.path().join("copy/offline");
    std::fs::write(&switch, b"").expect("work offline");
    let unavailable = |e: Error| matches!(e, Error::Storage(StorageError::Unavailable(_)));
    // The storage answers, but it is not asked: neither for an exchange, nor for a file that is not copied.
    assert!(unavailable(c.replicate().await.expect_err("synchronized while working offline")));
    assert!(unavailable(c.read_file(f, None).await.expect_err("read from the storage while working offline")));
    assert!(unavailable(c.maintenance(MaintenanceOptions::default()).await.expect_err("maintenance while working offline")));
    c.write_file(Id::ZERO, "g", b"offline", nv()).await.expect("write offline");
    // For every process, and after a restart.
    drop(c);
    let c = open_copy(w.dir.path(), "other", w.nas.clone(), &w.clock).await;
    assert!(unavailable(c.replicate().await.expect_err("synchronized while working offline")));
    assert_eq!(c.replication_status().expect("status").pending_changes, 1);
    w.a.sync().await.expect("sync vault");
    assert!(w.a.resolve_path("/g").is_err());

    std::fs::remove_file(&switch).expect("go online");
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert!(w.a.resolve_path("/g").is_ok());
    drop(c);
    std::fs::write(&switch, b"").expect("work offline");
    ReplicaBackend::remove(&w.dir.path().join("copy")).expect("remove the copy");
    assert!(!w.dir.path().join("copy").exists());
}

#[tokio::test]
async fn both_edits_of_a_file_are_kept() {
    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", b"start", nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    w.nas.set_down(true);
    c.write_file(Id::ZERO, "f", b"offline", nv()).await.expect("edit offline");
    w.clock.advance(1000);
    w.a.write_file(Id::ZERO, "f", b"office", nv()).await.expect("edit file");
    w.nas.set_down(false);
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    let versions = c.versions(f).expect("versions");
    let mut contents = Vec::new();
    for v in &versions {
        contents.push(w.a.read_file(f, Some(v.id)).await.expect("read version"));
    }
    assert!(contents.contains(&b"offline".to_vec()) && contents.contains(&b"office".to_vec()));
    assert_eq!(versions.iter().filter(|v| v.conflict).count(), 1);
}

/// Away for longer than the grace period, while the storage deletes for good what the offline changes use.
#[tokio::test]
async fn changes_made_during_a_long_absence_survive_purges() {
    let w = world().await;
    let (x, y, z) = (data(1, 200_000), data(2, 200_000), data(3, 1_200_000));
    let folder = w.a.create_folder(Id::ZERO, "folder").await.expect("create folder");
    let edited = w.a.write_file(Id::ZERO, "edited", &x, nv()).await.expect("write file");
    let copied = w.a.write_file(Id::ZERO, "copied", &y, nv()).await.expect("write file");
    let reused = w.a.write_file(Id::ZERO, "reused", &z, nv()).await.expect("write file");
    w.a.checkpoint(true).await.expect("checkpoint");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    w.nas.set_down(true);
    let mut longer = x.clone();
    longer.extend_from_slice(b"more");
    c.write_file(Id::ZERO, "edited", &longer, nv()).await.expect("edit offline");
    let copy = c.copy(copied, Id::ZERO, Some("copy")).await.expect("copy offline");
    let same = c.write_file(Id::ZERO, "same", &z, nv()).await.expect("write offline");
    let inside = c.write_file(folder, "inside", b"in", nv()).await.expect("write offline");
    drop(c);

    w.a.trash(&[edited, copied, reused, folder]).await.expect("trash");
    w.a.purge(&[edited, copied, reused, folder]).await.expect("purge");
    for _ in 0..4 {
        w.clock.advance(days(15));
        w.a.write_file(Id::ZERO, "tick", &data(w.clock.now_ms(), 10), nv()).await.expect("write file");
        w.a.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
        w.a.checkpoint(true).await.expect("checkpoint");
    }
    assert!(w.a.stat(edited).is_err(), "the vault has forgotten it");

    w.nas.set_down(false);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    let r = c.replicate().await.expect("synchronize");
    assert!(r.restored_chunks > 0 && r.restored_items == 2 && r.unrecoverable.is_empty(), "{r:?}");
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(w.a.read_file(copy, None).await.expect("read file"), y);
    assert_eq!(w.a.read_file(same, None).await.expect("read file"), z);
    // Deleted elsewhere, changed here: in the recycle bin.
    let mut bin: Vec<String> = w.a.list_trash().into_iter().map(|t| t.name).collect();
    bin.sort();
    assert_eq!(bin, ["edited", "inside"]);
    w.a.restore(edited, RestoreTarget::Folder(Id::ZERO)).await.expect("restore");
    assert_eq!(w.a.read_file(edited, None).await.expect("read file"), longer);
    w.a.restore(inside, RestoreTarget::Folder(Id::ZERO)).await.expect("restore");
    assert_eq!(w.a.read_file(inside, None).await.expect("read file"), b"in");
    // And it stays so after more maintenance.
    for _ in 0..3 {
        w.clock.advance(days(15));
        w.a.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
    }
    assert_eq!(w.a.read_file(same, None).await.expect("read file"), z);
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
}

/// The connection is lost at every possible point.
#[tokio::test]
async fn an_interrupted_synchronization_loses_nothing() {
    let mut finished = false;
    for crash_at in 0..400 {
        let w = world().await;
        let x = data(1, 60_000);
        let old = w.a.write_file(Id::ZERO, "old", &x, nv()).await.expect("write file");
        w.a.checkpoint(true).await.expect("checkpoint");
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        w.nas.set_down(true);
        let same = c.write_file(Id::ZERO, "same", &x, nv()).await.expect("write offline");
        let mut edit = x.clone();
        edit.push(1);
        c.write_file(Id::ZERO, "old", &edit, nv()).await.expect("edit offline");
        drop(c);
        w.a.trash(&[old]).await.expect("trash");
        w.a.purge(&[old]).await.expect("purge");
        for _ in 0..4 {
            w.clock.advance(days(15));
            w.a.write_file(Id::ZERO, "tick", &data(w.clock.now_ms(), 10), nv()).await.expect("write file");
            w.a.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
            w.a.checkpoint(true).await.expect("checkpoint");
        }
        w.nas.set_down(false);

        let faulty = Arc::new(FaultBackend::new(w.mem.clone(), Some(crash_at), false));
        let c = open_copy(w.dir.path(), "c", faulty, &w.clock).await;
        finished = c.replicate().await.is_ok();
        drop(c);
        // What the others see now is consistent, whatever was sent.
        let other = open(w.mem.clone(), "other", w.clock.clone()).await;
        let r = other.verify(true).await.expect("verify vault");
        assert!(r.damaged_versions.is_empty() && r.missing_packs.is_empty(), "{crash_at}: {r:?}");

        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        w.a.sync().await.expect("sync vault");
        assert_eq!(w.a.read_file(same, None).await.expect("read file"), x, "{crash_at}");
        assert_eq!(w.a.list_trash().len(), 1, "{crash_at}");
        w.a.restore(old, RestoreTarget::Folder(Id::ZERO)).await.expect("restore");
        assert_eq!(w.a.read_file(old, None).await.expect("read file"), edit, "{crash_at}");
        if finished {
            break;
        }
    }
    assert!(finished, "more storage calls than expected");
}

#[tokio::test]
async fn a_storage_restored_from_a_backup_is_not_followed_silently() {
    let w = world().await;
    w.a.write_file(Id::ZERO, "old", b"old", nv()).await.expect("write file");
    let backup = w.mem.snapshot();
    let f = w.a.write_file(Id::ZERO, "new", b"new", nv()).await.expect("write file");
    w.a.checkpoint(true).await.expect("checkpoint");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    c.write_file(Id::ZERO, "mine", b"mine", nv()).await.expect("write file");
    let current = w.mem.snapshot();
    w.mem.restore(backup.clone());
    let r = c.replicate().await.expect("synchronize");
    assert!(r.blocked && r.sync.rollback_suspected && r.sent == 0, "{r:?}");
    assert_eq!(w.mem.snapshot().len(), backup.len());
    assert_eq!(c.replication_status().expect("status").pending_changes, 1);
    // The backup was a mistake: the copy has lost nothing.
    w.mem.restore(current);
    let r = c.replicate().await.expect("synchronize");
    assert_eq!(r.status.missing_bytes, 0, "nothing was deleted from the copy");
    assert_eq!(c.read_file(f, None).await.expect("read file"), b"new");
    c.write_file(Id::ZERO, "later", b"later", nv()).await.expect("write file");
    w.mem.restore(backup.clone());
    assert!(c.replicate().await.expect("synchronize").blocked);
    // Accepted: the copy follows, and the change made here is sent.
    c.accept_rollback().await.expect("accept");
    finish(&c).await;
    let fresh = open(w.mem.clone(), "fresh", w.clock.clone()).await;
    assert_eq!(dump(&fresh).await, dump(&c).await);
    assert!(fresh.resolve_path("/later").is_ok() && fresh.resolve_path("/new").is_err());
}

#[tokio::test]
async fn another_vault_or_an_empty_folder_is_refused() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    c.create_folder(Id::ZERO, "mine").await.expect("create folder");
    drop(c);
    let empty = MemoryBackend::new();
    let c = open_copy(w.dir.path(), "c", empty.clone(), &w.clock).await;
    assert!(matches!(c.replicate().await, Err(Error::Storage(StorageError::Unavailable(_)))));
    assert!(empty.names().is_empty());
    let other = MemoryBackend::new();
    create(other.clone(), w.clock.clone()).await;
    let before = other.names();
    let c = open_copy(w.dir.path(), "c", other.clone(), &w.clock).await;
    assert!(matches!(c.replicate().await, Err(Error::Storage(StorageError::PermissionDenied(_)))));
    assert_eq!(other.names(), before);
    // Nor is a folder used for something else.
    let documents = w.dir.path().join("documents");
    std::fs::create_dir_all(documents.join("pending")).expect("create folder");
    assert!(ReplicaBackend::new(&documents, w.nas.clone()).is_err());
    // The first time, the storage is needed.
    let dir = tempfile::tempdir().expect("create temp directory");
    w.nas.set_down(true);
    assert!(try_open_copy(dir.path(), "c", w.nas.clone(), &w.clock, PASSWORD).await.is_err());
}

#[tokio::test]
async fn two_sessions_share_a_copy() {
    let w = world().await;
    let app = open_copy(w.dir.path(), "app", w.nas.clone(), &w.clock).await;
    let finder = open_copy(w.dir.path(), "finder", w.nas.clone(), &w.clock).await;
    finish(&app).await;
    w.nas.set_down(true);
    let f = app.write_file(Id::ZERO, "app", b"app", nv()).await.expect("write offline");
    finder.sync().await.expect("sync the copy");
    assert_eq!(finder.read_file(f, None).await.expect("read offline"), b"app");
    finder.write_file(Id::ZERO, "app", b"finder", nv()).await.expect("edit offline");
    w.nas.set_down(false);
    let (x, y) = tokio::join!(app.replicate(), finder.replicate());
    x.expect("synchronize");
    y.expect("synchronize");
    finish(&finder).await;
    assert_same(&w.mem, &w.clock, &w.a, &app).await;
    assert_eq!(w.a.read_file(f, None).await.expect("read file"), b"finder");
    assert_eq!(w.a.versions(f).expect("versions").iter().filter(|v| v.conflict).count(), 0);
}

#[tokio::test]
async fn maintenance_and_unlock_methods_use_the_storage() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    let f = c.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    c.trash(&[f]).await.expect("trash");
    c.purge(&[f]).await.expect("purge");
    c.write_file(Id::ZERO, "g", b"g", nv()).await.expect("write file");
    for _ in 0..4 {
        w.clock.advance(days(15));
        c.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
        c.automatic_maintenance(true).await.expect("automatic maintenance");
    }
    finish(&c).await;
    // The copy also lost what the storage deleted.
    let local = sealdrive_core::storage::LocalFsBackend::new(w.dir.path().join("copy/objects"));
    let mut names: Vec<String> = local.list("").await.expect("list").into_iter().map(|x| x.0).collect();
    names.sort();
    assert_eq!(names, w.mem.names());
    assert!(c.verify(true).await.expect("verify").ok);

    // A new password set here works at once, here and there.
    let argon = Argon2Params::TEST_ONLY;
    c.rotate_master_key(vec![SlotSpec::Password { password: "second".into(), argon }]).await.expect("rotate");
    c.write_file(Id::ZERO, "h", b"h", nv()).await.expect("write with the new key");
    finish(&c).await;
    drop(c);
    assert!(matches!(try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, PASSWORD).await, Err(Error::WrongCredentials)));
    let c = try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, "second").await.expect("open with the new password");

    // Changed on another device, with a change waiting here.
    w.nas.set_down(true);
    c.write_file(Id::ZERO, "waiting", b"w", nv()).await.expect("write offline");
    let other = LockedVault::open(w.mem.clone()).await.expect("open vault");
    let local = sealdrive_core::localstore::MemoryLocalStore::new();
    let other = other.unlock(Credential::Password("second".into()), local, opts("b", w.clock.clone())).await.expect("unlock");
    other.rotate_master_key(vec![SlotSpec::Password { password: "third".into(), argon }]).await.expect("rotate");
    w.nas.set_down(false);
    let r = c.replicate().await.expect("synchronize");
    assert!(r.blocked && r.sync.needs_reunlock, "{r:?}");
    drop(c);
    let c = try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, "third").await.expect("open with the newest password");
    finish(&c).await;
    other.sync().await.expect("sync vault");
    assert!(other.resolve_path("/waiting").is_ok());
}

/// The content is still being copied when the storage goes away.
#[tokio::test]
async fn an_unfinished_copy_still_accepts_changes() {
    let w = world().await;
    let x = data(5, 200_000);
    let f = w.a.write_file(Id::ZERO, "f", &x, nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert!(c.replicate().await.expect("synchronize").status.missing_bytes > 0);
    assert_eq!(c.read_file(f, None).await.expect("read through the storage"), x);
    drop(c);
    w.nas.set_down(true);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert!(matches!(c.read_file(f, None).await, Err(Error::Storage(StorageError::Unavailable(_)))));
    let g = c.write_file(Id::ZERO, "g", &x, nv()).await.expect("write what is already there");
    assert_eq!(c.read_file(g, None).await.expect("read offline"), x);
    w.nas.set_down(false);
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
}

#[tokio::test]
async fn discarded_changes_do_not_look_like_a_rollback() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    c.create_folder(Id::ZERO, "gone").await.expect("create folder");
    assert_eq!(ReplicaBackend::pending_changes_in(&w.dir.path().join("copy")).expect("count"), 1);
    c.discard_pending_changes().await.expect("discard");
    drop(c);
    ReplicaBackend::remove(&w.dir.path().join("copy")).expect("remove the copy");
    assert!(!w.dir.path().join("copy").exists());
    let local: Arc<dyn LocalStore> = Arc::new(DirLocalStore::new(w.dir.path().join("c")).expect("open state"));
    let v = common::open_with(w.mem.clone(), "c", w.clock.clone(), local).await;
    assert!(!v.rollback_suspected() && v.resolve_path("/gone").is_err());
}

/// The storage lost its key files, or their content. The copy may hold the last good ones.
#[tokio::test]
async fn a_copy_keeps_its_unlock_methods_when_the_storage_loses_them() {
    for emptied in [false, true] {
        let w = world().await;
        w.a.write_file(Id::ZERO, "f", b"f", nv()).await.expect("write file");
        finish(&open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await).await;
        for name in w.mem.names().into_iter().filter(|n| n.starts_with("keys/")) {
            w.mem.remove(&name);
            if emptied {
                w.mem.put(&name, Vec::new()).await.expect("empty the key file");
            }
        }
        // The unlock methods of the storage are read again after a wrong password, then at each synchronization.
        assert!(matches!(try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, "typo").await, Err(Error::WrongCredentials)));
        for _ in 0..2 {
            let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
            assert!(c.replicate().await.expect("synchronize").unlock_methods_lost);
            assert_eq!(c.key_slots().await.expect("list the unlock methods").len(), 1);
        }
        // A new password repairs the storage.
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        let old = c.key_slots().await.expect("list the unlock methods")[0].id;
        c.change_password(old, "new", Argon2Params::TEST_ONLY).await.expect("change the password");
        assert!(!c.replicate().await.expect("synchronize").unlock_methods_lost);
        drop(c);
        assert!(matches!(try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, PASSWORD).await, Err(Error::WrongCredentials)));
        let c = try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, "new").await.expect("open the copy");
        let local = sealdrive_core::localstore::MemoryLocalStore::new();
        let locked = LockedVault::open(w.mem.clone()).await.expect("open vault");
        let fresh = locked.unlock(Credential::Password("new".into()), local, opts("fresh", w.clock.clone())).await.expect("unlock vault");
        assert_eq!(names(&fresh), names(&c));
    }
}

/// The storage cut its files short. Those of the copy are whole.
#[tokio::test]
async fn a_copy_is_not_replaced_by_damaged_files() {
    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    w.a.checkpoint(true).await.expect("checkpoint");
    let g = w.a.write_file(Id::ZERO, "g", b"g", nv()).await.expect("write file");
    finish(&open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await).await;
    for name in w.mem.names().into_iter().filter(|n| n.contains('/')) {
        let content = w.mem.get(&name).await.expect("read object");
        w.mem.remove(&name);
        w.mem.put(&name, content[..content.len() / 2].to_vec()).await.expect("cut the object short");
    }
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    let r = c.replicate().await.expect("synchronize");
    assert_eq!((r.status.missing_bytes, c.download_content(u64::MAX).await.expect("copy the content")), (0, 0));
    drop(c);
    w.nas.set_down(true);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert_eq!(names(&c), ["f", "g"]);
    assert_eq!(c.read_file(f, None).await.expect("read offline"), data(1, 100_000));
    assert_eq!(c.read_file(g, None).await.expect("read offline"), b"g");
}

/// Files of the storage that are longer than any object can be: the copy does without them, and doesn't wait for them.
#[tokio::test]
async fn objects_that_are_too_large_are_not_copied() {
    use sealdrive_core::format::{log_name, max_object_len, pack_name, slot_name};
    /// Lists a pack with a size that no pack has: a real one would take 1 GiB here.
    struct LargePack(Arc<Nas>, String);
    #[async_trait::async_trait]
    impl Backend for LargePack {
        async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
            self.0.put(name, data).await
        }
        async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
            assert_ne!(name, self.1, "it must not be read");
            self.0.get(name).await
        }
        async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
            self.0.get_range(name, offset, len).await
        }
        async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
            self.0.head(name).await
        }
        async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
            let mut objects = self.0.list(prefix).await?;
            if prefix.starts_with("packs/") {
                objects.push((self.1.clone(), u64::MAX / 4));
            }
            Ok(objects)
        }
        async fn delete(&self, name: &str) -> StorageResult<()> {
            self.0.delete(name).await
        }
    }

    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    for name in [slot_name(&Id::random()), log_name(&Id::random())] {
        let size = usize::try_from(max_object_len(&name)).expect("size") + 1;
        w.mem.put(&name, vec![0; size]).await.expect("write stored object");
    }
    let storage = Arc::new(LargePack(w.nas.clone(), pack_name(&Id::random())));
    let c = open_copy(w.dir.path(), "c", storage.clone(), &w.clock).await;
    let r = c.replicate().await.expect("synchronize");
    assert!(!r.blocked && r.sync.unreadable_logs == 1, "{r:?}");
    assert_eq!(c.download_content(u64::MAX).await.expect("copy the content"), 0, "nothing else is missing");
    c.write_file(Id::ZERO, "g", b"g", nv()).await.expect("write file");
    assert_eq!(c.replicate().await.expect("synchronize").status.pending_changes, 0);
    drop(c);
    w.nas.set_down(true);
    let c = open_copy(w.dir.path(), "c", storage, &w.clock).await;
    assert_eq!(c.read_file(f, None).await.expect("read offline"), data(1, 100_000));
    assert_eq!(names(&c), ["f", "g"]);
}

/// Damages the packs of the copy, or other objects of it.
fn damage_copy(w: &World, folder: &str, damage: fn(&mut Vec<u8>)) {
    for file in files(&w.dir.path().join("copy/objects").join(folder)) {
        let mut bytes = std::fs::read(&file).expect("read object of the copy");
        damage(&mut bytes);
        std::fs::remove_file(&file).expect("replace object of the copy");
        std::fs::write(&file, bytes).expect("damage object of the copy");
    }
}

fn files(dir: &Path) -> Vec<std::path::PathBuf> {
    let entries = std::fs::read_dir(dir).expect("read folder").map(|e| e.expect("read folder").path());
    entries.flat_map(|p| if p.is_dir() { files(&p) } else { vec![p] }).collect()
}

/// Changed content, a changed key salt, key number or version in the header, a lost content, and a missing end.
const DAMAGES: [fn(&mut Vec<u8>); 6] =
    [|d| d.iter_mut().skip(60).step_by(50).for_each(|b| *b ^= 1), |d| d[20] ^= 1, |d| d[8] ^= 1, |d| d[4] ^= 2, |d| d.fill(0), |d| d.truncate(100)];

/// The storage has the good content: nothing is lost.
#[tokio::test]
async fn damage_in_the_copy_is_repaired_from_the_storage() {
    for damage in DAMAGES {
        let w = world().await;
        let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
        w.a.checkpoint(true).await.expect("checkpoint");
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        damage_copy(&w, "packs", damage);
        // Not lost, only out of reach.
        w.nas.set_down(true);
        let e = c.read_file(f, None).await.expect_err("a damaged content was accepted");
        assert!(matches!(&e, Error::Storage(StorageError::Unavailable(m)) if m.contains("damaged in the offline copy")), "{e}");
        w.nas.set_down(false);
        assert_eq!(c.read_file(f, None).await.expect("read and repair"), data(1, 100_000));
        // Its index too, when the vault is opened again.
        drop(c);
        damage_copy(&w, "packs", damage);
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        assert_eq!(c.last_sync_report().unreadable_checkpoints, 0);
        assert_eq!(c.read_file(f, None).await.expect("read and repair"), data(1, 100_000));
        drop(c);
        w.nas.set_down(true);
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        assert_eq!(c.read_file(f, None).await.expect("read offline"), data(1, 100_000), "the copy was repaired");
    }
}

/// Opened without the storage, the vault can't show what a damaged index has. The next exchange repairs it.
#[tokio::test]
async fn an_index_damaged_in_the_copy_is_repaired_by_the_next_exchange() {
    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    w.a.checkpoint(true).await.expect("checkpoint");
    finish(&open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await).await;
    damage_copy(&w, "packs", DAMAGES[0]);
    w.nas.set_down(true);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert!(c.last_sync_report().unreadable_checkpoints > 0);
    w.nas.set_down(false);
    finish(&c).await;
    assert_eq!(c.read_file(f, None).await.expect("read and repair"), data(1, 100_000));
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
}

/// The full check reads the storage, then the copy.
#[tokio::test]
async fn the_full_check_covers_the_copy() {
    for damage in DAMAGES {
        let w = world().await;
        let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
        w.a.checkpoint(true).await.expect("checkpoint");
        w.a.write_file(Id::ZERO, "g", b"g", nv()).await.expect("write file");
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        let r = c.verify(true).await.expect("verify vault");
        assert!(r.ok && r.copy_repaired == 0, "{r:?}");
        for folder in ["packs", "logs", "checkpoints"] {
            damage_copy(&w, folder, damage);
        }
        // The check starts with an exchange, which already replaces the objects that are too short.
        let r = c.verify(true).await.expect("verify vault");
        assert!(r.ok && r.copy_repaired > 0 && r.copy_damaged == 0, "{r:?}");
        let r = c.verify(true).await.expect("verify vault");
        assert_eq!((r.ok, r.copy_repaired), (true, 0), "{r:?}");

        // What the storage has lost since can't be repaired, and the check says so.
        damage_copy(&w, "packs", damage);
        for name in w.mem.names().iter().filter(|n| n.starts_with("packs/")) {
            w.mem.remove(name);
        }
        let r = c.verify(true).await.expect("verify vault");
        assert!(!r.ok && r.copy_repaired == 0 && r.copy_damaged > 0, "{r:?}");
        assert!(matches!(c.read_file(f, None).await, Err(Error::Integrity(_) | Error::Format(_) | Error::Unsupported(_) | Error::Storage(_))));
    }
}

/// Nothing can repair a change that only this device had, but the full check doesn't hide it.
#[tokio::test]
async fn the_full_check_reports_damage_to_a_change_that_was_not_sent() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    w.nas.set_down(true);
    let f = c.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write offline");
    damage_copy(&w, "packs", DAMAGES[0]);
    assert!(c.read_file(f, None).await.is_err());
    w.nas.set_down(false);
    let r = c.verify(true).await.expect("verify vault");
    assert!(!r.ok && r.damaged_files == ["/f"], "{r:?}");
}

/// The copy of the password is damaged, not the one of the storage.
#[tokio::test]
async fn an_unlock_method_damaged_in_the_copy_is_repaired() {
    let damages: [fn(&mut Vec<u8>); 4] = [|d| *d.last_mut().expect("a key file") ^= 1, |d| d[20] ^= 1, |d| d.fill(0), |d| d.truncate(100)];
    for damage in damages {
        let w = world().await;
        w.a.write_file(Id::ZERO, "f", b"f", nv()).await.expect("write file");
        // A second one stays intact, so that the copy can be opened at all.
        let argon = Argon2Params::TEST_ONLY;
        finish(&open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await).await;
        damage_copy(&w, "keys", damage);
        w.a.add_key_slot(SlotSpec::Password { password: "second".into(), argon }, None).await.expect("add an unlock method");
        assert!(try_open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock, "typo").await.is_err());
        drop(open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await);
        w.nas.set_down(true);
        drop(open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await);
    }
}

fn copy_folder(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create folder");
    for e in std::fs::read_dir(from).expect("read folder") {
        let e = e.expect("read folder");
        let to = to.join(e.file_name());
        if e.path().is_dir() {
            copy_folder(&e.path(), &to);
        } else {
            // In the same file, if there is one.
            std::fs::write(&to, std::fs::read(e.path()).expect("read file")).expect("write file");
        }
    }
}

/// As a disk that is put back to an earlier state: the files that were there then are the same files.
fn put_back(backup: &Path, dir: &Path) {
    for e in std::fs::read_dir(dir).expect("read folder") {
        let path = e.expect("read folder").path();
        let old = backup.join(path.file_name().expect("file name"));
        match (old.exists(), path.is_dir()) {
            (true, true) => put_back(&old, &path),
            (false, true) => std::fs::remove_dir_all(&path).expect("remove folder"),
            (false, false) => std::fs::remove_file(&path).expect("remove file"),
            (true, false) => {}
        }
    }
    copy_folder(backup, dir);
}

/// Long enough for the vault to forget what was deleted before, and the logs that it had received.
async fn months(w: &World) {
    for _ in 0..4 {
        w.clock.advance(days(15));
        w.a.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
        w.a.checkpoint(true).await.expect("checkpoint");
    }
}

fn names(v: &Vault) -> Vec<String> {
    let mut names: Vec<String> = v.list(Id::ZERO).expect("list").into_iter().map(|n| n.name).collect();
    names.sort();
    names
}

/// A Mac starts again from its backup, and is used before its first synchronization. The numbers that it gives to its changes
/// are those of the changes it sent since the backup.
#[tokio::test]
async fn a_computer_restored_from_its_backup_loses_no_change() {
    for (in_place, long) in [(false, false), (false, true), (true, false), (true, true)] {
        let w = world().await;
        let (disk, backup, new_disk) = (w.dir.path().join("disk"), w.dir.path().join("backup"), w.dir.path().join("new disk"));
        let c = open_copy(&disk, "c", w.nas.clone(), &w.clock).await;
        finish(&c).await;
        let waiting = c.write_file(Id::ZERO, "waiting", b"sent since the backup", nv()).await.expect("write file");
        drop(c);
        copy_folder(&disk, &backup);
        let c = open_copy(&disk, "c", w.nas.clone(), &w.clock).await;
        for i in 0..3 {
            w.clock.advance(1000);
            c.write_file(Id::ZERO, &format!("lost {i}"), b"but in the storage", nv()).await.expect("write file");
        }
        finish(&c).await;
        drop(c);
        w.a.sync().await.expect("sync vault");
        w.a.trash(&[waiting]).await.expect("trash");
        w.a.purge(&[waiting]).await.expect("purge");
        w.a.checkpoint(true).await.expect("checkpoint");
        if long {
            months(&w).await;
        }

        let dir = if in_place {
            put_back(&backup, &disk);
            disk
        } else {
            copy_folder(&backup, &new_disk);
            new_disk
        };
        w.clock.advance(1000);
        let c = open_copy(&dir, "c", w.nas.clone(), &w.clock).await;
        c.write_file(Id::ZERO, "after the restore", b"new", nv()).await.expect("write file");
        finish(&c).await;
        assert!(!c.rollback_suspected());
        assert_same(&w.mem, &w.clock, &w.a, &c).await;
        let expected = ["after the restore", "lost 0", "lost 1", "lost 2"];
        let found = names(&w.a);
        // Put back in place, nothing tells whether the change that was waiting has been sent since: it is safer to do it again.
        assert!(found == expected || (in_place && long && found.iter().filter(|n| *n != "waiting").eq(expected)), "{in_place} {long}: {found:?}");
        drop(c);
        assert_eq!(names(&open_copy(&dir, "c", w.nas.clone(), &w.clock).await), found, "{in_place} {long}");
    }
}

/// The apps of a Mac were moved to another one, and both are still used.
#[tokio::test]
async fn two_computers_made_from_one_lose_no_change() {
    let w = world().await;
    let (one, two) = (w.dir.path().join("one"), w.dir.path().join("two"));
    finish(&open_copy(&one, "c", w.nas.clone(), &w.clock).await).await;
    copy_folder(&one, &two);
    let c = open_copy(&one, "c", w.nas.clone(), &w.clock).await;
    let d = open_copy(&two, "c", w.nas.clone(), &w.clock).await;
    d.write_file(Id::ZERO, "two", b"2", nv()).await.expect("write file");
    w.nas.lost_before.store(true, Ordering::SeqCst);
    d.replicate().await.expect_err("the connection is lost");
    w.nas.lost_before.store(false, Ordering::SeqCst);
    w.clock.advance(1000);
    c.write_file(Id::ZERO, "one", b"1", nv()).await.expect("write file");
    finish(&c).await;
    w.a.sync().await.expect("sync vault");
    w.a.checkpoint(true).await.expect("checkpoint");
    finish(&d).await;
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(names(&w.a), ["one", "two"]);
}

/// The vault is locked during a long save, which goes on, then unlocked before its end.
#[tokio::test]
async fn a_save_that_outlives_its_session_is_sent() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let mut long = c.begin_upload(Id::ZERO, "long", nv()).expect("begin upload");
    long.write(&data(1, 50_000)).await.expect("write");
    drop(c);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    c.write_file(Id::ZERO, "short", b"s", nv()).await.expect("write file");
    finish(&c).await;
    w.a.sync().await.expect("sync vault");
    w.a.checkpoint(true).await.expect("checkpoint");
    long.finish().await.expect("finish upload");
    finish(&c).await;
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(names(&w.a), ["long", "short"]);
}

/// Without a copy: the end of the save is interrupted too, and another session finishes it.
#[tokio::test]
async fn an_interrupted_save_that_outlives_its_session_is_finished() {
    let w = world().await;
    let session = async || {
        let local: Arc<dyn LocalStore> = Arc::new(DirLocalStore::new(w.dir.path().join("c")).expect("open state"));
        common::open_with(w.nas.clone(), "c", w.clock.clone(), local).await
    };
    let mut long = session().await.begin_upload(Id::ZERO, "long", nv()).expect("begin upload");
    long.write(&data(1, 50_000)).await.expect("write");
    let c = session().await;
    c.write_file(Id::ZERO, "short", b"s", nv()).await.expect("write file");
    w.nas.lost_before.store(true, Ordering::SeqCst);
    long.finish().await.expect_err("the connection is lost");
    w.nas.lost_before.store(false, Ordering::SeqCst);
    // The other session's next change, and a checkpoint with its two changes, come first.
    w.clock.advance(1000);
    c.write_file(Id::ZERO, "short too", b"s", nv()).await.expect("write file");
    drop(c);
    w.a.sync().await.expect("sync vault");
    w.a.checkpoint(true).await.expect("checkpoint");
    let c = session().await;
    assert_eq!((names(&c).join(", "), c.recovery_pending()), ("long, short, short too".into(), 0));
    w.a.sync().await.expect("sync vault");
    assert_eq!(names(&w.a), names(&c));
}

/// The answer to a change was lost, and the vault has forgotten it since: it was received, then deleted.
#[tokio::test]
async fn a_change_that_was_received_is_not_sent_again() {
    let w = world().await;
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let f = c.write_file(Id::ZERO, "f", b"f", nv()).await.expect("write file");
    w.nas.lost_after.store(true, Ordering::SeqCst);
    c.replicate().await.expect_err("the connection is lost");
    w.nas.lost_after.store(false, Ordering::SeqCst);
    drop(c);
    w.a.sync().await.expect("sync vault");
    w.a.trash(&[f]).await.expect("trash");
    w.a.purge(&[f]).await.expect("purge");
    months(&w).await;
    assert!(w.a.stat(f).is_err(), "the vault has forgotten it");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    let r = c.replicate().await.expect("synchronize");
    assert_eq!((r.sent, r.status.pending_changes), (0, 0), "{r:?}");
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!((names(&w.a), w.a.list_trash().len()), (vec![], 0));
}

/// Random changes on two devices of the storage and two sessions of a copy that is often disconnected, for a long time.
#[tokio::test]
async fn random_histories_converge() {
    let first = std::env::var("REPLICA_FIRST_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
    let count = std::env::var("REPLICA_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(8);
    for seed in first..first + count {
        let w = world().await;
        let b = open(w.mem.clone(), "b", w.clock.clone()).await;
        let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
        let d = open_copy(w.dir.path(), "d", w.nas.clone(), &w.clock).await;
        let all = [&w.a, &b, &c, &d];
        let mut x = seed * 0x9E37_79B9 + 1;
        let mut rand = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 8) % n
        };
        // The last content written to each file of the copy that nobody else changes.
        let mut own = std::collections::BTreeMap::new();
        for step in 0..60 {
            let who = rand(4) as usize;
            let v = all[who];
            let items: Vec<_> = v.list(Id::ZERO).expect("list").into_iter().filter(|n| n.name.starts_with('s')).collect();
            let pick = |r: u64| items.get(r as usize % items.len().max(1)).map(|n| n.id);
            match rand(12) {
                0..=3 => {
                    let name = format!("s{}", rand(6));
                    let _ = v.write_file(Id::ZERO, &name, &data(rand(5), 40_000), nv()).await;
                }
                4 if who >= 2 => {
                    let (name, content) = (format!("own{}", rand(3)), data(rand(5), 40_000));
                    v.sync().await.expect("sync the copy");
                    v.write_file(Id::ZERO, &name, &content, nv()).await.expect("write offline");
                    own.insert(name, content);
                }
                5 => {
                    if let Some(id) = pick(rand(100)) {
                        let _ = v.trash(&[id]).await;
                    }
                }
                6 => drop(v.empty_trash().await),
                7 => {
                    if let Some(id) = pick(rand(100)) {
                        let _ = v.copy(id, Id::ZERO, Some(&format!("s copy {step}"))).await;
                    }
                }
                8 => w.nas.set_down(rand(3) != 0),
                9 => w.clock.advance(days(rand(12))),
                10 if who < 2 => {
                    w.a.maintenance(MaintenanceOptions::default()).await.expect("maintenance");
                    w.a.checkpoint(true).await.expect("checkpoint");
                }
                _ if who < 2 => drop(v.sync().await.expect("sync vault")),
                _ => {
                    if v.replicate().await.is_ok() {
                        v.download_content(u64::MAX).await.expect("copy the content");
                    }
                }
            }
            w.clock.advance(1000);
        }
        w.nas.set_down(false);
        finish(&d).await;
        b.sync().await.expect("sync vault");
        assert_same(&w.mem, &w.clock, &w.a, &c).await;
        for (name, content) in own {
            let id = w.a.resolve_path(&format!("/{name}")).expect("the file is there");
            assert_eq!(w.a.read_file(id, None).await.expect("read file"), content, "seed {seed}: {name}");
        }
    }
}

fn packs_of(names: Vec<String>) -> BTreeSet<String> {
    names.into_iter().filter(|n| n.starts_with("packs/")).collect()
}

/// The packs that the copy has, named as in the storage.
fn packs_in_copy(w: &World) -> BTreeSet<String> {
    let objects = w.dir.path().join("copy/objects");
    let name = |f: &std::path::PathBuf| f.strip_prefix(&objects).expect("object of the copy").to_string_lossy().replace('\\', "/");
    packs_of(files(&objects).iter().map(name).collect())
}

/// Two weeks pass, with the vault open every day.
async fn two_weeks(w: &World) {
    for _ in 0..15 {
        w.clock.advance(days(1));
        w.a.sync().await.expect("sync vault");
    }
}

async fn clean_storage(w: &World) {
    two_weeks(w).await;
    w.a.maintenance(MaintenanceOptions { checkpoint: false, ..Default::default() }).await.expect("maintenance");
}

/// What nothing uses any more leaves the copy after it has left the storage, and nothing else does.
#[tokio::test]
async fn the_copy_deletes_what_the_storage_has_deleted() {
    let w = world().await;
    let gone = w.a.write_file(Id::ZERO, "gone", &data(1, 100_000), nv()).await.expect("write file");
    let kept = w.a.write_file(Id::ZERO, "kept", &data(2, 100_000), nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let all = packs_in_copy(&w);
    assert_eq!(all, packs_of(w.mem.names()));
    w.a.trash(&[gone]).await.expect("trash");
    w.a.purge(&[gone]).await.expect("purge");
    clean_storage(&w).await;
    finish(&c).await;
    assert_eq!(packs_of(w.mem.names()), all, "only marked");
    clean_storage(&w).await;
    assert_eq!(packs_of(w.mem.names()).len() + 1, all.len());
    assert_eq!(packs_in_copy(&w), all, "not synchronized yet");
    let r = c.replicate().await.expect("synchronize");
    assert_eq!(r.missing_packs, 0, "{r:?}");
    assert_eq!(packs_in_copy(&w), packs_of(w.mem.names()));
    w.nas.set_down(true);
    assert_eq!(c.read_file(kept, None).await.expect("read offline"), data(2, 100_000));
}

/// The cleanup of the storage stopped after the deletion of a pack, before the change that says so. It is not a loss.
#[tokio::test]
async fn a_pack_that_a_cleanup_was_deleting_is_not_missing() {
    let w = world().await;
    let before = packs_of(w.mem.names());
    let gone = w.a.write_file(Id::ZERO, "gone", &data(1, 100_000), nv()).await.expect("write file");
    let pack = packs_of(w.mem.names()).difference(&before).next().expect("find pack").clone();
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    w.a.trash(&[gone]).await.expect("trash");
    w.a.purge(&[gone]).await.expect("purge");
    clean_storage(&w).await;
    two_weeks(&w).await;
    w.mem.remove(&pack);
    let r = c.replicate().await.expect("synchronize");
    assert_eq!(r.missing_packs, 0, "{r:?}");
    let r = c.verify(true).await.expect("verify vault");
    assert!(r.ok, "{r:?}");
}

/// The storage lost a pack. The copy has the only one left: it keeps it for as long as the vault uses it, and says so.
#[tokio::test]
async fn the_copy_keeps_what_the_storage_has_lost() {
    let w = world().await;
    let before = packs_of(w.mem.names());
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let all = packs_of(w.mem.names());
    for pack in all.difference(&before) {
        w.mem.remove(pack);
    }
    for _ in 0..3 {
        let r = c.replicate().await.expect("synchronize");
        assert_eq!(r.missing_packs, 1, "{r:?}");
        assert_eq!(packs_in_copy(&w), all);
    }
    drop(c);
    w.nas.set_down(true);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert_eq!(c.read_file(f, None).await.expect("read offline"), data(1, 100_000));
    w.nas.set_down(false);
    // Once the vault doesn't use it any more, it goes too, even if nothing else leaves the storage.
    w.a.trash(&[f]).await.expect("trash");
    w.a.purge(&[f]).await.expect("purge");
    for _ in 0..2 {
        two_weeks(&w).await;
        w.a.maintenance(MaintenanceOptions { checkpoint: false, cleanup: false, ..Default::default() }).await.expect("maintenance");
    }
    let r = c.replicate().await.expect("synchronize");
    assert_eq!((r.missing_packs, packs_in_copy(&w)), (0, before), "{r:?}");
}

/// A large file is being saved in the copy while it synchronizes and cleans up: its first packs are used by nothing yet.
#[tokio::test]
async fn an_upload_in_progress_survives_the_cleanup_of_the_copy() {
    let w = world().await;
    w.a.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let gone = w.a.write_file(Id::ZERO, "gone", &data(1, 100_000), nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    w.a.trash(&[gone]).await.expect("trash");
    w.a.purge(&[gone]).await.expect("purge");
    clean_storage(&w).await;
    clean_storage(&w).await;
    let content = data(2, 5 << 20);
    let mut upload = c.begin_upload(Id::ZERO, "large", nv()).expect("begin file upload");
    upload.write(&content[..3 << 20]).await.expect("write upload data");
    let before = packs_in_copy(&w);
    assert!(before.len() > 2);
    c.replicate().await.expect("synchronize");
    let after = packs_in_copy(&w);
    assert_eq!(after.len() + 1, before.len(), "only what the storage deleted");
    upload.write(&content[3 << 20..]).await.expect("write upload data");
    let f = upload.finish().await.expect("finish upload").expect("upload produced a file");
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    assert_eq!(w.a.read_file(f, None).await.expect("read file"), content);
}

/// A save that stopped before its end leaves packs that will never be sent. They go after a week.
#[tokio::test]
async fn an_upload_that_was_abandoned_leaves_the_copy() {
    let w = world().await;
    w.a.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let f = c.write_file(Id::ZERO, "f", &data(1, 100_000), nv()).await.expect("write file");
    let used = packs_in_copy(&w);
    let mut upload = c.begin_upload(Id::ZERO, "abandoned", nv()).expect("begin file upload");
    upload.write(&data(2, 3 << 20)).await.expect("write upload data");
    drop(upload);
    let all = packs_in_copy(&w);
    assert!(all.len() > 2);
    c.replicate().await.expect("synchronize");
    assert_eq!(packs_in_copy(&w), all, "it can still be running");
    for (days, left) in [(6, &all), (8, &used)] {
        for marker in files(&w.dir.path().join("copy/pending")) {
            let old = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
            std::fs::File::options().write(true).open(marker).and_then(|m| m.set_modified(old)).expect("change the date of a marker");
        }
        // One that a waiting change uses is not abandoned, however old it is.
        c.write_file(Id::ZERO, "f", format!("{days}").as_bytes(), nv()).await.expect("write file");
        c.replicate().await.expect("synchronize");
        assert!(left.is_subset(&packs_in_copy(&w)));
        assert_eq!(packs_in_copy(&w).is_superset(&all), days < 7);
    }
    assert!(files(&w.dir.path().join("copy/pending")).is_empty());
    assert_eq!(c.versions(f).expect("list versions").len(), 3);
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
}

/// Giving up the changes leaves nothing of them, and the copy goes on from what the storage has.
#[tokio::test]
async fn discarded_changes_leave_nothing_behind() {
    let w = world().await;
    let f = w.a.write_file(Id::ZERO, "f", &data(1, 50_000), nv()).await.expect("write file");
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    finish(&c).await;
    let copy = w.dir.path().join("copy");
    let before = packs_in_copy(&w);
    w.nas.set_down(true);
    c.write_file(Id::ZERO, "f", &data(2, 50_000), nv()).await.expect("write offline");
    c.replicate().await.expect_err("the storage can't be reached");
    assert!(!files(&copy.join("pending")).is_empty() && packs_in_copy(&w).len() == before.len() + 1);
    w.nas.set_down(false);
    // Remembered, in case the file is deleted elsewhere before the change is sent.
    w.nas.lost_before.store(true, Ordering::SeqCst);
    c.replicate().await.expect_err("the connection is lost while the change is sent");
    w.nas.lost_before.store(false, Ordering::SeqCst);
    assert!(copy.join("carry").exists());
    c.discard_pending_changes().await.expect("discard");
    drop(c);
    assert!(files(&copy.join("pending")).is_empty() && !copy.join("carry").exists());
    assert_eq!(packs_in_copy(&w), before);
    let c = open_copy(w.dir.path(), "c", w.nas.clone(), &w.clock).await;
    assert!(!c.rollback_suspected());
    finish(&c).await;
    assert_eq!(c.read_file(f, None).await.expect("read file"), data(1, 50_000));
    assert_same(&w.mem, &w.clock, &w.a, &c).await;
    // After changes that were sent, nothing is remembered either.
    c.write_file(Id::ZERO, "f", b"sent", nv()).await.expect("write file");
    finish(&c).await;
    assert!(!copy.join("carry").exists());
}
