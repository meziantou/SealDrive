//! The rules that decide what a cleanup deletes: what may still be used is kept, and what is not used does go away.

#![expect(clippy::expect_used, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use futures_channel::oneshot;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::localstore::MemoryLocalStore;
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, MemoryBackend, StorageError, StorageResult};
use sealdrive_core::{Id, MaintenanceOptions, MaintenanceReport, OnConflict, Vault, WriteOptions};

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

fn packs(mem: &MemoryBackend) -> Vec<String> {
    mem.names().into_iter().filter(|n| n.starts_with("packs/")).collect()
}

/// The packs that `f` adds to the storage, and its result.
async fn new_packs<T>(mem: &MemoryBackend, f: impl Future<Output = T>) -> (Vec<String>, T) {
    let before = packs(mem);
    let result = f.await;
    (packs(mem).into_iter().filter(|n| !before.contains(n)).collect(), result)
}

async fn save(v: &Vault, name: &str, content: &[u8]) -> Id {
    v.write_file(Id::ZERO, name, content, nv()).await.expect("write vault file")
}

async fn delete(v: &Vault, file: Id) {
    v.trash(&[file]).await.expect("trash node");
    v.purge(&[file]).await.expect("purge trashed node");
}

async fn read(v: &Vault, file: Id) -> Vec<u8> {
    v.read_file(file, None).await.expect("read vault file")
}

async fn gc(v: &Vault) -> MaintenanceReport {
    let only = MaintenanceOptions { retention: false, gc: true, compact: false, checkpoint: false, cleanup: false };
    v.maintenance(only).await.expect("run vault maintenance")
}

async fn compact(v: &Vault) -> MaintenanceReport {
    let only = MaintenanceOptions { retention: false, gc: false, compact: true, checkpoint: false, cleanup: false };
    v.maintenance(only).await.expect("run vault maintenance")
}

/// Time passes, with the vault open every day: after a long absence, maintenance would wait.
async fn pass_days(n: u64, devices: &[&Vault], clock: &ManualClock) {
    for _ in 0..n {
        clock.advance(days(1));
        for v in devices {
            v.sync().await.expect("sync vault");
        }
    }
}

/// Removes the logs added since `before` from the storage, as if they were late. Returns them.
async fn hold_logs(mem: &MemoryBackend, before: &[String]) -> Vec<(String, Vec<u8>)> {
    let mut late = Vec::new();
    for log in mem.names().into_iter().filter(|n| n.starts_with("logs/") && !before.contains(n)) {
        late.push((log.clone(), mem.get(&log).await.expect("read log")));
        mem.remove(&log);
    }
    late
}

/// The content of a large file is sent before the change that mentions it: until then, it looks like a leftover.
#[tokio::test]
async fn an_upload_that_takes_days_is_not_a_leftover() {
    let ((mem, storage), clock, local) = (FailingBackend::new(), clock(), MemoryLocalStore::new());
    let a = create(mem.clone(), clock.clone()).await;
    let b = open_with(storage.clone(), "b", clock.clone(), local.clone()).await;
    storage.fail(|operation, name| (operation == "put" && name.starts_with("logs/")).then(|| StorageError::Unavailable("connection lost".into())));
    let (sent, result) = new_packs(&mem, b.write_file(Id::ZERO, "slow", &data(1, 50_000), nv())).await;
    assert!(result.expect_err("the connection is lost").is_outcome_unknown());
    assert_eq!(sent.len(), 1);
    drop(b);
    assert_eq!(gc(&a).await.orphans_recorded, 1);
    for _ in 0..13 {
        pass_days(1, &[&a], &clock).await;
        let r = gc(&a).await;
        assert_eq!((r.orphans_recorded, r.orphans_deleted), (0, 0), "{r:?}");
    }
    let b = open_with(mem.clone(), "b", clock.clone(), local).await;
    let files = b.list(Id::ZERO).expect("list entries");
    assert_eq!(read(&b, find(&files, "slow").id).await, data(1, 50_000));
    // It is no longer looked at as one.
    for _ in 0..3 {
        pass_days(15, &[&a, &b], &clock).await;
        assert_eq!(gc(&a).await.orphans_deleted, 0);
    }
    let r = open(mem, "new", clock).await.verify(true).await.expect("verify vault");
    assert!(r.ok && r.orphans == 0, "{r:?}");
}

/// An upload that never finishes is deleted after two weeks, once.
#[tokio::test]
async fn a_leftover_is_deleted_after_two_weeks() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    v.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let (sent, ()) = new_packs(&mem, async {
        let mut upload = v.begin_upload(Id::ZERO, "stopped", nv()).expect("begin file upload");
        upload.write(&data(1, 3 << 20)).await.expect("write upload data");
    })
    .await;
    assert!(!sent.is_empty());
    assert_eq!(gc(&v).await.orphans_recorded, sent.len());
    assert_eq!(v.verify(false).await.expect("verify vault").orphans, sent.len());
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.orphans_deleted, sent.len());
    assert!(packs(&mem).iter().all(|p| !sent.contains(p)));
    let r = v.verify(true).await.expect("verify vault");
    assert!(r.ok && r.orphans == 0, "{r:?}");
}

/// A provider or a backup brings back a pack that was deleted: nothing uses it.
#[tokio::test]
async fn a_deleted_pack_that_comes_back_is_deleted_again() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let (old, file) = new_packs(&mem, save(&v, "f", &data(1, 50_000))).await;
    let old = old.first().expect("find pack").clone();
    let content = mem.get(&old).await.expect("read stored object");
    delete(&v, file).await;
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.packs_condemned, 1);
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.packs_deleted, 1);
    mem.put(&old, content).await.expect("write stored object");
    assert_eq!(gc(&v).await.orphans_recorded, 1);
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.orphans_deleted, 1);
    assert!(!packs(&mem).contains(&old));
}

/// A device that has not seen that a pack will be deleted uses it again, for a file with the same content.
#[tokio::test]
async fn a_pack_with_the_only_copy_of_something_is_kept() {
    for also_elsewhere in [false, true] {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let a = create(mem.clone(), clock.clone()).await;
        let b = open(mem.clone(), "b", clock.clone()).await;
        let content = data(1, 60_000);
        let (old, file) = new_packs(&mem, save(&a, "f", &content)).await;
        pass_days(15, &[&a, &b], &clock).await;
        delete(&a, file).await;
        assert_eq!(gc(&a).await.packs_condemned, 1);
        if also_elsewhere {
            let (new, _) = new_packs(&mem, save(&a, "from a", &content)).await;
            assert_eq!(new.len(), 1, "it doesn't use a pack that will be deleted");
        }
        let (new, file) = new_packs(&mem, save(&b, "from b", &content)).await;
        assert!(new.is_empty(), "the old pack is used again");
        assert_eq!(gc(&a).await.packs_uncondemned, usize::from(!also_elsewhere));
        for _ in 0..3 {
            pass_days(15, &[&a, &b], &clock).await;
            assert_eq!(gc(&a).await.chunks_repaired, 0, "the pack was never about to be deleted");
        }
        assert_eq!(old.iter().all(|p| packs(&mem).contains(p)), !also_elsewhere);
        let new = open(mem, "new", clock).await;
        assert_eq!(read(&new, file).await, content);
        assert!(new.verify(true).await.expect("verify vault").ok);
    }
}

/// Which objects, what tells that one of them is read, and what lets the read go on.
type Held = (Vec<String>, oneshot::Sender<()>, oneshot::Receiver<()>);

/// A storage where the next read of one of these objects waits.
struct Slow {
    inner: Arc<MemoryBackend>,
    held: Mutex<Option<Held>>,
}

impl Slow {
    fn new() -> (Arc<MemoryBackend>, Arc<Self>) {
        let inner = MemoryBackend::new();
        (inner.clone(), Arc::new(Self { inner, held: Mutex::new(None) }))
    }

    /// Runs `during` while the first read of one of these objects by `task` waits.
    async fn during<T>(&self, objects: Vec<String>, task: impl Future<Output = T>, during: impl Future<Output = ()>) -> T {
        let ((reached, on_reached), (release, on_release)) = (oneshot::channel(), oneshot::channel());
        *self.held.lock().expect("lock test state") = Some((objects, reached, on_release));
        let meanwhile = async {
            on_reached.await.expect("the read was made");
            tokio::time::timeout(Duration::from_secs(20), during).await.expect("doesn't wait for the read");
            release.send(()).expect("release the read");
        };
        futures_util::join!(Box::pin(task), Box::pin(meanwhile)).0
    }

    async fn read(&self, name: &str) {
        let held = self.held.lock().expect("lock test state").take_if(|(names, ..)| names.iter().any(|n| n == name));
        if let Some((_, reached, release)) = held {
            reached.send(()).expect("tell that the read was made");
            release.await.expect("wait for the test");
        }
    }
}

#[async_trait::async_trait]
impl Backend for Slow {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.read(name).await;
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.read(name).await;
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.inner.delete(name).await
    }
}

/// A cleanup finds what is in use, then reads for a long time before it deletes a pack. Meanwhile, the late change of
/// another device arrives, and it uses something of this pack.
#[tokio::test]
async fn a_change_that_arrives_before_the_deletion_is_taken_into_account() {
    let ((mem, storage), clock) = (Slow::new(), clock());
    let a = create(storage.clone(), clock.clone()).await;
    let mut batch = a.batch();
    let kept = batch.write_file(Id::ZERO, "kept", &data(1, 900), nv()).await.expect("write vault file");
    let deleted = batch.write_file(Id::ZERO, "deleted", &data(2, 50_000), nv()).await.expect("write vault file");
    let (old, committed) = new_packs(&mem, batch.commit()).await;
    committed.expect("commit batch");
    let b = open(mem.clone(), "b", clock.clone()).await;
    // Only what is kept goes to another pack.
    delete(&a, deleted).await;
    let (replacement, r) = new_packs(&mem, compact(&a)).await;
    assert_eq!((r.packs_compacted, replacement.len()), (1, 1));
    let before = mem.names();
    let late_file = save(&b, "late", &data(2, 50_000)).await;
    let late = hold_logs(&mem, &before).await;
    assert!(late.len() == 1 && packs(&mem).iter().all(|p| before.contains(p)), "the old pack is used again");
    pass_days(15, &[&a], &clock).await;

    let during = async {
        for (name, log) in late {
            mem.put(&name, log).await.expect("store log");
        }
        a.sync().await.expect("sync vault");
    };
    let r = storage.during(replacement, gc(&a), during).await;
    assert_eq!(r.packs_deleted, 0, "{r:?}");
    assert!(old.iter().all(|p| packs(&mem).contains(p)));
    let new = open(mem, "new", clock).await;
    assert_eq!(read(&new, late_file).await, data(2, 50_000));
    assert_eq!(read(&new, kept).await, data(1, 900));
    assert!(new.verify(true).await.expect("verify vault").ok);
}

/// Old changes are deleted once an index has them. While the cleanup checks this index, another device replaces it, and the new
/// one is damaged: the changes are still needed.
#[tokio::test]
async fn an_index_that_arrives_during_the_cleanup_is_checked_too() {
    let ((mem, storage), clock) = (Slow::new(), clock());
    let a = create(storage.clone(), clock.clone()).await;
    let b = open(mem.clone(), "b", clock.clone()).await;
    for i in 0..5 {
        save(&a, &format!("f{i}"), &data(i, 1_000)).await;
    }
    a.checkpoint(true).await.expect("checkpoint vault");
    pass_days(15, &[&a, &b], &clock).await;
    save(&a, "new", b"new").await;
    a.checkpoint(true).await.expect("checkpoint vault");
    let names = |prefix: &str| mem.names().into_iter().filter(|n| n.starts_with(prefix)).collect::<Vec<_>>();
    let (logs, checkpoints) = (names("logs/"), names("checkpoints/"));
    let cleanup = || MaintenanceOptions { retention: false, gc: false, compact: false, checkpoint: false, cleanup: true };
    let during = async {
        b.sync().await.expect("sync vault");
        save(&b, "from b", b"b").await;
        let (index, written) = new_packs(&mem, b.checkpoint(true)).await;
        written.expect("checkpoint vault");
        a.sync().await.expect("sync vault");
        assert_eq!(index.len(), 1);
        for pack in index {
            mem.tamper(&pack, |d| d.iter_mut().skip(60).step_by(50).for_each(|b| *b ^= 1));
        }
    };
    let r = storage.during(checkpoints.clone(), a.maintenance(cleanup()), during).await;
    assert!(r.is_err() || r.is_ok_and(|r| !r.problems.is_empty()));
    assert!(logs.iter().all(|l| names("logs/").contains(l)) && checkpoints.iter().all(|c| names("checkpoints/").contains(c)));
}

/// Many small saves leave many small packs. They are merged when there is enough for a full one, and not while they are new:
/// the device that writes them may still be adding more.
#[tokio::test]
async fn small_packs_are_merged() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    v.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let large = save(&v, "large", &data(100, 400_000)).await;
    let mut files = Vec::new();
    let (mut small, ()) = new_packs(&mem, async {
        for i in 0..40 {
            files.push(save(&v, &format!("f{i}"), &data(i, 20_000)).await);
        }
    })
    .await;
    clock.advance(days(1));
    assert_eq!(compact(&v).await.packs_compacted, 0, "not enough for a full pack");
    let (more, ()) = new_packs(&mem, async {
        for i in 40..60 {
            files.push(save(&v, &format!("f{i}"), &data(i, 20_000)).await);
        }
    })
    .await;
    assert_eq!(compact(&v).await.packs_compacted, 0, "the last ones are too recent");
    small.extend(more);
    assert_eq!(small.len(), 60);
    clock.advance(days(1));
    let (merged, r) = new_packs(&mem, compact(&v)).await;
    assert_eq!(r.packs_compacted, 60);
    assert!(merged.len() <= 2, "{merged:?}");
    assert_eq!(compact(&v).await.packs_compacted, 0, "nothing more to do");
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.packs_deleted, 60);
    let new = open(mem.clone(), "new", clock).await;
    for (i, file) in (0..).zip(files) {
        assert_eq!(read(&new, file).await, data(i, 20_000));
    }
    assert_eq!(read(&new, large).await, data(100, 400_000));
    assert!(new.verify(true).await.expect("verify vault").ok);
}

/// Versions that were removed don't count any more.
#[tokio::test]
async fn old_versions_are_removed_once() {
    let clock = clock();
    let v = create(MemoryBackend::new(), clock.clone()).await;
    v.set_setting("versions.max_count", SettingValue::U64(3)).await.expect("set vault option");
    let only = || MaintenanceOptions { retention: true, gc: false, compact: false, checkpoint: false, cleanup: false };
    for (writes, removed) in [(6, 3), (0, 0), (1, 1), (0, 0)] {
        for _ in 0..writes {
            clock.advance(1000);
            save(&v, "f", &data(clock_ms(&clock), 2_000)).await;
        }
        assert_eq!(v.maintenance(only()).await.expect("run vault maintenance").versions_removed, removed);
        let file = find(&v.list(Id::ZERO).expect("list entries"), "f").id;
        assert_eq!(v.versions(file).expect("list file versions").len(), 3);
    }
}

fn clock_ms(clock: &ManualClock) -> u64 {
    use sealdrive_core::clock::Clock;
    clock.now_ms()
}

/// A program keeps half of the packs open. After the first hundred, a storage that refuses everything is left alone, but
/// not this one.
#[tokio::test]
async fn packs_that_cannot_be_deleted_do_not_keep_the_others() {
    let ((mem, storage), clock) = (FailingBackend::new(), clock());
    let v = create(storage.clone(), clock.clone()).await;
    let mut files = Vec::new();
    let (mut old, ()) = new_packs(&mem, async {
        for i in 0..260 {
            files.push(save(&v, &format!("f{i}"), &data(i, 1_500)).await);
        }
    })
    .await;
    assert_eq!(old.len(), 260);
    v.trash(&files).await.expect("trash nodes");
    v.empty_trash().await.expect("empty the recycle bin");
    pass_days(15, &[&v], &clock).await;
    assert_eq!(gc(&v).await.packs_condemned, 260);
    pass_days(15, &[&v], &clock).await;
    let open_elsewhere = old.split_off(130);
    let refused = open_elsewhere.clone();
    storage.fail(move |operation, name| (operation == "delete" && refused.iter().any(|p| p == name)).then(|| StorageError::Io("in use".into())));
    let r = gc(&v).await;
    assert!(r.packs_deleted == 130 && r.problems.len() == 1, "{} {:?}", r.packs_deleted, r.problems);
    assert!(open_elsewhere.iter().all(|p| packs(&mem).contains(p)));
    storage.fail(|_, _| None);
    assert_eq!(gc(&v).await.packs_deleted, 130);
}
