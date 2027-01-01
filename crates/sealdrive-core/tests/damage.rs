//! One damaged object must not stop the maintenance of the rest, nor hide another copy of what it held.

#![expect(clippy::expect_used, clippy::indexing_slicing, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::format::{checkpoint_name, pack_name};
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError};
use sealdrive_core::{Error, Id, MaintenanceOptions, MaintenanceReport, OnConflict, Vault, WriteOptions};

type Refusal = fn(String) -> StorageError;

/// What can happen to a stored object: changed content, a changed key number in its header, or a missing end.
const DAMAGES: [fn(&mut Vec<u8>); 3] = [|d| (60..d.len()).step_by(50).for_each(|i| d[i] ^= 1), |d| d[8] ^= 1, |d| d.truncate(100)];

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

fn count(mem: &MemoryBackend, prefix: &str) -> usize {
    mem.names().iter().filter(|n| n.starts_with(prefix)).count()
}

/// The packs that `f` adds to the storage, and its result.
async fn new_packs<T>(mem: &MemoryBackend, f: impl Future<Output = T>) -> (Vec<String>, T) {
    let before = mem.names();
    let result = f.await;
    (mem.names().into_iter().filter(|n| n.starts_with("packs/") && !before.contains(n)).collect(), result)
}

/// An upload that stops before its end: its packs are stored, but nothing mentions them. Returns their names.
async fn interrupted_upload(mem: &MemoryBackend, v: &Vault) -> Vec<String> {
    let (packs, ()) = new_packs(mem, async {
        let mut upload = v.begin_upload(Id::ZERO, "interrupted", WriteOptions::default()).expect("begin file upload");
        upload.write(&data(77, 3 << 20)).await.expect("write upload data");
    })
    .await;
    assert!(packs.len() > 1);
    packs
}

/// Several days of use, with the daily maintenance of the applications. Returns its errors.
async fn live(v: &Vault, clock: &ManualClock, n: u64) -> Vec<String> {
    let mut errors = Vec::new();
    for day in 0..n {
        clock.advance(days(1));
        for i in 0..3 {
            v.write_file(Id::ZERO, "diary", format!("{day} {i}").as_bytes(), nv()).await.expect("write vault file");
        }
        errors.extend(v.automatic_maintenance(true).await.err().map(|e| e.to_string()));
        v.automatic_maintenance(true).await.expect("the maintenance of the day is done");
    }
    errors
}

async fn run(v: &Vault) -> MaintenanceReport {
    v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance")
}

/// What a run left out.
fn problems(r: &MaintenanceReport) -> String {
    r.problems.join("\n")
}

/// A vault with small packs.
async fn vault(backend: DynBackend, clock: Arc<ManualClock>) -> Vault {
    let v = create(backend, clock).await;
    v.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    v
}

/// One pack with the files of `keep`, by their size, and others that are deleted. Returns its name and the files that stay.
async fn sparse_pack(mem: &MemoryBackend, v: &Vault, keep: &[usize]) -> (String, Vec<Id>) {
    let mut batch = v.batch();
    let mut files = Vec::new();
    for (i, size) in keep.iter().enumerate() {
        files.push(batch.write_file(Id::ZERO, &format!("file{i}"), &data(i as u64, *size), nv()).await.expect("write vault file"));
    }
    let deleted = batch.write_file(Id::ZERO, "delete", &data(99, 600_000), nv()).await.expect("write vault file");
    let (packs, committed) = new_packs(mem, batch.commit()).await;
    committed.expect("commit batch");
    assert_eq!(packs.len(), 1);
    v.trash(&[deleted]).await.expect("trash node");
    v.purge(&[deleted]).await.expect("purge trashed node");
    (packs[0].clone(), files)
}

/// What the file uses is not known any more: nothing that it may use is deleted, but the rest goes on.
#[tokio::test]
async fn a_damaged_chunk_list_only_stops_what_needs_it() {
    for damage in DAMAGES {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = vault(mem.clone(), clock.clone()).await;
        let (packs, video) = new_packs(&mem, v.write_file(Id::ZERO, "video", &data(1, 3_000_000), nv())).await;
        let video = video.expect("write vault file");
        let interrupted = interrupted_upload(&mem, &v).await;
        for p in &packs {
            mem.tamper(p, damage);
        }
        let errors = live(&v, &clock, 60).await;
        assert_eq!(errors.len(), 60, "reported every day");
        assert!(errors.iter().all(|e| e.contains("/video")), "{errors:?}");
        assert!(count(&mem, "logs/") < 130, "{} logs of 180", count(&mem, "logs/"));
        assert!((2..30).contains(&count(&mem, "checkpoints/")), "{} checkpoints", count(&mem, "checkpoints/"));
        assert!(interrupted.iter().all(|p| !mem.names().contains(p)), "the leftovers don't depend on the files");
        assert!(packs.iter().all(|p| mem.names().contains(p)), "nothing else is deleted");
        // The user deletes the file.
        v.trash(&[video]).await.expect("trash node");
        v.purge(&[video]).await.expect("purge trashed node");
        assert_eq!(live(&v, &clock, 40).await, [""; 0]);
        assert!(packs.iter().all(|p| !mem.names().contains(p)));
    }
}

#[tokio::test]
async fn what_is_not_a_pack_stops_nothing() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = vault(mem.clone(), clock.clone()).await;
    let interrupted = interrupted_upload(&mem, &v).await;
    let [empty, short, random] = [Vec::new(), data(5, 10), data(6, 5000)].map(|content| (pack_name(&Id::random()), content));
    for (name, content) in [&empty, &short, &random] {
        mem.put(name, content.clone()).await.expect("store object");
    }
    assert_eq!(live(&v, &clock, 60).await, [""; 0]);
    assert!(count(&mem, "logs/") < 130, "{} logs of 180", count(&mem, "logs/"));
    let names = mem.names();
    assert!(interrupted.iter().all(|p| !names.contains(p)));
    assert_eq!([&empty, &short, &random].map(|(name, _)| names.contains(name)), [false, true, true], "maybe the data of someone else");
}

/// A browser creates the file before its content, and may be stopped in between.
#[tokio::test]
async fn an_unfinished_checkpoint_is_not_waited_for() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    vault(mem.clone(), clock.clone()).await;
    mem.put(&checkpoint_name(&Id::random()), Vec::new()).await.expect("store object");
    let v = open(mem.clone(), "other", clock.clone()).await;
    assert_eq!(v.last_sync_report().unreadable_checkpoints, 0);
    assert_eq!(live(&v, &clock, 3).await, [""; 0]);
}

/// A compaction copied a file into a new pack, which is then damaged, lost or can't be read. The original is still there for a
/// while.
#[tokio::test]
async fn a_file_survives_the_loss_of_its_compacted_copy() {
    for damage in ["changed", "lost", "unreadable"] {
        let ((mem, storage), clock) = (FailingBackend::new(), clock());
        let v = vault(storage.clone(), clock.clone()).await;
        let (original, files) = sparse_pack(&mem, &v, &[100_000]).await;
        let (copy, report) = new_packs(&mem, v.maintenance(MaintenanceOptions { checkpoint: false, ..Default::default() })).await;
        assert_eq!((report.expect("run vault maintenance").packs_compacted, copy.len()), (1, 1));
        match damage {
            "changed" => mem.tamper(&copy[0], DAMAGES[0]),
            "lost" => mem.remove(&copy[0]),
            _ => {
                let copy = copy[0].clone();
                storage.fail(move |operation, name| (operation == "get" && name == copy).then(|| StorageError::Io("bad sector".into())));
            }
        }
        let read = async || {
            let fresh = open(storage.clone(), "fresh", clock.clone()).await;
            assert_eq!(fresh.read_file(files[0], None).await.expect(damage), data(0, 100_000));
        };
        read().await;
        clock.advance(days(10));
        run(&v).await;
        read().await;
        clock.advance(days(6));
        assert!(run(&v).await.chunks_repaired > 5, "every chunk of the file");
        for _ in 0..4 {
            assert!(mem.names().contains(&original), "kept until every device knows the new copy");
            read().await;
            clock.advance(days(4));
            assert_eq!(problems(&run(&v).await), "");
        }
        assert!(!mem.names().contains(&original));
        read().await;
        for _ in 0..3 {
            clock.advance(days(15));
            run(&v).await;
        }
        read().await;
        assert_eq!(mem.names().contains(&copy[0]), damage == "unreadable", "it may be readable again later");
        storage.fail(|_, _| None);
        assert!(v.verify(true).await.expect("verify vault").ok);
    }
}

/// What can still be read in a damaged pack is moved out of it, once.
#[tokio::test]
async fn a_damaged_pack_is_not_copied_again_every_day() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = vault(mem.clone(), clock.clone()).await;
    let (pack, files) = sparse_pack(&mem, &v, &[20_000; 8]).await;
    mem.tamper(&pack, |d| d[90_000] ^= 1);
    let readable = async || {
        let fresh = open(mem.clone(), "fresh", clock.clone()).await;
        let mut n = 0;
        for f in &files {
            n += usize::from(fresh.read_file(*f, None).await.is_ok());
        }
        n
    };
    let (before, mut reports) = (mem.total_bytes(), Vec::new());
    assert_eq!(readable().await, 7);
    for _ in 0..20 {
        clock.advance(days(1));
        reports.push(v.maintenance(MaintenanceOptions { checkpoint: false, ..Default::default() }).await.expect("run vault maintenance"));
    }
    assert!(mem.total_bytes() < before + 300_000, "{before} -> {} bytes", mem.total_bytes());
    assert!(reports.iter().all(|r| problems(r).contains("damaged")), "{reports:?}");
    // The readable files don't depend on that pack any more.
    let content = mem.get(&pack).await.expect("read pack");
    mem.remove(&pack);
    assert_eq!(readable().await, 7);
    mem.put(&pack, content).await.expect("put the pack back");
    // The user deletes the damaged file.
    let damaged = v.verify(true).await.expect("verify vault").damaged_versions;
    assert_eq!(damaged.len(), 1);
    v.trash(&[damaged[0].0]).await.expect("trash node");
    v.purge(&[damaged[0].0]).await.expect("purge trashed node");
    for _ in 0..3 {
        clock.advance(days(15));
        assert_eq!(problems(&run(&v).await), "");
    }
    assert!(!mem.names().contains(&pack));
    assert!(v.verify(true).await.expect("verify vault").ok);
}

/// The connection is lost in the middle of a compaction: the next run doesn't start from the beginning.
#[tokio::test]
async fn an_interrupted_compaction_goes_on_from_there() {
    let ((mem, storage), clock) = (FailingBackend::new(), clock());
    let v = vault(storage.clone(), clock.clone()).await;
    let (pack, files) = sparse_pack(&mem, &v, &[20_000; 10]).await;
    let mut reads = 0;
    storage.fail(move |operation, name| {
        reads += usize::from(operation == "get" && name == pack);
        (reads == 25).then(|| {
            reads += 1;
            StorageError::Unavailable("connection lost".into())
        })
    });
    let opts = || MaintenanceOptions { checkpoint: false, ..Default::default() };
    assert!(matches!(v.maintenance(opts()).await, Err(Error::Storage(StorageError::Unavailable(_)))));
    let r = v.maintenance(opts()).await.expect("run vault maintenance");
    assert!(r.packs_compacted == 1 && r.bytes_rewritten < 190_000, "{r:?}");
    for (i, f) in files.iter().enumerate() {
        assert_eq!(v.read_file(*f, None).await.expect("read file"), data(i as u64, 20_000));
    }
}

/// A device that has the vault open knows its whole state: its next checkpoint must not refer to a page that is lost.
#[tokio::test]
async fn a_damaged_index_is_written_again() {
    for damage in DAMAGES {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = vault(mem.clone(), clock.clone()).await;
        for i in 0..300 {
            v.create_folder(Id::ZERO, &format!("folder {i}")).await.expect("create folder");
        }
        let (packs, checkpoint) = new_packs(&mem, v.checkpoint(true)).await;
        checkpoint.expect("checkpoint vault");
        for p in &packs {
            mem.tamper(p, damage);
        }
        // The damaged one is reported until it expires.
        let errors = live(&v, &clock, 15).await;
        assert!(errors.len() > 10 && errors.iter().all(|e| e.contains("an index of the vault can't be read")), "{errors:?}");
        let fresh = open(mem.clone(), "fresh", clock.clone()).await;
        assert_eq!((fresh.list(Id::ZERO).expect("list entries").len(), fresh.last_sync_report().unreadable_checkpoints), (301, 0));
        assert_eq!(live(&v, &clock, 45).await, [""; 0]);
        assert!(count(&mem, "logs/") < 130, "{} logs", count(&mem, "logs/"));
        let fresh = open(mem.clone(), "fresh", clock.clone()).await;
        assert_eq!(fresh.last_sync_report().unreadable_checkpoints, 0);
        assert!(fresh.verify(true).await.expect("verify vault").ok);
    }
}

/// A file that another program has locked, or that belongs to someone else.
#[tokio::test]
async fn an_object_that_cannot_be_deleted_does_not_keep_the_others() {
    let kinds = ["logs/", "checkpoints/", "packs/"];
    let mut expected = None;
    let refusals: [Option<Refusal>; 3] = [None, Some(StorageError::Io), Some(StorageError::PermissionDenied)];
    for refusal in refusals {
        let ((mem, storage), clock) = (FailingBackend::new(), clock());
        let v = vault(storage.clone(), clock.clone()).await;
        interrupted_upload(&mem, &v).await;
        // The first object of each kind that has to go.
        let locked = Arc::new(Mutex::new(Vec::<String>::new()));
        let names = locked.clone();
        storage.fail(move |operation, name| {
            let refusal = refusal.filter(|_| operation == "delete")?;
            let mut names = names.lock().expect("lock test state");
            if !names.iter().any(|n| n.split('/').next() == name.split('/').next()) {
                names.push(name.into());
            }
            names.iter().any(|n| n == name).then(|| refusal(name.into()))
        });
        let errors = live(&v, &clock, 60).await;
        let left = kinds.map(|kind| count(&mem, kind));
        let locked = locked.lock().expect("lock test state").clone();
        let Some(expected) = expected else {
            assert_eq!(errors, [""; 0]);
            expected = Some(left);
            continue;
        };
        assert_eq!(left, expected.map(|n| n + 1), "{errors:?}");
        assert_eq!(locked.len(), kinds.len());
        assert!(locked.iter().all(|name| errors.last().is_some_and(|e| e.contains(name))), "{locked:?}: {errors:?}");
    }
}

/// An access token that may write but not delete: no use in trying everything, every day.
#[tokio::test]
async fn a_storage_that_refuses_every_deletion_is_not_asked_for_long() {
    let ((mem, storage), clock) = (FailingBackend::new(), clock());
    let v = vault(storage.clone(), clock.clone()).await;
    interrupted_upload(&mem, &v).await;
    let attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let names = attempts.clone();
    storage.fail(move |operation, name| {
        (operation == "delete").then(|| {
            names.lock().expect("lock test state").push(name.into());
            StorageError::PermissionDenied(name.into())
        })
    });
    let errors = live(&v, &clock, 80).await;
    assert!(errors.len() > 60 && errors.iter().all(|e| e.contains("permission denied")), "{errors:?}");
    // The other steps go on: a checkpoint is due when the last one is more than a day old.
    assert!(count(&mem, "checkpoints/") >= 40, "{} checkpoints", count(&mem, "checkpoints/"));
    attempts.lock().expect("lock test state").clear();
    let r = run(&v).await;
    assert_eq!((r.logs_deleted, r.checkpoints_deleted, r.packs_deleted, r.orphans_deleted), (0, 0, 0, 0));
    let logs = attempts.lock().expect("lock test state").iter().filter(|n| n.starts_with("logs/")).count();
    assert_eq!(logs, 100);
}

/// A full disk stops everything: the run doesn't count as the one of the day.
#[tokio::test]
async fn a_run_that_is_not_complete_is_tried_again() {
    let ((_mem, storage), clock, local) = (FailingBackend::new(), clock(), MemoryLocalStore::new());
    let v = Vault::create(storage.clone(), local.clone(), opts("device-0", clock.clone()), create_opts()).await.expect("create vault").vault;
    let file = v.write_file(Id::ZERO, "old", b"old", nv()).await.expect("write vault file");
    v.trash(&[file]).await.expect("trash node");
    assert_eq!(live(&v, &clock, 30).await, [""; 0]);
    let key = format!("vault/{}/maintenance", v.vault_id());
    let last_run = local.get(&key).await.expect("read local state");
    clock.advance(days(1));
    storage.fail(|operation, _| (operation == "put").then(|| StorageError::Io("no space left on device".into())));
    let error = v.automatic_maintenance(true).await.expect_err("nothing can be stored").to_string();
    assert!(error.contains("no space left on device"), "{error}");
    assert_eq!(local.get(&key).await.expect("read local state"), last_run);
    storage.fail(|_, _| None);
    v.automatic_maintenance(true).await.expect("there is some space again");
    assert_ne!(local.get(&key).await.expect("read local state"), last_run);
}

/// The check gives the list of the damaged files, whatever is wrong with the disk.
#[tokio::test]
async fn a_pack_that_cannot_be_read_does_not_stop_the_check() {
    let ((mem, storage), clock) = (FailingBackend::new(), clock());
    let v = vault(storage.clone(), clock.clone()).await;
    v.write_file(Id::ZERO, "good", &data(1, 300_000), nv()).await.expect("write vault file");
    // One with its chunks in the version, and one with a chunk list.
    for (name, size) in [("small", 300_000), ("large", 3_000_000)] {
        let (packs, saved) = new_packs(&mem, v.write_file(Id::ZERO, name, &data(size as u64, size), nv())).await;
        saved.expect("write vault file");
        let refusals: [Refusal; 2] = [StorageError::Io, StorageError::PermissionDenied];
        for refusal in refusals {
            let packs = packs.clone();
            storage.fail(move |operation, object| (operation == "get" && packs.iter().any(|p| p == object)).then(|| refusal("bad sector".into())));
            let r = v.verify(true).await.expect("verify vault");
            assert_eq!((r.ok, r.damaged_files), (false, vec![format!("/{name}")]));
            assert!(r.damaged_blobs.iter().all(|b| b.contains("bad sector")) && !r.damaged_blobs.is_empty(), "{:?}", r.damaged_blobs);
        }
        // Not evidence of damage.
        storage.fail(|operation, object| (operation == "get" && object.starts_with("packs/")).then(|| StorageError::Unavailable("no network".into())));
        assert!(matches!(v.verify(true).await, Err(Error::Storage(StorageError::Unavailable(_)))));
        storage.fail(|_, _| None);
        assert!(v.verify(true).await.expect("verify vault").ok);
    }
}
