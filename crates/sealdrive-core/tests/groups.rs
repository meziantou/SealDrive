//! Small files saved together (`Vault::write_files`), and folder trees created at once.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{FailingBackend, clock, create, data, dump, open, open_with, opts};
use sealdrive_core::localstore::MemoryLocalStore;
use sealdrive_core::storage::{MemoryBackend, StorageError};
use sealdrive_core::{Error, Id, NewFile, OnConflict, Vault, WriteOptions};

fn file(parent: Id, name: &str, data: Vec<u8>, on_conflict: OnConflict) -> NewFile {
    NewFile { parent, name: name.into(), data, opts: WriteOptions { on_conflict, mtime: Some(1), based_on: None } }
}

fn hundred() -> Vec<NewFile> {
    (0..100).map(|i| file(Id::ZERO, &format!("{i:03}"), data(i, 3000), OnConflict::KeepBoth)).collect()
}

fn count(storage: &MemoryBackend, prefix: &str) -> usize {
    storage.names().iter().filter(|n| n.starts_with(prefix)).count()
}

#[tokio::test]
async fn small_files_are_saved_together() {
    let storage = MemoryBackend::new();
    let v = create(storage.clone(), clock()).await;
    let (packs, logs) = (count(&storage, "packs/"), count(&storage, "logs/"));
    let saved = v.write_files(hundred()).await.expect("save the files");
    assert_eq!((count(&storage, "packs/"), count(&storage, "logs/")), (packs + 1, logs + 1), "one transaction");
    let other = open(storage, "other", clock()).await;
    for (i, saved) in saved.into_iter().enumerate() {
        let saved = saved.expect("saved").expect("not skipped");
        assert_eq!(other.read_file(saved.node, Some(saved.version)).await.expect("read"), data(i as u64, 3000));
        assert_eq!(other.path_of(saved.node), format!("/{i:03}"));
    }
    assert!(other.verify(true).await.expect("verify").ok);
}

#[tokio::test]
async fn each_file_of_a_group_keeps_its_own_result() {
    let v = create(MemoryBackend::new(), clock()).await;
    let folder = v.create_folder(Id::ZERO, "folder").await.expect("folder");
    let old = v.write_file(folder, "a.txt", b"old", WriteOptions::default()).await.expect("file");
    let text = |name: &str, content: &str, conflict| file(folder, name, content.into(), conflict);
    let saved = v
        .write_files(vec![
            text("a.txt", "both", OnConflict::KeepBoth),
            text("a.txt", "both again", OnConflict::KeepBoth),
            text("a.txt", "refused", OnConflict::Fail),
            text("a.txt", "skipped", OnConflict::Skip),
            text("", "no name", OnConflict::KeepBoth),
            file(Id([9; 16]), "lost.txt", b"no folder".into(), OnConflict::KeepBoth),
            // The same name for the vault, but two files on the disk.
            text("Case.txt", "first", OnConflict::NewVersion),
            text("case.TXT", "second", OnConflict::NewVersion),
            text("A.txt", "new", OnConflict::NewVersion),
            text("a.TXT", "newer", OnConflict::NewVersion),
        ])
        .await
        .expect("save the files");
    assert!(matches!(saved[2], Err(Error::NameConflict(_))) && matches!(saved[3], Ok(None)), "{saved:?}");
    assert!(matches!(saved[4], Err(Error::InvalidName(_))) && matches!(saved[5], Err(Error::NotFound(_))), "{saved:?}");
    let names: Vec<_> = v.list(folder).expect("list").into_iter().map(|n| (n.name, n.versions)).collect();
    assert_eq!(names, [("a (1).txt".into(), 1), ("a (2).txt".into(), 1), ("a.txt".into(), 3), ("Case.txt".into(), 2)].map(|(n, v): (String, u64)| (n, v)));
    assert_eq!(v.read_file(old, None).await.expect("read"), b"newer");
    assert!(v.version_conflicts().is_empty(), "each one follows the other");
}

/// The names come from an index: it must see what changes between two files, and between two batches.
#[tokio::test]
async fn names_are_checked_against_the_current_content_of_the_folder() {
    let storage = MemoryBackend::new();
    let v = create(storage.clone(), clock()).await;
    let mut batch = v.batch();
    let both = || WriteOptions { on_conflict: OnConflict::KeepBoth, ..WriteOptions::default() };
    batch.write_file(Id::ZERO, "1", b"1", both()).await.expect("write");
    batch.write_file(Id::ZERO, "2", b"2", both()).await.expect("write");
    v.write_file(Id::ZERO, "3", b"by another task", both()).await.expect("write");
    let third = batch.write_file(Id::ZERO, "3", b"3", both()).await.expect("write");
    batch.commit().await.expect("commit");
    assert_eq!(v.path_of(third), "/3 (1)");
}

/// Stops the storage at each of its operations in turn: a group is saved as a whole, and only once.
#[tokio::test]
async fn an_interrupted_group_is_saved_once_or_not_at_all() {
    let mut outcomes = [0; 3];
    for stop_at in 0.. {
        let (inner, storage) = FailingBackend::new();
        let state = MemoryLocalStore::new();
        let v = Vault::create(storage.clone(), state.clone(), opts("a", clock()), common::create_opts()).await.expect("create").vault;
        let puts = Arc::new(AtomicUsize::new(0));
        let failed = puts.clone();
        // From then on, nothing answers.
        storage.fail(move |operation, _| {
            let n = if operation == "put" { failed.fetch_add(1, Ordering::SeqCst) } else { failed.load(Ordering::SeqCst).wrapping_sub(1) };
            (n != usize::MAX && n >= stop_at).then(|| StorageError::Unavailable("gone".into()))
        });
        let result = v.write_files(hundred()).await;
        let done = result.is_ok();
        let unknown = result.as_ref().is_err_and(Error::is_outcome_unknown);
        outcomes[if done { 2 } else { usize::from(unknown) }] += 1;
        storage.fail(|_, _| None);
        drop(v);
        // The application starts again.
        let v = open_with(inner.clone(), "a", clock(), state).await;
        v.sync().await.expect("sync");
        assert_eq!(v.recovery_pending(), 0);
        let there = v.list(Id::ZERO).expect("list").len();
        assert_eq!(there, if done || unknown { 100 } else { 0 }, "stopped at {stop_at}: {result:?}");
        assert!(v.verify(true).await.expect("verify").ok);
        if done {
            break;
        }
    }
    assert_eq!(outcomes, [1, 1, 1], "the pack, then the log");
}

/// The connection is lost for one request only: the caller learns that the files are saved, and doesn't add them again.
#[tokio::test]
async fn a_group_whose_last_request_fails_is_found_by_a_sync() {
    let (inner, storage) = FailingBackend::new();
    let v = Vault::create(storage.clone(), MemoryLocalStore::new(), opts("a", clock()), common::create_opts()).await.expect("create").vault;
    let fail_once = |storage: &FailingBackend| {
        let mut left = 1;
        storage.fail(move |operation, name| {
            let fails = left > 0 && operation == "put" && name.starts_with("logs/");
            left -= i32::from(fails);
            fails.then(|| StorageError::Unavailable("one request".into()))
        });
    };
    fail_once(&storage);
    let saved = v.write_files(hundred()).await.expect("saved by the sync");
    assert!(saved.iter().all(|s| matches!(s, Ok(Some(_)))));
    fail_once(&storage);
    let folders = v.create_folders(Id::ZERO, &[vec!["folder".into()]]).await.expect("created by the sync");
    assert_eq!(v.path_of(*folders[0].as_ref().expect("folder")), "/folder");
    assert_eq!(dump(&v).await.len(), 101);
    assert_eq!(dump(&open(inner, "b", clock()).await).await, dump(&v).await);
}

#[tokio::test]
async fn a_folder_tree_is_created_at_once() {
    let storage = MemoryBackend::new();
    let v = create(storage.clone(), clock()).await;
    let existing = v.mkdir_p("/top/a").await.expect("folders");
    let top = v.resolve_path("/top").expect("folder");
    v.write_file(top, "file", b"", WriteOptions::default()).await.expect("file");
    let logs = count(&storage, "logs/");
    let path = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    let paths = [path(&["A"]), path(&["b", "c", "d"]), path(&["b"]), path(&["file", "x"]), path(&[".."]), path(&[])];
    let made = v.create_folders(top, &paths).await.expect("create the folders");
    assert_eq!(count(&storage, "logs/"), logs + 1, "one transaction");
    let paths: Vec<_> = made.iter().map(|id| id.as_ref().map(|id| v.path_of(*id))).collect();
    assert_eq!((*made[0].as_ref().expect("existing folder"), *made[5].as_ref().expect("itself")), (existing, top));
    let [Ok(_), Ok(deep), Ok(b), Err(Error::NameConflict(_)), Err(Error::InvalidName(_)), Ok(_)] = &paths[..] else { panic!("{paths:?}") };
    assert_eq!((deep.as_str(), b.as_str()), ("/top/b/c/d", "/top/b"));
    v.create_folders(top, &[path(&["b"])]).await.expect("nothing to create");
    assert_eq!(count(&storage, "logs/"), logs + 1);
}
