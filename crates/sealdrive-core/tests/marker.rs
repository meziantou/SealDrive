//! `sealdrive.json` can be lost or damaged: the vault still opens, and the file is written again (spec 05 §2).

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::format::MARKER_NAME;
use sealdrive_core::localstore::{DirLocalStore, LocalStore, MemoryLocalStore};
use sealdrive_core::storage::{Backend, DynBackend, FaultBackend, LocalFsBackend, MemoryBackend, ReplicaBackend, StorageError};
use sealdrive_core::{Credential, Error, Id, LockedVault, Result, SlotSpec, Vault, WriteOptions};

/// What each device writes: with other bytes, a synchronized folder would get conflict copies.
fn marker(vault: &Vault) -> serde_json::Value {
    serde_json::json!({ "format": "sealdrive-vault", "layout": 1, "vault_id": vault.vault_id() })
}

fn read(mem: &MemoryBackend) -> Option<serde_json::Value> {
    let marker: Option<serde_json::Value> = mem.snapshot().get(MARKER_NAME).and_then(|b| serde_json::from_slice(b).ok());
    marker.filter(|m| m["layout"] == 1)
}

/// All the ways to lose it.
const LOSSES: [fn(&MemoryBackend); 5] = [
    |mem| mem.remove(MARKER_NAME),
    |mem| mem.tamper(MARKER_NAME, Vec::clear),
    |mem| mem.tamper(MARKER_NAME, |b| b.truncate(b.len() / 2)),
    |mem| mem.tamper(MARKER_NAME, |b| b.fill(0)),
    |mem| mem.tamper(MARKER_NAME, |b| *b = br#"{"format":"sealdrive-vault","layout":0}"#.to_vec()),
];

async fn unlock(backend: DynBackend, cred: Credential, clock: &Arc<ManualClock>) -> Result<Vault> {
    LockedVault::open(backend).await?.unlock(cred, MemoryLocalStore::new(), opts("other", clock.clone())).await
}

#[tokio::test]
async fn each_unlock_method_opens_a_vault_without_its_marker() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let f = v.write_file(Id::ZERO, "f", b"content", WriteOptions::default()).await.expect("write vault file");
    let (_, phrase) = v.add_key_slot(SlotSpec::Recovery, None).await.expect("add unlock method");
    let (credential_id, prf_output) = (vec![1, 2, 3], vec![7; 32]);
    let passkey = SlotSpec::Passkey { rp_id: "localhost".into(), credential_id: credential_id.clone(), prf_salt: [5; 32], prf_output: prf_output.clone() };
    v.add_key_slot(passkey, None).await.expect("add unlock method");
    let bundle = v.export_key_bundle().to_vec();
    let credentials = || {
        [
            Credential::Password(PASSWORD.into()),
            Credential::Recovery(phrase.as_ref().expect("recovery phrase").to_string()),
            Credential::Passkey { credential_id: credential_id.clone(), prf_output: prf_output.clone() },
            Credential::KeyBundle(bundle.clone()),
        ]
    };
    for (i, lose) in LOSSES.into_iter().enumerate() {
        for (j, cred) in credentials().into_iter().enumerate() {
            lose(&mem);
            assert!(read(&mem).is_none());
            let locked = LockedVault::open(mem.clone()).await.expect("open vault");
            assert_eq!(locked.vault_id(), None, "not known before the unlock");
            let other = locked.unlock(cred, MemoryLocalStore::new(), opts("other", clock.clone())).await;
            let other = other.unwrap_or_else(|e| panic!("{i}, {j}: {e}"));
            assert_eq!(other.vault_id(), v.vault_id());
            assert_eq!(other.read_file(f, None).await.expect("read vault file"), b"content");
            assert!(!other.last_sync_report().marker_missing);
            assert_eq!(read(&mem), Some(marker(&v)), "{i}, {j}");
        }
    }
    mem.remove(MARKER_NAME);
    let r = unlock(mem.clone(), Credential::Password("wrong password".into()), &clock).await;
    assert!(matches!(r, Err(Error::WrongCredentials)));
    assert_eq!(read(&mem), None);
}

/// The marker is there, but the disk can't read it.
#[tokio::test]
async fn a_marker_that_cannot_be_read_does_not_keep_the_vault_closed() {
    for can_delete in [true, false] {
        let (mem, storage) = FailingBackend::new();
        let clock = clock();
        let v = create(storage.clone(), clock.clone()).await;
        let old = mem.snapshot()[MARKER_NAME].clone();
        storage.fail(move |operation, name| {
            let failing = name == MARKER_NAME && (operation == "get" || operation == "delete" && !can_delete);
            failing.then(|| StorageError::Io("input/output error".into()))
        });
        let other = unlock(storage.clone(), Credential::Password(PASSWORD.into()), &clock).await.expect("unlock vault");
        other.write_file(Id::ZERO, "f", b"content", WriteOptions::default()).await.expect("write vault file");
        assert_eq!(other.last_sync_report().marker_missing, !can_delete);
        if can_delete {
            assert_eq!(read(&mem), Some(marker(&v)));
        } else {
            assert_eq!(mem.snapshot()[MARKER_NAME], old);
        }
    }
}

/// A session doesn't need the marker: when it can't be read, the rest goes on.
#[tokio::test]
async fn an_open_session_goes_on_when_the_marker_cannot_be_read() {
    let (mem, storage) = FailingBackend::new();
    let clock = clock();
    let v = create(storage.clone(), clock.clone()).await;
    let content = mem.snapshot();
    for (i, refusal) in [StorageError::Unavailable, StorageError::PermissionDenied].into_iter().enumerate() {
        // A server that has an error for this file only, for example.
        storage.fail(move |_, name| (name == MARKER_NAME).then(|| refusal(name.into())));
        for _ in 0..3 {
            clock.advance(11 * 60_000);
            assert!(!v.sync().await.expect("sync vault").marker_missing, "nothing says that it is lost");
        }
        v.write_file(Id::ZERO, &format!("f{i}"), b"content", WriteOptions::default()).await.expect("write vault file");
    }
    assert_eq!(mem.snapshot()[MARKER_NAME], content[MARKER_NAME]);
}

/// The keys alone, of this vault or of another one, prove nothing about what else is there.
#[tokio::test]
async fn nothing_is_opened_from_the_files_of_something_else() {
    let clock = clock();
    let (mem, other) = (MemoryBackend::new(), MemoryBackend::new());
    let v = create(mem.clone(), clock.clone()).await;
    let w = create(other.clone(), clock.clone()).await;
    // Keys remembered for another vault.
    let bundle = || Credential::KeyBundle(w.export_key_bundle().to_vec());
    assert!(matches!(unlock(mem.clone(), bundle(), &clock).await, Err(Error::WrongCredentials)));
    mem.remove(MARKER_NAME);
    assert!(unlock(mem.clone(), bundle(), &clock).await.is_err());
    // A folder that is still being synchronized has its keys, but not its data yet.
    let part = MemoryBackend::new();
    for (name, bytes) in mem.snapshot().iter().filter(|(n, _)| n.starts_with("keys/")) {
        part.put(name, (**bytes).clone()).await.expect("store object");
    }
    let r = unlock(part.clone(), Credential::Password(PASSWORD.into()), &clock).await;
    assert!(matches!(r, Err(Error::ContentPending)), "{:?}", r.map(|_| ()));
    assert_eq!((read(&mem), read(&part)), (None, None));
    // The marker of another vault, copied to replace a lost one: not a wrong password.
    mem.put(MARKER_NAME, serde_json::to_vec(&marker(&w)).expect("encode")).await.expect("store object");
    let r = unlock(mem.clone(), Credential::Password(PASSWORD.into()), &clock).await.map(|_| ());
    assert!(matches!(&r, Err(Error::Format(m)) if m.contains("another vault")), "{r:?}");
    assert_eq!(read(&mem), Some(marker(&w)));
    // A file of something else is not replaced.
    let foreign = br#"{"format":"photos","layout":1}"#.to_vec();
    mem.tamper(MARKER_NAME, |b| b.clone_from(&foreign));
    let r = unlock(mem.clone(), Credential::Password(PASSWORD.into()), &clock).await.map(|_| ());
    assert!(matches!(&r, Err(Error::Unsupported(m)) if m.contains("photos")), "{r:?}");
    for _ in 0..3 {
        clock.advance(days(1));
        v.sync().await.expect("sync vault");
        assert_eq!(*mem.snapshot()[MARKER_NAME], foreign);
    }
    // Nothing at all, and nothing that can be opened: not a wrong password.
    mem.remove(MARKER_NAME);
    for name in mem.names().into_iter().filter(|n| n.starts_with("keys/")) {
        mem.remove(&name);
    }
    for backend in [MemoryBackend::new(), mem] {
        assert!(matches!(LockedVault::open(backend).await, Err(Error::NotFound(_))));
    }
}

/// A folder may be replaced by the one of another vault, and an app remembers the keys of the first one.
#[tokio::test]
async fn a_save_never_goes_to_another_vault() {
    let clock = clock();
    let (mem, other, state) = (MemoryBackend::new(), MemoryBackend::new(), MemoryLocalStore::new());
    create(other.clone(), clock.clone()).await;
    create(mem.clone(), clock.clone()).await;
    // The connection is lost after one write.
    let v = open_with(Arc::new(FaultBackend::new(mem.clone(), Some(1), true)), "device", clock.clone(), state.clone()).await;
    v.create_folder(Id::ZERO, "saved").await.expect("create vault folder");
    v.create_folder(Id::ZERO, "interrupted").await.expect_err("the storage can't be reached");
    let bundle = v.export_key_bundle().to_vec();
    drop(v);
    // Only the save remains: nothing else tells the device that its own changes are missing.
    for key in state.list("").await.expect("list local state").iter().filter(|k| !k.contains("/journal/")) {
        state.delete(key).await.expect("delete local state");
    }
    let content = mem.snapshot();
    mem.restore(other.snapshot());
    mem.remove(MARKER_NAME);
    let before = mem.names();
    let r = LockedVault::open(mem.clone()).await.expect("open vault").unlock(Credential::KeyBundle(bundle), state.clone(), opts("device", clock.clone())).await;
    r.map(|_| ()).expect_err("the files of another vault");
    assert_eq!(mem.names(), before);
    mem.restore(content);
    let v = open_with(mem, "device", clock, state).await;
    assert_eq!(v.list(Id::ZERO).expect("list entries").len(), 2);
}

#[tokio::test]
async fn an_open_session_writes_the_marker_again() {
    for lose in LOSSES {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = create(mem.clone(), clock.clone()).await;
        lose(&mem);
        // Someone may be deleting the folder, file by file: not at once.
        clock.advance(11 * 60_000);
        assert!(v.sync().await.expect("sync vault").marker_missing);
        assert_eq!(read(&mem), None);
        v.write_file(Id::ZERO, "f", b"content", WriteOptions::default()).await.expect("write vault file");
        clock.advance(11 * 60_000);
        assert!(!v.sync().await.expect("sync vault").marker_missing);
        assert_eq!(read(&mem), Some(marker(&v)));
        // A check of the vault doesn't wait.
        lose(&mem);
        let r = v.verify(false).await.expect("verify vault");
        assert!(r.ok && !r.marker_missing, "{r:?}");
        assert_eq!(read(&mem), Some(marker(&v)));
    }
}

#[tokio::test]
async fn a_marker_is_only_written_where_the_vault_is() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let content = mem.snapshot();
    // Nothing is left of the vault.
    mem.restore([].into());
    for _ in 0..3 {
        clock.advance(days(1));
        let _ = v.sync().await;
        assert_eq!(mem.names(), [""; 0]);
    }
    // Another vault took its place.
    let w = create(mem.clone(), clock.clone()).await;
    for _ in 0..3 {
        clock.advance(days(1));
        v.sync().await.expect_err("this is not the vault");
        assert_eq!(read(&mem).expect("marker")["vault_id"], serde_json::json!(w.vault_id()));
    }
    mem.restore(content);
    clock.advance(days(1));
    v.sync().await.expect("the vault is back");
    // A newer version removed it, for another layout of the files.
    mem.tamper(MARKER_NAME, |m| *m = br#"{"format":"sealdrive-vault","layout":2,"vault_id":7}"#.to_vec());
    let newer = mem.snapshot()[MARKER_NAME].clone();
    for _ in 0..3 {
        clock.advance(days(1));
        let r = v.sync().await.expect("sync vault");
        assert!(r.needs_update && !r.marker_missing, "{r:?}");
        assert!(matches!(v.create_folder(Id::ZERO, "d").await, Err(Error::UpdateRequired)));
        assert_eq!(mem.snapshot()[MARKER_NAME], newer);
    }
}

/// Without this, the message was that the drive is not connected.
#[tokio::test]
async fn a_folder_without_its_marker_still_takes_changes() {
    let (dir, clock) = (tempfile::tempdir().expect("create temp directory"), clock());
    let v = create(Arc::new(LocalFsBackend::new(dir.path())), clock.clone()).await;
    std::fs::remove_file(dir.path().join(MARKER_NAME)).expect("remove test file");
    v.write_file(Id::ZERO, "f", b"content", WriteOptions::default()).await.expect("write vault file");
    let other = open(Arc::new(LocalFsBackend::new(dir.path())), "other", clock.clone()).await;
    assert_eq!(other.list(Id::ZERO).expect("list entries").len(), 1);
    assert!(dir.path().join(MARKER_NAME).exists());
    // An empty mount point is still refused.
    std::fs::rename(dir.path().join("keys"), dir.path().join("elsewhere")).expect("rename test folder");
    std::fs::remove_file(dir.path().join(MARKER_NAME)).expect("remove test file");
    v.write_file(Id::ZERO, "g", b"content", WriteOptions::default()).await.expect_err("the drive is not connected");
}

async fn open_copy(dir: &Path, storage: &Path, clock: &Arc<ManualClock>) -> Result<Vault> {
    let replica = ReplicaBackend::new(dir.join("copy"), Arc::new(LocalFsBackend::new(storage)))?;
    let local: Arc<dyn LocalStore> = Arc::new(DirLocalStore::new(dir.join("state"))?);
    let locked = LockedVault::open_replica(replica, T0).await?;
    locked.unlock(Credential::Password(PASSWORD.into()), local, opts("copy", clock.clone())).await
}

#[tokio::test]
async fn an_offline_copy_writes_the_marker_of_its_storage_again() {
    let (dir, clock) = (tempfile::tempdir().expect("create temp directory"), clock());
    let storage = dir.path().join("storage");
    let file = storage.join(MARKER_NAME);
    let v = create(Arc::new(LocalFsBackend::new(&storage)), clock.clone()).await;
    let copy = open_copy(dir.path(), &storage, &clock).await.expect("open the copy");
    copy.replicate().await.expect("synchronize");
    copy.create_folder(Id::ZERO, "offline").await.expect("create vault folder");
    for damaged in [false, true] {
        std::fs::remove_file(&file).expect("remove test file");
        if damaged {
            std::fs::write(&file, "").expect("write test file");
        }
        // Not at once, but the storage is still used.
        let r = copy.replicate().await.expect("synchronize");
        assert!(r.sync.marker_missing && r.status.pending_changes == 0, "{r:?}");
        clock.advance(11 * 60_000);
        assert!(!copy.replicate().await.expect("synchronize").sync.marker_missing);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).expect("read test file")).expect("marker"), marker(&v));
    }
    // At once when the copy is opened.
    std::fs::remove_file(&file).expect("remove test file");
    std::fs::remove_file(dir.path().join("copy/objects").join(MARKER_NAME)).expect("remove test file");
    drop(copy);
    let copy = open_copy(dir.path(), &storage, &clock).await.expect("open the copy");
    assert!(!copy.replicate().await.expect("synchronize").sync.marker_missing);
    assert!(file.exists());
    // An empty mount point isn't the vault.
    std::fs::rename(&storage, dir.path().join("elsewhere")).expect("rename test folder");
    std::fs::create_dir(&storage).expect("create test folder");
    for _ in 0..3 {
        clock.advance(days(1));
        copy.replicate().await.expect_err("the vault is not there");
        assert_eq!(std::fs::read_dir(&storage).expect("list test folder").count(), 0);
    }
}

#[tokio::test]
async fn a_new_vault_never_covers_one_without_marker() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    mem.remove(MARKER_NAME);
    let r = Vault::create(mem.clone(), MemoryLocalStore::new(), opts("other", clock.clone()), create_opts()).await;
    let message = r.map(|_| ()).expect_err("the files of a vault are there").to_string();
    assert!(message.contains("open it with its password"), "{message}");
    drop(v);
}
