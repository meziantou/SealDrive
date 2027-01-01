//! A text that could not be saved before its vault was locked stays on the device, encrypted, until it is in the vault.

#![expect(clippy::expect_used, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::Arc;

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::storage::{DynBackend, FaultBackend, MemoryBackend};
use sealdrive_core::{Credential, Error, Id, LockedVault, OnConflict, Result, SlotSpec, UploadedVersion, Vault, WriteOptions};

const TEXT: &[u8] = b"changed before the lid was closed";

struct World {
    mem: Arc<MemoryBackend>,
    clock: Arc<ManualClock>,
    /// The local state of the device that keeps drafts.
    state: Arc<MemoryLocalStore>,
    other: Vault,
    file: UploadedVersion,
}

impl World {
    async fn unlock(&self) -> Vault {
        open_with(self.mem.clone(), "Mac", self.clock.clone(), self.state.clone()).await
    }
}

/// A vault with the file `/Docs/notes.txt`.
async fn world() -> (World, Vault) {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let other = create(mem.clone(), clock.clone()).await;
    let docs = other.create_folder(Id::ZERO, "Docs").await.expect("create vault folder");
    let node = other.write_file(docs, "notes.txt", b"original", WriteOptions::default()).await.expect("write vault file");
    let version = current(&other, node);
    let w = World { mem, clock, state: MemoryLocalStore::new(), other, file: UploadedVersion { node, version } };
    let v = w.unlock().await;
    (w, v)
}

fn current(v: &Vault, node: Id) -> Id {
    v.stat(node).expect("find vault file").version.expect("current version")
}

async fn write(v: &Vault, file: UploadedVersion, content: &[u8]) -> Result<UploadedVersion> {
    let mut up = v.begin_version_upload(file.node, WriteOptions { on_conflict: OnConflict::NewVersion, mtime: None, based_on: Some(file.version) })?;
    up.write(content).await?;
    Ok(up.finish_with_version().await?.expect("a new version"))
}

async fn contents(v: &Vault, node: Id) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for version in v.versions(node).expect("list versions") {
        out.push(v.read_file(node, Some(version.id)).await.expect("read vault file"));
    }
    out
}

/// What an app does when it locks a vault with an edited text that can't be saved.
async fn lock_with(v: Vault, file: UploadedVersion) -> Id {
    v.keep_draft(file.node, "notes.txt", Some(file.version), TEXT, None).await.expect("keep the text")
}

#[tokio::test]
async fn a_text_that_was_not_saved_is_kept_encrypted_and_saved_later() {
    let (w, v) = world().await;
    drop(v);
    // The storage is lost after one more change.
    let v = open_with(Arc::new(FaultBackend::new(w.mem.clone(), Some(1), true)), "Mac", w.clock.clone(), w.state.clone()).await;
    v.create_folder(Id::ZERO, "Last").await.expect("create vault folder");
    write(&v, w.file, TEXT).await.expect_err("the storage can't be reached");
    let id = lock_with(v, w.file).await;

    for key in w.state.list("").await.expect("list local state") {
        let bytes = w.state.get(&key).await.expect("read local state").expect("local state");
        for text in [TEXT, b"notes.txt"] {
            assert!(!bytes.windows(text.len()).any(|b| b == text), "{key} has the text or its name");
        }
    }

    let v = w.unlock().await;
    assert_eq!(v.read_file(w.file.node, None).await.expect("read vault file"), b"original");
    let drafts = v.drafts().await.expect("list drafts");
    assert_eq!(drafts.iter().map(|d| (d.id, d.name.as_deref())).collect::<Vec<_>>(), [(id, Some("notes.txt"))]);
    let saved = v.publish_draft(id).await.expect("save the draft");
    assert_eq!((saved.node, saved.new_file, saved.name.as_str()), (w.file.node, false, "notes.txt"));
    assert_eq!(v.drafts().await.expect("list drafts"), []);
    w.other.sync().await.expect("sync vault");
    assert_eq!(contents(&w.other, w.file.node).await, [TEXT, b"original"]);
    assert!(w.other.versions(w.file.node).expect("list versions").iter().all(|v| !v.conflict));
}

#[tokio::test]
async fn a_change_made_meanwhile_on_another_device_is_kept_too() {
    let (w, v) = world().await;
    let id = lock_with(v, w.file).await;
    write(&w.other, w.file, b"from another device").await.expect("write vault file");
    // The version that was edited may not even exist any more.
    w.other.delete_version(w.file.node, w.file.version).await.expect("delete a version");
    let v = w.unlock().await;
    v.publish_draft(id).await.expect("save the draft");
    let versions = v.versions(w.file.node).expect("list versions");
    assert_eq!(versions.iter().filter(|v| v.conflict || v.current).count(), 2, "{versions:?}");
    assert_eq!(contents(&v, w.file.node).await, [TEXT, b"from another device"]);
}

/// The app can end between the save and the end of the draft, and an interrupted save is finished at the next unlock.
#[tokio::test]
async fn a_text_that_was_saved_after_all_is_not_saved_twice() {
    let (w, v) = world().await;
    let saved = write(&v, w.file, TEXT).await.expect("write vault file");
    let id = lock_with(v, w.file).await;
    // Edited again since: the current version is not the one of the draft.
    w.other.sync().await.expect("sync vault");
    write(&w.other, saved, b"later").await.expect("write vault file");
    let v = w.unlock().await;
    assert_eq!(v.publish_draft(id).await.expect("find the draft in the vault").version, saved.version);
    assert_eq!(v.drafts().await.expect("list drafts"), []);
    assert_eq!(contents(&v, w.file.node).await, [b"later", TEXT, b"original"]);

    // The same text, but it comes from another change: a version of its own.
    let id = v.keep_draft(w.file.node, "notes.txt", Some(current(&v, w.file.node)), TEXT, None).await.expect("keep the text");
    v.publish_draft(id).await.expect("save the draft");
    assert_eq!(contents(&v, w.file.node).await, [TEXT, b"later", TEXT, b"original"]);
}

#[tokio::test]
async fn the_text_of_a_deleted_file_is_saved_as_a_new_one() {
    let (w, v) = world().await;
    let docs = v.stat(w.file.node).expect("find vault file").parent;
    let drafts = [lock_with(v.clone(), w.file).await, lock_with(v.clone(), w.file).await, lock_with(v, w.file).await];
    // In the recycle bin, then deleted for good, then with its folder.
    w.other.trash(&[w.file.node]).await.expect("move to the recycle bin");
    let v = w.unlock().await;
    let first = v.publish_draft(drafts[0]).await.expect("save the draft");
    w.other.purge(&[w.file.node]).await.expect("delete for good");
    v.sync().await.expect("sync vault");
    let second = v.publish_draft(drafts[1]).await.expect("save the draft");
    w.other.sync().await.expect("sync vault");
    w.other.trash(&[docs]).await.expect("move to the recycle bin");
    w.other.purge(&[docs]).await.expect("delete for good");
    v.sync().await.expect("sync vault");
    let third = v.publish_draft(drafts[2]).await.expect("save the draft");
    assert_eq!((first.name.as_str(), second.name.as_str(), third.name.as_str()), ("notes.txt", "notes (1).txt", "notes.txt"));
    assert!([&first, &second, &third].iter().all(|d| d.new_file && d.node != w.file.node));
    assert_eq!(v.stat(third.node).expect("find vault file").parent, Id::ZERO);
    assert_eq!(v.read_file(third.node, None).await.expect("read vault file"), TEXT);
}

/// The two states in which a vault can't be changed any more, although the app has a text to save.
#[tokio::test]
async fn a_text_is_kept_when_the_vault_can_no_longer_be_changed() {
    // The master key was changed on another device.
    let (w, v) = world().await;
    let password = || "the new password".to_string();
    let slots = vec![SlotSpec::Password { password: password(), argon: Argon2Params::TEST_ONLY }];
    w.other.rotate_master_key(slots).await.expect("change the master key");
    assert!(v.sync().await.expect("sync vault").needs_reunlock);
    assert!(matches!(write(&v, w.file, TEXT).await, Err(Error::UnknownKeyEpoch)));
    let id = lock_with(v, w.file).await;
    let backend: DynBackend = w.mem.clone();
    let locked = LockedVault::open(backend).await.expect("open vault");
    let v = locked.unlock(Credential::Password(password()), w.state.clone(), opts("Mac", w.clock.clone())).await.expect("unlock vault");
    v.publish_draft(id).await.expect("save the draft");
    assert_eq!(contents(&v, w.file.node).await, [TEXT, b"original"]);

    // A newer version of the app has changed the vault.
    let (w, v) = world().await;
    let before = w.mem.names();
    w.other.create_folder(Id::ZERO, "newer").await.expect("create vault folder");
    for log in w.mem.names().iter().filter(|n| !before.contains(n)) {
        w.mem.tamper(log, |b| b[4] = 2); // the version of the format
    }
    assert!(v.sync().await.expect("sync vault").needs_update);
    let id = lock_with(v, w.file).await;
    let v = w.unlock().await;
    assert!(matches!(v.publish_draft(id).await, Err(Error::UpdateRequired)));
    assert_eq!(v.drafts().await.expect("list drafts").len(), 1, "kept until the app is updated");
    assert_eq!(contents(&v, w.file.node).await, [b"original"]);
}

#[tokio::test]
async fn a_draft_that_cannot_be_read_is_told_and_kept() {
    let (w, v) = world().await;
    let good = lock_with(v.clone(), w.file).await;
    w.clock.advance(1);
    let bad = lock_with(v.clone(), w.file).await;
    let key = |id: Id| format!("vault/{}/draft/{id}", v.vault_id());
    let mut bytes = w.state.get(&key(bad)).await.expect("read local state").expect("draft");
    bytes[60] ^= 1;
    w.state.put(&key(bad), bytes).await.expect("damage the draft");
    // A draft doesn't pass for another one.
    let other = Id::random();
    let copy = w.state.get(&key(good)).await.expect("read local state").expect("draft");
    w.state.put(&key(other), copy).await.expect("copy the draft");
    let drafts = v.drafts().await.expect("list drafts");
    assert_eq!(drafts.iter().filter(|d| d.name.is_none()).count(), 2);
    assert_eq!(drafts.last().map(|d| d.id), Some(good));
    for id in [bad, other] {
        assert!(matches!(v.publish_draft(id).await, Err(Error::Integrity(_))));
    }
    v.publish_draft(good).await.expect("save the draft");
    assert_eq!(v.drafts().await.expect("list drafts").len(), 2);
    v.delete_draft(bad).await.expect("forget the draft");
    v.delete_draft(other).await.expect("forget the draft");
    assert_eq!(v.drafts().await.expect("list drafts"), []);
    assert!(matches!(v.publish_draft(good).await, Err(Error::NotFound(_))));
}

/// An editor keeps what is typed every few seconds. There is one draft, with the last text.
#[tokio::test]
async fn a_draft_is_replaced_by_the_next_one() {
    let (w, v) = world().await;
    let mut draft = None;
    for text in [&b"a"[..], b"a longer text", TEXT] {
        let id = v.keep_draft(w.file.node, "notes.txt", Some(w.file.version), text, draft).await.expect("keep the text");
        assert_eq!(*draft.get_or_insert(id), id);
        assert_eq!(v.drafts().await.expect("list drafts").len(), 1);
    }
    // The app ends without locking the vault.
    drop(v);
    let v = w.unlock().await;
    v.publish_draft(draft.expect("a draft")).await.expect("save the draft");
    assert_eq!(contents(&v, w.file.node).await, [TEXT, b"original"]);
}

/// Finder can have a new file that could not be uploaded.
#[tokio::test]
async fn a_draft_can_be_a_new_file_in_a_folder() {
    let (w, v) = world().await;
    let folder = v.create_folder(Id::ZERO, "New").await.expect("create folder");
    for parent in [folder, Id::ZERO] {
        let id = v.keep_draft(parent, "new.txt", None, TEXT, None).await.expect("keep the file");
        let saved = v.publish_draft(id).await.expect("save the draft");
        assert!(saved.new_file && saved.name == "new.txt" && saved.node != parent);
        assert_eq!(contents(&v, saved.node).await, [TEXT]);
        assert!(v.list(parent).expect("list folder").iter().any(|n| n.id == saved.node));
    }
    assert_eq!(contents(&v, w.file.node).await, [b"original"]);
}

/// The storage is lost while the file is saved: the next unlock finishes the save, and the draft is then found in the vault.
#[tokio::test]
async fn a_new_file_that_was_saved_after_all_is_not_saved_twice() {
    let (w, v) = world().await;
    let docs = v.stat(w.file.node).expect("find vault file").parent;
    let new = v.keep_draft(docs, "new.txt", None, TEXT, None).await.expect("keep the file");
    let edited = b"the text of a deleted file";
    let deleted = v.keep_draft(w.file.node, "notes.txt", Some(w.file.version), edited, None).await.expect("keep the text");
    drop(v);
    w.other.trash(&[w.file.node]).await.expect("move to the recycle bin");
    for (draft, name, text) in [(new, "new.txt", TEXT), (deleted, "notes.txt", edited)] {
        // The pack is stored, not the log.
        let v = open_with(Arc::new(FaultBackend::new(w.mem.clone(), Some(1), true)), "Mac", w.clock.clone(), w.state.clone()).await;
        let lost = v.publish_draft(draft).await.expect_err("the storage can't be reached");
        assert!(lost.is_outcome_unknown(), "{lost:?}");
        drop(v);
        let v = w.unlock().await;
        let saved = v.publish_draft(draft).await.expect("find the draft in the vault");
        assert!(saved.new_file && saved.name == name, "{saved:?}");
        let files = v.list(docs).expect("list folder");
        let prefix = name.trim_end_matches(".txt");
        assert_eq!(files.iter().filter(|n| n.name.starts_with(prefix)).map(|n| n.id).collect::<Vec<_>>(), [saved.node], "{files:?}");
        assert_eq!(contents(&v, saved.node).await, [text]);

        // The same draft, with another text since: nothing is lost.
        let again = v.keep_draft(docs, name, None, b"edited again", Some(draft)).await.expect("keep the file");
        let second = v.publish_draft(again).await.expect("save the draft");
        assert_ne!(second.node, saved.node);
        assert_eq!(contents(&v, second.node).await, [b"edited again"]);
        assert_eq!(contents(&v, saved.node).await, [text]);
    }
}
