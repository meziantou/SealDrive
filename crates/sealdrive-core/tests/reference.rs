//! Vaults kept in `tests/vaults/` as they were written: the code must open, change and migrate them, and go on with what a
//! device had left (spec 13 §6). They are never changed nor made again: if a test fails, the code is wrong. See
//! `tests/vaults/README.md`.
#![expect(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::{FailingBackend, data, days, find, hash};
use sealdrive_core::chunker::ChunkParams;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::engine::{MaintenanceOptions, RestoreTarget, SlotSpec};
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::{Attrs, SettingValue};
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError};
use sealdrive_core::{CreateOptions, Credential, Id, LockedVault, OnConflict, Vault, VaultOptions, WriteOptions};

const PASSWORD: &str = "reference password é";
const CREDENTIAL: &[u8] = b"reference passkey";
const PRF_SALT: [u8; 32] = [0x5a; 32];
const PRF: [u8; 32] = [0xa5; 32];
/// Of the save that the device `Mac` could not finish, and of the text that it kept.
const INTERRUPTED: &[u8] = b"saved while the storage went away\n";
const DRAFT: &[u8] = b"typed before the lock\n";

fn vaults() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vaults")
}

/// Every file below `root`, by its path with `/`.
fn read_all(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut folders = vec![(root.to_path_buf(), String::new())];
    while let Some((folder, prefix)) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("list the reference vault") {
            let path = entry.expect("list the reference vault").path();
            let name = format!("{prefix}{}", path.file_name().and_then(|n| n.to_str()).expect("file name"));
            if path.is_dir() {
                folders.push((path, format!("{name}/")));
            } else {
                out.insert(name, std::fs::read(&path).expect("read the reference vault"));
            }
        }
    }
    out
}

/// A copy of one reference vault, to open and change.
struct Reference {
    storage: Arc<MemoryBackend>,
    /// What the device `Mac` had on its disk.
    device: Arc<MemoryLocalStore>,
    content: String,
    recovery: String,
    clock: Arc<ManualClock>,
}

impl Reference {
    async fn load(dir: &Path) -> Self {
        let text = |name: &str| std::fs::read_to_string(dir.join(name)).expect("read the description of the reference vault");
        let storage = MemoryBackend::new();
        for (name, bytes) in read_all(&dir.join("vault")) {
            storage.put(&name, bytes).await.expect("copy the vault");
        }
        let device = MemoryLocalStore::new();
        for (name, bytes) in read_all(&dir.join("device")) {
            device.put(&name.replace('~', "/"), bytes).await.expect("copy the device's state");
        }
        let time = text("time.txt").trim().parse().expect("time of the reference vault");
        Self { storage, device, content: text("content.txt"), recovery: text("recovery.txt").trim().into(), clock: ManualClock::new(time) }
    }

    async fn open(&self, credential: Credential, device: Arc<MemoryLocalStore>, name: &str) -> Vault {
        let locked = LockedVault::open(self.storage.clone()).await.expect("open the reference vault");
        locked.unlock(credential, device, options(name, &self.clock)).await.expect("unlock the reference vault")
    }

    async fn open_new(&self) -> Vault {
        self.open(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), "Reader").await
    }
}

/// As an application opens it, except that files are cut in small parts, to have a chunk list in a small vault.
fn options(name: &str, clock: &Arc<ManualClock>) -> VaultOptions {
    let mut options = VaultOptions::new(name, clock.clone());
    options.chunk_params = ChunkParams { min: 64, avg: 256, max: 1024 };
    options
}

/// Everything that a user can see of a vault, with the content of every version.
async fn describe(v: &Vault) -> String {
    let mut lines = Vec::new();
    let mut folders = vec![(Id::ZERO, String::new())];
    while let Some((id, prefix)) = folders.pop() {
        for n in v.list(id).expect("list a folder") {
            let path = format!("{prefix}/{}", n.name);
            lines.push(format!("{} {path} size={} flags={}", n.kind, n.size, n.flags));
            if n.kind == "folder" {
                folders.push((n.id, path));
                continue;
            }
            for version in v.versions(n.id).expect("list the versions") {
                let content = v.read_file(n.id, Some(version.id)).await.unwrap_or_else(|e| panic!("{path}: {e}"));
                lines.push(format!(
                    "version {path} {} mtime={} device={} current={} content={}",
                    version.id,
                    version.mtime,
                    version.device_name,
                    version.current,
                    hash(&content)
                ));
            }
        }
    }
    lines.extend(v.list_trash().iter().map(|t| format!("trash {} from {}", t.name, t.original_path)));
    lines.extend(v.version_conflicts().iter().map(|(n, path)| format!("conflict {path} {}", n.id)));
    // Not the others: they have the default values of the version that reads.
    lines.extend(v.setting("compression.level").map(|value| format!("setting compression.level {value:?}")));
    lines.sort();
    let mut out = format!("name {}\n", v.display_name());
    for line in lines {
        writeln!(out, "{line}").expect("write to a string");
    }
    out
}

async fn assert_healthy(v: &Vault) {
    let report = v.verify(true).await.expect("check the vault");
    assert!(report.ok, "{report:?}");
}

/// Runs `check` on a copy of each vault.
async fn with_each<F: Future<Output = ()> + Send>(check: impl Fn(Reference) -> F + Send + Sync) {
    let mut count = 0;
    for entry in std::fs::read_dir(vaults()).expect("list the reference vaults") {
        let path = entry.expect("list the reference vaults").path();
        if path.is_dir() {
            check(Reference::load(&path).await).await;
            count += 1;
        }
    }
    assert!(count > 0, "no reference vault");
}

#[tokio::test]
async fn every_unlock_method_opens_an_existing_vault_and_everything_is_readable() {
    with_each(|r| async move {
        let methods = [
            Credential::Password(PASSWORD.into()),
            Credential::Recovery(r.recovery.clone()),
            Credential::Passkey { credential_id: CREDENTIAL.to_vec(), prf_output: PRF.to_vec() },
        ];
        let before = r.storage.snapshot();
        for method in methods {
            let v = r.open(method, MemoryLocalStore::new(), "Reader").await;
            assert_eq!(describe(&v).await, r.content);
            assert_healthy(&v).await;
        }
        assert_eq!(r.storage.snapshot(), before, "reading changes nothing");
    })
    .await;
}

#[tokio::test]
async fn an_existing_vault_can_be_changed_cleaned_up_and_migrated() {
    with_each(|r| async move {
        let v = r.open_new().await;
        let new = v.write_file(Id::ZERO, "zz new.bin", &data(99, 5000), WriteOptions::default()).await.expect("add a file");
        assert!(v.maintenance(MaintenanceOptions::default()).await.expect("clean up").error().is_none());
        assert!(v.migrate().await.expect("migrate").error().is_none());
        // Long enough for the old objects to be deleted, but not for the recycle bin.
        for _ in 0..4 {
            r.clock.advance(days(5));
            assert!(v.maintenance(MaintenanceOptions::default()).await.expect("clean up").error().is_none());
        }
        assert_eq!(v.migration_remaining(), 0, "nothing uses the old key any more");
        assert_healthy(&v).await;
        for v in [v, r.open_new().await] {
            assert_eq!(v.read_file(new, None).await.expect("read the new file"), data(99, 5000));
            let content = describe(&v).await;
            let old: String = content.lines().filter(|l| !l.contains("/zz new.bin")).fold(String::new(), |s, l| s + l + "\n");
            assert_eq!(old, r.content);
        }
    })
    .await;
}

/// The application is updated while a save is interrupted and a text waits for the next unlock.
#[tokio::test]
async fn a_device_goes_on_after_an_update() {
    with_each(|r| async move {
        let v = r.open(Credential::Password(PASSWORD.into()), r.device.clone(), "Mac").await;
        assert_eq!(v.sync().await.expect("synchronize").recovery_error, None);
        assert_eq!(v.recovery_pending(), 0);
        let saved = v.resolve_path("/interrupted.txt").expect("the interrupted save is finished");
        assert_eq!(v.read_file(saved, None).await.expect("read it"), INTERRUPTED);
        let written = v.resolve_path("/empty").and_then(|id| v.versions(id)).expect("a file that this device wrote");
        assert_eq!(written[0].device, v.device_id(), "the same device");
        let drafts = v.drafts().await.expect("list the texts to save");
        let [draft] = &drafts[..] else { panic!("one text to save") };
        let published = v.publish_draft(draft.id).await.expect("save the text");
        assert_eq!(v.read_file(published.node, None).await.expect("read it"), DRAFT);
        assert!(!v.rollback_suspected());
        assert_healthy(&v).await;
    })
    .await;
}

/// Makes the reference vault of this version, in the folder named by `SEALDRIVE_REFERENCE`. See `tests/vaults/README.md`.
#[tokio::test]
#[ignore = "makes a new reference vault"]
async fn make_a_reference_vault() {
    let dir = PathBuf::from(std::env::var_os("SEALDRIVE_REFERENCE").expect("SEALDRIVE_REFERENCE: the folder to create"));
    assert!(!dir.exists(), "this folder exists: never replace a reference vault, make the new one in a new folder (tests/vaults/README.md)");
    let clock = ManualClock::new(common::T0);
    let (storage, failing) = FailingBackend::new();
    let mac_state = MemoryLocalStore::new();
    let password = || SlotSpec::Password { password: PASSWORD.into(), argon: Argon2Params::DEFAULT };
    let passkey = || SlotSpec::Passkey { rp_id: "example.org".into(), credential_id: CREDENTIAL.to_vec(), prf_salt: PRF_SALT, prf_output: PRF.to_vec() };
    let version = || WriteOptions { on_conflict: OnConflict::NewVersion, mtime: Some(1_700_000_000_123), based_on: None };

    let mut create = CreateOptions::new("Référence", PASSWORD);
    create.public_label = Some("Reference vault".into());
    let backend: DynBackend = failing.clone();
    let mac = Vault::create(backend, mac_state.clone(), options("Mac", &clock), create).await.expect("create").vault;
    let folder = mac.create_folder(Id::ZERO, "Documents").await.expect("folder");
    let nested = mac.mkdir_p("/Documents/日本語/deep").await.expect("folders");
    let notes = mac.write_file(folder, "notes.txt", &"The same line, again.\n".repeat(200).into_bytes(), version()).await.expect("compressible file");
    mac.write_file(nested, "random.bin", &data(1, 40_000), version()).await.expect("file with a chunk list");
    mac.write_file(Id::ZERO, "empty", b"", version()).await.expect("empty file");
    let edited = mac.write_file(Id::ZERO, "edited.txt", b"first\n", version()).await.expect("file");
    for text in ["second\n", "third\n"] {
        clock.advance(1000);
        mac.write_file(Id::ZERO, "edited.txt", text.as_bytes(), version()).await.expect("version");
    }
    let second = mac.versions(edited).expect("versions")[1].id;
    mac.delete_version(edited, second).await.expect("delete a version");
    mac.set_attrs(notes, Attrs { mtime: Some(-86_400_000), btime: Some(0), mode: Some(0o600) }).await.expect("attributes");
    mac.set_setting("compression.level", SettingValue::U64(9)).await.expect("setting");
    let gone = mac.write_file(Id::ZERO, "gone.bin", &data(2, 9000), version()).await.expect("file");
    mac.trash(&[gone]).await.expect("trash");
    mac.purge(&[gone]).await.expect("purge");
    for (name, back) in [("binned.txt", false), ("restored.txt", true)] {
        let id = mac.write_file(folder, name, name.as_bytes(), version()).await.expect("file");
        mac.trash(&[id]).await.expect("trash");
        if back {
            mac.restore(id, RestoreTarget::Original).await.expect("restore");
        }
    }
    mac.checkpoint(true).await.expect("checkpoint");

    // Two devices change the same things without seeing each other.
    let locked = LockedVault::open(storage.clone()).await.expect("open");
    let pc = locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), options("PC", &clock)).await.expect("unlock");
    let both = mac.write_file(Id::ZERO, "both.txt", b"base\n", version()).await.expect("file");
    let settled = mac.write_file(Id::ZERO, "settled.txt", b"base\n", version()).await.expect("file");
    pc.sync().await.expect("sync");
    for name in ["both.txt", "settled.txt", "same name.txt"] {
        clock.advance(1000);
        mac.write_file(Id::ZERO, name, b"from the Mac\n", version()).await.expect("version");
        clock.advance(1000);
        pc.write_file(Id::ZERO, name, b"from the PC\n", version()).await.expect("version");
    }
    mac.sync().await.expect("sync");
    let keep = mac.versions(settled).expect("versions").iter().find(|v| v.current).expect("current version").id;
    mac.resolve_conflict(settled, keep).await.expect("settle a conflict");
    mac.rename(find(&mac.list(folder).expect("list"), "restored.txt").id, "renamed.txt").await.expect("rename");

    // The content that nothing uses is found, then left for the next cleanups.
    clock.advance(days(8));
    mac.maintenance(MaintenanceOptions { compact: false, ..MaintenanceOptions::default() }).await.expect("clean up");

    // A second key: what exists keeps the first one, until it is migrated.
    let rotation = mac.rotate_master_key(vec![password(), SlotSpec::Recovery, passkey()]).await.expect("replace the key");
    assert!(rotation.problem.is_none());
    let recovery = rotation.slots.iter().find_map(|(_, phrase)| phrase.clone()).expect("recovery words");
    mac.write_file(folder, "after the new key.txt", b"second key\n", version()).await.expect("file");
    assert_healthy(&mac).await;
    let content = describe(&mac).await;
    assert!(content.contains("conflict /both.txt") && !mac.version_conflicts().iter().any(|(n, _)| n.id == settled), "{content}");
    assert!(mac.migration_remaining() > 0);

    mac.keep_draft(both, "both.txt", None, DRAFT, None).await.expect("keep a text");
    failing.fail(|operation, name| (operation == "put" && name.starts_with("logs/")).then(|| StorageError::Unavailable("test".into())));
    mac.write_file(Id::ZERO, "interrupted.txt", INTERRUPTED, version()).await.expect_err("interrupted save");

    let write = |path: PathBuf, bytes: &[u8]| {
        std::fs::create_dir_all(path.parent().expect("parent folder")).expect("create a folder");
        std::fs::write(path, bytes).expect("write the reference vault");
    };
    for (name, bytes) in storage.snapshot() {
        write(dir.join("vault").join(name), &bytes);
    }
    for key in mac_state.list("").await.expect("list the device's state") {
        let bytes = mac_state.get(&key).await.expect("read the device's state").expect("read the device's state");
        write(dir.join("device").join(key.replace('/', "~")), &bytes);
    }
    write(dir.join("content.txt"), content.as_bytes());
    write(dir.join("recovery.txt"), format!("{}\n", *recovery).as_bytes());
    write(dir.join("time.txt"), format!("{}\n", mac.now_ms()).as_bytes());
}
