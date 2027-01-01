//! A vault that a newer version of `SealDrive` has changed. This version must not delete what it can't read, nor write over
//! it: it only reads, and says why (spec 02 §8).

#![expect(clippy::expect_used, clippy::indexing_slicing, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::Arc;

use common::*;
use sealdrive_core::clock::{Clock, ManualClock, hlc_from_ms};
use sealdrive_core::crypto::{Argon2Params, VaultKeys};
use sealdrive_core::format::envelope::{OBJ_CHECKPOINT, OBJ_LOG, P_CHECKPOINT, P_LOG, open_single, seal_single};
use sealdrive_core::format::objects::{Checkpoint, IndexPage, Kv, LogSegment, PageRef};
use sealdrive_core::format::pack::{BLOB_INDEX_PAGE, PackBuilder, parse_pack};
use sealdrive_core::format::{MARKER_NAME, id_from_name, log_name, pack_name};
use sealdrive_core::localstore::{DirLocalStore, LocalStore, MemoryLocalStore};
use sealdrive_core::state::{Op, SettingRecord, SettingValue, Ts};
use sealdrive_core::storage::{Backend, FaultBackend, MemoryBackend, ReplicaBackend};
use sealdrive_core::{Credential, Error, Id, LockedVault, MaintenanceOptions, OnConflict, Result, SlotSpec, SyncReport, Vault, WriteOptions};

struct World {
    mem: Arc<MemoryBackend>,
    clock: Arc<ManualClock>,
    keys: VaultKeys,
    /// The session under test.
    a: Vault,
    a_state: Arc<MemoryLocalStore>,
    /// Another device: `newer_change` turns what it writes into what a newer version would.
    b: Vault,
}

async fn world() -> World {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let b = create(mem.clone(), clock.clone()).await;
    let a_state = MemoryLocalStore::new();
    let a = open_with(mem.clone(), "a", clock.clone(), a_state.clone()).await;
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let (keys, _) = locked.unlock_keys(&Credential::Password(PASSWORD.into()), true).expect("unwrap the keys");
    World { mem, clock, keys, a, a_state, b }
}

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

const fn update_required<T>(r: &Result<T>) -> bool {
    matches!(r, Err(Error::UpdateRequired))
}

const fn needs_update(r: &SyncReport) -> bool {
    r.needs_update
}

/// The names of the objects that `f` adds.
async fn added<T>(mem: &MemoryBackend, f: impl Future<Output = Result<T>>) -> Vec<String> {
    let before = mem.names();
    f.await.expect("write to the vault");
    mem.names().into_iter().filter(|n| !before.contains(n)).collect()
}

fn one(names: &[String], prefix: &str) -> String {
    names.iter().find(|n| n.starts_with(prefix)).expect("a new object").clone()
}

/// Changes a log or a checkpoint like a device that has the keys.
fn rewrite<T: for<'b> minicbor::Decode<'b, ()>>(w: &World, name: &str, edit: impl FnOnce(T) -> Vec<u8>) {
    let (kind, purpose) = if name.starts_with("logs/") { (OBJ_LOG, P_LOG) } else { (OBJ_CHECKPOINT, P_CHECKPOINT) };
    let id = id_from_name(name).expect("object name");
    let cbor = open_single(&w.keys, kind, purpose, &id, &w.mem.snapshot()[name]).expect("open object");
    let sealed = seal_single(&w.keys, kind, purpose, &id, &edit(minicbor::decode(&cbor).expect("decode object")));
    w.mem.tamper(name, |bytes| *bytes = sealed);
}

fn encode(value: &impl minicbor::Encode<()>) -> Vec<u8> {
    minicbor::to_vec(value).expect("encode object")
}

/// An operation that this version doesn't know.
fn unknown_operation(mut log: LogSegment) -> Vec<u8> {
    let ts = Ts { hlc: log.hlc, device: log.device };
    log.ops.push(Op::ClearOrphan { object: Id::random(), ts });
    let mut cbor = encode(&log);
    let at = cbor.windows(3).rposition(|w| w == [0x83, 18, 0x50]).expect("operation 18, with two fields and an ID first");
    cbor[at..][1] = 23; // still one byte
    cbor
}

/// Adds a record to the index of a checkpoint.
async fn add_record(w: &World, name: &str, record: Kv) {
    let mut root = None;
    rewrite(w, name, |cp: Checkpoint| {
        root = Some(cp.root);
        encode(&cp)
    });
    let root = root.expect("root page");
    let (_, _, blobs) = parse_pack(&w.keys, &root.pack, &w.mem.snapshot()[&pack_name(&root.pack)]).expect("open the index");
    let mut page: IndexPage = minicbor::decode(&blobs[root.blob_index as usize].1).expect("decode the index");
    page.leaf.as_mut().expect("a small index has one page").push(record);
    let mut pack = PackBuilder::new(&w.keys);
    let loc = pack.add_blob(BLOB_INDEX_PAGE, &page.page_id.0, &encode(&page), None);
    let (id, bytes) = pack.finish(T0, w.b.device_id());
    w.mem.put(&pack_name(&id), bytes).await.expect("store the index");
    let root = PageRef { pack: id, offset: loc.offset, ct_len: loc.ct_len, blob_index: loc.index, page_id: page.page_id };
    rewrite(w, name, |cp: Checkpoint| encode(&Checkpoint { root, ..cp }));
}

const CHANGES: [&str; 6] = ["operation", "log schema", "checkpoint schema", "record", "envelope version", "cipher suite"];

/// Something that only a newer version can read. Returns the name of the object.
async fn newer_change(w: &World, what: &str) -> String {
    w.b.sync().await.expect("sync vault");
    let checkpoint = what == "checkpoint schema" || what == "record";
    let name = if checkpoint {
        one(&added(&w.mem, w.b.checkpoint(true)).await, "checkpoints/")
    } else {
        one(&added(&w.mem, w.b.create_folder(Id::ZERO, "newer")).await, "logs/")
    };
    match what {
        "operation" => rewrite(w, &name, unknown_operation),
        "log schema" => rewrite(w, &name, |log: LogSegment| encode(&LogSegment { schema: 2, ..log })),
        "checkpoint schema" => rewrite(w, &name, |cp: Checkpoint| encode(&Checkpoint { schema: 2, ..cp })),
        "record" => add_record(w, &name, Kv { key: [b"Z", &[1; 16][..]].concat(), value: vec![0xa0] }).await,
        "envelope version" => w.mem.tamper(&name, |b| b[4] = 2),
        _ => w.mem.tamper(&name, |b| b[6] = 2),
    }
    name
}

/// Everything that writes to the storage or deletes from it.
async fn assert_read_only(mem: &MemoryBackend, v: &Vault, what: &str) {
    let password = || SlotSpec::Password { password: "another password".into(), argon: Argon2Params::TEST_ONLY };
    let before = mem.names();
    let results = [
        v.write_file(Id::ZERO, "x", b"x", nv()).await.map(drop),
        v.create_folder(Id::ZERO, "x").await.map(drop),
        v.set_setting("trash.retention_days", SettingValue::U64(1)).await,
        v.set_public_label(Some("x")).await,
        v.checkpoint(true).await.map(drop),
        v.maintenance(MaintenanceOptions::default()).await.map(drop),
        v.migrate().await.map(drop),
        v.add_key_slot(password(), None).await.map(drop),
        v.rotate_master_key(vec![password()]).await.map(drop),
    ];
    for (i, r) in results.iter().enumerate() {
        assert!(update_required(r), "{what}: {i}: {r:?}");
    }
    let _ = v.automatic_maintenance(true).await;
    assert_eq!(mem.names(), before, "{what}");
}

#[tokio::test]
async fn data_of_a_newer_version_is_never_deleted() {
    let w = world().await;
    let known = w.a.write_file(Id::ZERO, "known", b"content", nv()).await.expect("write vault file");
    w.b.sync().await.expect("sync vault");
    let names = added(&w.mem, w.b.write_file(Id::ZERO, "from a newer version", &data(1, 400_000), nv())).await;
    rewrite(&w, &one(&names, "logs/"), unknown_operation);
    for day in 1..=45 {
        w.clock.advance(days(1));
        let r = w.a.sync().await.expect("sync vault");
        let _ = w.a.write_file(Id::ZERO, "diary", format!("{day}").as_bytes(), nv()).await;
        let maintained = w.a.maintenance(MaintenanceOptions::default()).await;
        let stored = w.mem.names();
        assert!(names.iter().all(|n| stored.contains(n)), "deleted on day {day}");
        assert!(needs_update(&r) && update_required(&maintained), "day {day}: {r:?} {maintained:?}");
    }
    assert_eq!(w.a.read_file(known, None).await.expect("read vault file"), b"content");
}

#[tokio::test]
async fn a_vault_changed_by_a_newer_version_is_only_read() {
    for what in CHANGES {
        let w = world().await;
        let f = w.a.write_file(Id::ZERO, "f", b"content", nv()).await.expect("write vault file");
        let object = newer_change(&w, what).await;
        // Far longer than a damaged object is waited for.
        for _ in 0..4 {
            let r = w.a.sync().await.expect("sync vault");
            assert!(needs_update(&r) && !r.rollback_suspected, "{what}: {r:?}");
            assert_read_only(&w.mem, &w.a, what).await;
            w.clock.advance(days(10));
        }
        assert_eq!(w.a.read_file(f, None).await.expect("read vault file"), b"content", "{what}");
        let r = w.a.verify(false).await.expect("verify vault");
        assert!(!r.ok && r.incomplete && r.needs_update, "{what}: {r:?}");
        // Another session finds it out too.
        let other = open_with(w.mem.clone(), "a", w.clock.clone(), w.a_state.clone()).await;
        assert!(needs_update(&other.last_sync_report()), "{what}");
        assert_read_only(&w.mem, &other, what).await;
        // Until it is gone.
        w.mem.remove(&object);
        let r = w.a.sync().await.expect("sync vault");
        assert!(!needs_update(&r), "{what}: {r:?}");
        w.a.write_file(Id::ZERO, "g", b"content", nv()).await.expect("write vault file");
    }
}

/// A log that this version can read, from a newer one.
async fn publish(w: &World, op: impl FnOnce(Ts) -> Op) {
    w.clock.advance(1000);
    let (id, device, hlc) = (Id::random(), Id::random(), hlc_from_ms(w.clock.now_ms()));
    let log = LogSegment {
        schema: 1,
        device,
        device_seq: 1,
        txn_id: Id::random(),
        part_index: 0,
        part_count: 1,
        hlc,
        base_checkpoint: None,
        base_generation: 0,
        ops: vec![op(Ts { hlc, device })],
        device_name: None,
    };
    w.mem.put(&log_name(&id), seal_single(&w.keys, OBJ_LOG, P_LOG, &id, &encode(&log))).await.expect("store a log");
}

/// It is announced by a setting, before anything that this version can't read.
#[tokio::test]
async fn a_required_feature_makes_the_vault_read_only() {
    for (key, value, neutral) in [
        ("required_features.links", SettingValue::Bool(true), SettingValue::Bool(false)),
        ("required_features.links", SettingValue::Text("v2".into()), SettingValue::Bool(false)),
        ("required_features", SettingValue::Text("links".into()), SettingValue::Bool(false)),
        ("crypto.write_suite", SettingValue::U64(2), SettingValue::U64(1)),
    ] {
        let w = world().await;
        let checkpoint = one(&added(&w.mem, w.b.checkpoint(true)).await, "checkpoints/");
        publish(&w, |ts| Op::SetSetting { key: key.into(), value: value.clone(), ts }).await;
        let r = w.a.sync().await.expect("sync vault");
        assert!(needs_update(&r) && r.unreadable_logs == 0, "{key}: {r:?}");
        assert_read_only(&w.mem, &w.a, key).await;
        // It can be turned off again.
        publish(&w, |ts| Op::SetSetting { key: key.into(), value: neutral, ts }).await;
        let r = w.a.sync().await.expect("sync vault");
        assert!(!needs_update(&r), "{key}: {r:?}");
        w.a.write_file(Id::ZERO, "f", b"content", nv()).await.expect("write vault file");
        // From a checkpoint alone, once its log is gone.
        let record = SettingRecord { value, ts: Ts { hlc: u64::MAX, device: Id::ZERO } };
        add_record(&w, &checkpoint, Kv { key: [b"S", key.as_bytes()].concat(), value: encode(&record) }).await;
        let c = open(w.mem.clone(), "c", w.clock.clone()).await;
        assert!(needs_update(&c.last_sync_report()), "{key}");
        assert_read_only(&w.mem, &c, key).await;
    }
}

/// Unlike what a newer version writes, damage must not stop the vault for ever.
#[tokio::test]
async fn a_damaged_object_is_still_ignored_after_the_grace_period() {
    let damages: [fn(&mut Vec<u8>); 4] = [|b| b[4] = 0, |b| b[6] = 0, |b| b[60] ^= 1, |b| b.truncate(40)];
    for (i, damage) in damages.into_iter().enumerate() {
        let w = world().await;
        let name = one(&added(&w.mem, w.b.create_folder(Id::ZERO, "damaged")).await, "logs/");
        w.mem.tamper(&name, damage);
        let r = w.a.sync().await.expect("sync vault");
        assert!(r.unreadable_logs == 1 && !needs_update(&r), "{i}: {r:?}");
        for _ in 0..20 {
            w.clock.advance(days(1));
            w.a.sync().await.expect("sync vault");
            w.a.write_file(Id::ZERO, "diary", b"day", nv()).await.expect("write vault file");
        }
        w.a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
}

/// It would look empty, as if everything had been deleted.
#[tokio::test]
async fn a_vault_that_only_a_newer_version_can_read_is_not_opened() {
    let w = world().await;
    w.a.write_file(Id::ZERO, "f", b"content", nv()).await.expect("write vault file");
    let newer = newer_change(&w, "checkpoint schema").await;
    for name in w.mem.names().iter().filter(|n| (n.starts_with("checkpoints/") || n.starts_with("logs/")) && **n != newer) {
        w.mem.remove(name);
    }
    let locked = LockedVault::open(w.mem.clone()).await.expect("open vault");
    let r = locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), opts("c", w.clock.clone())).await;
    assert!(update_required(&r), "{:?}", r.map(|v| v.list(Id::ZERO)));

    // Another layout of the files says it before any of them is read.
    w.mem.tamper(MARKER_NAME, |m| *m = br#"{"format":"sealdrive-vault","layout":2,"vaults":[]}"#.to_vec());
    let r = LockedVault::open(w.mem.clone()).await;
    assert!(update_required(&r), "{:?}", r.map(|_| ()));
}

/// The cleanup of a newer version deletes the logs that its checkpoint includes, and the older checkpoints.
#[tokio::test]
async fn a_checkpoint_of_a_newer_version_is_not_taken_for_a_rollback() {
    let w = world().await;
    let mine = one(&added(&w.mem, w.a.create_folder(Id::ZERO, "mine")).await, "logs/");
    let newer = newer_change(&w, "checkpoint schema").await;
    let original = w.mem.snapshot()[&newer].clone();
    w.clock.advance(days(20));
    w.mem.remove(&mine);
    for _ in 0..2 {
        let r = w.a.sync().await.expect("sync vault");
        assert!(needs_update(&r) && !r.rollback_suspected, "{r:?}");
    }
    // Whoever writes to the storage can make such a header: it explains nothing.
    w.mem.tamper(&newer, |b| b[6] = 2);
    let r = open_with(w.mem.clone(), "a", w.clock.clone(), w.a_state.clone()).await.last_sync_report();
    assert!(needs_update(&r) && r.rollback_suspected, "{r:?}");
    // A version that can read it finds everything there.
    w.mem.tamper(&newer, |b| *b = (*original).clone());
    rewrite(&w, &newer, |cp: Checkpoint| encode(&Checkpoint { schema: 1, ..cp }));
    let a = open_with(w.mem.clone(), "a", w.clock.clone(), w.a_state.clone()).await;
    let r = a.last_sync_report();
    assert!(!needs_update(&r) && !r.rollback_suspected, "{r:?}");
    assert!(a.list(Id::ZERO).expect("list entries").iter().any(|n| n.name == "mine"));
}

#[tokio::test]
async fn an_interrupted_save_waits_for_the_update() {
    let w = world().await;
    let state = MemoryLocalStore::new();
    // The connection is lost after one write.
    let c = open_with(Arc::new(FaultBackend::new(w.mem.clone(), Some(1), true)), "c", w.clock.clone(), state.clone()).await;
    c.create_folder(Id::ZERO, "saved").await.expect("create vault folder");
    c.create_folder(Id::ZERO, "interrupted").await.expect_err("the storage can't be reached");
    let object = newer_change(&w, "operation").await;
    let c = open_with(w.mem.clone(), "c", w.clock.clone(), state).await;
    for _ in 0..2 {
        let r = c.sync().await.expect("sync vault");
        assert!(needs_update(&r) && r.recovery_pending == 1 && r.recovery_error.is_some(), "{r:?}");
        w.clock.advance(days(20));
    }
    w.mem.remove(&object);
    let r = c.sync().await.expect("sync vault");
    assert!(r.recovery_pending == 0 && r.recovery_error.is_none(), "{r:?}");
    w.a.sync().await.expect("sync vault");
    find(&w.a.list(Id::ZERO).expect("list entries"), "interrupted");
}

#[tokio::test]
async fn changes_made_offline_wait_for_the_update() {
    let w = world().await;
    let dir = tempfile::tempdir().expect("create temp directory");
    let open_copy = async || {
        let replica = ReplicaBackend::new(dir.path().join("copy"), w.mem.clone()).expect("open the copy");
        let local: Arc<dyn LocalStore> = Arc::new(DirLocalStore::new(dir.path().join("state")).expect("local state"));
        let locked = LockedVault::open_replica(replica, T0).await.expect("open the copy");
        locked.unlock(Credential::Password(PASSWORD.into()), local, opts("copy", w.clock.clone())).await.expect("unlock the copy")
    };
    let mut copy = open_copy().await;
    copy.replicate().await.expect("synchronize");
    copy.write_file(Id::ZERO, "offline", b"content", nv()).await.expect("write vault file");
    let object = newer_change(&w, "operation").await;
    let stored = w.mem.names();
    for _ in 0..3 {
        let r = copy.replicate().await.expect("synchronize");
        assert!(needs_update(&r.sync) && r.blocked && r.status.pending_changes == 1, "{r:?}");
        assert!(update_required(&copy.write_file(Id::ZERO, "more", b"x", nv()).await));
        assert!(update_required(&copy.maintenance(MaintenanceOptions::default()).await));
        w.clock.advance(days(10));
        drop(copy);
        copy = open_copy().await;
        assert!(needs_update(&copy.last_sync_report()));
    }
    assert_eq!(w.mem.names(), stored);
    w.mem.remove(&object);
    let r = copy.replicate().await.expect("synchronize");
    assert!(r.sent == 1 && !r.blocked && r.status.pending_changes == 0, "{r:?}");
    w.a.sync().await.expect("sync vault");
    find(&w.a.list(Id::ZERO).expect("list entries"), "offline");
}
