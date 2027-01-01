#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::print_stderr,
    clippy::unwrap_in_result,
    clippy::needless_pass_by_value,
    clippy::default_trait_access,
    clippy::case_sensitive_file_extension_comparisons,
    reason = "test code: fails loudly on unexpected values; short names and literals as in the scenarios"
)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, DynBackend, FaultBackend, LocalFsBackend, MemoryBackend, SimWorld, StorageError, StorageResult};
use sealdrive_core::view::{FLAG_CYCLE, FLAG_NAME_CONFLICT, FLAG_RESURRECTED, FLAG_VERSION_CONFLICT};
use sealdrive_core::{Credential, Id, LockedVault, MaintenanceOptions, OnConflict, RestoreTarget, SlotSpec, Vault, WriteOptions};

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

async fn sync_all(vs: &[&Vault]) {
    for _ in 0..2 {
        for v in vs {
            v.sync().await.expect("sync vault");
        }
    }
}

async fn assert_converged(vs: &[&Vault]) -> Vec<String> {
    sync_all(vs).await;
    let first = dump(vs[0]).await;
    for v in &vs[1..] {
        assert_eq!(dump(v).await, first, "devices diverge");
    }
    for line in &first {
        assert!(!line.contains("ERR"), "unreadable file: {line}");
    }
    first
}

/// Two devices on a shared in-memory store (instant visibility); they only see each other's changes on sync.
async fn pair() -> (Arc<MemoryBackend>, Arc<ManualClock>, Vault, Vault) {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let b = open(mem.clone(), "device-b", clock.clone()).await;
    (mem, clock, a, b)
}

#[tokio::test]
async fn concurrent_edits_of_one_file_become_a_version_conflict() {
    let (_m, clock, a, b) = pair().await;
    let f = a.write_file(Id::ZERO, "report.txt", b"v1", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    clock.advance(5);
    a.write_file(Id::ZERO, "report.txt", b"from A", nv()).await.expect("write vault file");
    clock.advance(5);
    b.write_file(Id::ZERO, "report.txt", b"from B", nv()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    let info = a.stat(f).expect("read node metadata");
    assert!(info.flags & FLAG_VERSION_CONFLICT != 0);
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"from B", "the latest edit wins the current version");
    let vs = a.versions(f).expect("list file versions");
    assert_eq!(vs.iter().filter(|v| v.conflict).count(), 1);
    let loser = vs.iter().find(|v| v.conflict).expect("find conflicting version");
    assert_eq!(a.read_file(f, Some(loser.id)).await.expect("read vault file"), b"from A", "no edit is lost");
    let ancestor = vs.iter().find(|v| !v.conflict && !v.current).expect("find ancestor version");
    assert!(a.resolve_conflict(f, ancestor.id).await.is_err());
    assert!(a.versions(f).expect("list file versions").iter().any(|v| v.conflict));
    // Resolve on A by keeping A's text; B sees the resolution.
    a.resolve_conflict(f, loser.id).await.expect("resolve version conflict");
    assert_converged(&[&a, &b]).await;
    assert_eq!(b.stat(f).expect("read node metadata").flags & FLAG_VERSION_CONFLICT, 0);
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), b"from A");
    assert!(b.resolve_conflict(f, loser.id).await.is_err());
}

#[tokio::test]
async fn purging_versions_skips_unresolved_conflicts() {
    let (_m, clock, a, b) = pair().await;
    let one = std::num::NonZeroU64::MIN;
    let f = a.write_file(Id::ZERO, "f", b"v1", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    a.write_file(Id::ZERO, "f", b"from A", nv()).await.expect("write vault file");
    clock.advance(5);
    b.write_file(Id::ZERO, "f", b"from B", nv()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    let r = a.purge_versions(&[f], one).await.expect("purge versions");
    assert_eq!((r.versions_removed, r.files_changed, r.conflicts), (0, 0, vec![f]));
    let vs = a.versions(f).expect("list file versions");
    assert_eq!(vs.len(), 3);
    // Once the conflict is settled, the purge applies.
    a.resolve_conflict(f, vs.iter().find(|v| v.current).expect("current version").id).await.expect("resolve version conflict");
    assert_eq!(a.purge_versions(&[f], one).await.expect("purge versions").versions_removed, 2);
    assert_converged(&[&a, &b]).await;
    assert_eq!(b.versions(f).expect("list file versions").len(), 1);
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), b"from B");
}

#[tokio::test]
async fn concurrent_moves_never_create_a_cycle() {
    let (_m, clock, a, b) = pair().await;
    let x = a.create_folder(Id::ZERO, "x").await.expect("create folder");
    let y = a.create_folder(Id::ZERO, "y").await.expect("create folder");
    a.write_file(x, "in-x", b"1", WriteOptions::default()).await.expect("write vault file");
    a.write_file(y, "in-y", b"2", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    a.move_node(x, y, None).await.expect("move node");
    clock.advance(3);
    b.move_node(y, x, None).await.expect("move node");
    let d = assert_converged(&[&a, &b]).await;
    // Both folders remain reachable from the root; the later move is undone (y goes back to the root).
    assert!(d.iter().any(|l| l.starts_with("D /y flags=2")), "{d:?}");
    assert!(d.iter().any(|l| l.starts_with("D /y/x ")), "{d:?}");
    assert!(d.iter().any(|l| l.starts_with("F /y/x/in-x")));
    assert!(a.stat(y).expect("read node metadata").flags & FLAG_CYCLE != 0);
}

#[tokio::test]
async fn edit_after_concurrent_purge_resurrects_into_trash() {
    let (_m, clock, a, b) = pair().await;
    let f = a.write_file(Id::ZERO, "f", b"original", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    clock.advance(10);
    b.write_file(Id::ZERO, "f", b"edited offline", nv()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    let t = a.list_trash();
    assert_eq!(t.len(), 1, "the edited file is recoverable from the recycle bin");
    assert!(a.stat(f).expect("read node metadata").flags & FLAG_RESURRECTED != 0);
    a.restore(f, RestoreTarget::Original).await.expect("restore trashed node");
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"edited offline");
    assert_converged(&[&a, &b]).await;
}

#[tokio::test]
async fn emptying_the_bin_does_not_undo_a_concurrent_restore() {
    let (_m, clock, a, b) = pair().await;
    let f = a.write_file(Id::ZERO, "f", b"keep me", WriteOptions::default()).await.expect("write vault file");
    a.trash(&[f]).await.expect("trash node");
    b.sync().await.expect("sync vault");
    b.restore(f, RestoreTarget::Original).await.expect("restore trashed node");
    clock.advance(10);
    assert_eq!(a.empty_trash().await.expect("empty the recycle bin"), 1);
    let tree = assert_converged(&[&a, &b]).await;
    assert!(tree.iter().any(|l| l.starts_with("F /f ")), "the restored file stays: {tree:?}");
    a.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
    clock.advance(days(30));
    a.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), b"keep me");
}

#[tokio::test]
async fn changes_in_a_folder_purged_elsewhere_come_back_in_the_recycle_bin() {
    let (_m, clock, a, b) = pair().await;
    let d = a.create_folder(Id::ZERO, "Projects").await.expect("create folder");
    let sub = a.create_folder(d, "2026").await.expect("create folder");
    let edited = a.write_file(sub, "report.txt", b"v1", WriteOptions::default()).await.expect("write vault file");
    let untouched = a.write_file(sub, "old.txt", b"old", WriteOptions::default()).await.expect("write vault file");
    let moved = a.write_file(Id::ZERO, "plan.txt", b"plan", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    a.trash(&[d]).await.expect("trash node");
    a.purge(&[d]).await.expect("purge trashed node");
    clock.advance(10);
    b.write_file(sub, "report.txt", b"v2", nv()).await.expect("write vault file");
    let photos = b.create_folder(sub, "photos").await.expect("create folder");
    let added = b.write_file(photos, "one.jpg", b"one", WriteOptions::default()).await.expect("write vault file");
    b.move_node(moved, d, None).await.expect("move node");
    assert_converged(&[&a, &b]).await;
    let mut t: Vec<(String, String)> = a.list_trash().into_iter().map(|t| (t.name, t.original_path)).collect();
    t.sort();
    let expected = [("photos", "/Projects/2026/photos"), ("plan.txt", "/Projects/plan.txt"), ("report.txt", "/Projects/2026/report.txt")];
    assert_eq!(t, expected.map(|(n, p)| (n.to_string(), p.to_string())));
    assert_eq!(a.stat(untouched).expect("read node metadata").state, "purged");
    assert_eq!(a.stat(edited).expect("read node metadata").flags & FLAG_RESURRECTED, FLAG_RESURRECTED);
    assert_eq!(a.list_trashed_folder(photos).expect("list trashed folder").len(), 1);

    // Their data outlives garbage collection and pruning, and they can be restored on either device.
    for _ in 0..3 {
        clock.advance(days(16));
        a.set_setting("trash.retention_days", SettingValue::U64(0)).await.expect("set vault option");
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        b.sync().await.expect("sync vault");
    }
    assert!(b.stat(untouched).is_err());
    assert_eq!(b.list_trash().iter().find(|t| t.id == edited).expect("find trashed node").original_path, "/Projects/2026/report.txt");
    b.restore(edited, RestoreTarget::Original).await.expect("restore trashed node");
    a.sync().await.expect("sync vault");
    a.restore(photos, RestoreTarget::Original).await.expect("restore trashed node");
    assert_converged(&[&a, &b]).await;
    assert_eq!(a.stat(edited).expect("read node metadata").parent, Id::ZERO);
    assert_eq!(a.read_file(edited, None).await.expect("read vault file"), b"v2");
    assert_eq!(b.read_file(added, None).await.expect("read vault file"), b"one");
    // Emptying the recycle bin deletes the rest for good.
    assert_eq!(b.empty_trash().await.expect("empty trash"), 1);
    assert_converged(&[&a, &b]).await;
    assert!(a.list_trash().is_empty());
}

#[tokio::test]
async fn a_conflict_stays_visible_after_more_saves() {
    let (_m, clock, a, b) = pair().await;
    let f = a.write_file(Id::ZERO, "f", b"v0", WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    // B saves first and A twice, then the other way round: whoever wins, the other device's last version is shown.
    let conflicts = |v: &Vault| v.versions(f).expect("list file versions").into_iter().filter(|x| x.conflict).collect::<Vec<_>>();
    b.write_file(Id::ZERO, "f", b"b1", nv()).await.expect("write vault file");
    for text in ["a1", "a2"] {
        clock.advance(5);
        a.write_file(Id::ZERO, "f", text.as_bytes(), nv()).await.expect("write vault file");
    }
    assert_converged(&[&a, &b]).await;
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"a2");
    let c = conflicts(&b);
    assert_eq!(c.len(), 1);
    assert_eq!(b.read_file(f, Some(c[0].id)).await.expect("read vault file"), b"b1");
    // Another save, or retention, doesn't hide it.
    a.set_setting("versions.max_count", SettingValue::U64(1)).await.expect("set vault option");
    a.write_file(Id::ZERO, "f", b"a3", nv()).await.expect("write vault file");
    a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_converged(&[&a, &b]).await;
    assert_eq!(conflicts(&b).len(), 1);
    // Keeping the other device's text settles it for good.
    b.resolve_conflict(f, c[0].id).await.expect("resolve version conflict");
    assert_converged(&[&a, &b]).await;
    assert!(conflicts(&a).is_empty());
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"b1");
    a.write_file(Id::ZERO, "f", b"a4", nv()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    assert!(conflicts(&b).is_empty());

    for text in ["b5", "b6"] {
        b.write_file(Id::ZERO, "f", text.as_bytes(), nv()).await.expect("write vault file");
        clock.advance(5);
    }
    a.write_file(Id::ZERO, "f", b"a5", nv()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    let c = conflicts(&a);
    assert_eq!(c.len(), 1, "only the last version of the other device's branch");
    assert_eq!(a.read_file(f, Some(c[0].id)).await.expect("read vault file"), b"b6");
    let cur = a.stat(f).expect("read node metadata").version.expect("file has a current version");
    a.resolve_conflict(f, cur).await.expect("resolve version conflict");
    assert_converged(&[&a, &b]).await;
    assert!(conflicts(&b).is_empty());
}

#[tokio::test]
async fn two_devices_compacting_each_others_copy_keep_the_data() {
    let clock = clock();
    let world = SimWorld::new(2, clock.clone(), 1, days(1), false);
    let a = create(world.view(0), clock.clone()).await;
    world.propagate_all();
    let b = open(world.view(1), "b", clock.clone()).await;
    // The same content uploaded twice at the same time, in two packs with something larger.
    let shared = data(1, 300_000);
    let mut fillers = Vec::new();
    for (v, name) in [(&a, "a"), (&b, "b")] {
        let mut batch = v.batch();
        batch.write_file(Id::ZERO, name, &shared, WriteOptions::default()).await.expect("write vault file");
        let filler = data(u64::from(name.as_bytes()[0]), 900_000);
        fillers.push(batch.write_file(Id::ZERO, &format!("{name}-filler"), &filler, WriteOptions::default()).await.expect("write vault file"));
        batch.commit().await.expect("commit batch");
    }
    world.propagate_all();
    sync_all(&[&a, &b]).await;
    // Each device deletes its filler and compacts its own pack, before the other's changes arrive.
    let compact = MaintenanceOptions { retention: false, gc: false, compact: true, checkpoint: false, cleanup: false };
    for (v, filler) in [(&a, fillers[0]), (&b, fillers[1])] {
        v.trash(&[filler]).await.expect("trash node");
        v.purge(&[filler]).await.expect("purge trashed node");
        assert_eq!(v.maintenance(compact.clone()).await.expect("run vault maintenance").packs_compacted, 1);
    }
    world.propagate_all();
    assert_converged(&[&a, &b]).await;
    for _ in 0..3 {
        clock.advance(days(16));
        for v in [&a, &b] {
            v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            world.propagate_all();
        }
    }
    let d = assert_converged(&[&a, &b]).await;
    assert_eq!(d.len(), 2);
    assert!(a.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn file_added_into_a_folder_trashed_elsewhere_is_trashed_with_it() {
    let (_m, clock, a, b) = pair().await;
    let d = a.create_folder(Id::ZERO, "d").await.expect("create folder");
    b.sync().await.expect("sync vault");
    a.trash(&[d]).await.expect("trash node");
    clock.advance(10);
    let f = b.write_file(d, "late.txt", b"late", WriteOptions::default()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    assert_eq!(a.stat(f).expect("read node metadata").state, "trashed");
    assert_eq!(a.list_trashed_folder(d).expect("list trashed folder").len(), 1);
    a.restore(d, RestoreTarget::Original).await.expect("restore trashed node");
    assert_converged(&[&a, &b]).await;
    assert_eq!(b.stat(f).expect("read node metadata").state, "active");
}

#[tokio::test]
async fn same_name_created_on_two_devices_is_renamed_deterministically() {
    let (_m, clock, a, b) = pair().await;
    a.write_file(Id::ZERO, "notes.md", b"A", WriteOptions::default()).await.expect("write vault file");
    clock.advance(1);
    b.write_file(Id::ZERO, "Notes.md", b"B", WriteOptions::default()).await.expect("write vault file");
    let d = assert_converged(&[&a, &b]).await;
    let names: Vec<String> = a.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"notes.md".to_string()));
    assert!(names.iter().any(|n| n.starts_with("Notes (conflict device-b ") && n.ends_with(".md")), "{names:?}");
    assert!(a.list(Id::ZERO).expect("list entries").iter().any(|n| n.flags & FLAG_NAME_CONFLICT != 0));
    let long = format!("{}.txt", "x".repeat(251));
    a.write_file(Id::ZERO, &long, b"A", WriteOptions::default()).await.expect("write vault file");
    b.write_file(Id::ZERO, &long, b"B", WriteOptions::default()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;
    assert!(a.list(Id::ZERO).expect("list entries").iter().all(|n| n.name.len() <= 255));
    let _ = d;
}

#[tokio::test]
async fn concurrent_checkpoints_converge() {
    let (mem, clock, a, b) = pair().await;
    for i in 0..5 {
        a.write_file(Id::ZERO, &format!("a{i}"), &data(i, 5000), WriteOptions::default()).await.expect("write vault file");
        b.write_file(Id::ZERO, &format!("b{i}"), &data(100 + i, 5000), WriteOptions::default()).await.expect("write vault file");
    }
    clock.advance(1);
    // Both build a checkpoint on the same base at the same time; neither has seen the other's logs
    // when it lists (simulated by building before syncing).
    let (ca, cb) = tokio::join!(a.checkpoint(true), b.checkpoint(true));
    assert!(ca.expect("checkpoint on device A").is_some() && cb.expect("checkpoint on device B").is_some());
    a.write_file(Id::ZERO, "after", b"x", WriteOptions::default()).await.expect("write vault file");
    let d = assert_converged(&[&a, &b]).await;
    assert_eq!(d.iter().filter(|l| l.starts_with("F ")).count(), 11);
    let c = open(mem.clone(), "device-c", clock.clone()).await;
    assert_eq!(dump(&c).await, d);
    // Checkpoints, GC and cleanup on both devices at the same time, repeatedly, keep everything readable.
    for _ in 0..3 {
        clock.advance(days(15));
        let (ra, rb) = tokio::join!(a.maintenance(MaintenanceOptions::default()), b.maintenance(MaintenanceOptions::default()));
        ra.expect("run maintenance on device A");
        rb.expect("run maintenance on device B");
    }
    assert_eq!(assert_converged(&[&a, &b, &c]).await, d);
    let rep = c.verify(true).await.expect("verify vault");
    assert!(rep.ok, "{rep:?}");
}

#[tokio::test]
async fn offline_device_dedup_into_condemned_pack_is_saved() {
    let (_m, clock, a, b) = pair().await;
    let content = data(42, 60_000);
    let x = a.write_file(Id::ZERO, "x", &content, WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    clock.advance(days(15));
    b.sync().await.expect("sync vault"); // Still within the grace period of B's last listing when it writes.
    // A purges x and GC condemns its pack (added more than G ago, nothing live in it).
    a.trash(&[x]).await.expect("trash node");
    a.purge(&[x]).await.expect("purge trashed node");
    let r = a.maintenance(MaintenanceOptions { compact: false, ..Default::default() }).await.expect("run vault maintenance");
    eprintln!("{:?}", a.stats());
    assert!(r.packs_condemned >= 1, "{r:?}");
    // B has not seen this; it writes a file with the same content, deduplicated against the pack.
    let y = b.write_file(Id::ZERO, "y", &content, WriteOptions::default()).await.expect("write vault file");
    clock.advance(days(5));
    let r = a.maintenance(MaintenanceOptions { compact: false, ..Default::default() }).await.expect("run vault maintenance");
    assert!(r.packs_uncondemned >= 1, "{r:?}");
    clock.advance(days(20));
    a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    clock.advance(days(20));
    a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_converged(&[&a, &b]).await;
    assert_eq!(a.read_file(y, None).await.expect("read vault file"), content);
    assert!(a.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn a_sleeping_writer_rejoins_before_reusing_chunks() {
    let (mem, clock, a, b) = pair().await;
    let bytes = data(42, 1_600_000);
    let old = a.write_file(Id::ZERO, "old", &bytes, nv()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    let mut interrupted = b.begin_upload(Id::ZERO, "interrupted", nv()).expect("begin file upload");
    interrupted.write(&bytes).await.expect("write upload data");
    clock.advance(days(15));
    a.trash(&[old]).await.expect("trash node");
    a.purge(&[old]).await.expect("purge trashed node");
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").packs_condemned, 1);
    clock.advance(days(15));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").packs_deleted, 1);
    let new = b.write_file(Id::ZERO, "new", &bytes, nv()).await.expect("write vault file");
    let restored = open(mem.clone(), "restore", clock.clone()).await;
    assert_eq!(restored.read_file(new, None).await.expect("read vault file"), bytes);
    assert!(restored.verify(true).await.expect("verify vault").ok);
    // Another sync has already refreshed B's listing, but this upload made its reuse decisions before it.
    let id = interrupted.finish().await.expect("finish upload").expect("upload produced a file");
    assert_eq!(open(mem, "fresh", clock).await.read_file(id, None).await.expect("read vault file"), bytes);
}

#[tokio::test]
async fn a_stream_cannot_publish_expired_references() {
    let (mem, clock, a, b) = pair().await;
    let bytes = data(4, 300_000);
    let f = a.write_file(Id::ZERO, "old", &bytes, nv()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    let mut batch = b.batch();
    batch.write_file(Id::ZERO, "new", &bytes, nv()).await.expect("write vault file");
    let mut version = b.begin_version_upload(f, nv()).expect("begin version upload");
    version.write(b"entirely new content").await.expect("write upload data");
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    for _ in 0..2 {
        clock.advance(days(15));
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    b.sync().await.expect("sync vault");
    assert!(batch.commit().await.is_err());
    assert!(matches!(version.finish().await, Err(sealdrive_core::Error::NotFound(_))));
    let fresh = open(mem, "fresh", clock).await;
    assert!(fresh.list(Id::ZERO).expect("list entries").is_empty());
    assert!(fresh.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn crash_after_pack_upload_leaves_an_orphan_that_gc_removes() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    // Crash on the second mutation of the next write: the pack is stored, the log is not.
    let faulty: DynBackend = Arc::new(FaultBackend::new(mem.clone(), None, true));
    let _ = faulty;
    let crash: DynBackend = Arc::new(FaultBackend::new(mem.clone(), Some(1), true));
    let c = open_with(crash.clone(), "crashy", clock.clone(), local.clone()).await;
    let before = mem.names().len();
    assert!(c.write_file(Id::ZERO, "lost", &data(1, 20_000), WriteOptions::default()).await.is_err());
    assert_eq!(mem.names().len(), before + 1, "only the pack was written");
    drop(c);
    a.sync().await.expect("sync vault");
    assert!(a.list(Id::ZERO).expect("list entries").is_empty(), "uncommitted data is invisible");
    let r = a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(r.orphans_recorded, 1);
    clock.advance(days(15));
    let r = a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(r.orphans_deleted, 1);
    assert!(a.verify(true).await.expect("verify vault").ok);
}

/// The number of a key doesn't tell whose it is: only a pack that this vault's keys authenticate is its own leftover.
#[tokio::test]
async fn cleanup_keeps_the_packs_that_it_cannot_authenticate() {
    let (mem, clock, a, _) = pair().await;
    a.write_file(Id::ZERO, "f", &data(1, 20_000), nv()).await.expect("write vault file");
    // The uploads of two saves that were interrupted before their change was published. One is cut short.
    let used = names(&mem, "packs/");
    for i in 0..2 {
        let crash: DynBackend = Arc::new(FaultBackend::new(mem.clone(), Some(1), true));
        let c = open(crash, &format!("crashy{i}"), clock.clone()).await;
        assert!(c.write_file(Id::ZERO, "lost", &data(10 + i, 20_000), nv()).await.is_err());
    }
    let mut leftovers: Vec<String> = names(&mem, "packs/").into_iter().filter(|n| !used.contains(n)).collect();
    let cut = leftovers.pop().expect("find leftover pack");
    mem.tamper(&cut, |d| d.truncate(d.len() / 2));
    // Another vault, whose first key has the same number.
    let other = MemoryBackend::new();
    let o = create(other.clone(), clock.clone()).await;
    o.write_file(Id::ZERO, "theirs", &data(2, 20_000), nv()).await.expect("write vault file");
    let foreign = names(&other, "packs/");
    for name in &foreign {
        mem.put(name, other.get(name).await.expect("read stored object")).await.expect("write stored object");
    }
    let mut kept = 0;
    for _ in 0..3 {
        kept = a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").orphans_kept;
        clock.advance(days(15));
    }
    assert_eq!(kept, foreign.len() + 1);
    let left = names(&mem, "packs/");
    assert!(!leftovers.is_empty() && leftovers.iter().all(|n| !left.contains(n)), "its own leftovers are deleted");
    assert!(foreign.iter().all(|n| left.contains(n)), "the packs of the other vault are kept");
    assert!(left.contains(&cut), "it can't tell whose this one is");
    assert!(a.verify(true).await.expect("verify vault").ok);
}

/// A folder whose `sealdrive.json` is lost, or not synchronized yet, still has someone's files.
#[tokio::test]
async fn a_vault_is_not_created_over_another_one() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let backends: [DynBackend; 2] = [MemoryBackend::new(), Arc::new(LocalFsBackend::new(dir.path().join("vault")))];
    let refused = async |b: DynBackend| {
        let r = Vault::create(b, MemoryLocalStore::new(), opts("b", clock()), create_opts()).await;
        assert!(matches!(r.map(drop), Err(sealdrive_core::Error::InvalidArgument(_))));
    };
    for backend in backends {
        let v = create(backend.clone(), clock()).await;
        let f = v.write_file(Id::ZERO, "f", b"theirs", nv()).await.expect("write vault file");
        drop(v);
        let mut objects = backend.list("").await.expect("list stored objects");
        objects.sort();
        let marker = backend.get("sealdrive.json").await.expect("read stored object");
        backend.delete("sealdrive.json").await.expect("delete stored object");
        refused(backend.clone()).await;
        // Nothing was written, nor deleted.
        backend.put("sealdrive.json", marker).await.expect("write stored object");
        let mut after = backend.list("").await.expect("list stored objects");
        after.sort();
        assert_eq!(after, objects);
        assert_eq!(open(backend.clone(), "a", clock()).await.read_file(f, None).await.expect("read vault file"), b"theirs");
        // Whatever arrived first.
        for prefix in ["keys/", "logs/", "checkpoints/", "packs/"] {
            let part = MemoryBackend::new();
            for (name, _) in objects.iter().filter(|(n, _)| n.starts_with(prefix)) {
                part.put(name, backend.get(name).await.expect("read stored object")).await.expect("write stored object");
            }
            assert!(!part.names().is_empty());
            refused(part).await;
        }
    }
    // The folders of something else are not a vault.
    let project = dir.path().join("project");
    for file in ["logs/server.log", "packs/ab/readme.txt", "keys/id.pub"] {
        let file = project.join(file);
        std::fs::create_dir_all(file.parent().expect("the file is in a folder")).expect("create test directory");
        std::fs::write(file, b"x").expect("write test file");
    }
    create(Arc::new(LocalFsBackend::new(project)), clock()).await;
}

/// The first of the two parts of a large save: the other one is not in the storage. The save uses `pack`.
async fn upload_partial_save(mem: &MemoryBackend, v: &Vault, now: u64, pack: Id) -> Id {
    use sealdrive_core::format::envelope::{OBJ_LOG, P_LOG, seal_single};
    use sealdrive_core::format::keyslot::KeyBundle;
    use sealdrive_core::format::objects::LogSegment;
    use sealdrive_core::state::{Attrs, KIND_FILE, Op};

    let keys = minicbor::decode::<KeyBundle>(&v.export_key_bundle()).expect("decode key bundle").into_keys().expect("bundle keys");
    let device = Id::random();
    let ts = sealdrive_core::state::Ts { hlc: sealdrive_core::clock::hlc_from_ms(now), device };
    let seg = LogSegment {
        schema: sealdrive_core::format::objects::SCHEMA_VERSION,
        device,
        device_seq: 1,
        txn_id: Id::random(),
        part_index: 0,
        part_count: 2,
        hlc: ts.hlc,
        base_checkpoint: None,
        base_generation: 0,
        ops: vec![
            Op::CreateNode { node: Id::random(), kind: KIND_FILE, parent: Id::ZERO, name: "half".into(), attrs: Attrs::default(), ts },
            Op::AddPack { pack, size: 1, suite: sealdrive_core::crypto::SUITE_V1, epoch: 1, ts },
        ],
        device_name: None,
    };
    let id = Id::random();
    let bytes = seal_single(&keys, OBJ_LOG, P_LOG, &id, &minicbor::to_vec(&seg).expect("encode log"));
    mem.put(&sealdrive_core::format::log_name(&id), bytes).await.expect("store log");
    id
}

/// It is ignored, but never deleted: the device that made it may have uploaded everything, when only the synchronization of
/// this one is stuck. A deletion would then reach every device, and the save would be lost.
#[tokio::test]
async fn an_abandoned_partial_save_stops_blocking_maintenance_and_is_kept() {
    let (mem, clock, a, _b) = pair().await;
    a.write_file(Id::ZERO, "f", b"data", WriteOptions::default()).await.expect("write vault file");
    // Two packs of this vault that nothing uses any more. The partial save names one.
    let before = names(&mem, "packs/");
    let mut lost = Vec::new();
    for seed in [1, 2] {
        let logs = names(&mem, "logs/");
        let writer = open(mem.clone(), "writer", clock.clone()).await;
        writer.write_file(Id::ZERO, "x", &data(seed, 20_000), nv()).await.expect("write vault file");
        for log in names(&mem, "logs/").iter().filter(|n| !logs.contains(n)) {
            mem.delete(log).await.expect("delete stored object");
        }
    }
    lost.extend(names(&mem, "packs/").into_iter().filter(|n| !before.contains(n)));
    assert_eq!(lost.len(), 2);
    let used = sealdrive_core::format::id_from_name(&lost[0]).expect("pack name");
    let log = upload_partial_save(&mem, &a, a.now_ms(), used).await;
    assert_eq!(a.sync().await.expect("sync vault").pending_txns, 1);
    assert!(matches!(a.maintenance(MaintenanceOptions::default()).await, Err(sealdrive_core::Error::ContentPending)));
    clock.advance(days(15));
    let s = a.sync().await.expect("sync vault");
    assert_eq!((s.pending_txns, s.abandoned_txns), (0, 1));
    let r = a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(r.abandoned_saves, 1);
    assert!(r.checkpoint_written.is_some());
    for _ in 0..4 {
        clock.advance(days(15));
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    assert!(mem.names().contains(&sealdrive_core::format::log_name(&log)));
    assert_eq!(a.sync().await.expect("sync vault").abandoned_txns, 1);
    let packs = names(&mem, "packs/");
    assert!(packs.contains(&lost[0]), "the save needs it if its other part arrives");
    assert!(!packs.contains(&lost[1]), "other leftovers are deleted");
    assert!(a.list(Id::ZERO).expect("list entries").iter().all(|n| n.name != "half"));
}

#[tokio::test]
async fn crash_after_journal_is_replayed_on_next_start() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    {
        let warm = open_with(mem.clone(), "crashy", clock.clone(), local.clone()).await;
        drop(warm);
    }
    // Mutations: pack (0), log (1, fails). The journal entry is in the local store.
    let crash: DynBackend = Arc::new(FaultBackend::new(mem.clone(), Some(1), true));
    let c = open_with(crash, "crashy", clock.clone(), local.clone()).await;
    assert!(c.write_file(Id::ZERO, "survivor", b"committed locally", WriteOptions::default()).await.is_err());
    drop(c);
    assert_eq!(local.list("vault/").await.expect("list entries").iter().filter(|k| k.contains("/journal/")).count(), 1);
    // Restart with a healthy backend: the transaction is published.
    let c = open_with(mem.clone(), "crashy", clock.clone(), local.clone()).await;
    let f = c.resolve_path("/survivor").expect("resolve vault path");
    assert_eq!(c.read_file(f, None).await.expect("read vault file"), b"committed locally");
    a.sync().await.expect("sync vault");
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"committed locally");
    assert!(local.list("vault/").await.expect("list entries").iter().all(|k| !k.contains("/journal/")));
}

/// A backend whose writes are slow (they yield to other tasks a varying number of times) and, when `torn` is set,
/// whose first log upload leaves an empty object under the final name and fails, like a crash on a backend
/// without atomic creation.
struct SlowBackend {
    inner: DynBackend,
    puts: std::sync::atomic::AtomicUsize,
    lists: std::sync::atomic::AtomicUsize,
    torn: std::sync::atomic::AtomicBool,
    reads: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

impl SlowBackend {
    fn new(inner: DynBackend, torn: bool) -> Arc<Self> {
        Arc::new(Self {
            inner,
            puts: Default::default(),
            lists: Default::default(),
            torn: std::sync::atomic::AtomicBool::new(torn),
            reads: Default::default(),
            peak: Default::default(),
        })
    }
    async fn delayed_read(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let active = self.reads.fetch_add(1, SeqCst) + 1;
        self.peak.fetch_max(active, SeqCst);
        tokio::task::yield_now().await;
        self.reads.fetch_sub(1, SeqCst);
    }
}

#[async_trait::async_trait]
impl Backend for SlowBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        let n = self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..(n % 4) * 3 {
            tokio::task::yield_now().await;
        }
        if name.starts_with("logs/") && self.torn.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.inner.put(name, Vec::new()).await?;
            return Err(StorageError::Unavailable("crash while writing".into()));
        }
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.delayed_read().await;
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.delayed_read().await;
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        tokio::task::yield_now().await;
        let r = self.inner.list(prefix).await;
        // Something may be written before the caller gets the answer.
        for _ in 0..self.lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 7 {
            tokio::task::yield_now().await;
        }
        r
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.inner.delete(name).await
    }
}

#[tokio::test]
async fn cold_open_overlaps_bounded_reads_before_and_after_an_import_checkpoint() {
    let (mem, clock, a, _) = pair().await;
    for i in 0..300 {
        a.write_file(Id::ZERO, &format!("file{i}"), &data(i, 100), nv()).await.expect("write vault file");
    }
    let mut before = 0;
    for checkpoint in [false, true] {
        if checkpoint {
            assert!(a.checkpoint_if_due().await.expect("check for due checkpoint").is_some());
            assert!(a.checkpoint_if_due().await.expect("check for due checkpoint").is_none());
        }
        let slow = SlowBackend::new(mem.clone(), false);
        let reads = mem.gets.load(std::sync::atomic::Ordering::Relaxed);
        let v = open(slow.clone(), "fresh", clock.clone()).await;
        let count = mem.gets.load(std::sync::atomic::Ordering::Relaxed) - reads;
        let peak = slow.peak.load(std::sync::atomic::Ordering::SeqCst);
        assert!((2..=8).contains(&peak), "max simultaneous reads: {peak}, checkpoint: {checkpoint}");
        assert_eq!(v.list(Id::ZERO).expect("list entries").len(), 300);
        if checkpoint {
            assert!(count < before / 2, "{count} vs {before} reads");
        } else {
            before = count;
        }
    }
}

/// A few large logs make a checkpoint due long before the limits on their number and on the operations: on the device
/// that wrote them, on one that read them as they came, and on one that read them all at once.
#[tokio::test]
async fn a_checkpoint_is_due_after_16_mib_of_logs() {
    for device in ["writer", "reader", "new"] {
        let (mem, clock, a, b) = pair().await;
        for i in 0..17 {
            if i == 15 {
                b.sync().await.expect("sync vault");
                for v in [&a, &b] {
                    assert!(v.checkpoint_if_due().await.expect("check for due checkpoint").is_none(), "15 MiB of logs");
                }
            }
            a.set_setting("vault.display_name", SettingValue::Text("x".repeat(1 << 20))).await.expect("change setting");
        }
        let v = match device {
            "writer" => a,
            "reader" => b,
            _ => open(mem, "device-c", clock).await,
        };
        v.sync().await.expect("sync vault");
        assert!(v.checkpoint_if_due().await.expect("check for due checkpoint").is_some(), "17 MiB of logs, {device}");
        assert!(v.checkpoint_if_due().await.expect("check for due checkpoint").is_none(), "they are in the checkpoint, {device}");
    }
}

#[tokio::test]
async fn sync_running_during_a_commit_never_fails_it() {
    // The web app polls `sync` while uploads commit: journal recovery must not publish a commit still in flight.
    let mem = MemoryBackend::new();
    let clock = clock();
    create(mem.clone(), clock.clone()).await;
    let v = open(SlowBackend::new(mem.clone(), false), "busy", clock.clone()).await;
    let writer = async {
        for i in 0..40 {
            v.write_file(Id::ZERO, &format!("f{i}"), &data(i, 2000), WriteOptions::default()).await.expect("write vault file");
        }
    };
    let syncer = async {
        for _ in 0..200 {
            assert!(!v.sync().await.expect("sync vault").rollback_suspected, "a log committed during the listing is not missing");
        }
    };
    tokio::join!(writer, syncer);
    assert_eq!(v.list(Id::ZERO).expect("list entries").len(), 40);
}

#[tokio::test]
async fn torn_log_upload_is_republished_on_restart() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    let c = open_with(SlowBackend::new(mem.clone(), true), "torn", clock.clone(), local.clone()).await;
    assert!(c.write_file(Id::ZERO, "survivor", b"committed locally", WriteOptions::default()).await.is_err());
    drop(c);
    // An empty log is on storage under its final name; the journal still has the real one.
    assert!(mem.names().iter().any(|n| n.starts_with("logs/")));
    let c = open_with(mem.clone(), "torn", clock.clone(), local.clone()).await;
    let f = c.resolve_path("/survivor").expect("resolve vault path");
    assert_eq!(c.read_file(f, None).await.expect("read vault file"), b"committed locally");
    a.sync().await.expect("sync vault");
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), b"committed locally");
}

#[tokio::test]
async fn multi_part_transaction_is_all_or_nothing() {
    let clock = clock();
    let world = SimWorld::new(2, clock.clone(), 7, 600_000, false);
    let a = Vault::create(world.view(0), MemoryLocalStore::new(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    world.propagate_all();
    let b = open(world.view(1), "b", clock.clone()).await;
    // ~6 MB of operations: more than one 4 MiB log segment.
    let mut batch = a.batch();
    let long = "n".repeat(200);
    for i in 0..20_000 {
        batch.create_folder(Id::ZERO, &format!("{long}{i}")).expect("create folder");
    }
    batch.commit().await.expect("commit batch");
    let parts = world.object_count();
    assert!(parts > 3);
    let mut seen_partial = false;
    for _ in 0..30 {
        clock.advance(30_000);
        let r = b.sync().await.expect("sync vault");
        let n = b.list(Id::ZERO).expect("list entries").len();
        assert!(n == 0 || n == 20_000, "partial transaction visible: {n}");
        if r.pending_txns > 0 {
            seen_partial = true;
            let report = b.verify(false).await.expect("verify vault");
            assert!(report.incomplete && !report.ok, "{report:?}");
        }
        if n == 20_000 {
            break;
        }
    }
    assert!(seen_partial, "the test should observe a partially synced transaction");
    assert_eq!(b.list(Id::ZERO).expect("list entries").len(), 20_000);
}

#[tokio::test]
async fn storage_rollback_is_detected() {
    let (mem, _clock, a, _b) = pair().await;
    a.write_file(Id::ZERO, "one", b"1", WriteOptions::default()).await.expect("write vault file");
    let snap = mem.snapshot();
    a.write_file(Id::ZERO, "two", b"2", WriteOptions::default()).await.expect("write vault file");
    mem.restore(snap);
    let r = a.sync().await.expect("sync vault");
    assert!(r.rollback_suspected);
}

#[tokio::test]
async fn devices_with_slow_partial_sync_converge() {
    // Eventual consistency with out-of-order arrival and truncated objects during sync.
    for seed in [1u64, 2, 3] {
        fuzz(seed, 3, 120, true).await;
    }
}

#[tokio::test]
async fn devices_with_fast_sync_converge() {
    for seed in [11u64, 12] {
        fuzz(seed, 4, 150, false).await;
    }
}

#[tokio::test]
async fn a_fast_clock_does_not_age_new_trash_or_delete_packs_on_first_observation() {
    let (mem, clock, a, _) = pair().await;
    let f = a.write_file(Id::ZERO, "photo", b"kept", nv()).await.expect("write vault file");
    let dead = a.write_file(Id::ZERO, "dead", b"dead", nv()).await.expect("write vault file");
    a.trash(&[dead]).await.expect("trash node");
    a.purge(&[dead]).await.expect("purge trashed node");
    clock.advance(days(15));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").packs_condemned, 1);
    a.trash(&[f]).await.expect("trash node");
    let before = mem.snapshot();
    let local = MemoryLocalStore::new();
    let fast = ManualClock::new(T0 + days(365));
    for _ in 0..2 {
        let b = open_with(mem.clone(), "fast", fast.clone(), local.clone()).await;
        assert!(b.sync().await.expect("sync vault").maintenance_deferred);
        let run = b.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        assert!(run.maintenance_deferred);
        assert_eq!(mem.snapshot(), before);
    }
    clock.set(T0 + days(365));
    assert!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").maintenance_deferred);
    assert_eq!(mem.snapshot(), before);
    let b = open_with(mem.clone(), "fast", fast.clone(), local.clone()).await;
    fast.advance(days(15));
    assert_eq!(b.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").trash_purged, 0);
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), b"kept");
    fast.advance(days(16));
    assert_eq!(b.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").trash_purged, 1);
}

#[tokio::test]
async fn a_future_log_does_not_freeze_retention_or_lose_the_warning_on_restart() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let local = MemoryLocalStore::new();
    let a = Vault::create(mem.clone(), local.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    let b = open(mem.clone(), "fast", ManualClock::new(T0 + days(365))).await;
    b.create_folder(Id::ZERO, "future").await.expect("create folder");
    assert!(a.sync().await.expect("sync vault").clock_skew_devices.contains(&b.device_id()));
    let f = a.write_file(Id::ZERO, "photo", b"photo", nv()).await.expect("write vault file");
    a.trash(&[f]).await.expect("trash node");
    let doc = a.write_file(Id::ZERO, "doc", b"v1", nv()).await.expect("write vault file");
    a.write_file(Id::ZERO, "doc", b"v2", nv()).await.expect("write vault file");
    a.checkpoint(true).await.expect("checkpoint vault");
    drop(a);
    let a = open_with(mem, "a", clock.clone(), local).await;
    assert!(a.sync().await.expect("sync vault").clock_skew_devices.contains(&b.device_id()));
    clock.advance(days(29));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").trash_purged, 0);
    clock.advance(days(2));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").trash_purged, 1);
    assert_eq!(a.versions(doc).expect("list file versions").len(), 2);
    clock.advance(days(60));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").versions_removed, 1);
    assert_eq!(a.read_file(doc, None).await.expect("read vault file"), b"v2");
}

#[tokio::test]
async fn retention_age_does_not_restart_when_wall_time_catches_up() {
    let (mem, clock, a, _) = pair().await;
    let b = open(mem, "fast", ManualClock::new(T0 + days(10))).await;
    let f = b.write_file(Id::ZERO, "photo", b"photo", nv()).await.expect("write vault file");
    b.trash(&[f]).await.expect("trash node");
    a.sync().await.expect("sync vault");
    clock.advance(days(11));
    a.checkpoint(true).await.expect("checkpoint vault");
    clock.advance(days(20));
    assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").trash_purged, 1);
}

/// A device that starts from a checkpoint (not from the logs) with a clock behind the other devices': its
/// changes must still win over the older ones it loaded. Found by the property tests (`prop_sync.rs`).
#[tokio::test]
async fn edits_from_a_device_with_a_late_clock_after_a_checkpoint_apply() {
    let mem = MemoryBackend::new();
    let clock_a = clock();
    let a = create(mem.clone(), clock_a.clone()).await;
    let folder = a.create_folder(Id::ZERO, "a").await.expect("create folder");
    a.checkpoint(true).await.expect("checkpoint vault");
    // One minute behind, and the logs above are already in the checkpoint.
    let clock_b = ManualClock::new(T0 - 60_000);
    let b = open(mem.clone(), "device-b", clock_b).await;
    b.rename(folder, "b").await.expect("rename node");
    assert_eq!(b.stat(folder).expect("read node metadata").name, "b");
    a.sync().await.expect("sync vault");
    assert_eq!(a.stat(folder).expect("read node metadata").name, "b");
}

struct Rng(u64);
impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    const fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

async fn fuzz(seed: u64, devices: usize, steps: usize, partial: bool) {
    let clock = clock();
    let world = SimWorld::new(devices, clock.clone(), seed, 120_000, partial);
    let first = Vault::create(world.view(0), MemoryLocalStore::new(), opts("d0", clock.clone()), create_opts()).await.expect("create vault").vault;
    first.set_setting("gc.grace_days", SettingValue::U64(7)).await.expect("set vault option");
    world.propagate_all();
    let mut vs = vec![first];
    for d in 1..devices {
        vs.push(open(world.view(d), &format!("d{d}"), clock.clone()).await);
    }
    let mut rng = Rng(seed * 7919 + 1);
    for step in 0..steps {
        clock.advance(rng.next() % 60_000);
        let v = &vs[rng.below(devices)];
        let _ = v.sync().await;
        // Pick a random active node.
        let mut all = vec![(Id::ZERO, "folder")];
        let mut stack = vec![Id::ZERO];
        while let Some(f) = stack.pop() {
            for c in v.list(f).unwrap_or_default() {
                if c.kind == "folder" {
                    stack.push(c.id);
                }
                all.push((c.id, c.kind));
            }
        }
        let folders: Vec<Id> = all.iter().filter(|x| x.1 == "folder").map(|x| x.0).collect();
        let nodes: Vec<Id> = all.iter().filter(|x| !x.0.is_zero()).map(|x| x.0).collect();
        let folder = folders[rng.below(folders.len())];
        let name = format!("n{}", rng.below(6));
        let res = match rng.below(12) {
            0 | 1 => v.create_folder(folder, &name).await.map(|_| ()),
            2..=4 => v
                .write_file(folder, &name, &data(rng.next(), rng.below(40_000)), WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() })
                .await
                .map(|_| ()),
            5 if !nodes.is_empty() => v.rename(nodes[rng.below(nodes.len())], &name).await,
            6 if !nodes.is_empty() => v.move_node(nodes[rng.below(nodes.len())], folder, None).await,
            7 if !nodes.is_empty() => v.trash(&[nodes[rng.below(nodes.len())]]).await,
            8 => {
                let t = v.list_trash();
                if t.is_empty() {
                    Ok(())
                } else if rng.below(2) == 0 {
                    v.restore(t[rng.below(t.len())].id, RestoreTarget::Original).await
                } else {
                    v.purge(&[t[rng.below(t.len())].id]).await
                }
            }
            9 if !nodes.is_empty() => v.copy(nodes[rng.below(nodes.len())], folder, Some(&format!("c{step}"))).await.map(|_| ()),
            10 => v.checkpoint(rng.below(3) == 0).await.map(|_| ()),
            11 => {
                // Every device checks in at least once per simulated day (well within the grace period).
                for other in &vs {
                    let _ = other.sync().await;
                }
                clock.advance(days(1));
                v.maintenance(MaintenanceOptions::default()).await.map(|_| ())
            }
            _ => Ok(()),
        };
        if let Err(e) = res {
            // Expected user-level errors only (names, stale views); never integrity or storage errors.
            let s = e.to_string();
            assert!(
                matches!(
                    e,
                    sealdrive_core::Error::NameConflict(_)
                        | sealdrive_core::Error::NotFound(_)
                        | sealdrive_core::Error::InvalidArgument(_)
                        | sealdrive_core::Error::ContentPending
                ),
                "step {step}: unexpected error {s}"
            );
        }
    }
    world.propagate_all();
    let refs: Vec<&Vault> = vs.iter().collect();
    let d = assert_converged(&refs).await;
    eprintln!("seed {seed}: {} entries, {} files", d.len(), d.iter().filter(|l| l.starts_with("F ")).count());
    let fresh = open(world.view(0), "fresh", clock.clone()).await;
    assert_eq!(dump(&fresh).await, d, "a new device sees the same tree (seed {seed})");
    let rep = fresh.verify(true).await.expect("verify vault");
    assert!(rep.damaged_versions.is_empty() && rep.chunks_without_location.is_empty() && rep.missing_packs.is_empty(), "seed {seed}: {rep:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_writers_on_one_local_folder() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let clock = clock();
    let b0: DynBackend = Arc::new(LocalFsBackend::new(dir.path()));
    let first = create(b0, clock.clone()).await;
    let shared = first.create_folder(Id::ZERO, "shared").await.expect("create folder");
    let mut vaults = vec![first];
    for i in 1..4 {
        let b: DynBackend = Arc::new(LocalFsBackend::new(dir.path()));
        vaults.push(open(b, &format!("writer-{i}"), clock.clone()).await);
    }
    let mut tasks = Vec::new();
    for (i, v) in vaults.iter().cloned().enumerate() {
        tasks.push(tokio::spawn(async move {
            for j in 0..15 {
                v.write_file(shared, &format!("w{i}-{j}"), &data((i * 100 + j) as u64, 10_000 + j * 997), WriteOptions::default())
                    .await
                    .expect("write vault file");
                v.write_file(shared, "common.txt", format!("{i}-{j}").as_bytes(), WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() })
                    .await
                    .expect("write vault file");
                if j % 5 == 4 {
                    v.sync().await.expect("sync vault");
                }
                if j == 7 {
                    v.checkpoint(true).await.expect("checkpoint vault");
                }
            }
        }));
    }
    for t in tasks {
        t.await.expect("join test task");
    }
    let refs: Vec<&Vault> = vaults.iter().collect();
    let d = assert_converged(&refs).await;
    assert_eq!(d.iter().filter(|l| l.starts_with("F /shared/w")).count(), 60);
    // Every writer created "common.txt" at least once without seeing the others: one keeps the
    // name, the others are renamed with a conflict suffix; no write is lost.
    let commons = d.iter().filter(|l| l.contains("/shared/common")).count();
    assert!(commons >= 1);
    let b: DynBackend = Arc::new(LocalFsBackend::new(dir.path()));
    let fresh = open(b, "fresh", clock).await;
    assert_eq!(dump(&fresh).await, d);
    assert!(fresh.verify(true).await.expect("verify vault").ok);
}

/// Long randomized run: `SD_FUZZ_SEEDS=200 cargo test --profile checks --test multi_client fuzz_many -- --ignored`.
#[tokio::test]
#[ignore = "long: run explicitly, see above"]
async fn fuzz_many() {
    let n: u64 = std::env::var("SD_FUZZ_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(50);
    for seed in 100..100 + n {
        eprintln!("seed {seed}");
        fuzz(seed, 2 + (seed % 3) as usize, 150, seed % 2 == 0).await;
    }
}

// ---------- storage rollback and key rotation ----------

fn names(mem: &MemoryBackend, prefix: &str) -> Vec<String> {
    mem.snapshot().into_keys().filter(|n| n.starts_with(prefix)).collect()
}

/// A storage provider that hides every checkpoint and serves only old logs, to a device that starts a new session:
/// its own logs were included in a checkpoint, so only the missing checkpoints give the rollback away.
#[tokio::test]
async fn rollback_that_hides_every_checkpoint_is_detected_and_not_made_permanent() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let local = MemoryLocalStore::new();
    drop(create(mem.clone(), clock.clone()).await);
    let a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
    a.write_file(Id::ZERO, "secret-plan", b"1", WriteOptions::default()).await.expect("write vault file");
    let old_logs = names(&mem, "logs/");
    clock.advance(1000);
    let doc = a.list(Id::ZERO).expect("list entries")[0].id;
    a.trash(&[doc]).await.expect("trash node");
    a.checkpoint(true).await.expect("checkpoint vault");
    drop(a);
    let complete = mem.snapshot();
    for n in names(&mem, "checkpoints/").into_iter().chain(names(&mem, "logs/").into_iter().filter(|n| !old_logs.contains(n))) {
        mem.delete(&n).await.expect("delete stored object");
    }

    let a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
    assert_eq!(a.list(Id::ZERO).expect("list entries").len(), 1, "the attack: the deleted file is back");
    assert!(a.rollback_suspected());
    assert!(!a.verify(false).await.expect("verify vault").ok);
    // The rolled-back state doesn't become the newest checkpoint, and nothing is deleted on its basis.
    assert!(a.checkpoint(false).await.expect("checkpoint vault").is_none());
    assert!(matches!(a.checkpoint(true).await, Err(sealdrive_core::Error::RollbackSuspected)));
    assert!(matches!(a.maintenance(MaintenanceOptions::default()).await, Err(sealdrive_core::Error::RollbackSuspected)));
    assert!(names(&mem, "checkpoints/").is_empty());

    // The storage recovers (a sync client that was late, for example): no trace is left.
    let rolled_back = mem.snapshot();
    mem.restore(complete);
    assert!(!a.sync().await.expect("sync vault").rollback_suspected);
    assert!(a.list(Id::ZERO).expect("list entries").is_empty());
    a.checkpoint(true).await.expect("checkpoint vault");
    drop(a);

    // The user restored a backup and says so: everything works again, in later sessions too.
    mem.restore(rolled_back);
    let a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
    assert!(a.rollback_suspected());
    a.accept_rollback().await.expect("accept vault rollback");
    assert!(!a.sync().await.expect("sync vault").rollback_suspected);
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    drop(a);
    let a = open_with(mem.clone(), "a", clock.clone(), local).await;
    assert!(!a.rollback_suspected());
    // A device that never saw the vault before has nothing to compare with.
    assert!(!open(mem.clone(), "new", clock).await.rollback_suspected());
}

/// Two devices on a storage that shows each of them its own branch of the vault, until both have a checkpoint of the same
/// generation. Returns the storage as B sees it, the clock, the two devices, and the objects of A that B doesn't see.
async fn two_branches(local: &Arc<MemoryLocalStore>) -> (Arc<MemoryBackend>, Arc<ManualClock>, Vault, Vault, BTreeMap<String, Arc<Vec<u8>>>) {
    let mem = MemoryBackend::new();
    let clock = clock();
    drop(create(mem.clone(), clock.clone()).await);
    let a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
    let b = open(mem.clone(), "b", clock.clone()).await;
    let common = mem.snapshot();
    a.write_file(Id::ZERO, "from a", b"1", WriteOptions::default()).await.expect("write vault file");
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    let branch_a = mem.snapshot().into_iter().filter(|(n, _)| !common.contains_key(n)).collect();
    mem.restore(common);
    clock.advance(1000);
    b.write_file(Id::ZERO, "from b", b"2", WriteOptions::default()).await.expect("write vault file");
    b.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    (mem, clock, a, b, branch_a)
}

/// The generation of the other branch is as high as the one device A has seen, and a checkpoint had included A's change:
/// neither gave the rollback away before.
#[tokio::test]
async fn a_rollback_to_the_branch_of_another_device_is_detected() {
    for restart in [false, true] {
        let local = MemoryLocalStore::new();
        let (mem, clock, mut a, b, _) = two_branches(&local).await;
        if restart {
            drop(a);
            a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
        }
        assert!(a.sync().await.expect("sync vault").rollback_suspected, "restart: {restart}");
        assert!(matches!(a.checkpoint(true).await, Err(sealdrive_core::Error::RollbackSuspected)));

        // B goes on, for longer than the grace period. The warning stays until the user decides.
        for i in 0..5 {
            clock.advance(days(4));
            b.create_folder(Id::ZERO, &format!("day {i}")).await.expect("create folder");
            b.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            assert!(a.sync().await.expect("sync vault").rollback_suspected);
        }
        drop(a);
        a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
        assert!(a.rollback_suspected());
        a.accept_rollback().await.expect("accept vault rollback");
        assert!(!a.sync().await.expect("sync vault").rollback_suspected);
        a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
        assert!(!b.sync().await.expect("sync vault").rollback_suspected);
        assert_converged(&[&a, &b]).await;
        drop(a);
        assert!(!open_with(mem.clone(), "a", clock.clone(), local.clone()).await.rollback_suspected());
    }
}

/// The storage keeps showing A's checkpoint, but B has a newer one, and A's log is missing: its change is nowhere.
#[tokio::test]
async fn a_hidden_change_is_detected_when_only_its_checkpoint_is_left() {
    for merged_before in [false, true] {
        let local = MemoryLocalStore::new();
        let (mem, clock, a, b, branch_a) = two_branches(&local).await;
        b.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written"); // a higher generation than A's
        let mut all = mem.snapshot();
        all.extend(branch_a.clone());
        mem.restore(all);
        if merged_before {
            // Late objects of another device are not a rollback.
            assert!(!a.sync().await.expect("sync vault").rollback_suspected);
            assert_eq!(a.list(Id::ZERO).expect("list entries").len(), 2);
        }
        drop(a);
        for n in branch_a.keys().filter(|n| n.starts_with("logs/")) {
            mem.delete(n).await.expect("delete stored object");
        }
        let a = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
        assert_eq!(a.list(Id::ZERO).expect("list entries").len(), 1);
        assert!(a.rollback_suspected(), "merged before: {merged_before}");

        // It comes back: no trace is left, and the change survives.
        let mut all = mem.snapshot();
        all.extend(branch_a);
        mem.restore(all);
        assert!(!a.sync().await.expect("sync vault").rollback_suspected);
        a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
        assert_eq!(assert_converged(&[&a, &b]).await.len(), 2);
    }
}

/// The storage was restored from a backup that has the last checkpoint, but not the changes made after it. What is gone
/// must not stay in the state of a device that saw it: it would come back on every device with its next checkpoint.
#[tokio::test]
async fn accepting_a_rollback_forgets_the_changes_that_are_gone() {
    let (mem, clock, a, b) = pair().await;
    a.write_file(Id::ZERO, "kept", &data(1, 40_000), WriteOptions::default()).await.expect("write vault file");
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    clock.advance(5);
    a.write_file(Id::ZERO, "kept too", &data(2, 40_000), WriteOptions::default()).await.expect("write vault file");
    let backup = mem.snapshot();
    clock.advance(5);
    a.write_file(Id::ZERO, "gone", &data(3, 40_000), WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    b.write_file(Id::ZERO, "gone too", &data(4, 40_000), WriteOptions::default()).await.expect("write vault file");
    a.sync().await.expect("sync vault");
    assert_eq!(a.list(Id::ZERO).expect("list entries").len(), 4);

    mem.restore(backup.clone());
    let listed = |v: &Vault| v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect::<Vec<_>>();
    for v in [&a, &b] {
        assert!(v.sync().await.expect("sync vault").rollback_suspected);
        v.accept_rollback().await.expect("accept vault rollback");
        assert_eq!(listed(v), ["kept", "kept too"]);
        assert!(!v.sync().await.expect("sync vault").rollback_suspected);
        assert!(v.verify(true).await.expect("verify vault").ok);
    }
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    assert_converged(&[&a, &b, &open(mem.clone(), "new", clock.clone()).await]).await;
    // Both still save.
    b.write_file(Id::ZERO, "after", b"x", WriteOptions::default()).await.expect("write vault file");
    assert_converged(&[&a, &b]).await;

    // Same with a backup made before the checkpoint in use.
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    b.sync().await.expect("sync vault");
    mem.restore(backup);
    for v in [&a, &b] {
        assert!(v.sync().await.expect("sync vault").rollback_suspected);
        v.accept_rollback().await.expect("accept vault rollback");
        assert_eq!(listed(v), ["kept", "kept too"]);
    }
    assert_converged(&[&a, &b, &open(mem, "new 2", clock).await]).await;
}

/// Only the current state is in memory, so accepting reads the checkpoint again. If its index is gone, the device uses
/// the best one that is left, like a device that opens the vault. If storage can't be reached, nothing changes.
#[tokio::test]
async fn accepting_a_rollback_reads_the_checkpoint_again() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    a.write_file(Id::ZERO, "kept", &data(1, 40_000), WriteOptions::default()).await.expect("write vault file");
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    clock.advance(5);
    a.write_file(Id::ZERO, "kept too", &data(2, 40_000), WriteOptions::default()).await.expect("write vault file");
    let before = mem.snapshot();
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    let index: Vec<String> = names(&mem, "packs/").into_iter().filter(|n| !before.contains_key(n)).collect();
    assert!(!index.is_empty());
    let backup = mem.snapshot();
    drop(a);
    let listed = |v: &Vault| v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect::<Vec<_>>();

    // The number of storage calls that succeed after the rollback: none, then one more each time, until accepting works.
    let mut accepted = false;
    for calls in 0..100 {
        mem.restore(backup.clone());
        let switch = Arc::new(SwitchBackend { inner: mem.clone(), left: std::sync::atomic::AtomicUsize::new(usize::MAX) });
        let a = open_with(switch.clone(), "a", clock.clone(), MemoryLocalStore::new()).await;
        clock.advance(5);
        a.write_file(Id::ZERO, "gone", &data(3, 40_000), WriteOptions::default()).await.expect("write vault file");
        mem.restore(backup.clone());
        assert!(a.sync().await.expect("sync vault").rollback_suspected);
        switch.left.store(calls, std::sync::atomic::Ordering::SeqCst);
        let result = a.accept_rollback().await;
        switch.left.store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        if result.is_ok() {
            accepted = true;
            assert_eq!(listed(&a), ["kept", "kept too"]);
            break;
        }
        assert_eq!(listed(&a), ["gone", "kept", "kept too"], "after {calls} calls");
        assert!(a.rollback_suspected());
        a.accept_rollback().await.expect("accept vault rollback");
        assert_eq!(listed(&a), ["kept", "kept too"]);
    }
    assert!(accepted);

    mem.restore(backup);
    let a = open_with(mem.clone(), "a", clock.clone(), MemoryLocalStore::new()).await;
    clock.advance(5);
    let complete = mem.snapshot();
    a.write_file(Id::ZERO, "gone", &data(3, 40_000), WriteOptions::default()).await.expect("write vault file");
    mem.restore(complete);
    for n in &index {
        mem.delete(n).await.expect("delete stored object");
    }
    assert!(a.sync().await.expect("sync vault").rollback_suspected);
    a.accept_rollback().await.expect("accept vault rollback");
    assert_eq!(listed(&a), ["kept", "kept too"]);
    assert!(!a.sync().await.expect("sync vault").rollback_suspected);
    assert_converged(&[&a, &open(mem, "new", clock).await]).await;
}

/// Storage that becomes unreachable after a number of calls.
struct SwitchBackend {
    inner: Arc<MemoryBackend>,
    left: std::sync::atomic::AtomicUsize,
}

impl SwitchBackend {
    fn check(&self) -> StorageResult<()> {
        let left = self.left.load(std::sync::atomic::Ordering::SeqCst);
        if left == 0 {
            return Err(StorageError::Unavailable("offline".into()));
        }
        self.left.store(left - 1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait::async_trait]
impl Backend for SwitchBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.check()?;
        self.inner.put(name, data).await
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

/// The master key leaked and was rotated on another device: a session with the old keys must not encrypt anything
/// more with them, and its maintenance must not delete the data it can no longer read.
#[tokio::test]
async fn retired_keys_are_not_used_after_a_rotation() {
    let (mem, clock, a, b) = pair().await;
    let f = a.write_file(Id::ZERO, "f", &data(1, 40_000), WriteOptions::default()).await.expect("write vault file");
    b.sync().await.expect("sync vault");
    let bundle = b.export_key_bundle();
    let pw = |p: &str| SlotSpec::Password { password: p.into(), argon: Argon2Params::TEST_ONLY };
    a.rotate_master_key(vec![pw("rotated")]).await.expect("rotate vault key");
    a.migrate().await.expect("migrate vault");
    let before = mem.snapshot();

    assert!(b.sync().await.expect("sync vault").needs_reunlock);
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), data(1, 40_000), "still readable");
    let stale = |r: Result<(), sealdrive_core::Error>| assert!(matches!(r, Err(sealdrive_core::Error::UnknownKeyEpoch)), "{r:?}");
    stale(b.write_file(Id::ZERO, "new", &data(2, 40_000), WriteOptions::default()).await.map(drop));
    stale(b.write_file(Id::ZERO, "f", &data(3, 40_000), nv()).await.map(drop));
    stale(b.create_folder(Id::ZERO, "d").await.map(drop));
    stale(b.rename(f, "g").await);
    stale(b.trash(&[f]).await);
    stale(b.checkpoint(true).await.map(drop));
    stale(b.migrate().await.map(drop));
    stale(b.add_key_slot(pw("x"), None).await.map(drop));
    stale(b.rotate_master_key(vec![pw("x")]).await.map(drop));
    stale(b.remove_key_slot(a.key_slots().await.expect("list key slots")[0].id).await);
    assert!(b.checkpoint(false).await.expect("checkpoint vault").is_none());
    assert!(b.verify(false).await.expect("verify vault").needs_reunlock);
    for _ in 0..4 {
        clock.advance(days(15));
        stale(b.maintenance(MaintenanceOptions::default()).await.map(drop));
    }
    assert_eq!(mem.snapshot(), before, "nothing written, nothing deleted");
    drop(b);

    // Remembered keys don't unlock any more; the new password does, and everything is still there.
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let r = locked.unlock(Credential::KeyBundle(bundle.to_vec()), MemoryLocalStore::new(), opts("b", clock.clone())).await;
    stale(r.map(drop));
    let b = locked.unlock(Credential::Password("rotated".into()), MemoryLocalStore::new(), opts("b", clock.clone())).await.expect("unlock vault");
    assert_eq!(b.read_file(f, None).await.expect("read vault file"), data(1, 40_000));
    b.create_folder(Id::ZERO, "d").await.expect("create folder");
    assert!(b.verify(true).await.expect("verify vault").ok);
}

/// Holds the first key-slot upload until released.
struct HoldSlotPut {
    inner: Arc<MemoryBackend>,
    gate: std::sync::Mutex<Option<futures_channel::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl Backend for HoldSlotPut {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        let gate = if name.starts_with("keys/") { self.gate.lock().expect("test mutex is not poisoned").take() } else { None };
        if let Some(rx) = gate {
            rx.await.expect("release the slot upload");
        }
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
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

/// Two devices rotate the master key at the same time: one gives up, and nobody writes with a key the other can't read.
#[tokio::test]
async fn concurrent_rotations_do_not_split_the_vault() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let first = create(mem.clone(), clock.clone()).await;
    let f = first.write_file(Id::ZERO, "f", b"data", WriteOptions::default()).await.expect("write vault file");
    drop(first);
    let (tx, rx) = futures_channel::oneshot::channel();
    let a = open(Arc::new(HoldSlotPut { inner: mem.clone(), gate: std::sync::Mutex::new(Some(rx)) }), "a", clock.clone()).await;
    let b = open(mem.clone(), "b", clock.clone()).await;
    let pw = |p: &str| vec![SlotSpec::Password { password: p.into(), argon: Argon2Params::TEST_ONLY }];
    let (ra, rb) = tokio::join!(a.rotate_master_key(pw("a")), async {
        let r = b.rotate_master_key(pw("b")).await;
        tx.send(()).expect("release the other rotation");
        r
    });
    assert!(rb.expect("rotate vault key").problem.is_none());
    assert!(ra.is_err());
    assert_eq!(a.write_epoch(), 1);
    assert_eq!(a.key_slots().await.expect("list key slots").len(), 1, "only the winner's slot is left");
    assert!(a.sync().await.expect("sync vault").needs_reunlock);
    assert!(matches!(a.write_file(Id::ZERO, "g", b"x", WriteOptions::default()).await, Err(sealdrive_core::Error::UnknownKeyEpoch)));
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let c = locked.unlock(Credential::Password("b".into()), MemoryLocalStore::new(), opts("c", clock.clone())).await.expect("unlock vault");
    assert_eq!(c.read_file(f, None).await.expect("read vault file"), b"data");
}

/// The master key is replaced on two computers before their folder is synchronized. Neither can read what the other one
/// writes from then on, but nothing is deleted, and each new password opens its part of the vault on every device.
#[tokio::test]
async fn keys_replaced_on_two_devices_before_they_sync_lose_nothing() {
    for long_absence in [false, true] {
        let clock = clock();
        let world = SimWorld::new(2, clock.clone(), 7, 600_000, false);
        let (la, lb) = (MemoryLocalStore::new(), MemoryLocalStore::new());
        let a = Vault::create(world.view(0), la.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
        let shared = a.write_file(Id::ZERO, "shared", &data(1, 40_000), nv()).await.expect("write vault file");
        a.checkpoint(true).await.expect("checkpoint vault");
        world.propagate_all();
        let b = open_with(world.view(1), "b", clock.clone(), lb.clone()).await;
        world.set_offline(1, true);
        let pw = |p: &str| vec![SlotSpec::Password { password: p.into(), argon: Argon2Params::TEST_ONLY }];
        a.rotate_master_key(pw("a")).await.expect("rotate vault key");
        a.migrate().await.expect("migrate vault");
        let fa = a.write_file(Id::ZERO, "a", &data(2, 40_000), nv()).await.expect("write vault file");
        clock.advance(60_000);
        b.rotate_master_key(pw("b")).await.expect("rotate vault key");
        let fb = b.write_file(Id::ZERO, "b", &data(3, 40_000), nv()).await.expect("write vault file");
        if long_absence {
            // Long enough for what the first computer replaced to be deleted.
            for _ in 0..30 {
                clock.advance(days(1));
                a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            }
        }
        world.set_offline(1, false);
        for _ in 0..60 {
            clock.advance(days(1));
            world.propagate_all();
            for v in [&a, &b] {
                assert!(v.sync().await.expect("sync vault").needs_reunlock);
                assert!(matches!(v.maintenance(MaintenanceOptions::default()).await, Err(sealdrive_core::Error::UnknownKeyEpoch)));
            }
        }
        for (password, file, content) in [("a", fa, 2), ("b", fb, 3), ("a", fa, 2)] {
            for local in [MemoryLocalStore::new(), la.clone(), lb.clone()] {
                let locked = LockedVault::open(world.view(0)).await.expect("open vault");
                let v = locked.unlock(Credential::Password(password.into()), local, opts("c", clock.clone())).await.expect("unlock vault");
                assert_eq!(v.read_file(file, None).await.expect("read vault file"), data(content, 40_000));
                if password == "a" || !long_absence {
                    assert_eq!(v.read_file(shared, None).await.expect("read vault file"), data(1, 40_000));
                }
            }
        }
    }
}

/// The same with the same new password, which then opens both parts: each computer goes on with its own files.
#[tokio::test]
async fn the_same_new_password_opens_the_part_that_each_device_wrote() {
    let clock = clock();
    let world = SimWorld::new(2, clock.clone(), 7, 600_000, false);
    let (la, lb) = (MemoryLocalStore::new(), MemoryLocalStore::new());
    let a = Vault::create(world.view(0), la.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    world.propagate_all();
    let b = open_with(world.view(1), "b", clock.clone(), lb.clone()).await;
    for (v, name) in [(&a, "a"), (&b, "b")] {
        v.rotate_master_key(vec![SlotSpec::Password { password: PASSWORD.into(), argon: Argon2Params::TEST_ONLY }]).await.expect("rotate vault key");
        v.write_file(Id::ZERO, name, name.as_bytes(), nv()).await.expect("write vault file");
    }
    world.propagate_all();
    // Twice: opening one part must not close the other.
    for _ in 0..2 {
        for (i, (local, name)) in [(&la, "a"), (&lb, "b")].into_iter().enumerate() {
            let v = open_with(world.view(i), name, clock.clone(), local.clone()).await;
            assert!(v.needs_reunlock());
            assert_eq!(v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect::<Vec<_>>(), [name]);
        }
    }
}

/// Changing the password with a rotation revokes the old one, and the key bundles saved by devices, at once.
#[tokio::test]
async fn a_password_change_with_rotation_revokes_old_credentials() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let f = a.write_file(Id::ZERO, "f", b"data", WriteOptions::default()).await.expect("write vault file");
    let bundle = a.export_key_bundle();
    let old_slots: Vec<_> = mem.snapshot().into_iter().filter(|(n, _)| n.starts_with("keys/")).collect();
    let r = a.change_password_and_rotate("new", Argon2Params::TEST_ONLY, vec![]).await.expect("change password");
    assert!(r.problem.is_none());
    assert!(a.write_epoch() > 1);
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let r = locked.unlock(Credential::KeyBundle(bundle.to_vec()), MemoryLocalStore::new(), opts("b", clock.clone())).await;
    assert!(matches!(r, Err(sealdrive_core::Error::UnknownKeyEpoch)), "a saved bundle is refused before any migration");
    // A copy of the old slot kept by the provider unlocks only what it already could, and can't write.
    for (name, bytes) in &old_slots {
        mem.put(name, bytes.to_vec()).await.expect("write stored object");
    }
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let old = locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), opts("b", clock.clone())).await.expect("unlock vault");
    assert!(old.needs_reunlock());
    assert!(old.write_file(Id::ZERO, "g", b"x", WriteOptions::default()).await.is_err());
    let new = locked.unlock(Credential::Password("new".into()), MemoryLocalStore::new(), opts("c", clock.clone())).await.expect("unlock vault");
    assert_eq!(new.read_file(f, None).await.expect("read vault file"), b"data");
}

/// A provider that kept a key slot from before the rotation, and serves only the vault of that time.
#[tokio::test]
async fn an_old_key_slot_is_refused_by_a_device_that_knows_the_new_keys() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let old = mem.snapshot();
    // The user kept the same password.
    a.rotate_master_key(vec![SlotSpec::Password { password: PASSWORD.into(), argon: Argon2Params::TEST_ONLY }]).await.expect("rotate vault key");
    a.migrate().await.expect("migrate vault");
    let local = MemoryLocalStore::new();
    assert_eq!(open_with(mem.clone(), "b", clock.clone(), local.clone()).await.write_epoch(), a.write_epoch());

    // Both slots there (a rotation interrupted before it deleted the old one): the newest keys are used.
    for (name, bytes) in old.iter().filter(|(n, _)| n.starts_with("keys/")) {
        mem.put(name, bytes.to_vec()).await.expect("write stored object");
    }
    for i in 0..3 {
        assert_eq!(open(mem.clone(), &format!("c{i}"), clock.clone()).await.write_epoch(), a.write_epoch());
    }

    mem.restore(old);
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    let r = locked.unlock(Credential::Password(PASSWORD.into()), local, opts("b", clock)).await;
    assert!(matches!(r.map(drop), Err(sealdrive_core::Error::UnknownKeyEpoch)));
}

#[tokio::test]
async fn a_checkpoint_with_a_later_commit_is_not_a_receipt_for_a_missing_one() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let local = MemoryLocalStore::new();
    let laptop = open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await;
    let before = names(&mem, "logs/");
    laptop.create_folder(Id::ZERO, "missing").await.expect("create folder");
    let missing = names(&mem, "logs/").into_iter().find(|n| !before.contains(n)).expect("find new log");
    laptop.create_folder(Id::ZERO, "later").await.expect("create folder");
    drop(laptop);
    let log = mem.get(&missing).await.expect("read stored object");
    mem.remove(&missing);
    a.checkpoint(true).await.expect("checkpoint vault");
    clock.advance(days(60));
    let back = open_with(mem.clone(), "laptop", clock.clone(), local).await;
    assert!(back.rollback_suspected());
    mem.put(&missing, log).await.expect("write stored object");
    assert!(!back.sync().await.expect("sync vault").rollback_suspected);
    assert_eq!(back.list(Id::ZERO).expect("list entries").len(), 2);
}

#[tokio::test]
async fn a_device_back_after_weeks_does_not_suspect_a_rollback() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let (away, asleep) = (MemoryLocalStore::new(), MemoryLocalStore::new());
    let closed = open_with(mem.clone(), "closed", clock.clone(), away.clone()).await;
    closed.write_file(Id::ZERO, "from the laptop", b"1", WriteOptions::default()).await.expect("write vault file");
    drop(closed);
    let sleeping = open_with(mem.clone(), "asleep", clock.clone(), asleep.clone()).await;
    let f = sleeping.write_file(Id::ZERO, "deleted later", b"2", WriteOptions::default()).await.expect("write vault file");
    a.sync().await.expect("sync vault");
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    for i in 0..60 {
        clock.advance(days(1));
        a.create_folder(Id::ZERO, &format!("day {i}")).await.expect("create folder");
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    let back = open_with(mem.clone(), "closed", clock.clone(), away.clone()).await;
    assert!(!back.rollback_suspected());
    // Same for an app that stayed open, which must not bring back what was deleted since either.
    assert!(!sleeping.sync().await.expect("sync vault").rollback_suspected);
    assert_converged(&[&a, &back, &sleeping]).await;
    assert!(sleeping.stat(f).is_err());

    // A recent change that disappears is still noticed.
    let snap = mem.snapshot();
    back.write_file(Id::ZERO, "new", b"3", WriteOptions::default()).await.expect("write vault file");
    drop(back);
    mem.restore(snap);
    assert!(open_with(mem, "closed", clock, away).await.rollback_suspected());
}

// ---------- partial views, interrupted changes ----------

/// Hides some objects (a sync client that hasn't downloaded them yet), fails to read others, refuses writes.
#[derive(Default)]
struct PartialView {
    inner: Option<DynBackend>,
    hidden: std::sync::Mutex<Vec<String>>,
    unreadable: std::sync::Mutex<Vec<String>>,
    read_only: std::sync::atomic::AtomicBool,
    uploads_fail: std::sync::atomic::AtomicBool,
    damage_next: std::sync::Mutex<Option<&'static str>>,
}

impl PartialView {
    fn new(inner: DynBackend) -> Arc<Self> {
        Arc::new(Self { inner: Some(inner), ..Default::default() })
    }
    fn inner(&self) -> &DynBackend {
        self.inner.as_ref().expect("test backend initialized")
    }
    fn is_hidden(&self, name: &str) -> bool {
        self.hidden.lock().expect("test mutex is not poisoned").iter().any(|n| n == name)
    }
    fn check(&self, name: &str) -> StorageResult<()> {
        if self.is_hidden(name) {
            return Err(StorageError::NotFound(name.into()));
        }
        if self.unreadable.lock().expect("test mutex is not poisoned").iter().any(|n| n == name) {
            Err(StorageError::Unavailable("timeout".into()))
        } else {
            Ok(())
        }
    }
    fn check_write(&self, name: &str) -> StorageResult<()> {
        if self.uploads_fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StorageError::Unavailable("timeout".into()));
        }
        if self.read_only.load(std::sync::atomic::Ordering::SeqCst) { Err(StorageError::PermissionDenied(name.into())) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl Backend for PartialView {
    async fn put(&self, name: &str, mut data: Vec<u8>) -> StorageResult<()> {
        self.check_write(name)?;
        {
            let mut next = self.damage_next.lock().expect("test mutex is not poisoned");
            if next.is_some_and(|prefix| name.starts_with(prefix)) {
                *next = None;
                *data.last_mut().expect("test buffer is nonempty") ^= 1;
            }
        }
        self.inner().put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.check(name)?;
        self.inner().get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.check(name)?;
        self.inner().get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        if self.is_hidden(name) { Ok(None) } else { self.inner().head(name).await }
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        Ok(self.inner().list(prefix).await?.into_iter().filter(|(n, _)| !self.is_hidden(n)).collect())
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.check_write(name)?;
        self.inner().delete(name).await
    }
}

fn is_pending<T>(r: Result<T, sealdrive_core::Error>) -> bool {
    matches!(r, Err(sealdrive_core::Error::ContentPending))
}

#[tokio::test]
async fn verify_checks_the_winner_and_its_fallback_even_when_cached() {
    let (mem, clock, a, _) = pair().await;
    let parent = names(&mem, "packs/");
    a.write_file(Id::ZERO, "only file", b"data", WriteOptions::default()).await.expect("write vault file");
    let before = names(&mem, "packs/");
    a.checkpoint(true).await.expect("checkpoint vault");
    let winner: Vec<_> = names(&mem, "packs/").into_iter().filter(|p| !before.contains(p)).collect();
    clock.advance(days(16));
    a.maintenance(MaintenanceOptions { checkpoint: false, compact: false, ..Default::default() }).await.expect("run vault maintenance");
    assert!(names(&mem, "logs/").is_empty());

    let view = PartialView::new(mem);
    *view.hidden.lock().expect("test mutex is not poisoned") = winner.clone();
    let b = open(view.clone(), "replica", clock).await;
    assert!(b.list(Id::ZERO).expect("list entries").is_empty());
    for missing in [winner.clone(), parent, winner] {
        *view.hidden.lock().expect("test mutex is not poisoned") = missing;
        for full in [false, true] {
            let report = b.verify(full).await.expect("verify vault");
            assert!(report.incomplete && !report.ok, "{report:?}");
            assert_eq!(report.unreadable_checkpoints, 1);
        }
        view.hidden.lock().expect("test mutex is not poisoned").clear();
        assert!(b.verify(true).await.expect("verify vault").ok);
        assert_eq!(b.list(Id::ZERO).expect("list entries").len(), 1);
    }
}

#[tokio::test]
async fn a_failed_read_during_dedup_is_not_treated_as_permanent_damage() {
    let (mem, clock, a, _) = pair().await;
    let before = names(&mem, "packs/");
    let old = a.write_file(Id::ZERO, "old", b"data", nv()).await.expect("write vault file");
    let large = data(89, 200_000);
    a.write_file(Id::ZERO, "large", &large, nv()).await.expect("write vault file");
    let view = PartialView::new(mem.clone());
    let b = open(view.clone(), "b", clock).await;
    *view.unreadable.lock().expect("test mutex is not poisoned") = names(&mem, "packs/").into_iter().filter(|n| !before.contains(n)).collect();
    assert!(matches!(b.write_file(Id::ZERO, "new", b"data", nv()).await, Err(sealdrive_core::Error::Storage(StorageError::Unavailable(_)))));
    let mut upload = b.begin_upload(Id::ZERO, "partial", nv()).expect("begin file upload");
    assert!(upload.write(&large).await.is_err());
    view.unreadable.lock().expect("test mutex is not poisoned").clear();
    assert!(upload.finish().await.is_err());
    assert!(b.resolve_path("/partial").is_err());
    assert_eq!(b.read_file(old, None).await.expect("read vault file"), b"data");
    assert!(b.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn a_damaged_new_slot_never_replaces_a_working_unlock_method() {
    let (mem, clock, a, _) = pair().await;
    let id = a.write_file(Id::ZERO, "original", b"original", nv()).await.expect("write vault file");
    let slot = a.key_slots().await.expect("list key slots")[0].id;
    let view = PartialView::new(mem.clone());
    let b = open(view.clone(), "b", clock.clone()).await;
    *view.damage_next.lock().expect("test mutex is not poisoned") = Some("keys/");
    assert!(b.change_password(slot, "new", Argon2Params::TEST_ONLY).await.is_err());
    *view.damage_next.lock().expect("test mutex is not poisoned") = Some("keys/");
    assert!(b.rotate_master_key(vec![SlotSpec::Recovery]).await.is_err());
    assert_eq!(b.write_epoch(), 1);
    assert_eq!(names(&mem, "keys/").len(), 1);
    assert_eq!(open(mem, "fresh", clock).await.read_file(id, None).await.expect("read vault file"), b"original");
}

#[tokio::test]
async fn failed_repair_readback_does_not_retire_existing_locations() {
    let (mem, clock, a, _) = pair().await;
    let before = names(&mem, "packs/");
    let original = a.write_file(Id::ZERO, "original", b"source", nv()).await.expect("write vault file");
    let pack = names(&mem, "packs/").into_iter().find(|p| !before.contains(p)).expect("find stored pack");
    let view = PartialView::new(mem.clone());
    let b = open(view.clone(), "b", clock.clone()).await;
    *view.hidden.lock().expect("test mutex is not poisoned") = vec![pack];
    *view.damage_next.lock().expect("test mutex is not poisoned") = Some("packs/");
    assert!(matches!(b.write_file(Id::ZERO, "new", b"source", nv()).await, Err(sealdrive_core::Error::Integrity(_))));
    let fresh = open(mem, "fresh", clock).await;
    assert!(fresh.resolve_path("/new").is_err());
    assert_eq!(fresh.read_file(original, None).await.expect("read vault file"), b"source");
    assert!(fresh.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn verified_writes_are_read_back_before_the_change_is_published() {
    let (mem, clock, a, _) = pair().await;
    let original = a.write_file(Id::ZERO, "f", b"before", nv()).await.expect("write vault file");
    a.set_setting("writes.verify", SettingValue::Bool(true)).await.expect("set vault option");
    // A setting of the vault: it applies to every device.
    let view = PartialView::new(mem.clone());
    let b = open(view.clone(), "b", clock.clone()).await;
    let logs = names(&mem, "logs/");

    *view.damage_next.lock().expect("test mutex is not poisoned") = Some("packs/");
    assert!(matches!(b.write_file(Id::ZERO, "f", b"after", nv()).await, Err(sealdrive_core::Error::Integrity(_))));
    assert_eq!(names(&mem, "logs/"), logs, "nothing was published");
    let fresh = open(mem.clone(), "fresh", clock.clone()).await;
    assert_eq!(fresh.read_file(original, None).await.expect("read vault file"), b"before");
    assert!(fresh.verify(true).await.expect("verify vault").ok);

    // The second attempt doesn't reuse what the first one has damaged.
    b.write_file(Id::ZERO, "f", b"after", nv()).await.expect("write vault file");
    let fresh = open(mem.clone(), "fresh", clock).await;
    assert_eq!(fresh.read_file(original, None).await.expect("read vault file"), b"after");
    assert!(fresh.verify(true).await.expect("verify vault").ok);

    // Without the option, only a later check finds the damage.
    b.set_setting("writes.verify", SettingValue::Bool(false)).await.expect("set vault option");
    *view.damage_next.lock().expect("test mutex is not poisoned") = Some("packs/");
    b.write_file(Id::ZERO, "g", b"not checked", nv()).await.expect("write vault file");
    assert!(!b.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn verification_reads_cached_logs_until_a_checkpoint_covers_them() {
    let (mem, clock, a, _) = pair().await;
    let before = names(&mem, "logs/");
    a.create_folder(Id::ZERO, "only in the log").await.expect("create folder");
    let view = PartialView::new(mem.clone());
    let b = open(view.clone(), "replica", clock).await;
    assert_eq!(b.list(Id::ZERO).expect("list entries").len(), 1);
    *view.unreadable.lock().expect("test mutex is not poisoned") = names(&mem, "logs/").into_iter().filter(|n| !before.contains(n)).collect();
    for full in [true, false] {
        let report = b.verify(full).await.expect("verify vault");
        assert!(report.incomplete && !report.ok, "{report:?}");
        assert_eq!(report.unreadable_logs, 1);
    }
    a.checkpoint(true).await.expect("checkpoint vault");
    assert!(b.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn full_verification_reads_the_checkpoint_copy_when_all_pages_are_reused() {
    let (mem, _, a, _) = pair().await;
    let before = names(&mem, "packs/");
    a.checkpoint(true).await.expect("checkpoint vault");
    let copy = names(&mem, "packs/").into_iter().find(|p| !before.contains(p)).expect("find stored pack");
    mem.tamper(&copy, |data| data.truncate(data.len() - 1));
    assert!(a.verify(false).await.expect("verify vault").ok, "the index pages are still readable");
    let report = a.verify(true).await.expect("verify vault");
    assert!(!report.ok && !report.damaged_blobs.is_empty(), "{report:?}");
}

#[tokio::test]
async fn an_unlisted_fallback_checkpoint_does_not_lose_its_index_to_orphan_cleanup() {
    let (mem, clock, a, _) = pair().await;
    let fallback = names(&mem, "checkpoints/");
    let index = names(&mem, "packs/");
    a.create_folder(Id::ZERO, "changed").await.expect("create folder");
    a.checkpoint(true).await.expect("checkpoint vault");
    let view = PartialView::new(mem.clone());
    *view.hidden.lock().expect("test mutex is not poisoned") = fallback;
    let b = open(view.clone(), "late", clock.clone()).await;
    let opts = MaintenanceOptions { checkpoint: false, ..Default::default() };
    assert!(b.maintenance(opts.clone()).await.expect("run vault maintenance").orphan_cleanup_deferred);
    clock.advance(days(15));
    assert!(b.maintenance(opts.clone()).await.expect("run vault maintenance").orphan_cleanup_deferred);
    assert!(index.iter().all(|p| mem.names().contains(p)));
    view.hidden.lock().expect("test mutex is not poisoned").clear();
    assert!(!b.maintenance(opts).await.expect("run vault maintenance").orphan_cleanup_deferred);
    assert!(b.verify(true).await.expect("verify vault").ok);
}

/// The newest checkpoint arrived before the pack with its index, and the logs it includes are gone.
#[tokio::test]
async fn a_checkpoint_waiting_for_its_index_is_never_replaced_or_deleted() {
    let (mem, clock, a, b) = pair().await;
    a.write_file(Id::ZERO, "first", b"1", WriteOptions::default()).await.expect("write vault file");
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    let before = mem.names();
    a.write_file(Id::ZERO, "second", b"2", WriteOptions::default()).await.expect("write vault file");
    let packs = names(&mem, "packs/");
    let newest = format!("checkpoints/{}.chk", a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written"));
    let index: Vec<String> = names(&mem, "packs/").into_iter().filter(|n| !packs.contains(n)).collect();
    let newest = mem.names().into_iter().find(|n| n.starts_with(newest.trim_end_matches(".chk"))).expect("find checkpoint object");
    assert!(!index.is_empty() && !before.contains(&newest));
    for n in names(&mem, "logs/") {
        mem.remove(&n);
    }
    // Quiet for longer than the grace period.
    clock.advance(days(20));
    let local = MemoryLocalStore::new();
    let view = PartialView::new(mem.clone());
    *view.hidden.lock().expect("test mutex is not poisoned") = index.clone();
    let c = open_with(view.clone(), "c", clock.clone(), local.clone()).await;
    assert_eq!(c.list(Id::ZERO).expect("list entries").len(), 1, "the older checkpoint, for now");
    c.write_file(Id::ZERO, "third", b"3", WriteOptions::default()).await.expect("write vault file");
    for _ in 0..3 {
        clock.advance(days(1));
        assert!(c.checkpoint(false).await.expect("checkpoint vault").is_none());
        assert!(is_pending(c.checkpoint(true).await));
        assert!(is_pending(c.maintenance(MaintenanceOptions::default()).await));
        assert!(is_pending(c.automatic_maintenance(false).await));
        assert!(is_pending(c.migrate().await));
    }
    assert!(mem.names().contains(&newest));
    // The index arrives: nothing was lost, and everything works again.
    view.hidden.lock().expect("test mutex is not poisoned").clear();
    c.sync().await.expect("sync vault");
    assert_eq!(c.list(Id::ZERO).expect("list entries").len(), 3);
    c.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(assert_converged(&[&a, &b, &c]).await.len(), 3);

    // One whose index is lost for good doesn't block the vault for ever, not even when the app is restarted every day.
    drop(c);
    let packs = names(&mem, "packs/");
    a.create_folder(Id::ZERO, "changes the index").await.expect("create folder");
    a.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
    *view.hidden.lock().expect("test mutex is not poisoned") = names(&mem, "packs/").into_iter().filter(|n| !packs.contains(n)).collect();
    let mut blocked = 0;
    for _ in 0..20 {
        clock.advance(days(1));
        let c = open_with(view.clone(), "c", clock.clone(), local.clone()).await;
        blocked += usize::from(is_pending(c.maintenance(MaintenanceOptions::default()).await));
    }
    assert!((13..=15).contains(&blocked), "blocked for {blocked} days");
}

/// A request for a log fails: the packs that only this log uses look unused.
#[tokio::test]
async fn maintenance_waits_for_logs_it_could_not_read() {
    let (mem, clock, a, _b) = pair().await;
    let d = data(7, 60_000);
    let f = a.write_file(Id::ZERO, "old", &d, WriteOptions::default()).await.expect("write vault file");
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    clock.advance(days(15));
    a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance"); // condemns the pack
    clock.advance(days(15));
    let view = PartialView::new(mem.clone());
    let c = open(view.clone(), "c", clock.clone()).await;
    let logs = names(&mem, "logs/");
    // The same content again: it reuses the condemned pack.
    let b = open(mem.clone(), "b2", clock.clone()).await;
    let g = b.write_file(Id::ZERO, "again", &d, WriteOptions::default()).await.expect("write vault file");
    *view.unreadable.lock().expect("test mutex is not poisoned") = names(&mem, "logs/").into_iter().filter(|n| !logs.contains(n)).collect();
    let packs = names(&mem, "packs/");
    assert!(is_pending(c.maintenance(MaintenanceOptions::default()).await));
    assert_eq!(names(&mem, "packs/"), packs);
    view.unreadable.lock().expect("test mutex is not poisoned").clear();
    c.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(b.read_file(g, None).await.expect("read vault file"), d);
    assert_eq!(c.read_file(g, None).await.expect("read vault file"), d);
}

/// The network fails between the pack and the log, and the device comes back after the pack was deleted as an orphan.
#[tokio::test]
async fn an_interrupted_save_waits_for_its_missing_pack() {
    for weeks_later in [false, true] {
        let mem = MemoryBackend::new();
        let clock = clock();
        let a = create(mem.clone(), clock.clone()).await;
        let f = a.write_file(Id::ZERO, "f", &data(1, 40_000), WriteOptions::default()).await.expect("write vault file");
        let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
        drop(open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await);
        let before = names(&mem, "packs/");
        let crash: DynBackend = Arc::new(FaultBackend::new(mem.clone(), Some(1), true));
        let laptop = open_with(crash, "laptop", clock.clone(), local.clone()).await;
        assert!(laptop.write_file(Id::ZERO, "f", &data(2, 40_000), nv()).await.is_err());
        drop(laptop);
        let pack = names(&mem, "packs/").into_iter().find(|p| !before.contains(p)).expect("find stored pack");
        let backup = mem.get(&pack).await.expect("read stored object");
        if weeks_later {
            a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            clock.advance(days(21));
            assert_eq!(a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").orphans_deleted, 1);
        }
        let laptop = open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await;
        assert_converged(&[&a, &laptop]).await;
        let expected = data(if weeks_later { 1 } else { 2 }, 40_000);
        assert_eq!(a.read_file(f, None).await.expect("read vault file"), expected);
        assert!(local.list("vault/").await.expect("list entries").iter().all(|k| !k.contains("/journal/")));
        assert_eq!(laptop.recovery_pending(), usize::from(weeks_later));
        if weeks_later {
            let report = laptop.verify(true).await.expect("verify vault");
            assert!(report.incomplete && !report.ok && report.recovery_pending == 1);
            drop(laptop);
            let laptop = open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await;
            assert_eq!(laptop.recovery_pending(), 1);
            mem.put(&pack, backup).await.expect("write stored object");
            assert_eq!(laptop.sync().await.expect("sync vault").recovery_pending, 0);
            assert_eq!(open(mem.clone(), "fresh", clock.clone()).await.read_file(f, None).await.expect("read vault file"), data(2, 40_000));
            a.sync().await.expect("sync vault");
        }
        assert!(a.verify(true).await.expect("verify vault").ok);
    }
}

/// Same, for a save that reuses chunks of a pack that was deleted since.
#[tokio::test]
async fn an_interrupted_save_that_shares_deleted_chunks_is_retained_locally() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let d = data(3, 40_000);
    let f = a.write_file(Id::ZERO, "original", &d, WriteOptions::default()).await.expect("write vault file");
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    drop(open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await);
    // The whole content is already in the vault: only the log is written.
    let view = PartialView::new(mem.clone());
    view.uploads_fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let laptop = open_with(view, "laptop", clock.clone(), local.clone()).await;
    assert!(laptop.write_file(Id::ZERO, "same content", &d, WriteOptions::default()).await.is_err());
    drop(laptop);
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    for _ in 0..3 {
        clock.advance(days(15));
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    let laptop = open_with(mem.clone(), "laptop", clock.clone(), local.clone()).await;
    assert_converged(&[&a, &laptop]).await;
    assert!(laptop.list(Id::ZERO).expect("list entries").is_empty());
    assert!(local.list("vault/").await.expect("list entries").iter().all(|k| !k.contains("/journal/")));
    assert_eq!(laptop.sync().await.expect("sync vault").recovery_pending, 1);
    assert!(local.list("vault/").await.expect("list entries").iter().any(|k| k.contains("/recovery/")));
}

#[tokio::test]
async fn unreadable_journal_entries_are_preserved_but_never_published() {
    let (mem, clock, a, _) = pair().await;
    let local = MemoryLocalStore::new();
    let before = mem.snapshot();
    let prefix = format!("vault/{}", a.vault_id());
    local.put(&format!("{prefix}/journal/broken"), vec![0xff]).await.expect("write stored object");
    let v = open_with(mem.clone(), "returning", clock, local.clone()).await;
    assert_eq!(v.sync().await.expect("sync vault").recovery_pending, 1);
    assert_eq!(local.get(&format!("{prefix}/recovery/broken")).await.expect("read stored object"), Some(vec![0xff]));
    assert!(is_pending(v.rotate_master_key(vec![SlotSpec::Recovery]).await));
    assert_eq!(mem.snapshot(), before);
}

#[tokio::test]
async fn a_published_save_is_recognized_even_on_read_only_storage() {
    let (mem, clock, _, _) = pair().await;
    let local = MemoryLocalStore::new();
    let view = PartialView::new(mem.clone());
    let b = open_with(view.clone(), "writer", clock.clone(), local.clone()).await;
    view.uploads_fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(b.create_folder(Id::ZERO, "saved").await.is_err());
    let key = local.list("vault/").await.expect("list entries").into_iter().find(|key| key.contains("/journal/")).expect("find local journal");
    let bytes = local.get(&key).await.expect("read stored object").expect("stored object exists");
    view.uploads_fail.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(b.recover_journal().await.expect("recover local journal"), 1);
    assert_eq!(b.recovery_pending(), 0);
    assert!(b.resolve_path("/saved").is_ok());
    drop(b);

    // Crash after the final part reached storage but before the local journal was cleared.
    local.put(&key, bytes).await.expect("write stored object");
    view.read_only.store(true, std::sync::atomic::Ordering::SeqCst);
    let b = open_with(view, "writer", clock, local.clone()).await;
    assert_eq!(b.recovery_pending(), 0);
    assert!(b.last_sync_report().recovery_error.is_none());
    assert!(local.get(&key).await.expect("read stored object").is_none());
    assert!(b.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn an_already_checkpointed_save_is_not_republished_after_cleanup() {
    let (mem, clock, a, _) = pair().await;
    let local = MemoryLocalStore::new();
    let view = PartialView::new(mem.clone());
    let b = open_with(view.clone(), "writer", clock.clone(), local.clone()).await;
    view.uploads_fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(b.create_folder(Id::ZERO, "folder").await.is_err());
    let journal = local.list("vault/").await.expect("list entries").into_iter().find(|key| key.contains("/journal/")).expect("find local journal");
    let bytes = local.get(&journal).await.expect("read stored object").expect("stored object exists");
    view.uploads_fail.store(false, std::sync::atomic::Ordering::SeqCst);
    b.sync().await.expect("sync vault");
    drop(b);
    // Model a restart after publication but before the local journal deletion became durable.
    local.put(&journal, bytes).await.expect("write stored object");
    a.sync().await.expect("sync vault");
    let f = a.resolve_path("/folder").expect("resolve vault path");
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    for _ in 0..4 {
        a.checkpoint(true).await.expect("checkpoint vault");
        clock.advance(days(15));
        a.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    let before = mem.snapshot();
    let b = open_with(mem.clone(), "writer", clock, local.clone()).await;
    assert_eq!(b.recovery_pending(), 0);
    assert!(local.get(&journal).await.expect("read stored object").is_none());
    assert_eq!(mem.snapshot(), before);
    assert!(b.list(Id::ZERO).expect("list entries").is_empty());
}

#[tokio::test]
async fn an_interrupted_version_for_a_purged_file_stays_in_recovery() {
    let (mem, clock, a, _) = pair().await;
    let f = a.write_file(Id::ZERO, "file", b"old", nv()).await.expect("write vault file");
    let local = MemoryLocalStore::new();
    let crash = Arc::new(FaultBackend::new(mem.clone(), Some(1), true));
    let b = open_with(crash, "writer", clock.clone(), local.clone()).await;
    assert!(b.write_file(Id::ZERO, "file", b"new", nv()).await.is_err());
    drop(b);
    a.trash(&[f]).await.expect("trash node");
    a.purge(&[f]).await.expect("purge trashed node");
    let before = mem.snapshot();
    let b = open_with(mem.clone(), "writer", clock, local).await;
    assert_eq!(b.recovery_pending(), 1);
    assert_eq!(mem.snapshot(), before);
}

/// A read-only token or folder: the refused change must not keep the vault closed afterwards.
#[tokio::test]
async fn a_refused_change_does_not_block_the_next_unlock() {
    let (mem, clock, a, _b) = pair().await;
    let f = a.write_file(Id::ZERO, "f", b"1", WriteOptions::default()).await.expect("write vault file");
    let view = PartialView::new(mem.clone());
    view.read_only.store(true, std::sync::atomic::Ordering::SeqCst);
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    let c = open_with(view.clone(), "c", clock.clone(), local.clone()).await;
    let r = c.rename(f, "g").await;
    assert!(matches!(r, Err(sealdrive_core::Error::Storage(StorageError::PermissionDenied(_)))), "{r:?}");
    assert!(local.list("vault/").await.expect("list entries").iter().all(|k| !k.contains("/journal/")), "the change isn't made later either");
    drop(c);
    let c = open_with(view, "c", clock.clone(), local).await;
    assert_eq!(c.read_file(f, None).await.expect("read vault file"), b"1");
    assert_eq!(c.list(Id::ZERO).expect("list entries")[0].name, "f");
}

/// A change that an older version left in the journal, or that the network interrupted before the token was replaced.
#[tokio::test]
async fn a_change_that_cannot_be_published_does_not_block_the_unlock() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let f = a.write_file(Id::ZERO, "f", b"1", WriteOptions::default()).await.expect("write vault file");
    let local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    let view = PartialView::new(mem.clone());
    view.uploads_fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let c = open_with(view.clone(), "c", clock.clone(), local.clone()).await;
    assert!(c.rename(f, "g").await.is_err());
    drop(c);
    view.uploads_fail.store(false, std::sync::atomic::Ordering::SeqCst);
    view.read_only.store(true, std::sync::atomic::Ordering::SeqCst);
    let c = open_with(view.clone(), "c", clock.clone(), local.clone()).await;
    assert_eq!(c.list(Id::ZERO).expect("list entries")[0].name, "f");
    let pending = c.sync().await.expect("sync vault");
    assert_eq!(pending.recovery_pending, 1);
    assert!(pending.recovery_error.is_some());
    // Published as soon as it is possible.
    view.read_only.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(c.sync().await.expect("sync vault").recovery_pending, 0);
    assert_eq!(c.list(Id::ZERO).expect("list entries")[0].name, "g");
}
