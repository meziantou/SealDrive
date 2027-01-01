//! The daily cleanup reads little, and saves don't wait for its long reads. What changes during these reads is taken into
//! account before anything is deleted.

#![expect(clippy::expect_used, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use futures_channel::oneshot;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::localstore::{LocalStore as _, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, MemoryBackend, StorageResult};
use sealdrive_core::{Id, MaintenanceOptions, OnConflict, SlotSpec, Vault, WriteOptions};

type Matches = Box<dyn Fn(&str) -> bool + Send>;
/// Which objects, how many reads to let through, what tells that the next one was made, and what lets it go on.
type Held = (Matches, usize, oneshot::Sender<()>, oneshot::Receiver<()>);

/// A storage that counts reads, and where one of them can be held.
struct HeldBackend {
    inner: Arc<MemoryBackend>,
    held: Mutex<Option<Held>>,
    reads: AtomicUsize,
    /// The size of what `get_range` returned.
    bytes: AtomicUsize,
}

impl HeldBackend {
    fn new() -> (Arc<MemoryBackend>, Arc<Self>) {
        let inner = MemoryBackend::new();
        (inner.clone(), Arc::new(Self { inner, held: Mutex::new(None), reads: AtomicUsize::new(0), bytes: AtomicUsize::new(0) }))
    }

    /// Runs `during` while a read of one of these objects by `task` waits, after `skip` other ones.
    async fn during<T>(&self, objects: Vec<String>, skip: usize, task: impl Future<Output = T>, during: impl Future<Output = ()>) -> T {
        let ((reached, on_reached), (release, on_release)) = (oneshot::channel(), oneshot::channel());
        *self.held.lock().expect("lock test state") = Some((Box::new(move |name| objects.iter().any(|o| o == name)), skip, reached, on_release));
        let meanwhile = async {
            on_reached.await.expect("the read was made");
            tokio::time::timeout(Duration::from_secs(20), during).await.expect("doesn't wait for the read");
            release.send(()).expect("release the read");
        };
        futures_util::join!(Box::pin(task), Box::pin(meanwhile)).0
    }

    async fn read(&self, name: &str) {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let held = self.held.lock().expect("lock test state").take_if(|(matches, skip, ..)| {
            let is_held = matches(name) && *skip == 0;
            *skip = skip.saturating_sub(usize::from(matches(name)));
            is_held
        });
        if let Some((_, _, reached, release)) = held {
            reached.send(()).expect("tell that the read was made");
            release.await.expect("wait for the test");
        }
    }
}

#[async_trait::async_trait]
impl Backend for HeldBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.read(name).await;
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.read(name).await;
        let part = self.inner.get_range(name, offset, len).await?;
        self.bytes.fetch_add(part.len(), Ordering::Relaxed);
        Ok(part)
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

const fn only(task: &str) -> MaintenanceOptions {
    let [gc, compact, cleanup] = match task.as_bytes() {
        b"gc" => [true, false, false],
        b"compact" => [false, true, false],
        _ => [false, false, true],
    };
    MaintenanceOptions { retention: false, gc, compact, checkpoint: false, cleanup }
}

fn packs(mem: &MemoryBackend) -> Vec<String> {
    mem.names().into_iter().filter(|n| n.starts_with("packs/")).collect()
}

/// The packs added since `before`.
fn new_packs(mem: &MemoryBackend, before: &[String]) -> Vec<String> {
    packs(mem).into_iter().filter(|n| !before.contains(n)).collect()
}

async fn save(v: &Vault, name: &str) {
    let opts = WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() };
    v.write_file(Id::ZERO, name, name.as_bytes(), opts).await.expect("write vault file");
}

/// Two weeks pass, with the vault open every day: after a long absence, maintenance would wait.
async fn two_weeks(devices: &[&Vault], clock: &ManualClock) {
    for _ in 0..15 {
        clock.advance(days(1));
        for v in devices {
            v.sync().await.expect("sync vault");
        }
    }
}

/// A file "f" whose pack was just replaced, with a new key. Returns the file, its old packs and the new ones. The
/// pack has another file, "filler".
async fn replaced(mem: &MemoryBackend, v: &Vault, size: usize) -> (Id, Vec<String>, Vec<String>) {
    let before = packs(mem);
    let mut batch = v.batch();
    let f = batch.write_file(Id::ZERO, "f", &data(1, size), WriteOptions::default()).await.expect("write vault file");
    batch.write_file(Id::ZERO, "filler", &data(2, size), WriteOptions::default()).await.expect("write vault file");
    batch.commit().await.expect("commit batch");
    let old = new_packs(mem, &before);
    let slot = SlotSpec::Password { password: PASSWORD.into(), argon: Argon2Params::TEST_ONLY };
    v.rotate_master_key(vec![slot]).await.expect("rotate vault key");
    let before = packs(mem);
    v.maintenance(only("compact")).await.expect("run vault maintenance");
    let new = new_packs(mem, &before);
    v.checkpoint(true).await.expect("checkpoint vault");
    assert_eq!((old.len(), new.len()), (1, 1));
    (f, old, new)
}

#[tokio::test]
async fn the_daily_cleanup_does_not_read_every_index() {
    let ((mem, storage), clock) = (HeldBackend::new(), clock());
    let v = create(storage.clone(), clock.clone()).await;
    let paths: Vec<_> = (0..20_000).map(|i| vec![format!("folder {i}")]).collect();
    v.create_folders(Id::ZERO, &paths).await.expect("create folders");
    v.checkpoint(true).await.expect("checkpoint vault");
    for day in 0..20 {
        // A checkpoint is due when the last one is older than a day.
        clock.advance(days(1) + 60_000);
        for i in 0..5 {
            save(&v, &format!("{day} {i}")).await;
        }
        storage.reads.store(0, Ordering::Relaxed);
        v.automatic_maintenance(true).await.expect("run vault maintenance");
    }
    let checkpoints = mem.names().iter().filter(|n| n.starts_with("checkpoints/")).count();
    assert!(checkpoints >= 14);
    // About two for each checkpoint, and those that check the new one.
    let reads = storage.reads.load(Ordering::Relaxed);
    assert!(reads < 100, "{reads} reads, {checkpoints} checkpoints");
    assert!(open(mem, "fresh", clock).await.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn saves_do_not_wait_for_the_reads_of_the_cleanup() {
    let ((mem, storage), clock) = (HeldBackend::new(), clock());
    let v = create(storage.clone(), clock.clone()).await;
    let (f, old, new) = replaced(&mem, &v, 100_000).await;
    two_weeks(&[&v], &clock).await;
    let r = storage.during(new, 0, v.maintenance(only("gc")), save(&v, "during the check of the new packs")).await;
    assert_eq!(r.expect("run vault maintenance").packs_deleted, 1);
    assert!(!packs(&mem).contains(&old[0]));

    // The index of an older checkpoint.
    let mut indexes = Vec::new();
    for i in 0..3 {
        save(&v, &format!("{i}")).await;
        let before = packs(&mem);
        v.checkpoint(true).await.expect("checkpoint vault");
        indexes.extend(new_packs(&mem, &before));
    }
    let r = storage.during(indexes.clone(), 0, v.maintenance(only("gc")), save(&v, "during the search for leftovers")).await;
    r.expect("run vault maintenance");

    // The index of the last one, before the logs that it replaces are deleted.
    two_weeks(&[&v], &clock).await;
    let r = storage.during(indexes, 0, v.maintenance(only("cleanup")), save(&v, "during the check of the index")).await;
    let r = r.expect("run vault maintenance");
    assert!(r.logs_deleted > 0 && r.checkpoints_deleted > 0, "{r:?}");

    let fresh = open(mem, "fresh", clock).await;
    assert_eq!(fresh.read_file(f, None).await.expect("read vault file"), data(1, 100_000));
    assert_eq!(fresh.list(Id::ZERO).expect("list entries").len(), 8);
    assert!(fresh.verify(true).await.expect("verify vault").ok);
}

/// Another device moves the content to a third pack, which is damaged, after this one has read the second.
#[tokio::test]
async fn a_replacement_that_is_replaced_during_the_check_is_checked_again() {
    let ((mem, storage), clock) = (HeldBackend::new(), clock());
    let a = create(storage.clone(), clock.clone()).await;
    let (f, old, new) = replaced(&mem, &a, 900).await;
    let b = open(mem.clone(), "b", clock.clone()).await;
    two_weeks(&[&a, &b], &clock).await;
    let during = async {
        let before = packs(&mem);
        // The pack is half empty.
        b.set_setting("compaction.min_live_ratio", SettingValue::F64(0.8)).await.expect("set vault option");
        let filler = find(&b.list(Id::ZERO).expect("list entries"), "filler").id;
        b.trash(&[filler]).await.expect("trash node");
        b.purge(&[filler]).await.expect("purge trashed node");
        assert!(b.maintenance(only("compact")).await.expect("run vault maintenance").packs_compacted > 0);
        for p in new_packs(&mem, &before) {
            mem.tamper(&p, |d| (60..d.len()).step_by(50).for_each(|i| d[i] ^= 1));
        }
        a.sync().await.expect("sync vault");
    };
    // The header of the pack, then the only chunk of each file. The last read is held: the check is almost done.
    let r = storage.during(new, 2, a.maintenance(only("gc")), during).await.expect("run vault maintenance");
    assert!(r.packs_deleted == 0 && r.chunks_repaired > 0, "{r:?}");
    assert!(packs(&mem).contains(&old[0]));
    let fresh = open(mem, "fresh", clock).await;
    assert_eq!(fresh.read_file(f, None).await.expect("read vault file"), data(1, 900));
}

/// The log of an old save arrives while its packs are looked at as leftovers: they are used after all.
#[tokio::test]
async fn a_leftover_that_a_late_log_uses_is_kept() {
    let ((mem, storage), clock) = (HeldBackend::new(), clock());
    let a = create(storage.clone(), clock.clone()).await;
    let b = open(mem.clone(), "b", clock.clone()).await;
    let before = mem.names();
    let f = b.write_file(Id::ZERO, "late", &data(3, 50_000), WriteOptions::default()).await.expect("write vault file");
    let (logs, orphans): (Vec<_>, Vec<_>) = mem.names().into_iter().filter(|n| !before.contains(n)).partition(|n| n.starts_with("logs/"));
    let mut late = Vec::new();
    for log in logs {
        late.push((log.clone(), mem.get(&log).await.expect("read log")));
        mem.remove(&log);
    }
    a.sync().await.expect("sync vault");
    assert!(a.maintenance(only("gc")).await.expect("run vault maintenance").orphans_recorded > 0);
    two_weeks(&[&a], &clock).await;
    let during = async {
        for (name, log) in late {
            mem.put(&name, log).await.expect("store log");
        }
        a.sync().await.expect("sync vault");
    };
    let r = storage.during(orphans.clone(), 0, a.maintenance(only("gc")), during).await.expect("run vault maintenance");
    assert_eq!(r.orphans_deleted, 0);
    assert!(orphans.iter().all(|p| packs(&mem).contains(p)));
    assert_eq!(a.read_file(f, None).await.expect("read vault file"), data(3, 50_000));
}

/// A device whose clock was wrong once moves the dates of every later change, on every device: a change must be dated after
/// those that it follows. What this device sees for the first time is still no older than that, and cleanup goes on.
#[tokio::test]
async fn one_wrong_clock_does_not_stop_cleanup() {
    let mut logs = Vec::new();
    for wrong in [false, true] {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = create(mem.clone(), clock.clone()).await;
        let other = open(mem.clone(), "other", clock.clone()).await;
        if wrong {
            let fast = open(mem.clone(), "fast", ManualClock::new(T0 + days(3650))).await;
            fast.create_folder(Id::ZERO, "from the future").await.expect("create folder");
        }
        let (mut packs, mut oldest_kept) = (0, 0);
        for day in 0..120 {
            v.write_file(Id::ZERO, "f", &data(day, 30_000), WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() })
                .await
                .expect("write file");
            let r = v.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
            assert!(day > 14 || r.packs_deleted + r.logs_deleted + r.checkpoints_deleted == 0, "too early: {r:?}");
            packs += r.packs_deleted;
            // Another device with a session that stays open, and one that comes now.
            let seen = other.sync().await.expect("sync vault");
            assert!(!seen.rollback_suspected && seen.pending_txns == 0, "day {day}: {seen:?}");
            clock.advance(days(1));
            oldest_kept = v.versions(find(&v.list(Id::ZERO).expect("list"), "f").id).expect("list versions").len();
        }
        assert!(packs > 50, "{packs}");
        assert_eq!(oldest_kept, 20);
        logs.push(mem.names().iter().filter(|n| n.starts_with("logs/")).count());
        let new = open(mem.clone(), "new", clock.clone()).await;
        assert_eq!(dump(&new).await, dump(&v).await);
        let versions = new.versions(find(&new.list(Id::ZERO).expect("list"), "f").id).expect("list versions");
        assert!(versions.iter().all(|x| x.created_ms <= T0 + days(120)), "no date in the future");
        assert!(new.verify(true).await.expect("verify vault").ok);
    }
    assert!(logs[1] <= logs[0] + 5, "{logs:?}");
}

/// A clock that moves while the app is closed can't be told from an absence. An absence counts for one day at most, or what
/// another device still uses would be deleted before its change arrives.
#[tokio::test]
async fn a_clock_that_moved_while_the_app_was_closed_deletes_nothing_too_early() {
    for jump in [0, 139] {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let b = create(mem.clone(), clock.clone()).await;
        let (local, a_clock) = (MemoryLocalStore::new(), ManualClock::new(T0));
        let content = data(1, 40_000);
        let file = b.write_file(Id::ZERO, "f", &content, WriteOptions::default()).await.expect("write file");
        let c = open(mem.clone(), "c", clock.clone()).await;
        let a = open_with(mem.clone(), "a", a_clock.clone(), local.clone()).await;
        for _ in 0..15 {
            for time in [&clock, &a_clock] {
                time.advance(days(1));
            }
            for v in [&a, &b, &c] {
                v.sync().await.expect("sync vault");
            }
        }
        b.trash(&[file]).await.expect("trash node");
        b.purge(&[file]).await.expect("purge node");
        assert_eq!(b.maintenance(MaintenanceOptions::default()).await.expect("run maintenance").packs_condemned, 1);
        // The same content is saved again from the condemned pack, but the change takes its time to arrive.
        let logs = |mem: &MemoryBackend| mem.names().into_iter().filter(|n| n.starts_with("logs/")).collect::<Vec<_>>();
        let known = logs(&mem);
        let again = c.write_file(Id::ZERO, "again", &content, WriteOptions::default()).await.expect("write file");
        let mut late = Vec::new();
        for log in logs(&mem).into_iter().filter(|n| !known.contains(n)) {
            late.push((log.clone(), mem.get(&log).await.expect("read stored object")));
            mem.delete(&log).await.expect("delete stored object");
        }
        assert!(!late.is_empty());
        // Half a day later, the app is closed.
        a_clock.advance(days(1) / 2);
        a.sync().await.expect("sync vault");
        drop(a);
        a_clock.advance(days(jump) / 10);
        let a = open_with(mem.clone(), "a", a_clock, local).await;
        let r = a.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
        assert!(!r.maintenance_deferred, "nothing asks the user about a date that may be right");
        assert_eq!(r.packs_deleted, 0, "jump of {jump} tenths of days: {r:?}");
        for (name, bytes) in late {
            mem.put(&name, bytes).await.expect("write stored object");
        }
        a.sync().await.expect("sync vault");
        assert_eq!(a.read_file(again, None).await.expect("read file"), content);
    }
}

/// Each absence counts for a day at most, but does count: a vault opened once a week is still cleaned up.
#[tokio::test]
async fn a_vault_opened_every_week_is_cleaned() {
    let (mem, clock, local) = (MemoryBackend::new(), clock(), MemoryLocalStore::new());
    let v = Vault::create(mem.clone(), local.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    let f = v.write_file(Id::ZERO, "f", &data(1, 40_000), WriteOptions::default()).await.expect("write file");
    v.trash(&[f]).await.expect("trash node");
    v.purge(&[f]).await.expect("purge node");
    drop(v);
    let (mut condemned, mut deleted) = (0, 0);
    for week in 1..=40 {
        clock.advance(days(7));
        let v = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
        let r = v.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
        assert!(!r.maintenance_deferred);
        if r.packs_condemned > 0 && condemned == 0 {
            condemned = week;
        }
        if r.packs_deleted > 0 && deleted == 0 {
            deleted = week;
        }
    }
    assert!(condemned >= 14 && deleted >= condemned + 14, "{condemned} {deleted}");
}

/// Someone who comes back every month: the date can't be checked, so nothing would ever be deleted.
#[tokio::test]
async fn a_confirmed_date_lets_a_rarely_opened_vault_be_cleaned() {
    let (mem, clock, local) = (MemoryBackend::new(), clock(), MemoryLocalStore::new());
    let v = Vault::create(mem.clone(), local.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    let f = v.write_file(Id::ZERO, "f", &data(1, 40_000), WriteOptions::default()).await.expect("write file");
    v.trash(&[f]).await.expect("trash node");
    drop(v);
    let mut purged = 0;
    for visit in 0..3 {
        clock.advance(days(40));
        let v = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
        assert_eq!(v.maintenance(MaintenanceOptions::default()).await.expect("run maintenance").trash_purged, 0);
        assert!(v.maintenance_deferred());
        if visit > 0 {
            v.confirm_date().await.expect("confirm date");
            // Remembered: also after another start.
            let v = open_with(mem.clone(), "a", clock.clone(), local.clone()).await;
            assert!(!v.maintenance_deferred());
            let r = v.maintenance(MaintenanceOptions::default()).await.expect("run maintenance");
            assert_eq!(r.packs_condemned, usize::from(visit == 1), "{r:?}");
            assert_eq!(r.packs_deleted, usize::from(visit == 2), "{r:?}");
            purged += r.trash_purged;
        }
    }
    assert_eq!(purged, 1);
}

impl HeldBackend {
    /// Bytes read since the last call.
    fn take_bytes(&self) -> usize {
        self.bytes.swap(0, Ordering::SeqCst)
    }
}

/// The index of a large vault is the longest part of an unlock. It only changes a little from one to the next.
#[tokio::test]
async fn the_index_is_not_read_again_at_each_unlock() {
    let ((mem, held), clock, local) = (HeldBackend::new(), clock(), MemoryLocalStore::new());
    let v = Vault::create(held.clone(), local.clone(), opts("a", clock.clone()), create_opts()).await.expect("create vault").vault;
    // In several packs: each checkpoint uses pages of those before.
    for i in 0..4 {
        let paths: Vec<_> = (0..20_000 / (1 + i * 100)).map(|n| vec![format!("folder {i} {n}")]).collect();
        v.create_folders(Id::ZERO, &paths).await.expect("create folders");
        v.checkpoint(true).await.expect("write checkpoint");
    }
    let expected = dump(&v).await;
    drop(v);
    let unlock = || open_with(held.clone(), "a", clock.clone(), local.clone());
    held.take_bytes();
    unlock().await;
    let first = held.take_bytes();
    let again = unlock().await;
    let second = held.take_bytes();
    assert!(first > 300_000 && second < first / 50, "{first} then {second}");
    assert_eq!(dump(&again).await, expected);
    // A change of another device.
    let other = open(held.clone(), "other", clock.clone()).await;
    other.create_folder(Id::ZERO, "new").await.expect("create folder");
    other.checkpoint(true).await.expect("write checkpoint");
    held.take_bytes();
    let changed = unlock().await;
    let third = held.take_bytes();
    assert!(third < first / 2, "{third}");
    assert_eq!(dump(&changed).await, dump(&other).await);

    // Damaged on this device: read from the storage, and repaired.
    let index: Vec<_> = local.list("vault/").await.expect("list state").into_iter().filter(|k| k.contains("/index/")).collect();
    assert!(index.len() > 2);
    for key in &index {
        let mut bytes = local.get(key).await.expect("read state").expect("a part of the index");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        local.put(key, bytes).await.expect("write state");
    }
    let v = unlock().await;
    assert_eq!(v.last_sync_report().unreadable_checkpoints, 0, "the storage has it");
    assert_eq!(dump(&v).await, dump(&other).await);
    unlock().await;
    held.take_bytes();
    unlock().await;
    let repaired = held.take_bytes();
    assert!(repaired < first / 50, "{first}, {second}, {third}, then {repaired}");

    // Gone from the storage: what this device kept doesn't hide it.
    let packs: Vec<_> = mem.names().into_iter().filter(|n| index.iter().any(|k| n.contains(k.rsplit('/').next().unwrap_or("?")))).collect();
    assert!(packs.len() > 1);
    for name in packs {
        mem.delete(&name).await.expect("delete stored object");
    }
    assert_ne!(unlock().await.last_sync_report().unreadable_checkpoints, 0);
}

/// Over a network, most of the time of a large read is spent waiting.
#[tokio::test]
async fn the_parts_of_a_file_are_read_together_and_stay_in_order() {
    let ((mem, storage), clock) = (HeldBackend::new(), clock());
    let v = Vault::create(storage.clone(), MemoryLocalStore::new(), opts("a", clock), create_opts()).await.expect("create vault").vault;
    let content = data(3, 30_000_000);
    let id = v.write_file(Id::ZERO, "f", &content, WriteOptions::default()).await.expect("write vault file");
    let file = v.open_read(id, None).await.expect("open vault file");
    let before = storage.reads.load(Ordering::Relaxed);
    let packs = packs(&mem);
    // The first part comes last.
    let read = Box::pin(storage.during(packs, 0, file.read_at(5, 29_000_000), async {
        while storage.reads.load(Ordering::Relaxed) < before.saturating_add(3) {
            tokio::task::yield_now().await;
        }
    }))
    .await
    .expect("read vault file");
    assert!(read == content[5..29_000_005], "the parts are in order");
}
