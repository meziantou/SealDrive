//! One request fails, to the storage or to the state folder of the device, and the next ones work. Nothing is lost, and what
//! the vault tells its user stays true.

#![expect(clippy::expect_used, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::{Argon2Params, seed_random_for_tests};
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError, StorageResult};
use sealdrive_core::{Credential, Error, Id, LockedVault, MaintenanceOptions, OnConflict, Result, SlotSpec, Vault, WriteOptions};

/// The request that fails.
#[derive(Clone, Copy, Debug)]
struct Failure {
    /// To the state folder of the device, not to the storage.
    local: bool,
    /// After its effect: only the answer is lost.
    after: bool,
    /// The storage can't be reached. Otherwise, the disk is full.
    unavailable: bool,
    number: usize,
}

/// Counts the requests, and tells which one fails.
struct Requests {
    failure: Failure,
    counting: AtomicBool,
    count: AtomicUsize,
    failed: Mutex<String>,
}

impl Requests {
    fn new(failure: Failure) -> Arc<Self> {
        Arc::new(Self { failure, counting: AtomicBool::new(false), count: AtomicUsize::new(0), failed: Mutex::new(String::new()) })
    }

    async fn run<T, E: From<StorageError>>(
        &self,
        local: bool,
        name: &str,
        request: impl Future<Output = std::result::Result<T, E>>,
    ) -> std::result::Result<T, E> {
        let failure = self.failure;
        let counted = failure.local == local && self.counting.load(Ordering::SeqCst);
        if !counted || self.count.fetch_add(1, Ordering::SeqCst) != failure.number {
            return request.await;
        }
        name.clone_into(&mut self.failed.lock().expect("lock test state"));
        if failure.after {
            request.await?;
        }
        Err(E::from(if failure.unavailable { StorageError::Unavailable("test".into()) } else { StorageError::Io("no space left".into()) }))
    }
}

struct Storage(Arc<MemoryBackend>, Arc<Requests>);

#[async_trait::async_trait]
impl Backend for Storage {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.1.run(false, &format!("put {name}"), self.0.put(name, data)).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.1.run(false, &format!("get {name}"), self.0.get(name)).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.1.run(false, &format!("get a part of {name}"), self.0.get_range(name, offset, len)).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.1.run(false, &format!("head {name}"), self.0.head(name)).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.1.run(false, &format!("list {prefix}"), self.0.list(prefix)).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.1.run(false, &format!("delete {name}"), self.0.delete(name)).await
    }
}

struct State(Arc<MemoryLocalStore>, Arc<Requests>);

#[async_trait::async_trait]
impl LocalStore for State {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.1.run(true, &format!("get {key}"), self.0.get(key)).await
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.1.run(true, &format!("put {key}"), self.0.put(key, value)).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.1.run(true, &format!("delete {key}"), self.0.delete(key)).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.1.run(true, &format!("list {prefix}"), self.0.list(prefix)).await
    }
}

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

fn password(password: &str) -> SlotSpec {
    SlotSpec::Password { password: password.into(), argon: Argon2Params::TEST_ONLY }
}

/// A vault whose user follows what it says: a change that failed is not there, one that may still be applied can be.
struct User {
    v: Vault,
    clock: Arc<ManualClock>,
    /// What each name can hold now. `None`: no such file.
    files: BTreeMap<&'static str, Vec<Option<Vec<u8>>>>,
    /// The passwords, one of which opens the vault. The last one is the most likely.
    passwords: Vec<&'static str>,
}

impl User {
    fn did<T>(&mut self, name: &'static str, new: Option<Vec<u8>>, result: Result<T>) {
        let known = self.files.entry(name).or_insert_with(|| vec![None]);
        match result {
            Ok(_) => *known = vec![new],
            Err(e) if e.is_outcome_unknown() => known.push(new),
            Err(_) => {}
        }
    }

    async fn write(&mut self, name: &'static str, content: Vec<u8>) {
        let result = self.v.write_file(Id::ZERO, name, &content, nv()).await;
        self.did(name, Some(content), result);
    }

    fn find(&self, name: &str) -> Option<Id> {
        self.v.list(Id::ZERO).expect("list entries").iter().find(|n| n.name == name).map(|n| n.id)
    }

    async fn rename(&mut self, from: &'static str, to: &'static str) {
        let (Some(file), Some(content)) = (self.find(from), self.files.get(from).cloned()) else { return };
        match self.v.rename(file, to).await {
            Ok(()) => {
                self.files.insert(from, vec![None]);
                self.files.insert(to, content);
            }
            Err(e) if e.is_outcome_unknown() => {
                let either: Vec<_> = content.into_iter().chain([None]).collect();
                self.files.insert(from, either.clone());
                self.files.insert(to, either);
            }
            Err(_) => {}
        }
    }

    async fn delete(&mut self, name: &'static str) {
        let Some(file) = self.find(name) else { return };
        let result = self.v.trash(&[file]).await;
        if result.is_ok() {
            // Out of the folder either way.
            let _ = self.v.purge(&[file]).await;
        }
        self.did(name, None, result);
    }

    async fn change_password(&mut self, new: &'static str) {
        let Some(slot) = self.v.key_slots().await.ok().and_then(|slots| slots.first().map(|s| s.id)) else { return };
        self.changed_password(new, self.v.change_password(slot, new, Argon2Params::TEST_ONLY).await.is_ok());
    }

    async fn replace_key(&mut self, new: &'static str) {
        self.changed_password(new, self.v.rotate_master_key(vec![password(new)]).await.is_ok_and(|r| r.problem.is_none()));
    }

    fn changed_password(&mut self, new: &'static str, done: bool) {
        if done {
            self.passwords.clear();
        }
        self.passwords.push(new);
    }

    /// Changes, unlock methods, and two months with a cleanup every two weeks.
    async fn use_vault(&mut self) {
        self.write("a", data(1, 5_000)).await;
        self.write("b", data(2, 60_000)).await;
        self.write("small", b"hello".to_vec()).await;
        self.write("a", data(3, 5_500)).await;
        self.rename("b", "c").await;
        let _ = self.v.checkpoint(true).await;
        self.write("d", data(4, 20_000)).await;
        self.delete("d").await;
        self.delete("small").await;
        self.change_password("a second password").await;
        for (round, seed) in (0..4).zip(10..) {
            self.clock.advance(days(16));
            let _ = self.v.confirm_date().await;
            let _ = self.v.maintenance(MaintenanceOptions::default()).await;
            if round == 1 {
                self.replace_key("a third password").await;
                self.write("e", data(5, 9_000)).await;
            }
            self.write("a", data(seed, 6_000)).await;
        }
    }
}

/// Opens the vault, and says what is wrong with it.
async fn problems(mem: &Arc<MemoryBackend>, local: Arc<dyn LocalStore>, device: &str, user: &User) -> Vec<String> {
    let mut opened = None;
    for password in user.passwords.iter().rev() {
        let locked = LockedVault::open(mem.clone()).await.expect("open vault");
        let result = locked.unlock(Credential::Password((*password).into()), local.clone(), opts(device, user.clock.clone())).await;
        opened = opened.or_else(|| result.ok());
    }
    let Some(v) = opened else { return vec!["no password opens it".into()] };
    let mut out = Vec::new();
    let r = v.sync().await.expect("sync vault");
    if r.recovery_pending > 0 || r.recovery_error.is_some() || r.rollback_suspected || r.needs_reunlock || r.unreadable_logs > 0 {
        out.push(format!("{r:?}"));
    }
    for (name, expected) in &user.files {
        let file = v.list(Id::ZERO).expect("list entries").into_iter().find(|n| n.name == *name);
        let content = match file {
            Some(f) => Some(v.read_file(f.id, None).await.expect("read file")),
            None => None,
        };
        if !expected.contains(&content) {
            out.push(format!("{name}: {:?}", content.map(|c| hash(&c))));
        }
    }
    let r = v.verify(true).await.expect("verify vault");
    if !r.ok {
        out.push(format!("{r:?}"));
    }
    if let Err(e) = v.write_file(Id::ZERO, "last", b"x", nv()).await {
        out.push(format!("no more changes: {e}"));
    }
    out
}

/// Returns the number of requests, the one that failed, and what is wrong afterwards.
async fn try_failure(failure: Failure) -> (usize, String, Vec<String>) {
    let (mem, state, clock) = (MemoryBackend::new(), MemoryLocalStore::new(), clock());
    let requests = Requests::new(failure);
    let storage: DynBackend = Arc::new(Storage(mem.clone(), requests.clone()));
    let local = Arc::new(State(state.clone(), requests.clone()));
    let v = Vault::create(storage, local, opts("device-0", clock.clone()), create_opts()).await.expect("create vault").vault;
    v.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let mut user = User { v, clock, files: BTreeMap::new(), passwords: vec![PASSWORD] };
    requests.counting.store(true, Ordering::SeqCst);
    user.use_vault().await;
    requests.counting.store(false, Ordering::SeqCst);
    // The device that had the failure, then one that opens the vault for the first time.
    let mut wrong = problems(&mem, state, "device-0", &user).await;
    wrong.extend(problems(&mem, MemoryLocalStore::new(), "new", &user).await.into_iter().map(|p| format!("new device: {p}")));
    let failed = requests.failed.lock().expect("lock test state").clone();
    (requests.count.load(Ordering::SeqCst), failed, wrong)
}

fn run(failure: Failure) -> (usize, String, Vec<String>) {
    seed_random_for_tests(Some(1));
    tokio::runtime::Builder::new_current_thread().enable_all().build().expect("start runtime").block_on(try_failure(failure))
}

#[test]
fn any_request_can_fail_once() {
    let mut failures = Vec::new();
    for (local, after, unavailable) in [(false, false, true), (false, true, true), (false, false, false), (true, false, false), (true, true, false)] {
        let failure = |number| Failure { local, after, unavailable, number };
        let (count, _, wrong) = run(failure(usize::MAX));
        assert!(count > 50 && wrong.is_empty(), "without a failure: {count} requests, {wrong:?}");
        failures.extend((0..count).map(failure));
    }
    let (next, wrong) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while let Some(failure) = failures.get(next.fetch_add(1, Ordering::SeqCst)) {
                    let (_, request, problems) = run(*failure);
                    if !problems.is_empty() {
                        wrong.lock().expect("lock test state").push(format!("{failure:?} {request}:\n    {}", problems.join("\n    ")));
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().expect("read test state");
    assert!(wrong.is_empty(), "{} of {} failures:\n{}", wrong.len(), failures.len(), wrong.join("\n"));
}

/// A state folder where the journal, the record of the changes being saved, can't be written or deleted.
struct Journal {
    inner: Arc<MemoryLocalStore>,
    fail_put: AtomicBool,
    fail_delete: AtomicBool,
}

impl Journal {
    fn new() -> Arc<Self> {
        Arc::new(Self { inner: MemoryLocalStore::new(), fail_put: AtomicBool::new(false), fail_delete: AtomicBool::new(false) })
    }

    async fn entries(&self) -> usize {
        self.inner.list("vault/").await.expect("list local state").iter().filter(|k| k.contains("/journal/")).count()
    }

    fn check(switch: &AtomicBool, key: &str) -> Result<()> {
        let fails = key.contains("/journal/") && switch.load(Ordering::SeqCst);
        if fails { Err(Error::Storage(StorageError::Io("in use by another program".into()))) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl LocalStore for Journal {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.inner.get(key).await
    }
    /// Fails after its effect.
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.inner.put(key, value).await?;
        Self::check(&self.fail_put, key)
    }
    async fn delete(&self, key: &str) -> Result<()> {
        Self::check(&self.fail_delete, key)?;
        self.inner.delete(key).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix).await
    }
}

async fn with_journal(storage: DynBackend) -> (Arc<Journal>, Vault) {
    let journal = Journal::new();
    let v = Vault::create(storage, journal.clone(), opts("device-0", clock()), create_opts()).await.expect("create vault").vault;
    (journal, v)
}

/// The change is stored: a retry after an error would make it twice.
#[tokio::test]
async fn a_change_is_saved_even_if_its_journal_cannot_be_deleted() {
    let (journal, v) = with_journal(MemoryBackend::new()).await;
    journal.fail_delete.store(true, Ordering::SeqCst);
    v.write_file(Id::ZERO, "f", b"x", nv()).await.expect("write vault file");
    let slot = v.key_slots().await.expect("list unlock methods").first().expect("find unlock method").id;
    v.change_password(slot, "a new password", Argon2Params::TEST_ONLY).await.expect("change password");
    assert!(journal.entries().await > 0);
    assert!(v.sync().await.expect("sync vault").recovery_error.is_some(), "it is still said");
    // The next synchronization cleans up.
    journal.fail_delete.store(false, Ordering::SeqCst);
    assert_eq!(v.sync().await.expect("sync vault").recovery_pending, 0);
    assert_eq!(journal.entries().await, 0);
    assert_eq!(v.list(Id::ZERO).expect("list entries").len(), 1);
    let r = v.verify(true).await.expect("verify vault");
    assert!(r.ok, "{r:?}");
}

/// A change whose journal failed is not made later, unless the error says so.
#[tokio::test]
async fn a_change_that_failed_is_not_made_later() {
    let (mem, storage) = FailingBackend::new();
    let (journal, v) = with_journal(storage.clone()).await;
    journal.fail_put.store(true, Ordering::SeqCst);
    let e = v.create_folder(Id::ZERO, "refused by the disk").await.expect_err("the journal can't be written");
    assert!(!e.is_outcome_unknown(), "{e}");
    let slot = v.key_slots().await.expect("list unlock methods").first().expect("find unlock method").id;
    v.change_password(slot, "a new password", Argon2Params::TEST_ONLY).await.expect_err("the journal can't be written");
    assert_eq!(journal.entries().await, 0);
    // What can't be taken back is said.
    journal.fail_delete.store(true, Ordering::SeqCst);
    let e = v.create_folder(Id::ZERO, "stays in the journal").await.expect_err("the journal can't be written");
    assert!(e.is_outcome_unknown(), "{e}");
    journal.fail_put.store(false, Ordering::SeqCst);
    storage.fail(|operation, name| (operation == "put" && name.starts_with("logs/")).then(|| StorageError::PermissionDenied("read-only".into())));
    let e = v.create_folder(Id::ZERO, "refused by the storage").await.expect_err("the storage is read-only");
    assert!(e.is_outcome_unknown(), "{e}");

    storage.fail(|_, _| None);
    journal.fail_delete.store(false, Ordering::SeqCst);
    v.sync().await.expect("sync vault");
    let mut names: Vec<_> = v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect();
    names.sort();
    assert_eq!(names, ["refused by the storage", "stays in the journal"]);
    assert_eq!(mem.names().iter().filter(|n| n.starts_with("keys/")).count(), 1);
    let r = v.verify(true).await.expect("verify vault");
    assert!(r.ok, "{r:?}");
}

/// The connection is lost while a cleanup deletes packs. Nothing uses those that are gone: nothing is missing.
#[tokio::test]
async fn an_interrupted_deletion_is_not_reported_as_a_loss() {
    let ((mem, storage), clock) = (FailingBackend::new(), clock());
    let v = create(storage.clone(), clock.clone()).await;
    let mut files = Vec::new();
    for i in 0..6 {
        files.push(v.write_file(Id::ZERO, &format!("f{i}"), &data(i, 50_000), nv()).await.expect("write vault file"));
    }
    let kept = files.pop().expect("keep a file");
    v.trash(&files).await.expect("trash nodes");
    v.empty_trash().await.expect("empty the recycle bin");
    let two_weeks = async || {
        clock.advance(days(16));
        v.confirm_date().await.expect("confirm the date");
    };
    two_weeks().await;
    assert_eq!(v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").packs_condemned, 5);
    two_weeks().await;
    let mut deletions = 0;
    storage.fail(move |operation, name| {
        deletions += usize::from(operation == "delete" && name.starts_with("packs/"));
        (deletions > 3).then(|| StorageError::Unavailable("connection lost".into()))
    });
    let packs = || mem.names().into_iter().filter(|n| n.starts_with("packs/")).collect::<Vec<_>>();
    let before = packs().len();
    v.maintenance(MaintenanceOptions::default()).await.expect_err("the connection is lost");
    storage.fail(|_, _| None);
    assert_eq!(packs().len() + 3, before);
    // Neither here, nor on a device that opens the vault now.
    for v in [&v, &open(mem.clone(), "new", clock.clone()).await] {
        let r = v.verify(true).await.expect("verify vault");
        assert!(r.ok, "{r:?}");
    }
    // A pack in use that is missing is still reported, by its device and by a new one.
    let mut missing = None;
    for name in packs() {
        let content = mem.get(&name).await.expect("read stored object");
        mem.delete(&name).await.expect("delete stored object");
        // Another session: this one has read it before.
        if open(mem.clone(), "reader", clock.clone()).await.read_file(kept, None).await.is_err() {
            missing = Some((name, content));
            break;
        }
        mem.put(&name, content).await.expect("write stored object");
    }
    let (name, content) = missing.expect("find the pack of the file");
    assert_eq!(v.verify(false).await.expect("verify vault").missing_packs.len(), 1);
    mem.put(&name, content).await.expect("write stored object");
    assert_eq!(v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance").packs_deleted, 5);
    assert!(v.verify(true).await.expect("verify vault").ok);
}
