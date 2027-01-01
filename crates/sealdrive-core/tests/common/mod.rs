#![allow(dead_code, reason = "each test crate uses a different subset of these helpers")]
#![expect(
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::panic,
    reason = "test code: fails loudly on unexpected values; short names and literals as in the scenarios"
)]

use std::sync::{Arc, Mutex};

use sealdrive_core::chunker::ChunkParams;
use sealdrive_core::clock::{DAY_MS, ManualClock};
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::hex;
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError, StorageResult};
use sealdrive_core::{CreateOptions, Credential, Id, LockedVault, NodeInfo, Vault, VaultOptions};

pub(crate) const PASSWORD: &str = "correct horse battery staple";
pub(crate) const T0: u64 = 1_780_000_000_000; // 2026-05-28

pub(crate) const fn small_chunks() -> ChunkParams {
    ChunkParams { min: 1024, avg: 4096, max: 16384 }
}

pub(crate) fn opts(name: &str, clock: Arc<ManualClock>) -> VaultOptions {
    let mut o = VaultOptions::new(name, clock);
    o.allow_weak_kdf = true;
    o.allow_weak_password = true;
    o.chunk_params = small_chunks();
    o
}

pub(crate) fn create_opts() -> CreateOptions {
    let mut c = CreateOptions::new("Test vault", PASSWORD);
    c.argon = Argon2Params::TEST_ONLY;
    c
}

pub(crate) async fn create(backend: DynBackend, clock: Arc<ManualClock>) -> Vault {
    Vault::create(backend, MemoryLocalStore::new(), opts("device-0", clock), create_opts()).await.expect("create vault").vault
}

pub(crate) async fn open(backend: DynBackend, name: &str, clock: Arc<ManualClock>) -> Vault {
    open_with(backend, name, clock, MemoryLocalStore::new()).await
}

pub(crate) async fn open_with(backend: DynBackend, name: &str, clock: Arc<ManualClock>, local: Arc<dyn LocalStore>) -> Vault {
    let locked = LockedVault::open(backend).await.expect("open vault");
    locked.unlock(Credential::Password(PASSWORD.into()), local, opts(name, clock)).await.expect("unlock vault")
}

pub(crate) fn clock() -> Arc<ManualClock> {
    ManualClock::new(T0)
}

pub(crate) const fn days(n: u64) -> u64 {
    n * DAY_MS
}

/// Deterministic pseudo-random bytes.
pub(crate) fn data(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A canonical dump of the visible tree: (path, kind, size, content hash) sorted, plus the trash.
pub(crate) async fn dump(v: &Vault) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(Id::ZERO, String::new())];
    while let Some((id, path)) = stack.pop() {
        for c in v.list(id).expect("list entries") {
            let p = format!("{path}/{}", c.name);
            if c.kind == "folder" {
                out.push(format!("D {p} flags={}", c.flags));
                stack.push((c.id, p));
            } else {
                let content = v.read_file(c.id, None).await.map_or_else(|e| format!("ERR {e}"), |d| hash(&d));
                out.push(format!("F {p} size={} {content} flags={} versions={}", c.size, c.flags, v.versions(c.id).expect("list file versions").len()));
            }
        }
    }
    for t in v.list_trash() {
        out.push(format!("T {} {}", t.name, t.original_path));
    }
    out.sort();
    out
}

pub(crate) fn hash(d: &[u8]) -> String {
    hex::encode(&sealdrive_core::crypto::sha256(d)[..8])
}

pub(crate) fn find<'a>(list: &'a [NodeInfo], name: &str) -> &'a NodeInfo {
    list.iter().find(|n| n.name == name).unwrap_or_else(|| panic!("{name} not found in {:?}", list.iter().map(|n| &n.name).collect::<Vec<_>>()))
}

type Failure = Box<dyn FnMut(&str, &str) -> Option<StorageError> + Send>;

/// A storage where some operations fail, by their name and the one of the object.
pub(crate) struct FailingBackend {
    inner: Arc<MemoryBackend>,
    failure: Mutex<Failure>,
}

impl FailingBackend {
    pub(crate) fn new() -> (Arc<MemoryBackend>, Arc<Self>) {
        let inner = MemoryBackend::new();
        (inner.clone(), Arc::new(Self { inner, failure: Mutex::new(Box::new(|_, _| None)) }))
    }

    pub(crate) fn fail(&self, failure: impl FnMut(&str, &str) -> Option<StorageError> + Send + 'static) {
        *self.failure.lock().expect("lock test state") = Box::new(failure);
    }

    fn failure(&self, operation: &str, name: &str) -> Option<StorageError> {
        (self.failure.lock().expect("lock test state"))(operation, name)
    }
}

#[async_trait::async_trait]
impl Backend for FailingBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        match self.failure("put", name) {
            Some(e) => Err(e),
            None => self.inner.put(name, data).await,
        }
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        match self.failure("get", name) {
            Some(e) => Err(e),
            None => self.inner.get(name).await,
        }
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        match self.failure("get", name) {
            Some(e) => Err(e),
            None => self.inner.get_range(name, offset, len).await,
        }
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        match self.failure("delete", name) {
            Some(e) => Err(e),
            None => self.inner.delete(name).await,
        }
    }
}
