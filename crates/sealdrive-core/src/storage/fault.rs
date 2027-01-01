use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Backend, DynBackend, StorageError, StorageResult};

/// Wraps a backend and simulates a crash: from call number `crash_at` on, every call fails.
pub struct FaultBackend {
    inner: DynBackend,
    calls: AtomicUsize,
    crash_at: AtomicUsize,
    /// Only count mutating calls (put/delete) when deciding where to crash.
    pub mutations_only: bool,
}

impl FaultBackend {
    pub fn new(inner: DynBackend, crash_at: Option<usize>, mutations_only: bool) -> Self {
        Self { inner, calls: AtomicUsize::new(0), crash_at: AtomicUsize::new(crash_at.unwrap_or(usize::MAX)), mutations_only }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn check(&self, mutation: bool) -> StorageResult<()> {
        if self.mutations_only && !mutation {
            return if self.calls.load(Ordering::SeqCst) >= self.crash_at.load(Ordering::SeqCst) { Err(crashed()) } else { Ok(()) };
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n >= self.crash_at.load(Ordering::SeqCst) { Err(crashed()) } else { Ok(()) }
    }
}

fn crashed() -> StorageError {
    StorageError::Unavailable("simulated crash".into())
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Backend for FaultBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.check(true)?;
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.check(false)?;
        self.inner.get(name).await
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.check(false)?;
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.check(false)?;
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.check(false)?;
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.check(true)?;
        self.inner.delete(name).await
    }
    async fn delete_leftovers(&self) {
        if self.check(false).is_ok() {
            self.inner.delete_leftovers().await;
        }
    }
    async fn holds_objects(&self) -> StorageResult<bool> {
        self.check(false)?;
        self.inner.holds_objects().await
    }
}
