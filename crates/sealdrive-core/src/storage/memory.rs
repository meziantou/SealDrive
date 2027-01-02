use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;

use super::{Backend, StorageError, StorageResult, check_len, validate_name};

/// In-memory backend. Shared between clients (via `Arc`) to simulate a strongly consistent store.
#[derive(Default)]
pub struct MemoryBackend {
    objects: Mutex<BTreeMap<String, Arc<Vec<u8>>>>,
    pub puts: AtomicUsize,
    pub gets: AtomicUsize,
    pub deletes: AtomicUsize,
    /// Number of `put` calls that targeted an existing name (MUST stay 0 in a correct engine).
    pub overwrite_attempts: AtomicUsize,
}

impl MemoryBackend {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn names(&self) -> Vec<String> {
        self.objects.lock().keys().cloned().collect()
    }

    pub fn total_bytes(&self) -> u64 {
        self.objects.lock().values().map(|v| v.len() as u64).sum()
    }

    /// Test helper: replaces an object's bytes (simulates tampering by the storage provider).
    pub fn tamper(&self, name: &str, f: impl FnOnce(&mut Vec<u8>)) {
        let mut objs = self.objects.lock();
        if let Some(v) = objs.get_mut(name) {
            let mut data = (**v).clone();
            f(&mut data);
            *v = Arc::new(data);
        }
    }

    /// Test helper: deletes without going through the engine.
    pub fn remove(&self, name: &str) {
        self.objects.lock().remove(name);
    }

    /// Test helper: snapshot of all objects.
    pub fn snapshot(&self) -> BTreeMap<String, Arc<Vec<u8>>> {
        self.objects.lock().clone()
    }

    pub fn restore(&self, snapshot: BTreeMap<String, Arc<Vec<u8>>>) {
        *self.objects.lock() = snapshot;
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Backend for MemoryBackend {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        validate_name(name)?;
        self.puts.fetch_add(1, Ordering::Relaxed);
        let mut objs = self.objects.lock();
        if objs.contains_key(name) {
            self.overwrite_attempts.fetch_add(1, Ordering::Relaxed);
            return Err(StorageError::AlreadyExists(name.to_string()));
        }
        objs.insert(name.to_string(), Arc::new(data));
        Ok(())
    }

    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        let data = self.objects.lock().get(name).cloned().ok_or_else(|| StorageError::NotFound(name.to_string()))?;
        check_len(name, data.len() as u64)?;
        Ok((*data).clone())
    }

    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        let objs = self.objects.lock();
        let v = objs.get(name).ok_or_else(|| StorageError::NotFound(name.to_string()))?;
        let range = offset.checked_add(len).and_then(|end| v.get(usize::try_from(offset).ok()?..usize::try_from(end).ok()?));
        range.map(<[u8]>::to_vec).ok_or_else(|| StorageError::Io(format!("range out of bounds: {name}")))
    }

    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        Ok(self.objects.lock().get(name).map(|v| v.len() as u64))
    }

    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        Ok(self.objects.lock().range(prefix.to_string()..).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, v)| (k.clone(), v.len() as u64)).collect())
    }

    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.deletes.fetch_add(1, Ordering::Relaxed);
        self.objects.lock().remove(name);
        Ok(())
    }
}
