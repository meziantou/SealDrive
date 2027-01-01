//! Simulated eventually consistent sync service (spec 07 §6, 13 §5).
//!
//! Every device has its own view. Objects written by one device become visible to the others after a
//! random delay, in any order. Optionally, objects are first visible truncated (partial sync).

#![expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "test simulator: device indexes come from the world that created the device, ranges are checked first"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;

use super::{Backend, StorageError, StorageResult, validate_name};
use crate::clock::Clock;

struct SimObject {
    data: Arc<Vec<u8>>,
    visible_at: Vec<u64>,
    deleted_at: Vec<Option<u64>>,
}

struct SimInner {
    objects: BTreeMap<String, SimObject>,
    rng: u64,
    max_delay_ms: u64,
    partial: bool,
    devices: usize,
    /// Devices currently partitioned (see nothing new, their writes do not propagate until healed).
    offline: Vec<bool>,
}

pub struct SimWorld {
    inner: Mutex<SimInner>,
    clock: Arc<dyn Clock>,
}

impl SimWorld {
    pub fn new(devices: usize, clock: Arc<dyn Clock>, seed: u64, max_delay_ms: u64, partial: bool) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SimInner { objects: BTreeMap::new(), rng: seed | 1, max_delay_ms, partial, devices, offline: vec![false; devices] }),
            clock,
        })
    }

    pub fn view(self: &Arc<Self>, device: usize) -> Arc<SimView> {
        Arc::new(SimView { world: self.clone(), device })
    }

    pub fn set_offline(&self, device: usize, offline: bool) {
        let now = self.clock.now_ms();
        let mut g = self.inner.lock();
        g.offline[device] = offline;
        if !offline {
            // Reconnecting: everything already "in flight" stays on its schedule; anything that was
            // scheduled while offline becomes visible from now on.
            let devices = g.devices;
            for o in g.objects.values_mut() {
                for d in 0..devices {
                    if o.visible_at[d] == u64::MAX {
                        o.visible_at[d] = now;
                    }
                    if o.deleted_at[d] == Some(u64::MAX) {
                        o.deleted_at[d] = Some(now);
                    }
                }
            }
        }
    }

    /// Makes every object and deletion visible everywhere now.
    pub fn propagate_all(&self) {
        let now = self.clock.now_ms();
        let mut g = self.inner.lock();
        let devices = g.devices;
        g.offline = vec![false; devices];
        for o in g.objects.values_mut() {
            let deleted = o.deleted_at.iter().any(Option::is_some);
            for d in 0..devices {
                o.visible_at[d] = o.visible_at[d].min(now);
                if deleted {
                    o.deleted_at[d] = Some(o.deleted_at[d].unwrap_or(now).min(now));
                }
            }
        }
    }

    pub fn object_count(&self) -> usize {
        self.inner.lock().objects.len()
    }

    const fn next_rand(g: &mut SimInner) -> u64 {
        let mut x = g.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        g.rng = x;
        x
    }
}

pub struct SimView {
    world: Arc<SimWorld>,
    device: usize,
}

impl SimView {
    fn visible(&self, o: &SimObject, now: u64) -> Option<Arc<Vec<u8>>> {
        let deleted = o.deleted_at[self.device].is_some_and(|t| now >= t);
        if deleted {
            return None;
        }
        if now >= o.visible_at[self.device] {
            return Some(o.data.clone());
        }
        None
    }

    fn visible_partial(&self, o: &SimObject, now: u64, partial: bool) -> Option<Arc<Vec<u8>>> {
        if let Some(d) = self.visible(o, now) {
            return Some(d);
        }
        let deleted = o.deleted_at[self.device].is_some_and(|t| now >= t);
        let vis = o.visible_at[self.device];
        if partial && !deleted && vis != u64::MAX && vis.saturating_sub(now) < 60_000 && o.data.len() > 1 {
            // Visible but truncated during the last minute before full arrival.
            return Some(Arc::new(o.data[..o.data.len() / 2].to_vec()));
        }
        None
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Backend for SimView {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        validate_name(name)?;
        let now = self.world.clock.now_ms();
        let mut g = self.world.inner.lock();
        if g.objects.contains_key(name) {
            return Err(StorageError::AlreadyExists(name.to_string()));
        }
        let devices = g.devices;
        let mut visible_at = vec![0; devices];
        for (d, v) in visible_at.iter_mut().enumerate() {
            *v = if d == self.device {
                now
            } else if g.offline[self.device] || g.offline[d] {
                u64::MAX
            } else {
                let max = g.max_delay_ms.max(1);
                now + SimWorld::next_rand(&mut g) % max
            };
        }
        g.objects.insert(name.to_string(), SimObject { data: Arc::new(data), visible_at, deleted_at: vec![None; devices] });
        Ok(())
    }

    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        let now = self.world.clock.now_ms();
        let g = self.world.inner.lock();
        let partial = g.partial;
        g.objects.get(name).and_then(|o| self.visible_partial(o, now, partial)).map(|d| (*d).clone()).ok_or_else(|| StorageError::NotFound(name.to_string()))
    }

    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        let d = self.get(name).await?;
        let end = offset.checked_add(len).filter(|e| *e <= d.len() as u64).ok_or_else(|| StorageError::Io(format!("short object: {name}")))?;
        Ok(d[offset as usize..end as usize].to_vec())
    }

    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        Ok(self.get(name).await.ok().map(|d| d.len() as u64))
    }

    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        let now = self.world.clock.now_ms();
        let g = self.world.inner.lock();
        let partial = g.partial;
        Ok(g.objects
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .filter_map(|(k, o)| self.visible_partial(o, now, partial).map(|d| (k.clone(), d.len() as u64)))
            .collect())
    }

    async fn delete(&self, name: &str) -> StorageResult<()> {
        let now = self.world.clock.now_ms();
        let mut g = self.world.inner.lock();
        let devices = g.devices;
        let offline_self = g.offline[self.device];
        let delays: Vec<u64> = (0..devices).map(|_| SimWorld::next_rand(&mut g) % g.max_delay_ms.max(1)).collect();
        let offline = g.offline.clone();
        if let Some(o) = g.objects.get_mut(name) {
            for d in 0..devices {
                let t = if d == self.device {
                    now
                } else if offline_self || offline[d] {
                    u64::MAX
                } else {
                    now + delays[d]
                };
                o.deleted_at[d] = Some(o.deleted_at[d].map_or(t, |x| x.min(t)));
            }
        }
        // Garbage-collect objects deleted everywhere.
        g.objects.retain(|_, o| !o.deleted_at.iter().all(|t| t.is_some_and(|t| t <= now)));
        Ok(())
    }
}
