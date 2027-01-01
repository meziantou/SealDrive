//! Checkpoint creation (spec 06 §7).

#![expect(
    clippy::arithmetic_side_effects,
    reason = "work counters and sizes of in-memory data: bounded by memory, far below the integer range; sums of sizes read from the vault saturate"
)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::sync::is_unavailable;
use super::{LoadedCheckpoint, Vault};
use crate::clock::DAY_MS;
use crate::error::{Error, Result};
use crate::format::envelope::{MAX_SINGLE_PAYLOAD, OBJ_CHECKPOINT, P_CHECKPOINT, seal_single};
use crate::format::objects::{Checkpoint, CheckpointStats, Child, IndexPage, Kv, LogSegment, PageRef, RetiredLog, SCHEMA_VERSION};
use crate::format::pack::{BLOB_CHECKPOINT_COPY, BLOB_INDEX_PAGE, DEFAULT_COMPRESSION_LEVEL, MAX_BLOB_PAYLOAD, PackBuilder};
use crate::format::{checkpoint_name, pack_name};
use crate::ids::Id;
use crate::state::{KIND_FILE, State, Ts};
use crate::view::View;

const PAGE_TARGET_BYTES: usize = 48 * 1024;
const PAGE_MAX_BYTES: usize = 256 * 1024;
const MAX_REUSED_PACKS: usize = 32;

/// When a checkpoint is due (spec 06 §7).
pub(crate) struct Triggers {
    pub ops: usize,
    pub logs: usize,
    pub bytes: usize,
    pub age_ms: u64,
}

impl Default for Triggers {
    fn default() -> Self {
        Self { ops: 10_000, logs: 256, bytes: 16 << 20, age_ms: DAY_MS }
    }
}

fn fnv(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for x in b {
        h ^= u64::from(*x);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// What a new checkpoint is made of.
struct NewCheckpoint<'a> {
    state: &'a State,
    base: Option<&'a LoadedCheckpoint>,
    included: Vec<Id>,
    max_gen: u64,
    /// Whether something recorded at this time is older than the grace period.
    is_old: &'a (dyn Fn(u64) -> bool + Sync),
}

struct PageWriter<'a> {
    vault: &'a Vault,
    reuse: HashMap<Id, PageRef>,
    packer: Option<PackBuilder>,
    packs: Vec<(Id, Vec<u8>)>,
    written: usize,
    reused: usize,
}

impl PageWriter<'_> {
    fn page_id(&self, level: u8, body: &[u8]) -> Id {
        let mut data = vec![level];
        data.extend_from_slice(body);
        let h = self.vault.keys().dedup.chunk_id(&data);
        let mut id = [0; 16];
        for (to, from) in id.iter_mut().zip(h.0) {
            *to = from;
        }
        Id(id)
    }

    fn put(&mut self, level: u8, leaf: Option<Vec<Kv>>, children: Option<Vec<Child>>) -> Result<PageRef> {
        let body = match (&leaf, &children) {
            (Some(l), _) => minicbor::to_vec(l)?,
            (_, Some(c)) => minicbor::to_vec(c)?,
            _ => Vec::new(),
        };
        let page_id = self.page_id(level, &body);
        if let Some(r) = self.reuse.get(&page_id) {
            self.reused += 1;
            return Ok(*r);
        }
        let page = IndexPage { page_id, level, leaf, children };
        let bytes = minicbor::to_vec(&page)?;
        if let Some(p) = self.packer.take_if(|p| p.len().saturating_add(bytes.len()) > 32 << 20) {
            self.packs.push(p.finish(self.vault.now_ms(), self.vault.device_id()));
        }
        let keys = self.vault.keys();
        let packer = self.packer.get_or_insert_with(|| PackBuilder::new(&keys));
        let loc = packer.add_blob(BLOB_INDEX_PAGE, &page_id.0, &bytes, Some(DEFAULT_COMPRESSION_LEVEL));
        self.written += 1;
        let r = PageRef { pack: packer.id, offset: loc.offset, ct_len: loc.ct_len, blob_index: loc.index, page_id };
        self.reuse.insert(page_id, r);
        Ok(r)
    }
}

/// Splits a sorted list into runs with content-defined boundaries, so that unchanged runs produce identical pages.
fn split_runs<T>(items: Vec<T>, key: impl Fn(&T) -> &[u8], size: impl Fn(&T) -> usize) -> Vec<Vec<T>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    let mut bytes = 0;
    for it in items {
        bytes += size(&it);
        let hash = fnv(key(&it));
        let boundary = hash.is_multiple_of(64) && bytes >= PAGE_TARGET_BYTES / 8;
        cur.push(it);
        if boundary || bytes >= PAGE_MAX_BYTES || (bytes >= PAGE_TARGET_BYTES && hash.is_multiple_of(4)) {
            out.push(std::mem::take(&mut cur));
            bytes = 0;
        }
    }
    if !cur.is_empty() || out.is_empty() {
        out.push(cur);
    }
    out
}

impl State {
    /// Removes tombstones older than the grace period (spec 06 §7 step 2).
    pub fn prune(&mut self, is_old: impl Fn(Ts) -> bool, view: &View) {
        let old = |t: &Option<Ts>| t.is_some_and(&is_old);
        // Prune from the leaves up. Count stored placements, not just visible children: a rescued item
        // or a cycle broken at the root still needs its original parent.
        let mut children = HashMap::<Id, usize>::new();
        for p in self.nodes.values().filter_map(|n| n.placement.as_ref()) {
            *children.entry(p.parent).or_default() += 1;
        }
        let mut leaves: Vec<_> = view.purged_at.keys().filter(|id| !children.contains_key(id)).copied().collect();
        let mut purged = HashSet::new();
        while let Some(id) = leaves.pop() {
            if view.purged_at.get(&id).is_none_or(|t| !is_old(*t)) || self.versions_of(id).any(|(_, r)| r.created.is_some_and(|c| !is_old(c))) {
                continue;
            }
            purged.insert(id);
            if let Some(p) = self.nodes.get(&id).and_then(|n| n.placement.as_ref())
                && let Some(count) = children.get_mut(&p.parent)
            {
                *count -= 1;
                if *count == 0 {
                    leaves.push(p.parent);
                }
            }
        }
        self.nodes.retain(|id, _| !purged.contains(id));
        self.versions.retain(|(n, _), r| !purged.contains(n) && !old(&r.removed));
        for locs in self.chunks.values_mut() {
            // Until GC actually deletes a compacted pack it needs the old locations to check the replacement.
            locs.retain(|pack, l| !old(&l.removed) || (l.known && self.packs.get(pack).is_some_and(|p| p.is_live() && p.is_condemned())));
        }
        self.chunks.retain(|_, l| !l.is_empty());
        let gone: HashSet<Id> = self.packs.iter().filter(|(_, p)| old(&p.forgotten)).map(|(id, _)| *id).collect();
        self.packs.retain(|id, _| !gone.contains(id));
        for locs in self.chunks.values_mut() {
            locs.retain(|p, _| !gone.contains(p));
        }
        self.chunks.retain(|_, l| !l.is_empty());
        self.devices.retain(|_, d| !old(&d.forgotten));
        self.orphans.retain(|_, o| !old(&o.cleared));
    }

    pub fn checkpoint_stats(&self) -> CheckpointStats {
        let mut s = CheckpointStats { nodes: self.nodes.len() as u64, chunks: self.chunks.len() as u64, ..Default::default() };
        for (id, n) in &self.nodes {
            if n.kind == Some(KIND_FILE) {
                s.files += 1;
                if let Some(r) = crate::view::current_version(self, *id).and_then(|v| self.versions.get(&(*id, v))) {
                    s.logical_bytes = s.logical_bytes.saturating_add(r.size);
                }
            }
        }
        for p in self.packs.values().filter(|p| p.is_live()) {
            s.packs += 1;
            s.stored_bytes = s.stored_bytes.saturating_add(p.size);
        }
        s
    }
}

impl Vault {
    pub(crate) fn checkpoint_due(&self, t: &Triggers) -> bool {
        let st = self.inner.st.lock();
        let not_included = {
            let inc = st.base.as_ref().map(|b| &b.included);
            st.logs.keys().filter(|l| !inc.is_some_and(|i| i.contains(l))).count()
        };
        let age = st.base.as_ref().map_or(u64::MAX, |b| self.now_ms().saturating_sub(st.maintenance_time.when(b.cp.ts())));
        st.base.is_none() || st.applied_ops > t.ops || not_included > t.logs || st.applied_bytes > t.bytes || (age > t.age_ms && not_included > 0)
    }

    /// Writes a checkpoint if one is due (or always with `force`). Returns its ID.
    pub async fn checkpoint(&self, force: bool) -> Result<Option<Id>> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.checkpoint(force)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        self.checkpoint_with(force, false).await
    }

    /// After an import, avoid an extra storage listing when the log tail is still small.
    pub async fn checkpoint_if_due(&self) -> Result<Option<Id>> {
        if !self.checkpoint_due(&Triggers::default()) {
            return Ok(None);
        }
        match self.checkpoint(false).await {
            // Offline: another day, or another device.
            #[cfg(not(target_arch = "wasm32"))]
            Err(Error::Storage(crate::storage::StorageError::Unavailable(_))) if self.is_offline_copy() => Ok(None),
            r => r,
        }
    }

    pub(crate) async fn checkpoint_with(&self, force: bool, rewrite_all: bool) -> Result<Option<Id>> {
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        // Base rule: fresh listing.
        let sync = self.sync_locked(&self.journal_keys().await?).await?;
        if let Err(e) = self.ensure_writable().and_then(|()| self.ensure_not_rolled_back()).and_then(|()| self.ensure_complete_view()) {
            return if force { Err(e) } else { Ok(None) };
        }
        if sync.recovery_error.is_some() || sync.recovery_pending != 0 {
            return if force { Err(Error::ContentPending) } else { Ok(None) };
        }
        if !force && !self.checkpoint_due(&Triggers::default()) {
            return Ok(None);
        }
        let grace = self.grace_ms();
        let now = self.now_ms();
        let (mut state, base, included, max_gen) = {
            let st = self.inner.st.lock();
            let base_inc: HashSet<Id> = st.base.as_ref().map_or_default(|b| b.included.clone());
            // Logs of complete, applied transactions that are still listed. A transaction is included whole or not at all:
            // with only some of its parts included, the others could never complete it on another device.
            let mut listed_parts: HashMap<Id, usize> = HashMap::new();
            for (id, seg) in &st.logs {
                if st.listed_logs.contains(id) && !base_inc.contains(id) {
                    let n = listed_parts.entry(seg.txn_id).or_default();
                    *n = n.saturating_add(1);
                }
            }
            let whole = |seg: &LogSegment| listed_parts.get(&seg.txn_id).is_some_and(|n| u32::try_from(*n) == Ok(seg.part_count));
            let mut inc: Vec<Id> = st
                .logs
                .iter()
                .filter(|(id, seg)| st.listed_logs.contains(id) && (base_inc.contains(id) || (st.applied_txns.contains(&seg.txn_id) && whole(seg))))
                .map(|(id, _)| *id)
                .collect();
            inc.extend(base_inc.iter().filter(|id| st.listed_logs.contains(id) && !st.logs.contains_key(id)));
            inc.sort();
            inc.dedup();
            (st.state.clone(), st.base.clone(), inc, st.max_generation_seen)
        };
        if let Some(b) = &base
            && !force
            && included.iter().all(|l| b.included.contains(l))
        {
            return Ok(None);
        }
        let view = View::compute(&state);
        let cutoff = if self.maintenance_deferred() { 0 } else { self.grace_cutoff() };
        let times = self.inner.st.lock().maintenance_time.clone();
        state.prune(|t| times.when(t) < cutoff, &view);

        let base = base.as_deref();
        let reuse = base.filter(|_| !rewrite_all).map_or_default(|b| self.reusable_pages(b));
        let new = NewCheckpoint { state: &state, base, included, max_gen, is_old: &|hlc| times.when_of_any(hlc) < cutoff };
        let (cp_id, cp, pages) = self.write_checkpoint(&new, reuse).await?;

        // Adopt it as the base.
        let mut pack_set: HashSet<Id> = pages.iter().map(|r| r.pack).collect();
        let pages: HashMap<Id, PageRef> = pages.into_iter().map(|r| (r.page_id, r)).collect();
        pack_set.extend(cp.copy_pack);
        let cp = Arc::new(cp);
        let lineage = cp.included_logs.iter().chain(cp.retired_logs.iter().map(|r| &r.log)).copied().collect();
        let loaded = Arc::new(LoadedCheckpoint { id: cp_id, cp: cp.clone(), devices: state.devices.clone(), pages, packs: pack_set, included: lineage });
        {
            let mut st = self.inner.st.lock();
            st.checkpoints.insert(cp_id, cp.clone());
            st.checkpoint_epochs.insert(cp_id, self.keys().write_epoch);
            st.listed_checkpoints.insert(cp_id);
            st.base = Some(loaded.clone());
            // Re-apply anything not included (pending transactions are completed later).
            let inc: HashSet<Id> = loaded.included.clone();
            st.maintenance_time.observe(cp.ts(), now);
            st.replace_state(state);
            let mut extra: Vec<_> = st.logs.iter().filter(|(id, _)| !inc.contains(id)).map(|(_, s)| s.clone()).collect();
            extra.sort_by_key(|s| (s.hlc, s.txn_id, s.part_index));
            let mut by_txn: HashMap<Id, Vec<_>> = HashMap::new();
            for s in extra {
                by_txn.entry(s.txn_id).or_default().push(s);
            }
            st.applied_txns.clear();
            for (txn, parts) in by_txn {
                if parts.first().is_some_and(|p| u32::try_from(parts.len()) == Ok(p.part_count)) {
                    for p in &parts {
                        for op in &p.ops {
                            st.apply(op);
                        }
                    }
                    st.applied_txns.insert(txn);
                }
            }
            st.applied_ops = 0;
            st.applied_bytes = 0;
            st.max_generation_seen = st.max_generation_seen.max(cp.generation);
            st.wrote_checkpoint(&loaded, now, grace);
            st.changed();
        }
        self.save_local_state().await?;
        Ok(Some(cp_id))
    }

    /// The pages of a checkpoint that the next one can refer to.
    fn reusable_pages(&self, base: &LoadedCheckpoint) -> HashMap<Id, PageRef> {
        let packs: HashSet<Id> = base.pages.values().map(|p| p.pack).collect();
        let current_epoch = self.keys().write_epoch;
        let old_epoch = packs.iter().any(|p| self.inner.st.lock().pack_headers.get(p).is_some_and(|h| h.epoch != current_epoch));
        if packs.len() <= MAX_REUSED_PACKS && !old_epoch { base.pages.clone() } else { HashMap::new() }
    }

    /// Stores a checkpoint. It is only published once all its pages, new and reused, have been read back: one that can't be
    /// used would replace those that can.
    async fn write_checkpoint(&self, new: &NewCheckpoint<'_>, reuse: HashMap<Id, PageRef>) -> Result<(Id, Checkpoint, Vec<PageRef>)> {
        let NewCheckpoint { state, base, included, max_gen, is_old } = new;
        let reusing = !reuse.is_empty();
        let mut w = PageWriter { vault: self, reuse, packer: None, packs: Vec::new(), written: 0, reused: 0 };
        let kv: Vec<Kv> = state.to_kv()?.into_iter().map(|(key, value)| Kv { key, value }).collect();
        let runs = split_runs(kv, |k| &k.key, |k| k.key.len() + k.value.len() + 8);
        let mut level: Vec<Child> = runs
            .into_iter()
            .map(|r| {
                let first_key = r.first().map_or_default(|k| k.key.clone());
                let page = w.put(0, Some(r), None)?;
                Ok(Child { first_key, page })
            })
            .collect::<Result<_>>()?;
        let mut depth = 1u8;
        while level.len() > 1 {
            let runs = split_runs(level, |c| &c.first_key, |c| c.first_key.len() + 64);
            level = runs
                .into_iter()
                .map(|r| {
                    let first_key = r.first().map_or_default(|c| c.first_key.clone());
                    let page = w.put(depth, None, Some(r))?;
                    Ok(Child { first_key, page })
                })
                .collect::<Result<_>>()?;
            depth += 1;
        }
        let root = level.pop().ok_or_else(|| Error::Other("empty checkpoint index".into()))?.page;

        let cp_id = Id::random();
        let hlc = self.next_ts().hlc;
        let retired_logs = retired_logs(*base, included, &self.inner.st.lock().listed_logs, hlc, is_old);
        let keys = self.keys();
        let mut packer = w.packer.take().unwrap_or_else(|| PackBuilder::new(&keys));
        let mut cp = Checkpoint {
            schema: SCHEMA_VERSION,
            generation: base.map_or(0, |b| b.cp.generation).max(*max_gen).saturating_add(1),
            parent: base.map(|b| b.id),
            device: self.device_id(),
            hlc,
            root,
            included_logs: included.clone(),
            stats: state.checkpoint_stats(),
            copy_pack: Some(packer.id),
            retired_logs,
        };
        let mut cbor = minicbor::to_vec(&cp)?;
        if cbor.len() <= MAX_BLOB_PAYLOAD {
            packer.add_blob(BLOB_CHECKPOINT_COPY, &cp_id.0, &cbor, Some(DEFAULT_COMPRESSION_LEVEL));
        } else {
            // The redundant copy is optional and has a smaller format limit than the standalone checkpoint.
            cp.copy_pack = None;
            cbor = minicbor::to_vec(&cp)?;
            if cbor.len() > MAX_SINGLE_PAYLOAD {
                return Err(Error::format("checkpoint exceeds the single-object size limit"));
            }
        }
        let mut packs = std::mem::take(&mut w.packs);
        if !packer.is_empty() {
            packs.push(packer.finish(self.now_ms(), self.device_id()));
        }
        for (id, bytes) in packs {
            self.inner.backend.put(&pack_name(&id), bytes).await?;
        }
        let pages = match self.checkpoint_page_refs(&cp).await {
            // A page of the previous checkpoint was damaged or lost since: this device still knows what they all held.
            Err(e) if reusing && !is_unavailable(&e) => return Box::pin(self.write_checkpoint(new, HashMap::new())).await,
            pages => pages?,
        };
        self.inner.backend.put(&checkpoint_name(&cp_id), seal_single(&keys, OBJ_CHECKPOINT, P_CHECKPOINT, &cp_id, &cbor)).await?;
        Ok((cp_id, cp, pages))
    }

    /// What is dated before this is older than the grace period.
    pub(crate) fn grace_cutoff(&self) -> u64 {
        let (grace, now) = (self.grace_ms(), self.now_ms());
        self.inner.st.lock().maintenance_time.cutoff(now, grace)
    }

    pub(crate) fn grace_ms(&self) -> u64 {
        self.with_state(|s| s.setting_u64("gc.grace_days", crate::state::defaults::GC_GRACE_DAYS)).saturating_mul(DAY_MS)
    }
}

/// The `retired_logs` of a new checkpoint: the base's entries younger than the grace period, plus the logs the base's
/// state holds that are no longer listed (deleted by cleanup since, or not yet visible here: either way their operations
/// are in the state). A device whose listing lags keeps seeing a deleted log for less than the grace period, and the
/// entry outlives that.
fn retired_logs(base: Option<&LoadedCheckpoint>, included: &[Id], listed: &HashSet<Id>, hlc: u64, is_old: impl Fn(u64) -> bool) -> Vec<RetiredLog> {
    let Some(base) = base else { return Vec::new() };
    let included: HashSet<&Id> = included.iter().collect();
    let mut out: Vec<RetiredLog> = base.cp.retired_logs.iter().filter(|r| !is_old(r.hlc) && !included.contains(&r.log)).copied().collect();
    let known: HashSet<Id> = out.iter().map(|r| r.log).collect();
    // Only the direct parent's listed logs can be newly gone. Ancestor ids include expired retirements.
    let mut gone: Vec<Id> = base.cp.included_logs.iter().filter(|l| !listed.contains(l) && !included.contains(l) && !known.contains(l)).copied().collect();
    gone.sort();
    out.extend(gone.into_iter().map(|log| RetiredLog { log, hlc }));
    out
}
