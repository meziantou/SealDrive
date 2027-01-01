//! Reading other devices' changes: checkpoint selection and log application (spec 06 §6).

#![expect(
    clippy::arithmetic_side_effects,
    reason = "work counters and sizes of in-memory data: bounded by memory, far below the integer range; sums of sizes read from the vault saturate"
)]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use futures_util::{StreamExt, future::try_join_all, stream};
use serde::Serialize;

use super::index_cache::IndexCache;
use super::{EngineState, LoadedCheckpoint, Vault, read_usable_slots};
use crate::clock::DAY_MS;
use crate::error::{Error, Result};
use crate::format::envelope::{HEADER_LEN, Header, OBJ_CHECKPOINT, OBJ_LOG, OBJ_PACK, ObjectCipher, P_CHECKPOINT, P_LOG, open_single};
use crate::format::objects::{Checkpoint, IndexPage, LogSegment, PageRef, SCHEMA_VERSION};
use crate::format::pack::{BLOB_INDEX_PAGE, FOOTER_LEN, Footer, open_blob, read_footer};
use crate::format::{PREFIX_CHECKPOINTS, PREFIX_LOGS, checkpoint_name, id_from_name, log_name, pack_name};
use crate::ids::Id;
use crate::state::{State, Ts};
use crate::storage::StorageError;

const PARALLEL_READS: usize = 8;
/// The most to read of an index in one request.
const RUN_SIZE: u64 = 1 << 20;
/// Reading that much for nothing takes less time than one more request.
const RUN_GAP: u64 = 64 << 10;

#[derive(Debug, Default, Serialize, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "independent findings, serialized for the apps")]
pub struct SyncReport {
    pub new_logs: usize,
    pub applied_txns: usize,
    pub pending_txns: usize,
    /// Saves that some parts are still missing from, longer than the grace period: the device that wrote them is
    /// presumably gone. They are never applied unless their missing parts arrive, and no longer block maintenance.
    pub abandoned_txns: usize,
    pub unreadable_logs: usize,
    pub unreadable_checkpoints: usize,
    pub checkpoint_generation: u64,
    pub base_changed: bool,
    pub rollback_suspected: bool,
    pub clock_skew_devices: Vec<Id>,
    pub maintenance_deferred: bool,
    pub recovery_pending: usize,
    pub recovery_error: Option<String>,
    pub needs_reunlock: bool,
    /// A newer version of `SealDrive` has changed the vault in a way that this one doesn't know. Until the update, this
    /// session only reads (`Error::UpdateRequired`).
    pub needs_update: bool,
    /// The vault's `sealdrive.json` is missing or damaged, and could not be written again yet. Older versions can't open the
    /// vault without it.
    pub marker_missing: bool,
}

/// Whether an object can't be read because a newer version wrote it, and then whether it is authentic (`EngineState::newer`).
const fn written_by_newer(e: &Error) -> Option<bool> {
    match e {
        Error::UpdateRequired => Some(true),
        Error::Unsupported(_) => Some(false),
        _ => None,
    }
}

/// Decodes the content of a log or a checkpoint. It is authentic: only a newer version can have written what this one can't
/// decode.
fn decode_metadata<T: for<'b> minicbor::Decode<'b, ()>>(cbor: &[u8], schema: impl Fn(&T) -> u32) -> Result<T> {
    minicbor::decode(cbor).ok().filter(|content| schema(content) <= SCHEMA_VERSION).ok_or(Error::UpdateRequired)
}

/// What `EngineState::apply_logs` did.
pub(crate) struct Applied {
    pub changed: bool,
    /// The time of the newest change applied.
    pub max_hlc: u64,
}

impl EngineState {
    /// Applies the known logs that neither the checkpoint (`included`) nor the state has, by whole transactions.
    pub(crate) fn apply_logs(&mut self, included: &HashSet<Id>, now: u64, report: &mut SyncReport) -> Applied {
        let grace = self.state.setting_u64("gc.grace_days", crate::state::defaults::GC_GRACE_DAYS).saturating_mul(DAY_MS);
        let mut incomplete = HashMap::new();
        let mut txns: HashMap<Id, Vec<Arc<LogSegment>>> = HashMap::new();
        let mut txn_bytes: HashMap<Id, usize> = HashMap::new();
        for (id, seg) in &self.logs {
            if !included.contains(id) {
                txns.entry(seg.txn_id).or_default().push(seg.clone());
                let bytes = txn_bytes.entry(seg.txn_id).or_default();
                *bytes = bytes.saturating_add(self.log_sizes.get(id).copied().unwrap_or(0));
            }
        }
        let mut ordered: Vec<(Id, Vec<Arc<LogSegment>>)> = txns.into_iter().collect();
        ordered.sort_by_key(|(t, parts)| (parts.first().map(|p| p.hlc), *t));
        let mut done = Applied { changed: false, max_hlc: 0 };
        for (txn, mut parts) in ordered {
            if self.applied_txns.contains(&txn) {
                continue;
            }
            parts.sort_by_key(|p| p.part_index);
            parts.dedup_by_key(|p| p.part_index);
            let Some(p0) = parts.first().filter(|p| u32::try_from(parts.len()) == Ok(p.part_count)) else {
                // Both this device's first sight of it and the writer's time must be older than the grace period: neither a
                // clock set back here nor a forged old time abandons a save that is still being uploaded.
                let since = self.incomplete_txns.get(&txn).copied().unwrap_or(now);
                incomplete.insert(txn, since);
                let written = parts.iter().map(|p| self.maintenance_time.when(p.ts())).max().unwrap_or(now);
                let cutoff = self.maintenance_time.cutoff(now, grace);
                if since <= cutoff && written <= cutoff {
                    report.abandoned_txns += 1;
                } else {
                    report.pending_txns += 1;
                }
                continue;
            };
            for p in &parts {
                for op in &p.ops {
                    self.apply(op);
                }
                self.applied_ops += p.ops.len();
            }
            self.applied_bytes = self.applied_bytes.saturating_add(txn_bytes.get(&txn).copied().unwrap_or(0));
            self.state.record_commit(p0.device, Ts { hlc: p0.hlc, device: p0.device }, p0.base_generation, p0.device_seq);
            done.max_hlc = done.max_hlc.max(p0.hlc);
            self.applied_txns.insert(txn);
            report.applied_txns += 1;
            done.changed = true;
        }
        self.incomplete_txns = incomplete;
        done
    }

    /// Remembers a log or a checkpoint that was listed but couldn't be read.
    fn unreadable(&mut self, id: Id, e: &Error, now: u64, objects: fn(&mut Self) -> &mut HashMap<Id, u64>) {
        objects(self).entry(id).or_insert(now);
        if let Some(authentic) = written_by_newer(e) {
            self.newer.insert(id, authentic);
        }
    }

    /// Forgets what the logs changed: only `state`, the state of the checkpoint in use, remains.
    pub(crate) fn reset_to(&mut self, state: State) {
        self.replace_state(state);
        self.applied_txns.clear();
        self.applied_ops = 0;
        self.applied_bytes = 0;
        self.chunk_cache.clear();
    }
}

impl Vault {
    /// Lists storage, loads the winning checkpoint and applies new log segments.
    pub async fn sync(&self) -> Result<SyncReport> {
        let commit = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        let keys = self.journal_keys().await?;
        if keys.is_empty() {
            // A normal background poll need not block new commits or count them as interrupted saves.
            drop(commit);
        }
        self.sync_locked(&keys).await
    }

    /// The sync lock is held, and the commit lock too if recovery is needed.
    pub(super) async fn sync_locked(&self, keys: &[String]) -> Result<SyncReport> {
        let (report, _) = self.sync_and_recover_locked(keys).await?;
        Ok(report)
    }

    /// A failed replay is a warning during sync or unlock, but an error for explicit recovery.
    pub(super) async fn sync_and_recover_locked(&self, keys: &[String]) -> Result<(SyncReport, Result<usize>)> {
        let mut report = self.sync_view_locked(keys).await?;
        let mut recovered = Ok(0);
        if report.recovery_pending != 0 {
            recovered = self.recover_journal_locked(keys).await;
            // No second listing for retained entries that are still waiting for data.
            if !matches!(recovered, Ok(0)) {
                let mut updated = self.sync_view_locked(&self.journal_keys().await?).await?;
                updated.new_logs += report.new_logs;
                updated.applied_txns += report.applied_txns;
                updated.base_changed |= report.base_changed;
                report = updated;
            }
            report.recovery_error = recovered.as_ref().err().map(ToString::to_string);
        }
        self.inner.st.lock().last_sync = report.clone();
        Ok((report, recovered))
    }

    /// An object with an unknown key number proves nothing: anyone can write one, and its header is not authenticated when it
    /// is read. The master key was only replaced if a key slot has other keys too, since a rotation stores these first.
    /// Without one, no unlock method could give access to this object: it is a damaged one. `replaced` keeps the answer.
    async fn check_epoch<T>(&self, read: Result<T>, replaced: &mut Option<bool>) -> Result<Result<T>> {
        if !matches!(read, Err(Error::UnknownKeyEpoch)) {
            return Ok(read);
        }
        let replaced = match *replaced {
            Some(r) => r,
            None => *replaced.insert(self.other_keys_exist().await?),
        };
        Ok(if replaced { read } else { Err(Error::integrity("unknown key in the header of an object")) })
    }

    async fn other_keys_exist(&self) -> Result<bool> {
        let (slots, _) = read_usable_slots(&self.inner.backend).await?;
        let keys = self.keys();
        let st = self.inner.st.lock();
        Ok(slots.iter().any(|s| s.header.write_epoch.is_none_or(|e| keys.epoch(e).is_err() && !st.retired_epochs.contains(&e))))
    }

    async fn sync_view_locked(&self, journal: &[String]) -> Result<SyncReport> {
        let now = self.now_ms();
        let backend = self.inner.backend.clone();
        let mut report = SyncReport::default();
        // Before the listing: a removal during it is then noticed next time.
        let removals = self.storage_removals()?;

        // 1. Checkpoints.
        let listed = backend.list(PREFIX_CHECKPOINTS).await?;
        let lost_marker = self.check_marker(now).await?;
        let cp_ids: Vec<Id> = {
            let st = self.inner.st.lock();
            // An empty one is not there yet: a browser creates the file before its content, and may be stopped in between.
            // Else every device would report it, and wait for it before it cleans up.
            listed.iter().filter_map(|(n, size)| id_from_name(n).filter(|id| *size > 0 || st.checkpoints.contains_key(id))).collect()
        };
        let unknown: Vec<Id> = {
            let st = self.inner.st.lock();
            cp_ids.iter().filter(|id| !st.checkpoints.contains_key(id) && !st.newer.contains_key(id)).copied().collect()
        };
        let mut checkpoints = stream::iter(unknown).map(|id| async move { (id, self.read_checkpoint(id).await) }).buffer_unordered(PARALLEL_READS);
        let mut replaced = None;
        while let Some((id, res)) = checkpoints.next().await {
            let res = self.check_epoch(res, &mut replaced).await?;
            let mut st = self.inner.st.lock();
            match res {
                Ok((cp, epoch)) => {
                    st.checkpoints.insert(id, Arc::new(cp));
                    st.checkpoint_epochs.insert(id, epoch);
                }
                Err(Error::UnknownKeyEpoch) => st.needs_reunlock = true,
                Err(e) => st.unreadable(id, &e, now, |st| &mut st.bad_checkpoints),
            }
        }
        let (mut candidates, current) = {
            let mut st = self.inner.st.lock();
            st.listed_checkpoints = cp_ids.iter().copied().collect();
            let known = cp_ids.iter().filter(|id| !st.newer.contains_key(id));
            let c: Vec<(Id, Arc<Checkpoint>)> = known.filter_map(|id| st.checkpoints.get(id).map(|c| (*id, c.clone()))).collect();
            (c, st.base.as_ref().map(|b| b.id))
        };
        candidates.sort_by_key(|c| std::cmp::Reverse(c.1.rank()));
        let mut new_base = None;
        for (id, cp) in &candidates {
            if Some(*id) == current {
                break;
            }
            match self.load_checkpoint(*id, cp.clone()).await {
                Ok((l, state)) => {
                    new_base = Some((Arc::new(l), state));
                    break;
                }
                // Its index has not arrived yet: use an older one for now, and remember that a better one exists.
                Err(e) => self.inner.st.lock().unreadable(*id, &e, now, |st| &mut st.bad_checkpoints),
            }
        }
        {
            // Those that are gone, or not better than the one in use, are not waited for.
            let mut st = self.inner.st.lock();
            let base = new_base.as_ref().map(|(b, _)| b).or(st.base.as_ref()).map(|b| b.cp.rank());
            let needed: HashSet<Id> = cp_ids.iter().filter(|id| st.checkpoints.get(id).is_none_or(|c| base.is_none_or(|b| c.rank() > b))).copied().collect();
            st.bad_checkpoints.retain(|id, _| needed.contains(id));
            report.unreadable_checkpoints = st.bad_checkpoints.len();
        }

        // 2. Logs. Only our logs published before the listing have to be in it: a commit may finish during the sync.
        let own_before: Vec<Id> = self.inner.st.lock().own_logs.iter().copied().collect();
        let log_ids: Vec<Id> = backend.list(PREFIX_LOGS).await?.iter().filter_map(|(n, _)| id_from_name(n)).collect();
        let (included, to_fetch) = {
            let st = self.inner.st.lock();
            let base = new_base.as_ref().map(|(b, _)| b).or(st.base.as_ref());
            let included: HashSet<Id> = base.map_or_default(|b| b.included.clone());
            let known = |id: &Id| st.logs.contains_key(id) || st.newer.contains_key(id) || included.contains(id);
            let to_fetch: Vec<Id> = log_ids.iter().filter(|id| !known(id)).copied().collect();
            (included, to_fetch)
        };
        let mut logs = stream::iter(to_fetch).map(|id| async move { (id, self.read_log(id).await) }).buffer_unordered(PARALLEL_READS);
        while let Some((id, res)) = logs.next().await {
            let res = self.check_epoch(res, &mut replaced).await?;
            let mut st = self.inner.st.lock();
            match res {
                Ok((seg, epoch, size)) => {
                    if seg.device == self.device_id() {
                        st.device_seq = st.device_seq.max(seg.device_seq);
                        if st.own_logs.contains(&id) {
                            st.own_sequences.insert(id, seg.device_seq);
                        }
                    }
                    st.logs.insert(id, Arc::new(seg));
                    st.log_epochs.insert(id, epoch);
                    st.log_sizes.insert(id, size);
                    st.bad_logs.remove(&id);
                    report.new_logs += 1;
                }
                Err(Error::UnknownKeyEpoch) => st.needs_reunlock = true,
                Err(e) => st.unreadable(id, &e, now, |st| &mut st.bad_logs),
            }
        }

        // 3. Rebuild / apply.
        let (pending_journal, recovery_pending) = self.pending_journal_logs(journal).await?;
        {
            let mut st = self.inner.st.lock();
            st.recovery_pending = recovery_pending;
            report.recovery_pending = recovery_pending;
            let listed: HashSet<Id> = log_ids.iter().copied().collect();
            st.listed_logs.clone_from(&listed);
            // One that the checkpoint includes isn't needed any more.
            st.bad_logs.retain(|id, _| listed.contains(id) && !included.contains(id));
            report.unreadable_logs = st.bad_logs.len();
            let EngineState { newer, bad_logs, bad_checkpoints, .. } = &mut *st;
            newer.retain(|id, _| bad_logs.contains_key(id) || bad_checkpoints.contains_key(id));
            let mut changed = if let Some((base, state)) = new_base {
                st.base = Some(base);
                st.reset_to(state);
                report.base_changed = true;
                true
            } else {
                false
            };
            // A writer can sleep through both cleanup and expiration of the retired log ids. Only a receipt
            // in the authenticated checkpoint (not the session's own cached state) proves these edits arrived.
            if let Some(base) = st.base.clone()
                && let Some(device) = base.devices.get(&self.device_id())
            {
                if let Some(&(_, last)) = device.included_sequences.last() {
                    st.device_seq = st.device_seq.max(last);
                }
                let EngineState { own_logs, own_sequences, .. } = &mut *st;
                own_logs.retain(|id| listed.contains(id) || !own_sequences.get(id).is_some_and(|&seq| device.includes_sequence(seq)));
            }
            // Forget cached logs that are gone from storage: cleanup deletes a log only after it has been in a
            // checkpoint for longer than G, and re-applying it on a newer checkpoint whose tombstones were pruned
            // would resurrect pruned records. Our own logs not yet included are kept (they may not be listed yet).
            let own = st.own_logs.clone();
            st.logs.retain(|id, _| listed.contains(id) || (own.contains(id) && !included.contains(id)));
            st.log_epochs.retain(|id, _| listed.contains(id) || own.contains(id));
            {
                let EngineState { logs, log_sizes, .. } = &mut *st;
                log_sizes.retain(|id, _| logs.contains_key(id));
            }
            let applied = st.apply_logs(&included, now, &mut report);
            changed |= applied.changed;
            let max_hlc = applied.max_hlc;
            // Our next changes must be newer than every change we have seen, including those only known through
            // the checkpoint (whose logs are never applied here): otherwise, with a clock behind the other
            // devices', our edits would lose to older ones. A device's last commit time bounds all its changes.
            let seen = st.state.devices.values().filter_map(|d| d.last_seen.map(|t| t.hlc)).max().unwrap_or(0);
            self.inner.hlc.fetch_max(max_hlc.max(seen), std::sync::atomic::Ordering::SeqCst);
            let newest = st.base.as_ref().map(|b| b.cp.hlc).into_iter().chain((seen != 0).then_some(seen)).max().map(crate::clock::hlc_ms);
            st.maintenance_time.update(now, self.inner.clock.monotonic_ms(), newest);
            report.clock_skew_devices =
                st.state.devices.iter().filter_map(|(id, d)| d.last_seen.filter(|t| t.ms() > now.saturating_add(DAY_MS)).map(|_| *id)).collect();
            let EngineState { maintenance_time, state, checkpoints, logs, .. } = &mut *st;
            let newest = state.devices.values().filter_map(|d| d.last_seen).chain(checkpoints.values().map(|c| c.ts())).chain(logs.values().map(|l| l.ts()));
            // The newest of each device first: the others are then known too.
            let mut last = HashMap::<Id, Ts>::new();
            for t in newest {
                last.entry(t.device).and_modify(|l| *l = t.max(*l)).or_insert(t);
            }
            for t in last.into_values() {
                maintenance_time.observe(t, now);
            }
            // Every vault has a checkpoint from its creation: none (hidden, or unreadable) counts as generation 0, or
            // a storage provider could avoid the detection by hiding them all.
            let generation = st.base.as_ref().map_or(0, |b| b.cp.generation);
            report.checkpoint_generation = generation;
            let mut rolled_back = generation < st.max_generation_seen;
            st.max_generation_seen = st.max_generation_seen.max(generation);
            rolled_back |=
                own_before.iter().any(|id| st.own_logs.contains(id) && !included.contains(id) && !listed.contains(id) && !pending_journal.contains(id));
            // A checkpoint that this version can't read explains it: the older ones, and the logs that it includes, are cleaned
            // up. What this device remembers is kept, for the version that can read it.
            rolled_back &= !st.bad_checkpoints.keys().any(|id| st.newer.get(id) == Some(&true));
            let grace = st.state.setting_u64("gc.grace_days", crate::state::defaults::GC_GRACE_DAYS).saturating_mul(DAY_MS);
            report.maintenance_deferred = st.maintenance_time.deferred(now, grace);
            rolled_back |= st.check_seen(&listed, now, grace);
            let EngineState { listed_checkpoints, checkpoints, checkpoint_epochs, own_sequences, own_logs, .. } = &mut *st;
            own_sequences.retain(|id, _| own_logs.contains(id));
            checkpoints.retain(|id, _| listed_checkpoints.contains(id));
            checkpoint_epochs.retain(|id, _| listed_checkpoints.contains(id));
            st.rollback_suspected = rolled_back;
            report.rollback_suspected = rolled_back;
            report.needs_reunlock = st.needs_reunlock;
            report.needs_update = st.needs_update();
            // A failed rejoin must not let the next write skip the rejoin checks.
            if st.last_listing_ms == 0
                || !self.expired(st.last_listing_ms)
                || (!rolled_back && !st.needs_reunlock && report.pending_txns == 0 && report.unreadable_logs == 0 && report.unreadable_checkpoints == 0)
            {
                st.last_listing_ms = now;
            }
            st.storage_removals = removals;
            if changed {
                st.changed();
            }
        }
        if let Some(lost) = lost_marker {
            self.restore_marker(&backend, &lost).await;
        }
        // A newer version may have removed it.
        report.marker_missing = self.inner.st.lock().marker.missing() && !report.needs_update;
        self.save_local_state().await?;
        Ok(report)
    }

    pub(crate) async fn read_checkpoint(&self, id: Id) -> Result<(Checkpoint, u32)> {
        let data = self.inner.backend.get(&checkpoint_name(&id)).await?;
        let epoch = Header::parse(&data)?.epoch;
        let cbor = open_single(&self.keys(), OBJ_CHECKPOINT, P_CHECKPOINT, &id, &data)?;
        Ok((decode_metadata(&cbor, |cp: &Checkpoint| cp.schema)?, epoch))
    }

    /// Reads a log: its content, its key epoch and its stored size.
    pub(crate) async fn read_log(&self, id: Id) -> Result<(LogSegment, u32, usize)> {
        let data = self.inner.backend.get(&log_name(&id)).await?;
        let epoch = Header::parse(&data)?.epoch;
        let cbor = open_single(&self.keys(), OBJ_LOG, P_LOG, &id, &data)?;
        let seg = decode_metadata(&cbor, |seg: &LogSegment| seg.schema)?;
        if seg.part_count == 0 || seg.part_index >= seg.part_count {
            return Err(Error::format("bad log part numbering"));
        }
        Ok((seg, epoch, data.len()))
    }

    /// Loads a checkpoint's full B+tree.
    pub(crate) async fn load_checkpoint(&self, id: Id, cp: Arc<Checkpoint>) -> Result<(LoadedCheckpoint, State)> {
        let mut state = State::default();
        // Of no use next to an offline copy, which has the packs themselves, nor in the browser, where the local state is lost with
        // the page.
        #[cfg(not(target_arch = "wasm32"))]
        let mut cache = self.inner.replica.is_none().then(IndexCache::default);
        #[cfg(target_arch = "wasm32")]
        let mut cache = None::<IndexCache>;
        let refs = match self.walk_pages(&cp, Some(&mut state), cache.as_mut()).await {
            // What this device had kept may be damaged: only the storage tells.
            Err(e) if is_lost(&e) && cache.as_ref().is_some_and(IndexCache::used) => {
                (state, cache) = (State::default(), Some(IndexCache::replacement()));
                self.walk_pages(&cp, Some(&mut state), cache.as_mut()).await?
            }
            r => r?,
        };
        if let Some(cache) = cache {
            self.save_index_cache(cache, &refs).await;
        }
        let packs = refs.iter().map(|r| r.pack).chain(cp.copy_pack).collect();
        let pages = refs.into_iter().map(|r| (r.page_id, r)).collect();
        let included = super::lineage_included(&cp, &self.inner.st.lock().checkpoints);
        Ok((LoadedCheckpoint { id, cp, devices: state.devices.clone(), pages, packs, included }, state))
    }

    /// Lists the page references of a checkpoint without decoding its records.
    pub(crate) async fn checkpoint_page_refs(&self, cp: &Checkpoint) -> Result<Vec<PageRef>> {
        self.walk_pages(cp, None, None).await
    }

    /// Reads every page of an index. Each pack header is read once per walk, including for verify. It is read from the storage even
    /// when the pages of the pack come from `cache`: a checkpoint whose packs are gone must not be used.
    async fn walk_pages(&self, cp: &Checkpoint, mut state: Option<&mut State>, mut cache: Option<&mut IndexCache>) -> Result<Vec<PageRef>> {
        let mut out = vec![cp.root];
        let mut headers = HashMap::new();
        let mut seen = HashSet::from([cp.root.page_id]);
        let mut pos = 0;
        while pos < out.len() {
            let runs = page_runs(out.split_off(pos));
            out.extend(runs.iter().flat_map(|r| &r.pages));
            pos = out.len();
            for runs in runs.chunks(PARALLEL_READS) {
                for page in self.read_runs(runs, &mut headers, cache.as_deref_mut()).await? {
                    if let (Some(s), Some(leaf)) = (state.as_deref_mut(), page.leaf) {
                        for kv in leaf {
                            s.insert_kv(&kv.key, &kv.value).map_err(|_e| Error::UpdateRequired)?;
                        }
                    }
                    for child in page.children.into_iter().flatten() {
                        if !seen.insert(child.page.page_id) {
                            return Err(Error::integrity("repeated checkpoint page"));
                        }
                        out.push(child.page);
                    }
                }
            }
        }
        self.inner.st.lock().pack_headers.extend(headers);
        Ok(out)
    }

    /// The packs that hold the pages of these indexes. Most pages are leaves, which refer to no other: they are not read, so
    /// this doesn't show that they are readable. A page that several indexes share is read once.
    pub(crate) async fn index_packs(&self, roots: Vec<PageRef>) -> Result<HashSet<Id>> {
        let mut packs: HashSet<Id> = roots.iter().map(|r| r.pack).collect();
        let mut headers = HashMap::new();
        let mut seen = HashSet::new();
        let mut next = roots;
        while !next.is_empty() {
            next.retain(|r| seen.insert((r.pack, r.page_id)));
            for runs in page_runs(std::mem::take(&mut next)).chunks(PARALLEL_READS) {
                for page in self.read_runs(runs, &mut headers, None).await? {
                    let children = page.children.into_iter().flatten().map(|c| c.page);
                    if page.level == 1 {
                        packs.extend(children.map(|r| r.pack));
                    } else {
                        next.extend(children.inspect(|r| _ = packs.insert(r.pack)));
                    }
                }
            }
        }
        Ok(packs)
    }

    /// Reads the pages of these runs at the same time. `headers` has those of the packs already read.
    async fn read_runs(&self, runs: &[PageRun], headers: &mut HashMap<Id, Header>, cache: Option<&mut IndexCache>) -> Result<Vec<IndexPage>> {
        let e = match self.try_read_runs(runs, headers, cache).await {
            Ok(pages) => return Ok(pages),
            Err(e) => e,
        };
        let mut repaired = false;
        // Runs are sorted by pack.
        for pack in runs.chunk_by(|a, b| a.pack == b.pack).filter_map(|same| same.first()).map(|r| r.pack) {
            if self.repair_in_copy(pack, &e).await? {
                headers.remove(&pack);
                repaired = true;
            }
        }
        if repaired { self.try_read_runs(runs, headers, None).await } else { Err(e) }
    }

    async fn try_read_runs(&self, runs: &[PageRun], headers: &mut HashMap<Id, Header>, mut cache: Option<&mut IndexCache>) -> Result<Vec<IndexPage>> {
        let missing: HashSet<Id> = runs.iter().map(|r| r.pack).filter(|pack| !headers.contains_key(pack)).collect();
        headers.extend(try_join_all(missing.into_iter().map(|pack| async move { Ok::<_, Error>((pack, self.fetch_pack_header(pack).await?)) })).await?);
        let mut kept = vec![None; runs.len()];
        if let Some(cache) = cache.as_deref_mut() {
            self.read_cached_packs(cache, runs.iter().map(|r| r.pack)).await;
            for (kept, run) in kept.iter_mut().zip(runs) {
                *kept = cache.get(&run.pages);
            }
        }
        let reads: Vec<_> = runs.iter().zip(kept).map(|(run, kept)| self.kept_or_read(run, kept)).collect();
        let read = try_join_all(reads).await?;
        let mut out = Vec::new();
        for (run, (pages, new)) in runs.iter().zip(read) {
            let cipher = self.pack_cipher(run.pack, *headers.get(&run.pack).ok_or_else(|| Error::integrity("missing pack header"))?)?;
            for (r, ct) in run.pages.iter().zip(pages) {
                out.push(index_page(r, open_blob(&cipher, r.blob_index, &ct, None)?)?);
                if let Some(cache) = cache.as_deref_mut().filter(|_| new) {
                    cache.add(r, ct);
                }
            }
        }
        Ok(out)
    }

    /// The encrypted pages of a run, and whether they were read from the storage.
    async fn kept_or_read(&self, run: &PageRun, kept: Option<Vec<Vec<u8>>>) -> Result<(Vec<Vec<u8>>, bool)> {
        match kept {
            Some(pages) => Ok((pages, false)),
            None => Ok((self.read_run(run).await?, true)),
        }
    }

    /// The encrypted pages of a run, from the storage.
    async fn read_run(&self, run: &PageRun) -> Result<Vec<Vec<u8>>> {
        let data = self.inner.backend.get_range(&pack_name(&run.pack), run.start, run.end.saturating_sub(run.start)).await?;
        run.pages
            .iter()
            .map(|r| {
                let start = usize::try_from(r.offset.saturating_sub(run.start)).unwrap_or(usize::MAX);
                data.get(start..start.saturating_add(r.ct_len as usize)).map(<[u8]>::to_vec).ok_or_else(|| Error::integrity("a pack is too short"))
            })
            .collect()
    }

    /// A page of an index, with a new read of its pack's header.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn read_index_page(&self, r: PageRef) -> Result<IndexPage> {
        self.read_runs(&page_runs(vec![r]), &mut HashMap::new(), None).await?.pop().ok_or_else(|| Error::integrity("missing index page"))
    }

    pub(crate) async fn pack_header(&self, pack: Id) -> Result<Header> {
        let repairs = {
            let st = self.inner.st.lock();
            if let Some(h) = st.pack_headers.get(&pack) {
                return Ok(*h);
            }
            st.header_repairs
        };
        let h = self.fetch_pack_header(pack).await?;
        let mut st = self.inner.st.lock();
        if st.header_repairs == repairs {
            st.pack_headers.insert(pack, h);
        }
        drop(st);
        Ok(h)
    }

    pub(crate) async fn fetch_pack_header(&self, pack: Id) -> Result<Header> {
        let b = self.inner.backend.get_range(&pack_name(&pack), 0, HEADER_LEN as u64).await?;
        let h = Header::parse(&b)?;
        if h.object_type != OBJ_PACK {
            return Err(Error::format("not a pack"));
        }
        Ok(h)
    }

    /// Opens a pack that is not in the index, from its size. Its footer is authenticated: only a pack made with the keys of
    /// this vault passes.
    pub(crate) async fn open_pack(&self, pack: Id, size: u64) -> Result<(ObjectCipher, Footer)> {
        let header = self.fetch_pack_header(pack).await?;
        let cipher = ObjectCipher::new(&self.keys(), &header, &pack)?;
        let at = size.checked_sub(FOOTER_LEN as u64).filter(|at| *at >= HEADER_LEN as u64).ok_or_else(|| Error::format("not a pack"))?;
        let footer = read_footer(&cipher, &self.inner.backend.get_range(&pack_name(&pack), at, FOOTER_LEN as u64).await?)?;
        Ok((cipher, footer))
    }

    pub(crate) async fn read_blob(&self, pack: Id, offset: u64, ct_len: u32, blob_index: u32, expected_len: Option<usize>) -> Result<(u8, Vec<u8>)> {
        let header = self.pack_header(pack).await?;
        self.read_blob_with_header(pack, header, offset, ct_len, blob_index, expected_len).await
    }

    pub(crate) async fn read_blob_with_header(
        &self,
        pack: Id,
        header: Header,
        offset: u64,
        ct_len: u32,
        blob_index: u32,
        expected_len: Option<usize>,
    ) -> Result<(u8, Vec<u8>)> {
        let cipher = self.pack_cipher(pack, header)?;
        let ct = self.inner.backend.get_range(&pack_name(&pack), offset, u64::from(ct_len)).await?;
        open_blob(&cipher, blob_index, &ct, expected_len)
    }

    /// The pack is known from a log or a checkpoint that these keys open: its own can't be newer, so the header is damaged.
    fn pack_cipher(&self, pack: Id, header: Header) -> Result<ObjectCipher> {
        ObjectCipher::new(&self.keys(), &header, &pack)
            .map_err(|e| if matches!(e, Error::UnknownKeyEpoch) { Error::integrity("unknown key in the header of a pack") } else { e })
    }
}

fn index_page(r: &PageRef, (blob_type, payload): (u8, Vec<u8>)) -> Result<IndexPage> {
    if blob_type != BLOB_INDEX_PAGE {
        return Err(Error::integrity("expected an index page"));
    }
    // Authentic, like the records that it holds: see `decode_metadata`.
    let page: IndexPage = minicbor::decode(&payload).map_err(|_e| Error::UpdateRequired)?;
    if page.page_id != r.page_id {
        return Err(Error::integrity("page id mismatch"));
    }
    Ok(page)
}

/// Pages that are close to each other in a pack: they are read with one request.
struct PageRun {
    pack: Id,
    start: u64,
    end: u64,
    pages: Vec<PageRef>,
}

fn page_runs(mut pages: Vec<PageRef>) -> Vec<PageRun> {
    pages.sort_unstable_by_key(|r| (r.pack, r.offset));
    let mut runs: Vec<PageRun> = Vec::new();
    for r in pages {
        let end = r.offset.saturating_add(u64::from(r.ct_len));
        match runs.last_mut() {
            Some(run) if run.pack == r.pack && r.offset.checked_sub(run.end).is_some_and(|gap| gap <= RUN_GAP) && end.saturating_sub(run.start) <= RUN_SIZE => {
                run.end = end;
                run.pages.push(r);
            }
            _ => runs.push(PageRun { pack: r.pack, start: r.offset, end, pages: vec![r] }),
        }
    }
    runs
}

/// The object is gone or damaged: trying again won't help, unlike when the storage can't be reached.
pub(crate) const fn is_lost(e: &Error) -> bool {
    is_not_found(e) || matches!(e, Error::Integrity(_) | Error::Format(_))
}

pub(crate) const fn is_not_found(e: &Error) -> bool {
    matches!(e, Error::Storage(StorageError::NotFound(_)))
}

pub(crate) const fn is_unavailable(e: &Error) -> bool {
    matches!(e, Error::Storage(StorageError::Unavailable(_)))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
#[expect(clippy::expect_used, reason = "test code: fails loudly on unexpected values")]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::crypto::Argon2Params;
    use crate::localstore::MemoryLocalStore;
    use crate::storage::MemoryBackend;
    use crate::{CreateOptions, VaultOptions};

    /// A vault with 20,000 folders and an index.
    async fn large_vault() -> Vault {
        let mut opts = VaultOptions::new("device", ManualClock::new(1_780_000_000_000));
        opts.allow_weak_kdf = true;
        opts.allow_weak_password = true;
        let mut create = CreateOptions::new("Vault", "password");
        create.argon = Argon2Params::TEST_ONLY;
        let v = Vault::create(MemoryBackend::new(), MemoryLocalStore::new(), opts, create).await.expect("create vault").vault;
        let paths: Vec<_> = (0..20_000).map(|n| vec![format!("folder {n}")]).collect();
        v.create_folders(Id::ZERO, &paths).await.expect("create folders");
        v.checkpoint(true).await.expect("write checkpoint");
        v
    }

    fn root(v: &Vault) -> Arc<LoadedCheckpoint> {
        v.inner.st.lock().base.clone().expect("a checkpoint")
    }

    /// Each checkpoint refers to pages of the ones before.
    #[tokio::test]
    async fn the_packs_of_an_index_are_known_without_its_leaves() {
        // With pages between the root and the leaves. It depends on random IDs: about one in ten has none.
        let mut v = large_vault().await;
        while v.read_index_page(root(&v).cp.root).await.expect("read page").level == 1 {
            v = large_vault().await;
        }
        let mut roots = Vec::new();
        for (i, folders) in [0, 200, 100, 70].into_iter().enumerate() {
            if folders > 0 {
                let paths: Vec<_> = (0..folders).map(|n| vec![format!("folder {i} {n}")]).collect();
                v.create_folders(Id::ZERO, &paths).await.expect("create folders");
                v.checkpoint(true).await.expect("write checkpoint");
            }
            let base = root(&v);
            let packs: HashSet<Id> = v.checkpoint_page_refs(&base.cp).await.expect("read index").iter().map(|r| r.pack).collect();
            assert_eq!(v.index_packs(vec![base.cp.root]).await.expect("read index"), packs);
            assert_eq!(packs.len(), i + 1);
            roots.push((base.cp.root, packs));
        }
        let all = roots.iter().flat_map(|(_, packs)| packs).copied().collect();
        assert_eq!(v.index_packs(roots.iter().map(|(root, _)| *root).collect()).await.expect("read indexes"), all);
    }

    #[test]
    fn near_pages_are_read_together() {
        let page = |pack: u8, offset, ct_len| PageRef { pack: Id([pack; 16]), offset, ct_len, blob_index: 0, page_id: Id::ZERO };
        let runs = |pages: Vec<PageRef>| page_runs(pages).iter().map(|r| (r.pack.0[0], r.start, r.end, r.pages.len())).collect::<Vec<_>>();
        assert_eq!(runs(vec![page(2, 40, 10), page(1, 50, 10), page(1, 40, 10)]), [(1, 40, 60, 2), (2, 40, 50, 1)]);
        assert_eq!(runs(vec![page(1, 0, 10), page(1, 10 + RUN_GAP, 10)]), [(1, 0, 20 + RUN_GAP, 2)]);
        assert_eq!(runs(vec![page(1, 0, 10), page(1, 11 + RUN_GAP, 10)]).len(), 2);
        assert_eq!(runs(vec![page(1, 0, 1 << 20), page(1, 1 << 20, 1)]).len(), 2);
        // Offsets that no writer makes: each page has its own request, which fails.
        assert_eq!(runs(vec![page(1, 5, 10), page(1, 5, 10), page(1, u64::MAX, 10)]).len(), 3);
    }
}
