//! Retention, garbage collection, compaction, migration, cleanup, verify and stats (spec 09).

#![expect(
    clippy::arithmetic_side_effects,
    reason = "work counters and sizes of in-memory data: bounded by memory, far below the integer range; sums of sizes read from the vault saturate"
)]

use std::collections::{BTreeMap, HashMap, HashSet};

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

use super::checkpoint::Triggers;
use super::read::{StorageCheck, decode_chunk_list};
use super::sync::is_unavailable;
use super::write::TxBuilder;
use super::{EngineState, Vault};
use crate::clock::DAY_MS;
use crate::crypto::{SUITE_V1, ct_eq};
use crate::error::{Error, Result};
use crate::format::objects::Checkpoint;
use crate::format::pack::{BLOB_CHUNK_LIST, BLOB_DATA, parse_pack};
use crate::format::{PREFIX_PACKS, checkpoint_name, id_from_name, log_name, pack_name};
use crate::hex;
use crate::ids::{ChunkId, Id};
use crate::state::defaults;
use crate::state::{ChunkLocation, ChunkRef, Content, KIND_FILE, Lifecycle, Op, State, Ts};
use crate::storage::StorageError;
use crate::view::{Eff, View, current_version, version_conflicts};

/// Deletions done at the same time: saves wait for them.
const PARALLEL_DELETIONS: usize = 10;

/// How many starts after an absence are kept. The oldest ones are then counted as one.
const MAX_ABSENCES: usize = 400;

/// How many observations of future dates are kept for each device, one per day at most.
const MAX_OBSERVATIONS: usize = 400;

/// How many deletions are tried when the storage refuses them all, as with an access token that may write but not delete.
const MAX_REFUSED_DELETIONS: usize = 100;

#[derive(Clone, Debug)]
#[expect(clippy::struct_excessive_bools, reason = "independent switches, one per task")]
pub struct MaintenanceOptions {
    pub retention: bool,
    pub gc: bool,
    pub compact: bool,
    pub checkpoint: bool,
    pub cleanup: bool,
}

impl Default for MaintenanceOptions {
    fn default() -> Self {
        Self { retention: true, gc: true, compact: true, checkpoint: true, cleanup: true }
    }
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct MaintenanceReport {
    pub maintenance_deferred: bool,
    pub orphan_cleanup_deferred: bool,
    pub trash_purged: usize,
    pub versions_removed: usize,
    pub packs_condemned: usize,
    pub packs_uncondemned: usize,
    pub packs_deleted: usize,
    pub packs_compacted: usize,
    pub bytes_rewritten: u64,
    pub orphans_recorded: usize,
    pub orphans_deleted: usize,
    /// Unused packs that are never deleted, because this vault's keys don't authenticate them: they are damaged, or were
    /// written with keys that this device doesn't have, maybe by another vault.
    pub orphans_kept: usize,
    pub logs_deleted: usize,
    pub checkpoints_deleted: usize,
    pub checkpoint_written: Option<Id>,
    pub migration_remaining_bytes: u64,
    /// Saves that have been incomplete here for too long (`SyncReport::abandoned_txns`): they are ignored, but kept. Their
    /// device may have uploaded everything, and only the synchronization of this one is stuck.
    pub abandoned_saves: usize,
    /// Chunks whose only copy was damaged or lost since a compaction: stored again from the pack that it had replaced.
    pub chunks_repaired: usize,
    /// What was left out because of objects that are damaged, gone, or can't be accessed. The rest was done.
    pub problems: Vec<String>,
}

impl MaintenanceReport {
    /// Keeps an error about one object for the report, so that the rest goes on. Returns the others: they concern the
    /// connection to the storage, or the whole vault.
    fn note(&mut self, e: Error) -> Result<()> {
        if !matches!(&e, Error::Integrity(_) | Error::Format(_) | Error::Storage(_)) || is_unavailable(&e) {
            return Err(e);
        }
        let problem = e.to_string();
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
        Ok(())
    }

    /// The problems as an error, if there are any.
    pub fn error(&self) -> Option<Error> {
        (!self.problems.is_empty()).then(|| Error::Other(self.problems.join("; ")))
    }
}

#[derive(Debug, Default, Serialize, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "independent findings, serialized for the apps")]
pub struct VerifyReport {
    pub ok: bool,
    pub full: bool,
    /// The storage view was incomplete, so even a successful check of the visible files is inconclusive.
    pub incomplete: bool,
    pub packs_checked: usize,
    pub blobs_checked: usize,
    pub missing_packs: Vec<Id>,
    pub size_mismatches: Vec<Id>,
    pub damaged_blobs: Vec<String>,
    pub chunks_without_location: Vec<String>,
    pub damaged_versions: Vec<(Id, Id)>,
    /// The paths of the files with a damaged version.
    pub damaged_files: Vec<String>,
    pub unreadable_logs: usize,
    pub unreadable_checkpoints: usize,
    pub pending_transactions: usize,
    pub abandoned_transactions: usize,
    pub recovery_pending: usize,
    pub recovery_error: Option<String>,
    pub orphans: usize,
    pub rollback_suspected: bool,
    pub needs_reunlock: bool,
    pub needs_update: bool,
    /// See `SyncReport::marker_missing`.
    pub marker_missing: bool,
    /// Unlock methods that no longer open the vault, although nobody removed them: what they are, for the user.
    pub damaged_unlock_methods: Vec<String>,
    pub missing_unlock_methods: Vec<String>,
    /// Those that can't be checked: they were added by an older version, or on a device whose change has not arrived.
    pub unchecked_unlock_methods: usize,
    /// Objects that were damaged in the offline copy of this device only, and that the storage has replaced.
    pub copy_repaired: usize,
    /// Those that the storage could not replace. The check of the storage reports them too if the vault needs them.
    pub copy_damaged: usize,
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct VaultStats {
    pub folders: u64,
    pub files: u64,
    pub logical_bytes: u64,
    /// Versions kept other than the current ones, also those of the items in the recycle bin.
    pub history_versions: u64,
    pub history_bytes: u64,
    pub trash_items: u64,
    pub trash_bytes: u64,
    pub versions: u64,
    pub chunks: u64,
    pub packs: u64,
    pub stored_bytes: u64,
    /// Part of `stored_bytes`: replaced or unused, deleted after the grace period.
    pub condemned_packs: u64,
    pub condemned_bytes: u64,
    pub logs: u64,
    pub checkpoints: u64,
    pub checkpoint_generation: u64,
    pub devices: u64,
    pub write_epoch: u32,
    pub migration_remaining_bytes: u64,
}

/// Which file it belongs to is only known after a full check.
fn damaged_content() -> Error {
    Error::integrity("the content of some files is damaged; check the vault's integrity for their list")
}

/// Whether an error is about one object, that the disk can't read or that may not be read, and not about the storage.
pub(super) const fn is_unreadable(e: &Error) -> bool {
    matches!(e, Error::Storage(StorageError::Io(_) | StorageError::PermissionDenied(_)))
}

/// The next checkpoints replace it.
fn unreadable_index(e: Error) -> Error {
    if is_unavailable(&e) { e } else { Error::integrity(format!("an index of the vault can't be read; old data is kept until a new one replaces it ({e})")) }
}

/// Chunks (data and chunk lists) referenced by live versions.
pub(crate) struct LiveSet {
    pub chunks: HashSet<(ChunkId, u8)>,
}

/// The chunk lists read by a maintenance run, by ID, count and size. Their content never changes, and the steps need them
/// again, some while saves wait.
type ChunkLists = HashMap<(ChunkId, u32, u64), Vec<ChunkRef>>;

/// A place where a chunk is: a pack, and where in it.
type Located = (Id, ChunkLocation);

/// The packs that hold the indexes of checkpoints.
#[derive(Default)]
struct IndexPacks {
    /// The checkpoints whose index was read.
    read: HashSet<Id>,
    packs: HashSet<Id>,
}

/// What cleanup can delete once the index of the winner is known to be readable.
struct Obsolete {
    winner: Id,
    logs: Vec<Id>,
    checkpoints: Vec<Id>,
}

#[derive(Default)]
struct PackUsage {
    live: u64,
    total: u64,
}

/// Device-local observations only. Logical ordering must not make a newly observed change years old or years away.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct MaintenanceTime {
    last_wall: Option<u64>,
    #[serde(skip)]
    last_tick: Option<u64>,
    floor: Option<u64>,
    /// For each start after an absence of more than a day: when it was, and the part of the absence that nothing confirms. Either
    /// the app was closed for that long, or the clock has moved meanwhile.
    #[serde(default)]
    absences: BTreeMap<u64, u64>,
    /// For each device with dates in the future: the newest date known on some days, and when that was.
    future: BTreeMap<Id, BTreeMap<u64, u64>>,
}

impl MaintenanceTime {
    pub(super) fn update(&mut self, now: u64, tick: u64, newest: Option<u64>) {
        // Across restarts there is no trusted elapsed clock. A long absence or an apparently old vault
        // on first use is indistinguishable from a fast clock: start a fresh observation period.
        let uncertain = match (self.last_wall, self.last_tick) {
            (None, _) => newest.is_some_and(|ms| now.saturating_sub(ms) > DAY_MS),
            (Some(wall), None) => now.abs_diff(wall) > defaults::GC_GRACE_DAYS * DAY_MS,
            (Some(wall), Some(prev)) => now.abs_diff(wall.saturating_add(tick.saturating_sub(prev))) > DAY_MS,
        };
        let went_back = self.floor.into_iter().chain(self.absences.last_key_value().map(|(at, _)| *at)).any(|ms| now < ms);
        if uncertain || went_back {
            self.floor = Some(now);
            // The new period covers them. One dated in the future would otherwise hold every deletion until then.
            self.absences.clear();
        } else if let (Some(wall), None) = (self.last_wall, self.last_tick) {
            // Waiting for a whole period each time would stop the cleanup of a vault that isn't opened every day.
            let unconfirmed = now.saturating_sub(wall).saturating_sub(DAY_MS);
            if unconfirmed > 0 {
                let total = self.absences.entry(now).or_default();
                *total = total.saturating_add(unconfirmed);
            }
            while self.absences.len() > MAX_ABSENCES {
                let Some((_, oldest)) = self.absences.pop_first() else { break };
                if let Some(mut next) = self.absences.first_entry() {
                    *next.get_mut() = next.get().saturating_add(oldest);
                }
            }
        }
        // Keep the two observations together, without forcing a metadata rewrite on every idle poll.
        if uncertain || self.last_tick.is_none() || self.last_wall.is_none_or(|wall| now.abs_diff(wall) >= 3_600_000) {
            self.last_wall = Some(now);
            self.last_tick = Some(tick);
        }
    }

    /// The user knows that the clock is right: the dates of the changes can be trusted at once.
    pub(super) fn confirm(&mut self) {
        self.floor = None;
        self.absences.clear();
    }

    /// What is dated before this is older than `age`. Every decision to delete something because of its age uses this or
    /// `age`: an absence counts for one day at most, since the clock may have moved while the app was closed.
    pub(super) fn cutoff(&self, now: u64, age: u64) -> u64 {
        let mut cutoff = now.saturating_sub(age);
        for (at, unconfirmed) in self.absences.iter().rev() {
            if *at <= cutoff {
                break;
            }
            cutoff = cutoff.saturating_sub(*unconfirmed);
        }
        cutoff
    }

    pub(super) fn deferred(&self, now: u64, grace: u64) -> bool {
        self.floor.is_some_and(|since| self.cutoff(now, grace) < since)
    }

    /// `newest` is the last change known from a device, or a checkpoint that it wrote. When it is dated in the future, what
    /// this device sees for the first time is as old as this observation, whatever its date says.
    pub(super) fn observe(&mut self, newest: Ts, now: u64) {
        if newest.ms() <= now.saturating_add(DAY_MS) {
            return;
        }
        let seen = self.future.entry(newest.device).or_default();
        if let Some((&hlc, &at)) = seen.last_key_value() {
            if hlc >= newest.hlc {
                return;
            }
            // One observation per day is enough. The earlier changes of the day only get a little younger.
            if at / DAY_MS == now / DAY_MS {
                seen.remove(&hlc);
            }
        }
        seen.insert(newest.hlc, now);
        // The same, for changes seen more than a year ago.
        while seen.len() > MAX_OBSERVATIONS {
            seen.pop_first();
        }
    }

    /// When a change was made, for every decision about its age. One wrong clock also moves the dates of the devices that see its
    /// changes, since a later change needs a later date. So a date in the future is replaced by the day when this device
    /// first saw it, also after the clocks have caught up: nothing is deleted too early, and nothing is kept for years.
    pub(super) fn when(&self, t: Ts) -> u64 {
        self.first_seen(t.device, t.hlc).map_or_else(|| t.ms(), |seen| seen.min(t.ms()))
    }

    fn first_seen(&self, device: Id, hlc: u64) -> Option<u64> {
        self.future.get(&device)?.range(hlc..).next().map(|(_, seen)| *seen)
    }

    /// The same for a date whose device is not known.
    pub(super) fn when_of_any(&self, hlc: u64) -> u64 {
        let ms = crate::clock::hlc_ms(hlc);
        self.future.keys().filter_map(|d| self.first_seen(*d, hlc)).max().map_or(ms, |seen| seen.min(ms))
    }

    fn age(&self, t: Ts, now: u64) -> u64 {
        let since = self.when(t).max(self.floor.unwrap_or(0));
        let unconfirmed = self.absences.iter().rev().take_while(|(at, _)| **at > since).fold(0_u64, |sum, (_, ms)| sum.saturating_add(*ms));
        now.saturating_sub(since).saturating_sub(unconfirmed)
    }
}

impl EngineState {
    /// Whether a save that this device has only a part of uses this pack.
    fn in_incomplete_save(&self, pack: &Id) -> bool {
        let of_it = |op: &Op| matches!(op, Op::AddPack { pack: added, .. } if added == pack);
        self.logs.values().filter(|seg| self.incomplete_txns.contains_key(&seg.txn_id)).any(|seg| seg.ops.iter().any(of_it))
    }

    /// What is in the recycle bin for too long, and since when.
    fn expired_trash(&self, view: &View, now: u64) -> impl Iterator<Item = (Id, Ts)> {
        let days = self.state.setting_u64("trash.retention_days", defaults::TRASH_RETENTION_DAYS);
        self.state.nodes.iter().filter(move |_| days > 0).filter_map(move |(id, n)| match n.effective_lifecycle() {
            Some(Lifecycle::Trashed(t, _))
                if matches!(view.eff.get(id), Some(Eff::Trashed { explicit: true })) && self.maintenance_time.age(*t, now) > days.saturating_mul(DAY_MS) =>
            {
                Some((*id, *t))
            }
            _ => None,
        })
    }

    /// The winner, its fallback, and every checkpoint still within the grace period.
    fn retained_checkpoint_ids(&self, cutoff: u64) -> HashSet<Id> {
        let recent = |id: &&Id| self.checkpoints.get(id).is_some_and(|cp| self.maintenance_time.when(cp.ts()) >= cutoff);
        let mut ids: HashSet<_> = self.listed_checkpoints.iter().filter(recent).copied().collect();
        if let Some(base) = &self.base {
            ids.insert(base.id);
            ids.extend(base.cp.parent);
        }
        ids
    }
}

impl Vault {
    /// Called when the client is idle or has a background slot. Only complete daily runs count, and their time is local to
    /// this device and vault. A checkpoint may be due sooner. Fails if something had to be left out, after doing the rest.
    pub async fn automatic_maintenance(&self, compact: bool) -> Result<()> {
        let Some(_guard) = self.inner.maintenance_lock.try_lock() else { return Ok(()) };
        let sync = self.sync().await?;
        if sync.pending_txns != 0 || self.inner.st.lock().base.is_none() {
            return Err(Error::ContentPending);
        }
        let key = format!("vault/{}/maintenance", self.vault_id());
        let now = self.now_ms();
        // The session opened on the storage keeps the time of its own runs.
        let daily = match self.direct_store().get(&key).await? {
            Some(bytes) => {
                let last = u64::from_le_bytes(bytes.try_into().map_err(|_| Error::format("invalid local maintenance time"))?);
                now.checked_sub(last).is_none_or(|elapsed| elapsed >= DAY_MS)
            }
            None => true,
        };
        if daily || self.checkpoint_due(&Triggers::default()) {
            if let Some(d) = self.begin_direct().await? {
                let r = Box::pin(d.automatic_maintenance(compact)).await;
                Box::pin(self.end_direct(&d)).await;
                return r;
            }
            let opts = MaintenanceOptions { retention: daily, gc: daily, compact: daily && compact, ..Default::default() };
            let report = self.maintenance_after_sync(opts).await?;
            // Done, even with problems: damage doesn't go away before the next day.
            if daily && !report.maintenance_deferred && !report.orphan_cleanup_deferred {
                self.inner.local.put(&key, now.to_le_bytes().to_vec()).await?;
            }
            return report.error().map_or(Ok(()), Err);
        }
        Ok(())
    }

    /// Whether what is in the recycle bin should have been deleted a week ago or more: no device runs maintenance.
    pub fn maintenance_overdue(&self) -> bool {
        const LATE: u64 = 7 * DAY_MS;
        let (view, now) = (self.view(), self.now_ms());
        self.inner.st.lock().expired_trash(&view, now.saturating_sub(LATE)).next().is_some()
    }

    /// Runs the maintenance tasks. Safe to run on several devices at once. Look at `problems` in the report: an object that
    /// is damaged doesn't make the run fail.
    pub async fn maintenance(&self, opts: MaintenanceOptions) -> Result<MaintenanceReport> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.maintenance(opts)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        let _guard = self.inner.maintenance_lock.lock().await;
        let report = self.sync().await?;
        if report.pending_txns != 0 {
            return Err(Error::ContentPending);
        }
        self.maintenance_after_sync(opts).await
    }

    fn maintenance_ready(&self, r: &mut MaintenanceReport) -> Result<bool> {
        self.ensure_maintenance_view()?;
        r.maintenance_deferred |= self.maintenance_deferred();
        Ok(!r.maintenance_deferred)
    }

    async fn maintenance_after_sync(&self, opts: MaintenanceOptions) -> Result<MaintenanceReport> {
        let mut r = MaintenanceReport { abandoned_saves: self.last_sync_report().abandoned_txns, ..Default::default() };
        if let Err(e) = self.maintenance_steps(&opts, &mut r).await {
            // What came first is more useful to know than what it led to: after a change that could not be stored, the next
            // steps wait for it.
            return Err(if is_unavailable(&e) { e } else { r.error().unwrap_or(e) });
        }
        r.migration_remaining_bytes = self.migration_remaining();
        Ok(r)
    }

    /// Each step checks what it needs. One that can't be completed doesn't keep the others: without them, the storage would
    /// only grow, and opening the vault would get slower and slower.
    async fn maintenance_steps(&self, opts: &MaintenanceOptions, r: &mut MaintenanceReport) -> Result<()> {
        {
            let _c = self.inner.commit_lock.lock().await;
            let _s = self.inner.sync_lock.lock().await;
            if !self.maintenance_ready(r)? {
                return Ok(());
            }
            if opts.retention {
                self.retention(r).await.or_else(|e| r.note(e))?;
            }
        }
        let mut lists = ChunkLists::new();
        if opts.compact {
            self.compact(&mut lists, r).await.or_else(|e| r.note(e))?;
        }
        if opts.gc {
            self.gc(&mut lists, r).await.or_else(|e| r.note(e))?;
            self.sweep_orphans(r).await.or_else(|e| r.note(e))?;
        }
        if opts.checkpoint && !r.maintenance_deferred {
            match self.checkpoint(false).await {
                Ok(id) => r.checkpoint_written = id,
                Err(e) => r.note(e)?,
            }
        }
        if opts.cleanup {
            self.cleanup(r).await.or_else(|e| r.note(e))?;
        }
        Ok(())
    }

    async fn retention(&self, r: &mut MaintenanceReport) -> Result<()> {
        let now = self.now_ms();
        let view = self.view();
        let ops = {
            let st = self.inner.st.lock();
            let s = &st.state;
            let mut ops = Vec::new();
            let max_count = s.setting_u64("versions.max_count", defaults::VERSIONS_MAX_COUNT);
            let max_age = s.setting_u64("versions.max_age_days", defaults::VERSIONS_MAX_AGE_DAYS);
            let age = |t: Ts| st.maintenance_time.age(t, now);
            for (node, t) in st.expired_trash(&view, now) {
                ops.push(Op::SetLifecycle { node, lifecycle: Lifecycle::Purged(self.next_ts(), Some(t)) });
                r.trash_purged += 1;
            }
            for (id, n) in &s.nodes {
                if n.kind != Some(KIND_FILE) {
                    continue;
                }
                let cur = current_version(s, *id);
                // Kept for a while, with the versions that show where the conflict comes from.
                let conflicts = version_conflicts(s, *id);
                let recent = |v: &Id| s.versions.get(&(*id, *v)).and_then(|r| r.created).is_some_and(|t| age(t) < 30 * DAY_MS);
                let protected: HashSet<Id> =
                    if conflicts.tips.iter().any(recent) { conflicts.branches.into_iter().chain(conflicts.lineage).collect() } else { HashSet::new() };
                let mut older: Vec<(Id, &crate::state::VersionRecord)> =
                    s.versions_of(*id).filter(|(v, r)| Some(*v) != cur && r.removed.is_none() && r.content.is_some()).collect();
                older.sort_by_key(|v| std::cmp::Reverse(v.1.created));
                for (pos, (v, rec)) in older.iter().enumerate() {
                    let a = rec.created.map_or(0, age);
                    if protected.contains(v) {
                        continue;
                    }
                    let too_many = max_count > 0 && pos as u64 >= max_count.saturating_sub(1);
                    let too_old = max_age > 0 && a > max_age.saturating_mul(DAY_MS);
                    if too_many || too_old {
                        ops.push(Op::RemoveVersion { node: *id, version: *v, ts: self.next_ts() });
                        r.versions_removed += 1;
                    }
                }
            }
            ops
        };
        self.publish_locked(ops).await
    }

    /// Mark phase: every chunk reachable from a non-purged node's non-removed versions.
    async fn live_set(&self, lists: &mut ChunkLists) -> Result<LiveSet> {
        let (live, damaged) = self.mark(None, lists).await?;
        match damaged.first() {
            None => Ok(live),
            // Be conservative and keep everything: what this file uses is not known.
            Some(&(node, _)) => {
                Err(Error::integrity(format!("cannot read the content of {}; check the vault's integrity for the list of damaged files", self.path_of(node))))
            }
        }
    }

    /// For full verification, `verified` contains only data authenticated in this scan at its indexed location.
    async fn mark(&self, verified: Option<&HashMap<ChunkId, u64>>, known: &mut ChunkLists) -> Result<(LiveSet, Vec<(Id, Id)>)> {
        let view = self.view();
        let contents: Vec<_> = self.with_state(|s| {
            s.versions
                .iter()
                .filter(|((n, _), r)| {
                    r.removed.is_none() && !matches!(view.eff.get(n), Some(Eff::Purged { .. })) && s.nodes.get(n).is_some_and(|x| x.kind.is_some())
                })
                .filter_map(|(k, r)| r.content.clone().map(|c| (*k, c, r.size)))
                .collect()
        });
        drop(view); // reading the chunk lists can take long
        let mut chunks = HashSet::new();
        let mut damaged = Vec::new();
        let mut check = StorageCheck::default();
        // The user needs the list of all the damaged files, not the first error.
        let mut read = async |id, kind| match check.find_anywhere(self, id, kind).await {
            Err(e) if is_unreadable(&e) => Ok(None),
            r => r,
        };
        for (version, c, size) in contents {
            let mut ok = true;
            let refs = match c {
                Content::Inline(list) => list,
                Content::Lists(lists) => {
                    let mut refs = Vec::new();
                    for l in lists {
                        chunks.insert((l.id, BLOB_CHUNK_LIST));
                        let key = (l.id, l.count, l.bytes);
                        if let Some(part) = known.get(&key) {
                            refs.extend_from_slice(part);
                            continue;
                        }
                        let data = read(l.id, BLOB_CHUNK_LIST).await?;
                        match data.map(|bytes| decode_chunk_list(&bytes, &l)) {
                            Some(Ok(part)) => {
                                refs.extend_from_slice(&part);
                                known.insert(key, part);
                            }
                            _ => ok = false,
                        }
                    }
                    refs
                }
            };
            if refs.iter().try_fold(0u64, |n, c| n.checked_add(c.len)) != Some(size) {
                ok = false;
            }
            for c in refs {
                chunks.insert((c.id, BLOB_DATA));
                // A bad footer or another damaged blob in the same pack need not prevent restoring this chunk.
                if let Some(verified) = verified
                    && verified.get(&c.id) != Some(&c.len)
                    && read(c.id, BLOB_DATA).await?.is_none_or(|bytes| bytes.len() as u64 != c.len)
                {
                    ok = false;
                }
            }
            if !ok {
                damaged.push(version);
            }
        }
        Ok((LiveSet { chunks }, damaged))
    }

    fn pack_usage(s: &State, live: &LiveSet) -> HashMap<Id, PackUsage> {
        // Compare like with like: rewriting a pack cannot reclaim its header, directory or padding.
        let mut out = HashMap::<Id, PackUsage>::new();
        for (chunk, locs) in &s.chunks {
            for (pack, loc) in locs {
                if !loc.known {
                    continue;
                }
                let usage = out.entry(*pack).or_default();
                usage.total = usage.total.saturating_add(u64::from(loc.ct_len));
                if loc.removed.is_none() && live.chunks.contains(&(*chunk, loc.blob_type)) {
                    usage.live = usage.live.saturating_add(u64::from(loc.ct_len));
                }
            }
        }
        out
    }

    async fn compact(&self, lists: &mut ChunkLists, r: &mut MaintenanceReport) -> Result<()> {
        let live = self.live_set(lists).await?;
        let keys = self.keys();
        let (candidates, mut by_pack, target) = self.with_dates(|s, dates| {
            let usage = Self::pack_usage(s, &live);
            let ratio = s.setting_f64("compaction.min_live_ratio", defaults::COMPACTION_MIN_LIVE_RATIO);
            let target = s.setting_u64("pack.target_size", defaults::PACK_TARGET_SIZE);
            let mut small: Vec<Id> = Vec::new();
            let mut cands: Vec<Id> = Vec::new();
            for (id, p) in &s.packs {
                let Some(added) = p.added.filter(|_| p.is_live() && !p.is_condemned()) else { continue };
                let Some(bytes) = usage.get(id).filter(|b| b.live > 0) else { continue };
                let migrate = p.epoch != keys.write_epoch || p.suite != SUITE_V1;
                #[expect(clippy::cast_precision_loss, reason = "a ratio of byte counts: precision beyond 2^52 bytes doesn't matter")]
                let sparse = (bytes.live as f64) < ratio * bytes.total as f64;
                if migrate || sparse {
                    cands.push(*id);
                } else if p.size < target / 4 && self.now_ms().saturating_sub(dates.when(added)) > 3_600_000 {
                    small.push(*id);
                }
            }
            let small_total: u64 = small.iter().filter_map(|p| s.packs.get(p)).map(|p| p.size).sum();
            if small.len() > 1 && small_total >= target {
                cands.extend(small);
            }
            cands.sort();
            let mut by_pack: HashMap<_, Vec<_>> = cands.iter().map(|id| (*id, Vec::new())).collect();
            if !by_pack.is_empty() {
                for (chunk, kind) in &live.chunks {
                    if let Some(locs) = s.chunks.get(chunk) {
                        for (pack, loc) in locs {
                            if loc.known
                                && loc.blob_type == *kind
                                && loc.removed.is_none()
                                && let Some(chunks) = by_pack.get_mut(pack)
                            {
                                chunks.push(*chunk);
                            }
                        }
                    }
                }
            }
            (cands, by_pack, target)
        });
        // Committed in batches, and as soon as the storage can't be reached: what is done stays done, and the next run goes on
        // from there.
        let batch_bytes = target.saturating_mul(8);
        let mut batch = 0;
        let mut tx = TxBuilder::new(self);
        // Chunks copied by this run. Only these may be dropped from another pack without a new copy. A copy found in any
        // other pack doesn't count: another device may be compacting that pack right now and rely on this one. (Those who
        // copy never form such a circle: a copy is always newer than every pack its device was compacting.)
        let mut copied = HashSet::new();
        let mut check = StorageCheck::default();
        let mut stopped = None;
        for pack in candidates {
            // Another device may have compacted it since the last batch.
            if !self.with_state(|s| s.packs.get(&pack).is_some_and(|p| p.is_live() && !p.is_condemned())) {
                continue;
            }
            let blobs: Vec<(ChunkId, ChunkLocation)> = self.with_state(|s| {
                by_pack
                    .remove(&pack)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|c| s.chunks.get(&c).and_then(|l| l.get(&pack)).filter(|l| l.known && l.removed.is_none()).map(|l| (c, *l)))
                    .collect()
            });
            if blobs.is_empty() {
                continue;
            }
            let mut moved = Vec::new();
            for (c, loc) in &blobs {
                let blob = (*c, loc.blob_type);
                if copied.contains(&blob) {
                    moved.push(*c);
                    continue;
                }
                // Any copy will do, if this one is damaged.
                match check.find_anywhere(self, *c, loc.blob_type).await.and_then(|data| data.ok_or_else(damaged_content)) {
                    Ok(data) => {
                        tx.add_blob(self, loc.blob_type, *c, &data, true).await?;
                        copied.insert(blob);
                        moved.push(*c);
                        r.bytes_rewritten += data.len() as u64;
                        batch += data.len() as u64;
                    }
                    Err(e) => {
                        stopped = r.note(e).err();
                        if stopped.is_some() {
                            break;
                        }
                    }
                }
            }
            // The pack goes away once it is empty. What can't be read stays, for a repair, and what was copied must not be
            // copied again by each run.
            let empty = moved.len() == blobs.len();
            // Only the copied chunks lose their location here. The others are dead for this device, but a device
            // that has not seen the delete may still restore or edit their file (it then comes back): their
            // locations stay, like those of any condemned pack, so that reads find them and GC uncondemns the
            // pack instead of deleting it.
            if !moved.is_empty() {
                tx.ops.push(Op::RemoveChunkLocations { pack, chunks: moved, ts: self.next_ts() });
            }
            if empty {
                tx.ops.push(Op::CondemnPack { pack, ts: self.next_ts() });
                r.packs_compacted += 1;
            }
            if stopped.is_some() {
                break;
            }
            if batch >= batch_bytes {
                std::mem::replace(&mut tx, TxBuilder::new(self)).commit(self).await?;
                batch = 0;
            }
        }
        tx.commit(self).await?;
        stopped.map_or(Ok(()), Err)
    }

    /// Index live chunks without a non-condemned alternative once, rather than scanning all chunks for every pack.
    fn needed_packs(s: &State, live: &LiveSet) -> HashSet<Id> {
        let mut needed = HashSet::new();
        for (chunk, kind) in &live.chunks {
            let Some(locs) = s.chunks.get(chunk) else { continue };
            let usable = |loc: &ChunkLocation| loc.known && loc.removed.is_none() && loc.blob_type == *kind;
            if locs.iter().any(|(p, loc)| usable(loc) && s.packs.get(p).is_some_and(|r| r.is_live() && !r.is_condemned())) {
                continue;
            }
            for (pack, loc) in locs {
                if usable(loc) && s.packs.get(pack).is_some_and(crate::state::PackRecord::is_condemned) {
                    needed.insert(*pack);
                }
            }
        }
        needed
    }

    /// Condemns the packs that hold nothing in use, and deletes those condemned for longer than the grace period.
    async fn gc(&self, lists: &mut ChunkLists, r: &mut MaintenanceReport) -> Result<()> {
        let cutoff = self.grace_cutoff();
        // Mark, and read the replacements, without blocking uploads. Once ready to delete, pin the view through the final
        // ForgetPack.
        let revision = self.change_counter();
        let mut live = self.live_set(lists).await?;
        let readable = if self.maintenance_ready(r)? { self.readable_replacements(&live, &self.expired_packs(cutoff)).await? } else { HashMap::new() };
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        if !self.maintenance_ready(r)? {
            return Ok(());
        }
        if !self.journal_keys().await?.is_empty() {
            return Err(Error::ContentPending);
        }
        if self.change_counter() != revision {
            live = self.live_set(lists).await?;
        }
        // Condemn / uncondemn.
        let ops = {
            let st = self.inner.st.lock();
            let s = &st.state;
            let usage = Self::pack_usage(s, &live);
            let needed = Self::needed_packs(s, &live);
            let mut ops = Vec::new();
            for (id, p) in &s.packs {
                let Some(added) = p.added.filter(|_| p.is_live()) else { continue };
                let lb = usage.get(id).map_or(0, |b| b.live);
                if !p.is_condemned() && lb == 0 && st.maintenance_time.when(added) < cutoff {
                    // Locations stay: a device that has not seen the condemnation may still deduplicate
                    // into this pack, and uncondemning must make that data reachable again.
                    ops.push(Op::CondemnPack { pack: *id, ts: self.next_ts() });
                    r.packs_condemned += 1;
                } else if p.is_condemned() && lb > 0 && needed.contains(id) {
                    // Live data whose only copy is here (a device deduplicated into it).
                    ops.push(Op::UncondemnPack { pack: *id, ts: self.next_ts() });
                    r.packs_uncondemned += 1;
                }
            }
            ops
        };
        self.publish_locked(ops).await?;

        let mut to_delete = self.expired_packs(cutoff);
        if !to_delete.is_empty() {
            self.keep_last_copies(&live, &readable, &mut to_delete, r).await?;
        }
        let gone = self.delete_objects(to_delete.into_iter().map(|id| (id, pack_name(&id))), r).await?;
        r.packs_deleted += gone.len();
        self.publish_locked(gone.into_iter().map(|pack| Op::ForgetPack { pack, ts: self.next_ts() }).collect()).await
    }

    /// The packs condemned for longer than the grace period.
    fn expired_packs(&self, cutoff: u64) -> HashSet<Id> {
        let st = self.inner.st.lock();
        let old = |t: Ts| st.maintenance_time.when(t) < cutoff;
        st.state.packs.iter().filter(|(_, p)| p.is_live() && p.is_condemned() && p.condemned.is_some_and(old)).map(|(id, _)| *id).collect()
    }

    /// Where a chunk is in the packs to delete, including the locations retired by a compaction, and where else.
    fn replaced_locations(&self, chunk: ChunkId, kind: u8, to_delete: &HashSet<Id>) -> (Vec<Located>, Vec<Located>) {
        self.with_state(|s| {
            let locs = s.chunks.get(&chunk).into_iter().flatten();
            let old: Vec<_> = locs.filter(|(p, loc)| loc.known && loc.blob_type == kind && to_delete.contains(p)).map(|(p, loc)| (*p, *loc)).collect();
            let new = if old.is_empty() { Vec::new() } else { s.usable_locations(&chunk, false) };
            (old, new)
        })
    }

    /// The chunks in use that are in packs to delete, with another place where each one was just read. After the replacement
    /// of a key, this is the whole vault. Those that can't be read are left to `keep_last_copies`.
    async fn readable_replacements(&self, live: &LiveSet, to_delete: &HashSet<Id>) -> Result<HashMap<(ChunkId, u8), Located>> {
        let mut out = HashMap::new();
        if to_delete.is_empty() {
            return Ok(out);
        }
        let mut check = StorageCheck::default();
        for &(chunk, kind) in &live.chunks {
            for location in self.replaced_locations(chunk, kind, to_delete).1 {
                match check.find_in(self, chunk, kind, &[location]).await {
                    Ok(Some(_)) => {
                        out.insert((chunk, kind), location);
                        break;
                    }
                    Err(e) if is_unavailable(&e) => return Err(e),
                    Ok(None) | Err(_) => {}
                }
            }
        }
        Ok(out)
    }

    /// Removes from `to_delete` the packs that hold the last readable copy of something in use. A replacement was read back
    /// when a compaction made it, but can be damaged or lost during the grace period. Such chunks are then stored again, and
    /// their old packs wait for another grace period. `readable` has the replacements that were read already.
    async fn keep_last_copies(
        &self,
        live: &LiveSet,
        readable: &HashMap<(ChunkId, u8), Located>,
        to_delete: &mut HashSet<Id>,
        r: &mut MaintenanceReport,
    ) -> Result<()> {
        let mut check = StorageCheck::default();
        let mut tx = TxBuilder::new(self);
        let (mut kept, mut repaired) = (HashSet::new(), HashSet::new());
        let mut damaged = HashMap::<Id, Vec<ChunkId>>::new();
        for &(chunk, kind) in &live.chunks {
            let (old, new) = self.replaced_locations(chunk, kind, to_delete);
            if old.is_empty() || readable.get(&(chunk, kind)).is_some_and(|l| new.contains(l)) {
                continue;
            }
            let lost = match check.find_in(self, chunk, kind, &new).await {
                Ok(Some(_)) => continue,
                Ok(None) => true,
                // It may be readable later: its location stays.
                Err(e) => {
                    r.note(e)?;
                    false
                }
            };
            match check.find_in(self, chunk, kind, &old).await.and_then(|data| data.ok_or_else(damaged_content)) {
                Ok(data) => {
                    tx.add_blob(self, kind, chunk, &data, true).await?;
                    r.chunks_repaired += 1;
                    repaired.extend(old.iter().map(|(p, _)| *p));
                    for (pack, _) in new.iter().filter(|(_, loc)| lost && loc.blob_type == kind) {
                        damaged.entry(*pack).or_default().push(chunk);
                    }
                }
                Err(e) => r.note(e)?,
            }
            kept.extend(old.into_iter().map(|(p, _)| p));
        }
        tx.flush(self).await?;
        let mut ops = tx.take_ops();
        ops.extend(damaged.into_iter().map(|(pack, chunks)| Op::RemoveChunkLocations { pack, chunks, ts: self.next_ts() }));
        ops.extend(repaired.into_iter().map(|pack| Op::CondemnPack { pack, ts: self.next_ts() }));
        self.publish_locked(ops).await?;
        to_delete.retain(|id| !kept.contains(id));
        Ok(())
    }

    /// Deletes objects, and returns those that are gone. One that can't be deleted doesn't keep the others.
    async fn delete_objects(&self, objects: impl Iterator<Item = (Id, String)>, r: &mut MaintenanceReport) -> Result<Vec<Id>> {
        let objects: Vec<_> = objects.collect();
        let mut gone = Vec::new();
        let (mut failed, mut failures) = (None, 0);
        for group in objects.chunks(PARALLEL_DELETIONS) {
            let results = join_all(group.iter().map(|(_, name)| self.inner.backend.delete(name))).await;
            for ((id, _), result) in group.iter().zip(results) {
                match result {
                    Ok(()) | Err(StorageError::NotFound(_)) => gone.push(*id),
                    // Locked by another program or by its owner, or written by someone else on a shared disk.
                    Err(e @ (StorageError::Io(_) | StorageError::PermissionDenied(_))) => {
                        failed.get_or_insert(e);
                        failures += 1;
                    }
                    // The storage can't be reached. The next run notices those that are gone.
                    Err(e) => return Err(e.into()),
                }
            }
            if gone.is_empty() && failures >= MAX_REFUSED_DELETIONS {
                break;
            }
        }
        if let Some(e) = failed {
            r.note(e.into())?;
        }
        Ok(gone)
    }

    /// Deletes the packs that nothing mentions: they were left by uploads that never finished.
    async fn sweep_orphans(&self, r: &mut MaintenanceReport) -> Result<()> {
        if !self.maintenance_ready(r)? {
            return Ok(());
        }
        let cutoff = self.grace_cutoff();
        // The long reads come first, because saves wait for the locks. What they show stays true: objects don't change, and
        // whether something mentions a pack is looked at again.
        let mut retained = IndexPacks::default();
        if !self.read_retained_packs(cutoff, &mut retained).await? {
            // The fallback may not have synced yet. We cannot identify its packs, but a new
            // checkpoint can still make the current winner the next readable fallback.
            r.orphan_cleanup_deferred = true;
            return Ok(());
        }
        let listed: Vec<(Id, u64)> =
            self.inner.backend.list(PREFIX_PACKS).await?.iter().filter_map(|(n, size)| id_from_name(n).map(|id| (id, *size))).collect();
        let is_referenced = |st: &EngineState, id: &Id, retained: &IndexPacks| {
            st.state.packs.get(id).is_some_and(|p| p.added.is_some() && p.forgotten.is_none()) || retained.packs.contains(id) || st.in_incomplete_save(id)
        };
        let is_expired =
            |st: &EngineState, id: &Id| st.state.orphans.get(id).is_some_and(|o| o.cleared.is_none() && st.maintenance_time.when(o.first_seen) < cutoff);
        let expired: Vec<_> = {
            let st = self.inner.st.lock();
            listed.iter().filter(|(id, _)| is_expired(&st, id) && !is_referenced(&st, id, &retained)).copied().collect()
        };
        let leftovers = self.own_leftovers(expired, r).await?;

        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        if !self.maintenance_ready(r)? {
            return Ok(());
        }
        if !self.journal_keys().await?.is_empty() {
            return Err(Error::ContentPending);
        }
        if !self.read_retained_packs(cutoff, &mut retained).await? {
            r.orphan_cleanup_deferred = true;
            return Ok(());
        }
        let mut ops = Vec::new();
        let deletions: Vec<_> = {
            let st = self.inner.st.lock();
            let s = &st.state;
            for (id, _) in &listed {
                match s.orphans.get(id).filter(|o| o.cleared.is_none()) {
                    Some(_) if is_referenced(&st, id, &retained) => ops.push(Op::ClearOrphan { object: *id, ts: self.next_ts() }),
                    None if !is_referenced(&st, id, &retained) => {
                        ops.push(Op::RecordOrphan { object: *id, object_type: 1, ts: self.next_ts() });
                        r.orphans_recorded += 1;
                    }
                    _ => {}
                }
            }
            leftovers.into_iter().filter(|id| is_expired(&st, id) && !is_referenced(&st, id, &retained)).collect()
        };
        let gone = self.delete_objects(deletions.into_iter().map(|id| (id, pack_name(&id))), r).await?;
        r.orphans_deleted += gone.len();
        ops.extend(gone.into_iter().map(|object| Op::ClearOrphan { object, ts: self.next_ts() }));
        self.publish_locked(ops).await
    }

    /// Those of these packs that this vault wrote. What its keys don't authenticate is not a leftover. It can be the data of
    /// someone else: of a device that replaced the master key at the same time as another one, or of another vault in the
    /// same folder.
    async fn own_leftovers(&self, packs: Vec<(Id, u64)>, r: &mut MaintenanceReport) -> Result<Vec<Id>> {
        let mut out = Vec::new();
        for (id, size) in packs {
            // A browser that is stopped before the end of a write leaves an empty file. Read, not only listed as such.
            if size == 0 && self.inner.backend.get(&pack_name(&id)).await.is_ok_and(|content| content.is_empty()) {
                out.push(id);
                continue;
            }
            match self.open_pack(id, size).await {
                Ok(_) => out.push(id),
                Err(e) if is_unavailable(&e) => return Err(e),
                // Deleted meanwhile by another device, which clears it.
                Err(Error::Storage(StorageError::NotFound(_))) => {}
                Err(_) => r.orphans_kept += 1,
            }
        }
        Ok(out)
    }

    /// Adds the packs referenced by the retained checkpoints: the winner, its parent, and every checkpoint newer than G.
    /// Returns false if one of these checkpoints can't be read yet.
    async fn read_retained_packs(&self, cutoff: u64, out: &mut IndexPacks) -> Result<bool> {
        let others = {
            let st = self.inner.st.lock();
            if let Some(base) = &st.base {
                out.read.insert(base.id);
                out.packs.extend(&base.packs);
            }
            let others: Option<Vec<_>> = st
                .retained_checkpoint_ids(cutoff)
                .into_iter()
                .filter(|id| !out.read.contains(id))
                .map(|id| Some((id, st.checkpoints.get(&id)?.clone())))
                .collect();
            let Some(others) = others else { return Ok(false) };
            others
        };
        out.packs.extend(self.index_packs(others.iter().map(|(_, cp)| cp.root).collect()).await.map_err(unreadable_index)?);
        for (id, cp) in others {
            out.packs.extend(cp.copy_pack);
            out.read.insert(id);
        }
        Ok(true)
    }

    fn obsolete(&self, cutoff: u64) -> Option<Obsolete> {
        let st = self.inner.st.lock();
        let base = st.base.as_ref()?;
        // A log may go once it has been part of a checkpoint for longer than G and the winner includes it
        // (spec 09 §7, refined: the older checkpoint can be the winner itself or one of its predecessors).
        let mut old_included: HashSet<Id> = HashSet::new();
        let old = |cp: &Checkpoint| st.maintenance_time.when(cp.ts()) < cutoff;
        for cp in st.checkpoints.values().filter(|c| old(c) && c.generation <= base.cp.generation) {
            old_included.extend(cp.included_logs.iter().copied());
        }
        let logs: Vec<Id> = base.cp.included_logs.iter().filter(|l| st.listed_logs.contains(l) && old_included.contains(l)).copied().collect();
        let checkpoints: Vec<Id> = st
            .checkpoints
            .iter()
            // Never one that is better than the base: it is waiting for its index, and may be the only one with its changes.
            .filter(|(id, cp)| st.listed_checkpoints.contains(id) && Some(**id) != base.cp.parent && old(cp) && cp.rank() < base.cp.rank())
            .map(|(id, _)| *id)
            .collect();
        (!logs.is_empty() || !checkpoints.is_empty()).then_some(Obsolete { winner: base.id, logs, checkpoints })
    }

    /// Whether the storage still has the winner. Do not discard recovery history based solely on a warm checkpoint cache.
    async fn check_winner(&self, winner: Id, written: Option<Id>) -> Result<()> {
        let (cp, _) = self.read_checkpoint(winner).await.map_err(unreadable_index)?;
        // The pages of the one that this run wrote were read back before it was published.
        if written != Some(winner) {
            self.checkpoint_page_refs(&cp).await.map_err(unreadable_index)?;
        }
        Ok(())
    }

    async fn cleanup(&self, r: &mut MaintenanceReport) -> Result<()> {
        if !self.maintenance_ready(r)? {
            return Ok(());
        }
        let cutoff = self.grace_cutoff();
        // Before the locks: saves wait for them.
        let checked = match self.obsolete(cutoff) {
            Some(o) => Some((o.winner, self.check_winner(o.winner, r.checkpoint_written).await)),
            None => None,
        };
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        if !self.maintenance_ready(r)? {
            return Ok(());
        }
        self.inner.backend.delete_leftovers().await;
        let Some(Obsolete { winner, logs, checkpoints }) = self.obsolete(cutoff) else { return Ok(()) };
        match checked {
            Some((id, result)) if id == winner => result?,
            // Another one won meanwhile.
            _ => self.check_winner(winner, r.checkpoint_written).await?,
        }
        r.logs_deleted += self.delete_objects(logs.into_iter().map(|l| (l, log_name(&l))), r).await?.len();
        r.checkpoints_deleted += self.delete_objects(checkpoints.into_iter().map(|c| (c, checkpoint_name(&c))), r).await?.len();
        Ok(())
    }

    pub fn migration_remaining(&self) -> u64 {
        let epoch = self.keys().write_epoch;
        self.with_state(|s| {
            s.packs
                .values()
                .filter(|p| p.is_live() && !p.is_condemned() && p.added.is_some() && (p.epoch != epoch || p.suite != SUITE_V1))
                .map(|p| p.size)
                .sum()
        })
    }

    /// Re-encrypts every pack written with an older suite or key epoch, then rewrites the index.
    pub async fn migrate(&self) -> Result<MaintenanceReport> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.migrate()).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        let _guard = self.inner.maintenance_lock.lock().await;
        let mut r = MaintenanceReport::default();
        self.sync().await?;
        self.ensure_maintenance_view()?;
        self.compact(&mut ChunkLists::new(), &mut r).await?;
        r.checkpoint_written = self.checkpoint_with(true, true).await?;
        r.migration_remaining_bytes = self.migration_remaining();
        Ok(r)
    }

    pub async fn verify(&self, full: bool) -> Result<VerifyReport> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.verify(full)).await;
            Box::pin(self.end_direct(&d)).await;
            let mut r = r?;
            if full {
                self.verify_copy(&mut r).await?;
            }
            return Ok(r);
        }
        self.inner.st.lock().marker.reset();
        let sync = self.sync().await?;
        let mut rep = VerifyReport {
            full,
            unreadable_logs: sync.unreadable_logs,
            pending_transactions: sync.pending_txns,
            abandoned_transactions: sync.abandoned_txns,
            recovery_pending: sync.recovery_pending,
            recovery_error: sync.recovery_error,
            rollback_suspected: sync.rollback_suspected,
            needs_reunlock: sync.needs_reunlock,
            needs_update: sync.needs_update,
            marker_missing: sync.marker_missing,
            ..Default::default()
        };
        let listed: HashMap<Id, u64> = self.inner.backend.list(PREFIX_PACKS).await?.into_iter().filter_map(|(n, s)| id_from_name(&n).map(|i| (i, s))).collect();
        let mut packs = HashSet::new();
        self.with_state(|s| {
            for (id, pack) in s.packs.iter().filter(|(_, p)| p.is_live() && p.added.is_some()) {
                match listed.get(id) {
                    None => rep.missing_packs.push(*id),
                    Some(size) if *size != pack.size => rep.size_mismatches.push(*id),
                    _ => {}
                }
                packs.insert(*id);
            }
        });
        // Sync can use cached logs and trees, or fall back to an older checkpoint. Verify storage itself.
        let cutoff = self.grace_cutoff();
        let (logs, retained, mut unreadable) = {
            let st = self.inner.st.lock();
            let logs: Vec<_> = st.logs.keys().filter(|id| st.base.as_ref().is_none_or(|b| !b.included.contains(id))).copied().collect();
            let retained = st.retained_checkpoint_ids(cutoff);
            let unreadable = st.bad_checkpoints.keys().chain(retained.difference(&st.listed_checkpoints)).copied().collect::<HashSet<_>>();
            (logs, retained, unreadable)
        };
        for id in logs {
            if self.read_log(id).await.is_err() {
                rep.unreadable_logs += 1;
            }
        }
        for id in &retained {
            let Ok((cp, _)) = self.read_checkpoint(*id).await else {
                unreadable.insert(*id);
                continue;
            };
            let Ok(pages) = self.checkpoint_page_refs(&cp).await else {
                unreadable.insert(*id);
                continue;
            };
            // A full check also reads the pack directory, footer and checkpoint copy, once per pack.
            for pack in cp.copy_pack.into_iter().chain(pages.into_iter().map(|page| page.pack)) {
                packs.insert(pack);
                if !listed.contains_key(&pack) {
                    unreadable.insert(*id);
                }
            }
        }
        rep.unreadable_checkpoints = unreadable.len();
        rep.incomplete = retained.is_empty()
            || rep.unreadable_checkpoints != 0
            || rep.unreadable_logs != 0
            || rep.pending_transactions != 0
            || rep.recovery_pending != 0
            || rep.recovery_error.is_some()
            || rep.needs_reunlock
            || rep.needs_update;
        let slots = self.check_slots().await?;
        (rep.damaged_unlock_methods, rep.missing_unlock_methods, rep.unchecked_unlock_methods) = (slots.damaged, slots.missing, slots.unchecked);
        rep.orphans = self.with_state(|s| s.orphans.values().filter(|o| o.cleared.is_none()).count());
        let mut verified = HashMap::new();
        if full {
            let keys = self.keys();
            for id in &packs {
                if !listed.contains_key(id) {
                    continue;
                }
                rep.packs_checked += 1;
                match self.inner.backend.get(&pack_name(id)).await {
                    Ok(data) => match parse_pack(&keys, id, &data) {
                        Ok((_, dir, blobs)) => {
                            for (i, (e, (t, payload))) in dir.entries.iter().zip(blobs).enumerate() {
                                rep.blobs_checked += 1;
                                if t != BLOB_DATA && t != BLOB_CHUNK_LIST {
                                    continue;
                                }
                                let chunk = keys.dedup.chunk_id(&payload);
                                if !ct_eq(&chunk.0, &e.id) {
                                    rep.damaged_blobs.push(format!("{id}:{}", hex::encode(&e.id)));
                                    continue;
                                }
                                if let Some(loc) = self.with_state(|s| s.chunks.get(&chunk)?.get(id).copied())
                                    && loc.known
                                    && loc.removed.is_none()
                                {
                                    if loc.blob_index as usize != i
                                        || loc.offset != e.offset
                                        || loc.ct_len != e.ct_len
                                        || loc.plain_len != e.plain_len
                                        || loc.blob_type != t
                                    {
                                        rep.damaged_blobs.push(format!("{id}:{} (index mismatch)", chunk.to_hex()));
                                    } else if t == BLOB_DATA {
                                        verified.insert(chunk, payload.len() as u64);
                                    }
                                }
                            }
                        }
                        Err(e) => rep.damaged_blobs.push(format!("{id}: {e}")),
                    },
                    Err(StorageError::NotFound(_)) => rep.missing_packs.push(*id),
                    // A bad sector, for example. The files that need it are looked for below.
                    Err(e @ (StorageError::Io(_) | StorageError::PermissionDenied(_) | StorageError::TooLarge(_))) => {
                        rep.damaged_blobs.push(format!("{id}: {e}"));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let (live, damaged) = self.mark(full.then_some(&verified), &mut ChunkLists::new()).await?;
        rep.damaged_versions = damaged;
        if !rep.missing_packs.is_empty() {
            // A cleanup deletes these before it can say so: it may be running on another device, or have been interrupted.
            let expired = self.expired_packs(cutoff);
            let needed = self.with_state(|s| Self::needed_packs(s, &live));
            rep.missing_packs.retain(|id| !expired.contains(id) || needed.contains(id));
        }
        for (c, kind) in &live.chunks {
            if self.with_state(|s| !s.usable_locations(c, true).iter().any(|(_, l)| l.blob_type == *kind)) {
                rep.chunks_without_location.push(c.to_hex());
            }
        }
        rep.damaged_files = rep.damaged_versions.iter().map(|(n, _)| self.path_of(*n)).collect();
        rep.damaged_files.sort();
        rep.damaged_files.dedup();
        rep.ok = rep.missing_packs.is_empty()
            && rep.size_mismatches.is_empty()
            && rep.damaged_blobs.is_empty()
            && rep.chunks_without_location.is_empty()
            && rep.damaged_versions.is_empty()
            && rep.damaged_unlock_methods.is_empty()
            && rep.missing_unlock_methods.is_empty()
            && !rep.incomplete
            && !rep.rollback_suspected
            && !rep.marker_missing;
        Ok(rep)
    }

    pub fn stats(&self) -> VaultStats {
        let view = self.view();
        let epoch = self.keys().write_epoch;
        let mut st = self.with_state(|s| {
            let mut out = VaultStats {
                devices: s.devices.values().filter(|d| d.forgotten.is_none()).count() as u64,
                chunks: s.chunks.len() as u64,
                write_epoch: epoch,
                ..Default::default()
            };
            for (id, n) in &s.nodes {
                let eff = view.eff.get(id);
                let Some(eff) = eff else { continue };
                let cur = current_version(s, *id);
                let size = cur.and_then(|v| s.versions.get(&(*id, v))).map_or(0, |r| r.size);
                match eff {
                    Eff::Active => {
                        if n.kind == Some(KIND_FILE) {
                            out.files += 1;
                            out.logical_bytes = out.logical_bytes.saturating_add(size);
                        } else {
                            out.folders += 1;
                        }
                    }
                    Eff::Trashed { explicit } => {
                        if *explicit && view.parent.get(id).is_some_and(|p| view.is_active(p)) {
                            out.trash_items += 1;
                        }
                        out.trash_bytes = out.trash_bytes.saturating_add(size);
                    }
                    Eff::Purged { .. } => {}
                }
                if !eff.is_purged() {
                    for (v, r) in s.versions_of(*id) {
                        if r.removed.is_none() && r.content.is_some() {
                            out.versions += 1;
                            if Some(v) != cur {
                                out.history_versions += 1;
                                out.history_bytes = out.history_bytes.saturating_add(r.size);
                            }
                        }
                    }
                }
            }
            for p in s.packs.values().filter(|p| p.is_live() && p.added.is_some()) {
                out.packs += 1;
                out.stored_bytes = out.stored_bytes.saturating_add(p.size);
                if p.is_condemned() {
                    out.condemned_packs += 1;
                    out.condemned_bytes = out.condemned_bytes.saturating_add(p.size);
                }
            }
            out
        });
        let s = self.inner.st.lock();
        st.logs = s.listed_logs.len() as u64;
        st.checkpoints = s.listed_checkpoints.len() as u64;
        st.checkpoint_generation = s.base.as_ref().map_or(0, |b| b.cp.generation);
        drop(s);
        st.migration_remaining_bytes = self.migration_remaining();
        st
    }
}
