//! Offline copies: exchanging changes between the copy of a vault on this device and its storage (spec 06 §13).
//!
//! The session works on the copy, so its changes are saved at once, whether the storage can be reached or not. They are
//! checked again before they are sent: the storage may have deleted, meanwhile, data or items that they use.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::Serialize;

use super::maintenance::is_unreadable;
use super::read::{StorageCheck, decode_chunk_list};
use super::write::TxBuilder;
use super::{Credential, EngineState, LockedVault, SyncReport, Vault, VaultOptions, VerifyReport, read_usable_slots};
use crate::clock::DAY_MS;
use crate::error::{Error, Result};
use crate::format::envelope::{OBJ_CHECKPOINT, OBJ_LOG, P_CHECKPOINT, P_LOG, open_single, seal_single};
use crate::format::keyslot::{KeyBundle, KeySlot};
use crate::format::objects::{LogSegment, SCHEMA_VERSION};
use crate::format::pack::{BLOB_CHUNK_LIST, BLOB_DATA, parse_pack, read_directory};
use crate::format::{PREFIX_CHECKPOINTS, PREFIX_LOGS, PREFIX_PACKS, checkpoint_name, id_from_name, log_name, pack_name, slot_name};
use crate::ids::{ChunkId, Id};
use crate::localstore::LocalStore;
use crate::state::{Attrs, ChunkRef, Content, Lifecycle, LocEntry, Op, State, TrashInfo, VersionRecord};
use crate::storage::{Backend, FileLock, LOCK_DOWNLOAD, LOCK_LISTING, LOCK_SYNC, Listing, ReplicaBackend, StorageError, check_len};
use crate::view::View;

/// Packs of a save that was never finished are dropped after this time. An upload can last for days.
const ABANDONED_MS: u64 = 7 * DAY_MS;

/// What `Vault::replicate` did.
#[derive(Debug, Default, Serialize, Clone)]
pub struct ReplicationReport {
    pub sync: SyncReport,
    /// Changes sent to the storage.
    pub sent: usize,
    /// Nothing was sent or removed: the storage looks older than before, its master key changed, or it needs a newer version.
    pub blocked: bool,
    /// Data that the storage had deleted and that waiting changes still use, sent again.
    pub restored_chunks: usize,
    /// Items deleted permanently on another device, brought back in the recycle bin because they were changed here.
    pub restored_items: usize,
    /// Files with a change that can't be sent, because its content is nowhere any more.
    pub unrecoverable: Vec<String>,
    /// Packs that the vault uses and that the storage lost. The copy keeps its own.
    pub missing_packs: usize,
    /// The storage has no unlock method that can be used any more: only the copy, which keeps its own, can still be opened.
    /// Any new unlock method repairs the storage.
    pub unlock_methods_lost: bool,
    pub status: ReplicationStatus,
}

/// The state of an offline copy.
#[derive(Debug, Default, Serialize, Clone, PartialEq, Eq)]
pub struct ReplicationStatus {
    /// Changes that the storage doesn't have yet.
    pub pending_changes: usize,
    /// The last time the storage was synchronized with.
    pub last_sync_ms: u64,
    pub total_bytes: u64,
    /// What is still to download before every file can be read without the storage.
    pub missing_bytes: u64,
    pub missing_objects: usize,
}

/// Keeps the state of the sessions opened on the storage itself apart: they are another device of the vault.
struct DirectStore(Arc<dyn LocalStore>);

const DIRECT: &str = "direct/";

#[async_trait::async_trait]
impl LocalStore for DirectStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.0.get(&format!("{DIRECT}{key}")).await
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.0.put(&format!("{DIRECT}{key}"), value).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(&format!("{DIRECT}{key}")).await
    }
    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let keys = self.0.list(&format!("{DIRECT}{prefix}")).await?;
        Ok(keys.into_iter().filter_map(|k| k.strip_prefix(DIRECT).map(str::to_string)).collect())
    }
    async fn next_sequence(&self, key: &str, last: u64) -> Result<u64> {
        self.0.next_sequence(&format!("{DIRECT}{key}"), last).await
    }
}

/// What became of an object of the copy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Repair {
    NotNeeded,
    Done,
    /// The storage has lost it too, or its own is also damaged.
    Impossible,
}

/// The parts of a change that the storage doesn't have yet.
type Pending = Vec<(Id, Arc<LogSegment>)>;

/// Finds blobs in packs of the copy that the index no longer mentions, from their own directories.
#[derive(Default)]
struct Salvage {
    index: Option<HashMap<(ChunkId, u8), (Id, LocEntry)>>,
    check: StorageCheck,
}

impl Salvage {
    async fn find(&mut self, vault: &Vault, r: &ReplicaBackend, id: ChunkId, blob_type: u8) -> Result<Option<Vec<u8>>> {
        // The index first: a compacted copy, or a condemned pack that is still there.
        match vault.read_blob_by_id(id, blob_type, None).await {
            Ok(data) => return Ok(Some(data)),
            Err(e @ Error::Storage(StorageError::Unavailable(_))) => return Err(e),
            Err(_) => {}
        }
        if self.index.is_none() {
            self.index = Some(Self::read_directories(vault, r).await?);
        }
        let Some((pack, entry)) = self.index.as_ref().and_then(|i| i.get(&(id, blob_type))).copied() else { return Ok(None) };
        Ok(self.check.read(vault, pack, &entry).await.ok())
    }

    async fn read_directories(vault: &Vault, r: &ReplicaBackend) -> Result<HashMap<(ChunkId, u8), (Id, LocEntry)>> {
        let mut out = HashMap::new();
        for (name, size) in r.local().list_sync(PREFIX_PACKS)? {
            let Some(pack) = id_from_name(&name) else { continue };
            // A damaged pack can't help, and doesn't matter otherwise.
            let Ok(entries) = vault.pack_directory(pack, &name, size).await else { continue };
            out.extend(entries.into_iter().map(|e| ((e.chunk, e.blob_type), (pack, e))));
        }
        Ok(out)
    }
}

impl LockedVault {
    /// Opens the offline copy of a vault: the first time, the storage must be reachable.
    pub async fn open_replica(replica: Arc<ReplicaBackend>, now_ms: u64) -> Result<Self> {
        if !replica.is_ready() {
            replica.initialize(now_ms).await?;
        }
        let mut locked = Self::open(replica.clone()).await?;
        locked.replica = Some(replica);
        Ok(locked)
    }

    /// After wrong credentials: the unlock methods may have changed on another device since the last synchronization.
    /// Those of the copy can also be damaged. `None` if there is nothing else to try.
    pub(super) async fn with_current_slots(&self) -> Option<Self> {
        let replica = self.replica.as_ref()?;
        replica.refresh_keys().await.ok()?;
        let mut locked = Self::open_replica(replica.clone(), 0).await.ok()?;
        let tried: HashSet<Vec<u8>> = self.slots.iter().map(KeySlot::to_bytes).collect();
        (locked.slots, locked.unread_slot) = read_usable_slots(replica.remote()).await.ok()?;
        locked.slots.retain(|s| !tried.contains(&s.to_bytes()));
        (!locked.slots.is_empty()).then_some(locked)
    }

    /// Repairs the unlock methods of the copy with those of the storage that have just opened the vault. A failure is for the
    /// next time: the vault is open.
    pub(super) fn keep_in_copy(&self, opened: &[(KeyBundle, Option<Id>)]) {
        let Some(replica) = &self.replica else { return };
        for s in self.slots.iter().filter(|s| opened.iter().any(|(_, id)| *id == Some(s.header.slot_id))) {
            let _ = replica.replace(&slot_name(&s.header.slot_id), &s.to_bytes());
        }
    }
}

impl Vault {
    fn replica(&self) -> Result<&Arc<ReplicaBackend>> {
        self.inner.replica.as_ref().ok_or_else(|| Error::InvalidArgument("this vault has no offline copy".into()))
    }

    pub fn is_offline_copy(&self) -> bool {
        self.inner.replica.is_some()
    }

    /// Held while a change is saved: the data it was checked against stays.
    pub(super) async fn lock_listing(&self) -> Result<Option<FileLock>> {
        match &self.inner.replica {
            Some(r) => Ok(Some(r.lock(LOCK_LISTING, true).await?)),
            None => Ok(None),
        }
    }

    /// Changes when objects were removed from storage, as another process may have noticed. Always 0 without a copy.
    pub(super) fn storage_removals(&self) -> Result<u64> {
        Ok(match &self.inner.replica {
            Some(r) => r.listing()?.removals,
            None => 0,
        })
    }

    pub fn replication_status(&self) -> Result<ReplicationStatus> {
        let r = self.replica()?;
        let l = r.listing()?;
        let pending = r.pending()?;
        let mut s = ReplicationStatus { last_sync_ms: l.time_ms, total_bytes: l.objects.values().fold(0, |n, s| n.saturating_add(*s)), ..Default::default() };
        // As many parts as logs: a large change counts once.
        let st = self.inner.st.lock();
        let logs = pending.keys().filter(|n| n.starts_with(PREFIX_LOGS)).filter_map(|n| id_from_name(n));
        s.pending_changes = logs.map(|id| st.logs.get(&id).map_or(id, |seg| seg.txn_id)).collect::<HashSet<_>>().len();
        drop(st);
        let local = r.pack_sizes(&l)?;
        for (name, size) in l.objects.iter().filter(|(n, _)| n.starts_with(PREFIX_PACKS)) {
            // One that is too large is damaged: it is never copied.
            if local.get(name).is_none_or(|s| s < size) && check_len(name, *size).is_ok() {
                s.missing_bytes = s.missing_bytes.saturating_add(*size);
                s.missing_objects = s.missing_objects.saturating_add(1);
            }
        }
        Ok(s)
    }

    /// Exchanges changes with the storage: gets those of the other devices, then sends the ones made here.
    ///
    /// Fails with `Unavailable` if the storage can't be reached: nothing is lost, and the vault stays usable. The content
    /// of new files is copied by `download_content`.
    pub async fn replicate(&self) -> Result<ReplicationReport> {
        let r = self.replica()?.clone();
        let _sync = r.lock(LOCK_SYNC, false).await?;
        self.inner.st.lock().checked_in_copy.clear();
        let lost_marker = self.note_marker(r.check_remote(Some(self.inner.vault_id)).await?, self.now_ms())?;
        self.drop_unreadable(&r)?;
        let mut objects = r.pull().await?;
        let mut report = ReplicationReport { unlock_methods_lost: r.keep_keys(&mut objects)?, ..Default::default() };
        self.prepare_checkpoint(&r, &objects).await?;

        let changes = {
            let _listing = r.lock(LOCK_LISTING, false).await?;
            let _c = self.inner.commit_lock.lock().await;
            let _s = self.inner.sync_lock.lock().await;
            // On the old listing: every waiting change, and the items they were made on, are known before these can go.
            self.sync_locked(&self.journal_keys().await?).await?;
            self.save_carry(&r)?;
            let listing = r.next_listing(objects, self.now_ms())?;
            r.save_listing(&listing)?;
            r.delete_old_keys(&listing)?;
            report.sync = self.sync_locked(&self.journal_keys().await?).await?;
            let blocked = |sync: &SyncReport| self.rollback_suspected() || self.ensure_writable().is_err() || sync.recovery_error.is_some();
            if !blocked(&report.sync) && self.forget_received(&r)? {
                // The state of the checkpoint again, without them: applied to it, they brought back what was deleted since.
                self.inner.st.lock().base = None;
                report.sync = self.sync_locked(&self.journal_keys().await?).await?;
            }
            if blocked(&report.sync) {
                report.blocked = true;
                report.status = self.replication_status()?;
                return Ok(report);
            }
            if let Some(lost) = lost_marker {
                self.restore_marker(r.remote(), &lost).await;
                let mut st = self.inner.st.lock();
                report.sync.marker_missing = st.marker.missing();
                st.last_sync.marker_missing = report.sync.marker_missing;
            }
            let pending = self.pending_transactions(&r)?;
            let refused = self.repair(&r, &pending, &mut report).await?;
            let mut all = self.pending_transactions(&r)?;
            all.retain(|t| !t.iter().any(|(_, seg)| refused.contains(&seg.txn_id)));
            // What the others need first: the repair.
            let checked: HashSet<Id> = pending.iter().flatten().map(|(_, seg)| seg.txn_id).collect();
            all.sort_by_key(|t| t.first().is_some_and(|(_, seg)| checked.contains(&seg.txn_id)));
            all
        };
        // Not under the lock: saving goes on while large files are sent.
        let mut sent = BTreeMap::new();
        let mut result = Ok(());
        for parts in &changes {
            result = self.send(&r, parts, &mut sent).await;
            if result.is_err() {
                break;
            }
            report.sent = report.sent.saturating_add(1);
        }
        {
            let _listing = r.lock(LOCK_LISTING, false).await?;
            let mut l = (*r.listing()?).clone();
            l.objects.extend(sent.iter().map(|(n, s)| (n.clone(), *s)));
            r.save_listing(&l)?;
            for name in sent.keys() {
                r.clear_pending(name)?;
            }
            result?;
            report.missing_packs = self.clean_up(&r)?;
        }
        report.status = self.replication_status()?;
        Ok(report)
    }

    /// Copies the content of files, about `budget` bytes at most. Returns what remains to copy; 0 when every file can be
    /// read without the storage. Another process may be doing it: then nothing is done.
    pub async fn download_content(&self, budget: u64) -> Result<u64> {
        let r = self.replica()?;
        let remaining = || Ok(self.replication_status()?.missing_bytes);
        let Some(_lock) = r.try_lock(LOCK_DOWNLOAD)? else { return remaining() };
        let index = self.inner.st.lock().base.as_ref().map_or_default(|b| b.packs.clone());
        let l = r.listing()?;
        let mut packs: Vec<(&String, u64)> = l.objects.iter().filter(|(n, _)| n.starts_with(PREFIX_PACKS)).map(|(n, s)| (n, *s)).collect();
        // Without its index, the vault can't be opened.
        packs.sort_by_key(|(n, _)| !id_from_name(n).is_some_and(|id| index.contains(&id)));
        let mut done = 0_u64;
        for (name, size) in packs {
            if check_len(name, size).is_err() || r.has(name, size)? {
                continue;
            }
            if done >= budget {
                break;
            }
            // One that is gone is left out of the next listing.
            r.download(name, size).await?;
            done = done.saturating_add(size);
        }
        remaining()
    }

    /// Gives up the changes that the storage doesn't have, before the copy is deleted. The session must then be closed.
    pub async fn discard_pending_changes(&self) -> Result<()> {
        let r = self.replica()?;
        let _sync = r.lock(LOCK_SYNC, false).await?;
        let _listing = r.lock(LOCK_LISTING, false).await?;
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        for key in self.journal_keys().await? {
            self.inner.local.delete(&key).await?;
        }
        for name in r.pending()?.into_keys() {
            if let Some(id) = id_from_name(&name) {
                let mut st = self.inner.st.lock();
                st.own_logs.remove(&id);
                st.own_sequences.remove(&id);
            }
            r.delete_local(&name)?;
            r.clear_pending(&name)?;
        }
        r.set_carry(None)?;
        self.save_local_state().await
    }

    // ----- damage in the copy -----

    /// After `error`, while reading a pack: whether it is worth reading it again, because the copy had a damaged one and now
    /// has the one of the storage.
    pub(super) async fn repair_in_copy(&self, pack: Id, error: &Error) -> Result<bool> {
        let Some(r) = &self.inner.replica else { return Ok(false) };
        if !matches!(error, Error::Integrity(_) | Error::Format(_) | Error::Unsupported(_) | Error::Storage(StorageError::Io(_))) {
            return Ok(false);
        }
        {
            let mut st = self.inner.st.lock();
            if let Some(good) = st.checked_in_copy.get(&pack).copied() {
                // Several reads can find the same damage: this error may come from before the repair.
                st.forget_header(pack);
                return Ok(good);
            }
        }
        let name = pack_name(&pack);
        let outcome = match self.repair_object(r, &name).await {
            Ok(outcome) => outcome,
            // Not lost, as the first error would let think.
            Err(Error::Storage(StorageError::Unavailable(m))) => {
                let m = format!("{name} is damaged in the offline copy, and the storage can't be reached to repair it: {m}");
                return Err(StorageError::Unavailable(m).into());
            }
            Err(_) => return Ok(false),
        };
        let mut st = self.inner.st.lock();
        st.forget_header(pack);
        if outcome != Repair::Done {
            st.checked_in_copy.insert(pack, outcome == Repair::NotNeeded);
        }
        // An intact one may have been repaired since the error, by another read or another process.
        Ok(outcome != Repair::Impossible)
    }

    /// Replaces an object of the copy by the one of the storage if only the first is damaged.
    async fn repair_object(&self, r: &ReplicaBackend, name: &str) -> Result<Repair> {
        // The storage doesn't have it: nothing can repair it. The next exchange sends it, and a check of the storage then
        // tells if it is damaged and needed.
        if r.is_pending(name) {
            return Ok(Repair::NotNeeded);
        }
        let local = match r.local().get(name).await {
            Ok(data) if self.is_intact(name, &data) => return Ok(Repair::NotNeeded),
            Err(StorageError::NotFound(_)) => return Ok(Repair::NotNeeded),
            Ok(data) => Some(data),
            Err(_) => None,
        };
        let remote = match r.remote().get(name).await {
            Err(StorageError::NotFound(_) | StorageError::TooLarge(_)) => return Ok(Repair::Impossible),
            data => data?,
        };
        if self.is_intact(name, &remote) {
            r.replace(name, &remote)?;
            return Ok(Repair::Done);
        }
        // The same as in the storage: the copy is right, and what the storage has is checked on its own.
        Ok(if local.is_some_and(|l| l == remote) { Repair::NotNeeded } else { Repair::Impossible })
    }

    /// Whether an object is as it was written, as far as it can be known without a credential: the content of a key slot can't
    /// be checked.
    fn is_intact(&self, name: &str, data: &[u8]) -> bool {
        let Some(id) = id_from_name(name) else { return true };
        let keys = self.keys();
        match name.split_once('/').map(|(folder, _)| folder) {
            Some("packs") => parse_pack(&keys, &id, data).is_ok(),
            Some("logs") => open_single(&keys, OBJ_LOG, P_LOG, &id, data).is_ok(),
            Some("checkpoints") => open_single(&keys, OBJ_CHECKPOINT, P_CHECKPOINT, &id, data).is_ok(),
            Some("keys") => KeySlot::parse(data).is_ok_and(|s| s.header.slot_id == id),
            _ => true,
        }
    }

    /// Checks every object of the copy, and repairs those that it can.
    pub(super) async fn verify_copy(&self, report: &mut VerifyReport) -> Result<()> {
        let r = self.replica()?;
        for (name, _) in r.local().list_sync("")? {
            match self.repair_object(r, &name).await {
                Ok(Repair::NotNeeded) => {}
                Ok(Repair::Done) => report.copy_repaired = report.copy_repaired.saturating_add(1),
                Ok(Repair::Impossible) => report.copy_damaged = report.copy_damaged.saturating_add(1),
                // Damaged in the copy, and the storage can't read its own.
                Err(e) if is_unreadable(&e) => report.copy_damaged = report.copy_damaged.saturating_add(1),
                Err(e) => return Err(e),
            }
        }
        let mut st = self.inner.st.lock();
        st.pack_headers.clear();
        st.header_repairs = st.header_repairs.wrapping_add(1);
        st.checked_in_copy.clear();
        Ok(())
    }

    // ----- operations that need the storage itself -----

    /// Opens the storage itself, for an operation that must see it: maintenance and the unlock methods. Everything is
    /// synchronized first. `None` if this session already uses the storage.
    pub(super) async fn begin_direct(&self) -> Result<Option<Self>> {
        let Some(r) = &self.inner.replica else { return Ok(None) };
        let report = self.replicate().await?;
        self.ensure_writable()?;
        self.ensure_not_rolled_back()?;
        if report.blocked || !report.unrecoverable.is_empty() {
            return Err(Error::ContentPending);
        }
        let o = &self.inner.opts;
        let opts = VaultOptions {
            device_name: format!("{} (maintenance)", o.device_name),
            clock: o.clock.clone(),
            allow_weak_kdf: o.allow_weak_kdf,
            allow_weak_password: o.allow_weak_password,
            chunk_params: o.chunk_params,
            cache_bytes: o.cache_bytes,
        };
        let locked = Self::locked_remote(r).await?;
        let (keys, _) = locked.unlock_keys(&Credential::KeyBundle(self.export_key_bundle().to_vec()), true)?;
        let direct = Self::open_with_keys(r.remote().clone(), keys, self.direct_store(), opts).await?;
        // This session sees the same storage, and the user has accepted its state here.
        if direct.rollback_suspected() {
            direct.accept_rollback().await?;
        }
        Ok(Some(direct))
    }

    async fn locked_remote(r: &ReplicaBackend) -> Result<LockedVault> {
        LockedVault::open(r.remote().clone()).await
    }

    pub(super) fn direct_store(&self) -> Arc<dyn LocalStore> {
        if self.inner.replica.is_some() { Arc::new(DirectStore(self.inner.local.clone())) } else { self.inner.local.clone() }
    }

    /// Brings back what an operation did on the storage. A failure is left to the next synchronization.
    pub(super) async fn end_direct(&self, direct: &Self) {
        let keys = direct.keys();
        if keys.write_epoch > self.keys().write_epoch {
            *self.inner.keys.write() = keys;
        }
        let _ = self.replicate().await;
    }

    // ----- steps of `replicate` -----

    /// Metadata that can't be read may have been copied while another device was still sending it.
    fn drop_unreadable(&self, r: &ReplicaBackend) -> Result<()> {
        let names: Vec<String> = {
            let st = self.inner.st.lock();
            let names = st.bad_logs.keys().map(|id| (id, log_name(id))).chain(st.bad_checkpoints.keys().map(|id| (id, checkpoint_name(id))));
            names.filter(|(id, _)| !st.newer.contains_key(id)).map(|(_, name)| name).collect()
        };
        for n in names {
            if !r.is_pending(&n) {
                r.delete_local(&n)?;
            }
        }
        Ok(())
    }

    /// Copies the index of the newest checkpoint before it is used: without it, the vault could not be opened offline.
    async fn prepare_checkpoint(&self, r: &ReplicaBackend, objects: &BTreeMap<String, u64>) -> Result<()> {
        let base = self.inner.st.lock().base.clone();
        let mut new = Vec::new();
        for name in objects.keys().filter(|n| n.starts_with(PREFIX_CHECKPOINTS)) {
            if let Some(id) = id_from_name(name)
                && base.as_ref().is_none_or(|b| b.id != id)
                && !self.inner.st.lock().checkpoints.contains_key(&id)
                && let Ok((cp, _)) = self.read_checkpoint(id).await
            {
                new.push(cp);
            }
        }
        new.sort_by_key(|cp| std::cmp::Reverse(cp.rank()));
        for cp in new.into_iter().filter(|cp| base.as_ref().is_none_or(|b| cp.rank() > b.cp.rank())) {
            // Its first page tells where the others are, and is most often in the same pack.
            let mut packs: BTreeSet<Id> = cp.copy_pack.into_iter().chain([cp.root.pack]).collect();
            self.copy_packs(r, objects, &packs).await?;
            match self.checkpoint_page_refs_in(r, &cp).await {
                Ok(refs) => packs.extend(refs),
                Err(e @ Error::Storage(StorageError::Unavailable(_))) => return Err(e),
                // The sync falls back to an older one too.
                Err(_) => continue,
            }
            return self.copy_packs(r, objects, &packs).await;
        }
        match base {
            Some(b) => self.copy_packs(r, objects, &b.packs.iter().copied().collect()).await,
            None => Ok(()),
        }
    }

    async fn copy_packs(&self, r: &ReplicaBackend, objects: &BTreeMap<String, u64>, packs: &BTreeSet<Id>) -> Result<()> {
        for name in packs.iter().map(pack_name) {
            if let Some(size) = objects.get(&name) {
                r.download(&name, *size).await?;
            }
        }
        Ok(())
    }

    /// The packs of the index of a checkpoint that the listing in use may not have yet: read from the storage.
    async fn checkpoint_page_refs_in(&self, r: &ReplicaBackend, cp: &crate::format::objects::Checkpoint) -> Result<Vec<Id>> {
        let mut out = BTreeSet::new();
        let mut next = vec![cp.root];
        let mut seen = HashSet::new();
        while let Some(page) = next.pop() {
            if !seen.insert(page.page_id) {
                return Err(Error::integrity("repeated checkpoint page"));
            }
            if out.insert(page.pack) {
                let name = pack_name(&page.pack);
                let size = r.remote().head(&name).await?.ok_or_else(|| StorageError::NotFound(name.clone()))?;
                r.download(&name, size).await?;
            }
            next.extend(self.read_index_page(page).await?.children.unwrap_or_default().into_iter().map(|c| c.page));
        }
        Ok(out.into_iter().collect())
    }

    /// The changes that the storage may not have, oldest first.
    fn pending_transactions(&self, r: &ReplicaBackend) -> Result<Vec<Pending>> {
        let pending = r.pending()?;
        let st = self.inner.st.lock();
        let mut txns: HashMap<Id, Pending> = HashMap::new();
        for id in pending.keys().filter(|n| n.starts_with(PREFIX_LOGS)).filter_map(|n| id_from_name(n)) {
            if let Some(seg) = st.logs.get(&id) {
                txns.entry(seg.txn_id).or_default().push((id, seg.clone()));
            }
        }
        // A save in progress, or interrupted: the journal of its session finishes it. Its other parts may have been sent.
        let mut out: Vec<Pending> = txns.into_values().filter(|t| t.first().is_some_and(|(_, seg)| st.applied_txns.contains(&seg.txn_id))).collect();
        drop(st);
        for t in &mut out {
            t.sort_by_key(|(_, seg)| seg.part_index);
        }
        out.sort_by_key(|t| t.first().map(|(_, seg)| (seg.hlc, seg.txn_id)));
        Ok(out)
    }

    /// Forgets that changes are waiting when a checkpoint has them: they were sent just before an interruption, and their
    /// logs may be gone since. Sent again, they could bring back what was deleted later.
    ///
    /// Forgetting one that the storage never had would lose it. A change of this device that it has not tried to send can't
    /// be there, whatever the sequence numbers say. One of another device can have been sent from elsewhere: when this copy
    /// was restored from a backup, or by the other applications that use it.
    ///
    /// Returns whether the state shows some that it must not show any more.
    fn forget_received(&self, r: &ReplicaBackend) -> Result<bool> {
        let pending: Vec<Id> = r.pending()?.keys().filter(|n| n.starts_with(PREFIX_LOGS)).filter_map(|n| id_from_name(n)).collect();
        let unsent: Vec<Id> = pending.iter().filter(|id| !r.maybe_sent(&log_name(id))).copied().collect();
        let (names, applied) = {
            let st = self.inner.st.lock();
            let Some(base) = &st.base else { return Ok(false) };
            // A change is in a checkpoint with all its parts, or not at all.
            let unsent: HashSet<Id> =
                unsent.iter().filter_map(|id| st.logs.get(id)).filter(|seg| seg.device == self.device_id()).map(|seg| seg.txn_id).collect();
            let received = |id: &Id| {
                base.included.contains(id)
                    || st.logs.get(id).is_some_and(|seg| {
                        !unsent.contains(&seg.txn_id) && base.devices.get(&seg.device).is_some_and(|d| d.includes_commit(seg.device_seq, seg.hlc))
                    })
            };
            let (mut names, mut applied) = (Vec::new(), false);
            for id in pending.into_iter().filter(received) {
                applied |= !base.included.contains(&id);
                names.push(log_name(&id));
                names.extend(st.logs.get(&id).into_iter().flat_map(|seg| added_packs(&seg.ops)).map(|p| pack_name(&p)));
            }
            (names, applied)
        };
        for n in names {
            r.clear_pending(&n)?;
        }
        Ok(applied)
    }

    /// Sends a change: its data first, so that no device sees a change without it.
    async fn send(&self, r: &ReplicaBackend, parts: &Pending, sent: &mut BTreeMap<String, u64>) -> Result<()> {
        let packs = parts.iter().flat_map(|(_, seg)| added_packs(&seg.ops)).map(|p| pack_name(&p));
        let verify = self.with_state(State::verify_writes);
        let mut done = Vec::new();
        for name in packs.chain(parts.iter().map(|(id, _)| log_name(id))) {
            if sent.contains_key(&name) || !r.is_pending(&name) {
                continue;
            }
            if name.starts_with(PREFIX_PACKS) {
                // It may have been sent before, and deleted since because no change used it. The right size proves nothing about
                // its content.
                if (verify || r.remote().head(&name).await? != r.local_size(&name)?) && !r.upload(&name, verify).await? {
                    return Err(Error::integrity(
                        "the storage did not keep the data as it was sent; the change is kept on this device, and sent again at the next sync",
                    ));
                }
            } else {
                r.note_sending(&name)?;
                r.upload(&name, false).await?;
            }
            done.push(name);
        }
        // Only now: until the change itself is there, its packs may have to be sent again.
        for name in done {
            let size = r.local_size(&name)?.unwrap_or(0);
            sent.insert(name, size);
        }
        Ok(())
    }

    /// Removes what the storage deleted, once nothing here can need it. Returns the number of packs that the vault still
    /// uses although the storage doesn't have them any more: those are kept.
    fn clean_up(&self, r: &ReplicaBackend) -> Result<usize> {
        let pending = r.pending()?;
        let l = r.listing()?;
        let used = |id: Id| self.with_state(|s| s.packs.get(&id).is_some_and(|p| p.is_live() && p.added.is_some()));
        let missing = |l: &BTreeMap<String, u64>| {
            self.with_state(|s| {
                s.packs.iter().filter(|(id, p)| p.is_live() && p.added.is_some() && !p.is_condemned() && !l.contains_key(&pack_name(id))).count()
            })
        };
        if pending.is_empty() {
            r.set_carry(None)?;
        }
        if l.cleaned != l.removals && !pending.keys().any(|n| n.starts_with(PREFIX_LOGS)) && self.ensure_complete_view().is_ok() {
            let mut kept = false;
            for (name, _) in r.local().list_sync("")? {
                let Some(id) = id_from_name(&name) else { continue };
                if l.objects.contains_key(&name) || pending.contains_key(&name) || r.is_pending(&name) {
                    continue;
                }
                // Lost, or deleted by a device that has not published it yet.
                if name.starts_with(PREFIX_PACKS) && used(id) {
                    kept = true;
                    continue;
                }
                r.delete_local(&name)?;
            }
            if !kept {
                r.save_listing(&Listing { cleaned: l.removals, ..(*l).clone() })?;
            }
        }
        for name in pending.keys().filter(|n| n.starts_with(PREFIX_PACKS)) {
            let abandoned = r.pending_age(name).is_some_and(|a| a.as_millis() > u128::from(ABANDONED_MS));
            if abandoned && id_from_name(name).is_some_and(|id| !used(id)) {
                r.delete_local(name)?;
                r.clear_pending(name)?;
            }
        }
        let mut have = l.objects.clone();
        have.extend(pending);
        Ok(missing(&have))
    }

    // ----- late changes -----

    /// Remembers the names of the items whose content changed here. Another device can delete them permanently, and the vault
    /// then forgets them after the grace period.
    fn save_carry(&self, r: &ReplicaBackend) -> Result<()> {
        let mut carry = self.read_carry(r)?;
        let nodes: BTreeSet<Id> = self
            .pending_transactions(r)?
            .iter()
            .flatten()
            .flat_map(|(_, seg)| &seg.ops)
            .filter_map(|op| if let Op::AddVersion { node, .. } = op { Some(*node) } else { None })
            .collect();
        if nodes.is_empty() {
            return Ok(());
        }
        self.with_state(|s| {
            for id in nodes {
                if let Some(n) = s.nodes.get(&id)
                    && let (Some(kind), Some(p)) = (n.kind, &n.placement)
                {
                    let attrs = n.attrs.as_ref().map_or_else(Attrs::default, |a| a.attrs.clone());
                    let ts = n.created.unwrap_or(p.ts);
                    carry.insert(id, Op::CreateNode { node: id, kind, parent: p.parent, name: p.name.clone(), attrs, ts });
                }
            }
        });
        // Sealed like a log, but never published as one.
        let id = Id::random();
        let seg = LogSegment {
            schema: SCHEMA_VERSION,
            device: self.device_id(),
            device_seq: 0,
            txn_id: id,
            part_index: 0,
            part_count: 1,
            hlc: 0,
            base_checkpoint: None,
            base_generation: 0,
            ops: carry.into_values().collect(),
            device_name: None,
        };
        let mut bytes = id.0.to_vec();
        bytes.extend(seal_single(&self.keys(), OBJ_LOG, P_LOG, &id, &minicbor::to_vec(&seg)?));
        Ok(r.set_carry(Some(&bytes))?)
    }

    fn read_carry(&self, r: &ReplicaBackend) -> Result<BTreeMap<Id, Op>> {
        let Some(bytes) = r.carry()? else { return Ok(BTreeMap::new()) };
        let (id, sealed) = bytes.split_at_checked(16).ok_or_else(|| Error::format("bad carry file"))?;
        let id = Id::from_slice(id).ok_or_else(|| Error::format("bad carry file"))?;
        let seg: LogSegment = minicbor::decode(&open_single(&self.keys(), OBJ_LOG, P_LOG, &id, sealed)?)?;
        Ok(seg.ops.into_iter().filter_map(|op| if let Op::CreateNode { node, .. } = &op { Some((*node, op)) } else { None }).collect())
    }

    /// Makes the waiting changes valid on what the storage holds now. Returns the transactions that can't be sent.
    /// The listing, commit and sync locks are held.
    async fn repair(&self, r: &ReplicaBackend, pending: &[Pending], report: &mut ReplicationReport) -> Result<HashSet<Id>> {
        let mut refused = HashSet::new();
        if pending.is_empty() {
            return Ok(refused);
        }
        let listing = r.listing()?;
        let mut tx = TxBuilder::new(self);
        let mut salvage = Salvage::default();
        for (_, seg) in pending.iter().flatten() {
            for op in &seg.ops {
                let Op::AddVersion { node, version, record, .. } = op else { continue };
                let gone = self.with_state(|s| s.versions.get(&(*node, *version)).is_some_and(|v| v.removed.is_some()))
                    || self.view().eff.get(node).is_some_and(crate::view::Eff::is_purged);
                if !gone && !self.restore_content(r, &listing.objects, &mut tx, &mut salvage, record, report).await? {
                    refused.insert(seg.txn_id);
                    report.unrecoverable.push(self.path_of(*node));
                }
            }
        }
        tx.flush(self).await?;
        let mut ops = tx.take_ops();
        self.restore_items(r, pending, &mut ops, report)?;
        self.publish_locked(ops).await?;
        Ok(refused)
    }

    /// Adds to `tx` the blobs of a version that the storage lost or is about to delete. `false` if one is nowhere.
    async fn restore_content(
        &self,
        r: &ReplicaBackend,
        listed: &BTreeMap<String, u64>,
        tx: &mut TxBuilder,
        salvage: &mut Salvage,
        record: &VersionRecord,
        report: &mut ReplicationReport,
    ) -> Result<bool> {
        let present = |id: &ChunkId, blob_type: u8| {
            self.with_state(|s| s.usable_locations(id, false)).iter().any(|(pack, loc)| {
                let name = pack_name(pack);
                loc.blob_type == blob_type && (listed.contains_key(&name) || r.is_pending(&name))
            })
        };
        let chunks: Vec<ChunkRef> = match &record.content {
            None => return Ok(true),
            Some(Content::Inline(c)) => c.clone(),
            Some(Content::Lists(lists)) => {
                let mut chunks = Vec::new();
                for l in lists {
                    let Some(data) = salvage.find(self, r, l.id, BLOB_CHUNK_LIST).await? else { return Ok(false) };
                    chunks.extend(decode_chunk_list(&data, l)?);
                    if !present(&l.id, BLOB_CHUNK_LIST) {
                        tx.add_blob(self, BLOB_CHUNK_LIST, l.id, &data, true).await?;
                        report.restored_chunks = report.restored_chunks.saturating_add(1);
                    }
                }
                chunks
            }
        };
        for c in chunks {
            if present(&c.id, BLOB_DATA) || tx.has(&c.id, BLOB_DATA) {
                continue;
            }
            let Some(data) = salvage.find(self, r, c.id, BLOB_DATA).await? else { return Ok(false) };
            tx.add_blob(self, BLOB_DATA, c.id, &data, true).await?;
            report.restored_chunks = report.restored_chunks.saturating_add(1);
        }
        Ok(true)
    }

    /// An item changed here after it was deleted permanently elsewhere comes back in the recycle bin (spec 06 §3.2). When the
    /// vault has forgotten it, this can't be deduced from its record any more: it is made again.
    fn restore_items(&self, r: &ReplicaBackend, pending: &[Pending], ops: &mut Vec<Op>, report: &mut ReplicationReport) -> Result<()> {
        let carry = self.read_carry(r)?;
        let view = self.view();
        let known = |id: &Id| id.is_zero() || self.with_state(|s| s.nodes.get(id).is_some_and(|n| n.kind.is_some()));
        let mut done = HashSet::new();
        for op in pending.iter().flatten().flat_map(|(_, seg)| &seg.ops) {
            let (node, parent, name) = match op {
                Op::AddVersion { node, .. } if !known(node) && done.insert(*node) => {
                    let Some(create @ Op::CreateNode { parent, name, .. }) = carry.get(node) else { continue };
                    ops.push(create.clone());
                    (*node, *parent, name.clone())
                }
                // Added to a folder that is gone.
                Op::CreateNode { node, parent, name, .. } if !known(parent) && still_there(&view, self, node, *parent) && done.insert(*node) => {
                    (*node, *parent, name.clone())
                }
                _ => continue,
            };
            let info = TrashInfo { original_parent: parent, original_name: name, item_count: 1, ..Default::default() };
            ops.push(Op::SetLifecycle { node, lifecycle: Lifecycle::Trashed(self.next_ts(), Box::new(info)) });
            report.restored_items = report.restored_items.saturating_add(1);
        }
        Ok(())
    }
}

impl EngineState {
    fn forget_header(&mut self, pack: Id) {
        self.pack_headers.remove(&pack);
        self.header_repairs = self.header_repairs.wrapping_add(1);
    }
}

/// Whether an item is still active, in the folder it was created in.
fn still_there(view: &View, vault: &Vault, node: &Id, parent: Id) -> bool {
    view.is_active(node) && vault.with_state(|s| s.nodes.get(node).and_then(|n| n.placement.as_ref()).is_some_and(|p| p.parent == parent))
}

fn added_packs(ops: &[Op]) -> Vec<Id> {
    ops.iter().filter_map(|op| if let Op::AddPack { pack, .. } = op { Some(*pack) } else { None }).collect()
}

impl Vault {
    /// The data blobs of a pack, from its own directory.
    async fn pack_directory(&self, pack: Id, name: &str, size: u64) -> Result<Vec<LocEntry>> {
        let (cipher, footer) = self.open_pack(pack, size).await?;
        let dir = read_directory(&cipher, &self.inner.backend.get_range(name, footer.dir_offset, u64::from(footer.dir_ct_len)).await?)?;
        Ok((0_u32..)
            .zip(dir.entries)
            .filter_map(|(blob_index, e)| {
                let chunk = ChunkId(e.id.try_into().ok()?);
                Some(LocEntry { chunk, blob_type: e.blob_type, offset: e.offset, ct_len: e.ct_len, plain_len: e.plain_len, blob_index })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::crypto::Argon2Params;
    use crate::format::envelope::Header;
    use crate::localstore::MemoryLocalStore;
    use crate::storage::MemoryBackend;
    use crate::{CreateOptions, WriteOptions};

    /// The parts of a file are read together, and find the same damage. The error of the last one comes after the others have
    /// repaired the pack: its content is good now, and it must be read again too.
    #[tokio::test]
    async fn a_late_error_is_not_the_one_of_the_repaired_pack() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let (storage, clock) = (MemoryBackend::new(), ManualClock::new(1_780_000_000_000));
        let options = |name| {
            let mut o = VaultOptions::new(name, clock.clone());
            o.allow_weak_kdf = true;
            o.allow_weak_password = true;
            o
        };
        let mut create = CreateOptions::new("Test", "password");
        create.argon = Argon2Params::TEST_ONLY;
        let a = Vault::create(storage.clone(), MemoryLocalStore::new(), options("a"), create).await.expect("create vault").vault;
        let file = a.write_file(Id::ZERO, "f", &[7; 10_000], WriteOptions::default()).await.expect("write file");
        let replica = ReplicaBackend::new(dir.path().join("copy"), storage.clone()).expect("open the copy");
        let locked = LockedVault::open_replica(replica.clone(), 1).await.expect("open vault");
        let v = locked.unlock(Credential::Password("password".into()), MemoryLocalStore::new(), options("b")).await.expect("unlock vault");
        v.replicate().await.expect("synchronize");
        v.download_content(u64::MAX).await.expect("copy the content");
        let pack = v.with_state(|s| s.chunks.values().flatten().map(|(pack, _)| *pack).next()).expect("find the pack");
        let name = pack_name(&pack);
        let good = storage.get(&name).await.expect("read stored object");
        let mut bad = good.clone();
        bad.iter_mut().skip(20).for_each(|b| *b ^= 1);
        replica.replace(&name, &bad).expect("damage the copy");

        let error = Error::integrity("authentication failed");
        for _ in 0..4 {
            // What a read that began before the repair still remembers.
            let damaged = Header::parse(&bad).expect("parse header");
            v.inner.st.lock().pack_headers.insert(pack, damaged);
            assert!(v.repair_in_copy(pack, &error).await.expect("repair the copy"));
            assert_eq!(v.read_file(file, None).await.expect("read file"), [7; 10_000]);
            v.inner.st.lock().chunk_cache.clear();
        }
        assert_eq!(replica.local().get(&name).await.expect("read the copy"), good);

        // Damaged in the storage too: said again, without looking at both each time.
        storage.tamper(&name, |d| d.iter_mut().skip(30).for_each(|b| *b ^= 1));
        replica.replace(&name, &bad).expect("damage the copy");
        v.inner.st.lock().checked_in_copy.clear();
        for _ in 0..2 {
            assert!(!v.repair_in_copy(pack, &error).await.expect("look at the copy"));
        }
    }
}
