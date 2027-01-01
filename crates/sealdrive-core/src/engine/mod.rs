//! The vault engine (spec 02 §4, 06, 08, 09).

mod checkpoint;
mod draft;
mod index_cache;
mod keys;
pub mod keys_api {
    pub use super::keys::new_prf_salt;
}
mod maintenance;
mod marker;
mod read;
#[cfg_attr(target_arch = "wasm32", path = "replicate_wasm.rs")]
mod replicate;
mod rollback;
mod sync;
mod tree;
mod write;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use minicbor::{Decode, Encode};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub use draft::{DraftInfo, PublishedDraft};
pub use keys::{Rotation, SlotInfo, SlotSpec};
pub use maintenance::{MaintenanceOptions, MaintenanceReport, VaultStats, VerifyReport};
pub use read::FileReader;
#[cfg(not(target_arch = "wasm32"))]
pub use replicate::{ReplicationReport, ReplicationStatus};
pub use sync::SyncReport;
pub use tree::{DeviceInfo, RestoreTarget, TrashItem, VersionInfo, VersionPurge};
#[cfg(not(target_arch = "wasm32"))]
pub use write::SourceState;
pub use write::{Batch, NewFile, Upload};

use crate::chunker::ChunkParams;
use crate::clock::Clock;
use crate::crypto::{Argon2Params, VaultKeys, kek_passkey, kek_password, kek_recovery, parse_recovery_phrase};
use crate::error::{Error, Result};
use crate::format::envelope::{Header, OBJ_LOG, P_LOG, open_single, seal_single};
use crate::format::keyslot::{KeyBundle, KeySlot, SLOT_PASSKEY, SLOT_PASSWORD, SLOT_RECOVERY, SlotHeader};
use crate::format::marker::{Marker, PublicLabel, StoredMarker};
use crate::format::objects::{Checkpoint, LogSegment, MAX_LOG_CBOR, PageRef, SCHEMA_VERSION};
use crate::format::{self, MARKER_NAME, PREFIX_KEYS, PREFIX_LABELS, log_name};
use crate::ids::{ChunkId, Id};
use crate::localstore::LocalStore;
use crate::state::{Content, DeviceRecord, KIND_FILE, KIND_FOLDER, Op, SettingValue, State, Ts};
#[cfg(not(target_arch = "wasm32"))]
use crate::storage::ReplicaBackend;
use crate::storage::{DynBackend, StorageError};
use crate::view::{Eff, Names, View, ViewChanges, current_version};

/// A writer whose listing is older than this rejoins before writing (spec 06 §12). Shorter than the minimum grace period,
/// which older versions allowed as low as two days.
const REJOIN_DAYS: u64 = 2;

/// Options for a client session.
pub struct VaultOptions {
    pub device_name: String,
    pub clock: Arc<dyn Clock>,
    /// Accept weak Argon2id parameters (tests only).
    pub allow_weak_kdf: bool,
    /// Accept new passwords that `password::check` refuses: only when the user insists.
    pub allow_weak_password: bool,
    pub chunk_params: ChunkParams,
    pub cache_bytes: usize,
}

impl VaultOptions {
    pub fn new(device_name: impl Into<String>, clock: Arc<dyn Clock>) -> Self {
        Self {
            device_name: device_name.into(),
            clock,
            allow_weak_kdf: false,
            allow_weak_password: false,
            chunk_params: ChunkParams::default(),
            cache_bytes: 64 * 1024 * 1024,
        }
    }
}

pub struct CreateOptions {
    pub display_name: String,
    pub password: Option<Zeroizing<String>>,
    pub recovery_key: bool,
    pub argon: Argon2Params,
    pub public_label: Option<String>,
    pub settings: Vec<(String, SettingValue)>,
}

impl CreateOptions {
    pub fn new(display_name: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            display_name: display_name.into(),
            password: Some(Zeroizing::new(password.into())),
            recovery_key: false,
            argon: Argon2Params::DEFAULT,
            public_label: None,
            settings: Vec::new(),
        }
    }
}

/// Its secret is erased when it is dropped.
pub enum Credential {
    Password(String),
    Recovery(String),
    Passkey {
        credential_id: Vec<u8>,
        prf_output: Vec<u8>,
    },
    /// A key bundle exported by `Vault::export_key_bundle` (for example from the macOS Keychain).
    KeyBundle(Vec<u8>),
}

impl Drop for Credential {
    fn drop(&mut self) {
        match self {
            Self::Password(secret) | Self::Recovery(secret) => secret.zeroize(),
            Self::Passkey { prf_output, .. } => prf_output.zeroize(),
            Self::KeyBundle(bundle) => bundle.zeroize(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnConflict {
    #[default]
    Fail,
    NewVersion,
    KeepBoth,
    Skip,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WriteOptions {
    #[serde(default)]
    pub on_conflict: OnConflict,
    #[serde(default)]
    pub mtime: Option<i64>,
    /// Version the writer started from (conflict detection). Defaults to the current version.
    #[serde(default)]
    pub based_on: Option<Id>,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadedVersion {
    pub node: Id,
    pub version: Id,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub id: Id,
    pub parent: Id,
    pub kind: &'static str,
    pub name: String,
    pub size: u64,
    pub mtime: Option<i64>,
    pub created_ms: u64,
    pub modified_ms: u64,
    pub version: Option<Id>,
    /// Versions kept, with the current one. 0 for a folder.
    pub versions: u64,
    pub flags: u32,
    pub state: &'static str,
}

// ---------- Locked vault ----------

/// A vault whose marker and key slots have been read, before unlocking.
pub struct LockedVault {
    backend: DynBackend,
    /// `None` if it is lost or damaged. The unlock methods have the vault's ID too, but encrypted.
    marker: Option<Marker>,
    slots: Vec<KeySlot>,
    /// Why a key slot could not be read, if there is one.
    unread_slot: Option<StorageError>,
    label: Option<PublicLabel>,
    #[cfg(not(target_arch = "wasm32"))]
    replica: Option<Arc<ReplicaBackend>>,
}

impl LockedVault {
    pub async fn open(backend: DynBackend) -> Result<Self> {
        let marker = match StoredMarker::from_read(backend.get(MARKER_NAME).await)? {
            StoredMarker::Valid(m) => Some(m),
            StoredMarker::Missing | StoredMarker::Damaged => None,
        };
        // The folder backend can't list a folder that has nothing of a vault.
        let (slots, unread_slot) = if marker.is_some() || backend.holds_objects().await? { read_usable_slots(&backend).await? } else { (Vec::new(), None) };
        if slots.is_empty()
            && let Some(e) = unread_slot
        {
            return Err(e.into());
        }
        if marker.is_none() && slots.is_empty() {
            return Err(Error::NotFound("no SealDrive vault at this location".into()));
        }
        let label = read_label(&backend).await;
        Ok(Self {
            backend,
            marker,
            slots,
            unread_slot,
            label,
            #[cfg(not(target_arch = "wasm32"))]
            replica: None,
        })
    }

    /// `None` if the vault's `sealdrive.json` is lost: the ID is then only known once a credential opens an unlock method
    /// (`unlock_keys`). Unlocking the vault writes the file again.
    pub fn vault_id(&self) -> Option<Id> {
        self.marker.as_ref().map(|m| m.vault_id)
    }

    pub const fn public_label(&self) -> Option<&PublicLabel> {
        self.label.as_ref()
    }

    pub fn slots(&self) -> Vec<SlotInfo> {
        self.slots.iter().map(SlotInfo::from_slot).collect()
    }

    /// Derives the KEK and unwraps the key bundle (CPU-heavy for passwords).
    pub fn unlock_keys(&self, cred: &Credential, allow_weak: bool) -> Result<(VaultKeys, Option<Id>)> {
        newest_keys(self.open_slots(cred, allow_weak)?, 0)
    }

    /// The key bundles that a credential opens, with their slots: at least one, and all of the same vault.
    fn open_slots(&self, cred: &Credential, allow_weak: bool) -> Result<Vec<(KeyBundle, Option<Id>)>> {
        let recovery = if let Credential::Recovery(phrase) = cred { Some(parse_recovery_phrase(phrase)?) } else { None };
        let mut opened = Vec::new();
        if let Credential::KeyBundle(bytes) = cred {
            opened.push((minicbor::decode::<KeyBundle>(bytes)?, None));
        }
        // One slot that can't be used must not keep the others from opening the vault.
        let (mut refused, mut skipped) = (false, None);
        let mut attempts = Attempts::new(cred, &self.slots);
        while let Some(s) = attempts.next() {
            let SlotHeader { slot_id, kdf_salt, .. } = &s.header;
            let kek = match (cred, s.header.slot_type) {
                (Credential::Password(pw), SLOT_PASSWORD) => {
                    let Some(params) = s.argon_params() else { continue };
                    match params.validate_for_read(allow_weak).and_then(|()| kek_password(pw, kdf_salt, params, slot_id)) {
                        Ok(kek) => kek,
                        Err(e) => {
                            skipped = Some(e);
                            continue;
                        }
                    }
                }
                (Credential::Recovery(_), SLOT_RECOVERY) => {
                    let Some(secret) = &recovery else { continue };
                    kek_recovery(secret, kdf_salt, slot_id)
                }
                (Credential::Passkey { credential_id, prf_output }, SLOT_PASSKEY)
                    if s.header.passkey.as_ref().is_some_and(|info| &info.credential_id == credential_id) =>
                {
                    kek_passkey(prf_output, kdf_salt, slot_id)
                }
                _ => continue,
            };
            match s.unwrap_bundle(&kek) {
                Ok(b) => {
                    if self.vault_id().is_none_or(|id| id == b.vault_id) {
                        attempts.opened();
                    }
                    opened.push((b, Some(*slot_id)));
                }
                Err(_) => refused = true,
            }
        }
        let vault = self.vault_id().or_else(|| opened.first().map(|(b, _)| b.vault_id));
        let of_a_slot = opened.iter().any(|(_, slot)| slot.is_some());
        opened.retain(|(b, _)| Some(b.vault_id) == vault);
        if opened.is_empty() {
            return Err(if of_a_slot {
                Error::format(format!("{MARKER_NAME} is the one of another vault: delete it, then unlock this vault again to restore its own"))
            } else {
                match (skipped, &self.unread_slot) {
                    // The credential may be right: the slot that it is for was not tried.
                    (Some(e @ Error::OutOfMemory { .. }), _) => e,
                    (Some(e), _) if !refused => e,
                    (_, Some(e)) if !matches!(cred, Credential::KeyBundle(_)) => e.clone().into(),
                    _ => Error::WrongCredentials,
                }
            });
        }
        Ok(opened)
    }

    pub async fn unlock(&self, cred: Credential, local: Arc<dyn LocalStore>, opts: VaultOptions) -> Result<Vault> {
        let opened = match self.open_slots(&cred, opts.allow_weak_kdf) {
            Err(e) if !matches!(cred, Credential::KeyBundle(_)) => {
                let current = self.with_current_slots().await.ok_or(e)?;
                let opened = current.open_slots(&cred, opts.allow_weak_kdf)?;
                current.keep_in_copy(&opened);
                opened
            }
            r => r?,
        };
        let vault_id = opened.first().ok_or(Error::WrongCredentials)?.0.vault_id;
        let (keys, _) = newest_keys(opened, VaultMeta::load(&*local, vault_id).await?.max_epoch)?;
        let vault = Vault::open_session(
            self.backend.clone(),
            keys,
            local,
            opts,
            #[cfg(not(target_arch = "wasm32"))]
            self.replica.clone(),
        )
        .await?;
        // A remembered bundle is outdated after a rotation: ask for a real unlock method, which has the new keys.
        // Those stay accepted (read-only, see `ensure_writable`), so that one damaged object, whose epoch cannot
        // be trusted, never makes a vault impossible to open.
        if matches!(cred, Credential::KeyBundle(_)) && vault.needs_reunlock() {
            return Err(Error::UnknownKeyEpoch);
        }
        // The keys of a vault don't prove that its files are here: they may be those of another vault, or not there yet.
        if self.marker.is_none() && vault.inner.st.lock().base.is_none() {
            return Err(Error::ContentPending);
        }
        Ok(vault)
    }
}

/// The keys to use among the `bundles` of a vault. `last` is the write epoch that this device used last, or 0.
///
/// A rotation interrupted before it deleted the old slots leaves several slots with the same password: use the one with the
/// newest keys. When two devices replaced the key at the same time, with the same new password, each one goes on with its own
/// keys, or the files saved there would disappear from it.
fn newest_keys(bundles: Vec<(KeyBundle, Option<Id>)>, last: u32) -> Result<(VaultKeys, Option<Id>)> {
    let rank = |b: &KeyBundle| (b.vmks.iter().any(|k| k.epoch == last), b.write_epoch);
    let best = bundles.into_iter().reduce(|best, b| if rank(&b.0) > rank(&best.0) { b } else { best });
    let (bundle, slot) = best.ok_or(Error::WrongCredentials)?;
    Ok((bundle.into_keys()?, slot))
}

/// The slots in the order in which to try a credential. Anyone who can write to the storage can add slots that take long to
/// try (spec 04 §4.5).
struct Attempts<'a> {
    /// The next one is the last. With what it costs to try it (`Argon2Params::cost`).
    waiting: Vec<(u64, &'a KeySlot)>,
    /// What the next attempts can cost in all. `None` until a slot is open: the credential can be the one of any slot, so
    /// none is left out.
    budget: Option<u64>,
}

impl<'a> Attempts<'a> {
    /// The cheapest first: slots that cost more don't delay the good one.
    fn new(cred: &Credential, slots: &'a [KeySlot]) -> Self {
        let cost = |s: &KeySlot| match (cred, s.argon_params()) {
            (Credential::Password(_), Some(params)) => params.cost(),
            _ => 0,
        };
        let mut waiting: Vec<_> = slots.iter().rev().map(|s| (cost(s), s)).collect();
        waiting.sort_by_key(|(cost, _)| Reverse(*cost));
        Self { waiting, budget: None }
    }

    /// The credential opened a slot of the vault. Another one may have newer keys (`newest_keys`): the others are still tried,
    /// those with the newest first, but not at any cost.
    fn opened(&mut self) {
        if self.budget.is_none() {
            self.budget = Some(Argon2Params::MAX_COST);
            self.waiting.sort_by_key(|(cost, s)| (s.header.write_epoch, Reverse(*cost)));
        }
    }

    fn next(&mut self) -> Option<&'a KeySlot> {
        while let Some((cost, slot)) = self.waiting.pop() {
            let Some(budget) = &mut self.budget else { return Some(slot) };
            if let Some(left) = budget.checked_sub(cost) {
                *budget = left;
                return Some(slot);
            }
        }
        None
    }
}

async fn read_slots(backend: &DynBackend) -> Result<Vec<KeySlot>> {
    match read_usable_slots(backend).await? {
        (_, Some(e)) => Err(e.into()),
        (slots, None) => Ok(slots),
    }
}

/// The key slots that can be read, and why another one could not be, if that is not because the storage is out of reach.
async fn read_usable_slots(backend: &DynBackend) -> Result<(Vec<KeySlot>, Option<StorageError>)> {
    let mut slots = Vec::new();
    let mut unread = None;
    for (name, _) in backend.list(PREFIX_KEYS).await? {
        let Some(id) = format::id_from_name(&name) else { continue };
        #[expect(clippy::case_sensitive_file_extension_comparisons, reason = "object names are canonical: `.KEY` is not a key slot")]
        if !name.ends_with(".key") {
            continue;
        }
        match backend.get(&name).await {
            Ok(bytes) => match KeySlot::parse(&bytes) {
                Ok(s) if s.header.slot_id == id => slots.push(s),
                _ => {}
            },
            // Too large: damaged, like one that can't be parsed.
            Err(StorageError::NotFound(_) | StorageError::TooLarge(_)) => {}
            Err(e @ StorageError::Unavailable(_)) => return Err(e.into()),
            Err(e) => unread = Some(e),
        }
    }
    slots.sort_by_key(|s| s.header.slot_id);
    Ok((slots, unread))
}

async fn read_label(backend: &DynBackend) -> Option<PublicLabel> {
    let mut best: Option<(PublicLabel, Id)> = None;
    for (name, _) in backend.list(PREFIX_LABELS).await.ok()? {
        let Some(id) = format::id_from_name(&name) else { continue };
        let Ok(bytes) = backend.get(&name).await else { continue };
        if let Some(l) = PublicLabel::parse(&bytes)
            && best.as_ref().is_none_or(|(b, bid)| (l.updated, id) > (b.updated, *bid))
        {
            best = Some((l, id));
        }
    }
    best.map(|(l, _)| l)
}

// ---------- Engine state ----------

pub(crate) struct LoadedCheckpoint {
    pub id: Id,
    pub cp: Arc<Checkpoint>,
    /// The device records of the checkpoint: they prove which transactions it includes. The rest of its state is not
    /// kept, because the index can be large and the session's own state already has it, with the later changes.
    pub devices: HashMap<Id, DeviceRecord>,
    pub pages: HashMap<Id, PageRef>,
    pub packs: HashSet<Id>,
    /// Logs whose operations this checkpoint's state holds: its own `included_logs` and those of every known
    /// ancestor. A checkpoint lists only the logs still in storage when it was written; a log deleted by cleanup
    /// may still be listed by a device whose view of storage lags, and must not be applied again on this state.
    pub included: HashSet<Id>,
}

/// `cp.included_logs` plus those of its ancestors (`parent` links) among `known` checkpoints.
/// Encodes a local record or a public label. These plain structs (string map keys, derived impls) always serialize.
#[expect(clippy::expect_used, reason = "serializing these plain records can't fail")]
pub(crate) fn to_json(value: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON encoding of a plain record")
}

pub(crate) fn lineage_included(cp: &Checkpoint, known: &HashMap<Id, Arc<Checkpoint>>) -> HashSet<Id> {
    let mut inc: HashSet<Id> = cp.included_logs.iter().chain(cp.retired_logs.iter().map(|r| &r.log)).copied().collect();
    let mut seen = HashSet::new();
    let mut next = cp.parent;
    while let Some(p) = next {
        if !seen.insert(p) {
            break;
        }
        let Some(a) = known.get(&p) else { break };
        inc.extend(a.included_logs.iter().chain(a.retired_logs.iter().map(|r| &r.log)).copied());
        next = a.parent;
    }
    inc
}

#[derive(Default)]
pub(crate) struct ChunkCache {
    map: HashMap<ChunkId, Arc<Vec<u8>>>,
    order: VecDeque<ChunkId>,
    bytes: usize,
}

impl ChunkCache {
    pub(crate) fn get(&self, id: &ChunkId) -> Option<Arc<Vec<u8>>> {
        self.map.get(id).cloned()
    }
    pub(crate) fn insert(&mut self, id: ChunkId, data: Arc<Vec<u8>>, max: usize) {
        if data.len() > max / 4 || self.map.contains_key(&id) {
            return;
        }
        self.bytes = self.bytes.saturating_add(data.len());
        self.map.insert(id, data);
        self.order.push_back(id);
        while self.bytes > max {
            let Some(old) = self.order.pop_front() else { break };
            if let Some(d) = self.map.remove(&old) {
                self.bytes = self.bytes.saturating_sub(d.len());
            }
        }
    }
    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[derive(Default)]
pub(crate) struct EngineState {
    pub device_seq: u64,
    pub base: Option<Arc<LoadedCheckpoint>>,
    pub state: State,
    pub logs: HashMap<Id, Arc<LogSegment>>,
    pub log_epochs: HashMap<Id, u32>,
    /// Stored size of each of the `logs`.
    pub log_sizes: HashMap<Id, usize>,
    /// Listed logs that could not be read, and when that was first seen.
    pub bad_logs: HashMap<Id, u64>,
    /// Those of `bad_logs` and `bad_checkpoints` that a newer version wrote. `true` if they opened with the keys of the vault:
    /// whoever writes to the storage can make a header. They are not read again, and never become merely damaged.
    pub newer: HashMap<Id, bool>,
    pub marker: marker::MarkerWatch,
    /// Transactions with some parts missing, and when that was first seen (see `apply_logs`).
    pub incomplete_txns: HashMap<Id, u64>,
    pub listed_logs: HashSet<Id>,
    pub applied_txns: HashSet<Id>,
    pub applied_ops: usize,
    /// Stored size of the logs applied since the checkpoint.
    pub applied_bytes: usize,
    pub checkpoints: HashMap<Id, Arc<Checkpoint>>,
    pub checkpoint_epochs: HashMap<Id, u32>,
    /// Listed checkpoints that could not be loaded (the checkpoint itself, or a page of its index), unless the one in use
    /// is newer, and when that was first seen.
    pub bad_checkpoints: HashMap<Id, u64>,
    pub listed_checkpoints: HashSet<Id>,
    pub pack_headers: HashMap<Id, Header>,
    /// Changes when headers are forgotten because a pack was repaired: one that was being read may be the damaged one.
    pub header_repairs: u64,
    pub view: Option<Arc<View>>,
    /// What changed in `state` since `view` was computed.
    pub view_changes: ViewChanges,
    /// Those of `view`.
    pub names: Names,
    pub change_counter: u64,
    pub max_generation_seen: u64,
    /// This device's logs that no checkpoint includes yet.
    pub own_logs: BTreeSet<Id>,
    pub own_sequences: BTreeMap<Id, u64>,
    pub covered_logs: rollback::CoveredLogs,
    /// The checkpoint this device used last.
    pub last_checkpoint: Option<(Id, rollback::Seen)>,
    /// See `VaultMeta`.
    pub retired_epochs: BTreeSet<u32>,
    /// The storage shows an older state than this device has seen (spec 06 §9). Computed again by every sync.
    pub rollback_suspected: bool,
    /// Storage holds objects of another key epoch, and a key slot with such keys: the keys of this session are retired and must not encrypt
    /// anything any more (spec 09 §6.2). Never cleared: only unlocking again gets the new keys.
    pub needs_reunlock: bool,
    /// Packs that were not repaired in the offline copy, or that didn't need it (`true`). Not looked at again before the next
    /// exchange.
    #[cfg(not(target_arch = "wasm32"))]
    pub checked_in_copy: HashMap<Id, bool>,
    pub recovery_pending: usize,
    pub last_sync: SyncReport,
    pub maintenance_time: maintenance::MaintenanceTime,
    pub last_listing_ms: u64,
    /// `Vault::storage_removals` at the last sync.
    pub storage_removals: u64,
    pub chunk_cache: ChunkCache,
}

impl EngineState {
    pub(crate) const fn changed(&mut self) {
        self.change_counter = self.change_counter.wrapping_add(1);
    }

    /// See `SyncReport::needs_update`.
    pub(crate) fn needs_update(&self) -> bool {
        self.marker.newer || !self.newer.is_empty() || self.state.needs_newer_version()
    }

    /// Applies an operation to the state. Every change of the state goes through here or `replace_state`: the view is
    /// updated from the operations.
    pub(crate) fn apply(&mut self, op: &Op) {
        self.state.apply(op);
        if self.view.is_some() {
            self.view_changes.record(op);
            // Past a certain number of changes, such as another device's import, starting again is faster.
            if self.view_changes.len() > 1000 && self.view_changes.len() > self.state.nodes.len() / 4 {
                self.forget_view();
            }
        }
    }

    /// Replaces the state with one that was not made from it by applying operations.
    pub(crate) fn replace_state(&mut self, state: State) {
        self.state = state;
        self.forget_view();
    }

    fn forget_view(&mut self) {
        self.view = None;
        self.view_changes = ViewChanges::default();
        self.names = Names::default();
    }

    /// The view of the current state. An update changes it in place, unless someone still holds the previous one.
    fn current_view(&mut self) -> Arc<View> {
        let view = match self.view.take() {
            None => Arc::new(View::compute(&self.state)),
            Some(view) if self.view_changes.is_empty() => view,
            Some(mut view) => {
                Arc::make_mut(&mut view).update(&self.state, &std::mem::take(&mut self.view_changes), &mut self.names);
                #[cfg(feature = "deterministic-random")]
                assert_eq!(view.as_ref().clone().normalized(), View::compute(&self.state).normalized(), "incremental view");
                view
            }
        };
        self.view = Some(view.clone());
        view
    }

    /// Finds an active child by the key of its name (the displayed one, so conflict-renamed siblings are distinct).
    fn find_child(&mut self, folder: Id, key: &str) -> Option<(Id, u8)> {
        let view = self.current_view();
        let id = self.names.find(&view, &self.state, folder, key)?;
        Some((id, self.state.nodes.get(&id)?.kind?))
    }
}

#[derive(Serialize, Deserialize, Default)]
struct VaultMeta {
    /// Whose `own_logs` these are.
    #[serde(default)]
    device: Option<Id>,
    max_generation: u64,
    own_logs: Vec<Id>,
    #[serde(default)]
    own_sequences: BTreeMap<Id, u64>,
    device_seq: u64,
    /// The write epoch this device unlocked last.
    #[serde(default)]
    max_epoch: u32,
    /// The key epochs that this device has seen replaced by a newer one: a key bundle that would still write with one of them
    /// (remembered by the OS, or in a key slot kept and served again by the storage provider) is refused.
    #[serde(default)]
    retired_epochs: BTreeSet<u32>,
    /// Since when this device has been waiting for objects it cannot read (see `ensure_complete_view`).
    #[serde(default)]
    bad_logs: Vec<(Id, u64)>,
    #[serde(default)]
    bad_checkpoints: Vec<(Id, u64)>,
    #[serde(default)]
    incomplete_txns: Vec<(Id, u64)>,
    #[serde(default)]
    last_checkpoint: Option<(Id, rollback::Seen)>,
    #[serde(default)]
    maintenance_time: maintenance::MaintenanceTime,
}

impl VaultMeta {
    async fn load(local: &dyn LocalStore, vault: Id) -> Result<Self> {
        Ok(local.get(&format!("vault/{vault}/meta")).await?.and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default())
    }

    /// Being older than the newest epoch known here is not enough: when the master key was replaced on two devices at the same
    /// time, neither key replaces the other one, and each opens a part of the vault.
    fn has_retired(&self, epoch: u32) -> bool {
        // Written by a version that remembered only the newest one.
        let unknown = self.retired_epochs.is_empty();
        self.retired_epochs.contains(&epoch) || (unknown && epoch < self.max_epoch)
    }
}

#[derive(Serialize, Deserialize)]
struct DeviceIdentity {
    device_id: Id,
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct JournalEntry {
    #[n(1)]
    parts: Vec<JournalPart>,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct JournalPart {
    #[n(0)]
    id: Id,
    #[cbor(n(1), with = "minicbor::bytes")]
    bytes: Vec<u8>,
}

struct JournalReplay {
    device: Id,
    seq: u64,
    logs: Vec<Id>,
    to_upload: Vec<JournalPart>,
}

pub(crate) struct Inner {
    pub backend: DynBackend,
    pub local: Arc<dyn LocalStore>,
    pub clock: Arc<dyn Clock>,
    pub opts: VaultOptions,
    pub keys: RwLock<Arc<VaultKeys>>,
    pub vault_id: Id,
    pub device_id: Id,
    pub st: Mutex<EngineState>,
    pub hlc: std::sync::atomic::AtomicU64,
    pub commit_lock: futures_util::lock::Mutex<()>,
    pub sync_lock: futures_util::lock::Mutex<()>,
    save_lock: futures_util::lock::Mutex<()>,
    pub maintenance_lock: futures_util::lock::Mutex<()>,
    /// The offline copy, when `backend` is one.
    #[cfg(not(target_arch = "wasm32"))]
    pub replica: Option<Arc<ReplicaBackend>>,
}

/// The result of `Vault::create`.
pub struct CreatedVault {
    pub vault: Vault,
    /// To show to the user now: it isn't stored anywhere.
    pub recovery_phrase: Option<Zeroizing<String>>,
    /// The vault exists and works, but its name, settings or public label could not be saved. The name and settings
    /// are saved by the next sync that reaches the storage.
    pub problem: Option<Error>,
}

/// An unlocked vault. Cheap to clone; dropping the last clone erases the keys.
#[derive(Clone)]
pub struct Vault {
    pub(crate) inner: Arc<Inner>,
}

impl Vault {
    // ----- lifecycle -----

    /// Creates a new vault.
    ///
    /// Until the vault can be opened, a failure removes what was written. From then on, creation succeeds whatever
    /// happens: the caller gets the recovery phrase, which exists nowhere else, and `problem` says what is missing.
    pub async fn create(backend: DynBackend, local: Arc<dyn LocalStore>, opts: VaultOptions, create: CreateOptions) -> Result<CreatedVault> {
        if create.password.is_none() && !create.recovery_key {
            return Err(Error::InvalidArgument("at least one unlock method is required".into()));
        }
        let label = create.public_label.as_deref().map(PublicLabel::validate).transpose()?;
        let mut settings = vec![("vault.display_name".to_string(), SettingValue::Text(create.display_name.clone()))];
        for (k, v) in create.settings {
            let v = tree::validate_setting(&k, v)?;
            settings.push((k, v));
        }
        if backend.head(MARKER_NAME).await?.is_some() {
            return Err(Error::InvalidArgument("a vault already exists at this location".into()));
        }
        if backend.holds_objects().await? {
            return Err(Error::InvalidArgument(
                "this location has the files of a vault, but not its sealdrive.json: wait if they are still being synchronized, open it with its password or recovery key to restore that file, or choose an empty folder"
                    .into(),
            ));
        }
        let vault_id = Id::random();
        let keys = VaultKeys::generate(vault_id);
        let bundle = KeyBundle::from_keys(&keys, None, opts.clock.now_ms());
        let mut slot_files = Vec::new();
        if let Some(pw) = &create.password {
            let f = keys::build_password_slot(&vault_id, &bundle, pw, create.argon, opts.allow_weak_password)?;
            settings.push(keys::slot_check("password", &f.0, &f.1));
            slot_files.push(f);
        }
        let recovery_phrase = if create.recovery_key {
            let (f, p) = keys::build_recovery_slot(&vault_id, &bundle)?;
            settings.push(keys::slot_check("recovery key", &f.0, &f.1));
            slot_files.push(f);
            Some(p)
        } else {
            None
        };
        backend.put(MARKER_NAME, Marker::new(vault_id).to_bytes()).await?;
        let slot_names: Vec<String> = slot_files.iter().map(|(id, _)| format::slot_name(id)).collect();
        let opened = async {
            for ((_, bytes), name) in slot_files.into_iter().zip(&slot_names) {
                keys::store_slot(&backend, name, bytes).await?;
            }
            Self::open_with_keys(backend.clone(), keys, local, opts).await
        }
        .await;
        let vault = match opened {
            Ok(v) => v,
            Err(e) => {
                // Best effort: a vault nobody can open would make the next attempt fail.
                for name in slot_names.iter().map(String::as_str).chain([MARKER_NAME]) {
                    let _ = backend.delete(name).await;
                }
                return Err(e);
            }
        };
        let problem = vault.set_up(settings, label.as_deref()).await.err();
        Ok(CreatedVault { vault, recovery_phrase, problem })
    }

    async fn set_up(&self, settings: Vec<(String, SettingValue)>, label: Option<&str>) -> Result<()> {
        self.publish(settings.into_iter().map(|(k, v)| self.setting_op(&k, v)).collect()).await?;
        self.checkpoint(true).await?;
        if label.is_some() {
            self.set_public_label(label).await?;
        }
        Ok(())
    }

    pub async fn open_with_keys(backend: DynBackend, keys: VaultKeys, local: Arc<dyn LocalStore>, opts: VaultOptions) -> Result<Self> {
        Self::open_session(
            backend,
            keys,
            local,
            opts,
            #[cfg(not(target_arch = "wasm32"))]
            None,
        )
        .await
    }

    async fn open_session(
        backend: DynBackend,
        keys: VaultKeys,
        local: Arc<dyn LocalStore>,
        opts: VaultOptions,
        #[cfg(not(target_arch = "wasm32"))] replica: Option<Arc<ReplicaBackend>>,
    ) -> Result<Self> {
        let vault_id = keys.vault_id;
        // An unreadable identity (written before `put` flushed to disk, when the power failed) is replaced: a new
        // identity is always safe, and the vault would stay closed on this device otherwise.
        let device_id = if let Some(d) = local.get("device").await?.and_then(|b| serde_json::from_slice::<DeviceIdentity>(&b).ok()) {
            d.device_id
        } else {
            let id = Id::random();
            local.put("device", to_json(&DeviceIdentity { device_id: id })).await?;
            id
        };
        let hlc = local.get("hlc").await?.and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes);
        let mut meta = VaultMeta::load(&*local, vault_id).await?;
        if meta.device.is_some_and(|d| d != device_id) {
            // The state was copied. The sequence numbers in the storage tell what became of this device's logs, not of those.
            meta.own_logs.clear();
            meta.own_sequences.clear();
        }
        let covered_logs = local.get(&format!("vault/{vault_id}/covered")).await?.map_or_default(|b| rollback::CoveredLogs::from_bytes(&b));
        if meta.has_retired(keys.write_epoch) {
            return Err(Error::UnknownKeyEpoch);
        }
        let st = EngineState {
            device_seq: meta.device_seq,
            max_generation_seen: meta.max_generation,
            own_logs: meta.own_logs.into_iter().collect(),
            own_sequences: meta.own_sequences,
            covered_logs,
            last_checkpoint: meta.last_checkpoint,
            retired_epochs: meta.retired_epochs,
            maintenance_time: meta.maintenance_time,
            bad_logs: meta.bad_logs.into_iter().collect(),
            bad_checkpoints: meta.bad_checkpoints.into_iter().collect(),
            incomplete_txns: meta.incomplete_txns.into_iter().collect(),
            ..Default::default()
        };
        let clock = opts.clock.clone();
        let vault = Self {
            inner: Arc::new(Inner {
                backend,
                local,
                clock,
                opts,
                keys: RwLock::new(Arc::new(keys)),
                vault_id,
                device_id,
                st: Mutex::new(st),
                hlc: std::sync::atomic::AtomicU64::new(hlc),
                commit_lock: futures_util::lock::Mutex::new(()),
                sync_lock: futures_util::lock::Mutex::new(()),
                save_lock: futures_util::lock::Mutex::new(()),
                maintenance_lock: futures_util::lock::Mutex::new(()),
                #[cfg(not(target_arch = "wasm32"))]
                replica,
            }),
        };
        // Also finishes the transactions that were interrupted. One that can't be finished (the storage is read-only, for
        // example) doesn't keep the vault closed.
        let sync = vault.sync().await?;
        // Every vault has a checkpoint. Without it, this one would look empty.
        if sync.needs_update && vault.inner.st.lock().base.is_none() {
            return Err(Error::UpdateRequired);
        }
        Ok(vault)
    }

    pub fn vault_id(&self) -> Id {
        self.inner.vault_id
    }

    pub fn device_id(&self) -> Id {
        self.inner.device_id
    }

    pub fn backend(&self) -> &DynBackend {
        &self.inner.backend
    }

    pub(crate) fn keys(&self) -> Arc<VaultKeys> {
        self.inner.keys.read().clone()
    }

    /// Exports the key bundle (to cache it in a secure OS store such as the macOS Keychain).
    pub fn export_key_bundle(&self) -> Zeroizing<Vec<u8>> {
        let b = KeyBundle::from_keys(&self.keys(), None, self.now_ms());
        #[expect(clippy::expect_used, reason = "encoding a key bundle into a Vec can't fail")]
        b.to_cbor().expect("key bundle encoding")
    }

    pub fn now_ms(&self) -> u64 {
        self.inner.clock.now_ms()
    }

    pub(super) fn expired(&self, since: u64) -> bool {
        self.now_ms().checked_sub(since).is_none_or(|age| age >= REJOIN_DAYS * crate::clock::DAY_MS)
    }

    /// A suspended client may have missed an entire condemn/delete cycle, including a change of grace period.
    async fn rejoin_if_needed(&self) -> Result<()> {
        let (last, removals) = {
            let st = self.inner.st.lock();
            (st.last_listing_ms, st.storage_removals)
        };
        if self.expired(last) || removals != self.storage_removals()? {
            let report = self.sync().await?;
            self.ensure_writable()?;
            self.ensure_not_rolled_back()?;
            self.ensure_complete_view()?;
            if report.pending_txns != 0 {
                return Err(Error::ContentPending);
            }
        }
        Ok(())
    }

    /// Increments on every change of the visible state.
    pub fn change_counter(&self) -> u64 {
        self.inner.st.lock().change_counter
    }

    pub fn rollback_suspected(&self) -> bool {
        self.inner.st.lock().rollback_suspected
    }

    /// The master key was changed on another device: this session can still read what it knows, but not write.
    pub fn needs_reunlock(&self) -> bool {
        self.inner.st.lock().needs_reunlock
    }

    /// A newer version of `SealDrive` has changed the vault: this session can still read what it knows, but not write.
    pub fn needs_update(&self) -> bool {
        self.inner.st.lock().needs_update()
    }

    /// Interrupted local saves that could not be published at the last sync.
    pub fn recovery_pending(&self) -> usize {
        self.inner.st.lock().recovery_pending
    }

    /// The latest sync, including the one performed during unlock. No further storage requests.
    pub fn last_sync_report(&self) -> SyncReport {
        self.inner.st.lock().last_sync.clone()
    }

    pub fn maintenance_deferred(&self) -> bool {
        let grace = self.grace_ms();
        self.inner.st.lock().maintenance_time.deferred(self.now_ms(), grace)
    }

    /// The user confirms that today's date is right on this device. After a long absence, or in a vault that it opens for the
    /// first time, nothing else can tell: deletions would wait for the grace period, at each visit of someone who comes rarely.
    pub async fn confirm_date(&self) -> Result<()> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.confirm_date()).await;
            Box::pin(self.end_direct(&d)).await;
            r?;
        }
        self.inner.st.lock().maintenance_time.confirm();
        self.save_local_state().await
    }

    /// Refuses to encrypt with retired keys: whoever made a rotation necessary may hold them (spec 09 §6.2). Refuses any
    /// change to a vault that this version doesn't fully know (spec 02 §8).
    pub(crate) fn ensure_writable(&self) -> Result<()> {
        if self.needs_reunlock() {
            Err(Error::UnknownKeyEpoch)
        } else if self.needs_update() {
            Err(Error::UpdateRequired)
        } else {
            Ok(())
        }
    }

    /// Refuses to turn a state that may be rolled back into the newest checkpoint, or to delete what it doesn't use.
    pub(crate) fn ensure_not_rolled_back(&self) -> Result<()> {
        if self.rollback_suspected() { Err(Error::RollbackSuspected) } else { Ok(()) }
    }

    /// Refuses to delete anything, or to write a checkpoint, while the storage lists changes that this device cannot read:
    /// a sync client is still downloading them, or a request failed. What only they use looks unused, and a checkpoint of
    /// this incomplete state could replace the newest one (spec 06 §8). An object that stays unreadable for longer than
    /// the grace period is damaged, and doesn't block the vault for ever.
    pub(crate) fn ensure_complete_view(&self) -> Result<()> {
        let cutoff = self.grace_cutoff();
        let st = self.inner.st.lock();
        let recent = |since: &u64| *since > cutoff;
        if st.bad_logs.values().chain(st.bad_checkpoints.values()).any(recent) { Err(Error::ContentPending) } else { Ok(()) }
    }

    /// Changing epochs or retiring data must wait for both remote transactions and local recovery.
    fn ensure_maintenance_view(&self) -> Result<()> {
        self.ensure_writable()?;
        self.ensure_not_rolled_back()?;
        self.ensure_complete_view()?;
        let st = self.inner.st.lock();
        if st.base.is_none() || st.last_sync.pending_txns != 0 || st.recovery_pending != 0 || st.last_sync.recovery_error.is_some() {
            return Err(Error::ContentPending);
        }
        Ok(())
    }

    /// Accepts the state the storage shows after a suspected rollback (the user restored a backup, for example):
    /// this device forgets that it has seen a newer one, and what it only knew from there. Kept, the lost changes would
    /// still show here, then on every device once this one writes a checkpoint, for files whose content may be gone too.
    pub async fn accept_rollback(&self) -> Result<()> {
        // No commit in progress: its logs may be missing from the listing without being lost.
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        self.sync_locked(&self.journal_keys().await?).await?;
        // Nothing changes until the state of the checkpoint has been read again: accepting can be retried after an error.
        let mut base_state = self.reload_base().await;
        if matches!(&base_state, Err(e) if sync::is_lost(e)) {
            // The checkpoint is listed, but its index is gone or damaged. Like a device that opens the vault now, use
            // the best checkpoint that can be read.
            self.inner.st.lock().base = None;
            self.sync_locked(&self.journal_keys().await?).await?;
            base_state = self.reload_base().await;
        }
        let base_state = base_state?;
        let (pending, _) = self.pending_journal_logs(&self.journal_keys().await?).await?;
        {
            let mut st = self.inner.st.lock();
            if !st.rollback_suspected {
                return Ok(());
            }
            if base_state.is_none() {
                st.base = None;
            }
            st.max_generation_seen = st.base.as_ref().map_or(0, |b| b.cp.generation);
            let listed = st.listed_logs.clone();
            st.own_logs.retain(|l| listed.contains(l) || pending.contains(l));
            st.logs.retain(|l, _| listed.contains(l) || pending.contains(l));
            let included = st.base.as_ref().map_or_default(|b| b.included.clone());
            st.forget_missing(&listed, &included);
            st.reset_to(base_state.unwrap_or_default());
            st.apply_logs(&included, self.now_ms(), &mut SyncReport::default());
            st.rollback_suspected = false;
            st.changed();
        }
        self.save_local_state().await
    }

    /// Reads the state of the checkpoint in use from storage: only the current state is in memory. `None` if no
    /// rollback is suspected, or if storage no longer lists that checkpoint.
    async fn reload_base(&self) -> Result<Option<State>> {
        let base = {
            let st = self.inner.st.lock();
            st.base.clone().filter(|b| st.rollback_suspected && st.listed_checkpoints.contains(&b.id))
        };
        let Some(base) = base else { return Ok(None) };
        let (_, state) = self.load_checkpoint(base.id, base.cp.clone()).await?;
        Ok(Some(state))
    }

    // ----- timestamps -----

    pub(crate) fn next_ts(&self) -> Ts {
        use std::sync::atomic::Ordering;
        let now = crate::clock::hlc_from_ms(self.now_ms());
        // Advance the clock atomically (compare-and-swap; `fetch_update` is being renamed in newer Rust).
        let mut prev = self.inner.hlc.load(Ordering::SeqCst);
        loop {
            // Saturates: a device with a broken clock can't make every later change panic.
            let next = prev.saturating_add(1).max(now);
            match self.inner.hlc.compare_exchange_weak(prev, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Ts { hlc: next, device: self.inner.device_id },
                Err(actual) => prev = actual,
            }
        }
    }

    pub(crate) fn setting_op(&self, key: &str, value: SettingValue) -> Op {
        Op::SetSetting { key: key.to_string(), value, ts: self.next_ts() }
    }

    // ----- view helpers -----

    pub(crate) fn view(&self) -> Arc<View> {
        self.inner.st.lock().current_view()
    }

    pub(crate) fn find_child(&self, folder: Id, key: &str) -> Option<(Id, u8)> {
        self.inner.st.lock().find_child(folder, key)
    }

    pub(crate) fn with_state<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.inner.st.lock().state)
    }

    /// With what tells when changes were made, for those dated in the future.
    pub(crate) fn with_dates<R>(&self, f: impl FnOnce(&State, &maintenance::MaintenanceTime) -> R) -> R {
        let st = self.inner.st.lock();
        f(&st.state, &st.maintenance_time)
    }

    pub(crate) fn node_info(state: &State, view: &View, id: Id) -> Option<NodeInfo> {
        if id.is_zero() {
            return Some(NodeInfo {
                id,
                parent: Id::ZERO,
                kind: "folder",
                name: String::new(),
                size: 0,
                mtime: None,
                created_ms: 0,
                modified_ms: 0,
                version: None,
                versions: 0,
                flags: 0,
                state: "active",
            });
        }
        let n = state.nodes.get(&id)?;
        let kind = match n.kind? {
            KIND_FOLDER => "folder",
            KIND_FILE => "file",
            _ => return None,
        };
        let version = if n.kind == Some(KIND_FILE) { current_version(state, id) } else { None };
        let vrec = version.and_then(|v| state.versions.get(&(id, v)));
        let placement_ms = n.placement.as_ref().map_or(0, |p| p.ts.ms());
        Some(NodeInfo {
            id,
            parent: view.parent.get(&id).copied().unwrap_or(Id::ZERO),
            kind,
            name: view.display.get(&id).cloned().unwrap_or_else(|| n.placement.as_ref().map_or_default(|p| crate::view::safe_name(&p.name))),
            size: vrec.map_or(0, |v| v.size),
            mtime: vrec.map(|v| v.mtime).or_else(|| n.attrs.as_ref().and_then(|a| a.attrs.mtime)),
            created_ms: n.created.map_or(0, |t| t.ms()),
            modified_ms: vrec.and_then(|v| v.created).map_or(placement_ms, |t| t.ms()).max(placement_ms),
            version,
            versions: state.versions_of(id).filter(|(_, r)| r.removed.is_none() && r.content.is_some()).count() as u64,
            flags: view.flags(&id),
            state: match view.eff.get(&id) {
                Some(Eff::Active) => "active",
                Some(Eff::Trashed { .. }) => "trashed",
                Some(Eff::Purged { .. }) => "purged",
                None => "unknown",
            },
        })
    }

    // ----- commit -----

    /// Publishes a transaction as one or more log segments (the commit point), then applies it locally.
    pub(crate) async fn publish(&self, ops: Vec<Op>) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        self.rejoin_if_needed().await?;
        let _listing = self.lock_listing().await?;
        let _c = self.inner.commit_lock.lock().await;
        self.publish_locked(ops).await
    }

    /// Like `publish`, for changes that use content already stored. It is looked for once no other process that shares the
    /// offline copy can take in a deletion any more.
    pub(crate) async fn publish_references(&self, ops: Vec<Op>) -> Result<()> {
        self.rejoin_if_needed().await?;
        let _listing = self.lock_listing().await?;
        self.check_references(&ops).await?;
        let _c = self.inner.commit_lock.lock().await;
        self.publish_locked(ops).await
    }

    #[expect(clippy::arithmetic_side_effects, reason = "sequence number and sizes of this device's own changes")]
    pub(crate) async fn publish_locked(&self, mut ops: Vec<Op>) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        self.ensure_writable()?;
        let keys = self.keys();
        let device = self.inner.device_id;
        let need_reg =
            self.with_state(|s| s.devices.get(&device).and_then(|d| d.name.as_ref()).map(|n| n.name.clone())) != Some(self.inner.opts.device_name.clone());
        if need_reg {
            ops.insert(0, Op::SetDevice { device, name: self.inner.opts.device_name.clone(), ts: self.next_ts() });
        }
        let commit_ts = self.next_ts();
        let last = self.inner.st.lock().device_seq;
        let seq = self.inner.local.next_sequence(&format!("vault/{}/sequence", self.inner.vault_id), last).await?;
        let (base, base_gen) = {
            let mut st = self.inner.st.lock();
            st.device_seq = st.device_seq.max(seq);
            (st.base.as_ref().map(|b| b.id), st.base.as_ref().map_or(0, |b| b.cp.generation))
        };
        // Split into parts of at most MAX_LOG_CBOR.
        let mut parts: Vec<Vec<Op>> = Vec::new();
        let mut cur = Vec::new();
        let mut cur_size = 0_usize;
        for op in ops {
            let sz = minicbor::to_vec(&op).map_or(0, |v| v.len());
            if cur_size.saturating_add(sz) > MAX_LOG_CBOR - 4096 && !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
                cur_size = 0;
            }
            cur_size += sz;
            cur.push(op);
        }
        parts.push(cur);
        let txn_id = Id::random();
        let part_count = u32::try_from(parts.len()).map_err(|_e| Error::InvalidArgument("too many changes in one transaction".into()))?;
        let mut segs = Vec::new();
        let mut journal = JournalEntry { parts: Vec::new() };
        for (i, ops) in (0..part_count).zip(parts) {
            let seg = LogSegment {
                schema: SCHEMA_VERSION,
                device,
                device_seq: seq,
                txn_id,
                part_index: i,
                part_count,
                hlc: commit_ts.hlc,
                base_checkpoint: base,
                base_generation: base_gen,
                ops,
                device_name: Some(self.inner.opts.device_name.clone()),
            };
            let id = Id::random();
            let bytes = seal_single(&keys, OBJ_LOG, P_LOG, &id, &minicbor::to_vec(&seg)?);
            segs.push((id, seg, bytes.len()));
            journal.parts.push(JournalPart { id, bytes });
        }
        let jkey = format!("vault/{}/journal/{}", self.inner.vault_id, txn_id);
        if let Err(e) = self.inner.local.put(&jkey, minicbor::to_vec(&journal)?).await {
            return Err(self.discard_journal(&jkey, e).await);
        }
        for (i, p) in journal.parts.iter().enumerate() {
            if let Err(e) = self.inner.backend.put(&log_name(&p.id), p.bytes.clone()).await {
                // Refused before anything was stored: the change is not made, now or later.
                if i == 0 && matches!(e, StorageError::PermissionDenied(_)) {
                    return Err(self.discard_journal(&jkey, e.into()).await);
                }
                // The journal publishes it at the next sync, and the first attempt may have been stored anyway.
                return Err(Error::from(e).outcome_unknown());
            }
        }
        {
            let mut st = self.inner.st.lock();
            for (id, seg, size) in segs {
                for op in &seg.ops {
                    st.apply(op);
                }
                st.applied_ops += seg.ops.len();
                st.applied_bytes = st.applied_bytes.saturating_add(size);
                st.listed_logs.insert(id);
                st.log_epochs.insert(id, keys.write_epoch);
                st.log_sizes.insert(id, size);
                st.own_logs.insert(id);
                st.own_sequences.insert(id, seq);
                st.logs.insert(id, Arc::new(seg));
            }
            st.state.record_commit(device, commit_ts, base_gen, seq);
            st.maintenance_time.observe(commit_ts, self.now_ms());
            st.applied_txns.insert(txn_id);
            st.changed();
        }
        // Persist the sequence and rollback evidence before retiring the only local record of this commit.
        self.save_local_state().await.map_err(Error::outcome_unknown)?;
        // The change is made. A journal that can't be deleted, because another program reads it for example, is not a reason
        // to make it again: the next sync finds that it is published, and deletes it.
        let _ = self.inner.local.delete(&jkey).await;
        Ok(())
    }

    /// Nothing was stored: without its journal, the change is not made later either. Returns `e`, which says so if that is not
    /// certain. A journal that couldn't be written may be there too.
    async fn discard_journal(&self, jkey: &str, e: Error) -> Error {
        match self.inner.local.delete(jkey).await {
            Ok(()) => e,
            Err(_) => e.outcome_unknown(),
        }
    }

    pub(crate) async fn save_local_state(&self) -> Result<()> {
        // A background poll and a commit can finish together. Never overwrite newer evidence with an older snapshot.
        let _save = self.inner.save_lock.lock().await;
        let keys = self.keys();
        let max_epoch = keys.write_epoch;
        let hlc = self.inner.hlc.load(std::sync::atomic::Ordering::SeqCst);
        let meta = {
            let mut st = self.inner.st.lock();
            st.retired_epochs.extend(keys.vmks.iter().map(|k| k.epoch).filter(|e| *e != max_epoch));
            VaultMeta {
                device: Some(self.inner.device_id),
                max_generation: st.max_generation_seen,
                own_logs: st.own_logs.iter().copied().collect(),
                own_sequences: st.own_sequences.clone(),
                device_seq: st.device_seq,
                max_epoch,
                retired_epochs: st.retired_epochs.clone(),
                bad_logs: st.bad_logs.iter().map(|(id, t)| (*id, *t)).collect(),
                bad_checkpoints: st.bad_checkpoints.iter().map(|(id, t)| (*id, *t)).collect(),
                incomplete_txns: st.incomplete_txns.iter().map(|(id, t)| (*id, *t)).collect(),
                last_checkpoint: st.last_checkpoint,
                maintenance_time: st.maintenance_time.clone(),
            }
        };
        // Before `meta`, which no longer names these logs.
        let covered = self.inner.st.lock().covered_logs.take_unsaved();
        if let Some(bytes) = covered
            && let Err(e) = self.inner.local.put(&format!("vault/{}/covered", self.inner.vault_id), bytes).await
        {
            self.inner.st.lock().covered_logs.set_unsaved();
            return Err(e);
        }
        self.inner.local.put("hlc", hlc.to_le_bytes().to_vec()).await?;
        self.inner.local.put(&format!("vault/{}/meta", self.inner.vault_id), to_json(&meta)).await
    }

    /// Finishes transactions interrupted by a crash or a network failure (spec 08 §9).
    pub async fn recover_journal(&self) -> Result<usize> {
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        let keys = self.journal_keys().await?;
        if keys.is_empty() {
            return Ok(0);
        }
        let (_, recovered) = self.sync_and_recover_locked(&keys).await?;
        recovered
    }

    async fn journal_keys(&self) -> Result<Vec<String>> {
        let mut keys = self.inner.local.list(&format!("vault/{}/journal/", self.vault_id())).await?;
        keys.extend(self.inner.local.list(&format!("vault/{}/recovery/", self.vault_id())).await?);
        Ok(keys)
    }

    /// Both locks held, on a fresh storage view. Retry retained saves when their data returns.
    async fn recover_journal_locked(&self, keys: &[String]) -> Result<usize> {
        self.ensure_writable()?;
        self.ensure_not_rolled_back()?;
        {
            let st = self.inner.st.lock();
            // Nothing says that this is the vault of these saves: neither its marker, nor a checkpoint that its keys open.
            if st.marker.missing() && st.base.is_none() {
                return Err(Error::ContentPending);
            }
        }
        let mut done = 0_usize;
        for key in keys {
            let Some(bytes) = self.inner.local.get(key).await? else { continue };
            let replay = match self.validate_journal(&bytes, key).await {
                Ok(Some(valid)) => valid,
                Ok(None) => {
                    // Already in a checkpoint. Replaying a log after its retirement could resurrect pruned files.
                    self.inner.local.delete(key).await?;
                    done = done.saturating_add(1);
                    continue;
                }
                Err(Error::ContentPending | Error::Integrity(_) | Error::Format(_) | Error::NotFound(_) | Error::Storage(StorageError::NotFound(_))) => {
                    if key.contains("/journal/") {
                        self.inner.local.put(&key.replace("/journal/", "/recovery/"), bytes).await?;
                        self.inner.local.delete(key).await?;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            for p in &replay.to_upload {
                let name = log_name(&p.id);
                match self.inner.backend.put(&name, p.bytes.clone()).await {
                    Ok(()) => {}
                    Err(StorageError::AlreadyExists(_)) => {
                        // A crash during the first upload can leave an empty or truncated object under the final name
                        // on backends without atomic creation. The log name is ours alone: replace it if incomplete.
                        let intact = match self.inner.backend.get(&name).await {
                            Ok(stored) => stored == p.bytes,
                            Err(StorageError::TooLarge(_)) => false,
                            Err(e) => return Err(e.into()),
                        };
                        if !intact {
                            self.inner.backend.delete(&name).await?;
                            self.inner.backend.put(&name, p.bytes.clone()).await?;
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            {
                let mut st = self.inner.st.lock();
                for id in replay.logs {
                    st.own_logs.insert(id);
                    if replay.device == self.device_id() {
                        st.own_sequences.insert(id, replay.seq);
                    }
                }
            }
            self.save_local_state().await?;
            self.inner.local.delete(key).await?;
            done = done.saturating_add(1);
        }
        Ok(done)
    }

    async fn validate_journal(&self, bytes: &[u8], key: &str) -> Result<Option<JournalReplay>> {
        let entry: JournalEntry = minicbor::decode(bytes)?;
        let keys = self.keys();
        let mut ops = Vec::new();
        let mut transaction = None;
        for (i, p) in entry.parts.iter().enumerate() {
            let cbor = open_single(&keys, OBJ_LOG, P_LOG, &p.id, &p.bytes)?;
            let seg: LogSegment = minicbor::decode(&cbor)?;
            let identity = (seg.device, seg.device_seq, seg.txn_id, seg.hlc);
            if seg.part_count as usize != entry.parts.len() || seg.part_index as usize != i || *transaction.get_or_insert(identity) != identity {
                return Err(Error::format("inconsistent journal parts"));
            }
            ops.extend(seg.ops);
        }
        let (device, seq, txn, hlc) = transaction.ok_or_else(|| Error::format("empty journal entry"))?;
        if !key.ends_with(&format!("/{txn}")) {
            return Err(Error::format("journal transaction id mismatch"));
        }
        {
            let mut st = self.inner.st.lock();
            if device == self.device_id() {
                // The crash may have preceded the local metadata save. Reserve the sequence even if the data is pending.
                st.device_seq = st.device_seq.max(seq);
            }
            if st.base.as_ref().is_some_and(|base| {
                entry.parts.iter().all(|p| base.included.contains(&p.id)) || base.devices.get(&device).is_some_and(|d| d.includes_commit(seq, hlc))
            }) {
                return Ok(None);
            }
        }
        // A crash after publication can leave the entire transaction in both places. A listing or
        // cached segment alone is not enough to discard our copy of a possibly torn log.
        let mut replay = JournalReplay { device, seq, logs: Vec::new(), to_upload: Vec::new() };
        for part in entry.parts {
            replay.logs.push(part.id);
            if self.inner.st.lock().listed_logs.contains(&part.id) {
                match self.inner.backend.get(&log_name(&part.id)).await {
                    Ok(stored) if stored == part.bytes => continue,
                    Ok(_) | Err(StorageError::NotFound(_) | StorageError::TooLarge(_)) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            replay.to_upload.push(part);
        }
        if !replay.to_upload.is_empty() {
            self.check_references(&ops).await?;
        }
        Ok(Some(replay))
    }

    /// A copy, a restored version or an interrupted save must not publish references to lost data.
    async fn check_references(&self, ops: &[Op]) -> Result<()> {
        use format::pack::{BLOB_CHUNK_LIST, BLOB_DATA};

        let view = self.view();
        let mut created = HashSet::new();
        let mut uploaded = HashMap::new();
        let mut check = read::StorageCheck::default();
        for op in ops {
            match op {
                Op::CreateNode { node, parent, .. } => {
                    if !parent.is_zero() && !created.contains(parent) && !view.is_active(parent) {
                        return Err(Error::NotFound(format!("folder {parent} is no longer active")));
                    }
                    created.insert(*node);
                }
                Op::AddPack { pack, size, .. } if self.inner.backend.head(&format::pack_name(pack)).await? != Some(*size) => return Err(Error::ContentPending),
                Op::AddChunkLocations { pack, entries } => {
                    for e in entries {
                        check.read(self, *pack, e).await?;
                        uploaded.insert((e.chunk, e.blob_type), (*pack, *e));
                    }
                }
                _ => {}
            }
        }
        let mut verified = HashSet::new();
        for op in ops {
            let Op::AddVersion { node, record, .. } = op else { continue };
            if !created.contains(node) && (!view.is_active(node) || !self.with_state(|s| s.nodes.get(node).is_some_and(|n| n.kind == Some(KIND_FILE)))) {
                return Err(Error::NotFound(format!("file {node} is no longer active")));
            }
            let content = record.content.as_ref().ok_or_else(|| Error::format("missing version content"))?;
            let chunks = match content {
                Content::Inline(list) => list.clone(),
                Content::Lists(lists) => {
                    let mut chunks = Vec::new();
                    for l in lists {
                        let data = match uploaded.get(&(l.id, BLOB_CHUNK_LIST)) {
                            Some((pack, e)) => check.read(self, *pack, e).await?,
                            None => check.find(self, l.id, BLOB_CHUNK_LIST, false).await?.ok_or(Error::ContentPending)?,
                        };
                        chunks.extend(read::decode_chunk_list(&data, l)?);
                    }
                    chunks
                }
            };
            if chunks.iter().try_fold(0u64, |n, c| n.checked_add(c.len)) != Some(record.size) {
                return Err(Error::integrity("chunk list does not match the file size"));
            }
            for c in chunks {
                if !verified.insert((c.id, c.len)) {
                    continue;
                }
                let len = match uploaded.get(&(c.id, BLOB_DATA)) {
                    Some((_, e)) => u64::from(e.plain_len),
                    None => check.find(self, c.id, BLOB_DATA, false).await?.ok_or(Error::ContentPending)?.len() as u64,
                };
                if len != c.len {
                    return Err(Error::integrity("blob length mismatch"));
                }
            }
        }
        Ok(())
    }

    async fn pending_journal_logs(&self, keys: &[String]) -> Result<(HashSet<Id>, usize)> {
        let mut out = HashSet::new();
        let mut saves = 0_usize;
        for key in keys {
            let Some(b) = self.inner.local.get(key).await? else { continue };
            saves = saves.saturating_add(1);
            if let Ok(e) = minicbor::decode::<JournalEntry>(&b) {
                out.extend(e.parts.iter().map(|p| p.id));
            }
        }
        Ok((out, saves))
    }
}

/// Validates and normalizes a node name (spec 01 FR-F-06).
pub fn normalize_name(name: &str) -> Result<String> {
    use unicode_normalization::UnicodeNormalization;
    let n: String = name.nfc().collect();
    if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\0') || n.len() > crate::view::MAX_NAME_BYTES {
        return Err(Error::InvalidName(name.to_string()));
    }
    Ok(n)
}

#[cfg(test)]
mod attempts_tests {
    use super::*;
    use crate::crypto::random_array;

    /// A slot with these Argon2id parameters, which are not used.
    fn slot(m_kib: u32, t: u32, write_epoch: u32) -> KeySlot {
        let vmks = vec![format::keyslot::EpochKeyCbor { epoch: write_epoch, vmk: random_array(), flags: 0 }];
        let bundle = KeyBundle { vault_id: Id([1; 16]), vmks, write_epoch, dedup_epoch: write_epoch, label: None, created: 0 };
        let argon = Some(Argon2Params { m_kib, t, p: 1 });
        let (_, bytes) = KeySlot::build(&bundle.vault_id, SLOT_PASSWORD, argon, None, &bundle, |_| Ok(Zeroizing::new([2; 32]))).expect("build slot");
        KeySlot::parse(&bytes).expect("parse slot")
    }

    fn rest(mut attempts: Attempts<'_>) -> Vec<(u32, u32)> {
        std::iter::from_fn(|| attempts.next()).map(|s| (s.argon_params().expect("password slot").t, s.header.write_epoch.expect("epoch"))).collect()
    }

    #[test]
    fn every_slot_is_tried_until_one_opens() {
        const GIB: u32 = 1024 * 1024;
        let mut slots = vec![slot(GIB, 4, 9); 20];
        slots.push(slot(131_072, 3, 1));
        let password = Credential::Password("x".into());
        // The cheapest first, and the others whatever they cost: one of them may be the one of this password.
        let all = rest(Attempts::new(&password, &slots));
        assert_eq!((all.len(), all.first()), (21, Some(&(3, 1))));

        let mut attempts = Attempts::new(&password, &slots);
        attempts.next().expect("a first slot");
        attempts.opened();
        assert_eq!(rest(attempts), [(4, 9)], "about as long as one slot can take");
    }

    /// As after a rotation that was interrupted before it deleted the old slots.
    #[test]
    fn newer_keys_are_found_after_a_slot_opened() {
        let mut slots = vec![slot(131_072, 3, 1); 30];
        slots.push(slot(131_072, 8, 7));
        let mut attempts = Attempts::new(&Credential::Password("x".into()), &slots);
        assert_eq!(attempts.next().and_then(|s| s.header.write_epoch), Some(1));
        attempts.opened();
        assert_eq!(rest(attempts).first(), Some(&(8, 7)));
        // Without Argon2id, nothing is left out.
        let mut attempts = Attempts::new(&Credential::Recovery("x".into()), &slots);
        attempts.opened();
        assert_eq!(rest(attempts).len(), 31);
    }
}

#[cfg(test)]
mod hostile_client_tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::localstore::MemoryLocalStore;
    use crate::storage::MemoryBackend;

    /// A modified client, or an attacker with the vault's keys, is not bound by `normalize_name`.
    #[tokio::test]
    async fn path_like_names_from_another_client_are_neutralized() {
        let mem = MemoryBackend::new();
        let clock = ManualClock::new(1_780_000_000_000);
        let opts = |name: &str| {
            let mut o = VaultOptions::new(name, clock.clone());
            o.allow_weak_kdf = true;
            o.allow_weak_password = true;
            o
        };
        let mut c = CreateOptions::new("v", "pw");
        c.argon = Argon2Params::TEST_ONLY;
        let a = Vault::create(mem.clone(), MemoryLocalStore::new(), opts("../../evil/device"), c).await.expect("create vault").vault;
        let unlock = |name: &'static str| {
            let (mem, o) = (mem.clone(), opts(name));
            async move {
                LockedVault::open(mem)
                    .await
                    .expect("open vault")
                    .unlock(Credential::Password("pw".into()), MemoryLocalStore::new(), o)
                    .await
                    .expect("unlock vault")
            }
        };
        let b = unlock("b").await;
        let mut ids = Vec::new();
        for (i, name) in ["../../.zshrc", "..", "/etc/passwd", "same", "same2"].into_iter().enumerate() {
            let id = a.write_file(Id::ZERO, &format!("f{i}"), b"x", WriteOptions::default()).await.expect("write vault file");
            let name = if name == "same2" { "same" } else { name };
            a.publish(vec![Op::SetPlacement { node: id, parent: Id::ZERO, name: name.into(), ts: a.next_ts() }]).await.expect("publish placement");
            ids.push(id);
        }
        let check = |v: &Vault| {
            let names: Vec<String> = v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect();
            assert_eq!(names.len(), 5);
            for n in &names {
                assert!(!n.contains('/') && !n.contains('\0') && n != ".." && n != "." && !n.is_empty(), "{n}");
            }
            assert!(names.contains(&".._.._.zshrc".to_string()), "{names:?}");
            assert!(names.iter().any(|n| n.contains("conflict .._.._evil_device")), "{names:?}");
            assert_eq!(v.resolve_path("/.._.._.zshrc").expect("resolve vault path"), ids[0]);
            names
        };
        // Through the logs, then through a checkpoint; and every device shows the same names.
        b.sync().await.expect("sync vault");
        let shown = check(&b);
        assert_eq!(check(&a), shown);
        a.checkpoint(true).await.expect("checkpoint vault");
        assert_eq!(check(&unlock("c").await), shown);
    }
}
