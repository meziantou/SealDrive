//! Primary records of the vault state (spec 06 §2).

use minicbor::{Decode, Encode};

use crate::ids::{ChunkId, Id};

/// Total-order timestamp `(hlc, device_id)`.
#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize)]
#[cbor(array)]
pub struct Ts {
    #[n(0)]
    pub hlc: u64,
    #[n(1)]
    pub device: Id,
}

impl Ts {
    pub const fn ms(&self) -> u64 {
        crate::clock::hlc_ms(self.hlc)
    }

    /// The physical time as a signed Unix time, like file times. Always exact: an HLC keeps 48 bits of milliseconds.
    pub const fn unix_ms(&self) -> i64 {
        self.ms().cast_signed()
    }
}

pub const KIND_FOLDER: u8 = 1;
pub const KIND_FILE: u8 = 2;

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct Placement {
    #[n(0)]
    pub parent: Id,
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub ts: Ts,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, Default, serde::Serialize)]
#[cbor(map)]
pub struct TrashInfo {
    #[n(1)]
    pub original_parent: Id,
    #[n(2)]
    pub original_name: String,
    #[n(3)]
    pub path_hint: String,
    #[n(4)]
    pub size_estimate: u64,
    #[n(5)]
    pub item_count: u64,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
#[cbor(flat)]
pub enum Lifecycle {
    #[n(0)]
    Active(#[n(0)] Ts),
    #[n(1)]
    /// Boxed, like `NodeRecord::purge`: every active item would reserve the space otherwise.
    Trashed(#[n(0)] Ts, #[n(1)] Box<TrashInfo>),
    /// A permanent deletion, and the lifecycle timestamp of the item that it deleted (`None` in older vaults).
    /// It does not apply to a restore or move to the bin that it did not see (spec 06 §3.2).
    #[n(2)]
    Purged(#[n(0)] Ts, #[n(1)] Option<Ts>),
}

impl Lifecycle {
    pub const fn ts(&self) -> Ts {
        match self {
            Self::Active(t) | Self::Trashed(t, _) | Self::Purged(t, _) => *t,
        }
    }

    /// A purge applies to every non-purge lifecycle at or before this bound. Without a recorded observation, a purge
    /// applies to what came before it (plain last-writer-wins).
    const fn purge_bound(&self) -> Option<Ts> {
        match self {
            Self::Purged(t, observed) => Some(match observed {
                Some(o) => *o,
                None => *t,
            }),
            _ => None,
        }
    }
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[cbor(map)]
pub struct Attrs {
    #[n(1)]
    pub mtime: Option<i64>,
    #[n(2)]
    pub btime: Option<i64>,
    #[n(3)]
    pub mode: Option<u32>,
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct CurrentVersion {
    #[n(0)]
    pub version: Id,
    #[n(1)]
    pub ts: Ts,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct AttrsReg {
    #[n(0)]
    pub attrs: Attrs,
    #[n(1)]
    pub ts: Ts,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, Default)]
#[cbor(map)]
pub struct NodeRecord {
    #[n(1)]
    pub kind: Option<u8>,
    #[n(2)]
    pub created: Option<Ts>,
    #[n(3)]
    pub placement: Option<Placement>,
    #[n(4)]
    pub lifecycle: Option<Lifecycle>,
    #[n(5)]
    pub current: Option<CurrentVersion>,
    #[n(6)]
    pub attrs: Option<AttrsReg>,
    /// Last-writer-wins over the lifecycle operations that are not purges.
    #[n(7)]
    pub live: Option<Lifecycle>,
    /// The purge that applies the furthest (`Lifecycle::purge_bound`), then the latest.
    #[n(8)]
    pub purge: Option<Box<Lifecycle>>,
}

impl NodeRecord {
    /// Records a lifecycle operation. `lifecycle` keeps the plain last-writer-wins value, for older readers.
    pub fn apply_lifecycle(&mut self, new: &Lifecycle) {
        // A record from before `live` and `purge` existed: its value belongs to one of them, or a later operation
        // would hide it, and the result would depend on whether this device read the operations from logs.
        if self.live.is_none() && self.purge.is_none() {
            match &self.lifecycle {
                Some(l @ Lifecycle::Purged(..)) => self.purge = Some(Box::new(l.clone())),
                Some(l) => self.live = Some(l.clone()),
                None => {}
            }
        }
        if !matches!(self.lifecycle.as_ref(), Some(old) if old.ts() >= new.ts()) {
            self.lifecycle = Some(new.clone());
        }
        let key = |l: &Lifecycle| (l.purge_bound(), l.ts());
        let is_newer = |old: Option<&Lifecycle>| old.is_none_or(|old| key(new) > key(old));
        if matches!(new, Lifecycle::Purged(..)) {
            if is_newer(self.purge.as_deref()) {
                self.purge = Some(Box::new(new.clone()));
            }
        } else if is_newer(self.live.as_ref()) {
            self.live = Some(new.clone());
        }
    }

    /// The lifecycle in effect: the latest restore or move to the bin, unless a purge saw it (spec 06 §3.2).
    /// Deterministic over the set of operations, whatever their order.
    pub fn effective_lifecycle(&self) -> Option<&Lifecycle> {
        // Records from before `live` and `purge` existed only have `lifecycle`: one of the two.
        let legacy = self.lifecycle.as_ref();
        let purge = pick(self.purge.as_deref(), legacy.filter(|l| matches!(l, Lifecycle::Purged(..))), |l| (l.purge_bound(), l.ts()));
        match (self.live_lifecycle(), purge) {
            (Some(l), Some(p)) if p.purge_bound().is_some_and(|b| l.ts() <= b) => Some(p),
            (Some(l), _) => Some(l),
            (None, p) => p,
        }
    }
}

impl NodeRecord {
    fn live_lifecycle(&self) -> Option<&Lifecycle> {
        pick(self.live.as_ref(), self.lifecycle.as_ref().filter(|l| !matches!(l, Lifecycle::Purged(..))), |l| (None, l.ts()))
    }

    /// The timestamp of the latest restore or move to the bin: what a purge made now would delete.
    pub fn live_ts(&self) -> Option<Ts> {
        self.live_lifecycle().map(Lifecycle::ts)
    }

    /// What a purge made now has seen: the latest restore or move to the bin, and any purge already recorded, so
    /// that the new purge supersedes it (an item rescued by an edit after an older purge can be deleted again).
    pub fn purge_observation(&self) -> Option<Ts> {
        let legacy = self.lifecycle.as_ref().filter(|l| matches!(l, Lifecycle::Purged(..)));
        let bound = pick(self.purge.as_deref(), legacy, |l| (l.purge_bound(), l.ts())).and_then(Lifecycle::purge_bound);
        self.live_ts().max(bound)
    }
}

fn pick<'a>(a: Option<&'a Lifecycle>, b: Option<&'a Lifecycle>, key: fn(&Lifecycle) -> (Option<Ts>, Ts)) -> Option<&'a Lifecycle> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if key(y) > key(x) { y } else { x }),
        (x, y) => x.or(y),
    }
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct ChunkRef {
    #[n(0)]
    pub id: ChunkId,
    #[n(1)]
    pub len: u64,
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct ListRef {
    #[n(0)]
    pub id: ChunkId,
    #[n(1)]
    pub count: u32,
    #[n(2)]
    pub bytes: u64,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
#[cbor(flat)]
pub enum Content {
    #[n(0)]
    Inline(#[n(0)] Vec<ChunkRef>),
    #[n(1)]
    Lists(#[n(0)] Vec<ListRef>),
}

pub const INLINE_CHUNK_LIMIT: usize = 64;
pub const CHUNK_LIST_MAX: usize = 65_536;

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, Default)]
#[cbor(map)]
pub struct VersionRecord {
    #[n(1)]
    pub created: Option<Ts>,
    #[n(2)]
    pub size: u64,
    #[n(3)]
    pub mtime: i64,
    #[n(4)]
    pub content: Option<Content>,
    #[n(5)]
    pub based_on: Option<Id>,
    #[n(6)]
    pub removed: Option<Ts>,
    #[n(7)]
    pub acked: Option<Ts>,
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cbor(map)]
pub struct ChunkLocation {
    #[n(1)]
    pub blob_type: u8,
    #[n(2)]
    pub offset: u64,
    #[n(3)]
    pub ct_len: u32,
    #[n(4)]
    pub plain_len: u32,
    #[n(5)]
    pub removed: Option<Ts>,
    #[n(6)]
    pub blob_index: u32,
    /// False for a placeholder created by a removal that arrived before the location itself.
    #[n(7)]
    pub known: bool,
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cbor(map)]
pub struct PackRecord {
    #[n(1)]
    pub size: u64,
    #[n(2)]
    pub added: Option<Ts>,
    #[n(3)]
    pub condemned: Option<Ts>,
    #[n(4)]
    pub uncondemned: Option<Ts>,
    #[n(5)]
    pub forgotten: Option<Ts>,
    #[n(6)]
    pub suite: u16,
    #[n(7)]
    pub epoch: u32,
}

impl PackRecord {
    pub fn is_condemned(&self) -> bool {
        match (self.condemned, self.uncondemned) {
            (Some(c), Some(u)) => c > u,
            (Some(_), None) => true,
            _ => false,
        }
    }
    pub const fn is_live(&self) -> bool {
        self.added.is_some() && self.forgotten.is_none()
    }
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct NameReg {
    #[n(0)]
    pub name: String,
    #[n(1)]
    pub ts: Ts,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, Default)]
#[cbor(map)]
pub struct DeviceRecord {
    #[n(1)]
    pub name: Option<NameReg>,
    #[n(2)]
    pub first_seen: Option<Ts>,
    #[n(3)]
    pub last_seen: Option<Ts>,
    #[n(4)]
    pub last_generation: u64,
    #[n(5)]
    pub forgotten: Option<Ts>,
    /// Inclusive, disjoint ranges of complete transactions in this state. Never infer a missing sequence
    /// from a newer one: a sync provider can deliver transactions out of order.
    #[cbor(n(6), default)]
    pub included_sequences: Vec<(u64, u64)>,
}

impl DeviceRecord {
    pub(crate) fn record_commit(&mut self, seq: u64) {
        let ranges = &mut self.included_sequences;
        let i = ranges.partition_point(|&(_, end)| end.saturating_add(1) < seq);
        let Some(range) = ranges.get_mut(i).filter(|r| r.0 <= seq.saturating_add(1)) else {
            ranges.insert(i, (seq, seq));
            return;
        };
        range.0 = range.0.min(seq);
        range.1 = range.1.max(seq);
        let end = range.1;
        // The sequences come from other devices: no index is trusted, `i + 1` is at most `ranges.len()`.
        let next = i.saturating_add(1);
        if ranges.get(next).is_some_and(|r| r.0 <= end.saturating_add(1)) {
            let merged = ranges.remove(next).1;
            if let Some(range) = ranges.get_mut(i) {
                range.1 = merged;
            }
        }
    }

    /// Whether the change made at `hlc` with this number is in this state. The number alone doesn't prove it: a device whose
    /// disk was put back to an earlier state can use it again, for a change made after all those that are known here.
    pub(crate) fn includes_commit(&self, seq: u64, hlc: u64) -> bool {
        self.last_seen.is_some_and(|t| hlc <= t.hlc) && self.includes_sequence(seq)
    }

    pub(crate) fn includes_sequence(&self, seq: u64) -> bool {
        let i = self.included_sequences.partition_point(|&(_, end)| end < seq);
        self.included_sequences.get(i).is_some_and(|&(start, _)| start <= seq)
    }
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[cbor(flat)]
#[serde(untagged)]
pub enum SettingValue {
    #[n(0)]
    U64(#[n(0)] u64),
    #[n(1)]
    Bool(#[n(0)] bool),
    #[n(2)]
    Text(#[n(0)] String),
    #[n(3)]
    F64(#[n(0)] f64),
}

#[derive(Encode, Decode, Clone, Debug, PartialEq)]
#[cbor(array)]
pub struct SettingRecord {
    #[n(0)]
    pub value: SettingValue,
    #[n(1)]
    pub ts: Ts,
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(map)]
pub struct OrphanRecord {
    #[n(1)]
    pub object_type: u8,
    #[n(2)]
    pub first_seen: Ts,
    #[n(3)]
    pub cleared: Option<Ts>,
}
