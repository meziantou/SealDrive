//! Log segments, checkpoints and index pages (spec 05 §6-8).

use minicbor::{Decode, Encode};

use crate::ids::Id;
use crate::state::Ts;
use crate::state::ops::Op;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_LOG_CBOR: usize = 4 * 1024 * 1024;

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(map)]
pub struct LogSegment {
    #[n(1)]
    pub schema: u32,
    #[n(2)]
    pub device: Id,
    #[n(3)]
    pub device_seq: u64,
    #[n(4)]
    pub txn_id: Id,
    #[n(5)]
    pub part_index: u32,
    #[n(6)]
    pub part_count: u32,
    #[n(7)]
    pub hlc: u64,
    #[n(8)]
    pub base_checkpoint: Option<Id>,
    #[n(9)]
    pub base_generation: u64,
    #[n(10)]
    pub ops: Vec<Op>,
    #[n(11)]
    pub device_name: Option<String>,
}

impl LogSegment {
    pub(crate) const fn ts(&self) -> Ts {
        Ts { hlc: self.hlc, device: self.device }
    }
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cbor(array)]
pub struct PageRef {
    #[n(0)]
    pub pack: Id,
    #[n(1)]
    pub offset: u64,
    #[n(2)]
    pub ct_len: u32,
    #[n(3)]
    pub blob_index: u32,
    #[n(4)]
    pub page_id: Id,
}

#[derive(Encode, Decode, Clone, Debug, Default, serde::Serialize)]
#[cbor(map)]
pub struct CheckpointStats {
    #[n(1)]
    pub nodes: u64,
    #[n(2)]
    pub files: u64,
    #[n(3)]
    pub logical_bytes: u64,
    #[n(4)]
    pub chunks: u64,
    #[n(5)]
    pub packs: u64,
    #[n(6)]
    pub stored_bytes: u64,
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(map)]
pub struct Checkpoint {
    #[n(1)]
    pub schema: u32,
    #[n(2)]
    pub generation: u64,
    #[n(3)]
    pub parent: Option<Id>,
    #[n(4)]
    pub device: Id,
    #[n(5)]
    pub hlc: u64,
    #[n(6)]
    pub root: PageRef,
    #[n(7)]
    pub included_logs: Vec<Id>,
    #[n(8)]
    pub stats: CheckpointStats,
    #[n(9)]
    pub copy_pack: Option<Id>,
    /// Logs this checkpoint's state holds that are gone from storage (deleted by cleanup), each with when the writer
    /// found it gone. Kept for the grace period: a device whose view of storage still lists such a log must not
    /// apply it again, even if it never saw the checkpoint that included it (spec 06 §6). Absent in older checkpoints.
    #[cbor(n(10), default)]
    pub retired_logs: Vec<RetiredLog>,
}

impl Checkpoint {
    /// The order between checkpoints: the highest one that can be loaded wins.
    pub const fn rank(&self) -> (u64, u64, Id) {
        (self.generation, self.hlc, self.device)
    }

    pub(crate) const fn ts(&self) -> Ts {
        Ts { hlc: self.hlc, device: self.device }
    }
}

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct RetiredLog {
    #[n(0)]
    pub log: Id,
    /// HLC of the checkpoint that first recorded the log as gone.
    #[n(1)]
    pub hlc: u64,
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(array)]
pub struct Kv {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub key: Vec<u8>,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub value: Vec<u8>,
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(array)]
pub struct Child {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub first_key: Vec<u8>,
    #[n(1)]
    pub page: PageRef,
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(map)]
pub struct IndexPage {
    #[n(1)]
    pub page_id: Id,
    #[n(2)]
    pub level: u8,
    #[n(3)]
    pub leaf: Option<Vec<Kv>>,
    #[n(4)]
    pub children: Option<Vec<Child>>,
}
