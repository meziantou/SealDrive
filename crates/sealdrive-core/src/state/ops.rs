//! Operations (spec 06 §4). Encoded as `[op_number, field0, field1, ...]`.

use minicbor::{Decode, Encode};

use super::records::{Attrs, Lifecycle, SettingValue, Ts, VersionRecord};
use crate::ids::{ChunkId, Id};

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(array)]
pub struct LocEntry {
    #[n(0)]
    pub chunk: ChunkId,
    #[n(1)]
    pub blob_type: u8,
    #[n(2)]
    pub offset: u64,
    #[n(3)]
    pub ct_len: u32,
    #[n(4)]
    pub plain_len: u32,
    #[n(5)]
    pub blob_index: u32,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq)]
#[cbor(flat)]
pub enum Op {
    #[n(1)]
    CreateNode {
        #[n(0)]
        node: Id,
        #[n(1)]
        kind: u8,
        #[n(2)]
        parent: Id,
        #[n(3)]
        name: String,
        #[n(4)]
        attrs: Attrs,
        #[n(5)]
        ts: Ts,
    },
    #[n(2)]
    SetPlacement {
        #[n(0)]
        node: Id,
        #[n(1)]
        parent: Id,
        #[n(2)]
        name: String,
        #[n(3)]
        ts: Ts,
    },
    #[n(3)]
    SetLifecycle {
        #[n(0)]
        node: Id,
        #[n(1)]
        lifecycle: Lifecycle,
    },
    #[n(4)]
    AddVersion {
        #[n(0)]
        node: Id,
        #[n(1)]
        version: Id,
        #[n(2)]
        record: VersionRecord,
        #[n(3)]
        make_current: bool,
        #[n(4)]
        ts: Ts,
    },
    #[n(5)]
    RemoveVersion {
        #[n(0)]
        node: Id,
        #[n(1)]
        version: Id,
        #[n(2)]
        ts: Ts,
    },
    #[n(6)]
    AckConflict {
        #[n(0)]
        node: Id,
        #[n(1)]
        version: Id,
        #[n(2)]
        ts: Ts,
    },
    #[n(7)]
    SetAttrs {
        #[n(0)]
        node: Id,
        #[n(1)]
        attrs: Attrs,
        #[n(2)]
        ts: Ts,
    },
    #[n(8)]
    AddPack {
        #[n(0)]
        pack: Id,
        #[n(1)]
        size: u64,
        #[n(2)]
        suite: u16,
        #[n(3)]
        epoch: u32,
        #[n(4)]
        ts: Ts,
    },
    #[n(9)]
    AddChunkLocations {
        #[n(0)]
        pack: Id,
        #[n(1)]
        entries: Vec<LocEntry>,
    },
    #[n(10)]
    RemoveChunkLocations {
        #[n(0)]
        pack: Id,
        #[n(1)]
        chunks: Vec<ChunkId>,
        #[n(2)]
        ts: Ts,
    },
    #[n(11)]
    CondemnPack {
        #[n(0)]
        pack: Id,
        #[n(1)]
        ts: Ts,
    },
    #[n(12)]
    UncondemnPack {
        #[n(0)]
        pack: Id,
        #[n(1)]
        ts: Ts,
    },
    #[n(13)]
    ForgetPack {
        #[n(0)]
        pack: Id,
        #[n(1)]
        ts: Ts,
    },
    #[n(14)]
    SetSetting {
        #[n(0)]
        key: String,
        #[n(1)]
        value: SettingValue,
        #[n(2)]
        ts: Ts,
    },
    #[n(15)]
    SetDevice {
        #[n(0)]
        device: Id,
        #[n(1)]
        name: String,
        #[n(2)]
        ts: Ts,
    },
    #[n(16)]
    ForgetDevice {
        #[n(0)]
        device: Id,
        #[n(1)]
        ts: Ts,
    },
    #[n(17)]
    RecordOrphan {
        #[n(0)]
        object: Id,
        #[n(1)]
        object_type: u8,
        #[n(2)]
        ts: Ts,
    },
    #[n(18)]
    ClearOrphan {
        #[n(0)]
        object: Id,
        #[n(1)]
        ts: Ts,
    },
}
