//! Decoders that run after authentication. Their input comes from a device holding the vault keys, which may be
//! buggy, outdated or compromised: they must fail cleanly, never panic or allocate without bound.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sealdrive_core::format::objects::{Checkpoint, IndexPage, LogSegment};
use sealdrive_core::format::pack::{PackDirectory, decode_blob};
use sealdrive_core::state::{ChunkRef, State};

fuzz_target!(|data: &[u8]| {
    let _ = decode_blob(data, None);
    let _ = decode_blob(data, Some(4096));
    let _ = minicbor::decode::<LogSegment>(data);
    let _ = minicbor::decode::<Checkpoint>(data);
    let _ = minicbor::decode::<IndexPage>(data);
    let _ = minicbor::decode::<PackDirectory>(data);
    let _ = minicbor::decode::<Vec<ChunkRef>>(data);
    // Index page records: key and value split at the first byte's position.
    if let Some((&at, rest)) = data.split_first() {
        let (k, v) = rest.split_at((at as usize).min(rest.len()));
        let _ = State::default().insert_kv(k, v);
    }
});
