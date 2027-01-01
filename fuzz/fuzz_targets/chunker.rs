//! Content-defined chunking: chunks rebuild the input, respect the size bounds, and do not depend on how the
//! input was split into `push` calls (the web app and the CLI feed different buffer sizes).
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sealdrive_core::chunker::{ChunkParams, Chunker};

#[derive(Arbitrary, Debug)]
struct Input {
    data: Vec<u8>,
    splits: Vec<u16>,
    gear_seed: u64,
}

fn chunks(params: ChunkParams, gear: &[u64; 256], parts: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut c = Chunker::new(params);
    let mut out = Vec::new();
    for p in parts {
        out.extend(c.push(p, gear));
    }
    out.extend(c.finish(gear));
    out
}

fuzz_target!(|input: Input| {
    let params = ChunkParams { min: 64, avg: 256, max: 1024 };
    let mut gear = [0u64; 256];
    let mut x = input.gear_seed | 1;
    for g in gear.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *g = x;
    }
    let whole = chunks(params, &gear, &[&input.data]);
    assert_eq!(whole.concat(), input.data);
    for (i, c) in whole.iter().enumerate() {
        assert!(!c.is_empty() && c.len() <= params.max, "chunk {i} has {} bytes", c.len());
        if i + 1 < whole.len() {
            assert!(c.len() >= params.min, "chunk {i} has {} bytes", c.len());
        }
    }
    let mut parts = Vec::new();
    let mut rest: &[u8] = &input.data;
    for s in &input.splits {
        let (a, b) = rest.split_at((*s as usize).min(rest.len()));
        parts.push(a);
        rest = b;
    }
    parts.push(rest);
    assert_eq!(chunks(params, &gear, &parts), whole);
});
