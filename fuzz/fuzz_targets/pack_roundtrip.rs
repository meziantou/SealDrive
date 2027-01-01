//! Packs: what is written reads back identically, and changing any single byte is detected.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sealdrive_core::Id;
use sealdrive_core::format::pack::{PackBuilder, parse_pack};

#[derive(Arbitrary, Debug)]
struct Blob {
    blob_type: u8,
    payload: Vec<u8>,
    level: Option<u8>,
}

#[derive(Arbitrary, Debug)]
struct Input {
    blobs: Vec<Blob>,
    flip_at: usize,
    flip_mask: u8,
}

fuzz_target!(|input: Input| {
    if input.blobs.is_empty() || input.blobs.len() > 64 {
        return;
    }
    let keys = sealdrive_fuzz::keys();
    let mut b = PackBuilder::new(&keys);
    for (i, blob) in input.blobs.iter().enumerate() {
        b.add_blob(blob.blob_type % 4 + 1, &(i as u64).to_le_bytes(), &blob.payload, blob.level);
    }
    let (id, mut bytes) = b.finish(1_780_000_000_000, Id([2; 16]));
    let (_, dir, blobs) = parse_pack(&keys, &id, &bytes).expect("a fresh pack parses");
    assert_eq!(dir.entries.len(), input.blobs.len());
    for (got, want) in blobs.iter().zip(&input.blobs) {
        assert_eq!(got.0, want.blob_type % 4 + 1);
        assert_eq!(got.1, want.payload);
    }
    if input.flip_mask != 0 {
        let at = input.flip_at % bytes.len();
        bytes[at] ^= input.flip_mask;
        assert!(parse_pack(&keys, &id, &bytes).is_err(), "a change at byte {at} of {} was not detected", bytes.len());
    }
});
