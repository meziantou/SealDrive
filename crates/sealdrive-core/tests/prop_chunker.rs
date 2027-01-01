//! Property tests for the content-defined chunker (`src/chunker.rs`): proptest generates the chunking
//! parameters, the keyed gear table, the data and the way the data is streamed in, and shrinks any failure to
//! a minimal case. `PROPTEST_CASES` overrides the number of cases.

#![expect(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "test code: offsets within the generated data")]

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use sealdrive_core::chunker::{ChunkParams, Chunker, cut_point};

/// `default_cases` unless `PROPTEST_CASES` is set. Failing cases are saved next to this file
/// (`<file>.proptest-regressions`, to commit) and replayed first on the next runs.
fn config(default_cases: u32) -> ProptestConfig {
    let mut c = ProptestConfig { failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))), ..ProptestConfig::default() };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        c.cases = default_cases;
    }
    c
}

/// A gear table derived from a seed (in a vault it is derived from the vault key).
fn gear(seed: u64) -> [u64; 256] {
    let mut g = [0u64; 256];
    let mut x = seed | 1;
    for v in &mut g {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *v = x;
    }
    g
}

/// Small sizes so that a few kilobytes cross many boundaries. `min <= max` and `max >= 1`, like every real
/// configuration; `avg` may fall anywhere, even outside `min..=max`.
fn params() -> impl Strategy<Value = ChunkParams> {
    (0usize..=512, 1usize..=2048, 1usize..=4096).prop_map(|(min, avg, extra)| ChunkParams { min, avg, max: min.max(1) + extra - 1 })
}

/// Random bytes, plus low-entropy inputs (runs of one byte, a short repeated pattern) that never hit a
/// content-defined boundary, so every cut is forced by the maximum size.
fn content() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => vec(any::<u8>(), 0..24_000),
        1 => (any::<u8>(), 0usize..24_000).prop_map(|(b, n)| vec![b; n]),
        1 => (vec(any::<u8>(), 1..8), 0usize..24_000).prop_map(|(p, n)| p.iter().copied().cycle().take(n).collect()),
    ]
}

/// How the data is fed to the streaming chunker: byte by byte (the buffer then reaches exactly the maximum
/// chunk size, an edge case random sizes rarely hit), or in pieces of random sizes.
fn piece_sizes() -> impl Strategy<Value = Vec<usize>> {
    prop_oneof![
        1 => Just(vec![1]),
        3 => vec(1usize..6_000, 1..8),
    ]
}

/// The reference: repeatedly cut the rest of the whole input.
fn one_shot(data: &[u8], g: &[u64; 256], p: ChunkParams) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let n = cut_point(rest, g, p);
        assert!(n > 0, "cut_point returned 0 for {} bytes", rest.len());
        out.push(rest[..n].to_vec());
        rest = &rest[n..];
    }
    out
}

/// The streaming chunker, fed in pieces of the given sizes (cycled).
fn streamed(data: &[u8], pieces: &[usize], g: &[u64; 256], p: ChunkParams) -> Vec<Vec<u8>> {
    let mut c = Chunker::new(p);
    let mut out = Vec::new();
    let mut rest = data;
    for size in pieces.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (piece, tail) = rest.split_at((*size).min(rest.len()));
        out.extend(c.push(piece, g));
        rest = tail;
    }
    out.extend(c.finish(g));
    out
}

proptest! {
    #![proptest_config(config(256))]

    /// The chunks rebuild the input exactly, and their sizes respect the bounds: never empty, never above the
    /// maximum, and below the minimum only for the last chunk.
    #[test]
    fn chunks_rebuild_the_input_within_bounds(p in params(), seed in any::<u64>(), data in content()) {
        let g = gear(seed);
        let chunks = one_shot(&data, &g, p);
        prop_assert_eq!(chunks.concat(), data);
        for (i, c) in chunks.iter().enumerate() {
            prop_assert!(!c.is_empty());
            prop_assert!(c.len() <= p.max, "chunk {} is {} bytes, max {}", i, c.len(), p.max);
            if i + 1 < chunks.len() {
                prop_assert!(c.len() >= p.min, "chunk {} is {} bytes, min {}", i, c.len(), p.min);
            }
        }
    }

    /// Boundaries depend only on the content: streaming the data in pieces of any size gives the same chunks
    /// as cutting the whole input (so an upload's chunks do not depend on the network or disk read sizes).
    #[test]
    fn streaming_does_not_change_the_chunks(
        p in params(),
        seed in any::<u64>(),
        data in content(),
        pieces in piece_sizes(),
    ) {
        let g = gear(seed);
        prop_assert_eq!(streamed(&data, &pieces, &g, p), one_shot(&data, &g, p));
    }

    /// Appending data never changes the earlier chunks: every chunk but the last of `a` is also a chunk of
    /// `a + b`, at the same place (so appending to a file re-uploads only its end).
    #[test]
    fn appending_keeps_the_earlier_chunks(p in params(), seed in any::<u64>(), a in content(), b in vec(any::<u8>(), 1..8_000)) {
        let g = gear(seed);
        let before = one_shot(&a, &g, p);
        let mut ab = a;
        ab.extend_from_slice(&b);
        let after = one_shot(&ab, &g, p);
        let kept = before.len().saturating_sub(1);
        prop_assert!(after.len() >= kept);
        prop_assert_eq!(&after[..kept], &before[..kept]);
    }

    /// The same content cut with the same key always gives the same chunks: deduplication relies on it.
    #[test]
    fn chunking_is_deterministic(p in params(), seed in any::<u64>(), data in content()) {
        let g = gear(seed);
        prop_assert_eq!(one_shot(&data, &g, p), one_shot(&data, &gear(seed), p));
    }
}
