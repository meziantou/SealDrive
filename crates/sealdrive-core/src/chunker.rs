//! `FastCDC` (normalized chunking, level 2) with a keyed gear table.

pub const MIN_SIZE: usize = 512 * 1024;
pub const AVG_SIZE: usize = 1024 * 1024;
pub const MAX_SIZE: usize = 8 * 1024 * 1024;

// The gear hash shifts left, so the high bits depend on the most bytes: masks use the top bits.
// For the 1 MiB average: 22 bits before the average size (stricter), 18 bits after (looser).
fn masks(avg: usize) -> (u64, u64) {
    // `avg.max(16)` has at most `usize::BITS - 5` leading zeros, so `bits` is from 4 to 63.
    let bits = u64::from(usize::BITS.saturating_sub(1).saturating_sub(avg.max(16).leading_zeros()));
    (!0u64 << 64u64.saturating_sub(bits.saturating_add(2)), !0u64 << 64u64.saturating_sub(bits.saturating_sub(2)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkParams {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Default for ChunkParams {
    fn default() -> Self {
        Self { min: MIN_SIZE, avg: AVG_SIZE, max: MAX_SIZE }
    }
}

/// Returns the length of the next chunk at the start of `data`. `eof` tells whether more data follows.
pub fn cut_point(data: &[u8], gear: &[u64; 256], p: ChunkParams) -> usize {
    let n = data.len().min(p.max);
    if n <= p.min {
        return n;
    }
    let (mask_s, mask_l) = masks(p.avg);
    let normal = p.avg.min(n);
    let mut h: u64 = 0;
    // `len` is the chunk length if it ends after `byte`: up to the average size the stricter mask applies.
    for (len, &byte) in (1..).zip(data.iter().take(n)).skip(p.min) {
        h = (h << 1).wrapping_add(gear.get(usize::from(byte)).copied().unwrap_or_default());
        let mask = if len <= normal { mask_s } else { mask_l };
        if h & mask == 0 {
            return len;
        }
    }
    n
}

/// Streaming chunker: push data, get complete chunks back.
pub struct Chunker {
    buf: Vec<u8>,
    params: ChunkParams,
}

impl Chunker {
    pub const fn new(params: ChunkParams) -> Self {
        Self { buf: Vec::new(), params }
    }

    pub fn push(&mut self, data: &[u8], gear: &[u64; 256]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.buf.len() >= self.params.max {
            let cut = cut_point(&self.buf, gear, self.params);
            out.push(self.buf.drain(..cut).collect());
        }
        out
    }

    pub fn finish(&mut self, gear: &[u64; 256]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while !self.buf.is_empty() {
            let cut = cut_point(&self.buf, gear, self.params);
            out.push(self.buf.drain(..cut).collect());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gear() -> [u64; 256] {
        let mut g = [0u64; 256];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for v in &mut g {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *v = x;
        }
        g
    }

    fn data(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    #[test]
    fn chunks_respect_bounds_and_are_stable() {
        let g = gear();
        let d = data(20 * 1024 * 1024, 42);
        let mut c = Chunker::new(ChunkParams::default());
        let mut chunks = Vec::new();
        for piece in d.chunks(300_001) {
            chunks.extend(c.push(piece, &g));
        }
        chunks.extend(c.finish(&g));
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), d.len());
        for c in &chunks[..chunks.len() - 1] {
            assert!(c.len() >= MIN_SIZE && c.len() <= MAX_SIZE);
        }
        // Inserting bytes at the start only changes the first chunks (content-defined boundaries).
        let mut d2 = vec![1, 2, 3];
        d2.extend_from_slice(&d);
        let mut c2 = Chunker::new(ChunkParams::default());
        let mut chunks2 = c2.push(&d2, &g);
        chunks2.extend(c2.finish(&g));
        let common = chunks.iter().filter(|c| chunks2.contains(c)).count();
        assert!(common >= chunks.len() - 2, "{common} of {}", chunks.len());
    }
}
