/// Padmé padding (Nikitin et al., PETS 2019), with a 4 KiB minimum.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "`l` is at least 4096, so `e` >= 12 > `s`; `l + mask` overflows only within 2^58 of `u64::MAX`, far above any object"
)]
pub fn padme(len: u64) -> u64 {
    let l = len.max(4096);
    let e = 63 - u64::from(l.leading_zeros()); // floor(log2(l))
    let s = (63 - u64::from(e.leading_zeros())) + 1; // floor(log2(e)) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    (l + mask) & !mask
}

#[cfg(test)]
mod tests {
    use super::padme;

    #[test]
    #[expect(clippy::cast_precision_loss, reason = "an approximate ratio")]
    fn padme_values() {
        assert_eq!(padme(0), 4096);
        assert_eq!(padme(4096), 4096);
        assert_eq!(padme(4097), 4352);
        for l in [5000u64, 100_000, 1 << 20, (1 << 25) + 1, 33_554_431, 1 << 40] {
            let p = padme(l);
            assert!(p >= l);
            assert!((p - l) as f64 / l as f64 <= 0.12, "{l} -> {p}");
            assert_eq!(padme(p), p, "idempotent");
        }
    }
}
