use std::sync::Arc;

use crate::MaybeSend;

/// Wall clock in Unix milliseconds. Abstracted so tests can simulate time.
pub trait Clock: MaybeSend {
    fn now_ms(&self) -> u64;

    /// Elapsed time within this process, independent of wall clock corrections.
    #[cfg(not(target_arch = "wasm32"))]
    fn monotonic_ms(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        u64::try_from(START.get_or_init(std::time::Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[cfg(target_arch = "wasm32")]
    fn monotonic_ms(&self) -> u64;
}

#[cfg(not(target_arch = "wasm32"))]
pub struct SystemClock;

#[cfg(not(target_arch = "wasm32"))]
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// A manually driven clock for tests and simulations.
#[derive(Default)]
pub struct ManualClock(parking_lot::Mutex<(u64, u64)>);

impl ManualClock {
    pub fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(parking_lot::Mutex::new((start_ms, 0))))
    }
    pub fn advance(&self, ms: u64) {
        let mut time = self.0.lock();
        time.0 = time.0.saturating_add(ms);
        time.1 = time.1.saturating_add(ms);
    }
    pub fn set(&self, ms: u64) {
        self.0.lock().0 = ms;
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.lock().0
    }
    fn monotonic_ms(&self) -> u64 {
        self.0.lock().1
    }
}

pub const DAY_MS: u64 = 24 * 3600 * 1000;

/// Hybrid logical clock value: 48 bits of milliseconds and a 16-bit counter.
pub const fn hlc_from_ms(ms: u64) -> u64 {
    ms << 16
}

pub const fn hlc_ms(hlc: u64) -> u64 {
    hlc >> 16
}

/// Formats Unix milliseconds as YYYY-MM-DD (UTC).
pub fn format_date(ms: u64) -> String {
    let (y, m, d) = civil_date(i64::try_from(ms / DAY_MS).unwrap_or(i64::MAX));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Formats Unix milliseconds, which can be before 1970, as YYYY-MM-DD HH:MM:SS (UTC). `None` outside the years 0 to 9999.
pub fn format_date_time(ms: i64) -> Option<String> {
    let seconds = ms.div_euclid(1000);
    let (y, m, d) = civil_date(seconds.div_euclid(24 * 3600));
    let time = seconds.rem_euclid(24 * 3600);
    (0..=9999).contains(&y).then(|| format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", time / 3600, time / 60 % 60, time % 60))
}

/// Year, month and day of a number of days since 1970-01-01.
#[expect(clippy::arithmetic_side_effects, reason = "i64 milliseconds and u64 milliseconds are fewer than 2^38 days: every step stays far within i64")]
const fn civil_date(days: i64) -> (i64, i64, i64) {
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    #[test]
    fn date() {
        assert_eq!(super::format_date(0), "1970-01-01");
        assert_eq!(super::format_date(1_765_830_000_000), "2025-12-15");
    }

    #[test]
    fn date_time() {
        for (ms, text) in [
            (0, "1970-01-01 00:00:00"),
            (-1, "1969-12-31 23:59:59"),
            (981_173_106_999, "2001-02-03 04:05:06"),
            (951_868_799_000, "2000-02-29 23:59:59"),
            (-2_203_891_200_000, "1900-03-01 00:00:00"),
            (-62_167_219_200_000, "0000-01-01 00:00:00"),
            (253_402_300_799_999, "9999-12-31 23:59:59"),
        ] {
            assert_eq!(super::format_date_time(ms).as_deref(), Some(text), "{ms}");
        }
        for ms in [i64::MIN, -62_167_219_200_001, 253_402_300_800_000, i64::MAX] {
            assert_eq!(super::format_date_time(ms), None, "{ms}");
        }
    }
}
