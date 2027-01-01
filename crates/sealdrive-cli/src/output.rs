//! What the commands print: text for people, or one JSON document on stdout and one JSON object per line on stderr.

use std::io::{ErrorKind, Write};

use anyhow::{Context, Result};
use clap::ValueEnum;
use sealdrive_core::clock::format_date_time;
use sealdrive_core::view::{FLAG_CYCLE, FLAG_NAME_CONFLICT, FLAG_RECOVERED, FLAG_RESURRECTED, FLAG_VERSION_CONFLICT};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub(crate) enum Format {
    #[default]
    Human,
    Json,
}

impl Format {
    /// Prints the result of a command. `text` must already be safe to print (see `printable`).
    #[expect(clippy::needless_pass_by_value, reason = "callers build the value inline with `json!`")]
    pub(crate) fn print(self, value: Value, text: impl FnOnce() -> String) -> Result<()> {
        let mut line = match self {
            Self::Json => value.to_string(),
            Self::Human => text(),
        };
        if line.is_empty() {
            return Ok(());
        }
        line.push('\n');
        write_stdout(line.as_bytes())
    }

    pub(crate) fn warn(self, message: &str) {
        match self {
            Self::Json => write_stderr(&json!({ "warning": message }).to_string()),
            Self::Human => write_stderr(&format!("warning: {}", printable(message))),
        }
    }

    /// Only for people: scripts get the result.
    pub(crate) fn progress(self, message: &str) {
        if self == Self::Human {
            write_stderr(message);
        }
    }

    pub(crate) fn error(self, message: &str, code: &str) {
        self.error_with(message, code, false);
    }

    /// `outcome_unknown`: the change failed after it was journaled, and may still be applied at the next sync.
    pub(crate) fn error_with(self, message: &str, code: &str, outcome_unknown: bool) {
        match self {
            Self::Json if outcome_unknown => write_stderr(&json!({ "error": message, "code": code, "outcome_unknown": true }).to_string()),
            Self::Json => write_stderr(&json!({ "error": message, "code": code }).to_string()),
            Self::Human => write_stderr(&format!("error: {}", printable(message))),
        }
    }
}

/// A reader that stops early, like `head`, is not an error.
pub(crate) fn write_stdout(data: &[u8]) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(data).and_then(|()| stdout.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        r => r.context("writing the output"),
    }
}

fn write_stderr(line: &str) {
    // Nowhere left to report a failure.
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// Escapes the characters that would let a name chosen by another client add lines, drive the terminal or change the
/// order in which the text is shown.
pub(crate) fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// "1.2 KiB", rounded to the nearest tenth.
#[expect(clippy::arithmetic_side_effects, reason = "a u64 times 20 is far below the limit of u128, and the divisor is never zero")]
pub(crate) fn human_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut unit = 1024u128;
    let mut tenths = 0;
    let mut name = "";
    for n in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        name = n;
        tenths = (u128::from(bytes) * 20 + unit) / (unit * 2);
        // "1024.0 KiB" is 1.0 MiB.
        if tenths < 10_240 {
            break;
        }
        unit *= 1024;
    }
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

/// UTC to the minute, for tables: their header says that it is UTC. Other clients can store any number: "-" if it is not a date.
pub(crate) fn short_time(ms: i64) -> String {
    format_date_time(ms).map_or_else(|| "-".into(), |t| t.get(..16).unwrap_or(&t).to_owned())
}

/// UTC to the second.
pub(crate) fn full_time(ms: i64) -> String {
    format_date_time(ms).map_or_else(|| "-".into(), |t| format!("{t} UTC"))
}

pub(crate) fn flag_names(flags: u32) -> Vec<&'static str> {
    [
        (FLAG_RECOVERED, "recovered"),
        (FLAG_CYCLE, "cycle"),
        (FLAG_NAME_CONFLICT, "name_conflict"),
        (FLAG_VERSION_CONFLICT, "version_conflict"),
        (FLAG_RESURRECTED, "resurrected"),
    ]
    .into_iter()
    .filter(|(flag, _)| flags & flag != 0)
    .map(|(_, name)| name)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{flag_names, human_size, printable, short_time};

    #[test]
    fn sizes_are_rounded_and_never_reach_1024_of_a_unit() {
        let sizes =
            [(0, "0 B"), (1023, "1023 B"), (1024, "1.0 KiB"), (1536, "1.5 KiB"), (1024 * 1024 - 1, "1.0 MiB"), (3_500_000, "3.3 MiB"), (u64::MAX, "16.0 EiB")];
        for (bytes, text) in sizes {
            assert_eq!(human_size(bytes), text, "{bytes}");
        }
    }

    #[test]
    fn names_cannot_control_the_terminal() {
        assert_eq!(printable("unicode é 文件.txt"), "unicode é 文件.txt");
        assert_eq!(printable("a\nb\u{1b}[2Jc\u{202e}d"), "a\\nb\\u{1b}[2Jc\\u{202e}d");
    }

    #[test]
    fn a_date_out_of_range_is_not_an_error() {
        assert_eq!(short_time(i64::MAX), "-");
        assert_eq!(short_time(i64::MIN), "-");
    }

    #[test]
    fn flags_have_names() {
        assert_eq!(flag_names(0), [""; 0]);
        assert_eq!(flag_names(4 | 8), ["name_conflict", "version_conflict"]);
    }
}
