//! How hard a new password is to guess (spec 04 §4.1).
//!
//! The storage provider, or whoever can read the vault's files, can try
//! passwords for years without anyone noticing: only the password itself protects against that.

use serde::Serialize;

use crate::error::{Error, Result};

/// The fewest characters of a new password.
pub const MIN_LENGTH: usize = 12;
/// The characters that are looked at. More of them can only make a password better, and a very long one would take long.
const MAX_LENGTH: usize = 100;
/// Under this, in tenths of bits, a password that is long enough is still refused.
const MIN_BITS: u32 = 280;

/// Keys next to each other, and the alphabet. Read in both directions.
const ROWS: [&str; 8] = ["01234567890", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qsdfghjklm", "wxcvbn"];

/// What most guesses start with. Compared without case and with digits read as letters (`p4ssw0rd`).
const COMMON: [&str; 92] = [
    "password",
    "passwort",
    "passe",
    "motdepasse",
    "contrasena",
    "secret",
    "welcome",
    "bienvenue",
    "admin",
    "administrator",
    "root",
    "user",
    "login",
    "letmein",
    "changeme",
    "default",
    "guest",
    "master",
    "test",
    "testing",
    "hello",
    "bonjour",
    "salut",
    "iloveyou",
    "jetaime",
    "love",
    "amour",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "soccer",
    "hockey",
    "superman",
    "batman",
    "pokemon",
    "starwars",
    "trustno",
    "shadow",
    "sunshine",
    "soleil",
    "princess",
    "princesse",
    "freedom",
    "liberte",
    "whatever",
    "computer",
    "internet",
    "windows",
    "microsoft",
    "google",
    "apple",
    "facebook",
    "samsung",
    "summer",
    "winter",
    "spring",
    "autumn",
    "january",
    "february",
    "march",
    "april",
    "june",
    "july",
    "august",
    "september",
    "october",
    "november",
    "december",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
    "sealdrive",
    "vault",
    "backup",
    "family",
    "famille",
    "maison",
    "chocolate",
    "chocolat",
    "doudou",
    "loulou",
    "michael",
    "charlie",
    "nicolas",
    "thomas",
    "jordan",
    "qwerty",
];

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordStrength {
    /// Whether it can protect a vault.
    pub ok: bool,
    /// From 0 (refused) to 4 (strong).
    pub score: u8,
    /// What the user can do, unless it is strong.
    pub hint: Option<&'static str>,
}

/// Estimates a password. This is only an estimate: a password found in a leak, or made of personal facts, is weaker.
pub fn strength(password: &str) -> PasswordStrength {
    let result = |score, hint| PasswordStrength { ok: score > 0, score, hint };
    if password.chars().count() < MIN_LENGTH {
        return result(0, Some("Use at least 12 characters. Several random words are easy to remember."));
    }
    match bits(password) {
        0..MIN_BITS => result(0, Some("This is one of the first passwords that a program would try. Use several random words.")),
        MIN_BITS..400 => result(1, Some("Weak: add one or two random words.")),
        400..550 => result(2, Some("Fair: another random word would make it much stronger.")),
        550..700 => result(3, None),
        _ => result(4, None),
    }
}

/// Refuses a password that can't protect a vault.
pub fn check(password: &str) -> Result<()> {
    let s = strength(password);
    if s.ok { Ok(()) } else { Err(Error::InvalidArgument(format!("the password is too weak. {}", s.hint.unwrap_or_default()))) }
}

const fn plain(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | '!' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        c => c,
    }
}

/// The unpredictability of a password, in tenths of bits: the cheapest way to describe each part of it, from left to right.
fn bits(password: &str) -> u32 {
    // Erased when dropped, like the password. Lowercase can be longer, so the buffer must not grow: one character for one.
    let typed: zeroize::Zeroizing<Vec<char>> = zeroize::Zeroizing::new(password.chars().take(MAX_LENGTH).collect());
    let mut lower = zeroize::Zeroizing::new(Vec::with_capacity(typed.len()));
    lower.extend(typed.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)));
    let mut total = 0_u32;
    let mut at = 0;
    while let (Some(rest), Some(before)) = (lower.get(at..).filter(|r| !r.is_empty()), lower.get(..at)) {
        let (length, cost) = known_part(before, rest).unwrap_or_else(|| (1, character(typed.get(at).copied().unwrap_or_default(), before, rest)));
        total = total.saturating_add(cost);
        at = at.saturating_add(length);
    }
    total
}

/// The longest part that starts here and that needs fewer guesses than its characters: its length and cost.
fn known_part(before: &[char], rest: &[char]) -> Option<(usize, u32)> {
    let longest = |matches: &dyn Fn(&[char]) -> bool| (3..=rest.len()).rev().find(|n| rest.get(..*n).is_some_and(matches));
    let word = COMMON.iter().filter(|w| starts_with(rest, w)).map(|w| w.len()).max();
    let year = rest.get(..4).filter(|y| y.iter().all(char::is_ascii_digit) && matches!(y, ['1', '9', ..] | ['2', '0', ..])).map(|_| 4);
    let same = longest(&|part| part.windows(2).all(|p| matches!(p, [a, b] if a == b)));
    let row = longest(&|part| {
        let text: String = part.iter().collect();
        ROWS.iter().any(|row| row.contains(&text) || row.contains(&part.iter().rev().collect::<String>()))
    });
    // Typed before, also when the copy starts inside the repetition itself (`abcabcabc`).
    let again = (1..=before.len())
        .map(|back| {
            let earlier = before.iter().skip(before.len().saturating_sub(back)).chain(rest);
            rest.iter().zip(earlier).take_while(|(a, b)| a == b).count()
        })
        .max()
        .filter(|n| *n >= 3);
    let by_length = |n: usize| 60_u32.saturating_add(n.ilog2().saturating_mul(10));
    [word.map(|n| (n, 90)), year.map(|n| (n, 70)), same.map(|n| (n, by_length(n))), row.map(|n| (n, by_length(n))), again.map(|n| (n, by_length(n)))]
        .into_iter()
        .flatten()
        .max_by_key(|(n, _)| *n)
}

fn starts_with(text: &[char], word: &str) -> bool {
    text.len() >= word.len() && word.chars().zip(text).all(|(w, c)| w == *c || w == plain(*c))
}

/// One character. The letters of a word say much about each other, unlike those of a random password.
fn character(c: char, before: &[char], rest: &[char]) -> u32 {
    let is_letter = |c: &&char| c.is_alphabetic();
    let word = before.iter().rev().take_while(is_letter).count().saturating_add(rest.iter().take_while(is_letter).count()) >= 3;
    match c {
        _ if c.is_uppercase() && word && before.last().is_some_and(|b| b.is_alphabetic()) => 35,
        _ if c.is_alphabetic() && word => 25,
        _ if c.is_alphabetic() => 47,
        _ if c.is_numeric() => 33,
        ' ' => 10,
        _ => 50,
    }
}

#[cfg(test)]
mod tests {
    use super::{check, strength};

    #[test]
    fn obvious_passwords_are_refused_and_good_ones_accepted() {
        for p in [
            "",
            "short",
            "elevenchars",
            "xK9#mQ2$vL7",
            "aaaaaaaaaaaa",
            "123456789012",
            "abcdefghijkl",
            "qwertyuiop123",
            "password1234",
            "P@ssw0rd2024!",
            "motdepasse2024",
            "lkjhgfdsapoiuytrewq",
            "abcabcabcabcabc",
            "Summer2024!!",
            "sealdrive2025",
            "111111222222",
        ] {
            assert_eq!(strength(p).score, 0, "{p}");
            assert!(check(p).is_err() && strength(p).hint.is_some());
        }
        for (p, least) in
            [("correct horse battery staple", 3), ("x7Kp2!mQ9zLw", 2), ("hgbrtmxplwqz", 1), ("wander-tulip-93-quartz-foam", 3), ("éàüßñøåæœçêî", 1)]
        {
            assert!(strength(p).score >= least, "{p}: {:?}", strength(p));
            check(p).expect("a password that is hard to guess");
        }
        // More of the same doesn't help, another word does.
        assert!(!strength(&"ab1".repeat(40)).ok && !strength(&"a".repeat(1 << 20)).ok);
        assert!(strength("wander tulip quartz").score > strength("wander tulip").score);
    }
}
