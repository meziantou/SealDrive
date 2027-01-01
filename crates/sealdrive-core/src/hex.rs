//! Lowercase hexadecimal: object names, IDs and hashes.

/// The text is allocated at once: a buffer that grows would leave copies of a secret behind.
pub fn encode(bytes: impl AsRef<[u8]>) -> String {
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0xf] {
            out.extend(char::from_digit(u32::from(nibble), 16));
        }
    }
    out
}

/// Accepts both cases. `None` if a character is not a hexadecimal digit, or if their number is odd.
///
/// Allocated at once, like the result of [`encode`].
pub fn decode(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let (pairs, []) = text.as_ref().as_chunks::<2>() else {
        return None;
    };
    let mut out = Vec::with_capacity(pairs.len());
    for &[high, low] in pairs {
        out.push((digit(high)? << 4) | digit(low)?);
    }
    Some(out)
}

fn digit(c: u8) -> Option<u8> {
    char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_roundtrips() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(&bytes);
        for (pair, b) in text.as_bytes().chunks(2).zip(&bytes) {
            assert_eq!(pair, format!("{b:02x}").as_bytes());
        }
        assert_eq!(text.len(), 512);
        assert_eq!(decode(&text), Some(bytes.clone()));
        assert_eq!(decode(text.to_uppercase()), Some(bytes));
        assert_eq!((encode([]), decode("")), (String::new(), Some(vec![])));
    }

    #[test]
    fn invalid_text_is_refused() {
        for text in ["0", "abc", "0g", "g0", " 0", "+1", "0x", "é", "00 0"] {
            assert_eq!(decode(text), None, "{text:?}");
        }
    }
}
