//! Hex encoding for ciphertext and pad transcription.

use zeroize::Zeroizing;

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Uppercase hex. Wiped on drop (it may be key material).
pub fn encode(data: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(data.len() * 2));
    for &b in data {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Parse hex, ignoring whitespace. `None` on a bad digit or an odd count.
pub fn decode(hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
    let mut hi: Option<u8> = None;
    for c in hex.chars().filter(|c| !c.is_whitespace()) {
        let v = c.to_digit(16)? as u8;
        match hi.take() {
            None => hi = Some(v),
            Some(h) => out.push((h << 4) | v),
        }
    }
    if hi.is_some() {
        return None;
    }
    Some(out)
}

/// Group hex into blocks of 4 separated by spaces.
pub fn grouped(data: &[u8]) -> Zeroizing<String> {
    let h = encode(data);
    let mut s = Zeroizing::new(String::with_capacity(h.len() + h.len() / 4));
    for (i, c) in h.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push(' ');
        }
        s.push(c);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(&decode(&encode(&data)).unwrap()[..], &data[..]);
    }

    #[test]
    fn decode_accepts_lowercase_and_spaces() {
        assert_eq!(&decode("de AD\nbe ef").unwrap()[..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn decode_rejects_bad_input() {
        assert!(decode("abc").is_none());
        assert!(decode("0g").is_none());
    }

    #[test]
    fn grouping() {
        assert_eq!(grouped(&[0x12, 0x34, 0x56]).as_str(), "1234 56");
    }
}
