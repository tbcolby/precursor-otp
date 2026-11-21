//! One-time pads with persistent use tracking.
//!
//! # Model
//!
//! Two people share one pad. The person who generated it sends from the
//! start of the pad upward ([`Role::Forward`]); the correspondent imports the
//! same bytes as [`Role::Reverse`] and sends from the end downward. Every
//! message carries the offset of the pad bytes it used, so the receiver knows
//! which bytes to XOR with.
//!
//! Every byte range that has been used, for sending or for a received
//! message, is recorded as a [`Span`]. Encryption only ever takes bytes that
//! are in no span and lie beyond everything this side has already sent, so a
//! pad byte is never used to encrypt twice on this device, and never to
//! encrypt something after it was used by the other side. The spans are
//! persisted *before* a result is shown (the app crate's job; see `ui`).
//!
//! One-time pads give secrecy, not integrity: ciphertext can be altered
//! bit-for-bit without detection, and its length equals the message length.

use core::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::entropy::{fill, Entropy, EntropyError};
use crate::hex;

pub const PAD_VERSION: u32 = 1;
pub const MIN_PAD: usize = 16;
pub const MAX_PAD: usize = 512;
pub const PAD_STEP: usize = 16;
pub const MAX_NAME: usize = 20;
pub const KEY_PREFIX: &str = "p.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    /// Sends from offset 0 upward (the side that generated the pad).
    Forward,
    /// Sends from the end downward (the side that imported it).
    Reverse,
}

impl Role {
    pub fn other(self) -> Role {
        match self {
            Role::Forward => Role::Reverse,
            Role::Reverse => Role::Forward,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Role::Forward => "Forward (sends from start)",
            Role::Reverse => "Reverse (sends from end)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Use {
    Sent,
    Received,
}

/// A used byte range `start..start + len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub len: usize,
    pub used: Use,
}

impl Span {
    pub fn end(&self) -> usize { self.start + self.len }

    fn overlaps(&self, start: usize, len: usize) -> bool { start < self.end() && self.start < start + len }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PadError {
    /// No free range of the requested size in this side's direction.
    Exhausted,
    Empty,
    /// Offset/length outside the pad.
    OutOfRange,
    BadHex,
    BadLength,
    Unparsable,
    NewerVersion(u32),
    Entropy,
}

impl From<EntropyError> for PadError {
    fn from(_: EntropyError) -> Self { PadError::Entropy }
}

impl fmt::Display for PadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            PadError::Exhausted => "not enough unused pad left",
            PadError::Empty => "nothing entered",
            PadError::OutOfRange => "offset/length outside this pad",
            PadError::BadHex => "ciphertext is not valid hex",
            PadError::BadLength => "pad must be 16-512 bytes",
            PadError::Unparsable => "stored pad is corrupt",
            PadError::NewerVersion(_) => "stored pad is from a newer version",
            PadError::Entropy => "TRNG error: nothing was generated",
        };
        f.write_str(s)
    }
}

/// What a decryption found out about the bytes it used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptNote {
    /// Fresh bytes, now recorded as received.
    Fresh,
    /// The same message was decrypted before.
    AlreadyRead,
    /// Some of these bytes were already used by a *different* received message.
    OverlapsReceived,
    /// Some of these bytes were used by this device to send. The pad has been
    /// used twice; both messages are exposed to anyone holding both ciphertexts.
    ReusedOwnBytes,
}

pub struct Ciphertext {
    pub offset: usize,
    pub bytes: Vec<u8>,
}

pub struct Pad {
    pub name: String,
    pub role: Role,
    key: Zeroizing<Vec<u8>>,
    spans: Vec<Span>,
}

impl fmt::Debug for Pad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pad")
            .field("name", &self.name)
            .field("role", &self.role)
            .field("key", &format_args!("<{} bytes redacted>", self.key.len()))
            .field("spans", &self.spans)
            .finish()
    }
}

#[derive(Serialize)]
struct StoredOut<'a> {
    version: u32,
    name: &'a str,
    role: Role,
    key_hex: &'a str,
    spans: &'a [Span],
}

#[derive(Deserialize)]
struct StoredIn {
    name: String,
    role: Role,
    key_hex: String,
    spans: Vec<Span>,
}

impl Drop for StoredIn {
    fn drop(&mut self) { self.key_hex.zeroize(); }
}

impl Pad {
    /// A new pad of `len` bytes (multiple of 16, 16..=512) straight from the
    /// entropy source. A failed draw creates nothing.
    pub fn generate<E: Entropy + ?Sized>(e: &mut E, name: &str, len: usize) -> Result<Pad, PadError> {
        if !(MIN_PAD..=MAX_PAD).contains(&len) {
            return Err(PadError::BadLength);
        }
        let mut key = Zeroizing::new(vec![0u8; len]);
        fill(e, &mut key)?;
        Ok(Pad { name: name.to_string(), role: Role::Forward, key, spans: Vec::new() })
    }

    /// A pad typed in from a correspondent's copy.
    pub fn import(name: &str, role: Role, key_hex: &str) -> Result<Pad, PadError> {
        let key = hex::decode(key_hex).ok_or(PadError::BadHex)?;
        if !(MIN_PAD..=MAX_PAD).contains(&key.len()) {
            return Err(PadError::BadLength);
        }
        Ok(Pad { name: name.to_string(), role, key, spans: Vec::new() })
    }

    pub fn len(&self) -> usize { self.key.len() }

    pub fn is_empty(&self) -> bool { self.key.is_empty() }

    pub fn key(&self) -> &[u8] { &self.key }

    pub fn spans(&self) -> &[Span] { &self.spans }

    fn is_free(&self, start: usize, len: usize) -> bool { !self.spans.iter().any(|s| s.overlaps(start, len)) }

    /// Where the next `n`-byte message would go, if anywhere.
    pub fn next_send(&self, n: usize) -> Option<usize> {
        if n == 0 || n > self.len() {
            return None;
        }
        let sent = || self.spans.iter().filter(|s| s.used == Use::Sent);
        match self.role {
            Role::Forward => {
                let mut s = sent().map(Span::end).max().unwrap_or(0);
                while s + n <= self.len() {
                    match self.spans.iter().filter(|sp| sp.overlaps(s, n)).map(Span::end).max() {
                        None => return Some(s),
                        Some(e) => s = e,
                    }
                }
                None
            }
            Role::Reverse => {
                let mut e = sent().map(|s| s.start).min().unwrap_or(self.len());
                while e >= n {
                    match self.spans.iter().filter(|sp| sp.overlaps(e - n, n)).map(|sp| sp.start).min() {
                        None => return Some(e - n),
                        Some(st) => e = st,
                    }
                }
                None
            }
        }
    }

    /// Longest message that can be sent now.
    pub fn max_message(&self) -> usize {
        // next_send is monotone in n, so binary search.
        let (mut lo, mut hi) = (0usize, self.len());
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            if self.next_send(mid).is_some() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }

    /// Bytes not covered by any span.
    pub fn unused_bytes(&self) -> usize { (0..self.len()).filter(|&i| self.is_free(i, 1)).count() }

    pub fn status(&self) -> &'static str {
        if self.spans.is_empty() {
            "FRESH"
        } else if self.max_message() == 0 {
            "SPENT"
        } else {
            "IN USE"
        }
    }

    fn record(&mut self, start: usize, len: usize, used: Use) {
        self.spans.push(Span { start, len, used });
        self.spans.sort_by_key(|s| (s.start, s.len));
        let mut merged: Vec<Span> = Vec::with_capacity(self.spans.len());
        for s in self.spans.drain(..) {
            match merged.last_mut() {
                Some(m) if m.used == s.used && m.used == Use::Sent && s.start <= m.end() => {
                    let end = m.end().max(s.end());
                    m.len = end - m.start;
                }
                _ => merged.push(s),
            }
        }
        self.spans = merged;
    }

    /// Encrypt with fresh pad bytes and record them as sent. The caller must
    /// persist the pad before revealing the ciphertext.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Ciphertext, PadError> {
        if plaintext.is_empty() {
            return Err(PadError::Empty);
        }
        let offset = self.next_send(plaintext.len()).ok_or(PadError::Exhausted)?;
        let bytes = xor(plaintext, &self.key[offset..offset + plaintext.len()]);
        self.record(offset, plaintext.len(), Use::Sent);
        Ok(Ciphertext { offset, bytes })
    }

    /// Decrypt a received message and record the bytes as received. The
    /// plaintext is returned even when the note is a warning: reading a
    /// message does not create new exposure, and the user needs to know.
    pub fn decrypt(&mut self, offset: usize, ct: &[u8]) -> Result<(Zeroizing<Vec<u8>>, DecryptNote), PadError> {
        if ct.is_empty() {
            return Err(PadError::Empty);
        }
        let end = offset.checked_add(ct.len()).ok_or(PadError::OutOfRange)?;
        if end > self.len() {
            return Err(PadError::OutOfRange);
        }
        let hits: Vec<Span> = self.spans.iter().copied().filter(|s| s.overlaps(offset, ct.len())).collect();
        let note = if hits.iter().any(|s| s.used == Use::Sent) {
            DecryptNote::ReusedOwnBytes
        } else if hits.iter().any(|s| s.start == offset && s.len == ct.len()) {
            DecryptNote::AlreadyRead
        } else if !hits.is_empty() {
            DecryptNote::OverlapsReceived
        } else {
            DecryptNote::Fresh
        };
        let plain = Zeroizing::new(xor(ct, &self.key[offset..end]));
        if note != DecryptNote::AlreadyRead {
            self.record(offset, ct.len(), Use::Received);
        }
        Ok((plain, note))
    }

    /// Serialize for storage. The returned buffer is wiped on drop.
    pub fn to_json(&self) -> Zeroizing<Vec<u8>> {
        let key_hex = hex::encode(&self.key);
        let out = StoredOut { version: PAD_VERSION, name: &self.name, role: self.role, key_hex: &key_hex, spans: &self.spans };
        Zeroizing::new(serde_json::to_vec(&out).expect("pad serializes"))
    }

    /// Parse stored bytes, validating spans against the key length.
    pub fn from_json(bytes: &[u8]) -> Result<Pad, PadError> {
        #[derive(Deserialize)]
        struct V {
            version: u32,
        }
        let v: V = serde_json::from_slice(bytes).map_err(|_| PadError::Unparsable)?;
        if v.version > PAD_VERSION {
            return Err(PadError::NewerVersion(v.version));
        }
        let s: StoredIn = serde_json::from_slice(bytes).map_err(|_| PadError::Unparsable)?;
        let key = hex::decode(&s.key_hex).ok_or(PadError::Unparsable)?;
        if key.is_empty() || s.spans.iter().any(|sp| sp.len == 0 || sp.end() > key.len()) {
            return Err(PadError::Unparsable);
        }
        Ok(Pad { name: s.name.clone(), role: s.role, key, spans: s.spans.clone() })
    }
}

/// XOR `a` with the first `a.len()` bytes of `b`.
pub fn xor(a: &[u8], b: &[u8]) -> Vec<u8> { a.iter().zip(b).map(|(x, y)| x ^ y).collect() }

/// True for PDDB key names this app wrote.
pub fn is_pad_key(name: &str) -> bool {
    name.len() == KEY_PREFIX.len() + 16
        && name.starts_with(KEY_PREFIX)
        && name[KEY_PREFIX.len()..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// A fresh random key name (random, so it can't collide with a pad in a locked basis).
pub fn new_key<E: Entropy + ?Sized>(e: &mut E) -> Result<String, EntropyError> {
    let hi = e.try_u32()?;
    let lo = e.try_u32()?;
    Ok(format!("{KEY_PREFIX}{hi:08x}{lo:08x}"))
}

/// Decrypted bytes for display: printable ASCII as-is, anything else as `?`.
/// The second value says whether any substitution happened.
pub fn printable(bytes: &[u8]) -> (Zeroizing<String>, bool) {
    let mut s = Zeroizing::new(String::with_capacity(bytes.len()));
    let mut replaced = false;
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        } else {
            s.push('?');
            replaced = true;
        }
    }
    (s, replaced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::testing::*;

    fn pad(role: Role, len: usize) -> Pad {
        let key: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        Pad::import("t", role, &hex::encode(&key)).unwrap()
    }

    #[test]
    fn xor_known_vector() {
        // "HELLO" with key 0x58 0x4D 0x43 0x4B 0x4C -> 10 08 0F 07 03
        let mut pad = Pad::import("v", Role::Forward, "584D434B4C0000000000000000000000").unwrap();
        let ct = pad.encrypt(b"HELLO").unwrap();
        assert_eq!(ct.offset, 0);
        assert_eq!(hex::encode(&ct.bytes).as_str(), "10080F0703");
    }

    #[test]
    fn roundtrip_between_two_devices() {
        let key_hex = hex::encode(&(0..64u8).map(|i| i.wrapping_mul(37)).collect::<Vec<_>>());
        let mut alice = Pad::import("a", Role::Forward, &key_hex).unwrap();
        let mut bob = Pad::import("b", Role::Reverse, &key_hex).unwrap();
        let c1 = alice.encrypt(b"meet at noon").unwrap();
        let (p1, n1) = bob.decrypt(c1.offset, &c1.bytes).unwrap();
        assert_eq!(&p1[..], b"meet at noon");
        assert_eq!(n1, DecryptNote::Fresh);
        let c2 = bob.encrypt(b"ok").unwrap();
        assert_eq!(c2.offset, 62, "reverse side sends from the end");
        let (p2, _) = alice.decrypt(c2.offset, &c2.bytes).unwrap();
        assert_eq!(&p2[..], b"ok");
    }

    #[test]
    fn encrypt_never_reuses_bytes() {
        // Regression: the old app marked a whole pad used only on encrypt and
        // let decrypt run on any pad, so a reply could reuse received bytes.
        let mut p = pad(Role::Forward, 64);
        let mut used = vec![false; 64];
        for n in [5, 9, 1, 13] {
            let c = p.encrypt(&vec![b'x'; n]).unwrap();
            for b in &mut used[c.offset..c.offset + n] {
                assert!(!*b, "byte reused");
                *b = true;
            }
        }
    }

    #[test]
    fn reply_after_decrypt_does_not_reuse_received_bytes() {
        // The decrypt-then-reply scenario from the audit.
        let mut p = pad(Role::Forward, 32);
        p.decrypt(0, &[1, 2, 3, 4]).unwrap(); // peer (wrongly) sent from our end
        let c = p.encrypt(b"reply").unwrap();
        assert!(c.offset >= 4, "offset {}", c.offset);
    }

    #[test]
    fn forward_skips_received_ranges_and_reverse_mirrors() {
        let mut p = pad(Role::Forward, 32);
        p.decrypt(4, &[0; 4]).unwrap();
        assert_eq!(p.next_send(4), Some(0));
        assert_eq!(p.next_send(5), Some(8));
        let mut r = pad(Role::Reverse, 32);
        r.decrypt(24, &[0; 4]).unwrap();
        assert_eq!(r.next_send(4), Some(28));
        assert_eq!(r.next_send(5), Some(19));
    }

    #[test]
    fn forward_never_goes_back_below_its_own_sends() {
        let mut p = pad(Role::Forward, 32);
        p.decrypt(0, &[0; 2]).unwrap();
        p.encrypt(b"abcd").unwrap(); // goes to 2..6
        assert_eq!(p.next_send(1), Some(6));
    }

    #[test]
    fn exhaustion_is_refused() {
        let mut p = pad(Role::Forward, 16);
        p.encrypt(&[b'a'; 10]).unwrap();
        assert_eq!(p.max_message(), 6);
        assert!(matches!(p.encrypt(&[b'a'; 7]), Err(PadError::Exhausted)));
        p.encrypt(&[b'a'; 6]).unwrap();
        assert_eq!(p.status(), "SPENT");
        assert!(matches!(p.encrypt(b"a"), Err(PadError::Exhausted)));
    }

    #[test]
    fn two_sides_meet_in_the_middle() {
        let key_hex = hex::encode(&[9u8; 32]);
        let mut a = Pad::import("a", Role::Forward, &key_hex).unwrap();
        let mut b = Pad::import("b", Role::Reverse, &key_hex).unwrap();
        let ca = a.encrypt(&[1; 20]).unwrap();
        b.decrypt(ca.offset, &ca.bytes).unwrap();
        // b may only use the 12 bytes a never touched.
        assert_eq!(b.max_message(), 12);
        let cb = b.encrypt(&[2; 12]).unwrap();
        assert_eq!(cb.offset, 20);
    }

    #[test]
    fn decrypt_notes() {
        let mut p = pad(Role::Forward, 32);
        let c = p.encrypt(b"abcd").unwrap();
        assert_eq!(p.decrypt(c.offset, &c.bytes).unwrap().1, DecryptNote::ReusedOwnBytes);
        assert_eq!(p.decrypt(20, &[0; 4]).unwrap().1, DecryptNote::Fresh);
        assert_eq!(p.decrypt(20, &[0; 4]).unwrap().1, DecryptNote::AlreadyRead);
        assert_eq!(p.decrypt(22, &[0; 4]).unwrap().1, DecryptNote::OverlapsReceived);
    }

    #[test]
    fn decrypt_bounds() {
        let mut p = pad(Role::Forward, 16);
        assert_eq!(p.decrypt(10, &[0; 7]).unwrap_err(), PadError::OutOfRange);
        assert_eq!(p.decrypt(usize::MAX, &[0; 2]).unwrap_err(), PadError::OutOfRange);
        assert_eq!(p.decrypt(0, &[]).unwrap_err(), PadError::Empty);
        assert!(p.spans().is_empty(), "failed decrypts record nothing");
    }

    #[test]
    fn spans_survive_storage() {
        // Regression: the used flag was saved with errors ignored; here the
        // full use record round-trips and is validated on load.
        let mut p = pad(Role::Reverse, 48);
        p.encrypt(b"hello").unwrap();
        p.decrypt(0, &[1, 2, 3]).unwrap();
        let j = p.to_json();
        let q = Pad::from_json(&j).unwrap();
        assert_eq!(q.spans(), p.spans());
        assert_eq!(q.key(), p.key());
        assert_eq!(q.role, Role::Reverse);
        assert_eq!(q.next_send(1), p.next_send(1));
    }

    #[test]
    fn corrupt_storage_is_rejected_not_emptied() {
        assert_eq!(Pad::from_json(b"[1,2,").unwrap_err(), PadError::Unparsable);
        assert_eq!(Pad::from_json(br#"{"version":7}"#).unwrap_err(), PadError::NewerVersion(7));
        let bad_span = br#"{"version":1,"name":"x","role":"Forward","key_hex":"00112233445566778899AABBCCDDEEFF","spans":[{"start":10,"len":10,"used":"Sent"}]}"#;
        assert_eq!(Pad::from_json(bad_span).unwrap_err(), PadError::Unparsable);
    }

    #[test]
    fn debug_redacts_key() {
        let p = Pad::import("n", Role::Forward, "DEADBEEFDEADBEEFDEADBEEFDEADBEEF").unwrap();
        let s = format!("{:?}", p);
        assert!(!s.to_uppercase().contains("DEADBEEF"), "{}", s);
        assert!(!s.contains("222"), "{}", s); // 0xDE = 222 as decimal
    }

    #[test]
    fn generate_fails_closed() {
        // Regression: unwrap_or(0) produced an all-zero pad (ciphertext = plaintext).
        assert_eq!(Pad::generate(&mut Broken, "x", 64).unwrap_err(), PadError::Entropy);
        assert_eq!(Pad::generate(&mut FailAfter(XorShift(1), 4), "x", 64).unwrap_err(), PadError::Entropy);
        let p = Pad::generate(&mut XorShift(1), "x", 64).unwrap();
        assert_eq!(p.len(), 64);
        assert!(p.key().iter().any(|&b| b != 0));
        assert_eq!(Pad::generate(&mut XorShift(1), "x", 8).unwrap_err(), PadError::BadLength);
    }

    #[test]
    fn import_validates() {
        assert_eq!(Pad::import("x", Role::Reverse, "zz").unwrap_err(), PadError::BadHex);
        assert_eq!(Pad::import("x", Role::Reverse, "abc").unwrap_err(), PadError::BadHex);
        assert_eq!(Pad::import("x", Role::Reverse, "00").unwrap_err(), PadError::BadLength);
        let spaced = "0011 2233 4455 6677 8899 aabb ccdd eeff";
        assert_eq!(Pad::import("x", Role::Reverse, spaced).unwrap().len(), 16);
    }

    #[test]
    fn printable_marks_substitutions() {
        let (s, r) = printable(b"hi\x00");
        assert_eq!(s.as_str(), "hi?");
        assert!(r);
        assert!(!printable(b"ok").1);
    }

    #[test]
    fn key_names() {
        let k = new_key(&mut Seq(vec![1, 2], 0)).unwrap();
        assert_eq!(k, "p.0000000100000002");
        assert!(is_pad_key(&k));
        assert!(!is_pad_key("pads"));
        assert!(!is_pad_key("next_id"));
    }
}
