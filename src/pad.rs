//! One-Time Pad core logic.
//!
//! A true OTP is theoretically unbreakable when:
//! 1. The key is truly random (TRNG provides this)
//! 2. The key is at least as long as the message
//! 3. The key is never reused
//! 4. The key is kept secret
//!
//! This module provides XOR-based OTP encryption/decryption,
//! plus a hex encoding layer for display on 1-bit screens.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;

use serde::{Deserialize, Serialize};

/// A generated pad with its key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pad {
    pub id: u32,
    pub name: String,
    pub key: Vec<u8>,
    pub used: bool,
    pub length: usize,
}

impl Pad {
    pub fn new(id: u32, name: String, key: Vec<u8>) -> Self {
        let length = key.len();
        Self {
            id,
            name,
            key,
            used: false,
            length,
        }
    }

    pub fn status_label(&self) -> &'static str {
        if self.used {
            "USED"
        } else {
            "FRESH"
        }
    }
}

/// XOR encrypt/decrypt a message with a pad.
/// Returns None if pad is too short.
pub fn xor_apply(message: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.len() < message.len() {
        return None;
    }
    let result: Vec<u8> = message
        .iter()
        .zip(key.iter())
        .map(|(&m, &k)| m ^ k)
        .collect();
    Some(result)
}

/// Encrypt a text message with a pad, returning hex-encoded ciphertext.
pub fn encrypt(plaintext: &str, key: &[u8]) -> Option<String> {
    let bytes = plaintext.as_bytes();
    let encrypted = xor_apply(bytes, key)?;
    Some(bytes_to_hex(&encrypted))
}

/// Decrypt hex-encoded ciphertext with a pad.
pub fn decrypt(hex_ciphertext: &str, key: &[u8]) -> Option<String> {
    let encrypted = hex_to_bytes(hex_ciphertext)?;
    let decrypted = xor_apply(&encrypted, key)?;
    // Convert back to string, replacing invalid UTF-8
    let s: String = decrypted.iter().map(|&b| {
        if b >= 0x20 && b <= 0x7E {
            b as char
        } else {
            '?'
        }
    }).collect();
    Some(s)
}

/// Convert bytes to uppercase hex string.
pub fn bytes_to_hex(data: &[u8]) -> String {
    let mut hex = String::with_capacity(data.len() * 2);
    for &b in data {
        hex.push(HEX_CHARS[(b >> 4) as usize]);
        hex.push(HEX_CHARS[(b & 0x0F) as usize]);
    }
    hex
}

const HEX_CHARS: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
];

/// Parse hex string to bytes.
pub fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let chars: Vec<char> = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if chars.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    for chunk in chars.chunks(2) {
        let hi = hex_val(chunk[0])?;
        let lo = hex_val(chunk[1])?;
        bytes.push((hi << 4) | lo);
    }
    Some(bytes)
}

fn hex_val(c: char) -> Option<u8> {
    match c {
        '0'..='9' => Some(c as u8 - b'0'),
        'a'..='f' => Some(c as u8 - b'a' + 10),
        'A'..='F' => Some(c as u8 - b'A' + 10),
        _ => None,
    }
}

/// Display key material in grouped hex format.
pub fn format_key_preview(key: &[u8], max_bytes: usize) -> String {
    let show = key.len().min(max_bytes);
    let hex = bytes_to_hex(&key[..show]);
    let mut grouped = String::new();
    for (i, c) in hex.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            grouped.push(' ');
        }
        grouped.push(c);
    }
    if show < key.len() {
        grouped.push_str("...");
    }
    grouped
}
