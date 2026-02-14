//! PDDB storage for One-Time Pad.
//!
//! Dictionary: otp.vault
//! Keys:
//!   pads      — JSON array of Pad structs (with key material)
//!   next_id   — counter for pad IDs
//!   messages  — JSON array of encrypted messages

extern crate alloc;
use alloc::vec::Vec;

use crate::pad::Pad;

const DICT: &str = "otp.vault";
const KEY_PADS: &str = "pads";
const KEY_NEXT_ID: &str = "next_id";

pub struct Storage {
    pddb: pddb::Pddb,
}

impl Storage {
    pub fn new() -> Result<Self, ()> {
        let pddb = pddb::Pddb::new();
        pddb.is_mounted_blocking();
        Ok(Self { pddb })
    }

    fn read_key(&mut self, key: &str) -> Option<Vec<u8>> {
        let mut handle = self
            .pddb
            .get(DICT, key, None, false, false, None, None::<fn()>)
            .ok()?;
        let mut buf = Vec::new();
        use std::io::Read;
        handle.read_to_end(&mut buf).ok()?;
        if buf.is_empty() { None } else { Some(buf) }
    }

    fn write_key(&mut self, key: &str, data: &[u8]) {
        if let Ok(mut handle) = self.pddb.get(
            DICT, key, None, true, true, Some(data.len()), None::<fn()>,
        ) {
            use std::io::{Seek, Write};
            handle.seek(std::io::SeekFrom::Start(0)).ok();
            handle.write_all(data).ok();
            handle.set_len(data.len() as u64).ok();
        }
        self.pddb.sync().ok();
    }

    pub fn load_pads(&mut self) -> Vec<Pad> {
        self.read_key(KEY_PADS)
            .and_then(|buf| serde_json::from_slice(&buf).ok())
            .unwrap_or_default()
    }

    pub fn save_pads(&mut self, pads: &[Pad]) {
        let data = serde_json::to_vec(pads).unwrap_or_default();
        self.write_key(KEY_PADS, &data);
    }

    pub fn load_next_id(&mut self) -> u32 {
        self.read_key(KEY_NEXT_ID)
            .and_then(|buf| {
                let s = core::str::from_utf8(&buf).ok()?;
                s.trim().parse::<u32>().ok()
            })
            .unwrap_or(1)
    }

    pub fn save_next_id(&mut self, id: u32) {
        let data = alloc::format!("{}", id);
        self.write_key(KEY_NEXT_ID, data.as_bytes());
    }
}
