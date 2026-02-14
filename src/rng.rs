//! TRNG wrapper for One-Time Pad generation.

extern crate alloc;
use alloc::vec::Vec;

pub struct Rng {
    trng: trng::Trng,
}

impl Rng {
    pub fn new(xns: &xous_names::XousNames) -> Self {
        Self {
            trng: trng::Trng::new(xns).expect("can't connect to TRNG"),
        }
    }

    pub fn u32(&self) -> u32 {
        self.trng.get_u32().unwrap_or(0)
    }

    /// Generate a random byte.
    pub fn byte(&self) -> u8 {
        (self.u32() & 0xFF) as u8
    }

    /// Generate N random bytes from TRNG.
    pub fn bytes(&self, n: usize) -> Vec<u8> {
        let mut result = Vec::with_capacity(n);
        let mut remaining = n;
        while remaining > 0 {
            let val = self.u32();
            let bytes = val.to_le_bytes();
            let take = remaining.min(4);
            result.extend_from_slice(&bytes[..take]);
            remaining -= take;
        }
        result.truncate(n);
        result
    }

    /// Random number in range [0, max) with rejection sampling.
    pub fn range(&self, max: u32) -> u32 {
        if max <= 1 {
            return 0;
        }
        let threshold = u32::MAX - (u32::MAX % max);
        loop {
            let val = self.u32();
            if val < threshold {
                return val % max;
            }
        }
    }
}
