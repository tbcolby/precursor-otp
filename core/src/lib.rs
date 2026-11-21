//! Pure logic for One-Time Pad: pads with persistent use tracking (no byte
//! is ever used to encrypt twice), hex transcription, and the screen state
//! machine. No Xous dependencies; unit-tested on the host.

pub mod entropy;
pub mod hex;
pub mod pad;
pub mod ui;

pub use entropy::{Entropy, EntropyError};
pub use pad::{Pad, Role};
pub use ui::{Effect, Entry, Input, Screen, Ui};
