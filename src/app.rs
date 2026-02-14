//! State machine for One-Time Pad.
//!
//! States:
//!   PadList     — view/select generated pads
//!   GeneratePad — set name and length for new pad
//!   ViewPad     — inspect pad key material
//!   Encrypt     — type message to encrypt with selected pad
//!   Decrypt     — paste hex ciphertext to decrypt
//!   Result      — show encryption/decryption result
//!   ConfirmDel  — confirm pad destruction

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::format;

use crate::pad::*;
use crate::rng::Rng;
use crate::storage::Storage;

const KEY_UP: char = '\u{F700}';
const KEY_DOWN: char = '\u{F701}';
const KEY_LEFT: char = '\u{F702}';
const KEY_RIGHT: char = '\u{F703}';
const KEY_ENTER: char = '\u{000D}';
const KEY_BACKSPACE: char = '\u{0008}';
const KEY_MENU: char = '\u{2234}';

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AppState {
    PadList,
    GeneratePad,
    ViewPad,
    Encrypt,
    Decrypt,
    Result,
    ConfirmDel,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum GenField {
    Name,
    Length,
}

pub struct OtpApp {
    pub state: AppState,
    pub needs_redraw: bool,

    // Pad list
    pub pads: Vec<Pad>,
    pub pad_cursor: usize,
    pub next_id: u32,

    // Generate
    pub gen_name: String,
    pub gen_length: usize,
    pub gen_field: GenField,

    // Selected pad for encrypt/decrypt
    pub selected_pad_idx: Option<usize>,

    // Encrypt/decrypt input
    pub input_text: String,

    // Result
    pub result_text: String,
    pub result_label: String,

    // Storage
    storage: Option<Storage>,
}

impl OtpApp {
    pub fn new() -> Self {
        Self {
            state: AppState::PadList,
            needs_redraw: true,
            pads: Vec::new(),
            pad_cursor: 0,
            next_id: 1,
            gen_name: String::new(),
            gen_length: 64,
            gen_field: GenField::Name,
            selected_pad_idx: None,
            input_text: String::new(),
            result_text: String::new(),
            result_label: String::new(),
            storage: None,
        }
    }

    pub fn init_storage(&mut self) {
        if let Ok(mut st) = Storage::new() {
            self.pads = st.load_pads();
            self.next_id = st.load_next_id();
            self.storage = Some(st);
        }
    }

    pub fn save_state(&mut self) {
        if let Some(ref mut st) = self.storage {
            st.save_pads(&self.pads);
            st.save_next_id(self.next_id);
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn handle_key(&mut self, key: char, rng: &Rng) -> bool {
        self.needs_redraw = true;
        match self.state {
            AppState::PadList => self.handle_pad_list(key),
            AppState::GeneratePad => self.handle_generate(key, rng),
            AppState::ViewPad => self.handle_view_pad(key),
            AppState::Encrypt => self.handle_encrypt(key),
            AppState::Decrypt => self.handle_decrypt(key),
            AppState::Result => self.handle_result(key),
            AppState::ConfirmDel => self.handle_confirm_del(key),
        }
    }

    fn handle_pad_list(&mut self, key: char) -> bool {
        match key {
            KEY_MENU => return false,
            KEY_UP => {
                if self.pad_cursor > 0 {
                    self.pad_cursor -= 1;
                }
            }
            KEY_DOWN => {
                if !self.pads.is_empty() && self.pad_cursor < self.pads.len() - 1 {
                    self.pad_cursor += 1;
                }
            }
            KEY_ENTER => {
                if self.pad_cursor < self.pads.len() {
                    self.selected_pad_idx = Some(self.pad_cursor);
                    self.state = AppState::ViewPad;
                }
            }
            'g' | 'G' => {
                self.gen_name.clear();
                self.gen_length = 64;
                self.gen_field = GenField::Name;
                self.state = AppState::GeneratePad;
            }
            'e' | 'E' => {
                if self.pad_cursor < self.pads.len() && !self.pads[self.pad_cursor].used {
                    self.selected_pad_idx = Some(self.pad_cursor);
                    self.input_text.clear();
                    self.state = AppState::Encrypt;
                }
            }
            'd' | 'D' => {
                if self.pad_cursor < self.pads.len() {
                    // For decrypt, pad must be used (contains ciphertext to decrypt)
                    // or fresh (we have the key to decrypt external ciphertext)
                    self.selected_pad_idx = Some(self.pad_cursor);
                    self.input_text.clear();
                    self.state = AppState::Decrypt;
                }
            }
            'x' | 'X' => {
                if self.pad_cursor < self.pads.len() {
                    self.state = AppState::ConfirmDel;
                }
            }
            _ => {}
        }
        true
    }

    fn handle_generate(&mut self, key: char, rng: &Rng) -> bool {
        match self.gen_field {
            GenField::Name => match key {
                KEY_MENU => {
                    self.state = AppState::PadList;
                }
                KEY_DOWN => {
                    self.gen_field = GenField::Length;
                }
                KEY_BACKSPACE => {
                    self.gen_name.pop();
                }
                KEY_ENTER => {
                    if !self.gen_name.is_empty() {
                        // Generate the pad
                        let id = self.alloc_id();
                        let key_bytes = rng.bytes(self.gen_length);
                        let pad = Pad::new(id, self.gen_name.clone(), key_bytes);
                        self.pads.push(pad);
                        self.save_state();
                        self.pad_cursor = self.pads.len() - 1;
                        self.state = AppState::PadList;
                    }
                }
                c if c >= ' ' && c <= '~' => {
                    if self.gen_name.len() < 20 {
                        self.gen_name.push(c);
                    }
                }
                _ => {}
            },
            GenField::Length => match key {
                KEY_MENU => {
                    self.state = AppState::PadList;
                }
                KEY_UP => {
                    self.gen_field = GenField::Name;
                }
                KEY_LEFT => {
                    if self.gen_length > 16 {
                        self.gen_length -= 16;
                    }
                }
                KEY_RIGHT => {
                    if self.gen_length < 512 {
                        self.gen_length += 16;
                    }
                }
                KEY_ENTER => {
                    if !self.gen_name.is_empty() {
                        let id = self.alloc_id();
                        let key_bytes = rng.bytes(self.gen_length);
                        let pad = Pad::new(id, self.gen_name.clone(), key_bytes);
                        self.pads.push(pad);
                        self.save_state();
                        self.pad_cursor = self.pads.len() - 1;
                        self.state = AppState::PadList;
                    }
                }
                _ => {}
            },
        }
        true
    }

    fn handle_view_pad(&mut self, key: char) -> bool {
        match key {
            KEY_MENU | KEY_LEFT | KEY_ENTER => {
                self.state = AppState::PadList;
            }
            _ => {}
        }
        true
    }

    fn handle_encrypt(&mut self, key: char) -> bool {
        match key {
            KEY_MENU => {
                self.state = AppState::PadList;
            }
            KEY_BACKSPACE => {
                self.input_text.pop();
            }
            KEY_ENTER => {
                if let Some(idx) = self.selected_pad_idx {
                    if !self.input_text.is_empty() && idx < self.pads.len() {
                        if let Some(ct) = encrypt(&self.input_text, &self.pads[idx].key) {
                            self.result_text = ct;
                            self.result_label = String::from("Encrypted (hex):");
                            self.pads[idx].used = true;
                            self.save_state();
                            self.state = AppState::Result;
                        }
                    }
                }
            }
            c if c >= ' ' && c <= '~' => {
                if let Some(idx) = self.selected_pad_idx {
                    // Limit to pad length
                    if idx < self.pads.len() && self.input_text.len() < self.pads[idx].length {
                        self.input_text.push(c);
                    }
                }
            }
            _ => {}
        }
        true
    }

    fn handle_decrypt(&mut self, key: char) -> bool {
        match key {
            KEY_MENU => {
                self.state = AppState::PadList;
            }
            KEY_BACKSPACE => {
                self.input_text.pop();
            }
            KEY_ENTER => {
                if let Some(idx) = self.selected_pad_idx {
                    if !self.input_text.is_empty() && idx < self.pads.len() {
                        if let Some(pt) = decrypt(&self.input_text, &self.pads[idx].key) {
                            self.result_text = pt;
                            self.result_label = String::from("Decrypted:");
                            self.state = AppState::Result;
                        } else {
                            self.result_text = String::from("ERROR: Invalid hex or pad too short");
                            self.result_label = String::from("Decrypt failed:");
                            self.state = AppState::Result;
                        }
                    }
                }
            }
            c if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') => {
                if self.input_text.len() < 1024 {
                    self.input_text.push(c);
                }
            }
            ' ' => {} // ignore spaces in hex input
            _ => {}
        }
        true
    }

    fn handle_result(&mut self, key: char) -> bool {
        match key {
            KEY_MENU | KEY_ENTER | KEY_LEFT => {
                self.state = AppState::PadList;
            }
            _ => {}
        }
        true
    }

    fn handle_confirm_del(&mut self, key: char) -> bool {
        match key {
            'y' | 'Y' | KEY_ENTER => {
                if self.pad_cursor < self.pads.len() {
                    self.pads.remove(self.pad_cursor);
                    if self.pad_cursor > 0 && self.pad_cursor >= self.pads.len() {
                        self.pad_cursor = self.pads.len().saturating_sub(1);
                    }
                    self.save_state();
                }
                self.state = AppState::PadList;
            }
            _ => {
                self.state = AppState::PadList;
            }
        }
        true
    }
}
