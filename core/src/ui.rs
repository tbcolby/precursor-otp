//! Screen state machine. Pure: the app crate maps device keys to [`Input`],
//! carries out the returned [`Effect`], reports back with
//! [`Ui::on_persisted`] / [`Ui::on_deleted`], and draws the public state.
//!
//! Ordering rule for anything that consumes pad bytes: the pad (with its new
//! span) is persisted first, and the ciphertext or plaintext is revealed only
//! after the app reports success.

use zeroize::{Zeroize, Zeroizing};

use crate::entropy::Entropy;
use crate::hex;
use crate::pad::{new_key, printable, Ciphertext, DecryptNote, Pad, Role, Use, MAX_NAME, MAX_PAD, MIN_PAD, PAD_STEP};

/// Secrets on screen are hidden after this many seconds without a key press.
pub const REVEAL_SECS: u32 = 120;
/// Bytes per line in hex listings.
pub const HEX_LINE_BYTES: usize = 8;
/// Characters per line of decrypted text.
pub const TEXT_LINE_CHARS: usize = 28;
const MAX_HEX_INPUT: usize = MAX_PAD * 2 + MAX_PAD / 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Up,
    Down,
    Left,
    Right,
    Enter,
    Backspace,
    F(u8),
    Char(char),
}

impl Input {
    fn is_back(self) -> bool { matches!(self, Input::Backspace | Input::F(4)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    List,
    Generate,
    Import,
    View,
    Encrypt,
    Decrypt,
    Result,
    ConfirmDelete,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    Leave,
    /// Write `pads[index]` under its key, then call `on_persisted`.
    Persist(usize),
    /// Delete this PDDB key, then call `on_deleted` / `on_delete_failed`.
    Delete(String),
}

pub struct Entry {
    pub key: String,
    pub pad: Pad,
}

enum Pending {
    NewPad(usize),
    Encrypted(Ciphertext),
    Decrypted(Zeroizing<Vec<u8>>, DecryptNote),
}

pub struct Ui {
    pub screen: Screen,
    pub pads: Vec<Entry>,
    pub cursor: usize,
    /// Stored pads that couldn't be read (left untouched).
    pub unreadable: usize,
    pub status: String,
    /// Focused input field on multi-field screens.
    pub field: usize,
    pub name: String,
    pub gen_len: usize,
    pub import_role: Role,
    pub hex_input: Zeroizing<String>,
    pub text: Zeroizing<String>,
    pub offset_input: String,
    pub title: String,
    /// Lines for View / Result (paged by the app).
    pub lines: Vec<Zeroizing<String>>,
    pub scroll: usize,
    /// Rows that fit on screen; set by the app when drawing.
    pub page_rows: usize,
    pending: Option<Pending>,
    reveal_secs: u32,
}

impl Default for Ui {
    fn default() -> Self { Self::new() }
}

fn wrap(s: &str, width: usize) -> Vec<Zeroizing<String>> {
    let chars: Vec<char> = s.chars().collect();
    chars.chunks(width).map(|c| Zeroizing::new(c.iter().collect())).collect()
}

/// Hex dump lines `oooo xxxx xxxx xxxx xxxx m`, where `m` marks lines whose
/// bytes were used: S sent, R received, * both.
pub fn pad_lines(pad: &Pad) -> Vec<Zeroizing<String>> {
    pad.key()
        .chunks(HEX_LINE_BYTES)
        .enumerate()
        .map(|(i, chunk)| {
            let start = i * HEX_LINE_BYTES;
            let end = start + chunk.len();
            let hit = |u: Use| pad.spans().iter().any(|s| s.used == u && s.start < end && start < s.end());
            let mark = match (hit(Use::Sent), hit(Use::Received)) {
                (true, true) => '*',
                (true, false) => 'S',
                (false, true) => 'R',
                _ => ' ',
            };
            let mut line = Zeroizing::new(format!("{start:04} "));
            line.push_str(&hex::grouped(chunk));
            line.push(' ');
            line.push(mark);
            line
        })
        .collect()
}

impl Ui {
    pub fn new() -> Self {
        Ui {
            screen: Screen::List,
            pads: Vec::new(),
            cursor: 0,
            unreadable: 0,
            status: String::new(),
            field: 0,
            name: String::new(),
            gen_len: 128,
            import_role: Role::Reverse,
            hex_input: Zeroizing::new(String::new()),
            text: Zeroizing::new(String::new()),
            offset_input: String::new(),
            title: String::new(),
            lines: Vec::new(),
            scroll: 0,
            page_rows: 10,
            pending: None,
            reveal_secs: 0,
        }
    }

    /// Replace the pad list (startup and after a basis change).
    pub fn set_pads(&mut self, mut pads: Vec<Entry>, unreadable: usize) {
        pads.sort_by(|a, b| a.pad.name.cmp(&b.pad.name).then(a.key.cmp(&b.key)));
        self.pads = pads;
        self.unreadable = unreadable;
        self.cursor = self.cursor.min(self.pads.len().saturating_sub(1));
        self.pending = None;
        if self.screen != Screen::List && self.screen != Screen::Generate {
            self.wipe_inputs();
            self.screen = Screen::List;
        }
    }

    pub fn selected(&self) -> Option<&Entry> { self.pads.get(self.cursor) }

    pub fn showing_secret(&self) -> bool {
        matches!(self.screen, Screen::View | Screen::Encrypt | Screen::Decrypt | Screen::Result | Screen::Import)
    }

    pub fn seconds_left(&self) -> u32 { REVEAL_SECS.saturating_sub(self.reveal_secs) }

    /// One second passed while foregrounded. True if secrets were just hidden.
    pub fn on_tick(&mut self) -> bool {
        if !self.showing_secret() {
            self.reveal_secs = 0;
            return false;
        }
        self.reveal_secs += 1;
        if self.reveal_secs >= REVEAL_SECS {
            self.back_to_list();
            self.status = "Hidden after 2 minutes".into();
            return true;
        }
        false
    }

    /// Another app took focus: wipe and leave every secret-bearing screen.
    pub fn on_background(&mut self) {
        if self.showing_secret() {
            self.back_to_list();
        }
    }

    fn wipe_inputs(&mut self) {
        self.name.zeroize();
        self.hex_input.zeroize();
        self.text.zeroize();
        self.offset_input.zeroize();
        self.lines.clear(); // each line is Zeroizing
        self.scroll = 0;
        self.field = 0;
        self.reveal_secs = 0;
    }

    fn back_to_list(&mut self) {
        self.wipe_inputs();
        self.screen = Screen::List;
    }

    pub fn on_key<E: Entropy + ?Sized>(&mut self, key: Input, rng: &mut E) -> Effect {
        self.reveal_secs = 0;
        self.status.clear();
        match self.screen {
            Screen::List => self.key_list(key),
            Screen::Generate => self.key_generate(key, rng),
            Screen::Import => self.key_import(key, rng),
            Screen::View | Screen::Result => self.key_pager(key),
            Screen::Encrypt => self.key_encrypt(key),
            Screen::Decrypt => self.key_decrypt(key),
            Screen::ConfirmDelete => self.key_confirm(key),
        }
    }

    fn key_list(&mut self, key: Input) -> Effect {
        let n = self.pads.len();
        match key {
            Input::Up => self.cursor = self.cursor.saturating_sub(1),
            Input::Down => self.cursor = (self.cursor + 1).min(n.saturating_sub(1)),
            Input::Char('g') | Input::Char('G') | Input::F(1) => {
                self.wipe_inputs();
                self.gen_len = 128;
                self.screen = Screen::Generate;
            }
            Input::Char('i') | Input::Char('I') => {
                self.wipe_inputs();
                self.import_role = Role::Reverse;
                self.screen = Screen::Import;
            }
            k if k.is_back() => return Effect::Leave,
            _ if n == 0 => {}
            Input::Enter => {
                self.wipe_inputs();
                let e = &self.pads[self.cursor];
                self.title = e.pad.name.clone();
                let mut lines = vec![
                    Zeroizing::new(format!("{} bytes, {}", e.pad.len(), e.pad.role.label())),
                    Zeroizing::new(format!("Correspondent imports as {:?}", e.pad.role.other())),
                    Zeroizing::new(format!("Unused {} · next message up to {}", e.pad.unused_bytes(), e.pad.max_message())),
                    Zeroizing::new(String::new()),
                ];
                lines.extend(pad_lines(&e.pad));
                self.lines = lines;
                self.screen = Screen::View;
            }
            Input::Char('e') | Input::Char('E') | Input::F(2) => {
                if self.pads[self.cursor].pad.max_message() == 0 {
                    self.status = "Pad is spent".into();
                } else {
                    self.wipe_inputs();
                    self.screen = Screen::Encrypt;
                }
            }
            Input::Char('d') | Input::Char('D') | Input::F(3) => {
                self.wipe_inputs();
                self.screen = Screen::Decrypt;
            }
            Input::Char('x') | Input::Char('X') => self.screen = Screen::ConfirmDelete,
            _ => {}
        }
        Effect::None
    }

    fn edit_name(&mut self, key: Input) -> bool {
        match key {
            Input::Char(c) if (' '..='~').contains(&c) => {
                if self.name.len() < MAX_NAME {
                    self.name.push(c);
                }
                true
            }
            Input::Backspace if !self.name.is_empty() => {
                self.name.pop();
                true
            }
            _ => false,
        }
    }

    fn add_pad<E: Entropy + ?Sized>(&mut self, pad: Pad, rng: &mut E) -> Effect {
        let key = match new_key(rng) {
            Ok(k) => k,
            Err(_) => {
                self.status = "TRNG error: nothing was created".into();
                return Effect::None;
            }
        };
        self.pads.push(Entry { key, pad });
        let idx = self.pads.len() - 1;
        self.pending = Some(Pending::NewPad(idx));
        Effect::Persist(idx)
    }

    fn key_generate<E: Entropy + ?Sized>(&mut self, key: Input, rng: &mut E) -> Effect {
        match key {
            Input::Up => self.field = 0,
            Input::Down => self.field = 1,
            Input::Enter => {
                let name = self.name.trim().to_string();
                if name.is_empty() {
                    self.status = "Enter a name first".into();
                    return Effect::None;
                }
                match Pad::generate(rng, &name, self.gen_len) {
                    Ok(pad) => return self.add_pad(pad, rng),
                    Err(e) => self.status = e.to_string(),
                }
            }
            k if self.field == 0 && self.edit_name(k) => {}
            Input::Left if self.field == 1 => self.gen_len = (self.gen_len - PAD_STEP).max(MIN_PAD),
            Input::Right if self.field == 1 => self.gen_len = (self.gen_len + PAD_STEP).min(MAX_PAD),
            k if k.is_back() => self.back_to_list(),
            _ => {}
        }
        Effect::None
    }

    fn key_import<E: Entropy + ?Sized>(&mut self, key: Input, rng: &mut E) -> Effect {
        match key {
            Input::Up => self.field = self.field.saturating_sub(1),
            Input::Down => self.field = (self.field + 1).min(2),
            Input::Enter => {
                let name = self.name.trim().to_string();
                if name.is_empty() {
                    self.status = "Enter a name first".into();
                    return Effect::None;
                }
                match Pad::import(&name, self.import_role, &self.hex_input) {
                    Ok(pad) => {
                        self.hex_input.zeroize();
                        return self.add_pad(pad, rng);
                    }
                    Err(e) => self.status = e.to_string(),
                }
            }
            k if self.field == 0 && self.edit_name(k) => {}
            Input::Left | Input::Right if self.field == 1 => self.import_role = self.import_role.other(),
            Input::Char(c) if self.field == 2 && (c.is_ascii_hexdigit() || c == ' ') => {
                if self.hex_input.len() < MAX_HEX_INPUT {
                    self.hex_input.push(c.to_ascii_uppercase());
                }
            }
            Input::Backspace if self.field == 2 && !self.hex_input.is_empty() => {
                self.hex_input.pop();
            }
            k if k.is_back() => self.back_to_list(),
            _ => {}
        }
        Effect::None
    }

    fn key_pager(&mut self, key: Input) -> Effect {
        let max = self.lines.len().saturating_sub(self.page_rows.max(1));
        match key {
            Input::Up => self.scroll = self.scroll.saturating_sub(1),
            Input::Down => self.scroll = (self.scroll + 1).min(max),
            Input::Left => self.scroll = self.scroll.saturating_sub(self.page_rows.max(1)),
            Input::Right | Input::Char(' ') => self.scroll = (self.scroll + self.page_rows.max(1)).min(max),
            k if k.is_back() || k == Input::Enter => self.back_to_list(),
            _ => {}
        }
        Effect::None
    }

    /// Longest message the selected pad can encrypt now.
    pub fn encrypt_limit(&self) -> usize { self.selected().map_or(0, |e| e.pad.max_message()) }

    fn key_encrypt(&mut self, key: Input) -> Effect {
        match key {
            Input::Char(c) if (' '..='~').contains(&c) => {
                if self.text.len() < self.encrypt_limit() {
                    self.text.push(c);
                } else {
                    self.status = "Message is as long as the unused pad".into();
                }
            }
            Input::Backspace if !self.text.is_empty() => {
                self.text.pop();
            }
            Input::Enter => {
                let idx = self.cursor;
                let Some(entry) = self.pads.get_mut(idx) else { return Effect::None };
                match entry.pad.encrypt(self.text.as_bytes()) {
                    Ok(ct) => {
                        self.text.zeroize();
                        self.pending = Some(Pending::Encrypted(ct));
                        return Effect::Persist(idx);
                    }
                    Err(e) => self.status = e.to_string(),
                }
            }
            k if k.is_back() => self.back_to_list(),
            _ => {}
        }
        Effect::None
    }

    fn key_decrypt(&mut self, key: Input) -> Effect {
        match key {
            Input::Up => self.field = 0,
            Input::Down => self.field = 1,
            Input::Char(c) if self.field == 0 && c.is_ascii_digit() => {
                if self.offset_input.len() < 6 {
                    self.offset_input.push(c);
                }
            }
            Input::Char(c) if self.field == 1 && (c.is_ascii_hexdigit() || c == ' ') => {
                if self.hex_input.len() < MAX_HEX_INPUT {
                    self.hex_input.push(c.to_ascii_uppercase());
                }
            }
            Input::Backspace if self.field == 0 && !self.offset_input.is_empty() => {
                self.offset_input.pop();
            }
            Input::Backspace if self.field == 1 && !self.hex_input.is_empty() => {
                self.hex_input.pop();
            }
            Input::Enter => {
                let Ok(offset) = self.offset_input.parse::<usize>() else {
                    self.status = "Enter the message offset".into();
                    self.field = 0;
                    return Effect::None;
                };
                let Some(ct) = hex::decode(&self.hex_input) else {
                    self.status = "Ciphertext is not valid hex".into();
                    return Effect::None;
                };
                let idx = self.cursor;
                let Some(entry) = self.pads.get_mut(idx) else { return Effect::None };
                match entry.pad.decrypt(offset, &ct) {
                    Ok((plain, note)) => {
                        self.hex_input.zeroize();
                        self.pending = Some(Pending::Decrypted(plain, note));
                        if note == DecryptNote::AlreadyRead {
                            // Nothing new to record.
                            self.on_persisted(Ok(()));
                            return Effect::None;
                        }
                        return Effect::Persist(idx);
                    }
                    Err(e) => self.status = e.to_string(),
                }
            }
            k if k.is_back() => self.back_to_list(),
            _ => {}
        }
        Effect::None
    }

    fn key_confirm(&mut self, key: Input) -> Effect {
        self.screen = Screen::List;
        match (key, self.selected()) {
            (Input::Char('y') | Input::Char('Y'), Some(e)) => Effect::Delete(e.key.clone()),
            _ => Effect::None,
        }
    }

    /// Outcome of an `Effect::Persist`. Results are revealed only on success.
    pub fn on_persisted(&mut self, result: Result<(), &str>) {
        let Some(pending) = self.pending.take() else { return };
        match (pending, result) {
            (Pending::NewPad(idx), Ok(())) => {
                self.back_to_list();
                self.cursor = idx;
                self.status = "Pad saved".into();
            }
            (Pending::NewPad(idx), Err(why)) => {
                if idx < self.pads.len() {
                    self.pads.remove(idx); // dropping wipes the key
                }
                self.back_to_list();
                self.cursor = self.cursor.min(self.pads.len().saturating_sub(1));
                self.status = format!("Save failed ({why}); pad discarded");
            }
            (Pending::Encrypted(ct), Ok(())) => {
                self.wipe_inputs();
                self.title = "Ciphertext".into();
                let mut lines = vec![
                    Zeroizing::new(format!("Offset {}  length {}", ct.offset, ct.bytes.len())),
                    Zeroizing::new("Send the offset and the hex:".into()),
                ];
                lines.extend(ct.bytes.chunks(HEX_LINE_BYTES).map(hex::grouped));
                self.lines = lines;
                self.screen = Screen::Result;
            }
            (Pending::Encrypted(_), Err(why)) => {
                // The bytes stay marked as used in memory (never reused); the
                // ciphertext is dropped unseen.
                self.back_to_list();
                self.status = format!("Couldn't record pad use ({why}); ciphertext withheld");
            }
            (Pending::Decrypted(plain, note), Ok(())) => {
                self.wipe_inputs();
                self.title = "Plaintext".into();
                let (text, replaced) = printable(&plain);
                let mut lines = Vec::new();
                match note {
                    DecryptNote::ReusedOwnBytes => {
                        lines.push(Zeroizing::new("WARNING: you already sent with".into()));
                        lines.push(Zeroizing::new("these pad bytes. Pad reused;".into()));
                        lines.push(Zeroizing::new("stop using this pad.".into()));
                    }
                    DecryptNote::OverlapsReceived => {
                        lines.push(Zeroizing::new("WARNING: overlaps an earlier".into()));
                        lines.push(Zeroizing::new("received message (pad reuse).".into()));
                    }
                    DecryptNote::AlreadyRead => lines.push(Zeroizing::new("(decrypted before)".into())),
                    DecryptNote::Fresh => {}
                }
                if replaced {
                    lines.push(Zeroizing::new("? = non-printable byte".into()));
                }
                lines.push(Zeroizing::new(String::new()));
                lines.extend(wrap(&text, TEXT_LINE_CHARS));
                self.lines = lines;
                self.screen = Screen::Result;
            }
            (Pending::Decrypted(..), Err(why)) => {
                self.back_to_list();
                self.status = format!("Couldn't record pad use ({why}); plaintext withheld");
            }
        }
    }

    pub fn on_deleted(&mut self, key: &str) {
        self.pads.retain(|e| e.key != key);
        self.cursor = self.cursor.min(self.pads.len().saturating_sub(1));
        self.status = "Pad deleted".into();
    }

    pub fn on_delete_failed(&mut self, why: &str) { self.status = format!("Delete failed: {why}"); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::testing::*;

    fn press(ui: &mut Ui, keys: &[Input]) -> Effect {
        let mut r = XorShift(77);
        let mut last = Effect::None;
        for &k in keys {
            last = ui.on_key(k, &mut r);
        }
        last
    }

    fn chars(s: &str) -> Vec<Input> { s.chars().map(Input::Char).collect() }

    fn with_pad(len_presses: usize) -> Ui {
        let mut ui = Ui::new();
        press(&mut ui, &[Input::Char('g')]);
        press(&mut ui, &chars("alice"));
        press(&mut ui, &[Input::Down]);
        for _ in 0..len_presses {
            press(&mut ui, &[Input::Left]);
        }
        assert_eq!(press(&mut ui, &[Input::Enter]), Effect::Persist(0));
        ui.on_persisted(Ok(()));
        assert_eq!(ui.screen, Screen::List);
        ui
    }

    #[test]
    fn every_screen_exits_with_backspace_and_f4() {
        // Regression: Menu (∴) was the only cancel, so pressing E or G by
        // mistake forced the user to burn or create a pad.
        for back in [Input::Backspace, Input::F(4)] {
            let mut ui = with_pad(0);
            for open in [Input::Char('g'), Input::Char('i'), Input::Enter, Input::Char('e'), Input::Char('d'), Input::Char('x')] {
                press(&mut ui, &[open]);
                assert_ne!(ui.screen, Screen::List, "{:?}", open);
                press(&mut ui, &[back]);
                assert_eq!(ui.screen, Screen::List, "{:?} then {:?}", open, back);
            }
            assert_eq!(press(&mut ui, &[back]), Effect::Leave);
        }
    }

    #[test]
    fn generate_length_is_adjustable() {
        // Regression: PUA arrows made the length field unreachable (always 64).
        let ui = with_pad(7); // 128 - 7*16 = 16
        assert_eq!(ui.pads[0].pad.len(), 16);
    }

    #[test]
    fn failed_save_discards_new_pad() {
        let mut ui = Ui::new();
        press(&mut ui, &[Input::Char('g')]);
        press(&mut ui, &chars("x"));
        assert_eq!(press(&mut ui, &[Input::Enter]), Effect::Persist(0));
        ui.on_persisted(Err("disk full"));
        assert!(ui.pads.is_empty());
        assert!(ui.status.contains("discarded"));
    }

    #[test]
    fn broken_trng_creates_nothing() {
        let mut ui = Ui::new();
        press(&mut ui, &[Input::Char('g')]);
        press(&mut ui, &chars("x"));
        assert_eq!(ui.on_key(Input::Enter, &mut Broken), Effect::None);
        assert!(ui.pads.is_empty());
        assert!(ui.status.contains("TRNG"));
    }

    #[test]
    fn ciphertext_only_after_persist() {
        // Regression: used=true was saved with errors ignored and the
        // ciphertext shown regardless.
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Char('e')]);
        press(&mut ui, &chars("hi"));
        assert_eq!(press(&mut ui, &[Input::Enter]), Effect::Persist(0));
        assert_ne!(ui.screen, Screen::Result);
        ui.on_persisted(Err("io"));
        assert_eq!(ui.screen, Screen::List);
        assert!(ui.lines.is_empty());
        assert!(ui.status.contains("withheld"));
        // The bytes remain consumed: the next message uses fresh bytes.
        assert_eq!(ui.pads[0].pad.next_send(1), Some(2));
        press(&mut ui, &[Input::Char('e')]);
        press(&mut ui, &chars("yo"));
        press(&mut ui, &[Input::Enter]);
        ui.on_persisted(Ok(()));
        assert_eq!(ui.screen, Screen::Result);
        assert!(ui.lines[0].contains("Offset 2"));
    }

    #[test]
    fn decrypt_marks_bytes_used() {
        // Regression: decrypt never marked the pad, enabling a two-time pad.
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Char('d')]);
        press(&mut ui, &chars("0"));
        press(&mut ui, &[Input::Down]);
        press(&mut ui, &chars("00 11 22"));
        assert_eq!(press(&mut ui, &[Input::Enter]), Effect::Persist(0));
        ui.on_persisted(Ok(()));
        assert_eq!(ui.screen, Screen::Result);
        assert_eq!(ui.pads[0].pad.next_send(1), Some(3));
    }

    #[test]
    fn decrypt_reports_reuse() {
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Char('e')]);
        press(&mut ui, &chars("abc"));
        press(&mut ui, &[Input::Enter]);
        ui.on_persisted(Ok(()));
        press(&mut ui, &[Input::Enter, Input::Char('d')]);
        press(&mut ui, &chars("1"));
        press(&mut ui, &[Input::Down]);
        press(&mut ui, &chars("0000"));
        press(&mut ui, &[Input::Enter]);
        ui.on_persisted(Ok(()));
        assert!(ui.lines[0].contains("WARNING"));
    }

    #[test]
    fn full_pad_is_viewable() {
        // Regression: only the first 32 bytes could ever be shown.
        let mut ui = with_pad(0); // 128 bytes
        press(&mut ui, &[Input::Enter]);
        assert_eq!(ui.screen, Screen::View);
        let dump: Vec<&Zeroizing<String>> = ui.lines[4..].iter().collect();
        assert_eq!(dump.len(), 128 / HEX_LINE_BYTES);
        let all_hex: String = dump.iter().map(|l| l[5..5 + 19].replace(' ', "")).collect();
        assert_eq!(all_hex, hex::encode(ui.pads[0].pad.key()).as_str());
        // Paging reaches the last line.
        ui.page_rows = 5;
        for _ in 0..100 {
            press(&mut ui, &[Input::Right]);
        }
        assert_eq!(ui.scroll + 5, ui.lines.len());
    }

    #[test]
    fn long_result_is_paged_not_truncated() {
        // Regression: draw_wrapped stopped at the footer and lost the tail.
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Char('e')]);
        let msg: String = "abcdefghij".repeat(12);
        press(&mut ui, &chars(&msg));
        press(&mut ui, &[Input::Enter]);
        ui.on_persisted(Ok(()));
        let hex_lines = ui.lines.len() - 2;
        assert_eq!(hex_lines, 120usize.div_ceil(HEX_LINE_BYTES));
    }

    #[test]
    fn message_capped_at_unused_pad() {
        let mut ui = with_pad(7); // 16 bytes
        press(&mut ui, &[Input::Char('e')]);
        press(&mut ui, &chars(&"z".repeat(20)));
        assert_eq!(ui.text.len(), 16);
    }

    #[test]
    fn import_two_party_flow() {
        let mut ui = Ui::new();
        press(&mut ui, &[Input::Char('i')]);
        press(&mut ui, &chars("bob"));
        press(&mut ui, &[Input::Down, Input::Down]);
        press(&mut ui, &chars("00112233 44556677 8899AABB CCDDEEFF"));
        assert_eq!(press(&mut ui, &[Input::Enter]), Effect::Persist(0));
        ui.on_persisted(Ok(()));
        let p = &ui.pads[0].pad;
        assert_eq!(p.role, Role::Reverse);
        assert_eq!(p.len(), 16);
        assert_eq!(p.next_send(4), Some(12));
    }

    #[test]
    fn delete_requires_y_and_names_key() {
        let mut ui = with_pad(0);
        let key = ui.pads[0].key.clone();
        assert_eq!(press(&mut ui, &[Input::Char('x'), Input::Char('n')]), Effect::None);
        assert_eq!(ui.pads.len(), 1);
        assert_eq!(press(&mut ui, &[Input::Char('x'), Input::Char('y')]), Effect::Delete(key.clone()));
        ui.on_deleted(&key);
        assert!(ui.pads.is_empty());
    }

    #[test]
    fn secrets_wiped_on_background_and_timeout() {
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Char('e')]);
        press(&mut ui, &chars("secret"));
        ui.on_background();
        assert_eq!(ui.screen, Screen::List);
        assert!(ui.text.is_empty());

        press(&mut ui, &[Input::Enter]);
        for _ in 0..REVEAL_SECS - 1 {
            assert!(!ui.on_tick());
        }
        assert!(ui.on_tick());
        assert!(ui.lines.is_empty());
    }

    #[test]
    fn reload_leaves_pad_screens() {
        let mut ui = with_pad(0);
        press(&mut ui, &[Input::Enter]);
        ui.set_pads(Vec::new(), 1);
        assert_eq!(ui.screen, Screen::List);
        assert!(ui.lines.is_empty());
        assert_eq!(ui.unreadable, 1);
    }

    #[test]
    fn many_pads_scroll() {
        // Regression: the list had no scrolling past ~18 pads. Cursor movement
        // is unbounded by screen size; the app's ListState handles the window.
        let mut ui = Ui::new();
        for i in 0..30 {
            press(&mut ui, &[Input::Char('g')]);
            press(&mut ui, &chars(&format!("p{i:02}")));
            let Effect::Persist(_) = press(&mut ui, &[Input::Enter]) else { panic!() };
            ui.on_persisted(Ok(()));
        }
        ui.cursor = 0;
        for _ in 0..40 {
            press(&mut ui, &[Input::Down]);
        }
        assert_eq!(ui.cursor, 29);
    }
}
