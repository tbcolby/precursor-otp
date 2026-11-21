//! Drawing, storage and TRNG plumbing for One-Time Pad. All decisions are
//! made by `otp_core::Ui`; this file maps keys to it, carries out its
//! effects (persist before reveal), and draws its state.

use gam::menu::Point;
use gam::GlyphStyle;
use otp_core::pad::{is_pad_key, MAX_NAME};
use otp_core::{Effect, Entropy, EntropyError, Entry, Input, Pad, Screen, Ui};
use precursor_appkit::keys::Key;
use precursor_appkit::layout::ListState;
use precursor_appkit::rng::Trng;
use precursor_appkit::screen::{Screen as Canvas, MARGIN};
use precursor_appkit::store::Store;
use zeroize::Zeroizing;

/// PDDB dictionary. One key per pad (`p.<16 hex>`).
pub const DICT: &str = "otp.vault";

#[derive(PartialEq, Eq)]
pub enum Action {
    Stay,
    Leave,
}

/// The hardware TRNG as a fallible core entropy source. An IPC error becomes
/// `EntropyError` and no pad is created.
struct TrngSource<'a>(&'a Trng);

impl Entropy for TrngSource<'_> {
    fn try_u32(&mut self) -> Result<u32, EntropyError> { self.0.try_u32().map_err(|_| EntropyError) }
}

fn to_input(key: Key) -> Input {
    match key {
        Key::Up => Input::Up,
        Key::Down => Input::Down,
        Key::Left => Input::Left,
        Key::Right => Input::Right,
        Key::Enter => Input::Enter,
        Key::Backspace => Input::Backspace,
        Key::F(n) => Input::F(n),
        Key::Char(c) => Input::Char(c),
    }
}

pub struct App {
    canvas: Canvas,
    store: Store,
    trng: Trng,
    ui: Ui,
    list: ListState,
    visible_rows: usize,
}

impl App {
    pub fn new(xns: &xous_names::XousNames, canvas: Canvas, store: Store) -> Self {
        let trng = Trng::new(xns).expect("can't connect to TRNG");
        let mut app = Self { canvas, store, trng, ui: Ui::new(), list: ListState::default(), visible_rows: 1 };
        app.reload();
        app
    }

    pub fn screen(&self) -> &Canvas { &self.canvas }

    pub fn needs_tick(&self) -> bool { self.ui.showing_secret() }

    /// (Re)load pads. Runs at start and whenever a basis is locked or
    /// unlocked, so pads from a locked basis leave memory and the screen.
    pub fn reload(&mut self) {
        let mut pads = Vec::new();
        let mut unreadable = 0;
        match self.store.keys() {
            Ok(names) => {
                for name in names.into_iter().filter(|n| is_pad_key(n)) {
                    match self.store.read_bytes(&name) {
                        Ok(Some(bytes)) => {
                            let bytes = Zeroizing::new(bytes);
                            match Pad::from_json(&bytes) {
                                Ok(pad) => pads.push(Entry { key: name, pad }),
                                Err(e) => {
                                    log::warn!("pad {} unreadable: {:?}", name, e);
                                    unreadable += 1;
                                }
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log::warn!("couldn't read {}: {:?}", name, e);
                            unreadable += 1;
                        }
                    }
                }
            }
            Err(e) => {
                log::error!("couldn't list pads: {:?}", e);
                self.ui.status = "Couldn't read pads".into();
            }
        }
        self.ui.set_pads(pads, unreadable);
        self.draw();
    }

    pub fn on_key(&mut self, key: Key) -> Action {
        match self.ui.on_key(to_input(key), &mut TrngSource(&self.trng)) {
            Effect::None => {}
            Effect::Leave => return Action::Leave,
            Effect::Persist(idx) => {
                let result = match self.ui.pads.get(idx) {
                    Some(e) => self.store.write_bytes(&e.key, &e.pad.to_json()),
                    None => Err(std::io::Error::new(std::io::ErrorKind::NotFound, "pad gone")),
                };
                match result {
                    Ok(()) => self.ui.on_persisted(Ok(())),
                    Err(e) => {
                        log::error!("persist failed: {:?}", e.kind());
                        let why = e.kind().to_string();
                        self.ui.on_persisted(Err(&why));
                    }
                }
            }
            Effect::Delete(key) => match self.store.delete(&key) {
                Ok(()) => self.ui.on_deleted(&key),
                Err(e) => {
                    log::error!("delete failed: {:?}", e.kind());
                    self.ui.on_delete_failed(&e.kind().to_string());
                }
            },
        }
        Action::Stay
    }

    pub fn on_tick(&mut self) {
        let hid = self.ui.on_tick();
        if hid || self.ui.seconds_left() % 10 == 0 {
            self.draw();
        }
    }

    pub fn on_foreground(&mut self) {
        self.canvas.refresh_size();
        self.draw();
    }

    /// Wipe secret-bearing screens when another app comes to the front.
    pub fn on_background(&mut self) { self.ui.on_background(); }

    fn footer_and_status(&self, hint: &str) -> isize {
        let bottom = self.canvas.footer(hint);
        if self.ui.status.is_empty() {
            return bottom;
        }
        let h = self.canvas.line_height(GlyphStyle::Small);
        self.canvas.text(bottom - h, GlyphStyle::Small, &self.ui.status);
        bottom - h
    }

    pub fn draw(&mut self) {
        self.canvas.clear();
        match self.ui.screen {
            Screen::List => self.draw_list(),
            Screen::Generate => self.draw_generate(),
            Screen::Import => self.draw_import(),
            Screen::View | Screen::Result => self.draw_pager(),
            Screen::Encrypt => self.draw_encrypt(),
            Screen::Decrypt => self.draw_decrypt(),
            Screen::ConfirmDelete => self.draw_confirm(),
        }
        self.canvas.flush();
    }

    fn draw_list(&mut self) {
        let n = self.ui.pads.len();
        let top = self.canvas.header(&format!("One-Time Pad ({n})"));
        let mut bottom = self.footer_and_status("⏎ view E enc D dec G new I imp X del");
        if self.ui.unreadable > 0 {
            let h = self.canvas.line_height(GlyphStyle::Small);
            self.canvas.text(bottom - h, GlyphStyle::Small, &format!("{} unreadable pad(s) left untouched", self.ui.unreadable));
            bottom -= h;
        }
        if n == 0 {
            let w = self.canvas.size().x;
            self.canvas.text_in(
                Point::new(MARGIN, top + 10),
                Point::new(w - MARGIN, bottom),
                GlyphStyle::Regular,
                "No pads. G generates a pad to share; I imports one a correspondent generated.",
            );
            return;
        }
        let labels: Vec<String> = self
            .ui
            .pads
            .iter()
            .map(|e| {
                let arrow = match e.pad.role {
                    otp_core::Role::Forward => "→",
                    otp_core::Role::Reverse => "←",
                };
                format!("{} {} {} {}/{}", e.pad.name, arrow, e.pad.status(), e.pad.max_message(), e.pad.len())
            })
            .collect();
        self.list.selected = self.ui.cursor;
        self.list.clamp(n, self.visible_rows);
        self.visible_rows = self.canvas.list(top, bottom, &labels, &self.list).max(1);
    }

    fn field_line(&self, y: isize, idx: usize, label: &str, value: &str) -> isize {
        let marker = if self.ui.field == idx { "▸" } else { " " };
        let mut s = Zeroizing::new(format!("{marker} {label}: "));
        s.push_str(value);
        if self.ui.field == idx {
            s.push('_');
        }
        let w = self.canvas.size().x;
        let h = self.canvas.line_height(GlyphStyle::Regular);
        let used = self.canvas.text_in(Point::new(MARGIN, y), Point::new(w - MARGIN, y + h * 8), GlyphStyle::Regular, &s);
        used.max(h)
    }

    fn draw_generate(&self) {
        let mut y = self.canvas.header("New pad");
        self.footer_and_status("↑↓ field · ←→ length · ⏎ create · F4 cancel");
        y += self.field_line(y, 0, &format!("Name (max {MAX_NAME})"), &self.ui.name);
        y += self.field_line(y, 1, "Length", &format!("{} bytes", self.ui.gen_len));
        y += 8;
        let basis = self.store.target_basis().unwrap_or_else(|| "?".into());
        y += self.canvas.text(y, GlyphStyle::Small, &format!("Saved to basis: {basis}"));
        self.canvas.text(y, GlyphStyle::Small, "You send from the start; share the pad from its view.");
    }

    fn draw_import(&self) {
        let mut y = self.canvas.header("Import pad");
        self.footer_and_status("↑↓ field · ←→ role · ⏎ import · F4 cancel");
        y += self.field_line(y, 0, "Name", &self.ui.name);
        y += self.field_line(y, 1, "Role", self.ui.import_role.label());
        let bytes = self.ui.hex_input.chars().filter(|c| c.is_ascii_hexdigit()).count() / 2;
        y += self.field_line(y, 2, &format!("Pad hex ({bytes} bytes)"), &self.ui.hex_input);
        self.canvas.text(y + 4, GlyphStyle::Small, "Use Reverse if your correspondent generated the pad.");
    }

    fn draw_pager(&mut self) {
        let top = self.canvas.header(&self.ui.title);
        let bottom = self.footer_and_status("↑↓ line · ←→ page · ⌫ back");
        let h = self.canvas.line_height(GlyphStyle::Monospace);
        let timer_h = self.canvas.line_height(GlyphStyle::Small);
        let rows = (((bottom - top - timer_h) / h).max(1)) as usize;
        self.ui.page_rows = rows;
        let mut y = top;
        for line in self.ui.lines.iter().skip(self.ui.scroll).take(rows) {
            self.canvas.text(y, GlyphStyle::Monospace, line);
            y += h;
        }
        let total = self.ui.lines.len();
        let last = (self.ui.scroll + rows).min(total);
        self.canvas.text(
            bottom - timer_h,
            GlyphStyle::Small,
            &format!("lines {}-{} of {} · hides in about {} s", self.ui.scroll + 1, last, total, self.ui.seconds_left()),
        );
    }

    fn draw_encrypt(&self) {
        let Some(e) = self.ui.selected() else { return };
        let mut y = self.canvas.header(&format!("Encrypt · {}", e.pad.name));
        self.footer_and_status("type · ⏎ encrypt (uses pad) · F4 cancel");
        y += self.canvas.text(y, GlyphStyle::Small, &format!("{} of {} chars", self.ui.text.len(), self.ui.encrypt_limit()));
        let mut s = Zeroizing::new(String::with_capacity(self.ui.text.len() + 1));
        s.push_str(&self.ui.text);
        s.push('_');
        let w = self.canvas.size().x;
        self.canvas.text_in(Point::new(MARGIN, y + 4), Point::new(w - MARGIN, y + 300), GlyphStyle::Regular, &s);
    }

    fn draw_decrypt(&self) {
        let Some(e) = self.ui.selected() else { return };
        let mut y = self.canvas.header(&format!("Decrypt · {}", e.pad.name));
        self.footer_and_status("↑↓ field · ⏎ decrypt · F4 cancel");
        y += self.field_line(y, 0, "Offset", &self.ui.offset_input);
        self.field_line(y, 1, "Ciphertext hex", &self.ui.hex_input);
    }

    fn draw_confirm(&self) {
        let Some(e) = self.ui.selected() else { return };
        let mut y = self.canvas.header("Delete pad?");
        self.footer_and_status("Y delete · any other key cancels");
        y += self.canvas.text(y, GlyphStyle::Regular, &e.pad.name);
        let w = self.canvas.size().x;
        self.canvas.text_in(
            Point::new(MARGIN, y + 6),
            Point::new(w - MARGIN, y + 120),
            GlyphStyle::Small,
            "Removes the pad's PDDB key; you can no longer decrypt messages sent with it. The PDDB does not overwrite old flash pages immediately.",
        );
    }
}
