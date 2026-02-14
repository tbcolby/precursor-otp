//! UI rendering for One-Time Pad.

extern crate alloc;
use alloc::format;
use alloc::string::String;

use gam::*;
use graphics_server::api::GlyphStyle;
use graphics_server::{DrawStyle, PixelColor, Point, Rectangle, TextBounds};

use crate::app::*;
use crate::pad::*;

const SCREEN_W: i16 = 336;
const HEADER_H: i16 = 30;
const FOOTER_H: i16 = 46;
const LINE_H: i16 = 22;

fn draw_header(gam: &Gam, canvas: Canvas, text: &str) {
    let header_rect = Rectangle::new(
        Point::new(0, 0),
        Point::new(SCREEN_W - 1, HEADER_H - 1),
    );
    gam.draw_rectangle(canvas, header_rect.style(
        DrawStyle::new(PixelColor::Dark, PixelColor::Dark, 0),
    )).ok();
    let tb = TextBounds::BoundingBox(Rectangle::new(
        Point::new(4, 2),
        Point::new(SCREEN_W - 4, HEADER_H - 2),
    ));
    gam.draw_textview(
        canvas,
        tv::TextView::new(tb, text)
            .style(GlyphStyle::Bold)
            .draw_border(false)
            .invert(true),
    ).ok();
}

fn draw_footer(gam: &Gam, canvas: Canvas, text: &str) {
    let y = 536 - FOOTER_H;
    gam.draw_line(canvas, Point::new(0, y), Point::new(SCREEN_W - 1, y),
        DrawStyle::new(PixelColor::Dark, PixelColor::Dark, 1),
    ).ok();
    let tb = TextBounds::BoundingBox(Rectangle::new(
        Point::new(4, y + 4),
        Point::new(SCREEN_W - 4, 536 - 2),
    ));
    gam.draw_textview(
        canvas,
        tv::TextView::new(tb, text)
            .style(GlyphStyle::Small)
            .draw_border(false),
    ).ok();
}

fn draw_text(gam: &Gam, canvas: Canvas, x: i16, y: i16, text: &str, style: GlyphStyle) {
    let tb = TextBounds::BoundingBox(Rectangle::new(
        Point::new(x, y),
        Point::new(SCREEN_W - 4, y + LINE_H),
    ));
    gam.draw_textview(
        canvas,
        tv::TextView::new(tb, text)
            .style(style)
            .draw_border(false),
    ).ok();
}

fn draw_text_inverted(gam: &Gam, canvas: Canvas, x: i16, y: i16, w: i16, text: &str) {
    let bg = Rectangle::new(Point::new(x, y), Point::new(x + w, y + LINE_H));
    gam.draw_rectangle(canvas, bg.style(
        DrawStyle::new(PixelColor::Dark, PixelColor::Dark, 0),
    )).ok();
    let tb = TextBounds::BoundingBox(Rectangle::new(
        Point::new(x + 2, y),
        Point::new(x + w - 2, y + LINE_H),
    ));
    gam.draw_textview(
        canvas,
        tv::TextView::new(tb, text)
            .style(GlyphStyle::Regular)
            .draw_border(false)
            .invert(true),
    ).ok();
}

fn draw_wrapped(gam: &Gam, canvas: Canvas, x: i16, y: i16, text: &str, max_chars: usize, style: GlyphStyle) -> i16 {
    let mut cy = y;
    let chars: alloc::vec::Vec<char> = text.chars().collect();
    let mut pos = 0;
    while pos < chars.len() {
        let end = (pos + max_chars).min(chars.len());
        let line: String = chars[pos..end].iter().collect();
        draw_text(gam, canvas, x, cy, &line, style);
        cy += LINE_H;
        pos = end;
        if cy > 536 - FOOTER_H - LINE_H { break; }
    }
    cy
}

pub fn draw(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    gam.draw_rectangle(
        canvas,
        Rectangle::new(Point::new(0, 0), Point::new(SCREEN_W - 1, 535))
            .style(DrawStyle::new(PixelColor::Light, PixelColor::Light, 0)),
    ).ok();

    match app.state {
        AppState::PadList => draw_pad_list(app, gam, canvas),
        AppState::GeneratePad => draw_generate(app, gam, canvas),
        AppState::ViewPad => draw_view_pad(app, gam, canvas),
        AppState::Encrypt => draw_encrypt(app, gam, canvas),
        AppState::Decrypt => draw_decrypt(app, gam, canvas),
        AppState::Result => draw_result(app, gam, canvas),
        AppState::ConfirmDel => draw_confirm_del(app, gam, canvas),
    }

    gam.redraw().ok();
}

fn draw_pad_list(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    let header = format!("One-Time Pad ({} pads)", app.pads.len());
    draw_header(gam, canvas, &header);

    let mut y = HEADER_H + 4;
    if app.pads.is_empty() {
        draw_text(gam, canvas, 8, y, "No pads generated yet", GlyphStyle::Regular);
        y += LINE_H + 4;
        draw_text(gam, canvas, 8, y, "Press G to generate a new pad", GlyphStyle::Small);
    } else {
        for (i, pad) in app.pads.iter().enumerate() {
            let line = format!(
                "[{}] {} ({} bytes) {}",
                pad.id, pad.name, pad.length, pad.status_label()
            );
            if i == app.pad_cursor {
                draw_text_inverted(gam, canvas, 4, y, SCREEN_W - 8, &line);
            } else {
                draw_text(gam, canvas, 8, y, &line, GlyphStyle::Regular);
            }
            y += LINE_H + 2;
            if y > 536 - FOOTER_H - LINE_H { break; }
        }
    }

    draw_footer(gam, canvas, "G)enerate  E)ncrypt  D)ecrypt  X=Delete  Menu=Quit");
}

fn draw_generate(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    draw_header(gam, canvas, "Generate New Pad");

    let mut y = HEADER_H + 15;

    draw_text(gam, canvas, 8, y, "Pad name:", GlyphStyle::Small);
    y += 16;
    let name_display = if app.gen_name.is_empty() && app.gen_field == GenField::Name {
        String::from("_")
    } else if app.gen_field == GenField::Name {
        format!("{}_", app.gen_name)
    } else {
        app.gen_name.clone()
    };
    if app.gen_field == GenField::Name {
        draw_text_inverted(gam, canvas, 8, y, SCREEN_W - 16, &name_display);
    } else {
        draw_text(gam, canvas, 12, y, &name_display, GlyphStyle::Regular);
    }
    y += LINE_H + 12;

    draw_text(gam, canvas, 8, y, "Key length (bytes):", GlyphStyle::Small);
    y += 16;
    let len_display = format!("< {} bytes >  (</> to adjust)", app.gen_length);
    if app.gen_field == GenField::Length {
        draw_text_inverted(gam, canvas, 8, y, SCREEN_W - 16, &len_display);
    } else {
        draw_text(gam, canvas, 12, y, &len_display, GlyphStyle::Regular);
    }
    y += LINE_H + 20;

    draw_text(gam, canvas, 8, y, "Key material from hardware TRNG", GlyphStyle::Small);
    y += 16;
    draw_text(gam, canvas, 8, y, "(quantum noise, not algorithmic)", GlyphStyle::Small);

    draw_footer(gam, canvas, "Up/Down=Field  Enter=Generate  Menu=Cancel");
}

fn draw_view_pad(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    if let Some(idx) = app.selected_pad_idx {
        if idx < app.pads.len() {
            let pad = &app.pads[idx];
            let header = format!("Pad: {} [{}]", pad.name, pad.status_label());
            draw_header(gam, canvas, &header);

            let mut y = HEADER_H + 10;
            let info = format!("ID: {}  Length: {} bytes", pad.id, pad.length);
            draw_text(gam, canvas, 8, y, &info, GlyphStyle::Regular);
            y += LINE_H + 8;

            draw_text(gam, canvas, 8, y, "Key material (hex):", GlyphStyle::Small);
            y += 16;

            let preview = format_key_preview(&pad.key, 32);
            draw_wrapped(gam, canvas, 8, y, &preview, 40, GlyphStyle::Small);

            draw_footer(gam, canvas, "Enter/Menu=Back");
            return;
        }
    }
    draw_header(gam, canvas, "Pad not found");
    draw_footer(gam, canvas, "Enter=Back");
}

fn draw_encrypt(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    let pad_name = app.selected_pad_idx
        .and_then(|i| app.pads.get(i))
        .map(|p| p.name.as_str())
        .unwrap_or("?");
    let max_len = app.selected_pad_idx
        .and_then(|i| app.pads.get(i))
        .map(|p| p.length)
        .unwrap_or(0);
    let header = format!("Encrypt with: {}", pad_name);
    draw_header(gam, canvas, &header);

    let mut y = HEADER_H + 10;
    let remaining = max_len.saturating_sub(app.input_text.len());
    draw_text(gam, canvas, 8, y, &format!("Plaintext ({} chars left):", remaining), GlyphStyle::Small);
    y += 18;

    let display = if app.input_text.is_empty() {
        String::from("_")
    } else {
        format!("{}_", app.input_text)
    };
    draw_wrapped(gam, canvas, 8, y, &display, 38, GlyphStyle::Regular);

    draw_footer(gam, canvas, "Type + Enter=Encrypt  Menu=Cancel");
}

fn draw_decrypt(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    let pad_name = app.selected_pad_idx
        .and_then(|i| app.pads.get(i))
        .map(|p| p.name.as_str())
        .unwrap_or("?");
    let header = format!("Decrypt with: {}", pad_name);
    draw_header(gam, canvas, &header);

    let mut y = HEADER_H + 10;
    draw_text(gam, canvas, 8, y, "Hex ciphertext (0-9, A-F):", GlyphStyle::Small);
    y += 18;

    let display = if app.input_text.is_empty() {
        String::from("_")
    } else {
        format!("{}_", app.input_text)
    };
    draw_wrapped(gam, canvas, 8, y, &display, 38, GlyphStyle::Regular);

    draw_footer(gam, canvas, "Hex + Enter=Decrypt  Menu=Cancel");
}

fn draw_result(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    draw_header(gam, canvas, "Result");

    let mut y = HEADER_H + 10;
    draw_text(gam, canvas, 8, y, &app.result_label, GlyphStyle::Small);
    y += 18;
    draw_wrapped(gam, canvas, 8, y, &app.result_text, 38, GlyphStyle::Regular);

    draw_footer(gam, canvas, "Enter=Back");
}

fn draw_confirm_del(app: &OtpApp, gam: &Gam, canvas: Canvas) {
    draw_header(gam, canvas, "Destroy Pad?");

    let mut y = HEADER_H + 30;
    let pad_name = app.pads.get(app.pad_cursor)
        .map(|p| p.name.as_str())
        .unwrap_or("?");
    draw_text(gam, canvas, 8, y, &format!("Destroy pad '{}'?", pad_name), GlyphStyle::Regular);
    y += LINE_H + 10;
    draw_text(gam, canvas, 8, y, "Key material will be erased.", GlyphStyle::Small);
    y += 18;
    draw_text(gam, canvas, 8, y, "This cannot be undone.", GlyphStyle::Small);

    draw_footer(gam, canvas, "Y=Destroy  Any=Cancel");
}
