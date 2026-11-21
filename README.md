# precursor-otp: One-Time Pad

Two-party one-time pads for the [Precursor](https://precursor.dev): generate pad bytes with the hardware TRNG, share them with a correspondent, and encrypt and decrypt short text messages by XOR. This is a one-time pad, not HOTP/TOTP.

## How it works

1. **Generate** a pad (16–512 bytes, in steps of 16) on your device. Your copy has role **Forward**: you send using bytes from the start of the pad upward.
2. **Share** it: open the pad (Enter) to see every byte as a paged hex dump with offsets, and give the bytes to your correspondent in person. On another Precursor running this app they **Import** it by typing the hex, with role **Reverse**: they send using bytes from the end downward.
3. **Encrypt**: type a message. The app takes the next unused bytes in your direction, XORs, and shows the **offset** and the ciphertext hex. Send both.
4. **Decrypt**: enter the offset and ciphertext you received.

### Pad reuse prevention

Every byte range that has been used, to send or by a received message, is recorded with the pad in the PDDB.

- Encryption only takes bytes that no message has used and that lie beyond everything you have already sent, so this device never encrypts twice with the same pad byte, and never encrypts with bytes your correspondent has already used in a message you decrypted.
- The record is written and synced **before** the ciphertext (or plaintext) is shown. If the write fails, the result is withheld and the bytes stay marked as used in memory.
- Decrypting a message whose bytes you already used to send shows a reuse warning (the pad has been used twice and both messages are exposed). Overlap with a different received message is flagged too; decrypting the same message again is allowed.
- The list shows each pad's status (FRESH, IN USE, SPENT), direction (→ Forward, ← Reverse) and the longest message it can still encrypt.

The two-direction scheme protects you only if your correspondent also uses this app (or follows the same rule). Two people both sending from the start of the same pad would reuse it.

### Other behaviour

- **Fails closed.** If the TRNG returns an error, no pad is created ("TRNG error: nothing was created").
- Messages are printable ASCII typed on the device, up to the unused length of the pad. Decrypted bytes outside printable ASCII show as `?` with a note.
- Long ciphertext, plaintext and pad dumps are paged, never cut off.
- Typed plaintext, typed pad hex, results and on-screen pad dumps are wiped from the app's memory when you leave those screens, when another app comes to the front, and after 2 minutes without a key press. Pads themselves stay in memory while their basis is open; their bytes are wiped when a pad is deleted or the list is reloaded after a basis change.

## Keys

| Screen | Key | Action |
|---|---|---|
| Pad list | ↑ ↓ | Move |
| | Enter | View the whole pad (hex, offsets, use marks) |
| | E or F2 | Encrypt with the selected pad |
| | D or F3 | Decrypt with the selected pad |
| | G or F1 | Generate a new pad |
| | I | Import a pad |
| | X | Delete (asks Y to confirm) |
| | Backspace / F4 | Leave the app |
| Generate | type, ↑ ↓ | Name; switch between name and length |
| | ← → | Length −/+ 16 bytes |
| | Enter | Create |
| Import | ↑ ↓ | Name, role, hex fields |
| | ← → | Toggle role (on the role field) |
| | Enter | Import |
| Encrypt | type | Message |
| | Enter | Encrypt (uses pad bytes) |
| Decrypt | ↑ ↓ | Offset / ciphertext fields |
| | Enter | Decrypt |
| View / result | ↑ ↓, ← → or Space | Scroll a line, a page |
| | Enter | Back |
| Any text screen | Backspace | Delete a character; on an empty field, cancel |
| Any screen | F4 | Back / cancel |

The menu key `∴` opens the system menu; the app never sees it. In the pad dump, a trailing `S` marks a line with sent bytes, `R` received, `*` both.

## Storage

PDDB dictionary `otp.vault`, one key per pad named `p.<16 random hex>`, holding JSON `{"version":1, "name", "role", "key_hex", "spans":[{"start","len","used"}]}`.

- New pads go to the most recently unlocked basis (shown on the generate screen); an existing pad is only rewritten in its own basis.
- When a basis is locked or unlocked the list is reloaded, so pads from a locked basis disappear from memory and the screen.
- A pad that can't be parsed (or that a newer version wrote) is counted as unreadable and left untouched.
- Delete removes the pad's PDDB key and syncs. The PDDB does not overwrite old flash pages immediately, so this is not secure erasure.

## Limitations

- **No integrity.** A one-time pad gives secrecy only when the pad is truly random, as long as the message, kept secret and never reused. It does not detect tampering: anyone can flip bits of the ciphertext and the same bits of the plaintext flip. Ciphertext length reveals message length. There is no MAC (that would need extra pad bytes and a message format both sides agree on; not implemented).
- Pads are shared by reading hex off the screen and typing it in. There is no QR or USB export.
- Pad bytes come from the Precursor TRNG server (avalanche and ring-oscillator noise, conditioned in the server). The app checks for TRNG IPC errors; it can't test the noise source itself.
- Secrets are wiped from the app's own buffers where practical (`zeroize`). Copies made by GAM when drawing text, and transient buffers inside `serde_json` and the PDDB, are outside the app's control.
- The 0.1.0 keys `pads` / `next_id` are not migrated: that version never compiled, so no device has such data.
- Renode capture not yet run. `capture.py` is written but not executed; verification so far is the hosted build, clippy, lint and 42 host tests.

## Build and test

```bash
cd core && cargo test                                   # host tests
cd xous-dev-toolkit && bin/integrate --xous-root ~/xous-core --grade ../precursor-otp
cd ~/xous-core && cargo xtask run otp                    # hosted mode
```

Layout: `core/` (`otp-core`: pads, use tracking, hex, screen state machine; no Xous deps), `src/main.rs` (message routing), `src/app.rs` (drawing, PDDB, TRNG on `precursor-appkit`).

---

Made by Tyler Colby, [Colby's Data Movers, LLC](https://colbysdatamovers.com). Issues: [GitHub](https://github.com/tbcolby/precursor-otp/issues).

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
