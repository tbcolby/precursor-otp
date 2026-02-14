# precursor-otp

TRNG-powered one-time pad for the [Precursor](https://precursor.dev) hardware platform.

## What This Is

A true one-time pad generator and encryption tool. Key material is generated from Precursor's hardware TRNG — quantum noise, not algorithms. When used correctly, a one-time pad is the only encryption system that is mathematically proven to be unbreakable.

## OTP Rules (for theoretical unbreakability)

1. **Key must be truly random** — TRNG provides this
2. **Key must be at least as long as the message** — enforced by the app
3. **Key must never be reused** — pad is marked USED after encryption
4. **Key must be kept secret** — stored in PDDB encrypted flash

## Features

- **Pad Generation** — create named pads with configurable length (16-512 bytes)
- **TRNG Key Material** — every byte from hardware quantum noise
- **XOR Encryption** — mathematically perfect secrecy
- **Hex Output** — ciphertext displayed as hex for easy transcription
- **Use Tracking** — pads marked USED after encryption to prevent reuse
- **Pad Destruction** — securely erase key material when done
- **PDDB Storage** — all pads encrypted at rest

## Controls

| Key | Action |
|-----|--------|
| ↑/↓ | Navigate pads |
| G | Generate new pad |
| E | Encrypt with selected pad |
| D | Decrypt with selected pad |
| X | Destroy pad |
| Enter | View pad details |
| ←/→ | Adjust length (in generate) |
| Menu (∴) | Back/quit |

## Build

```bash
cargo build -p otp --target riscv32imac-unknown-xous-elf
```

---

## Development

This app was developed using the methodology described in [xous-dev-toolkit](https://github.com/tbcolby/xous-dev-toolkit) — an LLM-assisted approach to Precursor app development on macOS ARM64.

---

## Author

Made by Tyler Colby — [Colby's Data Movers, LLC](https://colbysdatamovers.com)

Contact: [tyler@colbysdatamovers.com](mailto:tyler@colbysdatamovers.com) | [GitHub Issues](https://github.com/tbcolby/precursor-otp/issues)

---

## License

Licensed under the Apache License, Version 2.0.

See [LICENSE](LICENSE) for the full text.
