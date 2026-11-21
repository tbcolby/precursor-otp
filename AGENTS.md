# One-Time Pad — agent notes

Rebuilt 2026-11-20 on `precursor-appkit` (strategy R from the portfolio
remediation plan). This is a one-time pad (XOR), not HOTP/TOTP. Read
`CLAUDE.md` for layout. Invariants with tests in `core/`:

- No pad byte is used to encrypt twice, or to encrypt after it was used
  for a received message (`Pad::next_send`).
- Pad use is persisted before ciphertext/plaintext is shown.
- A TRNG failure creates no pad.
- Key material never appears in `Debug` or logs; buffers are `Zeroizing`.
- Every screen exits on Backspace or F4.
