# One-Time Pad — Build Notes

## Architecture
- `core/` (`otp-core`, no Xous deps, host-tested): `Pad` with role
  (Forward sends from the start, Reverse from the end) and persistent used
  spans; hex; screen state machine `Ui` returning `Effect`s.
- Persist-before-reveal: encrypt/decrypt record the span, return
  `Effect::Persist`, and only `Ui::on_persisted(Ok)` reveals the result.
- `src/main.rs` routes GAM messages (template pattern); `src/app.rs` maps
  keys, performs effects via `appkit::store::Store`, draws with
  `appkit::screen::Screen`. TRNG via `appkit::rng::Trng::try_u32` (fail closed).
- One PDDB key per pad (`otp.vault` / `p.<16 hex>`); delete removes it.

## Test / gate
```bash
cd core && cargo test
cd ../xous-dev-toolkit && bin/integrate --xous-root <xous-core> --grade -v ../precursor-otp
```
