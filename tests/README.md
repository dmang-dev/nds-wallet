# tests/

Host-runnable known-answer-vector harness for the Phase 0 crypto core.

Identical test vectors to the on-device self-test in `../source/main.c`,
but driven by a desktop `main()` so CI can exercise them without devkitARM
or an NDS emulator.

## Run

```bash
cd tests
make check        # exit 1 on any KAT failure
```

## What it checks

- **SHA-256("abc")** — NIST FIPS 180-4 §B.1
- **SHA-512("abc")** — NIST FIPS 180-4 §C.1
- **RIPEMD-160("abc")** — Bosselaers/Preneel reference vectors
- **HMAC-SHA256** — RFC 4231 §4.2 test case 1
- **HMAC-SHA512** — RFC 4231 §4.2 test case 1
- **PBKDF2-HMAC-SHA512** — BIP-39 "abandon × 11 + about" / passphrase
  "TREZOR" / 2048 iterations (Trezor reference seed vector #1)

The PBKDF2 vector also doubles as the **first end-to-end gate** for
nds-wallet: that 64-byte seed feeds straight into BIP-32 master node
derivation in Phase 1. If this test passes, the Phase 1 work has a
known-good substrate to build on.
