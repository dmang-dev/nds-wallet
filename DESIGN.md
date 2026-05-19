# nds-wallet — design doc

**Status**: design only. No code yet. Picks up in a future session.

**Working title**: `nds-wallet`. Goal: a Bitcoin *cold-storage* HD
wallet that runs on Nintendo DS / DS Lite hardware. Generates seeds,
derives addresses, displays receiving addresses + QR codes, signs PSBTs
imported via QR — all without WiFi or USB ever being touched.

The pitch: a $20 used DS Lite (with a $15 flashcart) makes a
cryptographically reasonable, fully air-gapped cold wallet. The
hardware is mature, the form factor is good (dual screen + buttons +
clamshell), it boots in two seconds, the battery lasts 10 hours, and
nothing about it phones home.

---

## Threat model

**In scope**:
- An attacker with physical access to your laptop / phone / hot wallet
- Network-level adversaries (ISP, public WiFi, malicious nodes)
- Supply-chain attacks against your hot-wallet software
- Forensic disk recovery of a compromised hot wallet

**Out of scope** (this is a $20 hobby project, not a hardware
security module):
- A determined attacker with physical access to the DS itself
- Side-channel attacks (power, EM emissions, timing) on the ARM946E
- Cold-boot RAM extraction
- Cartridge cloning / SRAM extraction with specialized tools
- Supply-chain attacks against devkitARM / libnds

**Assumed**: the DS hardware is benign (no malicious DSi/3DS firmware
sniffing the cart), and the user can physically secure the cart when
not in use.

This puts `nds-wallet` roughly at "better than a paper wallet, worse
than a hardware wallet with a secure element." Comparable to running
Electrum on an air-gapped laptop — but on a $35 device that looks
like a toy.

---

## What it does (user flow)

### Initial setup (one-time)
1. Power on the DS. Loader is the only thing on the cart.
2. Choose **"Generate new wallet"** from the menu.
3. Wallet shows 24 BIP-39 mnemonic words across two screens
   (12 + 12), with word-index labels.
4. User writes mnemonic on paper. Confirms by re-typing first / last
   word via on-screen alphabetic picker (4-way D-pad navigation).
5. Wallet sets a 4-digit PIN (top screen entry, bottom screen masked
   echo).
6. Encrypted seed is written to cart SRAM (8 KB / 256 KB / 1 MB
   depending on flashcart, but seed only needs ~32 B + encryption
   overhead).
7. Power off.

### Daily use — receiving
1. Power on, enter PIN.
2. Choose **"Show receive address"**. Wallet derives the next unused
   address from `m/84'/0'/0'/0/i` (BIP-84, native segwit) by default;
   user can switch to BIP-44 / BIP-49 / BIP-86 in settings.
3. Top screen shows address as text. Bottom screen shows QR code
   (rendered software-side, 256×192 fits up to ~33×33 modules
   comfortably).
4. User photographs the QR with a phone, or types the bech32 string
   into their watching wallet.

### Daily use — sending (PSBT round-trip)
1. On hot wallet (laptop / phone): construct unsigned PSBT using
   watching-only xpub.
2. Display PSBT as QR code on the hot wallet screen (most modern
   wallets — Sparrow, BlueWallet, Specter — do this).
3. On the DS: choose **"Sign transaction"**. Wallet activates the
   bottom-screen *touch-area camera input*... wait, the DS has no
   camera. **Alt: input QR via flashcart SD card** (see
   "Open question 2" below).
4. DS parses PSBT, shows outputs + amounts + fee on screen.
5. User confirms each output by pressing A.
6. DS signs all required inputs using secp256k1 ECDSA, produces
   signed PSBT, displays as QR code (potentially multi-frame /
   BBQr / UR2 for large transactions).
7. Hot wallet scans signed QR, broadcasts the transaction.

---

## Cryptographic primitives needed

Everything below is already implemented in `hash-bench-nds`, which is
where the algorithm sources for this project come from.

| Primitive | BIP / RFC | Notes |
|---|---|---|
| **SHA-256** | FIPS 180-4 | Address hashing (HASH160), PoW header hashing, PBKDF2 inner |
| **SHA-512** | FIPS 180-4 | HMAC-SHA512 for BIP-32 master / child derivation |
| **RIPEMD-160** | ISO/IEC 10118-3 | HASH160 second half (legacy + p2sh-segwit addresses) |
| **HMAC-SHA256** | RFC 2104 | PBKDF2 inner — already in hash-bench-nds |
| **HMAC-SHA512** | RFC 2104 | BIP-32 — **need to add to hash-bench-nds** (currently HMAC-SHA256 only) |
| **PBKDF2-HMAC-SHA512** | RFC 2898 / BIP-39 | Mnemonic → seed, 2048 iterations (BIP-39 standard) — **need to add, currently PBKDF2-HMAC-SHA256 only** |
| **Bech32 / Bech32m** | BIP-173 / BIP-350 | Address encoding (native segwit + taproot) |
| **Base58Check** | Bitcoin core | Legacy + p2sh-segwit address encoding |
| **secp256k1 scalar mult** | SEC 2 | Public key from private key |
| **secp256k1 ECDSA sign** | SEC 1 | Transaction signing — non-trivial; see implementation notes below |
| **secp256k1 ECDSA verify** | SEC 1 | For self-test only, not strictly required |

Stretch (BIP-340 / taproot):
| Primitive | BIP / RFC | Notes |
|---|---|---|
| **Schnorr sign** | BIP-340 | Taproot signing — uses same secp256k1 but different signature scheme |
| **Tagged hash** | BIP-340 | SHA-256-based domain separation for Schnorr |
| **Tap tweak** | BIP-341 | Public key tweaking for taproot |

### Implementation notes per primitive

**Hash functions**: drop in from `hash-bench-nds`. SHA-256 runs at
~280 KB/s on the 33 MHz ARM946E, SHA-512 at ~110 KB/s. PBKDF2-HMAC-
SHA512 at 2048 iterations should take ~50 ms — fine for BIP-39
seed derivation.

**HMAC-SHA512**: copy `hmac_sha256.c` template, swap SHA-256 for
SHA-512, block size 64 → 128, output 32 → 64. ~30 minutes of work.

**Bech32 / Bech32m**: pure C reference implementation exists in BIP
text. ~200 lines. Trivial.

**Base58Check**: needs bignum-style arithmetic (256-bit integer
divided by 58 repeatedly) but the input is exactly 21 bytes (1 version
+ 20 hash + 4 checksum), so a fixed 21-byte big-integer division
routine. ~100 lines.

**secp256k1 scalar multiplication**: this is the hard part.
- Field arithmetic in F_p where p = 2^256 - 2^32 - 977
- 256-bit numbers, modular multiplication, modular inversion
- Reference implementations (libsecp256k1) use ~2000 lines of careful
  C; for our purposes a slower-but-readable port is fine
- On ARM946E at 33 MHz, expect 1-3 seconds per scalar mult (for
  address derivation) and 2-5 seconds per ECDSA sign. Acceptable UX
  for cold-wallet usage.
- Consider porting `libsecp256k1`'s `secp256k1_ecmult_const` minus
  the precomputation table that doesn't fit in our RAM budget. Use
  the simple double-and-add ladder if needed.

**secp256k1 ECDSA**: scalar mult + a couple of modular operations on
the curve order n. The deterministic-k generation (RFC 6979) adds
HMAC-SHA256 invocations but those are cheap.

---

## Hardware budget

| Resource | DS / DS Lite | Used by this project |
|---|---|---|
| ARM9 main RAM | 4 MB | secp256k1 working space: ~100 KB; UI state: ~32 KB; rest free |
| ARM9 ITCM/DTCM | 32 KB total | could pin hot crypto loops here |
| ARM7 RAM | 96 KB | unused — could be used for true RNG harvesting |
| Cart SRAM (typical flashcart) | 8 KB - 1 MB | encrypted seed + xpub cache: ~256 B total |
| Display | 2× 256×192 16-bit | address text + QR rendering |
| Input | D-pad, ABXY, L/R, Start/Select, touch | menu navigation + word entry |
| Persistent storage on flashcart SD | up to 32 GB FAT32 | PSBT files via flashcart's libfat — see Open question 2 |

The DS has way more headroom than this project needs. The ARM946E is
sleeping for 99% of the wallet's lifetime; the wakeups are short and
non-realtime.

---

## Security architecture

### Seed at rest

The 32-byte BIP-39 seed never leaves cart SRAM in plaintext. On-device
encryption:

```
encrypted_seed = AES-CTR(key=KDF(PIN, salt), nonce=random_nonce, plaintext=seed)
```

Where `KDF` is **PBKDF2-HMAC-SHA512(PIN, salt, 100_000 iterations)`.
On 33 MHz ARM946E, 100k iterations of PBKDF2-HMAC-SHA512 takes
~2-3 seconds. Slow enough to make 4-digit PIN brute force take days,
fast enough that legitimate unlock is bearable.

Salt is 32 random bytes from RNG (see below), stored in plaintext
alongside the ciphertext.

### Seed in use

When a transaction is signed, the seed is briefly decrypted to RAM,
master xpriv derived, signing key derived, signature computed, then
**all working keys are wiped with `memset_s`-equivalent**. The plain
seed lives in RAM for under a second per signing operation.

Note: actually wiping memory on ARM946E requires `__attribute__((noinline))`
+ `memset` + an asm `dsb` barrier; volatile pointers alone aren't
enough because gcc can DCE the "wipe just before return" pattern. The
established cryptographic-C idiom (volatile-pointer pattern from
libsodium) ports cleanly to devkitARM.

### Randomness

This is the genuinely hard part on a deterministic console.

**Sources available**:
- DS RTC (Seiko RTC4513 / 4574, sub-second precision: ~1 ms via VRAM
  refresh count)
- Frame-counter at moment of user button press (VBlank counter
  modulo big prime)
- Microphone ambient noise (NDS has a mono mic, 8-bit @ 16 kHz —
  ~10 KB of noise per second, full of LSB entropy)
- Touch-screen X/Y at moments user touches it (variable last bit)
- WiFi chip's MAC address as a per-device personalization (not
  entropy, but a domain separator)
- *Optional*: cosmic-ray / die-leakage entropy by leaving the DS
  paused with the mic open for a few seconds

**Composition**: SHA-512(concat(all sources)) → 64 bytes of high-
entropy seed material. For BIP-39 24-word mnemonic we need 32 bytes
of entropy, so we have 2× safety margin.

**Self-test**: NIST SP 800-22 statistical battery probably overkill,
but at minimum the basic Frequency / Runs / Approximate Entropy tests
should pass on 1 MB of raw output. Build a `tests/rng_test.nds` ROM
that just dumps 1 MB of RNG output to flashcart SD for offline
analysis.

### Display-only confirmation

User MUST verify the receiving address visually against what the hot
wallet's QR scanner reads. The DS displays:
- Full bech32 address (62 chars for native segwit) split across both
  screens
- 4-character checksum prefix highlighted in green
- Optional: an emoji avatar deterministically derived from the
  address (helps spot last-digit swaps when comparing across devices)

Sending: every output address + amount is displayed for explicit
A-button confirmation. No multi-output transaction can be signed
without N user confirmations, where N = number of outputs.

---

## UI

```
┌─────────────────────────┐    (top screen)
│   nds-wallet v0.1       │
│                         │
│   bc1qxy2kgdygjr...      │
│       8q6n5w7l6js...     │
│                         │
│   addr #0  (BIP-84)     │
│   balance: --- (offline)│
└─────────────────────────┘
┌─────────────────────────┐    (bottom screen, touchscreen)
│  ▓▓ ▓▓  ▓▓ ▓▓▓▓▓ ▓ ▓    │
│  ▓  ▓▓▓ ▓ ▓ ▓ ▓ ▓▓ ▓▓   │  ← bech32 QR code, ~33x33 modules
│  ▓▓ ▓ ▓ ▓▓▓ ▓▓ ▓▓ ▓     │
│  ...                    │
│  ▓                      │
│                         │
│  A:next  B:prev  START: │
│  menu                   │
└─────────────────────────┘
```

Other screens: PIN entry, menu (Receive / Send / Settings / About),
mnemonic display, mnemonic confirmation, sign-PSBT detail review.

---

## Implementation phases

### Phase 0: foundation (~3-5 hours)
- Project scaffold: Makefile, build.bat, dual-PrintConsole boot
- Copy hash functions from hash-bench-nds: SHA-256, SHA-512,
  RIPEMD-160, HMAC-SHA256
- **Add** HMAC-SHA512, PBKDF2-HMAC-SHA512 (template from existing)
- Self-test ROM: hash all of the above against RFC test vectors

### Phase 1: address derivation, no signing (~5-8 hours)
- BIP-39 wordlist (2048 English words, ~16 KB rodata)
- BIP-39 mnemonic → seed (PBKDF2-HMAC-SHA512, 2048 iterations)
- BIP-32 master key + hardened/non-hardened child derivation
- secp256k1 scalar multiplication (slow but correct port)
- HASH160 = RIPEMD-160(SHA-256(pubkey))
- Bech32 encoding
- Display first 5 addresses for a known test mnemonic, verify they
  match `bx hd-new-private` / Sparrow output

### Phase 2: QR display + receive flow (~3-5 hours)
- Software QR code generator (port `nayuki/QR-Code-generator` C
  version, ~600 lines)
- 2-pixel-per-module rendering (33×33 → 66×66 pixels, fits on
  bottom screen with margin)
- Menu UI for "Show next receive address"

### Phase 3: PSBT import + signing (~8-12 hours)
- PSBT parser (BIP-174) — strict subset of fields we actually need
- Multi-frame QR ingest: see Open question 2; falling back to SD
  file via libfat is the conservative choice
- secp256k1 ECDSA signing with RFC 6979 deterministic k
- PSBT serialize with signatures attached
- Multi-frame QR output (BBQr or BCUR encoding)
- Hot-wallet pairing test: round-trip a real testnet transaction
  with Sparrow / BlueWallet

### Phase 4: encrypted storage + PIN (~4-6 hours)
- AES-CTR (use existing AES-CBC-MAC code base, swap mode)
- KDF (PBKDF2-HMAC-SHA512, 100k iterations, salt + PIN)
- SRAM read/write via libnds savefile API
- First-boot mnemonic generation flow
- PIN entry / change

### Phase 5: hardening (~ongoing)
- Constant-time scalar mult (current double-and-add is variable-time
  — fine for cold wallet but worth fixing)
- Side-channel hardening of address derivation
- Brick-resist tests: power off during seed write, etc.
- Maybe physical packaging: 3D-printed cart sleeve, sticker, etc.

**Realistic total budget**: ~25-35 hours of focused work for v0.1
that you'd actually trust your own coins to.

---

## Open questions for the next session

1. **PSBT-in transport.** The DS has no camera and no IR. Options:
   - **SD card via flashcart libfat**: simplest, just write `tx.psbt`
     from the laptop, swap card into DS slot. Works on any DSi /
     R4-class flashcart. Air-gap is preserved because the SD card
     never touches the network and the DS never touches the network.
   - **GBA slot link cable**: a totally air-gapped wire protocol
     between two DSes (or one DS + one GBA). Niche, but cool.
   - **GameLink-style sound encoding**: laptop emits modulated audio
     tones, DS mic decodes. Cool but slow + unreliable.
   - **Manual entry**: type PSBT bytes in hex. Awful UX.
   
   Default: SD via libfat.

2. **PSBT-out transport.** QR is the universal answer. The DS bottom
   screen at 256×192 fits a 41-version QR (~3 KB of data per frame
   at low error correction) — most modest PSBTs fit in one frame;
   complex multi-input multisig might need 2-3 frame BBQr.

3. **secp256k1 implementation choice**:
   - Port `libsecp256k1` (~ relatively heavy, depends on extensive
     precomputation tables — table size is ~64 KB which fits but
     limits other features)
   - Port `micro-ecc` (~much smaller, but only does general SEC
     curves — secp256k1's special prime field optimizations not
     applied)
   - Roll our own based on textbook formulas (educational but
     security risk)
   - Use whatever ships in `mbedtls` if anyone's ported it to NDS
   
   Default: `libsecp256k1` with reduced precomputation table
   (`USE_ECMULT_STATIC_PRECOMPUTATION` off, accept slowdown).

4. **Multi-account UI.** BIP-32 supports unlimited accounts.
   Display first 10 by default, "+ More accounts" submenu for the
   rest? Or scroll wheel?

5. **What goes in SRAM vs nowhere persistent.**
   - Encrypted seed: SRAM (committed)
   - Address cache (last 20 derived for fast display): SRAM
   - PSBT history (last 10 signed): SD card via libfat, optional
   - User preferences: SRAM
   
   Be conservative; SRAM corruption from a dying coin-cell battery
   is a real risk on old flashcarts.

6. **Testnet first.** v0.1 should default to testnet
   (`m/84'/1'/0'/0/i`) with a clearly-yellow theme. v0.2 unlocks
   mainnet behind a "you sure?" confirmation.

7. **Watch-only export.** Wallet should expose `xpub` via QR on
   first run for pairing with a desktop watching wallet (Sparrow,
   etc.). xpub alone leaks no private material.

---

## What's NOT in scope (v0.1)

- Multisig (BIP-67, BIP-174 multi-party — Phase 5+ stretch)
- Coin selection / fee estimation — let the hot wallet do that
- Lightning Network — DS doesn't have the network for it anyway
- Alt-curves (Ed25519, X25519) — Bitcoin-only for v0.1
- Multi-asset support (Ethereum, etc.) — way out of scope
- Cellular / WiFi connectivity of any kind — design goal is
  airgap-by-construction
- Anything that requires the DS to maintain wall-clock time
  reliably (the RTC is OK but coin-cell drains in ~5 years)

---

## Reference resources to revisit next session

- BIP-32 (HD wallets): https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
- BIP-39 (mnemonic): https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
- BIP-84 (native segwit derivation): https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki
- BIP-173 (bech32): https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki
- BIP-174 (PSBT v0): https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
- BIP-340 (Schnorr/taproot): https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
- RFC 6979 (deterministic ECDSA): https://datatracker.ietf.org/doc/html/rfc6979
- libsecp256k1: https://github.com/bitcoin-core/secp256k1
- micro-ecc: https://github.com/kmackay/micro-ecc
- nayuki/QR-Code-generator: https://github.com/nayuki/QR-Code-generator
- hash-bench-nds (algorithm sources): https://github.com/dmang-dev/hash-bench-nds
- DS hardware reference: https://problemkaputt.de/gbatek.htm
- libnds savefile API: https://devkitpro.org/wiki/libnds/Save_files

---

## Prior art (for inspiration / lessons learned)

- **Trezor One** — STM32-based, similar UI philosophy (button-confirm
  every output). Open source. Their secp256k1 port is what
  libsecp256k1 was upstreamed from.
- **Coldcard** — ATmega + secure element. Air-gapped via SD card or
  QR. Strong threat model documentation.
- **SeedSigner** — Raspberry Pi Zero + camera + screen. Open source
  Python. Almost the same UX as proposed here, but with a camera
  for QR input.
- **Krux** — M5StickC / M5StickV ESP32-based, similar
  scope-limitation philosophy.

The NDS adds two things none of those have: native physical
buttons (no touch typing), and dual screens (verification + entry
side-by-side without scrolling).

---

## Pick-up checklist for next session

When resuming this, the first 30 minutes should be:

1. Stand up a `nds-wallet` repo scaffolded from `hash-bench-nds`:
   `cp -r hash-bench-nds nds-wallet && cd nds-wallet && rm -rf .git && git init`
2. Strip the bench-specific UI from `source/main.c`, keep the dual-
   console init. Replace with a minimal "Hello, world" wallet boot
   that prints `nds-wallet v0.0` on the top screen.
3. Verify `make` still builds against devkitARM + libnds.
4. THEN start Phase 0 work: copy SHA-512 + HMAC-SHA256 from
   hash-bench-nds, write HMAC-SHA512, write PBKDF2-HMAC-SHA512.
5. Run the BIP-39 RFC test vectors through the new PBKDF2-HMAC-
   SHA512 implementation as the first sanity check that everything
   builds and runs correctly.

If anything blocks at step 4 (e.g., PBKDF2-HMAC-SHA512 doesn't match
the BIP-39 reference vectors), the issue is almost certainly in the
HMAC-SHA512 block-size handling (128 not 64) — that's the most
common porting bug for this primitive.
