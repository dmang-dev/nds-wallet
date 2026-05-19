/*
 * hashes.h — one-shot hash signatures for the nds-wallet crypto layer.
 *
 * These three sources (sha256.c, sha512.c, ripemd160.c) are vendored
 * verbatim from `hash-bench-nds`, where they've been exercised against
 * NIST vectors and the algorithm tour. The signatures are intentionally
 * tiny — "hash this buffer, write the digest" — which keeps the wrapper
 * surface area minimal at the cost of one allocation per HMAC call
 * (concatenating the key-padded preamble with the message). Phase-0
 * scope; if hot-path performance ever matters we can refactor to a
 * streaming init/update/finalize. Today, BIP-39 PBKDF2 and BIP-32 child
 * derivation are the only callers, and both deal in messages under a
 * few hundred bytes.
 */
#ifndef HASHES_H
#define HASHES_H

#include <stdint.h>
#include <stddef.h>

/* No GBDK/SDCC bankswitching needed on NDS — define HBENCH_BANKED as a
 * no-op so the vendored .c files compile cleanly. */
#ifndef HBENCH_BANKED
#  define HBENCH_BANKED
#endif

void hash_sha256    (const uint8_t *data, uint16_t len, uint8_t out[32]);
void hash_sha512    (const uint8_t *data, uint16_t len, uint8_t out[64]);
void hash_ripemd160 (const uint8_t *data, uint16_t len, uint8_t out[20]);

#endif
