/*
 * PBKDF2-HMAC-SHA512.
 *
 * Specifically scoped to BIP-39's seed-derivation profile:
 *   - HMAC-SHA512 PRF (block length 64)
 *   - 2048 iterations (fixed by BIP-39)
 *   - 64-byte output (BIP-39 produces a 512-bit seed)
 *   - password = the normalized mnemonic
 *   - salt     = "mnemonic" || passphrase (passphrase may be empty)
 *
 * Other PBKDF2 callers in nds-wallet (the PIN-derived key for the
 * SRAM-encrypted seed) will reuse this with 100k iterations — same
 * algorithm, different iteration count parameter.
 */
#ifndef PBKDF2_H
#define PBKDF2_H

#include <stdint.h>

void pbkdf2_hmac_sha512(const uint8_t *password, uint16_t password_len,
                        const uint8_t *salt,     uint16_t salt_len,
                        uint32_t       iterations,
                        uint8_t       *out,      uint16_t out_len);

#endif
