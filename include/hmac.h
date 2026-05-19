/*
 * Generic HMAC implementation that wraps the one-shot SHA-256 /
 * SHA-512 functions from hashes.h. The design follows RFC 2104 and
 * piggy-backs on whatever underlying hash function is selected via
 * the block_size + digest_size parameters of `hmac_compute`.
 *
 * For nds-wallet:
 *   - HMAC-SHA256 backs Bitcoin BIP-32 child key derivation
 *     (HMAC-SHA256(parent_key || index)).
 *   - HMAC-SHA512 backs BIP-39 PBKDF2-SHA512 (mnemonic-to-seed), BIP-32
 *     master node derivation, and AES-CTR's intermediate keystream
 *     stretching for the encrypted SRAM seed.
 *
 * Convenience wrappers `hmac_sha256` / `hmac_sha512` are provided for
 * the common case so callers don't have to thread block/digest sizes.
 */
#ifndef HMAC_H
#define HMAC_H

#include <stdint.h>
#include <stddef.h>

/* Pointer to a one-shot hash. Matches the hashes.h signature. */
typedef void (*hash_fn_t)(const uint8_t *data, uint16_t len, uint8_t *out);

/* Generic HMAC. block_size = hash function's compression block (64 for
 * SHA-256, 128 for SHA-512). digest_size = output size (32 / 64). */
void hmac_compute(hash_fn_t hash, uint16_t block_size, uint16_t digest_size,
                  const uint8_t *key, uint16_t key_len,
                  const uint8_t *msg, uint16_t msg_len,
                  uint8_t *out);

/* Convenience: HMAC-SHA256 → 32-byte tag. */
void hmac_sha256(const uint8_t *key, uint16_t key_len,
                 const uint8_t *msg, uint16_t msg_len,
                 uint8_t out[32]);

/* Convenience: HMAC-SHA512 → 64-byte tag. */
void hmac_sha512(const uint8_t *key, uint16_t key_len,
                 const uint8_t *msg, uint16_t msg_len,
                 uint8_t out[64]);

#endif
