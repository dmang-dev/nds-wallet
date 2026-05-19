/*
 * Generic HMAC over one-shot SHA-X.
 *
 * Standard RFC 2104 construction:
 *   - If key > block_size, replace it with hash(key).
 *   - Pad key to block_size with zeros.
 *   - inner = hash((key XOR ipad) || msg)
 *   - HMAC  = hash((key XOR opad) || inner)
 *
 * We work with static scratch buffers sized for the SHA-512 block
 * (128 B), which fits both SHA-256 (64 B) and SHA-512. Inner allocation
 * limit is set by HMAC_MAX_INNER below — bumped up to fit BIP-32 child
 * derivations (37 bytes of message) and BIP-39 PBKDF2 inner messages
 * (salt + 4-byte counter, ~64 bytes typical).
 */
#include "hmac.h"
#include "hashes.h"

#include <string.h>

#define HMAC_MAX_BLOCK   128u  /* SHA-512 block */
#define HMAC_MAX_DIGEST   64u  /* SHA-512 digest */

/* Scratch space for the inner concatenation. 128 + max-message-size.
 * BIP-39 PBKDF2 inner message = salt(~80 B) + 4-byte counter; round to
 * a comfortable upper bound. */
#define HMAC_MAX_INNER   512u

static uint8_t s_key_block[HMAC_MAX_BLOCK];
static uint8_t s_inner_buf[HMAC_MAX_BLOCK + HMAC_MAX_INNER];
static uint8_t s_outer_buf[HMAC_MAX_BLOCK + HMAC_MAX_DIGEST];
static uint8_t s_inner_dig[HMAC_MAX_DIGEST];

void hmac_compute(hash_fn_t hash, uint16_t block_size, uint16_t digest_size,
                  const uint8_t *key, uint16_t key_len,
                  const uint8_t *msg, uint16_t msg_len,
                  uint8_t *out) {
    uint16_t i;

    /* Step 1: normalize the key to exactly block_size bytes. */
    memset(s_key_block, 0, block_size);
    if (key_len > block_size) {
        hash(key, key_len, s_key_block);    /* hash, then 0-pad */
    } else {
        memcpy(s_key_block, key, key_len);
    }

    /* Step 2: build inner = (k XOR ipad) || msg, then hash it. */
    for (i = 0; i < block_size; i++) s_inner_buf[i] = s_key_block[i] ^ 0x36u;
    memcpy(s_inner_buf + block_size, msg, msg_len);
    hash(s_inner_buf, (uint16_t)(block_size + msg_len), s_inner_dig);

    /* Step 3: build outer = (k XOR opad) || inner_digest, then hash. */
    for (i = 0; i < block_size; i++) s_outer_buf[i] = s_key_block[i] ^ 0x5Cu;
    memcpy(s_outer_buf + block_size, s_inner_dig, digest_size);
    hash(s_outer_buf, (uint16_t)(block_size + digest_size), out);
}

/* SHA-256/512 in hashes.h take a uint8_t out[N]; cast through to match
 * the hmac_compute callback signature. */
static void sha256_thunk(const uint8_t *d, uint16_t n, uint8_t *o) { hash_sha256(d, n, o); }
static void sha512_thunk(const uint8_t *d, uint16_t n, uint8_t *o) { hash_sha512(d, n, o); }

void hmac_sha256(const uint8_t *key, uint16_t key_len,
                 const uint8_t *msg, uint16_t msg_len,
                 uint8_t out[32]) {
    hmac_compute(sha256_thunk, 64u, 32u, key, key_len, msg, msg_len, out);
}

void hmac_sha512(const uint8_t *key, uint16_t key_len,
                 const uint8_t *msg, uint16_t msg_len,
                 uint8_t out[64]) {
    hmac_compute(sha512_thunk, 128u, 64u, key, key_len, msg, msg_len, out);
}
