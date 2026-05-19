/*
 * PBKDF2-HMAC-SHA512 (PKCS #5, RFC 8018).
 *
 *   F(P, S, c, i) = U_1 XOR U_2 XOR ... XOR U_c
 *   U_1           = PRF(P, S || INT(i))
 *   U_j           = PRF(P, U_{j-1})
 *   DK            = T_1 || T_2 || ... || T_l
 *
 * where INT(i) is i encoded as a 4-byte big-endian integer (RFC 8018
 * §5.2 step 3), l = ceil(dk_len / hash_len), and the final block is
 * truncated to dk_len.
 *
 * For BIP-39: c = 2048, dk_len = 64 (so l = 1, the loop runs exactly
 * one block). Generalized here so the same routine handles the
 * 100k-iteration PIN-stretching path in Phase 4 too.
 */
#include "pbkdf2.h"
#include "hmac.h"

#include <string.h>

#define HMAC_OUT 64u  /* SHA-512 digest length */

/* Scratch space — single block at a time, no malloc. */
static uint8_t s_U[HMAC_OUT];
static uint8_t s_T[HMAC_OUT];

/* Compose salt||INT(i) into a scratch buffer that hmac_sha512 can
 * consume in one shot. INT(i) is 4 bytes big-endian. */
static uint8_t s_salt_buf[512u];

void pbkdf2_hmac_sha512(const uint8_t *password, uint16_t password_len,
                        const uint8_t *salt,     uint16_t salt_len,
                        uint32_t       iterations,
                        uint8_t       *out,      uint16_t out_len) {
    uint16_t blocks = (uint16_t)((out_len + HMAC_OUT - 1u) / HMAC_OUT);
    uint16_t b, j, k;

    for (b = 1u; b <= blocks; b++) {
        /* Build S || INT(b). */
        memcpy(s_salt_buf, salt, salt_len);
        s_salt_buf[salt_len    ] = (uint8_t)(b >> 24u);
        s_salt_buf[salt_len + 1] = (uint8_t)(b >> 16u);
        s_salt_buf[salt_len + 2] = (uint8_t)(b >>  8u);
        s_salt_buf[salt_len + 3] = (uint8_t)(b);

        /* U_1 = PRF(P, S || INT(b)) */
        hmac_sha512(password, password_len,
                    s_salt_buf, (uint16_t)(salt_len + 4u),
                    s_U);
        memcpy(s_T, s_U, HMAC_OUT);

        /* U_j = PRF(P, U_{j-1}), T XOR= U_j */
        for (j = 1u; j < iterations; j++) {
            hmac_sha512(password, password_len, s_U, HMAC_OUT, s_U);
            for (k = 0; k < HMAC_OUT; k++) s_T[k] ^= s_U[k];
        }

        /* Append T to output, truncating the final block. */
        uint16_t this_block = HMAC_OUT;
        if (b == blocks) {
            uint16_t already = (uint16_t)((b - 1u) * HMAC_OUT);
            this_block = (uint16_t)(out_len - already);
        }
        memcpy(out + (b - 1u) * HMAC_OUT, s_T, this_block);
    }
}
