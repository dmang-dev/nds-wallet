/*
 * nds-wallet — Phase 0 self-test ROM.
 *
 * This is the foundation milestone described in DESIGN.md Phase 0:
 * project scaffold + the cryptographic primitives that every later
 * phase relies on (SHA-256, SHA-512, RIPEMD-160, HMAC-SHA256/SHA512,
 * PBKDF2-HMAC-SHA512). To prove correctness before we trust this code
 * with real keys in Phase 1+, every algorithm runs a known-answer
 * vector at boot and the result is shown on the bottom screen.
 *
 * What's intentionally NOT here (per DESIGN.md):
 *   - BIP-39 wordlist + mnemonic generation (Phase 1)
 *   - BIP-32 master key + child derivation (Phase 1)
 *   - secp256k1 (Phase 1+)
 *   - QR display (Phase 2)
 *   - PSBT parsing + signing (Phase 3)
 *   - Encrypted SRAM storage + PIN flow (Phase 4)
 *
 * Layout: top screen is reserved for status / fingerprint output;
 * bottom screen runs the test report. Once the report finishes the
 * console idles until A is pressed, then exits.
 */
#include <nds.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

#include "hashes.h"
#include "hmac.h"
#include "pbkdf2.h"

static PrintConsole topConsole;
static PrintConsole bottomConsole;

/* ---- helpers --------------------------------------------------------- */

static int memeq(const uint8_t *a, const uint8_t *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

/* Decode "deadbeef..." into bytes. Returns count of bytes written. */
static size_t hexdec(const char *hex, uint8_t *out) {
    size_t n = strlen(hex) / 2u, i;
    for (i = 0; i < n; i++) {
        unsigned hi = 0, lo = 0;
        char c1 = hex[i*2], c2 = hex[i*2 + 1];
        hi = (c1 <= '9') ? (unsigned)(c1 - '0') :
             (c1 <= 'F') ? (unsigned)(c1 - 'A' + 10) :
                           (unsigned)(c1 - 'a' + 10);
        lo = (c2 <= '9') ? (unsigned)(c2 - '0') :
             (c2 <= 'F') ? (unsigned)(c2 - 'A' + 10) :
                           (unsigned)(c2 - 'a' + 10);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n;
}

static unsigned s_pass = 0u;
static unsigned s_total = 0u;
static void report(const char *label, int ok) {
    s_total++;
    if (ok) s_pass++;
    consoleSelect(&bottomConsole);
    iprintf("  %s %s\n", ok ? "PASS" : "FAIL", label);
}

/* ---- test vectors ---------------------------------------------------- */
/*
 * SHA-256 "abc"
 *   ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
 * (NIST FIPS 180-4 §B.1)
 */
static void test_sha256(void) {
    uint8_t out[32];
    uint8_t exp[32];
    hexdec("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp);
    hash_sha256((const uint8_t *)"abc", 3u, out);
    report("SHA-256(\"abc\")", memeq(out, exp, 32u));
}

/*
 * SHA-512 "abc"
 *   ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a
 *   2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f
 * (NIST FIPS 180-4 §C.1)
 */
static void test_sha512(void) {
    uint8_t out[64];
    uint8_t exp[64];
    hexdec("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
           "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", exp);
    hash_sha512((const uint8_t *)"abc", 3u, out);
    report("SHA-512(\"abc\")", memeq(out, exp, 64u));
}

/*
 * RIPEMD-160("abc") = 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
 * (Bosselaers/Preneel original test vectors)
 */
static void test_ripemd160(void) {
    uint8_t out[20];
    uint8_t exp[20];
    hexdec("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", exp);
    hash_ripemd160((const uint8_t *)"abc", 3u, out);
    report("RIPEMD-160(\"abc\")", memeq(out, exp, 20u));
}

/*
 * HMAC-SHA256 (RFC 4231 §4.2)
 *   key = 20 x 0x0b, data = "Hi There"
 *   mac = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
 */
static void test_hmac_sha256(void) {
    uint8_t key[20];
    uint8_t out[32];
    uint8_t exp[32];
    memset(key, 0x0b, 20);
    hexdec("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", exp);
    hmac_sha256(key, 20u, (const uint8_t *)"Hi There", 8u, out);
    report("HMAC-SHA256 (RFC 4231 #1)", memeq(out, exp, 32u));
}

/*
 * HMAC-SHA512 (RFC 4231 §4.2)
 *   key = 20 x 0x0b, data = "Hi There"
 *   mac = 87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde
 *         daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854
 */
static void test_hmac_sha512(void) {
    uint8_t key[20];
    uint8_t out[64];
    uint8_t exp[64];
    memset(key, 0x0b, 20);
    hexdec("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
           "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", exp);
    hmac_sha512(key, 20u, (const uint8_t *)"Hi There", 8u, out);
    report("HMAC-SHA512 (RFC 4231 #1)", memeq(out, exp, 64u));
}

/*
 * PBKDF2-HMAC-SHA512 — BIP-39 mnemonic→seed test vector from the
 * Trezor reference set ("abandon abandon ... about"):
 *
 *   mnemonic   = "abandon abandon abandon abandon abandon abandon
 *                 abandon abandon abandon abandon abandon about"
 *   passphrase = "TREZOR"
 *   salt       = "mnemonic" || passphrase
 *   iterations = 2048
 *   seed (64B) = c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495
 *                531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463
 *                b04
 * (https://github.com/trezor/python-mnemonic/blob/master/vectors.json)
 */
static void test_pbkdf2_bip39(void) {
    static const char mnemonic[] =
        "abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon about";
    static const char salt[] = "mnemonicTREZOR";
    uint8_t out[64];
    uint8_t exp[64];
    hexdec("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e534955"
           "31f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", exp);
    pbkdf2_hmac_sha512((const uint8_t *)mnemonic, (uint16_t)strlen(mnemonic),
                       (const uint8_t *)salt,     (uint16_t)strlen(salt),
                       2048u, out, 64u);
    report("PBKDF2-HMAC-SHA512 (BIP-39 trezor #1)", memeq(out, exp, 64u));
}

/* ---- main ----------------------------------------------------------- */

int main(void) {
    videoSetMode(MODE_0_2D);
    videoSetModeSub(MODE_0_2D);
    vramSetBankA(VRAM_A_MAIN_BG);
    vramSetBankC(VRAM_C_SUB_BG);

    consoleInit(&topConsole,    3, BgType_Text4bpp, BgSize_T_256x256, 31, 0, true,  true);
    consoleInit(&bottomConsole, 3, BgType_Text4bpp, BgSize_T_256x256, 31, 0, false, true);

    consoleSelect(&topConsole);
    iprintf("\n  nds-wallet  Phase 0\n");
    iprintf("  ============================\n");
    iprintf("\n  Self-test ROM.\n");
    iprintf("  Verifies the crypto layer\n");
    iprintf("  that Phases 1-5 build on:\n");
    iprintf("\n");
    iprintf("    SHA-256, SHA-512,\n");
    iprintf("    RIPEMD-160,\n");
    iprintf("    HMAC-SHA256, HMAC-SHA512,\n");
    iprintf("    PBKDF2-HMAC-SHA512.\n");
    iprintf("\n  Report on bottom screen:\n");

    consoleSelect(&bottomConsole);
    iprintf("\n nds-wallet Phase 0 self-test\n");
    iprintf(" ----------------------------\n\n");

    test_sha256();
    test_sha512();
    test_ripemd160();
    test_hmac_sha256();
    test_hmac_sha512();
    /* PBKDF2 runs 2048 HMAC-SHA512 iterations; takes a noticeable
     * fraction of a second on the ARM946E. */
    iprintf("  ...running PBKDF2 (2048 iters)\n");
    test_pbkdf2_bip39();

    iprintf("\n result: %u/%u PASS\n",
            s_pass, s_total);
    if (s_pass == s_total) {
        iprintf("\n Foundation OK. Phases 1+\n  unblocked.\n");
    } else {
        iprintf("\n *** FAILURE — DO NOT BUILD\n  ON THIS FOUNDATION ***\n");
    }

    iprintf("\n A: exit");

    for (;;) {
        swiWaitForVBlank();
        scanKeys();
        if (keysDown() & KEY_A) break;
    }
    return 0;
}
