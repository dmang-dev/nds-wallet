/*
 * Host-runnable crypto KAT harness for nds-wallet Phase 0.
 *
 * Same algorithm test vectors as the on-device self-test in
 * `../source/main.c`, but compiled with the system gcc so they run in
 * CI without needing devkitARM or an NDS emulator. The hash + HMAC +
 * PBKDF2 sources under `../source/` are pure ISO C with no libnds
 * includes, so if KATs pass here they pass on hardware.
 *
 * Each source file is compiled separately (see tests/Makefile) — we
 * don't #include the .c bodies into this driver because sha256.c and
 * sha512.c share macro names (CH/MAJ/BSIG/SSIG) and a static W[] array.
 *
 * Build: cd tests && make    (or: gcc -I../include -c ../source/*.c
 *                              && gcc run_kats.c *.o)
 * Run:   ./run_kats           (exit 0 = all pass, 1 = any fail)
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hashes.h"
#include "hmac.h"
#include "pbkdf2.h"

static int memeq(const void *a, const void *b, size_t n) {
    return memcmp(a, b, n) == 0;
}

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

static unsigned pass = 0u, total = 0u;
static void report(const char *label, int ok) {
    total++;
    if (ok) pass++;
    printf("  %s %s\n", ok ? "PASS" : "FAIL", label);
}

int main(void) {
    printf("nds-wallet Phase 0 KAT runner\n");
    printf("=============================\n\n");

    /* SHA-256("abc") */
    {
        uint8_t out[32], exp[32];
        hexdec("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp);
        hash_sha256((const uint8_t *)"abc", 3u, out);
        report("SHA-256(\"abc\")", memeq(out, exp, 32u));
    }
    /* SHA-512("abc") */
    {
        uint8_t out[64], exp[64];
        hexdec("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
               "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", exp);
        hash_sha512((const uint8_t *)"abc", 3u, out);
        report("SHA-512(\"abc\")", memeq(out, exp, 64u));
    }
    /* RIPEMD-160("abc") */
    {
        uint8_t out[20], exp[20];
        hexdec("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", exp);
        hash_ripemd160((const uint8_t *)"abc", 3u, out);
        report("RIPEMD-160(\"abc\")", memeq(out, exp, 20u));
    }
    /* HMAC-SHA256 RFC 4231 #1 */
    {
        uint8_t key[20], out[32], exp[32];
        memset(key, 0x0b, 20);
        hexdec("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", exp);
        hmac_sha256(key, 20u, (const uint8_t *)"Hi There", 8u, out);
        report("HMAC-SHA256 RFC 4231 #1", memeq(out, exp, 32u));
    }
    /* HMAC-SHA512 RFC 4231 #1 */
    {
        uint8_t key[20], out[64], exp[64];
        memset(key, 0x0b, 20);
        hexdec("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
               "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854", exp);
        hmac_sha512(key, 20u, (const uint8_t *)"Hi There", 8u, out);
        report("HMAC-SHA512 RFC 4231 #1", memeq(out, exp, 64u));
    }
    /* PBKDF2-HMAC-SHA512 BIP-39 trezor #1 */
    {
        static const char mnemonic[] =
            "abandon abandon abandon abandon abandon abandon "
            "abandon abandon abandon abandon abandon about";
        static const char salt[] = "mnemonicTREZOR";
        uint8_t out[64], exp[64];
        hexdec("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e534955"
               "31f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04", exp);
        pbkdf2_hmac_sha512((const uint8_t *)mnemonic, (uint16_t)strlen(mnemonic),
                           (const uint8_t *)salt,     (uint16_t)strlen(salt),
                           2048u, out, 64u);
        report("PBKDF2-HMAC-SHA512 BIP-39 #1", memeq(out, exp, 64u));
    }

    printf("\nresult: %u/%u PASS\n", pass, total);
    return (pass == total) ? 0 : 1;
}
