#include <stdio.h>
#include <stdlib.h>

/* Exercise digest edge cases without exporting a prehashed public API. */
#include "../p384.c"

static int test_sha384(void)
{
    static const uint8_t expected[48] = {
        0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b,
        0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6, 0x50, 0x07,
        0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63,
        0x1a, 0x8b, 0x60, 0x5a, 0x43, 0xff, 0x5b, 0xed,
        0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23,
        0x58, 0xba, 0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7
    };
    uint8_t digest[48];

    sha384((const uint8_t *)"abc", 3, digest);
    return memcmp(digest, expected, sizeof digest) == 0;
}

static int test_zero_scalar(void)
{
    uint8_t hash[48] = {0};
    uint8_t sig[P384_SIGNATURE_SIZE];

    /*
     * Use the P-384 generator for the public point and its x coordinate
     * for both r and s. With a zero digest representative this gives
     * u1 = 0 and u2 = 1, so verification should compare x(G) with r.
     */
    memcpy(sig, P384_G + 1, 48);
    memcpy(sig + 48, P384_G + 1, 48);
    if (!verify_digest(hash, sig, P384_G, sizeof P384_G)) {
        return 0;
    }
    br_i31_encode(hash, sizeof hash, P384_N);
    return verify_digest(hash, sig, P384_G, sizeof P384_G);
}

int main(void)
{
    if (!test_sha384()) {
        fputs("SHA-384 known-answer test failed\n", stderr);
        return EXIT_FAILURE;
    }
    if (!test_zero_scalar()) {
        fputs("Zero digest representative test failed\n", stderr);
        return EXIT_FAILURE;
    }
    puts("SHA-384 and digest reduction checks passed");
    return EXIT_SUCCESS;
}
