#ifdef P384_TEST_M4
#include "m4/semihost.h"
#else
#include <stdio.h>
#endif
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

/* SEC 2 generator, plus independent affine arithmetic for x(2G) and n+2. */
static const uint8_t generator[P384_COMPRESSED_KEY_SIZE] = {
    0x03,
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e,
    0xf3, 0x20, 0xad, 0x74, 0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98,
    0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38, 0x55, 0x02, 0xf2, 0x5d,
    0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7
};
static const uint8_t order[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
    0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73
};
static const uint8_t twice_g[P384_COMPRESSED_KEY_SIZE] = {
    0x02,
    0x08, 0xd9, 0x99, 0x05, 0x7b, 0xa3, 0xd2, 0xd9, 0x69, 0x26, 0x00, 0x45,
    0xc5, 0x5b, 0x97, 0xf0, 0x89, 0x02, 0x59, 0x59, 0xa6, 0xf4, 0x34, 0xd6,
    0x51, 0xd2, 0x07, 0xd1, 0x9f, 0xb9, 0x6e, 0x9e, 0x4f, 0xe0, 0xe8, 0x6e,
    0xbe, 0x0e, 0x64, 0xf8, 0x5b, 0x96, 0xa9, 0xc7, 0x52, 0x95, 0xdf, 0x61
};

static int test_zero_scalar(void)
{
    uint8_t hash[48] = {0};
    uint8_t sig[P384_SIGNATURE_SIZE];

    /* r=s=x(G) and hash=0 give u1=0, u2=1 with Q=G. */
    memcpy(sig, generator + 1, 48);
    memcpy(sig + 48, generator + 1, 48);
    if (!verify_digest(hash, sig, generator, sizeof generator)) {
        return 0;
    }
    return verify_digest(order, sig, generator, sizeof generator);
}

static int test_doubling_and_infinity(void)
{
    uint8_t hash[48], sig[P384_SIGNATURE_SIZE], opposite[P384_COMPRESSED_KEY_SIZE];

    /* r=s=hash=x(2G) give u1=u2=1. G+G verifies, G-G is rejected. */
    memcpy(hash, twice_g + 1, sizeof hash);
    memcpy(sig, hash, sizeof hash);
    memcpy(sig + sizeof hash, hash, sizeof hash);
    memcpy(opposite, generator, sizeof opposite);
    opposite[0] ^= 1;
    return verify_digest(hash, sig, generator, sizeof generator)
        && !verify_digest(hash, sig, opposite, sizeof opposite);
}

static int test_projective_reduction(void)
{
    uint8_t hash[48] = {0};
    uint8_t sig[P384_SIGNATURE_SIZE] = {0};
    uint8_t key[P384_COMPRESSED_KEY_SIZE] = {3};
    memcpy(key + 1, order, sizeof order);
    key[48] += 2;  /* x = n+2 has roots on P-384. */
    sig[47] = sig[95] = 2;
    if (!verify_digest(hash, sig, key, sizeof key)) {
        return 0;
    }
    key[0] ^= 1;
    if (!verify_digest(hash, sig, key, sizeof key)) {
        return 0;
    }
    sig[47] = sig[95] = 3;
    return !verify_digest(hash, sig, key, sizeof key);
}

static int check_wnaf(const num scalar, unsigned width)
{
    int8_t digits[BITS + 1];
    int top = wnaf(digits, scalar, width);
    if (top < 0 || top > BITS || (top && !digits[top])) {
        return 0;
    }
    num decoded = {0};
    int last = BITS + (int)width;
    for (int i = BITS; i >= 0; --i) {
        int digit = digits[i];
        num_add(decoded, decoded, decoded);
        if (digit) {
            if (i > top || last - i < (int)width || digit % 2 == 0
                || abs(digit) >= (1 << (width - 1))) {
                return 0;
            }
            num magnitude = {(limb)abs(digit)};
            if (digit > 0) {
                num_add(decoded, decoded, magnitude);
            } else {
                num_sub(decoded, decoded, magnitude);
            }
            last = i;
        }
    }
    return num_equal(scalar, decoded);
}

#include "../../tests/digest_cases.h"

static int test_scalar_reduction(void)
{
    /* (-1)*(-R)/R = 1. Before final subtraction the result is n+1,
       with no carry beyond bit 383. Exercise both input aliases. */
    num one = {1}, a, b, out;
    num_sub(a, N, one);
    num_sub(b, N, ONE_MONT_N);
    scalar_mul(out, a, b);
    scalar_mul(a, a, b);
    num_sub(b, N, ONE_MONT_N);
    scalar_mul(b, b, b);
    return num_equal(out, one) && num_equal(a, one) && num_equal(b, ONE_MONT_N);
}

static int test_wnaf(void)
{
    num scalar = {0};
    for (unsigned i = 0; i < BITS; ++i) {
        size_t word = i / LIMB_BITS;
        scalar[word] |= (limb)1 << (i % LIMB_BITS);
        if (!check_wnaf(scalar, Q_WINDOW) || !check_wnaf(scalar, G_WINDOW)) {
            return 0;
        }
    }
    return 1;
}

#ifdef P384_COMPACT_FIELD
/* Compare the compact kernel with the independently generated field backend. */
#include "../vendor/fiat/p384_32.inc"

static int check_field_pair(const num a, const num b)
{
    num out, expected;
    fiat_p384_mul(expected, a, b);
    memcpy(out, a, sizeof out);
    fp_mul(out, out, b);
    if (!num_equal(out, expected)) {
        return 0;
    }
    memcpy(out, b, sizeof out);
    fp_mul(out, a, out);
    if (!num_equal(out, expected)) {
        return 0;
    }
    fiat_p384_square(expected, a);
    fp_sqr(out, a);
    if (!num_equal(out, expected)) {
        return 0;
    }
    fp_to_mont(out, a);
    fiat_p384_to_montgomery(expected, a);
    if (!num_equal(out, expected)) {
        return 0;
    }
    fp_from_mont(out, out);
    if (!num_equal(out, a)) {
        return 0;
    }
    fiat_p384_add(expected, a, b);
    fp_add(out, a, b);
    if (!num_equal(out, expected)) {
        return 0;
    }
    fiat_p384_sub(expected, a, b);
    fp_sub(out, a, b);
    if (!num_equal(out, expected)) {
        return 0;
    }
    fiat_p384_opp(expected, a);
    fp_neg(out, a);
    return num_equal(out, expected);
}

static void field_sample(num a, uint32_t *seed)
{
    for (size_t i = 0; i < LIMBS; ++i) {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 17;
        *seed ^= *seed << 5;
        a[i] = *seed;
    }
    if (num_cmp(a, P) >= 0) {
        num_sub(a, a, P);
    }
}

static int test_compact_field(void)
{
    num edges[] = {{0}, {1}, {0}, {0}, {UINT32_MAX}, {0, 1}, {0, 0, 0, 1}};
    num_sub(edges[2], P, edges[1]);
    num_sub(edges[3], edges[2], edges[1]);
    for (size_t i = 0; i < sizeof edges / sizeof edges[0]; ++i) {
        for (size_t j = 0; j < sizeof edges / sizeof edges[0]; ++j) {
            if (!check_field_pair(edges[i], edges[j])) {
                return 0;
            }
        }
    }

    uint32_t seed = UINT32_C(0x97b12f5b);
    for (size_t i = 0; i < 2048; ++i) {
        num a, b;
        field_sample(a, &seed);
        field_sample(b, &seed);
        if (!check_field_pair(a, b)) {
            return 0;
        }
    }
    return 1;
}
#endif

static void report(const char *message, int error)
{
#ifdef P384_TEST_M4
    (void)error;
    bm_write(message, strlen(message));
#else
    fputs(message, error ? stderr : stdout);
#endif
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (!test_x_boundary(order) || !test_image_alignment(generator, sizeof generator)) {
        report("Verification x boundary or image alignment failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_sha384()) {
        report("SHA-384 known-answer test failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_zero_scalar() || !test_order_boundary(generator, sizeof generator, order)) {
        report("Digest reduction test failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_doubling_and_infinity()) {
        report("Point doubling and infinity test failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_projective_reduction()) {
        report("Projective x = r+n test failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_key_validation() || !test_scalar_reduction()) {
        report("Key validation or scalar reduction test failed\n", 1);
        return EXIT_FAILURE;
    }
    if (!test_wnaf()) {
        report("Signed-window recoding test failed\n", 1);
        return EXIT_FAILURE;
    }
#ifdef P384_COMPACT_FIELD
    if (!test_compact_field()) {
        report("Compact field differential test failed\n", 1);
        return EXIT_FAILURE;
    }
    report("Compact field differential tests passed\n", 0);
#endif
    report("SHA-384, scalar recoding, and ECDSA edge cases passed\n", 0);
    return EXIT_SUCCESS;
}
