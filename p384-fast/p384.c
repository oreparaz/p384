/* Variable-time ECDSA verification of public inputs only. */
#include "p384.h"

#include <string.h>

#if defined(P384_COMPACT_FIELD) && defined(P384_USE_ASM)
#error "The compact field option uses the portable backend"
#endif

#define FIAT_P384_NO_ASM
#if defined(__SIZEOF_INT128__) && !defined(P384_FORCE_32BIT) && !defined(P384_COMPACT_FIELD)
#include "vendor/fiat/p384_64.inc"
typedef uint64_t limb;
typedef fiat_p384_uint128 wide;
#define WORD64(lo, hi) (((uint64_t)(hi) << 32) | (lo))
#define W(lo, hi) WORD64(lo, hi)
#define N0 WORD64(N0_LO, N0_HI)
enum { LIMB_BITS = 64 };
#else
#ifndef P384_COMPACT_FIELD
#include "vendor/fiat/p384_32.inc"
#endif
typedef uint32_t limb;
typedef uint64_t wide;
#define W(lo, hi) (lo), (hi)
#define N0 ((limb)N0_LO)
enum { LIMB_BITS = 32 };
#endif

enum { BITS = 384, LIMBS = BITS / LIMB_BITS };
typedef limb num[LIMBS];
typedef struct { num x, y; } affine;
typedef struct { num x, y, z; } jacobian;

#include "precomputed.inc"
#undef W

#include "sha384.inc"

/* Bound the explicit read-only data even on platforms that copy it into RAM. */
typedef char rodata_budget[
    sizeof(G_TABLE) + sizeof(P) + sizeof(N) + sizeof(P_MINUS_N)
    + sizeof(ONE_MONT_P) + sizeof(ONE_MONT_N) + sizeof(B_MONT)
#ifdef P384_COMPACT_FIELD
    + sizeof(R2_MOD_P) + 2 * sizeof(num) /* field zero and ordinary one */
#endif
    + sizeof(IV384) + sizeof(K) <= 8192 ? 1 : -1];

#ifndef P384_COMPACT_FIELD
#define fp_add fiat_p384_add
#define fp_sub fiat_p384_sub
#define fp_neg fiat_p384_opp
#define fp_from_mont fiat_p384_from_montgomery
#define fp_to_mont fiat_p384_to_montgomery
#endif

#ifdef P384_USE_ASM
typedef char asm_num_layout[sizeof(limb) == 8 && sizeof(num) == 48 ? 1 : -1];
typedef char asm_point_layout[sizeof(affine) == 96 && sizeof(jacobian) == 144 ? 1 : -1];

extern void p384_fast_bignum_montmul_p384_alt(num out, const num a, const num b);
extern void p384_fast_bignum_montsqr_p384_alt(num out, const num a);
extern void p384_fast_p384_montjdouble_alt(jacobian *out, const jacobian *p);
extern void p384_fast_p384_montjmixadd_alt(jacobian *out, const jacobian *p,
                                         const affine *a);

#define fp_mul p384_fast_bignum_montmul_p384_alt
#define fp_sqr p384_fast_bignum_montsqr_p384_alt
#elif !defined(P384_COMPACT_FIELD)
#define fp_mul fiat_p384_mul
#define fp_sqr fiat_p384_square
#endif

static void load_be(num out, const uint8_t in[SCALAR_SIZE])
{
    for (size_t i = 0; i < LIMBS; ++i) {
        size_t offset = (LIMBS - 1 - i) * sizeof(limb);
        out[i] = sizeof(limb) == 8 ? (limb)br_dec64be(in + offset)
                                  : (limb)br_dec32be(in + offset);
    }
}

static int num_zero(const num a)
{
    limb bits = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        bits |= a[i];
    }
    return bits == 0;
}

static int num_equal(const num a, const num b)
{
    return memcmp(a, b, sizeof(num)) == 0;
}

static int num_cmp(const num a, const num b)
{
    for (size_t i = LIMBS; i-- > 0;) {
        if (a[i] != b[i]) {
            return a[i] > b[i] ? 1 : -1;
        }
    }
    return 0;
}

static limb num_add(num out, const num a, const num b)
{
    limb carry = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        wide sum = (wide)a[i] + b[i] + carry;
        out[i] = (limb)sum;
        carry = (limb)(sum >> LIMB_BITS);
    }
    return carry;
}

static limb num_sub(num out, const num a, const num b)
{
    limb borrow = 0;
    for (size_t i = 0; i < LIMBS; ++i) {
        wide diff = (wide)a[i] - b[i] - borrow;
        out[i] = (limb)diff;
        borrow = (limb)(diff >> (2 * LIMB_BITS - 1));
    }
    return borrow;
}

#ifdef P384_COMPACT_FIELD
#include "field_compact.inc"
#endif

static void num_shift_right(num a, limb top_bit)
{
    for (size_t i = LIMBS; i-- > 0;) {
        limb low_bit = a[i] & 1;
        a[i] = (a[i] >> 1) | (top_bit << (LIMB_BITS - 1));
        top_bit = low_bit;
    }
}

static void halve_mod_n(num a)
{
    limb carry = 0;
    if (a[0] & 1) {
        carry = num_add(a, a, N);
    }
    num_shift_right(a, carry);
}

/*
 * Binary extended GCD for 0 < a < n. Maintain u*R = a*x and v*R = a*y
 * modulo n, with R = 2^384. The two values meet at gcd(a,n) = 1,
 * so x then gives the inverse in Montgomery representation.
 */
static void scalar_inverse_mont(num out, const num a)
{
    num u, v, x, y = {0};
    memcpy(u, a, sizeof u);
    memcpy(v, N, sizeof v);
    memcpy(x, ONE_MONT_N, sizeof x);

    for (;;) {
        while (!(u[0] & 1)) {
            num_shift_right(u, 0);
            halve_mod_n(x);
        }
        while (!(v[0] & 1)) {
            num_shift_right(v, 0);
            halve_mod_n(y);
        }
        int cmp = num_cmp(u, v);
        if (!cmp) {
            memcpy(out, x, sizeof x);
            return;
        }
        if (cmp > 0) {
            num_sub(u, u, v);
            if (num_sub(x, x, y)) {
                num_add(x, x, N);
            }
        } else {
            num_sub(v, v, u);
            if (num_sub(y, y, x)) {
                num_add(y, y, N);
            }
        }
    }
}

/* Coarsely integrated operand scanning Montgomery multiplication modulo n.
 * Each round adds a*b[i], then cancels the low limb before shifting it out.
 * With a,b < n the accumulator after each round is less than 2n.
 */
static void scalar_mul(num out, const num a, const num b)
{
    limb t[LIMBS + 1] = {0};
    for (size_t i = 0; i < LIMBS; ++i) {
        limb carry = 0;
        for (size_t j = 0; j < LIMBS; ++j) {
            wide acc = (wide)a[j] * b[i] + t[j] + carry;
            t[j] = (limb)acc;
            carry = (limb)(acc >> LIMB_BITS);
        }
        wide top = (wide)t[LIMBS] + carry;
        limb factor = t[0] * N0;
        carry = (limb)(((wide)factor * N[0] + t[0]) >> LIMB_BITS);
        for (size_t j = 1; j < LIMBS; ++j) {
            wide acc = (wide)factor * N[j] + t[j] + carry;
            t[j - 1] = (limb)acc;
            carry = (limb)(acc >> LIMB_BITS);
        }
        top += carry;
        t[LIMBS - 1] = (limb)top;
        t[LIMBS] = (limb)(top >> LIMB_BITS);
    }
    if (t[LIMBS] || num_cmp(t, N) >= 0) {
        num_sub(t, t, N);
    }
    memcpy(out, t, sizeof(num));
}

static void square_n(num out, const num a, unsigned n)
{
    fp_sqr(out, a);
    for (unsigned i = 1; i < n; ++i) {
        fp_sqr(out, out);
    }
}

/* (p+1)/4 in binary consists of 255 ones, a zero, 32 ones,
 * 63 zeros, a one and 30 zeros. Build the runs by repeated squaring.
 */
static void fp_sqrt_candidate(num out, const num a)
{
    num t, x2, x3, x31, x32, x255;
    fp_sqr(x2, a);
    fp_mul(x2, x2, a);                         /* a^(2^2 - 1) */
    fp_sqr(x3, x2);
    fp_mul(x3, x3, a);                         /* a^(2^3 - 1) */
    square_n(t, x3, 3);
    fp_mul(t, t, x3);                          /* 6 ones */
    square_n(x31, t, 6);
    fp_mul(t, t, x31);                         /* 12 ones */
    square_n(t, t, 3);
    fp_mul(t, t, x3);                          /* 15 ones */
    square_n(x31, t, 15);
    fp_mul(t, t, x31);                         /* 30 ones */
    fp_sqr(x31, t);
    fp_mul(x31, x31, a);
    fp_sqr(x32, x31);
    fp_mul(x32, x32, a);
    square_n(t, x32, 31);
    fp_mul(t, t, x31);                         /* 63 ones */
    square_n(x255, t, 63);
    fp_mul(t, t, x255);                        /* 126 ones */
    square_n(x255, t, 126);
    fp_mul(t, t, x255);                        /* 252 ones */
    square_n(x255, t, 3);
    fp_mul(x255, x255, x3);
    square_n(t, x255, 33);
    fp_mul(t, t, x32);
    square_n(t, t, 64);
    fp_mul(t, t, a);
    square_n(out, t, 30);
}

/* SEC 1 compressed and uncompressed encodings, with canonical coordinates.
 * P-384 has cofactor 1, so an affine point on the curve is in the group.
 */
static int decode_key(affine *out, const uint8_t *key, size_t len)
{
    int compressed = len == P384_COMPRESSED_KEY_SIZE;
    if (compressed ? (key[0] != 2 && key[0] != 3) : key[0] != 4) {
        return 0;
    }
    num x, y, rhs, t;
    load_be(x, key + 1);
    if (num_cmp(x, P) >= 0) {
        return 0;
    }
    fp_to_mont(out->x, x);
    fp_sqr(rhs, out->x);
    fp_add(t, out->x, out->x);
    fp_add(t, t, out->x);
    fp_mul(rhs, rhs, out->x);
    fp_sub(rhs, rhs, t);
    fp_add(rhs, rhs, B_MONT);                   /* x^3 - 3x + b */

    if (compressed) {
        fp_sqrt_candidate(out->y, rhs);
        fp_from_mont(y, out->y);
        if ((y[0] & 1) != (key[0] & 1)) {
            if (num_zero(y)) {
                return 0;
            }
            fp_neg(out->y, out->y);
        }
    } else {
        load_be(y, key + 1 + SCALAR_SIZE);
        if (num_cmp(y, P) >= 0) {
            return 0;
        }
        fp_to_mont(out->y, y);
    }
    fp_sqr(t, out->y);
    return num_equal(t, rhs);
}

/* EFD dbl-2001-b for a = -3. Z = 0 represents infinity. */
static void point_double(jacobian *p)
{
#ifdef P384_USE_ASM
    p384_fast_p384_montjdouble_alt(p, p);
#else
    num delta, gamma, beta, alpha, t;
    fp_sqr(delta, p->z);
    fp_sqr(gamma, p->y);
    fp_mul(beta, p->x, gamma);
    fp_sub(alpha, p->x, delta);
    fp_add(t, p->x, delta);
    fp_mul(alpha, alpha, t);
    fp_add(t, alpha, alpha);
    fp_add(alpha, alpha, t);
    fp_add(p->z, p->y, p->z);
    fp_sqr(p->z, p->z);
    fp_sub(p->z, p->z, gamma);
    fp_sub(p->z, p->z, delta);

    fp_add(beta, beta, beta);
    fp_add(beta, beta, beta);
    fp_add(t, beta, beta);
    fp_sqr(p->x, alpha);
    fp_sub(p->x, p->x, t);
    fp_sub(beta, beta, p->x);
    fp_mul(p->y, alpha, beta);
    fp_sqr(gamma, gamma);
    fp_add(gamma, gamma, gamma);
    fp_add(gamma, gamma, gamma);
    fp_add(gamma, gamma, gamma);
    fp_sub(p->y, p->y, gamma);
#endif
}

static void point_mix_add(jacobian *p, const affine *a)
{
#ifdef P384_USE_ASM
    jacobian sum;
    p384_fast_p384_montjmixadd_alt(&sum, p, a);
    /* Equal inputs give H = R = 0 in the assembly formula, hence
     * X = Z = 0. Inverse inputs give H = 0, R != 0 and X = R^2 != 0.
     */
    if (num_zero(sum.z) && num_zero(sum.x)) {
        point_double(p);
    } else {
        *p = sum;
    }
#else
    if (num_zero(p->z)) {
        memcpy(p->x, a->x, sizeof(num));
        memcpy(p->y, a->y, sizeof(num));
        memcpy(p->z, ONE_MONT_P, sizeof(num));
        return;
    }
    /* Mixed Jacobian addition, with H = U2-X1 and R = S2-Y1. */
    num zz, h, r;
    fp_sqr(zz, p->z);
    fp_mul(h, a->x, zz);
    fp_mul(r, a->y, p->z);
    fp_mul(r, r, zz);
    fp_sub(h, h, p->x);
    fp_sub(r, r, p->y);
    if (num_zero(h)) {
        if (num_zero(r)) {
            point_double(p);
        } else {
            memset(p, 0, sizeof *p);
        }
        return;
    }
    num hh, hhh, v;
    fp_sqr(hh, h);
    fp_mul(hhh, h, hh);
    fp_mul(v, p->x, hh);
    fp_sqr(p->x, r);
    fp_sub(p->x, p->x, hhh);
    fp_sub(p->x, p->x, v);
    fp_sub(p->x, p->x, v);
    fp_sub(v, v, p->x);
    fp_mul(v, v, r);
    fp_mul(hhh, p->y, hhh);
    fp_sub(p->y, v, hhh);
    fp_mul(p->z, p->z, h);
#endif
}

enum { Q_WINDOW = 2 };

/* Windowed non-adjacent form. Nonzero digits are signed and odd, and
 * at least width-1 zero digits follow each nonzero digit.
 */
static int wnaf(int8_t digits[BITS + 1], const num s, unsigned width)
{
    unsigned carry = 0;
    int last = 0;
    memset(digits, 0, BITS + 1);
    for (unsigned i = 0; i < BITS;) {
        unsigned word = i / LIMB_BITS;
        unsigned shift = i % LIMB_BITS;
        limb bits = s[word] >> shift;
        if ((bits & 1) == carry) {
            ++i;
            continue;
        }
        if (shift > LIMB_BITS - width && word + 1 < LIMBS) {
            bits |= s[word + 1] << (LIMB_BITS - shift);
        }
        unsigned digit = ((unsigned)bits + carry) & ((1u << width) - 1);
        carry = digit >> (width - 1);
        digits[i] = (int8_t)((int)digit - (int)(carry << width));
        last = (int)i;
        i += width;
    }
    if (carry) {
        digits[BITS] = 1;
        last = BITS;
    }
    return last;
}

static void add_generator_digit(jacobian *out, int digit)
{
    if (digit > 0) {
        point_mix_add(out, &G_TABLE[(unsigned)digit / 2]);
    } else if (digit < 0) {
        affine negated = G_TABLE[(unsigned)-digit / 2];
        fp_neg(negated.y, negated.y);
        point_mix_add(out, &negated);
    }
}

static void mul_add(jacobian *out, const num u1, const num u2, const affine *q)
{
    /* Width two uses only Q and -Q, with no per-key multiple table. */
    affine minus_q = *q;
    fp_neg(minus_q.y, minus_q.y);
    int8_t g_digits[BITS + 1], q_digits[BITS + 1];
    int g_top = wnaf(g_digits, u1, G_WINDOW);
    int q_top = wnaf(q_digits, u2, Q_WINDOW);

    memset(out, 0, sizeof *out);
    int top = g_top > q_top ? g_top : q_top;
    for (int i = top; ; --i) {
        add_generator_digit(out, g_digits[i]);
        if (q_digits[i]) {
            point_mix_add(out, q_digits[i] > 0 ? q : &minus_q);
        }
        if (i == 0) {
            break;
        }
        point_double(out);
    }
}

static int verify_digest(const uint8_t hash[SHA384_SIZE], const uint8_t *sig,
                         const uint8_t *key, size_t key_len)
{
    num r, s, inverse, u1, u2;
    load_be(r, sig);
    load_be(s, sig + SCALAR_SIZE);
    if (num_zero(r) || num_zero(s) || num_cmp(r, N) >= 0 || num_cmp(s, N) >= 0) {
        return 0;
    }
    affine q;
    if (!decode_key(&q, key, key_len)) {
        return 0;
    }

    scalar_inverse_mont(inverse, s);
    load_be(u1, hash);
    if (num_cmp(u1, N) >= 0) {                 /* hash < 2^384 < 2n */
        num_sub(u1, u1, N);
    }
    scalar_mul(u1, u1, inverse);
    scalar_mul(u2, r, inverse);

    jacobian result;
    mul_add(&result, u1, u2, &q);
    if (num_zero(result.z)) {
        return 0;
    }

    /* Compare projective X with r*Z^2. Because p < 2n, the only
     * other candidate for the affine x coordinate is r+n, if r+n < p.
     */
    num zz, x;
    fp_sqr(zz, result.z);
    fp_to_mont(x, r);
    fp_mul(x, x, zz);
    if (num_equal(result.x, x)) {
        return 1;
    }
    if (num_cmp(r, P_MINUS_N) >= 0) {
        return 0;
    }
    num_add(r, r, N);
    fp_to_mont(x, r);
    fp_mul(x, x, zz);
    return num_equal(result.x, x);
}

p384_ret_t p384_verify(const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len)
{
    if ((!msg && msg_len) || !sig || !pk || sig_len != P384_SIGNATURE_SIZE
        || (pk_len != P384_COMPRESSED_KEY_SIZE && pk_len != P384_UNCOMPRESSED_KEY_SIZE)) {
        return P384_INVALID_SIGNATURE;
    }
    uint8_t hash[SHA384_SIZE];
    sha384(msg, msg_len, hash);
    return verify_digest(hash, sig, pk, pk_len) ? P384_SUCCESS : P384_INVALID_SIGNATURE;
}
