/* Compact 32-bit Montgomery field arithmetic for P-384. */
#if defined(__ARM_ARCH_7EM__) && defined(__thumb2__) && defined(__GNUC__)
#define P384_ARM_UMAAL
#endif

static void fp_add(num out, const num a, const num b)
{
    if (num_add(out, a, b) || num_cmp(out, P) >= 0) {
        num_sub(out, out, P);
    }
}

static void fp_sub(num out, const num a, const num b)
{
    if (num_sub(out, a, b)) {
        num_add(out, out, P);
    }
}

static void fp_neg(num out, const num a)
{
    static const num zero = {0};
    fp_sub(out, zero, a);
}

/* Return the low word of a*b+word+carry, updating carry to the high word. */
static inline limb fp_macc(limb a, limb b, limb word, limb *carry)
{
    limb high = *carry;
#ifdef P384_ARM_UMAAL
    __asm__("umaal %0, %1, %2, %3" : "+&r"(word), "+&r"(high) : "r"(a), "r"(b));
#else
    wide sum = (wide)a * b + word + high;
    word = (limb)sum;
    high = (limb)(sum >> LIMB_BITS);
#endif
    *carry = high;
    return word;
}

/*
 * With B=2^32, p=B^12-B^4-B^3+B-1. For T=t+a*b[i], let f be its
 * lowest word. (T+f*p)/B equals floor(T/B)+f-f*B^2-f*B^3+f*B^11.
 * Apply those four corrections as the words of T are produced, shifting
 * out its low word. The accumulator stays below 2p for reduced a and b.
 */
static void fp_mul(num out, const num a, const num b)
{
    limb t[LIMBS + 1] = {0};
    for (size_t i = 0; i < LIMBS; ++i) {
        limb bi = b[i], carry = 0;
        limb f = fp_macc(a[0], bi, t[0], &carry);
        wide sum = (wide)fp_macc(a[1], bi, t[1], &carry) + f;
        t[0] = (limb)sum;
        sum = (wide)fp_macc(a[2], bi, t[2], &carry) + (sum >> LIMB_BITS);
        t[1] = (limb)sum;
        wide diff = (wide)fp_macc(a[3], bi, t[3], &carry) + (sum >> LIMB_BITS) - f;
        t[2] = (limb)diff;
        diff = (wide)fp_macc(a[4], bi, t[4], &carry) - f - (diff >> 63);
        t[3] = (limb)diff;
        limb borrow = (limb)(diff >> 63);
#if defined(P384_ARM_UMAAL) && !defined(P384_COMPACT_LOOP) && \
    (__GNUC__ >= 8 || defined(__clang__))
#pragma GCC unroll 7
#endif
        for (size_t j = 5; j < LIMBS; ++j) {
            limb word = fp_macc(a[j], bi, t[j], &carry);
            t[j - 1] = word - borrow;
            borrow &= word == 0;
        }
        wide top = (wide)t[LIMBS] + carry + f - borrow;
        t[LIMBS - 1] = (limb)top;
        t[LIMBS] = (limb)(top >> LIMB_BITS);
    }
    if (t[LIMBS] || num_cmp(t, P) >= 0) {
        num_sub(t, t, P);
    }
    memcpy(out, t, sizeof(num));
}

/* Use the same multiply kernel for square and Montgomery conversions. */
static void fp_sqr(num out, const num a)
{
    fp_mul(out, a, a);
}

static void fp_to_mont(num out, const num a)
{
    fp_mul(out, a, R2_MOD_P);
}

static void fp_from_mont(num out, const num a)
{
    static const num one = {1};
    fp_mul(out, a, one);
}

#undef P384_ARM_UMAAL
