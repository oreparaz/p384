#include <stdint.h>
#include <string.h>

#include "m4/semihost.h"
#ifdef BENCH_P256
#include "p256.h"
#include "p256_fixture.h"
#define BENCH_COMPRESSED_KEY_SIZE 33
#define BENCH_OK "P256 benchmark OK\n"
#define BENCH_SUCCESS P256_SUCCESS
#define BENCH_INVALID_SIGNATURE P256_INVALID_SIGNATURE

/* The upstream API takes mutable pointers and reads both buffers. */
static inline p256_ret_t bench_verify(const uint8_t *msg, size_t msg_len,
                                      const uint8_t *sig, size_t sig_len,
                                      const uint8_t *key, size_t key_len)
{
    (void)sig_len;
    (void)key_len;
    return p256_verify((uint8_t *)msg, msg_len, (uint8_t *)sig, key);
}
#else
#include "openssl_fixture.h"
#include "p384.h"
#define BENCH_COMPRESSED_KEY_SIZE P384_COMPRESSED_KEY_SIZE
#define BENCH_OK "P384 benchmark OK\n"
#define BENCH_SUCCESS P384_SUCCESS
#define BENCH_INVALID_SIGNATURE P384_INVALID_SIGNATURE
#define bench_verify p384_verify
#endif

#ifdef BENCH_STACK
#define STACK_WORDS 5000u
#define STACK_MARKER UINT32_C(0x2bb56f9c)

static void report_stack(uintptr_t bytes)
{
    char digits[6];
    for (size_t i = sizeof digits - 1; i-- > 0;) {
        digits[i] = (char)('0' + bytes % 10);
        bytes /= 10;
    }
    digits[sizeof digits - 1] = '\n';
    bm_write("stack bytes: ", sizeof("stack bytes: ") - 1);
    bm_write(digits, sizeof digits);
}
#endif

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
#if BENCH_COMPRESSED
    uint8_t compressed[BENCH_COMPRESSED_KEY_SIZE];
    memcpy(compressed, fixture_key, sizeof compressed);
    compressed[0] = (uint8_t)(2 | (fixture_key[sizeof fixture_key - 1] & 1));
    const uint8_t *key = compressed;
    size_t key_len = sizeof compressed;
#else
    const uint8_t *key = fixture_key;
    size_t key_len = sizeof fixture_key;
#endif
    uint8_t changed[sizeof fixture_msg];
    memcpy(changed, fixture_msg, sizeof changed);
    changed[0] ^= 1;

#ifdef BENCH_STACK
    /* The bare-metal link script supplies a descending stack in SRAM. Paint
     * the unused part below this caller's frame, outside the timed builds. */
    uintptr_t top;
    __asm__ volatile ("mrs %0, msp" : "=r"(top) : : "memory");
    uintptr_t low = top - STACK_WORDS * sizeof(uint32_t);
    for (uintptr_t p = low; p < top; p += sizeof(uint32_t)) {
        *(volatile uint32_t *)p = STACK_MARKER;
    }
#endif

    /* Fixed checks cancel when the two runs are subtracted. */
    if (bench_verify(changed, sizeof changed, fixture_sig, sizeof fixture_sig,
                     key, key_len) != BENCH_INVALID_SIGNATURE ||
        bench_verify(fixture_msg, sizeof fixture_msg, fixture_sig, sizeof fixture_sig,
                     key, key_len) != BENCH_SUCCESS) {
        return 1;
    }

    /* Keep the loop shape identical across compile-time iteration counts. */
    volatile unsigned remaining = BENCH_ITERS;
    while (remaining) {
        if (bench_verify(fixture_msg, sizeof fixture_msg, fixture_sig, sizeof fixture_sig,
                         key, key_len) != BENCH_SUCCESS) {
            return 1;
        }
        --remaining;
    }

#ifdef BENCH_STACK
    uintptr_t first = low;
    while (first < top && *(volatile uint32_t *)first == STACK_MARKER) {
        first += sizeof(uint32_t);
    }
    if (first == low || first == top) {
        return 2;
    }
    report_stack(top - first);
#endif
    bm_write(BENCH_OK, sizeof(BENCH_OK) - 1);
    return 0;
}
