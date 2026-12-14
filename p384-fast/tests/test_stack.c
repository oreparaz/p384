#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../p384.h"
#include "openssl_fixture.h"

enum {
    STACK_LIMIT = 10000,
#ifdef P384_USE_ASM
    /* The largest assembly frame is 392 bytes on x86-64 (including
     * register saves). These leaf calls have no instrumentation hooks.
     */
    ASM_ALLOWANCE = 512
#else
    ASM_ALLOWANCE = 0
#endif
};
static uintptr_t baseline;
static uintptr_t high_water;

/* Only p384.c is built with -finstrument-functions. */
void __cyg_profile_func_enter(void *function, void *caller);
void __cyg_profile_func_exit(void *function, void *caller);

void __cyg_profile_func_enter(void *function, void *caller)
{
    uintptr_t marker = (uintptr_t)&function;
    uintptr_t used = marker > baseline ? marker - baseline : baseline - marker;

    (void)caller;
    if (used > high_water) {
        high_water = used;
    }
}

void __cyg_profile_func_exit(void *function, void *caller)
{
    (void)function;
    (void)caller;
}

static int measure(const char *name, const uint8_t *key, size_t len)
{
    volatile uint8_t marker = 0;
    baseline = (uintptr_t)&marker;
    high_water = 0;
    p384_ret_t result = p384_verify(fixture_msg, sizeof fixture_msg,
        fixture_sig, sizeof fixture_sig, key, len);
    uintptr_t estimate = high_water + ASM_ALLOWANCE;

    printf("%s key: %" PRIuPTR " bytes of instrumented stack depth (%"
           PRIuPTR " bytes with assembly allowance)\n", name, high_water, estimate);
    return result == P384_SUCCESS && high_water > 0 && estimate <= STACK_LIMIT;
}

int main(void)
{
    uint8_t compressed[P384_COMPRESSED_KEY_SIZE];
    memcpy(compressed, fixture_key, sizeof compressed);
    compressed[0] = (uint8_t)(0x02 | (fixture_key[sizeof fixture_key - 1] & 1));

    int uncompressed_ok = measure("uncompressed", fixture_key, sizeof fixture_key);
    int compressed_ok = measure("compressed", compressed, sizeof compressed);
    if (!uncompressed_ok || !compressed_ok) {
        fprintf(stderr, "stack check failed (limit %d bytes)\n", STACK_LIMIT);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
