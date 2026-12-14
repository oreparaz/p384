#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../p384.h"
#include "openssl_fixture.h"

static double now(void)
{
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (double)stamp.tv_sec + (double)stamp.tv_nsec / 1e9;
}

static int measure(const char *name, const uint8_t *key, size_t key_len,
                   unsigned long iterations)
{
    double start = now();
    unsigned long successes = 0;
    for (unsigned long i = 0; i < iterations; ++i) {
        successes += p384_verify(fixture_msg, sizeof fixture_msg,
            fixture_sig, sizeof fixture_sig, key, key_len) == P384_SUCCESS;
    }
    double seconds = now() - start;
    if (successes != iterations) {
        fprintf(stderr, "%s fixture failed\n", name);
        return 0;
    }
    printf("%s: %.1f us/verify, %.0f verifies/s (%lu iterations)\n",
           name, 1e6 * seconds / iterations, iterations / seconds, iterations);
    return 1;
}

int main(int argc, char **argv)
{
    unsigned long iterations = 1000;
    if (argc > 1) {
        char *end;
        errno = 0;
        iterations = strtoul(argv[1], &end, 10);
        if (argc != 2 || errno || !iterations || *end || argv[1][0] == '-') {
            fprintf(stderr, "usage: %s [positive iteration count]\n", argv[0]);
            return EXIT_FAILURE;
        }
    }
    uint8_t compressed[P384_COMPRESSED_KEY_SIZE];
    memcpy(compressed, fixture_key, sizeof compressed);
    compressed[0] = (uint8_t)(2 | (fixture_key[sizeof fixture_key - 1] & 1));
    if (!measure("uncompressed", fixture_key, sizeof fixture_key, iterations)
        || !measure("compressed", compressed, sizeof compressed, iterations)) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
