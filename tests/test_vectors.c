#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../p384.h"

enum { MAX_MSG = 4096, MAX_SIG = 128 };
enum suite { NIST, WYCHEPROOF, GO, RFC6979, RAW };

static size_t checks;

static void fail(const char *file, const char *name, const char *reason)
{
    fprintf(stderr, "%s %s: %s\n", file, name, reason);
    exit(EXIT_FAILURE);
}

static int nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static size_t unhex(uint8_t *out, size_t capacity, const char *hex,
                    const char *file, const char *name)
{
    if (strcmp(hex, "-") == 0) {
        return 0;
    }
    size_t len = 0;
    while (*hex != '\0') {
        if (hex[0] == ':' && len != 0 && len % 4 == 0) {
            ++hex;
        }
        int high = nibble(hex[0]);
        if (high < 0 || hex[1] == '\0') {
            fail(file, name, "invalid hex field");
        }
        int low = nibble(hex[1]);
        if (low < 0 || len == capacity) {
            fail(file, name, "invalid hex digit or field size");
        }
        out[len++] = (uint8_t)((high << 4) | low);
        hex += 2;
    }
    return len;
}

static void verify_case(const char *file, const char *name, const char *variant,
                        bool valid, const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len,
                        const uint8_t *pk, size_t key_len)
{
    p384_ret_t expected = valid ? P384_SUCCESS : P384_INVALID_SIGNATURE;
    if (p384_verify(msg, msg_len, sig, sig_len, pk, key_len) != expected) {
        fail(file, name, variant);
    }
    ++checks;
}

/* Compact representation shared with tests/tools/differential.go. */
static void verify_image(const char *file, const char *name, bool valid,
                         const char *spec, const uint8_t *sig, size_t sig_len,
                         const uint8_t *pk, size_t key_len)
{
    char *end;
    unsigned long len = strtoul(spec + 1, &end, 10);
    if (*end != ',' || !len || len > 1048576) {
        fail(file, name, "bad image length");
    }
    const char *start = end + 1;
    unsigned long flip = strtoul(start, &end, 10);
    if (start == end || *end || flip > len) {
        fail(file, name, "bad image offset");
    }
    uint8_t *image = malloc(len);
    if (!image) {
        fail(file, name, "image allocation failed");
    }
    for (size_t i = 0; i < len; ++i) {
        image[i] = (uint8_t)(i * 37 + i / 256);
    }
    if (flip < len) {
        image[flip] ^= 1;
    }
    verify_case(file, name, "firmware", valid, image, len, sig, sig_len, pk, key_len);
    free(image);
}

static void replay(const char *file, enum suite suite, size_t cases)
{
    char line[3 * (MAX_MSG + MAX_SIG + P384_UNCOMPRESSED_KEY_SIZE) + 64];
    uint8_t msg[MAX_MSG], sig[MAX_SIG], pk[P384_UNCOMPRESSED_KEY_SIZE];
    uint8_t compressed[P384_COMPRESSED_KEY_SIZE];
    size_t seen = 0;
    size_t prior = checks;
    FILE *input = fopen(file, "r");
    if (!input) {
        fail(file, "", "cannot open fixture file");
    }

    while (fgets(line, sizeof line, input)) {
        if (line[0] == '#') {
            continue;
        }
        if (strchr(line, '\n') == NULL) {
            fail(file, "", "truncated fixture row");
        }
        char *name = strtok(line, " \t\r\n");
        char *result = strtok(NULL, " \t\r\n");
        char *message = strtok(NULL, " \t\r\n");
        char *signature = strtok(NULL, " \t\r\n");
        char *key = strtok(NULL, " \t\r\n");
        if (!name || !result || !message || !signature || !key
            || strtok(NULL, " \t\r\n") != NULL
            || (strcmp(result, "0") != 0 && strcmp(result, "1") != 0))
        {
            fail(file, "", "invalid fixture row");
        }
        bool valid = result[0] == '1';
        size_t sig_len = unhex(sig, sizeof sig, signature, file, name);
        size_t key_len = unhex(pk, sizeof pk, key, file, name);
        if (suite == RAW && message[0] == '@') {
            verify_image(file, name, valid, message, sig, sig_len, pk, key_len);
            ++seen;
            continue;
        }
        size_t msg_len = unhex(msg, sizeof msg, message, file, name);
        if (suite == RAW) {
            verify_case(file, name, "differential", valid, msg, msg_len,
                        sig, sig_len, pk, key_len);
            ++seen;
            continue;
        }
        if (key_len != sizeof pk || pk[0] != 0x04) {
            fail(file, name, "expected an uncompressed key fixture");
        }
        verify_case(file, name, "uncompressed key", valid, msg, msg_len,
                    sig, sig_len, pk, key_len);

        /* Some CAVP negatives intentionally change only y. */
        if (suite != NIST || valid) {
            memcpy(compressed, pk, sizeof compressed);
            compressed[0] = (uint8_t)(0x02 | (pk[key_len - 1] & 1));
            verify_case(file, name, "compressed key", valid, msg, msg_len,
                        sig, sig_len, compressed, sizeof compressed);
        }

        if (suite == GO) {
            if (!valid) {
                fail(file, name, "expected an original Go signature");
            }
            if (msg_len == 0) {
                verify_case(file, name, "NULL empty message", true, NULL, 0,
                            sig, sig_len, pk, key_len);
                msg[0] = 1;
                msg_len = 1;
            } else {
                msg[0] ^= 1;
            }
            verify_case(file, name, "changed message, uncompressed key", false,
                        msg, msg_len, sig, sig_len, pk, key_len);
            verify_case(file, name, "changed message, compressed key", false,
                        msg, msg_len, sig, sig_len, compressed, sizeof compressed);
        }
        ++seen;
    }
    if (ferror(input) || seen != cases) {
        fail(file, "", "wrong fixture count or read error");
    }
    fclose(input);
    printf("%s: %zu cases, %zu checks\n", file, seen, checks - prior);
}

int main(int argc, char **argv)
{
    if (argc == 3) {
        char *end;
        unsigned long count = strtoul(argv[2], &end, 10);
        if (*end || !count || count > SIZE_MAX) {
            fail(argv[1], "", "invalid case count");
        }
        replay(argv[1], RAW, (size_t)count);
        return EXIT_SUCCESS;
    }
    if (argc != 1) {
        fail(argv[0], "", "expected [fixture count]");
    }
    replay("tests/vectors/rfc6979.txt", RFC6979, 4);
    replay("tests/vectors/nist.txt", NIST, 30);
    replay("tests/vectors/wycheproof.txt", WYCHEPROOF, 280);
    replay("tests/vectors/go.txt", GO, 1000);
    printf("%zu vector checks passed\n", checks);
    return EXIT_SUCCESS;
}
