#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../p384.h"
#include "openssl_fixture.h"

static const uint8_t order[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73
};
static const uint8_t prime[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff
};

static size_t checks;

static void check(const char *name, p384_ret_t got, p384_ret_t expected)
{
    if (got != expected) {
        fprintf(stderr, "%s: expected %d, got %d\n", name, expected, got);
        exit(EXIT_FAILURE);
    }
    ++checks;
}

static p384_ret_t verify(const uint8_t *sig, size_t sig_len,
                         const uint8_t *key, size_t key_len)
{
    return p384_verify(fixture_msg, sizeof fixture_msg, sig, sig_len, key, key_len);
}

static void reject_key(const char *name, const uint8_t *key, size_t len)
{
    check(name, verify(fixture_sig, sizeof fixture_sig, key, len),
          P384_INVALID_SIGNATURE);
}

static void reject_sig(const char *name, const uint8_t *sig, size_t len)
{
    check(name, verify(sig, len, fixture_key, sizeof fixture_key),
          P384_INVALID_SIGNATURE);
}

int main(void)
{
    uint8_t key[P384_UNCOMPRESSED_KEY_SIZE + 1] = {0};
    uint8_t compressed[P384_COMPRESSED_KEY_SIZE + 1] = {0};
    uint8_t sig[P384_SIGNATURE_SIZE + 1] = {0};
    uint8_t msg[sizeof fixture_msg];
    const uint8_t tiny[] = {0x04};

    memcpy(key, fixture_key, sizeof fixture_key);
    memcpy(sig, fixture_sig, sizeof fixture_sig);
    memcpy(msg, fixture_msg, sizeof msg);
    memcpy(compressed, key, P384_COMPRESSED_KEY_SIZE);
    compressed[0] = (uint8_t)(0x02 | (key[sizeof fixture_key - 1] & 1));

    check("OpenSSL signature", verify(sig, sizeof fixture_sig, key, sizeof fixture_key),
          P384_SUCCESS);
    check("OpenSSL signature with compressed key",
          verify(sig, sizeof fixture_sig, compressed, P384_COMPRESSED_KEY_SIZE),
          P384_SUCCESS);
    /* Preserve the correct payload so a missing tag or length check can
       turn an otherwise valid signature into a false acceptance. */
    for (unsigned tag = 0; tag <= 255; ++tag) {
        key[0] = (uint8_t)tag;
        check("SEC 1 long tag", verify(sig, 96, key, 97),
              tag == 4 ? P384_SUCCESS : P384_INVALID_SIGNATURE);
        check("SEC 1 short tag", verify(sig, 96, key, 49),
              tag == compressed[0] ? P384_SUCCESS : P384_INVALID_SIGNATURE);
    }
    key[0] = 4;
    /* End each input at an allocator boundary so ASan can detect reads
       beyond the declared length, including a read at length zero. */
    for (size_t len = 0; len <= sizeof key; ++len) {
        uint8_t *storage = malloc(len + 1);
        if (!storage) {
            fputs("cannot allocate length test buffer\n", stderr);
            return EXIT_FAILURE;
        }
        uint8_t *input = storage + 1;
        memcpy(input, key, len);
        check("uncompressed length", verify(fixture_sig, sizeof fixture_sig, input, len),
              len == sizeof fixture_key ? P384_SUCCESS : P384_INVALID_SIGNATURE);
        if (len <= sizeof compressed) {
            memcpy(input, compressed, len);
            check("compressed length", verify(fixture_sig, sizeof fixture_sig, input, len),
                  len == P384_COMPRESSED_KEY_SIZE ? P384_SUCCESS : P384_INVALID_SIGNATURE);
        }
        if (len <= sizeof sig) {
            memcpy(input, sig, len);
            check("signature length", verify(input, len, fixture_key, sizeof fixture_key),
                  len == sizeof fixture_sig ? P384_SUCCESS : P384_INVALID_SIGNATURE);
        }
        free(storage);
    }
    msg[0] ^= 1;
    check("changed message", p384_verify(msg, sizeof msg, sig, sizeof fixture_sig,
          key, sizeof fixture_key), P384_INVALID_SIGNATURE);
    check("NULL message", p384_verify(NULL, sizeof msg, sig, sizeof fixture_sig,
          key, sizeof fixture_key), P384_INVALID_SIGNATURE);
    reject_key("NULL key", NULL, P384_UNCOMPRESSED_KEY_SIZE);
    reject_key("zero-length key", tiny, 0);
    reject_key("one-byte key", tiny, sizeof tiny);
    reject_key("truncated uncompressed key", key, P384_UNCOMPRESSED_KEY_SIZE - 1);
    reject_key("extra uncompressed-key byte", key, sizeof key);
    reject_key("truncated compressed key", compressed, P384_COMPRESSED_KEY_SIZE - 1);
    reject_key("extra compressed-key byte", compressed, sizeof compressed);
    reject_key("uncompressed prefix with compressed length", key, P384_COMPRESSED_KEY_SIZE);
    key[0] = compressed[0];
    reject_key("compressed prefix with uncompressed length", key, P384_UNCOMPRESSED_KEY_SIZE);

    compressed[0] ^= 1;
    reject_key("opposite compressed parity", compressed, P384_COMPRESSED_KEY_SIZE);
    key[0] = 0;
    reject_key("infinity prefix", key, P384_UNCOMPRESSED_KEY_SIZE);
    key[0] = 6;
    reject_key("hybrid prefix", key, P384_UNCOMPRESSED_KEY_SIZE);
    key[0] = 7;
    reject_key("other hybrid prefix", key, P384_UNCOMPRESSED_KEY_SIZE);
    key[0] = 0x04;
    key[sizeof fixture_key - 1] ^= 1;
    reject_key("off-curve point", key, P384_UNCOMPRESSED_KEY_SIZE);
    memcpy(key, fixture_key, sizeof fixture_key);
    memcpy(key + 1, prime, sizeof prime);
    reject_key("uncompressed x at p", key, P384_UNCOMPRESSED_KEY_SIZE);
    memcpy(key, fixture_key, sizeof fixture_key);
    memcpy(key + 49, prime, sizeof prime);
    reject_key("uncompressed y at p", key, P384_UNCOMPRESSED_KEY_SIZE);
    memcpy(compressed + 1, prime, sizeof prime);
    reject_key("compressed x at p", compressed, P384_COMPRESSED_KEY_SIZE);
    memset(compressed + 1, 0, sizeof prime);
    compressed[P384_COMPRESSED_KEY_SIZE - 1] = 1;
    reject_key("compressed x with no square root", compressed, P384_COMPRESSED_KEY_SIZE);

    reject_sig("NULL signature", NULL, P384_SIGNATURE_SIZE);
    reject_sig("zero-length signature", tiny, 0);
    reject_sig("truncated signature", sig, P384_SIGNATURE_SIZE - 1);
    reject_sig("extra signature byte", sig, sizeof sig);
    sig[0] ^= 1;
    reject_sig("changed r", sig, P384_SIGNATURE_SIZE);
    memcpy(sig, fixture_sig, sizeof fixture_sig);
    memset(sig, 0, sizeof order);
    reject_sig("r = 0", sig, P384_SIGNATURE_SIZE);
    memcpy(sig, order, sizeof order);
    reject_sig("r = n", sig, P384_SIGNATURE_SIZE);
    memset(sig, 0xff, sizeof order);
    reject_sig("r > n", sig, P384_SIGNATURE_SIZE);
    memcpy(sig, fixture_sig, sizeof fixture_sig);
    memset(sig + sizeof order, 0, sizeof order);
    reject_sig("s = 0", sig, P384_SIGNATURE_SIZE);
    memcpy(sig + sizeof order, order, sizeof order);
    reject_sig("s = n", sig, P384_SIGNATURE_SIZE);
    memset(sig + sizeof order, 0xff, sizeof order);
    reject_sig("s > n", sig, P384_SIGNATURE_SIZE);

    printf("%zu API and OpenSSL checks passed\n", checks);
    return EXIT_SUCCESS;
}
