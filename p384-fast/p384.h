#ifndef P384_H
#define P384_H

#include <stddef.h>
#include <stdint.h>

#define P384_SIGNATURE_SIZE 96
#define P384_COMPRESSED_KEY_SIZE 49
#define P384_UNCOMPRESSED_KEY_SIZE 97

typedef enum {
    P384_SUCCESS = 1,
    P384_INVALID_SIGNATURE = 2
} p384_ret_t;

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Verify ECDSA over P-384 with SHA-384. sig is a fixed-width big-endian
 * r || s. pk is a SEC 1 compressed or uncompressed public key.
 * TIMING SECURITY: p384-fast is NOT constant-time on any backend.
 * Use it only to verify public inputs. It has data-dependent branches
 * and table lookups, so use a constant-time implementation for secrets.
 * Accept only a result equal to P384_SUCCESS. Both return codes are nonzero.
 * msg may be NULL when msg_len is zero. sig and pk must be non-NULL.
 * Each non-NULL pointer must address at least the stated number of bytes.
 */
p384_ret_t p384_verify(const uint8_t *msg, size_t msg_len,
                       const uint8_t *sig, size_t sig_len,
                       const uint8_t *pk, size_t pk_len);

#ifdef __cplusplus
}
#endif

#endif
