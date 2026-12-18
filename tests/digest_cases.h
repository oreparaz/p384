/* Included after the verifier in both internal test binaries. */
static int test_key_validation(void)
{
    /* With hash = 0 and r = s = 2, the verification point is Q.
       Invalid keys below would pass an x-only check after reduction. */
    static const uint8_t y_at_two[48] = {
        0x8c, 0xde, 0xad, 0xbb, 0xd0, 0x49, 0x11, 0xa3,
        0xc1, 0x93, 0x1e, 0x26, 0xdf, 0x3f, 0xa6, 0x43,
        0x9d, 0xca, 0x9c, 0x7e, 0xb2, 0x86, 0xfb, 0xd4,
        0x6f, 0xc3, 0x19, 0xf0, 0xe2, 0xbb, 0x78, 0x02,
        0x32, 0xba, 0xf5, 0x78, 0x25, 0xfc, 0x0c, 0x19,
        0x12, 0xad, 0xa2, 0xfe, 0xfe, 0x84, 0x02, 0x4c
    };
    static const uint8_t p_plus_two[48] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01
    };
    uint8_t hash[48] = {0}, sig[96] = {0}, key[97] = {4};
    sig[47] = sig[95] = key[48] = 2;
    memcpy(key + 49, y_at_two, 48);
    if (!verify_digest(hash, sig, key, sizeof key)) {
        return 0;
    }
    for (unsigned bit = 0; bit < 384; ++bit) {
        key[49 + bit / 8] ^= (uint8_t)(1u << (bit % 8));
        if (verify_digest(hash, sig, key, sizeof key)) {
            return 0;
        }
        key[49 + bit / 8] ^= (uint8_t)(1u << (bit % 8));
    }
    memcpy(key + 1, p_plus_two, 48);
    if (verify_digest(hash, sig, key, sizeof key)) {
        return 0;
    }
    for (unsigned tag = 2; tag <= 3; ++tag) {
        key[0] = (uint8_t)tag;
        if (verify_digest(hash, sig, key, 49)) {
            return 0;
        }
        memset(key + 1, 0, 48);
        key[48] = 2;
        if (!verify_digest(hash, sig, key, 49)) {
            return 0;
        }
        memcpy(key + 1, p_plus_two, 48);
    }
    return 1;
}

/* With d = k = 1, Q = G and s = r + hash (mod n). The low bytes
   of n and x(G) allow these offsets without any carry or borrow. */
static int test_order_boundary(const uint8_t *g, size_t len, const uint8_t *n)
{
    uint8_t hash[48], sig[96];
    memcpy(hash, n, 48);
    memcpy(sig, g + 1, 48);
    memcpy(sig + 48, g + 1, 48);
    for (int delta = -16; delta <= 16; ++delta) {
        hash[47] = (uint8_t)(n[47] + delta);
        sig[95] = (uint8_t)(g[48] + delta);
        if (!verify_digest(hash, sig, g, len)) {
            return 0;
        }
        hash[47] ^= 1;
        if (verify_digest(hash, sig, g, len)) {
            return 0;
        }
    }
    return 1;
}
