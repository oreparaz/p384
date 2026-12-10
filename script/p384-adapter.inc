/* SHA-384 wrapper with a private context and no hash dispatch table. */
static void
sha384(const uint8_t *msg, size_t len, unsigned char hash[SHA384_SIZE])
{
	sha384_context ctx;

	ctx.count = 0;
	memcpy(ctx.val, IV384, sizeof ctx.val);
	sha2big_update(&ctx, msg, len);
	sha2big_out(&ctx, hash, SHA384_SIZE / sizeof(uint64_t));
}

/* Expand a compressed SEC 1 key. The BearSSL decoder checks the curve equation. */
static uint32_t
expand_key(unsigned char *dst, const unsigned char *key)
{
	uint32_t x[I31_LEN], y[I31_LEN], tmp[I31_LEN];
	uint32_t carry;
	unsigned char exponent[SCALAR_SIZE];

	if ((key[0] != 2 && key[0] != 3)
		|| !br_i31_decode_mod(tmp, key + 1, SCALAR_SIZE, P384_P))
	{
		return 0;
	}
	br_i31_montymul(x, tmp, P384_R2, P384_P, 1);
	br_i31_montymul(tmp, x, x, P384_P, 1);
	br_i31_montymul(y, tmp, x, P384_P, 1);
	for (unsigned i = 0; i < 3; i ++) {
		br_i31_add(y, P384_P, br_i31_sub(y, x, 1));
	}
	carry = br_i31_add(y, P384_B, 1);
	br_i31_sub(y, P384_P, carry | NOT(br_i31_sub(y, P384_P, 0)));

	/* p is 3 modulo 4, so the square-root exponent is floor(p / 4) + 1. */
	memcpy(x, P384_P, sizeof x);
	br_i31_rshift(x, 2);
	set_one(tmp, P384_P);
	br_i31_add(x, tmp, 1);
	br_i31_encode(exponent, sizeof exponent, x);
	br_i31_from_monty(y, P384_P, 1);
	br_i31_modpow(y, exponent, sizeof exponent, P384_P, 1, x, tmp);
	if (br_i31_iszero(y)) {
		return 0;
	}
	if ((y[1] & 1) != (key[0] & 1)) {
		memcpy(tmp, P384_P, sizeof tmp);
		br_i31_sub(tmp, y, 1);
		memcpy(y, tmp, sizeof y);
	}
	dst[0] = 4;
	memcpy(dst + 1, key + 1, SCALAR_SIZE);
	br_i31_encode(dst + 1 + SCALAR_SIZE, SCALAR_SIZE, y);
	return 1;
}

static uint32_t
decode_key(jacobian *out, const unsigned char *key, size_t key_len)
{
	unsigned char expanded[P384_UNCOMPRESSED_KEY_SIZE];

	if (key_len == P384_COMPRESSED_KEY_SIZE) {
		if (!expand_key(expanded, key)) {
			return 0;
		}
		return point_decode(out, expanded, sizeof expanded, &P384_PARAMS);
	}
	return point_decode(out, key, key_len, &P384_PARAMS);
}

/* Adapted from ec_prime_i31.c's muladd for the ECDSA verification equation. */
static uint32_t
p384_muladd(unsigned char *out, jacobian *pub, const unsigned char *x,
	const unsigned char *y, uint32_t y_is_zero)
{
	jacobian gen;

	point_mul(pub, x, SCALAR_SIZE, &P384_PARAMS);
	if (!y_is_zero) {
		if (!point_decode(&gen, P384_G, sizeof P384_G, &P384_PARAMS)) {
			return 0;
		}
		point_mul(&gen, y, SCALAR_SIZE, &P384_PARAMS);
		uint32_t distinct_y = point_add(pub, &gen, &P384_PARAMS);
		if (br_i31_iszero(pub->c[2])) {
			if (distinct_y) {
				return 0;
			}
			*pub = gen;
			point_double(pub, &P384_PARAMS);
		}
	}
	point_encode(out, pub, &P384_PARAMS);
	return 1;
}

static uint32_t verify_digest(const unsigned char hash[SHA384_SIZE],
	const unsigned char *sig, const unsigned char *key, size_t key_len);

p384_ret_t
p384_verify(const uint8_t *msg, size_t msg_len, const uint8_t *sig,
	size_t sig_len, const uint8_t *pk, size_t pk_len)
{
	unsigned char hash[SHA384_SIZE];

	if ((msg == NULL && msg_len != 0) || sig == NULL || pk == NULL
		|| sig_len != P384_SIGNATURE_SIZE
		|| (pk_len != P384_COMPRESSED_KEY_SIZE
			&& pk_len != P384_UNCOMPRESSED_KEY_SIZE))
	{
		return P384_INVALID_SIGNATURE;
	}
	sha384(msg, msg_len, hash);
	return verify_digest(hash, sig, pk, pk_len)
		? P384_SUCCESS : P384_INVALID_SIGNATURE;
}
