/*
 * Minimal Leancrypto mock header for unit-testing esdm_leancrypto.c.
 */
#ifndef TESTS_ESDM_LEANCRYPTO_H
#define TESTS_ESDM_LEANCRYPTO_H

#include <stddef.h>
#include <stdint.h>

struct lc_hash {
	uint8_t dummy;
};

struct lc_hash_ctx {
	uint8_t digest[64];
};

struct lc_rng_ctx {
	uint8_t seed[64];
	size_t seedlen;
};

extern const struct lc_hash *lc_sha3_512;

size_t lc_hash_digestsize(struct lc_hash_ctx *ctx);
void lc_hash_init(struct lc_hash_ctx *ctx);
void lc_hash_update(struct lc_hash_ctx *ctx, const uint8_t *inbuf,
		    size_t inbuflen);
void lc_hash_final(struct lc_hash_ctx *ctx, uint8_t *digest);
int lc_hash_alloc(const struct lc_hash *hash, struct lc_hash_ctx **ctx);
void lc_hash_zero_free(struct lc_hash_ctx *ctx);

int lc_rng_seed(struct lc_rng_ctx *ctx, const uint8_t *inbuf, size_t inbuflen,
		const uint8_t *addtl, size_t addtllen);
int lc_rng_generate(struct lc_rng_ctx *ctx, const uint8_t *addtl,
		    size_t addtllen, uint8_t *outbuf, size_t outbuflen);
int lc_xdrbg256_drng_alloc(struct lc_rng_ctx **ctx);
void lc_rng_zero_free(struct lc_rng_ctx *ctx);

#endif /* TESTS_ESDM_LEANCRYPTO_H */
