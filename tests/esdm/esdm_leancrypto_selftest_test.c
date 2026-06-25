/*
 * Regression test for Leancrypto backend self-tests.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esdm_logger.h"
#include "leancrypto.h"

static const struct lc_hash lc_sha3_512_impl = { 0 };
const struct lc_hash *lc_sha3_512 = &lc_sha3_512_impl;

static const uint8_t sha3_512_kat[] = {
	0x76, 0x75, 0x52, 0x82, 0xA9, 0xC5, 0x0A, 0x67, 0xFE, 0x69,
	0xBD, 0x3F, 0xCE, 0xFE, 0x12, 0xE7, 0x1D, 0xE0, 0x4F, 0xA2,
	0x51, 0xC6, 0x7E, 0x9C, 0xC8, 0x5C, 0x7F, 0xAB, 0xC6, 0xCC,
	0x89, 0xCA, 0x9B, 0x28, 0x88, 0x3B, 0x2A, 0xDB, 0x22, 0x84,
	0x69, 0x5D, 0xD0, 0x43, 0x77, 0x55, 0x32, 0x19, 0xC8, 0xFD,
	0x07, 0xA9, 0x4C, 0x29, 0xD7, 0x46, 0xCC, 0xEF, 0xB1, 0x09,
	0x6E, 0xDE, 0x42, 0x91
};

enum mock_rng_mode {
	MOCK_RNG_GOOD,
	MOCK_RNG_FIXED,
	MOCK_RNG_ERROR,
};

static int mock_hash_good = 1;
static enum mock_rng_mode mock_rng_mode = MOCK_RNG_GOOD;

void _esdm_logger(const enum esdm_logger_verbosity severity,
		  const enum esdm_logger_class class_, const char *file,
		  const char *func, const uint32_t line, const char *fmt, ...)
{
	(void)severity;
	(void)class_;
	(void)file;
	(void)func;
	(void)line;
	(void)fmt;
}

void _esdm_logger_binary(const enum esdm_logger_verbosity severity,
			 const enum esdm_logger_class class_,
			 const unsigned char *bin, const uint32_t binlen,
			 const char *str, const char *file, const char *func,
			 const uint32_t line)
{
	(void)severity;
	(void)class_;
	(void)bin;
	(void)binlen;
	(void)str;
	(void)file;
	(void)func;
	(void)line;
}

size_t lc_hash_digestsize(struct lc_hash_ctx *ctx)
{
	(void)ctx;
	return sizeof(sha3_512_kat);
}

void lc_hash_init(struct lc_hash_ctx *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
}

void lc_hash_update(struct lc_hash_ctx *ctx, const uint8_t *inbuf, size_t inbuflen)
{
	(void)ctx;
	(void)inbuf;
	(void)inbuflen;
}

void lc_hash_final(struct lc_hash_ctx *ctx, uint8_t *digest)
{
	(void)ctx;

	if (mock_hash_good)
		memcpy(digest, sha3_512_kat, sizeof(sha3_512_kat));
	else
		memset(digest, 0xA5, sizeof(sha3_512_kat));
}

int lc_hash_alloc(const struct lc_hash *hash, struct lc_hash_ctx **ctx)
{
	(void)hash;

	*ctx = calloc(1, sizeof(**ctx));
	return *ctx ? 0 : -ENOMEM;
}

void lc_hash_zero_free(struct lc_hash_ctx *ctx)
{
	free(ctx);
}

int lc_rng_seed(struct lc_rng_ctx *ctx, const uint8_t *inbuf, size_t inbuflen,
		const uint8_t *addtl, size_t addtllen)
{
	(void)addtl;
	(void)addtllen;

	if (!ctx || inbuflen > sizeof(ctx->seed))
		return -EINVAL;

	memcpy(ctx->seed, inbuf, inbuflen);
	ctx->seedlen = inbuflen;
	return 0;
}

int lc_rng_generate(struct lc_rng_ctx *ctx, const uint8_t *addtl,
		    size_t addtllen, uint8_t *outbuf, size_t outbuflen)
{
	size_t i;

	(void)addtl;
	(void)addtllen;

	if (!ctx || !outbuf)
		return -EINVAL;
	if (mock_rng_mode == MOCK_RNG_ERROR)
		return -EIO;
	if (!ctx->seedlen)
		return -EINVAL;

	for (i = 0; i < outbuflen; i++) {
		if (mock_rng_mode == MOCK_RNG_FIXED)
			outbuf[i] = 0x5A;
		else
			outbuf[i] = (uint8_t)(ctx->seed[i % ctx->seedlen] ^
					      (uint8_t)(0xA5 + i));
	}

	return 0;
}

int lc_xdrbg256_drng_alloc(struct lc_rng_ctx **ctx)
{
	*ctx = calloc(1, sizeof(**ctx));
	return *ctx ? 0 : -ENOMEM;
}

void lc_rng_zero_free(struct lc_rng_ctx *ctx)
{
	free(ctx);
}

#include "../../esdm/esdm_leancrypto.c"

static int expect_success(int ret, const char *what)
{
	if (ret) {
		fprintf(stderr, "%s failed: %d\n", what, ret);
		return 1;
	}

	return 0;
}

static int expect_failure(int ret, const char *what)
{
	if (!ret) {
		fprintf(stderr, "%s unexpectedly succeeded\n", what);
		return 1;
	}

	return 0;
}

int main(void)
{
	mock_hash_good = 0;
	if (expect_failure(esdm_leancrypto_hash_cb.hash_selftest(),
			   "hash self-test with bad digest"))
		return 1;

	mock_hash_good = 1;
	if (expect_success(esdm_leancrypto_hash_cb.hash_selftest(),
			   "hash self-test with matching digest"))
		return 1;

	mock_rng_mode = MOCK_RNG_GOOD;
	if (expect_failure(esdm_leancrypto_drbg_cb.drng_selftest(),
			   "DRBG self-test without backend KAT/status API"))
		return 1;

	return 0;
}
