/*
 * Copyright (C) 2020 - 2026, Stephan Mueller <smueller@chronox.de>
 *
 * License: see LICENSE file in root directory
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE, ALL OF
 * WHICH ARE HEREBY DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF NOT ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esdm_sha3.h"

static void sha3_512_hash_split(const uint8_t *msg, size_t split,
				size_t msglen, uint8_t *digest)
{
	ESDM_HASH_CTX_ON_STACK(ctx, esdm_sha3_512);

	esdm_hash_init(ctx);
	esdm_hash_update(ctx, msg, split);
	esdm_hash_update(ctx, msg + split, msglen - split);
	esdm_hash_final(ctx, digest);
	esdm_hash_zero(ctx);
}

static int sha3_512_tester(void)
{
	ESDM_ALIGNED_BUFFER(aligned_msg_buf, ESDM_SHA3_512_SIZE_BLOCK, uint64_t);
	uint8_t *aligned_msg = (uint8_t *)aligned_msg_buf;
	uint8_t unaligned_msg[ESDM_SHA3_512_SIZE_BLOCK + 1];
	uint8_t digest_aligned[ESDM_SHA3_512_SIZE_DIGEST];
	uint8_t digest_unaligned[ESDM_SHA3_512_SIZE_DIGEST];
	uint8_t digest_split[ESDM_SHA3_512_SIZE_DIGEST];
	size_t i;

	for (i = 0; i < ESDM_SHA3_512_SIZE_BLOCK; i++)
		aligned_msg[i] = (uint8_t)i;

	memcpy(unaligned_msg + 1, aligned_msg, ESDM_SHA3_512_SIZE_BLOCK);

	esdm_hash(esdm_sha3_512, aligned_msg, ESDM_SHA3_512_SIZE_BLOCK,
		  digest_aligned);
	esdm_hash(esdm_sha3_512, unaligned_msg + 1, ESDM_SHA3_512_SIZE_BLOCK,
		  digest_unaligned);
	sha3_512_hash_split(aligned_msg, ESDM_SHA3_512_SIZE_BLOCK - 8,
			    ESDM_SHA3_512_SIZE_BLOCK, digest_split);

	if (memcmp(digest_aligned, digest_unaligned,
		   ESDM_SHA3_512_SIZE_DIGEST))
		return 1;

	if (memcmp(digest_aligned, digest_split, ESDM_SHA3_512_SIZE_DIGEST))
		return 1;

	return 0;
}

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return sha3_512_tester();
}
