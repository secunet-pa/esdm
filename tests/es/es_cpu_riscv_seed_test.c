/*
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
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

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

static uint32_t mock_riscv_seed_read(void);

#ifndef __riscv
#define __riscv 1
#define ESDM_TEST_DEFINED_RISCV
#endif
#define RISCV_SEED_READ() mock_riscv_seed_read()
#include "es_cpu/cpu_random_riscv.h"
#undef RISCV_SEED_READ
#ifdef ESDM_TEST_DEFINED_RISCV
#undef __riscv
#undef ESDM_TEST_DEFINED_RISCV
#endif

static const uint32_t *mock_seed_stream;
static size_t mock_seed_stream_len;
static size_t mock_seed_stream_pos;

static uint32_t mock_riscv_seed_read(void)
{
	if (mock_seed_stream_pos >= mock_seed_stream_len)
		return RISCV_SEED_OPST_DEAD << RISCV_SEED_OPST_SHIFT;

	return mock_seed_stream[mock_seed_stream_pos++];
}

static void mock_seed_stream_set(const uint32_t *stream, size_t len)
{
	mock_seed_stream = stream;
	mock_seed_stream_len = len;
	mock_seed_stream_pos = 0;
}

static int test_riscv_seed_polls_until_es16(void)
{
	const uint32_t seed_stream[] = {
		RISCV_SEED_OPST_WAIT << RISCV_SEED_OPST_SHIFT,
		RISCV_SEED_OPST_BIST << RISCV_SEED_OPST_SHIFT,
		(RISCV_SEED_OPST_ES16 << RISCV_SEED_OPST_SHIFT) | 0xABCDU,
	};
	uint32_t seed_val = 0;

	mock_seed_stream_set(seed_stream, sizeof(seed_stream) / sizeof(seed_stream[0]));

	if (!riscv_seed(&seed_val)) {
		printf("RISC-V seed poll - fail: riscv_seed rejected WAIT/BIST polling sequence\n");
		return 1;
	}

	if (seed_val != 0xABCDU) {
		printf("RISC-V seed poll - fail: expected 0x%04x, received 0x%08x\n",
		       0xABCDU, seed_val);
		return 1;
	}

	if (mock_seed_stream_pos !=
	    (sizeof(seed_stream) / sizeof(seed_stream[0]))) {
		printf("RISC-V seed poll - fail: expected %zu CSR reads, received %zu\n",
		       sizeof(seed_stream) / sizeof(seed_stream[0]),
		       mock_seed_stream_pos);
		return 1;
	}

	printf("RISC-V seed poll - pass\n");
	return 0;
}

static int test_riscv_seed_rejects_dead(void)
{
	const uint32_t seed_stream[] = {
		RISCV_SEED_OPST_WAIT << RISCV_SEED_OPST_SHIFT,
		RISCV_SEED_OPST_DEAD << RISCV_SEED_OPST_SHIFT,
	};
	uint32_t seed_val = 0xDEADBEEFU;

	mock_seed_stream_set(seed_stream, sizeof(seed_stream) / sizeof(seed_stream[0]));

	if (riscv_seed(&seed_val)) {
		printf("RISC-V seed dead - fail: DEAD status was accepted\n");
		return 1;
	}

	if (seed_val != 0xDEADBEEFU) {
		printf("RISC-V seed dead - fail: seed output modified on failure\n");
		return 1;
	}

	printf("RISC-V seed dead - pass\n");
	return 0;
}

static int test_riscv_seed_times_out_on_wait(void)
{
	enum { retry_loops = RISCV_SEED_RETRY_LOOPS };
	uint32_t seed_stream[retry_loops];
	uint32_t seed_val = 0xA5A5A5A5U;
	unsigned int i;

	for (i = 0; i < retry_loops; i++) {
		seed_stream[i] = RISCV_SEED_OPST_WAIT << RISCV_SEED_OPST_SHIFT;
	}

	mock_seed_stream_set(seed_stream, retry_loops);

	if (riscv_seed(&seed_val)) {
		printf("RISC-V seed timeout - fail: WAIT status was accepted\n");
		return 1;
	}

	if (seed_val != 0xA5A5A5A5U) {
		printf("RISC-V seed timeout - fail: seed output modified on timeout\n");
		return 1;
	}

	if (mock_seed_stream_pos != retry_loops) {
		printf("RISC-V seed timeout - fail: expected %u CSR reads, received %zu\n",
		       retry_loops, mock_seed_stream_pos);
		return 1;
	}

	printf("RISC-V seed timeout - pass\n");
	return 0;
}

static int test_cpu_es_get_masks_status_bits(void)
{
	enum { word_count = sizeof(unsigned long) / sizeof(uint32_t) };
	uint32_t seed_stream[word_count];
	unsigned long buf = ~0UL;
	unsigned long expected = 0;
	unsigned int i;

	for (i = 0; i < word_count; i++) {
		seed_stream[i] =
			(RISCV_SEED_OPST_ES16 << RISCV_SEED_OPST_SHIFT) |
			(0x1234U + i);
		expected |= ((unsigned long)(0x1234U + i)) << (i * 32U);
	}

	mock_seed_stream_set(seed_stream, word_count);

	if (!cpu_es_get(&buf)) {
		printf("RISC-V cpu_es_get mask - fail: cpu_es_get returned failure\n");
		return 1;
	}

	if (buf != expected) {
		printf("RISC-V cpu_es_get mask - fail: expected 0x%0*lx, received 0x%0*lx\n",
		       (int)(sizeof(unsigned long) * 2), expected,
		       (int)(sizeof(unsigned long) * 2), buf);
		return 1;
	}

	printf("RISC-V cpu_es_get mask - pass\n");
	return 0;
}

static int test_cpu_es_get_rejects_dead(void)
{
	const uint32_t seed_stream[] = {
		RISCV_SEED_OPST_DEAD << RISCV_SEED_OPST_SHIFT,
	};
	unsigned long buf = 0;

	mock_seed_stream_set(seed_stream, sizeof(seed_stream) / sizeof(seed_stream[0]));

	if (cpu_es_get(&buf)) {
		printf("RISC-V cpu_es_get dead - fail: DEAD status was accepted\n");
		return 1;
	}

	printf("RISC-V cpu_es_get dead - pass\n");
	return 0;
}

int main(void)
{
	int ret = 0;

	ret += test_riscv_seed_polls_until_es16();
	ret += test_riscv_seed_rejects_dead();
	ret += test_riscv_seed_times_out_on_wait();
	ret += test_cpu_es_get_masks_status_bits();
	ret += test_cpu_es_get_rejects_dead();

	return ret;
}
