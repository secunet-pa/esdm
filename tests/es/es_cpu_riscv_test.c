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

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef __riscv
#define __riscv
#endif

#define ESDM_TESTING

static uint32_t mock_seed_idx;
static const uint32_t mock_seed_data[] = { 0x11223344U, 0x55667788U };

static uint32_t mock_riscv_seed(void)
{
	return mock_seed_data[mock_seed_idx++];
}

#define ESDM_RISCV_SEED_FN mock_riscv_seed
#include "es_cpu/cpu_random_riscv.h"

struct test_buf {
	unsigned long value;
	uint8_t guard[64];
};

int main(int argc, char *argv[])
{
	struct test_buf buf;
	uint32_t expected[sizeof(unsigned long) / sizeof(uint32_t)];
	size_t i;

	(void)argc;
	(void)argv;

	memset(&buf, 0xA5, sizeof(buf));
	memcpy(expected, mock_seed_data, sizeof(expected));
	mock_seed_idx = 0;

	if (!cpu_es_get(&buf.value)) {
		printf("ES CPU RISC-V - fail: cpu_es_get returned false\n");
		return 1;
	}

	if (mock_seed_idx != (sizeof(unsigned long) / sizeof(uint32_t))) {
		printf("ES CPU RISC-V - fail: cpu_es_get consumed %u seed words, expected %zu\n",
		       mock_seed_idx,
		       sizeof(unsigned long) / sizeof(uint32_t));
		return 1;
	}

	if (memcmp(&buf.value, expected, sizeof(expected))) {
		printf("ES CPU RISC-V - fail: cpu_es_get did not write contiguous 32-bit values\n");
		return 1;
	}

	for (i = sizeof(buf.value); i < sizeof(buf); i++) {
		if (((const uint8_t *)&buf)[i] != 0xA5) {
			printf("ES CPU RISC-V - fail: cpu_es_get modified byte %zu outside destination\n",
			       i);
			return 1;
		}
	}

	printf("ES CPU RISC-V - pass: cpu_es_get stayed within the destination buffer\n");
	return 0;
}
