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

#ifndef _CPU_RANDOM_RISCV
#define _CPU_RANDOM_RISCV

#if defined(__riscv)

#include <stdint.h>

#include "bool.h"

#define ESDM_CPU_ES_IMPLEMENTED

#define RISCV_SEED_OPST_SHIFT	30U
#define RISCV_SEED_OPST_BIST	0U
#define RISCV_SEED_OPST_WAIT	1U
#define RISCV_SEED_OPST_ES16	2U
#define RISCV_SEED_OPST_DEAD	3U
#define RISCV_SEED_ENTROPY_MASK	0xFFFFU
#define RISCV_SEED_RETRY_LOOPS	1024U

#ifndef RISCV_SEED_READ
static inline uint32_t riscv_seed_read(void)
{
	uint32_t data;

	__asm__ __volatile__("csrrw %0, 0x015, x0" : "=r"(data));

	return data;
}
#define RISCV_SEED_READ() riscv_seed_read()
#endif

static inline bool riscv_seed(uint32_t *seed_val)
{
	uint32_t data, opst;
	unsigned int tries;

	if (!seed_val)
		return false;

	for (tries = 0; tries < RISCV_SEED_RETRY_LOOPS; tries++) {
		data = RISCV_SEED_READ();
		opst = data >> RISCV_SEED_OPST_SHIFT;
		if (opst == RISCV_SEED_OPST_DEAD)
			return false;
		if (opst == RISCV_SEED_OPST_ES16) {
			*seed_val = data & RISCV_SEED_ENTROPY_MASK;
			return true;
		}
	}

	return false;
}

static inline bool cpu_es_get(unsigned long *buf)
{
	unsigned long data = 0;
	uint32_t seed = 0;
	unsigned int i = 0;

	if (!buf)
		return false;

	for (i = 0; i < (sizeof(data) / sizeof(seed)); i++) {
		if (!riscv_seed(&seed))
			return false;

		data |= ((unsigned long)seed) << (i * 32U);
	}

	*buf = data;
	return true;
}

static inline unsigned int cpu_es_multiplier(void)
{
	/*
	 * riscv-crypto-spec-scalar-1.0.0-rc6.pdf section 4.2 defines
	 * that each 32-bit SEED sample carries 16 bits of entropy.
	 */
	return 2;
}

#endif

#endif /* _CPU_RANDOM_RISCV */
