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
#include <string.h>

#include "bool.h"

#define ESDM_CPU_ES_IMPLEMENTED

#if !defined(ESDM_TESTING) || !defined(ESDM_RISCV_SEED_FN)
static inline uint32_t riscv_seed(void)
{
	uint32_t data;

	__asm__ __volatile__("csrrw %0, 0x015, x0" : "=r"(data));

	return data;
}
#ifdef ESDM_RISCV_SEED_FN
#undef ESDM_RISCV_SEED_FN
#endif
#define ESDM_RISCV_SEED_FN riscv_seed
#endif

static inline bool cpu_es_get(unsigned long *buf)
{
	uint32_t tmp[sizeof(unsigned long) / sizeof(uint32_t)];
	unsigned int i = 0;

	for (i = 0; i < (sizeof(tmp) / sizeof(tmp[0])); i++)
		tmp[i] = ESDM_RISCV_SEED_FN();

	memcpy(buf, tmp, sizeof(tmp));
	return true;
}

static inline unsigned int cpu_es_multiplier(void)
{
	/*
	 * riscv-crypto-spec-scalar-1.0.0-rc6.pdf section 4.2 defines
	 * this requirement.
	 */
	return 2;
}

#endif

#endif /* _CPU_RANDOM_RISCV */
