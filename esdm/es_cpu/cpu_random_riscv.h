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
#include <sys/auxv.h>

#if defined(__linux__)
#include <sys/syscall.h>
#include <unistd.h>
#endif

#if defined(__has_include)
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#if __has_include(<asm/hwprobe.h>)
#include <asm/hwprobe.h>
#endif
#endif

#include "atomic.h"
#include "bool.h"

#define ESDM_CPU_ES_IMPLEMENTED
#define ESDM_CPU_ES_AVAILABLE_DEFINED

static inline int riscv_seed_available_hwprobe(void)
{
#if defined(__linux__) && defined(__NR_riscv_hwprobe) && \
	defined(RISCV_HWPROBE_KEY_IMA_EXT_0) && defined(RISCV_HWPROBE_EXT_ZKR)
	struct riscv_hwprobe pair = {
		.key = RISCV_HWPROBE_KEY_IMA_EXT_0,
	};

	if (syscall(__NR_riscv_hwprobe, &pair, 1, 0, NULL, 0) != 0)
		return -1;

	return !!(pair.value & RISCV_HWPROBE_EXT_ZKR);
#else
	return -1;
#endif
}

static inline int riscv_seed_available_auxv(void)
{
	unsigned long hwcap = getauxval(AT_HWCAP);

#if defined(HWCAP_RISCV_ZKR)
	return !!(hwcap & HWCAP_RISCV_ZKR);
#elif defined(HWCAP_ISA_ZKR)
	return !!(hwcap & HWCAP_ISA_ZKR);
#elif defined(COMPAT_HWCAP_ISA_ZKR)
	return !!(hwcap & COMPAT_HWCAP_ISA_ZKR);
#else
	(void)hwcap;
	return -1;
#endif
}

static inline int riscv_seed_available(void)
{
	static atomic_t riscv_seed_avail = ATOMIC_INIT(-1);
	int avail = atomic_read(&riscv_seed_avail);

	if (avail > -1)
		return avail;

	avail = riscv_seed_available_hwprobe();
	if (avail < 0)
		avail = riscv_seed_available_auxv();
	if (avail < 0)
		avail = false;

	if (atomic_cmpxchg(&riscv_seed_avail, -1, avail) != -1)
		avail = atomic_read(&riscv_seed_avail);

	return avail;
}

static inline bool cpu_es_available(void)
{
	return !!riscv_seed_available();
}

#define RISCV_SEED_RETRY_LOOPS 128
#define RISCV_SEED_ENTROPY_MASK UINT32_C(0x0000ffff)
#define RISCV_SEED_OPST_MASK UINT32_C(0xc0000000)
#define RISCV_SEED_OPST_ES16 UINT32_C(0x80000000)

static inline bool riscv_seed_try(uint32_t *data)
{
	uint32_t seed;

	__asm__ __volatile__("csrrw %0, 0x015, x0" : "=r"(seed));

	if ((seed & RISCV_SEED_OPST_MASK) != RISCV_SEED_OPST_ES16)
		return false;

	*data = seed & RISCV_SEED_ENTROPY_MASK;
	return true;
}

static inline bool cpu_es_get(unsigned long *buf)
{
	uint32_t seed[sizeof(unsigned long) / sizeof(uint32_t)];
	unsigned int i, retry;

	if (!cpu_es_available())
		return false;

	for (i = 0; i < (sizeof(seed) / sizeof(seed[0])); i++) {
		for (retry = 0; retry < RISCV_SEED_RETRY_LOOPS; retry++) {
			if (riscv_seed_try(&seed[i]))
				break;
		}
		if (retry == RISCV_SEED_RETRY_LOOPS)
			return false;
	}

	memcpy(buf, seed, sizeof(*buf));
	return true;
}

static inline unsigned int cpu_es_multiplier(void)
{
	if (!cpu_es_available())
		return 1;

	/*
	 * riscv-crypto-spec-scalar-1.0.0-rc6.pdf section 4.2 defines
	 * this requirement.
	 */
	return 2;
}

#endif

#endif /* _CPU_RANDOM_RISCV */
