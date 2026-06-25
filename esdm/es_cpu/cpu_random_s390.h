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

#ifndef _CPU_RANDOM_S390
#define _CPU_RANDOM_S390

#if defined(__s390__)

#ifndef ESDM_S390_PRNO_QUERY_AVAILABLE
#ifdef ESDM_LINUX
#include <sys/auxv.h>
#if defined(__has_include)
#if __has_include(<asm/hwcap.h>)
#include <asm/hwcap.h>
#endif
#else
#include <asm/hwcap.h>
#endif
#endif
#endif

#include <stdint.h>

#include "atomic.h"
#include "bool.h"
#include "esdm_logger.h"

#define ESDM_CPU_ES_IMPLEMENTED

/* Function code 114 as per Principles of Operation */
#define CPACF_PRNO_TRNG 0x72
#define CPACF_PRNO 0xb93c /* MSA5 */
#define CPACF_QUERY_SIZE 16

static inline bool cpacf_query_func(const uint8_t *query, unsigned int func)
{
	return !!(query[func >> 3] & (uint8_t)(0x80U >> (func & 7)));
}

#ifndef ESDM_S390_PRNO_QUERY_AVAILABLE
static inline bool cpacf_prno_query_available(void)
{
#if defined(ESDM_LINUX) && defined(AT_HWCAP) && defined(HWCAP_S390_MSA5)
	return !!(getauxval(AT_HWCAP) & HWCAP_S390_MSA5);
#else
	return false;
#endif
}
#define ESDM_S390_PRNO_QUERY_AVAILABLE() cpacf_prno_query_available()
#endif

#ifndef ESDM_S390_CPACF_QUERY
/**
 * cpacf_query() - query the installed subfunctions of a CPACF instruction
 * @query: buffer receiving the 16-byte subfunction bitmask
 */
static inline void cpacf_query(uint8_t *query)
{
	register unsigned long r0 asm("0") = 0UL;
	register unsigned long r1 asm("1") = (unsigned long)query;

	__asm__ __volatile__(
		"0:\t.insn\trre,%[opc] << 16,0,1\n"
		"\tbrc\t1,0b\n" /* handle partial completion */
		: "+d"(r0), "+a"(r1)
		: [opc] "i"(CPACF_PRNO)
		: "cc", "memory");
}
#define ESDM_S390_CPACF_QUERY(query) cpacf_query(query)
#endif

#ifndef ESDM_S390_CPACF_TRNG
/**
 * cpacf_trng() - executes the TRNG subfunction of the PRNO instruction
 * @ucbuf: buffer for unconditioned data
 * @ucbuf_len: amount of unconditioned data to fetch in bytes
 * @cbuf: buffer for conditioned data
 * @cbuf_len: amount of conditioned data to fetch in bytes
 */
static inline void cpacf_trng(uint8_t *ucbuf, unsigned long ucbuf_len,
			      uint8_t *cbuf, unsigned long cbuf_len)
{
	register unsigned long r0 asm("0") = (unsigned long)CPACF_PRNO_TRNG;
	register unsigned long r2 asm("2") = (unsigned long)ucbuf;
	register unsigned long r3 asm("3") = (unsigned long)ucbuf_len;
	register unsigned long r4 asm("4") = (unsigned long)cbuf;
	register unsigned long r5 asm("5") = (unsigned long)cbuf_len;

	__asm__ __volatile__(
		"0:\t.insn\trre,%[opc] << 16,%[ucbuf],%[cbuf]\n"
		"\tbrc\t1,0b\n" /* handle partial completion */
		: [ucbuf] "+a"(r2), [ucbuflen] "+d"(r3), [cbuf] "+a"(r4),
		  [cbuflen] "+d"(r5)
		: [fc] "d"(r0), [opc] "i"(CPACF_PRNO)
		: "cc", "memory");
}
#define ESDM_S390_CPACF_TRNG(ucbuf, ucbuf_len, cbuf, cbuf_len)              \
	cpacf_trng((ucbuf), (ucbuf_len), (cbuf), (cbuf_len))
#endif

static inline bool cpu_es_available(void)
{
	static atomic_t trng_avail = ATOMIC_INIT(-1);
	uint8_t query[CPACF_QUERY_SIZE] = { 0 };
	int avail = atomic_read(&trng_avail);

	if (avail > -1)
		return !!avail;

	if (!ESDM_S390_PRNO_QUERY_AVAILABLE()) {
		atomic_set(&trng_avail, 0);
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
			    "s390 CPACF PRNO/TRNG support not detected\n");
		return false;
	}

	ESDM_S390_CPACF_QUERY(query);
	avail = cpacf_query_func(query, CPACF_PRNO_TRNG) ? 1 : 0;
	atomic_set(&trng_avail, avail);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ANY,
		    "s390 CPACF PRNO/TRNG support %sdetected\n",
		    avail ? "" : "not ");

	return !!avail;
}

static inline bool cpu_es_get(unsigned long *buf)
{
	if (!cpu_es_available())
		return false;

	ESDM_S390_CPACF_TRNG(NULL, 0, (uint8_t *)buf, sizeof(unsigned long));
	return true;
}

static inline unsigned int cpu_es_multiplier(void)
{
	return 1;
}

#endif

#endif /* _CPU_RANDOM_S390 */
