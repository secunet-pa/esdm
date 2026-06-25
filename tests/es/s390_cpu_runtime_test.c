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

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef __s390__
#define __s390__ 1
#endif

#define TEST_CPACF_QUERY_SIZE 16

static unsigned int query_calls;
static unsigned int trng_calls;

static void test_cpacf_query(uint8_t *query)
{
	query_calls++;
	memset(query, 0, TEST_CPACF_QUERY_SIZE);
}

static void test_cpacf_trng(uint8_t *ucbuf, unsigned long ucbuf_len,
			    uint8_t *cbuf, unsigned long cbuf_len)
{
	(void)ucbuf;
	(void)ucbuf_len;
	(void)cbuf;
	(void)cbuf_len;
	trng_calls++;
}

#define ESDM_S390_PRNO_QUERY_AVAILABLE() 1
#define ESDM_S390_CPACF_QUERY(query) test_cpacf_query(query)
#define ESDM_S390_CPACF_TRNG(ucbuf, ucbuf_len, cbuf, cbuf_len)              \
	test_cpacf_trng((ucbuf), (ucbuf_len), (cbuf), (cbuf_len))
#include "es_cpu/cpu_random_s390.h"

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

int main(int argc, char *argv[])
{
	unsigned long val = 0;

	(void)argc;
	(void)argv;

	if (cpu_es_available()) {
		printf("s390 CPU ES unexpectedly reported support\n");
		return 1;
	}

	if (query_calls != 1) {
		printf("s390 CPU ES queried support %u times after availability check\n",
		       query_calls);
		return 1;
	}

	if (cpu_es_get(&val)) {
		printf("s390 CPU ES unexpectedly returned data\n");
		return 1;
	}

	if (query_calls != 1) {
		printf("s390 CPU ES did not cache support query result\n");
		return 1;
	}

	if (trng_calls != 0) {
		printf("s390 CPU ES executed TRNG despite missing support\n");
		return 1;
	}

	return 0;
}
