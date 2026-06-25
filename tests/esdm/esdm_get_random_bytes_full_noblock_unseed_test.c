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

#define _GNU_SOURCE
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_config_internal.h"
#include "esdm_definitions.h"
#include "esdm_logger.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE
static int esdm_get_random_bytes_full_noblock_unseed_test(void)
{
	cpu_set_t set;
	uint8_t buf[32];
	uint8_t bigbuf[ESDM_DRNG_MAX_REQSIZE + 32];
	uint8_t zero[sizeof(bigbuf)];
	ssize_t rc;
	int ret = 0;

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	memset(zero, 0, sizeof(zero));

	esdm_config_max_nodes_set(2);
	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	CPU_ZERO(&set);
	CPU_SET(1, &set);
	if (sched_setaffinity(getpid(), sizeof(cpu_set_t), &set) == -1) {
		printf("Cannot pin process to CPU 1\n");
		return 1;
	}
	if (sched_getcpu() < 1) {
		printf("Cannot pin process to CPU 1\n");
		return 1;
	}

	ret = esdm_init();
	if (ret)
		return ret;

	esdm_get_random_bytes(buf, sizeof(buf));

	/* Wait for all DRNGs to become fully seeded. */
	sleep(1);
	if (!esdm_state_fully_seeded()) {
		printf("ESDM is not fully seeded!\n");
		ret = 1;
		goto out;
	}

	esdm_test_full_generate_unseed_violation_reset();
	esdm_test_full_generate_unseed_set(1);
	rc = esdm_get_random_bytes_full_noblock(buf, sizeof(buf));
	if (rc != -EAGAIN) {
		printf("full noblock request should have returned -EAGAIN, got %zd\n",
		       rc);
		ret = 1;
		goto out;
	}

	if (esdm_test_full_generate_unseed_violation_get()) {
		printf("full noblock request generated from an unseeded DRNG\n");
		ret = 1;
		goto out;
	}

	rc = esdm_get_random_bytes_full_noblock(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("full noblock retry failed unexpectedly: %zd\n", rc);
		ret = 1;
		goto out;
	}

	memset(bigbuf, 0x5a, sizeof(bigbuf));
	esdm_test_full_generate_unseed_violation_reset();
	esdm_test_full_generate_unseed_set(2);
	rc = esdm_get_random_bytes_full_noblock(bigbuf, sizeof(bigbuf));
	if (rc != -EAGAIN) {
		printf("multi-chunk full noblock request should have returned -EAGAIN, got %zd\n",
		       rc);
		ret = 1;
		goto out;
	}
	if (esdm_test_full_generate_unseed_violation_get()) {
		printf("multi-chunk full noblock request generated from an unseeded DRNG\n");
		ret = 1;
		goto out;
	}
	if (memcmp(zero, bigbuf, sizeof(bigbuf))) {
		printf("multi-chunk full noblock request left partial output behind\n");
		ret = 1;
		goto out;
	}

#if SIZE_MAX > UINT32_MAX
	rc = esdm_get_random_bytes_full_noblock(buf, (size_t)UINT32_MAX + 1U);
	if (rc != -EINVAL) {
		printf("oversized full noblock request should have returned -EINVAL, got %zd\n",
		       rc);
		ret = 1;
		goto out;
	}
#endif

out:
	esdm_test_full_generate_unseed_set(0);
	esdm_fini();
	return ret;
}
#endif

int main(int argc, char *argv[])
{
#ifdef ESDM_TESTMODE
	(void)argc;
	(void)argv;
	return esdm_get_random_bytes_full_noblock_unseed_test();
#else
	(void)argc;
	(void)argv;
	return 77;
#endif
}
