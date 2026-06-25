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
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE
struct pr_worker_ctx {
	uint8_t buf[ESDM_DRNG_BLOCKSIZE * 2];
	ssize_t rc;
	struct timespec cpu_start;
	struct timespec cpu_end;
};

static uint64_t ts_diff_ns(const struct timespec *start,
			   const struct timespec *end)
{
	int64_t sec = end->tv_sec - start->tv_sec;
	int64_t nsec = end->tv_nsec - start->tv_nsec;

	if (nsec < 0) {
		sec--;
		nsec += 1000000000LL;
	}
	if (sec < 0)
		return 0;

	return (uint64_t)sec * 1000000000ULL + (uint64_t)nsec;
}

static void *pr_worker(void *arg)
{
	struct pr_worker_ctx *ctx = arg;

	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ctx->cpu_start) != 0) {
		ctx->rc = -errno;
		return NULL;
	}

	ctx->rc = esdm_get_random_bytes_pr(ctx->buf, sizeof(ctx->buf));
	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ctx->cpu_end) != 0 &&
	    ctx->rc >= 0)
		ctx->rc = -errno;

	return NULL;
}

static int esdm_get_random_bytes_pr_pool_lock_test(void)
{
	static const struct timespec hold_ts = {
		.tv_sec = 0,
		.tv_nsec = 200000000L,
	};
	const uint64_t max_cpu_ns = 100000000ULL;
	struct pr_worker_ctx ctx;
	pthread_t tid;
	uint64_t cpu_ns;
	int ret = 0;

	memset(&ctx, 0, sizeof(ctx));
	esdm_logger_set_verbosity(LOGGER_DEBUG);

	/* Ensure seeding completes promptly for the regression test. */
	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_init();
	if (ret)
		return ret;

	esdm_force_fully_seeded_all_drbgs();

	esdm_pool_lock();
	ret = pthread_create(&tid, NULL, pr_worker, &ctx);
	if (ret) {
		printf("pthread_create failed: %d\n", ret);
		ret = 1;
		esdm_pool_unlock();
		goto out;
	}

	nanosleep(&hold_ts, NULL);
	esdm_pool_unlock();

	ret = pthread_join(tid, NULL);
	if (ret) {
		printf("pthread_join failed: %d\n", ret);
		ret = 1;
		goto out;
	}

	if (ctx.rc <= 0) {
		printf("PR request failed while pool lock was contended: %zd\n",
		       ctx.rc);
		ret = 1;
		goto out;
	}

	cpu_ns = ts_diff_ns(&ctx.cpu_start, &ctx.cpu_end);
	if (cpu_ns > max_cpu_ns) {
		printf("PR request consumed too much CPU while waiting for the pool lock\n");
		printf("CPU time: %llu ns (threshold %llu ns)\n",
		       (unsigned long long)cpu_ns,
		       (unsigned long long)max_cpu_ns);
		ret = 1;
		goto out;
	}

out:
	esdm_fini();
	return ret;
}
#endif

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

#ifndef ESDM_TESTMODE
	if (getuid()) {
		printf("Program must be started as root\n");
		return 77;
	}

	return 77;
#else
	return esdm_get_random_bytes_pr_pool_lock_test();
#endif
}
