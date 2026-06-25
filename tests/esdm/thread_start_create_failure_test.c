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

#include <errno.h>
#include <stdio.h>

#include "esdm_logger.h"
#include "test_pertubation.h"
#include "threading_support.h"

static int worker_runs = 0;

static int thread_start_create_failure_worker(void *arg)
{
	(void)arg;
	worker_runs++;
	return 0;
}

int main(int argc, char *argv[])
{
	int ret;
	int test_ret = 0;
	bool force_release = false;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	ret = thread_init(1);
	if (ret) {
		printf("thread_init failed: %d\n", ret);
		return 1;
	}

#ifndef ESDM_TESTMODE
	printf("ESDM testmode disabled, skipping pthread_create failure test\n");
	test_ret = 77;
#else
	esdm_test_fail_next_pthread_create(ENOMEM);

	ret = thread_start(thread_start_create_failure_worker, NULL, 0, NULL);
	if (ret != -ENOMEM) {
		printf("thread_start should fail with -ENOMEM, got %d\n", ret);
		test_ret = 1;
		goto out;
	}

	ret = thread_start(thread_start_create_failure_worker, NULL, 0, NULL);
	if (ret) {
		printf("thread_start should succeed after failure recovery, got %d\n",
		       ret);
		test_ret = 1;
		goto out;
	}

	ret = thread_release(false, false);
	if (ret) {
		printf("thread_release failed: %d\n", ret);
		return 1;
	}

	if (worker_runs != 1) {
		printf("worker should run once after recovery, ran %d times\n",
		       worker_runs);
		return 1;
	}

	return 0;
#endif

out:
	force_release = (test_ret != 77);
	ret = thread_release(force_release, false);
	if (!test_ret && ret) {
		printf("thread_release failed: %d\n", ret);
		return 1;
	}

	return test_ret;
}
