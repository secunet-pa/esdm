/*
 * Copyright (C) 2026, Stephan Mueller <smueller@chronox.de>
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
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#include "threading_support.h"

struct wait_regression_ctx {
	pthread_mutex_t lock;
	pthread_cond_t cv;
	bool release_worker;
	bool helper_ready;
	bool helper_done;
	bool quick_worker_ran;
	int helper_ret;
	int helper_wait_ret;
};

static int blocking_worker(void *arg)
{
	struct wait_regression_ctx *ctx = arg;

	pthread_mutex_lock(&ctx->lock);
	while (!ctx->release_worker)
		pthread_cond_wait(&ctx->cv, &ctx->lock);
	pthread_mutex_unlock(&ctx->lock);

	return 0;
}

static int quick_worker(void *arg)
{
	bool *ran = arg;

	*ran = true;
	return 0;
}

static void *helper_parent(void *arg)
{
	struct wait_regression_ctx *ctx = arg;

	pthread_mutex_lock(&ctx->lock);
	ctx->helper_ready = true;
	pthread_cond_broadcast(&ctx->cv);
	pthread_mutex_unlock(&ctx->lock);

	ctx->helper_ret = thread_start(quick_worker, &ctx->quick_worker_ran,
				       0, NULL);
	if (!ctx->helper_ret)
		ctx->helper_wait_ret = thread_wait(true);

	pthread_mutex_lock(&ctx->lock);
	ctx->helper_done = true;
	pthread_cond_broadcast(&ctx->cv);
	pthread_mutex_unlock(&ctx->lock);

	return NULL;
}

static int wait_for_helper_done(struct wait_regression_ctx *ctx)
{
	struct timespec timeout;
	int ret;

	ret = clock_gettime(CLOCK_REALTIME, &timeout);
	if (ret)
		return errno;
	timeout.tv_sec += 2;

	pthread_mutex_lock(&ctx->lock);
	while (!ctx->helper_done) {
		ret = pthread_cond_timedwait(&ctx->cv, &ctx->lock, &timeout);
		if (ret)
			break;
	}
	pthread_mutex_unlock(&ctx->lock);

	return ret;
}

int main(int argc, char *argv[])
{
	struct wait_regression_ctx ctx = {
		.lock = PTHREAD_MUTEX_INITIALIZER,
		.cv = PTHREAD_COND_INITIALIZER,
	};
	pthread_t helper;
	int ret;

	(void)argc;
	(void)argv;

	ret = thread_init(THREADING_MAX_THREADS);
	if (ret) {
		fprintf(stderr, "thread_init failed: %d\n", ret);
		return 1;
	}

	ret = thread_start(blocking_worker, &ctx, 0, NULL);
	if (ret) {
		fprintf(stderr, "initial thread_start failed: %d\n", ret);
		return 1;
	}

	ret = pthread_create(&helper, NULL, helper_parent, &ctx);
	if (ret) {
		fprintf(stderr, "helper thread creation failed: %d\n", ret);
		return 1;
	}

	pthread_mutex_lock(&ctx.lock);
	while (!ctx.helper_ready)
		pthread_cond_wait(&ctx.cv, &ctx.lock);
	pthread_mutex_unlock(&ctx.lock);

	/* Allow the helper to block in thread_start while the slot is busy. */
	usleep(100000);

	pthread_mutex_lock(&ctx.lock);
	if (ctx.helper_done) {
		pthread_mutex_unlock(&ctx.lock);
		fprintf(stderr, "helper unexpectedly finished before the slot was released\n");
		return 1;
	}
	ctx.release_worker = true;
	pthread_cond_broadcast(&ctx.cv);
	pthread_mutex_unlock(&ctx.lock);

	ret = thread_wait(true);
	if (ret) {
		fprintf(stderr, "thread_wait failed: %d\n", ret);
		return 1;
	}

	ret = wait_for_helper_done(&ctx);
	if (ret) {
		if (ret == ETIMEDOUT) {
			fprintf(stderr,
				"helper stayed blocked after the slot became reusable\n");
		} else {
			fprintf(stderr, "helper completion wait failed: %d\n", ret);
		}
		return 1;
	}

	ret = pthread_join(helper, NULL);
	if (ret) {
		fprintf(stderr, "helper join failed: %d\n", ret);
		return 1;
	}

	if (ctx.helper_ret) {
		fprintf(stderr, "helper thread_start failed: %d\n", ctx.helper_ret);
		return 1;
	}
	if (ctx.helper_wait_ret) {
		fprintf(stderr, "helper thread_wait failed: %d\n",
			ctx.helper_wait_ret);
		return 1;
	}
	if (!ctx.quick_worker_ran) {
		fprintf(stderr, "quick worker was not executed\n");
		return 1;
	}

	ret = thread_release(false, false);
	if (ret) {
		fprintf(stderr, "thread_release failed: %d\n", ret);
		return 1;
	}

	return 0;
}
