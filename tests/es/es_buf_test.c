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

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "atomic_bool.h"
#include "bool.h"
#include "esdm_definitions.h"
#include "esdm_es_buf.h"
#include "esdm_es_mgr.h"

static pthread_mutex_t fill_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t fill_started_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t fill_resume_cv = PTHREAD_COND_INITIALIZER;
static int fill_started;
static int fill_resume;
static atomic_bool_t monitor_running = ATOMIC_BOOL_INIT(true);

uint32_t esdm_get_digestsize(void)
{
	return ESDM_DRNG_SECURITY_STRENGTH_BITS;
}

int esdm_sp80090c_compliant(void)
{
	return 0;
}

bool esdm_es_mgr_running(void)
{
	return atomic_bool_read(&monitor_running);
}

void esdm_es_mgr_monitor_wakeup(void)
{
}

void esdm_es_add_entropy(void)
{
}

static void es_buf_blocking_fill(struct entropy_es *eb_es,
				 uint32_t requested_bits, void *ctx)
{
	(void)requested_bits;
	(void)ctx;

	pthread_mutex_lock(&fill_lock);
	fill_started = 1;
	pthread_cond_signal(&fill_started_cv);
	while (!fill_resume)
		pthread_cond_wait(&fill_resume_cv, &fill_lock);
	pthread_mutex_unlock(&fill_lock);

	memset(eb_es->e, 0xa5, sizeof(eb_es->e));
	eb_es->e_bits = ESDM_DRNG_INIT_SEED_SIZE_BITS;
}

static void *es_buf_monitor_thread(void *arg)
{
	struct esdm_es_buf *buf = arg;
	int ret = esdm_es_buf_monitor(buf, ESDM_DRNG_INIT_SEED_SIZE_BITS,
				      es_buf_blocking_fill, NULL);

	return (void *)(intptr_t)ret;
}

int main(int argc, char *argv[])
{
	struct esdm_es_buf buf = ESDM_ES_BUF_INIT;
	struct entropy_es eb_es;
	pthread_t thread;
	void *thread_ret;
	int ret;

	(void)argc;
	(void)argv;

	ret = esdm_es_buf_alloc(&buf, 4, "test");
	if (ret) {
		printf("ES buffer - fail: alloc failed: %d\n", ret);
		return 1;
	}

	ret = esdm_es_buf_monitor(&buf, ESDM_DRNG_INIT_SEED_SIZE_BITS,
				  es_buf_blocking_fill, NULL);
	if (ret) {
		printf("ES buffer - fail: initial monitor run failed: %d\n", ret);
		esdm_es_buf_free(&buf);
		return 1;
	}

	ret = pthread_create(&thread, NULL, es_buf_monitor_thread, &buf);
	if (ret) {
		printf("ES buffer - fail: monitor thread creation failed: %d\n",
		       ret);
		esdm_es_buf_free(&buf);
		return 1;
	}

	pthread_mutex_lock(&fill_lock);
	while (!fill_started)
		pthread_cond_wait(&fill_started_cv, &fill_lock);
	pthread_mutex_unlock(&fill_lock);

	atomic_bool_set_false(&monitor_running);
	esdm_es_buf_reset(&buf);

	pthread_mutex_lock(&fill_lock);
	fill_resume = 1;
	pthread_cond_signal(&fill_resume_cv);
	pthread_mutex_unlock(&fill_lock);

	ret = pthread_join(thread, &thread_ret);
	if (ret) {
		printf("ES buffer - fail: monitor thread join failed: %d\n", ret);
		esdm_es_buf_free(&buf);
		return 1;
	}
	if ((intptr_t)thread_ret) {
		printf("ES buffer - fail: monitor thread returned error: %ld\n",
		       (long)(intptr_t)thread_ret);
		esdm_es_buf_free(&buf);
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	if (esdm_es_buf_try_get(&buf, &eb_es, ESDM_DRNG_INIT_SEED_SIZE_BITS)) {
		printf("ES buffer - fail: reset published stale cached data\n");
		esdm_es_buf_free(&buf);
		return 1;
	}

	if (eb_es.e_bits != 0 ||
	    memcmp(eb_es.e,
		   (uint8_t[ESDM_DRNG_INIT_SEED_SIZE_BYTES]){ 0 },
		   sizeof(eb_es.e))) {
		printf("ES buffer - fail: try_get modified output on cache miss\n");
		esdm_es_buf_free(&buf);
		return 1;
	}

	printf("ES buffer - pass: reset discarded in-flight refill\n");

	esdm_es_buf_free(&buf);
	return 0;
}
