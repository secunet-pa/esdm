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
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_es_mgr.h"
#include "esdm_logger.h"
#include "ret_checkers.h"
#include "test_pertubation.h"

#ifdef ESDM_TESTMODE
static void esdm_disable_all_entropy_sources(void)
{
	esdm_config_es_cpu_entropy_rate_set(0);
	esdm_config_es_tpm2_entropy_rate_set(0);
	esdm_config_es_jent_entropy_rate_set(0);
	esdm_config_es_krng_entropy_rate_set(0);
	esdm_config_es_hwrand_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(0);
	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_pkcs11_entropy_rate_set(0);
	esdm_config_es_jent_kernel_entropy_rate_set(0);
}

static void esdm_reset_all_entropy_sources(void)
{
	uint32_t i;

	for_each_esdm_es (i) {
		if (esdm_es[i]->reset)
			esdm_es[i]->reset();
	}
}

static int esdm_get_random_bytes_pr_test(void)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 };
	uint8_t buf[16];
	int initial_seed_events;
	unsigned int i;
	int ret = 0;
	ssize_t rc;

	esdm_logger_set_verbosity(LOGGER_DEBUG);

	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	CKINT(esdm_init());

	esdm_get_random_bytes(buf, sizeof(buf));

	/* Wait for fully seeded */
	sleep(1);

	if (!esdm_state_fully_seeded()) {
		printf("ESDM is not fully seeded!\n");
		goto err;
	}

	atomic_set(&seed_entropy_ptr, -1);

	rc = esdm_get_random_bytes_pr(buf, sizeof(buf));
	if (rc <= 0) {
		printf("initial PR request failed: %zd\n", rc);
		goto err;
	}

	initial_seed_events = atomic_read(&seed_entropy_ptr);
	if (initial_seed_events < 0) {
		printf("initial PR reseed was not observed\n");
		goto err;
	}

	for (i = 0; i < 50; i++) {
		if (atomic_read(&seed_entropy_ptr) > initial_seed_events)
			break;
		nanosleep(&ts, NULL);
	}

	if (atomic_read(&seed_entropy_ptr) <= initial_seed_events) {
		printf("background PR reseed was not observed\n");
		goto err;
	}

	esdm_disable_all_entropy_sources();
	esdm_reset_all_entropy_sources();

	rc = esdm_get_random_bytes_pr_noblock(buf, sizeof(buf));
	if (rc != -EAGAIN) {
		printf("non-blocking PR request returned %zd instead of -EAGAIN\n",
		       rc);
		goto err;
	}

	atomic_set(&seed_entropy_ptr, -1);
	rc = esdm_get_random_bytes_pr(buf, sizeof(buf));
	if (rc != 0) {
		printf("PR request returned %zd bytes without fresh entropy\n", rc);
		goto err;
	}

	if (atomic_read(&seed_entropy_ptr) < 0) {
		printf("request-time PR reseed was not attempted\n");
		goto err;
	}

out:
	esdm_fini();
	return ret;
err:
	ret = 1;
	goto out;
}
#endif

int main(int argc, char *argv[])
{
#ifdef ESDM_TESTMODE
	(void)argc;
	(void)argv;
	return esdm_get_random_bytes_pr_test();
#else
	(void)argc;
	(void)argv;
	return 77;
#endif
}
