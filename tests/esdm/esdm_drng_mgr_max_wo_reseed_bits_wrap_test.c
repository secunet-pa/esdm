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
#include <stdio.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_config.h"
#include "esdm_config_internal.h"
#include "esdm_drng_mgr.h"
#include "esdm_es_mgr.h"
#include "ret_checkers.h"

#ifdef ESDM_TESTMODE
static void esdm_disable_entropy_sources(void)
{
	esdm_config_es_cpu_entropy_rate_set(0);
	esdm_config_es_tpm2_entropy_rate_set(0);
	esdm_config_es_jent_entropy_rate_set(0);
	esdm_config_es_krng_entropy_rate_set(0);
	esdm_config_es_hwrand_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(0);
	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_jent_kernel_entropy_rate_set(0);
}

static int esdm_drng_mgr_max_wo_reseed_bits_wrap_test(void)
{
	uint8_t buf[1024 * 1024];
	uint32_t i;
	int ret;

	esdm_config_max_nodes_set(1);
	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	CKINT(esdm_init());
	if (esdm_get_random_bytes(buf, sizeof(buf)) != sizeof(buf)) {
		printf("cannot obtain initial random data\n");
		goto err;
	}

	/* Wait for fully seeded */
	sleep(1);

	if (!esdm_state_fully_seeded()) {
		printf("ESDM is not fully seeded!\n");
		goto err;
	}

	esdm_drng_seed_work();
	if (!esdm_state_fully_seeded()) {
		printf("ESDM lost fully seeded state after seed work!\n");
		goto err;
	}

	esdm_config_drng_max_wo_reseed_set(UINT32_MAX);
	esdm_config_drng_max_wo_reseed_bits_set(UINT32_MAX - 1);
	esdm_disable_entropy_sources();

	for (i = 0; i < 512; i++) {
		if (esdm_get_random_bytes(buf, sizeof(buf)) != sizeof(buf)) {
			printf("cannot obtain random data in wrap iteration %u\n",
			       i);
			goto err;
		}
	}

	if (esdm_state_operational())
		(void)esdm_get_random_bytes(buf, 1);

	if (esdm_state_operational()) {
		printf("DRNG remained operational after bit-accounting wrap threshold\n");
		goto err;
	}

	ret = 0;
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
	return esdm_drng_mgr_max_wo_reseed_bits_wrap_test();
#else
	(void)argc;
	(void)argv;
	return 77;
#endif
}
