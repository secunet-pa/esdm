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
#include <unistd.h>

#include "esdm.h"
#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_drng_mgr.h"
#include "esdm_logger.h"
#include "test_pertubation.h"

int main(int argc, char *argv[])
{
#ifdef ESDM_TESTMODE
	uint8_t buf[32];
	ssize_t rc;
	int ret;

	(void)argc;
	(void)argv;

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_init();
	if (ret)
		return ret;

	esdm_config_es_cpu_entropy_rate_set(0);
	esdm_config_es_tpm2_entropy_rate_set(0);
	esdm_config_es_jent_entropy_rate_set(0);
	esdm_config_es_krng_entropy_rate_set(0);
	esdm_config_es_hwrand_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(0);
	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_jent_kernel_entropy_rate_set(0);

	esdm_reset();
	atomic_set(&seed_entropy_ptr, -1);

	if (esdm_state_operational()) {
		printf("ESDM unexpectedly operational after reset\n");
		ret = 1;
		goto out;
	}

	rc = esdm_get_random_bytes_full_noblock(buf, sizeof(buf));
	if (rc != -EAGAIN) {
		printf("nonblocking full read returned %zd instead of -EAGAIN\n",
		       rc);
		ret = 1;
		goto out;
	}

	if (atomic_read(&seed_entropy_ptr) >= 0) {
		printf("nonblocking full read triggered seeding\n");
		ret = 1;
		goto out;
	}

	if (esdm_state_operational()) {
		printf("nonblocking full read unexpectedly made ESDM operational\n");
		ret = 1;
		goto out;
	}

	esdm_config_es_cpu_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	esdm_config_es_jent_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	rc = esdm_get_random_bytes_full(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("blocking full read returned %zd\n", rc);
		ret = 1;
		goto out;
	}

	if (!esdm_state_operational()) {
		printf("blocking full read failed to restore operational state\n");
		ret = 1;
		goto out;
	}

	ret = 0;
out:
	esdm_fini();
	return ret;
#else
	(void)argc;
	(void)argv;
	printf("Test requires ESDM_TESTMODE\n");
	return 77;
#endif
}
