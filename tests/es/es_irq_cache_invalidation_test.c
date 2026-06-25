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

#include <stdio.h>
#include <string.h>

#include "config.h"
#include "esdm_config.h"
#include "esdm_es_aux.h"
#include "esdm_es_irq.h"

#if defined(ESDM_TESTMODE) && (ESDM_IRQ_ENTROPY_BLOCKS != 0)
static const uint8_t es_irq_cache_test_seed[ESDM_DRNG_INIT_SEED_SIZE_BYTES] = {
	[0 ... ESDM_DRNG_INIT_SEED_SIZE_BYTES - 1] = 0xa5,
};

static int es_irq_cache_available_test(uint32_t requested_bits)
{
	struct entropy_es eb_es;
	int ret;

	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_irq_cache_prime_for_test(es_irq_cache_test_seed,
					    sizeof(es_irq_cache_test_seed),
					    requested_bits,
					    requested_bits);
	if (ret) {
		printf("ES IRQ cache - fail: unable to prime cache: %d\n", ret);
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	if (!esdm_irq_cache_try_get_for_test(&eb_es, requested_bits)) {
		printf("ES IRQ cache - fail: unable to fetch primed cached block\n");
		return 1;
	}

	if (eb_es.e_bits != requested_bits) {
		printf("ES IRQ cache - fail: expected %u cached entropy bits, received %u\n",
		       requested_bits, eb_es.e_bits);
		return 1;
	}

	printf("ES IRQ cache - pass: cached block returned before policy change\n");
	return 0;
}

static int es_irq_cache_rate_lower_test(uint32_t requested_bits)
{
	struct entropy_es eb_es;
	int ret;

	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_irq_cache_prime_for_test(es_irq_cache_test_seed,
					    sizeof(es_irq_cache_test_seed),
					    requested_bits,
					    requested_bits);
	if (ret) {
		printf("ES IRQ cache - fail: unable to prime cache before rate reduction: %d\n",
		       ret);
		return 1;
	}

	esdm_config_es_irq_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS / 2);
	if (esdm_config_es_irq_entropy_rate() !=
	    (ESDM_DRNG_SECURITY_STRENGTH_BITS / 2)) {
		printf("ES IRQ cache - fail: IRQ entropy rate did not drop to the reduced value\n");
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	if (esdm_irq_cache_try_get_for_test(&eb_es, requested_bits)) {
		printf("ES IRQ cache - fail: cached block survived IRQ rate reduction\n");
		return 1;
	}

	printf("ES IRQ cache - pass: IRQ rate reduction invalidated cache\n");
	return 0;
}

static int es_irq_cache_direct_disable_test(uint32_t requested_bits)
{
	struct entropy_es eb_es;
	int ret;

	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_irq_cache_prime_for_test(es_irq_cache_test_seed,
					    sizeof(es_irq_cache_test_seed),
					    requested_bits,
					    requested_bits);
	if (ret) {
		printf("ES IRQ cache - fail: unable to prime cache before direct disable: %d\n",
		       ret);
		return 1;
	}

	esdm_config_es_irq_entropy_rate_set(0);
	if (esdm_config_es_irq_entropy_rate() != 0) {
		printf("ES IRQ cache - fail: IRQ entropy rate did not drop to zero\n");
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	if (esdm_irq_cache_try_get_for_test(&eb_es, requested_bits)) {
		printf("ES IRQ cache - fail: cached block survived direct IRQ disable\n");
		return 1;
	}

	printf("ES IRQ cache - pass: direct IRQ disable invalidated cache\n");
	return 0;
}

static int es_irq_cache_sched_disable_test(uint32_t requested_bits)
{
	struct entropy_es eb_es;
	int ret;

	esdm_config_es_sched_entropy_rate_set(0);
	esdm_config_es_irq_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	ret = esdm_irq_cache_prime_for_test(es_irq_cache_test_seed,
					    sizeof(es_irq_cache_test_seed),
					    requested_bits,
					    requested_bits);
	if (ret) {
		printf("ES IRQ cache - fail: unable to prime cache before scheduler enable: %d\n",
		       ret);
		return 1;
	}

	esdm_config_es_sched_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);
	if (esdm_config_es_irq_entropy_rate() != 0) {
		printf("ES IRQ cache - fail: scheduler enable did not disable IRQ entropy\n");
		return 1;
	}

	memset(&eb_es, 0, sizeof(eb_es));
	if (esdm_irq_cache_try_get_for_test(&eb_es, requested_bits)) {
		printf("ES IRQ cache - fail: cached block survived scheduler-driven IRQ disable\n");
		return 1;
	}

	printf("ES IRQ cache - pass: scheduler enable invalidated IRQ cache\n");
	return 0;
}

int main(int argc, char *argv[])
{
	uint32_t requested_bits = esdm_get_seed_entropy_osr(false, true);
	int ret = 0;

	(void)argc;
	(void)argv;

	ret += es_irq_cache_available_test(requested_bits);
	ret += es_irq_cache_rate_lower_test(requested_bits);
	ret += es_irq_cache_direct_disable_test(requested_bits);
	ret += es_irq_cache_sched_disable_test(requested_bits);

	return ret;
}
#else
int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return 77;
}
#endif
