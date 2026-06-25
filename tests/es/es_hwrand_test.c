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

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "esdm_config.h"
#include "esdm_definitions.h"
#include "esdm_es_hwrand.h"
#include "esdm_es_mgr.h"

#ifdef ESDM_TESTMODE
static int es_hwrand_getdata_nowait(void)
{
	struct entropy_es eb_es;
	uint8_t zero[ESDM_DRNG_INIT_SEED_SIZE_BYTES];
	int pipefd[2];
	int flags;

	if (!esdm_es[esdm_ext_es_hwrand]->get_ent) {
		printf("ES HWRAND - fail: get_ent callback missing\n");
		return 1;
	}

	if (pipe(pipefd)) {
		perror("pipe");
		return 1;
	}

	flags = fcntl(pipefd[0], F_GETFL, 0);
	if (flags < 0 ||
	    fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) < 0) {
		perror("fcntl");
		close(pipefd[0]);
		close(pipefd[1]);
		return 1;
	}

	esdm_config_es_hwrand_entropy_rate_set(ESDM_DRNG_SECURITY_STRENGTH_BITS);

	memset(&eb_es, 0, sizeof(eb_es));
	memset(zero, 0, sizeof(zero));

	esdm_hwrand_set_fd(pipefd[0]);
	esdm_es[esdm_ext_es_hwrand]->get_ent(&eb_es,
					     ESDM_DRNG_INIT_SEED_SIZE_BITS,
					     true);
	if (eb_es.e_bits != 0) {
		printf("ES HWRAND - fail: stalled nonblocking source reported %u bits of entropy\n",
		       eb_es.e_bits);
		esdm_es[esdm_ext_es_hwrand]->fini();
		close(pipefd[1]);
		return 1;
	}

	if (memcmp(eb_es.e, zero, sizeof(zero))) {
		printf("ES HWRAND - fail: stalled nonblocking source modified the entropy buffer\n");
		esdm_es[esdm_ext_es_hwrand]->fini();
		close(pipefd[1]);
		return 1;
	}

	esdm_es[esdm_ext_es_hwrand]->fini();
	close(pipefd[1]);

	printf("ES HWRAND - pass: stalled source returns immediately with 0 entropy\n");
	return 0;
}
#endif

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;

#ifdef ESDM_TESTMODE
	return es_hwrand_getdata_nowait();
#else
	return 77;
#endif
}
