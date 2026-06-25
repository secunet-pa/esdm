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

#include <pthread.h>
#include <stdio.h>

#include "esdm_rpc_client.h"
#include "esdm_rpc_client_internal.h"

/* Keep the old buggy path deterministic enough to assert on descriptor state. */
void __wrap_free(void *ptr);

void __wrap_free(void *ptr)
{
	(void)ptr;
}

static void *fini_thread(void *arg)
{
	(void)arg;
	esdm_rpcc_fini_unpriv_service();
	return NULL;
}

int main(int argc, char *argv[])
{
	esdm_rpc_client_connection_t *rpc_conn = NULL;
	pthread_t tid;
	int ret;

	(void)argc;
	(void)argv;

	esdm_rpcc_set_max_online_nodes(1);
	ret = esdm_rpcc_init_unpriv_service(NULL);
	if (ret) {
		printf("Initialization failed: %d\n", ret);
		return 1;
	}

	ret = esdm_rpcc_get_unpriv_service(&rpc_conn, NULL);
	if (ret) {
		printf("Connection acquisition failed: %d\n", ret);
		return 1;
	}

	ret = pthread_create(&tid, NULL, fini_thread, NULL);
	if (ret) {
		printf("pthread_create failed: %d\n", ret);
		return 1;
	}

	ret = pthread_join(tid, NULL);
	if (ret) {
		printf("pthread_join failed: %d\n", ret);
		return 1;
	}

	if (rpc_conn->service.descriptor == NULL) {
		printf("Busy connection was destroyed before the holder released it\n");
		return 1;
	}

	return 0;
}
