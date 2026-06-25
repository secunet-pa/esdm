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

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_node.h"
#include "esdm_rpc_service.h"

struct get_seed_capture {
	int called;
	int64_t ret;
	size_t randval_len;
	uint64_t size_word;
};

static void esdm_rpc_get_seed_capture_cb(const GetSeedResponse *response,
					 void *closure_data)
{
	struct get_seed_capture *capture = closure_data;

	capture->called = 1;
	capture->ret = response->ret;
	capture->randval_len = response->randval.len;
	capture->size_word = 0;

	if (response->randval.data != NULL &&
	    response->randval.len >= sizeof(capture->size_word))
		memcpy(&capture->size_word, response->randval.data,
		       sizeof(capture->size_word));
}

static int esdm_rpc_get_seed_required_size(uint64_t *size)
{
	struct get_seed_capture capture = { 0 };
	GetSeedRequest request = GET_SEED_REQUEST__INIT;

	request.len = sizeof(*size);
	request.flags = 0;

	esdm_rpc_get_seed(NULL, &request, esdm_rpc_get_seed_capture_cb, &capture);

	if (!capture.called) {
		printf("esdm_rpc_get_seed did not invoke the response closure\n");
		return 1;
	}

	if (capture.ret != -EMSGSIZE) {
		printf("esdm_rpc_get_seed did not return -EMSGSIZE for size probe: %" PRId64
		       "\n",
		       capture.ret);
		return 1;
	}

	if (capture.randval_len != sizeof(*size)) {
		printf("esdm_rpc_get_seed returned unexpected size probe payload length %zu\n",
		       capture.randval_len);
		return 1;
	}

	*size = capture.size_word;
	return 0;
}

int main(int argc, char *argv[])
{
	uint64_t buf[512 / sizeof(uint64_t)];
	struct get_seed_capture capture = { 0 };
	GetSeedRequest request = GET_SEED_REQUEST__INIT;
	uint64_t cpu;
	uint64_t size = 0;
	int ret;
	ssize_t rc;

	(void)argc;
	(void)argv;

#ifndef ESDM_TESTMODE
	if (getuid()) {
		printf("Program must be started as root\n");
		return 77;
	}
#endif

	ret = esdm_init();
	if (ret)
		return ret;

	ret = esdm_rpc_get_seed_required_size(&size);
	if (ret)
		goto out;

	if (size > sizeof(buf)) {
		printf("esdm_rpc_get_seed specifies a buffer that is too large: %" PRIu64
		       "\n",
		       size);
		ret = 1;
		goto out;
	}

	/*
	 * get_seed only returns data after all DRNGs are seeded, but each
	 * request only seeds one DRNG - thus allow requests up to the allowed
	 * number of DRNGs.
	 */
	for_each_online_node (cpu) {
		rc = esdm_get_seed(buf, sizeof(buf), ESDM_GET_SEED_NONBLOCK);
		if (rc != -EAGAIN)
			break;
	}

	request.len = size;
	request.flags = 0;
	esdm_rpc_get_seed(NULL, &request, esdm_rpc_get_seed_capture_cb, &capture);

	if (!capture.called) {
		printf("esdm_rpc_get_seed did not invoke the response closure\n");
		ret = 1;
		goto out;
	}

	if (capture.ret < 0) {
		printf("esdm_rpc_get_seed returned an error %" PRId64 "\n",
		       capture.ret);
		ret = 1;
		goto out;
	}

	if (capture.ret == 0) {
		printf("esdm_rpc_get_seed was unable to produce entropy\n");
		ret = 77;
		goto out;
	}

	if (capture.size_word != size) {
		printf("esdm_rpc_get_seed returned an unexpected size word %" PRIu64
		       " instead of %" PRIu64 "\n",
		       capture.size_word, size);
		ret = 1;
		goto out;
	}

	if (capture.randval_len != (size_t)capture.size_word) {
		printf("esdm_rpc_get_seed returned mismatched payload length %zu for size word %" PRIu64
		       "\n",
		       capture.randval_len, capture.size_word);
		ret = 1;
		goto out;
	}

	if ((uint64_t)capture.ret != capture.size_word) {
		printf("esdm_rpc_get_seed returned mismatched response code %" PRId64
		       " for size word %" PRIu64 "\n",
		       capture.ret, capture.size_word);
		ret = 1;
		goto out;
	}

	printf("esdm_rpc_get_seed returned payload length %zu for size word %" PRIu64
	       "\n",
	       capture.randval_len, capture.size_word);
	ret = 0;

out:
	esdm_fini();
	return ret;
}
