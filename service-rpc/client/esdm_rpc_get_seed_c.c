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
#include <sys/types.h>

#include "esdm_es_aux.h"
#include "esdm_rpc_client_helper.h"
#include "esdm_rpc_client_internal.h"
#include "esdm_rpc_service.h"
#include "math_helper.h"
#include "esdm_logger.h"
#include "memset_secure.h"
#include "ptr_err.h"
#include "ret_checkers.h"
#include "visibility.h"

struct esdm_get_seed_buf {
	ssize_t ret;
	uint8_t *buf;
	size_t buflen;
	unsigned int flags;
};

static bool esdm_rpcc_get_seed_response_valid(const GetSeedResponse *response,
					       unsigned int flags)
{
	uint32_t ret_len, required_entropy;
	uint64_t declared_len, entropy_rate;

	if (response->ret <= 0 || response->randval.data == NULL)
		return false;

	ret_len = (uint32_t)response->ret;
	if ((size_t)ret_len != response->randval.len)
		return false;
	if (ret_len < (2 * sizeof(uint64_t)))
		return false;

	memcpy(&declared_len, response->randval.data, sizeof(declared_len));
	memcpy(&entropy_rate, response->randval.data + sizeof(declared_len),
	       sizeof(entropy_rate));
	if (declared_len != ret_len)
		return false;

	required_entropy = esdm_get_seed_entropy_osr(
		!(flags & ESDM_GET_SEED_FULLY_SEEDED), false);
	return (entropy_rate >= required_entropy);
}

static void esdm_rpcc_get_seed_cb(const GetSeedResponse *response,
				  void *closure_data)
{
	struct esdm_get_seed_buf *buffer =
		(struct esdm_get_seed_buf *)closure_data;
	size_t buflen = buffer->buflen;
	uint32_t ret_len = 0;

	esdm_rpcc_error_check(response, buffer);

	buffer->ret = response->ret;
	if (response->ret > 0) {
		ret_len = (uint32_t)response->ret;
		if ((size_t)ret_len > buflen ||
		    !esdm_rpcc_get_seed_response_valid(response, buffer->flags)) {
			if (buffer->buf != NULL)
				memset_secure(buffer->buf, 0, buflen);
			buffer->buflen = 0;
			buffer->ret = -EPROTO;
			return;
		}
	}

	buffer->buflen = min_size(response->randval.len, buflen);

	/* only copy if data present and output buffer valid */
	if (response->ret > 0 && response->randval.data != NULL &&
	    buffer->buf != NULL) {
		memcpy(buffer->buf, response->randval.data, buffer->buflen);
		buffer->ret = (ssize_t)buffer->buflen;
	}

	/* Zeroization of response is handled in esdm_rpc_client_read_handler */
}

DSO_PUBLIC
ssize_t esdm_rpcc_get_seed_int(uint8_t *buf, size_t buflen, unsigned int flags,
			       void *int_data)
{
	GetSeedRequest msg = GET_SEED_REQUEST__INIT;
	esdm_rpc_client_connection_t *rpc_conn = NULL;
	struct esdm_get_seed_buf buffer;
	ssize_t ret = 0;
	int noblock = flags & ESDM_GET_SEED_NONBLOCK;

	CKINT(esdm_rpcc_get_unpriv_service(&rpc_conn, int_data));

	buffer.ret = -ETIMEDOUT;
	buffer.buf = buf;
	buffer.buflen = buflen;
	buffer.flags = flags;

	msg.len = buflen;
	msg.flags = flags;

	for (;;) {
		buffer.buflen = buflen;
		unpriv_access__rpc_get_seed(&rpc_conn->service, &msg,
					    esdm_rpcc_get_seed_cb, &buffer);

		ret = buffer.ret;
		if (ret >= 0)
			esdm_test_shm_status_add_rpc_client_written(
				buffer.buflen);
		if (noblock || ret != -EAGAIN)
			break;

		/*
		 * The server-side always invokes the command non-blocking.
		 * Thus, we need to loop, in case the caller did not request
		 * non-blocking and ESDM cannot deliver data.
		 */
		nanosleep(&esdm_client_poll_ts, NULL);
	}

out:
	esdm_rpcc_put_unpriv_service(rpc_conn);
	return ret;
}

DSO_PUBLIC
ssize_t esdm_rpcc_get_seed(uint8_t *buf, size_t buflen, unsigned int flags)
{
	return esdm_rpcc_get_seed_int(buf, buflen, flags, NULL);
}
