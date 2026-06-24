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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <protobuf-c/protobuf-c.h>

int test_nanosleep(const struct timespec *req, struct timespec *rem);

#define esdm_rpcc_get_unpriv_service test_esdm_rpcc_get_unpriv_service
#define esdm_rpcc_put_unpriv_service test_esdm_rpcc_put_unpriv_service
#define unpriv_access__rpc_get_seed test_unpriv_access__rpc_get_seed
#define nanosleep test_nanosleep
#include "../../service-rpc/client/esdm_rpc_get_seed_c.c"
#undef nanosleep
#undef unpriv_access__rpc_get_seed
#undef esdm_rpcc_put_unpriv_service
#undef esdm_rpcc_get_unpriv_service

static struct esdm_rpc_client_connection fake_conn;
static const uint8_t success_seed[] = { 0x23, 0x42, 0x61, 0x80 };
static size_t rpc_call_count;
static size_t sleep_call_count;
#ifdef ESDM_TESTMODE
static size_t rpc_client_written;
#endif

enum mock_mode {
	MOCK_MODE_RETRY_SUCCESS,
	MOCK_MODE_SHORT_SUCCESS,
};

static enum mock_mode mock_mode = MOCK_MODE_RETRY_SUCCESS;

void _esdm_logger(const enum esdm_logger_verbosity severity,
		  const enum esdm_logger_class class_, const char *file,
		  const char *func, const uint32_t line, const char *fmt, ...)
{
	(void)severity;
	(void)class_;
	(void)file;
	(void)func;
	(void)line;
	(void)fmt;
}

#ifdef ESDM_TESTMODE
void esdm_test_shm_status_add_rpc_client_written(size_t written)
{
	rpc_client_written += written;
}
#endif

static void reset_mocks(void)
{
	rpc_call_count = 0;
	sleep_call_count = 0;
#ifdef ESDM_TESTMODE
	rpc_client_written = 0;
#endif
}

int test_nanosleep(const struct timespec *req, struct timespec *rem)
{
	(void)req;
	(void)rem;
	sleep_call_count++;
	return 0;
}

int test_esdm_rpcc_get_unpriv_service(esdm_rpc_client_connection_t **rpc_conn,
				      void *int_data)
{
	(void)int_data;
	*rpc_conn = &fake_conn;
	return 0;
}

void test_esdm_rpcc_put_unpriv_service(esdm_rpc_client_connection_t *rpc_conn)
{
	(void)rpc_conn;
}

void test_unpriv_access__rpc_get_seed(ProtobufCService *service,
				      const GetSeedRequest *input,
				      GetSeedResponse_Closure closure,
				      void *closure_data)
{
	GetSeedResponse response = GET_SEED_RESPONSE__INIT;

	(void)service;
	(void)input;

	switch (mock_mode) {
	case MOCK_MODE_RETRY_SUCCESS:
		if (rpc_call_count == 0) {
			response.ret = -EAGAIN;
		} else {
			response.ret = (int64_t)sizeof(success_seed);
			response.randval.data = (uint8_t *)success_seed;
			response.randval.len = sizeof(success_seed);
		}
		break;
	case MOCK_MODE_SHORT_SUCCESS:
		response.ret = (int64_t)sizeof(success_seed);
		response.randval.data = (uint8_t *)success_seed;
		response.randval.len = sizeof(success_seed) - 1;
		break;
	}

	rpc_call_count++;
	closure(&response, closure_data);
}

int main(int argc, char *argv[])
{
	uint8_t buf[sizeof(success_seed)];
	uint8_t zero[sizeof(success_seed)] = { 0 };
	int ret = 0;
	ssize_t rc;

	(void)argc;
	(void)argv;

	reset_mocks();
	memset(buf, 0, sizeof(buf));
	mock_mode = MOCK_MODE_RETRY_SUCCESS;

	rc = esdm_rpcc_get_seed_int(buf, sizeof(buf), 0, NULL);
	if (rc != (ssize_t)sizeof(success_seed)) {
		printf("retrying get_seed returned %zd instead of %zu\n", rc,
		       sizeof(success_seed));
		ret = 1;
		goto out;
	}
	if (memcmp(buf, success_seed, sizeof(buf)) != 0) {
		printf("retrying get_seed did not copy returned seed bytes\n");
		ret = 1;
		goto out;
	}
	if (rpc_call_count != 2 || sleep_call_count != 1) {
		printf("retrying get_seed used %zu RPC calls and %zu sleeps\n",
		       rpc_call_count, sleep_call_count);
		ret = 1;
		goto out;
	}
#ifdef ESDM_TESTMODE
	if (rpc_client_written != sizeof(success_seed)) {
		printf("retrying get_seed recorded %zu written bytes instead of %zu\n",
		       rpc_client_written, sizeof(success_seed));
		ret = 1;
		goto out;
	}
#endif

	reset_mocks();
	memset(buf, 0, sizeof(buf));
	mock_mode = MOCK_MODE_SHORT_SUCCESS;

	rc = esdm_rpcc_get_seed_int(buf, sizeof(buf), ESDM_GET_SEED_NONBLOCK,
				    NULL);
	if (rc != -EFAULT) {
		printf("short get_seed response returned %zd instead of -EFAULT\n",
		       rc);
		ret = 1;
		goto out;
	}
	if (memcmp(buf, zero, sizeof(buf)) != 0) {
		printf("short get_seed response copied partial seed bytes\n");
		ret = 1;
		goto out;
	}
#ifdef ESDM_TESTMODE
	if (rpc_client_written != 0) {
		printf("short get_seed response recorded %zu written bytes\n",
		       rpc_client_written);
		ret = 1;
		goto out;
	}
#endif

out:
	return ret;
}
