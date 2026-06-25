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

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "esdm_es_jent.h"
#include "esdm_rpc_service.h"

static unsigned int stub_call_count;
static size_t stub_last_buf_length;

int esdm_jent_status(char *buf, size_t buf_length)
{
	(void)buf;

	stub_call_count++;
	stub_last_buf_length = buf_length;

	return -EAGAIN;
}

struct response_capture {
	bool called;
	int32_t ret;
	char *buffer;
};

static void rpc_jent_status_capture(const JentStatusResponse *response,
				    void *closure_data)
{
	struct response_capture *capture = closure_data;

	capture->called = true;
	capture->ret = response->ret;
	capture->buffer = response->buffer;
}

static int test_error_propagation(void)
{
	JentStatusRequest request = JENT_STATUS_REQUEST__INIT;
	struct response_capture capture = { 0 };

	request.maxlen = 16;
	stub_call_count = 0;
	stub_last_buf_length = 0;

	esdm_rpc_jent_status(NULL, &request, rpc_jent_status_capture, &capture);

	if (!capture.called) {
		printf("Jent status handler did not invoke closure on error\n");
		return 1;
	}
	if (stub_call_count != 1 || stub_last_buf_length != request.maxlen) {
		printf("Jent status helper invocation mismatch: count=%u len=%zu\n",
		       stub_call_count, stub_last_buf_length);
		return 1;
	}
	if (capture.ret != -EAGAIN) {
		printf("Unexpected return code on helper failure: %d\n",
		       capture.ret);
		return 1;
	}
	if (capture.buffer == NULL || capture.buffer[0] != '\0') {
		printf("Expected an empty status buffer on helper failure\n");
		return 1;
	}

	return 0;
}

static int test_zero_length_request(void)
{
	JentStatusRequest request = JENT_STATUS_REQUEST__INIT;
	struct response_capture capture = { 0 };

	request.maxlen = 0;
	stub_call_count = 0;
	stub_last_buf_length = 1;

	esdm_rpc_jent_status(NULL, &request, rpc_jent_status_capture, &capture);

	if (!capture.called) {
		printf("Jent status handler did not invoke closure for zero length\n");
		return 1;
	}
	if (stub_call_count != 0) {
		printf("Jent status helper should not be called for zero length requests\n");
		return 1;
	}
	if (capture.ret != 0) {
		printf("Zero length request returned unexpected status: %d\n",
		       capture.ret);
		return 1;
	}

	return 0;
}

int main(int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

	ret = test_error_propagation();
	if (ret)
		return ret;

	ret = test_zero_length_request();
	if (ret)
		return ret;

	return 0;
}
