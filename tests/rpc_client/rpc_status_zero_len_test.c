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

#include "esdm_rpc_service.h"

struct status_result {
	int called;
	int32_t ret;
	char *buffer;
};

static void capture_status(const StatusResponse *response, void *closure_data)
{
	struct status_result *result =
		(struct status_result *)closure_data;

	result->called = 1;
	result->ret = response->ret;
	result->buffer = response->buffer;
}

int main(int argc, char *argv[])
{
	StatusRequest request = STATUS_REQUEST__INIT;
	struct status_result result = { 0 };

	(void)argc;
	(void)argv;

	request.maxlen = 0;

	esdm_rpc_status(NULL, &request, capture_status, &result);

	if (!result.called) {
		printf("RPC status closure was not invoked\n");
		return 1;
	}
	if (result.ret != -EINVAL) {
		printf("Unexpected RPC status return value %d\n", result.ret);
		return 1;
	}
	if (result.buffer != NULL) {
		printf("RPC status unexpectedly returned a buffer\n");
		return 1;
	}

	return 0;
}
