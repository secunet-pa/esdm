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
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "env.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_service.h"

#define RPC_CONNECTION_LIMIT 1024U
#define FD_HEADROOM 64U
#define RPC_TEST_PAUSE_NSEC 100000000L
#define RPC_STATUS_RETRIES 10U

static void rpc_test_pause(long nsec)
{
	const struct timespec ts = { .tv_sec = 0, .tv_nsec = nsec };

	nanosleep(&ts, NULL);
}

static int rpc_status_call(char *buf, size_t buflen)
{
	int ret;

	ret = esdm_rpcc_init_unpriv_service(NULL);
	if (ret)
		return ret;

	ret = esdm_rpcc_status(buf, buflen);
	esdm_rpcc_fini_unpriv_service();
	return ret;
}

static void close_connection(int *fd)
{
	if (fd == NULL || *fd < 0)
		return;

	shutdown(*fd, SHUT_RDWR);
	close(*fd);
	*fd = -1;
}

static void close_connections(int *fds, size_t num_fds)
{
	size_t i;

	if (fds == NULL)
		return;

	for (i = 0; i < num_fds; i++)
		close_connection(&fds[i]);
}

static int open_unpriv_socket(void)
{
	struct sockaddr_un addr = {
		.sun_family = AF_UNIX,
	};
	int fd;

	if (strlen(ESDM_RPC_UNPRIV_SOCKET) >= sizeof(addr.sun_path)) {
		printf("Socket path too long: %s\n", ESDM_RPC_UNPRIV_SOCKET);
		return -ENAMETOOLONG;
	}

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	memcpy(addr.sun_path, ESDM_RPC_UNPRIV_SOCKET,
	       strlen(ESDM_RPC_UNPRIV_SOCKET) + 1);

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int errsv = errno;

		close(fd);
		return -errsv;
	}

	return fd;
}

int main(int argc, char *argv[])
{
	struct rlimit fd_limit;
	char buf[2048];
	int *fds = NULL;
	int ret;
	size_t i;

	(void)argc;
	(void)argv;

	ret = env_init();
	if (ret)
		return ret;

	if (getrlimit(RLIMIT_NOFILE, &fd_limit) < 0) {
		printf("Unable to query RLIMIT_NOFILE: %s\n", strerror(errno));
		ret = 1;
		goto out;
	}
	if (fd_limit.rlim_cur != RLIM_INFINITY &&
	    fd_limit.rlim_cur < (rlim_t)(RPC_CONNECTION_LIMIT + FD_HEADROOM)) {
		printf("RLIMIT_NOFILE too low for connection limit test\n");
		ret = 77;
		goto out;
	}

	fds = malloc(RPC_CONNECTION_LIMIT * sizeof(*fds));
	if (fds == NULL) {
		printf("Unable to allocate socket array\n");
		ret = 1;
		goto out;
	}

	for (i = 0; i < RPC_CONNECTION_LIMIT; i++)
		fds[i] = -1;

	for (i = 0; i < RPC_CONNECTION_LIMIT; i++) {
		fds[i] = open_unpriv_socket();
		if (fds[i] < 0) {
			printf("Opening filler connection %zu failed: %d\n", i,
			       fds[i]);
			ret = 1;
			goto out;
		}
	}

	rpc_test_pause(RPC_TEST_PAUSE_NSEC);

	ret = 0;
	for (i = 0; i < RPC_STATUS_RETRIES; i++) {
		ret = rpc_status_call(buf, sizeof(buf));
		if (ret < 0)
			break;
		rpc_test_pause(RPC_TEST_PAUSE_NSEC);
	}
	if (ret >= 0) {
		printf("RPC unexpectedly succeeded while connection cap is saturated\n");
		ret = 1;
		goto out;
	}

	close_connection(&fds[RPC_CONNECTION_LIMIT - 1]);

	for (i = 0; i < RPC_STATUS_RETRIES; i++) {
		ret = rpc_status_call(buf, sizeof(buf));
		if (ret >= 0)
			break;
		rpc_test_pause(RPC_TEST_PAUSE_NSEC);
	}
	if (ret < 0) {
		printf("RPC status returned error %d after freeing a slot\n", ret);
		ret = 1;
		goto out;
	}

	if (!strstr(buf, "DRNG name") ||
	    !strstr(buf, "ESDM security strength") ||
	    !strstr(buf, "Number of DRNG instances") ||
	    !strstr(buf, "Standards compliance") ||
	    !strstr(buf, "ESDM fully seeded")) {
		printf("Unexpected status: %s\n", buf);
		ret = 1;
		goto out;
	}

	ret = 0;

out:
	esdm_rpcc_fini_unpriv_service();
	close_connections(fds, RPC_CONNECTION_LIMIT);
	free(fds);
	env_fini();
	return ret;
}
