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
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "env.h"
#include "esdm_rpc_service.h"

static int rpc_test_nanosleep(long milliseconds)
{
	struct timespec ts = {
		.tv_sec = milliseconds / 1000,
		.tv_nsec = (milliseconds % 1000) * 1000000,
	};

	while (nanosleep(&ts, &ts) < 0) {
		if (errno != EINTR)
			return errno;
	}

	return 0;
}

static int rpc_test_raise_fd_limit(rlim_t min_open_fds)
{
	struct rlimit fd_limit;

	if (getrlimit(RLIMIT_NOFILE, &fd_limit) < 0)
		return -errno;
	if (fd_limit.rlim_cur >= min_open_fds)
		return 0;
	if (fd_limit.rlim_max < min_open_fds)
		return -EMFILE;

	fd_limit.rlim_cur = min_open_fds;
	if (setrlimit(RLIMIT_NOFILE, &fd_limit) < 0)
		return -errno;

	return 0;
}

static int rpc_test_open_socket(const char *socket_path)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	int fd;

	if (!socket_path)
		return -EINVAL;

	if (snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", socket_path) >=
	    (int)sizeof(addr.sun_path)) {
		return -ENAMETOOLONG;
	}

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int errsv = errno;

		close(fd);
		return -errsv;
	}

	return fd;
}

static unsigned long long rpc_test_read_cpu_ticks(pid_t pid)
{
	char stat_path[64];
	char stat_buf[4096];
	char *comm_end;
	FILE *stat_file;
	char state;
	unsigned long long utime = 0;
	unsigned long long stime = 0;

	if (snprintf(stat_path, sizeof(stat_path), "/proc/%ld/stat", (long)pid) >=
	    (int)sizeof(stat_path)) {
		return ULLONG_MAX;
	}

	stat_file = fopen(stat_path, "r");
	if (!stat_file)
		return ULLONG_MAX;

	if (!fgets(stat_buf, sizeof(stat_buf), stat_file)) {
		fclose(stat_file);
		return ULLONG_MAX;
	}
	fclose(stat_file);

	comm_end = strrchr(stat_buf, ')');
	if (!comm_end)
		return ULLONG_MAX;

	if (sscanf(comm_end + 2,
		   "%c %*d %*d %*d %*d %*d %*u %*lu %*lu %*lu %*lu %llu %llu",
		   &state, &utime, &stime) != 3) {
		return ULLONG_MAX;
	}

	return utime + stime;
}

int main(int argc, char *argv[])
{
	enum {
		max_connections = 1024,
		sample_window_ms = 500,
		settle_delay_ms = 1000,
		cpu_tick_slack = 20,
	};
	unsigned long long idle_ticks_before;
	unsigned long long idle_ticks_after;
	unsigned long long attack_ticks_before;
	unsigned long long attack_ticks_after;
	unsigned long long idle_delta;
	unsigned long long attack_delta;
	int connection_fds[max_connections];
	int extra_fd = -1;
	pid_t server_pid;
	int ret;
	int i;

	(void)argc;
	(void)argv;

	memset(connection_fds, 0xff, sizeof(connection_fds));

	ret = env_init();
	if (ret)
		return ret;

	server_pid = env_get_server_pid();
	if (server_pid <= 0) {
		printf("No server process available\n");
		ret = 1;
		goto out;
	}

	ret = rpc_test_nanosleep(settle_delay_ms);
	if (ret) {
		printf("Initial sleep failed: %d\n", ret);
		ret = 1;
		goto out;
	}

	idle_ticks_before = rpc_test_read_cpu_ticks(server_pid);
	if (idle_ticks_before == ULLONG_MAX) {
		printf("Unable to read idle CPU ticks before load\n");
		ret = 1;
		goto out;
	}

	ret = rpc_test_nanosleep(sample_window_ms);
	if (ret) {
		printf("Idle sample sleep failed: %d\n", ret);
		ret = 1;
		goto out;
	}

	idle_ticks_after = rpc_test_read_cpu_ticks(server_pid);
	if (idle_ticks_after == ULLONG_MAX) {
		printf("Unable to read idle CPU ticks after load\n");
		ret = 1;
		goto out;
	}
	idle_delta = idle_ticks_after - idle_ticks_before;

	ret = rpc_test_raise_fd_limit((rlim_t)max_connections + (rlim_t)128);
	if (ret) {
		printf("Unable to raise file descriptor limit: %d\n", ret);
		ret = 1;
		goto out;
	}

	/*
	 * Use the privileged RPC socket because it exercises the same handler logic
	 * with a single worker thread, making the max-connections transition
	 * deterministic for regression testing.
	 */
	for (i = 0; i < max_connections; i++) {
		connection_fds[i] = rpc_test_open_socket(ESDM_RPC_PRIV_SOCKET);
		if (connection_fds[i] < 0) {
			printf("Opening privileged RPC connection %d failed: %d\n", i,
			       connection_fds[i]);
			ret = 1;
			goto out;
		}
	}

	extra_fd = rpc_test_open_socket(ESDM_RPC_PRIV_SOCKET);
	if (extra_fd < 0) {
		printf("Opening extra privileged RPC connection failed: %d\n",
		       extra_fd);
		ret = 1;
		goto out;
	}

	attack_ticks_before = rpc_test_read_cpu_ticks(server_pid);
	if (attack_ticks_before == ULLONG_MAX) {
		printf("Unable to read attack CPU ticks before load\n");
		ret = 1;
		goto out;
	}

	ret = rpc_test_nanosleep(sample_window_ms);
	if (ret) {
		printf("Attack sample sleep failed: %d\n", ret);
		ret = 1;
		goto out;
	}

	attack_ticks_after = rpc_test_read_cpu_ticks(server_pid);
	if (attack_ticks_after == ULLONG_MAX) {
		printf("Unable to read attack CPU ticks after load\n");
		ret = 1;
		goto out;
	}
	attack_delta = attack_ticks_after - attack_ticks_before;

	if (attack_delta > idle_delta + cpu_tick_slack) {
		printf("CPU spike detected at max connections: idle %llu ticks, attack %llu ticks\n",
		       idle_delta, attack_delta);
		ret = 1;
		goto out;
	}

	ret = 0;

out:
	if (extra_fd >= 0)
		close(extra_fd);
	for (i = 0; i < max_connections; i++) {
		if (connection_fds[i] >= 0)
			close(connection_fds[i]);
	}
	if (ret)
		printf("Privileged RPC saturation regression test failed\n");
	env_fini();
	return ret;
}
