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
#include <fcntl.h>
#include <linux/random.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "env.h"
#include "privileges.h"

#define TEST_POLL_WAITERS 32

static int read_exact(int fd, uint8_t *buf, size_t buflen)
{
	size_t offset = 0;

	while (offset < buflen) {
		ssize_t ret = read(fd, buf + offset, buflen - offset);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (ret == 0)
			return -EPIPE;
		offset += (size_t)ret;
	}

	return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t buflen)
{
	size_t offset = 0;

	while (offset < buflen) {
		ssize_t ret = write(fd, buf + offset, buflen - offset);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		offset += (size_t)ret;
	}

	return 0;
}

static int seed_fully(int fd)
{
	uint32_t bits = 64 + 512;
	int ret;

	/*
	 * write poll only sleeps after all DRNGs are seeded, and new entropy
	 * is in the aux pool.
	 *
	 * TODO: replace 30 with the number of CPUs, may fail if more than
	 * 30 CPUs are available.
	 */
	for (unsigned int i = 0; i < 30; i++) {
		ret = ioctl(fd, RNDADDTOENTCNT, &bits, sizeof(bits));
		if (ret != 0) {
			printf("RNDADDTOENTCNT IOCTL failed: with %d\n", errno);
			return 1;
		}
	}

	ret = ioctl(fd, RNDADDTOENTCNT, &bits, sizeof(bits));
	if (ret != 0) {
		printf("RNDADDTOENTCNT IOCTL failed: with %d\n", errno);
		return 1;
	}

	return 0;
}

static int wait_for_entropy(int ready_fd, int start_fd, const char *path)
{
	struct timeval timeout = { .tv_sec = 5, .tv_usec = 0 };
	uint8_t sync = 0;
	fd_set fds;
	int fd, ret = 0;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		printf("Cannot open file %s: %d\n", path, errno);
		return 1;
	}

	ret = write_exact(ready_fd, &sync, sizeof(sync));
	if (ret) {
		printf("Cannot signal child readiness: %d\n", -ret);
		ret = 1;
		goto out;
	}

	ret = read_exact(start_fd, &sync, sizeof(sync));
	if (ret) {
		printf("Cannot synchronize child start: %d\n", -ret);
		ret = 1;
		goto out;
	}

	FD_ZERO(&fds);
	FD_SET(fd, &fds);
	ret = select((fd + 1), NULL, &fds, NULL, &timeout);
	if (ret == 0) {
		printf("Poll - failed: concurrent write select timed out\n");
		ret = 1;
		goto out;
	} else if (ret == -1) {
		printf("Poll - failed: concurrent write select returned unexpected error code: %u\n",
		       errno);
		ret = 1;
		goto out;
	}

	ret = 0;

out:
	close(fd);
	return ret;
}

static int test_poll_write_many(const char *path)
{
	struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
	uint8_t sync[TEST_POLL_WAITERS] = { 0 };
	pid_t children[TEST_POLL_WAITERS] = { 0 };
	uint32_t bits = 64 + 512;
	int ready_pipe[2] = { -1, -1 };
	int start_pipe[2] = { -1, -1 };
	int control_fd = -1;
	int ret = 0;

	control_fd = open(path, O_RDONLY);
	if (control_fd < 0) {
		ret = errno;
		printf("Cannot open file %s: %d\n", path, ret);
		return -ret;
	}

	ret = seed_fully(control_fd);
	if (ret)
		goto out;

	if (pipe(ready_pipe) < 0 || pipe(start_pipe) < 0) {
		printf("Cannot create synchronization pipes: %d\n", errno);
		ret = 1;
		goto out;
	}

	for (unsigned int i = 0; i < TEST_POLL_WAITERS; i++) {
		children[i] = fork();
		if (children[i] < 0) {
			printf("Cannot fork child: %d\n", errno);
			ret = 1;
			goto out;
		}
		if (children[i] == 0) {
			int child_ret;

			close(ready_pipe[0]);
			close(start_pipe[1]);
			child_ret = wait_for_entropy(ready_pipe[1], start_pipe[0], path);
			close(ready_pipe[1]);
			close(start_pipe[0]);
			_exit(child_ret);
		}
	}

	close(ready_pipe[1]);
	ready_pipe[1] = -1;
	close(start_pipe[0]);
	start_pipe[0] = -1;

	ret = read_exact(ready_pipe[0], sync, sizeof(sync));
	if (ret) {
		printf("Failed to wait for poll children: %d\n", -ret);
		ret = 1;
		goto out;
	}

	ret = write_exact(start_pipe[1], sync, sizeof(sync));
	if (ret) {
		printf("Failed to start poll children: %d\n", -ret);
		ret = 1;
		goto out;
	}

	nanosleep(&ts, NULL);

	ret = ioctl(control_fd, RNDCLEARPOOL, &bits, sizeof(bits));
	if (ret != 0) {
		printf("RNDCLEARPOOL IOCTL failed: with %d\n", errno);
		ret = 1;
		goto out;
	}

	for (unsigned int i = 0; i < TEST_POLL_WAITERS; i++) {
		int status;

		if (!children[i])
			continue;
		if (waitpid(children[i], &status, 0) < 0) {
			printf("Cannot wait for child: %d\n", errno);
			ret = 1;
			goto out;
		}
		children[i] = 0;
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			printf("Poll - failed: child %u did not wake after entropy request\n",
			       i);
			ret = 1;
			goto out;
		}
	}

	printf("Poll - passed: %u concurrent write waiters were woken up\n",
	       TEST_POLL_WAITERS);

out:
	if (start_pipe[1] >= 0)
		close(start_pipe[1]);
	if (start_pipe[0] >= 0)
		close(start_pipe[0]);
	if (ready_pipe[1] >= 0)
		close(ready_pipe[1]);
	if (ready_pipe[0] >= 0)
		close(ready_pipe[0]);

	for (unsigned int i = 0; i < TEST_POLL_WAITERS; i++) {
		if (!children[i])
			continue;
		waitpid(children[i], NULL, 0);
	}

	if (control_fd >= 0)
		close(control_fd);
	return ret;
}

int main(int argc, char *argv[])
{
	char devfile[20];
	int ret;

	(void)argc;
	(void)argv;

	if (!argc)
		return 1;

	esdm_cuse_dev_file(devfile, sizeof(devfile), argv[1]);

	ret = env_init(1);
	if (ret)
		return ret;

	ret = check_priv();
	if (ret)
		return ret;

	ret = test_poll_write_many(devfile);

	env_fini();

	return ret;
}
