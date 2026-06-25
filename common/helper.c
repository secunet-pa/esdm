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

#include "config.h"

#include "arch.h"

#ifdef ESDM_MEMORY_DEBUG
#include <malloc.h>
#include <mcheck.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/stat.h>
#include <unistd.h>

#include "math_helper.h"

uint32_t esdm_online_nodes(void)
{
	static uint32_t cpus = UINT32_MAX;

	/* We do not need more DRNGs than we have CPUs */
	if (cpus == UINT32_MAX) {
#ifdef _GNU_SOURCE
		long ncpus = sysconf(_SC_NPROCESSORS_ONLN);

		if (ncpus > 0) {
			/*
			 * We do not need more DRNGs than we have threads
			 * available - its counterpart is in function
			 * esdm_curr_node().
			 */
			cpus = min_uint32((uint32_t)ncpus,
					  THREADING_MAX_WORKER_THREADS);
		} else {
			cpus = 1;
		}
#else
		cpus = 1;
#endif
	}

	return cpus;
}

uint32_t esdm_curr_node(void)
{
	uint32_t cpu = esdm_arch_curr_node();

	/*
	 * Limit the CPU selection by number of available threads - this is the
	 * counterpart to esdm_config_online_nodes.
	 */
	return (cpu % esdm_online_nodes());
}

ssize_t esdm_safe_read(int fd, uint8_t *buf, size_t buflen)
{
	ssize_t readlen;
	ssize_t bytes_read = 0;

	do {
		readlen = read(fd, buf, buflen);
		if (readlen > 0) {
			buflen -= (size_t)readlen;
			buf += (size_t)readlen;
			bytes_read += readlen;
		} else if (readlen == 0) {
			goto out;
		} else if (errno != EINTR) {
			bytes_read = -errno;
			goto out;
		}
	} while (buflen);

out:
	return bytes_read;
}

ssize_t esdm_safe_write(int fd, uint8_t *buf, size_t buflen)
{
	ssize_t writelen;
	ssize_t bytes_written = 0;

	do {
		writelen = write(fd, buf, buflen);
		if (writelen > 0) {
			buflen -= (size_t)writelen;
			buf += (size_t)writelen;
			bytes_written += writelen;
		} else if (writelen == 0) {
			goto out;
		} else if (errno != EINTR) {
			bytes_written = -errno;
			goto out;
		}
	} while (buflen);

out:
	return bytes_written;
}

void may_enable_memory_debugging()
{
#ifdef ESDM_MEMORY_DEBUG
	/* perform consistency checks */
	mcheck_pedantic(NULL);

	/* release memory fast, in order to
	 * check total consumption externally */
	mallopt(M_TRIM_THRESHOLD, 0);
	mallopt(M_MMAP_THRESHOLD, 0);
	mallopt(M_MMAP_MAX, -1);

	/* set newly allocated and freed memory
	 * to this value */
	mallopt(M_PERTURB, 0xff);

	/* memory options should be called very early,
	 * logger is typically not set up*/
	fprintf(stderr,
		"WARNING: Memory debugging enabled. Don't use in production.\n");
#endif
}

#define ESDM_IPC_DIR_MODE (S_IRUSR | S_IWUSR | S_IXUSR)
#define ESDM_IPC_FILE_MODE (S_IRUSR | S_IWUSR)

#ifdef ESDM_TESTMODE
#define ESDM_IPC_KEYFILE "esdm-testmode.ipc"
#define ESDM_SEM_RANDOM_BASE "esdm-random-shm-status-semaphore-testmode"
#define ESDM_SEM_URANDOM_BASE "esdm-urandom-shm-status-semaphore-testmode"
#define ESDM_SEM_NEED_ENTROPY_BASE                                            \
	"esdm-need-entropy-level-semaphore-testmode"
#else
#define ESDM_IPC_KEYFILE "esdm.ipc"
#define ESDM_SEM_RANDOM_BASE "esdm-random-shm-status-semaphore"
#define ESDM_SEM_URANDOM_BASE "esdm-urandom-shm-status-semaphore"
#define ESDM_SEM_NEED_ENTROPY_BASE "esdm-need-entropy-level-semaphore"
#endif

static int esdm_ipc_dir(char *path, size_t pathlen)
{
	char pwbuf[4096];
	struct passwd pwd;
	struct passwd *pwd_res = NULL;
	const char *xdg_runtime_dir = getenv("XDG_RUNTIME_DIR");
	const char *home_dir = getenv("HOME");
	uid_t euid = geteuid();
	int ret;

	if (!euid) {
		ret = snprintf(path, pathlen, "/run/esdm");
	} else if (xdg_runtime_dir && xdg_runtime_dir[0] == '/') {
		ret = snprintf(path, pathlen, "%s/esdm", xdg_runtime_dir);
	} else if (home_dir && home_dir[0] == '/') {
		ret = snprintf(path, pathlen, "%s/.esdm", home_dir);
	} else if (!getpwuid_r(euid, &pwd, pwbuf, sizeof(pwbuf), &pwd_res) &&
		   pwd_res && pwd.pw_dir && pwd.pw_dir[0] == '/') {
		ret = snprintf(path, pathlen, "%s/.esdm", pwd.pw_dir);
	} else {
		return -ENOENT;
	}

	if (ret < 0 || (size_t)ret >= pathlen)
		return -ENAMETOOLONG;

	return 0;
}

static int esdm_ipc_open_dir(const char *path)
{
	struct stat statbuf;
	uid_t euid = geteuid();
	int dirfd;

	if (mkdir(path, ESDM_IPC_DIR_MODE) < 0 && errno != EEXIST)
		return -errno;

	dirfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (dirfd < 0)
		return -errno;

	if (fstat(dirfd, &statbuf) < 0) {
		int ret = -errno;

		close(dirfd);
		return ret;
	}

	if (!S_ISDIR(statbuf.st_mode) || statbuf.st_uid != euid) {
		close(dirfd);
		return -EPERM;
	}

	if ((statbuf.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
		if (fchmod(dirfd, ESDM_IPC_DIR_MODE) < 0) {
			int ret = -errno;

			close(dirfd);
			return ret;
		}
	}

	return dirfd;
}

static int esdm_ipc_open_keyfile(char *path, size_t pathlen, struct stat *statbuf)
{
	int dirfd, fd, ret;
	uid_t euid = geteuid();
	size_t pathlen_used;

	ret = esdm_ipc_dir(path, pathlen);
	if (ret)
		return ret;

	dirfd = esdm_ipc_open_dir(path);
	if (dirfd < 0)
		return dirfd;

	pathlen_used = strlen(path);
	ret = snprintf(path + pathlen_used, pathlen - pathlen_used, "/%s",
		       ESDM_IPC_KEYFILE);
	if (ret < 0 || (size_t)ret >= pathlen - pathlen_used) {
		close(dirfd);
		return -ENAMETOOLONG;
	}

	fd = openat(dirfd, ESDM_IPC_KEYFILE,
		    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
		    ESDM_IPC_FILE_MODE);
	if (fd < 0 && errno == EEXIST)
		fd = openat(dirfd, ESDM_IPC_KEYFILE,
			    O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		ret = -errno;
		close(dirfd);
		return ret;
	}

	if (fstat(fd, statbuf) < 0) {
		ret = -errno;
		close(fd);
		close(dirfd);
		return ret;
	}

	if (!S_ISREG(statbuf->st_mode) || statbuf->st_uid != euid) {
		close(fd);
		close(dirfd);
		return -EPERM;
	}

	if ((statbuf->st_mode & (S_IRWXG | S_IRWXO)) != 0) {
		if (fchmod(fd, ESDM_IPC_FILE_MODE) < 0) {
			ret = -errno;
			close(fd);
			close(dirfd);
			return ret;
		}
	}

	close(dirfd);
	return fd;
}

static int esdm_ipc_random_token(uint32_t *token)
{
	int fd;
	ssize_t ret;

	fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;

	ret = esdm_safe_read(fd, (uint8_t *)token, sizeof(*token));
	close(fd);
	if (ret < 0)
		return (int)ret;
	if ((size_t)ret != sizeof(*token))
		return -EIO;

	if (*token == 0 || *token == UINT32_MAX)
		*token ^= 0x01010101U;
	if (*token == 0 || *token == UINT32_MAX)
		*token = 1;

	return 0;
}

static int esdm_ipc_namespace_token(uint32_t *token)
{
	char path[PATH_MAX];
	struct stat statbuf;
	uint32_t tmp = 0;
	int fd, ret;

	fd = esdm_ipc_open_keyfile(path, sizeof(path), &statbuf);
	if (fd < 0)
		return fd;

	if (flock(fd, LOCK_EX) < 0) {
		ret = -errno;
		close(fd);
		return ret;
	}

	if (fstat(fd, &statbuf) < 0) {
		ret = -errno;
		goto out;
	}

	if (statbuf.st_size != (off_t)sizeof(tmp)) {
		ret = esdm_ipc_random_token(&tmp);
		if (ret)
			goto out;

		if (ftruncate(fd, 0) < 0) {
			ret = -errno;
			goto out;
		}
		if (lseek(fd, 0, SEEK_SET) < 0) {
			ret = -errno;
			goto out;
		}
		ret = (int)esdm_safe_write(fd, (uint8_t *)&tmp, sizeof(tmp));
		if (ret < 0)
			goto out;
		if ((size_t)ret != sizeof(tmp)) {
			ret = -EIO;
			goto out;
		}
	}

	if (lseek(fd, 0, SEEK_SET) < 0) {
		ret = -errno;
		goto out;
	}
	ret = (int)esdm_safe_read(fd, (uint8_t *)&tmp, sizeof(tmp));
	if (ret < 0)
		goto out;
	if ((size_t)ret != sizeof(tmp)) {
		ret = -EIO;
		goto out;
	}

	*token = tmp;
	ret = 0;

out:
	flock(fd, LOCK_UN);
	close(fd);
	return ret;
}

static const char *esdm_sem_name(const char *base, char *name, size_t namelen)
{
	uint32_t token;
	int ret;

	ret = esdm_ipc_namespace_token(&token);
	if (ret) {
		ret = snprintf(name, namelen, "/%s-%u", base,
			       (unsigned int)geteuid());
		if (ret < 0 || (size_t)ret >= namelen)
			return "/esdm-ipc-name-error";
		return name;
	}

	ret = snprintf(name, namelen, "/%s-%08x", base, token);
	if (ret < 0 || (size_t)ret >= namelen)
		return "/esdm-ipc-name-error";

	return name;
}

key_t esdm_ftok(const char *pathname, int proj_id)
{
	uint32_t token;
	uint32_t key;
	int ret;

	(void)pathname;

	ret = esdm_ipc_namespace_token(&token);
	if (ret) {
		errno = -ret;
		return (key_t)-1;
	}

	key = token ^ ((uint32_t)proj_id * 0x9e3779b1U);
	if (key == 0 || key == UINT32_MAX)
		key ^= 0x01010101U;
	if (key == 0 || key == UINT32_MAX)
		key = 1;

	return (key_t)key;
}

const char *esdm_sem_random_name(void)
{
	static _Thread_local char name[NAME_MAX];

	return esdm_sem_name(ESDM_SEM_RANDOM_BASE, name, sizeof(name));
}

const char *esdm_sem_urandom_name(void)
{
	static _Thread_local char name[NAME_MAX];

	return esdm_sem_name(ESDM_SEM_URANDOM_BASE, name, sizeof(name));
}

const char *esdm_sem_need_entropy_level_name(void)
{
	static _Thread_local char name[NAME_MAX];

	return esdm_sem_name(ESDM_SEM_NEED_ENTROPY_BASE, name,
			     sizeof(name));
}
