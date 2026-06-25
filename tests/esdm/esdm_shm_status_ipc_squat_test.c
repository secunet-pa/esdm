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
#include <limits.h>
#include <semaphore.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_logger.h"
#include "esdm_rpc_service.h"

static int sem_path(const char *semname, char *path, size_t pathlen)
{
	const char *name = semname;
	int ret;

	while (*name == '/')
		name++;

	ret = snprintf(path, pathlen, "/dev/shm/sem.%s", name);
	if (ret < 0 || (size_t)ret >= pathlen)
		return -ENAMETOOLONG;

	return 0;
}

static key_t status_key(void)
{
	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);

	if (key == (key_t)-1)
		printf("Cannot derive ESDM status SHM key: %s\n", strerror(errno));

	return key;
}

static void cleanup_shm(void)
{
	int shmid;
	key_t key = status_key();

	if (key == (key_t)-1)
		return;

	shmid = shmget(key, 1, 0);
	if (shmid >= 0)
		shmctl(shmid, IPC_RMID, NULL);
}

static void cleanup_sem(const char *semname)
{
	if (sem_unlink(semname) < 0 && errno != ENOENT)
		printf("Cannot unlink semaphore %s: %s\n", semname,
		       strerror(errno));
}

static void cleanup_ipc(void)
{
	cleanup_shm();
	cleanup_sem(ESDM_SEM_RANDOM_NAME);
	cleanup_sem(ESDM_SEM_URANDOM_NAME);
	cleanup_sem(ESDM_SEM_NEED_ENTROPY_LEVEL);
}

static int precreate_insecure_shm(void)
{
	int shmid;
	key_t key = status_key();

	if (key == (key_t)-1)
		return -errno;

	shmid = shmget(key, sizeof(struct esdm_shm_status),
		       IPC_CREAT | IPC_EXCL | 0666);
	if (shmid < 0)
		return -errno;

	return 0;
}

static int precreate_insecure_sem(const char *semname)
{
	sem_t *sem;
	int errsv;

	sem = sem_open(semname, O_CREAT | O_EXCL, 0666, 0);
	if (sem == SEM_FAILED)
		return -errno;

	errsv = sem_close(sem);
	if (errsv < 0)
		return -errno;

	return 0;
}

static int check_secure_shm(void)
{
	struct shmid_ds statbuf;
	int shmid;
	key_t key = status_key();

	if (key == (key_t)-1)
		return 1;

	shmid = shmget(key, sizeof(struct esdm_shm_status), 0);
	if (shmid < 0) {
		printf("Cannot locate ESDM status SHM: %s\n", strerror(errno));
		return 1;
	}

	if (shmctl(shmid, IPC_STAT, &statbuf) < 0) {
		printf("Cannot inspect ESDM status SHM: %s\n", strerror(errno));
		return 1;
	}

	if ((statbuf.shm_perm.mode & (S_IRWXG | S_IRWXO)) != 0) {
		printf("ESDM status SHM still has insecure permissions %o\n",
		       statbuf.shm_perm.mode & 0777);
		return 1;
	}

	if (statbuf.shm_segsz != sizeof(struct esdm_shm_status)) {
		printf("ESDM status SHM has unexpected size %zu\n",
		       statbuf.shm_segsz);
		return 1;
	}

	return 0;
}

static int check_secure_sem(const char *semname)
{
	char path[PATH_MAX];
	struct stat statbuf;
	int ret;

	ret = sem_path(semname, path, sizeof(path));
	if (ret < 0) {
		printf("Cannot build semaphore path for %s\n", semname);
		return 1;
	}

	if (stat(path, &statbuf) < 0) {
		printf("Cannot inspect semaphore %s: %s\n", semname,
		       strerror(errno));
		return 1;
	}

	if ((statbuf.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
		printf("Semaphore %s still has insecure permissions %o\n", semname,
		       statbuf.st_mode & 0777);
		return 1;
	}

	return 0;
}

int main(int argc, char *argv[])
{
	mode_t old_umask;
	int ret;

	(void)argc;
	(void)argv;

#ifndef ESDM_TESTMODE
	if (getuid()) {
		printf("Program must be started as root\n");
		return 77;
	}
#endif

	cleanup_ipc();

	old_umask = umask(0);
	ret = precreate_insecure_shm();
	if (ret) {
		umask(old_umask);
		cleanup_ipc();
		return -ret;
	}

	ret = precreate_insecure_sem(ESDM_SEM_RANDOM_NAME);
	if (ret) {
		umask(old_umask);
		cleanup_ipc();
		return -ret;
	}

	ret = precreate_insecure_sem(ESDM_SEM_URANDOM_NAME);
	if (ret) {
		umask(old_umask);
		cleanup_ipc();
		return -ret;
	}

	ret = precreate_insecure_sem(ESDM_SEM_NEED_ENTROPY_LEVEL);
	umask(old_umask);
	if (ret) {
		cleanup_ipc();
		return -ret;
	}

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	ret = esdm_init();
	if (ret) {
		cleanup_ipc();
		return ret;
	}

	if (check_secure_shm()) {
		ret = 1;
		goto out;
	}

	if (check_secure_sem(ESDM_SEM_RANDOM_NAME) ||
	    check_secure_sem(ESDM_SEM_URANDOM_NAME) ||
	    check_secure_sem(ESDM_SEM_NEED_ENTROPY_LEVEL)) {
		ret = 1;
		goto out;
	}

out:
	esdm_fini();
	cleanup_ipc();
	return ret;
}
