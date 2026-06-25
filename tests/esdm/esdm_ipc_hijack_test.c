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

#include <fcntl.h>
#include <semaphore.h>
#include <stdio.h>
#include <sys/shm.h>
#include <unistd.h>

#include "config.h"
#include "esdm.h"
#include "esdm_logger.h"
#include "esdm_rpc_service.h"

static void cleanup_ipc(void)
{
	int shmid;
	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);

	sem_unlink(ESDM_SEM_RANDOM_NAME);
	sem_unlink(ESDM_SEM_URANDOM_NAME);
	sem_unlink(ESDM_SEM_NEED_ENTROPY_LEVEL);

	shmid = shmget(key, sizeof(struct esdm_shm_status),
		       S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	if (shmid < 0)
		shmid = shmget(key, 1, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
	if (shmid >= 0)
		shmctl(shmid, IPC_RMID, NULL);
}

static int create_attacker_ipc(void)
{
	int shmid;
	key_t key = esdm_ftok(ESDM_SHM_NAME, ESDM_SHM_STATUS);
	sem_t *sem;

	shmid = shmget(key, sizeof(struct esdm_shm_status),
		       IPC_CREAT | IPC_EXCL | S_IRUSR | S_IWUSR | S_IRGRP |
			       S_IWGRP | S_IROTH | S_IWOTH);
	if (shmid < 0)
		return 1;

	sem = sem_open(ESDM_SEM_RANDOM_NAME, O_CREAT | O_EXCL, 0666, 0);
	if (sem == SEM_FAILED)
		return 1;
	sem_close(sem);

	sem = sem_open(ESDM_SEM_URANDOM_NAME, O_CREAT | O_EXCL, 0666, 0);
	if (sem == SEM_FAILED)
		return 1;
	sem_close(sem);

	sem = sem_open(ESDM_SEM_NEED_ENTROPY_LEVEL, O_CREAT | O_EXCL, 0666, 0);
	if (sem == SEM_FAILED)
		return 1;
	sem_close(sem);

	return 0;
}

int main(int argc, char *argv[])
{
	int ret;

	(void)argc;
	(void)argv;

#ifndef ESDM_TESTMODE
	printf("Test requires ESDM_TESTMODE\n");
	return 77;
#endif

	cleanup_ipc();
	if (create_attacker_ipc()) {
		cleanup_ipc();
		printf("Cannot create attacker IPC fixtures\n");
		return 1;
	}

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	ret = esdm_init();
	if (ret == 0) {
		printf("ESDM unexpectedly accepted pre-created IPC objects\n");
		esdm_fini();
		cleanup_ipc();
		return 1;
	}

	printf("ESDM rejected pre-created IPC objects as expected: %d\n", ret);
	cleanup_ipc();
	return 0;
}
