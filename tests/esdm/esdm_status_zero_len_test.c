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

#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#include "esdm.h"
#include "esdm_logger.h"

int main(int argc, char *argv[])
{
	char *mapping = MAP_FAILED;
	char *buf;
	long pagesize;
	int ret;

	(void)argc;
	(void)argv;

#ifndef ESDM_TESTMODE
	if (getuid()) {
		printf("Program must be started as root\n");
		return 77;
	}
#endif

	esdm_logger_set_verbosity(LOGGER_DEBUG);
	ret = esdm_init();
	if (ret)
		return ret;

	pagesize = sysconf(_SC_PAGESIZE);
	if (pagesize <= 0) {
		printf("Failed to obtain page size\n");
		ret = 1;
		goto out;
	}

	mapping = mmap(NULL, (size_t)pagesize * 2,
		       PROT_READ | PROT_WRITE,
		       MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (mapping == MAP_FAILED) {
		perror("mmap");
		ret = 1;
		goto out;
	}

	ret = mprotect(mapping + pagesize, (size_t)pagesize, PROT_NONE);
	if (ret) {
		perror("mprotect");
		ret = 1;
		goto out;
	}

	buf = mapping + pagesize - 1;
	*buf = 'A';

	esdm_status(buf, 0);

	if (*buf != 'A') {
		printf("Zero-length status call modified the caller buffer\n");
		ret = 1;
		goto out;
	}

	ret = 0;

out:
	if (mapping != MAP_FAILED)
		munmap(mapping, (size_t)pagesize * 2);
	esdm_fini();
	return ret;
}
