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
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fips_integrity.h"

static int write_file(const char *filename, const char *data)
{
	FILE *file = fopen(filename, "w");
	size_t datalen = strlen(data);
	size_t written;

	if (!file) {
		printf("Unable to open %s for writing\n", filename);
		return 1;
	}

	written = fwrite(data, 1, datalen, file);
	fclose(file);

	if (written != datalen) {
		printf("Short write for %s\n", filename);
		return 1;
	}

	return 0;
}

int main(void)
{
	char dir[] = "/tmp/esdm-fips-integrity-XXXXXX";
	char target[PATH_MAX];
	char checkfile[PATH_MAX];
	char real_checkfile[PATH_MAX];
	int ret = 1;

	if (!mkdtemp(dir)) {
		printf("mkdtemp failed\n");
		return 1;
	}

	if (snprintf(target, sizeof(target), "%s/target.bin", dir) >=
		    (int)sizeof(target) ||
	    snprintf(checkfile, sizeof(checkfile), "%s/.target.bin.hmac", dir) >=
		    (int)sizeof(checkfile) ||
	    snprintf(real_checkfile, sizeof(real_checkfile),
		     "%s/.target.bin.real.hmac", dir) >=
		    (int)sizeof(real_checkfile)) {
		printf("snprintf failed\n");
		goto out;
	}

	if (write_file(target, "known-good-data"))
		goto out;

	ret = fips_post_integrity(target);
	if (ret != -ENOENT) {
		printf("Expected -ENOENT for missing checkfile, got %d\n", ret);
		goto out;
	}

	if (access(checkfile, F_OK) == 0) {
		printf("Verifier unexpectedly created %s\n", checkfile);
		ret = 1;
		goto out;
	}

	ret = fips_create_checkfile(checkfile, target);
	if (ret) {
		printf("fips_create_checkfile failed: %d\n", ret);
		goto out;
	}

	ret = fips_post_integrity(target);
	if (ret) {
		printf("Provisioned integrity verification failed: %d\n", ret);
		goto out;
	}

	if (chmod(checkfile, 0666)) {
		printf("chmod failed\n");
		ret = 1;
		goto out;
	}

	ret = fips_post_integrity(target);
	if (ret != -EPERM) {
		printf("Expected -EPERM for writable checkfile, got %d\n", ret);
		goto out;
	}

	if (chmod(checkfile, 0644)) {
		printf("chmod restore failed\n");
		ret = 1;
		goto out;
	}

	if (rename(checkfile, real_checkfile)) {
		printf("rename failed\n");
		ret = 1;
		goto out;
	}

	if (symlink(real_checkfile, checkfile)) {
		printf("symlink failed\n");
		ret = 1;
		goto out;
	}

	ret = fips_post_integrity(target);
	if (ret >= 0) {
		printf("Expected symlinked checkfile to fail, got %d\n", ret);
		goto out;
	}

	unlink(checkfile);
	if (rename(real_checkfile, checkfile)) {
		printf("restore rename failed\n");
		ret = 1;
		goto out;
	}

	if (write_file(target, "tampered-data")) {
		ret = 1;
		goto out;
	}

	ret = fips_post_integrity(target);
	if (ret != -EBADMSG) {
		printf("Expected -EBADMSG after tampering, got %d\n", ret);
		goto out;
	}

	ret = 0;

out:
	unlink(checkfile);
	unlink(real_checkfile);
	unlink(target);
	rmdir(dir);
	return ret;
}
