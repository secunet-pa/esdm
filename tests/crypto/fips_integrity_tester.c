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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fips_integrity.h"

static int write_target(const char *targetfile, const char *contents)
{
	FILE *file;
	size_t len = strlen(contents);

	file = fopen(targetfile, "w");
	if (!file) {
		printf("Unable to open target file %s: %s\n", targetfile,
		       strerror(errno));
		return 1;
	}

	if (fwrite(contents, 1, len, file) != len) {
		printf("Unable to write target file %s\n", targetfile);
		fclose(file);
		return 1;
	}

	if (fclose(file)) {
		printf("Unable to close target file %s\n", targetfile);
		return 1;
	}

	return 0;
}

static int fips_integrity_tester(void)
{
	char tmpdir[] = "/tmp/esdm-fips-integrity-XXXXXX";
	char targetfile[FILENAME_MAX] = { 0 };
	char checkfile[FILENAME_MAX] = { 0 };
	int ret = 1;

	if (!mkdtemp(tmpdir)) {
		printf("Unable to create temporary directory: %s\n",
		       strerror(errno));
		return 1;
	}

	if (snprintf(targetfile, sizeof(targetfile), "%s/target.bin", tmpdir) >=
	    (int)sizeof(targetfile)) {
		printf("Target file path too long\n");
		goto out;
	}

	if (snprintf(checkfile, sizeof(checkfile), "%s/.target.bin.hmac", tmpdir) >=
	    (int)sizeof(checkfile)) {
		printf("Check file path too long\n");
		goto out;
	}

	if (write_target(targetfile, "original payload"))
		goto out;

	ret = fips_post_integrity(targetfile);
	if (ret != -ENOENT) {
		printf("Missing HMAC file should fail with -ENOENT, received %d\n",
		       ret);
		goto out;
	}

	if (!access(checkfile, F_OK)) {
		printf("Missing HMAC check unexpectedly created %s\n", checkfile);
		goto out;
	}

	if (fips_create_checkfile(checkfile, targetfile)) {
		printf("Explicit HMAC file creation failed for %s\n", checkfile);
		goto out;
	}

	if (access(checkfile, F_OK)) {
		printf("Expected HMAC file %s was not created\n", checkfile);
		goto out;
	}

	ret = fips_post_integrity(targetfile);
	if (ret) {
		printf("Integrity check rejected valid HMAC file with %d\n", ret);
		goto out;
	}

	if (write_target(targetfile, "tampered payload"))
		goto out;

	ret = fips_post_integrity(targetfile);
	if (!ret) {
		printf("Integrity check accepted tampered target file\n");
		goto out;
	}

	ret = 0;

out:
	if (checkfile[0])
		unlink(checkfile);
	if (targetfile[0])
		unlink(targetfile);
	rmdir(tmpdir);
	return ret;
}

int main(int argc, char *argv[])
{
	(void)argc;
	(void)argv;
	return fips_integrity_tester();
}
