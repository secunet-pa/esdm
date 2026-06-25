#define _GNU_SOURCE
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

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "fips_integrity.h"

struct saved_file {
	const char *path;
	char *contents;
	size_t len;
	int existed;
};

static int self_marker(void)
{
	return 0;
}

static char *get_hmac_path(const char *filename)
{
	const char *basename = filename;
	const char *slash = strrchr(filename, '/');
	size_t pathlen = 0;
	size_t namelen;
	char *checkfile = NULL;
	char *cursor;

	if (slash) {
		basename = slash + 1;
		pathlen = (size_t)(basename - filename);
	}

	namelen = strlen(basename);
	checkfile = malloc(pathlen + 1 + namelen + sizeof(".hmac"));
	if (!checkfile)
		return NULL;

	cursor = checkfile;
	if (pathlen > 0) {
		memcpy(cursor, filename, pathlen);
		cursor += pathlen;
	}
	*cursor++ = '.';
	memcpy(cursor, basename, namelen);
	cursor += namelen;
	memcpy(cursor, ".hmac", sizeof(".hmac"));

	return checkfile;
}

static int save_file(const char *path, struct saved_file *saved)
{
	FILE *file;
	long size;
	int ret = 0;

	memset(saved, 0, sizeof(*saved));

	file = fopen(path, "rb");
	if (!file) {
		if (errno == ENOENT) {
			saved->path = path;
			return 0;
		}
		return -errno;
	}

	saved->path = path;
	saved->existed = 1;
	if (fseek(file, 0, SEEK_END)) {
		ret = -errno;
		goto out;
	}

	size = ftell(file);
	if (size < 0) {
		ret = -errno;
		goto out;
	}
	if (fseek(file, 0, SEEK_SET)) {
		ret = -errno;
		goto out;
	}

	saved->len = (size_t)size;
	if (saved->len) {
		saved->contents = malloc(saved->len);
		if (!saved->contents) {
			ret = -ENOMEM;
			goto out;
		}

		if (fread(saved->contents, 1, saved->len, file) != saved->len) {
			ret = -EIO;
			goto out;
		}
	}

out:
	fclose(file);
	if (ret) {
		free(saved->contents);
		memset(saved, 0, sizeof(*saved));
	}
	return ret;
}

static int restore_file(struct saved_file *saved)
{
	FILE *file;
	size_t written;

	if (!saved->path)
		return 0;

	if (!saved->existed)
		return (unlink(saved->path) && errno != ENOENT) ? -errno : 0;

	file = fopen(saved->path, "wb");
	if (!file)
		return -errno;

	written = saved->len ? fwrite(saved->contents, 1, saved->len, file) : 0;
	fclose(file);
	if (written != saved->len)
		return -EIO;

	return 0;
}

static int write_bad_hmac(const char *checkfile)
{
	static const char zero_hmac[] =
		"00000000000000000000000000000000"
		"00000000000000000000000000000000\n";
	FILE *file;
	size_t written;

	file = fopen(checkfile, "w");
	if (!file)
		return -errno;

	written = fwrite(zero_hmac, 1, sizeof(zero_hmac) - 1, file);
	fclose(file);

	return (written == sizeof(zero_hmac) - 1) ? 0 : -EIO;
}

int main(int argc, char *argv[])
{
	Dl_info module_info = { 0 };
	Dl_info exe_info = { 0 };
	struct saved_file module_saved = { 0 };
	struct saved_file exe_saved = { 0 };
	char *module_checkfile = NULL;
	char *exe_checkfile = NULL;
	int ret = 1;
	int rc;

	(void)argc;
	(void)argv;

	if (!dladdr((const void *)fips_post_integrity, &module_info) ||
	    !module_info.dli_fname || !module_info.dli_fname[0]) {
		printf("Cannot determine integrity module path\n");
		goto out;
	}

	if (!dladdr((const void *)self_marker, &exe_info) || !exe_info.dli_fname ||
	    !exe_info.dli_fname[0]) {
		printf("Cannot determine executable path\n");
		goto out;
	}

	if (!strcmp(module_info.dli_fname, exe_info.dli_fname)) {
		printf("Skipping test without shared-library deployment\n");
		ret = 77;
		goto out;
	}

	module_checkfile = get_hmac_path(module_info.dli_fname);
	exe_checkfile = get_hmac_path(exe_info.dli_fname);
	if (!module_checkfile || !exe_checkfile) {
		printf("Cannot allocate checkfile path\n");
		goto out;
	}

	rc = save_file(module_checkfile, &module_saved);
	if (rc) {
		printf("Cannot save module checkfile: %d\n", rc);
		goto out;
	}

	rc = save_file(exe_checkfile, &exe_saved);
	if (rc) {
		printf("Cannot save executable checkfile: %d\n", rc);
		goto out;
	}

	unlink(module_checkfile);
	unlink(exe_checkfile);

	rc = fips_create_checkfile(module_checkfile, module_info.dli_fname);
	if (rc) {
		printf("Cannot create module checkfile: %d\n", rc);
		goto out;
	}

	rc = write_bad_hmac(exe_checkfile);
	if (rc) {
		printf("Cannot create executable checkfile: %d\n", rc);
		goto out;
	}

	rc = fips_post_integrity(NULL);
	if (rc) {
		printf("Integrity POST failed for loaded module: %d\n", rc);
		goto out;
	}

	ret = 0;

out:
	rc = restore_file(&module_saved);
	if (rc) {
		printf("Cannot restore module checkfile: %d\n", rc);
		ret = 1;
	}
	free(module_saved.contents);
	if (module_checkfile)
		free(module_checkfile);

	rc = restore_file(&exe_saved);
	if (rc) {
		printf("Cannot restore executable checkfile: %d\n", rc);
		ret = 1;
	}
	free(exe_saved.contents);
	if (exe_checkfile)
		free(exe_checkfile);

	return ret;
}
