/*
 * Copyright (C) 2018 - 2026, Stephan Mueller <smueller@chronox.de>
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
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <dlfcn.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "binhexbin.h"
#include "fips_integrity.h"
#include "esdm_hmac.h"
#include "esdm_sha256.h"

static const char fipscheck_hmackey[] = "orboDeJITITejsirpADONivirpUkvarP";
#define FIPS_INTEGRITY_LOGGER_PREFIX "FIPS Integrity POST: "
static const int fips_module_anchor;

/*
 * GCC v8.1.0 introduced -Wstringop-truncation but it is not smart enough to
 * find that cursor string will be NULL-terminated after all paste() calls and
 * warns with:
 * error: 'strncpy' destination unchanged after copying no bytes [-Werror=stringop-truncation]
 * error: 'strncpy' output truncated before terminating nul copying 5 bytes from a string of the same length [-Werror=stringop-truncation]
 */
#pragma GCC diagnostic push
#ifndef __clang__
#pragma GCC diagnostic ignored "-Wstringop-truncation"
#endif
static char *paste(char *dst, const char *src, size_t size)
{
	strncpy(dst, src, size);
	return dst + size;
}

/*
 * Convert a given file name into its respective HMAC file name
 *
 * return: NULL when malloc failed, a pointer that the caller must free
 * otherwise.
 */
#define CHECK_PREFIX "."
#define CHECK_SUFFIX "hmac"
static char *get_hmac_file(const char *filename)
{
	size_t i, filelen, pathlen, namelen, basenamestart = 0;
	size_t prefixlen = strlen(CHECK_PREFIX);
	size_t suffixlen = strlen(CHECK_SUFFIX);
	char *cursor, *checkfile = NULL;

	filelen = strlen(filename);
	if (filelen > FILENAME_MAX) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX "File too long\n");
		return NULL;
	}
	for (i = 0; i < filelen; i++) {
		if (!strncmp(filename + i, "/", 1))
			basenamestart = i + 1;
	}

	namelen = filelen - basenamestart;
	pathlen = basenamestart;

	checkfile = malloc(pathlen + namelen + prefixlen + 1 /* "." */ +
			   suffixlen + 1 /* null character */);
	if (!checkfile)
		return NULL;

	cursor = checkfile;
	if (pathlen > 0)
		cursor = paste(cursor, filename, pathlen);
	cursor = paste(cursor, CHECK_PREFIX, prefixlen);
	cursor = paste(cursor, filename + basenamestart, namelen);
	cursor = paste(cursor, "." CHECK_SUFFIX, 1 + suffixlen);
	strncpy(cursor, "\0", 1);
	return checkfile;
}
#pragma GCC diagnostic pop /* -Wstringop-truncation */

static int check_filetype(int fd, struct stat *sb)
{
	int ret = fstat(fd, sb);

	if (ret)
		return -errno;

	if ((sb->st_mode & S_IFMT) != S_IFREG)
		return -EINVAL;

	return 0;
}

static int get_loaded_module_identity(dev_t *dev, ino_t *ino)
{
#ifdef __linux__
	FILE *maps = NULL;
	unsigned long start, end, offset, inode;
	unsigned int major, minor;
	unsigned long anchor = (unsigned long)(uintptr_t)&fips_module_anchor;
	char line[512];
	int ret = -ENOENT;

	maps = fopen("/proc/self/maps", "r");
	if (!maps)
		return -errno;

	while (fgets(line, sizeof(line), maps)) {
		if (sscanf(line, "%lx-%lx %*4s %lx %x:%x %lu", &start, &end,
			   &offset, &major, &minor, &inode) != 6)
			continue;
		if (anchor < start || anchor >= end)
			continue;

		*dev = makedev(major, minor);
		*ino = (ino_t)inode;
		ret = 0;
		break;
	}

	fclose(maps);
	return ret;
#else
	(void)dev;
	(void)ino;
	return -EOPNOTSUPP;
#endif
}

static int mmap_file(const char *filename, uint8_t **memory, size_t *size,
		     int verify_loaded_module)
{
	dev_t loaded_dev = 0;
	ino_t loaded_ino = 0;
	int fd = -1;
	int ret = 0;
	struct stat sb;

	fd = open(filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0) {
		fprintf(stderr,
			FIPS_INTEGRITY_LOGGER_PREFIX
			"Cannot open module file: %s\n",
			strerror(errno));
		return -EIO;
	}

	ret = check_filetype(fd, &sb);
	if (ret)
		goto out;

	if (verify_loaded_module) {
		ret = get_loaded_module_identity(&loaded_dev, &loaded_ino);
		if (ret)
			goto out;
		if (sb.st_dev != loaded_dev || sb.st_ino != loaded_ino) {
			fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
				"Loaded module identity mismatch\n");
			ret = -EFAULT;
			goto out;
		}
	}

	*memory = NULL;
	*size = (size_t)sb.st_size;

	if (sb.st_size) {
		*memory = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_SHARED,
			       fd, 0);
		if (*memory == MAP_FAILED) {
			*memory = NULL;
			fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
				"Use of mmap failed\n");
			ret = -ENOMEM;
			goto out;
		}
	}
out:
	close(fd);
	return ret;
}

static FILE *fopen_checkfile(const char *filename)
{
	FILE *file = NULL;
	struct stat sb;
	int fd;

	fd = open(filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return NULL;

	if (fstat(fd, &sb) || (sb.st_mode & S_IFMT) != S_IFREG) {
		close(fd);
		errno = EINVAL;
		return NULL;
	}

	file = fdopen(fd, "r");
	if (!file)
		close(fd);

	return file;
}

static int process_checkfile(const char *checkfile, const char *targetfile,
			     int verify_loaded_module)
{
	ESDM_HMAC_CTX_ON_STACK(hmac_ctx, esdm_sha256);
	FILE *file = NULL;
	int ret = 0, checked_any = 0;
	size_t size = 0;
	uint8_t *memblock = NULL;

	/*
	 * A file can have up to 4096 characters, so a complete line has at most
	 * 4096 bytes (file name) + 128 bytes (SHA512 hex value) + 2 spaces +
	 * one byte for the CR.
	 */
	char buf[(4096 + 128 + 2 + 1)];

	file = strcmp(checkfile, "-") ? fopen_checkfile(checkfile) : stdin;
	if (!file) {
		fprintf(stderr,
			FIPS_INTEGRITY_LOGGER_PREFIX
			"Cannot open HMAC control file\n");
		ret = -EACCES;
		goto out;
	}

	ret = mmap_file(targetfile, &memblock, &size, verify_loaded_module);
	if (ret)
		goto out;

	while (fgets(buf, sizeof(buf), file)) {
		char *hexhash = NULL; // parsed hex value of hash
		uint8_t *binhash = NULL;
		size_t binhashlen;
		size_t hexhashlen = 0; // length of hash hex value
		size_t linelen = strlen(buf);
		size_t i;
		unsigned char calculated[ESDM_SHA_MAX_SIZE_DIGEST];

		if (linelen == 0)
			break;

		/* remove trailing CR and reduce buffer length */
		for (i = linelen - 1; i > 0; i--) {
			if (!isprint(buf[i])) {
				buf[i] = '\0';
				linelen--;
			} else
				break;
		}

		hexhash = buf;
		hexhashlen = linelen;

		if (!hexhash || !hexhashlen) {
			fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
				"Invalid checkfile format\n");
			ret = -EINVAL;
			goto out;
		}

		ret = hex2bin_alloc(hexhash, hexhashlen, &binhash, &binhashlen);
		if (ret < 0)
			goto out;

		esdm_hmac_init(hmac_ctx, (uint8_t *)fipscheck_hmackey,
			       sizeof(fipscheck_hmackey) - 1);
		esdm_hmac_update(hmac_ctx, memblock, size);
		esdm_hmac_final(hmac_ctx, calculated);

		if (esdm_hmac_macsize(hmac_ctx) != binhashlen) {
			fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
				"Calculated MAC length has unexpected length - integrity violation\n");
			free(binhash);
			ret = -EINVAL;
			goto out;
		}

		if (memcmp(calculated, binhash, binhashlen)) {
			fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
				"Message mismatch - integrity violation\n");
			free(binhash);
			ret = -EBADMSG;
			goto out;
		}

		free(binhash);

		checked_any = 1;
	}

	if (!checked_any)
		ret = -EBADF;

out:
	esdm_hmac_zero(hmac_ctx);
	if (file)
		fclose(file);
	if (memblock)
		munmap(memblock, size);

	return ret;
}

static FILE *fopen_if_not_exists(const char *filename, const char *mode)
{
	if (mode[0] != 'w' && mode[0] != 'a') {
		errno = EINVAL; // only creation modes make sense
		return NULL;
	}

	int flags = O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC;
	struct stat sb;
	int fd = open(filename, flags, 0644);
	if (fd == -1) {
		// file exists or other error
		return NULL;
	}

	if (fstat(fd, &sb) || (sb.st_mode & S_IFMT) != S_IFREG) {
		close(fd);
		errno = EINVAL;
		return NULL;
	}

	// Now convert to FILE*
	FILE *fp = fdopen(fd, mode);
	if (!fp) {
		close(fd);
		return NULL;
	}

	return fp;
}

int fips_create_checkfile(const char *checkfile, const char *targetfile)
{
	ESDM_HMAC_CTX_ON_STACK(hmac_ctx, esdm_sha256);
	uint8_t *memblock = NULL;
	size_t hexhashlen = 0;
	char *hexhash = NULL;
	FILE *file = NULL;
	int ret = 0;
	size_t size = 0;
	uint8_t calculated[ESDM_SHA_MAX_SIZE_DIGEST];
	size_t written;

	file = strcmp(checkfile, "-") ? fopen_if_not_exists(checkfile, "w") :
					stdin;
	if (!file) {
		ret = -EEXIST;
		goto out;
	}

	ret = mmap_file(targetfile, &memblock, &size, 0);
	if (ret)
		goto out;

	esdm_hmac_init(hmac_ctx, (uint8_t *)fipscheck_hmackey,
		       sizeof(fipscheck_hmackey) - 1);
	esdm_hmac_update(hmac_ctx, memblock, size);
	esdm_hmac_final(hmac_ctx, calculated);

	ret = bin2hex_alloc(calculated, esdm_hmac_macsize(hmac_ctx), &hexhash,
			    &hexhashlen);
	esdm_hmac_zero(hmac_ctx);
	if (ret)
		goto out;

	written = fwrite(hexhash, 1, hexhashlen, file);
	free(hexhash);
	fwrite("\n", 1, 1, file);

	if (written != hexhashlen) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
			"Failed to write hash to HMAC control file\n");
		ret = -EFAULT;
		goto out;
	}

out:
	esdm_hmac_zero(hmac_ctx);
	if (file)
		fclose(file);
	if (memblock)
		munmap(memblock, size);

	return ret;
}

static int canonicalize_path(const char *pathname, char *selfname,
				  size_t selfname_size)
{
	char *resolved = NULL;
	size_t resolved_size;

	resolved = realpath(pathname, NULL);
	if (!resolved) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
			"Cannot canonicalize module filename: %s\n",
			strerror(errno));
		return -EFAULT;
	}

	resolved_size = strlen(resolved);
	if (resolved_size >= selfname_size) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
			"Canonicalized filename too long\n");
		free(resolved);
		return -ENAMETOOLONG;
	}

	memcpy(selfname, resolved, resolved_size + 1);
	free(resolved);
	return 0;
}

static int fips_get_module_filename(char *selfname, size_t selfname_size)
{
	Dl_info info;
	size_t modulename_size;

	memset(&info, 0, sizeof(info));

	if (!dladdr((const void *)&fips_module_anchor, &info) || !info.dli_fname ||
	    !info.dli_fname[0]) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
			"Cannot obtain module filename\n");
		return -EFAULT;
	}

	modulename_size = strlen(info.dli_fname);
	if (modulename_size >= selfname_size) {
		fprintf(stderr, FIPS_INTEGRITY_LOGGER_PREFIX
			"Module filename too long\n");
		return -ENAMETOOLONG;
	}

	memcpy(selfname, info.dli_fname, modulename_size + 1);
	return 0;
}

int fips_post_integrity(const char *pathname)
{
	char *checkfile = NULL;
	int ret = -EINVAL;
#define BUFSIZE 4096
	char selfname[BUFSIZE];
	char realname[BUFSIZE];
	const char *selfname_p;
	int verify_loaded_module = 0;

	if (pathname) {
		selfname_p = pathname;
	} else {
		/* Integrity check of the containing module image. */
		memset(selfname, 0, sizeof(selfname));

		ret = fips_get_module_filename(selfname, sizeof(selfname));
		if (ret)
			goto out;

		selfname_p = selfname;
#ifdef __linux__
		verify_loaded_module = 1;
#endif
	}

	memset(realname, 0, sizeof(realname));
	ret = canonicalize_path(selfname_p, realname, sizeof(realname));
	if (ret)
		goto out;
	selfname_p = realname;

	checkfile = get_hmac_file(selfname_p);
	if (!checkfile) {
		ret = -ENOMEM;
		goto out;
	}

	ret = process_checkfile(checkfile, selfname_p, verify_loaded_module);

out:
	if (checkfile)
		free(checkfile);
	return ret;
}
