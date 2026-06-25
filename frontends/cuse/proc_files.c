/* ESDM /proc/sys/kernel/random interface
 *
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

#define FUSE_USE_VERSION 31

#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <fuse3/fuse_lowlevel.h>
#include <libgen.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "binhexbin.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_service.h"
#include "helper.h"
#include "esdm_logger.h"
#include "mutex.h"
#include "privileges.h"
#include "ret_checkers.h"
#include "selinux.h"

#define ESDM_PROC_UUID_LEN 38
#define ESDM_PROC_BUF_LEN ESDM_SHM_STATUS_INFO_SIZE
#define ESDM_PROC_U32_LEN 11
#define ESDM_PROC_MAX_OPEN_DATA 256
#define ESDM_PROC_MAX_OPEN_DATA_PER_UID 64
#define ESDM_PROC_MAX_OPEN_UIDS 64
#define ESDM_PROC_WRITE_FH UINT64_C(1)

struct esdm_proc_data {
	uid_t uid;
	size_t bufsize;
	size_t vallen;
	char *valdata;
};

struct esdm_proc_file {
	const char *filename;
	size_t filename_len;
	mode_t perm;
	size_t stat_size;
	int (*fill_data)(struct esdm_proc_data *data);
	int (*write_data)(struct esdm_proc_file *file, const char *buf,
			  size_t buflen);
	size_t vallen;
	char valdata[ESDM_PROC_BUF_LEN];
};

/******************************************************************************
 * Helper
 ******************************************************************************/
struct esdm_proc_uid_open_data {
	uid_t uid;
	unsigned int opens;
};

static const char *esdm_proc_unprivileged_user = "nobody";
static DEFINE_MUTEX_UNLOCKED(esdm_proc_open_data_lock);
static unsigned int esdm_proc_open_data_total;
static struct esdm_proc_uid_open_data
	esdm_proc_open_data_uid[ESDM_PROC_MAX_OPEN_UIDS];

static int esdm_proc_reserve_open_data(uid_t uid)
{
	unsigned int i, free_slot = ARRAY_SIZE(esdm_proc_open_data_uid);
	int ret = 0;

	mutex_lock(&esdm_proc_open_data_lock);
	if (esdm_proc_open_data_total >= ESDM_PROC_MAX_OPEN_DATA) {
		ret = -EMFILE;
		goto out;
	}

	for (i = 0; i < ARRAY_SIZE(esdm_proc_open_data_uid); i++) {
		if (!esdm_proc_open_data_uid[i].opens) {
			if (free_slot == ARRAY_SIZE(esdm_proc_open_data_uid))
				free_slot = i;
			continue;
		}

		if (esdm_proc_open_data_uid[i].uid != uid)
			continue;

		if (esdm_proc_open_data_uid[i].opens >=
		    ESDM_PROC_MAX_OPEN_DATA_PER_UID) {
			ret = -EMFILE;
			goto out;
		}

		esdm_proc_open_data_uid[i].opens++;
		esdm_proc_open_data_total++;
		goto out;
	}

	if (free_slot == ARRAY_SIZE(esdm_proc_open_data_uid)) {
		ret = -EMFILE;
		goto out;
	}

	esdm_proc_open_data_uid[free_slot].uid = uid;
	esdm_proc_open_data_uid[free_slot].opens = 1;
	esdm_proc_open_data_total++;

out:
	mutex_unlock(&esdm_proc_open_data_lock);
	return ret;
}

static void esdm_proc_release_open_data(uid_t uid)
{
	unsigned int i;

	mutex_lock(&esdm_proc_open_data_lock);
	if (esdm_proc_open_data_total)
		esdm_proc_open_data_total--;

	for (i = 0; i < ARRAY_SIZE(esdm_proc_open_data_uid); i++) {
		if (!esdm_proc_open_data_uid[i].opens ||
		    esdm_proc_open_data_uid[i].uid != uid)
			continue;

		esdm_proc_open_data_uid[i].opens--;
		if (!esdm_proc_open_data_uid[i].opens)
			esdm_proc_open_data_uid[i].uid = 0;
		break;
	}
	mutex_unlock(&esdm_proc_open_data_lock);
}

static void esdm_proc_drop_privileges(void)
{
	static bool dropped = false;

	if (dropped)
		return;

	if (drop_privileges_transient(esdm_proc_unprivileged_user) == 0)
		dropped = true;
}

static bool esdm_proc_client_privileged(void)
{
	/*
	 * We are not checking the GID as we expect a root user to use any
	 * GID.
	 *
	 * WARNING: as documented for struct fuse_ctx, the FUSE daemon
	 * MUST NOT run in a PID or user namespace.
	 */
	if (fuse_get_context()->uid == 0) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE,
			    "PROC caller privileged\n");
		return true;
	}

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "PROC caller unprivileged\n");
	return false;
}

static void esdm_proc_raise_privilege(void)
{
	if (esdm_proc_client_privileged())
		raise_privilege_transient(0, 0);
}

static void esdm_proc_empty_data(struct esdm_proc_data *data)
{
	if (data->valdata && data->bufsize)
		data->valdata[0] = '\0';
	data->vallen = 0;
}

/******************************************************************************
 * Data access functions
 ******************************************************************************/
static void esdm_proc_uuid_bin2hex(uint8_t uuid[16], char uuid_str[37])
{
	bin2hex(uuid, 4, uuid_str, 8, 0);
	uuid_str[8] = '-';

	bin2hex(uuid + 4, 2, uuid_str + 9, 4, 0);
	uuid_str[13] = '-';

	bin2hex(uuid + 6, 2, uuid_str + 14, 4, 0);
	uuid_str[18] = '-';

	bin2hex(uuid + 8, 2, uuid_str + 19, 4, 0);
	uuid_str[23] = '-';

	bin2hex(uuid + 10, 6, uuid_str + 24, 12, 0);

	uuid_str[36] = '\0';
}

static int esdm_proc_uuid(struct esdm_proc_data *data)
{
	uint8_t uuid[16];
	ssize_t ret;

	if (data->bufsize < ESDM_PROC_UUID_LEN)
		return -EFAULT;

	esdm_invoke(esdm_rpcc_get_random_bytes_full(uuid, sizeof(uuid)));
	if (ret < 0) {
		esdm_proc_empty_data(data);
		return 0;
	}
	if (ret != sizeof(uuid))
		return -EFAULT;

	/* UUID version is set to 4 denominating a random generation */
	uuid[6] = (uint8_t)((uuid[6] & 0x0F) | 0x40);
	uuid[8] = (uint8_t)((uuid[8] & 0x3F) | 0x80);

	esdm_proc_uuid_bin2hex(uuid, data->valdata);
	data->valdata[ESDM_PROC_UUID_LEN - 2] = '\n';
	data->valdata[ESDM_PROC_UUID_LEN - 1] = '\0';
	data->vallen = ESDM_PROC_UUID_LEN - 1;
	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "uuid: %s\n", data->valdata);

	return 0;
}

static int esdm_proc_data(struct esdm_proc_data *data,
			  int (*content)(unsigned int *entcnt))
{
	unsigned int val = 0;
	int ret = 0;

	esdm_invoke(content(&val));
	if (ret) {
		esdm_proc_empty_data(data);
	} else {
		snprintf(data->valdata, data->bufsize, "%u\n", val);
		data->vallen = strlen(data->valdata);
	}

	return 0;
}

static int esdm_proc_poolsize(struct esdm_proc_data *data)
{
	return esdm_proc_data(data, esdm_rpcc_get_poolsize);
}

static int esdm_proc_get_ent(struct esdm_proc_data *data)
{
	return esdm_proc_data(data, esdm_rpcc_rnd_get_ent_cnt);
}

static int esdm_proc_get_write_wakeup_thresh(struct esdm_proc_data *data)
{
	return esdm_proc_data(data, esdm_rpcc_get_write_wakeup_thresh);
}

static int esdm_proc_set_write_wakeup_thresh(struct esdm_proc_file *file,
					     const char *buf, size_t buflen)
{
	char tmp[32];
	unsigned long thresh;
	int ret = 0;

	(void)file;

	/* Ensure NUL-terminated input for strtoul */
	if (buflen == 0 || buflen >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, buf, buflen);
	tmp[buflen] = '\0';

	errno = 0;
	thresh = strtoul(tmp, NULL, 0);
	if (errno || thresh >= UINT32_MAX)
		return -ERANGE;

	esdm_proc_raise_privilege();
	esdm_invoke(esdm_rpcc_set_write_wakeup_thresh((uint32_t)thresh));
	drop_privileges_transient(esdm_proc_unprivileged_user);

	return ret;
}

static int esdm_proc_get_min_reseed_secs(struct esdm_proc_data *data)
{
	return esdm_proc_data(data, esdm_rpcc_get_min_reseed_secs);
}

static int esdm_proc_set_min_reseed_secs(struct esdm_proc_file *file,
					 const char *buf, size_t buflen)
{
	char tmp[32];
	unsigned long thresh;
	int ret = 0;

	(void)file;

	/* Ensure NUL-terminated input for strtoul */
	if (buflen == 0 || buflen >= sizeof(tmp))
		return -EINVAL;
	memcpy(tmp, buf, buflen);
	tmp[buflen] = '\0';

	errno = 0;
	thresh = strtoul(tmp, NULL, 0);
	if (errno || thresh >= UINT32_MAX)
		return -ERANGE;

	esdm_proc_raise_privilege();
	esdm_invoke(esdm_rpcc_set_min_reseed_secs((uint32_t)thresh));
	drop_privileges_transient(esdm_proc_unprivileged_user);

	return ret;
}

static int esdm_proc_get_status(struct esdm_proc_data *data)
{
	int ret = 0;

	esdm_invoke(esdm_rpcc_status(data->valdata, data->bufsize));
	if (ret)
		esdm_proc_empty_data(data);
	else
		data->vallen = strlen(data->valdata);

	return 0;
}

static int esdm_proc_snapshot_file(struct esdm_proc_file *file,
				   struct esdm_proc_data *data)
{
	int ret = 0;

	CKNULL(file, -ENOENT);
	CKNULL(data, -EINVAL);
	CKNULL(data->valdata, -EINVAL);
	if (!data->bufsize)
		return -EINVAL;

	esdm_proc_empty_data(data);
	if (file->fill_data) {
		CKINT(file->fill_data(data));
	} else {
		if (file->vallen >= data->bufsize)
			return -EFAULT;
		if (file->vallen)
			memcpy(data->valdata, file->valdata, file->vallen);
		data->valdata[file->vallen] = '\0';
		data->vallen = file->vallen;
	}

out:
	return ret;
}

static struct esdm_proc_file esdm_proc_files[] = {
	{
		/* Must be first entry! */
		.filename = "boot_id",
		.filename_len = 7,
		.perm = 0444,
		.stat_size = ESDM_PROC_UUID_LEN - 1,
		.fill_data = NULL,
		.write_data = NULL,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "uuid",
		.filename_len = 4,
		.perm = 0444,
		.stat_size = ESDM_PROC_UUID_LEN - 1,
		.fill_data = esdm_proc_uuid,
		.write_data = NULL,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "entropy_avail",
		.filename_len = 13,
		.perm = 0444,
		.stat_size = ESDM_PROC_U32_LEN,
		.fill_data = esdm_proc_get_ent,
		.write_data = NULL,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "poolsize",
		.filename_len = 8,
		.perm = 0444,
		.stat_size = ESDM_PROC_U32_LEN,
		.fill_data = esdm_proc_poolsize,
		.write_data = NULL,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "write_wakeup_threshold",
		.filename_len = 22,
		.perm = 0644,
		.stat_size = ESDM_PROC_U32_LEN,
		.fill_data = esdm_proc_get_write_wakeup_thresh,
		.write_data = esdm_proc_set_write_wakeup_thresh,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "urandom_min_reseed_secs",
		.filename_len = 23,
		.perm = 0644,
		.stat_size = ESDM_PROC_U32_LEN,
		.fill_data = esdm_proc_get_min_reseed_secs,
		.write_data = esdm_proc_set_min_reseed_secs,
		.vallen = 0,
		.valdata[0] = '\0',
	},
	{
		.filename = "esdm_type",
		.filename_len = 9,
		.perm = 0444,
		.stat_size = ESDM_PROC_BUF_LEN - 1,
		.fill_data = esdm_proc_get_status,
		.write_data = NULL,
		.vallen = 0,
		.valdata[0] = '\0',
	},
};

/******************************************************************************
 * FUSE hander functions
 ******************************************************************************/

static void esdm_proc_term(void)
{
	esdm_rpcc_fini_priv_service();
	esdm_rpcc_fini_unpriv_service();
}

static int esdm_proc_pre_init(void)
{
	struct esdm_proc_file *file = &esdm_proc_files[0];
	char buf[ESDM_RPC_MAX_DATA];
	char boot_id[ESDM_PROC_UUID_LEN] = { 0 };
	struct esdm_proc_data data = { .bufsize = sizeof(boot_id),
				      .valdata = boot_id };
	size_t data_read = 0;
	ssize_t rc;
	int ret = 0;
	int fd;

	fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		esdm_logger(
			LOGGER_ERR, LOGGER_C_CUSE,
			"Cannot read boot_id (%s) - generating a new boot_id\n",
			strerror(errno));
		CKINT(esdm_proc_uuid(&data));
		memcpy(file->valdata, data.valdata, data.vallen + 1);
		file->vallen = data.vallen;
	} else {
		do {
			rc = read(fd, file->valdata + data_read,
				  ESDM_PROC_UUID_LEN - 1 - data_read);
			if (rc <= 0)
				break;
			data_read += (size_t)rc;
		} while (data_read < (ESDM_PROC_UUID_LEN - 1));
		close(fd);
		file->valdata[ESDM_PROC_UUID_LEN - 1] = '\0';
		file->vallen = ESDM_PROC_UUID_LEN - 1;
	}
	file->stat_size = file->vallen;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "boot_id: %s\n",
		    file->valdata);

	if (esdm_rpcc_status(buf, sizeof(buf))) {
		esdm_logger(
			LOGGER_WARN, LOGGER_C_CUSE,
			"PROC client started but ESDM server not available!\n");
	} else {
		esdm_logger_status(
			LOGGER_C_CUSE,
			"PROC client started with ESDM server properties:\n%s\n",
			buf);
	}

out:
	return ret;
}

static void *esdm_proc_init(struct fuse_conn_info *conn,
			    struct fuse_config *cfg)
{
	(void)conn;
	cfg->kernel_cache = 0;

	esdm_proc_drop_privileges();

	return NULL;
}

static struct esdm_proc_file *esdm_proc_find_file(const char *path)
{
	size_t pathlen;
	unsigned int i;

	if (!path)
		return NULL;

	pathlen = strlen(path);
	if (pathlen <= 1)
		return NULL;
	pathlen--;

	for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++) {
		struct esdm_proc_file *file = &esdm_proc_files[i];

		/* pathlen is one longer than file name due to / */
		if (pathlen == file->filename_len &&
		    !strncmp(path + 1, file->filename, file->filename_len))
			return file;
	}

	return NULL;
}

static struct esdm_proc_data *esdm_proc_get_open_data(struct fuse_file_info *fi)
{
	if (!fi || !fi->fh || fi->fh == ESDM_PROC_WRITE_FH)
		return NULL;

	return (struct esdm_proc_data *)(uintptr_t)fi->fh;
}

static int esdm_proc_getattr(const char *path, struct stat *stbuf,
			     struct fuse_file_info *fi)
{
	struct esdm_proc_file *file;
	int ret = 0;
	(void)fi;

	CKNULL(path, -ENOENT);
	CKNULL(stbuf, -EINVAL);

	memset(stbuf, 0, sizeof(struct stat));
	if (!strncmp(path, "/", 2)) {
		stbuf->st_mode = S_IFDIR | 0555;
		stbuf->st_nlink = 2;
		goto out;
	}

	file = esdm_proc_find_file(path);
	CKNULL(file, -ENOENT);

	esdm_logger(LOGGER_DEBUG, LOGGER_C_CUSE, "Getattr for file %s\n",
		    file->filename);
	stbuf->st_mode = S_IFREG | file->perm;
	stbuf->st_nlink = 1;
	stbuf->st_size = (off_t)file->stat_size;

out:
	return ret;
}

static int esdm_proc_readdir(const char *path, void *buf,
			     fuse_fill_dir_t filler, off_t offset,
			     struct fuse_file_info *fi,
			     enum fuse_readdir_flags flags)
{
	unsigned int i;
	int ret = 0;

	(void)offset;
	(void)fi;
	(void)flags;

	CKNULL(path, -ENOENT);

	if (strncmp(path, "/", 1) != 0)
		return -ENOENT;

	filler(buf, ".", NULL, 0, 0);
	filler(buf, "..", NULL, 0, 0);

	for (i = 0; i < ARRAY_SIZE(esdm_proc_files); i++)
		filler(buf, esdm_proc_files[i].filename, NULL, 0, 0);

out:
	return ret;
}

static int esdm_proc_open(const char *path, struct fuse_file_info *fi)
{
	struct esdm_proc_file *file;
	struct esdm_proc_data *data = NULL;
	uid_t uid;
	int ret = 0;

	CKNULL(fi, -EINVAL);
	file = esdm_proc_find_file(path);
	CKNULL(file, -ENOENT);

	fi->fh = 0;
	uid = fuse_get_context()->uid;

	/* Read-access is always granted */
	if ((fi->flags & O_ACCMODE) == O_RDONLY)
		goto snapshot;

	/*
	 * Write access is only granted for root and then only
	 * for the files that are marked with 0644.
	 */
	if ((((fi->flags & O_ACCMODE) == O_WRONLY) ||
	     ((fi->flags & O_ACCMODE) == O_RDWR)) &&
	    (file->perm & S_IWUSR) && (uid == 0))
		goto snapshot;

	/* All other access requests are denied. */
	return -EACCES;

snapshot:
	if ((fi->flags & O_ACCMODE) == O_WRONLY) {
		fi->fh = ESDM_PROC_WRITE_FH;
		goto out;
	}

	CKINT(esdm_proc_reserve_open_data(uid));
	data = calloc(1, sizeof(*data));
	if (!data) {
		esdm_proc_release_open_data(uid);
		return -ENOMEM;
	}
	data->uid = uid;
	data->bufsize = file->stat_size + 1;
	data->valdata = calloc(1, data->bufsize);
	if (!data->valdata) {
		ret = -ENOMEM;
		esdm_proc_release_open_data(uid);
		goto out;
	}
	ret = esdm_proc_snapshot_file(file, data);
	if (ret < 0) {
		esdm_proc_release_open_data(uid);
		goto out;
	}
	fi->fh = (uint64_t)(uintptr_t)data;
	data = NULL;

out:
	if (data) {
		free(data->valdata);
		free(data);
	}
	return ret;
}

static int esdm_proc_read(const char *path, char *buf, size_t size,
			  off_t offset, struct fuse_file_info *fi)
{
	struct esdm_proc_data *data;
	int ret = 0;

	CKNULL(esdm_proc_find_file(path), -ENOENT);
	CKNULL(fi, -EBADF);
	CKNULL(buf, -EINVAL);
	if (offset < 0)
		return -EINVAL;

	data = esdm_proc_get_open_data(fi);
	CKNULL(data, -EBADF);

	if ((size_t)offset < data->vallen) {
		if ((size_t)offset + size > data->vallen)
			size = data->vallen - (size_t)offset;
		memcpy(buf, data->valdata + offset, size);
		ret = (int)size;
	}

out:
	return ret;
}

static int esdm_proc_write(const char *path, const char *buf, size_t size,
			   off_t offset, struct fuse_file_info *fi)
{
	struct esdm_proc_file *file;
	struct esdm_proc_data *data;
	int ret = 0;

	file = esdm_proc_find_file(path);
	CKNULL(file, -ENOENT);
	CKNULL(fi, -EBADF);
	CKNULL(buf, -EINVAL);
	if (((fi->flags & O_ACCMODE) != O_WRONLY) &&
	    ((fi->flags & O_ACCMODE) != O_RDWR))
		return -EACCES;
	if (!fi->fh)
		return -EBADF;
	if (!(file->perm & S_IWUSR) || fuse_get_context()->uid != 0)
		return -EACCES;
	if (offset < 0)
		return -EINVAL;
	if ((size_t)offset > size)
		return -EINVAL;
	if (!file->write_data)
		return -EOPNOTSUPP;

	CKINT(file->write_data(file, buf + offset, size - (size_t)offset));
	data = esdm_proc_get_open_data(fi);
	if (data)
		(void)esdm_proc_snapshot_file(file, data);
	ret = (int)size;

out:
	return ret;
}

static int esdm_proc_release(const char *path, struct fuse_file_info *fi)
{
	struct esdm_proc_data *data;
	int ret = 0;

	(void)path;
	CKNULL(fi, -EINVAL);

	data = esdm_proc_get_open_data(fi);
	if (data) {
		free(data->valdata);
		esdm_proc_release_open_data(data->uid);
		free(data);
	}
	fi->fh = 0;

out:
	return ret;
}

static const struct fuse_operations esdm_proc_oper = {
	.init = esdm_proc_init,
	.getattr = esdm_proc_getattr,
	.readdir = esdm_proc_readdir,
	.open = esdm_proc_open,
	.read = esdm_proc_read,
	.write = esdm_proc_write,
	.release = esdm_proc_release,
};

static struct esdm_proc_options {
	int show_help;
	int relabel;
	unsigned int verbosity;
	int syslog;
} esdm_proc_options;

#define OPTION(t, p) { t, offsetof(struct esdm_proc_options, p), 1 }
static const struct fuse_opt esdm_proc_options_spec[] = {
	OPTION("-v %u", verbosity),
	OPTION("--verbosity=%u", verbosity),
	OPTION("--relabel", relabel),
	OPTION("-h", show_help),
	OPTION("--syslog", syslog),
	OPTION("--help", show_help),
	FUSE_OPT_END
};

static void show_help(const char *progname)
{
	printf("usage: %s [options] <mountpoint>\n\n", progname);
	printf("File-system specific options:\n"
	       "    --verbosity=<u>     Verbosity level\n"
	       "    --relabel           Perform automatic SELinux relabeling"
	       "    --syslog            Log via syslog"
	       "\n");
}

int main(int argc, char *argv[])
{
	struct fuse_args args = FUSE_ARGS_INIT(argc, argv);
	int ret;

	/* Parse options */
	if (fuse_opt_parse(&args, &esdm_proc_options, esdm_proc_options_spec,
			   NULL) == -1) {
		ret = EFAULT;
		goto out;
	}

	esdm_logger_set_verbosity(esdm_proc_options.verbosity);

	if (esdm_proc_options.syslog) {
		esdm_logger_enable_syslog("esdm-proc");
	}

	/*
	 * When --help is specified, first print our own file-system
	 * specific *help text, then signal fuse_main to show
	 * additional help (by adding `--help` to the options again)
	 * without usage: line (by setting argv[0] to the empty
	 * string)
	 */
	if (esdm_proc_options.show_help) {
		show_help(argv[0]);
		fuse_opt_add_arg(&args, "--help");
		args.argv[0][0] = '\0';
	}

	if (esdm_proc_options.relabel) {
		CKINT(esdm_cuse_add_label("/proc/sys/kernel/random/poolsize",
					  &args));
	}

	CKINT_LOG(esdm_rpcc_init_unpriv_service(NULL),
		  "Initialization of dispatcher failed\n");
	CKINT_LOG(esdm_rpcc_init_priv_service(NULL),
		  "Initialization of dispatcher failed\n");

	CKINT(esdm_proc_pre_init());

	ret = fuse_main(args.argc, args.argv, &esdm_proc_oper, NULL);

	/* Do not care about return code 7 */
	if (ret == 7)
		ret = 0;

out:
	fuse_opt_free_args(&args);
	esdm_proc_term();

	return ret;
}
