/*
 * ESDM Slow Entropy Source: Interrupt-based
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

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "esdm_config.h"
#include "esdm_es_aux.h"
#include "esdm_es_buf.h"
#include "esdm_es_irq.h"
#include "esdm_es_mgr.h"
#include "helper.h"
#include "esdm_logger.h"
#include "memset_secure.h"
#include "mutex.h"
#include "test_pertubation.h"

static int esdm_irq_entropy_fd = -1;
static uint32_t esdm_irq_requested_bits_set = 0;
static enum esdm_es_data_size esdm_irq_data_size = esdm_es_data_equal;
/*
 * Serialises access to the kernel /dev/esdm_es fd and its per-fd state
 * (esdm_irq_requested_bits_set, esdm_irq_data_size). Held during the
 * configure-then-read pair in esdm_irq_get_sync so the async monitor cannot
 * race a consumer fallback.
 */
static DEFINE_MUTEX_UNLOCKED(irq_mutex);

#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
static struct esdm_es_buf irq_buf;
static bool irq_buf_alloced = false;
/*
 * Serialises access to cached IRQ entropy blocks. Readers cover both serving
 * cached blocks and monitor fills so configuration-driven invalidation can
 * atomically update policy and flush stale cache contents.
 */
static DEFINE_MUTEX_UNLOCKED(irq_buf_mutex);

static void esdm_irq_buf_fill(struct entropy_es *eb_es,
			      uint32_t requested_bits, void *ctx);
#endif

/* Caller must hold irq_mutex (write lock). */
static void esdm_irq_finalize_locked(void)
{
	if (esdm_irq_entropy_fd >= 0)
		close(esdm_irq_entropy_fd);
	esdm_irq_entropy_fd = -1;
}

static void esdm_irq_finalize(void)
{
	mutex_lock(&irq_mutex);
	esdm_irq_finalize_locked();
	mutex_unlock(&irq_mutex);

#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	esdm_irq_cache_write_lock();
	if (irq_buf_alloced) {
		esdm_es_buf_free(&irq_buf);
		irq_buf_alloced = false;
	}
	esdm_irq_cache_write_unlock();
#endif
}

void esdm_irq_cache_write_lock(void)
{
#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	mutex_lock(&irq_buf_mutex);
#endif
}

void esdm_irq_cache_invalidate_locked(void)
{
#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	if (irq_buf_alloced)
		esdm_es_buf_reset(&irq_buf);
#endif
}

void esdm_irq_cache_write_unlock(void)
{
#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	mutex_unlock(&irq_buf_mutex);
#endif
}

bool esdm_irq_enabled(void)
{
	bool ret;

	mutex_reader_lock(&irq_mutex);
	ret = (esdm_irq_entropy_fd != -1) && esdm_config_es_irq_entropy_rate();
	mutex_reader_unlock(&irq_mutex);

	return ret;
}

/* Caller must hold irq_mutex. */
static void esdm_irq_set_requested_bits_locked(uint32_t requested_bits)
{
	esdm_kernel_set_requested_bits(&esdm_irq_requested_bits_set,
				       requested_bits, esdm_irq_entropy_fd,
				       ESDM_IRQ_CONF);
}

/* Caller must hold irq_mutex. Set requested bit size and entropy rate. */
static int esdm_irq_set_entropy_rate_locked(uint32_t requested_bits)
{
	uint32_t entropy[2];
	int ret;

	if (esdm_irq_entropy_fd < 0)
		return -EOPNOTSUPP;

	if (esdm_irq_requested_bits_set != requested_bits)
		entropy[0] = requested_bits;
	else
		entropy[0] = 0;

	entropy[1] = esdm_config_es_irq_entropy_rate();
	/* Convert into events */
	if (!entropy[1])
		entropy[1] = 0xffffffff;
	else {
		entropy[1] = ESDM_DRNG_SECURITY_STRENGTH_BITS *
			     ESDM_DRNG_SECURITY_STRENGTH_BITS / entropy[1];
	}

	/* Set current entropy rate */
	ret = ioctl(esdm_irq_entropy_fd, ESDM_IRQ_CONF, entropy);
	if (ret < 0)
		return -EINVAL;

	esdm_irq_requested_bits_set = requested_bits;
	return 0;
}

/* Caller must hold irq_mutex. */
static uint32_t esdm_irq_entropylevel_locked(uint32_t requested_bits)
{
	uint32_t entropy;
	int ret;

	(void)requested_bits;

	/*
	 * Note, due to esdm_config_es_sched_entropy_rate_set, IRQ and Sched ES
	 * together are not allowed to deliver entropy.
	 */

	if (esdm_irq_entropy_fd < 0)
		return 0;

	/* Set current entropy rate */
	if (esdm_irq_set_entropy_rate_locked(esdm_irq_requested_bits_set) < 0)
		return 0;

	/* Read entropy level */
	ret = ioctl(esdm_irq_entropy_fd, ESDM_IRQ_AVAIL_ENTROPY, &entropy);
	if (ret < 0)
		return 0;

	return entropy;
}

static uint32_t esdm_irq_entropylevel(uint32_t requested_bits)
{
	uint32_t ret;

	mutex_lock(&irq_mutex);
	ret = esdm_irq_entropylevel_locked(requested_bits);
	mutex_unlock(&irq_mutex);

	return ret;
}

static int esdm_irq_initialize(void)
{
	uint32_t status[2];
	int ret, fd;

	mutex_lock(&irq_mutex);

	/*
	 * We are not closing an available file descriptor as we may not have
	 * the privileges any more to do so.
	 */
	fd = esdm_irq_entropy_fd;
	if (fd < 0)
		fd = open("/dev/esdm_es", O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		mutex_unlock(&irq_mutex);
		esdm_logger(
			esdm_config_es_irq_retry() ? LOGGER_VERBOSE :
						     LOGGER_WARN,
			LOGGER_C_ES,
			"Disabling interrupt-based entropy source which is not present in kernel\n");
		return 0;
	}

	ret = ioctl(fd, ESDM_IRQ_ENT_BUF_SIZE, &status);
	if (ret < 0 && errno == ENOTTY) {
		esdm_irq_entropy_fd = fd;
		esdm_irq_finalize_locked();
		mutex_unlock(&irq_mutex);
		esdm_logger(
			esdm_config_es_irq_retry() ? LOGGER_VERBOSE :
						     LOGGER_WARN,
			LOGGER_C_ES,
			"Disabling interrupt-based entropy source which is not present in kernel\n");
		return 0;
	}
	if (ret < 0) {
		close(fd);
		mutex_unlock(&irq_mutex);
		esdm_logger(
			LOGGER_ERR, LOGGER_C_ES,
			"Failure to obtain interrupt entropy source status from kernel, errno: %i, error: %s\n",
			errno, strerror(errno));
		return -EAGAIN;
	}

	if (status[0] == sizeof(struct entropy_es)) {
		esdm_irq_data_size = esdm_es_data_equal;
		esdm_logger(LOGGER_VERBOSE, LOGGER_C_ES,
			    "Kernel entropy buffer has equal size as ESDM\n");
	} else if (status[0] == sizeof(struct entropy_es_small)) {
		esdm_irq_data_size = esdm_es_data_small;
		esdm_logger(
			LOGGER_VERBOSE, LOGGER_C_ES,
			"Kernel entropy buffer has smaller size as ESDM - IRQ ES alone will never be able to fully seed the ESDM\n");
	} else if (status[0] == sizeof(struct entropy_es_large)) {
		esdm_irq_data_size = esdm_es_data_large;
		esdm_logger(LOGGER_VERBOSE, LOGGER_C_ES,
			    "Kernel entropy buffer has larger size as ESDM\n");
	} else {
		close(fd);
		mutex_unlock(&irq_mutex);
		esdm_logger(LOGGER_ERR, LOGGER_C_ES,
			    "Kernel entropy buffer has different size\n");
		return -EFAULT;
	}

	esdm_irq_entropy_fd = fd;

	mutex_unlock(&irq_mutex);

	/*
	 * The presence of the interrupt entropy source implies that the main
         * entropy source of the kernel random.c is being taken away.
	 */
	esdm_config_es_krng_entropy_rate_set(
		ESDM_ES_IRQ_MAX_KERNEL_RNG_ENTROPY);

#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	esdm_irq_cache_write_lock();
	if (irq_buf_alloced) {
		esdm_es_buf_reset(&irq_buf);
	} else if (esdm_es_buf_alloc(&irq_buf, ESDM_IRQ_ENTROPY_BLOCKS,
				     "Interrupt") == 0) {
		irq_buf_alloced = true;
	}
	esdm_irq_cache_write_unlock();
#endif

	esdm_es_add_entropy();

	return 0;
}

static int esdm_irq_seed_monitor(void)
{
	uint32_t ent;
	bool fd_present;

	if (esdm_pool_all_nodes_seeded_get())
		return 0;

	esdm_logger(LOGGER_DEBUG, LOGGER_C_ES, "Interrupt ES monitor check\n");

	mutex_reader_lock(&irq_mutex);
	fd_present = esdm_irq_entropy_fd >= 0;
	mutex_reader_unlock(&irq_mutex);

	if (esdm_config_es_irq_retry() && !fd_present) {
		int ret = esdm_irq_initialize();

		/* Return error */
		if (ret)
			return ret;

		mutex_reader_lock(&irq_mutex);
		fd_present = esdm_irq_entropy_fd >= 0;
		mutex_reader_unlock(&irq_mutex);

		if (!fd_present) {
			if (getuid()) {
				esdm_logger(
					LOGGER_WARN, LOGGER_C_ES,
					"Interrupt ES cannot initialize as privileges are missing!\n");
				return 0;
			}

			return -EAGAIN;
		}
	}

	if (!fd_present)
		return 0;

	ent = esdm_irq_entropylevel(esdm_security_strength());

#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	mutex_reader_lock(&irq_buf_mutex);

	if (!esdm_config_es_irq_entropy_rate()) {
		mutex_reader_unlock(&irq_buf_mutex);
		return 0;
	}

	if (ent >= esdm_config_es_irq_entropy_rate()) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
			    "Full entropy of interrupt ES detected\n");
		if (irq_buf_alloced) {
			uint32_t requested_bits =
				esdm_get_seed_entropy_osr(false, true);

			esdm_es_buf_monitor(&irq_buf, requested_bits,
					    esdm_irq_buf_fill, NULL);
		} else {
			esdm_es_add_entropy();
		}
		esdm_test_seed_entropy(ent);
	}

	mutex_reader_unlock(&irq_buf_mutex);
#else
	if (!esdm_config_es_irq_entropy_rate())
		return 0;

	if (ent >= esdm_config_es_irq_entropy_rate()) {
		esdm_logger(LOGGER_DEBUG, LOGGER_C_ES,
			    "Full entropy of interrupt ES detected\n");
		esdm_es_add_entropy();
		esdm_test_seed_entropy(ent);
	}
#endif

	return 0;
}

static uint32_t esdm_irq_poolsize(void)
{
	return esdm_irq_entropylevel(esdm_security_strength());
}

/*
 * esdm_get_irq() - Get interrupt entropy
 *
 * @eb: entropy buffer to store entropy
 * @requested_bits: requested entropy in bits
 *
 * Use an exclusive lock around the configure-then-read pair: the per-fd
 * requested-bits configuration written by esdm_irq_set_requested_bits_locked
 * is consumed by the subsequent esdm_kernel_read ioctl. Without this lock the
 * async monitor and a consumer fallback could interleave and read with the
 * other thread's configuration in effect.
 */
static void esdm_irq_get_sync(struct entropy_es *eb_es, uint32_t requested_bits)
{
	unsigned int ioctl_cmd;

	mutex_lock(&irq_mutex);

	if (esdm_irq_entropy_fd < 0)
		goto err;

	switch (esdm_irq_data_size) {
	case esdm_es_data_equal:
		ioctl_cmd = ESDM_IRQ_ENT_BUF;
		break;
	case esdm_es_data_large:
		ioctl_cmd = ESDM_IRQ_ENT_BUF_LARGE;
		break;
	case esdm_es_data_small:
		ioctl_cmd = ESDM_IRQ_ENT_BUF_SMALL;
		break;
	default:
		goto err;
	}

	esdm_irq_set_requested_bits_locked(requested_bits);

	esdm_kernel_read(eb_es, esdm_irq_entropy_fd, ioctl_cmd,
			 esdm_irq_data_size, esdm_es_irq.name);

	mutex_unlock(&irq_mutex);
	return;

err:
	mutex_unlock(&irq_mutex);
	eb_es->e_bits = 0;
}

#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)

static void esdm_irq_buf_fill(struct entropy_es *eb_es,
			      uint32_t requested_bits, void *ctx)
{
	(void)ctx;
	esdm_irq_get_sync(eb_es, requested_bits);
}

static void esdm_irq_get(struct entropy_es *eb_es, uint32_t requested_bits,
			 bool __unused unused)
{
	bool served;

	mutex_reader_lock(&irq_buf_mutex);
	served = esdm_es_buf_try_get(&irq_buf, eb_es, requested_bits);
	mutex_reader_unlock(&irq_buf_mutex);
	if (served)
		return;

	esdm_irq_get_sync(eb_es, requested_bits);
}

#else /* ESDM_IRQ_ENTROPY_BLOCKS == 0 */

static void esdm_irq_get(struct entropy_es *eb_es, uint32_t requested_bits,
			 bool __unused unused)
{
	esdm_irq_get_sync(eb_es, requested_bits);
}

#endif

#ifdef ESDM_TESTMODE
int esdm_irq_cache_prime_for_test(const uint8_t *seed, size_t seed_len,
				  uint32_t requested_bits, uint32_t e_bits)
{
#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	unsigned int i;
	size_t copy_len;

	if (!seed || !seed_len)
		return -EINVAL;

	esdm_irq_cache_write_lock();
	if (!irq_buf_alloced) {
		if (esdm_es_buf_alloc(&irq_buf, ESDM_IRQ_ENTROPY_BLOCKS,
					     "Interrupt") < 0) {
			esdm_irq_cache_write_unlock();
			return -ENOMEM;
		}
		irq_buf_alloced = true;
	}

	esdm_es_buf_reset(&irq_buf);
	atomic_set(&irq_buf.idx, -1);
	for (i = 1; i < irq_buf.num_blocks; i++)
		irq_buf.states[i] = esdm_es_buf_empty;
	copy_len = min_size(seed_len, sizeof(irq_buf.blocks[0].e));
	memcpy(irq_buf.blocks[0].e, seed, copy_len);
	irq_buf.blocks[0].e_bits = min_uint32(requested_bits, e_bits);
	irq_buf.states[0] = esdm_es_buf_filled;
	esdm_irq_cache_write_unlock();
	return 0;
#else
	(void)seed;
	(void)seed_len;
	(void)requested_bits;
	(void)e_bits;
	return -EOPNOTSUPP;
#endif
}

bool esdm_irq_cache_try_get_for_test(struct entropy_es *eb_es,
				     uint32_t requested_bits)
{
#if (ESDM_IRQ_ENTROPY_BLOCKS != 0)
	bool ret;

	mutex_reader_lock(&irq_buf_mutex);
	ret = esdm_es_buf_try_get(&irq_buf, eb_es, requested_bits);
	mutex_reader_unlock(&irq_buf_mutex);
	return ret;
#else
	(void)eb_es;
	(void)requested_bits;
	return false;
#endif
}
#endif

static void esdm_irq_es_state(char *buf, size_t buflen)
{
	char status[250], *status_p = (buflen < sizeof(status)) ? status : buf;

	mutex_lock(&irq_mutex);

	if (esdm_irq_entropy_fd >= 0) {
		ssize_t ret;

		esdm_irq_set_entropy_rate_locked(esdm_irq_requested_bits_set);

		ret = ioctl(esdm_irq_entropy_fd, ESDM_IRQ_STATUS, status_p);
		if (ret < 0) {
			snprintf(buf, buflen,
				 " failure in reading kernel status\n");
		} else if (buflen < sizeof(status)) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
			snprintf(buf, buflen, "%s", status_p);
#pragma GCC diagnostic pop
		}
	} else {
		snprintf(buf, buflen, " disabled - missing kernel support\n");
	}

	mutex_unlock(&irq_mutex);
}

static void esdm_irq_reset(void)
{
	uint32_t reset[2];

	reset[0] = ESDM_ES_MGR_RESET_BIT;
	reset[1] = 0;

	mutex_lock(&irq_mutex);
	if (esdm_irq_entropy_fd >= 0) {
		int ret = ioctl(esdm_irq_entropy_fd, ESDM_IRQ_CONF, reset);

		if (ret < 0) {
			esdm_logger(
				LOGGER_ERR, LOGGER_C_ES,
				"Reset of interrupt entropy source failed\n");
		}
	}
	mutex_unlock(&irq_mutex);
}

static bool esdm_irq_active(void)
{
	bool fd_present;

	mutex_reader_lock(&irq_mutex);
	fd_present = esdm_irq_entropy_fd != -1;
	mutex_reader_unlock(&irq_mutex);

	return esdm_config_es_irq_retry() || fd_present;
}

struct esdm_es_cb esdm_es_irq = {
	.name = "Interrupt",
	.init = esdm_irq_initialize,
	.monitor_es = esdm_irq_seed_monitor,
	.fini = esdm_irq_finalize,
	.get_ent = esdm_irq_get,
	.curr_entropy = esdm_irq_entropylevel,
	.max_entropy = esdm_irq_poolsize,
	.state = esdm_irq_es_state,
	.reset = esdm_irq_reset,
	.active = esdm_irq_active,
	.switch_hash = NULL,
};
