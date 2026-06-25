// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * ESDM Slow Entropy Source: Scheduler-based data collection
 *
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <crypto/drbg.h>
#include <linux/esdm_sched.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/wait.h>

#include "esdm_es_mgr_cb.h"
#include "esdm_es_sched.h"
#include "esdm_es_timer_common.h"
#include "esdm_drbg_kcapi.h"
#include "esdm_health.h"
#include "esdm_testing.h"

static void *esdm_sched_drbg_state = NULL;
static const char esdm_sched_drbg_domain_separation[] = "ESDM_SCH_DRBG";

/*
 * Number of scheduler-based context switches to be recorded to assume that
 * DRNG security strength bits of entropy are received.
 * Note: a value below the DRNG security strength should not be defined as this
 *	 may imply the DRNG can never be fully seeded in case other noise
 *	 sources are unavailable.
 */
#define ESDM_SCHED_ENTROPY_BITS CONFIG_ESDM_SCHED_ENTROPY_RATE

/* Number of events required for ESDM_DRNG_SECURITY_STRENGTH_BITS entropy */
static u32 esdm_sched_entropy_bits = ESDM_SCHED_ENTROPY_BITS;

static u32 sched_entropy __read_mostly = ESDM_SCHED_ENTROPY_BITS;
#ifdef CONFIG_ESDM_RUNTIME_ES_CONFIG
module_param(sched_entropy, uint, 0444);
MODULE_PARM_DESC(
	sched_entropy,
	"How many scheduler-based context switches must be collected for obtaining 256 bits of entropy\n");
#endif

/* Per-CPU array holding concatenated entropy events */
static DEFINE_PER_CPU(u64 *, esdm_sched_array);
/* Per-CPU snapshot buffer for DRBG seeding */
static DEFINE_PER_CPU(u64 *, esdm_sched_seed_buf);
/* Serialize per-CPU pool updates, extraction snapshots, and resets */
static DEFINE_PER_CPU(spinlock_t, esdm_sched_array_lock);
/* prev. timestamp for delta calculation */
static DEFINE_PER_CPU(u64, esdm_sched_last_timestamp) = 0;
/* ring buffer read ptr */
static DEFINE_PER_CPU(u32, esdm_sched_array_rp) = 0;
/* ring buffer write ptr */
static DEFINE_PER_CPU(u32, esdm_sched_array_wp) = 0;
/* per-CPU seed buffer descriptor */
static DEFINE_PER_CPU(struct drbg_string, esdm_sched_seed_data_0);
/* Source readiness / lifetime tracking for teardown */
static bool esdm_sched_ready;
static unsigned int esdm_sched_active_ops;
static DEFINE_SPINLOCK(esdm_sched_users_lock);
static DECLARE_WAIT_QUEUE_HEAD(esdm_sched_active_wait);
static DEFINE_MUTEX(esdm_sched_extract_lock);

static void esdm_sched_set_ready(bool ready)
{
	unsigned long flags;

	spin_lock_irqsave(&esdm_sched_users_lock, flags);
	esdm_sched_ready = ready;
	spin_unlock_irqrestore(&esdm_sched_users_lock, flags);
}

static bool esdm_sched_op_begin(void)
{
	unsigned long flags;
	bool ok = false;

	spin_lock_irqsave(&esdm_sched_users_lock, flags);
	if (esdm_sched_ready) {
		esdm_sched_active_ops++;
		ok = true;
	}
	spin_unlock_irqrestore(&esdm_sched_users_lock, flags);

	return ok;
}

static void esdm_sched_op_end(void)
{
	unsigned long flags;
	bool wake = false;

	spin_lock_irqsave(&esdm_sched_users_lock, flags);
	if (WARN_ON(!esdm_sched_active_ops)) {
		spin_unlock_irqrestore(&esdm_sched_users_lock, flags);
		return;
	}
	if (!--esdm_sched_active_ops)
		wake = true;
	spin_unlock_irqrestore(&esdm_sched_users_lock, flags);

	if (wake)
		wake_up_all(&esdm_sched_active_wait);
}

static bool esdm_sched_ops_drained(void)
{
	unsigned long flags;
	bool drained;

	spin_lock_irqsave(&esdm_sched_users_lock, flags);
	drained = !esdm_sched_active_ops;
	spin_unlock_irqrestore(&esdm_sched_users_lock, flags);

	return drained;
}

static void esdm_sched_wipe_seed_bufs(void)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		spinlock_t *lock = per_cpu_ptr(&esdm_sched_array_lock, cpu);
		u64 *seed_buf;
		unsigned long flags;

		spin_lock_irqsave(lock, flags);
		seed_buf = READ_ONCE(*per_cpu_ptr(&esdm_sched_seed_buf, cpu));
		if (seed_buf) {
			memzero_explicit(seed_buf,
					 ESDM_DATA_NUM_VALUES * sizeof(u64));
		}
		spin_unlock_irqrestore(lock, flags);
	}
}

void __init esdm_sched_es_init(bool highres_timer)
{
	/* 25 is arbitrary, but will never the less be far to
	 * large for the current event array size */
	BUG_ON(ESDM_ES_OSR <= 0 || ESDM_ES_OSR > 25);

	/* reseeding possible with current array size? */
	BUG_ON(ESDM_ES_OSR * (256 + 64) * 2 > ESDM_DATA_NUM_VALUES);

	/* Set a minimum number of scheduler events that must be collected */
	sched_entropy = max_t(u32, ESDM_SCHED_ENTROPY_BITS, sched_entropy);

	esdm_sched_entropy_bits = sched_entropy;

	/* One pool should hold sufficient entropy for a single request from
	 * user-space */
	u32 max_ent = esdm_data_to_entropy(ESDM_DATA_NUM_VALUES,
					   esdm_sched_entropy_bits);
	if (max_ent < esdm_security_strength()) {
		pr_devel(
			"Scheduler entropy source will never provide %u bits of entropy required for fully seeding the DRNG all by itself\n",
			esdm_security_strength());
	}
}

static u32 esdm_sched_avail_pool_size(void)
{
	u32 max_pool = ESDM_DATA_NUM_VALUES, max_size = 0;
	int cpu;

	for_each_online_cpu (cpu)
		max_size += max_pool;

	return max_size;
}

static u32 __esdm_sched_avail_entropy(void)
{
	u32 events = 0;
	u32 r_pos, w_pos;
	int cpu;

	/* Only deliver entropy when SP800-90B self test is completed */
	if (!esdm_sp80090b_startup_complete_es(esdm_int_es_sched))
		return 0;

	for_each_possible_cpu(cpu) {
		r_pos = READ_ONCE(*per_cpu_ptr(&esdm_sched_array_rp, cpu));
		w_pos = READ_ONCE(*per_cpu_ptr(&esdm_sched_array_wp, cpu));

		events += (w_pos >= r_pos) ?
				  w_pos - r_pos :
				  ESDM_DATA_NUM_VALUES - r_pos + w_pos;
	}

	if (esdm_sp80090c_compliant())
		/* reading >= 256 bit will use two DRBG extractions
		 * with ESDM_OVERSAMPLE_ES_BITS additionally used in each */
		return esdm_reduce_by_osr(esdm_reduce_by_osr(
			esdm_data_to_entropy(events, esdm_sched_entropy_bits)));
	else
		return esdm_data_to_entropy(events, esdm_sched_entropy_bits);
}

/* Return entropy of unused scheduler events present in all per-CPU pools. */
static u32 esdm_sched_avail_entropy(u32 __unused)
{
	u32 events;

	if (!esdm_sched_op_begin())
		return 0;

	events = __esdm_sched_avail_entropy();
	esdm_sched_op_end();
	return events;
}

/*
 * Reset all per-CPU pools - reset entropy estimator and pool data
 * also called on halt/shutdown and vmfork
 */
static void __esdm_sched_reset(void)
{
	int cpu;

	/* Trigger GCD calculation anew. */
	esdm_gcd_set(0);

	for_each_possible_cpu(cpu) {
		spinlock_t *lock = per_cpu_ptr(&esdm_sched_array_lock, cpu);
		u64 *sched_array, *seed_buf;
		unsigned long flags;

		spin_lock_irqsave(lock, flags);
		sched_array = READ_ONCE(*per_cpu_ptr(&esdm_sched_array, cpu));
		seed_buf = READ_ONCE(*per_cpu_ptr(&esdm_sched_seed_buf, cpu));
		smp_store_release(per_cpu_ptr(&esdm_sched_array_rp, cpu), 0);
		smp_store_release(per_cpu_ptr(&esdm_sched_array_wp, cpu), 0);
		if (sched_array) {
			memzero_explicit(sched_array,
					 ESDM_DATA_NUM_VALUES * sizeof(u64));
		}
		if (seed_buf) {
			memzero_explicit(seed_buf,
					 ESDM_DATA_NUM_VALUES * sizeof(u64));
		}
		*per_cpu_ptr(&esdm_sched_last_timestamp, cpu) = 0;
		spin_unlock_irqrestore(lock, flags);
	}

	/* keep DRBG state, as it will not output anything, until a reseed
	 * as the counters were set to zero */
}

static void esdm_sched_reset(void)
{
	if (!esdm_sched_op_begin())
		return;

	mutex_lock(&esdm_sched_extract_lock);
	__esdm_sched_reset();
	mutex_unlock(&esdm_sched_extract_lock);
	esdm_sched_op_end();
}

/* process events and return one DRBG output block
 *
 * Length is capped with DRBG's security strength */
static bool esdm_sched_pool_extract_block(uint8_t *block, size_t partial_len,
					  u32 *returned_bits)
{
	u32 found_events, collected_events = 0, collected_ent_bits,
			  requested_events, returned_ent_bits, requested_bits;
	LIST_HEAD(seedlist);
	bool ok = false;
	int ret, cpu;

	/* init returned bits with 0, increase, if generate successful */
	*returned_bits = 0;

	if ((partial_len >> 3) >
	    esdm_drbg_cb->drbg_sec_strength(esdm_sched_drbg_state)) {
		pr_warn("more bits than DRBG security strength requested\n");
		goto out;
	}

	/* Always request DRBG security strength for each block, generate less
	 * bytes with DRBG, if advised by partial_len */
	requested_bits = esdm_drbg_cb->drbg_sec_strength(esdm_sched_drbg_state);
	if (!esdm_drbg_cb->drbg_is_initialized(esdm_sched_drbg_state)) {
		requested_events =
			esdm_entropy_to_data(requested_bits + esdm_init_osr(),
					     esdm_sched_entropy_bits);
	} else {
		requested_events = esdm_entropy_to_data(
			requested_bits + esdm_compress_osr(),
			esdm_sched_entropy_bits);
	}

	for_each_possible_cpu(cpu) {
		struct drbg_string *seed_string_0;
		spinlock_t *lock = per_cpu_ptr(&esdm_sched_array_lock, cpu);
		u64 *sched_array, *seed_buf;
		u32 used_events = 0;
		u32 r_pos, w_pos;
		unsigned long flags;

		if (collected_events >= requested_events)
			break;

		spin_lock_irqsave(lock, flags);
		sched_array = READ_ONCE(*per_cpu_ptr(&esdm_sched_array, cpu));
		seed_buf = READ_ONCE(*per_cpu_ptr(&esdm_sched_seed_buf, cpu));
		if (!sched_array || !seed_buf) {
			spin_unlock_irqrestore(lock, flags);
			continue;
		}
		w_pos = READ_ONCE(*per_cpu_ptr(&esdm_sched_array_wp, cpu));
		r_pos = smp_load_acquire(
			per_cpu_ptr(&esdm_sched_array_rp, cpu));

		found_events = (w_pos >= r_pos) ?
				       w_pos - r_pos :
				       ESDM_DATA_NUM_VALUES - r_pos + w_pos;

		/* Cap to maximum amount of data we can hold in array */
		found_events = min_t(u32, found_events, ESDM_DATA_NUM_VALUES);

		if (!found_events) {
			spin_unlock_irqrestore(lock, flags);
			continue;
		}

		used_events = min_t(u32, requested_events - collected_events,
				    found_events);
		seed_string_0 = per_cpu_ptr(&esdm_sched_seed_data_0, cpu);
		spin_unlock_irqrestore(lock, flags);

		/* Copy from the reserved unread ring segment outside the lock. */
		if (w_pos > r_pos) {
			memcpy(seed_buf, sched_array + r_pos,
			       used_events * sizeof(u64));
		} else {
			u32 used_at_end = min_t(u32,
						ESDM_DATA_NUM_VALUES - r_pos,
						used_events);

			memcpy(seed_buf, sched_array + r_pos,
			       used_at_end * sizeof(u64));
			if (used_at_end < used_events) {
				memcpy(seed_buf + used_at_end, sched_array,
				       (used_events - used_at_end) *
					       sizeof(u64));
			}
		}

		drbg_string_fill(seed_string_0, (u8 *)seed_buf,
				 used_events * sizeof(u64));
		list_add_tail(&seed_string_0->list, &seedlist);

		spin_lock_irqsave(lock, flags);
		smp_store_release(per_cpu_ptr(&esdm_sched_array_rp, cpu),
				  (r_pos + used_events) &
					  ESDM_DATA_NUM_VALUES_MASK);
		spin_unlock_irqrestore(lock, flags);
		collected_events += used_events;

		pr_debug(
			"%u scheduler-based events used from entropy array of CPU %d, %u scheduler-based events remain unused\n",
			used_events, cpu, found_events - used_events);
	}

	collected_ent_bits =
		esdm_data_to_entropy(collected_events, esdm_sched_entropy_bits);
	/* Apply oversampling: discount requested oversampling rate */
	if (!esdm_drbg_cb->drbg_is_initialized(esdm_sched_drbg_state)) {
		returned_ent_bits = esdm_reduce_by_init_osr(collected_ent_bits);
	} else {
		returned_ent_bits = esdm_reduce_by_osr(collected_ent_bits);
	}

	pr_debug(
		"obtained %u bits by collecting %u bits of entropy from scheduler-based noise source\n",
		returned_ent_bits, collected_ent_bits);

	if (esdm_drbg_cb->drbg_sec_strength(esdm_sched_drbg_state) >
	    returned_ent_bits) {
		pr_warn("returned bits too small in scheduler-based noise source: %u\n",
			returned_ent_bits);
		goto out;
	}

	/* insert gathered entropy as additional input, HMAC-DRBG will insert this
	 * into his state before generating output! */
	ret = esdm_drbg_cb->drbg_seed(esdm_sched_drbg_state, &seedlist);
	if (ret) {
		pr_warn("unable to seed drbg in scheduler-based noise source\n");
		goto out;
	}

	ret = esdm_drbg_cb->drbg_generate(
		esdm_sched_drbg_state, block, partial_len,
		(u8 *)esdm_sched_drbg_domain_separation,
		sizeof(esdm_sched_drbg_domain_separation) - 1);
	if (ret != partial_len) {
		pr_warn("unable to generate drbg output in scheduler-based noise source: %i\n",
			ret);
	} else {
		*returned_bits = min(requested_bits, 8 * partial_len);
		ok = true;
	}

out:
	return ok;
}

/*
 * Collect all per-CPU pools, process with internal DRBG and return the output
 * to be used as seed data for seeding a DRNG.
 * The caller must not guarantee backtracking resistance, as the internal
 * cryptographic post-processing with a DRBG is always used.
 * The function will only copy as much data as entropy is available into the
 * caller-provided output buffer (further restricted by the internal DRBG's
 * security strength).
 *
 * This function handles the translation from the number of received scheduler
 * events into an entropy statement. The conversion depends on
 * ESDM_SCHED_ENTROPY_BITS which defines how many scheduler events must be
 * received to obtain 256 bits of entropy. With this value, the function
 * esdm_data_to_entropy converts a given data size (received scheduler events,
 * requested amount of data, etc.) into an entropy statement.
 * esdm_entropy_to_data does the reverse.
 *
 * With DRBG-based cryptographic post-processing only full blocks can be read.
 * This is done in esdm_sched_pool_extract_block.
 *
 * @eb: entropy buffer to store entropy
 * @requested_bits: Requested amount of entropy
 * @fully_seeded: indicator whether ESDM is fully seeded
 */
static void esdm_sched_pool_extract(struct entropy_buf *eb, u32 requested_bits)
{
	const u32 esdm_security_strength =
		esdm_drbg_cb->drbg_sec_strength(esdm_sched_drbg_state);
	const u32 full_blocks =
		esdm_full_blocks(requested_bits, esdm_security_strength);
	u32 done;

	/* only set entropy, when generate was successful */
	eb->e_bits = 0;

	if (!esdm_sched_op_begin())
		return;

	mutex_lock(&esdm_sched_extract_lock);

	/* Only deliver entropy when SP800-90B self test is completed */
	if (!esdm_sp80090b_startup_complete_es(esdm_int_es_sched)) {
		goto out;
	}

	/*
	 * Only deliver, when at least all requested blocks are available, one compress osr for the
	 * default case (no initialize with additional 64 Bit) is already counted in esdm_sched_avail_entropy()
	 * add additional 64 bit in order to match 128 extra bit on full init
	 */
	if (__esdm_sched_avail_entropy() <
	    full_blocks * esdm_security_strength +
		    full_blocks * esdm_compress_osr()) {
		goto out;
	}

	done = 0;
	while (done < requested_bits) {
		u32 bits_returned;
		bool ok = esdm_sched_pool_extract_block(
			eb->e + (done >> 3),
			min(esdm_security_strength, requested_bits - done) >> 3,
			&bits_returned);
		if (!ok) {
			pr_warn("DRBG block extract failed, bits returned: %u!\n",
				bits_returned);
			memzero_explicit(eb->e, sizeof(eb->e));
			goto out;
		}
		done += esdm_security_strength;
	}
	eb->e_bits = requested_bits;

out:
	esdm_sched_wipe_seed_bufs();
	mutex_unlock(&esdm_sched_extract_lock);
	esdm_sched_op_end();
	return;
}

/*
 * Concatenate full 32 bit word at the end of time array even when current
 * ptr is not aligned to sizeof(data).
 */
static void esdm_sched_array_add(u64 data)
{
	spinlock_t *lock;
	u64 *sched_array;
	u32 w_pos, r_pos;
	unsigned long flags;

	if (!esdm_sched_op_begin())
		return;

	preempt_disable();
	lock = raw_cpu_ptr(&esdm_sched_array_lock);
	spin_lock_irqsave(lock, flags);
	sched_array = READ_ONCE(*raw_cpu_ptr(&esdm_sched_array));
	if (!sched_array)
		goto out;
	w_pos = smp_load_acquire(raw_cpu_ptr(&esdm_sched_array_wp));
	r_pos = READ_ONCE(*raw_cpu_ptr(&esdm_sched_array_rp));

	/* full? */
	if (((w_pos + 1) & ESDM_DATA_NUM_VALUES_MASK) == r_pos)
		goto out;

	sched_array[w_pos] = data;
	smp_store_release(raw_cpu_ptr(&esdm_sched_array_wp),
			  (w_pos + 1) & ESDM_DATA_NUM_VALUES_MASK);

out:
	spin_unlock_irqrestore(lock, flags);
	preempt_enable();
	esdm_sched_op_end();
}

static void esdm_time_process_common(u64 time, void (*add_time)(u64 data))
{
	enum esdm_health_res health_test;
	u64 *last_timestamp = this_cpu_ptr(&esdm_sched_last_timestamp);
	u64 delta = time - *last_timestamp;

	if (*last_timestamp == 0) {
		*last_timestamp = time;
		return;
	}

	*last_timestamp = time;

	if (esdm_raw_sched_hires_entropy_store(delta))
		return;

	health_test = esdm_health_test(time, esdm_int_es_sched);
	if (health_test > esdm_health_fail_use)
		return;

	if (health_test == esdm_health_pass)
		add_time(time);
}

/* Batching up of entropy in per-CPU array */
static void esdm_sched_time_process(void)
{
	u64 now_time = random_get_entropy();

	if (unlikely(!esdm_gcd_tested())) {
		/* When GCD is unknown, we process the full time stamp */
		esdm_time_process_common(now_time, esdm_sched_array_add);
		esdm_gcd_add_value(now_time);
	} else {
		/* GCD is known and applied */
		esdm_time_process_common(now_time / esdm_gcd_get(),
					 esdm_sched_array_add);
	}

	esdm_sched_perf_time(now_time);
}

static void esdm_sched_randomness(const struct task_struct *p, int cpu)
{
	esdm_sched_time_process();
}

static void esdm_sched_es_state(unsigned char *buf, size_t buflen)
{
	snprintf(buf, buflen,
		 " DRBG for operating entropy pool: %s\n"
		 " Available entropy: %u\n"
		 " per-CPU scheduler event collection size: %u\n"
		 " Standards compliance: %s\n"
#ifdef CONFIG_CRYPTO_FIPS
		 " FIPS mode enabled: %i\n"
#endif /* CONFIG_CRYPTO_FIPS */
		 " High-resolution timer: %s\n",
		 esdm_drbg_cb->drbg_name(), esdm_sched_avail_entropy(0),
		 ESDM_DATA_NUM_VALUES,
		 esdm_sp80090b_compliant(esdm_int_es_sched) ? "SP800-90B" : "",
#ifdef CONFIG_CRYPTO_FIPS
		 fips_enabled,
#endif /* CONFIG_CRYPTO_FIPS */
		 esdm_highres_timer() ? "true" : "false");
}

static void esdm_sched_set_entropy_rate(u32 rate)
{
	esdm_sched_entropy_bits = max_t(u32, ESDM_SCHED_ENTROPY_BITS, rate);
}

struct esdm_es_cb esdm_es_sched = {
	.name = "Scheduler",
	.get_ent = esdm_sched_pool_extract,
	.curr_entropy = esdm_sched_avail_entropy,
	.max_entropy = esdm_sched_avail_pool_size,
	.state = esdm_sched_es_state,
	.reset = esdm_sched_reset,
	.set_entropy_rate = esdm_sched_set_entropy_rate,
};

/************************** Registration with Kernel **************************/

int __init esdm_es_sched_module_init(void)
{
	int ret;
	int cpu;

	esdm_sched_set_ready(false);
	if (!esdm_highres_timer()) {
		pr_warn("Not registering sched. hook (missing highres timer)!\n");
		return -EINVAL;
	}

	for_each_possible_cpu(cpu)
	{
		spinlock_t *sched_array_lock =
			per_cpu_ptr(&esdm_sched_array_lock, cpu);
		u64 **sched_array_cpu = per_cpu_ptr(&esdm_sched_array, cpu);
		u64 **sched_seed_buf_cpu = per_cpu_ptr(&esdm_sched_seed_buf, cpu);

		spin_lock_init(sched_array_lock);
		*sched_array_cpu =
			kmalloc(ESDM_DATA_NUM_VALUES * sizeof(u64), GFP_KERNEL);
		if (!(*sched_array_cpu))
			goto free_mem;
		*sched_seed_buf_cpu =
			kmalloc(ESDM_DATA_NUM_VALUES * sizeof(u64), GFP_KERNEL);
		if (!(*sched_seed_buf_cpu))
			goto free_mem;
	}

	/* switch to XDRBG, if upstream in the kernel */
	esdm_sched_drbg_state = esdm_drbg_cb->drbg_alloc(
		(u8 *)esdm_sched_drbg_domain_separation,
		sizeof(esdm_sched_drbg_domain_separation) - 1);
	if (!esdm_sched_drbg_state) {
		pr_warn("could not alloc DRBG for post-processing\n");
		goto free_mem;
	}

	/* register scheduler hook */
	ret = esdm_sched_register(esdm_sched_randomness);
	if (ret) {
		pr_warn("Unable to register ESDM scheduler ES\n");
		esdm_drbg_cb->drbg_dealloc(esdm_sched_drbg_state);
		esdm_sched_drbg_state = NULL;
		goto free_mem;
	}

	esdm_sched_set_ready(true);
	pr_info("ESDM Scheduler ES registered, DRBG: %s\n",
		esdm_drbg_cb->drbg_name());

	return 0;

free_mem:
	esdm_sched_set_ready(false);
	for_each_possible_cpu(cpu)
	{
		u64 **sched_array_cpu = per_cpu_ptr(&esdm_sched_array, cpu);
		u64 **sched_seed_buf_cpu = per_cpu_ptr(&esdm_sched_seed_buf, cpu);
		kfree_sensitive(*sched_array_cpu);
		*sched_array_cpu = NULL;
		kfree_sensitive(*sched_seed_buf_cpu);
		*sched_seed_buf_cpu = NULL;
	}
	return -ENOMEM;
}

void esdm_es_sched_module_exit(void)
{
	int cpu;

	pr_warn("Unloading the ESDM Scheduler ES works only on a best effort basis for "
		"development purposes!\n");

	/* we cannot really guarantee, that this is enough on SMP systems without
	 * adding global locks, which are hindering performance 99% of the time.
	 * -> ONLY UNLOAD FOR DEBUGGING and DEVELOPMENT PURPOSES <- */
	esdm_sched_set_ready(false);
	preempt_disable();
	esdm_sched_unregister(esdm_sched_randomness);
	preempt_enable();
	wait_event(esdm_sched_active_wait, esdm_sched_ops_drained());

	if (esdm_sched_drbg_state) {
		esdm_drbg_cb->drbg_dealloc(esdm_sched_drbg_state);
		esdm_sched_drbg_state = NULL;
	} else {
		pr_warn("ESDM Scheduler ES DRBG state was never registered!\n");
	}

	__esdm_sched_reset();

	for_each_possible_cpu(cpu)
	{
		u64 **sched_array_cpu = per_cpu_ptr(&esdm_sched_array, cpu);
		u64 **sched_seed_buf_cpu = per_cpu_ptr(&esdm_sched_seed_buf, cpu);
		kfree_sensitive(*sched_array_cpu);
		*sched_array_cpu = NULL;
		kfree_sensitive(*sched_seed_buf_cpu);
		*sched_seed_buf_cpu = NULL;
	}

	pr_info("ESDM Scheduler ES unregistered\n");
}
