// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * ESDM Slow Entropy Source: Interrupt data collection
 *
 * Copyright (C) 2022 - 2026, Stephan Mueller <smueller@chronox.de>
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/gcd.h>
#include <linux/module.h>

#include "esdm_es_irq.h"
#include "esdm_es_sched.h"
#include "esdm_es_timer_common.h"
#include "esdm_health.h"

/* Is high-resolution timer present? */
static bool esdm_highres_timer_val = false;

/* Number of time stamps sampled to validate timer resolution */
#define ESDM_HIRES_SAMPLE_SIZE 1000
#define ESDM_HIRES_MIN_CHANGES (ESDM_HIRES_SAMPLE_SIZE / 10)

/* Number of time stamps analyzed to calculate a GCD */
#define ESDM_GCD_WINDOW_SIZE 100
static u64 esdm_gcd_history[ESDM_GCD_WINDOW_SIZE];
static atomic_t esdm_gcd_history_ptr = ATOMIC_INIT(-1);

/* The common divisor for all timestamps */
static u64 esdm_gcd_timer = 0;

bool esdm_gcd_tested(void)
{
	return (esdm_gcd_timer != 0);
}

u64 esdm_gcd_get(void)
{
	return esdm_gcd_timer;
}

/* Set the GCD for use in IRQ ES - if 0, the GCD calculation is restarted. */
void esdm_gcd_set(u64 running_gcd)
{
	esdm_gcd_timer = running_gcd;
	/* Ensure that update to global variable esdm_gcd_timer is visible */
	mb();
}

static void esdm_gcd_set_check(u64 running_gcd)
{
	if (!esdm_gcd_tested()) {
		esdm_gcd_set(running_gcd);
		pr_debug("Setting GCD to %llu\n", running_gcd);
	}
}

u64 esdm_gcd_analyze(u64 *history, size_t nelem)
{
	u64 running_gcd = 0;
	size_t i;

	/* Now perform the analysis on the accumulated time data. */
	for (i = 0; i < nelem; i++) {
		/*
		 * NOTE: this would be the place to add more analysis on the
		 * appropriateness of the timer like checking the presence
		 * of sufficient variations in the timer.
		 */

		/*
		 * This calculates the gcd of all the time values. that is
		 * gcd(time_1, time_2, ..., time_nelem)
		 *
		 * Some timers increment by a fixed (non-1) amount each step.
		 * This code checks for such increments, and allows the library
		 * to output the number of such changes have occurred.
		 */
		running_gcd = (u64)gcd(history[i], running_gcd);

		/* Zeroize data */
		history[i] = 0;
	}

	return running_gcd;
}

void esdm_gcd_add_value(u64 time)
{
	u64 ptr = (u64)atomic_inc_return_relaxed(&esdm_gcd_history_ptr);

	if (ptr < ESDM_GCD_WINDOW_SIZE) {
		esdm_gcd_history[ptr] = time;
	} else if (ptr == ESDM_GCD_WINDOW_SIZE) {
		u64 gcd = esdm_gcd_analyze(esdm_gcd_history,
					   ESDM_GCD_WINDOW_SIZE);

		if (!gcd)
			gcd = 1;

		/*
		 * Ensure that we have variations in the time stamp below the
		 * given value. This is just a safety measure to prevent the GCD
		 * becoming too large.
		 */
		if (gcd >= 1000) {
			pr_warn("calculated GCD is larger than expected: %llu\n",
				gcd);
			gcd = 1000;
		}

		/*  Adjust all deltas by the observed (small) common factor. */
		esdm_gcd_set_check(gcd);
		atomic_set(&esdm_gcd_history_ptr, 0);
	}
}

/* Return boolean whether ESDM identified presence of high-resolution timer */
bool esdm_highres_timer(void)
{
	return esdm_highres_timer_val;
}

static bool esdm_highres_timer_test(void)
{
	unsigned long flags;
	bool highres = false;
	u32 prev;
	unsigned int i;
	unsigned int changes = 0;

	/*
	 * A coarse timer may have non-zero low bits, yet still only advance at
	 * tick granularity. Require repeated changes of the low 32 bits while
	 * sampling in a tight loop before enabling timer-based entropy sources.
	 */
	local_irq_save(flags);
	prev = (u32)random_get_entropy();

	for (i = 0; i < ESDM_HIRES_SAMPLE_SIZE; i++) {
		u32 now = (u32)random_get_entropy();

		if (now == prev)
			continue;

		prev = now;
		if (++changes >= ESDM_HIRES_MIN_CHANGES) {
			highres = true;
			break;
		}
	}

	local_irq_restore(flags);
	return highres;
}

int __init esdm_init_time_source(void)
{
	if (esdm_highres_timer_test()) {
		/*
		 * As the highres timer is identified here, previous interrupts
		 * obtained during boot time are treated like a lowres-timer
		 * would have been present.
		 */
		esdm_highres_timer_val = true;
	} else {
		esdm_health_disable();
		esdm_highres_timer_val = false;
	}

#ifdef ESDM_ES_IRQ
	esdm_irq_es_init(esdm_highres_timer_val);
#endif /* ESDM_ES_IRQ */
#ifdef ESDM_ES_SCHED
	esdm_sched_es_init(esdm_highres_timer_val);
#endif /* ESDM_ES_SCHED */

	/* Ensure that changes to global variables are visible */
	mb();

	return 0;
}
