/* SPDX-License-Identifier: GPL-2.0-only */
/* What helper.sys and driver_services.c agree on */
#ifndef HELPER_H
#define HELPER_H

#include <stdint.h>

#define HELPER_TEST   0x00222000U /* the number of a test; returns helper_report */
/* Rounds at DISPATCH_LEVEL, for many threads at the same time; returns the mistakes so far (uint64_t). With 0 rounds, when all are done, those
 * of the counters that have no lock
 */
#define HELPER_LEVEL  0x00222004U
#define HELPER_INVERT 0x0022200BU /* METHOD_NEITHER, input: inverts the bytes there through an MDL */
#define HELPER_SHOW   0x00222010U /* shows pages of the kernel to the program; returns their address (uint64_t) */
#define HELPER_SEEN   0x00222014U /* returns the sum of the bytes in these pages (uint64_t) */
#define HELPER_HIDE   0x00222018U /* takes them away again */
#define HELPER_SLEEP  0x0022201CU /* waits for HELPER_WAKE; returns helper_counts as they were at the end of the wait */
#define HELPER_NUDGE  0x00222020U /* an APC of a helper_apc kind for the thread in HELPER_SLEEP, or after HELPER_REMEMBER */
#define HELPER_WAKE   0x00222024U
#define HELPER_QUEUE  0x00222028U /* helper_user_apc: a user APC for the calling thread */
#define HELPER_COUNTS 0x0022202CU /* returns helper_counts */
#define HELPER_REMEMBER 0x00222030U /* the calling thread is the one for HELPER_NUDGE */

enum helper_test {
	HELPER_TIMERS,
	HELPER_MANY_TIMERS,
	HELPER_EX_TIMERS,
	HELPER_DPCS,
	HELPER_AFFINITY,
	HELPER_APCS,
	HELPER_MDLS,
	HELPER_REQUESTS,
	HELPER_TESTS
};

enum helper_apc { HELPER_SPECIAL_APC, HELPER_NORMAL_APC };

#define HELPER_MOST_MISTAKES 12U
#define HELPER_PAGES         3U
#define HELPER_PAGE          4096U

struct helper_report {
	uint32_t passed, failed;
	struct {
		uint32_t line; /* of helper.c */
		uint32_t pad;
		uint64_t value;
	} mistake[HELPER_MOST_MISTAKES];
};

struct helper_user_apc {
	uint64_t routine, context, arg1, arg2; /* the driver's kernel routine adds 1 to the context, or takes the APC away when it is 0 */
};

struct helper_counts {
	uint32_t special, normal, user, rundown;
};

#endif
