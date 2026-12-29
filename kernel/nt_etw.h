/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Event Tracing for Windows, the kernel side of NtTraceControl that every
 * process uses (docs/KERNEL.md): provider registration, the notification
 * event, activity ids, the security provider.
 */
#ifndef _GLASSBONE_NT_ETW_H
#define _GLASSBONE_NT_ETW_H

#include "nt_abi.h"

int  gb_etw_init(void);
void gb_etw_boot(void);
void gb_etw_exit(void);

/* NtQuerySystemInformation(SystemPerformanceTraceInformation), with its arguments */
NTSTATUS gb_etw_query_information(const u64 *a);

/* What all sessions together want from a provider; or what one of them wants */
struct gb_etw_wish {
	u16 logger_id;
	u8  level;
	u32 property;
	u64 match_any;
	u64 match_all;
};

#define GB_ETW_PROPERTY_IGNORE_KEYWORD_0 0x10U /* EVENT_ENABLE_PROPERTY_IGNORE_KEYWORD_0 */

/* Whether an event of @level and @keyword is one that a session asked for */
static inline bool gb_etw_wanted(u8 have_level, u32 property, u64 any, u64 all, u8 level, u64 keyword)
{
	if (level && have_level && level > have_level)
		return false;
	if (!keyword)
		return !(property & GB_ETW_PROPERTY_IGNORE_KEYWORD_0);
	return (!any || (keyword & any)) && (keyword & all) == all;
}

/* A session that wants an event, and what it wants to know in addition (EVENT_ENABLE_PROPERTY_...) */
struct gb_etw_target {
	u16 session;
	u32 property;
};
u32 gb_etw_targets(const u8 *guid, u8 level, u64 keyword, u16 own, struct gb_etw_target *targets, u32 room);
/* Windows ends: the sessions end, too, and close their files. */
void gb_etw_windows_ends(void);

/* False: no session wants anything from the provider @guid. */
bool gb_etw_total_wish(const u8 *guid, struct gb_etw_wish *w);
/* How many sessions want such an event, at most @room; at any IRQL */
u32  gb_etw_sessions_that_want(const u8 *guid, u8 level, u64 keyword, u16 *sessions, u32 room);
/* @event: EVENT_HEADER and the data, @len a multiple of 8. It was written @ago (100 ns). */
void gb_etw_deliver(const u16 *sessions, u32 count, u8 *event, u32 len, s64 ago);

#endif /* _GLASSBONE_NT_ETW_H */
