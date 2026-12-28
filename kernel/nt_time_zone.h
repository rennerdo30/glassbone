/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_TIME_ZONE_H
#define _GLASSBONE_NT_TIME_ZONE_H

#include <linux/build_bug.h>
#include <linux/types.h>

#include "nt_abi.h"
#include "nt_exports.h"

#define GB_TZ_NAME_CHARS 32
#define GB_TZ_KEY_CHARS  128

/* TIME_FIELDS. Without a year: the @day-th @weekday of the month, 5 means the last one. */
struct gb_time_fields {
	s16 year, month, day, hour, minute, second, milliseconds, weekday;
};

/* RTL_DYNAMIC_TIME_ZONE_INFORMATION. RTL_TIME_ZONE_INFORMATION is its first part. */
struct gb_time_zone {
	s32   bias;                              /* 0x000 minutes, UTC = local + bias */
	WCHAR standard_name[GB_TZ_NAME_CHARS];   /* 0x004 */
	struct gb_time_fields standard_start;    /* 0x044 */
	s32   standard_bias;                     /* 0x054 */
	WCHAR daylight_name[GB_TZ_NAME_CHARS];   /* 0x058 */
	struct gb_time_fields daylight_start;    /* 0x098 */
	s32   daylight_bias;                     /* 0x0a8 */
	WCHAR key_name[GB_TZ_KEY_CHARS];         /* 0x0ac */
	u8    dynamic_daylight_disabled;         /* 0x1ac */
	u8    reserved[3];
};
#define GB_TZ_BASIC_SIZE offsetof(struct gb_time_zone, key_name)
static_assert(GB_TZ_BASIC_SIZE == 0xac);
static_assert(sizeof(struct gb_time_zone) == 0x1b0);

/* The zone Windows is set to. A system without one runs on UTC. */
void gb_time_zone_read(struct gb_time_zone *out);
/* SetTimeZoneInformation: @size says which of the two structures it is */
NTSTATUS gb_time_zone_write(const struct gb_time_zone *zone, u32 size);
/* What is valid now, also in the page that all programs read: 100 ns that UTC is ahead, and which half of the year it is */
s64  gb_time_zone_now(u32 *id);
/* The registry is there, or has another zone. */
void gb_time_zone_changed(void);
void gb_time_zone_exit(void);

extern const struct gb_export_table gb_time_zone_export_table;

#endif /* _GLASSBONE_NT_TIME_ZONE_H */
