// SPDX-License-Identifier: GPL-2.0-only
/*
 * The time zone: how far local time is from UTC now. The registry has the zone with the rules for summer time. The kernel works
 * out which half of the year it is and writes the difference to the page that all programs read (KUSER_SHARED_DATA). GetLocalTime
 * and the clock of the taskbar take it from there.
 */
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/rtc.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_cm.h"
#include "nt_ob.h"
#include "nt_time_zone.h"

#define TZ_KEY              "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation"
#define SECONDS_PER_MINUTE  60
#define SECONDS_PER_DAY     86400
#define DAYS_PER_WEEK       7
#define TICKS_PER_MINUTE    (60LL * 10000000)
#define EPOCH_WEEKDAY       4 /* 1 January 1970 was a Thursday. */
#define LAST_WEEK_OF_MONTH  5
/* Somebody may set the clock, so nobody sleeps until summer. */
#define LONGEST_SLEEP       3600

enum { ZONE_WITHOUT_SUMMER, ZONE_STANDARD, ZONE_DAYLIGHT }; /* TIME_ZONE_ID_* */

void gb_time_zone_read(struct gb_time_zone *out)
{
	u32 disabled = 0;

	memset(out, 0, sizeof(*out));
	gb_cm_read(TZ_KEY, "Bias", &out->bias, sizeof(out->bias));
	gb_cm_read(TZ_KEY, "StandardName", out->standard_name, sizeof(out->standard_name));
	gb_cm_read(TZ_KEY, "StandardStart", &out->standard_start, sizeof(out->standard_start));
	gb_cm_read(TZ_KEY, "StandardBias", &out->standard_bias, sizeof(out->standard_bias));
	gb_cm_read(TZ_KEY, "DaylightName", out->daylight_name, sizeof(out->daylight_name));
	gb_cm_read(TZ_KEY, "DaylightStart", &out->daylight_start, sizeof(out->daylight_start));
	gb_cm_read(TZ_KEY, "DaylightBias", &out->daylight_bias, sizeof(out->daylight_bias));
	gb_cm_read(TZ_KEY, "TimeZoneKeyName", out->key_name, sizeof(out->key_name));
	gb_cm_read(TZ_KEY, "DynamicDaylightTimeDisabled", &disabled, sizeof(disabled));
	out->dynamic_daylight_disabled = disabled != 0;
	/* Truncated names stay terminated */
	out->standard_name[GB_TZ_NAME_CHARS - 1] = 0;
	out->daylight_name[GB_TZ_NAME_CHARS - 1] = 0;
	out->key_name[GB_TZ_KEY_CHARS - 1] = 0;
}

static u32 text_bytes(const WCHAR *text, u32 room)
{
	u32 n = 0;

	while (n < room - 1 && text[n])
		n++;
	return (n + 1) * sizeof(WCHAR);
}

NTSTATUS gb_time_zone_write(const struct gb_time_zone *zone, u32 size)
{
	struct gb_time_zone *own = kmalloc(sizeof(*own), GFP_KERNEL);
	NTSTATUS st = STATUS_SUCCESS;
	u32 disabled;

	if (!own)
		return STATUS_INSUFFICIENT_RESOURCES;
	*own = *zone;
	own->standard_name[GB_TZ_NAME_CHARS - 1] = 0;
	own->daylight_name[GB_TZ_NAME_CHARS - 1] = 0;
	own->key_name[GB_TZ_KEY_CHARS - 1] = 0;
#define PUT(name, type, data, bytes) (st = st ? st : gb_cm_write(TZ_KEY, name, type, data, bytes))
	PUT("Bias", GB_REG_DWORD, &own->bias, sizeof(own->bias));
	PUT("StandardName", GB_REG_SZ, own->standard_name, text_bytes(own->standard_name, GB_TZ_NAME_CHARS));
	PUT("StandardStart", GB_REG_BINARY, &own->standard_start, sizeof(own->standard_start));
	PUT("StandardBias", GB_REG_DWORD, &own->standard_bias, sizeof(own->standard_bias));
	PUT("DaylightName", GB_REG_SZ, own->daylight_name, text_bytes(own->daylight_name, GB_TZ_NAME_CHARS));
	PUT("DaylightStart", GB_REG_BINARY, &own->daylight_start, sizeof(own->daylight_start));
	PUT("DaylightBias", GB_REG_DWORD, &own->daylight_bias, sizeof(own->daylight_bias));
	if (size == sizeof(*own)) {
		disabled = own->dynamic_daylight_disabled != 0;
		PUT("TimeZoneKeyName", GB_REG_SZ, own->key_name, text_bytes(own->key_name, GB_TZ_KEY_CHARS));
		PUT("DynamicDaylightTimeDisabled", GB_REG_DWORD, &disabled, sizeof(disabled));
	}
#undef PUT
	kfree(own);
	gb_time_zone_changed();
	return st;
}

/* ---- Summer and winter ---- */

/* When @rule happens in @year, in seconds of the local time that is valid until then */
static time64_t rule_in(const struct gb_time_fields *rule, int year)
{
	time64_t first;
	int day, weekday;

	if (rule->year)
		return mktime64((unsigned int)rule->year, (unsigned int)rule->month, (unsigned int)rule->day, (unsigned int)rule->hour,
				(unsigned int)rule->minute, (unsigned int)rule->second);
	first = mktime64((unsigned int)year, (unsigned int)rule->month, 1, (unsigned int)rule->hour, (unsigned int)rule->minute,
			 (unsigned int)rule->second);
	weekday = (int)((div_s64(first, SECONDS_PER_DAY) + EPOCH_WEEKDAY) % DAYS_PER_WEEK);
	day = (rule->weekday - weekday + DAYS_PER_WEEK) % DAYS_PER_WEEK + (rule->day - 1) * DAYS_PER_WEEK;
	while (day >= rtc_month_days(rule->month - 1, year))
		day -= DAYS_PER_WEEK;
	return first + day * SECONDS_PER_DAY;
}

static bool rule_is_good(const struct gb_time_fields *rule)
{
	return rule->month >= 1 && rule->month <= 12 && rule->day >= 1 && rule->day <= (rule->year ? 31 : LAST_WEEK_OF_MONTH) &&
	       rule->hour >= 0 && rule->hour < 24 && rule->minute >= 0 && rule->minute < 60 && rule->second >= 0 &&
	       rule->second < 60 && rule->weekday >= 0 && rule->weekday < DAYS_PER_WEEK;
}

/* TIME_ZONE_ID_* at @now, and the next time that this changes */
static u32 half_of_year(const struct gb_time_zone *zone, time64_t now, time64_t *next)
{
	struct rtc_time tm;
	int year;
	u32 id = ZONE_STANDARD;
	time64_t last = S64_MIN;

	*next = S64_MAX;
	if (zone->dynamic_daylight_disabled || !rule_is_good(&zone->standard_start) || !rule_is_good(&zone->daylight_start))
		return ZONE_WITHOUT_SUMMER;
	rtc_time64_to_tm(now - (time64_t)zone->bias * SECONDS_PER_MINUTE, &tm);
	for (year = tm.tm_year + 1900 - 1; year <= tm.tm_year + 1900 + 1; year++) {
		/* Summer begins at a standard time and ends at a daylight time. */
		const time64_t starts[] = {
			rule_in(&zone->daylight_start, year) + (time64_t)(zone->bias + zone->standard_bias) * SECONDS_PER_MINUTE,
			rule_in(&zone->standard_start, year) + (time64_t)(zone->bias + zone->daylight_bias) * SECONDS_PER_MINUTE,
		};
		u32 i;

		for (i = 0; i < ARRAY_SIZE(starts); i++) {
			if (starts[i] > now) {
				*next = min(*next, starts[i]);
			} else if (starts[i] > last) {
				last = starts[i];
				id = i ? ZONE_STANDARD : ZONE_DAYLIGHT;
			}
		}
	}
	return id;
}

static DEFINE_MUTEX(lock);
static s64 bias_now;
static u32 id_now;
static bool leaving;

static void renew(struct work_struct *work);
static DECLARE_DELAYED_WORK(renew_work, renew);

static void renew(struct work_struct *work)
{
	struct gb_time_zone *zone = kmalloc(sizeof(*zone), GFP_KERNEL);
	const time64_t now = ktime_get_real_seconds();
	time64_t next = S64_MAX;
	s64 bias;
	u32 id;

	if (zone) {
		gb_time_zone_read(zone);
		id = half_of_year(zone, now, &next);
		bias = (zone->bias + (id == ZONE_DAYLIGHT ? zone->daylight_bias : zone->standard_bias)) * TICKS_PER_MINUTE;
		mutex_lock(&lock);
		if (bias != bias_now || id != id_now)
			pr_info("glassbone: local time is %lld minutes from UTC\n", div_s64(-bias, TICKS_PER_MINUTE));
		WRITE_ONCE(bias_now, bias);
		WRITE_ONCE(id_now, id);
		gb_kuser_set_time_zone(bias, id);
		mutex_unlock(&lock);
		kfree(zone);
	}
	if (!READ_ONCE(leaving))
		mod_delayed_work(system_unbound_wq, &renew_work, (unsigned long)clamp_t(time64_t, next - now, 1, LONGEST_SLEEP) * HZ);
}

void gb_time_zone_changed(void)
{
	mod_delayed_work(system_unbound_wq, &renew_work, 0);
	flush_delayed_work(&renew_work);
}

void gb_time_zone_exit(void)
{
	WRITE_ONCE(leaving, true);
	cancel_delayed_work_sync(&renew_work);
}

s64 gb_time_zone_now(u32 *id)
{
	if (id)
		*id = READ_ONCE(id_now);
	return READ_ONCE(bias_now);
}

/* ---- For drivers ---- */

static void NTAPI nt_ExSystemTimeToLocalTime(PLARGE_INTEGER system, PLARGE_INTEGER local)
{
	local->QuadPart = system->QuadPart - gb_time_zone_now(NULL);
}

static void NTAPI nt_ExLocalTimeToSystemTime(PLARGE_INTEGER local, PLARGE_INTEGER system)
{
	system->QuadPart = local->QuadPart + gb_time_zone_now(NULL);
}

static const struct nt_export_entry exports[] = {
	{ "ExSystemTimeToLocalTime", (void *)nt_ExSystemTimeToLocalTime },
	{ "ExLocalTimeToSystemTime", (void *)nt_ExLocalTimeToSystemTime },
};

const struct gb_export_table gb_time_zone_export_table = GB_EXPORT_TABLE(exports);
