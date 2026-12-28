// SPDX-License-Identifier: GPL-2.0-only
/*
 * Languages, regions and the time zone (kernel/nt_locale.c, kernel/nt_time_zone.c). The C library works out the same time zones from
 * its own rules, so the two have to agree. The time zone of the installation is put back at the end.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o locale_time locale_time.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define STATUS_SUCCESS              0
#define STATUS_INFO_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION     ((int32_t)0xC0000005)
#define STATUS_PRIVILEGE_NOT_HELD   ((int32_t)0xC0000061)
#define CLASS_TIME_OF_DAY           3
#define CLASS_TIME_ZONE             0x2c
#define CLASS_DYNAMIC_TIME_ZONE     0x66
#define TICKS_PER_SECOND            10000000LL
#define SHARED_BIAS                 0x20  /* in KUSER_SHARED_DATA */
#define SHARED_ZONE_ID              0x240
#define PAGE_BYTES                  4096
#define BAD_ADDRESS                 16
#define MAX_LOCALE                  0xfffffu

#define TIME_ZONE_PRIVILEGE         34
#define PRIVILEGE_ENABLED           2
#define TOKEN_ADJUST_AND_QUERY      0x28
#define THIS_PROCESS                (~0ULL)

#define PTR(x) ((uint64_t)(uintptr_t)(x))

struct fields {
	int16_t year, month, day, hour, minute, second, ms, weekday;
};

struct zone { /* RTL_DYNAMIC_TIME_ZONE_INFORMATION */
	int32_t bias;
	uint16_t standard_name[32];
	struct fields standard_start;
	int32_t standard_bias;
	uint16_t daylight_name[32];
	struct fields daylight_start;
	int32_t daylight_bias;
	uint16_t key_name[128];
	uint8_t no_dynamic_daylight, reserved[3];
};
_Static_assert(sizeof(struct zone) == 0x1b0, "RTL_DYNAMIC_TIME_ZONE_INFORMATION");
#define BASIC_ZONE_BYTES 0xac

struct time_of_day {
	int64_t boot, now, bias;
	uint32_t zone_id, reserved;
	uint64_t boot_bias, sleep_bias;
};

static int device, good, bad;
static const uint8_t *shared;

#define CHECK(cond, ...) do { \
	if (cond) { \
		good++; \
	} else { \
		bad++; \
		printf("FAIL line %d: ", __LINE__); \
		printf(__VA_ARGS__); \
		printf("\n"); \
	} \
} while (0)

static int32_t service(const char *name, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
	struct gb_service_lookup find = { 0 };
	struct gb_service_call call = { 0 };

	snprintf(find.name, sizeof(find.name), "%s", name);
	if (ioctl(device, GLASSBONE_IOC_SERVICE_LOOKUP, &find) < 0 || find.service < 0)
		return -1;
	call.service = (uint32_t)find.service;
	call.args[0] = a;
	call.args[1] = b;
	call.args[2] = c;
	call.args[3] = d;
	return ioctl(device, GLASSBONE_IOC_SERVICE_CALL, &call) < 0 ? -1 : call.nt_status;
}

static void allow_zones(int on)
{
	const struct { uint32_t count, luid, luid_high, attributes; } wanted = { 1, TIME_ZONE_PRIVILEGE, 0, on ? PRIVILEGE_ENABLED : 0 };
	struct gb_handle_op close_it = { .op = GB_HANDLE_OP_CLOSE };
	uint64_t token = 0;
	int32_t st = service("NtOpenProcessToken", THIS_PROCESS, TOKEN_ADJUST_AND_QUERY, PTR(&token), 0);

	if (!st)
		st = service("NtAdjustPrivilegesToken", token, 0, PTR(&wanted), sizeof(wanted));
	CHECK(st == STATUS_SUCCESS, "privilege for time zones: %08x", (uint32_t)st);
	close_it.handle = token;
	ioctl(device, GLASSBONE_IOC_HANDLE, &close_it);
}

static void languages(void)
{
	uint32_t system = 0, user = 0;
	uint16_t language = 0, installed = 0;

	CHECK(service("NtQueryDefaultLocale", 0, PTR(&system), 0, 0) == STATUS_SUCCESS && system && system <= MAX_LOCALE,
	      "region of the system: %x", system);
	CHECK(service("NtQueryDefaultLocale", 1, PTR(&user), 0, 0) == STATUS_SUCCESS && user && user <= MAX_LOCALE,
	      "region of the user: %x", user);
	CHECK(service("NtQueryDefaultUILanguage", PTR(&language), 0, 0, 0) == STATUS_SUCCESS && language, "language: %x", language);
	CHECK(service("NtQueryInstallUILanguage", PTR(&installed), 0, 0, 0) == STATUS_SUCCESS && installed, "installed: %x", installed);
	printf("regions %x and %x, languages %x and %x\n", system, user, language, installed);
	CHECK(service("NtQueryDefaultLocale", 0, BAD_ADDRESS, 0, 0) == STATUS_ACCESS_VIOLATION, "region at a bad address");
	CHECK(service("NtQueryDefaultUILanguage", BAD_ADDRESS, 0, 0, 0) == STATUS_ACCESS_VIOLATION, "language at a bad address");
	CHECK(service("NtQueryInstallUILanguage", BAD_ADDRESS, 0, 0, 0) == STATUS_ACCESS_VIOLATION, "installed language at a bad address");
}

/* What the shared page says, which is written High2, Low, High1 */
static int64_t shared_bias(void)
{
	int32_t high, high2;
	uint32_t low;

	do {
		high = *(const volatile int32_t *)(shared + SHARED_BIAS + 4);
		low = *(const volatile uint32_t *)(shared + SHARED_BIAS);
		high2 = *(const volatile int32_t *)(shared + SHARED_BIAS + 8);
	} while (high != high2);
	return (int64_t)((uint64_t)(uint32_t)high << 32 | low);
}

static void one_zone(const char *what, const char *posix, const struct zone *zone, uint32_t class, uint32_t bytes)
{
	struct time_of_day tod = { 0 };
	struct zone back = { 0 };
	uint32_t got = 0, id;
	time_t now = time(NULL);
	struct tm tm;
	int32_t st = service("NtSetSystemInformation", class, PTR(zone), bytes, 0);

	CHECK(st == STATUS_SUCCESS, "%s: set: %08x", what, (uint32_t)st);
	if (st)
		return;
	setenv("TZ", posix, 1);
	tzset();
	localtime_r(&now, &tm);
	id = zone->standard_start.month && !zone->no_dynamic_daylight ? tm.tm_isdst ? 2 : 1 : 0;
	st = service("NtQuerySystemInformation", CLASS_TIME_OF_DAY, PTR(&tod), sizeof(tod), PTR(&got));
	CHECK(st == STATUS_SUCCESS && tod.bias == -tm.tm_gmtoff * TICKS_PER_SECOND && tod.zone_id == id,
	      "%s: %lld s, part %u; the C library: %ld s, part %u", what, (long long)(-tod.bias / TICKS_PER_SECOND), tod.zone_id, tm.tm_gmtoff, id);
	CHECK(shared_bias() == tod.bias && *(const uint32_t *)(shared + SHARED_ZONE_ID) == tod.zone_id, "%s: the shared page has %lld", what,
	      (long long)shared_bias());
	st = service("NtQuerySystemInformation", class, PTR(&back), bytes, PTR(&got));
	CHECK(st == STATUS_SUCCESS && !memcmp(&back, zone, bytes), "%s: comes back differently (%08x)", what, (uint32_t)st);
}

static void zones(void)
{
	/* The last Sunday in March at 2:00 and in October at 3:00 */
	const struct zone berlin = { .bias = -60, .standard_name = { 'B' }, .standard_start = { 0, 10, 5, 3, 0, 0, 0, 0 },
				     .daylight_name = { 'S' }, .daylight_start = { 0, 3, 5, 2, 0, 0, 0, 0 }, .daylight_bias = -60,
				     .key_name = { 'B' } };
	/* The other half of the world: the last Sunday in September, the first in April */
	const struct zone auckland = { .bias = -720, .standard_name = { 'A' }, .standard_start = { 0, 4, 1, 3, 0, 0, 0, 0 },
				       .daylight_name = { 'D' }, .daylight_start = { 0, 9, 5, 2, 0, 0, 0, 0 }, .daylight_bias = -60,
				       .key_name = { 'A' } };
	/* The second Sunday in March, the first in November, both at 2:00; half an hour more than New York */
	const struct zone newfoundland = { .bias = 210, .standard_name = { 'N' }, .standard_start = { 0, 11, 1, 2, 0, 0, 0, 0 },
					   .daylight_name = { 'M' }, .daylight_start = { 0, 3, 2, 2, 0, 0, 0, 0 }, .daylight_bias = -60,
					   .key_name = { 'N' } };
	const struct zone tokyo = { .bias = -540, .standard_name = { 'T' }, .daylight_name = { 'T' }, .daylight_bias = -60, .key_name = { 'T' } };
	struct zone before = { 0 }, off = auckland;
	uint32_t got = 0;
	int32_t st = service("NtQuerySystemInformation", CLASS_DYNAMIC_TIME_ZONE, PTR(&before), sizeof(before), PTR(&got));

	CHECK(st == STATUS_SUCCESS, "zone of the installation: %08x", (uint32_t)st);
	if (st)
		return;
	off.no_dynamic_daylight = 1;
	allow_zones(0);
	CHECK(service("NtSetSystemInformation", CLASS_DYNAMIC_TIME_ZONE, PTR(&tokyo), sizeof(tokyo), 0) == STATUS_PRIVILEGE_NOT_HELD,
	      "a zone without the privilege");
	allow_zones(1);
	one_zone("Berlin", "CET-1CEST,M3.5.0/2,M10.5.0/3", &berlin, CLASS_DYNAMIC_TIME_ZONE, sizeof(berlin));
	one_zone("Auckland", "NZST-12NZDT,M9.5.0/2,M4.1.0/3", &auckland, CLASS_DYNAMIC_TIME_ZONE, sizeof(auckland));
	one_zone("Newfoundland", "NST3:30NDT,M3.2.0/2,M11.1.0/2", &newfoundland, CLASS_TIME_ZONE, BASIC_ZONE_BYTES);
	one_zone("Auckland without summer", "NZST-12", &off, CLASS_DYNAMIC_TIME_ZONE, sizeof(off));
	one_zone("Tokyo", "JST-9", &tokyo, CLASS_DYNAMIC_TIME_ZONE, sizeof(tokyo));
	CHECK(service("NtSetSystemInformation", CLASS_TIME_ZONE, PTR(&tokyo), BASIC_ZONE_BYTES - 1, 0) == STATUS_INFO_LENGTH_MISMATCH,
	      "one byte too few");
	CHECK(service("NtSetSystemInformation", CLASS_DYNAMIC_TIME_ZONE, BAD_ADDRESS, sizeof(tokyo), 0) == STATUS_ACCESS_VIOLATION,
	      "zone at a bad address");
	st = service("NtSetSystemInformation", CLASS_DYNAMIC_TIME_ZONE, PTR(&before), sizeof(before), 0);
	CHECK(st == STATUS_SUCCESS, "the zone of the installation stays away: %08x", (uint32_t)st);
}

/* ---- The tables that all programs share ---- */

static int table(uint32_t kind, uint32_t number, uint32_t *size)
{
	struct gb_system_data d = { .kind = kind, .number = number, .fd = -1 };

	if (ioctl(device, GLASSBONE_IOC_SYSTEM_DATA, &d))
		return -1;
	*size = d.size;
	return d.fd;
}

static void tables(void)
{
	static const struct {
		uint32_t kind, number, word, value; /* the 16-bit word at this place of the table */
		const char *name;
	} known[] = {
		{ GB_SYSTEM_DATA_CODE_PAGE, 1252, 1, 1252, "code page 1252" },
		{ GB_SYSTEM_DATA_CODE_PAGE, 932, 1, 932, "code page 932" },
		{ GB_SYSTEM_DATA_CASE, 0, 0, 1, "upper and lower case" },
		{ GB_SYSTEM_DATA_API_SET, 0, 0, 6, "API set" },
		{ GB_SYSTEM_DATA_NTDLL, 0, 0, 0x5A4D, "ntdll.dll" },
		{ GB_SYSTEM_DATA_NTDLL32, 0, 0, 0x5A4D, "ntdll.dll for 32 bit" },
	};
	uint32_t size = 0, again = 0;
	struct stat a, b;
	size_t i;
	int fd, second;

	for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
		const uint16_t *t = MAP_FAILED;

		fd = table(known[i].kind, known[i].number, &size);
		if (fd >= 0)
			t = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
		CHECK(t != MAP_FAILED && t[known[i].word] == known[i].value, "%s: %d", known[i].name, t != MAP_FAILED ? t[known[i].word] : -1);
		second = table(known[i].kind, known[i].number, &again);
		CHECK(!fstat(fd, &a) && !fstat(second, &b) && a.st_ino == b.st_ino && size == again && (uint64_t)a.st_size == size,
		      "%s: everybody gets the same one", known[i].name);
		CHECK(write(fd, "x", 1) < 0, "%s: nobody writes to it", known[i].name);
		if (t != MAP_FAILED)
			munmap((void *)(uintptr_t)t, size);
		close(fd);
		close(second);
	}
	fd = table(GB_SYSTEM_DATA_ANSI, 0, &size);
	second = table(GB_SYSTEM_DATA_CODE_PAGE, 1252, &again);
	CHECK(fd >= 0 && second >= 0 && size == again, "the code page of the installation");
	close(fd);
	close(second);
	fd = table(GB_SYSTEM_DATA_LOCALE, 0, &size);
	CHECK(fd >= 0 && size > 100000, "locales");
	CHECK(ftruncate(fd, 0) < 0 && mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) == MAP_FAILED, "read only");
	close(fd);
	CHECK(table(GB_SYSTEM_DATA_CODE_PAGE, 4711, &size) < 0, "no such code page");
	CHECK(table(99, 0, &size) < 0, "no such table");
}

int main(void)
{
	device = open("/dev/glassbone", O_RDWR | O_CLOEXEC);
	if (device < 0) {
		perror("/dev/glassbone");
		return 2;
	}
	shared = mmap((void *)(uintptr_t)GB_MMAP_KUSER_SHARED_DATA, PAGE_BYTES, PROT_READ, MAP_SHARED | MAP_FIXED_NOREPLACE, device,
		      (off_t)GB_MMAP_KUSER_SHARED_DATA);
	if (shared == MAP_FAILED) {
		perror("shared data");
		return 2;
	}
	languages();
	zones();
	tables();
	printf("locale_time: %d good, %d bad\n", good, bad);
	return bad ? 1 : 0;
}
