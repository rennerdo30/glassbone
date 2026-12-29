// SPDX-License-Identifier: GPL-2.0-only
/*
 * Log files of event tracing sessions, .etl (see nt_etw_collect.h).
 *
 * The file is a row of buffers of the same size. The first one has a single event, TRACE_LOGFILE_HEADER of <evntrace.h> behind a
 * SYSTEM_TRACE_HEADER. How many buffers there are and when the session ended is filled in when the file is closed.
 */
#include <linux/cpumask.h>
#include <linux/falloc.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/nls.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/timex.h>

#include "driver_host.h"
#include "nt_etw_collect.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"
#include "nt_time_zone.h"

#define MOST_NAME          1024U
#define LOG_VERSION        0x0501000AU /* Windows 10.0, layout 1.5 */
#define COUNTER_FREQUENCY  10000000LL
#define CLOCK_TICK         156250U     /* 100 ns */
#define FILE_READ_WRITE    (0x00120089U | 0x00120116U)
#define SHARE_READ         1U
#define FILE_NORMAL        0x80U
#define OPEN_OR_CREATE     3U
#define REPLACE_OR_CREATE  5U
#define WAITS_NO_FOLDER    0x60U       /* FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE */
#define STATUS_LOG_FILE_FULL ((NTSTATUS)0xC0000188L)
#define STATUS_DISK_FULL     ((NTSTATUS)0xC000007FL)

/* SYSTEM_TRACE_HEADER */
struct system_header {
	u32 marker;
	u16 bytes;
	u16 hook;
	u32 thread, process;
	s64 time;
	u32 kernel_time, user_time;
};
#define SYSTEM_MARKER 0xC0020002U

/* TRACE_LOGFILE_HEADER as it is in a file of 64-bit Windows; the names follow */
struct log_header {
	u32 buffer_bytes;
	u32 version;
	u32 build;
	u32 processors;
	s64 end_time;
	u32 tick;
	u32 most_bytes;
	u32 mode;
	u32 buffers;
	u32 first_buffers;
	u32 pointer_bytes;
	u32 events_lost;
	u32 megahertz;
	u64 session_name, file_name;
	u8  zone[GB_TZ_BASIC_SIZE];
	u32 pad;
	s64 boot_time;
	s64 frequency;
	s64 start_time;
	u32 clock;
	u32 buffers_lost;
};
static_assert(sizeof(struct log_header) == 0x118);
#define HEADER_AT (sizeof(struct gb_etw_buffer_header) + sizeof(struct system_header))

struct gb_etw_log {
	struct gb_etw_rules rules; /* without the names */
	HANDLE handle;
	struct file *file;
	u8 *first;                 /* the header's buffer */
	loff_t at, most;           /* 0: no limit */
	u32 buffers;
	u32 part;                  /* of a session with many files */
	WCHAR *session;
	WCHAR *pattern;            /* the file's name, for the next one */
	u16 pattern_chars;
};

static u16 text_length(const WCHAR *text)
{
	u16 n = 0;

	while (text[n])
		n++;
	return n;
}

/* The name for the object manager; a number for %d. */
static NTSTATUS full_name(const struct gb_etw_log *log, UNICODE_STRING *name)
{
	static const char system_root[] = "%SystemRoot%";
	char *given = kzalloc(MOST_NAME, GFP_KERNEL), *whole = kmalloc(MOST_NAME, GFP_KERNEL), *number, *rest;
	NTSTATUS st = STATUS_OBJECT_NAME_INVALID;
	int n = 0;

	name->Buffer = kmalloc_array(MOST_NAME, sizeof(WCHAR), GFP_KERNEL);
	if (!given || !whole || !name->Buffer) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (utf16s_to_utf8s((const wchar_t *)log->pattern, log->pattern_chars, UTF16_LITTLE_ENDIAN, given, MOST_NAME - 1) <= 0)
		goto out;
	rest = given;
	if (!strncasecmp(given, system_root, strlen(system_root))) {
		n = snprintf(whole, MOST_NAME, "\\SystemRoot");
		rest += strlen(system_root);
	} else if (given[0] != '\\') {
		n = snprintf(whole, MOST_NAME, "\\??\\");
	} else if (!strncmp(given, "\\\\", 2)) {
		n = snprintf(whole, MOST_NAME, "\\??\\UNC");
		rest++;
	}
	number = log->rules.mode & ETW_MODE_NEW_FILES ? strstr(rest, "%d") : NULL;
	if (number)
		n += snprintf(whole + n, MOST_NAME - n, "%.*s%u%s", (int)(number - rest), rest, log->part, number + 2);
	else
		n += snprintf(whole + n, MOST_NAME - n, "%s", rest);
	if (n >= (int)MOST_NAME)
		goto out;
	n = utf8s_to_utf16s(whole, n, UTF16_LITTLE_ENDIAN, (wchar_t *)name->Buffer, MOST_NAME);
	if (n <= 0)
		goto out;
	name->Length = (u16)(n * sizeof(WCHAR));
	name->MaximumLength = name->Length + sizeof(WCHAR);
	st = STATUS_SUCCESS;
out:
	kfree(given);
	kfree(whole);
	if (!NT_SUCCESS(st))
		kfree(name->Buffer);
	return st;
}

static NTSTATUS put(struct gb_etw_log *log, const u8 *data, loff_t at)
{
	const ssize_t done = kernel_write(log->file, data, log->rules.buffer_bytes, &at);

	return done == (ssize_t)log->rules.buffer_bytes ? STATUS_SUCCESS : done == -ENOSPC ? STATUS_DISK_FULL : STATUS_UNSUCCESSFUL;
}

static struct log_header *header_of(const struct gb_etw_log *log)
{
	return (struct log_header *)(log->first + HEADER_AT);
}

static void make_header(struct gb_etw_log *log)
{
	const u32 name_bytes = (text_length(log->session) + 1U) * sizeof(WCHAR), file_bytes = (log->pattern_chars + 1U) * sizeof(WCHAR);
	const u32 bytes = sizeof(struct system_header) + sizeof(struct log_header) + name_bytes + file_bytes;
	const u32 used = sizeof(struct gb_etw_buffer_header) + ALIGN(bytes, 8U);
	const s64 now = gb_etw_clock(ETW_CLOCK_SYSTEM_TIME);
	struct gb_etw_buffer_header *b = (struct gb_etw_buffer_header *)log->first;
	struct system_header *s = (struct system_header *)(b + 1);
	struct log_header *h = header_of(log);
	struct gb_time_zone zone;

	memset(log->first, 0xff, log->rules.buffer_bytes);
	memset(log->first, 0, used);
	*b = (struct gb_etw_buffer_header){
		.bytes = log->rules.buffer_bytes, .saved = used, .used = used, .flags = ETW_BUFFER_FLUSH_MARK, .kind = ETW_BUFFER_LOG_HEADER,
		.session = log->rules.number,
	};
	*s = (struct system_header){
		.marker = SYSTEM_MARKER, .bytes = (u16)bytes, .time = gb_etw_clock(log->rules.clock),
		.thread = (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current)), .process = (u32)(uintptr_t)gb_ps_encode_cid(task_tgid_vnr(current)),
	};
	gb_time_zone_read(&zone);
	*h = (struct log_header){
		.buffer_bytes = log->rules.buffer_bytes, .version = LOG_VERSION, .build = READ_ONCE(gb_nt_build_number) & 0xffffU,
		.processors = num_online_cpus(), .tick = CLOCK_TICK, .most_bytes = log->rules.most_in_file, .mode = log->rules.mode,
		.buffers = 1, .first_buffers = 1, .pointer_bytes = sizeof(u64), .megahertz = tsc_khz / 1000U,
		.boot_time = now - (s64)(ktime_get_boottime_ns() / 100ULL), .frequency = COUNTER_FREQUENCY, .start_time = now,
		.clock = log->rules.clock,
	};
	memcpy(h->zone, &zone, sizeof(h->zone));
	memcpy(h + 1, log->session, name_bytes);
	memcpy((u8 *)(h + 1) + name_bytes, log->pattern, file_bytes);
}

/* Goes on behind what another session wrote, if its buffers are as large. */
static bool go_on(struct gb_etw_log *log)
{
	const loff_t size = i_size_read(file_inode(log->file));
	loff_t at = 0;

	if (size < log->rules.buffer_bytes || kernel_read(log->file, log->first, log->rules.buffer_bytes, &at) != log->rules.buffer_bytes ||
	    header_of(log)->buffer_bytes != log->rules.buffer_bytes)
		return false;
	log->at = rounddown(size, (loff_t)log->rules.buffer_bytes);
	log->buffers = (u32)(log->at / log->rules.buffer_bytes);
	return true;
}

static NTSTATUS open_file(struct gb_etw_log *log)
{
	UNICODE_STRING name = { };
	OBJECT_ATTRIBUTES oa = { .Length = sizeof(oa), .ObjectName = &name, .Attributes = GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE };
	const bool append = log->rules.mode & ETW_MODE_APPEND;
	IO_STATUS_BLOCK iosb;
	NTSTATUS st = full_name(log, &name);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_create_kernel(&log->handle, FILE_READ_WRITE, &oa, &iosb, FILE_NORMAL, SHARE_READ,
				   append ? OPEN_OR_CREATE : REPLACE_OR_CREATE, WAITS_NO_FOLDER);
	kfree(name.Buffer);
	if (!NT_SUCCESS(st))
		return st;
	log->file = gb_file_ref_filp(log->handle, NULL);
	if (!log->file) {
		gb_ob_close_handle(log->handle);
		log->handle = NULL;
		return STATUS_OBJECT_TYPE_MISMATCH;
	}
	if (append && go_on(log))
		return STATUS_SUCCESS;
	make_header(log);
	log->at = log->rules.buffer_bytes;
	log->buffers = 1;
	if ((log->rules.mode & ETW_MODE_ALL_AT_ONCE) && log->most)
		(void)vfs_fallocate(log->file, FALLOC_FL_KEEP_SIZE, 0, log->most);
	return put(log, log->first, 0);
}

static void close_file(struct gb_etw_log *log, const struct gb_etw_numbers *numbers)
{
	struct log_header *h = header_of(log);

	if (!log->file)
		return;
	h->end_time = gb_etw_clock(ETW_CLOCK_SYSTEM_TIME);
	h->buffers = log->buffers;
	if (numbers) {
		h->events_lost = numbers->events_lost;
		h->buffers_lost = numbers->file_lost;
	}
	(void)put(log, log->first, 0);
	fput(log->file);
	log->file = NULL;
	gb_ob_close_handle(log->handle);
	log->handle = NULL;
}

static void free_log(struct gb_etw_log *log)
{
	kvfree(log->first);
	kfree(log->session);
	kfree(log->pattern);
	kfree(log);
}

NTSTATUS gb_etw_log_open(const struct gb_etw_rules *rules, const WCHAR *session, const WCHAR *file, u16 chars, struct gb_etw_log **out)
{
	struct gb_etw_log *log = kzalloc(sizeof(*log), GFP_KERNEL);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	*out = NULL;
	if (!log)
		return st;
	log->rules = *rules;
	log->part = 1;
	log->most = (loff_t)rules->most_in_file * (rules->mode & ETW_MODE_KBYTES ? SZ_1K : SZ_1M);
	log->first = kvmalloc(rules->buffer_bytes, GFP_KERNEL);
	log->session = kmemdup(session, (text_length(session) + 1U) * sizeof(WCHAR), GFP_KERNEL);
	log->pattern = kcalloc(chars + 1U, sizeof(WCHAR), GFP_KERNEL);
	log->pattern_chars = chars;
	if (log->first && log->session && log->pattern) {
		memcpy(log->pattern, file, chars * sizeof(WCHAR));
		/* Both names have to fit into the first buffer. */
		if (HEADER_AT + sizeof(struct log_header) + (text_length(session) + chars + 2U) * sizeof(WCHAR) + 8U > rules->buffer_bytes)
			st = STATUS_NAME_TOO_LONG;
		else
			st = open_file(log);
	}
	if (!NT_SUCCESS(st)) {
		if (log->file)
			close_file(log, NULL);
		free_log(log);
		return st;
	}
	*out = log;
	return STATUS_SUCCESS;
}

NTSTATUS gb_etw_log_next(struct gb_etw_log *log)
{
	if (!(log->rules.mode & ETW_MODE_NEW_FILES))
		return STATUS_INVALID_PARAMETER;
	close_file(log, NULL);
	log->part++;
	return open_file(log);
}

NTSTATUS gb_etw_log_write(struct gb_etw_log *log, const struct gb_etw_buffer *b)
{
	const u32 size = log->rules.buffer_bytes;
	NTSTATUS st;

	if (log->most && log->at + size > log->most) {
		if (log->rules.mode & ETW_MODE_NEW_FILES) {
			st = gb_etw_log_next(log);
			if (!NT_SUCCESS(st))
				return st;
		} else if (log->rules.mode & ETW_MODE_CIRCULAR) {
			log->at = size;
		} else {
			return STATUS_LOG_FILE_FULL;
		}
	}
	if (!log->file)
		return STATUS_LOG_FILE_FULL;
	st = put(log, b->data, log->at);
	if (NT_SUCCESS(st)) {
		log->at += size;
		log->buffers++; /* in a circular file more than it has: that is where the oldest one is */
	}
	return st;
}

void gb_etw_log_close(struct gb_etw_log *log, const struct gb_etw_numbers *numbers)
{
	if (!log)
		return;
	close_file(log, numbers);
	free_log(log);
}
