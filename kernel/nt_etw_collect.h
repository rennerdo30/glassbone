/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What a session of event tracing collects (nt_etw_collect.c): its buffers, when they are handed out, and to whom. The readers that
 * get them at once are in nt_etw_reader.c, the log files in nt_etw_log.c. nt_etw.c has the list of the sessions and what they want.
 */
#ifndef _GLASSBONE_NT_ETW_COLLECT_H
#define _GLASSBONE_NT_ETW_COLLECT_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "nt_abi.h"

#define GB_ETW_MAX_SESSIONS 64U

/* The rights of readers and registrations */
#define GB_ETW_GENERIC_READ     0x0002000dU
#define GB_ETW_GENERIC_WRITE    0x00020062U
#define GB_ETW_GENERIC_EXECUTE  0x00021e90U
#define GB_ETW_GENERIC_ALL      0x00021effU

/* EVENT_TRACE_..._MODE */
#define ETW_MODE_SEQUENTIAL    0x00000001U
#define ETW_MODE_CIRCULAR      0x00000002U
#define ETW_MODE_APPEND        0x00000004U
#define ETW_MODE_NEW_FILES     0x00000008U
#define ETW_MODE_TIMER_IN_MS   0x00000010U
#define ETW_MODE_ALL_AT_ONCE   0x00000020U /* the file has its size from the start */
#define ETW_MODE_REAL_TIME     0x00000100U
#define ETW_MODE_OPEN_LATER    0x00000200U
#define ETW_MODE_IN_MEMORY     0x00000400U
#define ETW_MODE_KBYTES        0x00002000U
#define ETW_MODE_ONE_STREAM    0x10000000U /* EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING */
/* What is only about a log file */
#define ETW_MODES_OF_FILES     (ETW_MODE_SEQUENTIAL | ETW_MODE_CIRCULAR | ETW_MODE_APPEND | ETW_MODE_NEW_FILES | ETW_MODE_ALL_AT_ONCE | \
				ETW_MODE_OPEN_LATER | ETW_MODE_KBYTES)

/* WNODE_HEADER.ClientContext: the clock of the events */
#define ETW_CLOCK_COUNTER      1U
#define ETW_CLOCK_SYSTEM_TIME  2U
#define ETW_CLOCK_CYCLES       3U

/* Part of a session that its buffers need */
struct gb_etw_rules {
	u16 number;
	GUID guid;
	u32 clock;
	u32 buffer_bytes;
	u32 most_buffers;
	u32 mode;
	u32 flush_timer;    /* seconds, or milliseconds; 0: the default */
	u32 most_in_file;   /* megabytes, or kilobytes; 0: no limit */
	s64 start_time;     /* system time */
	s64 start_counter;  /* performance counter */
	const WCHAR *name;
	const WCHAR *file;
	u16 name_chars, file_chars;
};

/* How a session is doing */
struct gb_etw_numbers {
	u32 written;        /* buffers handed out */
	u32 events_lost;
	u32 file_lost;      /* buffers that did not get into the file */
	u32 readers_lost;   /* buffers that no reader took */
};

/* WMI_BUFFER_HEADER, what each buffer begins with */
struct gb_etw_buffer_header {
	u32 bytes;
	u32 saved;
	u32 current_at;
	s32 users;
	s64 time;
	s64 number;
	u64 next;           /* in the reader's list */
	u16 processor;
	u16 session;
	u32 state;
	u32 used;
	u16 flags;
	u16 kind;
	u8  rest[16];
};
static_assert(sizeof(struct gb_etw_buffer_header) == 0x48);
#define ETW_BUFFER_FLUSHED     3U
#define ETW_BUFFER_FLUSH_MARK  0x0001U
#define ETW_BUFFER_EVENTS_LOST 0x0002U
#define ETW_BUFFER_PROCESSOR   0x0020U /* the processor's number is one of 16 bits */
#define ETW_BUFFER_LOG_HEADER  4U

struct gb_etw_buffer {
	struct list_head node;
	refcount_t users;
	u32 used;
	u8  data[]; /* gb_etw_buffer_header and the events */
};
void gb_etw_buffer_put(struct gb_etw_buffer *b);

struct gb_etw_log;

struct gb_etw_collector {
	refcount_t users;
	struct gb_etw_rules rules; /* without the names */
	WCHAR *name;

	spinlock_t lock;           /* for these */
	struct gb_etw_buffer *now; /* where the next event goes */
	struct list_head full;
	u32 full_count;
	unsigned long due;         /* when @now is handed out at the latest */
	bool ended;
	u32 retry_ms;

	struct mutex io;           /* for these; taken before @lock */
	struct delayed_work work;
	struct list_head kept;     /* the last ones, in a session that only collects, or as long as nobody reads */
	u32 kept_count;
	struct list_head readers;
	struct gb_etw_log *log;
	bool log_failed;
	WCHAR *log_name;           /* of a file that is not open yet */
	u16 log_chars;
	s64 last_number;

	atomic_t written, events_lost, file_lost, readers_lost, told_lost;
};

int  gb_etw_collect_init(void);
void gb_etw_collect_exit(void);

/* A session begins. Tells when its log file cannot be made. */
NTSTATUS gb_etw_collect_start(const struct gb_etw_rules *rules);
/* It ends: everything goes to the readers and into the file. */
void gb_etw_collect_stop(u16 session, struct gb_etw_numbers *numbers);
void gb_etw_collect_change(u16 session, u32 mode, u32 flush_timer, u32 most_buffers);
/* The same, and the log file is complete now: what comes from here on is only for readers. */
void gb_etw_collect_leave_file(u16 session, u32 mode, u32 flush_timer, u32 most_buffers);
/* Hands out what there is. @file: also writes everything that the session kept into this file */
NTSTATUS gb_etw_collect_flush(u16 session, const WCHAR *file, u16 chars);
/* Goes on with another log file; @file NULL: with the next one of a session that has many */
NTSTATUS gb_etw_collect_next_file(u16 session, const WCHAR *file, u16 chars);
void gb_etw_collect_numbers(u16 session, struct gb_etw_numbers *numbers);
/* @event: EVENT_HEADER or another one with the time at the same place, @len a multiple of 8. It happened @ago (100 ns). */
void gb_etw_collect_event(u16 session, u8 *event, u32 len, s64 ago);
#define ETW_KEEPS_ITS_TIME S64_MIN /* as @ago: the record has no time at that place */

/* With a reference, or NULL */
struct gb_etw_collector *gb_etw_collector_get(u32 session);
void gb_etw_collector_put(struct gb_etw_collector *c);
/* The time by the clock of a session */
s64 gb_etw_clock(u32 clock);

/* nt_etw_reader.c, called with the collector's io lock: false when the reader still has buffers to take */
struct gb_etw_reader;
bool gb_etw_reader_give(struct gb_etw_reader *reader, struct gb_etw_buffer *b);
bool gb_etw_reader_go_on(struct gb_etw_reader *reader);
/* The session is over. */
void gb_etw_reader_end(struct gb_etw_reader *reader);
struct gb_etw_reader *gb_etw_reader_of(struct list_head *node);
int  gb_etw_reader_init(void);
NTSTATUS gb_etw_reader_connect(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret);
NTSTATUS gb_etw_reader_disconnect(u64 in, u32 in_len);

/* nt_etw_log.c */
NTSTATUS gb_etw_log_open(const struct gb_etw_rules *rules, const WCHAR *session, const WCHAR *file, u16 chars, struct gb_etw_log **out);
NTSTATUS gb_etw_log_write(struct gb_etw_log *log, const struct gb_etw_buffer *b);
/* Goes on in the next file of a session that has many */
NTSTATUS gb_etw_log_next(struct gb_etw_log *log);
void gb_etw_log_close(struct gb_etw_log *log, const struct gb_etw_numbers *numbers);

#endif /* _GLASSBONE_NT_ETW_COLLECT_H */
