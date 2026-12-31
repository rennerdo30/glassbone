// SPDX-License-Identifier: GPL-2.0-only
/*
 * Event Tracing for Windows: NtTraceControl as user-mode providers and Windows' tools use it (see nt_etw.h).
 *
 * This file has the sessions and what they want from whom. What they collect is in nt_etw_collect.c, events come in through
 * nt_etw_event.c.
 */
#include <linux/cpumask.h>
#include <linux/hashtable.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/pid.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "nt_etw.h"
#include "nt_etw_collect.h"
#include "nt_etw_notify.h"
#include "nt_etw_drivers.h"
#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_caller.h"
#include "nt_wmi.h"

/* ETWTRACECONTROLCODE */
#define GB_ETW_START_LOGGER            1
#define GB_ETW_STOP_LOGGER             2
#define GB_ETW_QUERY_LOGGER            3
#define GB_ETW_UPDATE_LOGGER           4
#define GB_ETW_FLUSH_LOGGER            5
#define GB_ETW_INCREMENT_LOGGER_FILE   6
#define GB_ETW_CONVERT_TO_REALTIME     7
#define GB_ETW_REALTIME_CONNECT        11
#define GB_ETW_ACTIVITY_ID_CREATE      12
#define GB_ETW_REALTIME_DISCONNECT     14
#define GB_ETW_REGISTER_GUIDS          15
#define GB_ETW_RECEIVE_NOTIFICATIONS   16
#define GB_ETW_SEND_DATA_BLOCK         17
#define GB_ETW_SEND_REPLY_DATA_BLOCK   18
#define GB_ETW_RECV_REPLY_DATA_BLOCK   19
#define GB_ETW_ENUM_TRACE_GUID_LIST    21
#define GB_ETW_QUERY_TRACE_GUID        22
#define GB_ETW_ENUMERATE_TRACE_GUIDS   23
#define GB_ETW_REGISTER_SECURITY_PROV  24
#define GB_ETW_REFERENCE_TIME          25
#define GB_ETW_TRACK_BINARY            26
#define GB_ETW_ADD_NOTIFICATION_EVENT  27
#define GB_ETW_SET_DISALLOW_LIST       28
#define GB_ETW_SET_PROVIDER_TRAITS     30
#define GB_ETW_USE_DESCRIPTOR_TYPE     31
#define GB_ETW_ENUM_TRACE_GROUP_LIST   32
#define GB_ETW_GET_TRACE_GROUP_INFO    33
#define GB_ETW_GET_DISALLOW_LIST       34
#define GB_ETW_SET_BINARY_TRACKING     41
#define GB_ETW_MAX_LOGGERS             42
#define GB_ETW_MAX_PMC_COUNTER         43
#define GB_ETW_QUERY_USED_PROC_COUNT   44
#define GB_ETW_GET_PMC_SESSIONS        46
#define GB_ETW_UNREGISTER_REG          47
#define GB_ETW_NARROW_CALL             0x80000000U /* wow64.dll says so; the structures are the same */

#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION   ((NTSTATUS)0xC0000035)
#endif
#ifndef STATUS_NO_SYSTEM_RESOURCES
#define STATUS_NO_SYSTEM_RESOURCES     ((NTSTATUS)0xC000009A)
#endif
/* No such provider or group, no such session. A program starts its session when it hears the second. */
#define STATUS_WMI_GUID_NOT_FOUND      ((NTSTATUS)0xC0000295)
#define STATUS_WMI_INSTANCE_NOT_FOUND  ((NTSTATUS)0xC0000296)

/*
 * WMI_LOGGER_INFORMATION, 0xb0 bytes on Windows 11 x64
 */
#define GB_ETW_LOGGER_INFO_SIZE        0xb0U
#define GB_ETW_WLI_BUFFER_SIZE         0x00U
#define GB_ETW_WLI_PROVIDER_ID         0x04U
#define GB_ETW_WLI_HISTORICAL_CTX      0x08U
#define GB_ETW_WLI_TIMESTAMP           0x10U
#define GB_ETW_WLI_GUID                0x18U
#define GB_ETW_WLI_CLIENT_CTX          0x28U
#define GB_ETW_WLI_FLAGS               0x2cU
#define GB_ETW_WLI_BUF_KB              0x30U
#define GB_ETW_WLI_MIN_BUFFERS         0x34U
#define GB_ETW_WLI_MAX_BUFFERS         0x38U
#define GB_ETW_WLI_MAX_FILE_SIZE       0x3cU
#define GB_ETW_WLI_LOG_FILE_MODE       0x40U
#define GB_ETW_WLI_FLUSH_TIMER         0x44U
#define GB_ETW_WLI_ENABLE_FLAGS        0x48U
#define GB_ETW_WLI_AGE_LIMIT           0x4cU
#define GB_ETW_WLI_NUM_BUFFERS         0x60U
#define GB_ETW_WLI_FREE_BUFFERS        0x64U
#define GB_ETW_WLI_EVENTS_LOST         0x68U
#define GB_ETW_WLI_BUFFERS_WRITTEN     0x6cU
#define GB_ETW_WLI_LOG_BUFS_LOST       0x70U
#define GB_ETW_WLI_RT_BUFS_LOST        0x74U
#define GB_ETW_WLI_LOGGER_TID          0x78U
#define GB_ETW_WLI_LOG_FILE_NAME       0x80U
#define GB_ETW_WLI_LOGGER_NAME         0x90U
#define GB_ETW_WLI_EXTENSION           0xa0U

#define GB_ETW_MAX_NAME_CHARS          255U
#define GB_ETW_NT_EPOCH_BIAS_100NS     116444736000000000ULL

/*
 * Input for the traits of a provider (0x18 bytes): registration handle @0, traits pointer @8, traits length (u16)
 * @0x10. The output is enable information (0x78 bytes) ntdll applies when
 * the length returned is not zero.
 */
#define GB_ETW_TRAITS_INPUT    0x18
#define GB_ETW_TRAITS_HANDLE   0x00
#define GB_ETW_TRAITS_POINTER  0x08
#define GB_ETW_TRAITS_LENGTH   0x10
/* Traits blob: u16 total size, provider name (NUL-terminated), then traits of
 * u16 size, u8 type, data */
#define GB_ETW_TRAITS_SIZE_LEN  2
#define GB_ETW_TRAIT_HEADER     3

/*
 * EtwRegisterGuidsCode buffer (input and output, ntdll passes 0xa0 bytes):
 * in: provider GUID @0, registration type @0x10, number @0x14, user context @0x20;
 * out: registration handle @0x18, enable information from @0x28.
 */
#define GB_ETW_REG_BUFFER     0xa0
#define GB_ETW_REG_GUID       0x00
#define GB_ETW_REG_TYPE       0x10
#define GB_ETW_REG_NUMBER     0x14 /* the program's own number, which its notifications bring */
#define GB_ETW_REG_HANDLE     0x18
#define GB_ETW_REG_CONTEXT    0x20
#define GB_ETW_REG_INPUT_MIN  (GB_ETW_REG_CONTEXT + sizeof(u64))
#define GB_ETW_REG_INFO_SIZE  0x2c /* behind the input: what sessions want, with its size */


/* The right to register a provider */
#define GB_TRACELOG_REGISTER_GUIDS  0x0800U

/* What the generic rights mean for sessions and providers */

POBJECT_TYPE gb_etw_registration_type;
DEFINE_SPINLOCK(gb_etw_regs_lock);
LIST_HEAD(gb_etw_regs);

#define GB_ETW_MAX_ENABLES             4096U
#define GB_ETW_ENABLES_BITS            9

struct gb_etw_enable_rec {
	struct hlist_node node;
	u8  guid[GB_ETW_GUID_SIZE];
	u32 source_pid;
	u16 logger_id;
	u8  level;
	u8  is_enabled;
	u32 enable_property;
	u64 match_any;
	u64 match_all;
	u32 len;
	u8  data[];
};

/* Layout of an enable notification (EnableTraceEx2 sends it, providers get it) */
#define GB_ETW_NOTIF_ENABLE_SIZE       120U
#define GB_ETW_PRIVATE_LOGGER_SIZE     128U
#define GB_ETW_NOTIF_TYPE              0x00U
#define GB_ETW_NOTIF_SIZE              0x04U
#define GB_ETW_NOTIF_SOURCE_PID        0x24U
#define GB_ETW_NOTIF_GUID              0x28U
#define GB_ETW_NOTIF_IS_ENABLED        0x48U
#define GB_ETW_NOTIF_LEVEL             0x4cU
#define GB_ETW_NOTIF_LOGGER            0x4eU
#define GB_ETW_NOTIF_PROPERTY          0x50U
#define GB_ETW_NOTIF_MATCH_ANY         0x58U
#define GB_ETW_NOTIF_MATCH_ALL         0x60U
#define GB_ETW_NOTIF_OLD_LOGGER        0x68U
#define GB_ETW_NOTIF_OLD_LEVEL         0x6aU
#define GB_ETW_NOTIF_OLD_FLAGS         0x6cU
#define GB_ETW_NOTIF_OLD_ENABLED       0x70U

#define GB_ETW_LEVEL_ALL               0xffU
#define GB_ETW_PROPERTY_KEYWORD_0      0x40U   /* EVENT_ENABLE_PROPERTY_ENABLE_KEYWORD_0 */

static DEFINE_SPINLOCK(gb_etw_enables_lock);
static DEFINE_HASHTABLE(gb_etw_enables, GB_ETW_ENABLES_BITS);
static u32 gb_etw_enables_count;

static u32 gb_etw_guid_key(const u8 guid[GB_ETW_GUID_SIZE])
{
	u32 key;

	memcpy(&key, guid, sizeof(key));
	return key;
}

/*
 * EnableLevel 0 means all levels and MatchAnyKeyword 0 all keywords (measured on Windows 11). An event without a keyword counts for
 * everybody who does not refuse it, and ntdll.dll looks at the bit for that before it writes one.
 */
static void gb_etw_normalize_wish(struct gb_etw_wish *w)
{
	if (!w->level)
		w->level = GB_ETW_LEVEL_ALL;
	if (!w->match_any)
		w->match_any = ~0ULL;
	if (!(w->property & GB_ETW_PROPERTY_IGNORE_KEYWORD_0))
		w->property |= GB_ETW_PROPERTY_KEYWORD_0;
}

u32 gb_etw_cur_pid(void)
{
	PEPROCESS proc = gb_ps_current_process();

	return (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
				       gb_ps_encode_cid(task_tgid_vnr(current)));
}

static void gb_etw_record_enable(const u8 guid[GB_ETW_GUID_SIZE], u32 source_pid,
				 u16 logger_id, u8 is_enabled, u8 level,
				 u32 enable_property, u64 match_any, u64 match_all,
				 const void *payload, u32 len)
{
	struct gb_etw_enable_rec *rec = NULL, *cur, *old = NULL;
	unsigned long irq_flags;

	if (is_enabled && (!payload || !len || len > GB_ETW_MAX_NOTICE))
		return;
	if (is_enabled) {
		rec = kmalloc(sizeof(*rec) + len, GFP_KERNEL);
		if (!rec)
			return;
		INIT_HLIST_NODE(&rec->node);
		memcpy(rec->guid, guid, GB_ETW_GUID_SIZE);
		rec->source_pid = source_pid;
		rec->logger_id = logger_id;
		rec->level = level;
		rec->is_enabled = is_enabled;
		rec->enable_property = enable_property;
		rec->match_any = match_any;
		rec->match_all = match_all;
		rec->len = len;
		memcpy(rec->data, payload, len);
		if (len >= 72U) {
			rec->data[0x0c] = 0; /* replayed enables do not request a reply */
			*(u64 *)(rec->data + 0x18) = 0;
		}
	}

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	hash_for_each_possible(gb_etw_enables, cur, node, gb_etw_guid_key(guid)) {
		if (cur->logger_id == logger_id &&
		    (logger_id != 0 || cur->source_pid == source_pid) &&
		    memcmp(cur->guid, guid, GB_ETW_GUID_SIZE) == 0) {
			hash_del(&cur->node);
			old = cur;
			if (gb_etw_enables_count > 0)
				gb_etw_enables_count--;
			break;
		}
	}
	if (rec && gb_etw_enables_count < GB_ETW_MAX_ENABLES) {
		hash_add(gb_etw_enables, &rec->node, gb_etw_guid_key(guid));
		gb_etw_enables_count++;
		rec = NULL;
	}
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	kfree(old);
	kfree(rec);
}

/*
 * With more than one session, the provider sees the highest level, any keyword one of them wants and
 * only those that all of them demand (the documentation of EnableCallback). False: nobody wants it.
 */
static bool gb_etw_total_wish_locked(const u8 guid[GB_ETW_GUID_SIZE], struct gb_etw_wish *w)
{
	const struct gb_etw_enable_rec *cur;
	bool found = false;

	hash_for_each_possible(gb_etw_enables, cur, node, gb_etw_guid_key(guid)) {
		if (!cur->is_enabled || memcmp(cur->guid, guid, GB_ETW_GUID_SIZE) != 0)
			continue;
		if (!found) {
			*w = (struct gb_etw_wish){
				.logger_id = cur->logger_id, .level = cur->level,
				.property = cur->enable_property, .match_any = cur->match_any,
				.match_all = cur->match_all,
			};
			found = true;
			continue;
		}
		w->level = max(w->level, cur->level);
		w->property |= cur->enable_property;
		w->match_any |= cur->match_any;
		w->match_all &= cur->match_all;
	}
	if (found && (w->property & GB_ETW_PROPERTY_KEYWORD_0))
		w->property &= ~GB_ETW_PROPERTY_IGNORE_KEYWORD_0;
	return found;
}

bool gb_etw_total_wish(const u8 *guid, struct gb_etw_wish *w)
{
	unsigned long irq_flags;
	bool found;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	found = gb_etw_total_wish_locked(guid, w);
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	return found;
}

/* Puts the total into a notification about one session. */
static void gb_etw_put_wish(u8 *notif, u32 len, const struct gb_etw_wish *w)
{
	if (len < GB_ETW_NOTIF_ENABLE_SIZE ||
	    *(const u32 *)(notif + GB_ETW_NOTIF_TYPE) != GB_ETW_NOTIF_ENABLE)
		return;
	*(u32 *)(notif + GB_ETW_NOTIF_IS_ENABLED) = 1U;
	notif[GB_ETW_NOTIF_LEVEL] = w->level;
	*(u32 *)(notif + GB_ETW_NOTIF_PROPERTY) = w->property;
	*(u64 *)(notif + GB_ETW_NOTIF_MATCH_ANY) = w->match_any;
	*(u64 *)(notif + GB_ETW_NOTIF_MATCH_ALL) = w->match_all;
}

/* Kernel ETW trace sessions (LoggerId 1..GB_ETW_MAX_SESSIONS-1) */
struct gb_etw_session {
	bool  active;
	u16   logger_id;
	u64   handle;
	u8    guid[GB_ETW_GUID_SIZE];
	u32   client_context;
	u32   wnode_flags;
	u32   buffer_size_kb;
	u32   min_buffers;
	u32   max_buffers;
	u32   max_file_size;
	u32   log_file_mode;
	u32   flush_timer;
	u32   enable_flags;
	s32   age_limit;
	u32   num_buffers;
	u32   free_buffers;
	u32   events_lost;
	u32   buffers_written;
	u32   log_bufs_lost;
	u32   rt_bufs_lost;
	u32   provider_id;
	u64   owner_pid;
	s64   start_time_nt;
	s64   start_perf_clock;
	WCHAR name[GB_ETW_MAX_NAME_CHARS + 1];
	u16   name_chars;
	WCHAR log_file[GB_ETW_MAX_NAME_CHARS + 1];
	u16   log_file_chars;
	u8    *disallowed;       /* GUIDs of providers which a group of providers does not bring along */
	u32   disallowed_count;
	bool  track_binaries;    /* the events of a provider's program file are wanted */
};

static DEFINE_MUTEX(gb_etw_sessions_lock);
static struct gb_etw_session *gb_etw_sessions;

static WCHAR gb_etw_upcase(WCHAR c)
{
	return (c >= 'a' && c <= 'z') ? (WCHAR)(c - ('a' - 'A')) : c;
}

static bool gb_etw_name_eq(const WCHAR *a, u16 alen, const WCHAR *b, u16 blen)
{
	u16 i;

	if (alen != blen)
		return false;
	for (i = 0; i < alen; i++) {
		if (gb_etw_upcase(a[i]) != gb_etw_upcase(b[i]))
			return false;
	}
	return true;
}

static bool gb_etw_guid_zero(const u8 *g)
{
	static const u8 z[GB_ETW_GUID_SIZE] = { 0 };

	return memcmp(g, z, GB_ETW_GUID_SIZE) == 0;
}

static NTSTATUS gb_etw_read_ustr(const u8 *hdr, u32 off, WCHAR *dst, u16 *out_chars)
{
	UNICODE_STRING us;
	u16 chars;

	*out_chars = 0;
	dst[0] = 0;
	memcpy(&us, hdr + off, sizeof(us));
	if (!us.Length || !us.Buffer)
		return STATUS_SUCCESS;
	chars = us.Length / sizeof(WCHAR);
	if (chars > GB_ETW_MAX_NAME_CHARS)
		chars = GB_ETW_MAX_NAME_CHARS;
	if (copy_from_user(dst, (const void __user *)us.Buffer, chars * sizeof(WCHAR)))
		return STATUS_ACCESS_VIOLATION;
	while (chars > 0 && dst[chars - 1] == 0)
		chars--;
	dst[chars] = 0;
	*out_chars = chars;
	return STATUS_SUCCESS;
}

static struct gb_etw_session *gb_etw_find_session_locked(u64 hist_ctx, const WCHAR *name,
							 u16 name_chars, const u8 *guid)
{
	u32 i;
	u16 id = (u16)(hist_ctx & 0xffffU);

	if (id > 0 && id < GB_ETW_MAX_SESSIONS && gb_etw_sessions[id].active)
		return &gb_etw_sessions[id];
	if (name_chars > 0) {
		for (i = 1; i < GB_ETW_MAX_SESSIONS; i++) {
			if (gb_etw_sessions[i].active &&
			    gb_etw_name_eq(gb_etw_sessions[i].name, gb_etw_sessions[i].name_chars,
					   name, name_chars))
				return &gb_etw_sessions[i];
		}
	}
	if (guid && !gb_etw_guid_zero(guid)) {
		for (i = 1; i < GB_ETW_MAX_SESSIONS; i++) {
			if (gb_etw_sessions[i].active &&
			    memcmp(gb_etw_sessions[i].guid, guid, GB_ETW_GUID_SIZE) == 0)
				return &gb_etw_sessions[i];
		}
	}
	return NULL;
}

static NTSTATUS gb_etw_write_logger_info(const struct gb_etw_session *s, u64 out_uaddr,
					 u32 out_len, u32 *ret)
{
	u32 name_bytes = s->name_chars * sizeof(WCHAR);
	u32 name_max = s->name_chars ? name_bytes + sizeof(WCHAR) : 0;
	u32 file_bytes = s->log_file_chars * sizeof(WCHAR);
	u32 file_max = s->log_file_chars ? file_bytes + sizeof(WCHAR) : 0;
	u32 total = GB_ETW_LOGGER_INFO_SIZE;
	u8 *kout;
	s64 now_nt;
	u32 off;

	if (out_len < GB_ETW_LOGGER_INFO_SIZE || !out_uaddr) {
		*ret = GB_ETW_LOGGER_INFO_SIZE + name_max + file_max;
		return STATUS_BUFFER_TOO_SMALL;
	}

	if (name_max && total + name_max <= out_len)
		total += name_max;
	else
		name_max = 0;

	if (file_max && total + file_max <= out_len)
		total += file_max;
	else
		file_max = 0;

	kout = kzalloc(total, GFP_KERNEL);
	if (!kout)
		return STATUS_INSUFFICIENT_RESOURCES;

	now_nt = (s64)(ktime_get_real_ns() / 100ULL + GB_ETW_NT_EPOCH_BIAS_100NS);

	*(u32 *)(kout + GB_ETW_WLI_BUFFER_SIZE) = total;
	*(u32 *)(kout + GB_ETW_WLI_PROVIDER_ID) = s->provider_id;
	*(u64 *)(kout + GB_ETW_WLI_HISTORICAL_CTX) = s->handle;
	*(s64 *)(kout + GB_ETW_WLI_TIMESTAMP) = now_nt;
	memcpy(kout + GB_ETW_WLI_GUID, s->guid, GB_ETW_GUID_SIZE);
	*(u32 *)(kout + GB_ETW_WLI_CLIENT_CTX) = s->client_context;
	*(u32 *)(kout + GB_ETW_WLI_FLAGS) = s->wnode_flags;
	*(u32 *)(kout + GB_ETW_WLI_BUF_KB) = s->buffer_size_kb;
	*(u32 *)(kout + GB_ETW_WLI_MIN_BUFFERS) = s->min_buffers;
	*(u32 *)(kout + GB_ETW_WLI_MAX_BUFFERS) = s->max_buffers;
	*(u32 *)(kout + GB_ETW_WLI_MAX_FILE_SIZE) = s->max_file_size;
	*(u32 *)(kout + GB_ETW_WLI_LOG_FILE_MODE) = s->log_file_mode;
	*(u32 *)(kout + GB_ETW_WLI_FLUSH_TIMER) = s->flush_timer;
	*(u32 *)(kout + GB_ETW_WLI_ENABLE_FLAGS) = s->enable_flags;
	*(s32 *)(kout + GB_ETW_WLI_AGE_LIMIT) = s->age_limit;
	*(u32 *)(kout + GB_ETW_WLI_NUM_BUFFERS) = s->num_buffers;
	*(u32 *)(kout + GB_ETW_WLI_FREE_BUFFERS) = s->free_buffers;
	*(u32 *)(kout + GB_ETW_WLI_EVENTS_LOST) = s->events_lost;
	*(u32 *)(kout + GB_ETW_WLI_BUFFERS_WRITTEN) = s->buffers_written;
	*(u32 *)(kout + GB_ETW_WLI_LOG_BUFS_LOST) = s->log_bufs_lost;
	*(u32 *)(kout + GB_ETW_WLI_RT_BUFS_LOST) = s->rt_bufs_lost;
	*(u64 *)(kout + GB_ETW_WLI_LOGGER_TID) = s->owner_pid;
	*(u32 *)(kout + GB_ETW_WLI_EXTENSION) = s->provider_id;

	off = GB_ETW_LOGGER_INFO_SIZE;
	if (name_max) {
		UNICODE_STRING *u = (UNICODE_STRING *)(kout + GB_ETW_WLI_LOGGER_NAME);

		u->Length = (USHORT)name_bytes;
		u->MaximumLength = (USHORT)name_max;
		u->Buffer = (WCHAR *)(uintptr_t)(out_uaddr + off);
		memcpy(kout + off, s->name, name_bytes);
		off += name_max;
	}
	if (file_max) {
		UNICODE_STRING *u = (UNICODE_STRING *)(kout + GB_ETW_WLI_LOG_FILE_NAME);

		u->Length = (USHORT)file_bytes;
		u->MaximumLength = (USHORT)file_max;
		u->Buffer = (WCHAR *)(uintptr_t)(out_uaddr + off);
		memcpy(kout + off, s->log_file, file_bytes);
	}

	if (copy_to_user((void __user *)(uintptr_t)out_uaddr, kout, total)) {
		kfree(kout);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(kout);
	*ret = total;
	return STATUS_SUCCESS;
}

/* EtwStartLoggerCode / Stop / Query / Update / Flush (fn = 1..5) */
static void gb_etw_forget_session(u16 logger_id);

/* The buffers of a session begin. On failure there is no session. */
static NTSTATUS gb_etw_begin(struct gb_etw_session *s)
{
	struct gb_etw_rules rules = {
		.number = s->logger_id, .clock = s->client_context, .buffer_bytes = s->buffer_size_kb * SZ_1K, .most_buffers = s->max_buffers,
		.mode = s->log_file_mode, .flush_timer = s->flush_timer, .most_in_file = s->max_file_size, .start_time = s->start_time_nt,
		.start_counter = s->start_perf_clock, .name = s->name, .name_chars = s->name_chars, .file = s->log_file,
		.file_chars = s->log_file_chars,
	};
	NTSTATUS st;

	memcpy(&rules.guid, s->guid, sizeof(rules.guid));
	st = gb_etw_collect_start(&rules);
	if (!NT_SUCCESS(st))
		s->active = false;
	return st;
}

static void gb_etw_take_numbers(struct gb_etw_session *s, const struct gb_etw_numbers *n)
{
	s->buffers_written = n->written;
	s->events_lost = n->events_lost;
	s->log_bufs_lost = n->file_lost;
	s->rt_bufs_lost = n->readers_lost;
}

/* All sessions end. */
static void gb_etw_end_all(void)
{
	struct gb_etw_numbers numbers;
	u32 i;

	mutex_lock(&gb_etw_sessions_lock);
	for (i = 1; gb_etw_sessions && i < GB_ETW_MAX_SESSIONS; i++) {
		if (!gb_etw_sessions[i].active)
			continue;
		gb_etw_sessions[i].active = false;
		gb_etw_collect_stop(i, &numbers);
		kfree(gb_etw_sessions[i].disallowed);
		gb_etw_sessions[i].disallowed = NULL;
	}
	mutex_unlock(&gb_etw_sessions_lock);
}

void gb_etw_windows_ends(void)
{
	gb_etw_end_all();
}

/* What it takes to start a session in @mode, and to change or end it */
static u32 gb_etw_rights_for(u32 mode, bool file)
{
	return (mode & ETW_MODE_REAL_TIME ? TRACELOG_CREATE_REALTIME : 0U) | (file || !(mode & ETW_MODE_REAL_TIME) ? TRACELOG_CREATE_ONDISK : 0U);
}

static NTSTATUS gb_etw_check_session(const u8 *guid, u32 access)
{
	char text[UUID_STRING_LEN + 1];

	snprintf(text, sizeof(text), "%pUl", guid);
	return gb_wmi_check_access(text, access);
}

static NTSTATUS gb_etw_logger_control(u32 fn, u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_ctl_tmp {
		u8                    hdr[GB_ETW_LOGGER_INFO_SIZE];
		WCHAR                 name[GB_ETW_MAX_NAME_CHARS + 1];
		WCHAR                 log_file[GB_ETW_MAX_NAME_CHARS + 1];
		struct gb_etw_session snap;
	} *tmp;
	struct gb_etw_numbers numbers;
	u16 name_chars = 0, file_chars = 0;
	u64 hist_ctx;
	const u8 *guid;
	struct gb_etw_session *s;
	NTSTATUS st;

	if (!in || in_len < GB_ETW_LOGGER_INFO_SIZE)
		return STATUS_INVALID_PARAMETER;
	if (!out || out_len < GB_ETW_LOGGER_INFO_SIZE) {
		*ret = GB_ETW_LOGGER_INFO_SIZE;
		return STATUS_BUFFER_TOO_SMALL;
	}

	tmp = kmalloc(sizeof(*tmp), GFP_KERNEL);
	if (!tmp)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (copy_from_user(tmp->hdr, (const void __user *)(uintptr_t)in, sizeof(tmp->hdr))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out_free;
	}

	st = gb_etw_read_ustr(tmp->hdr, GB_ETW_WLI_LOGGER_NAME, tmp->name, &name_chars);
	if (st)
		goto out_free;
	st = gb_etw_read_ustr(tmp->hdr, GB_ETW_WLI_LOG_FILE_NAME, tmp->log_file, &file_chars);
	if (st)
		goto out_free;

	hist_ctx = *(const u64 *)(tmp->hdr + GB_ETW_WLI_HISTORICAL_CTX);
	guid = tmp->hdr + GB_ETW_WLI_GUID;
	if (fn == GB_ETW_START_LOGGER) {
		st = gb_etw_check_session(guid, gb_etw_rights_for(*(const u32 *)(tmp->hdr + GB_ETW_WLI_LOG_FILE_MODE), file_chars));
		if (!NT_SUCCESS(st))
			goto out_free;
	}

	mutex_lock(&gb_etw_sessions_lock);
	if (!gb_etw_sessions) {
		mutex_unlock(&gb_etw_sessions_lock);
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out_free;
	}

	switch (fn) {
	case GB_ETW_START_LOGGER: {
		u32 i, free_id = 0;

		if (name_chars > 0 &&
		    gb_etw_find_session_locked(0, tmp->name, name_chars, NULL)) {
			mutex_unlock(&gb_etw_sessions_lock);
			st = STATUS_OBJECT_NAME_COLLISION;
			goto out_free;
		}
		for (i = 1; i < GB_ETW_MAX_SESSIONS; i++) {
			if (!gb_etw_sessions[i].active) {
				free_id = i;
				break;
			}
		}
		if (!free_id) {
			mutex_unlock(&gb_etw_sessions_lock);
			st = STATUS_NO_SYSTEM_RESOURCES;
			goto out_free;
		}
		s = &gb_etw_sessions[free_id];
		memset(s, 0, sizeof(*s));
		s->active = true;
		s->logger_id = (u16)free_id;
		s->handle = (u64)free_id;
		if (gb_etw_guid_zero(guid))
			get_random_bytes(s->guid, GB_ETW_GUID_SIZE);
		else
			memcpy(s->guid, guid, GB_ETW_GUID_SIZE);
		s->client_context = *(const u32 *)(tmp->hdr + GB_ETW_WLI_CLIENT_CTX);
		if (s->client_context == 0 || s->client_context > 3)
			s->client_context = 1;
		s->wnode_flags = *(const u32 *)(tmp->hdr + GB_ETW_WLI_FLAGS);
		s->buffer_size_kb = *(const u32 *)(tmp->hdr + GB_ETW_WLI_BUF_KB);
		if (!s->buffer_size_kb)
			s->buffer_size_kb = 64;
		s->min_buffers = *(const u32 *)(tmp->hdr + GB_ETW_WLI_MIN_BUFFERS);
		if (!s->min_buffers)
			s->min_buffers = 2;
		s->max_buffers = *(const u32 *)(tmp->hdr + GB_ETW_WLI_MAX_BUFFERS);
		if (s->max_buffers < s->min_buffers)
			s->max_buffers = s->min_buffers + 2;
		s->max_file_size = *(const u32 *)(tmp->hdr + GB_ETW_WLI_MAX_FILE_SIZE);
		s->log_file_mode = *(const u32 *)(tmp->hdr + GB_ETW_WLI_LOG_FILE_MODE);
		s->flush_timer = *(const u32 *)(tmp->hdr + GB_ETW_WLI_FLUSH_TIMER);
		s->enable_flags = *(const u32 *)(tmp->hdr + GB_ETW_WLI_ENABLE_FLAGS);
		s->age_limit = *(const s32 *)(tmp->hdr + GB_ETW_WLI_AGE_LIMIT);
		s->num_buffers = s->min_buffers;
		s->free_buffers = s->min_buffers;
		s->provider_id = *(const u32 *)(tmp->hdr + GB_ETW_WLI_PROVIDER_ID);
		{
			PEPROCESS proc = gb_ps_current_process();

			s->owner_pid = (u64)(uintptr_t)(proc ? gb_ps_process_id(proc) :
							       gb_ps_encode_cid(task_tgid_vnr(current)));
		}
		s->start_time_nt = (s64)(ktime_get_real_ns() / 100ULL + GB_ETW_NT_EPOCH_BIAS_100NS);
		s->start_perf_clock = (s64)(ktime_get_ns() / 100ULL);
		memcpy(s->name, tmp->name, (name_chars + 1) * sizeof(WCHAR));
		s->name_chars = name_chars;
		memcpy(s->log_file, tmp->log_file, (file_chars + 1) * sizeof(WCHAR));
		s->log_file_chars = file_chars;
		st = gb_etw_begin(s);
		if (!NT_SUCCESS(st)) {
			mutex_unlock(&gb_etw_sessions_lock);
			goto out_free;
		}
		tmp->snap = *s;
		break;
	}
	case GB_ETW_STOP_LOGGER:
		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		st = s ? gb_etw_check_session(s->guid, gb_etw_rights_for(s->log_file_mode, s->log_file_chars)) : STATUS_WMI_INSTANCE_NOT_FOUND;
		if (!NT_SUCCESS(st)) {
			mutex_unlock(&gb_etw_sessions_lock);
			goto out_free;
		}
		gb_etw_collect_stop(s->logger_id, &numbers);
		gb_etw_take_numbers(s, &numbers);
		tmp->snap = *s;
		s->active = false;
		kfree(s->disallowed);
		s->disallowed = NULL;
		break;
	case GB_ETW_QUERY_LOGGER:
	case GB_ETW_FLUSH_LOGGER:
	case GB_ETW_INCREMENT_LOGGER_FILE:
		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		st = STATUS_WMI_INSTANCE_NOT_FOUND;
		if (s)
			st = gb_etw_check_session(s->guid, fn == GB_ETW_QUERY_LOGGER ? WMIGUID_QUERY :
							   gb_etw_rights_for(s->log_file_mode, s->log_file_chars));
		if (NT_SUCCESS(st) && fn == GB_ETW_FLUSH_LOGGER)
			st = gb_etw_collect_flush(s->logger_id, tmp->log_file, file_chars);
		else if (NT_SUCCESS(st) && fn == GB_ETW_INCREMENT_LOGGER_FILE)
			st = gb_etw_collect_next_file(s->logger_id, NULL, 0);
		if (!NT_SUCCESS(st)) {
			mutex_unlock(&gb_etw_sessions_lock);
			goto out_free;
		}
		gb_etw_collect_numbers(s->logger_id, &numbers);
		gb_etw_take_numbers(s, &numbers);
		tmp->snap = *s;
		break;
	case GB_ETW_CONVERT_TO_REALTIME:
	case GB_ETW_UPDATE_LOGGER: {
		u32 new_max_buf, new_flush, new_flags, new_mode;

		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		st = s ? gb_etw_check_session(s->guid, gb_etw_rights_for(s->log_file_mode, s->log_file_chars)) : STATUS_WMI_INSTANCE_NOT_FOUND;
		if (NT_SUCCESS(st) && fn == GB_ETW_CONVERT_TO_REALTIME)
			st = s->log_file_chars ? gb_etw_check_session(s->guid, TRACELOG_CREATE_REALTIME) : STATUS_INVALID_PARAMETER;
		/* A new file comes first: when that does not work nothing changes. */
		else if (NT_SUCCESS(st) && file_chars && !gb_etw_name_eq(s->log_file, s->log_file_chars, tmp->log_file, file_chars))
			st = gb_etw_collect_next_file(s->logger_id, tmp->log_file, file_chars);
		if (!NT_SUCCESS(st)) {
			mutex_unlock(&gb_etw_sessions_lock);
			goto out_free;
		}
		new_max_buf = *(const u32 *)(tmp->hdr + GB_ETW_WLI_MAX_BUFFERS);
		new_flush = *(const u32 *)(tmp->hdr + GB_ETW_WLI_FLUSH_TIMER);
		new_flags = *(const u32 *)(tmp->hdr + GB_ETW_WLI_ENABLE_FLAGS);
		new_mode = *(const u32 *)(tmp->hdr + GB_ETW_WLI_LOG_FILE_MODE);
		if (new_max_buf >= s->min_buffers)
			s->max_buffers = new_max_buf;
		if (new_flush)
			s->flush_timer = new_flush;
		if (new_flags)
			s->enable_flags = new_flags;
		/* Only this mode can be switched. The unit of the timer comes with the timer. */
		s->log_file_mode = (s->log_file_mode & ~ETW_MODE_REAL_TIME) | (new_mode & ETW_MODE_REAL_TIME);
		if (new_flush)
			s->log_file_mode = (s->log_file_mode & ~ETW_MODE_TIMER_IN_MS) | (new_mode & ETW_MODE_TIMER_IN_MS);
		if (fn == GB_ETW_CONVERT_TO_REALTIME) {
			s->log_file_mode = (s->log_file_mode & ~ETW_MODES_OF_FILES) | ETW_MODE_REAL_TIME;
			s->log_file_chars = 0;
			s->log_file[0] = 0;
			gb_etw_collect_leave_file(s->logger_id, s->log_file_mode, s->flush_timer, s->max_buffers);
		} else if (file_chars > 0) {
			memcpy(s->log_file, tmp->log_file, (file_chars + 1) * sizeof(WCHAR));
			s->log_file_chars = file_chars;
		}
		gb_etw_collect_change(s->logger_id, s->log_file_mode, s->flush_timer, s->max_buffers);
		gb_etw_collect_numbers(s->logger_id, &numbers);
		gb_etw_take_numbers(s, &numbers);
		tmp->snap = *s;
		break;
	}
	default:
		mutex_unlock(&gb_etw_sessions_lock);
		st = STATUS_NOT_SUPPORTED;
		goto out_free;
	}
	mutex_unlock(&gb_etw_sessions_lock);
	if (fn == GB_ETW_STOP_LOGGER)
		gb_etw_forget_session(tmp->snap.logger_id);

	st = gb_etw_write_logger_info(&tmp->snap, out, out_len, ret);
out_free:
	kfree(tmp);
	return st;
}

static NTSTATUS gb_etw_put_length(u64 uptr, u32 len)
{
	if (uptr && put_user(len, (u32 __user *)uptr))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* EtwRegisterGuidsCode: an EtwRegistration object and its handle for EventRegister */
static NTSTATUS gb_etw_register(bool narrow, u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u8 buf[GB_ETW_REG_BUFFER] = { 0 };
	struct gb_etw_registration *reg;
	HANDLE handle;
	PVOID body;
	NTSTATUS st;

	if (!in || in_len < GB_ETW_REG_INPUT_MIN)
		return STATUS_INVALID_PARAMETER;
	*ret = GB_ETW_REG_BUFFER;
	if (!out || out_len < GB_ETW_REG_BUFFER)
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(buf, (const void __user *)in, min_t(u32, in_len, sizeof(buf))))
		return STATUS_ACCESS_VIOLATION;

	st = gb_ob_create_object(gb_etw_registration_type, NULL, 0, NULL, sizeof(*reg), &body);
	if (st)
		return st;
	reg = body;
	INIT_LIST_HEAD(&reg->reg_node);
	memcpy(reg->guid, buf + GB_ETW_REG_GUID, sizeof(reg->guid));
	memcpy(&reg->type, buf + GB_ETW_REG_TYPE, sizeof(reg->type));
	reg->number = *(u16 *)(buf + GB_ETW_REG_NUMBER);
	{
		PEPROCESS proc = gb_ps_current_process();

		reg->owner_pid = (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
							 gb_ps_encode_cid(task_tgid_vnr(current)));
	}
	memcpy(&reg->context, buf + GB_ETW_REG_CONTEXT, sizeof(reg->context));
	reg->queue = gb_etw_queue_of_caller(narrow);
	if (!reg->queue) {
		gb_ob_dereference(body);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	{
		unsigned long irq_flags;

		spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
		list_add(&reg->reg_node, &gb_etw_regs);
		spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
	}
	st = gb_ob_create_handle(body, GB_TRACELOG_REGISTER_GUIDS, 0, &handle);
	gb_ob_dereference(body);
	if (st)
		return st;

	/* Populate initial enable info @0x28..0x9f if any session already enabled this GUID. That is all the
	 * provider hears about it: a notification on top would start a pool thread in every program (measured).
	 */
	memset(buf + GB_ETW_REG_INPUT_MIN, 0, sizeof(buf) - GB_ETW_REG_INPUT_MIN);
	*(u64 *)(buf + GB_ETW_REG_HANDLE) = (u64)(uintptr_t)handle;
	*(u32 *)(buf + GB_ETW_REG_INFO_SIZE) = GB_ETW_REG_BUFFER;
	{
		struct gb_etw_wish total;

		if (gb_etw_total_wish(reg->guid, &total)) {
			WRITE_ONCE(reg->enabled, 1);
			WRITE_ONCE(reg->logger_id, total.logger_id);
			WRITE_ONCE(reg->enable_level, total.level);
			WRITE_ONCE(reg->enable_property, total.property);
			WRITE_ONCE(reg->match_any, total.match_any);
			WRITE_ONCE(reg->match_all, total.match_all);
			*(u32 *)(buf + 0x70) = 1U;
			buf[0x74] = total.level;
			*(u32 *)(buf + 0x78) = total.property;
			*(u64 *)(buf + 0x80) = total.match_any;
			*(u64 *)(buf + 0x88) = total.match_all;
			*(u16 *)(buf + 0x90) = total.logger_id;
			buf[0x92] = total.level;
			*(u32 *)(buf + 0x94) = (u32)total.match_any;
			*(u32 *)(buf + 0x98) = 1U;
		}
	}
	if (copy_to_user((void __user *)out, buf, sizeof(buf))) {
		gb_ob_close_handle(handle);
		return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* The checks of ntoskrnl!EtwpSetProviderTraitsUm on a traits blob */
static bool gb_etw_traits_valid(const u8 *t, u32 len)
{
	u32 off;

	if (len < GB_ETW_TRAIT_HEADER || *(const u16 *)t != len)
		return false;
	off = GB_ETW_TRAITS_SIZE_LEN +
	      strnlen((const char *)t + GB_ETW_TRAITS_SIZE_LEN, len - GB_ETW_TRAITS_SIZE_LEN) + 1;
	if (off > len)
		return false;
	while (off < len) {
		u16 size;

		if (len - off < GB_ETW_TRAIT_HEADER)
			return false;
		size = *(const u16 *)(t + off);
		if (size < GB_ETW_TRAIT_HEADER || size > len - off)
			return false;
		off += size;
	}
	return true;
}

/*
 * EtwSetProviderTraitsCode (EventSetInformation(EventProviderSetTraits), which
 * TraceLogging providers call right after registering): the traits go with
 * the registration, once. Traits select provider groups for sessions; with
 * no sessions nothing gets enabled, so no enable information is returned.
 */
static NTSTATUS gb_etw_set_traits(u64 in, u32 in_len, u32 *ret)
{
	u8 req[GB_ETW_TRAITS_INPUT];
	struct gb_etw_registration *reg;
	ACCESS_MASK granted = 0;
	u64 handle, uptr;
	PVOID object;
	u16 len;
	u8 *traits;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len < GB_ETW_TRAITS_INPUT)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(req, (const void __user *)in, sizeof(req)))
		return STATUS_ACCESS_VIOLATION;
	memcpy(&handle, req + GB_ETW_TRAITS_HANDLE, sizeof(handle));
	memcpy(&uptr, req + GB_ETW_TRAITS_POINTER, sizeof(uptr));
	memcpy(&len, req + GB_ETW_TRAITS_LENGTH, sizeof(len));
	if (!uptr || !len)
		return STATUS_INVALID_PARAMETER;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type,
				       &object, &granted);
	if (st)
		return st;
	if (!(granted & GB_TRACELOG_REGISTER_GUIDS)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}
	reg = object;
	if (READ_ONCE(reg->traits_set)) {
		st = STATUS_UNSUCCESSFUL;
		goto out;
	}
	traits = kmalloc(len, GFP_KERNEL);
	if (!traits) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (copy_from_user(traits, (const void __user *)uptr, len))
		st = STATUS_ACCESS_VIOLATION;
	else if (!gb_etw_traits_valid(traits, len))
		st = STATUS_INVALID_PARAMETER;
	kfree(traits);
	if (st)
		goto out;
	if (cmpxchg(&reg->traits_set, 0, 1))
		st = STATUS_UNSUCCESSFUL;
out:
	gb_ob_dereference(object);
	return st;
}

/* EtwActivityIdCreate: a new activity id (a GUID callers treat as opaque) */
static NTSTATUS gb_etw_activity_id(u64 out, u32 out_len, u32 *ret)
{
	u8 guid[GB_ETW_GUID_SIZE];

	*ret = 0;
	if (!out || out_len < sizeof(guid))
		return STATUS_BUFFER_TOO_SMALL;
	get_random_bytes(guid, sizeof(guid));
	if (copy_to_user((void __user *)out, guid, sizeof(guid)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* EtwUseDescriptorTypeCode (fn = 31): in[16] = { u64 handle, u8 type, ... }, out_len = 0 */
static NTSTATUS gb_etw_use_descriptor_type(u64 in, u32 in_len, u32 out_len, u32 *ret)
{
	u8 req[16];
	u64 handle;
	u8 desc_type;
	ACCESS_MASK granted = 0;
	PVOID object;
	struct gb_etw_registration *reg;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len != sizeof(req) || out_len != 0)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(req, (const void __user *)(uintptr_t)in, sizeof(req)))
		return STATUS_ACCESS_VIOLATION;
	memcpy(&handle, req, sizeof(handle));
	desc_type = req[8];
	if (desc_type > 1U)
		return STATUS_INVALID_PARAMETER;

	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type,
				       &object, &granted);
	if (st)
		return st;
	if (!(granted & GB_TRACELOG_REGISTER_GUIDS)) {
		gb_ob_dereference(object);
		return STATUS_ACCESS_DENIED;
	}
	reg = object;
	WRITE_ONCE(reg->descriptor_type, desc_type);
	gb_ob_dereference(object);
	return STATUS_SUCCESS;
}

/* EtwMaxLoggers (fn = 42): out[4] = u32 max concurrent ETW sessions */
static NTSTATUS gb_etw_max_loggers(u64 out, u32 out_len, u32 *ret)
{
	u32 max_loggers = GB_ETW_MAX_SESSIONS;

	*ret = 0;
	if (!out || out_len < sizeof(max_loggers))
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user((void __user *)(uintptr_t)out, &max_loggers, sizeof(max_loggers)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(max_loggers);
	return STATUS_SUCCESS;
}

/* fn = 47 (0x2f): Win11 registration notification/teardown on an EtwRegistration handle */
static NTSTATUS gb_etw_unregister_reg(u64 in, u32 in_len, u32 *ret)
{
	u64 handle = 0;
	ACCESS_MASK granted = 0;
	PVOID object;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len != sizeof(handle))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type,
				       &object, &granted);
	if (st)
		return st;
	if (!(granted & GB_TRACELOG_REGISTER_GUIDS))
		st = STATUS_ACCESS_DENIED;
	gb_ob_dereference(object);
	return st;
}

/* A session ended: what it wanted counts no more, and its providers hear about it. */
static void gb_etw_forget_session(u16 logger_id)
{
	struct gb_etw_enable_rec *er;
	struct hlist_node *next;
	unsigned long irq_flags;
	HLIST_HEAD(gone);
	int bkt;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	hash_for_each_safe(gb_etw_enables, bkt, next, er, node) {
		if (er->logger_id != logger_id)
			continue;
		hash_del(&er->node);
		hlist_add_head(&er->node, &gone);
		gb_etw_enables_count--;
	}
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);

	hlist_for_each_entry_safe(er, next, &gone, node) {
		struct gb_etw_registration *r;
		struct gb_etw_wish total = { };
		struct gb_etw_notice *notice = gb_etw_notice_new(er->len);
		u32 order = 0;
		bool wanted = gb_etw_total_wish(er->guid, &total);

		if (wanted)
			gb_etw_put_wish(er->data, er->len, &total);
		else if (er->len >= GB_ETW_NOTIF_ENABLE_SIZE)
			*(u32 *)(er->data + GB_ETW_NOTIF_IS_ENABLED) = 0U;
		if (er->len >= GB_ETW_NOTIF_ENABLE_SIZE)
			*(u32 *)(er->data + GB_ETW_NOTIF_OLD_ENABLED) = 0U;
		if (notice)
			memcpy(notice->data, er->data, er->len);
		spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
		list_for_each_entry(r, &gb_etw_regs, reg_node) {
			if (!gb_etw_is_for_sessions(r->type) || memcmp(r->guid, er->guid, GB_ETW_GUID_SIZE) != 0)
				continue;
			r->enabled = wanted;
			r->logger_id = total.logger_id;
			r->enable_level = total.level;
			r->enable_property = total.property;
			r->match_any = total.match_any;
			r->match_all = total.match_all;
			if (notice && gb_etw_notice_send(notice, r, order + 1, NULL))
				order++;
		}
		spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
		gb_etw_ring();
		gb_etw_notice_put(notice);
		kfree(er);
	}
	gb_etw_sessions_changed();
}

static struct gb_etw_session *gb_etw_session_by_id_locked(u32 id)
{
	struct gb_etw_session *s = gb_etw_sessions && id && id < GB_ETW_MAX_SESSIONS ? &gb_etw_sessions[id] : NULL;

	return s && s->active ? s : NULL;
}

static bool gb_etw_session_has_guid(const u8 guid[GB_ETW_GUID_SIZE])
{
	bool found = false;
	u32 i;

	mutex_lock(&gb_etw_sessions_lock);
	for (i = 1; gb_etw_sessions && i < GB_ETW_MAX_SESSIONS && !found; i++)
		found = gb_etw_sessions[i].active && !memcmp(gb_etw_sessions[i].guid, guid, GB_ETW_GUID_SIZE);
	mutex_unlock(&gb_etw_sessions_lock);
	return found;
}

/*
 * A session wants something of a provider, or nothing any more: @n->data is an ETW_ENABLE_NOTIFICATION_PACKET. It is
 * remembered for those who register later, and changed to what all sessions together want.
 */
static NTSTATUS gb_etw_note_enable(struct gb_etw_notice *n, struct gb_etw_wish *now, bool *wanted, bool *changes)
{
	struct gb_etw_wish wish;
	bool active;
	u32 ask;

	*changes = false;
	if (n->h.size < GB_ETW_NOTIF_ENABLE_SIZE)
		return STATUS_INVALID_PARAMETER;
	ask = *(const u32 *)(n->data + GB_ETW_NOTIF_IS_ENABLED);
	wish = (struct gb_etw_wish){
		.logger_id = *(const u16 *)(n->data + GB_ETW_NOTIF_LOGGER),
		.level = n->data[GB_ETW_NOTIF_LEVEL],
		.property = *(const u32 *)(n->data + GB_ETW_NOTIF_PROPERTY),
		.match_any = *(const u64 *)(n->data + GB_ETW_NOTIF_MATCH_ANY),
		.match_all = *(const u64 *)(n->data + GB_ETW_NOTIF_MATCH_ALL),
	};
	mutex_lock(&gb_etw_sessions_lock);
	active = gb_etw_session_by_id_locked(wish.logger_id);
	mutex_unlock(&gb_etw_sessions_lock);
	if (!active)
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	if (ask > 1U) /* EVENT_CONTROL_CODE_CAPTURE_STATE: the provider shall write down its state */
		return STATUS_SUCCESS;
	*changes = true;

	/* Trailing 16 bytes: the same in the old way, with what was asked for */
	*(u16 *)(n->data + GB_ETW_NOTIF_OLD_LOGGER) = ask ? wish.logger_id : 0U;
	n->data[GB_ETW_NOTIF_OLD_LEVEL] = wish.level;
	n->data[GB_ETW_NOTIF_OLD_LEVEL + 1] = 0;
	*(u32 *)(n->data + GB_ETW_NOTIF_OLD_FLAGS) = (u32)wish.match_any;
	*(u32 *)(n->data + GB_ETW_NOTIF_OLD_ENABLED) = ask ? 1U : 0U;
	*(u32 *)(n->data + GB_ETW_NOTIF_OLD_ENABLED + 4) = 0U;
	if (ask)
		gb_etw_normalize_wish(&wish);
	gb_etw_put_wish(n->data, n->h.size, &wish);
	*(u32 *)(n->data + GB_ETW_NOTIF_IS_ENABLED) = ask ? 1U : 0U;
	n->data[GB_ETW_NOTIF_LEVEL + 1] = 0;
	*(u16 *)(n->data + GB_ETW_NOTIF_LOGGER) = ask ? wish.logger_id : 0U;
	*(u32 *)(n->data + GB_ETW_NOTIF_PROPERTY + 4) = 0U;

	if (!n->h.target_pid && !gb_etw_guid_zero(n->h.to))
		gb_etw_record_enable(n->h.to, n->h.source_pid, wish.logger_id, ask ? 1 : 0, wish.level, wish.property,
				     wish.match_any, wish.match_all, n->data, n->h.size);
	/* Other sessions may want more, or still want it. */
	*wanted = gb_etw_total_wish(n->h.to, now);
	if (*wanted) {
		gb_etw_put_wish(n->data, n->h.size, now);
	} else {
		*now = ask ? wish : (struct gb_etw_wish){ };
		*wanted = ask;
	}
	return STATUS_SUCCESS;
}

/* EtwSendDataBlock (fn = 17): the header comes back with the number of receivers and, for a question, where its answers come. */
static NTSTATUS gb_etw_send_data_block(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_registration *r, *sender = NULL;
	struct gb_etw_notice_header answer;
	struct gb_etw_notice *n;
	struct gb_etw_wish now = { };
	bool for_sessions, enable, changes = false, wanted = false, known = false, full = false;
	unsigned long irq_flags;
	HANDLE handle = NULL;
	u32 reached = 0;
	NTSTATUS st;

	if (!out || out_len < sizeof(answer))
		return STATUS_INVALID_PARAMETER;
	st = gb_etw_notice_from_user(in, in_len, &n);
	if (st)
		return st;
	for_sessions = gb_etw_is_for_sessions(n->h.type);
	enable = n->h.type == GB_ETW_NOTIF_ENABLE;
	n->h.source_pid = gb_etw_cur_pid();
	n->h.count = 0;
	n->h.handle = 0;
	answer = n->h;
	if (enable)
		st = gb_etw_note_enable(n, &now, &wanted, &changes);
	else if (n->h.type == GB_ETW_NOTIF_PRIVATE_LOGGER && in_len < GB_ETW_PRIVATE_LOGGER_SIZE)
		st = STATUS_BUFFER_TOO_SMALL;
	if (!st && n->h.reply_requested)
		st = gb_etw_ask(&handle, &sender);
	if (st)
		goto out;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (gb_etw_is_for_sessions(r->type) != for_sessions || memcmp(r->guid, n->h.to, GB_ETW_GUID_SIZE))
			continue;
		known = true;
		if (n->h.target_pid && r->owner_pid != n->h.target_pid)
			continue;
		if (changes) {
			r->enabled = wanted;
			r->logger_id = now.logger_id;
			r->enable_level = now.level;
			r->enable_property = now.property;
			r->match_any = now.match_any;
			r->match_all = now.match_all;
		} else if (for_sessions && !enable) {
			r->enabled = 1;
		}
		if (gb_etw_notice_send(n, r, reached + 1, sender ? sender->question : NULL))
			reached++;
		else
			full = true;
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
	gb_etw_ring();
	if (changes)
		gb_etw_sessions_changed();

	if (!known && !enable && n->h.type != GB_ETW_NOTIF_PRIVATE_LOGGER && !gb_etw_session_has_guid(n->h.to))
		st = STATUS_WMI_GUID_NOT_FOUND;
	else if (!reached && full)
		st = STATUS_UNSUCCESSFUL;
	if (reached && handle) {
		answer.handle = (u64)(uintptr_t)handle;
		handle = NULL; /* the program's */
	}
	answer.count = reached;
	if (!st) {
		if (copy_to_user((void __user *)(uintptr_t)out, &answer, sizeof(answer)))
			st = STATUS_ACCESS_VIOLATION;
		else
			*ret = sizeof(answer);
	}
	if (st && answer.handle)
		gb_ob_close_handle((HANDLE)(uintptr_t)answer.handle);
out:
	if (handle)
		gb_ob_close_handle(handle);
	if (sender)
		gb_ob_dereference(sender);
	gb_etw_notice_put(n);
	return st;
}

/* What comes with a setting of a session */
struct gb_etw_setting {
	u32 logger_id;
	u32 value;
};

#define GB_ETW_MAX_DISALLOWED 512U

/*
 * The providers which are not enabled at a session when it enables a group of providers that they
 * belong to. The setting is followed by as many GUIDs as it says, which replace the ones before.
 */
static NTSTATUS gb_etw_set_disallow_list(u64 in, u32 in_len)
{
	struct gb_etw_setting set;
	struct gb_etw_session *s;
	u8 *list = NULL;

	if (!in || in_len < sizeof(set))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&set, (const void __user *)(uintptr_t)in, sizeof(set)))
		return STATUS_ACCESS_VIOLATION;
	if (set.value > GB_ETW_MAX_DISALLOWED || in_len != sizeof(set) + set.value * GB_ETW_GUID_SIZE)
		return STATUS_INVALID_PARAMETER;
	if (set.value) {
		list = memdup_user((const void __user *)(uintptr_t)(in + sizeof(set)), set.value * GB_ETW_GUID_SIZE);
		if (IS_ERR(list))
			return PTR_ERR(list) == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_ACCESS_VIOLATION;
	}
	mutex_lock(&gb_etw_sessions_lock);
	s = gb_etw_session_by_id_locked(set.logger_id);
	if (s) {
		swap(s->disallowed, list);
		s->disallowed_count = set.value;
	}
	mutex_unlock(&gb_etw_sessions_lock);
	kfree(list);
	return s ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

static NTSTATUS gb_etw_get_disallow_list(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	const struct gb_etw_session *s;
	NTSTATUS st = STATUS_SUCCESS;
	struct gb_etw_setting set;

	*ret = 0;
	if (!in || in_len != sizeof(set))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&set, (const void __user *)(uintptr_t)in, sizeof(set)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&gb_etw_sessions_lock);
	s = gb_etw_session_by_id_locked(set.logger_id);
	if (!s) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		*ret = s->disallowed_count * GB_ETW_GUID_SIZE;
		if (*ret > out_len || (*ret && !out))
			st = STATUS_BUFFER_TOO_SMALL;
		else if (*ret && copy_to_user((void __user *)(uintptr_t)out, s->disallowed, *ret))
			st = STATUS_ACCESS_VIOLATION;
	}
	mutex_unlock(&gb_etw_sessions_lock);
	return st;
}

static NTSTATUS gb_etw_set_binary_tracking(u64 in, u32 in_len)
{
	struct gb_etw_setting set;
	struct gb_etw_session *s;

	if (!in || in_len < sizeof(set))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&set, (const void __user *)(uintptr_t)in, sizeof(set)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&gb_etw_sessions_lock);
	s = gb_etw_session_by_id_locked(set.logger_id);
	if (s)
		s->track_binaries = set.value != 0;
	mutex_unlock(&gb_etw_sessions_lock);
	return s ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/*
 * EtwQueryUsedProcessorCount (fn = 44 / 0x2c): in[8] = u64 LoggerHandle/Id,
 * out[4] = u32 ActiveProcessorCount.
 */
static NTSTATUS gb_etw_query_used_proc_count(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	const struct gb_etw_session *s;
	u64 handle = 0;
	u32 cpus = min_t(u32, num_online_cpus(), 64U);

	*ret = 0;
	if (!in || in_len < sizeof(u32) || !out || out_len < sizeof(u32))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)in,
			   min_t(u32, in_len, sizeof(handle))))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&gb_etw_sessions_lock);
	s = gb_etw_sessions && handle ? gb_etw_find_session_locked(handle, NULL, 0, NULL) : NULL;
	/* EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING (0x10000000): single buffer stream */
	if (s && (s->log_file_mode & 0x10000000U))
		cpus = 1U;
	mutex_unlock(&gb_etw_sessions_lock);
	if (!s)
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user((void __user *)(uintptr_t)out, &cpus, sizeof(cpus)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(cpus);
	return STATUS_SUCCESS;
}

/* @own: a session that the caller knows of. If it is not among those that asked for the provider in general it is added. */
u32 gb_etw_targets(const u8 *guid, u8 level, u64 keyword, u16 own, struct gb_etw_target *targets, u32 room)
{
	struct gb_etw_enable_rec *er;
	unsigned long irq_flags;
	bool known = false;
	u32 n = 0;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	hash_for_each_possible(gb_etw_enables, er, node, gb_etw_guid_key(guid)) {
		if (!er->is_enabled || !er->logger_id || memcmp(er->guid, guid, GB_ETW_GUID_SIZE) != 0)
			continue;
		known |= er->logger_id == own;
		if (n < room && gb_etw_wanted(er->level, er->enable_property, er->match_any, er->match_all, level, keyword))
			targets[n++] = (struct gb_etw_target){ .session = er->logger_id, .property = er->enable_property };
	}
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	/* Enabled for this process alone: that has no record. */
	if (own && !known && n < room)
		targets[n++] = (struct gb_etw_target){ .session = own };
	return n;
}

u32 gb_etw_sessions_that_want(const u8 *guid, u8 level, u64 keyword, u16 *sessions, u32 room)
{
	struct gb_etw_target targets[8];
	const u32 n = gb_etw_targets(guid, level, keyword, 0, targets, min(room, (u32)ARRAY_SIZE(targets)));
	u32 i;

	for (i = 0; i < n; i++)
		sessions[i] = targets[i].session;
	return n;
}

void gb_etw_deliver(const u16 *sessions, u32 count, u8 *event, u32 len, s64 ago)
{
	u32 i;

	for (i = 0; i < count; i++)
		gb_etw_collect_event(sessions[i], event, len, ago);
}

/*
 * EtwEnumTraceGuidList (fn = 21 / 0x15): outputs deduplicated 16-byte GUIDs of
 * all registered ETW providers.
 */
static NTSTATUS gb_etw_enum_trace_guid_list(u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_registration *r;
	unsigned long irq_flags;
	u8 (*guids)[GB_ETW_GUID_SIZE] = NULL;
	u32 cap = 0, unique = 0, needed;

	*ret = 0;
	if (in_len != 0)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node)
		cap++;
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	if (cap == 0)
		return STATUS_SUCCESS;

	guids = kmalloc_array(cap, GB_ETW_GUID_SIZE, GFP_KERNEL);
	if (!guids)
		return STATUS_INSUFFICIENT_RESOURCES;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		u32 j;
		bool seen = false;

		for (j = 0; j < unique; j++) {
			if (memcmp(guids[j], r->guid, GB_ETW_GUID_SIZE) == 0) {
				seen = true;
				break;
			}
		}
		if (!seen && unique < cap) {
			memcpy(guids[unique], r->guid, GB_ETW_GUID_SIZE);
			unique++;
		}
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	needed = unique * GB_ETW_GUID_SIZE;
	*ret = needed;
	if (!out || out_len < needed) {
		kfree(guids);
		return STATUS_BUFFER_TOO_SMALL;
	}
	if (needed && copy_to_user((void __user *)(uintptr_t)out, guids, needed)) {
		kfree(guids);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(guids);
	return STATUS_SUCCESS;
}

/*
 * EtwReferenceTimeCode (fn = 25 / 0x19): in[4] = u32 LoggerId,
 * out[16] = ETW_REF_CLOCK { LARGE_INTEGER StartTime, StartPerfClock }.
 */
static NTSTATUS gb_etw_reference_time(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u32 logger_id = 0;
	s64 clock[2] = { 0, 0 };
	bool found = false;

	*ret = 0;
	if (!in || in_len != sizeof(logger_id) || !out || out_len != sizeof(clock))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&logger_id, (const void __user *)(uintptr_t)in, sizeof(logger_id)))
		return STATUS_ACCESS_VIOLATION;

	mutex_lock(&gb_etw_sessions_lock);
	if (gb_etw_sessions && logger_id > 0 && logger_id < GB_ETW_MAX_SESSIONS &&
	    gb_etw_sessions[logger_id].active) {
		clock[0] = gb_etw_sessions[logger_id].start_time_nt;
		clock[1] = gb_etw_sessions[logger_id].start_perf_clock;
		found = true;
	}
	mutex_unlock(&gb_etw_sessions_lock);

	if (!found)
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	if (copy_to_user((void __user *)(uintptr_t)out, clock, sizeof(clock)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(clock);
	return STATUS_SUCCESS;
}

/* EtwTrackBinaryCode (fn = 26 / 0x1a): 8B EtwRegistration handle */
static NTSTATUS gb_etw_track_binary(u64 in, u32 in_len, u32 *ret)
{
	u64 handle = 0;
	ACCESS_MASK granted = 0;
	PVOID object;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len != sizeof(handle))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type,
				       &object, &granted);
	if (st)
		return st;
	if (!(granted & GB_TRACELOG_REGISTER_GUIDS))
		st = STATUS_ACCESS_DENIED;
	gb_ob_dereference(object);
	return st;
}

/* EtwMaxPmcCounter (fn = 43 / 0x2b): 4-byte max hardware PMC counter count (0) */
static NTSTATUS gb_etw_max_pmc_counter(u64 out, u32 out_len, u32 *ret)
{
	u32 val = 0;

	*ret = 0;
	if (!out || out_len < sizeof(val))
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user((void __user *)(uintptr_t)out, &val, sizeof(val)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(val);
	return STATUS_SUCCESS;
}

/*
 * EtwQueryTraceGuid (fn = 22): input is 16-byte provider GUID; outputs
 * TRACE_GUID_INFO (8B) followed by TRACE_PROVIDER_INSTANCE_INFO (16B each).
 */
static NTSTATUS gb_etw_query_trace_guid(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u8 guid[GB_ETW_GUID_SIZE];
	struct gb_etw_registration *r;
	unsigned long irq_flags;
	u32 matched = 0, needed, i;
	u32 *pids = NULL;
	u8 *kout;

	*ret = 0;
	if (!in || in_len != sizeof(guid))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(guid, (const void __user *)(uintptr_t)in, sizeof(guid)))
		return STATUS_ACCESS_VIOLATION;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (memcmp(r->guid, guid, sizeof(guid)) == 0)
			matched++;
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	if (matched == 0)
		return STATUS_WMI_GUID_NOT_FOUND;

	needed = 8U + matched * 16U;
	*ret = needed;
	if (!out || out_len < needed)
		return STATUS_BUFFER_TOO_SMALL;

	pids = kcalloc(matched, sizeof(*pids), GFP_KERNEL);
	kout = kzalloc(needed, GFP_KERNEL);
	if (!pids || !kout) {
		kfree(pids);
		kfree(kout);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	i = 0;
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (i < matched && memcmp(r->guid, guid, sizeof(guid)) == 0)
			pids[i++] = r->owner_pid;
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	*(u32 *)(kout + 0) = i; /* InstanceCount */
	for (matched = 0; matched < i; matched++) {
		u32 off = 8U + matched * 16U;

		*(u32 *)(kout + off + 0) = (matched + 1U < i) ? 16U : 0U; /* NextOffset */
		*(u32 *)(kout + off + 4) = 0U;                            /* EnableCount */
		*(u32 *)(kout + off + 8) = pids[matched];                 /* Pid */
		*(u32 *)(kout + off + 12) = 1U;                           /* Flags = REGISTERED */
	}
	kfree(pids);
	if (copy_to_user((void __user *)(uintptr_t)out, kout, needed)) {
		kfree(kout);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(kout);
	return STATUS_SUCCESS;
}

/*
 * EtwEnumerateTraceGuids (fn = 23): outputs packed 36-byte TRACE_GUID_PROPERTIES
 * entries for all registered providers.
 */
static NTSTATUS gb_etw_enumerate_trace_guids(u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_guid_props {
		u8  guid[GB_ETW_GUID_SIZE];
		u32 guid_type;
		u32 logger_id;
		u32 enable_level;
		u32 enable_flags;
		u8  is_enable;
		u8  pad[3];
	};
	struct gb_etw_registration *r;
	struct gb_etw_guid_props *kout;
	unsigned long irq_flags;
	u32 count = 0, needed, i = 0;

	_Static_assert(sizeof(struct gb_etw_guid_props) == 36, "TRACE_GUID_PROPERTIES size");

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node)
		count++;
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	needed = count * (u32)sizeof(*kout);
	*ret = needed;
	if (needed == 0)
		return STATUS_SUCCESS;
	if (!out || out_len < needed)
		return STATUS_BUFFER_TOO_SMALL;

	kout = kcalloc(count, sizeof(*kout), GFP_KERNEL);
	if (!kout)
		return STATUS_INSUFFICIENT_RESOURCES;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (i < count) {
			memcpy(kout[i].guid, r->guid, sizeof(kout[i].guid));
			i++;
		}
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	needed = i * (u32)sizeof(*kout);
	*ret = needed;
	if (needed && copy_to_user((void __user *)(uintptr_t)out, kout, needed)) {
		kfree(kout);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(kout);
	return STATUS_SUCCESS;
}

/* NtTraceControl(ULONG, PVOID InBuffer, ULONG, PVOID OutBuffer, ULONG, PULONG ReturnLength) */
/* EVENT_TRACE_SESSION_SECURITY_INFORMATION, the descriptor follows */
struct session_security {
	u32 inner_class;
	u32 parts; /* SECURITY_INFORMATION */
	u64 session;
};
#define EVENT_TRACE_SESSION_SECURITY 4U

NTSTATUS gb_etw_query_information(const u64 *a)
{
	struct session_security ask;
	char guid[UUID_STRING_LEN + 1] = "";
	u8 *all, *parts;
	u32 bytes = 0;
	NTSTATUS st;

	if ((u32)a[2] < sizeof(ask.inner_class))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (get_user(ask.inner_class, (const u32 __user *)(uintptr_t)a[1]))
		return STATUS_ACCESS_VIOLATION;
	if (ask.inner_class != EVENT_TRACE_SESSION_SECURITY)
		return STATUS_INVALID_INFO_CLASS;
	if ((u32)a[2] < sizeof(ask))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (copy_from_user(&ask, (const void __user *)(uintptr_t)a[1], sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&gb_etw_sessions_lock);
	if (gb_etw_sessions && ask.session && ask.session < GB_ETW_MAX_SESSIONS && gb_etw_sessions[ask.session].active)
		snprintf(guid, sizeof(guid), "%pUl", gb_etw_sessions[ask.session].guid);
	mutex_unlock(&gb_etw_sessions_lock);
	if (!guid[0])
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	all = gb_wmi_security(guid, &bytes);
	parts = all ? gb_se_parts_of_sd(all, ask.parts, &bytes) : NULL;
	kfree(all);
	if (!parts)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_etw_put_length(a[3], sizeof(ask) + bytes);
	if (NT_SUCCESS(st) && (u32)a[2] < sizeof(ask) + bytes)
		st = STATUS_BUFFER_TOO_SMALL;
	if (NT_SUCCESS(st) && copy_to_user((void __user *)(uintptr_t)(a[1] + sizeof(ask)), parts, bytes))
		st = STATUS_ACCESS_VIOLATION;
	kfree(parts);
	return st;
}

NTSTATUS gb_svc_NtTraceControl(const u64 *a)
{
	u32 fn = (u32)a[0] & ~GB_ETW_NARROW_CALL, in_len = (u32)a[2], out_len = (u32)a[4], ret = 0;
	const bool narrow = (u32)a[0] & GB_ETW_NARROW_CALL;
	NTSTATUS st;

	switch (fn) {
	case GB_ETW_START_LOGGER:
	case GB_ETW_STOP_LOGGER:
	case GB_ETW_QUERY_LOGGER:
	case GB_ETW_UPDATE_LOGGER:
	case GB_ETW_FLUSH_LOGGER:
	case GB_ETW_INCREMENT_LOGGER_FILE:
	case GB_ETW_CONVERT_TO_REALTIME:
		st = gb_etw_logger_control(fn, a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_REALTIME_CONNECT:
		st = gb_etw_reader_connect(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_REALTIME_DISCONNECT:
		st = gb_etw_reader_disconnect(a[1], in_len);
		break;
	case GB_ETW_ADD_NOTIFICATION_EVENT:
		st = gb_etw_add_notification_event(narrow, a[1], in_len);
		break;
	case GB_ETW_REGISTER_GUIDS:
		st = gb_etw_register(narrow, a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_RECEIVE_NOTIFICATIONS:
		st = gb_etw_receive_notification(narrow, in_len, a[3], out_len, &ret);
		if (st == STATUS_NO_MORE_ENTRIES)
			return st; /* the length stays as it was */
		break;
	case GB_ETW_SEND_DATA_BLOCK:
		st = gb_etw_send_data_block(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_SEND_REPLY_DATA_BLOCK:
		st = gb_etw_send_answer(a[1], in_len);
		break;
	case GB_ETW_RECV_REPLY_DATA_BLOCK:
		st = gb_etw_receive_answer(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_ENUM_TRACE_GUID_LIST:
		st = gb_etw_enum_trace_guid_list(in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_QUERY_TRACE_GUID:
		st = gb_etw_query_trace_guid(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_ENUMERATE_TRACE_GUIDS:
		st = gb_etw_enumerate_trace_guids(a[3], out_len, &ret);
		break;
	case GB_ETW_REFERENCE_TIME:
		st = gb_etw_reference_time(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_TRACK_BINARY:
		st = gb_etw_track_binary(a[1], in_len, &ret);
		break;
	case GB_ETW_ACTIVITY_ID_CREATE:
		st = gb_etw_activity_id(a[3], out_len, &ret);
		break;
	case GB_ETW_SET_PROVIDER_TRAITS:
		st = gb_etw_set_traits(a[1], in_len, &ret);
		break;
	case GB_ETW_USE_DESCRIPTOR_TYPE:
		st = gb_etw_use_descriptor_type(a[1], in_len, out_len, &ret);
		break;
	case GB_ETW_ENUM_TRACE_GROUP_LIST:
		ret = 0;
		st = STATUS_SUCCESS;
		break;
	case GB_ETW_GET_TRACE_GROUP_INFO:
		ret = 0;
		st = (!a[1] || in_len != GB_ETW_GUID_SIZE) ?
		     STATUS_INVALID_PARAMETER : STATUS_WMI_GUID_NOT_FOUND;
		break;
	case GB_ETW_MAX_LOGGERS:
		st = gb_etw_max_loggers(a[3], out_len, &ret);
		break;
	case GB_ETW_MAX_PMC_COUNTER:
		st = gb_etw_max_pmc_counter(a[3], out_len, &ret);
		break;
	case GB_ETW_QUERY_USED_PROC_COUNT:
		st = gb_etw_query_used_proc_count(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_SET_DISALLOW_LIST:
		st = gb_etw_set_disallow_list(a[1], in_len);
		break;
	case GB_ETW_GET_DISALLOW_LIST:
		st = gb_etw_get_disallow_list(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_SET_BINARY_TRACKING:
		st = gb_etw_set_binary_tracking(a[1], in_len);
		break;
	case GB_ETW_GET_PMC_SESSIONS:
		ret = 0;
		st = STATUS_SUCCESS;
		break;
	case GB_ETW_UNREGISTER_REG:
		st = gb_etw_unregister_reg(a[1], in_len, &ret);
		break;
	case GB_ETW_REGISTER_SECURITY_PROV:
		/* LSA's audit subsystem announces itself; the kernel records nothing more */
		st = STATUS_SUCCESS;
		break;
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[etw]: unhandled NtTraceControl fn=%u (0x%x) in=%u out=%u\n",
					    fn, fn, in_len, out_len);
		return STATUS_NOT_SUPPORTED;
	}
	if (gb_etw_put_length(a[5], ret))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

static const struct gb_object_type_initializer gb_etw_registration_init = {
	.Length = sizeof(struct gb_object_type_initializer),
	.GenericMapping = { GB_ETW_GENERIC_READ, GB_ETW_GENERIC_WRITE, GB_ETW_GENERIC_EXECUTE,
			    GB_ETW_GENERIC_ALL },
	.ValidAccessMask = GB_ETW_GENERIC_ALL,
};

static int gb_etw_hex_val(WCHAR c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static bool gb_etw_parse_guid_w(const WCHAR *w, u32 chars, u8 out[GB_ETW_GUID_SIZE])
{
	static const u8 order[16] = {
		3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15
	};
	u8 raw[16];
	u32 i, n = 0;

	for (i = 0; i < chars && n < 32; i++) {
		int v = gb_etw_hex_val(w[i]);

		if (v < 0)
			continue;
		if ((n & 1U) == 0)
			raw[n / 2] = (u8)(v * 16);
		else
			raw[n / 2] |= (u8)v;
		n++;
	}
	if (n != 32)
		return false;
	for (i = 0; i < 16; i++)
		out[i] = raw[order[i]];
	return true;
}

static bool gb_etw_reg_read_u32(HANDLE key, const WCHAR *val_name, u32 *out_val)
{
	u8 buf[32];
	u32 needed = 0;
	size_t nchars = 0;
	NTSTATUS st;

	while (val_name[nchars])
		nchars++;
	/* KeyValuePartialInformation (2): TitleIndex(0), Type(4), DataLength(8), Data(12) */
	st = gb_cm_query_value(key, val_name, nchars, 2, buf, sizeof(buf), &needed);
	if (!NT_SUCCESS(st) || needed < 16)
		return false;
	if (*(u32 *)(buf + 4) != 4 || *(u32 *)(buf + 8) < 4)
		return false;
	*out_val = *(u32 *)(buf + 12);
	return true;
}

static bool gb_etw_reg_read_wstr(HANDLE key, const WCHAR *val_name, WCHAR *out_w,
				 u16 cap_chars, u16 *out_chars)
{
	u8 *buf;
	u32 needed = 0, type, dlen;
	size_t nchars = 0;
	u16 chars;
	NTSTATUS st;

	*out_chars = 0;
	out_w[0] = 0;
	while (val_name[nchars])
		nchars++;
	buf = kmalloc(600, GFP_KERNEL);
	if (!buf)
		return false;
	st = gb_cm_query_value(key, val_name, nchars, 2, buf, 600, &needed);
	if (!NT_SUCCESS(st) || needed < 12) {
		kfree(buf);
		return false;
	}
	type = *(u32 *)(buf + 4);
	dlen = *(u32 *)(buf + 8);
	if ((type != 1 && type != 2) || dlen < 2 || 12 + dlen > 600) {
		kfree(buf);
		return false;
	}
	chars = (u16)(dlen / sizeof(WCHAR));
	if (chars > cap_chars)
		chars = cap_chars;
	memcpy(out_w, buf + 12, chars * sizeof(WCHAR));
	kfree(buf);
	while (chars > 0 && out_w[chars - 1] == 0)
		chars--;
	out_w[chars] = 0;
	*out_chars = chars;
	return chars > 0;
}

/* A keyword mask: REG_QWORD, REG_BINARY or REG_DWORD */
static u64 gb_etw_reg_read_mask(HANDLE key, const WCHAR *name)
{
	u8 buf[32];
	u32 needed = 0, size;
	size_t chars = 0;
	u64 mask = 0;

	while (name[chars])
		chars++;
	/* KeyValuePartialInformation: TitleIndex(0), Type(4), DataLength(8), Data(12) */
	if (!NT_SUCCESS(gb_cm_query_value(key, name, chars, 2, buf, sizeof(buf), &needed)) ||
	    needed < 12)
		return 0;
	size = *(const u32 *)(buf + 8);
	if (size == sizeof(u32) || size == sizeof(u64))
		memcpy(&mask, buf + 12, size);
	return mask;
}

static void gb_etw_enable_at_boot(HANDLE key, const u8 guid[GB_ETW_GUID_SIZE], u16 logger_id)
{
	u8 notif[GB_ETW_NOTIF_ENABLE_SIZE] = { };
	struct gb_etw_wish w = { .logger_id = logger_id };
	u32 val = 0, asked_level;
	u64 asked_any;

	if (!gb_etw_reg_read_u32(key, L"Enabled", &val) || !val)
		return;
	if (gb_etw_reg_read_u32(key, L"EnableLevel", &val))
		w.level = (u8)val;
	if (gb_etw_reg_read_u32(key, L"EnableProperty", &val))
		w.property = val;
	w.match_any = gb_etw_reg_read_mask(key, L"MatchAnyKeyword");
	w.match_all = gb_etw_reg_read_mask(key, L"MatchAllKeyword");
	asked_level = w.level;
	asked_any = w.match_any;
	gb_etw_normalize_wish(&w);

	*(u32 *)(notif + GB_ETW_NOTIF_TYPE) = GB_ETW_NOTIF_ENABLE;
	*(u32 *)(notif + GB_ETW_NOTIF_SIZE) = sizeof(notif);
	*(u32 *)(notif + GB_ETW_NOTIF_SOURCE_PID) = GB_PS_SYSTEM_PROCESS_ID;
	memcpy(notif + GB_ETW_NOTIF_GUID, guid, GB_ETW_GUID_SIZE);
	gb_etw_put_wish(notif, sizeof(notif), &w);
	*(u16 *)(notif + GB_ETW_NOTIF_LOGGER) = logger_id;
	*(u16 *)(notif + GB_ETW_NOTIF_OLD_LOGGER) = logger_id;
	notif[GB_ETW_NOTIF_OLD_LEVEL] = (u8)asked_level;
	*(u32 *)(notif + GB_ETW_NOTIF_OLD_FLAGS) = (u32)asked_any;
	*(u32 *)(notif + GB_ETW_NOTIF_OLD_ENABLED) = 1U;
	gb_etw_record_enable(guid, GB_PS_SYSTEM_PROCESS_ID, logger_id, 1, w.level, w.property,
			     w.match_any, w.match_all, notif, sizeof(notif));
}

/* The subkeys of a boot-time session are the providers it enables, by GUID. */
static u32 gb_etw_enable_providers_at_boot(HANDLE session, u16 logger_id)
{
	const u32 room = 600;
	u8 *info = kmalloc(room, GFP_KERNEL);
	u32 i, enabled = 0;

	for (i = 0; info; i++) {
		u8 guid[GB_ETW_GUID_SIZE];
		const WCHAR *name = (const WCHAR *)(info + 16);
		u32 needed = 0, chars;
		HANDLE key = NULL;

		/* KeyBasicInformation: LastWriteTime(0), TitleIndex(8), NameLength(12), Name(16) */
		if (!NT_SUCCESS(gb_cm_enumerate_key(session, i, 0, info, room, &needed)))
			break;
		chars = *(const u32 *)(info + 12) / sizeof(WCHAR);
		if (needed < 16 || chars > (room - 16) / sizeof(WCHAR) ||
		    !gb_etw_parse_guid_w(name, chars, guid) ||
		    !NT_SUCCESS(gb_cm_open_key(session, name, chars,
					       GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE, &key)))
			continue;
		gb_etw_enable_at_boot(key, guid, logger_id);
		gb_ob_close_handle(key);
		enabled++;
	}
	kfree(info);
	return enabled;
}

/*
 * Start all AutoLogger ETW sessions configured with Start=1 under
 * HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger (ntoskrnl!EtwpInitializeAutoLoggers).
 */
void gb_etw_boot(void)
{
	static const WCHAR auto_path[] =
		L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\WMI\\Autologger";
	HANDLE root = NULL;
	u8 *enum_buf;
	u32 idx, started = 0, providers = 0;
	size_t root_chars = 0;

	if (!gb_etw_sessions)
		return;
	while (auto_path[root_chars])
		root_chars++;
	{
		NTSTATUS ost = gb_cm_open_key(NULL, auto_path, root_chars,
					      GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
					      &root);
		if (!NT_SUCCESS(ost))
			return;
	}

	enum_buf = kmalloc(600, GFP_KERNEL);
	if (!enum_buf) {
		gb_ob_close_handle(root);
		return;
	}

	gb_etw_end_all(); /* those of a Windows that did not end by itself */
	mutex_lock(&gb_etw_sessions_lock);
	memset(gb_etw_sessions, 0, GB_ETW_MAX_SESSIONS * sizeof(*gb_etw_sessions));
	mutex_unlock(&gb_etw_sessions_lock);

	for (idx = 0; ; idx++) {
		u32 needed = 0, name_len, start_val = 0, val = 0;
		u16 name_chars, wchars = 0;
		WCHAR name_w[GB_ETW_MAX_NAME_CHARS + 1];
		WCHAR tmp_w[GB_ETW_MAX_NAME_CHARS + 1];
		HANDLE sub = NULL;
		u8 guid[GB_ETW_GUID_SIZE];
		bool have_guid = false;
		u32 i, free_id = 0;
		NTSTATUS st;

		/* KeyBasicInformation (0): LastWriteTime(0), TitleIndex(8), NameLength(12), Name(16) */
		st = gb_cm_enumerate_key(root, idx, 0, enum_buf, 600, &needed);
		if (!NT_SUCCESS(st))
			break;
		if (needed < 16)
			continue;
		name_len = *(u32 *)(enum_buf + 12);
		if (name_len < 2 || 16 + name_len > 600)
			continue;
		name_chars = (u16)min_t(u32, name_len / sizeof(WCHAR), GB_ETW_MAX_NAME_CHARS);
		memcpy(name_w, enum_buf + 16, name_chars * sizeof(WCHAR));
		name_w[name_chars] = 0;

		if (!NT_SUCCESS(gb_cm_open_key(root, name_w, name_chars,
					       GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
					       &sub)))
			continue;
		if (!gb_etw_reg_read_u32(sub, L"Start", &start_val) || start_val == 0) {
			gb_ob_close_handle(sub);
			continue;
		}

		memset(guid, 0, sizeof(guid));
		if (gb_etw_reg_read_wstr(sub, L"Guid", tmp_w, GB_ETW_MAX_NAME_CHARS, &wchars))
			have_guid = gb_etw_parse_guid_w(tmp_w, wchars, guid);

		mutex_lock(&gb_etw_sessions_lock);
		if (gb_etw_sessions && !gb_etw_find_session_locked(0, name_w, name_chars, NULL)) {
			for (i = 1; i < GB_ETW_MAX_SESSIONS; i++) {
				if (!gb_etw_sessions[i].active) {
					free_id = i;
					break;
				}
			}
			if (free_id) {
				struct gb_etw_session *s = &gb_etw_sessions[free_id];

				memset(s, 0, sizeof(*s));
				s->active = true;
				s->logger_id = (u16)free_id;
				s->handle = (u64)free_id;
				if (have_guid)
					memcpy(s->guid, guid, GB_ETW_GUID_SIZE);
				else
					get_random_bytes(s->guid, GB_ETW_GUID_SIZE);
				s->client_context = gb_etw_reg_read_u32(sub, L"ClockType", &val) &&
						    val >= 1 && val <= 3 ? val : 1;
				s->buffer_size_kb = gb_etw_reg_read_u32(sub, L"BufferSize", &val) &&
						    val > 0 ? val : 64;
				s->min_buffers = gb_etw_reg_read_u32(sub, L"MinimumBuffers", &val) &&
						 val > 0 ? val : 2;
				s->max_buffers = gb_etw_reg_read_u32(sub, L"MaximumBuffers", &val) &&
						 val >= s->min_buffers ? val : s->min_buffers + 2;
				if (gb_etw_reg_read_u32(sub, L"LogFileMode", &val))
					s->log_file_mode = val;
				if (gb_etw_reg_read_u32(sub, L"FlushTimer", &val))
					s->flush_timer = val;
				if (gb_etw_reg_read_u32(sub, L"MaxFileSize", &val))
					s->max_file_size = val;
				s->num_buffers = s->min_buffers;
				s->free_buffers = s->min_buffers;
				s->owner_pid = GB_PS_SYSTEM_PROCESS_ID;
				s->start_time_nt = (s64)(ktime_get_real_ns() / 100ULL +
							 GB_ETW_NT_EPOCH_BIAS_100NS);
				s->start_perf_clock = (s64)(ktime_get_ns() / 100ULL);
				memcpy(s->name, name_w, (name_chars + 1) * sizeof(WCHAR));
				s->name_chars = name_chars;
				if (gb_etw_reg_read_wstr(sub, L"FileName", tmp_w,
							 GB_ETW_MAX_NAME_CHARS, &wchars)) {
					memcpy(s->log_file, tmp_w, (wchars + 1) * sizeof(WCHAR));
					s->log_file_chars = wchars;
				}
				/* The drive may not be there yet, and a session without its file still has its buffers. */
				s->log_file_mode |= ETW_MODE_OPEN_LATER;
				if (NT_SUCCESS(gb_etw_begin(s)))
					started++;
				else
					free_id = 0;
			}
		}
		mutex_unlock(&gb_etw_sessions_lock);
		if (free_id)
			providers += gb_etw_enable_providers_at_boot(sub, (u16)free_id);
		gb_ob_close_handle(sub);
	}

	kfree(enum_buf);
	gb_ob_close_handle(root);
	pr_info("glassbone: ETW AutoLoggers started (%u sessions, %u providers)\n", started,
		providers);
	gb_etw_sessions_changed();
}

static void gb_etw_registration_delete(PVOID obj)
{
	struct gb_etw_registration *reg = obj;
	unsigned long irq_flags;

	if (!reg)
		return;
	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	if (!list_empty(&reg->reg_node))
		list_del_init(&reg->reg_node);
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
	gb_etw_registration_leaves(reg);
}

int gb_etw_init(void)
{
	struct gb_ob_native_procs procs = {
		.delete_proc = gb_etw_registration_delete,
	};

	gb_etw_sessions = kvcalloc(GB_ETW_MAX_SESSIONS, sizeof(*gb_etw_sessions), GFP_KERNEL);
	if (!gb_etw_sessions)
		return -ENOMEM;
	if (gb_ob_create_type(L"EtwRegistration", &gb_etw_registration_init, &procs,
			      &gb_etw_registration_type)) {
		kvfree(gb_etw_sessions);
		gb_etw_sessions = NULL;
		return -ENOMEM;
	}
	if (gb_etw_reader_init() || gb_etw_collect_init()) {
		kvfree(gb_etw_sessions);
		gb_etw_sessions = NULL;
		gb_etw_registration_type = NULL;
		return -ENOMEM;
	}
	if (gb_etw_drivers_init()) {
		kvfree(gb_etw_sessions);
		gb_etw_sessions = NULL;
		return -ENOMEM;
	}
	return 0;
}

void gb_etw_exit(void)
{
	HLIST_HEAD(dead_enables);
	struct hlist_node *entmp;
	int bkt;
	struct gb_etw_enable_rec *er;
	unsigned long irq_flags;

	gb_etw_drivers_exit();
	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	hash_for_each_safe(gb_etw_enables, bkt, entmp, er, node) {
		hash_del(&er->node);
		hlist_add_head(&er->node, &dead_enables);
	}
	gb_etw_enables_count = 0;
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	hlist_for_each_entry_safe(er, entmp, &dead_enables, node)
		kfree(er);

	gb_etw_end_all();
	mutex_lock(&gb_etw_sessions_lock);
	kvfree(gb_etw_sessions);
	gb_etw_sessions = NULL;
	mutex_unlock(&gb_etw_sessions_lock);
	gb_etw_registration_type = NULL;
	gb_etw_collect_exit();
}
