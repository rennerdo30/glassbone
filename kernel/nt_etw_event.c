// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtTraceEvent: an event of a program becomes a record in the buffers of the sessions that want it (nt_etw_collect.h).
 *
 * There are three kinds of records, each with its own header: events of registered providers (EVENT_HEADER), the older events of
 * TraceEvent (EVENT_TRACE_HEADER) and messages for developers (MESSAGE_TRACE_HEADER, TraceMessage). The last two name the session.
 * Behind an EVENT_HEADER come extra items: what a TraceLogging provider says about its fields, and what the session wants to know in
 * addition, for example the user (EVENT_HEADER_EXTENDED_DATA_ITEM).
 */
#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "nt_caller.h"
#include "nt_etw.h"
#include "nt_etw_collect.h"
#include "nt_etw_notify.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_services.h"

#define MOST_EVENT      0xFFFFU  /* the size of an event has 16 bits */
#define MOST_PIECES     128U
#define STATUS_INTEGER_OVERFLOW ((NTSTATUS)0xC0000095L) /* ERROR_ARITHMETIC_OVERFLOW: too large for any session */
#define MOST_MOF_FIELDS 16U
#define LAST_SESSION    (GB_ETW_MAX_SESSIONS - 1U)

/* The kinds of NtTraceEvent (ETW_NT_FLAGS_TRACE_...) */
#define KIND_MASK           0x0000FF00U
#define KIND_OLD_EVENT      0x00000100U
#define KIND_MESSAGE        0x00000200U
#define KIND_EVENT          0x00000300U
#define KIND_EVENT_OF_GUID  0x00000700U /* the handle is a pointer to the provider's GUID */

/* The marker of a record: a trace, an event, and which header */
#define MARK_EVENT          0xC013U /* EVENT_HEADER of a 64-bit program */
#define MARK_OLD_EVENT      0xC014U
#define MARK_MESSAGE        0x9000U
#define MESSAGE_FROM_USER   0x0040U

/* EVENT_HEADER */
struct event_header {
	u16 bytes;
	u16 marker;
	u16 flags;
	u16 property;
	u32 thread, process;
	s64 time;
	GUID provider;
	struct event_what {
		u16 id;
		u8  version, channel, level, opcode;
		u16 task;
		u64 keyword;
	} what;
	u64 processor_time;
	GUID activity;
};
static_assert(sizeof(struct event_header) == 80);
#define EVENT_HAS_ITEMS     0x0001U
#define EVENT_NO_CPU_TIME   0x0010U
#define EVENT_IS_64_BIT     0x0040U

/* What ntdll hands over */
struct event_request {
	struct event_header head;
	u32 unknown;
	u32 pieces;
	u64 piece_list;
	u64 related;   /* GUID of the activity that started this one */
	u64 rest[2];
};
static_assert(sizeof(struct event_request) == 120);

/* EVENT_DATA_DESCRIPTOR */
struct piece {
	u64 at;
	u32 bytes;
	u8  type;
	u8  reserved[3];
};
#define PIECE_DATA          0U
#define PIECE_EVENT_SCHEMA  1U
#define PIECE_PROVIDER      2U
#define PIECE_TIME          3U

/* EVENT_HEADER_EXTENDED_DATA_ITEM as it is in a buffer, the data follows */
struct item {
	u16 bytes;     /* with this header, a multiple of 8 */
	u16 type;
	u16 more;      /* bit 0: another one follows */
	u16 data_bytes;
};
#define ITEM_RELATED        1U
#define ITEM_USER           2U
#define ITEM_WINDOWS_SESSION 3U
#define ITEM_EVENT_SCHEMA   11U
#define ITEM_PROVIDER       12U
#define ITEM_PROCESS_START  13U

/* EVENT_ENABLE_PROPERTY_... */
#define WANTS_USER          0x01U
#define WANTS_SESSION       0x02U
#define WANTS_PROCESS_START 0x80U

/* EVENT_TRACE_HEADER */
struct old_header {
	u16 bytes;
	u8  type, flags;
	u8  event_type, level;
	u16 version;
	u32 thread, process;
	s64 time;
	union { GUID guid; u64 guid_at; };
	u32 context;
	u32 wnode_flags;
};
static_assert(sizeof(struct old_header) == 48);
#define GUID_IS_POINTER     0x00080000U
#define DATA_IS_POINTERS    0x00100000U

/* MESSAGE_TRACE_USER */
struct message_request {
	u16 bytes;
	u8  reserved, version;
	u16 number, options;
	GUID guid;
	u32 flags;
	u32 data_bytes;
	u64 data;
};
static_assert(sizeof(struct message_request) == 40);
#define MESSAGE_NUMBERED    0x01U
#define MESSAGE_HAS_GUID    0x02U
#define MESSAGE_COMPONENT   0x04U
#define MESSAGE_TIME        0x08U
#define MESSAGE_WHO         0x20U
#define MESSAGE_ROOM        48U /* of all of these */

struct record {
	u8 *data;
	u32 used, room;
	u32 last_item; /* 0: none */
};

static bool start_record(struct record *r, u32 bytes)
{
	r->room = ALIGN(bytes, 8U);
	r->used = 0;
	r->last_item = 0;
	r->data = kvzalloc(r->room, GFP_KERNEL);
	return r->data;
}

static u32 item_room(u32 bytes)
{
	return bytes ? ALIGN(sizeof(struct item) + bytes, 8U) : 0;
}

/* @from: in the kernel, or @user in the program */
static bool add_item(struct record *r, u16 type, const void *from, u64 user, u32 bytes)
{
	struct item *i = (struct item *)(r->data + r->used);

	if (!bytes)
		return true;
	if (WARN_ON_ONCE(r->used + item_room(bytes) > r->room))
		return false;
	if (from)
		memcpy(i + 1, from, bytes);
	else if (copy_from_user(i + 1, (const void __user *)(uintptr_t)user, bytes))
		return false;
	*i = (struct item){ .bytes = item_room(bytes), .type = type, .data_bytes = bytes };
	if (r->last_item)
		((struct item *)(r->data + r->last_item))->more = 1;
	else
		((struct event_header *)r->data)->flags |= EVENT_HAS_ITEMS;
	r->last_item = r->used;
	r->used += i->bytes;
	return true;
}

static u32 windows_session(void)
{
	const PEPROCESS process = gb_ps_current_process();

	return process ? gb_ps_process_session_id(process) : 0;
}

/* The event as a session with @property wants it */
static NTSTATUS make_event(const struct event_request *ask, const struct piece *pieces, const GUID *provider, u32 property, struct record *r)
{
	u32 data = 0, schema = 0, traits = 0, extra = 0, i, sid_bytes = 0, total;
	const struct piece *schema_piece = NULL, *traits_piece = NULL;
	const PEPROCESS process = gb_ps_current_process();
	struct event_header *h;
	u8 sid[GB_SE_SID_ROOM];
	GUID related;
	u64 start;
	u32 session;

	for (i = 0; i < ask->pieces; i++) {
		if (pieces[i].bytes > MOST_EVENT)
			return STATUS_INTEGER_OVERFLOW;
		if (pieces[i].type == PIECE_DATA) {
			data += pieces[i].bytes;
		} else if (pieces[i].type == PIECE_EVENT_SCHEMA && !schema_piece) {
			schema_piece = &pieces[i];
			schema = pieces[i].bytes;
		} else if (pieces[i].type == PIECE_PROVIDER && !traits_piece) {
			traits_piece = &pieces[i];
			traits = pieces[i].bytes;
		}
	}
	if (ask->related) {
		if (copy_from_user(&related, (const void __user *)(uintptr_t)ask->related, sizeof(related)))
			return STATUS_ACCESS_VIOLATION;
		extra += item_room(sizeof(related));
	}
	if (property & WANTS_USER) {
		sid_bytes = gb_se_current_user_sid(sid, sizeof(sid));
		extra += item_room(sid_bytes);
	}
	if (property & WANTS_SESSION)
		extra += item_room(sizeof(session));
	if ((property & WANTS_PROCESS_START) && process)
		extra += item_room(sizeof(start));
	total = sizeof(*h) + item_room(traits) + item_room(schema) + extra + data;
	if (total > MOST_EVENT)
		return STATUS_INTEGER_OVERFLOW;
	if (!start_record(r, total))
		return STATUS_INSUFFICIENT_RESOURCES;

	h = (struct event_header *)r->data;
	*h = ask->head;
	h->bytes = (u16)total;
	h->marker = MARK_EVENT;
	h->flags = (h->flags & ~EVENT_HAS_ITEMS) | EVENT_IS_64_BIT | EVENT_NO_CPU_TIME;
	h->thread = (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
	h->process = gb_etw_cur_pid();
	h->provider = *provider;
	r->used = sizeof(*h);

	if (ask->related && !add_item(r, ITEM_RELATED, &related, 0, sizeof(related)))
		return STATUS_ACCESS_VIOLATION;
	(void)add_item(r, ITEM_USER, sid, 0, sid_bytes);
	if (property & WANTS_SESSION) {
		session = windows_session();
		(void)add_item(r, ITEM_WINDOWS_SESSION, &session, 0, sizeof(session));
	}
	if ((property & WANTS_PROCESS_START) && process) {
		start = gb_ps_start_key(process);
		(void)add_item(r, ITEM_PROCESS_START, &start, 0, sizeof(start));
	}
	if ((traits_piece && !add_item(r, ITEM_PROVIDER, NULL, traits_piece->at, traits)) ||
	    (schema_piece && !add_item(r, ITEM_EVENT_SCHEMA, NULL, schema_piece->at, schema)))
		return STATUS_ACCESS_VIOLATION;
	for (i = 0; i < ask->pieces; i++) {
		if (pieces[i].type != PIECE_DATA || !pieces[i].bytes)
			continue;
		if (copy_from_user(r->data + r->used, (const void __user *)(uintptr_t)pieces[i].at, pieces[i].bytes))
			return STATUS_ACCESS_VIOLATION;
		r->used += pieces[i].bytes;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS trace_event(u64 handle, bool by_guid, u32 bytes, u64 fields)
{
	struct gb_etw_target targets[GB_ETW_MAX_SESSIONS];
	struct event_request ask = { };
	struct gb_etw_registration *reg;
	struct piece *pieces = NULL;
	struct record r = { };
	GUID provider;
	u16 own = 0;
	u32 n, i;
	NTSTATUS st;

	if (bytes != sizeof(ask))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ask, (const void __user *)(uintptr_t)fields, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.pieces > MOST_PIECES)
		return STATUS_INVALID_PARAMETER;
	if (by_guid) {
		if (copy_from_user(&provider, (const void __user *)(uintptr_t)handle, sizeof(provider)))
			return STATUS_ACCESS_VIOLATION;
	} else {
		st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, gb_etw_registration_type, (PVOID *)&reg, NULL);
		if (!NT_SUCCESS(st))
			return st;
		memcpy(&provider, reg->guid, sizeof(provider));
		if (READ_ONCE(reg->enabled) && gb_etw_wanted(READ_ONCE(reg->enable_level), READ_ONCE(reg->enable_property), READ_ONCE(reg->match_any),
							     READ_ONCE(reg->match_all), ask.head.what.level, ask.head.what.keyword))
			own = READ_ONCE(reg->logger_id);
		gb_ob_dereference(reg);
	}
	n = gb_etw_targets((const u8 *)&provider, ask.head.what.level, ask.head.what.keyword, own, targets, ARRAY_SIZE(targets));
	if (!n)
		return STATUS_SUCCESS;
	if (ask.pieces) {
		pieces = kvmalloc_array(ask.pieces, sizeof(*pieces), GFP_KERNEL);
		if (!pieces)
			return STATUS_INSUFFICIENT_RESOURCES;
		if (copy_from_user(pieces, (const void __user *)(uintptr_t)ask.piece_list, ask.pieces * sizeof(*pieces))) {
			kvfree(pieces);
			return STATUS_ACCESS_VIOLATION;
		}
	}
	st = STATUS_SUCCESS;
	for (i = 0; i < n && NT_SUCCESS(st); i++) {
		if (!r.data || targets[i].property != targets[i - 1].property) {
			kvfree(r.data);
			r.data = NULL;
			st = make_event(&ask, pieces, &provider, targets[i].property, &r);
		}
		if (NT_SUCCESS(st))
			gb_etw_collect_event(targets[i].session, r.data, r.room, 0);
	}
	kvfree(r.data);
	kvfree(pieces);
	return st;
}

/* TraceEvent: @handle is that of the session, whose number is in the lowest bits. */
static NTSTATUS trace_old_event(u64 handle, u32 bytes, u64 fields)
{
	struct { u64 at; u32 bytes, type; } parts[MOST_MOF_FIELDS];
	struct old_header ask, *h;
	struct record r = { };
	u32 count = 0, data = 0, i;
	NTSTATUS st = STATUS_SUCCESS;

	if (bytes < sizeof(ask) || bytes > MOST_EVENT)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ask, (const void __user *)(uintptr_t)fields, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if ((ask.wnode_flags & GUID_IS_POINTER) && copy_from_user(&ask.guid, (const void __user *)(uintptr_t)ask.guid_at, sizeof(ask.guid)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.wnode_flags & DATA_IS_POINTERS) {
		count = (bytes - sizeof(ask)) / sizeof(parts[0]);
		if (count > MOST_MOF_FIELDS)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(parts, (const void __user *)(uintptr_t)(fields + sizeof(ask)), count * sizeof(parts[0])))
			return STATUS_ACCESS_VIOLATION;
		for (i = 0; i < count; i++) {
			if (parts[i].bytes > MOST_EVENT - sizeof(ask) - data)
				return STATUS_INTEGER_OVERFLOW;
			data += parts[i].bytes;
		}
	} else {
		data = bytes - sizeof(ask);
	}
	if (!start_record(&r, sizeof(ask) + data))
		return STATUS_INSUFFICIENT_RESOURCES;
	h = (struct old_header *)r.data;
	*h = ask;
	h->bytes = (u16)(sizeof(ask) + data);
	h->type = MARK_OLD_EVENT & 0xFFU;
	h->flags = MARK_OLD_EVENT >> 8;
	h->thread = (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
	h->process = gb_etw_cur_pid();
	h->context = 0;
	h->wnode_flags = 0;
	r.used = sizeof(ask);
	if (!(ask.wnode_flags & DATA_IS_POINTERS)) {
		if (copy_from_user(r.data + r.used, (const void __user *)(uintptr_t)(fields + sizeof(ask)), data))
			st = STATUS_ACCESS_VIOLATION;
	}
	for (i = 0; i < count && NT_SUCCESS(st); i++) {
		if (parts[i].bytes && copy_from_user(r.data + r.used, (const void __user *)(uintptr_t)parts[i].at, parts[i].bytes))
			st = STATUS_ACCESS_VIOLATION;
		r.used += parts[i].bytes;
	}
	if (NT_SUCCESS(st))
		gb_etw_collect_event((u16)(handle & LAST_SESSION), r.data, r.room, 0);
	kvfree(r.data);
	return st;
}

static void put_field(struct record *r, const void *from, u32 bytes)
{
	memcpy(r->data + r->used, from, bytes);
	r->used += bytes;
}

static NTSTATUS trace_message(u64 handle, u32 bytes, u64 fields)
{
	static atomic_t numbers[GB_ETW_MAX_SESSIONS];
	const u32 session = handle & LAST_SESSION;
	struct message_request ask;
	struct record r = { };
	u32 who[2], number;
	u16 *h;
	NTSTATUS st = STATUS_SUCCESS;

	if (bytes < sizeof(ask))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ask, (const void __user *)(uintptr_t)fields, sizeof(ask)))
		return STATUS_ACCESS_VIOLATION;
	if (ask.data_bytes > MOST_EVENT - MESSAGE_ROOM)
		return STATUS_INTEGER_OVERFLOW;
	if (!start_record(&r, MESSAGE_ROOM + ask.data_bytes))
		return STATUS_INSUFFICIENT_RESOURCES;
	h = (u16 *)r.data;
	h[1] = MARK_MESSAGE | MESSAGE_FROM_USER;
	h[2] = ask.number;
	h[3] = (u16)ask.flags;
	r.used = 4 * sizeof(*h);
	if (ask.flags & MESSAGE_NUMBERED) {
		number = atomic_inc_return(&numbers[session]);
		put_field(&r, &number, sizeof(number));
	}
	if (ask.flags & MESSAGE_HAS_GUID)
		put_field(&r, &ask.guid, sizeof(ask.guid));
	else if (ask.flags & MESSAGE_COMPONENT)
		put_field(&r, &ask.guid, sizeof(u32));
	if (ask.flags & MESSAGE_TIME) {
		struct gb_etw_collector *c = gb_etw_collector_get(session);
		const s64 now = gb_etw_clock(c ? c->rules.clock : ETW_CLOCK_COUNTER);

		gb_etw_collector_put(c);
		put_field(&r, &now, sizeof(now));
	}
	if (ask.flags & MESSAGE_WHO) {
		who[0] = (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
		who[1] = gb_etw_cur_pid();
		put_field(&r, who, sizeof(who));
	}
	if (ask.data_bytes && copy_from_user(r.data + r.used, (const void __user *)(uintptr_t)ask.data, ask.data_bytes))
		st = STATUS_ACCESS_VIOLATION;
	r.used += ask.data_bytes;
	h[0] = (u16)r.used;
	if (NT_SUCCESS(st))
		gb_etw_collect_event(session, r.data, ALIGN(r.used, 8U), ETW_KEEPS_ITS_TIME);
	kvfree(r.data);
	return st;
}

/* NtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize, PVOID Fields) */
NTSTATUS gb_svc_NtTraceEvent(const u64 *a)
{
	const u64 handle = a[0], fields = a[3];
	const u32 flags = (u32)a[1], bytes = (u32)a[2];

	if (!fields)
		return STATUS_INVALID_PARAMETER;
	switch (flags & KIND_MASK) {
	case KIND_EVENT:
		return trace_event(handle, false, bytes, fields);
	case KIND_EVENT_OF_GUID:
		return trace_event(handle, true, bytes, fields);
	case KIND_OLD_EVENT:
		return trace_old_event(handle, bytes, fields);
	case KIND_MESSAGE:
		return trace_message(handle, bytes, fields);
	default:
		return STATUS_SUCCESS; /* The kernel's own events and those about security: no session gets them here. */
	}
}
