// SPDX-License-Identifier: GPL-2.0-only
/*
 * Event Tracing for Windows: NtTraceControl as user-mode providers use it
 * (see nt_etw.h). Layouts and status codes follow ntdll's EtwpRegisterProvider,
 * EtwpRegisterTpNotificationOnce, EtwEventActivityIdControl and
 * EtwpSetProviderTraits and the kernel's EtwpRegisterUMProvider,
 * EtwpAddNotificationEvent and EtwpSetProviderTraitsUm of the image.
 *
 * There are no trace sessions yet, so no provider is enabled: a registration
 * reports empty enable information and no notification is ever queued. The
 * session and consumer functions report STATUS_NOT_SUPPORTED.
 */
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/pid.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/ktime.h>

#include "nt_etw.h"
#include "nt_cm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"

/* ETWTRACECONTROLCODE */
#define GB_ETW_START_LOGGER            1
#define GB_ETW_STOP_LOGGER             2
#define GB_ETW_QUERY_LOGGER            3
#define GB_ETW_UPDATE_LOGGER           4
#define GB_ETW_FLUSH_LOGGER            5
#define GB_ETW_INCREMENT_LOGGER_FILE   6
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
#define GB_ETW_SET_PROVIDER_TRAITS     30
#define GB_ETW_USE_DESCRIPTOR_TYPE     31
#define GB_ETW_ENUM_TRACE_GROUP_LIST   32
#define GB_ETW_GET_TRACE_GROUP_INFO    33
#define GB_ETW_MAX_LOGGERS             42
#define GB_ETW_MAX_PMC_COUNTER         43
#define GB_ETW_QUERY_USED_PROC_COUNT   44
#define GB_ETW_GET_PMC_SESSIONS        46
#define GB_ETW_UNREGISTER_REG          47

#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION   ((NTSTATUS)0xC0000035)
#endif
#ifndef STATUS_NO_SYSTEM_RESOURCES
#define STATUS_NO_SYSTEM_RESOURCES     ((NTSTATUS)0xC000009A)
#endif
#ifndef STATUS_WMI_INSTANCE_NOT_FOUND
#define STATUS_WMI_INSTANCE_NOT_FOUND  ((NTSTATUS)0xC0000295)
#endif
#ifndef STATUS_WMI_ITEMID_NOT_FOUND
#define STATUS_WMI_ITEMID_NOT_FOUND    ((NTSTATUS)0xC0000296)
#endif

/*
 * _WMI_LOGGER_INFORMATION (0xb0 bytes on Windows 10/11 x64, verified against
 * sechost!EtwpFixupLoggerStrings and sechost!EtwpCopyInfoToProperties).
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

#define GB_ETW_MAX_SESSIONS            64U
#define GB_ETW_MAX_NAME_CHARS          255U
#define GB_ETW_NT_EPOCH_BIAS_100NS     116444736000000000ULL

/*
 * EtwSetProviderTraitsCode input (ntdll!EtwpSetProviderTraits passes 0x18
 * bytes): registration handle @0, traits pointer @8, traits length (u16)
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
 * in: provider GUID @0, registration type @0x10, flags @0x14, user context @0x20;
 * out: registration handle @0x18, enable information from @0x28.
 */
#define GB_ETW_REG_BUFFER     0xa0
#define GB_ETW_REG_GUID       0x00
#define GB_ETW_REG_TYPE       0x10
#define GB_ETW_REG_FLAGS      0x14
#define GB_ETW_REG_HANDLE     0x18
#define GB_ETW_REG_CONTEXT    0x20
#define GB_ETW_REG_INPUT_MIN  (GB_ETW_REG_CONTEXT + sizeof(u64))

#define GB_ETW_GUID_SIZE      16
#define GB_ETW_HANDLE_SIZE    4

/* WMIGUID access: EtwpRegisterUMProvider checks TRACELOG_REGISTER_GUIDS */
#define GB_TRACELOG_REGISTER_GUIDS  0x0800U
#define GB_EVENT_MODIFY_STATE       0x0002U

/* EtwpGenericMapping of the image's ntoskrnl */
#define GB_ETW_GENERIC_READ     0x0002000dU
#define GB_ETW_GENERIC_WRITE    0x00020062U
#define GB_ETW_GENERIC_EXECUTE  0x00021e90U
#define GB_ETW_GENERIC_ALL      0x00021effU

/* The body of an EtwRegistration object */
struct gb_etw_registration {
	struct list_head reg_node;
	u8  guid[GB_ETW_GUID_SIZE];
	u32 type;
	u32 flags;
	u32 owner_pid;
	u64 context;  /* the registering process's own pointer */
	u32 traits_set;  /* provider traits are set once per registration */
	u8  descriptor_type; /* EtwUseDescriptorTypeCode (0=normal, 1=extended) */
	u8  enabled;
};

static POBJECT_TYPE gb_etw_registration_type;
static DEFINE_SPINLOCK(gb_etw_regs_lock);
static LIST_HEAD(gb_etw_regs);

#define GB_ETW_MAX_QUEUED_NOTIFS       64U
#define GB_ETW_MAX_NOTIF_BYTES         4096U

struct gb_etw_notif_msg {
	struct list_head node;
	u32 len;
	u8  data[];
};

struct gb_etw_proc_notify {
	struct list_head node;
	u32 owner_pid;
	PVOID event_obj; /* referenced gb_ke_event_type KEVENT, or NULL */
	struct list_head msgs;
	u32 msg_count;
};

static DEFINE_SPINLOCK(gb_etw_notifs_lock);
static LIST_HEAD(gb_etw_notifs);

#define GB_ETW_MAX_ENABLES             128U

struct gb_etw_enable_rec {
	struct list_head node;
	u8  guid[GB_ETW_GUID_SIZE];
	u32 source_pid;
	u32 len;
	u8  data[];
};

static DEFINE_SPINLOCK(gb_etw_enables_lock);
static LIST_HEAD(gb_etw_enables);
static u32 gb_etw_enables_count;

static u32 gb_etw_cur_pid(void)
{
	PEPROCESS proc = gb_ps_current_process();

	return (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
				       gb_ps_encode_cid(task_tgid_vnr(current)));
}

static struct gb_etw_proc_notify *gb_etw_find_proc_notify_locked(u32 owner_pid)
{
	struct gb_etw_proc_notify *pn;

	list_for_each_entry(pn, &gb_etw_notifs, node) {
		if (pn->owner_pid == owner_pid)
			return pn;
	}
	return NULL;
}

static void gb_etw_register_proc_event(u32 owner_pid, PVOID event_obj)
{
	struct gb_etw_proc_notify *pn, *fresh;
	unsigned long irq_flags;
	PVOID old_ev = NULL;
	bool signal_now = false;

	if (!owner_pid || !event_obj)
		return;
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return;
	INIT_LIST_HEAD(&fresh->node);
	INIT_LIST_HEAD(&fresh->msgs);

	gb_ob_reference(event_obj);
	spin_lock_irqsave(&gb_etw_notifs_lock, irq_flags);
	pn = gb_etw_find_proc_notify_locked(owner_pid);
	if (pn) {
		old_ev = pn->event_obj;
		pn->event_obj = event_obj;
		signal_now = !list_empty(&pn->msgs);
		kfree(fresh);
	} else {
		fresh->owner_pid = owner_pid;
		fresh->event_obj = event_obj;
		list_add_tail(&fresh->node, &gb_etw_notifs);
	}
	spin_unlock_irqrestore(&gb_etw_notifs_lock, irq_flags);
	if (signal_now)
		(void)gb_ke_set_event((PKEVENT)event_obj);
	if (old_ev)
		gb_ob_dereference(old_ev);
}

static void gb_etw_enqueue_notif_pid(u32 target_pid, const void *data, u32 len)
{
	struct gb_etw_notif_msg *msg;
	struct gb_etw_proc_notify *pn, *fresh = NULL;
	PVOID ev_to_signal = NULL;
	unsigned long irq_flags;

	if (!target_pid || !data || !len || len > GB_ETW_MAX_NOTIF_BYTES)
		return;
	msg = kmalloc(sizeof(*msg) + len, GFP_KERNEL);
	if (!msg)
		return;
	INIT_LIST_HEAD(&msg->node);
	msg->len = len;
	memcpy(msg->data, data, len);
	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (fresh) {
		INIT_LIST_HEAD(&fresh->node);
		INIT_LIST_HEAD(&fresh->msgs);
		fresh->owner_pid = target_pid;
	}

	spin_lock_irqsave(&gb_etw_notifs_lock, irq_flags);
	pn = gb_etw_find_proc_notify_locked(target_pid);
	if (!pn && fresh) {
		pn = fresh;
		fresh = NULL;
		list_add_tail(&pn->node, &gb_etw_notifs);
	}
	if (pn && pn->msg_count < GB_ETW_MAX_QUEUED_NOTIFS) {
		list_add_tail(&msg->node, &pn->msgs);
		pn->msg_count++;
		if (pn->event_obj) {
			ev_to_signal = pn->event_obj;
			gb_ob_reference(ev_to_signal);
		}
		msg = NULL;
	}
	spin_unlock_irqrestore(&gb_etw_notifs_lock, irq_flags);

	kfree(fresh);
	kfree(msg);
	if (ev_to_signal) {
		(void)gb_ke_set_event((PKEVENT)ev_to_signal);
		gb_ob_dereference(ev_to_signal);
	}
}

static void gb_etw_record_enable(const u8 guid[GB_ETW_GUID_SIZE], u32 source_pid,
				 const void *payload, u32 len)
{
	struct gb_etw_enable_rec *rec, *cur, *old = NULL;
	unsigned long irq_flags;

	if (!payload || !len || len > GB_ETW_MAX_NOTIF_BYTES)
		return;
	rec = kmalloc(sizeof(*rec) + len, GFP_KERNEL);
	if (!rec)
		return;
	INIT_LIST_HEAD(&rec->node);
	memcpy(rec->guid, guid, GB_ETW_GUID_SIZE);
	rec->source_pid = source_pid;
	rec->len = len;
	memcpy(rec->data, payload, len);

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	list_for_each_entry(cur, &gb_etw_enables, node) {
		if (cur->source_pid == source_pid &&
		    memcmp(cur->guid, guid, GB_ETW_GUID_SIZE) == 0) {
			list_del(&cur->node);
			old = cur;
			if (gb_etw_enables_count > 0)
				gb_etw_enables_count--;
			break;
		}
	}
	if (gb_etw_enables_count < GB_ETW_MAX_ENABLES) {
		list_add_tail(&rec->node, &gb_etw_enables);
		gb_etw_enables_count++;
		rec = NULL;
	}
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	kfree(old);
	kfree(rec);
}

static bool gb_etw_replay_enables_for_reg(const u8 guid[GB_ETW_GUID_SIZE], u32 owner_pid)
{
	struct gb_etw_enable_rec *cur;
	u8 *copies[8];
	u32 lens[8];
	u32 n = 0, i;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	list_for_each_entry(cur, &gb_etw_enables, node) {
		if (memcmp(cur->guid, guid, GB_ETW_GUID_SIZE) == 0 && n < ARRAY_SIZE(copies)) {
			copies[n] = kmemdup(cur->data, cur->len, GFP_ATOMIC);
			if (copies[n]) {
				lens[n] = cur->len;
				n++;
			}
		}
	}
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);

	for (i = 0; i < n; i++) {
		gb_etw_enqueue_notif_pid(owner_pid, copies[i], lens[i]);
		kfree(copies[i]);
	}
	return n > 0;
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
static NTSTATUS gb_etw_logger_control(u32 fn, u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_ctl_tmp {
		u8                    hdr[GB_ETW_LOGGER_INFO_SIZE];
		WCHAR                 name[GB_ETW_MAX_NAME_CHARS + 1];
		WCHAR                 log_file[GB_ETW_MAX_NAME_CHARS + 1];
		struct gb_etw_session snap;
	} *tmp;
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
		tmp->snap = *s;
		break;
	}
	case GB_ETW_STOP_LOGGER:
		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		if (!s) {
			mutex_unlock(&gb_etw_sessions_lock);
			st = STATUS_WMI_INSTANCE_NOT_FOUND;
			goto out_free;
		}
		tmp->snap = *s;
		s->active = false;
		break;
	case GB_ETW_QUERY_LOGGER:
	case GB_ETW_FLUSH_LOGGER:
	case GB_ETW_INCREMENT_LOGGER_FILE:
		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		if (!s) {
			mutex_unlock(&gb_etw_sessions_lock);
			st = STATUS_WMI_INSTANCE_NOT_FOUND;
			goto out_free;
		}
		tmp->snap = *s;
		break;
	case GB_ETW_UPDATE_LOGGER: {
		u32 new_max_buf, new_flush, new_flags, new_mode;

		s = gb_etw_find_session_locked(hist_ctx, tmp->name, name_chars, guid);
		if (!s) {
			mutex_unlock(&gb_etw_sessions_lock);
			st = STATUS_WMI_INSTANCE_NOT_FOUND;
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
		if (new_mode)
			s->log_file_mode = new_mode;
		if (file_chars > 0) {
			memcpy(s->log_file, tmp->log_file, (file_chars + 1) * sizeof(WCHAR));
			s->log_file_chars = file_chars;
		}
		tmp->snap = *s;
		break;
	}
	default:
		mutex_unlock(&gb_etw_sessions_lock);
		st = STATUS_NOT_SUPPORTED;
		goto out_free;
	}
	mutex_unlock(&gb_etw_sessions_lock);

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

/*
 * EtwAddNotificationEvent: the event a process's thread pool waits on for ETW
 * notifications, one per process. Events stay in gbexec until stage K2, so
 * the handle is checked against the table and kept; with no trace sessions
 * nothing signals it yet.
 */
static NTSTATUS gb_etw_add_notification_event(u64 in, u32 in_len)
{
	u32 handle = 0;
	ACCESS_MASK granted = 0;
	PVOID object;
	NTSTATUS st;

	if (!in || in_len < GB_ETW_HANDLE_SIZE)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)in, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle, NULL, &object, &granted);
	if (st)
		return st;
	if (gb_ob_type_of(object) == gb_ke_event_type) {
		if (!(granted & GB_EVENT_MODIFY_STATE))
			st = STATUS_ACCESS_DENIED;
	} else if (!gb_ob_is_gbexec_object(object)) {
		st = STATUS_OBJECT_TYPE_MISMATCH;
	}
	if (st) {
		gb_ob_dereference(object);
		return st;
	}
	if (!gb_ps_set_etw_notification(gb_ps_current_process(), handle)) {
		gb_ob_dereference(object);
		return STATUS_ALREADY_REGISTERED;
	}
	if (gb_ob_type_of(object) == gb_ke_event_type)
		gb_etw_register_proc_event(gb_etw_cur_pid(), object);
	gb_ob_dereference(object);
	return STATUS_SUCCESS;
}

/* EtwRegisterGuidsCode: an EtwRegistration object and its handle for EventRegister */
static NTSTATUS gb_etw_register(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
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
	reg->flags = *(u16 *)(buf + GB_ETW_REG_FLAGS);
	{
		PEPROCESS proc = gb_ps_current_process();

		reg->owner_pid = (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
							 gb_ps_encode_cid(task_tgid_vnr(current)));
	}
	memcpy(&reg->context, buf + GB_ETW_REG_CONTEXT, sizeof(reg->context));
	{
		unsigned long irq_flags;

		spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
		list_add_tail(&reg->reg_node, &gb_etw_regs);
		spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
	}
	if (gb_etw_replay_enables_for_reg(reg->guid, reg->owner_pid)) {
		WRITE_ONCE(reg->enabled, 1);
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[etw]: reg_replay pid=%d owner=%u guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
					    task_tgid_vnr(current), reg->owner_pid,
					    *(const u32 *)(reg->guid + 0),
					    *(const u16 *)(reg->guid + 4),
					    *(const u16 *)(reg->guid + 6),
					    reg->guid[8], reg->guid[9], reg->guid[10],
					    reg->guid[11], reg->guid[12], reg->guid[13],
					    reg->guid[14], reg->guid[15]);
	}
	st = gb_ob_create_handle(body, GB_TRACELOG_REGISTER_GUIDS, 0, &handle);
	gb_ob_dereference(body);
	if (st)
		return st;

	/* The handle, and enable information that enables nothing */
	memset(buf + GB_ETW_REG_HANDLE, 0, sizeof(buf) - GB_ETW_REG_HANDLE);
	*(u64 *)(buf + GB_ETW_REG_HANDLE) = (u64)(uintptr_t)handle;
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

	*ret = sizeof(guid);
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

/*
 * EtwSendDataBlock (fn = 17 / 0x11): delivers an ETW_NOTIFICATION_HEADER (72B)
 * plus optional payload to registered providers matching DestinationGuid
 * (and optional TargetPID). Verified black-box against Windows 11 ntdll/kernel.
 */
static NTSTATUS gb_etw_send_data_block(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct {
		u32 notification_type; /* 0x00 */
		u32 notification_size; /* 0x04 */
		u32 offset;            /* 0x08 */
		u8  reply_requested;   /* 0x0C */
		u8  _pad0[3];          /* 0x0D */
		u32 timeout;           /* 0x10 */
		u32 reply_count;       /* 0x14 */
		u64 reply_handle;      /* 0x18 */
		u32 target_pid;        /* 0x20 */
		u32 source_pid;        /* 0x24 */
		u8  dest_guid[GB_ETW_GUID_SIZE]; /* 0x28 */
		u8  src_guid[GB_ETW_GUID_SIZE];  /* 0x38 */
	} hdr;
	struct gb_etw_registration *r;
	unsigned long irq_flags;
	u32 matched = 0, i;
	u32 target_pids[32];
	u32 n_target_pids = 0;
	PEPROCESS proc;

	_Static_assert(sizeof(hdr) == 72, "ETW_NOTIFICATION_HEADER size");
	*ret = 0;
	if (!in || in_len < sizeof(hdr) || !out || out_len < sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&hdr, (const void __user *)(uintptr_t)in, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.notification_size != in_len)
		return STATUS_INVALID_PARAMETER;
	if (hdr.notification_type == 3U) /* EtwNotificationTypeReply */
		return STATUS_WMI_ITEMID_NOT_FOUND;
	if (hdr.notification_type == 4U && in_len < 128U) /* EtwNotificationTypeUpdateEnable */
		return STATUS_BUFFER_TOO_SMALL;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (memcmp(r->guid, hdr.dest_guid, GB_ETW_GUID_SIZE) == 0 &&
		    (hdr.target_pid == 0U || r->owner_pid == hdr.target_pid)) {
			matched++;
			if (hdr.notification_type == 4U || hdr.notification_type == 2U) {
				bool dup = false;
				u32 j;

				r->enabled = 1;
				for (j = 0; j < n_target_pids; j++) {
					if (target_pids[j] == r->owner_pid) {
						dup = true;
						break;
					}
				}
				if (!dup && n_target_pids < ARRAY_SIZE(target_pids))
					target_pids[n_target_pids++] = r->owner_pid;
			}
		}
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);

	if (matched == 0 && !gb_etw_guid_zero(hdr.dest_guid)) {
		mutex_lock(&gb_etw_sessions_lock);
		if (gb_etw_sessions) {
			for (i = 1; i < GB_ETW_MAX_SESSIONS; i++) {
				if (gb_etw_sessions[i].active &&
				    memcmp(gb_etw_sessions[i].guid, hdr.dest_guid,
					   GB_ETW_GUID_SIZE) == 0)
					matched++;
			}
		}
		mutex_unlock(&gb_etw_sessions_lock);
	}

	if (unlikely(gb_trace_session)) {
		static atomic_t gb_etw_upd_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&gb_etw_upd_logs) <= 40)
			pr_info("glassbone[etw]: send_data pid=%d type=%u len=%u tpid=%u matched=%u dst=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
				task_tgid_vnr(current), hdr.notification_type, in_len,
				hdr.target_pid, matched,
				*(const u32 *)(hdr.dest_guid + 0),
				*(const u16 *)(hdr.dest_guid + 4),
				*(const u16 *)(hdr.dest_guid + 6),
				hdr.dest_guid[8], hdr.dest_guid[9], hdr.dest_guid[10],
				hdr.dest_guid[11], hdr.dest_guid[12], hdr.dest_guid[13],
				hdr.dest_guid[14], hdr.dest_guid[15]);
	}

	if (matched == 0 && hdr.notification_type != 4U)
		return STATUS_WMI_INSTANCE_NOT_FOUND;

	proc = gb_ps_current_process();
	hdr.reply_count = matched;
	hdr.reply_handle = 0;
	hdr.source_pid = (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
						 gb_ps_encode_cid(task_tgid_vnr(current)));

	if ((hdr.notification_type == 4U || hdr.notification_type == 2U) &&
	    in_len >= sizeof(hdr) && in_len <= GB_ETW_MAX_NOTIF_BYTES) {
		u8 *payload = kmalloc(in_len, GFP_KERNEL);

		if (payload) {
			if (!copy_from_user(payload, (const void __user *)(uintptr_t)in, in_len)) {
				u32 j;

				memcpy(payload, &hdr, sizeof(hdr));
				if (hdr.target_pid == 0U && !gb_etw_guid_zero(hdr.dest_guid))
					gb_etw_record_enable(hdr.dest_guid, hdr.source_pid,
							     payload, in_len);
				for (j = 0; j < n_target_pids; j++)
					gb_etw_enqueue_notif_pid(target_pids[j], payload, in_len);
			}
			kfree(payload);
		}
	}

	if (copy_to_user((void __user *)(uintptr_t)out, &hdr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(hdr);
	return STATUS_SUCCESS;
}

/*
 * EtwReceiveNotificationsCode (fn = 16 / 0x10): drains queued ETW notifications
 * for the calling process. When none are queued, Windows 11 returns
 * STATUS_NO_MORE_ENTRIES (0x8000001A) with ReturnLength = 0.
 */
static NTSTATUS gb_etw_receive_notifications(u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_proc_notify *pn;
	struct gb_etw_notif_msg *msg = NULL;
	unsigned long irq_flags;
	u32 pid;
	NTSTATUS st = STATUS_NO_MORE_ENTRIES;

	*ret = 0;
	if (in_len != 0)
		return STATUS_INVALID_PARAMETER;
	pid = gb_etw_cur_pid();

	spin_lock_irqsave(&gb_etw_notifs_lock, irq_flags);
	pn = gb_etw_find_proc_notify_locked(pid);
	if (pn && !list_empty(&pn->msgs)) {
		msg = list_first_entry(&pn->msgs, struct gb_etw_notif_msg, node);
		if (!out || out_len < msg->len) {
			*ret = msg->len;
			msg = NULL;
			st = STATUS_BUFFER_TOO_SMALL;
		} else {
			list_del_init(&msg->node);
			if (pn->msg_count > 0)
				pn->msg_count--;
			st = STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_etw_notifs_lock, irq_flags);

	if (msg) {
		if (copy_to_user((void __user *)(uintptr_t)out, msg->data, msg->len))
			st = STATUS_ACCESS_VIOLATION;
		else
			*ret = msg->len;
		kfree(msg);
	}
	return st;
}

/*
 * EtwQueryUsedProcessorCount (fn = 44 / 0x2c): in[8] = u64 LoggerHandle/Id,
 * out[4] = u32 ActiveProcessorCount.
 */
static NTSTATUS gb_etw_query_used_proc_count(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u64 handle = 0;
	u32 cpus = min_t(u32, num_online_cpus(), 64U);
	bool found = false;

	*ret = 0;
	if (!in || in_len < sizeof(u32) || !out || out_len < sizeof(u32))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)in,
			   min_t(u32, in_len, sizeof(handle))))
		return STATUS_ACCESS_VIOLATION;
	if (handle == 0) {
		found = true;
	} else {
		mutex_lock(&gb_etw_sessions_lock);
		if (gb_etw_sessions && gb_etw_find_session_locked(handle, NULL, 0, NULL))
			found = true;
		mutex_unlock(&gb_etw_sessions_lock);
	}
	if (!found)
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	if (copy_to_user((void __user *)(uintptr_t)out, &cpus, sizeof(cpus)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(cpus);
	return STATUS_SUCCESS;
}

/*
 * EtwRealtimeConnectCode (fn = 11 / 0x0b): logs 96-byte ETW_REALTIME_CONNECT_CONTEXT
 * target session under gb_trace_session and returns STATUS_NOT_SUPPORTED (real-time
 * ring buffers are not implemented yet).
 */
static NTSTATUS gb_etw_realtime_connect(u64 in, u32 in_len, u32 *ret)
{
	struct {
		u32 logger_id;
		u32 reserve_sz;
		u64 reserve_ptr;
		u64 bitmap_ptr;
		u64 disc_ev;
		u64 data_ev;
		u64 buf_list_ptr;
		u64 buf_cnt_ptr;
		u64 ev_lost_ptr;
		u64 buf_lost_ptr;
		u64 conn_handle;
		s64 ref_time[2];
	} ctx;

	*ret = 0;
	if (unlikely(gb_trace_session && in && in_len >= 8U)) {
		static atomic_t gb_etw_rt_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&gb_etw_rt_logs) <= 20) {
			memset(&ctx, 0, sizeof(ctx));
			if (!copy_from_user(&ctx, (const void __user *)(uintptr_t)in,
					    min_t(u32, in_len, sizeof(ctx)))) {
				char sname[64] = "<none>";

				mutex_lock(&gb_etw_sessions_lock);
				if (gb_etw_sessions) {
					struct gb_etw_session *s =
						gb_etw_find_session_locked(ctx.logger_id, NULL, 0, NULL);

					if (s && s->name_chars > 0) {
						u16 k, lim = min_t(u16, s->name_chars, sizeof(sname) - 1);

						for (k = 0; k < lim; k++)
							sname[k] = (s->name[k] >= 32 && s->name[k] < 127) ?
								   (char)s->name[k] : '?';
						sname[lim] = '\0';
					}
				}
				mutex_unlock(&gb_etw_sessions_lock);
				pr_info("glassbone[etw]: realtime_connect pid=%d logger_id=%u('%s') rsz=0x%x rptr=%llx disc=%llx data=%llx list=%llx len=%u -> NOT_SUPPORTED\n",
					task_tgid_vnr(current), ctx.logger_id, sname, ctx.reserve_sz,
					(unsigned long long)ctx.reserve_ptr,
					(unsigned long long)ctx.disc_ev,
					(unsigned long long)ctx.data_ev,
					(unsigned long long)ctx.buf_list_ptr, in_len);
			}
		}
	}
	return STATUS_NOT_SUPPORTED;
}

/* NtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize, PVOID Fields) */
NTSTATUS gb_svc_NtTraceEvent(const u64 *a)
{
	u64 handle = a[0];
	u32 flags = (u32)a[1];
	u32 field_sz = (u32)a[2];
	u64 fields = a[3];

	if (unlikely(gb_trace_session && fields && field_sz >= 16U)) {
		static atomic_t gb_etw_ev_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&gb_etw_ev_logs) <= 40) {
			u8 hdr[64] = { };
			u8 g[GB_ETW_GUID_SIZE] = { };
			const char *src = "none";
			size_t cp = min_t(size_t, field_sz, sizeof(hdr));

			if (!copy_from_user(hdr, (const void __user *)(uintptr_t)fields, cp)) {
				/*
				 * ETW_NT_FLAGS_TRACE_EVENT_NOREG (0x700, EtwEventWriteNoRegistration):
				 * TraceHandle is a user-mode LPCGUID pointing directly to ProviderId.
				 */
				if ((flags & 0x700U) == 0x700U && handle >= 0x10000ULL &&
				    handle < TASK_SIZE_MAX &&
				    !copy_from_user(g, (const void __user *)(uintptr_t)handle,
						    GB_ETW_GUID_SIZE)) {
					src = "noreg";
				} else if (cp >= 40U && !gb_etw_guid_zero(hdr + 24)) {
					memcpy(g, hdr + 24, GB_ETW_GUID_SIZE);
					src = "hdr";
				} else if (handle) {
					PVOID obj = NULL;

					if (NT_SUCCESS(gb_ob_reference_by_handle(
							(HANDLE)(uintptr_t)handle,
							gb_etw_registration_type,
							&obj, NULL))) {
						struct gb_etw_registration *reg = obj;

						memcpy(g, reg->guid, GB_ETW_GUID_SIZE);
						src = "reg";
						gb_ob_dereference(obj);
					}
				}
				pr_info("glassbone[etw]: NtTraceEvent pid=%d h=%llx flg=0x%x sz=%u w0=%08x w1=%08x w8=%08x w9=%08x src=%s guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
					task_tgid_vnr(current), (unsigned long long)handle,
					flags, field_sz,
					*(const u32 *)(hdr + 0), *(const u32 *)(hdr + 4),
					*(const u32 *)(hdr + 32), *(const u32 *)(hdr + 36),
					src,
					*(const u32 *)(g + 0), *(const u16 *)(g + 4),
					*(const u16 *)(g + 6), g[8], g[9], g[10],
					g[11], g[12], g[13], g[14], g[15]);
			}
		}
	}
	return STATUS_SUCCESS;
}

/*
 * EtwEnumTraceGuidList (fn = 21 / 0x15): outputs deduplicated 16-byte GUIDs of
 * all registered ETW providers (sechost!EnumerateTraceGuidsEx(TraceGuidQueryList)).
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
		return STATUS_WMI_ITEMID_NOT_FOUND;
	if (copy_to_user((void __user *)(uintptr_t)out, clock, sizeof(clock)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(clock);
	return STATUS_SUCCESS;
}

/* EtwSendReplyDataBlock (fn = 18 / 0x12): 72B+ ETW_NOTIFICATION_HEADER reply */
static NTSTATUS gb_etw_send_reply_data_block(u64 in, u32 in_len, u32 *ret)
{
	u32 hdr[2];

	*ret = 0;
	if (!in || in_len < 72U)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(hdr, (const void __user *)(uintptr_t)in, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr[1] != in_len)
		return STATUS_INVALID_PARAMETER;
	return STATUS_INVALID_HANDLE;
}

/* EtwReceiveReplyDataBlock (fn = 19 / 0x13): 8B reply handle input */
static NTSTATUS gb_etw_recv_reply_data_block(u64 in, u32 in_len, u32 *ret)
{
	u64 reply_h = 0;

	*ret = 0;
	if (!in || in_len != sizeof(reply_h))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&reply_h, (const void __user *)(uintptr_t)in, sizeof(reply_h)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_INVALID_HANDLE;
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
		return STATUS_WMI_INSTANCE_NOT_FOUND;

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
NTSTATUS gb_svc_NtTraceControl(const u64 *a)
{
	u32 fn = (u32)a[0], in_len = (u32)a[2], out_len = (u32)a[4], ret = 0;
	NTSTATUS st;

	switch (fn) {
	case GB_ETW_START_LOGGER:
	case GB_ETW_STOP_LOGGER:
	case GB_ETW_QUERY_LOGGER:
	case GB_ETW_UPDATE_LOGGER:
	case GB_ETW_FLUSH_LOGGER:
	case GB_ETW_INCREMENT_LOGGER_FILE:
		st = gb_etw_logger_control(fn, a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_REALTIME_CONNECT:
		st = gb_etw_realtime_connect(a[1], in_len, &ret);
		break;
	case GB_ETW_REALTIME_DISCONNECT:
		ret = 0;
		st = (!a[1] || in_len < sizeof(u64)) ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
		break;
	case GB_ETW_ADD_NOTIFICATION_EVENT:
		st = gb_etw_add_notification_event(a[1], in_len);
		break;
	case GB_ETW_REGISTER_GUIDS:
		st = gb_etw_register(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_RECEIVE_NOTIFICATIONS:
		st = gb_etw_receive_notifications(in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_SEND_DATA_BLOCK:
		st = gb_etw_send_data_block(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_SEND_REPLY_DATA_BLOCK:
		st = gb_etw_send_reply_data_block(a[1], in_len, &ret);
		break;
	case GB_ETW_RECV_REPLY_DATA_BLOCK:
		st = gb_etw_recv_reply_data_block(a[1], in_len, &ret);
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
		     STATUS_INVALID_PARAMETER : STATUS_WMI_INSTANCE_NOT_FOUND;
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
	u32 idx, started = 0;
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
				started++;
			}
		}
		mutex_unlock(&gb_etw_sessions_lock);
		gb_ob_close_handle(sub);
	}

	kfree(enum_buf);
	gb_ob_close_handle(root);
	pr_info("glassbone: ETW AutoLoggers started (%u sessions)\n", started);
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
	return 0;
}

void gb_etw_exit(void)
{
	LIST_HEAD(dead_notifs);
	LIST_HEAD(dead_enables);
	struct gb_etw_proc_notify *pn, *pntmp;
	struct gb_etw_notif_msg *m, *mtmp;
	struct gb_etw_enable_rec *er, *ertmp;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	list_splice_init(&gb_etw_enables, &dead_enables);
	gb_etw_enables_count = 0;
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	list_for_each_entry_safe(er, ertmp, &dead_enables, node) {
		list_del(&er->node);
		kfree(er);
	}

	spin_lock_irqsave(&gb_etw_notifs_lock, irq_flags);
	list_splice_init(&gb_etw_notifs, &dead_notifs);
	spin_unlock_irqrestore(&gb_etw_notifs_lock, irq_flags);
	list_for_each_entry_safe(pn, pntmp, &dead_notifs, node) {
		list_del(&pn->node);
		list_for_each_entry_safe(m, mtmp, &pn->msgs, node) {
			list_del(&m->node);
			kfree(m);
		}
		if (pn->event_obj)
			gb_ob_dereference(pn->event_obj);
		kfree(pn);
	}

	mutex_lock(&gb_etw_sessions_lock);
	kvfree(gb_etw_sessions);
	gb_etw_sessions = NULL;
	mutex_unlock(&gb_etw_sessions_lock);
	gb_etw_registration_type = NULL;
}
