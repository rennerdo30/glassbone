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
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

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
	u16 logger_id;
	u8  enable_level;
	u32 enable_property;
	u64 match_any;
	u64 match_all;
};

static POBJECT_TYPE gb_etw_registration_type;
static POBJECT_TYPE gb_etw_rt_conn_type;
static DEFINE_SPINLOCK(gb_etw_regs_lock);
static LIST_HEAD(gb_etw_regs);

#define GB_ETW_MAX_QUEUED_NOTIFS       256U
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

/* What all sessions together want from a provider; or what one of them wants */
struct gb_etw_wish {
	u16 logger_id;
	u8  level;
	u32 property;
	u64 match_any;
	u64 match_all;
};

/* Layout of an enable notification (EnableTraceEx2 sends it, providers get it) */
#define GB_ETW_NOTIF_ENABLE            3U
#define GB_ETW_NOTIF_ENABLE_SIZE       120U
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
#define GB_ETW_PROPERTY_IGNORE_KEYWORD_0 0x10U /* EVENT_ENABLE_PROPERTY_IGNORE_KEYWORD_0 */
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

/* EnableLevel 0 means all levels and MatchAnyKeyword 0 all keywords (measured on Windows 11). */
static void gb_etw_normalize_wish(struct gb_etw_wish *w)
{
	if (!w->level)
		w->level = GB_ETW_LEVEL_ALL;
	if (!w->match_any) {
		w->match_any = ~0ULL;
		w->property |= GB_ETW_PROPERTY_KEYWORD_0;
	}
}

static bool gb_etw_wanted(u8 have_level, u32 property, u64 any, u64 all, u8 level, u64 keyword)
{
	if (level && have_level && level > have_level)
		return false;
	if (!keyword)
		return !(property & GB_ETW_PROPERTY_IGNORE_KEYWORD_0);
	return (!any || (keyword & any)) && (keyword & all) == all;
}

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
				 u16 logger_id, u8 is_enabled, u8 level,
				 u32 enable_property, u64 match_any, u64 match_all,
				 const void *payload, u32 len)
{
	struct gb_etw_enable_rec *rec = NULL, *cur, *old = NULL;
	unsigned long irq_flags;

	if (is_enabled && (!payload || !len || len > GB_ETW_MAX_NOTIF_BYTES))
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
	return found;
}

static bool gb_etw_total_wish(const u8 guid[GB_ETW_GUID_SIZE], struct gb_etw_wish *w)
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

static bool gb_etw_replay_enables_for_reg(const u8 guid[GB_ETW_GUID_SIZE], u32 owner_pid)
{
	struct gb_etw_enable_rec *cur;
	struct gb_etw_wish total;
	u8 *copies[8];
	u32 lens[8];
	u32 n = 0, i;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	if (!gb_etw_total_wish_locked(guid, &total)) {
		spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
		return false;
	}
	hash_for_each_possible(gb_etw_enables, cur, node, gb_etw_guid_key(guid)) {
		if (cur->is_enabled &&
		    memcmp(cur->guid, guid, GB_ETW_GUID_SIZE) == 0 &&
		    n < ARRAY_SIZE(copies)) {
			copies[n] = kmemdup(cur->data, cur->len, GFP_ATOMIC);
			if (copies[n]) {
				lens[n] = cur->len;
				gb_etw_put_wish(copies[n], cur->len, &total);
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

/* Real-time ETW consumer connection (EtwRealtimeConnect / EtwRealtimeDisconnect) */
struct gb_etw_rt_conn {
	struct list_head node;
	struct mutex io_lock;
	struct task_struct *task;
	u32 logger_id;
	u32 reserve_sz;
	u32 buf_sz;   /* what one buffer holds at most, header included */
	u32 nr_pages; /* pages of the reader's memory, one bit each in its map */
	u64 reserve_ptr;
	u64 bitmap_ptr;
	u64 buf_list_ptr;
	u64 buf_cnt_ptr;
	u64 ev_lost_ptr;
	u64 buf_lost_ptr;
	PVOID disc_ev; /* referenced gb_ke_event_type */
	PVOID data_ev; /* referenced gb_ke_event_type */
	u64 seq_no;
	struct list_head backlog;
	u32 backlog_cnt;
	struct delayed_work flush_work;
	bool no_per_cpu;
	bool disconnected;
};

#define GB_ETW_RT_PENDING_MAX 2048U
#define GB_ETW_RT_PAGE 0x1000U
#define GB_ETW_RT_PAGES_MAX 0x10000U
#define GB_ETW_RT_BUF_HDR 0x48U

struct gb_etw_rt_pending_ev {
	struct list_head node;
	u32 logger_id;
	u32 len;
	u8  data[];
};

static DEFINE_SPINLOCK(gb_etw_rt_lock);
static LIST_HEAD(gb_etw_rt_conns);
static LIST_HEAD(gb_etw_rt_pending);
static u32 gb_etw_rt_pending_cnt;

static void gb_etw_rt_deliver_one(struct gb_etw_rt_conn *c, const u8 *ev_rec, u32 ev_len);
static void gb_etw_rt_flush_locked(struct gb_etw_rt_conn *c);
static void gb_etw_rt_flush_work_fn(struct work_struct *work);

static void gb_etw_rt_signal_session_stop(u32 logger_id)
{
	LIST_HEAD(dead_pending);
	struct gb_etw_rt_conn *c;
	struct gb_etw_rt_pending_ev *pe, *ptmp;
	PVOID evs[16];
	u32 n = 0, i;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
	list_for_each_entry(c, &gb_etw_rt_conns, node) {
		if (c->logger_id == logger_id && !c->disconnected) {
			c->disconnected = true;
			if (c->disc_ev && n < ARRAY_SIZE(evs)) {
				evs[n] = c->disc_ev;
				gb_ob_reference(evs[n]);
				n++;
			}
		}
	}
	list_for_each_entry_safe(pe, ptmp, &gb_etw_rt_pending, node) {
		if (pe->logger_id == logger_id) {
			list_move_tail(&pe->node, &dead_pending);
			if (gb_etw_rt_pending_cnt > 0)
				gb_etw_rt_pending_cnt--;
		}
	}
	spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);

	list_for_each_entry_safe(pe, ptmp, &dead_pending, node) {
		list_del(&pe->node);
		kfree(pe);
	}
	for (i = 0; i < n; i++) {
		(void)gb_ke_set_event((PKEVENT)evs[i]);
		gb_ob_dereference(evs[i]);
	}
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
		kfree(s->disallowed);
		s->disallowed = NULL;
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
	if (fn == GB_ETW_STOP_LOGGER) {
		gb_etw_forget_session(tmp->snap.logger_id);
		gb_etw_rt_signal_session_stop(tmp->snap.logger_id);
	}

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

	/* Populate initial enable info @0x28..0x9f if any session already enabled this GUID. */
	memset(buf + GB_ETW_REG_HANDLE, 0, sizeof(buf) - GB_ETW_REG_HANDLE);
	*(u64 *)(buf + GB_ETW_REG_HANDLE) = (u64)(uintptr_t)handle;
	{
		struct gb_etw_wish total;

		if (gb_etw_total_wish(reg->guid, &total)) {
			WRITE_ONCE(reg->enabled, 1);
			WRITE_ONCE(reg->logger_id, total.logger_id);
			WRITE_ONCE(reg->enable_level, total.level);
			WRITE_ONCE(reg->enable_property, total.property);
			WRITE_ONCE(reg->match_any, total.match_any);
			WRITE_ONCE(reg->match_all, total.match_all);
			*(u32 *)(buf + 0x2c) = GB_ETW_REG_BUFFER;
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

static void gb_etw_set_registrations(const u8 guid[GB_ETW_GUID_SIZE], const struct gb_etw_wish *w)
{
	struct gb_etw_registration *r;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (memcmp(r->guid, guid, GB_ETW_GUID_SIZE) != 0)
			continue;
		r->enabled = 1;
		r->logger_id = w->logger_id;
		r->enable_level = w->level;
		r->enable_property = w->property;
		r->match_any = w->match_any;
		r->match_all = w->match_all;
	}
	spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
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
		u32 pids[32], n = 0, i;
		bool wanted = gb_etw_total_wish(er->guid, &total);

		if (wanted)
			gb_etw_put_wish(er->data, er->len, &total);
		else if (er->len >= GB_ETW_NOTIF_ENABLE_SIZE)
			*(u32 *)(er->data + GB_ETW_NOTIF_IS_ENABLED) = 0U;
		if (er->len >= GB_ETW_NOTIF_ENABLE_SIZE)
			*(u32 *)(er->data + GB_ETW_NOTIF_OLD_ENABLED) = 0U;
		spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
		list_for_each_entry(r, &gb_etw_regs, reg_node) {
			if (memcmp(r->guid, er->guid, GB_ETW_GUID_SIZE) != 0)
				continue;
			r->enabled = wanted;
			r->logger_id = total.logger_id;
			r->enable_level = total.level;
			r->enable_property = total.property;
			r->match_any = total.match_any;
			r->match_all = total.match_all;
			for (i = 0; i < n && pids[i] != r->owner_pid; i++)
				;
			if (i == n && n < ARRAY_SIZE(pids))
				pids[n++] = r->owner_pid;
		}
		spin_unlock_irqrestore(&gb_etw_regs_lock, irq_flags);
		for (i = 0; i < n; i++)
			gb_etw_enqueue_notif_pid(pids[i], er->data, er->len);
		kfree(er);
	}
}

/*
 * EtwSendDataBlock (fn = 17 / 0x11): delivers an ETW_NOTIFICATION_HEADER (72B)
 * plus optional payload to registered providers matching DestinationGuid
 * (and optional TargetPID). Verified black-box against Windows 11 ntdll/kernel.
 */
static u32 gb_etw_reply_alloc(u32 expected, const u8 dest_guid[GB_ETW_GUID_SIZE], u32 source_pid);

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
	u32 en_ctrl = 1U;
	u16 en_logger_id = 0;
	u8  en_level = 0, raw_level = 0;
	u32 en_prop = 0;
	u64 en_any = 0, raw_any = 0, en_all = 0;
	u32 reply_id = 0U;
	PEPROCESS proc;

	_Static_assert(sizeof(hdr) == 72, "ETW_NOTIFICATION_HEADER size");
	*ret = 0;
	if (!in || in_len < sizeof(hdr) || !out || out_len < sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&hdr, (const void __user *)(uintptr_t)in, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.notification_size != in_len)
		return STATUS_INVALID_PARAMETER;
	if (hdr.notification_type == 3U) { /* EtwNotificationTypeEnable */
		u8 tei[32];
		bool active = false;

		if (in_len < 120U)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(tei,
				   (const void __user *)(uintptr_t)(in + sizeof(hdr)),
				   sizeof(tei)))
			return STATUS_ACCESS_VIOLATION;
		en_ctrl = *(const u32 *)(tei + 0x00);
		raw_level = tei[0x04];
		en_level = raw_level;
		en_logger_id = *(const u16 *)(tei + 0x06);
		en_prop = *(const u32 *)(tei + 0x08);
		raw_any = *(const u64 *)(tei + 0x10);
		en_any = raw_any;
		en_all = *(const u64 *)(tei + 0x18);
		if (en_ctrl == 1U) {
			struct gb_etw_wish wish = {
				.level = en_level, .property = en_prop, .match_any = en_any,
			};

			gb_etw_normalize_wish(&wish);
			en_level = wish.level;
			en_prop = wish.property;
			en_any = wish.match_any;
		}
		mutex_lock(&gb_etw_sessions_lock);
		if (gb_etw_sessions && en_logger_id > 0 &&
		    en_logger_id < GB_ETW_MAX_SESSIONS &&
		    gb_etw_sessions[en_logger_id].active)
			active = true;
		mutex_unlock(&gb_etw_sessions_lock);
		if (!active)
			return STATUS_WMI_INSTANCE_NOT_FOUND;
	}
	if (hdr.notification_type == 4U && in_len < 128U) /* EtwNotificationTypeUpdateEnable */
		return STATUS_BUFFER_TOO_SMALL;

	spin_lock_irqsave(&gb_etw_regs_lock, irq_flags);
	list_for_each_entry(r, &gb_etw_regs, reg_node) {
		if (memcmp(r->guid, hdr.dest_guid, GB_ETW_GUID_SIZE) == 0 &&
		    (hdr.target_pid == 0U || r->owner_pid == hdr.target_pid)) {
			matched++;
			if (hdr.notification_type == 4U ||
			    hdr.notification_type == 3U ||
			    hdr.notification_type == 2U) {
				bool dup = false;
				u32 j;

				r->enabled = (hdr.notification_type == 3U && en_ctrl == 0U) ? 0 : 1;
				if (hdr.notification_type == 3U) {
					r->logger_id = en_ctrl ? en_logger_id : 0;
					r->enable_level = en_level;
					r->enable_property = en_prop;
					r->match_any = en_any;
					r->match_all = en_all;
				}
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

		if (atomic_inc_return(&gb_etw_upd_logs) <= 12) {
			u32 w[12] = { };

			if (in_len >= 120U)
				if (copy_from_user(w, (const void __user *)(uintptr_t)(in + 72U), sizeof(w)))
					memset(w, 0, sizeof(w));
			pr_info("glassbone[etw]: send_data pid=%d type=%u len=%u off=%u rr=%u to=%u matched=%u dst=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x pay=%08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x\n",
				task_tgid_vnr(current), hdr.notification_type, in_len,
				hdr.offset, (u32)hdr.reply_requested, hdr.timeout,
				matched,
				*(const u32 *)(hdr.dest_guid + 0),
				*(const u16 *)(hdr.dest_guid + 4),
				*(const u16 *)(hdr.dest_guid + 6),
				hdr.dest_guid[8], hdr.dest_guid[9], hdr.dest_guid[10],
				hdr.dest_guid[11], hdr.dest_guid[12], hdr.dest_guid[13],
				hdr.dest_guid[14], hdr.dest_guid[15],
				w[0], w[1], w[2], w[3], w[4], w[5],
				w[6], w[7], w[8], w[9], w[10], w[11]);
		}
	}

	if (matched == 0 && hdr.notification_type != 4U && hdr.notification_type != 3U)
		return STATUS_WMI_GUID_NOT_FOUND;

	proc = gb_ps_current_process();
	hdr.reply_count = matched;
	hdr.reply_handle = 0;
	hdr.source_pid = (u32)(uintptr_t)(proc ? gb_ps_process_id(proc) :
						 gb_ps_encode_cid(task_tgid_vnr(current)));
	if (hdr.reply_requested && matched > 0) {
		reply_id = gb_etw_reply_alloc(matched, hdr.dest_guid, hdr.source_pid);
		hdr.reply_handle = (u64)reply_id;
	}

	if ((hdr.notification_type == 4U || hdr.notification_type == 3U ||
	     hdr.notification_type == 2U) &&
	    in_len >= sizeof(hdr) && in_len <= GB_ETW_MAX_NOTIF_BYTES) {
		u8 *payload = kmalloc(in_len, GFP_KERNEL);

		if (payload) {
			if (!copy_from_user(payload, (const void __user *)(uintptr_t)in, in_len)) {
				u32 j;

				memcpy(payload, &hdr, sizeof(hdr));
				if (hdr.notification_type == 3U && in_len >= 120U) {
					/* Normalized TRACE_ENABLE_INFO @+0x48..+0x67 */
					*(u32 *)(payload + 0x48) = en_ctrl ? 1U : 0U;
					payload[0x4c] = en_level;
					payload[0x4d] = 0;
					*(u16 *)(payload + 0x4e) = en_ctrl ? en_logger_id : 0U;
					*(u32 *)(payload + 0x50) = en_prop;
					*(u32 *)(payload + 0x54) = 0U;
					*(u64 *)(payload + 0x58) = en_any;
					*(u64 *)(payload + 0x60) = en_all;
					/* Trailing 16B legacy enable block @+0x68..+0x77 */
					*(u16 *)(payload + 0x68) = en_ctrl ? en_logger_id : 0U;
					payload[0x6a] = raw_level;
					payload[0x6b] = 0;
					*(u32 *)(payload + 0x6c) = (u32)raw_any;
					*(u32 *)(payload + 0x70) = en_ctrl ? 1U : 0U;
					*(u32 *)(payload + 0x74) = 0U;
				}
				if (hdr.target_pid == 0U && !gb_etw_guid_zero(hdr.dest_guid))
					gb_etw_record_enable(hdr.dest_guid, hdr.source_pid,
							     en_logger_id,
							     (hdr.notification_type == 3U && en_ctrl == 0U) ? 0 : 1,
							     en_level, en_prop, en_any, en_all,
							     payload, in_len);
				if (hdr.notification_type == GB_ETW_NOTIF_ENABLE) {
					struct gb_etw_wish total;

					/* Other sessions may want more, or still want it. */
					if (gb_etw_total_wish(hdr.dest_guid, &total)) {
						gb_etw_put_wish(payload, in_len, &total);
						gb_etw_set_registrations(hdr.dest_guid, &total);
					}
				}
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
	PVOID ev_resignal = NULL;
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
			if (!list_empty(&pn->msgs) && pn->event_obj) {
				ev_resignal = pn->event_obj;
				gb_ob_reference(ev_resignal);
			}
			st = STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_etw_notifs_lock, irq_flags);

	if (ev_resignal) {
		(void)gb_ke_set_event((PKEVENT)ev_resignal);
		gb_ob_dereference(ev_resignal);
	}
	if (msg) {
		if (copy_to_user((void __user *)(uintptr_t)out, msg->data, msg->len))
			st = STATUS_ACCESS_VIOLATION;
		else
			*ret = msg->len;
		kfree(msg);
	}
	return st;
}

/* What comes with a setting of a session */
struct gb_etw_setting {
	u32 logger_id;
	u32 value;
};

#define GB_ETW_MAX_DISALLOWED 512U

static struct gb_etw_session *gb_etw_session_by_id_locked(u32 id)
{
	struct gb_etw_session *s = gb_etw_sessions && id && id < GB_ETW_MAX_SESSIONS ? &gb_etw_sessions[id] : NULL;

	return s && s->active ? s : NULL;
}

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

/*
 * EtwRealtimeConnectCode (fn = 11 / 0x0b): attaches a real-time consumer
 * (sechost!OpenTraceW / ProcessTrace) to an active ETW session.
 * Layout verified black-box against Windows 11 (96 bytes).
 */
struct gb_etw_rt_ctx_u {
	u32 logger_id;       /* +0x00 */
	u32 reserve_sz;      /* +0x04 */
	u64 reserve_ptr;     /* +0x08 */
	u64 bitmap_ptr;      /* +0x10 */
	u64 disc_ev;         /* +0x18 */
	u64 data_ev;         /* +0x20 */
	u64 buf_list_ptr;    /* +0x28 */
	u64 buf_cnt_ptr;     /* +0x30 */
	u64 ev_lost_ptr;     /* +0x38 */
	u64 buf_lost_ptr;    /* +0x40 */
	u64 conn_handle;     /* +0x48 */
	s64 ref_time[2];     /* +0x50 */
};

static NTSTATUS gb_etw_realtime_connect(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	struct gb_etw_rt_ctx_u ctx;
	struct gb_etw_rt_conn *c;
	PVOID body = NULL, disc_obj = NULL, data_obj = NULL;
	HANDLE ch = NULL;
	u32 buf_kb = 16;
	bool no_per_cpu = false;
	s64 ref0 = 0, ref1 = 0;
	bool active = false;
	unsigned long irq_flags;
	NTSTATUS st;

	_Static_assert(sizeof(ctx) == 96, "ETW_REALTIME_CONNECT_CONTEXT size");
	*ret = 0;
	if (!in || in_len != sizeof(ctx))
		return STATUS_INVALID_PARAMETER;
	if (out && out_len < sizeof(ctx))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&ctx, (const void __user *)(uintptr_t)in, sizeof(ctx)))
		return STATUS_ACCESS_VIOLATION;
	if (!ctx.reserve_ptr || !ctx.bitmap_ptr || !ctx.buf_list_ptr ||
	    !ctx.buf_cnt_ptr || ctx.reserve_sz < 0x1000U)
		return STATUS_INVALID_PARAMETER;

	mutex_lock(&gb_etw_sessions_lock);
	if (gb_etw_sessions && ctx.logger_id > 0 && ctx.logger_id < GB_ETW_MAX_SESSIONS &&
	    gb_etw_sessions[ctx.logger_id].active) {
		struct gb_etw_session *s = &gb_etw_sessions[ctx.logger_id];

		active = true;
		buf_kb = s->buffer_size_kb ? s->buffer_size_kb : 16U;
		no_per_cpu = (s->log_file_mode & 0x10000000U) != 0U;
		ref0 = s->start_time_nt;
		ref1 = s->start_perf_clock;
	}
	mutex_unlock(&gb_etw_sessions_lock);
	if (!active)
		return STATUS_WMI_INSTANCE_NOT_FOUND;

	if (ctx.disc_ev) {
		st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)ctx.disc_ev,
					       gb_ke_event_type, &disc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (ctx.data_ev) {
		st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)ctx.data_ev,
					       gb_ke_event_type, &data_obj, NULL);
		if (!NT_SUCCESS(st)) {
			if (disc_obj)
				gb_ob_dereference(disc_obj);
			return st;
		}
	}

	st = gb_ob_create_object(gb_etw_rt_conn_type, NULL, 0, NULL, sizeof(*c), &body);
	if (!NT_SUCCESS(st)) {
		if (data_obj)
			gb_ob_dereference(data_obj);
		if (disc_obj)
			gb_ob_dereference(disc_obj);
		return st;
	}
	c = body;
	INIT_LIST_HEAD(&c->node);
	INIT_LIST_HEAD(&c->backlog);
	c->backlog_cnt = 0;
	INIT_DELAYED_WORK(&c->flush_work, gb_etw_rt_flush_work_fn);
	mutex_init(&c->io_lock);
	c->task = current->group_leader;
	get_task_struct(c->task);
	c->logger_id = ctx.logger_id;
	c->reserve_sz = ctx.reserve_sz;
	c->nr_pages = min_t(u32, ctx.reserve_sz / GB_ETW_RT_PAGE, GB_ETW_RT_PAGES_MAX);
	c->buf_sz = min_t(u32, max_t(u32, buf_kb * 1024U, GB_ETW_RT_PAGE),
			  c->nr_pages * GB_ETW_RT_PAGE);
	c->reserve_ptr = ctx.reserve_ptr;
	c->bitmap_ptr = ctx.bitmap_ptr;
	c->buf_list_ptr = ctx.buf_list_ptr;
	c->buf_cnt_ptr = ctx.buf_cnt_ptr;
	c->ev_lost_ptr = ctx.ev_lost_ptr;
	c->buf_lost_ptr = ctx.buf_lost_ptr;
	c->disc_ev = disc_obj;
	c->data_ev = data_obj;
	c->seq_no = 0;
	c->no_per_cpu = no_per_cpu;
	c->disconnected = false;

	st = gb_ob_create_handle(body, GB_ETW_GENERIC_ALL, 0, &ch);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(body);
		return st;
	}

	{
		LIST_HEAD(pending);
		struct gb_etw_rt_pending_ev *pe, *ptmp;

		spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
		list_add_tail(&c->node, &gb_etw_rt_conns);
		list_for_each_entry_safe(pe, ptmp, &gb_etw_rt_pending, node) {
			if (pe->logger_id == c->logger_id) {
				list_move_tail(&pe->node, &pending);
				if (gb_etw_rt_pending_cnt > 0)
					gb_etw_rt_pending_cnt--;
			}
		}
		spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);

		/* Flush any events buffered before this consumer connected, packing
		 * them into the consumer's buffer slot(s). */
		if (!list_empty(&pending)) {
			mutex_lock(&c->io_lock);
			list_for_each_entry_safe(pe, ptmp, &pending, node) {
				list_move_tail(&pe->node, &c->backlog);
				c->backlog_cnt++;
			}
			gb_etw_rt_flush_locked(c);
			mutex_unlock(&c->io_lock);
		}
	}
	gb_ob_dereference(body);

	ctx.conn_handle = (u64)(uintptr_t)ch;
	ctx.ref_time[0] = ref0;
	ctx.ref_time[1] = ref1;
	if (out) {
		if (copy_to_user((void __user *)(uintptr_t)out, &ctx, sizeof(ctx))) {
			gb_ob_close_handle(ch);
			return STATUS_ACCESS_VIOLATION;
		}
		*ret = sizeof(ctx);
	}
	if (unlikely(gb_trace_session))
		pr_info("glassbone[etw]: realtime_connect pid=%d lid=%u rsz=0x%x buf=0x%x pages=%u ch=%llx -> OK\n",
			task_tgid_vnr(current), c->logger_id, c->reserve_sz,
			c->buf_sz, c->nr_pages, (unsigned long long)ctx.conn_handle);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_etw_realtime_disconnect(u64 in, u32 in_len, u32 *ret)
{
	u64 ch = 0;
	PVOID obj = NULL;
	struct gb_etw_rt_conn *c;
	unsigned long irq_flags;
	NTSTATUS st;

	*ret = 0;
	if (!in || in_len < sizeof(ch))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&ch, (const void __user *)(uintptr_t)in, sizeof(ch)))
		return STATUS_ACCESS_VIOLATION;
	if (!ch)
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)ch, gb_etw_rt_conn_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	c = obj;
	spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
	c->disconnected = true;
	if (!list_empty(&c->node))
		list_del_init(&c->node);
	spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);
	gb_ob_dereference(obj);
	gb_ob_close_handle((HANDLE)(uintptr_t)ch);
	return STATUS_SUCCESS;
}

static struct page *gb_etw_pin_user_page(struct mm_struct *mm, u64 va)
{
	struct page *page = NULL;
	long got;

	mmap_read_lock(mm);
	got = pin_user_pages_remote(mm, (unsigned long)(va & PAGE_MASK), 1,
				    FOLL_WRITE, &page,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
				    NULL,
#endif
				    NULL);
	mmap_read_unlock(mm);
	return (got == 1) ? page : NULL;
}

/*
 * Set or clear @nr bits from @first in the reader's map. The reader clears
 * bits at any moment (RtlInterlockedClearBitRun), hence word by word and
 * atomically.
 */
static bool gb_etw_rt_change_pages(struct mm_struct *mm, u64 bitmap_va,
				   u32 first, u32 nr, bool set)
{
	while (nr) {
		u32 bit = first % 32U, n = min_t(u32, nr, 32U - bit);
		u32 mask = GENMASK(bit + n - 1U, bit);
		u64 va = bitmap_va + (first / 32U) * sizeof(u32);
		struct page *page = gb_etw_pin_user_page(mm, va);
		u32 *p, old_v;
		u8 *base;

		if (!page)
			return false;
		base = kmap_local_page(page);
		p = (u32 *)(base + (va & ~PAGE_MASK));
		old_v = READ_ONCE(*p);
		while (!try_cmpxchg(p, &old_v, set ? old_v | mask : old_v & ~mask))
			;
		kunmap_local(base);
		set_page_dirty_lock(page);
		unpin_user_page(page);
		first += n;
		nr -= n;
	}
	return true;
}

/*
 * Find room for a buffer of @len bytes. The reader's map has one bit per page,
 * and it gives back as many pages as the buffer's data takes
 * (sechost!EtwpFreeRtBuffer). Only we set bits, under c->io_lock, so pages
 * seen free stay free.
 */
static bool gb_etw_rt_claim_pages(struct gb_etw_rt_conn *c, struct mm_struct *mm,
				  u32 len, u32 *out_first)
{
	u32 nr = DIV_ROUND_UP(len, GB_ETW_RT_PAGE);
	int map_len = DIV_ROUND_UP(c->nr_pages, 32U) * sizeof(u32);
	unsigned long *map, first;
	bool claimed = false;

	if ((c->bitmap_ptr & 3ULL) != 0)
		return false;
	map = bitmap_zalloc(c->nr_pages, GFP_KERNEL);
	if (!map)
		return false;
	if (access_process_vm(c->task, (unsigned long)c->bitmap_ptr, map, map_len, 0) == map_len) {
		first = bitmap_find_next_zero_area(map, c->nr_pages, 0, nr, 0);
		if (first + nr <= c->nr_pages &&
		    gb_etw_rt_change_pages(mm, c->bitmap_ptr, (u32)first, nr, true)) {
			*out_first = (u32)first;
			claimed = true;
		}
	}
	bitmap_free(map);
	return claimed;
}

static void gb_etw_rt_release_pages(struct gb_etw_rt_conn *c, struct mm_struct *mm,
				    u32 len, u32 first)
{
	(void)gb_etw_rt_change_pages(mm, c->bitmap_ptr, first,
				     DIV_ROUND_UP(len, GB_ETW_RT_PAGE), false);
}

static bool gb_etw_rt_push_slist(struct mm_struct *mm, u64 list_va,
				 u64 next_va, u64 new_head)
{
	struct page *list_pg = NULL, *next_pg = NULL;
	bool same_pg = (list_va & PAGE_MASK) == (next_va & PAGE_MASK);
	u8 *list_base, *next_base;
	u64 *list_p, *next_p;
	u64 old_head;

	if ((list_va & 7ULL) != 0 || (next_va & 7ULL) != 0 ||
	    ((list_va & ~PAGE_MASK) + 8ULL) > PAGE_SIZE ||
	    ((next_va & ~PAGE_MASK) + 8ULL) > PAGE_SIZE)
		return false;
	list_pg = gb_etw_pin_user_page(mm, list_va);
	if (!list_pg)
		return false;
	if (!same_pg) {
		next_pg = gb_etw_pin_user_page(mm, next_va);
		if (!next_pg) {
			unpin_user_page(list_pg);
			return false;
		}
	}
	list_base = kmap_local_page(list_pg);
	next_base = same_pg ? list_base : kmap_local_page(next_pg);
	list_p = (u64 *)(list_base + (list_va & ~PAGE_MASK));
	next_p = (u64 *)(next_base + (next_va & ~PAGE_MASK));

	old_head = READ_ONCE(*list_p);
	for (;;) {
		WRITE_ONCE(*next_p, old_head);
		smp_wmb();
		if (try_cmpxchg64(list_p, &old_head, new_head))
			break;
	}

	if (!same_pg)
		kunmap_local(next_base);
	kunmap_local(list_base);
	if (next_pg) {
		set_page_dirty_lock(next_pg);
		unpin_user_page(next_pg);
	}
	set_page_dirty_lock(list_pg);
	unpin_user_page(list_pg);
	return true;
}

static void gb_etw_rt_atomic_inc_u32(struct mm_struct *mm, u64 va)
{
	struct page *page;
	u8 *base;
	u32 *p;
	u32 old_v;

	if (!va || (va & 3ULL) != 0 || ((va & ~PAGE_MASK) + 4ULL) > PAGE_SIZE)
		return;
	page = gb_etw_pin_user_page(mm, va);
	if (!page)
		return;
	base = kmap_local_page(page);
	p = (u32 *)(base + (va & ~PAGE_MASK));
	old_v = READ_ONCE(*p);
	while (!try_cmpxchg(p, &old_v, old_v + 1U))
		;
	kunmap_local(base);
	set_page_dirty_lock(page);
	unpin_user_page(page);
}

/*
 * The clock of a session (WNODE_HEADER.ClientContext): system time, else the performance counter.
 * Readers convert only the counter. The sessions of the event log ask for the system time.
 */
#define GB_ETW_CLOCK_SYSTEM_TIME 2U

static s64 gb_etw_session_time(u32 logger_id)
{
	const struct gb_etw_session *sessions = READ_ONCE(gb_etw_sessions);

	if (sessions && logger_id < GB_ETW_MAX_SESSIONS &&
	    READ_ONCE(sessions[logger_id].client_context) == GB_ETW_CLOCK_SYSTEM_TIME)
		return (s64)(ktime_get_real_ns() / 100ULL + GB_ETW_NT_EPOCH_BIAS_100NS);
	return (s64)(ktime_get_ns() / 100ULL);
}

static void gb_etw_rt_flush_locked(struct gb_etw_rt_conn *c)
{
	struct mm_struct *mm;
	bool need_resched = false;

	if (READ_ONCE(c->disconnected) || gb_ke_is_unloading() ||
	    !c->task || list_empty(&c->backlog))
		return;
	mm = get_task_mm(c->task);
	if (!mm)
		return;

	while (!list_empty(&c->backlog) && !READ_ONCE(c->disconnected) && !gb_ke_is_unloading()) {
		struct gb_etw_rt_pending_ev *pe, *ptmp;
		LIST_HEAD(batch);
		u32 first = 0, off = GB_ETW_RT_BUF_HDR, batch_cnt = 0;
		u8 *kbuf;
		u64 buf_va;

		/* Discard any malformed/oversized head entry that can never fit. */
		pe = list_first_entry(&c->backlog, struct gb_etw_rt_pending_ev, node);
		if (GB_ETW_RT_BUF_HDR + pe->len > c->buf_sz) {
			list_del(&pe->node);
			if (c->backlog_cnt > 0)
				c->backlog_cnt--;
			kfree(pe);
			continue;
		}

		/* As many of the queued events as fit into one buffer. */
		list_for_each_entry(pe, &c->backlog, node) {
			if (off + pe->len > c->buf_sz)
				break;
			off += pe->len;
			batch_cnt++;
		}
		if (!gb_etw_rt_claim_pages(c, mm, off, &first)) {
			need_resched = true;
			break;
		}
		kbuf = kvzalloc(off, GFP_KERNEL);
		if (!kbuf) {
			gb_etw_rt_release_pages(c, mm, off, first);
			need_resched = true;
			break;
		}
		off = GB_ETW_RT_BUF_HDR;
		list_for_each_entry_safe(pe, ptmp, &c->backlog, node) {
			if (off + pe->len > c->buf_sz)
				break;
			memcpy(kbuf + off, pe->data, pe->len);
			off += pe->len;
			list_move_tail(&pe->node, &batch);
			if (c->backlog_cnt > 0)
				c->backlog_cnt--;
		}

		buf_va = c->reserve_ptr + (u64)first * GB_ETW_RT_PAGE;
		/* WMI_BUFFER_HEADER (0x48 bytes, verified black-box on Win11) */
		*(u32 *)(kbuf + 0x00) = c->buf_sz;            /* BufferSize */
		*(u32 *)(kbuf + 0x04) = off;                  /* SavedOffset */
		*(u32 *)(kbuf + 0x08) = c->buf_sz + off;      /* CurrentOffset */
		*(s64 *)(kbuf + 0x10) = gb_etw_session_time(c->logger_id); /* TimeStamp */
		*(s64 *)(kbuf + 0x18) = (s64)(++c->seq_no);   /* SequenceNumber */
		*(u64 *)(kbuf + 0x20) = 0ULL;                 /* SlistEntry.Next (set atomically) */
		*(u16 *)(kbuf + 0x28) = c->no_per_cpu ? 0U : (u16)raw_smp_processor_id(); /* ProcessorIndex */
		*(u16 *)(kbuf + 0x2a) = (u16)c->logger_id;    /* LoggerId */
		*(u32 *)(kbuf + 0x2c) = 3U;                   /* State = Flushed */
		*(u32 *)(kbuf + 0x30) = off;                  /* Offset */
		*(u16 *)(kbuf + 0x34) = 0x0021U;              /* BufferFlag (FLUSH_MARKER|PROC_INDEX) */

		if (access_process_vm(c->task, (unsigned long)buf_va,
				      kbuf, off, FOLL_WRITE) == (int)off &&
		    gb_etw_rt_push_slist(mm, c->buf_list_ptr,
					 buf_va + 0x20ULL, buf_va + 0x20ULL)) {
			gb_etw_rt_atomic_inc_u32(mm, c->buf_cnt_ptr);
			smp_wmb();
			if (c->data_ev)
				(void)gb_ke_set_event((PKEVENT)c->data_ev);
			list_for_each_entry_safe(pe, ptmp, &batch, node) {
				list_del(&pe->node);
				kfree(pe);
			}
		} else {
			/* Requeue the batch at the head and give the pages back. */
			gb_etw_rt_release_pages(c, mm, off, first);
			list_splice(&batch, &c->backlog);
			c->backlog_cnt += batch_cnt;
			kvfree(kbuf);
			need_resched = true;
			break;
		}
		kvfree(kbuf);
	}

	mmput(mm);
	if (need_resched && !READ_ONCE(c->disconnected) && !gb_ke_is_unloading())
		schedule_delayed_work(&c->flush_work, msecs_to_jiffies(2));
}

static void gb_etw_rt_flush_work_fn(struct work_struct *work)
{
	struct gb_etw_rt_conn *c = container_of(to_delayed_work(work),
						struct gb_etw_rt_conn, flush_work);

	if (READ_ONCE(c->disconnected) || gb_ke_is_unloading())
		return;
	mutex_lock(&c->io_lock);
	gb_etw_rt_flush_locked(c);
	mutex_unlock(&c->io_lock);
}

static void gb_etw_rt_deliver_one(struct gb_etw_rt_conn *c, const u8 *ev_rec, u32 ev_len)
{
	struct gb_etw_rt_pending_ev *pe, *drop = NULL;

	if (READ_ONCE(c->disconnected) || !c->task || GB_ETW_RT_BUF_HDR + ev_len > c->buf_sz)
		return;
	pe = kmalloc(sizeof(*pe) + ev_len, GFP_KERNEL);
	if (!pe)
		return;
	INIT_LIST_HEAD(&pe->node);
	pe->logger_id = c->logger_id;
	pe->len = ev_len;
	memcpy(pe->data, ev_rec, ev_len);

	mutex_lock(&c->io_lock);
	if (READ_ONCE(c->disconnected)) {
		mutex_unlock(&c->io_lock);
		kfree(pe);
		return;
	}
	if (c->backlog_cnt >= GB_ETW_RT_PENDING_MAX && !list_empty(&c->backlog)) {
		struct mm_struct *mm = get_task_mm(c->task);

		drop = list_first_entry(&c->backlog, struct gb_etw_rt_pending_ev, node);
		list_del(&drop->node);
		c->backlog_cnt--;
		if (mm) {
			if (c->ev_lost_ptr)
				gb_etw_rt_atomic_inc_u32(mm, c->ev_lost_ptr);
			mmput(mm);
		}
	}
	list_add_tail(&pe->node, &c->backlog);
	c->backlog_cnt++;
	gb_etw_rt_flush_locked(c);
	mutex_unlock(&c->io_lock);
	kfree(drop);
}

/*
 * Deliver one ETW event record (EVENT_HEADER + payload, already 8B-aligned)
 * into all active real-time consumers attached to logger_id, or buffer it
 * until a consumer connects.
 */
static void gb_etw_rt_deliver_to_session(u32 logger_id, const u8 *ev_rec, u32 ev_len)
{
	struct gb_etw_rt_conn *c, *targets[8];
	struct gb_etw_rt_pending_ev *pe = NULL, *drop = NULL;
	u32 n = 0, i;
	unsigned long irq_flags;

	if (!logger_id || !ev_rec || ev_len < 80U || ev_len > 0x3f00U)
		return;

	spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
	list_for_each_entry(c, &gb_etw_rt_conns, node) {
		if (c->logger_id == logger_id && !c->disconnected && n < ARRAY_SIZE(targets)) {
			gb_ob_reference(c);
			targets[n++] = c;
		}
	}
	spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);

	if (n == 0) {
		pe = kmalloc(sizeof(*pe) + ev_len, GFP_KERNEL);
		if (!pe)
			return;
		INIT_LIST_HEAD(&pe->node);
		pe->logger_id = logger_id;
		pe->len = ev_len;
		memcpy(pe->data, ev_rec, ev_len);

		spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
		/* Recheck under lock in case a consumer just connected. */
		list_for_each_entry(c, &gb_etw_rt_conns, node) {
			if (c->logger_id == logger_id && !c->disconnected &&
			    n < ARRAY_SIZE(targets)) {
				gb_ob_reference(c);
				targets[n++] = c;
			}
		}
		if (n == 0) {
			if (gb_etw_rt_pending_cnt >= GB_ETW_RT_PENDING_MAX &&
			    !list_empty(&gb_etw_rt_pending)) {
				drop = list_first_entry(&gb_etw_rt_pending,
							struct gb_etw_rt_pending_ev, node);
				list_del(&drop->node);
				gb_etw_rt_pending_cnt--;
			}
			list_add_tail(&pe->node, &gb_etw_rt_pending);
			gb_etw_rt_pending_cnt++;
			pe = NULL;
		}
		spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);
		kfree(drop);
		kfree(pe);
		if (n == 0)
			return;
	}

	for (i = 0; i < n; i++) {
		gb_etw_rt_deliver_one(targets[i], ev_rec, ev_len);
		gb_ob_dereference(targets[i]);
	}
}

/* NtTraceEvent(HANDLE TraceHandle, ULONG Flags, ULONG FieldSize, PVOID Fields) */
NTSTATUS gb_svc_NtTraceEvent(const u64 *a)
{
	u64 handle = a[0];
	u32 flags = (u32)a[1];
	u32 field_sz = (u32)a[2];
	u64 fields = a[3];
	u8 g[GB_ETW_GUID_SIZE] = { };
	u16 target_lids[8];
	u32 n_lids = 0, i;
	bool have_guid = false;
	struct {
		u16 id;
		u8 version, channel, level, opcode;
		u16 task;
		u64 keyword;
	} what = { };
	u16 own_lid = 0;

	_Static_assert(sizeof(what) == 16, "EVENT_DESCRIPTOR size");
	if (!fields || field_sz < 16U || field_sz > 0x3e00U)
		return STATUS_SUCCESS;
	/* The descriptor is in the event's header, or all there is in front of the data. */
	if (copy_from_user(&what, (const void __user *)(uintptr_t)(fields +
			   (field_sz >= 80U ? 0x28U : 0U)), sizeof(what)))
		return STATUS_ACCESS_VIOLATION;

	/* Resolve ProviderId GUID and target real-time session(s). */
	if ((flags & 0x700U) == 0x700U && handle >= 0x10000ULL && handle < TASK_SIZE_MAX) {
		if (!copy_from_user(g, (const void __user *)(uintptr_t)handle, sizeof(g)))
			have_guid = !gb_etw_guid_zero(g);
	} else if (handle && handle < 0x10000000ULL) {
		PVOID obj = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_handle((HANDLE)(uintptr_t)handle,
							 gb_etw_registration_type,
							 &obj, NULL))) {
			struct gb_etw_registration *reg = obj;

			memcpy(g, reg->guid, sizeof(g));
			have_guid = true;
			own_lid = READ_ONCE(reg->enabled) &&
				  gb_etw_wanted(READ_ONCE(reg->enable_level),
						READ_ONCE(reg->enable_property),
						READ_ONCE(reg->match_any),
						READ_ONCE(reg->match_all), what.level, what.keyword) ?
				  READ_ONCE(reg->logger_id) : 0;
			gb_ob_dereference(obj);
		}
	}

	if (have_guid) {
		struct gb_etw_enable_rec *er;
		unsigned long irq_flags;
		bool known = false;

		spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
		hash_for_each_possible(gb_etw_enables, er, node, gb_etw_guid_key(g)) {
			if (!er->is_enabled || !er->logger_id || memcmp(er->guid, g, sizeof(g)) != 0)
				continue;
			known |= er->logger_id == own_lid;
			if (n_lids < ARRAY_SIZE(target_lids) &&
			    gb_etw_wanted(er->level, er->enable_property, er->match_any,
					  er->match_all, what.level, what.keyword))
				target_lids[n_lids++] = er->logger_id;
		}
		spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
		/* Enabled for this process alone: that has no record. */
		if (own_lid && !known && n_lids < ARRAY_SIZE(target_lids))
			target_lids[n_lids++] = own_lid;
	}

	if (unlikely(gb_trace_session)) {
		static atomic_t gb_etw_ev_logs = ATOMIC_INIT(0);

		if ((n_lids > 0 || (handle && handle < 0x10000000ULL)) &&
		    atomic_inc_return(&gb_etw_ev_logs) <= 30) {
			u8 hdr[120] = { };

			if (!copy_from_user(hdr, (const void __user *)(uintptr_t)fields,
					    min_t(u32, field_sz, sizeof(hdr))))
				pr_info("glassbone[etw]: NtTraceEvent pid=%d h=%llx flg=0x%x sz=%u lids=%u d0=%08x d1=%08x q50=%llx q58=%llx q60=%llx q68=%llx q70=%llx guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
					task_tgid_vnr(current), (unsigned long long)handle,
					flags, field_sz, n_lids,
					*(const u32 *)(hdr + 0x28), *(const u32 *)(hdr + 0x2c),
					(unsigned long long)(*(const u64 *)(hdr + 0x50)),
					(unsigned long long)(*(const u64 *)(hdr + 0x58)),
					(unsigned long long)(*(const u64 *)(hdr + 0x60)),
					(unsigned long long)(*(const u64 *)(hdr + 0x68)),
					(unsigned long long)(*(const u64 *)(hdr + 0x70)),
					*(const u32 *)(g + 0), *(const u16 *)(g + 4),
					*(const u16 *)(g + 6), g[8], g[9], g[10],
					g[11], g[12], g[13], g[14], g[15]);
		}
	}

	if (n_lids > 0) {
		/*
		 * Build an 8B-aligned WMI buffer event record: 80B EVENT_HEADER
		 * (+0x00 unaligned Size, +0x02 marker 0xc013) + gathered UserData.
		 * For ETW_NT_FLAGS_TRACE_EVENT (0x300) with FieldSize == 120:
		 *   +0x00..+0x4f: EVENT_HEADER (with EventDescriptor @+0x28)
		 *   +0x54:        u32 UserDataCount
		 *   +0x58:        u64 UserData (EVENT_DATA_DESCRIPTOR[UserDataCount])
		 */
		u8 *raw = kmalloc(field_sz, GFP_KERNEL);

		if (raw) {
			if (!copy_from_user(raw, (const void __user *)(uintptr_t)fields, field_sz)) {
				u8 *ev = NULL;
				u32 raw_ev_sz = 0, ev_len = 0;
				u32 pid_nt = gb_etw_cur_pid();
				u32 tid_nt = (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
				s64 now_qpc = (s64)(ktime_get_ns() / 100ULL);

				if (field_sz == 120U && (flags & 0x700U) == 0x300U) {
					u32 ud_cnt = *(const u32 *)(raw + 0x54);
					u64 ud_ptr = *(const u64 *)(raw + 0x58);
					struct {
						u64 ptr;
						u32 size;
						u32 reserved;
					} *descs = NULL;
					u32 total_ud = 0, d;

					if (ud_cnt > 128U)
						ud_cnt = 128U;
					if (ud_cnt > 0U && ud_ptr) {
						descs = kmalloc_array(ud_cnt, sizeof(*descs), GFP_KERNEL);
						if (descs &&
						    !copy_from_user(descs,
								    (const void __user *)(uintptr_t)ud_ptr,
								    ud_cnt * sizeof(*descs))) {
							for (d = 0; d < ud_cnt; d++) {
								if ((descs[d].reserved & 0xffU) != 0U)
									continue;
								if (descs[d].size > 0x3e00U - total_ud)
									break;
								total_ud += descs[d].size;
							}
						} else {
							kfree(descs);
							descs = NULL;
							ud_cnt = 0;
						}
					}
					raw_ev_sz = 80U + total_ud;
					ev_len = ALIGN(raw_ev_sz, 8U);
					ev = kzalloc(ev_len, GFP_KERNEL);
					if (ev) {
						u32 off = 80U;

						memcpy(ev, raw, 80U);
						*(u16 *)(ev + 0x00) = (u16)raw_ev_sz;
						*(u16 *)(ev + 0x02) = 0xc013U;
						if (*(u16 *)(ev + 0x04) == 0)
							*(u16 *)(ev + 0x04) = 0x0050U;
						if (*(u32 *)(ev + 0x08) == 0)
							*(u32 *)(ev + 0x08) = tid_nt;
						if (*(u32 *)(ev + 0x0c) == 0)
							*(u32 *)(ev + 0x0c) = pid_nt;
						if (*(s64 *)(ev + 0x10) == 0)
							*(s64 *)(ev + 0x10) = now_qpc;
						if (gb_etw_guid_zero(ev + 0x18))
							memcpy(ev + 0x18, g, GB_ETW_GUID_SIZE);
						for (d = 0; descs && d < ud_cnt; d++) {
							if ((descs[d].reserved & 0xffU) != 0U)
								continue;
							if (!descs[d].size || off + descs[d].size > raw_ev_sz)
								continue;
							if (descs[d].ptr &&
							    !copy_from_user(ev + off,
									    (const void __user *)(uintptr_t)descs[d].ptr,
									    descs[d].size))
								off += descs[d].size;
						}
						if (unlikely(gb_trace_session)) {
							char sbuf[160];
							u32 si = 0, bi;

							for (bi = 0; bi + 1 < total_ud && si + 1 < sizeof(sbuf); bi += 2) {
								u16 ch = *(const u16 *)(ev + 80 + bi);

								sbuf[si++] = (ch >= 32 && ch < 127) ? (char)ch : (ch == 0 ? '|' : '.');
							}
							sbuf[si] = '\0';
							pr_info("glassbone[etw]: ev_built pid=%d raw_sz=%u ev_len=%u ud_cnt=%u tot_ud=%u txt='%s'\n",
								task_tgid_vnr(current), raw_ev_sz, ev_len, ud_cnt, total_ud, sbuf);
						}
					}
					kfree(descs);
				} else if (field_sz >= 80U) {
					raw_ev_sz = field_sz;
					ev_len = ALIGN(raw_ev_sz, 8U);
					ev = kzalloc(ev_len, GFP_KERNEL);
					if (ev) {
						memcpy(ev, raw, field_sz);
						*(u16 *)(ev + 0x00) = (u16)raw_ev_sz;
						*(u16 *)(ev + 0x02) = 0xc013U;
						if (*(u16 *)(ev + 0x04) == 0)
							*(u16 *)(ev + 0x04) = 0x0050U;
						if (*(u32 *)(ev + 0x08) == 0)
							*(u32 *)(ev + 0x08) = tid_nt;
						if (*(u32 *)(ev + 0x0c) == 0)
							*(u32 *)(ev + 0x0c) = pid_nt;
						if (*(s64 *)(ev + 0x10) == 0)
							*(s64 *)(ev + 0x10) = now_qpc;
						if (gb_etw_guid_zero(ev + 0x18))
							memcpy(ev + 0x18, g, GB_ETW_GUID_SIZE);
					}
				} else {
					/* Wrap descriptor + user data into 80B EVENT_HEADER */
					u32 pay_len = (field_sz > 16U) ? (field_sz - 16U) : 0U;

					raw_ev_sz = 80U + pay_len;
					ev_len = ALIGN(raw_ev_sz, 8U);
					ev = kzalloc(ev_len, GFP_KERNEL);
					if (ev) {
						*(u16 *)(ev + 0x00) = (u16)raw_ev_sz;
						*(u16 *)(ev + 0x02) = 0xc013U;
						*(u16 *)(ev + 0x04) = 0x0050U;
						*(u32 *)(ev + 0x08) = tid_nt;
						*(u32 *)(ev + 0x0c) = pid_nt;
						*(s64 *)(ev + 0x10) = now_qpc;
						memcpy(ev + 0x18, g, GB_ETW_GUID_SIZE);
						if (field_sz >= 16U)
							memcpy(ev + 0x28, raw, 16U);
						if (pay_len > 0U)
							memcpy(ev + 0x50, raw + 16U, pay_len);
					}
				}
				if (ev) {
					for (i = 0; i < n_lids; i++) {
						*(s64 *)(ev + 0x10) =
							gb_etw_session_time(target_lids[i]);
						gb_etw_rt_deliver_to_session(target_lids[i],
									     ev, ev_len);
					}
					kfree(ev);
				}
			}
			kfree(raw);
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
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	if (copy_to_user((void __user *)(uintptr_t)out, clock, sizeof(clock)))
		return STATUS_ACCESS_VIOLATION;
	*ret = sizeof(clock);
	return STATUS_SUCCESS;
}

/*
 * Synchronous ETW reply slots: link EtwSendDataBlock(fn=17, reply_requested=1)
 * -> EtwSendReplyDataBlock(fn=18) -> EtwReceiveReplyDataBlock(fn=19).
 */
struct gb_etw_reply_slot {
	struct list_head node;
	u32 id;
	u32 expected;
	u32 received;
	u32 source_pid;
	u8 dest_guid[GB_ETW_GUID_SIZE];
	u8 *reply_buf;
	u32 reply_len;
	wait_queue_head_t wq;
	refcount_t refs;
};

static DEFINE_SPINLOCK(gb_etw_replies_lock);
static LIST_HEAD(gb_etw_replies);
static atomic_t gb_etw_next_reply_id = ATOMIC_INIT(1);

static void gb_etw_reply_put(struct gb_etw_reply_slot *s)
{
	if (!s || !refcount_dec_and_test(&s->refs))
		return;
	kfree(s->reply_buf);
	kfree(s);
}

static u32 gb_etw_reply_alloc(u32 expected, const u8 dest_guid[GB_ETW_GUID_SIZE], u32 source_pid)
{
	struct gb_etw_reply_slot *s, *old = NULL;
	unsigned long irq_flags;
	u32 id, count = 0;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return 0;
	do {
		id = (u32)atomic_inc_return(&gb_etw_next_reply_id) & 0x7fffffffU;
	} while (id == 0);
	s->id = id;
	s->expected = expected;
	s->source_pid = source_pid;
	memcpy(s->dest_guid, dest_guid, GB_ETW_GUID_SIZE);
	init_waitqueue_head(&s->wq);
	refcount_set(&s->refs, 1);

	spin_lock_irqsave(&gb_etw_replies_lock, irq_flags);
	list_add_tail(&s->node, &gb_etw_replies);
	{
		struct gb_etw_reply_slot *it;

		list_for_each_entry(it, &gb_etw_replies, node)
			count++;
		if (count > 64U) {
			old = list_first_entry(&gb_etw_replies, struct gb_etw_reply_slot, node);
			list_del_init(&old->node);
		}
	}
	spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
	if (old)
		gb_etw_reply_put(old);
	return id;
}

/* EtwSendReplyDataBlock (fn = 18 / 0x12): 72B+ ETW_NOTIFICATION_HEADER reply */
static NTSTATUS gb_etw_send_reply_data_block(u64 in, u32 in_len, u32 *ret)
{
	u8 hdr_raw[72];
	u32 notif_sz, reply_id;
	u8 *buf;
	struct gb_etw_reply_slot *s = NULL, *it;
	unsigned long irq_flags;

	*ret = 0;
	if (!in || in_len < 72U || in_len > GB_ETW_MAX_NOTIF_BYTES)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(hdr_raw, (const void __user *)(uintptr_t)in, sizeof(hdr_raw)))
		return STATUS_ACCESS_VIOLATION;
	notif_sz = *(const u32 *)(hdr_raw + 0x04);
	if (notif_sz != in_len)
		return STATUS_INVALID_PARAMETER;
	reply_id = (u32)(*(const u64 *)(hdr_raw + 0x18));
	if (unlikely(gb_trace_session))
		pr_info("glassbone[etw]: send_reply_in pid=%d type=%u sz=%u rh=%llx\n",
			task_tgid_vnr(current), *(const u32 *)(hdr_raw + 0x00),
			notif_sz, (unsigned long long)(*(const u64 *)(hdr_raw + 0x18)));
	if (reply_id == 0U)
		return STATUS_INVALID_HANDLE;

	buf = kmalloc(in_len, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	if (copy_from_user(buf, (const void __user *)(uintptr_t)in, in_len)) {
		kfree(buf);
		return STATUS_ACCESS_VIOLATION;
	}

	spin_lock_irqsave(&gb_etw_replies_lock, irq_flags);
	list_for_each_entry(it, &gb_etw_replies, node) {
		if (it->id == reply_id) {
			s = it;
			refcount_inc(&s->refs);
			if (!s->reply_buf) {
				s->reply_buf = buf;
				s->reply_len = in_len;
				buf = NULL;
			}
			s->received++;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
	kfree(buf);
	if (!s)
		return STATUS_INVALID_HANDLE;
	if (unlikely(gb_trace_session))
		pr_info("glassbone[etw]: send_reply pid=%d id=%u len=%u\n",
			task_tgid_vnr(current), reply_id, in_len);
	wake_up_all(&s->wq);
	gb_etw_reply_put(s);
	return STATUS_SUCCESS;
}

/* EtwReceiveReplyDataBlock (fn = 19 / 0x13): 8B { u32 reply_id, u32 timeout_ms } */
static NTSTATUS gb_etw_recv_reply_data_block(u64 in, u32 in_len, u64 out, u32 out_len, u32 *ret)
{
	u64 raw_in = 0;
	u32 reply_id, timeout_ms, wait_ms;
	struct gb_etw_reply_slot *s = NULL, *it;
	unsigned long irq_flags;
	u8 synth[72];
	u8 *src = NULL;
	u32 src_len = 0;
	NTSTATUS st = STATUS_SUCCESS;

	*ret = 0;
	if (!in || in_len != sizeof(raw_in))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&raw_in, (const void __user *)(uintptr_t)in, sizeof(raw_in)))
		return STATUS_ACCESS_VIOLATION;
	reply_id = (u32)(raw_in & 0xffffffffULL);
	timeout_ms = (u32)(raw_in >> 32);
	if (reply_id == 0U)
		return STATUS_INVALID_HANDLE;

	spin_lock_irqsave(&gb_etw_replies_lock, irq_flags);
	list_for_each_entry(it, &gb_etw_replies, node) {
		if (it->id == reply_id) {
			s = it;
			refcount_inc(&s->refs);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
	if (!s)
		return STATUS_INVALID_HANDLE;

	wait_ms = (timeout_ms == 0U) ? 0U :
		  (timeout_ms == 0xffffffffU) ? 2U : min_t(u32, timeout_ms, 2U);
	if (wait_ms > 0U && READ_ONCE(s->received) == 0U)
		(void)wait_event_interruptible_timeout(s->wq, READ_ONCE(s->received) > 0U,
						       msecs_to_jiffies(wait_ms));

	spin_lock_irqsave(&gb_etw_replies_lock, irq_flags);
	if (s->reply_buf && s->reply_len >= 72U) {
		src_len = s->reply_len;
		src = kmemdup(s->reply_buf, src_len, GFP_ATOMIC);
	}
	if (!list_empty(&s->node)) {
		list_del_init(&s->node);
		/* Drop list ownership reference after releasing spinlock. */
		spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
		gb_etw_reply_put(s);
	} else {
		spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
	}

	if (!src) {
		memset(synth, 0, sizeof(synth));
		*(u32 *)(synth + 0x00) = 3U;
		*(u32 *)(synth + 0x04) = sizeof(synth);
		*(u32 *)(synth + 0x14) = 1U;
		*(u64 *)(synth + 0x18) = (u64)reply_id;
		*(u32 *)(synth + 0x24) = s->source_pid;
		memcpy(synth + 0x28, s->dest_guid, GB_ETW_GUID_SIZE);
		src = synth;
		src_len = sizeof(synth);
	}

	if (!out || out_len < src_len) {
		*ret = src_len;
		st = STATUS_BUFFER_TOO_SMALL;
	} else if (copy_to_user((void __user *)(uintptr_t)out, src, src_len)) {
		st = STATUS_ACCESS_VIOLATION;
	} else {
		*ret = src_len;
		st = STATUS_SUCCESS;
	}
	if (src != synth)
		kfree(src);
	gb_etw_reply_put(s);
	return st;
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
		st = gb_etw_realtime_connect(a[1], in_len, a[3], out_len, &ret);
		break;
	case GB_ETW_REALTIME_DISCONNECT:
		st = gb_etw_realtime_disconnect(a[1], in_len, &ret);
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
		st = gb_etw_recv_reply_data_block(a[1], in_len, a[3], out_len, &ret);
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
		if (free_id)
			providers += gb_etw_enable_providers_at_boot(sub, (u16)free_id);
		gb_ob_close_handle(sub);
	}

	kfree(enum_buf);
	gb_ob_close_handle(root);
	pr_info("glassbone: ETW AutoLoggers started (%u sessions, %u providers)\n", started,
		providers);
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

static void gb_etw_rt_conn_delete(PVOID obj)
{
	struct gb_etw_rt_conn *c = obj;
	struct gb_etw_rt_pending_ev *pe, *ptmp;
	unsigned long irq_flags;

	if (!c)
		return;
	spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
	WRITE_ONCE(c->disconnected, true);
	if (!list_empty(&c->node))
		list_del_init(&c->node);
	spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);
	cancel_delayed_work_sync(&c->flush_work);
	mutex_lock(&c->io_lock);
	list_for_each_entry_safe(pe, ptmp, &c->backlog, node) {
		list_del(&pe->node);
		kfree(pe);
	}
	c->backlog_cnt = 0;
	mutex_unlock(&c->io_lock);
	if (c->data_ev) {
		gb_ob_dereference(c->data_ev);
		c->data_ev = NULL;
	}
	if (c->disc_ev) {
		gb_ob_dereference(c->disc_ev);
		c->disc_ev = NULL;
	}
	if (c->task) {
		put_task_struct(c->task);
		c->task = NULL;
	}
}

int gb_etw_init(void)
{
	struct gb_ob_native_procs procs = {
		.delete_proc = gb_etw_registration_delete,
	};
	struct gb_ob_native_procs rt_procs = {
		.delete_proc = gb_etw_rt_conn_delete,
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
	if (gb_ob_create_type(L"EtwConsumer", &gb_etw_registration_init, &rt_procs,
			      &gb_etw_rt_conn_type)) {
		kvfree(gb_etw_sessions);
		gb_etw_sessions = NULL;
		gb_etw_registration_type = NULL;
		return -ENOMEM;
	}
	return 0;
}

void gb_etw_exit(void)
{
	LIST_HEAD(dead_notifs);
	HLIST_HEAD(dead_enables);
	struct hlist_node *entmp;
	int bkt;
	LIST_HEAD(dead_replies);
	LIST_HEAD(dead_conns);
	LIST_HEAD(dead_pending);
	struct gb_etw_proc_notify *pn, *pntmp;
	struct gb_etw_notif_msg *m, *mtmp;
	struct gb_etw_enable_rec *er;
	struct gb_etw_reply_slot *rs, *rstmp;
	struct gb_etw_rt_conn *rc, *rctmp;
	struct gb_etw_rt_pending_ev *pe, *ptmp;
	unsigned long irq_flags;

	spin_lock_irqsave(&gb_etw_rt_lock, irq_flags);
	list_for_each_entry_safe(rc, rctmp, &gb_etw_rt_conns, node) {
		WRITE_ONCE(rc->disconnected, true);
		gb_ob_reference(rc);
		list_move_tail(&rc->node, &dead_conns);
	}
	list_splice_init(&gb_etw_rt_pending, &dead_pending);
	gb_etw_rt_pending_cnt = 0;
	spin_unlock_irqrestore(&gb_etw_rt_lock, irq_flags);
	list_for_each_entry_safe(rc, rctmp, &dead_conns, node) {
		list_del_init(&rc->node);
		cancel_delayed_work_sync(&rc->flush_work);
		gb_ob_dereference(rc);
	}
	list_for_each_entry_safe(pe, ptmp, &dead_pending, node) {
		list_del(&pe->node);
		kfree(pe);
	}

	spin_lock_irqsave(&gb_etw_replies_lock, irq_flags);
	list_splice_init(&gb_etw_replies, &dead_replies);
	spin_unlock_irqrestore(&gb_etw_replies_lock, irq_flags);
	list_for_each_entry_safe(rs, rstmp, &dead_replies, node) {
		list_del_init(&rs->node);
		gb_etw_reply_put(rs);
	}

	spin_lock_irqsave(&gb_etw_enables_lock, irq_flags);
	hash_for_each_safe(gb_etw_enables, bkt, entmp, er, node) {
		hash_del(&er->node);
		hlist_add_head(&er->node, &dead_enables);
	}
	gb_etw_enables_count = 0;
	spin_unlock_irqrestore(&gb_etw_enables_lock, irq_flags);
	hlist_for_each_entry_safe(er, entmp, &dead_enables, node)
		kfree(er);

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
	for (u32 i = 0; gb_etw_sessions && i < GB_ETW_MAX_SESSIONS; i++)
		kfree(gb_etw_sessions[i].disallowed);
	kvfree(gb_etw_sessions);
	gb_etw_sessions = NULL;
	mutex_unlock(&gb_etw_sessions_lock);
	gb_etw_registration_type = NULL;
	gb_etw_rt_conn_type = NULL;
}
