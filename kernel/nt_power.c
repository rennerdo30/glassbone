// SPDX-License-Identifier: GPL-2.0-only
/*
 * Power Manager system services (NtPowerInformation) of glassbone.ko.
 *
 * Implements Ring-0 NtPowerInformation queries including SystemPowerCapabilities,
 * SystemBatteryState, ProcessorInformation, PowerSettingNotificationName (0x3a)
 * backed by real kernel WNF sources (nt_wnf.h), PowerSettingValue (0x3b), and
 * level 0x42.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_power.h"
#include "nt_power_request.h"
#include "nt_alpc.h"
#include "nt_exports.h"
#include "nt_wnf.h"
#include "nt_caller.h"

#define GB_POWER_CAPABILITIES              4U
#define GB_POWER_BATTERY_STATE             5U
#define GB_POWER_PROCESSOR_INFO            11U
#define GB_POWER_EXECUTION_STATE           16U
#define GB_POWER_VIDEO_STATE               29U
#define GB_POWER_REQUEST_CREATE            43U
#define GB_POWER_REQUEST_ACTION            44U
#define GB_POWER_SETTING_NOTIFICATION_NAME 0x3aU
#define GB_POWER_SETTING_VALUE             0x3bU
#define GB_POWER_LEVEL_66                  0x42U
#define GB_POWER_PLATFORM_ROLE             75U
#define GB_POWER_INFORMATION_INTERNAL      87U

#define GB_POWER_GUID_LEN                  16U
#define GB_POWER_NOTIFY_IN_LEN             20U
#define GB_POWER_WNF_DATA_LEN              36U
#define GB_POWER_VALUE_OUT_LEN             (4U + GB_POWER_WNF_DATA_LEN)
#define GB_POWER_MAX_ZERO_LEN              (1024U * 1024U)
#define GB_POWER_MAX_CPUS                  1024U

/* Known Windows power setting GUIDs (little-endian wire layout). */
static const u8 gb_guid_console_display_state[GB_POWER_GUID_LEN] = {
	0x56, 0x95, 0xe6, 0x6f, 0x4a, 0x70, 0xa0, 0x47,
	0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47,
};
static const u8 gb_guid_monitor_power_on[GB_POWER_GUID_LEN] = {
	0x15, 0x10, 0x73, 0x02, 0x10, 0x45, 0x26, 0x45,
	0x99, 0xe6, 0xe5, 0xa1, 0x7e, 0xbd, 0x1a, 0xea,
};
static const u8 gb_guid_session_display_status[GB_POWER_GUID_LEN] = {
	0x0e, 0xc2, 0x84, 0x2b, 0x23, 0xad, 0xdf, 0x4d,
	0x93, 0xdb, 0x05, 0xff, 0xbd, 0x7e, 0xfc, 0xa5,
};
static const u8 gb_guid_session_user_presence[GB_POWER_GUID_LEN] = {
	0x48, 0x45, 0x0f, 0x3c, 0x3f, 0xc0, 0x4d, 0x4c,
	0xb9, 0xf2, 0x23, 0x7e, 0xde, 0x68, 0x63, 0x76,
};
static const u8 gb_guid_global_user_presence[GB_POWER_GUID_LEN] = {
	0x1d, 0x8a, 0x6e, 0x78, 0x27, 0xb4, 0x44, 0x43,
	0x92, 0x07, 0x09, 0xe7, 0x0b, 0xdc, 0xbe, 0xa9,
};
static const u8 gb_guid_lidswitch_state_change[GB_POWER_GUID_LEN] = {
	0x4d, 0x0f, 0x3e, 0xba, 0x17, 0xb8, 0x94, 0x40,
	0xa2, 0xd1, 0xd5, 0x63, 0x79, 0xe6, 0xa0, 0xf3,
};
static const u8 gb_guid_allow_display_required[GB_POWER_GUID_LEN] = {
	0xda, 0xb8, 0xce, 0xa9, 0x46, 0xcd, 0xfb, 0x44,
	0xa9, 0x8b, 0x02, 0xaf, 0x69, 0xde, 0x46, 0x23,
};
static const u8 gb_guid_battery_percentage_remaining[GB_POWER_GUID_LEN] = {
	0x41, 0x80, 0xad, 0xa7, 0x5a, 0xb4, 0xae, 0x4c,
	0x87, 0xa3, 0xee, 0xcb, 0xb4, 0x68, 0xa9, 0xe1,
};
static const u8 gb_guid_acdc_power_source[GB_POWER_GUID_LEN] = {
	0x59, 0x9a, 0x3e, 0x5d, 0xd5, 0xe9, 0x00, 0x4b,
	0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48,
};

struct gb_power_wnf_node {
	struct list_head node;
	struct pid *owner;
	u64 exec_id;
	u8 guid[GB_POWER_GUID_LEN];
	struct gb_wnf_source source;
	u32 stamp;
	bool pending;
};

/* Lock ordering: gb_wnf_lock (mutex) -> gb_power_lock (spinlock).
 * Never hold gb_power_lock across gb_wnf_source_create/publish/delete.
 */
static DEFINE_SPINLOCK(gb_power_lock);
static LIST_HEAD(gb_power_sources);

/*
 * Format the 36-byte power setting state payload shared by WNF notifications
 * (level 0x3a) and direct power setting queries (level 0x3b): three 12-byte
 * records { u32 id, u32 data_len (4), u32 value }.
 */
static void gb_power_fill_setting_payload(const u8 guid[GB_POWER_GUID_LEN],
					  u8 out[GB_POWER_WNF_DATA_LEN])
{
	u32 id = 1U;
	u32 val = 0U;
	u32 rec[3];
	unsigned int i;

	if (!memcmp(guid, gb_guid_console_display_state, GB_POWER_GUID_LEN)) {
		id = 0x114U;
		val = 1U; /* PowerMonitorOn */
	} else if (!memcmp(guid, gb_guid_monitor_power_on, GB_POWER_GUID_LEN)) {
		id = 0x115U;
		val = 1U; /* On */
	} else if (!memcmp(guid, gb_guid_session_display_status, GB_POWER_GUID_LEN)) {
		id = 0x114U;
		val = 1U; /* PowerMonitorOn */
	} else if (!memcmp(guid, gb_guid_session_user_presence, GB_POWER_GUID_LEN) ||
		   !memcmp(guid, gb_guid_global_user_presence, GB_POWER_GUID_LEN)) {
		id = 0x114U;
		val = 0U; /* PowerUserPresent */
	} else if (!memcmp(guid, gb_guid_lidswitch_state_change, GB_POWER_GUID_LEN) ||
		   !memcmp(guid, gb_guid_allow_display_required, GB_POWER_GUID_LEN)) {
		id = 0x114U;
		val = 1U;
	} else if (!memcmp(guid, gb_guid_battery_percentage_remaining, GB_POWER_GUID_LEN)) {
		id = 1U;
		val = 100U;
	} else if (!memcmp(guid, gb_guid_acdc_power_source, GB_POWER_GUID_LEN)) {
		id = 1U;
		val = 0U; /* PoAc */
	}

	rec[0] = id;
	rec[1] = sizeof(u32);
	rec[2] = val;
	for (i = 0; i < 3; i++)
		memcpy(out + i * sizeof(rec), rec, sizeof(rec));
}

static bool gb_power_wnf_peek(u64 name, void *out, u32 capacity, u32 *out_len, u32 *stamp)
{
	struct gb_power_wnf_node *p;
	u8 guid[GB_POWER_GUID_LEN];
	u32 s = 0;
	bool found = false;
	unsigned long flags;

	if (capacity < GB_POWER_WNF_DATA_LEN)
		return false;

	spin_lock_irqsave(&gb_power_lock, flags);
	list_for_each_entry(p, &gb_power_sources, node) {
		if (p->source.name == name) {
			if (p->pending) {
				memcpy(guid, p->guid, sizeof(guid));
				s = p->stamp;
				found = true;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&gb_power_lock, flags);

	if (!found)
		return false;

	gb_power_fill_setting_payload(guid, out);
	*out_len = GB_POWER_WNF_DATA_LEN;
	*stamp = s;
	return true;
}

static bool gb_power_wnf_consume(u64 name, u32 stamp)
{
	struct gb_power_wnf_node *p;
	bool ok = false;
	unsigned long flags;

	spin_lock_irqsave(&gb_power_lock, flags);
	list_for_each_entry(p, &gb_power_sources, node) {
		if (p->source.name == name) {
			if (p->pending && p->stamp == stamp) {
				p->pending = false;
				ok = true;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&gb_power_lock, flags);
	return ok;
}

static const struct gb_wnf_source_ops gb_power_wnf_ops = {
	.peek = gb_power_wnf_peek,
	.consume = gb_power_wnf_consume,
};

static NTSTATUS gb_power_get_or_create_wnf(const u8 guid[GB_POWER_GUID_LEN], u64 *out_name)
{
	struct pid *cur_pid = task_tgid(current);
	u64 cur_exec = READ_ONCE(current->self_exec_id);
	struct gb_power_wnf_node *p, *fresh;
	struct gb_wnf_source src;
	unsigned long flags;
	NTSTATUS st;

	if (current->flags & PF_EXITING)
		return STATUS_PROCESS_IS_TERMINATING;

	spin_lock_irqsave(&gb_power_lock, flags);
	list_for_each_entry(p, &gb_power_sources, node) {
		if (p->owner == cur_pid && p->exec_id == cur_exec &&
		    !memcmp(p->guid, guid, GB_POWER_GUID_LEN)) {
			*out_name = p->source.name;
			spin_unlock_irqrestore(&gb_power_lock, flags);
			return STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_power_lock, flags);

	fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);
	if (!fresh)
		return STATUS_NO_MEMORY;

	st = gb_wnf_source_create(&fresh->source, GB_POWER_WNF_DATA_LEN, &gb_power_wnf_ops);
	if (!NT_SUCCESS(st)) {
		kfree(fresh);
		return st;
	}
	fresh->owner = get_pid(cur_pid);
	fresh->exec_id = cur_exec;
	memcpy(fresh->guid, guid, GB_POWER_GUID_LEN);
	fresh->stamp = 1U;
	fresh->pending = true;

	spin_lock_irqsave(&gb_power_lock, flags);
	if (current->flags & PF_EXITING) {
		spin_unlock_irqrestore(&gb_power_lock, flags);
		gb_wnf_source_delete(&fresh->source);
		put_pid(fresh->owner);
		kfree(fresh);
		return STATUS_PROCESS_IS_TERMINATING;
	}
	list_for_each_entry(p, &gb_power_sources, node) {
		if (p->owner == cur_pid && p->exec_id == cur_exec &&
		    !memcmp(p->guid, guid, GB_POWER_GUID_LEN)) {
			*out_name = p->source.name;
			spin_unlock_irqrestore(&gb_power_lock, flags);
			gb_wnf_source_delete(&fresh->source);
			put_pid(fresh->owner);
			kfree(fresh);
			return STATUS_SUCCESS;
		}
	}
	list_add_tail(&fresh->node, &gb_power_sources);
	src = fresh->source;
	*out_name = src.name;
	spin_unlock_irqrestore(&gb_power_lock, flags);

	gb_wnf_source_publish(&src);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_power_query_capabilities(u32 in_len, u64 out_ptr, u32 out_len)
{
	u8 cap[76];
	u32 rtc_wake = 4U; /* PowerSystemSleeping3 */
	u32 min_wake = 4U;
	u32 low_lat = 1U;

	if (in_len != 0)
		return STATUS_INVALID_PARAMETER;
	if (!out_ptr || out_len < sizeof(cap))
		return STATUS_BUFFER_TOO_SMALL;

	memset(cap, 0, sizeof(cap));
	cap[0] = 1; /* PowerButtonPresent */
	/* No sleep states: when the computer sleeps is Linux' decision. The Start menu offers no "Sleep" then. */
	cap[7] = 1; /* SystemS5 */
	cap[9] = 1; /* FullWake */
	/* Win11 SDK winnt.h SYSTEM_POWER_CAPABILITIES (76 bytes):
	 * cap[20] = AoAc (0 = S3 desktop), cap[64..75] = RtcWake/MinDeviceWakeState/DefaultLowLatencyWake.
	 */
	memcpy(cap + 64, &rtc_wake, sizeof(rtc_wake));
	memcpy(cap + 68, &min_wake, sizeof(min_wake));
	memcpy(cap + 72, &low_lat, sizeof(low_lat));

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, cap, sizeof(cap)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_power_query_battery_state(u32 in_len, u64 out_ptr, u32 out_len)
{
	u8 bat[32];

	if (in_len != 0)
		return STATUS_INVALID_PARAMETER;
	if (!out_ptr || out_len < sizeof(bat))
		return STATUS_BUFFER_TOO_SMALL;

	memset(bat, 0, sizeof(bat));
	bat[0] = 1; /* AcOnLine */
	if (copy_to_user((void __user *)(uintptr_t)out_ptr, bat, sizeof(bat)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_power_query_processor_info(u64 out_ptr, u32 out_len)
{
	u32 n, i, rem;
	struct {
		u32 number;
		u32 max_mhz;
		u32 current_mhz;
		u32 mhz_limit;
		u32 max_idle_state;
		u32 current_idle_state;
	} info;

	if (!out_ptr || out_len < sizeof(info))
		return STATUS_BUFFER_TOO_SMALL;
	if (out_len > GB_POWER_MAX_ZERO_LEN)
		return STATUS_INVALID_PARAMETER;

	n = min_t(u32, out_len / (u32)sizeof(info), GB_POWER_MAX_CPUS);
	for (i = 0; i < n; i++) {
		info.number = i;
		info.max_mhz = 3200U;
		info.current_mhz = 3200U;
		info.mhz_limit = 3200U;
		info.max_idle_state = 1U;
		info.current_idle_state = 1U;
		if (copy_to_user((void __user *)(uintptr_t)(out_ptr + (u64)i * sizeof(info)),
				 &info, sizeof(info)))
			return STATUS_ACCESS_VIOLATION;
	}
	rem = out_len - n * (u32)sizeof(info);
	if (rem && clear_user((void __user *)(uintptr_t)(out_ptr + (u64)n * sizeof(info)), rem))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_power_setting_notification_name(u64 in_ptr, u32 in_len,
						   u64 out_ptr, u32 out_len)
{
	u8 guid[GB_POWER_GUID_LEN];
	u8 in_buf[GB_POWER_NOTIFY_IN_LEN];
	u64 wnf_name = 0;
	NTSTATUS st;

	if (!out_ptr || out_len != sizeof(wnf_name))
		return STATUS_BUFFER_TOO_SMALL;

	if (in_len == 0) {
		memset(guid, 0, sizeof(guid));
	} else if (in_len == GB_POWER_NOTIFY_IN_LEN) {
		if (!in_ptr)
			return STATUS_INVALID_PARAMETER;
		if (copy_from_user(in_buf, (const void __user *)(uintptr_t)in_ptr,
				   sizeof(in_buf)))
			return STATUS_ACCESS_VIOLATION;
		memcpy(guid, in_buf, sizeof(guid));
	} else {
		return STATUS_BUFFER_TOO_SMALL;
	}

	st = gb_power_get_or_create_wnf(guid, &wnf_name);
	if (!NT_SUCCESS(st))
		return st;

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, &wnf_name, sizeof(wnf_name)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_power_setting_value(u64 in_ptr, u32 in_len, u64 out_ptr, u32 out_len)
{
	u8 guid[GB_POWER_GUID_LEN];
	u8 out_buf[GB_POWER_VALUE_OUT_LEN];
	u32 data_len = GB_POWER_WNF_DATA_LEN;

	if (!in_ptr || in_len == 0 || !out_ptr || out_len == 0)
		return STATUS_INVALID_PARAMETER;
	if (in_len != GB_POWER_GUID_LEN)
		return STATUS_BUFFER_TOO_SMALL;
	if (out_len > GB_POWER_MAX_ZERO_LEN)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(guid, (const void __user *)(uintptr_t)in_ptr, sizeof(guid)))
		return STATUS_ACCESS_VIOLATION;
	if (out_len < sizeof(out_buf))
		return STATUS_BUFFER_TOO_SMALL;

	memcpy(out_buf, &data_len, sizeof(data_len));
	gb_power_fill_setting_payload(guid, out_buf + sizeof(data_len));

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, out_buf, sizeof(out_buf)))
		return STATUS_ACCESS_VIOLATION;
	if (out_len > sizeof(out_buf) &&
	    clear_user((void __user *)(uintptr_t)(out_ptr + sizeof(out_buf)),
		       out_len - sizeof(out_buf)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/*
 * NtPowerInformation(POWER_INFORMATION_LEVEL InformationLevel,
 *                    PVOID InputBuffer, ULONG InputBufferLength,
 *                    PVOID OutputBuffer, ULONG OutputBufferLength)
 */
NTSTATUS gb_svc_NtPowerInformation(const u64 *a)
{
	u32 level = (u32)a[0];
	u64 in_ptr = a[1];
	u32 in_len = (u32)a[2];
	u64 out_ptr = a[3];
	u32 out_len = (u32)a[4];
	NTSTATUS st;

	switch (level) {
	case GB_POWER_CAPABILITIES:
		st = gb_power_query_capabilities(in_len, out_ptr, out_len);
		break;
	case GB_POWER_BATTERY_STATE:
		st = gb_power_query_battery_state(in_len, out_ptr, out_len);
		break;
	case GB_POWER_PROCESSOR_INFO:
		st = gb_power_query_processor_info(out_ptr, out_len);
		break;
	case GB_POWER_REQUEST_CREATE:
		return gb_power_request_create(in_ptr, in_len, out_ptr, out_len);
	case GB_POWER_REQUEST_ACTION:
		return gb_power_request_action(in_ptr, in_len);
	case GB_POWER_EXECUTION_STATE: {
		u32 state = gb_power_execution_state();

		if (!out_ptr || out_len < sizeof(state)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (copy_to_user((void __user *)(uintptr_t)out_ptr, &state, sizeof(state))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = STATUS_SUCCESS;
		break;
	}
	case GB_POWER_VIDEO_STATE: {
		u32 state = 1U; /* PowerMonitorOn */

		if (in_len != 0 || out_len > GB_POWER_MAX_ZERO_LEN) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (!out_ptr || out_len < sizeof(state)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (copy_to_user((void __user *)(uintptr_t)out_ptr, &state, sizeof(state))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (out_len > sizeof(state) &&
		    clear_user((void __user *)(uintptr_t)(out_ptr + sizeof(state)),
			       out_len - sizeof(state))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = STATUS_SUCCESS;
		break;
	}
	case GB_POWER_SETTING_NOTIFICATION_NAME:
		st = gb_power_setting_notification_name(in_ptr, in_len, out_ptr, out_len);
		break;
	case GB_POWER_SETTING_VALUE:
		st = gb_power_setting_value(in_ptr, in_len, out_ptr, out_len);
		break;
	case GB_POWER_LEVEL_66:
		if (in_len != 0 || !out_ptr || out_len == 0 ||
		    out_len > GB_POWER_MAX_ZERO_LEN) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (clear_user((void __user *)(uintptr_t)out_ptr, out_len)) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = STATUS_SUCCESS;
		break;
	case GB_POWER_PLATFORM_ROLE: {
		static atomic_t role_logs = ATOMIC_INIT(0);
		u32 role = 1U; /* PlatformRoleDesktop */

		if (in_len != 0 || out_len > GB_POWER_MAX_ZERO_LEN) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (!out_ptr || out_len < sizeof(role)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		if (copy_to_user((void __user *)(uintptr_t)out_ptr, &role, sizeof(role))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (out_len > sizeof(role) &&
		    clear_user((void __user *)(uintptr_t)(out_ptr + sizeof(role)),
			       out_len - sizeof(role))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (unlikely(gb_trace_session)) {
			if (atomic_inc_return(&role_logs) <= 30)
				pr_info("glassbone[pwr]: NtPowerInformation(75 PlatformRole) pid=%d out=%u -> role=%u\n",
					task_tgid_vnr(current), out_len, role);
			else
				pr_info_ratelimited("glassbone[pwr]: NtPowerInformation(75 PlatformRole) pid=%d out=%u -> role=%u\n",
						    task_tgid_vnr(current), out_len, role);
		}
		st = STATUS_SUCCESS;
		break;
	}
	case GB_POWER_INFORMATION_INTERNAL: {
		static atomic_t int_logs = ATOMIC_INIT(0);
		u32 w[6] = { };

		if (out_len > GB_POWER_MAX_ZERO_LEN) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (in_ptr && in_len > 0) {
			size_t cp = min_t(size_t, in_len, sizeof(w));

			if (copy_from_user(w, (const void __user *)(uintptr_t)in_ptr, cp)) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		if (out_ptr && out_len > 0) {
			if (clear_user((void __user *)(uintptr_t)out_ptr, out_len)) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		if (unlikely(gb_trace_session)) {
			if (atomic_inc_return(&int_logs) <= 30)
				pr_info("glassbone[pwr]: NtPowerInformation(87) pid=%d in=%u out=%u sub=0x%x w=%08x %08x %08x %08x %08x %08x -> 0x0\n",
					task_tgid_vnr(current), in_len, out_len, w[0],
					w[0], w[1], w[2], w[3], w[4], w[5]);
			else
				pr_info_ratelimited("glassbone[pwr]: NtPowerInformation(87) pid=%d in=%u out=%u sub=0x%x w=%08x %08x %08x %08x %08x %08x -> 0x0\n",
						    task_tgid_vnr(current), in_len, out_len, w[0],
						    w[0], w[1], w[2], w[3], w[4], w[5]);
		}
		st = STATUS_SUCCESS;
		break;
	}
	default: {
		u32 w[4] = { };

		if (out_len > GB_POWER_MAX_ZERO_LEN) {
			st = STATUS_INVALID_PARAMETER;
			break;
		}
		if (unlikely(gb_trace_session) && in_ptr && in_len > 0) {
			size_t cp = min_t(size_t, in_len, sizeof(w));

			if (copy_from_user(w, (const void __user *)(uintptr_t)in_ptr, cp)) {
			}
		}
		if (out_ptr && out_len > 0) {
			if (clear_user((void __user *)(uintptr_t)out_ptr, out_len)) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[pwr]: NtPowerInformation default level=%u (0x%x) pid=%d in=%u out=%u w=%08x %08x %08x %08x -> 0x0\n",
					    level, level, task_tgid_vnr(current), in_len, out_len,
					    w[0], w[1], w[2], w[3]);
		st = STATUS_SUCCESS;
		break;
	}
	}

	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info("glassbone[pwr]: NtPowerInformation err level=%u (0x%x) pid=%d in=%u out=%u -> 0x%08x\n",
			level, level, task_tgid_vnr(current), in_len, out_len, (u32)st);
	return st;
}

void gb_power_process_exit(struct pid *owner, u64 exec_id)
{
	struct gb_power_wnf_node *p, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	if (!owner)
		return;
	spin_lock_irqsave(&gb_power_lock, flags);
	list_for_each_entry_safe(p, tmp, &gb_power_sources, node) {
		if (p->owner == owner && p->exec_id == exec_id)
			list_move_tail(&p->node, &dead);
	}
	spin_unlock_irqrestore(&gb_power_lock, flags);

	list_for_each_entry_safe(p, tmp, &dead, node) {
		list_del(&p->node);
		gb_wnf_source_delete(&p->source);
		put_pid(p->owner);
		kfree(p);
	}
}

static atomic_t gb_pdc_conn_logs = ATOMIC_INIT(0);
static atomic_t gb_pdc_req_logs = ATOMIC_INIT(0);

#define GB_PDC_TRACE_CONN_LIMIT 24
#define GB_PDC_TRACE_REQ_LIMIT  48

/*
 * Built-in clean-room Ring-0 Power Dependency Coordinator (\PdcPort) handlers.
 * Used only when pdc.sys is not loaded; if pdc.sys registers \PdcPort, ALPC
 * routes directly to pdc.sys instead.
 */
void gb_power_pdc_handle_connect(u8 *buf, u32 len)
{
	u32 status = 0U;

	if (!buf || len < sizeof(u32))
		return;
	if (unlikely(gb_trace_session) &&
	    atomic_inc_return(&gb_pdc_conn_logs) <= GB_PDC_TRACE_CONN_LIMIT) {
		pr_info("glassbone[pdc]: connect pid=%d dlen=%u\n",
			task_tgid_vnr(current), len);
		gb_alpc_trace_nonzero("pdc-conn", (u32)task_tgid_vnr(current), buf, len);
	}
	memcpy(buf, &status, sizeof(status));
}

void gb_power_pdc_handle_request(u8 *buf, u32 len, u32 msg_id)
{
	u32 status = 0U;

	if (!buf || len < sizeof(u32))
		return;
	if (unlikely(gb_trace_session) &&
	    atomic_inc_return(&gb_pdc_req_logs) <= GB_PDC_TRACE_REQ_LIMIT) {
		pr_info("glassbone[pdc]: req pid=%d id=%u dlen=%u\n",
			task_tgid_vnr(current), msg_id, len);
		gb_alpc_trace_nonzero("pdc-req", msg_id, buf, len);
	}
	memcpy(buf, &status, sizeof(status));
}

void gb_power_exit(void)
{
	struct gb_power_wnf_node *p, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	atomic_set(&gb_pdc_conn_logs, 0);
	atomic_set(&gb_pdc_req_logs, 0);

	spin_lock_irqsave(&gb_power_lock, flags);
	list_splice_init(&gb_power_sources, &dead);
	spin_unlock_irqrestore(&gb_power_lock, flags);

	list_for_each_entry_safe(p, tmp, &dead, node) {
		list_del(&p->node);
		gb_wnf_source_delete(&p->source);
		put_pid(p->owner);
		kfree(p);
	}
}
