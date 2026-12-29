// SPDX-License-Identifier: GPL-2.0-only
/*
 * The power manager: NtPowerInformation for programs and ZwPowerInformation for drivers.
 *
 * When the computer sleeps, dims the display or runs slower is Linux' decision, so Windows is told that it cannot sleep. The
 * facts, batteries and processors and when the computer slept, come from Linux (nt_power_facts.c); power settings are in
 * nt_power_settings.c and requests of programs in nt_power_request.c. A question that is not answered here gets an error and a
 * line in the kernel log, never zeros. The rules for sizes are measured on Windows 11 (samples/power_levels).
 */
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "nt_alpc.h"
#include "nt_battery.h"
#include "nt_caller.h"
#include "nt_exports.h"
#include "nt_power.h"
#include "nt_power_facts.h"
#include "nt_power_request.h"
#include "nt_power_settings.h"
#include "nt_se.h"
#include "nt_wnf.h"

/* POWER_INFORMATION_LEVEL */
#define CAPABILITIES         4U
#define BATTERY_STATE        5U
#define PROCESSORS           11U
#define SYSTEM_IDLENESS      12U
#define LAST_WAKE_TIME       14U
#define LAST_SLEEP_TIME      15U
#define EXECUTION_STATE      16U
#define VIDEO_STATE          29U
#define SESSION_POWER_INIT   41U
#define REQUEST_CREATE       43U
#define REQUEST_ACTION       44U
#define PROCESSORS_OF_GROUP  46U
#define SETTING_NAME         58U
#define SETTING_VALUE        59U
#define SESSION_CONNECTED    62U
#define FAST_START           65U
#define NETWORK_STANDBY      66U
#define PLATFORM_ROLE        75U
#define PRECISE_BATTERY      83U
#define INTERNAL             87U
#define BLACK_BOX            94U
#define EXTERNAL_DMA         95U
#define LEVELS               99U

/* POWER_INFORMATION_LEVEL_INTERNAL, behind a header of two numbers */
#define INNER_HEADER         8U
#define INNER_LOW_POWER_IDLE 1U
#define INNER_BRIGHTNESS     2U
#define INNER_ABSENCE        4U
#define INNER_LAST_TIME      7U
#define INNER_MONITOR        23U
#define INNER_BOOT_LOG_READ  31U
#define INNER_BOOT_LOG_WRITE 32U
#define INNER_SLEEP_DIAGNOSE 71U
#define INNER_PDC_AGENT      97U

#define SHUTDOWN_PRIVILEGE   19U
#define MOST_INPUT           4096U
#define MOST_OUTPUT          (64U * 1024U)

struct question {
	u32 level;
	const u8 *in;
	u32 in_size;
	u8 *out;
	u32 room, written;
	bool of_driver;
};

/* ---- Answers ---- */

/* SYSTEM_POWER_CAPABILITIES of winnt.h */
struct capabilities {
	u8 power_button, sleep_button, lid;
	u8 s1, s2, s3, s4, s5;
	u8 hibernation_file, full_wake, video_dim, apm, ups;
	u8 thermal_control, processor_throttle, processor_min_throttle, processor_max_throttle;
	u8 fast_s4, hiberboot, wake_alarm, connected_standby, disk_spin_down, hibernation_file_type, network_standby;
	u8 spare[6];
	u8 batteries, batteries_are_short_term;
	struct {
		u32 granularity, capacity;
	} scale[3];
	u32 mains_wake, lid_wake, clock_wake, least_device_wake, default_latency; /* SYSTEM_POWER_STATE; 0: not known */
};

static void capabilities(struct question *q)
{
	struct capabilities c = {
		.power_button = 1,
		/* No sleep states, so the Start menu offers no "Sleep". */
		.s5 = 1,
		.full_wake = 1,
	};
	struct gb_batteries b;

	BUILD_BUG_ON(sizeof(c) != 76);
	gb_power_batteries(&b);
	c.batteries = b.present;
	memcpy(q->out, &c, sizeof(c));
}

/* SYSTEM_BATTERY_STATE */
struct battery_state {
	u8 mains, present, charging, discharging;
	u8 spare[4];
	u32 full, left, rate, seconds;
	u32 alert1, alert2; /* where a battery wants to give an alarm: Linux has no such places */
};

static void battery(struct question *q)
{
	struct battery_state s = { };
	struct gb_batteries b;

	BUILD_BUG_ON(sizeof(s) != 32);
	gb_power_batteries(&b);
	s.mains = b.mains;
	s.present = b.present;
	s.charging = b.charging;
	s.discharging = b.discharging;
	s.full = b.full;
	s.left = b.left;
	s.rate = (u32)b.rate;
	if (b.present)
		s.seconds = b.discharging && b.rate < 0 ? (u32)min_t(u64, (u64)b.left * 3600 / (u32)-b.rate, U32_MAX) : U32_MAX;
	memcpy(q->out, &s, sizeof(s));
}

static void idleness(struct question *q)
{
	/* SYSTEM_POWER_INFORMATION: Windows waits for no idleness, nothing is left until it sleeps, and it does not know how it is
	 * cooled.
	 */
	const u32 answer[4] = { 0, 0, 0, 2 /* PO_TZ_INVALID_MODE */ };

	memcpy(q->out, answer, sizeof(answer));
}

static void sleep_time(struct question *q)
{
	u64 slept, woke;

	gb_power_sleep_times(&slept, &woke);
	memcpy(q->out, q->level == LAST_WAKE_TIME ? &woke : &slept, sizeof(slept));
}

static void execution_state(struct question *q)
{
	*(u32 *)q->out = gb_power_execution_state();
}

static void video_state(struct question *q)
{
	*(u32 *)q->out = 1; /* PowerMonitorOn: Linux has its own way to darken the display */
}

static void not_possible(struct question *q)
{
	*q->out = 0;
}

static void role(struct question *q)
{
	*(u32 *)q->out = gb_power_role();
}

/* What win32k wants to know for each session: where it can see that the display is off, and the source of power */
static void session_init(struct question *q)
{
	static const u8 display_is_off;
	struct {
		u64 unknown, display_off, more;
		u32 source; /* 1: mains */
		u32 rest[9];
	} answer = { .display_off = (u64)(uintptr_t)&display_is_off };
	struct gb_batteries b;

	BUILD_BUG_ON(sizeof(answer) != 64);
	gb_power_batteries(&b);
	answer.source = b.mains;
	memcpy(q->out, &answer, sizeof(answer));
}

/* win32k tells that a session has a display or lost it; the answer are times after which its display goes off: none */
static void session_connected(struct question *q)
{
	memset(q->out, 0, 16);
}

#define PRIVILEGED BIT(0) /* with input it would be a change, which needs a right */
#define FOR_DRIVER BIT(1)

static const struct answer {
	void (*give)(struct question *q);
	u16 size, in_size, flags;
} answers[LEVELS] = {
	[CAPABILITIES] = { capabilities, 76, 0, PRIVILEGED },
	[BATTERY_STATE] = { battery, 32, 0, PRIVILEGED },
	[SYSTEM_IDLENESS] = { idleness, 16, 0, PRIVILEGED },
	[LAST_WAKE_TIME] = { sleep_time, 8, 0, PRIVILEGED },
	[LAST_SLEEP_TIME] = { sleep_time, 8, 0, PRIVILEGED },
	[EXECUTION_STATE] = { execution_state, 4, 0, PRIVILEGED },
	[VIDEO_STATE] = { video_state, 4, 0, PRIVILEGED },
	[SESSION_POWER_INIT] = { session_init, 64, 0, FOR_DRIVER },
	[SESSION_CONNECTED] = { session_connected, 16, 40, FOR_DRIVER },
	[FAST_START] = { not_possible, 1, 0, PRIVILEGED },
	[NETWORK_STANDBY] = { not_possible, 1, 0, 0 },
	[PLATFORM_ROLE] = { role, 4, 0, 0 },
	[PRECISE_BATTERY] = { battery, 32, 0, PRIVILEGED },
};

static NTSTATUS room_for(struct question *q, u32 size)
{
	if (!q->out || !q->room)
		return STATUS_INVALID_PARAMETER;
	if (q->room < size)
		return STATUS_BUFFER_TOO_SMALL;
	q->written = size;
	return STATUS_SUCCESS;
}

/* ---- Those that have rules of their own ---- */

/* PROCESSOR_POWER_INFORMATION for every processor, or nothing */
static NTSTATUS processors(struct question *q)
{
	struct {
		u32 number, most, now, limit, idle_states, idle_state;
	} one;
	const u32 count = num_online_cpus();
	unsigned int cpu;
	u32 i = 0;
	NTSTATUS st = room_for(q, count * (u32)sizeof(one));

	if (!NT_SUCCESS(st))
		return st;
	memset(q->out, 0, q->written);
	for_each_online_cpu(cpu) {
		struct gb_processor_speed speed;

		if (i >= count)
			break;
		gb_power_processor(cpu, &speed);
		one = (typeof(one)){ i, speed.most, speed.now, speed.limit, speed.idle_states, 0 };
		memcpy(q->out + i++ * sizeof(one), &one, sizeof(one));
	}
	return STATUS_SUCCESS;
}

static NTSTATUS setting_name(struct question *q)
{
	u64 name;
	NTSTATUS st;

	if (!q->out || q->room != sizeof(name) || (q->in_size && q->in_size != GB_POWER_GUID_LEN + sizeof(u32)))
		return STATUS_BUFFER_TOO_SMALL;
	st = gb_power_setting_name(q->in_size ? q->in : NULL, &name);
	if (NT_SUCCESS(st)) {
		memcpy(q->out, &name, sizeof(name));
		q->written = sizeof(name);
	}
	return st;
}

static NTSTATUS setting_value(struct question *q)
{
	u8 value[GB_POWER_SETTING_MAX];
	NTSTATUS st;
	u32 size;

	if (!q->in_size || !q->room)
		return STATUS_INVALID_PARAMETER;
	if (q->in_size != GB_POWER_GUID_LEN)
		return STATUS_BUFFER_TOO_SMALL;
	st = gb_power_setting_value(q->in, value, &size);
	if (!NT_SUCCESS(st))
		return st;
	st = room_for(q, sizeof(size) + size);
	if (NT_SUCCESS(st)) {
		memcpy(q->out, &size, sizeof(size));
		memcpy(q->out + sizeof(size), value, size);
	}
	return st;
}

static NTSTATUS internal(struct question *q)
{
	u32 inner;
	NTSTATUS st;

	if (q->in_size < INNER_HEADER)
		return STATUS_INVALID_PARAMETER;
	memcpy(&inner, q->in, sizeof(inner));
	switch (inner) {
	case INNER_LOW_POWER_IDLE: /* only computers that sleep in S0 have it */
		return q->room < 8 ? STATUS_BUFFER_TOO_SMALL : STATUS_NOT_SUPPORTED;
	case INNER_LAST_TIME: /* how the computer went to sleep or down the last time: Linux keeps no such record */
		return q->room < 32 ? STATUS_BUFFER_TOO_SMALL : STATUS_NOT_SUPPORTED;
	case INNER_ABSENCE: /* a camera that sees whether somebody is there */
		if (!q->room)
			return STATUS_BUFFER_TOO_SMALL;
		break;
	case INNER_PDC_AGENT:
		if (!q->of_driver)
			goto unknown;
		break;
	/* Told, not asked. Nothing here depends on it. */
	case INNER_BRIGHTNESS:
	case INNER_MONITOR:
		if (!q->of_driver)
			goto unknown;
		return STATUS_SUCCESS;
	case INNER_SLEEP_DIAGNOSE:
		return STATUS_SUCCESS;
	/* Where the boot manager of Windows notes whether the last start went well. It does not run here. */
	case INNER_BOOT_LOG_READ:
	case INNER_BOOT_LOG_WRITE:
		return STATUS_NOT_SUPPORTED;
	default:
unknown:
		pr_info_ratelimited("glassbone: %s asks the power manager for %u of its own, %u bytes in, room for %u\n",
				    current->comm, inner, q->in_size, q->room);
		return STATUS_NOT_SUPPORTED;
	}
	st = room_for(q, 1);
	if (NT_SUCCESS(st))
		*q->out = 0;
	return st;
}

/* ---- The questions ---- */

static NTSTATUS answer(struct question *q)
{
	const struct answer *a;
	NTSTATUS st;

	if (q->level >= LEVELS)
		return STATUS_INVALID_PARAMETER;
	switch (q->level) {
	case PROCESSORS:
		return q->in_size ? STATUS_INVALID_PARAMETER : processors(q);
	case PROCESSORS_OF_GROUP: /* the same for a group of processors; there is one group here */
		return q->in_size < sizeof(u16) || *(const u16 *)q->in ? STATUS_INVALID_PARAMETER : processors(q);
	case SETTING_NAME:
		return setting_name(q);
	case SETTING_VALUE:
		return setting_value(q);
	case INTERNAL:
		return internal(q);
	case BLACK_BOX: /* notes for the memory dump of a crash. Linux makes those, and has no place for them. */
		return q->in_size == 32 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	case EXTERNAL_DMA: /* whether devices at Thunderbolt may use the memory: Linux decides that with the IOMMU */
		return q->in_size == 1 ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	}
	a = &answers[q->level];
	if (!a->give || ((a->flags & FOR_DRIVER) && !q->of_driver)) {
		pr_info_ratelimited("glassbone: %s asks the power manager for %u, %u bytes in, room for %u\n", current->comm, q->level,
				    q->in_size, q->room);
		return a->give ? STATUS_ACCESS_DENIED : STATUS_NOT_IMPLEMENTED;
	}
	if (q->in_size != a->in_size)
		return a->flags & PRIVILEGED && !q->of_driver && !gb_se_single_privilege_check(SHUTDOWN_PRIVILEGE, UserMode) ?
			       STATUS_PRIVILEGE_NOT_HELD : STATUS_INVALID_PARAMETER;
	st = room_for(q, a->size);
	if (NT_SUCCESS(st))
		a->give(q);
	return st;
}

NTSTATUS gb_power_for_driver(ULONG level, const void *in, ULONG in_size, PVOID out, ULONG room)
{
	struct question q = {
		.level = level, .in = in, .in_size = in ? in_size : 0, .out = out, .room = out ? room : 0, .of_driver = true,
	};

	return answer(&q);
}

/* NtPowerInformation(POWER_INFORMATION_LEVEL, PVOID Input, ULONG InputLength, PVOID Output, ULONG OutputLength) */
NTSTATUS gb_svc_NtPowerInformation(const u64 *a)
{
	const u64 in = a[1], out = a[3];
	struct question q = { .level = (u32)a[0], .in_size = in ? (u32)a[2] : 0, .room = out ? (u32)a[4] : 0 };
	NTSTATUS st = STATUS_NO_MEMORY;
	u8 *memory;

	if (q.level == REQUEST_CREATE)
		return gb_power_request_create(in, (u32)a[2], out, (u32)a[4]);
	if (q.level == REQUEST_ACTION)
		return gb_power_request_action(in, (u32)a[2]);
	if (q.in_size > MOST_INPUT)
		return STATUS_INVALID_PARAMETER;
	q.room = min(q.room, MOST_OUTPUT);
	memory = kzalloc(ALIGN(q.in_size, 16) + q.room + 1, GFP_KERNEL);
	if (!memory)
		return st;
	q.in = memory;
	if (q.room)
		q.out = memory + ALIGN(q.in_size, 16);
	if (copy_from_user(memory, u64_to_user_ptr(in), q.in_size)) {
		st = STATUS_ACCESS_VIOLATION;
	} else {
		st = answer(&q);
		if (NT_SUCCESS(st) && copy_to_user(u64_to_user_ptr(out), q.out, q.written))
			st = STATUS_ACCESS_VIOLATION;
	}
	kfree(memory);
	return st;
}

/* ---- The Power Dependency Coordinator, when pdc.sys is not there ---- */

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

static void power_changed(void)
{
	gb_power_settings_changed();
	gb_battery_changed();
}

int gb_power_init(void)
{
	return gb_power_facts_init(power_changed) ? -ENODEV : 0;
}

void gb_power_exit(void)
{
	atomic_set(&gb_pdc_conn_logs, 0);
	atomic_set(&gb_pdc_req_logs, 0);
	gb_power_facts_exit();
	gb_power_settings_exit();
}
