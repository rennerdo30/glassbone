// SPDX-License-Identifier: GPL-2.0-only
/*
 * The end of Windows.
 *
 * Windows' own programs do most of it: they ask the other programs to end and stop the services. What is left is for the kernel
 * (NtShutdownSystem): drivers that asked are told, the registry goes to the disk, and then nothing of Windows runs any more. The
 * computer itself stays on, it belongs to Linux. What was asked for is in the parameter `windows` of the module. `gbctl start`
 * reads it there, and starts Windows again after a restart.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/moduleparam.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>

#include "driver_host.h"
#include "nt_caller.h"
#include "nt_cm.h"
#include "nt_etw.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_shutdown.h"

#define GB_SE_SHUTDOWN_PRIVILEGE 19U

/* SHUTDOWN_ACTION */
enum {
	GB_SHUTDOWN_NO_REBOOT,
	GB_SHUTDOWN_REBOOT,
	GB_SHUTDOWN_POWER_OFF,
	GB_SHUTDOWN_REBOOT_FOR_RECOVERY,
	GB_SHUTDOWN_ACTIONS,
};

/* What Linux reads. `gbctl` knows these words. */
#define GB_WINDOWS_NOT_STARTED "not started"
#define GB_WINDOWS_RUNS        "running"

static const char *const gb_after[GB_SHUTDOWN_ACTIONS] = {
	[GB_SHUTDOWN_NO_REBOOT] = "ended",
	[GB_SHUTDOWN_REBOOT] = "restart",
	[GB_SHUTDOWN_POWER_OFF] = "ended",
	[GB_SHUTDOWN_REBOOT_FOR_RECOVERY] = "restart",
};

static const char *gb_windows = GB_WINDOWS_NOT_STARTED;
static atomic_t gb_shutting_down = ATOMIC_INIT(0);

static int gb_windows_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return scnprintf(buf, PAGE_SIZE, "%s\n", READ_ONCE(gb_windows));
}

static const struct kernel_param_ops gb_windows_ops = {
	.get = gb_windows_get,
};
module_param_cb(windows, &gb_windows_ops, NULL, 0444);
MODULE_PARM_DESC(windows, "What Windows does: not started, running, ended, or restart when it is to be started again");

void gb_windows_started(void)
{
	WRITE_ONCE(gb_windows, GB_WINDOWS_RUNS);
}

bool gb_windows_ended(void)
{
	return atomic_read(&gb_shutting_down);
}

/* ---- The event for drivers ---- */

static PVOID gb_shutdown_event; /* one for all, made when the first one asks */

NTSTATUS gb_shutdown_event_reference(PVOID *event)
{
	PVOID own = READ_ONCE(gb_shutdown_event);
	NTSTATUS st;

	*event = NULL;
	if (!own) {
		st = gb_ob_create_object(gb_ke_event_type, NULL, 0, NULL, sizeof(KEVENT), &own);
		if (!NT_SUCCESS(st))
			return st;
		gb_ke_initialize_event(own, NotificationEvent, gb_windows_ended());
		if (cmpxchg(&gb_shutdown_event, NULL, own)) {
			gb_ob_dereference(own);
			own = READ_ONCE(gb_shutdown_event);
		}
	}
	gb_ob_reference(own);
	*event = own;
	return STATUS_SUCCESS;
}

void gb_shutdown_exit(void)
{
	PVOID own = xchg(&gb_shutdown_event, NULL);

	if (own)
		gb_ob_dereference(own);
}

/* ---- The end ---- */

/* All programs of Windows but the calling one. Linux programs that have the device open stay: they are not Windows'. */
static void gb_end_programs(void)
{
	const PEPROCESS own = gb_ps_current_process();
	PEPROCESS process, next;

	for (process = gb_ps_next_process(NULL); process; process = next) {
		if (process != own && gb_ps_is_pausable(process))
			kill_pid(gb_ps_linux_pid(process), SIGKILL, 1);
		next = gb_ps_next_process(process);
		gb_ps_dereference(process);
	}
}

NTSTATUS gb_shutdown_system(u32 action)
{
	PVOID event;

	if (!gb_se_single_privilege_check(GB_SE_SHUTDOWN_PRIVILEGE, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (action >= GB_SHUTDOWN_ACTIONS)
		return STATUS_INVALID_PARAMETER;
	/* The first one decides. Nobody comes back from here, others only wait for their end. */
	if (atomic_cmpxchg(&gb_shutting_down, 0, 1)) {
		set_current_state(TASK_KILLABLE);
		schedule();
		return STATUS_SUCCESS;
	}
	pr_info("glassbone: Windows ends (%s)\n", gb_after[action]);
	event = READ_ONCE(gb_shutdown_event);
	if (event)
		gb_ke_set_event(event);
	gb_host_tell_shutdown();
	gb_etw_windows_ends();
	gb_cm_flush_all();
	WRITE_ONCE(gb_windows, gb_after[action]);
	gb_end_programs();
	send_sig(SIGKILL, current, 1);
	return STATUS_SUCCESS;
}

/* NtShutdownSystem(SHUTDOWN_ACTION Action) */
NTSTATUS gb_svc_NtShutdownSystem(const u64 *a)
{
	return gb_shutdown_system((u32)a[0]);
}
