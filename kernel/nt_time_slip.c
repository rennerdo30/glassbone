// SPDX-License-Identifier: GPL-2.0-only
/*
 * The time service wants to hear when the clock has made a jump that nobody set (NtSetSystemInformation, SystemTimeSlipNotification).
 * On Windows that is after a stop in the debugger. Here it is after the computer has slept, which Windows knows nothing of.
 */
#include <linux/kernel.h>
#include <linux/notifier.h>
#include <linux/suspend.h>
#include <linux/uaccess.h>

#include "nt_caller.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_system_info.h"

#define GB_SE_SYSTEMTIME_PRIVILEGE 12U
#define GB_EVENT_MODIFY_STATE      2U

static PVOID slip_event; /* the last one that was given */
static bool listening;

static int after_sleep(struct notifier_block *block, unsigned long what, void *data)
{
	PVOID event;

	(void)block;
	(void)data;
	if (what != PM_POST_SUSPEND && what != PM_POST_HIBERNATION)
		return NOTIFY_DONE;
	event = xchg(&slip_event, NULL);
	if (!event)
		return NOTIFY_DONE;
	gb_ke_set_event(event);
	if (cmpxchg(&slip_event, NULL, event)) /* there is another one by now */
		gb_ob_dereference(event);
	return NOTIFY_OK;
}

static struct notifier_block sleep_block = { .notifier_call = after_sleep };

NTSTATUS gb_time_slip_notify(u64 address, u32 length)
{
	PVOID event = NULL;
	NTSTATUS st;
	u64 handle;

	if (length != sizeof(handle))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!gb_se_single_privilege_check(GB_SE_SYSTEMTIME_PRIVILEGE, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (copy_from_user(&handle, (const void __user *)(uintptr_t)address, sizeof(handle)))
		return STATUS_ACCESS_VIOLATION;
	if (handle) {
		st = gb_ob_reference_user_granted((HANDLE)(uintptr_t)handle, gb_ke_event_type, GB_EVENT_MODIFY_STATE, &event);
		if (!NT_SUCCESS(st))
			return st;
	}
	event = xchg(&slip_event, event);
	if (event)
		gb_ob_dereference(event);
	return STATUS_SUCCESS;
}

int gb_time_slip_init(void)
{
	listening = !register_pm_notifier(&sleep_block);
	return 0;
}

void gb_time_slip_exit(void)
{
	PVOID event;

	if (listening)
		unregister_pm_notifier(&sleep_block);
	event = xchg(&slip_event, NULL);
	if (event)
		gb_ob_dereference(event);
}
