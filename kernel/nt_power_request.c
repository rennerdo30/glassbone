// SPDX-License-Identifier: GPL-2.0-only
/*
 * Power requests: a program makes an object with a reason and says with it that the computer or the display has to stay on
 * (PowerCreateRequest, PowerSetRequest). Threads say the same with NtSetThreadExecutionState.
 *
 * What is wanted is counted here and told to who asks. Whether the computer goes to sleep is for the Linux desktop to decide.
 * samples/power_requests has the rules, as measured on Windows 11.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>

#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_power_request.h"
#include "nt_power_settings.h"
#include "nt_caller.h"

/* POWER_REQUEST_TYPE: display, system, away mode, execution, performance boost, active lock screen */
enum { GB_REQUEST_DISPLAY, GB_REQUEST_SYSTEM, GB_REQUEST_AWAY_MODE, GB_REQUEST_TYPES = 6 };

#define GB_REASON_SIMPLE        0x00000001U
#define GB_REASON_DETAILED      0x00000002U
#define GB_REASON_NOT_SPECIFIED 0x80000000U
#define GB_REASON_TEXTS_MAX     64U

/* COUNTED_REASON_CONTEXT. A simple reason has only the first text; a detailed one names a resource of a file, and texts to put in. */
struct gb_power_reason {
	u32            version, flags;
	UNICODE_STRING text;
	u16            resource;
	u32            count;
	u64            texts;
};

/* POWER_REQUEST_ACTION */
struct gb_power_action {
	u64 request;
	u32 type;
	u8  set, unused[3];
	u64 process;
};

struct gb_power_request {
	atomic_t set[GB_REQUEST_TYPES];
};

static POBJECT_TYPE gb_power_request_type;
/* By type: how many requests are set, and threads that want the same */
static atomic_t gb_power_wanted[GB_REQUEST_TYPES];

/* Threads end where nobody may sleep, so a worker tells about it. */
static void tell_display_wanted(struct work_struct *work)
{
	static atomic_t told;
	const int wanted = atomic_read(&gb_power_wanted[GB_REQUEST_DISPLAY]) > 0;

	if (atomic_xchg(&told, wanted) != wanted)
		gb_power_say_display_wanted(wanted);
}
static DECLARE_WORK(display_work, tell_display_wanted);

static void want(unsigned int type, int more)
{
	const int now = atomic_add_return(more, &gb_power_wanted[type]);

	if (type == GB_REQUEST_DISPLAY && (now > 0) != (now - more > 0))
		schedule_work(&display_work);
}

u32 gb_power_execution_state(void)
{
	return (atomic_read(&gb_power_wanted[GB_REQUEST_SYSTEM]) ? GB_ES_SYSTEM_REQUIRED : 0) |
	       (atomic_read(&gb_power_wanted[GB_REQUEST_DISPLAY]) ? GB_ES_DISPLAY_REQUIRED : 0) |
	       (atomic_read(&gb_power_wanted[GB_REQUEST_AWAY_MODE]) ? GB_ES_AWAYMODE_REQUIRED : 0);
}

void gb_power_thread_wants(u32 before, u32 now)
{
	static const u32 bits[] = { GB_ES_DISPLAY_REQUIRED, GB_ES_SYSTEM_REQUIRED, GB_ES_AWAYMODE_REQUIRED };
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(bits); i++)
		want(i, !!(now & bits[i]) - !!(before & bits[i]));
}

static bool gb_power_text_ok(const UNICODE_STRING *text, NTSTATUS *st)
{
	const char __user *at = (const char __user *)text->Buffer;
	char first, last;

	*st = STATUS_SUCCESS;
	if (text->Length & 1)
		*st = STATUS_INVALID_PARAMETER;
	else if (text->Length && (get_user(first, at) || get_user(last, at + text->Length - 1)))
		*st = STATUS_ACCESS_VIOLATION;
	return NT_SUCCESS(*st);
}

/* The reason is checked but not kept: nothing here shows it (that would be "powercfg /requests"). */
static NTSTATUS gb_power_check_reason(const struct gb_power_reason *r)
{
	UNICODE_STRING text;
	NTSTATUS st;
	u32 i;

	if (r->version || !(r->flags & (GB_REASON_SIMPLE | GB_REASON_DETAILED | GB_REASON_NOT_SPECIFIED)))
		return STATUS_INVALID_PARAMETER;
	if (r->flags & GB_REASON_NOT_SPECIFIED)
		return STATUS_SUCCESS;
	if (!gb_power_text_ok(&r->text, &st) || (r->flags & GB_REASON_SIMPLE))
		return st;
	if (r->count > GB_REASON_TEXTS_MAX)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < r->count; i++) {
		if (copy_from_user(&text, u64_to_user_ptr(r->texts + i * sizeof(text)), sizeof(text)))
			return STATUS_ACCESS_VIOLATION;
		if (!gb_power_text_ok(&text, &st))
			return st;
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_power_request_create(u64 reason, u32 reason_bytes, u64 handle, u32 room)
{
	struct gb_power_reason r;
	HANDLE h = NULL;
	PVOID object;
	NTSTATUS st;

	if (!reason || !reason_bytes || !handle || !room)
		return STATUS_INVALID_PARAMETER;
	if (reason_bytes != sizeof(r) || room != sizeof(u64))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&r, u64_to_user_ptr(reason), sizeof(r)) || clear_user(u64_to_user_ptr(handle), sizeof(u64)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_power_check_reason(&r);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_object(gb_power_request_type, NULL, GB_OBJ_EXCLUSIVE, NULL, sizeof(struct gb_power_request), &object);
	if (!NT_SUCCESS(st))
		return st;
	memset(object, 0, sizeof(struct gb_power_request));
	st = gb_ob_insert(object, 0, 0, NULL, &h);
	if (!NT_SUCCESS(st))
		return st;
	if (put_user((u64)(uintptr_t)h, (u64 __user *)u64_to_user_ptr(handle))) {
		gb_ob_close_handle(h);
		return STATUS_ACCESS_VIOLATION;
	}
	return st;
}

static NTSTATUS change(struct gb_power_request *r, u32 type, bool set)
{
	if (type >= GB_REQUEST_TYPES || (!set && atomic_dec_if_positive(&r->set[type]) < 0))
		return STATUS_NOT_SUPPORTED;
	if (set)
		atomic_inc(&r->set[type]);
	want(type, set ? 1 : -1);
	return STATUS_SUCCESS;
}

/* A driver keeps the object itself, without a handle. */
static NTSTATUS NTAPI nt_PoCreatePowerRequest(PVOID *request, PDEVICE_OBJECT device, const struct gb_power_reason *reason)
{
	NTSTATUS st;

	(void)device;
	(void)reason;
	*request = NULL;
	st = gb_ob_create_object(gb_power_request_type, NULL, GB_OBJ_KERNEL_HANDLE, NULL, sizeof(struct gb_power_request), request);
	if (NT_SUCCESS(st))
		memset(*request, 0, sizeof(struct gb_power_request));
	return st;
}

static NTSTATUS NTAPI nt_PoSetPowerRequest(PVOID request, ULONG type)
{
	return change(request, type, true);
}

static NTSTATUS NTAPI nt_PoClearPowerRequest(PVOID request, ULONG type)
{
	return change(request, type, false);
}

static void NTAPI nt_PoDeletePowerRequest(PVOID request)
{
	if (request)
		gb_ob_dereference(request);
}

static const struct nt_export_entry exports[] = {
	{ "PoClearPowerRequest", (void *)nt_PoClearPowerRequest },
	{ "PoCreatePowerRequest", (void *)nt_PoCreatePowerRequest },
	{ "PoDeletePowerRequest", (void *)nt_PoDeletePowerRequest },
	{ "PoSetPowerRequest", (void *)nt_PoSetPowerRequest },
};

const struct gb_export_table gb_power_request_export_table = GB_EXPORT_TABLE(exports);

NTSTATUS gb_power_request_action(u64 action, u32 bytes)
{
	struct gb_power_action a;
	PVOID object;
	NTSTATUS st;

	if (!action || !bytes)
		return STATUS_INVALID_PARAMETER;
	if (bytes != sizeof(a))
		return STATUS_BUFFER_TOO_SMALL;
	if (copy_from_user(&a, u64_to_user_ptr(action), sizeof(a)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a.request, gb_power_request_type, &object, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = change(object, a.type, a.set);
	gb_ob_dereference(object);
	return st;
}

static void gb_power_request_delete(PVOID object)
{
	const struct gb_power_request *r = object;
	unsigned int i;

	for (i = 0; i < GB_REQUEST_TYPES; i++)
		want(i, -atomic_read(&r->set[i]));
}

int gb_power_request_init(void)
{
	static const struct gb_ob_native_procs procs = { .delete_proc = gb_power_request_delete };
	static const struct gb_object_type_initializer init = {
		.Length = sizeof(init),
		.ObjectTypeFlags = GB_OBTYPE_CASE_INSENSITIVE | GB_OBTYPE_UNNAMED_ONLY,
		.GenericMapping = { 0x00020000U, 0x00020000U, 0x00020000U, 0x001F0000U },
		.ValidAccessMask = 0x001F0000U,
	};
	unsigned int i;

	BUILD_BUG_ON(sizeof(struct gb_power_reason) != 40);
	BUILD_BUG_ON(sizeof(struct gb_power_action) != 24);
	for (i = 0; i < GB_REQUEST_TYPES; i++)
		atomic_set(&gb_power_wanted[i], 0);
	return gb_ob_create_type(L"PowerRequest", &init, &procs, &gb_power_request_type) ? -ENOMEM : 0;
}

void gb_power_request_exit(void)
{
	cancel_work_sync(&display_work);
	gb_power_request_type = NULL;
}
