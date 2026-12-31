// SPDX-License-Identifier: GPL-2.0-only
/*
 * What drivers ask about tokens and sign-ins: file systems of the network keep a connection for each sign-in and give it up when
 * the last program with a token of it is gone.
 */
#include "nt_exports_internal.h"
#include "nt_se_attr.h"

#define STATUS_NO_IMPERSONATION_TOKEN ((NTSTATUS)0xC000005CL)

/* A driver that wants to hear when a sign-in is over */
struct listener {
	struct list_head node;
	PVOID routine;
	PVOID context;
	bool ex;
};

struct ended_logon {
	struct work_struct work;
	u64 luid;
};

static LIST_HEAD(listeners);
static DEFINE_MUTEX(listeners_lock);

static void tell_listeners(void *arg)
{
	const struct ended_logon *e = arg;
	struct listener *l;

	mutex_lock(&listeners_lock);
	list_for_each_entry(l, &listeners, node) {
		LUID luid = { .LowPart = (ULONG)e->luid, .HighPart = (LONG)(e->luid >> 32) };
		struct gb_driver_scope scope;

		if (!gb_driver_callback_enter(&scope, l->routine))
			continue;
		if (l->ex)
			gb_win64_call2(l->routine, (uintptr_t)&luid, (uintptr_t)l->context);
		else
			gb_win64_call1(l->routine, (uintptr_t)&luid);
		gb_driver_scope_leave(&scope);
	}
	mutex_unlock(&listeners_lock);
}

static void ended_fn(struct work_struct *work)
{
	struct ended_logon *e = container_of(work, struct ended_logon, work);

	gb_on_system_worker(tell_listeners, e);
	kfree(e);
}

void gb_se_logon_has_ended(u64 luid)
{
	struct ended_logon *e;

	if (list_empty(&listeners) || !gb_work_wq || gb_ke_is_unloading())
		return;
	e = kmalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return;
	INIT_WORK(&e->work, ended_fn);
	e->luid = luid;
	queue_work(gb_work_wq, &e->work);
}

static NTSTATUS listen(PVOID routine, PVOID context, bool ex)
{
	struct listener *l = kmalloc(sizeof(*l), GFP_KERNEL);

	if (!l)
		return STATUS_INSUFFICIENT_RESOURCES;
	*l = (struct listener) { .routine = routine, .context = context, .ex = ex };
	mutex_lock(&listeners_lock);
	list_add_tail(&l->node, &listeners);
	mutex_unlock(&listeners_lock);
	return STATUS_SUCCESS;
}

static NTSTATUS stop_listening(PVOID routine, PVOID context, bool ex)
{
	struct listener *l, *found = NULL;

	mutex_lock(&listeners_lock);
	list_for_each_entry(l, &listeners, node) {
		if (l->routine == routine && l->context == context && l->ex == ex) {
			list_del(&l->node);
			found = l;
			break;
		}
	}
	mutex_unlock(&listeners_lock);
	kfree(found);
	return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/* A driver that went without a word */
void gb_se_forget_listeners(struct gb_loaded_driver *drv)
{
	struct listener *l, *tmp;

	mutex_lock(&listeners_lock);
	list_for_each_entry_safe(l, tmp, &listeners, node) {
		if (drv && gb_host_find_image_base_for_ptr(l->routine) != drv->image_base)
			continue;
		list_del(&l->node);
		kfree(l);
	}
	mutex_unlock(&listeners_lock);
}

static NTSTATUS NTAPI nt_SeRegisterLogonSessionTerminatedRoutine(PVOID routine)
{
	return listen(routine, NULL, false);
}

static NTSTATUS NTAPI nt_SeUnregisterLogonSessionTerminatedRoutine(PVOID routine)
{
	return stop_listening(routine, NULL, false);
}

static NTSTATUS NTAPI nt_SeRegisterLogonSessionTerminatedRoutineEx(PVOID routine, PVOID context)
{
	return listen(routine, context, true);
}

static NTSTATUS NTAPI nt_SeUnregisterLogonSessionTerminatedRoutineEx(PVOID routine, PVOID context)
{
	return stop_listening(routine, context, true);
}

static NTSTATUS NTAPI nt_SeMarkLogonSessionForTerminationNotification(const LUID *luid)
{
	return gb_se_mark_logon(((u64)(ULONG)luid->HighPart << 32) | luid->LowPart) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/* ---- Tokens ---- */

static NTSTATUS NTAPI nt_SeQuerySessionIdToken(PVOID token, PULONG session)
{
	*session = gb_se_token_session(token);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_SeQuerySecurityAttributesToken(PVOID token, const UNICODE_STRING *names, ULONG count, PVOID buffer, ULONG bytes,
							PULONG needed)
{
	const KPROCESSOR_MODE before = gb_ps_set_previous_mode(KernelMode);
	const NTSTATUS st = gb_se_query_attributes(token, (uintptr_t)names, count, (uintptr_t)buffer, bytes, needed);

	gb_ps_set_previous_mode(before);
	return st;
}

/* Whether a program in a container was given a capability. Every other program has them all. As measured on Windows 11, a token
 * by its handle has to be one for impersonation. */
static NTSTATUS NTAPI nt_RtlCheckTokenCapability(HANDLE handle, const void *sid, PBOOLEAN has)
{
	PVOID token = gb_se_ref_kernel_token_handle(handle ? handle : (HANDLE)(intptr_t)-6);

	*has = 0;
	if (!token)
		return STATUS_INVALID_HANDLE;
	if (handle && (s64)(intptr_t)handle != -6 && gb_se_token_type_of(token) == 1) {
		gb_ob_dereference(token);
		return STATUS_NO_IMPERSONATION_TOKEN;
	}
	*has = gb_se_has_capability(token, sid);
	gb_ob_dereference(token);
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "RtlCheckTokenCapability", (void *)nt_RtlCheckTokenCapability },
	{ "SeMarkLogonSessionForTerminationNotification", (void *)nt_SeMarkLogonSessionForTerminationNotification },
	{ "SeQuerySecurityAttributesToken", (void *)nt_SeQuerySecurityAttributesToken },
	{ "SeQuerySessionIdToken", (void *)nt_SeQuerySessionIdToken },
	{ "SeRegisterLogonSessionTerminatedRoutine", (void *)nt_SeRegisterLogonSessionTerminatedRoutine },
	{ "SeRegisterLogonSessionTerminatedRoutineEx", (void *)nt_SeRegisterLogonSessionTerminatedRoutineEx },
	{ "SeUnregisterLogonSessionTerminatedRoutine", (void *)nt_SeUnregisterLogonSessionTerminatedRoutine },
	{ "SeUnregisterLogonSessionTerminatedRoutineEx", (void *)nt_SeUnregisterLogonSessionTerminatedRoutineEx },
};

const struct gb_export_table gb_se_session_export_table = GB_EXPORT_TABLE(exports);
