// SPDX-License-Identifier: GPL-2.0-only
/*
 * What a request carries besides its fixed part: the id of the activity that it belongs to, extra create parameters, its
 * priority and 32 bits for whoever wants to pass something on. It hangs on the last pointer of the IRP and goes with it.
 */
#include "nt_exports_internal.h"
#include "nt_irp_ext.h"

#define PRIORITY_NORMAL 2U
#define HIGHEST_PRIORITY 4U
#define SMALL_DATA 32U

struct irp_ext {
	bool has_activity;
	bool has_priority;
	u16 data_len;
	u32 priority;
	GUID activity;
	PVOID ecp_list;
	u8 data[SMALL_DATA];
};

static struct irp_ext *ext_of(PIRP irp)
{
	return READ_ONCE(irp->Tail.IrpExtension);
}

static struct irp_ext *ext_for(PIRP irp)
{
	struct irp_ext *old, *fresh = ext_of(irp);

	if (fresh)
		return fresh;
	fresh = kzalloc(sizeof(*fresh), in_atomic() || irqs_disabled() ? GFP_ATOMIC : GFP_KERNEL);
	if (!fresh)
		return NULL;
	old = cmpxchg(&irp->Tail.IrpExtension, NULL, (PVOID)fresh);
	if (!old)
		return fresh;
	kfree(fresh);
	return old;
}

void gb_irp_ext_drop(PIRP irp)
{
	kfree(xchg(&irp->Tail.IrpExtension, NULL));
}

/* ---- Activities ---- */

static const GUID *NTAPI nt_IoGetActivityIdThread(void)
{
	return gb_ps_get_thread_activity_id(gb_ps_current_thread());
}

static const GUID *NTAPI nt_IoSetActivityIdThread(const GUID *activity)
{
	return gb_ps_set_thread_activity_id(gb_ps_current_thread(), activity);
}

static void NTAPI nt_IoClearActivityIdThread(const GUID *original)
{
	gb_ps_set_thread_activity_id(gb_ps_current_thread(), original);
}

static NTSTATUS NTAPI nt_IoGetActivityIdIrp(PIRP irp, GUID *activity)
{
	const struct irp_ext *ext;

	if (!irp || !activity)
		return STATUS_INVALID_PARAMETER;
	ext = ext_of(irp);
	if (!ext || !ext->has_activity)
		return STATUS_NOT_FOUND;
	*activity = ext->activity;
	return STATUS_SUCCESS;
}

/* Without an id it is the one of the thread. */
static NTSTATUS NTAPI nt_IoSetActivityIdIrp(PIRP irp, const GUID *activity)
{
	struct irp_ext *ext;

	if (!irp)
		return STATUS_INVALID_PARAMETER;
	if (!activity)
		activity = nt_IoGetActivityIdThread();
	if (!activity) {
		ext = ext_of(irp);
		if (ext)
			ext->has_activity = false;
		return STATUS_SUCCESS;
	}
	ext = ext_for(irp);
	if (!ext)
		return STATUS_INSUFFICIENT_RESOURCES;
	ext->activity = *activity;
	ext->has_activity = true;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoPropagateActivityIdToThread(PIRP irp, GUID *propagated, const GUID **original)
{
	NTSTATUS st;

	if (!irp || !propagated || !original)
		return STATUS_INVALID_PARAMETER;
	*original = NULL;
	st = nt_IoGetActivityIdIrp(irp, propagated);
	if (NT_SUCCESS(st))
		*original = nt_IoSetActivityIdThread(propagated);
	return st;
}

static NTSTATUS NTAPI nt_IoAllocateActivityIdIrp(PIRP irp, PVOID unused)
{
	(void)unused;
	return nt_IoSetActivityIdIrp(irp, NULL);
}

static void NTAPI nt_IoFreeActivityIdIrp(PIRP irp)
{
	struct irp_ext *ext = irp ? ext_of(irp) : NULL;

	if (ext)
		ext->has_activity = false;
}

/* Only event traces of transfers would show it. */
static void NTAPI nt_IoTransferActivityId(const GUID *activity, const GUID *related)
{
	(void)activity;
	(void)related;
}

/* ---- Extra create parameters ---- */

PVOID gb_irp_ecp_list(PIRP irp)
{
	const struct irp_ext *ext = ext_of(irp);

	return ext ? ext->ecp_list : NULL;
}

NTSTATUS gb_irp_set_ecp_list(PIRP irp, PVOID list)
{
	struct irp_ext *ext = list ? ext_for(irp) : ext_of(irp);

	if (!ext)
		return list ? STATUS_INSUFFICIENT_RESOURCES : STATUS_SUCCESS;
	ext->ecp_list = list;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_FsRtlGetEcpListFromIrp(PIRP irp, PVOID *list)
{
	if (!irp || !list)
		return STATUS_INVALID_PARAMETER;
	*list = gb_irp_ecp_list(irp);
	return STATUS_SUCCESS;
}

/* A request has one list. */
static NTSTATUS NTAPI nt_FsRtlSetEcpListIntoIrp(PIRP irp, PVOID list)
{
	if (!irp || (list && gb_irp_ecp_list(irp)))
		return STATUS_INVALID_PARAMETER;
	return gb_irp_set_ecp_list(irp, list);
}

/* ---- Priority and data of others ---- */

static ULONG NTAPI nt_IoGetIoPriorityHint(PIRP irp)
{
	const struct irp_ext *ext = irp ? ext_of(irp) : NULL;

	return ext && ext->has_priority ? ext->priority : PRIORITY_NORMAL;
}

static NTSTATUS NTAPI nt_IoSetIoPriorityHint(PIRP irp, ULONG priority)
{
	struct irp_ext *ext;

	if (!irp || priority > HIGHEST_PRIORITY)
		return STATUS_INVALID_PARAMETER;
	ext = ext_for(irp);
	if (!ext)
		return STATUS_INSUFFICIENT_RESOURCES;
	ext->priority = priority;
	ext->has_priority = true;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoSetGenericIrpExtension(PIRP irp, const void *data, USHORT bytes, BOOLEAN set)
{
	struct irp_ext *ext;

	if (!irp || bytes > SMALL_DATA || (set && !data))
		return STATUS_INVALID_PARAMETER;
	ext = set ? ext_for(irp) : ext_of(irp);
	if (!ext)
		return set ? STATUS_INSUFFICIENT_RESOURCES : STATUS_SUCCESS;
	ext->data_len = set ? bytes : 0;
	memcpy(ext->data, data, ext->data_len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoGetGenericIrpExtension(PIRP irp, void *data, USHORT bytes)
{
	const struct irp_ext *ext = irp ? ext_of(irp) : NULL;

	if (!irp || !data || !bytes || bytes > SMALL_DATA)
		return STATUS_INVALID_PARAMETER;
	if (!ext || ext->data_len < bytes)
		return STATUS_NOT_FOUND;
	memcpy(data, ext->data, bytes);
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlGetEcpListFromIrp", (void *)nt_FsRtlGetEcpListFromIrp },
	{ "FsRtlSetEcpListIntoIrp", (void *)nt_FsRtlSetEcpListIntoIrp },
	{ "IoAllocateActivityIdIrp", (void *)nt_IoAllocateActivityIdIrp },
	{ "IoClearActivityIdThread", (void *)nt_IoClearActivityIdThread },
	{ "IoFreeActivityIdIrp", (void *)nt_IoFreeActivityIdIrp },
	{ "IoGetActivityIdIrp", (void *)nt_IoGetActivityIdIrp },
	{ "IoGetActivityIdThread", (void *)nt_IoGetActivityIdThread },
	{ "IoGetGenericIrpExtension", (void *)nt_IoGetGenericIrpExtension },
	{ "IoGetIoPriorityHint", (void *)nt_IoGetIoPriorityHint },
	{ "IoGetIrpExtraCreateParameter", (void *)nt_FsRtlGetEcpListFromIrp },
	{ "IoPropagateActivityIdToThread", (void *)nt_IoPropagateActivityIdToThread },
	{ "IoSetActivityIdIrp", (void *)nt_IoSetActivityIdIrp },
	{ "IoSetActivityIdThread", (void *)nt_IoSetActivityIdThread },
	{ "IoSetGenericIrpExtension", (void *)nt_IoSetGenericIrpExtension },
	{ "IoSetIoPriorityHint", (void *)nt_IoSetIoPriorityHint },
	{ "IoSetIrpExtraCreateParameter", (void *)nt_FsRtlSetEcpListIntoIrp },
	{ "IoTransferActivityId", (void *)nt_IoTransferActivityId },
};

const struct gb_export_table gb_irp_ext_export_table = GB_EXPORT_TABLE(exports);
