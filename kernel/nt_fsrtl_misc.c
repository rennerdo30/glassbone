// SPDX-License-Identifier: GPL-2.0-only
/*
 * What file systems of drivers use besides locks and the cache: names with wildcards, the errors that they may raise, what
 * filters hang on their files, and waits that end with the request.
 */
#include "nt_exports_internal.h"
#include <linux/unaligned.h>
#include "nt_fsrtl.h"

#define STATUS_IO_REPARSE_DATA_INVALID ((NTSTATUS)0xC0000278L)
#define STATUS_IO_REPARSE_TAG_INVALID  ((NTSTATUS)0xC0000276L)

/* ---- Names and errors ---- */

static BOOLEAN NTAPI nt_FsRtlDoesNameContainWildCards(const UNICODE_STRING *name)
{
	unsigned int i;

	for (i = 0; i < name->Length / sizeof(WCHAR); i++)
		if (name->Buffer[i] < 0x80 && name->Buffer[i] && strchr("*?<>\"", name->Buffer[i]))
			return 1;
	return 0;
}

/* The case never counts here. A caller that wants it to gets a few names too many. */
static BOOLEAN NTAPI nt_FsRtlIsNameInExpression(const UNICODE_STRING *expression, const UNICODE_STRING *name, BOOLEAN ignore_case,
						const WCHAR *upcase_table)
{
	(void)upcase_table;
	(void)ignore_case;
	if (!expression->Length)
		return !name->Length;
	return gb_name_fits_pattern(expression->Buffer, expression->Length / sizeof(WCHAR), name->Buffer, name->Length / sizeof(WCHAR));
}

/* Errors of the processor are mistakes in the driver, not answers. */
static BOOLEAN NTAPI nt_FsRtlIsNtstatusExpected(NTSTATUS st)
{
	switch ((u32)st) {
	case 0x80000002U: /* STATUS_DATATYPE_MISALIGNMENT */
	case 0xC0000005U: /* STATUS_ACCESS_VIOLATION */
	case 0xC000001DU: /* STATUS_ILLEGAL_INSTRUCTION */
	case 0xC00000AAU: /* STATUS_INSTRUCTION_MISALIGNMENT */
		return 0;
	}
	return 1;
}

static NTSTATUS NTAPI nt_FsRtlNormalizeNtstatus(NTSTATUS raised, NTSTATUS generic)
{
	return nt_FsRtlIsNtstatusExpected(raised) ? raised : generic;
}

static NTSTATUS NTAPI nt_FsRtlLogCcFlushError(const UNICODE_STRING *name, PDEVICE_OBJECT device, PVOID section_pointers, NTSTATUS st,
					      ULONG flags)
{
	char text[GLASSBONE_MAX_NAME] = "";

	(void)device;
	(void)section_pointers;
	if (name)
		gb_utf16_to_ascii(name, text, sizeof(text));
	pr_warn_ratelimited("glassbone: a file system could not write what it had in memory: %s, status %08x, flags %x\n", text, (u32)st, flags);
	return STATUS_SUCCESS;
}

/* REPARSE_DATA_BUFFER: tag, length of the data, reserved; a tag that is not Microsoft's has a GUID after that. */
static NTSTATUS NTAPI nt_FsRtlValidateReparsePointBuffer(ULONG bytes, const u8 *buffer)
{
	const ULONG header = 8, guid = 16, most = 16 * 1024;
	u32 tag;
	u16 data;

	if (bytes < header || bytes > most)
		return STATUS_IO_REPARSE_DATA_INVALID;
	tag = get_unaligned_le32(buffer);
	data = get_unaligned_le16(buffer + 4);
	if (tag & 0x80000000U ? bytes != header + data : bytes != header + guid + data)
		return STATUS_IO_REPARSE_DATA_INVALID;
	return tag <= 1 || (tag & 0x0FFF0000U) ? STATUS_IO_REPARSE_TAG_INVALID : STATUS_SUCCESS;
}

/* ---- What filters hang on a file object or on an open file ---- */

struct file_context {
	LIST_ENTRY links;
	PVOID owner, instance;
};

struct stream_context {
	LIST_ENTRY links;
	PVOID owner, instance;
	PVOID free; /* VOID (PVOID context) */
};

/* The list of one file object. The extension of the File object leads to it. */
struct file_contexts {
	struct list_head node;
	PVOID file;
	LIST_ENTRY list;
};

static LIST_HEAD(contexts_of_files);
static DEFINE_SPINLOCK(contexts_lock);

static void link_first(LIST_ENTRY *head, LIST_ENTRY *e)
{
	e->Flink = head->Flink;
	e->Blink = head;
	head->Flink->Blink = e;
	head->Flink = e;
}

static void unlink(LIST_ENTRY *e)
{
	e->Blink->Flink = e->Flink;
	e->Flink->Blink = e->Blink;
}

static struct file_contexts *contexts_of(PVOID file)
{
	struct file_contexts *c;

	list_for_each_entry(c, &contexts_of_files, node)
		if (c->file == file)
			return c;
	return NULL;
}

static struct file_context *find_context(struct file_contexts *all, PVOID owner, PVOID instance)
{
	LIST_ENTRY *at;

	for (at = all ? all->list.Flink : NULL; at && at != &all->list; at = at->Flink) {
		struct file_context *c = container_of(at, struct file_context, links);

		if ((!owner || c->owner == owner) && (!instance || c->instance == instance))
			return c;
	}
	return NULL;
}

static NTSTATUS NTAPI nt_FsRtlInsertPerFileObjectContext(PVOID file, struct file_context *context)
{
	struct file_contexts *all, *fresh = kzalloc(sizeof(*fresh), GFP_KERNEL);

	if (!fresh)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock(&contexts_lock);
	all = contexts_of(file);
	if (!all) {
		all = fresh;
		fresh = NULL;
		all->file = file;
		all->list.Flink = all->list.Blink = &all->list;
		list_add(&all->node, &contexts_of_files);
	}
	link_first(&all->list, &context->links);
	spin_unlock(&contexts_lock);
	kfree(fresh);
	return STATUS_SUCCESS;
}

static struct file_context *NTAPI nt_FsRtlLookupPerFileObjectContext(PVOID file, PVOID owner, PVOID instance)
{
	struct file_context *found;

	spin_lock(&contexts_lock);
	found = find_context(contexts_of(file), owner, instance);
	spin_unlock(&contexts_lock);
	return found;
}

static struct file_context *NTAPI nt_FsRtlRemovePerFileObjectContext(PVOID file, PVOID owner, PVOID instance)
{
	struct file_contexts *all, *empty = NULL;
	struct file_context *found;

	spin_lock(&contexts_lock);
	all = contexts_of(file);
	found = find_context(all, owner, instance);
	if (found)
		unlink(&found->links);
	if (all && all->list.Flink == &all->list) {
		list_del(&all->node);
		empty = all;
	}
	spin_unlock(&contexts_lock);
	kfree(empty);
	return found;
}

/* The file object goes. Whoever hung something on it should have taken it back. */
void gb_fsrtl_forget_file(PVOID file)
{
	struct file_contexts *all;

	if (list_empty(&contexts_of_files))
		return;
	spin_lock(&contexts_lock);
	all = contexts_of(file);
	if (all)
		list_del(&all->node);
	spin_unlock(&contexts_lock);
	kfree(all);
}

/* The file system lets go of an open file: each filter frees what it has hung there. */
static void NTAPI nt_FsRtlTeardownPerStreamContexts(struct gb_fcb_header *header)
{
	LIST_ENTRY *head = &header->contexts;

	while (head->Flink && head->Flink != head) {
		struct stream_context *c = container_of(head->Flink, struct stream_context, links);

		unlink(&c->links);
		if (c->free)
			gb_win64_call1(c->free, (uintptr_t)c);
	}
}

/* ---- Filters of whole drivers ---- */

static NTSTATUS NTAPI nt_FsRtlRegisterFileSystemFilterCallbacks(PDRIVER_OBJECT driver, const struct gb_fs_filter_callbacks *callbacks)
{
	struct gb_fs_filter_callbacks *copy;

	if (!driver || !callbacks || !callbacks->size || callbacks->size > sizeof(*callbacks) || !driver->DriverExtension)
		return STATUS_INVALID_PARAMETER;
	copy = gb_pool_alloc_common(sizeof(*copy), 0x62437346U /* 'FsCb' */, true);
	if (!copy)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(copy, callbacks, callbacks->size);
	copy->size = sizeof(*copy);
	if (cmpxchg(&driver->DriverExtension->FsFilterCallbacks, NULL, (PVOID)copy)) {
		nt_ExFreePool(copy);
		return STATUS_INVALID_PARAMETER;
	}
	return STATUS_SUCCESS;
}

static BOOLEAN NTAPI nt_FsRtlCheckFileSystemFilterCallbacksRegistered(PDRIVER_OBJECT driver)
{
	return driver && driver->DriverExtension && driver->DriverExtension->FsFilterCallbacks;
}

/* ---- Waits ---- */

#define LOOK_AGAIN_100NS (50 * 10000LL)

/* A wait of a request that somebody may cancel. The thread that asked may end meanwhile. */
static NTSTATUS NTAPI nt_FsRtlCancellableWaitForMultipleObjects(ULONG count, PVOID objects[], ULONG wait_type, PLARGE_INTEGER timeout,
								PVOID wait_blocks, PIRP irp)
{
	const s64 limit = timeout ? timeout->QuadPart : 0;
	const u64 begun = ktime_get_ns();
	NTSTATUS st;

	for (;;) {
		const s64 waited = div_u64(ktime_get_ns() - begun, 100);
		LARGE_INTEGER part = { .QuadPart = -LOOK_AGAIN_100NS };
		bool last = false;

		if (timeout && limit <= 0) {
			last = -limit - waited <= LOOK_AGAIN_100NS;
			if (last)
				part.QuadPart = -max(-limit - waited, 0LL);
		} else if (timeout) { /* a time of the clock */
			LARGE_INTEGER now;

			nt_KeQuerySystemTimePrecise(&now);
			last = limit - now.QuadPart <= LOOK_AGAIN_100NS;
			if (last)
				part = *timeout;
		}
		st = nt_KeWaitForMultipleObjects(count, objects, wait_type, 0, KernelMode, 0, &part, wait_blocks);
		if (st != STATUS_TIMEOUT || last)
			return st;
		if (irp && READ_ONCE(irp->Cancel))
			return STATUS_CANCELLED;
		if (gb_call_thread_is_gone())
			return STATUS_THREAD_IS_TERMINATING;
	}
}

static NTSTATUS NTAPI nt_FsRtlCancellableWaitForSingleObject(PVOID object, PLARGE_INTEGER timeout, PIRP irp)
{
	return nt_FsRtlCancellableWaitForMultipleObjects(1, &object, WaitAny, timeout, NULL, irp);
}

/* ---- Work with a fresh stack ---- */

struct overflow_work {
	struct work_struct work;
	struct gb_driver_activity *activity;
	PVOID routine, context;
	PKEVENT event;
};

static void run_overflow(void *arg)
{
	struct overflow_work *w = arg;
	struct gb_driver_scope scope;

	if (gb_driver_activity_enter(&scope, w->activity)) {
		gb_win64_call2(w->routine, (uintptr_t)w->context, (uintptr_t)w->event);
		gb_driver_scope_leave(&scope);
	}
	kfree(w);
}

static void overflow_fn(struct work_struct *work)
{
	gb_on_system_worker(run_overflow, container_of(work, struct overflow_work, work));
}

/* The routine sets the event, for which the caller waits. */
static void NTAPI nt_FsRtlPostStackOverflow(PVOID context, PKEVENT event, PVOID routine)
{
	struct overflow_work *w = kzalloc(sizeof(*w), GFP_KERNEL | __GFP_NOFAIL);

	*w = (struct overflow_work) { .routine = routine, .context = context, .event = event };
	INIT_WORK(&w->work, overflow_fn);
	w->activity = gb_driver_activity_get(__builtin_return_address(0), routine);
	if (w->activity)
		queue_work(gb_work_wq, &w->work);
	else
		kfree(w);
}

/* ---- */

/* The fast ways to a file's pages: the caller sends a request instead. */
static BOOLEAN NTAPI no_fast_way(void)
{
	return 0;
}

static BOOLEAN NTAPI nt_PsIsDiskCountersEnabled(void)
{
	return 0;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlCancellableWaitForMultipleObjects", (void *)nt_FsRtlCancellableWaitForMultipleObjects },
	{ "FsRtlCancellableWaitForSingleObject", (void *)nt_FsRtlCancellableWaitForSingleObject },
	{ "FsRtlCheckFileSystemFilterCallbacksRegistered", (void *)nt_FsRtlCheckFileSystemFilterCallbacksRegistered },
	{ "FsRtlDoesNameContainWildCards", (void *)nt_FsRtlDoesNameContainWildCards },
	{ "FsRtlInsertPerFileObjectContext", (void *)nt_FsRtlInsertPerFileObjectContext },
	{ "FsRtlIsNameInExpression", (void *)nt_FsRtlIsNameInExpression },
	{ "FsRtlIsNtstatusExpected", (void *)nt_FsRtlIsNtstatusExpected },
	{ "FsRtlLogCcFlushError", (void *)nt_FsRtlLogCcFlushError },
	{ "FsRtlLookupPerFileObjectContext", (void *)nt_FsRtlLookupPerFileObjectContext },
	{ "FsRtlMdlReadCompleteDev", (void *)no_fast_way },
	{ "FsRtlMdlReadDev", (void *)no_fast_way },
	{ "FsRtlMdlWriteCompleteDev", (void *)no_fast_way },
	{ "FsRtlNormalizeNtstatus", (void *)nt_FsRtlNormalizeNtstatus },
	{ "FsRtlPostStackOverflow", (void *)nt_FsRtlPostStackOverflow },
	{ "FsRtlPrepareMdlWriteDev", (void *)no_fast_way },
	{ "FsRtlRegisterFileSystemFilterCallbacks", (void *)nt_FsRtlRegisterFileSystemFilterCallbacks },
	{ "FsRtlRemovePerFileObjectContext", (void *)nt_FsRtlRemovePerFileObjectContext },
	{ "FsRtlTeardownPerStreamContexts", (void *)nt_FsRtlTeardownPerStreamContexts },
	{ "FsRtlValidateReparsePointBuffer", (void *)nt_FsRtlValidateReparsePointBuffer },
	{ "PsIsDiskCountersEnabled", (void *)nt_PsIsDiskCountersEnabled },
};

const struct gb_export_table gb_fsrtl_misc_export_table = GB_EXPORT_TABLE(exports);
