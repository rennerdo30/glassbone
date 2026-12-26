// SPDX-License-Identifier: GPL-2.0-only
/*
 * Paging files: NtCreatePagingFile and what NtQuerySystemInformation says about them.
 *
 * Linux decides where pages go, so nothing is ever written into these files. They exist with the
 * size that the session manager chose, because programs look for them: without one smss asks the
 * user for a "temporary paging file", and userinit opens the settings for it at every sign-in.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_pagefile.h"
#include "nt_se.h"

#define GB_SE_CREATE_PAGEFILE       15U
#define GB_PAGEFILE_MIN_BYTES       0x100000LL
#define GB_PAGEFILE_MAX_BYTES       0xFFFFFFFE000LL
#define GB_PAGEFILE_NAME_MAX        0x100U /* bytes */
#define GB_PAGEFILE_FLAGS_INVALID   0x007FFFFFU
#define GB_PAGEFILE_FLAG_MEMORY     0x00800000U /* backed by memory, stands alone */
#define GB_PAGEFILE_FLAG_VIRTUAL    0x80000000U /* not together with the next two */
#define GB_PAGEFILE_FLAG_SWAP       0x40000000U /* swapfile.sys: whole working sets */
#define GB_PAGEFILE_FLAG_WSL        0x02000000U

#define GB_STATUS_DATATYPE_MISALIGNMENT ((NTSTATUS)0x80000002L)
#define GB_STATUS_OBJECT_NAME_INVALID   ((NTSTATUS)0xC0000033L)
#define GB_STATUS_INVALID_PARAMETER_2   ((NTSTATUS)0xC00000F0L)
#define GB_STATUS_INVALID_PARAMETER_3   ((NTSTATUS)0xC00000F1L)
#define GB_STATUS_INVALID_PARAMETER_4   ((NTSTATUS)0xC00000F2L)

/* SYNCHRONIZE | WRITE_DAC | FILE_READ_DATA | FILE_WRITE_DATA */
#define GB_PAGEFILE_ACCESS          0x00140003U
#define GB_FILE_SUPERSEDE           0U
/* Windows keeps the file open and has it deleted at shutdown. Here it is closed right away. */
#define GB_FILE_NO_BUFFERING        0x00000008U
#define GB_FILE_BASIC_INFO          4U
#define GB_FILE_END_OF_FILE_INFO    20U
#define GB_FILE_HIDDEN_SYSTEM       0x00000006U
#define GB_OBJ_CASE_INSENSITIVE     0x00000040U
#define GB_OBJ_KERNEL_HANDLE        0x00000200U

struct gb_pagefile {
	struct list_head node;
	u32 minimum, maximum, size; /* pages */
	bool swap;                  /* NtQuerySystemInformation leaves these out */
	u16 name_bytes;
	WCHAR name[];
};

/* SYSTEM_PAGEFILE_INFORMATION(_EX); the name follows the structure */
struct gb_pagefile_info {
	u32 next_entry, total, in_use, peak;
	u16 name_bytes, name_room;
	u32 pad;
	u64 name;
	u32 minimum, maximum; /* only _EX */
};
static_assert(sizeof(struct gb_pagefile_info) == 0x28);

static LIST_HEAD(gb_pagefiles);
static DEFINE_MUTEX(gb_pagefiles_lock);

static struct gb_pagefile *gb_pagefile_find(const WCHAR *name, u16 bytes)
{
	struct gb_pagefile *p;
	unsigned int i;

	list_for_each_entry(p, &gb_pagefiles, node) {
		if (p->name_bytes != bytes)
			continue;
		for (i = 0; i < bytes / sizeof(WCHAR); i++) {
			WCHAR a = p->name[i], b = name[i];

			a = a >= 'a' && a <= 'z' ? a - 32 : a;
			b = b >= 'a' && b <= 'z' ? b - 32 : b;
			if (a != b)
				break;
		}
		if (i == bytes / sizeof(WCHAR))
			return p;
	}
	return NULL;
}

static NTSTATUS gb_pagefile_make(const struct gb_pagefile *p)
{
	UNICODE_STRING name = {
		.Length = p->name_bytes, .MaximumLength = p->name_bytes, .Buffer = (WCHAR *)p->name,
	};
	OBJECT_ATTRIBUTES oa = {
		.Length = sizeof(oa), .ObjectName = &name,
		.Attributes = GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
	};
	const s64 size = (s64)p->size << PAGE_SHIFT;
	struct {
		s64 times[4];
		u32 attributes, pad;
	} basic = { .attributes = GB_FILE_HIDDEN_SYSTEM };
	IO_STATUS_BLOCK iosb;
	HANDLE h = NULL;
	NTSTATUS st;

	st = gb_file_create_kernel(&h, GB_PAGEFILE_ACCESS, &oa, &iosb, GB_FILE_HIDDEN_SYSTEM,
				   GB_FILE_SHARE_ALL, GB_FILE_SUPERSEDE, GB_FILE_NO_BUFFERING);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_file_set_info_kernel(h, &iosb, &size, sizeof(size), GB_FILE_END_OF_FILE_INFO);
	if (NT_SUCCESS(st))
		gb_file_set_info_kernel(h, &iosb, &basic, sizeof(basic), GB_FILE_BASIC_INFO);
	gb_ob_close_handle(h);
	return st;
}

/* NtCreatePagingFile(PUNICODE_STRING Name, PLARGE_INTEGER Minimum, PLARGE_INTEGER Maximum, ULONG Flags) */
NTSTATUS gb_svc_NtCreatePagingFile(const u64 *a)
{
	const u32 flags = (u32)a[3];
	struct gb_pagefile *p, *old;
	UNICODE_STRING name;
	s64 minimum, maximum;
	NTSTATUS st;

	if ((flags & GB_PAGEFILE_FLAGS_INVALID) ||
	    ((flags & GB_PAGEFILE_FLAG_VIRTUAL) &&
	     (flags & (GB_PAGEFILE_FLAG_SWAP | GB_PAGEFILE_FLAG_WSL))) ||
	    ((flags & GB_PAGEFILE_FLAG_MEMORY) && (flags & ~GB_PAGEFILE_FLAG_MEMORY)))
		return GB_STATUS_INVALID_PARAMETER_4;
	if (!gb_se_single_privilege_check(GB_SE_CREATE_PAGEFILE, UserMode))
		return STATUS_PRIVILEGE_NOT_HELD;
	if ((a[0] | a[1] | a[2]) & 3)
		return GB_STATUS_DATATYPE_MISALIGNMENT;
	if (copy_from_user(&minimum, (const void __user *)(uintptr_t)a[1], sizeof(minimum)))
		return STATUS_ACCESS_VIOLATION;
	if (minimum < GB_PAGEFILE_MIN_BYTES || minimum > GB_PAGEFILE_MAX_BYTES)
		return GB_STATUS_INVALID_PARAMETER_2;
	if (copy_from_user(&maximum, (const void __user *)(uintptr_t)a[2], sizeof(maximum)))
		return STATUS_ACCESS_VIOLATION;
	if (maximum > GB_PAGEFILE_MAX_BYTES || maximum < minimum)
		return GB_STATUS_INVALID_PARAMETER_3;
	if (copy_from_user(&name, (const void __user *)(uintptr_t)a[0], sizeof(name)))
		return STATUS_ACCESS_VIOLATION;
	if (!name.Length || name.Length > GB_PAGEFILE_NAME_MAX)
		return GB_STATUS_OBJECT_NAME_INVALID;
	if (flags & GB_PAGEFILE_FLAG_MEMORY)
		return STATUS_NOT_SUPPORTED;

	p = kzalloc(struct_size(p, name, name.Length / sizeof(WCHAR) + 1), GFP_KERNEL);
	if (!p)
		return STATUS_INSUFFICIENT_RESOURCES;
	p->name_bytes = name.Length & ~1U;
	if (copy_from_user(p->name, (const void __user *)name.Buffer, p->name_bytes)) {
		kfree(p);
		return STATUS_ACCESS_VIOLATION;
	}
	p->minimum = p->size = (u32)DIV_ROUND_UP_ULL((u64)minimum, PAGE_SIZE);
	p->maximum = (u32)((u64)maximum >> PAGE_SHIFT);
	p->swap = !!(flags & GB_PAGEFILE_FLAG_SWAP);

	mutex_lock(&gb_pagefiles_lock);
	old = gb_pagefile_find(p->name, p->name_bytes);
	if (old) {
		/* A paging file in use can only grow. */
		if (p->minimum < old->minimum)
			st = GB_STATUS_INVALID_PARAMETER_2;
		else if (p->maximum < old->maximum)
			st = GB_STATUS_INVALID_PARAMETER_3;
		else
			st = p->size > old->size ? gb_pagefile_make(p) : STATUS_SUCCESS;
		if (NT_SUCCESS(st)) {
			old->minimum = p->minimum;
			old->maximum = p->maximum;
			old->size = max(old->size, p->size);
		}
		kfree(p);
	} else {
		st = gb_pagefile_make(p);
		if (NT_SUCCESS(st))
			list_add_tail(&p->node, &gb_pagefiles);
		else
			kfree(p);
	}
	mutex_unlock(&gb_pagefiles_lock);
	return st;
}

/* SystemPageFileInformation, and with `ex` SystemPageFileInformationEx. The needed length is told
 * step by step, as on Windows: first the structure, then the structure with its name.
 */
NTSTATUS gb_pagefile_query(u64 out, u32 len, u64 ret, bool ex)
{
	const u32 head = ex ? sizeof(struct gb_pagefile_info) : offsetof(struct gb_pagefile_info, minimum);
	const WCHAR end = 0;
	struct gb_pagefile *p, *next;
	NTSTATUS st = STATUS_SUCCESS;
	u32 at = 0, need = 0;

	if (len < head) {
		need = head;
		st = STATUS_INFO_LENGTH_MISMATCH;
		goto tell;
	}
	if (put_user(0U, (u32 __user *)(uintptr_t)(out + offsetof(struct gb_pagefile_info, total))))
		return STATUS_ACCESS_VIOLATION;
	mutex_lock(&gb_pagefiles_lock);
	list_for_each_entry(p, &gb_pagefiles, node) {
		struct gb_pagefile_info info = {
			.total = p->size, .minimum = p->minimum, .maximum = p->maximum,
			.name_bytes = p->name_bytes, .name_room = p->name_bytes + sizeof(end),
			.name = out + at + head,
		};
		bool more = false;

		if (p->swap)
			continue;
		need = at + head;
		if (need <= len)
			need += ALIGN(info.name_room, 8);
		if (need > len) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		next = p;
		list_for_each_entry_continue(next, &gb_pagefiles, node)
			more |= !next->swap;
		info.next_entry = more ? need - at : 0;
		if (copy_to_user((void __user *)(uintptr_t)(out + at), &info, head) ||
		    copy_to_user((void __user *)(uintptr_t)info.name, p->name, p->name_bytes) ||
		    copy_to_user((void __user *)(uintptr_t)(info.name + p->name_bytes), &end, sizeof(end))) {
			mutex_unlock(&gb_pagefiles_lock);
			return STATUS_ACCESS_VIOLATION;
		}
		at = need;
	}
	mutex_unlock(&gb_pagefiles_lock);
tell:
	if (ret && put_user(need, (u32 __user *)(uintptr_t)ret))
		return STATUS_ACCESS_VIOLATION;
	return st;
}

void gb_pagefile_exit(void)
{
	struct gb_pagefile *p, *next;

	list_for_each_entry_safe(p, next, &gb_pagefiles, node) {
		list_del(&p->node);
		kfree(p);
	}
}
