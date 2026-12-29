// SPDX-License-Identifier: GPL-2.0-only
/*
 * What the kernel itself writes into the PEB of a program (see nt_peb.h): what kind of process it is. Libraries look there instead of
 * asking for the token. COM leaves the identity of an app out of what it tells about itself when its PEB does not say that it is one,
 * and nobody can reach the app then.
 */
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/uaccess.h>
#include <linux/version.h>

#include "nt_ob.h"
#include "nt_package.h"
#include "nt_peb.h"
#include "nt_ps.h"
#include "nt_se.h"

/* BitField, the same place in both PEBs */
#define BITS_AT             3U
#define IS_PROTECTED        0x02U
#define IS_PACKAGED         0x10U
#define IS_APP_CONTAINER    0x20U
#define IS_PROTECTED_LIGHT  0x40U

/* CrossProcessFlags */
#define CROSS_FLAGS_AT      0x50U
#define CROSS_FLAGS_AT_32   0x28U
#define IS_IN_JOB           0x01U

/* PS_PROTECTION */
#define PROTECTION_TYPE     0x07U
#define FULLY_PROTECTED     2U

static u8 kind_of(PEPROCESS process)
{
	const u8 protection = READ_ONCE(*(u8 *)gb_ps_field(process, gb_ps_layout.eprocess_protection)) & PROTECTION_TYPE;
	PVOID token = gb_se_reference_primary_token(process);
	char container[GB_SE_SID_TEXT];
	BOOLEAN packaged = 0;
	u8 bits = 0;

	if (protection)
		bits |= protection == FULLY_PROTECTED ? IS_PROTECTED : IS_PROTECTED | IS_PROTECTED_LIGHT;
	if (token) {
		gb_package_token_attributes(token, &packaged, NULL);
		if (packaged)
			bits |= IS_PACKAGED;
		gb_ob_dereference(token);
	}
	if (gb_se_app_container_name(process, container, sizeof(container)))
		bits |= IS_APP_CONTAINER;
	return bits;
}

/* The program changes other bits of the same number at any moment. */
static void set_bits(struct mm_struct *mm, u64 at, u32 bits)
{
	struct page *page = NULL;
	long got;
	u8 *base;

	if (at & 3ULL)
		return;
	mmap_read_lock(mm);
	got = pin_user_pages_remote(mm, (unsigned long)(at & PAGE_MASK), 1, FOLL_WRITE, &page,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
				    NULL,
#endif
				    NULL);
	mmap_read_unlock(mm);
	if (got != 1)
		return;
	base = kmap_local_page(page);
	atomic_or((int)bits, (atomic_t *)(base + (at & ~PAGE_MASK)));
	kunmap_local(base);
	set_page_dirty_lock(page);
	unpin_user_page(page);
}

void gb_peb_begin(PEPROCESS process, u64 peb, u64 peb32)
{
	const u32 word_at = rounddown(BITS_AT, sizeof(u32)), shift = (BITS_AT % sizeof(u32)) * BITS_PER_BYTE;
	const u32 kind = (u32)kind_of(process) << shift;

	if (!current->mm)
		return;
	if (peb)
		set_bits(current->mm, peb + word_at, kind);
	if (peb32)
		set_bits(current->mm, peb32 + word_at, kind);
	if (gb_ps_has_job(process))
		gb_peb_in_job(process);
}

void gb_peb_in_job(PEPROCESS process)
{
	const u64 peb = READ_ONCE(*(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_peb));
	const u64 peb32 = READ_ONCE(*(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_wow64_process));
	struct task_struct *task = peb ? gb_ps_get_task(process) : NULL;
	struct mm_struct *mm = task ? get_task_mm(task) : NULL;

	if (mm) {
		set_bits(mm, peb + CROSS_FLAGS_AT, IS_IN_JOB);
		if (peb32)
			set_bits(mm, peb32 + CROSS_FLAGS_AT_32, IS_IN_JOB);
		mmput(mm);
	}
	if (task)
		put_task_struct(task);
}
