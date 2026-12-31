// SPDX-License-Identifier: GPL-2.0-only
/*
 * Glassbone driver host: allocates executable kernel memory for PE64 .sys
 * images, executes DriverEntry, manages NT devices, dispatches IRPs, and
 * tears down cleanly on unload.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/kprobes.h>
#include <linux/random.h>
#include <linux/timer.h>
#include <linux/timekeeping.h>
#include <linux/sched/signal.h>
#include <linux/rcupdate.h>
#include <linux/smp.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/fs.h>
#include <linux/ctype.h>
#include <linux/nls.h>
#include <linux/uaccess.h>
#include <linux/refcount.h>
#include <linux/hashtable.h>
#include <linux/hardirq.h>
#include <linux/wait.h>
#include <asm/set_memory.h>
#include <asm/cpufeature.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "driver_host.h"
#include "gs_fixup.h"
#include "pe_loader.h"
#include "nt_devfile.h"
#include "nt_devnode.h"
#include "nt_etw_drivers.h"
#include "nt_exports.h"
#include "nt_feature.h"
#include "nt_file.h"
#include "nt_cm.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_input.h"
#include "nt_ke.h"
#include "nt_ps.h"
#include "nt_services.h"
#include "nt_system_info.h"
#include "nt_se.h"
#include <linux/uaccess.h>
#include "nt_net_exports.h"
#include "nt_wfp.h"
#include "nt_wmi_data.h"
#include "nt_wmi.h"
#include "nt_wsk.h"
#include "nt_win32k_exports.h"
#include "win_fpu.h"
#include "nt_worker.h"
#include "nt_stream.h"

struct gb_shutdown_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PDEVICE_OBJECT           dev_obj;
};

struct gb_nt_file_object {
	struct list_head          list;
	refcount_t                refs; /* file table and callers with an in-flight IRP */
	const struct file        *opener; /* exact /dev/glassbone open, only while listed */
	struct gb_loaded_driver  *owner;
	struct gb_nt_device      *ndev;
	u32                       file_id;
	bool                      opened;
	bool                      retired; /* explicit CLEANUP leaves only CLOSE valid */
	PVOID                     fo; /* referenced File body, owns its device */
};

static DEFINE_MUTEX(gb_host_lock);
static DEFINE_SPINLOCK(gb_registry_lock);
static LIST_HEAD(gb_drivers);
static LIST_HEAD(gb_starting_drivers); /* DriverEntry still runs */
static LIST_HEAD(gb_devices);
static LIST_HEAD(gb_shutdowns);
static LIST_HEAD(gb_file_objs);
static DRIVER_OBJECT gb_pnp_root_drv;
static u32 gb_next_driver_id = 1;
static u32 gb_next_file_id = 1;
static void gb_driver_scope_push(struct gb_driver_scope *scope,
				 struct gb_loaded_driver *owner, bool boot);
static struct gb_nt_device *gb_find_nt_device_locked(PDEVICE_OBJECT dev_obj);
static void *gb_synth_ntoskrnl;
static void *gb_synth_hal;
#define GB_SYNTH_MOD_SIZE 0x10000U

/* ---------------- Ring-0 KUSER_SHARED_DATA (0xFFFFF78000000000) ---------------- */

static u8 *gb_kuser_data_page;
/* Bootstrap ABI before the installation hives have been mounted. */
ULONG gb_nt_build_number = 0xf0000000U | 26300U;

void gb_kuser_set_build(u32 build)
{
	if (!build || build > U16_MAX)
		return;
	WRITE_ONCE(gb_nt_build_number, 0xf0000000U | build);
	if (gb_kuser_data_page)
		WRITE_ONCE(*(u32 *)(gb_kuser_data_page + 0x260), build);
}

/* Retaining vm_file pins this module (and hence the page) beyond close.
 * Never expose the high driver alias, any page tables, or writable COW
 * data. Clearing the maximum permissions covers later mprotect calls. */
int gb_kuser_mmap(struct vm_area_struct *vma)
{
	if (!gb_kuser_data_page)
		return -ENODEV;
	if (vma->vm_start != GB_MMAP_KUSER_SHARED_DATA ||
		vma->vm_end - vma->vm_start != PAGE_SIZE ||
		/* Linux clears VM_SHARED for read-only file descriptions.
	     * VM_MAYSHARE still distinguishes them from MAP_PRIVATE. */
	    !(vma->vm_flags & VM_MAYSHARE))
		return -EINVAL;
	if (!(vma->vm_flags & VM_READ) || (vma->vm_flags & (VM_WRITE | VM_EXEC)))
		return -EACCES;
	vm_flags_clear(vma, VM_MAYWRITE | VM_MAYEXEC);
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	return vm_insert_page(vma, vma->vm_start, virt_to_page(gb_kuser_data_page));
}

u32 gb_kuser_read_u32(u32 offset)
{
	if (!gb_kuser_data_page || offset > PAGE_SIZE - sizeof(u32))
		return 0;
	return READ_ONCE(*(u32 *)(gb_kuser_data_page + offset));
}

/* Fields of 1, 2, 4 or 8 bytes, each in one go */
void gb_kuser_read(u32 offset, void *to, u32 bytes)
{
	const u8 *from = gb_kuser_data_page + offset;

	if (!gb_kuser_data_page || offset + bytes > PAGE_SIZE) {
		memset(to, 0, bytes);
		return;
	}
	switch (bytes) {
	case 1:
		*(u8 *)to = READ_ONCE(*from);
		break;
	case 2:
		*(u16 *)to = READ_ONCE(*(const u16 *)from);
		break;
	case 4:
		*(u32 *)to = READ_ONCE(*(const u32 *)from);
		break;
	default:
		*(u64 *)to = READ_ONCE(*(const u64 *)from);
		break;
	}
}

void gb_kuser_write(u32 offset, const void *from, u32 bytes)
{
	u8 *to = gb_kuser_data_page + offset;

	if (!gb_kuser_data_page || offset + bytes > PAGE_SIZE)
		return;
	switch (bytes) {
	case 1:
		WRITE_ONCE(*to, *(const u8 *)from);
		break;
	case 2:
		WRITE_ONCE(*(u16 *)to, *(const u16 *)from);
		break;
	case 4:
		WRITE_ONCE(*(u32 *)to, *(const u32 *)from);
		break;
	default:
		WRITE_ONCE(*(u64 *)to, *(const u64 *)from);
		break;
	}
}

#define GB_KUSER_SHARED_VA        0xFFFFF78000000000ULL
#define GB_KUSER_PML4_IDX         ((GB_KUSER_SHARED_VA >> 39) & 0x1FFULL) /* 495 */
#define GB_KUSER_PML5_IDX         ((GB_KUSER_SHARED_VA >> 48) & 0x1FFULL) /* 511 */
#define GB_NT_EPOCH_100NS         116444736000000000ULL
#define GB_KUSD_TIME_ZONE_BIAS    0x020U
#define GB_KUSD_TIME_ZONE_ID      0x240U

typedef unsigned long (*gb_kallsyms_lookup_fn)(const char *name);
typedef void (*gb_flush_tlb_all_fn)(void);

static struct mm_struct *gb_init_mm;
static gb_flush_tlb_all_fn gb_flush_tlb_all_sym;
static u64 *gb_kuser_pt_page;
static u64 *gb_kuser_pd_page;
static u64 *gb_kuser_pdpt_page;
static u64 gb_kuser_pml4_val;
static bool gb_kuser_l5_mapped;
static bool gb_kuser_mapped;
static struct timer_list gb_kuser_timer;

/*
 * How the KUSER_SHARED_DATA page got mapped. With CONFIG_RANDOMIZE_MEMORY the
 * kernel can place vmalloc/vmemmap/direct-map over PML4 slot 495, so the slot
 * is often already populated; we then map below it instead of skipping.
 */
enum gb_kuser_map_mode {
	GB_KUSER_MAP_NONE = 0,
	GB_KUSER_MAP_TOP,      /* we own the whole PML4 (or P4D) slot */
	GB_KUSER_MAP_VMALLOC,  /* VA reserved as a VM_IOREMAP vmalloc area */
	GB_KUSER_MAP_SUBTABLE, /* we own one empty PUD/PMD/PTE entry below a shared slot */
};

/* Reserved vmalloc span: the data page plus vmalloc's trailing guard page. */
#define GB_KUSER_VM_RESERVE       (2UL * PAGE_SIZE)

typedef struct vm_struct *(*gb_get_vm_area_caller_fn)(unsigned long size,
						       unsigned long flags,
						       unsigned long start,
						       unsigned long end,
						       const void *caller);
typedef int (*gb_ioremap_page_range_fn)(unsigned long addr, unsigned long end,
					phys_addr_t phys_addr, pgprot_t prot);

static enum gb_kuser_map_mode gb_kuser_mode;
static struct vm_struct *gb_kuser_vm_area;
static u64 *gb_kuser_owned_slot;
static u64 gb_kuser_owned_val;

static void gb_kuser_write_ksystem_time(u8 *base, size_t off, u64 val)
{
	u32 lo = (u32)(val & 0xFFFFFFFFULL);
	s32 hi = (s32)(val >> 32);

	/* Canonical Windows KSYSTEM_TIME lock-free update order: High2 -> Low -> High1 */
	WRITE_ONCE(*(s32 *)(base + off + 8), hi);
	smp_wmb();
	WRITE_ONCE(*(u32 *)(base + off + 0), lo);
	smp_wmb();
	WRITE_ONCE(*(s32 *)(base + off + 4), hi);
}

static void gb_kuser_update_times(void)
{
	u64 boot_ns;
	u64 real_ns;
	u64 intr_100ns;
	u64 sys_100ns;
	u64 ticks_ms, qpc, seq;
	u32 active;

	if (!gb_kuser_data_page)
		return;

	boot_ns = ktime_get_boottime_ns();
	real_ns = ktime_get_real_ns();
	intr_100ns = boot_ns / 100ULL;
	sys_100ns = (real_ns / 100ULL) + GB_NT_EPOCH_100NS;
	ticks_ms = boot_ns / 1000000ULL;
	qpc = ktime_get_ns() / 100ULL;
	active = min_t(u32, num_online_cpus(), 64);
	seq = READ_ONCE(*(u64 *)(gb_kuser_data_page + 0x340));
	WRITE_ONCE(*(u64 *)(gb_kuser_data_page + 0x340), seq + 1);
	smp_wmb();

	WRITE_ONCE(*(u32 *)(gb_kuser_data_page + 0x000), (u32)ticks_ms);
	gb_kuser_write_ksystem_time(gb_kuser_data_page, 0x008, intr_100ns);
	gb_kuser_write_ksystem_time(gb_kuser_data_page, 0x014, sys_100ns);
	gb_kuser_write_ksystem_time(gb_kuser_data_page, 0x320, ticks_ms);
	WRITE_ONCE(*(u64 *)(gb_kuser_data_page + 0x348), qpc);
	WRITE_ONCE(*(u64 *)(gb_kuser_data_page + 0x350), qpc);
	WRITE_ONCE(*(u16 *)(gb_kuser_data_page + 0x36a), (u16)active);
	WRITE_ONCE(*(u32 *)(gb_kuser_data_page + 0x3c0), active);
	smp_wmb();
	WRITE_ONCE(*(u64 *)(gb_kuser_data_page + 0x340), seq + 2);
}

static void gb_kuser_timer_cb(struct timer_list *t)
{
	gb_kuser_update_times();
	if (READ_ONCE(gb_kuser_mapped))
		mod_timer(t, jiffies + msecs_to_jiffies(1));
}

static void gb_kuser_flush_tlb_ipi(void *info)
{
	(void)info;
	if (gb_flush_tlb_all_sym)
		gb_flush_tlb_all_sym();
}

static void gb_kuser_populate_static(u8 *page)
{
	static const char sysroot[] = "C:\\Windows";
	u8 *pf = page + 0x274;
	size_t i;

	/* TickCount is already in milliseconds, so multiply by 1 in 8.24. */
	*(u32 *)(page + 0x004) = 1U << 24;
	*(u16 *)(page + 0x02C) = 0x8664U;     /* ImageNumberLow = AMD64 */
	*(u16 *)(page + 0x02E) = 0x8664U;     /* ImageNumberHigh = AMD64 */
	for (i = 0; i < sizeof(sysroot); i++)
		*(u16 *)(page + 0x030 + (i * 2)) = (u16)(u8)sysroot[i];

	*(u32 *)(page + 0x244) = 0x00200000U; /* LargePageMinimum = 2 MB */
	*(u32 *)(page + 0x260) = READ_ONCE(gb_nt_build_number) & 0xffff;
	*(u32 *)(page + 0x264) = 1U;          /* NtProductType = NtProductWinNt */
	*(u8  *)(page + 0x268) = 1U;          /* ProductTypeIsValid */
	*(u16 *)(page + 0x26a) = 9;          /* PROCESSOR_ARCHITECTURE_AMD64 */
	*(u32 *)(page + 0x26C) = 10U;         /* NtMajorVersion */
	*(u32 *)(page + 0x270) = 0U;          /* NtMinorVersion */
	/* PF_* are capability bits, not an instruction-set wish list. */
	pf[2] = boot_cpu_has(X86_FEATURE_CX8);
	pf[3] = boot_cpu_has(X86_FEATURE_MMX);
	pf[6] = boot_cpu_has(X86_FEATURE_XMM);
	pf[8] = boot_cpu_has(X86_FEATURE_TSC);
	pf[9] = boot_cpu_has(X86_FEATURE_PAE);
	pf[10] = boot_cpu_has(X86_FEATURE_XMM2);
	pf[12] = boot_cpu_has(X86_FEATURE_NX);
	pf[13] = boot_cpu_has(X86_FEATURE_XMM3);
	pf[14] = boot_cpu_has(X86_FEATURE_CX16);
	pf[17] = cpu_feature_enabled(X86_FEATURE_XSAVE);
	pf[22] = cpu_feature_enabled(X86_FEATURE_FSGSBASE);
	pf[23] = 1; /* fast-fail exceptions */
	pf[32] = boot_cpu_has(X86_FEATURE_RDTSCP);
	pf[33] = boot_cpu_has(X86_FEATURE_RDPID);
	pf[36] = boot_cpu_has(X86_FEATURE_SSSE3);
	pf[37] = boot_cpu_has(X86_FEATURE_XMM4_1);
	pf[38] = boot_cpu_has(X86_FEATURE_XMM4_2);
	pf[39] = pf[17] && cpu_feature_enabled(X86_FEATURE_AVX);
	pf[40] = pf[39] && cpu_feature_enabled(X86_FEATURE_AVX2);
	pf[41] = pf[39] && cpu_feature_enabled(X86_FEATURE_AVX512F);
	pf[42] = boot_cpu_has(X86_FEATURE_ERMS);

	*(u32 *)(page + 0x2C0) = 0U;          /* AlternativeArchitecture = StandardDesign */
	*(u32 *)(page + 0x2C4) = get_random_u32() | 1U; /* BootId */
	*(u32 *)(page + 0x2D0) = 0x00000110U; /* VER_SUITE_SINGLEUSERTS | VER_SUITE_TERMINAL */
	*(u8  *)(page + 0x2D4) = 0U;          /* KdDebuggerEnabled = 0 */
	*(u16 *)(page + 0x2D6) = 10;          /* CyclesPerYield */
	*(u32 *)(page + GB_KUSD_ACTIVE_CONSOLE_ID) = GB_PS_INTERACTIVE_SESSION;
	*(u32 *)(page + 0x2E8) = (u32)min_t(unsigned long, totalram_pages(), U32_MAX);
	/* DbgElevationEnabled (bit 1) | DbgMultiSessionSku (bit 8) matching Windows 11 Pro. */
	*(u32 *)(page + 0x2F0) = 0x00000102U;
	*(u64 *)(page + 0x300) = 10000000ULL; /* QpcFrequency, in 100 ns units */
	*(u64 *)(page + 0x310) = totalram_pages(); /* FullNumberOfPhysicalPages */
	*(u32 *)(page + 0x330) = get_random_u32() | 1U; /* Cookie */
	/* One QPC unit equals one 100 ns unit. Windows interpolates the
	 * baselines with a high multiply followed by the indicated shift. */
	*(u64 *)(page + 0x358) = BIT_ULL(63);
	*(u64 *)(page + 0x360) = BIT_ULL(63);
	page[0x368] = 1;
	page[0x369] = 1;
	page[0x3c4] = 1; /* ActiveGroupCount */
	*(u8  *)(page + 0x3C6) = 0U;          /* QpcBypassEnabled = 0 */
}

static DEFINE_MUTEX(gb_w32_sess_init_lock);
static unsigned long gb_w32_inited_sessions;
static unsigned long gb_w32_session_init_done_at[BITS_PER_LONG];
static struct gb_loaded_driver *gb_w32_main_drv;

static void gb_w32_mark_session_inited(u32 session_id, bool replace)
{
	WRITE_ONCE(gb_w32_session_init_done_at[session_id], jiffies);
	smp_wmb();
	WRITE_ONCE(gb_w32_inited_sessions,
		   replace ? BIT(session_id) : (gb_w32_inited_sessions | BIT(session_id)));
}

unsigned long gb_host_win32k_session_state(u32 session_id, unsigned int *age_ms)
{
	unsigned long mask = READ_ONCE(gb_w32_inited_sessions);

	if (age_ms) {
		*age_ms = 0;
		if (session_id < BITS_PER_LONG && (mask & BIT(session_id))) {
			smp_rmb();
			*age_ms = jiffies_to_msecs(jiffies -
				READ_ONCE(gb_w32_session_init_done_at[session_id]));
		}
	}
	return mask;
}

struct gb_session_start {
	struct gb_loaded_driver *drv;
	NTSTATUS st;
};

/* In the name of the session's first program: win32k takes the session from it. */
static void gb_start_session(void *arg)
{
	struct gb_session_start *start = arg;
	const KPROCESSOR_MODE mode = gb_ps_set_previous_mode(KernelMode);
	struct gb_driver_scope scope;

	gb_driver_scope_push(&scope, start->drv, true);
	start->st = (NTSTATUS)gb_win64_call2_catch(start->drv->drv_obj->DriverInit, (u64)(uintptr_t)start->drv->drv_obj,
						   (u64)(uintptr_t)&start->drv->reg_path);
	gb_driver_scope_leave(&scope);
	gb_ps_set_previous_mode(mode);
}

NTSTATUS gb_host_ensure_win32k_session(u32 session_id)
{
	NTSTATUS st = STATUS_SUCCESS;
	struct gb_loaded_driver *drv;
	struct gb_session_start start;

	if (session_id >= BITS_PER_LONG)
		return STATUS_INVALID_PARAMETER;
	if (READ_ONCE(gb_w32_inited_sessions) & BIT(session_id))
		return STATUS_SUCCESS;

	mutex_lock(&gb_w32_sess_init_lock);
	if (gb_w32_inited_sessions & BIT(session_id)) {
		mutex_unlock(&gb_w32_sess_init_lock);
		return STATUS_SUCCESS;
	}
	drv = READ_ONCE(gb_w32_main_drv);
	if (!drv || !drv->drv_obj || !drv->drv_obj->DriverInit) {
		mutex_unlock(&gb_w32_sess_init_lock);
		return STATUS_UNSUCCESSFUL;
	}
	if (unlikely(gb_trace_session)) {
		pr_info("glassbone[session]: '%s' Session %u init start pid=%d inited=%#lx\n",
			drv->name, session_id, task_tgid_vnr(current),
			READ_ONCE(gb_w32_inited_sessions));
		/* Win32k work of other sessions that overlaps this session's init */
		gb_w32_trace_active_frames("session-init-start", session_id);
	}
	start.drv = drv;
	gb_on_worker(gb_start_session, &start);
	st = start.st;
	pr_info("glassbone: '%s' Session %u init returned 0x%08x\n",
		drv->name, session_id, (u32)st);
	if (unlikely(gb_trace_session))
		gb_w32_trace_active_frames("session-init-end", session_id);
	if (NT_SUCCESS(st))
		gb_w32_mark_session_inited(session_id, false);
	mutex_unlock(&gb_w32_sess_init_lock);
	return st;
}

void gb_kuser_set_time_zone(s64 bias, u32 id)
{
	if (!gb_kuser_data_page)
		return;
	gb_kuser_write_ksystem_time(gb_kuser_data_page, GB_KUSD_TIME_ZONE_BIAS, (u64)bias);
	WRITE_ONCE(*(u32 *)(gb_kuser_data_page + GB_KUSD_TIME_ZONE_ID), id);
}

void gb_kuser_set_active_console_id(u32 session_id)
{
	if (gb_kuser_data_page)
		WRITE_ONCE(*(u32 *)(gb_kuser_data_page + GB_KUSD_ACTIVE_CONSOLE_ID), session_id);
}

static void gb_kuser_sync_all_mm(u64 expected_old, u64 new_val)
{
	struct task_struct *p;

	rcu_read_lock();
	for_each_process(p) {
		task_lock(p);
		if (p->mm && p->mm->pgd) {
			u64 *pgd = (u64 *)p->mm->pgd;

			if (READ_ONCE(pgd[GB_KUSER_PML4_IDX]) == expected_old)
				WRITE_ONCE(pgd[GB_KUSER_PML4_IDX], new_val);
		}
		task_unlock(p);
	}
	rcu_read_unlock();
}


static void gb_kuser_free_pages(void)
{
	free_page((unsigned long)gb_kuser_data_page);
	free_page((unsigned long)gb_kuser_pt_page);
	free_page((unsigned long)gb_kuser_pd_page);
	free_page((unsigned long)gb_kuser_pdpt_page);
	gb_kuser_data_page = NULL;
	gb_kuser_pt_page = NULL;
	gb_kuser_pd_page = NULL;
	gb_kuser_pdpt_page = NULL;
}

/* The VA lies inside the (randomized) vmalloc range: reserve it there and map it. */
static int gb_kuser_map_vmalloc(gb_kallsyms_lookup_fn lookup_sym)
{
	gb_get_vm_area_caller_fn get_area;
	gb_ioremap_page_range_fn map_range;
	struct vm_struct *area;
	int rc;

	get_area = (gb_get_vm_area_caller_fn)lookup_sym("__get_vm_area_caller");
	map_range = (gb_ioremap_page_range_fn)lookup_sym("ioremap_page_range");
	if (!get_area || !map_range)
		return -ENOSYS;

	area = get_area(PAGE_SIZE, VM_IOREMAP, (unsigned long)GB_KUSER_SHARED_VA,
			(unsigned long)GB_KUSER_SHARED_VA + GB_KUSER_VM_RESERVE,
			__builtin_return_address(0));
	if (!area)
		return -EBUSY;
	if ((u64)(uintptr_t)area->addr != GB_KUSER_SHARED_VA) {
		free_vm_area(area);
		return -EBUSY;
	}
	rc = map_range((unsigned long)GB_KUSER_SHARED_VA,
		       (unsigned long)GB_KUSER_SHARED_VA + PAGE_SIZE,
		       __pa(gb_kuser_data_page), PAGE_KERNEL_RO);
	if (rc) {
		free_vm_area(area);
		return rc;
	}
	gb_kuser_vm_area = area;
	return 0;
}

/*
 * The PML4 slot is shared kernel page-table state (direct map / vmemmap):
 * install our table chain at the first empty level. KUSER_SHARED_DATA is
 * 512 GB aligned, so the index is 0 at every level below the PML4.
 */
static int gb_kuser_map_subtable(u64 top_entry, u64 pud_entry, u64 pmd_entry,
				 u64 pte_entry)
{
	const u64 level_entries[] = { pud_entry, pmd_entry, pte_entry };
	u64 entry = top_entry;
	size_t level;

	for (level = 0; level < ARRAY_SIZE(level_entries); level++) {
		u64 *slot;
		u64 cur;

		if (!(entry & _PAGE_PRESENT) || (entry & _PAGE_PSE))
			return -EBUSY;
		slot = (u64 *)phys_to_virt(entry & PTE_PFN_MASK);
		cur = READ_ONCE(*slot);
		if (cur == 0) {
			WRITE_ONCE(*slot, level_entries[level]);
			gb_kuser_owned_slot = slot;
			gb_kuser_owned_val = level_entries[level];
			return 0;
		}
		entry = cur;
	}
	return -EBUSY;
}

static const char *gb_kuser_mode_name(enum gb_kuser_map_mode mode)
{
	switch (mode) {
	case GB_KUSER_MAP_TOP:
		return "own PML4 slot";
	case GB_KUSER_MAP_VMALLOC:
		return "vmalloc reservation";
	case GB_KUSER_MAP_SUBTABLE:
		return "shared PML4 slot";
	default:
		return "none";
	}
}

static int gb_kuser_install_driver_alias(void)
{
	gb_kallsyms_lookup_fn lookup_sym;
	u64 *init_pgd;
	u64 *top_slot;
	u64 top_entry;
	u64 pte_entry, pmd_entry, pud_entry, pml4_entry;
	u32 verify_major = 0;
	u32 verify_build = 0;

	lookup_sym = (gb_kallsyms_lookup_fn)gb_lookup_symbol("kallsyms_lookup_name");
	gb_flush_tlb_all_sym = (gb_flush_tlb_all_fn)gb_lookup_symbol("__flush_tlb_all");
	if (!lookup_sym || !gb_flush_tlb_all_sym) {
		pr_warn("glassbone: KUSER_SHARED_DATA skipped (kallsyms/flush_tlb unavailable)\n");
		return 0;
	}

	gb_init_mm = (struct mm_struct *)lookup_sym("init_mm");
	if (!gb_init_mm || !gb_init_mm->pgd) {
		pr_warn("glassbone: KUSER_SHARED_DATA skipped (init_mm unavailable)\n");
		return 0;
	}

	init_pgd = (u64 *)gb_init_mm->pgd;
	gb_kuser_l5_mapped = pgtable_l5_enabled();

	if (gb_kuser_l5_mapped) {
		u64 pml5e = READ_ONCE(init_pgd[GB_KUSER_PML5_IDX]);

		if (!(pml5e & _PAGE_PRESENT)) {
			pr_warn("glassbone: KUSER_SHARED_DATA skipped (L5 pml5[%llu] absent)\n",
				GB_KUSER_PML5_IDX);
			return 0;
		}
		top_slot = (u64 *)phys_to_virt(pml5e & PTE_PFN_MASK) + GB_KUSER_PML4_IDX;
	} else {
		top_slot = init_pgd + GB_KUSER_PML4_IDX;
	}

	gb_kuser_data_page = (u8 *)get_zeroed_page(GFP_KERNEL);
	gb_kuser_pt_page   = (u64 *)get_zeroed_page(GFP_KERNEL);
	gb_kuser_pd_page   = (u64 *)get_zeroed_page(GFP_KERNEL);
	gb_kuser_pdpt_page = (u64 *)get_zeroed_page(GFP_KERNEL);
	if (!gb_kuser_data_page || !gb_kuser_pt_page ||
	    !gb_kuser_pd_page || !gb_kuser_pdpt_page) {
		gb_kuser_free_pages();
		return -ENOMEM;
	}

	gb_kuser_populate_static(gb_kuser_data_page);
	gb_kuser_update_times();

	/* Read-only, supervisor-only, non-executable, global leaf PTE */
	pte_entry = pte_val(pfn_pte(PFN_DOWN(__pa(gb_kuser_data_page)),
				    __pgprot(_PAGE_PRESENT | _PAGE_ACCESSED |
					     _PAGE_GLOBAL | _PAGE_NX)));
	pmd_entry = pte_val(pfn_pte(PFN_DOWN(__pa(gb_kuser_pt_page)),
				    __pgprot(_PAGE_PRESENT | _PAGE_RW |
					     _PAGE_ACCESSED | _PAGE_DIRTY)));
	pud_entry = pte_val(pfn_pte(PFN_DOWN(__pa(gb_kuser_pd_page)),
				    __pgprot(_PAGE_PRESENT | _PAGE_RW |
					     _PAGE_ACCESSED | _PAGE_DIRTY)));
	pml4_entry = pte_val(pfn_pte(PFN_DOWN(__pa(gb_kuser_pdpt_page)),
				     __pgprot(_PAGE_PRESENT | _PAGE_RW |
					      _PAGE_ACCESSED | _PAGE_DIRTY)));

	gb_kuser_pt_page[0] = pte_entry;
	gb_kuser_pd_page[0] = pmd_entry;
	gb_kuser_pdpt_page[0] = pud_entry;
	smp_wmb();

	top_entry = READ_ONCE(*top_slot);
	if (top_entry == 0) {
		gb_kuser_pml4_val = pml4_entry;
		WRITE_ONCE(*top_slot, pml4_entry);
		if (!gb_kuser_l5_mapped)
			gb_kuser_sync_all_mm(0, pml4_entry);
		gb_kuser_mode = GB_KUSER_MAP_TOP;
	} else {
		bool in_vmalloc = is_vmalloc_addr((const void *)(uintptr_t)GB_KUSER_SHARED_VA);
		int rc = in_vmalloc ? gb_kuser_map_vmalloc(lookup_sym)
				    : gb_kuser_map_subtable(top_entry, pud_entry,
							    pmd_entry, pte_entry);

		if (rc) {
			pr_warn("glassbone: KUSER_SHARED_DATA skipped (PML4 slot %llu busy, %s, rc=%d)\n",
				GB_KUSER_PML4_IDX,
				in_vmalloc ? "vmalloc range" : "direct map/vmemmap", rc);
			gb_kuser_free_pages();
			return 0;
		}
		gb_kuser_mode = in_vmalloc ? GB_KUSER_MAP_VMALLOC : GB_KUSER_MAP_SUBTABLE;
	}

	on_each_cpu(gb_kuser_flush_tlb_ipi, NULL, 1);
	if (copy_from_kernel_nofault(&verify_major,
				     (const void *)(uintptr_t)(GB_KUSER_SHARED_VA + 0x26C),
				     sizeof(verify_major)) == 0 &&
	    copy_from_kernel_nofault(&verify_build,
				     (const void *)(uintptr_t)(GB_KUSER_SHARED_VA + 0x260),
				     sizeof(verify_build)) == 0) {
		pr_info("glassbone: mapped Ring-0 KUSER_SHARED_DATA at 0x%llx (%s, %s, NtMajor=%u Build=%u)\n",
			GB_KUSER_SHARED_VA,
			gb_kuser_l5_mapped ? "5-level" : "4-level",
			gb_kuser_mode_name(gb_kuser_mode),
			verify_major, verify_build);
	} else {
		pr_warn("glassbone: KUSER_SHARED_DATA verify read failed at 0x%llx\n",
			GB_KUSER_SHARED_VA);
	}
	return 0;
}

static int gb_kuser_shared_init(void)
{
	int rc = gb_kuser_install_driver_alias();

	if (rc)
		return rc;
	/* Some hosts cannot reserve the fixed high driver address. User-mode
	 * startup still has a kernel clock backed by its own zeroed page. */
	if (!gb_kuser_data_page) {
		gb_kuser_data_page = (u8 *)get_zeroed_page(GFP_KERNEL);
		if (!gb_kuser_data_page)
			return -ENOMEM;
		gb_kuser_populate_static(gb_kuser_data_page);
		gb_kuser_update_times();
	}
	WRITE_ONCE(gb_kuser_mapped, true);
	timer_setup(&gb_kuser_timer, gb_kuser_timer_cb, 0);
	mod_timer(&gb_kuser_timer, jiffies + msecs_to_jiffies(1));
	return 0;
}

static void gb_kuser_shared_exit(void)
{
	if (!gb_kuser_mapped)
		return;

	WRITE_ONCE(gb_kuser_mapped, false);
	timer_delete_sync(&gb_kuser_timer);
	if (gb_kuser_mode == GB_KUSER_MAP_NONE) {
		gb_kuser_free_pages();
		return;
	}

	if (gb_kuser_mode == GB_KUSER_MAP_VMALLOC) {
		/* remove_vm_area() unmaps the page and flushes the range */
		free_vm_area(gb_kuser_vm_area);
		gb_kuser_vm_area = NULL;
	} else if (gb_kuser_mode == GB_KUSER_MAP_SUBTABLE) {
		if (READ_ONCE(*gb_kuser_owned_slot) == gb_kuser_owned_val)
			WRITE_ONCE(*gb_kuser_owned_slot, 0);
		gb_kuser_owned_slot = NULL;
		gb_kuser_owned_val = 0;
	} else if (gb_init_mm && gb_init_mm->pgd) {
		u64 *init_pgd = (u64 *)gb_init_mm->pgd;

		if (gb_kuser_l5_mapped) {
			u64 pml5e = READ_ONCE(init_pgd[GB_KUSER_PML5_IDX]);

			if (pml5e & _PAGE_PRESENT) {
				u64 *p4d_tbl = (u64 *)phys_to_virt(pml5e & PTE_PFN_MASK);

				if (READ_ONCE(p4d_tbl[GB_KUSER_PML4_IDX]) == gb_kuser_pml4_val)
					WRITE_ONCE(p4d_tbl[GB_KUSER_PML4_IDX], 0);
			}
		} else {
			if (READ_ONCE(init_pgd[GB_KUSER_PML4_IDX]) == gb_kuser_pml4_val)
				WRITE_ONCE(init_pgd[GB_KUSER_PML4_IDX], 0);
			synchronize_rcu();
			gb_kuser_sync_all_mm(gb_kuser_pml4_val, 0);
		}
	}

	on_each_cpu(gb_kuser_flush_tlb_ipi, NULL, 1);

	gb_kuser_free_pages();
	gb_kuser_pml4_val = 0;
	gb_kuser_mode = GB_KUSER_MAP_NONE;
}

static void *gb_build_synth_pe64(u32 image_size)
{
	u8 *img = vzalloc(PAGE_ALIGN(image_size));
	u32 nt = 0x80;
	u32 fh = nt + 4;
	u32 opt = fh + 20;
	u32 sec = opt + 240;

	if (!img)
		return NULL;
	/* IMAGE_DOS_HEADER */
	*(u16 *)(img + 0) = 0x5A4D; /* MZ */
	*(u32 *)(img + 0x3C) = nt;
	/* IMAGE_NT_HEADERS64 */
	*(u32 *)(img + nt) = 0x00004550U; /* PE\0\0 */
	*(u16 *)(img + fh + 0) = 0x8664;  /* AMD64 */
	*(u16 *)(img + fh + 2) = 2;       /* NumberOfSections */
	*(u16 *)(img + fh + 16) = 240;    /* SizeOfOptionalHeader */
	*(u16 *)(img + fh + 18) = 0x2022; /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
	/* OptionalHeader64 */
	*(u16 *)(img + opt + 0) = 0x020B;             /* PE32+ */
	*(u32 *)(img + opt + 16) = 0x1000;            /* AddressOfEntryPoint */
	*(u64 *)(img + opt + 24) = (u64)(uintptr_t)img; /* ImageBase */
	*(u32 *)(img + opt + 32) = 0x1000;            /* SectionAlignment */
	*(u32 *)(img + opt + 36) = 0x200;             /* FileAlignment */
	*(u16 *)(img + opt + 40) = 10;                /* MajorOperatingSystemVersion */
	*(u16 *)(img + opt + 48) = 10;                /* MajorSubsystemVersion */
	*(u32 *)(img + opt + 56) = image_size;        /* SizeOfImage */
	*(u32 *)(img + opt + 60) = 0x400;             /* SizeOfHeaders */
	*(u16 *)(img + opt + 68) = 1;                 /* IMAGE_SUBSYSTEM_NATIVE */
	*(u32 *)(img + opt + 108) = 16;               /* NumberOfRvaAndSizes */
	/* Section 0: .text */
	memcpy(img + sec, ".text", 5);
	*(u32 *)(img + sec + 8) = 0x7000;             /* VirtualSize */
	*(u32 *)(img + sec + 12) = 0x1000;            /* VirtualAddress */
	*(u32 *)(img + sec + 16) = 0x7000;            /* SizeOfRawData */
	*(u32 *)(img + sec + 20) = 0x1000;            /* PointerToRawData */
	*(u32 *)(img + sec + 36) = 0x60000020U;       /* CODE|R|X */
	/* Section 1: PAGE */
	sec += 40;
	memcpy(img + sec, "PAGE", 4);
	*(u32 *)(img + sec + 8) = image_size - 0x8000;
	*(u32 *)(img + sec + 12) = 0x8000;
	*(u32 *)(img + sec + 16) = image_size - 0x8000;
	*(u32 *)(img + sec + 20) = 0x8000;
	*(u32 *)(img + sec + 36) = 0x60000020U;
	return img;
}

/* The same Linux task can enter another image before the first dispatch
 * returns. Key by task, not CPU or ETHREAD (which W32 workers can borrow).
 * New frames go at the head. Never retain a pointer past the owning stack.
 */
static DEFINE_HASHTABLE(gb_driver_scopes, 6);
static DEFINE_SPINLOCK(gb_scope_lock);
static atomic_t gb_boot_calls = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(gb_callback_idle);

struct gb_driver_activity {
	struct gb_loaded_driver *caller, *code;
	struct hlist_node caller_pin, code_pin;
	refcount_t refs;
};

static unsigned int gb_scope_level(void)
{
	return in_hardirq() ? 2 : in_serving_softirq() ? 1 : 0;
}

struct gb_driver_scope *gb_driver_scope_mark(void)
{
	struct gb_driver_scope *scope, *top = NULL;
	unsigned long flags;
	unsigned int level = gb_scope_level();

	spin_lock_irqsave(&gb_scope_lock, flags);
	hash_for_each_possible(gb_driver_scopes, scope, link, (unsigned long)current) {
		if (scope->task == current && scope->level == level) {
			top = scope;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_scope_lock, flags);
	return top;
}

struct gb_loaded_driver *gb_current_driver(void)
{
	struct gb_driver_scope *top = gb_driver_scope_mark();

	if (top)
		return top->owner;
	return gb_scope_level() ? NULL : gb_nt_thread_driver();
}

static void gb_driver_scope_publish(struct gb_driver_scope *scope)
{
	struct gb_driver_scope *outer;
	unsigned long flags;

	scope->task = current;
	scope->level = gb_scope_level();
	if (scope->boot)
		atomic_inc(&gb_boot_calls);
	spin_lock_irqsave(&gb_scope_lock, flags);
	hash_for_each_possible(gb_driver_scopes, outer, link, (unsigned long)current) {
		if (outer->task == current && outer->level == scope->level) {
			scope->dpc = outer->dpc;
			break;
		}
	}
	hash_add(gb_driver_scopes, &scope->link, (unsigned long)current);
	spin_unlock_irqrestore(&gb_scope_lock, flags);
}

static void gb_driver_scope_push(struct gb_driver_scope *scope,
				 struct gb_loaded_driver *owner, bool boot)
{
	*scope = (struct gb_driver_scope){ .owner = owner, .boot = boot };
	gb_driver_scope_publish(scope);
}

static struct gb_loaded_driver *gb_code_owner_locked(PVOID routine)
{
	struct gb_loaded_driver *drv;

	if (routine)
		list_for_each_entry(drv, &gb_drivers, list)
			if ((unsigned long)routine - (unsigned long)drv->image_base < drv->image_size)
				return drv;
	return NULL;
}

static bool gb_scope_pin_locked(struct gb_driver_scope *scope)
{
	if (scope->owner) {
		if (scope->owner->unloading)
			return false;
		atomic_inc(&scope->owner->active_callbacks);
		hlist_add_head(&scope->dispatch, &scope->owner->device_requests);
	}
	return true;
}

/* The registry serializes the device lookup, dispatch selection and pin
 * against IoDeleteDevice and explicit unload. Some internal bus objects
 * are not registered devices. Resolve their callable image independently.
 */
PDRIVER_DISPATCH gb_driver_dispatch_enter(struct gb_driver_scope *scope,
					  PDEVICE_OBJECT device, u8 major)
{
	struct gb_nt_device *dev;
	PDRIVER_OBJECT driver;
	PDRIVER_DISPATCH fn = NULL;
	unsigned long flags;

	if (major > IRP_MJ_MAXIMUM_FUNCTION)
		return NULL;
	*scope = (struct gb_driver_scope){ 0 };
	spin_lock_irqsave(&gb_registry_lock, flags);
	dev = gb_find_nt_device_locked(device);
	driver = READ_ONCE(device->DriverObject);
	if (driver)
		fn = READ_ONCE(driver->MajorFunction[major]);
	if (fn) {
		scope->owner = dev ? dev->owner : gb_code_owner_locked(fn);
		if (!gb_scope_pin_locked(scope))
			fn = NULL;
		if (fn && dev) {
			gb_ob_reference(device);
			scope->device = device;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (fn)
		gb_driver_scope_publish(scope);
	return fn;
}

/* A timer's owner remains valid through cancel_work_sync. A PnP owner
 * is selected and pinned before the caller drops the host mutex.
 */
bool gb_driver_owner_enter(struct gb_driver_scope *scope, struct gb_loaded_driver *owner)
{
	unsigned long flags;
	bool live;

	*scope = (struct gb_driver_scope){ .owner = owner };
	spin_lock_irqsave(&gb_registry_lock, flags);
	live = gb_scope_pin_locked(scope);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (live)
		gb_driver_scope_publish(scope);
	return live;
}

bool gb_driver_callback_enter(struct gb_driver_scope *scope, PVOID routine)
{
	struct gb_loaded_driver *caller = gb_current_driver();
	unsigned long flags;

	*scope = (struct gb_driver_scope){ 0 };
	spin_lock_irqsave(&gb_registry_lock, flags);
	scope->owner = gb_code_owner_locked(routine);
	/* DriverEntry can invoke a routine before its image is published. */
	if (!scope->owner && caller &&
	    (unsigned long)routine - (unsigned long)caller->image_base < caller->image_size)
		scope->owner = caller;
	if (!gb_scope_pin_locked(scope)) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		return false;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	gb_driver_scope_publish(scope);
	return true;
}

/* An asynchronous callback can live in a second image while its context,
 * IOSB and completion buffers remain owned by the submitting image.
 */
struct gb_driver_activity *gb_driver_activity_get(PVOID source, PVOID routine)
{
	struct gb_loaded_driver *caller = gb_current_driver();
	struct gb_driver_activity *a;
	unsigned long flags;

	a = kzalloc(sizeof(*a), GFP_ATOMIC);
	if (!a)
		return NULL;
	refcount_set(&a->refs, 1);
	spin_lock_irqsave(&gb_registry_lock, flags);
	a->caller = gb_code_owner_locked(source) ?: caller;
	a->code = gb_code_owner_locked(routine) ?: a->caller;
	if ((a->caller && a->caller->unloading) || (a->code && a->code->unloading)) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		kfree(a);
		return NULL;
	}
	if (a->caller)
		hlist_add_head(&a->caller_pin, &a->caller->device_requests);
	if (a->code && a->code != a->caller)
		hlist_add_head(&a->code_pin, &a->code->device_requests);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return a;
}

void gb_driver_activity_reference(struct gb_driver_activity *a)
{
	refcount_inc(&a->refs);
}

void gb_driver_activity_put(struct gb_driver_activity *a)
{
	unsigned long flags;

	if (!a || !refcount_dec_and_test(&a->refs))
		return;
	spin_lock_irqsave(&gb_registry_lock, flags);
	hlist_del_init(&a->caller_pin);
	hlist_del_init(&a->code_pin);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	kfree(a);
}

bool gb_driver_activity_enter(struct gb_driver_scope *scope, struct gb_driver_activity *a)
{
	unsigned long flags;

	if (!a)
		return false;
	spin_lock_irqsave(&gb_registry_lock, flags);
	/* Forced rollback can revoke a still-queued activity. Check linkage
	 * before dereferencing either saved owner, including after address reuse.
	 */
	if ((a->caller && (hlist_unhashed(&a->caller_pin) || a->caller->unloading)) ||
	    (a->code && a->code != a->caller &&
	     (hlist_unhashed(&a->code_pin) || a->code->unloading))) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		gb_driver_activity_put(a);
		return false;
	}
	if (a->caller)
		atomic_inc(&a->caller->active_callbacks);
	if (a->code && a->code != a->caller)
		atomic_inc(&a->code->active_callbacks);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	*scope = (struct gb_driver_scope){ .owner = a->code, .activity = a };
	gb_driver_scope_publish(scope);
	return true;
}

void gb_driver_scope_leave(struct gb_driver_scope *scope)
{
	struct gb_driver_activity *a = scope->activity;
	unsigned long flags;

	spin_lock_irqsave(&gb_scope_lock, flags);
	hash_del(&scope->link);
	spin_unlock_irqrestore(&gb_scope_lock, flags);
	if (scope->boot)
		atomic_dec(&gb_boot_calls);
	if (scope->device)
		gb_ob_dereference(scope->device);
	if (a) {
		if (a->caller && atomic_dec_and_test(&a->caller->active_callbacks))
			wake_up_all(&gb_callback_idle);
		if (a->code && a->code != a->caller && atomic_dec_and_test(&a->code->active_callbacks))
			wake_up_all(&gb_callback_idle);
		gb_driver_activity_put(a);
	}
	if (!hlist_unhashed(&scope->dispatch)) {
		if (atomic_dec_and_test(&scope->owner->active_callbacks))
			wake_up_all(&gb_callback_idle);
		gb_host_release_request(&scope->dispatch);
	}
}

void gb_driver_scope_unwind(struct gb_driver_scope *mark)
{
	struct gb_driver_scope *scope;

	while ((scope = gb_driver_scope_mark()) && scope != mark)
		gb_driver_scope_leave(scope);
}

/* Only an image running in the NT driver host may register callback
 * addresses, and both targets must belong to that image. The registration
 * goes away with the image. Linux owns hardware interrupts and supplies
 * boot entropy through get_random_bytes(). No raw IRQ samples are exported.
 */
NTSTATUS gb_host_register_entropy_timing(const struct gb_entropy_timing *timing)
{
	struct gb_loaded_driver *owner = gb_current_driver();
	struct gb_loaded_driver *drv;
	unsigned long flags;
	NTSTATUS st = STATUS_ACCESS_DENIED;

	if (!owner)
		return st;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		unsigned long base = (unsigned long)drv->image_base;

		if (drv != owner)
			continue;
		if (!timing->routine && !timing->initialize && !timing->context) {
			memset(&drv->timing, 0, sizeof(drv->timing));
			st = STATUS_SUCCESS;
		} else if (drv->unloading ||
				   (unsigned long)timing->routine - base >= drv->image_size ||
				   (timing->initialize &&
					(unsigned long)timing->initialize - base >= drv->image_size)) {
			st = STATUS_INVALID_PARAMETER;
		} else if (drv->timing.routine && memcmp(&drv->timing, timing, sizeof(*timing))) {
			st = STATUS_OBJECT_NAME_COLLISION;
		} else {
			drv->timing = *timing;
			st = STATUS_SUCCESS;
		}
		break;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return st;
}

bool gb_host_find_loaded_image(const char *name, PVOID *out_base, u32 *out_size, PVOID *out_entry)
{
	struct gb_loaded_driver *drv;
	const char *leaf = name;
	const char *p;
	unsigned long flags;
	bool found = false;

	if (!name || !name[0])
		return false;
	for (p = name; *p; p++) {
		if (*p == '\\' || *p == '/')
			leaf = p + 1;
	}
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		if (!strcasecmp(drv->name, leaf)) {
			if (out_base)
				*out_base = drv->image_base;
			if (out_size)
				*out_size = drv->image_size;
			if (out_entry)
				*out_entry = drv->entry_rva ?
					     ((u8 *)drv->image_base + drv->entry_rva) : NULL;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return found;
}

/* The driver whose image holds the address. Under gb_registry_lock. */
static struct gb_loaded_driver *gb_driver_at_locked(uintptr_t addr)
{
	struct list_head *const lists[] = { &gb_drivers, &gb_starting_drivers };
	struct gb_loaded_driver *drv;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(lists); i++)
		list_for_each_entry(drv, lists[i], list)
			if (addr - (uintptr_t)drv->image_base < drv->image_size)
				return drv;
	return NULL;
}

/* Who a registration belongs to: the driver whose routine it names. A driver calls into others all the time, so the one that runs
 * is often only the outermost of several.
 */
struct gb_loaded_driver *gb_driver_of_routine(const void *routine)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;

	spin_lock_irqsave(&gb_registry_lock, flags);
	drv = routine ? gb_driver_at_locked((uintptr_t)routine) : NULL;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return drv ?: gb_current_driver();
}

PVOID gb_host_find_image_base_for_ptr(PVOID ptr)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;
	PVOID base;

	if (!ptr)
		return NULL;
	spin_lock_irqsave(&gb_registry_lock, flags);
	drv = gb_driver_at_locked((uintptr_t)ptr);
	base = drv ? drv->image_base : NULL;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return base;
}

bool gb_host_describe_ptr(PVOID ptr, char *name_out, size_t cap, unsigned long *rva_out)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;

	if (!ptr)
		return false;
	spin_lock_irqsave(&gb_registry_lock, flags);
	drv = gb_driver_at_locked((uintptr_t)ptr);
	if (drv && name_out && cap)
		strscpy(name_out, drv->name, cap);
	if (drv && rva_out)
		*rva_out = (unsigned long)((uintptr_t)ptr - (uintptr_t)drv->image_base);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return drv != NULL;
}

void gb_host_print_win_stack(const char *why, uintptr_t sp, unsigned int limit)
{
	uintptr_t low, high;
	unsigned int found = 0;

	gb_driver_stack_limits(sp, &low, &high);
	sp = ALIGN(max(sp, low), sizeof(long));
	for (; sp < high && found < limit; sp += sizeof(long)) {
		unsigned long val, rva = 0;
		char img[64];

		if (copy_from_kernel_nofault(&val, (const void *)sp, sizeof(val)))
			break;
		if (val > PAGE_OFFSET && gb_host_describe_ptr((PVOID)val, img, sizeof(img), &rva)) {
			pr_err("glassbone: %s win_stack[%u]: %s+0x%lx sp=%#lx\n",
			       why, found, img, rva, (unsigned long)sp);
			found++;
		}
	}
}

/* On Windows a driver starts and ends on a thread of the system. */
struct gb_system_run {
	struct gb_loaded_driver *drv;
	bool boot;
	void *fn;
	u64 a1, a2;
	NTSTATUS st;
};

static void gb_system_run_fn(void *arg)
{
	struct gb_system_run *r = arg;
	struct gb_driver_scope scope;

	gb_driver_scope_push(&scope, r->drv, r->boot);
	r->st = (NTSTATUS)gb_win64_call2(r->fn, r->a1, r->a2);
	gb_driver_scope_leave(&scope);
}

static NTSTATUS gb_run_in_system(struct gb_loaded_driver *drv, bool boot, void *fn, u64 a1, u64 a2)
{
	struct gb_system_run r = { .drv = drv, .boot = boot, .fn = fn, .a1 = a1, .a2 = a2 };

	gb_on_system_worker(gb_system_run_fn, &r);
	return r.st;
}

/* Serialize entry with unload and other callers, including reentrant ZwLoadDriver.
 * An import may have been mapped or have run DllInitialize before DriverEntry.
 * Preserve any failure so a retry cannot silently reuse a half-initialized image. */
static NTSTATUS gb_begin_entry_locked(struct gb_loaded_driver *drv, bool driver_entry)
{
	if (drv->unloading || drv->init_running)
		return (NTSTATUS)0xc0000184L; /* STATUS_INVALID_DEVICE_STATE */
	if (drv->init_flags & GB_DRIVER_INIT_FAILED)
		return drv->init_status;
	if ((drv->init_flags & GB_DRIVER_ENTRY_SUCCEEDED) ||
		(!driver_entry && (drv->init_flags & GB_DRIVER_DLL_INITIALIZED)))
		return (NTSTATUS)0xc000010eL; /* STATUS_IMAGE_ALREADY_LOADED */
	drv->init_running = true;
	drv->initialized = true;
	return STATUS_SUCCESS;
}

static void gb_finish_entry(struct gb_loaded_driver *drv, bool driver_entry, NTSTATUS st)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_registry_lock, flags);
	drv->init_status = st;
	drv->init_flags |= !NT_SUCCESS(st) ? GB_DRIVER_INIT_FAILED :
		(driver_entry ? GB_DRIVER_ENTRY_SUCCEEDED : GB_DRIVER_DLL_INITIALIZED);
	drv->init_running = false;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
}

NTSTATUS gb_host_init_driver_by_name(const char *svc_name, PUNICODE_STRING reg_path)
{
	struct gb_loaded_driver *drv = NULL, *iter;
	char with_sys[GLASSBONE_MAX_NAME];
	char with_dll[GLASSBONE_MAX_NAME];
	unsigned long flags;
	NTSTATUS st;

	if (!svc_name || !svc_name[0])
		return STATUS_INVALID_PARAMETER;

	snprintf(with_sys, sizeof(with_sys), "%s.sys", svc_name);
	snprintf(with_dll, sizeof(with_dll), "%s.dll", svc_name);
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(iter, &gb_drivers, list) {
		if (!strcasecmp(iter->name, svc_name) ||
		    !strcasecmp(iter->name, with_sys) ||
		    !strcasecmp(iter->name, with_dll)) {
			drv = iter;
			break;
		}
	}
	if (!drv) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (gb_host_is_builtin_driver(svc_name))
			return (NTSTATUS)0xc000010eL; /* STATUS_IMAGE_ALREADY_LOADED */
		pr_info("glassbone: ZwLoadDriver('%s'): not loaded\n", svc_name);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	st = gb_begin_entry_locked(drv, true);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (!NT_SUCCESS(st))
		return st;
	if (!drv->drv_obj || !drv->drv_obj->DriverInit || !drv->entry_rva) {
		st = (NTSTATUS)0xc000007bL; /* STATUS_INVALID_IMAGE_FORMAT */
		gb_finish_entry(drv, true, st);
		return st;
	}

	pr_info("glassbone: ZwLoadDriver initializing '%s' (DriverEntry)\n", drv->name);
	st = gb_run_in_system(drv, true, drv->drv_obj->DriverInit, (u64)(uintptr_t)drv->drv_obj,
			      (u64)(uintptr_t)(reg_path ? reg_path : &drv->reg_path));
	pr_info("glassbone: ZwLoadDriver '%s' returned 0x%08x\n", drv->name, (u32)st);
	gb_finish_entry(drv, true, st);
	return st;
}

/*
 * Allocate kernel memory for a PE64 driver image with strict W^X page
 * protections:
 *   1. Allocate RW+NX via vzalloc(), map sections, relocate, and resolve IAT.
 *   2. Transition executable sections to RO+X (never RWX) and read-only
 *      sections to RO+NX via set_memory_ro / set_memory_x.
 *   3. On unload, restore NX+RW before vfree().
 */
typedef int (*gb_set_memory_fn)(unsigned long addr, int numpages);
static gb_set_memory_fn gb_set_mem_x;
static gb_set_memory_fn gb_set_mem_nx;
static gb_set_memory_fn gb_set_mem_ro;
static gb_set_memory_fn gb_set_mem_rw;

void *gb_lookup_symbol(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr = NULL;

	if (register_kprobe(&kp) == 0) {
		addr = kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

static int gb_exec_mem_init(void)
{
	gb_set_mem_x  = (gb_set_memory_fn)gb_lookup_symbol("set_memory_x");
	gb_set_mem_nx = (gb_set_memory_fn)gb_lookup_symbol("set_memory_nx");
	gb_set_mem_ro = (gb_set_memory_fn)gb_lookup_symbol("set_memory_ro");
	gb_set_mem_rw = (gb_set_memory_fn)gb_lookup_symbol("set_memory_rw");
	if (!gb_set_mem_x || !gb_set_mem_nx || !gb_set_mem_ro || !gb_set_mem_rw) {
		pr_err("glassbone: failed to resolve set_memory_{x,nx,ro,rw}\n");
		return -ENOENT;
	}
	return 0;
}

/*
 * An image allocation: SizeOfImage, then the GS stub area (gs_fixup.c).
 * Backed explicitly by order-0 4 KiB pages via vmap() so per-section
 * set_memory_ro()/set_memory_x() never splits a 2 MiB huge-vmalloc PMD
 * (which can trip vm_area_free_pages() on Linux 6.x/7.x unload).
 */
static void *gb_image_alloc(size_t size, struct page ***out_pages, size_t *out_nr)
{
	size_t aligned = PAGE_ALIGN(size) + GB_GS_STUB_AREA_SIZE;
	size_t nr = aligned >> PAGE_SHIFT;
	struct page **pages;
	void *mem;
	size_t i;

	pages = kvcalloc(nr, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return NULL;
	for (i = 0; i < nr; i++) {
		pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!pages[i])
			goto err_pages;
	}
	mem = vmap(pages, (unsigned int)nr, VM_MAP, PAGE_KERNEL);
	if (!mem)
		goto err_pages;
	*out_pages = pages;
	*out_nr = nr;
	return mem;

err_pages:
	while (i-- > 0)
		__free_page(pages[i]);
	kvfree(pages);
	return NULL;
}

static u8 *gb_image_gs_stubs(u8 *base, u32 image_size)
{
	return base + PAGE_ALIGN(image_size);
}

static int gb_image_protect_wx(u8 *base, u32 image_size)
{
	const struct pe_dos_header *dos = (const struct pe_dos_header *)base;
	const struct pe_file_header *fh =
		(const struct pe_file_header *)(base + dos->e_lfanew + sizeof(u32));
	const struct pe_section_header *secs =
		(const struct pe_section_header *)(base + dos->e_lfanew + sizeof(u32) +
						   sizeof(*fh) + fh->SizeOfOptionalHeader);
	size_t total_pages = PAGE_ALIGN(image_size) / PAGE_SIZE;
	u8 *page_flags;
	size_t p;
	u16 i;
	int rc = 0;

	if (total_pages == 0)
		return 0;

	/* Bit 0 = X, Bit 1 = W, Bit 2 = touched by a section */
	page_flags = kvzalloc(total_pages, GFP_KERNEL);
	if (!page_flags)
		return -ENOMEM;

	for (i = 0; i < fh->NumberOfSections; i++) {
		u32 vsize = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
		size_t start_p, end_p;
		u32 ch = secs[i].Characteristics;
		u8 mask = 0x04;

		if (vsize == 0 || secs[i].VirtualAddress >= image_size)
			continue;

		if (ch & PE_SCN_MEM_EXECUTE)
			mask |= 0x01;
		if (ch & PE_SCN_MEM_WRITE)
			mask |= 0x02;

		start_p = secs[i].VirtualAddress / PAGE_SIZE;
		end_p = PAGE_ALIGN((size_t)secs[i].VirtualAddress + vsize) / PAGE_SIZE;
		if (end_p > total_pages)
			end_p = total_pages;

		for (p = start_p; p < end_p; p++)
			page_flags[p] |= mask;
	}

	p = 0;
	while (p < total_pages) {
		u8 fl = page_flags[p];
		size_t run = 1;
		unsigned long addr;

		while (p + run < total_pages && page_flags[p + run] == fl)
			run++;

		addr = (unsigned long)(base + (p * PAGE_SIZE));
		if ((fl & 0x03) == 0x03) {
			/*
			 * Section explicitly requests RWX (e.g., self-modifying or
			 * packed .sys code/data section). Keep RW and enable X.
			 */
			rc = gb_set_mem_x(addr, (int)run);
		} else if (fl & 0x01) {
			/* Strict W^X: transition to RO before enabling X */
			rc = gb_set_mem_ro(addr, (int)run);
			if (!rc)
				rc = gb_set_mem_x(addr, (int)run);
		} else if (!(fl & 0x02)) {
			/* Read-only data or PE headers: RO+NX */
			rc = gb_set_mem_ro(addr, (int)run);
		}

		if (rc)
			break;
		p += run;
	}

	kvfree(page_flags);
	if (!rc) {
		unsigned long stubs = (unsigned long)gb_image_gs_stubs(base, image_size);
		int stub_pages = GB_GS_STUB_AREA_SIZE / PAGE_SIZE;

		rc = gb_set_mem_ro(stubs, stub_pages);
		if (!rc)
			rc = gb_set_mem_x(stubs, stub_pages);
	}
	return rc;
}

/* Frees an image allocation (gb_image_alloc) of an image of SizeOfImage `size`. */
static void gb_exec_free(void *mem, struct page **pages, size_t nr_pages)
{
	size_t i;

	if (!mem)
		return;
	if (gb_set_mem_nx)
		(void)gb_set_mem_nx((unsigned long)mem, (int)nr_pages);
	if (gb_set_mem_rw)
		(void)gb_set_mem_rw((unsigned long)mem, (int)nr_pages);
	vunmap(mem);
	if (pages) {
		for (i = 0; i < nr_pages; i++) {
			if (pages[i])
				__free_page(pages[i]);
		}
		kvfree(pages);
	}
}

/* ---------------- Devices and links to them ---------------- */

/* By the name that it was made with. One without a name has one here for the tools. */
static struct gb_nt_device *find_device_by_name_locked(const char *name)
{
	struct gb_nt_device *ndev;

	list_for_each_entry(ndev, &gb_devices, list) {
		if (strcasecmp(ndev->name, name) == 0)
			return ndev;
	}
	return NULL;
}

static atomic_t gb_anon_dev_seq = ATOMIC_INIT(1);

static struct gb_nt_device *gb_find_nt_device_locked(PDEVICE_OBJECT dev_obj)
{
	struct list_head *pos;
	struct gb_nt_device *prev = NULL;

	if (!dev_obj)
		return NULL;
	for (pos = gb_devices.next; pos && pos != &gb_devices; pos = pos->next) {
		struct gb_nt_device *iter = list_entry(pos, struct gb_nt_device, list);

		if (!pos->next) {
			pr_err_once("glassbone: corrupt gb_devices link at %px (name='%s' dev=%px prev='%s')\n",
				    iter, iter->name, iter->dev_obj,
				    prev ? prev->name : "<head>");
			return iter->dev_obj == dev_obj ? iter : NULL;
		}
		if (iter->dev_obj == dev_obj)
			return iter;
		prev = iter;
	}
	if (!pos)
		pr_err_once("glassbone: NULL gb_devices.next after prev='%s'\n",
			    prev ? prev->name : "<head>");
	return NULL;
}

static void gb_host_device_last_release(PVOID body)
{
	DEVICE_OBJECT *dobj = body;
	DEVOBJ_EXTENSION *dext = dobj ? dobj->DeviceObjectExtension : NULL;
	struct gb_nt_device *ndev = dext ? (struct gb_nt_device *)(dext + 1) : NULL;
	unsigned long flags;

	if (ndev) {
		spin_lock_irqsave(&gb_registry_lock, flags);
		if (ndev->list.next && ndev->list.prev && !list_empty(&ndev->list)) {
			pr_err("glassbone: BUG premature DeviceObject free '%s' dev=%px while linked on gb_devices!\n",
			       ndev->name, dobj);
			dump_stack();
			list_del_init(&ndev->list);
			if (dobj->DriverObject) {
				PDEVICE_OBJECT *pp = &dobj->DriverObject->DeviceObject;

				while (*pp && *pp != dobj)
					pp = &(*pp)->NextDevice;
				if (*pp)
					*pp = dobj->NextDevice;
			}
			dobj->NextDevice = NULL;
		}
		spin_unlock_irqrestore(&gb_registry_lock, flags);
	}
}

NTSTATUS gb_host_register_device(PDRIVER_OBJECT drv_obj,
				 ULONG dev_ext_size,
				 PUNICODE_STRING dev_name,
				 ULONG dev_type,
				 ULONG dev_chars,
				 BOOLEAN exclusive,
				 PDEVICE_OBJECT *out_dev)
{
	struct gb_loaded_driver *drv;
	struct gb_nt_device *ndev, *iter;
	DEVICE_OBJECT *dobj;
	DEVOBJ_EXTENSION *dext;
	UNICODE_STRING name = { };
	WCHAR captured[GLASSBONE_MAX_WIN_PATH];
	ULONG attrs = GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_OPENLINK;
	size_t aligned_ext, total_sz, chars, i;
	unsigned long flags;
	PVOID body;
	NTSTATUS st;

	(void)exclusive;
	if (!drv_obj || !out_dev || dev_ext_size > U16_MAX - sizeof(*dobj))
		return STATUS_INVALID_PARAMETER;
	*out_dev = NULL;
	drv = (struct gb_loaded_driver *)drv_obj->gb_private;
	if (!drv && drv_obj != &gb_pnp_root_drv)
		drv = gb_current_driver();
	if (dev_name && copy_from_kernel_nofault(&name, dev_name, sizeof(name)))
		return STATUS_ACCESS_VIOLATION;
	chars = name.Length / sizeof(WCHAR);
	if (name.Length) {
		if (!name.Buffer || (name.Length & 1) || name.Length > name.MaximumLength)
			return STATUS_OBJECT_NAME_INVALID;
		if (chars >= ARRAY_SIZE(captured))
			return STATUS_NAME_TOO_LONG;
		if (copy_from_kernel_nofault(captured, name.Buffer, name.Length))
			return STATUS_ACCESS_VIOLATION;
		for (i = 0; i < chars; i++)
			if (!captured[i])
				return STATUS_OBJECT_NAME_INVALID;
		name.Buffer = captured;
		attrs |= GB_OBJ_PERMANENT;
	}

	/* Ob owns the real ABI body, not a separate proxy. Keep the extension
	 * immediately after the 0x150-byte DEVICE_OBJECT. The host bookkeeping
	 * after DEVOBJ_EXTENSION lives as long as any reference to this device.
	 */
	BUILD_BUG_ON(sizeof(*dobj) != 0x150 || sizeof(*dext) % __alignof__(*ndev));
	aligned_ext = ALIGN((size_t)dev_ext_size, 16);
	total_sz = sizeof(*dobj) + aligned_ext + sizeof(*dext) + sizeof(*ndev);
	st = gb_ob_create_object(gb_ob_device_type, chars ? &name : NULL, attrs, NULL,
				 total_sz, &body);
	if (!NT_SUCCESS(st))
		return st;
	dobj = body;
	dext = (DEVOBJ_EXTENSION *)((u8 *)body + sizeof(*dobj) + aligned_ext);
	ndev = (struct gb_nt_device *)(dext + 1);
	INIT_LIST_HEAD(&ndev->list);
	ndev->owner = drv;
	ndev->dev_obj = dobj;
	ndev->named = chars != 0;
	gb_ob_on_last_release(body, gb_host_device_last_release);
	if (chars) {
		int n = utf16s_to_utf8s((const wchar_t *)captured, chars, UTF16_LITTLE_ENDIAN,
					ndev->name, sizeof(ndev->name) - 1);

		if (n <= 0) {
			gb_ob_dereference(body);
			return STATUS_OBJECT_NAME_INVALID;
		}
		ndev->name[n] = 0;
	} else {
		/* Internal routing key only. Anonymous devices have no NT name. */
		snprintf(ndev->name, sizeof(ndev->name), "\\Device\\Glassbone%u_%u",
			 drv ? drv->id : 0U, (unsigned int)atomic_inc_return(&gb_anon_dev_seq));
	}
	dext->Type = 13;
	dext->Size = sizeof(*dext);
	dext->DeviceObject = dobj;
	dobj->Type = 3;
	dobj->Size = (USHORT)(sizeof(*dobj) + dev_ext_size);
	dobj->DriverObject = drv_obj;
	dobj->DeviceExtension = dev_ext_size ? (u8 *)body + sizeof(*dobj) : NULL;
	dobj->DeviceType = dev_type;
	dobj->Characteristics = dev_chars;
	dobj->StackSize = 1;
	dobj->Flags = DO_DEVICE_INITIALIZING;
	dobj->DeviceObjectExtension = dext;

	/* ObInsertObject consumes the creator reference on failure. No registry
	 * lock is held while the namespace resolves a name or allocates memory.
	 */
	st = gb_ob_insert(body, 0, 0, &body, NULL);
	if (!NT_SUCCESS(st))
		return st;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(iter, &gb_devices, list) {
		if (strcasecmp(iter->name, ndev->name) == 0) {
			spin_unlock_irqrestore(&gb_registry_lock, flags);
			gb_ob_unpublish_device(dobj);
			gb_ob_dereference(dobj);
			return STATUS_OBJECT_NAME_COLLISION;
		}
	}
	dobj->NextDevice = drv_obj->DeviceObject;
	drv_obj->DeviceObject = dobj;
	list_add_tail(&ndev->list, &gb_devices);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	pr_info("glassbone: driver '%s' created NT device '%s' (ext=%u bytes)\n",
		drv ? drv->name : "ntoskrnl", ndev->name, dev_ext_size);
	*out_dev = dobj;
	return STATUS_SUCCESS;
}

void gb_host_unregister_device(PDEVICE_OBJECT dev_obj)
{
	struct gb_nt_device *ndev, *other;
	PDEVICE_OBJECT *pp;
	unsigned long flags;

	if (!dev_obj)
		return;
	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = gb_find_nt_device_locked(dev_obj);
	if (!ndev) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		return;
	}
	list_del_init(&ndev->list);
	pp = &dev_obj->DriverObject->DeviceObject;
	while (*pp && *pp != dev_obj)
		pp = &(*pp)->NextDevice;
	if (*pp)
		*pp = dev_obj->NextDevice;
	/* A retained Ob reference may outlive the driver's image. Leave the
	 * object and extensions allocated, without links into the old stack.
	 */
	list_for_each_entry(other, &gb_devices, list) {
		PDEVICE_OBJECT d = other->dev_obj;

		if (d->AttachedDevice == dev_obj)
			d->AttachedDevice = NULL;
		if (d->DeviceObjectExtension && d->DeviceObjectExtension->AttachedTo == dev_obj)
			d->DeviceObjectExtension->AttachedTo = NULL;
	}
	dev_obj->NextDevice = NULL;
	dev_obj->AttachedDevice = NULL;
	if (dev_obj->DeviceObjectExtension)
		dev_obj->DeviceObjectExtension->AttachedTo = NULL;
	if (dev_obj->DriverObject == &gb_pnp_root_drv)
		dev_obj->DeviceExtension = NULL;
	WRITE_ONCE(dev_obj->DriverObject, NULL);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	gb_wmi_forget(dev_obj);
	gb_host_unregister_shutdown(dev_obj);
	gb_dev_iface_unregister_pdo(dev_obj);
	gb_ob_unpublish_device(dev_obj);
	pr_info("glassbone: deleting NT device '%s'\n", ndev->name);
	gb_ob_dereference(dev_obj); /* host's creation reference */
}

/* The text belongs to the caller of kfree(). */
static bool to_unicode_string(const char *text, UNICODE_STRING *out)
{
	const size_t chars = gb_name_to_wide(text, strlen(text), NULL, 0);

	if (chars > U16_MAX / sizeof(WCHAR))
		return false;
	out->Buffer = kmalloc_array(chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!out->Buffer)
		return false;
	gb_name_to_wide(text, strlen(text), out->Buffer, chars);
	out->Length = out->MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	return true;
}

/* The module's own devices are for everybody, whoever is signed in where they are made: \?? would be the folder of that user. */
static bool gb_name_for_everybody(const char *name, UNICODE_STRING *out)
{
	static const char *const users[] = { "\\??\\", "\\DosDevices\\" };
	char *global;
	bool made;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(users); i++)
		if (!strncasecmp(name, users[i], strlen(users[i])))
			break;
	if (i == ARRAY_SIZE(users))
		return to_unicode_string(name, out);
	global = kasprintf(GFP_KERNEL, "\\GLOBAL??\\%s", name + strlen(users[i]));
	made = global && to_unicode_string(global, out);
	kfree(global);
	return made;
}

NTSTATUS gb_host_register_symlink(const char *sym_name, const char *dev_name)
{
	UNICODE_STRING name = { }, target = { };
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;

	if (gb_name_for_everybody(sym_name, &name) && to_unicode_string(dev_name, &target))
		st = gb_ob_link(&name, &target);
	kfree(name.Buffer);
	kfree(target.Buffer);
	return st;
}

NTSTATUS gb_host_unregister_symlink(const char *sym_name)
{
	UNICODE_STRING name;
	NTSTATUS st;

	if (!gb_name_for_everybody(sym_name, &name))
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_unlink(&name);
	kfree(name.Buffer);
	return st;
}

/*
 * A driver can have names below its device: \Device\MMCSS\MmThread belongs to the device \Device\MMCSS, whose driver finds
 * \MmThread in the file object. @full gets the name without links, and @rest is that part of it, "" for the device itself.
 */
PDEVICE_OBJECT gb_host_find_device(const char *name, char *full, size_t cap, const char **rest)
{
	const struct gb_nt_device *dev;
	PDEVICE_OBJECT device;
	unsigned long flags;
	size_t behind;
	bool lives;

	if (!NT_SUCCESS(gb_ob_find_device(name, full, cap, &device, &behind)) || !device)
		return NULL;
	spin_lock_irqsave(&gb_registry_lock, flags);
	dev = gb_find_nt_device_locked(device);
	lives = dev && (!dev->owner || !dev->owner->unloading);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (!lives) {
		gb_ob_dereference(device);
		return NULL;
	}
	*rest = full + behind;
	return device;
}

/* The device itself, not a name below it */
PDEVICE_OBJECT gb_host_reference_device(const char *name)
{
	char *full = kmalloc(PATH_MAX, GFP_KERNEL);
	const char *rest;
	PDEVICE_OBJECT device = full ? gb_host_find_device(name, full, PATH_MAX, &rest) : NULL;

	if (device && *rest) {
		gb_ob_dereference(device);
		device = NULL;
	}
	kfree(full);
	return device;
}

PDEVICE_OBJECT gb_host_find_device_object(const char *name)
{
	struct gb_nt_device *ndev;
	PDEVICE_OBJECT dobj = NULL;
	unsigned long flags;

	if (!name || !name[0])
		return NULL;

	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = find_device_by_name_locked(name);
	if (ndev)
		dobj = ndev->dev_obj;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return dobj;
}

/* An explicit unload must not race a driver-facing Zw dispatch or a pending
 * completion. Built-in devices have no dynamically loaded owner to pin.
 */
bool gb_host_claim_request(PDEVICE_OBJECT device, struct hlist_node *request)
{
	struct gb_nt_device *dev;
	unsigned long flags;
	bool live;

	spin_lock_irqsave(&gb_registry_lock, flags);
	dev = gb_find_nt_device_locked(device);
	live = dev && (!dev->owner || !dev->owner->unloading);
	if (live && dev->owner)
		hlist_add_head(request, &dev->owner->device_requests);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return live;
}

void gb_host_release_request(struct hlist_node *request)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_registry_lock, flags);
	hlist_del_init(request);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
}

/* Acquire the requested endpoint while the registry still pins every device
 * traversed. Reject retired objects and broken or cyclic attachments.
 */
PDEVICE_OBJECT gb_host_reference_stack(PDEVICE_OBJECT device, bool base)
{
	struct gb_nt_device *dev;
	PDEVICE_OBJECT obj = NULL;
	unsigned long flags;
	int depth;

	spin_lock_irqsave(&gb_registry_lock, flags);
	for (depth = 0; device && depth < 64; depth++) {
		PDEVICE_OBJECT next;

		dev = gb_find_nt_device_locked(device);
		if (!dev || (dev->owner && dev->owner->unloading))
			break;
		next = base ? (device->DeviceObjectExtension ?
			       device->DeviceObjectExtension->AttachedTo : NULL) :
			      device->AttachedDevice;
		if (!next) {
			obj = device;
			gb_ob_reference(obj);
			break;
		}
		device = next;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return obj;
}

bool gb_host_lookup_object_name(PVOID object, char *out, size_t out_sz)
{
	struct gb_loaded_driver *drv;
	struct gb_nt_device *ndev;
	unsigned long flags;
	bool found = false;

	if (!object || !out || out_sz < 2)
		return false;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(ndev, &gb_devices, list) {
		if ((PVOID)ndev->dev_obj == object) {
			strscpy(out, ndev->name, out_sz);
			found = true;
			goto out_unlock;
		}
	}
	list_for_each_entry(drv, &gb_drivers, list) {
		if ((PVOID)drv->drv_obj == object) {
			snprintf(out, out_sz, "\\Driver\\%s", drv->name);
			found = true;
			goto out_unlock;
		}
	}
out_unlock:
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return found;
}

/* A key below the service of @driver, which @below names from its backslash on */
NTSTATUS gb_host_open_driver_key(PVOID driver, const WCHAR *below, PHANDLE key)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;
	WCHAR *path = kmalloc_array(GLASSBONE_MAX_WIN_PATH, sizeof(*path), GFP_KERNEL);
	size_t chars = 0, more = 0;
	NTSTATUS st;

	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	while (below[more])
		more++;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		if ((PVOID)drv->drv_obj == driver && drv->reg_path.Buffer &&
		    drv->reg_path.Length / sizeof(WCHAR) + more <= GLASSBONE_MAX_WIN_PATH) {
			chars = drv->reg_path.Length / sizeof(WCHAR);
			memcpy(path, drv->reg_path.Buffer, chars * sizeof(*path));
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	st = STATUS_INVALID_PARAMETER;
	if (chars) {
		memcpy(path + chars, below, more * sizeof(*path));
		st = gb_cm_open_key(NULL, path, chars + more, GB_OBJ_KERNEL_HANDLE, key);
	}
	kfree(path);
	return st;
}

static void gb_image_base_name(const char *module, char *out, size_t out_sz);

#define GB_SERVICE_FILE_SYSTEM   2U /* SERVICE_FILE_SYSTEM_DRIVER */
#define GB_SERVICE_RECOGNIZER    8U
#define GB_KEY_VALUE_PARTIAL     2U

/* Whether the registry calls a driver a file system: then its object is in \\FileSystem. */
static bool gb_driver_is_file_system(const char *base)
{
	static const WCHAR value[] = { 'T', 'y', 'p', 'e' };
	char path[GLASSBONE_MAX_NAME + 64];
	WCHAR wide[GLASSBONE_MAX_NAME + 64];
	u32 found[4] = { 0 }; /* title, type, size, data */
	HANDLE key = NULL;
	u32 needed = 0;
	bool is = false;
	int n;

	snprintf(path, sizeof(path), "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", base);
	n = gb_ascii_to_utf16(path, wide, ARRAY_SIZE(wide));
	if (!NT_SUCCESS(gb_cm_open_key(NULL, wide, n, GB_OBJ_KERNEL_HANDLE, &key)))
		return false;
	if (NT_SUCCESS(gb_cm_query_value(key, value, ARRAY_SIZE(value), GB_KEY_VALUE_PARTIAL, (u8 *)found, sizeof(found), &needed)))
		is = found[3] == GB_SERVICE_FILE_SYSTEM || found[3] == GB_SERVICE_RECOGNIZER;
	gb_ob_close_handle(key);
	return is;
}

static PVOID gb_new_driver_body(const char *name)
{
	const ULONG attributes = GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE | GB_OBJ_PERMANENT;
	char base[GLASSBONE_MAX_NAME], path[GLASSBONE_MAX_NAME + 16];
	WCHAR wide[GLASSBONE_MAX_NAME + 16];
	UNICODE_STRING us;
	PVOID body = NULL;
	int n;

	if (!gb_ob_driver_type)
		return NULL;
	if (name) {
		gb_image_base_name(name, base, sizeof(base));
		snprintf(path, sizeof(path), "%s\\%s", gb_driver_is_file_system(base) ? "\\FileSystem" : "\\Driver", base);
		n = gb_ascii_to_utf16(path, wide, ARRAY_SIZE(wide));
		us = (UNICODE_STRING){ .Length = (USHORT)(n * sizeof(WCHAR)),
				       .MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR)), .Buffer = wide };
		if (NT_SUCCESS(gb_ob_create_object(gb_ob_driver_type, &us, attributes, NULL, sizeof(DRIVER_OBJECT), &body)) &&
		    NT_SUCCESS(gb_ob_insert(body, 0, 0, &body, NULL)))
			return body;
	}
	/* Without a name, or somebody else has it */
	body = NULL;
	(void)gb_ob_create_object(gb_ob_driver_type, NULL, GB_OBJ_KERNEL_HANDLE, NULL, sizeof(DRIVER_OBJECT), &body);
	return body;
}

/* The object of a driver, by its name in \\Driver or \\FileSystem: there the service manager sees which ones run. */
static DRIVER_OBJECT *gb_alloc_driver_object(const char *name)
{
	DRIVER_EXTENSION *ext = kzalloc(sizeof(*ext), GFP_KERNEL);
	DRIVER_OBJECT *drv_obj = ext ? gb_new_driver_body(name) : NULL;

	if (!drv_obj) {
		kfree(ext);
		return NULL;
	}
	ext->DriverObject = drv_obj;
	drv_obj->DriverExtension = ext;
	return drv_obj;
}

static void gb_free_driver_object(DRIVER_OBJECT *drv_obj)
{
	kfree(drv_obj->DriverName.Buffer);
	kfree(drv_obj->DriverExtension);
	gb_ob_unpublish_object(drv_obj);
	gb_ob_dereference(drv_obj);
}

NTSTATUS gb_host_create_driver(PUNICODE_STRING drv_name,
			       PDRIVER_INITIALIZE init_fn)
{
	struct gb_loaded_driver *owner;
	struct gb_driver_scope scope;
	DRIVER_OBJECT *drv_obj;
	NTSTATUS st;

	if (!init_fn)
		return STATUS_INVALID_PARAMETER;

	drv_obj = gb_alloc_driver_object(NULL); /* the one of the image has the name */
	if (!drv_obj)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!gb_driver_callback_enter(&scope, init_fn)) {
		gb_free_driver_object(drv_obj);
		return STATUS_NO_SUCH_DEVICE;
	}
	owner = scope.owner;

	drv_obj->Type = 4; /* IO_TYPE_DRIVER */
	drv_obj->Size = sizeof(*drv_obj);
	drv_obj->DriverInit = init_fn;
	drv_obj->gb_private = owner;
	if (owner) {
		drv_obj->DriverStart = owner->image_base;
		drv_obj->DriverSize = owner->image_size;
	}
	if (drv_name && drv_name->Buffer && drv_name->Length > 0) {
		size_t bytes = drv_name->Length;

		drv_obj->DriverName.Buffer = kzalloc(bytes + sizeof(WCHAR), GFP_KERNEL);
		if (drv_obj->DriverName.Buffer) {
			memcpy(drv_obj->DriverName.Buffer, drv_name->Buffer, bytes);
			drv_obj->DriverName.Length = (USHORT)bytes;
			drv_obj->DriverName.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
			if (drv_obj->DriverExtension)
				drv_obj->DriverExtension->ServiceKeyName = drv_obj->DriverName;
		}
	}

	st = (NTSTATUS)gb_win64_call2(init_fn, (u64)(uintptr_t)drv_obj, 0);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone: IoCreateDriver(init=%px drv=%px owner='%s') -> 0x%08x\n",
			init_fn, drv_obj, owner ? owner->name : "kernel", (u32)st);
	if (!NT_SUCCESS(st)) {
		while (drv_obj->DeviceObject)
			gb_host_unregister_device(drv_obj->DeviceObject);
		gb_free_driver_object(drv_obj);
		gb_driver_scope_leave(&scope);
		return st;
	}

	if (drv_obj->DeviceObject)
		drv_obj->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

	gb_driver_scope_leave(&scope);
	return STATUS_SUCCESS;
}

NTSTATUS gb_host_register_shutdown(PDEVICE_OBJECT dev_obj)
{
	struct gb_shutdown_entry *entry;
	unsigned long flags;

	if (!dev_obj)
		return STATUS_INVALID_PARAMETER;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return STATUS_INSUFFICIENT_RESOURCES;

	entry->owner = dev_obj->DriverObject ? (struct gb_loaded_driver *)dev_obj->DriverObject->gb_private : NULL;
	entry->dev_obj = dev_obj;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_add_tail(&entry->list, &gb_shutdowns);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return STATUS_SUCCESS;
}

void gb_host_unregister_shutdown(PDEVICE_OBJECT dev_obj)
{
	struct gb_shutdown_entry *entry, *tmp;
	unsigned long flags;

	if (!dev_obj)
		return;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry_safe(entry, tmp, &gb_shutdowns, list) {
		if (entry->dev_obj == dev_obj) {
			list_del(&entry->list);
			kfree(entry);
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
}

static void gb_host_send_shutdown(PDEVICE_OBJECT device)
{
	PIRP irp = gb_nt_alloc_irp((CCHAR)(device->StackSize + 1));

	if (!irp)
		return;
	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	(irp->Tail.CurrentStackLocation - 1)->MajorFunction = IRP_MJ_SHUTDOWN;
	gb_nt_call_driver_and_wait(device, irp);
	gb_nt_free_irp(irp);
}

/* The one that asked last is the first. */
void gb_host_tell_shutdown(void)
{
	struct gb_shutdown_entry *entry;
	struct hlist_node request;
	unsigned long flags;

	for (;;) {
		spin_lock_irqsave(&gb_registry_lock, flags);
		entry = list_empty(&gb_shutdowns) ? NULL : list_last_entry(&gb_shutdowns, struct gb_shutdown_entry, list);
		if (entry)
			list_del(&entry->list);
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (!entry)
			return;
		INIT_HLIST_NODE(&request);
		if (gb_host_claim_request(entry->dev_obj, &request)) {
			gb_host_send_shutdown(entry->dev_obj);
			gb_host_release_request(&request);
		}
		kfree(entry);
	}
}

NTSTATUS gb_host_query_modules(PRTL_PROCESS_MODULES out,
			       ULONG out_len,
			       PULONG ret_len)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;
	ULONG count = 3; /* synthetic ntoskrnl.exe + hal.dll, and afd.sys */
	ULONG needed;
	ULONG idx = 0;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list)
		count++;

	needed = (ULONG)(offsetof(RTL_PROCESS_MODULES, Modules) +
			 count * sizeof(RTL_PROCESS_MODULE_INFORMATION));
	if (ret_len)
		*ret_len = needed;

	if (!out || out_len < needed) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		return STATUS_INFO_LENGTH_MISMATCH;
	}

	memset(out, 0, needed);
	out->NumberOfModules = count;

	/* Module 0: synthetic ntoskrnl.exe (valid mapped PE64 image) */
	out->Modules[idx].MappedBase = gb_synth_ntoskrnl;
	out->Modules[idx].ImageBase = gb_synth_ntoskrnl;
	out->Modules[idx].ImageSize = GB_SYNTH_MOD_SIZE;
	out->Modules[idx].LoadOrderIndex = 0;
	out->Modules[idx].LoadCount = 1;
	strscpy((char *)out->Modules[idx].FullPathName,
		"\\SystemRoot\\System32\\ntoskrnl.exe",
		sizeof(out->Modules[idx].FullPathName));
	out->Modules[idx].OffsetToFileName = 21;
	idx++;

	/* Module 1: synthetic hal.dll (valid mapped PE64 image) */
	out->Modules[idx].MappedBase = gb_synth_hal;
	out->Modules[idx].ImageBase = gb_synth_hal;
	out->Modules[idx].ImageSize = GB_SYNTH_MOD_SIZE;
	out->Modules[idx].LoadOrderIndex = 1;
	out->Modules[idx].LoadCount = 1;
	strscpy((char *)out->Modules[idx].FullPathName,
		"\\SystemRoot\\System32\\hal.dll",
		sizeof(out->Modules[idx].FullPathName));
	out->Modules[idx].OffsetToFileName = 21;
	idx++;

	/* The sockets of Windows, which are ours (nt_afd.c, nt_wsk.c). NETIO.SYS takes the interface for drivers only from here. */
	out->Modules[idx].MappedBase = THIS_MODULE->mem[MOD_TEXT].base;
	out->Modules[idx].ImageBase = THIS_MODULE->mem[MOD_TEXT].base;
	out->Modules[idx].ImageSize = THIS_MODULE->mem[MOD_TEXT].size;
	out->Modules[idx].LoadOrderIndex = (USHORT)idx;
	out->Modules[idx].LoadCount = 1;
	strscpy((char *)out->Modules[idx].FullPathName, "\\SystemRoot\\System32\\drivers\\afd.sys",
		sizeof(out->Modules[idx].FullPathName));
	out->Modules[idx].OffsetToFileName = 29;
	idx++;

	list_for_each_entry(drv, &gb_drivers, list) {
		RTL_PROCESS_MODULE_INFORMATION *m;
		int len;

		if (idx >= count)
			break;
		m = &out->Modules[idx];
		m->MappedBase = drv->image_base;
		m->ImageBase = drv->image_base;
		m->ImageSize = drv->image_size;
		m->LoadOrderIndex = (USHORT)idx;
		m->InitOrderIndex = (USHORT)idx;
		m->LoadCount = 1;
		len = snprintf((char *)m->FullPathName, sizeof(m->FullPathName),
			       "\\SystemRoot\\System32\\drivers\\%s", drv->name);
		if (len > 0)
			m->OffsetToFileName = 29;
		idx++;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return STATUS_SUCCESS;
}

/* RTL_PROCESS_MODULE_INFORMATION_EX: records with the way to the next one, which end with a way of 0 */
struct gb_module_ex {
	USHORT next;
	RTL_PROCESS_MODULE_INFORMATION module;
	ULONG checksum, time;
	PVOID default_base;
};

/* Takes the addresses out of a list of one of the two kinds */
void gb_host_hide_modules(void *list, bool extended)
{
	PRTL_PROCESS_MODULES plain = list;
	struct gb_module_ex *m = list;
	ULONG i;

	if (!extended) {
		for (i = 0; i < plain->NumberOfModules; i++)
			plain->Modules[i].MappedBase = plain->Modules[i].ImageBase = NULL;
		return;
	}
	for (; m->next; m = (struct gb_module_ex *)((u8 *)m + m->next))
		m->module.MappedBase = m->module.ImageBase = m->default_base = NULL;
}

NTSTATUS gb_host_query_modules_ex(void *out, ULONG out_len, PULONG ret_len)
{
	const ULONG head = offsetof(RTL_PROCESS_MODULES, Modules);
	PRTL_PROCESS_MODULES plain = NULL;
	struct gb_module_ex *m = out;
	ULONG plain_len = 0, needed, i;
	NTSTATUS st;

	BUILD_BUG_ON(sizeof(*m) != 0x140);
	/* Others may load a driver meanwhile. */
	while ((st = gb_host_query_modules(plain, plain_len, &plain_len)) == STATUS_INFO_LENGTH_MISMATCH) {
		kvfree(plain);
		plain = kvmalloc(plain_len, GFP_KERNEL);
		if (!plain)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	needed = (plain_len - head) / sizeof(plain->Modules[0]) * sizeof(*m) + sizeof(m->next);
	if (ret_len)
		*ret_len = needed;
	if (!out || out_len < needed) {
		kvfree(plain);
		return STATUS_INFO_LENGTH_MISMATCH;
	}
	memset(out, 0, needed);
	for (i = 0; i < plain->NumberOfModules; i++, m++) {
		m->next = sizeof(*m);
		m->module = plain->Modules[i];
		m->default_base = m->module.ImageBase;
	}
	kvfree(plain);
	return st;
}

/* ---------------- Driver Lifecycle ---------------- */

/* Built-in Ring-0 drivers provided natively by glassbone.ko (e.g. AFD, Tcpip) */
struct gb_builtin_driver {
	struct list_head list;
	char name[GLASSBONE_MAX_NAME];
	PVOID ob_obj; /* permanent \Driver\<name> object in NT namespace */
};
static LIST_HEAD(gb_builtin_drivers);

static int gb_host_register_builtin_driver_dir(const char *name, const char *dir_prefix)
{
	struct gb_builtin_driver *bd, *it;
	WCHAR wpath[GLASSBONE_MAX_NAME + 24];
	char apath[GLASSBONE_MAX_NAME + 24];
	UNICODE_STRING ustr;
	PVOID body = NULL;
	NTSTATUS st;
	unsigned long flags;
	int n;

	if (!name || !name[0])
		return -EINVAL;
	bd = kzalloc(sizeof(*bd), GFP_KERNEL);
	if (!bd)
		return -ENOMEM;
	strscpy(bd->name, name, sizeof(bd->name));

	/* Publish \Driver\<name> or \FileSystem\<name> in NT Object Manager. */
	if (gb_ob_driver_type) {
		snprintf(apath, sizeof(apath), "%s\\%s", dir_prefix, bd->name);
		n = gb_ascii_to_utf16(apath, wpath, ARRAY_SIZE(wpath));
		ustr.Buffer = wpath;
		ustr.Length = (USHORT)(n * sizeof(WCHAR));
		ustr.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
		st = gb_ob_create_object(gb_ob_driver_type, &ustr,
					 GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE |
					 GB_OBJ_PERMANENT, NULL, sizeof(DRIVER_OBJECT), &body);
		if (NT_SUCCESS(st)) {
			DRIVER_OBJECT *d = body;

			d->Type = 4; /* IO_TYPE_DRIVER */
			d->Size = sizeof(*d);
			st = gb_ob_insert(body, 0, 0, &body, NULL);
			if (NT_SUCCESS(st))
				bd->ob_obj = body;
		}
	}

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(it, &gb_builtin_drivers, list) {
		if (strcasecmp(it->name, name) == 0) {
			spin_unlock_irqrestore(&gb_registry_lock, flags);
			if (bd->ob_obj) {
				gb_ob_unpublish_object(bd->ob_obj);
				gb_ob_dereference(bd->ob_obj);
			}
			kfree(bd);
			return 0;
		}
	}
	list_add_tail(&bd->list, &gb_builtin_drivers);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return 0;
}

int gb_host_register_builtin_driver(const char *name)
{
	return gb_host_register_builtin_driver_dir(name, "\\Driver");
}

int gb_host_register_builtin_fs_driver(const char *name)
{
	return gb_host_register_builtin_driver_dir(name, "\\FileSystem");
}

void gb_host_unregister_builtin_driver(const char *name)
{
	struct gb_builtin_driver *it, *found = NULL;
	unsigned long flags;

	if (!name || !name[0])
		return;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(it, &gb_builtin_drivers, list) {
		if (strcasecmp(it->name, name) == 0) {
			list_del(&it->list);
			found = it;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (found) {
		if (found->ob_obj) {
			gb_ob_unpublish_object(found->ob_obj);
			gb_ob_dereference(found->ob_obj);
		}
		kfree(found);
	}
}

bool gb_host_is_builtin_driver(const char *name)
{
	struct gb_builtin_driver *it;
	unsigned long flags;
	bool found = false;

	if (!name || !name[0])
		return false;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(it, &gb_builtin_drivers, list) {
		if (strcasecmp(it->name, name) == 0) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return found;
}

static struct gb_loaded_driver *find_driver_locked(const char *name)
{
	struct gb_loaded_driver *drv;
	struct gb_nt_device *ndev;
	unsigned long flags;
	struct gb_loaded_driver *res = NULL;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		if (strcasecmp(drv->name, name) == 0) {
			res = drv;
			break;
		}
	}
	if (!res) {
		ndev = find_device_by_name_locked(name);
		if (ndev)
			res = ndev->owner;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return res;
}

static void gb_file_obj_put(struct gb_nt_file_object *file)
{
	if (file && refcount_dec_and_test(&file->refs)) {
		gb_ob_dereference(file->fo);
		kfree(file);
	}
}

static void gb_pnp_forget_children_of(const DRIVER_OBJECT *driver);

static void free_driver_locked(struct gb_loaded_driver *drv)
{
	struct gb_shutdown_entry *sd, *sd_tmp;
	struct gb_nt_file_object *fobj, *fobj_tmp;
	LIST_HEAD(dead_files);
	unsigned long flags;

	/* Tear down timers, callbacks, threads, ERESOURCEs before freeing image */
	spin_lock_irqsave(&gb_registry_lock, flags);
	drv->unloading = true;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	/* Explicit unload rejects live pins. Rollback and module shutdown
	 * also have to join activities that crossed the gate before revocation.
	 */
	if (atomic_read(&drv->active_callbacks)) {
		mutex_unlock(&gb_host_lock);
		wait_event(gb_callback_idle, !atomic_read(&drv->active_callbacks));
		mutex_lock(&gb_host_lock);
	}
	gb_nt_exports_cleanup_driver(drv);

	/* Clean up any shutdown entries or open FILE_OBJECTs owned by this driver */
	spin_lock_irqsave(&gb_registry_lock, flags);
	/* Rollback and final module teardown bypass the explicit unload gate. */
	while (!hlist_empty(&drv->device_requests))
		hlist_del_init(drv->device_requests.first);
	list_for_each_entry_safe(sd, sd_tmp, &gb_shutdowns, list) {
		if (sd->owner == drv) {
			list_del(&sd->list);
			kfree(sd);
		}
	}
	list_for_each_entry_safe(fobj, fobj_tmp, &gb_file_objs, list) {
		if (fobj->owner == drv)
			list_move_tail(&fobj->list, &dead_files);
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	list_for_each_entry_safe(fobj, fobj_tmp, &dead_files, list) {
		list_del_init(&fobj->list);
		gb_file_obj_put(fobj);
	}

	/* Clean up any devices the driver did not delete itself */
	gb_pnp_forget_children_of(drv->drv_obj);
	while (drv->drv_obj && drv->drv_obj->DeviceObject)
		gb_host_unregister_device(drv->drv_obj->DeviceObject);

	gb_etw_forget_driver(drv->image_base);
	gb_pool_leave_behind(drv);

	if (drv->drv_obj)
		gb_free_driver_object(drv->drv_obj);
	if (drv->pnp_pdo) {
		gb_host_unregister_device(drv->pnp_pdo);
		drv->pnp_pdo = NULL;
	}
	kfree(drv->reg_path.Buffer);
	if (drv->image_base) {
		gb_exec_free(drv->image_base, drv->image_pages, drv->image_nr_pages);
		drv->image_base = NULL;
		drv->image_pages = NULL;
		drv->image_nr_pages = 0;
	}
	kfree(drv);
}

static void gb_pnp_start_loaded(void *arg);

int gb_host_load_driver(const char *name, const u8 *raw, size_t raw_size,
			struct gb_load_driver *resp)
{
	struct gb_pe_image meta;
	struct gb_loaded_driver *drv = NULL;
	DRIVER_OBJECT *drv_obj = NULL;
	UNICODE_STRING reg_path;
	WCHAR reg_buf[128];
	char missing[128];
	PDRIVER_INITIALIZE entry_fn;
	NTSTATUS st;
	unsigned long flags;
	int rc;

	rc = gb_pe_validate(raw, raw_size, &meta);
	if (rc) {
		pr_err("glassbone: PE64 validation failed for '%s' (%d)\n", name, rc);
		return rc;
	}

	gb_wmi_start();
	mutex_lock(&gb_host_lock);

	if (find_driver_locked(name) || gb_host_is_builtin_driver(name)) {
		mutex_unlock(&gb_host_lock);
		return -EEXIST;
	}

	drv = kzalloc(sizeof(*drv), GFP_KERNEL);
	drv_obj = gb_alloc_driver_object(name);
	if (!drv || !drv_obj) {
		kfree(drv);
		if (drv_obj)
			gb_free_driver_object(drv_obj);
		mutex_unlock(&gb_host_lock);
		return -ENOMEM;
	}

	INIT_LIST_HEAD(&drv->devices);
	INIT_LIST_HEAD(&drv->allocs);
	spin_lock_init(&drv->alloc_lock);
	strscpy(drv->name, name, sizeof(drv->name));
	drv->id = gb_next_driver_id++;
	drv->image_size = meta.size_of_image;
	drv->entry_rva = meta.entry_rva;
	drv->exception_rva = meta.exception_rva;
	drv->exception_size = meta.exception_size;
	drv->has_rwx_sections = meta.has_rwx_sections;
	drv->drv_obj = drv_obj;

	drv->image_base = gb_image_alloc(meta.size_of_image,
					 &drv->image_pages, &drv->image_nr_pages);
	if (!drv->image_base) {
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return -ENOMEM;
	}

	rc = gb_pe_map_sections(raw, raw_size, drv->image_base, meta.size_of_image);
	if (rc) {
		pr_err("glassbone: PE64 section mapping failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	rc = gb_pe_apply_relocations(drv->image_base, meta.size_of_image,
				     meta.preferred_base,
				     (u64)(uintptr_t)drv->image_base);
	if (rc) {
		pr_err("glassbone: PE64 relocations failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	rc = gb_gs_fixup_image(drv->image_base, meta.size_of_image,
			       gb_image_gs_stubs(drv->image_base, meta.size_of_image), drv->name);
	if (rc < 0) {
		pr_err("glassbone: binding the GS reads of '%s' failed (%d)\n", drv->name, rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	/* Initialize /GS __security_cookie from LOAD_CONFIG before locking pages */
	gb_pe_init_security_cookie(drv->image_base, meta.size_of_image,
				   (u64)(uintptr_t)drv->image_base,
				   get_random_u64());

	rc = gb_pe_resolve_imports(drv->image_base, meta.size_of_image,
				   gb_resolve_nt_export, drv,
				   missing, sizeof(missing));
	if (rc) {
		pr_warn("glassbone: PE64 import resolution failed for '%s' (%d, symbol='%s')\n",
			drv->name, rc, missing);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	rc = gb_image_protect_wx(drv->image_base, meta.size_of_image);
	if (rc) {
		pr_err("glassbone: section protection failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	if (meta.has_rwx_sections)
		pr_info("glassbone: driver '%s' has RWX section(s); mapped with execute+write\n",
			drv->name);

	drv_obj->Type = 4; /* IO_TYPE_DRIVER */
	drv_obj->Size = sizeof(*drv_obj);
	drv_obj->DriverStart = drv->image_base;
	drv_obj->DriverSize = drv->image_size;
	drv_obj->gb_private = drv;

	/* Populate DriverObject->DriverName as \Driver\<name> */
	{
		char drv_name_a[GLASSBONE_MAX_NAME + 16];
		int nchars;

		snprintf(drv_name_a, sizeof(drv_name_a), "\\Driver\\%s", drv->name);
		nchars = (int)strlen(drv_name_a);
		drv_obj->DriverName.Buffer = kzalloc((size_t)(nchars + 1) * sizeof(WCHAR), GFP_KERNEL);
		if (drv_obj->DriverName.Buffer) {
			gb_ascii_to_utf16(drv_name_a, drv_obj->DriverName.Buffer, (size_t)nchars + 1);
			drv_obj->DriverName.Length = (USHORT)(nchars * sizeof(WCHAR));
			drv_obj->DriverName.MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
		}
	}

	/* Synthetic registry path: \Registry\Machine\System\CurrentControlSet\Services\<name> */
	{
		char reg_ascii[128];
		int n;

		snprintf(reg_ascii, sizeof(reg_ascii),
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s",
			 drv->name);
		n = gb_ascii_to_utf16(reg_ascii, reg_buf, ARRAY_SIZE(reg_buf));
		reg_path.Length = (USHORT)(n * sizeof(WCHAR));
		reg_path.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
		reg_path.Buffer = reg_buf;
	}

	entry_fn = (PDRIVER_INITIALIZE)((u8 *)drv->image_base + drv->entry_rva);
	drv_obj->DriverInit = entry_fn;

	pr_info("glassbone: invoking DriverEntry for '%s' at %px (base=%px, size=%u)\n",
		drv->name, entry_fn, drv->image_base, drv->image_size);

	/*
	 * Release gb_host_lock across DriverEntry so re-entrant driver calls
	 * (or a faulting driver) never deadlock or poison the host mutex.
	 */
	drv->initialized = true;
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_add_tail(&drv->list, &gb_starting_drivers);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	mutex_unlock(&gb_host_lock);
	st = gb_run_in_system(drv, true, entry_fn, (u64)(uintptr_t)drv_obj, (u64)(uintptr_t)&reg_path);
	mutex_lock(&gb_host_lock);

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_del_init(&drv->list);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	pr_info("glassbone: DriverEntry('%s') returned NTSTATUS 0x%08x\n",
		drv->name, (u32)st);

	resp->nt_status = st;
	resp->driver_id = drv->id;
	resp->device_name[0] = '\0';

	if (!NT_SUCCESS(st)) {
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return -EIO;
	}
	drv->init_flags = GB_DRIVER_ENTRY_SUCCEEDED;
	drv->init_status = st;

	/* Clear DO_DEVICE_INITIALIZING as NT I/O manager does after DriverEntry */
	if (drv_obj->DeviceObject) {
		struct gb_nt_device *ndev;
		unsigned long flags;

		drv_obj->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
		spin_lock_irqsave(&gb_registry_lock, flags);
		ndev = gb_find_nt_device_locked(drv_obj->DeviceObject);
		if (ndev)
			strscpy(resp->device_name, ndev->name, sizeof(resp->device_name));
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (gb_trace_nt) {
			int mj;

			pr_info("glassbone[trace]: driver '%s' DeviceFlags=0x%x Unload=%px\n",
				drv->name, drv_obj->DeviceObject->Flags, drv_obj->DriverUnload);
			for (mj = 0; mj <= IRP_MJ_MAXIMUM_FUNCTION; mj++) {
				if (drv_obj->MajorFunction[mj])
					pr_info("glassbone[trace]: driver '%s' MajorFunction[0x%02x]=%px\n",
						drv->name, mj, drv_obj->MajorFunction[mj]);
			}
		}
	}

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_add_tail(&drv->list, &gb_drivers);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	mutex_unlock(&gb_host_lock);
	gb_on_system_worker(gb_pnp_start_loaded, drv);
	return 0;
}

/* ---------------- System image sets (MmLoadSystemImage semantics) ---------------- */

/* "win32kbase.sys" -> "win32kbase": the name Windows uses for \Driver\ and Services\. */
static void gb_image_base_name(const char *module, char *out, size_t out_sz)
{
	const char *dot = strrchr(module, '.');
	size_t n = dot ? (size_t)(dot - module) : strlen(module);

	if (n >= out_sz)
		n = out_sz - 1;
	memcpy(out, module, n);
	out[n] = '\0';
}

/* \Driver\<base> and \Registry\Machine\System\CurrentControlSet\Services\<base>. */
static int gb_setup_driver_names(struct gb_loaded_driver *drv)
{
	char base[GLASSBONE_MAX_NAME];
	char buf[GLASSBONE_MAX_NAME + 64];
	int n;

	gb_image_base_name(drv->name, base, sizeof(base));
	n = snprintf(buf, sizeof(buf), "\\Driver\\%s", base);
	drv->drv_obj->DriverName.Buffer = kcalloc((size_t)n + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!drv->drv_obj->DriverName.Buffer)
		return -ENOMEM;
	gb_ascii_to_utf16(buf, drv->drv_obj->DriverName.Buffer, (size_t)n + 1);
	drv->drv_obj->DriverName.Length = (USHORT)(n * sizeof(WCHAR));
	drv->drv_obj->DriverName.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

	n = snprintf(buf, sizeof(buf),
		     "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", base);
	drv->reg_path.Buffer = kcalloc((size_t)n + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!drv->reg_path.Buffer)
		return -ENOMEM;
	gb_ascii_to_utf16(buf, drv->reg_path.Buffer, (size_t)n + 1);
	drv->reg_path.Length = (USHORT)(n * sizeof(WCHAR));
	drv->reg_path.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return 0;
}

/* Map, relocate and cookie one image of a set (imports are bound later). */
static struct gb_loaded_driver *gb_map_set_image(const struct gb_image_set_entry *ent,
						 const u8 *raw)
{
	struct gb_pe_image meta;
	struct gb_loaded_driver *drv;

	if (gb_pe_validate(raw, ent->image_size, &meta)) {
		pr_err("glassbone: '%s' is not a valid PE64 image\n", ent->name);
		return NULL;
	}
	drv = kzalloc(sizeof(*drv), GFP_KERNEL);
	if (!drv)
		return NULL;
	drv->drv_obj = gb_alloc_driver_object(ent->name);
	INIT_LIST_HEAD(&drv->devices);
	INIT_LIST_HEAD(&drv->allocs);
	spin_lock_init(&drv->alloc_lock);
	strscpy(drv->name, ent->name, sizeof(drv->name));
	drv->id = gb_next_driver_id++;
	drv->image_size = meta.size_of_image;
	drv->entry_rva = meta.entry_rva;
	drv->exception_rva = meta.exception_rva;
	drv->exception_size = meta.exception_size;
	drv->has_rwx_sections = meta.has_rwx_sections;
	drv->image_base = drv->drv_obj
		? gb_image_alloc(meta.size_of_image, &drv->image_pages, &drv->image_nr_pages)
		: NULL;
	if (!drv->image_base ||
	    gb_pe_map_sections(raw, ent->image_size, drv->image_base, meta.size_of_image) ||
	    gb_pe_apply_relocations(drv->image_base, meta.size_of_image, meta.preferred_base,
				    (u64)(uintptr_t)drv->image_base) ||
	    gb_gs_fixup_image(drv->image_base, meta.size_of_image,
			      gb_image_gs_stubs(drv->image_base, meta.size_of_image),
			      drv->name) < 0 ||
	    gb_setup_driver_names(drv)) {
		pr_err("glassbone: mapping '%s' failed\n", ent->name);
		free_driver_locked(drv);
		return NULL;
	}
	gb_pe_init_security_cookie(drv->image_base, meta.size_of_image,
				   (u64)(uintptr_t)drv->image_base, get_random_u64());
	drv->drv_obj->Type = 4; /* IO_TYPE_DRIVER */
	drv->drv_obj->Size = sizeof(*drv->drv_obj);
	drv->drv_obj->DriverStart = drv->image_base;
	drv->drv_obj->DriverSize = drv->image_size;
	drv->drv_obj->DriverInit = (PDRIVER_INITIALIZE)((u8 *)drv->image_base + drv->entry_rva);
	drv->drv_obj->gb_private = drv;
	return drv;
}

struct gb_set_ctx {
	struct gb_loaded_driver       **drvs;
	u32                             count;
	const struct gb_image_alias    *aliases;
	u32                             alias_count;
	char                           *report;
	u32                             report_len;
	u32                             report_used;
	u32                             missing;
};

static void *gb_image_export(const struct gb_loaded_driver *drv, const char *sym)
{
	unsigned long ord;

	if (sym[0] == '#')
		return kstrtoul(sym + 1, 10, &ord) ? NULL :
			gb_pe_find_export_ordinal(drv->image_base, drv->image_size, (u32)ord);
	return gb_pe_find_export(drv->image_base, drv->image_size, sym);
}

/*
 * An API-set extension the installation has no host for (e.g. ext-ms-win-ntos-ksr on a
 * SKU without kernel soft restart). Drivers test such extensions for presence before use
 * (ApiSetQueryApiSetPresence / ...IsPresent); calls that still arrive fail cleanly.
 */
static NTSTATUS NTAPI gb_api_set_absent(void)
{
	return (NTSTATUS)0xC00000BBU; /* STATUS_NOT_SUPPORTED */
}

#define GB_MAX_FORWARD_DEPTH 4

struct gb_apiset_rec {
	struct list_head list;
	char             from[GLASSBONE_MAX_NAME];
	char             to[GLASSBONE_MAX_NAME];
};
static LIST_HEAD(gb_apiset_recs);
static u8 *gb_apiset_schema;
static u32 gb_apiset_schema_len;

static u32 gb_apiset_u32(const u8 *buf, u32 len, u32 off)
{
	__le32 v;

	if (off > len || len - off < sizeof(v))
		return 0;
	memcpy(&v, buf + off, sizeof(v));
	return le32_to_cpu(v);
}

static u16 gb_apiset_u16(const u8 *buf, u32 len, u32 off)
{
	__le16 v;

	if (off > len || len - off < sizeof(v))
		return 0;
	memcpy(&v, buf + off, sizeof(v));
	return le16_to_cpu(v);
}

/*
 * Parse the Windows installation's System32/apisetschema.dll (.apiset v6 section)
 * so RtlIsApiSetImplemented answers authentically for both kernel-mode and
 * user-mode API-set contracts (e.g. ext-ms-win-composition-init-l1-1-0 -> dwminit.dll).
 */
int gb_host_load_apiset_schema(const char *system_root)
{
	static const char *const rels[] = {
		"System32/apisetschema.dll",
		"system32/apisetschema.dll",
	};
	char *path;
	struct file *filp = NULL;
	loff_t fsz, pos = 0;
	u8 *raw = NULL, *sec_copy = NULL, *old_buf = NULL;
	const struct pe_dos_header *dos;
	const struct pe_file_header *fh;
	const struct pe_section_header *sh;
	u32 lfanew, nsec, opt_sz, sec_off, i, copy_len = 0, raw_off = 0, ver = 0, cnt = 0;
	unsigned long flags;
	ssize_t nread;

	if (!system_root || !system_root[0])
		return -EINVAL;
	path = kmalloc(640, GFP_KERNEL);
	if (!path)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(rels); i++) {
		snprintf(path, 640, "%s/%s", system_root, rels[i]);
		filp = filp_open(path, O_RDONLY | O_LARGEFILE, 0);
		if (!IS_ERR(filp))
			break;
		filp = NULL;
	}
	kfree(path);
	if (!filp)
		return -ENOENT;

	fsz = i_size_read(file_inode(filp));
	if (fsz < sizeof(*dos) || fsz > 4 * 1024 * 1024) {
		filp_close(filp, NULL);
		return -EINVAL;
	}
	raw = vmalloc((size_t)fsz);
	if (!raw) {
		filp_close(filp, NULL);
		return -ENOMEM;
	}
	nread = kernel_read(filp, raw, (size_t)fsz, &pos);
	filp_close(filp, NULL);
	if (nread != (ssize_t)fsz) {
		vfree(raw);
		return -EIO;
	}

	dos = (const struct pe_dos_header *)raw;
	if (dos->e_magic != PE_DOS_SIGNATURE) {
		vfree(raw);
		return -EINVAL;
	}
	lfanew = dos->e_lfanew;
	if (lfanew > (u32)fsz || (u32)fsz - lfanew < 4 + sizeof(*fh)) {
		vfree(raw);
		return -EINVAL;
	}
	if (gb_apiset_u32(raw, (u32)fsz, lfanew) != PE_NT_SIGNATURE) {
		vfree(raw);
		return -EINVAL;
	}
	fh = (const struct pe_file_header *)(raw + lfanew + 4);
	nsec = fh->NumberOfSections;
	opt_sz = fh->SizeOfOptionalHeader;
	sec_off = lfanew + 4 + sizeof(*fh) + opt_sz;
	if (nsec > 96 || sec_off > (u32)fsz || ((u32)fsz - sec_off) / sizeof(*sh) < nsec) {
		vfree(raw);
		return -EINVAL;
	}

	for (i = 0; i < nsec; i++) {
		sh = (const struct pe_section_header *)(raw + sec_off + i * sizeof(*sh));
		if (memcmp(sh->Name, ".apiset", 7) == 0 && (sh->Name[7] == '\0')) {
			raw_off = sh->PointerToRawData;
			copy_len = sh->SizeOfRawData;
			if (sh->VirtualSize && sh->VirtualSize < copy_len)
				copy_len = sh->VirtualSize;
			break;
		}
	}
	if (!copy_len || copy_len < 28 || raw_off > (u32)fsz || (u32)fsz - raw_off < copy_len) {
		vfree(raw);
		return -ENOENT;
	}

	ver = gb_apiset_u32(raw + raw_off, copy_len, 0);
	cnt = gb_apiset_u32(raw + raw_off, copy_len, 12);
	if (ver != 6) {
		vfree(raw);
		return -EPROTONOSUPPORT;
	}

	sec_copy = kvzalloc(copy_len, GFP_KERNEL);
	if (!sec_copy) {
		vfree(raw);
		return -ENOMEM;
	}
	memcpy(sec_copy, raw + raw_off, copy_len);
	vfree(raw);

	spin_lock_irqsave(&gb_registry_lock, flags);
	old_buf = gb_apiset_schema;
	gb_apiset_schema = sec_copy;
	gb_apiset_schema_len = copy_len;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	kvfree(old_buf);

	pr_info("glassbone: loaded apisetschema.dll v%u (%u entries, %u bytes)\n",
		ver, cnt, copy_len);
	return 0;
}

u32 gb_host_apiset_schema_bytes(void)
{
	return READ_ONCE(gb_apiset_schema_len);
}

const void *gb_host_get_apiset_schema(void)
{
	return READ_ONCE(gb_apiset_schema);
}

/* Whether an image stands behind the contract; @host gets its name. *@matched_out: the installation knows the contract */
static bool gb_apiset_schema_lookup_locked(const char *contract, bool *matched_out, char *host, size_t room)
{
	const u8 *sec = gb_apiset_schema;
	u32 slen = gb_apiset_schema_len;
	u32 count, entry_off, i;
	size_t clen, hlen;

	*matched_out = false;
	host[0] = '\0';
	if (!sec || slen < 28)
		return false;

	clen = strlen(contract);
	if (clen >= 4 && strncasecmp(contract + clen - 4, ".dll", 4) == 0)
		clen -= 4;
	/* ApiSet v6 hashes up to the last hyphen (excluding the minor revision). */
	hlen = clen;
	for (i = (u32)clen; i > 0; i--) {
		if (contract[i - 1] == '-') {
			hlen = i - 1;
			break;
		}
	}
	if (hlen == 0)
		return false;

	count = gb_apiset_u32(sec, slen, 12);
	entry_off = gb_apiset_u32(sec, slen, 16);
	for (i = 0; i < count; i++) {
		u32 e = entry_off + i * 24;
		u32 name_off, name_len, hashed_len, val_off, val_cnt;
		u32 elen, k;
		bool eq = true;

		if (e > slen || slen - e < 24)
			break;
		name_off = gb_apiset_u32(sec, slen, e + 4);
		name_len = gb_apiset_u32(sec, slen, e + 8);
		hashed_len = gb_apiset_u32(sec, slen, e + 12);
		val_off = gb_apiset_u32(sec, slen, e + 16);
		val_cnt = gb_apiset_u32(sec, slen, e + 20);
		if (hashed_len > name_len)
			hashed_len = name_len;
		elen = hashed_len / 2;
		if (elen != hlen || name_off > slen || slen - name_off < hashed_len)
			continue;
		for (k = 0; k < elen; k++) {
			u16 ch = gb_apiset_u16(sec, slen, name_off + k * 2);

			if (ch >= 128 || tolower((unsigned char)ch) !=
					 tolower((unsigned char)contract[k])) {
				eq = false;
				break;
			}
		}
		if (!eq)
			continue;

		*matched_out = true;
		if (val_cnt == 0)
			return false;
		{
			u32 chosen = val_off, j, host_len;

			for (j = 0; j < val_cnt; j++) {
				u32 v = val_off + j * 20;

				if (v > slen || slen - v < 20)
					break;
				if (gb_apiset_u32(sec, slen, v + 8) == 0) {
					chosen = v;
					break;
				}
			}
			if (chosen > slen || slen - chosen < 20)
				return false;
			host_len = gb_apiset_u32(sec, slen, chosen + 16) / sizeof(u16);
			for (j = 0; j < host_len && j + 1 < room; j++)
				host[j] = (char)gb_apiset_u16(sec, slen, gb_apiset_u32(sec, slen, chosen + 12) + j * 2);
			host[j] = '\0';
			return host_len > 0;
		}
	}
	return false;
}

static void gb_host_record_aliases(const struct gb_image_alias *aliases, u32 count)
{
	u32 i;
	unsigned long flags;

	for (i = 0; i < count; i++) {
		struct gb_apiset_rec *rec, *it;
		bool exists = false;

		if (!aliases[i].from[0] || !aliases[i].to[0])
			continue;
		spin_lock_irqsave(&gb_registry_lock, flags);
		list_for_each_entry(it, &gb_apiset_recs, list) {
			if (strcasecmp(it->from, aliases[i].from) == 0) {
				strscpy(it->to, aliases[i].to, sizeof(it->to));
				exists = true;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (exists)
			continue;
		rec = kzalloc(sizeof(*rec), GFP_KERNEL);
		if (!rec)
			continue;
		strscpy(rec->from, aliases[i].from, sizeof(rec->from));
		strscpy(rec->to, aliases[i].to, sizeof(rec->to));
		spin_lock_irqsave(&gb_registry_lock, flags);
		list_add_tail(&rec->list, &gb_apiset_recs);
		spin_unlock_irqrestore(&gb_registry_lock, flags);
	}
}

bool gb_host_apiset_host(const char *contract, char *host, size_t room)
{
	unsigned long flags;
	bool known;

	spin_lock_irqsave(&gb_registry_lock, flags);
	gb_apiset_schema_lookup_locked(contract, &known, host, room);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return known;
}

bool gb_host_is_apiset_implemented(const char *contract)
{
	struct gb_apiset_rec *rec;
	struct gb_loaded_driver *drv;
	char host[GLASSBONE_MAX_NAME] = "";
	char with_dll[GLASSBONE_MAX_NAME];
	unsigned long flags;
	bool found = false, schema_matched = false;

	if (!contract || !contract[0])
		return false;
	snprintf(with_dll, sizeof(with_dll), "%s.dll", contract);

	spin_lock_irqsave(&gb_registry_lock, flags);
	found = gb_apiset_schema_lookup_locked(contract, &schema_matched, host, sizeof(host));
	if (schema_matched) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		return found;
	}
	list_for_each_entry(rec, &gb_apiset_recs, list) {
		if (strcasecmp(rec->from, contract) == 0 ||
		    strcasecmp(rec->from, with_dll) == 0) {
			strscpy(host, rec->to, sizeof(host));
			break;
		}
	}
	if (host[0]) {
		list_for_each_entry(drv, &gb_drivers, list) {
			if (strcasecmp(drv->name, host) == 0) {
				found = true;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return found;
}

/* The image named host, from the set or the loaded drivers. */
static struct gb_loaded_driver *gb_set_find_image(struct gb_set_ctx *sc, const char *host)
{
	struct gb_loaded_driver *drv, *res = NULL;
	unsigned long flags;
	u32 i;

	for (i = 0; i < sc->count; i++) {
		if (sc->drvs[i] && strcasecmp(sc->drvs[i]->name, host) == 0)
			return sc->drvs[i];
	}
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		if (strcasecmp(drv->name, host) == 0) {
			res = drv;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return res;
}

static void *gb_set_resolve_depth(struct gb_set_ctx *sc, const char *module, const char *sym,
				  int depth)
{
	struct gb_loaded_driver *img;
	const char *host = module;
	const char *fwd, *dot;
	char fwd_mod[GLASSBONE_MAX_NAME];
	void *fn;
	u32 i;

	for (i = 0; i < sc->alias_count; i++) {
		if (strcasecmp(sc->aliases[i].from, module) == 0) {
			host = sc->aliases[i].to;
			if (host[0] == '\0')
				return (void *)gb_api_set_absent;
			break;
		}
	}
	img = gb_set_find_image(sc, host);
	if (!img)
		return gb_lookup_nt_export(host, sym);
	fn = gb_image_export(img, sym);
	if (fn || sym[0] == '#' || depth >= GB_MAX_FORWARD_DEPTH)
		return fn;
	/* Export forwarders ("win32k.DxDdGetDxgkWin32kInterface") name a kernel module. */
	fwd = gb_pe_find_forwarder(img->image_base, img->image_size, sym);
	dot = fwd ? strchr(fwd, '.') : NULL;
	if (!dot || (size_t)(dot - fwd) + sizeof(".sys") > sizeof(fwd_mod))
		return NULL;
	snprintf(fwd_mod, sizeof(fwd_mod), "%.*s.sys", (int)(dot - fwd), fwd);
	if (gb_set_find_image(sc, fwd_mod))
		return gb_set_resolve_depth(sc, fwd_mod, dot + 1, depth + 1);
	snprintf(fwd_mod, sizeof(fwd_mod), "%.*s.dll", (int)(dot - fwd), fwd);
	fn = gb_set_resolve_depth(sc, fwd_mod, dot + 1, depth + 1);
	if (fn)
		return fn;
	snprintf(fwd_mod, sizeof(fwd_mod), "%.*s.exe", (int)(dot - fwd), fwd);
	return gb_set_resolve_depth(sc, fwd_mod, dot + 1, depth + 1);
}

/* Bind an import: the set's images, then loaded drivers, then the emulated kernel. */
static void *gb_set_resolve(const char *module, const char *sym, void *ctx)
{
	return gb_set_resolve_depth(ctx, module, sym, 0);
}

static bool gb_set_note_missing(const char *module, const char *sym, void *ctx)
{
	struct gb_set_ctx *sc = ctx;
	int n;

	sc->missing++;
	if (sc->report && sc->report_used < sc->report_len) {
		n = snprintf(sc->report + sc->report_used, sc->report_len - sc->report_used,
			     "%s!%s\n", module, sym);
		if (n > 0)
			sc->report_used = min_t(u32, sc->report_used + (u32)n, sc->report_len);
	}
	return true;
}

/* ---------------- Root PnP Manager for PnP Drivers ---------------- */

static bool gb_pnp_root_drv_ready;

static NTSTATUS NTAPI gb_pnp_root_dispatch_pnp(PDEVICE_OBJECT dev, PIRP irp)
{
	PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation;
	NTSTATUS st = irp->IoStatus.Status;

	(void)dev;
	if (!sl) {
		irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
		gb_nt_complete_request(irp, IO_NO_INCREMENT);
		return STATUS_INVALID_DEVICE_REQUEST;
	}

	switch (sl->MinorFunction) {
	case IRP_MN_START_DEVICE:
	case IRP_MN_STOP_DEVICE:
	case IRP_MN_QUERY_REMOVE_DEVICE:
	case IRP_MN_REMOVE_DEVICE:
	case IRP_MN_SURPRISE_REMOVAL:
	case IRP_MN_QUERY_RESOURCES:
	case IRP_MN_QUERY_RESOURCE_REQUIREMENTS:
	case IRP_MN_FILTER_RESOURCE_REQUIREMENTS:
		st = STATUS_SUCCESS;
		break;
	case IRP_MN_QUERY_CAPABILITIES:
	{
		u8 *caps = (u8 *)sl->Parameters.Others.Arg1;

		if (caps)
			*(u32 *)(caps + 4) |= (1U << 6); /* SilentInstall */
		st = STATUS_SUCCESS;
		break;
	}
	case IRP_MN_QUERY_PNP_DEVICE_STATE:
		irp->IoStatus.Information = 0;
		st = STATUS_SUCCESS;
		break;
	case IRP_MN_QUERY_BUS_INFORMATION:
	{
		u8 *bi = gb_nt_pool_alloc(24, 0x49426E50U, true);

		if (bi) {
			static const u8 root_guid[16] = {
				0xc8, 0xeb, 0xdf, 0xc8, 0x05, 0x62, 0xd0, 0x11,
				0x9b, 0x05, 0x00, 0xa0, 0xc9, 0x11, 0xe8, 0xc3
			};
			memcpy(bi, root_guid, 16);
			*(u32 *)(bi + 16) = 0;
			*(u32 *)(bi + 20) = 0;
			irp->IoStatus.Information = (ULONG_PTR)bi;
			st = STATUS_SUCCESS;
		} else {
			st = STATUS_INSUFFICIENT_RESOURCES;
		}
		break;
	}
	case IRP_MN_QUERY_INTERFACE:
		st = STATUS_NOT_SUPPORTED;
		break;
	default:
		break;
	}

	irp->IoStatus.Status = st;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: RootPDO PnP minor=0x%02x -> 0x%08x\n",
			sl->MinorFunction, (u32)st);
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static NTSTATUS NTAPI gb_pnp_root_dispatch_power(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	irp->IoStatus.Status = STATUS_SUCCESS;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_pnp_root_dispatch_default(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	irp->IoStatus.Status = STATUS_SUCCESS;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

static void gb_pnp_init_root_driver(void)
{
	int i;

	if (gb_pnp_root_drv_ready)
		return;
	memset(&gb_pnp_root_drv, 0, sizeof(gb_pnp_root_drv));
	gb_pnp_root_drv.Type = 4; /* IO_TYPE_DRIVER */
	gb_pnp_root_drv.Size = sizeof(gb_pnp_root_drv);
	for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
		gb_pnp_root_drv.MajorFunction[i] = gb_pnp_root_dispatch_default;
	gb_pnp_root_drv.MajorFunction[IRP_MJ_PNP] = gb_pnp_root_dispatch_pnp;
	gb_pnp_root_drv.MajorFunction[IRP_MJ_POWER] = gb_pnp_root_dispatch_power;
	gb_pnp_root_drv_ready = true;
}

static NTSTATUS gb_pnp_send_sync_irp(PDEVICE_OBJECT top, UCHAR minor, PVOID arg1, PIO_STATUS_BLOCK iosb_out);

static void gb_pnp_start_root_device(struct gb_loaded_driver *drv)
{
	PDRIVER_ADD_DEVICE add_dev;
	DEVICE_OBJECT *pdo, *top;
	NTSTATUS st;

	if (!drv || !drv->drv_obj || !drv->drv_obj->DriverExtension)
		return;
	add_dev = drv->drv_obj->DriverExtension->AddDevice;
	if (!add_dev || drv->pnp_pdo)
		return;

	gb_pnp_init_root_driver();

	st = gb_host_register_device(&gb_pnp_root_drv, 0, NULL, 0x22, 0, 0, &pdo);
	if (!NT_SUCCESS(st))
		return;
	pdo->Flags = DO_BUS_ENUMERATED_DEVICE | DO_POWER_PAGABLE;
	pdo->DeviceExtension = drv;
	drv->pnp_pdo = pdo;

	pr_info("glassbone: PnP AddDevice('%s', pdo=%px)\n", drv->name, pdo);
	st = (NTSTATUS)gb_win64_call2_catch((void *)add_dev,
					    (u64)(uintptr_t)drv->drv_obj,
					    (u64)(uintptr_t)pdo);
	pr_info("glassbone: PnP AddDevice('%s') -> 0x%08x (attached=%px)\n",
		drv->name, (u32)st, pdo->AttachedDevice);
	if (!NT_SUCCESS(st) || !pdo->AttachedDevice)
		return;

	top = pdo;
	while (top->AttachedDevice)
		top = top->AttachedDevice;

	pr_info("glassbone: PnP START_DEVICE('%s', fdo=%px)\n", drv->name, top);
	st = gb_pnp_send_sync_irp(top, IRP_MN_START_DEVICE, NULL, NULL);
	pr_info("glassbone: PnP START_DEVICE('%s') -> 0x%08x\n", drv->name, (u32)st);
}

struct gb_pnp_child_rec {
	struct list_head list;
	PDEVICE_OBJECT   pdo; /* with the reference that its bus has given for the devnode */
	PDEVICE_OBJECT   bus;
	bool             attached;
	char             ids[256];
};

struct gb_pnp_rel_work {
	struct work_struct work;
	PDEVICE_OBJECT     pdo;
	ULONG              type;
};

struct gb_device_relations {
	ULONG Count;
	GB_ONE_OR_MORE(PDEVICE_OBJECT, Objects);
};

static struct workqueue_struct *gb_pnp_wq;
static DEFINE_MUTEX(gb_pnp_child_lock);
static LIST_HEAD(gb_pnp_started_children);
static LIST_HEAD(gb_pnp_gone_children); /* their buses no longer report them; each before the device it was connected to */
static atomic_t gb_pnp_unloading = ATOMIC_INIT(0);
/*
 * Bus-relations enumeration queued but not finished. A work item may queue
 * more (child FDOs invalidating their own relations) before it drops its own
 * count, so 0 means the device tree has settled.
 */
static atomic_t gb_pnp_pending = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(gb_pnp_idle_wq);
static struct task_struct *gb_pnp_worker;

static void gb_pnp_work_done(void)
{
	if (atomic_dec_and_test(&gb_pnp_pending))
		wake_up_all(&gb_pnp_idle_wq);
}

/*
 * NT enumerates the devices present at boot in IoInitSystem, before smss
 * starts any session. Session csrss.exe NtUserInitialize lets win32k and
 * dxgkrnl walk every display adapter and its children, so it must not run
 * while one of them is still mid-enumeration. Returns false on timeout.
 */
bool gb_host_pnp_wait_idle(unsigned int timeout_ms)
{
	if (READ_ONCE(gb_pnp_worker) == current)
		return false; /* waiting on ourselves would only burn the timeout */
	return wait_event_killable_timeout(gb_pnp_idle_wq,
		atomic_read(&gb_pnp_pending) == 0 || atomic_read(&gb_pnp_unloading),
		msecs_to_jiffies(timeout_ms)) > 0;
}

/* Nobody limits how long a driver takes to start a device. */
static NTSTATUS gb_pnp_send_sync_irp(PDEVICE_OBJECT top, UCHAR minor, PVOID arg1,
				     PIO_STATUS_BLOCK iosb_out)
{
	PIO_STACK_LOCATION next_sl;
	NTSTATUS st;
	PIRP irp;

	if (!top)
		return STATUS_INVALID_PARAMETER;
	irp = gb_nt_alloc_irp((CCHAR)(top->StackSize + 1));
	if (!irp)
		return STATUS_INSUFFICIENT_RESOURCES;
	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = IRP_MJ_PNP;
	next_sl->MinorFunction = minor;
	next_sl->Parameters.Others.Arg1 = arg1;
	st = gb_nt_call_driver_and_wait(top, irp);
	if (iosb_out)
		*iosb_out = irp->IoStatus;
	gb_nt_free_irp(irp);
	return st;
}

static void gb_pnp_driver_svc_name(const struct gb_loaded_driver *drv,
				   char *out, size_t out_sz)
{
	const char *dot;
	size_t n;

	if (!drv || !out || out_sz == 0)
		return;
	dot = strrchr(drv->name, '.');
	n = dot ? (size_t)(dot - drv->name) : strlen(drv->name);
	if (n >= out_sz)
		n = out_sz - 1;
	memcpy(out, drv->name, n);
	out[n] = '\0';
}

/*
 * Query HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Start.
 * Returns SERVICE_BOOT_START (0) / SERVICE_SYSTEM_START (1) / SERVICE_DEMAND_START (3),
 * or 1 if the key/value is absent (e.g. test drivers without a registry service entry).
 */
static u32 gb_pnp_service_start_type(const struct gb_loaded_driver *drv)
{
	static const WCHAR start_w[] = { 'S', 't', 'a', 'r', 't' };
	char svc[64], path_a[192];
	WCHAR path_w[192];
	HANDLE kh = NULL;
	u8 buf[32];
	u32 needed = 0, start_val = 1;
	int n;

	gb_pnp_driver_svc_name(drv, svc, sizeof(svc));
	if (!svc[0])
		return 1;
	snprintf(path_a, sizeof(path_a),
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s", svc);
	n = gb_ascii_to_utf16(path_a, path_w, ARRAY_SIZE(path_w) - 1);
	if (n <= 0)
		return 1;
	if (!NT_SUCCESS(gb_cm_open_key(NULL, path_w, (size_t)n, 0x00000240U, &kh)))
		return 1;
	if (NT_SUCCESS(gb_cm_query_value(kh, start_w, 5, 2 /* KeyValuePartialInformation */,
					 buf, sizeof(buf), &needed)) &&
	    needed >= 16) {
		u32 dlen = *(u32 *)(buf + 8);

		if (dlen == 4)
			start_val = *(u32 *)(buf + 12);
	}
	gb_ob_close_handle(kh);
	return start_val;
}

static bool gb_ascii_contains_ci(const char *hay, const char *needle)
{
	size_t nlen;
	const char *p;

	if (!hay || !needle || !needle[0])
		return false;
	nlen = strlen(needle);
	for (p = hay; *p; p++) {
		if (strncasecmp(p, needle, nlen) == 0)
			return true;
	}
	return false;
}

/* BUS_QUERY_ID_TYPE */
#define GB_ID_DEVICE    0U
#define GB_ID_HARDWARE  1U /* a list */
#define GB_ID_INSTANCE  3U

/* One of a child's ids; a list becomes words. Returns its length, 0 when the bus driver has none. */
static size_t gb_pnp_query_child_id(PDEVICE_OBJECT child, ULONG id_type, char *out, size_t out_sz)
{
	const bool multi = id_type == GB_ID_HARDWARE;
	IO_STATUS_BLOCK iosb = {};
	const WCHAR *w;
	size_t pos = 0;
	NTSTATUS st;

	out[0] = '\0';
	st = gb_pnp_send_sync_irp(child, IRP_MN_QUERY_ID, (PVOID)(uintptr_t)id_type, &iosb);
	if (!NT_SUCCESS(st) || !iosb.Information)
		return 0;
	w = (const WCHAR *)(uintptr_t)iosb.Information;
	while (pos + 1 < out_sz) {
		WCHAR c = *w++;

		if (c == 0) {
			if (!multi || *w == 0)
				break;
			out[pos++] = ' ';
			continue;
		}
		out[pos++] = (c < 0x80) ? (char)c : '?';
	}
	out[pos] = '\0';
	gb_nt_pool_free((void *)(uintptr_t)iosb.Information);
	return pos;
}

static void gb_pnp_query_child_ids(PDEVICE_OBJECT child, char *out, size_t out_sz)
{
	size_t pos = gb_pnp_query_child_id(child, GB_ID_DEVICE, out, out_sz);

	if (pos > 0 && pos + 2 < out_sz) {
		out[pos++] = ' ';
		out[pos] = '\0';
	}
	gb_pnp_query_child_id(child, GB_ID_HARDWARE, out + pos, out_sz - pos);
}

/* DEVICE_CAPABILITIES */
#define GB_CAPS_SIZE         0x40U
#define GB_CAPS_VERSION      1U
/* The flags LockSupported to HardwareDisabled are those of CM_DEVCAP, two bits further */
#define GB_CAPS_TO_DEVCAP(flags) (((flags) >> 2) & 0xFFU)
#define GB_CAPS_NO_DISPLAY_IN_UI BIT(17)

/* The name that the whole system knows the child by */
static void gb_pnp_name_child(PDEVICE_OBJECT parent, PDEVICE_OBJECT child)
{
	struct {
		u16 size;
		u16 version;
		u32 flags;
		u32 address;
		u32 ui_number;
		u8  rest[GB_CAPS_SIZE - 16];
	} caps = { .size = GB_CAPS_SIZE, .version = GB_CAPS_VERSION, .address = ~0U, .ui_number = ~0U };
	char id[96], number[64];
	NTSTATUS st;

	BUILD_BUG_ON(sizeof(caps) != GB_CAPS_SIZE);
	if (!gb_pnp_query_child_id(child, GB_ID_DEVICE, id, sizeof(id)) ||
	    !gb_pnp_query_child_id(child, GB_ID_INSTANCE, number, sizeof(number)))
		return;
	st = gb_pnp_send_sync_irp(child, IRP_MN_QUERY_CAPABILITIES, &caps, NULL);
	if (!NT_SUCCESS(st))
		caps.flags = 0;
	gb_devnode_name_child(child, parent, id, number, GB_CAPS_TO_DEVCAP(caps.flags),
			      caps.flags & GB_CAPS_NO_DISPLAY_IN_UI ? GB_DEVNODE_HIDDEN : 0);
}

bool gb_host_child_pdo_hwids(PDEVICE_OBJECT pdo, char *out, size_t out_sz)
{
	struct gb_pnp_child_rec *rec;
	bool found = false;

	if (!pdo || !out || out_sz == 0)
		return false;
	out[0] = '\0';
	mutex_lock(&gb_pnp_child_lock);
	list_for_each_entry(rec, &gb_pnp_started_children, list) {
		if (rec->pdo == pdo && rec->ids[0]) {
			strscpy(out, rec->ids, out_sz);
			found = true;
			break;
		}
	}
	mutex_unlock(&gb_pnp_child_lock);
	return found;
}

static struct gb_loaded_driver *gb_pnp_find_child_driver(const char *ids,
							 struct gb_driver_scope *scope)
{
	struct gb_loaded_driver *drv, *found = NULL;

	if (!ids || !ids[0])
		return NULL;
	mutex_lock(&gb_host_lock);
	list_for_each_entry(drv, &gb_drivers, list) {
		char svc[64];

		if (drv->pnp_pdo || !drv->drv_obj || !drv->drv_obj->DriverExtension ||
		    !drv->drv_obj->DriverExtension->AddDevice)
			continue;
		gb_pnp_driver_svc_name(drv, svc, sizeof(svc));
		if (svc[0] && gb_ascii_contains_ci(ids, svc) && gb_driver_owner_enter(scope, drv)) {
			found = drv;
			break;
		}
	}
	mutex_unlock(&gb_host_lock);
	return found;
}

static bool gb_pnp_attach_and_start_child(PDEVICE_OBJECT child, struct gb_loaded_driver *drv,
					  const char *ids)
{
	PDRIVER_ADD_DEVICE add_dev;
	PDEVICE_OBJECT ctop;
	IO_STATUS_BLOCK ciosb;
	NTSTATUS st;

	if (!child || !drv || !drv->drv_obj || !drv->drv_obj->DriverExtension)
		return false;
	add_dev = drv->drv_obj->DriverExtension->AddDevice;
	if (!add_dev)
		return false;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone: PnP child AddDevice('%s', pdo=%px, ids='%s')\n",
			drv->name, child, ids ? ids : "");
	st = (NTSTATUS)gb_win64_call2_catch((void *)add_dev,
					    (u64)(uintptr_t)drv->drv_obj,
					    (u64)(uintptr_t)child);
	pr_info("glassbone: PnP child AddDevice('%s', pdo=%px) -> 0x%08x (attached=%px)\n",
		drv->name, child, (u32)st, child->AttachedDevice);
	if (!NT_SUCCESS(st) || !child->AttachedDevice)
		return false;

	ctop = child;
	while (ctop->AttachedDevice)
		ctop = ctop->AttachedDevice;
	memset(&ciosb, 0, sizeof(ciosb));
	st = gb_pnp_send_sync_irp(ctop, IRP_MN_START_DEVICE, NULL, &ciosb);
	pr_info("glassbone: PnP child START_DEVICE('%s', pdo=%px top=%px) -> 0x%08x\n",
		drv->name, child, ctop, (u32)st);
	return true;
}

static void gb_pnp_attach_existing_children(struct gb_loaded_driver *drv)
{
	struct gb_pnp_child_rec *rec;
	PDEVICE_OBJECT matches[4];
	char match_ids[4][96];
	size_t n = 0, i;
	char svc[64];

	gb_pnp_driver_svc_name(drv, svc, sizeof(svc));
	if (!svc[0])
		return;

	mutex_lock(&gb_pnp_child_lock);
	list_for_each_entry(rec, &gb_pnp_started_children, list) {
		if (!rec->attached && gb_ascii_contains_ci(rec->ids, svc) &&
		    n < ARRAY_SIZE(matches)) {
			rec->attached = true;
			matches[n] = rec->pdo;
			strscpy(match_ids[n], rec->ids, sizeof(match_ids[n]));
			n++;
		}
	}
	mutex_unlock(&gb_pnp_child_lock);

	for (i = 0; i < n; i++)
		gb_pnp_attach_and_start_child(matches[i], drv, match_ids[i]);
}

static PDEVICE_OBJECT gb_pnp_top_of(PDEVICE_OBJECT device)
{
	while (device->AttachedDevice)
		device = device->AttachedDevice;
	return device;
}

/* NULL when the child is known. A new one keeps the reference that comes with it. */
static struct gb_pnp_child_rec *gb_pnp_register_child(PDEVICE_OBJECT bus, PDEVICE_OBJECT child)
{
	struct gb_pnp_child_rec *rec;

	mutex_lock(&gb_pnp_child_lock);
	list_for_each_entry(rec, &gb_pnp_started_children, list) {
		if (rec->pdo == child) {
			mutex_unlock(&gb_pnp_child_lock);
			return NULL;
		}
	}
	rec = kzalloc(sizeof(*rec), GFP_KERNEL);
	if (rec) {
		rec->pdo = child;
		rec->bus = bus;
		list_add_tail(&rec->list, &gb_pnp_started_children);
	}
	mutex_unlock(&gb_pnp_child_lock);
	return rec;
}

/* NULL: of all drivers */
static void gb_pnp_forget_children_of(const DRIVER_OBJECT *driver)
{
	struct list_head *const lists[] = { &gb_pnp_started_children, &gb_pnp_gone_children };
	struct gb_pnp_child_rec *rec, *next;
	LIST_HEAD(old);
	size_t i;

	mutex_lock(&gb_pnp_child_lock);
	for (i = 0; i < ARRAY_SIZE(lists); i++)
		list_for_each_entry_safe(rec, next, lists[i], list)
			if (!driver || rec->pdo->DriverObject == driver)
				list_move(&rec->list, &old);
	mutex_unlock(&gb_pnp_child_lock);
	list_for_each_entry_safe(rec, next, &old, list) {
		gb_ob_dereference(rec->pdo);
		kfree(rec);
	}
}

static void gb_pnp_start_new_child(PDEVICE_OBJECT bus, struct gb_pnp_child_rec *rec)
{
	PDEVICE_OBJECT child = rec->pdo;
	struct gb_loaded_driver *fdrv;
	struct gb_driver_scope scope;
	bool attached = false;
	char ids[256];
	NTSTATUS st;

	gb_pnp_query_child_ids(child, ids, sizeof(ids));
	gb_pnp_name_child(bus, child);

	/* The bus driver hears that the child has its place in the tree, before the driver of the child attaches and starts it. */
	st = gb_pnp_send_sync_irp(child, IRP_MN_DEVICE_ENUMERATED, NULL, NULL);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone: PnP DEVICE_ENUMERATED(pdo=%px ids='%s') -> 0x%08x\n", child, ids, (u32)st);

	fdrv = gb_pnp_find_child_driver(ids, &scope);
	mutex_lock(&gb_pnp_child_lock);
	strscpy(rec->ids, ids, sizeof(rec->ids));
	if (rec->attached) {
		mutex_unlock(&gb_pnp_child_lock);
		if (fdrv)
			gb_driver_scope_leave(&scope);
		return;
	}
	if (fdrv)
		rec->attached = true;
	mutex_unlock(&gb_pnp_child_lock);

	if (fdrv) {
		attached = gb_pnp_attach_and_start_child(child, fdrv, ids);
		gb_driver_scope_leave(&scope);
		if (!attached) {
			mutex_lock(&gb_pnp_child_lock);
			rec->attached = false;
			mutex_unlock(&gb_pnp_child_lock);
		}
	}
	if (attached)
		return;
	st = gb_pnp_send_sync_irp(gb_pnp_top_of(child), IRP_MN_START_DEVICE, NULL, NULL);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone: PnP child START_DEVICE(pdo=%px ids='%s') -> 0x%08x\n", child, ids, (u32)st);
}

/* ---- Devices that are pulled out ---- */

static bool gb_pnp_reports(const struct gb_device_relations *rel, PDEVICE_OBJECT child)
{
	ULONG i;

	for (i = 0; i < rel->Count; i++)
		if (rel->Objects[i] == child)
			return true;
	return false;
}

/* Has a program or a driver opened a device of this stack? */
static bool gb_pnp_is_open(PDEVICE_OBJECT device)
{
	for (; device; device = device->AttachedDevice)
		if (atomic_read((atomic_t *)&device->ReferenceCount) > 0)
			return true;
	return false;
}

static struct gb_pnp_child_rec *gb_pnp_next_to_remove(void)
{
	struct gb_pnp_child_rec *rec, *other;

	list_for_each_entry(rec, &gb_pnp_gone_children, list) {
		bool waits = gb_pnp_is_open(rec->pdo);

		list_for_each_entry(other, &gb_pnp_gone_children, list)
			waits |= other->bus == rec->pdo;
		if (!waits)
			return rec;
	}
	return NULL;
}

/* A device goes when it is closed. Its bus driver deletes it with this request. */
static void gb_pnp_remove_gone(struct work_struct *unused)
{
	struct gb_pnp_child_rec *rec;

	for (;;) {
		mutex_lock(&gb_pnp_child_lock);
		smp_mb(); /* the device is in the list, and only then is it asked who has it open; see gb_host_device_closed */
		rec = gb_pnp_next_to_remove();
		if (rec)
			list_del(&rec->list);
		mutex_unlock(&gb_pnp_child_lock);
		if (!rec)
			return;
		gb_pnp_send_sync_irp(gb_pnp_top_of(rec->pdo), IRP_MN_REMOVE_DEVICE, NULL, NULL);
		gb_ob_dereference(rec->pdo);
		kfree(rec);
	}
}

static DECLARE_WORK(gb_pnp_gone_work, gb_pnp_remove_gone);

void gb_host_device_opened(PDEVICE_OBJECT device)
{
	atomic_inc((atomic_t *)&device->ReferenceCount);
}

void gb_host_device_closed(PDEVICE_OBJECT device)
{
	if (atomic_dec_and_test((atomic_t *)&device->ReferenceCount) && !list_empty_careful(&gb_pnp_gone_children) &&
	    !atomic_read(&gb_pnp_unloading))
		queue_work(gb_pnp_wq, &gb_pnp_gone_work);
}

/*
 * What the bus no longer reports has been pulled out, and with it everything that was connected to it. Programs do not find such a
 * device any more from now on, also when somebody still has it open. The same device can come back at once under the same name.
 */
static void gb_pnp_pull_out_missing(PDEVICE_OBJECT bus, const struct gb_device_relations *rel)
{
	struct gb_pnp_child_rec *rec, *next, *parent;
	LIST_HEAD(gone);

	mutex_lock(&gb_pnp_child_lock);
	list_for_each_entry_safe(rec, next, &gb_pnp_started_children, list)
		if (rec->bus == bus && !gb_pnp_reports(rel, rec->pdo))
			list_move(&rec->list, &gone);
	list_for_each_entry_reverse(parent, &gone, list)
		list_for_each_entry_safe(rec, next, &gb_pnp_started_children, list)
			if (rec->bus == parent->pdo)
				list_move(&rec->list, &gone);
	mutex_unlock(&gb_pnp_child_lock);
	if (list_empty(&gone))
		return;

	list_for_each_entry(rec, &gone, list) {
		gb_pnp_send_sync_irp(gb_pnp_top_of(rec->pdo), IRP_MN_SURPRISE_REMOVAL, NULL, NULL);
		gb_dev_iface_unregister_pdo(rec->pdo);
	}
	mutex_lock(&gb_pnp_child_lock);
	list_splice_tail(&gone, &gb_pnp_gone_children);
	mutex_unlock(&gb_pnp_child_lock);
	gb_pnp_remove_gone(NULL);
}

static void gb_pnp_enumerate_bus_relations(PDEVICE_OBJECT pdo)
{
	struct gb_device_relations *rel;
	IO_STATUS_BLOCK iosb = { };
	NTSTATUS st;
	ULONG i;

	st = gb_pnp_send_sync_irp(gb_pnp_top_of(pdo), IRP_MN_QUERY_DEVICE_RELATIONS, NULL, &iosb);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone: PnP QUERY_DEVICE_RELATIONS(pdo=%px) -> 0x%08x info=%px\n", pdo, (u32)st,
			(void *)(uintptr_t)iosb.Information);
	if (!NT_SUCCESS(st) || !iosb.Information)
		return;
	rel = (struct gb_device_relations *)(uintptr_t)iosb.Information;
	gb_pnp_pull_out_missing(pdo, rel);
	for (i = 0; i < rel->Count; i++) {
		struct gb_pnp_child_rec *rec;

		if (!rel->Objects[i])
			continue;
		rec = gb_pnp_register_child(pdo, rel->Objects[i]);
		if (rec)
			gb_pnp_start_new_child(pdo, rec);
		else
			gb_ob_dereference(rel->Objects[i]);
	}
	gb_nt_pool_free(rel);
}

static void gb_pnp_bus_relations_work(struct work_struct *w)
{
	struct gb_pnp_rel_work *rw = container_of(w, struct gb_pnp_rel_work, work);
	PDEVICE_OBJECT pdo = rw->pdo;
	ULONG type = rw->type;

	kfree(rw);
	if (!atomic_read(&gb_pnp_unloading) && pdo && type == 0 /* BusRelations */) {
		WRITE_ONCE(gb_pnp_worker, current);
		gb_pnp_enumerate_bus_relations(pdo);
		WRITE_ONCE(gb_pnp_worker, NULL);
	}
	gb_pnp_work_done();
}

void gb_pnp_invalidate_device_relations(PDEVICE_OBJECT pdo, ULONG type)
{
	struct gb_pnp_rel_work *rw;

	if (atomic_read(&gb_pnp_unloading) || !gb_pnp_wq || !pdo)
		return;
	if (type != 0 /* BusRelations */)
		return;
	rw = kzalloc(sizeof(*rw), GFP_ATOMIC);
	if (!rw)
		return;
	INIT_WORK(&rw->work, gb_pnp_bus_relations_work);
	rw->pdo = pdo;
	rw->type = type;
	atomic_inc(&gb_pnp_pending); /* dropped by the work item itself */
	queue_work(gb_pnp_wq, &rw->work);
}

bool gb_host_pdo_service_name(PDEVICE_OBJECT pdo, char *out, size_t out_sz)
{
	struct gb_loaded_driver *drv;
	const char *dot;
	size_t len, i;

	if (!pdo || !out || out_sz < 2)
		return false;
	if (pdo->DriverObject != &gb_pnp_root_drv || !pdo->DeviceExtension)
		return false;
	drv = (struct gb_loaded_driver *)pdo->DeviceExtension;
	dot = strrchr(drv->name, '.');
	len = dot ? (size_t)(dot - drv->name) : strlen(drv->name);
	if (len >= out_sz)
		len = out_sz - 1;
	for (i = 0; i < len; i++)
		out[i] = drv->name[i];
	out[len] = '\0';
	return len > 0;
}

/* A driver that adds devices gets its own one, or those that wait for it. */
static void gb_pnp_start_driver(struct gb_loaded_driver *drv)
{
	if (!drv->drv_obj || !drv->drv_obj->DriverExtension || !drv->drv_obj->DriverExtension->AddDevice)
		return;
	if (gb_pnp_service_start_type(drv) <= 1U)
		gb_pnp_start_root_device(drv);
	else
		gb_pnp_attach_existing_children(drv);
	/* The next driver or a session of win32k may use these devices at once. */
	if (gb_pnp_wq)
		flush_workqueue(gb_pnp_wq);
}

static void gb_pnp_start_loaded(void *arg)
{
	struct gb_loaded_driver *drv = arg;
	struct gb_driver_scope scope;

	gb_driver_scope_push(&scope, drv, true);
	gb_pnp_start_driver(drv);
	gb_driver_scope_leave(&scope);
}

struct gb_image_start {
	struct gb_loaded_driver *drv;
	void *init;
	bool is_driver; /* else a library of drivers */
	NTSTATUS st;
};

static void gb_start_image(void *arg)
{
	struct gb_image_start *start = arg;
	struct gb_loaded_driver *drv = start->drv;
	struct gb_driver_scope scope;
	void *set_kexp, *add_tbl;

	gb_driver_scope_push(&scope, drv, true);
	if (!start->is_driver) {
		start->st = (NTSTATUS)gb_win64_call2_catch(start->init, (u64)(uintptr_t)&drv->reg_path, 0);
		goto out;
	}
	start->st = (NTSTATUS)gb_win64_call2_catch(start->init, (u64)(uintptr_t)drv->drv_obj, (u64)(uintptr_t)&drv->reg_path);
	if (!NT_SUCCESS(start->st))
		goto out;
	/*
	 * After win32k.sys has started, Windows hands it the functions of the kernel and has it register its table of
	 * system calls. For each session with windows its DriverEntry is called again (gb_host_ensure_win32k_session).
	 */
	set_kexp = gb_pe_find_export(drv->image_base, drv->image_size, "Win32kKernelExportsSet");
	add_tbl = gb_pe_find_export(drv->image_base, drv->image_size, "Win32kSystemTableAdd");
	if (set_kexp)
		gb_w32_register_kernel_exports(set_kexp);
	if (add_tbl) {
		(void)gb_win64_call2_catch(add_tbl, 0, 0);
		WRITE_ONCE(gb_w32_main_drv, drv);
		gb_w32_mark_session_inited(GB_PS_SYSTEM_SESSION, true);
	}
	gb_pnp_start_driver(drv);
out:
	gb_driver_scope_leave(&scope);
}

static void gb_finish_starting(void *unused)
{
	gb_run_late_starts();
	gb_wfp_start();
	gb_wsk_start();
}

int gb_host_load_image_set(struct gb_load_image_set *req,
			   struct gb_image_set_entry *entries,
			   const struct gb_image_alias *aliases,
			   char *report)
{
	struct gb_set_ctx sc = {
		.count = req->entry_count,
		.aliases = aliases,
		.alias_count = req->alias_count,
		.report = report,
		.report_len = req->report_len,
	};
	unsigned long flags;
	u32 i;
	int rc = 0;

	req->failed_index = -1;
	req->missing_count = 0;
	req->report_used = 0;
	sc.drvs = kcalloc(req->entry_count, sizeof(*sc.drvs), GFP_KERNEL);
	if (!sc.drvs)
		return -ENOMEM;

	gb_wmi_start(); /* it is there before the first driver */
	mutex_lock(&gb_host_lock);
	/* 1. Map every image that is not loaded yet. */
	for (i = 0; i < req->entry_count; i++) {
		const u8 *raw = (const u8 *)(uintptr_t)entries[i].image_ptr;

		u32 j;

		entries[i].nt_status = 0;
		if (entries[i].flags && entries[i].flags != GB_IMAGE_CALL_DRIVER_ENTRY &&
			entries[i].flags != GB_IMAGE_CALL_DLL_INITIALIZE) {
			req->failed_index = (s32)i;
			rc = -EINVAL;
			goto discard;
		}
		for (j = 0; j < i; j++) {
			if (!strcasecmp(entries[j].name, entries[i].name)) {
				req->failed_index = (s32)i;
				rc = -EINVAL;
				goto discard;
			}
		}
		if (find_driver_locked(entries[i].name))
			continue;
		sc.drvs[i] = gb_map_set_image(&entries[i], raw);
		if (!sc.drvs[i]) {
			req->failed_index = (s32)i;
			rc = -ENOEXEC;
			goto discard;
		}
		sc.drvs[i]->from_image_set = true;
	}
	/* 2. Bind every import of every new image; collect all that cannot be bound. */
	for (i = 0; i < req->entry_count; i++) {
		int n;

		if (!sc.drvs[i])
			continue;
		n = gb_pe_resolve_imports_ex(sc.drvs[i]->image_base, sc.drvs[i]->image_size,
					     gb_set_resolve, &sc, gb_set_note_missing, &sc);
		if (n < 0) {
			req->failed_index = (s32)i;
			rc = n;
			goto discard;
		}
	}
	req->missing_count = sc.missing;
	req->report_used = sc.report_used;
	if (sc.missing) {
		pr_info("glassbone: image set has %u unresolved imports; nothing loaded\n",
			sc.missing);
		goto discard;
	}
	/* 3. Protect and publish, then initialize in the given order. */
	for (i = 0; i < req->entry_count; i++) {
		if (!sc.drvs[i])
			continue;
		rc = gb_image_protect_wx(sc.drvs[i]->image_base, sc.drvs[i]->image_size);
		if (rc) {
			req->failed_index = (s32)i;
			goto discard;
		}
	}
	for (i = 0; i < req->entry_count; i++) {
		if (!sc.drvs[i])
			continue;
		spin_lock_irqsave(&gb_registry_lock, flags);
		list_add_tail(&sc.drvs[i]->list, &gb_drivers);
		spin_unlock_irqrestore(&gb_registry_lock, flags);
	}
	if (aliases && req->alias_count)
		gb_host_record_aliases(aliases, req->alias_count);
	for (i = 0; i < req->entry_count; i++) {
		struct gb_loaded_driver *drv = find_driver_locked(entries[i].name);
		struct gb_image_start start;
		bool driver_entry = entries[i].flags == GB_IMAGE_CALL_DRIVER_ENTRY;
		void *init = NULL;
		NTSTATUS st = STATUS_SUCCESS;
		bool claimed = false;

		/* Re-resolve after each unlocked call. Reuse only the same image name,
		 * never an alias that happened to match a device name. */
		if (!drv || strcasecmp(drv->name, entries[i].name)) {
			entries[i].nt_status = STATUS_OBJECT_NAME_NOT_FOUND;
			req->failed_index = (s32)i;
			break;
		}
		if (driver_entry && drv->drv_obj && drv->entry_rva)
			init = drv->drv_obj->DriverInit;
		else if (entries[i].flags == GB_IMAGE_CALL_DLL_INITIALIZE && sc.drvs[i])
			init = gb_pe_find_export(drv->image_base, drv->image_size, "DllInitialize");
		spin_lock_irqsave(&gb_registry_lock, flags);
		if (drv->init_flags & GB_DRIVER_INIT_FAILED)
			st = drv->init_status;
		else if (drv->unloading || drv->init_running)
			st = (NTSTATUS)0xc0000184L;
		else if (driver_entry && !init)
			st = (NTSTATUS)0xc000007bL;
		else if (init && !(drv->init_flags & GB_DRIVER_ENTRY_SUCCEEDED)) {
			st = gb_begin_entry_locked(drv, driver_entry);
			claimed = NT_SUCCESS(st);
		}
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (!NT_SUCCESS(st)) {
			entries[i].nt_status = st;
			req->failed_index = (s32)i;
			break;
		}
		if (!claimed)
			continue;
		pr_info("glassbone: initializing '%s' (%s base=%px size=0x%x)\n", drv->name,
			driver_entry ? "DriverEntry" : "DllInitialize",
			drv->image_base, drv->image_size);
		start = (struct gb_image_start){ .drv = drv, .init = init, .is_driver = driver_entry };
		mutex_unlock(&gb_host_lock);
		gb_on_system_worker(gb_start_image, &start);
		mutex_lock(&gb_host_lock);
		st = start.st;
		gb_finish_entry(drv, driver_entry, st);
		entries[i].nt_status = st;
		pr_info("glassbone: '%s' initialization returned 0x%08x\n", drv->name, (u32)st);
		if (!NT_SUCCESS(st)) {
			/* Images stay loaded: the set may be partially usable and is inspectable. */
			req->failed_index = (s32)i;
			break;
		}
	}
	mutex_unlock(&gb_host_lock);
	if (gb_pnp_wq)
		flush_workqueue(gb_pnp_wq);
	gb_nt_flush_boot_work();
	gb_on_system_worker(gb_finish_starting, NULL);
	kfree(sc.drvs);
	return 0;

discard:
	for (i = 0; i < req->entry_count; i++) {
		if (sc.drvs[i])
			free_driver_locked(sc.drvs[i]);
	}
	mutex_unlock(&gb_host_lock);
	kfree(sc.drvs);
	return rc;
}

static NTSTATUS gb_dispatch_single_irp(struct gb_loaded_driver *drv,
				       PDEVICE_OBJECT dev_obj,
				       u8 major_fn,
				       u32 ioctl_code,
				       void **storage,
				       u32 in_len,
				       u32 out_len,
				       struct gb_nt_file_object *file,
				       ULONG_PTR *out_info, bool host_locked);

bool gb_host_can_unload(const char *name)
{
	struct gb_loaded_driver *drv;
	bool can;

	mutex_lock(&gb_host_lock);
	drv = find_driver_locked(name);
	can = drv && drv->drv_obj && drv->drv_obj->DriverUnload;
	mutex_unlock(&gb_host_lock);
	return can;
}

int gb_host_unload_driver(const char *name)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;

	mutex_lock(&gb_host_lock);
	drv = find_driver_locked(name);
	if (!drv) {
		mutex_unlock(&gb_host_lock);
		return -ENOENT;
	}
	spin_lock_irqsave(&gb_registry_lock, flags);
	if (drv->unloading || drv->init_running || drv->active_device_io ||
	    !hlist_empty(&drv->device_requests)) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		mutex_unlock(&gb_host_lock);
		return -EBUSY;
	}
	drv->unloading = true;
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	/* The unload gate includes idle Files as well as in-flight requests.
	 * Only the opener or final descriptor release retires a host file ID.
	 */
	/* A driver whose DriverEntry failed has cleaned up behind itself. Its DriverUnload would find nothing of what it wants to undo. */
	if (drv->drv_obj && drv->drv_obj->DriverUnload && !(drv->init_flags & GB_DRIVER_INIT_FAILED)) {
		pr_info("glassbone: invoking DriverUnload for '%s'\n", drv->name);
		mutex_unlock(&gb_host_lock);
		gb_run_in_system(drv, false, drv->drv_obj->DriverUnload, (u64)(uintptr_t)drv->drv_obj, 0);
		mutex_lock(&gb_host_lock);
	}

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_del(&drv->list);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	free_driver_locked(drv);
	mutex_unlock(&gb_host_lock);
	return 0;
}

/* How many drivers there are. The first ones are in `out`. */
u32 gb_host_list_drivers(struct gb_driver_info *out, u32 room)
{
	struct gb_loaded_driver *drv;
	u32 n = 0;

	mutex_lock(&gb_host_lock);
	list_for_each_entry(drv, &gb_drivers, list) {
		struct gb_driver_info *info;

		if (n++ >= room)
			continue;
		info = &out[n - 1];
		memset(info, 0, sizeof(*info));
		info->driver_id = drv->id;
		info->flags = READ_ONCE(drv->init_flags);
		info->image_size = drv->image_size;
		info->image_base = (u64)(uintptr_t)drv->image_base;
		info->entry_point = (u64)(uintptr_t)((u8 *)drv->image_base + drv->entry_rva);
		info->alloc_count = gb_pool_count_for_driver(drv);
		strscpy(info->name, drv->name, sizeof(info->name));
		if (drv->drv_obj && drv->drv_obj->DeviceObject) {
			struct gb_nt_device *ndev;
			unsigned long flags;

			spin_lock_irqsave(&gb_registry_lock, flags);
			ndev = gb_find_nt_device_locked(drv->drv_obj->DeviceObject);
			if (ndev)
				strscpy(info->device_name, ndev->name, sizeof(info->device_name));
			spin_unlock_irqrestore(&gb_registry_lock, flags);
		}
	}
	mutex_unlock(&gb_host_lock);
	return n;
}

static struct gb_nt_file_object *gb_alloc_file_obj(struct gb_nt_device *ndev,
						    const struct file *opener)
{
	/* The host UAPI opens synchronous, shared read/write files. Use the same
	 * File object and reference rules as driver-originated opens.
	 */
	const struct gb_device_open o = { .access = 0x100003, .share = 3, .options = 0x20, .disposition = 1 };
	struct gb_nt_file_object *fobj, *iter;
	unsigned long flags;
	u32 id;

	fobj = kzalloc(sizeof(*fobj), GFP_KERNEL);
	if (!fobj)
		return NULL;

	fobj->owner = ndev->owner;
	fobj->ndev = ndev;
	refcount_set(&fobj->refs, 1);
	if (!NT_SUCCESS(gb_file_new_device(ndev->dev_obj, &o, ndev->name, "", &fobj->fo))) {
		kfree(fobj);
		return NULL;
	}

	if (!opener)
		return fobj;
	/* Reserve the ID before dispatch without exposing a partially opened
	 * file. At wraparound never alias an outstanding reservation or handle.
	 */
	spin_lock_irqsave(&gb_registry_lock, flags);
	id = gb_next_file_id++;
	if (id == 0 || id > 0x00FFFFFFU) {
		gb_next_file_id = 2;
		id = 1;
	}
	list_for_each_entry(iter, &gb_file_objs, list) {
		if (iter->file_id == id) {
			spin_unlock_irqrestore(&gb_registry_lock, flags);
			gb_file_obj_put(fobj);
			return NULL;
		}
	}
	refcount_inc(&fobj->refs); /* table */
	fobj->opener = opener;
	fobj->file_id = id;
	list_add_tail(&fobj->list, &gb_file_objs);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return fobj;
}

static struct gb_nt_file_object *gb_find_file_obj(const struct file *opener,
						  struct gb_nt_device *ndev,
						  u32 file_id, u32 irp_op)
{
	struct gb_nt_file_object *fobj, *res = NULL;
	unsigned long flags;

	if (file_id == 0)
		return NULL;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(fobj, &gb_file_objs, list) {
		if (fobj->opened && fobj->opener == opener &&
		    fobj->file_id == file_id && fobj->ndev == ndev) {
			if (irp_op == GB_IRP_OP_CLOSE) {
				list_del_init(&fobj->list); /* transfer the table reference */
				fobj->opener = NULL;
			} else {
				if (fobj->retired)
					break;
				if (irp_op == GB_IRP_OP_CLEANUP)
					fobj->retired = true;
				refcount_inc(&fobj->refs);
			}
			res = fobj;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return res;
}

static NTSTATUS gb_finish_file_create(struct gb_nt_file_object *fobj, NTSTATUS st)
{
	unsigned long flags;

	if (NT_SUCCESS(st))
		gb_file_device_opened(fobj->fo);
	spin_lock_irqsave(&gb_registry_lock, flags);
	if (NT_SUCCESS(st) &&
	    gb_find_nt_device_locked(fobj->ndev->dev_obj) != fobj->ndev)
		st = STATUS_NO_SUCH_DEVICE;
	if (NT_SUCCESS(st))
		fobj->opened = true;
	else {
		fobj->opener = NULL;
		list_del_init(&fobj->list);
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (!NT_SUCCESS(st))
		gb_file_obj_put(fobj);
	return st;
}

struct gb_host_io {
	struct gb_driver_request request;
	struct gb_nt_file_object *file;
	PIRP irp;
	PMDL mdl;
	void *deferred_buffer;
};

static NTSTATUS gb_host_cleanup_file(struct gb_nt_file_object *file, bool host_locked)
{
	/* Pending IRPs retain the wrapper and its File. Only the final Ob
	 * reference issues CLOSE, including when CLEANUP itself pends.
	 */
	if (!gb_file_begin_cleanup(file->fo))
		return STATUS_SUCCESS;
	return gb_dispatch_single_irp(file->owner, file->ndev->dev_obj, IRP_MJ_CLEANUP,
				      0, NULL, 0, 0, file, NULL, host_locked);
}

static void gb_host_io_release(struct gb_driver_request *request)
{
	struct gb_host_io *io = container_of(request, struct gb_host_io, request);

	if (request->abandoned_create) {
		NTSTATUS cleanup;

		gb_file_device_opened(io->file->fo);
		cleanup = gb_host_cleanup_file(io->file, false);
		if (!NT_SUCCESS(cleanup))
			pr_warn_ratelimited("glassbone: late CREATE cleanup=0x%08x\n",
					    (u32)cleanup);
	}
	if (io->mdl)
		gb_nt_free_mdl(io->mdl);
	kfree(io->deferred_buffer);
	gb_nt_free_irp(io->irp);
	gb_file_obj_put(io->file);
	gb_host_release_request(&request->owner);
	kfree(io);
}

static NTSTATUS gb_dispatch_single_irp(struct gb_loaded_driver *drv,
				       PDEVICE_OBJECT dev_obj,
				       u8 major_fn,
				       u32 ioctl_code,
				       void **storage,
				       u32 in_len,
				       u32 out_len,
				       struct gb_nt_file_object *file,
				       ULONG_PTR *out_info, bool host_locked)
{
	struct gb_host_io *io;
	PIO_STACK_LOCATION stack;
	PIRP irp;
	void *sys_buf = storage ? *storage : NULL;
	bool completed;
	NTSTATUS st;

	if (out_info)
		*out_info = 0;
	if (!drv || !dev_obj || !file || major_fn > IRP_MJ_MAXIMUM_FUNCTION)
		return STATUS_INVALID_DEVICE_REQUEST;
	io = kzalloc(sizeof(*io), GFP_KERNEL);
	if (!io)
		return STATUS_INSUFFICIENT_RESOURCES;
	refcount_set(&io->request.refs, 1);
	io->request.release = gb_host_io_release;
	refcount_inc(&file->refs);
	io->file = file;
	if (!gb_host_claim_request(dev_obj, &io->request.owner)) {
		st = STATUS_NO_SUCH_DEVICE;
		goto release;
	}
	if (!drv->drv_obj || !drv->drv_obj->MajorFunction[major_fn]) {
		st = STATUS_NOT_IMPLEMENTED;
		goto release;
	}
	irp = io->irp = gb_nt_alloc_irp(dev_obj->StackSize);
	if (!irp) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto release;
	}
	if (sys_buf && (((major_fn == IRP_MJ_READ || major_fn == IRP_MJ_WRITE) &&
			 (dev_obj->Flags & DO_DIRECT_IO)) ||
			(major_fn == IRP_MJ_DEVICE_CONTROL &&
			 ((ioctl_code & 3U) == 1U || (ioctl_code & 3U) == 2U)))) {
		io->mdl = gb_nt_describe_memory(sys_buf, major_fn == IRP_MJ_WRITE ? in_len : out_len);
		if (!io->mdl) {
			st = STATUS_INSUFFICIENT_RESOURCES;
			goto release;
		}
		irp->MdlAddress = io->mdl;
	}
	stack = irp->Tail.CurrentStackLocation - 1;
	stack->MajorFunction = major_fn;
	stack->FileObject = file->fo;
	if (major_fn == IRP_MJ_DEVICE_CONTROL) {
		stack->Parameters.DeviceIoControl.IoControlCode = ioctl_code;
		stack->Parameters.DeviceIoControl.InputBufferLength = in_len;
		stack->Parameters.DeviceIoControl.OutputBufferLength = out_len;
		stack->Parameters.DeviceIoControl.Type3InputBuffer = sys_buf;
	} else if (major_fn == IRP_MJ_READ || major_fn == IRP_MJ_WRITE) {
		stack->Parameters.ReadWrite.Length = major_fn == IRP_MJ_READ ? out_len : in_len;
	} else if (major_fn == IRP_MJ_CREATE) {
		gb_file_prepare_create(file->fo, stack);
	}
	irp->AssociatedIrp.SystemBuffer = sys_buf;
	irp->UserBuffer = sys_buf;
	irp->RequestorMode = UserMode;
	irp->Tail.OriginalFileObject = file->fo;

	if (host_locked)
		mutex_unlock(&gb_host_lock);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IRP ENTER tid=%d mj=0x%02x code=0x%x in=%u out=%u\n",
			task_pid_vnr(current), major_fn, ioctl_code, in_len, out_len);
	st = gb_driver_request_wait(&io->request, dev_obj, irp, &completed);
	if (host_locked)
		mutex_lock(&gb_host_lock);

	if (completed) {
		if (out_info)
			*out_info = irp->IoStatus.Information;
	} else if (storage) {
		/* Transfer ownership before dropping the caller's reference. A
		 * completion racing this handoff cannot free the buffer early.
		 */
		io->deferred_buffer = *storage;
		*storage = NULL;
	}
release:
	gb_driver_request_put(&io->request);
	return st;
}

/* dup and fork share the same open file description. Only its final release
 * retires the remaining file IDs. Detach under the registry lock, then call
 * drivers outside both host locks while pinning each live image.
 */
void gb_host_release_files(const struct file *opener)
{
	struct gb_nt_file_object *file, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry_safe(file, tmp, &gb_file_objs, list) {
		if (file->opener != opener)
			continue;
		file->opener = NULL;
		list_move_tail(&file->list, &dead);
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	list_for_each_entry_safe(file, tmp, &dead, list) {
		list_del_init(&file->list);
		if (file->opened) {
			NTSTATUS cleanup = gb_host_cleanup_file(file, false);

			/* Drivers without an IRP_MJ_CLEANUP handler return STATUS_NOT_IMPLEMENTED. */
			if (!NT_SUCCESS(cleanup) && cleanup != STATUS_NOT_IMPLEMENTED)
				pr_warn_ratelimited("glassbone: opener teardown cleanup=0x%08x\n",
						    (u32)cleanup);
		}
		gb_file_obj_put(file);
	}
}

#define GB_STATUS_DRIVER_INTERNAL_ERROR ((NTSTATUS)0xC0000183L)

struct gb_fast_call {
	PVOID routine;
	const u64 *args;
	u32 nargs;
	bool done;
};

static void gb_fast_call_run(void *arg)
{
	struct gb_fast_call *call = arg;
	struct gb_driver_scope scope;

	if (!gb_driver_callback_enter(&scope, call->routine))
		return;
	call->done = (u8)gb_win64_call_varargs_uac(call->routine, call->args, call->nargs);
	gb_driver_scope_leave(&scope);
}

/*
 * A device request goes to the driver's fast path first. It gets the caller's own buffers and
 * may decline; then the request becomes an IRP. Some requests exist only here: lsass hands
 * memory to protected processes through ksecdd's.
 */
bool gb_host_fast_control(PDEVICE_OBJECT device, PVOID file, const struct gb_device_question *q, PIO_STATUS_BLOCK iosb)
{
	const GB_FAST_IO_DISPATCH *table = device->DriverObject ? device->DriverObject->FastIoDispatch : NULL;

	if (!table || table->SizeOfFastIoDispatch < sizeof(*table) || !table->FastIoDeviceControl)
		return false;
	/* What the caller gets when an exception ends the call */
	iosb->Status = GB_STATUS_DRIVER_INTERNAL_ERROR;
	iosb->Information = 0;
	{
		const u64 args[] = {
			(uintptr_t)file, 1 /* may wait */, q->in, q->in_len, q->out, q->out_len,
			q->sl.Parameters.DeviceIoControl.IoControlCode, (uintptr_t)iosb, (uintptr_t)device,
		};
		struct gb_fast_call call = { .routine = (PVOID)table->FastIoDeviceControl, .args = args,
					     .nargs = ARRAY_SIZE(args) };

		gb_on_worker(gb_fast_call_run, &call);
		return call.done;
	}
}

int gb_host_device_ioctl(const struct file *opener, struct gb_device_ioctl *req,
			 const void *in_buf, void *out_buf, bool *direct)
{
	struct gb_nt_device *ndev;
	struct gb_loaded_driver *drv;
	struct gb_nt_file_object *fobj = NULL;
	PDEVICE_OBJECT linked;
	void *sys_buf = NULL;
	size_t sys_len = 0;
	u32 irp_op = req->reserved & GB_IRP_OP_MASK;
	u32 file_id = req->reserved >> GB_IRP_FILE_ID_SHIFT;
	int rc = 0;
	u8 major_fn;
	ULONG_PTR info = 0;
	unsigned long flags;
	NTSTATUS st;

	*direct = false;
	switch (irp_op) {
	case GB_IRP_OP_IOCTL:
		major_fn = IRP_MJ_DEVICE_CONTROL;
		break;
	case GB_IRP_OP_CREATE:
		major_fn = IRP_MJ_CREATE;
		break;
	case GB_IRP_OP_CLOSE:
		major_fn = IRP_MJ_CLOSE;
		break;
	case GB_IRP_OP_READ:
		major_fn = IRP_MJ_READ;
		break;
	case GB_IRP_OP_WRITE:
		major_fn = IRP_MJ_WRITE;
		break;
	case GB_IRP_OP_CLEANUP:
		major_fn = IRP_MJ_CLEANUP;
		break;
	default:
		return -EINVAL;
	}

	mutex_lock(&gb_host_lock);
	linked = gb_host_reference_device(req->device_name);
	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = linked ? gb_find_nt_device_locked(linked) : find_device_by_name_locked(req->device_name);
	if (!ndev || !ndev->owner || !ndev->owner->drv_obj || ndev->owner->unloading) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		mutex_unlock(&gb_host_lock);
		if (linked)
			gb_ob_dereference(linked);
		return -ENOENT;
	}
	drv = ndev->owner;
	drv->active_device_io++;
	if (!linked)
		gb_ob_reference(ndev->dev_obj);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	if (!file_id && (irp_op == GB_IRP_OP_CLOSE || irp_op == GB_IRP_OP_CLEANUP)) {
		req->nt_status = STATUS_INVALID_HANDLE;
		req->bytes_returned = 0;
		goto release;
	}
	if (irp_op == GB_IRP_OP_CREATE || !file_id) {
		fobj = gb_alloc_file_obj(ndev, irp_op == GB_IRP_OP_CREATE ? opener : NULL);
		if (!fobj) {
			rc = -ENOMEM;
			goto release;
		}
	} else {
		fobj = gb_find_file_obj(opener, ndev, file_id, irp_op);
		if (!fobj) {
			req->nt_status = STATUS_INVALID_HANDLE;
			req->bytes_returned = 0;
			goto release;
		}
	}

	if (irp_op == GB_IRP_OP_IOCTL) {
		const struct gb_device_question q = {
			.sl.Parameters.DeviceIoControl.IoControlCode = req->ioctl_code,
			.in = req->in_ptr, .in_len = req->in_len, .out = req->out_ptr, .out_len = req->out_len,
		};
		IO_STATUS_BLOCK iosb;

		mutex_unlock(&gb_host_lock);
		*direct = gb_host_fast_control(ndev->dev_obj, fobj->fo, &q, &iosb);
		mutex_lock(&gb_host_lock);
		if (*direct) {
			if (gb_trace_nt)
				pr_info("glassbone[trace]: fast request dev='%s' code=0x%x in=%u out=%u -> st=0x%08x info=%llu\n",
					ndev->name, req->ioctl_code, req->in_len, req->out_len,
					(u32)iosb.Status, (u64)iosb.Information);
			req->nt_status = iosb.Status;
			req->bytes_returned = (u32)iosb.Information;
			goto release;
		}
	}

	if (irp_op == GB_IRP_OP_IOCTL || irp_op == GB_IRP_OP_READ || irp_op == GB_IRP_OP_WRITE) {
		sys_len = max_t(size_t, req->in_len, req->out_len);
		if (sys_len > 0) {
			sys_buf = kzalloc(sys_len, GFP_KERNEL);
			if (!sys_buf) {
				rc = -ENOMEM;
				goto release;
			}
			if (in_buf && req->in_len > 0)
				memcpy(sys_buf, in_buf, req->in_len);
		}
	}

	if (irp_op == GB_IRP_OP_CLOSE || irp_op == GB_IRP_OP_CLEANUP) {
		st = gb_host_cleanup_file(fobj, true);
	} else {
		st = gb_dispatch_single_irp(drv, ndev->dev_obj, major_fn,
					    req->ioctl_code, &sys_buf,
					    req->in_len, req->out_len,
					    fobj, &info, true);
		if (irp_op == GB_IRP_OP_CREATE)
			st = gb_finish_file_create(fobj, st);
	}

	if (gb_trace_nt) {
		pr_info("glassbone[trace]: IRP mj=0x%02x dev='%s' code=0x%x in=%u out=%u fid=%u -> st=0x%08x info=%llu\n",
			major_fn, ndev->name, req->ioctl_code, req->in_len, req->out_len,
			fobj ? fobj->file_id : file_id, (u32)st, (u64)info);
	}

	if (st == STATUS_NOT_IMPLEMENTED && !drv->drv_obj->MajorFunction[major_fn]) {
		kfree(sys_buf);
		rc = -EOPNOTSUPP;
		goto release;
	}

	req->nt_status = st;
	if (irp_op == GB_IRP_OP_CREATE) {
		req->bytes_returned = NT_SUCCESS(st) ? fobj->file_id : 0;
	} else if (irp_op == GB_IRP_OP_WRITE) {
		req->bytes_returned = (u32)min_t(ULONG_PTR, info, req->in_len);
	} else {
		req->bytes_returned = (u32)min_t(ULONG_PTR, info, req->out_len);
		if (out_buf && req->bytes_returned > 0 && sys_buf)
			memcpy(out_buf, sys_buf, req->bytes_returned);
	}

	kfree(sys_buf);
release:
	drv->active_device_io--;
	mutex_unlock(&gb_host_lock);
	/* Dropping the last reference may call the driver again. */
	gb_file_obj_put(fobj);
	gb_ob_dereference(ndev->dev_obj);
	return rc;
}

bool gb_host_device_exists(const char *name)
{
	return gb_host_find_device_object(name) != NULL;
}

/* The driver host starts devices synchronously. Do not acknowledge boot
 * while another thread is still running an entry point or AddDevice.
 */
NTSTATUS gb_svc_NtSerializeBoot(const u64 *a)
{
	bool busy;

	if (!gb_se_single_privilege_check(7, UserMode)) /* SeTcbPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	mutex_lock(&gb_host_lock);
	busy = atomic_read(&gb_boot_calls) != 0;
	mutex_unlock(&gb_host_lock);
	return busy ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtSetSystemInformation(const u64 *a)
{
	static const WCHAR path[] = L"\\SystemRoot\\System32\\win32k.sys";
	WCHAR name[ARRAY_SIZE(path) - 1];
	struct {
		u64 reserved;
		UNICODE_STRING table;
	} request = { 0 };
	UNICODE_STRING arg;
	u32 len = (u32)a[2];

	if ((u32)a[0] == 0x83 || (u32)a[0] == 0x92)
		return STATUS_ACCESS_DENIED;
	if ((u32)a[0] == 0xB1U) { /* SystemWin32WerStartCallout */
		if (len == 0)
			return STATUS_SUCCESS;
		if (len != 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		return gb_se_single_privilege_check(7, UserMode) ?
			STATUS_SUCCESS : STATUS_PRIVILEGE_NOT_HELD;
	}
	if (gb_sysinfo_handles_set_class((u32)a[0]))
		return gb_sysinfo_set_user(a);
	if (gb_feat_has_class((u32)a[0]))
		return gb_feat_set_user(a);
	if ((u32)a[0] != 0x26) /* SystemExtendServiceTableInformation */
		return STATUS_INVALID_INFO_CLASS;
	/* NT supports the original UNICODE_STRING. Current session startup
	 * uses a 24-byte form with an additional leading word.
	 */
	if (len != sizeof(arg) && len != sizeof(request))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!gb_se_single_privilege_check(10, UserMode)) /* SeLoadDriverPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	if (copy_from_user((u8 *)&request + sizeof(request) - len,
					   (const void __user *)(uintptr_t)a[1], len))
		return STATUS_ACCESS_VIOLATION;
	arg = request.table;
	if (request.reserved || arg.Length != sizeof(name) || arg.MaximumLength < arg.Length)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(name, (const void __user *)arg.Buffer, sizeof(name)))
		return STATUS_ACCESS_VIOLATION;
	if (memcmp(name, path, sizeof(name)))
		return STATUS_PRIVILEGE_NOT_HELD;

	/* No path from an NT user process to arbitrary host module loading.
	 * Only the privileged host can supply and start the image set.
	 */
	if (!gb_w32_table_ready())
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return gb_host_ensure_win32k_session(gb_ps_process_session_id(gb_ps_current_process()));
}

static void gb_free_synth_images(void)
{
	vfree(gb_synth_ntoskrnl);
	vfree(gb_synth_hal);
	gb_synth_ntoskrnl = NULL;
	gb_synth_hal = NULL;
}

int gb_driver_host_init(void)
{
	int rc;

	rc = gb_exec_mem_init();
	if (rc)
		return rc;
	gb_synth_ntoskrnl = gb_build_synth_pe64(GB_SYNTH_MOD_SIZE);
	gb_synth_hal = gb_build_synth_pe64(GB_SYNTH_MOD_SIZE);
	rc = gb_synth_ntoskrnl && gb_synth_hal ? gb_kuser_shared_init() : -ENOMEM;
	if (rc)
		goto free_images;
	atomic_set(&gb_pnp_unloading, 0);
	gb_pnp_wq = alloc_workqueue("glassbone_pnp", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
	rc = gb_pnp_wq ? gb_nt_exports_init() : -ENOMEM;
	if (!rc)
		return 0;
	/* The shared page has a timer, which must not outlive the module. */
	if (gb_pnp_wq)
		destroy_workqueue(gb_pnp_wq);
	gb_pnp_wq = NULL;
	gb_kuser_shared_exit();
free_images:
	gb_free_synth_images();
	return rc;
}

void gb_driver_host_exit(void)
{
	struct gb_loaded_driver *drv, *tmp;
	LIST_HEAD(unloading);
	unsigned long flags;

	gb_ps_await_cleanups();
	/*
	 * Wake any driver system threads or DPC work items blocked in
	 * KeWaitFor* / KeDelayExecutionThread before flushing workqueues and
	 * joining threads in Phase 2, so rmmod never stalls on long-lived
	 * session/GPU worker threads.
	 */
	gb_stream_end_all();
	gb_wfp_stop();
	gb_wmi_stop();
	atomic_set(&gb_pnp_unloading, 1);
	wake_up_all(&gb_pnp_idle_wq);
	gb_ke_begin_unload();
	if (gb_pnp_wq) {
		destroy_workqueue(gb_pnp_wq);
		gb_pnp_wq = NULL;
	}
	gb_pnp_forget_children_of(NULL);
	gb_nt_exports_quiesce_all();
	gb_ps_flush_cleanups();
	WRITE_ONCE(gb_w32_main_drv, NULL);
	WRITE_ONCE(gb_w32_inited_sessions, 0);

	mutex_lock(&gb_host_lock);
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_splice_init(&gb_drivers, &unloading);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	/*
	 * Phase 1: run every DriverUnload in reverse load order while all
	 * imported driver images are still mapped (e.g. win32k -> dxgkrnl ->
	 * watchdog), attached to the System process (Session 0).
	 */
	list_for_each_entry_reverse(drv, &unloading, list) {
		/*
		 * System image sets (session/boot driver closures like win32k +
		 * dxgkrnl) are never dynamically unloaded on NT shutdown; reclaim
		 * their resources directly in Phase 2 instead.
		 */
		if (drv->from_image_set)
			continue;
		if (drv->drv_obj && drv->drv_obj->DriverUnload) {
			mutex_unlock(&gb_host_lock);
			gb_run_in_system(drv, false, drv->drv_obj->DriverUnload, (u64)(uintptr_t)drv->drv_obj, 0);
			mutex_lock(&gb_host_lock);
		}
	}

	/*
	 * Quiesce all async workers/DPCs/timers/win32k workers again after Phase 1
	 * DriverUnload callbacks so no thread can still touch driver images during Phase 2.
	 */
	mutex_unlock(&gb_host_lock);
	gb_w32_workers_shutdown();
	gb_nt_exports_quiesce_all();
	gb_wsk_stop();
	mutex_lock(&gb_host_lock);

	/* No deferred handle cleanup may enter an image after its unload returned. */
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &unloading, list)
		drv->unloading = true;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	/* Phase 2: unmap and free all driver images once every unload has returned. */
	list_for_each_entry_safe_reverse(drv, tmp, &unloading, list) {
		list_del(&drv->list);
		free_driver_locked(drv);
	}
	{
		struct gb_apiset_rec *ar, *atmp;
		u8 *schema_free;
		LIST_HEAD(free_as);

		spin_lock_irqsave(&gb_registry_lock, flags);
		list_splice_init(&gb_apiset_recs, &free_as);
		schema_free = gb_apiset_schema;
		gb_apiset_schema = NULL;
		gb_apiset_schema_len = 0;
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		kvfree(schema_free);
		list_for_each_entry_safe(ar, atmp, &free_as, list) {
			list_del(&ar->list);
			kfree(ar);
		}
	}
	mutex_unlock(&gb_host_lock);

	gb_nt_exports_exit();
	gb_kuser_shared_exit();
	gb_free_synth_images();
}
