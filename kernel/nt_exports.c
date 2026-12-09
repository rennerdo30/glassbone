// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room x86_64 NT 10.0 ntoskrnl.exe / hal.dll / fltmgr.sys / ndis.sys /
 * cng.sys / wdmsec.sys export shims for Glassbone.
 *
 * Every exported function uses NTAPI (__attribute__((ms_abi))) so PE64
 * drivers call directly into Linux Ring 0 without trampoline overhead.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/rwsem.h>
#include <linux/mutex.h>
#include <linux/ctype.h>
#include <linux/ktime.h>
#include <linux/delay.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/mm.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/cpumask.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/io.h>
#include <linux/random.h>
#include <linux/version.h>
#include <linux/bits.h>
#include <linux/refcount.h>

#include "nt_abi.h"
#include "nt_exports.h"
#include "driver_host.h"

/* Portable Linux 6.x / 7.x timer helpers */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
#define gb_timer_delete_sync(t) timer_delete_sync(t)
#else
#define gb_timer_delete_sync(t) del_timer_sync(t)
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
#define gb_from_timer(var, cb_timer, field) timer_container_of(var, cb_timer, field)
#else
#define gb_from_timer(var, cb_timer, field) from_timer(var, cb_timer, field)
#endif

/* 100ns intervals between 1601-01-01 (NT epoch) and 1970-01-01 (Unix epoch) */
#define NT_EPOCH_BIAS_100NS 116444736000000000ULL

/* ---------------- Synthetic NT Object Types (Data Exports) ---------------- */

struct gb_object_type_stub {
	u32  magic;
	char name[24];
};

static struct gb_object_type_stub gb_type_process_obj = { 0x50524F43U, "Process" };
static struct gb_object_type_stub gb_type_thread_obj  = { 0x54485244U, "Thread" };
static struct gb_object_type_stub gb_type_file_obj    = { 0x46494C45U, "File" };
static struct gb_object_type_stub gb_type_event_obj   = { 0x45564E54U, "Event" };

static POBJECT_TYPE gb_ps_process_type  = &gb_type_process_obj;
static POBJECT_TYPE gb_ps_thread_type   = &gb_type_thread_obj;
static POBJECT_TYPE gb_io_file_type     = &gb_type_file_obj;
static POBJECT_TYPE gb_ex_event_type    = &gb_type_event_obj;

/* ---------------- Global Subsystems & Tracking Registries ---------------- */

static struct workqueue_struct *gb_dpc_wq;

/* Per-CPU logical IRQL state (kept non-atomic-safe for sleeping helpers) */
static DEFINE_PER_CPU(KIRQL, gb_cpu_irql);

/* Tracked task_struct references handed out by PsLookup* / ObRef* */
struct gb_task_ref {
	struct list_head    list;
	struct task_struct *task;
	u32                 refs;
};

static DEFINE_SPINLOCK(gb_task_ref_lock);
static LIST_HEAD(gb_task_refs);

/* Tracked kernel handles (ZwOpenProcess, PsCreateSystemThread, ZwCreateFile, ZwOpenKey) */
#define GB_KOBJ_STHREAD_MAGIC 0x47425354U /* 'GBST' */
#define GB_KOBJ_REGKEY_MAGIC  0x4742524BU /* 'GBRK' */

enum gb_khandle_kind {
	GB_KHND_NONE = 0,
	GB_KHND_PROCESS,
	GB_KHND_THREAD,
	GB_KHND_FILE,
	GB_KHND_REGKEY,
};

struct gb_sys_thread {
	u32                      magic; /* GB_KOBJ_MAGIC */
	refcount_t               refcnt;
	struct list_head         list;
	struct gb_loaded_driver *owner;
	struct task_struct      *kthread;
	PKSTART_ROUTINE          start_routine;
	PVOID                    start_context;
	struct completion        done;
	NTSTATUS                 exit_status;
	bool                     exited;
};

struct gb_reg_key {
	u32  magic; /* GB_KOBJ_MAGIC */
	char path[256];
};

struct gb_khandle_entry {
	struct list_head         list;
	u64                      handle;
	enum gb_khandle_kind     kind;
	struct gb_loaded_driver *owner;
	struct task_struct      *task;
	struct gb_sys_thread    *sthread;
	struct file             *filp;
	struct gb_reg_key       *regkey;
};

static DEFINE_SPINLOCK(gb_khandle_lock);
static LIST_HEAD(gb_khandles);
static u64 gb_next_khandle = 0x80000100ULL;

static DEFINE_SPINLOCK(gb_sthread_lock);
static LIST_HEAD(gb_sthreads);

/* Tracked MDL extension for user-pinned pages */
struct gb_mdl_ext {
	struct list_head list;
	PMDL             mdl;
	struct page    **pages;
	unsigned long    nr_pages;
	void            *vmap_base;
	bool             user_pinned;
	bool             vmapped;
};

static DEFINE_SPINLOCK(gb_mdl_lock);
static LIST_HEAD(gb_mdl_exts);

/* Tracked ERESOURCE rw_semaphores */
struct gb_eresource_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PERESOURCE               res;
	struct rw_semaphore      rwsem;
	struct task_struct      *excl_owner;
};

static DEFINE_SPINLOCK(gb_eres_lock);
static LIST_HEAD(gb_eresources);

/* Tracked KTIMER -> Linux timer_list + work_struct */
struct gb_timer_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PKTIMER                  ktimer;
	PKDPC                    dpc;
	struct timer_list        ltimer;
	struct work_struct       dpc_work;
	u32                      period_ms;
	bool                     active;
};

static DEFINE_SPINLOCK(gb_timer_lock);
static LIST_HEAD(gb_timers);

/* Deferred DPC work item for KeInsertQueueDpc */
struct gb_dpc_work_item {
	struct work_struct work;
	PKDPC              dpc;
	PKDEFERRED_ROUTINE routine;
	PVOID              ctx;
	PVOID              arg1;
	PVOID              arg2;
};

/* Notification & ObCallback registries */
enum gb_notify_kind {
	GB_NOTIFY_PROC = 1,
	GB_NOTIFY_PROC_EX,
	GB_NOTIFY_PROC_EX2,
	GB_NOTIFY_THREAD,
	GB_NOTIFY_IMAGE,
};

struct gb_notify_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	enum gb_notify_kind      kind;
	PVOID                    routine;
};

struct gb_ob_callback_reg {
	struct list_head            list;
	struct gb_loaded_driver    *owner;
	PVOID                       reg_context;
	USHORT                      op_count;
	OB_OPERATION_REGISTRATION  *ops;
};

static DEFINE_SPINLOCK(gb_notify_lock);
static LIST_HEAD(gb_notifies);
static LIST_HEAD(gb_ob_callbacks);

/* Forward declaration for MmGetSystemRoutineAddress */
static void *gb_lookup_ntoskrnl_symbol(const char *symbol_name);

/* ---------------- UTF-16LE <-> ASCII Helpers ---------------- */

int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size)
{
	size_t chars;
	size_t i;

	if (!dst || dst_size == 0)
		return -EINVAL;
	dst[0] = '\0';

	if (!ustr || !ustr->Buffer || ustr->Length == 0)
		return 0;

	chars = ustr->Length / sizeof(WCHAR);
	if (chars >= dst_size)
		chars = dst_size - 1;

	for (i = 0; i < chars; i++) {
		WCHAR ch = ustr->Buffer[i];

		dst[i] = (ch < 0x80 && ch >= 0x20) ? (char)ch : '?';
	}
	dst[chars] = '\0';
	return (int)chars;
}

int gb_ascii_to_utf16(const char *src, WCHAR *dst, size_t max_chars)
{
	size_t i = 0;

	if (!dst || max_chars == 0)
		return 0;
	if (!src) {
		dst[0] = 0;
		return 0;
	}
	while (src[i] && i + 1 < max_chars) {
		dst[i] = (WCHAR)(unsigned char)src[i];
		i++;
	}
	dst[i] = 0;
	return (int)i;
}

static WCHAR gb_upcase_wchar(WCHAR c)
{
	if (c >= 'a' && c <= 'z')
		return (WCHAR)(c - ('a' - 'A'));
	return c;
}

/* ---------------- Task Refcount & Kernel Handle Helpers ---------------- */

static void gb_task_ref_record(struct task_struct *task)
{
	struct gb_task_ref *rec;
	unsigned long flags;

	if (!task)
		return;

	spin_lock_irqsave(&gb_task_ref_lock, flags);
	list_for_each_entry(rec, &gb_task_refs, list) {
		if (rec->task == task) {
			rec->refs++;
			spin_unlock_irqrestore(&gb_task_ref_lock, flags);
			return;
		}
	}
	spin_unlock_irqrestore(&gb_task_ref_lock, flags);

	rec = kmalloc(sizeof(*rec), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!rec)
		return;
	rec->task = task;
	rec->refs = 1;

	spin_lock_irqsave(&gb_task_ref_lock, flags);
	{
		struct gb_task_ref *iter;

		list_for_each_entry(iter, &gb_task_refs, list) {
			if (iter->task == task) {
				iter->refs++;
				spin_unlock_irqrestore(&gb_task_ref_lock, flags);
				kfree(rec);
				return;
			}
		}
		list_add(&rec->list, &gb_task_refs);
	}
	spin_unlock_irqrestore(&gb_task_ref_lock, flags);
}

static bool gb_task_ref_release(PVOID obj)
{
	struct gb_task_ref *rec, *tmp;
	struct task_struct *to_put = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_task_ref_lock, flags);
	list_for_each_entry_safe(rec, tmp, &gb_task_refs, list) {
		if ((PVOID)rec->task == obj) {
			to_put = rec->task;
			rec->refs--;
			if (rec->refs == 0) {
				list_del(&rec->list);
				kfree(rec);
			}
			spin_unlock_irqrestore(&gb_task_ref_lock, flags);
			put_task_struct(to_put);
			return true;
		}
	}
	spin_unlock_irqrestore(&gb_task_ref_lock, flags);
	return false;
}

static bool gb_task_ref_inc_if_tracked(PVOID obj)
{
	struct gb_task_ref *rec;
	unsigned long flags;

	spin_lock_irqsave(&gb_task_ref_lock, flags);
	list_for_each_entry(rec, &gb_task_refs, list) {
		if ((PVOID)rec->task == obj) {
			get_task_struct(rec->task);
			rec->refs++;
			spin_unlock_irqrestore(&gb_task_ref_lock, flags);
			return true;
		}
	}
	spin_unlock_irqrestore(&gb_task_ref_lock, flags);
	return false;
}

static void gb_sthread_put(struct gb_sys_thread *st)
{
	if (!st)
		return;
	if (refcount_dec_and_test(&st->refcnt))
		kfree(st);
}

static HANDLE gb_khandle_alloc(enum gb_khandle_kind kind,
			       struct task_struct *task,
			       struct gb_sys_thread *sthread,
			       struct file *filp,
			       struct gb_reg_key *regkey)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;
	u64 h;

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return NULL;

	ent->kind = kind;
	ent->owner = gb_current_driver();
	ent->task = task;
	ent->sthread = sthread;
	ent->filp = filp;
	ent->regkey = regkey;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	h = gb_next_khandle;
	gb_next_khandle += 4ULL;
	ent->handle = h;
	list_add_tail(&ent->list, &gb_khandles);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	return (HANDLE)(uintptr_t)h;
}

static struct gb_khandle_entry *gb_khandle_find_locked(HANDLE handle)
{
	struct gb_khandle_entry *ent;
	u64 hv = (u64)(uintptr_t)handle;

	list_for_each_entry(ent, &gb_khandles, list) {
		if (ent->handle == hv)
			return ent;
	}
	return NULL;
}

static void gb_khandle_free_entry(struct gb_khandle_entry *ent)
{
	if (!ent)
		return;
	switch (ent->kind) {
	case GB_KHND_PROCESS:
		if (ent->task)
			put_task_struct(ent->task);
		break;
	case GB_KHND_THREAD:
		if (ent->sthread)
			gb_sthread_put(ent->sthread);
		break;
	case GB_KHND_FILE:
		if (ent->filp)
			filp_close(ent->filp, NULL);
		break;
	case GB_KHND_REGKEY:
		kfree(ent->regkey);
		break;
	default:
		break;
	}
	kfree(ent);
}

struct gb_loaded_driver *gb_nt_thread_driver(void)
{
	struct gb_sys_thread *st;
	struct gb_loaded_driver *owner = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_for_each_entry(st, &gb_sthreads, list) {
		if (st->kthread == current) {
			owner = st->owner;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_sthread_lock, flags);
	return owner;
}

/* ---------------- MS_ABI Safe Formatter (DbgPrint / vsnprintf / sprintf) ---------------- */

static void buf_append_ch(char *buf, size_t cap, size_t *pos, char c)
{
	if (cap > 0 && *pos + 1 < cap)
		buf[*pos] = c;
	(*pos)++;
}

static void buf_append_str(char *buf, size_t cap, size_t *pos, const char *s)
{
	if (!s)
		s = "(null)";
	while (*s)
		buf_append_ch(buf, cap, pos, *s++);
}

static void buf_append_u64(char *buf, size_t cap, size_t *pos,
			   u64 val, unsigned int base, bool upper,
			   int min_width, char pad)
{
	static const char lo[] = "0123456789abcdef";
	static const char hi[] = "0123456789ABCDEF";
	const char *digits = upper ? hi : lo;
	char tmp[32];
	int n = 0;

	if (val == 0) {
		tmp[n++] = '0';
	} else {
		while (val > 0 && n < (int)sizeof(tmp)) {
			tmp[n++] = digits[val % base];
			val /= base;
		}
	}
	while (n < min_width) {
		buf_append_ch(buf, cap, pos, pad);
		min_width--;
	}
	while (n > 0)
		buf_append_ch(buf, cap, pos, tmp[--n]);
}

static size_t gb_format_ms_va(char *out, size_t cap, const char *fmt,
			      __builtin_ms_va_list ap, bool strip_nl)
{
	size_t pos = 0;

	if (!fmt) {
		if (out && cap > 0)
			out[0] = '\0';
		return 0;
	}

	while (*fmt) {
		char pad = ' ';
		int width = 0;
		int lmod = 0;

		if (*fmt != '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		fmt++;
		if (*fmt == '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		if (*fmt == '-' || *fmt == '+' || *fmt == ' ' || *fmt == '#')
			fmt++;
		if (*fmt == '0') {
			pad = '0';
			fmt++;
		}
		while (*fmt >= '0' && *fmt <= '9') {
			width = width * 10 + (*fmt - '0');
			fmt++;
		}
		if (*fmt == '.') {
			fmt++;
			while (*fmt >= '0' && *fmt <= '9')
				fmt++;
		}
		if (*fmt == 'w' && fmt[1] == 'Z') {
			const UNICODE_STRING *u = __builtin_va_arg(ap, const UNICODE_STRING *);
			char tmp[GLASSBONE_MAX_NAME];

			gb_utf16_to_ascii(u, tmp, sizeof(tmp));
			buf_append_str(out, cap, &pos, tmp);
			fmt += 2;
			continue;
		}
		if (*fmt == 'Z') {
			const ANSI_STRING *a = __builtin_va_arg(ap, const ANSI_STRING *);
			if (a && a->Buffer && a->Length > 0) {
				USHORT i;

				for (i = 0; i < a->Length; i++)
					buf_append_ch(out, cap, &pos, a->Buffer[i]);
			}
			fmt++;
			continue;
		}
		if (*fmt == 'I' && fmt[1] == '6' && fmt[2] == '4') {
			lmod = 2;
			fmt += 3;
		} else if (*fmt == 'z') {
			lmod = 2;
			fmt++;
		} else {
			while (*fmt == 'l') {
				lmod++;
				fmt++;
			}
			if (*fmt == 'h')
				fmt++;
		}

		switch (*fmt++) {
		case 's': {
			const char *s = __builtin_va_arg(ap, const char *);

			buf_append_str(out, cap, &pos, s);
			break;
		}
		case 'S': {
			const WCHAR *ws = __builtin_va_arg(ap, const WCHAR *);

			if (!ws) {
				buf_append_str(out, cap, &pos, "(null)");
			} else {
				while (*ws) {
					WCHAR ch = *ws++;

					buf_append_ch(out, cap, &pos,
						      (ch < 0x80 && ch >= 0x20) ? (char)ch : '?');
				}
			}
			break;
		}
		case 'c': {
			int ch = __builtin_va_arg(ap, int);

			buf_append_ch(out, cap, &pos, (char)ch);
			break;
		}
		case 'd':
		case 'i': {
			s64 v = (lmod >= 2)
				? __builtin_va_arg(ap, s64)
				: (s64)__builtin_va_arg(ap, s32);

			if (v < 0) {
				buf_append_ch(out, cap, &pos, '-');
				buf_append_u64(out, cap, &pos, (u64)(-(v + 1)) + 1ULL,
					       10, false, width, pad);
			} else {
				buf_append_u64(out, cap, &pos, (u64)v, 10, false, width, pad);
			}
			break;
		}
		case 'u': {
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			buf_append_u64(out, cap, &pos, v, 10, false, width, pad);
			break;
		}
		case 'x':
		case 'X': {
			bool upper = (fmt[-1] == 'X');
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			buf_append_u64(out, cap, &pos, v, 16, upper, width, pad);
			break;
		}
		case 'p': {
			u64 v = (u64)(uintptr_t)__builtin_va_arg(ap, void *);

			buf_append_str(out, cap, &pos, "0x");
			buf_append_u64(out, cap, &pos, v, 16, false, 16, '0');
			break;
		}
		case '\0':
			fmt--;
			break;
		default:
			buf_append_ch(out, cap, &pos, '?');
			break;
		}
	}

	if (out && cap > 0) {
		size_t term = (pos < cap) ? pos : (cap - 1);

		if (strip_nl) {
			while (term > 0 && (out[term - 1] == '\n' || out[term - 1] == '\r'))
				term--;
		}
		out[term] = '\0';
	}
	return pos;
}

static ULONG NTAPI nt_DbgPrint(const char *fmt, ...)
{
	char buf[512];
	__builtin_ms_va_list ap;

	__builtin_ms_va_start(ap, fmt);
	gb_format_ms_va(buf, sizeof(buf), fmt, ap, true);
	__builtin_ms_va_end(ap);

	pr_info("glassbone[nt]: %s\n", buf);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_DbgPrintEx(ULONG component_id, ULONG level, const char *fmt, ...)
{
	char buf[512];
	__builtin_ms_va_list ap;

	(void)component_id;
	(void)level;

	__builtin_ms_va_start(ap, fmt);
	gb_format_ms_va(buf, sizeof(buf), fmt, ap, true);
	__builtin_ms_va_end(ap);

	pr_info("glassbone[nt]: %s\n", buf);
	return STATUS_SUCCESS;
}

static int NTAPI nt_vsnprintf(char *buf, size_t count, const char *fmt,
			      __builtin_ms_va_list ap)
{
	return (int)gb_format_ms_va(buf, count, fmt, ap, false);
}

static int NTAPI nt_snprintf(char *buf, size_t count, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	size_t n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_format_ms_va(buf, count, fmt, ap, false);
	__builtin_ms_va_end(ap);
	return (int)n;
}

static int NTAPI nt_sprintf(char *buf, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	size_t n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_format_ms_va(buf, 4096, fmt, ap, false);
	__builtin_ms_va_end(ap);
	return (int)n;
}

/* ---------------- Pool Memory Allocator & Lookaside Lists ---------------- */

static PVOID gb_pool_alloc_common(SIZE_T num_bytes, ULONG tag, bool zero_init)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec;
	void *ptr;
	gfp_t base_gfp = in_atomic() ? GFP_ATOMIC : GFP_KERNEL;
	gfp_t gfp = base_gfp | (zero_init ? __GFP_ZERO : 0);

	if (num_bytes == 0 || num_bytes > (32UL * 1024UL * 1024UL))
		return NULL;

	if (in_atomic())
		ptr = kmalloc(num_bytes, gfp);
	else
		ptr = kvmalloc(num_bytes, gfp);
	if (!ptr)
		return NULL;

	if (drv) {
		rec = kmalloc(sizeof(*rec), base_gfp);
		if (rec) {
			unsigned long flags;

			rec->ptr = ptr;
			rec->size = num_bytes;
			rec->tag = tag;
			spin_lock_irqsave(&drv->alloc_lock, flags);
			list_add(&rec->list, &drv->allocs);
			spin_unlock_irqrestore(&drv->alloc_lock, flags);
		}
	}

	return ptr;
}

static PVOID NTAPI nt_ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag)
{
	bool zero_init = !(flags & POOL_FLAG_UNINITIALIZED);

	return gb_pool_alloc_common(num_bytes, tag, zero_init);
}

static PVOID NTAPI nt_ExAllocatePoolWithTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, tag, false);
}

static PVOID NTAPI nt_ExAllocatePool(ULONG pool_type, SIZE_T num_bytes)
{
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, 0x656E6F4EU, false);
}

static PVOID NTAPI nt_ExAllocatePoolWithQuotaTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, tag, false);
}

static PVOID NTAPI nt_ExAllocatePoolZero(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, tag, true);
}

static void NTAPI nt_ExFreePoolWithTag(PVOID ptr, ULONG tag)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;

	(void)tag;
	if (!ptr)
		return;

	if (drv) {
		spin_lock_irqsave(&drv->alloc_lock, flags);
		list_for_each_entry_safe(rec, tmp, &drv->allocs, list) {
			if (rec->ptr == ptr) {
				list_del(&rec->list);
				kfree(rec);
				break;
			}
		}
		spin_unlock_irqrestore(&drv->alloc_lock, flags);
	}

	kvfree(ptr);
}

static void NTAPI nt_ExFreePool(PVOID ptr)
{
	nt_ExFreePoolWithTag(ptr, 0);
}

static void NTAPI nt_ExInitializeNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside,
						     PALLOCATE_FUNCTION allocate,
						     PFREE_FUNCTION free_fn,
						     ULONG flags,
						     SIZE_T size,
						     ULONG tag,
						     USHORT depth)
{
	(void)flags;
	if (!lookaside)
		return;
	memset(lookaside, 0, sizeof(*lookaside));
	lookaside->Size = (ULONG)size;
	lookaside->Tag = tag;
	lookaside->Depth = depth ? depth : 4;
	lookaside->MaximumDepth = 256;
	lookaside->Type = NonPagedPoolNx;
	lookaside->Allocate = allocate ? allocate : nt_ExAllocatePoolWithTag;
	lookaside->Free = free_fn ? free_fn : nt_ExFreePool;
}

static void NTAPI nt_ExDeleteNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside)
{
	if (!lookaside)
		return;
	memset(lookaside, 0, sizeof(*lookaside));
}

static PVOID NTAPI nt_ExAllocateFromNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside)
{
	if (!lookaside || lookaside->Size == 0)
		return NULL;
	lookaside->TotalAllocates++;
	lookaside->AllocateMisses++;
	if (lookaside->Allocate)
		return lookaside->Allocate(lookaside->Type, lookaside->Size, lookaside->Tag);
	return gb_pool_alloc_common(lookaside->Size, lookaside->Tag, false);
}

static void NTAPI nt_ExFreeToNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside, PVOID entry)
{
	if (!entry)
		return;
	if (lookaside) {
		lookaside->TotalFrees++;
		if (lookaside->Free) {
			lookaside->Free(entry);
			return;
		}
	}
	nt_ExFreePool(entry);
}

void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;
	u32 leaked = 0;

	spin_lock_irqsave(&drv->alloc_lock, flags);
	list_for_each_entry_safe(rec, tmp, &drv->allocs, list) {
		list_del(&rec->list);
		spin_unlock_irqrestore(&drv->alloc_lock, flags);

		kvfree(rec->ptr);
		kfree(rec);
		leaked++;

		spin_lock_irqsave(&drv->alloc_lock, flags);
	}
	spin_unlock_irqrestore(&drv->alloc_lock, flags);

	if (leaked > 0)
		pr_warn("glassbone: driver '%s' leaked %u pool allocation(s); reclaimed\n",
			drv->name, leaked);
}

u32 gb_pool_count_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	u32 count = 0;

	spin_lock_irqsave(&drv->alloc_lock, flags);
	list_for_each_entry(rec, &drv->allocs, list)
		count++;
	spin_unlock_irqrestore(&drv->alloc_lock, flags);
	return count;
}

/* ---------------- Process/Thread/Image Notifications & ObCallbacks ---------------- */

static NTSTATUS gb_notify_add_or_remove(enum gb_notify_kind kind,
					PVOID routine,
					BOOLEAN remove)
{
	struct gb_notify_entry *ent, *tmp;
	unsigned long flags;

	if (!routine)
		return STATUS_INVALID_PARAMETER;

	if (remove) {
		bool found = false;

		spin_lock_irqsave(&gb_notify_lock, flags);
		list_for_each_entry_safe(ent, tmp, &gb_notifies, list) {
			if (ent->kind == kind && ent->routine == routine) {
				list_del(&ent->list);
				kfree(ent);
				found = true;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_notify_lock, flags);
		return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
	}

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;

	ent->owner = gb_current_driver();
	ent->kind = kind;
	ent->routine = routine;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_add_tail(&ent->list, &gb_notifies);
	spin_unlock_irqrestore(&gb_notify_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutine(PCREATE_PROCESS_NOTIFY_ROUTINE routine,
							 BOOLEAN remove)
{
	return gb_notify_add_or_remove(GB_NOTIFY_PROC, (PVOID)routine, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutineEx(PCREATE_PROCESS_NOTIFY_ROUTINE_EX routine,
							   BOOLEAN remove)
{
	return gb_notify_add_or_remove(GB_NOTIFY_PROC_EX, (PVOID)routine, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateProcessNotifyRoutineEx2(ULONG notify_type,
							    PVOID notify_info,
							    BOOLEAN remove)
{
	(void)notify_type;
	return gb_notify_add_or_remove(GB_NOTIFY_PROC_EX2, notify_info, remove);
}

static NTSTATUS NTAPI nt_PsSetCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsSetCreateThreadNotifyRoutineEx(ULONG notify_type, PVOID notify_info)
{
	(void)notify_type;
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, notify_info, 0);
}

static NTSTATUS NTAPI nt_PsRemoveCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_THREAD, (PVOID)routine, 1);
}

static NTSTATUS NTAPI nt_PsSetLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsSetLoadImageNotifyRoutineEx(PLOAD_IMAGE_NOTIFY_ROUTINE routine,
						       ULONG_PTR flags)
{
	(void)flags;
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 0);
}

static NTSTATUS NTAPI nt_PsRemoveLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
	return gb_notify_add_or_remove(GB_NOTIFY_IMAGE, (PVOID)routine, 1);
}

static USHORT NTAPI nt_ObGetFilterVersion(void)
{
	return OB_FLT_REGISTRATION_VERSION;
}

static NTSTATUS NTAPI nt_ObRegisterCallbacks(POB_CALLBACK_REGISTRATION reg,
					     PVOID *out_handle)
{
	struct gb_ob_callback_reg *entry;
	unsigned long flags;

	if (!reg || !out_handle)
		return STATUS_INVALID_PARAMETER;
	if ((reg->Version & 0xFF00U) != OB_FLT_REGISTRATION_VERSION)
		return STATUS_INVALID_PARAMETER;
	if (reg->OperationRegistrationCount == 0 || !reg->OperationRegistration)
		return STATUS_INVALID_PARAMETER;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return STATUS_INSUFFICIENT_RESOURCES;

	entry->ops = kcalloc(reg->OperationRegistrationCount,
			     sizeof(OB_OPERATION_REGISTRATION), GFP_KERNEL);
	if (!entry->ops) {
		kfree(entry);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	entry->owner = gb_current_driver();
	entry->reg_context = reg->RegistrationContext;
	entry->op_count = reg->OperationRegistrationCount;
	memcpy(entry->ops, reg->OperationRegistration,
	       (size_t)reg->OperationRegistrationCount * sizeof(OB_OPERATION_REGISTRATION));

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_add_tail(&entry->list, &gb_ob_callbacks);
	spin_unlock_irqrestore(&gb_notify_lock, flags);

	*out_handle = entry;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObUnRegisterCallbacks(PVOID reg_handle)
{
	struct gb_ob_callback_reg *entry, *tmp;
	unsigned long flags;

	if (!reg_handle)
		return;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry_safe(entry, tmp, &gb_ob_callbacks, list) {
		if ((PVOID)entry == reg_handle) {
			list_del(&entry->list);
			spin_unlock_irqrestore(&gb_notify_lock, flags);
			kfree(entry->ops);
			kfree(entry);
			return;
		}
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);
}

/* ---------------- Process, Thread & Memory Introspection ---------------- */

static PEPROCESS NTAPI nt_PsGetCurrentProcess(void)
{
	return (PEPROCESS)current->group_leader;
}

static HANDLE NTAPI nt_PsGetCurrentProcessId(void)
{
	return (HANDLE)(uintptr_t)task_tgid_vnr(current);
}

static PETHREAD NTAPI nt_PsGetCurrentThread(void)
{
	return (PETHREAD)current;
}

static HANDLE NTAPI nt_PsGetCurrentThreadId(void)
{
	return (HANDLE)(uintptr_t)task_pid_vnr(current);
}

static HANDLE NTAPI nt_PsGetProcessId(PEPROCESS process)
{
	struct task_struct *task = (struct task_struct *)process;

	if (!task)
		return NULL;
	return (HANDLE)(uintptr_t)task_tgid_vnr(task);
}

static HANDLE NTAPI nt_PsGetThreadId(PETHREAD thread)
{
	struct task_struct *task = (struct task_struct *)thread;

	if (!task)
		return NULL;
	return (HANDLE)(uintptr_t)task_pid_vnr(task);
}

static HANDLE NTAPI nt_PsGetThreadProcessId(PETHREAD thread)
{
	struct task_struct *task = (struct task_struct *)thread;

	if (!task)
		return NULL;
	return (HANDLE)(uintptr_t)task_tgid_vnr(task);
}

static PEPROCESS NTAPI nt_PsGetThreadProcess(PETHREAD thread)
{
	struct task_struct *task = (struct task_struct *)thread;

	if (!task)
		return NULL;
	return (PEPROCESS)task->group_leader;
}

static const char *NTAPI nt_PsGetProcessImageFileName(PEPROCESS process)
{
	struct task_struct *task = (struct task_struct *)process;

	if (!task)
		return "";
	return task->comm;
}

static PVOID NTAPI nt_PsGetProcessWow64Process(PEPROCESS process)
{
	(void)process;
	return NULL;
}

static PVOID NTAPI nt_PsGetProcessPeb(PEPROCESS process)
{
	(void)process;
	return NULL;
}

static PVOID NTAPI nt_PsGetProcessSectionBaseAddress(PEPROCESS process)
{
	struct task_struct *task = (struct task_struct *)process;
	struct mm_struct *mm;
	unsigned long base = 0;

	if (!task)
		return NULL;

	mm = get_task_mm(task);
	if (!mm)
		return NULL;

	base = mm->start_code;
	mmput(mm);
	return (PVOID)base;
}

static NTSTATUS NTAPI nt_PsLookupProcessByProcessId(HANDLE process_id, PEPROCESS *out_proc)
{
	struct pid *pid;
	struct task_struct *task;
	pid_t nr = (pid_t)(uintptr_t)process_id;

	if (!out_proc)
		return STATUS_INVALID_PARAMETER;
	*out_proc = NULL;

	if (nr <= 0)
		return STATUS_INVALID_CID;

	pid = find_get_pid(nr);
	if (!pid)
		return STATUS_INVALID_CID;

	task = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (!task)
		return STATUS_INVALID_CID;

	gb_task_ref_record(task);
	*out_proc = (PEPROCESS)task;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsLookupThreadByThreadId(HANDLE thread_id, PETHREAD *out_thread)
{
	struct pid *pid;
	struct task_struct *task;
	pid_t nr = (pid_t)(uintptr_t)thread_id;

	if (!out_thread)
		return STATUS_INVALID_PARAMETER;
	*out_thread = NULL;

	if (nr <= 0)
		return STATUS_INVALID_CID;

	pid = find_get_pid(nr);
	if (!pid)
		return STATUS_INVALID_CID;

	task = get_pid_task(pid, PIDTYPE_PID);
	put_pid(pid);
	if (!task)
		return STATUS_INVALID_CID;

	gb_task_ref_record(task);
	*out_thread = (PETHREAD)task;
	return STATUS_SUCCESS;
}

static LONG_PTR NTAPI nt_ObfReferenceObject(PVOID object)
{
	if (!object)
		return 0;

	if (gb_task_ref_inc_if_tracked(object))
		return 1;

	if (object == (PVOID)current || object == (PVOID)current->group_leader) {
		struct task_struct *t = (struct task_struct *)object;

		get_task_struct(t);
		gb_task_ref_record(t);
		return 1;
	}

	{
		u32 magic = 0;

		if (copy_from_kernel_nofault(&magic, object, sizeof(magic)) == 0 &&
		    magic == GB_KOBJ_STHREAD_MAGIC) {
			struct gb_sys_thread *st = (struct gb_sys_thread *)object;

			refcount_inc(&st->refcnt);
			return (LONG_PTR)refcount_read(&st->refcnt);
		}
	}

	return 1;
}

static LONG_PTR NTAPI nt_ObfDereferenceObject(PVOID object)
{
	if (!object)
		return 0;

	if (gb_task_ref_release(object))
		return 0;

	{
		u32 magic = 0;

		if (copy_from_kernel_nofault(&magic, object, sizeof(magic)) == 0 &&
		    magic == GB_KOBJ_STHREAD_MAGIC) {
			struct gb_sys_thread *st = (struct gb_sys_thread *)object;

			gb_sthread_put(st);
			return 0;
		}
	}

	return 0;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByHandle(HANDLE handle,
						   ACCESS_MASK desired_access,
						   POBJECT_TYPE obj_type,
						   KPROCESSOR_MODE access_mode,
						   PVOID *out_object,
						   PVOID handle_info)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;
	u64 hv = (u64)(uintptr_t)handle;

	(void)desired_access;
	(void)obj_type;
	(void)access_mode;
	(void)handle_info;

	if (!out_object)
		return STATUS_INVALID_PARAMETER;
	*out_object = NULL;

	/* NtCurrentProcess() == (HANDLE)-1 */
	if (hv == ~0ULL) {
		struct task_struct *t = current->group_leader;

		get_task_struct(t);
		gb_task_ref_record(t);
		*out_object = (PVOID)t;
		return STATUS_SUCCESS;
	}
	/* NtCurrentThread() == (HANDLE)-2 */
	if (hv == ~1ULL) {
		struct task_struct *t = current;

		get_task_struct(t);
		gb_task_ref_record(t);
		*out_object = (PVOID)t;
		return STATUS_SUCCESS;
	}

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(handle);
	if (!ent) {
		spin_unlock_irqrestore(&gb_khandle_lock, flags);
		return STATUS_INVALID_HANDLE;
	}

	switch (ent->kind) {
	case GB_KHND_PROCESS:
		if (ent->task) {
			struct task_struct *t = ent->task;

			get_task_struct(t);
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			gb_task_ref_record(t);
			*out_object = (PVOID)t;
			return STATUS_SUCCESS;
		}
		break;
	case GB_KHND_THREAD:
		if (ent->sthread) {
			struct gb_sys_thread *st = ent->sthread;

			refcount_inc(&st->refcnt);
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = (PVOID)st;
			return STATUS_SUCCESS;
		}
		break;
	case GB_KHND_FILE:
		if (ent->filp) {
			PVOID f = (PVOID)ent->filp;

			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = f;
			return STATUS_SUCCESS;
		}
		break;
	default:
		break;
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);
	return STATUS_INVALID_HANDLE;
}

static bool gb_is_kernel_va(unsigned long addr)
{
	return addr >= (unsigned long)TASK_SIZE_MAX;
}

static NTSTATUS NTAPI nt_MmCopyVirtualMemory(PEPROCESS src_proc,
					     PVOID src_addr,
					     PEPROCESS dst_proc,
					     PVOID dst_addr,
					     SIZE_T buf_size,
					     KPROCESSOR_MODE prev_mode,
					     PSIZE_T return_size)
{
	struct task_struct *src_task = src_proc ? (struct task_struct *)src_proc : current;
	struct task_struct *dst_task = dst_proc ? (struct task_struct *)dst_proc : current;
	u8 *bounce;
	SIZE_T done = 0;
	SIZE_T chunk_cap = PAGE_SIZE;

	(void)prev_mode;

	if (return_size)
		*return_size = 0;
	if (buf_size == 0)
		return STATUS_SUCCESS;
	if (!src_addr || !dst_addr)
		return STATUS_ACCESS_VIOLATION;

	bounce = kmalloc(chunk_cap, GFP_KERNEL);
	if (!bounce)
		return STATUS_INSUFFICIENT_RESOURCES;

	while (done < buf_size) {
		SIZE_T chunk = min_t(SIZE_T, buf_size - done, chunk_cap);
		unsigned long s_va = (unsigned long)src_addr + done;
		unsigned long d_va = (unsigned long)dst_addr + done;
		int nread;
		int nwritten;

		if (gb_is_kernel_va(s_va)) {
			if (copy_from_kernel_nofault(bounce, (const void *)s_va, chunk) != 0)
				break;
			nread = (int)chunk;
		} else {
			nread = access_process_vm(src_task, s_va, bounce, (int)chunk, 0);
			if (nread <= 0)
				break;
		}

		if (gb_is_kernel_va(d_va)) {
			memcpy((void *)d_va, bounce, (size_t)nread);
			nwritten = nread;
		} else {
			nwritten = access_process_vm(dst_task, d_va, bounce, nread, FOLL_WRITE);
			if (nwritten <= 0)
				break;
		}

		done += (SIZE_T)nwritten;
		if ((SIZE_T)nwritten < chunk)
			break;
	}

	kfree(bounce);

	if (return_size)
		*return_size = done;

	if (done == buf_size)
		return STATUS_SUCCESS;
	if (done > 0)
		return STATUS_PARTIAL_COPY;
	return STATUS_ACCESS_VIOLATION;
}

static NTSTATUS NTAPI nt_MmCopyMemory(PVOID target_addr,
				      MM_COPY_ADDRESS source_addr,
				      SIZE_T num_bytes,
				      ULONG flags,
				      PSIZE_T bytes_transferred)
{
	if (bytes_transferred)
		*bytes_transferred = 0;
	if (!target_addr || num_bytes == 0)
		return STATUS_INVALID_PARAMETER;

	if (flags & MM_COPY_MEMORY_VIRTUAL) {
		SIZE_T done = 0;

		if (copy_from_kernel_nofault(target_addr, source_addr.VirtualAddress, num_bytes) == 0) {
			done = num_bytes;
		} else {
			u8 *dst = (u8 *)target_addr;
			const u8 *src = (const u8 *)source_addr.VirtualAddress;

			while (done < num_bytes &&
			       copy_from_kernel_nofault(&dst[done], &src[done], 1) == 0)
				done++;
		}
		if (bytes_transferred)
			*bytes_transferred = done;
		return (done == num_bytes) ? STATUS_SUCCESS :
		       (done > 0 ? STATUS_PARTIAL_COPY : STATUS_ACCESS_VIOLATION);
	}

	if (flags & MM_COPY_MEMORY_PHYSICAL) {
		void __iomem *mapped;

		mapped = ioremap((resource_size_t)source_addr.PhysicalAddress.QuadPart, num_bytes);
		if (!mapped)
			return STATUS_ACCESS_VIOLATION;
		memcpy_fromio(target_addr, mapped, num_bytes);
		iounmap(mapped);
		if (bytes_transferred)
			*bytes_transferred = num_bytes;
		return STATUS_SUCCESS;
	}

	return STATUS_INVALID_PARAMETER;
}

static BOOLEAN NTAPI nt_MmIsAddressValid(PVOID va)
{
	u8 probe = 0;
	unsigned long addr = (unsigned long)va;

	if (!va)
		return 0;

	if (gb_is_kernel_va(addr))
		return copy_from_kernel_nofault(&probe, va, 1) == 0 ? 1 : 0;

	/* Non-sleeping user probe safe at any IRQL */
	pagefault_disable();
	if (__get_user(probe, (const u8 __user *)va) == 0) {
		pagefault_enable();
		return 1;
	}
	pagefault_enable();
	return 0;
}

static PVOID NTAPI nt_MmGetSystemRoutineAddress(PUNICODE_STRING routine_name)
{
	char sym[128];

	if (!routine_name || !routine_name->Buffer || routine_name->Length == 0)
		return NULL;
	if (gb_utf16_to_ascii(routine_name, sym, sizeof(sym)) <= 0)
		return NULL;
	return gb_lookup_ntoskrnl_symbol(sym);
}

static PHYSICAL_ADDRESS NTAPI nt_MmGetPhysicalAddress(PVOID base_addr)
{
	PHYSICAL_ADDRESS pa;

	pa.QuadPart = 0;
	if (!base_addr)
		return pa;

	if (is_vmalloc_addr(base_addr)) {
		struct page *pg = vmalloc_to_page(base_addr);

		if (pg)
			pa.QuadPart = (LONGLONG)((u64)page_to_pfn(pg) * PAGE_SIZE +
						 offset_in_page(base_addr));
	} else if (virt_addr_valid(base_addr)) {
		pa.QuadPart = (LONGLONG)virt_to_phys(base_addr);
	}
	return pa;
}

static PVOID NTAPI nt_MmMapIoSpace(PHYSICAL_ADDRESS phys_addr,
				   SIZE_T num_bytes,
				   ULONG cache_type)
{
	(void)cache_type;
	if (num_bytes == 0)
		return NULL;
	return (PVOID)ioremap((resource_size_t)phys_addr.QuadPart, num_bytes);
}

static void NTAPI nt_MmUnmapIoSpace(PVOID base_addr, SIZE_T num_bytes)
{
	(void)num_bytes;
	if (base_addr)
		iounmap((void __iomem *)base_addr);
}

static PMDL NTAPI nt_IoAllocateMdl(PVOID va,
				   ULONG length,
				   BOOLEAN secondary_buf,
				   BOOLEAN charge_quota,
				   PIRP irp)
{
	PMDL mdl;

	(void)charge_quota;
	mdl = kzalloc(sizeof(*mdl), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!mdl)
		return NULL;

	mdl->Size = sizeof(*mdl);
	mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	mdl->ByteOffset = (ULONG)offset_in_page(va);
	mdl->ByteCount = length;
	mdl->Process = (PEPROCESS)current->group_leader;
	if (va && gb_is_kernel_va((unsigned long)va)) {
		mdl->MappedSystemVa = va;
		mdl->MdlFlags = MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL;
	}
	if (irp && !secondary_buf)
		irp->MdlAddress = mdl;
	return mdl;
}

static struct gb_mdl_ext *gb_mdl_ext_find_locked(PMDL mdl)
{
	struct gb_mdl_ext *ext;

	list_for_each_entry(ext, &gb_mdl_exts, list) {
		if (ext->mdl == mdl)
			return ext;
	}
	return NULL;
}

static void NTAPI nt_MmUnmapLockedPages(PVOID base_addr, PMDL mdl)
{
	struct gb_mdl_ext *ext;
	void *vmap_base = NULL;
	unsigned long flags;

	(void)base_addr;
	if (!mdl)
		return;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->vmapped) {
		vmap_base = ext->vmap_base;
		ext->vmap_base = NULL;
		ext->vmapped = false;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (vmap_base) {
		vunmap(vmap_base);
		mdl->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
		mdl->MappedSystemVa = NULL;
	}
}

static void NTAPI nt_MmUnlockPages(PMDL mdl)
{
	struct gb_mdl_ext *ext;
	struct page **pages = NULL;
	unsigned long nr_pages = 0;
	unsigned long flags;

	if (!mdl)
		return;

	nt_MmUnmapLockedPages(mdl->MappedSystemVa, mdl);

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->user_pinned) {
		pages = ext->pages;
		nr_pages = ext->nr_pages;
		ext->pages = NULL;
		ext->nr_pages = 0;
		ext->user_pinned = false;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (pages) {
		unpin_user_pages(pages, nr_pages);
		kvfree(pages);
	}
	mdl->MdlFlags &= ~MDL_PAGES_LOCKED;
}

static void NTAPI nt_IoFreeMdl(PMDL mdl)
{
	struct gb_mdl_ext *ext, *tmp;
	unsigned long flags;

	if (!mdl)
		return;

	nt_MmUnlockPages(mdl);

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_for_each_entry_safe(ext, tmp, &gb_mdl_exts, list) {
		if (ext->mdl == mdl) {
			list_del(&ext->list);
			kfree(ext);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	kfree(mdl);
}

static void NTAPI nt_MmProbeAndLockPages(PMDL mdl,
					 KPROCESSOR_MODE access_mode,
					 ULONG operation)
{
	unsigned long start_va;
	unsigned long nr_pages;
	struct page **pages;
	struct gb_mdl_ext *ext;
	unsigned int gup_flags;
	int pinned;
	unsigned long flags;

	(void)access_mode;
	if (!mdl || mdl->ByteCount == 0)
		return;

	start_va = (unsigned long)mdl->StartVa;
	if (gb_is_kernel_va(start_va)) {
		mdl->MdlFlags |= MDL_PAGES_LOCKED;
		return;
	}

	nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	if (nr_pages == 0 || nr_pages > 16384)
		return;

	pages = kvcalloc(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return;

	gup_flags = (operation == 0) ? 0 : FOLL_WRITE;
	pinned = pin_user_pages_fast(start_va, (int)nr_pages, gup_flags, pages);
	if (pinned != (int)nr_pages) {
		if (pinned > 0)
			unpin_user_pages(pages, (unsigned long)pinned);
		kvfree(pages);
		return;
	}

	ext = kzalloc(sizeof(*ext), GFP_KERNEL);
	if (!ext) {
		unpin_user_pages(pages, nr_pages);
		kvfree(pages);
		return;
	}

	ext->mdl = mdl;
	ext->pages = pages;
	ext->nr_pages = nr_pages;
	ext->user_pinned = true;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_add(&ext->list, &gb_mdl_exts);
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	mdl->MdlFlags |= MDL_PAGES_LOCKED;
}

static PVOID NTAPI nt_MmMapLockedPagesSpecifyCache(PMDL mdl,
						   KPROCESSOR_MODE access_mode,
						   ULONG cache_type,
						   PVOID requested_addr,
						   ULONG bugcheck_on_fail,
						   ULONG priority)
{
	struct gb_mdl_ext *ext;
	struct page **pages = NULL;
	unsigned long nr_pages = 0;
	void *mapped;
	unsigned long flags;

	(void)access_mode;
	(void)cache_type;
	(void)requested_addr;
	(void)bugcheck_on_fail;
	(void)priority;

	if (!mdl)
		return NULL;
	if (mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA)
		return mdl->MappedSystemVa;

	if (gb_is_kernel_va((unsigned long)mdl->StartVa)) {
		mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
		mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
		return mdl->MappedSystemVa;
	}

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->user_pinned && ext->pages) {
		pages = ext->pages;
		nr_pages = ext->nr_pages;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (!pages || nr_pages == 0)
		return NULL;

	mapped = vmap(pages, (unsigned int)nr_pages, VM_MAP, PAGE_KERNEL);
	if (!mapped)
		return NULL;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext) {
		ext->vmap_base = mapped;
		ext->vmapped = true;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	mdl->MappedSystemVa = (u8 *)mapped + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
	return mdl->MappedSystemVa;
}

/* ---------------- System Threads (PsCreateSystemThread / PsTerminateSystemThread) ---------------- */

static int gb_sys_thread_trampoline(void *data)
{
	struct gb_sys_thread *st = (struct gb_sys_thread *)data;
	unsigned long flags;

	st->start_routine(st->start_context);

	spin_lock_irqsave(&gb_sthread_lock, flags);
	st->exited = true;
	list_del_init(&st->list);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	complete_all(&st->done);
	gb_sthread_put(st);
	return 0;
}

static NTSTATUS NTAPI nt_PsCreateSystemThread(PHANDLE thread_handle,
					      ULONG desired_access,
					      POBJECT_ATTRIBUTES obj_attr,
					      HANDLE proc_handle,
					      PCLIENT_ID client_id,
					      PKSTART_ROUTINE start_routine,
					      PVOID start_context)
{
	struct gb_sys_thread *st;
	struct task_struct *kt;
	unsigned long flags;

	(void)desired_access;
	(void)obj_attr;
	(void)proc_handle;

	if (!start_routine)
		return STATUS_INVALID_PARAMETER;

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return STATUS_INSUFFICIENT_RESOURCES;

	st->magic = GB_KOBJ_STHREAD_MAGIC;
	refcount_set(&st->refcnt, 2); /* 1 for kthread trampoline, 1 for caller/handle */
	INIT_LIST_HEAD(&st->list);
	init_completion(&st->done);
	st->owner = gb_current_driver();
	st->start_routine = start_routine;
	st->start_context = start_context;

	kt = kthread_create(gb_sys_thread_trampoline, st, "gb_nt_sys");
	if (IS_ERR(kt)) {
		kfree(st);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	st->kthread = kt;
	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_add_tail(&st->list, &gb_sthreads);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	if (client_id) {
		client_id->UniqueProcess = (HANDLE)(uintptr_t)task_tgid_vnr(kt);
		client_id->UniqueThread = (HANDLE)(uintptr_t)task_pid_vnr(kt);
	}

	if (thread_handle) {
		HANDLE h = gb_khandle_alloc(GB_KHND_THREAD, NULL, st, NULL, NULL);

		if (!h) {
			/* Release handle ref; thread itself still owns ref 1 */
			gb_sthread_put(st);
			*thread_handle = NULL;
		} else {
			*thread_handle = h;
		}
	} else {
		gb_sthread_put(st);
	}

	wake_up_process(kt);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsTerminateSystemThread(NTSTATUS exit_status)
{
	struct gb_sys_thread *st = NULL, *iter;
	unsigned long flags;

	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_for_each_entry(iter, &gb_sthreads, list) {
		if (iter->kthread == current) {
			st = iter;
			st->exit_status = exit_status;
			st->exited = true;
			list_del_init(&st->list);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	if (st) {
		complete_all(&st->done);
		gb_sthread_put(st);
	}

	kthread_complete_and_exit(NULL, (long)exit_status);
}

/* ---------------- Time, IRQL, Spinlocks, Events, Mutexes, ERESOURCE, Timers, DPCs ---------------- */

static u64 gb_nt_system_time_now(void)
{
	u64 ns = ktime_get_real_ns();

	return (ns / 100ULL) + NT_EPOCH_BIAS_100NS;
}

static void NTAPI nt_KeQuerySystemTime(PLARGE_INTEGER current_time)
{
	if (current_time)
		current_time->QuadPart = (LONGLONG)gb_nt_system_time_now();
}

static void NTAPI nt_KeQuerySystemTimePrecise(PLARGE_INTEGER current_time)
{
	if (current_time)
		current_time->QuadPart = (LONGLONG)gb_nt_system_time_now();
}

static LARGE_INTEGER NTAPI nt_KeQueryPerformanceCounter(PLARGE_INTEGER perf_freq)
{
	LARGE_INTEGER li;

	if (perf_freq)
		perf_freq->QuadPart = 10000000LL; /* 10 MHz */
	li.QuadPart = (LONGLONG)(ktime_get_ns() / 100ULL);
	return li;
}

static ULONG NTAPI nt_KeQueryTimeIncrement(void)
{
	return 156250U; /* 15.625 ms in 100ns units */
}

static ULONG NTAPI nt_KeQueryActiveProcessorCountEx(USHORT group_num)
{
	(void)group_num;
	return (ULONG)num_online_cpus();
}

static ULONG NTAPI nt_KeQueryActiveProcessorCount(PKAFFINITY active_procs)
{
	unsigned int ncpus = num_online_cpus();

	if (active_procs)
		*active_procs = (ncpus >= 64) ? ~0ULL : (BIT_ULL(ncpus) - 1ULL);
	return (ULONG)ncpus;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER proc_num)
{
	unsigned int cpu = raw_smp_processor_id();

	if (proc_num) {
		proc_num->Group = 0;
		proc_num->Number = (UCHAR)cpu;
		proc_num->Reserved = 0;
	}
	return (ULONG)cpu;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumber(void)
{
	return (ULONG)raw_smp_processor_id();
}

static KIRQL NTAPI nt_KeGetCurrentIrql(void)
{
	return raw_cpu_read(gb_cpu_irql);
}

static KIRQL NTAPI nt_KfRaiseIrql(KIRQL new_irql)
{
	KIRQL old = raw_cpu_read(gb_cpu_irql);

	if (new_irql > old)
		raw_cpu_write(gb_cpu_irql, new_irql);
	return old;
}

static void NTAPI nt_KeLowerIrql(KIRQL new_irql)
{
	raw_cpu_write(gb_cpu_irql, new_irql);
}

static KIRQL NTAPI nt_KeRaiseIrqlToDpcLevel(void)
{
	return nt_KfRaiseIrql(DISPATCH_LEVEL);
}

static void NTAPI nt_KeInitializeSpinLock(KSPIN_LOCK *lock)
{
	if (lock)
		*lock = 0;
}

static KIRQL NTAPI nt_KeAcquireSpinLockRaiseToDpc(KSPIN_LOCK *lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (!lock)
		return old;
	while (__sync_lock_test_and_set(lock, 1))
		cpu_relax();
	return old;
}

static void NTAPI nt_KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql)
{
	if (lock)
		__sync_lock_release(lock);
	nt_KeLowerIrql(old_irql);
}

static void NTAPI nt_KeAcquireSpinLockAtDpcLevel(KSPIN_LOCK *lock)
{
	if (!lock)
		return;
	while (__sync_lock_test_and_set(lock, 1))
		cpu_relax();
}

static void NTAPI nt_KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *lock)
{
	if (lock)
		__sync_lock_release(lock);
}

static void NTAPI nt_KeAcquireInStackQueuedSpinLock(KSPIN_LOCK *lock,
						    PKLOCK_QUEUE_HANDLE handle)
{
	KIRQL old = nt_KeAcquireSpinLockRaiseToDpc(lock);

	if (handle) {
		handle->LockQueueNext = NULL;
		handle->LockQueueLock = lock;
		handle->OldIrql = old;
	}
}

static void NTAPI nt_KeReleaseInStackQueuedSpinLock(PKLOCK_QUEUE_HANDLE handle)
{
	if (!handle)
		return;
	nt_KeReleaseSpinLock(handle->LockQueueLock, handle->OldIrql);
}

static void NTAPI nt_KeEnterCriticalRegion(void)
{
}

static void NTAPI nt_KeLeaveCriticalRegion(void)
{
}

static void NTAPI nt_KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state)
{
	if (!event)
		return;
	memset(event, 0, sizeof(*event));
	event->Header.Type = (uint8_t)type;
	event->Header.SignalState = state ? 1 : 0;
}

static LONG NTAPI nt_KeSetEvent(PKEVENT event, LONG increment, BOOLEAN wait)
{
	(void)increment;
	(void)wait;
	if (!event)
		return 0;
	return __sync_lock_test_and_set(&event->Header.SignalState, 1);
}

static void NTAPI nt_KeClearEvent(PKEVENT event)
{
	if (event)
		__sync_lock_test_and_set(&event->Header.SignalState, 0);
}

static LONG NTAPI nt_KeResetEvent(PKEVENT event)
{
	if (!event)
		return 0;
	return __sync_lock_test_and_set(&event->Header.SignalState, 0);
}

static void NTAPI nt_KeInitializeMutex(PKMUTEX mutex, ULONG level)
{
	(void)level;
	if (!mutex)
		return;
	memset(mutex, 0, sizeof(*mutex));
	mutex->Header.Type = MutantObject;
	mutex->Header.SignalState = 1; /* initially unowned/signaled */
}

static LONG NTAPI nt_KeReleaseMutex(PKMUTEX mutex, BOOLEAN wait)
{
	LONG prev;

	(void)wait;
	if (!mutex)
		return 0;
	prev = __sync_fetch_and_add(&mutex->Header.SignalState, 1);
	if (prev + 1 >= 1)
		mutex->OwnerThread = NULL;
	return prev;
}

static void NTAPI nt_ExInitializeFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	memset(fm, 0, sizeof(*fm));
	fm->Count = 1;
}

static void NTAPI nt_ExAcquireFastMutex(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	while (!__sync_bool_compare_and_swap(&fm->Count, 1, 0)) {
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 150);
	}
	fm->Owner = current;
	fm->OldIrql = nt_KfRaiseIrql(APC_LEVEL);
}

static void NTAPI nt_ExReleaseFastMutex(PFAST_MUTEX fm)
{
	KIRQL old;

	if (!fm)
		return;
	old = (KIRQL)fm->OldIrql;
	fm->Owner = NULL;
	__sync_lock_test_and_set(&fm->Count, 1);
	nt_KeLowerIrql(old);
}

/* ERESOURCE backed by real Linux struct rw_semaphore */
static struct gb_eresource_entry *gb_eres_find_locked(PERESOURCE res)
{
	struct gb_eresource_entry *ent;

	list_for_each_entry(ent, &gb_eresources, list) {
		if (ent->res == res)
			return ent;
	}
	return NULL;
}

static struct gb_eresource_entry *gb_eres_get_or_init(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (ent)
		return ent;

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return NULL;
	ent->owner = gb_current_driver();
	ent->res = res;
	init_rwsem(&ent->rwsem);

	spin_lock_irqsave(&gb_eres_lock, flags);
	{
		struct gb_eresource_entry *dup = gb_eres_find_locked(res);

		if (dup) {
			spin_unlock_irqrestore(&gb_eres_lock, flags);
			kfree(ent);
			return dup;
		}
		list_add_tail(&ent->list, &gb_eresources);
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return ent;
}

static NTSTATUS NTAPI nt_ExInitializeResourceLite(PERESOURCE res)
{
	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, sizeof(*res));
	return gb_eres_get_or_init(res) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static BOOLEAN NTAPI nt_ExAcquireResourceExclusiveLite(PERESOURCE res, BOOLEAN wait)
{
	struct gb_eresource_entry *ent;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	if (wait) {
		down_write(&ent->rwsem);
	} else {
		if (!down_write_trylock(&ent->rwsem))
			return 0;
	}
	ent->excl_owner = current;
	res->ActiveCount = 1;
	return 1;
}

static BOOLEAN NTAPI nt_ExAcquireResourceSharedLite(PERESOURCE res, BOOLEAN wait)
{
	struct gb_eresource_entry *ent;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	if (wait) {
		down_read(&ent->rwsem);
	} else {
		if (!down_read_trylock(&ent->rwsem))
			return 0;
	}
	__sync_fetch_and_add(&res->ActiveCount, 1);
	return 1;
}

static void NTAPI nt_ExReleaseResourceLite(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	if (!res)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	if (ent->excl_owner == current) {
		ent->excl_owner = NULL;
		res->ActiveCount = 0;
		up_write(&ent->rwsem);
	} else {
		__sync_fetch_and_sub(&res->ActiveCount, 1);
		up_read(&ent->rwsem);
	}
}

static void NTAPI nt_ExReleaseResourceForThreadLite(PERESOURCE res, ULONG_PTR thread_id)
{
	(void)thread_id;
	nt_ExReleaseResourceLite(res);
}

static NTSTATUS NTAPI nt_ExDeleteResourceLite(PERESOURCE res)
{
	struct gb_eresource_entry *ent, *tmp;
	unsigned long flags;

	if (!res)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry_safe(ent, tmp, &gb_eresources, list) {
		if (ent->res == res) {
			list_del(&ent->list);
			spin_unlock_irqrestore(&gb_eres_lock, flags);
			kfree(ent);
			return STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return STATUS_SUCCESS;
}

/* DPCs and Timers */
static void gb_dpc_work_fn(struct work_struct *w)
{
	struct gb_dpc_work_item *item = container_of(w, struct gb_dpc_work_item, work);

	if (item->routine)
		item->routine(item->dpc, item->ctx, item->arg1, item->arg2);
	kfree(item);
}

static void NTAPI nt_KeInitializeDpc(PKDPC dpc,
				     PKDEFERRED_ROUTINE deferred_routine,
				     PVOID deferred_context)
{
	if (!dpc)
		return;
	memset(dpc, 0, sizeof(*dpc));
	dpc->DeferredRoutine = deferred_routine;
	dpc->DeferredContext = deferred_context;
}

static BOOLEAN NTAPI nt_KeInsertQueueDpc(PKDPC dpc, PVOID sys_arg1, PVOID sys_arg2)
{
	struct gb_dpc_work_item *item;

	if (!dpc || !dpc->DeferredRoutine || !gb_dpc_wq)
		return 0;

	item = kmalloc(sizeof(*item), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!item)
		return 0;

	INIT_WORK(&item->work, gb_dpc_work_fn);
	item->dpc = dpc;
	item->routine = dpc->DeferredRoutine;
	item->ctx = dpc->DeferredContext;
	item->arg1 = sys_arg1;
	item->arg2 = sys_arg2;
	dpc->SystemArgument1 = sys_arg1;
	dpc->SystemArgument2 = sys_arg2;

	queue_work(gb_dpc_wq, &item->work);
	return 1;
}

static void gb_timer_dpc_work_fn(struct work_struct *w)
{
	struct gb_timer_entry *te = container_of(w, struct gb_timer_entry, dpc_work);
	PKDPC dpc = te->dpc;

	if (dpc && dpc->DeferredRoutine)
		dpc->DeferredRoutine(dpc, dpc->DeferredContext,
				     dpc->SystemArgument1, dpc->SystemArgument2);
}

static void gb_linux_timer_cb(struct timer_list *t)
{
	struct gb_timer_entry *te = gb_from_timer(te, t, ltimer);

	if (te->ktimer)
		__sync_lock_test_and_set(&te->ktimer->Header.SignalState, 1);

	if (te->dpc && te->dpc->DeferredRoutine && gb_dpc_wq)
		queue_work(gb_dpc_wq, &te->dpc_work);

	if (te->active && te->period_ms > 0)
		mod_timer(&te->ltimer, jiffies + msecs_to_jiffies(te->period_ms));
	else
		te->active = false;
}

static struct gb_timer_entry *gb_timer_find_locked(PKTIMER kt)
{
	struct gb_timer_entry *te;

	list_for_each_entry(te, &gb_timers, list) {
		if (te->ktimer == kt)
			return te;
	}
	return NULL;
}

static struct gb_timer_entry *gb_timer_get_or_init(PKTIMER kt)
{
	struct gb_timer_entry *te;
	unsigned long flags;

	spin_lock_irqsave(&gb_timer_lock, flags);
	te = gb_timer_find_locked(kt);
	spin_unlock_irqrestore(&gb_timer_lock, flags);
	if (te)
		return te;

	te = kzalloc(sizeof(*te), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!te)
		return NULL;

	te->owner = gb_current_driver();
	te->ktimer = kt;
	timer_setup(&te->ltimer, gb_linux_timer_cb, 0);
	INIT_WORK(&te->dpc_work, gb_timer_dpc_work_fn);

	spin_lock_irqsave(&gb_timer_lock, flags);
	{
		struct gb_timer_entry *dup = gb_timer_find_locked(kt);

		if (dup) {
			spin_unlock_irqrestore(&gb_timer_lock, flags);
			kfree(te);
			return dup;
		}
		list_add_tail(&te->list, &gb_timers);
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);
	return te;
}

static void NTAPI nt_KeInitializeTimerEx(PKTIMER timer, ULONG type)
{
	if (!timer)
		return;
	memset(timer, 0, sizeof(*timer));
	timer->Header.Type = (type == 1) ? TimerSynchronizationObject : TimerNotificationObject;
	timer->Header.SignalState = 0;
}

static void NTAPI nt_KeInitializeTimer(PKTIMER timer)
{
	nt_KeInitializeTimerEx(timer, 0);
}

static u64 gb_nt_timeout_to_usecs(LONGLONG due_time)
{
	if (due_time < 0)
		return (u64)(-due_time) / 10ULL;
	if (due_time > 0) {
		u64 now = gb_nt_system_time_now();

		if ((u64)due_time <= now)
			return 0;
		return ((u64)due_time - now) / 10ULL;
	}
	return 0;
}

static BOOLEAN NTAPI nt_KeSetTimerEx(PKTIMER timer,
				     LARGE_INTEGER due_time,
				     LONG period_ms,
				     PKDPC dpc)
{
	struct gb_timer_entry *te;
	bool was_active;
	u64 usecs;
	unsigned long delay_jiffies;

	if (!timer)
		return 0;

	te = gb_timer_get_or_init(timer);
	if (!te)
		return 0;

	was_active = te->active;
	__sync_lock_test_and_set(&timer->Header.SignalState, 0);
	timer->Dpc = dpc;
	timer->Period = (ULONG)(period_ms > 0 ? period_ms : 0);

	te->dpc = dpc;
	te->period_ms = (period_ms > 0) ? (u32)period_ms : 0;
	te->active = true;

	usecs = gb_nt_timeout_to_usecs(due_time.QuadPart);
	delay_jiffies = usecs_to_jiffies(usecs);
	mod_timer(&te->ltimer, jiffies + delay_jiffies);
	return was_active ? 1 : 0;
}

static BOOLEAN NTAPI nt_KeSetTimer(PKTIMER timer, LARGE_INTEGER due_time, PKDPC dpc)
{
	return nt_KeSetTimerEx(timer, due_time, 0, dpc);
}

static BOOLEAN NTAPI nt_KeCancelTimer(PKTIMER timer)
{
	struct gb_timer_entry *te;
	unsigned long flags;
	bool was_active = false;

	if (!timer)
		return 0;

	spin_lock_irqsave(&gb_timer_lock, flags);
	te = gb_timer_find_locked(timer);
	if (te) {
		was_active = te->active;
		te->active = false;
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);

	if (te)
		gb_timer_delete_sync(&te->ltimer);
	return was_active ? 1 : 0;
}

/* Wait & Delay routines */
static NTSTATUS NTAPI nt_KeDelayExecutionThread(KPROCESSOR_MODE wait_mode,
						BOOLEAN alertable,
						PLARGE_INTEGER interval)
{
	u64 usecs;

	(void)wait_mode;
	(void)alertable;
	if (!interval)
		return STATUS_INVALID_PARAMETER;

	usecs = gb_nt_timeout_to_usecs(interval->QuadPart);
	if (usecs == 0) {
		cond_resched();
		return STATUS_SUCCESS;
	}
	if (usecs > 30000000ULL)
		usecs = 30000000ULL;
	if (usecs >= 1000ULL)
		msleep_interruptible((unsigned int)(usecs / 1000ULL));
	else
		usleep_range((unsigned long)usecs, (unsigned long)usecs + 50);
	return STATUS_SUCCESS;
}

static bool gb_try_consume_dispatcher_object(PVOID obj)
{
	u32 magic = 0;

	if (!obj)
		return false;

	if (copy_from_kernel_nofault(&magic, obj, sizeof(magic)) == 0 &&
	    magic == GB_KOBJ_STHREAD_MAGIC) {
		struct gb_sys_thread *st = (struct gb_sys_thread *)obj;

		return completion_done(&st->done);
	}

	{
		DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)obj;
		LONG state = READ_ONCE(hdr->SignalState);

		if (state <= 0)
			return false;

		if (hdr->Type == SynchronizationEvent ||
		    hdr->Type == TimerSynchronizationObject) {
			return __sync_bool_compare_and_swap(&hdr->SignalState, state, 0);
		}
		if (hdr->Type == MutantObject) {
			PKMUTEX mtx = (PKMUTEX)obj;

			if (__sync_bool_compare_and_swap(&hdr->SignalState, state, state - 1)) {
				mtx->OwnerThread = (PETHREAD)current;
				return true;
			}
			return false;
		}
		return true; /* NotificationEvent / TimerNotificationObject */
	}
}

static NTSTATUS NTAPI nt_KeWaitForSingleObject(PVOID object,
					       ULONG wait_reason,
					       KPROCESSOR_MODE wait_mode,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout)
{
	u64 deadline_ns = 0;
	bool has_timeout = false;
	u32 magic = 0;

	(void)wait_reason;
	(void)wait_mode;
	(void)alertable;

	if (!object)
		return STATUS_INVALID_PARAMETER;

	/* Fast path for gb_sys_thread using real Linux completion */
	if (copy_from_kernel_nofault(&magic, object, sizeof(magic)) == 0 &&
	    magic == GB_KOBJ_STHREAD_MAGIC) {
		struct gb_sys_thread *st = (struct gb_sys_thread *)object;

		if (!timeout) {
			if (wait_for_completion_interruptible(&st->done) != 0)
				return STATUS_ALERTED;
			return STATUS_WAIT_0;
		}
		if (timeout->QuadPart == 0)
			return completion_done(&st->done) ? STATUS_WAIT_0 : STATUS_TIMEOUT;
		{
			u64 usecs = gb_nt_timeout_to_usecs(timeout->QuadPart);
			unsigned long j = usecs_to_jiffies(usecs);
			long rem = wait_for_completion_interruptible_timeout(&st->done, j ? j : 1);

			if (rem < 0)
				return STATUS_ALERTED;
			return rem > 0 ? STATUS_WAIT_0 : STATUS_TIMEOUT;
		}
	}

	if (gb_try_consume_dispatcher_object(object))
		return STATUS_WAIT_0;

	if (timeout) {
		if (timeout->QuadPart == 0)
			return STATUS_TIMEOUT;
		has_timeout = true;
		deadline_ns = ktime_get_ns() + gb_nt_timeout_to_usecs(timeout->QuadPart) * 1000ULL;
	}

	while (!gb_try_consume_dispatcher_object(object)) {
		if (has_timeout && ktime_get_ns() >= deadline_ns)
			return STATUS_TIMEOUT;
		if (signal_pending(current))
			return STATUS_ALERTED;
		usleep_range(500, 1000);
	}
	return STATUS_WAIT_0;
}

static NTSTATUS NTAPI nt_KeWaitForMultipleObjects(ULONG count,
						  PVOID objects[],
						  ULONG wait_type,
						  ULONG wait_reason,
						  KPROCESSOR_MODE wait_mode,
						  BOOLEAN alertable,
						  PLARGE_INTEGER timeout,
						  PVOID wait_block_array)
{
	u64 deadline_ns = 0;
	bool has_timeout = false;
	ULONG i;

	(void)wait_reason;
	(void)wait_mode;
	(void)alertable;
	(void)wait_block_array;

	if (count == 0 || count > 64 || !objects)
		return STATUS_INVALID_PARAMETER;

	if (timeout) {
		if (timeout->QuadPart != 0) {
			has_timeout = true;
			deadline_ns = ktime_get_ns() +
				      gb_nt_timeout_to_usecs(timeout->QuadPart) * 1000ULL;
		}
	}

	for (;;) {
		if (wait_type == WaitAny) {
			for (i = 0; i < count; i++) {
				if (gb_try_consume_dispatcher_object(objects[i]))
					return (NTSTATUS)(STATUS_WAIT_0 + i);
			}
		} else {
			bool all_ready = true;

			for (i = 0; i < count; i++) {
				u32 magic = 0;

				if (!objects[i]) {
					all_ready = false;
					break;
				}
				if (copy_from_kernel_nofault(&magic, objects[i], sizeof(magic)) == 0 &&
				    magic == GB_KOBJ_STHREAD_MAGIC) {
					if (!completion_done(&((struct gb_sys_thread *)objects[i])->done)) {
						all_ready = false;
						break;
					}
				} else {
					DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)objects[i];

					if (READ_ONCE(hdr->SignalState) <= 0) {
						all_ready = false;
						break;
					}
				}
			}
			if (all_ready) {
				for (i = 0; i < count; i++)
					gb_try_consume_dispatcher_object(objects[i]);
				return STATUS_WAIT_0;
			}
		}

		if (timeout && timeout->QuadPart == 0)
			return STATUS_TIMEOUT;
		if (has_timeout && ktime_get_ns() >= deadline_ns)
			return STATUS_TIMEOUT;
		if (signal_pending(current))
			return STATUS_ALERTED;
		usleep_range(500, 1000);
	}
}

/* ---------------- RTL String, Version, Random, Registry & Memory Helpers ---------------- */

static NTSTATUS NTAPI nt_RtlGetVersion(PRTL_OSVERSIONINFOW info)
{
	if (!info)
		return STATUS_INVALID_PARAMETER;

	info->dwMajorVersion = 10;
	info->dwMinorVersion = 0;
	info->dwBuildNumber = 19045; /* Windows 10 22H2 */
	info->dwPlatformId = 2;      /* VER_PLATFORM_WIN32_NT */
	info->szCSDVersion[0] = 0;

	if (info->dwOSVersionInfoSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
		PRTL_OSVERSIONINFOEXW ex = (PRTL_OSVERSIONINFOEXW)info;

		ex->wServicePackMajor = 0;
		ex->wServicePackMinor = 0;
		ex->wSuiteMask = 0x0100; /* VER_SUITE_SINGLEUSERTS */
		ex->wProductType = 1;    /* VER_NT_WORKSTATION */
		ex->wReserved = 0;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlInitUnicodeString(PUNICODE_STRING dst, const WCHAR *src)
{
	size_t len = 0;

	if (!dst)
		return;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return;
	}
	while (src[len] != 0 && len < 32766)
		len++;

	dst->Length = (USHORT)(len * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
	dst->Buffer = (WCHAR *)src;
}

static void NTAPI nt_RtlInitAnsiString(PANSI_STRING dst, const char *src)
{
	size_t len;

	if (!dst)
		return;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return;
	}
	len = strnlen(src, 65534);
	dst->Length = (USHORT)len;
	dst->MaximumLength = (USHORT)(len + 1);
	dst->Buffer = (CHAR *)src;
}

static NTSTATUS NTAPI nt_RtlAnsiStringToUnicodeString(PUNICODE_STRING dst,
						      const ANSI_STRING *src,
						      BOOLEAN alloc_dst)
{
	USHORT i;
	size_t needed_bytes;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;

	needed_bytes = (size_t)(src->Length + 1) * sizeof(WCHAR);
	if (alloc_dst) {
		dst->Buffer = gb_pool_alloc_common(needed_bytes, 0x72745355U, true);
		if (!dst->Buffer)
			return STATUS_INSUFFICIENT_RESOURCES;
		dst->MaximumLength = (USHORT)needed_bytes;
	} else {
		if (!dst->Buffer || dst->MaximumLength < src->Length * sizeof(WCHAR))
			return STATUS_BUFFER_OVERFLOW;
	}

	for (i = 0; i < src->Length; i++)
		dst->Buffer[i] = (WCHAR)(unsigned char)src->Buffer[i];
	if ((size_t)(src->Length + 1) * sizeof(WCHAR) <= dst->MaximumLength)
		dst->Buffer[src->Length] = 0;
	dst->Length = (USHORT)(src->Length * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUnicodeStringToAnsiString(PANSI_STRING dst,
						      const UNICODE_STRING *src,
						      BOOLEAN alloc_dst)
{
	USHORT chars;
	USHORT i;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;

	chars = (USHORT)(src->Length / sizeof(WCHAR));
	if (alloc_dst) {
		dst->Buffer = gb_pool_alloc_common((size_t)chars + 1, 0x72745341U, true);
		if (!dst->Buffer)
			return STATUS_INSUFFICIENT_RESOURCES;
		dst->MaximumLength = (USHORT)(chars + 1);
	} else {
		if (!dst->Buffer || dst->MaximumLength < chars)
			return STATUS_BUFFER_OVERFLOW;
	}

	for (i = 0; i < chars; i++) {
		WCHAR ch = src->Buffer[i];

		dst->Buffer[i] = (ch < 0x100) ? (CHAR)ch : '?';
	}
	if ((size_t)chars + 1 <= dst->MaximumLength)
		dst->Buffer[chars] = '\0';
	dst->Length = chars;
	return STATUS_SUCCESS;
}

static LONG NTAPI nt_RtlCompareUnicodeString(const UNICODE_STRING *s1,
					     const UNICODE_STRING *s2,
					     BOOLEAN case_insensitive)
{
	size_t n1 = (s1 && s1->Buffer) ? (s1->Length / sizeof(WCHAR)) : 0;
	size_t n2 = (s2 && s2->Buffer) ? (s2->Length / sizeof(WCHAR)) : 0;
	size_t n = min(n1, n2);
	size_t i;

	for (i = 0; i < n; i++) {
		WCHAR c1 = s1->Buffer[i];
		WCHAR c2 = s2->Buffer[i];

		if (case_insensitive) {
			c1 = gb_upcase_wchar(c1);
			c2 = gb_upcase_wchar(c2);
		}
		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	if (n1 != n2)
		return (n1 < n2) ? -1 : 1;
	return 0;
}

static BOOLEAN NTAPI nt_RtlEqualUnicodeString(const UNICODE_STRING *s1,
					      const UNICODE_STRING *s2,
					      BOOLEAN case_insensitive)
{
	if (!s1 || !s2 || s1->Length != s2->Length)
		return 0;
	return nt_RtlCompareUnicodeString(s1, s2, case_insensitive) == 0 ? 1 : 0;
}

static void NTAPI nt_RtlCopyUnicodeString(PUNICODE_STRING dst, const UNICODE_STRING *src)
{
	USHORT copy_bytes;

	if (!dst)
		return;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		return;
	}
	if (!dst->Buffer || dst->MaximumLength == 0)
		return;

	copy_bytes = min(src->Length, dst->MaximumLength);
	memcpy(dst->Buffer, src->Buffer, copy_bytes);
	dst->Length = copy_bytes;
	if ((size_t)copy_bytes + sizeof(WCHAR) <= dst->MaximumLength)
		dst->Buffer[copy_bytes / sizeof(WCHAR)] = 0;
}

static void NTAPI nt_RtlFreeUnicodeString(PUNICODE_STRING str)
{
	if (!str)
		return;
	if (str->Buffer)
		nt_ExFreePool(str->Buffer);
	str->Buffer = NULL;
	str->Length = 0;
	str->MaximumLength = 0;
}

static void NTAPI nt_RtlFreeAnsiString(PANSI_STRING str)
{
	if (!str)
		return;
	if (str->Buffer)
		nt_ExFreePool(str->Buffer);
	str->Buffer = NULL;
	str->Length = 0;
	str->MaximumLength = 0;
}

static WCHAR NTAPI nt_RtlUpcaseUnicodeChar(WCHAR ch)
{
	return gb_upcase_wchar(ch);
}

static ULONG NTAPI nt_RtlRandomEx(PULONG seed)
{
	u64 s;

	if (!seed)
		return get_random_u32() & 0x7FFFFFFFU;
	if (*seed == 0)
		*seed = get_random_u32() | 1U;
	s = ((u64)(*seed) * 0x7FFFFFEDULL + 0x7FFFFFC3ULL) % 0x7FFFFFFFULL;
	*seed = (ULONG)s;
	return (ULONG)s;
}

static NTSTATUS NTAPI nt_RtlQueryRegistryValues(ULONG relative_to,
						const WCHAR *path,
						PRTL_QUERY_REGISTRY_TABLE query_table,
						PVOID context,
						PVOID environment)
{
	size_t idx;

	(void)relative_to;
	(void)path;
	(void)environment;

	if (!query_table)
		return STATUS_INVALID_PARAMETER;

	for (idx = 0; idx < 64; idx++) {
		PRTL_QUERY_REGISTRY_TABLE ent = &query_table[idx];

		if (!ent->QueryRoutine && !ent->Name)
			break;

		if ((ent->Flags & RTL_QUERY_REGISTRY_DIRECT) && ent->EntryContext &&
		    ent->DefaultData && ent->DefaultLength > 0) {
			if (ent->DefaultType == 4) { /* REG_DWORD */
				if (ent->DefaultLength >= sizeof(ULONG))
					*(ULONG *)ent->EntryContext = *(const ULONG *)ent->DefaultData;
			} else if (ent->DefaultType == 1) { /* REG_SZ */
				UNICODE_STRING src;

				nt_RtlInitUnicodeString(&src, (const WCHAR *)ent->DefaultData);
				nt_RtlCopyUnicodeString((PUNICODE_STRING)ent->EntryContext, &src);
			}
		} else if (ent->QueryRoutine && ent->DefaultData) {
			NTSTATUS st = ent->QueryRoutine(ent->Name, ent->DefaultType,
							ent->DefaultData, ent->DefaultLength,
							context, ent->EntryContext);
			if (!NT_SUCCESS(st))
				return st;
		}
	}

	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlCopyMemory(PVOID dst, const void *src, SIZE_T len)
{
	if (dst && src && len > 0)
		memcpy(dst, src, len);
}

static void NTAPI nt_RtlMoveMemory(PVOID dst, const void *src, SIZE_T len)
{
	if (dst && src && len > 0)
		memmove(dst, src, len);
}

static void NTAPI nt_RtlZeroMemory(PVOID dst, SIZE_T len)
{
	if (dst && len > 0)
		memset(dst, 0, len);
}

static void NTAPI nt_RtlFillMemory(PVOID dst, SIZE_T len, UCHAR fill)
{
	if (dst && len > 0)
		memset(dst, fill, len);
}

static SIZE_T NTAPI nt_RtlCompareMemory(const void *s1, const void *s2, SIZE_T len)
{
	const u8 *a = s1;
	const u8 *b = s2;
	SIZE_T i;

	if (!a || !b)
		return 0;
	for (i = 0; i < len; i++) {
		if (a[i] != b[i])
			break;
	}
	return i;
}

/* ---------------- Kernel CRT String & Memory Functions (MS_ABI) ---------------- */

static int NTAPI nt_strncmp(const char *s1, const char *s2, SIZE_T n)
{
	return strncmp(s1, s2, n);
}

static int NTAPI nt_strcmp(const char *s1, const char *s2)
{
	return strcmp(s1, s2);
}

static int NTAPI nt_stricmp(const char *s1, const char *s2)
{
	return strcasecmp(s1, s2);
}

static int NTAPI nt_strnicmp(const char *s1, const char *s2, SIZE_T n)
{
	return strncasecmp(s1, s2, n);
}

static SIZE_T NTAPI nt_strlen(const char *s)
{
	return s ? strlen(s) : 0;
}

static SIZE_T NTAPI nt_strnlen(const char *s, SIZE_T maxlen)
{
	return s ? strnlen(s, maxlen) : 0;
}

static char *NTAPI nt_strcpy(char *dst, const char *src)
{
	size_t i = 0;

	if (!dst || !src)
		return dst;
	while ((dst[i] = src[i]) != '\0')
		i++;
	return dst;
}

static char *NTAPI nt_strncpy(char *dst, const char *src, SIZE_T n)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	for (; i < n && src[i]; i++)
		dst[i] = src[i];
	for (; i < n; i++)
		dst[i] = '\0';
	return dst;
}

static const char *NTAPI nt_strstr(const char *haystack, const char *needle)
{
	if (!haystack || !needle)
		return NULL;
	return strstr(haystack, needle);
}

static const char *NTAPI nt_strchr(const char *s, int c)
{
	if (!s)
		return NULL;
	return strchr(s, c);
}

static SIZE_T NTAPI nt_wcslen(const WCHAR *s)
{
	SIZE_T n = 0;

	if (!s)
		return 0;
	while (s[n])
		n++;
	return n;
}

static int NTAPI nt_wcscmp(const WCHAR *s1, const WCHAR *s2)
{
	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	while (*s1 && *s1 == *s2) {
		s1++;
		s2++;
	}
	return (int)*s1 - (int)*s2;
}

static int NTAPI nt_wcsicmp(const WCHAR *s1, const WCHAR *s2)
{
	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	while (*s1 && gb_upcase_wchar(*s1) == gb_upcase_wchar(*s2)) {
		s1++;
		s2++;
	}
	return (int)gb_upcase_wchar(*s1) - (int)gb_upcase_wchar(*s2);
}

static PVOID NTAPI nt_memcpy(PVOID dst, const void *src, SIZE_T n)
{
	if (dst && src && n > 0)
		memcpy(dst, src, n);
	return dst;
}

static PVOID NTAPI nt_memmove(PVOID dst, const void *src, SIZE_T n)
{
	if (dst && src && n > 0)
		memmove(dst, src, n);
	return dst;
}

static PVOID NTAPI nt_memset(PVOID dst, int c, SIZE_T n)
{
	if (dst && n > 0)
		memset(dst, c, n);
	return dst;
}

static int NTAPI nt_memcmp(const void *s1, const void *s2, SIZE_T n)
{
	if (!s1 || !s2 || n == 0)
		return 0;
	return memcmp(s1, s2, n);
}

/* ---------------- Kernel Zw* Executive Routines ---------------- */

static void gb_nt_path_to_linux(const char *nt_path, char *out, size_t out_sz)
{
	const char *p = nt_path;
	size_t i = 0;

	if (strncasecmp(p, "\\??\\", 4) == 0 || strncasecmp(p, "\\\\?\\", 4) == 0)
		p += 4;
	if ((p[0] == 'Z' || p[0] == 'z') && p[1] == ':')
		p += 2;
	else if (strncasecmp(p, "\\SystemRoot\\", 12) == 0)
		p += 11;

	while (*p && i + 1 < out_sz) {
		out[i++] = (*p == '\\') ? '/' : *p;
		p++;
	}
	out[i] = '\0';
}

static NTSTATUS NTAPI nt_ZwClose(HANDLE handle)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;

	if (!handle)
		return STATUS_INVALID_HANDLE;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(handle);
	if (ent)
		list_del(&ent->list);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!ent)
		return STATUS_INVALID_HANDLE;

	gb_khandle_free_entry(ent);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwOpenProcess(PHANDLE proc_handle,
				       ACCESS_MASK desired_access,
				       POBJECT_ATTRIBUTES obj_attr,
				       PCLIENT_ID client_id)
{
	struct pid *pid;
	struct task_struct *task;
	HANDLE h;
	pid_t nr;

	(void)desired_access;
	(void)obj_attr;

	if (!proc_handle || !client_id)
		return STATUS_INVALID_PARAMETER;
	*proc_handle = NULL;

	nr = (pid_t)(uintptr_t)client_id->UniqueProcess;
	if (nr <= 0)
		return STATUS_INVALID_CID;

	pid = find_get_pid(nr);
	if (!pid)
		return STATUS_INVALID_CID;

	task = get_pid_task(pid, PIDTYPE_TGID);
	put_pid(pid);
	if (!task)
		return STATUS_INVALID_CID;

	h = gb_khandle_alloc(GB_KHND_PROCESS, task, NULL, NULL, NULL);
	if (!h) {
		put_task_struct(task);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*proc_handle = h;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_query_system_processes(PVOID buf, ULONG buf_len, PULONG ret_len)
{
	struct task_struct *p;
	ULONG needed = 0;
	ULONG offset = 0;
	SYSTEM_PROCESS_INFORMATION *prev = NULL;

	/* Pass 1: measure required buffer size under RCU */
	rcu_read_lock();
	for_each_process(p) {
		size_t namelen = strnlen(p->comm, TASK_COMM_LEN);
		ULONG entry_sz = ALIGN((ULONG)(sizeof(SYSTEM_PROCESS_INFORMATION) +
					       (namelen + 1) * sizeof(WCHAR)), 8);

		needed += entry_sz;
	}
	rcu_read_unlock();

	if (ret_len)
		*ret_len = needed;
	if (!buf || buf_len < needed)
		return STATUS_INFO_LENGTH_MISMATCH;

	memset(buf, 0, needed);

	/* Pass 2: fill entries */
	rcu_read_lock();
	for_each_process(p) {
		size_t namelen = strnlen(p->comm, TASK_COMM_LEN);
		ULONG entry_sz = ALIGN((ULONG)(sizeof(SYSTEM_PROCESS_INFORMATION) +
					       (namelen + 1) * sizeof(WCHAR)), 8);
		SYSTEM_PROCESS_INFORMATION *spi;
		WCHAR *name_buf;

		if (offset + entry_sz > buf_len) {
			rcu_read_unlock();
			if (ret_len)
				*ret_len = offset + entry_sz;
			return STATUS_INFO_LENGTH_MISMATCH;
		}

		spi = (SYSTEM_PROCESS_INFORMATION *)((u8 *)buf + offset);
		name_buf = (WCHAR *)((u8 *)spi + sizeof(SYSTEM_PROCESS_INFORMATION));
		gb_ascii_to_utf16(p->comm, name_buf, namelen + 1);

		spi->NumberOfThreads = (ULONG)get_nr_threads(p);
		spi->ImageName.Length = (USHORT)(namelen * sizeof(WCHAR));
		spi->ImageName.MaximumLength = (USHORT)((namelen + 1) * sizeof(WCHAR));
		spi->ImageName.Buffer = name_buf;
		spi->BasePriority = 8;
		spi->UniqueProcessId = (HANDLE)(uintptr_t)task_tgid_vnr(p);
		spi->InheritedFromUniqueProcessId =
			(HANDLE)(uintptr_t)task_tgid_vnr(rcu_dereference(p->real_parent));

		if (prev)
			prev->NextEntryOffset = (ULONG)((u8 *)spi - (u8 *)prev);
		prev = spi;
		offset += entry_sz;
	}
	rcu_read_unlock();

	if (ret_len)
		*ret_len = offset;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQuerySystemInformation(ULONG info_class,
						  PVOID sys_info,
						  ULONG sys_info_len,
						  PULONG ret_len)
{
	switch (info_class) {
	case 0: { /* SystemBasicInformation */
		struct {
			ULONG     Reserved;
			ULONG     TimerResolution;
			ULONG     PageSize;
			ULONG     NumberOfPhysicalPages;
			ULONG     LowestPhysicalPageNumber;
			ULONG     HighestPhysicalPageNumber;
			ULONG     AllocationGranularity;
			ULONG_PTR MinimumUserModeAddress;
			ULONG_PTR MaximumUserModeAddress;
			ULONG_PTR ActiveProcessorsAffinityMask;
			CCHAR     NumberOfProcessors;
			uint8_t   _pad[7];
		} basic;
		unsigned int ncpus = num_online_cpus();

		if (ret_len)
			*ret_len = sizeof(basic);
		if (!sys_info || sys_info_len < sizeof(basic))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&basic, 0, sizeof(basic));
		basic.TimerResolution = 156250;
		basic.PageSize = PAGE_SIZE;
		basic.NumberOfPhysicalPages = (ULONG)totalram_pages();
		basic.AllocationGranularity = 65536;
		basic.MinimumUserModeAddress = 0x10000ULL;
		basic.MaximumUserModeAddress = 0x00007FFFFFFEFFFFULL;
		basic.NumberOfProcessors = (CCHAR)ncpus;
		basic.ActiveProcessorsAffinityMask =
			(ncpus >= 64) ? ~0ULL : (BIT_ULL(ncpus) - 1ULL);
		memcpy(sys_info, &basic, sizeof(basic));
		return STATUS_SUCCESS;
	}
	case 5: /* SystemProcessInformation */
		return gb_query_system_processes(sys_info, sys_info_len, ret_len);
	case 11: /* SystemModuleInformation */
		return gb_host_query_modules((PRTL_PROCESS_MODULES)sys_info,
					     sys_info_len, ret_len);
	case 103: { /* SystemCodeIntegrityInformation */
		struct {
			ULONG Length;
			ULONG CodeIntegrityOptions;
		} ci = { 8, 0x00000001U }; /* CODEINTEGRITY_OPTION_ENABLED */

		if (ret_len)
			*ret_len = sizeof(ci);
		if (!sys_info || sys_info_len < sizeof(ci))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(sys_info, &ci, sizeof(ci));
		return STATUS_SUCCESS;
	}
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
}

static struct task_struct *gb_resolve_proc_handle(HANDLE proc_handle, bool *need_put)
{
	struct gb_khandle_entry *ent;
	struct task_struct *task = NULL;
	unsigned long flags;
	u64 hv = (u64)(uintptr_t)proc_handle;

	*need_put = false;
	if (hv == ~0ULL)
		return current->group_leader;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(proc_handle);
	if (ent && ent->kind == GB_KHND_PROCESS && ent->task) {
		task = ent->task;
		get_task_struct(task);
		*need_put = true;
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);
	return task;
}

static NTSTATUS NTAPI nt_ZwQueryInformationProcess(HANDLE proc_handle,
						   ULONG info_class,
						   PVOID proc_info,
						   ULONG proc_info_len,
						   PULONG ret_len)
{
	bool need_put = false;
	struct task_struct *task = gb_resolve_proc_handle(proc_handle, &need_put);
	NTSTATUS st = STATUS_INVALID_INFO_CLASS;

	if (!task)
		return STATUS_INVALID_HANDLE;

	switch (info_class) {
	case 0: { /* ProcessBasicInformation */
		PROCESS_BASIC_INFORMATION pbi;

		if (ret_len)
			*ret_len = sizeof(pbi);
		if (!proc_info || proc_info_len < sizeof(pbi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&pbi, 0, sizeof(pbi));
		pbi.ExitStatus = STATUS_PENDING;
		pbi.AffinityMask = ~0ULL;
		pbi.BasePriority = 8;
		pbi.UniqueProcessId = (ULONG_PTR)task_tgid_vnr(task);
		rcu_read_lock();
		pbi.InheritedFromUniqueProcessId =
			(ULONG_PTR)task_tgid_vnr(rcu_dereference(task->real_parent));
		rcu_read_unlock();
		memcpy(proc_info, &pbi, sizeof(pbi));
		st = STATUS_SUCCESS;
		break;
	}
	case 7: { /* ProcessDebugPort */
		ULONG_PTR port = 0;

		if (ret_len)
			*ret_len = sizeof(port);
		if (!proc_info || proc_info_len < sizeof(port)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memcpy(proc_info, &port, sizeof(port));
		st = STATUS_SUCCESS;
		break;
	}
	case 26: { /* ProcessWow64Information */
		ULONG_PTR wow64 = 0;

		if (ret_len)
			*ret_len = sizeof(wow64);
		if (!proc_info || proc_info_len < sizeof(wow64)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memcpy(proc_info, &wow64, sizeof(wow64));
		st = STATUS_SUCCESS;
		break;
	}
	case 27: /* ProcessImageFileName */
	case 43: { /* ProcessImageFileNameWin32 */
		char path_a[64];
		size_t nchars;
		ULONG needed;

		snprintf(path_a, sizeof(path_a), "\\Device\\HarddiskVolume1\\%s", task->comm);
		nchars = strlen(path_a);
		needed = (ULONG)(sizeof(UNICODE_STRING) + (nchars + 1) * sizeof(WCHAR));
		if (ret_len)
			*ret_len = needed;
		if (!proc_info || proc_info_len < needed) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		{
			PUNICODE_STRING u = (PUNICODE_STRING)proc_info;
			WCHAR *wb = (WCHAR *)((u8 *)proc_info + sizeof(UNICODE_STRING));

			gb_ascii_to_utf16(path_a, wb, nchars + 1);
			u->Length = (USHORT)(nchars * sizeof(WCHAR));
			u->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
			u->Buffer = wb;
		}
		st = STATUS_SUCCESS;
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	if (need_put)
		put_task_struct(task);
	return st;
}

static ULONG gb_vm_flags_to_nt_protect(vm_flags_t vm_flags)
{
	bool r = !!(vm_flags & VM_READ);
	bool w = !!(vm_flags & VM_WRITE);
	bool x = !!(vm_flags & VM_EXEC);

	if (x && w)
		return NT_PAGE_EXECUTE_READWRITE;
	if (x && r)
		return NT_PAGE_EXECUTE_READ;
	if (x)
		return NT_PAGE_EXECUTE;
	if (w)
		return NT_PAGE_READWRITE;
	if (r)
		return NT_PAGE_READONLY;
	return NT_PAGE_NOACCESS;
}

static NTSTATUS NTAPI nt_ZwQueryVirtualMemory(HANDLE proc_handle,
					      PVOID base_addr,
					      ULONG info_class,
					      PVOID mem_info,
					      SIZE_T mem_info_len,
					      PSIZE_T ret_len)
{
	bool need_put = false;
	struct task_struct *task;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	MEMORY_BASIC_INFORMATION mbi;
	unsigned long addr = (unsigned long)base_addr & PAGE_MASK;

	if (info_class != 0) /* MemoryBasicInformation */
		return STATUS_INVALID_INFO_CLASS;
	if (ret_len)
		*ret_len = sizeof(mbi);
	if (!mem_info || mem_info_len < sizeof(mbi))
		return STATUS_INFO_LENGTH_MISMATCH;

	task = gb_resolve_proc_handle(proc_handle, &need_put);
	if (!task)
		return STATUS_INVALID_HANDLE;

	mm = get_task_mm(task);
	if (need_put)
		put_task_struct(task);
	if (!mm)
		return STATUS_INVALID_PARAMETER;

	memset(&mbi, 0, sizeof(mbi));
	mbi.BaseAddress = (PVOID)addr;

	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!vma || vma->vm_start > addr) {
		unsigned long next_start = vma ? vma->vm_start : (unsigned long)TASK_SIZE_MAX;

		mbi.AllocationBase = NULL;
		mbi.RegionSize = (next_start > addr) ? (next_start - addr) : PAGE_SIZE;
		mbi.State = MEM_FREE;
		mbi.Protect = NT_PAGE_NOACCESS;
		mbi.Type = 0;
	} else {
		ULONG prot = gb_vm_flags_to_nt_protect(vma->vm_flags);

		mbi.AllocationBase = (PVOID)vma->vm_start;
		mbi.AllocationProtect = prot;
		mbi.RegionSize = vma->vm_end - addr;
		mbi.State = MEM_COMMIT;
		mbi.Protect = prot;
		if (vma->vm_file)
			mbi.Type = (vma->vm_flags & VM_EXEC) ? MEM_IMAGE : MEM_MAPPED;
		else
			mbi.Type = MEM_PRIVATE;
	}
	mmap_read_unlock(mm);
	mmput(mm);

	memcpy(mem_info, &mbi, sizeof(mbi));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateFile(PHANDLE file_handle,
				      ACCESS_MASK desired_access,
				      POBJECT_ATTRIBUTES obj_attr,
				      PIO_STATUS_BLOCK iosb,
				      PLARGE_INTEGER alloc_size,
				      ULONG file_attr,
				      ULONG share_access,
				      ULONG create_disp,
				      ULONG create_opts,
				      PVOID ea_buf,
				      ULONG ea_len)
{
	char nt_path[GLASSBONE_MAX_NAME];
	char linux_path[GLASSBONE_MAX_NAME];
	struct file *filp;
	HANDLE h;
	int open_flags = O_RDWR;

	(void)desired_access;
	(void)alloc_size;
	(void)file_attr;
	(void)share_access;
	(void)create_opts;
	(void)ea_buf;
	(void)ea_len;

	if (!file_handle || !obj_attr || !obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	*file_handle = NULL;

	if (gb_utf16_to_ascii(obj_attr->ObjectName, nt_path, sizeof(nt_path)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	gb_nt_path_to_linux(nt_path, linux_path, sizeof(linux_path));
	if (create_disp == 0 || create_disp == 2 || create_disp == 3 || create_disp == 5)
		open_flags |= O_CREAT;
	if (create_disp == 0 || create_disp == 5)
		open_flags |= O_TRUNC;

	filp = filp_open(linux_path, open_flags, 0644);
	if (IS_ERR(filp)) {
		filp = filp_open(linux_path, O_RDONLY, 0);
		if (IS_ERR(filp)) {
			if (iosb) {
				iosb->Status = STATUS_OBJECT_NAME_NOT_FOUND;
				iosb->Information = 0;
			}
			return STATUS_OBJECT_NAME_NOT_FOUND;
		}
	}

	h = gb_khandle_alloc(GB_KHND_FILE, NULL, NULL, filp, NULL);
	if (!h) {
		filp_close(filp, NULL);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	*file_handle = h;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 1; /* FILE_OPENED */
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwReadFile(HANDLE file_handle,
				    HANDLE event,
				    PVOID apc_routine,
				    PVOID apc_context,
				    PIO_STATUS_BLOCK iosb,
				    PVOID buffer,
				    ULONG length,
				    PLARGE_INTEGER byte_offset,
				    PULONG key)
{
	struct gb_khandle_entry *ent;
	struct file *filp = NULL;
	unsigned long flags;
	loff_t pos;
	ssize_t nread;

	(void)event;
	(void)apc_routine;
	(void)apc_context;
	(void)key;

	if (!buffer && length > 0)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!filp)
		return STATUS_INVALID_HANDLE;

	pos = (byte_offset && byte_offset->QuadPart >= 0) ? (loff_t)byte_offset->QuadPart : filp->f_pos;
	nread = kernel_read(filp, buffer, length, &pos);
	if (nread >= 0)
		filp->f_pos = pos;
	fput(filp);

	if (nread < 0) {
		if (iosb) {
			iosb->Status = STATUS_UNSUCCESSFUL;
			iosb->Information = 0;
		}
		return STATUS_UNSUCCESSFUL;
	}
	if (nread == 0 && length > 0) {
		if (iosb) {
			iosb->Status = STATUS_END_OF_FILE;
			iosb->Information = 0;
		}
		return STATUS_END_OF_FILE;
	}

	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = (ULONG_PTR)nread;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwWriteFile(HANDLE file_handle,
				     HANDLE event,
				     PVOID apc_routine,
				     PVOID apc_context,
				     PIO_STATUS_BLOCK iosb,
				     PVOID buffer,
				     ULONG length,
				     PLARGE_INTEGER byte_offset,
				     PULONG key)
{
	struct gb_khandle_entry *ent;
	struct file *filp = NULL;
	unsigned long flags;
	loff_t pos;
	ssize_t nwritten;

	(void)event;
	(void)apc_routine;
	(void)apc_context;
	(void)key;

	if (!buffer && length > 0)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!filp)
		return STATUS_INVALID_HANDLE;

	pos = (byte_offset && byte_offset->QuadPart >= 0) ? (loff_t)byte_offset->QuadPart : filp->f_pos;
	nwritten = kernel_write(filp, buffer, length, &pos);
	if (nwritten >= 0)
		filp->f_pos = pos;
	fput(filp);

	if (nwritten < 0) {
		if (iosb) {
			iosb->Status = STATUS_UNSUCCESSFUL;
			iosb->Information = 0;
		}
		return STATUS_UNSUCCESSFUL;
	}

	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = (ULONG_PTR)nwritten;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwOpenKey(PHANDLE key_handle,
				   ACCESS_MASK desired_access,
				   POBJECT_ATTRIBUTES obj_attr)
{
	struct gb_reg_key *rk;
	HANDLE h;

	(void)desired_access;
	if (!key_handle || !obj_attr || !obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	*key_handle = NULL;

	rk = kzalloc(sizeof(*rk), GFP_KERNEL);
	if (!rk)
		return STATUS_INSUFFICIENT_RESOURCES;

	rk->magic = GB_KOBJ_REGKEY_MAGIC;
	gb_utf16_to_ascii(obj_attr->ObjectName, rk->path, sizeof(rk->path));

	h = gb_khandle_alloc(GB_KHND_REGKEY, NULL, NULL, NULL, rk);
	if (!h) {
		kfree(rk);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*key_handle = h;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_fill_reg_value(ULONG info_class,
				  const char *val_name,
				  ULONG reg_type,
				  const void *data,
				  ULONG data_len,
				  PVOID out_buf,
				  ULONG out_len,
				  PULONG result_len)
{
	if (info_class == 2) { /* KeyValuePartialInformation */
		ULONG needed = (ULONG)(offsetof(KEY_VALUE_PARTIAL_INFORMATION, Data) + data_len);

		if (result_len)
			*result_len = needed;
		if (!out_buf || out_len < needed)
			return STATUS_BUFFER_TOO_SMALL;
		{
			PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)out_buf;

			pi->TitleIndex = 0;
			pi->Type = reg_type;
			pi->DataLength = data_len;
			memcpy(pi->Data, data, data_len);
		}
		return STATUS_SUCCESS;
	}

	if (info_class == 1) { /* KeyValueFullInformation */
		size_t nchars = strlen(val_name);
		ULONG name_bytes = (ULONG)(nchars * sizeof(WCHAR));
		ULONG data_off = ALIGN((ULONG)(offsetof(KEY_VALUE_FULL_INFORMATION, Name) + name_bytes), 4);
		ULONG needed = data_off + data_len;

		if (result_len)
			*result_len = needed;
		if (!out_buf || out_len < needed)
			return STATUS_BUFFER_TOO_SMALL;
		{
			PKEY_VALUE_FULL_INFORMATION fi = (PKEY_VALUE_FULL_INFORMATION)out_buf;
			size_t i;

			memset(fi, 0, needed);
			fi->Type = reg_type;
			fi->NameLength = name_bytes;
			fi->DataOffset = data_off;
			fi->DataLength = data_len;
			for (i = 0; i < nchars; i++)
				fi->Name[i] = (WCHAR)(unsigned char)val_name[i];
			memcpy((u8 *)fi + data_off, data, data_len);
		}
		return STATUS_SUCCESS;
	}

	if (info_class == 0) { /* KeyValueBasicInformation */
		size_t nchars = strlen(val_name);
		ULONG name_bytes = (ULONG)(nchars * sizeof(WCHAR));
		ULONG needed = (ULONG)(offsetof(KEY_VALUE_BASIC_INFORMATION, Name) + name_bytes);

		if (result_len)
			*result_len = needed;
		if (!out_buf || out_len < needed)
			return STATUS_BUFFER_TOO_SMALL;
		{
			PKEY_VALUE_BASIC_INFORMATION bi = (PKEY_VALUE_BASIC_INFORMATION)out_buf;
			size_t i;

			bi->TitleIndex = 0;
			bi->Type = reg_type;
			bi->NameLength = name_bytes;
			for (i = 0; i < nchars; i++)
				bi->Name[i] = (WCHAR)(unsigned char)val_name[i];
		}
		return STATUS_SUCCESS;
	}

	return STATUS_INVALID_INFO_CLASS;
}

static NTSTATUS NTAPI nt_ZwQueryValueKey(HANDLE key_handle,
					 PUNICODE_STRING value_name,
					 ULONG info_class,
					 PVOID key_val_info,
					 ULONG length,
					 PULONG result_len)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;
	char vname[128];
	WCHAR wval[64];
	int n;

	if (!value_name)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(key_handle);
	if (!ent || ent->kind != GB_KHND_REGKEY) {
		spin_unlock_irqrestore(&gb_khandle_lock, flags);
		return STATUS_INVALID_HANDLE;
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	gb_utf16_to_ascii(value_name, vname, sizeof(vname));

	if (strcasecmp(vname, "CurrentBuild") == 0 ||
	    strcasecmp(vname, "CurrentBuildNumber") == 0) {
		n = gb_ascii_to_utf16("19045", wval, ARRAY_SIZE(wval));
		return gb_fill_reg_value(info_class, vname, 1 /* REG_SZ */, wval,
					 (ULONG)((n + 1) * sizeof(WCHAR)),
					 key_val_info, length, result_len);
	}
	if (strcasecmp(vname, "ProductName") == 0) {
		n = gb_ascii_to_utf16("Windows 10 Pro", wval, ARRAY_SIZE(wval));
		return gb_fill_reg_value(info_class, vname, 1, wval,
					 (ULONG)((n + 1) * sizeof(WCHAR)),
					 key_val_info, length, result_len);
	}
	if (strcasecmp(vname, "CurrentVersion") == 0) {
		n = gb_ascii_to_utf16("6.3", wval, ARRAY_SIZE(wval));
		return gb_fill_reg_value(info_class, vname, 1, wval,
					 (ULONG)((n + 1) * sizeof(WCHAR)),
					 key_val_info, length, result_len);
	}
	if (strcasecmp(vname, "SystemRoot") == 0) {
		n = gb_ascii_to_utf16("C:\\Windows", wval, ARRAY_SIZE(wval));
		return gb_fill_reg_value(info_class, vname, 1, wval,
					 (ULONG)((n + 1) * sizeof(WCHAR)),
					 key_val_info, length, result_len);
	}
	if (strcasecmp(vname, "CurrentMajorVersionNumber") == 0) {
		ULONG v = 10;

		return gb_fill_reg_value(info_class, vname, 4 /* REG_DWORD */, &v,
					 sizeof(v), key_val_info, length, result_len);
	}
	if (strcasecmp(vname, "CurrentMinorVersionNumber") == 0) {
		ULONG v = 0;

		return gb_fill_reg_value(info_class, vname, 4, &v,
					 sizeof(v), key_val_info, length, result_len);
	}

	return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* ---------------- I/O Manager ---------------- */

static NTSTATUS NTAPI nt_IoCreateDevice(PDRIVER_OBJECT drv_obj,
					ULONG dev_ext_size,
					PUNICODE_STRING dev_name,
					ULONG dev_type,
					ULONG dev_chars,
					BOOLEAN exclusive,
					PDEVICE_OBJECT *out_dev)
{
	return gb_host_register_device(drv_obj, dev_ext_size, dev_name,
				       dev_type, dev_chars, exclusive, out_dev);
}

static NTSTATUS NTAPI nt_IoCreateDeviceSecure(PDRIVER_OBJECT drv_obj,
					      ULONG dev_ext_size,
					      PUNICODE_STRING dev_name,
					      ULONG dev_type,
					      ULONG dev_chars,
					      BOOLEAN exclusive,
					      PUNICODE_STRING default_sddl,
					      PVOID device_class_guid,
					      PDEVICE_OBJECT *out_dev)
{
	(void)default_sddl;
	(void)device_class_guid;
	return gb_host_register_device(drv_obj, dev_ext_size, dev_name,
				       dev_type, dev_chars, exclusive, out_dev);
}

static void NTAPI nt_IoDeleteDevice(PDEVICE_OBJECT dev_obj)
{
	gb_host_unregister_device(dev_obj);
}

static NTSTATUS NTAPI nt_IoCreateSymbolicLink(PUNICODE_STRING sym_name,
					      PUNICODE_STRING dev_name)
{
	char sym_a[GLASSBONE_MAX_NAME];
	char dev_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	gb_utf16_to_ascii(dev_name, dev_a, sizeof(dev_a));
	return gb_host_register_symlink(sym_a, dev_a);
}

static NTSTATUS NTAPI nt_IoDeleteSymbolicLink(PUNICODE_STRING sym_name)
{
	char sym_a[GLASSBONE_MAX_NAME];

	gb_utf16_to_ascii(sym_name, sym_a, sizeof(sym_a));
	return gb_host_unregister_symlink(sym_a);
}

static void NTAPI nt_IoCompleteRequest(PIRP irp, CCHAR priority_boost)
{
	(void)priority_boost;
	if (!irp)
		return;
	irp->PendingReturned = 0;
}

static PEPROCESS NTAPI nt_IoGetCurrentProcess(void)
{
	return (PEPROCESS)current->group_leader;
}

static NTSTATUS NTAPI nt_IoCreateDriver(PUNICODE_STRING driver_name,
					PDRIVER_INITIALIZE init_fn)
{
	return gb_host_create_driver(driver_name, init_fn);
}

static NTSTATUS NTAPI nt_IoGetDeviceObjectPointer(PUNICODE_STRING obj_name,
						  ACCESS_MASK desired_access,
						  PVOID *out_file_obj,
						  PDEVICE_OBJECT *out_dev_obj)
{
	char name_a[GLASSBONE_MAX_NAME];
	PDEVICE_OBJECT dobj;

	(void)desired_access;
	if (!obj_name || !out_dev_obj)
		return STATUS_INVALID_PARAMETER;

	gb_utf16_to_ascii(obj_name, name_a, sizeof(name_a));
	dobj = gb_host_find_device_object(name_a);
	if (!dobj)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	*out_dev_obj = dobj;
	if (out_file_obj)
		*out_file_obj = &gb_type_file_obj;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoRegisterShutdownNotification(PDEVICE_OBJECT dev_obj)
{
	return gb_host_register_shutdown(dev_obj);
}

static void NTAPI nt_IoUnregisterShutdownNotification(PDEVICE_OBJECT dev_obj)
{
	gb_host_unregister_shutdown(dev_obj);
}

/* ---------------- fltmgr.sys Minifilter Shims ---------------- */

static NTSTATUS NTAPI flt_FltRegisterFilter(PDRIVER_OBJECT drv_obj,
					    const void *registration,
					    PVOID *out_filter)
{
	(void)registration;
	if (!drv_obj || !out_filter)
		return STATUS_INVALID_PARAMETER;
	*out_filter = (PVOID)drv_obj;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltUnregisterFilter(PVOID filter)
{
	(void)filter;
}

static NTSTATUS NTAPI flt_FltStartFiltering(PVOID filter)
{
	(void)filter;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltCreateCommunicationPort(PVOID filter,
						     PVOID *server_port,
						     POBJECT_ATTRIBUTES oa,
						     PVOID server_port_cookie,
						     PVOID connect_notify,
						     PVOID disconnect_notify,
						     PVOID message_notify,
						     LONG max_connections)
{
	(void)filter;
	(void)oa;
	(void)server_port_cookie;
	(void)connect_notify;
	(void)disconnect_notify;
	(void)message_notify;
	(void)max_connections;
	if (!server_port)
		return STATUS_INVALID_PARAMETER;
	*server_port = &gb_type_file_obj;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltCloseCommunicationPort(PVOID server_port)
{
	(void)server_port;
}

static void NTAPI flt_FltCloseClientPort(PVOID filter, PVOID *client_port)
{
	(void)filter;
	if (client_port)
		*client_port = NULL;
}

static NTSTATUS NTAPI flt_FltSendMessage(PVOID filter,
					 PVOID *client_port,
					 PVOID sender_buf,
					 ULONG sender_len,
					 PVOID reply_buf,
					 PULONG reply_len,
					 PLARGE_INTEGER timeout)
{
	(void)filter;
	(void)client_port;
	(void)sender_buf;
	(void)sender_len;
	(void)reply_buf;
	(void)reply_len;
	(void)timeout;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetFileNameInformation(PVOID callback_data,
						    ULONG name_options,
						    PVOID *out_info)
{
	(void)callback_data;
	(void)name_options;
	if (out_info)
		*out_info = NULL;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltParseFileNameInformation(PVOID info)
{
	(void)info;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltReleaseFileNameInformation(PVOID info)
{
	(void)info;
}

static NTSTATUS NTAPI flt_FltBuildDefaultSecurityDescriptor(PVOID *sd, ACCESS_MASK access)
{
	(void)access;
	if (!sd)
		return STATUS_INVALID_PARAMETER;
	*sd = gb_pool_alloc_common(64, 0x64536C46U, true);
	return *sd ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static void NTAPI flt_FltFreeSecurityDescriptor(PVOID sd)
{
	nt_ExFreePool(sd);
}

static PVOID NTAPI flt_FltGetRoutineAddress(const char *routine_name)
{
	return gb_resolve_nt_export("fltmgr.sys", routine_name, NULL);
}

/* ---------------- ndis.sys Shims ---------------- */

static ULONG NTAPI ndis_NdisGetVersion(void)
{
	return 0x00060050U; /* NDIS 6.80 */
}

static PVOID NTAPI ndis_NdisAllocateMemoryWithTagPriority(HANDLE ndis_handle,
							  ULONG length,
							  ULONG tag,
							  ULONG priority)
{
	(void)ndis_handle;
	(void)priority;
	return gb_pool_alloc_common(length, tag, false);
}

static void NTAPI ndis_NdisFreeMemory(PVOID va, ULONG length, ULONG flags)
{
	(void)length;
	(void)flags;
	nt_ExFreePool(va);
}

static void NTAPI ndis_NdisAllocateSpinLock(KSPIN_LOCK *lock)
{
	nt_KeInitializeSpinLock(lock);
}

static void NTAPI ndis_NdisFreeSpinLock(KSPIN_LOCK *lock)
{
	(void)lock;
}

static void NTAPI ndis_NdisAcquireSpinLock(KSPIN_LOCK *lock)
{
	nt_KeAcquireSpinLockRaiseToDpc(lock);
}

static void NTAPI ndis_NdisReleaseSpinLock(KSPIN_LOCK *lock)
{
	nt_KeReleaseSpinLock(lock, PASSIVE_LEVEL);
}

static void NTAPI ndis_NdisMSleep(ULONG usecs)
{
	if (usecs >= 1000)
		msleep_interruptible(usecs / 1000);
	else if (usecs > 0)
		usleep_range(usecs, usecs + 50);
}

static void NTAPI ndis_NdisGetCurrentSystemTime(PLARGE_INTEGER out_time)
{
	nt_KeQuerySystemTime(out_time);
}

/* ---------------- cng.sys / ksecdd.sys Shims ---------------- */

static NTSTATUS NTAPI cng_BCryptGenRandom(PVOID alg, UCHAR *buf, ULONG len, ULONG flags)
{
	(void)alg;
	(void)flags;
	if (!buf && len > 0)
		return STATUS_INVALID_PARAMETER;
	if (len > 0)
		get_random_bytes(buf, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptOpenAlgorithmProvider(PVOID *out_alg,
						      const WCHAR *alg_id,
						      const WCHAR *impl,
						      ULONG flags)
{
	(void)alg_id;
	(void)impl;
	(void)flags;
	if (!out_alg)
		return STATUS_INVALID_PARAMETER;
	*out_alg = &gb_type_event_obj;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptCloseAlgorithmProvider(PVOID alg, ULONG flags)
{
	(void)alg;
	(void)flags;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptGetProperty(PVOID obj, const WCHAR *prop,
					    UCHAR *out, ULONG out_len,
					    PULONG result_len, ULONG flags)
{
	ULONG val = 32;

	(void)obj;
	(void)prop;
	(void)flags;
	if (result_len)
		*result_len = sizeof(val);
	if (out && out_len >= sizeof(val))
		memcpy(out, &val, sizeof(val));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptCreateHash(PVOID alg, PVOID *out_hash,
					   UCHAR *hash_obj, ULONG hash_obj_len,
					   UCHAR *secret, ULONG secret_len, ULONG flags)
{
	(void)alg;
	(void)hash_obj;
	(void)hash_obj_len;
	(void)secret;
	(void)secret_len;
	(void)flags;
	if (!out_hash)
		return STATUS_INVALID_PARAMETER;
	*out_hash = &gb_type_event_obj;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptHashData(PVOID hash, UCHAR *in, ULONG in_len, ULONG flags)
{
	(void)hash;
	(void)in;
	(void)in_len;
	(void)flags;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptFinishHash(PVOID hash, UCHAR *out, ULONG out_len, ULONG flags)
{
	(void)hash;
	(void)flags;
	if (out && out_len > 0)
		memset(out, 0, out_len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI cng_BCryptDestroyHash(PVOID hash)
{
	(void)hash;
	return STATUS_SUCCESS;
}

/* ---------------- Compiler / CRT Helpers ---------------- */

static void NTAPI nt_security_check_cookie(ULONG_PTR cookie)
{
	(void)cookie;
}

static void NTAPI nt_chkstk(void)
{
}

/* ---------------- Export Lookup Tables ---------------- */

struct nt_export_entry {
	const char *name;
	void       *fn;
};

static const struct nt_export_entry ntoskrnl_exports[] = {
	/* Debug & Formatted Output */
	{ "DbgPrint",                           (void *)nt_DbgPrint },
	{ "DbgPrintEx",                         (void *)nt_DbgPrintEx },
	{ "_vsnprintf",                         (void *)nt_vsnprintf },
	{ "vsnprintf",                          (void *)nt_vsnprintf },
	{ "_snprintf",                          (void *)nt_snprintf },
	{ "sprintf",                            (void *)nt_sprintf },

	/* Pool Allocator & Lookaside Lists */
	{ "ExAllocatePool",                     (void *)nt_ExAllocatePool },
	{ "ExAllocatePool2",                    (void *)nt_ExAllocatePool2 },
	{ "ExAllocatePoolWithTag",              (void *)nt_ExAllocatePoolWithTag },
	{ "ExAllocatePoolWithQuotaTag",         (void *)nt_ExAllocatePoolWithQuotaTag },
	{ "ExAllocatePoolZero",                 (void *)nt_ExAllocatePoolZero },
	{ "ExFreePool",                         (void *)nt_ExFreePool },
	{ "ExFreePoolWithTag",                  (void *)nt_ExFreePoolWithTag },
	{ "ExInitializeNPagedLookasideList",    (void *)nt_ExInitializeNPagedLookasideList },
	{ "ExDeleteNPagedLookasideList",        (void *)nt_ExDeleteNPagedLookasideList },
	{ "ExAllocateFromNPagedLookasideList",  (void *)nt_ExAllocateFromNPagedLookasideList },
	{ "ExFreeToNPagedLookasideList",        (void *)nt_ExFreeToNPagedLookasideList },

	/* Process / Thread / Image Notification & ObCallbacks */
	{ "PsSetCreateProcessNotifyRoutine",    (void *)nt_PsSetCreateProcessNotifyRoutine },
	{ "PsSetCreateProcessNotifyRoutineEx",  (void *)nt_PsSetCreateProcessNotifyRoutineEx },
	{ "PsSetCreateProcessNotifyRoutineEx2", (void *)nt_PsSetCreateProcessNotifyRoutineEx2 },
	{ "PsSetCreateThreadNotifyRoutine",     (void *)nt_PsSetCreateThreadNotifyRoutine },
	{ "PsSetCreateThreadNotifyRoutineEx",   (void *)nt_PsSetCreateThreadNotifyRoutineEx },
	{ "PsRemoveCreateThreadNotifyRoutine",  (void *)nt_PsRemoveCreateThreadNotifyRoutine },
	{ "PsSetLoadImageNotifyRoutine",        (void *)nt_PsSetLoadImageNotifyRoutine },
	{ "PsSetLoadImageNotifyRoutineEx",      (void *)nt_PsSetLoadImageNotifyRoutineEx },
	{ "PsRemoveLoadImageNotifyRoutine",     (void *)nt_PsRemoveLoadImageNotifyRoutine },
	{ "ObRegisterCallbacks",                (void *)nt_ObRegisterCallbacks },
	{ "ObUnRegisterCallbacks",              (void *)nt_ObUnRegisterCallbacks },
	{ "ObGetFilterVersion",                 (void *)nt_ObGetFilterVersion },
	{ "PsProcessType",                      (void *)&gb_ps_process_type },
	{ "PsThreadType",                       (void *)&gb_ps_thread_type },
	{ "IoFileObjectType",                   (void *)&gb_io_file_type },
	{ "ExEventObjectType",                  (void *)&gb_ex_event_type },

	/* Process, Thread & Memory Introspection */
	{ "PsGetCurrentProcess",                (void *)nt_PsGetCurrentProcess },
	{ "PsGetCurrentProcessId",              (void *)nt_PsGetCurrentProcessId },
	{ "PsGetCurrentThread",                 (void *)nt_PsGetCurrentThread },
	{ "PsGetCurrentThreadId",               (void *)nt_PsGetCurrentThreadId },
	{ "PsGetProcessId",                     (void *)nt_PsGetProcessId },
	{ "PsGetThreadId",                      (void *)nt_PsGetThreadId },
	{ "PsGetThreadProcessId",               (void *)nt_PsGetThreadProcessId },
	{ "PsGetThreadProcess",                 (void *)nt_PsGetThreadProcess },
	{ "IoThreadToProcess",                  (void *)nt_PsGetThreadProcess },
	{ "PsGetProcessImageFileName",          (void *)nt_PsGetProcessImageFileName },
	{ "PsGetProcessWow64Process",           (void *)nt_PsGetProcessWow64Process },
	{ "PsGetProcessPeb",                    (void *)nt_PsGetProcessPeb },
	{ "PsGetProcessSectionBaseAddress",     (void *)nt_PsGetProcessSectionBaseAddress },
	{ "PsLookupProcessByProcessId",         (void *)nt_PsLookupProcessByProcessId },
	{ "PsLookupThreadByThreadId",           (void *)nt_PsLookupThreadByThreadId },
	{ "ObReferenceObjectByHandle",          (void *)nt_ObReferenceObjectByHandle },
	{ "ObfReferenceObject",                 (void *)nt_ObfReferenceObject },
	{ "ObReferenceObject",                  (void *)nt_ObfReferenceObject },
	{ "ObfDereferenceObject",               (void *)nt_ObfDereferenceObject },
	{ "ObDereferenceObject",                (void *)nt_ObfDereferenceObject },
	{ "MmCopyVirtualMemory",                (void *)nt_MmCopyVirtualMemory },
	{ "MmCopyMemory",                       (void *)nt_MmCopyMemory },
	{ "MmIsAddressValid",                   (void *)nt_MmIsAddressValid },
	{ "MmGetSystemRoutineAddress",          (void *)nt_MmGetSystemRoutineAddress },
	{ "MmGetPhysicalAddress",               (void *)nt_MmGetPhysicalAddress },
	{ "MmMapIoSpace",                       (void *)nt_MmMapIoSpace },
	{ "MmUnmapIoSpace",                     (void *)nt_MmUnmapIoSpace },
	{ "IoAllocateMdl",                      (void *)nt_IoAllocateMdl },
	{ "IoFreeMdl",                          (void *)nt_IoFreeMdl },
	{ "MmProbeAndLockPages",                (void *)nt_MmProbeAndLockPages },
	{ "MmUnlockPages",                      (void *)nt_MmUnlockPages },
	{ "MmMapLockedPagesSpecifyCache",       (void *)nt_MmMapLockedPagesSpecifyCache },
	{ "MmUnmapLockedPages",                 (void *)nt_MmUnmapLockedPages },

	/* System Threads */
	{ "PsCreateSystemThread",               (void *)nt_PsCreateSystemThread },
	{ "PsTerminateSystemThread",            (void *)nt_PsTerminateSystemThread },

	/* Synchronization, IRQL, Timing, Timers & DPCs */
	{ "KeWaitForSingleObject",              (void *)nt_KeWaitForSingleObject },
	{ "KeWaitForMultipleObjects",           (void *)nt_KeWaitForMultipleObjects },
	{ "KeDelayExecutionThread",             (void *)nt_KeDelayExecutionThread },
	{ "KeQuerySystemTime",                  (void *)nt_KeQuerySystemTime },
	{ "KeQuerySystemTimePrecise",           (void *)nt_KeQuerySystemTimePrecise },
	{ "KeQueryPerformanceCounter",          (void *)nt_KeQueryPerformanceCounter },
	{ "KeQueryTimeIncrement",               (void *)nt_KeQueryTimeIncrement },
	{ "KeQueryActiveProcessorCountEx",      (void *)nt_KeQueryActiveProcessorCountEx },
	{ "KeQueryActiveProcessorCount",        (void *)nt_KeQueryActiveProcessorCount },
	{ "KeGetCurrentProcessorNumberEx",      (void *)nt_KeGetCurrentProcessorNumberEx },
	{ "KeGetCurrentProcessorNumber",        (void *)nt_KeGetCurrentProcessorNumber },
	{ "KeGetCurrentIrql",                   (void *)nt_KeGetCurrentIrql },
	{ "KfRaiseIrql",                        (void *)nt_KfRaiseIrql },
	{ "KeLowerIrql",                        (void *)nt_KeLowerIrql },
	{ "KeRaiseIrqlToDpcLevel",              (void *)nt_KeRaiseIrqlToDpcLevel },
	{ "KeInitializeSpinLock",               (void *)nt_KeInitializeSpinLock },
	{ "KeAcquireSpinLockRaiseToDpc",        (void *)nt_KeAcquireSpinLockRaiseToDpc },
	{ "KeReleaseSpinLock",                  (void *)nt_KeReleaseSpinLock },
	{ "KeAcquireSpinLockAtDpcLevel",        (void *)nt_KeAcquireSpinLockAtDpcLevel },
	{ "KeReleaseSpinLockFromDpcLevel",      (void *)nt_KeReleaseSpinLockFromDpcLevel },
	{ "KeAcquireInStackQueuedSpinLock",     (void *)nt_KeAcquireInStackQueuedSpinLock },
	{ "KeReleaseInStackQueuedSpinLock",     (void *)nt_KeReleaseInStackQueuedSpinLock },
	{ "KeEnterCriticalRegion",              (void *)nt_KeEnterCriticalRegion },
	{ "KeLeaveCriticalRegion",              (void *)nt_KeLeaveCriticalRegion },
	{ "KeInitializeEvent",                  (void *)nt_KeInitializeEvent },
	{ "KeSetEvent",                         (void *)nt_KeSetEvent },
	{ "KeClearEvent",                       (void *)nt_KeClearEvent },
	{ "KeResetEvent",                       (void *)nt_KeResetEvent },
	{ "KeInitializeMutex",                  (void *)nt_KeInitializeMutex },
	{ "KeReleaseMutex",                     (void *)nt_KeReleaseMutex },
	{ "ExInitializeFastMutex",              (void *)nt_ExInitializeFastMutex },
	{ "ExAcquireFastMutex",                 (void *)nt_ExAcquireFastMutex },
	{ "ExReleaseFastMutex",                 (void *)nt_ExReleaseFastMutex },
	{ "ExInitializeResourceLite",           (void *)nt_ExInitializeResourceLite },
	{ "ExAcquireResourceExclusiveLite",     (void *)nt_ExAcquireResourceExclusiveLite },
	{ "ExAcquireResourceSharedLite",        (void *)nt_ExAcquireResourceSharedLite },
	{ "ExReleaseResourceLite",              (void *)nt_ExReleaseResourceLite },
	{ "ExReleaseResourceForThreadLite",     (void *)nt_ExReleaseResourceForThreadLite },
	{ "ExDeleteResourceLite",               (void *)nt_ExDeleteResourceLite },
	{ "KeInitializeTimer",                  (void *)nt_KeInitializeTimer },
	{ "KeInitializeTimerEx",                (void *)nt_KeInitializeTimerEx },
	{ "KeSetTimer",                         (void *)nt_KeSetTimer },
	{ "KeSetTimerEx",                       (void *)nt_KeSetTimerEx },
	{ "KeCancelTimer",                      (void *)nt_KeCancelTimer },
	{ "KeInitializeDpc",                    (void *)nt_KeInitializeDpc },
	{ "KeInsertQueueDpc",                   (void *)nt_KeInsertQueueDpc },

	/* RTL & CRT Helpers */
	{ "RtlGetVersion",                      (void *)nt_RtlGetVersion },
	{ "RtlInitAnsiString",                  (void *)nt_RtlInitAnsiString },
	{ "RtlInitString",                      (void *)nt_RtlInitAnsiString },
	{ "RtlInitUnicodeString",               (void *)nt_RtlInitUnicodeString },
	{ "RtlAnsiStringToUnicodeString",       (void *)nt_RtlAnsiStringToUnicodeString },
	{ "RtlUnicodeStringToAnsiString",       (void *)nt_RtlUnicodeStringToAnsiString },
	{ "RtlCompareUnicodeString",            (void *)nt_RtlCompareUnicodeString },
	{ "RtlEqualUnicodeString",              (void *)nt_RtlEqualUnicodeString },
	{ "RtlCopyUnicodeString",               (void *)nt_RtlCopyUnicodeString },
	{ "RtlFreeUnicodeString",               (void *)nt_RtlFreeUnicodeString },
	{ "RtlFreeAnsiString",                  (void *)nt_RtlFreeAnsiString },
	{ "RtlUpcaseUnicodeChar",               (void *)nt_RtlUpcaseUnicodeChar },
	{ "RtlRandomEx",                        (void *)nt_RtlRandomEx },
	{ "RtlRandom",                          (void *)nt_RtlRandomEx },
	{ "RtlQueryRegistryValues",             (void *)nt_RtlQueryRegistryValues },
	{ "RtlCopyMemory",                      (void *)nt_RtlCopyMemory },
	{ "RtlMoveMemory",                      (void *)nt_RtlMoveMemory },
	{ "RtlZeroMemory",                      (void *)nt_RtlZeroMemory },
	{ "RtlFillMemory",                      (void *)nt_RtlFillMemory },
	{ "RtlCompareMemory",                   (void *)nt_RtlCompareMemory },
	{ "strncmp",                            (void *)nt_strncmp },
	{ "strcmp",                             (void *)nt_strcmp },
	{ "_stricmp",                           (void *)nt_stricmp },
	{ "_strnicmp",                          (void *)nt_strnicmp },
	{ "strlen",                             (void *)nt_strlen },
	{ "strnlen",                            (void *)nt_strnlen },
	{ "strcpy",                             (void *)nt_strcpy },
	{ "strncpy",                            (void *)nt_strncpy },
	{ "strstr",                             (void *)nt_strstr },
	{ "strchr",                             (void *)nt_strchr },
	{ "wcslen",                             (void *)nt_wcslen },
	{ "wcscmp",                             (void *)nt_wcscmp },
	{ "_wcsicmp",                           (void *)nt_wcsicmp },
	{ "memcpy",                             (void *)nt_memcpy },
	{ "memmove",                            (void *)nt_memmove },
	{ "memset",                             (void *)nt_memset },
	{ "memcmp",                             (void *)nt_memcmp },

	/* Kernel Zw* Executive Calls */
	{ "ZwClose",                            (void *)nt_ZwClose },
	{ "ZwOpenProcess",                      (void *)nt_ZwOpenProcess },
	{ "ZwQuerySystemInformation",           (void *)nt_ZwQuerySystemInformation },
	{ "ZwQueryInformationProcess",          (void *)nt_ZwQueryInformationProcess },
	{ "ZwQueryVirtualMemory",               (void *)nt_ZwQueryVirtualMemory },
	{ "ZwCreateFile",                       (void *)nt_ZwCreateFile },
	{ "ZwReadFile",                         (void *)nt_ZwReadFile },
	{ "ZwWriteFile",                        (void *)nt_ZwWriteFile },
	{ "ZwOpenKey",                          (void *)nt_ZwOpenKey },
	{ "ZwQueryValueKey",                    (void *)nt_ZwQueryValueKey },

	/* I/O Manager */
	{ "IoGetCurrentProcess",                (void *)nt_IoGetCurrentProcess },
	{ "IoCreateDriver",                     (void *)nt_IoCreateDriver },
	{ "IoGetDeviceObjectPointer",           (void *)nt_IoGetDeviceObjectPointer },
	{ "IoRegisterShutdownNotification",     (void *)nt_IoRegisterShutdownNotification },
	{ "IoUnregisterShutdownNotification",   (void *)nt_IoUnregisterShutdownNotification },
	{ "IoCreateDevice",                     (void *)nt_IoCreateDevice },
	{ "IoCreateDeviceSecure",               (void *)nt_IoCreateDeviceSecure },
	{ "IoDeleteDevice",                     (void *)nt_IoDeleteDevice },
	{ "IoCreateSymbolicLink",               (void *)nt_IoCreateSymbolicLink },
	{ "IoDeleteSymbolicLink",               (void *)nt_IoDeleteSymbolicLink },
	{ "IoCompleteRequest",                  (void *)nt_IoCompleteRequest },
	{ "IofCompleteRequest",                 (void *)nt_IoCompleteRequest },

	/* Compiler / CRT Runtime Helpers */
	{ "__security_check_cookie",            (void *)nt_security_check_cookie },
	{ "__chkstk",                           (void *)nt_chkstk },
	{ "___chkstk_ms",                       (void *)nt_chkstk },
};

static const struct nt_export_entry fltmgr_exports[] = {
	{ "FltRegisterFilter",                  (void *)flt_FltRegisterFilter },
	{ "FltUnregisterFilter",                (void *)flt_FltUnregisterFilter },
	{ "FltStartFiltering",                  (void *)flt_FltStartFiltering },
	{ "FltCreateCommunicationPort",         (void *)flt_FltCreateCommunicationPort },
	{ "FltCloseCommunicationPort",          (void *)flt_FltCloseCommunicationPort },
	{ "FltCloseClientPort",                 (void *)flt_FltCloseClientPort },
	{ "FltSendMessage",                     (void *)flt_FltSendMessage },
	{ "FltGetFileNameInformation",          (void *)flt_FltGetFileNameInformation },
	{ "FltParseFileNameInformation",        (void *)flt_FltParseFileNameInformation },
	{ "FltReleaseFileNameInformation",      (void *)flt_FltReleaseFileNameInformation },
	{ "FltBuildDefaultSecurityDescriptor",  (void *)flt_FltBuildDefaultSecurityDescriptor },
	{ "FltFreeSecurityDescriptor",          (void *)flt_FltFreeSecurityDescriptor },
	{ "FltGetRoutineAddress",               (void *)flt_FltGetRoutineAddress },
};

static const struct nt_export_entry ndis_exports[] = {
	{ "NdisGetVersion",                     (void *)ndis_NdisGetVersion },
	{ "NdisAllocateMemoryWithTagPriority",  (void *)ndis_NdisAllocateMemoryWithTagPriority },
	{ "NdisFreeMemory",                     (void *)ndis_NdisFreeMemory },
	{ "NdisAllocateSpinLock",               (void *)ndis_NdisAllocateSpinLock },
	{ "NdisFreeSpinLock",                   (void *)ndis_NdisFreeSpinLock },
	{ "NdisAcquireSpinLock",                (void *)ndis_NdisAcquireSpinLock },
	{ "NdisReleaseSpinLock",                (void *)ndis_NdisReleaseSpinLock },
	{ "NdisMSleep",                         (void *)ndis_NdisMSleep },
	{ "NdisGetCurrentSystemTime",           (void *)ndis_NdisGetCurrentSystemTime },
};

static const struct nt_export_entry cng_exports[] = {
	{ "BCryptGenRandom",                    (void *)cng_BCryptGenRandom },
	{ "BCryptOpenAlgorithmProvider",        (void *)cng_BCryptOpenAlgorithmProvider },
	{ "BCryptCloseAlgorithmProvider",       (void *)cng_BCryptCloseAlgorithmProvider },
	{ "BCryptGetProperty",                  (void *)cng_BCryptGetProperty },
	{ "BCryptCreateHash",                   (void *)cng_BCryptCreateHash },
	{ "BCryptHashData",                     (void *)cng_BCryptHashData },
	{ "BCryptFinishHash",                   (void *)cng_BCryptFinishHash },
	{ "BCryptDestroyHash",                  (void *)cng_BCryptDestroyHash },
};

static const struct nt_export_entry wdmsec_exports[] = {
	{ "IoCreateDeviceSecure",               (void *)nt_IoCreateDeviceSecure },
};

static void *lookup_in_table(const struct nt_export_entry *tbl,
			     size_t count,
			     const char *symbol_name)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (strcmp(tbl[i].name, symbol_name) == 0)
			return tbl[i].fn;
	}
	return NULL;
}

static void *gb_lookup_ntoskrnl_symbol(const char *symbol_name)
{
	void *fn = lookup_in_table(ntoskrnl_exports, ARRAY_SIZE(ntoskrnl_exports), symbol_name);

	if (fn)
		return fn;
	fn = lookup_in_table(fltmgr_exports, ARRAY_SIZE(fltmgr_exports), symbol_name);
	if (fn)
		return fn;
	fn = lookup_in_table(ndis_exports, ARRAY_SIZE(ndis_exports), symbol_name);
	if (fn)
		return fn;
	fn = lookup_in_table(cng_exports, ARRAY_SIZE(cng_exports), symbol_name);
	return fn;
}

static bool mod_name_is_ntoskrnl(const char *mod)
{
	return strcasecmp(mod, "ntoskrnl.exe") == 0 ||
	       strcasecmp(mod, "hal.dll") == 0 ||
	       strcasecmp(mod, "halmacpi.dll") == 0 ||
	       strcasecmp(mod, "kdcom.dll") == 0 ||
	       strcasecmp(mod, "ntkrnlpa.exe") == 0 ||
	       strcasecmp(mod, "ntkrnlmp.exe") == 0 ||
	       strcasecmp(mod, "ntkrpamp.exe") == 0;
}

void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx)
{
	void *fn = NULL;

	(void)ctx;
	if (!module_name || !symbol_name)
		return NULL;

	if (mod_name_is_ntoskrnl(module_name)) {
		fn = lookup_in_table(ntoskrnl_exports, ARRAY_SIZE(ntoskrnl_exports), symbol_name);
	} else if (strcasecmp(module_name, "fltmgr.sys") == 0) {
		fn = lookup_in_table(fltmgr_exports, ARRAY_SIZE(fltmgr_exports), symbol_name);
	} else if (strcasecmp(module_name, "ndis.sys") == 0) {
		fn = lookup_in_table(ndis_exports, ARRAY_SIZE(ndis_exports), symbol_name);
	} else if (strcasecmp(module_name, "cng.sys") == 0 ||
		   strcasecmp(module_name, "ksecdd.sys") == 0) {
		fn = lookup_in_table(cng_exports, ARRAY_SIZE(cng_exports), symbol_name);
	} else if (strcasecmp(module_name, "wdmsec.sys") == 0) {
		fn = lookup_in_table(wdmsec_exports, ARRAY_SIZE(wdmsec_exports), symbol_name);
	} else {
		pr_warn("glassbone: unsupported import module '%s' (symbol '%s')\n",
			module_name, symbol_name);
		return NULL;
	}

	if (!fn)
		pr_warn("glassbone: unresolved import %s!%s\n", module_name, symbol_name);
	return fn;
}

/* ---------------- Subsystem Init, Teardown & Per-Driver Cleanup ---------------- */

int gb_nt_exports_init(void)
{
	gb_dpc_wq = alloc_workqueue("glassbone_dpc", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!gb_dpc_wq)
		return -ENOMEM;
	return 0;
}

void gb_nt_exports_cleanup_driver(struct gb_loaded_driver *drv)
{
	struct gb_timer_entry *te, *te_tmp;
	struct gb_notify_entry *ne, *ne_tmp;
	struct gb_ob_callback_reg *ob, *ob_tmp;
	struct gb_eresource_entry *er, *er_tmp;
	struct gb_khandle_entry *kh, *kh_tmp;
	LIST_HEAD(dead_timers);
	LIST_HEAD(dead_handles);
	unsigned long flags;

	if (!drv)
		return;

	/* 1. Cancel and reclaim all active KTIMERs owned by this driver */
	spin_lock_irqsave(&gb_timer_lock, flags);
	list_for_each_entry_safe(te, te_tmp, &gb_timers, list) {
		if (te->owner == drv) {
			te->active = false;
			list_move(&te->list, &dead_timers);
		}
	}
	spin_unlock_irqrestore(&gb_timer_lock, flags);

	list_for_each_entry_safe(te, te_tmp, &dead_timers, list) {
		gb_timer_delete_sync(&te->ltimer);
		cancel_work_sync(&te->dpc_work);
		list_del(&te->list);
		kfree(te);
	}

	/* Flush any pending DPC work items before driver code is freed */
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);

	/* 2. Remove notification and ObCallback registrations */
	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry_safe(ne, ne_tmp, &gb_notifies, list) {
		if (ne->owner == drv) {
			list_del(&ne->list);
			kfree(ne);
		}
	}
	list_for_each_entry_safe(ob, ob_tmp, &gb_ob_callbacks, list) {
		if (ob->owner == drv) {
			list_del(&ob->list);
			kfree(ob->ops);
			kfree(ob);
		}
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);

	/* 3. Reclaim any leaked ERESOURCE backing rw_semaphores */
	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry_safe(er, er_tmp, &gb_eresources, list) {
		if (er->owner == drv) {
			list_del(&er->list);
			kfree(er);
		}
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);

	/* 4. Close any leaked kernel handles opened by this driver */
	spin_lock_irqsave(&gb_khandle_lock, flags);
	list_for_each_entry_safe(kh, kh_tmp, &gb_khandles, list) {
		if (kh->owner == drv)
			list_move(&kh->list, &dead_handles);
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	list_for_each_entry_safe(kh, kh_tmp, &dead_handles, list) {
		list_del(&kh->list);
		gb_khandle_free_entry(kh);
	}
}

void gb_nt_exports_exit(void)
{
	struct gb_task_ref *tr, *tr_tmp;
	struct gb_khandle_entry *kh, *kh_tmp;
	LIST_HEAD(dead_handles);
	unsigned long flags;

	if (gb_dpc_wq) {
		destroy_workqueue(gb_dpc_wq);
		gb_dpc_wq = NULL;
	}

	spin_lock_irqsave(&gb_khandle_lock, flags);
	list_splice_init(&gb_khandles, &dead_handles);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	list_for_each_entry_safe(kh, kh_tmp, &dead_handles, list) {
		list_del(&kh->list);
		gb_khandle_free_entry(kh);
	}

	spin_lock_irqsave(&gb_task_ref_lock, flags);
	list_for_each_entry_safe(tr, tr_tmp, &gb_task_refs, list) {
		list_del(&tr->list);
		while (tr->refs > 0) {
			put_task_struct(tr->task);
			tr->refs--;
		}
		kfree(tr);
	}
	spin_unlock_irqrestore(&gb_task_ref_lock, flags);
}
