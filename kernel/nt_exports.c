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

static struct gb_object_type_stub gb_type_process_obj   = { 0x50524F43U, "Process" };
static struct gb_object_type_stub gb_type_thread_obj    = { 0x54485244U, "Thread" };
static struct gb_object_type_stub gb_type_file_obj      = { 0x46494C45U, "File" };
static struct gb_object_type_stub gb_type_event_obj     = { 0x45564E54U, "Event" };
static struct gb_object_type_stub gb_type_device_obj    = { 0x44455643U, "Device" };
static struct gb_object_type_stub gb_type_driver_obj    = { 0x44525652U, "Driver" };
static struct gb_object_type_stub gb_type_semaphore_obj = { 0x53454D41U, "Semaphore" };

static POBJECT_TYPE gb_ps_process_type   = &gb_type_process_obj;
static POBJECT_TYPE gb_ps_thread_type    = &gb_type_thread_obj;
static POBJECT_TYPE gb_io_file_type      = &gb_type_file_obj;
static POBJECT_TYPE gb_ex_event_type     = &gb_type_event_obj;
static POBJECT_TYPE gb_io_device_type    = &gb_type_device_obj;
static POBJECT_TYPE gb_io_driver_type    = &gb_type_driver_obj;
static POBJECT_TYPE gb_ex_semaphore_type = &gb_type_semaphore_obj;

/* NT kernel global data exports */
static ULONG     gb_nt_build_number         = 0xF0004A65U; /* Retail NT 10.0.19045 */
static BOOLEAN   gb_kd_debugger_enabled     = 0;
static BOOLEAN   gb_kd_debugger_not_present = 1;
static CCHAR     gb_ke_number_processors    = 1;
static ULONG_PTR gb_mm_user_probe_address   = 0x00007FFFFFFF0000ULL;
static PEPROCESS gb_ps_initial_system_process;
static ULONG     gb_init_safe_boot_mode;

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
	GB_KHND_EVENT,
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
	PKEVENT                  kevent;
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
	case GB_KHND_EVENT:
		kfree(ent->kevent);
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
	case GB_KHND_EVENT:
		if (ent->kevent) {
			PVOID ev = (PVOID)ent->kevent;

			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = ev;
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

	gb_win64_call1(st->start_routine, (u64)(uintptr_t)st->start_context);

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
		gb_win64_call4(item->routine,
			       (u64)(uintptr_t)item->dpc,
			       (u64)(uintptr_t)item->ctx,
			       (u64)(uintptr_t)item->arg1,
			       (u64)(uintptr_t)item->arg2);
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
		gb_win64_call4(dpc->DeferredRoutine,
			       (u64)(uintptr_t)dpc,
			       (u64)(uintptr_t)dpc->DeferredContext,
			       (u64)(uintptr_t)dpc->SystemArgument1,
			       (u64)(uintptr_t)dpc->SystemArgument2);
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
		if (hdr->Type == SemaphoreObject) {
			return __sync_bool_compare_and_swap(&hdr->SignalState, state, state - 1);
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
			NTSTATUS st = (NTSTATUS)gb_win64_call6(
				ent->QueryRoutine,
				(u64)(uintptr_t)ent->Name,
				(u64)ent->DefaultType,
				(u64)(uintptr_t)ent->DefaultData,
				(u64)ent->DefaultLength,
				(u64)(uintptr_t)context,
				(u64)(uintptr_t)ent->EntryContext);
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
	if (irp->UserIosb)
		*irp->UserIosb = irp->IoStatus;
	if (irp->UserEvent)
		nt_KeSetEvent(irp->UserEvent, 0, 0);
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

static ULONG NTAPI nt_C_specific_handler(PVOID exc_rec, PVOID frame, PVOID ctx, PVOID disp_ctx)
{
	(void)exc_rec;
	(void)frame;
	(void)ctx;
	(void)disp_ctx;
	return 1; /* ExceptionContinueSearch */
}

static ULONG NTAPI nt_GSHandlerCheck(PVOID exc_rec, PVOID frame, PVOID ctx, PVOID disp_ctx)
{
	(void)exc_rec;
	(void)frame;
	(void)ctx;
	(void)disp_ctx;
	return 1; /* ExceptionContinueSearch */
}

static int NTAPI nt_purecall(void)
{
	pr_warn("glassbone: driver invoked _purecall\n");
	return 0;
}

/* ---------------- Wide-Char MS_ABI Formatter & Extended Kernel CRT ---------------- */

static void wbuf_append_ch(WCHAR *buf, size_t cap, size_t *pos, WCHAR c)
{
	if (buf && cap > 0 && *pos + 1 < cap)
		buf[*pos] = c;
	(*pos)++;
}

static void wbuf_append_astr(WCHAR *buf, size_t cap, size_t *pos, const char *s)
{
	if (!s)
		s = "(null)";
	while (*s)
		wbuf_append_ch(buf, cap, pos, (WCHAR)(unsigned char)*s++);
}

static void wbuf_append_wstr(WCHAR *buf, size_t cap, size_t *pos, const WCHAR *ws)
{
	if (!ws) {
		wbuf_append_astr(buf, cap, pos, "(null)");
		return;
	}
	while (*ws)
		wbuf_append_ch(buf, cap, pos, *ws++);
}

static void wbuf_append_u64(WCHAR *buf, size_t cap, size_t *pos,
			    u64 val, unsigned int base, bool upper,
			    int min_width, WCHAR pad)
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
		wbuf_append_ch(buf, cap, pos, pad);
		min_width--;
	}
	while (n > 0)
		wbuf_append_ch(buf, cap, pos, (WCHAR)(unsigned char)tmp[--n]);
}

static size_t gb_format_ms_va_w(WCHAR *out, size_t cap, const WCHAR *fmt,
				__builtin_ms_va_list ap)
{
	size_t pos = 0;

	if (!fmt) {
		if (out && cap > 0)
			out[0] = 0;
		return 0;
	}

	while (*fmt) {
		WCHAR pad = ' ';
		int width = 0;
		int lmod = 0;
		bool hmod = false;

		if (*fmt != '%') {
			wbuf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		fmt++;
		if (*fmt == '%') {
			wbuf_append_ch(out, cap, &pos, *fmt++);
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

			if (u && u->Buffer && u->Length > 0) {
				USHORT i, n = u->Length / sizeof(WCHAR);

				for (i = 0; i < n; i++)
					wbuf_append_ch(out, cap, &pos, u->Buffer[i]);
			}
			fmt += 2;
			continue;
		}
		if (*fmt == 'Z') {
			const ANSI_STRING *a = __builtin_va_arg(ap, const ANSI_STRING *);

			if (a && a->Buffer && a->Length > 0) {
				USHORT i;

				for (i = 0; i < a->Length; i++)
					wbuf_append_ch(out, cap, &pos, (WCHAR)(unsigned char)a->Buffer[i]);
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
			if (*fmt == 'h') {
				hmod = true;
				fmt++;
			}
		}

		switch (*fmt++) {
		case 's': {
			if (hmod) {
				const char *s = __builtin_va_arg(ap, const char *);

				wbuf_append_astr(out, cap, &pos, s);
			} else {
				const WCHAR *ws = __builtin_va_arg(ap, const WCHAR *);

				wbuf_append_wstr(out, cap, &pos, ws);
			}
			break;
		}
		case 'S': {
			const char *s = __builtin_va_arg(ap, const char *);

			wbuf_append_astr(out, cap, &pos, s);
			break;
		}
		case 'c': {
			int ch = __builtin_va_arg(ap, int);

			wbuf_append_ch(out, cap, &pos, (WCHAR)ch);
			break;
		}
		case 'd':
		case 'i': {
			s64 v = (lmod >= 2)
				? __builtin_va_arg(ap, s64)
				: (s64)__builtin_va_arg(ap, s32);

			if (v < 0) {
				wbuf_append_ch(out, cap, &pos, '-');
				wbuf_append_u64(out, cap, &pos, (u64)(-(v + 1)) + 1ULL,
						10, false, width, pad);
			} else {
				wbuf_append_u64(out, cap, &pos, (u64)v, 10, false, width, pad);
			}
			break;
		}
		case 'u': {
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			wbuf_append_u64(out, cap, &pos, v, 10, false, width, pad);
			break;
		}
		case 'x':
		case 'X': {
			bool upper = (fmt[-1] == 'X');
			u64 v = (lmod >= 2)
				? __builtin_va_arg(ap, u64)
				: (u64)__builtin_va_arg(ap, u32);

			wbuf_append_u64(out, cap, &pos, v, 16, upper, width, pad);
			break;
		}
		case 'p': {
			u64 v = (u64)(uintptr_t)__builtin_va_arg(ap, void *);

			wbuf_append_astr(out, cap, &pos, "0x");
			wbuf_append_u64(out, cap, &pos, v, 16, false, 16, '0');
			break;
		}
		case '\0':
			fmt--;
			break;
		default:
			wbuf_append_ch(out, cap, &pos, '?');
			break;
		}
	}

	if (out && cap > 0) {
		size_t term = (pos < cap) ? pos : (cap - 1);

		out[term] = 0;
	}
	return pos;
}

static int NTAPI nt_vsnwprintf(WCHAR *buf, size_t count, const WCHAR *fmt,
			       __builtin_ms_va_list ap)
{
	return (int)gb_format_ms_va_w(buf, count, fmt, ap);
}

static int NTAPI nt_snwprintf(WCHAR *buf, size_t count, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	size_t n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_format_ms_va_w(buf, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return (int)n;
}

static int NTAPI nt_swprintf(WCHAR *buf, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	size_t n;

	__builtin_ms_va_start(ap, fmt);
	n = gb_format_ms_va_w(buf, 2048, fmt, ap);
	__builtin_ms_va_end(ap);
	return (int)n;
}

static int NTAPI nt_wcsnicmp(const WCHAR *s1, const WCHAR *s2, SIZE_T n)
{
	SIZE_T i;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	for (i = 0; i < n; i++) {
		WCHAR c1 = gb_upcase_wchar(s1[i]);
		WCHAR c2 = gb_upcase_wchar(s2[i]);

		if (c1 != c2 || c1 == 0)
			return (int)c1 - (int)c2;
	}
	return 0;
}

static int NTAPI nt_wcsncmp(const WCHAR *s1, const WCHAR *s2, SIZE_T n)
{
	SIZE_T i;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	for (i = 0; i < n; i++) {
		if (s1[i] != s2[i] || s1[i] == 0)
			return (int)s1[i] - (int)s2[i];
	}
	return 0;
}

static const WCHAR *NTAPI nt_wcschr(const WCHAR *s, WCHAR c)
{
	if (!s)
		return NULL;
	while (*s) {
		if (*s == c)
			return s;
		s++;
	}
	return (c == 0) ? s : NULL;
}

static const WCHAR *NTAPI nt_wcsrchr(const WCHAR *s, WCHAR c)
{
	const WCHAR *last = NULL;

	if (!s)
		return NULL;
	while (*s) {
		if (*s == c)
			last = s;
		s++;
	}
	return (c == 0) ? s : last;
}

static const WCHAR *NTAPI nt_wcsstr(const WCHAR *haystack, const WCHAR *needle)
{
	SIZE_T nlen;

	if (!haystack || !needle)
		return NULL;
	if (!*needle)
		return haystack;
	nlen = nt_wcslen(needle);
	while (*haystack) {
		if (*haystack == *needle && nt_wcsncmp(haystack, needle, nlen) == 0)
			return haystack;
		haystack++;
	}
	return NULL;
}

static WCHAR *NTAPI nt_wcscpy(WCHAR *dst, const WCHAR *src)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	while ((dst[i] = src[i]) != 0)
		i++;
	return dst;
}

static WCHAR *NTAPI nt_wcsncpy(WCHAR *dst, const WCHAR *src, SIZE_T n)
{
	SIZE_T i = 0;

	if (!dst || !src)
		return dst;
	for (; i < n && src[i]; i++)
		dst[i] = src[i];
	for (; i < n; i++)
		dst[i] = 0;
	return dst;
}

static const char *NTAPI nt_strrchr(const char *s, int c)
{
	if (!s)
		return NULL;
	return strrchr(s, c);
}

static int NTAPI nt_memcpy_s(PVOID dst, SIZE_T dst_sz, const void *src, SIZE_T count)
{
	if (count == 0)
		return 0;
	if (!dst || !src || count > dst_sz) {
		if (dst && dst_sz > 0)
			memset(dst, 0, dst_sz);
		return 22; /* EINVAL */
	}
	memcpy(dst, src, count);
	return 0;
}

/* ---------------- Version, Hardware, Timing, Semaphores & Processor APIs ---------------- */

static BOOLEAN NTAPI nt_PsGetVersion(PULONG major, PULONG minor,
				     PULONG build, PUNICODE_STRING csd)
{
	if (major)
		*major = 10;
	if (minor)
		*minor = 0;
	if (build)
		*build = 19045;
	if (csd)
		csd->Length = 0;
	return 0; /* FALSE = free/retail build */
}

static ULONGLONG NTAPI nt_KeQueryInterruptTime(void)
{
	return (ULONGLONG)(ktime_get_ns() / 100ULL);
}

static ULONGLONG NTAPI nt_KeQueryInterruptTimePrecise(ULONG64 *qpc_ts)
{
	u64 t = ktime_get_ns() / 100ULL;

	if (qpc_ts)
		*qpc_ts = t;
	return (ULONGLONG)t;
}

static ULONGLONG NTAPI nt_KeQueryUnbiasedInterruptTime(void)
{
	return (ULONGLONG)(ktime_get_ns() / 100ULL);
}

static void NTAPI nt_KeQueryTickCount(PLARGE_INTEGER tick_count)
{
	if (tick_count)
		tick_count->QuadPart = (LONGLONG)(ktime_get_ns() / 15625000ULL);
}

static ULONG NTAPI nt_KeQueryMaximumProcessorCountEx(USHORT group_num)
{
	(void)group_num;
	return (ULONG)num_possible_cpus();
}

static ULONG NTAPI nt_KeQueryMaximumProcessorCount(void)
{
	return (ULONG)num_possible_cpus();
}

static NTSTATUS NTAPI nt_KeGetProcessorNumberFromIndex(ULONG proc_index,
						       PPROCESSOR_NUMBER proc_num)
{
	if (!proc_num || proc_index >= (ULONG)num_possible_cpus())
		return STATUS_INVALID_PARAMETER;
	proc_num->Group = 0;
	proc_num->Number = (UCHAR)proc_index;
	proc_num->Reserved = 0;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_KeGetProcessorIndexFromNumber(PPROCESSOR_NUMBER proc_num)
{
	if (!proc_num || proc_num->Group != 0 || proc_num->Number >= num_possible_cpus())
		return 0xFFFFFFFFU; /* INVALID_PROCESSOR_INDEX */
	return (ULONG)proc_num->Number;
}

static void NTAPI nt_KeStallExecutionProcessor(ULONG microsecs)
{
	ULONG rem = min(microsecs, 100000U);

	while (rem > 0) {
		ULONG chunk = min(rem, 1000U);

		udelay(chunk);
		rem -= chunk;
	}
}

static BOOLEAN NTAPI nt_KeIsExecutingDpc(void)
{
	return (in_softirq() || in_interrupt()) ? 1 : 0;
}

static void NTAPI nt_KeFlushQueuedDpcs(void)
{
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
}

static void NTAPI nt_KeBugCheckEx(ULONG code, ULONG_PTR p1, ULONG_PTR p2,
				  ULONG_PTR p3, ULONG_PTR p4)
{
	pr_err("glassbone: driver invoked KeBugCheckEx(0x%08x, 0x%llx, 0x%llx, 0x%llx, 0x%llx)\n",
	       code, (unsigned long long)p1, (unsigned long long)p2,
	       (unsigned long long)p3, (unsigned long long)p4);
	if (gb_nt_thread_driver())
		nt_PsTerminateSystemThread(STATUS_UNSUCCESSFUL);
}

static void NTAPI nt_KeBugCheck(ULONG code)
{
	nt_KeBugCheckEx(code, 0, 0, 0, 0);
}

static KPRIORITY NTAPI nt_KeSetPriorityThread(PETHREAD thread, KPRIORITY priority)
{
	(void)thread;
	(void)priority;
	return 8;
}

static KPROCESSOR_MODE NTAPI nt_ExGetPreviousMode(void)
{
	return KernelMode;
}

static LONG NTAPI nt_KeReadStateEvent(PKEVENT event)
{
	if (!event)
		return 0;
	return READ_ONCE(event->Header.SignalState);
}

static BOOLEAN NTAPI nt_KeReadStateTimer(PKTIMER timer)
{
	if (!timer)
		return 0;
	return READ_ONCE(timer->Header.SignalState) ? 1 : 0;
}

static void NTAPI nt_KeInitializeSemaphore(PKSEMAPHORE sem, LONG count, LONG limit)
{
	if (!sem)
		return;
	memset(sem, 0, sizeof(*sem));
	sem->Header.Type = SemaphoreObject;
	sem->Header.SignalState = count;
	sem->Limit = limit > 0 ? limit : 1;
}

static LONG NTAPI nt_KeReleaseSemaphore(PKSEMAPHORE sem, KPRIORITY inc,
					LONG adjustment, BOOLEAN wait)
{
	LONG prev;

	(void)inc;
	(void)wait;
	if (!sem || adjustment <= 0)
		return 0;
	prev = __sync_fetch_and_add(&sem->Header.SignalState, adjustment);
	if (sem->Limit > 0 && prev + adjustment > sem->Limit)
		__sync_lock_test_and_set(&sem->Header.SignalState, sem->Limit);
	return prev;
}

static BOOLEAN NTAPI nt_KeSetCoalescableTimer(PKTIMER timer, LARGE_INTEGER due_time,
					      ULONG period, ULONG tolerable_delay,
					      PKDPC dpc)
{
	(void)tolerable_delay;
	return nt_KeSetTimerEx(timer, due_time, (LONG)period, dpc);
}

/* ---------------- Process Attach, Probe, Memory & Object Extensions ---------------- */

static void NTAPI nt_KeStackAttachProcess(PEPROCESS process, PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	memset(apc_state, 0, sizeof(*apc_state));
	apc_state->Process = process;
}

static void NTAPI nt_KeUnstackDetachProcess(PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	apc_state->Process = NULL;
}

static void NTAPI nt_ProbeForRead(const void *addr, SIZE_T len, ULONG alignment)
{
	unsigned long start = (unsigned long)addr;

	if (len == 0)
		return;
	if (alignment > 1 && (start & (alignment - 1)))
		pr_warn_ratelimited("glassbone: ProbeForRead misaligned %p (align=%u)\n",
				    addr, alignment);
	if (start + len < start || start + len > gb_mm_user_probe_address)
		pr_warn_ratelimited("glassbone: ProbeForRead out-of-range %p+%zu\n",
				    addr, (size_t)len);
}

static void NTAPI nt_ProbeForWrite(PVOID addr, SIZE_T len, ULONG alignment)
{
	nt_ProbeForRead(addr, len, alignment);
}

static void NTAPI nt_MmBuildMdlForNonPagedPool(PMDL mdl)
{
	if (!mdl)
		return;
	mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA;
}

static PVOID NTAPI nt_MmMapIoSpaceEx(PHYSICAL_ADDRESS phys_addr,
				     SIZE_T num_bytes,
				     ULONG protect)
{
	(void)protect;
	return nt_MmMapIoSpace(phys_addr, num_bytes, 0);
}

static PVOID NTAPI nt_MmLockPagableDataSection(PVOID addr_within_section)
{
	return addr_within_section;
}

static void NTAPI nt_MmUnlockPagableImageSection(PVOID image_section_handle)
{
	(void)image_section_handle;
}

static void NTAPI nt_MmPageEntireDriver(PVOID addr_within_section)
{
	(void)addr_within_section;
}

static void NTAPI nt_MmResetDriverPaging(PVOID addr_within_section)
{
	(void)addr_within_section;
}

static void NTAPI nt_IoBuildPartialMdl(PMDL src_mdl, PMDL dst_mdl,
				       PVOID va, ULONG length)
{
	if (!src_mdl || !dst_mdl)
		return;
	memset(dst_mdl, 0, sizeof(*dst_mdl));
	dst_mdl->Size = sizeof(*dst_mdl);
	dst_mdl->Process = src_mdl->Process;
	dst_mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	dst_mdl->ByteOffset = (ULONG)offset_in_page(va);
	dst_mdl->ByteCount = length ? length : src_mdl->ByteCount;
	dst_mdl->MdlFlags = MDL_PARTIAL | (src_mdl->MdlFlags & MDL_PAGES_LOCKED);
	if (src_mdl->MappedSystemVa) {
		unsigned long src_base = (unsigned long)src_mdl->StartVa + src_mdl->ByteOffset;
		unsigned long delta = ((unsigned long)va >= src_base) ? ((unsigned long)va - src_base) : 0;

		dst_mdl->MappedSystemVa = (u8 *)src_mdl->MappedSystemVa + delta;
		dst_mdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED | MDL_MAPPED_TO_SYSTEM_VA;
	}
}

static NTSTATUS NTAPI nt_ObOpenObjectByPointer(PVOID object,
					       ULONG handle_attrs,
					       PVOID passed_access_state,
					       ACCESS_MASK desired_access,
					       POBJECT_TYPE obj_type,
					       KPROCESSOR_MODE access_mode,
					       PHANDLE out_handle)
{
	HANDLE h;
	u32 magic = 0;

	(void)handle_attrs;
	(void)passed_access_state;
	(void)desired_access;
	(void)access_mode;

	if (!object || !out_handle)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;

	if (copy_from_kernel_nofault(&magic, object, sizeof(magic)) == 0 &&
	    magic == GB_KOBJ_STHREAD_MAGIC) {
		struct gb_sys_thread *st = (struct gb_sys_thread *)object;

		refcount_inc(&st->refcnt);
		h = gb_khandle_alloc(GB_KHND_THREAD, NULL, st, NULL, NULL);
		if (!h) {
			gb_sthread_put(st);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		*out_handle = h;
		return STATUS_SUCCESS;
	}

	if (!obj_type || obj_type == gb_ps_process_type || obj_type == gb_ps_thread_type) {
		struct task_struct *t = (struct task_struct *)object;

		get_task_struct(t);
		h = gb_khandle_alloc(GB_KHND_PROCESS, t, NULL, NULL, NULL);
		if (!h) {
			put_task_struct(t);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		*out_handle = h;
		return STATUS_SUCCESS;
	}

	return STATUS_OBJECT_TYPE_MISMATCH;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByPointer(PVOID object,
						    ACCESS_MASK desired_access,
						    POBJECT_TYPE obj_type,
						    KPROCESSOR_MODE access_mode)
{
	(void)desired_access;
	(void)obj_type;
	(void)access_mode;
	if (!object)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(object);
	return STATUS_SUCCESS;
}

static LONG_PTR NTAPI nt_ObfReferenceObjectWithTag(PVOID object, ULONG tag)
{
	(void)tag;
	return nt_ObfReferenceObject(object);
}

static LONG_PTR NTAPI nt_ObfDereferenceObjectWithTag(PVOID object, ULONG tag)
{
	(void)tag;
	return nt_ObfDereferenceObject(object);
}

static BOOLEAN NTAPI nt_IoIs32bitProcess(PIRP irp)
{
	(void)irp;
	return 0;
}

static BOOLEAN NTAPI nt_IoIsWdmVersionAvailable(UCHAR major_ver, UCHAR minor_ver)
{
	if (major_ver < 6)
		return 1;
	if (major_ver == 6 && minor_ver == 0)
		return 1;
	return 0;
}

static PEPROCESS NTAPI nt_IoGetRequestorProcess(PIRP irp)
{
	(void)irp;
	return (PEPROCESS)current->group_leader;
}

static ULONG NTAPI nt_IoGetRequestorProcessId(PIRP irp)
{
	(void)irp;
	return (ULONG)task_tgid_vnr(current);
}

/* ---------------- PushLocks, Rundown, RW Spinlocks, Guarded Mutex, SList, LookasideEx ---------------- */

static void NTAPI nt_ExInitializePushLock(PEX_PUSH_LOCK push_lock)
{
	if (push_lock)
		*push_lock = 0;
}

static BOOLEAN NTAPI nt_ExTryAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return 0;
	return __sync_bool_compare_and_swap(push_lock, 0, 1) ? 1 : 0;
}

static void NTAPI nt_ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	while (!__sync_bool_compare_and_swap(push_lock, 0, 1)) {
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(20, 80);
	}
}

static void NTAPI nt_ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (push_lock)
		__sync_lock_test_and_set(push_lock, 0);
}

static void NTAPI nt_ExAcquirePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);

		/* Bit 0 = exclusive lock; bits [63:4] = shared reader count */
		if ((cur & 1ULL) == 0) {
			if (__sync_bool_compare_and_swap(push_lock, cur, cur + 16ULL))
				return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(20, 80);
	}
}

static void NTAPI nt_ExReleasePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);

		if (cur < 16ULL)
			return;
		if (__sync_bool_compare_and_swap(push_lock, cur, cur - 16ULL))
			return;
	}
}

/* Rundown protection: bit 0 = rundown active, bits [63:1] = ref count */
static void NTAPI nt_ExInitializeRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (ref)
		ref->Count = 0;
}

static void NTAPI nt_ExReInitializeRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (ref)
		__sync_lock_test_and_set(&ref->Count, 0);
}

static BOOLEAN NTAPI nt_ExAcquireRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return 0;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(ref->Count);

		if (cur & 1ULL)
			return 0;
		if (__sync_bool_compare_and_swap(&ref->Count, cur, cur + 2ULL))
			return 1;
	}
}

static void NTAPI nt_ExReleaseRundownProtection(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(ref->Count);

		if ((cur & ~1ULL) == 0)
			return;
		if (__sync_bool_compare_and_swap(&ref->Count, cur, cur - 2ULL))
			return;
	}
}

static void NTAPI nt_ExWaitForRundownProtectionRelease(PEX_RUNDOWN_REF ref)
{
	if (!ref)
		return;
	__sync_fetch_and_or(&ref->Count, 1ULL);
	while ((READ_ONCE(ref->Count) & ~1ULL) != 0) {
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 200);
	}
}

static void NTAPI nt_ExRundownCompleted(PEX_RUNDOWN_REF ref)
{
	if (ref)
		__sync_lock_test_and_set(&ref->Count, 1ULL);
}

/* Reader-writer EX_SPIN_LOCK: -1 = exclusive writer, >0 = reader count, 0 = unlocked */
static void NTAPI nt_ExAcquireSpinLockExclusiveAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!lock)
		return;
	while (!__sync_bool_compare_and_swap(lock, 0, -1))
		cpu_relax();
}

static void NTAPI nt_ExReleaseSpinLockExclusiveFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock)
		__sync_lock_test_and_set(lock, 0);
}

static KIRQL NTAPI nt_ExAcquireSpinLockExclusive(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	nt_ExAcquireSpinLockExclusiveAtDpcLevel(lock);
	return old;
}

static void NTAPI nt_ExReleaseSpinLockExclusive(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockExclusiveFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

static void NTAPI nt_ExAcquireSpinLockSharedAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!lock)
		return;
	for (;;) {
		LONG cur = READ_ONCE(*lock);

		if (cur >= 0 && __sync_bool_compare_and_swap(lock, cur, cur + 1))
			return;
		cpu_relax();
	}
}

static void NTAPI nt_ExReleaseSpinLockSharedFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock)
		__sync_fetch_and_sub(lock, 1);
}

static KIRQL NTAPI nt_ExAcquireSpinLockShared(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	nt_ExAcquireSpinLockSharedAtDpcLevel(lock);
	return old;
}

static void NTAPI nt_ExReleaseSpinLockShared(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockSharedFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

/* FastMutexUnsafe & GuardedMutex */
static void NTAPI nt_ExAcquireFastMutexUnsafe(PFAST_MUTEX fm)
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
}

static void NTAPI nt_ExReleaseFastMutexUnsafe(PFAST_MUTEX fm)
{
	if (!fm)
		return;
	fm->Owner = NULL;
	__sync_lock_test_and_set(&fm->Count, 1);
}

static void NTAPI nt_KeInitializeGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExInitializeFastMutex(gm);
}

static void NTAPI nt_KeAcquireGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExAcquireFastMutex(gm);
}

static void NTAPI nt_KeReleaseGuardedMutex(PKGUARDED_MUTEX gm)
{
	nt_ExReleaseFastMutex(gm);
}

/* Interlocked Singly-Linked Lists (SLIST_HEADER: Alignment=depth, Region=head ptr) */
static DEFINE_SPINLOCK(gb_slist_lock);

static void NTAPI nt_InitializeSListHead(PSLIST_HEADER head)
{
	if (!head)
		return;
	head->Alignment = 0;
	head->Region = 0;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedPushEntrySList(PSLIST_HEADER head,
							  PSLIST_ENTRY entry)
{
	PSLIST_ENTRY prev;
	unsigned long flags;

	if (!head || !entry)
		return NULL;
	spin_lock_irqsave(&gb_slist_lock, flags);
	prev = (PSLIST_ENTRY)(uintptr_t)head->Region;
	entry->Next = prev;
	head->Region = (ULONGLONG)(uintptr_t)entry;
	head->Alignment = (head->Alignment & ~0xFFFFULL) |
			  ((head->Alignment + 1ULL) & 0xFFFFULL);
	spin_unlock_irqrestore(&gb_slist_lock, flags);
	return prev;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedPopEntrySList(PSLIST_HEADER head)
{
	PSLIST_ENTRY top;
	unsigned long flags;

	if (!head)
		return NULL;
	spin_lock_irqsave(&gb_slist_lock, flags);
	top = (PSLIST_ENTRY)(uintptr_t)head->Region;
	if (top) {
		head->Region = (ULONGLONG)(uintptr_t)top->Next;
		if ((head->Alignment & 0xFFFFULL) > 0)
			head->Alignment = (head->Alignment & ~0xFFFFULL) |
					  ((head->Alignment - 1ULL) & 0xFFFFULL);
	}
	spin_unlock_irqrestore(&gb_slist_lock, flags);
	return top;
}

static PSLIST_ENTRY NTAPI nt_ExpInterlockedFlushSList(PSLIST_HEADER head)
{
	PSLIST_ENTRY first;
	unsigned long flags;

	if (!head)
		return NULL;
	spin_lock_irqsave(&gb_slist_lock, flags);
	first = (PSLIST_ENTRY)(uintptr_t)head->Region;
	head->Region = 0;
	head->Alignment &= ~0xFFFFULL;
	spin_unlock_irqrestore(&gb_slist_lock, flags);
	return first;
}

static USHORT NTAPI nt_ExQueryDepthSList(PSLIST_HEADER head)
{
	if (!head)
		return 0;
	return (USHORT)(READ_ONCE(head->Alignment) & 0xFFFFULL);
}

/* LookasideListEx */
static NTSTATUS NTAPI nt_ExInitializeLookasideListEx(PLOOKASIDE_LIST_EX la,
						     PALLOCATE_FUNCTION_EX alloc_fn,
						     PFREE_FUNCTION_EX free_fn,
						     ULONG pool_type,
						     ULONG flags,
						     SIZE_T size,
						     ULONG tag,
						     USHORT depth)
{
	(void)flags;
	if (!la || size == 0)
		return STATUS_INVALID_PARAMETER;
	memset(la, 0, sizeof(*la));
	la->AllocateEx = alloc_fn;
	la->FreeEx = free_fn;
	la->Type = pool_type;
	la->Size = (ULONG)size;
	la->Tag = tag;
	la->MaximumDepth = depth ? depth : 4;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ExDeleteLookasideListEx(PLOOKASIDE_LIST_EX la)
{
	if (la)
		memset(la, 0, sizeof(*la));
}

static PVOID NTAPI nt_ExAllocateFromLookasideListEx(PLOOKASIDE_LIST_EX la)
{
	if (!la || la->Size == 0)
		return NULL;
	la->TotalAllocates++;
	la->AllocateMisses++;
	if (la->AllocateEx)
		return la->AllocateEx(la->Type, la->Size, la->Tag, la);
	return gb_pool_alloc_common(la->Size, la->Tag, false);
}

static void NTAPI nt_ExFreeToLookasideListEx(PLOOKASIDE_LIST_EX la, PVOID entry)
{
	if (!entry)
		return;
	if (la) {
		la->TotalFrees++;
		la->FreeMisses++;
		if (la->FreeEx) {
			la->FreeEx(entry, la);
			return;
		}
	}
	nt_ExFreePool(entry);
}

/* ExAllocateTimer / ExSetTimer / ExCancelTimer / ExDeleteTimer */
struct gb_extimer_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PEXT_CALLBACK            callback;
	PVOID                    context;
	struct timer_list        ltimer;
	struct work_struct       work;
	u32                      period_ms;
	bool                     active;
};

static DEFINE_SPINLOCK(gb_extimer_lock);
static LIST_HEAD(gb_extimers);

static void gb_extimer_work_fn(struct work_struct *w)
{
	struct gb_extimer_entry *et = container_of(w, struct gb_extimer_entry, work);

	if (et->callback)
		gb_win64_call2(et->callback,
			       (u64)(uintptr_t)et,
			       (u64)(uintptr_t)et->context);
}

static void gb_extimer_cb(struct timer_list *t)
{
	struct gb_extimer_entry *et = gb_from_timer(et, t, ltimer);

	if (et->callback && gb_dpc_wq)
		queue_work(gb_dpc_wq, &et->work);
	if (et->active && et->period_ms > 0)
		mod_timer(&et->ltimer, jiffies + msecs_to_jiffies(et->period_ms));
	else
		et->active = false;
}

static PVOID NTAPI nt_ExAllocateTimer(PEXT_CALLBACK callback,
				      PVOID callback_ctx,
				      ULONG attributes)
{
	struct gb_extimer_entry *et;
	unsigned long flags;

	(void)attributes;
	et = kzalloc(sizeof(*et), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!et)
		return NULL;

	et->owner = gb_current_driver();
	et->callback = callback;
	et->context = callback_ctx;
	timer_setup(&et->ltimer, gb_extimer_cb, 0);
	INIT_WORK(&et->work, gb_extimer_work_fn);

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_add_tail(&et->list, &gb_extimers);
	spin_unlock_irqrestore(&gb_extimer_lock, flags);
	return (PVOID)et;
}

static BOOLEAN NTAPI nt_ExSetTimer(PVOID timer, LONGLONG due_time,
				   LONGLONG period, PVOID parameters)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	bool was_active;
	u64 usecs;

	(void)parameters;
	if (!et)
		return 0;

	was_active = et->active;
	et->period_ms = (period > 0) ? (u32)(period / 10000LL) : 0;
	et->active = true;
	usecs = gb_nt_timeout_to_usecs(due_time);
	mod_timer(&et->ltimer, jiffies + usecs_to_jiffies(usecs));
	return was_active ? 1 : 0;
}

static BOOLEAN NTAPI nt_ExCancelTimer(PVOID timer, PVOID parameters)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	bool was_active;

	(void)parameters;
	if (!et)
		return 0;
	was_active = et->active;
	et->active = false;
	gb_timer_delete_sync(&et->ltimer);
	return was_active ? 1 : 0;
}

static BOOLEAN NTAPI nt_ExDeleteTimer(PVOID timer, BOOLEAN cancel,
				      BOOLEAN wait, PEXT_DELETE_PARAMETERS params)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	struct gb_extimer_entry *iter, *tmp;
	bool found = false;
	bool was_active = false;
	unsigned long flags;

	(void)cancel;
	(void)wait;
	if (!et)
		return 0;

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_for_each_entry_safe(iter, tmp, &gb_extimers, list) {
		if (iter == et) {
			was_active = iter->active;
			iter->active = false;
			list_del(&iter->list);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_extimer_lock, flags);

	if (found) {
		gb_timer_delete_sync(&et->ltimer);
		cancel_work_sync(&et->work);
		if (params && params->DeleteCallback)
			params->DeleteCallback(params->DeleteContext);
		kfree(et);
	}
	return was_active ? 1 : 0;
}

/* ExUuidCreate (RFC 4122 version 4 UUID) */
static NTSTATUS NTAPI nt_ExUuidCreate(PGUID uuid)
{
	if (!uuid)
		return STATUS_INVALID_PARAMETER;
	get_random_bytes(uuid, sizeof(*uuid));
	uuid->Data3 = (USHORT)((uuid->Data3 & 0x0FFFU) | 0x4000U);
	uuid->Data4[0] = (UCHAR)((uuid->Data4[0] & 0x3FU) | 0x80U);
	return STATUS_SUCCESS;
}

/* ExCreateCallback / ExRegisterCallback / ExUnregisterCallback / ExNotifyCallback */
struct gb_ex_callback_obj {
	struct list_head list;
	char             name[128];
	struct list_head regs;
};

struct gb_ex_callback_reg {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PCALLBACK_FUNCTION       fn;
	PVOID                    ctx;
};

static DEFINE_SPINLOCK(gb_excb_lock);
static LIST_HEAD(gb_excb_objs);

static NTSTATUS NTAPI nt_ExCreateCallback(PVOID *out_cb_obj,
					  POBJECT_ATTRIBUTES obj_attr,
					  BOOLEAN create,
					  BOOLEAN allow_multiple)
{
	struct gb_ex_callback_obj *obj;
	char name[128] = "";
	unsigned long flags;

	(void)allow_multiple;
	if (!out_cb_obj)
		return STATUS_INVALID_PARAMETER;
	*out_cb_obj = NULL;

	if (obj_attr && obj_attr->ObjectName)
		gb_utf16_to_ascii(obj_attr->ObjectName, name, sizeof(name));

	if (name[0]) {
		spin_lock_irqsave(&gb_excb_lock, flags);
		list_for_each_entry(obj, &gb_excb_objs, list) {
			if (strcasecmp(obj->name, name) == 0) {
				spin_unlock_irqrestore(&gb_excb_lock, flags);
				*out_cb_obj = obj;
				return STATUS_SUCCESS;
			}
		}
		spin_unlock_irqrestore(&gb_excb_lock, flags);
	}

	if (!create)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	obj = kzalloc(sizeof(*obj), GFP_KERNEL);
	if (!obj)
		return STATUS_INSUFFICIENT_RESOURCES;

	strscpy(obj->name, name, sizeof(obj->name));
	INIT_LIST_HEAD(&obj->regs);

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_add_tail(&obj->list, &gb_excb_objs);
	spin_unlock_irqrestore(&gb_excb_lock, flags);

	*out_cb_obj = obj;
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_ExRegisterCallback(PVOID cb_obj, PCALLBACK_FUNCTION fn, PVOID ctx)
{
	struct gb_ex_callback_obj *obj = (struct gb_ex_callback_obj *)cb_obj;
	struct gb_ex_callback_reg *reg;
	unsigned long flags;

	if (!obj || !fn)
		return NULL;
	reg = kzalloc(sizeof(*reg), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!reg)
		return NULL;

	reg->owner = gb_current_driver();
	reg->fn = fn;
	reg->ctx = ctx;

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_add_tail(&reg->list, &obj->regs);
	spin_unlock_irqrestore(&gb_excb_lock, flags);
	return (PVOID)reg;
}

static void NTAPI nt_ExUnregisterCallback(PVOID cb_reg)
{
	struct gb_ex_callback_obj *obj;
	struct gb_ex_callback_reg *reg, *tmp;
	unsigned long flags;

	if (!cb_reg)
		return;
	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry(obj, &gb_excb_objs, list) {
		list_for_each_entry_safe(reg, tmp, &obj->regs, list) {
			if ((PVOID)reg == cb_reg) {
				list_del(&reg->list);
				spin_unlock_irqrestore(&gb_excb_lock, flags);
				kfree(reg);
				return;
			}
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);
}

static void NTAPI nt_ExNotifyCallback(PVOID cb_obj, PVOID arg1, PVOID arg2)
{
	struct gb_ex_callback_obj *obj = (struct gb_ex_callback_obj *)cb_obj;
	struct gb_ex_callback_reg *reg;
	PCALLBACK_FUNCTION fns[16];
	PVOID ctxs[16];
	size_t n = 0, i;
	unsigned long flags;

	if (!obj)
		return;
	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry(reg, &obj->regs, list) {
		if (n < ARRAY_SIZE(fns)) {
			fns[n] = reg->fn;
			ctxs[n] = reg->ctx;
			n++;
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);

	for (i = 0; i < n; i++) {
		if (fns[i])
			fns[i](ctxs[i], arg1, arg2);
	}
}

/* ---------------- I/O Work Items, IRPs, Device Stack, RemoveLock, ErrorLog, Power, WMI ---------------- */

struct gb_io_workitem {
	struct work_struct      work;
	PVOID                   io_obj;
	PIO_WORKITEM_ROUTINE    routine;
	PIO_WORKITEM_ROUTINE_EX routine_ex;
	PVOID                   context;
	bool                    is_ex;
	bool                    heap_alloc;
};

struct gb_ex_work_wrapper {
	struct work_struct     work;
	PWORKER_THREAD_ROUTINE fn;
	PVOID                  param;
};

static void gb_io_workitem_fn(struct work_struct *w)
{
	struct gb_io_workitem *wi = container_of(w, struct gb_io_workitem, work);

	if (wi->is_ex) {
		if (wi->routine_ex)
			gb_win64_call3(wi->routine_ex,
				       (u64)(uintptr_t)wi->io_obj,
				       (u64)(uintptr_t)wi->context,
				       (u64)(uintptr_t)wi);
	} else {
		if (wi->routine)
			gb_win64_call2(wi->routine,
				       (u64)(uintptr_t)wi->io_obj,
				       (u64)(uintptr_t)wi->context);
	}
}

static void gb_ex_work_fn(struct work_struct *w)
{
	struct gb_ex_work_wrapper *ww = container_of(w, struct gb_ex_work_wrapper, work);

	if (ww->fn)
		gb_win64_call1(ww->fn, (u64)(uintptr_t)ww->param);
	kfree(ww);
}

static ULONG NTAPI nt_IoSizeofWorkItem(void)
{
	return (ULONG)sizeof(struct gb_io_workitem);
}

static void NTAPI nt_IoInitializeWorkItem(PVOID io_obj, PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (!wi)
		return;
	memset(wi, 0, sizeof(*wi));
	wi->io_obj = io_obj;
	wi->heap_alloc = false;
	INIT_WORK(&wi->work, gb_io_workitem_fn);
}

static void NTAPI nt_IoUninitializeWorkItem(PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (wi)
		flush_work(&wi->work);
}

static PVOID NTAPI nt_IoAllocateWorkItem(PDEVICE_OBJECT dev_obj)
{
	struct gb_io_workitem *wi;

	wi = kzalloc(sizeof(*wi), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!wi)
		return NULL;
	wi->io_obj = (PVOID)dev_obj;
	wi->heap_alloc = true;
	INIT_WORK(&wi->work, gb_io_workitem_fn);
	return (PVOID)wi;
}

static void NTAPI nt_IoFreeWorkItem(PVOID wi_mem)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	if (!wi)
		return;
	flush_work(&wi->work);
	if (wi->heap_alloc)
		kfree(wi);
}

static void NTAPI nt_IoQueueWorkItem(PVOID wi_mem, PIO_WORKITEM_ROUTINE routine,
				     ULONG queue_type, PVOID context)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	(void)queue_type;
	if (!wi || !routine || !gb_dpc_wq)
		return;
	wi->routine = routine;
	wi->routine_ex = NULL;
	wi->context = context;
	wi->is_ex = false;
	queue_work(gb_dpc_wq, &wi->work);
}

static void NTAPI nt_IoQueueWorkItemEx(PVOID wi_mem, PIO_WORKITEM_ROUTINE_EX routine,
				       ULONG queue_type, PVOID context)
{
	struct gb_io_workitem *wi = (struct gb_io_workitem *)wi_mem;

	(void)queue_type;
	if (!wi || !routine || !gb_dpc_wq)
		return;
	wi->routine = NULL;
	wi->routine_ex = routine;
	wi->context = context;
	wi->is_ex = true;
	queue_work(gb_dpc_wq, &wi->work);
}

static void NTAPI nt_ExQueueWorkItem(PWORK_QUEUE_ITEM item, ULONG queue_type)
{
	struct gb_ex_work_wrapper *ww;

	(void)queue_type;
	if (!item || !item->WorkerRoutine || !gb_dpc_wq)
		return;
	ww = kmalloc(sizeof(*ww), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!ww)
		return;
	INIT_WORK(&ww->work, gb_ex_work_fn);
	ww->fn = item->WorkerRoutine;
	ww->param = item->Parameter;
	queue_work(gb_dpc_wq, &ww->work);
}

/* IRP Allocation, Reuse, Cancellation & Dispatch */
static DEFINE_SPINLOCK(gb_cancel_spinlock);

static void NTAPI nt_IoAcquireCancelSpinLock(KIRQL *old_irql)
{
	KIRQL prev = nt_KfRaiseIrql(DISPATCH_LEVEL);

	spin_lock(&gb_cancel_spinlock);
	if (old_irql)
		*old_irql = prev;
}

static void NTAPI nt_IoReleaseCancelSpinLock(KIRQL old_irql)
{
	spin_unlock(&gb_cancel_spinlock);
	nt_KeLowerIrql(old_irql);
}

static PIRP NTAPI nt_IoAllocateIrp(CCHAR stack_size, BOOLEAN charge_quota)
{
	size_t total_sz;
	u8 *mem;
	PIRP irp;
	PIO_STACK_LOCATION stacks;

	(void)charge_quota;
	if (stack_size <= 0)
		stack_size = 1;
	total_sz = sizeof(IRP) + (size_t)stack_size * sizeof(IO_STACK_LOCATION);
	mem = kzalloc(total_sz, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!mem)
		return NULL;

	irp = (PIRP)mem;
	stacks = (PIO_STACK_LOCATION)(mem + sizeof(IRP));
	irp->Type = 6; /* IO_TYPE_IRP */
	irp->Size = (USHORT)total_sz;
	irp->StackCount = stack_size;
	irp->CurrentLocation = (CCHAR)(stack_size + 1);
	irp->Tail.CurrentStackLocation = stacks + stack_size;
	return irp;
}

static void NTAPI nt_IoFreeIrp(PIRP irp)
{
	kfree(irp);
}

static void NTAPI nt_IoReuseIrp(PIRP irp, NTSTATUS status)
{
	CCHAR stack_count;
	USHORT size;
	PIO_STACK_LOCATION stacks;

	if (!irp)
		return;
	stack_count = irp->StackCount > 0 ? irp->StackCount : 1;
	size = irp->Size;
	memset(irp, 0, sizeof(*irp) + (size_t)stack_count * sizeof(IO_STACK_LOCATION));
	stacks = (PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP));
	irp->Type = 6;
	irp->Size = size;
	irp->StackCount = stack_count;
	irp->CurrentLocation = (CCHAR)(stack_count + 1);
	irp->Tail.CurrentStackLocation = stacks + stack_count;
	irp->IoStatus.Status = status;
}

static BOOLEAN NTAPI nt_IoCancelIrp(PIRP irp)
{
	if (!irp)
		return 0;
	irp->Cancel = 1;
	return 1;
}

static NTSTATUS NTAPI nt_IofCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	PIO_STACK_LOCATION sl;
	PDRIVER_DISPATCH fn = NULL;

	if (!dev_obj || !irp)
		return STATUS_INVALID_PARAMETER;
	if (irp->CurrentLocation <= 1 || !irp->Tail.CurrentStackLocation) {
		irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
		nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
		return STATUS_INVALID_DEVICE_REQUEST;
	}

	irp->CurrentLocation--;
	irp->Tail.CurrentStackLocation--;
	sl = irp->Tail.CurrentStackLocation;
	sl->DeviceObject = dev_obj;

	if (dev_obj->DriverObject && sl->MajorFunction <= IRP_MJ_MAXIMUM_FUNCTION)
		fn = dev_obj->DriverObject->MajorFunction[sl->MajorFunction];

	if (fn)
		return (NTSTATUS)gb_win64_call2(fn,
						(u64)(uintptr_t)dev_obj,
						(u64)(uintptr_t)irp);

	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_INVALID_DEVICE_REQUEST;
}

static BOOLEAN NTAPI nt_IoForwardIrpSynchronously(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	if (!dev_obj || !irp)
		return 0;
	nt_IofCallDriver(dev_obj, irp);
	return 1;
}

static PIRP NTAPI nt_IoBuildDeviceIoControlRequest(ULONG ioctl_code,
						   PDEVICE_OBJECT dev_obj,
						   PVOID in_buf,
						   ULONG in_len,
						   PVOID out_buf,
						   ULONG out_len,
						   BOOLEAN internal_ioctl,
						   PKEVENT event,
						   PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp = nt_IoAllocateIrp(stack_sz, 0);
	PIO_STACK_LOCATION next_sl;

	if (!irp)
		return NULL;
	irp->UserEvent = event;
	irp->UserIosb = iosb;
	irp->AssociatedIrp.SystemBuffer = in_buf ? in_buf : out_buf;
	irp->UserBuffer = out_buf;

	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = internal_ioctl ? IRP_MJ_INTERNAL_DEVICE_CONTROL : IRP_MJ_DEVICE_CONTROL;
	next_sl->Parameters.DeviceIoControl.IoControlCode = ioctl_code;
	next_sl->Parameters.DeviceIoControl.InputBufferLength = in_len;
	next_sl->Parameters.DeviceIoControl.OutputBufferLength = out_len;
	next_sl->Parameters.DeviceIoControl.Type3InputBuffer = in_buf;
	return irp;
}

static PIRP NTAPI nt_IoBuildSynchronousFsdRequest(ULONG major_fn,
						  PDEVICE_OBJECT dev_obj,
						  PVOID buffer,
						  ULONG length,
						  PLARGE_INTEGER starting_offset,
						  PKEVENT event,
						  PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp = nt_IoAllocateIrp(stack_sz, 0);
	PIO_STACK_LOCATION next_sl;

	if (!irp)
		return NULL;
	irp->UserEvent = event;
	irp->UserIosb = iosb;
	irp->AssociatedIrp.SystemBuffer = buffer;
	irp->UserBuffer = buffer;

	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = (uint8_t)major_fn;
	next_sl->Parameters.ReadWrite.Length = length;
	next_sl->Parameters.ReadWrite.ByteOffset = starting_offset ? starting_offset->QuadPart : 0;
	return irp;
}

/* Device Stack Helpers */
static PDEVICE_OBJECT NTAPI nt_IoAttachDeviceToDeviceStack(PDEVICE_OBJECT src_dev,
							   PDEVICE_OBJECT target_dev)
{
	PDEVICE_OBJECT top = target_dev;

	if (!src_dev || !target_dev)
		return NULL;
	while (top->AttachedDevice)
		top = top->AttachedDevice;
	top->AttachedDevice = src_dev;
	src_dev->StackSize = (CCHAR)(top->StackSize + 1);
	return top;
}

static void NTAPI nt_IoDetachDevice(PDEVICE_OBJECT target_dev)
{
	if (target_dev)
		target_dev->AttachedDevice = NULL;
}

static PDEVICE_OBJECT NTAPI nt_IoGetAttachedDeviceReference(PDEVICE_OBJECT dev_obj)
{
	PDEVICE_OBJECT top = dev_obj;

	if (!top)
		return NULL;
	while (top->AttachedDevice)
		top = top->AttachedDevice;
	top->ReferenceCount++;
	return top;
}

static PDEVICE_OBJECT NTAPI nt_IoGetRelatedDeviceObject(PVOID file_obj)
{
	(void)file_obj;
	return NULL;
}

/* IO_REMOVE_LOCK */
static void NTAPI nt_IoInitializeRemoveLockEx(PIO_REMOVE_LOCK lock,
					      ULONG alloc_tag,
					      ULONG max_locked_min,
					      ULONG high_watermark,
					      ULONG rem_lock_size)
{
	(void)alloc_tag;
	(void)max_locked_min;
	(void)high_watermark;
	(void)rem_lock_size;
	if (!lock)
		return;
	memset(lock, 0, sizeof(*lock));
	lock->Common.Removed = 0;
	lock->Common.IoCount = 1;
	nt_KeInitializeEvent(&lock->Common.RemoveEvent, NotificationEvent, 0);
}

static NTSTATUS NTAPI nt_IoAcquireRemoveLockEx(PIO_REMOVE_LOCK lock,
					       PVOID tag,
					       const char *file,
					       ULONG line,
					       ULONG rem_lock_size)
{
	(void)tag;
	(void)file;
	(void)line;
	(void)rem_lock_size;
	if (!lock)
		return STATUS_INVALID_PARAMETER;
	__sync_fetch_and_add(&lock->Common.IoCount, 1);
	if (READ_ONCE(lock->Common.Removed)) {
		if (__sync_sub_and_fetch(&lock->Common.IoCount, 1) == 0)
			nt_KeSetEvent(&lock->Common.RemoveEvent, 0, 0);
		return STATUS_DELETE_PENDING;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoReleaseRemoveLockEx(PIO_REMOVE_LOCK lock, PVOID tag, ULONG rem_lock_size)
{
	(void)tag;
	(void)rem_lock_size;
	if (!lock)
		return;
	if (__sync_sub_and_fetch(&lock->Common.IoCount, 1) == 0)
		nt_KeSetEvent(&lock->Common.RemoveEvent, 0, 0);
}

static void NTAPI nt_IoReleaseRemoveLockAndWaitEx(PIO_REMOVE_LOCK lock,
						  PVOID tag,
						  ULONG rem_lock_size)
{
	(void)tag;
	(void)rem_lock_size;
	if (!lock)
		return;
	WRITE_ONCE(lock->Common.Removed, 1);
	if (__sync_sub_and_fetch(&lock->Common.IoCount, 2) > 0)
		nt_KeWaitForSingleObject(&lock->Common.RemoveEvent, 0, KernelMode, 0, NULL);
}

/* Error Log, Power, WMI, FileSystem & Device Interface */
static PVOID NTAPI nt_IoAllocateErrorLogEntry(PVOID io_obj, UCHAR entry_size)
{
	(void)io_obj;
	if (entry_size == 0)
		return NULL;
	return kzalloc(entry_size, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
}

static void NTAPI nt_IoWriteErrorLogEntry(PVOID entry)
{
	kfree(entry);
}

static void NTAPI nt_IoFreeErrorLogEntry(PVOID entry)
{
	kfree(entry);
}

static NTSTATUS NTAPI nt_IoWMIRegistrationControl(PDEVICE_OBJECT dev_obj, ULONG action)
{
	(void)dev_obj;
	(void)action;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoWMIWriteEvent(PVOID wnode_event_item)
{
	nt_ExFreePool(wnode_event_item);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_IoWMIDeviceObjectToProviderId(PDEVICE_OBJECT dev_obj)
{
	return (ULONG)(uintptr_t)dev_obj;
}

static NTSTATUS NTAPI nt_PoCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	return nt_IofCallDriver(dev_obj, irp);
}

static void NTAPI nt_PoStartNextPowerIrp(PIRP irp)
{
	(void)irp;
}

static ULONG NTAPI nt_PoSetPowerState(PDEVICE_OBJECT dev_obj, ULONG type, ULONG state)
{
	(void)dev_obj;
	(void)type;
	return state;
}

static NTSTATUS NTAPI nt_PoRequestPowerIrp(PDEVICE_OBJECT dev_obj,
					   UCHAR minor_fn,
					   ULONG power_state,
					   PVOID completion_fn,
					   PVOID ctx,
					   PIRP *out_irp)
{
	(void)dev_obj;
	(void)minor_fn;
	(void)power_state;
	(void)completion_fn;
	(void)ctx;
	if (out_irp)
		*out_irp = NULL;
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoRegisterFileSystem(PDEVICE_OBJECT dev_obj)
{
	(void)dev_obj;
}

static void NTAPI nt_IoUnregisterFileSystem(PDEVICE_OBJECT dev_obj)
{
	(void)dev_obj;
}

static NTSTATUS NTAPI nt_IoRegisterDeviceInterface(PDEVICE_OBJECT pdo,
						   const GUID *iface_class_guid,
						   PUNICODE_STRING ref_str,
						   PUNICODE_STRING symbolic_link_name)
{
	static const char stub_link[] = "\\??\\GlassboneInterface";
	size_t nchars = sizeof(stub_link) - 1;
	WCHAR *buf;

	(void)pdo;
	(void)iface_class_guid;
	(void)ref_str;
	if (!symbolic_link_name)
		return STATUS_INVALID_PARAMETER;
	buf = gb_pool_alloc_common((nchars + 1) * sizeof(WCHAR), 0x66496F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_ascii_to_utf16(stub_link, buf, nchars + 1);
	symbolic_link_name->Buffer = buf;
	symbolic_link_name->Length = (USHORT)(nchars * sizeof(WCHAR));
	symbolic_link_name->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoSetDeviceInterfaceState(PUNICODE_STRING symbolic_link_name,
						   BOOLEAN enable)
{
	(void)symbolic_link_name;
	(void)enable;
	return STATUS_SUCCESS;
}

/* ---------------- ETW & Windows 10/11 Feature Configuration ---------------- */

static atomic64_t gb_etw_reg_seq = ATOMIC64_INIT(0x45545700ULL);

static NTSTATUS NTAPI nt_EtwRegister(const GUID *provider_id,
				     PVOID enable_cb,
				     PVOID cb_ctx,
				     ULONGLONG *reg_handle)
{
	(void)provider_id;
	(void)enable_cb;
	(void)cb_ctx;
	if (!reg_handle)
		return STATUS_INVALID_PARAMETER;
	*reg_handle = (ULONGLONG)atomic64_inc_return(&gb_etw_reg_seq);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwUnregister(ULONGLONG reg_handle)
{
	(void)reg_handle;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwWriteTransfer(ULONGLONG reg_handle,
					  const void *event_desc,
					  const GUID *activity_id,
					  const GUID *related_activity_id,
					  ULONG user_data_count,
					  PVOID user_data)
{
	(void)reg_handle;
	(void)event_desc;
	(void)activity_id;
	(void)related_activity_id;
	(void)user_data_count;
	(void)user_data;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwWrite(ULONGLONG reg_handle,
				  const void *event_desc,
				  const GUID *activity_id,
				  ULONG user_data_count,
				  PVOID user_data)
{
	return nt_EtwWriteTransfer(reg_handle, event_desc, activity_id, NULL,
				   user_data_count, user_data);
}

static NTSTATUS NTAPI nt_EtwSetInformation(ULONGLONG reg_handle,
					   ULONG info_class,
					   PVOID info,
					   ULONG info_len)
{
	(void)reg_handle;
	(void)info_class;
	(void)info;
	(void)info_len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_EtwActivityIdControl(ULONG control_code, PGUID activity_id)
{
	if (!activity_id)
		return STATUS_INVALID_PARAMETER;
	if (control_code == 3 || control_code == 4) /* CREATE_ID / CREATE_SET_ID */
		return nt_ExUuidCreate(activity_id);
	memset(activity_id, 0, sizeof(*activity_id));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlQueryFeatureConfiguration(ULONG feature_id,
						      ULONG config_type,
						      ULONGLONG *change_stamp,
						      PVOID feature_config)
{
	(void)feature_id;
	(void)config_type;
	if (change_stamp)
		*change_stamp = 1ULL;
	if (feature_config)
		memset(feature_config, 0, 12);
	return STATUS_NOT_FOUND;
}

static ULONGLONG NTAPI nt_RtlQueryFeatureConfigurationChangeStamp(void)
{
	return 1ULL;
}

static NTSTATUS NTAPI nt_RtlRegisterFeatureConfigurationChangeNotification(PVOID cb,
									   PVOID ctx,
									   ULONGLONG *stamp,
									   PVOID *out_reg)
{
	(void)cb;
	(void)ctx;
	if (stamp)
		*stamp = 1ULL;
	if (out_reg)
		*out_reg = &gb_type_event_obj;
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureConfigurationChangeNotification(PVOID reg)
{
	(void)reg;
}

static NTSTATUS NTAPI nt_RtlRegisterFeatureUsageProvider(PVOID provider, PVOID *out_reg)
{
	(void)provider;
	if (out_reg)
		*out_reg = &gb_type_event_obj;
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureUsageProvider(PVOID reg)
{
	(void)reg;
}

static NTSTATUS NTAPI nt_RtlArmFeatureUsageProviderFlushNotification(PVOID reg, PVOID cb, PVOID ctx)
{
	(void)reg;
	(void)cb;
	(void)ctx;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlRecordFeatureUsage(PVOID report, ULONG count)
{
	(void)report;
	(void)count;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlNotifyFeatureUsage(PVOID report)
{
	(void)report;
	return STATUS_SUCCESS;
}

/* ---------------- RTL Extended Strings, GUIDs, BitMaps, Security Descriptors & Registry ---------------- */

static BOOLEAN NTAPI nt_RtlPrefixUnicodeString(const UNICODE_STRING *prefix,
					       const UNICODE_STRING *str,
					       BOOLEAN case_insensitive)
{
	USHORT n, i;

	if (!prefix || !str)
		return 0;
	if (prefix->Length == 0)
		return 1;
	if (!prefix->Buffer || !str->Buffer || prefix->Length > str->Length)
		return 0;

	n = prefix->Length / sizeof(WCHAR);
	for (i = 0; i < n; i++) {
		WCHAR c1 = prefix->Buffer[i];
		WCHAR c2 = str->Buffer[i];

		if (case_insensitive) {
			c1 = gb_upcase_wchar(c1);
			c2 = gb_upcase_wchar(c2);
		}
		if (c1 != c2)
			return 0;
	}
	return 1;
}

static NTSTATUS NTAPI nt_RtlAppendUnicodeStringToString(PUNICODE_STRING dst,
							const UNICODE_STRING *src)
{
	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src || src->Length == 0)
		return STATUS_SUCCESS;
	if (!dst->Buffer || !src->Buffer)
		return STATUS_INVALID_PARAMETER;
	if ((ULONG)dst->Length + (ULONG)src->Length > dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;

	memcpy((u8 *)dst->Buffer + dst->Length, src->Buffer, src->Length);
	dst->Length = (USHORT)(dst->Length + src->Length);
	if ((ULONG)dst->Length + sizeof(WCHAR) <= dst->MaximumLength)
		dst->Buffer[dst->Length / sizeof(WCHAR)] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAppendUnicodeToString(PUNICODE_STRING dst, const WCHAR *src)
{
	UNICODE_STRING tmp;

	if (!src)
		return STATUS_SUCCESS;
	nt_RtlInitUnicodeString(&tmp, src);
	return nt_RtlAppendUnicodeStringToString(dst, &tmp);
}

static NTSTATUS NTAPI nt_RtlUnicodeStringToInteger(const UNICODE_STRING *str,
						   ULONG base,
						   PULONG value)
{
	USHORT i = 0, n;
	ULONG acc = 0;
	bool neg = false;

	if (!str || !value)
		return STATUS_INVALID_PARAMETER;
	*value = 0;
	if (!str->Buffer || str->Length == 0)
		return STATUS_SUCCESS;

	n = str->Length / sizeof(WCHAR);
	while (i < n && (str->Buffer[i] == ' ' || str->Buffer[i] == '\t'))
		i++;
	if (i < n && (str->Buffer[i] == '+' || str->Buffer[i] == '-')) {
		neg = (str->Buffer[i] == '-');
		i++;
	}
	if (base == 0) {
		base = 10;
		if (i + 1 < n && str->Buffer[i] == '0') {
			WCHAR p = str->Buffer[i + 1];

			if (p == 'x' || p == 'X') {
				base = 16;
				i += 2;
			} else if (p == 'o' || p == 'O') {
				base = 8;
				i += 2;
			} else if (p == 'b' || p == 'B') {
				base = 2;
				i += 2;
			}
		}
	}
	if (base != 2 && base != 8 && base != 10 && base != 16)
		return STATUS_INVALID_PARAMETER;

	for (; i < n; i++) {
		WCHAR c = str->Buffer[i];
		ULONG d;

		if (c >= '0' && c <= '9')
			d = (ULONG)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (ULONG)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			d = (ULONG)(c - 'A' + 10);
		else
			break;
		if (d >= base)
			break;
		acc = acc * base + d;
	}
	*value = neg ? (ULONG)(-(LONG)acc) : acc;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlIntegerToUnicodeString(ULONG value,
						   ULONG base,
						   PUNICODE_STRING str)
{
	static const char digits[] = "0123456789ABCDEF";
	char tmp[36];
	int n = 0, i;

	if (!str || !str->Buffer)
		return STATUS_INVALID_PARAMETER;
	if (base == 0)
		base = 10;
	if (base != 2 && base != 8 && base != 10 && base != 16)
		return STATUS_INVALID_PARAMETER;

	if (value == 0) {
		tmp[n++] = '0';
	} else {
		while (value > 0 && n < (int)sizeof(tmp)) {
			tmp[n++] = digits[value % base];
			value /= base;
		}
	}
	if ((ULONG)n * sizeof(WCHAR) > str->MaximumLength)
		return STATUS_BUFFER_OVERFLOW;

	for (i = 0; i < n; i++)
		str->Buffer[i] = (WCHAR)(unsigned char)tmp[n - 1 - i];
	str->Length = (USHORT)(n * sizeof(WCHAR));
	if ((ULONG)(n + 1) * sizeof(WCHAR) <= str->MaximumLength)
		str->Buffer[n] = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlStringFromGUID(const GUID *guid, PUNICODE_STRING out_str)
{
	char ascii[40];
	WCHAR *buf;

	if (!guid || !out_str)
		return STATUS_INVALID_PARAMETER;
	snprintf(ascii, sizeof(ascii),
		 "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		 guid->Data1, guid->Data2, guid->Data3,
		 guid->Data4[0], guid->Data4[1], guid->Data4[2], guid->Data4[3],
		 guid->Data4[4], guid->Data4[5], guid->Data4[6], guid->Data4[7]);
	buf = gb_pool_alloc_common(39 * sizeof(WCHAR), 0x44495547U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_ascii_to_utf16(ascii, buf, 39);
	out_str->Buffer = buf;
	out_str->Length = 38 * sizeof(WCHAR);
	out_str->MaximumLength = 39 * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static int gb_hex_val(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static bool gb_parse_hex_u32(const char *s, int n, u32 *out)
{
	u32 v = 0;
	int i;

	for (i = 0; i < n; i++) {
		int d = gb_hex_val(s[i]);

		if (d < 0)
			return false;
		v = (v << 4) | (u32)d;
	}
	*out = v;
	return true;
}

static NTSTATUS NTAPI nt_RtlGUIDFromString(const UNICODE_STRING *str, PGUID guid)
{
	char a[48];
	u32 d1, d2, d3, b;
	int i;

	if (!str || !guid)
		return STATUS_INVALID_PARAMETER;
	if (gb_utf16_to_ascii(str, a, sizeof(a)) < 38)
		return STATUS_INVALID_PARAMETER;
	if (a[0] != '{' || a[9] != '-' || a[14] != '-' || a[19] != '-' || a[24] != '-' || a[37] != '}')
		return STATUS_INVALID_PARAMETER;

	if (!gb_parse_hex_u32(a + 1, 8, &d1) ||
	    !gb_parse_hex_u32(a + 10, 4, &d2) ||
	    !gb_parse_hex_u32(a + 15, 4, &d3))
		return STATUS_INVALID_PARAMETER;

	guid->Data1 = d1;
	guid->Data2 = (USHORT)d2;
	guid->Data3 = (USHORT)d3;

	if (!gb_parse_hex_u32(a + 20, 2, &b))
		return STATUS_INVALID_PARAMETER;
	guid->Data4[0] = (UCHAR)b;
	if (!gb_parse_hex_u32(a + 22, 2, &b))
		return STATUS_INVALID_PARAMETER;
	guid->Data4[1] = (UCHAR)b;
	for (i = 0; i < 6; i++) {
		if (!gb_parse_hex_u32(a + 25 + i * 2, 2, &b))
			return STATUS_INVALID_PARAMETER;
		guid->Data4[2 + i] = (UCHAR)b;
	}
	return STATUS_SUCCESS;
}

/* RTL_BITMAP */
static void NTAPI nt_RtlInitializeBitMap(PRTL_BITMAP bm, PULONG buf, ULONG size_bits)
{
	if (!bm)
		return;
	bm->SizeOfBitMap = size_bits;
	bm->Buffer = buf;
}

static void NTAPI nt_RtlClearAllBits(PRTL_BITMAP bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0, ((size_t)bm->SizeOfBitMap + 31) / 32 * sizeof(ULONG));
}

static void NTAPI nt_RtlSetAllBits(PRTL_BITMAP bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0xFF, ((size_t)bm->SizeOfBitMap + 31) / 32 * sizeof(ULONG));
}

static void NTAPI nt_RtlSetBit(PRTL_BITMAP bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit >> 5] |= (1U << (bit & 31));
}

static void NTAPI nt_RtlClearBit(PRTL_BITMAP bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit >> 5] &= ~(1U << (bit & 31));
}

static BOOLEAN NTAPI nt_RtlTestBit(const RTL_BITMAP *bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return 0;
	return (bm->Buffer[bit >> 5] & (1U << (bit & 31))) ? 1 : 0;
}

static ULONG NTAPI nt_RtlNumberOfSetBits(const RTL_BITMAP *bm)
{
	ULONG i, count = 0;

	if (!bm || !bm->Buffer)
		return 0;
	for (i = 0; i < bm->SizeOfBitMap; i++) {
		if (bm->Buffer[i >> 5] & (1U << (i & 31)))
			count++;
	}
	return count;
}

static ULONG NTAPI nt_RtlFindClearBitsAndSet(PRTL_BITMAP bm, ULONG num_to_find, ULONG hint_index)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num_to_find == 0 || num_to_find > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint_index < bm->SizeOfBitMap) ? hint_index : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (!nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num_to_find) {
				ULONG base = idx + 1 - num_to_find;
				ULONG k;

				for (k = 0; k < num_to_find; k++)
					nt_RtlSetBit(bm, base + k);
				return base;
			}
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

/* Security Descriptors, ACLs & SIDs */
static ULONG NTAPI nt_RtlLengthRequiredSid(ULONG sub_auth_count)
{
	return (ULONG)(offsetof(SID, SubAuthority) + sub_auth_count * sizeof(ULONG));
}

static ULONG NTAPI nt_RtlLengthSid(PSID sid)
{
	if (!sid)
		return 0;
	return nt_RtlLengthRequiredSid(sid->SubAuthorityCount);
}

static NTSTATUS NTAPI nt_RtlInitializeSid(PSID sid,
					  PSID_IDENTIFIER_AUTHORITY ident_auth,
					  UCHAR sub_auth_count)
{
	if (!sid || !ident_auth || sub_auth_count > 15)
		return STATUS_INVALID_PARAMETER;
	sid->Revision = SID_REVISION;
	sid->SubAuthorityCount = sub_auth_count;
	memcpy(&sid->IdentifierAuthority, ident_auth, sizeof(*ident_auth));
	return STATUS_SUCCESS;
}

static PULONG NTAPI nt_RtlSubAuthoritySid(PSID sid, ULONG sub_auth_idx)
{
	if (!sid)
		return NULL;
	return &sid->SubAuthority[sub_auth_idx];
}

static BOOLEAN NTAPI nt_RtlEqualSid(PSID s1, PSID s2)
{
	ULONG len1, len2;

	if (!s1 || !s2)
		return 0;
	len1 = nt_RtlLengthSid(s1);
	len2 = nt_RtlLengthSid(s2);
	if (len1 != len2 || len1 == 0)
		return 0;
	return memcmp(s1, s2, len1) == 0 ? 1 : 0;
}

static NTSTATUS NTAPI nt_RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG revision)
{
	if (!sd)
		return STATUS_INVALID_PARAMETER;
	if (revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_REVISION_MISMATCH;
	memset(sd, 0, sizeof(*sd));
	sd->Revision = SECURITY_DESCRIPTOR_REVISION;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR sd,
						      BOOLEAN dacl_present,
						      PACL dacl,
						      BOOLEAN dacl_defaulted)
{
	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	if (dacl_present) {
		sd->Control |= SE_DACL_PRESENT;
		sd->Dacl = dacl;
		if (dacl_defaulted)
			sd->Control |= SE_DACL_DEFAULTED;
		else
			sd->Control &= ~SE_DACL_DEFAULTED;
	} else {
		sd->Control &= ~(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
		sd->Dacl = NULL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR sd,
						      BOOLEAN *dacl_present,
						      PACL *dacl,
						      BOOLEAN *dacl_defaulted)
{
	if (!sd || !dacl_present || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_DACL_PRESENT) {
		*dacl_present = 1;
		if (dacl)
			*dacl = sd->Dacl;
		if (dacl_defaulted)
			*dacl_defaulted = (sd->Control & SE_DACL_DEFAULTED) ? 1 : 0;
	} else {
		*dacl_present = 0;
		if (dacl)
			*dacl = NULL;
		if (dacl_defaulted)
			*dacl_defaulted = 0;
	}
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlLengthSecurityDescriptor(PSECURITY_DESCRIPTOR sd)
{
	ULONG total = sizeof(SECURITY_DESCRIPTOR);

	if (!sd)
		return 0;
	if (!(sd->Control & SE_SELF_RELATIVE)) {
		if (sd->Owner)
			total += nt_RtlLengthSid((PSID)sd->Owner);
		if (sd->Group)
			total += nt_RtlLengthSid((PSID)sd->Group);
		if (sd->Dacl)
			total += sd->Dacl->AclSize;
		if (sd->Sacl)
			total += sd->Sacl->AclSize;
	}
	return total;
}

static NTSTATUS NTAPI nt_RtlCreateAcl(PACL acl, ULONG acl_len, ULONG acl_rev)
{
	if (!acl || acl_len < sizeof(ACL) || acl_len > 0xFFFFU)
		return STATUS_INVALID_PARAMETER;
	if (acl_rev < ACL_REVISION)
		return STATUS_REVISION_MISMATCH;
	memset(acl, 0, acl_len);
	acl->AclRevision = (UCHAR)acl_rev;
	acl->AclSize = (USHORT)acl_len;
	acl->AceCount = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAddAccessAllowedAce(PACL acl, ULONG ace_rev,
						ACCESS_MASK access_mask, PSID sid)
{
	ULONG sid_len, ace_size;
	size_t off;
	USHORT i;
	PACCESS_ALLOWED_ACE ace;

	(void)ace_rev;
	if (!acl || !sid)
		return STATUS_INVALID_PARAMETER;
	sid_len = nt_RtlLengthSid(sid);
	ace_size = ALIGN((ULONG)(offsetof(ACCESS_ALLOWED_ACE, SidStart) + sid_len), 4);

	off = sizeof(ACL);
	for (i = 0; i < acl->AceCount; i++) {
		PACE_HEADER hdr;

		if (off + sizeof(ACE_HEADER) > acl->AclSize)
			return STATUS_INVALID_ACL;
		hdr = (PACE_HEADER)((u8 *)acl + off);
		if (hdr->AceSize < sizeof(ACE_HEADER) || off + hdr->AceSize > acl->AclSize)
			return STATUS_INVALID_ACL;
		off += hdr->AceSize;
	}

	if (off + ace_size > acl->AclSize)
		return STATUS_ALLOTTED_SPACE_EXCEEDED;

	ace = (PACCESS_ALLOWED_ACE)((u8 *)acl + off);
	ace->Header.AceType = ACCESS_ALLOWED_ACE_TYPE;
	ace->Header.AceFlags = 0;
	ace->Header.AceSize = (USHORT)ace_size;
	ace->Mask = access_mask;
	memcpy(&ace->SidStart, sid, sid_len);
	acl->AceCount++;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlQueryRegistryValuesEx(ULONG relative_to,
						  const WCHAR *path,
						  PRTL_QUERY_REGISTRY_TABLE query_table,
						  PVOID context,
						  PVOID environment)
{
	return nt_RtlQueryRegistryValues(relative_to, path, query_table, context, environment);
}

static NTSTATUS NTAPI nt_RtlWriteRegistryValue(ULONG relative_to,
					       const WCHAR *path,
					       const WCHAR *value_name,
					       ULONG value_type,
					       PVOID value_data,
					       ULONG value_len)
{
	(void)relative_to;
	(void)path;
	(void)value_name;
	(void)value_type;
	(void)value_data;
	(void)value_len;
	return STATUS_SUCCESS;
}

/* ---------------- Additional Zw* Executive Calls (File, Registry, Event, Wait) ---------------- */

static NTSTATUS NTAPI nt_ZwOpenFile(PHANDLE file_handle,
				    ACCESS_MASK desired_access,
				    POBJECT_ATTRIBUTES obj_attr,
				    PIO_STATUS_BLOCK iosb,
				    ULONG share_access,
				    ULONG open_opts)
{
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       NULL, 0, share_access, 1 /* FILE_OPEN */,
			       open_opts, NULL, 0);
}

static NTSTATUS NTAPI nt_ZwQueryInformationFile(HANDLE file_handle,
						PIO_STATUS_BLOCK iosb,
						PVOID file_info,
						ULONG length,
						ULONG info_class)
{
	struct gb_khandle_entry *ent;
	struct file *filp = NULL;
	struct inode *inode;
	unsigned long flags;
	NTSTATUS st = STATUS_INVALID_INFO_CLASS;
	ULONG written = 0;

	if (!file_info)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!filp)
		return STATUS_INVALID_HANDLE;

	inode = file_inode(filp);
	switch (info_class) {
	case 4: { /* FileBasicInformation */
		FILE_BASIC_INFORMATION bi;

		if (length < sizeof(bi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&bi, 0, sizeof(bi));
		bi.FileAttributes = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		memcpy(file_info, &bi, sizeof(bi));
		written = sizeof(bi);
		st = STATUS_SUCCESS;
		break;
	}
	case 5: { /* FileStandardInformation */
		FILE_STANDARD_INFORMATION si;
		loff_t sz = i_size_read(inode);

		if (length < sizeof(si)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&si, 0, sizeof(si));
		si.EndOfFile.QuadPart = (LONGLONG)sz;
		si.AllocationSize.QuadPart = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		si.NumberOfLinks = inode->i_nlink;
		si.Directory = S_ISDIR(inode->i_mode) ? 1 : 0;
		memcpy(file_info, &si, sizeof(si));
		written = sizeof(si);
		st = STATUS_SUCCESS;
		break;
	}
	case 14: { /* FilePositionInformation */
		FILE_POSITION_INFORMATION pi;

		if (length < sizeof(pi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		pi.CurrentByteOffset.QuadPart = (LONGLONG)filp->f_pos;
		memcpy(file_info, &pi, sizeof(pi));
		written = sizeof(pi);
		st = STATUS_SUCCESS;
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	fput(filp);
	if (iosb) {
		iosb->Status = st;
		iosb->Information = written;
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateKey(PHANDLE key_handle,
				     ACCESS_MASK desired_access,
				     POBJECT_ATTRIBUTES obj_attr,
				     ULONG title_index,
				     PUNICODE_STRING class_str,
				     ULONG create_opts,
				     PULONG disposition)
{
	NTSTATUS st;

	(void)title_index;
	(void)class_str;
	(void)create_opts;
	st = nt_ZwOpenKey(key_handle, desired_access, obj_attr);
	if (NT_SUCCESS(st) && disposition)
		*disposition = 2; /* REG_OPENED_EXISTING_KEY */
	return st;
}

static NTSTATUS NTAPI nt_ZwSetValueKey(HANDLE key_handle,
				       PUNICODE_STRING value_name,
				       ULONG title_index,
				       ULONG type,
				       PVOID data,
				       ULONG data_size)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;

	(void)value_name;
	(void)title_index;
	(void)type;
	(void)data;
	(void)data_size;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(key_handle);
	if (!ent || ent->kind != GB_KHND_REGKEY) {
		spin_unlock_irqrestore(&gb_khandle_lock, flags);
		return STATUS_INVALID_HANDLE;
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwEnumerateKey(HANDLE key_handle,
					ULONG index,
					ULONG info_class,
					PVOID key_info,
					ULONG length,
					PULONG result_len)
{
	(void)key_handle;
	(void)index;
	(void)info_class;
	(void)key_info;
	(void)length;
	if (result_len)
		*result_len = 0;
	return STATUS_NO_MORE_ENTRIES;
}

static NTSTATUS NTAPI nt_ZwEnumerateValueKey(HANDLE key_handle,
					     ULONG index,
					     ULONG info_class,
					     PVOID val_info,
					     ULONG length,
					     PULONG result_len)
{
	(void)key_handle;
	(void)index;
	(void)info_class;
	(void)val_info;
	(void)length;
	if (result_len)
		*result_len = 0;
	return STATUS_NO_MORE_ENTRIES;
}

static NTSTATUS NTAPI nt_ZwDeleteValueKey(HANDLE key_handle, PUNICODE_STRING value_name)
{
	(void)key_handle;
	(void)value_name;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwDeleteKey(HANDLE key_handle)
{
	(void)key_handle;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryKey(HANDLE key_handle,
				    ULONG info_class,
				    PVOID key_info,
				    ULONG length,
				    PULONG result_len)
{
	(void)key_handle;
	(void)info_class;
	if (result_len)
		*result_len = 0;
	if (key_info && length > 0)
		memset(key_info, 0, length);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateEvent(PHANDLE event_handle,
				       ACCESS_MASK desired_access,
				       POBJECT_ATTRIBUTES obj_attr,
				       ULONG event_type,
				       BOOLEAN initial_state)
{
	struct gb_khandle_entry *ent;
	PKEVENT ev;
	unsigned long flags;
	u64 h;

	(void)desired_access;
	(void)obj_attr;
	if (!event_handle)
		return STATUS_INVALID_PARAMETER;
	*event_handle = NULL;

	ev = kzalloc(sizeof(*ev), GFP_KERNEL);
	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ev || !ent) {
		kfree(ev);
		kfree(ent);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	nt_KeInitializeEvent(ev, event_type, initial_state);

	ent->kind = GB_KHND_EVENT;
	ent->owner = gb_current_driver();
	ent->kevent = ev;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	h = gb_next_khandle;
	gb_next_khandle += 4ULL;
	ent->handle = h;
	list_add_tail(&ent->list, &gb_khandles);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	*event_handle = (HANDLE)(uintptr_t)h;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwWaitForSingleObject(HANDLE handle,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(handle, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = nt_KeWaitForSingleObject(obj, 0, KernelMode, alertable, timeout);
	nt_ObfDereferenceObject(obj);
	return st;
}

/* ---------------- Extended fltmgr.sys & ndis.sys Shims ---------------- */

static NTSTATUS NTAPI flt_FltAllocateContext(PVOID filter, ULONG ctx_type,
					     SIZE_T ctx_size, ULONG pool_type,
					     PVOID *out_ctx)
{
	(void)filter;
	(void)ctx_type;
	(void)pool_type;
	if (!out_ctx || ctx_size == 0)
		return STATUS_INVALID_PARAMETER;
	*out_ctx = gb_pool_alloc_common(ctx_size, 0x78436C46U, true);
	return *out_ctx ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static void NTAPI flt_FltReleaseContext(PVOID ctx)
{
	nt_ExFreePool(ctx);
}

static NTSTATUS NTAPI flt_FltObjectReference(PVOID flt_obj)
{
	(void)flt_obj;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltObjectDereference(PVOID flt_obj)
{
	(void)flt_obj;
}

static NTSTATUS NTAPI flt_FltClose(HANDLE file_handle)
{
	return nt_ZwClose(file_handle);
}

static NTSTATUS NTAPI flt_FltGetFileNameInformationUnsafe(PVOID file_obj,
							  PVOID instance,
							  ULONG name_options,
							  PVOID *out_info)
{
	(void)file_obj;
	(void)instance;
	(void)name_options;
	if (out_info)
		*out_info = NULL;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltQueryInformationFile(PVOID instance,
						  PVOID file_obj,
						  PVOID file_info,
						  ULONG length,
						  ULONG info_class,
						  PULONG len_returned)
{
	(void)instance;
	(void)file_obj;
	(void)file_info;
	(void)length;
	(void)info_class;
	if (len_returned)
		*len_returned = 0;
	return STATUS_NOT_IMPLEMENTED;
}

static NTSTATUS NTAPI flt_FltSetInstanceContext(PVOID instance, ULONG flags,
						PVOID new_ctx, PVOID *old_ctx)
{
	(void)instance;
	(void)flags;
	(void)new_ctx;
	if (old_ctx)
		*old_ctx = NULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetInstanceContext(PVOID instance, PVOID *out_ctx)
{
	(void)instance;
	if (out_ctx)
		*out_ctx = NULL;
	return STATUS_NOT_FOUND;
}

static void NTAPI ndis_NdisInitializeEvent(PKEVENT event)
{
	nt_KeInitializeEvent(event, NotificationEvent, 0);
}

static void NTAPI ndis_NdisSetEvent(PKEVENT event)
{
	nt_KeSetEvent(event, 0, 0);
}

static void NTAPI ndis_NdisResetEvent(PKEVENT event)
{
	nt_KeResetEvent(event);
}

static BOOLEAN NTAPI ndis_NdisWaitEvent(PKEVENT event, ULONG ms_to_wait)
{
	LARGE_INTEGER timeout;
	PLARGE_INTEGER ptimeout = NULL;

	if (ms_to_wait > 0) {
		timeout.QuadPart = -((LONGLONG)ms_to_wait * 10000LL);
		ptimeout = &timeout;
	}
	return nt_KeWaitForSingleObject(event, 0, KernelMode, 0, ptimeout) == STATUS_WAIT_0 ? 1 : 0;
}

static PVOID NTAPI ndis_NdisAllocateRWLock(HANDLE ndis_handle)
{
	(void)ndis_handle;
	return gb_pool_alloc_common(sizeof(EX_SPIN_LOCK), 0x7752644EU, true);
}

static void NTAPI ndis_NdisFreeRWLock(PVOID lock)
{
	nt_ExFreePool(lock);
}

static void NTAPI ndis_NdisAcquireRWLockRead(PVOID lock, PVOID lock_state, ULONG flags)
{
	(void)lock_state;
	(void)flags;
	nt_ExAcquireSpinLockSharedAtDpcLevel((PEX_SPIN_LOCK)lock);
}

static void NTAPI ndis_NdisAcquireRWLockWrite(PVOID lock, PVOID lock_state, ULONG flags)
{
	(void)lock_state;
	(void)flags;
	nt_ExAcquireSpinLockExclusiveAtDpcLevel((PEX_SPIN_LOCK)lock);
}

static void NTAPI ndis_NdisReleaseRWLock(PVOID lock, PVOID lock_state)
{
	PEX_SPIN_LOCK sl = (PEX_SPIN_LOCK)lock;

	(void)lock_state;
	if (!sl)
		return;
	if (READ_ONCE(*sl) < 0)
		nt_ExReleaseSpinLockExclusiveFromDpcLevel(sl);
	else
		nt_ExReleaseSpinLockSharedFromDpcLevel(sl);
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
	{ "__C_specific_handler",               (void *)nt_C_specific_handler },
	{ "__GSHandlerCheck",                   (void *)nt_GSHandlerCheck },
	{ "_purecall",                          (void *)nt_purecall },

	/* Kernel Global Data Exports */
	{ "NtBuildNumber",                      (void *)&gb_nt_build_number },
	{ "KdDebuggerEnabled",                  (void *)&gb_kd_debugger_enabled },
	{ "KdDebuggerNotPresent",               (void *)&gb_kd_debugger_not_present },
	{ "KeNumberProcessors",                 (void *)&gb_ke_number_processors },
	{ "MmUserProbeAddress",                 (void *)&gb_mm_user_probe_address },
	{ "IoDeviceObjectType",                 (void *)&gb_io_device_type },
	{ "IoDriverObjectType",                 (void *)&gb_io_driver_type },
	{ "ExSemaphoreObjectType",              (void *)&gb_ex_semaphore_type },
	{ "PsInitialSystemProcess",             (void *)&gb_ps_initial_system_process },
	{ "InitSafeBootMode",                   (void *)&gb_init_safe_boot_mode },

	/* Wide-Char Formatting & Extended Kernel CRT */
	{ "_vsnwprintf",                        (void *)nt_vsnwprintf },
	{ "_snwprintf",                         (void *)nt_snwprintf },
	{ "swprintf",                           (void *)nt_swprintf },
	{ "_wcsnicmp",                          (void *)nt_wcsnicmp },
	{ "wcsncmp",                            (void *)nt_wcsncmp },
	{ "wcschr",                             (void *)nt_wcschr },
	{ "wcsrchr",                            (void *)nt_wcsrchr },
	{ "wcsstr",                             (void *)nt_wcsstr },
	{ "wcscpy",                             (void *)nt_wcscpy },
	{ "wcsncpy",                            (void *)nt_wcsncpy },
	{ "strrchr",                            (void *)nt_strrchr },
	{ "memcpy_s",                           (void *)nt_memcpy_s },

	/* Version, Timing, Processor, Semaphore & BugCheck APIs */
	{ "PsGetVersion",                       (void *)nt_PsGetVersion },
	{ "KeQueryInterruptTime",               (void *)nt_KeQueryInterruptTime },
	{ "KeQueryInterruptTimePrecise",        (void *)nt_KeQueryInterruptTimePrecise },
	{ "KeQueryUnbiasedInterruptTime",       (void *)nt_KeQueryUnbiasedInterruptTime },
	{ "KeQueryTickCount",                   (void *)nt_KeQueryTickCount },
	{ "KeQueryMaximumProcessorCountEx",     (void *)nt_KeQueryMaximumProcessorCountEx },
	{ "KeQueryMaximumProcessorCount",       (void *)nt_KeQueryMaximumProcessorCount },
	{ "KeGetProcessorNumberFromIndex",      (void *)nt_KeGetProcessorNumberFromIndex },
	{ "KeGetProcessorIndexFromNumber",      (void *)nt_KeGetProcessorIndexFromNumber },
	{ "KeStallExecutionProcessor",          (void *)nt_KeStallExecutionProcessor },
	{ "KeIsExecutingDpc",                   (void *)nt_KeIsExecutingDpc },
	{ "KeFlushQueuedDpcs",                  (void *)nt_KeFlushQueuedDpcs },
	{ "KeBugCheckEx",                       (void *)nt_KeBugCheckEx },
	{ "KeBugCheck",                         (void *)nt_KeBugCheck },
	{ "KeSetPriorityThread",                (void *)nt_KeSetPriorityThread },
	{ "ExGetPreviousMode",                  (void *)nt_ExGetPreviousMode },
	{ "KeReadStateEvent",                   (void *)nt_KeReadStateEvent },
	{ "KeReadStateTimer",                   (void *)nt_KeReadStateTimer },
	{ "KeInitializeSemaphore",              (void *)nt_KeInitializeSemaphore },
	{ "KeReleaseSemaphore",                 (void *)nt_KeReleaseSemaphore },
	{ "KeSetCoalescableTimer",              (void *)nt_KeSetCoalescableTimer },

	/* Process Attach, Probe, Memory & Object Extensions */
	{ "KeStackAttachProcess",               (void *)nt_KeStackAttachProcess },
	{ "KeUnstackDetachProcess",             (void *)nt_KeUnstackDetachProcess },
	{ "ProbeForRead",                       (void *)nt_ProbeForRead },
	{ "ProbeForWrite",                      (void *)nt_ProbeForWrite },
	{ "MmBuildMdlForNonPagedPool",          (void *)nt_MmBuildMdlForNonPagedPool },
	{ "MmMapIoSpaceEx",                     (void *)nt_MmMapIoSpaceEx },
	{ "MmLockPagableDataSection",           (void *)nt_MmLockPagableDataSection },
	{ "MmUnlockPagableImageSection",        (void *)nt_MmUnlockPagableImageSection },
	{ "MmPageEntireDriver",                 (void *)nt_MmPageEntireDriver },
	{ "MmResetDriverPaging",                (void *)nt_MmResetDriverPaging },
	{ "IoBuildPartialMdl",                  (void *)nt_IoBuildPartialMdl },
	{ "ObOpenObjectByPointer",              (void *)nt_ObOpenObjectByPointer },
	{ "ObReferenceObjectByPointer",         (void *)nt_ObReferenceObjectByPointer },
	{ "ObfReferenceObjectWithTag",          (void *)nt_ObfReferenceObjectWithTag },
	{ "ObfDereferenceObjectWithTag",        (void *)nt_ObfDereferenceObjectWithTag },
	{ "IoIs32bitProcess",                   (void *)nt_IoIs32bitProcess },
	{ "IoIsWdmVersionAvailable",            (void *)nt_IoIsWdmVersionAvailable },
	{ "IoGetRequestorProcess",              (void *)nt_IoGetRequestorProcess },
	{ "IoGetRequestorProcessId",            (void *)nt_IoGetRequestorProcessId },

	/* PushLocks, Rundown, RW Spinlocks, Guarded Mutex, SList, LookasideEx, ExTimers, Callbacks */
	{ "ExInitializePushLock",               (void *)nt_ExInitializePushLock },
	{ "ExTryAcquirePushLockExclusiveEx",    (void *)nt_ExTryAcquirePushLockExclusiveEx },
	{ "ExAcquirePushLockExclusiveEx",       (void *)nt_ExAcquirePushLockExclusiveEx },
	{ "ExReleasePushLockExclusiveEx",       (void *)nt_ExReleasePushLockExclusiveEx },
	{ "ExAcquirePushLockSharedEx",          (void *)nt_ExAcquirePushLockSharedEx },
	{ "ExReleasePushLockSharedEx",          (void *)nt_ExReleasePushLockSharedEx },
	{ "ExInitializeRundownProtection",      (void *)nt_ExInitializeRundownProtection },
	{ "ExReInitializeRundownProtection",    (void *)nt_ExReInitializeRundownProtection },
	{ "ExAcquireRundownProtection",         (void *)nt_ExAcquireRundownProtection },
	{ "ExReleaseRundownProtection",         (void *)nt_ExReleaseRundownProtection },
	{ "ExWaitForRundownProtectionRelease",  (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExRundownCompleted",                 (void *)nt_ExRundownCompleted },
	{ "ExAcquireSpinLockExclusive",         (void *)nt_ExAcquireSpinLockExclusive },
	{ "ExReleaseSpinLockExclusive",         (void *)nt_ExReleaseSpinLockExclusive },
	{ "ExAcquireSpinLockShared",            (void *)nt_ExAcquireSpinLockShared },
	{ "ExReleaseSpinLockShared",            (void *)nt_ExReleaseSpinLockShared },
	{ "ExAcquireSpinLockExclusiveAtDpcLevel",     (void *)nt_ExAcquireSpinLockExclusiveAtDpcLevel },
	{ "ExReleaseSpinLockExclusiveFromDpcLevel",   (void *)nt_ExReleaseSpinLockExclusiveFromDpcLevel },
	{ "ExAcquireSpinLockSharedAtDpcLevel",        (void *)nt_ExAcquireSpinLockSharedAtDpcLevel },
	{ "ExReleaseSpinLockSharedFromDpcLevel",      (void *)nt_ExReleaseSpinLockSharedFromDpcLevel },
	{ "ExAcquireFastMutexUnsafe",           (void *)nt_ExAcquireFastMutexUnsafe },
	{ "ExReleaseFastMutexUnsafe",           (void *)nt_ExReleaseFastMutexUnsafe },
	{ "KeInitializeGuardedMutex",           (void *)nt_KeInitializeGuardedMutex },
	{ "KeAcquireGuardedMutex",              (void *)nt_KeAcquireGuardedMutex },
	{ "KeReleaseGuardedMutex",              (void *)nt_KeReleaseGuardedMutex },
	{ "InitializeSListHead",                (void *)nt_InitializeSListHead },
	{ "ExpInterlockedPushEntrySList",       (void *)nt_ExpInterlockedPushEntrySList },
	{ "ExpInterlockedPopEntrySList",        (void *)nt_ExpInterlockedPopEntrySList },
	{ "ExpInterlockedFlushSList",           (void *)nt_ExpInterlockedFlushSList },
	{ "ExQueryDepthSList",                  (void *)nt_ExQueryDepthSList },
	{ "ExInitializeLookasideListEx",        (void *)nt_ExInitializeLookasideListEx },
	{ "ExDeleteLookasideListEx",            (void *)nt_ExDeleteLookasideListEx },
	{ "ExAllocateFromLookasideListEx",      (void *)nt_ExAllocateFromLookasideListEx },
	{ "ExFreeToLookasideListEx",            (void *)nt_ExFreeToLookasideListEx },
	{ "ExAllocateTimer",                    (void *)nt_ExAllocateTimer },
	{ "ExSetTimer",                         (void *)nt_ExSetTimer },
	{ "ExCancelTimer",                      (void *)nt_ExCancelTimer },
	{ "ExDeleteTimer",                      (void *)nt_ExDeleteTimer },
	{ "ExUuidCreate",                       (void *)nt_ExUuidCreate },
	{ "ExCreateCallback",                   (void *)nt_ExCreateCallback },
	{ "ExRegisterCallback",                 (void *)nt_ExRegisterCallback },
	{ "ExUnregisterCallback",               (void *)nt_ExUnregisterCallback },
	{ "ExNotifyCallback",                   (void *)nt_ExNotifyCallback },

	/* I/O Manager: Work Items, IRPs, Device Stack, RemoveLock, ErrorLog, Power, WMI */
	{ "IoSizeofWorkItem",                   (void *)nt_IoSizeofWorkItem },
	{ "IoInitializeWorkItem",               (void *)nt_IoInitializeWorkItem },
	{ "IoUninitializeWorkItem",             (void *)nt_IoUninitializeWorkItem },
	{ "IoAllocateWorkItem",                 (void *)nt_IoAllocateWorkItem },
	{ "IoFreeWorkItem",                     (void *)nt_IoFreeWorkItem },
	{ "IoQueueWorkItem",                    (void *)nt_IoQueueWorkItem },
	{ "IoQueueWorkItemEx",                  (void *)nt_IoQueueWorkItemEx },
	{ "ExQueueWorkItem",                    (void *)nt_ExQueueWorkItem },
	{ "IoAcquireCancelSpinLock",            (void *)nt_IoAcquireCancelSpinLock },
	{ "IoReleaseCancelSpinLock",            (void *)nt_IoReleaseCancelSpinLock },
	{ "IoAllocateIrp",                      (void *)nt_IoAllocateIrp },
	{ "IoFreeIrp",                          (void *)nt_IoFreeIrp },
	{ "IoReuseIrp",                         (void *)nt_IoReuseIrp },
	{ "IoCancelIrp",                        (void *)nt_IoCancelIrp },
	{ "IofCallDriver",                      (void *)nt_IofCallDriver },
	{ "IoCallDriver",                       (void *)nt_IofCallDriver },
	{ "IoForwardIrpSynchronously",          (void *)nt_IoForwardIrpSynchronously },
	{ "IoBuildDeviceIoControlRequest",      (void *)nt_IoBuildDeviceIoControlRequest },
	{ "IoBuildSynchronousFsdRequest",       (void *)nt_IoBuildSynchronousFsdRequest },
	{ "IoAttachDeviceToDeviceStack",        (void *)nt_IoAttachDeviceToDeviceStack },
	{ "IoDetachDevice",                     (void *)nt_IoDetachDevice },
	{ "IoGetAttachedDeviceReference",       (void *)nt_IoGetAttachedDeviceReference },
	{ "IoGetRelatedDeviceObject",           (void *)nt_IoGetRelatedDeviceObject },
	{ "IoInitializeRemoveLockEx",           (void *)nt_IoInitializeRemoveLockEx },
	{ "IoAcquireRemoveLockEx",              (void *)nt_IoAcquireRemoveLockEx },
	{ "IoReleaseRemoveLockEx",              (void *)nt_IoReleaseRemoveLockEx },
	{ "IoReleaseRemoveLockAndWaitEx",       (void *)nt_IoReleaseRemoveLockAndWaitEx },
	{ "IoAllocateErrorLogEntry",            (void *)nt_IoAllocateErrorLogEntry },
	{ "IoWriteErrorLogEntry",               (void *)nt_IoWriteErrorLogEntry },
	{ "IoFreeErrorLogEntry",                (void *)nt_IoFreeErrorLogEntry },
	{ "IoWMIRegistrationControl",           (void *)nt_IoWMIRegistrationControl },
	{ "IoWMIWriteEvent",                    (void *)nt_IoWMIWriteEvent },
	{ "IoWMIDeviceObjectToProviderId",      (void *)nt_IoWMIDeviceObjectToProviderId },
	{ "PoCallDriver",                       (void *)nt_PoCallDriver },
	{ "PoStartNextPowerIrp",                (void *)nt_PoStartNextPowerIrp },
	{ "PoSetPowerState",                    (void *)nt_PoSetPowerState },
	{ "PoRequestPowerIrp",                  (void *)nt_PoRequestPowerIrp },
	{ "IoRegisterFileSystem",               (void *)nt_IoRegisterFileSystem },
	{ "IoUnregisterFileSystem",             (void *)nt_IoUnregisterFileSystem },
	{ "IoRegisterDeviceInterface",          (void *)nt_IoRegisterDeviceInterface },
	{ "IoSetDeviceInterfaceState",          (void *)nt_IoSetDeviceInterfaceState },

	/* ETW & Windows 10/11 Feature Configuration */
	{ "EtwRegister",                        (void *)nt_EtwRegister },
	{ "EtwUnregister",                      (void *)nt_EtwUnregister },
	{ "EtwWriteTransfer",                   (void *)nt_EtwWriteTransfer },
	{ "EtwWrite",                           (void *)nt_EtwWrite },
	{ "EtwSetInformation",                  (void *)nt_EtwSetInformation },
	{ "EtwActivityIdControl",               (void *)nt_EtwActivityIdControl },
	{ "RtlQueryFeatureConfiguration",       (void *)nt_RtlQueryFeatureConfiguration },
	{ "RtlQueryFeatureConfigurationChangeStamp",          (void *)nt_RtlQueryFeatureConfigurationChangeStamp },
	{ "RtlRegisterFeatureConfigurationChangeNotification", (void *)nt_RtlRegisterFeatureConfigurationChangeNotification },
	{ "RtlUnregisterFeatureConfigurationChangeNotification", (void *)nt_RtlUnregisterFeatureConfigurationChangeNotification },
	{ "RtlRegisterFeatureUsageProvider",    (void *)nt_RtlRegisterFeatureUsageProvider },
	{ "RtlUnregisterFeatureUsageProvider",  (void *)nt_RtlUnregisterFeatureUsageProvider },
	{ "RtlArmFeatureUsageProviderFlushNotification",      (void *)nt_RtlArmFeatureUsageProviderFlushNotification },
	{ "RtlRecordFeatureUsage",              (void *)nt_RtlRecordFeatureUsage },
	{ "RtlNotifyFeatureUsage",              (void *)nt_RtlNotifyFeatureUsage },

	/* RTL Strings, GUIDs, BitMaps, Security Descriptors & Registry */
	{ "RtlPrefixUnicodeString",             (void *)nt_RtlPrefixUnicodeString },
	{ "RtlAppendUnicodeStringToString",     (void *)nt_RtlAppendUnicodeStringToString },
	{ "RtlAppendUnicodeToString",           (void *)nt_RtlAppendUnicodeToString },
	{ "RtlUnicodeStringToInteger",          (void *)nt_RtlUnicodeStringToInteger },
	{ "RtlIntegerToUnicodeString",          (void *)nt_RtlIntegerToUnicodeString },
	{ "RtlStringFromGUID",                  (void *)nt_RtlStringFromGUID },
	{ "RtlGUIDFromString",                  (void *)nt_RtlGUIDFromString },
	{ "RtlInitializeBitMap",                (void *)nt_RtlInitializeBitMap },
	{ "RtlClearAllBits",                    (void *)nt_RtlClearAllBits },
	{ "RtlSetAllBits",                      (void *)nt_RtlSetAllBits },
	{ "RtlSetBit",                          (void *)nt_RtlSetBit },
	{ "RtlClearBit",                        (void *)nt_RtlClearBit },
	{ "RtlTestBit",                         (void *)nt_RtlTestBit },
	{ "RtlNumberOfSetBits",                 (void *)nt_RtlNumberOfSetBits },
	{ "RtlFindClearBitsAndSet",             (void *)nt_RtlFindClearBitsAndSet },
	{ "RtlLengthRequiredSid",               (void *)nt_RtlLengthRequiredSid },
	{ "RtlLengthSid",                       (void *)nt_RtlLengthSid },
	{ "RtlInitializeSid",                   (void *)nt_RtlInitializeSid },
	{ "RtlSubAuthoritySid",                 (void *)nt_RtlSubAuthoritySid },
	{ "RtlEqualSid",                        (void *)nt_RtlEqualSid },
	{ "RtlCreateSecurityDescriptor",        (void *)nt_RtlCreateSecurityDescriptor },
	{ "RtlSetDaclSecurityDescriptor",       (void *)nt_RtlSetDaclSecurityDescriptor },
	{ "RtlGetDaclSecurityDescriptor",       (void *)nt_RtlGetDaclSecurityDescriptor },
	{ "RtlLengthSecurityDescriptor",        (void *)nt_RtlLengthSecurityDescriptor },
	{ "RtlCreateAcl",                       (void *)nt_RtlCreateAcl },
	{ "RtlAddAccessAllowedAce",             (void *)nt_RtlAddAccessAllowedAce },
	{ "RtlQueryRegistryValuesEx",           (void *)nt_RtlQueryRegistryValuesEx },
	{ "RtlWriteRegistryValue",              (void *)nt_RtlWriteRegistryValue },

	/* Additional Kernel Zw* Executive Calls */
	{ "ZwOpenFile",                         (void *)nt_ZwOpenFile },
	{ "ZwQueryInformationFile",             (void *)nt_ZwQueryInformationFile },
	{ "ZwCreateKey",                        (void *)nt_ZwCreateKey },
	{ "ZwSetValueKey",                      (void *)nt_ZwSetValueKey },
	{ "ZwEnumerateKey",                     (void *)nt_ZwEnumerateKey },
	{ "ZwEnumerateValueKey",                (void *)nt_ZwEnumerateValueKey },
	{ "ZwDeleteValueKey",                   (void *)nt_ZwDeleteValueKey },
	{ "ZwDeleteKey",                        (void *)nt_ZwDeleteKey },
	{ "ZwQueryKey",                         (void *)nt_ZwQueryKey },
	{ "ZwCreateEvent",                      (void *)nt_ZwCreateEvent },
	{ "ZwWaitForSingleObject",              (void *)nt_ZwWaitForSingleObject },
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
	{ "FltAllocateContext",                 (void *)flt_FltAllocateContext },
	{ "FltReleaseContext",                  (void *)flt_FltReleaseContext },
	{ "FltObjectReference",                 (void *)flt_FltObjectReference },
	{ "FltObjectDereference",               (void *)flt_FltObjectDereference },
	{ "FltClose",                           (void *)flt_FltClose },
	{ "FltGetFileNameInformationUnsafe",    (void *)flt_FltGetFileNameInformationUnsafe },
	{ "FltQueryInformationFile",            (void *)flt_FltQueryInformationFile },
	{ "FltSetInstanceContext",              (void *)flt_FltSetInstanceContext },
	{ "FltGetInstanceContext",              (void *)flt_FltGetInstanceContext },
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
	{ "NdisInitializeEvent",                (void *)ndis_NdisInitializeEvent },
	{ "NdisSetEvent",                       (void *)ndis_NdisSetEvent },
	{ "NdisResetEvent",                     (void *)ndis_NdisResetEvent },
	{ "NdisWaitEvent",                      (void *)ndis_NdisWaitEvent },
	{ "NdisAllocateRWLock",                 (void *)ndis_NdisAllocateRWLock },
	{ "NdisFreeRWLock",                     (void *)ndis_NdisFreeRWLock },
	{ "NdisAcquireRWLockRead",              (void *)ndis_NdisAcquireRWLockRead },
	{ "NdisAcquireRWLockWrite",             (void *)ndis_NdisAcquireRWLockWrite },
	{ "NdisReleaseRWLock",                  (void *)ndis_NdisReleaseRWLock },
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
	gb_ke_number_processors = (CCHAR)min_t(unsigned int, num_online_cpus(), 64U);
	gb_ps_initial_system_process = (PEPROCESS)&init_task;
	gb_dpc_wq = alloc_workqueue("glassbone_dpc", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!gb_dpc_wq)
		return -ENOMEM;
	return 0;
}

void gb_nt_exports_cleanup_driver(struct gb_loaded_driver *drv)
{
	struct gb_timer_entry *te, *te_tmp;
	struct gb_extimer_entry *et, *et_tmp;
	struct gb_notify_entry *ne, *ne_tmp;
	struct gb_ob_callback_reg *ob, *ob_tmp;
	struct gb_ex_callback_obj *cbo;
	struct gb_ex_callback_reg *cbr, *cbr_tmp;
	struct gb_eresource_entry *er, *er_tmp;
	struct gb_khandle_entry *kh, *kh_tmp;
	LIST_HEAD(dead_timers);
	LIST_HEAD(dead_extimers);
	LIST_HEAD(dead_handles);
	unsigned long flags;

	if (!drv)
		return;

	/* 1. Cancel and reclaim all active KTIMERs and EX_TIMERs owned by this driver */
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

	spin_lock_irqsave(&gb_extimer_lock, flags);
	list_for_each_entry_safe(et, et_tmp, &gb_extimers, list) {
		if (et->owner == drv) {
			et->active = false;
			list_move(&et->list, &dead_extimers);
		}
	}
	spin_unlock_irqrestore(&gb_extimer_lock, flags);

	list_for_each_entry_safe(et, et_tmp, &dead_extimers, list) {
		gb_timer_delete_sync(&et->ltimer);
		cancel_work_sync(&et->work);
		list_del(&et->list);
		kfree(et);
	}

	/* Flush any pending DPC/WorkItem callbacks before driver code is freed */
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);

	/* 2. Remove notification, ObCallback, and ExCallback registrations */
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

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry(cbo, &gb_excb_objs, list) {
		list_for_each_entry_safe(cbr, cbr_tmp, &cbo->regs, list) {
			if (cbr->owner == drv) {
				list_del(&cbr->list);
				kfree(cbr);
			}
		}
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);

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
	struct gb_ex_callback_obj *cbo, *cbo_tmp;
	struct gb_ex_callback_reg *cbr, *cbr_tmp;
	LIST_HEAD(dead_handles);
	unsigned long flags;

	if (gb_dpc_wq) {
		destroy_workqueue(gb_dpc_wq);
		gb_dpc_wq = NULL;
	}

	spin_lock_irqsave(&gb_excb_lock, flags);
	list_for_each_entry_safe(cbo, cbo_tmp, &gb_excb_objs, list) {
		list_for_each_entry_safe(cbr, cbr_tmp, &cbo->regs, list) {
			list_del(&cbr->list);
			kfree(cbr);
		}
		list_del(&cbo->list);
		kfree(cbo);
	}
	spin_unlock_irqrestore(&gb_excb_lock, flags);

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
