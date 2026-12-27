// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room x86_64 NT 10.0 ntoskrnl.exe / hal.dll / fltmgr.sys / ndis.sys /
 * wdmsec.sys exports for Glassbone.
 *
 * Every exported function uses NTAPI (__attribute__((ms_abi))) so PE64
 * drivers call directly into Linux Ring 0 without trampoline overhead.
 */
#include <crypto/sha2.h>
#include <linux/kernel.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/mmu_notifier.h>
#include <linux/mman.h>
#include <linux/pagemap.h>
#include <linux/shmem_fs.h>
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
#include <linux/fs_struct.h>
#include <linux/file.h>
#include <linux/anon_inodes.h>
#include <linux/io.h>
#include <linux/random.h>
#include <linux/version.h>
#include <linux/bits.h>
#include <linux/bitops.h>
#include <linux/swab.h>
#include <linux/sort.h>
#include <linux/refcount.h>
#include <linux/nls.h>
#include <linux/sizes.h>

#include "nt_devfile.h"
#include "nt_abi.h"
#include "nt_syscall.h"
#include "nt_exports.h"
#include "nt_nls.h"
#include "nt_cmnotify.h"
#include "nt_ke.h"
#include "nt_pause.h"
#include "nt_ps.h"
#include "seh.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_devnode.h"
#include "nt_volume.h"
#include "nt_wnf.h"
#include "nt_power.h"
#include "nt_iocp.h"
#include "nt_alpc.h"
#include "nt_file.h"
#include "nt_section.h"
#include "nt_image.h"
#include "nt_cm.h"
#include "nt_etw.h"
#include "nt_input.h"
#include "nt_audio.h"
#include "nt_wddm.h"
#include "nt_services.h"
#include "nt_system_info.h"
#include "nt_topology.h"
#include "nt_win32k_exports.h"
#include "nt_wow64.h"
#include "pe_loader.h"
#include "win_fpu.h"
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

static struct gb_object_type_stub gb_type_file_obj      = { 0x46494C45U, "File" };
static struct gb_object_type_stub gb_type_driver_obj    = { 0x44525652U, "Driver" };
static u32 gb_opaque_handle_sentinel                    = 0x47425354U;

static POBJECT_TYPE gb_io_driver_type    = &gb_type_driver_obj;

/* NT kernel global data exports */
static BOOLEAN   gb_kd_debugger_enabled     = 0;
static BOOLEAN   gb_kd_debugger_not_present = 1;
static CCHAR     gb_ke_number_processors    = 1;
static ULONG_PTR gb_mm_user_probe_address   = 0x00007FFFFFFF0000ULL;
static PEPROCESS gb_ps_initial_system_process;
static ULONG     gb_init_safe_boot_mode;

/* ---------------- Global Subsystems & Tracking Registries ---------------- */

static struct workqueue_struct *gb_dpc_wq;
static struct workqueue_struct *gb_work_wq;

/* Tracked kernel handles (ZwOpenProcess, PsCreateSystemThread, ZwCreateFile, ZwOpenKey) */
#define GB_KOBJ_REGKEY_MAGIC  0x4742524BU /* 'GBRK' */

enum gb_khandle_kind {
	GB_KHND_NONE = 0,
	GB_KHND_PROCESS,
	GB_KHND_THREAD,
	GB_KHND_FILE,
	GB_KHND_REGKEY,
	GB_KHND_EVENT,
	GB_KHND_DEVFILE,
};

/* Bookkeeping of a PsCreateSystemThread thread; drivers see its ETHREAD. */
struct gb_sys_thread {
	refcount_t               refcnt;
	struct list_head         list;
	struct gb_loaded_driver *owner;
	struct task_struct      *kthread;
	PETHREAD                 ethread; /* referenced */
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
	struct work_struct       release_work;
	u64                      handle;
	enum gb_khandle_kind     kind;
	struct gb_loaded_driver *owner;
	PVOID                    object; /* GB_KHND_PROCESS / _THREAD: referenced NT object */
	ACCESS_MASK              granted; /* requested process access, including kernel-only handles */
	struct file             *filp;
	struct gb_reg_key       *regkey;
	PKEVENT                  kevent;
	char                     nt_path[GLASSBONE_MAX_WIN_PATH];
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
	struct file     *shmem_file;
	size_t           shmem_size;
	bool             user_pinned;
	bool             shmem_backed;
	bool             vmapped;
};

struct gb_alloc_mdl {
	struct list_head list;
	PMDL             mdl;
};

static DEFINE_SPINLOCK(gb_mdl_lock);
static LIST_HEAD(gb_mdl_exts);
static LIST_HEAD(gb_alloc_mdls);

/* Tracked ERESOURCE locks with NT-authentic owner, recursive, and cross-thread release semantics */
struct gb_eres_shared_slot {
	struct list_head node;
	u64 owner;
	u32 count;
};

struct gb_eresource_entry {
	struct list_head           list;
	struct gb_loaded_driver   *owner;
	PERESOURCE                 res;
	spinlock_t                 lock;
	wait_queue_head_t          wq;
	u64                        excl_owner;
	struct task_struct        *excl_task;
	u32                        excl_depth;
	u32                        total_shared;
	u32                        waiters_excl;
	u32                        waiters_shared;
	struct list_head           shared;
	struct gb_eres_shared_slot first_reader;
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
	struct list_head   node;
	struct gb_driver_activity *activity;
	PKDPC              dpc;
	PKDEFERRED_ROUTINE routine;
	PVOID              ctx;
	PVOID              arg1;
	PVOID              arg2;
	bool               cancelled;
};
static DEFINE_SPINLOCK(gb_dpc_lock);
static LIST_HEAD(gb_dpc_pending);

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
static DECLARE_RWSEM(gb_notify_exec_rwsem);

/* Per-process Windows NT image / PEB metadata registered by gbexec */
struct gb_win_proc {
	struct list_head    list;
	refcount_t          refs; /* registry, registration and outstanding image queries */
	struct file        *owner; /* identity only, removed before final file release */
	u64                 cookie;
	PEPROCESS           process; /* referenced for the exact exit notification */
	pid_t               ppid;
	struct work_struct  exit_work;
#ifdef CONFIG_MMU_NOTIFIER
	struct mmu_notifier mm_exit;
#endif
	struct gb_image_watch *image;
	struct inode       *image_inode; /* the file of the program, whatever its name is now */
	struct rw_semaphore image_lock; /* protects loader_images and watch lifetimes */
	struct list_head    loader_images;
	atomic64_t          image_commit; /* bytes of the program files that are copied on write */
	pid_t               tgid;
	struct task_struct *leader;
	struct mm_struct   *registered_mm; /* identity only, paired with exec and leader lifetime */
	u64                 exec_id;
	u64                 leader_start;
	u64                 peb_addr;
	u64              wow64_peb_addr;
	u64              image_base;
	u32              image_size;
	u32              flags;
	char             image_path[GLASSBONE_MAX_WIN_PATH];
	char             image_basename[GLASSBONE_MAX_NAME];
	char             command_line[GLASSBONE_MAX_WIN_PATH];
};

static DEFINE_SPINLOCK(gb_win_proc_lock);
static LIST_HEAD(gb_win_procs);
static atomic64_t gb_registration_seq = ATOMIC64_INIT(0);

static u64 gb_registration_cookie(void)
{
	u64 cookie;

	do {
		cookie = atomic64_inc_return(&gb_registration_seq);
	} while (!cookie);
	return cookie;
}

/* Per-task KeStackAttachProcess stack (supports nested attach & kthread_use_mm) */
struct gb_attach_frame {
	struct list_head    list;
	struct task_struct *caller;
	struct task_struct *target;
	PEPROCESS           process;
	u64                 sequence;
	struct mm_struct   *target_mm;
	struct mm_struct   *prev_mm;
	PEPROCESS           prev_process;
	PKAPC_STATE         apc_state; /* the caller's, or NULL for legacy KeAttachProcess */
	bool                used_kthread_mm;
};

static DEFINE_SPINLOCK(gb_attach_lock);
static LIST_HEAD(gb_attach_frames);
static atomic64_t gb_attach_sequence = ATOMIC64_INIT(0);

static struct task_struct *gb_get_attached_task(void)
{
	struct gb_attach_frame *af;
	struct task_struct *res = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_for_each_entry(af, &gb_attach_frames, list) {
		if (af->caller == current && af->target) {
			res = af->target;
			get_task_struct(res);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_attach_lock, flags);
	return res;
}

static struct gb_win_proc *gb_win_proc_find_locked(pid_t tgid)
{
	struct gb_win_proc *wp;

	list_for_each_entry(wp, &gb_win_procs, list) {
		if (wp->tgid == tgid)
			return wp;
	}
	return NULL;
}

static bool gb_win_proc_matches(const struct gb_win_proc *wp, struct task_struct *task,
				struct mm_struct *mm)
{
	return wp && mm && wp->registered_mm == mm && READ_ONCE(task->mm) == mm &&
	       wp->leader == task->group_leader && wp->exec_id == READ_ONCE(task->self_exec_id) &&
	       wp->leader_start == task->group_leader->start_time;
}

static struct gb_image_watch *gb_watch_main_image(struct gb_win_proc *wp);
static void gb_unwatch_images(struct gb_win_proc *wp);

static void gb_win_proc_put(struct gb_win_proc *wp)
{
	if (wp && refcount_dec_and_test(&wp->refs)) {
		gb_unwatch_images(wp);
		iput(wp->image_inode);
#ifdef CONFIG_MMU_NOTIFIER
		mmu_notifier_unregister(&wp->mm_exit, wp->registered_mm);
#endif
		gb_ps_dereference(wp->process);
		kfree(wp);
	}
}

static void gb_win_proc_exit(struct gb_win_proc *wp);

static void gb_win_proc_exit_work(struct work_struct *work)
{
	struct gb_win_proc *wp = container_of(work, struct gb_win_proc, exit_work);

	gb_win_proc_exit(wp);
}

#ifdef CONFIG_MMU_NOTIFIER
/* An inherited descriptor may keep the file live long after the original
 * address space exits. Transfer only this registration's registry reference.
 * Explicit unregister also invokes ->release, after the entry was detached.
 */
static void gb_win_proc_mm_exit(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct gb_win_proc *wp = container_of(mn, struct gb_win_proc, mm_exit);
	unsigned long flags;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	if (wp->registered_mm == mm && gb_win_proc_find_locked(wp->tgid) == wp) {
		list_del_init(&wp->list);
		queue_work(gb_work_wq, &wp->exit_work);
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
}

static const struct mmu_notifier_ops gb_win_proc_mm_ops = {
	.release = gb_win_proc_mm_exit,
};
#endif

struct gb_notify_snap {
	enum gb_notify_kind kind;
	PVOID               routine;
};

static size_t gb_snapshot_notifies(struct gb_notify_snap *out, size_t max_n,
				   bool want_proc, bool want_image)
{
	struct gb_notify_entry *ent;
	unsigned long flags;
	size_t n = 0;

	spin_lock_irqsave(&gb_notify_lock, flags);
	list_for_each_entry(ent, &gb_notifies, list) {
		bool match = false;

		if (ent->owner && ent->owner->unloading)
			continue;
		if (want_proc && (ent->kind == GB_NOTIFY_PROC ||
				  ent->kind == GB_NOTIFY_PROC_EX ||
				  ent->kind == GB_NOTIFY_PROC_EX2))
			match = true;
		else if (want_image && ent->kind == GB_NOTIFY_IMAGE)
			match = true;
		if (match && n < max_n) {
			out[n].kind = ent->kind;
			out[n].routine = ent->routine;
			n++;
		}
	}
	spin_unlock_irqrestore(&gb_notify_lock, flags);
	return n;
}

#define GB_READ_ATTRIBUTES    0x80U
#define GB_SHARE_ALL          7U
#define GB_DISPOSITION_OPEN   1U
#define GB_OPEN_REPARSE_POINT 0x00200000U

/* The File object of a program that starts, referenced, or NULL */
static PVOID gb_image_file_object(PUNICODE_STRING path)
{
	OBJECT_ATTRIBUTES oa = {
		.Length = sizeof(oa), .ObjectName = path, .Attributes = GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
	};
	IO_STATUS_BLOCK iosb;
	PVOID file = NULL;
	HANDLE h;

	if (!NT_SUCCESS(gb_file_create_kernel(&h, GB_READ_ATTRIBUTES, &oa, &iosb, 0, GB_SHARE_ALL,
					      GB_DISPOSITION_OPEN, 0)))
		return NULL;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(h, gb_io_file_object_type, &file, NULL)))
		file = NULL;
	gb_ob_close_handle(h);
	return file;
}

static struct inode *gb_image_inode(const char *path)
{
	UNICODE_STRING name = { .MaximumLength = GLASSBONE_MAX_WIN_PATH * sizeof(WCHAR) };
	struct inode *inode = NULL;
	struct file *filp;
	PVOID file = NULL;
	int chars;

	name.Buffer = kmalloc(name.MaximumLength, GFP_KERNEL);
	if (!name.Buffer)
		return NULL;
	chars = utf8s_to_utf16s(path, strlen(path), UTF16_LITTLE_ENDIAN, (wchar_t *)name.Buffer,
				GLASSBONE_MAX_WIN_PATH);
	if (chars > 0) {
		name.Length = chars * sizeof(WCHAR);
		file = gb_image_file_object(&name);
	}
	kfree(name.Buffer);
	if (!file)
		return NULL;
	filp = gb_file_ref_object_filp(file, NULL);
	if (filp) {
		inode = igrab(file_inode(filp));
		fput(filp);
	}
	gb_ob_dereference(file);
	return inode;
}

/* Whether a program that still runs was started from this file */
bool gb_nt_process_runs_file(PEPROCESS process, const struct file *filp)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	bool same = false;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_for_each_entry(wp, &gb_win_procs, list)
		if (wp->process == process) {
			same = wp->image_inode && wp->image_inode == file_inode(filp);
			break;
		}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return same;
}

int gb_nt_register_process(struct file *owner, const struct gb_register_process *req, u64 *cookie)
{
	struct gb_win_proc *wp, *old;
	struct gb_notify_snap snaps[32];
	pid_t tgid = task_tgid_vnr(current);
	pid_t ppid;
	const char *base;
	unsigned long flags;
	size_t n_proc, n_img, i;
	WCHAR *img_w = NULL;
	WCHAR *cmd_w = NULL;

	if (!owner || !req || !cookie || !current->mm)
		return -EINVAL;

	wp = kzalloc(sizeof(*wp), GFP_KERNEL);
	if (!wp)
		return -ENOMEM;

	wp->owner = owner;
	wp->cookie = gb_registration_cookie();
	wp->process = gb_ps_current_process();
	if (!wp->process || wp->process != gb_ps_thread_process(gb_ps_current_thread()) ||
	    !gb_ps_reference(wp->process)) {
		kfree(wp);
		return -EPERM;
	}
	wp->tgid = tgid;
	wp->leader = current->group_leader;
	wp->registered_mm = current->mm;
	INIT_WORK(&wp->exit_work, gb_win_proc_exit_work);
	rcu_read_lock();
	wp->ppid = ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
	rcu_read_unlock();
#ifdef CONFIG_MMU_NOTIFIER
	{
		int err;

		wp->mm_exit.ops = &gb_win_proc_mm_ops;
		err = mmu_notifier_register(&wp->mm_exit, wp->registered_mm);
		if (err) {
			gb_ps_dereference(wp->process);
			kfree(wp);
			return err;
		}
	}
#endif
	wp->exec_id = READ_ONCE(current->self_exec_id);
	wp->leader_start = current->group_leader->start_time;
	wp->peb_addr = req->peb_addr;
	wp->wow64_peb_addr = req->wow64_peb_addr;
	wp->image_base = req->image_base;
	wp->image_size = req->image_size;
	wp->flags = req->flags;
	strscpy(wp->image_path, req->image_path, sizeof(wp->image_path));
	strscpy(wp->command_line, req->command_line, sizeof(wp->command_line));

	base = strrchr(wp->image_path, '\\');
	if (!base)
		base = strrchr(wp->image_path, '/');
	strscpy(wp->image_basename, base ? base + 1 : wp->image_path,
		sizeof(wp->image_basename));

	/* Raw clients may legitimately register without an inspectable PE. */
	init_rwsem(&wp->image_lock);
	INIT_LIST_HEAD(&wp->loader_images);
	wp->image = gb_watch_main_image(wp);
	wp->image_inode = gb_image_inode(wp->image_path);
	refcount_set(&wp->refs, 1);
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	old = gb_win_proc_find_locked(tgid);
	if (gb_win_proc_matches(old, current, current->mm) && old->owner != owner) {
		spin_unlock_irqrestore(&gb_win_proc_lock, flags);
		gb_win_proc_put(wp);
		return -EALREADY;
	}
	if (old)
		list_del(&old->list);
	refcount_inc(&wp->refs);
	list_add_tail(&wp->list, &gb_win_procs);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	gb_win_proc_put(old);
	*cookie = wp->cookie;
	gb_ps_set_current_process_image(req->peb_addr, req->wow64_peb_addr,
					req->image_base, req->image_size, wp->image_basename,
					req->image_path);
	if (req->flags & GB_PROC_FLAG_HAS_SESSION) {
		PEPROCESS cur_p = gb_ps_current_process();

		if (cur_p)
			gb_ps_set_process_session_id(
				cur_p,
				(req->flags >> GB_PROC_SESSION_SHIFT) & GB_PROC_SESSION_MASK);
	}

	down_read(&gb_notify_exec_rwsem);
	n_proc = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), true, false);
	if (n_proc > 0) {
		UNICODE_STRING img_u, cmd_u;
		PS_CREATE_NOTIFY_INFO info;
		size_t img_chars = strlen(req->image_path);
		size_t cmd_chars = strlen(req->command_line);

		img_w = kcalloc(img_chars + 1, sizeof(WCHAR), GFP_KERNEL);
		cmd_w = kcalloc(cmd_chars + 1, sizeof(WCHAR), GFP_KERNEL);
		if (img_w && cmd_w) {
			gb_ascii_to_utf16(req->image_path, img_w, img_chars + 1);
			gb_ascii_to_utf16(req->command_line, cmd_w, cmd_chars + 1);

			img_u.Length = (USHORT)(img_chars * sizeof(WCHAR));
			img_u.MaximumLength = (USHORT)((img_chars + 1) * sizeof(WCHAR));
			img_u.Buffer = img_w;

			cmd_u.Length = (USHORT)(cmd_chars * sizeof(WCHAR));
			cmd_u.MaximumLength = (USHORT)((cmd_chars + 1) * sizeof(WCHAR));
			cmd_u.Buffer = cmd_w;

			memset(&info, 0, sizeof(info));
			info.Size = sizeof(info);
			info.Flags = 1; /* FileOpenNameAvailable */
			info.ParentProcessId = gb_ps_encode_cid(ppid);
			info.CreatingThreadId.UniqueProcess = gb_ps_encode_cid(ppid);
			info.CreatingThreadId.UniqueThread = gb_ps_encode_cid(ppid);
			info.ImageFileName = &img_u;
			info.CommandLine = &cmd_u;
			info.CreationStatus = STATUS_SUCCESS;

			for (i = 0; i < n_proc; i++) {
				HANDLE win_pid = gb_ps_encode_cid(tgid);
				HANDLE win_ppid = gb_ps_encode_cid(ppid);

				if (unlikely(gb_trace_nt))
					pr_info("glassbone[trace]: PsNotify CREATE pid=%d ppid=%d kind=%d fn=%px img='%s'\n",
						tgid, ppid, (int)snaps[i].kind,
						snaps[i].routine, req->image_path);
				if (snaps[i].kind == GB_NOTIFY_PROC) {
					gb_win64_call3(snaps[i].routine,
						       (u64)(uintptr_t)win_ppid,
						       (u64)(uintptr_t)win_pid,
						       1ULL);
				} else {
					gb_win64_call3(snaps[i].routine,
						       (u64)(uintptr_t)gb_ps_current_process(),
						       (u64)(uintptr_t)win_pid,
						       (u64)(uintptr_t)&info);
				}
			}
		}
	}

	n_img = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), false, true);
	if (n_img > 0 && req->image_base != 0) {
		UNICODE_STRING img_u;
		/* Drivers go from the inner structure to the outer one, which names the file. */
		IMAGE_INFO_EX image = { .Size = sizeof(image) };
		size_t img_chars = strlen(req->image_path);

		if (!img_w) {
			img_w = kcalloc(img_chars + 1, sizeof(WCHAR), GFP_KERNEL);
			if (img_w)
				gb_ascii_to_utf16(req->image_path, img_w, img_chars + 1);
		}
		if (img_w) {
			img_u.Length = (USHORT)(img_chars * sizeof(WCHAR));
			img_u.MaximumLength = (USHORT)((img_chars + 1) * sizeof(WCHAR));
			img_u.Buffer = img_w;

			image.ImageInfo.Properties = IMAGE_ADDRESSING_MODE_64BIT | IMAGE_INFO_EXTENDED;
			image.ImageInfo.ImageBase = (PVOID)(uintptr_t)req->image_base;
			image.ImageInfo.ImageSize = (SIZE_T)req->image_size;
			image.FileObject = gb_image_file_object(&img_u);

			for (i = 0; i < n_img; i++) {
				if (unlikely(gb_trace_nt))
					pr_info("glassbone[trace]: PsNotify IMAGE pid=%d fn=%px base=0x%llx img='%s'\n",
						tgid, snaps[i].routine,
						(unsigned long long)req->image_base,
						req->image_path);
				gb_win64_call3(snaps[i].routine,
					       (u64)(uintptr_t)&img_u,
					       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
					       (u64)(uintptr_t)&image.ImageInfo);
			}
			if (image.FileObject)
				gb_ob_dereference(image.FileObject);
		}
	}
	up_read(&gb_notify_exec_rwsem);

	kfree(cmd_w);
	kfree(img_w);
	gb_win_proc_put(wp);
	return 0;
}

static void gb_ke_attach_common(PEPROCESS process, PKAPC_STATE apc_state);
static void gb_ke_detach_common(PKAPC_STATE apc_state);

static void gb_win_proc_exit(struct gb_win_proc *wp)
{
	struct gb_notify_snap snaps[32];
	pid_t tgid = wp->tgid, ppid = wp->ppid;
	KAPC_STATE attached;
	size_t n_proc, i;

	/* In Windows win32k has cleaned up by then and had dxgkrnl destroy its object of the process.
	 * dxgkrnl's callback would destroy it as well, and win32k does not hear of that.
	 */
	gb_w32_wait_process_exit(wp->process);
	/* Windows calls the exit callbacks in the process that ends. dxgkrnl looks up its
	 * own state of the current process there, and a system worker has none.
	 */
	gb_ke_attach_common(wp->process, &attached);
	down_read(&gb_notify_exec_rwsem);
	n_proc = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), true, false);
	for (i = 0; i < n_proc; i++) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: PsNotify EXIT pid=%d kind=%d fn=%px\n",
				tgid, (int)snaps[i].kind, snaps[i].routine);
		if (snaps[i].kind == GB_NOTIFY_PROC) {
			gb_win64_call3(snaps[i].routine,
				       (u64)(uintptr_t)gb_ps_encode_cid(ppid),
				       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
				       0ULL);
		} else {
			gb_win64_call3(snaps[i].routine,
				       (u64)(uintptr_t)wp->process,
				       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
				       0ULL);
		}
	}
	up_read(&gb_notify_exec_rwsem);
	gb_ke_detach_common(&attached);
	gb_win_proc_put(wp);
}

/* A rollback names a single attempt. Final file release retires only this
 * file description's registrations, even in another process or a worker.
 */
void gb_nt_unregister_process(struct file *owner, u64 cookie)
{
	struct gb_win_proc *wp, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, tmp, &gb_win_procs, list) {
		if (wp->owner == owner && (!cookie || wp->cookie == cookie))
			list_move_tail(&wp->list, &dead);
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, tmp, &dead, list) {
		list_del_init(&wp->list);
		/* An exiting task can reach final fput after its NT thread has
		 * already been retired. Driver callbacks require a current thread.
		 * Run these on a live system worker, using the saved process and
		 * CID, just like mm teardown through an inherited descriptor.
		 */
		if ((current->flags & PF_EXITING) || !current->mm ||
		    !gb_win_proc_matches(wp, current, current->mm)) {
			queue_work(gb_work_wq, &wp->exit_work);
			continue;
		}
		if (!cookie)
			gb_w32_teardown_current_process();
		gb_win_proc_exit(wp);
	}
}

/* Forward declaration for MmGetSystemRoutineAddress */
static void *gb_lookup_ntoskrnl_symbol(const char *symbol_name);

/* ---------------- UTF-16LE <-> ASCII Helpers ---------------- */

int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size)
{
	UNICODE_STRING hdr;
	size_t chars;
	size_t i;

	if (!dst || dst_size == 0)
		return -EINVAL;
	dst[0] = '\0';

	if (!ustr || copy_from_kernel_nofault(&hdr, ustr, sizeof(hdr)) != 0)
		return 0;
	if (!hdr.Buffer || hdr.Length == 0)
		return 0;

	chars = hdr.Length / sizeof(WCHAR);
	if (chars >= dst_size)
		chars = dst_size - 1;

	for (i = 0; i < chars; i++) {
		WCHAR ch = 0;

		if (copy_from_kernel_nofault(&ch, &hdr.Buffer[i], sizeof(ch)) != 0) {
			dst[0] = '\0';
			return 0;
		}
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

/* The C runtime of ntoskrnl knows A to Z only; the Rtl functions use the table of the installation. */
static WCHAR gb_upcase_ascii(WCHAR c)
{
	if (c >= 'a' && c <= 'z')
		return (WCHAR)(c - ('a' - 'A'));
	return c;
}

/* ---------------- Kernel Handle Helpers ---------------- */

static void gb_sthread_put(struct gb_sys_thread *st)
{
	if (!st)
		return;
	if (refcount_dec_and_test(&st->refcnt)) {
		if (st->ethread)
			gb_ps_dereference(st->ethread);
		if (st->kthread)
			put_task_struct(st->kthread);
		kfree(st);
	}
}

/* `object` is a referenced NT process or thread object; the handle takes over the reference. */
static HANDLE gb_khandle_alloc(enum gb_khandle_kind kind,
			       PVOID object,
			       struct file *filp,
			       struct gb_reg_key *regkey, ACCESS_MASK granted)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;
	u64 h;

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return NULL;

	ent->kind = kind;
	ent->owner = gb_current_driver();
	ent->object = object;
	if (kind == GB_KHND_PROCESS) {
		if (!granted || (granted & 0x12000000U)) /* 0, GENERIC_ALL, MAXIMUM_ALLOWED */
			granted |= 0x001FFFFFU;
		if (granted & 0x80000000U) /* GENERIC_READ */
			granted |= 0x00021400U;
		granted |= 0x00001400U; /* Kernel-mode process handles always allow QUERY/QUERY_LIMITED */
	}
	ent->granted = granted;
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

static NTSTATUS gb_zw_file_end(PVOID file, u8 major);

static NTSTATUS gb_khandle_free_entry(struct gb_khandle_entry *ent)
{
	NTSTATUS st = STATUS_SUCCESS;

	if (!ent)
		return STATUS_INVALID_HANDLE;
	switch (ent->kind) {
	case GB_KHND_DEVFILE:
		if (ent->object) {
			/* Retire before draining. A pending read owns a File reference,
			 * so cancellation must follow the handle, never final release.
			 */
			if (gb_file_begin_cleanup(ent->object)) {
				gb_input_cancel_file(ent->object);
				if (!gb_ke_is_unloading())
					st = gb_zw_file_end(ent->object, IRP_MJ_CLEANUP);
			}
			gb_ob_dereference(ent->object);
		}
		break;
	case GB_KHND_PROCESS:
	case GB_KHND_THREAD:
		if (ent->object)
			gb_ps_dereference(ent->object);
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
	return st;
}

static void gb_khandle_release_work(struct work_struct *work)
{
	gb_khandle_free_entry(container_of(work, struct gb_khandle_entry, release_work));
}

/* Whether this is a thread made by PsCreateSystemThread. Not all of them have a known driver. */
static bool gb_in_system_thread(void)
{
	struct gb_sys_thread *st;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_for_each_entry(st, &gb_sthreads, list) {
		if (st->kthread == current) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_sthread_lock, flags);
	return found;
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
		int prec = -1;
		int lmod = 0;
		bool hmod = false;
		bool wmod = false;

		if (*fmt != '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		fmt++;
		if (*fmt == '%') {
			buf_append_ch(out, cap, &pos, *fmt++);
			continue;
		}
		while (*fmt == '-' || *fmt == '+' || *fmt == ' ' || *fmt == '#' || *fmt == '0') {
			if (*fmt == '0')
				pad = '0';
			fmt++;
		}
		if (*fmt == '*') {
			width = __builtin_va_arg(ap, int);
			if (width < 0)
				width = -width;
			fmt++;
		} else {
			while (*fmt >= '0' && *fmt <= '9') {
				width = width * 10 + (*fmt - '0');
				fmt++;
			}
		}
		if (*fmt == '.') {
			fmt++;
			if (*fmt == '*') {
				prec = __builtin_va_arg(ap, int);
				if (prec < 0)
					prec = -1;
				fmt++;
			} else {
				prec = 0;
				while (*fmt >= '0' && *fmt <= '9') {
					prec = prec * 10 + (*fmt - '0');
					fmt++;
				}
			}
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
		} else if (*fmt == 'I' && fmt[1] == '3' && fmt[2] == '2') {
			lmod = 0;
			fmt += 3;
		} else if (*fmt == 'I' || *fmt == 'z' || *fmt == 't' || *fmt == 'j') {
			lmod = 2;
			fmt++;
		} else if (*fmt == 'w') {
			wmod = true;
			fmt++;
		} else {
			while (*fmt == 'l') {
				lmod++;
				fmt++;
			}
			while (*fmt == 'h') {
				hmod = true;
				fmt++;
			}
		}

		switch (*fmt++) {
		case 's': {
			if (wmod || (lmod == 1 && !hmod)) {
				const WCHAR *ws = __builtin_va_arg(ap, const WCHAR *);

				if (!ws) {
					buf_append_str(out, cap, &pos, "(null)");
				} else {
					int rem = prec;

					while (*ws && rem != 0) {
						WCHAR ch = *ws++;

						buf_append_ch(out, cap, &pos,
							      (ch < 0x80 && ch >= 0x20) ? (char)ch : '?');
						if (rem > 0)
							rem--;
					}
				}
			} else {
				const char *s = __builtin_va_arg(ap, const char *);

				if (!s) {
					buf_append_str(out, cap, &pos, "(null)");
				} else if (prec >= 0) {
					int rem = prec;

					while (*s && rem > 0) {
						buf_append_ch(out, cap, &pos, *s++);
						rem--;
					}
				} else {
					buf_append_str(out, cap, &pos, s);
				}
			}
			break;
		}
		case 'S': {
			const WCHAR *ws = __builtin_va_arg(ap, const WCHAR *);

			if (!ws) {
				buf_append_str(out, cap, &pos, "(null)");
			} else {
				int rem = prec;

				while (*ws && rem != 0) {
					WCHAR ch = *ws++;

					buf_append_ch(out, cap, &pos,
						      (ch < 0x80 && ch >= 0x20) ? (char)ch : '?');
					if (rem > 0)
						rem--;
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

static DEFINE_SPINLOCK(gb_pool_lock);
static DEFINE_HASHTABLE(gb_pool_hash, 12);
static LIST_HEAD(gb_pool_orphans);
static atomic_t gb_trace_vmalloc_cnt = ATOMIC_INIT(0);

void gb_trace_vmalloc_event(const char *api, void *va, u64 sz, u32 tag, void *caller)
{
	PEPROCESS proc;
	u32 sid;
	void *img;
	char tc[5];
	int i;

	if (likely(!gb_trace_session) || !va || !is_vmalloc_addr(va))
		return;
	if (atomic_inc_return(&gb_trace_vmalloc_cnt) > 512)
		return;
	proc = gb_ps_current_process();
	sid = proc ? gb_ps_process_session_id(proc) : 0;
	img = caller ? gb_host_find_image_base_for_ptr(caller) : NULL;
	for (i = 0; i < 4; i++) {
		u8 b = (u8)((tag >> (i * 8)) & 0xFFU);

		tc[i] = (b >= 0x20 && b <= 0x7E) ? (char)b : '.';
	}
	tc[4] = '\0';
	pr_info("glassbone[session]: vmalloc %s sid=%u pid=%d tid=%d va=%px sz=%llu tag=0x%08x('%s') caller=%px(img=%px+0x%llx)\n",
		api, sid, task_tgid_vnr(current), task_pid_vnr(current),
		va, (unsigned long long)sz, tag, tc, caller, img,
		img ? (unsigned long long)((uintptr_t)caller - (uintptr_t)img) : 0ULL);
}

static bool gb_nt_lock_should_abort(void)
{
	if (gb_ke_is_unloading() || gb_w32_current_aborted())
		return true;
	return (current->flags & PF_KTHREAD) ? kthread_should_stop() :
		fatal_signal_pending(current);
}

enum gb_held_lock_kind {
	GB_HLOCK_NONE = 0,
	GB_HLOCK_KSPIN = 1,
	GB_HLOCK_EXSPIN_EXCL = 2,
	GB_HLOCK_EXSPIN_SHARED = 3,
	GB_HLOCK_FASTMUTEX = 4,
	GB_HLOCK_PUSHLOCK_EXCL = 5,
	GB_HLOCK_PUSHLOCK_SHARED = 6,
};

#define GB_HELD_LOCKS_MAX 512U

struct gb_held_lock_slot {
	struct task_struct *task;
	void *lock;
	u8 kind;
};

static DEFINE_SPINLOCK(gb_held_locks_lock);
static struct gb_held_lock_slot gb_held_locks[GB_HELD_LOCKS_MAX];
static u32 gb_held_locks_count;
static u32 gb_held_locks_hi;

static void gb_held_lock_record(void *lock, u8 kind)
{
	unsigned long flags;
	u32 i;

	if (!lock || kind == GB_HLOCK_NONE)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = 0; i < gb_held_locks_hi; i++) {
		if (!gb_held_locks[i].lock) {
			gb_held_locks[i].task = current;
			gb_held_locks[i].lock = lock;
			gb_held_locks[i].kind = kind;
			gb_held_locks_count++;
			spin_unlock_irqrestore(&gb_held_locks_lock, flags);
			return;
		}
	}
	if (gb_held_locks_hi < GB_HELD_LOCKS_MAX) {
		i = gb_held_locks_hi++;
		gb_held_locks[i].task = current;
		gb_held_locks[i].lock = lock;
		gb_held_locks[i].kind = kind;
		gb_held_locks_count++;
	}
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_lock_unrecord(void *lock, u8 kind)
{
	unsigned long flags;
	int picked = -1;
	int fallback = -1;
	int i;

	if (!lock || READ_ONCE(gb_held_locks_count) == 0)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = (int)gb_held_locks_hi - 1; i >= 0; i--) {
		if (gb_held_locks[i].lock != lock)
			continue;
		if (kind != GB_HLOCK_NONE && gb_held_locks[i].kind != kind)
			continue;
		if (gb_held_locks[i].task == current) {
			picked = i;
			break;
		}
		if (fallback < 0)
			fallback = i;
	}
	if (picked < 0)
		picked = fallback;
	if (picked >= 0) {
		gb_held_locks[picked].task = NULL;
		gb_held_locks[picked].lock = NULL;
		gb_held_locks[picked].kind = GB_HLOCK_NONE;
		if (gb_held_locks_count > 0)
			gb_held_locks_count--;
		while (gb_held_locks_hi > 0 &&
		       !gb_held_locks[gb_held_locks_hi - 1].lock)
			gb_held_locks_hi--;
	}
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_lock_force_unlock(void *ptr, u8 kind)
{
	if (!ptr || (unsigned long)ptr < PAGE_OFFSET)
		return;
	switch (kind) {
	case GB_HLOCK_KSPIN:
		if (READ_ONCE(*(KSPIN_LOCK *)ptr) == 1ULL)
			__sync_lock_release((KSPIN_LOCK *)ptr);
		break;
	case GB_HLOCK_EXSPIN_EXCL:
		(void)__sync_bool_compare_and_swap((PEX_SPIN_LOCK)ptr, -1, 0);
		break;
	case GB_HLOCK_EXSPIN_SHARED:
		for (;;) {
			LONG cur = READ_ONCE(*(PEX_SPIN_LOCK)ptr);

			if (cur <= 0 || cur >= 0x10000)
				break;
			if (__sync_bool_compare_and_swap((PEX_SPIN_LOCK)ptr, cur, cur - 1))
				break;
		}
		break;
	case GB_HLOCK_FASTMUTEX: {
		PFAST_MUTEX fm = (PFAST_MUTEX)ptr;

		if (READ_ONCE(fm->Count) == 0 &&
		    READ_ONCE(fm->Owner) == gb_ps_current_thread()) {
			fm->Owner = NULL;
			__sync_lock_test_and_set(&fm->Count, 1);
		}
		break;
	}
	case GB_HLOCK_PUSHLOCK_EXCL:
		(void)__sync_bool_compare_and_swap((PEX_PUSH_LOCK)ptr, 1ULL, 0ULL);
		break;
	case GB_HLOCK_PUSHLOCK_SHARED:
		for (;;) {
			ULONG_PTR cur = READ_ONCE(*(PEX_PUSH_LOCK)ptr);
			ULONG_PTR share = cur & ~0xFULL;
			ULONG_PTR next;

			if ((cur & 0xFULL) != 1ULL || cur < 0x11ULL || cur > 0x100001ULL)
				break;
			next = (share > 0x10ULL) ? ((cur - 0x10ULL) | 1ULL) : 0ULL;
			if (__sync_bool_compare_and_swap((PEX_PUSH_LOCK)ptr, cur, next))
				break;
		}
		break;
	default:
		break;
	}
}

static void gb_held_locks_scrub_range(const void *base, size_t size)
{
	unsigned long start = (unsigned long)base;
	unsigned long end = start + size;
	unsigned long flags;
	int i;

	if (!base || !size || end < start || READ_ONCE(gb_held_locks_count) == 0)
		return;
	spin_lock_irqsave(&gb_held_locks_lock, flags);
	for (i = (int)gb_held_locks_hi - 1; i >= 0; i--) {
		unsigned long p = (unsigned long)gb_held_locks[i].lock;

		if (p >= start && p < end) {
			gb_held_locks[i].task = NULL;
			gb_held_locks[i].lock = NULL;
			gb_held_locks[i].kind = GB_HLOCK_NONE;
			if (gb_held_locks_count > 0)
				gb_held_locks_count--;
		}
	}
	while (gb_held_locks_hi > 0 &&
	       !gb_held_locks[gb_held_locks_hi - 1].lock)
		gb_held_locks_hi--;
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static void gb_held_locks_release_task(struct task_struct *task)
{
	struct gb_held_lock_slot batch[16];
	u32 total_released = 0;

	if (!task || READ_ONCE(gb_held_locks_count) == 0)
		return;
	for (;;) {
		unsigned long flags;
		u32 n = 0;
		int i;

		spin_lock_irqsave(&gb_held_locks_lock, flags);
		for (i = (int)gb_held_locks_hi - 1; i >= 0 && n < ARRAY_SIZE(batch); i--) {
			if (gb_held_locks[i].lock && gb_held_locks[i].task == task) {
				batch[n++] = gb_held_locks[i];
				gb_held_locks[i].task = NULL;
				gb_held_locks[i].lock = NULL;
				gb_held_locks[i].kind = GB_HLOCK_NONE;
				if (gb_held_locks_count > 0)
					gb_held_locks_count--;
			}
		}
		while (gb_held_locks_hi > 0 &&
		       !gb_held_locks[gb_held_locks_hi - 1].lock)
			gb_held_locks_hi--;
		spin_unlock_irqrestore(&gb_held_locks_lock, flags);

		if (n == 0)
			break;
		for (i = 0; i < (int)n; i++)
			gb_held_lock_force_unlock(batch[i].lock, batch[i].kind);
		total_released += n;
		if (n < ARRAY_SIZE(batch))
			break;
	}
	if (total_released > 0 && task == current)
		gb_ps_lower_current_irql(PASSIVE_LEVEL);
}

static void gb_held_locks_reset(void)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_held_locks_lock, flags);
	memset(gb_held_locks, 0, sizeof(gb_held_locks));
	gb_held_locks_count = 0;
	gb_held_locks_hi = 0;
	spin_unlock_irqrestore(&gb_held_locks_lock, flags);
}

static PVOID gb_pool_alloc_impl(SIZE_T num_bytes, ULONG tag, bool zero_init, void *caller)
{
	struct gb_loaded_driver *drv = gb_current_driver();
	struct gb_pool_alloc *rec;
	void *ptr;
	gfp_t base_gfp = in_atomic() ? GFP_ATOMIC : GFP_KERNEL;
	gfp_t gfp = base_gfp | (zero_init ? __GFP_ZERO : 0);

	if (num_bytes == 0 || num_bytes > (32UL * 1024UL * 1024UL))
		return NULL;

	if (in_atomic()) {
		if (num_bytes > (2UL * 1024UL * 1024UL))
			return NULL;
		ptr = kmalloc(num_bytes, gfp);
	} else {
		ptr = kvmalloc(num_bytes, gfp);
	}
	if (!ptr)
		return NULL;

	gb_trace_vmalloc_event(zero_init ? "ExAllocPoolZ" : "ExAllocPool",
			       ptr, (u64)num_bytes, tag, caller);

	rec = kmalloc(sizeof(*rec), base_gfp);
	if (rec) {
		unsigned long flags;

		rec->ptr = ptr;
		rec->size = num_bytes;
		rec->tag = tag;
		spin_lock_irqsave(&gb_pool_lock, flags);
		hash_add(gb_pool_hash, &rec->hnode, (unsigned long)ptr);
		list_add(&rec->list, drv ? &drv->allocs : &gb_pool_orphans);
		spin_unlock_irqrestore(&gb_pool_lock, flags);
	}

	return ptr;
}

static PVOID gb_pool_alloc_common(SIZE_T num_bytes, ULONG tag, bool zero_init)
{
	return gb_pool_alloc_impl(num_bytes, tag, zero_init, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePool2(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag)
{
	bool zero_init = !(flags & POOL_FLAG_UNINITIALIZED);

	return gb_pool_alloc_impl(num_bytes, tag, zero_init, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolWithTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePool(ULONG pool_type, SIZE_T num_bytes)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, 0x656E6F4EU, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolWithQuotaTag(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, false, __builtin_return_address(0));
}

static PVOID NTAPI nt_ExAllocatePoolZero(ULONG pool_type, SIZE_T num_bytes, ULONG tag)
{
	(void)pool_type;
	return gb_pool_alloc_impl(num_bytes, tag, true, __builtin_return_address(0));
}

static void NTAPI nt_ExFreePoolWithTag(PVOID ptr, ULONG tag)
{
	struct gb_pool_alloc *rec, *found = NULL;
	struct hlist_node *tmp;
	unsigned long flags;

	if (!ptr)
		return;

	spin_lock_irqsave(&gb_pool_lock, flags);
	hash_for_each_possible_safe(gb_pool_hash, rec, tmp, hnode, (unsigned long)ptr) {
		if (rec->ptr == ptr) {
			hash_del(&rec->hnode);
			list_del(&rec->list);
			found = rec;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pool_lock, flags);

	if (found) {
		gb_held_locks_scrub_range(ptr, found->size);
		gb_trace_vmalloc_event("ExFreePool", ptr, (u64)found->size,
				       tag ? tag : found->tag, __builtin_return_address(0));
		kfree(found);
		kvfree(ptr);
	}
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
	if (lookaside->Allocate) {
		if (lookaside->Allocate == nt_ExAllocatePoolWithTag)
			return gb_pool_alloc_common(lookaside->Size, lookaside->Tag, false);
		return (PVOID)(uintptr_t)gb_win64_call3(
			(void *)lookaside->Allocate,
			(u64)lookaside->Type,
			(u64)lookaside->Size,
			(u64)lookaside->Tag);
	}
	return gb_pool_alloc_common(lookaside->Size, lookaside->Tag, false);
}

static void NTAPI nt_ExFreeToNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside, PVOID entry)
{
	if (!entry)
		return;
	if (lookaside) {
		lookaside->TotalFrees++;
		if (lookaside->Free) {
			if (lookaside->Free == nt_ExFreePool) {
				nt_ExFreePool(entry);
				return;
			}
			gb_win64_call1((void *)lookaside->Free, (u64)(uintptr_t)entry);
			return;
		}
	}
	nt_ExFreePool(entry);
}

void *gb_nt_pool_alloc(size_t size, u32 tag, bool zero)
{
	return gb_pool_alloc_common(size, tag, zero);
}

void gb_nt_pool_free(void *ptr)
{
	nt_ExFreePool(ptr);
}

void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv)
{
	LIST_HEAD(to_free);
	struct gb_pool_alloc *rec, *tmp;
	unsigned long flags;
	u32 leaked = 0;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_splice_init(&drv->allocs, &to_free);
	list_for_each_entry(rec, &to_free, list)
		hash_del(&rec->hnode);
	spin_unlock_irqrestore(&gb_pool_lock, flags);

	list_for_each_entry_safe(rec, tmp, &to_free, list) {
		list_del(&rec->list);
		kvfree(rec->ptr);
		kfree(rec);
		leaked++;
	}

	if (leaked > 0)
		pr_warn("glassbone: driver '%s' leaked %u pool allocation(s); reclaimed\n",
			drv->name, leaked);
}

u32 gb_pool_count_for_driver(struct gb_loaded_driver *drv)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	u32 count = 0;

	spin_lock_irqsave(&gb_pool_lock, flags);
	list_for_each_entry(rec, &drv->allocs, list)
		count++;
	spin_unlock_irqrestore(&gb_pool_lock, flags);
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
	/* Wait for any in-flight PsNotify / ObCallback invocations to finish before driver code is freed */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);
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
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsNotify register kind=%d routine=%px\n",
			(int)kind, routine);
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

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObRegisterCallbacks ops=%u ctx=%px\n",
			reg->OperationRegistrationCount, reg->RegistrationContext);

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
	/* Wait for any in-flight PsNotify / ObCallback invocations to finish before driver code is freed */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);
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
	return gb_ps_current_process();
}

static HANDLE NTAPI nt_PsGetCurrentProcessId(void)
{
	return gb_ps_thread_process_id(gb_ps_current_thread());
}

static PETHREAD NTAPI nt_PsGetCurrentThread(void)
{
	return gb_ps_current_thread();
}

static HANDLE NTAPI nt_PsGetCurrentThreadId(void)
{
	return gb_ps_thread_id(gb_ps_current_thread());
}

static HANDLE NTAPI nt_PsGetProcessId(PEPROCESS process)
{
	return gb_ps_process_id(process);
}

static HANDLE NTAPI nt_PsGetThreadId(PETHREAD thread)
{
	return gb_ps_thread_id(thread);
}

static HANDLE NTAPI nt_PsGetThreadProcessId(PETHREAD thread)
{
	return gb_ps_thread_process_id(thread);
}

static PEPROCESS NTAPI nt_PsGetThreadProcess(PETHREAD thread)
{
	return gb_ps_thread_process(thread);
}

static const char *NTAPI nt_PsGetProcessImageFileName(PEPROCESS process)
{
	if (!process)
		return "";
	return gb_ps_field(process, gb_ps_layout.eprocess_image_file_name);
}

/* The Linux thread group id of a process object, for the gbexec registry */
static pid_t gb_process_tgid(PEPROCESS process)
{
	return gb_ps_process_linux_tgid(process);
}

/*
 * The referenced Linux task of a process object; NULL means the calling
 * process. Returns NULL for the System process, which has no user memory.
 */
static struct task_struct *gb_process_task_get(PEPROCESS process)
{
	if (!process) {
		get_task_struct(current);
		return current;
	}
	return gb_ps_get_task(process);
}

static PVOID NTAPI nt_PsGetProcessWow64Process(PEPROCESS process)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	u64 peb32 = 0;

	if (!process)
		return NULL;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(gb_process_tgid(process));
	if (wp)
		peb32 = wp->wow64_peb_addr;
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessWow64Process(pid=%d) -> %#llx\n",
			gb_process_tgid(process), (unsigned long long)peb32);
	return (PVOID)(uintptr_t)peb32;
}

u64 gb_win_proc_peb32(PEPROCESS process)
{
	return (u64)(uintptr_t)nt_PsGetProcessWow64Process(process);
}

static PVOID NTAPI nt_PsGetProcessPeb(PEPROCESS process)
{
	u64 peb;

	if (!process)
		return NULL;
	peb = *(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_peb);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessPeb(pid=%d) -> %#llx\n",
			gb_process_tgid(process), (unsigned long long)peb);
	return (PVOID)(uintptr_t)peb;
}

static PVOID NTAPI nt_PsGetProcessSectionBaseAddress(PEPROCESS process)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long base;

	if (!process)
		return NULL;

	base = *(u64 *)gb_ps_field(process, gb_ps_layout.eprocess_section_base_address);
	if (!base) {
		/* Not registered by gbexec: the start of the Linux executable */
		task = gb_ps_get_task(process);
		mm = task ? get_task_mm(task) : NULL;
		if (task)
			put_task_struct(task);
		if (!mm)
			return NULL;
		base = mm->start_code;
		mmput(mm);
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsGetProcessSectionBaseAddress(pid=%d) -> %#lx\n",
			gb_process_tgid(process), base);
	return (PVOID)base;
}

static NTSTATUS NTAPI nt_PsLookupProcessByProcessId(HANDLE process_id, PEPROCESS *out_proc)
{
	if (!out_proc)
		return STATUS_INVALID_PARAMETER;
	*out_proc = gb_ps_lookup_process(process_id);
	return *out_proc ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

static NTSTATUS NTAPI nt_PsLookupThreadByThreadId(HANDLE thread_id, PETHREAD *out_thread)
{
	if (!out_thread)
		return STATUS_INVALID_PARAMETER;
	*out_thread = gb_ps_lookup_thread(thread_id);
	return *out_thread ? STATUS_SUCCESS : STATUS_INVALID_CID;
}

/* Process and thread objects are counted; the other objects live as long as their owners. */
static LONG_PTR NTAPI nt_ObfReferenceObject(PVOID object)
{
	if (!object)
		return 0;
	if (!gb_ps_reference(object) && gb_ob_is_object(object))
		gb_ob_reference(object);
	return 1;
}

static LONG_PTR NTAPI nt_ObfDereferenceObject(PVOID object)
{
	if (!object)
		return 0;
	if (!gb_ps_dereference(object) && gb_ob_is_object(object))
		gb_ob_dereference(object);
	return 0;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByHandle(HANDLE handle,
						   ACCESS_MASK desired_access,
						   POBJECT_TYPE obj_type,
						   KPROCESSOR_MODE access_mode,
						   PVOID *out_object,
						   PVOID handle_info)
{
	struct gb_obj_handle_info {
		ULONG HandleAttributes;
		ACCESS_MASK GrantedAccess;
	} *hi = handle_info;
	struct gb_khandle_entry *ent;
	unsigned long flags;
	u64 hv = (u64)(uintptr_t)handle;

	(void)desired_access;
	(void)access_mode;

	if (!out_object)
		return STATUS_INVALID_PARAMETER;
	*out_object = NULL;

	/* NtCurrentProcess() == (HANDLE)-1 */
	if (hv == ~0ULL) {
		PEPROCESS process = gb_ps_current_process();

		if (!process || !gb_ps_reference(process))
			return STATUS_INSUFFICIENT_RESOURCES;
		*out_object = process;
		if (hi) {
			hi->HandleAttributes = 0;
			hi->GrantedAccess = 0x001FFFFFU;
		}
		return STATUS_SUCCESS;
	}
	/* NtCurrentThread() == (HANDLE)-2 */
	if (hv == ~1ULL) {
		PETHREAD thread = gb_ps_current_thread();

		if (!thread || !gb_ps_reference(thread))
			return STATUS_INSUFFICIENT_RESOURCES;
		*out_object = thread;
		if (hi) {
			hi->HandleAttributes = 0;
			hi->GrantedAccess = 0x001FFFFFU;
		}
		return STATUS_SUCCESS;
	}
	{
		ACCESS_MASK granted = 0;
		NTSTATUS st = gb_ob_reference_by_handle(handle, obj_type, out_object, &granted);

		if (st != STATUS_INVALID_HANDLE) {
			if (NT_SUCCESS(st) && hi) {
				hi->HandleAttributes = 0;
				hi->GrantedAccess = granted;
			} else if (unlikely(gb_trace_session && !NT_SUCCESS(st))) {
				if (current->flags & PF_KTHREAD)
					pr_info("glassbone[ob]: kObRefByHandle(h=%px acc=0x%x type=%px mode=%u) -> 0x%08x\n",
						handle, (u32)desired_access, obj_type,
						(u32)access_mode, (u32)st);
				else
					pr_info_ratelimited("glassbone[ob]: ObReferenceObjectByHandle(h=%px type=%px mode=%u) -> 0x%08x\n",
							    handle, obj_type, (u32)access_mode, (u32)st);
			}
			return st;
		}
	}

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(handle);
	if (!ent) {
		spin_unlock_irqrestore(&gb_khandle_lock, flags);
		if (unlikely(gb_trace_session)) {
			if (current->flags & PF_KTHREAD)
				pr_info("glassbone[ob]: kObRefByHandle(h=%px acc=0x%x type=%px mode=%u) -> INVALID_HANDLE\n",
					handle, (u32)desired_access, obj_type, (u32)access_mode);
			else
				pr_info_ratelimited("glassbone[ob]: ObReferenceObjectByHandle(h=%px type=%px mode=%u) -> INVALID_HANDLE\n",
						    handle, obj_type, (u32)access_mode);
		}
		if (unlikely(gb_trace_nt)) {
			void *ra = __builtin_return_address(0);
			PVOID img = gb_host_find_image_base_for_ptr(ra);

			pr_info("glassbone[trace]: ObReferenceObjectByHandle(h=0x%llx type=%px) -> INVALID_HANDLE caller=%px(img=%px+0x%lx)\n",
				(unsigned long long)hv, obj_type, ra, img,
				img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
		}
		return STATUS_INVALID_HANDLE;
	}

	switch (ent->kind) {
	case GB_KHND_PROCESS:
	case GB_KHND_THREAD:
		if (ent->object && gb_ps_reference(ent->object)) {
			PVOID obj = ent->object;

			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = obj;
			if (hi) {
				hi->HandleAttributes = 0;
				hi->GrantedAccess = 0x001FFFFFU;
			}
			return STATUS_SUCCESS;
		}
		break;
	case GB_KHND_FILE:
		if (ent->filp) {
			PVOID f = (PVOID)ent->filp;

			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = f;
			if (hi) {
				hi->HandleAttributes = 0;
				hi->GrantedAccess = 0x001F01FFU;
			}
			return STATUS_SUCCESS;
		}
		break;
	case GB_KHND_DEVFILE:
		if (ent->object) {
			PVOID fo = ent->object;
			ACCESS_MASK granted = ent->granted;

			if (obj_type && obj_type != gb_io_file_object_type) {
				spin_unlock_irqrestore(&gb_khandle_lock, flags);
				return STATUS_OBJECT_TYPE_MISMATCH;
			}
			if (access_mode != KernelMode &&
			    (gb_ob_map_object_access(fo, desired_access) & ~granted)) {
				spin_unlock_irqrestore(&gb_khandle_lock, flags);
				return STATUS_ACCESS_DENIED;
			}
			gb_ob_reference(fo);
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = fo;
			if (hi) {
				hi->HandleAttributes = 0;
				hi->GrantedAccess = granted;
			}
			return STATUS_SUCCESS;
		}
		break;
	case GB_KHND_EVENT:
		if (ent->kevent) {
			PVOID ev = (PVOID)ent->kevent;

			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			*out_object = ev;
			if (hi) {
				hi->HandleAttributes = 0;
				hi->GrantedAccess = 0x001F0003U;
			}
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
	/* NULL for the System process, which has no user address space */
	struct task_struct *src_task = gb_process_task_get(src_proc);
	struct task_struct *dst_task = gb_process_task_get(dst_proc);
	u8 *bounce;
	SIZE_T done = 0;
	SIZE_T chunk_cap = PAGE_SIZE;

	(void)prev_mode;

	if (return_size)
		*return_size = 0;
	bounce = (buf_size && src_addr && dst_addr) ? kmalloc(chunk_cap, GFP_KERNEL) : NULL;
	if (!bounce) {
		if (src_task)
			put_task_struct(src_task);
		if (dst_task)
			put_task_struct(dst_task);
		if (buf_size == 0)
			return STATUS_SUCCESS;
		if (!src_addr || !dst_addr)
			return STATUS_ACCESS_VIOLATION;
		return STATUS_INSUFFICIENT_RESOURCES;
	}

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
			if (!src_task)
				break;
			nread = access_process_vm(src_task, s_va, bounce, (int)chunk, 0);
			if (nread <= 0)
				break;
		}

		if (gb_is_kernel_va(d_va)) {
			memcpy((void *)d_va, bounce, (size_t)nread);
			nwritten = nread;
		} else {
			if (!dst_task)
				break;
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

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: MmCopyVirtualMemory(src=%d:%px dst=%d:%px len=%zu) -> done=%zu\n",
			src_task ? task_tgid_vnr(src_task) : 0, src_addr,
			dst_task ? task_tgid_vnr(dst_task) : 0, dst_addr,
			(size_t)buf_size, (size_t)done);
	if (src_task)
		put_task_struct(src_task);
	if (dst_task)
		put_task_struct(dst_task);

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

static ULONG NTAPI nt_MmIsAddressValid(PVOID va)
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
		gb_uac_restore_if_active();
		return 1;
	}
	pagefault_enable();
	gb_uac_restore_if_active();
	return 0;
}

static PVOID NTAPI nt_MmGetSystemRoutineAddress(PUNICODE_STRING routine_name)
{
	char sym[128];
	void *fn;

	if (!routine_name)
		return NULL;
	if (gb_utf16_to_ascii(routine_name, sym, sizeof(sym)) <= 0)
		return NULL;
	fn = gb_lookup_ntoskrnl_symbol(sym);
	if (unlikely(gb_trace_nt || (gb_trace_session && !fn)))
		pr_info("glassbone[trace]: MmGetSystemRoutineAddress('%s') -> %px%s\n",
			sym, fn, fn ? "" : " [MISSING]");
	return fn;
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

/* Virtual UEFI GOP boot framebuffer backing SystemBootGraphicsInformation (0x7E) */
#define GB_BOOT_FB_PHYS   0xE0000000ULL
#define GB_BOOT_FB_WIDTH  1280U
#define GB_BOOT_FB_HEIGHT 720U
#define GB_BOOT_FB_SIZE   ((size_t)GB_BOOT_FB_WIDTH * GB_BOOT_FB_HEIGHT * 4U)
static DEFINE_MUTEX(gb_boot_fb_lock);
static void *gb_boot_fb;

static void *gb_boot_fb_ensure(void)
{
	void *fb = READ_ONCE(gb_boot_fb);

	if (likely(fb))
		return fb;
	mutex_lock(&gb_boot_fb_lock);
	fb = gb_boot_fb;
	if (!fb) {
		fb = vmalloc_user(PAGE_ALIGN(GB_BOOT_FB_SIZE));
		WRITE_ONCE(gb_boot_fb, fb);
	}
	mutex_unlock(&gb_boot_fb_lock);
	return fb;
}

void gb_nt_boot_fb_info(struct gb_fb_info *out)
{
	memset(out, 0, sizeof(*out));
	out->width = GB_BOOT_FB_WIDTH;
	out->height = GB_BOOT_FB_HEIGHT;
	out->stride = GB_BOOT_FB_WIDTH * 4U;
	out->format = 4U; /* SystemPixelFormatB8G8R8X8 == WL_SHM_FORMAT_XRGB8888 */
	out->size = GB_BOOT_FB_SIZE;
	out->phys_addr = GB_BOOT_FB_PHYS;
	out->active = READ_ONCE(gb_boot_fb) ? 1U : 0U;
}

void gb_nt_boot_fb_init(void)
{
	(void)gb_boot_fb_ensure();
}

void gb_nt_boot_fb_present(const void *src, u32 width, u32 height, u32 pitch)
{
	void *fb = READ_ONCE(gb_boot_fb);
	u32 copy_w, copy_h, row_bytes, y;

	if (!fb || !src || !width || !height || !pitch)
		return;
	copy_w = min_t(u32, width, GB_BOOT_FB_WIDTH);
	copy_h = min_t(u32, height, GB_BOOT_FB_HEIGHT);
	row_bytes = copy_w * 4U;
	if (row_bytes > pitch)
		return;
	if (copy_w == GB_BOOT_FB_WIDTH && pitch == GB_BOOT_FB_WIDTH * 4U) {
		memcpy(fb, src, (size_t)copy_h * row_bytes);
		return;
	}
	for (y = 0; y < copy_h; y++)
		memcpy((u8 *)fb + (size_t)y * (GB_BOOT_FB_WIDTH * 4U),
		       (const u8 *)src + (size_t)y * pitch,
		       row_bytes);
}

int gb_nt_boot_fb_mmap(struct vm_area_struct *vma)
{
	unsigned long size = vma->vm_end - vma->vm_start;
	unsigned long max_pages = PAGE_ALIGN(GB_BOOT_FB_SIZE) >> PAGE_SHIFT;
	unsigned long req_pages;
	void *fb;
	int rc;

	if (size == 0 || (size & ~PAGE_MASK))
		return -EINVAL;
	req_pages = size >> PAGE_SHIFT;
	if (vma->vm_pgoff > max_pages || req_pages > max_pages - vma->vm_pgoff)
		return -EINVAL;
	fb = gb_boot_fb_ensure();
	if (!fb)
		return -ENOMEM;
	rc = remap_vmalloc_range(vma, fb, vma->vm_pgoff);
	if (rc)
		return rc;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
#else
	vma->vm_flags |= VM_DONTEXPAND | VM_DONTDUMP;
#endif
	return 0;
}

static PVOID NTAPI nt_MmMapIoSpace(PHYSICAL_ADDRESS phys_addr,
				   SIZE_T num_bytes,
				   ULONG cache_type)
{
	u64 pa = (u64)phys_addr.QuadPart;

	(void)cache_type;
	if (num_bytes == 0)
		return NULL;
	if (pa >= GB_BOOT_FB_PHYS && pa < GB_BOOT_FB_PHYS + GB_BOOT_FB_SIZE) {
		u64 off = pa - GB_BOOT_FB_PHYS;
		void *fb = gb_boot_fb_ensure();

		if (!fb || off + num_bytes > GB_BOOT_FB_SIZE)
			return NULL;
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: MmMapIoSpace(pa=0x%llx, sz=0x%zx) -> %px\n",
				(unsigned long long)pa, (size_t)num_bytes, (u8 *)fb + off);
		return (u8 *)fb + off;
	}
	return (PVOID)ioremap((resource_size_t)phys_addr.QuadPart, num_bytes);
}

static void NTAPI nt_MmUnmapIoSpace(PVOID base_addr, SIZE_T num_bytes)
{
	(void)num_bytes;
	if (!base_addr)
		return;
	if (gb_boot_fb &&
	    (uintptr_t)base_addr >= (uintptr_t)gb_boot_fb &&
	    (uintptr_t)base_addr < (uintptr_t)gb_boot_fb + GB_BOOT_FB_SIZE)
		return;
	iounmap((void __iomem *)base_addr);
}

static PMDL NTAPI nt_IoAllocateMdl(PVOID va,
				   ULONG length,
				   BOOLEAN secondary_buf,
				   BOOLEAN charge_quota,
				   PIRP irp)
{
	PMDL mdl;
	u64 span_bytes = (u64)offset_in_page(va) + (u64)length;
	size_t npages = (size_t)((span_bytes + PAGE_SIZE - 1) / PAGE_SIZE);
	size_t alloc_sz;

	(void)charge_quota;
	if (npages == 0)
		npages = 1;
	if (npages > (256U * 1024U))
		return NULL;
	alloc_sz = sizeof(*mdl) + npages * sizeof(ULONG_PTR);
	mdl = kvzalloc(alloc_sz, in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!mdl)
		return NULL;

	mdl->Size = (int16_t)min_t(size_t, alloc_sz, 0x7FF8U);
	mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	mdl->ByteOffset = (ULONG)offset_in_page(va);
	mdl->ByteCount = length;
	mdl->Process = gb_ps_current_process();
	if (va && gb_is_kernel_va((unsigned long)va)) {
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);
		size_t i;
		unsigned long base = (unsigned long)va & PAGE_MASK;

		mdl->MappedSystemVa = va;
		mdl->MdlFlags = MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL;
		for (i = 0; i < npages; i++) {
			void *pg_va = (void *)(base + i * PAGE_SIZE);

			if (is_vmalloc_addr(pg_va))
				pfns[i] = vmalloc_to_pfn(pg_va);
			else if (virt_addr_valid(pg_va))
				pfns[i] = page_to_pfn(virt_to_page(pg_va));
		}
	}
	if (irp && !secondary_buf)
		irp->MdlAddress = mdl;
	{
		struct gb_alloc_mdl *am = kzalloc(sizeof(*am), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
		unsigned long flags;

		if (am) {
			am->mdl = mdl;
			spin_lock_irqsave(&gb_mdl_lock, flags);
			list_add_tail(&am->list, &gb_alloc_mdls);
			spin_unlock_irqrestore(&gb_mdl_lock, flags);
		}
	}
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

	if (!mdl)
		return;

	/* User-mode MDL unmap (from MmMapLockedPagesSpecifyCache(UserMode)) */
	if (base_addr && !gb_is_kernel_va((unsigned long)base_addr) && current->mm) {
		size_t map_len = PAGE_ALIGN((size_t)mdl->ByteOffset + (size_t)mdl->ByteCount);

		if (map_len > 0) {
			vm_munmap((unsigned long)base_addr & PAGE_MASK, map_len);
			gb_uac_restore_if_active();
		}
		return;
	}

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->vmapped && !ext->shmem_backed) {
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

static void gb_mdl_release_shmem(struct gb_mdl_ext *ext)
{
	unsigned long i;

	if (ext->vmapped && ext->vmap_base) {
		vunmap(ext->vmap_base);
		ext->vmap_base = NULL;
		ext->vmapped = false;
	}
	if (ext->shmem_backed && ext->pages) {
		for (i = 0; i < ext->nr_pages; i++)
			if (ext->pages[i])
				put_page(ext->pages[i]);
		kvfree(ext->pages);
		ext->pages = NULL;
		ext->nr_pages = 0;
		ext->shmem_backed = false;
	}
	if (ext->shmem_file) {
		fput(ext->shmem_file);
		ext->shmem_file = NULL;
		ext->shmem_size = 0;
	}
}

static void NTAPI nt_IoFreeMdl(PMDL mdl)
{
	struct gb_mdl_ext *ext, *tmp, *found_ext = NULL;
	struct gb_alloc_mdl *am, *am_tmp;
	bool owned = false;
	unsigned long flags;

	if (!mdl)
		return;

	nt_MmUnlockPages(mdl);

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_for_each_entry_safe(ext, tmp, &gb_mdl_exts, list) {
		if (ext->mdl == mdl) {
			list_del(&ext->list);
			found_ext = ext;
			break;
		}
	}
	list_for_each_entry_safe(am, am_tmp, &gb_alloc_mdls, list) {
		if (am->mdl == mdl) {
			list_del(&am->list);
			kfree(am);
			owned = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	if (found_ext) {
		gb_mdl_release_shmem(found_ext);
		kfree(found_ext);
	}
	if (owned)
		kvfree(mdl);
}

static void gb_mdl_probe_and_lock_for_process(PMDL mdl,
					      PEPROCESS target_proc,
					      KPROCESSOR_MODE access_mode,
					      ULONG operation)
{
	unsigned long start_va;
	unsigned long nr_pages, i;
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
		nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
		if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
			ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

			for (i = 0; i < nr_pages; i++) {
				void *pg_va = (void *)(start_va + i * PAGE_SIZE);

				if (is_vmalloc_addr(pg_va))
					pfns[i] = vmalloc_to_pfn(pg_va);
				else if (virt_addr_valid(pg_va))
					pfns[i] = page_to_pfn(virt_to_page(pg_va));
			}
		}
		mdl->MdlFlags |= MDL_PAGES_LOCKED;
		return;
	}

	nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	if (nr_pages == 0 || nr_pages > 65536)
		return;

	pages = kvcalloc(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return;

	gup_flags = (operation == 0) ? 0 : FOLL_WRITE;
	{
		struct task_struct *remote = NULL;
		struct mm_struct *target_mm = NULL;

		if (target_proc && target_proc != gb_ps_current_process())
			remote = gb_ps_get_task(target_proc);
		if (!remote)
			remote = gb_get_attached_task();
		if (remote) {
			target_mm = get_task_mm(remote);
			put_task_struct(remote);
		}
		if (target_mm && target_mm != current->mm) {
			mmap_read_lock(target_mm);
			pinned = (int)pin_user_pages_remote(target_mm, start_va, nr_pages,
							     gup_flags, pages, NULL);
			mmap_read_unlock(target_mm);
		} else {
			pinned = pin_user_pages_fast(start_va, (int)nr_pages, gup_flags, pages);
		}
		if (target_mm)
			mmput(target_mm);
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: MmProbeAndLockPages(va=%#lx nr=%lu op=%u) -> pinned=%d\n",
			start_va, nr_pages, operation, pinned);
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

	/* Populate PFN array after MDL header so drivers & partial MDLs see real PFNs */
	if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

		for (i = 0; i < nr_pages; i++)
			pfns[i] = page_to_pfn(pages[i]);
	}
	if (target_proc)
		mdl->Process = target_proc;

	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_add(&ext->list, &gb_mdl_exts);
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	mdl->MdlFlags |= MDL_PAGES_LOCKED;
}

static void NTAPI nt_MmProbeAndLockPages(PMDL mdl,
					 KPROCESSOR_MODE access_mode,
					 ULONG operation)
{
	gb_mdl_probe_and_lock_for_process(mdl, NULL, access_mode, operation);
}

struct gb_mdl_umap_ctx {
	struct page **pages;
	unsigned long nr_pages;
};

static int gb_mdl_umap_mmap(struct file *filp, struct vm_area_struct *vma)
{
	struct gb_mdl_umap_ctx *ctx = filp->private_data;
	unsigned long npages, i;
	unsigned long addr;

	if (!ctx || !ctx->pages || !ctx->nr_pages)
		return -EINVAL;
	npages = vma_pages(vma);
	if (vma->vm_pgoff + npages > ctx->nr_pages)
		return -EINVAL;
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	addr = vma->vm_start;
	for (i = 0; i < npages; i++) {
		int rc = remap_pfn_range(vma, addr, page_to_pfn(ctx->pages[vma->vm_pgoff + i]),
					 PAGE_SIZE, vma->vm_page_prot);

		if (rc)
			return rc;
		addr += PAGE_SIZE;
	}
	return 0;
}

static int gb_mdl_umap_release(struct inode *inode, struct file *filp)
{
	struct gb_mdl_umap_ctx *ctx = filp->private_data;
	unsigned long i;

	(void)inode;
	if (ctx) {
		if (ctx->pages) {
			for (i = 0; i < ctx->nr_pages; i++)
				if (ctx->pages[i])
					put_page(ctx->pages[i]);
			kvfree(ctx->pages);
		}
		kfree(ctx);
	}
	return 0;
}

static const struct file_operations gb_mdl_umap_fops = {
	.owner   = THIS_MODULE,
	.mmap    = gb_mdl_umap_mmap,
	.release = gb_mdl_umap_release,
};

/* Maps an arbitrary array of physical pages zero-copy into current->mm. */
static PVOID gb_mdl_map_pages_to_user(struct page *const *src_pages,
				      unsigned long nr_pages,
				      unsigned long byte_offset,
				      unsigned long hint)
{
	struct gb_mdl_umap_ctx *ctx;
	struct file *filp;
	unsigned long i, uva;

	if (!src_pages || nr_pages == 0 || !current->mm)
		return NULL;
	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return NULL;
	ctx->pages = kvcalloc(nr_pages, sizeof(*ctx->pages), GFP_KERNEL);
	if (!ctx->pages) {
		kfree(ctx);
		return NULL;
	}
	ctx->nr_pages = nr_pages;
	for (i = 0; i < nr_pages; i++) {
		get_page(src_pages[i]);
		ctx->pages[i] = src_pages[i];
	}
	filp = anon_inode_getfile("gb_mdl_map", &gb_mdl_umap_fops, ctx, O_RDWR);
	if (IS_ERR(filp)) {
		for (i = 0; i < nr_pages; i++)
			put_page(ctx->pages[i]);
		kvfree(ctx->pages);
		kfree(ctx);
		return NULL;
	}
	uva = vm_mmap(filp, hint, nr_pages * PAGE_SIZE,
		      PROT_READ | PROT_WRITE, MAP_SHARED | gb_wow64_map_flag(), 0);
	fput(filp);
	gb_uac_restore_if_active();
	if (IS_ERR_VALUE(uva))
		return NULL;
	return (PVOID)(uva + byte_offset);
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
	struct file *shmem_f = NULL;
	size_t shmem_sz = 0;
	void *mapped;
	unsigned long flags;

	(void)cache_type;
	(void)bugcheck_on_fail;
	(void)priority;

	if (!mdl)
		return NULL;

	/* UserMode mapping (e.g. dxgmms2 Lock / WARP / cross-process shared surfaces) */
	if (access_mode == UserMode && current->mm) {
		unsigned long hint = (unsigned long)requested_addr & PAGE_MASK;
		unsigned long uva;
		unsigned long mdl_nr = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;

		spin_lock_irqsave(&gb_mdl_lock, flags);
		ext = gb_mdl_ext_find_locked(mdl);
		if (ext && ext->shmem_file && ext->shmem_size > 0) {
			shmem_f = get_file(ext->shmem_file);
			shmem_sz = ext->shmem_size;
		} else if (ext && ext->pages && ext->nr_pages > 0) {
			pages = ext->pages;
			nr_pages = ext->nr_pages;
		}
		spin_unlock_irqrestore(&gb_mdl_lock, flags);

		if (shmem_f) {
			uva = vm_mmap(shmem_f, hint, shmem_sz,
				      PROT_READ | PROT_WRITE, MAP_SHARED | gb_wow64_map_flag(), 0);
			fput(shmem_f);
			gb_uac_restore_if_active();
			if (!IS_ERR_VALUE(uva))
				return (PVOID)(uva + mdl->ByteOffset);
			pr_warn_ratelimited("glassbone: MmMapLockedPagesSpecifyCache(UserMode) shmem vm_mmap failed rc=%ld sz=%zu\n",
					    (long)uva, shmem_sz);
			return NULL;
		}

		/* Cross-process or same-process user-pinned MDL: zero-copy physical page remap */
		if (pages && nr_pages > 0) {
			PVOID ret = gb_mdl_map_pages_to_user(pages, nr_pages, mdl->ByteOffset, hint);

			if (ret)
				return ret;
		}

		/* Recover physical pages from MDL PFN array (partial MDLs, sub-MDLs, nonpaged pool) */
		if (mdl_nr > 0 && mdl_nr <= 65536) {
			struct page **pfn_pages = kvcalloc(mdl_nr, sizeof(*pfn_pages), GFP_KERNEL);

			if (pfn_pages) {
				bool ok = true;
				unsigned long i;
				ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);
				bool has_pfn_slots = (mdl->Size >= (int16_t)(sizeof(MDL) + mdl_nr * sizeof(ULONG_PTR)));

				for (i = 0; i < mdl_nr; i++) {
					struct page *pg = NULL;

					if (has_pfn_slots && pfns[i] && pfn_valid(pfns[i])) {
						pg = pfn_to_page(pfns[i]);
					} else if (mdl->StartVa && gb_is_kernel_va((unsigned long)mdl->StartVa)) {
						void *kva = (u8 *)mdl->StartVa + i * PAGE_SIZE;

						if (is_vmalloc_addr(kva))
							pg = vmalloc_to_page(kva);
						else if (virt_addr_valid(kva))
							pg = virt_to_page(kva);
					}
					if (!pg) {
						ok = false;
						break;
					}
					pfn_pages[i] = pg;
				}
				if (ok) {
					PVOID ret = gb_mdl_map_pages_to_user(pfn_pages, mdl_nr,
									     mdl->ByteOffset, hint);
					kvfree(pfn_pages);
					if (ret)
						return ret;
				} else {
					kvfree(pfn_pages);
				}
			}
		}

		/* Same-process user VA fallback */
		if (mdl->StartVa && !gb_is_kernel_va((unsigned long)mdl->StartVa) &&
		    (!mdl->Process || mdl->Process == gb_ps_current_process()))
			return (u8 *)mdl->StartVa + mdl->ByteOffset;

		pr_warn_ratelimited("glassbone: MmMapLockedPagesSpecifyCache(UserMode) -> NULL mdl=%px va=%px len=%u flags=0x%x size=%d\n",
				    mdl, mdl->StartVa, mdl->ByteCount, mdl->MdlFlags, (int)mdl->Size);
		return NULL;
	}

	if (mdl->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA)
		return mdl->MappedSystemVa;

	if (gb_is_kernel_va((unsigned long)mdl->StartVa)) {
		mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
		mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
		return mdl->MappedSystemVa;
	}

	spin_lock_irqsave(&gb_mdl_lock, flags);
	ext = gb_mdl_ext_find_locked(mdl);
	if (ext && ext->pages && ext->nr_pages > 0) {
		pages = ext->pages;
		nr_pages = ext->nr_pages;
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);

	if (!pages || nr_pages == 0) {
		unsigned long mdl_nr = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;

		if (mdl_nr > 0 && mdl_nr <= 65536 &&
		    mdl->Size >= (int16_t)(sizeof(MDL) + mdl_nr * sizeof(ULONG_PTR))) {
			struct page **pfn_pages = kvcalloc(mdl_nr, sizeof(*pfn_pages), GFP_KERNEL);

			if (pfn_pages) {
				const ULONG_PTR *pfns = (const ULONG_PTR *)(mdl + 1);
				unsigned long i;
				bool ok = true;

				for (i = 0; i < mdl_nr; i++) {
					if (!pfns[i] || !pfn_valid(pfns[i])) {
						ok = false;
						break;
					}
					pfn_pages[i] = pfn_to_page(pfns[i]);
				}
				if (ok) {
					mapped = vmap(pfn_pages, (unsigned int)mdl_nr, VM_MAP, PAGE_KERNEL);
					kvfree(pfn_pages);
					if (mapped) {
						struct gb_mdl_ext *new_ext = kzalloc(sizeof(*new_ext), GFP_KERNEL);

						if (new_ext) {
							new_ext->mdl = mdl;
							new_ext->vmap_base = mapped;
							new_ext->vmapped = true;
							spin_lock_irqsave(&gb_mdl_lock, flags);
							list_add(&new_ext->list, &gb_mdl_exts);
							spin_unlock_irqrestore(&gb_mdl_lock, flags);
						}
						mdl->MappedSystemVa = (u8 *)mapped + mdl->ByteOffset;
						mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
						return mdl->MappedSystemVa;
					}
				} else {
					kvfree(pfn_pages);
				}
			}
		}
		return NULL;
	}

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

PVOID gb_nt_mdl_map_kernel(PMDL mdl)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, KernelMode, 1, NULL, 0, 16);
}

/* NULL when the program itself may not use the memory that way */
PMDL gb_nt_lock_program_buffer(u64 buffer, u32 bytes, bool driver_writes)
{
	const ULONG io_read_access = 0, io_modify_access = 2;
	PMDL mdl;

	if (!access_ok(u64_to_user_ptr(buffer), bytes))
		return NULL;
	mdl = nt_IoAllocateMdl((PVOID)(uintptr_t)buffer, bytes, 0, 0, NULL);
	if (!mdl)
		return NULL;
	nt_MmProbeAndLockPages(mdl, UserMode, driver_writes ? io_modify_access : io_read_access);
	if (mdl->MdlFlags & MDL_PAGES_LOCKED)
		return mdl;
	nt_IoFreeMdl(mdl);
	return NULL;
}

void gb_nt_free_mdl(PMDL mdl)
{
	nt_IoFreeMdl(mdl);
}

/* ---------------- System Threads (PsCreateSystemThread / PsTerminateSystemThread) ---------------- */

/* Marks a system thread as finished: its ETHREAD becomes signaled. */
static void gb_sys_thread_finish(struct gb_sys_thread *st, NTSTATUS exit_status)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_sthread_lock, flags);
	st->exit_status = exit_status;
	st->exited = true;
	list_del_init(&st->list);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	gb_ps_thread_terminated(st->ethread, exit_status);
	complete_all(&st->done);
}

static int gb_sys_thread_trampoline(void *data)
{
	struct gb_sys_thread *st = (struct gb_sys_thread *)data;

	gb_win64_call1(st->start_routine, (u64)(uintptr_t)st->start_context);

	gb_sys_thread_finish(st, STATUS_SUCCESS);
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
	PEPROCESS owner_proc = NULL;
	unsigned long flags;

	(void)desired_access;
	(void)obj_attr;

	if (!start_routine)
		return STATUS_INVALID_PARAMETER;

	/*
	 * When ProcessHandle is non-NULL (e.g. NtCurrentProcess() from a
	 * session driver such as cdd.dll creating its present worker in
	 * Session 1's csrss.exe), the new system thread belongs to that
	 * process and inherits its session context.
	 */
	if (proc_handle) {
		u64 hv = (u64)(uintptr_t)proc_handle;

		if (hv == ~0ULL) {
			owner_proc = gb_ps_current_process();
			if (owner_proc && !gb_ps_reference(owner_proc))
				owner_proc = NULL;
		} else {
			struct gb_khandle_entry *ent;

			spin_lock_irqsave(&gb_khandle_lock, flags);
			ent = gb_khandle_find_locked(proc_handle);
			if (ent && ent->kind == GB_KHND_PROCESS && ent->object &&
			    gb_ps_reference(ent->object))
				owner_proc = ent->object;
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
			if (!owner_proc) {
				PVOID obj = NULL;

				if (NT_SUCCESS(gb_ob_reference_by_handle(
						proc_handle, gb_ps_process_type,
						&obj, NULL)))
					owner_proc = (PEPROCESS)obj;
			}
		}
		if (!owner_proc)
			return STATUS_INVALID_HANDLE;
	}

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st) {
		if (owner_proc)
			gb_ps_dereference(owner_proc);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	refcount_set(&st->refcnt, 1); /* the kthread trampoline's */
	INIT_LIST_HEAD(&st->list);
	init_completion(&st->done);
	st->owner = gb_current_driver();
	st->start_routine = start_routine;
	st->start_context = start_context;

	kt = kthread_create(gb_sys_thread_trampoline, st, "gb_nt_sys");
	if (IS_ERR(kt)) {
		if (owner_proc)
			gb_ps_dereference(owner_proc);
		kfree(st);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	get_task_struct(kt);
	st->kthread = kt;
	st->ethread = gb_ps_reference_thread_of_task_in_process(kt, owner_proc);
	if (owner_proc)
		gb_ps_dereference(owner_proc);
	if (!st->ethread) {
		/* Never woken: the trampoline does not run */
		kthread_stop(kt);
		gb_sthread_put(st);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*(PVOID *)gb_ps_field(st->ethread, gb_ps_layout.ethread_start_address) = start_routine;
	*(PVOID *)gb_ps_field(st->ethread, gb_ps_layout.ethread_win32_start_address) =
		start_routine;
	spin_lock_irqsave(&gb_sthread_lock, flags);
	list_add_tail(&st->list, &gb_sthreads);
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PsCreateSystemThread routine=%px ctx=%px tid=%d proc_h=%px sess=%u\n",
			start_routine, start_context, task_pid_vnr(kt), proc_handle,
			gb_ps_process_session_id(gb_ps_thread_process(st->ethread)));

	if (client_id) {
		client_id->UniqueProcess = gb_ps_thread_process_id(st->ethread);
		client_id->UniqueThread = gb_ps_thread_id(st->ethread);
	}

	if (thread_handle) {
		HANDLE h = NULL;

		if (gb_ps_reference(st->ethread)) {
			h = gb_khandle_alloc(GB_KHND_THREAD, st->ethread, NULL, NULL, 0);
			if (!h)
				gb_ps_dereference(st->ethread);
		}
		*thread_handle = h;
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
			break;
		}
	}
	spin_unlock_irqrestore(&gb_sthread_lock, flags);

	if (st) {
		gb_sys_thread_finish(st, exit_status);
		gb_sthread_put(st);
	}

	gb_wfpu_unwind_current();
	kthread_complete_and_exit(NULL, (long)exit_status);
}

void gb_maybe_terminate_stopping_kthread(NTSTATUS status)
{
	if (status != STATUS_ALERTED && !gb_ke_is_unloading() &&
	    !gb_w32_current_aborted())
		return;
	if ((current->flags & PF_KTHREAD) &&
	    (kthread_should_stop() || gb_ke_is_unloading() ||
	     gb_w32_current_aborted())) {
		gb_held_locks_release_task(current);
		if (gb_nt_thread_driver() || strncmp(current->comm, "gb_nt_sys", 9) == 0)
			nt_PsTerminateSystemThread(STATUS_SUCCESS);
		gb_win64_try_bugcheck_unwind((u64)(u32)STATUS_PROCESS_IS_TERMINATING);
	}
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
	return group_num == 0 || group_num == 0xffff ?
		min_t(ULONG, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS) : 0;
}

static ULONG NTAPI nt_KeQueryActiveProcessorCount(PKAFFINITY active_procs)
{
	unsigned int ncpus = min_t(u32, num_online_cpus(), GB_SYSINFO_MAX_GROUP_CPUS);

	if (active_procs)
		*active_procs = (ncpus >= 64) ? ~0ULL : (BIT_ULL(ncpus) - 1ULL);
	return (ULONG)ncpus;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER proc_num)
{
	unsigned int cpu = gb_nt_current_processor();

	if (proc_num) {
		proc_num->Group = 0;
		proc_num->Number = (UCHAR)cpu;
		proc_num->Reserved = 0;
	}
	return (ULONG)cpu;
}

static ULONG NTAPI nt_KeGetCurrentProcessorNumber(void)
{
	return gb_nt_current_processor();
}

static KIRQL NTAPI nt_KeGetCurrentIrql(void)
{
	return (KIRQL)gb_ps_get_current_irql();
}

static KIRQL NTAPI nt_KfRaiseIrql(KIRQL new_irql)
{
	return (KIRQL)gb_ps_raise_current_irql((u8)new_irql);
}

static void NTAPI nt_KeLowerIrql(KIRQL new_irql)
{
	gb_ps_lower_current_irql((u8)new_irql);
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
	u32 spins = 0;

	if (!lock)
		return old;
	while (__sync_lock_test_and_set(lock, 1)) {
		if (gb_nt_lock_should_abort()) {
			nt_KeLowerIrql(old);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return old;
		}
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
	return old;
}

static void NTAPI nt_KeReleaseSpinLock(KSPIN_LOCK *lock, KIRQL old_irql)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_KSPIN);
		__sync_lock_release(lock);
	}
	nt_KeLowerIrql(old_irql);
}

static void NTAPI nt_KeAcquireSpinLockAtDpcLevel(KSPIN_LOCK *lock)
{
	u32 spins = 0;

	if (!lock)
		return;
	while (__sync_lock_test_and_set(lock, 1)) {
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
}

static void NTAPI nt_KeReleaseSpinLockFromDpcLevel(KSPIN_LOCK *lock)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_KSPIN);
		__sync_lock_release(lock);
	}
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
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) - 1));
	}
}

static void NTAPI nt_KeLeaveCriticalRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) + 1));
	}
}

static void NTAPI nt_KeEnterGuardedRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) - 1));
	}
}

static void NTAPI nt_KeLeaveGuardedRegion(void)
{
	PETHREAD t = gb_ps_current_thread();

	if (t) {
		s16 *p = (s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable);

		WRITE_ONCE(*p, (s16)(READ_ONCE(*p) + 1));
	}
}

static void NTAPI nt_KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state)
{
	gb_ke_initialize_event(event, type, state != 0);
}

static LONG NTAPI nt_KeSetEvent(PKEVENT event, LONG increment, BOOLEAN wait)
{
	(void)increment;
	(void)wait;
	return gb_ke_set_event(event);
}

static void NTAPI nt_KeClearEvent(PKEVENT event)
{
	(void)gb_ke_reset_event(event);
}

static LONG NTAPI nt_KeResetEvent(PKEVENT event)
{
	return gb_ke_reset_event(event);
}

static void NTAPI nt_KeInitializeMutex(PKMUTEX mutex, ULONG level)
{
	(void)level;
	gb_ke_initialize_mutant(mutex, false);
}

static void NTAPI nt_KeInitializeMutant(PKMUTANT mutant, BOOLEAN initial_owner)
{
	gb_ke_initialize_mutant(mutant, initial_owner != 0);
}

static LONG NTAPI nt_KeReleaseMutant(PKMUTANT mutant, KPRIORITY increment,
				     BOOLEAN abandoned, BOOLEAN wait)
{
	LONG prev = 0;

	(void)increment;
	(void)wait;
	(void)gb_ke_release_mutant(mutant, abandoned != 0, &prev);
	return prev;
}

static LONG NTAPI nt_KeReleaseMutex(PKMUTEX mutex, BOOLEAN wait)
{
	return nt_KeReleaseMutant(mutex, 1, 0, wait);
}

static PETHREAD NTAPI nt_KeQueryOwnerMutant(PKMUTANT mutant)
{
	return gb_ke_mutant_owner(mutant);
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
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 150);
	}
	fm->Owner = gb_ps_current_thread();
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

static u64 gb_eres_current_owner(void)
{
	PVOID thr = gb_ps_current_thread();

	return thr ? (u64)(uintptr_t)thr : (u64)(uintptr_t)current;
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

	ent = kzalloc(sizeof(*ent), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!ent)
		return NULL;
	ent->owner = gb_current_driver();
	ent->res = res;
	spin_lock_init(&ent->lock);
	init_waitqueue_head(&ent->wq);
	INIT_LIST_HEAD(&ent->shared);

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

static struct gb_eres_shared_slot *gb_eres_find_shared_locked(struct gb_eresource_entry *ent,
							      u64 owner)
{
	struct gb_eres_shared_slot *slot;

	list_for_each_entry(slot, &ent->shared, node)
		if (slot->owner == owner)
			return slot;
	return NULL;
}

static bool gb_eres_add_shared_locked(struct gb_eresource_entry *ent, u64 owner, u32 delta)
{
	struct gb_eres_shared_slot *slot = gb_eres_find_shared_locked(ent, owner);

	if (!slot) {
		slot = !ent->first_reader.count ? &ent->first_reader :
			kzalloc(sizeof(*slot), GFP_ATOMIC);
		if (!slot)
			return false;
		slot->owner = owner;
		list_add(&slot->node, &ent->shared);
	}
	slot->count += delta;
	ent->total_shared += delta;
	return true;
}

static void gb_eres_drop_reader(struct gb_eresource_entry *ent,
			       struct gb_eres_shared_slot *slot)
{
	list_del(&slot->node);
	ent->total_shared -= slot->count;
	slot->count = 0;
	if (slot != &ent->first_reader)
		kfree(slot);
}

static void gb_eres_clear_readers(struct gb_eresource_entry *ent)
{
	struct gb_eres_shared_slot *slot, *tmp;

	list_for_each_entry_safe(slot, tmp, &ent->shared, node)
		gb_eres_drop_reader(ent, slot);
}

static bool gb_eres_abort_wait(void)
{
	return (current->flags & PF_KTHREAD) &&
	       (gb_w32_current_frame_aborted() || kthread_should_stop() || gb_ke_is_unloading());
}

void gb_eres_wake_waiters(void)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry(ent, &gb_eresources, list)
		wake_up_all(&ent->wq);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
}

static bool gb_eres_can_excl(struct gb_eresource_entry *ent)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&ent->lock, flags);
	ok = (ent->excl_depth == 0 && ent->total_shared == 0);
	spin_unlock_irqrestore(&ent->lock, flags);
	return ok;
}

static bool gb_eres_can_shared(struct gb_eresource_entry *ent, bool wait_for_excl)
{
	unsigned long flags;
	bool ok;

	spin_lock_irqsave(&ent->lock, flags);
	ok = (ent->excl_depth == 0 && (!wait_for_excl || ent->waiters_excl == 0));
	spin_unlock_irqrestore(&ent->lock, flags);
	return ok;
}

static NTSTATUS NTAPI nt_ExInitializeResourceLite(PERESOURCE res)
{
	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, sizeof(*res));
	return gb_eres_get_or_init(res) ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS NTAPI nt_ExReinitializeResourceLite(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;

	if (!res)
		return STATUS_INVALID_PARAMETER;
	memset(res, 0, sizeof(*res));
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	spin_lock_irqsave(&ent->lock, flags);
	ent->excl_owner = 0;
	ent->excl_task = NULL;
	ent->excl_depth = 0;
	gb_eres_clear_readers(ent);
	spin_unlock_irqrestore(&ent->lock, flags);
	wake_up_all(&ent->wq);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_ExAcquireResourceExclusiveLite(PERESOURCE res, BOOLEAN wait)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	u64 me;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	me = gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_depth++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	while (ent->excl_depth > 0 || ent->total_shared > 0) {
		long rc;

		if (!wait) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return 0;
		}
		ent->waiters_excl++;
		spin_unlock_irqrestore(&ent->lock, flags);

		rc = wait_event_killable_timeout(ent->wq,
						 gb_eres_abort_wait() || gb_eres_can_excl(ent),
						 msecs_to_jiffies(5000));

		spin_lock_irqsave(&ent->lock, flags);
		if (ent->waiters_excl > 0)
			ent->waiters_excl--;
		if (rc < 0 || gb_eres_abort_wait()) {
			bool wake = !ent->waiters_excl && ent->waiters_shared;

			spin_unlock_irqrestore(&ent->lock, flags);
			if (wake)
				wake_up_all(&ent->wq);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return 0;
		}
		if (rc == 0 && (ent->excl_depth > 0 || ent->total_shared > 0)) {
			pr_warn_ratelimited(
				"glassbone: ERESOURCE %p excl wait >5s pid=%d (excl=%#llx/pid=%d depth=%u shared=%u)\n",
				res, current->pid, ent->excl_owner,
				ent->excl_task ? ent->excl_task->pid : 0,
				ent->excl_depth, ent->total_shared);
		}
	}
	ent->excl_owner = me;
	ent->excl_task = current;
	ent->excl_depth = 1;
	res->ActiveCount = 1;
	spin_unlock_irqrestore(&ent->lock, flags);
	return 1;
}

static BOOLEAN gb_eres_acquire_shared(PERESOURCE res, BOOLEAN wait, bool wait_for_excl)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 me;

	if (!res)
		return 0;
	ent = gb_eres_get_or_init(res);
	if (!ent)
		return 0;
	me = gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_depth++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	slot = gb_eres_find_shared_locked(ent, me);
	if (slot) {
		slot->count++;
		ent->total_shared++;
		res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, flags);
		return 1;
	}
	while (ent->excl_depth > 0 || (wait_for_excl && ent->waiters_excl > 0)) {
		long rc;

		if (!wait) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return 0;
		}
		ent->waiters_shared++;
		spin_unlock_irqrestore(&ent->lock, flags);

		rc = wait_event_killable_timeout(ent->wq,
						 gb_eres_abort_wait() ||
						 gb_eres_can_shared(ent, wait_for_excl),
						 msecs_to_jiffies(5000));

		spin_lock_irqsave(&ent->lock, flags);
		if (ent->waiters_shared > 0)
			ent->waiters_shared--;
		if (rc < 0 || gb_eres_abort_wait()) {
			spin_unlock_irqrestore(&ent->lock, flags);
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return 0;
		}
		if (rc == 0 && ent->excl_depth > 0) {
			pr_warn_ratelimited(
				"glassbone: ERESOURCE %p shared wait >5s pid=%d (excl=%#llx/pid=%d depth=%u)\n",
				res, current->pid, ent->excl_owner,
				ent->excl_task ? ent->excl_task->pid : 0,
				ent->excl_depth);
		}
	}
	if (!gb_eres_add_shared_locked(ent, me, 1)) {
		spin_unlock_irqrestore(&ent->lock, flags);
		return 0;
	}
	res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
	spin_unlock_irqrestore(&ent->lock, flags);
	return 1;
}

static ULONG NTAPI nt_ExAcquireResourceSharedLite(PERESOURCE res, BOOLEAN wait)
{
	return gb_eres_acquire_shared(res, wait, false);
}

static ULONG NTAPI nt_ExAcquireSharedWaitForExclusive(PERESOURCE res, BOOLEAN wait)
{
	return gb_eres_acquire_shared(res, wait, true);
}

static void NTAPI nt_ExReleaseResourceForThreadLite(PERESOURCE res, ULONG_PTR thread_id)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 owner;
	bool wake = false;

	if (!res)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	owner = thread_id ? (u64)thread_id : gb_eres_current_owner();

	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == owner) {
		ent->excl_depth--;
		if (ent->excl_depth == 0) {
			ent->excl_owner = 0;
			ent->excl_task = NULL;
			wake = true;
		}
	} else if ((slot = gb_eres_find_shared_locked(ent, owner)) != NULL) {
		if (slot->count == 1)
			gb_eres_drop_reader(ent, slot);
		else {
			slot->count--;
			ent->total_shared--;
		}
		if (ent->total_shared == 0)
			wake = true;
	} else {
		pr_debug("glassbone: ERESOURCE %p release while unlocked (owner=%#llx pid=%d)\n",
			 res, owner, current->pid);
	}
	res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
	spin_unlock_irqrestore(&ent->lock, flags);
	if (wake)
		wake_up_all(&ent->wq);
}

static void NTAPI nt_ExReleaseResourceLite(PERESOURCE res)
{
	nt_ExReleaseResourceForThreadLite(res, 0);
}

static void NTAPI nt_ExSetResourceOwnerPointerEx(PERESOURCE res, PVOID owner_ptr, ULONG flags_in)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	u64 me, dst;

	(void)flags_in;
	if (!res || !owner_ptr)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	me = gb_eres_current_owner();
	dst = (u64)(uintptr_t)owner_ptr;
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		ent->excl_owner = dst;
		ent->excl_task = NULL;
	} else if ((slot = gb_eres_find_shared_locked(ent, me)) != NULL) {
		struct gb_eres_shared_slot *other = gb_eres_find_shared_locked(ent, dst);

		if (other && other != slot) {
			other->count += slot->count;
			slot->count = 0;
			gb_eres_drop_reader(ent, slot);
		} else {
			slot->owner = dst;
		}
	}
	spin_unlock_irqrestore(&ent->lock, flags);
}

static void NTAPI nt_ExSetResourceOwnerPointer(PERESOURCE res, PVOID owner_ptr)
{
	nt_ExSetResourceOwnerPointerEx(res, owner_ptr, 0);
}

static ULONG NTAPI nt_ExGetExclusiveWaiterCount(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	ULONG cnt = 0;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	if (ent)
		cnt = READ_ONCE(ent->waiters_excl);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return cnt;
}

static ULONG NTAPI nt_ExGetSharedWaiterCount(PERESOURCE res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	ULONG cnt = 0;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked(res);
	if (ent)
		cnt = READ_ONCE(ent->waiters_shared);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	return cnt;
}

static void gb_eres_release_for_task(struct task_struct *task)
{
	struct gb_eresource_entry *ent;
	unsigned long flags, eflags;
	u64 me;

	if (!task)
		return;
	me = gb_eres_current_owner();
	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry(ent, &gb_eresources, list) {
		bool changed = false;

		spin_lock_irqsave(&ent->lock, eflags);
		if (ent->excl_depth > 0 &&
		    (ent->excl_task == task || ent->excl_owner == me)) {
			ent->excl_depth = 0;
			ent->excl_owner = 0;
			ent->excl_task = NULL;
			changed = true;
		}
		{
			struct gb_eres_shared_slot *slot = gb_eres_find_shared_locked(ent, me);

			if (slot) {
				gb_eres_drop_reader(ent, slot);
				changed = true;
			}
		}
		if (changed && ent->res)
			ent->res->ActiveCount = (SHORT)(ent->excl_depth + ent->total_shared);
		spin_unlock_irqrestore(&ent->lock, eflags);
		if (changed)
			wake_up_all(&ent->wq);
	}
	spin_unlock_irqrestore(&gb_eres_lock, flags);
}

void gb_eres_abandon_current(void)
{
	gb_eres_release_for_task(current);
	gb_held_locks_release_task(current);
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
			gb_eres_clear_readers(ent);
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
	struct gb_driver_scope scope;
	unsigned long flags;
	bool cancelled;

	spin_lock_irqsave(&gb_dpc_lock, flags);
	cancelled = item->cancelled;
	if (!cancelled) {
		if (item->dpc && item->dpc->DpcData == item)
			item->dpc->DpcData = NULL;
		list_del_init(&item->node);
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	if (cancelled || gb_ke_is_unloading())
		gb_driver_activity_put(item->activity);
	else if (gb_driver_activity_enter(&scope, item->activity)) {
		scope.dpc = true;
		gb_win64_call4(item->routine,
			       (u64)(uintptr_t)item->dpc,
			       (u64)(uintptr_t)item->ctx,
			       (u64)(uintptr_t)item->arg1,
			       (u64)(uintptr_t)item->arg2);
		gb_driver_scope_leave(&scope);
	}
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

static ULONG NTAPI nt_KeInsertQueueDpc(PKDPC dpc, PVOID sys_arg1, PVOID sys_arg2)
{
	struct gb_dpc_work_item *item;
	unsigned long flags;

	if (!dpc || !dpc->DeferredRoutine || !gb_dpc_wq)
		return 0;

	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		return 0;
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	item = kmalloc(sizeof(*item), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!item)
		return 0;

	INIT_WORK(&item->work, gb_dpc_work_fn);
	INIT_LIST_HEAD(&item->node);
	item->dpc = dpc;
	item->routine = dpc->DeferredRoutine;
	item->ctx = dpc->DeferredContext;
	item->arg1 = sys_arg1;
	item->arg2 = sys_arg2;
	item->cancelled = false;
	item->activity = gb_driver_activity_get(__builtin_return_address(0), item->routine);
	if (!item->activity) {
		kfree(item);
		return 0;
	}

	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		gb_driver_activity_put(item->activity);
		kfree(item);
		return 0;
	}
	dpc->SystemArgument1 = sys_arg1;
	dpc->SystemArgument2 = sys_arg2;
	dpc->DpcData = item;
	list_add_tail(&item->node, &gb_dpc_pending);
	spin_unlock_irqrestore(&gb_dpc_lock, flags);

	if (!queue_work(gb_dpc_wq, &item->work)) {
		spin_lock_irqsave(&gb_dpc_lock, flags);
		if (dpc->DpcData == item)
			dpc->DpcData = NULL;
		list_del_init(&item->node);
		spin_unlock_irqrestore(&gb_dpc_lock, flags);
		gb_driver_activity_put(item->activity);
		kfree(item);
		return 0;
	}
	return 1;
}

static void gb_timer_dpc_work_fn(struct work_struct *w)
{
	struct gb_timer_entry *te = container_of(w, struct gb_timer_entry, dpc_work);
	PKDPC dpc = te->dpc;
	struct gb_driver_scope scope;

	if (dpc && dpc->DeferredRoutine && !gb_ke_is_unloading() &&
	    (te->owner ? gb_driver_owner_enter(&scope, te->owner) :
			 gb_driver_callback_enter(&scope, dpc->DeferredRoutine))) {
		scope.dpc = true;
		gb_win64_call4(dpc->DeferredRoutine,
			       (u64)(uintptr_t)dpc,
			       (u64)(uintptr_t)dpc->DeferredContext,
			       (u64)(uintptr_t)dpc->SystemArgument1,
			       (u64)(uintptr_t)dpc->SystemArgument2);
		gb_driver_scope_leave(&scope);
	}
}

static void gb_linux_timer_cb(struct timer_list *t)
{
	struct gb_timer_entry *te = gb_from_timer(te, t, ltimer);

	if (gb_ke_is_unloading()) {
		te->active = false;
		return;
	}

	if (te->ktimer)
		gb_ke_signal_object(&te->ktimer->Header);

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
	gb_ke_initialize_timer(timer, type);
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

static ULONG NTAPI nt_KeSetTimerEx(PKTIMER timer,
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
	gb_ke_unsignal_object(&timer->Header);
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

static ULONG NTAPI nt_KeSetTimer(PKTIMER timer, LARGE_INTEGER due_time, PKDPC dpc)
{
	return nt_KeSetTimerEx(timer, due_time, 0, dpc);
}

static ULONG NTAPI nt_KeCancelTimer(PKTIMER timer)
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
	NTSTATUS st;

	if (!interval)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);
	st = gb_ke_delay(wait_mode, alertable != 0, interval->QuadPart);
	gb_maybe_terminate_stopping_kthread(st);
	return st;
}

static NTSTATUS NTAPI nt_KeWaitForSingleObject(PVOID object,
					       ULONG wait_reason,
					       KPROCESSOR_MODE wait_mode,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout)
{
	NTSTATUS st;

	(void)wait_reason;
	if (!object)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);

	if (unlikely(gb_trace_nt) &&
	    READ_ONCE(((DISPATCHER_HEADER *)object)->SignalState) <= 0) {
		DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)object;
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		pr_info("glassbone[trace]: KeWaitForSingleObject tid=%d obj=%px type=%u state=%d timeout=%lld caller=%px(img=%px+0x%lx)\n",
			task_pid_vnr(current), object, hdr->Type,
			READ_ONCE(hdr->SignalState),
			timeout ? timeout->QuadPart : 0LL,
			ra, img, img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
	}

	st = gb_ke_wait(1, &object, WaitAny, wait_mode, alertable != 0,
			timeout ? &timeout->QuadPart : NULL);
	gb_maybe_terminate_stopping_kthread(st);
	gb_uac_restore_if_active();
	return st;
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
	NTSTATUS st;

	(void)wait_reason;
	(void)wait_block_array;

	if (count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS || !objects)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);

	if (unlikely(gb_trace_nt)) {
		DISPATCHER_HEADER *h0 = (DISPATCHER_HEADER *)objects[0];
		DISPATCHER_HEADER *h1 = count > 1 ? (DISPATCHER_HEADER *)objects[1] : NULL;
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		pr_info_ratelimited("glassbone[trace]: KeWaitForMultipleObjects tid=%d cnt=%u o0=%px(t=%u,s=%d) o1=%px(t=%u,s=%d) mode=%u alert=%u to=%lld caller=%px(img=%px+0x%lx)\n",
				    task_pid_vnr(current), count,
				    objects[0], h0 ? h0->Type : 0, h0 ? READ_ONCE(h0->SignalState) : -1,
				    count > 1 ? objects[1] : NULL, h1 ? h1->Type : 0, h1 ? READ_ONCE(h1->SignalState) : -1,
				    wait_mode, alertable,
				    timeout ? timeout->QuadPart : 0LL,
				    ra, img, img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
	}

	st = gb_ke_wait(count, objects, wait_type, wait_mode, alertable != 0,
			timeout ? &timeout->QuadPart : NULL);
	gb_maybe_terminate_stopping_kthread(st);
	gb_uac_restore_if_active();
	return st;
}

/* ---------------- RTL String, Version, Random, Registry & Memory Helpers ---------------- */

static NTSTATUS NTAPI nt_RtlGetVersion(PRTL_OSVERSIONINFOW info)
{
	if (!info)
		return STATUS_INVALID_PARAMETER;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: RtlGetVersion(size=%u)\n",
			info->dwOSVersionInfoSize);

	info->dwMajorVersion = 10;
	info->dwMinorVersion = 0;
	info->dwBuildNumber = READ_ONCE(gb_nt_build_number) & 0xffff;
	info->dwPlatformId = 2;      /* VER_PLATFORM_WIN32_NT */
	info->szCSDVersion[0] = 0;

	if (info->dwOSVersionInfoSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
		PRTL_OSVERSIONINFOEXW ex = (PRTL_OSVERSIONINFOEXW)info;

		ex->wServicePackMajor = 0;
		ex->wServicePackMinor = 0;
		ex->wSuiteMask = (USHORT)gb_kuser_read_u32(0x2d0);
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

static ULONG NTAPI nt_RtlEqualUnicodeString(const UNICODE_STRING *s1,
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

static size_t gb_wstr_len(const WCHAR *s, size_t max_chars)
{
	size_t n = 0;

	if (!s)
		return 0;
	while (n < max_chars && s[n])
		n++;
	return n;
}

static size_t gb_rtl_reg_build_path(ULONG relative_to, const WCHAR *path,
				    WCHAR *out, size_t max_chars)
{
	static const char *const prefixes[] = {
		"",                                                          /* 0: ABSOLUTE */
		"\\Registry\\Machine\\System\\CurrentControlSet\\Services",  /* 1: SERVICES */
		"\\Registry\\Machine\\System\\CurrentControlSet\\Control",   /* 2: CONTROL */
		"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", /* 3 */
		"\\Registry\\Machine\\Hardware\\DeviceMap",                  /* 4: DEVICEMAP */
		"\\Registry\\User\\.Default",                                /* 5: USER */
	};
	ULONG base = relative_to & 0x00FFFFFFU;
	size_t pos = 0;
	size_t plen = gb_wstr_len(path, 512);

	if (base < ARRAY_SIZE(prefixes) && prefixes[base][0]) {
		int n = gb_ascii_to_utf16(prefixes[base], out, max_chars - 1);

		if (n > 0)
			pos = (size_t)n;
		if (plen > 0 && path[0] != '\\' && pos + 1 < max_chars)
			out[pos++] = '\\';
	}
	if (plen > 0) {
		size_t copy = min(plen, max_chars - 1 - pos);

		memcpy(out + pos, path, copy * sizeof(WCHAR));
		pos += copy;
	}
	out[pos] = 0;
	return pos;
}

static NTSTATUS gb_rtl_reg_open_or_create(ULONG relative_to, const WCHAR *path,
					  bool create, HANDLE *out_h, bool *out_close)
{
	WCHAR *full;
	size_t n;
	NTSTATUS st;

	*out_h = NULL;
	*out_close = false;
	if (relative_to & 0x40000000U) { /* RTL_REGISTRY_HANDLE */
		*out_h = (HANDLE)path;
		return *out_h ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
	}

	full = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	if (!full)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_rtl_reg_build_path(relative_to, path, full, 512);
	if (n == 0) {
		kfree(full);
		return STATUS_OBJECT_NAME_INVALID;
	}

	st = gb_cm_open_key(NULL, full, n, 0x00000240U, out_h);
	if (!NT_SUCCESS(st) && create) {
		ULONG disp = 0;
		size_t seg;

		/* Create any missing intermediate components cleanly */
		for (seg = 1; seg <= n; seg++) {
			if (seg == n || full[seg] == '\\') {
				HANDLE tmp = NULL;
				NTSTATUS cst = gb_cm_open_key(NULL, full, seg, 0x00000240U, &tmp);

				if (!NT_SUCCESS(cst)) {
					cst = gb_cm_create_key(NULL, full, seg, 0x00000240U,
							       NULL, 0, 0, &tmp, &disp);
					if (cst == STATUS_CHILD_MUST_BE_VOLATILE)
						cst = gb_cm_create_key(NULL, full, seg, 0x00000240U,
								       NULL, 0, 1, &tmp, &disp);
				}
				if (NT_SUCCESS(cst)) {
					if (seg == n) {
						*out_h = tmp;
						st = STATUS_SUCCESS;
					} else {
						gb_ob_close_handle(tmp);
					}
				} else if (seg == n) {
					st = cst;
				}
			}
		}
	}
	kfree(full);
	if (NT_SUCCESS(st))
		*out_close = true;
	return st;
}

static NTSTATUS gb_rtl_reg_invoke_cb(PRTL_QUERY_REGISTRY_TABLE ent,
				     WCHAR *name,
				     ULONG vtype,
				     const void *vdata,
				     ULONG vlen,
				     PVOID context)
{
	if (vtype == 7 /* REG_MULTI_SZ */ &&
	    !(ent->Flags & RTL_QUERY_REGISTRY_NOEXPAND)) {
		const WCHAR *p = (const WCHAR *)vdata;
		const WCHAR *end = (vdata && vlen >= sizeof(WCHAR)) ?
				   (p + (vlen / sizeof(WCHAR))) : p;
		bool called = false;

		while (p < end && *p != 0) {
			const WCHAR *q = p;
			size_t wlen;
			WCHAR *tmp = NULL;
			const WCHAR *arg = p;
			NTSTATUS cb_st;

			while (q < end && *q != 0)
				q++;
			wlen = (size_t)(q - p);
			if (q == end) {
				tmp = kmalloc_array(wlen + 1, sizeof(WCHAR), GFP_KERNEL);
				if (!tmp)
					return STATUS_INSUFFICIENT_RESOURCES;
				memcpy(tmp, p, wlen * sizeof(WCHAR));
				tmp[wlen] = 0;
				arg = tmp;
			}
			cb_st = (NTSTATUS)gb_win64_call6(
				ent->QueryRoutine,
				(u64)(uintptr_t)name,
				1ULL /* REG_SZ */,
				(u64)(uintptr_t)arg,
				(u64)((wlen + 1) * sizeof(WCHAR)),
				(u64)(uintptr_t)context,
				(u64)(uintptr_t)ent->EntryContext);
			kfree(tmp);
			called = true;
			if (!NT_SUCCESS(cb_st))
				return cb_st;
			p = (q < end) ? (q + 1) : end;
		}
		if (!called)
			return (NTSTATUS)gb_win64_call6(
				ent->QueryRoutine,
				(u64)(uintptr_t)name,
				1ULL /* REG_SZ */,
				0ULL,
				0ULL,
				(u64)(uintptr_t)context,
				(u64)(uintptr_t)ent->EntryContext);
		return STATUS_SUCCESS;
	}
	return (NTSTATUS)gb_win64_call6(
		ent->QueryRoutine,
		(u64)(uintptr_t)name,
		(u64)vtype,
		(u64)(uintptr_t)vdata,
		(u64)vlen,
		(u64)(uintptr_t)context,
		(u64)(uintptr_t)ent->EntryContext);
}

static NTSTATUS NTAPI nt_RtlQueryRegistryValues(ULONG relative_to,
						const WCHAR *path,
						PRTL_QUERY_REGISTRY_TABLE query_table,
						PVOID context,
						PVOID environment)
{
	HANDLE root_h = NULL, cur_h = NULL;
	bool close_root = false, close_cur = false;
	NTSTATUS st, ret = STATUS_SUCCESS;
	u8 *vbuf = NULL;
	WCHAR *ename = NULL;
	size_t idx;

	(void)environment;
	if (!query_table)
		return STATUS_INVALID_PARAMETER;

	st = gb_rtl_reg_open_or_create(relative_to, path, false, &root_h, &close_root);
	if (unlikely(gb_trace_nt || gb_trace_session)) {
		bool do_log = gb_trace_nt || !strcmp(current->comm, "gbctl");

		if (!do_log && strncmp(current->comm, "gb_w32", 6) == 0) {
			static atomic_t gb_rtl_w32_qreg_cnt = ATOMIC_INIT(0);

			if (atomic_inc_return(&gb_rtl_w32_qreg_cnt) <= 40)
				do_log = true;
		}
		if (do_log) {
			char p_a[160] = "<handle>";

			if (!(relative_to & 0x40000000U) && path) {
				size_t pn = gb_wstr_len(path, 150);
				UNICODE_STRING u = { (USHORT)(pn * 2), (USHORT)(pn * 2), (WCHAR *)path };

				gb_utf16_to_ascii(&u, p_a, sizeof(p_a));
			}
			pr_info("glassbone[reg]: RtlQueryRegistryValues(comm=%s rel=0x%x, '%s') open->0x%08x\n",
				current->comm, relative_to, p_a, (u32)st);
		}
	}
	if (!NT_SUCCESS(st)) {
		if (relative_to & 0x80000000U) /* RTL_REGISTRY_OPTIONAL */
			return STATUS_SUCCESS;
		return st;
	}
	cur_h = root_h;

	vbuf = kmalloc(8192, GFP_KERNEL);
	ename = kmalloc_array(260, sizeof(WCHAR), GFP_KERNEL);
	if (!vbuf || !ename) {
		kfree(vbuf);
		kfree(ename);
		if (close_root)
			gb_ob_close_handle(root_h);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	for (idx = 0; idx < 256; idx++) {
		PRTL_QUERY_REGISTRY_TABLE ent = &query_table[idx];
		bool have_val = false;
		ULONG vtype = 0, vlen = 0;
		ULONG expected_type = (ent->Flags & 0x00000100U) ?
				      ((ent->DefaultType >> 24) & 0xFFU) : 0U;
		const void *vdata = NULL;

		if (!ent->QueryRoutine && !ent->Name)
			break;

		if (ent->Flags & RTL_QUERY_REGISTRY_TOPKEY) {
			if (close_cur) {
				gb_ob_close_handle(cur_h);
				close_cur = false;
			}
			cur_h = root_h;
		}

		if (ent->Flags & RTL_QUERY_REGISTRY_SUBKEY) {
			if (close_cur) {
				gb_ob_close_handle(cur_h);
				close_cur = false;
			}
			cur_h = root_h;
			if (root_h && ent->Name && ent->Name[0]) {
				HANDLE sub = NULL;
				size_t sn = gb_wstr_len(ent->Name, 256);

				if (NT_SUCCESS(gb_cm_open_key(root_h, ent->Name, sn, 0x00000240U, &sub))) {
					cur_h = sub;
					close_cur = true;
				} else {
					cur_h = NULL;
					if (ent->Flags & RTL_QUERY_REGISTRY_REQUIRED) {
						ret = STATUS_OBJECT_NAME_NOT_FOUND;
						break;
					}
				}
			}
			continue;
		}

		/* NOVALUE with QueryRoutine (with or without Name): invoke directly with REG_NONE */
		if ((ent->Flags & RTL_QUERY_REGISTRY_NOVALUE) &&
		    !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT) &&
		    ent->QueryRoutine) {
			NTSTATUS cb_st = gb_rtl_reg_invoke_cb(ent, ent->Name, 0, NULL, 0, context);

			if (!NT_SUCCESS(cb_st)) {
				ret = cb_st;
				break;
			}
			continue;
		}

		/* Name == NULL with QueryRoutine: enumerate every value in cur_h */
		if (!ent->Name && ent->QueryRoutine && !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT)) {
			u32 vidx;

			if (ent->Flags & RTL_QUERY_REGISTRY_NOVALUE) {
				NTSTATUS cb_st = gb_rtl_reg_invoke_cb(ent, NULL, 0, NULL, 0, context);

				if (!NT_SUCCESS(cb_st)) {
					ret = cb_st;
					break;
				}
				continue;
			}
			for (vidx = 0; cur_h && vidx < 4096; vidx++) {
				u32 needed = 0;
				NTSTATUS est = gb_cm_enumerate_value(
					cur_h, vidx, 1 /* KeyValueFullInformation */,
					vbuf, 8192, &needed);
				u32 etype, doff, dlen, nlen;
				size_t nchars;
				NTSTATUS cb_st;

				if (est == STATUS_NO_MORE_ENTRIES)
					break;
				if (!NT_SUCCESS(est) || needed < 20)
					continue;
				etype = *(const u32 *)(vbuf + 4);
				doff = *(const u32 *)(vbuf + 8);
				dlen = *(const u32 *)(vbuf + 12);
				nlen = *(const u32 *)(vbuf + 16);
				if (20U + nlen > 8192U || (u64)doff + dlen > 8192U)
					continue;
				nchars = min((size_t)(nlen / sizeof(WCHAR)), (size_t)259);
				memcpy(ename, vbuf + 20, nchars * sizeof(WCHAR));
				ename[nchars] = 0;
				cb_st = gb_rtl_reg_invoke_cb(
					ent, ename, etype,
					dlen ? (vbuf + doff) : NULL, dlen, context);
				if (!NT_SUCCESS(cb_st)) {
					ret = cb_st;
					break;
				}
			}
			if (!NT_SUCCESS(ret))
				break;
			continue;
		}

		if (cur_h && ent->Name && !(ent->Flags & RTL_QUERY_REGISTRY_NOVALUE)) {
			u32 needed = 0;
			size_t vn = gb_wstr_len(ent->Name, 256);
			NTSTATUS qst = gb_cm_query_value(cur_h, ent->Name, vn,
							 2 /* KeyValuePartialInformation */,
							 vbuf, 8192, &needed);

			if (NT_SUCCESS(qst) && needed >= 12) {
				vtype = *(const u32 *)(vbuf + 4);
				vlen = *(const u32 *)(vbuf + 8);
				if (12U + vlen <= 8192U) {
					if (12U + vlen + 2U <= 8192U) {
						vbuf[12U + vlen] = 0;
						vbuf[12U + vlen + 1U] = 0;
					}
					if (expected_type != 0 && vtype != expected_type) {
						bool compat = false;

						if (expected_type == 1U /* REG_SZ */ &&
						    !(ent->Flags & RTL_QUERY_REGISTRY_NOEXPAND)) {
							if (vtype == 2U /* REG_EXPAND_SZ */)
								compat = true;
							else if (vtype == 7U /* REG_MULTI_SZ */ &&
								 !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT) &&
								 ent->QueryRoutine)
								compat = true;
						}
						if (!compat) {
							ret = STATUS_OBJECT_TYPE_MISMATCH;
							break;
						}
					}
					vdata = vbuf + 12;
					have_val = true;
				}
			}
			if (unlikely(gb_trace_nt || gb_trace_session)) {
				char vn_a[96];
				UNICODE_STRING vu = { (USHORT)(vn * 2), (USHORT)(vn * 2),
						      (WCHAR *)ent->Name };

				gb_utf16_to_ascii(&vu, vn_a, sizeof(vn_a));
				if (gb_trace_nt || !strcmp(current->comm, "gbctl") ||
				    strncasecmp(vn_a, "UserModeDriverName", 18) == 0 ||
				    strcasecmp(vn_a, "InstalledDisplayDrivers") == 0)
					pr_info("glassbone[reg]:   RtlQueryReg val '%s' comm=%s flags=0x%x def=0x%x qst=0x%08x type=%u len=%u cb=%u\n",
						vn_a, current->comm, ent->Flags, ent->DefaultType,
						(u32)qst, have_val ? vtype : 0U,
						have_val ? vlen : 0U, !!ent->QueryRoutine);
			}
		}

		if (!have_val) {
			ULONG def_type = ent->DefaultType & 0x00FFFFFFU;

			if (ent->DefaultData && def_type != 0) {
				vtype = def_type;
				vdata = ent->DefaultData;
				vlen = ent->DefaultLength;
				if (vlen == 0) {
					if (vtype == 1 || vtype == 2)
						vlen = (ULONG)((gb_wstr_len((const WCHAR *)vdata, 1024) + 1) *
							       sizeof(WCHAR));
					else if (vtype == 7) {
						const WCHAR *ms = (const WCHAR *)vdata;
						size_t mw = 0;

						while (mw + 1 < 2048 && !(ms[mw] == 0 && ms[mw + 1] == 0))
							mw++;
						vlen = (ULONG)((mw + 2) * sizeof(WCHAR));
					} else if (vtype == 4)
						vlen = sizeof(ULONG);
					else if (vtype == 11)
						vlen = sizeof(u64);
				}
				have_val = true;
			} else if (ent->Flags & RTL_QUERY_REGISTRY_REQUIRED) {
				ret = STATUS_OBJECT_NAME_NOT_FOUND;
				break;
			} else {
				continue;
			}
		}

		if (ent->Flags & RTL_QUERY_REGISTRY_DIRECT) {
			if (!ent->EntryContext)
				continue;
			if (vtype == 4 && vlen >= sizeof(ULONG)) { /* REG_DWORD */
				*(ULONG *)ent->EntryContext = *(const ULONG *)vdata;
			} else if (vtype == 11 && vlen >= sizeof(u64)) { /* REG_QWORD */
				*(u64 *)ent->EntryContext = *(const u64 *)vdata;
			} else if (vtype == 1 || vtype == 2) { /* REG_SZ / REG_EXPAND_SZ */
				PUNICODE_STRING dst = (PUNICODE_STRING)ent->EntryContext;
				size_t bytes = vlen;

				if (bytes >= sizeof(WCHAR) &&
				    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 1] == 0)
					bytes -= sizeof(WCHAR);
				if (!dst->Buffer) {
					dst->Buffer = gb_pool_alloc_common(bytes + sizeof(WCHAR),
									   0x67655252U, true);
					if (dst->Buffer)
						dst->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
				}
				if (dst->Buffer && dst->MaximumLength >= sizeof(WCHAR)) {
					size_t cp = min(bytes, (size_t)dst->MaximumLength - sizeof(WCHAR));

					memcpy(dst->Buffer, vdata, cp);
					dst->Buffer[cp / sizeof(WCHAR)] = 0;
					dst->Length = (USHORT)cp;
				}
			} else if (vtype == 7) { /* REG_MULTI_SZ */
				PUNICODE_STRING dst = (PUNICODE_STRING)ent->EntryContext;
				size_t bytes = vlen;

				if (!dst->Buffer && bytes > 0) {
					size_t alloc_sz = bytes;

					if (bytes < 2 * sizeof(WCHAR) ||
					    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 1] != 0 ||
					    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 2] != 0)
						alloc_sz = bytes + 2 * sizeof(WCHAR);
					dst->Buffer = gb_pool_alloc_common(alloc_sz, 0x67655252U, true);
					if (dst->Buffer)
						dst->MaximumLength = (USHORT)alloc_sz;
				}
				if (dst->Buffer && dst->MaximumLength > 0) {
					if (bytes > (size_t)dst->MaximumLength) {
						ret = STATUS_BUFFER_TOO_SMALL;
						break;
					}
					memcpy(dst->Buffer, vdata, bytes);
					dst->Length = (USHORT)bytes;
				}
			} else if (vtype == 3) { /* REG_BINARY */
				LONG cap = *(LONG *)ent->EntryContext;

				if (cap < 0) {
					size_t cp = min((size_t)vlen, (size_t)(-cap));

					memcpy(ent->EntryContext, vdata, cp);
				} else if (cap >= 8) {
					size_t cp = min((size_t)vlen, (size_t)(cap - 8));

					((ULONG *)ent->EntryContext)[0] = (ULONG)cp;
					((ULONG *)ent->EntryContext)[1] = vtype;
					memcpy((u8 *)ent->EntryContext + 8, vdata, cp);
				}
			} else if (unlikely(gb_trace_session)) {
				pr_info_ratelimited("glassbone[reg]: RtlQueryRegistryValues DIRECT unhandled vtype=%u vlen=%u\n",
						    vtype, vlen);
			}
		} else if (ent->QueryRoutine) {
			NTSTATUS cb_st = gb_rtl_reg_invoke_cb(
				ent, ent->Name, vtype, vdata, vlen, context);

			if (!NT_SUCCESS(cb_st)) {
				ret = cb_st;
				break;
			}
		}
	}

	if (unlikely(gb_trace_session && !NT_SUCCESS(ret) && (current->flags & PF_KTHREAD)))
		pr_info_ratelimited("glassbone[reg]: kRtlQueryRegistryValues failed rel=0x%x idx=%zu -> 0x%08x\n",
				    relative_to, idx, (u32)ret);
	kfree(vbuf);
	kfree(ename);
	if (close_cur)
		gb_ob_close_handle(cur_h);
	if (close_root)
		gb_ob_close_handle(root_h);
	return ret;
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
	while (*s1 && gb_upcase_ascii(*s1) == gb_upcase_ascii(*s2)) {
		s1++;
		s2++;
	}
	return (int)gb_upcase_ascii(*s1) - (int)gb_upcase_ascii(*s2);
}

/* ---------------- Kernel Zw* Executive Routines ---------------- */

static void gb_nt_path_to_linux(const char *nt_path, char *out, size_t out_sz)
{
	const char *p = nt_path;
	const char *prefix = "";
	size_t i = 0;

	if (!nt_path || !out || out_sz == 0)
		return;
	out[0] = '\0';

	if (strncasecmp(p, "\\??\\", 4) == 0 || strncasecmp(p, "\\\\?\\", 4) == 0)
		p += 4;
	else if (strncasecmp(p, "\\DosDevices\\", 12) == 0)
		p += 12;
	else if (strncasecmp(p, "\\Global??\\", 10) == 0)
		p += 10;

	if (strncasecmp(p, "\\SystemRoot\\", 12) == 0) {
		const char *cm_root = gb_cm_get_system_root();

		p += 12;
		if (cm_root && cm_root[0])
			snprintf(out, out_sz, "%s/", cm_root);
		else
			snprintf(out, out_sz, "%s/Windows/",
				 gb_sysroot_dir ? gb_sysroot_dir : "/var/glassbone/glassbone-sysroot");
		i = strlen(out);
	} else if (strncasecmp(p, "\\SystemRoot", 11) == 0 && p[11] == '\0') {
		const char *cm_root = gb_cm_get_system_root();

		if (cm_root && cm_root[0])
			snprintf(out, out_sz, "%s", cm_root);
		else
			snprintf(out, out_sz, "%s/Windows",
				 gb_sysroot_dir ? gb_sysroot_dir : "/var/glassbone/glassbone-sysroot");
		return;
	} else if (strncasecmp(p, "\\Device\\HarddiskVolume", 22) == 0) {
		const char *slash = strchr(p + 22, '\\');

		if (slash) {
			p = slash + 1;
			if (strncasecmp(p, "Windows\\", 8) == 0 || strcasecmp(p, "Windows") == 0) {
				const char *cm_root = gb_cm_get_system_root();

				if (cm_root && cm_root[0]) {
					p += 7;
					if (*p == '\\' || *p == '/')
						p++;
					snprintf(out, out_sz, "%s%s", cm_root, *p ? "/" : "");
				} else {
					snprintf(out, out_sz, "%s/",
						 gb_sysroot_dir ? gb_sysroot_dir : "/var/glassbone/glassbone-sysroot");
				}
				i = strlen(out);
			} else if (strncasecmp(p, "Program Files", 13) == 0 ||
				   strncasecmp(p, "ProgramData", 11) == 0 ||
				   strncasecmp(p, "Users", 5) == 0) {
				snprintf(out, out_sz, "%s/",
					 gb_drive_c_dir ? gb_drive_c_dir : "/home/tom/.local/state/glassbone/drive_c");
				i = strlen(out);
			} else {
				prefix = "/";
			}
		}
	} else if ((p[0] == 'C' || p[0] == 'c') && p[1] == ':') {
		p += 2;
		if (*p == '\\' || *p == '/')
			p++;
		if (strncasecmp(p, "Windows\\", 8) == 0 || strcasecmp(p, "Windows") == 0) {
			const char *cm_root = gb_cm_get_system_root();

			if (cm_root && cm_root[0]) {
				p += 7;
				if (*p == '\\' || *p == '/')
					p++;
				snprintf(out, out_sz, "%s%s", cm_root, *p ? "/" : "");
			} else {
				snprintf(out, out_sz, "%s/",
					 gb_sysroot_dir ? gb_sysroot_dir : "/var/glassbone/glassbone-sysroot");
			}
			i = strlen(out);
		} else {
			snprintf(out, out_sz, "%s/",
				 gb_drive_c_dir ? gb_drive_c_dir : "/home/tom/.local/state/glassbone/drive_c");
			i = strlen(out);
		}
	} else if ((p[0] == 'Z' || p[0] == 'z') && p[1] == ':') {
		p += 2;
		if (*p != '\\' && *p != '/')
			prefix = "/";
	}

	if (prefix[0] && i + 1 < out_sz)
		out[i++] = prefix[0];

	while (*p && i + 1 < out_sz) {
		out[i++] = (*p == '\\') ? '/' : *p;
		p++;
	}
	out[i] = '\0';
}

struct gb_ci_match_ctx {
	struct dir_context ctx;
	const char        *target;
	size_t             target_len;
	char              *matched;
	size_t             matched_sz;
	bool               found;
};

static bool gb_ci_filldir(struct dir_context *ctx, const char *name, int namelen,
			  loff_t offset, u64 ino, unsigned int d_type)
{
	struct gb_ci_match_ctx *mc = container_of(ctx, struct gb_ci_match_ctx, ctx);

	(void)offset;
	(void)ino;
	(void)d_type;
	if ((size_t)namelen == mc->target_len && strncasecmp(name, mc->target, mc->target_len) == 0) {
		size_t copy = min_t(size_t, (size_t)namelen, mc->matched_sz - 1);

		memcpy(mc->matched, name, copy);
		mc->matched[copy] = '\0';
		mc->found = true;
		return false;
	}
	return true;
}

static bool gb_path_exists_exact(const char *path)
{
	struct file *f = filp_open(path, O_RDONLY, 0);

	if (!IS_ERR(f)) {
		filp_close(f, NULL);
		return true;
	}
	f = filp_open(path, O_RDONLY | O_DIRECTORY, 0);
	if (!IS_ERR(f)) {
		filp_close(f, NULL);
		return true;
	}
	return false;
}

static bool gb_resolve_linux_path_ci(const char *path, char *resolved, size_t resolved_sz)
{
	const char *p = path;
	char seg[NAME_MAX + 1];
	char cand[NAME_MAX + 1];
	char match[NAME_MAX + 1];
	char *probe;
	size_t cur_len = 0;

	if (!path || path[0] != '/' || !resolved || resolved_sz < 4)
		return false;

	probe = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!probe)
		return false;

	resolved[0] = '/';
	resolved[1] = '\0';
	cur_len = 1;
	p++;

	while (*p) {
		const char *slash = strchr(p, '/');
		size_t slen = slash ? (size_t)(slash - p) : strlen(p);
		struct file *dir;
		struct gb_ci_match_ctx mc;
		bool matched = false;
		size_t k;

		if (slen == 0) {
			if (!slash)
				break;
			p = slash + 1;
			continue;
		}
		if (slen >= sizeof(seg)) {
			kfree(probe);
			return false;
		}
		memcpy(seg, p, slen);
		seg[slen] = '\0';

		/* Fast O(1) probes before scanning directory: exact, all-lower, Capitalized */
		for (k = 0; k < 3 && !matched; k++) {
			size_t j;

			if (k == 0) {
				memcpy(cand, seg, slen + 1);
			} else if (k == 1) {
				for (j = 0; j < slen; j++)
					cand[j] = (char)tolower((unsigned char)seg[j]);
				cand[slen] = '\0';
			} else {
				cand[0] = (char)toupper((unsigned char)seg[0]);
				for (j = 1; j < slen; j++)
					cand[j] = (char)tolower((unsigned char)seg[j]);
				cand[slen] = '\0';
			}
			snprintf(probe, PATH_MAX, "%s%s%s", resolved,
				 (cur_len > 1) ? "/" : "", cand);
			if (gb_path_exists_exact(probe)) {
				strscpy(match, cand, sizeof(match));
				matched = true;
			}
		}

		if (!matched) {
			dir = filp_open(resolved, O_RDONLY | O_DIRECTORY, 0);
			if (IS_ERR(dir)) {
				kfree(probe);
				return false;
			}

			mc.ctx.actor = gb_ci_filldir;
			mc.ctx.pos = 0;
			mc.target = seg;
			mc.target_len = slen;
			mc.matched = match;
			mc.matched_sz = sizeof(match);
			mc.found = false;

			/* Loop iterate_dir until match or EOF (FUSE/virtiofs returns 1 chunk per call) */
			for (k = 0; k < 512 && !mc.found; k++) {
				loff_t prev_pos = mc.ctx.pos;
				int rc = iterate_dir(dir, &mc.ctx);

				if (rc < 0 || mc.found || mc.ctx.pos == prev_pos)
					break;
			}
			filp_close(dir, NULL);
			matched = mc.found;
		}

		if (!matched) {
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ci_miss resolved='%s' seg='%s' (path='%s')\n",
					resolved, seg, path);
			kfree(probe);
			return false;
		}

		if (cur_len > 1) {
			if (cur_len + 1 >= resolved_sz) {
				kfree(probe);
				return false;
			}
			resolved[cur_len++] = '/';
		}
		if (cur_len + strlen(match) >= resolved_sz) {
			kfree(probe);
			return false;
		}
		strcpy(resolved + cur_len, match);
		cur_len += strlen(match);

		if (!slash)
			break;
		p = slash + 1;
	}
	kfree(probe);
	return true;
}

static struct file *gb_open_nt_file_inner(const char *linux_path, int open_flags)
{
	struct file *filp;
	char *ci_path;

	filp = filp_open(linux_path, open_flags, 0644);
	if (!IS_ERR(filp))
		return filp;
	if (open_flags != O_RDONLY) {
		filp = filp_open(linux_path, O_RDONLY, 0);
		if (!IS_ERR(filp))
			return filp;
	}

	ci_path = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!ci_path)
		return filp;
	if (gb_resolve_linux_path_ci(linux_path, ci_path, PATH_MAX)) {
		filp = filp_open(ci_path, open_flags, 0644);
		if (IS_ERR(filp) && open_flags != O_RDONLY)
			filp = filp_open(ci_path, O_RDONLY, 0);
	}
	kfree(ci_path);
	return filp;
}

static struct file *gb_open_nt_file(const char *linux_path, int open_flags)
{
#ifdef scoped_with_init_fs
	if (current->flags & PF_KTHREAD) {
		struct file *filp;

		scoped_with_init_fs() {
			filp = gb_open_nt_file_inner(linux_path, open_flags);
		}
		return filp;
	}
#endif
	return gb_open_nt_file_inner(linux_path, open_flags);
}

static NTSTATUS NTAPI nt_ZwClose(HANDLE handle)
{
	struct gb_khandle_entry *ent;
	unsigned long flags;

	if (!handle)
		return STATUS_INVALID_HANDLE;
	/* Object manager handles first; the legacy table is migrated per object kind */
	if (gb_ob_close_handle(handle) == STATUS_SUCCESS)
		return STATUS_SUCCESS;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(handle);
	if (ent)
		list_del(&ent->list);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!ent)
		return STATUS_INVALID_HANDLE;


	return gb_khandle_free_entry(ent);
}

static NTSTATUS NTAPI nt_ZwOpenProcess(PHANDLE proc_handle,
				       ACCESS_MASK desired_access,
				       POBJECT_ATTRIBUTES obj_attr,
				       PCLIENT_ID client_id)
{
	PEPROCESS process;
	HANDLE h;

	(void)obj_attr;

	if (!proc_handle || !client_id)
		return STATUS_INVALID_PARAMETER;
	*proc_handle = NULL;

	process = gb_ps_lookup_process(client_id->UniqueProcess);
	if (!process)
		return STATUS_INVALID_CID;

	h = gb_khandle_alloc(GB_KHND_PROCESS, process, NULL, NULL, desired_access);
	if (!h) {
		gb_ps_dereference(process);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*proc_handle = h;
	return STATUS_SUCCESS;
}

/* A Ps lookup can create an EPROCESS for an arbitrary Linux task. Only
 * publish an image from the registration of this exact thread group.
 */
bool gb_nt_registered_image(struct task_struct *task, char *dst, size_t cap)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(task_tgid_vnr(task));
	if (gb_win_proc_matches(wp, task, READ_ONCE(task->mm)) && wp->peb_addr &&
	    wp->image_base && wp->image_basename[0]) {
		const char *name = strrchr(wp->image_path, '\\');

		if (!name)
			name = strrchr(wp->image_path, '/');
		found = strscpy(dst, name ? name + 1 : wp->image_path, cap) > 0;
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return found;
}

static NTSTATUS NTAPI nt_ZwQuerySystemInformation(ULONG info_class,
						  PVOID sys_info,
						  ULONG sys_info_len,
						  PULONG ret_len)
{
	if (unlikely(gb_trace_nt) && info_class != 5)
		pr_info("glassbone[trace]: ZwQuerySystemInformation(class=%u, len=%u)\n",
			info_class, sys_info_len);

	if (info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO)
		return gb_topology_query(false, true, NULL, 0, sys_info, sys_info_len, ret_len);
	if (gb_sysinfo_handles_class(info_class))
		return gb_sysinfo_query_kernel(info_class, sys_info, sys_info_len, ret_len);
	switch (info_class) {
	case 5: /* SystemProcessInformation */
		return gb_ps_query_system_process_info_kernel(sys_info, sys_info_len, ret_len, false);
	case 57: /* SystemExtendedProcessInformation */
		return gb_ps_query_system_process_info_kernel(sys_info, sys_info_len, ret_len, true);
	case 11: /* SystemModuleInformation */
		return gb_host_query_modules((PRTL_PROCESS_MODULES)sys_info,
					     sys_info_len, ret_len);
	case 76: /* SystemFirmwareTableInformation (e.g. ACPI BGRT query) */
		return STATUS_NOT_FOUND;
	case 90: /* SystemBootEnvironmentInformation */
		if (ret_len)
			*ret_len = sizeof(gb_boot_env);
		if (!sys_info || sys_info_len < sizeof(gb_boot_env))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(sys_info, &gb_boot_env, sizeof(gb_boot_env));
		return STATUS_SUCCESS;
	case 103: { /* SystemCodeIntegrityInformation */
		struct {
			ULONG Length;
			ULONG CodeIntegrityOptions;
		} ci = { 8, 0 }; /* NT code integrity is not enforced. */

		if (ret_len)
			*ret_len = sizeof(ci);
		if (!sys_info || sys_info_len < sizeof(ci))
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(sys_info, &ci, sizeof(ci));
		return STATUS_SUCCESS;
	}
	case 117: { /* SystemBootEntropyInformation (0x75, BOOT_ENTROPY_NT_RESULT = 0x448 bytes) */
		static const WCHAR rng_path[] = {
			'\\', 'R', 'e', 'g', 'i', 's', 't', 'r', 'y', '\\',
			'M', 'a', 'c', 'h', 'i', 'n', 'e', '\\',
			'S', 'Y', 'S', 'T', 'E', 'M', '\\', 'R', 'N', 'G', 0
		};
		static const WCHAR seed_name[] = { 'S', 'e', 'e', 'd', 0 };
		u8 *out = (u8 *)sys_info;
		u32 i;
		HANDLE rng_h = NULL;

		if (ret_len)
			*ret_len = 0x448U;
		if (!sys_info || sys_info_len < 0x448U)
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(out, 0, 0x448U);
		*(u32 *)(out + 0x00) = 10U; /* maxEntropySources */
		for (i = 0; i < 10U; i++) {
			u8 *slot = out + 0x08 + i * 0x68U;

			*(u32 *)(slot + 0x00) = i + 1U; /* BOOT_ENTROPY_SOURCE_ID */
			*(u32 *)(slot + 0x10) = 2U;     /* BootEntropySourceNotPresent */
			*(s32 *)(slot + 0x14) = STATUS_NOT_FOUND;
		}
		/*
		 * Slot 0: BootEntropySourceSeedfile (1). Populate with the real
		 * 64-byte seed from HKLM\SYSTEM\RNG\Seed when present so
		 * cng!CheckSeedfileValue sees a consistent boot seedfile.
		 */
		if (NT_SUCCESS(gb_cm_open_key(NULL, rng_path, ARRAY_SIZE(rng_path) - 1,
					      GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
					      &rng_h))) {
			u8 *vbuf = kmalloc(256, GFP_KERNEL);
			u32 needed = 0;

			if (vbuf) {
				NTSTATUS qst = gb_cm_query_value(rng_h, seed_name,
								 ARRAY_SIZE(seed_name) - 1,
								 2 /* KeyValuePartialInformation */,
								 vbuf, 256, &needed);
				if (NT_SUCCESS(qst) && needed >= 12U) {
					u32 vtype = *(const u32 *)(vbuf + 4);
					u32 vlen = *(const u32 *)(vbuf + 8);

					if (vtype == 3U && vlen >= 64U && 12U + vlen <= 256U) {
						u8 *slot0 = out + 0x08;

						*(u64 *)(slot0 + 0x08) = 1ULL; /* Policy */
						*(u32 *)(slot0 + 0x10) = 4U;   /* BootEntropySourceSuccess */
						*(s32 *)(slot0 + 0x14) = 0;    /* STATUS_SUCCESS */
						*(u32 *)(slot0 + 0x20) = 64U;
						memcpy(slot0 + 0x24, vbuf + 12U + (vlen - 64U), 64);
					}
				}
				kfree(vbuf);
			}
			gb_ob_close_handle(rng_h);
		}
		/* Slot 3: BootEntropySourceRdrand (4), Slot 4: BootEntropySourceTime (5) */
		for (i = 3U; i <= 4U; i++) {
			u8 *slot = out + 0x08 + i * 0x68U;

			*(u64 *)(slot + 0x08) = 1ULL; /* Policy */
			*(u32 *)(slot + 0x10) = 4U;   /* BootEntropySourceSuccess */
			*(s32 *)(slot + 0x14) = 0;    /* STATUS_SUCCESS */
			*(u32 *)(slot + 0x20) = 64U;  /* EntropyLength */
			get_random_bytes(slot + 0x24, 64);
		}
		get_random_bytes(out + 0x418, 48); /* SeedBytesForCng */
		return STATUS_SUCCESS;
	}
	case 126: { /* SystemBootGraphicsInformation (0x7E, 32 bytes) */
		struct {
			int64_t FrameBuffer;
			ULONG   Width;
			ULONG   Height;
			ULONG   PixelStride;
			ULONG   Flags;
			ULONG   Format;
			ULONG   _pad;
		} bg;

		if (ret_len)
			*ret_len = sizeof(bg);
		if (!sys_info || sys_info_len < sizeof(bg))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!gb_boot_fb_ensure())
			return STATUS_INSUFFICIENT_RESOURCES;
		memset(&bg, 0, sizeof(bg));
		bg.FrameBuffer = (int64_t)GB_BOOT_FB_PHYS;
		bg.Width = GB_BOOT_FB_WIDTH;
		bg.Height = GB_BOOT_FB_HEIGHT;
		bg.PixelStride = GB_BOOT_FB_WIDTH;
		bg.Flags = 0;
		bg.Format = 4; /* SystemPixelFormatB8G8R8X8 -> D3DDDIFMT_X8R8G8B8 (32-bpp) */
		memcpy(sys_info, &bg, sizeof(bg));
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: SystemBootGraphicsInformation -> %ux%u phys=0x%llx\n",
				bg.Width, bg.Height, (unsigned long long)GB_BOOT_FB_PHYS);
		return STATUS_SUCCESS;
	}
	case 156: /* SystemEdidInformation (0x9C, 128-byte firmware boot EDID) */
		return STATUS_NOT_FOUND;
	case 184: { /* SystemPhysicalMemoryInformation (0xB8, 24 bytes) */
		struct {
			u64 TotalPhysicalBytes;
			u64 LowestPhysicalAddress;
			u64 HighestPhysicalAddress;
		} pm;
		u64 total_bytes = (u64)totalram_pages() * (u64)PAGE_SIZE;

		if (ret_len)
			*ret_len = sizeof(pm);
		if (!sys_info || sys_info_len < sizeof(pm))
			return STATUS_INFO_LENGTH_MISMATCH;
		pm.TotalPhysicalBytes = total_bytes;
		pm.LowestPhysicalAddress = 0;
		pm.HighestPhysicalAddress = total_bytes ? (total_bytes - 1ULL) : 0ULL;
		memcpy(sys_info, &pm, sizeof(pm));
		return STATUS_SUCCESS;
	}
	default:
		pr_info_ratelimited("glassbone: unimplemented ZwQuerySystemInformation class=%u len=%u\n", info_class, sys_info_len);
		return STATUS_INVALID_INFO_CLASS;
	}
}

#define GB_VM_OPERATION 0x0008U
#define GB_VM_QUERY     0x0400U
#define GB_VM_LIMITED   0x1000U

/* A W32 worker aliases a real ETHREAD. Its Linux group leader is never the
 * owner of the requested memory. The current-process pseudo handle uses the
 * APC process (including a nested attach), independent of the worker task.
 */
static NTSTATUS gb_vm_resolve_process(HANDLE h, ACCESS_MASK access, PEPROCESS *out,
				      const char **source)
{
	struct gb_khandle_entry *ent;
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	unsigned long flags;
	NTSTATUS st;

	*out = NULL;
	if (source)
		*source = "invalid";
	if (h == (HANDLE)(LONG_PTR)-1) {
		if (source)
			*source = "pseudo";
		obj = gb_ps_current_process();
		if (!obj || !gb_ps_reference(obj))
			return STATUS_PROCESS_IS_TERMINATING;
		*out = obj;
		return STATUS_SUCCESS;
	}
	if (!h || h == (HANDLE)(LONG_PTR)-2)
		return STATUS_INVALID_HANDLE;
	if (source)
		*source = gb_ob_is_kernel_handle(h) ? "ob-kernel" : "ob-process";
	st = gb_ob_reference_by_handle(h, gb_ps_process_type, &obj, &granted);
	if (st == STATUS_INVALID_HANDLE) {
		spin_lock_irqsave(&gb_khandle_lock, flags);
		ent = gb_khandle_find_locked(h);
		if (source)
			*source = ent ? "driver" : "missing";
		if (ent && ent->kind == GB_KHND_PROCESS && gb_ps_reference(ent->object)) {
			obj = ent->object;
			granted = ent->granted;
			st = STATUS_SUCCESS;
		}
		spin_unlock_irqrestore(&gb_khandle_lock, flags);
	}
	if (!NT_SUCCESS(st))
		return st;
	/* The two query masks are alternatives, never a substitute for VM_OPERATION. */
	if (!(granted & access)) {
		if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
			pr_info("glassbone[se]: vm_resolve_process ACCESS_DENIED h=%px granted=0x%x want=0x%x src=%s\n",
				h, (u32)granted, (u32)access, source ? *source : "?");
		gb_ps_dereference(obj);
		return STATUS_ACCESS_DENIED;
	}
	*out = obj;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_vm_reference_process(HANDLE h, ACCESS_MASK access, PEPROCESS *out)
{
	return gb_vm_resolve_process(h, access, out, NULL);
}

static void gb_trace_image_failure(const char *api, ULONG info_class, struct task_struct *task,
				   NTSTATUS status, const char *reason)
{
	if (unlikely(gb_trace_session && !NT_SUCCESS(status)))
		pr_info_ratelimited("glassbone[session]: %s class=%u target=%d worker=%u same_mm=%u reason=%s status=0x%08x\n",
				    api, info_class, task ? task_tgid_vnr(task) : 0,
				    !!(current->flags & PF_KTHREAD),
				    !!(task && current->mm && READ_ONCE(task->mm) == current->mm),
				    reason, (u32)status);
}

/* Zw output is in the caller's context, never the queried process's mm.
 * Driver buffers are kernel addresses. Any low address requires uaccess.
 */
static NTSTATUS gb_vm_store(void *dst, const void *src, size_t bytes)
{
	unsigned long addr = (unsigned long)dst;

	if (!addr || bytes > ULONG_MAX - addr)
		return STATUS_ACCESS_VIOLATION;
	if ((long)addr < 0) {
		memcpy(dst, src, bytes);
	} else {
		bool failed = !current->mm || copy_to_user((void __user *)dst, src, bytes);

		gb_uac_restore_if_active();
		if (failed)
			return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* A handle can outlive both the address space and the task. Retain the
 * referenced process for the entire query, including its creation identity.
 */
static NTSTATUS gb_vm_process_length(PVOID dst, ULONG capacity, PULONG ret_len, ULONG bytes)
{
	if (ret_len && !NT_SUCCESS(gb_vm_store(ret_len, &bytes, sizeof(bytes))))
		return STATUS_ACCESS_VIOLATION;
	return dst && capacity >= bytes ? STATUS_SUCCESS : STATUS_INFO_LENGTH_MISMATCH;
}

static NTSTATUS gb_vm_process_output(PVOID dst, ULONG capacity, PULONG ret_len,
				      const void *src, ULONG bytes)
{
	NTSTATUS st = gb_vm_process_length(dst, capacity, ret_len, bytes);

	return NT_SUCCESS(st) ? gb_vm_store(dst, src, bytes) : st;
}

static NTSTATUS gb_vm_process_basic(PEPROCESS proc, PVOID dst, ULONG capacity, PULONG ret_len)
{
	const struct gb_ps_layout *l = &gb_ps_layout;
	struct {
		u64 size;
		PROCESS_BASIC_INFORMATION basic;
		u32 flags, padding;
	} ext = { };
	PROCESS_BASIC_INFORMATION *pbi = &ext.basic;
	bool exited = gb_ps_signaled(proc);

	BUILD_BUG_ON(sizeof(ext) != 0x40);
	pbi->ExitStatus = READ_ONCE(*(s32 *)gb_ps_field(proc, l->eprocess_exit_status));
	pbi->PebBaseAddress = READ_ONCE(*(PVOID *)gb_ps_field(proc, l->eprocess_peb));
	pbi->AffinityMask = (ULONG_PTR)cpumask_bits(cpu_online_mask)[0] ?: 1;
	pbi->BasePriority = READ_ONCE(*(s8 *)gb_ps_field(proc, l->kprocess_base_priority));
	pbi->UniqueProcessId = (ULONG_PTR)gb_ps_process_id(proc);
	pbi->InheritedFromUniqueProcessId =
		READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_inherited_from_unique_process_id));
	if (capacity != sizeof(ext))
		return gb_vm_process_output(dst, capacity, ret_len, pbi, sizeof(*pbi));

	ext.size = sizeof(ext);
	if (READ_ONCE(*(u8 *)gb_ps_field(proc, l->eprocess_protection)) & 7)
		ext.flags |= BIT(0);
	if (READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_wow64_process)))
		ext.flags |= BIT(1);
	if (exited)
		ext.flags |= BIT(2);
	return gb_vm_process_output(dst, capacity, ret_len, &ext, sizeof(ext));
}

static NTSTATUS gb_vm_process_filename(PEPROCESS proc, bool win32, PVOID dst, ULONG capacity,
					PULONG ret_len)
{
	static const char device[] = "\\Device\\HarddiskVolume1\\";
	char path[GLASSBONE_MAX_WIN_PATH + sizeof(device)];
	struct {
		UNICODE_STRING name;
		WCHAR text[ARRAY_SIZE(path)];
	} *out;
	NTSTATUS st = STATUS_FILE_INVALID;
	int n;

	/* The cached name fallback can be a Linux comm. A basename alone
	 * cannot establish a path or identify a mapped Windows executable.
	 */
	if (!gb_ps_copy_process_image_path(proc, path, GLASSBONE_MAX_WIN_PATH))
		return STATUS_FILE_INVALID;
	strreplace(path, '/', '\\');
	if (path[0] != '\\' && !(path[0] && path[1] == ':' && path[2] == '\\'))
		return STATUS_FILE_INVALID;
	if (win32 && !strncasecmp(path, device, sizeof(device) - 1)) {
		memmove(path + 3, path + sizeof(device) - 1, strlen(path + sizeof(device) - 1) + 1);
		memcpy(path, "C:\\", 3);
	} else if (!win32 && !strncasecmp(path, "C:\\", 3)) {
		memmove(path + sizeof(device) - 1, path + 3, strlen(path + 3) + 1);
		memcpy(path, device, sizeof(device) - 1);
	}
	out = kzalloc(sizeof(*out), GFP_KERNEL);
	if (!out)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = utf8s_to_utf16s(path, strlen(path), UTF16_LITTLE_ENDIAN, (wchar_t *)out->text,
			   ARRAY_SIZE(out->text) - 1);
	if (n > 0) {
		out->name.Length = n * sizeof(WCHAR);
		out->name.MaximumLength = out->name.Length + sizeof(WCHAR);
		out->name.Buffer = (WCHAR *)((uintptr_t)dst + sizeof(out->name));
		st = gb_vm_process_output(dst, capacity, ret_len, out,
					  sizeof(out->name) + out->name.MaximumLength);
	}
	kfree(out);
	return st;
}

static void gb_trace_process_image_failure(PEPROCESS proc, const char *source,
					   const char *reason, NTSTATUS st)
{
	PETHREAD thread = gb_ps_current_thread();
	PEPROCESS apc = gb_ps_thread_apc_process(thread);
	struct task_struct *task = proc ? gb_ps_get_task(proc) : NULL;
	const struct gb_ps_layout *l = &gb_ps_layout;
	u64 seq = proc ? READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number)) : 0;

	pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess class=37 target=%d worker=%u same_mm=%u pseudo=%u same_apc=%u same_owner=%u reason=%s status=0x%08x source=%s cid=%u seq=%llu base_set=%u exited=%u has_mm=%u\n",
			    gb_ps_process_linux_tgid(proc), !!(current->flags & PF_KTHREAD),
			    !!(task && current->mm && READ_ONCE(task->mm) == current->mm),
			    !strcmp(source, "pseudo"), !!(proc && proc == apc),
			    !!(proc && proc == gb_ps_thread_process(thread)), reason, (u32)st, source,
			    proc ? (u32)(uintptr_t)gb_ps_process_id(proc) : 0, (unsigned long long)seq,
			    !!(proc && READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_section_base_address))),
			    !!(proc && READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_exit_time))),
			    !!(task && READ_ONCE(task->mm)));
	if (task)
		put_task_struct(task);
}

static NTSTATUS NTAPI nt_ZwQueryInformationProcess(HANDLE proc_handle,
						   ULONG info_class,
						   PVOID proc_info,
						   ULONG proc_info_len,
						   PULONG ret_len)
{
	PEPROCESS proc = NULL;
	const char *source, *reason = "target";
	NTSTATUS st = gb_vm_resolve_process(proc_handle, GB_VM_QUERY | GB_VM_LIMITED, &proc, &source);

	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session && info_class != 37))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess resolve failed h=%px class=%u source=%s st=0x%08x\n",
					    proc_handle, info_class, source, (u32)st);
		goto out;
	}
	switch (info_class) {
	case 0: /* ProcessBasicInformation */
		st = gb_vm_process_basic(proc, proc_info, proc_info_len, ret_len);
		break;
	case 4: { /* ProcessTimes (KERNEL_USER_TIMES, 32B) */
		struct {
			LONGLONG create_time;
			LONGLONG exit_time;
			LONGLONG kernel_time;
			LONGLONG user_time;
		} times = { };
		const struct gb_ps_layout *l = &gb_ps_layout;

		times.create_time = READ_ONCE(*(LONGLONG *)gb_ps_field(proc, l->eprocess_create_time));
		times.exit_time = READ_ONCE(*(LONGLONG *)gb_ps_field(proc, l->eprocess_exit_time));
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &times, sizeof(times));
		break;
	}
	case 7: { /* ProcessDebugPort */
		ULONG_PTR port = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &port, sizeof(port));
		break;
	}
	case 23: { /* ProcessDeviceMap */
		u8 dmap[40] = { };
		u32 out_sz = (proc_info_len >= 40) ? 40U : 36U;

		*(u32 *)(dmap + 0) = 0x00000004U; /* C: drive bit */
		dmap[4 + 2] = 3; /* DRIVE_FIXED */
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, dmap, out_sz);
		break;
	}
	case 24: { /* ProcessSessionInformation */
		ULONG sid = gb_ps_process_session_id(proc);

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &sid, sizeof(sid));
		break;
	}
	case 26: { /* ProcessWow64Information */
		ULONG_PTR wow64 = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &wow64, sizeof(wow64));
		break;
	}
	case 27: /* ProcessImageFileName */
	case 43: /* ProcessImageFileNameWin32 */
		st = gb_vm_process_filename(proc, info_class == 43, proc_info, proc_info_len, ret_len);
		break;
	case 29: { /* ProcessBreakOnTermination */
		ULONG val = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &val, sizeof(val));
		break;
	}
	case 34: { /* ProcessExecuteFlags */
		ULONG flags = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &flags, sizeof(flags));
		break;
	}
	case 36: { /* ProcessCookie */
		ULONG cookie = (ULONG)(uintptr_t)gb_ps_process_id(proc) ^ 0x5A3C96A5U;

		if (!cookie)
			cookie = 1U;
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &cookie, sizeof(cookie));
		break;
	}
	case 49: { /* ProcessGroupInformation */
		u16 group = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &group, sizeof(group));
		break;
	}
	case 57: { /* ProcessConsoleHostProcess */
		ULONG_PTR host = 0;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &host, sizeof(host));
		break;
	}
	case 37: { /* ProcessImageInformation */
		u8 info[0x40] = { };

		reason = "output";
		st = gb_vm_process_length(proc_info, proc_info_len, ret_len, sizeof(info));
		if (!NT_SUCCESS(st))
			break;
		reason = "image";
		st = gb_ps_fill_image_info(proc, info);
		if (NT_SUCCESS(st)) {
			reason = "output";
			st = gb_vm_store(proc_info, info, sizeof(info));
		}
		break;
	}
	case 52: { /* ProcessMitigationPolicy */
		u32 result[2];

		st = gb_vm_process_length(proc_info, proc_info_len, ret_len, sizeof(result));
		if (!NT_SUCCESS(st))
			break;
		if (proc_info_len != sizeof(result)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (gb_is_kernel_va((unsigned long)proc_info)) {
			if (copy_from_kernel_nofault(result, proc_info, sizeof(result[0]))) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		} else {
			bool failed = !current->mm ||
				copy_from_user(result, (void __user *)proc_info, sizeof(result[0]));

			gb_uac_restore_if_active();
			if (failed) {
				st = STATUS_ACCESS_VIOLATION;
				break;
			}
		}
		st = gb_ps_query_mitigation(proc, result[0], &result[1]);
		if (NT_SUCCESS(st))
			st = gb_vm_store(proc_info, result, sizeof(result));
		else if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess policy=%u pid=%d -> %08x\n",
					    result[0], gb_ps_process_linux_tgid(proc), (u32)st);
		break;
	}
	case 61: { /* ProcessProtectionInformation */
		u8 prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &prot, sizeof(prot));
		break;
	}
	case 64: { /* ProcessTelemetryIdInformation */
		u8 tel[0x60] = { };
		const struct gb_ps_layout *l = &gb_ps_layout;
		u64 seq = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_sequence_number));
		u64 ctime = READ_ONCE(*(u64 *)gb_ps_field(proc, l->eprocess_create_time));

		*(u32 *)(tel + 0x00) = sizeof(tel); /* HeaderSize = 0x60 on Win11 */
		*(u32 *)(tel + 0x04) = (u32)(uintptr_t)gb_ps_process_id(proc);
		*(u64 *)(tel + 0x08) = seq; /* ProcessStartKey */
		*(u64 *)(tel + 0x10) = ctime; /* CreateTime */
		*(u64 *)(tel + 0x28) = seq; /* ProcessSequenceNumber */
		*(u32 *)(tel + 0x38) = gb_ps_process_session_id(proc);
		*(u32 *)(tel + 0x3C) = 1U; /* BootId */
		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, tel, sizeof(tel));
		break;
	}
	case 75: { /* ProcessSubsystemInformation */
		u32 subsys = 0U; /* SubsystemInformationTypeWin32 (0; 1 = WSL) */

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &subsys, sizeof(subsys));
		break;
	}
	case 87: { /* ProcessSecurityDomainInformation (8B) */
		u64 domain = 0ULL;

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &domain, sizeof(domain));
		break;
	}
	case 92: { /* ProcessSequenceNumber (8B) */
		u64 seq = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_sequence_number));

		st = gb_vm_process_output(proc_info, proc_info_len, ret_len, &seq, sizeof(seq));
		break;
	}
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: ZwQueryInformationProcess unimpl class=%u pid=%d len=%u\n",
					    info_class, gb_ps_process_linux_tgid(proc),
					    proc_info_len);
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
out:
	if (unlikely(gb_trace_session && info_class == 37 && !NT_SUCCESS(st)))
		gb_trace_process_image_failure(proc, source, reason, st);
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) &&
		     proc_handle != (HANDLE)(LONG_PTR)-1))
		pr_info("glassbone[se]: kZwQueryInfoProc h=%px pid=%d cls=%u len=%u -> 0x%08x\n",
			proc_handle, proc ? gb_ps_process_linux_tgid(proc) : 0,
			info_class, proc_info_len, (u32)st);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ZwQueryInformationProcess(pid=%d, class=%u, len=%u) -> st=0x%08x\n",
			gb_ps_process_linux_tgid(proc), info_class, proc_info_len, (u32)st);
	if (proc)
		gb_ps_dereference(proc);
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

/* The loader's PE mappings are private anonymous memory with separate Linux
 * protections for each section. Neither a Linux executable VMA nor a
 * userspace registration alone establishes MEM_IMAGE. Remember only a
 * validated PE layout and retire it on any unmap, including MAP_FIXED and
 * mremap. A later mapping at the same address is a different allocation.
 */
#ifdef CONFIG_MMU_NOTIFIER
#define GB_MAX_LOADER_IMAGES 1024U
#define GB_MAX_LOADER_HEADER_BYTES SZ_4M

struct gb_image_span {
	u32 start, end; /* page ranges relative to the image, end exclusive */
};

struct gb_image_watch {
	struct list_head node;
	unsigned long base;
	u64 cookie; /* nonzero only for guarded loader registrations */
	u32 size;
	char path[GLASSBONE_MAX_WIN_PATH];
	struct mmu_interval_notifier interval;
	bool retired;
	struct gb_win_proc *wp; /* it owns the image */
	atomic64_t charge;      /* in wp->image_commit */
	u32 header_len;
	u8 *header;
	unsigned int count;
	struct gb_image_span spans[97]; /* headers plus at most 96 sections */
};

static void gb_image_set_charge(struct gb_image_watch *image, u64 charge)
{
	atomic64_add(charge - atomic64_xchg(&image->charge, charge), &image->wp->image_commit);
}

static bool gb_image_invalidate(struct mmu_interval_notifier *interval,
				const struct mmu_notifier_range *range, unsigned long seq)
{
	struct gb_image_watch *image = container_of(interval, struct gb_image_watch, interval);

	/* Protections, COW and page migration do not replace the allocation.
	 * No secondary translations are cached, only this one-way latch.
	 */
	if (range->event == MMU_NOTIFY_UNMAP || range->event == MMU_NOTIFY_RELEASE) {
		WRITE_ONCE(image->retired, true);
		gb_image_set_charge(image, 0);
	}
	/* The per-mm registration owns the whole list. Its release work
	 * unregisters every interval after this invalidation finishes.
	 */
	return true;
}

static const struct mmu_interval_notifier_ops gb_image_watch_ops = {
	.invalidate = gb_image_invalidate,
};

static void gb_unwatch_image(struct gb_image_watch *image)
{
	if (image) {
		mmu_interval_notifier_remove(&image->interval);
		gb_image_set_charge(image, 0);
		kvfree(image->header);
		kfree(image);
	}
}

static void gb_unwatch_images(struct gb_win_proc *wp)
{
	struct gb_image_watch *image, *tmp;

	/* The last reference excludes all queries and registrations. */
	gb_unwatch_image(wp->image);
	list_for_each_entry_safe(image, tmp, &wp->loader_images, node) {
		list_del(&image->node);
		gb_unwatch_image(image);
	}
}

/* The loader's own pages, or a private view of a layout that all programs share. */
static bool gb_image_vma(const struct vm_area_struct *vma, unsigned long addr)
{
	return vma && vma->vm_start <= addr && addr < vma->vm_end &&
	       (vma->vm_file ? gb_image_is_shared(vma->vm_file) : vma_is_anonymous(vma)) &&
	       !(vma->vm_flags & (VM_SHARED | VM_IO | VM_PFNMAP | VM_MIXEDMAP));
}

/* The caller holds mmap_read_lock for this entire snapshot, through the
 * final retirement check. An unmap must never splice two allocations.
 */
static bool gb_image_extent(struct mm_struct *mm, const struct gb_image_watch *image, u64 *commit)
{
	unsigned long pos = image->base, end = pos + image->size;
	u64 charge = 0;

	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);
		unsigned long next;

		if (!gb_image_vma(vma, pos))
			return false;
		next = min(vma->vm_end, end);
		if (vma->vm_flags & (VM_WRITE | VM_ACCOUNT))
			charge += next - pos;
		pos = next;
	}
	if (commit)
		*commit = charge;
	return true;
}

/* Read only the selected mm's readable header pages. They may be swapped out, or
 * not yet read from a shared layout; both only take memory to bring in.
 * Caller holds mmap_read_lock. Never bypass protections, use another
 * task's current mm or keep page references across queries.
 */
static bool gb_image_header_bytes(struct mm_struct *mm, unsigned long addr, void *buf,
				  size_t len, bool compare)
{
	while (len) {
		struct vm_area_struct *vma = find_vma(mm, addr);
		size_t off = offset_in_page(addr), n = min_t(size_t, PAGE_SIZE - off, len);
		struct page *page;
		const u8 *mapping;
		bool equal = true;
		long got;

		if (!gb_image_vma(vma, addr) || !(vma->vm_flags & VM_READ))
			return false;
		got = get_user_pages_remote(mm, addr & PAGE_MASK, 1, 0, &page,
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
					    NULL,
#endif
					    NULL);
		if (got != 1)
			return false;
		mapping = kmap_local_page(page);
		if (compare)
			equal = !memcmp(buf, mapping + off, n);
		else
			memcpy(buf, mapping + off, n);
		kunmap_local(mapping);
		put_page(page);
		if (!equal)
			return false;
		addr += n;
		buf = (u8 *)buf + n;
		len -= n;
	}
	return true;
}

struct gb_image_prefix {
	u32 signature;
	struct pe_file_header file;
} __packed;

static bool gb_image_layout(struct mm_struct *mm, struct gb_image_watch *image,
			    u32 nt, const struct gb_image_prefix *prefix)
{
	const struct pe_dos_header *dos = (const void *)image->header;
	const struct pe_file_header *file = &prefix->file;
	const u8 *optional = image->header + nt + sizeof(*prefix);
	const struct pe_optional_header64 *opt = (const void *)optional;
	const struct pe_section_header *rows = (const void *)(optional + file->SizeOfOptionalHeader);
	bool pe32 = file->Machine == 0x14c;
	u32 first_dir = pe32 ? 96 : 112, dirs, entry, i;
	bool executable_entry = false;

	/* Recheck the sizing reads against the captured header. The fields
	 * accessed through opt have identical offsets for PE32 and PE32+.
	 */
	if (dos->e_magic != PE_DOS_SIGNATURE || dos->e_lfanew != nt ||
	    memcmp(image->header + nt, prefix, sizeof(*prefix)) ||
	    !(file->Characteristics & 2) || file->SizeOfOptionalHeader < first_dir ||
	    file->Machine != (pe32 ? 0x14c : PE_MACHINE_AMD64) ||
	    opt->Magic != (pe32 ? 0x10b : PE_OPT_MAGIC_PE32PLUS) ||
	    (pe32 && image->base > (1ULL << 32) - image->size) ||
	    opt->SizeOfImage != image->size || opt->SizeOfHeaders < image->header_len ||
	    opt->SizeOfHeaders > image->size || !is_power_of_2(opt->SectionAlignment) ||
	    opt->SectionAlignment < PAGE_SIZE || !IS_ALIGNED(image->size, opt->SectionAlignment) ||
	    !is_power_of_2(opt->FileAlignment) || opt->FileAlignment < 512 ||
	    opt->FileAlignment > SZ_64K || opt->FileAlignment > opt->SectionAlignment ||
	    !IS_ALIGNED(opt->SizeOfHeaders, opt->FileAlignment))
		return false;
	memcpy(&dirs, optional + first_dir - 4, sizeof(dirs));
	if (dirs > 16 || first_dir + dirs * sizeof(struct pe_data_directory) >
	    file->SizeOfOptionalHeader)
		return false;
	for (i = 0; i < dirs; i++) {
		const struct pe_data_directory *dir = (const void *)(optional + first_dir + i * 8);

		/* The certificate table uses a file offset, not a mapped RVA. */
		if (i != 4 && dir->Size && (dir->VirtualAddress >= image->size ||
				      dir->Size > image->size - dir->VirtualAddress))
			return false;
	}
	image->spans[0].end = PAGE_ALIGN(opt->SizeOfHeaders);
	image->count = 1;
	entry = opt->AddressOfEntryPoint;
	for (i = 0; i < file->NumberOfSections; ++i) {
		struct gb_image_span *prev = &image->spans[image->count - 1];
		u32 start = rows[i].VirtualAddress;
		u32 len = rows[i].VirtualSize ?: rows[i].SizeOfRawData;

		if (!len)
			continue;
		if (!IS_ALIGNED(start, opt->SectionAlignment) || start < prev->end ||
		    start >= image->size || len > image->size - start)
			return false;
		if (start != prev->end) {
			prev = &image->spans[image->count++];
			prev->start = start;
		}
		prev->end = PAGE_ALIGN(start + len);
		if (entry >= start && entry - start < min(len, rows[i].SizeOfRawData) &&
		    (rows[i].Characteristics & PE_SCN_MEM_EXECUTE))
			executable_entry = true;
	}
	if (entry) {
		struct vm_area_struct *vma;

		if (!executable_entry)
			return false;
		vma = find_vma(mm, image->base + entry);
		if (!gb_image_vma(vma, image->base + entry) || !(vma->vm_flags & VM_EXEC))
			return false;
	}
	return image->spans[image->count - 1].end > PAGE_ALIGN(opt->SizeOfHeaders);
}

static struct gb_image_watch *gb_watch_image(struct gb_win_proc *wp, unsigned long base,
					    u32 size, const char *path, bool primary)
{
	struct mm_struct *mm = wp->registered_mm;
	struct gb_image_watch *image;
	struct pe_dos_header dos;
	struct gb_image_prefix prefix;
	u64 charge = 0;
	int err;
	u32 nt;
	bool valid;

	if (!mm || mm != current->mm || !IS_ALIGNED(base, PAGE_SIZE) ||
	    base < SZ_64K || base >= TASK_SIZE_MAX || size < PAGE_SIZE ||
	    size > SZ_1G || size > TASK_SIZE_MAX - base)
		return ERR_PTR(-EINVAL);
	image = kzalloc(sizeof(*image), GFP_KERNEL_ACCOUNT);
	if (!image)
		return ERR_PTR(-ENOMEM);
	image->wp = wp;
	image->base = base;
	image->size = size;
	strscpy(image->path, path, sizeof(image->path));
	err = mmu_interval_notifier_insert(&image->interval, mm, base, size, &gb_image_watch_ops);
	if (err) {
		kfree(image);
		return ERR_PTR(err);
	}
	err = -ENOEXEC;
	mmap_read_lock(mm);
	if (!gb_image_extent(mm, image, NULL) ||
	    !gb_image_header_bytes(mm, base, &dos, sizeof(dos), false) ||
	    dos.e_magic != PE_DOS_SIGNATURE)
		goto unlock;
	nt = dos.e_lfanew;
	if (nt < sizeof(dos) || nt > SZ_64K || nt > size - sizeof(prefix) ||
	    !gb_image_header_bytes(mm, base + nt, &prefix, sizeof(prefix), false) ||
	    prefix.signature != PE_NT_SIGNATURE || !prefix.file.NumberOfSections ||
	    (primary && (prefix.file.Machine == 0x14c) != !!(wp->flags & GB_PROC_FLAG_WOW64)) ||
	    prefix.file.NumberOfSections >= ARRAY_SIZE(image->spans))
		goto unlock;
	image->header_len = nt + sizeof(prefix) + prefix.file.SizeOfOptionalHeader +
			    prefix.file.NumberOfSections * sizeof(struct pe_section_header);
	if (image->header_len > size || image->header_len > SZ_128K)
		goto unlock;
	mmap_read_unlock(mm);
	image->header = kvmalloc(image->header_len, GFP_KERNEL_ACCOUNT);
	if (!image->header) {
		err = -ENOMEM;
		goto fail;
	}
	mmap_read_lock(mm);
	valid = !READ_ONCE(image->retired) &&
		gb_image_header_bytes(mm, base, image->header, image->header_len, false) &&
		gb_image_layout(mm, image, nt, &prefix) && gb_image_extent(mm, image, &charge);
	mmap_read_unlock(mm);
	if (valid) {
		gb_image_set_charge(image, charge);
		if (READ_ONCE(image->retired)) /* set before the callback takes the charge away */
			gb_image_set_charge(image, 0);
		return image;
	}
	goto fail;
unlock:
	mmap_read_unlock(mm);
fail:
	gb_unwatch_image(image);
	return ERR_PTR(err);
}

static struct gb_image_watch *gb_watch_main_image(struct gb_win_proc *wp)
{
	struct gb_image_watch *image;

	if (!wp->peb_addr || !wp->image_basename[0])
		return NULL;
	image = gb_watch_image(wp, wp->image_base, wp->image_size, wp->image_path, true);
	return IS_ERR(image) ? NULL : image;
}

static struct gb_win_proc *gb_get_image_process(struct task_struct *task, struct mm_struct *mm)
{
	struct gb_win_proc *wp;
	unsigned long flags;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(task_tgid_vnr(task));
	if (gb_win_proc_matches(wp, task, mm))
		refcount_inc(&wp->refs);
	else
		wp = NULL;
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return wp;
}

static bool gb_image_overlaps(const struct gb_register_image *req, u64 base, u32 size)
{
	if (!size || !req->image_size)
		return false;
	return req->image_base >= base ? req->image_base - base < size :
		base - req->image_base < req->image_size;
}

int gb_nt_register_image(struct file *owner, const struct gb_register_image *req,
			 __u64 __user *cookie_out)
{
	struct gb_image_watch *image, *tmp;
	struct gb_win_proc *wp;
	unsigned long flags;
	u64 cookie = 0;
	u32 count = 0, headers = 0;
	int err = -EEXIST;

	if (!req || req->flags || !req->image_path[0] ||
	    !memchr(req->image_path, '\0', sizeof(req->image_path)))
		return -EINVAL;
	wp = gb_get_image_process(current, current->mm);
	if (!wp)
		return -EPERM;
	if (wp->owner != owner) {
		gb_win_proc_put(wp);
		return -EPERM;
	}
	/* Publish no watch until the caller can receive its cookie. A failed
	 * ioctl never activates this value, even if the output was writable.
	 * Faulting user copies cannot run under the loader or mmap locks.
	 */
	if (cookie_out) {
		cookie = gb_registration_cookie();
		if (put_user(cookie, cookie_out)) {
			gb_win_proc_put(wp);
			return -EFAULT;
		}
	}

	/* One installation at a time bounds even outstanding allocations.
	 * No registry spinlock across header capture or notifier removal.
	 */
	down_write(&wp->image_lock);
	if (gb_image_overlaps(req, wp->image_base, wp->image_size))
		goto out;
	list_for_each_entry_safe(image, tmp, &wp->loader_images, node) {
		if (READ_ONCE(image->retired)) {
			list_del(&image->node);
			gb_unwatch_image(image);
			continue;
		}
		if (gb_image_overlaps(req, image->base, image->size))
			goto out;
		count++;
		headers += image->header_len;
	}
	if (count >= GB_MAX_LOADER_IMAGES || headers >= GB_MAX_LOADER_HEADER_BYTES) {
		err = -ENOSPC;
		goto out;
	}
	image = gb_watch_image(wp, req->image_base, req->image_size, req->image_path, false);
	if (IS_ERR(image)) {
		err = PTR_ERR(image);
		goto out;
	}
	if (image->header_len > GB_MAX_LOADER_HEADER_BYTES - headers) {
		err = -ENOSPC;
		goto drop;
	}
	image->cookie = cookie;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	if (gb_win_proc_find_locked(wp->tgid) != wp ||
	    !gb_win_proc_matches(wp, current, current->mm) || READ_ONCE(image->retired))
		err = -ESTALE;
	else {
		list_add_tail(&image->node, &wp->loader_images);
		err = 0;
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
drop:
	if (err)
		gb_unwatch_image(image);
out:
	up_write(&wp->image_lock);
	gb_win_proc_put(wp);
	return err;
}

static struct gb_image_watch *gb_find_image(struct gb_win_proc *wp, unsigned long addr)
{
	struct gb_image_watch *image = wp->image;

	if (image && addr >= image->base && addr - image->base < image->size)
		return image;
	list_for_each_entry(image, &wp->loader_images, node)
		if (addr >= image->base && addr - image->base < image->size)
			return image;
	return NULL;
}

/* Consume only the matching loader registration. No vm_munmap here: it
 * takes a new mmap write lock and could remove a later occupant. The loader
 * serializes the validation and the exact-length unmap with its VM changes.
 */
int gb_nt_release_image(struct file *owner, const struct gb_release_image *req)
{
	struct mm_struct *mm = current->mm;
	struct gb_win_proc *wp;
	struct gb_image_watch *image;
	unsigned long flags;
	int err = -ESTALE;

	if (!req || req->flags || !req->cookie || !req->image_size ||
	    req->address < req->image_base || req->address - req->image_base >= req->image_size)
		return -EINVAL;
	wp = gb_get_image_process(current, mm);
	if (!wp)
		return -EPERM;
	down_write(&wp->image_lock);
	if (wp->owner != owner || wp->image_base == req->image_base) {
		err = -EPERM;
		goto out;
	}
	image = gb_find_image(wp, req->address);
	if (!image) {
		err = -ENOENT;
		goto out;
	}
	if (image == wp->image || image->base != req->image_base || image->size != req->image_size ||
	    image->cookie != req->cookie || READ_ONCE(image->retired))
		goto out;
	mmap_read_lock(mm);
	if (gb_image_extent(mm, image, NULL) &&
	    gb_image_header_bytes(mm, image->base, image->header, image->header_len, true)) {
		spin_lock_irqsave(&gb_win_proc_lock, flags);
		if (gb_win_proc_find_locked(wp->tgid) == wp && gb_win_proc_matches(wp, current, mm) &&
		    !READ_ONCE(image->retired)) {
			list_del(&image->node);
			err = 0;
		}
		spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	}
	mmap_read_unlock(mm);
	if (!err)
		gb_unwatch_image(image);
out:
	up_write(&wp->image_lock);
	gb_win_proc_put(wp);
	return err;
}

u64 gb_nt_image_commit(struct task_struct *task, struct mm_struct *mm)
{
	struct gb_win_proc *wp = gb_get_image_process(task, mm);
	s64 commit = 0;

	if (wp) {
		commit = atomic64_read(&wp->image_commit);
		gb_win_proc_put(wp);
	}
	return max_t(s64, commit, 0);
}

bool gb_nt_query_registered_image(struct task_struct *task, struct mm_struct *mm,
				  unsigned long addr, struct gb_registered_image_info *out, u64 *commit)
{
	struct gb_image_watch *image;
	struct gb_win_proc *wp;
	struct vm_area_struct *vma;
	unsigned long flags, page = addr & PAGE_MASK;
	u32 i, rva, end = 0;
	u64 charge = 0;
	bool valid = false;

	if (!task || !mm || !out || addr >= TASK_SIZE_MAX)
		return false;
	wp = gb_get_image_process(task, mm);
	if (!wp)
		return false;

	down_read(&wp->image_lock);
	image = gb_find_image(wp, addr);
	if (!image || READ_ONCE(image->retired))
		goto out;
	rva = addr - image->base;
	for (i = 0; i < image->count; i++) {
		if (rva >= image->spans[i].start && rva < image->spans[i].end) {
			end = image->spans[i].end;
			break;
		}
	}
	if (!end)
		goto out;
	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!gb_image_vma(vma, addr) || (commit && !gb_image_extent(mm, image, &charge)) ||
	    !gb_image_header_bytes(mm, image->base, image->header, image->header_len, true))
		goto unlock;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	valid = gb_win_proc_find_locked(wp->tgid) == wp && gb_win_proc_matches(wp, task, mm) &&
		!READ_ONCE(image->retired);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	if (valid) {
		if (commit)
			*commit = charge;
		memset(out, 0, sizeof(*out));
		out->base = image->base;
		out->size = image->size;
		strscpy(out->path, image->path, sizeof(out->path));
		out->basic.BaseAddress = (PVOID)page;
		out->basic.AllocationBase = (PVOID)image->base;
		out->basic.AllocationProtect = 0x80; /* PAGE_EXECUTE_WRITECOPY */
		out->basic.RegionSize = min_t(u64, vma->vm_end, image->base + end) - page;
		out->basic.State = MEM_COMMIT;
		out->basic.Protect = gb_vm_flags_to_nt_protect(vma->vm_flags);
		out->basic.Type = MEM_IMAGE;
	}
unlock:
	mmap_read_unlock(mm);
out:
	up_read(&wp->image_lock);
	gb_win_proc_put(wp);
	return valid;
}
#else
/* Without unmap notifications no anonymous allocation can be identified
 * across calls. Keep normal process registration and ordinary VM queries.
 */
static struct gb_image_watch *gb_watch_main_image(struct gb_win_proc *wp)
{
	return NULL;
}

static void gb_unwatch_images(struct gb_win_proc *wp)
{
}

int gb_nt_register_image(struct file *owner, const struct gb_register_image *req,
			 __u64 __user *cookie_out)
{
	return -EOPNOTSUPP;
}

int gb_nt_release_image(struct file *owner, const struct gb_release_image *req)
{
	return -EOPNOTSUPP;
}

bool gb_nt_query_registered_image(struct task_struct *task, struct mm_struct *mm,
				  unsigned long addr, struct gb_registered_image_info *out, u64 *commit)
{
	return false;
}

u64 gb_nt_image_commit(struct task_struct *task, struct mm_struct *mm)
{
	return 0;
}
#endif

static NTSTATUS NTAPI nt_ZwQueryVirtualMemory(HANDLE proc_handle,
					      PVOID base_addr,
					      ULONG info_class,
					      PVOID mem_info,
					      SIZE_T mem_info_len,
					      PSIZE_T ret_len)
{
	struct gb_section_vm_reply reply;
	struct task_struct *task = NULL;
	PEPROCESS proc = NULL;
	const char *reason = "target";
	const u64 args[] = {
		(uintptr_t)proc_handle, (uintptr_t)base_addr, info_class,
		(uintptr_t)mem_info, mem_info_len,
	};
	NTSTATUS st;

	/* Resolve kernel and driver handles here, including the APC process
	 * of an attached worker. Nt's handle path remains user-only.
	 */
	st = gb_vm_reference_process(proc_handle, GB_VM_QUERY, &proc);
	if (!NT_SUCCESS(st))
		goto out;
	task = gb_ps_get_task(proc);
	if (!task) {
		st = STATUS_PROCESS_IS_TERMINATING;
		goto out;
	}
	reason = "query";
	st = gb_section_query_vm(task, args, &reply);
	gb_uac_restore_if_active();
	if (reply.bytes && ret_len && !NT_SUCCESS(gb_vm_store(ret_len, &reply.bytes, sizeof(reply.bytes)))) {
		reason = "length";
		st = STATUS_ACCESS_VIOLATION;
	} else if (NT_SUCCESS(st)) {
		reason = "output";
		st = gb_vm_store(mem_info, &reply.data, reply.bytes);
	}
out:
	if (unlikely(gb_trace_nt) && info_class)
		pr_info("glassbone[trace]: ZwQueryVirtualMemory(class=%u) -> st=0x%08x\n",
			info_class, (u32)st);
	gb_trace_image_failure("ZwQueryVirtualMemory", info_class, task, st, reason);
	if (task)
		put_task_struct(task);
	if (proc)
		gb_ps_dereference(proc);
	return st;
}

static PDEVICE_OBJECT gb_dev_iface_lookup_device(const char *link_name);

/* The caller owns the returned File reference. Its device pointer remains
 * valid without holding the registry lock across any driver call.
 */
static NTSTATUS gb_open_driver_file(const char *name, ACCESS_MASK access, ULONG share,
				    ULONG options, ULONG disposition, ULONG attrs,
				    PVOID *file, PDEVICE_OBJECT *device)
{
	PDEVICE_OBJECT top = gb_dev_iface_lookup_device(name);
	NTSTATUS st;

	*file = NULL;
	*device = NULL;
	if (!top) {
		PDEVICE_OBJECT base = gb_host_reference_device(name);

		if (!base)
			return STATUS_OBJECT_NAME_NOT_FOUND;
		top = gb_host_reference_stack(base, false);
		gb_ob_dereference(base);
		if (!top)
			return STATUS_NO_SUCH_DEVICE;
	}
	st = gb_file_new_device(top, name, access, share, options, disposition, attrs, file);
	if (NT_SUCCESS(st))
		*device = top;
	gb_ob_dereference(top);
	return st;
}

/* An expired wait drops the caller's reference, never the driver's. A late
 * completion has no pointers to the caller's buffers, status block or stack.
 */
static DEFINE_SPINLOCK(gb_request_lock);
static LIST_HEAD(gb_pending_requests);

static void gb_request_release_work(struct work_struct *work)
{
	struct gb_driver_request *request = container_of(work, struct gb_driver_request,
							 release_work);
	request->release(request);
}

void gb_driver_request_put(struct gb_driver_request *request)
{
	if (!refcount_dec_and_test(&request->refs))
		return;
	if (request->release_sleeps && gb_work_wq) {
		INIT_WORK(&request->release_work, gb_request_release_work);
		queue_work(gb_work_wq, &request->release_work);
		return;
	}
	if (request->abandoned_create) {
		NTSTATUS st = request->abandoned_create->IoStatus.Status;

		/* A successful late CREATE has no published handle. Run the
		 * matching cleanup at passive level, outside the completion
		 * callback and any host locks, while the driver is still pinned.
		 */
		if (NT_SUCCESS(st) && st != STATUS_PENDING && st != STATUS_TIMEOUT && gb_work_wq) {
			INIT_WORK(&request->release_work, gb_request_release_work);
			queue_work(gb_work_wq, &request->release_work);
			return;
		}
		request->abandoned_create = NULL;
	}
	request->release(request);
}

/* A driver may complete inline before returning STATUS_PENDING. A synchronous
 * rejection without IoCompleteRequest must release the very same reference.
 */
static void gb_request_finish(struct gb_driver_request *request)
{
	unsigned long flags;
	bool pending;

	spin_lock_irqsave(&gb_request_lock, flags);
	pending = !list_empty(&request->pending);
	if (pending)
		list_del_init(&request->pending);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	if (pending) {
		complete(&request->done);
		gb_driver_request_put(request);
	}
}

static NTSTATUS NTAPI gb_request_complete(PDEVICE_OBJECT device, PIRP irp, PVOID ctx)
{
	(void)device;
	(void)irp;
	gb_request_finish(ctx);
	return STATUS_MORE_PROCESSING_REQUIRED;
}

NTSTATUS gb_driver_request_send(struct gb_driver_request *request, PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation - 1;
	unsigned long flags;
	NTSTATUS st;

	init_completion(&request->done);
	irp->IoStatus.Status = STATUS_PENDING;
	sl->CompletionRoutine = (PVOID)gb_request_complete;
	sl->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	sl->Context = request;
	refcount_inc(&request->refs);
	spin_lock_irqsave(&gb_request_lock, flags);
	list_add_tail(&request->pending, &gb_pending_requests);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	st = gb_nt_call_driver(device, irp);
	if (st != STATUS_PENDING)
		gb_request_finish(request);
	return st;
}

NTSTATUS gb_driver_request_wait(struct gb_driver_request *request, PDEVICE_OBJECT device,
				PIRP irp, bool *host_completed)
{
	bool create = irp->Tail.CurrentStackLocation[-1].MajorFunction == IRP_MJ_CREATE;
	NTSTATUS st = gb_driver_request_send(request, device, irp);
	long waited;

	if (host_completed) {
		waited = wait_for_completion_interruptible_timeout(&request->done,
								 msecs_to_jiffies(15000));
		*host_completed = waited > 0;
	} else {
		waited = wait_for_completion_timeout(&request->done, msecs_to_jiffies(5000));
	}
	if (waited <= 0 && create)
		request->abandoned_create = irp;
	if (waited < 0)
		return STATUS_CANCELLED;
	if (!waited)
		return (NTSTATUS)0xc00000b5L; /* STATUS_IO_TIMEOUT */
	if (NT_SUCCESS(st) && irp->IoStatus.Status != STATUS_PENDING)
		st = irp->IoStatus.Status;
	if (st == STATUS_TIMEOUT)
		return (NTSTATUS)0xc00000b5L;
	return st == STATUS_PENDING ? STATUS_INVALID_DEVICE_REQUEST : st;
}

/* All driver workers and images are gone at final module teardown. */
static void gb_driver_requests_drain(void)
{
	struct gb_driver_request *request, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&gb_request_lock, flags);
	list_splice_init(&gb_pending_requests, &dead);
	spin_unlock_irqrestore(&gb_request_lock, flags);
	list_for_each_entry_safe(request, tmp, &dead, pending) {
		list_del_init(&request->pending);
		request->abandoned_create = NULL;
		gb_driver_request_put(request);
	}
}

struct gb_zw_device_io {
	struct gb_driver_request request;
	PVOID file;
	PDEVICE_OBJECT device;
	PIRP irp;
	PMDL mdl;
	void *input, *output;
};

static void gb_zw_io_release(struct gb_driver_request *request)
{
	struct gb_zw_device_io *io = container_of(request, struct gb_zw_device_io, request);

	if (request->abandoned_create) {
		gb_file_device_opened(io->file);
		if (gb_file_begin_cleanup(io->file))
			gb_zw_file_end(io->file, IRP_MJ_CLEANUP);
	}
	if (io->mdl)
		nt_IoFreeMdl(io->mdl);
	kvfree(io->input);
	kvfree(io->output);
	gb_nt_free_irp(io->irp);
	gb_ob_dereference(io->file);
	gb_ob_dereference(io->device);
	gb_host_release_request(&request->owner);
	kfree(io);
}

static NTSTATUS gb_zw_driver_request(PDEVICE_OBJECT device, PVOID file, PIO_STATUS_BLOCK iosb,
				     u8 major, ULONG code, PVOID in, ULONG in_len,
				     PVOID out, ULONG out_len)
{
	struct gb_zw_device_io *io;
	PIO_STACK_LOCATION sl;
	PIRP irp;
	ULONG method = code & 3;
	size_t size = method ? in_len : max(in_len, out_len);
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	ULONG_PTR bytes = 0;

	if ((in_len && !in) || (out_len && !out) ||
	    in_len > SZ_32M || out_len > SZ_32M) {
		st = STATUS_INVALID_PARAMETER;
		goto result;
	}
	io = kzalloc(sizeof(*io), GFP_KERNEL);
	if (!io)
		goto result;
	refcount_set(&io->request.refs, 1);
	io->request.release = gb_zw_io_release;
	gb_ob_reference(file);
	gb_ob_reference(device);
	io->file = file;
	io->device = device;
	if (!gb_host_claim_request(device, &io->request.owner)) {
		st = STATUS_NO_SUCH_DEVICE;
		goto release;
	}
	irp = io->irp = gb_nt_alloc_irp(device->StackSize);
	if (!irp)
		goto release;
	irp->RequestorMode = KernelMode;
	irp->Tail.OriginalFileObject = file;
	sl = irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = major;
	sl->FileObject = file;
	if (major == IRP_MJ_CREATE)
		gb_file_prepare_create(file, sl);
	if (major == IRP_MJ_DEVICE_CONTROL) {
		/* Use request-owned memory, independent of the dispatching driver's
		 * pool. Only the waiting caller may copy a successful result back.
		 */
		if (size) {
			io->input = kvzalloc(size, GFP_KERNEL);
			if (!io->input)
				goto release;
			if (in_len)
				memcpy(io->input, in, in_len);
		}
		if (method && out_len) {
			io->output = kvzalloc(out_len, GFP_KERNEL);
			if (!io->output)
				goto release;
			if (method == 1) /* METHOD_IN_DIRECT */
				memcpy(io->output, out, out_len);
		}
		sl->Parameters.DeviceIoControl.IoControlCode = code;
		sl->Parameters.DeviceIoControl.InputBufferLength = in_len;
		sl->Parameters.DeviceIoControl.OutputBufferLength = out_len;
		irp->UserBuffer = method ? io->output : io->input;
		if (method == 3) {
			sl->Parameters.DeviceIoControl.Type3InputBuffer = io->input;
		} else {
			irp->AssociatedIrp.SystemBuffer = io->input;
			if (!method)
				irp->Flags |= 0x10U | (out_len ? 0x40U : 0);
			else if (out_len) {
				io->mdl = nt_IoAllocateMdl(io->output, out_len, 0, 0, irp);
				if (!io->mdl)
					goto release;
				io->mdl->MdlFlags |= MDL_PAGES_LOCKED;
			}
		}
	}
	st = gb_driver_request_wait(&io->request, device, irp, NULL);
	if (NT_SUCCESS(st)) {
		bytes = irp->IoStatus.Information;
		if (major == IRP_MJ_DEVICE_CONTROL && method != 1 && bytes) {
			bytes = min_t(ULONG_PTR, bytes, out_len);
			if (bytes)
				memcpy(out, method ? io->output : io->input, bytes);
		}
	}
release:
	gb_driver_request_put(&io->request);
result:
	if (iosb) {
		iosb->Status = st;
		iosb->Information = bytes;
	}
	return st;
}

/* CLEANUP follows removal of the sole kernel handle. CLOSE waits for every
 * outstanding File reference, including any late IRP, to be released.
 */
static NTSTATUS gb_zw_file_end(PVOID file, u8 major)
{
	PDEVICE_OBJECT device = gb_file_open_device(file);
	PDEVICE_OBJECT top = device ? gb_host_reference_stack(device, false) : NULL;
	NTSTATUS st = STATUS_NO_SUCH_DEVICE;

	if (top) {
		st = gb_zw_driver_request(top, file, NULL, major, 0, NULL, 0, NULL, 0);
		gb_ob_dereference(top);
	}
	if (!NT_SUCCESS(st) && unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: driver file major=0x%x status=0x%08x\n", major, (u32)st);
	return st;
}

void gb_nt_device_file_cleanup(PVOID file)
{
	if (gb_file_begin_cleanup(file))
		gb_zw_file_end(file, IRP_MJ_CLEANUP);
}

void gb_nt_last_device_file_reference(PVOID file)
{
	if (!gb_file_open_device(file))
		return;
	/* A pointer-only open has no handle to retire. Re-arm the final
	 * reference before CLEANUP so a pending cleanup delays CLOSE too.
	 */
	if (gb_file_begin_cleanup(file)) {
		gb_ob_on_last_release(file, gb_nt_last_device_file_reference);
		gb_zw_file_end(file, IRP_MJ_CLEANUP);
		return;
	}
	gb_zw_file_end(file, IRP_MJ_CLOSE);
}

/* Consume the private File on failure. Publish it only after the driver's
 * actual CREATE accepts the open, for both handle and pointer callers.
 */
static NTSTATUS gb_create_driver_file(PDEVICE_OBJECT top, PVOID file, PIO_STATUS_BLOCK iosb)
{
	NTSTATUS st = gb_zw_driver_request(top, file, iosb, IRP_MJ_CREATE, 0, NULL, 0, NULL, 0);

	if (NT_SUCCESS(st))
		gb_file_device_opened(file);
	else
		gb_ob_dereference(file);
	return st;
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
	char nt_path[GLASSBONE_MAX_WIN_PATH];
	char linux_path[GLASSBONE_MAX_WIN_PATH];
	struct file *filp;
	HANDLE h;
	int open_flags = O_RDWR;
	NTSTATUS st;

	(void)alloc_size;
	(void)ea_buf;
	(void)ea_len;

	if (!file_handle || !obj_attr || !obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	*file_handle = NULL;

	st = gb_file_create_kernel(file_handle, desired_access, obj_attr, iosb, file_attr, share_access,
				   create_disp, create_opts);
	if (st == STATUS_SUCCESS || st == STATUS_SHARING_VIOLATION || st == STATUS_DELETE_PENDING)
		return st;

	if (gb_utf16_to_ascii(obj_attr->ObjectName, nt_path, sizeof(nt_path)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	/* Open registered device interfaces (\??\...) and NT device objects (\Device\...) */
	{
		PDEVICE_OBJECT top;
		PVOID fo;
		NTSTATUS open = gb_open_driver_file(nt_path, desired_access, share_access,
						   create_opts, create_disp, file_attr, &fo, &top);

		if (open != STATUS_OBJECT_NAME_NOT_FOUND && !NT_SUCCESS(open))
			return open;
		if (NT_SUCCESS(open)) {
			NTSTATUS st = gb_create_driver_file(top, fo, iosb);

			if (!NT_SUCCESS(st))
				return st;
			h = gb_khandle_alloc(GB_KHND_DEVFILE, fo, NULL, NULL,
					     gb_ob_map_object_access(fo, desired_access));
			if (!h) {
				if (gb_file_begin_cleanup(fo))
					gb_zw_file_end(fo, IRP_MJ_CLEANUP);
				gb_ob_dereference(fo);
				if (iosb) {
					iosb->Status = STATUS_INSUFFICIENT_RESOURCES;
					iosb->Information = 0;
				}
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			*file_handle = h;
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ZwCreateFile opened driver device\n");
			return st;
		}
	}

	gb_nt_path_to_linux(nt_path, linux_path, sizeof(linux_path));
	if (create_disp == 0 || create_disp == 2 || create_disp == 3 || create_disp == 5)
		open_flags |= O_CREAT;
	if (create_disp == 0 || create_disp == 5)
		open_flags |= O_TRUNC;

	filp = gb_open_nt_file(linux_path, open_flags);
	if (IS_ERR(filp)) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: ZwCreateFile('%s' -> '%s') -> NOT_FOUND (%ld)\n",
				nt_path, linux_path, PTR_ERR(filp));
		if (iosb) {
			iosb->Status = STATUS_OBJECT_NAME_NOT_FOUND;
			iosb->Information = 0;
		}
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	h = gb_khandle_alloc(GB_KHND_FILE, NULL, filp, NULL, 0);
	if (!h) {
		filp_close(filp, NULL);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	{
		struct gb_khandle_entry *fent;
		unsigned long fflags;
		const char *np = nt_path;

		spin_lock_irqsave(&gb_khandle_lock, fflags);
		fent = gb_khandle_find_locked(h);
		if (fent) {
			if (strncasecmp(np, "\\??\\C:\\", 7) == 0)
				snprintf(fent->nt_path, sizeof(fent->nt_path),
					 "\\Device\\HarddiskVolume1\\%s", np + 7);
			else if (strncasecmp(np, "\\SystemRoot\\", 12) == 0)
				snprintf(fent->nt_path, sizeof(fent->nt_path),
					 "\\Device\\HarddiskVolume1\\Windows\\%s", np + 12);
			else
				strscpy(fent->nt_path, np, sizeof(fent->nt_path));
		}
		spin_unlock_irqrestore(&gb_khandle_lock, fflags);
	}

	*file_handle = h;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 1; /* FILE_OPENED */
	}
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ZwCreateFile('%s' -> '%s') -> OK h=%px\n",
			nt_path, linux_path, h);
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
	PVOID dev_fo = NULL;
	unsigned long flags;
	loff_t pos;
	ssize_t nread;

	(void)key;

	if (!buffer && length > 0)
		return STATUS_INVALID_PARAMETER;
	{
		NTSTATUS fst = gb_file_read_kernel(file_handle, iosb, buffer, length, byte_offset);

		if (fst != STATUS_INVALID_HANDLE)
			return fst;
	}

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	else if (ent && ent->kind == GB_KHND_DEVFILE && ent->object) {
		dev_fo = ent->object;
		gb_ob_reference(dev_fo);
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (dev_fo) {
		PDEVICE_OBJECT dobj = gb_file_open_device(dev_fo);
		NTSTATUS st = STATUS_NOT_SUPPORTED;

		if (dobj && gb_input_is_device(dobj))
			st = gb_input_read_file(dobj, dev_fo, event, apc_routine,
						apc_context, iosb, buffer, length,
						__builtin_return_address(0));
		gb_ob_dereference(dev_fo);
		return st;
	}

	if (!filp)
		return STATUS_INVALID_HANDLE;
	if (!(filp->f_mode & (FMODE_READ | FMODE_CAN_READ))) {
		fput(filp);
		if (iosb) {
			iosb->Status = STATUS_ACCESS_DENIED;
			iosb->Information = 0;
		}
		return STATUS_ACCESS_DENIED;
	}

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
	{
		NTSTATUS fst = gb_file_write_kernel(file_handle, iosb, buffer, length, byte_offset);

		if (fst != STATUS_INVALID_HANDLE)
			return fst;
	}

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (!filp)
		return STATUS_INVALID_HANDLE;
	if (!(filp->f_mode & (FMODE_WRITE | FMODE_CAN_WRITE))) {
		fput(filp);
		if (iosb) {
			iosb->Status = STATUS_ACCESS_DENIED;
			iosb->Information = 0;
		}
		return STATUS_ACCESS_DENIED;
	}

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

	h = gb_khandle_alloc(GB_KHND_REGKEY, NULL, NULL, rk, 0);
	if (!h) {
		kfree(rk);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	*key_handle = h;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ZwOpenKey('%s') -> h=%px\n", rk->path, h);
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
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ZwQueryValueKey(h=%px, val='%s', class=%u)\n",
			key_handle, vname, info_class);

	if (strcasecmp(vname, "CurrentBuild") == 0 ||
	    strcasecmp(vname, "CurrentBuildNumber") == 0) {
		char build[8];

		scnprintf(build, sizeof(build), "%u", READ_ONCE(gb_nt_build_number) & 0xffff);
		n = gb_ascii_to_utf16(build, wval, ARRAY_SIZE(wval));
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
	NTSTATUS st = gb_host_register_device(drv_obj, dev_ext_size, dev_name,
					      dev_type, dev_chars, exclusive, out_dev);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoCreateDevice(ext=%u, type=0x%x) -> 0x%08x\n",
			dev_ext_size, dev_type, (u32)st);
	return st;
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

	while (irp->CurrentLocation <= irp->StackCount) {
		PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation;
		uint8_t ctrl = sl ? sl->Control : 0;
		PVOID cb = sl ? sl->CompletionRoutine : NULL;
		PVOID ctx = sl ? sl->Context : NULL;
		PDEVICE_OBJECT dev;

		irp->PendingReturned = (ctrl & SL_PENDING_RETURNED) ? 1 : 0;
		if (sl) {
			sl->Control = 0;
			sl->CompletionRoutine = NULL;
			sl->Context = NULL;
		}
		irp->CurrentLocation++;
		irp->Tail.CurrentStackLocation++;

		dev = (irp->CurrentLocation <= irp->StackCount)
			? irp->Tail.CurrentStackLocation->DeviceObject
			: NULL;

		if (cb) {
			bool call = false;

			if (NT_SUCCESS(irp->IoStatus.Status) && (ctrl & SL_INVOKE_ON_SUCCESS))
				call = true;
			else if (!NT_SUCCESS(irp->IoStatus.Status) && (ctrl & SL_INVOKE_ON_ERROR))
				call = true;
			else if (irp->Cancel && (ctrl & SL_INVOKE_ON_CANCEL))
				call = true;
			if (call) {
				struct gb_driver_scope scope;
				NTSTATUS cst;

				if (!gb_driver_callback_enter(&scope, cb))
					continue;
				cst = (NTSTATUS)gb_win64_call3(
					cb,
					(u64)(uintptr_t)dev,
					(u64)(uintptr_t)irp,
					(u64)(uintptr_t)ctx);
				gb_driver_scope_leave(&scope);
				if (cst == (NTSTATUS)0xC0000016L)
					return;
			}
		}
	}

	if (irp->UserIosb)
		*irp->UserIosb = irp->IoStatus;
	if ((irp->Flags & 0x00000010U /* IRP_BUFFERED_IO */) &&
	    (irp->Flags & 0x00000040U /* IRP_INPUT_OPERATION */) &&
	    irp->UserBuffer && irp->AssociatedIrp.SystemBuffer &&
	    NT_SUCCESS(irp->IoStatus.Status) && irp->IoStatus.Information > 0) {
		size_t copy_len = (size_t)irp->IoStatus.Information;

		if (irp->StackCount > 0) {
			PIO_STACK_LOCATION top_sl =
				(PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP)) +
				(irp->StackCount - 1);
			if (top_sl->MajorFunction == IRP_MJ_DEVICE_CONTROL ||
			    top_sl->MajorFunction == IRP_MJ_INTERNAL_DEVICE_CONTROL) {
				size_t max_out = top_sl->Parameters.DeviceIoControl.OutputBufferLength;
				if (copy_len > max_out)
					copy_len = max_out;
			} else if (top_sl->MajorFunction == IRP_MJ_READ) {
				size_t max_out = top_sl->Parameters.ReadWrite.Length;
				if (copy_len > max_out)
					copy_len = max_out;
			}
		}
		if (copy_len > 0)
			memcpy(irp->UserBuffer, irp->AssociatedIrp.SystemBuffer, copy_len);
	}
	if ((irp->Flags & 0x00000020U /* IRP_DEALLOCATE_BUFFER */) &&
	    irp->AssociatedIrp.SystemBuffer) {
		nt_ExFreePool(irp->AssociatedIrp.SystemBuffer);
		irp->AssociatedIrp.SystemBuffer = NULL;
	}
	if ((irp->Flags & 0x00000080U /* GB_IRP_FREE_MDL */) && irp->MdlAddress) {
		nt_IoFreeMdl(irp->MdlAddress);
		irp->MdlAddress = NULL;
	}
	if (irp->UserEvent)
		nt_KeSetEvent(irp->UserEvent, 0, 0);
}

void gb_nt_complete_irp(PIRP irp)
{
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
}

void gb_nt_complete_request(PIRP irp, CCHAR priority_boost)
{
	nt_IoCompleteRequest(irp, priority_boost);
}

static PEPROCESS NTAPI nt_IoGetCurrentProcess(void)
{
	return gb_ps_current_process();
}

static NTSTATUS NTAPI nt_IoCreateDriver(PUNICODE_STRING driver_name,
					PDRIVER_INITIALIZE init_fn)
{
	return gb_host_create_driver(driver_name, init_fn);
}

static NTSTATUS NTAPI nt_IoGetDeviceObjectPointer(PUNICODE_STRING obj_name,
						  ACCESS_MASK desired_access,
						  PVOID *out_file_obj,
						  PDEVICE_OBJECT *out_dev_obj);

/* Real Device Interface registry (IoRegisterDeviceInterface / IoSetDeviceInterfaceState / IoGetDeviceInterfaces) */
struct gb_dev_iface_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PDEVICE_OBJECT           pdo;
	GUID                     guid;
	bool                     enabled;
	char                     link[GLASSBONE_MAX_NAME];
};

static DEFINE_SPINLOCK(gb_dev_iface_lock);
static LIST_HEAD(gb_dev_ifaces);
static atomic_t gb_dev_iface_seq = ATOMIC_INIT(1);

/* Real PnP Notification registry (IoRegisterPlugPlayNotification / IoUnregisterPlugPlayNotification) */
#define GB_PNP_EVENT_CAT_HW_PROFILE    1U
#define GB_PNP_EVENT_CAT_DEV_IFACE     2U
#define GB_PNP_EVENT_CAT_TARGET_DEVICE 3U
#define GB_PNPNOTIFY_INCLUDE_EXISTING  0x00000001U

struct gb_dev_iface_change_notif {
	USHORT          Version;
	USHORT          Size;
	GUID            Event;
	GUID            InterfaceClassGuid;
	u32             _pad;
	PUNICODE_STRING SymbolicLinkName;
};

static const GUID gb_guid_dev_iface_arrival = {
	0xcb3a4004U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

static const GUID gb_guid_dev_iface_removal = {
	0xcb3a4005U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

struct gb_pnp_notif_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	ULONG                    cat;
	GUID                     guid;
	PVOID                    target;
	PVOID                    cb_fn;
	PVOID                    ctx;
};

static DEFINE_SPINLOCK(gb_pnp_notif_lock);
static LIST_HEAD(gb_pnp_notifs);

static void gb_pnp_deliver_dev_iface_notif(PVOID cb_fn, PVOID ctx,
					   const GUID *iface_guid,
					   const char *link_a, bool arrival)
{
	struct gb_dev_iface_change_notif notif;
	UNICODE_STRING link_us;
	WCHAR *link_w;
	int nchars;
	NTSTATUS cst;

	if (!cb_fn || !iface_guid || !link_a || !link_a[0])
		return;
	link_w = kmalloc(GLASSBONE_MAX_NAME * sizeof(WCHAR), GFP_KERNEL);
	if (!link_w)
		return;
	nchars = gb_ascii_to_utf16(link_a, link_w, GLASSBONE_MAX_NAME);
	if (nchars < 0)
		nchars = 0;
	link_us.Buffer = link_w;
	link_us.Length = (USHORT)((size_t)nchars * sizeof(WCHAR));
	link_us.MaximumLength = (USHORT)(((size_t)nchars + 1) * sizeof(WCHAR));

	memset(&notif, 0, sizeof(notif));
	notif.Version = 1;
	notif.Size = sizeof(notif);
	notif.Event = arrival ? gb_guid_dev_iface_arrival : gb_guid_dev_iface_removal;
	notif.InterfaceClassGuid = *iface_guid;
	notif.SymbolicLinkName = &link_us;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PnP DevIface %s -> cb=%px guid=%08x-%04x-%04x link='%s'\n",
			arrival ? "ARRIVAL" : "REMOVAL", cb_fn,
			iface_guid->Data1, iface_guid->Data2, iface_guid->Data3, link_a);

	cst = (NTSTATUS)gb_win64_call2_catch(cb_fn, (u64)(uintptr_t)&notif, (u64)(uintptr_t)ctx);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PnP DevIface cb=%px -> 0x%08x\n", cb_fn, (u32)cst);

	kfree(link_w);
}

static const char *gb_pnp_strip_dos_prefix(const char *link)
{
	if (!link)
		return "";
	if (strncasecmp(link, "\\GLOBAL??\\", 10) == 0)
		return link + 10;
	if ((link[0] == '\\' && link[1] == '?' && link[2] == '?' && link[3] == '\\') ||
	    (link[0] == '\\' && link[1] == '\\' && link[2] == '?' && link[3] == '\\'))
		return link + 4;
	return link;
}

static bool gb_pnp_iface_link_eq(const char *a, const char *b)
{
	if (!a || !b || !a[0] || !b[0])
		return false;
	return strcasecmp(gb_pnp_strip_dos_prefix(a), gb_pnp_strip_dos_prefix(b)) == 0;
}

static PDEVICE_OBJECT gb_dev_iface_lookup_device(const char *link_name)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;

	if (!link_name || !link_name[0])
		return NULL;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (ent->enabled && gb_pnp_iface_link_eq(ent->link, link_name)) {
			pdo = gb_host_reference_stack(ent->pdo, false);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	return pdo;
}

NTSTATUS gb_dev_iface_register_builtin(PDEVICE_OBJECT pdo, const GUID *guid,
				       const char *link_name)
{
	struct gb_dev_iface_entry *ent;
	unsigned long flags;

	if (!pdo || !guid || !link_name || !link_name[0])
		return STATUS_INVALID_PARAMETER;
	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	ent->owner = NULL;
	ent->pdo = pdo;
	ent->guid = *guid;
	ent->enabled = true;
	strscpy(ent->link, link_name, sizeof(ent->link));

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_add_tail(&ent->list, &gb_dev_ifaces);
	gb_cmnotify_interface(&ent->guid, ent->link, true);
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	return STATUS_SUCCESS;
}

/* Called once per removed entry with gb_dev_iface_lock held. An explicit
 * disable already emitted the removal, so teardown must not send it again.
 */
static void gb_dev_iface_remove_locked(struct gb_dev_iface_entry *ent)
{
	list_del(&ent->list);
	if (ent->enabled)
		gb_cmnotify_interface(&ent->guid, ent->link, false);
	kfree(ent);
}

static void gb_pnp_props_remove_pdo(PDEVICE_OBJECT pdo);

void gb_dev_iface_unregister_pdo(PDEVICE_OBJECT pdo)
{
	struct gb_dev_iface_entry *ent, *tmp;
	unsigned long flags;

	if (!pdo)
		return;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry_safe(ent, tmp, &gb_dev_ifaces, list) {
		if (ent->pdo == pdo)
			gb_dev_iface_remove_locked(ent);
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	gb_pnp_props_remove_pdo(pdo);
}

/* The File keeps the device. The caller owns a reference to the File. */
NTSTATUS gb_nt_open_device(const char *name, ACCESS_MASK access, PVOID *out_file, PDEVICE_OBJECT *out_device)
{
	PDEVICE_OBJECT top;
	PVOID file;
	NTSTATUS st = gb_open_driver_file(name, access, 3, 0, 1, 0, &file, &top);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_create_driver_file(top, file, NULL);
	if (NT_SUCCESS(st)) {
		*out_file = file;
		*out_device = top;
	}
	return st;
}

static NTSTATUS NTAPI nt_IoGetDeviceObjectPointer(PUNICODE_STRING obj_name,
						  ACCESS_MASK desired_access,
						  PVOID *out_file_obj,
						  PDEVICE_OBJECT *out_dev_obj)
{
	char name_a[GLASSBONE_MAX_NAME];

	if (!obj_name || !out_dev_obj || !out_file_obj)
		return STATUS_INVALID_PARAMETER;
	*out_file_obj = NULL;
	*out_dev_obj = NULL;
	if (gb_utf16_to_ascii(obj_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	return gb_nt_open_device(name_a, desired_access, out_file_obj, out_dev_obj);
}

static NTSTATUS NTAPI nt_IoValidateDeviceIoControlAccess(PIRP irp, ULONG required_access)
{
	(void)irp;
	(void)required_access;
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
	void *fn = gb_resolve_nt_export("fltmgr.sys", routine_name, NULL);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: FltGetRoutineAddress('%s') -> %px%s\n",
			routine_name ? routine_name : "<null>", fn, fn ? "" : " [MISSING]");
	return fn;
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

/* ---------------- Compiler / CRT Helpers ---------------- */

static void NTAPI nt_security_check_cookie(ULONG_PTR cookie)
{
	(void)cookie;
}

static void NTAPI nt_chkstk(void)
{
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
		int prec = -1;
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
		while (*fmt == '-' || *fmt == '+' || *fmt == ' ' || *fmt == '#' || *fmt == '0') {
			if (*fmt == '0')
				pad = '0';
			fmt++;
		}
		if (*fmt == '*') {
			width = __builtin_va_arg(ap, int);
			if (width < 0)
				width = -width;
			fmt++;
		} else {
			while (*fmt >= '0' && *fmt <= '9') {
				width = width * 10 + (*fmt - '0');
				fmt++;
			}
		}
		if (*fmt == '.') {
			fmt++;
			if (*fmt == '*') {
				prec = __builtin_va_arg(ap, int);
				if (prec < 0)
					prec = -1;
				fmt++;
			} else {
				prec = 0;
				while (*fmt >= '0' && *fmt <= '9') {
					prec = prec * 10 + (*fmt - '0');
					fmt++;
				}
			}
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
		} else if (*fmt == 'I' && fmt[1] == '3' && fmt[2] == '2') {
			lmod = 0;
			fmt += 3;
		} else if (*fmt == 'I' || *fmt == 'z' || *fmt == 't' || *fmt == 'j') {
			lmod = 2;
			fmt++;
		} else if (*fmt == 'w') {
			fmt++;
		} else {
			while (*fmt == 'l') {
				lmod++;
				fmt++;
			}
			while (*fmt == 'h') {
				hmod = true;
				fmt++;
			}
		}

		switch (*fmt++) {
		case 's': {
			if (hmod) {
				const char *s = __builtin_va_arg(ap, const char *);

				if (!s) {
					wbuf_append_astr(out, cap, &pos, "(null)");
				} else if (prec >= 0) {
					int rem = prec;

					while (*s && rem > 0) {
						wbuf_append_ch(out, cap, &pos, (WCHAR)(unsigned char)*s++);
						rem--;
					}
				} else {
					wbuf_append_astr(out, cap, &pos, s);
				}
			} else {
				const WCHAR *ws = __builtin_va_arg(ap, const WCHAR *);

				if (!ws) {
					wbuf_append_astr(out, cap, &pos, "(null)");
				} else if (prec >= 0) {
					int rem = prec;

					while (*ws && rem > 0) {
						wbuf_append_ch(out, cap, &pos, *ws++);
						rem--;
					}
				} else {
					wbuf_append_wstr(out, cap, &pos, ws);
				}
			}
			break;
		}
		case 'S': {
			const char *s = __builtin_va_arg(ap, const char *);

			if (!s) {
				wbuf_append_astr(out, cap, &pos, "(null)");
			} else if (prec >= 0) {
				int rem = prec;

				while (*s && rem > 0) {
					wbuf_append_ch(out, cap, &pos, (WCHAR)(unsigned char)*s++);
					rem--;
				}
			} else {
				wbuf_append_astr(out, cap, &pos, s);
			}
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
		WCHAR c1 = gb_upcase_ascii(s1[i]);
		WCHAR c2 = gb_upcase_ascii(s2[i]);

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

static SIZE_T NTAPI nt_wcsnlen(const WCHAR *s, SIZE_T max_len)
{
	SIZE_T n = 0;

	if (!s)
		return 0;
	while (n < max_len && s[n])
		n++;
	return n;
}

static WCHAR *NTAPI nt_wcscat(WCHAR *dst, const WCHAR *src)
{
	SIZE_T dlen;

	if (!dst || !src)
		return dst;
	dlen = nt_wcslen(dst);
	nt_wcscpy(dst + dlen, src);
	return dst;
}

static WCHAR *NTAPI nt_wcsncat(WCHAR *dst, const WCHAR *src, SIZE_T n)
{
	SIZE_T dlen, i = 0;

	if (!dst || !src)
		return dst;
	dlen = nt_wcslen(dst);
	while (i < n && src[i]) {
		dst[dlen + i] = src[i];
		i++;
	}
	dst[dlen + i] = 0;
	return dst;
}

static int NTAPI nt_wcscpy_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src)
{
	SIZE_T slen;

	if (!dst || dst_elems == 0)
		return 22; /* EINVAL */
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	slen = nt_wcslen(src);
	if (slen >= dst_elems) {
		dst[0] = 0;
		return 34; /* ERANGE */
	}
	memcpy(dst, src, (slen + 1) * sizeof(WCHAR));
	return 0;
}

static int NTAPI nt_wcsncpy_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src, SIZE_T count)
{
	SIZE_T slen, copy_n;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	if (count == (SIZE_T)-1) { /* _TRUNCATE */
		slen = nt_wcsnlen(src, dst_elems - 1);
		memcpy(dst, src, slen * sizeof(WCHAR));
		dst[slen] = 0;
		return (src[slen] != 0) ? 80 : 0; /* STRUNCATE or 0 */
	}
	slen = nt_wcsnlen(src, count);
	copy_n = slen;
	if (copy_n >= dst_elems) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst, src, copy_n * sizeof(WCHAR));
	dst[copy_n] = 0;
	return 0;
}

static int NTAPI nt_wcscat_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src)
{
	SIZE_T dlen, slen;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	dlen = nt_wcsnlen(dst, dst_elems);
	if (dlen == dst_elems) {
		dst[0] = 0;
		return 22;
	}
	slen = nt_wcslen(src);
	if (dlen + slen >= dst_elems) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst + dlen, src, (slen + 1) * sizeof(WCHAR));
	return 0;
}

static int NTAPI nt_wcsncat_s(WCHAR *dst, SIZE_T dst_elems, const WCHAR *src, SIZE_T count)
{
	SIZE_T dlen, avail, slen;

	if (!dst || dst_elems == 0)
		return 22;
	if (!src) {
		dst[0] = 0;
		return 22;
	}
	dlen = nt_wcsnlen(dst, dst_elems);
	if (dlen == dst_elems) {
		dst[0] = 0;
		return 22;
	}
	avail = dst_elems - dlen - 1;
	if (count == (SIZE_T)-1) {
		slen = nt_wcsnlen(src, avail);
		memcpy(dst + dlen, src, slen * sizeof(WCHAR));
		dst[dlen + slen] = 0;
		return (src[slen] != 0) ? 80 : 0;
	}
	slen = nt_wcsnlen(src, count);
	if (slen > avail) {
		dst[0] = 0;
		return 34;
	}
	memcpy(dst + dlen, src, slen * sizeof(WCHAR));
	dst[dlen + slen] = 0;
	return 0;
}

static SIZE_T NTAPI nt_wcscspn(const WCHAR *s, const WCHAR *reject)
{
	SIZE_T i = 0;

	if (!s || !reject)
		return 0;
	while (s[i]) {
		if (nt_wcschr(reject, s[i]))
			break;
		i++;
	}
	return i;
}

static SIZE_T NTAPI nt_wcsspn(const WCHAR *s, const WCHAR *accept)
{
	SIZE_T i = 0;

	if (!s || !accept)
		return 0;
	while (s[i] && nt_wcschr(accept, s[i]))
		i++;
	return i;
}

static const WCHAR *NTAPI nt_wcspbrk(const WCHAR *s, const WCHAR *accept)
{
	if (!s || !accept)
		return NULL;
	while (*s) {
		if (nt_wcschr(accept, *s))
			return s;
		s++;
	}
	return NULL;
}

static WCHAR *NTAPI nt_wcslwr(WCHAR *s)
{
	WCHAR *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p = (WCHAR)(*p + ('a' - 'A'));
	}
	return s;
}

static WCHAR *NTAPI nt_wcsupr(WCHAR *s)
{
	WCHAR *p = s;

	if (!p)
		return NULL;
	for (; *p; p++)
		*p = gb_upcase_ascii(*p);
	return s;
}

static WCHAR NTAPI nt_towlower(WCHAR c)
{
	return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

static WCHAR NTAPI nt_towupper(WCHAR c)
{
	return gb_upcase_ascii(c);
}

static int NTAPI nt_iswalpha(WCHAR c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int NTAPI nt_iswdigit(WCHAR c)
{
	return c >= '0' && c <= '9';
}

static int NTAPI nt_iswalnum(WCHAR c)
{
	return nt_iswalpha(c) || nt_iswdigit(c);
}

static int NTAPI nt_iswspace(WCHAR c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int NTAPI nt_iswxdigit(WCHAR c)
{
	return nt_iswdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int NTAPI nt_iswupper(WCHAR c)
{
	return c >= 'A' && c <= 'Z';
}

static int NTAPI nt_iswlower(WCHAR c)
{
	return c >= 'a' && c <= 'z';
}

static char *NTAPI nt_strcat(char *dst, const char *src)
{
	if (!dst || !src)
		return dst;
	return strcat(dst, src);
}

static char *NTAPI nt_strncat(char *dst, const char *src, SIZE_T n)
{
	if (!dst || !src)
		return dst;
	return strncat(dst, src, n);
}

static int NTAPI nt_strcpy_s(char *dst, SIZE_T dst_sz, const char *src)
{
	size_t slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	slen = strlen(src);
	if (slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst, src, slen + 1);
	return 0;
}

static int NTAPI nt_strncpy_s(char *dst, SIZE_T dst_sz, const char *src, SIZE_T count)
{
	size_t slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	if (count == (SIZE_T)-1) {
		slen = strnlen(src, dst_sz - 1);
		memcpy(dst, src, slen);
		dst[slen] = '\0';
		return (src[slen] != '\0') ? 80 : 0;
	}
	slen = strnlen(src, count);
	if (slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst, src, slen);
	dst[slen] = '\0';
	return 0;
}

static int NTAPI nt_strcat_s(char *dst, SIZE_T dst_sz, const char *src)
{
	size_t dlen, slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	dlen = strnlen(dst, dst_sz);
	if (dlen == dst_sz) {
		dst[0] = '\0';
		return 22;
	}
	slen = strlen(src);
	if (dlen + slen >= dst_sz) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst + dlen, src, slen + 1);
	return 0;
}

static int NTAPI nt_strncat_s(char *dst, SIZE_T dst_sz, const char *src, SIZE_T count)
{
	size_t dlen, avail, slen;

	if (!dst || dst_sz == 0)
		return 22;
	if (!src) {
		dst[0] = '\0';
		return 22;
	}
	dlen = strnlen(dst, dst_sz);
	if (dlen == dst_sz) {
		dst[0] = '\0';
		return 22;
	}
	avail = dst_sz - dlen - 1;
	if (count == (SIZE_T)-1) {
		slen = strnlen(src, avail);
		memcpy(dst + dlen, src, slen);
		dst[dlen + slen] = '\0';
		return (src[slen] != '\0') ? 80 : 0;
	}
	slen = strnlen(src, count);
	if (slen > avail) {
		dst[0] = '\0';
		return 34;
	}
	memcpy(dst + dlen, src, slen);
	dst[dlen + slen] = '\0';
	return 0;
}

static SIZE_T NTAPI nt_strcspn(const char *s, const char *reject)
{
	if (!s || !reject)
		return 0;
	return strcspn(s, reject);
}

static SIZE_T NTAPI nt_strspn(const char *s, const char *accept)
{
	if (!s || !accept)
		return 0;
	return strspn(s, accept);
}

static const char *NTAPI nt_strpbrk(const char *s, const char *accept)
{
	if (!s || !accept)
		return NULL;
	return strpbrk(s, accept);
}

static char *NTAPI nt_strlwr(char *s)
{
	char *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p = (char)(*p + ('a' - 'A'));
	}
	return s;
}

static char *NTAPI nt_strupr(char *s)
{
	char *p = s;

	if (!p)
		return NULL;
	for (; *p; p++) {
		if (*p >= 'a' && *p <= 'z')
			*p = (char)(*p - ('a' - 'A'));
	}
	return s;
}

static int NTAPI nt_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static int NTAPI nt_toupper(int c)
{
	return (c >= 'a' && c <= 'z') ? (c - ('a' - 'A')) : c;
}

static int NTAPI nt_isalpha(int c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int NTAPI nt_isdigit(int c)
{
	return c >= '0' && c <= '9';
}

static int NTAPI nt_isalnum(int c)
{
	return nt_isalpha(c) || nt_isdigit(c);
}

static int NTAPI nt_isspace(int c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int NTAPI nt_isxdigit(int c)
{
	return nt_isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int NTAPI nt_isupper(int c)
{
	return c >= 'A' && c <= 'Z';
}

static int NTAPI nt_islower(int c)
{
	return c >= 'a' && c <= 'z';
}

static int NTAPI nt_isprint(int c)
{
	return c >= 0x20 && c <= 0x7e;
}

static const void *NTAPI nt_memchr(const void *s, int c, SIZE_T n)
{
	if (!s)
		return NULL;
	return memchr(s, c, n);
}

static int NTAPI nt_memmove_s(void *dst, SIZE_T dst_sz, const void *src, SIZE_T count)
{
	if (count == 0)
		return 0;
	if (!dst || !src)
		return 22;
	if (count > dst_sz)
		return 34;
	memmove(dst, src, count);
	return 0;
}

static s64 gb_parse_int64_base(const char *s, const char **endptr, int base, bool is_signed)
{
	bool neg = false;
	u64 acc = 0;
	const char *p = s;

	if (!p) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (nt_isspace((unsigned char)*p))
		p++;
	if (*p == '-') {
		neg = true;
		p++;
	} else if (*p == '+') {
		p++;
	}
	if (base == 0) {
		if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
			base = 16;
			p += 2;
		} else if (p[0] == '0') {
			base = 8;
		} else {
			base = 10;
		}
	} else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		p += 2;
	}
	while (*p) {
		int d;

		if (*p >= '0' && *p <= '9')
			d = *p - '0';
		else if (*p >= 'a' && *p <= 'z')
			d = *p - 'a' + 10;
		else if (*p >= 'A' && *p <= 'Z')
			d = *p - 'A' + 10;
		else
			break;
		if (d >= base)
			break;
		acc = acc * (u64)base + (u64)d;
		p++;
	}
	if (endptr)
		*endptr = p;
	if (neg && is_signed)
		return -(s64)acc;
	if (neg)
		return (s64)(0ULL - acc);
	return (s64)acc;
}

static s32 NTAPI nt_strtol(const char *s, const char **endptr, int base)
{
	return (s32)gb_parse_int64_base(s, endptr, base, true);
}

static u32 NTAPI nt_strtoul(const char *s, const char **endptr, int base)
{
	return (u32)gb_parse_int64_base(s, endptr, base, false);
}

static s64 NTAPI nt_strtoi64(const char *s, const char **endptr, int base)
{
	return gb_parse_int64_base(s, endptr, base, true);
}

static u64 NTAPI nt_strtoui64(const char *s, const char **endptr, int base)
{
	return (u64)gb_parse_int64_base(s, endptr, base, false);
}

static int NTAPI nt_atoi(const char *s)
{
	return (int)gb_parse_int64_base(s, NULL, 10, true);
}

static s32 NTAPI nt_wcstol(const WCHAR *s, const WCHAR **endptr, int base)
{
	char tmp[64];
	const char *e = NULL;
	size_t i = 0;
	s32 res;

	if (!s) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (i + 1 < sizeof(tmp) && s[i] && s[i] < 128) {
		tmp[i] = (char)s[i];
		i++;
	}
	tmp[i] = '\0';
	res = (s32)gb_parse_int64_base(tmp, &e, base, true);
	if (endptr)
		*endptr = s + (size_t)(e - tmp);
	return res;
}

static u32 NTAPI nt_wcstoul(const WCHAR *s, const WCHAR **endptr, int base)
{
	char tmp[64];
	const char *e = NULL;
	size_t i = 0;
	u32 res;

	if (!s) {
		if (endptr)
			*endptr = NULL;
		return 0;
	}
	while (i + 1 < sizeof(tmp) && s[i] && s[i] < 128) {
		tmp[i] = (char)s[i];
		i++;
	}
	tmp[i] = '\0';
	res = (u32)gb_parse_int64_base(tmp, &e, base, false);
	if (endptr)
		*endptr = s + (size_t)(e - tmp);
	return res;
}

static int NTAPI nt_wtoi(const WCHAR *s)
{
	return (int)nt_wcstol(s, NULL, 10);
}

static int NTAPI nt_vsprintf(char *buf, const char *fmt, __builtin_ms_va_list ap)
{
	return (int)gb_format_ms_va(buf, 4096, fmt, ap, false);
}

static int NTAPI nt_vswprintf(WCHAR *buf, const WCHAR *fmt, __builtin_ms_va_list ap)
{
	return (int)gb_format_ms_va_w(buf, 2048, fmt, ap);
}

static int NTAPI nt_vsnprintf_s(char *buf, SIZE_T buf_sz, SIZE_T count,
				const char *fmt, __builtin_ms_va_list ap)
{
	SIZE_T lim = (count == (SIZE_T)-1 || count >= buf_sz) ? buf_sz : (count + 1);

	if (!buf || buf_sz == 0)
		return -1;
	return (int)gb_format_ms_va(buf, lim, fmt, ap, false);
}

static int NTAPI nt_vsnwprintf_s(WCHAR *buf, SIZE_T buf_elems, SIZE_T count,
				 const WCHAR *fmt, __builtin_ms_va_list ap)
{
	SIZE_T lim = (count == (SIZE_T)-1 || count >= buf_elems) ? buf_elems : (count + 1);

	if (!buf || buf_elems == 0)
		return -1;
	return (int)gb_format_ms_va_w(buf, lim, fmt, ap);
}

static int NTAPI nt_snprintf_s(char *buf, SIZE_T buf_sz, SIZE_T count, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = nt_vsnprintf_s(buf, buf_sz, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_snwprintf_s(WCHAR *buf, SIZE_T buf_elems, SIZE_T count, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	__builtin_ms_va_start(ap, fmt);
	n = nt_vsnwprintf_s(buf, buf_elems, count, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

#define GB_SCAN_FIELDS 8U
#define GB_SCAN_CHARS  256U

/* Numbers only. Text fields would come with a size for each buffer. */
static int NTAPI nt_swscanf_s(const WCHAR *text, const WCHAR *fmt, ...)
{
	char ascii[GB_SCAN_CHARS], format[GB_SCAN_CHARS];
	void *out[GB_SCAN_FIELDS] = {};
	__builtin_ms_va_list ap;
	size_t i, n = 0, fields = 0;

	if (!text || !fmt)
		return -1;
	for (i = 0; text[i] && i < sizeof(ascii) - 1; i++)
		ascii[i] = text[i] < 0x80U ? (char)text[i] : '?';
	ascii[i] = '\0';
	for (i = 0; fmt[i]; i++) {
		if (n + 3 > sizeof(format) || fmt[i] >= 0x80U)
			return -1;
		if (fmt[i] == 'I' && fmt[i + 1] == '3' && fmt[i + 2] == '2') {
			i += 2;
			continue;
		}
		if (fmt[i] == 'I' && fmt[i + 1] == '6' && fmt[i + 2] == '4') {
			format[n++] = 'l';
			format[n++] = 'l';
			i += 2;
			continue;
		}
		if (fmt[i] == '%' && fmt[i + 1] != '*' && fmt[i + 1] != '%')
			fields++;
		else if (fmt[i] == 's' || fmt[i] == 'c' || fmt[i] == '[')
			return -1;
		format[n++] = (char)fmt[i];
	}
	format[n] = '\0';
	if (fields > GB_SCAN_FIELDS)
		return -1;
	__builtin_ms_va_start(ap, fmt);
	for (i = 0; i < fields; i++)
		out[i] = __builtin_va_arg(ap, void *);
	__builtin_ms_va_end(ap);
	return sscanf(ascii, format, out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]);
}

static int NTAPI nt_sprintf_s(char *buf, SIZE_T buf_sz, const char *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	if (!buf || buf_sz == 0)
		return -1;
	__builtin_ms_va_start(ap, fmt);
	n = (int)gb_format_ms_va(buf, buf_sz, fmt, ap, false);
	__builtin_ms_va_end(ap);
	return n;
}

static int NTAPI nt_swprintf_s(WCHAR *buf, SIZE_T buf_elems, const WCHAR *fmt, ...)
{
	__builtin_ms_va_list ap;
	int n;

	if (!buf || buf_elems == 0)
		return -1;
	__builtin_ms_va_start(ap, fmt);
	n = (int)gb_format_ms_va_w(buf, buf_elems, fmt, ap);
	__builtin_ms_va_end(ap);
	return n;
}

static void *NTAPI nt_bsearch(const void *key, const void *base, SIZE_T nmemb,
			      SIZE_T size, void *compar)
{
	SIZE_T lo = 0, hi = nmemb;

	if (!key || !base || size == 0 || !compar)
		return NULL;
	while (lo < hi) {
		SIZE_T mid = lo + (hi - lo) / 2;
		const void *elem = (const u8 *)base + mid * size;
		int cmp = (int)(s32)gb_win64_call2(compar,
						   (u64)(uintptr_t)key,
						   (u64)(uintptr_t)elem);
		if (cmp == 0)
			return (void *)elem;
		if (cmp < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return NULL;
}

static void NTAPI nt_qsort(void *base, SIZE_T nmemb, SIZE_T size, void *compar)
{
	u8 *arr = (u8 *)base;
	u8 *tmp;
	SIZE_T i, j;

	if (!arr || nmemb < 2 || size == 0 || !compar)
		return;
	if (in_atomic()) {
		if (size > (2UL * 1024UL * 1024UL))
			return;
		tmp = kmalloc(size, GFP_ATOMIC);
	} else {
		tmp = kvmalloc(size, GFP_KERNEL);
	}
	if (!tmp)
		return;
	for (i = 1; i < nmemb; i++) {
		memcpy(tmp, arr + i * size, size);
		j = i;
		while (j > 0) {
			int cmp = (int)(s32)gb_win64_call2(compar,
							   (u64)(uintptr_t)(arr + (j - 1) * size),
							   (u64)(uintptr_t)tmp);
			if (cmp <= 0)
				break;
			memcpy(arr + j * size, arr + (j - 1) * size, size);
			j--;
		}
		memcpy(arr + j * size, tmp, size);
	}
	kvfree(tmp);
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

static ULONG NTAPI nt_PsGetVersion(PULONG major, PULONG minor,
				     PULONG build, PUNICODE_STRING csd)
{
	if (major)
		*major = 10;
	if (minor)
		*minor = 0;
	if (build)
		*build = READ_ONCE(gb_nt_build_number) & 0xffff;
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

static ULONG NTAPI nt_KeIsExecutingDpc(void)
{
	struct gb_driver_scope *scope = gb_driver_scope_mark();

	return ((scope && scope->dpc) || in_softirq() || in_interrupt()) ? 1 : 0;
}

static void NTAPI nt_KeFlushQueuedDpcs(void)
{
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
}

void gb_nt_flush_boot_work(void)
{
	if (gb_work_wq)
		flush_workqueue(gb_work_wq);
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
}

#define GB_BUGCHECK_STACK_ENTRIES 10U

static void gb_bugcheck_common(ULONG code, ULONG_PTR p1, ULONG_PTR p2,
			       ULONG_PTR p3, ULONG_PTR p4, void *ret_addr)
{
	PVOID img_base = gb_host_find_image_base_for_ptr(ret_addr);
	char img_name[64] = "<unknown>";
	unsigned long img_rva = 0;

	if (gb_host_describe_ptr(ret_addr, img_name, sizeof(img_name), &img_rva))
		pr_err("glassbone: driver invoked KeBugCheckEx(0x%08x, 0x%llx, 0x%llx, 0x%llx, 0x%llx) comm=%s pid=%d caller=%s+0x%lx (%px)\n",
		       code, (unsigned long long)p1, (unsigned long long)p2,
		       (unsigned long long)p3, (unsigned long long)p4,
		       current->comm, task_pid_vnr(current),
		       img_name, img_rva, ret_addr);
	else
		pr_err("glassbone: driver invoked KeBugCheckEx(0x%08x, 0x%llx, 0x%llx, 0x%llx, 0x%llx) comm=%s pid=%d caller=%px (img=%px +0x%lx)\n",
		       code, (unsigned long long)p1, (unsigned long long)p2,
		       (unsigned long long)p3, (unsigned long long)p4,
		       current->comm, task_pid_vnr(current),
		       ret_addr, img_base,
		       img_base ? (unsigned long)((u8 *)ret_addr - (u8 *)img_base) : 0UL);
	gb_host_print_win_stack("bugcheck", (uintptr_t)&img_base, GB_BUGCHECK_STACK_ENTRIES);
	gb_w32_report_current_call();
	dump_stack();
	gb_eres_release_for_task(current);
	gb_fast_res_release_for_task(current);
	gb_ps_lower_current_irql(PASSIVE_LEVEL);
	if (gb_in_system_thread())
		nt_PsTerminateSystemThread(STATUS_UNSUCCESSFUL);
	gb_win64_try_bugcheck_unwind((u64)(u32)STATUS_UNSUCCESSFUL);
}

static void NTAPI nt_KeBugCheckEx(ULONG code, ULONG_PTR p1, ULONG_PTR p2,
				  ULONG_PTR p3, ULONG_PTR p4)
{
	gb_bugcheck_common(code, p1, p2, p3, p4, __builtin_return_address(0));
}

static void NTAPI nt_KeBugCheck(ULONG code)
{
	gb_bugcheck_common(code, 0, 0, 0, 0, __builtin_return_address(0));
}

static KPRIORITY NTAPI nt_KeSetPriorityThread(PETHREAD thread, KPRIORITY priority)
{
	s8 *prio_p;
	KPRIORITY old;

	if (!thread)
		return 8;
	prio_p = (s8 *)gb_ps_field(thread, gb_ps_layout.kthread_priority);
	old = (KPRIORITY)READ_ONCE(*prio_p);
	if (priority < 0)
		priority = 0;
	else if (priority > 31)
		priority = 31;
	WRITE_ONCE(*prio_p, (s8)priority);
	return old;
}

static KPROCESSOR_MODE NTAPI nt_ExGetPreviousMode(void)
{
	return gb_ps_get_previous_mode();
}

static LONG NTAPI nt_KeReadStateEvent(PKEVENT event)
{
	return event ? gb_ke_read_state(&event->Header) : 0;
}

static ULONG NTAPI nt_KeReadStateTimer(PKTIMER timer)
{
	return (timer && gb_ke_read_state(&timer->Header) != 0) ? 1 : 0;
}

static void NTAPI nt_KeInitializeSemaphore(PKSEMAPHORE sem, LONG count, LONG limit)
{
	gb_ke_initialize_semaphore(sem, count, limit > 0 ? limit : 1);
}

static LONG NTAPI nt_KeReleaseSemaphore(PKSEMAPHORE sem, KPRIORITY inc,
					LONG adjustment, BOOLEAN wait)
{
	LONG prev = 0;

	(void)inc;
	(void)wait;
	if (!sem || adjustment <= 0)
		return 0;
	(void)gb_ke_release_semaphore(sem, adjustment, &prev);
	return prev;
}

static ULONG NTAPI nt_KeSetCoalescableTimer(PKTIMER timer, LARGE_INTEGER due_time,
					      ULONG period, ULONG tolerable_delay,
					      PKDPC dpc)
{
	(void)tolerable_delay;
	return nt_KeSetTimerEx(timer, due_time, (LONG)period, dpc);
}

/* ---------------- Process Attach, Probe, Memory & Object Extensions ---------------- */

/*
 * Attaching switches the thread's ApcState.Process (what PsGetCurrentProcess
 * reports) and, for kernel threads, the Linux address space. The caller's
 * KAPC_STATE keeps the previous process, as Windows saves the old state there.
 */
bool gb_ke_attach_uac_active(void)
{
	struct gb_attach_frame *af;
	unsigned long flags;
	bool active = false;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_for_each_entry(af, &gb_attach_frames, list) {
		if (af->caller == current && af->target_mm) {
			active = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_attach_lock, flags);
	return active;
}

static void gb_ke_attach_common(PEPROCESS process, PKAPC_STATE apc_state)
{
	PETHREAD thread = gb_ps_current_thread();
	PEPROCESS prev_proc = gb_ps_thread_apc_process(thread);
	struct task_struct *target = NULL;
	struct gb_attach_frame *af;
	struct mm_struct *mm = NULL;
	unsigned long flags;

	if (apc_state) {
		memset(apc_state, 0, sizeof(*apc_state));
		apc_state->Process = prev_proc;
	}
	if (!thread || !process || !gb_ps_reference(process))
		return;
	af = kzalloc(sizeof(*af), GFP_KERNEL);
	if (!af) {
		gb_ps_dereference(process);
		return;
	}
	gb_ps_set_thread_apc_process(thread, process);

	/* NULL for the System process: kernel memory only, nothing to switch */
	target = gb_ps_get_task(process);
	if (target) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: KeStackAttachProcess(caller=%d kthread=%d -> target=%d '%s')\n",
				task_pid_vnr(current), !!(current->flags & PF_KTHREAD),
				task_tgid_vnr(target), target->comm);

		mm = get_task_mm(target);
		if ((current->flags & PF_KTHREAD) && mm && mm != current->mm) {
			af->prev_mm = current->mm;
			if (af->prev_mm)
				kthread_unuse_mm(af->prev_mm);
			kthread_use_mm(mm);
			af->used_kthread_mm = true;
		}
	}

	af->caller = current;
	af->target = target;
	af->process = process;
	af->sequence = atomic64_inc_return(&gb_attach_sequence);
	af->target_mm = mm;
	af->prev_process = prev_proc;
	af->apc_state = apc_state;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_add(&af->list, &gb_attach_frames);
	spin_unlock_irqrestore(&gb_attach_lock, flags);

	if (af->target_mm)
		gb_uac_rearm();
}

u64 gb_ke_attachment_mark(void)
{
	return atomic64_read(&gb_attach_sequence);
}

/* The stack-supplied KAPC_STATE may have disappeared in an unwind. Everything
 * needed to restore the previous attachment lives in the host record.
 */
static bool gb_ke_pop_attachment(PKAPC_STATE apc_state, bool unwind, u64 mark)
{
	struct gb_attach_frame *af, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_attach_lock, flags);
	list_for_each_entry(af, &gb_attach_frames, list) {
		if (af->caller != current)
			continue;
		if (unwind ? af->sequence > mark : af->apc_state == apc_state) {
			list_del(&af->list);
			found = af;
		}
		break; /* Never detach across another live attachment. */
	}
	spin_unlock_irqrestore(&gb_attach_lock, flags);

	if (!found)
		return false;
	gb_uac_clear();
	if (found->used_kthread_mm) {
		kthread_unuse_mm(found->target_mm);
		if (found->prev_mm)
			kthread_use_mm(found->prev_mm);
	}
	gb_ps_set_thread_apc_process(gb_ps_current_thread(), found->prev_process);
	if (found->target_mm)
		mmput(found->target_mm);
	if (found->target)
		put_task_struct(found->target);
	gb_ps_dereference(found->process);
	kfree(found);
	return true;
}

void gb_ke_unwind_attachments(u64 mark)
{
	while (gb_ke_pop_attachment(NULL, true, mark))
		;
	gb_uac_clear();
}

static void gb_ke_detach_common(PKAPC_STATE apc_state)
{
	if (gb_ke_pop_attachment(apc_state, false, 0) && apc_state)
		apc_state->Process = NULL;
	gb_uac_restore_if_active();
}

static void NTAPI nt_KeStackAttachProcess(PEPROCESS process, PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	gb_ke_attach_common(process, apc_state);
}

static void NTAPI nt_KeUnstackDetachProcess(PKAPC_STATE apc_state)
{
	if (!apc_state)
		return;
	gb_ke_detach_common(apc_state);
}


static bool gb_probe_user_pages(unsigned long start, SIZE_T len, bool write)
{
	struct page *pages[16];
	unsigned long cur = start & PAGE_MASK;
	unsigned long end = PAGE_ALIGN(start + len);

	if (!current->mm || in_atomic() || irqs_disabled())
		return true;
	if (end < cur)
		return false;

	while (cur < end) {
		unsigned long nr = min_t(unsigned long, (end - cur) >> PAGE_SHIFT,
					 ARRAY_SIZE(pages));
		int got = pin_user_pages_fast(cur, (int)nr, write ? FOLL_WRITE : 0, pages);

		if (got > 0)
			unpin_user_pages(pages, (unsigned long)got);
		if (got != (int)nr)
			return false;
		cur += nr * PAGE_SIZE;
	}
	return true;
}

static NTSTATUS gb_probe_range(const void *addr, SIZE_T len, ULONG alignment)
{
	const unsigned long start = (unsigned long)addr;

	if (alignment > 1 && (start & (alignment - 1)))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (start + len < start || start + len > gb_mm_user_probe_address)
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

/* Nothing is read here. A bad address shows when the driver reads. */
NTSTATUS NTAPI gb_probe_for_read(const void *addr, SIZE_T len, ULONG alignment)
{
	return len ? gb_probe_range(addr, len, alignment) : STATUS_SUCCESS;
}

NTSTATUS NTAPI gb_probe_for_write(PVOID addr, SIZE_T len, ULONG alignment)
{
	NTSTATUS st = len ? gb_probe_range(addr, len, alignment) : STATUS_SUCCESS;

	if (len && NT_SUCCESS(st) && !gb_probe_user_pages((unsigned long)addr, len, true))
		st = STATUS_ACCESS_VIOLATION;
	gb_uac_restore_if_active();
	return st;
}

static void NTAPI nt_MmBuildMdlForNonPagedPool(PMDL mdl)
{
	unsigned long nr_pages, i;

	if (!mdl)
		return;
	mdl->MappedSystemVa = (u8 *)mdl->StartVa + mdl->ByteOffset;
	mdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA;
	if (mdl->StartVa && gb_is_kernel_va((unsigned long)mdl->StartVa) && mdl->ByteCount > 0) {
		nr_pages = (mdl->ByteOffset + mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
		if (mdl->Size >= (int16_t)(sizeof(MDL) + nr_pages * sizeof(ULONG_PTR))) {
			ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

			for (i = 0; i < nr_pages; i++) {
				void *kva = (u8 *)mdl->StartVa + i * PAGE_SIZE;

				if (is_vmalloc_addr(kva))
					pfns[i] = vmalloc_to_pfn(kva);
				else if (virt_addr_valid(kva))
					pfns[i] = page_to_pfn(virt_to_page(kva));
			}
		}
	}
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
	int16_t orig_size;
	unsigned long dst_len, dst_pages, src_pages, page_delta;

	if (!src_mdl || !dst_mdl)
		return;
	orig_size = dst_mdl->Size;
	memset(dst_mdl, 0, sizeof(*dst_mdl));
	dst_len = length ? length : src_mdl->ByteCount;
	dst_mdl->Process = src_mdl->Process;
	dst_mdl->StartVa = (PVOID)((unsigned long)va & PAGE_MASK);
	dst_mdl->ByteOffset = (ULONG)offset_in_page(va);
	dst_mdl->ByteCount = (ULONG)dst_len;
	dst_pages = (dst_mdl->ByteOffset + dst_mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	src_pages = (src_mdl->ByteOffset + src_mdl->ByteCount + PAGE_SIZE - 1) / PAGE_SIZE;
	dst_mdl->Size = (orig_size >= (int16_t)(sizeof(*dst_mdl) + dst_pages * sizeof(ULONG_PTR)))
			? orig_size : (int16_t)sizeof(*dst_mdl);
	dst_mdl->MdlFlags = MDL_PARTIAL | (src_mdl->MdlFlags & MDL_PAGES_LOCKED);
	if (src_mdl->MappedSystemVa) {
		unsigned long src_base = (unsigned long)src_mdl->StartVa + src_mdl->ByteOffset;
		unsigned long delta = ((unsigned long)va >= src_base) ? ((unsigned long)va - src_base) : 0;

		dst_mdl->MappedSystemVa = (u8 *)src_mdl->MappedSystemVa + delta;
		dst_mdl->MdlFlags |= MDL_PARTIAL_HAS_BEEN_MAPPED | MDL_MAPPED_TO_SYSTEM_VA;
	}
	/* Slice source PFN array into destination MDL when both have PFN slots */
	if (dst_pages > 0 &&
	    dst_mdl->Size >= (int16_t)(sizeof(MDL) + dst_pages * sizeof(ULONG_PTR)) &&
	    src_mdl->Size >= (int16_t)(sizeof(MDL) + src_pages * sizeof(ULONG_PTR))) {
		unsigned long src_va_pg = (unsigned long)src_mdl->StartVa & PAGE_MASK;
		unsigned long dst_va_pg = (unsigned long)va & PAGE_MASK;

		page_delta = (dst_va_pg >= src_va_pg) ? ((dst_va_pg - src_va_pg) / PAGE_SIZE) : 0;
		if (page_delta + dst_pages <= src_pages) {
			const ULONG_PTR *src_pfns = (const ULONG_PTR *)(src_mdl + 1);
			ULONG_PTR *dst_pfns = (ULONG_PTR *)(dst_mdl + 1);

			memcpy(dst_pfns, src_pfns + page_delta, dst_pages * sizeof(ULONG_PTR));
		}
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
	enum gb_khandle_kind kind;
	ACCESS_MASK eff;
	HANDLE h;

	(void)handle_attrs;
	(void)access_mode;

	if (!object || !out_handle)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;
	eff = gb_ob_effective_access(passed_access_state, desired_access);

	if (gb_ps_is_process(object))
		kind = GB_KHND_PROCESS;
	else if (gb_ps_is_thread(object))
		kind = GB_KHND_THREAD;
	else if (gb_ob_is_object(object)) {
		NTSTATUS st;
		if (obj_type && gb_ob_type_of(object) != obj_type) {
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ObOpenObjectByPointer(obj=%px type=%px) -> TYPE_MISMATCH\n",
					object, obj_type);
			return STATUS_OBJECT_TYPE_MISMATCH;
		}
		st = gb_ob_create_handle(object, eff, handle_attrs, out_handle);
		if (NT_SUCCESS(st) && passed_access_state)
			gb_ob_record_access_state(passed_access_state, object, eff);
		if (unlikely(gb_trace_session && gb_ex_composition_type &&
			     gb_ob_type_of(object) == gb_ex_composition_type))
			pr_info("glassbone[ob]: ObOpenObjectByPointer(comp obj=%px as=%px acc=0x%x eff=0x%x attrs=0x%x mode=%u) -> 0x%08x h=%px\n",
				object, passed_access_state, (u32)desired_access, (u32)eff,
				(u32)handle_attrs, (u32)access_mode, (u32)st, *out_handle);
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: ObOpenObjectByPointer(ob=%px) -> 0x%08x h=%px\n",
				object, (u32)st, *out_handle);
		return st;
	} else
		return STATUS_OBJECT_TYPE_MISMATCH;
	if ((obj_type == gb_ps_process_type && kind != GB_KHND_PROCESS) ||
	    (obj_type == gb_ps_thread_type && kind != GB_KHND_THREAD))
		return STATUS_OBJECT_TYPE_MISMATCH;

	if (!gb_ps_reference(object))
		return STATUS_INVALID_PARAMETER;
	h = gb_khandle_alloc(kind, object, NULL, NULL, eff);
	if (!h) {
		gb_ps_dereference(object);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	if (passed_access_state)
		gb_ob_record_access_state(passed_access_state, object, eff);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObOpenObjectByPointer(obj=%px type=%px) -> 0x%08x\n",
			object, obj_type, (u32)STATUS_SUCCESS);
	*out_handle = h;
	return STATUS_SUCCESS;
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

static ULONG NTAPI nt_IoIsWdmVersionAvailable(UCHAR major_ver, UCHAR minor_ver)
{
	if (major_ver < 6)
		return 1;
	if (major_ver == 6 && minor_ver == 0)
		return 1;
	return 0;
}

/* A driver may ask later, on another thread than the one that made the request. */
static PEPROCESS NTAPI nt_IoGetRequestorProcess(PIRP irp)
{
	PVOID thread = irp ? irp->Tail.Thread : NULL;

	return thread && gb_ps_is_thread(thread) ? gb_ps_thread_process(thread) : gb_ps_current_process();
}

/* Whether the pointers in a request are those of a 32-bit program. Without one it is about the caller. */
static ULONG NTAPI nt_IoIs32bitProcess(PIRP irp)
{
	if (irp ? irp->RequestorMode != UserMode : nt_ExGetPreviousMode() != UserMode)
		return 0;
	return nt_PsGetProcessWow64Process(nt_IoGetRequestorProcess(irp)) != NULL;
}

static ULONG NTAPI nt_IoGetRequestorProcessId(PIRP irp)
{
	PEPROCESS proc = nt_IoGetRequestorProcess(irp);

	return (ULONG)(uintptr_t)(proc ? gb_ps_process_id(proc) :
					 gb_ps_encode_cid(task_tgid_vnr(current)));
}

/* ---------------- PushLocks, Rundown, RW Spinlocks, Guarded Mutex, SList, LookasideEx ---------------- */

static void NTAPI nt_ExInitializePushLock(PEX_PUSH_LOCK push_lock)
{
	if (push_lock)
		*push_lock = 0;
}

static ULONG NTAPI nt_ExTryAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return 0;
	return __sync_bool_compare_and_swap(push_lock, 0ULL, 1ULL) ? 1 : 0;
}

static void NTAPI nt_ExAcquirePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	u32 spins = 0;

	(void)flags;
	if (!push_lock)
		return;
	while (!__sync_bool_compare_and_swap(push_lock, 0ULL, 1ULL)) {
		if (++spins == 50) {
			void *ra = __builtin_return_address(0);
			u64 base = (u64)(uintptr_t)gb_host_find_image_base_for_ptr(ra);

			pr_warn("glassbone: ExAcquirePushLockExclusiveEx stall tid=%d lock=%px val=0x%llx caller=%px(img=%llx+0x%llx)\n",
				current->pid, push_lock, (u64)READ_ONCE(*push_lock),
				ra, base, base ? ((u64)(uintptr_t)ra - base) : 0ULL);
		}
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			schedule_timeout_killable(1);
	}
}

static void NTAPI nt_ExReleasePushLockExclusiveEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (push_lock)
		__sync_lock_test_and_set(push_lock, 0ULL);
}

static void NTAPI nt_ExAcquirePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	u32 spins = 0;

	(void)flags;
	if (!push_lock)
		return;
	/*
	 * Authentic NT EX_PUSH_LOCK layout:
	 *   0                 = unlocked
	 *   0x1               = exclusive (LOCK=1, ShareCount=0)
	 *   (N * 0x10) | 0x1  = shared by N >= 1 readers (LOCK=1, ShareCount=N)
	 */
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);

		if (cur == 0ULL) {
			if (__sync_bool_compare_and_swap(push_lock, 0ULL, 0x11ULL))
				return;
			continue;
		}
		if ((cur & ~0xFULL) != 0ULL && (cur & 0x2ULL) == 0ULL) {
			ULONG_PTR next = (cur + 0x10ULL) | 1ULL;

			if (__sync_bool_compare_and_swap(push_lock, cur, next))
				return;
			continue;
		}
		if (++spins == 50) {
			void *ra = __builtin_return_address(0);
			u64 base = (u64)(uintptr_t)gb_host_find_image_base_for_ptr(ra);

			pr_warn("glassbone: ExAcquirePushLockSharedEx stall tid=%d lock=%px val=0x%llx caller=%px(img=%llx+0x%llx)\n",
				current->pid, push_lock, (u64)cur,
				ra, base, base ? ((u64)(uintptr_t)ra - base) : 0ULL);
		}
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			schedule_timeout_killable(1);
	}
}

static void NTAPI nt_ExReleasePushLockSharedEx(PEX_PUSH_LOCK push_lock, ULONG flags)
{
	(void)flags;
	if (!push_lock)
		return;
	for (;;) {
		ULONG_PTR cur = READ_ONCE(*push_lock);
		ULONG_PTR share = cur & ~0xFULL;
		ULONG_PTR next;

		if (cur == 0ULL)
			return;
		if (share > 0x10ULL)
			next = (cur - 0x10ULL) | 1ULL;
		else
			next = 0ULL;
		if (__sync_bool_compare_and_swap(push_lock, cur, next))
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

static ULONG NTAPI nt_ExAcquireRundownProtection(PEX_RUNDOWN_REF ref)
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
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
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
static bool gb_ex_acquire_spinlock_excl(PEX_SPIN_LOCK lock)
{
	u32 spins = 0;

	if (!lock)
		return true;
	while (!__sync_bool_compare_and_swap(lock, 0, -1)) {
		if (gb_nt_lock_should_abort())
			return false;
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
	gb_held_lock_record(lock, GB_HLOCK_EXSPIN_EXCL);
	return true;
}

static void NTAPI nt_ExAcquireSpinLockExclusiveAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!gb_ex_acquire_spinlock_excl(lock))
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
}

static void NTAPI nt_ExReleaseSpinLockExclusiveFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (lock) {
		gb_held_lock_unrecord(lock, GB_HLOCK_EXSPIN_EXCL);
		__sync_lock_test_and_set(lock, 0);
	}
}

static KIRQL NTAPI nt_ExAcquireSpinLockExclusive(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (!gb_ex_acquire_spinlock_excl(lock)) {
		nt_KeLowerIrql(old);
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
	}
	return old;
}

static void NTAPI nt_ExReleaseSpinLockExclusive(PEX_SPIN_LOCK lock, KIRQL old_irql)
{
	nt_ExReleaseSpinLockExclusiveFromDpcLevel(lock);
	nt_KeLowerIrql(old_irql);
}

static bool gb_ex_acquire_spinlock_shared(PEX_SPIN_LOCK lock)
{
	u32 spins = 0;

	if (!lock)
		return true;
	for (;;) {
		LONG cur = READ_ONCE(*lock);

		if (cur >= 0 && __sync_bool_compare_and_swap(lock, cur, cur + 1)) {
			gb_held_lock_record(lock, GB_HLOCK_EXSPIN_SHARED);
			return true;
		}
		if (gb_nt_lock_should_abort())
			return false;
		if (!in_atomic() && (++spins & 0x3FFU) == 0)
			cond_resched();
		else
			cpu_relax();
	}
}

static void NTAPI nt_ExAcquireSpinLockSharedAtDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!gb_ex_acquire_spinlock_shared(lock))
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
}

static void NTAPI nt_ExReleaseSpinLockSharedFromDpcLevel(PEX_SPIN_LOCK lock)
{
	if (!lock)
		return;
	gb_held_lock_unrecord(lock, GB_HLOCK_EXSPIN_SHARED);
	for (;;) {
		LONG cur = READ_ONCE(*lock);

		if (cur <= 0)
			return;
		if (__sync_bool_compare_and_swap(lock, cur, cur - 1))
			return;
	}
}

static KIRQL NTAPI nt_ExAcquireSpinLockShared(PEX_SPIN_LOCK lock)
{
	KIRQL old = nt_KfRaiseIrql(DISPATCH_LEVEL);

	if (!gb_ex_acquire_spinlock_shared(lock)) {
		nt_KeLowerIrql(old);
		gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
	}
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
		if (gb_nt_lock_should_abort()) {
			gb_maybe_terminate_stopping_kthread(STATUS_ALERTED);
			return;
		}
		if (in_atomic())
			cpu_relax();
		else
			usleep_range(50, 150);
	}
	fm->Owner = gb_ps_current_thread();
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
		return (PVOID)(uintptr_t)gb_win64_call4(
			(void *)la->AllocateEx,
			(u64)la->Type, (u64)la->Size, (u64)la->Tag,
			(u64)(uintptr_t)la);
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
			gb_win64_call2((void *)la->FreeEx,
				       (u64)(uintptr_t)entry,
				       (u64)(uintptr_t)la);
			return;
		}
	}
	nt_ExFreePool(entry);
}

/*
 * ExAllocateTimer / ExSetTimer / ExCancelTimer / ExDeleteTimer. Drivers may wait on the timer
 * they get, so it starts with a dispatcher object.
 */
#define GB_EX_TIMER_NOTIFICATION (1U << 31)

struct gb_extimer_entry {
	KTIMER                   timer;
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
	struct gb_driver_scope scope;

	if (et->callback && !gb_ke_is_unloading() &&
	    (et->owner ? gb_driver_owner_enter(&scope, et->owner) :
			 gb_driver_callback_enter(&scope, et->callback))) {
		gb_win64_call2(et->callback,
			       (u64)(uintptr_t)et,
			       (u64)(uintptr_t)et->context);
		gb_driver_scope_leave(&scope);
	}
}

static void gb_extimer_cb(struct timer_list *t)
{
	struct gb_extimer_entry *et = gb_from_timer(et, t, ltimer);

	if (gb_ke_is_unloading()) {
		et->active = false;
		return;
	}
	gb_ke_signal_object(&et->timer.Header);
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

	et = kzalloc(sizeof(*et), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!et)
		return NULL;

	gb_ke_initialize_timer(&et->timer, (attributes & GB_EX_TIMER_NOTIFICATION) ?
				TimerNotificationObject : TimerSynchronizationObject);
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

static ULONG NTAPI nt_ExSetTimer(PVOID timer, LONGLONG due_time,
				   LONGLONG period, PVOID parameters)
{
	struct gb_extimer_entry *et = (struct gb_extimer_entry *)timer;
	bool was_active;
	u64 usecs;

	(void)parameters;
	if (!et)
		return 0;

	was_active = et->active;
	gb_ke_unsignal_object(&et->timer.Header);
	et->period_ms = (period > 0) ? (u32)(period / 10000LL) : 0;
	et->active = true;
	usecs = gb_nt_timeout_to_usecs(due_time);
	mod_timer(&et->ltimer, jiffies + usecs_to_jiffies(usecs));
	return was_active ? 1 : 0;
}

static ULONG NTAPI nt_ExCancelTimer(PVOID timer, PVOID parameters)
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

static ULONG NTAPI nt_ExDeleteTimer(PVOID timer, BOOLEAN cancel,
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
			gb_win64_call1((void *)params->DeleteCallback,
				       (u64)(uintptr_t)params->DeleteContext);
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
			gb_win64_call3(fns[i],
				       (u64)(uintptr_t)ctxs[i],
				       (u64)(uintptr_t)arg1,
				       (u64)(uintptr_t)arg2);
	}
}

void gb_ex_notify_callback(PVOID cb_obj, PVOID arg1, PVOID arg2)
{
	if (!cb_obj || gb_ke_is_unloading())
		return;
	nt_ExNotifyCallback(cb_obj, arg1, arg2);
}

/* ---------------- I/O Work Items, IRPs, Device Stack, RemoveLock, ErrorLog, Power, WMI ---------------- */

struct gb_io_workitem {
	struct work_struct      work;
	struct gb_driver_activity *activity;
	PVOID                   io_obj;
	PIO_WORKITEM_ROUTINE    routine;
	PIO_WORKITEM_ROUTINE_EX routine_ex;
	PVOID                   context;
	struct task_struct     *running_task;
	bool                    free_deferred;
	bool                    is_ex;
	bool                    heap_alloc;
};

struct gb_ex_work_wrapper {
	struct work_struct     work;
	struct gb_driver_activity *activity;
	PWORKER_THREAD_ROUTINE fn;
	PVOID                  param;
};

static DEFINE_SPINLOCK(gb_io_work_lock);

static void gb_io_workitem_fn(struct work_struct *w)
{
	struct gb_io_workitem *wi = container_of(w, struct gb_io_workitem, work);
	struct gb_driver_activity *activity;
	struct gb_driver_scope scope;
	unsigned long flags;
	bool heap_alloc;
	bool is_ex;
	PVOID io_obj;
	PVOID context;
	PIO_WORKITEM_ROUTINE routine;
	PIO_WORKITEM_ROUTINE_EX routine_ex;
	bool free_after;

	/*
	 * Snapshot fields before invoking the Windows callback: embedded workitems
	 * (!heap_alloc) may legally be uninitialized and freed inside the callback
	 * itself, so we must never touch `wi` after the callback returns unless
	 * `heap_alloc` is true (where IoFreeWorkItem defers kfree via running_task).
	 */
	spin_lock_irqsave(&gb_io_work_lock, flags);
	activity = wi->activity;
	wi->activity = NULL;
	heap_alloc = wi->heap_alloc;
	is_ex = wi->is_ex;
	io_obj = wi->io_obj;
	context = wi->context;
	routine = wi->routine;
	routine_ex = wi->routine_ex;
	if (heap_alloc)
		WRITE_ONCE(wi->running_task, current);
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (gb_ke_is_unloading()) {
		gb_driver_activity_put(activity);
		goto done;
	}
	if (!gb_driver_activity_enter(&scope, activity))
		goto done;
	if (is_ex) {
		if (routine_ex)
			gb_win64_call3(routine_ex,
				       (u64)(uintptr_t)io_obj,
				       (u64)(uintptr_t)context,
				       (u64)(uintptr_t)wi);
	} else {
		if (routine)
			gb_win64_call2(routine,
				       (u64)(uintptr_t)io_obj,
				       (u64)(uintptr_t)context);
	}
	gb_driver_scope_leave(&scope);
done:
	if (!heap_alloc)
		return;
	spin_lock_irqsave(&gb_io_work_lock, flags);
	WRITE_ONCE(wi->running_task, NULL);
	free_after = READ_ONCE(wi->free_deferred) && !wi->activity;
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	if (free_after)
		kfree(wi);
}

static void gb_ex_work_fn(struct work_struct *w)
{
	struct gb_ex_work_wrapper *ww = container_of(w, struct gb_ex_work_wrapper, work);
	struct gb_driver_scope scope;

	if (gb_ke_is_unloading())
		gb_driver_activity_put(ww->activity);
	else if (gb_driver_activity_enter(&scope, ww->activity)) {
		gb_win64_call1(ww->fn, (u64)(uintptr_t)ww->param);
		gb_driver_scope_leave(&scope);
	}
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

	if (!wi)
		return;
	if (READ_ONCE(wi->running_task) == current)
		return;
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
	if (READ_ONCE(wi->running_task) == current) {
		WRITE_ONCE(wi->free_deferred, true);
		return;
	}
	flush_work(&wi->work);
	if (wi->heap_alloc)
		kfree(wi);
}

static void gb_queue_io_work(struct gb_io_workitem *wi, PVOID source,
			     PIO_WORKITEM_ROUTINE routine, PIO_WORKITEM_ROUTINE_EX routine_ex,
			     PVOID context)
{
	struct gb_driver_activity *activity;
	unsigned long flags;

	if (!wi || (!routine && !routine_ex) || !gb_work_wq)
		return;
	activity = gb_driver_activity_get(source, routine ? (PVOID)routine : (PVOID)routine_ex);
	if (!activity)
		return;
	/* Only a worker that has taken its snapshot can be requeued. Do not
	 * overwrite the owner or context of a still-pending invocation.
	 */
	spin_lock_irqsave(&gb_io_work_lock, flags);
	if (!wi->activity && !wi->free_deferred) {
		wi->routine = routine;
		wi->routine_ex = routine_ex;
		wi->context = context;
		wi->is_ex = routine_ex != NULL;
		wi->activity = activity;
		if (queue_work(gb_work_wq, &wi->work))
			activity = NULL;
		else
			wi->activity = NULL;
	}
	spin_unlock_irqrestore(&gb_io_work_lock, flags);
	gb_driver_activity_put(activity);
}

static void NTAPI nt_IoQueueWorkItem(PVOID wi_mem, PIO_WORKITEM_ROUTINE routine,
				     ULONG queue_type, PVOID context)
{
	(void)queue_type;
	gb_queue_io_work(wi_mem, __builtin_return_address(0), routine, NULL, context);
}

static void NTAPI nt_IoQueueWorkItemEx(PVOID wi_mem, PIO_WORKITEM_ROUTINE_EX routine,
				       ULONG queue_type, PVOID context)
{
	(void)queue_type;
	gb_queue_io_work(wi_mem, __builtin_return_address(0), NULL, routine, context);
}

static void NTAPI nt_ExQueueWorkItem(PWORK_QUEUE_ITEM item, ULONG queue_type)
{
	struct gb_ex_work_wrapper *ww;

	(void)queue_type;
	if (!item || !item->WorkerRoutine || !gb_work_wq)
		return;
	ww = kmalloc(sizeof(*ww), in_atomic() ? GFP_ATOMIC : GFP_KERNEL);
	if (!ww)
		return;
	INIT_WORK(&ww->work, gb_ex_work_fn);
	ww->fn = item->WorkerRoutine;
	ww->param = item->Parameter;
	ww->activity = gb_driver_activity_get(__builtin_return_address(0), ww->fn);
	if (!ww->activity || !queue_work(gb_work_wq, &ww->work)) {
		if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl")))
			pr_info("glassbone[work]: ExQueueWorkItem DROPPED fn=%px param=%px act=%px\n",
				ww->fn, ww->param, ww->activity);
		gb_driver_activity_put(ww->activity);
		kfree(ww);
	} else if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl"))) {
		pr_info("glassbone[work]: ExQueueWorkItem queued fn=%px param=%px\n",
			ww->fn, ww->param);
	}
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

static PIRP NTAPI nt_IoAllocateIrpEx(PDEVICE_OBJECT dev_obj, CCHAR stack_size, BOOLEAN charge_quota)
{
	(void)dev_obj;
	return nt_IoAllocateIrp(stack_size, charge_quota);
}

static void gb_irp_activity_clear(PIRP irp);

static void NTAPI nt_IoFreeIrp(PIRP irp)
{
	if (irp)
		gb_irp_activity_clear(irp);
	kfree(irp);
}

static void NTAPI nt_IoReuseIrp(PIRP irp, NTSTATUS status)
{
	CCHAR stack_count;
	USHORT size;
	PIO_STACK_LOCATION stacks;

	if (!irp)
		return;
	gb_irp_activity_clear(irp);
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

/* Whoever takes the cancel routine out of the IRP ends the request: this, or the driver when it completes it. */
static ULONG NTAPI nt_IoCancelIrp(PIRP irp)
{
	PVOID routine;
	KIRQL irql;

	if (!irp)
		return 0;
	nt_IoAcquireCancelSpinLock(&irql);
	WRITE_ONCE(irp->Cancel, 1);
	routine = xchg(&irp->CancelRoutine, NULL);
	if (!routine) {
		nt_IoReleaseCancelSpinLock(irql);
		return 0;
	}
	irp->CancelIrql = irql; /* the routine gives the lock back with it */
	gb_win64_call2(routine, (uintptr_t)irp->Tail.CurrentStackLocation->DeviceObject, (uintptr_t)irp);
	return 1;
}

void gb_nt_cancel_irp(PIRP irp)
{
	nt_IoCancelIrp(irp);
}

void gb_nt_release_cancel_lock(KIRQL irql)
{
	nt_IoReleaseCancelSpinLock(irql);
}

/*
 * METHOD_NEITHER from a program: the driver reads and writes the program's memory itself. Only then
 * does a wrong pointer end in the driver's exception handler. That includes a null pointer.
 */
static bool gb_irp_has_user_memory(const IRP *irp, const IO_STACK_LOCATION *sl)
{
	const uintptr_t in = (uintptr_t)sl->Parameters.DeviceIoControl.Type3InputBuffer;

	return irp->RequestorMode == UserMode && sl->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
	       (sl->Parameters.DeviceIoControl.IoControlCode & 3U) == 3U && in < TASK_SIZE_MAX;
}

static NTSTATUS NTAPI nt_IofCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	PIO_STACK_LOCATION sl;
	struct gb_driver_scope scope;
	PDRIVER_DISPATCH fn;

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

	fn = gb_driver_dispatch_enter(&scope, dev_obj, sl->MajorFunction);
	if (fn) {
		u8 major = sl->MajorFunction;
		u32 ioctl_c = (major == IRP_MJ_DEVICE_CONTROL || major == IRP_MJ_INTERNAL_DEVICE_CONTROL)
			      ? sl->Parameters.DeviceIoControl.IoControlCode : 0U;
		KPROCESSOR_MODE prev_mode = KernelMode;
		bool switch_mode = (irp->RequestorMode == KernelMode);
		NTSTATUS st;

		if (switch_mode)
			prev_mode = gb_ps_set_previous_mode(KernelMode);
		if (gb_irp_has_user_memory(irp, sl)) {
			const u64 args[] = { (uintptr_t)dev_obj, (uintptr_t)irp };

			st = (NTSTATUS)gb_win64_call_varargs_uac(fn, args, ARRAY_SIZE(args));
		} else {
			st = (NTSTATUS)gb_win64_call2(fn, (uintptr_t)dev_obj, (uintptr_t)irp);
		}
		if (switch_mode)
			gb_ps_set_previous_mode(prev_mode);
		gb_driver_scope_leave(&scope);
		if (unlikely(gb_trace_nt) &&
		    (major == IRP_MJ_DEVICE_CONTROL || major == IRP_MJ_INTERNAL_DEVICE_CONTROL))
			pr_info("glassbone[trace]: IofCallDriver(major=0x%x ioctl=0x%08x dev=%px) -> 0x%08x\n",
				major, ioctl_c, dev_obj, (u32)st);
		return st;
	}

	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	nt_IoCompleteRequest(irp, IO_NO_INCREMENT);
	return STATUS_INVALID_DEVICE_REQUEST;
}

PIRP gb_nt_alloc_irp(CCHAR stack_size)
{
	return nt_IoAllocateIrp(stack_size, 0);
}

void gb_nt_free_irp(PIRP irp)
{
	nt_IoFreeIrp(irp);
}

NTSTATUS gb_nt_call_driver(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	return nt_IofCallDriver(dev_obj, irp);
}

static NTSTATUS NTAPI gb_fwd_sync_completion(PDEVICE_OBJECT dev, PIRP irp, PVOID ctx)
{
	(void)dev;
	(void)irp;
	if (ctx)
		nt_KeSetEvent((PKEVENT)ctx, 0, 0);
	return (NTSTATUS)0xC0000016L; /* STATUS_MORE_PROCESSING_REQUIRED */
}

static ULONG NTAPI nt_IoForwardIrpSynchronously(PDEVICE_OBJECT dev_obj, PIRP irp)
{
	KEVENT ev;
	PIO_STACK_LOCATION cur, next;
	NTSTATUS st;

	if (!dev_obj || !irp || irp->CurrentLocation <= 1)
		return 0;
	nt_KeInitializeEvent(&ev, NotificationEvent, 0);
	cur = irp->Tail.CurrentStackLocation;
	next = cur - 1;
	*next = *cur;
	next->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
	next->CompletionRoutine = (PVOID)gb_fwd_sync_completion;
	next->Context = &ev;
	st = nt_IofCallDriver(dev_obj, irp);
	if (st == STATUS_PENDING)
		nt_KeWaitForSingleObject(&ev, 0, KernelMode, 0, NULL);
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
	ULONG method = ioctl_code & 3U;

	if (!irp)
		return NULL;
	irp->UserEvent = event;
	irp->UserIosb = iosb;
	irp->UserBuffer = out_buf;

	if (method == 0 /* METHOD_BUFFERED */) {
		size_t sz = max((size_t)in_len, (size_t)out_len);

		if (sz > 0) {
			void *sb = gb_pool_alloc_common(sz, 0x66426F49U, true);

			if (!sb) {
				nt_IoFreeIrp(irp);
				return NULL;
			}
			if (in_buf && in_len > 0)
				memcpy(sb, in_buf, in_len);
			irp->AssociatedIrp.SystemBuffer = sb;
			irp->Flags |= 0x00000010U /* IRP_BUFFERED_IO */ |
				      0x00000020U /* IRP_DEALLOCATE_BUFFER */;
			if (out_buf && out_len > 0)
				irp->Flags |= 0x00000040U /* IRP_INPUT_OPERATION */;
		}
	} else if (method == 1 /* METHOD_IN_DIRECT */ || method == 2 /* METHOD_OUT_DIRECT */) {
		if (in_buf && in_len > 0) {
			void *sb = gb_pool_alloc_common(in_len, 0x66426F49U, false);

			if (!sb) {
				nt_IoFreeIrp(irp);
				return NULL;
			}
			memcpy(sb, in_buf, in_len);
			irp->AssociatedIrp.SystemBuffer = sb;
			irp->Flags |= 0x00000010U | 0x00000020U;
		}
		if (out_buf && out_len > 0) {
			PMDL mdl = nt_IoAllocateMdl(out_buf, out_len, 0, 0, NULL);

			if (mdl) {
				mdl->MappedSystemVa = out_buf;
				mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED;
				irp->MdlAddress = mdl;
				irp->Flags |= 0x00000080U /* GB_IRP_FREE_MDL */;
			}
		}
	}

	next_sl = irp->Tail.CurrentStackLocation - 1;
	next_sl->MajorFunction = internal_ioctl ? IRP_MJ_INTERNAL_DEVICE_CONTROL : IRP_MJ_DEVICE_CONTROL;
	next_sl->Parameters.DeviceIoControl.IoControlCode = ioctl_code;
	next_sl->Parameters.DeviceIoControl.InputBufferLength = in_len;
	next_sl->Parameters.DeviceIoControl.OutputBufferLength = out_len;
	next_sl->Parameters.DeviceIoControl.Type3InputBuffer = in_buf;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoBuildDeviceIoControlRequest(ioctl=0x%08x dev=%px in=%u out=%u int=%u)\n",
			ioctl_code, dev_obj, in_len, out_len, internal_ioctl);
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
	if (src_dev->DeviceObjectExtension)
		src_dev->DeviceObjectExtension->AttachedTo = top;
	return top;
}

static void NTAPI nt_IoDetachDevice(PDEVICE_OBJECT target_dev)
{
	if (target_dev)
		target_dev->AttachedDevice = NULL;
}

static PDEVICE_OBJECT NTAPI nt_IoGetAttachedDeviceReference(PDEVICE_OBJECT dev_obj)
{
	return gb_host_reference_stack(dev_obj, false);
}

static PDEVICE_OBJECT NTAPI nt_IoGetRelatedDeviceObject(PVOID file_obj)
{
	PDEVICE_OBJECT dobj;

	if (!file_obj || file_obj == &gb_type_file_obj)
		return NULL;
	dobj = *(PDEVICE_OBJECT *)((u8 *)file_obj + 0x08);
	if (!dobj)
		return NULL;
	while (dobj->AttachedDevice)
		dobj = dobj->AttachedDevice;
	return dobj;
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
	struct gb_dev_iface_entry *ent, *known;
	char svc[64];
	char ref_a[48];
	size_t nchars;
	WCHAR *buf;
	unsigned long flags;
	u32 seq;

	if (!iface_class_guid || !symbolic_link_name)
		return STATUS_INVALID_PARAMETER;

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;

	ent->owner = gb_current_driver();
	ent->pdo = pdo;
	ent->guid = *iface_class_guid;
	ent->enabled = false;
	seq = (u32)atomic_inc_return(&gb_dev_iface_seq);
	if (!gb_host_pdo_service_name(pdo, svc, sizeof(svc)))
		snprintf(svc, sizeof(svc), "DEV%u", seq);
	ref_a[0] = '\0';
	if (ref_str && ref_str->Buffer && ref_str->Length > 0)
		gb_utf16_to_ascii(ref_str, ref_a, sizeof(ref_a));

	if (!gb_devnode_interface(pdo, iface_class_guid, ref_a, ent->link, sizeof(ent->link))) {
		snprintf(ent->link, sizeof(ent->link),
			 "\\??\\ROOT#%s#%04u#{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}%s%s",
			 svc, seq,
			 iface_class_guid->Data1, iface_class_guid->Data2, iface_class_guid->Data3,
			 iface_class_guid->Data4[0], iface_class_guid->Data4[1],
			 iface_class_guid->Data4[2], iface_class_guid->Data4[3],
			 iface_class_guid->Data4[4], iface_class_guid->Data4[5],
			 iface_class_guid->Data4[6], iface_class_guid->Data4[7],
			 ref_a[0] ? "\\" : "", ref_a);
	}

	nchars = strlen(ent->link);
	buf = gb_pool_alloc_common((nchars + 1) * sizeof(WCHAR), 0x66496F49U, true);
	if (!buf) {
		kfree(ent);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	gb_ascii_to_utf16(ent->link, buf, nchars + 1);
	symbolic_link_name->Buffer = buf;
	symbolic_link_name->Length = (USHORT)(nchars * sizeof(WCHAR));
	symbolic_link_name->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));

	/* Whoever registers an interface again gets the path of the first time */
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(known, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(known->link, ent->link)) {
			spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
			kfree(ent);
			return STATUS_SUCCESS;
		}
	}
	list_add_tail(&ent->list, &gb_dev_ifaces);
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoRegisterDeviceInterface link_chars=%zu\n", nchars);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoSetDeviceInterfaceState(PUNICODE_STRING symbolic_link_name,
						   BOOLEAN enable)
{
	char link_a[GLASSBONE_MAX_NAME];
	struct gb_dev_iface_entry *ent;
	struct gb_pnp_notif_entry *ne;
	GUID iface_guid;
	bool found = false, changed = false;
	PVOID cbs[16];
	PVOID ctxs[16];
	size_t n_cbs = 0, i;
	unsigned long flags;

	if (!symbolic_link_name || !symbolic_link_name->Buffer || !symbolic_link_name->Length ||
	    (symbolic_link_name->Length & 1) || symbolic_link_name->Length > symbolic_link_name->MaximumLength ||
	    symbolic_link_name->Length / sizeof(WCHAR) >= sizeof(link_a))
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(symbolic_link_name, link_a, sizeof(link_a));

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (strcasecmp(ent->link, link_a) == 0) {
			bool new_en = (enable != 0);

			found = true;
			changed = (ent->enabled != new_en);
			ent->enabled = new_en;
			iface_guid = ent->guid;
			strscpy(link_a, ent->link, sizeof(link_a));
			if (changed)
				gb_cmnotify_interface(&ent->guid, ent->link, new_en);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoSetDeviceInterfaceState enable=%u found=%u changed=%u\n",
			(unsigned int)enable, found, changed);

	if (found && changed) {
		spin_lock_irqsave(&gb_pnp_notif_lock, flags);
		list_for_each_entry(ne, &gb_pnp_notifs, list) {
			if (ne->cat == GB_PNP_EVENT_CAT_DEV_IFACE &&
			    ne->cb_fn &&
			    memcmp(&ne->guid, &iface_guid, sizeof(GUID)) == 0) {
				if (n_cbs < ARRAY_SIZE(cbs)) {
					cbs[n_cbs] = ne->cb_fn;
					ctxs[n_cbs] = ne->ctx;
					n_cbs++;
				}
			}
		}
		spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

		for (i = 0; i < n_cbs; i++)
			gb_pnp_deliver_dev_iface_notif(cbs[i], ctxs[i],
						       &iface_guid, link_a, enable != 0);
		return STATUS_SUCCESS;
	}
	return found && enable ? STATUS_OBJECT_NAME_EXISTS : STATUS_OBJECT_NAME_NOT_FOUND;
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

/*
 * Registry-backed Windows 11 FeatureManagement (Velocity) reader.
 * Reads \Registry\Machine\SYSTEM\CurrentControlSet\Control\FeatureManagement\
 * {Overrides\<priority>\<id>, Definitions\Associations\<group_id>} directly
 * from the mounted SYSTEM hive without hardcoding any feature IDs.
 */
struct gb_feat_assoc {
	u32 obf_id;
	u32 group_id;
};

struct gb_feat_cache_entry {
	u32  feature_id;
	u32  flags;
	u32  variant_payload;
	bool found;
	bool valid;
};

#define GB_FEAT_CACHE_SIZE 256
#define GB_FEAT_ASSOC_MAX  65536U

static DEFINE_MUTEX(gb_feat_lock);
static bool gb_feat_loaded;
static u32 gb_feat_bucket_mask;
static struct gb_feat_assoc *gb_feat_assocs;
static u32 gb_feat_assoc_count;

static DEFINE_SPINLOCK(gb_feat_cache_lock);
static struct gb_feat_cache_entry gb_feat_cache[GB_FEAT_CACHE_SIZE];

static u32 gb_feat_obfuscate_id(u32 fid)
{
	u32 x = swab32(fid ^ 0x74161A4EU) ^ 0x8FB23D4FU;

	return rol32(x, 1) ^ 0x833EA8FFU;
}

static size_t gb_feat_ascii_to_w(WCHAR *dst, size_t cap, const char *src)
{
	size_t i = 0;

	while (i < cap && src[i]) {
		dst[i] = (WCHAR)(u8)src[i];
		i++;
	}
	return i;
}

static bool gb_feat_parse_u32_w(const WCHAR *w, size_t chars, u32 *out)
{
	u64 acc = 0;
	size_t i;

	if (!chars || chars > 10)
		return false;
	for (i = 0; i < chars; i++) {
		if (w[i] < (WCHAR)'0' || w[i] > (WCHAR)'9')
			return false;
		acc = acc * 10ULL + (u64)(w[i] - (WCHAR)'0');
		if (acc > U32_MAX)
			return false;
	}
	*out = (u32)acc;
	return true;
}

static int gb_feat_assoc_cmp(const void *a, const void *b)
{
	const struct gb_feat_assoc *fa = a;
	const struct gb_feat_assoc *fb = b;

	if (fa->obf_id < fb->obf_id)
		return -1;
	if (fa->obf_id > fb->obf_id)
		return 1;
	if (fa->group_id < fb->group_id)
		return -1;
	if (fa->group_id > fb->group_id)
		return 1;
	return 0;
}

static void gb_feat_ensure_loaded_locked(void)
{
	static const char ov_path_a[] =
		"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Overrides";
	static const char assoc_path_a[] =
		"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Definitions\\Associations";
	WCHAR path_w[128];
	size_t wlen;
	HANDLE ov_h = NULL, assoc_h = NULL;
	u8 *ebuf;
	u32 idx, needed;
	struct gb_feat_assoc *arr = NULL;
	u32 count = 0, cap = 0;

	if (gb_feat_loaded)
		return;

	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), ov_path_a);
	if (!NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &ov_h)))
		return;

	ebuf = kmalloc(256, GFP_KERNEL);
	if (!ebuf) {
		gb_ob_close_handle(ov_h);
		return;
	}

	gb_feat_bucket_mask = 0;
	for (idx = 0; idx < 64; idx++) {
		NTSTATUS st;
		u32 nbytes, bucket;

		needed = 0;
		st = gb_cm_enumerate_key(ov_h, idx, 0 /* KeyBasicInformation */,
					 ebuf, 256, &needed);
		if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
			continue;
		if (!NT_SUCCESS(st))
			break;
		nbytes = *(u32 *)(ebuf + 12);
		if (nbytes > 240U || (nbytes & 1U))
			continue;
		if (gb_feat_parse_u32_w((const WCHAR *)(ebuf + 16), nbytes / 2U, &bucket) &&
		    bucket < 16U)
			gb_feat_bucket_mask |= (u32)BIT(bucket);
	}
	gb_ob_close_handle(ov_h);

	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), assoc_path_a);
	if (NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &assoc_h))) {
		u8 *vbuf = kmalloc(256, GFP_KERNEL);

		if (vbuf) {
			for (idx = 0; idx < 4096; idx++) {
				NTSTATUS st;
				u32 nbytes, group_id, vidx;
				HANDLE grp_h = NULL;

				needed = 0;
				st = gb_cm_enumerate_key(assoc_h, idx, 0, ebuf, 256, &needed);
				if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
					continue;
				if (!NT_SUCCESS(st))
					break;
				nbytes = *(u32 *)(ebuf + 12);
				if (nbytes > 240U || (nbytes & 1U))
					continue;
				if (!gb_feat_parse_u32_w((const WCHAR *)(ebuf + 16),
							 nbytes / 2U, &group_id))
					continue;
				if (!NT_SUCCESS(gb_cm_open_key(assoc_h,
							       (const WCHAR *)(ebuf + 16),
							       nbytes / 2U, 0x00000240U, &grp_h)))
					continue;
				for (vidx = 0; vidx < 4096 && count < GB_FEAT_ASSOC_MAX; vidx++) {
					NTSTATUS vst;
					u32 vnbytes, obf_id, vneeded = 0;

					vst = gb_cm_enumerate_value(grp_h, vidx,
								    0 /* KeyValueBasicInformation */,
								    vbuf, 256, &vneeded);
					if (vst == STATUS_BUFFER_OVERFLOW ||
					    vst == STATUS_BUFFER_TOO_SMALL)
						continue;
					if (!NT_SUCCESS(vst))
						break;
					vnbytes = *(u32 *)(vbuf + 8);
					if (vnbytes > 240U || (vnbytes & 1U))
						continue;
					if (!gb_feat_parse_u32_w((const WCHAR *)(vbuf + 12),
								 vnbytes / 2U, &obf_id))
						continue;
					if (count == cap) {
						u32 ncap = cap ? min(cap * 2U, GB_FEAT_ASSOC_MAX) : 256U;
						struct gb_feat_assoc *narr;

						if (ncap <= cap)
							break;
						narr = kvmalloc_array(ncap, sizeof(*narr), GFP_KERNEL);
						if (!narr)
							break;
						if (arr && count)
							memcpy(narr, arr, count * sizeof(*narr));
						kvfree(arr);
						arr = narr;
						cap = ncap;
					}
					arr[count].obf_id = obf_id;
					arr[count].group_id = group_id;
					count++;
				}
				gb_ob_close_handle(grp_h);
			}
			kfree(vbuf);
		}
		gb_ob_close_handle(assoc_h);
	}
	kfree(ebuf);

	if (arr && count > 1U)
		sort(arr, count, sizeof(*arr), gb_feat_assoc_cmp, NULL);
	gb_feat_assocs = arr;
	gb_feat_assoc_count = count;
	smp_store_release(&gb_feat_loaded, true);

	if (unlikely(gb_trace_session))
		pr_info("glassbone[feat]: loaded FeatureManagement buckets=0x%x assocs=%u\n",
			gb_feat_bucket_mask, gb_feat_assoc_count);
}

static bool gb_feat_query_dword_val(HANDLE kh, const WCHAR *name, size_t chars, u32 *out)
{
	u8 buf[32];
	u32 needed = 0, type, dlen;

	if (!NT_SUCCESS(gb_cm_query_value(kh, name, chars, 2 /* KeyValuePartialInformation */,
					  buf, sizeof(buf), &needed)))
		return false;
	type = *(u32 *)(buf + 4);
	dlen = *(u32 *)(buf + 8);
	if (type != 4U /* REG_DWORD */ || dlen < 4U)
		return false;
	*out = *(u32 *)(buf + 12);
	return true;
}

static bool gb_feat_has_val(HANDLE kh, const WCHAR *name, size_t chars)
{
	u8 buf[32];
	u32 needed = 0;
	NTSTATUS st;

	st = gb_cm_query_value(kh, name, chars, 2 /* KeyValuePartialInformation */,
			       buf, sizeof(buf), &needed);
	return NT_SUCCESS(st) || st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL;
}

static bool gb_feat_read_override_key(u32 bucket, u32 key_id, bool from_assoc,
				      u32 *out_flags, u32 *out_payload)
{
	static const WCHAR w_enabled_state[] = {
		'E', 'n', 'a', 'b', 'l', 'e', 'd', 'S', 't', 'a', 't', 'e'
	};
	static const WCHAR w_variant[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't'
	};
	static const WCHAR w_payload_kind[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't', 'P', 'a', 'y', 'l', 'o', 'a', 'd', 'K', 'i', 'n', 'd'
	};
	static const WCHAR w_payload[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't', 'P', 'a', 'y', 'l', 'o', 'a', 'd'
	};
	static const WCHAR w_flight_id[] = {
		'F', 'l', 'i', 'g', 'h', 't', 'I', 'd'
	};
	char path_a[128];
	WCHAR path_w[128];
	size_t wlen;
	HANDLE kh = NULL;
	u32 enabled_state = 0, variant = 0, payload_kind = 0, payload = 0;
	u32 rep_prio;
	bool has_state, has_var, has_pk, has_pay, has_flight;

	snprintf(path_a, sizeof(path_a),
		 "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Overrides\\%u\\%u",
		 bucket, key_id);
	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), path_a);
	if (!NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &kh)))
		return false;

	has_state = gb_feat_query_dword_val(kh, w_enabled_state,
					    ARRAY_SIZE(w_enabled_state), &enabled_state);
	has_var = gb_feat_query_dword_val(kh, w_variant, ARRAY_SIZE(w_variant), &variant);
	has_pk = gb_feat_query_dword_val(kh, w_payload_kind,
					 ARRAY_SIZE(w_payload_kind), &payload_kind);
	has_pay = gb_feat_query_dword_val(kh, w_payload, ARRAY_SIZE(w_payload), &payload);
	has_flight = gb_feat_has_val(kh, w_flight_id, ARRAY_SIZE(w_flight_id));
	gb_ob_close_handle(kh);

	if (!has_state && !has_var && !has_pk && !has_pay)
		return false;
	if (enabled_state == 0U && variant == 0U && payload_kind == 0U && payload == 0U)
		return false;

	rep_prio = (from_assoc && bucket == 15U) ? 0U : (bucket & 0xFU);
	*out_flags = rep_prio |
		     ((enabled_state & 3U) * 16U) |
		     ((bucket == 4U || has_flight) ? (u32)BIT(6) : 0U) |
		     ((variant & 0x3FU) * 256U) |
		     ((payload_kind & 3U) * 16384U);
	*out_payload = payload;
	return true;
}

static bool gb_feat_lookup_locked(u32 feature_id, u32 *out_flags, u32 *out_payload)
{
	u32 obf_id = gb_feat_obfuscate_id(feature_id);
	u32 lo = 0, hi = gb_feat_assoc_count, first = gb_feat_assoc_count, last = gb_feat_assoc_count;
	int bucket;

	if (gb_feat_assocs && gb_feat_assoc_count) {
		while (lo < hi) {
			u32 mid = lo + (hi - lo) / 2U;

			if (gb_feat_assocs[mid].obf_id < obf_id)
				lo = mid + 1U;
			else
				hi = mid;
		}
		if (lo < gb_feat_assoc_count && gb_feat_assocs[lo].obf_id == obf_id) {
			first = lo;
			last = lo;
			while (last < gb_feat_assoc_count && gb_feat_assocs[last].obf_id == obf_id)
				last++;
		}
	}

	for (bucket = 15; bucket >= 0; bucket--) {
		u32 i;

		if (!(gb_feat_bucket_mask & (u32)BIT(bucket)))
			continue;
		if (gb_feat_read_override_key((u32)bucket, obf_id, false, out_flags, out_payload))
			return true;
		for (i = first; i < last; i++) {
			if (gb_feat_read_override_key((u32)bucket, gb_feat_assocs[i].group_id,
						      true, out_flags, out_payload))
				return true;
		}
	}
	return false;
}

static void gb_feat_exit(void)
{
	unsigned long iflags;

	mutex_lock(&gb_feat_lock);
	kvfree(gb_feat_assocs);
	gb_feat_assocs = NULL;
	gb_feat_assoc_count = 0;
	gb_feat_bucket_mask = 0;
	smp_store_release(&gb_feat_loaded, false);
	mutex_unlock(&gb_feat_lock);

	spin_lock_irqsave(&gb_feat_cache_lock, iflags);
	memset(gb_feat_cache, 0, sizeof(gb_feat_cache));
	spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
}

static NTSTATUS NTAPI nt_RtlQueryFeatureConfiguration(ULONG feature_id,
						      ULONG config_type,
						      ULONGLONG *change_stamp,
						      PVOID feature_config)
{
	u32 flags = 0, payload = 0;
	bool found = false, cached = false;
	NTSTATUS st;
	unsigned long iflags;

	if (change_stamp)
		*change_stamp = 1ULL;

	if (smp_load_acquire(&gb_feat_loaded)) {
		struct gb_feat_cache_entry *ce;

		spin_lock_irqsave(&gb_feat_cache_lock, iflags);
		ce = &gb_feat_cache[feature_id & (GB_FEAT_CACHE_SIZE - 1)];
		if (ce->valid && ce->feature_id == (u32)feature_id) {
			found = ce->found;
			flags = ce->flags;
			payload = ce->variant_payload;
			cached = true;
		}
		spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
	}

	if (!cached && !in_atomic() && !irqs_disabled()) {
		bool loaded_now;

		mutex_lock(&gb_feat_lock);
		gb_feat_ensure_loaded_locked();
		loaded_now = gb_feat_loaded;
		if (loaded_now)
			found = gb_feat_lookup_locked((u32)feature_id, &flags, &payload);
		mutex_unlock(&gb_feat_lock);

		if (loaded_now) {
			struct gb_feat_cache_entry *ce;

			spin_lock_irqsave(&gb_feat_cache_lock, iflags);
			ce = &gb_feat_cache[feature_id & (GB_FEAT_CACHE_SIZE - 1)];
			ce->feature_id = (u32)feature_id;
			ce->flags = flags;
			ce->variant_payload = payload;
			ce->found = found;
			ce->valid = true;
			spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
		}
	}

	if (found) {
		if (feature_config) {
			*(u32 *)((u8 *)feature_config + 0) = (u32)feature_id;
			*(u32 *)((u8 *)feature_config + 4) = flags;
			*(u32 *)((u8 *)feature_config + 8) = payload;
		}
		st = STATUS_SUCCESS;
	} else {
		if (feature_config)
			memset(feature_config, 0, 12);
		st = STATUS_NOT_FOUND;
	}

	if (unlikely(gb_trace_session)) {
		static atomic_t feat_logs = ATOMIC_INIT(0);

		if (!strcmp(current->comm, "gbctl") || atomic_inc_return(&feat_logs) <= 40)
			pr_info("glassbone[feat]: RtlQueryFeatureConfiguration comm=%s pid=%d id=%u(0x%x) type=%u -> st=%08x flags=%08x pay=%08x\n",
				current->comm, task_pid_vnr(current),
				(u32)feature_id, (u32)feature_id, (u32)config_type,
				(u32)st, found ? flags : 0U, found ? payload : 0U);
	}
	return st;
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
		*out_reg = &gb_opaque_handle_sentinel;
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
		*out_reg = &gb_opaque_handle_sentinel;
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

static ULONG NTAPI nt_RtlPrefixUnicodeString(const UNICODE_STRING *prefix,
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

NTSTATUS gb_nt_guid_from_string(const UNICODE_STRING *text, GUID *guid)
{
	return nt_RtlGUIDFromString(text, guid);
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

static ULONG NTAPI nt_RtlTestBit(const RTL_BITMAP *bm, ULONG bit)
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

static ULONG NTAPI nt_RtlFindNextForwardRunClear(const RTL_BITMAP *bm, ULONG from_idx,
						PULONG start_run_idx)
{
	ULONG i, start, len = 0;

	if (start_run_idx)
		*start_run_idx = 0;
	if (!bm || !bm->Buffer || from_idx >= bm->SizeOfBitMap)
		return 0;
	i = from_idx;
	while (i < bm->SizeOfBitMap && nt_RtlTestBit(bm, i))
		i++;
	if (i >= bm->SizeOfBitMap) {
		if (start_run_idx)
			*start_run_idx = bm->SizeOfBitMap;
		return 0;
	}
	start = i;
	while (i < bm->SizeOfBitMap && !nt_RtlTestBit(bm, i)) {
		len++;
		i++;
	}
	if (start_run_idx)
		*start_run_idx = start;
	return len;
}

/* RTL_BITMAP_EX (64-bit Windows 10/11 extended bitmap) */
typedef struct _GB_RTL_BITMAP_EX {
	ULONG64  SizeOfBitMap;
	ULONG64 *Buffer;
} GB_RTL_BITMAP_EX, *PGB_RTL_BITMAP_EX;

static void NTAPI nt_RtlInitializeBitMapEx(PGB_RTL_BITMAP_EX bm, ULONG64 *buf, ULONG64 size_bits)
{
	if (!bm)
		return;
	bm->SizeOfBitMap = size_bits;
	bm->Buffer = buf;
}

static void NTAPI nt_RtlClearAllBitsEx(PGB_RTL_BITMAP_EX bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0, (size_t)(((bm->SizeOfBitMap + 63ULL) / 64ULL) * sizeof(ULONG64)));
}

static void NTAPI nt_RtlSetBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit / 64ULL] |= BIT_ULL(bit & 63ULL);
}

static void NTAPI nt_RtlClearBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit / 64ULL] &= ~BIT_ULL(bit & 63ULL);
}

static bool gb_bm_ex_test(const GB_RTL_BITMAP_EX *bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return false;
	return (bm->Buffer[bit / 64ULL] & BIT_ULL(bit & 63ULL)) != 0ULL;
}

static ULONG NTAPI nt_RtlAreBitsClearEx(const GB_RTL_BITMAP_EX *bm, ULONG64 start, ULONG64 count)
{
	ULONG64 i;

	if (!bm || !bm->Buffer || count == 0 || start >= bm->SizeOfBitMap ||
	    count > bm->SizeOfBitMap - start)
		return 0;
	for (i = 0; i < count; i++) {
		if (gb_bm_ex_test(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG64 NTAPI nt_RtlFindSetBitsEx(const GB_RTL_BITMAP_EX *bm, ULONG64 count, ULONG64 hint)
{
	ULONG64 start, i, run = 0;

	if (!bm || !bm->Buffer || count == 0 || count > bm->SizeOfBitMap)
		return ~0ULL;
	start = (hint < bm->SizeOfBitMap) ? hint : 0ULL;
	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG64 idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (gb_bm_ex_test(bm, idx)) {
			if (++run == count)
				return idx + 1ULL - count;
		} else {
			run = 0;
		}
	}
	return ~0ULL;
}

static void NTAPI nt_RtlCopyBitMapEx(const GB_RTL_BITMAP_EX *src, PGB_RTL_BITMAP_EX dst,
				     ULONG64 bit_off)
{
	ULONG64 i, n;

	if (!src || !src->Buffer || !dst || !dst->Buffer || bit_off >= dst->SizeOfBitMap)
		return;
	n = min(src->SizeOfBitMap, dst->SizeOfBitMap - bit_off);
	for (i = 0; i < n; i++) {
		if (gb_bm_ex_test(src, i))
			nt_RtlSetBitEx(dst, bit_off + i);
		else
			nt_RtlClearBitEx(dst, bit_off + i);
	}
}

static void NTAPI nt_RtlIntersectBitMapsEx(PGB_RTL_BITMAP_EX bm1, const GB_RTL_BITMAP_EX *bm2)
{
	ULONG64 i, n;

	if (!bm1 || !bm1->Buffer || !bm2 || !bm2->Buffer)
		return;
	n = min(bm1->SizeOfBitMap, bm2->SizeOfBitMap);
	for (i = 0; i < n; i++) {
		if (gb_bm_ex_test(bm1, i) && !gb_bm_ex_test(bm2, i))
			nt_RtlClearBitEx(bm1, i);
	}
	for (; i < bm1->SizeOfBitMap; i++)
		nt_RtlClearBitEx(bm1, i);
}

static SIZE_T NTAPI nt_RtlNumberOfSetBitsUlongPtr(ULONG_PTR target)
{
	return (SIZE_T)hweight_long(target);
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

static ULONG NTAPI nt_RtlEqualSid(PSID s1, PSID s2)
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
	if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl"))) {
		static atomic_t sd_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&sd_logs) <= 20)
			pr_info("glassbone[se]: RtlSetDaclSecurityDescriptor sd=%px present=%u dacl=%px aces=%u\n",
				sd, (u32)dacl_present, dacl,
				dacl ? (u32)dacl->AceCount : 0U);
	}
	return STATUS_SUCCESS;
}

#ifndef SE_OWNER_DEFAULTED
#define SE_OWNER_DEFAULTED              0x0001U
#endif
#ifndef SE_GROUP_DEFAULTED
#define SE_GROUP_DEFAULTED              0x0002U
#endif
#ifndef SE_SACL_PRESENT
#define SE_SACL_PRESENT                 0x0010U
#endif
#ifndef SE_SACL_DEFAULTED
#define SE_SACL_DEFAULTED               0x0020U
#endif
#ifndef ACCESS_DENIED_ACE_TYPE
#define ACCESS_DENIED_ACE_TYPE          1U
#endif

struct gb_sd_rel {
	UCHAR  Revision;
	UCHAR  Sbz1;
	USHORT Control;
	ULONG  Owner;
	ULONG  Group;
	ULONG  Sacl;
	ULONG  Dacl;
};
_Static_assert(sizeof(struct gb_sd_rel) == 20, "x64 SECURITY_DESCRIPTOR_RELATIVE size");

static void gb_sd_get_ptrs(PVOID raw_sd, PSID *owner, PSID *group, PACL *sacl, PACL *dacl)
{
	PSECURITY_DESCRIPTOR abs = (PSECURITY_DESCRIPTOR)raw_sd;
	struct gb_sd_rel *rel = (struct gb_sd_rel *)raw_sd;

	if (abs->Control & SE_SELF_RELATIVE) {
		if (owner)
			*owner = rel->Owner ? (PSID)((u8 *)raw_sd + rel->Owner) : NULL;
		if (group)
			*group = rel->Group ? (PSID)((u8 *)raw_sd + rel->Group) : NULL;
		if (sacl)
			*sacl = ((rel->Control & SE_SACL_PRESENT) && rel->Sacl) ?
				(PACL)((u8 *)raw_sd + rel->Sacl) : NULL;
		if (dacl)
			*dacl = ((rel->Control & SE_DACL_PRESENT) && rel->Dacl) ?
				(PACL)((u8 *)raw_sd + rel->Dacl) : NULL;
	} else {
		if (owner)
			*owner = (PSID)abs->Owner;
		if (group)
			*group = (PSID)abs->Group;
		if (sacl)
			*sacl = (abs->Control & SE_SACL_PRESENT) ? abs->Sacl : NULL;
		if (dacl)
			*dacl = (abs->Control & SE_DACL_PRESENT) ? abs->Dacl : NULL;
	}
}

static NTSTATUS NTAPI nt_RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR sd,
						      BOOLEAN *dacl_present,
						      PACL *dacl,
						      BOOLEAN *dacl_defaulted)
{
	PACL resolved = NULL;

	if (!sd || !dacl_present || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_DACL_PRESENT) {
		gb_sd_get_ptrs(sd, NULL, NULL, NULL, &resolved);
		*dacl_present = 1;
		if (dacl)
			*dacl = resolved;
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
	PSID owner = NULL, group = NULL;
	PACL sacl = NULL, dacl = NULL;
	ULONG total;

	if (!sd)
		return 0;
	gb_sd_get_ptrs(sd, &owner, &group, &sacl, &dacl);
	total = (sd->Control & SE_SELF_RELATIVE) ?
		(ULONG)sizeof(struct gb_sd_rel) : (ULONG)sizeof(SECURITY_DESCRIPTOR);
	if (owner)
		total += ALIGN(nt_RtlLengthSid(owner), 4U);
	if (group)
		total += ALIGN(nt_RtlLengthSid(group), 4U);
	if (sacl)
		total += ALIGN((ULONG)sacl->AclSize, 4U);
	if (dacl)
		total += ALIGN((ULONG)dacl->AclSize, 4U);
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

static NTSTATUS gb_rtl_add_std_ace(PACL acl, UCHAR ace_type, UCHAR ace_flags,
				   ACCESS_MASK access_mask, PSID sid)
{
	ULONG sid_len, ace_size;
	size_t off;
	USHORT i;
	PACCESS_ALLOWED_ACE ace;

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
	ace->Header.AceType = ace_type;
	ace->Header.AceFlags = ace_flags;
	ace->Header.AceSize = (USHORT)ace_size;
	ace->Mask = access_mask;
	memcpy((u8 *)ace + offsetof(ACCESS_ALLOWED_ACE, SidStart), sid, sid_len);
	acl->AceCount++;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAddAccessAllowedAce(PACL acl, ULONG ace_rev,
						ACCESS_MASK access_mask, PSID sid)
{
	NTSTATUS st;

	(void)ace_rev;
	st = gb_rtl_add_std_ace(acl, ACCESS_ALLOWED_ACE_TYPE, 0, access_mask, sid);
	if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl"))) {
		static atomic_t ace_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&ace_logs) <= 30) {
			const u8 *s = (const u8 *)sid;
			u32 sub0 = (s && s[1] >= 1) ? *(const u32 *)(s + 8) : 0U;

			pr_info("glassbone[se]: RtlAddAccessAllowedAce acl=%px mask=0x%x sid_auth=%u sid_cnt=%u sub0=%u -> 0x%08x\n",
				acl, (u32)access_mask, s ? (u32)s[7] : 0U,
				s ? (u32)s[1] : 0U, sub0, (u32)st);
		}
	}
	return st;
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
	HANDLE h = NULL;
	bool close_h = false;
	NTSTATUS st;
	size_t vn;

	if (!value_name)
		return STATUS_INVALID_PARAMETER;
	st = gb_rtl_reg_open_or_create(relative_to, path, true, &h, &close_h);
	if (!NT_SUCCESS(st))
		return st;
	vn = gb_wstr_len(value_name, 256);
	st = gb_cm_set_value(h, value_name, vn, value_type, (const u8 *)value_data, value_len);
	if (unlikely(gb_trace_nt)) {
		char vn_a[96];
		UNICODE_STRING u = { (USHORT)(vn * 2), (USHORT)(vn * 2), (WCHAR *)value_name };

		gb_utf16_to_ascii(&u, vn_a, sizeof(vn_a));
		pr_info("glassbone[trace]: RtlWriteRegistryValue(rel=%u, '%s', type=%u, len=%u) -> 0x%08x\n",
			relative_to, vn_a, value_type, value_len, (u32)st);
	}
	if (close_h)
		gb_ob_close_handle(h);
	return st;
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

struct file *gb_khandle_ref_file(HANDLE handle)
{
	struct gb_khandle_entry *ent;
	struct file *filp = NULL;
	unsigned long flags;

	if (!handle)
		return NULL;
	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(handle);
	if (ent && ent->kind == GB_KHND_FILE && ent->filp)
		filp = get_file(ent->filp);
	spin_unlock_irqrestore(&gb_khandle_lock, flags);
	return filp;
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
	{
		NTSTATUS fst = gb_file_query_info_kernel(file_handle, iosb, file_info,
							 length, info_class);

		if (fst != STATUS_INVALID_HANDLE)
			return fst;
	}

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
		struct timespec64 mt = inode_get_mtime(inode);
		LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
			      (LONGLONG)(mt.tv_nsec / 100);

		if (length < sizeof(bi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&bi, 0, sizeof(bi));
		bi.CreationTime.QuadPart = ft;
		bi.LastAccessTime.QuadPart = ft;
		bi.LastWriteTime.QuadPart = ft;
		bi.ChangeTime.QuadPart = ft;
		bi.FileAttributes = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		memcpy(file_info, &bi, sizeof(bi));
		written = sizeof(bi);
		st = STATUS_SUCCESS;
		break;
	}
	case 6: { /* FileInternalInformation (8B) */
		u64 ino = (u64)inode->i_ino;

		if (length < sizeof(ino)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memcpy(file_info, &ino, sizeof(ino));
		written = sizeof(ino);
		st = STATUS_SUCCESS;
		break;
	}
	case 34: { /* FileNetworkOpenInformation (56B) */
		struct {
			LONGLONG creation_time;
			LONGLONG last_access_time;
			LONGLONG last_write_time;
			LONGLONG change_time;
			LONGLONG alloc_size;
			LONGLONG end_of_file;
			ULONG    attrs;
			ULONG    pad;
		} ni;
		struct timespec64 mt = inode_get_mtime(inode);
		LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
			      (LONGLONG)(mt.tv_nsec / 100);
		loff_t sz = i_size_read(inode);

		if (length < sizeof(ni)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&ni, 0, sizeof(ni));
		ni.creation_time = ft;
		ni.last_access_time = ft;
		ni.last_write_time = ft;
		ni.change_time = ft;
		ni.alloc_size = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		ni.end_of_file = (LONGLONG)sz;
		ni.attrs = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		memcpy(file_info, &ni, sizeof(ni));
		written = sizeof(ni);
		st = STATUS_SUCCESS;
		break;
	}
	case 51: { /* FileIsRemoteDeviceInformation (1B BOOLEAN) */
		if (length < 1) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		*(u8 *)file_info = 0; /* local device */
		written = 1;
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

static NTSTATUS NTAPI nt_IoQueryFileInformation(PVOID file_object,
						ULONG info_class,
						ULONG length,
						PVOID file_info,
						PULONG returned_length)
{
	struct file *filp = NULL;
	struct inode *inode = NULL;
	bool is_dir = false;
	NTSTATUS st = STATUS_INVALID_INFO_CLASS;
	ULONG written = 0;

	if (returned_length)
		*returned_length = 0;
	if (!file_object || !file_info || !returned_length)
		return STATUS_INVALID_PARAMETER;

	filp = gb_file_ref_object_filp(file_object, &is_dir);
	if (filp)
		inode = file_inode(filp);

	switch (info_class) {
	case 4: { /* FileBasicInformation */
		FILE_BASIC_INFORMATION bi;

		if (length < sizeof(bi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&bi, 0, sizeof(bi));
		if (inode) {
			struct timespec64 mt = inode_get_mtime(inode);
			LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
				      (LONGLONG)(mt.tv_nsec / 100);

			bi.CreationTime.QuadPart = ft;
			bi.LastAccessTime.QuadPart = ft;
			bi.LastWriteTime.QuadPart = ft;
			bi.ChangeTime.QuadPart = ft;
			bi.FileAttributes = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		} else {
			bi.FileAttributes = is_dir ? 0x10U : 0x80U;
		}
		memcpy(file_info, &bi, sizeof(bi));
		written = sizeof(bi);
		st = STATUS_SUCCESS;
		break;
	}
	case 5: { /* FileStandardInformation */
		FILE_STANDARD_INFORMATION si;
		loff_t sz = inode ? i_size_read(inode) : 0;

		if (length < sizeof(si)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&si, 0, sizeof(si));
		si.EndOfFile.QuadPart = (LONGLONG)sz;
		si.AllocationSize.QuadPart = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		si.NumberOfLinks = inode ? inode->i_nlink : 1U;
		si.Directory = (inode ? S_ISDIR(inode->i_mode) : is_dir) ? 1 : 0;
		memcpy(file_info, &si, sizeof(si));
		written = sizeof(si);
		st = STATUS_SUCCESS;
		break;
	}
	case 6: { /* FileInternalInformation (8B) */
		u64 ino = inode ? (u64)inode->i_ino : (u64)(uintptr_t)file_object;

		if (length < sizeof(ino)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memcpy(file_info, &ino, sizeof(ino));
		written = sizeof(ino);
		st = STATUS_SUCCESS;
		break;
	}
	case 9:  /* FileNameInformation */
	case 48: /* FileNormalizedNameInformation */ {
		u32 bytes = 0;

		st = gb_file_name_information(file_object, file_info, length, &bytes);
		written = bytes;
		break;
	}
	case 14: { /* FilePositionInformation */
		FILE_POSITION_INFORMATION pi;

		if (length < sizeof(pi)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		pi.CurrentByteOffset.QuadPart = filp ? (LONGLONG)filp->f_pos : 0LL;
		memcpy(file_info, &pi, sizeof(pi));
		written = sizeof(pi);
		st = STATUS_SUCCESS;
		break;
	}
	case 34: { /* FileNetworkOpenInformation (56B) */
		struct {
			LONGLONG creation_time;
			LONGLONG last_access_time;
			LONGLONG last_write_time;
			LONGLONG change_time;
			LONGLONG alloc_size;
			LONGLONG end_of_file;
			ULONG    attrs;
			ULONG    pad;
		} ni;
		loff_t sz = inode ? i_size_read(inode) : 0;

		if (length < sizeof(ni)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		memset(&ni, 0, sizeof(ni));
		if (inode) {
			struct timespec64 mt = inode_get_mtime(inode);
			LONGLONG ft = ((LONGLONG)mt.tv_sec + 11644473600LL) * 10000000LL +
				      (LONGLONG)(mt.tv_nsec / 100);

			ni.creation_time = ft;
			ni.last_access_time = ft;
			ni.last_write_time = ft;
			ni.change_time = ft;
			ni.attrs = S_ISDIR(inode->i_mode) ? 0x10U : 0x80U;
		} else {
			ni.attrs = is_dir ? 0x10U : 0x80U;
		}
		ni.alloc_size = (LONGLONG)ALIGN((u64)sz, 4096ULL);
		ni.end_of_file = (LONGLONG)sz;
		memcpy(file_info, &ni, sizeof(ni));
		written = sizeof(ni);
		st = STATUS_SUCCESS;
		break;
	}
	case 51: { /* FileIsRemoteDeviceInformation (1B BOOLEAN) */
		if (length < 1) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		*(u8 *)file_info = 0;
		written = 1;
		st = STATUS_SUCCESS;
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	if (filp)
		fput(filp);
	*returned_length = written;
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
	const UNICODE_STRING *name = (obj_attr && obj_attr->ObjectName &&
				      obj_attr->ObjectName->Length > 0) ?
				     obj_attr->ObjectName : NULL;
	ULONG attrs = obj_attr ? obj_attr->Attributes : 0;
	HANDLE root = obj_attr ? obj_attr->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!event_handle)
		return STATUS_INVALID_PARAMETER;
	*event_handle = NULL;
	if (!gb_ke_event_type)
		return STATUS_INSUFFICIENT_RESOURCES;

	st = gb_ob_create_object(gb_ke_event_type, name, attrs, root, sizeof(KEVENT), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_event((PKEVENT)obj, event_type, initial_state != 0);
	st = gb_ob_insert(obj, desired_access ? desired_access : 0x001F0003U,
			  0, NULL, event_handle);
	if (!NT_SUCCESS(st) && name && unlikely(gb_trace_nt)) {
		char nbuf[128];

		gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwCreateEvent('%s') failed: 0x%08x\n", nbuf, (u32)st);
	}
	return st;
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

/* ---------------- Comprehensive Standard NT 10/11 WDM & Minifilter APIs ---------------- */

#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES            ((NTSTATUS)0x80000006U)
#endif
#ifndef STATUS_NOT_SUPPORTED
#endif
#ifndef STATUS_VARIABLE_NOT_FOUND
#define STATUS_VARIABLE_NOT_FOUND       ((NTSTATUS)0xC0000100U)
#endif
#ifndef STATUS_NAME_TOO_LONG
#endif
#ifndef STATUS_FLT_NO_DEVICE_OBJECT
#define STATUS_FLT_NO_DEVICE_OBJECT     ((NTSTATUS)0xC01C0019U)
#endif

typedef UCHAR                *PUCHAR;
typedef USHORT               *PUSHORT;
typedef BOOLEAN              *PBOOLEAN;
typedef LONG                 *PLONG;
typedef ULONGLONG            *PULONGLONG;
typedef ULONG_PTR            *PULONG_PTR;
typedef const UNICODE_STRING *PCUNICODE_STRING;
typedef struct _GB_LUID {
	ULONG LowPart;
	LONG  HighPart;
} LUID, *PLUID;

/* Per-task TopLevelIrp storage (small fixed slot table keyed by current) */
#define GB_MAX_TOPLEVEL_SLOTS 64
struct gb_toplevel_slot {
	struct task_struct *task;
	PIRP                irp;
};
static DEFINE_SPINLOCK(gb_toplevel_lock);
static struct gb_toplevel_slot gb_toplevel_slots[GB_MAX_TOPLEVEL_SLOTS];

static PIRP NTAPI nt_IoGetTopLevelIrp(void)
{
	unsigned long flags;
	PIRP res = NULL;
	int i;

	spin_lock_irqsave(&gb_toplevel_lock, flags);
	for (i = 0; i < GB_MAX_TOPLEVEL_SLOTS; i++) {
		if (gb_toplevel_slots[i].task == current) {
			res = gb_toplevel_slots[i].irp;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_toplevel_lock, flags);
	return res;
}

static void NTAPI nt_IoSetTopLevelIrp(PIRP irp)
{
	unsigned long flags;
	int i, free_idx = -1;

	spin_lock_irqsave(&gb_toplevel_lock, flags);
	for (i = 0; i < GB_MAX_TOPLEVEL_SLOTS; i++) {
		if (gb_toplevel_slots[i].task == current) {
			if (!irp) {
				gb_toplevel_slots[i].task = NULL;
				gb_toplevel_slots[i].irp = NULL;
			} else {
				gb_toplevel_slots[i].irp = irp;
			}
			spin_unlock_irqrestore(&gb_toplevel_lock, flags);
			return;
		}
		if (free_idx < 0 && !gb_toplevel_slots[i].task)
			free_idx = i;
	}
	if (irp && free_idx >= 0) {
		gb_toplevel_slots[free_idx].task = current;
		gb_toplevel_slots[free_idx].irp = irp;
	}
	spin_unlock_irqrestore(&gb_toplevel_lock, flags);
}

static PDEVICE_OBJECT NTAPI nt_IoGetDeviceAttachmentBaseRef(PDEVICE_OBJECT dev_obj)
{
	return gb_host_reference_stack(dev_obj, true);
}

static PDEVICE_OBJECT NTAPI nt_IoGetLowerDeviceObject(PDEVICE_OBJECT dev_obj)
{
	PDEVICE_OBJECT lower;

	if (!dev_obj || !dev_obj->DeviceObjectExtension)
		return NULL;
	lower = dev_obj->DeviceObjectExtension->AttachedTo;
	if (lower)
		nt_ObfReferenceObject(lower);
	return lower;
}

static NTSTATUS NTAPI nt_IoGetDiskDeviceObject(PDEVICE_OBJECT fs_dev, PDEVICE_OBJECT *disk_dev)
{
	if (!disk_dev)
		return STATUS_INVALID_PARAMETER;
	*disk_dev = fs_dev;
	if (!fs_dev)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(fs_dev);
	return STATUS_SUCCESS;
}

static const ULONG gb_file_generic_mapping[4] = {
	0x00120089U, /* FILE_GENERIC_READ */
	0x00120116U, /* FILE_GENERIC_WRITE */
	0x001200A0U, /* FILE_GENERIC_EXECUTE */
	0x001F01FFU, /* FILE_ALL_ACCESS */
};

static const void *NTAPI nt_IoGetFileObjectGenericMapping(void)
{
	return gb_file_generic_mapping;
}

static NTSTATUS NTAPI nt_IoQueryFileDosDeviceName(PVOID file_obj, PUNICODE_STRING *out_name)
{
	static const char volume[] = "\\Device\\HarddiskVolume1";
	static const char dos[] = "\\??\\";
	PUNICODE_STRING ustr;
	const char *path;
	size_t cap;
	char *name;
	int n;

	if (!out_name || !file_obj)
		return STATUS_INVALID_PARAMETER;
	name = kmalloc(GLASSBONE_MAX_WIN_PATH, GFP_KERNEL);
	if (!name)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (!gb_file_query_object_name(file_obj, name, GLASSBONE_MAX_WIN_PATH)) {
		kfree(name);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	path = name;
	if (!strncasecmp(path, volume, sizeof(volume) - 1))
		path += sizeof(volume) - 1;
	else if (!strncmp(path, dos, sizeof(dos) - 1))
		path += sizeof(dos) - 1;
	cap = strlen(path) + sizeof("C:");
	ustr = gb_pool_alloc_common(sizeof(*ustr) + cap * sizeof(WCHAR), 0x6E446F49U, true);
	if (ustr) {
		ustr->Buffer = (WCHAR *)(ustr + 1);
		n = path == name || *path != '\\' ? 0 : gb_ascii_to_utf16("C:", ustr->Buffer, cap);
		n += gb_name_to_wide(path, strlen(path), ustr->Buffer + n, cap - n);
		ustr->Length = (USHORT)(n * sizeof(WCHAR));
		ustr->MaximumLength = (USHORT)(cap * sizeof(WCHAR));
		*out_name = ustr;
	}
	kfree(name);
	return ustr ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static NTSTATUS NTAPI nt_IoVolumeDeviceToDosName(PVOID vol_dev, PUNICODE_STRING dos_name)
{
	const char letter = gb_volume_letter(vol_dev);
	const char drive[] = { letter ? letter : 'C', ':', '\0' };
	WCHAR *buf;
	int n;

	if (!dos_name)
		return STATUS_INVALID_PARAMETER;
	buf = gb_pool_alloc_common(8, 0x64566F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_ascii_to_utf16(drive, buf, 4);
	dos_name->Buffer = buf;
	dos_name->Length = (USHORT)(n * sizeof(WCHAR));
	dos_name->MaximumLength = 8;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoGetRequestorSessionId(PIRP irp, PULONG session_id)
{
	PEPROCESS process = nt_IoGetRequestorProcess(irp);

	if (!session_id)
		return STATUS_INVALID_PARAMETER;
	*session_id = process ? gb_ps_process_session_id(process) : 0;
	return STATUS_SUCCESS;
}

static PIO_STACK_LOCATION NTAPI nt_IoGetCurrentIrpStackLocation(PIRP irp)
{
	return irp ? irp->Tail.CurrentStackLocation : NULL;
}

static PIRP NTAPI nt_IoBuildAsynchronousFsdRequest(ULONG major_fn,
						   PDEVICE_OBJECT dev_obj,
						   PVOID buffer,
						   ULONG length,
						   PLARGE_INTEGER start_off,
						   PIO_STATUS_BLOCK iosb)
{
	CCHAR stack_sz = (dev_obj && dev_obj->StackSize > 0) ? dev_obj->StackSize : 1;
	PIRP irp;
	PIO_STACK_LOCATION sl;

	(void)start_off;
	irp = nt_IoAllocateIrp(stack_sz, 0);
	if (!irp)
		return NULL;
	sl = irp->Tail.CurrentStackLocation - 1;
	irp->AssociatedIrp.SystemBuffer = buffer;
	irp->UserBuffer = buffer;
	irp->UserIosb = iosb;
	sl->MajorFunction = (uint8_t)major_fn;
	sl->DeviceObject = dev_obj;
	sl->Parameters.DeviceIoControl.OutputBufferLength = length;
	return irp;
}

static NTSTATUS NTAPI nt_IoRegisterFsRegistrationChange(PDRIVER_OBJECT drv_obj, PVOID notify_fn)
{
	(void)drv_obj;
	(void)notify_fn;
	return STATUS_SUCCESS;
}

static void NTAPI nt_IoUnregisterFsRegistrationChange(PDRIVER_OBJECT drv_obj, PVOID notify_fn)
{
	(void)drv_obj;
	(void)notify_fn;
}

static NTSTATUS NTAPI nt_IoCreateFile(PHANDLE file_handle,
				      ACCESS_MASK desired_access,
				      POBJECT_ATTRIBUTES obj_attr,
				      PIO_STATUS_BLOCK iosb,
				      PLARGE_INTEGER alloc_size,
				      ULONG file_attrs,
				      ULONG share_access,
				      ULONG disposition,
				      ULONG create_opts,
				      PVOID ea_buf,
				      ULONG ea_len,
				      ULONG create_file_type,
				      PVOID internal_params,
				      ULONG options)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

static NTSTATUS NTAPI nt_IoCreateFileEx(PHANDLE file_handle,
					ACCESS_MASK desired_access,
					POBJECT_ATTRIBUTES obj_attr,
					PIO_STATUS_BLOCK iosb,
					PLARGE_INTEGER alloc_size,
					ULONG file_attrs,
					ULONG share_access,
					ULONG disposition,
					ULONG create_opts,
					PVOID ea_buf,
					ULONG ea_len,
					ULONG create_file_type,
					PVOID internal_params,
					ULONG options,
					PVOID driver_ctx)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	(void)driver_ctx;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

static NTSTATUS NTAPI nt_IoCreateFileSpecifyDeviceObjectHint(PHANDLE file_handle,
							     ACCESS_MASK desired_access,
							     POBJECT_ATTRIBUTES obj_attr,
							     PIO_STATUS_BLOCK iosb,
							     PLARGE_INTEGER alloc_size,
							     ULONG file_attrs,
							     ULONG share_access,
							     ULONG disposition,
							     ULONG create_opts,
							     PVOID ea_buf,
							     ULONG ea_len,
							     ULONG create_file_type,
							     PVOID internal_params,
							     ULONG options,
							     PVOID dev_hint)
{
	(void)create_file_type;
	(void)internal_params;
	(void)options;
	(void)dev_hint;
	return nt_ZwCreateFile(file_handle, desired_access, obj_attr, iosb,
			       alloc_size, file_attrs, share_access, disposition,
			       create_opts, ea_buf, ea_len);
}

/* Extended Ps* Process & Thread Manager APIs */
static HANDLE NTAPI nt_PsGetProcessInheritedFromUniqueProcessId(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return NULL;
	return *(HANDLE *)gb_ps_field(proc,
				      gb_ps_layout.eprocess_inherited_from_unique_process_id);
}

static NTSTATUS NTAPI nt_PsGetProcessExitStatus(PEPROCESS proc)
{
	if (!proc)
		return STATUS_INVALID_PARAMETER;
	gb_ps_signaled(proc);
	return *(NTSTATUS *)gb_ps_field(proc, gb_ps_layout.eprocess_exit_status);
}

static ULONG NTAPI nt_PsGetProcessSessionId(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	return gb_ps_process_session_id(proc);
}

static ULONG NTAPI nt_PsGetCurrentProcessSessionId(void)
{
	return gb_ps_process_session_id(gb_ps_current_process());
}

static LONGLONG NTAPI nt_PsGetProcessCreateTimeQuadPart(PEPROCESS proc)
{
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return 0;
	return *(LONGLONG *)gb_ps_field(proc, gb_ps_layout.eprocess_create_time);
}

/*
 * Return LOGICAL (ULONG, 32-bit zero-extended in RAX) rather than 8-bit BOOLEAN:
 * ntoskrnl's PsIsProtectedProcess* / PsIsSystemThread / PsIsThreadTerminating
 * are called by Windows kernel modules (e.g. win32kfull!NtUserLoadUserApiHook)
 * that test full 32-bit EAX, whereas GCC returning 8-bit BOOLEAN can leave
 * caller garbage in bits 8..31 of EAX.
 */
static ULONG NTAPI nt_PsIsProtectedProcess(PEPROCESS proc)
{
	u8 prot;

	if (!proc)
		return 0U;
	prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));
	return (prot & 0x7U) != 0U ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsProtectedProcessLight(PEPROCESS proc)
{
	u8 prot;

	if (!proc)
		return 0U;
	prot = READ_ONCE(*(u8 *)gb_ps_field(proc, gb_ps_layout.eprocess_protection));
	return (prot & 0x7U) == 1U ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsSystemThread(PETHREAD thread)
{
	if (!thread)
		thread = gb_ps_current_thread();
	return gb_ps_is_system_thread(thread) ? 1U : 0U;
}

static ULONG NTAPI nt_PsIsThreadTerminating(PETHREAD thread)
{
	if (!thread)
		thread = gb_ps_current_thread();
	if (!thread)
		return 0U;
	if (thread == gb_ps_current_thread())
		return ((current->flags & PF_EXITING) || fatal_signal_pending(current) ||
			gb_w32_current_thread_gone()) ? 1U : 0U;
	return gb_ps_signaled(thread) ? 1U : 0U;
}

static PVOID NTAPI nt_PsGetThreadTeb(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PVOID *)gb_ps_field(thread, gb_ps_layout.kthread_teb);
}

static PVOID NTAPI nt_PsGetCurrentThreadTeb(void)
{
	return nt_PsGetThreadTeb(gb_ps_current_thread());
}

static PVOID NTAPI nt_PsGetProcessDebugPort(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static PVOID NTAPI nt_PsGetCurrentProcessWow64Process(void)
{
	return NULL;
}

static NTSTATUS NTAPI nt_PsAcquireProcessExitSynchronization(PEPROCESS proc)
{
	(void)proc;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PsReleaseProcessExitSynchronization(PEPROCESS proc)
{
	(void)proc;
}

static PVOID NTAPI nt_PsReferencePrimaryToken(PEPROCESS proc)
{
	return gb_se_reference_primary_token(proc);
}

static void NTAPI nt_PsDereferencePrimaryToken(PVOID token)
{
	gb_se_dereference_token(token);
}

static NTSTATUS NTAPI nt_PsQueryFullProcessImageName(PEPROCESS proc, PUNICODE_STRING *out_name)
{
	static const char dev_pfx[] = "\\Device\\HarddiskVolume1\\";
	PUNICODE_STRING ustr;
	WCHAR *buf;
	char *path_a;
	size_t path_cap = GLASSBONE_MAX_WIN_PATH + sizeof(dev_pfx);
	int n;

	if (!out_name)
		return STATUS_INVALID_PARAMETER;
	if (!proc)
		proc = gb_ps_current_process();
	if (!proc)
		return STATUS_INVALID_PARAMETER;
	path_a = kzalloc(path_cap, GFP_KERNEL);
	if (!path_a)
		return STATUS_INSUFFICIENT_RESOURCES;
	if (gb_ps_copy_process_image_path(proc, path_a, GLASSBONE_MAX_WIN_PATH)) {
		strreplace(path_a, '/', '\\');
		if (!strncasecmp(path_a, "C:\\", 3)) {
			memmove(path_a + sizeof(dev_pfx) - 1, path_a + 3,
				strlen(path_a + 3) + 1);
			memcpy(path_a, dev_pfx, sizeof(dev_pfx) - 1);
		}
	} else {
		snprintf(path_a, path_cap, "\\Device\\HarddiskVolume1\\Windows\\System32\\%s",
			 nt_PsGetProcessImageFileName(proc));
	}
	n = (int)strlen(path_a);
	ustr = gb_pool_alloc_common(sizeof(UNICODE_STRING) + (size_t)(n + 1) * sizeof(WCHAR),
				    0x6D497350U, true);
	if (!ustr) {
		kfree(path_a);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	buf = (WCHAR *)(ustr + 1);
	n = gb_ascii_to_utf16(path_a, buf, (size_t)n + 1);
	kfree(path_a);
	if (n < 0)
		n = 0;
	buf[n] = 0;
	ustr->Buffer = buf;
	ustr->Length = (USHORT)(n * sizeof(WCHAR));
	ustr->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	*out_name = ustr;
	return STATUS_SUCCESS;
}

/* Extended Ob* Object Manager APIs */
static NTSTATUS NTAPI nt_ObReferenceObjectByName(PUNICODE_STRING obj_name,
						 ULONG attrs,
						 PVOID access_state,
						 ACCESS_MASK desired_access,
						 PVOID obj_type,
						 KPROCESSOR_MODE access_mode,
						 PVOID parse_ctx,
						 PVOID *out_obj)
{
	char name_a[GLASSBONE_MAX_NAME];
	PDEVICE_OBJECT dev;
	NTSTATUS st;

	(void)access_state;
	(void)desired_access;
	(void)access_mode;
	(void)parse_ctx;
	if (!obj_name || !out_obj)
		return STATUS_INVALID_PARAMETER;
	*out_obj = NULL;

	st = gb_ob_reference_by_name(obj_name, attrs, (POBJECT_TYPE)obj_type, out_obj);
	if (NT_SUCCESS(st) || st == STATUS_OBJECT_TYPE_MISMATCH)
		return st;

	if (gb_utf16_to_ascii(obj_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	dev = gb_host_reference_device(name_a);
	if (dev) {
		if (obj_type && obj_type != gb_ob_device_type) {
			gb_ob_dereference(dev);
			return STATUS_OBJECT_TYPE_MISMATCH;
		}
		*out_obj = dev;
		return STATUS_SUCCESS;
	}
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_ObOpenObjectByName(POBJECT_ATTRIBUTES obj_attr,
					    PVOID obj_type,
					    KPROCESSOR_MODE access_mode,
					    PVOID access_state,
					    ACCESS_MASK desired_access,
					    PVOID parse_ctx,
					    PHANDLE out_handle)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!obj_attr || !out_handle)
		return STATUS_INVALID_PARAMETER;
	*out_handle = NULL;

	if (obj_attr->RootDirectory) {
		PVOID root_obj = NULL;

		st = gb_ob_reference_by_handle(obj_attr->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		if (gb_ex_window_station_type &&
		    gb_ob_type_of(root_obj) == gb_ex_window_station_type) {
			WCHAR *rem_buf = NULL, *comp_buf = NULL;
			UNICODE_STRING rem_us, comp_us, root_us;
			size_t rchars = 0, nchars = 0;

			memset(&rem_us, 0, sizeof(rem_us));
			memset(&comp_us, 0, sizeof(comp_us));
			memset(&root_us, 0, sizeof(root_us));

			if (obj_attr->ObjectName && obj_attr->ObjectName->Length > 0 &&
			    obj_attr->ObjectName->Buffer) {
				nchars = obj_attr->ObjectName->Length / sizeof(WCHAR);
				rem_buf = kmalloc_array(nchars + 1, sizeof(WCHAR), GFP_KERNEL);
				if (!rem_buf) {
					gb_ob_dereference(root_obj);
					return STATUS_INSUFFICIENT_RESOURCES;
				}
				memcpy(rem_buf, obj_attr->ObjectName->Buffer,
				       nchars * sizeof(WCHAR));
				rem_buf[nchars] = 0;
				rem_us.Buffer = rem_buf;
				rem_us.Length = (USHORT)(nchars * sizeof(WCHAR));
				rem_us.MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
			}

			comp_buf = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
			if (comp_buf) {
				if (NT_SUCCESS(gb_ob_query_name(root_obj, &root_us,
								comp_buf, 256))) {
					rchars = root_us.Length / sizeof(WCHAR);
					if (nchars > 0 && rchars + 1 + nchars < 512) {
						comp_buf[rchars] = '\\';
						memcpy(comp_buf + rchars + 1, rem_buf,
						       nchars * sizeof(WCHAR));
						rchars += 1 + nchars;
					}
					comp_buf[rchars] = 0;
					comp_us.Buffer = comp_buf;
					comp_us.Length = (USHORT)(rchars * sizeof(WCHAR));
					comp_us.MaximumLength =
						(USHORT)((rchars + 1) * sizeof(WCHAR));
				}
			}

			st = gb_w32_parse_window_station(root_obj, obj_type, access_state,
							 access_mode, obj_attr->Attributes,
							 comp_us.Length ? &comp_us : &rem_us,
							 &rem_us, parse_ctx,
							 obj_attr->SecurityQualityOfService,
							 &obj);
			kfree(rem_buf);
			kfree(comp_buf);
			gb_ob_dereference(root_obj);
			if (!NT_SUCCESS(st))
				return st;
			if (!obj)
				return STATUS_OBJECT_NAME_NOT_FOUND;
			{
				ACCESS_MASK eff = gb_ob_effective_access(access_state, desired_access);
				NTSTATUS hst = gb_ob_create_handle(obj, eff ? eff : 0x001F01FFU,
								   obj_attr->Attributes, out_handle);

				/* Keep the parse procedure's answer. win32k tells by it whether the
				 * desktop is new; for STATUS_OBJECT_NAME_EXISTS it must not build
				 * the desktop's windows again.
				 */
				if (!NT_SUCCESS(hst))
					st = hst;
			}
			gb_ob_dereference(obj);
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ObOpenObjectByName(winsta_parse) -> 0x%08x h=%px\n",
					(u32)st, *out_handle);
			return st;
		}
		if (!obj_attr->ObjectName || obj_attr->ObjectName->Length == 0 ||
		    !obj_attr->ObjectName->Buffer) {
			st = nt_ObOpenObjectByPointer(root_obj, obj_attr->Attributes, access_state,
						      desired_access, obj_type, access_mode,
						      out_handle);
			gb_ob_dereference(root_obj);
			return st;
		}
		{
			WCHAR *comp_buf = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
			UNICODE_STRING root_us, full_us;
			size_t nchars = obj_attr->ObjectName->Length / sizeof(WCHAR);

			if (!comp_buf) {
				gb_ob_dereference(root_obj);
				return STATUS_INSUFFICIENT_RESOURCES;
			}
			memset(&root_us, 0, sizeof(root_us));
			memset(&full_us, 0, sizeof(full_us));
			if (NT_SUCCESS(gb_ob_query_name(root_obj, &root_us, comp_buf, 256))) {
				size_t rchars = root_us.Length / sizeof(WCHAR);
				const WCHAR *rel = obj_attr->ObjectName->Buffer;
				bool need_sep = rchars > 0 && comp_buf[rchars - 1] != '\\' &&
						rel[0] != '\\';
				bool skip_lead = rchars > 0 && comp_buf[rchars - 1] == '\\' &&
						 rel[0] == '\\';
				size_t rel_off = skip_lead ? 1 : 0;
				size_t copy_n = nchars - rel_off;

				if (rchars + (need_sep ? 1 : 0) + copy_n < 512) {
					if (need_sep)
						comp_buf[rchars++] = '\\';
					if (copy_n > 0) {
						memcpy(comp_buf + rchars, rel + rel_off,
						       copy_n * sizeof(WCHAR));
						rchars += copy_n;
					}
					comp_buf[rchars] = 0;
					full_us.Buffer = comp_buf;
					full_us.Length = (USHORT)(rchars * sizeof(WCHAR));
					full_us.MaximumLength = (USHORT)((rchars + 1) * sizeof(WCHAR));
				}
			}
			gb_ob_dereference(root_obj);
			if (full_us.Length > 0) {
				st = nt_ObReferenceObjectByName(&full_us, obj_attr->Attributes,
								access_state, desired_access,
								obj_type, access_mode, parse_ctx,
								&obj);
				kfree(comp_buf);
				if (!NT_SUCCESS(st))
					return st;
				st = nt_ObOpenObjectByPointer(obj, obj_attr->Attributes,
							      access_state, desired_access,
							      obj_type, access_mode, out_handle);
				if (gb_ob_is_object(obj))
					gb_ob_dereference(obj);
				return st;
			}
			kfree(comp_buf);
		}
	}

	if (!obj_attr->ObjectName)
		return STATUS_INVALID_PARAMETER;
	st = nt_ObReferenceObjectByName(obj_attr->ObjectName, obj_attr->Attributes,
					access_state, desired_access, obj_type,
					access_mode, parse_ctx, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = nt_ObOpenObjectByPointer(obj, obj_attr->Attributes, access_state, desired_access,
				      obj_type, access_mode, out_handle);
	if (gb_ob_is_object(obj))
		gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ObQueryNameString(PVOID object,
					   PVOID name_info,
					   ULONG len,
					   PULONG ret_len)
{
	PUNICODE_STRING ustr = (PUNICODE_STRING)name_info;
	WCHAR *wbuf;
	char resolved[GLASSBONE_MAX_WIN_PATH];
	size_t nchars;
	ULONG needed;

	resolved[0] = '\0';
	if (object && gb_file_query_object_name(object, resolved, sizeof(resolved))) {
		/* Real K7b File object NT path */
	} else if (object && gb_ob_is_object(object)) {
		WCHAR *ob_w = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);

		if (ob_w) {
			UNICODE_STRING ob_us;

			memset(&ob_us, 0, sizeof(ob_us));
			if (NT_SUCCESS(gb_ob_query_name(object, &ob_us, ob_w, 256)) &&
			    ob_us.Length > 0)
				gb_utf16_to_ascii(&ob_us, resolved, sizeof(resolved));
			kfree(ob_w);
		}
		if (!resolved[0]) {
			if (unlikely(gb_trace_nt))
				pr_info("glassbone[trace]: ObQueryNameString(obj=%px) -> '' (unnamed)\n",
					object);
			if (ret_len)
				*ret_len = sizeof(UNICODE_STRING);
			if (!name_info || len < sizeof(UNICODE_STRING))
				return STATUS_INFO_LENGTH_MISMATCH;
			ustr->Length = 0;
			ustr->MaximumLength = 0;
			ustr->Buffer = NULL;
			return STATUS_SUCCESS;
		}
	} else if (object && !gb_host_lookup_object_name(object, resolved, sizeof(resolved))) {
		/* Safe pointer-equality check against registered Windows processes and open kernel files */
		struct gb_win_proc *wp;
		struct gb_khandle_entry *ke;
		unsigned long flags;

		spin_lock_irqsave(&gb_khandle_lock, flags);
		list_for_each_entry(ke, &gb_khandles, list) {
			if (ke->kind == GB_KHND_FILE && (PVOID)ke->filp == object &&
			    ke->nt_path[0]) {
				strscpy(resolved, ke->nt_path, sizeof(resolved));
				break;
			}
		}
		spin_unlock_irqrestore(&gb_khandle_lock, flags);

		if (!resolved[0]) {
			spin_lock_irqsave(&gb_win_proc_lock, flags);
			list_for_each_entry(wp, &gb_win_procs, list) {
				if ((PVOID)wp->leader == object && wp->image_path[0]) {
					strscpy(resolved, wp->image_path, sizeof(resolved));
					break;
				}
			}
			spin_unlock_irqrestore(&gb_win_proc_lock, flags);
		}
	}
	if (!resolved[0])
		strscpy(resolved, "\\Device\\Glassbone", sizeof(resolved));

	nchars = gb_name_to_wide(resolved, strlen(resolved), NULL, 0);
	needed = (ULONG)(sizeof(UNICODE_STRING) + (nchars + 1) * sizeof(WCHAR));
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ObQueryNameString(obj=%px) -> '%s'\n", object, resolved);
	if (ret_len)
		*ret_len = needed;
	if (!name_info || len < needed)
		return STATUS_INFO_LENGTH_MISMATCH;
	wbuf = (WCHAR *)(ustr + 1);
	gb_name_to_wide(resolved, strlen(resolved), wbuf, nchars);
	wbuf[nchars] = 0;
	ustr->Length = (USHORT)(nchars * sizeof(WCHAR));
	ustr->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
	ustr->Buffer = wbuf;
	return STATUS_SUCCESS;
}

static ULONG gb_generic_object_type = 0x54595045U;

static PVOID NTAPI nt_ObGetObjectType(PVOID object)
{
	POBJECT_TYPE type = gb_ob_type_of(object);

	return type ? type : &gb_generic_object_type;
}

static NTSTATUS NTAPI nt_ObCloseHandle(HANDLE handle, KPROCESSOR_MODE prev_mode)
{
	(void)prev_mode;
	return nt_ZwClose(handle);
}

/* Extended Mm* Memory Manager APIs */
static PVOID gb_mm_highest_user_address = (PVOID)0x00007FFFFFFEFFFFULL;
static PVOID gb_mm_system_range_start   = (PVOID)0xFFFF800000000000ULL;
static PVOID gb_mm_bad_pointer          = (PVOID)0xFFFFFFFFFFF00000ULL;

static ULONG NTAPI nt_MmIsNonPagedSystemAddressValid(PVOID va)
{
	return nt_MmIsAddressValid(va);
}

static PVOID NTAPI nt_MmGetVirtualForPhysical(PHYSICAL_ADDRESS pa)
{
	if (pa.QuadPart <= 0)
		return NULL;
	return phys_to_virt((phys_addr_t)pa.QuadPart);
}

static PVOID NTAPI nt_MmGetSystemAddressForMdlSafe(PMDL mdl, ULONG priority)
{
	(void)priority;
	if (!mdl)
		return NULL;
	if (mdl->MappedSystemVa)
		return mdl->MappedSystemVa;
	if (mdl->StartVa)
		return (u8 *)mdl->StartVa + mdl->ByteOffset;
	return NULL;
}

static PVOID NTAPI nt_MmAllocateContiguousMemory(SIZE_T num_bytes, PHYSICAL_ADDRESS highest)
{
	(void)highest;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static PVOID NTAPI nt_MmAllocateContiguousMemorySpecifyCache(SIZE_T num_bytes,
							     PHYSICAL_ADDRESS lowest,
							     PHYSICAL_ADDRESS highest,
							     PHYSICAL_ADDRESS boundary,
							     ULONG cache_type)
{
	(void)lowest;
	(void)highest;
	(void)boundary;
	(void)cache_type;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static PVOID NTAPI nt_MmAllocateContiguousNodeMemory(SIZE_T num_bytes,
						     PHYSICAL_ADDRESS lowest,
						     PHYSICAL_ADDRESS highest,
						     PHYSICAL_ADDRESS boundary,
						     ULONG protect,
						     ULONG preferred_node)
{
	(void)lowest;
	(void)highest;
	(void)boundary;
	(void)protect;
	(void)preferred_node;
	return gb_pool_alloc_common(num_bytes, 0x676E7443U, true);
}

static NTSTATUS NTAPI nt_PoDisableSleepStates(ULONG states, ULONG flags, PVOID *out_handle)
{
	u32 *tok;

	(void)flags;
	if (!out_handle)
		return STATUS_INVALID_PARAMETER;
	tok = kzalloc(sizeof(*tok), GFP_KERNEL);
	if (!tok)
		return STATUS_INSUFFICIENT_RESOURCES;
	*tok = states;
	*out_handle = tok;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PoReenableSleepStates(PVOID handle)
{
	kfree(handle);
}

static void NTAPI nt_MmFreeContiguousMemory(PVOID base)
{
	nt_ExFreePool(base);
}

static void NTAPI nt_MmFreeContiguousMemorySpecifyCache(PVOID base, SIZE_T num_bytes,
						       ULONG cache_type)
{
	(void)num_bytes;
	(void)cache_type;
	nt_ExFreePool(base);
}

static ULONG NTAPI nt_MmIsIoSpaceActive(PHYSICAL_ADDRESS start, SIZE_T num_bytes)
{
	u64 s = (u64)start.QuadPart;
	u64 e = s + (u64)num_bytes;

	if (s < (GB_BOOT_FB_PHYS + GB_BOOT_FB_SIZE) && e > GB_BOOT_FB_PHYS)
		return 1;
	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
static inline struct file *gb_exp_shmem_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
static inline struct file *gb_exp_shmem_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

static PMDL NTAPI nt_MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low,
					     PHYSICAL_ADDRESS high,
					     PHYSICAL_ADDRESS skip,
					     SIZE_T total_bytes,
					     ULONG cache_type,
					     ULONG flags);

static PMDL NTAPI nt_MmAllocatePagesForMdl(PHYSICAL_ADDRESS low,
					   PHYSICAL_ADDRESS high,
					   PHYSICAL_ADDRESS skip,
					   SIZE_T total_bytes)
{
	return nt_MmAllocatePagesForMdlEx(low, high, skip, total_bytes, 1, 0);
}

static struct {
	u32 tag;
} gb_ps_partition_type_obj = { 0x74726150U };
static PVOID gb_ps_partition_type = &gb_ps_partition_type_obj;

static ULONG NTAPI nt_PsIsProcessCommitRelinquished(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static NTSTATUS NTAPI nt_ZwManagePartition(HANDLE target, HANDLE src, ULONG info_class,
					   PVOID info, ULONG len)
{
	(void)target;
	(void)src;

	if (!info || len == 0)
		return STATUS_INVALID_PARAMETER;

	if (info_class == 0) {
		/*
		 * SystemMemoryPartitionInformation:
		 * MEMORY_PARTITION_CONFIGURATION_INFORMATION (0xF0 bytes on x64).
		 * dxgmms2.sys reads TotalNumberOfPages at +0x30 (shifted << 12) to
		 * size VIDMM_PARTITION->TotalPhysicalMemory and shared-RAM budgets,
		 * and PartitionId at +0xE8.
		 */
		struct sysinfo si;
		u64 total_pages, avail_pages, committed_pages, zero_pages, free_pages;
		u32 in_flags = 0, in_numa = 0, in_channel = 0;
		u8 *out = (u8 *)info;

		if (len < 0x50U)
			return STATUS_INFO_LENGTH_MISMATCH;

		in_flags = *(u32 *)(out + 0x00);
		in_numa = *(u32 *)(out + 0x04);
		in_channel = *(u32 *)(out + 0x08);

		si_meminfo(&si);
		total_pages = (u64)si.totalram;
		if (total_pages == 0)
			total_pages = (u64)totalram_pages();
		avail_pages = (u64)si_mem_available();
		if (avail_pages == 0)
			avail_pages = (u64)si.freeram;
		if (avail_pages > total_pages)
			avail_pages = total_pages;
		committed_pages = total_pages - avail_pages;
		zero_pages = avail_pages / 2ULL;
		free_pages = avail_pages - zero_pages;

		memset(out, 0, len);
		*(u32 *)(out + 0x00) = in_flags;
		*(u32 *)(out + 0x04) = in_numa;
		*(u32 *)(out + 0x08) = in_channel;
		*(u32 *)(out + 0x0C) = 1U;              /* NumberOfNumaNodes */
		*(u64 *)(out + 0x10) = avail_pages;     /* ResidentAvailablePages */
		*(u64 *)(out + 0x18) = committed_pages; /* CommittedPages */
		*(u64 *)(out + 0x20) = total_pages;     /* CommitLimit */
		*(u64 *)(out + 0x28) = committed_pages; /* PeakCommitment */
		*(u64 *)(out + 0x30) = total_pages;     /* TotalNumberOfPages */
		*(u64 *)(out + 0x38) = avail_pages;     /* AvailablePages */
		*(u64 *)(out + 0x40) = zero_pages;      /* ZeroPages */
		*(u64 *)(out + 0x48) = free_pages;      /* FreePages */
		if (len >= 0xE0U)
			*(u64 *)(out + 0xD8) = total_pages; /* MaximumCommitLimit */
		if (len >= 0xECU)
			*(u32 *)(out + 0xE8) = 0U;          /* PartitionId */
		return STATUS_SUCCESS;
	}

	memset(info, 0, len);
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_MmAllocateNonCachedMemory(SIZE_T num_bytes)
{
	return gb_pool_alloc_common(num_bytes, 0x68436E4EU, true);
}

static void NTAPI nt_MmFreeNonCachedMemory(PVOID base, SIZE_T num_bytes)
{
	(void)num_bytes;
	nt_ExFreePool(base);
}

static PMDL NTAPI nt_MmAllocatePagesForMdlEx(PHYSICAL_ADDRESS low,
					     PHYSICAL_ADDRESS high,
					     PHYSICAL_ADDRESS skip,
					     SIZE_T total_bytes,
					     ULONG cache_type,
					     ULONG flags)
{
	size_t aligned_sz;
	unsigned long nr_pages, i;
	struct file *shmem_f;
	struct page **pages;
	void *vmap_va;
	PMDL mdl;
	struct gb_mdl_ext *ext;
	unsigned long irqf;

	(void)low;
	(void)high;
	(void)skip;
	(void)cache_type;
	(void)flags;
	if (total_bytes == 0 || total_bytes > (1024UL * 1024UL * 1024UL)) {
		pr_warn_ratelimited("glassbone: MmAllocatePagesForMdlEx rejected total_bytes=%zu\n",
				    (size_t)total_bytes);
		return NULL;
	}

	aligned_sz = PAGE_ALIGN(total_bytes);
	nr_pages = aligned_sz >> PAGE_SHIFT;
	shmem_f = gb_exp_shmem_setup("gb_mdl_pages", aligned_sz);
	if (IS_ERR(shmem_f))
		return NULL;

	pages = kvcalloc(nr_pages, sizeof(*pages), GFP_KERNEL);
	if (!pages) {
		fput(shmem_f);
		return NULL;
	}
	for (i = 0; i < nr_pages; i++) {
		struct page *pg = shmem_read_mapping_page(file_inode(shmem_f)->i_mapping, i);

		if (IS_ERR(pg)) {
			while (i-- > 0)
				put_page(pages[i]);
			kvfree(pages);
			fput(shmem_f);
			return NULL;
		}
		pages[i] = pg;
	}

	vmap_va = vmap(pages, (unsigned int)nr_pages, VM_MAP, PAGE_KERNEL);
	if (!vmap_va) {
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}

	mdl = nt_IoAllocateMdl(vmap_va, (ULONG)aligned_sz, 0, 0, NULL);
	if (!mdl) {
		vunmap(vmap_va);
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}
	/* Populate exact PFN array after MDL header */
	{
		ULONG_PTR *pfns = (ULONG_PTR *)(mdl + 1);

		for (i = 0; i < nr_pages; i++)
			pfns[i] = page_to_pfn(pages[i]);
	}
	mdl->Process = NULL;
	mdl->MappedSystemVa = vmap_va;
	mdl->MdlFlags = MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED;

	ext = kzalloc(sizeof(*ext), GFP_KERNEL);
	if (!ext) {
		nt_IoFreeMdl(mdl);
		vunmap(vmap_va);
		for (i = 0; i < nr_pages; i++)
			put_page(pages[i]);
		kvfree(pages);
		fput(shmem_f);
		return NULL;
	}
	ext->mdl = mdl;
	ext->pages = pages;
	ext->nr_pages = nr_pages;
	ext->vmap_base = vmap_va;
	ext->shmem_file = shmem_f;
	ext->shmem_size = aligned_sz;
	ext->shmem_backed = true;
	ext->vmapped = true;

	spin_lock_irqsave(&gb_mdl_lock, irqf);
	list_add(&ext->list, &gb_mdl_exts);
	spin_unlock_irqrestore(&gb_mdl_lock, irqf);
	gb_trace_vmalloc_event("MmAllocPagesMdl", vmap_va, (u64)aligned_sz, 0,
			       __builtin_return_address(0));
	return mdl;
}

static void NTAPI nt_MmFreePagesFromMdl(PMDL mdl)
{
	struct gb_mdl_ext *ext, *tmp, *found = NULL;
	unsigned long flags;

	if (!mdl)
		return;
	spin_lock_irqsave(&gb_mdl_lock, flags);
	list_for_each_entry_safe(ext, tmp, &gb_mdl_exts, list) {
		if (ext->mdl == mdl && ext->shmem_backed) {
			list_del(&ext->list);
			found = ext;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_mdl_lock, flags);
	if (found) {
		gb_mdl_release_shmem(found);
		kfree(found);
		mdl->StartVa = NULL;
		mdl->MappedSystemVa = NULL;
		mdl->MdlFlags &= ~(MDL_MAPPED_TO_SYSTEM_VA | MDL_PAGES_LOCKED);
		return;
	}
	if (mdl->StartVa) {
		nt_ExFreePool((u8 *)mdl->StartVa + mdl->ByteOffset);
		mdl->StartVa = NULL;
		mdl->MappedSystemVa = NULL;
	}
}

static PVOID NTAPI nt_MmSecureVirtualMemory(PVOID addr, SIZE_T size, ULONG probe_mode)
{
	(void)size;
	(void)probe_mode;
	return addr ? addr : (PVOID)(uintptr_t)1;
}

static void NTAPI nt_MmUnsecureVirtualMemory(PVOID secure_handle)
{
	(void)secure_handle;
}

static NTSTATUS NTAPI nt_MmProtectMdlSystemAddress(PMDL mdl, ULONG new_protect)
{
	(void)mdl;
	(void)new_protect;
	return STATUS_SUCCESS;
}

struct gb_physical_memory_range {
	PHYSICAL_ADDRESS BaseAddress;
	LARGE_INTEGER    NumberOfBytes;
};

static PVOID NTAPI nt_MmGetPhysicalMemoryRanges(void)
{
	struct gb_physical_memory_range *ranges;

	ranges = gb_pool_alloc_common(sizeof(*ranges) * 2, 0x67526D4DU, true);
	if (!ranges)
		return NULL;
	ranges[0].BaseAddress.QuadPart = 0x100000LL;
	ranges[0].NumberOfBytes.QuadPart = (LONGLONG)totalram_pages() * (LONGLONG)PAGE_SIZE;
	ranges[1].BaseAddress.QuadPart = 0;
	ranges[1].NumberOfBytes.QuadPart = 0;
	return ranges;
}

static PVOID NTAPI nt_MmGetPhysicalMemoryRangesEx2(PVOID part_obj, ULONG flags)
{
	(void)part_obj;
	(void)flags;
	return nt_MmGetPhysicalMemoryRanges();
}

static ULONG NTAPI nt_MmQuerySystemSize(void)
{
	return 2; /* MmLargeSystem */
}

/* Extended Ke* & Ex* Synchronization, Processor & APC APIs */
static void NTAPI nt_KeAttachProcess(PEPROCESS proc)
{
	gb_ke_attach_common(proc, NULL);
}

static void NTAPI nt_KeDetachProcess(void)
{
	gb_ke_detach_common(NULL);
}

static ULONG_PTR NTAPI nt_KeQueryActiveProcessors(void)
{
	unsigned int n = num_online_cpus();

	return (n >= 64) ? ~0ULL : (BIT_ULL(n) - 1ULL);
}

static USHORT NTAPI nt_KeQueryActiveGroupCount(void)
{
	return 1;
}

static ULONG_PTR NTAPI nt_KeQueryGroupAffinity(USHORT group_num)
{
	return (group_num == 0) ? nt_KeQueryActiveProcessors() : 0;
}

static ULONG_PTR NTAPI nt_KeSetSystemAffinityThreadEx(ULONG_PTR affinity)
{
	(void)affinity;
	return nt_KeQueryActiveProcessors();
}

static void NTAPI nt_KeSetSystemAffinityThread(ULONG_PTR affinity)
{
	(void)affinity;
}

static void NTAPI nt_KeRevertToUserAffinityThreadEx(ULONG_PTR prev_affinity)
{
	(void)prev_affinity;
}

static void NTAPI nt_KeRevertToUserAffinityThread(void)
{
}

typedef struct _GROUP_AFFINITY {
	ULONG_PTR Mask;
	USHORT    Group;
	USHORT    Reserved[3];
} GROUP_AFFINITY, *PGROUP_AFFINITY;

static void NTAPI nt_KeSetSystemGroupAffinityThread(PGROUP_AFFINITY affinity,
						    PGROUP_AFFINITY prev_affinity)
{
	(void)affinity;
	if (prev_affinity) {
		memset(prev_affinity, 0, sizeof(*prev_affinity));
		prev_affinity->Mask = nt_KeQueryActiveProcessors();
	}
}

static void NTAPI nt_KeRevertToUserGroupAffinityThread(PGROUP_AFFINITY prev_affinity)
{
	(void)prev_affinity;
}

static ULONG NTAPI nt_KeAreAllApcsDisabled(void)
{
	PETHREAD t;

	if (in_atomic())
		return 1;
	t = gb_ps_current_thread();
	if (t && READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable)) != 0)
		return 1;
	return 0;
}

static ULONG NTAPI nt_KeAreApcsDisabled(void)
{
	PETHREAD t;

	if (in_atomic())
		return 1;
	t = gb_ps_current_thread();
	if (t && (READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_kernel_apc_disable)) != 0 ||
		  READ_ONCE(*(s16 *)gb_ps_field(t, gb_ps_layout.kthread_special_apc_disable)) != 0))
		return 1;
	return 0;
}

static void NTAPI nt_KeInitializeApc(PVOID apc, PETHREAD thread, ULONG env,
				     PVOID kern_r, PVOID rundown_r, PVOID norm_r,
				     KPROCESSOR_MODE mode, PVOID ctx)
{
	(void)thread;
	(void)env;
	(void)kern_r;
	(void)rundown_r;
	(void)norm_r;
	(void)mode;
	(void)ctx;
	if (apc)
		memset(apc, 0, 88);
}

static ULONG NTAPI nt_KeInsertQueueApc(PVOID apc, PVOID a1, PVOID a2, LONG inc)
{
	(void)inc;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: KeInsertQueueApc(apc=%px)\n", apc);
	return 1;
}

struct gb_ipi_ctx {
	void     *fn;
	ULONG_PTR arg;
	ULONG_PTR ret;
};

static void gb_ipi_cpu_cb(void *info)
{
	struct gb_ipi_ctx *c = (struct gb_ipi_ctx *)info;

	if (c && c->fn)
		c->ret = (ULONG_PTR)gb_win64_call1(c->fn, c->arg);
}

static ULONG_PTR NTAPI nt_KeIpiGenericCall(void *broadcast_fn, ULONG_PTR ctx_arg)
{
	struct gb_ipi_ctx c = { .fn = broadcast_fn, .arg = ctx_arg, .ret = 0 };

	if (!broadcast_fn)
		return 0;
	on_each_cpu(gb_ipi_cpu_cb, &c, 1);
	return c.ret;
}

static void NTAPI nt_KeGenericCallDpc(PKDEFERRED_ROUTINE routine, PVOID ctx)
{
	KDPC dpc;

	if (!routine)
		return;
	memset(&dpc, 0, sizeof(dpc));
	dpc.DeferredRoutine = routine;
	dpc.DeferredContext = ctx;
	gb_win64_call4(routine, (u64)(uintptr_t)&dpc, (u64)(uintptr_t)ctx, 0, 0);
}

static void NTAPI nt_KeSignalCallDpcDone(PVOID sys_arg1)
{
	(void)sys_arg1;
}

static ULONG NTAPI nt_KeSignalCallDpcSynchronize(PVOID sys_arg2)
{
	(void)sys_arg2;
	return 1;
}

static ULONG NTAPI nt_KeRegisterBugCheckCallback(PVOID rec, PVOID fn, PVOID buf,
						   ULONG len, PUCHAR comp)
{
	(void)rec;
	(void)fn;
	(void)buf;
	(void)len;
	(void)comp;
	return 1;
}

static ULONG NTAPI nt_KeRegisterBugCheckReasonCallback(PVOID rec, PVOID fn, ULONG reason,
							 PUCHAR comp)
{
	(void)rec;
	(void)fn;
	(void)reason;
	(void)comp;
	return 1;
}

static ULONG NTAPI nt_KeDeregisterBugCheckReasonCallback(PVOID rec)
{
	(void)rec;
	return 1;
}

static PVOID NTAPI nt_KeRegisterNmiCallback(PVOID fn, PVOID ctx)
{
	(void)ctx;
	return fn ? fn : (PVOID)(uintptr_t)1;
}

static NTSTATUS NTAPI nt_KeDeregisterNmiCallback(PVOID handle)
{
	(void)handle;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_KeTryToAcquireGuardedMutex(PVOID gm)
{
	PFAST_MUTEX fm = (PFAST_MUTEX)gm;

	if (!fm)
		return 0;
	if (!__sync_bool_compare_and_swap(&fm->Count, 1, 0))
		return 0;
	fm->Owner = gb_ps_current_thread();
	fm->OldIrql = nt_KfRaiseIrql(APC_LEVEL);
	return 1;
}

static ULONG NTAPI nt_KeAlertThread(PETHREAD thread, KPROCESSOR_MODE mode)
{
	(void)thread;
	(void)mode;
	return 0;
}

static ULONG NTAPI nt_KeTestAlertThread(KPROCESSOR_MODE mode)
{
	(void)mode;
	return 0;
}

static void NTAPI nt_ExAcquirePushLockExclusive(PULONG_PTR push_lock)
{
	nt_ExAcquirePushLockExclusiveEx(push_lock, 0);
}

static void NTAPI nt_ExReleasePushLockExclusive(PULONG_PTR push_lock)
{
	nt_ExReleasePushLockExclusiveEx(push_lock, 0);
}

static void NTAPI nt_ExAcquirePushLockShared(PULONG_PTR push_lock)
{
	nt_ExAcquirePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExReleasePushLockShared(PULONG_PTR push_lock)
{
	nt_ExReleasePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExfReleasePushLock(PULONG_PTR push_lock)
{
	/* Handles both exclusive (0x1 -> 0) and shared ((N*0x10)|1 -> ((N-1)*0x10)|1). */
	if (!push_lock)
		return;
	if (READ_ONCE(*push_lock) == 1ULL)
		nt_ExReleasePushLockExclusiveEx(push_lock, 0);
	else
		nt_ExReleasePushLockSharedEx(push_lock, 0);
}

static void NTAPI nt_ExSystemTimeToLocalTime(PLARGE_INTEGER sys_time, PLARGE_INTEGER local_time)
{
	if (sys_time && local_time)
		local_time->QuadPart = sys_time->QuadPart;
}

static void NTAPI nt_ExLocalTimeToSystemTime(PLARGE_INTEGER local_time, PLARGE_INTEGER sys_time)
{
	if (local_time && sys_time)
		sys_time->QuadPart = local_time->QuadPart;
}

/*
 * An exception nobody handles (seh.c) stops Windows. Here it ends the driver's thread, or the
 * driver call with the status. The locks go, or the next call would wait for them forever.
 */
void gb_driver_exception_unhandled(NTSTATUS status, const void *caller)
{
	char name[64] = "?";
	unsigned long rva = 0;

	gb_host_describe_ptr((PVOID)caller, name, sizeof(name), &rva);
	pr_warn_ratelimited("glassbone: driver exception 0x%08x raised at %s+0x%lx (%s)\n", (u32)status,
			    name, rva, current->comm);
	gb_eres_release_for_task(current);
	gb_fast_res_release_for_task(current);
	gb_ps_lower_current_irql(PASSIVE_LEVEL);
	if (gb_in_system_thread())
		nt_PsTerminateSystemThread(status);
	gb_win64_try_bugcheck_unwind((u64)(u32)status);
}

/* Extended Zw* / Nt* Executive Calls */
static NTSTATUS NTAPI nt_ZwQueryInformationThread(HANDLE thread_h,
						  ULONG info_class,
						  PVOID info,
						  ULONG len,
						  PULONG ret_len)
{
	(void)thread_h;
	(void)info_class;
	if (ret_len)
		*ret_len = len;
	if (info && len > 0)
		memset(info, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwProtectVirtualMemory(HANDLE proc_h,
						PVOID *base_addr,
						PSIZE_T region_sz,
						ULONG new_prot,
						PULONG old_prot)
{
	(void)proc_h;
	(void)base_addr;
	(void)region_sz;
	(void)new_prot;
	if (old_prot)
		*old_prot = 0x04; /* PAGE_READWRITE */
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwReadVirtualMemory(HANDLE proc_h,
					     PVOID base_addr,
					     PVOID buffer,
					     SIZE_T nbytes,
					     PSIZE_T nread)
{
	PVOID proc_obj = NULL;
	SIZE_T copied = 0;
	NTSTATUS st;

	if (!buffer || nbytes == 0)
		return STATUS_INVALID_PARAMETER;
	if (proc_h == (HANDLE)(uintptr_t)-1) {
		proc_obj = NULL; /* the calling process */
	} else {
		st = nt_ObReferenceObjectByHandle(proc_h, 0, NULL, KernelMode, &proc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = nt_MmCopyVirtualMemory((PEPROCESS)proc_obj, base_addr,
				    NULL, buffer,
				    nbytes, KernelMode, &copied);
	if (proc_h != (HANDLE)(uintptr_t)-1)
		nt_ObfDereferenceObject(proc_obj);
	if (nread)
		*nread = copied;
	return st;
}

static NTSTATUS NTAPI nt_ZwWriteVirtualMemory(HANDLE proc_h,
					      PVOID base_addr,
					      PVOID buffer,
					      SIZE_T nbytes,
					      PSIZE_T nwritten)
{
	PVOID proc_obj = NULL;
	SIZE_T copied = 0;
	NTSTATUS st;

	if (!buffer || nbytes == 0)
		return STATUS_INVALID_PARAMETER;
	if (proc_h == (HANDLE)(uintptr_t)-1) {
		proc_obj = NULL; /* the calling process */
	} else {
		st = nt_ObReferenceObjectByHandle(proc_h, 0, NULL, KernelMode, &proc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
	}
	st = nt_MmCopyVirtualMemory(NULL, buffer,
				    (PEPROCESS)proc_obj, base_addr,
				    nbytes, KernelMode, &copied);
	if (proc_h != (HANDLE)(uintptr_t)-1)
		nt_ObfDereferenceObject(proc_obj);
	if (nwritten)
		*nwritten = copied;
	return st;
}

static NTSTATUS NTAPI nt_ZwAllocateVirtualMemory(HANDLE proc_h,
						 PVOID *base_addr,
						 ULONG_PTR zero_bits,
						 PSIZE_T region_sz,
						 ULONG alloc_type,
						 ULONG protect)
{
	PEPROCESS target;
	NTSTATUS st = gb_vm_reference_process(proc_h, GB_VM_OPERATION, &target);

	if (NT_SUCCESS(st)) {
		if (target == gb_ps_system_process() && alloc_type == MEM_COMMIT && !zero_bits)
			st = gb_section_commit_system(base_addr, region_sz, protect);
		else
			st = gb_section_private_vm(target, base_addr, zero_bits, region_sz,
						   alloc_type, protect, false);
		gb_ps_dereference(target);
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: ZwAllocateVirtualMemory(system=%u fixed=%u kernel=%u size=%zu flags=%x prot=%x) -> %08x\n",
				    target && target == gb_ps_system_process(),
				    base_addr && *base_addr, base_addr && (unsigned long)*base_addr >= TASK_SIZE_MAX,
				    region_sz ? (size_t)*region_sz : 0, alloc_type, protect, (u32)st);
	gb_uac_restore_if_active();
	return st;
}

NTSTATUS gb_nt_zw_allocate_virtual_memory(HANDLE proc_h,
					  PVOID *base_addr,
					  ULONG_PTR zero_bits,
					  PSIZE_T region_sz,
					  ULONG alloc_type,
					  ULONG protect)
{
	return nt_ZwAllocateVirtualMemory(proc_h, base_addr, zero_bits,
					   region_sz, alloc_type, protect);
}

static NTSTATUS NTAPI nt_ZwFreeVirtualMemory(HANDLE proc_h,
					     PVOID *base_addr,
					     PSIZE_T region_sz,
					     ULONG free_type)
{
	PEPROCESS target;
	NTSTATUS st = gb_vm_reference_process(proc_h, GB_VM_OPERATION, &target);

	if (NT_SUCCESS(st)) {
		st = gb_section_private_vm(target, base_addr, 0, region_sz, free_type, 0, true);
		gb_ps_dereference(target);
	}
	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenThread(PHANDLE thread_h,
				      ACCESS_MASK access,
				      POBJECT_ATTRIBUTES obj_attr,
				      PCLIENT_ID client_id)
{
	PETHREAD th = NULL;
	NTSTATUS st;

	(void)obj_attr;
	if (!thread_h || !client_id)
		return STATUS_INVALID_PARAMETER;
	*thread_h = NULL;
	st = nt_PsLookupThreadByThreadId(client_id->UniqueThread, &th);
	if (!NT_SUCCESS(st))
		return st;
	st = nt_ObOpenObjectByPointer(th, 0, NULL, access, NULL, KernelMode, thread_h);
	nt_ObfDereferenceObject(th);
	return st;
}

static NTSTATUS NTAPI nt_ZwTerminateProcess(HANDLE proc_h, NTSTATUS exit_status)
{
	(void)proc_h;
	(void)exit_status;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSuspendProcess(HANDLE proc_h)
{
	(void)proc_h;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwResumeProcess(HANDLE proc_h)
{
	(void)proc_h;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwDuplicateObject(HANDLE src_proc_h, HANDLE src_h,
					   HANDLE dst_proc_h, PHANDLE dst_h,
					   ACCESS_MASK access, ULONG handle_attrs,
					   ULONG options)
{
	PVOID src_obj = NULL, dst_obj = NULL;
	NTSTATUS st;

	if (dst_h)
		*dst_h = NULL;
	st = nt_ObReferenceObjectByHandle(src_proc_h, 0, gb_ps_process_type,
					  KernelMode, &src_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (dst_proc_h) {
		st = nt_ObReferenceObjectByHandle(dst_proc_h, 0, gb_ps_process_type,
						  KernelMode, &dst_obj, NULL);
		if (!NT_SUCCESS(st)) {
			nt_ObfDereferenceObject(src_obj);
			return st;
		}
	}
	st = gb_ob_duplicate_object((PEPROCESS)src_obj, src_h, (PEPROCESS)dst_obj, dst_h,
				    access, handle_attrs, options, KernelMode);
	if (dst_obj)
		nt_ObfDereferenceObject(dst_obj);
	nt_ObfDereferenceObject(src_obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryObject(HANDLE handle, ULONG info_class,
				       PVOID info, ULONG len, PULONG ret_len)
{
	if (info_class == 1) { /* ObjectNameInformation */
		PVOID obj = NULL;
		NTSTATUS st = gb_ob_reference_by_handle(handle, NULL, &obj, NULL);

		if (!NT_SUCCESS(st))
			return st;
		st = nt_ObQueryNameString(obj, info, len, ret_len);
		gb_ob_dereference(obj);
		return st;
	}
	if (ret_len)
		*ret_len = 0;
	if (info && len > 0)
		memset(info, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetInformationFile(HANDLE file_h, PIO_STATUS_BLOCK iosb,
					      PVOID file_info, ULONG len, ULONG info_class)
{
	(void)file_h;
	(void)file_info;
	(void)len;
	(void)info_class;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryDirectoryFile(HANDLE file_h, HANDLE ev, PVOID apc,
					      PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
					      PVOID info, ULONG len, ULONG info_class,
					      BOOLEAN ret_single, PUNICODE_STRING file_name,
					      BOOLEAN restart)
{
	(void)file_h;
	(void)ev;
	(void)apc;
	(void)apc_ctx;
	(void)info;
	(void)len;
	(void)info_class;
	(void)ret_single;
	(void)file_name;
	(void)restart;
	if (iosb) {
		iosb->Status = STATUS_NO_MORE_FILES;
		iosb->Information = 0;
	}
	return STATUS_NO_MORE_FILES;
}

static NTSTATUS NTAPI nt_ZwDeviceIoControlFile(HANDLE file_h, HANDLE ev, PVOID apc,
					       PVOID apc_ctx, PIO_STATUS_BLOCK iosb,
					       ULONG ioctl_code, PVOID in_buf, ULONG in_len,
					       PVOID out_buf, ULONG out_len)
{
	struct gb_khandle_entry *ent;
	PVOID fo = NULL;
	unsigned long flags;

	(void)ev;
	(void)apc;
	(void)apc_ctx;

	spin_lock_irqsave(&gb_khandle_lock, flags);
	ent = gb_khandle_find_locked(file_h);
	if (ent && ent->kind == GB_KHND_DEVFILE) {
		fo = ent->object;
		gb_ob_reference(fo);
	}
	spin_unlock_irqrestore(&gb_khandle_lock, flags);

	if (fo) {
		PDEVICE_OBJECT top = gb_host_reference_stack(gb_file_open_device(fo), false);

		if (top) {
			PVOID user_ev = NULL;
			NTSTATUS st;

			if (ev && NT_SUCCESS(gb_ob_reference_by_handle(ev, gb_ke_event_type,
								       &user_ev, NULL)))
				gb_ke_reset_event((PKEVENT)user_ev);
			st = gb_zw_driver_request(top, fo, iosb, IRP_MJ_DEVICE_CONTROL,
						  ioctl_code, in_buf, in_len, out_buf, out_len);
			gb_ob_dereference(top);
			gb_ob_dereference(fo);
			if (user_ev) {
				gb_ke_set_event((PKEVENT)user_ev);
				gb_ob_dereference(user_ev);
			}
			return st;
		}
		gb_ob_dereference(fo);
	}

	if (iosb) {
		iosb->Status = STATUS_NOT_SUPPORTED;
		iosb->Information = 0;
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwFlushBuffersFile(HANDLE file_h, PIO_STATUS_BLOCK iosb)
{
	(void)file_h;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateSection(PHANDLE sec_h, ACCESS_MASK access,
					 POBJECT_ATTRIBUTES obj_attr, PLARGE_INTEGER max_sz,
					 ULONG page_prot, ULONG alloc_attrs, HANDLE file_h)
{
	NTSTATUS st;

	st = gb_section_create_handle_kernel(sec_h, access, obj_attr, max_sz,
					     page_prot, alloc_attrs, file_h);
	if (unlikely(gb_trace_nt)) {
		char sname[128] = "";

		if (obj_attr && obj_attr->ObjectName)
			gb_utf16_to_ascii(obj_attr->ObjectName, sname, sizeof(sname));
		pr_info("glassbone[trace]: ZwCreateSection('%s', file_h=%px, attrs=0x%x) -> st=0x%x h=%px\n",
			sname, file_h, alloc_attrs, (u32)st, sec_h ? *sec_h : NULL);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenSection(PHANDLE sec_h, ACCESS_MASK access,
				       POBJECT_ATTRIBUTES obj_attr)
{
	return gb_section_open_handle_kernel(sec_h, access, obj_attr);
}

static NTSTATUS NTAPI nt_ZwMapViewOfSection(HANDLE sec_h, HANDLE proc_h, PVOID *base_addr,
					    ULONG_PTR zero_bits, SIZE_T commit_sz,
					    PLARGE_INTEGER sec_off, PSIZE_T view_sz,
					    ULONG inherit_disp, ULONG alloc_type, ULONG prot)
{
	PVOID obj = NULL;
	PEPROCESS target;
	NTSTATUS status;

	(void)commit_sz;
	(void)inherit_disp;
	(void)alloc_type;
	if (!base_addr || !view_sz)
		return STATUS_INVALID_PARAMETER;
	status = gb_ob_reference_by_handle(sec_h, gb_mm_section_object_type, &obj, NULL);
	if (!NT_SUCCESS(status))
		goto done;
	/* The section object owns the validated RVA layout for SEC_IMAGE.
	 * Neither a malformed image nor a stale process handle is a data view.
	 */
	status = gb_vm_reference_process(proc_h, GB_VM_OPERATION, &target);
	if (NT_SUCCESS(status)) {
		status = gb_section_map_process(obj, target, base_addr, zero_bits,
						 sec_off, view_sz, prot ? prot : NT_PAGE_READWRITE);
		if (NT_SUCCESS(status) && base_addr && view_sz)
			gb_trace_vmalloc_event("ZwMapViewOfSection", *base_addr, (u64)*view_sz,
					       0, __builtin_return_address(0));
		gb_ps_dereference(target);
	}
	gb_ob_dereference(obj);
done:
	if (unlikely(gb_trace_session && !NT_SUCCESS(status)))
		pr_info_ratelimited("glassbone[session]: ZwMapViewOfSection(fixed=%u size=%zu prot=%x) -> %08x\n",
				    !!*base_addr, (size_t)*view_sz, prot, (u32)status);
	gb_uac_restore_if_active();
	return status;
}

static NTSTATUS NTAPI nt_ZwUnmapViewOfSection(HANDLE proc_h, PVOID base_addr)
{
	PEPROCESS target;
	NTSTATUS status;

	if (!base_addr)
		return STATUS_INVALID_PARAMETER;
	status = gb_vm_reference_process(proc_h, GB_VM_OPERATION, &target);
	if (NT_SUCCESS(status)) {
		status = gb_section_unmap_process(target, base_addr);
		gb_ps_dereference(target);
	}
	gb_uac_restore_if_active();
	return status;
}

static NTSTATUS NTAPI nt_ZwOpenDirectoryObject(PHANDLE dir_h, ACCESS_MASK access,
					       POBJECT_ATTRIBUTES obj_attr)
{
	const UNICODE_STRING *name;
	ULONG attrs;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!dir_h)
		return STATUS_INVALID_PARAMETER;
	*dir_h = NULL;
	if (!obj_attr || !obj_attr->ObjectName || obj_attr->ObjectName->Length == 0)
		return STATUS_OBJECT_NAME_INVALID;
	name = obj_attr->ObjectName;
	attrs = obj_attr->Attributes | GB_OBJ_KERNEL_HANDLE;

	if (obj_attr->RootDirectory) {
		PVOID root_obj = NULL;
		WCHAR *rbuf = NULL;
		WCHAR *full = NULL;
		UNICODE_STRING root_us, full_us;
		size_t rchars, nchars, total;
		bool need_sep;

		st = gb_ob_reference_by_handle(obj_attr->RootDirectory, NULL, &root_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		rbuf = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);
		if (!rbuf) {
			gb_ob_dereference(root_obj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memset(&root_us, 0, sizeof(root_us));
		st = gb_ob_query_name(root_obj, &root_us, rbuf, 256);
		gb_ob_dereference(root_obj);
		if (!NT_SUCCESS(st)) {
			kfree(rbuf);
			return st;
		}
		rchars = root_us.Length / sizeof(WCHAR);
		nchars = name->Length / sizeof(WCHAR);
		need_sep = (rchars > 0 && rbuf[rchars - 1] != '\\' &&
			    nchars > 0 && name->Buffer[0] != '\\');
		total = rchars + (need_sep ? 1 : 0) + nchars;
		full = kmalloc_array(total + 1, sizeof(WCHAR), GFP_KERNEL);
		if (!full) {
			kfree(rbuf);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		memcpy(full, rbuf, rchars * sizeof(WCHAR));
		if (need_sep)
			full[rchars] = '\\';
		memcpy(full + rchars + (need_sep ? 1 : 0), name->Buffer, nchars * sizeof(WCHAR));
		full[total] = 0;
		kfree(rbuf);
		full_us.Length = (USHORT)(total * sizeof(WCHAR));
		full_us.MaximumLength = (USHORT)((total + 1) * sizeof(WCHAR));
		full_us.Buffer = full;
		st = gb_ob_reference_by_name(&full_us, attrs, gb_ob_directory_type, &obj);
		kfree(full);
	} else {
		st = gb_ob_reference_by_name(name, attrs, gb_ob_directory_type, &obj);
	}
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_nt)) {
			char nbuf[128];

			gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
			pr_info("glassbone[trace]: ZwOpenDirectoryObject(root=%px '%s') -> 0x%08x\n",
				obj_attr->RootDirectory, nbuf, (u32)st);
		}
		return st;
	}

	st = gb_ob_create_handle(obj, access ? access : 0x000F000FU, attrs, dir_h);
	gb_ob_dereference(obj);
	if (unlikely(gb_trace_nt)) {
		char nbuf[128];

		gb_utf16_to_ascii(name, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwOpenDirectoryObject(root=%px '%s') -> 0x%08x h=%px\n",
			obj_attr->RootDirectory, nbuf, (u32)st, *dir_h);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryDirectoryObject(HANDLE dir_h, PVOID buf, ULONG len,
						BOOLEAN single, BOOLEAN restart,
						PULONG ctx, PULONG ret_len)
{
	(void)dir_h;
	(void)buf;
	(void)len;
	(void)single;
	(void)restart;
	if (ctx)
		*ctx = 0;
	if (ret_len)
		*ret_len = 0;
	return STATUS_NO_MORE_ENTRIES;
}

static NTSTATUS NTAPI nt_ZwOpenSymbolicLinkObject(PHANDLE link_h, ACCESS_MASK access,
						  POBJECT_ATTRIBUTES obj_attr)
{
	NTSTATUS st = gb_ob_open_symlink_kernel(link_h, access, obj_attr);

	if (unlikely(gb_trace_nt) && obj_attr && obj_attr->ObjectName) {
		char nbuf[128];

		gb_utf16_to_ascii(obj_attr->ObjectName, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwOpenSymbolicLinkObject('%s') -> 0x%08x h=%px\n",
			nbuf, (u32)st, link_h ? *link_h : NULL);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwQuerySymbolicLinkObject(HANDLE link_h, PUNICODE_STRING target,
						   PULONG ret_len)
{
	NTSTATUS st = gb_ob_query_symlink_kernel(link_h, target, ret_len);

	if (unlikely(gb_trace_nt) && NT_SUCCESS(st) && target) {
		char nbuf[128];

		gb_utf16_to_ascii(target, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwQuerySymbolicLinkObject(h=%px) -> '%s'\n",
			link_h, nbuf);
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenProcessTokenEx(HANDLE proc_h, ACCESS_MASK access,
					      ULONG handle_attrs, PHANDLE token_h)
{
	struct gb_khandle_entry *ent;
	PEPROCESS proc = NULL;
	PVOID proc_obj = NULL;
	unsigned long flags;
	NTSTATUS st;

	if (!token_h)
		return STATUS_INVALID_PARAMETER;
	*token_h = NULL;

	if (proc_h == (HANDLE)(LONG_PTR)-1) {
		proc = gb_ps_current_process();
		if (!proc || !gb_ps_reference(proc)) {
			st = STATUS_PROCESS_IS_TERMINATING;
			goto trace_err;
		}
	} else if (!proc_h || proc_h == (HANDLE)(LONG_PTR)-2) {
		st = STATUS_INVALID_HANDLE;
		goto trace_err;
	} else {
		st = gb_ob_reference_by_handle(proc_h, gb_ps_process_type, &proc_obj, NULL);
		if (NT_SUCCESS(st)) {
			proc = proc_obj;
		} else if (st == STATUS_INVALID_HANDLE) {
			spin_lock_irqsave(&gb_khandle_lock, flags);
			ent = gb_khandle_find_locked(proc_h);
			if (ent && ent->kind == GB_KHND_PROCESS &&
			    gb_ps_reference(ent->object)) {
				proc = ent->object;
				st = STATUS_SUCCESS;
			}
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
		}
		if (!NT_SUCCESS(st))
			goto trace_err;
	}

	st = gb_se_open_process_token_kernel(proc, access,
					     handle_attrs | GB_OBJ_KERNEL_HANDLE, token_h);
	gb_ps_dereference(proc);
trace_err:
	if (unlikely(gb_trace_session &&
		     (!NT_SUCCESS(st) ||
		      ((current->flags & PF_KTHREAD) && proc_h != (HANDLE)(LONG_PTR)-1))))
		pr_info("glassbone[se]: ZwOpenProcessTokenEx(proc_h=%px access=0x%x attrs=0x%x) -> 0x%08x tok=%px\n",
			proc_h, (u32)access, handle_attrs, (u32)st, *token_h);
	return st;
}

static NTSTATUS NTAPI nt_ZwOpenProcessToken(HANDLE proc_h, ACCESS_MASK access, PHANDLE token_h)
{
	return nt_ZwOpenProcessTokenEx(proc_h, access, 0, token_h);
}

static NTSTATUS NTAPI nt_ZwQueryInformationToken(HANDLE token_h, ULONG info_class,
						 PVOID info, ULONG len, PULONG ret_len)
{
	NTSTATUS st = gb_se_query_token_kernel(token_h, info_class, info, len, ret_len);

	if (unlikely(gb_trace_session &&
		     ((!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL) ||
		      ((current->flags & PF_KTHREAD) && st != STATUS_BUFFER_TOO_SMALL))))
		pr_info("glassbone[se]: ZwQueryInformationToken(h=%px class=%u len=%u) -> 0x%08x\n",
			token_h, info_class, len, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_ZwQuerySecurityObject(HANDLE handle, ULONG sec_info,
					       PVOID sd, ULONG len, PULONG needed)
{
	static const u8 sys_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 };
	struct gb_sd_rel rel;
	const ULONG req = (ULONG)(sizeof(rel) + sizeof(sys_sid));

	(void)handle;
	(void)sec_info;
	if (needed)
		*needed = req;
	if (!sd || len < req) {
		if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) && !needed))
			pr_info_ratelimited("glassbone[se]: kZwQuerySecurityObject(h=%px info=0x%x len=%u) -> BUFFER_TOO_SMALL\n",
					    handle, sec_info, len);
		return STATUS_BUFFER_TOO_SMALL;
	}
	memset(&rel, 0, sizeof(rel));
	rel.Revision = SECURITY_DESCRIPTOR_REVISION;
	rel.Control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
	rel.Owner = (ULONG)sizeof(rel);
	memcpy(sd, &rel, sizeof(rel));
	memcpy((u8 *)sd + sizeof(rel), sys_sid, sizeof(sys_sid));
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_RtlImageDirectoryEntryToData(PVOID base, BOOLEAN mapped_as_image,
						   USHORT dir_entry, PULONG size);

struct gb_sys_gdi_driver_info {
	UNICODE_STRING DriverName;
	PVOID          ImageAddress;
	PVOID          SectionPointer;
	PVOID          EntryPoint;
	PVOID          ExportSectionPointer;
	ULONG          ImageLength;
};

static NTSTATUS NTAPI nt_ZwSetSystemInformation(ULONG info_class, PVOID info, ULONG len)
{
	/* SystemThreadPriorityClientIdInformation (0x52 / 82):
	 * { HANDLE UniqueProcess; HANDLE UniqueThread; ULONG Priority; ULONG Pad; } (24 bytes on x64).
	 */
	if (info_class == 0x52U) {
		if (len != 24U)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!info)
			return STATUS_INVALID_PARAMETER;
		return STATUS_SUCCESS;
	}
	if (info_class == 0x83) { /* SystemEntropyInterruptTimingInformation */
		struct gb_entropy_timing timing;

		if (len != sizeof(timing))
			return STATUS_INFO_LENGTH_MISMATCH;
		if (!info || copy_from_kernel_nofault(&timing, info, sizeof(timing)))
			return STATUS_ACCESS_VIOLATION;
		return gb_host_register_entropy_timing(&timing);
	}
	/* SystemLoadGdiDriverInformation (0x1A) / SystemLoadGdiDriverInSystemSpace (0x36) */
	if (info_class == 0x1AU || info_class == 0x36U) {
		struct gb_sys_gdi_driver_info *gdi = info;
		char ascii[256];
		PVOID base = NULL, entry = NULL;
		u32 sz = 0;

		if (!gdi || len < 0x30U)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (gb_utf16_to_ascii(&gdi->DriverName, ascii, sizeof(ascii)) <= 0)
			return STATUS_INVALID_PARAMETER;
		if (!gb_host_find_loaded_image(ascii, &base, &sz, &entry)) {
			pr_info("glassbone: ZwSetSystemInformation(0x%x, '%s') -> NOT FOUND\n",
				info_class, ascii);
			return STATUS_OBJECT_NAME_NOT_FOUND;
		}
		gdi->ImageAddress = base;
		gdi->SectionPointer = base;
		gdi->EntryPoint = entry;
		{
			ULONG exp_sz = 0;
			gdi->ExportSectionPointer = nt_RtlImageDirectoryEntryToData(base, 1, 0,
										    &exp_sz);
		}
		if (len >= sizeof(*gdi))
			gdi->ImageLength = sz;
		pr_info("glassbone: ZwSetSystemInformation(0x%x, '%s') -> %px (entry=%px)\n",
			info_class, ascii, base, entry);
		return STATUS_SUCCESS;
	}
	pr_info_ratelimited("glassbone: unimplemented ZwSetSystemInformation class=%u len=%u\n", info_class, len);
	return STATUS_INVALID_INFO_CLASS;
}

static NTSTATUS NTAPI nt_ZwDelayExecution(BOOLEAN alertable, PLARGE_INTEGER interval)
{
	return nt_KeDelayExecutionThread(KernelMode, alertable, interval);
}

static NTSTATUS NTAPI nt_ZwYieldExecution(void)
{
	cond_resched();
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQuerySystemEnvironmentValueEx(PUNICODE_STRING var_name,
							 PVOID vendor_guid,
							 PVOID value,
							 PULONG value_len,
							 PULONG attrs)
{
	(void)var_name;
	(void)vendor_guid;
	(void)value;
	if (value_len)
		*value_len = 0;
	if (attrs)
		*attrs = 0;
	return STATUS_VARIABLE_NOT_FOUND;
}

static NTSTATUS NTAPI nt_ZwQueryLicenseValue(PUNICODE_STRING name, PULONG type,
					     PVOID data, ULONG data_sz, PULONG ret_len)
{
	(void)name;
	(void)type;
	(void)data;
	(void)data_sz;
	if (ret_len)
		*ret_len = 0;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* Security (Se*) & Configuration Manager (Cm*) APIs */
static PVOID gb_se_pool_alloc_zero(size_t size)
{
	return gb_pool_alloc_common(size, 0x6B546553U, true);
}

static ULONG NTAPI nt_SeSinglePrivilegeCheck(LUID priv, KPROCESSOR_MODE prev_mode)
{
	u64 luid = ((u64)(u32)priv.HighPart * 0x100000000ULL) | (u64)priv.LowPart;
	BOOLEAN ok = gb_se_single_privilege_check(luid, (u8)prev_mode);

	if (unlikely(gb_trace_session && !ok)) {
		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSeSinglePrivilegeCheck denied luid=%llu mode=%u\n",
				(unsigned long long)luid, (u32)prev_mode);
		else
			pr_info_ratelimited("glassbone[se]: SeSinglePrivilegeCheck denied luid=%llu mode=%u\n",
					    (unsigned long long)luid, (u32)prev_mode);
	}
	return ok;
}

static NTSTATUS NTAPI nt_SeLocateProcessImageName(PEPROCESS proc, PUNICODE_STRING *out_name)
{
	return nt_PsQueryFullProcessImageName(proc, out_name);
}

static NTSTATUS NTAPI nt_SeQueryAuthenticationIdToken(PVOID token, PLUID auth_id)
{
	u64 id = 0;
	NTSTATUS st;

	if (!auth_id)
		return STATUS_INVALID_PARAMETER;
	st = gb_se_query_auth_id(token, &id);
	if (NT_SUCCESS(st)) {
		auth_id->LowPart = (ULONG)(id & 0xFFFFFFFFULL);
		auth_id->HighPart = (LONG)(id >> 32);
	}
	return st;
}

static NTSTATUS NTAPI nt_SeQueryInformationToken(PVOID token, ULONG info_class, PVOID *out_info)
{
	NTSTATUS st = gb_se_query_information_kernel(token, info_class, gb_se_pool_alloc_zero, out_info);

	if (unlikely(gb_trace_nt ||
		     (gb_trace_session && (!NT_SUCCESS(st) || (current->flags & PF_KTHREAD)))))
		pr_info("glassbone[se]: SeQueryInformationToken(class=%u) -> 0x%08x\n",
			info_class, (u32)st);
	return st;
}

static void NTAPI nt_SeCaptureSubjectContext(PVOID ctx)
{
	gb_se_capture_subject_context(ctx);
}

static void NTAPI nt_SeCaptureSubjectContextEx(PETHREAD thread, PEPROCESS proc, PVOID ctx)
{
	gb_se_capture_subject_context_ex(thread, proc, ctx);
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) && proc))
		pr_info("glassbone[se]: kSeCaptureSubjectContextEx pid=%d\n",
			gb_ps_process_linux_tgid(proc));
}

static void NTAPI nt_SeReleaseSubjectContext(PVOID ctx)
{
	gb_se_release_subject_context(ctx);
}

static ULONG NTAPI nt_SePrivilegeCheck(PVOID req_privs, PVOID subj_ctx, KPROCESSOR_MODE mode)
{
	BOOLEAN ok = gb_se_privilege_check_kernel(req_privs, subj_ctx, (u8)mode);

	if (unlikely(gb_trace_session && !ok)) {
		u32 cnt = req_privs ? *(const u32 *)req_privs : 0;
		u32 ctrl = req_privs ? *(const u32 *)((const u8 *)req_privs + 4) : 0;
		u64 luid0 = (req_privs && cnt > 0) ? *(const u64 *)((const u8 *)req_privs + 8) : 0;

		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSePrivilegeCheck denied cnt=%u ctrl=%u luid0=%llu mode=%u\n",
				cnt, ctrl, (unsigned long long)luid0, (u32)mode);
		else
			pr_info_ratelimited("glassbone[se]: SePrivilegeCheck denied cnt=%u ctrl=%u luid0=%llu mode=%u\n",
					    cnt, ctrl, (unsigned long long)luid0, (u32)mode);
	}
	return ok;
}

static ULONG NTAPI nt_SeTokenIsAdmin(PVOID token)
{
	BOOLEAN ok = gb_se_token_is_admin(token);

	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		pr_info("glassbone[se]: kSeTokenIsAdmin tok=%px -> %u\n", token, (u32)ok);
	return ok;
}

static ULONG NTAPI nt_SeTokenType(PVOID token)
{
	return gb_se_token_type_of(token);
}

/* Static well-known NT SIDs for the kernel SeExports table (WDK SE_EXPORTS layout) */
struct gb_sid_1 { u8 rev; u8 count; u8 auth[6]; u32 sub[1]; };
struct gb_sid_2 { u8 rev; u8 count; u8 auth[6]; u32 sub[2]; };
struct gb_sid_6 { u8 rev; u8 count; u8 auth[6]; u32 sub[6]; };
struct gb_sid_0 { u8 rev; u8 count; u8 auth[6]; };

static const struct gb_sid_1 gb_sid_null             = { 1, 1, {0,0,0,0,0,0},  { 0 } };
static const struct gb_sid_1 gb_sid_world            = { 1, 1, {0,0,0,0,0,1},  { 0 } };
static const struct gb_sid_1 gb_sid_local            = { 1, 1, {0,0,0,0,0,2},  { 0 } };
static const struct gb_sid_1 gb_sid_creator_owner    = { 1, 1, {0,0,0,0,0,3},  { 0 } };
static const struct gb_sid_1 gb_sid_creator_group    = { 1, 1, {0,0,0,0,0,3},  { 1 } };
static const struct gb_sid_1 gb_sid_owner_rights     = { 1, 1, {0,0,0,0,0,3},  { 4 } };
static const struct gb_sid_0 gb_sid_nt_authority     = { 1, 0, {0,0,0,0,0,5} };
static const struct gb_sid_1 gb_sid_dialup           = { 1, 1, {0,0,0,0,0,5},  { 1 } };
static const struct gb_sid_1 gb_sid_network          = { 1, 1, {0,0,0,0,0,5},  { 2 } };
static const struct gb_sid_1 gb_sid_batch            = { 1, 1, {0,0,0,0,0,5},  { 3 } };
static const struct gb_sid_1 gb_sid_interactive      = { 1, 1, {0,0,0,0,0,5},  { 4 } };
static const struct gb_sid_1 gb_sid_anon_logon       = { 1, 1, {0,0,0,0,0,5},  { 7 } };
static const struct gb_sid_1 gb_sid_auth_users       = { 1, 1, {0,0,0,0,0,5},  { 11 } };
static const struct gb_sid_1 gb_sid_restricted       = { 1, 1, {0,0,0,0,0,5},  { 12 } };
static const struct gb_sid_1 gb_sid_iuser            = { 1, 1, {0,0,0,0,0,5},  { 17 } };
static const struct gb_sid_1 gb_sid_local_system     = { 1, 1, {0,0,0,0,0,5},  { 18 } };
static const struct gb_sid_1 gb_sid_local_service    = { 1, 1, {0,0,0,0,0,5},  { 19 } };
static const struct gb_sid_1 gb_sid_network_service  = { 1, 1, {0,0,0,0,0,5},  { 20 } };
static const struct gb_sid_2 gb_sid_alias_admins     = { 1, 2, {0,0,0,0,0,5},  { 32, 544 } };
static const struct gb_sid_2 gb_sid_alias_users      = { 1, 2, {0,0,0,0,0,5},  { 32, 545 } };
static const struct gb_sid_2 gb_sid_alias_guests     = { 1, 2, {0,0,0,0,0,5},  { 32, 546 } };
static const struct gb_sid_2 gb_sid_alias_power      = { 1, 2, {0,0,0,0,0,5},  { 32, 547 } };
static const struct gb_sid_2 gb_sid_alias_acct_ops   = { 1, 2, {0,0,0,0,0,5},  { 32, 548 } };
static const struct gb_sid_2 gb_sid_alias_sys_ops    = { 1, 2, {0,0,0,0,0,5},  { 32, 549 } };
static const struct gb_sid_2 gb_sid_alias_print_ops  = { 1, 2, {0,0,0,0,0,5},  { 32, 550 } };
static const struct gb_sid_2 gb_sid_alias_backup_ops = { 1, 2, {0,0,0,0,0,5},  { 32, 551 } };
static const struct gb_sid_2 gb_sid_all_app_pkgs     = { 1, 2, {0,0,0,0,0,15}, { 2, 1 } };
static const struct gb_sid_2 gb_sid_app_silo         = { 1, 2, {0,0,0,0,0,15}, { 2, 2 } };
static const struct gb_sid_1 gb_sid_ml_untrusted     = { 1, 1, {0,0,0,0,0,16}, { 0 } };
static const struct gb_sid_1 gb_sid_ml_low           = { 1, 1, {0,0,0,0,0,16}, { 0x1000 } };
static const struct gb_sid_1 gb_sid_ml_medium        = { 1, 1, {0,0,0,0,0,16}, { 0x2000 } };
static const struct gb_sid_1 gb_sid_ml_high          = { 1, 1, {0,0,0,0,0,16}, { 0x3000 } };
static const struct gb_sid_1 gb_sid_ml_system        = { 1, 1, {0,0,0,0,0,16}, { 0x4000 } };
static const struct gb_sid_2 gb_sid_proc_trust_tcb   = { 1, 2, {0,0,0,0,0,19}, { 512, 8192 } };
static const struct gb_sid_6 gb_sid_um_drivers       = { 1, 6, {0,0,0,0,0,5},  { 84, 0, 0, 0, 0, 0 } };
static const struct gb_sid_1 gb_sid_trusted_inst     = { 1, 1, {0,0,0,0,0,5},  { 80 } };

struct gb_se_exports_s {
	LUID SeCreateTokenPrivilege;                /* 0x000 */
	LUID SeAssignPrimaryTokenPrivilege;         /* 0x008 */
	LUID SeLockMemoryPrivilege;                 /* 0x010 */
	LUID SeIncreaseQuotaPrivilege;              /* 0x018 */
	LUID SeUnsolicitedInputPrivilege;           /* 0x020 */
	LUID SeTcbPrivilege;                        /* 0x028 */
	LUID SeSecurityPrivilege;                   /* 0x030 */
	LUID SeTakeOwnershipPrivilege;              /* 0x038 */
	LUID SeLoadDriverPrivilege;                 /* 0x040 */
	LUID SeCreatePagefilePrivilege;             /* 0x048 */
	LUID SeIncreaseBasePriorityPrivilege;       /* 0x050 */
	LUID SeSystemProfilePrivilege;              /* 0x058 */
	LUID SeSystemtimePrivilege;                 /* 0x060 */
	LUID SeProfileSingleProcessPrivilege;       /* 0x068 */
	LUID SeCreatePermanentPrivilege;            /* 0x070 */
	LUID SeBackupPrivilege;                     /* 0x078 */
	LUID SeRestorePrivilege;                    /* 0x080 */
	LUID SeShutdownPrivilege;                   /* 0x088 */
	LUID SeDebugPrivilege;                      /* 0x090 */
	LUID SeAuditPrivilege;                      /* 0x098 */
	LUID SeSystemEnvironmentPrivilege;          /* 0x0a0 */
	LUID SeChangeNotifyPrivilege;               /* 0x0a8 */
	LUID SeRemoteShutdownPrivilege;             /* 0x0b0 */
	const void *SeNullSid;                      /* 0x0b8 */
	const void *SeWorldSid;                     /* 0x0c0 */
	const void *SeLocalSid;                     /* 0x0c8 */
	const void *SeCreatorOwnerSid;              /* 0x0d0 */
	const void *SeCreatorGroupSid;              /* 0x0d8 */
	const void *SeNtAuthoritySid;               /* 0x0e0 */
	const void *SeDialupSid;                    /* 0x0e8 */
	const void *SeNetworkSid;                   /* 0x0f0 */
	const void *SeBatchSid;                     /* 0x0f8 */
	const void *SeInteractiveSid;               /* 0x100 */
	const void *SeLocalSystemSid;               /* 0x108 */
	const void *SeAliasAdminsSid;               /* 0x110 */
	const void *SeAliasUsersSid;                /* 0x118 */
	const void *SeAliasGuestsSid;               /* 0x120 */
	const void *SeAliasPowerUsersSid;           /* 0x128 */
	const void *SeAliasAccountOpsSid;           /* 0x130 */
	const void *SeAliasSystemOpsSid;            /* 0x138 */
	const void *SeAliasPrintOpsSid;             /* 0x140 */
	const void *SeAliasBackupOpsSid;            /* 0x148 */
	const void *SeAuthenticatedUsersSid;        /* 0x150 */
	const void *SeRestrictedSid;                /* 0x158 */
	const void *SeAnonymousLogonSid;            /* 0x160 */
	LUID SeUndockPrivilege;                     /* 0x168 */
	LUID SeSyncAgentPrivilege;                  /* 0x170 */
	LUID SeEnableDelegationPrivilege;           /* 0x178 */
	const void *SeLocalServiceSid;              /* 0x180 */
	const void *SeNetworkServiceSid;            /* 0x188 */
	LUID SeManageVolumePrivilege;               /* 0x190 */
	LUID SeImpersonatePrivilege;                /* 0x198 */
	LUID SeCreateGlobalPrivilege;               /* 0x1a0 */
	LUID SeTrustedCredManAccessPrivilege;       /* 0x1a8 */
	LUID SeRelabelPrivilege;                    /* 0x1b0 */
	LUID SeIncreaseWorkingSetPrivilege;         /* 0x1b8 */
	LUID SeTimeZonePrivilege;                   /* 0x1c0 */
	LUID SeCreateSymbolicLinkPrivilege;         /* 0x1c8 */
	const void *SeIUserSid;                     /* 0x1d0 */
	const void *SeUntrustedMandatorySid;        /* 0x1d8 */
	const void *SeLowMandatorySid;              /* 0x1e0 */
	const void *SeMediumMandatorySid;           /* 0x1e8 */
	const void *SeHighMandatorySid;             /* 0x1f0 */
	const void *SeSystemMandatorySid;           /* 0x1f8 */
	const void *SeOwnerRightsSid;               /* 0x200 */
	const void *SeAllAppPackagesSid;            /* 0x208 */
	const void *SeUserModeDriversSid;           /* 0x210 */
	const void *SeProcTrustWinTcbSid;           /* 0x218 */
	const void *SeTrustedInstallerSid;          /* 0x220 */
	LUID SeDelegateSessionUserImpersonatePrivilege; /* 0x228 */
	const void *SeAppSiloSid;                   /* 0x230 */
	const void *SeAppSiloVolumeRootMinimalCapabilitySid; /* 0x238 */
	const void *SeAppSiloProfilesRootMinimalCapabilitySid; /* 0x240 */
};

static struct gb_se_exports_s gb_se_exports_table = {
	.SeCreateTokenPrivilege                = { 2, 0 },
	.SeAssignPrimaryTokenPrivilege         = { 3, 0 },
	.SeLockMemoryPrivilege                 = { 4, 0 },
	.SeIncreaseQuotaPrivilege              = { 5, 0 },
	.SeUnsolicitedInputPrivilege           = { 6, 0 },
	.SeTcbPrivilege                        = { 7, 0 },
	.SeSecurityPrivilege                   = { 8, 0 },
	.SeTakeOwnershipPrivilege              = { 9, 0 },
	.SeLoadDriverPrivilege                 = { 10, 0 },
	.SeCreatePagefilePrivilege             = { 15, 0 },
	.SeIncreaseBasePriorityPrivilege       = { 14, 0 },
	.SeSystemProfilePrivilege              = { 11, 0 },
	.SeSystemtimePrivilege                 = { 12, 0 },
	.SeProfileSingleProcessPrivilege       = { 13, 0 },
	.SeCreatePermanentPrivilege            = { 16, 0 },
	.SeBackupPrivilege                     = { 17, 0 },
	.SeRestorePrivilege                    = { 18, 0 },
	.SeShutdownPrivilege                   = { 19, 0 },
	.SeDebugPrivilege                      = { 20, 0 },
	.SeAuditPrivilege                      = { 21, 0 },
	.SeSystemEnvironmentPrivilege          = { 22, 0 },
	.SeChangeNotifyPrivilege               = { 23, 0 },
	.SeRemoteShutdownPrivilege             = { 24, 0 },
	.SeNullSid                             = &gb_sid_null,
	.SeWorldSid                            = &gb_sid_world,
	.SeLocalSid                            = &gb_sid_local,
	.SeCreatorOwnerSid                     = &gb_sid_creator_owner,
	.SeCreatorGroupSid                     = &gb_sid_creator_group,
	.SeNtAuthoritySid                      = &gb_sid_nt_authority,
	.SeDialupSid                           = &gb_sid_dialup,
	.SeNetworkSid                          = &gb_sid_network,
	.SeBatchSid                            = &gb_sid_batch,
	.SeInteractiveSid                      = &gb_sid_interactive,
	.SeLocalSystemSid                      = &gb_sid_local_system,
	.SeAliasAdminsSid                      = &gb_sid_alias_admins,
	.SeAliasUsersSid                       = &gb_sid_alias_users,
	.SeAliasGuestsSid                      = &gb_sid_alias_guests,
	.SeAliasPowerUsersSid                  = &gb_sid_alias_power,
	.SeAliasAccountOpsSid                  = &gb_sid_alias_acct_ops,
	.SeAliasSystemOpsSid                   = &gb_sid_alias_sys_ops,
	.SeAliasPrintOpsSid                    = &gb_sid_alias_print_ops,
	.SeAliasBackupOpsSid                   = &gb_sid_alias_backup_ops,
	.SeAuthenticatedUsersSid               = &gb_sid_auth_users,
	.SeRestrictedSid                       = &gb_sid_restricted,
	.SeAnonymousLogonSid                   = &gb_sid_anon_logon,
	.SeUndockPrivilege                     = { 25, 0 },
	.SeSyncAgentPrivilege                  = { 26, 0 },
	.SeEnableDelegationPrivilege           = { 27, 0 },
	.SeLocalServiceSid                     = &gb_sid_local_service,
	.SeNetworkServiceSid                   = &gb_sid_network_service,
	.SeManageVolumePrivilege               = { 28, 0 },
	.SeImpersonatePrivilege                = { 29, 0 },
	.SeCreateGlobalPrivilege               = { 30, 0 },
	.SeTrustedCredManAccessPrivilege       = { 31, 0 },
	.SeRelabelPrivilege                    = { 32, 0 },
	.SeIncreaseWorkingSetPrivilege         = { 33, 0 },
	.SeTimeZonePrivilege                   = { 34, 0 },
	.SeCreateSymbolicLinkPrivilege         = { 35, 0 },
	.SeIUserSid                            = &gb_sid_iuser,
	.SeUntrustedMandatorySid               = &gb_sid_ml_untrusted,
	.SeLowMandatorySid                     = &gb_sid_ml_low,
	.SeMediumMandatorySid                  = &gb_sid_ml_medium,
	.SeHighMandatorySid                    = &gb_sid_ml_high,
	.SeSystemMandatorySid                  = &gb_sid_ml_system,
	.SeOwnerRightsSid                      = &gb_sid_owner_rights,
	.SeAllAppPackagesSid                   = &gb_sid_all_app_pkgs,
	.SeUserModeDriversSid                  = &gb_sid_um_drivers,
	.SeProcTrustWinTcbSid                  = &gb_sid_proc_trust_tcb,
	.SeTrustedInstallerSid                 = &gb_sid_trusted_inst,
	.SeDelegateSessionUserImpersonatePrivilege = { 36, 0 },
	.SeAppSiloSid                          = &gb_sid_app_silo,
	.SeAppSiloVolumeRootMinimalCapabilitySid   = &gb_sid_app_silo,
	.SeAppSiloProfilesRootMinimalCapabilitySid = &gb_sid_app_silo,
};
static PVOID gb_se_exports_ptr = &gb_se_exports_table;

static NTSTATUS NTAPI nt_CmRegisterCallback(PVOID fn, PVOID ctx, PLARGE_INTEGER cookie)
{
	(void)fn;
	(void)ctx;
	if (cookie)
		cookie->QuadPart = 0x434D434200000001LL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_CmRegisterCallbackEx(PVOID fn, PUNICODE_STRING altitude,
					      PVOID driver, PVOID ctx,
					      PLARGE_INTEGER cookie, PVOID reserved)
{
	(void)altitude;
	(void)driver;
	(void)reserved;
	return nt_CmRegisterCallback(fn, ctx, cookie);
}

static NTSTATUS NTAPI nt_CmUnRegisterCallback(LARGE_INTEGER cookie)
{
	(void)cookie;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_CmCallbackGetKeyObjectID(PLARGE_INTEGER cookie, PVOID obj,
						  PULONG_PTR obj_id, PCUNICODE_STRING *obj_name)
{
	(void)cookie;
	(void)obj;
	if (obj_id)
		*obj_id = (ULONG_PTR)obj;
	if (obj_name)
		*obj_name = NULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_CmCallbackGetKeyObjectIDEx(PLARGE_INTEGER cookie, PVOID obj,
						    PULONG_PTR obj_id, PCUNICODE_STRING *obj_name,
						    ULONG flags)
{
	(void)flags;
	return nt_CmCallbackGetKeyObjectID(cookie, obj, obj_id, obj_name);
}

static void NTAPI nt_CmCallbackReleaseKeyObjectIDEx(PCUNICODE_STRING obj_name)
{
	(void)obj_name;
}

/* Extended Rtl* & Debug Print APIs */
static USHORT NTAPI nt_RtlCaptureStackBackTrace(ULONG frames_to_skip,
						ULONG frames_to_capture,
						PVOID *backtrace,
						PULONG backtrace_hash)
{
	(void)frames_to_skip;
	(void)frames_to_capture;
	(void)backtrace;
	if (backtrace_hash)
		*backtrace_hash = 0;
	return 0;
}

static ULONG NTAPI nt_RtlWalkFrameChain(PVOID *callers, ULONG count, ULONG flags)
{
	(void)callers;
	(void)count;
	(void)flags;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: RtlWalkFrameChain(count=%u flags=%u) -> 0\n",
			count, flags);
	return 0;
}

static bool gb_read_header_part(void *dst, unsigned long addr, size_t len)
{
	bool failed;

	if (gb_is_kernel_va(addr))
		return copy_from_kernel_nofault(dst, (void *)addr, len) == 0;
	failed = !current->mm || copy_from_user(dst, (void __user *)addr, len);
	gb_uac_restore_if_active();
	return !failed;
}

static PVOID gb_read_nt_header(PVOID base, u64 size, const char **reason)
{
	unsigned long addr = (unsigned long)base;
	struct pe_dos_header dos;
	u32 sig;

	*reason = "dos-range";
	if (!addr || size < sizeof(dos) || addr > ULONG_MAX - sizeof(dos))
		return NULL;
	*reason = "dos-read";
	if (!gb_read_header_part(&dos, addr, sizeof(dos)))
		return NULL;
	*reason = "dos-signature";
	if (dos.e_magic != PE_DOS_SIGNATURE)
		return NULL;
	*reason = "nt-offset";
	if (dos.e_lfanew < sizeof(dos) || dos.e_lfanew > SZ_1M ||
	    dos.e_lfanew > size - sizeof(sig) ||
	    dos.e_lfanew > ULONG_MAX - addr - sizeof(sig) ||
	    gb_is_kernel_va(addr) != gb_is_kernel_va(addr + dos.e_lfanew))
		return NULL;
	*reason = "nt-read";
	if (!gb_read_header_part(&sig, addr + dos.e_lfanew, sizeof(sig)))
		return NULL;
	*reason = "nt-signature";
	return sig == PE_NT_SIGNATURE ? (PVOID)(addr + dos.e_lfanew) : NULL;
}

static PVOID NTAPI nt_RtlImageNtHeader(PVOID base)
{
	const char *reason;

	return gb_read_nt_header(base, U64_MAX, &reason);
}

static PVOID NTAPI nt_RtlImageDirectoryEntryToData(PVOID base, BOOLEAN mapped_as_image,
						   USHORT dir_entry, PULONG size)
{
	const u8 *b = (const u8 *)base;
	const u8 *nt = (const u8 *)nt_RtlImageNtHeader(base);
	u16 magic;
	u32 rva, sz;

	(void)mapped_as_image;
	if (size)
		*size = 0;
	if (!nt || dir_entry >= 16)
		return NULL;
	magic = *(const u16 *)(nt + 24);
	if (magic == 0x020B) {
		rva = *(const u32 *)(nt + 24 + 112 + (u32)dir_entry * 8);
		sz  = *(const u32 *)(nt + 24 + 116 + (u32)dir_entry * 8);
	} else if (magic == 0x010B) {
		rva = *(const u32 *)(nt + 24 + 96 + (u32)dir_entry * 8);
		sz  = *(const u32 *)(nt + 24 + 100 + (u32)dir_entry * 8);
	} else {
		return NULL;
	}
	if (rva == 0 || sz == 0)
		return NULL;
	if (size)
		*size = sz;
	return (PVOID)(b + rva);
}

static PVOID NTAPI nt_RtlFindExportedRoutineByName(PVOID base, const char *routine_name)
{
	const u8 *b = (const u8 *)base;
	ULONG exp_sz = 0;
	const u8 *exp = (const u8 *)nt_RtlImageDirectoryEntryToData(base, 1, 0, &exp_sz);
	u32 num_names, funcs_rva, names_rva, ords_rva, i;

	if (!exp || !routine_name)
		return NULL;
	num_names = *(const u32 *)(exp + 24);
	funcs_rva = *(const u32 *)(exp + 28);
	names_rva = *(const u32 *)(exp + 32);
	ords_rva  = *(const u32 *)(exp + 36);
	for (i = 0; i < num_names; i++) {
		u32 nrva = *(const u32 *)(b + names_rva + i * 4);
		const char *ename = (const char *)(b + nrva);

		if (strcmp(ename, routine_name) == 0) {
			u16 ord = *(const u16 *)(b + ords_rva + i * 2);
			u32 frva = *(const u32 *)(b + funcs_rva + (u32)ord * 4);

			return (PVOID)(b + frva);
		}
	}
	return NULL;
}

static ULONG NTAPI nt_RtlCreateUnicodeString(PUNICODE_STRING dst, const WCHAR *src)
{
	SIZE_T n;
	WCHAR *buf;

	if (!dst)
		return 0;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return 1;
	}
	n = nt_wcslen(src);
	buf = gb_pool_alloc_common((n + 1) * sizeof(WCHAR), 0x73556C52U, false);
	if (!buf)
		return 0;
	memcpy(buf, src, (n + 1) * sizeof(WCHAR));
	dst->Buffer = buf;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return 1;
}

static NTSTATUS NTAPI nt_RtlDuplicateUnicodeString(ULONG flags, PCUNICODE_STRING src,
						   PUNICODE_STRING dst)
{
	WCHAR *buf;
	USHORT len, max_len;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return STATUS_SUCCESS;
	}
	len = src->Length;
	max_len = (flags & 1) ? (USHORT)(len + sizeof(WCHAR)) : len;
	buf = gb_pool_alloc_common(max_len, 0x75446C52U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	memcpy(buf, src->Buffer, len);
	dst->Buffer = buf;
	dst->Length = len;
	dst->MaximumLength = max_len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUpcaseUnicodeString(PUNICODE_STRING dst, PCUNICODE_STRING src,
						BOOLEAN alloc_dst)
{
	USHORT i, nchars;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if (alloc_dst) {
		NTSTATUS st = nt_RtlDuplicateUnicodeString(1, src, dst);

		if (!NT_SUCCESS(st))
			return st;
	} else {
		if (!dst->Buffer || dst->MaximumLength < src->Length)
			return STATUS_BUFFER_OVERFLOW;
		memcpy(dst->Buffer, src->Buffer, src->Length);
		dst->Length = src->Length;
	}
	nchars = dst->Length / sizeof(WCHAR);
	for (i = 0; i < nchars; i++)
		dst->Buffer[i] = gb_upcase_wchar(dst->Buffer[i]);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUpcaseUnicodeStringToOemString(PANSI_STRING dst,
							   PCUNICODE_STRING src,
							   BOOLEAN alloc_dst)
{
	USHORT chars, i;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	chars = (USHORT)(src->Length / sizeof(WCHAR));
	if (alloc_dst) {
		dst->Buffer = gb_pool_alloc_common((size_t)chars + 1, 0x6D654F52U, true);
		if (!dst->Buffer)
			return STATUS_INSUFFICIENT_RESOURCES;
		dst->MaximumLength = (USHORT)(chars + 1);
	} else {
		if (!dst->Buffer || dst->MaximumLength < chars)
			return STATUS_BUFFER_OVERFLOW;
	}
	for (i = 0; i < chars; i++) {
		WCHAR ch = gb_upcase_wchar(src->Buffer[i]);

		dst->Buffer[i] = (ch < 0x100) ? (CHAR)ch : '?';
	}
	if ((size_t)chars + 1 <= dst->MaximumLength)
		dst->Buffer[chars] = '\0';
	dst->Length = chars;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlDowncaseUnicodeString(PUNICODE_STRING dst, PCUNICODE_STRING src,
						  BOOLEAN alloc_dst)
{
	USHORT i, nchars;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if (alloc_dst) {
		NTSTATUS st = nt_RtlDuplicateUnicodeString(1, src, dst);

		if (!NT_SUCCESS(st))
			return st;
	} else {
		if (!dst->Buffer || dst->MaximumLength < src->Length)
			return STATUS_BUFFER_OVERFLOW;
		memcpy(dst->Buffer, src->Buffer, src->Length);
		dst->Length = src->Length;
	}
	nchars = dst->Length / sizeof(WCHAR);
	for (i = 0; i < nchars; i++)
		dst->Buffer[i] = nt_towlower(dst->Buffer[i]);
	return STATUS_SUCCESS;
}

static LONG NTAPI nt_RtlCompareString(const ANSI_STRING *s1, const ANSI_STRING *s2,
				      BOOLEAN case_insensitive)
{
	USHORT i, n;

	if (!s1 || !s2)
		return (s1 == s2) ? 0 : (s1 ? 1 : -1);
	n = min_t(USHORT, s1->Length, s2->Length);
	for (i = 0; i < n; i++) {
		unsigned char c1 = (unsigned char)s1->Buffer[i];
		unsigned char c2 = (unsigned char)s2->Buffer[i];

		if (case_insensitive) {
			c1 = (unsigned char)nt_toupper(c1);
			c2 = (unsigned char)nt_toupper(c2);
		}
		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	return (LONG)s1->Length - (LONG)s2->Length;
}

static ULONG NTAPI nt_RtlEqualString(const ANSI_STRING *s1, const ANSI_STRING *s2,
				       BOOLEAN case_insensitive)
{
	return nt_RtlCompareString(s1, s2, case_insensitive) == 0 ? 1 : 0;
}

static void NTAPI nt_RtlCopyString(ANSI_STRING *dst, const ANSI_STRING *src)
{
	USHORT n;

	if (!dst)
		return;
	if (!src || !src->Buffer || src->Length == 0) {
		dst->Length = 0;
		return;
	}
	n = min_t(USHORT, dst->MaximumLength, src->Length);
	memcpy(dst->Buffer, src->Buffer, n);
	dst->Length = n;
}

typedef struct _TIME_FIELDS {
	int16_t Year;
	int16_t Month;
	int16_t Day;
	int16_t Hour;
	int16_t Minute;
	int16_t Second;
	int16_t Milliseconds;
	int16_t Weekday;
} TIME_FIELDS, *PTIME_FIELDS;

static void NTAPI nt_RtlTimeToTimeFields(PLARGE_INTEGER time_val, PTIME_FIELDS tf)
{
	struct tm tm_val;
	s64 ticks;
	time64_t secs;

	if (!time_val || !tf)
		return;
	ticks = time_val->QuadPart;
	secs = div_s64(ticks - 116444736000000000LL, 10000000LL);
	time64_to_tm(secs, 0, &tm_val);
	tf->Year = (int16_t)(tm_val.tm_year + 1900);
	tf->Month = (int16_t)(tm_val.tm_mon + 1);
	tf->Day = (int16_t)tm_val.tm_mday;
	tf->Hour = (int16_t)tm_val.tm_hour;
	tf->Minute = (int16_t)tm_val.tm_min;
	tf->Second = (int16_t)tm_val.tm_sec;
	tf->Milliseconds = (int16_t)((ticks / 10000LL) % 1000LL);
	tf->Weekday = (int16_t)tm_val.tm_wday;
}

static ULONG NTAPI nt_RtlTimeFieldsToTime(PTIME_FIELDS tf, PLARGE_INTEGER time_val)
{
	time64_t secs;

	if (!tf || !time_val)
		return 0;
	secs = mktime64(tf->Year, tf->Month, tf->Day, tf->Hour, tf->Minute, tf->Second);
	time_val->QuadPart = (LONGLONG)secs * 10000000LL + 116444736000000000LL +
			     (LONGLONG)tf->Milliseconds * 10000LL;
	return 1;
}

static void NTAPI nt_RtlSecondsSince1970ToTime(ULONG elapsed_secs, PLARGE_INTEGER time_val)
{
	if (time_val)
		time_val->QuadPart = (LONGLONG)elapsed_secs * 10000000LL + 116444736000000000LL;
}

static ULONG NTAPI nt_RtlTimeToSecondsSince1970(PLARGE_INTEGER time_val, PULONG elapsed_secs)
{
	s64 secs;

	if (!time_val || !elapsed_secs)
		return 0;
	secs = div_s64(time_val->QuadPart - 116444736000000000LL, 10000000LL);
	if (secs < 0 || secs > 0xFFFFFFFFLL)
		return 0;
	*elapsed_secs = (ULONG)secs;
	return 1;
}

static NTSTATUS NTAPI nt_RtlHashUnicodeString(PCUNICODE_STRING str, BOOLEAN case_insensitive,
					      ULONG hash_alg, PULONG hash_val)
{
	u32 h = 0;
	USHORT i, n;

	(void)hash_alg;
	if (!str || !hash_val)
		return STATUS_INVALID_PARAMETER;
	n = str->Length / sizeof(WCHAR);
	for (i = 0; i < n; i++) {
		WCHAR c = str->Buffer[i];

		if (case_insensitive)
			c = gb_upcase_wchar(c);
		h = h * 65599U + (u32)c;
	}
	*hash_val = h;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlComputeCrc32(ULONG partial_crc, const void *buf, SIZE_T len)
{
	const u8 *p = (const u8 *)buf;
	u32 crc = ~partial_crc;
	SIZE_T i;

	if (!p)
		return partial_crc;
	for (i = 0; i < len; i++) {
		int b;

		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (0xEDB88320U & (u32)(-(s32)(crc & 1)));
	}
	return ~crc;
}

static ULONG_PTR NTAPI nt_RtlGetSystemGlobalData(ULONG id, PVOID buf, ULONG size)
{
	(void)id;
	if (buf && size > 0)
		memset(buf, 0, size);
	return 0;
}

static ULONGLONG NTAPI nt_VerSetConditionMask(ULONGLONG mask, ULONG type_mask, UCHAR cond)
{
	ULONG bit;
	ULONGLONG mul = 1ULL;

	for (bit = 0; bit < 8; bit++) {
		if (type_mask & BIT(bit))
			mask = (mask & ~(7ULL * mul)) | ((ULONGLONG)(cond & 7) * mul);
		mul *= 8ULL;
	}
	return mask;
}

static NTSTATUS NTAPI nt_RtlVerifyVersionInfo(PRTL_OSVERSIONINFOEXW ver,
					      ULONG type_mask,
					      ULONGLONG cond_mask)
{
	(void)ver;
	(void)type_mask;
	(void)cond_mask;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlQueryModuleInformation(PULONG info_len, ULONG sz_per_mod, PVOID buf)
{
	(void)sz_per_mod;
	(void)buf;
	if (info_len)
		*info_len = 0;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_vDbgPrintEx(ULONG comp_id, ULONG level, const char *fmt,
				  __builtin_ms_va_list ap)
{
	char buf[256];

	(void)comp_id;
	(void)level;
	if (!fmt)
		return STATUS_SUCCESS;
	gb_format_ms_va(buf, sizeof(buf), fmt, ap, true);
	pr_info("glassbone[nt]: %s\n", buf);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_vDbgPrintExWithPrefix(const char *prefix, ULONG comp_id, ULONG level,
					    const char *fmt, __builtin_ms_va_list ap)
{
	char buf[256];

	(void)comp_id;
	(void)level;
	if (!fmt)
		return STATUS_SUCCESS;
	gb_format_ms_va(buf, sizeof(buf), fmt, ap, true);
	pr_info("glassbone[nt]: %s%s\n", prefix ? prefix : "", buf);
	return STATUS_SUCCESS;
}

/* Extended Minifilter (fltmgr.sys) APIs */
static NTSTATUS NTAPI flt_FltGetVolumeFromInstance(PVOID inst, PVOID *ret_vol)
{
	if (!ret_vol)
		return STATUS_INVALID_PARAMETER;
	*ret_vol = inst ? inst : (PVOID)(uintptr_t)1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetVolumeName(PVOID vol, PUNICODE_STRING name, PULONG needed)
{
	static const char vname[] = "\\Device\\HarddiskVolume1";
	size_t n = sizeof(vname) - 1;
	ULONG bytes = (ULONG)(n * sizeof(WCHAR));

	(void)vol;
	if (needed)
		*needed = bytes;
	if (!name || !name->Buffer || name->MaximumLength < bytes)
		return STATUS_BUFFER_TOO_SMALL;
	gb_ascii_to_utf16(vname, name->Buffer, name->MaximumLength / sizeof(WCHAR));
	name->Length = (USHORT)bytes;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetDiskDeviceObject(PVOID vol, PDEVICE_OBJECT *dev_obj)
{
	(void)vol;
	if (!dev_obj)
		return STATUS_INVALID_PARAMETER;
	*dev_obj = NULL;
	return STATUS_FLT_NO_DEVICE_OBJECT;
}

static PEPROCESS NTAPI flt_FltGetRequestorProcess(PVOID cb_data)
{
	(void)cb_data;
	return nt_PsGetCurrentProcess();
}

static ULONG NTAPI flt_FltGetRequestorProcessId(PVOID cb_data)
{
	(void)cb_data;
	return (ULONG)(uintptr_t)nt_PsGetCurrentProcessId();
}

static HANDLE NTAPI flt_FltGetRequestorProcessIdEx(PVOID cb_data)
{
	(void)cb_data;
	return nt_PsGetCurrentProcessId();
}

static ULONG NTAPI flt_FltIs32bitProcess(PVOID cb_data)
{
	return nt_PsGetProcessWow64Process(flt_FltGetRequestorProcess(cb_data)) != NULL;
}

static NTSTATUS NTAPI flt_FltCreateFile(PVOID filter, PVOID inst, PHANDLE file_h,
					ACCESS_MASK access, POBJECT_ATTRIBUTES obj_attr,
					PIO_STATUS_BLOCK iosb, PLARGE_INTEGER alloc_sz,
					ULONG attrs, ULONG share, ULONG disp, ULONG opts,
					PVOID ea, ULONG ea_len, ULONG flags)
{
	(void)filter;
	(void)inst;
	(void)flags;
	return nt_ZwCreateFile(file_h, access, obj_attr, iosb, alloc_sz, attrs,
			       share, disp, opts, ea, ea_len);
}

static NTSTATUS NTAPI flt_FltCreateFileEx(PVOID filter, PVOID inst, PHANDLE file_h,
					  PVOID *file_obj, ACCESS_MASK access,
					  POBJECT_ATTRIBUTES obj_attr, PIO_STATUS_BLOCK iosb,
					  PLARGE_INTEGER alloc_sz, ULONG attrs, ULONG share,
					  ULONG disp, ULONG opts, PVOID ea, ULONG ea_len,
					  ULONG flags)
{
	NTSTATUS st = flt_FltCreateFile(filter, inst, file_h, access, obj_attr, iosb,
					alloc_sz, attrs, share, disp, opts, ea, ea_len, flags);
	if (NT_SUCCESS(st) && file_obj)
		*file_obj = file_h ? *file_h : NULL;
	return st;
}

static NTSTATUS NTAPI flt_FltCreateFileEx2(PVOID filter, PVOID inst, PHANDLE file_h,
					   PVOID *file_obj, ACCESS_MASK access,
					   POBJECT_ATTRIBUTES obj_attr, PIO_STATUS_BLOCK iosb,
					   PLARGE_INTEGER alloc_sz, ULONG attrs, ULONG share,
					   ULONG disp, ULONG opts, PVOID ea, ULONG ea_len,
					   ULONG flags, PVOID drv_ctx)
{
	(void)drv_ctx;
	return flt_FltCreateFileEx(filter, inst, file_h, file_obj, access, obj_attr, iosb,
				   alloc_sz, attrs, share, disp, opts, ea, ea_len, flags);
}

static NTSTATUS NTAPI flt_FltReadFile(PVOID inst, PVOID file_obj, PLARGE_INTEGER byte_off,
				      ULONG len, PVOID buf, ULONG flags, PULONG bytes_read,
				      PVOID cb_fn, PVOID cb_ctx)
{
	IO_STATUS_BLOCK iosb = { 0 };
	NTSTATUS st;

	(void)inst;
	(void)flags;
	(void)cb_fn;
	(void)cb_ctx;
	st = nt_ZwReadFile((HANDLE)file_obj, NULL, NULL, NULL, &iosb, buf, len, byte_off, NULL);
	if (bytes_read)
		*bytes_read = (ULONG)iosb.Information;
	return st;
}

static NTSTATUS NTAPI flt_FltWriteFile(PVOID inst, PVOID file_obj, PLARGE_INTEGER byte_off,
				       ULONG len, PVOID buf, ULONG flags, PULONG bytes_written,
				       PVOID cb_fn, PVOID cb_ctx)
{
	IO_STATUS_BLOCK iosb = { 0 };
	NTSTATUS st;

	(void)inst;
	(void)flags;
	(void)cb_fn;
	(void)cb_ctx;
	st = nt_ZwWriteFile((HANDLE)file_obj, NULL, NULL, NULL, &iosb, buf, len, byte_off, NULL);
	if (bytes_written)
		*bytes_written = (ULONG)iosb.Information;
	return st;
}

static NTSTATUS NTAPI flt_FltSetInformationFile(PVOID inst, PVOID file_obj, PVOID info,
						ULONG len, ULONG info_class)
{
	IO_STATUS_BLOCK iosb = { 0 };

	(void)inst;
	return nt_ZwSetInformationFile((HANDLE)file_obj, &iosb, info, len, info_class);
}

static NTSTATUS NTAPI flt_FltQuerySecurityObject(PVOID inst, PVOID file_obj, ULONG sec_info,
						 PVOID sd, ULONG len, PULONG needed)
{
	(void)inst;
	return nt_ZwQuerySecurityObject((HANDLE)file_obj, sec_info, sd, len, needed);
}

static PVOID NTAPI flt_FltAllocatePoolAlignedWithTag(PVOID inst, ULONG pool_type,
						     SIZE_T num_bytes, ULONG tag)
{
	(void)inst;
	(void)pool_type;
	return gb_pool_alloc_common(num_bytes, tag, true);
}

static void NTAPI flt_FltFreePoolAlignedWithTag(PVOID inst, PVOID buf, ULONG tag)
{
	(void)inst;
	(void)tag;
	nt_ExFreePool(buf);
}

static NTSTATUS NTAPI flt_FltGetContextStub(PVOID inst, PVOID obj, PVOID *ctx)
{
	(void)inst;
	(void)obj;
	if (ctx)
		*ctx = NULL;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltSetContextStub(PVOID inst, PVOID obj, ULONG op, PVOID new_ctx,
					    PVOID *old_ctx)
{
	(void)inst;
	(void)obj;
	(void)op;
	(void)new_ctx;
	if (old_ctx)
		*old_ctx = NULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetVolContextStub(PVOID filter, PVOID vol, PVOID *ctx)
{
	(void)filter;
	(void)vol;
	if (ctx)
		*ctx = NULL;
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltSetVolContextStub(PVOID vol, ULONG op, PVOID new_ctx, PVOID *old_ctx)
{
	(void)vol;
	(void)op;
	(void)new_ctx;
	if (old_ctx)
		*old_ctx = NULL;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltDeleteContext(PVOID ctx)
{
	(void)ctx;
}

static NTSTATUS NTAPI flt_FltGetVolumeProperties(PVOID vol, PVOID props, ULONG len, PULONG ret_len)
{
	(void)vol;
	if (ret_len)
		*ret_len = len;
	if (props && len > 0)
		memset(props, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltQueryVolumeInformation(PVOID inst, PIO_STATUS_BLOCK iosb,
						    PVOID info, ULONG len, ULONG info_class)
{
	(void)inst;
	(void)info_class;
	if (info && len > 0)
		memset(info, 0, len);
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = len;
	}
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltCancelFileOpen(PVOID inst, PVOID file_obj)
{
	(void)inst;
	(void)file_obj;
}

static void NTAPI flt_FltSetCallbackDataDirty(PVOID data)
{
	(void)data;
}

static ULONG NTAPI flt_FltIsCallbackDataDirty(PVOID data)
{
	(void)data;
	return 0;
}

static NTSTATUS NTAPI flt_FltAllocateCallbackData(PVOID inst, PVOID file_obj, PVOID *ret_data)
{
	(void)inst;
	(void)file_obj;
	if (!ret_data)
		return STATUS_INVALID_PARAMETER;
	*ret_data = gb_pool_alloc_common(128, 0x64436C46U, true);
	return *ret_data ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static void NTAPI flt_FltFreeCallbackData(PVOID data)
{
	nt_ExFreePool(data);
}

static NTSTATUS NTAPI flt_FltPerformSynchronousIo(PVOID data)
{
	(void)data;
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI flt_FltReissueSynchronousIo(PVOID inst, PVOID data)
{
	(void)inst;
	(void)data;
}

static PVOID NTAPI flt_FltAllocateDeferredIoWorkItem(void)
{
	return gb_pool_alloc_common(64, 0x69576C46U, true);
}

static void NTAPI flt_FltFreeDeferredIoWorkItem(PVOID wi)
{
	nt_ExFreePool(wi);
}

static NTSTATUS NTAPI flt_FltQueueDeferredIoWorkItem(PVOID wi, PVOID data, PVOID fn,
						     ULONG qtype, PVOID ctx)
{
	(void)wi;
	(void)data;
	(void)fn;
	(void)qtype;
	(void)ctx;
	return STATUS_SUCCESS;
}

/* ---------------- Exf* PushLock/Rundown, Extended WDM & Nt* Executive APIs ---------------- */

static void NTAPI nt_ExfUnblockPushLock(PULONG_PTR push_lock, PVOID wait_block)
{
	(void)push_lock;
	(void)wait_block;
}

static void NTAPI nt_ExfTryToWakePushLock(PULONG_PTR push_lock)
{
	(void)push_lock;
}

static ULONG NTAPI nt_ExAcquireRundownProtectionEx(PVOID run_ref, ULONG count)
{
	(void)count;
	return nt_ExAcquireRundownProtection(run_ref);
}

static void NTAPI nt_ExReleaseRundownProtectionEx(PVOID run_ref, ULONG count)
{
	(void)count;
	nt_ExReleaseRundownProtection(run_ref);
}

static void NTAPI nt_ExInitializeRundownProtectionCacheAware(PVOID run_ref, SIZE_T size)
{
	if (run_ref && size > 0)
		memset(run_ref, 0, size);
}

static void NTAPI nt_ExConvertExclusiveToSharedLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	u64 me;
	bool wake = false;

	if (!res)
		return;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		u32 depth = ent->excl_depth;

		/* Conversion from exclusive always has the inline slot available. */
		if (WARN_ON_ONCE(!gb_eres_add_shared_locked(ent, me, depth))) {
			spin_unlock_irqrestore(&ent->lock, flags);
			return;
		}
		ent->excl_depth = 0;
		ent->excl_owner = 0;
		ent->excl_task = NULL;
		((PERESOURCE)res)->ActiveCount = (SHORT)ent->total_shared;
		wake = true;
	}
	spin_unlock_irqrestore(&ent->lock, flags);
	if (wake)
		wake_up_all(&ent->wq);
}

static ULONG NTAPI nt_ExIsResourceAcquiredExclusiveLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	unsigned long flags;
	BOOLEAN held = 0;
	u64 me;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return 0;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	held = (ent->excl_depth > 0 && ent->excl_owner == me) ? 1 : 0;
	spin_unlock_irqrestore(&ent->lock, flags);
	return held;
}

static ULONG NTAPI nt_ExIsResourceAcquiredSharedLite(PVOID res)
{
	struct gb_eresource_entry *ent;
	struct gb_eres_shared_slot *slot;
	unsigned long flags;
	ULONG cnt = 0;
	u64 me;

	if (!res)
		return 0;
	spin_lock_irqsave(&gb_eres_lock, flags);
	ent = gb_eres_find_locked((PERESOURCE)res);
	spin_unlock_irqrestore(&gb_eres_lock, flags);
	if (!ent)
		return 0;

	me = gb_eres_current_owner();
	spin_lock_irqsave(&ent->lock, flags);
	if (ent->excl_depth > 0 && ent->excl_owner == me) {
		cnt = ent->excl_depth;
	} else {
		slot = gb_eres_find_shared_locked(ent, me);
		cnt = slot ? slot->count : 0;
	}
	spin_unlock_irqrestore(&ent->lock, flags);
	return cnt;
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceExclusive(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceExclusiveLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static PVOID NTAPI nt_ExEnterCriticalRegionAndAcquireResourceShared(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceSharedLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static PVOID NTAPI nt_ExEnterPriorityRegionAndAcquireResourceShared(PVOID res)
{
	nt_KeEnterCriticalRegion();
	nt_ExAcquireResourceSharedLite(res, 1);
	return (PVOID)(uintptr_t)gb_eres_current_owner();
}

static void NTAPI nt_ExReleaseResourceAndLeaveCriticalRegion(PVOID res)
{
	nt_ExReleaseResourceLite(res);
	nt_KeLeaveCriticalRegion();
}

static ULONG NTAPI nt_KeTryToAcquireSpinLockAtDpcLevel(PVOID lock)
{
	if (!lock)
		return 0;
	if (!__sync_bool_compare_and_swap((volatile ULONG_PTR *)lock, 0, 1))
		return 0;
	gb_held_lock_record(lock, GB_HLOCK_KSPIN);
	return 1;
}

static NTSTATUS NTAPI nt_ObGetObjectSecurity(PVOID obj, PVOID *sd, PBOOLEAN mem_alloc)
{
	(void)obj;
	if (sd)
		*sd = NULL;
	if (mem_alloc)
		*mem_alloc = 0;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObReleaseObjectSecurity(PVOID sd, BOOLEAN mem_alloc)
{
	if (mem_alloc && sd)
		nt_ExFreePool(sd);
}

static ULONG NTAPI nt_ObReferenceObjectSafe(PVOID obj)
{
	if (!obj)
		return 0;
	nt_ObfReferenceObject(obj);
	return 1;
}

static PVOID NTAPI nt_PsGetCurrentThreadStackLimit(void)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return (PVOID)low;
}

static PVOID NTAPI nt_PsGetCurrentThreadStackBase(void)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return (PVOID)high;
}

static NTSTATUS NTAPI nt_PsGetThreadExitStatus(PETHREAD thread)
{
	if (!thread)
		return STATUS_INVALID_PARAMETER;
	gb_ps_signaled(thread);
	return *(NTSTATUS *)gb_ps_field(thread, gb_ps_layout.ethread_exit_status);
}

static LONGLONG NTAPI nt_PsGetThreadCreateTime(PETHREAD thread)
{
	if (!thread)
		return 0;
	return *(LONGLONG *)gb_ps_field(thread, gb_ps_layout.ethread_create_time);
}

static PVOID NTAPI nt_PsGetThreadWin32Thread(PETHREAD thread)
{
	if (!thread)
		return NULL;
	return *(PVOID *)gb_ps_field(thread, gb_ps_layout.kthread_win32_thread);
}

static NTSTATUS NTAPI nt_PsLookupProcessThreadByCid(PCLIENT_ID cid, PEPROCESS *proc, PETHREAD *th)
{
	NTSTATUS st;

	if (!cid)
		return STATUS_INVALID_PARAMETER;
	if (proc) {
		st = nt_PsLookupProcessByProcessId(cid->UniqueProcess, proc);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (th) {
		st = nt_PsLookupThreadByThreadId(cid->UniqueThread, th);
		if (!NT_SUCCESS(st)) {
			if (proc && *proc) {
				nt_ObfDereferenceObject(*proc);
				*proc = NULL;
			}
			return st;
		}
	}
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_PsReferenceImpersonationToken(PETHREAD thread, PBOOLEAN copy_on_open,
						    PBOOLEAN effective_only, PULONG level)
{
	u32 imp_level = 0;
	PVOID tok = gb_se_reference_impersonation_token(thread, copy_on_open, effective_only,
							&imp_level);

	if (level)
		*level = tok ? imp_level : 0;
	return tok;
}

static void NTAPI nt_PsRevertToSelf(void)
{
	gb_se_revert_to_self(NULL);
}

static void NTAPI nt_PsRevertThreadToSelf(PETHREAD thread)
{
	gb_se_revert_to_self(thread);
}

static void NTAPI nt_IoGetStackLimits(PULONG_PTR low, PULONG_PTR high)
{
	uintptr_t stack_low, stack_high;

	gb_driver_stack_limits((uintptr_t)&stack_low, &stack_low, &stack_high);
	if (low)
		*low = stack_low;
	if (high)
		*high = stack_high;
}

static PVOID NTAPI nt_IoGetInitialStack(void)
{
	ULONG_PTR low = 0, high = 0;

	nt_IoGetStackLimits(&low, &high);
	return (PVOID)high;
}

static NTSTATUS NTAPI nt_IoGetDeviceInterfaces(PVOID iface_guid, PDEVICE_OBJECT pdo,
					       ULONG flags_in, WCHAR **sym_list)
{
	struct gb_dev_iface_entry *ent;
	unsigned long flags;
	size_t total_chars = 1; /* trailing double-NUL */
	WCHAR *buf, *dst;
	u32 matched = 0;

	if (!iface_guid || !sym_list)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (pdo && ent->pdo != pdo)
			continue;
		if (!(flags_in & 1U) && !ent->enabled)
			continue;
		total_chars += strlen(ent->link) + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	buf = gb_pool_alloc_common((total_chars + 1) * sizeof(WCHAR), 0x66496F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		size_t n;

		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (pdo && ent->pdo != pdo)
			continue;
		if (!(flags_in & 1U) && !ent->enabled)
			continue;
		n = strlen(ent->link);
		if ((size_t)(dst - buf) + n + 2 > total_chars + 1)
			break;
		gb_ascii_to_utf16(ent->link, dst, n + 1);
		dst += n + 1;
		matched++;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	*dst = 0;

	if (unlikely(gb_trace_nt)) {
		const GUID *g = (const GUID *)iface_guid;

		pr_info("glassbone[trace]: IoGetDeviceInterfaces({%08x-%04x-%04x-...}, pdo=%px, flags=%u) -> %u match(es)\n",
			g->Data1, g->Data2, g->Data3, pdo, flags_in, matched);
	}
	*sym_list = buf;
	return STATUS_SUCCESS;
}

static PDEVICE_OBJECT gb_pnp_find_pdo_by_instance_id(const char *instance_id);

/*
 * Query registered Ring-0 PnP device interfaces matching `iface_guid` (and
 * optionally filtered to `dev_inst_id`) as a kmalloc-allocated UTF-16LE
 * MULTI_SZ buffer (at least 2 bytes for an empty double-NUL list) for Ring-0
 * \Device\DeviceApi\CMApi (IOCTL 0x00470807).
 */
NTSTATUS gb_pnp_query_device_interfaces_utf16_filtered(const GUID *iface_guid,
						       const char *dev_inst_id,
						       bool present_only,
						       WCHAR **out_buf, size_t *out_bytes)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT filter_pdo = NULL;
	unsigned long flags;
	size_t total_chars = 1; /* trailing NUL */
	WCHAR *buf, *dst;

	if (!iface_guid || !out_buf || !out_bytes)
		return STATUS_INVALID_PARAMETER;

	if (dev_inst_id && dev_inst_id[0]) {
		filter_pdo = gb_pnp_find_pdo_by_instance_id(dev_inst_id);
		if (!filter_pdo) {
			buf = kcalloc(2, sizeof(WCHAR), GFP_KERNEL);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			*out_buf = buf;
			*out_bytes = sizeof(WCHAR);
			return STATUS_SUCCESS;
		}
	}

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (present_only && !ent->enabled)
			continue;
		if (filter_pdo && ent->pdo != filter_pdo)
			continue;
		total_chars += strlen(ent->link) + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	buf = kcalloc(total_chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		size_t n;

		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (present_only && !ent->enabled)
			continue;
		if (filter_pdo && ent->pdo != filter_pdo)
			continue;
		n = strlen(ent->link);
		if ((size_t)(dst - buf) + n + 2 > total_chars + 1)
			break;
		gb_ascii_to_utf16(ent->link, dst, n + 1);
		/* Present Win32 \\?\ device-namespace prefix to user-mode CMApi callers. */
		if (n >= 4 && dst[0] == '\\' && dst[1] == '?' &&
		    dst[2] == '?' && dst[3] == '\\')
			dst[1] = '\\';
		dst += n + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	*dst = 0;

	*out_buf = buf;
	*out_bytes = ((size_t)(dst - buf) + 1) * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_query_device_interfaces_utf16(const GUID *iface_guid, bool present_only,
					      WCHAR **out_buf, size_t *out_bytes)
{
	return gb_pnp_query_device_interfaces_utf16_filtered(iface_guid, NULL, present_only,
							     out_buf, out_bytes);
}

static DEFINE_SPINLOCK(gb_display_pdo_lock);
static PDEVICE_OBJECT gb_display_pdos[16];
static u32 gb_display_pdo_count;

static bool gb_pnp_is_service_pdo(PDEVICE_OBJECT dev, const char *want)
{
	char svc[64];

	return dev && gb_host_pdo_service_name(dev, svc, sizeof(svc)) &&
	       strcasecmp(svc, want) == 0;
}

static void gb_pnp_resolve_service_driver_key(const char *enum_rel, const char *fallback,
					      char *out, size_t cap)
{
	static const WCHAR val_driver[] = u"Driver";
	char full_a[256];
	WCHAR *full_w;
	u8 *vbuf;
	HANDLE kh = NULL;
	u32 needed = 0;
	int n;

	strscpy(out, fallback, cap);
	full_w = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);
	vbuf = kmalloc(512, GFP_KERNEL);
	if (!full_w || !vbuf) {
		kfree(full_w);
		kfree(vbuf);
		return;
	}
	snprintf(full_a, sizeof(full_a),
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s", enum_rel);
	n = gb_ascii_to_utf16(full_a, full_w, 255);
	if (n > 0 && NT_SUCCESS(gb_cm_open_key(NULL, full_w, (size_t)n, 0x00000240U, &kh))) {
		if (NT_SUCCESS(gb_cm_query_value(kh, val_driver, ARRAY_SIZE(val_driver) - 1,
						 2 /* KeyValuePartialInformation */,
						 vbuf, 512, &needed)) &&
		    needed >= 12) {
			u32 vtype = *(const u32 *)(vbuf + 4);
			u32 vlen = *(const u32 *)(vbuf + 8);

			if ((vtype == 1U || vtype == 2U) && vlen >= sizeof(WCHAR) &&
			    12U + vlen <= 512U) {
				const WCHAR *wsrc = (const WCHAR *)(vbuf + 12);
				size_t wchars = vlen / sizeof(WCHAR);

				while (wchars > 0 && wsrc[wchars - 1] == 0)
					wchars--;
				if (wchars > 0) {
					UNICODE_STRING us = {
						.Length = (USHORT)(wchars * sizeof(WCHAR)),
						.MaximumLength = (USHORT)vlen,
						.Buffer = (WCHAR *)wsrc,
					};
					char drv_a[128];

					gb_utf16_to_ascii(&us, drv_a, sizeof(drv_a));
					if (drv_a[0])
						strscpy(out, drv_a, cap);
				}
			}
		}
		gb_ob_close_handle(kh);
	}
	kfree(full_w);
	kfree(vbuf);
}

static u32 gb_display_pdo_index(PDEVICE_OBJECT dev)
{
	unsigned long flags;
	u32 i;

	if (!dev)
		return 0;
	/* Dedicated non-colliding display class index for \Driver\gbwddm so it
	 * never inherits stale 0000/0001 GPU values from a specialized Win11 hive. */
	if (gb_wddm_is_gpu_pdo(dev))
		return 99U;
	spin_lock_irqsave(&gb_display_pdo_lock, flags);
	for (i = 0; i < gb_display_pdo_count; i++) {
		if (gb_display_pdos[i] == dev) {
			spin_unlock_irqrestore(&gb_display_pdo_lock, flags);
			return i;
		}
	}
	if (gb_display_pdo_count < ARRAY_SIZE(gb_display_pdos)) {
		i = gb_display_pdo_count++;
		gb_display_pdos[i] = dev;
	} else {
		i = 0;
	}
	spin_unlock_irqrestore(&gb_display_pdo_lock, flags);
	return i;
}

static NTSTATUS NTAPI nt_IoGetDeviceProperty(PDEVICE_OBJECT dev, ULONG prop, ULONG buf_len,
					     PVOID buf, PULONG res_len)
{
	char ascii[128];
	WCHAR wide[128];
	const char *str = NULL;
	bool multi_sz = false;
	ULONG need = 0;

	if (!dev || !res_len)
		return STATUS_INVALID_PARAMETER;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoGetDeviceProperty(dev=%px prop=%u len=%u)\n",
			dev, prop, buf_len);

	switch (prop) {
	case 0: /* DevicePropertyDeviceDescription */
		if (gb_wddm_is_gpu_pdo(dev))
			str = "Glassbone VirtIO-GPU";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay"))
			str = "Microsoft Basic Display Driver";
		else if (gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "Microsoft Basic Render Driver";
		else if (gb_audio_is_device(dev))
			str = "Glassbone Audio Speakers";
		else if (gb_input_device_kind(dev) == 1)
			str = "HID-compliant mouse";
		else if (gb_input_device_kind(dev) == 2)
			str = "Standard PS/2 Keyboard";
		else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii)))
			str = "Generic PnP Monitor";
		else
			str = "Glassbone Root Device";
		break;
	case 1: /* DevicePropertyHardwareID */
	case 2: /* DevicePropertyCompatibleIDs */
	{
		char svc[64];

		if (gb_wddm_is_gpu_pdo(dev)) {
			strscpy(ascii, "PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01",
				sizeof(ascii));
		} else if (gb_audio_is_device(dev)) {
			strscpy(ascii, "ROOT\\GBAUDIO", sizeof(ascii));
		} else if (gb_input_device_kind(dev) == 1) {
			strscpy(ascii, "ROOT\\GLASSBONE_MOU", sizeof(ascii));
		} else if (gb_input_device_kind(dev) == 2) {
			strscpy(ascii, "ROOT\\GLASSBONE_KBD", sizeof(ascii));
		} else if (gb_host_pdo_service_name(dev, svc, sizeof(svc))) {
			snprintf(ascii, sizeof(ascii), "ROOT\\%s", svc);
		} else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))) {
			/* The device id, then the hardware ids: "DISPLAY\\X MONITOR\\X" */
			char *words = ascii;
			const char *id = strsep(&words, " ");

			if (words && words[0])
				id = strsep(&words, " ");
			memmove(ascii, id, strlen(id) + 1);
		} else {
			strscpy(ascii, "ROOT\\UNKNOWN", sizeof(ascii));
		}
		str = ascii;
		multi_sz = true;
		break;
	}
	case 5: /* DevicePropertyClassName */
		if (gb_audio_is_device(dev))
			str = "MEDIA";
		else if (gb_input_device_kind(dev) == 1)
			str = "Mouse";
		else if (gb_input_device_kind(dev) == 2)
			str = "Keyboard";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
			 gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "System";
		else
			str = gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii)) ? "Monitor" : "Display";
		break;
	case 6: /* DevicePropertyClassGuid */
		if (gb_audio_is_device(dev))
			str = "{4d36e96c-e325-11ce-bfc1-08002be10318}";
		else if (gb_input_device_kind(dev) == 1)
			str = "{4d36e96f-e325-11ce-bfc1-08002be10318}";
		else if (gb_input_device_kind(dev) == 2)
			str = "{4d36e96b-e325-11ce-bfc1-08002be10318}";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
			 gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "{4d36e97d-e325-11ce-bfc1-08002be10318}";
		else
			str = gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))
				? "{4d36e96e-e325-11ce-bfc1-08002be10318}"
				: "{4d36e968-e325-11ce-bfc1-08002be10318}";
		break;
	case 7: /* DevicePropertyDriverKeyName */
		if (gb_audio_is_device(dev)) {
			str = "{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_input_device_kind(dev) == 1) {
			str = "{4d36e96f-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_input_device_kind(dev) == 2) {
			str = "{4d36e96b-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_pnp_is_service_pdo(dev, "BasicDisplay")) {
			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicDisplay\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9000",
				ascii, sizeof(ascii));
			str = ascii;
		} else if (gb_pnp_is_service_pdo(dev, "BasicRender")) {
			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicRender\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9001",
				ascii, sizeof(ascii));
			str = ascii;
		} else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))) {
			str = "{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000";
		} else {
			snprintf(ascii, sizeof(ascii),
				 "{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
				 gb_display_pdo_index(dev));
			str = ascii;
		}
		break;
	case 8: /* DevicePropertyManufacturer */
		str = (gb_wddm_is_gpu_pdo(dev) || gb_audio_is_device(dev)) ? "Glassbone" : "Microsoft";
		break;
	case 9: /* DevicePropertyFriendlyName */
		if (gb_audio_is_device(dev))
			str = "Glassbone Speakers";
		else if (gb_wddm_is_gpu_pdo(dev))
			str = "Glassbone VirtIO-GPU";
		else {
			*res_len = 0;
			return STATUS_OBJECT_NAME_NOT_FOUND;
		}
		break;
	case 10: /* DevicePropertyLocationInformation */
		if (gb_audio_is_device(dev))
			str = "Internal Audio Bus";
		else if (gb_wddm_is_gpu_pdo(dev))
			str = "PCI bus 0, device 1, function 0";
		else
			str = "Root";
		break;
	case 11: /* DevicePropertyPhysicalDeviceObjectName */
		if (gb_wddm_is_gpu_pdo(dev)) {
			str = "\\Device\\NTPNP_PCI0000";
		} else if (gb_audio_is_device(dev)) {
			str = "\\Device\\GbAudio";
		} else if (gb_input_device_kind(dev) == 1) {
			str = "\\Device\\PointerClass0";
		} else if (gb_input_device_kind(dev) == 2) {
			str = "\\Device\\KeyboardClass0";
		} else {
			snprintf(ascii, sizeof(ascii), "\\Device\\NTPNP_ROOT_%p", dev);
			str = ascii;
		}
		break;
	case 12: /* DevicePropertyBusTypeGuid */
	{
		static const u8 root_bus_guid[16] = {
			0xc8, 0xeb, 0xdf, 0xc8, 0x05, 0x62, 0xd0, 0x11,
			0x9b, 0x05, 0x00, 0xa0, 0xc9, 0x11, 0xe8, 0xc3
		};
		static const u8 pci_bus_guid[16] = {
			0xb0, 0xdf, 0xeb, 0xc8, 0x10, 0xb5, 0xd0, 0x11,
			0x80, 0xe5, 0x00, 0xa0, 0xc9, 0x25, 0x42, 0xe3
		};
		*res_len = 16;
		if (!buf || buf_len < 16)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, gb_wddm_is_gpu_pdo(dev) ? pci_bus_guid : root_bus_guid, 16);
		return STATUS_SUCCESS;
	}
	case 13: /* DevicePropertyLegacyBusType */
	case 14: /* DevicePropertyBusNumber */
	case 16: /* DevicePropertyAddress */
	case 17: /* DevicePropertyUINumber */
	{
		u32 val = (prop == 13 && gb_wddm_is_gpu_pdo(dev)) ? 5U /* PCIBus */ : 0U;
		*res_len = sizeof(u32);
		if (!buf || buf_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, &val, sizeof(u32));
		return STATUS_SUCCESS;
	}
	case 15: /* DevicePropertyEnumeratorName */
		str = gb_wddm_is_gpu_pdo(dev) ? "PCI" : "ROOT";
		break;
	case 18: /* DevicePropertyInstallState */
	{
		u32 inst = 0U; /* InstallStateInstalled */

		*res_len = sizeof(u32);
		if (!buf || buf_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, &inst, sizeof(u32));
		return STATUS_SUCCESS;
	}
	case 22: /* DevicePropertyContainerID */
		str = "{00000000-0000-0000-ffff-ffffffffffff}";
		break;
	default:
		*res_len = 0;
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	if (str) {
		int n = gb_ascii_to_utf16(str, wide, ARRAY_SIZE(wide) - 2);

		if (n < 0)
			n = 0;
		wide[n] = 0;
		if (multi_sz) {
			wide[n + 1] = 0;
			need = (ULONG)((n + 2) * sizeof(WCHAR));
		} else {
			need = (ULONG)((n + 1) * sizeof(WCHAR));
		}
		*res_len = need;
		if (!buf || buf_len < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, wide, need);
		return STATUS_SUCCESS;
	}

	*res_len = 0;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* Real PnP Device & Device-Interface Property Store (DEVPROPKEY = GUID + ULONG pid = 20B) */
struct gb_pnp_prop_entry {
	struct list_head list;
	bool             is_iface;
	PDEVICE_OBJECT   pdo;
	char             sym_link[GLASSBONE_MAX_NAME];
	u8               prop_key[20];
	ULONG            prop_type;
	ULONG            data_size;
	void            *data;
};
static DEFINE_SPINLOCK(gb_pnp_prop_lock);
static LIST_HEAD(gb_pnp_props);

static void gb_pnp_props_remove_pdo(PDEVICE_OBJECT pdo)
{
	struct gb_pnp_prop_entry *e, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	if (!pdo)
		return;
	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_pnp_props, list) {
		if (!e->is_iface && e->pdo == pdo)
			list_move_tail(&e->list, &dead);
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &dead, list) {
		list_del(&e->list);
		kfree(e->data);
		kfree(e);
	}
}

static NTSTATUS gb_pnp_prop_set_common(bool is_iface, PDEVICE_OBJECT pdo,
				       const char *sym_link, const void *prop_key,
				       ULONG prop_type, ULONG size, const void *data)
{
	struct gb_pnp_prop_entry *e, *tmp;
	void *copy = NULL;
	unsigned long flags;

	if (!prop_key || (is_iface && (!sym_link || !sym_link[0])) || (!is_iface && !pdo))
		return STATUS_INVALID_PARAMETER;
	if (size > (64U * 1024U))
		return STATUS_INVALID_PARAMETER;

	if (size > 0 && data) {
		copy = kmemdup(data, size, GFP_KERNEL);
		if (!copy)
			return STATUS_INSUFFICIENT_RESOURCES;
	}

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (memcmp(e->prop_key, prop_key, 20) == 0) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, sym_link) : (e->pdo == pdo));
		if (same) {
			if (size == 0 || !data) {
				list_del(&e->list);
				spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
				kfree(e->data);
				kfree(e);
				kfree(copy);
				return STATUS_SUCCESS;
			}
			kfree(e->data);
			e->data = copy;
			e->data_size = size;
			e->prop_type = prop_type;
			spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
			return STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);

	if (size == 0 || !data)
		return STATUS_SUCCESS;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		kfree(copy);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	e->is_iface = is_iface;
	e->pdo = pdo;
	if (is_iface)
		strscpy(e->sym_link, sym_link, sizeof(e->sym_link));
	memcpy(e->prop_key, prop_key, 20);
	e->prop_type = prop_type;
	e->data_size = size;
	e->data = copy;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_add_tail(&e->list, &gb_pnp_props);
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_pnp_prop_get_common(bool is_iface, PDEVICE_OBJECT pdo,
				       const char *sym_link, const void *prop_key,
				       ULONG size, PVOID data, PULONG req_sz, PULONG type)
{
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;

	if (req_sz)
		*req_sz = 0;
	if (type)
		*type = 0;
	if (!prop_key || (is_iface && (!sym_link || !sym_link[0])) || (!is_iface && !pdo))
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (memcmp(e->prop_key, prop_key, 20) == 0) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, sym_link) : (e->pdo == pdo));
		if (same) {
			if (req_sz)
				*req_sz = e->data_size;
			if (type)
				*type = e->prop_type;
			if (!data || size < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				if (e->data_size > 0 && e->data)
					memcpy(data, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return st;
}

NTSTATUS gb_pnp_set_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG type,
			     ULONG size, PVOID data)
{
	return gb_pnp_prop_set_common(false, pdo, NULL, prop_key, type, size, data);
}

NTSTATUS gb_pnp_get_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG size,
			     PVOID data, PULONG req_sz, PULONG type)
{
	return gb_pnp_prop_get_common(false, pdo, NULL, prop_key, size, data, req_sz, type);
}

NTSTATUS gb_pnp_set_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG type,
			       ULONG size, PVOID data)
{
	char link_a[GLASSBONE_MAX_NAME];
	NTSTATUS st;

	if (!sym_link || !sym_link->Buffer)
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(sym_link, link_a, sizeof(link_a));
	st = gb_pnp_prop_set_common(true, NULL, link_a, prop_key, type, size, data);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoSetDeviceInterfacePropertyData('%s', type=%u, sz=%u) -> 0x%08x\n",
			link_a, type, size, (u32)st);
	return st;
}

NTSTATUS gb_pnp_get_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG size,
			       PVOID data, PULONG req_sz, PULONG type)
{
	char link_a[GLASSBONE_MAX_NAME];

	if (!sym_link || !sym_link->Buffer)
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(sym_link, link_a, sizeof(link_a));
	return gb_pnp_prop_get_common(true, NULL, link_a, prop_key, size, data, req_sz, type);
}

static NTSTATUS NTAPI nt_IoGetDevicePropertyData(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG lcid,
						 ULONG flags, ULONG size, PVOID data,
						 PULONG req_sz, PULONG type)
{
	NTSTATUS st;

	(void)lcid;
	(void)flags;
	st = gb_pnp_get_dev_prop(pdo, prop_key, size, data, req_sz, type);
	if (unlikely(gb_trace_nt || (gb_trace_session && gb_wddm_is_gpu_pdo(pdo)))) {
		const u32 *pk = (const u32 *)prop_key;

		pr_info("glassbone[trace]: IoGetDevicePropertyData(pdo=%px key=%08x-%08x-%08x-%08x pid=%u) -> 0x%08x\n",
			pdo, pk ? pk[0] : 0, pk ? pk[1] : 0, pk ? pk[2] : 0, pk ? pk[3] : 0,
			pk ? pk[4] : 0, (u32)st);
	}
	return st;
}

static NTSTATUS gb_cm_open_or_create_path_ex(const char *path, ULONG handle_attrs,
					     bool create, PHANDLE reg_h)
{
	WCHAR *wide;
	char *prefix;
	const char *p;
	ULONG disp = 0;
	NTSTATUS st;
	int n;

	if (!path || !path[0] || !reg_h)
		return STATUS_INVALID_PARAMETER;
	*reg_h = NULL;

	wide = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	prefix = kmalloc(512, GFP_KERNEL);
	if (!wide || !prefix) {
		kfree(wide);
		kfree(prefix);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	if (n <= 0) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	st = gb_cm_open_key(NULL, wide, (size_t)n, handle_attrs, reg_h);
	if (NT_SUCCESS(st) || !create)
		goto out;

	/* Create missing intermediate components under \Registry\Machine\... */
	for (p = path + 1; *p; p++) {
		size_t plen;
		HANDLE tmp = NULL;

		if (*p != '\\')
			continue;
		plen = (size_t)(p - path);
		if (plen >= 512 || plen <= 17)
			continue;
		memcpy(prefix, path, plen);
		prefix[plen] = '\0';
		n = gb_ascii_to_utf16(prefix, wide, 511);
		if (n > 0 && NT_SUCCESS(gb_cm_create_key(NULL, wide, (size_t)n, 0x00000240U,
							 NULL, 0, 1, &tmp, &disp)))
			gb_ob_close_handle(tmp);
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	st = gb_cm_create_key(NULL, wide, (size_t)n, handle_attrs,
			      NULL, 0, 1 /* REG_OPTION_VOLATILE */, reg_h, &disp);
out:
	kfree(wide);
	kfree(prefix);
	return st;
}

static NTSTATUS gb_cm_open_or_create_path(const char *path, PHANDLE reg_h)
{
	return gb_cm_open_or_create_path_ex(path, 0x00000240U, true, reg_h);
}

static void gb_pnp_build_dev_reg_path(PDEVICE_OBJECT dev, const char *instance_id,
				      ULONG key_type, char *out, size_t cap)
{
	char hwids[192];

	if (gb_audio_is_device(dev)) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GBAUDIO\\0001\\Device Parameters", cap);
	} else if (gb_input_device_kind(dev) == 1) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96f-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_MOU\\0001\\Device Parameters", cap);
	} else if (gb_input_device_kind(dev) == 2) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_KBD\\0001\\Device Parameters", cap);
	} else if (gb_pnp_is_service_pdo(dev, "BasicDisplay")) {
		if (key_type & 2) {
			char drv_key[128];

			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicDisplay\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9000",
				drv_key, sizeof(drv_key));
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s",
				 drv_key);
		} else {
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\BasicDisplay\\0000\\Device Parameters", cap);
		}
	} else if (gb_pnp_is_service_pdo(dev, "BasicRender")) {
		if (key_type & 2) {
			char drv_key[128];

			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicRender\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9001",
				drv_key, sizeof(drv_key));
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s",
				 drv_key);
		} else {
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\BasicRender\\0000\\Device Parameters", cap);
		}
	} else if (gb_wddm_is_gpu_pdo(dev)) {
		if (key_type & 2)
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
				 gb_display_pdo_index(dev));
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\\0000\\Device Parameters", cap);
	} else if (dev && gb_host_child_pdo_hwids(dev, hwids, sizeof(hwids))) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else if (gb_devnode_instance(dev, hwids, sizeof(hwids)))
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
				 hwids);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\DISPLAY\\Default_Monitor\\0000\\Device Parameters", cap);
	} else if (instance_id && instance_id[0] && !(key_type & 2)) {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
			 instance_id);
	} else if (key_type & 2) {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
			 gb_display_pdo_index(dev));
	} else {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_DISP\\%04u\\Device Parameters",
			 gb_display_pdo_index(dev));
	}
}

static NTSTATUS NTAPI nt_IoOpenDeviceRegistryKey(PDEVICE_OBJECT dev, ULONG key_type,
						 ACCESS_MASK access, PHANDLE reg_h)
{
	char path[256];
	NTSTATUS st;

	(void)access;
	if (!reg_h)
		return STATUS_INVALID_PARAMETER;
	*reg_h = NULL;

	/*
	 * PLUGPLAY_REGKEY_DEVICE = 1, PLUGPLAY_REGKEY_DRIVER = 2.
	 * Separate child-PDO (e.g. monitor) keys from display-adapter keys so
	 * driver/device parameters never collide.
	 */
	gb_pnp_build_dev_reg_path(dev, NULL, key_type, path, sizeof(path));

	st = gb_cm_open_or_create_path(path, reg_h);
	if (unlikely(gb_trace_nt) ||
	    (unlikely(gb_trace_session) &&
	     (gb_wddm_is_gpu_pdo(dev) || gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
	      gb_pnp_is_service_pdo(dev, "BasicRender"))))
		pr_info("glassbone[trace]: IoOpenDeviceRegistryKey(dev=%px type=%u '%s') -> 0x%08x h=%px\n",
			dev, key_type, path, (u32)st, *reg_h);
	return st;
}

NTSTATUS gb_pnp_open_dev_reg_key(PDEVICE_OBJECT dev, ULONG key_type, PHANDLE reg_h)
{
	return nt_IoOpenDeviceRegistryKey(dev, key_type, 0x000F003FU, reg_h);
}

/* DEVPKEY_Device_InstanceId: {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
static const u8 gb_devpkey_instance_id[20] = {
	0xc8, 0x4f, 0xc3, 0x78, 0x4a, 0x10, 0xca, 0x4a,
	0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57,
	0x00, 0x01, 0x00, 0x00
};

/* DEVPKEY_Device_* fmtid: {a45c254e-df1c-4efd-8020-67d146a850e0} */
static const GUID gb_fmtid_dev_prop = {
	0xa45c254eU, 0xdf1cU, 0x4efdU,
	{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
};

/* DEVPKEY_Device_DevNodeStatus / ProblemCode fmtid: {4340a6c5-93fa-4706-972c-7b648008a5a7} */
static const GUID gb_fmtid_dev_status = {
	0x4340a6c5U, 0x93faU, 0x4706U,
	{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
};

/* DEVPKEY_DeviceInterface_* fmtid: {026e516e-b814-414b-83cd-856d6fef4822} */
static const GUID gb_fmtid_iface_prop = {
	0x026e516eU, 0xb814U, 0x414bU,
	{ 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 }
};

/* DEVPKEY_Device_ContainerId / InLocalMachineContainer: {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c} */
static const GUID gb_fmtid_container_prop = {
	0x8c7ed206U, 0x3f8aU, 0x4827U,
	{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
};

/* DEVPKEY_Device_IsPresent / PostInstallInProgress / IsRebootRequired: {540b947e-8b40-45bc-a8a2-6a0b894cbda2} */
static const GUID gb_fmtid_present_prop = {
	0x540b947eU, 0x8b40U, 0x45bcU,
	{ 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 }
};

/* DEVPKEY_DeviceContainer_InstallInProgress (9), DEVPKEY_Device_InstallDate (100..102): {83da6326-97a6-4088-9453-a1923f573b29} */
static const GUID gb_fmtid_install_prop = {
	0x83da6326U, 0x97a6U, 0x4088U,
	{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
};

/* DEVPKEY_NAME: {b725f130-47ef-101a-a5f1-02608c9eebac}, pid=10 */
static const GUID gb_fmtid_name_prop = {
	0xb725f130U, 0x47efU, 0x101aU,
	{ 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac }
};

/* Base computer ContainerId GUID: {00000000-0000-0000-ffff-ffffffffffff} */
static const GUID gb_base_container_guid = {
	0x00000000U, 0x0000U, 0x0000U,
	{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

static bool gb_pnp_utf16_bytes_eq_ascii(const void *data, u32 data_size, const char *ascii)
{
	const WCHAR *w = data;
	size_t wchars, i;

	if (!data || !ascii || data_size < sizeof(WCHAR))
		return false;
	wchars = data_size / sizeof(WCHAR);
	while (wchars > 0 && w[wchars - 1] == 0)
		wchars--;
	for (i = 0; i < wchars && ascii[i]; i++) {
		WCHAR c1 = w[i];
		WCHAR c2 = (unsigned char)ascii[i];

		if (c1 >= 'a' && c1 <= 'z')
			c1 -= 32;
		if (c2 >= 'a' && c2 <= 'z')
			c2 -= 32;
		if (c1 != c2)
			return false;
	}
	return i == wchars && ascii[i] == '\0';
}

static PDEVICE_OBJECT gb_pnp_find_pdo_by_instance_id(const char *instance_id)
{
	struct gb_pnp_prop_entry *e;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;

	if (!instance_id || !instance_id[0])
		return NULL;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		if (e->is_iface || !e->pdo)
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		if (gb_pnp_utf16_bytes_eq_ascii(e->data, e->data_size, instance_id)) {
			pdo = e->pdo;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return pdo;
}

static bool gb_pnp_iface_lookup_meta(const char *sym_link, bool *out_enabled,
				     GUID *out_guid, PDEVICE_OBJECT *out_pdo)
{
	struct gb_dev_iface_entry *ent;
	struct gb_pnp_prop_entry *pe;
	unsigned long flags;
	bool found = false;

	if (!sym_link || !sym_link[0])
		return false;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(ent->link, sym_link)) {
			if (out_enabled)
				*out_enabled = ent->enabled;
			if (out_guid)
				*out_guid = ent->guid;
			if (out_pdo)
				*out_pdo = ent->pdo;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	if (found)
		return true;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(pe, &gb_pnp_props, list) {
		if (pe->is_iface && gb_pnp_iface_link_eq(pe->sym_link, sym_link)) {
			if (out_enabled)
				*out_enabled = true;
			if (out_guid)
				memset(out_guid, 0, sizeof(*out_guid));
			if (out_pdo)
				*out_pdo = NULL;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return found;
}

bool gb_pnp_validate_dev_instance(const char *instance_id)
{
	if (!instance_id || !instance_id[0])
		return true; /* NULL/empty targets HTREE\ROOT\0 */
	if (strcasecmp(instance_id, "HTREE\\ROOT\\0") == 0)
		return true;
	return gb_pnp_find_pdo_by_instance_id(instance_id) != NULL;
}

static void gb_pnp_pdo_class_guid(PDEVICE_OBJECT dev, GUID *out);

static bool gb_pnp_pdo_matches_id_filter_locked(PDEVICE_OBJECT pdo, const WCHAR *inst_w,
						size_t inst_bytes, const char *filter,
						size_t flen, u32 flags_in)
{
	if (flen == 0)
		return true;

	if (flags_in & 0x00000001U) {
		/* CM_GETIDLIST_FILTER_ENUMERATOR: match prefix before '\' (or full prefix) */
		size_t wchars = inst_bytes / sizeof(WCHAR), i;
		bool match = wchars >= flen;

		for (i = 0; match && i < flen; i++) {
			WCHAR c1 = inst_w[i];
			WCHAR c2 = (unsigned char)filter[i];

			if (c1 >= 'a' && c1 <= 'z')
				c1 -= 32;
			if (c2 >= 'a' && c2 <= 'z')
				c2 -= 32;
			if (c1 != c2)
				match = false;
		}
		if (!match || (wchars > flen && inst_w[flen] != '\\' && inst_w[flen] != 0))
			return false;
	}

	if (flags_in & (0x00000200U | 0x00000080U)) {
		/* CM_GETIDLIST_FILTER_CLASS (Win32 0x200 / CMApi wire 0x80): match ClassGuid */
		static const u8 pk_cls[20] = {
			0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
			0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
			10, 0, 0, 0
		};
		struct gb_pnp_prop_entry *pe;
		GUID cls = {};
		bool have = false;
		char gstr[48];

		list_for_each_entry(pe, &gb_pnp_props, list) {
			if (!pe->is_iface && pe->pdo == pdo &&
			    memcmp(pe->prop_key, pk_cls, 20) == 0 &&
			    pe->data && pe->data_size == sizeof(GUID)) {
				memcpy(&cls, pe->data, sizeof(GUID));
				have = true;
				break;
			}
		}
		if (!have)
			gb_pnp_pdo_class_guid(pdo, &cls);
		snprintf(gstr, sizeof(gstr),
			 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 cls.Data1, cls.Data2, cls.Data3,
			 cls.Data4[0], cls.Data4[1], cls.Data4[2], cls.Data4[3],
			 cls.Data4[4], cls.Data4[5], cls.Data4[6], cls.Data4[7]);
		if (strcasecmp(gstr, filter) != 0)
			return false;
	}

	if (flags_in & 0x00000002U) {
		/* CM_GETIDLIST_FILTER_SERVICE: match DEVPKEY_Device_Service */
		static const u8 pk_svc[20] = {
			0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
			0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
			6, 0, 0, 0
		};
		struct gb_pnp_prop_entry *pe;
		bool matched = false;

		list_for_each_entry(pe, &gb_pnp_props, list) {
			if (!pe->is_iface && pe->pdo == pdo &&
			    memcmp(pe->prop_key, pk_svc, 20) == 0 &&
			    pe->data && pe->data_size >= sizeof(WCHAR)) {
				matched = gb_pnp_utf16_bytes_eq_ascii(pe->data, pe->data_size,
								      filter);
				break;
			}
		}
		if (!matched)
			return false;
	}

	return true;
}

NTSTATUS gb_pnp_query_device_ids_utf16(const char *filter, u32 flags_in,
				       WCHAR **out_buf, size_t *out_bytes)
{
	/* The root of the device tree has no driver and so no device object, but it is listed. */
	static const WCHAR root[] = u"HTREE\\ROOT\\0";
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	size_t total_chars = 1;
	WCHAR *buf, *dst;
	size_t flen = filter ? strlen(filter) : 0;
	bool with_root = !flen;

	if (!out_buf || !out_bytes)
		return STATUS_INVALID_PARAMETER;
	if (with_root)
		total_chars += ARRAY_SIZE(root);

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		size_t wchars;

		if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		if (!gb_pnp_pdo_matches_id_filter_locked(e->pdo, e->data, e->data_size,
							 filter, flen, flags_in))
			continue;
		wchars = e->data_size / sizeof(WCHAR);
		while (wchars > 0 && ((const WCHAR *)e->data)[wchars - 1] == 0)
			wchars--;
		if (wchars > 0)
			total_chars += wchars + 1;
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);

	buf = kcalloc(total_chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	if (with_root) {
		memcpy(dst, root, sizeof(root));
		dst += ARRAY_SIZE(root);
	}
	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		const WCHAR *w;
		size_t wchars;

		if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		w = e->data;
		if (!gb_pnp_pdo_matches_id_filter_locked(e->pdo, w, e->data_size,
							 filter, flen, flags_in))
			continue;
		wchars = e->data_size / sizeof(WCHAR);
		while (wchars > 0 && w[wchars - 1] == 0)
			wchars--;
		if (wchars == 0 || (size_t)(dst - buf) + wchars + 2 > total_chars + 1)
			continue;
		memcpy(dst, w, wchars * sizeof(WCHAR));
		dst[wchars] = 0;
		dst += wchars + 1;
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	*dst = 0;

	*out_buf = buf;
	*out_bytes = ((size_t)(dst - buf) + 1) * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_get_related_dev_instance(const char *instance_id, u32 relation,
					 WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	bool is_root;

	if (!req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	if (!instance_id || !instance_id[0])
		instance_id = "HTREE\\ROOT\\0";

	is_root = (strcasecmp(instance_id, "HTREE\\ROOT\\0") == 0);
	if (!is_root && !gb_pnp_find_pdo_by_instance_id(instance_id))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	if (relation == 1U) { /* Parent */
		static const WCHAR root_w[] = u"HTREE\\ROOT\\0";
		u32 need = sizeof(root_w);

		if (is_root)
			return STATUS_NO_SUCH_DEVICE;
		*req_bytes = need;
		if (!out_buf || cap_bytes < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out_buf, root_w, need);
		return STATUS_SUCCESS;
	}

	if (relation == 2U && is_root) { /* First child of HTREE\ROOT\0 */
		NTSTATUS st = STATUS_NO_SUCH_DEVICE;

		spin_lock_irqsave(&gb_pnp_prop_lock, flags);
		list_for_each_entry(e, &gb_pnp_props, list) {
			if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
				continue;
			if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
				continue;
			*req_bytes = e->data_size;
			if (!out_buf || cap_bytes < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				memcpy(out_buf, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return st;
	}

	if (relation == 3U && !is_root) { /* Next sibling under HTREE\ROOT\0 */
		bool seen_self = false;
		NTSTATUS st = STATUS_NO_SUCH_DEVICE;

		spin_lock_irqsave(&gb_pnp_prop_lock, flags);
		list_for_each_entry(e, &gb_pnp_props, list) {
			if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
				continue;
			if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
				continue;
			if (!seen_self) {
				if (gb_pnp_utf16_bytes_eq_ascii(e->data, e->data_size, instance_id))
					seen_self = true;
				continue;
			}
			*req_bytes = e->data_size;
			if (!out_buf || cap_bytes < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				memcpy(out_buf, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return st;
	}

	return STATUS_NO_SUCH_DEVICE;
}

NTSTATUS gb_pnp_get_object_prop_keys(bool is_iface, const char *object_name,
				     void *out_keys, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_pnp_prop_entry *e;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;
	u32 count = 0, need;
	u8 *dst = out_keys;

	if (!object_name || !object_name[0] || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, NULL, NULL, NULL))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	/* Standard synthesized driver/INF keys reported on audio/PnP devices */
	static const u8 synth_audio_keys[][20] = {
		/* DEVPKEY_Device_ConfigFlags {a45c254e-...}, 12 */
		{ 0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
		  0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0, 12, 0, 0, 0 },
		/* DEVPKEY_Device_DriverDate {a8b865dd-...}, 2 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 2, 0, 0, 0 },
		/* DEVPKEY_Device_DriverDesc {a8b865dd-...}, 4 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 4, 0, 0, 0 },
		/* DEVPKEY_Device_DriverInfSection {a8b865dd-...}, 6 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 6, 0, 0, 0 },
		/* DEVPKEY_Device_MatchingDeviceId {a8b865dd-...}, 8 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 8, 0, 0, 0 },
		/* DEVPKEY_Device_HasProblem {540b947e-...}, 6 */
		{ 0x7e, 0x94, 0x0b, 0x54, 0x40, 0x8b, 0xbc, 0x45,
		  0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2, 6, 0, 0, 0 },
		/* DEVPKEY_Device_InLocalMachineContainer {8c7ed206-...}, 4 */
		{ 0x06, 0xd2, 0x7e, 0x8c, 0x8a, 0x3f, 0x27, 0x48,
		  0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c, 4, 0, 0, 0 },
		/* DEVPKEY_Device_SessionId {83da6326-...}, 6 */
		{ 0x26, 0x63, 0xda, 0x83, 0xa6, 0x97, 0x88, 0x40,
		  0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 6, 0, 0, 0 },
		/* DEVPKEY_Device_InstallDate {83da6326-...}, 100 */
		{ 0x26, 0x63, 0xda, 0x83, 0xa6, 0x97, 0x88, 0x40,
		  0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 100, 0, 0, 0 },
	};
	bool want_synth = (!is_iface && pdo && gb_audio_is_device(pdo));
	u32 si;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, object_name) : (e->pdo == pdo));
		if (same)
			count++;
	}
	if (want_synth) {
		for (si = 0; si < ARRAY_SIZE(synth_audio_keys); si++) {
			bool dup = false;

			list_for_each_entry(e, &gb_pnp_props, list) {
				if (!e->is_iface && e->pdo == pdo &&
				    memcmp(e->prop_key, synth_audio_keys[si], 20) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup)
				count++;
		}
	}
	need = count * 20U;
	*req_bytes = need;
	if (need > 0 && (!out_keys || cap_bytes < need)) {
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return STATUS_BUFFER_TOO_SMALL;
	}
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, object_name) : (e->pdo == pdo));
		if (same && dst) {
			memcpy(dst, e->prop_key, 20U);
			dst += 20U;
		}
	}
	if (want_synth && dst) {
		for (si = 0; si < ARRAY_SIZE(synth_audio_keys); si++) {
			bool dup = false;

			list_for_each_entry(e, &gb_pnp_props, list) {
				if (!e->is_iface && e->pdo == pdo &&
				    memcmp(e->prop_key, synth_audio_keys[si], 20) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				memcpy(dst, synth_audio_keys[si], 20U);
				dst += 20U;
			}
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return STATUS_SUCCESS;
}

static const char *gb_pnp_iface_ref_suffix(const char *sym_link)
{
	const char *rbrace;

	if (!sym_link)
		return "";
	rbrace = strrchr(sym_link, '}');
	if (!rbrace || rbrace[1] != '\\')
		return "";
	return rbrace + 2;
}

static void gb_pnp_pdo_class_guid(PDEVICE_OBJECT dev, GUID *out)
{
	static const GUID cls_media = {
		0x4d36e96cU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_mouse = {
		0x4d36e96fU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_kbd = {
		0x4d36e96bU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_monitor = {
		0x4d36e96eU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_display = {
		0x4d36e968U, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	char hwids[64];

	if (gb_audio_is_device(dev))
		*out = cls_media;
	else if (gb_input_device_kind(dev) == 1)
		*out = cls_mouse;
	else if (gb_input_device_kind(dev) == 2)
		*out = cls_kbd;
	else if (gb_host_child_pdo_hwids(dev, hwids, sizeof(hwids)))
		*out = cls_monitor;
	else
		*out = cls_display;
}

NTSTATUS gb_pnp_get_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, void *out_data, u32 cap_bytes,
				u32 *req_bytes, u32 *prop_type)
{
	PDEVICE_OBJECT pdo = NULL;
	bool iface_enabled = false;
	GUID iface_guid = {};
	ULONG rsz = 0, ptype = 0;
	u32 pid = 0;
	NTSTATUS st;

	if (!object_name || !object_name[0] || !prop_key || !req_bytes || !prop_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*prop_type = 0;

	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, &iface_enabled, &iface_guid, &pdo))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	st = gb_pnp_prop_get_common(is_iface, pdo, object_name, prop_key,
				    cap_bytes, out_data, &rsz, &ptype);
	if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
		*req_bytes = (u32)rsz;
		*prop_type = (u32)ptype;
		return st;
	}

	memcpy(&pid, (const u8 *)prop_key + 16, sizeof(pid));

	/* Synthesize standard PnP interface properties backed by real Ring-0 state. */
	if (is_iface && memcmp(prop_key, &gb_fmtid_iface_prop, sizeof(GUID)) == 0) {
		if (pid == 3U) { /* DEVPKEY_DeviceInterface_Enabled */
			s8 val = iface_enabled ? -1 : 0;

			*req_bytes = sizeof(val);
			*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
			if (!out_data || cap_bytes < sizeof(val))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &val, sizeof(val));
			return STATUS_SUCCESS;
		}
		if (pid == 4U) { /* DEVPKEY_DeviceInterface_ClassGuid */
			*req_bytes = sizeof(GUID);
			*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
			if (!out_data || cap_bytes < sizeof(GUID))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &iface_guid, sizeof(GUID));
			return STATUS_SUCCESS;
		}
		if (pid == 5U) { /* DEVPKEY_DeviceInterface_ReferenceString */
			const char *ref = gb_pnp_iface_ref_suffix(object_name);
			WCHAR wide[96];
			int n;
			u32 need;

			if (!ref || !ref[0])
				return STATUS_NOT_FOUND;
			n = gb_ascii_to_utf16(ref, wide, ARRAY_SIZE(wide) - 1);
			if (n <= 0)
				return STATUS_NOT_FOUND;
			wide[n] = 0;
			need = (u32)((n + 1) * sizeof(WCHAR));
			*req_bytes = need;
			*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
			if (!out_data || cap_bytes < need)
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, wide, need);
			return STATUS_SUCCESS;
		}
		if (pid == 6U) { /* DEVPKEY_DeviceInterface_Restricted */
			s8 val = 0; /* DEVPROP_FALSE */

			*req_bytes = sizeof(val);
			*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
			if (!out_data || cap_bytes < sizeof(val))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &val, sizeof(val));
			return STATUS_SUCCESS;
		}
		return STATUS_NOT_FOUND;
	}

	/*
	 * Windows PnP / DevQuery exposes owning device properties (InstanceId,
	 * ContainerId, ClassGuid, IsPresent, DevNodeStatus, FriendlyName, etc.)
	 * directly on DeviceInterface objects. Fall back to the parent PDO.
	 */
	if (is_iface && memcmp(prop_key, &gb_fmtid_name_prop, sizeof(GUID)) == 0 && pid == 10U) {
		u8 fk[20];
		u32 fpid = 2U; /* DEVPKEY_DeviceInterface_FriendlyName */

		memcpy(fk, &gb_fmtid_iface_prop, 16);
		memcpy(fk + 16, &fpid, 4);
		st = gb_pnp_prop_get_common(true, NULL, object_name, fk,
					    cap_bytes, out_data, &rsz, &ptype);
		if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
			*req_bytes = (u32)rsz;
			*prop_type = (u32)ptype;
			return st;
		}
	}

	if (is_iface && pdo) {
		st = gb_pnp_prop_get_common(false, pdo, NULL, prop_key,
					    cap_bytes, out_data, &rsz, &ptype);
		if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
			*req_bytes = (u32)rsz;
			*prop_type = (u32)ptype;
			return st;
		}
	}

	if (pdo) {
		if (memcmp(prop_key, &gb_fmtid_dev_prop, sizeof(GUID)) == 0) {
			ULONG io_prop = 0xFFFFFFFFU;
			u32 out_ptype = 0x12U; /* DEVPROP_TYPE_STRING */

			if (pid == 10U) { /* DEVPKEY_Device_ClassGuid */
				GUID cls;

				gb_pnp_pdo_class_guid(pdo, &cls);
				*req_bytes = sizeof(cls);
				*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
				if (!out_data || cap_bytes < sizeof(cls))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &cls, sizeof(cls));
				return STATUS_SUCCESS;
			}
			if (pid == 12U) { /* DEVPKEY_Device_ConfigFlags */
				u32 val = 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 6U && gb_audio_is_device(pdo)) { /* DEVPKEY_Device_Service */
				static const WCHAR svc_w[] = u"gbaudio";
				u32 need = sizeof(svc_w);

				*req_bytes = need;
				*prop_type = 0x12U;
				if (!out_data || cap_bytes < need)
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, svc_w, need);
				return STATUS_SUCCESS;
			}
			if (pid == 38U) { /* DEVPKEY_Device_BaseContainerId */
				*req_bytes = sizeof(GUID);
				*prop_type = 0x0DU;
				if (!out_data || cap_bytes < sizeof(GUID))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &gb_base_container_guid, sizeof(GUID));
				return STATUS_SUCCESS;
			}
			switch (pid) {
			case 2U:  io_prop = 0U;  out_ptype = 0x12U;   break; /* DeviceDesc */
			case 3U:  io_prop = 1U;  out_ptype = 0x2012U; break; /* HardwareIds */
			case 4U:  io_prop = 2U;  out_ptype = 0x2012U; break; /* CompatibleIds */
			case 9U:  io_prop = 5U;  out_ptype = 0x12U;   break; /* Class */
			case 11U: io_prop = 7U;  out_ptype = 0x12U;   break; /* Driver */
			case 13U: io_prop = 8U;  out_ptype = 0x12U;   break; /* Manufacturer */
			case 14U: io_prop = 9U;  out_ptype = 0x12U;   break; /* FriendlyName */
			case 15U: io_prop = 10U; out_ptype = 0x12U;   break; /* LocationInfo */
			case 16U: io_prop = 11U; out_ptype = 0x12U;   break; /* PDOName */
			case 21U: io_prop = 12U; out_ptype = 0x0DU;   break; /* BusTypeGuid */
			case 22U: io_prop = 13U; out_ptype = 0x07U;   break; /* LegacyBusType */
			case 23U: io_prop = 14U; out_ptype = 0x07U;   break; /* BusNumber */
			case 24U: io_prop = 15U; out_ptype = 0x12U;   break; /* EnumeratorName */
			case 30U: io_prop = 16U; out_ptype = 0x07U;   break; /* Address */
			case 36U: io_prop = 18U; out_ptype = 0x07U;   break; /* InstallState */
			default:  break;
			}
			if (io_prop != 0xFFFFFFFFU) {
				st = nt_IoGetDeviceProperty(pdo, io_prop, cap_bytes,
							    out_data, &rsz);
				*req_bytes = (u32)rsz;
				*prop_type = out_ptype;
				return (st == STATUS_OBJECT_NAME_NOT_FOUND) ? STATUS_NOT_FOUND : st;
			}
		} else if (memcmp(prop_key, &gb_fmtid_dev_status, sizeof(GUID)) == 0) {
			if (pid == 2U || pid == 3U) { /* DevNodeStatus / ProblemCode */
				/* DN_DRIVER_LOADED | DN_STARTED | DN_NT_ENUMERATOR | DN_NT_DRIVER */
				u32 val = (pid == 2U) ? 0x0180000AU : 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 8U) { /* DEVPKEY_Device_Parent */
				static const WCHAR root_w[] = u"HTREE\\ROOT\\0";
				u32 need = sizeof(root_w);

				*req_bytes = need;
				*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
				if (!out_data || cap_bytes < need)
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, root_w, need);
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_present_prop, sizeof(GUID)) == 0) {
			if (pid == 5U || pid == 6U || pid == 13U || pid == 16U) {
				/*
				 * 5  = DEVPKEY_Device_IsPresent (TRUE)
				 * 6  = DEVPKEY_Device_HasProblem (FALSE)
				 * 13 = DEVPKEY_Device_PostInstallInProgress (FALSE)
				 * 16 = DEVPKEY_Device_IsRebootRequired (FALSE)
				 */
				s8 val = (pid == 5U) ? -1 : 0;

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_install_prop, sizeof(GUID)) == 0) {
			if (pid == 6U) { /* DEVPKEY_Device_SessionId */
				u32 val = 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 9U) { /* DEVPKEY_DeviceContainer_InstallInProgress */
				s8 val = 0; /* DEVPROP_FALSE */

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 100U || pid == 101U || pid == 102U) {
				/* InstallDate (100) / FirstInstallDate (101) / LastArrivalDate (102) */
				u64 ft = (ktime_get_real_ns() / 100ULL) + 116444736000000000ULL;

				*req_bytes = sizeof(ft);
				*prop_type = 0x10U; /* DEVPROP_TYPE_FILETIME */
				if (!out_data || cap_bytes < sizeof(ft))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &ft, sizeof(ft));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_container_prop, sizeof(GUID)) == 0) {
			if (pid == 2U) { /* DEVPKEY_Device_ContainerId */
				*req_bytes = sizeof(GUID);
				*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
				if (!out_data || cap_bytes < sizeof(GUID))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &gb_base_container_guid, sizeof(GUID));
				return STATUS_SUCCESS;
			}
			if (pid == 4U) { /* DEVPKEY_Device_InLocalMachineContainer */
				s8 val = -1; /* DEVPROP_TRUE */

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_name_prop, sizeof(GUID)) == 0 &&
			   pid == 10U) { /* DEVPKEY_NAME -> FriendlyName or DeviceDesc */
			st = nt_IoGetDeviceProperty(pdo, 9U, cap_bytes, out_data, &rsz);
			if (st == STATUS_OBJECT_NAME_NOT_FOUND)
				st = nt_IoGetDeviceProperty(pdo, 0U, cap_bytes, out_data, &rsz);
			*req_bytes = (u32)rsz;
			*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
			return (st == STATUS_OBJECT_NAME_NOT_FOUND) ? STATUS_NOT_FOUND : st;
		} else {
			/* DEVPKEY_Device_Driver* {a8b865dd-2e3d-4094-ad97-e593a70c75d6} */
			static const GUID fmt_drv = {
				0xa8b865ddU, 0x2e3dU, 0x4094U,
				{ 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 }
			};

			if (memcmp(prop_key, &fmt_drv, sizeof(GUID)) == 0) {
				const char *dstr = NULL;

				if (pid == 2U) { /* DriverDate */
					u64 ft = 133500000000000000ULL;

					*req_bytes = sizeof(ft);
					*prop_type = 0x10U; /* FILETIME */
					if (!out_data || cap_bytes < sizeof(ft))
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, &ft, sizeof(ft));
					return STATUS_SUCCESS;
				}
				if (pid == 14U || pid == 15U) { /* DriverRank / DriverLogoLevel */
					u32 val = (pid == 14U) ? 0x00FF0001U : 1U;

					*req_bytes = sizeof(val);
					*prop_type = 0x07U; /* UINT32 */
					if (!out_data || cap_bytes < sizeof(val))
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, &val, sizeof(val));
					return STATUS_SUCCESS;
				}
				switch (pid) {
				case 3U: /* DriverVersion */
					dstr = "10.0.26100.1";
					break;
				case 4U: /* DriverDesc */
					dstr = gb_audio_is_device(pdo) ? "Glassbone Audio" :
									 "Glassbone Device";
					break;
				case 5U: /* DriverInfPath */
					dstr = gb_audio_is_device(pdo) ? "gbaudio.inf" :
									 "glassbone.inf";
					break;
				case 6U: /* DriverInfSection */
					dstr = gb_audio_is_device(pdo) ? "GbAudio.NT" :
									 "Glassbone.NT";
					break;
				case 8U: /* MatchingDeviceId */
					dstr = gb_audio_is_device(pdo) ? "ROOT\\GBAUDIO" :
					       (gb_input_device_kind(pdo) == 1) ? "ROOT\\GLASSBONE_MOU" :
					       (gb_input_device_kind(pdo) == 2) ? "ROOT\\GLASSBONE_KBD" :
										  "ROOT\\GLASSBONE";
					break;
				case 9U: /* DriverProvider */
					dstr = "Glassbone";
					break;
				default:
					break;
				}
				if (dstr) {
					WCHAR dw[96];
					int dn = gb_ascii_to_utf16(dstr, dw, ARRAY_SIZE(dw) - 1);
					u32 need;

					if (dn <= 0)
						return STATUS_NOT_FOUND;
					dw[dn] = 0;
					need = (u32)((dn + 1) * sizeof(WCHAR));
					*req_bytes = need;
					*prop_type = 0x12U; /* STRING */
					if (!out_data || cap_bytes < need)
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, dw, need);
					return STATUS_SUCCESS;
				}
			}
		}
	}

	return STATUS_NOT_FOUND;
}

NTSTATUS gb_pnp_set_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, u32 prop_type,
				const void *data, u32 data_size)
{
	PDEVICE_OBJECT pdo = NULL;

	if (!object_name || !object_name[0] || !prop_key)
		return STATUS_INVALID_PARAMETER;
	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, NULL, NULL, NULL))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return gb_pnp_prop_set_common(is_iface, pdo, object_name, prop_key, prop_type,
				      (prop_type == 0U) ? 0U : data_size, data);
}

NTSTATUS gb_pnp_get_iface_alias(const char *sym_link, const GUID *alias_guid,
				WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT pdo = NULL;
	const char *want_ref;
	char match_link[256];
	unsigned long flags;
	bool src_found = false, alias_found = false;
	size_t n;
	u32 need;

	if (!sym_link || !sym_link[0] || !alias_guid || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(ent->link, sym_link)) {
			pdo = ent->pdo;
			src_found = true;
			break;
		}
	}
	if (src_found) {
		want_ref = gb_pnp_iface_ref_suffix(sym_link);
		list_for_each_entry(ent, &gb_dev_ifaces, list) {
			if (ent->pdo != pdo)
				continue;
			if (memcmp(&ent->guid, alias_guid, sizeof(GUID)) != 0)
				continue;
			if (strcasecmp(gb_pnp_iface_ref_suffix(ent->link), want_ref) != 0)
				continue;
			strscpy(match_link, ent->link, sizeof(match_link));
			alias_found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (!src_found)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (!alias_found)
		return (NTSTATUS)0xC00002B9L; /* STATUS_NO_INTERFACE */

	n = strlen(match_link);
	need = (u32)((n + 1) * sizeof(WCHAR));
	*req_bytes = need;
	if (!out_buf || cap_bytes < need)
		return STATUS_BUFFER_TOO_SMALL;

	gb_ascii_to_utf16(match_link, out_buf, n + 1);
	if (n >= 4 && out_buf[0] == '\\' && out_buf[1] == '?' &&
	    out_buf[2] == '?' && out_buf[3] == '\\')
		out_buf[1] = '\\';
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_get_dev_reg_prop(const char *instance_id, u32 cm_drp,
				 void *out_data, u32 cap_bytes,
				 u32 *req_bytes, u32 *reg_type)
{
	PDEVICE_OBJECT pdo;
	u8 pk[20];
	u32 pid = 0, ptype = 0, rsz = 0;
	NTSTATUS st;

	if (!instance_id || !instance_id[0] || !req_bytes || !reg_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*reg_type = 0;

	pdo = gb_pnp_find_pdo_by_instance_id(instance_id);
	if (!pdo)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	switch (cm_drp) {
	case 1U:  pid = 2U;  *reg_type = 1U; break; /* CM_DRP_DEVICEDESC -> REG_SZ */
	case 2U:  pid = 3U;  *reg_type = 7U; break; /* CM_DRP_HARDWAREID -> REG_MULTI_SZ */
	case 3U:  pid = 4U;  *reg_type = 7U; break; /* CM_DRP_COMPATIBLEIDS -> REG_MULTI_SZ */
	case 5U:  pid = 6U;  *reg_type = 1U; break; /* CM_DRP_SERVICE -> REG_SZ */
	case 8U:  pid = 9U;  *reg_type = 1U; break; /* CM_DRP_CLASS -> REG_SZ */
	case 9U: { /* CM_DRP_CLASSGUID -> REG_SZ "{xxxxxxxx-...}" */
		GUID g = {};
		char g_a[48];
		WCHAR g_w[48];
		int n;
		u32 need;

		memcpy(pk, &gb_fmtid_dev_prop, 16);
		pid = 10U;
		memcpy(pk + 16, &pid, 4);
		st = gb_pnp_get_object_prop(false, instance_id, pk, &g, sizeof(g), &rsz, &ptype);
		if (!NT_SUCCESS(st) || rsz != sizeof(GUID))
			return STATUS_NOT_FOUND;
		snprintf(g_a, sizeof(g_a),
			 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 g.Data1, g.Data2, g.Data3,
			 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
			 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
		n = gb_ascii_to_utf16(g_a, g_w, ARRAY_SIZE(g_w) - 1);
		if (n <= 0)
			return STATUS_NOT_FOUND;
		g_w[n] = 0;
		need = (u32)((n + 1) * sizeof(WCHAR));
		*req_bytes = need;
		*reg_type = 1U; /* REG_SZ */
		if (!out_data || cap_bytes < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out_data, g_w, need);
		return STATUS_SUCCESS;
	}
	case 10U: pid = 11U; *reg_type = 1U; break; /* CM_DRP_DRIVER -> REG_SZ */
	case 12U: pid = 13U; *reg_type = 1U; break; /* CM_DRP_MFG -> REG_SZ */
	case 13U: pid = 14U; *reg_type = 1U; break; /* CM_DRP_FRIENDLYNAME -> REG_SZ */
	case 15U: pid = 16U; *reg_type = 1U; break; /* CM_DRP_PHYSICAL_DEVICE_OBJECT_NAME -> REG_SZ */
	case 23U: pid = 24U; *reg_type = 1U; break; /* CM_DRP_ENUMERATOR_NAME -> REG_SZ */
	default:
		return STATUS_NOT_FOUND;
	}

	memcpy(pk, &gb_fmtid_dev_prop, 16);
	memcpy(pk + 16, &pid, 4);
	st = gb_pnp_get_object_prop(false, instance_id, pk, out_data, cap_bytes, req_bytes, &ptype);
	if (!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL)
		*reg_type = 0;
	return st;
}

NTSTATUS gb_pnp_open_user_dev_key(const char *instance_id, u32 cm_flags,
				  bool create, PHANDLE out_h)
{
	PDEVICE_OBJECT pdo;
	char *path;
	ULONG key_type;
	NTSTATUS st;

	if (!instance_id || !instance_id[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	pdo = gb_pnp_find_pdo_by_instance_id(instance_id);
	if (!pdo)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	gb_audio_seed_registry();

	/* cm_flags low nibble: 1 = Hardware/Device (0x11), 2 = Software/Driver (0x12) */
	key_type = ((cm_flags & 0x0FU) == 2U) ? 2U : 1U;
	path = kmalloc(384, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_pnp_build_dev_reg_path(pdo, instance_id, key_type, path, 384);
	/* Registered PDOs materialize their volatile Device/Driver key lazily. */
	(void)create;
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, true, out_h);
	if (unlikely(gb_trace_session)) {
		static atomic_t open_dev_log_cnt = ATOMIC_INIT(0);

		if (atomic_inc_return(&open_dev_log_cnt) <= 40)
			pr_info("glassbone[pnp]: OPEN_DEV_KEY pid=%d inst='%s' flags=0x%x path='%s' -> st=0x%08x h=%px\n",
				task_pid_nr(current), instance_id, cm_flags, path, (u32)st, *out_h);
	}
	kfree(path);
	return st;
}

NTSTATUS gb_pnp_open_user_iface_key(const char *sym_link, bool create, PHANDLE out_h)
{
	const char *body, *lbrace, *rbrace, *ref;
	char *path;
	size_t guid_len, base_len;
	NTSTATUS st;

	if (!sym_link || !sym_link[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	if (!gb_pnp_iface_lookup_meta(sym_link, NULL, NULL, NULL))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	gb_audio_seed_registry();

	body = gb_pnp_strip_dos_prefix(sym_link);
	lbrace = strrchr(body, '{');
	rbrace = lbrace ? strchr(lbrace, '}') : NULL;
	if (!lbrace || !rbrace || rbrace <= lbrace)
		return STATUS_OBJECT_NAME_INVALID;
	guid_len = (size_t)(rbrace - lbrace + 1);
	base_len = (size_t)(rbrace - body + 1);
	ref = (rbrace[1] == '\\' && rbrace[2]) ? (rbrace + 2) : "";

	path = kmalloc(512, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s\\#%s\\Device Parameters",
		 (int)guid_len, lbrace, (int)base_len, body, ref);
	/* Registered interfaces materialize their volatile Device Parameters key lazily. */
	(void)create;
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, true, out_h);
	if (unlikely(gb_trace_session)) {
		static atomic_t open_if_log_cnt = ATOMIC_INIT(0);

		if (atomic_inc_return(&open_if_log_cnt) <= 40)
			pr_info("glassbone[pnp]: OPEN_IFACE_KEY pid=%d link='%s' path='%s' -> st=0x%08x h=%px\n",
				task_pid_nr(current), sym_link, path, (u32)st, *out_h);
	}
	kfree(path);
	return st;
}

NTSTATUS gb_pnp_open_user_class_key(bool is_iface_class, const char *guid_str,
				    bool create, PHANDLE out_h)
{
	char *path;
	NTSTATUS st;

	if (!guid_str || guid_str[0] != '{' || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	path = kmalloc(256, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	snprintf(path, 256,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\%s\\%s",
		 is_iface_class ? "DeviceClasses" : "Class", guid_str);
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, create, out_h);
	kfree(path);
	return st;
}

static NTSTATUS NTAPI nt_IoRegisterPlugPlayNotification(ULONG ev_cat, ULONG ev_flags,
							PVOID ev_data, PDRIVER_OBJECT drv,
							PVOID cb_fn, PVOID ctx, PVOID *entry)
{
	struct gb_pnp_notif_entry *ne;
	unsigned long flags;

	(void)drv;
	if (!cb_fn || !entry)
		return STATUS_INVALID_PARAMETER;

	ne = kzalloc(sizeof(*ne), GFP_KERNEL);
	if (!ne)
		return STATUS_INSUFFICIENT_RESOURCES;

	ne->owner = gb_current_driver();
	ne->cat = ev_cat;
	ne->cb_fn = cb_fn;
	ne->ctx = ctx;
	if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data) {
		ne->guid = *(const GUID *)ev_data;
	} else if (ev_cat == GB_PNP_EVENT_CAT_TARGET_DEVICE) {
		ne->target = ev_data;
	}

	spin_lock_irqsave(&gb_pnp_notif_lock, flags);
	list_add_tail(&ne->list, &gb_pnp_notifs);
	spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

	*entry = ne;

	if (unlikely(gb_trace_nt || (gb_trace_session && !strcmp(current->comm, "gbctl")))) {
		if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data) {
			const GUID *g = (const GUID *)ev_data;

			pr_info("glassbone[pnp]: IoRegisterPlugPlayNotification(cat=%u flags=0x%x guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x cb=%px) -> %px\n",
				ev_cat, ev_flags, g->Data1, g->Data2, g->Data3,
				g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
				g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
				cb_fn, ne);
		} else {
			pr_info("glassbone[pnp]: IoRegisterPlugPlayNotification(cat=%u flags=0x%x data=%px cb=%px) -> %px\n",
				ev_cat, ev_flags, ev_data, cb_fn, ne);
		}
	}

	if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data &&
	    (ev_flags & GB_PNPNOTIFY_INCLUDE_EXISTING)) {
		struct gb_dev_iface_entry *di;
		char (*links)[GLASSBONE_MAX_NAME];
		size_t n_links = 0, i;
		GUID want = *(const GUID *)ev_data;

		links = kmalloc_array(16, GLASSBONE_MAX_NAME, GFP_KERNEL);
		if (links) {
			spin_lock_irqsave(&gb_dev_iface_lock, flags);
			list_for_each_entry(di, &gb_dev_ifaces, list) {
				if (di->enabled &&
				    memcmp(&di->guid, &want, sizeof(GUID)) == 0 &&
				    n_links < 16) {
					strscpy(links[n_links], di->link, GLASSBONE_MAX_NAME);
					n_links++;
				}
			}
			spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

			for (i = 0; i < n_links; i++)
				gb_pnp_deliver_dev_iface_notif(cb_fn, ctx, &want,
							       links[i], true);
			kfree(links);
		}
	}

	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_unregister_notification(PVOID entry)
{
	struct gb_pnp_notif_entry *ne, *tmp;
	struct gb_pnp_notif_entry *victim = NULL;
	unsigned long flags;

	if (!entry)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_pnp_notif_lock, flags);
	list_for_each_entry_safe(ne, tmp, &gb_pnp_notifs, list) {
		if (ne == (struct gb_pnp_notif_entry *)entry) {
			list_del(&ne->list);
			victim = ne;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

	kfree(victim);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoUnregisterPlugPlayNotification(PVOID entry)
{
	return gb_pnp_unregister_notification(entry);
}

/* ---------------- RTL Dynamic Hash Table (WDK ntddk.h x64 ABI) ---------------- */

struct gb_rtl_hash_entry {
	LIST_ENTRY Linkage;
	ULONG_PTR  Signature;
};

struct gb_rtl_hash_ctx {
	PLIST_ENTRY ChainHead;
	PLIST_ENTRY PrevLinkage;
	ULONG_PTR   Signature;
};

struct gb_rtl_hash_enum {
	struct gb_rtl_hash_entry HashEntry;
	PLIST_ENTRY              ChainHead;
	ULONG                    BucketIndex;
};

struct gb_rtl_hash_table {
	ULONG Flags;
	ULONG Shift;
	ULONG TableSize;
	ULONG Pivot;
	ULONG DivisorMask;
	ULONG NumEntries;
	ULONG NonEmptyBuckets;
	ULONG NumEnumerators;
	PVOID Directory;
};

#define GB_RTL_HT_ALLOC_HEADER 0x00000001U
#define GB_RTL_HT_DEFAULT_SIZE 128U

static inline ULONG gb_rtl_ht_bucket(const struct gb_rtl_hash_table *ht, ULONG_PTR sig)
{
	u64 h = (u64)sig * 0x9E3779B97F4A7C15ULL;

	return (ULONG)((h >> 32) ^ h) & ht->DivisorMask;
}

static ULONG NTAPI nt_RtlCreateHashTable(struct gb_rtl_hash_table **out_ht,
					   ULONG shift, ULONG flags)
{
	struct gb_rtl_hash_table *ht;
	LIST_ENTRY *buckets;
	bool alloc_hdr = false;
	ULONG i;

	if (!out_ht)
		return 0;
	ht = *out_ht;
	if (!ht) {
		ht = gb_pool_alloc_common(sizeof(*ht), 0x74487452U, true);
		if (!ht)
			return 0;
		alloc_hdr = true;
	} else {
		memset(ht, 0, sizeof(*ht));
	}

	buckets = gb_pool_alloc_common(GB_RTL_HT_DEFAULT_SIZE * sizeof(LIST_ENTRY),
				       0x74487452U, true);
	if (!buckets) {
		if (alloc_hdr)
			nt_ExFreePool(ht);
		return 0;
	}
	for (i = 0; i < GB_RTL_HT_DEFAULT_SIZE; i++) {
		buckets[i].Flink = &buckets[i];
		buckets[i].Blink = &buckets[i];
	}

	ht->Flags = flags | (alloc_hdr ? GB_RTL_HT_ALLOC_HEADER : 0U);
	ht->Shift = shift;
	ht->TableSize = GB_RTL_HT_DEFAULT_SIZE;
	ht->DivisorMask = GB_RTL_HT_DEFAULT_SIZE - 1U;
	ht->Directory = buckets;
	*out_ht = ht;
	return 1;
}

static void NTAPI nt_RtlDeleteHashTable(struct gb_rtl_hash_table *ht)
{
	if (!ht)
		return;
	if (ht->Directory) {
		nt_ExFreePool(ht->Directory);
		ht->Directory = NULL;
	}
	if (ht->Flags & GB_RTL_HT_ALLOC_HEADER)
		nt_ExFreePool(ht);
}

static ULONG NTAPI nt_RtlInsertEntryHashTable(struct gb_rtl_hash_table *ht,
						struct gb_rtl_hash_entry *entry,
						ULONG_PTR sig,
						struct gb_rtl_hash_ctx *ctx)
{
	LIST_ENTRY *buckets, *head, *next;
	ULONG idx;

	if (!ht || !ht->Directory || !entry)
		return 0;
	buckets = (LIST_ENTRY *)ht->Directory;
	idx = gb_rtl_ht_bucket(ht, sig);
	head = &buckets[idx];
	if (head->Flink == head)
		ht->NonEmptyBuckets++;

	entry->Signature = sig;
	next = head->Flink;
	entry->Linkage.Flink = next;
	entry->Linkage.Blink = head;
	next->Blink = &entry->Linkage;
	head->Flink = &entry->Linkage;
	ht->NumEntries++;

	if (ctx) {
		ctx->ChainHead = head;
		ctx->PrevLinkage = head;
		ctx->Signature = sig;
	}
	return 1;
}

static ULONG NTAPI nt_RtlRemoveEntryHashTable(struct gb_rtl_hash_table *ht,
						struct gb_rtl_hash_entry *entry,
						struct gb_rtl_hash_ctx *ctx)
{
	LIST_ENTRY *prev, *next;

	(void)ctx;
	if (!ht || !entry || !entry->Linkage.Flink || !entry->Linkage.Blink)
		return 0;
	prev = entry->Linkage.Blink;
	next = entry->Linkage.Flink;
	prev->Flink = next;
	next->Blink = prev;
	entry->Linkage.Flink = NULL;
	entry->Linkage.Blink = NULL;
	if (ht->NumEntries > 0)
		ht->NumEntries--;
	if (prev == next && ht->NonEmptyBuckets > 0)
		ht->NonEmptyBuckets--;
	return 1;
}

static struct gb_rtl_hash_entry *NTAPI
nt_RtlLookupEntryHashTable(struct gb_rtl_hash_table *ht, ULONG_PTR sig,
			   struct gb_rtl_hash_ctx *ctx)
{
	LIST_ENTRY *buckets, *head, *cur;
	ULONG idx;

	if (!ht || !ht->Directory)
		return NULL;
	buckets = (LIST_ENTRY *)ht->Directory;
	idx = gb_rtl_ht_bucket(ht, sig);
	head = &buckets[idx];
	if (ctx) {
		ctx->ChainHead = head;
		ctx->PrevLinkage = head;
		ctx->Signature = sig;
	}
	for (cur = head->Flink; cur && cur != head; cur = cur->Flink) {
		struct gb_rtl_hash_entry *ent =
			container_of(cur, struct gb_rtl_hash_entry, Linkage);
		if (ent->Signature == sig) {
			if (ctx)
				ctx->PrevLinkage = cur->Blink;
			return ent;
		}
	}
	return NULL;
}

static struct gb_rtl_hash_entry *NTAPI
nt_RtlGetNextEntryHashTable(struct gb_rtl_hash_table *ht,
			    struct gb_rtl_hash_ctx *ctx)
{
	LIST_ENTRY *head, *cur;

	(void)ht;
	if (!ctx || !ctx->ChainHead || !ctx->PrevLinkage)
		return NULL;
	head = ctx->ChainHead;
	cur = ctx->PrevLinkage->Flink;
	if (cur && cur != head)
		cur = cur->Flink;
	for (; cur && cur != head; cur = cur->Flink) {
		struct gb_rtl_hash_entry *ent =
			container_of(cur, struct gb_rtl_hash_entry, Linkage);
		if (ent->Signature == ctx->Signature) {
			ctx->PrevLinkage = cur->Blink;
			return ent;
		}
	}
	return NULL;
}

static ULONG NTAPI nt_RtlInitEnumerationHashTable(struct gb_rtl_hash_table *ht,
						    struct gb_rtl_hash_enum *en)
{
	LIST_ENTRY *buckets;

	if (!ht || !ht->Directory || !en)
		return 0;
	buckets = (LIST_ENTRY *)ht->Directory;
	memset(en, 0, sizeof(*en));
	en->BucketIndex = 0;
	en->ChainHead = &buckets[0];
	en->HashEntry.Linkage.Flink = buckets[0].Flink;
	en->HashEntry.Linkage.Blink = &buckets[0];
	ht->NumEnumerators++;
	return 1;
}

static struct gb_rtl_hash_entry *NTAPI
nt_RtlEnumerateEntryHashTable(struct gb_rtl_hash_table *ht,
			      struct gb_rtl_hash_enum *en)
{
	LIST_ENTRY *buckets, *cur;

	if (!ht || !ht->Directory || !en)
		return NULL;
	buckets = (LIST_ENTRY *)ht->Directory;
	cur = en->HashEntry.Linkage.Flink;
	while (en->BucketIndex < ht->TableSize) {
		LIST_ENTRY *head = &buckets[en->BucketIndex];

		if (cur && cur != head) {
			en->HashEntry.Linkage.Flink = cur->Flink;
			return container_of(cur, struct gb_rtl_hash_entry, Linkage);
		}
		en->BucketIndex++;
		if (en->BucketIndex >= ht->TableSize)
			break;
		en->ChainHead = &buckets[en->BucketIndex];
		cur = en->ChainHead->Flink;
	}
	en->HashEntry.Linkage.Flink = NULL;
	return NULL;
}

static void NTAPI nt_RtlEndEnumerationHashTable(struct gb_rtl_hash_table *ht,
						struct gb_rtl_hash_enum *en)
{
	if (ht && ht->NumEnumerators > 0)
		ht->NumEnumerators--;
	if (en)
		memset(en, 0, sizeof(*en));
}

/* ---------------- WNF / KMDF / Power / Misc Generic Exports ---------------- */

static NTSTATUS NTAPI nt_ZwQueryWnfStateData(const u64 *state_name, const void *type_id,
					     const void *explicit_scope, u32 *change_stamp,
					     void *buf, u32 *buf_size)
{
	(void)type_id;
	return gb_wnf_query_kernel(state_name, (u64)(uintptr_t)explicit_scope,
				   change_stamp, buf, buf_size);
}

static void NTAPI nt_PoSetSystemState(ULONG flags)
{
	(void)flags;
}

static ULONG NTAPI nt_PoGetSystemWake(PIRP irp)
{
	(void)irp;
	return 0;
}

static void NTAPI nt_PoSetSystemWake(PIRP irp)
{
	(void)irp;
}

static void NTAPI nt_DbgBreakPoint(void)
{
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: DbgBreakPoint invoked (ignored)\n");
}

struct gb_irp_activity_entry {
	struct list_head list;
	PIRP irp;
	GUID guid;
};

static DEFINE_SPINLOCK(gb_irp_act_lock);
static LIST_HEAD(gb_irp_act_list);

static void gb_irp_activity_clear(PIRP irp)
{
	struct gb_irp_activity_entry *e, *tmp;
	unsigned long flags;

	if (!irp)
		return;
	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			list_del(&e->list);
			kfree(e);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
}

static const GUID * NTAPI nt_IoGetActivityIdThread(void)
{
	return (const GUID *)gb_ps_get_thread_activity_id(gb_ps_current_thread());
}

static const GUID * NTAPI nt_IoSetActivityIdThread(const GUID *activity_id)
{
	return (const GUID *)gb_ps_set_thread_activity_id(gb_ps_current_thread(), activity_id);
}

static void NTAPI nt_IoClearActivityIdThread(const GUID *original_id)
{
	(void)gb_ps_set_thread_activity_id(gb_ps_current_thread(), original_id);
}

static NTSTATUS NTAPI nt_IoGetActivityIdIrp(PIRP irp, GUID *guid)
{
	struct gb_irp_activity_entry *e;
	unsigned long flags;
	NTSTATUS st = (NTSTATUS)0xC0000225L; /* STATUS_NOT_FOUND */

	if (!irp || !guid)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry(e, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			*guid = e->guid;
			st = STATUS_SUCCESS;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
	return st;
}

static NTSTATUS NTAPI nt_IoSetActivityIdIrp(PIRP irp, const GUID *guid)
{
	const GUID *src = guid;
	struct gb_irp_activity_entry *e, *fresh = NULL;
	unsigned long flags;

	if (!irp)
		return STATUS_INVALID_PARAMETER;
	if (!src)
		src = nt_IoGetActivityIdThread();
	if (!src) {
		gb_irp_activity_clear(irp);
		return STATUS_SUCCESS;
	}

	spin_lock_irqsave(&gb_irp_act_lock, flags);
	list_for_each_entry(e, &gb_irp_act_list, list) {
		if (e->irp == irp) {
			e->guid = *src;
			spin_unlock_irqrestore(&gb_irp_act_lock, flags);
			return STATUS_SUCCESS;
		}
	}
	fresh = kmalloc(sizeof(*fresh), GFP_ATOMIC);
	if (!fresh) {
		spin_unlock_irqrestore(&gb_irp_act_lock, flags);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	fresh->irp = irp;
	fresh->guid = *src;
	list_add_tail(&fresh->list, &gb_irp_act_list);
	spin_unlock_irqrestore(&gb_irp_act_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoPropagateActivityIdToThread(PIRP irp, GUID *propagated_id,
						      const GUID **original_id)
{
	NTSTATUS st;

	if (!irp || !propagated_id || !original_id)
		return STATUS_INVALID_PARAMETER;
	st = nt_IoGetActivityIdIrp(irp, propagated_id);
	if (!NT_SUCCESS(st)) {
		*original_id = NULL;
		return st;
	}
	*original_id = nt_IoSetActivityIdThread(propagated_id);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoAllocateActivityIdIrp(PIRP irp, PVOID unused)
{
	(void)unused;
	return nt_IoSetActivityIdIrp(irp, NULL);
}

static void NTAPI nt_IoFreeActivityIdIrp(PIRP irp)
{
	gb_irp_activity_clear(irp);
}

static void NTAPI nt_IoTransferActivityId(const GUID *activity_id,
					  const GUID *related_activity_id)
{
	(void)activity_id;
	(void)related_activity_id;
}

static PEPROCESS NTAPI nt_IoGetInitiatorProcess(PVOID file_obj)
{
	(void)file_obj;
	return NULL;
}

static void NTAPI nt_IoRequestDeviceEject(PDEVICE_OBJECT pdo)
{
	(void)pdo;
}

static KIRQL NTAPI nt_KeAcquireInterruptSpinLock(PVOID interrupt)
{
	(void)interrupt;
	return 0;
}

static void NTAPI nt_KeReleaseInterruptSpinLock(PVOID interrupt, KIRQL old_irql)
{
	(void)interrupt;
	(void)old_irql;
}

static PVOID NTAPI nt_VfQueryDispatchTable(ULONG type)
{
	(void)type;
	return NULL;
}

struct gb_drv_ext_entry {
	struct list_head list;
	PDRIVER_OBJECT   drv;
	PVOID            client_id;
	PVOID            ext;
};
static DEFINE_SPINLOCK(gb_drv_ext_lock);
static LIST_HEAD(gb_drv_exts);

static NTSTATUS NTAPI nt_IoAllocateDriverObjectExtension(PDRIVER_OBJECT drv, PVOID client_id,
							 ULONG ext_size, PVOID *out_ext)
{
	struct gb_drv_ext_entry *e;
	void *mem;
	unsigned long flags;

	if (!drv || !out_ext)
		return STATUS_INVALID_PARAMETER;
	mem = gb_pool_alloc_common(ext_size ? ext_size : 16, 0x78457244U, true);
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!mem || !e) {
		nt_ExFreePool(mem);
		kfree(e);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	e->drv = drv;
	e->client_id = client_id;
	e->ext = mem;
	spin_lock_irqsave(&gb_drv_ext_lock, flags);
	list_add_tail(&e->list, &gb_drv_exts);
	spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
	*out_ext = mem;
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_IoGetDriverObjectExtension(PDRIVER_OBJECT drv, PVOID client_id)
{
	struct gb_drv_ext_entry *e;
	PVOID found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_drv_ext_lock, flags);
	list_for_each_entry(e, &gb_drv_exts, list) {
		if (e->drv == drv && e->client_id == client_id) {
			found = e->ext;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
	return found;
}

static NTSTATUS NTAPI nt_IoAttachDevice(PDEVICE_OBJECT src, PUNICODE_STRING target_name,
					PDEVICE_OBJECT *attached)
{
	char name_a[GLASSBONE_MAX_NAME];
	PDEVICE_OBJECT target;

	if (!src || !target_name || !attached)
		return STATUS_INVALID_PARAMETER;
	*attached = NULL;
	if (gb_utf16_to_ascii(target_name, name_a, sizeof(name_a)) <= 0)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	target = gb_host_reference_device(name_a);
	if (!target)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	*attached = nt_IoAttachDeviceToDeviceStack(src, target);
	gb_ob_dereference(target);
	return *attached ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

static NTSTATUS NTAPI nt_IoAttachDeviceToDeviceStackSafe(PDEVICE_OBJECT src, PDEVICE_OBJECT target,
							 PDEVICE_OBJECT *attached)
{
	if (!attached)
		return STATUS_INVALID_PARAMETER;
	*attached = nt_IoAttachDeviceToDeviceStack(src, target);
	return *attached ? STATUS_SUCCESS : STATUS_NO_SUCH_DEVICE;
}

static PKEVENT NTAPI nt_IoCreateNotificationEvent(PUNICODE_STRING name, PHANDLE ev_h)
{
	PKEVENT ev = gb_pool_alloc_common(sizeof(KEVENT), 0x76456F49U, true);

	(void)name;
	if (!ev)
		return NULL;
	nt_KeInitializeEvent(ev, 0, 1);
	if (ev_h)
		*ev_h = (HANDLE)ev;
	return ev;
}

static PKEVENT NTAPI nt_IoCreateSynchronizationEvent(PUNICODE_STRING name, PHANDLE ev_h)
{
	PKEVENT ev = gb_pool_alloc_common(sizeof(KEVENT), 0x76456F49U, true);

	(void)name;
	if (!ev)
		return NULL;
	nt_KeInitializeEvent(ev, 1, 1);
	if (ev_h)
		*ev_h = (HANDLE)ev;
	return ev;
}

/* WDK: PVOID MmGetSystemRoutineAddressEx(PUNICODE_STRING ModuleName, PSTRING FunctionName) */
static PVOID NTAPI nt_MmGetSystemRoutineAddressEx(PUNICODE_STRING mod_name,
						  PVOID routine_arg)
{
	char mod_a[128] = "ntoskrnl.exe";
	char fn_a[128] = { };
	u8 hdr[16] = { };
	void *fn;

	if (!routine_arg)
		return NULL;
	if (!copy_from_kernel_nofault(hdr, routine_arg, sizeof(hdr))) {
		u16 len = *(const u16 *)(hdr + 0);
		u16 max_len = *(const u16 *)(hdr + 2);
		u64 buf = *(const u64 *)(hdr + 8);

		if (len > 0 && len <= max_len && max_len <= 512U && buf >= (u64)PAGE_OFFSET) {
			size_t cp = min_t(size_t, len, sizeof(fn_a) - 1);

			if (!copy_from_kernel_nofault(fn_a, (const void *)(uintptr_t)buf, cp))
				fn_a[cp] = '\0';
		}
	}
	if (!fn_a[0]) {
		size_t i;

		for (i = 0; i < sizeof(fn_a) - 1; i++) {
			char c = 0;

			if (copy_from_kernel_nofault(&c, (const char *)routine_arg + i, 1) || !c)
				break;
			fn_a[i] = c;
		}
		fn_a[i] = '\0';
	}
	if (!fn_a[0])
		return NULL;
	if (mod_name && gb_utf16_to_ascii(mod_name, mod_a, sizeof(mod_a)) > 0)
		fn = gb_resolve_nt_export(mod_a, fn_a, NULL);
	else
		fn = gb_lookup_ntoskrnl_symbol(fn_a);
	if (unlikely(gb_trace_nt || (gb_trace_session && !fn)))
		pr_info("glassbone[trace]: MmGetSystemRoutineAddressEx('%s'!%s) -> %px%s\n",
			mod_a, fn_a, fn, fn ? "" : " [MISSING]");
	return fn;
}

static NTSTATUS NTAPI nt_MmMapViewInSystemSpace(PVOID sec, PVOID *mapped_base, PSIZE_T view_sz)
{
	NTSTATUS st = gb_section_map_system(sec, mapped_base, view_sz);

	if (NT_SUCCESS(st) && mapped_base && view_sz)
		gb_trace_vmalloc_event("MmMapViewInSystemSpace", *mapped_base, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSystemSpace(size=%llu) -> %08x\n",
				    view_sz ? (unsigned long long)*view_sz : 0ULL, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewInSystemSpace(PVOID mapped_base)
{
	gb_trace_vmalloc_event("MmUnmapViewInSystemSpace", mapped_base, 0,
			       0, __builtin_return_address(0));
	return gb_section_unmap_system(mapped_base);
}

static void NTAPI nt_MmLockPagableSectionByHandle(PVOID handle)
{
	(void)handle;
}

static SIZE_T NTAPI nt_MmSizeOfMdl(PVOID base, SIZE_T len)
{
	uintptr_t start = (uintptr_t)base & ~(uintptr_t)(PAGE_SIZE - 1);
	uintptr_t end = ((uintptr_t)base + len + PAGE_SIZE - 1) & ~(uintptr_t)(PAGE_SIZE - 1);
	SIZE_T npages = (end > start) ? ((end - start) / PAGE_SIZE) : 1;

	return sizeof(MDL) + npages * sizeof(ULONG_PTR);
}

static void NTAPI nt_MmInitializeMdl(PMDL mdl, PVOID base, SIZE_T len)
{
	if (!mdl)
		return;
	memset(mdl, 0, sizeof(*mdl));
	mdl->Size = (int16_t)nt_MmSizeOfMdl(base, len);
	mdl->StartVa = (PVOID)((uintptr_t)base & ~(uintptr_t)(PAGE_SIZE - 1));
	mdl->ByteOffset = (ULONG)((uintptr_t)base & (PAGE_SIZE - 1));
	mdl->ByteCount = (ULONG)len;
	mdl->MappedSystemVa = base;
}

static PMDL NTAPI nt_MmCreateMdl(PMDL mem_desc, PVOID base, SIZE_T len)
{
	if (mem_desc) {
		nt_MmInitializeMdl(mem_desc, base, len);
		return mem_desc;
	}
	return nt_IoAllocateMdl(base, (ULONG)len, 0, 0, NULL);
}

static PVOID NTAPI nt_MmMapLockedPages(PMDL mdl, KPROCESSOR_MODE mode)
{
	return nt_MmMapLockedPagesSpecifyCache(mdl, mode, 1, NULL, 0, 16);
}

static void NTAPI nt_MmProbeAndLockProcessPages(PMDL mdl, PEPROCESS proc,
						KPROCESSOR_MODE mode, ULONG op)
{
	gb_mdl_probe_and_lock_for_process(mdl, proc, mode, op);
}

static ULONG NTAPI nt_MmFlushImageSection(PVOID sec_ptrs, ULONG flush_type)
{
	(void)sec_ptrs;
	(void)flush_type;
	return 1;
}

static ULONG NTAPI nt_MmCanFileBeTruncated(PVOID sec_ptrs, PLARGE_INTEGER new_sz)
{
	(void)sec_ptrs;
	(void)new_sz;
	return 1;
}

static ULONG NTAPI nt_MmForceSectionClosed(PVOID sec_ptrs, BOOLEAN delay_close)
{
	(void)sec_ptrs;
	(void)delay_close;
	return 1;
}

static NTSTATUS NTAPI nt_RtlInitUnicodeStringEx(PUNICODE_STRING dst, const WCHAR *src)
{
	SIZE_T n;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return STATUS_SUCCESS;
	}
	n = nt_wcslen(src);
	if (n >= 0x7FFFU)
		return STATUS_NAME_TOO_LONG;
	dst->Buffer = (WCHAR *)src;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlValidSid(PVOID sid)
{
	const u8 *s = (const u8 *)sid;

	return (s && s[0] == 1 && s[1] <= 15) ? 1 : 0;
}

static ULONG NTAPI nt_RtlValidSecurityDescriptor(PVOID sd)
{
	const u8 *s = (const u8 *)sd;

	return (s && s[0] == 1) ? 1 : 0;
}

static bool gb_valid_sid_within(const u8 *sid, u32 room)
{
	return room >= 8U && sid[0] == 1 && sid[1] <= 15 && room >= 8U + sid[1] * 4U;
}

static bool gb_valid_acl_within(const u8 *acl, u32 room)
{
	return room >= 8U && acl[0] >= 2 && acl[0] <= 4 && *(const u16 *)(acl + 2) >= 8U && *(const u16 *)(acl + 2) <= room;
}

/* A descriptor in one piece of @length bytes, with the parts that @required (SECURITY_INFORMATION) names */
static BOOLEAN NTAPI nt_RtlValidRelativeSecurityDescriptor(PVOID sd, ULONG length, ULONG required)
{
	const u8 *s = sd;
	const u32 *at = sd;
	u16 control;

	if (!s || length < 20U || s[0] != 1)
		return false;
	control = *(const u16 *)(s + 2);
	if (!(control & 0x8000U)) /* SE_SELF_RELATIVE */
		return false;
	if (at[1] ? at[1] >= length || !gb_valid_sid_within(s + at[1], length - at[1]) : required & 1U)
		return false;
	if (at[2] ? at[2] >= length || !gb_valid_sid_within(s + at[2], length - at[2]) : required & 2U)
		return false;
	/* A list that is said to be there and is not lets everybody in. */
	if ((control & 0x0010U) && at[3] && (at[3] >= length || !gb_valid_acl_within(s + at[3], length - at[3])))
		return false;
	return !((control & 0x0004U) && at[4] && (at[4] >= length || !gb_valid_acl_within(s + at[4], length - at[4])));
}

/*
 * The two SIDs of a capability: those for groups, S-1-5-32-..., and for app packages, S-1-15-3-1024-..., with the
 * SHA-256 of the name in capitals. The oldest capabilities have a number of their own in the second.
 */
static NTSTATUS NTAPI nt_RtlDeriveCapabilitySidsFromName(PUNICODE_STRING name, PVOID group, PVOID capability)
{
	static const char *const numbered[] = {
		"INTERNETCLIENT", "INTERNETCLIENTSERVER", "PRIVATENETWORKCLIENTSERVER", "PICTURESLIBRARY", "VIDEOSLIBRARY",
		"MUSICLIBRARY", "DOCUMENTSLIBRARY", "ENTERPRISEAUTHENTICATION", "SHAREDUSERCERTIFICATES", "REMOVABLESTORAGE",
		"APPOINTMENTS", "CONTACTS",
	};
	const u32 chars = name ? name->Length / sizeof(WCHAR) : 0;
	u8 hash[SHA256_DIGEST_SIZE], *sid;
	WCHAR *upper;
	u32 i, j;

	if (!chars || !name->Buffer || !group || !capability)
		return STATUS_INVALID_PARAMETER;
	upper = kmalloc_array(chars, sizeof(*upper), GFP_KERNEL);
	if (!upper)
		return STATUS_NO_MEMORY;
	for (i = 0; i < chars; i++)
		upper[i] = nt_RtlUpcaseUnicodeChar(name->Buffer[i]);
	sha256((const u8 *)upper, chars * sizeof(*upper), hash);

	sid = group;
	memcpy(sid, "\x01\x09\0\0\0\0\0\x05", 8);
	*(u32 *)(sid + 8) = 32U; /* SECURITY_BUILTIN_DOMAIN_RID */
	memcpy(sid + 12, hash, sizeof(hash));
	sid = capability;
	memcpy(sid, "\x01\x0a\0\0\0\0\0\x0f", 8);
	*(u32 *)(sid + 8) = 3U; /* SECURITY_CAPABILITY_BASE_RID */
	*(u32 *)(sid + 12) = 1024U; /* SECURITY_CAPABILITY_APP_RID */
	memcpy(sid + 16, hash, sizeof(hash));
	for (i = 0; i < ARRAY_SIZE(numbered); i++) {
		for (j = 0; j < chars && numbered[i][j] && upper[j] == (u8)numbered[i][j]; j++)
			;
		if (j == chars && !numbered[i][j]) {
			sid[1] = 2;
			*(u32 *)(sid + 12) = i + 1;
		}
	}
	kfree(upper);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlValidAcl(PVOID acl)
{
	const u8 *a = (const u8 *)acl;

	return (a && (a[0] == 2 || a[0] == 4)) ? 1 : 0;
}

static NTSTATUS NTAPI nt_RtlCopySid(ULONG dst_len, PVOID dst_sid, PVOID src_sid)
{
	ULONG need;

	if (!dst_sid || !src_sid || !nt_RtlValidSid(src_sid))
		return STATUS_INVALID_PARAMETER;
	need = 8U + (ULONG)((const u8 *)src_sid)[1] * 4U;
	if (dst_len < need)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst_sid, src_sid, need);
	return STATUS_SUCCESS;
}

static PUCHAR NTAPI nt_RtlSubAuthorityCountSid(PVOID sid)
{
	return sid ? ((PUCHAR)sid + 1) : NULL;
}

static NTSTATUS NTAPI nt_RtlSetOwnerSecurityDescriptor(PVOID raw_sd, PVOID owner, BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	sd->Owner = owner;
	if (defaulted)
		sd->Control |= SE_OWNER_DEFAULTED;
	else
		sd->Control &= ~SE_OWNER_DEFAULTED;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetGroupSecurityDescriptor(PVOID raw_sd, PVOID group, BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	sd->Group = group;
	if (defaulted)
		sd->Control |= SE_GROUP_DEFAULTED;
	else
		sd->Control &= ~SE_GROUP_DEFAULTED;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlCheckRegistryKey(ULONG rel_to, const WCHAR *path)
{
	(void)rel_to;
	(void)path;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlCreateRegistryKey(ULONG rel_to, const WCHAR *path)
{
	(void)rel_to;
	(void)path;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlDeleteRegistryValue(ULONG rel_to, const WCHAR *path, const WCHAR *val)
{
	(void)rel_to;
	(void)path;
	(void)val;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlIsNtDdiVersionAvailable(ULONG ver)
{
	return (ver <= 0x0A000010U) ? 1 : 0; /* NTDDI_WIN11_GE (24H2+) */
}

static ULONG NTAPI nt_RtlGetNtGlobalFlags(void)
{
	return 0;
}

static NTSTATUS NTAPI nt_RtlGetCompressionWorkSpaceSize(USHORT fmt_eng, PULONG comp_ws, PULONG frag_ws)
{
	(void)fmt_eng;
	if (comp_ws)
		*comp_ws = 4096;
	if (frag_ws)
		*frag_ws = 4096;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlDecompressBuffer(USHORT fmt, PUCHAR dst, ULONG dst_len,
					     const UCHAR *src, ULONG src_len, PULONG final_len)
{
	(void)fmt;
	(void)dst;
	(void)dst_len;
	(void)src;
	(void)src_len;
	if (final_len)
		*final_len = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_RtlDecompressBufferEx(USHORT fmt, PUCHAR dst, ULONG dst_len,
					       const UCHAR *src, ULONG src_len,
					       PULONG final_len, PVOID workspace)
{
	(void)workspace;
	return nt_RtlDecompressBuffer(fmt, dst, dst_len, src, src_len, final_len);
}

static char *NTAPI nt_RtlIpv4AddressToStringA(const u8 *addr, char *s)
{
	int n;

	if (!addr || !s)
		return s;
	n = snprintf(s, 16, "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
	return s + (n > 0 ? n : 0);
}

static WCHAR *NTAPI nt_RtlIpv4AddressToStringW(const u8 *addr, WCHAR *s)
{
	char tmp[16];
	int n;

	if (!addr || !s)
		return s;
	snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
	n = gb_ascii_to_utf16(tmp, s, 16);
	return s + (n > 0 ? n : 0);
}

static int gb_format_ipv6_ascii(const u8 *addr, char *out, size_t cap)
{
	u16 w[8];
	int i, best_base = -1, best_len = 0, cur_base = -1, cur_len = 0;
	int pos = 0;

	for (i = 0; i < 8; i++)
		w[i] = (u16)((u16)addr[i * 2] * 256U + (u16)addr[i * 2 + 1]);

	/* RFC 5952 IPv4-mapped (::ffff:a.b.c.d) & IPv4-compatible (::a.b.c.d) */
	if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0xFFFFU)
		return snprintf(out, cap, "::ffff:%u.%u.%u.%u",
				addr[12], addr[13], addr[14], addr[15]);
	if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0 &&
	    (w[6] != 0 || (w[7] != 0 && w[7] != 1)))
		return snprintf(out, cap, "::%u.%u.%u.%u",
				addr[12], addr[13], addr[14], addr[15]);

	/* Find longest contiguous run of >= 2 zero 16-bit groups (leftmost wins ties). */
	for (i = 0; i < 8; i++) {
		if (w[i] == 0) {
			if (cur_base < 0) {
				cur_base = i;
				cur_len = 1;
			} else {
				cur_len++;
			}
			if (cur_len >= 2 && cur_len > best_len) {
				best_base = cur_base;
				best_len = cur_len;
			}
		} else {
			cur_base = -1;
			cur_len = 0;
		}
	}

	for (i = 0; i < 8; ) {
		if (i == best_base) {
			pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, "::");
			i += best_len;
			continue;
		}
		if (i > 0 && !(best_base >= 0 && i == best_base + best_len))
			pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, ":");
		pos += snprintf(out + pos, cap > (size_t)pos ? cap - (size_t)pos : 0, "%x", w[i]);
		i++;
	}
	return pos;
}

static char *NTAPI nt_RtlIpv6AddressToStringA(const u8 *addr, char *s)
{
	int n;

	if (!addr || !s)
		return s;
	n = gb_format_ipv6_ascii(addr, s, 46);
	return s + (n > 0 ? n : 0);
}

static WCHAR *NTAPI nt_RtlIpv6AddressToStringW(const u8 *addr, WCHAR *s)
{
	char tmp[46];
	int n;

	if (!addr || !s)
		return s;
	gb_format_ipv6_ascii(addr, tmp, sizeof(tmp));
	n = gb_ascii_to_utf16(tmp, s, 46);
	return s + (n > 0 ? n : 0);
}

static NTSTATUS NTAPI nt_RtlIpv4StringToAddressA(const char *s, BOOLEAN strict,
						 const char **term, u8 *addr)
{
	unsigned int a, b, c, d;

	(void)strict;
	if (!s || !addr)
		return STATUS_INVALID_PARAMETER;
	if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
	    a > 255 || b > 255 || c > 255 || d > 255)
		return STATUS_INVALID_PARAMETER;
	addr[0] = (u8)a;
	addr[1] = (u8)b;
	addr[2] = (u8)c;
	addr[3] = (u8)d;
	if (term)
		*term = s + strlen(s);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlIpv4StringToAddressW(const WCHAR *s, BOOLEAN strict,
						 const WCHAR **term, u8 *addr)
{
	char tmp[32];
	size_t i = 0;
	NTSTATUS st;

	if (!s || !addr)
		return STATUS_INVALID_PARAMETER;
	while (i + 1 < sizeof(tmp) && s[i] && s[i] < 128) {
		tmp[i] = (char)s[i];
		i++;
	}
	tmp[i] = '\0';
	st = nt_RtlIpv4StringToAddressA(tmp, strict, NULL, addr);
	if (NT_SUCCESS(st) && term)
		*term = s + i;
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryVolumeInformationFile(HANDLE file_h, PIO_STATUS_BLOCK iosb,
						      PVOID fs_info, ULONG len, ULONG info_class)
{
	ULONG written = 0;
	NTSTATUS st = STATUS_SUCCESS;

	(void)file_h;
	if (!fs_info)
		return STATUS_INVALID_PARAMETER;

	memset(fs_info, 0, len);
	switch (info_class) {
	case 4: /* FileFsDeviceInformation */
		if (len < 8) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		*(ULONG *)((u8 *)fs_info + 0) = 7U;    /* FILE_DEVICE_DISK */
		*(ULONG *)((u8 *)fs_info + 4) = 0x20U; /* FILE_DEVICE_IS_MOUNTED */
		written = 8;
		break;
	case 5: { /* FileFsAttributeInformation */
		static const WCHAR ntfs_w[4] = { 'N', 'T', 'F', 'S' };

		if (len < 12) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		*(ULONG *)((u8 *)fs_info + 0) = 0x0003000FU; /* CASE_PRESERVED | UNICODE | ACLS */
		*(LONG *)((u8 *)fs_info + 4) = 255;
		*(ULONG *)((u8 *)fs_info + 8) = sizeof(ntfs_w);
		if (len >= 12 + sizeof(ntfs_w)) {
			memcpy((u8 *)fs_info + 12, ntfs_w, sizeof(ntfs_w));
			written = 12 + sizeof(ntfs_w);
		} else {
			written = 12;
		}
		break;
	}
	default:
		written = len;
		break;
	}

	if (iosb) {
		iosb->Status = st;
		iosb->Information = written;
	}
	return st;
}

static NTSTATUS NTAPI nt_ZwSetSecurityObject(HANDLE handle, ULONG sec_info, PVOID sd)
{
	(void)handle;
	(void)sec_info;
	(void)sd;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetEvent(HANDLE ev_h, PLONG prev_state)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(ev_h, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	{
		LONG prev = nt_KeSetEvent((PKEVENT)obj, 0, 0);

		if (prev_state)
			*prev_state = prev;
	}
	nt_ObfDereferenceObject(obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwResetEvent(HANDLE ev_h, PLONG prev_state)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(ev_h, 0, NULL, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	{
		LONG prev = nt_KeResetEvent((PKEVENT)obj);

		if (prev_state)
			*prev_state = prev;
	}
	nt_ObfDereferenceObject(obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwClearEvent(HANDLE ev_h)
{
	return nt_ZwResetEvent(ev_h, NULL);
}

static NTSTATUS NTAPI nt_ZwOpenEvent(PHANDLE ev_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!ev_h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*ev_h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_event_type, &obj);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_nt)) {
			char nbuf[128];

			gb_utf16_to_ascii(oa->ObjectName, nbuf, sizeof(nbuf));
			pr_info("glassbone[trace]: ZwOpenEvent('%s', root=%px) failed: 0x%08x\n",
				nbuf, oa->RootDirectory, (u32)st);
		}
		return st;
	}
	st = gb_ob_create_handle(obj, access ? access : 0x001F0003U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, ev_h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwFlushVirtualMemory(HANDLE proc_h, PVOID *base, PSIZE_T sz,
					      PIO_STATUS_BLOCK iosb)
{
	(void)proc_h;
	(void)base;
	(void)sz;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwFlushInstructionCache(HANDLE proc_h, PVOID base, SIZE_T len)
{
	(void)proc_h;
	(void)base;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryPerformanceCounter(PLARGE_INTEGER counter, PLARGE_INTEGER freq)
{
	LARGE_INTEGER f = { 0 };
	LARGE_INTEGER c = nt_KeQueryPerformanceCounter(&f);

	if (counter)
		*counter = c;
	if (freq)
		*freq = f;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQuerySystemTime(PLARGE_INTEGER sys_time)
{
	if (!sys_time)
		return STATUS_INVALID_PARAMETER;
	nt_KeQuerySystemTimePrecise(sys_time);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetInformationProcess(HANDLE proc_h, ULONG info_class,
						 PVOID info, ULONG len)
{
	(void)proc_h;
	(void)info_class;
	(void)info;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetInformationThread(HANDLE th_h, ULONG info_class,
						PVOID info, ULONG len)
{
	(void)th_h;
	(void)info_class;
	(void)info;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwGetContextThread(HANDLE th_h, PVOID ctx)
{
	(void)th_h;
	(void)ctx;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwSetContextThread(HANDLE th_h, PVOID ctx)
{
	(void)th_h;
	(void)ctx;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwSuspendThread(HANDLE th_h, PULONG prev_cnt)
{
	(void)th_h;
	if (prev_cnt)
		*prev_cnt = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwResumeThread(HANDLE th_h, PULONG prev_cnt)
{
	(void)th_h;
	if (prev_cnt)
		*prev_cnt = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwTerminateThread(HANDLE th_h, NTSTATUS exit_status)
{
	(void)th_h;
	(void)exit_status;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateDirectoryObject(PHANDLE dir_h, ACCESS_MASK access,
						 POBJECT_ATTRIBUTES oa)
{
	NTSTATUS st = gb_ob_create_directory_kernel(dir_h, access, oa);

	if (unlikely(gb_trace_nt) && oa && oa->ObjectName) {
		char nbuf[128];

		gb_utf16_to_ascii(oa->ObjectName, nbuf, sizeof(nbuf));
		pr_info("glassbone[trace]: ZwCreateDirectoryObject(root=%px '%s') -> 0x%08x h=%px\n",
			oa->RootDirectory, nbuf, (u32)st, dir_h ? *dir_h : NULL);
	}
	return st;
}

static u8 gb_power_display_off;

static void gb_pdc_po_cb_dump_ptr(unsigned int idx, const char *label, u64 ptr)
{
	u32 d[16] = { };
	char txt[65];
	unsigned int j;

	if (!ptr || !gb_is_kernel_va((unsigned long)ptr))
		return;
	if (copy_from_kernel_nofault(d, (const void *)(uintptr_t)ptr, sizeof(d)))
		return;
	for (j = 0; j < 64; j++) {
		u8 b = ((const u8 *)d)[j];

		txt[j] = (b >= 0x20 && b <= 0x7e) ? (char)b : '.';
	}
	txt[64] = '\0';
	pr_info("glassbone[pdc-cb]: slot=%u %s(0x%llx)=%08x %08x %08x %08x %08x %08x %08x %08x | %08x %08x %08x %08x %08x %08x %08x %08x '%s'\n",
		idx, label, ptr,
		d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
		d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15], txt);
}

/*
 * Session trace: pdc.sys hands the Po PDC callbacks pointers into its own
 * image (e.g. slot 12 a0, a 1-byte global). Remember those image-resident
 * arguments so later trace points (the \PdcPort connection reject, PDC
 * invocations) can show whether that pdc.sys state ever changes.
 */
#define GB_PDC_WATCH_MAX   8U
#define GB_PDC_WATCH_BYTES 16U
#define GB_PDC_PORT_MESSAGE_LEN 0x28U  /* x64 PORT_MESSAGE header */
#define GB_PDC_INV_BODY_MAX     0x400U /* bounded copy of an invocation message body */
#define GB_PDC_CB_ARGS     6U /* a4/a5 are the caller's stack slots, maybe unused */

/* POWER_INFORMATION_LEVEL PowerInformationInternal and the
 * POWER_INFORMATION_LEVEL_INTERNAL sub-levels used below (phnt ntpoapi.h). */
#define GB_PWR_INFORMATION_INTERNAL          87U
#define GB_PWR_INT_REAPPLY_BRIGHTNESS        0x02U
#define GB_PWR_INT_SLEEPSTUDY_HELPER_BLOCK   0x3fU
#define GB_PWR_INT_PDC_AGENT_SESSION_QUERY   0x61U

struct gb_pdc_watch {
	u64 ptr;
	u8 slot;
	u8 arg;
};

static struct gb_pdc_watch gb_pdc_watches[GB_PDC_WATCH_MAX];
static unsigned int gb_pdc_watch_count;
static DEFINE_SPINLOCK(gb_pdc_watch_lock);

static void gb_pdc_watch_add(unsigned int idx, unsigned int arg, u64 ptr)
{
	unsigned long flags;
	unsigned int i;

	if (!ptr || !gb_is_kernel_va((unsigned long)ptr) ||
	    !gb_host_find_image_base_for_ptr((PVOID)(uintptr_t)ptr))
		return;
	spin_lock_irqsave(&gb_pdc_watch_lock, flags);
	for (i = 0; i < gb_pdc_watch_count; i++) {
		if (gb_pdc_watches[i].ptr == ptr)
			break;
	}
	if (i == gb_pdc_watch_count && i < GB_PDC_WATCH_MAX) {
		gb_pdc_watches[i].ptr = ptr;
		gb_pdc_watches[i].slot = (u8)idx;
		gb_pdc_watches[i].arg = (u8)arg;
		gb_pdc_watch_count++;
	}
	spin_unlock_irqrestore(&gb_pdc_watch_lock, flags);
}

void gb_pdc_trace_watch(const char *tag)
{
	struct gb_pdc_watch w[GB_PDC_WATCH_MAX];
	unsigned long flags;
	unsigned int n, i;

	spin_lock_irqsave(&gb_pdc_watch_lock, flags);
	n = gb_pdc_watch_count;
	memcpy(w, gb_pdc_watches, sizeof(w));
	spin_unlock_irqrestore(&gb_pdc_watch_lock, flags);
	if (!n) {
		pr_info("glassbone[pdc-cb]: watch@%s: no image-resident callback arguments\n", tag);
		return;
	}
	for (i = 0; i < n; i++) {
		u8 b[GB_PDC_WATCH_BYTES] = { };
		char mod[32] = "?";
		unsigned long rva = 0;

		(void)gb_host_describe_ptr((PVOID)(uintptr_t)w[i].ptr, mod, sizeof(mod), &rva);
		if (copy_from_kernel_nofault(b, (const void *)(uintptr_t)w[i].ptr, sizeof(b))) {
			pr_info("glassbone[pdc-cb]: watch@%s slot=%u a%u=%s+0x%lx unreadable\n",
				tag, w[i].slot, w[i].arg, mod, rva);
			continue;
		}
		pr_info("glassbone[pdc-cb]: watch@%s slot=%u a%u=%s+0x%lx = %*ph\n",
			tag, w[i].slot, w[i].arg, mod, rva, (int)sizeof(b), b);
	}
}

static void gb_pdc_po_cb_trace(unsigned int idx, u64 a0, u64 a1, u64 a2, u64 a3,
			       u64 a4, u64 a5)
{
	u64 args[GB_PDC_CB_ARGS] = { a0, a1, a2, a3, a4, a5 };
	unsigned int i;

	pr_info("glassbone[pdc-cb]: slot=%u comm=%s pid=%d a0=0x%llx a1=0x%llx a2=0x%llx a3=0x%llx stk4=0x%llx stk5=0x%llx\n",
		idx, current->comm, task_pid_vnr(current), a0, a1, a2, a3, a4, a5);
	for (i = 0; i < GB_PDC_CB_ARGS; i++)
		gb_pdc_watch_add(idx, i, args[i]);
	for (i = 0; i < 4; i++) {
		u32 d[8] = { };

		if (args[i] && gb_is_kernel_va((unsigned long)args[i]) &&
		    !copy_from_kernel_nofault(d, (const void *)(uintptr_t)args[i], sizeof(d))) {
			pr_info("glassbone[pdc-cb]: slot=%u *a%u=%08x %08x %08x %08x %08x %08x %08x %08x\n",
				idx, i, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
		}
	}
	if (idx == 1U || idx == 17U) {
		if (a3 && gb_is_kernel_va((unsigned long)a3)) {
			gb_pdc_po_cb_dump_ptr(idx, "a3+00", a3);
			gb_pdc_po_cb_dump_ptr(idx, "a3+40", a3 + 64);
		}
	}
	if (idx == 12U) {
		u64 p = 0;

		if (a1 && gb_is_kernel_va((unsigned long)a1) &&
		    !copy_from_kernel_nofault(&p, (const void *)(uintptr_t)a1, sizeof(p)))
			gb_pdc_po_cb_dump_ptr(idx, "**a1", p);
		if (a3 && gb_is_kernel_va((unsigned long)a3) &&
		    !copy_from_kernel_nofault(&p, (const void *)(uintptr_t)(a3 + 16), sizeof(p)))
			gb_pdc_po_cb_dump_ptr(idx, "*(a3+16)", p);
	}
}

#define GB_PDC_CB_DECL(idx) \
static NTSTATUS NTAPI gb_pdc_po_cb_##idx(u64 a0, u64 a1, u64 a2, u64 a3, \
					   u64 a4, u64 a5) \
{ \
	if (unlikely(gb_trace_session || gb_trace_nt)) \
		gb_pdc_po_cb_trace((unsigned int)(idx), a0, a1, a2, a3, a4, a5); \
	return STATUS_SUCCESS; \
}

GB_PDC_CB_DECL(0)  GB_PDC_CB_DECL(1)  GB_PDC_CB_DECL(2)  GB_PDC_CB_DECL(3)
GB_PDC_CB_DECL(4)  GB_PDC_CB_DECL(5)  GB_PDC_CB_DECL(6)  GB_PDC_CB_DECL(7)
GB_PDC_CB_DECL(8)  GB_PDC_CB_DECL(9)  GB_PDC_CB_DECL(10) GB_PDC_CB_DECL(11)
GB_PDC_CB_DECL(12) GB_PDC_CB_DECL(13) GB_PDC_CB_DECL(14) GB_PDC_CB_DECL(15)
GB_PDC_CB_DECL(16) GB_PDC_CB_DECL(17) GB_PDC_CB_DECL(18) GB_PDC_CB_DECL(19)
GB_PDC_CB_DECL(20)

static void * const gb_pdc_po_callbacks[21] = {
	(void *)gb_pdc_po_cb_0,  (void *)gb_pdc_po_cb_1,  (void *)gb_pdc_po_cb_2,
	(void *)gb_pdc_po_cb_3,  (void *)gb_pdc_po_cb_4,  (void *)gb_pdc_po_cb_5,
	(void *)gb_pdc_po_cb_6,  (void *)gb_pdc_po_cb_7,  (void *)gb_pdc_po_cb_8,
	(void *)gb_pdc_po_cb_9,  (void *)gb_pdc_po_cb_10, (void *)gb_pdc_po_cb_11,
	(void *)gb_pdc_po_cb_12, (void *)gb_pdc_po_cb_13, (void *)gb_pdc_po_cb_14,
	(void *)gb_pdc_po_cb_15, (void *)gb_pdc_po_cb_16, (void *)gb_pdc_po_cb_17,
	(void *)gb_pdc_po_cb_18, (void *)gb_pdc_po_cb_19, (void *)gb_pdc_po_cb_20,
};

static NTSTATUS NTAPI nt_ZwPowerInformation(ULONG level, PVOID in_buf, ULONG in_len,
					    PVOID out_buf, ULONG out_len)
{
	if (unlikely(gb_trace_session)) {
		u32 w0 = (in_buf && in_len >= 4) ? *(const u32 *)in_buf : 0;
		u32 w1 = (in_buf && in_len >= 8) ? *((const u32 *)in_buf + 1) : 0;

		pr_info_ratelimited("glassbone[pwr]: ZwPowerInformation(level=%u comm=%s pid=%d in=%u out=%u w0=0x%x w1=0x%x)\n",
			level, current->comm, task_pid_vnr(current), in_len, out_len, w0, w1);
	}
	if (out_buf && out_len > 0)
		memset(out_buf, 0, out_len);
	/*
	 * POWER_INFORMATION_LEVEL 4 (SystemPowerCapabilities):
	 * Match Win11 SDK SYSTEM_POWER_CAPABILITIES (76 bytes, S3 desktop, AoAc=0).
	 */
	if (level == 4) {
		u8 *cap = out_buf;
		u32 rtc_wake = 4U, min_wake = 4U, low_lat = 1U;

		if (!out_buf || out_len < 76U)
			return STATUS_BUFFER_TOO_SMALL;
		cap[0] = 1; /* PowerButtonPresent */
		cap[1] = 1; /* SleepButtonPresent */
		cap[5] = 1; /* SystemS3 */
		cap[7] = 1; /* SystemS5 */
		cap[9] = 1; /* FullWake */
		memcpy(cap + 64, &rtc_wake, sizeof(rtc_wake));
		memcpy(cap + 68, &min_wake, sizeof(min_wake));
		memcpy(cap + 72, &low_lat, sizeof(low_lat));
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 5 (SystemBatteryState): AcOnLine = 1.
	 */
	if (level == 5) {
		if (!out_buf || out_len < 32U)
			return STATUS_BUFFER_TOO_SMALL;
		((u8 *)out_buf)[0] = 1;
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 29 (SystemVideoState):
	 * Returns MONITOR_DISPLAY_STATE (1 = PowerMonitorOn).
	 */
	if (level == 29) {
		if (!out_buf || out_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out_buf = 1U; /* PowerMonitorOn */
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 75 (PlatformRole): PlatformRoleDesktop = 1.
	 */
	if (level == 75) {
		if (!out_buf || out_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out_buf = 1U;
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 62 (SessionConnectNotification):
	 * Trace full payload for PDC / session diagnostics.
	 */
	if (level == 62) {
		if (unlikely(gb_trace_session && in_buf && in_len > 0)) {
			static atomic_t l62_logs = ATOMIC_INIT(0);
			u32 w[10] = { };
			size_t cp = min_t(size_t, in_len, sizeof(w));

			memcpy(w, in_buf, cp);
			if (atomic_inc_return(&l62_logs) <= 20)
				pr_info("glassbone[pwr]: ZwPowerInformation(62) comm=%s pid=%d in=%u out=%u w=%08x %08x %08x %08x %08x %08x %08x %08x %08x %08x\n",
					current->comm, task_pid_vnr(current), in_len, out_len,
					w[0], w[1], w[2], w[3], w[4],
					w[5], w[6], w[7], w[8], w[9]);
		}
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 67 (0x43, PdcInvocation):
	 * pdc.sys registers its PDC_INVOCATION table (Operation == 0) and receives
	 * the kernel Power Manager's PDC_INVOCATION_CALLBACKS table (up to 21
	 * NTAPI function pointers in out_buf).
	 */
	if (level == 67) {
		u32 op = (in_buf && in_len >= sizeof(u32)) ? *(const u32 *)in_buf : 0;

		if (unlikely((gb_trace_session || gb_trace_nt) && in_buf && in_len >= 72)) {
			const u64 *q = (const u64 *)in_buf;
			size_t nq = in_len / sizeof(u64);

			pr_info("glassbone[pwr]: PdcInvocation op=%u in=%u out=%u q1=%llx q2=%llx q3=%llx q4=%llx q5=%llx q6=%llx q7=%llx q8=%llx\n",
				op, in_len, out_len, q[1], q[2], q[3], q[4],
				q[5], q[6], q[7], q[8]);
			if (nq >= 28) {
				PVOID pdc_base = gb_host_find_image_base_for_ptr((PVOID)(uintptr_t)q[1]);

				pr_info("glassbone[pwr]: PdcInvocation op=%u q9..18=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
					op, q[9], q[10], q[11], q[12], q[13],
					q[14], q[15], q[16], q[17], q[18]);
				pr_info("glassbone[pwr]: PdcInvocation op=%u q19..27=%llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
					op, q[19], q[20], q[21], q[22], q[23],
					q[24], q[25], q[26], q[27]);
				if (op == 0 && pdc_base) {
					u64 b = (u64)(uintptr_t)pdc_base;

					pr_info("glassbone[pwr]: PdcInvocation base=%px rva1..14=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
						pdc_base,
						q[1] > b ? q[1] - b : 0ULL, q[2] > b ? q[2] - b : 0ULL,
						q[3] > b ? q[3] - b : 0ULL, q[4] > b ? q[4] - b : 0ULL,
						q[5] > b ? q[5] - b : 0ULL, q[6] > b ? q[6] - b : 0ULL,
						q[7] > b ? q[7] - b : 0ULL, q[8] > b ? q[8] - b : 0ULL,
						q[9] > b ? q[9] - b : 0ULL, q[10] > b ? q[10] - b : 0ULL,
						q[11] > b ? q[11] - b : 0ULL, q[12] > b ? q[12] - b : 0ULL,
						q[13] > b ? q[13] - b : 0ULL, q[14] > b ? q[14] - b : 0ULL);
					pr_info("glassbone[pwr]: PdcInvocation base=%px rva15..27=%llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx %llx\n",
						pdc_base,
						q[15] > b ? q[15] - b : 0ULL, q[16] > b ? q[16] - b : 0ULL,
						q[17] > b ? q[17] - b : 0ULL, q[18] > b ? q[18] - b : 0ULL,
						q[19] > b ? q[19] - b : 0ULL, q[20] > b ? q[20] - b : 0ULL,
						q[21] > b ? q[21] - b : 0ULL, q[22] > b ? q[22] - b : 0ULL,
						q[23] > b ? q[23] - b : 0ULL, q[24] > b ? q[24] - b : 0ULL,
						q[25] > b ? q[25] - b : 0ULL, q[26] > b ? q[26] - b : 0ULL,
						q[27] > b ? q[27] - b : 0ULL);
				}
			}
			if (op != 0) {
				size_t i;

				for (i = 1; i <= 4 && i < nq; i++) {
					u32 d[8] = { };

					if (q[i] && gb_is_kernel_va((unsigned long)q[i]) &&
					    !copy_from_kernel_nofault(d, (const void *)(uintptr_t)q[i], sizeof(d))) {
						pr_info("glassbone[pwr]: PdcInvocation op=%u *q%zu=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, i, d[0], d[1], d[2], d[3],
							d[4], d[5], d[6], d[7]);
					}
				}
				if (q[1] && gb_is_kernel_va((unsigned long)q[1])) {
					u32 p1[24] = { };
					u16 body_len = 0;
					u8 *body = kmalloc(GB_PDC_INV_BODY_MAX, GFP_KERNEL);

					/* Whole PORT_MESSAGE body, comparable with the
					 * kconnreq dump of a \PdcPort client. */
					if (body && !copy_from_kernel_nofault(&body_len, (const void *)(uintptr_t)q[1],
									      sizeof(body_len))) {
						size_t n = min_t(size_t, body_len, GB_PDC_INV_BODY_MAX);

						if (!copy_from_kernel_nofault(body, (const u8 *)(uintptr_t)q[1] +
									      GB_PDC_PORT_MESSAGE_LEN, n))
							gb_alpc_trace_nonzero("pdcinv-q1", op, body, n);
					}
					kfree(body);
					gb_pdc_trace_watch("pdcinv");
					if (!copy_from_kernel_nofault(p1, (const u8 *)(uintptr_t)q[1] + 0x28, sizeof(p1))) {
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+28=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[0], p1[1], p1[2], p1[3], p1[4], p1[5], p1[6], p1[7]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+48=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[8], p1[9], p1[10], p1[11], p1[12], p1[13], p1[14], p1[15]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q1+68=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p1[16], p1[17], p1[18], p1[19], p1[20], p1[21], p1[22], p1[23]);
					}
				}
				if (q[2] && gb_is_kernel_va((unsigned long)q[2])) {
					u8 raw[128] = { };
					char asc[129];
					const u32 *p2 = (const u32 *)raw;

					if (!copy_from_kernel_nofault(raw, (const void *)(uintptr_t)q[2], sizeof(raw))) {
						size_t k;

						for (k = 0; k < 128; k++)
							asc[k] = (raw[k] >= 0x20 && raw[k] <= 0x7E) ? (char)raw[k] : '.';
						asc[128] = '\0';
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+00=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[0], p2[1], p2[2], p2[3], p2[4], p2[5], p2[6], p2[7]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+20=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[8], p2[9], p2[10], p2[11], p2[12], p2[13], p2[14], p2[15]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+40=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[16], p2[17], p2[18], p2[19], p2[20], p2[21], p2[22], p2[23]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2+60=%08x %08x %08x %08x %08x %08x %08x %08x\n",
							op, p2[24], p2[25], p2[26], p2[27], p2[28], p2[29], p2[30], p2[31]);
						pr_info("glassbone[pwr]: PdcInvocation op=%u q2_asc='%s'\n", op, asc);
					}
				}
			}
		}
		if (op == 0 && out_buf && out_len >= sizeof(u64)) {
			size_t n = min_t(size_t, out_len / sizeof(u64),
					 ARRAY_SIZE(gb_pdc_po_callbacks));
			size_t i;

			for (i = 0; i < n; i++)
				((u64 *)out_buf)[i] = (u64)(uintptr_t)gb_pdc_po_callbacks[i];
		}
		return STATUS_SUCCESS;
	}
	/*
	 * POWER_INFORMATION_LEVEL 87 (0x57, PowerInformationInternal). The input
	 * starts with POWER_INFORMATION_INTERNAL_HEADER { InternalType; Version; }
	 * (8 bytes); InternalType is a POWER_INFORMATION_LEVEL_INTERNAL value
	 * (public phnt ntpoapi.h numbering). Handled sub-levels:
	 * - ReapplyBrightnessSettings (0x02): no output, a pure notification.
	 * - PdcAgentSessionQuery (0x61): out BOOLEAN, FALSE (out_buf is zeroed).
	 * Everything else reports STATUS_NOT_SUPPORTED instead of fabricating
	 * output. Notably QuerySleepStudyHelperRoutineBlock (0x3f, issued by
	 * pdc.sys DriverEntry with in=8/out=8) returns
	 * POWER_INTERNAL_QUERY_SLEEPSTUDY_HELPER_ROUTINE_BLOCK_OUTPUT
	 * { PVOID HelperRoutineBlock; }: a pointer to an ntoskrnl SleepStudy
	 * routine table whose layout is not public, so a NULL or invented table
	 * would be a guess. pdc.sys tolerates the failure (it goes on to register
	 * with PdcInvocation and create \PdcPort).
	 */
	if (level == GB_PWR_INFORMATION_INTERNAL) {
		u32 w[4] = { };
		u32 sub;
		NTSTATUS st = STATUS_NOT_SUPPORTED;

		if (in_buf && in_len > 0)
			memcpy(w, in_buf, min_t(size_t, in_len, sizeof(w)));
		sub = w[0];
		if ((sub == GB_PWR_INT_REAPPLY_BRIGHTNESS && out_len == 0U) ||
		    (sub == GB_PWR_INT_PDC_AGENT_SESSION_QUERY &&
		     out_len == sizeof(BOOLEAN)))
			st = STATUS_SUCCESS;
		if (unlikely(gb_trace_session))
			pr_info("glassbone[pwr]: ZwPowerInformation(level=87 comm=%s pid=%d sub=0x%x%s in=%u out=%u w=%08x %08x %08x %08x) -> 0x%08x\n",
				current->comm, task_pid_vnr(current), sub,
				sub == GB_PWR_INT_SLEEPSTUDY_HELPER_BLOCK ?
				" QuerySleepStudyHelperRoutineBlock" : "",
				in_len, out_len, w[0], w[1], w[2], w[3], (u32)st);
		else if (!NT_SUCCESS(st))
			pr_info_ratelimited("glassbone: ZwPowerInformation(level=87 sub=0x%x in=%u out=%u) -> 0x%08x\n",
					    sub, in_len, out_len, (u32)st);
		return st;
	}
	/*
	 * POWER_INFORMATION_LEVEL 41 (0x29, Win32kPowerInitialize / SessionPowerInit):
	 * win32kbase.sys expects a 0x40-byte output block whose +0x08 qword is a
	 * PBOOLEAN indicating whether the session display is powered off, and +0x18
	 * dword is the power source (1 = AC).
	 */
	if (level == 41 && out_buf) {
		if (out_len >= 16)
			*(u64 *)((u8 *)out_buf + 8) = (u64)(uintptr_t)&gb_power_display_off;
		if (out_len >= 0x1c)
			*(u32 *)((u8 *)out_buf + 0x18) = 1;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryDefaultLocale(BOOLEAN user_profile, PULONG locale_id)
{
	(void)user_profile;
	if (locale_id)
		*locale_id = 0x0409U; /* en-US */
	return STATUS_SUCCESS;
}

static LONG NTAPI nt_KeReadStateMutex(PVOID mutex)
{
	return mutex ? gb_ke_read_state(&((PKMUTANT)mutex)->Header) : 1;
}

static LONG NTAPI nt_KeReadStateSemaphore(PVOID sem)
{
	return sem ? gb_ke_read_state(&((PKSEMAPHORE)sem)->Header) : 0;
}

static LONG NTAPI nt_KeQueryPriorityThread(PETHREAD thread)
{
	if (!thread)
		return 8;
	return (LONG)READ_ONCE(*(s8 *)gb_ps_field(thread, gb_ps_layout.kthread_priority));
}

static LONG NTAPI nt_KeSetBasePriorityThread(PETHREAD thread, LONG inc)
{
	s32 old = 0;

	gb_ps_set_thread_priority_delta(thread, inc, &old);
	return old;
}

static USHORT NTAPI nt_KeGetCurrentNodeNumber(void)
{
	return 0;
}

static USHORT NTAPI nt_KeQueryHighestNodeNumber(void)
{
	return 0;
}

static NTSTATUS NTAPI nt_KeSaveExtendedProcessorState(ULONGLONG feature_mask, PVOID save_state)
{
	(void)feature_mask;
	if (save_state)
		memset(save_state, 0, 32);
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeRestoreExtendedProcessorState(PVOID save_state)
{
	(void)save_state;
}

static NTSTATUS NTAPI nt_KeSaveFloatingPointState(PVOID save_buf)
{
	if (save_buf)
		memset(save_buf, 0, 32);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeRestoreFloatingPointState(PVOID save_buf)
{
	(void)save_buf;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeExpandKernelStackAndCalloutEx(void *callout, PVOID param,
							 SIZE_T size, BOOLEAN wait, PVOID ctx)
{
	(void)size;
	(void)wait;
	(void)ctx;
	if (!callout)
		return STATUS_INVALID_PARAMETER;
	gb_win64_call1(callout, (u64)(uintptr_t)param);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeExpandKernelStackAndCallout(void *callout, PVOID param, SIZE_T size)
{
	return nt_KeExpandKernelStackAndCalloutEx(callout, param, size, 1, NULL);
}

static void NTAPI nt_KeSetTargetProcessorDpc(PKDPC dpc, CCHAR num)
{
	(void)dpc;
	(void)num;
}

static NTSTATUS NTAPI nt_KeSetTargetProcessorDpcEx(PKDPC dpc, PVOID proc_num)
{
	(void)dpc;
	(void)proc_num;
	return STATUS_SUCCESS;
}

static void NTAPI nt_KeSetImportanceDpc(PKDPC dpc, ULONG imp)
{
	(void)dpc;
	(void)imp;
}

static ULONG NTAPI nt_KeRemoveQueueDpc(PKDPC dpc)
{
	struct gb_dpc_work_item *item;
	unsigned long flags;
	ULONG removed = 0;

	if (!dpc)
		return 0;
	spin_lock_irqsave(&gb_dpc_lock, flags);
	if (dpc->DpcData) {
		list_for_each_entry(item, &gb_dpc_pending, node) {
			if (item == dpc->DpcData) {
				item->cancelled = true;
				list_del_init(&item->node);
				dpc->DpcData = NULL;
				removed = 1;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&gb_dpc_lock, flags);
	return removed;
}

static PVOID NTAPI nt_KeRegisterProcessorChangeCallback(PVOID fn, PVOID ctx, ULONG flags)
{
	(void)ctx;
	(void)flags;
	return fn ? fn : (PVOID)(uintptr_t)1;
}

static void NTAPI nt_KeDeregisterProcessorChangeCallback(PVOID handle)
{
	(void)handle;
}

static NTSTATUS NTAPI nt_KeQueryDpcWatchdogInformation(PVOID info)
{
	if (info)
		memset(info, 0, 20);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_KdRefreshDebuggerNotPresent(void)
{
	return 1;
}

/* ---------------- Handle Table, Kernel Lists, Security, ETW, Power & AuxKlib ---------------- */

static ULONG NTAPI nt_ExEnumHandleTable(PVOID handle_table, void *enum_proc,
					  PVOID enum_param, PHANDLE out_handle)
{
	(void)handle_table;
	(void)enum_proc;
	(void)enum_param;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: ExEnumHandleTable(ht=%px)\n", handle_table);
	if (out_handle)
		*out_handle = NULL;
	return 0;
}

static PVOID NTAPI nt_ExMapHandleToPointer(PVOID handle_table, HANDLE handle)
{
	(void)handle_table;
	(void)handle;
	return NULL;
}

static void NTAPI nt_ExUnlockHandleTableEntry(PVOID handle_table, PVOID entry)
{
	(void)handle_table;
	(void)entry;
}

static ULONG NTAPI nt_ExDestroyHandle(PVOID handle_table, HANDLE handle, PVOID entry)
{
	(void)handle_table;
	(void)handle;
	(void)entry;
	return 0;
}

static void NTAPI nt_ExSweepHandleTable(PVOID handle_table, void *enum_proc, PVOID ctx)
{
	(void)handle_table;
	(void)enum_proc;
	(void)ctx;
}

static u8 gb_ssdt_table[64];
static u8 gb_ssdt_shadow_table[64];
static LIST_ENTRY gb_ps_loaded_module_list = {
	&gb_ps_loaded_module_list, &gb_ps_loaded_module_list
};
static u8 gb_ps_loaded_module_res[128];
static LIST_ENTRY gb_ps_active_process_head = {
	&gb_ps_active_process_head, &gb_ps_active_process_head
};
static ULONG gb_key_obj_type_val     = 0x4B455954U;
static PVOID gb_cm_key_obj_type      = &gb_key_obj_type_val;
static BOOLEAN gb_kd_entered_debugger;
static BOOLEAN gb_kd_pitch_debugger = 1;

static ULONG NTAPI nt_KeInvalidateAllCaches(void)
{
	return 1;
}

static NTSTATUS NTAPI nt_SeCreateAccessState(PVOID access_state, PVOID aux_data,
					     ACCESS_MASK desired, PVOID generic_map)
{
	struct gb_access_state *as = access_state;
	const u32 *gm = generic_map;
	ACCESS_MASK mapped = desired;

	BUILD_BUG_ON(sizeof(struct gb_access_state) != 0xa0);
	if (!as)
		return STATUS_SUCCESS;
	memset(as, 0, sizeof(*as));
	gb_se_capture_subject_context(&as->subject_ctx);
	as->original_desired_access = desired;
	if (gm) {
		if (mapped & 0x80000000U)
			mapped |= gm[0];
		if (mapped & 0x40000000U)
			mapped |= gm[1];
		if (mapped & 0x20000000U)
			mapped |= gm[2];
		if (mapped & 0x10000000U)
			mapped |= gm[3];
		mapped &= 0x0FFFFFFFU;
		if (aux_data) {
			memset(aux_data, 0, 0x20);
			memcpy((u8 *)aux_data + 0x08, gm, sizeof(struct gb_generic_mapping));
		}
	}
	as->remaining_desired_access = mapped;
	as->aux_data = aux_data;
	return STATUS_SUCCESS;
}

static void NTAPI nt_SeDeleteAccessState(PVOID access_state)
{
	struct gb_access_state *as = access_state;

	if (as)
		gb_se_release_subject_context(&as->subject_ctx);
}

static NTSTATUS NTAPI nt_SeCaptureSecurityDescriptor(PVOID in_sd, KPROCESSOR_MODE req_mode,
						     ULONG pool_type, BOOLEAN force_capture,
						     PVOID *out_sd)
{
	(void)req_mode;
	(void)pool_type;
	(void)force_capture;
	if (!out_sd)
		return STATUS_INVALID_PARAMETER;
	*out_sd = in_sd;
	return STATUS_SUCCESS;
}

static void NTAPI nt_SeReleaseSecurityDescriptor(PVOID cap_sd, KPROCESSOR_MODE req_mode,
						 BOOLEAN force_capture)
{
	(void)cap_sd;
	(void)req_mode;
	(void)force_capture;
}

static ULONG NTAPI nt_SeAccessCheck(PVOID sd, PVOID subj_ctx, BOOLEAN locked,
				      ACCESS_MASK desired, ACCESS_MASK prev_granted,
				      PVOID *privs, PVOID generic_map, KPROCESSOR_MODE mode,
				      ACCESS_MASK *granted, NTSTATUS *status)
{
	BOOLEAN ok = gb_se_access_check_kernel(sd, subj_ctx, locked, desired, prev_granted, privs,
					       generic_map, (u8)mode, granted, status);

	if (unlikely(gb_trace_session && !ok)) {
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSeAccessCheck denied desired=0x%x prev=0x%x mode=%u st=0x%08x caller=%px+0x%lx\n",
				(u32)desired, (u32)prev_granted, (u32)mode,
				status ? (u32)*status : 0U, img,
				img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
		else
			pr_info_ratelimited("glassbone[se]: SeAccessCheck denied desired=0x%x mode=%u st=0x%08x\n",
					    (u32)desired, (u32)mode, status ? (u32)*status : 0U);
	}
	return ok;
}

static void NTAPI nt_SeLockSubjectContext(PVOID subj_ctx)
{
	(void)subj_ctx;
}

static void NTAPI nt_SeUnlockSubjectContext(PVOID subj_ctx)
{
	(void)subj_ctx;
}

static NTSTATUS NTAPI nt_SeAssignSecurity(PVOID parent_sd, PVOID explicit_sd, PVOID *new_sd,
					  BOOLEAN is_dir, PVOID subj_ctx, PVOID generic_map,
					  ULONG pool_type)
{
	(void)parent_sd;
	(void)explicit_sd;
	(void)is_dir;
	(void)subj_ctx;
	(void)generic_map;
	(void)pool_type;
	if (new_sd)
		*new_sd = gb_pool_alloc_common(40, 0x64536553U, true);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_SeAssignSecurityEx(PVOID parent_sd, PVOID explicit_sd, PVOID *new_sd,
					    PVOID obj_type, BOOLEAN is_dir, ULONG auto_inh,
					    PVOID subj_ctx, PVOID generic_map, ULONG pool_type)
{
	(void)obj_type;
	(void)auto_inh;
	return nt_SeAssignSecurity(parent_sd, explicit_sd, new_sd, is_dir,
				   subj_ctx, generic_map, pool_type);
}

static NTSTATUS NTAPI nt_SeDeassignSecurity(PVOID *sd)
{
	if (sd && *sd) {
		nt_ExFreePool(*sd);
		*sd = NULL;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlGetCallersAddress(PVOID *caller, PVOID *callers_caller)
{
	if (caller)
		*caller = NULL;
	if (callers_caller)
		*callers_caller = NULL;
}

static NTSTATUS NTAPI nt_KdDisableDebugger(void)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KdEnableDebugger(void)
{
	return STATUS_SUCCESS;
}

/*
 * Power Setting Notification Callbacks (PoRegisterPowerSettingCallback /
 * PoUnregisterPowerSettingCallback). Per Windows NT (PopDispatchPowerSettingCallbacks),
 * registration queues the initial setting notification asynchronously onto a
 * system worker thread at PASSIVE_LEVEL so we never deadlock on caller locks.
 */
struct gb_po_setting_reg {
	struct list_head            list;
	struct work_struct          init_work;
	struct gb_driver_activity  *init_activity;
	struct task_struct         *running_task;
	GUID                        guid;
	const char                 *name;
	PVOID                       cb_fn;
	PVOID                       ctx;
	u8                          init_val[16];
	u32                         init_len;
	bool                        cancelled;
	bool                        free_deferred;
};

struct gb_po_cb_call {
	PVOID       cb_fn;
	const GUID *guid;
	PVOID       val;
	ULONG       len;
	PVOID       ctx;
};

struct gb_po_setting_def {
	GUID        guid;
	const char *name;
	u32         len;
	u32         u32_val;
	const GUID *guid_val;
};

static DEFINE_SPINLOCK(gb_po_setting_lock);
static LIST_HEAD(gb_po_setting_regs);

static const GUID gb_guid_typical_power_savings = {
	0x381B4222U, 0xF694U, 0x41F0U, { 0x96, 0x85, 0xFF, 0x5B, 0xB2, 0x60, 0xDF, 0x2E }
};

static const struct gb_po_setting_def gb_po_setting_defs[] = {
	/* GUID_ACDC_POWER_SOURCE -> PoAc (0) */
	{ { 0x5D3E9A59U, 0xE9D5U, 0x4B00U, { 0xA6, 0xBD, 0xFF, 0x34, 0xFF, 0x51, 0x65, 0x48 } },
	  "GUID_ACDC_POWER_SOURCE", 4U, 0U, NULL },
	/* GUID_BATTERY_PERCENTAGE_REMAINING -> 100 */
	{ { 0xA7AD8041U, 0xB45AU, 0x4CAEU, { 0x87, 0xA3, 0xEE, 0xCB, 0xB4, 0x68, 0xA9, 0xE1 } },
	  "GUID_BATTERY_PERCENTAGE_REMAINING", 4U, 100U, NULL },
	/* GUID_BATTERY_COUNT -> 0 */
	{ { 0x7D263F15U, 0xFCA4U, 0x49E5U, { 0x85, 0x4B, 0xA9, 0xF2, 0xBF, 0xBD, 0x5C, 0x24 } },
	  "GUID_BATTERY_COUNT", 4U, 0U, NULL },
	/* GUID_MONITOR_POWER_ON -> 1 (on) */
	{ { 0x02731015U, 0x4510U, 0x4526U, { 0x99, 0xE6, 0xE5, 0xA1, 0x7E, 0xBD, 0x1A, 0xEA } },
	  "GUID_MONITOR_POWER_ON", 4U, 1U, NULL },
	/* GUID_CONSOLE_DISPLAY_STATE -> PowerMonitorOn (1) */
	{ { 0x6FE69556U, 0x704AU, 0x47A0U, { 0x8F, 0x24, 0xC2, 0x8D, 0x93, 0x6F, 0xDA, 0x47 } },
	  "GUID_CONSOLE_DISPLAY_STATE", 4U, 1U, NULL },
	/* GUID_SESSION_DISPLAY_STATUS -> PowerMonitorOn (1) */
	{ { 0x2B84C20EU, 0xAD23U, 0x4DDFU, { 0x93, 0xDB, 0x05, 0xFF, 0xBD, 0x7E, 0xFC, 0xA5 } },
	  "GUID_SESSION_DISPLAY_STATUS", 4U, 1U, NULL },
	/* GUID_SESSION_USER_PRESENCE -> PowerUserPresent (0) */
	{ { 0x3C0F4548U, 0xC03FU, 0x4C4DU, { 0xB9, 0xF2, 0x23, 0x7E, 0xDE, 0x68, 0x63, 0x76 } },
	  "GUID_SESSION_USER_PRESENCE", 4U, 0U, NULL },
	/* GUID_GLOBAL_USER_PRESENCE -> PowerUserPresent (0) */
	{ { 0x786E8A1DU, 0xB427U, 0x4344U, { 0x92, 0x07, 0x09, 0xE7, 0x0B, 0xDC, 0xBE, 0xA9 } },
	  "GUID_GLOBAL_USER_PRESENCE", 4U, 0U, NULL },
	/* GUID_LIDSWITCH_STATE_CHANGE -> 1 (open) */
	{ { 0xBA3E0F4DU, 0xB817U, 0x4094U, { 0xA2, 0xD1, 0xD5, 0x63, 0x79, 0xE6, 0xA0, 0xF3 } },
	  "GUID_LIDSWITCH_STATE_CHANGE", 4U, 1U, NULL },
	/* GUID_POWER_SAVING_STATUS -> 0 (off) */
	{ { 0xE00958C0U, 0xC213U, 0x4ACEU, { 0xAC, 0x77, 0xFE, 0xCC, 0xED, 0x2E, 0xEE, 0xA5 } },
	  "GUID_POWER_SAVING_STATUS", 4U, 0U, NULL },
	/* GUID_ENERGY_SAVER_STATUS -> ENERGY_SAVER_OFF (0) */
	{ { 0x550E8400U, 0xE29BU, 0x41D4U, { 0xA7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00, 0x00 } },
	  "GUID_ENERGY_SAVER_STATUS", 4U, 0U, NULL },
	/* GUID_SYSTEM_AWAYMODE -> 0 */
	{ { 0x98A7F580U, 0x01F7U, 0x48AAU, { 0x9C, 0x0F, 0x44, 0x35, 0x2C, 0x29, 0xE5, 0xC0 } },
	  "GUID_SYSTEM_AWAYMODE", 4U, 0U, NULL },
	/* GUID_ALLOW_AWAYMODE -> 0 */
	{ { 0x25DFA149U, 0x5DD1U, 0x4736U, { 0xB5, 0xAB, 0xE8, 0xA3, 0x7B, 0x5B, 0x81, 0x87 } },
	  "GUID_ALLOW_AWAYMODE", 4U, 0U, NULL },
	/* GUID_ALLOW_STANDBY_STATES -> 1 */
	{ { 0xABFC2519U, 0x3608U, 0x4C2AU, { 0x94, 0xEA, 0x17, 0x1B, 0x0E, 0xD5, 0x46, 0xAB } },
	  "GUID_ALLOW_STANDBY_STATES", 4U, 1U, NULL },
	/* GUID_ALLOW_SYSTEM_REQUIRED -> 1 */
	{ { 0xA4B195F5U, 0x8225U, 0x47D8U, { 0x80, 0x12, 0x9D, 0x41, 0x36, 0x97, 0x86, 0xE2 } },
	  "GUID_ALLOW_SYSTEM_REQUIRED", 4U, 1U, NULL },
	/* GUID_ALLOW_DISPLAY_REQUIRED -> 1 */
	{ { 0xA9CEB8DAU, 0xCD46U, 0x44FBU, { 0xA9, 0x8B, 0x02, 0xAF, 0x69, 0xDE, 0x46, 0x23 } },
	  "GUID_ALLOW_DISPLAY_REQUIRED", 4U, 1U, NULL },
	/* GUID_IDLE_BACKGROUND_TASK -> 0 */
	{ { 0x515C31D8U, 0xF734U, 0x163DU, { 0xA0, 0xFD, 0x11, 0xA0, 0x8C, 0x91, 0xE8, 0xF1 } },
	  "GUID_IDLE_BACKGROUND_TASK", 4U, 0U, NULL },
	/* GUID_POWERSCHEME_PERSONALITY -> GUID_TYPICAL_POWER_SAVINGS */
	{ { 0x245D8541U, 0x3943U, 0x4422U, { 0xB0, 0x25, 0x13, 0xA7, 0x84, 0xF6, 0x79, 0xB7 } },
	  "GUID_POWERSCHEME_PERSONALITY", 16U, 0U, &gb_guid_typical_power_savings },
	/* GUID_ACTIVE_POWERSCHEME -> GUID_TYPICAL_POWER_SAVINGS */
	{ { 0x31F9F286U, 0x5084U, 0x42FEU, { 0xB7, 0x20, 0x2B, 0x02, 0x64, 0x99, 0x37, 0x63 } },
	  "GUID_ACTIVE_POWERSCHEME", 16U, 0U, &gb_guid_typical_power_savings },
	/* GUID_EXECUTION_REQUIRED_REQUEST_TIMEOUT -> -1 (never deactivated) */
	{ { 0x3166BC41U, 0x7E98U, 0x4E03U, { 0xB3, 0x4E, 0xEC, 0x0F, 0x5F, 0x2B, 0x21, 0x8E } },
	  "GUID_EXECUTION_REQUIRED_REQUEST_TIMEOUT", 4U, 0xFFFFFFFFU, NULL },
	/* GUID_STANDBY_TIMEOUT -> 0 */
	{ { 0x29F6C1DBU, 0x86DAU, 0x48C5U, { 0x9F, 0xDB, 0xF2, 0xB6, 0x7B, 0x1F, 0x44, 0xDA } },
	  "GUID_STANDBY_TIMEOUT", 4U, 0U, NULL },
	/* GUID_VIDEO_POWERDOWN_TIMEOUT -> 0 */
	{ { 0x3C0BC021U, 0xC8A8U, 0x4E07U, { 0xA9, 0x73, 0x6B, 0x14, 0xCB, 0xCB, 0x2B, 0x7E } },
	  "GUID_VIDEO_POWERDOWN_TIMEOUT", 4U, 0U, NULL },
	/* GUID_DEEP_SLEEP_ENABLED -> 0 */
	{ { 0xD502F7EEU, 0x1DC7U, 0x4EFDU, { 0xA5, 0x5D, 0xF0, 0x4B, 0x6F, 0x5C, 0x05, 0x45 } },
	  "GUID_DEEP_SLEEP_ENABLED", 4U, 0U, NULL },
	/* GUID_MIXED_REALITY_MODE -> 0 */
	{ { 0x1E626B4EU, 0xCF04U, 0x4F8DU, { 0x9C, 0xC7, 0xC9, 0x7C, 0x5B, 0x0F, 0x23, 0x91 } },
	  "GUID_MIXED_REALITY_MODE", 4U, 0U, NULL },
	/* GUID_SPR_ACTIVE_SESSION_CHANGE -> 1 */
	{ { 0x0E24CE38U, 0xC393U, 0x4742U, { 0xBD, 0xB1, 0x74, 0x4F, 0x4B, 0x9E, 0xE0, 0x8E } },
	  "GUID_SPR_ACTIVE_SESSION_CHANGE", 4U, 1U, NULL },
	/* GUID_POWERBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SHUTDOWN (6) */
	{ { 0x7648EFA3U, 0xDD9CU, 0x4E3EU, { 0xB5, 0x66, 0x50, 0xF9, 0x29, 0x38, 0x62, 0x80 } },
	  "GUID_POWERBUTTON_ACTION", 4U, 6U, NULL },
	/* GUID_SLEEPBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0x96996BC0U, 0xAD50U, 0x47ECU, { 0x92, 0x3B, 0x6F, 0x41, 0x87, 0x4D, 0xD9, 0xEB } },
	  "GUID_SLEEPBUTTON_ACTION", 4U, 2U, NULL },
	/* GUID_USERINTERFACEBUTTON_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0xA7066653U, 0x8D6CU, 0x40A8U, { 0x91, 0x0E, 0xA1, 0xF5, 0x4B, 0x84, 0xC7, 0xE5 } },
	  "GUID_USERINTERFACEBUTTON_ACTION", 4U, 2U, NULL },
	/* GUID_LIDCLOSE_ACTION -> POWERBUTTON_ACTION_VALUE_SLEEP (2) */
	{ { 0x5CA83367U, 0x6E45U, 0x459FU, { 0xA2, 0x7B, 0x47, 0x6B, 0x1D, 0x01, 0xC9, 0x36 } },
	  "GUID_LIDCLOSE_ACTION", 4U, 2U, NULL },
	/* GUID_LIDOPEN_POWERSTATE -> 1 (turn on display) */
	{ { 0x99FF10E7U, 0x23B1U, 0x4C07U, { 0xA9, 0xD1, 0x5C, 0x32, 0x06, 0xD7, 0x41, 0xB4 } },
	  "GUID_LIDOPEN_POWERSTATE", 4U, 1U, NULL },
};

static u64 NTAPI gb_po_cb_trampoline(u64 a1, u64 a2)
{
	struct gb_po_cb_call *c = (struct gb_po_cb_call *)(uintptr_t)a1;

	(void)a2;
	return gb_win64_call4(c->cb_fn,
			      (u64)(uintptr_t)c->guid,
			      (u64)(uintptr_t)c->val,
			      (u64)c->len,
			      (u64)(uintptr_t)c->ctx);
}

static void gb_po_setting_init_work_fn(struct work_struct *w)
{
	struct gb_po_setting_reg *reg = container_of(w, struct gb_po_setting_reg, init_work);
	struct gb_driver_activity *act = xchg(&reg->init_activity, NULL);
	struct gb_driver_scope scope;
	NTSTATUS init_st = STATUS_SUCCESS;
	const char *name;
	PVOID cb_fn;

	if (!act)
		return;
	if (gb_ke_is_unloading() || READ_ONCE(reg->cancelled)) {
		gb_driver_activity_put(act);
		return;
	}
	if (gb_driver_activity_enter(&scope, act)) {
		struct gb_po_cb_call call;
		GUID guid_copy = reg->guid;
		u8 val_copy[16];

		name = reg->name ? reg->name : "unknown";
		cb_fn = reg->cb_fn;
		memcpy(val_copy, reg->init_val, sizeof(val_copy));
		call.cb_fn = cb_fn;
		call.guid = &guid_copy;
		call.val = val_copy;
		call.len = reg->init_len;
		call.ctx = reg->ctx;

		WRITE_ONCE(reg->running_task, current);
		init_st = (NTSTATUS)gb_win64_call2_catch((void *)gb_po_cb_trampoline,
							 (u64)(uintptr_t)&call, 0);
		WRITE_ONCE(reg->running_task, NULL);
		gb_driver_scope_leave(&scope);

		if (unlikely(gb_trace_session || gb_trace_nt))
			pr_info("glassbone[po]: PoSetting init cb name=%s cb=%px -> 0x%08x\n",
				name, cb_fn, (u32)init_st);
	}
	if (READ_ONCE(reg->free_deferred))
		kfree(reg);
}

static void gb_po_setting_exit(void)
{
	struct gb_po_setting_reg *reg, *tmp;
	LIST_HEAD(dead);
	unsigned long flags;

	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_splice_init(&gb_po_setting_regs, &dead);
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);

	list_for_each_entry_safe(reg, tmp, &dead, list) {
		struct gb_driver_activity *act;

		list_del(&reg->list);
		WRITE_ONCE(reg->cancelled, true);
		cancel_work_sync(&reg->init_work);
		act = xchg(&reg->init_activity, NULL);
		if (act)
			gb_driver_activity_put(act);
		kfree(reg);
	}
}

static NTSTATUS NTAPI nt_PoRegisterPowerSettingCallback(PDEVICE_OBJECT dev, PVOID setting_guid,
							PVOID cb_fn, PVOID ctx, PVOID *handle)
{
	struct gb_po_setting_reg *reg;
	const struct gb_po_setting_def *def = NULL;
	const GUID *g = (const GUID *)setting_guid;
	unsigned long flags;
	size_t i;
	bool queued = false;

	(void)dev;
	if (!setting_guid || !cb_fn)
		return STATUS_INVALID_PARAMETER;

	reg = kzalloc(sizeof(*reg), GFP_KERNEL);
	if (!reg)
		return STATUS_INSUFFICIENT_RESOURCES;
	INIT_WORK(&reg->init_work, gb_po_setting_init_work_fn);
	reg->guid = *g;
	reg->cb_fn = cb_fn;
	reg->ctx = ctx;

	for (i = 0; i < ARRAY_SIZE(gb_po_setting_defs); i++) {
		if (memcmp(&gb_po_setting_defs[i].guid, g, sizeof(GUID)) == 0) {
			def = &gb_po_setting_defs[i];
			break;
		}
	}
	if (def) {
		reg->name = def->name;
		reg->init_len = def->len;
		if (def->guid_val)
			memcpy(reg->init_val, def->guid_val, sizeof(GUID));
		else
			memcpy(reg->init_val, &def->u32_val, sizeof(u32));
	}

	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_add_tail(&reg->list, &gb_po_setting_regs);
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);

	if (handle)
		*handle = reg;

	if (def && gb_work_wq) {
		struct gb_driver_activity *act;

		act = gb_driver_activity_get(__builtin_return_address(0), cb_fn);
		if (act) {
			reg->init_activity = act;
			if (queue_work(gb_work_wq, &reg->init_work)) {
				queued = true;
			} else {
				act = xchg(&reg->init_activity, NULL);
				if (act)
					gb_driver_activity_put(act);
			}
		}
	}

	if (unlikely(gb_trace_session || gb_trace_nt))
		pr_info("glassbone[po]: PoRegisterPowerSettingCallback comm=%s guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x name=%s cb=%px queued=%d\n",
			current->comm, g->Data1, g->Data2, g->Data3,
			g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
			g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
			def ? def->name : "unknown", cb_fn, queued ? 1 : 0);

	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PoUnregisterPowerSettingCallback(PVOID handle)
{
	struct gb_po_setting_reg *reg, *tmp, *victim = NULL;
	struct gb_driver_activity *act;
	unsigned long flags;

	if (!handle)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&gb_po_setting_lock, flags);
	list_for_each_entry_safe(reg, tmp, &gb_po_setting_regs, list) {
		if (reg == (struct gb_po_setting_reg *)handle) {
			list_del(&reg->list);
			victim = reg;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_po_setting_lock, flags);
	if (!victim)
		return STATUS_SUCCESS;

	WRITE_ONCE(victim->cancelled, true);
	if (READ_ONCE(victim->running_task) == current) {
		WRITE_ONCE(victim->free_deferred, true);
		return STATUS_SUCCESS;
	}
	cancel_work_sync(&victim->init_work);
	act = xchg(&victim->init_activity, NULL);
	if (act)
		gb_driver_activity_put(act);
	kfree(victim);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_EtwEventEnabled(ULONGLONG reg_handle, PVOID ev_desc)
{
	(void)reg_handle;
	(void)ev_desc;
	return 0;
}

static ULONG NTAPI nt_EtwProviderEnabled(ULONGLONG reg_handle, UCHAR level, ULONGLONG keyword)
{
	(void)reg_handle;
	(void)level;
	(void)keyword;
	return 0;
}

static NTSTATUS NTAPI nt_WmiQueryTraceInformation(ULONG info_class, PVOID info, ULONG len,
						   PULONG req_len, PVOID buf)
{
	(void)info_class;
	(void)buf;
	if (req_len)
		*req_len = 0;
	if (info && len > 0)
		memset(info, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_WmiTraceMessage(ULONGLONG logger, ULONG flags, PVOID guid, USHORT num, ...)
{
	(void)logger;
	(void)flags;
	(void)guid;
	(void)num;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_WmiTraceMessageVa(ULONGLONG logger, ULONG flags, PVOID guid, USHORT num,
					   __builtin_ms_va_list ap)
{
	(void)logger;
	(void)flags;
	(void)guid;
	(void)num;
	(void)ap;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_AuxKlibInitialize(void)
{
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_AuxKlibQueryModuleInformation(PULONG buf_sz, ULONG elem_sz, PVOID buf)
{
	(void)elem_sz;
	(void)buf;
	if (buf_sz)
		*buf_sz = 0;
	return STATUS_SUCCESS;
}

/* ---------------- Section Mapping, Extended Ob/Ps/Io/Ke/Ex/Rtl/Zw/Hal APIs ---------------- */

static NTSTATUS NTAPI nt_MmMapViewOfSection(PVOID sec_obj, PEPROCESS proc, PVOID *base_addr,
					    ULONG_PTR zero_bits, SIZE_T commit_sz,
					    PLARGE_INTEGER sec_off, PSIZE_T view_sz,
					    ULONG inherit_disp, ULONG alloc_type, ULONG prot)
{
	NTSTATUS st;

	(void)commit_sz;
	(void)inherit_disp;
	(void)alloc_type;
	st = gb_section_map_process(sec_obj, proc, base_addr, zero_bits,
				    sec_off, view_sz, prot);
	if (NT_SUCCESS(st) && base_addr && view_sz)
		gb_trace_vmalloc_event("MmMapViewOfSection", *base_addr, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_nt || (gb_trace_session && !NT_SUCCESS(st))))
		pr_info("glassbone[trace]: MmMapViewOfSection(target=%u session=%u size=%zu) -> 0x%08x\n",
			proc ? (u32)(uintptr_t)gb_ps_process_id(proc) : 0,
			proc ? gb_ps_process_session_id(proc) : 0,
			NT_SUCCESS(st) && view_sz ? (size_t)*view_sz : 0, (u32)st);
	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewOfSection(PEPROCESS proc, PVOID base_addr)
{
	return gb_section_unmap_process(proc, base_addr);
}

/* SEC_PARTITION_OWNER_HANDLE: instead of a file it is a memory partition that is to pay. There is only one. */
#define GB_SEC_PARTITION_OWNER 0x00040000U

static atomic_t gb_trace_mm_csec_cnt = ATOMIC_INIT(0);

static NTSTATUS NTAPI nt_MmCreateSection(PVOID *sec_obj, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					 PLARGE_INTEGER max_sz, ULONG page_prot, ULONG alloc_attrs,
					 HANDLE file_h, PVOID file_obj)
{
	struct file *filp = NULL;
	bool is_dir = false;
	NTSTATUS st;

	(void)access;
	(void)oa;
	if (!sec_obj)
		return STATUS_INVALID_PARAMETER;
	if (alloc_attrs & GB_SEC_PARTITION_OWNER) {
		alloc_attrs &= ~GB_SEC_PARTITION_OWNER;
		file_h = NULL;
		file_obj = NULL;
	}
	if (file_h) {
		filp = gb_file_ref_filp(file_h, &is_dir);
		if (!filp && !is_dir) {
			struct gb_khandle_entry *fent;
			unsigned long flags;

			spin_lock_irqsave(&gb_khandle_lock, flags);
			fent = gb_khandle_find_locked(file_h);
			if (fent && fent->kind == GB_KHND_FILE && fent->filp)
				filp = get_file(fent->filp);
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
		}
		if (is_dir || !filp) {
			if (filp)
				fput(filp);
			return (NTSTATUS)0xC0000020L; /* STATUS_INVALID_FILE_FOR_SECTION */
		}
	} else if (file_obj) {
		filp = gb_file_ref_object_filp(file_obj, &is_dir);
		if (!filp && !is_dir) {
			struct gb_khandle_entry *ke;
			unsigned long flags;

			spin_lock_irqsave(&gb_khandle_lock, flags);
			list_for_each_entry(ke, &gb_khandles, list) {
				if (ke->kind == GB_KHND_FILE && (PVOID)ke->filp == file_obj) {
					filp = get_file(ke->filp);
					break;
				}
			}
			spin_unlock_irqrestore(&gb_khandle_lock, flags);
		}
		if (is_dir || !filp) {
			if (filp)
				fput(filp);
			return (NTSTATUS)0xC0000020L; /* STATUS_INVALID_FILE_FOR_SECTION */
		}
	}
	st = gb_section_create_kernel(sec_obj, max_sz ? (u64)max_sz->QuadPart : 0,
				      page_prot, alloc_attrs, filp);
	if (unlikely(gb_trace_nt) ||
	    (unlikely(gb_trace_session) && (file_h || file_obj) &&
	     atomic_inc_return(&gb_trace_mm_csec_cnt) <= 128)) {
		PEPROCESS proc = gb_ps_current_process();

		pr_info("glassbone[session]: MmCreateSection sid=%u pid=%d file_h=%px file_obj=%px filp=%px sz=%llu prot=0x%x attrs=0x%x -> 0x%08x sec=%px\n",
			proc ? gb_ps_process_session_id(proc) : 0, task_tgid_vnr(current),
			file_h, file_obj, filp,
			max_sz ? (unsigned long long)max_sz->QuadPart : 0ULL,
			page_prot, alloc_attrs, (u32)st,
			sec_obj ? *sec_obj : NULL);
	}
	if (filp)
		fput(filp);
	return st;
}

static NTSTATUS NTAPI nt_MmMapViewInSessionSpace(PVOID sec, PVOID *mapped_base, PSIZE_T view_sz)
{
	NTSTATUS st = gb_section_map_system(sec, mapped_base, view_sz);

	if (NT_SUCCESS(st) && mapped_base && view_sz)
		gb_trace_vmalloc_event("MmMapViewInSessionSpace", *mapped_base, (u64)*view_sz,
				       0, __builtin_return_address(0));
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: MmMapViewInSessionSpace(size=%llu) -> %08x\n",
				    view_sz ? (unsigned long long)*view_sz : 0ULL, (u32)st);
	return st;
}

static NTSTATUS NTAPI nt_MmUnmapViewInSessionSpace(PVOID mapped_base)
{
	gb_trace_vmalloc_event("MmUnmapViewInSessionSpace", mapped_base, 0,
			       0, __builtin_return_address(0));
	return gb_section_unmap_system(mapped_base);
}

static ULONG NTAPI nt_MmIsThisAnNtAsSystem(void)
{
	return 0;
}

static ULONG NTAPI nt_MmIsVerifierEnabled(PULONG flags)
{
	if (flags)
		*flags = 0;
	return 0;
}

static ULONG NTAPI nt_MmIsDriverVerifying(PDRIVER_OBJECT drv)
{
	(void)drv;
	return 0;
}

static ULONG NTAPI nt_MmIsDriverVerifyingByAddress(PVOID addr)
{
	(void)addr;
	return 0;
}

static PVOID NTAPI nt_MmAllocateMappingAddress(SIZE_T num_bytes, ULONG tag)
{
	return gb_pool_alloc_impl(num_bytes ? num_bytes : PAGE_SIZE, tag, true,
				  __builtin_return_address(0));
}

static void NTAPI nt_MmFreeMappingAddress(PVOID base, ULONG tag)
{
	(void)tag;
	nt_ExFreePool(base);
}

static PVOID NTAPI nt_MmMapLockedPagesWithReservedMapping(PVOID map_addr, ULONG tag,
							  PMDL mdl, ULONG cache_type)
{
	(void)tag;
	(void)cache_type;
	if (mdl && mdl->MappedSystemVa)
		return mdl->MappedSystemVa;
	return map_addr;
}

static void NTAPI nt_MmUnmapReservedMapping(PVOID base, ULONG tag, PMDL mdl)
{
	(void)base;
	(void)tag;
	(void)mdl;
}

static NTSTATUS NTAPI nt_MmProtectDriverSection(PVOID addr, SIZE_T size, ULONG flags)
{
	(void)addr;
	(void)size;
	(void)flags;
	return STATUS_SUCCESS;
}

static PEPROCESS NTAPI nt_PsGetNextProcess(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static PETHREAD NTAPI nt_PsGetNextProcessThread(PEPROCESS proc, PETHREAD thread)
{
	(void)proc;
	(void)thread;
	return NULL;
}

static PVOID NTAPI nt_PsGetProcessJob(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static PVOID NTAPI nt_PsGetProcessWin32Process(PEPROCESS proc)
{
	if (!proc)
		return NULL;
	return *(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process);
}

static ULONG NTAPI nt_PsIsProcessBeingDebugged(PEPROCESS proc)
{
	(void)proc;
	return 0;
}

static NTSTATUS NTAPI nt_PsSuspendProcess(PEPROCESS proc)
{
	return gb_pause_process(proc, true);
}

static NTSTATUS NTAPI nt_PsResumeProcess(PEPROCESS proc)
{
	return gb_pause_process(proc, false);
}

static NTSTATUS NTAPI nt_PsWrapApcWow64Thread(PVOID *apc_ctx, PVOID *apc_routine)
{
	(void)apc_ctx;
	(void)apc_routine;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ObReferenceObjectByHandleWithTag(HANDLE h, ACCESS_MASK access,
							  PVOID obj_type, KPROCESSOR_MODE mode,
							  ULONG tag, PVOID *obj, PVOID hinfo)
{
	(void)tag;
	return nt_ObReferenceObjectByHandle(h, access, obj_type, mode, obj, hinfo);
}

static NTSTATUS NTAPI nt_ObReferenceObjectByPointerWithTag(PVOID obj, ACCESS_MASK access,
							   PVOID obj_type, KPROCESSOR_MODE mode,
							   ULONG tag)
{
	(void)access;
	(void)obj_type;
	(void)mode;
	(void)tag;
	if (!obj)
		return STATUS_INVALID_PARAMETER;
	nt_ObfReferenceObject(obj);
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObDereferenceObjectWithTag(PVOID obj, ULONG tag)
{
	(void)tag;
	nt_ObfDereferenceObject(obj);
}

static ULONG NTAPI nt_ObIsKernelHandle(HANDLE h)
{
	return (gb_ob_is_kernel_handle(h) || (uintptr_t)h >= 0x80000000ULL) ? 1 : 0;
}

static NTSTATUS NTAPI nt_ObDuplicateObject(PEPROCESS src_proc, HANDLE src_h,
					   PEPROCESS dst_proc, PHANDLE dst_h,
					   ACCESS_MASK access, ULONG attrs,
					   ULONG opts, KPROCESSOR_MODE prev_mode)
{
	return gb_ob_duplicate_object(src_proc, src_h, dst_proc, dst_h,
				      access, attrs, opts, prev_mode);
}

static NTSTATUS NTAPI nt_IoQueryFullDriverPath(PDRIVER_OBJECT drv, PUNICODE_STRING full_path)
{
	WCHAR *buf;
	static const char prefix[] = "\\SystemRoot\\System32\\drivers\\";
	static const char fallback[] = "\\SystemRoot\\System32\\drivers\\driver.sys";
	int n;

	if (!full_path)
		return STATUS_INVALID_PARAMETER;

	/* Prefer KLDR_DATA_TABLE_ENTRY.FullDllName (+0x48) from DriverObject->DriverSection */
	if (drv && drv->DriverSection) {
		const UNICODE_STRING *ldr_full =
			(const UNICODE_STRING *)((const u8 *)drv->DriverSection + 0x48);

		if (ldr_full->Buffer && ldr_full->Length >= sizeof(WCHAR) &&
		    ldr_full->Length <= 1024U) {
			size_t bytes = ldr_full->Length;

			buf = gb_pool_alloc_common(bytes + sizeof(WCHAR), 0x70446F49U, true);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			memcpy(buf, ldr_full->Buffer, bytes);
			buf[bytes / sizeof(WCHAR)] = 0;
			full_path->Buffer = buf;
			full_path->Length = (USHORT)bytes;
			full_path->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
			return STATUS_SUCCESS;
		}
	}

	/* Fall back to \SystemRoot\System32\drivers\<basename>.sys from DriverName */
	if (drv && drv->DriverName.Buffer && drv->DriverName.Length >= sizeof(WCHAR) &&
	    drv->DriverName.Length <= 512U) {
		size_t wlen = drv->DriverName.Length / sizeof(WCHAR);
		size_t start = 0, i, base_len, total_w;
		bool has_dot = false;

		for (i = 0; i < wlen; i++) {
			if (drv->DriverName.Buffer[i] == L'\\')
				start = i + 1;
		}
		base_len = wlen - start;
		if (base_len > 0 && base_len < 128) {
			for (i = start; i < wlen; i++) {
				if (drv->DriverName.Buffer[i] == L'.')
					has_dot = true;
			}
			total_w = (sizeof(prefix) - 1) + base_len + (has_dot ? 0 : 4);
			buf = gb_pool_alloc_common((total_w + 1) * sizeof(WCHAR), 0x70446F49U, true);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			n = gb_ascii_to_utf16(prefix, buf, sizeof(prefix));
			memcpy(buf + n, drv->DriverName.Buffer + start, base_len * sizeof(WCHAR));
			n += (int)base_len;
			if (!has_dot)
				n += gb_ascii_to_utf16(".sys", buf + n, 5);
			buf[n] = 0;
			full_path->Buffer = buf;
			full_path->Length = (USHORT)(n * sizeof(WCHAR));
			full_path->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
			return STATUS_SUCCESS;
		}
	}

	buf = gb_pool_alloc_common(sizeof(fallback) * sizeof(WCHAR), 0x70446F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_ascii_to_utf16(fallback, buf, sizeof(fallback));
	full_path->Buffer = buf;
	full_path->Length = (USHORT)(n * sizeof(WCHAR));
	full_path->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static PDEVICE_OBJECT NTAPI nt_IoGetAttachedDevice(PDEVICE_OBJECT dev)
{
	while (dev && dev->AttachedDevice)
		dev = dev->AttachedDevice;
	return dev;
}

static PDEVICE_OBJECT NTAPI nt_IoGetBaseFileSystemDeviceObject(PVOID file_obj)
{
	(void)file_obj;
	return NULL;
}

static void NTAPI nt_IoCancelFileOpen(PDEVICE_OBJECT dev, PVOID file_obj)
{
	(void)dev;
	(void)file_obj;
}

static NTSTATUS NTAPI nt_IoVolumeDeviceToGuid(PVOID vol_dev, GUID *guid)
{
	(void)vol_dev;
	if (!guid)
		return STATUS_INVALID_PARAMETER;
	memset(guid, 0, sizeof(*guid));
	guid->Data1 = 0x4742564FU;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoVolumeDeviceToGuidPath(PVOID vol_dev, PUNICODE_STRING path)
{
	return nt_IoVolumeDeviceToDosName(vol_dev, path);
}

static NTSTATUS NTAPI nt_IoReplaceFileObjectName(PVOID file_obj, const WCHAR *new_name, USHORT len)
{
	(void)file_obj;
	(void)new_name;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoVerifyVolume(PDEVICE_OBJECT dev, BOOLEAN allow_raw)
{
	(void)dev;
	(void)allow_raw;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_IoGetThreadHardErrorMode(void)
{
	return 1;
}

static ULONG NTAPI nt_IoSetThreadHardErrorMode(BOOLEAN enable)
{
	(void)enable;
	return 1;
}

static NTSTATUS NTAPI nt_IoWMIOpenBlock(GUID *guid, ULONG access, PVOID *data_blk)
{
	(void)guid;
	(void)access;
	if (data_blk)
		*data_blk = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_IoWMIQueryAllData(PVOID data_blk, PULONG buf_sz, PVOID buf)
{
	(void)data_blk;
	(void)buf;
	if (buf_sz)
		*buf_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_IoWMIQuerySingleInstance(PVOID data_blk, PUNICODE_STRING inst,
						  PULONG buf_sz, PVOID buf)
{
	(void)data_blk;
	(void)inst;
	(void)buf;
	if (buf_sz)
		*buf_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI nt_IoInitializeIrp(PIRP irp, USHORT pkt_sz, CCHAR stack_sz)
{
	if (!irp || pkt_sz < sizeof(IRP))
		return;
	memset(irp, 0, pkt_sz);
	irp->Type = 6;
	irp->Size = pkt_sz;
	irp->StackCount = stack_sz;
	irp->CurrentLocation = (CCHAR)(stack_sz + 1);
	if (stack_sz > 0 &&
	    pkt_sz >= sizeof(IRP) + (size_t)stack_sz * sizeof(IO_STACK_LOCATION))
		irp->Tail.CurrentStackLocation =
			(PIO_STACK_LOCATION)((u8 *)irp + sizeof(IRP)) + stack_sz;
}

static USHORT NTAPI nt_IoSizeOfIrp(CCHAR stack_sz)
{
	return (USHORT)(sizeof(IRP) + (size_t)(stack_sz > 0 ? stack_sz : 1) * sizeof(IO_STACK_LOCATION));
}

static PIRP NTAPI nt_IoMakeAssociatedIrp(PIRP master, CCHAR stack_sz)
{
	(void)master;
	return nt_IoAllocateIrp(stack_sz > 0 ? stack_sz : 1, 0);
}

static NTSTATUS NTAPI nt_IoSetCompletionRoutineEx(PDEVICE_OBJECT dev, PIRP irp, PVOID comp_fn,
						  PVOID ctx, BOOLEAN on_ok, BOOLEAN on_err,
						  BOOLEAN on_cancel)
{
	PIO_STACK_LOCATION next;

	(void)dev;
	if (!irp || !irp->Tail.CurrentStackLocation || irp->CurrentLocation <= 1)
		return STATUS_INVALID_PARAMETER;
	next = irp->Tail.CurrentStackLocation - 1;
	next->CompletionRoutine = comp_fn;
	next->Context = ctx;
	next->Control = 0;
	if (on_ok)
		next->Control |= SL_INVOKE_ON_SUCCESS;
	if (on_err)
		next->Control |= SL_INVOKE_ON_ERROR;
	if (on_cancel)
		next->Control |= SL_INVOKE_ON_CANCEL;
	return STATUS_SUCCESS;
}

static u8 gb_cfg_info_blob[64];

static PVOID NTAPI nt_IoGetConfigurationInformation(void)
{
	return gb_cfg_info_blob;
}

static PVOID NTAPI nt_IoGetDmaAdapter(PDEVICE_OBJECT pdo, PVOID dev_desc, PULONG num_map_regs)
{
	(void)pdo;
	(void)dev_desc;
	if (num_map_regs)
		*num_map_regs = 0;
	return NULL;
}

static void NTAPI nt_KeFlushEntireTb(BOOLEAN invalid, BOOLEAN all_procs)
{
	(void)invalid;
	(void)all_procs;
}

static void NTAPI nt_KeInvalidateRangeAllCaches(PVOID base, ULONG len)
{
	(void)base;
	(void)len;
}

static ULONGLONG NTAPI nt_KeQueryTimerDueTime(PVOID timer)
{
	(void)timer;
	return 0;
}

static LONG NTAPI nt_KePulseEvent(PKEVENT ev, LONG inc, BOOLEAN wait)
{
	(void)inc;
	(void)wait;
	return gb_ke_pulse_event(ev);
}

static ULONG NTAPI nt_KeTestSpinLock(PVOID lock)
{
	return (lock && *(volatile ULONG_PTR *)lock != 0) ? 0 : 1;
}

static ULONG NTAPI nt_KeGetRecommendedSharedDataAlignment(void)
{
	return 64;
}

static NTSTATUS NTAPI nt_KeQueryLogicalProcessorRelationship(PVOID proc_num, ULONG rel_type,
							     PVOID info, PULONG len)
{
	(void)proc_num;
	(void)rel_type;
	(void)info;
	if (len)
		*len = 0;
	return STATUS_NOT_SUPPORTED;
}

static void NTAPI nt_KeQueryNodeActiveAffinity(USHORT node, PGROUP_AFFINITY aff, PUSHORT count)
{
	(void)node;
	if (aff) {
		memset(aff, 0, sizeof(*aff));
		aff->Mask = nt_KeQueryActiveProcessors();
	}
	if (count)
		*count = (USHORT)num_online_cpus();
}

static ULONG NTAPI nt_KeQueryRuntimeThread(PETHREAD th, PULONG user_time)
{
	(void)th;
	if (user_time)
		*user_time = 0;
	return 0;
}

static PVOID NTAPI nt_KeRegisterBoundCallback(PVOID cb)
{
	return cb ? cb : (PVOID)(uintptr_t)1;
}

static NTSTATUS NTAPI nt_KeDeregisterBoundCallback(PVOID h)
{
	(void)h;
	return STATUS_SUCCESS;
}

static PVOID NTAPI nt_ExAllocatePool3(POOL_FLAGS flags, SIZE_T num_bytes, ULONG tag,
				      PVOID ext_params, ULONG ext_count)
{
	(void)ext_params;
	(void)ext_count;
	return nt_ExAllocatePool2(flags, num_bytes, tag);
}

static PVOID NTAPI nt_ExAllocatePoolWithTagPriority(ULONG pool_type, SIZE_T num_bytes,
						    ULONG tag, ULONG priority)
{
	(void)priority;
	return nt_ExAllocatePoolWithTag(pool_type, num_bytes, tag);
}

static PVOID NTAPI nt_ExAllocatePoolWithQuota(ULONG pool_type, SIZE_T num_bytes)
{
	return nt_ExAllocatePoolWithTag(pool_type, num_bytes, 0x71707845U);
}

static void NTAPI nt_ExFreePool2(PVOID p, ULONG tag, PVOID ext, ULONG ext_cnt)
{
	(void)ext;
	(void)ext_cnt;
	nt_ExFreePoolWithTag(p, tag);
}

static SIZE_T NTAPI nt_ExQueryPoolBlockSize(PVOID p, PBOOLEAN quota)
{
	struct gb_pool_alloc *rec;
	unsigned long flags;
	SIZE_T sz = PAGE_SIZE;

	if (quota)
		*quota = 0;
	if (!p)
		return 0;
	spin_lock_irqsave(&gb_pool_lock, flags);
	hash_for_each_possible(gb_pool_hash, rec, hnode, (unsigned long)p) {
		if (rec->ptr == p) {
			sz = rec->size;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pool_lock, flags);
	return sz;
}

static ULONG NTAPI nt_ExSetTimerResolution(ULONG desired, BOOLEAN set_res)
{
	(void)set_res;
	return desired ? desired : 156250U;
}

static void NTAPI nt_ExQueryTimerResolution(PULONG max_t, PULONG min_t_out, PULONG cur_t)
{
	if (max_t)
		*max_t = 156250U;
	if (min_t_out)
		*min_t_out = 5000U;
	if (cur_t)
		*cur_t = 156250U;
}

static ULONG NTAPI nt_ExIsProcessorFeaturePresent(ULONG feat)
{
	u32 word;

	if (feat >= 64)
		return 0;
	word = gb_kuser_read_u32(0x274 + (feat & ~3U));
	return (word >> (8 * (feat & 3))) & 0xff;
}

static NTSTATUS NTAPI nt_ExGetFirmwareEnvironmentVariable(PUNICODE_STRING name, GUID *guid,
							  PVOID val, PULONG val_len, PULONG attrs)
{
	return nt_ZwQuerySystemEnvironmentValueEx(name, guid, val, val_len, attrs);
}

static NTSTATUS NTAPI nt_ExSetFirmwareEnvironmentVariable(PUNICODE_STRING name, GUID *guid,
							  PVOID val, ULONG val_len, ULONG attrs)
{
	(void)name;
	(void)guid;
	(void)val;
	(void)val_len;
	(void)attrs;
	return STATUS_NOT_SUPPORTED;
}

static ULONG NTAPI nt_ExTryAcquireSpinLockExclusiveAtDpcLevel(PVOID lock)
{
	PEX_SPIN_LOCK sl = (PEX_SPIN_LOCK)lock;

	if (!sl)
		return 0;
	if (!__sync_bool_compare_and_swap(sl, 0, -1))
		return 0;
	gb_held_lock_record(sl, GB_HLOCK_EXSPIN_EXCL);
	return 1;
}

static ULONG NTAPI nt_ExTryAcquireSpinLockSharedAtDpcLevel(PVOID lock)
{
	PEX_SPIN_LOCK sl = (PEX_SPIN_LOCK)lock;
	LONG cur;

	if (!sl)
		return 0;
	cur = READ_ONCE(*sl);
	if (cur < 0 || !__sync_bool_compare_and_swap(sl, cur, cur + 1))
		return 0;
	gb_held_lock_record(sl, GB_HLOCK_EXSPIN_SHARED);
	return 1;
}

static void NTAPI nt_ExInitializeAutoExpandPushLock(PVOID lock, ULONG flags)
{
	(void)flags;
	/* Windows x64 sizeof(EX_PUSH_LOCK_AUTO_EXPAND) == 0x10 (16 bytes) */
	if (lock)
		memset(lock, 0, 16);
}

static void NTAPI nt_ExCleanupAutoExpandPushLock(PVOID lock)
{
	(void)lock;
}

static ULONG_PTR NTAPI nt_ExAcquireAutoExpandPushLockExclusive(PVOID lock, ULONG flags)
{
	(void)flags;
	nt_ExAcquirePushLockExclusive((PULONG_PTR)lock);
	return 0;
}

static void NTAPI nt_ExReleaseAutoExpandPushLockExclusive(PVOID lock, ULONG_PTR cookie)
{
	(void)cookie;
	nt_ExReleasePushLockExclusive((PULONG_PTR)lock);
}

static ULONG_PTR NTAPI nt_ExAcquireAutoExpandPushLockShared(PVOID lock, ULONG flags)
{
	(void)flags;
	nt_ExAcquirePushLockShared((PULONG_PTR)lock);
	return (ULONG_PTR)lock;
}

static void NTAPI nt_ExReleaseAutoExpandPushLockShared(PVOID lock, ULONG_PTR cookie)
{
	PULONG_PTR target = (PULONG_PTR)(lock ? lock : (PVOID)cookie);

	nt_ExReleasePushLockShared(target);
}

static ULONGLONG NTAPI nt_RtlGetEnabledExtendedFeatures(ULONGLONG mask)
{
	return mask & 0x7ULL; /* x87 | SSE | AVX */
}

static ULONG NTAPI nt_RtlNtStatusToDosError(NTSTATUS st)
{
	ULONG dos = 31; /* ERROR_GEN_FAILURE */

	if (st == STATUS_SUCCESS)
		return 0;
	if (st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND)
		dos = 2; /* ERROR_FILE_NOT_FOUND */
	else if (st == STATUS_ACCESS_DENIED)
		dos = 5;
	else if (st == STATUS_INVALID_HANDLE)
		dos = 6;
	else if (st == STATUS_INSUFFICIENT_RESOURCES)
		dos = 8;
	else if (st == STATUS_NO_MEMORY)
		dos = 14; /* ERROR_OUTOFMEMORY */
	else if (st == STATUS_NOT_SUPPORTED)
		dos = 50; /* ERROR_NOT_SUPPORTED */
	else if (st == STATUS_INVALID_PARAMETER)
		dos = 87;
	else if (st == STATUS_BUFFER_TOO_SMALL || st == STATUS_INFO_LENGTH_MISMATCH)
		dos = 122;
	else if (st == STATUS_OBJECT_NAME_INVALID)
		dos = 123;
	else if (st == STATUS_OBJECT_NAME_COLLISION)
		dos = 183; /* ERROR_ALREADY_EXISTS */
	return dos;
}

static NTSTATUS NTAPI nt_RtlMultiByteToUnicodeN(WCHAR *dst, ULONG dst_bytes, PULONG res_bytes,
						const char *src, ULONG src_bytes)
{
	ULONG i, max_chars = dst_bytes / sizeof(WCHAR), n;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	n = min_t(ULONG, max_chars, src_bytes);
	for (i = 0; i < n; i++)
		dst[i] = (WCHAR)(unsigned char)src[i];
	if (res_bytes)
		*res_bytes = n * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUnicodeToMultiByteN(char *dst, ULONG dst_bytes, PULONG res_bytes,
						const WCHAR *src, ULONG src_bytes)
{
	ULONG i, src_chars = src_bytes / sizeof(WCHAR), n;

	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	n = min_t(ULONG, dst_bytes, src_chars);
	for (i = 0; i < n; i++)
		dst[i] = (src[i] < 128) ? (char)src[i] : '?';
	if (res_bytes)
		*res_bytes = n;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlMultiByteToUnicodeSize(PULONG out_bytes, const char *src, ULONG src_bytes)
{
	(void)src;
	if (out_bytes)
		*out_bytes = src_bytes * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlUnicodeToMultiByteSize(PULONG out_bytes, const WCHAR *src, ULONG src_bytes)
{
	(void)src;
	if (out_bytes)
		*out_bytes = src_bytes / sizeof(WCHAR);
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlCreateUnicodeStringFromAsciiz(PUNICODE_STRING dst, const char *src)
{
	size_t n;
	WCHAR *buf;

	if (!dst)
		return 0;
	if (!src) {
		dst->Length = 0;
		dst->MaximumLength = 0;
		dst->Buffer = NULL;
		return 1;
	}
	n = strlen(src);
	buf = gb_pool_alloc_common((n + 1) * sizeof(WCHAR), 0x73556C52U, true);
	if (!buf)
		return 0;
	gb_ascii_to_utf16(src, buf, n + 1);
	dst->Buffer = buf;
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	dst->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	return 1;
}

static NTSTATUS NTAPI nt_RtlInt64ToUnicodeString(ULONGLONG val, ULONG base, PUNICODE_STRING dst)
{
	char tmp[32];
	int n;

	if (!dst || !dst->Buffer)
		return STATUS_INVALID_PARAMETER;
	if (base == 16)
		snprintf(tmp, sizeof(tmp), "%llx", (unsigned long long)val);
	else
		snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val);
	n = gb_ascii_to_utf16(tmp, dst->Buffer, dst->MaximumLength / sizeof(WCHAR));
	dst->Length = (USHORT)(n * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlCharToInteger(const char *str, ULONG base, PULONG val)
{
	if (!str || !val)
		return STATUS_INVALID_PARAMETER;
	*val = nt_strtoul(str, NULL, (int)base);
	return STATUS_SUCCESS;
}

static SIZE_T NTAPI nt_RtlCompareMemoryUlong(const void *src, SIZE_T len, ULONG pat)
{
	const ULONG *p = (const ULONG *)src;
	SIZE_T n = len / sizeof(ULONG), i;

	if (!p)
		return 0;
	for (i = 0; i < n; i++) {
		if (p[i] != pat)
			break;
	}
	return i * sizeof(ULONG);
}

static void NTAPI nt_RtlFillMemoryUlong(void *dst, SIZE_T len, ULONG pat)
{
	ULONG *p = (ULONG *)dst;
	SIZE_T n = len / sizeof(ULONG), i;

	if (!p)
		return;
	for (i = 0; i < n; i++)
		p[i] = pat;
}

static ULONG NTAPI nt_RtlFindClearBits(PRTL_BITMAP bm, ULONG num, ULONG hint)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num == 0 || num > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint < bm->SizeOfBitMap) ? hint : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (!nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num)
				return idx + 1 - num;
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

static ULONG NTAPI nt_RtlFindSetBits(PRTL_BITMAP bm, ULONG num, ULONG hint)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num == 0 || num > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint < bm->SizeOfBitMap) ? hint : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num)
				return idx + 1 - num;
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

static void NTAPI nt_RtlClearBits(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer)
		return;
	for (i = 0; i < num && (start + i) < bm->SizeOfBitMap; i++)
		nt_RtlClearBit(bm, start + i);
}

static void NTAPI nt_RtlSetBits(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer)
		return;
	for (i = 0; i < num && (start + i) < bm->SizeOfBitMap; i++)
		nt_RtlSetBit(bm, start + i);
}

static ULONG NTAPI nt_RtlAreBitsClear(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer || start + num > bm->SizeOfBitMap)
		return 0;
	for (i = 0; i < num; i++) {
		if (nt_RtlTestBit(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG NTAPI nt_RtlAreBitsSet(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer || start + num > bm->SizeOfBitMap)
		return 0;
	for (i = 0; i < num; i++) {
		if (!nt_RtlTestBit(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG NTAPI nt_RtlNumberOfClearBits(PRTL_BITMAP bm)
{
	if (!bm)
		return 0;
	return bm->SizeOfBitMap - nt_RtlNumberOfSetBits(bm);
}

static NTSTATUS NTAPI nt_RtlGetOwnerSecurityDescriptor(PVOID raw_sd, PVOID *owner, PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PSID resolved = NULL;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(raw_sd, &resolved, NULL, NULL, NULL);
	if (owner)
		*owner = resolved;
	if (defaulted)
		*defaulted = (sd->Control & SE_OWNER_DEFAULTED) ? 1 : 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetGroupSecurityDescriptor(PVOID raw_sd, PVOID *group, PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PSID resolved = NULL;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(raw_sd, NULL, &resolved, NULL, NULL);
	if (group)
		*group = resolved;
	if (defaulted)
		*defaulted = (sd->Control & SE_GROUP_DEFAULTED) ? 1 : 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetSaclSecurityDescriptor(PVOID raw_sd, PBOOLEAN present, PVOID *sacl,
						      PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PACL resolved = NULL;

	if (!sd || !present || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SACL_PRESENT) {
		gb_sd_get_ptrs(raw_sd, NULL, NULL, &resolved, NULL);
		*present = 1;
		if (sacl)
			*sacl = resolved;
		if (defaulted)
			*defaulted = (sd->Control & SE_SACL_DEFAULTED) ? 1 : 0;
	} else {
		*present = 0;
		if (sacl)
			*sacl = NULL;
		if (defaulted)
			*defaulted = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetSaclSecurityDescriptor(PVOID raw_sd, BOOLEAN present, PVOID sacl,
						      BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	if (present) {
		sd->Control |= SE_SACL_PRESENT;
		sd->Sacl = (PACL)sacl;
		if (defaulted)
			sd->Control |= SE_SACL_DEFAULTED;
		else
			sd->Control &= ~SE_SACL_DEFAULTED;
	} else {
		sd->Control &= ~(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
		sd->Sacl = NULL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetControlSecurityDescriptor(PVOID raw_sd, PUSHORT ctrl, PULONG rev)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (ctrl)
		*ctrl = sd->Control;
	if (rev)
		*rev = sd->Revision;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetControlSecurityDescriptor(PVOID raw_sd, USHORT bits_of_int, USHORT bits_to_set)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	sd->Control = (USHORT)((sd->Control & ~bits_of_int) | (bits_to_set & bits_of_int));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAddAccessAllowedAceEx(PVOID acl, ULONG rev, ULONG flags,
						  ACCESS_MASK mask, PVOID sid)
{
	(void)rev;
	return gb_rtl_add_std_ace((PACL)acl, ACCESS_ALLOWED_ACE_TYPE, (UCHAR)flags, mask, (PSID)sid);
}

static NTSTATUS NTAPI nt_RtlAddAccessDeniedAce(PACL acl, ULONG ace_rev,
					       ACCESS_MASK access_mask, PSID sid)
{
	(void)ace_rev;
	return gb_rtl_add_std_ace(acl, ACCESS_DENIED_ACE_TYPE, 0, access_mask, sid);
}

static NTSTATUS NTAPI nt_RtlAddAccessDeniedAceEx(PVOID acl, ULONG rev, ULONG flags,
						 ACCESS_MASK mask, PVOID sid)
{
	(void)rev;
	return gb_rtl_add_std_ace((PACL)acl, ACCESS_DENIED_ACE_TYPE, (UCHAR)flags, mask, (PSID)sid);
}

static NTSTATUS NTAPI nt_RtlGetAce(PVOID raw_acl, ULONG idx, PVOID *ace)
{
	PACL acl = (PACL)raw_acl;
	size_t off;
	ULONG i;

	if (!acl || !ace || idx >= acl->AceCount)
		return STATUS_INVALID_PARAMETER;
	off = sizeof(ACL);
	for (i = 0; i < idx; i++) {
		PACE_HEADER hdr;

		if (off + sizeof(ACE_HEADER) > acl->AclSize)
			return STATUS_INVALID_ACL;
		hdr = (PACE_HEADER)((u8 *)acl + off);
		if (hdr->AceSize < sizeof(ACE_HEADER) || off + hdr->AceSize > acl->AclSize)
			return STATUS_INVALID_ACL;
		off += hdr->AceSize;
	}
	if (off + sizeof(ACE_HEADER) > acl->AclSize)
		return STATUS_INVALID_ACL;
	*ace = (u8 *)acl + off;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAbsoluteToSelfRelativeSD(PVOID abs_sd, PVOID rel_sd, PULONG buf_len)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)abs_sd;
	PSID owner = NULL, group = NULL;
	PACL sacl = NULL, dacl = NULL;
	ULONG owner_sz = 0, group_sz = 0, sacl_sz = 0, dacl_sz = 0;
	ULONG total, off;
	struct gb_sd_rel *out;

	if (!sd || !buf_len || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(abs_sd, &owner, &group, &sacl, &dacl);
	if (owner)
		owner_sz = nt_RtlLengthSid(owner);
	if (group)
		group_sz = nt_RtlLengthSid(group);
	if (sacl)
		sacl_sz = sacl->AclSize;
	if (dacl)
		dacl_sz = dacl->AclSize;
	total = (ULONG)sizeof(struct gb_sd_rel) +
		ALIGN(owner_sz, 4U) + ALIGN(group_sz, 4U) +
		ALIGN(sacl_sz, 4U) + ALIGN(dacl_sz, 4U);
	if (!rel_sd || *buf_len < total) {
		*buf_len = total;
		return STATUS_BUFFER_TOO_SMALL;
	}
	memset(rel_sd, 0, total);
	out = (struct gb_sd_rel *)rel_sd;
	out->Revision = sd->Revision;
	out->Control = (USHORT)(sd->Control | SE_SELF_RELATIVE);
	off = (ULONG)sizeof(struct gb_sd_rel);
	if (owner && owner_sz) {
		out->Owner = off;
		memcpy((u8 *)rel_sd + off, owner, owner_sz);
		off += ALIGN(owner_sz, 4U);
	}
	if (group && group_sz) {
		out->Group = off;
		memcpy((u8 *)rel_sd + off, group, group_sz);
		off += ALIGN(group_sz, 4U);
	}
	if (sacl && sacl_sz) {
		out->Sacl = off;
		memcpy((u8 *)rel_sd + off, sacl, sacl_sz);
		off += ALIGN(sacl_sz, 4U);
	}
	if (dacl && dacl_sz) {
		out->Dacl = off;
		memcpy((u8 *)rel_sd + off, dacl, dacl_sz);
		off += ALIGN(dacl_sz, 4U);
	}
	*buf_len = total;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSelfRelativeToAbsoluteSD(PVOID rel_sd, PVOID abs_sd, PULONG abs_len,
						     PVOID dacl, PULONG dacl_len, PVOID sacl,
						     PULONG sacl_len, PVOID owner, PULONG owner_len,
						     PVOID group, PULONG group_len)
{
	PSECURITY_DESCRIPTOR src = (PSECURITY_DESCRIPTOR)rel_sd;
	PSECURITY_DESCRIPTOR dst = (PSECURITY_DESCRIPTOR)abs_sd;
	PSID s_owner = NULL, s_group = NULL;
	PACL s_sacl = NULL, s_dacl = NULL;
	ULONG req_abs = (ULONG)sizeof(SECURITY_DESCRIPTOR);
	ULONG req_dacl = 0, req_sacl = 0, req_owner = 0, req_group = 0;
	bool too_small = false;

	if (!src || !abs_len || src->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(rel_sd, &s_owner, &s_group, &s_sacl, &s_dacl);
	if (s_dacl)
		req_dacl = s_dacl->AclSize;
	if (s_sacl)
		req_sacl = s_sacl->AclSize;
	if (s_owner)
		req_owner = nt_RtlLengthSid(s_owner);
	if (s_group)
		req_group = nt_RtlLengthSid(s_group);

	if (!dst || *abs_len < req_abs)
		too_small = true;
	if (req_dacl && (!dacl || !dacl_len || *dacl_len < req_dacl))
		too_small = true;
	if (req_sacl && (!sacl || !sacl_len || *sacl_len < req_sacl))
		too_small = true;
	if (req_owner && (!owner || !owner_len || *owner_len < req_owner))
		too_small = true;
	if (req_group && (!group || !group_len || *group_len < req_group))
		too_small = true;

	*abs_len = req_abs;
	if (dacl_len)
		*dacl_len = req_dacl;
	if (sacl_len)
		*sacl_len = req_sacl;
	if (owner_len)
		*owner_len = req_owner;
	if (group_len)
		*group_len = req_group;
	if (too_small)
		return STATUS_BUFFER_TOO_SMALL;

	memset(dst, 0, sizeof(*dst));
	dst->Revision = src->Revision;
	dst->Control = (USHORT)(src->Control & ~SE_SELF_RELATIVE);
	if (req_dacl) {
		memcpy(dacl, s_dacl, req_dacl);
		dst->Dacl = (PACL)dacl;
	}
	if (req_sacl) {
		memcpy(sacl, s_sacl, req_sacl);
		dst->Sacl = (PACL)sacl;
	}
	if (req_owner) {
		memcpy(owner, s_owner, req_owner);
		dst->Owner = owner;
	}
	if (req_group) {
		memcpy(group, s_group, req_group);
		dst->Group = group;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlMapGenericMask(ACCESS_MASK *mask, const ULONG *generic_map)
{
	if (!mask || !generic_map)
		return;
	if (*mask & 0x80000000U)
		*mask |= generic_map[0];
	if (*mask & 0x40000000U)
		*mask |= generic_map[1];
	if (*mask & 0x20000000U)
		*mask |= generic_map[2];
	if (*mask & 0x10000000U)
		*mask |= generic_map[3];
	*mask &= 0x0FFFFFFFU;
}

static NTSTATUS NTAPI nt_ZwOpenKeyEx(PHANDLE key_h, ACCESS_MASK access,
				     POBJECT_ATTRIBUTES oa, ULONG open_opts)
{
	(void)open_opts;
	return nt_ZwOpenKey(key_h, access, oa);
}

static NTSTATUS NTAPI nt_ZwQueryAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info)
{
	NTSTATUS st = gb_file_query_attributes_kernel(oa, info, false);

	gb_uac_restore_if_active();
	return st;
}

static NTSTATUS NTAPI nt_ZwQueryFullAttributesFile(POBJECT_ATTRIBUTES oa, PVOID info)
{
	NTSTATUS st = gb_file_query_attributes_kernel(oa, info, true);

	gb_uac_restore_if_active();
	return st;
}

/* A question about a file that needs no handle */
static NTSTATUS NTAPI nt_ZwQueryInformationByName(POBJECT_ATTRIBUTES oa, PIO_STATUS_BLOCK iosb, PVOID info,
						  ULONG len, ULONG info_class)
{
	IO_STATUS_BLOCK opened = {};
	HANDLE h = NULL;
	NTSTATUS st = nt_ZwCreateFile(&h, GB_READ_ATTRIBUTES, oa, &opened, NULL, 0, GB_SHARE_ALL,
				      GB_DISPOSITION_OPEN, GB_OPEN_REPARSE_POINT, NULL, 0);

	if (!NT_SUCCESS(st))
		return st;
	st = nt_ZwQueryInformationFile(h, iosb, info, len, info_class);
	nt_ZwClose(h);
	return st;
}

static NTSTATUS NTAPI nt_ZwDeleteFile(POBJECT_ATTRIBUTES oa)
{
	(void)oa;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateNamedPipeFile(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					       PIO_STATUS_BLOCK iosb, ULONG share, ULONG disp,
					       ULONG opts, ULONG ptype, ULONG rmode, ULONG cmode,
					       ULONG max_inst, ULONG in_q, ULONG out_q,
					       PLARGE_INTEGER timeout)
{
	(void)access;
	(void)oa;
	(void)share;
	(void)disp;
	(void)opts;
	(void)ptype;
	(void)rmode;
	(void)cmode;
	(void)max_inst;
	(void)in_q;
	(void)out_q;
	(void)timeout;
	if (h)
		*h = NULL;
	if (iosb)
		iosb->Status = STATUS_NOT_SUPPORTED;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwCancelIoFile(HANDLE file_h, PIO_STATUS_BLOCK iosb)
{
	(void)file_h;
	if (iosb) {
		iosb->Status = STATUS_SUCCESS;
		iosb->Information = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCancelIoFileEx(HANDLE file_h, PIO_STATUS_BLOCK io_to_cancel,
					  PIO_STATUS_BLOCK iosb)
{
	(void)io_to_cancel;
	return nt_ZwCancelIoFile(file_h, iosb);
}

static NTSTATUS NTAPI nt_ZwWaitForMultipleObjects(ULONG count, HANDLE *handles, ULONG wait_type,
						  BOOLEAN alertable, PLARGE_INTEGER timeout)
{
	PVOID objs[GB_KE_MAXIMUM_WAIT_OBJECTS];
	ULONG i;
	NTSTATUS st;

	if (count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS || !handles)
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < count; i++) {
		objs[i] = NULL;
		st = nt_ObReferenceObjectByHandle(handles[i], 0, NULL, KernelMode,
						  &objs[i], NULL);
		if (!NT_SUCCESS(st)) {
			while (i > 0)
				nt_ObfDereferenceObject(objs[--i]);
			return st;
		}
	}
	st = nt_KeWaitForMultipleObjects(count, objs, wait_type, 0, KernelMode,
					 alertable, timeout, NULL);
	for (i = 0; i < count; i++)
		nt_ObfDereferenceObject(objs[i]);
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateMutant(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					BOOLEAN initial_owner)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = (oa ? oa->Attributes : 0) | GB_OBJ_KERNEL_HANDLE;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	if (!gb_ke_mutant_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_mutant_type, name, attrs, root, sizeof(KMUTANT), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_mutant((PKMUTANT)obj, initial_owner != 0);
	return gb_ob_insert(obj, access ? access : 0x001F0001U, 0, NULL, h);
}

static NTSTATUS NTAPI nt_ZwOpenMutant(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_mutant_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x001F0001U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwReleaseMutant(HANDLE h, PLONG prev_cnt)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(h, 0, gb_ke_mutant_type, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ke_release_mutant((PKMUTANT)obj, false, prev_cnt);
	nt_ObfDereferenceObject(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateSemaphore(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					   LONG init_cnt, LONG max_cnt)
{
	const UNICODE_STRING *name = (oa && oa->ObjectName && oa->ObjectName->Length > 0) ?
				     oa->ObjectName : NULL;
	ULONG attrs = oa ? oa->Attributes : 0;
	HANDLE root = oa ? oa->RootDirectory : NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || max_cnt <= 0 || init_cnt < 0 || init_cnt > max_cnt)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	if (!gb_ke_semaphore_type)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_ob_create_object(gb_ke_semaphore_type, name, attrs, root, sizeof(KSEMAPHORE), &obj);
	if (!NT_SUCCESS(st))
		return st;
	gb_ke_initialize_semaphore((PKSEMAPHORE)obj, init_cnt, max_cnt);
	return gb_ob_insert(obj, access ? access : 0x001F0003U, 0, NULL, h);
}

static NTSTATUS NTAPI nt_ZwOpenSemaphore(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || !oa || !oa->ObjectName || oa->ObjectName->Length == 0)
		return STATUS_INVALID_PARAMETER;
	*h = NULL;
	st = gb_ob_reference_by_name(oa->ObjectName, oa->Attributes | GB_OBJ_CASE_INSENSITIVE,
				     gb_ke_semaphore_type, &obj);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(obj, access ? access : 0x001F0003U,
				 (oa->Attributes & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, h);
	gb_ob_dereference(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwReleaseSemaphore(HANDLE h, LONG rel_cnt, PLONG prev_cnt)
{
	PVOID obj = NULL;
	NTSTATUS st;

	st = nt_ObReferenceObjectByHandle(h, 0, gb_ke_semaphore_type, KernelMode, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ke_release_semaphore((PKSEMAPHORE)obj, rel_cnt, prev_cnt);
	nt_ObfDereferenceObject(obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwCreateTimer(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
				       ULONG timer_type)
{
	return gb_ke_timer_create_kernel(h, access, oa, timer_type);
}

static NTSTATUS NTAPI nt_ZwOpenTimer(PHANDLE h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	return gb_ke_timer_open_kernel(h, access, oa);
}

static NTSTATUS NTAPI nt_ZwSetTimer(HANDLE h, PLARGE_INTEGER due, PVOID apc, PVOID ctx,
				    BOOLEAN resume, LONG period, PBOOLEAN prev_state)
{
	(void)apc;
	(void)ctx;
	(void)resume;
	if (!due)
		return STATUS_INVALID_PARAMETER;
	return gb_ke_timer_set_kernel(h, due->QuadPart, period, prev_state);
}

static NTSTATUS NTAPI nt_ZwCancelTimer(HANDLE h, PBOOLEAN cur_state)
{
	return gb_ke_timer_cancel_kernel(h, cur_state);
}

static NTSTATUS NTAPI nt_ZwAllocateLocallyUniqueId(PLUID luid)
{
	u64 id;

	if (!luid)
		return STATUS_ACCESS_VIOLATION;
	id = gb_se_alloc_luid();
	luid->LowPart = (ULONG)id;
	luid->HighPart = (LONG)(id >> 32);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwAdjustPrivilegesToken(HANDLE tok, BOOLEAN disable_all, PVOID new_st,
						 ULONG buf_len, PVOID prev_st, PULONG ret_len)
{
	(void)tok;
	(void)disable_all;
	(void)new_st;
	(void)buf_len;
	(void)prev_st;
	if (ret_len)
		*ret_len = 0;
	return STATUS_SUCCESS;
}

static PVOID gb_se_ref_kernel_token_handle(HANDLE tok)
{
	PVOID tok_obj = NULL;
	s64 hv = (s64)(intptr_t)tok;

	if (hv == -4)
		return gb_se_reference_primary_token(gb_ps_current_process());
	if (hv == -5)
		return gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
	if (hv == -6) {
		tok_obj = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
		if (!tok_obj)
			tok_obj = gb_se_reference_primary_token(gb_ps_current_process());
		return tok_obj;
	}
	if (!tok)
		return NULL;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(tok, gb_se_token_type, &tok_obj, NULL)))
		return NULL;
	return tok_obj;
}

static NTSTATUS NTAPI nt_ZwDuplicateToken(HANDLE tok, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					  BOOLEAN eff_only, ULONG tok_type, PHANDLE new_tok)
{
	PVOID tok_obj;
	ULONG attrs = GB_OBJ_KERNEL_HANDLE;
	NTSTATUS st;

	(void)eff_only;
	(void)tok_type;
	if (!new_tok)
		return STATUS_INVALID_PARAMETER;
	*new_tok = NULL;
	tok_obj = gb_se_ref_kernel_token_handle(tok);
	if (!tok_obj)
		return STATUS_INVALID_HANDLE;
	if (oa)
		attrs |= (oa->Attributes & GB_OBJ_INHERIT);
	st = gb_ob_create_handle(tok_obj, access ? access : GB_TOKEN_ALL_ACCESS, attrs, new_tok);
	gb_ob_dereference(tok_obj);
	return st;
}

static NTSTATUS NTAPI nt_ZwPrivilegeCheck(HANDLE tok, PVOID req_privs, PBOOLEAN res)
{
	struct gb_se_subject_context ctx;
	PVOID tok_obj;
	u8 *p = req_privs;
	u32 count = 0, control = 0, matched = 0, i;
	u64 luid0 = 0;

	if (!res || !p)
		return STATUS_INVALID_PARAMETER;
	*res = 0;
	tok_obj = gb_se_ref_kernel_token_handle(tok);
	if (!tok_obj)
		return STATUS_INVALID_HANDLE;
	memset(&ctx, 0, sizeof(ctx));
	ctx.primary_token = tok_obj;

	count = *(const u32 *)p;
	control = *(const u32 *)(p + 4);
	if (count > 64U) {
		gb_ob_dereference(tok_obj);
		return STATUS_INVALID_PARAMETER;
	}
	if (count == 0) {
		*res = 1;
	} else {
		luid0 = *(const u64 *)(p + 8);
		/* Per WDK NtPrivilegeCheck, mark matched entries with SE_PRIVILEGE_USED_FOR_ACCESS. */
		for (i = 0; i < count; i++) {
			struct {
				u32 count;
				u32 control;
				u64 luid;
				u32 attrs;
			} __packed one;
			u8 *ent = p + 8U + (size_t)i * 12U;
			u32 attrs;

			one.count = 1;
			one.control = 1;
			memcpy(&one.luid, ent, sizeof(one.luid));
			memcpy(&attrs, ent + 8, sizeof(attrs));
			one.attrs = attrs;
			if (gb_se_privilege_check_kernel(&one, &ctx, UserMode)) {
				attrs |= 0x80000000U; /* SE_PRIVILEGE_USED_FOR_ACCESS */
				matched++;
			} else {
				attrs &= ~0x80000000U;
			}
			memcpy(ent + 8, &attrs, sizeof(attrs));
		}
		*res = (control & 1U) ? (matched == count ? 1 : 0) : (matched > 0 ? 1 : 0);
	}
	if (unlikely(gb_trace_session && (!(*res) || (current->flags & PF_KTHREAD))))
		pr_info("glassbone[se]: ZwPrivilegeCheck(tok=%px cnt=%u ctrl=%u luid0=%llu) -> res=%u\n",
			tok, count, control, (unsigned long long)luid0, (u32)*res);
	gb_ob_dereference(tok_obj);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSystemDebugControl(ULONG cmd, PVOID in_buf, ULONG in_len,
					      PVOID out_buf, ULONG out_len, PULONG ret_len)
{
	(void)cmd;
	(void)in_buf;
	(void)in_len;
	(void)out_buf;
	(void)out_len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_NOT_SUPPORTED;
}

static ULONG NTAPI nt_HalGetBusDataByOffset(ULONG bus_type, ULONG bus_num, ULONG slot,
					    PVOID buf, ULONG off, ULONG len)
{
	(void)bus_type;
	(void)bus_num;
	(void)slot;
	(void)off;
	if (buf && len > 0)
		memset(buf, 0xFF, len);
	return 0;
}

static ULONG NTAPI nt_HalGetBusData(ULONG bus_type, ULONG bus_num, ULONG slot, PVOID buf, ULONG len)
{
	return nt_HalGetBusDataByOffset(bus_type, bus_num, slot, buf, 0, len);
}

static ULONG NTAPI nt_HalTranslateBusAddress(ULONG iface_type, ULONG bus_num,
					       PHYSICAL_ADDRESS bus_addr, PULONG addr_space,
					       PHYSICAL_ADDRESS *xlat_addr)
{
	(void)iface_type;
	(void)bus_num;
	(void)addr_space;
	if (xlat_addr)
		*xlat_addr = bus_addr;
	return 1;
}

static ULONG NTAPI nt_HalQueryRealTimeClock(PTIME_FIELDS tf)
{
	LARGE_INTEGER now = { 0 };

	if (!tf)
		return 0;
	nt_KeQuerySystemTimePrecise(&now);
	nt_RtlTimeToTimeFields(&now, tf);
	return 1;
}

/* ---------------- Thread Context, Jobs, Extended Nt* & Full fltmgr.sys APIs ---------------- */

static NTSTATUS NTAPI nt_PsGetContextThread(PETHREAD thread, PVOID ctx, KPROCESSOR_MODE mode)
{
	(void)thread;
	(void)mode;
	if (!ctx)
		return STATUS_INVALID_PARAMETER;
	memset(ctx, 0, 1232);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsSetContextThread(PETHREAD thread, PVOID ctx, KPROCESSOR_MODE mode)
{
	(void)thread;
	(void)ctx;
	(void)mode;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_PsReferenceProcessFilePointer(PEPROCESS proc, PVOID *out_file)
{
	(void)proc;
	if (out_file)
		*out_file = NULL;
	return STATUS_NOT_SUPPORTED;
}

static UCHAR NTAPI nt_PsGetProcessPriorityClass(PEPROCESS proc)
{
	return gb_ps_get_priority_class(proc);
}

static void NTAPI nt_PsSetProcessPriorityClass(PEPROCESS proc, UCHAR prio)
{
	gb_ps_set_priority_class(proc, prio);
}

static PVOID NTAPI nt_PsGetProcessSecurityPort(PEPROCESS proc)
{
	(void)proc;
	return NULL;
}

static NTSTATUS NTAPI nt_PsChargeProcessPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amt)
{
	(void)proc;
	(void)pool_type;
	(void)amt;
	return STATUS_SUCCESS;
}

static void NTAPI nt_PsReturnProcessPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amt)
{
	(void)proc;
	(void)pool_type;
	(void)amt;
}

static PVOID NTAPI nt_MmAllocateIndependentPages(SIZE_T num_bytes, ULONG node)
{
	(void)node;
	return gb_pool_alloc_impl(num_bytes ? num_bytes : PAGE_SIZE, 0x64496D4DU, true,
				  __builtin_return_address(0));
}

static void NTAPI nt_MmFreeIndependentPages(PVOID base, SIZE_T num_bytes)
{
	(void)num_bytes;
	nt_ExFreePool(base);
}

static ULONG NTAPI nt_MmSetPageProtection(PVOID addr, SIZE_T num_bytes, ULONG new_prot)
{
	(void)addr;
	(void)num_bytes;
	(void)new_prot;
	return 1;
}

static NTSTATUS NTAPI nt_MmQueryWorkingSetInformation(PSIZE_T peak_ws, PSIZE_T cur_ws,
						     PSIZE_T min_ws, PSIZE_T max_ws,
						     PULONG flags)
{
	if (peak_ws)
		*peak_ws = 0;
	if (cur_ws)
		*cur_ws = 0;
	if (min_ws)
		*min_ws = 0;
	if (max_ws)
		*max_ws = 0;
	if (flags)
		*flags = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQuerySystemInformationEx(ULONG info_class, PVOID in_buf, ULONG in_len,
						    PVOID sys_info, ULONG sys_len, PULONG ret_len)
{
	if (gb_topology_class_ex(info_class))
		return gb_topology_query_ex(info_class, true, in_buf, in_len,
					    sys_info, sys_len, ret_len);
	return nt_ZwQuerySystemInformation(info_class, sys_info, sys_len, ret_len);
}

static NTSTATUS NTAPI nt_ZwLockVirtualMemory(HANDLE proc_h, PVOID *base, PSIZE_T sz, ULONG lock_t)
{
	(void)proc_h;
	(void)base;
	(void)sz;
	(void)lock_t;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateThreadEx(PHANDLE th_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					  HANDLE proc_h, PVOID start_r, PVOID arg, ULONG flags,
					  SIZE_T zero_bits, SIZE_T stk_sz, SIZE_T max_stk, PVOID attr)
{
	(void)access;
	(void)oa;
	(void)proc_h;
	(void)start_r;
	(void)arg;
	(void)flags;
	(void)zero_bits;
	(void)stk_sz;
	(void)max_stk;
	(void)attr;
	if (th_h)
		*th_h = NULL;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwQueueApcThread(HANDLE th_h, PVOID apc_r, PVOID a1, PVOID a2, PVOID a3)
{
	(void)th_h;
	(void)apc_r;
	(void)a1;
	(void)a2;
	(void)a3;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwCreateJobObject(PHANDLE job_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	(void)access;
	(void)oa;
	if (!job_h)
		return STATUS_INVALID_PARAMETER;
	*job_h = (HANDLE)(uintptr_t)0x4A4F4200ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwTerminateJobObject(HANDLE job_h, NTSTATUS exit_st)
{
	(void)job_h;
	(void)exit_st;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryInformationJobObject(HANDLE job_h, ULONG cls, PVOID info,
						     ULONG len, PULONG ret_len)
{
	(void)job_h;
	(void)cls;
	if (ret_len)
		*ret_len = len;
	if (info && len > 0)
		memset(info, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetInformationJobObject(HANDLE job_h, ULONG cls, PVOID info, ULONG len)
{
	(void)job_h;
	(void)cls;
	(void)info;
	(void)len;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwAssignProcessToJobObject(HANDLE job_h, HANDLE proc_h)
{
	(void)job_h;
	(void)proc_h;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwIsProcessInJob(HANDLE proc_h, HANDLE job_h)
{
	(void)proc_h;
	(void)job_h;
	return 0x00000123; /* STATUS_PROCESS_NOT_IN_JOB */
}

static NTSTATUS NTAPI nt_ZwCreateSymbolicLinkObject(PHANDLE link_h, ACCESS_MASK access,
						    POBJECT_ATTRIBUTES oa, PUNICODE_STRING target)
{
	(void)access;
	(void)oa;
	(void)target;
	if (!link_h)
		return STATUS_INVALID_PARAMETER;
	*link_h = (HANDLE)(uintptr_t)0x53594D01ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwMakeTemporaryObject(HANDLE h)
{
	(void)h;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwLoadDriver(PUNICODE_STRING drv_svc_name)
{
	char path_a[256];
	const char *leaf;
	const char *p;

	if (!drv_svc_name || gb_utf16_to_ascii(drv_svc_name, path_a, sizeof(path_a)) <= 0)
		return STATUS_INVALID_PARAMETER;
	leaf = path_a;
	for (p = path_a; *p; p++) {
		if (*p == '\\' || *p == '/')
			leaf = p + 1;
	}
	return gb_host_init_driver_by_name(leaf, drv_svc_name);
}

static NTSTATUS NTAPI nt_ZwUnloadDriver(PUNICODE_STRING drv_svc_name)
{
	(void)drv_svc_name;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwQuerySystemEnvironmentValue(PUNICODE_STRING var_name, WCHAR *val_buf,
						       USHORT len, PUSHORT ret_len)
{
	(void)var_name;
	(void)val_buf;
	(void)len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_VARIABLE_NOT_FOUND;
}

static NTSTATUS NTAPI nt_ZwSetSystemEnvironmentValueEx(PUNICODE_STRING var_name, GUID *guid,
						       PVOID val, ULONG len, ULONG attrs)
{
	(void)var_name;
	(void)guid;
	(void)val;
	(void)len;
	(void)attrs;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwCreateSectionEx(PHANDLE sec_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
					   PLARGE_INTEGER max_sz, ULONG page_prot, ULONG alloc_attrs,
					   HANDLE file_h, PVOID ext_params, ULONG ext_cnt)
{
	(void)ext_params;
	(void)ext_cnt;
	return nt_ZwCreateSection(sec_h, access, oa, max_sz, page_prot, alloc_attrs, file_h);
}

static ULONG NTAPI nt_KeCapturePersistentThreadState(PVOID ctx, PETHREAD th, ULONG code,
						     ULONG_PTR p1, ULONG_PTR p2, ULONG_PTR p3,
						     ULONG_PTR p4, PVOID dump_hdr)
{
	(void)ctx;
	(void)th;
	(void)code;
	(void)p1;
	(void)p2;
	(void)p3;
	(void)p4;
	(void)dump_hdr;
	return 0;
}

static NTSTATUS NTAPI nt_RtlImageNtHeaderEx(ULONG flags, PVOID base, ULONGLONG size, PVOID *out_nt)
{
	const char *reason = "output";
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	PVOID nt;

	if (out_nt) {
		/* RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK omits the size bound,
		 * but never bypasses the checked kernel or user copy.
		 */
		nt = gb_read_nt_header(base, flags & 1 ? U64_MAX : size, &reason);
		st = gb_vm_store(out_nt, &nt, sizeof(nt));
		if (!NT_SUCCESS(st))
			reason = "output";
		else if (!nt)
			st = STATUS_INVALID_IMAGE_FORMAT;
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st))) {
		PEPROCESS proc = gb_ps_current_process();
		struct task_struct *task = proc ? gb_ps_get_task(proc) : NULL;

		gb_trace_image_failure("RtlImageNtHeaderEx", flags, task, st, reason);
		if (task)
			put_task_struct(task);
	}
	return st;
}

static NTSTATUS NTAPI nt_RtlFindMessage(PVOID base, ULONG type, ULONG lang, ULONG msg_id,
					PVOID *msg_entry)
{
	(void)base;
	(void)type;
	(void)lang;
	(void)msg_id;
	if (msg_entry)
		*msg_entry = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_RtlCompressBuffer(USHORT fmt_eng, const UCHAR *uncomp, ULONG uncomp_sz,
					   PUCHAR comp, ULONG comp_sz, ULONG chunk_sz,
					   PULONG final_sz, PVOID workspace)
{
	(void)fmt_eng;
	(void)uncomp;
	(void)uncomp_sz;
	(void)comp;
	(void)comp_sz;
	(void)chunk_sz;
	(void)workspace;
	if (final_sz)
		*final_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static ULONG NTAPI nt_RtlPrefixString(const ANSI_STRING *prefix, const ANSI_STRING *str,
					BOOLEAN case_insensitive)
{
	ANSI_STRING slice;

	if (!prefix || !str || prefix->Length > str->Length)
		return 0;
	slice.Length = prefix->Length;
	slice.MaximumLength = prefix->Length;
	slice.Buffer = str->Buffer;
	return nt_RtlEqualString(prefix, &slice, case_insensitive);
}

static NTSTATUS NTAPI nt_RtlAppendAsciizToString(ANSI_STRING *dst, const char *src)
{
	size_t slen;

	if (!dst)
		return STATUS_INVALID_PARAMETER;
	if (!src)
		return STATUS_SUCCESS;
	slen = strlen(src);
	if ((size_t)dst->Length + slen > (size_t)dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst->Buffer + dst->Length, src, slen);
	dst->Length = (USHORT)(dst->Length + slen);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAppendStringToString(ANSI_STRING *dst, const ANSI_STRING *src)
{
	if (!dst || !src)
		return STATUS_INVALID_PARAMETER;
	if ((size_t)dst->Length + src->Length > (size_t)dst->MaximumLength)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst->Buffer + dst->Length, src->Buffer, src->Length);
	dst->Length = (USHORT)(dst->Length + src->Length);
	return STATUS_SUCCESS;
}

static WCHAR NTAPI nt_RtlAnsiCharToUnicodeChar(PUCHAR *src_ptr)
{
	WCHAR c;

	if (!src_ptr || !*src_ptr)
		return 0;
	c = (WCHAR)(**src_ptr);
	(*src_ptr)++;
	return c;
}

static CCHAR NTAPI nt_RtlFindMostSignificantBit(ULONGLONG set)
{
	return set ? (CCHAR)__fls(set) : -1;
}

static CCHAR NTAPI nt_RtlFindLeastSignificantBit(ULONGLONG set)
{
	return set ? (CCHAR)__ffs(set) : -1;
}

static void NTAPI nt_SeAuditHardLinkCreation(PUNICODE_STRING file_name, PUNICODE_STRING link_name,
					     BOOLEAN ok)
{
	(void)file_name;
	(void)link_name;
	(void)ok;
}

static NTSTATUS NTAPI nt_SeQuerySecurityDescriptorInfo(PULONG sec_info, PVOID sd, PULONG len,
						       PVOID *obj_sd)
{
	ULONG needed = 0;
	NTSTATUS st;

	if (!len)
		return STATUS_INVALID_PARAMETER;
	if (obj_sd && *obj_sd) {
		ULONG cap = *len;

		st = nt_RtlAbsoluteToSelfRelativeSD(*obj_sd, sd, &cap);
		*len = cap;
		return st;
	}
	st = nt_ZwQuerySecurityObject(NULL, sec_info ? *sec_info : 0U, sd, *len, &needed);
	*len = needed;
	return st;
}

static NTSTATUS NTAPI nt_SeSetSecurityDescriptorInfo(PVOID obj, PULONG sec_info, PVOID mod_sd,
						     PVOID *obj_sd, ULONG pool_type,
						     PVOID generic_map)
{
	(void)obj;
	(void)sec_info;
	(void)mod_sd;
	(void)obj_sd;
	(void)pool_type;
	(void)generic_map;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ObSetHandleAttributes(HANDLE h, PVOID info, KPROCESSOR_MODE mode)
{
	(void)h;
	(void)info;
	(void)mode;
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_ObFindHandleForObject(PEPROCESS proc, PVOID obj, PVOID obj_type,
					      PVOID info, PHANDLE out_h)
{
	struct gb_obj_handle_info {
		ULONG HandleAttributes;
		ACCESS_MASK GrantedAccess;
	} *hinfo = (struct gb_obj_handle_info *)info;
	ULONG match_attrs = hinfo ? hinfo->HandleAttributes : 0;
	ACCESS_MASK match_access = hinfo ? hinfo->GrantedAccess : 0;

	return gb_ob_find_handle_for_object(proc, obj, (POBJECT_TYPE)obj_type,
					    match_attrs, match_access, out_h) ? 1 : 0;
}

static NTSTATUS NTAPI nt_ObQueryTypeName(PVOID obj, PUNICODE_STRING name, ULONG len, PULONG needed)
{
	return nt_ObQueryNameString(obj, name, len, needed);
}

/* Additional fltmgr.sys Minifilter Shims */
static NTSTATUS NTAPI flt_FltEnumerateListStub(PVOID a, ULONG b, PVOID c, ULONG d, PULONG ret)
{
	(void)a;
	(void)b;
	(void)c;
	(void)d;
	if (ret)
		*ret = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltEnumerate3Stub(PVOID list, ULONG sz, PULONG ret)
{
	(void)list;
	(void)sz;
	if (ret)
		*ret = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltEnumerate4Stub(PVOID owner, PVOID list, ULONG sz, PULONG ret)
{
	(void)owner;
	(void)list;
	(void)sz;
	if (ret)
		*ret = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetFilterFromName(PCUNICODE_STRING name, PVOID *ret_filter)
{
	(void)name;
	if (ret_filter)
		*ret_filter = NULL;
	return STATUS_FLT_NO_DEVICE_OBJECT;
}

static NTSTATUS NTAPI flt_FltGetInfoStub(PVOID obj, ULONG cls, PVOID buf, ULONG len, PULONG ret)
{
	(void)obj;
	(void)cls;
	if (ret)
		*ret = 0;
	if (buf && len > 0)
		memset(buf, 0, len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetVolumeFromName(PVOID filter, PCUNICODE_STRING name, PVOID *ret_vol)
{
	(void)filter;
	(void)name;
	if (ret_vol)
		*ret_vol = (PVOID)(uintptr_t)1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetVolumeFromFileObject(PVOID filter, PVOID file_obj, PVOID *ret_vol)
{
	(void)filter;
	(void)file_obj;
	if (ret_vol)
		*ret_vol = (PVOID)(uintptr_t)1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetVolumeInstanceFromName(PVOID filter, PVOID vol,
						       PCUNICODE_STRING name, PVOID *ret_inst)
{
	(void)filter;
	(void)vol;
	(void)name;
	if (ret_inst)
		*ret_inst = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltGetDeviceObject(PVOID vol, PDEVICE_OBJECT *dev)
{
	(void)vol;
	if (dev)
		*dev = NULL;
	return STATUS_FLT_NO_DEVICE_OBJECT;
}

static NTSTATUS NTAPI flt_FltGetAdjacentInstance(PVOID inst, PVOID *out_inst)
{
	(void)inst;
	if (out_inst)
		*out_inst = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltAttachVolume(PVOID filter, PVOID vol, PCUNICODE_STRING name,
					  PVOID *ret_inst)
{
	(void)filter;
	(void)vol;
	(void)name;
	if (ret_inst)
		*ret_inst = (PVOID)(uintptr_t)1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltAttachVolumeAtAltitude(PVOID filter, PVOID vol, PCUNICODE_STRING alt,
						    PCUNICODE_STRING name, PVOID *ret_inst)
{
	(void)alt;
	return flt_FltAttachVolume(filter, vol, name, ret_inst);
}

static NTSTATUS NTAPI flt_FltDetachVolume(PVOID filter, PVOID vol, PCUNICODE_STRING name)
{
	(void)filter;
	(void)vol;
	(void)name;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltIsVolumeWritable(PVOID obj, PBOOLEAN writable)
{
	(void)obj;
	if (writable)
		*writable = 1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltIsDirectory(PVOID file_obj, PVOID inst, PBOOLEAN is_dir)
{
	(void)file_obj;
	(void)inst;
	if (is_dir)
		*is_dir = 0;
	return STATUS_SUCCESS;
}

static ULONG NTAPI flt_FltIsIoCanceled(PVOID data)
{
	(void)data;
	return 0;
}

static ULONG NTAPI flt_FltCancelIo(PVOID data)
{
	(void)data;
	return 1;
}

static void NTAPI flt_FltCompletePendedOp(PVOID data, ULONG ret_status, PVOID ctx)
{
	(void)data;
	(void)ret_status;
	(void)ctx;
}

static ULONG NTAPI flt_FltDoCompletionProcessingWhenSafe(PVOID data, PVOID objs, PVOID ctx,
							 ULONG flags, PVOID safe_cb, PULONG ret_st)
{
	(void)data;
	(void)objs;
	(void)ctx;
	(void)flags;
	(void)safe_cb;
	if (ret_st)
		*ret_st = 0;
	return 1;
}

static NTSTATUS NTAPI flt_FltGetDestName(PVOID data, PVOID root_dir, PVOID new_name, ULONG len,
					 ULONG opts, PVOID *ret_info)
{
	(void)data;
	(void)root_dir;
	(void)new_name;
	(void)len;
	(void)opts;
	if (ret_info)
		*ret_info = NULL;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI flt_FltGetTunneledName(PVOID data, PVOID name_info, PVOID *ret_info)
{
	(void)data;
	(void)name_info;
	if (ret_info)
		*ret_info = NULL;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltReferencePtr(PVOID p)
{
	(void)p;
}

static void NTAPI flt_FltGetContexts(PVOID objs, ULONG desired, PVOID ctxs)
{
	(void)objs;
	(void)desired;
	if (ctxs)
		memset(ctxs, 0, 56);
}

static void NTAPI flt_FltReleaseContexts(PVOID ctxs)
{
	(void)ctxs;
}

static ULONG NTAPI flt_FltSupportsContextsTrue(PVOID obj)
{
	(void)obj;
	return 1;
}

static NTSTATUS NTAPI flt_FltFlushBuffers(PVOID inst, PVOID file_obj)
{
	(void)inst;
	(void)file_obj;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltQueryDirectoryFile(PVOID inst, PVOID file_obj, PVOID info, ULONG len,
						ULONG info_class, BOOLEAN single, PUNICODE_STRING name,
						BOOLEAN restart, PULONG len_ret)
{
	(void)inst;
	(void)file_obj;
	(void)info;
	(void)len;
	(void)info_class;
	(void)single;
	(void)name;
	(void)restart;
	if (len_ret)
		*len_ret = 0;
	return STATUS_NO_MORE_FILES;
}

static NTSTATUS NTAPI flt_FltDeviceIoControlFile(PVOID inst, PVOID file_obj, ULONG code,
						 PVOID in_buf, ULONG in_len, PVOID out_buf,
						 ULONG out_len, PULONG len_ret)
{
	(void)inst;
	(void)file_obj;
	(void)code;
	(void)in_buf;
	(void)in_len;
	(void)out_buf;
	(void)out_len;
	if (len_ret)
		*len_ret = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI flt_FltSetSecurityObject(PVOID inst, PVOID file_obj, ULONG sec_info, PVOID sd)
{
	(void)inst;
	(void)file_obj;
	(void)sec_info;
	(void)sd;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltGetRequestorSessionId(PVOID data, PULONG sid)
{
	(void)data;
	if (sid)
		*sid = 1;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltRequestOperationStatusCallback(PVOID data, PVOID cb, PVOID ctx)
{
	(void)data;
	(void)cb;
	(void)ctx;
	return STATUS_SUCCESS;
}

static const char *NTAPI flt_FltGetIrpName(UCHAR major_fn)
{
	(void)major_fn;
	return "IRP_MJ_UNKNOWN";
}

static NTSTATUS NTAPI flt_FltParseFileName(PCUNICODE_STRING name, PUNICODE_STRING ext,
					   PUNICODE_STRING stream, PUNICODE_STRING final_comp)
{
	if (ext)
		ext->Length = 0;
	if (stream)
		stream->Length = 0;
	if (final_comp && name)
		*final_comp = *name;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltLockUserBuffer(PVOID data)
{
	(void)data;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI flt_FltCheckAndGrowNameControl(PVOID name_ctrl, USHORT new_sz)
{
	(void)name_ctrl;
	(void)new_sz;
	return STATUS_SUCCESS;
}

static void NTAPI flt_FltPurgeFileNameInformationCache(PVOID filter, PVOID inst)
{
	(void)filter;
	(void)inst;
}

static NTSTATUS NTAPI flt_FltQueueGenericWorkItem(PVOID wi, PVOID flt_obj, PVOID fn,
						  ULONG qtype, PVOID ctx)
{
	(void)wi;
	(void)flt_obj;
	(void)fn;
	(void)qtype;
	(void)ctx;
	return STATUS_SUCCESS;
}

/* ---------------- TraceControl, Firmware, Boot, Partition & RTL Generic/AVL Tables ---------------- */

static NTSTATUS NTAPI nt_ZwTraceControl(ULONG fn_code, PVOID in_buf, ULONG in_len,
					PVOID out_buf, ULONG out_len, PULONG ret_len)
{
	(void)fn_code;
	(void)in_buf;
	(void)in_len;
	if (out_buf && out_len > 0)
		memset(out_buf, 0, out_len);
	if (ret_len)
		*ret_len = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwTraceEvent(HANDLE trace_h, ULONG flags, ULONG field_sz, PVOID fields)
{
	(void)trace_h;
	(void)flags;
	(void)field_sz;
	(void)fields;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoEnumerateDeviceObjectList(PDRIVER_OBJECT drv, PDEVICE_OBJECT *list,
						     ULONG list_sz, PULONG actual_cnt)
{
	ULONG cap = list_sz / sizeof(PDEVICE_OBJECT);
	ULONG n = 0, i = 0;
	PDEVICE_OBJECT dev;

	if (!drv || !actual_cnt)
		return STATUS_INVALID_PARAMETER;
	for (dev = drv->DeviceObject; dev; dev = dev->NextDevice)
		n++;
	*actual_cnt = n;
	if (!list || n > cap)
		return STATUS_BUFFER_TOO_SMALL;
	/* Per WDK, IoEnumerateDeviceObjectList takes an Ob reference on each returned device. */
	for (dev = drv->DeviceObject; dev && i < n; dev = dev->NextDevice, i++) {
		nt_ObfReferenceObject(dev);
		list[i] = dev;
	}
	return STATUS_SUCCESS;
}

static LONGLONG NTAPI nt_PsGetProcessExitTime(void)
{
	return 0;
}

static ULONG NTAPI nt_PsGetProcessExitProcessCalled(PEPROCESS proc)
{
	return (proc && gb_ps_signaled(proc)) ? 1 : 0;
}

static NTSTATUS NTAPI nt_KeQueryAuxiliaryCounterFrequency(PULONGLONG freq)
{
	if (freq)
		*freq = 10000000ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_KeConvertPerformanceCounterToAuxiliaryCounter(ULONGLONG perf_val,
								       PULONGLONG aux_val,
								       PULONGLONG err)
{
	if (aux_val)
		*aux_val = perf_val;
	if (err)
		*err = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryBootEntryOrder(PULONG ids, PULONG count)
{
	(void)ids;
	if (count)
		*count = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryBootOptions(PVOID opts, PULONG len)
{
	(void)opts;
	if (len)
		*len = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwEnumerateBootEntries(PVOID buf, PULONG len)
{
	(void)buf;
	if (len)
		*len = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwQueryInstallUILanguage(PUSHORT lang_id)
{
	if (lang_id)
		*lang_id = 0x0409U;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwSetSystemTime(PLARGE_INTEGER new_t, PLARGE_INTEGER prev_t)
{
	(void)new_t;
	if (prev_t)
		nt_KeQuerySystemTimePrecise(prev_t);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwShutdownSystem(ULONG action)
{
	(void)action;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_ZwDisplayString(PUNICODE_STRING str)
{
	char tmp[128];

	if (str && gb_utf16_to_ascii(str, tmp, sizeof(tmp)) > 0)
		pr_info("glassbone[nt]: ZwDisplayString: %s\n", tmp);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ZwOpenPartition(PHANDLE part_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa)
{
	(void)access;
	(void)oa;
	if (!part_h)
		return STATUS_INVALID_PARAMETER;
	*part_h = (HANDLE)(uintptr_t)0x50415254ULL;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_ExGetSystemFirmwareTable(ULONG prov_sig, ULONG tbl_id, PVOID buf,
						  ULONG len, PULONG ret_len)
{
	(void)prov_sig;
	(void)tbl_id;
	(void)buf;
	(void)len;
	if (ret_len)
		*ret_len = 0;
	return STATUS_NOT_FOUND;
}

static ULONG NTAPI nt_RtlGetProductInfo(ULONG major, ULONG minor, ULONG sp_maj, ULONG sp_min,
					  PULONG prod_type)
{
	(void)major;
	(void)minor;
	(void)sp_maj;
	(void)sp_min;
	if (prod_type)
		*prod_type = 0x00000030U; /* PRODUCT_PROFESSIONAL */
	return 1;
}

static LONG NTAPI nt_RtlCompareUnicodeStrings(const WCHAR *s1, SIZE_T len1,
					      const WCHAR *s2, SIZE_T len2,
					      BOOLEAN case_insensitive)
{
	SIZE_T i, n = min_t(SIZE_T, len1, len2);

	for (i = 0; i < n; i++) {
		WCHAR c1 = case_insensitive ? gb_upcase_wchar(s1[i]) : s1[i];
		WCHAR c2 = case_insensitive ? gb_upcase_wchar(s2[i]) : s2[i];

		if (c1 != c2)
			return (LONG)c1 - (LONG)c2;
	}
	if (len1 == len2)
		return 0;
	return (len1 < len2) ? -1 : 1;
}

/* Clean-room RTL_AVL_TABLE (0x68B) & RTL_GENERIC_TABLE (0x48B) with exact WDK x64 ABI */
struct gb_rtl_table_node {
	struct list_head list;
	ULONG            buf_size;
	u8               data[];
};

struct gb_rtl_avl_table_hdr {
	struct list_head          head;          /* +0x00 (BalancedRoot.Parent/LeftChild) */
	PVOID                     _pad_10[2];    /* +0x10 (RightChild, Balance/Reserved) */
	struct gb_rtl_table_node *enum_cursor;   /* +0x20 (OrderedPointer) */
	ULONG                     which_ordered; /* +0x28 (WhichOrderedElement) */
	ULONG                     count;         /* +0x2C (NumberGenericTableElements) */
	ULONG                     depth;         /* +0x30 (DepthOfTree) */
	ULONG                     _pad_34;       /* +0x34 */
	PVOID                     restart_key;   /* +0x38 (RestartKey) */
	ULONG                     delete_count;  /* +0x40 (DeleteCount) */
	ULONG                     _pad_44;       /* +0x44 */
	void                     *compare_fn;    /* +0x48 (CompareRoutine) */
	void                     *alloc_fn;      /* +0x50 (AllocateRoutine) */
	void                     *free_fn;       /* +0x58 (FreeRoutine) */
	PVOID                     table_ctx;     /* +0x60 (TableContext) */
};
_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, count) == 0x2C, "RTL_AVL_TABLE.NumberGenericTableElements");
_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, compare_fn) == 0x48, "RTL_AVL_TABLE.CompareRoutine");
_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, table_ctx) == 0x60, "RTL_AVL_TABLE.TableContext");
_Static_assert(sizeof(struct gb_rtl_avl_table_hdr) == 0x68, "sizeof(RTL_AVL_TABLE)");

struct gb_rtl_gen_table_hdr {
	PVOID                     table_root;    /* +0x00 (TableRoot) */
	struct list_head          head;          /* +0x08 (InsertOrderList) */
	struct gb_rtl_table_node *enum_cursor;   /* +0x18 (OrderedPointer) */
	ULONG                     which_ordered; /* +0x20 (WhichOrderedElement) */
	ULONG                     count;         /* +0x24 (NumberGenericTableElements) */
	void                     *compare_fn;    /* +0x28 (CompareRoutine) */
	void                     *alloc_fn;      /* +0x30 (AllocateRoutine) */
	void                     *free_fn;       /* +0x38 (FreeRoutine) */
	PVOID                     table_ctx;     /* +0x40 (TableContext) */
};
_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, count) == 0x24, "RTL_GENERIC_TABLE.NumberGenericTableElements");
_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, compare_fn) == 0x28, "RTL_GENERIC_TABLE.CompareRoutine");
_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, table_ctx) == 0x40, "RTL_GENERIC_TABLE.TableContext");
_Static_assert(sizeof(struct gb_rtl_gen_table_hdr) == 0x48, "sizeof(RTL_GENERIC_TABLE)");

static PVOID gb_rtl_table_lookup(PVOID table, struct list_head *head, void *compare_fn, PVOID buf)
{
	struct gb_rtl_table_node *n;

	if (!table || !buf || !compare_fn)
		return NULL;
	list_for_each_entry(n, head, list) {
		ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
						  (u64)(uintptr_t)table,
						  (u64)(uintptr_t)buf,
						  (u64)(uintptr_t)n->data);
		if (cmp == 2) /* GenericEqual */
			return n->data;
	}
	return NULL;
}

static PVOID gb_rtl_table_insert(PVOID table, struct list_head *head, ULONG *count,
				 void *compare_fn, void *alloc_fn,
				 PVOID buf, ULONG buf_sz, PBOOLEAN new_elem)
{
	struct gb_rtl_table_node *n;
	PVOID existing;

	if (!table || !buf) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	existing = gb_rtl_table_lookup(table, head, compare_fn, buf);
	if (existing) {
		if (new_elem)
			*new_elem = 0;
		return existing;
	}
	if (alloc_fn)
		n = (struct gb_rtl_table_node *)(uintptr_t)gb_win64_call2(
			alloc_fn, (u64)(uintptr_t)table,
			(u64)(sizeof(*n) + buf_sz));
	else
		n = gb_pool_alloc_common(sizeof(*n) + buf_sz, 0x6C764152U, true);
	if (!n) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	n->buf_size = buf_sz;
	memcpy(n->data, buf, buf_sz);
	if (compare_fn) {
		struct gb_rtl_table_node *pos;
		bool inserted = false;

		list_for_each_entry(pos, head, list) {
			ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
							  (u64)(uintptr_t)table,
							  (u64)(uintptr_t)buf,
							  (u64)(uintptr_t)pos->data);
			if (cmp == 0) { /* GenericLessThan: insert before pos */
				list_add_tail(&n->list, &pos->list);
				inserted = true;
				break;
			}
		}
		if (!inserted)
			list_add_tail(&n->list, head);
	} else {
		list_add_tail(&n->list, head);
	}
	(*count)++;
	if (new_elem)
		*new_elem = 1;
	return n->data;
}

static BOOLEAN gb_rtl_table_delete(PVOID table, struct list_head *head, ULONG *count,
				   struct gb_rtl_table_node **cursor,
				   void *compare_fn, void *free_fn, PVOID buf)
{
	struct gb_rtl_table_node *n, *tmp;

	if (!table || !buf || !compare_fn)
		return 0;
	list_for_each_entry_safe(n, tmp, head, list) {
		ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
						  (u64)(uintptr_t)table,
						  (u64)(uintptr_t)buf,
						  (u64)(uintptr_t)n->data);
		if (cmp == 2) {
			if (*cursor == n)
				*cursor = NULL;
			list_del(&n->list);
			if (*count > 0)
				(*count)--;
			if (free_fn)
				gb_win64_call2(free_fn, (u64)(uintptr_t)table, (u64)(uintptr_t)n);
			else
				nt_ExFreePool(n);
			return 1;
		}
	}
	return 0;
}

/* A table of zeros is an empty one: win32k cleans up processes whose tables were never set up. */
static bool gb_rtl_table_is_empty(const struct list_head *head)
{
	return !head->next || list_empty(head);
}

static PVOID gb_rtl_table_enum(struct list_head *head, struct gb_rtl_table_node **cursor,
			       BOOLEAN restart)
{
	if (gb_rtl_table_is_empty(head))
		return NULL;
	if (restart || !*cursor) {
		*cursor = list_first_entry(head, struct gb_rtl_table_node, list);
		return (*cursor)->data;
	}
	if (list_is_last(&(*cursor)->list, head)) {
		*cursor = NULL;
		return NULL;
	}
	*cursor = list_next_entry(*cursor, list);
	return (*cursor)->data;
}

static PVOID gb_rtl_table_enum_nosplay(struct list_head *head, PVOID *restart_key)
{
	struct gb_rtl_table_node *cur;

	if (!restart_key || gb_rtl_table_is_empty(head))
		return NULL;
	cur = (struct gb_rtl_table_node *)(*restart_key);
	if (!cur) {
		cur = list_first_entry(head, struct gb_rtl_table_node, list);
		*restart_key = cur;
		return cur->data;
	}
	if (list_is_last(&cur->list, head)) {
		*restart_key = NULL;
		return NULL;
	}
	cur = list_next_entry(cur, list);
	*restart_key = cur;
	return cur->data;
}

static PVOID gb_rtl_table_get_elem(struct list_head *head, ULONG idx)
{
	struct gb_rtl_table_node *n;
	ULONG i = 0;

	if (gb_rtl_table_is_empty(head))
		return NULL;
	list_for_each_entry(n, head, list) {
		if (i == idx)
			return n->data;
		i++;
	}
	return NULL;
}

static void NTAPI nt_RtlInitializeGenericTableAvl(PVOID table, void *compare_fn, void *alloc_fn,
						  void *free_fn, PVOID ctx)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	if (!t)
		return;
	memset(t, 0, sizeof(*t));
	INIT_LIST_HEAD(&t->head);
	t->compare_fn = compare_fn;
	t->alloc_fn = alloc_fn;
	t->free_fn = free_fn;
	t->table_ctx = ctx;
}

static PVOID NTAPI nt_RtlLookupElementGenericTableAvl(PVOID table, PVOID buf)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_lookup(table, &t->head, t->compare_fn, buf) : NULL;
}

static PVOID NTAPI nt_RtlInsertElementGenericTableAvl(PVOID table, PVOID buf, ULONG buf_sz,
						      PBOOLEAN new_elem)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	if (!t) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	return gb_rtl_table_insert(table, &t->head, &t->count, t->compare_fn, t->alloc_fn,
				   buf, buf_sz, new_elem);
}

static ULONG NTAPI nt_RtlDeleteElementGenericTableAvl(PVOID table, PVOID buf)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;
	BOOLEAN ok;

	if (!t)
		return 0;
	ok = gb_rtl_table_delete(table, &t->head, &t->count, &t->enum_cursor,
				 t->compare_fn, t->free_fn, buf);
	if (ok)
		t->delete_count++;
	return ok;
}

#ifndef STATUS_NO_MATCH
#define STATUS_NO_MATCH          ((NTSTATUS)0xC0000272L)
#endif
#ifndef STATUS_NO_MORE_MATCHES
#define STATUS_NO_MORE_MATCHES   ((NTSTATUS)0xC0000273L)
#endif
#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND         ((NTSTATUS)0xC0000225L)
#endif

static PVOID NTAPI nt_RtlEnumerateGenericTableLikeADirectory(PVOID table,
							     void *match_fn,
							     PVOID match_data,
							     ULONG next_flag,
							     PVOID *restart_key,
							     PULONG delete_count,
							     PVOID buffer)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;
	struct gb_rtl_table_node *cur = NULL;
	bool key_valid = false;

	if (!t)
		return NULL;
	if (list_empty(&t->head)) {
		if (restart_key)
			*restart_key = NULL;
		if (delete_count)
			*delete_count = t->delete_count;
		return NULL;
	}

	if (restart_key && *restart_key &&
	    (!delete_count || *delete_count == t->delete_count)) {
		/* Verify *restart_key still lives in t->head before dereferencing. */
		struct gb_rtl_table_node *probe;

		list_for_each_entry(probe, &t->head, list) {
			if ((PVOID)probe == *restart_key) {
				cur = probe;
				key_valid = true;
				break;
			}
		}
	}

	if (key_valid) {
		if (next_flag) {
			if (list_is_last(&cur->list, &t->head)) {
				*restart_key = NULL;
				if (delete_count)
					*delete_count = t->delete_count;
				return NULL;
			}
			cur = list_next_entry(cur, list);
		}
	} else if (buffer && t->compare_fn) {
		struct gb_rtl_table_node *pos;

		list_for_each_entry(pos, &t->head, list) {
			ULONG cmp = (ULONG)gb_win64_call3(t->compare_fn,
							  (u64)(uintptr_t)table,
							  (u64)(uintptr_t)buffer,
							  (u64)(uintptr_t)pos->data);
			if (cmp == 2) { /* GenericEqual */
				if (!next_flag) {
					cur = pos;
				} else if (!list_is_last(&pos->list, &t->head)) {
					cur = list_next_entry(pos, list);
				}
				break;
			}
			if (cmp == 0) { /* buffer < pos->data: first element strictly greater */
				cur = pos;
				break;
			}
		}
	} else {
		cur = list_first_entry(&t->head, struct gb_rtl_table_node, list);
	}

	while (cur) {
		bool matched = true;

		if (match_fn) {
			NTSTATUS mst = (NTSTATUS)gb_win64_call3(match_fn,
								(u64)(uintptr_t)table,
								(u64)(uintptr_t)cur->data,
								(u64)(uintptr_t)match_data);
			if (mst == STATUS_NO_MORE_MATCHES) {
				if (restart_key)
					*restart_key = NULL;
				if (delete_count)
					*delete_count = t->delete_count;
				return NULL;
			}
			matched = (mst == STATUS_SUCCESS);
		}
		if (matched) {
			if (restart_key)
				*restart_key = cur;
			if (delete_count)
				*delete_count = t->delete_count;
			return cur->data;
		}
		if (list_is_last(&cur->list, &t->head))
			break;
		cur = list_next_entry(cur, list);
	}

	if (restart_key)
		*restart_key = NULL;
	if (delete_count)
		*delete_count = t->delete_count;
	return NULL;
}

/* ---------------- Red-Black Tree (RTL_RB_TREE / RTL_BALANCED_NODE) ---------------- */

struct gb_rtl_rb_node {
	struct gb_rtl_rb_node *children[2]; /* 0 = Left, 1 = Right */
	ULONG_PTR              parent_val;  /* bit 0 = Red, & ~3ULL = Parent */
};

struct gb_rtl_rb_tree {
	struct gb_rtl_rb_node *root;
	union {
		u8                     encoded; /* bit 0 = Encoded (pointer XOR) */
		struct gb_rtl_rb_node *min;
	};
};

static inline bool gb_rb_encoded(const struct gb_rtl_rb_tree *t)
{
	return (t->encoded & 1U) != 0;
}

static inline struct gb_rtl_rb_node *gb_rb_decode_ptr(bool enc, const void *base, ULONG_PTR raw)
{
	if (!raw)
		return NULL;
	return (struct gb_rtl_rb_node *)(enc ? (raw ^ (ULONG_PTR)base) : raw);
}

static inline ULONG_PTR gb_rb_encode_ptr(bool enc, const void *base, struct gb_rtl_rb_node *ptr)
{
	if (!ptr)
		return 0;
	return enc ? ((ULONG_PTR)ptr ^ (ULONG_PTR)base) : (ULONG_PTR)ptr;
}

static inline struct gb_rtl_rb_node *gb_rb_root(const struct gb_rtl_rb_tree *t)
{
	return gb_rb_decode_ptr(gb_rb_encoded(t), t, (ULONG_PTR)t->root);
}

static inline void gb_rb_set_root(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n)
{
	t->root = (struct gb_rtl_rb_node *)gb_rb_encode_ptr(gb_rb_encoded(t), t, n);
}

static inline struct gb_rtl_rb_node *gb_rb_min(const struct gb_rtl_rb_tree *t)
{
	ULONG_PTR raw = (ULONG_PTR)t->min & ~1ULL;

	return gb_rb_decode_ptr(gb_rb_encoded(t), t, raw);
}

static inline void gb_rb_set_min(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n)
{
	bool enc = gb_rb_encoded(t);
	ULONG_PTR raw = gb_rb_encode_ptr(enc, t, n);

	t->min = (struct gb_rtl_rb_node *)(raw | (enc ? 1ULL : 0ULL));
}

static inline struct gb_rtl_rb_node *gb_rb_child(const struct gb_rtl_rb_tree *t,
						 const struct gb_rtl_rb_node *n, int side)
{
	return gb_rb_decode_ptr(gb_rb_encoded(t), n, (ULONG_PTR)n->children[side]);
}

static inline void gb_rb_set_child(const struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n,
				   int side, struct gb_rtl_rb_node *c)
{
	n->children[side] = (struct gb_rtl_rb_node *)gb_rb_encode_ptr(gb_rb_encoded(t), n, c);
}

static inline struct gb_rtl_rb_node *gb_rb_parent(const struct gb_rtl_rb_tree *t,
						  const struct gb_rtl_rb_node *n)
{
	ULONG_PTR raw = n->parent_val & ~3ULL;

	return gb_rb_decode_ptr(gb_rb_encoded(t), n, raw);
}

static inline bool gb_rb_is_red(const struct gb_rtl_rb_node *n)
{
	return n && (n->parent_val & 1ULL) != 0;
}

static inline void gb_rb_set_parent_color(const struct gb_rtl_rb_tree *t,
					  struct gb_rtl_rb_node *n,
					  struct gb_rtl_rb_node *p, bool red)
{
	ULONG_PTR raw = gb_rb_encode_ptr(gb_rb_encoded(t), n, p) & ~3ULL;

	n->parent_val = raw | (red ? 1ULL : 0ULL);
}

static inline void gb_rb_set_red(struct gb_rtl_rb_node *n, bool red)
{
	if (red)
		n->parent_val |= 1ULL;
	else
		n->parent_val &= ~1ULL;
}

static void gb_rb_rotate(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *x, int dir)
{
	int opp = dir ^ 1;
	struct gb_rtl_rb_node *y = gb_rb_child(t, x, opp);
	struct gb_rtl_rb_node *y_sub, *xp;

	if (!y)
		return;
	y_sub = gb_rb_child(t, y, dir);
	gb_rb_set_child(t, x, opp, y_sub);
	if (y_sub)
		gb_rb_set_parent_color(t, y_sub, x, gb_rb_is_red(y_sub));

	xp = gb_rb_parent(t, x);
	gb_rb_set_parent_color(t, y, xp, gb_rb_is_red(y));
	if (!xp)
		gb_rb_set_root(t, y);
	else if (gb_rb_child(t, xp, dir) == x)
		gb_rb_set_child(t, xp, dir, y);
	else
		gb_rb_set_child(t, xp, opp, y);

	gb_rb_set_child(t, y, dir, x);
	gb_rb_set_parent_color(t, x, y, gb_rb_is_red(x));
}

static void gb_rb_transplant(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *u,
			     struct gb_rtl_rb_node *v)
{
	struct gb_rtl_rb_node *up = gb_rb_parent(t, u);

	if (!up)
		gb_rb_set_root(t, v);
	else if (gb_rb_child(t, up, 0) == u)
		gb_rb_set_child(t, up, 0, v);
	else
		gb_rb_set_child(t, up, 1, v);
	if (v)
		gb_rb_set_parent_color(t, v, up, gb_rb_is_red(v));
}

static void NTAPI nt_RtlRbInsertNodeEx(PVOID raw_tree, PVOID raw_parent,
				       BOOLEAN right, PVOID raw_node)
{
	struct gb_rtl_rb_tree *t = (struct gb_rtl_rb_tree *)raw_tree;
	struct gb_rtl_rb_node *parent = (struct gb_rtl_rb_node *)raw_parent;
	struct gb_rtl_rb_node *node = (struct gb_rtl_rb_node *)raw_node;
	struct gb_rtl_rb_node *p, *g, *u, *root;

	if (!t || !node)
		return;
	node->children[0] = NULL;
	node->children[1] = NULL;

	if (!parent) {
		gb_rb_set_parent_color(t, node, NULL, false);
		gb_rb_set_root(t, node);
		gb_rb_set_min(t, node);
		return;
	}

	gb_rb_set_parent_color(t, node, parent, true);
	gb_rb_set_child(t, parent, right ? 1 : 0, node);
	if (!right && parent == gb_rb_min(t))
		gb_rb_set_min(t, node);

	while ((p = gb_rb_parent(t, node)) != NULL && gb_rb_is_red(p)) {
		int p_side;

		g = gb_rb_parent(t, p);
		if (!g)
			break;
		p_side = (gb_rb_child(t, g, 0) == p) ? 0 : 1;
		u = gb_rb_child(t, g, p_side ^ 1);
		if (gb_rb_is_red(u)) {
			gb_rb_set_red(p, false);
			gb_rb_set_red(u, false);
			gb_rb_set_red(g, true);
			node = g;
		} else {
			if (gb_rb_child(t, p, p_side ^ 1) == node) {
				node = p;
				gb_rb_rotate(t, node, p_side);
				p = gb_rb_parent(t, node);
				g = p ? gb_rb_parent(t, p) : NULL;
			}
			if (p)
				gb_rb_set_red(p, false);
			if (g) {
				gb_rb_set_red(g, true);
				gb_rb_rotate(t, g, p_side ^ 1);
			}
			break;
		}
	}
	root = gb_rb_root(t);
	if (root)
		gb_rb_set_red(root, false);
}

static void NTAPI nt_RtlRbRemoveNode(PVOID raw_tree, PVOID raw_node)
{
	struct gb_rtl_rb_tree *t = (struct gb_rtl_rb_tree *)raw_tree;
	struct gb_rtl_rb_node *z = (struct gb_rtl_rb_node *)raw_node;
	struct gb_rtl_rb_node *y, *x, *xp, *left, *right, *root;
	bool y_orig_red;

	if (!t || !z)
		return;

	left = gb_rb_child(t, z, 0);
	right = gb_rb_child(t, z, 1);

	/* Update Min cache if z is the leftmost node. */
	if (gb_rb_min(t) == z) {
		struct gb_rtl_rb_node *next_min = right;

		if (next_min) {
			while (gb_rb_child(t, next_min, 0))
				next_min = gb_rb_child(t, next_min, 0);
		} else {
			next_min = gb_rb_parent(t, z);
		}
		gb_rb_set_min(t, next_min);
	}

	y = z;
	y_orig_red = gb_rb_is_red(y);
	if (!left) {
		x = right;
		xp = gb_rb_parent(t, z);
		gb_rb_transplant(t, z, right);
	} else if (!right) {
		x = left;
		xp = gb_rb_parent(t, z);
		gb_rb_transplant(t, z, left);
	} else {
		y = right;
		while (gb_rb_child(t, y, 0))
			y = gb_rb_child(t, y, 0);
		y_orig_red = gb_rb_is_red(y);
		x = gb_rb_child(t, y, 1);
		if (gb_rb_parent(t, y) == z) {
			xp = y;
		} else {
			xp = gb_rb_parent(t, y);
			gb_rb_transplant(t, y, x);
			gb_rb_set_child(t, y, 1, right);
			gb_rb_set_parent_color(t, right, y, gb_rb_is_red(right));
		}
		gb_rb_transplant(t, z, y);
		gb_rb_set_child(t, y, 0, left);
		gb_rb_set_parent_color(t, left, y, gb_rb_is_red(left));
		gb_rb_set_red(y, gb_rb_is_red(z));
	}

	if (!y_orig_red) {
		while (x != gb_rb_root(t) && !gb_rb_is_red(x)) {
			struct gb_rtl_rb_node *w;
			int side;

			if (!xp)
				break;
			side = (gb_rb_child(t, xp, 0) == x) ? 0 : 1;
			w = gb_rb_child(t, xp, side ^ 1);
			if (gb_rb_is_red(w)) {
				gb_rb_set_red(w, false);
				gb_rb_set_red(xp, true);
				gb_rb_rotate(t, xp, side);
				w = gb_rb_child(t, xp, side ^ 1);
			}
			if (!w || (!gb_rb_is_red(gb_rb_child(t, w, 0)) &&
				   !gb_rb_is_red(gb_rb_child(t, w, 1)))) {
				if (w)
					gb_rb_set_red(w, true);
				x = xp;
				xp = gb_rb_parent(t, x);
			} else {
				if (!gb_rb_is_red(gb_rb_child(t, w, side ^ 1))) {
					struct gb_rtl_rb_node *w_near = gb_rb_child(t, w, side);

					if (w_near)
						gb_rb_set_red(w_near, false);
					gb_rb_set_red(w, true);
					gb_rb_rotate(t, w, side ^ 1);
					w = gb_rb_child(t, xp, side ^ 1);
				}
				if (w) {
					struct gb_rtl_rb_node *w_far = gb_rb_child(t, w, side ^ 1);

					gb_rb_set_red(w, gb_rb_is_red(xp));
					if (w_far)
						gb_rb_set_red(w_far, false);
				}
				gb_rb_set_red(xp, false);
				gb_rb_rotate(t, xp, side);
				x = gb_rb_root(t);
				break;
			}
		}
		if (x)
			gb_rb_set_red(x, false);
	}
	root = gb_rb_root(t);
	if (root)
		gb_rb_set_red(root, false);
	z->children[0] = NULL;
	z->children[1] = NULL;
	z->parent_val = 0;
}

/* ---------------- FsRtl Extra Create Parameter (ECP) List APIs ---------------- */

#define GB_ECP_LIST_SIG       0x4C504345U /* 'ECPL' */
#define GB_ECP_ENTRY_SIG      0x48504345U /* 'ECPH' */
#define GB_ECP_FLAG_ACK       0x00000001U
#define GB_ECP_FLAG_USERMODE  0x00000002U

struct gb_ecp_list {
	ULONG            signature;
	ULONG            flags;
	struct list_head entries;
};

struct gb_ecp_entry {
	ULONG            signature;
	ULONG            flags;
	struct list_head link;
	GUID             ecp_type;
	ULONG            ctx_size;
	ULONG            _pad;
	void            *cleanup_cb;
	u8               data[];
};

static NTSTATUS NTAPI nt_FsRtlAllocateExtraCreateParameterList(ULONG flags, PVOID *ecp_list)
{
	struct gb_ecp_list *list;

	if (!ecp_list)
		return STATUS_INVALID_PARAMETER;
	*ecp_list = NULL;
	list = kzalloc(sizeof(*list), GFP_KERNEL);
	if (!list)
		return STATUS_INSUFFICIENT_RESOURCES;
	list->signature = GB_ECP_LIST_SIG;
	list->flags = flags;
	INIT_LIST_HEAD(&list->entries);
	*ecp_list = list;
	return STATUS_SUCCESS;
}

static inline struct gb_ecp_entry *gb_ecp_from_ctx(PVOID ctx)
{
	return (struct gb_ecp_entry *)((u8 *)ctx - offsetof(struct gb_ecp_entry, data));
}

static void NTAPI nt_FsRtlFreeExtraCreateParameter(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature != GB_ECP_ENTRY_SIG)
		return;
	if (ent->cleanup_cb)
		gb_win64_call2(ent->cleanup_cb, (u64)(uintptr_t)ent->data,
			       (u64)(uintptr_t)&ent->ecp_type);
	ent->signature = 0;
	kfree(ent);
}

static void NTAPI nt_FsRtlFreeExtraCreateParameterList(PVOID raw_list)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *ent, *tmp;

	if (!list || list->signature != GB_ECP_LIST_SIG)
		return;
	list_for_each_entry_safe(ent, tmp, &list->entries, link) {
		list_del_init(&ent->link);
		nt_FsRtlFreeExtraCreateParameter(ent->data);
	}
	list->signature = 0;
	kfree(list);
}

static NTSTATUS NTAPI nt_FsRtlAllocateExtraCreateParameter(const GUID *ecp_type,
							   ULONG size_of_ctx,
							   ULONG flags,
							   void *cleanup_cb,
							   ULONG pool_tag,
							   PVOID *ecp_ctx)
{
	struct gb_ecp_entry *ent;

	(void)pool_tag;
	if (!ecp_type || !ecp_ctx)
		return STATUS_INVALID_PARAMETER;
	*ecp_ctx = NULL;
	ent = kzalloc(sizeof(*ent) + size_of_ctx, GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	ent->signature = GB_ECP_ENTRY_SIG;
	ent->flags = flags;
	INIT_LIST_HEAD(&ent->link);
	ent->ecp_type = *ecp_type;
	ent->ctx_size = size_of_ctx;
	ent->cleanup_cb = cleanup_cb;
	*ecp_ctx = ent->data;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_FsRtlInsertExtraCreateParameter(PVOID raw_list, PVOID ecp_ctx)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *ent, *pos;

	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_ctx)
		return STATUS_INVALID_PARAMETER;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature != GB_ECP_ENTRY_SIG)
		return STATUS_INVALID_PARAMETER;
	list_for_each_entry(pos, &list->entries, link) {
		if (memcmp(&pos->ecp_type, &ent->ecp_type, sizeof(GUID)) == 0)
			return STATUS_INVALID_PARAMETER;
	}
	list_add_tail(&ent->link, &list->entries);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_FsRtlFindExtraCreateParameter(PVOID raw_list, const GUID *ecp_type,
						       PVOID *ecp_ctx, PULONG ecp_ctx_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *pos;

	if (ecp_ctx)
		*ecp_ctx = NULL;
	if (ecp_ctx_sz)
		*ecp_ctx_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_type)
		return STATUS_NOT_FOUND;
	list_for_each_entry(pos, &list->entries, link) {
		if (memcmp(&pos->ecp_type, ecp_type, sizeof(GUID)) == 0) {
			if (ecp_ctx)
				*ecp_ctx = pos->data;
			if (ecp_ctx_sz)
				*ecp_ctx_sz = pos->ctx_size;
			return STATUS_SUCCESS;
		}
	}
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI nt_FsRtlRemoveExtraCreateParameter(PVOID raw_list, const GUID *ecp_type,
							 PVOID *ecp_ctx, PULONG ecp_ctx_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *pos, *tmp;

	if (ecp_ctx)
		*ecp_ctx = NULL;
	if (ecp_ctx_sz)
		*ecp_ctx_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_type)
		return STATUS_NOT_FOUND;
	list_for_each_entry_safe(pos, tmp, &list->entries, link) {
		if (memcmp(&pos->ecp_type, ecp_type, sizeof(GUID)) == 0) {
			list_del_init(&pos->link);
			if (ecp_ctx)
				*ecp_ctx = pos->data;
			if (ecp_ctx_sz)
				*ecp_ctx_sz = pos->ctx_size;
			return STATUS_SUCCESS;
		}
	}
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI nt_FsRtlGetNextExtraCreateParameter(PVOID raw_list, PVOID cur_ctx,
							  GUID *next_type, PVOID *next_ctx,
							  PULONG next_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *next = NULL;

	if (next_ctx)
		*next_ctx = NULL;
	if (next_sz)
		*next_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || list_empty(&list->entries))
		return STATUS_NOT_FOUND;
	if (!cur_ctx) {
		next = list_first_entry(&list->entries, struct gb_ecp_entry, link);
	} else {
		struct gb_ecp_entry *cur = gb_ecp_from_ctx(cur_ctx);

		if (cur->signature != GB_ECP_ENTRY_SIG || list_is_last(&cur->link, &list->entries))
			return STATUS_NOT_FOUND;
		next = list_next_entry(cur, link);
	}
	if (next_type)
		*next_type = next->ecp_type;
	if (next_ctx)
		*next_ctx = next->data;
	if (next_sz)
		*next_sz = next->ctx_size;
	return STATUS_SUCCESS;
}

static void NTAPI nt_FsRtlAcknowledgeEcp(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature == GB_ECP_ENTRY_SIG)
		ent->flags |= GB_ECP_FLAG_ACK;
}

static ULONG NTAPI nt_FsRtlIsEcpAcknowledged(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return 0;
	ent = gb_ecp_from_ctx(ecp_ctx);
	return (ent->signature == GB_ECP_ENTRY_SIG && (ent->flags & GB_ECP_FLAG_ACK)) ? 1 : 0;
}

static ULONG NTAPI nt_FsRtlIsEcpFromUserMode(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return 0;
	ent = gb_ecp_from_ctx(ecp_ctx);
	return (ent->signature == GB_ECP_ENTRY_SIG && (ent->flags & GB_ECP_FLAG_USERMODE)) ? 1 : 0;
}

static void NTAPI nt_FsRtlPrepareToReuseEcp(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature == GB_ECP_ENTRY_SIG)
		ent->flags &= ~GB_ECP_FLAG_ACK;
}

static ULONG NTAPI nt_FsRtlIsPagingFile(PVOID file_obj)
{
	(void)file_obj;
	return 0;
}

static void NTAPI nt_PsReturnPoolQuota(PEPROCESS proc, ULONG pool_type, ULONG_PTR amount)
{
	(void)proc;
	(void)pool_type;
	(void)amount;
}

static USHORT NTAPI nt_KeQueryMaximumGroupCount(void)
{
	return 1;
}

static void NTAPI nt_IoReportInterruptActive(PVOID params)
{
	(void)params;
}

static void NTAPI nt_IoReportInterruptInactive(PVOID params)
{
	(void)params;
}

/* ---------------- Ob Security Descriptor Cache Refcounting ---------------- */

#ifndef STATUS_INVALID_SECURITY_DESCR
#define STATUS_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079L)
#endif
#define GB_OB_SD_MAGIC 0x5344524546474221ULL

struct gb_ob_sd_hdr {
	u64      magic;
	atomic_t refs;
	u32      size;
	u8       data[];
};

static inline struct gb_ob_sd_hdr *gb_ob_sd_from_ptr(PSECURITY_DESCRIPTOR sd)
{
	return (struct gb_ob_sd_hdr *)((u8 *)sd - offsetof(struct gb_ob_sd_hdr, data));
}

static NTSTATUS NTAPI nt_ObLogSecurityDescriptor(PSECURITY_DESCRIPTOR in_sd,
						 PSECURITY_DESCRIPTOR *out_sd,
						 ULONG ref_count)
{
	struct gb_ob_sd_hdr *hdr;
	ULONG sd_len = 0;
	NTSTATUS st;

	if (!out_sd)
		return STATUS_INVALID_PARAMETER;
	*out_sd = NULL;
	if (!in_sd)
		return STATUS_SUCCESS;

	nt_RtlAbsoluteToSelfRelativeSD(in_sd, NULL, &sd_len);
	if (sd_len < sizeof(struct gb_sd_rel))
		return STATUS_INVALID_SECURITY_DESCR;
	hdr = kzalloc(sizeof(*hdr) + sd_len, GFP_KERNEL);
	if (!hdr)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = nt_RtlAbsoluteToSelfRelativeSD(in_sd, hdr->data, &sd_len);
	if (!NT_SUCCESS(st)) {
		kfree(hdr);
		return st;
	}
	hdr->magic = GB_OB_SD_MAGIC;
	atomic_set(&hdr->refs, ref_count ? (int)ref_count : 1);
	hdr->size = sd_len;
	*out_sd = (PSECURITY_DESCRIPTOR)hdr->data;
	return STATUS_SUCCESS;
}

static void NTAPI nt_ObReferenceSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG count)
{
	struct gb_ob_sd_hdr *hdr;
	u64 magic = 0;

	if (!sd || !count)
		return;
	hdr = gb_ob_sd_from_ptr(sd);
	if (copy_from_kernel_nofault(&magic, &hdr->magic, sizeof(magic)) == 0 &&
	    magic == GB_OB_SD_MAGIC)
		atomic_add((int)count, &hdr->refs);
}

static void NTAPI nt_ObDereferenceSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG count)
{
	struct gb_ob_sd_hdr *hdr;
	u64 magic = 0;

	if (!sd || !count)
		return;
	hdr = gb_ob_sd_from_ptr(sd);
	if (copy_from_kernel_nofault(&magic, &hdr->magic, sizeof(magic)) == 0 &&
	    magic == GB_OB_SD_MAGIC) {
		if (atomic_sub_return((int)count, &hdr->refs) <= 0) {
			hdr->magic = 0;
			kfree(hdr);
		}
	}
}

static PVOID NTAPI nt_RtlEnumerateGenericTableAvl(PVOID table, BOOLEAN restart)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_enum(&t->head, &t->enum_cursor, restart) : NULL;
}

static PVOID NTAPI nt_RtlEnumerateGenericTableWithoutSplayingAvl(PVOID table, PVOID *restart_key)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_enum_nosplay(&t->head, restart_key) : NULL;
}

static ULONG NTAPI nt_RtlNumberGenericTableElementsAvl(PVOID table)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? t->count : 0;
}

static ULONG NTAPI nt_RtlIsGenericTableEmptyAvl(PVOID table)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return (!t || t->count == 0) ? 1 : 0;
}

static PVOID NTAPI nt_RtlGetElementGenericTableAvl(PVOID table, ULONG idx)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_get_elem(&t->head, idx) : NULL;
}

static void NTAPI nt_RtlInitializeGenericTable(PVOID table, void *compare_fn, void *alloc_fn,
					       void *free_fn, PVOID ctx)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	if (!t)
		return;
	memset(t, 0, sizeof(*t));
	INIT_LIST_HEAD(&t->head);
	t->compare_fn = compare_fn;
	t->alloc_fn = alloc_fn;
	t->free_fn = free_fn;
	t->table_ctx = ctx;
}

static PVOID NTAPI nt_RtlLookupElementGenericTable(PVOID table, PVOID buf)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_lookup(table, &t->head, t->compare_fn, buf) : NULL;
}

static PVOID NTAPI nt_RtlInsertElementGenericTable(PVOID table, PVOID buf, ULONG buf_sz,
						   PBOOLEAN new_elem)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	if (!t) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	return gb_rtl_table_insert(table, &t->head, &t->count, t->compare_fn, t->alloc_fn,
				   buf, buf_sz, new_elem);
}

static ULONG NTAPI nt_RtlDeleteElementGenericTable(PVOID table, PVOID buf)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_delete(table, &t->head, &t->count, &t->enum_cursor,
				       t->compare_fn, t->free_fn, buf) : 0;
}

static PVOID NTAPI nt_RtlEnumerateGenericTable(PVOID table, BOOLEAN restart)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_enum(&t->head, &t->enum_cursor, restart) : NULL;
}

static PVOID NTAPI nt_RtlEnumerateGenericTableWithoutSplaying(PVOID table, PVOID *restart_key)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_enum_nosplay(&t->head, restart_key) : NULL;
}

static ULONG NTAPI nt_RtlNumberGenericTableElements(PVOID table)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? t->count : 0;
}

static ULONG NTAPI nt_RtlIsGenericTableEmpty(PVOID table)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return (!t || t->count == 0) ? 1 : 0;
}

static PVOID NTAPI nt_RtlGetElementGenericTable(PVOID table, ULONG idx)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_get_elem(&t->head, idx) : NULL;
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

static ULONG NTAPI ndis_NdisWaitEvent(PKEVENT event, ULONG ms_to_wait)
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
	{ "IoFileObjectType",                   (void *)&gb_io_file_object_type },
	{ "ExEventObjectType",                  (void *)&gb_ke_event_type },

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
	{ "KeInitializeMutant",                 (void *)nt_KeInitializeMutant },
	{ "KeReleaseMutex",                     (void *)nt_KeReleaseMutex },
	{ "KeReleaseMutant",                    (void *)nt_KeReleaseMutant },
	{ "KeQueryOwnerMutant",                 (void *)nt_KeQueryOwnerMutant },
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
	{ "RtlCopyMemory",                      (void *)gb_driver_memcpy },
	{ "RtlCopyMemoryNonTemporal",           (void *)gb_driver_memcpy },
	{ "RtlMoveMemory",                      (void *)gb_driver_memmove },
	{ "RtlZeroMemory",                      (void *)gb_driver_zero_memory },
	{ "RtlFillMemory",                      (void *)gb_driver_fill_memory },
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
	{ "memcpy",                             (void *)gb_driver_memcpy },
	{ "memmove",                            (void *)gb_driver_memmove },
	{ "memset",                             (void *)gb_driver_memset },
	{ "memcmp",                             (void *)gb_driver_memcmp },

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
	{ "__C_specific_handler",               (void *)gb_seh_c_specific_handler },
	{ "__GSHandlerCheck",                   (void *)nt_GSHandlerCheck },
	{ "_purecall",                          (void *)nt_purecall },

	/* Kernel Global Data Exports */
	{ "NtBuildNumber",                      (void *)&gb_nt_build_number },
	{ "KdDebuggerEnabled",                  (void *)&gb_kd_debugger_enabled },
	{ "KdDebuggerNotPresent",               (void *)&gb_kd_debugger_not_present },
	{ "KeNumberProcessors",                 (void *)&gb_ke_number_processors },
	{ "MmUserProbeAddress",                 (void *)&gb_mm_user_probe_address },
	{ "IoDeviceObjectType",                 (void *)&gb_ob_device_type },
	{ "IoDriverObjectType",                 (void *)&gb_io_driver_type },
	{ "ExSemaphoreObjectType",              (void *)&gb_ke_semaphore_type },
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
	{ "wcsnlen",                            (void *)nt_wcsnlen },
	{ "wcscat",                             (void *)nt_wcscat },
	{ "wcsncat",                            (void *)nt_wcsncat },
	{ "wcscpy_s",                           (void *)nt_wcscpy_s },
	{ "wcsncpy_s",                          (void *)nt_wcsncpy_s },
	{ "wcscat_s",                           (void *)nt_wcscat_s },
	{ "wcsncat_s",                          (void *)nt_wcsncat_s },
	{ "wcscspn",                            (void *)nt_wcscspn },
	{ "wcsspn",                             (void *)nt_wcsspn },
	{ "wcspbrk",                            (void *)nt_wcspbrk },
	{ "_wcslwr",                            (void *)nt_wcslwr },
	{ "_wcsupr",                            (void *)nt_wcsupr },
	{ "towlower",                           (void *)nt_towlower },
	{ "towupper",                           (void *)nt_towupper },
	{ "iswalpha",                           (void *)nt_iswalpha },
	{ "iswdigit",                           (void *)nt_iswdigit },
	{ "iswalnum",                           (void *)nt_iswalnum },
	{ "iswspace",                           (void *)nt_iswspace },
	{ "iswxdigit",                          (void *)nt_iswxdigit },
	{ "iswupper",                           (void *)nt_iswupper },
	{ "iswlower",                           (void *)nt_iswlower },
	{ "strrchr",                            (void *)nt_strrchr },
	{ "strcat",                             (void *)nt_strcat },
	{ "strncat",                            (void *)nt_strncat },
	{ "strcpy_s",                           (void *)nt_strcpy_s },
	{ "strncpy_s",                          (void *)nt_strncpy_s },
	{ "strcat_s",                           (void *)nt_strcat_s },
	{ "strncat_s",                          (void *)nt_strncat_s },
	{ "strcspn",                            (void *)nt_strcspn },
	{ "strspn",                             (void *)nt_strspn },
	{ "strpbrk",                            (void *)nt_strpbrk },
	{ "_strlwr",                            (void *)nt_strlwr },
	{ "_strupr",                            (void *)nt_strupr },
	{ "tolower",                            (void *)nt_tolower },
	{ "toupper",                            (void *)nt_toupper },
	{ "isalpha",                            (void *)nt_isalpha },
	{ "isdigit",                            (void *)nt_isdigit },
	{ "isalnum",                            (void *)nt_isalnum },
	{ "isspace",                            (void *)nt_isspace },
	{ "isxdigit",                           (void *)nt_isxdigit },
	{ "isupper",                            (void *)nt_isupper },
	{ "islower",                            (void *)nt_islower },
	{ "isprint",                            (void *)nt_isprint },
	{ "memchr",                             (void *)nt_memchr },
	{ "memcpy_s",                           (void *)nt_memcpy_s },
	{ "memmove_s",                          (void *)nt_memmove_s },
	{ "strtol",                             (void *)nt_strtol },
	{ "strtoul",                            (void *)nt_strtoul },
	{ "_strtoi64",                          (void *)nt_strtoi64 },
	{ "_strtoui64",                         (void *)nt_strtoui64 },
	{ "atoi",                               (void *)nt_atoi },
	{ "atol",                               (void *)nt_atoi },
	{ "wcstol",                             (void *)nt_wcstol },
	{ "wcstoul",                            (void *)nt_wcstoul },
	{ "_wtoi",                              (void *)nt_wtoi },
	{ "_wtol",                              (void *)nt_wtoi },
	{ "snprintf",                           (void *)nt_snprintf },
	{ "vsprintf",                           (void *)nt_vsprintf },
	{ "vswprintf",                          (void *)nt_vswprintf },
	{ "_vsnprintf_s",                       (void *)nt_vsnprintf_s },
	{ "_vsnwprintf_s",                      (void *)nt_vsnwprintf_s },
	{ "_snprintf_s",                        (void *)nt_snprintf_s },
	{ "_snwprintf_s",                       (void *)nt_snwprintf_s },
	{ "sprintf_s",                          (void *)nt_sprintf_s },
	{ "swprintf_s",                         (void *)nt_swprintf_s },
	{ "swscanf_s",                          (void *)nt_swscanf_s },
	{ "bsearch",                            (void *)nt_bsearch },
	{ "qsort",                              (void *)nt_qsort },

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
	{ "ProbeForRead",                       (void *)gb_win64_probe_for_read },
	{ "ProbeForWrite",                      (void *)gb_win64_probe_for_write },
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
	{ "IoValidateDeviceIoControlAccess",    (void *)nt_IoValidateDeviceIoControlAccess },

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
	{ "RtlFindNextForwardRunClear",         (void *)nt_RtlFindNextForwardRunClear },
	{ "RtlInitializeBitMapEx",              (void *)nt_RtlInitializeBitMapEx },
	{ "RtlClearAllBitsEx",                  (void *)nt_RtlClearAllBitsEx },
	{ "RtlSetBitEx",                        (void *)nt_RtlSetBitEx },
	{ "RtlClearBitEx",                      (void *)nt_RtlClearBitEx },
	{ "RtlAreBitsClearEx",                  (void *)nt_RtlAreBitsClearEx },
	{ "RtlFindSetBitsEx",                   (void *)nt_RtlFindSetBitsEx },
	{ "RtlCopyBitMapEx",                    (void *)nt_RtlCopyBitMapEx },
	{ "RtlIntersectBitMapsEx",              (void *)nt_RtlIntersectBitMapsEx },
	{ "RtlNumberOfSetBitsUlongPtr",         (void *)nt_RtlNumberOfSetBitsUlongPtr },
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

	/* Comprehensive Standard NT 10/11 Io/Ps/Ob/Mm/Ke/Ex/Zw/Se/Cm/Rtl APIs */
	{ "IoGetTopLevelIrp",                   (void *)nt_IoGetTopLevelIrp },
	{ "IoSetTopLevelIrp",                   (void *)nt_IoSetTopLevelIrp },
	{ "IoGetDeviceAttachmentBaseRef",       (void *)nt_IoGetDeviceAttachmentBaseRef },
	{ "IoGetLowerDeviceObject",             (void *)nt_IoGetLowerDeviceObject },
	{ "IoGetDiskDeviceObject",              (void *)nt_IoGetDiskDeviceObject },
	{ "IoGetFileObjectGenericMapping",      (void *)nt_IoGetFileObjectGenericMapping },
	{ "IoQueryFileDosDeviceName",           (void *)nt_IoQueryFileDosDeviceName },
	{ "IoVolumeDeviceToDosName",            (void *)nt_IoVolumeDeviceToDosName },
	{ "IoGetRequestorSessionId",            (void *)nt_IoGetRequestorSessionId },
	{ "IoGetCurrentIrpStackLocation",       (void *)nt_IoGetCurrentIrpStackLocation },
	{ "IoBuildAsynchronousFsdRequest",      (void *)nt_IoBuildAsynchronousFsdRequest },
	{ "IoRegisterFsRegistrationChange",     (void *)nt_IoRegisterFsRegistrationChange },
	{ "IoUnregisterFsRegistrationChange",   (void *)nt_IoUnregisterFsRegistrationChange },
	{ "IoCreateFile",                       (void *)nt_IoCreateFile },
	{ "IoCreateFileEx",                     (void *)nt_IoCreateFileEx },
	{ "IoCreateFileSpecifyDeviceObjectHint",(void *)nt_IoCreateFileSpecifyDeviceObjectHint },
	{ "PsGetProcessInheritedFromUniqueProcessId", (void *)nt_PsGetProcessInheritedFromUniqueProcessId },
	{ "PsGetProcessExitStatus",             (void *)nt_PsGetProcessExitStatus },
	{ "PsGetProcessSessionId",              (void *)nt_PsGetProcessSessionId },
	{ "PsGetProcessSessionIdEx",            (void *)nt_PsGetProcessSessionId },
	{ "PsGetProcessCreateTimeQuadPart",     (void *)nt_PsGetProcessCreateTimeQuadPart },
	{ "PsIsProtectedProcess",               (void *)nt_PsIsProtectedProcess },
	{ "PsIsProtectedProcessLight",          (void *)nt_PsIsProtectedProcessLight },
	{ "PsIsSystemThread",                   (void *)nt_PsIsSystemThread },
	{ "PsIsThreadTerminating",              (void *)nt_PsIsThreadTerminating },
	{ "PsGetThreadTeb",                     (void *)nt_PsGetThreadTeb },
	{ "PsReferencePrimaryToken",            (void *)nt_PsReferencePrimaryToken },
	{ "PsDereferencePrimaryToken",          (void *)nt_PsDereferencePrimaryToken },
	{ "PsQueryFullProcessImageName",        (void *)nt_PsQueryFullProcessImageName },
	{ "PsGetProcessDebugPort",              (void *)nt_PsGetProcessDebugPort },
	{ "PsGetCurrentProcessSessionId",       (void *)nt_PsGetCurrentProcessSessionId },
	{ "PsGetCurrentProcessWow64Process",    (void *)nt_PsGetCurrentProcessWow64Process },
	{ "PsAcquireProcessExitSynchronization",(void *)nt_PsAcquireProcessExitSynchronization },
	{ "PsReleaseProcessExitSynchronization",(void *)nt_PsReleaseProcessExitSynchronization },
	{ "ObReferenceObjectByName",            (void *)nt_ObReferenceObjectByName },
	{ "ObDereferenceObjectDeferDelete",     (void *)nt_ObfDereferenceObject },
	{ "ObOpenObjectByName",                 (void *)nt_ObOpenObjectByName },
	{ "ObQueryNameString",                  (void *)nt_ObQueryNameString },
	{ "ObGetObjectType",                    (void *)nt_ObGetObjectType },
	{ "ObCloseHandle",                      (void *)nt_ObCloseHandle },
	{ "MmIsNonPagedSystemAddressValid",     (void *)nt_MmIsNonPagedSystemAddressValid },
	{ "MmGetVirtualForPhysical",            (void *)nt_MmGetVirtualForPhysical },
	{ "MmGetSystemAddressForMdlSafe",       (void *)nt_MmGetSystemAddressForMdlSafe },
	{ "MmAllocateContiguousMemory",         (void *)nt_MmAllocateContiguousMemory },
	{ "MmAllocateContiguousMemorySpecifyCache", (void *)nt_MmAllocateContiguousMemorySpecifyCache },
	{ "MmAllocateContiguousNodeMemory",     (void *)nt_MmAllocateContiguousNodeMemory },
	{ "PoDisableSleepStates",               (void *)nt_PoDisableSleepStates },
	{ "PoReenableSleepStates",              (void *)nt_PoReenableSleepStates },
	{ "MmFreeContiguousMemory",             (void *)nt_MmFreeContiguousMemory },
	{ "MmFreeContiguousMemorySpecifyCache", (void *)nt_MmFreeContiguousMemorySpecifyCache },
	{ "MmIsIoSpaceActive",                  (void *)nt_MmIsIoSpaceActive },
	{ "MmAllocateNonCachedMemory",          (void *)nt_MmAllocateNonCachedMemory },
	{ "MmFreeNonCachedMemory",              (void *)nt_MmFreeNonCachedMemory },
	{ "MmAllocatePagesForMdl",              (void *)nt_MmAllocatePagesForMdl },
	{ "MmAllocatePagesForMdlEx",            (void *)nt_MmAllocatePagesForMdlEx },
	{ "PsPartitionType",                    (void *)&gb_ps_partition_type },
	{ "PsIsProcessCommitRelinquished",      (void *)nt_PsIsProcessCommitRelinquished },
	{ "ZwManagePartition",                  (void *)nt_ZwManagePartition },
	{ "MmFreePagesFromMdl",                 (void *)nt_MmFreePagesFromMdl },
	{ "MmSecureVirtualMemory",              (void *)nt_MmSecureVirtualMemory },
	{ "MmUnsecureVirtualMemory",            (void *)nt_MmUnsecureVirtualMemory },
	{ "MmProtectMdlSystemAddress",          (void *)nt_MmProtectMdlSystemAddress },
	{ "MmGetPhysicalMemoryRanges",          (void *)nt_MmGetPhysicalMemoryRanges },
	{ "MmGetPhysicalMemoryRangesEx2",       (void *)nt_MmGetPhysicalMemoryRangesEx2 },
	{ "MmQuerySystemSize",                  (void *)nt_MmQuerySystemSize },
	{ "MmHighestUserAddress",               (void *)&gb_mm_highest_user_address },
	{ "MmSystemRangeStart",                 (void *)&gb_mm_system_range_start },
	{ "MmBadPointer",                       (void *)&gb_mm_bad_pointer },
	{ "KeAttachProcess",                    (void *)nt_KeAttachProcess },
	{ "KeDetachProcess",                    (void *)nt_KeDetachProcess },
	{ "KfLowerIrql",                        (void *)nt_KeLowerIrql },
	{ "KeQueryActiveProcessors",            (void *)nt_KeQueryActiveProcessors },
	{ "KeQueryActiveGroupCount",            (void *)nt_KeQueryActiveGroupCount },
	{ "KeQueryGroupAffinity",               (void *)nt_KeQueryGroupAffinity },
	{ "KeSetSystemAffinityThread",          (void *)nt_KeSetSystemAffinityThread },
	{ "KeSetSystemAffinityThreadEx",        (void *)nt_KeSetSystemAffinityThreadEx },
	{ "KeRevertToUserAffinityThread",       (void *)nt_KeRevertToUserAffinityThread },
	{ "KeRevertToUserAffinityThreadEx",     (void *)nt_KeRevertToUserAffinityThreadEx },
	{ "KeSetSystemGroupAffinityThread",     (void *)nt_KeSetSystemGroupAffinityThread },
	{ "KeRevertToUserGroupAffinityThread",  (void *)nt_KeRevertToUserGroupAffinityThread },
	{ "KeEnterGuardedRegion",               (void *)nt_KeEnterGuardedRegion },
	{ "KeLeaveGuardedRegion",               (void *)nt_KeLeaveGuardedRegion },
	{ "KeAreAllApcsDisabled",               (void *)nt_KeAreAllApcsDisabled },
	{ "KeAreApcsDisabled",                  (void *)nt_KeAreApcsDisabled },
	{ "KeInitializeApc",                    (void *)nt_KeInitializeApc },
	{ "KeInsertQueueApc",                   (void *)nt_KeInsertQueueApc },
	{ "KeGenericCallDpc",                   (void *)nt_KeGenericCallDpc },
	{ "KeSignalCallDpcDone",                (void *)nt_KeSignalCallDpcDone },
	{ "KeSignalCallDpcSynchronize",         (void *)nt_KeSignalCallDpcSynchronize },
	{ "KeIpiGenericCall",                   (void *)nt_KeIpiGenericCall },
	{ "KeRegisterBugCheckCallback",         (void *)nt_KeRegisterBugCheckCallback },
	{ "KeRegisterBugCheckReasonCallback",   (void *)nt_KeRegisterBugCheckReasonCallback },
	{ "KeDeregisterBugCheckReasonCallback", (void *)nt_KeDeregisterBugCheckReasonCallback },
	{ "KeRegisterNmiCallback",              (void *)nt_KeRegisterNmiCallback },
	{ "KeDeregisterNmiCallback",            (void *)nt_KeDeregisterNmiCallback },
	{ "KeTryToAcquireGuardedMutex",         (void *)nt_KeTryToAcquireGuardedMutex },
	{ "KeAlertThread",                      (void *)nt_KeAlertThread },
	{ "KeTestAlertThread",                  (void *)nt_KeTestAlertThread },
	{ "ExTryToAcquireFastMutex",            (void *)nt_KeTryToAcquireGuardedMutex },
	{ "ExAcquirePushLockExclusive",         (void *)nt_ExAcquirePushLockExclusive },
	{ "ExReleasePushLockExclusive",         (void *)nt_ExReleasePushLockExclusive },
	{ "ExAcquirePushLockShared",            (void *)nt_ExAcquirePushLockShared },
	{ "ExReleasePushLockShared",            (void *)nt_ExReleasePushLockShared },
	{ "ExSystemTimeToLocalTime",            (void *)nt_ExSystemTimeToLocalTime },
	{ "ExLocalTimeToSystemTime",            (void *)nt_ExLocalTimeToSystemTime },
	{ "ExRaiseStatus",                      (void *)gb_win64_raise_status },
	{ "ExRaiseAccessViolation",             (void *)gb_win64_raise_access_violation },
	{ "ExRaiseDatatypeMisalignment",        (void *)gb_win64_raise_misalignment },
	{ "NtQuerySystemInformation",           (void *)nt_ZwQuerySystemInformation },
	{ "NtQueryInformationProcess",          (void *)nt_ZwQueryInformationProcess },
	{ "ZwQueryInformationThread",           (void *)nt_ZwQueryInformationThread },
	{ "NtQueryInformationThread",           (void *)nt_ZwQueryInformationThread },
	{ "ZwQueryVirtualMemory",               (void *)nt_ZwQueryVirtualMemory },
	{ "NtQueryVirtualMemory",               (void *)nt_ZwQueryVirtualMemory },
	{ "ZwProtectVirtualMemory",             (void *)nt_ZwProtectVirtualMemory },
	{ "NtProtectVirtualMemory",             (void *)nt_ZwProtectVirtualMemory },
	{ "ZwReadVirtualMemory",                (void *)nt_ZwReadVirtualMemory },
	{ "NtReadVirtualMemory",                (void *)nt_ZwReadVirtualMemory },
	{ "ZwWriteVirtualMemory",               (void *)nt_ZwWriteVirtualMemory },
	{ "NtWriteVirtualMemory",               (void *)nt_ZwWriteVirtualMemory },
	{ "ZwAllocateVirtualMemory",            (void *)nt_ZwAllocateVirtualMemory },
	{ "NtAllocateVirtualMemory",            (void *)nt_ZwAllocateVirtualMemory },
	{ "ZwFreeVirtualMemory",                (void *)nt_ZwFreeVirtualMemory },
	{ "NtFreeVirtualMemory",                (void *)nt_ZwFreeVirtualMemory },
	{ "NtOpenProcess",                      (void *)nt_ZwOpenProcess },
	{ "ZwOpenThread",                       (void *)nt_ZwOpenThread },
	{ "NtOpenThread",                       (void *)nt_ZwOpenThread },
	{ "ZwTerminateProcess",                 (void *)nt_ZwTerminateProcess },
	{ "ZwSuspendProcess",                   (void *)nt_ZwSuspendProcess },
	{ "ZwResumeProcess",                    (void *)nt_ZwResumeProcess },
	{ "ZwDuplicateObject",                  (void *)nt_ZwDuplicateObject },
	{ "ZwQueryObject",                      (void *)nt_ZwQueryObject },
	{ "ZwSetInformationFile",               (void *)nt_ZwSetInformationFile },
	{ "ZwQueryDirectoryFile",               (void *)nt_ZwQueryDirectoryFile },
	{ "ZwDeviceIoControlFile",              (void *)nt_ZwDeviceIoControlFile },
	{ "ZwFsControlFile",                    (void *)nt_ZwDeviceIoControlFile },
	{ "ZwFlushBuffersFile",                 (void *)nt_ZwFlushBuffersFile },
	{ "ZwCreateSection",                    (void *)nt_ZwCreateSection },
	{ "ZwOpenSection",                      (void *)nt_ZwOpenSection },
	{ "ZwMapViewOfSection",                 (void *)nt_ZwMapViewOfSection },
	{ "ZwUnmapViewOfSection",               (void *)nt_ZwUnmapViewOfSection },
	{ "ZwOpenDirectoryObject",              (void *)nt_ZwOpenDirectoryObject },
	{ "ZwQueryDirectoryObject",             (void *)nt_ZwQueryDirectoryObject },
	{ "ZwOpenSymbolicLinkObject",           (void *)nt_ZwOpenSymbolicLinkObject },
	{ "ZwQuerySymbolicLinkObject",          (void *)nt_ZwQuerySymbolicLinkObject },
	{ "ZwOpenProcessToken",                 (void *)nt_ZwOpenProcessToken },
	{ "ZwOpenProcessTokenEx",               (void *)nt_ZwOpenProcessTokenEx },
	{ "ZwQueryInformationToken",            (void *)nt_ZwQueryInformationToken },
	{ "ZwQuerySecurityObject",              (void *)nt_ZwQuerySecurityObject },
	{ "ZwSetSystemInformation",             (void *)nt_ZwSetSystemInformation },
	{ "ZwDelayExecution",                   (void *)nt_ZwDelayExecution },
	{ "ZwYieldExecution",                   (void *)nt_ZwYieldExecution },
	{ "ZwQuerySystemEnvironmentValueEx",    (void *)nt_ZwQuerySystemEnvironmentValueEx },
	{ "ZwQueryLicenseValue",                (void *)nt_ZwQueryLicenseValue },
	{ "SeSinglePrivilegeCheck",             (void *)nt_SeSinglePrivilegeCheck },
	{ "SeLocateProcessImageName",           (void *)nt_SeLocateProcessImageName },
	{ "SeQueryAuthenticationIdToken",       (void *)nt_SeQueryAuthenticationIdToken },
	{ "SeQueryInformationToken",            (void *)nt_SeQueryInformationToken },
	{ "SeCaptureSubjectContext",            (void *)nt_SeCaptureSubjectContext },
	{ "SeCaptureSubjectContextEx",          (void *)nt_SeCaptureSubjectContextEx },
	{ "SeReleaseSubjectContext",            (void *)nt_SeReleaseSubjectContext },
	{ "SePrivilegeCheck",                   (void *)nt_SePrivilegeCheck },
	{ "SeTokenIsAdmin",                     (void *)nt_SeTokenIsAdmin },
	{ "SeTokenType",                        (void *)nt_SeTokenType },
	{ "SeExports",                          (void *)&gb_se_exports_ptr },
	{ "CmRegisterCallback",                 (void *)nt_CmRegisterCallback },
	{ "CmRegisterCallbackEx",               (void *)nt_CmRegisterCallbackEx },
	{ "CmUnRegisterCallback",               (void *)nt_CmUnRegisterCallback },
	{ "CmCallbackGetKeyObjectID",           (void *)nt_CmCallbackGetKeyObjectID },
	{ "CmCallbackGetKeyObjectIDEx",         (void *)nt_CmCallbackGetKeyObjectIDEx },
	{ "CmCallbackReleaseKeyObjectIDEx",     (void *)nt_CmCallbackReleaseKeyObjectIDEx },
	{ "RtlCaptureStackBackTrace",           (void *)nt_RtlCaptureStackBackTrace },
	{ "RtlWalkFrameChain",                  (void *)nt_RtlWalkFrameChain },
	{ "RtlLookupFunctionEntry",             (void *)gb_seh_lookup_function_entry },
	{ "RtlVirtualUnwind",                   (void *)gb_seh_virtual_unwind },
	{ "RtlPcToFileHeader",                  (void *)gb_seh_pc_to_file_header },
	{ "RtlImageNtHeader",                   (void *)nt_RtlImageNtHeader },
	{ "RtlImageDirectoryEntryToData",       (void *)nt_RtlImageDirectoryEntryToData },
	{ "RtlFindExportedRoutineByName",       (void *)nt_RtlFindExportedRoutineByName },
	{ "RtlCreateUnicodeString",             (void *)nt_RtlCreateUnicodeString },
	{ "RtlDuplicateUnicodeString",          (void *)nt_RtlDuplicateUnicodeString },
	{ "RtlUpcaseUnicodeString",             (void *)nt_RtlUpcaseUnicodeString },
	{ "RtlDowncaseUnicodeString",           (void *)nt_RtlDowncaseUnicodeString },
	{ "RtlEqualString",                     (void *)nt_RtlEqualString },
	{ "RtlCompareString",                   (void *)nt_RtlCompareString },
	{ "RtlCopyString",                      (void *)nt_RtlCopyString },
	{ "RtlTimeToTimeFields",                (void *)nt_RtlTimeToTimeFields },
	{ "RtlTimeFieldsToTime",                (void *)nt_RtlTimeFieldsToTime },
	{ "RtlSecondsSince1970ToTime",          (void *)nt_RtlSecondsSince1970ToTime },
	{ "RtlTimeToSecondsSince1970",          (void *)nt_RtlTimeToSecondsSince1970 },
	{ "RtlHashUnicodeString",               (void *)nt_RtlHashUnicodeString },
	{ "RtlComputeCrc32",                    (void *)nt_RtlComputeCrc32 },
	{ "RtlGetSystemGlobalData",             (void *)nt_RtlGetSystemGlobalData },
	{ "RtlVerifyVersionInfo",               (void *)nt_RtlVerifyVersionInfo },
	{ "VerSetConditionMask",                (void *)nt_VerSetConditionMask },
	{ "RtlQueryModuleInformation",          (void *)nt_RtlQueryModuleInformation },
	{ "vDbgPrintEx",                        (void *)nt_vDbgPrintEx },
	{ "vDbgPrintExWithPrefix",              (void *)nt_vDbgPrintExWithPrefix },

	/* Exf* PushLock/Rundown, Extended WDM & Nt* Executive Aliases */
	{ "ExfUnblockPushLock",                 (void *)nt_ExfUnblockPushLock },
	{ "ExfAcquirePushLockExclusive",        (void *)nt_ExAcquirePushLockExclusive },
	{ "ExfAcquirePushLockShared",           (void *)nt_ExAcquirePushLockShared },
	{ "ExfReleasePushLock",                 (void *)nt_ExfReleasePushLock },
	{ "ExfReleasePushLockExclusive",        (void *)nt_ExReleasePushLockExclusive },
	{ "ExfReleasePushLockShared",           (void *)nt_ExReleasePushLockShared },
	{ "ExfTryToWakePushLock",               (void *)nt_ExfTryToWakePushLock },
	{ "ExfWaitForRundownProtectionRelease", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExfAcquireRundownProtection",        (void *)nt_ExAcquireRundownProtection },
	{ "ExfReleaseRundownProtection",        (void *)nt_ExReleaseRundownProtection },
	{ "ExfAcquireRundownProtectionEx",      (void *)nt_ExAcquireRundownProtectionEx },
	{ "ExfReleaseRundownProtectionEx",      (void *)nt_ExReleaseRundownProtectionEx },
	{ "ExfReInitializeRundownProtection",   (void *)nt_ExReInitializeRundownProtection },
	{ "ExfRundownCompleted",                (void *)nt_ExRundownCompleted },
	{ "ExAcquireRundownProtectionEx",       (void *)nt_ExAcquireRundownProtectionEx },
	{ "ExReleaseRundownProtectionEx",       (void *)nt_ExReleaseRundownProtectionEx },
	{ "ExInitializeRundownProtectionCacheAware", (void *)nt_ExInitializeRundownProtectionCacheAware },
	{ "ExAcquireRundownProtectionCacheAware",    (void *)nt_ExAcquireRundownProtection },
	{ "ExReleaseRundownProtectionCacheAware",    (void *)nt_ExReleaseRundownProtection },
	{ "ExWaitForRundownProtectionReleaseCacheAware", (void *)nt_ExWaitForRundownProtectionRelease },
	{ "ExAcquireSharedStarveExclusive",     (void *)nt_ExAcquireResourceSharedLite },
	{ "ExAcquireSharedWaitForExclusive",    (void *)nt_ExAcquireSharedWaitForExclusive },
	{ "ExReinitializeResourceLite",         (void *)nt_ExReinitializeResourceLite },
	{ "ExSetResourceOwnerPointer",          (void *)nt_ExSetResourceOwnerPointer },
	{ "ExSetResourceOwnerPointerEx",        (void *)nt_ExSetResourceOwnerPointerEx },
	{ "ExGetExclusiveWaiterCount",          (void *)nt_ExGetExclusiveWaiterCount },
	{ "ExGetSharedWaiterCount",             (void *)nt_ExGetSharedWaiterCount },
	{ "ExConvertExclusiveToSharedLite",     (void *)nt_ExConvertExclusiveToSharedLite },
	{ "ExIsResourceAcquiredExclusiveLite",  (void *)nt_ExIsResourceAcquiredExclusiveLite },
	{ "ExIsResourceAcquiredSharedLite",     (void *)nt_ExIsResourceAcquiredSharedLite },
	{ "ExEnterCriticalRegionAndAcquireResourceExclusive", (void *)nt_ExEnterCriticalRegionAndAcquireResourceExclusive },
	{ "ExEnterCriticalRegionAndAcquireResourceShared",    (void *)nt_ExEnterCriticalRegionAndAcquireResourceShared },
	{ "ExEnterPriorityRegionAndAcquireResourceShared",    (void *)nt_ExEnterPriorityRegionAndAcquireResourceShared },
	{ "ExReleaseResourceAndLeaveCriticalRegion",          (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "ExReleaseResourceAndLeavePriorityRegion",          (void *)nt_ExReleaseResourceAndLeaveCriticalRegion },
	{ "KeAcquireInStackQueuedSpinLockAtDpcLevel",         (void *)nt_KeAcquireInStackQueuedSpinLock },
	{ "KeReleaseInStackQueuedSpinLockFromDpcLevel",       (void *)nt_KeReleaseInStackQueuedSpinLock },
	{ "KeTryToAcquireSpinLockAtDpcLevel",   (void *)nt_KeTryToAcquireSpinLockAtDpcLevel },
	{ "KeAcquireGuardedMutexUnsafe",        (void *)nt_KeAcquireGuardedMutex },
	{ "KeReleaseGuardedMutexUnsafe",        (void *)nt_KeReleaseGuardedMutex },
	{ "ExInitializePagedLookasideList",     (void *)nt_ExInitializeNPagedLookasideList },
	{ "ExDeletePagedLookasideList",         (void *)nt_ExDeleteNPagedLookasideList },
	{ "ExAllocateFromPagedLookasideList",   (void *)nt_ExAllocateFromNPagedLookasideList },
	{ "ExFreeToPagedLookasideList",         (void *)nt_ExFreeToNPagedLookasideList },
	{ "ExInterlockedPopEntrySList",         (void *)nt_ExpInterlockedPopEntrySList },
	{ "ExInterlockedPushEntrySList",        (void *)nt_ExpInterlockedPushEntrySList },
	{ "ExInterlockedFlushSList",            (void *)nt_ExpInterlockedFlushSList },
	{ "ObGetObjectSecurity",                (void *)nt_ObGetObjectSecurity },
	{ "ObReleaseObjectSecurity",            (void *)nt_ObReleaseObjectSecurity },
	{ "ObReferenceObjectSafe",              (void *)nt_ObReferenceObjectSafe },
	{ "PsGetCurrentThreadProcess",          (void *)nt_PsGetCurrentProcess },
	{ "PsGetCurrentThreadProcessId",        (void *)nt_PsGetCurrentProcessId },
	{ "PsGetCurrentThreadTeb",              (void *)nt_PsGetCurrentThreadTeb },
	{ "PsGetCurrentThreadStackLimit",       (void *)nt_PsGetCurrentThreadStackLimit },
	{ "PsGetCurrentThreadStackBase",        (void *)nt_PsGetCurrentThreadStackBase },
	{ "PsGetThreadExitStatus",              (void *)nt_PsGetThreadExitStatus },
	{ "PsGetThreadCreateTime",              (void *)nt_PsGetThreadCreateTime },
	{ "PsGetThreadWin32Thread",             (void *)nt_PsGetThreadWin32Thread },
	{ "PsLookupProcessThreadByCid",         (void *)nt_PsLookupProcessThreadByCid },
	{ "PsReferenceImpersonationToken",      (void *)nt_PsReferenceImpersonationToken },
	{ "PsDereferenceImpersonationToken",    (void *)nt_PsDereferencePrimaryToken },
	{ "PsRevertToSelf",                     (void *)nt_PsRevertToSelf },
	{ "PsRevertThreadToSelf",               (void *)nt_PsRevertThreadToSelf },
	{ "IoGetStackLimits",                   (void *)nt_IoGetStackLimits },
	{ "IoGetInitialStack",                  (void *)nt_IoGetInitialStack },
	{ "IoGetDeviceInterfaces",              (void *)nt_IoGetDeviceInterfaces },
	{ "IoGetDeviceProperty",                (void *)nt_IoGetDeviceProperty },
	{ "IoGetDevicePropertyData",            (void *)nt_IoGetDevicePropertyData },
	{ "IoOpenDeviceRegistryKey",            (void *)nt_IoOpenDeviceRegistryKey },
	{ "IoRegisterPlugPlayNotification",     (void *)nt_IoRegisterPlugPlayNotification },
	{ "IoUnregisterPlugPlayNotification",   (void *)nt_IoUnregisterPlugPlayNotification },
	{ "RtlCreateHashTable",                 (void *)nt_RtlCreateHashTable },
	{ "RtlDeleteHashTable",                 (void *)nt_RtlDeleteHashTable },
	{ "RtlInsertEntryHashTable",            (void *)nt_RtlInsertEntryHashTable },
	{ "RtlRemoveEntryHashTable",            (void *)nt_RtlRemoveEntryHashTable },
	{ "RtlLookupEntryHashTable",            (void *)nt_RtlLookupEntryHashTable },
	{ "RtlGetNextEntryHashTable",           (void *)nt_RtlGetNextEntryHashTable },
	{ "RtlInitEnumerationHashTable",        (void *)nt_RtlInitEnumerationHashTable },
	{ "RtlEnumerateEntryHashTable",         (void *)nt_RtlEnumerateEntryHashTable },
	{ "RtlEndEnumerationHashTable",         (void *)nt_RtlEndEnumerationHashTable },
	{ "ZwQueryWnfStateData",                (void *)nt_ZwQueryWnfStateData },
	{ "NtQueryWnfStateData",                (void *)nt_ZwQueryWnfStateData },
	{ "PoSetSystemState",                   (void *)nt_PoSetSystemState },
	{ "PoGetSystemWake",                    (void *)nt_PoGetSystemWake },
	{ "PoSetSystemWake",                    (void *)nt_PoSetSystemWake },
	{ "DbgBreakPoint",                      (void *)nt_DbgBreakPoint },
	{ "IoGetActivityIdIrp",                 (void *)nt_IoGetActivityIdIrp },
	{ "IoSetActivityIdIrp",                 (void *)nt_IoSetActivityIdIrp },
	{ "IoGetActivityIdThread",              (void *)nt_IoGetActivityIdThread },
	{ "IoSetActivityIdThread",              (void *)nt_IoSetActivityIdThread },
	{ "IoClearActivityIdThread",            (void *)nt_IoClearActivityIdThread },
	{ "IoPropagateActivityIdToThread",      (void *)nt_IoPropagateActivityIdToThread },
	{ "IoAllocateActivityIdIrp",            (void *)nt_IoAllocateActivityIdIrp },
	{ "IoFreeActivityIdIrp",                (void *)nt_IoFreeActivityIdIrp },
	{ "IoTransferActivityId",               (void *)nt_IoTransferActivityId },
	{ "IoGetInitiatorProcess",              (void *)nt_IoGetInitiatorProcess },
	{ "IoRequestDeviceEject",               (void *)nt_IoRequestDeviceEject },
	{ "KeAcquireInterruptSpinLock",         (void *)nt_KeAcquireInterruptSpinLock },
	{ "KeReleaseInterruptSpinLock",         (void *)nt_KeReleaseInterruptSpinLock },
	{ "VfQueryDispatchTable",               (void *)nt_VfQueryDispatchTable },
	{ "IoGetDriverObjectExtension",         (void *)nt_IoGetDriverObjectExtension },
	{ "IoAllocateDriverObjectExtension",    (void *)nt_IoAllocateDriverObjectExtension },
	{ "IoAttachDevice",                     (void *)nt_IoAttachDevice },
	{ "IoAttachDeviceToDeviceStackSafe",    (void *)nt_IoAttachDeviceToDeviceStackSafe },
	{ "IoCreateNotificationEvent",          (void *)nt_IoCreateNotificationEvent },
	{ "IoCreateSynchronizationEvent",       (void *)nt_IoCreateSynchronizationEvent },
	{ "IoCreateUnprotectedSymbolicLink",    (void *)nt_IoCreateSymbolicLink },
	{ "MmGetSystemRoutineAddressEx",        (void *)nt_MmGetSystemRoutineAddressEx },
	{ "MmMapViewInSystemSpace",             (void *)nt_MmMapViewInSystemSpace },
	{ "MmUnmapViewInSystemSpace",           (void *)nt_MmUnmapViewInSystemSpace },
	{ "MmLockPagableCodeSection",           (void *)nt_MmLockPagableDataSection },
	{ "MmLockPagableSectionByHandle",       (void *)nt_MmLockPagableSectionByHandle },
	{ "MmSizeOfMdl",                        (void *)nt_MmSizeOfMdl },
	{ "MmInitializeMdl",                    (void *)nt_MmInitializeMdl },
	{ "MmCreateMdl",                        (void *)nt_MmCreateMdl },
	{ "MmMapLockedPages",                   (void *)nt_MmMapLockedPages },
	{ "MmProbeAndLockProcessPages",         (void *)nt_MmProbeAndLockProcessPages },
	{ "MmFlushImageSection",                (void *)nt_MmFlushImageSection },
	{ "MmCanFileBeTruncated",               (void *)nt_MmCanFileBeTruncated },
	{ "MmForceSectionClosed",               (void *)nt_MmForceSectionClosed },
	{ "RtlInitUnicodeStringEx",             (void *)nt_RtlInitUnicodeStringEx },
	{ "RtlValidSid",                        (void *)nt_RtlValidSid },
	{ "RtlValidSecurityDescriptor",         (void *)nt_RtlValidSecurityDescriptor },
	{ "RtlValidRelativeSecurityDescriptor", (void *)nt_RtlValidRelativeSecurityDescriptor },
	{ "RtlDeriveCapabilitySidsFromName",    (void *)nt_RtlDeriveCapabilitySidsFromName },
	{ "RtlValidAcl",                        (void *)nt_RtlValidAcl },
	{ "RtlCopySid",                         (void *)nt_RtlCopySid },
	{ "RtlSubAuthorityCountSid",            (void *)nt_RtlSubAuthorityCountSid },
	{ "RtlSetOwnerSecurityDescriptor",      (void *)nt_RtlSetOwnerSecurityDescriptor },
	{ "RtlSetGroupSecurityDescriptor",      (void *)nt_RtlSetGroupSecurityDescriptor },
	{ "RtlCheckRegistryKey",                (void *)nt_RtlCheckRegistryKey },
	{ "RtlCreateRegistryKey",               (void *)nt_RtlCreateRegistryKey },
	{ "RtlDeleteRegistryValue",             (void *)nt_RtlDeleteRegistryValue },
	{ "RtlIsNtDdiVersionAvailable",         (void *)nt_RtlIsNtDdiVersionAvailable },
	{ "RtlGetNtGlobalFlags",                (void *)nt_RtlGetNtGlobalFlags },
	{ "RtlDecompressBuffer",                (void *)nt_RtlDecompressBuffer },
	{ "RtlDecompressBufferEx",              (void *)nt_RtlDecompressBufferEx },
	{ "RtlGetCompressionWorkSpaceSize",     (void *)nt_RtlGetCompressionWorkSpaceSize },
	{ "RtlIpv4AddressToStringA",            (void *)nt_RtlIpv4AddressToStringA },
	{ "RtlIpv4AddressToStringW",            (void *)nt_RtlIpv4AddressToStringW },
	{ "RtlIpv4StringToAddressA",            (void *)nt_RtlIpv4StringToAddressA },
	{ "RtlIpv4StringToAddressW",            (void *)nt_RtlIpv4StringToAddressW },
	{ "ZwQueryVolumeInformationFile",       (void *)nt_ZwQueryVolumeInformationFile },
	{ "ZwSetSecurityObject",                (void *)nt_ZwSetSecurityObject },
	{ "NtCreateFile",                       (void *)nt_ZwCreateFile },
	{ "NtOpenFile",                         (void *)nt_ZwOpenFile },
	{ "NtReadFile",                         (void *)nt_ZwReadFile },
	{ "NtWriteFile",                        (void *)nt_ZwWriteFile },
	{ "NtClose",                            (void *)nt_ZwClose },
	{ "NtDeviceIoControlFile",              (void *)nt_ZwDeviceIoControlFile },
	{ "NtFsControlFile",                    (void *)nt_ZwDeviceIoControlFile },
	{ "NtQueryInformationFile",             (void *)nt_ZwQueryInformationFile },
	{ "NtSetInformationFile",               (void *)nt_ZwSetInformationFile },
	{ "NtQueryDirectoryFile",               (void *)nt_ZwQueryDirectoryFile },
	{ "NtCreateSection",                    (void *)nt_ZwCreateSection },
	{ "NtOpenSection",                      (void *)nt_ZwOpenSection },
	{ "NtMapViewOfSection",                 (void *)nt_ZwMapViewOfSection },
	{ "NtUnmapViewOfSection",               (void *)nt_ZwUnmapViewOfSection },
	{ "NtOpenKey",                          (void *)nt_ZwOpenKey },
	{ "NtCreateKey",                        (void *)nt_ZwCreateKey },
	{ "NtQueryValueKey",                    (void *)nt_ZwQueryValueKey },
	{ "NtSetValueKey",                      (void *)nt_ZwSetValueKey },
	{ "NtEnumerateKey",                     (void *)nt_ZwEnumerateKey },
	{ "NtEnumerateValueKey",                (void *)nt_ZwEnumerateValueKey },
	{ "NtDeleteKey",                        (void *)nt_ZwDeleteKey },
	{ "NtDeleteValueKey",                   (void *)nt_ZwDeleteValueKey },
	{ "NtQueryKey",                         (void *)nt_ZwQueryKey },
	{ "NtOpenProcessToken",                 (void *)nt_ZwOpenProcessToken },
	{ "NtOpenProcessTokenEx",               (void *)nt_ZwOpenProcessTokenEx },
	{ "NtQueryInformationToken",            (void *)nt_ZwQueryInformationToken },
	{ "NtDuplicateObject",                  (void *)nt_ZwDuplicateObject },
	{ "NtQueryObject",                      (void *)nt_ZwQueryObject },
	{ "NtTerminateProcess",                 (void *)nt_ZwTerminateProcess },
	{ "NtSuspendProcess",                   (void *)nt_ZwSuspendProcess },
	{ "NtResumeProcess",                    (void *)nt_ZwResumeProcess },
	{ "NtDelayExecution",                   (void *)nt_ZwDelayExecution },
	{ "NtYieldExecution",                   (void *)nt_ZwYieldExecution },
	{ "NtWaitForSingleObject",              (void *)nt_ZwWaitForSingleObject },
	{ "NtCreateEvent",                      (void *)nt_ZwCreateEvent },
	{ "NtSetEvent",                         (void *)nt_ZwSetEvent },
	{ "NtResetEvent",                       (void *)nt_ZwResetEvent },
	{ "NtClearEvent",                       (void *)nt_ZwClearEvent },
	{ "ZwSetEvent",                         (void *)nt_ZwSetEvent },
	{ "ZwResetEvent",                       (void *)nt_ZwResetEvent },
	{ "ZwClearEvent",                       (void *)nt_ZwClearEvent },
	{ "ZwOpenEvent",                        (void *)nt_ZwOpenEvent },
	{ "NtOpenEvent",                        (void *)nt_ZwOpenEvent },
	{ "ZwFlushVirtualMemory",               (void *)nt_ZwFlushVirtualMemory },
	{ "ZwFlushInstructionCache",            (void *)nt_ZwFlushInstructionCache },
	{ "ZwQueryPerformanceCounter",          (void *)nt_ZwQueryPerformanceCounter },
	{ "ZwQuerySystemTime",                  (void *)nt_ZwQuerySystemTime },
	{ "ZwSetInformationProcess",            (void *)nt_ZwSetInformationProcess },
	{ "NtSetInformationProcess",            (void *)nt_ZwSetInformationProcess },
	{ "ZwSetInformationThread",             (void *)nt_ZwSetInformationThread },
	{ "NtSetInformationThread",             (void *)nt_ZwSetInformationThread },
	{ "ZwGetContextThread",                 (void *)nt_ZwGetContextThread },
	{ "ZwSetContextThread",                 (void *)nt_ZwSetContextThread },
	{ "ZwSuspendThread",                    (void *)nt_ZwSuspendThread },
	{ "ZwResumeThread",                     (void *)nt_ZwResumeThread },
	{ "ZwTerminateThread",                  (void *)nt_ZwTerminateThread },
	{ "ZwCreateDirectoryObject",            (void *)nt_ZwCreateDirectoryObject },
	{ "ZwPowerInformation",                 (void *)nt_ZwPowerInformation },
	{ "ZwQueryDefaultLocale",               (void *)nt_ZwQueryDefaultLocale },
	{ "KeReadStateMutex",                   (void *)nt_KeReadStateMutex },
	{ "KeReadStateSemaphore",               (void *)nt_KeReadStateSemaphore },
	{ "KeQueryPriorityThread",              (void *)nt_KeQueryPriorityThread },
	{ "KeSetBasePriorityThread",            (void *)nt_KeSetBasePriorityThread },
	{ "KeGetCurrentNodeNumber",             (void *)nt_KeGetCurrentNodeNumber },
	{ "KeQueryHighestNodeNumber",           (void *)nt_KeQueryHighestNodeNumber },
	{ "KeSaveExtendedProcessorState",       (void *)nt_KeSaveExtendedProcessorState },
	{ "KeRestoreExtendedProcessorState",    (void *)nt_KeRestoreExtendedProcessorState },
	{ "KeSaveFloatingPointState",           (void *)nt_KeSaveFloatingPointState },
	{ "KeRestoreFloatingPointState",        (void *)nt_KeRestoreFloatingPointState },
	{ "KeExpandKernelStackAndCallout",      (void *)nt_KeExpandKernelStackAndCallout },
	{ "KeExpandKernelStackAndCalloutEx",    (void *)nt_KeExpandKernelStackAndCalloutEx },
	{ "KeSetTargetProcessorDpc",            (void *)nt_KeSetTargetProcessorDpc },
	{ "KeSetTargetProcessorDpcEx",          (void *)nt_KeSetTargetProcessorDpcEx },
	{ "KeSetImportanceDpc",                 (void *)nt_KeSetImportanceDpc },
	{ "KeRemoveQueueDpc",                   (void *)nt_KeRemoveQueueDpc },
	{ "KeInitializeThreadedDpc",            (void *)nt_KeInitializeDpc },
	{ "KeRegisterProcessorChangeCallback",  (void *)nt_KeRegisterProcessorChangeCallback },
	{ "KeDeregisterProcessorChangeCallback",(void *)nt_KeDeregisterProcessorChangeCallback },
	{ "KeQueryDpcWatchdogInformation",      (void *)nt_KeQueryDpcWatchdogInformation },
	{ "KdRefreshDebuggerNotPresent",        (void *)nt_KdRefreshDebuggerNotPresent },
	{ "ExEnumHandleTable",                  (void *)nt_ExEnumHandleTable },
	{ "ExMapHandleToPointer",               (void *)nt_ExMapHandleToPointer },
	{ "ExUnlockHandleTableEntry",           (void *)nt_ExUnlockHandleTableEntry },
	{ "ExDestroyHandle",                    (void *)nt_ExDestroyHandle },
	{ "ExSweepHandleTable",                 (void *)nt_ExSweepHandleTable },
	{ "KeServiceDescriptorTable",           (void *)gb_ssdt_table },
	{ "KeServiceDescriptorTableShadow",     (void *)gb_ssdt_shadow_table },
	{ "PsLoadedModuleList",                 (void *)&gb_ps_loaded_module_list },
	{ "PsLoadedModuleResource",             (void *)gb_ps_loaded_module_res },
	{ "PsActiveProcessHead",                (void *)&gb_ps_active_process_head },
	{ "MmGetPhysicalMemoryRangesEx",        (void *)nt_MmGetPhysicalMemoryRangesEx2 },
	{ "KeInvalidateAllCaches",              (void *)nt_KeInvalidateAllCaches },
	{ "MmSectionObjectType",                (void *)&gb_mm_section_object_type },
	{ "LpcPortObjectType",                  (void *)&gb_alpc_port_type },
	{ "SeTokenObjectType",                  (void *)&gb_se_token_type },
	{ "CmKeyObjectType",                    (void *)&gb_cm_key_obj_type },
	{ "SeCreateAccessState",                (void *)nt_SeCreateAccessState },
	{ "SeDeleteAccessState",                (void *)nt_SeDeleteAccessState },
	{ "SeCaptureSecurityDescriptor",        (void *)nt_SeCaptureSecurityDescriptor },
	{ "SeReleaseSecurityDescriptor",        (void *)nt_SeReleaseSecurityDescriptor },
	{ "SeAccessCheck",                      (void *)nt_SeAccessCheck },
	{ "SeLockSubjectContext",               (void *)nt_SeLockSubjectContext },
	{ "SeUnlockSubjectContext",             (void *)nt_SeUnlockSubjectContext },
	{ "SeAssignSecurity",                   (void *)nt_SeAssignSecurity },
	{ "SeAssignSecurityEx",                 (void *)nt_SeAssignSecurityEx },
	{ "SeDeassignSecurity",                 (void *)nt_SeDeassignSecurity },
	{ "RtlUnwind",                          (void *)gb_seh_unwind },
	{ "RtlUnwindEx",                        (void *)gb_seh_unwind_ex },
	{ "RtlRaiseException",                  (void *)gb_win64_raise_record },
	{ "RtlRaiseStatus",                     (void *)gb_win64_raise_status },
	{ "RtlGetCallersAddress",               (void *)nt_RtlGetCallersAddress },
	{ "KdDisableDebugger",                  (void *)nt_KdDisableDebugger },
	{ "KdEnableDebugger",                   (void *)nt_KdEnableDebugger },
	{ "KdEnteredDebugger",                  (void *)&gb_kd_entered_debugger },
	{ "KdPitchDebugger",                    (void *)&gb_kd_pitch_debugger },
	{ "PoRegisterPowerSettingCallback",     (void *)nt_PoRegisterPowerSettingCallback },
	{ "PoUnregisterPowerSettingCallback",   (void *)nt_PoUnregisterPowerSettingCallback },
	{ "EtwEventEnabled",                    (void *)nt_EtwEventEnabled },
	{ "EtwProviderEnabled",                 (void *)nt_EtwProviderEnabled },
	{ "WmiQueryTraceInformation",           (void *)nt_WmiQueryTraceInformation },
	{ "WmiTraceMessage",                    (void *)nt_WmiTraceMessage },
	{ "WmiTraceMessageVa",                  (void *)nt_WmiTraceMessageVa },
	{ "AuxKlibInitialize",                  (void *)nt_AuxKlibInitialize },
	{ "AuxKlibQueryModuleInformation",      (void *)nt_AuxKlibQueryModuleInformation },

	/* Section Mapping & Extended Mm/Ps/Ob/Io/Ke/Ex/Rtl/Zw/Hal APIs */
	{ "MmMapViewOfSection",                 (void *)nt_MmMapViewOfSection },
	{ "MmUnmapViewOfSection",               (void *)nt_MmUnmapViewOfSection },
	{ "MmCreateSection",                    (void *)nt_MmCreateSection },
	{ "MmMapViewInSessionSpace",            (void *)nt_MmMapViewInSessionSpace },
	{ "MmUnmapViewInSessionSpace",          (void *)nt_MmUnmapViewInSessionSpace },
	{ "MmIsThisAnNtAsSystem",               (void *)nt_MmIsThisAnNtAsSystem },
	{ "MmIsVerifierEnabled",                (void *)nt_MmIsVerifierEnabled },
	{ "MmIsDriverVerifying",                (void *)nt_MmIsDriverVerifying },
	{ "MmIsDriverVerifyingByAddress",       (void *)nt_MmIsDriverVerifyingByAddress },
	{ "MmAllocateMappingAddress",           (void *)nt_MmAllocateMappingAddress },
	{ "MmFreeMappingAddress",               (void *)nt_MmFreeMappingAddress },
	{ "MmMapLockedPagesWithReservedMapping",(void *)nt_MmMapLockedPagesWithReservedMapping },
	{ "MmUnmapReservedMapping",             (void *)nt_MmUnmapReservedMapping },
	{ "MmProtectDriverSection",             (void *)nt_MmProtectDriverSection },
	{ "PsGetNextProcess",                   (void *)nt_PsGetNextProcess },
	{ "PsGetNextProcessThread",             (void *)nt_PsGetNextProcessThread },
	{ "PsGetProcessJob",                    (void *)nt_PsGetProcessJob },
	{ "PsGetProcessWin32Process",           (void *)nt_PsGetProcessWin32Process },
	{ "PsIsProcessBeingDebugged",           (void *)nt_PsIsProcessBeingDebugged },
	{ "PsSuspendProcess",                   (void *)nt_PsSuspendProcess },
	{ "PsResumeProcess",                    (void *)nt_PsResumeProcess },
	{ "PsWrapApcWow64Thread",               (void *)nt_PsWrapApcWow64Thread },
	{ "ObReferenceObjectByHandleWithTag",   (void *)nt_ObReferenceObjectByHandleWithTag },
	{ "ObReferenceObjectByPointerWithTag",  (void *)nt_ObReferenceObjectByPointerWithTag },
	{ "ObDereferenceObjectWithTag",         (void *)nt_ObDereferenceObjectWithTag },
	{ "ObIsKernelHandle",                   (void *)nt_ObIsKernelHandle },
	{ "ObDuplicateObject",                  (void *)nt_ObDuplicateObject },
	{ "IoQueryFullDriverPath",              (void *)nt_IoQueryFullDriverPath },
	{ "IoGetAttachedDevice",                (void *)nt_IoGetAttachedDevice },
	{ "IoGetBaseFileSystemDeviceObject",    (void *)nt_IoGetBaseFileSystemDeviceObject },
	{ "IoCancelFileOpen",                   (void *)nt_IoCancelFileOpen },
	{ "IoVolumeDeviceToGuid",               (void *)nt_IoVolumeDeviceToGuid },
	{ "IoVolumeDeviceToGuidPath",           (void *)nt_IoVolumeDeviceToGuidPath },
	{ "IoReplaceFileObjectName",            (void *)nt_IoReplaceFileObjectName },
	{ "IoVerifyVolume",                     (void *)nt_IoVerifyVolume },
	{ "IoGetThreadHardErrorMode",           (void *)nt_IoGetThreadHardErrorMode },
	{ "IoSetThreadHardErrorMode",           (void *)nt_IoSetThreadHardErrorMode },
	{ "IoWMIOpenBlock",                     (void *)nt_IoWMIOpenBlock },
	{ "IoWMIQueryAllData",                  (void *)nt_IoWMIQueryAllData },
	{ "IoWMIQuerySingleInstance",           (void *)nt_IoWMIQuerySingleInstance },
	{ "IoInitializeIrp",                    (void *)nt_IoInitializeIrp },
	{ "IoSizeOfIrp",                        (void *)nt_IoSizeOfIrp },
	{ "IoMakeAssociatedIrp",                (void *)nt_IoMakeAssociatedIrp },
	{ "IoSetCompletionRoutineEx",           (void *)nt_IoSetCompletionRoutineEx },
	{ "IoGetConfigurationInformation",      (void *)nt_IoGetConfigurationInformation },
	{ "IoGetDmaAdapter",                    (void *)nt_IoGetDmaAdapter },
	{ "KeFlushEntireTb",                    (void *)nt_KeFlushEntireTb },
	{ "KeInvalidateRangeAllCaches",         (void *)nt_KeInvalidateRangeAllCaches },
	{ "KeQueryTimerDueTime",                (void *)nt_KeQueryTimerDueTime },
	{ "KePulseEvent",                       (void *)nt_KePulseEvent },
	{ "KeTestSpinLock",                     (void *)nt_KeTestSpinLock },
	{ "KeGetRecommendedSharedDataAlignment",(void *)nt_KeGetRecommendedSharedDataAlignment },
	{ "KeQueryLogicalProcessorRelationship",(void *)nt_KeQueryLogicalProcessorRelationship },
	{ "KeQueryNodeActiveAffinity",          (void *)nt_KeQueryNodeActiveAffinity },
	{ "KeQueryRuntimeThread",               (void *)nt_KeQueryRuntimeThread },
	{ "KeRegisterBoundCallback",            (void *)nt_KeRegisterBoundCallback },
	{ "KeDeregisterBoundCallback",          (void *)nt_KeDeregisterBoundCallback },
	{ "ExAllocatePool3",                    (void *)nt_ExAllocatePool3 },
	{ "ExAllocatePoolWithTagPriority",      (void *)nt_ExAllocatePoolWithTagPriority },
	{ "ExAllocatePoolWithQuota",            (void *)nt_ExAllocatePoolWithQuota },
	{ "ExFreePool2",                        (void *)nt_ExFreePool2 },
	{ "ExQueryPoolBlockSize",               (void *)nt_ExQueryPoolBlockSize },
	{ "ExSetTimerResolution",               (void *)nt_ExSetTimerResolution },
	{ "ExQueryTimerResolution",             (void *)nt_ExQueryTimerResolution },
	{ "ExIsProcessorFeaturePresent",        (void *)nt_ExIsProcessorFeaturePresent },
	{ "ExGetFirmwareEnvironmentVariable",   (void *)nt_ExGetFirmwareEnvironmentVariable },
	{ "ExSetFirmwareEnvironmentVariable",   (void *)nt_ExSetFirmwareEnvironmentVariable },
	{ "ExTryAcquireSpinLockExclusiveAtDpcLevel", (void *)nt_ExTryAcquireSpinLockExclusiveAtDpcLevel },
	{ "ExTryAcquireSpinLockSharedAtDpcLevel",    (void *)nt_ExTryAcquireSpinLockSharedAtDpcLevel },
	{ "ExInitializeAutoExpandPushLock",          (void *)nt_ExInitializeAutoExpandPushLock },
	{ "ExCleanupAutoExpandPushLock",             (void *)nt_ExCleanupAutoExpandPushLock },
	{ "ExAcquireAutoExpandPushLockExclusive",    (void *)nt_ExAcquireAutoExpandPushLockExclusive },
	{ "ExReleaseAutoExpandPushLockExclusive",    (void *)nt_ExReleaseAutoExpandPushLockExclusive },
	{ "ExAcquireAutoExpandPushLockShared",       (void *)nt_ExAcquireAutoExpandPushLockShared },
	{ "ExReleaseAutoExpandPushLockShared",       (void *)nt_ExReleaseAutoExpandPushLockShared },
	{ "RtlVolumeDeviceToDosName",           (void *)nt_IoVolumeDeviceToDosName },
	{ "RtlGetEnabledExtendedFeatures",      (void *)nt_RtlGetEnabledExtendedFeatures },
	{ "RtlNtStatusToDosError",              (void *)nt_RtlNtStatusToDosError },
	{ "RtlNtStatusToDosErrorNoTeb",         (void *)nt_RtlNtStatusToDosError },
	{ "RtlUTF8ToUnicodeN",                  (void *)nt_RtlMultiByteToUnicodeN },
	{ "RtlUnicodeToUTF8N",                  (void *)nt_RtlUnicodeToMultiByteN },
	{ "RtlMultiByteToUnicodeN",             (void *)nt_RtlMultiByteToUnicodeN },
	{ "RtlUnicodeToMultiByteN",             (void *)nt_RtlUnicodeToMultiByteN },
	{ "RtlMultiByteToUnicodeSize",          (void *)nt_RtlMultiByteToUnicodeSize },
	{ "RtlUnicodeToMultiByteSize",          (void *)nt_RtlUnicodeToMultiByteSize },
	{ "RtlCreateUnicodeStringFromAsciiz",   (void *)nt_RtlCreateUnicodeStringFromAsciiz },
	{ "RtlInt64ToUnicodeString",            (void *)nt_RtlInt64ToUnicodeString },
	{ "RtlCharToInteger",                   (void *)nt_RtlCharToInteger },
	{ "RtlCompareMemoryUlong",              (void *)nt_RtlCompareMemoryUlong },
	{ "RtlFillMemoryUlong",                 (void *)nt_RtlFillMemoryUlong },
	{ "RtlFindClearBits",                   (void *)nt_RtlFindClearBits },
	{ "RtlFindSetBits",                     (void *)nt_RtlFindSetBits },
	{ "RtlClearBits",                       (void *)nt_RtlClearBits },
	{ "RtlSetBits",                         (void *)nt_RtlSetBits },
	{ "RtlAreBitsClear",                    (void *)nt_RtlAreBitsClear },
	{ "RtlAreBitsSet",                      (void *)nt_RtlAreBitsSet },
	{ "RtlNumberOfClearBits",               (void *)nt_RtlNumberOfClearBits },
	{ "RtlGetOwnerSecurityDescriptor",      (void *)nt_RtlGetOwnerSecurityDescriptor },
	{ "RtlGetGroupSecurityDescriptor",      (void *)nt_RtlGetGroupSecurityDescriptor },
	{ "RtlGetSaclSecurityDescriptor",       (void *)nt_RtlGetSaclSecurityDescriptor },
	{ "RtlSetSaclSecurityDescriptor",       (void *)nt_RtlSetSaclSecurityDescriptor },
	{ "RtlGetControlSecurityDescriptor",    (void *)nt_RtlGetControlSecurityDescriptor },
	{ "RtlSetControlSecurityDescriptor",    (void *)nt_RtlSetControlSecurityDescriptor },
	{ "RtlAddAccessAllowedAceEx",           (void *)nt_RtlAddAccessAllowedAceEx },
	{ "RtlAddAccessDeniedAce",              (void *)nt_RtlAddAccessDeniedAce },
	{ "RtlAddAccessDeniedAceEx",            (void *)nt_RtlAddAccessDeniedAceEx },
	{ "RtlGetAce",                          (void *)nt_RtlGetAce },
	{ "RtlAbsoluteToSelfRelativeSD",        (void *)nt_RtlAbsoluteToSelfRelativeSD },
	{ "RtlSelfRelativeToAbsoluteSD",        (void *)nt_RtlSelfRelativeToAbsoluteSD },
	{ "RtlMapGenericMask",                  (void *)nt_RtlMapGenericMask },
	{ "ZwOpenKeyEx",                        (void *)nt_ZwOpenKeyEx },
	{ "NtOpenKeyEx",                        (void *)nt_ZwOpenKeyEx },
	{ "ZwQueryAttributesFile",              (void *)nt_ZwQueryAttributesFile },
	{ "ZwQueryInformationByName",           (void *)nt_ZwQueryInformationByName },
	{ "ZwQueryFullAttributesFile",          (void *)nt_ZwQueryFullAttributesFile },
	{ "ZwDeleteFile",                       (void *)nt_ZwDeleteFile },
	{ "ZwCreateNamedPipeFile",              (void *)nt_ZwCreateNamedPipeFile },
	{ "ZwCancelIoFile",                     (void *)nt_ZwCancelIoFile },
	{ "ZwCancelIoFileEx",                   (void *)nt_ZwCancelIoFileEx },
	{ "ZwWaitForMultipleObjects",           (void *)nt_ZwWaitForMultipleObjects },
	{ "NtWaitForMultipleObjects",           (void *)nt_ZwWaitForMultipleObjects },
	{ "ZwCreateMutant",                     (void *)nt_ZwCreateMutant },
	{ "ZwOpenMutant",                       (void *)nt_ZwOpenMutant },
	{ "ZwReleaseMutant",                    (void *)nt_ZwReleaseMutant },
	{ "ZwCreateSemaphore",                  (void *)nt_ZwCreateSemaphore },
	{ "ZwOpenSemaphore",                    (void *)nt_ZwOpenSemaphore },
	{ "ZwReleaseSemaphore",                 (void *)nt_ZwReleaseSemaphore },
	{ "ZwCreateTimer",                      (void *)nt_ZwCreateTimer },
	{ "ZwOpenTimer",                        (void *)nt_ZwOpenTimer },
	{ "ZwSetTimer",                         (void *)nt_ZwSetTimer },
	{ "ZwCancelTimer",                      (void *)nt_ZwCancelTimer },
	{ "ZwAllocateLocallyUniqueId",          (void *)nt_ZwAllocateLocallyUniqueId },
	{ "ZwAdjustPrivilegesToken",            (void *)nt_ZwAdjustPrivilegesToken },
	{ "ZwDuplicateToken",                   (void *)nt_ZwDuplicateToken },
	{ "ZwPrivilegeCheck",                   (void *)nt_ZwPrivilegeCheck },
	{ "ZwSystemDebugControl",               (void *)nt_ZwSystemDebugControl },
	{ "HalGetBusData",                      (void *)nt_HalGetBusData },
	{ "HalGetBusDataByOffset",              (void *)nt_HalGetBusDataByOffset },
	{ "HalTranslateBusAddress",             (void *)nt_HalTranslateBusAddress },
	{ "HalQueryRealTimeClock",              (void *)nt_HalQueryRealTimeClock },

	/* Thread Context, Jobs, Extended Nt* & RTL Helpers */
	{ "PsGetContextThread",                 (void *)nt_PsGetContextThread },
	{ "PsSetContextThread",                 (void *)nt_PsSetContextThread },
	{ "PsReferenceProcessFilePointer",      (void *)nt_PsReferenceProcessFilePointer },
	{ "PsGetProcessPriorityClass",          (void *)nt_PsGetProcessPriorityClass },
	{ "PsSetProcessPriorityClass",          (void *)nt_PsSetProcessPriorityClass },
	{ "PsGetProcessSecurityPort",           (void *)nt_PsGetProcessSecurityPort },
	{ "PsChargeProcessPoolQuota",           (void *)nt_PsChargeProcessPoolQuota },
	{ "PsReturnProcessPoolQuota",           (void *)nt_PsReturnProcessPoolQuota },
	{ "MmAllocateIndependentPages",         (void *)nt_MmAllocateIndependentPages },
	{ "MmFreeIndependentPages",             (void *)nt_MmFreeIndependentPages },
	{ "MmSetPageProtection",                (void *)nt_MmSetPageProtection },
	{ "MmQueryWorkingSetInformation",       (void *)nt_MmQueryWorkingSetInformation },
	{ "ZwQuerySystemInformationEx",         (void *)nt_ZwQuerySystemInformationEx },
	{ "NtQuerySystemInformationEx",         (void *)nt_ZwQuerySystemInformationEx },
	{ "ZwLockVirtualMemory",                (void *)nt_ZwLockVirtualMemory },
	{ "ZwUnlockVirtualMemory",              (void *)nt_ZwLockVirtualMemory },
	{ "ZwCreateThreadEx",                   (void *)nt_ZwCreateThreadEx },
	{ "NtCreateThreadEx",                   (void *)nt_ZwCreateThreadEx },
	{ "ZwQueueApcThread",                   (void *)nt_ZwQueueApcThread },
	{ "ZwCreateJobObject",                  (void *)nt_ZwCreateJobObject },
	{ "ZwOpenJobObject",                    (void *)nt_ZwCreateJobObject },
	{ "ZwTerminateJobObject",               (void *)nt_ZwTerminateJobObject },
	{ "ZwQueryInformationJobObject",        (void *)nt_ZwQueryInformationJobObject },
	{ "ZwSetInformationJobObject",          (void *)nt_ZwSetInformationJobObject },
	{ "ZwAssignProcessToJobObject",         (void *)nt_ZwAssignProcessToJobObject },
	{ "ZwIsProcessInJob",                   (void *)nt_ZwIsProcessInJob },
	{ "ZwCreateSymbolicLinkObject",         (void *)nt_ZwCreateSymbolicLinkObject },
	{ "ZwMakeTemporaryObject",              (void *)nt_ZwMakeTemporaryObject },
	{ "ZwLoadDriver",                       (void *)nt_ZwLoadDriver },
	{ "ZwUnloadDriver",                     (void *)nt_ZwUnloadDriver },
	{ "NtLoadDriver",                       (void *)nt_ZwLoadDriver },
	{ "NtUnloadDriver",                     (void *)nt_ZwUnloadDriver },
	{ "ZwQuerySystemEnvironmentValue",      (void *)nt_ZwQuerySystemEnvironmentValue },
	{ "ZwSetSystemEnvironmentValueEx",      (void *)nt_ZwSetSystemEnvironmentValueEx },
	{ "ZwCreateSectionEx",                  (void *)nt_ZwCreateSectionEx },
	{ "NtQuerySecurityObject",              (void *)nt_ZwQuerySecurityObject },
	{ "NtSetSecurityObject",                (void *)nt_ZwSetSecurityObject },
	{ "NtOpenDirectoryObject",              (void *)nt_ZwOpenDirectoryObject },
	{ "NtQueryDirectoryObject",             (void *)nt_ZwQueryDirectoryObject },
	{ "NtOpenSymbolicLinkObject",           (void *)nt_ZwOpenSymbolicLinkObject },
	{ "NtQuerySymbolicLinkObject",          (void *)nt_ZwQuerySymbolicLinkObject },
	{ "NtQueryVolumeInformationFile",       (void *)nt_ZwQueryVolumeInformationFile },
	{ "NtFlushBuffersFile",                 (void *)nt_ZwFlushBuffersFile },
	{ "NtCancelIoFile",                     (void *)nt_ZwCancelIoFile },
	{ "NtCancelIoFileEx",                   (void *)nt_ZwCancelIoFileEx },
	{ "NtAllocateLocallyUniqueId",          (void *)nt_ZwAllocateLocallyUniqueId },
	{ "NtAdjustPrivilegesToken",            (void *)nt_ZwAdjustPrivilegesToken },
	{ "NtDuplicateToken",                   (void *)nt_ZwDuplicateToken },
	{ "NtPrivilegeCheck",                   (void *)nt_ZwPrivilegeCheck },
	{ "NtCreateMutant",                     (void *)nt_ZwCreateMutant },
	{ "NtOpenMutant",                       (void *)nt_ZwOpenMutant },
	{ "NtReleaseMutant",                    (void *)nt_ZwReleaseMutant },
	{ "NtCreateSemaphore",                  (void *)nt_ZwCreateSemaphore },
	{ "NtOpenSemaphore",                    (void *)nt_ZwOpenSemaphore },
	{ "NtReleaseSemaphore",                 (void *)nt_ZwReleaseSemaphore },
	{ "NtCreateTimer",                      (void *)nt_ZwCreateTimer },
	{ "NtOpenTimer",                        (void *)nt_ZwOpenTimer },
	{ "NtSetTimer",                         (void *)nt_ZwSetTimer },
	{ "NtCancelTimer",                      (void *)nt_ZwCancelTimer },
	{ "NtQueryPerformanceCounter",          (void *)nt_ZwQueryPerformanceCounter },
	{ "NtQuerySystemTime",                  (void *)nt_ZwQuerySystemTime },
	{ "KeCapturePersistentThreadState",     (void *)nt_KeCapturePersistentThreadState },
	{ "RtlImageNtHeaderEx",                 (void *)nt_RtlImageNtHeaderEx },
	{ "RtlFindMessage",                     (void *)nt_RtlFindMessage },
	{ "RtlCompressBuffer",                  (void *)nt_RtlCompressBuffer },
	{ "RtlPrefixString",                    (void *)nt_RtlPrefixString },
	{ "RtlAppendAsciizToString",            (void *)nt_RtlAppendAsciizToString },
	{ "RtlAppendStringToString",            (void *)nt_RtlAppendStringToString },
	{ "RtlOemStringToUnicodeString",        (void *)nt_RtlAnsiStringToUnicodeString },
	{ "RtlUnicodeStringToOemString",        (void *)nt_RtlUnicodeStringToAnsiString },
	{ "RtlFreeOemString",                   (void *)nt_RtlFreeAnsiString },
	{ "RtlAnsiCharToUnicodeChar",           (void *)nt_RtlAnsiCharToUnicodeChar },
	{ "RtlFindMostSignificantBit",          (void *)nt_RtlFindMostSignificantBit },
	{ "RtlFindLeastSignificantBit",         (void *)nt_RtlFindLeastSignificantBit },
	{ "SeAuditHardLinkCreation",            (void *)nt_SeAuditHardLinkCreation },
	{ "SeQuerySecurityDescriptorInfo",      (void *)nt_SeQuerySecurityDescriptorInfo },
	{ "SeSetSecurityDescriptorInfo",        (void *)nt_SeSetSecurityDescriptorInfo },
	{ "ObSetHandleAttributes",              (void *)nt_ObSetHandleAttributes },
	{ "ObFindHandleForObject",              (void *)nt_ObFindHandleForObject },
	{ "ObQueryTypeName",                    (void *)nt_ObQueryTypeName },
	{ "ZwTraceControl",                     (void *)nt_ZwTraceControl },
	{ "NtTraceControl",                     (void *)nt_ZwTraceControl },
	{ "ZwTraceEvent",                       (void *)nt_ZwTraceEvent },
	{ "NtTraceEvent",                       (void *)nt_ZwTraceEvent },
	{ "IoEnumerateDeviceObjectList",        (void *)nt_IoEnumerateDeviceObjectList },
	{ "IoRegisterLastChanceShutdownNotification", (void *)nt_IoRegisterShutdownNotification },
	{ "PsGetProcessExitTime",               (void *)nt_PsGetProcessExitTime },
	{ "PsGetProcessExitProcessCalled",      (void *)nt_PsGetProcessExitProcessCalled },
	{ "KeQueryAuxiliaryCounterFrequency",   (void *)nt_KeQueryAuxiliaryCounterFrequency },
	{ "KeConvertPerformanceCounterToAuxiliaryCounter", (void *)nt_KeConvertPerformanceCounterToAuxiliaryCounter },
	{ "KeConvertAuxiliaryCounterToPerformanceCounter", (void *)nt_KeConvertPerformanceCounterToAuxiliaryCounter },
	{ "ZwQueryBootEntryOrder",              (void *)nt_ZwQueryBootEntryOrder },
	{ "ZwQueryBootOptions",                 (void *)nt_ZwQueryBootOptions },
	{ "ZwEnumerateBootEntries",             (void *)nt_ZwEnumerateBootEntries },
	{ "ZwQueryInstallUILanguage",           (void *)nt_ZwQueryInstallUILanguage },
	{ "ZwSetSystemTime",                    (void *)nt_ZwSetSystemTime },
	{ "ZwShutdownSystem",                   (void *)nt_ZwShutdownSystem },
	{ "ZwDisplayString",                    (void *)nt_ZwDisplayString },
	{ "ZwOpenPartition",                    (void *)nt_ZwOpenPartition },
	{ "NtOpenPartition",                    (void *)nt_ZwOpenPartition },
	{ "ExGetSystemFirmwareTable",           (void *)nt_ExGetSystemFirmwareTable },
	{ "NtQueryLicenseValue",                (void *)nt_ZwQueryLicenseValue },
	{ "NtSetSystemInformation",             (void *)nt_ZwSetSystemInformation },
	{ "RtlGetProductInfo",                  (void *)nt_RtlGetProductInfo },
	{ "RtlCompareUnicodeStrings",           (void *)nt_RtlCompareUnicodeStrings },
	{ "RtlInitializeGenericTableAvl",       (void *)nt_RtlInitializeGenericTableAvl },
	{ "RtlInsertElementGenericTableAvl",    (void *)nt_RtlInsertElementGenericTableAvl },
	{ "RtlLookupElementGenericTableAvl",    (void *)nt_RtlLookupElementGenericTableAvl },
	{ "RtlDeleteElementGenericTableAvl",    (void *)nt_RtlDeleteElementGenericTableAvl },
	{ "RtlEnumerateGenericTableAvl",        (void *)nt_RtlEnumerateGenericTableAvl },
	{ "RtlEnumerateGenericTableWithoutSplayingAvl", (void *)nt_RtlEnumerateGenericTableWithoutSplayingAvl },
	{ "RtlNumberGenericTableElementsAvl",   (void *)nt_RtlNumberGenericTableElementsAvl },
	{ "RtlIsGenericTableEmptyAvl",          (void *)nt_RtlIsGenericTableEmptyAvl },
	{ "RtlGetElementGenericTableAvl",       (void *)nt_RtlGetElementGenericTableAvl },
	{ "RtlInitializeGenericTable",          (void *)nt_RtlInitializeGenericTable },
	{ "RtlInsertElementGenericTable",       (void *)nt_RtlInsertElementGenericTable },
	{ "RtlLookupElementGenericTable",       (void *)nt_RtlLookupElementGenericTable },
	{ "RtlDeleteElementGenericTable",       (void *)nt_RtlDeleteElementGenericTable },
	{ "RtlEnumerateGenericTable",           (void *)nt_RtlEnumerateGenericTable },
	{ "RtlEnumerateGenericTableWithoutSplaying", (void *)nt_RtlEnumerateGenericTableWithoutSplaying },
	{ "RtlNumberGenericTableElements",      (void *)nt_RtlNumberGenericTableElements },
	{ "RtlIsGenericTableEmpty",             (void *)nt_RtlIsGenericTableEmpty },
	{ "RtlGetElementGenericTable",          (void *)nt_RtlGetElementGenericTable },
	{ "RtlEnumerateGenericTableLikeADirectory", (void *)nt_RtlEnumerateGenericTableLikeADirectory },
	{ "RtlRbInsertNodeEx",                  (void *)nt_RtlRbInsertNodeEx },
	{ "RtlRbRemoveNode",                    (void *)nt_RtlRbRemoveNode },
	{ "IoAllocateIrpEx",                    (void *)nt_IoAllocateIrpEx },
	{ "FsRtlIsPagingFile",                  (void *)nt_FsRtlIsPagingFile },
	{ "FsRtlPrepareToReuseEcp",             (void *)nt_FsRtlPrepareToReuseEcp },
	{ "PsReturnPoolQuota",                  (void *)nt_PsReturnPoolQuota },
	{ "KeQueryMaximumGroupCount",           (void *)nt_KeQueryMaximumGroupCount },
	{ "IoReportInterruptActive",            (void *)nt_IoReportInterruptActive },
	{ "IoReportInterruptInactive",          (void *)nt_IoReportInterruptInactive },
	{ "IoQueryFileInformation",             (void *)nt_IoQueryFileInformation },
	{ "RtlUpcaseUnicodeStringToOemString",  (void *)nt_RtlUpcaseUnicodeStringToOemString },
	{ "RtlIpv6AddressToStringA",            (void *)nt_RtlIpv6AddressToStringA },
	{ "RtlIpv6AddressToStringW",            (void *)nt_RtlIpv6AddressToStringW },
	{ "ObLogSecurityDescriptor",            (void *)nt_ObLogSecurityDescriptor },
	{ "ObReferenceSecurityDescriptor",      (void *)nt_ObReferenceSecurityDescriptor },
	{ "ObDereferenceSecurityDescriptor",    (void *)nt_ObDereferenceSecurityDescriptor },
	{ "FsRtlAllocateExtraCreateParameterList", (void *)nt_FsRtlAllocateExtraCreateParameterList },
	{ "FsRtlFreeExtraCreateParameterList",  (void *)nt_FsRtlFreeExtraCreateParameterList },
	{ "FsRtlAllocateExtraCreateParameter",  (void *)nt_FsRtlAllocateExtraCreateParameter },
	{ "FsRtlFreeExtraCreateParameter",      (void *)nt_FsRtlFreeExtraCreateParameter },
	{ "FsRtlInsertExtraCreateParameter",    (void *)nt_FsRtlInsertExtraCreateParameter },
	{ "FsRtlFindExtraCreateParameter",      (void *)nt_FsRtlFindExtraCreateParameter },
	{ "FsRtlRemoveExtraCreateParameter",    (void *)nt_FsRtlRemoveExtraCreateParameter },
	{ "FsRtlGetNextExtraCreateParameter",   (void *)nt_FsRtlGetNextExtraCreateParameter },
	{ "FsRtlAcknowledgeEcp",                (void *)nt_FsRtlAcknowledgeEcp },
	{ "FsRtlIsEcpAcknowledged",             (void *)nt_FsRtlIsEcpAcknowledged },
	{ "FsRtlIsEcpFromUserMode",             (void *)nt_FsRtlIsEcpFromUserMode },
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
	{ "FltGetVolumeFromInstance",           (void *)flt_FltGetVolumeFromInstance },
	{ "FltGetVolumeName",                   (void *)flt_FltGetVolumeName },
	{ "FltGetDiskDeviceObject",             (void *)flt_FltGetDiskDeviceObject },
	{ "FltGetRequestorProcess",             (void *)flt_FltGetRequestorProcess },
	{ "FltGetRequestorProcessId",           (void *)flt_FltGetRequestorProcessId },
	{ "FltGetRequestorProcessIdEx",         (void *)flt_FltGetRequestorProcessIdEx },
	{ "FltIs32bitProcess",                  (void *)flt_FltIs32bitProcess },
	{ "FltCreateFile",                      (void *)flt_FltCreateFile },
	{ "FltCreateFileEx",                    (void *)flt_FltCreateFileEx },
	{ "FltCreateFileEx2",                   (void *)flt_FltCreateFileEx2 },
	{ "FltReadFile",                        (void *)flt_FltReadFile },
	{ "FltWriteFile",                       (void *)flt_FltWriteFile },
	{ "FltSetInformationFile",              (void *)flt_FltSetInformationFile },
	{ "FltQuerySecurityObject",             (void *)flt_FltQuerySecurityObject },
	{ "FltAllocatePoolAlignedWithTag",      (void *)flt_FltAllocatePoolAlignedWithTag },
	{ "FltFreePoolAlignedWithTag",          (void *)flt_FltFreePoolAlignedWithTag },
	{ "FltGetStreamHandleContext",          (void *)flt_FltGetContextStub },
	{ "FltSetStreamHandleContext",          (void *)flt_FltSetContextStub },
	{ "FltGetStreamContext",                (void *)flt_FltGetContextStub },
	{ "FltSetStreamContext",                (void *)flt_FltSetContextStub },
	{ "FltGetVolumeContext",                (void *)flt_FltGetVolContextStub },
	{ "FltSetVolumeContext",                (void *)flt_FltSetVolContextStub },
	{ "FltDeleteContext",                   (void *)flt_FltDeleteContext },
	{ "FltGetVolumeProperties",             (void *)flt_FltGetVolumeProperties },
	{ "FltQueryVolumeInformation",          (void *)flt_FltQueryVolumeInformation },
	{ "FltCancelFileOpen",                  (void *)flt_FltCancelFileOpen },
	{ "FltSetCallbackDataDirty",            (void *)flt_FltSetCallbackDataDirty },
	{ "FltIsCallbackDataDirty",             (void *)flt_FltIsCallbackDataDirty },
	{ "FltAllocateCallbackData",            (void *)flt_FltAllocateCallbackData },
	{ "FltFreeCallbackData",                (void *)flt_FltFreeCallbackData },
	{ "FltPerformSynchronousIo",            (void *)flt_FltPerformSynchronousIo },
	{ "FltReissueSynchronousIo",            (void *)flt_FltReissueSynchronousIo },
	{ "FltAllocateDeferredIoWorkItem",      (void *)flt_FltAllocateDeferredIoWorkItem },
	{ "FltFreeDeferredIoWorkItem",          (void *)flt_FltFreeDeferredIoWorkItem },
	{ "FltQueueDeferredIoWorkItem",         (void *)flt_FltQueueDeferredIoWorkItem },
	{ "FltEnumerateFilters",                (void *)flt_FltEnumerate3Stub },
	{ "FltEnumerateInstances",              (void *)flt_FltEnumerate4Stub },
	{ "FltEnumerateVolumes",                (void *)flt_FltEnumerate4Stub },
	{ "FltEnumerateVolumeInformation",      (void *)flt_FltEnumerateListStub },
	{ "FltEnumerateFilterInformation",      (void *)flt_FltEnumerateListStub },
	{ "FltEnumerateInstanceInformationByFilter", (void *)flt_FltEnumerateListStub },
	{ "FltEnumerateInstanceInformationByVolume", (void *)flt_FltEnumerateListStub },
	{ "FltGetFilterFromName",               (void *)flt_FltGetFilterFromName },
	{ "FltGetFilterInformation",            (void *)flt_FltGetInfoStub },
	{ "FltGetInstanceInformation",          (void *)flt_FltGetInfoStub },
	{ "FltGetVolumeFromName",               (void *)flt_FltGetVolumeFromName },
	{ "FltGetVolumeFromFileObject",         (void *)flt_FltGetVolumeFromFileObject },
	{ "FltGetVolumeGuidName",               (void *)flt_FltGetVolumeName },
	{ "FltGetVolumeInstanceFromName",       (void *)flt_FltGetVolumeInstanceFromName },
	{ "FltGetDeviceObject",                 (void *)flt_FltGetDeviceObject },
	{ "FltGetLowerInstance",                (void *)flt_FltGetAdjacentInstance },
	{ "FltGetUpperInstance",                (void *)flt_FltGetAdjacentInstance },
	{ "FltGetTopInstance",                  (void *)flt_FltGetAdjacentInstance },
	{ "FltGetBottomInstance",               (void *)flt_FltGetAdjacentInstance },
	{ "FltAttachVolume",                    (void *)flt_FltAttachVolume },
	{ "FltAttachVolumeAtAltitude",          (void *)flt_FltAttachVolumeAtAltitude },
	{ "FltDetachVolume",                    (void *)flt_FltDetachVolume },
	{ "FltIsVolumeWritable",                (void *)flt_FltIsVolumeWritable },
	{ "FltIsDirectory",                     (void *)flt_FltIsDirectory },
	{ "FltIsIoCanceled",                    (void *)flt_FltIsIoCanceled },
	{ "FltCancelIo",                        (void *)flt_FltCancelIo },
	{ "FltCompletePendedPreOperation",      (void *)flt_FltCompletePendedOp },
	{ "FltCompletePendedPostOperation",     (void *)flt_FltCompletePendedOp },
	{ "FltDoCompletionProcessingWhenSafe",  (void *)flt_FltDoCompletionProcessingWhenSafe },
	{ "FltGetDestinationFileNameInformation",(void *)flt_FltGetDestName },
	{ "FltGetTunneledName",                 (void *)flt_FltGetTunneledName },
	{ "FltReferenceFileNameInformation",    (void *)flt_FltReferencePtr },
	{ "FltReferenceContext",                (void *)flt_FltReferencePtr },
	{ "FltGetContexts",                     (void *)flt_FltGetContexts },
	{ "FltReleaseContexts",                 (void *)flt_FltReleaseContexts },
	{ "FltGetFileContext",                  (void *)flt_FltGetContextStub },
	{ "FltSetFileContext",                  (void *)flt_FltSetContextStub },
	{ "FltSupportsFileContexts",            (void *)flt_FltSupportsContextsTrue },
	{ "FltSupportsStreamContexts",          (void *)flt_FltSupportsContextsTrue },
	{ "FltSupportsStreamHandleContexts",    (void *)flt_FltSupportsContextsTrue },
	{ "FltFlushBuffers",                    (void *)flt_FltFlushBuffers },
	{ "FltQueryDirectoryFile",              (void *)flt_FltQueryDirectoryFile },
	{ "FltDeviceIoControlFile",             (void *)flt_FltDeviceIoControlFile },
	{ "FltFsControlFile",                   (void *)flt_FltDeviceIoControlFile },
	{ "FltSetSecurityObject",               (void *)flt_FltSetSecurityObject },
	{ "FltGetRequestorSessionId",           (void *)flt_FltGetRequestorSessionId },
	{ "FltRequestOperationStatusCallback",  (void *)flt_FltRequestOperationStatusCallback },
	{ "FltGetIrpName",                      (void *)flt_FltGetIrpName },
	{ "FltParseFileName",                   (void *)flt_FltParseFileName },
	{ "FltLockUserBuffer",                  (void *)flt_FltLockUserBuffer },
	{ "FltCheckAndGrowNameControl",         (void *)flt_FltCheckAndGrowNameControl },
	{ "FltPurgeFileNameInformationCache",   (void *)flt_FltPurgeFileNameInformationCache },
	{ "FltQueueGenericWorkItem",            (void *)flt_FltQueueGenericWorkItem },
	{ "FltAllocateGenericWorkItem",         (void *)flt_FltAllocateDeferredIoWorkItem },
	{ "FltFreeGenericWorkItem",             (void *)flt_FltFreeDeferredIoWorkItem },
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

/* The ntoskrnl.exe tables of the subsystem files */
static const struct gb_export_table *const gb_ntoskrnl_extra_tables[] = {
	&gb_ps_export_table,
	&gb_ob_export_table,
	&gb_cm_export_table,
	&gb_win32k_rt_export_table,
	&gb_win32k_export_table,
};

/* The subsystem tables come first: they replace the older implementations in this file. */
static void *gb_ntoskrnl_lookup(const char *symbol_name)
{
	void *fn = NULL;
	size_t i;

	for (i = 0; !fn && i < ARRAY_SIZE(gb_ntoskrnl_extra_tables); i++)
		fn = lookup_in_table(gb_ntoskrnl_extra_tables[i]->entries,
				     gb_ntoskrnl_extra_tables[i]->count, symbol_name);
	if (!fn)
		fn = lookup_in_table(ntoskrnl_exports, ARRAY_SIZE(ntoskrnl_exports), symbol_name);
	return fn;
}

static void *gb_lookup_ntoskrnl_symbol(const char *symbol_name)
{
	void *fn = gb_ntoskrnl_lookup(symbol_name);

	if (fn)
		return fn;
	fn = lookup_in_table(fltmgr_exports, ARRAY_SIZE(fltmgr_exports), symbol_name);
	if (fn)
		return fn;
	return lookup_in_table(ndis_exports, ARRAY_SIZE(ndis_exports), symbol_name);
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

void *gb_lookup_nt_export(const char *module_name, const char *symbol_name)
{
	if (!module_name || !symbol_name)
		return NULL;
	if (mod_name_is_ntoskrnl(module_name))
		return gb_ntoskrnl_lookup(symbol_name);
	if (strcasecmp(module_name, "fltmgr.sys") == 0)
		return lookup_in_table(fltmgr_exports, ARRAY_SIZE(fltmgr_exports), symbol_name);
	if (strcasecmp(module_name, "ndis.sys") == 0)
		return lookup_in_table(ndis_exports, ARRAY_SIZE(ndis_exports), symbol_name);
	if (strcasecmp(module_name, "wdmsec.sys") == 0)
		return lookup_in_table(wdmsec_exports, ARRAY_SIZE(wdmsec_exports), symbol_name);
	return NULL;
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
		fn = gb_ntoskrnl_lookup(symbol_name);
	} else if (strcasecmp(module_name, "fltmgr.sys") == 0) {
		fn = lookup_in_table(fltmgr_exports, ARRAY_SIZE(fltmgr_exports), symbol_name);
	} else if (strcasecmp(module_name, "ndis.sys") == 0) {
		fn = lookup_in_table(ndis_exports, ARRAY_SIZE(ndis_exports), symbol_name);
	} else if (strcasecmp(module_name, "wdmsec.sys") == 0) {
		fn = lookup_in_table(wdmsec_exports, ARRAY_SIZE(wdmsec_exports), symbol_name);
	} else {
		PVOID base = NULL;
		u32 sz = 0;

		if (gb_host_find_loaded_image(module_name, &base, &sz, NULL)) {
			fn = gb_pe_find_export(base, sz, symbol_name);
			if (fn)
				return fn;
		}
		pr_warn("glassbone: unsupported import module '%s' (symbol '%s')\n",
			module_name, symbol_name);
		return NULL;
	}

	if (!fn)
		pr_warn("glassbone: unresolved import %s!%s\n", module_name, symbol_name);
	else if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IAT %s!%s -> %px\n", module_name, symbol_name, fn);
	return fn;
}

/* ---------------- Subsystem Init, Teardown & Per-Driver Cleanup ---------------- */

int gb_nt_exports_init(void)
{
	int rc;

	atomic_set(&gb_trace_vmalloc_cnt, 0);
	atomic_set(&gb_trace_mm_csec_cnt, 0);
	gb_ke_number_processors = (CCHAR)min_t(unsigned int, num_online_cpus(), 64U);
	rc = gb_ke_init();
	if (rc)
		return rc;
	rc = gb_ps_init();
	if (rc) {
		gb_ke_exit();
		return rc;
	}
	rc = gb_ob_init();
	if (rc) {
		gb_ps_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_ps_types_init();
	if (rc) {
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_ke_obj_init();
	if (rc) {
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_se_init();
	if (rc) {
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_iocp_init();
	if (rc) {
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_alpc_init();
	if (rc) {
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_file_init();
	if (rc) {
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_section_init();
	if (rc) {
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_cm_init();
	if (rc) {
		gb_section_exit();
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_wnf_init();
	if (rc) {
		gb_cm_exit();
		gb_section_exit();
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_etw_init();
	if (rc) {
		gb_wnf_exit();
		gb_cm_exit();
		gb_section_exit();
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	rc = gb_win32k_exports_init();
	if (rc) {
		gb_etw_exit();
		gb_wnf_exit();
		gb_cm_exit();
		gb_section_exit();
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return rc;
	}
	gb_ps_initial_system_process = gb_ps_system_process();
	gb_dpc_wq = alloc_workqueue("glassbone_dpc", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	gb_work_wq = alloc_workqueue("glassbone_work", WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!gb_dpc_wq || !gb_work_wq) {
		if (gb_work_wq) {
			destroy_workqueue(gb_work_wq);
			gb_work_wq = NULL;
		}
		if (gb_dpc_wq) {
			destroy_workqueue(gb_dpc_wq);
			gb_dpc_wq = NULL;
		}
		gb_win32k_exports_exit();
		gb_etw_exit();
		gb_wnf_exit();
		gb_cm_exit();
		gb_section_exit();
		gb_file_exit();
		gb_alpc_exit();
		gb_iocp_exit();
		gb_se_exit();
		gb_ke_obj_exit();
		gb_ps_types_exit();
		gb_ps_exit();
		gb_ob_exit();
		gb_ke_exit();
		return -ENOMEM;
	}
	{
		PVOID sys_tok = gb_se_reference_primary_token(gb_ps_initial_system_process);

		if (sys_tok)
			gb_se_dereference_token(sys_tok);
	}
	return 0;
}

void gb_nt_exports_quiesce_all(void)
{
	struct gb_timer_entry *te, *te_tmp;
	struct gb_extimer_entry *et, *et_tmp;
	LIST_HEAD(dead_timers);
	LIST_HEAD(dead_extimers);
	unsigned long flags;

	/* Cancel all timers and EX_TIMERs while every driver image is still mapped */
	spin_lock_irqsave(&gb_timer_lock, flags);
	list_for_each_entry_safe(te, te_tmp, &gb_timers, list) {
		te->active = false;
		list_move(&te->list, &dead_timers);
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
		et->active = false;
		list_move(&et->list, &dead_extimers);
	}
	spin_unlock_irqrestore(&gb_extimer_lock, flags);

	list_for_each_entry_safe(et, et_tmp, &dead_extimers, list) {
		gb_timer_delete_sync(&et->ltimer);
		cancel_work_sync(&et->work);
		list_del(&et->list);
		kfree(et);
	}

	/* Flush all pending DPC / IO_WORKITEM / EX_WORK_ITEM callbacks */
	if (gb_dpc_wq)
		flush_workqueue(gb_dpc_wq);
	if (gb_work_wq)
		flush_workqueue(gb_work_wq);

	/* Wake any sleeping ALPC / IOCP / WNF driver kthreads before joining them */
	gb_wnf_quiesce();
	gb_alpc_quiesce();
	gb_iocp_quiesce();

	/* Stop and join every driver system thread before any image is unmapped */
	for (;;) {
		struct gb_sys_thread *st = NULL, *iter;

		spin_lock_irqsave(&gb_sthread_lock, flags);
		list_for_each_entry(iter, &gb_sthreads, list) {
			if (!iter->exited && iter->kthread && iter->kthread != current) {
				refcount_inc(&iter->refcnt);
				list_del_init(&iter->list);
				st = iter;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_sthread_lock, flags);

		if (!st)
			break;
		kthread_stop(st->kthread);
		gb_sthread_put(st);
	}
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

	/* Flush any pending DPC/WorkItem callbacks before initialized driver code is freed */
	if (drv->initialized) {
		if (gb_dpc_wq)
			flush_workqueue(gb_dpc_wq);
		if (gb_work_wq)
			flush_workqueue(gb_work_wq);
	}

	/* 1b. Stop and join any system threads still running in this driver before freeing code */
	for (;;) {
		struct gb_sys_thread *st = NULL, *iter;

		spin_lock_irqsave(&gb_sthread_lock, flags);
		list_for_each_entry(iter, &gb_sthreads, list) {
			if (iter->owner == drv && !iter->exited && iter->kthread &&
			    iter->kthread != current) {
				refcount_inc(&iter->refcnt);
				list_del_init(&iter->list);
				st = iter;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_sthread_lock, flags);

		if (!st)
			break;
		kthread_stop(st->kthread);
		gb_sthread_put(st);
	}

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
	/* Wait for any in-flight PsNotify / ObCallback invocations to finish before driver code is freed */
	down_write(&gb_notify_exec_rwsem);
	up_write(&gb_notify_exec_rwsem);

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

	{
		struct gb_dev_iface_entry *di, *di_tmp;
		struct gb_pnp_notif_entry *ne, *ne_tmp;

		spin_lock_irqsave(&gb_pnp_notif_lock, flags);
		list_for_each_entry_safe(ne, ne_tmp, &gb_pnp_notifs, list) {
			if (ne->owner == drv) {
				list_del(&ne->list);
				kfree(ne);
			}
		}
		spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

		spin_lock_irqsave(&gb_dev_iface_lock, flags);
		list_for_each_entry_safe(di, di_tmp, &gb_dev_ifaces, list) {
			if (di->owner == drv)
				gb_dev_iface_remove_locked(di);
		}
		spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	}

	if (drv->drv_obj) {
		struct gb_drv_ext_entry *de, *de_tmp;

		spin_lock_irqsave(&gb_drv_ext_lock, flags);
		list_for_each_entry_safe(de, de_tmp, &gb_drv_exts, list) {
			if (de->drv == drv->drv_obj) {
				list_del(&de->list);
				kfree(de);
			}
		}
		spin_unlock_irqrestore(&gb_drv_ext_lock, flags);
	}

	/* 3. Reclaim any leaked ERESOURCE backing rw_semaphores */
	spin_lock_irqsave(&gb_eres_lock, flags);
	list_for_each_entry_safe(er, er_tmp, &gb_eresources, list) {
		if (er->owner == drv) {
			list_del(&er->list);
			gb_eres_clear_readers(er);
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
		/* Driver cleanup runs under gb_host_lock. Never call back into a
		 * target driver under that lock. This queue drains on shutdown.
		 */
		if (kh->kind == GB_KHND_DEVFILE && gb_work_wq && !gb_ke_is_unloading()) {
			INIT_WORK(&kh->release_work, gb_khandle_release_work);
			queue_work(gb_work_wq, &kh->release_work);
		} else {
			gb_khandle_free_entry(kh);
		}
	}

}

void gb_nt_exports_exit(void)
{
	struct gb_khandle_entry *kh, *kh_tmp;
	struct gb_ex_callback_obj *cbo, *cbo_tmp;
	struct gb_ex_callback_reg *cbr, *cbr_tmp;
	struct gb_win_proc *wp, *wp_tmp;
	LIST_HEAD(dead_procs);
	LIST_HEAD(dead_handles);
	unsigned long flags;

	/* Prevent new mm exit work before draining its queue. */
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_splice_init(&gb_win_procs, &dead_procs);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, wp_tmp, &dead_procs, list) {
		list_del(&wp->list);
		gb_win_proc_put(wp);
	}

	if (gb_work_wq) {
		destroy_workqueue(gb_work_wq);
		gb_work_wq = NULL;
	}
	if (gb_dpc_wq) {
		destroy_workqueue(gb_dpc_wq);
		gb_dpc_wq = NULL;
	}
	gb_driver_requests_drain();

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

	{
		struct gb_dev_iface_entry *di, *di_tmp;
		struct gb_pnp_notif_entry *ne, *ne_tmp;

		spin_lock_irqsave(&gb_pnp_notif_lock, flags);
		list_for_each_entry_safe(ne, ne_tmp, &gb_pnp_notifs, list) {
			list_del(&ne->list);
			kfree(ne);
		}
		spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

		spin_lock_irqsave(&gb_dev_iface_lock, flags);
		list_for_each_entry_safe(di, di_tmp, &gb_dev_ifaces, list)
			gb_dev_iface_remove_locked(di);
		spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	}

	{
		LIST_HEAD(orphan_pool);
		struct gb_pool_alloc *rec, *rtmp;

		spin_lock_irqsave(&gb_pool_lock, flags);
		list_splice_init(&gb_pool_orphans, &orphan_pool);
		list_for_each_entry(rec, &orphan_pool, list)
			hash_del(&rec->hnode);
		spin_unlock_irqrestore(&gb_pool_lock, flags);

		list_for_each_entry_safe(rec, rtmp, &orphan_pool, list) {
			list_del(&rec->list);
			kvfree(rec->ptr);
			kfree(rec);
		}
	}

	{
		struct gb_drv_ext_entry *de, *de_tmp;
		struct gb_irp_activity_entry *iae, *iae_tmp;
		struct gb_pnp_prop_entry *pe, *pe_tmp;
		struct gb_mdl_ext *me, *me_tmp;
		struct gb_alloc_mdl *am, *am_tmp;
		LIST_HEAD(dead_mdl_exts);
		LIST_HEAD(dead_alloc_mdls);

		spin_lock_irqsave(&gb_irp_act_lock, flags);
		list_for_each_entry_safe(iae, iae_tmp, &gb_irp_act_list, list) {
			list_del(&iae->list);
			kfree(iae);
		}
		spin_unlock_irqrestore(&gb_irp_act_lock, flags);

		spin_lock_irqsave(&gb_drv_ext_lock, flags);
		list_for_each_entry_safe(de, de_tmp, &gb_drv_exts, list) {
			list_del(&de->list);
			kfree(de);
		}
		spin_unlock_irqrestore(&gb_drv_ext_lock, flags);

		spin_lock_irqsave(&gb_pnp_prop_lock, flags);
		list_for_each_entry_safe(pe, pe_tmp, &gb_pnp_props, list) {
			list_del(&pe->list);
			kfree(pe->data);
			kfree(pe);
		}
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);

		spin_lock_irqsave(&gb_mdl_lock, flags);
		list_splice_init(&gb_mdl_exts, &dead_mdl_exts);
		list_splice_init(&gb_alloc_mdls, &dead_alloc_mdls);
		spin_unlock_irqrestore(&gb_mdl_lock, flags);

		list_for_each_entry_safe(me, me_tmp, &dead_mdl_exts, list) {
			list_del(&me->list);
			if (me->shmem_backed) {
				gb_mdl_release_shmem(me);
			} else {
				if (me->vmapped && me->vmap_base)
					vunmap(me->vmap_base);
				if (me->user_pinned && me->pages) {
					unpin_user_pages(me->pages, me->nr_pages);
					kvfree(me->pages);
				}
			}
			kfree(me);
		}
		{
			unsigned long dflags;

			spin_lock_irqsave(&gb_display_pdo_lock, dflags);
			gb_display_pdo_count = 0;
			memset(gb_display_pdos, 0, sizeof(gb_display_pdos));
			spin_unlock_irqrestore(&gb_display_pdo_lock, dflags);
		}
		list_for_each_entry_safe(am, am_tmp, &dead_alloc_mdls, list) {
			list_del(&am->list);
			kvfree(am->mdl);
			kfree(am);
		}
	}

	gb_ps_initial_system_process = NULL;
	gb_held_locks_reset();
	gb_feat_exit();
	gb_po_setting_exit();
	vfree(gb_boot_fb);
	gb_boot_fb = NULL;
	gb_win32k_exports_exit();
	gb_section_exit();
	gb_file_exit();
	gb_power_exit();
	gb_alpc_exit();
	gb_wnf_exit();
	gb_etw_exit();
	gb_license_exit();
	gb_ps_exit();
	gb_cm_exit();
	gb_ke_obj_exit();
	gb_iocp_exit();
	gb_se_exit();
	gb_ps_types_exit();
	gb_ob_exit();
	gb_ke_exit();
}
