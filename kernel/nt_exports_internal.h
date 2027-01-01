/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What the files with the functions of ntoskrnl.exe and hal.dll for drivers share. Nobody else includes it.
 *
 * Every function for drivers uses NTAPI (__attribute__((ms_abi))), so that they are called without a detour.
 */
#ifndef _GLASSBONE_NT_EXPORTS_INTERNAL_H
#define _GLASSBONE_NT_EXPORTS_INTERNAL_H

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
#include <linux/bsearch.h>
#include <linux/refcount.h>
#include <linux/nls.h>
#include <linux/sizes.h>

#include "nt_devfile.h"
#include "nt_worker.h"
#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_driver_load.h"
#include "nt_net_exports.h"
#include "nt_nls.h"
#include "nt_codepage.h"
#include "nt_status_error.h"
#include "nt_locale.h"
#include "nt_not_built.h"
#include "nt_secure.h"
#include "nt_security_exports.h"
#include "nt_time_zone.h"
#include "nt_version.h"
#include "nt_zw.h"

#define STATUS_NO_SECURITY_ON_OBJECT ((NTSTATUS)0xC00000D7L)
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
#include "nt_lookup.h"
#include "nt_format.h"
#include "nt_section.h"
#include "nt_image.h"
#include "nt_cm.h"
#include "nt_etw.h"
#include "nt_etw_drivers.h"
#include "nt_input.h"
#include "nt_audio.h"
#include "nt_wddm.h"
#include "nt_services.h"
#include "nt_system_info.h"
#include "nt_topology.h"
#include "nt_win32k_exports.h"
#include "nt_ke_dpc.h"
#include "nt_wow64.h"
#include "nt_wmi.h"
#include "pe_loader.h"
#include "win_fpu.h"
#include "driver_host.h"

#ifndef CONFIG_MMU_NOTIFIER
#error "glassbone needs CONFIG_MMU_NOTIFIER: without it nobody says when a program's image goes away"
#endif

#define GB_MAX_PROCESSORS 64U /* one group of processors */

/* 100ns intervals between 1601-01-01 (NT epoch) and 1970-01-01 (Unix epoch) */
#define NT_EPOCH_BIAS_100NS 116444736000000000ULL

/* Notification & ObCallback registries */
enum gb_notify_kind {
	GB_NOTIFY_PROC = 1,
	GB_NOTIFY_PROC_EX,
	GB_NOTIFY_PROC_EX2,
	GB_NOTIFY_THREAD,
	GB_NOTIFY_IMAGE,
};

/* Per-process Windows NT image / PEB metadata registered by gbexec */
struct gb_win_proc {
	struct list_head    list;
	refcount_t          refs; /* registry, registration and outstanding image queries */
	struct file        *owner; /* identity only, removed before final file release */
	u64                 cookie;
	PEPROCESS           process; /* referenced for the exact exit notification */
	atomic_t           *of_session; /* from gb_w32_exit_begins() */
	pid_t               ppid;
	struct work_struct  exit_work;
	struct mmu_notifier mm_exit;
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

struct gb_notify_snap {
	enum gb_notify_kind kind;
	PVOID               routine;
};

#define GB_READ_ATTRIBUTES    0x80U

#define GB_SHARE_ALL          7U

#define GB_DISPOSITION_OPEN   1U

/* Virtual UEFI GOP boot framebuffer backing SystemBootGraphicsInformation (0x7E) */
#define GB_BOOT_FB_PHYS   0xE0000000ULL



#define GB_BOOT_FB_SIZE   ((size_t)GB_BOOT_FB_WIDTH * GB_BOOT_FB_HEIGHT * 4U)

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

/* RTL_BITMAP_EX (64-bit Windows 10/11 extended bitmap) */
typedef struct _GB_RTL_BITMAP_EX {
	ULONG64  SizeOfBitMap;
	ULONG64 *Buffer;
} GB_RTL_BITMAP_EX, *PGB_RTL_BITMAP_EX;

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

typedef UCHAR                *PUCHAR;

typedef USHORT               *PUSHORT;

typedef BOOLEAN              *PBOOLEAN;

typedef ULONG_PTR            *PULONG_PTR;

typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef struct _GB_LUID {
	ULONG LowPart;
	LONG  HighPart;
} LUID, *PLUID;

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

#ifndef STATUS_NOT_FOUND
#define STATUS_NOT_FOUND         ((NTSTATUS)0xC0000225L)
#endif

/* nt_boot_screen.c */
extern void *gb_boot_fb;

/* nt_ke_time.c */
extern struct workqueue_struct *gb_work_wq;

/* nt_ps_driver.c */
extern spinlock_t gb_attach_lock;
extern struct list_head gb_attach_frames;

/* nt_callbacks.c */
extern struct rw_semaphore gb_notify_exec_rwsem;

/* nt_ke_cpu.c */
extern u32 gb_opaque_handle_sentinel;

/* nt_ps_image.c */
extern spinlock_t gb_win_proc_lock;

/* nt_exports.c */
void *gb_ntoskrnl_lookup(const char *symbol_name);

/* nt_boot_screen.c */
void *gb_boot_fb_ensure(void);
void gb_boot_fb_exit(void);

/* nt_ex_pool.c */
PVOID gb_pool_alloc_impl(SIZE_T num_bytes, ULONG tag, bool zero_init, void *caller);
PVOID gb_pool_alloc_common(SIZE_T num_bytes, ULONG tag, bool zero_init);
void NTAPI nt_ExFreePool(PVOID ptr);
void gb_pool_exit(void);

/* nt_ex_lock.c */
void NTAPI nt_IoAcquireCancelSpinLock(KIRQL *old_irql);
void NTAPI nt_IoReleaseCancelSpinLock(KIRQL old_irql);

/* nt_ke_time.c */
NTSTATUS NTAPI gb_ExUuidCreate(PGUID uuid);
/* A key with all that is missing above it (nt_io_pnp.c) */
NTSTATUS gb_cm_open_or_create_path_ex(const char *path, ULONG handle_attrs, bool create, PHANDLE out);
void NTAPI nt_KeQuerySystemTimePrecise(PLARGE_INTEGER current_time);
NTSTATUS NTAPI nt_KeDelayExecutionThread(KPROCESSOR_MODE wait_mode,
						BOOLEAN alertable,
						PLARGE_INTEGER interval);
void NTAPI nt_RtlTimeToTimeFields(PLARGE_INTEGER time_val, PTIME_FIELDS tf);
void gb_work_flush(void);
void gb_work_exit(void);
int gb_work_init(void);

/* nt_mm_driver.c */
bool gb_is_kernel_va(unsigned long addr);
NTSTATUS NTAPI nt_MmCopyVirtualMemory(PEPROCESS src_proc,
					     PVOID src_addr,
					     PEPROCESS dst_proc,
					     PVOID dst_addr,
					     SIZE_T buf_size,
					     KPROCESSOR_MODE prev_mode,
					     PSIZE_T return_size);
PMDL NTAPI nt_IoAllocateMdl(PVOID va,
				   ULONG length,
				   BOOLEAN secondary_buf,
				   BOOLEAN charge_quota,
				   PIRP irp);
void NTAPI nt_IoFreeMdl(PMDL mdl);
ULONG gb_vm_flags_to_nt_protect(vm_flags_t vm_flags);
PMDL gb_pool_alloc_mdl(size_t size, ULONG tag);
/* Undoes what is left of a descriptor whose memory goes away */
void gb_mdl_let_go(PMDL mdl);
NTSTATUS gb_mdl_lock(PMDL mdl, PEPROCESS process, KPROCESSOR_MODE mode, ULONG operation);

/* nt_ps_driver.c */
bool gb_in_system_thread(void);
bool gb_serves_ended_session(void);
struct task_struct *gb_process_task_get(PEPROCESS process);
PVOID NTAPI nt_PsGetProcessWow64Process(PEPROCESS process);
/* A driver may read a status, but nobody comes back from here. */
NTSTATUS NTAPI __noreturn nt_PsTerminateSystemThread(NTSTATUS exit_status);
KPROCESSOR_MODE NTAPI nt_ExGetPreviousMode(void);
void gb_ke_attach_common(PEPROCESS process, PKAPC_STATE apc_state);
void gb_ke_detach_common(PKAPC_STATE apc_state);
void gb_sys_threads_stop(struct gb_loaded_driver *drv);
int gb_ps_init_driver_data(void);
void gb_ps_exit_driver_data(void);

/* nt_ke_wait.c */
void NTAPI nt_KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state);
LONG NTAPI nt_KeSetEvent(PKEVENT event, LONG increment, BOOLEAN wait);
LONG NTAPI nt_KeResetEvent(PKEVENT event);
NTSTATUS NTAPI nt_KeWaitForSingleObject(PVOID object,
					       ULONG wait_reason,
					       KPROCESSOR_MODE wait_mode,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout);
NTSTATUS NTAPI nt_KeWaitForMultipleObjects(ULONG count,
						  PVOID objects[],
						  ULONG wait_type,
						  ULONG wait_reason,
						  KPROCESSOR_MODE wait_mode,
						  BOOLEAN alertable,
						  PLARGE_INTEGER timeout,
						  PVOID wait_block_array);

/* nt_callbacks.c */
size_t gb_snapshot_notifies(struct gb_notify_snap *out, size_t max_n,
				   bool want_proc, bool want_image);
void gb_po_setting_exit(void);
void gb_notify_forget(struct gb_loaded_driver *drv);
void gb_excb_forget(struct gb_loaded_driver *drv);
void gb_callbacks_exit(void);

/* nt_ke_cpu.c */
bool gb_ke_pop_attachment(PKAPC_STATE apc_state, bool unwind, u64 mark);
int gb_ke_init_driver_data(void);

/* nt_io_pnp.c */
PDEVICE_OBJECT gb_dev_iface_lookup_device(const char *link_name);
/* The links of the interfaces that can be used. The caller frees the array with kvfree. */
char (*gb_dev_iface_links(const GUID *class, size_t *count))[GLASSBONE_MAX_NAME];
/* Nobody can find the device by an interface any more. Its driver can enable them again. */
void gb_dev_iface_disable_all(PDEVICE_OBJECT pdo);
void gb_pnp_forget(struct gb_loaded_driver *drv);
void gb_pnp_exit(void);

/* nt_io_irp.c */
void gb_driver_requests_drain(void);
NTSTATUS gb_zw_file_request(PDEVICE_OBJECT device, PVOID file, PIO_STATUS_BLOCK iosb, u8 major);
NTSTATUS NTAPI nt_IofCallDriver(PDEVICE_OBJECT dev_obj, PIRP irp);
void gb_drv_ext_forget(PDRIVER_OBJECT driver);
void gb_irp_exit(void);

/* nt_ps_image.c */
struct gb_win_proc *gb_win_proc_find_locked(pid_t tgid);
bool gb_win_proc_matches(const struct gb_win_proc *wp, struct task_struct *task,
				struct mm_struct *mm);
void gb_win_proc_put(struct gb_win_proc *wp);
void gb_unwatch_image(struct gb_image_watch *image);
bool gb_image_extent(struct mm_struct *mm, const struct gb_image_watch *image, u64 *commit);
bool gb_image_header_bytes(struct mm_struct *mm, unsigned long addr, void *buf,
				  size_t len, bool compare);
struct gb_win_proc *gb_get_image_process(struct task_struct *task, struct mm_struct *mm);
struct gb_image_watch *gb_find_image(struct gb_win_proc *wp, unsigned long addr);
void gb_win_procs_exit(void);

/* nt_ob_driver.c */
LONG_PTR NTAPI nt_ObfReferenceObject(PVOID object);
LONG_PTR NTAPI nt_ObfDereferenceObject(PVOID object);
NTSTATUS NTAPI nt_ObReferenceObjectByHandle(HANDLE handle, ACCESS_MASK desired_access, POBJECT_TYPE obj_type,
						   KPROCESSOR_MODE access_mode, PVOID *out_object, PVOID handle_info);
NTSTATUS NTAPI nt_ZwClose(HANDLE handle);

/* nt_zw_driver.c */
NTSTATUS gb_vm_reference_process(HANDLE h, PEPROCESS *out);
void gb_trace_image_failure(const char *api, ULONG info_class, struct task_struct *task,
				   NTSTATUS status, const char *reason);
NTSTATUS gb_vm_store(void *dst, const void *src, size_t bytes);
NTSTATUS gb_vm_process_length(PVOID dst, ULONG capacity, PULONG ret_len, ULONG bytes);
NTSTATUS gb_vm_process_output(PVOID dst, ULONG capacity, PULONG ret_len,
				      const void *src, ULONG bytes);
NTSTATUS gb_vm_process_basic(PEPROCESS proc, PVOID dst, ULONG capacity, PULONG ret_len);
NTSTATUS gb_vm_process_filename(PEPROCESS proc, bool win32, PVOID dst, ULONG capacity,
					PULONG ret_len);
NTSTATUS NTAPI nt_ZwCreateFile(PHANDLE file_handle, ACCESS_MASK desired_access, POBJECT_ATTRIBUTES obj_attr,
				      PIO_STATUS_BLOCK iosb, PLARGE_INTEGER alloc_size, ULONG file_attr, ULONG share_access,
				      ULONG create_disp, ULONG create_opts, PVOID ea_buf, ULONG ea_len);

/* nt_se_driver.c */
NTSTATUS NTAPI nt_RtlAbsoluteToSelfRelativeSD(PVOID abs_sd, PVOID rel_sd, PULONG buf_len);
PVOID gb_se_ref_kernel_token_handle(HANDLE tok);

/* nt_rtl_data.c */
void NTAPI nt_RtlSetBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit);
void NTAPI nt_RtlClearBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit);
bool gb_bm_ex_test(const GB_RTL_BITMAP_EX *bm, ULONG64 bit);
PVOID NTAPI nt_RtlImageDirectoryEntryToData(PVOID base, BOOLEAN mapped_as_image,
						   USHORT dir_entry, PULONG size);

/* The functions for drivers of each file */
extern const struct gb_export_table gb_feature_export_table;
extern const struct gb_export_table gb_fsrtl_export_table;
extern const struct gb_export_table gb_irp_ext_export_table;
extern const struct gb_export_table gb_prefix_export_table;
extern const struct gb_export_table gb_io_share_export_table;
extern const struct gb_export_table gb_fsrtl_lock_export_table;
extern const struct gb_export_table gb_fsrtl_oplock_export_table;
extern const struct gb_export_table gb_fsrtl_misc_export_table;
extern const struct gb_export_table gb_unc_export_table;
extern const struct gb_export_table gb_se_session_export_table;
extern const struct gb_export_table gb_power_request_export_table;

/* nt_se_session.c */
void gb_se_forget_listeners(struct gb_loaded_driver *drv);

extern const struct gb_export_table gb_ex_pool_export_table;
extern const struct gb_export_table gb_ex_lock_export_table;
extern const struct gb_export_table gb_ex_resource_export_table;
extern const struct gb_export_table gb_cache_export_table;
void gb_locks_forget_range(const void *base, size_t size);
extern const struct gb_export_table gb_ke_time_export_table;
extern const struct gb_export_table gb_power_irp_export_table;
extern const struct gb_export_table gb_pnp_notify_export_table;
extern const struct gb_export_table gb_ke_dpc_export_table;
extern const struct gb_export_table gb_ke_apc_export_table;
extern const struct gb_export_table gb_ke_timer_export_table;
extern const struct gb_export_table gb_mm_driver_export_table;
extern const struct gb_export_table gb_mdl_export_table;
extern const struct gb_export_table gb_ps_driver_export_table;
extern const struct gb_export_table gb_ke_wait_export_table;
extern const struct gb_export_table gb_callbacks_export_table;
extern const struct gb_export_table gb_ke_cpu_export_table;
extern const struct gb_export_table gb_io_pnp_export_table;
extern const struct gb_export_table gb_io_irp_export_table;
extern const struct gb_export_table gb_ob_driver_export_table;
extern const struct gb_export_table gb_zw_driver_export_table;
extern const struct gb_export_table gb_se_driver_export_table;
extern const struct gb_export_table gb_rtl_text_export_table;
extern const struct gb_export_table gb_rtl_data_export_table;

#endif /* _GLASSBONE_NT_EXPORTS_INTERNAL_H */
