/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room NT 10.0 ntoskrnl.exe / HAL / fltmgr / ndis / cng export resolver.
 */
#ifndef _GLASSBONE_NT_EXPORTS_H
#define _GLASSBONE_NT_EXPORTS_H

#include "../include/glassbone_uapi.h"
#include "nt_abi.h"

struct gb_loaded_driver;
struct file;
struct task_struct;
struct mm_struct;

/* Opt-in Ring-0 NT call tracing (/sys/module/glassbone/parameters/trace_nt) */
extern bool gb_trace_nt;
extern bool gb_trace_session;

/* Subsystem init / teardown & per-driver cleanup */
int  gb_nt_exports_init(void);
void gb_nt_exports_quiesce_all(void);
void gb_nt_exports_exit(void);
void gb_nt_exports_cleanup_driver(struct gb_loaded_driver *drv);

/* Per-process Windows metadata & PsSetCreateProcessNotifyRoutine dispatch */
int  gb_nt_register_process(struct file *owner, const struct gb_register_process *req, u64 *cookie);
void gb_nt_unregister_process(struct file *owner, u64 cookie);
int  gb_nt_register_image(struct file *owner, const struct gb_register_image *req,
			  __u64 __user *cookie);
int  gb_nt_release_image(struct file *owner, const struct gb_release_image *req);

/* Watched PE mappings. Caller holds task and mm references, no mmap lock.
 * The optional commit count belongs to the same snapshot as the image.
 * A false result leaves the outputs untouched and grants no image classification.
 */
struct gb_registered_image_info {
	u64 base, size;
	char path[GLASSBONE_MAX_WIN_PATH];
	MEMORY_BASIC_INFORMATION basic;
};
bool gb_nt_query_registered_image(struct task_struct *task, struct mm_struct *mm,
				  unsigned long addr, bool whole, struct gb_registered_image_info *out, u64 *commit);
/* The bytes of all program files of a process that are copied on write */
u64 gb_nt_image_commit(struct task_struct *task, struct mm_struct *mm);

/* Driver lookup for system threads spawned via PsCreateSystemThread */
struct gb_loaded_driver *gb_nt_thread_driver(void);
struct gb_work_job;
struct gb_work_job *gb_ex_work_prepare(const WORK_QUEUE_ITEM *item, PVOID caller);
void gb_ex_work_drop(struct gb_work_job *job);
void gb_ex_work_queue(struct gb_work_job *job);
void gb_maybe_terminate_stopping_kthread(NTSTATUS status);
u64 gb_ke_attachment_mark(void);
void gb_ke_unwind_attachments(u64 mark);
void gb_ex_notify_callback(PVOID cb_obj, PVOID arg1, PVOID arg2);
void gb_trace_vmalloc_event(const char *api, void *va, u64 sz, u32 tag, void *caller);

/* One exported symbol of an emulated module */
struct nt_export_entry {
	const char *name;
	void       *fn;
};

struct gb_export_table {
	const struct nt_export_entry *entries;
	size_t                        count;
};

#define GB_EXPORT_TABLE(arr) { (arr), ARRAY_SIZE(arr) }

/* ntoskrnl.exe exports implemented outside nt_exports.c, one table per subsystem file */
extern const struct gb_export_table gb_ps_export_table;
extern const struct gb_export_table gb_ob_export_table;
extern const struct gb_export_table gb_cm_export_table;

/* Resolve an ntoskrnl.exe / hal.dll / fltmgr.sys / ndis.sys / cng.sys symbol */
void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx);

/* The same lookup without logging; NULL when the emulated module lacks the symbol */
void *gb_lookup_nt_export(const char *module_name, const char *symbol_name);

/* A driver's own KSPIN_LOCK */
KIRQL gb_nt_lock(KSPIN_LOCK *lock);
void  gb_nt_unlock(KSPIN_LOCK *lock, KIRQL old);

struct vm_area_struct;

/* Tracked pool helpers (called by driver_host / win32k during alloc & unload cleanup) */
void *gb_nt_pool_alloc(size_t size, u32 tag, bool zero);
void  gb_nt_pool_free(void *ptr);
void  gb_pool_leave_behind(struct gb_loaded_driver *drv);
u32   gb_pool_count_for_driver(struct gb_loaded_driver *drv);

/* UTF-16LE <-> ASCII helpers for NT UNICODE_STRING */
int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size);
int gb_ascii_to_utf16(const char *src, WCHAR *dst, size_t max_chars);

/* Internal IRP helpers for Glassbone's Root PnP Manager */
PIRP     gb_nt_alloc_irp(CCHAR stack_size);
void     gb_nt_complete_irp(PIRP irp);
NTSTATUS gb_nt_guid_from_string(const UNICODE_STRING *text, GUID *guid);
/* Opens a driver's device for the kernel itself. The caller releases the File, which keeps the device. */
NTSTATUS gb_nt_open_device(const char *name, ACCESS_MASK access, PVOID *out_file, PDEVICE_OBJECT *out_device);
void     gb_nt_free_irp(PIRP irp);
NTSTATUS gb_nt_call_driver(PDEVICE_OBJECT dev_obj, PIRP irp);
/* Waits for the end of the request, however long that takes. The request stays the caller's. IoSynchronousCallDriver */
NTSTATUS NTAPI gb_nt_call_driver_and_wait(PDEVICE_OBJECT device, PIRP irp);
void     gb_nt_cancel_irp(PIRP irp);
void     gb_nt_release_cancel_lock(KIRQL irql); /* for cancel routines, with the IRP's CancelIrql */
void     gb_nt_complete_request(PIRP irp, CCHAR priority_boost);

/* PnP notification & property store helpers */
NTSTATUS gb_pnp_get_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG size,
			     PVOID data, PULONG req_sz, PULONG type);
NTSTATUS gb_pnp_set_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG type,
			     ULONG size, PVOID data);
NTSTATUS gb_pnp_get_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG size,
			       PVOID data, PULONG req_sz, PULONG type);
NTSTATUS gb_pnp_set_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG type,
			       ULONG size, PVOID data);
NTSTATUS gb_pnp_open_dev_reg_key(PDEVICE_OBJECT dev, ULONG key_type, PHANDLE reg_h);
NTSTATUS gb_pnp_query_device_interfaces_utf16(const GUID *iface_guid, bool present_only,
					      WCHAR **out_buf, size_t *out_bytes);
NTSTATUS gb_pnp_query_device_interfaces_utf16_filtered(const GUID *iface_guid,
						       const char *dev_inst_id,
						       bool present_only,
						       WCHAR **out_buf, size_t *out_bytes);
NTSTATUS gb_pnp_query_device_ids_utf16(const char *filter, u32 flags,
				       WCHAR **out_buf, size_t *out_bytes);
bool     gb_pnp_validate_dev_instance(const char *instance_id);
NTSTATUS gb_pnp_get_related_dev_instance(const char *instance_id, u32 relation, char *parent, size_t parent_size,
					 WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_pnp_get_object_prop_keys(bool is_iface, const char *object_name,
				     void *out_keys, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_pnp_get_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, void *out_data, u32 cap_bytes,
				u32 *req_bytes, u32 *prop_type);
NTSTATUS gb_pnp_set_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, u32 prop_type,
				const void *data, u32 data_size);
NTSTATUS gb_pnp_get_iface_alias(const char *sym_link, const GUID *alias_guid,
				WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_pnp_get_dev_reg_prop(const char *instance_id, u32 cm_drp,
				 void *out_data, u32 cap_bytes,
				 u32 *req_bytes, u32 *reg_type);
NTSTATUS gb_pnp_set_dev_reg_prop(const char *instance_id, u32 cm_drp, u32 reg_type, const void *data, u32 bytes);
NTSTATUS gb_pnp_open_user_dev_key(const char *instance_id, u32 cm_flags,
				  bool create, PHANDLE out_h);
NTSTATUS gb_pnp_open_user_iface_key(const char *sym_link, bool create, PHANDLE out_h);
NTSTATUS gb_pnp_open_user_class_key(bool is_iface_class, const char *guid_str,
				    bool create, PHANDLE out_h);

/* Zero-copy kernel GOP boot framebuffer UAPI helpers */
/* The screen until Windows knows of a monitor */
#define GB_BOOT_FB_WIDTH  1280U
#define GB_BOOT_FB_HEIGHT 720U

void gb_nt_boot_fb_info(struct gb_fb_info *out);
int  gb_nt_boot_fb_mmap(struct vm_area_struct *vma);
void gb_nt_boot_fb_init(void);
void gb_nt_boot_fb_present(const void *src, u32 width, u32 height, u32 pitch);
/* Windows has another screen mode now */
void gb_screen_resize(u32 width, u32 height);

/* The screen in the memory of Linux' graphics driver, see nt_boot_screen.c */
struct dma_buf;
struct poll_table_struct;
u64 gb_screen_flip(struct dma_buf *buf, const struct gb_screen_picture *what);
void gb_screen_flip_end(void);
bool gb_screen_was_seen(u64 number);
int gb_screen_viewer_open(struct file *filp);
void gb_screen_viewer_release(struct file *filp);
long gb_screen_get(struct file *filp, unsigned long arg);
long gb_screen_shown(struct file *filp, unsigned long arg);
__poll_t gb_screen_poll(struct file *filp, struct poll_table_struct *wait);


/* Shared ZwAllocateVirtualMemory implementation (user VMA when proc_h == -1 && current->mm). */
NTSTATUS gb_nt_zw_allocate_virtual_memory(HANDLE proc_h, PVOID *base_addr,
					  ULONG_PTR zero_bits, PSIZE_T region_sz,
					  ULONG alloc_type, ULONG protect);

/* Map an NT MDL into kernel virtual address space (for clean-room Ring-0 drivers like gbwddm). */
PVOID gb_nt_mdl_map_kernel(PMDL mdl);
/* Direct I/O: a driver works in the program's own pages, which stay where they are until the list is freed. */
PMDL gb_nt_lock_buffer(u64 buffer, u32 bytes, bool driver_writes, KPROCESSOR_MODE mode);
void gb_nt_free_mdl(PMDL mdl);
/* A mapping of the caller's own. Drivers can end the one that the descriptor has. */
void *gb_nt_mdl_vmap(PMDL mdl);
void gb_nt_mdl_vunmap(void *mapping);
PMDL gb_nt_describe_memory(void *memory, u32 bytes); /* of the kernel */
struct page;
PMDL gb_nt_describe_pages(struct page *const *pages, u32 count);

/* Drain boot-queued ExQueueWorkItem / PoRegisterPowerSettingCallback / DPC work. */
void gb_nt_flush_boot_work(void);

/* The PEB of a 32-bit program, 0 for others */
u64 gb_win_proc_peb32(PEPROCESS process);

#endif /* _GLASSBONE_NT_EXPORTS_H */
