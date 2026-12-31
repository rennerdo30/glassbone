/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Glassbone driver host: manages loaded PE64 .sys drivers and NT devices.
 */
#ifndef _GLASSBONE_DRIVER_HOST_H
#define _GLASSBONE_DRIVER_HOST_H

#include <linux/completion.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "../include/glassbone_uapi.h"
#include "nt_abi.h"

struct gb_loaded_driver;
struct gb_driver_activity;

/* One stack frame per synchronous transition into a driver. An explicit
 * NULL owner masks the outer driver while built-in code runs.
 */
struct gb_driver_scope {
	struct hlist_node link;
	struct task_struct *task;
	struct gb_loaded_driver *owner;
	struct gb_driver_activity *activity;
	PDEVICE_OBJECT device;
	struct hlist_node dispatch;
	unsigned int level;
	bool boot;
	bool dpc;
};

struct gb_nt_device {
	struct list_head          list;
	struct gb_loaded_driver  *owner;
	DEVICE_OBJECT            *dev_obj;
	/* NT name converted to UTF-8 for host lookups. Never truncate a key. */
	char                      name[3 * GLASSBONE_MAX_WIN_PATH];
	bool                      named;
};

struct gb_pool_alloc {
	struct list_head  list;
	struct hlist_node hnode;
	void             *ptr;
	size_t            size;
	u32               tag;
	bool              mdl; /* a descriptor, which can have pages and mappings */
};

struct page;

/* SYSTEM_ENTROPY_TIMING_INFORMATION on x64, owned by the registering
 * driver for the lifetime of its image. No user buffers or raw interrupts.
 */
struct gb_entropy_timing {
	PVOID routine;
	PVOID initialize;
	PVOID context;
};

NTSTATUS gb_host_register_entropy_timing(const struct gb_entropy_timing *timing);

struct gb_loaded_driver {
	struct list_head   list;
	u32                id;
	char               name[GLASSBONE_MAX_NAME];
	void              *image_base;
	struct page      **image_pages;
	size_t             image_nr_pages;
	u32                image_size;
	u32                entry_rva;
	u32                exception_rva;
	u32                exception_size;
	bool               has_rwx_sections;
	bool               initialized; /* cleanup required even after a failed entry */
	bool               init_running;
	u32                init_flags; /* completed entry points, under gb_registry_lock */
	NTSTATUS           init_status;
	bool               from_image_set;
	bool               unloading;
	u32                active_device_io; /* host lock, including driver callbacks */
	atomic_t           active_callbacks; /* running deferred calls, including APCs */
	struct hlist_head  device_requests; /* registry lock, until final IRP release */
	struct gb_entropy_timing timing;
	DRIVER_OBJECT     *drv_obj;
	DEVICE_OBJECT     *pnp_pdo;
	/* \Registry\Machine\System\CurrentControlSet\Services\<name>, kept for the driver */
	UNICODE_STRING     reg_path;
	struct list_head   devices;
	struct list_head   allocs;
	spinlock_t         alloc_lock;
};

int  gb_driver_host_init(void);
void gb_driver_host_exit(void);

int gb_host_load_driver(const char *name, const u8 *raw, size_t raw_size,
			struct gb_load_driver *resp);
int gb_host_load_image_set(struct gb_load_image_set *req,
			   struct gb_image_set_entry *entries,
			   const struct gb_image_alias *aliases,
			   char *report);
int gb_host_unload_driver(const char *name);
/* Windows only unloads drivers that have a routine for it. */
bool gb_host_can_unload(const char *name);
u32 gb_host_list_drivers(struct gb_driver_info *out, u32 room);
/* `direct`: the driver has written its answer to the caller's own buffer, out_buf is unused. */
int gb_host_device_ioctl(const struct file *opener, struct gb_device_ioctl *req,
			 const void *in_buf, void *out_buf, bool *direct);
void gb_host_release_files(const struct file *opener);
bool gb_host_device_exists(const char *name);

/* Hooks called by nt_exports.c (Io* / ZwQuerySystemInformation) */
NTSTATUS gb_host_register_device(PDRIVER_OBJECT drv_obj,
				 ULONG dev_ext_size,
				 PUNICODE_STRING dev_name,
				 ULONG dev_type,
				 ULONG dev_chars,
				 BOOLEAN exclusive,
				 PDEVICE_OBJECT *out_dev);
void gb_host_unregister_device(PDEVICE_OBJECT dev_obj);

NTSTATUS gb_host_register_symlink(const char *sym_name, const char *dev_name);
NTSTATUS gb_host_unregister_symlink(const char *sym_name);
PDEVICE_OBJECT gb_host_find_device_object(const char *name);
PDEVICE_OBJECT gb_host_reference_device(const char *name);
PDEVICE_OBJECT gb_host_find_device(const char *name, char *full, size_t cap, const char **rest);
PDEVICE_OBJECT gb_host_reference_stack(PDEVICE_OBJECT device, bool base);
bool gb_host_claim_request(PDEVICE_OBJECT device, struct hlist_node *request);
void gb_host_release_request(struct hlist_node *request);
/* Around the life of every file of a device: a device that was pulled out stays until the last one is closed. */
void gb_host_device_opened(PDEVICE_OBJECT device);
void gb_host_device_closed(PDEVICE_OBJECT device);
/* A caller and the I/O completion routine each own a reference. The release
 * method disposes the request-specific payload and its device/file pins. */
struct gb_driver_request {
	struct hlist_node owner;
	struct list_head pending;
	refcount_t refs;
	struct completion done;
	struct work_struct release_work;
	PIRP abandoned_create;
	bool release_sleeps; /* then @release gets a worker: a driver may complete the request anywhere */
	void (*release)(struct gb_driver_request *);
};
void gb_driver_request_put(struct gb_driver_request *request);
/* Gives the request to the driver. After STATUS_PENDING the last reference goes when it is over, not before. */
NTSTATUS gb_driver_request_send(struct gb_driver_request *request, PDEVICE_OBJECT device, PIRP irp);
NTSTATUS gb_driver_request_wait(struct gb_driver_request *request, PDEVICE_OBJECT device,
				PIRP irp, bool *host_completed);
bool gb_host_lookup_object_name(PVOID object, char *out, size_t out_sz);
NTSTATUS gb_host_create_driver(PUNICODE_STRING drv_name,
			       PDRIVER_INITIALIZE init_fn);
NTSTATUS gb_host_register_shutdown(PDEVICE_OBJECT dev_obj);
/* Windows ends: tells every driver that asked for it, each one once */
void gb_host_tell_shutdown(void);
void     gb_host_unregister_shutdown(PDEVICE_OBJECT dev_obj);
NTSTATUS gb_host_query_modules_ex(void *out, ULONG out_len, PULONG ret_len);
void gb_host_hide_modules(void *list, bool extended);
NTSTATUS gb_host_query_modules(PRTL_PROCESS_MODULES out,
			       ULONG out_len,
			       PULONG ret_len);

/* A 32-bit field of KUSER_SHARED_DATA; 0 when the page does not exist */
struct vm_area_struct;
int gb_kuser_mmap(struct vm_area_struct *vma);
extern ULONG gb_nt_build_number;
void gb_kuser_set_build(u32 build);
u32 gb_kuser_read_u32(u32 offset);
void gb_kuser_read(u32 offset, void *to, u32 bytes);
void gb_kuser_write(u32 offset, const void *from, u32 bytes);
void gb_kuser_set_time_zone(s64 bias, u32 id);
/* \Registry\...\Services\<name><below> of a driver */
NTSTATUS gb_host_open_driver_key(PVOID driver, const WCHAR *below, PHANDLE key);
void gb_kuser_set_active_console_id(u32 session_id);
/* KUSER_SHARED_DATA.ActiveConsoleId (public KUSER_SHARED_DATA layout) */
#define GB_KUSD_ACTIVE_CONSOLE_ID 0x2D8U
NTSTATUS gb_host_ensure_win32k_session(u32 session_id);
/* Mask of sessions whose win32k.sys DriverEntry succeeded; *age_ms gets the
 * time since session_id finished it (0 if it has not).
 */
unsigned long gb_host_win32k_session_state(u32 session_id, unsigned int *age_ms);
/* Built-in Ring-0 driver names provided natively by glassbone.ko (e.g. AFD, Tcpip, Mup). */
int  gb_host_register_builtin_driver(const char *name);
int  gb_host_register_builtin_fs_driver(const char *name);
void gb_host_unregister_builtin_driver(const char *name);
bool gb_host_is_builtin_driver(const char *name);

/* Wait for queued PnP bus-relations enumeration to settle (false on timeout). */
bool gb_host_pnp_wait_idle(unsigned int timeout_ms);

/* Current driver context during DriverEntry / dispatch / system threads */
struct gb_loaded_driver *gb_current_driver(void);
struct gb_loaded_driver *gb_driver_of_routine(const void *routine);
struct gb_driver_scope *gb_driver_scope_mark(void);
void gb_driver_scope_unwind(struct gb_driver_scope *mark);
void gb_driver_scope_leave(struct gb_driver_scope *scope);
PDRIVER_DISPATCH gb_driver_dispatch_enter(struct gb_driver_scope *scope,
					  PDEVICE_OBJECT device, u8 major);
bool gb_driver_callback_enter(struct gb_driver_scope *scope, PVOID routine);
bool gb_driver_owner_enter(struct gb_driver_scope *scope, struct gb_loaded_driver *owner);
/* Queue-time image holds. Enter consumes the activity on both success
 * and failure. A successful enter must be paired with scope_leave.
 */
struct gb_driver_activity *gb_driver_activity_get(PVOID source, PVOID routine);
void gb_driver_activity_reference(struct gb_driver_activity *activity);
void gb_driver_activity_put(struct gb_driver_activity *activity);
bool gb_driver_activity_enter(struct gb_driver_scope *scope,
			      struct gb_driver_activity *activity);
bool gb_host_find_loaded_image(const char *name, PVOID *out_base, u32 *out_size, PVOID *out_entry);
PVOID gb_host_find_image_base_for_ptr(PVOID ptr);
NTSTATUS gb_host_init_driver_by_name(const char *svc_name, PUNICODE_STRING reg_path);
/* Addresses inside driver images on the stack from sp up, innermost first */
void gb_host_print_win_stack(const char *why, uintptr_t sp, unsigned int limit);
bool gb_host_pdo_service_name(PDEVICE_OBJECT pdo, char *out, size_t out_sz);
bool gb_host_child_pdo_hwids(PDEVICE_OBJECT pdo, char *out, size_t out_sz);
void gb_pnp_invalidate_device_relations(PDEVICE_OBJECT pdo, ULONG type);

/* 16-byte stack-aligned Windows x64 (ms_abi) Ring-0 call trampolines (win64_call.S) */
u64 gb_win64_call4_raw(void *fn, u64 a1, u64 a2, u64 a3, u64 a4);
u64 gb_win64_call6_raw(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6);
u64 gb_win64_call_varargs_raw(void *fn, const u64 *args, u32 nargs);
u64 gb_win64_call_varargs_uac_raw(void *fn, const u64 *args, u32 nargs, u64 save[8],
				  void *stack_top);
void gb_win64_call_finally_raw(void *fn, void *frame, u32 rearm_ac);
void NTAPI gb_win64_local_unwind_raw(PVOID target_frame, PVOID target_ip);
void gb_local_unwind_run(PVOID target_frame, PVOID target_ip, PVOID return_ip, u64 saved_rflags);
u64 gb_win64_call2_catch_raw(void *fn, u64 a1, u64 a2, u64 save[8]);
/* The assembly thunk jumps into the saved guard. Keep the ordinary C call
 * edge so objtool sees a tail jump or a return in its caller. External
 * module symbols cannot be added to objtool's built-in noreturn list.
 */
void gb_win64_bugcheck_unwind_raw(const u64 save[8], u64 retval);
void gb_uac_rearm(void);
void gb_uac_clear(void);
bool gb_ke_attach_uac_active(void);

/* Calls into Windows code with its FPU context set up (win_fpu.c) */
u64 gb_win64_call4(void *fn, u64 a1, u64 a2, u64 a3, u64 a4);
u64 gb_win64_call6(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6);
u64 gb_win64_call_varargs(void *fn, const u64 *args, u32 nargs);
u64 gb_win64_call_varargs_uac(void *fn, const u64 *args, u32 nargs);
u64 gb_win64_call2_catch(void *fn, u64 a1, u64 a2);
void gb_win64_try_bugcheck_unwind(u64 retval);
void gb_uac_restore_if_active(void);

static inline u64 gb_win64_call1(void *fn, u64 a1)
{
	return gb_win64_call4(fn, a1, 0, 0, 0);
}

static inline u64 gb_win64_call2(void *fn, u64 a1, u64 a2)
{
	return gb_win64_call4(fn, a1, a2, 0, 0);
}

static inline u64 gb_win64_call3(void *fn, u64 a1, u64 a2, u64 a3)
{
	return gb_win64_call4(fn, a1, a2, a3, 0);
}

bool gb_host_describe_ptr(PVOID ptr, char *name_out, size_t cap, unsigned long *rva_out);

/* Load the Windows installation's System32/apisetschema.dll (.apiset v6) into Ring 0. */
int gb_host_load_apiset_schema(const char *system_root);

/* Returns the loaded .apiset v6 section buffer, or NULL if not yet loaded. */
const void *gb_host_get_apiset_schema(void);
u32 gb_host_apiset_schema_bytes(void);

/* Returns true when an API-set contract resolves to a host in apisetschema.dll or loaded drivers. */
/* The image behind a contract ("ext-ms-win-..."), "" when this Windows has none. False: this Windows does not know the contract */
bool gb_host_apiset_host(const char *contract, char *host, size_t room);
bool gb_host_is_apiset_implemented(const char *contract);

/* Address of a kernel symbol modules cannot link against, or NULL. */
void *gb_lookup_symbol(const char *name);

#endif /* _GLASSBONE_DRIVER_HOST_H */
