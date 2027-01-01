/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The object manager of the glassbone NT kernel (docs/KERNEL.md, stage K1):
 * object types, objects with a real _OBJECT_HEADER, reference counts, handle
 * tables and the object namespace.
 */
#ifndef _GLASSBONE_NT_OB_H
#define _GLASSBONE_NT_OB_H

#include <linux/types.h>
#include "nt_abi.h"

/* OBJECT_ATTRIBUTES.Attributes */
#define GB_OBJ_INHERIT             0x00000002U
#define GB_OBJ_PERMANENT           0x00000010U
#define GB_OBJ_EXCLUSIVE           0x00000020U
#define GB_OBJ_CASE_INSENSITIVE    0x00000040U
#define GB_OBJ_OPENIF              0x00000080U
#define GB_OBJ_OPENLINK            0x00000100U
#define GB_OBJ_KERNEL_HANDLE       0x00000200U

/* _OBJECT_TYPE_INITIALIZER (0x78 bytes, Windows 10/11 x64) */
struct gb_object_type_initializer {
	u16 Length;
	u16 ObjectTypeFlags;
	u32 ObjectTypeCode;
	u32 InvalidAttributes;
	u32 GenericMapping[4];
	u32 ValidAccessMask;
	u32 RetainAccess;
	u32 PoolType;
	u32 DefaultPagedPoolCharge;
	u32 DefaultNonPagedPoolCharge;
	PVOID DumpProcedure;
	PVOID OpenProcedure;
	PVOID CloseProcedure;
	PVOID DeleteProcedure;
	PVOID ParseProcedure;
	PVOID SecurityProcedure;
	PVOID QueryNameProcedure;
	PVOID OkayToCloseProcedure;
	u32 WaitObjectFlagMask;
	u16 WaitObjectFlagOffset;
	u16 WaitObjectPointerOffset;
};

/* ObjectTypeFlags bits */
#define GB_OBTYPE_CASE_INSENSITIVE   BIT(0)
#define GB_OBTYPE_UNNAMED_ONLY       BIT(1)
#define GB_OBTYPE_SECURITY_REQUIRED  BIT(3)
#define GB_OBTYPE_MAINTAIN_HANDLES   BIT(4)

/* OB_OPEN_REASON: why a type's OpenProcedure is asked */
enum gb_ob_reason {
	GB_OB_CREATE_HANDLE,
	GB_OB_OPEN_HANDLE,
	GB_OB_DUPLICATE_HANDLE,
	GB_OB_INHERIT_HANDLE,
};

/* Procedures of kernel-implemented types are C functions, not Windows code. */
struct gb_ob_native_procs {
	void (*delete_proc)(PVOID object);
	void (*close_proc)(PEPROCESS process, PVOID object, ULONG handle_count);
	/* The full name of an object that is not in the namespace itself; returns its length */
	size_t (*query_name)(PVOID object, WCHAR *buf, size_t buf_chars);
};

int  gb_ob_init(void);
void gb_ob_exit(void);

/* Types */
NTSTATUS gb_ob_create_type(const WCHAR *name, const struct gb_object_type_initializer *init,
			   const struct gb_ob_native_procs *native, POBJECT_TYPE *out);
POBJECT_TYPE gb_ob_type_of(PVOID object);
const UNICODE_STRING *gb_ob_type_name(POBJECT_TYPE type);
ACCESS_MASK gb_ob_map_object_access(PVOID object, ACCESS_MASK access);
ACCESS_MASK gb_ob_effective_access(PVOID access_state, ACCESS_MASK desired);
void gb_ob_record_access_state(PVOID access_state, PVOID object, ACCESS_MASK granted);

/* Objects: the body pointer is the object. */
bool     gb_ob_is_object(const void *object);
NTSTATUS gb_ob_create_object(POBJECT_TYPE type, const UNICODE_STRING *name, ULONG attributes,
			     HANDLE root, ULONG body_size, PVOID *out);
/* A process or a thread more or less. False when the type is not there yet. */
bool gb_ob_count_ps(POBJECT_TYPE type, int by);
void     gb_ob_reference(PVOID object);
void     gb_ob_dereference(PVOID object);
/*
 * At the end of the module, when all drivers are gone: some of them never gave back what they had. The objects of a native type go,
 * with what they hold in Linux.
 */
void     gb_ob_delete_left(POBJECT_TYPE type);
/* Arm once on a private, unshared object. The callback still owns a live reference. */
void     gb_ob_on_last_release(PVOID object, void (*last_release)(PVOID));

/* Insert a created object into the namespace (when named) and a handle table. */
NTSTATUS gb_ob_insert(PVOID object, ACCESS_MASK access, ULONG pointer_bias,
		      PVOID *new_object, PHANDLE handle);

/* Handles of the calling process (kernel handles: GB_OBJ_KERNEL_HANDLE / System). */
NTSTATUS gb_ob_create_handle(PVOID object, ACCESS_MASK access, ULONG attributes,
			     PHANDLE handle);
/* One more handle for an object that was there before */
NTSTATUS gb_ob_open_handle(PVOID object, ACCESS_MASK access, ULONG attributes, KPROCESSOR_MODE mode, PHANDLE handle);
/* Of the program that created the object; kept for types with a DeleteProcedure */
u32 gb_ob_session_of(PVOID object);

#define GB_OB_MAX_QUERIED 1024 /* characters. Registry keys and files have longer names than the namespace. */
NTSTATUS gb_ob_reference_by_handle(HANDLE handle, POBJECT_TYPE type, PVOID *object,
				   ACCESS_MASK *granted);
NTSTATUS gb_ob_reference_granted(HANDLE handle, POBJECT_TYPE type, ACCESS_MASK required,
				 PVOID *object);
NTSTATUS gb_ob_close_handle(HANDLE handle);
/* Pin/unpin an object's handle count (used e.g. by LowBox tokens to keep
 * non-permanent named directories and symlinks linked after caller closes).
 */
void     gb_ob_pin_object_handle(PVOID object);
void     gb_ob_unpin_object_handle(PVOID object);
NTSTATUS gb_ob_duplicate_object(PEPROCESS src_proc, HANDLE src_h,
				PEPROCESS dst_proc, PHANDLE dst_h,
				ACCESS_MASK access, ULONG attrs,
				ULONG options, KPROCESSOR_MODE prev_mode);
/* Handles without an entry in any table */
#define GB_CURRENT_PROCESS_HANDLE ((HANDLE)(uintptr_t)-1LL)
#define GB_CURRENT_THREAD_HANDLE  ((HANDLE)(uintptr_t)-2LL)

bool     gb_ob_find_handle_for_object(PEPROCESS process, PVOID object, POBJECT_TYPE type,
				      ULONG match_attrs, ACCESS_MASK match_access,
				      PHANDLE out_handle);
bool     gb_ob_is_kernel_handle(HANDLE handle);

/* A driver called the service, not a program (nt_zw.c). Then its handles can be the kernel's, and nobody checks its rights. */
bool     gb_caller_is_kernel(void);

static inline KPROCESSOR_MODE gb_caller_mode(void)
{
	return gb_caller_is_kernel() ? KernelMode : UserMode;
}

/* The caller cannot have this handle. */
static inline bool gb_ob_is_out_of_reach(HANDLE h)
{
	return gb_ob_is_kernel_handle(h) && !gb_caller_is_kernel();
}

/* An Nt service must never select the system handle table for a program. */
static inline NTSTATUS gb_ob_reference_user_granted(HANDLE h, POBJECT_TYPE type,
							ACCESS_MASK required, PVOID *object)
{
	if (gb_caller_is_kernel())
		return gb_ob_reference_by_handle(h, type, object, NULL);
	if (gb_ob_is_kernel_handle(h)) {
		*object = NULL;
		return STATUS_INVALID_HANDLE;
	}
	return gb_ob_reference_granted(h, type, required, object);
}


/* Closes every handle of a process whose task is gone; may run Windows procedures. */
void gb_ob_destroy_handle_table(PEPROCESS process, void *table);
/* Frees a table's memory only (module unload, after all drivers are gone). */
void gb_ob_free_handle_table_memory(void *table);
/* Live count of open handles in `process`'s table. */
u32  gb_ob_process_handle_count(PEPROCESS process);
u32  gb_ob_process_handle_values(PEPROCESS process, u32 *values, u32 capacity);

/* GLASSBONE_IOC_HANDLE; returns -errno for malformed requests */
struct gb_handle_op;
struct task_struct;
struct gb_ob_inheritance;
NTSTATUS gb_ob_capture_inheritance(PEPROCESS source, u64 handles, u32 count,
				    struct gb_ob_inheritance **result);
NTSTATUS gb_ob_apply_inheritance(PEPROCESS target, struct gb_ob_inheritance *table,
				  u32 *copied);
void gb_ob_cancel_inheritance(struct gb_ob_inheritance *table);

/* Namespace */
NTSTATUS gb_ob_reference_by_name(const UNICODE_STRING *path, ULONG attributes,
				 POBJECT_TYPE type, PVOID *object);
/*
 * The name behind all symbolic links: of a device, with what follows it for the device. For other names the status says what is
 * wrong when somebody opens a file with it.
 */
NTSTATUS gb_ob_device_name(const char *name, char *out, size_t cap);
/*
 * The same with the device, referenced, and with where in @out the name behind it begins. The device is NULL for one of the
 * kernel's own volumes.
 */
NTSTATUS gb_ob_find_device(const char *name, char *out, size_t cap, PDEVICE_OBJECT *device, size_t *behind);
/* A symbolic link that stays until somebody takes it away */
NTSTATUS gb_ob_link(const UNICODE_STRING *name, const UNICODE_STRING *target);
NTSTATUS gb_ob_unlink(const UNICODE_STRING *name);
NTSTATUS gb_ob_query_name(PVOID object, UNICODE_STRING *name_out, WCHAR *buf, size_t buf_chars);
NTSTATUS gb_ob_create_directory_kernel(PHANDLE dir_h, ACCESS_MASK access,
				       POBJECT_ATTRIBUTES oa);
NTSTATUS gb_ob_open_symlink_kernel(PHANDLE link_h, ACCESS_MASK access,
				   POBJECT_ATTRIBUTES oa);
NTSTATUS gb_ob_query_symlink_kernel(HANDLE link_h, PUNICODE_STRING target,
				    PULONG ret_len);

/* User-mode create/open service helpers (for kernel object types) */
NTSTATUS gb_ob_svc_create(u64 out_handle, ACCESS_MASK access, u64 oa_ptr,
			  POBJECT_TYPE type, ULONG body_size,
			  void (*init)(PVOID body, const void *ctx), const void *ctx);
NTSTATUS gb_ob_svc_open(u64 out_handle, ACCESS_MASK access, u64 oa_ptr,
			POBJECT_TYPE type, ULONG extra_attributes);

/* Per-object self-relative security descriptor storage */
NTSTATUS gb_ob_set_security_desc(PVOID object, const u8 *sd, u32 len);
NTSTATUS gb_ob_get_security_desc(PVOID object, u8 **out_sd, u32 *out_len);
/* Whether an object has security without anybody setting it. An event and the like has none if it has no name. */
bool gb_ob_has_security(PVOID object);
/* The integrity level of the one who made a token or a job */
u32 gb_ob_creator_level(PVOID object);
struct gb_generic_mapping;
bool gb_ob_needs_security(PVOID object);
bool gb_ob_generic_mapping(PVOID object, struct gb_generic_mapping *map);
/*
 * Whether the calling thread may open an object with these rights: `granted` is what the handle gets. as_self: the
 * identity of the program counts, not that of the client a thread acts for.
 */
#define GB_MAXIMUM_ALLOWED 0x02000000U
NTSTATUS gb_ob_check_open(PVOID object, ACCESS_MASK desired, bool as_self, ACCESS_MASK *granted);
struct gb_se_subject_context;
NTSTATUS gb_ob_check_access(PVOID object, struct gb_se_subject_context *who, ACCESS_MASK wanted, ACCESS_MASK have, KPROCESSOR_MODE mode,
			    ACCESS_MASK *granted);

/* The kernel's own types */
extern POBJECT_TYPE gb_ob_directory_type;
extern POBJECT_TYPE gb_ob_device_type;
/* Remove a permanent object name from its directory. Existing Ob references remain valid. */
void gb_ob_unpublish_device(PDEVICE_OBJECT device);
void gb_ob_unpublish_object(PVOID obj);
#define GB_OB_ACCESS_DELETE 0x10000U /* DELETE */
/* The object's name goes when its last handle is closed. */
NTSTATUS gb_ob_make_temporary(HANDLE handle, ACCESS_MASK needed);

/* For nt_dos_names.c: folders that show another one behind their own names. The new one is referenced; NULL if it fails. */
PVOID gb_ob_make_folder(const WCHAR *path, PVOID behind, u32 session_id);
NTSTATUS gb_ob_make_named_link(const WCHAR *path, const WCHAR *target);
/* Where a link in the folder leads to; @behind: also one in the folder behind it */
bool gb_ob_link_in_folder(PVOID folder, const WCHAR *name, size_t chars, bool behind, UNICODE_STRING *target);
void gb_ob_empty_folder(PVOID folder);
extern POBJECT_TYPE gb_ob_driver_type;
extern POBJECT_TYPE gb_ob_symlink_type;
extern POBJECT_TYPE gb_ob_session_type;
extern POBJECT_TYPE gb_ob_partition_type;
extern POBJECT_TYPE gb_ob_type_type;

/* Ensures \KernelObjects\Session<id> exists as a permanent Session object. */
NTSTATUS gb_ob_ensure_session_object(u32 session_id);

NTSTATUS gb_ob_make_disk_folder(u32 number);

#endif /* _GLASSBONE_NT_OB_H */
