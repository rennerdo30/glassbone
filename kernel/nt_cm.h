/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The configuration manager (registry) of the glassbone NT kernel
 * (docs/KERNEL.md, K5).
 */
#ifndef _GLASSBONE_NT_CM_H
#define _GLASSBONE_NT_CM_H

#include <linux/types.h>
#include "nt_abi.h"

struct gb_boot;

int  gb_cm_init(void);
void gb_cm_exit(void);
void gb_cm_quiesce(void);
/* GLASSBONE_IOC_BOOT: loads the machine hives of the installation */
int  gb_cm_boot(struct gb_boot *req);
const char *gb_cm_get_system_root(void);
struct gb_se_captured_sd;
NTSTATUS gb_cm_notification_sd(u64 name, struct gb_se_captured_sd **out);

/* Kernel-pointer operations, shared by the Zw* exports and the system services */
NTSTATUS gb_cm_open_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			PHANDLE out);
/* The same for the calling program: it gets a handle of its own with these rights, if it may have them */
NTSTATUS gb_cm_open_key_for_caller(HANDLE root, const WCHAR *name, size_t chars, ACCESS_MASK access, PHANDLE out);
NTSTATUS gb_cm_query_key(HANDLE h, u32 klass, u8 *buf, u32 cap, u32 *needed);
NTSTATUS gb_cm_enumerate_key(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed);
NTSTATUS gb_cm_query_value(HANDLE h, const WCHAR *name, size_t chars, u32 klass, u8 *buf,
			   u32 cap, u32 *needed);
NTSTATUS gb_cm_enumerate_value(HANDLE h, u32 index, u32 klass, u8 *buf, u32 cap, u32 *needed);
NTSTATUS gb_cm_create_key(HANDLE root, const WCHAR *name, size_t chars, ULONG attributes,
			  const u8 *class_data, u16 class_len, ULONG options, PHANDLE out,
			  ULONG *disposition);
NTSTATUS gb_cm_set_value(HANDLE h, const WCHAR *name, size_t chars, u32 type, const u8 *data,
			 u32 len);
NTSTATUS gb_cm_delete_value(HANDLE h, const WCHAR *name, size_t chars);
NTSTATUS gb_cm_delete_key(HANDLE h);
/* With everything below it */
NTSTATUS gb_cm_delete_path(const char *path);
NTSTATUS gb_cm_flush_key(HANDLE h);
void gb_cm_flush_all(void);
/* Loads the hive in the file @file (an NT path) as \Registry\Machine\@name, unless it is there already or there is no such file */
NTSTATUS gb_cm_load_own_hive(const char *name, const char *file);

#define GB_REG_NONE   0U
#define GB_REG_SZ     1U
#define GB_REG_BINARY 3U
#define GB_REG_DWORD  4U
#define GB_REG_MULTI_SZ 7U
#define GB_REG_QWORD  11U
void gb_cm_put_hardware(const char *key, const char *name, u32 type, const void *data, u32 bytes);
/* One value of the kernel's own settings. gb_cm_read: how many bytes were there, at most @room. Without the value @data stays. */
u64      gb_cm_changed_at(const char *key); /* since the start, 0: not at all. The key has its real name, without links. */
u32      gb_cm_read(const char *key, const char *value, void *data, u32 room);
/* Makes the key and those above it that are missing. They stay. */
NTSTATUS gb_cm_make_key(const char *path);
NTSTATUS gb_cm_write(const char *key, const char *value, u32 type, const void *data, u32 len);
/* The security of the key that a Key object stands for. The caller frees a loaded one. */
bool gb_cm_is_key_object(PVOID object);
NTSTATUS gb_cm_load_security(PVOID object, u8 **sd, u32 *len);
NTSTATUS gb_cm_store_security(PVOID object, const u8 *sd, u32 len);

NTSTATUS gb_svc_NtNotifyChangeKey(const u64 *a);
NTSTATUS gb_svc_NtNotifyChangeMultipleKeys(const u64 *a);

#endif /* _GLASSBONE_NT_CM_H */
