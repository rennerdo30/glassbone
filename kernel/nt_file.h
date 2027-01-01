/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Kernel File objects and I/O system services (docs/KERNEL.md, stage K7b).
 */
#ifndef _GLASSBONE_NT_FILE_H
#define _GLASSBONE_NT_FILE_H

#include <linux/types.h>
#include "nt_abi.h"

struct path;
struct file;
struct timespec64;
struct gb_file;
struct gb_service_call;

extern POBJECT_TYPE gb_io_file_object_type;
/* The device of a driver that this file is for, with a reference, or NULL */
PDEVICE_OBJECT gb_file_reference_device(PVOID file);
/* A name for the kernel's own use; the caller frees it. */
NTSTATUS gb_file_name_alloc(const WCHAR *wide, size_t chars, char **out);

struct gb_device_open;
/*
 * The File object of somebody who opens a file on a device, for the driver to look at; the file pins the device. @name is the
 * full name, and @below the part that the driver sees. With o->root that is the name after the one of that file.
 */
NTSTATUS gb_file_new_device(PDEVICE_OBJECT device, const struct gb_device_open *o, const char *name, const char *below, PVOID *out);
void gb_file_prepare_create(PVOID file, PIO_STACK_LOCATION stack);
void gb_file_device_opened(PVOID file);
PDEVICE_OBJECT gb_file_open_device(PVOID file);
/* The file behind a handle, referenced, when it belongs to a loaded driver; else NULL (nt_fsfile.h) */
PVOID gb_file_ref_on_driver(u64 handle, ACCESS_MASK *granted);
/* A service that waited for a driver, and comes again after a Linux signal. *@st: its end */
bool gb_file_wait_resumed(u64 handle, u64 iosb, NTSTATUS *st);
/* Whether the object is a file that a driver's file system has opened */
bool gb_file_is_of_file_system(PVOID object);
/* What the I/O manager keeps about a file of a driver */
u32 gb_file_mode(PVOID file);
NTSTATUS gb_file_set_mode(PVOID file, u32 mode);
ACCESS_MASK gb_file_granted(PVOID file);
bool gb_file_begin_cleanup(PVOID file);
bool gb_file_cleanup_started(PVOID file);
void gb_nt_last_device_file_reference(PVOID file);

/* The event in a File object that waiting for its handle waits for; NULL for other objects */
PVOID gb_file_event(PVOID object);

/* Arguments of an I/O service, in @own when the status block is that of a 32-bit program (nt_wow64.h) */
const u64 *gb_file_own_iosb(const struct gb_service_call *req, u64 *own);

int gb_file_init(void);
void gb_file_exit(void);
/* vfs_truncate() for a file of a program, see gb_on_drive_of() */
int gb_vfs_truncate(const struct path *file, loff_t size);
/* Opens a file to read, or tells the error as a pointer. */
struct file *gb_file_open_for_kernel(const char *nt_path);
/* Ends the requests that belong to the calling thread, which is about to end. */
void gb_file_thread_ends(PETHREAD thread);

/* Returns a referenced Linux struct file* for a kernel File handle (for nt_section.c). */
struct file *gb_file_ref_filp(HANDLE file_h, bool *out_is_dir);
/* As above, using a File object whose reference the caller already holds. */
struct file *gb_file_ref_object_filp(PVOID object, bool *out_is_dir);
/* The same for a section. A file of a driver's file system can be mapped too (nt_stream.c). */
struct file *gb_file_ref_for_section(PVOID object, bool *out_is_dir);
struct file *gb_file_ref_handle_for_section(HANDLE file_h, bool *out_is_dir);

/*
 * The self-relative security descriptor stored with a file or folder, NULL when there is none or
 * the object is something else. The caller frees it.
 */
NTSTATUS gb_file_load_security(PVOID object, u8 **out_sd, u32 *out_len);
/* Stores it. Does nothing for other objects and on file systems without a place for it. */
NTSTATUS gb_file_store_security(PVOID object, const u8 *sd, u32 len);

/* Copies a File object's NT path into `out`; returns false if not a File object or unnamed. */
bool gb_file_query_object_name(PVOID object, char *out, size_t cap);
/* Where NtQueryEaFile goes on (nt_file_ea.c) */
u32 gb_file_ea_position(PVOID object);
void gb_file_set_ea_position(PVOID object, u32 position);
/* The status block of a program, also of a 32-bit one */
bool gb_file_write_iosb_user(u64 iosb_ptr, NTSTATUS status, u64 info);
/* GB_HANDLE_OP_HOST_FILE */
NTSTATUS gb_file_of_host(int fd, HANDLE *out);
NTSTATUS gb_file_name_information(PVOID object, void *buf, u32 len, u32 *written);
/* What NtQueryVolumeInformationFile says about the volume or the device of a File object */
NTSTATUS gb_file_volume_information(PVOID object, u32 kind, void *buf, u32 len, u32 *written);
u64 gb_ts_to_filetime(struct timespec64 ts);

/* Removes a file by its path in Linux. */
void gb_file_unlink(const char *linux_path);

/* The path in Linux for the name of a file, which need not be there yet; its folder is. */
NTSTATUS gb_file_linux_path(HANDLE root_h, const char *nt_path, char *out, size_t cap);

#define GB_FILE_SHARE_ALL 7U /* FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE */

/* Kernel-pointer helpers for Ring-0 Zw*File exports in nt_exports.c. */
NTSTATUS gb_file_create_kernel(PHANDLE out_handle, ACCESS_MASK desired_access,
			       POBJECT_ATTRIBUTES obj_attr, PIO_STATUS_BLOCK iosb,
			       ULONG file_attrs, ULONG share_mode, ULONG create_disp,
			       ULONG create_opts);
NTSTATUS gb_file_read_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, PVOID buf,
			     ULONG len, PLARGE_INTEGER byte_off);
NTSTATUS gb_file_write_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb, const void *buf,
			      ULONG len, PLARGE_INTEGER byte_off);
NTSTATUS gb_file_query_info_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb,
				   PVOID info, ULONG len, ULONG info_class);
NTSTATUS gb_file_set_info_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb,
				 const void *info, ULONG len, ULONG info_class);
NTSTATUS gb_file_flush_kernel(HANDLE file_h, PIO_STATUS_BLOCK iosb);
NTSTATUS gb_file_query_attributes_kernel(POBJECT_ATTRIBUTES oa, PVOID info, bool full);

/* NT system services */
NTSTATUS gb_svc_NtCreateFile(const u64 *a);
NTSTATUS gb_svc_NtOpenFile(const u64 *a);
NTSTATUS gb_svc_NtReadFile(const u64 *a);
NTSTATUS gb_svc_NtWriteFile(const u64 *a);
NTSTATUS gb_svc_NtCopyFileChunk(const u64 *a);
NTSTATUS gb_svc_NtQueryInformationFile(const u64 *a);
NTSTATUS gb_svc_NtSetInformationFile(const u64 *a);
NTSTATUS gb_svc_NtCancelIoFile(const u64 *a);
NTSTATUS gb_svc_NtCancelIoFileEx(const u64 *a);
NTSTATUS gb_svc_NtCancelSynchronousIoFile(const u64 *a);
NTSTATUS gb_svc_NtFlushBuffersFile(const u64 *a);
NTSTATUS gb_svc_NtFlushBuffersFileEx(const u64 *a);
NTSTATUS gb_svc_NtQueryDirectoryFile(const u64 *a);
NTSTATUS gb_svc_NtQueryDirectoryFileEx(const u64 *a);
NTSTATUS gb_svc_NtQueryAttributesFile(const u64 *a);
NTSTATUS gb_svc_NtQueryFullAttributesFile(const u64 *a);
NTSTATUS gb_svc_NtDeleteFile(const u64 *a);

#endif /* _GLASSBONE_NT_FILE_H */
