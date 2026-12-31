/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Kernel Section objects and mapped views (docs/KERNEL.md, stage K7a).
 */
#ifndef _GLASSBONE_NT_SECTION_H
#define _GLASSBONE_NT_SECTION_H

#include <linux/types.h>
#include "nt_abi.h"
#include "../include/glassbone_uapi.h"

struct file;
struct task_struct;

extern POBJECT_TYPE gb_mm_section_object_type;

struct file *gb_sec_shmem_setup(const char *name, loff_t size);
/*
 * The layout of an image section that gbexec maps, and the NT path of its file. The caller owns
 * out->file. STATUS_SECTION_NOT_IMAGE for all other sections.
 */
struct gb_image;
NTSTATUS gb_section_loader_image(HANDLE h, u32 protect, struct gb_image *out, char *path, size_t room);
int gb_section_init(void);
void gb_section_exit(void);

/* Drops view-tracking records belonging to an exiting process (tgid). The most that it had committed */
u64 gb_section_on_process_exit(u32 tgid);

/* Returns a referenced data backing for shared views. Images are never shareable
 * as writable data and therefore return NULL.
 */
struct file *gb_section_ref_file(HANDLE sec_h, u64 *out_size);
NTSTATUS gb_section_ref_port_file(HANDLE h, bool kernel, struct file **out, u64 *size);
struct mm_struct;

/* What the allocations and views of a program come to, in bytes. Its program files are not in it. */
struct gb_section_usage {
	u64 commit, peak_commit; /* private memory that is committed, and views that are copied on write */
	u64 shared_commit;       /* the sections of the page file that it has made */
};
void gb_section_usage(struct mm_struct *mm, u32 tgid, struct gb_section_usage *out);
u64 gb_section_region_end(struct mm_struct *mm, u64 page, u64 limit, bool image, bool whole, u32 *protect);
void gb_section_unmap_shared_file(struct mm_struct *mm, struct file *file, u64 offset,
				  unsigned long base, unsigned long length);

/* Ring-0 helpers for MmCreateSection / MmMapViewInSystemSpace / Zw*Section. */
NTSTATUS gb_section_create_kernel(PVOID *out_obj, u64 max_size, u32 page_prot,
				  u32 alloc_attrs, struct file *backing_file);
NTSTATUS gb_section_create_handle_kernel(PHANDLE out_h, ACCESS_MASK access,
					 POBJECT_ATTRIBUTES oa, PLARGE_INTEGER max_sz,
					 ULONG page_prot, ULONG alloc_attrs, HANDLE file_h);
NTSTATUS gb_section_open_handle_kernel(PHANDLE out_h, ACCESS_MASK access, POBJECT_ATTRIBUTES oa);
NTSTATUS gb_section_map_system(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz);
NTSTATUS gb_section_map_system_ex(PVOID sec_obj, PVOID *mapped_base, SIZE_T *view_sz,
				  PLARGE_INTEGER section_off);
NTSTATUS gb_section_unmap_system(PVOID mapped_base);
NTSTATUS gb_section_commit_system(PVOID *base_addr, PSIZE_T region_sz, ULONG protect);
NTSTATUS gb_section_map_process(PVOID sec_obj, PEPROCESS proc, PVOID *base_addr,
				ULONG_PTR zero_bits, PLARGE_INTEGER sec_off,
				PSIZE_T view_sz, ULONG win_prot);
NTSTATUS gb_section_unmap_process(PEPROCESS proc, PVOID base_addr);

/* Driver-side private allocations are scoped to the selected user mm. */
NTSTATUS gb_section_private_vm(PEPROCESS proc, PVOID *base_addr, ULONG_PTR zero_bits,
				PSIZE_T region_sz, ULONG type, ULONG protect, bool release);
long gb_section_private_update(unsigned long arg);

/* A complete x64 query reply, staged in kernel memory. Each entry point
 * publishes it using the caller's buffer rules, after releasing the mm.
 */
struct gb_section_vm_reply {
	u64 bytes;
	union {
		MEMORY_BASIC_INFORMATION basic;
		struct {
			u64 base;
			u32 protect, type;
			u64 size, commit, partition, node;
		} region;
		struct {
			u64 base, size;
			u32 flags, pad;
		} image;
		struct {
			u32 type, flags;
			u64 relative_base, size;
		} extension;
		struct {
			UNICODE_STRING name;
			WCHAR chars[GLASSBONE_MAX_WIN_PATH];
		} filename;
	} data;
};

/* Map a part of @file into the calling program, shared and on a boundary of 64 KB as every view of
 * Windows. Returns the address or an error value.
 */
unsigned long gb_section_map_shared(struct file *file, u64 offset, u64 len, unsigned long prot);

/* Only Zw supplies a referenced driver task. Nt resolves its own handle. */
NTSTATUS gb_section_query_vm(struct task_struct *driver_task, const u64 *a,
			     struct gb_section_vm_reply *reply);

/* NT system services */
NTSTATUS gb_svc_NtCreateSection(const u64 *a);
NTSTATUS gb_svc_NtCreateSectionEx(const u64 *a);
NTSTATUS gb_svc_NtOpenSection(const u64 *a);
NTSTATUS gb_svc_NtMapViewOfSection(const u64 *a);
NTSTATUS gb_svc_NtMapViewOfSectionEx(const u64 *a);
NTSTATUS gb_svc_NtUnmapViewOfSection(const u64 *a);
NTSTATUS gb_svc_NtUnmapViewOfSectionEx(const u64 *a);
NTSTATUS gb_svc_NtQuerySection(const u64 *a);
NTSTATUS gb_svc_NtExtendSection(const u64 *a);
NTSTATUS gb_svc_NtAreMappedFilesTheSame(const u64 *a);
NTSTATUS gb_svc_NtQueryVirtualMemory(const u64 *a);

#endif /* _GLASSBONE_NT_SECTION_H */
