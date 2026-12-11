/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Layout-exact NT thread and process objects (_ETHREAD / _EPROCESS).
 *
 * Every Linux task that runs Windows kernel code gets an _ETHREAD, and every
 * thread group an _EPROCESS, laid out like the real ntoskrnl structures, so
 * Windows drivers that read fields directly (win32k, dxgkrnl) find them where
 * they expect them. Kernel threads belong to the System process.
 */
#ifndef _GLASSBONE_NT_PS_H
#define _GLASSBONE_NT_PS_H

#include <linux/types.h>
#include "nt_abi.h"

struct task_struct;

/*
 * Field offsets of the structures. The defaults are those of ntkrnlmp.pdb for
 * Windows 11 build 26300; the image set that is loaded must come from the
 * same build.
 */
struct gb_ps_layout {
	u32 kthread_size;
	u32 kthread_initial_stack;
	u32 kthread_stack_limit;
	u32 kthread_stack_base;
	u32 kthread_misc_flags;
	u32 kthread_apc_state;
	u32 kthread_teb;
	u32 kthread_state;
	u32 kthread_win32_thread;
	u32 kthread_process;
	u32 kthread_previous_mode;
	u32 kthread_base_priority;
	u32 kthread_priority;
	u32 ethread_size;
	u32 ethread_create_time;
	u32 ethread_exit_time;
	u32 ethread_start_address;
	u32 ethread_cid;
	u32 ethread_win32_start_address;
	u32 ethread_thread_list_entry;
	u32 ethread_cross_thread_flags;
	u32 ethread_exit_status;
	u32 kprocess_thread_list_head;
	u32 kprocess_base_priority;
	u32 eprocess_size;
	u32 eprocess_unique_process_id;
	u32 eprocess_active_process_links;
	u32 eprocess_flags;
	u32 eprocess_create_time;
	u32 eprocess_win32_process;
	u32 eprocess_section_base_address;
	u32 eprocess_win32_window_station;
	u32 eprocess_inherited_from_unique_process_id;
	u32 eprocess_peb;
	u32 eprocess_image_file_name;
	u32 eprocess_thread_list_head;
	u32 eprocess_active_threads;
	u32 eprocess_exit_status;
	u32 eprocess_exit_time;
	u32 eprocess_sequence_number;
	u32 eprocess_dxg_process;
	u32 eprocess_machine;
};

extern const struct gb_ps_layout gb_ps_layout;

/* ImageFileName holds 15 characters plus the terminator */
#define GB_PS_IMAGE_FILE_NAME_LEN 15

/* The Windows System process has process id 4 */
#define GB_PS_SYSTEM_PROCESS_ID 4

int  gb_ps_init(void);
void gb_ps_exit(void);

/* The calling task's objects, created on first use. NULL only when out of memory. */
PETHREAD  gb_ps_current_thread(void);
PEPROCESS gb_ps_current_process(void);
PEPROCESS gb_ps_system_process(void);

/* The objects of another task, created on first use; not referenced. */
PETHREAD  gb_ps_thread_of_task(struct task_struct *task);
PEPROCESS gb_ps_process_of_task(struct task_struct *task);

/* Look up by NT id or task; the result carries a reference the caller drops. */
PETHREAD  gb_ps_lookup_thread(HANDLE thread_id);
PEPROCESS gb_ps_lookup_process(HANDLE process_id);
PETHREAD  gb_ps_reference_thread_of_task(struct task_struct *task);
PEPROCESS gb_ps_reference_process_of_task(struct task_struct *task);

/* Classification of arbitrary pointers (only objects this module created). */
bool gb_ps_is_thread(const void *object);
bool gb_ps_is_process(const void *object);

/* Reference counting; false when the object is not a thread or process object. */
bool gb_ps_reference(PVOID object);
bool gb_ps_dereference(PVOID object);

/* The Linux task behind an object (the group leader for a process), referenced. */
struct task_struct *gb_ps_get_task(PVOID object);

/* KTHREAD.Process: the process the thread belongs to */
PEPROCESS gb_ps_thread_process(PETHREAD thread);
/* KTHREAD.ApcState.Process: the process whose address space the thread is in */
PEPROCESS gb_ps_thread_apc_process(PETHREAD thread);
void      gb_ps_set_thread_apc_process(PETHREAD thread, PEPROCESS process);
HANDLE    gb_ps_thread_process_id(PETHREAD thread);
HANDLE    gb_ps_thread_id(PETHREAD thread);
HANDLE    gb_ps_process_id(PEPROCESS process);
bool      gb_ps_is_system_thread(PETHREAD thread);

/* Field access by layout offset */
static inline void *gb_ps_field(PVOID object, u32 offset)
{
	return (u8 *)object + offset;
}

/* Whether a thread or process object is signaled, i.e. has terminated. */
bool gb_ps_signaled(PVOID object);

/* Marks a thread as terminated: signals waiters and records the exit status. */
void gb_ps_thread_terminated(PETHREAD thread, NTSTATUS status);

/* Fills in the Windows identity of the calling process after gbexec registered it. */
void gb_ps_set_current_process_image(u64 peb, u64 image_base, const char *image_name);

/* The calling task's FPU context for Windows code (win_fpu.c); NULL when out of memory. */
struct gb_wfpu_thread *gb_ps_current_wfpu(void);

/* Drops the table references of objects whose tasks are gone. */
void gb_ps_reap(void);

#endif /* _GLASSBONE_NT_PS_H */
