/* SPDX-License-Identifier: GPL-2.0-only */
/* The rarer kinds of information about processes and threads (nt_info_classes.c) */
#ifndef _GLASSBONE_NT_INFO_CLASSES_H
#define _GLASSBONE_NT_INFO_CLASSES_H

#include "nt_abi.h"
#include "nt_ps.h"

/* The arguments of NtQueryInformationProcess, NtSetInformationThread and so on, behind the handle */
struct gb_info_call {
	ACCESS_MASK granted;
	u32 kind;
	u64 buffer;
	u32 size;
	u64 returned; /* 0 for a set */
};

NTSTATUS gb_info_query_thread(PETHREAD thread, const struct gb_info_call *c);
NTSTATUS gb_info_set_thread(PETHREAD thread, const struct gb_info_call *c);
NTSTATUS gb_info_query_process(PEPROCESS process, const struct gb_info_call *c);
NTSTATUS gb_info_set_process(PEPROCESS process, const struct gb_info_call *c);

/* A new thread gets the processors of its process. */
void gb_info_new_thread(PETHREAD thread);

/* The processors a process or a thread may use, as a mask */
u64 gb_info_process_affinity(PEPROCESS process);
u64 gb_info_thread_affinity(PETHREAD thread);

/* nt_ps_svc.c */
bool gb_ps_describe_thread(PETHREAD thread, void *row); /* SYSTEM_THREAD_INFORMATION, 0x50 bytes */
NTSTATUS gb_ps_read_process(PEPROCESS process, u64 address, void *to, size_t size);
/* The path of the program file, to be freed; NULL if it has none */
WCHAR *gb_ps_image_path(PEPROCESS process, bool win32_form, u32 *chars);

/* nt_ob.c */
struct gb_handle_row { /* PROCESS_HANDLE_TABLE_ENTRY_INFO */
	u64 handle, handle_count, pointer_count;
	u32 access, type_index, attributes, reserved;
};

/* The first `room` handles of a process; returns how many it has. */
u32 gb_ob_process_handle_rows(PEPROCESS process, struct gb_handle_row *rows, u32 room);

struct gb_handle_item { /* SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX */
	u64 object, process, handle;
	u32 access;
	u16 trace, type_index;
	u32 attributes, reserved;
};

/* The same in the form for all programs. NULL: the handles of the kernel */
u32 gb_ob_handle_items(PEPROCESS process, struct gb_handle_item *items, u32 room);

#endif /* _GLASSBONE_NT_INFO_CLASSES_H */
