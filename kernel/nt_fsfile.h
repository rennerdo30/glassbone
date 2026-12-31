/* SPDX-License-Identifier: GPL-2.0-only */
/* The services for files of drivers' file systems (nt_fsfile.c) */
#ifndef _GLASSBONE_NT_FSFILE_H
#define _GLASSBONE_NT_FSFILE_H

#include "nt_abi.h"

struct gb_device_question;

/* These take the arguments of the service and take over the reference to the file. */
NTSTATUS gb_fsfile_query(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_set(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_query_volume(PVOID file, const u64 *a);
NTSTATUS gb_fsfile_list(PVOID file, ACCESS_MASK granted, const u64 *a, u8 flags, u64 pattern);
NTSTATUS gb_fsfile_watch(PVOID file, ACCESS_MASK granted, const u64 *a, u32 form);
NTSTATUS gb_fsfile_control(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_lock(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_unlock(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_flush(PVOID file, ACCESS_MASK granted, u64 handle, u64 iosb);
NTSTATUS gb_fsfile_query_ea(PVOID file, ACCESS_MASK granted, const u64 *a);
NTSTATUS gb_fsfile_set_ea(PVOID file, ACCESS_MASK granted, const u64 *a);

/* For the kernel itself, with its own memory. These do not take over anything. */
NTSTATUS gb_fsfile_ask(PVOID file, u32 info_class, void *answer, u32 room, u32 *written);
/* @at: where, or -1 to write at the end */
NTSTATUS gb_fsfile_move(PVOID file, void *data, u32 len, s64 at, u32 key, bool write, u32 *moved);
/* What a program can ask about a file without opening it. *@on_device: false when the name does not lead to a driver */
NTSTATUS gb_fsfile_look(PVOID root, const char *name, u32 info_class, void *answer, u32 room, bool *on_device);
/* A descriptor in one piece; NULL when the file system has none. The caller frees it. */
NTSTATUS gb_fsfile_load_security(PVOID file, u8 **sd, u32 *len);
NTSTATUS gb_fsfile_store_security(PVOID file, const u8 *sd, u32 parts);

/* nt_file.c: sends it as a request of the program. @a: (FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock) */
NTSTATUS gb_file_ask_driver(PVOID file, const u64 *a, const struct gb_device_question *q, bool waits);

#endif
