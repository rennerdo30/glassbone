/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room Ring-0 NT input class devices (\Device\PointerClass0 and
 * \Device\KeyboardClass0) for Glassbone.
 *
 * Exposes standard GUID_DEVINTERFACE_MOUSE and GUID_DEVINTERFACE_KEYBOARD
 * device interfaces so Microsoft's unmodified win32kbase.sys RawInputThread
 * (RIM) discovers them via IoRegisterPlugPlayNotification / IoGetDeviceInterfaces,
 * queries attributes via ZwDeviceIoControlFile, and receives authentic
 * MOUSE_INPUT_DATA / KEYBOARD_INPUT_DATA packets via async ZwReadFile APCs.
 */
#ifndef _GLASSBONE_NT_INPUT_H
#define _GLASSBONE_NT_INPUT_H

#include "../include/glassbone_uapi.h"
#include "nt_abi.h"

int  gb_input_init(void);
void gb_input_exit(void);

/* True when `dev` is one of Glassbone's built-in input class devices. */
bool gb_input_is_device(PDEVICE_OBJECT dev);
/* 0 = not input, 1 = mouse (\Device\PointerClass0), 2 = keyboard (\Device\KeyboardClass0). */
int  gb_input_device_kind(PDEVICE_OBJECT dev);

/* Async ZwReadFile handler for \Device\PointerClass0 and \Device\KeyboardClass0. */
NTSTATUS gb_input_read_file(PDEVICE_OBJECT dev, PVOID file_obj,
			    HANDLE event_h, PVOID apc_routine, PVOID apc_context,
			    PIO_STATUS_BLOCK iosb, PVOID buffer, ULONG length, PVOID source);

/* Cancel any pending async reads owned by `file_obj` (called on ZwClose). */
void gb_input_cancel_file(PVOID file_obj);

/* A mouse or keyboard packet from GLASSBONE_IOC_INJECT_INPUT. @from: the Linux file it came through. May sleep. */
int gb_input_inject(struct gb_input_event *ev, const void *from);
/* Whoever has this file does not send any more: releases the keys and buttons it holds down. */
void gb_input_release(const void *from);
/* GB_LOCK_* */
u32 gb_input_locks(void);

/* Internal device-interface registration helpers in nt_exports.c. */
NTSTATUS gb_dev_iface_register_builtin(PDEVICE_OBJECT pdo, const GUID *guid,
				       const char *link_name);
void gb_dev_iface_unregister_pdo(PDEVICE_OBJECT pdo);

#endif /* _GLASSBONE_NT_INPUT_H */
