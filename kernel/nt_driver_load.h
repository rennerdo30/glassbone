/* SPDX-License-Identifier: GPL-2.0-only */
/* Drivers that are started on demand (nt_driver_load.c) */
#ifndef _GLASSBONE_NT_DRIVER_LOAD_H
#define _GLASSBONE_NT_DRIVER_LOAD_H

#include "nt_abi.h"

/* @service: the registry key of the driver, in kernel memory */
NTSTATUS gb_load_driver(const UNICODE_STRING *service);
/* The name of its file, without the folder */
bool gb_driver_image(const UNICODE_STRING *service, char *name, size_t size);
NTSTATUS gb_svc_NtLoadDriver(const u64 *a);
NTSTATUS gb_svc_NtUnloadDriver(const u64 *a);

#endif
