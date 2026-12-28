/* SPDX-License-Identifier: GPL-2.0-only */
/* System services for drivers, see nt_zw.c. */
#ifndef _GLASSBONE_NT_ZW_H
#define _GLASSBONE_NT_ZW_H

#include "nt_abi.h"

/* Finds the services that drivers are offered. An error when one does not exist */
int gb_zw_init(void);

extern const struct gb_export_table gb_zw_export_table;

/* For our own code, as a driver would call them */
NTSTATUS gb_zw_set_information_file(HANDLE file, PIO_STATUS_BLOCK iosb, PVOID info, ULONG len, ULONG info_class);
NTSTATUS gb_zw_query_security_object(HANDLE handle, ULONG sec_info, PVOID sd, ULONG len, PULONG needed);
NTSTATUS gb_zw_set_handle_flags(HANDLE handle, PVOID flags);
NTSTATUS gb_zw_query_firmware_variable(PUNICODE_STRING name, GUID *vendor, PVOID value, PULONG len, PULONG attributes);
NTSTATUS gb_zw_set_firmware_variable(PUNICODE_STRING name, GUID *vendor, PVOID value, ULONG len, ULONG attributes);
NTSTATUS gb_zw_query_license_value(PUNICODE_STRING name, PULONG type, PVOID value, ULONG len, PULONG needed);

#endif
