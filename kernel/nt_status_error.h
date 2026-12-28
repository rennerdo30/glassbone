/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_STATUS_ERROR_H
#define _GLASSBONE_NT_STATUS_ERROR_H

#include "nt_abi.h"

struct gb_export_table;

/* RtlNtStatusToDosError */
u32 gb_error_of_status(NTSTATUS st);
extern const struct gb_export_table gb_status_error_export_table;

#endif
