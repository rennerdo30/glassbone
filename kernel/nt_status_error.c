// SPDX-License-Identifier: GPL-2.0-only
/* The error of Win32 for a status, for drivers. */
#include <linux/kernel.h>

#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_status_error.h"
#include "nt_status_runs.h"

u32 gb_error_of_status(NTSTATUS st)
{
	return error_of_status((u32)st);
}

static ULONG NTAPI rtl_status_to_error(NTSTATUS st)
{
	return error_of_status((u32)st);
}

static const struct nt_export_entry exports[] = {
	{ "RtlNtStatusToDosError", (void *)rtl_status_to_error },
	{ "RtlNtStatusToDosErrorNoTeb", (void *)rtl_status_to_error },
};

const struct gb_export_table gb_status_error_export_table = GB_EXPORT_TABLE(exports);
