/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Structured exception handling for drivers: __try, __except and __finally work as on Windows
 * (docs/KERNEL.md). An exception nobody handles ends the driver call.
 */
#ifndef _GLASSBONE_SEH_H
#define _GLASSBONE_SEH_H

#include <linux/types.h>
#include "nt_abi.h"

int  gb_seh_init(void);
void gb_seh_exit(void);

/* Exports for drivers. The raising ones do not return. */
void NTAPI gb_win64_raise_status(NTSTATUS status);
void NTAPI gb_win64_raise_record(PVOID record);
void NTAPI gb_win64_raise_access_violation(void);
void NTAPI gb_win64_raise_misalignment(void);
void NTAPI gb_win64_probe_for_read(const void *address, SIZE_T length, ULONG alignment);
void NTAPI gb_win64_probe_for_write(PVOID address, SIZE_T length, ULONG alignment);
void NTAPI gb_win64_probe_and_lock(PMDL mdl, KPROCESSOR_MODE mode, ULONG operation);
void NTAPI gb_win64_probe_and_lock_process(PMDL mdl, PEPROCESS process, KPROCESSOR_MODE mode, ULONG operation);
PVOID NTAPI gb_driver_memcpy(PVOID dst, const void *src, SIZE_T n);
PVOID NTAPI gb_driver_memmove(PVOID dst, const void *src, SIZE_T n);
PVOID NTAPI gb_driver_memset(PVOID dst, int c, SIZE_T n);
int   NTAPI gb_driver_memcmp(const void *a, const void *b, SIZE_T n);
void  NTAPI gb_driver_zero_memory(PVOID dst, SIZE_T n);
void  NTAPI gb_driver_fill_memory(PVOID dst, SIZE_T n, UCHAR c);

ULONG NTAPI gb_seh_c_specific_handler(PVOID record, PVOID frame, PVOID context, PVOID dispatcher);
PVOID NTAPI gb_seh_lookup_function_entry(u64 pc, u64 *image_base, PVOID history);
PVOID NTAPI gb_seh_virtual_unwind(ULONG handler_type, u64 image_base, u64 pc, PVOID function,
				  PVOID context, PVOID *handler_data, u64 *frame, PVOID pointers);
PVOID NTAPI gb_seh_pc_to_file_header(PVOID pc, PVOID *image_base);
u32 gb_seh_callers(u64 pc, u64 sp, u64 rbp, PVOID *callers, u32 most);
void  NTAPI gb_seh_unwind_ex(PVOID frame, PVOID target, PVOID record, PVOID value, PVOID context,
			     PVOID history);
void  NTAPI gb_seh_unwind(PVOID frame, PVOID target, PVOID record, PVOID value);

/* nt_mm_driver.c, nt_mdl.c, nt_ke_cpu.c: the probes' checks, and the end of a driver call whose exception nobody handles */
NTSTATUS NTAPI gb_probe_for_read(const void *address, SIZE_T length, ULONG alignment);
NTSTATUS NTAPI gb_probe_for_write(PVOID address, SIZE_T length, ULONG alignment);
NTSTATUS NTAPI gb_mdl_probe_and_lock(PMDL mdl, KPROCESSOR_MODE mode, ULONG operation);
NTSTATUS NTAPI gb_mdl_probe_and_lock_process(PMDL mdl, PEPROCESS process, KPROCESSOR_MODE mode, ULONG operation);
void gb_driver_exception_unhandled(NTSTATUS status, const void *where);

#endif /* _GLASSBONE_SEH_H */
