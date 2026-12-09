/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room NT 10.0 ntoskrnl.exe / HAL / fltmgr / ndis / cng export resolver.
 */
#ifndef _GLASSBONE_NT_EXPORTS_H
#define _GLASSBONE_NT_EXPORTS_H

#include "nt_abi.h"

struct gb_loaded_driver;

/* Opt-in Ring-0 NT call tracing (/sys/module/glassbone/parameters/trace_nt) */
extern bool gb_trace_nt;

/* Subsystem init / teardown & per-driver cleanup */
int  gb_nt_exports_init(void);
void gb_nt_exports_exit(void);
void gb_nt_exports_cleanup_driver(struct gb_loaded_driver *drv);

/* Driver lookup for system threads spawned via PsCreateSystemThread */
struct gb_loaded_driver *gb_nt_thread_driver(void);

/* Resolve an ntoskrnl.exe / hal.dll / fltmgr.sys / ndis.sys / cng.sys symbol */
void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx);

/* Tracked pool helpers (called by driver_host during unload cleanup) */
void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv);
u32  gb_pool_count_for_driver(struct gb_loaded_driver *drv);

/* UTF-16LE <-> ASCII helpers for NT UNICODE_STRING */
int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size);
int gb_ascii_to_utf16(const char *src, WCHAR *dst, size_t max_chars);

#endif /* _GLASSBONE_NT_EXPORTS_H */
