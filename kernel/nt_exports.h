/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room NT 10.0 ntoskrnl.exe / HAL export resolver.
 */
#ifndef _GLASSBONE_NT_EXPORTS_H
#define _GLASSBONE_NT_EXPORTS_H

#include "nt_abi.h"

struct gb_loaded_driver;

/* Resolve an ntoskrnl.exe / HAL.dll symbol for a loading PE64 driver */
void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx);

/* Tracked pool helpers (called by driver_host during unload cleanup) */
void gb_pool_free_all_for_driver(struct gb_loaded_driver *drv);
u32  gb_pool_count_for_driver(struct gb_loaded_driver *drv);

/* UTF-16LE <-> ASCII helpers for NT UNICODE_STRING */
int gb_utf16_to_ascii(const UNICODE_STRING *ustr, char *dst, size_t dst_size);

#endif /* _GLASSBONE_NT_EXPORTS_H */
