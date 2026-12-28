/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_ETW_DRIVERS_H
#define _GLASSBONE_NT_ETW_DRIVERS_H

#include "nt_abi.h"
#include "nt_exports.h"

int  gb_etw_drivers_init(void);
void gb_etw_drivers_exit(void);
/* A session wants something else than before, or has ended. */
void gb_etw_sessions_changed(void);
/* The driver is unloaded. Drivers are told to unregister their providers, but not every one does. */
void gb_etw_forget_driver(PVOID image);

extern const struct gb_export_table gb_etw_drivers_export_table;

#endif /* _GLASSBONE_NT_ETW_DRIVERS_H */
