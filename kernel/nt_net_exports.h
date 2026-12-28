/* SPDX-License-Identifier: GPL-2.0-only */
/* What Windows' network drivers need from the kernel (nt_net_exports.c, nt_hash_table.c) */
#ifndef _GLASSBONE_NT_NET_EXPORTS_H
#define _GLASSBONE_NT_NET_EXPORTS_H

#include "nt_exports.h"

extern const struct gb_export_table gb_net_export_table;
extern const struct gb_export_table gb_hash_export_table;
extern const struct gb_export_table gb_server_export_table; /* nt_server_exports.c */

/* Objects that drivers have attached to a thread or a job. Any context */
struct gb_property;
void gb_free_properties(struct gb_property *set);

/* Calls what drivers asked to have called once they have all started. */
void gb_run_late_starts(void);

#endif
