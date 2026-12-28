/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_SECURE_H
#define _GLASSBONE_NT_SECURE_H

#include "nt_abi.h"
#include "nt_exports.h"

struct mm_struct;

/* Whether a driver's hold on [@start, @end) forbids the new @protect (PAGE_*), or with 0 that the memory goes */
bool gb_memory_is_secured(const struct mm_struct *mm, u64 start, u64 end, u32 protect);
/* The process has ended; 0: all of them */
void gb_secured_forget(u32 tgid);

extern const struct gb_export_table gb_secure_export_table;

#endif /* _GLASSBONE_NT_SECURE_H */
