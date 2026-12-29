/* SPDX-License-Identifier: GPL-2.0-only */
/* What the kernel itself writes into the PEB of a program (nt_peb.c) */
#ifndef _GLASSBONE_NT_PEB_H
#define _GLASSBONE_NT_PEB_H

#include "nt_abi.h"

/* The calling program has its PEB now, at @peb, and a 32-bit one also at @peb32. */
void gb_peb_begin(PEPROCESS process, u64 peb, u64 peb32);
/* It belongs to a job from now on. */
void gb_peb_in_job(PEPROCESS process);

#endif /* _GLASSBONE_NT_PEB_H */
