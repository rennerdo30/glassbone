/* SPDX-License-Identifier: GPL-2.0-only */
/* What a request carries besides its fixed part (nt_irp_ext.c) */
#ifndef _GLASSBONE_NT_IRP_EXT_H
#define _GLASSBONE_NT_IRP_EXT_H

#include "nt_abi.h"

/* Drops all of it. The lists of extra create parameters belong to whoever made them. */
void gb_irp_ext_drop(PIRP irp);

/* The extra create parameters of a request to open a file, or NULL */
PVOID gb_irp_ecp_list(PIRP irp);
NTSTATUS gb_irp_set_ecp_list(PIRP irp, PVOID list);

#endif
