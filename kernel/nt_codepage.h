/* SPDX-License-Identifier: GPL-2.0-only */
/* Text of 8 bits for drivers, see nt_codepage.c. */
#ifndef _GLASSBONE_NT_CODEPAGE_H
#define _GLASSBONE_NT_CODEPAGE_H

#include <linux/types.h>

struct gb_export_table;

extern u16 gb_ansi_code_page, gb_oem_code_page;
extern const struct gb_export_table gb_codepage_export_table;

/* The pages that the registry names, once the registry is there */
void gb_codepage_load(const char *windows_dir);
void gb_codepage_exit(void);

#endif
