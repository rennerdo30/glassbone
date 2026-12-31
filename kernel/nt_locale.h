/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_LOCALE_H
#define _GLASSBONE_NT_LOCALE_H

#include "nt_abi.h"
#include "nt_exports.h"

/* The region of the user in the caller's session, as NtQueryDefaultLocale tells it. May sleep */
u32 gb_locale_user(void);
/* The language of the user interface in the caller's session */
USHORT gb_locale_ui_language(void);
/* The one Windows was installed in */
USHORT gb_locale_install_language(void);
void gb_locale_exit(void);

extern const struct gb_export_table gb_locale_export_table;

#endif /* _GLASSBONE_NT_LOCALE_H */
