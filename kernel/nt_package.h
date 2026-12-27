/* SPDX-License-Identifier: GPL-2.0-only */
/* Which app package a program belongs to, for drivers (nt_package.c). Tokens are Token objects. */
#ifndef _GLASSBONE_NT_PACKAGE_H
#define _GLASSBONE_NT_PACKAGE_H

#include "nt_abi.h"

void NTAPI gb_package_token_attributes(PVOID token, BOOLEAN *is_app, BOOLEAN *has_claims);
BOOLEAN NTAPI gb_package_attribute_present(PVOID token, PUNICODE_STRING name);
NTSTATUS NTAPI gb_package_claims(PVOID token, WCHAR *package, SIZE_T *package_size, WCHAR *app, SIZE_T *app_size,
				 GUID *dynamic_id, u64 *claims, u64 *present);
NTSTATUS NTAPI gb_package_identity(PVOID token, WCHAR *package, SIZE_T *package_size, WCHAR *app, SIZE_T *app_size,
				   BOOLEAN *packaged);

#endif
