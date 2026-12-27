/* SPDX-License-Identifier: GPL-2.0-only */
/* Security attributes of tokens (docs/KERNEL.md, stage K4). */
#ifndef GLASSBONE_NT_SE_ATTR_H
#define GLASSBONE_NT_SE_ATTR_H

#include <linux/types.h>

#include "nt_abi.h"

/* TOKEN_SECURITY_ATTRIBUTE_V1.ValueType */
#define GB_SE_ATTR_INT64   1U
#define GB_SE_ATTR_UINT64  2U
#define GB_SE_ATTR_STRING  3U
#define GB_SE_ATTR_FQBN    4U
#define GB_SE_ATTR_SID     5U
#define GB_SE_ATTR_BOOLEAN 6U
#define GB_SE_ATTR_OCTET   16U

/* TOKEN_SECURITY_ATTRIBUTE_V1.Flags */
#define GB_SE_ATTR_NON_INHERITABLE 0x01U
#define GB_SE_ATTR_COMPARE_IGNORE  0x40U

/* A token's attributes. A list never changes: tokens share it, a change makes a new one. */
struct gb_se_attrs;
/* A captured TOKEN_SECURITY_ATTRIBUTES_AND_OPERATION_INFORMATION */
struct gb_se_attr_change;

struct gb_se_attrs *gb_se_attrs_get(struct gb_se_attrs *attrs);
void gb_se_attrs_put(struct gb_se_attrs *attrs);

NTSTATUS gb_se_attr_change_capture(u64 uptr, struct gb_se_attr_change **out);
void gb_se_attr_change_free(struct gb_se_attr_change *change);
/* What @change makes of @old (which may be NULL). All of it happens, or none. */
NTSTATUS gb_se_attrs_apply(struct gb_se_attrs *old, const struct gb_se_attr_change *change,
			   struct gb_se_attrs **out);

/*
 * What a new process gets of its creator's attributes: those that may be
 * inherited, and a TSA://ProcUnique of its own.
 */
NTSTATUS gb_se_attrs_for_process(struct gb_se_attrs *parent, u64 process_nr, u64 luid,
				 struct gb_se_attrs **out);

/*
 * Write TOKEN_SECURITY_ATTRIBUTES_INFORMATION, for the attributes in the user's
 * array of @nr_names names or for all of them (0). *@need gets the size it
 * takes, 0 if a name is unknown.
 */
NTSTATUS gb_se_attrs_copy_out(struct gb_se_attrs *attrs, u64 names_uptr, u32 nr_names,
			      bool kernel_buf, u64 buf_ptr, u32 len, u32 *need);

/* For the kernel itself. Names in bytes; a NULL list has nothing. */
bool gb_se_attrs_has(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes);
bool gb_se_attrs_number(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes, u64 *value);
/* One of its texts, without a NUL. It lives as long as the list. */
bool gb_se_attrs_text(const struct gb_se_attrs *attrs, const WCHAR *name, u32 name_bytes, u32 index,
		      const u8 **text, u32 *bytes);

/* The values of an attribute as literals of a conditional ACE; false if there is none. */
bool gb_se_attrs_literals(const struct gb_se_attrs *attrs, const u8 *name, u32 name_bytes,
			  const u8 **literals, u32 *bytes, u32 *count);

#endif /* GLASSBONE_NT_SE_ATTR_H */
