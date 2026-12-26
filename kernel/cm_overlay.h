/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Changes to the registry on top of the loaded hives (docs/KERNEL.md, K5):
 * created keys, deleted keys (which hide the hive's copy), set and deleted
 * values. Non-volatile changes are appended to a journal next to the hives
 * and replayed at boot.
 *
 * Key paths are full NT paths with CurrentControlSet already resolved;
 * comparisons ignore case.
 */
#ifndef _GLASSBONE_CM_OVERLAY_H
#define _GLASSBONE_CM_OVERLAY_H

#include <linux/types.h>
#include "nt_abi.h"

/* Result of looking a value up */
enum gb_cmo_lookup {
	GB_CMO_ABSENT,    /* the overlay says nothing: ask the hive */
	GB_CMO_DELETED,   /* deleted: the hive's value is hidden */
	GB_CMO_PRESENT,   /* the overlay holds the value */
};

struct gb_cmo_value_ref {
	const WCHAR *name;
	size_t       name_chars;
	u32          type;
	const u8    *data;
	u32          len;
};

int  gb_cmo_init(void);
void gb_cmo_exit(void);

/* The full path SYSTEM\CurrentControlSet links to (journal keys are rewritten through it) */
void gb_cmo_set_control_set(const WCHAR *target, size_t chars);

/* Persistence: opens (creating) the journal at `path` and replays it. */
int  gb_cmo_attach_journal(const char *path, unsigned int *replayed);
/* Replays the records of another journal (gbexec's former user_reg.bin) and persists them. */
int  gb_cmo_import_journal(const char *path, unsigned int *imported);

/* All functions below expect the configuration manager's lock held (write for changes). */

struct file;
/*
 * The hive loaded at `top` has its own log: changes to the key and below it go there from now on,
 * with paths relative to `top`. What the log has already is applied. An empty one takes over what
 * is known about these keys. The file belongs to the log then, unless this fails.
 */
int  gb_cmo_attach_log(const WCHAR *top, size_t chars, struct file *file, unsigned int *replayed);
void gb_cmo_detach_log(const WCHAR *top, size_t chars);
/* Puts the log that has the key's changes on the disk. */
void gb_cmo_flush(const WCHAR *path, size_t chars);

/* The key's hive copy is hidden by a deletion of it or an ancestor. */
bool gb_cmo_key_masked(const WCHAR *path, size_t chars);
/* The key itself was deleted (its ancestors are not looked at). */
bool gb_cmo_key_masked_self(const WCHAR *path, size_t chars);
/* Some child of the key was deleted, so its hive subkeys need a visibility check. */
bool gb_cmo_children_masked(const WCHAR *path, size_t chars);
/* Values of the key the overlay sets or deletes; 0: the hive's values are the key's. */
u32  gb_cmo_value_entries(const WCHAR *path, size_t chars);
/* The key exists in the overlay (created and not deleted since). */
bool gb_cmo_key_created(const WCHAR *path, size_t chars);
/* The key was created volatile (its changes are not journaled) */
bool gb_cmo_key_volatile(const WCHAR *path, size_t chars);
/* The key was created as a registry symbolic link (REG_OPTION_CREATE_LINK) */
bool gb_cmo_key_is_link(const WCHAR *path, size_t chars);
const u8 *gb_cmo_key_class(const WCHAR *path, size_t chars, u16 *len);
/* The key's security descriptor when it was given one here, else NULL */
const u8 *gb_cmo_key_security(const WCHAR *path, size_t chars, u32 *len);
/* `is_new`: the first security of a key that is being created; the key's time stays */
NTSTATUS gb_cmo_set_security(const WCHAR *path, size_t chars, const u8 *sd, u32 len,
			     bool is_volatile, bool is_new);
/* FILETIME of the overlay's last change to the key (values, subkeys, creation), 0 if none */
u64  gb_cmo_key_time(const WCHAR *path, size_t chars);
/* Names of keys created below `path`, by index; false past the end. */
bool gb_cmo_child_at(const WCHAR *path, size_t chars, u32 index, WCHAR *name,
		     size_t *name_chars);
u32  gb_cmo_child_count(const WCHAR *path, size_t chars);

NTSTATUS gb_cmo_create_key(const WCHAR *path, size_t chars, const u8 *class_data,
			   u16 class_len, bool is_volatile, bool is_link);
NTSTATUS gb_cmo_delete_key(const WCHAR *path, size_t chars);

enum gb_cmo_lookup gb_cmo_get_value(const WCHAR *path, size_t chars, const WCHAR *name,
				    size_t name_chars, struct gb_cmo_value_ref *out);
/* Present values of the key by index (deleted ones skipped); false past the end. */
bool gb_cmo_value_at(const WCHAR *path, size_t chars, u32 index, struct gb_cmo_value_ref *out);
u32  gb_cmo_value_count(const WCHAR *path, size_t chars);
NTSTATUS gb_cmo_set_value(const WCHAR *path, size_t chars, const WCHAR *name,
			  size_t name_chars, u32 type, const u8 *data, u32 len, bool is_volatile);
NTSTATUS gb_cmo_delete_value(const WCHAR *path, size_t chars, const WCHAR *name,
			     size_t name_chars, bool is_volatile);

/* Some change to the key or below it is kept here. */
bool gb_cmo_changed_below(const WCHAR *path, size_t chars);
/* Drops all changes to the key and below it: its hive has them, or is gone. Not journaled. */
void gb_cmo_forget(const WCHAR *path, size_t chars);

#endif /* _GLASSBONE_CM_OVERLAY_H */
