/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Changes to the registry on top of the loaded hives (docs/KERNEL.md, K5):
 * created keys, deleted keys (which hide the hive's copy), set and deleted
 * values. Non-volatile changes are appended to a journal next to the hives
 * and replayed at boot.
 *
 * Key paths are full NT paths with CurrentControlSet already resolved;
 * comparisons ignore case.
 *
 * A layer holds the changes of a transaction, which nobody else sees before
 * the commit. Functions with a layer take NULL for the registry as everybody
 * sees it; queries with one see its changes on top of that.
 */
#ifndef _GLASSBONE_CM_OVERLAY_H
#define _GLASSBONE_CM_OVERLAY_H

#include <linux/rwsem.h>
#include <linux/types.h>
#include "nt_abi.h"

#define GB_CMO_PATH_CHARS 1960 /* the longest path of a key */

struct gb_cmj;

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

enum gb_cmo_kind {
	GB_CMO_KIND_KEY,
	GB_CMO_KIND_VALUE,
	GB_CMO_KIND_SECURITY,
};

struct gb_cmo_layer;
/* A change made outside ends the layer's transaction. Takes the layer: it has to close and free it. */
typedef void (*gb_cmo_broken_fn)(struct gb_cmo_layer *l, void *owner);

/* Whether a hive has the key, whatever was changed since */
typedef bool (*gb_cmo_in_hive_fn)(const WCHAR *path, size_t chars);

int  gb_cmo_init(struct rw_semaphore *lock, gb_cmo_in_hive_fn in_hive);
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
 * The hive loaded at `top` has its own log, the file `path`: changes to the key and below it go there from now on, with paths
 * relative to `top`. What the log has already is applied. A new one takes over what is known about these keys.
 */
int  gb_cmo_attach_log(const WCHAR *top, size_t chars, const char *path, unsigned int *replayed);
void gb_cmo_detach_log(const WCHAR *top, size_t chars);
/* The journal that has the key's changes, for gb_cmj_flush() without the lock; NULL when there is none. With a reference */
struct gb_cmj *gb_cmo_journal_of(const WCHAR *path, size_t chars);
/* All journals one after the other: number @at, NULL after the last one. With a reference */
struct gb_cmj *gb_cmo_journal_at(u32 at);

/* The same for all spellings of a path. `hash`: of what is in front of it, or 0 */
u32  gb_cmo_path_hash(const WCHAR *path, size_t chars, u32 hash);
/* The hive's copy of the subkey `name` was deleted. */
bool gb_cmo_child_hidden(const struct gb_cmo_layer *l, const WCHAR *path, size_t path_chars, const WCHAR *name, size_t chars);

/* On the way to a key: what is known here about the one at `path`, whose first `from` characters `*hash` is made of */
struct gb_cmo_look {
	bool hidden;      /* it was deleted: the hive's copy does not count */
	bool created;     /* it is here, whether a hive has it or not */
	bool is_volatile, is_link;
};
void gb_cmo_look(const struct gb_cmo_layer *l, const WCHAR *path, size_t from, size_t chars, u32 *hash, struct gb_cmo_look *out);

/*
 * The subkeys of a key, of its hive and added ones, as one list sorted by name. Without the changes of transactions.
 * `in_hive`: how many the hive has. The functions tell about these: whether number `place` is hidden, whether a name is there
 * and not hidden, and how many come before a name.
 */
struct gb_cmo_merge_fns {
	bool (*is_hidden)(void *ctx, u32 place);
	bool (*is_in_hive)(void *ctx, const WCHAR *name, size_t chars);
	u32  (*rank)(void *ctx, const WCHAR *name, size_t chars);
};
struct gb_cmo_subkey {
	const WCHAR *name;  /* an added one, else NULL */
	size_t       chars;
	u32          place; /* in the hive */
};
NTSTATUS gb_cmo_count_subkeys(const WCHAR *path, size_t chars, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx,
			      u32 *count, u32 *max_chars);
NTSTATUS gb_cmo_subkey_at(const WCHAR *path, size_t chars, u32 index, u32 in_hive, const struct gb_cmo_merge_fns *fns, void *ctx,
			  struct gb_cmo_subkey *out);

/* The key's hive copy is hidden by a deletion of it or an ancestor. */
bool gb_cmo_key_masked(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* The key itself was deleted (its ancestors are not looked at). */
bool gb_cmo_key_masked_self(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* Some child of the key was deleted, so its hive subkeys need a visibility check. */
bool gb_cmo_children_masked(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* The key exists in the overlay (created and not deleted since). */
bool gb_cmo_key_created(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* The key was created volatile (its changes are not journaled) */
bool gb_cmo_key_volatile(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* The key was created as a registry symbolic link (REG_OPTION_CREATE_LINK) */
bool gb_cmo_key_is_link(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
const u8 *gb_cmo_key_class(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars,
			   u16 *len);
/* The key's security descriptor when it was given one here, else NULL */
const u8 *gb_cmo_key_security(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars,
			      u32 *len);
/* `is_new`: the first security of a key that is being created; the key's time stays */
NTSTATUS gb_cmo_set_security(struct gb_cmo_layer *l, const WCHAR *path, size_t chars,
			     const u8 *sd, u32 len, bool is_volatile, bool is_new);
/* FILETIME of the overlay's last change to the key (values, subkeys, creation), 0 if none */
u64  gb_cmo_key_time(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* Names of keys created below `path`, by index; false past the end. */
bool gb_cmo_child_at(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars, u32 index,
		     WCHAR *name, size_t *name_chars);
/* The subkeys which exist in the layer only; those above are the ones everybody has and it kept. */
bool gb_cmo_new_child_at(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars, u32 index,
			 WCHAR *name, size_t *name_chars);

NTSTATUS gb_cmo_create_key(struct gb_cmo_layer *l, const WCHAR *path, size_t chars,
			   const u8 *class_data, u16 class_len, bool is_volatile, bool is_link);
NTSTATUS gb_cmo_delete_key(struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
/* The key is a copy that keeps the time of its original. */
void gb_cmo_set_key_time(struct gb_cmo_layer *l, const WCHAR *path, size_t chars, u64 time);

enum gb_cmo_lookup gb_cmo_get_value(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars,
				    const WCHAR *name, size_t name_chars,
				    struct gb_cmo_value_ref *out);
/* The name and the length of value number @place in the hive, or NULL. The name stays until the next call. */
typedef const WCHAR *(*gb_cmo_hive_value_fn)(void *ctx, u32 place, size_t *chars, u32 *len);
/*
 * Value number @index of a key that has @in_hive values in its hive. When it is one of those, out->name is NULL, and @place says
 * which. STATUS_NO_MORE_ENTRIES past the end
 */
NTSTATUS gb_cmo_value_at(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars, u32 index, u32 in_hive,
			 gb_cmo_hive_value_fn hive_value, void *ctx, struct gb_cmo_value_ref *out, u32 *place);
struct gb_cmo_values {
	u32  count;
	u32  max_name, max_data; /* characters, bytes; when it @is_changed */
	bool is_changed;         /* or else the hive knows best */
};
NTSTATUS gb_cmo_count_values(const struct gb_cmo_layer *l, const WCHAR *path, size_t chars, u32 in_hive,
			     gb_cmo_hive_value_fn hive_value, void *ctx, struct gb_cmo_values *out);
NTSTATUS gb_cmo_set_value(struct gb_cmo_layer *l, const WCHAR *path, size_t chars, const WCHAR *name,
			  size_t name_chars, u32 type, const u8 *data, u32 len, bool is_volatile);
/* Before a change that may turn out to be none: other transactions feel it all the same. */
NTSTATUS gb_cmo_touch_key(struct gb_cmo_layer *l, const WCHAR *path, size_t chars);
NTSTATUS gb_cmo_delete_value(struct gb_cmo_layer *l, const WCHAR *path, size_t chars, const WCHAR *name,
			     size_t name_chars, bool is_volatile);

/* Some change to the key or below it is kept here. */
bool gb_cmo_changed_below(const WCHAR *path, size_t chars);
/* Drops all changes to the key and below it: its hive has them, or is gone. Not journaled. */
void gb_cmo_forget(const WCHAR *path, size_t chars);

/* A new layer counts once it is open. Allocating and freeing need no lock. */
struct gb_cmo_layer *gb_cmo_new_layer(void);
void gb_cmo_open_layer(struct gb_cmo_layer *l, gb_cmo_broken_fn broken, void *owner);
/* The layer's changes become the registry's. It is closed then. */
void gb_cmo_commit_layer(struct gb_cmo_layer *l);
void gb_cmo_close_layer(struct gb_cmo_layer *l);
/* Of a closed layer */
void gb_cmo_free_layer(struct gb_cmo_layer *l);
/* All changes in between are one record of the journal: after a crash all of them count, or none. */
void gb_cmo_begin_group(void);
void gb_cmo_commit_group(void);
void gb_cmo_for_each_change(const struct gb_cmo_layer *l,
			    void (*fn)(const WCHAR *path, size_t chars, enum gb_cmo_kind kind));
/* Ends the transactions which changed the key or something below it. */
void gb_cmo_break_below(const WCHAR *path, size_t chars);

#endif /* _GLASSBONE_CM_OVERLAY_H */
