/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The files with the registry's changes: the journal of the boot hives and the logs of those that are loaded later. This is
 * their form, how they are read, and how they are written. What the records mean is in cm_overlay.c.
 *
 * "GBREG002", then records: a mark, a checksum of everything behind it, the type, the lengths, and then the key, the name of a
 * value, and data. Names have 8 bits for each character when that is enough, else 16. A group is a record whose data are
 * records: they count together, or not at all. A damaged record costs itself; the reader looks for the next one.
 * Files of the first version ("GBREG001", names in UTF-8, no checksums) are read as well, and then written anew.
 */
#ifndef _GLASSBONE_CM_JOURNAL_H
#define _GLASSBONE_CM_JOURNAL_H

#include <linux/rwsem.h>
#include <linux/types.h>
#include "nt_abi.h"

struct file;

#define GB_CMJ_HEADER 24U          /* bytes of a record in front of its names */
#define GB_CMJ_GROUP  0xFFFFFFFAU  /* the type of a group */

/* ---- Reading ---- */

enum gb_cmj_form { GB_CMJ_NARROW, GB_CMJ_WIDE, GB_CMJ_UTF8 };

struct gb_cmj_text {
	const u8        *bytes;
	u32              len;
	enum gb_cmj_form form;
};

struct gb_cmj_record {
	u32                type;
	struct gb_cmj_text key, name;
	const u8          *data; /* like the names: until the next record is read */
	u32                data_len;
};

struct gb_cmj_reader {
	struct file *file;
	loff_t       size;
	loff_t       next;      /* where the next record begins */
	loff_t       group_end; /* of the group that @next is in, or 0 */
	bool         is_old;    /* the first version */
	bool         damaged;   /* something was left out */
	loff_t       at;        /* of what is in the buffer */
	u8          *buf;
	size_t       have, room;
};

/* 0, -ENODATA: there is nothing in the file, or the machine stopped before anything was, -EINVAL: it is something else */
int  gb_cmj_begin(struct gb_cmj_reader *r, struct file *file);
bool gb_cmj_is_empty(struct file *file);
/* 1: a record, 0: there are no more, else an error */
int  gb_cmj_read(struct gb_cmj_reader *r, struct gb_cmj_record *rec);
void gb_cmj_end(struct gb_cmj_reader *r);
/* The characters of a name; -ENAMETOOLONG */
int  gb_cmj_name(const struct gb_cmj_text *text, WCHAR *out, size_t cap, size_t *chars);

/* ---- Writing ---- */

/* What a record is about */
struct gb_cmj_names {
	const WCHAR *key, *name;
	size_t       key_chars, name_chars;
};

size_t gb_cmj_length(const struct gb_cmj_names *n, u32 data_len);
/* @in_group: one of the records that are a group's data */
void   gb_cmj_fill(u8 *record, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len, bool in_group);
/* The group's records are in @group behind GB_CMJ_HEADER bytes, which this fills. */
void   gb_cmj_seal_group(u8 *group, size_t len);

/* Many records for an empty file, or without one: how long would it be? */
struct gb_cmj_writer {
	struct file *file;
	u8          *buf;
	size_t       len;
	loff_t       size;
	int          rc;    /* the first error */
};

void gb_cmj_put(struct gb_cmj_writer *w, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len);

/*
 * A journal that is written. The changes go into memory, and a thread of its own writes them soon after. So nobody waits for
 * the disk while the registry is locked, and the end of a program cannot cut a record in two. When a write fails it is tried
 * again. When changes were lost, or most of the file is void, the state is written into a new file, which takes the old one's
 * place in one step.
 */
struct gb_cmj;

/* Puts everything the journal has to say into a new file. The registry is locked meanwhile. */
typedef void (*gb_cmj_state_fn)(struct gb_cmj_writer *w, const void *context);

int  gb_cmj_init(void);
void gb_cmj_exit(void);
/* Opens the file, creating it. The caller reads it (gb_cmj_file) and then says that it is ready. */
struct gb_cmj *gb_cmj_open(const char *path, struct rw_semaphore *registry, gb_cmj_state_fn state, const void *context);
struct file *gb_cmj_file(struct gb_cmj *j);
/* @anew: the file is not fit to be continued. The caller has the registry locked. */
int  gb_cmj_ready(struct gb_cmj *j, bool anew);
/* These two with the registry locked for writing */
void gb_cmj_append(struct gb_cmj *j, const struct gb_cmj_names *n, u32 type, const void *data, u32 data_len);
void gb_cmj_append_group(struct gb_cmj *j, const u8 *group, size_t len);
/* Everything is in the file then. The caller has the registry locked, or nobody else is left. */
void gb_cmj_close(struct gb_cmj *j);

struct gb_cmj *gb_cmj_get(struct gb_cmj *j);
void gb_cmj_put_ref(struct gb_cmj *j);
/* Waits until all changes made so far are on the disk. Without the lock of the registry */
int  gb_cmj_flush(struct gb_cmj *j);

#endif
