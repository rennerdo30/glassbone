/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The pages of files that belong to the file system of a driver (nt_stream.c). The cache manager for drivers (nt_cache.c) and
 * sections of such files work on the same pages, as on Windows.
 */
#ifndef _GLASSBONE_NT_STREAM_H
#define _GLASSBONE_NT_STREAM_H

#include <linux/fs.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include "nt_abi.h"

/* SECTION_OBJECT_POINTERS: in the memory of the file system, one for each file. We put our stream there. */
struct gb_section_pointers {
	PVOID data_section;
	PVOID shared_cache_map;
	PVOID image_section;
};

/* CACHE_MANAGER_CALLBACKS: who writes for the file system takes its locks first. */
struct gb_cache_callbacks {
	PVOID acquire_for_lazy_write;
	PVOID release_from_lazy_write;
	PVOID acquire_for_read_ahead;
	PVOID release_from_read_ahead;
};

/* CACHE_UNINITIALIZE_EVENT */
struct gb_uninitialize_event {
	struct gb_uninitialize_event *next;
	KEVENT event;
};

struct gb_stream {
	u64 for_drivers;                /* they find the size behind this: CcGetFileSizePointer */
	s64 cached_size;
	struct list_head node;          /* in the list of all */
	struct inode *inode;            /* has the pages */
	struct gb_section_pointers *at; /* NULL when it is over */
	unsigned int users;             /* caches, and files of Linux that sections have */
	struct list_head caches;        /* of nt_cache.c */
	struct gb_uninitialize_event *waiting;

	spinlock_t lock;                /* for what follows */
	PVOID file;                     /* the File object for requests of the kernel itself, referenced */
	bool file_writes;
	bool has_callbacks;
	bool writes_only_when_asked;
	struct gb_cache_callbacks callbacks;
	PVOID context;
	NTSTATUS error;                 /* of the last write that nobody has been told about */
	NTSTATUS read_error;

	struct delayed_work lazy;       /* writes what has changed */
	struct work_struct settle;      /* a cache or the last user is gone */
};

int gb_stream_init(void);
/* Before the drivers go: writes everything and ends all streams. */
void gb_stream_end_all(void);
void gb_stream_exit(void);

/* Protects the pointers of all files, and the users and caches of all streams. Nobody waits for a page with it. */
extern struct mutex gb_stream_lock;

/* One more user of the stream of a File object; makes it when there is none yet (*is_new). */
NTSTATUS gb_stream_attach(PVOID file, struct gb_stream **out, bool *is_new);
void gb_stream_detach(struct gb_stream *s);
/* No driver is there any more to say that its caches are over (nt_cache.c). */
void gb_cache_forget_all(struct gb_stream *s);
/* What is there, or NULL. The caller lets go of it with gb_stream_put(). */
struct gb_stream *gb_stream_get(const struct gb_section_pointers *at);
void gb_stream_put(struct gb_stream *s);
/* With gb_stream_lock: the last cache is gone, so the pages are written, and whoever waits for that is told. */
void gb_stream_settle_later(struct gb_stream *s);
/* Ends a stream that has no users. False when it has some. The driver can hear of the close of its file before this returns. */
bool gb_stream_end_now(struct gb_stream *s, bool close_at_once);

/* Another File object for requests of the kernel itself */
void gb_stream_change_file(struct gb_stream *s, PVOID file);
void gb_stream_set_size(struct gb_stream *s, loff_t size);
/* Something was written into a page. */
void gb_stream_is_dirty(struct gb_stream *s);
NTSTATUS gb_stream_flush(struct gb_stream *s, loff_t from, loff_t last);
/* Reads a page that the caller has locked. */
NTSTATUS gb_stream_read_page(struct gb_stream *s, struct folio *folio);

/* A file of Linux with the pages of a stream; it does not count as a user. An error as a pointer */
struct file *gb_stream_new_file(struct gb_stream *s, int flags, const struct file_operations *ops);
/* For sections: the file of Linux that stands for a File object of a driver. NULL when it has none */
struct file *gb_stream_file_of(PVOID file);
struct gb_stream *gb_stream_of_file(const struct file *file);
/* For sections that are larger than the file: the driver makes it larger. @size: what it has then */
NTSTATUS gb_stream_extend(struct gb_stream *s, u64 wanted, u64 *size);
/* Somebody uses the file as a program, if it is one of ours. */
void gb_stream_has_image(struct file *file);
/* Nobody does any more. False when somebody does */
bool gb_stream_forget_image(struct gb_stream *s);
/* The pages were wrong. A program that is started from now on does not get what was made of them. */
void gb_stream_has_new_data(struct gb_stream *s);

#endif
