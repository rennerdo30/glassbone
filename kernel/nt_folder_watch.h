/* SPDX-License-Identifier: GPL-2.0-only */
/* Programs that wait for changes in a folder (nt_folder_watch.c) */
#ifndef _GLASSBONE_NT_FOLDER_WATCH_H
#define _GLASSBONE_NT_FOLDER_WATCH_H

#include <linux/list.h>
#include <linux/types.h>
#include "nt_abi.h"

struct inode;
struct mm_struct;
struct path;
struct task_struct;

/* What a program wants to hear about, FILE_NOTIFY_CHANGE_* */
#define GB_CHANGE_FILE_NAME   0x001U
#define GB_CHANGE_FOLDER_NAME 0x002U
#define GB_CHANGE_ATTRIBUTES  0x004U
#define GB_CHANGE_SIZE        0x008U
#define GB_CHANGE_WRITTEN     0x010U
#define GB_CHANGE_ACCESSED    0x020U
#define GB_CHANGE_CREATED     0x040U
#define GB_CHANGE_EA          0x080U
#define GB_CHANGE_SECURITY    0x100U
#define GB_CHANGE_ALL         0xfffU

/* How the changes are told, DIRECTORY_NOTIFY_INFORMATION_CLASS */
enum gb_change_form { GB_CHANGE_FORM_NAME = 1, GB_CHANGE_FORM_EXTENDED, GB_CHANGE_FORM_FULL };

/* What the longer forms tell of a file besides its name */
struct gb_change_details {
	u64 created, written, changed, accessed;
	u64 allocated, size, id, folder_id;
	u32 attributes, tag;
};

/* The question of a program. It waits until something changes. */
struct gb_folder_request {
	struct list_head node, changes;
	struct mm_struct *mm;
	struct task_struct *task;
	u64 buffer;
	u32 room;
	u32 used;
	enum gb_change_form form;
	NTSTATUS status;
	/* Ends the wait, exactly once. May sleep. */
	void (*done)(struct gb_folder_request *r, NTSTATUS st, u64 info);
};

struct gb_folder_watch;

/*
 * Asks what changed. The first question of a handle makes the watch and decides for all of them what it is about.
 * STATUS_PENDING: `done` follows, and may already have been called. Else the question was refused.
 */
NTSTATUS gb_folder_watch_ask(struct gb_folder_watch **watch, const struct path *folder, u32 filter, bool below,
			     struct gb_folder_request *r);
unsigned int gb_folder_watch_cancel(struct gb_folder_watch *watch, bool (*match)(struct gb_folder_request *r, void *arg),
				    void *arg);
/* The last handle of the folder is gone. */
void gb_folder_watch_close(struct gb_folder_watch *watch);
void gb_folder_watch_exit(void);

/*
 * What the calling thread does to files means something else for Windows than for Linux, or nothing (`means` is 0):
 * between these two, changes of a file's content or attributes are of the kinds in `means`.
 */
struct gb_folder_meaning {
	struct list_head node;
	struct task_struct *task;
	u32 means;
};

void gb_folder_meaning_begin(struct gb_folder_meaning *m, u32 means);
void gb_folder_meaning_end(struct gb_folder_meaning *m);

/* Something changed that Linux does not tell, or not precisely: of a file, or the file is about to be replaced. */
void gb_folder_file_changed(const struct path *file, u32 kinds);
void gb_folder_file_replaced(struct dentry *folder, struct dentry *victim);
/* A folder is gone, or will be when its last handle is closed: nobody waits for its changes any more. */
void gb_folder_removed(struct inode *folder);

/* nt_file.c */
void gb_file_change_details(const struct path *file, struct gb_change_details *d);

#endif /* _GLASSBONE_NT_FOLDER_WATCH_H */
