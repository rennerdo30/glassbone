// SPDX-License-Identifier: GPL-2.0-only
/*
 * The list of all links and other reparse points of a volume. NTFS keeps it in the hidden file \$Extend\$Reparse, sorted by the kind
 * of reparse point and the file's number, and programs read it like a folder (FileReparsePointInformation), then open what it names
 * by the number. Windows' setup does that before the first start, and tools that show where volumes are mounted.
 *
 * Linux has no such list, so it is made by going through all folders when somebody asks. That is rare, and folders are quick to go
 * through: only in those that have something unusual each file is looked at (nt_file_attrs.c).
 */
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>

#include "nt_file_attrs.h"
#include "nt_links.h"
#include "nt_lookup.h"
#include "nt_reparse_index.h"

#define TOP "\\Device\\HarddiskVolume1"

/* A name in a folder that has to be looked at */
struct found_name {
	struct list_head link;
	unsigned int type;
	char name[];
};

struct folder_scan {
	struct dir_context ctx;
	struct list_head names;
	bool is_unusual;
	bool is_out_of_memory;
	unsigned int seen;
};

/* A folder that is still to be gone through, with its name on the volume */
struct waiting_folder {
	struct list_head link;
	struct path path;
	char name[];
};

struct named_file {
	struct list_head link;
	u64 number;
	char name[];
};

struct index_walk {
	struct list_head folders;
	struct list_head names;
	struct gb_reparse_entry *list;
	u32 count, room;
};

/* The files of the last list */
static LIST_HEAD(known_files);
static DEFINE_MUTEX(known_lock);

static bool scan_name(struct dir_context *ctx, const char *name, int len, loff_t offset, u64 ino, unsigned int type)
{
	struct folder_scan *scan = container_of(ctx, struct folder_scan, ctx);
	struct found_name *found;

	scan->seen++;
	if ((len == 1 && name[0] == '.') || (len == 2 && name[0] == '.' && name[1] == '.'))
		return true;
	if (!scan->is_unusual && type != DT_DIR && type != DT_LNK && type != DT_UNKNOWN)
		return true;
	found = kmalloc(struct_size(found, name, len + 1), GFP_KERNEL);
	if (!found) {
		scan->is_out_of_memory = true;
		return false;
	}
	found->type = type;
	memcpy(found->name, name, len);
	found->name[len] = '\0';
	list_add_tail(&found->link, &scan->names);
	return true;
}

static bool add_folder(struct index_walk *walk, const struct path *path, const char *parent, const char *name)
{
	const size_t bytes = strlen(parent) + strlen(name) + 2;
	struct waiting_folder *folder = kmalloc(struct_size(folder, name, bytes), GFP_KERNEL);

	if (!folder)
		return false;
	folder->path = *path;
	path_get(&folder->path);
	snprintf(folder->name, bytes, "%s%s%s", parent, name[0] ? "\\" : "", name);
	list_add(&folder->link, &walk->folders);
	return true;
}

static bool add_entry(struct index_walk *walk, const struct path *path, u32 tag, const char *parent, const char *name)
{
	const size_t bytes = strlen(parent) + strlen(name) + 2;
	struct named_file *file = kmalloc(struct_size(file, name, bytes), GFP_KERNEL);

	if (!file)
		return false;
	if (walk->count == walk->room) {
		const u32 room = max(2 * walk->room, 64U);
		struct gb_reparse_entry *more = kvmalloc_array(room, sizeof(*more), GFP_KERNEL);

		if (!more) {
			kfree(file);
			return false;
		}
		if (walk->count)
			memcpy(more, walk->list, walk->count * sizeof(*more));
		kvfree(walk->list);
		walk->list = more;
		walk->room = room;
	}
	file->number = gb_file_number(&gb_volumes[0], path);
	snprintf(file->name, bytes, "%s\\%s", parent, name);
	list_add_tail(&file->link, &walk->names);
	walk->list[walk->count++] = (struct gb_reparse_entry){ .number = file->number, .tag = tag };
	return true;
}

/* What a name stands for: a folder to go through later, a reparse point, or nothing of interest */
static bool look_at(struct index_walk *walk, const struct waiting_folder *folder, const struct found_name *found)
{
	struct gb_file_view view;
	struct path path;
	bool good = true;

	if (gb_look_up_child(&folder->path, found->name, &path))
		return true; /* gone in the meantime */
	if (d_is_symlink(path.dentry)) {
		good = add_entry(walk, &path, GB_REPARSE_TAG_SYMLINK, folder->name, found->name);
	} else {
		gb_file_look(&path, &view);
		if (view.tag)
			good = add_entry(walk, &path, view.tag, folder->name, found->name);
		else if (d_is_dir(path.dentry))
			good = add_folder(walk, &path, folder->name, found->name);
	}
	path_put(&path);
	return good;
}

static NTSTATUS go_through(struct index_walk *walk, const struct waiting_folder *folder)
{
	struct folder_scan scan = { .ctx.actor = scan_name, .names = LIST_HEAD_INIT(scan.names) };
	struct found_name *found, *next;
	bool good = true;
	struct file *dir;
	unsigned int before;

	scan.is_unusual = gb_folder_has_unusual(&folder->path);
	dir = dentry_open(&folder->path, O_RDONLY | O_DIRECTORY, current_cred());
	if (IS_ERR(dir))
		return STATUS_SUCCESS; /* what cannot be read is left out */
	do {
		before = scan.seen;
	} while (iterate_dir(dir, &scan.ctx) >= 0 && scan.seen != before);
	fput(dir);
	list_for_each_entry_safe(found, next, &scan.names, link) {
		good = good && look_at(walk, folder, found);
		kfree(found);
	}
	return good && !scan.is_out_of_memory ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static int in_order(const void *a, const void *b)
{
	const struct gb_reparse_entry *x = a, *y = b;

	if (x->tag != y->tag)
		return x->tag < y->tag ? -1 : 1;
	return x->number == y->number ? 0 : x->number < y->number ? -1 : 1;
}

static void free_names(struct list_head *names)
{
	struct named_file *file, *next;

	list_for_each_entry_safe(file, next, names, link)
		kfree(file);
	INIT_LIST_HEAD(names);
}

NTSTATUS gb_reparse_index_make(struct gb_reparse_entry **list, u32 *count)
{
	struct index_walk walk = { .folders = LIST_HEAD_INIT(walk.folders), .names = LIST_HEAD_INIT(walk.names) };
	struct waiting_folder *folder;
	struct gb_place top;
	NTSTATUS st = gb_place_find(NULL, TOP "\\", GB_PLACE_ANY, &top);

	if (!NT_SUCCESS(st))
		return st;
	if (!add_folder(&walk, &top.file, TOP, ""))
		st = STATUS_INSUFFICIENT_RESOURCES;
	while ((folder = list_first_entry_or_null(&walk.folders, struct waiting_folder, link)) != NULL) {
		list_del(&folder->link);
		if (NT_SUCCESS(st))
			st = fatal_signal_pending(current) ? STATUS_CANCELLED : go_through(&walk, folder);
		path_put(&folder->path);
		kfree(folder);
		cond_resched();
	}
	gb_place_put(&top);
	if (!NT_SUCCESS(st)) {
		free_names(&walk.names);
		kvfree(walk.list);
		return st;
	}
	if (walk.count > 1)
		sort(walk.list, walk.count, sizeof(*walk.list), in_order, NULL);
	mutex_lock(&known_lock);
	free_names(&known_files);
	list_splice(&walk.names, &known_files);
	mutex_unlock(&known_lock);
	*list = walk.list;
	*count = walk.count;
	return STATUS_SUCCESS;
}

char *gb_reparse_index_name(u64 number)
{
	const struct named_file *file;
	char *name = NULL;

	mutex_lock(&known_lock);
	list_for_each_entry(file, &known_files, link) {
		if (file->number == number) {
			name = kstrdup(file->name, GFP_KERNEL);
			break;
		}
	}
	mutex_unlock(&known_lock);
	return name;
}

void gb_reparse_index_forget(void)
{
	mutex_lock(&known_lock);
	free_names(&known_files);
	mutex_unlock(&known_lock);
}
