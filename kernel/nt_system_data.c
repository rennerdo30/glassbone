// SPDX-License-Identifier: GPL-2.0-only
/*
 * What every program gets from the system before it runs: the API set, the tables of characters, ntdll.dll.
 *
 * Windows makes sections of these once and shows them to each program. Here they are files of Linux that are opened or made once. The
 * loader gets a descriptor and maps it, so all programs share the pages, and nobody searches System32 for a name in the right case.
 */
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include "../include/glassbone_uapi.h"
#include "driver_host.h"
#include "nt_cm.h"
#include "nt_codepage.h"
#include "nt_dirindex.h"
#include "nt_section.h"
#include "nt_system_data.h"

#define TABLE_MOST   (16U << 20)
#define NAME_ROOM    64U
#define UTF8_PAGE    65001U /* has no file */
#define USUAL_PAGE   1252U
#define ALL_WRITERS  (F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)

struct kept_file {
	struct list_head node;
	u32 kind, number;
	struct file *file;
	u32 size;
};

static LIST_HEAD(kept);
static DEFINE_MUTEX(kept_lock);

/* A file below the folder of Windows, however its name is spelled there */
static struct file *open_below(const char *folder, const char *name)
{
	const char *windows = gb_cm_get_system_root();
	char spelled[NAME_ROOM];
	struct path dir;
	struct file *f;
	char *path;
	int rc;

	if (!windows)
		return ERR_PTR(-ENOENT);
	path = kasprintf(GFP_KERNEL, "%s/%s", windows, folder);
	if (!path)
		return ERR_PTR(-ENOMEM);
	rc = kern_path(path, LOOKUP_FOLLOW | LOOKUP_DIRECTORY, &dir);
	kfree(path);
	if (rc)
		return ERR_PTR(rc);
	if (gb_dirindex_find(&dir, name, strlen(name), spelled, sizeof(spelled), true) == GB_DIRINDEX_FOUND)
		name = spelled;
	f = file_open_root(&dir, name, O_RDONLY | O_LARGEFILE, 0);
	path_put(&dir);
	return f;
}

/* A file in memory that nobody can change any more */
static struct file *table_of(const void *bytes, size_t size)
{
	struct file *f = gb_sec_shmem_setup("glassbone-table", size), *readable;
	loff_t pos = 0;
	ssize_t done;

	if (IS_ERR(f))
		return f;
	while (pos < size) {
		done = kernel_write(f, bytes + pos, size - pos, &pos);
		if (done <= 0) {
			fput(f);
			return ERR_PTR(done ?: -ENOSPC);
		}
	}
	file_inode(f)->i_mode &= ~0222;
	SHMEM_I(file_inode(f))->seals = ALL_WRITERS;
	readable = dentry_open(&f->f_path, O_RDONLY | O_LARGEFILE, current_cred());
	fput(f);
	return readable;
}

static struct file *table_from(const char *name)
{
	struct file *source = open_below("System32", name), *f;
	loff_t size, pos = 0;
	void *bytes;

	if (IS_ERR(source))
		return source;
	size = i_size_read(file_inode(source));
	bytes = size > 0 && size <= TABLE_MOST ? kvmalloc(size, GFP_KERNEL) : NULL;
	if (bytes && kernel_read(source, bytes, size, &pos) == size)
		f = table_of(bytes, size);
	else
		f = ERR_PTR(bytes ? -EIO : -EINVAL);
	kvfree(bytes);
	fput(source);
	return f;
}

static const char *normal_form(u32 number)
{
	switch (number) {
	case 1:
		return "normnfc.nls";
	case 2:
		return "normnfd.nls";
	case 5:
		return "normnfkc.nls";
	case 6:
		return "normnfkd.nls";
	case 13:
		return "normidna.nls";
	default:
		return NULL;
	}
}

/*
 * The leap seconds that Windows knows, for programs that count the time with them. There was none since Windows can do that (2018).
 * The time service looks into this before anything else.
 */
static struct file *leap_seconds(void)
{
	struct {
		u8 enabled, pad[3];
		u32 count;
	} *known;
	struct file *f;

	known = kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!known)
		return ERR_PTR(-ENOMEM);
	known->enabled = 1;
	f = table_of(known, PAGE_SIZE);
	kfree(known);
	return f;
}

static struct file *make(u32 kind, u32 number)
{
	const char *name;
	char page[NAME_ROOM];
	const void *schema;
	u32 bytes;

	switch (kind) {
	case GB_SYSTEM_DATA_CODE_PAGE:
		snprintf(page, sizeof(page), "c_%u.nls", number);
		return table_from(page);
	case GB_SYSTEM_DATA_CASE:
		return table_from("l_intl.nls");
	case GB_SYSTEM_DATA_LOCALE:
		return table_from("locale.nls");
	case GB_SYSTEM_DATA_NORMAL_FORM:
		name = normal_form(number);
		return name ? table_from(name) : ERR_PTR(-ENOENT);
	case GB_SYSTEM_DATA_API_SET:
		schema = gb_host_get_apiset_schema();
		if (!schema && gb_cm_get_system_root() && !gb_host_load_apiset_schema(gb_cm_get_system_root()))
			schema = gb_host_get_apiset_schema();
		bytes = gb_host_apiset_schema_bytes();
		return schema && bytes ? table_of(schema, bytes) : ERR_PTR(-ENOENT);
	case GB_SYSTEM_DATA_NTDLL:
		return open_below("System32", "ntdll.dll");
	case GB_SYSTEM_DATA_NTDLL32:
		return open_below("SysWOW64", "ntdll.dll");
	case GB_SYSTEM_DATA_LEAP_SECONDS:
		return leap_seconds();
	default:
		return ERR_PTR(-EINVAL);
	}
}

static struct kept_file *find(u32 kind, u32 number)
{
	struct kept_file *k;
	struct file *f;

	list_for_each_entry(k, &kept, node)
		if (k->kind == kind && k->number == number)
			return k;
	f = make(kind, number);
	if (IS_ERR(f))
		return ERR_CAST(f);
	k = kzalloc(sizeof(*k), GFP_KERNEL);
	if (!k) {
		fput(f);
		return ERR_PTR(-ENOMEM);
	}
	k->kind = kind;
	k->number = number;
	k->file = f;
	k->size = (u32)min_t(loff_t, i_size_read(file_inode(f)), U32_MAX);
	list_add_tail(&k->node, &kept);
	return k;
}

long gb_system_data_ioctl(unsigned long arg)
{
	struct gb_system_data req;
	struct kept_file *k;
	struct file *f = NULL;
	int fd;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.kind == GB_SYSTEM_DATA_ANSI || req.kind == GB_SYSTEM_DATA_OEM) {
		req.number = req.kind == GB_SYSTEM_DATA_ANSI ? gb_ansi_code_page : gb_oem_code_page;
		req.number = req.number == UTF8_PAGE ? USUAL_PAGE : req.number;
		req.kind = GB_SYSTEM_DATA_CODE_PAGE;
	}
	mutex_lock(&kept_lock);
	k = find(req.kind, req.number);
	if (!IS_ERR(k)) {
		f = get_file(k->file);
		req.size = k->size;
	}
	mutex_unlock(&kept_lock);
	if (!f)
		return PTR_ERR(k);
	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0) {
		fput(f);
		return fd;
	}
	req.fd = fd;
	if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		put_unused_fd(fd);
		fput(f);
		return -EFAULT;
	}
	fd_install(fd, f);
	return 0;
}

void gb_system_data_exit(void)
{
	struct kept_file *k, *next;

	list_for_each_entry_safe(k, next, &kept, node) {
		list_del(&k->node);
		fput(k->file);
		kfree(k);
	}
}
