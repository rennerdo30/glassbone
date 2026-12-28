// SPDX-License-Identifier: GPL-2.0-only
/*
 * Junctions and symbolic links: what their data says, and where a path through them leads.
 *
 * Data: [MS-FSCC] 2.1.2.4 (symbolic link) and 2.1.2.5 (mount point). Everything else measured on Windows 11 x64
 * (samples/file_links): a name without \??\ in front cannot be followed, but it can be set.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "nt_links.h"
#include "nt_volume.h"

#define GB_LINK_RELATIVE 1U

struct gb_link_names {
	u16 target, target_size; /* in bytes, from the start of the text */
	u16 shown, shown_size;   /* what to show to people */
};

const WCHAR *gb_link_name(const struct gb_reparse_header *data, u32 size, u32 *chars, bool *relative)
{
	const bool symbolic = data->tag == GB_REPARSE_TAG_SYMLINK;
	const u32 text = sizeof(*data) + sizeof(struct gb_link_names) + (symbolic ? sizeof(u32) : 0);
	const struct gb_link_names *names = (const void *)(data + 1);

	if (size < text || !gb_link_is_tag(data->tag))
		return NULL;
	if (names->target_size > size - text || names->target > size - text - names->target_size ||
	    names->shown_size > size - text || names->shown > size - text - names->shown_size ||
	    (names->target | names->target_size) % sizeof(WCHAR))
		return NULL;
	*relative = symbolic && *(const u32 *)(names + 1) & GB_LINK_RELATIVE;
	*chars = names->target_size / sizeof(WCHAR);
	return (const WCHAR *)((const u8 *)data + text + names->target);
}

/* Goes from the folder in @out, which is @root characters long at least, along @name. */
static bool walk(char *out, size_t cap, size_t root, const char *name)
{
	size_t len = strlen(out);

	while (*name) {
		size_t n = strcspn(name, "\\/");

		if (n == 2 && !strncmp(name, "..", 2)) {
			while (len > root && out[--len] != '\\')
				;
		} else if (n && !(n == 1 && *name == '.')) {
			if (len + 1 + n >= cap)
				return false;
			out[len++] = '\\';
			memcpy(out + len, name, n);
			len += n;
		}
		out[len] = '\0';
		name += n + (name[n] != '\0');
	}
	return true;
}

NTSTATUS gb_link_follow(const char *path, size_t end, const char *target, bool relative, char *out, size_t cap)
{
	const char *behind = path + end, *rest;
	size_t root, len;

	if (relative) {
		if (!gb_volume_of_path(path, &rest) || end >= cap)
			return STATUS_OBJECT_NAME_INVALID;
		root = rest - path;
		len = root;
		if (*target != '\\') { /* from the folder that the link is in */
			for (len = end; len > root && path[len - 1] != '\\'; len--)
				;
			while (len > root && path[len - 1] == '\\')
				len--;
		}
		memcpy(out, path, len);
		out[len] = '\0';
		if (!walk(out, cap, root, target))
			return STATUS_OBJECT_NAME_INVALID;
		len = strlen(out);
		if (len == root && !*behind)
			behind = "\\";
	} else {
		if (strncmp(target, "\\??\\", 4) || strscpy(out, target, cap) < 0)
			return STATUS_OBJECT_NAME_INVALID;
		len = strlen(out);
		while (*behind == '\\' && len && out[len - 1] == '\\')
			len--;
	}
	return strscpy(out + len, behind, cap - len) < 0 ? STATUS_OBJECT_NAME_INVALID : STATUS_SUCCESS;
}
