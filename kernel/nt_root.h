/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Paths on kernel threads. Since Linux 7 a kernel thread has an empty root and has to ask for the real one before it looks up a
 * name. Windows code runs on such threads a lot: window calls, system threads and work items of drivers.
 *
 *	gb_with_real_root()
 *		file = filp_open(path, flags, mode);
 *
 * No return, break or goto out of the block.
 */
#ifndef _GLASSBONE_NT_ROOT_H
#define _GLASSBONE_NT_ROOT_H

#include <linux/fs_struct.h>
#include <linux/sched.h>

#ifdef scoped_with_init_fs
static inline struct fs_struct *gb_take_real_root(void)
{
	return (current->flags & PF_KTHREAD) && current->fs != userspace_init_fs ? __override_init_fs() : NULL;
}

static inline void gb_return_root(struct fs_struct *before)
{
	if (before)
		__revert_init_fs(before);
}

#define gb_with_real_root() \
	for (struct { struct fs_struct *before; bool is_done; } _root = { gb_take_real_root(), false }; !_root.is_done; \
	     gb_return_root(_root.before), _root.is_done = true)
#else
#define gb_with_real_root()
#endif

#endif
