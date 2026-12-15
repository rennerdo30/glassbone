/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * In-kernel NT 10.0 syscall executive & per-process handle table.
 */
#ifndef _GLASSBONE_NT_SYSCALL_H
#define _GLASSBONE_NT_SYSCALL_H

#include <linux/types.h>
#include "../include/glassbone_uapi.h"

struct gb_nt_process;
struct task_struct;
struct task_struct *gb_nt_inherit_parent(struct gb_nt_process *proc);

struct gb_boot_environment {
	u8 boot_id[16];
	u32 firmware;
	u32 reserved;
	u64 flags;
};

extern struct gb_boot_environment gb_boot_env;
void gb_nt_init_boot_environment(void);

struct gb_nt_process *gb_nt_process_create(void);
void gb_nt_process_destroy(struct gb_nt_process *proc);

int gb_nt_dispatch_syscall(struct gb_nt_process *proc,
			   struct gb_nt_syscall *req);

#endif /* _GLASSBONE_NT_SYSCALL_H */
