// SPDX-License-Identifier: GPL-2.0-only
/* Initial process identity travels across fork/exec in a single-use file.
 * The creator resolves token handles and checks privileges in its own context.
 * Only a direct child can consume the file, before its first image notification.
 *
 * A creator may name another process as the parent (Appinfo does so for programs that run with more rights). As on
 * Windows 11 token, handles, jobs, priority and error mode are then those of that process, and only the environment,
 * the standard handles and the parameters come from the creator.
 *
 * On Windows the kernel completes a new process. Here the loader of the creator does, so it may open the child until
 * GB_HANDLE_OP_FINISH_CHILD, whatever the child's protection is.
 */
#include <linux/anon_inodes.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include "../include/glassbone_uapi.h"
#include "nt_child.h"
#include "nt_ob.h"
#include <linux/uaccess.h>
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_caller.h"

#define GB_PROCESS_CREATE_BREAKAWAY 0x01U
#define GB_PROCESS_CREATE_SESSION 0x80U

/* The win32k host supports one slot per bit of its session mask. A session
 * outlives its creator while any process or unconsumed creation holds it.
 * Host bootstrap processes have no slot until NT actually requests one.
 */
struct gb_child_session {
	refcount_t refs;
	u32 id;
};
static DEFINE_SPINLOCK(gb_session_lock);
static struct gb_child_session *sessions[BITS_PER_LONG];

void gb_child_session_get(struct gb_child_session *s)
{
	if (s)
		refcount_inc(&s->refs);
}

void gb_child_session_put(struct gb_child_session *s)
{
	unsigned long flags;

	if (!s || !refcount_dec_and_test(&s->refs))
		return;
	spin_lock_irqsave(&gb_session_lock, flags);
	sessions[s->id] = NULL;
	spin_unlock_irqrestore(&gb_session_lock, flags);
	kfree(s);
}

static struct gb_child_session *gb_session_acquire(u32 id, bool create)
{
	struct gb_child_session *s;
	unsigned long flags;

	if (!create) {
		spin_lock_irqsave(&gb_session_lock, flags);
		s = id < ARRAY_SIZE(sessions) ? sessions[id] : NULL;
		if (s && !refcount_inc_not_zero(&s->refs))
			s = NULL;
		spin_unlock_irqrestore(&gb_session_lock, flags);
		return s;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return NULL;
	refcount_set(&s->refs, 1);
	spin_lock_irqsave(&gb_session_lock, flags);
	for (id = 0; id < ARRAY_SIZE(sessions); id++)
		if (!sessions[id]) {
			s->id = id;
			sessions[id] = s;
			break;
		}
	spin_unlock_irqrestore(&gb_session_lock, flags);
	if (id == ARRAY_SIZE(sessions)) {
		kfree(s);
		return NULL;
	}
	return s;
}

struct gb_child_identity {
	struct pid *parent;
	PEPROCESS parent_process;
	struct gb_ob_inheritance *inheritance;
	struct gb_child_session *session;
	PVOID token;
	u64 maker;
	u32 sid;
	u8 protection;
	bool breakaway;
	atomic_t claimed;
};

static void gb_child_free(struct gb_child_identity *c)
{
	gb_ob_cancel_inheritance(c->inheritance);
	gb_child_session_put(c->session);
	if (c->token)
		gb_se_dereference_token(c->token);
	if (c->parent_process)
		gb_ps_dereference(c->parent_process);
	put_pid(c->parent);
	kfree(c);
}

static int gb_child_release(struct inode *inode, struct file *file)
{
	gb_child_free(file->private_data);
	return 0;
}

static const struct file_operations gb_child_ops = {
	.owner = THIS_MODULE,
	.release = gb_child_release,
};

struct file *gb_child_prepare(struct gb_handle_op *op)
{
	struct gb_child_identity *c;
	struct file *file;
	PEPROCESS proc = gb_ps_current_process(), from;
	bool create = op->options & GB_PROCESS_CREATE_SESSION;
	bool inherit = op->op == GB_HANDLE_OP_PREPARE_INHERIT;
	struct gb_child_inheritance request = { .token = op->handle };
	char name[GLASSBONE_MAX_WIN_PATH];

	op->nt_status = STATUS_ACCESS_DENIED;
	if (!proc || !gb_nt_registered_image(current, name, sizeof(name)))
		return NULL;
	if (proc != gb_ps_thread_process(gb_ps_current_thread()) || proc == gb_ps_system_process())
		return NULL;
	if (inherit) {
		op->nt_status = STATUS_ACCESS_VIOLATION;
		if (copy_from_user(&request, (void __user *)(uintptr_t)op->handle, sizeof(request)))
			return NULL;
		op->nt_status = STATUS_INVALID_PARAMETER;
		if (request.reserved)
			return NULL;
	}
	if (op->access && !gb_ps_valid_protection(op->access)) {
		op->nt_status = STATUS_INVALID_PARAMETER;
		return NULL;
	}
	if (create && !gb_se_single_privilege_check(10, gb_caller_mode())) {
		op->nt_status = STATUS_PRIVILEGE_NOT_HELD;
		return NULL;
	}
	op->nt_status = STATUS_INSUFFICIENT_RESOURCES;
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return NULL;
	c->parent = get_pid(task_tgid(current));
	c->maker = (u64)(uintptr_t)gb_ps_process_id(proc);
	op->nt_status = gb_ps_reference_parent((HANDLE)(uintptr_t)op->parent, &from);
	if (!NT_SUCCESS(op->nt_status))
		goto fail;
	c->parent_process = from;
	op->nt_status = STATUS_INSUFFICIENT_RESOURCES;
	c->protection = (u8)op->access;
	c->breakaway = op->options & GB_PROCESS_CREATE_BREAKAWAY;
	if (c->breakaway) {
		op->nt_status = gb_ps_job_check_breakaway(from);
		if (!NT_SUCCESS(op->nt_status))
			goto fail;
		op->nt_status = STATUS_INSUFFICIENT_RESOURCES;
	}
	if (create) {
		c->session = gb_session_acquire(0, true);
		if (!c->session)
			goto fail;
	}
	c->sid = create ? c->session->id : U32_MAX;
	op->nt_status = gb_se_prepare_child_token(from, (HANDLE)(uintptr_t)request.token,
						   &c->sid, &c->token);
	if (!NT_SUCCESS(op->nt_status))
		goto fail;
	if (c->sid > GB_PROC_SESSION_MASK) {
		op->nt_status = STATUS_INVALID_PARAMETER;
		goto fail;
	}
	if (!create) {
		c->session = gb_ps_get_child_session(from);
		if (c->session && c->session->id != c->sid) {
			gb_child_session_put(c->session);
			c->session = NULL;
		}
		if (!c->session)
			c->session = gb_session_acquire(c->sid, false);
	}
	if (inherit) {
		op->nt_status = gb_ob_capture_inheritance(from, request.handles, request.count,
							  &c->inheritance);
		if (!NT_SUCCESS(op->nt_status))
			goto fail;
	}
	file = anon_inode_getfile("[glassbone-child]", &gb_child_ops, c, O_RDONLY);
	if (!IS_ERR(file))
		return file;
	op->nt_status = STATUS_INSUFFICIENT_RESOURCES;
fail:
	gb_child_free(c);
	return NULL;
}

void gb_child_adopt(struct gb_handle_op *op)
{
	struct gb_child_identity *c;
	struct file *file;
	PEPROCESS proc;
	struct gb_ps_vm_target target;
	bool direct;
	char name[GLASSBONE_MAX_WIN_PATH];

	op->nt_status = STATUS_INVALID_HANDLE;
	if (op->handle > INT_MAX)
		return;
	file = fget((int)op->handle);
	if (!file)
		return;
	if (file->f_op != &gb_child_ops)
		goto done;
	c = file->private_data;
	rcu_read_lock();
	direct = task_tgid(rcu_dereference(current->real_parent)) == c->parent;
	rcu_read_unlock();
	op->nt_status = STATUS_ACCESS_DENIED;
	if (!direct || !thread_group_leader(current) ||
		gb_nt_registered_image(current, name, sizeof(name)) ||
		atomic_cmpxchg(&c->claimed, 0, 1))
		goto done;
	proc = gb_ps_current_process();
	op->nt_status = gb_ps_get_vm_target(proc, &target);
	if (!NT_SUCCESS(op->nt_status))
		goto done;
	gb_ps_put_vm_target(&target);
	op->nt_status = gb_ps_set_primary_token_session(proc, c->token, c->sid);
	if (NT_SUCCESS(op->nt_status) && c->inheritance) {
		op->nt_status = gb_ob_apply_inheritance(proc, c->inheritance, NULL);
		c->inheritance = NULL;
	}
	if (NT_SUCCESS(op->nt_status))
		op->nt_status = gb_ps_job_inherit(c->parent_process, proc, c->breakaway);
	if (NT_SUCCESS(op->nt_status)) {
		gb_ps_inherit_attributes(proc, c->parent_process);
		gb_ps_set_child_session(proc, c->session);
		WRITE_ONCE(gb_ps_process_attrs(proc)->maker, c->maker);
		gb_ps_set_protection(proc, c->protection);
		op->kind = c->sid;
		op->access = c->protection;
	}
done:
	fput(file);
}

void gb_child_finish(struct gb_handle_op *op)
{
	void __user *at = (void __user *)(uintptr_t)op->handle;
	struct gb_child_handles handles;

	op->nt_status = STATUS_ACCESS_VIOLATION;
	if (copy_from_user(&handles, at, sizeof(handles)))
		return;
	op->nt_status = gb_ps_finish_child(op->target_pid, &handles);
	if (!NT_SUCCESS(op->nt_status) || !copy_to_user(at, &handles, sizeof(handles)))
		return;
	gb_ob_close_handle((HANDLE)(uintptr_t)handles.process);
	gb_ob_close_handle((HANDLE)(uintptr_t)handles.thread);
	op->nt_status = STATUS_ACCESS_VIOLATION;
}
