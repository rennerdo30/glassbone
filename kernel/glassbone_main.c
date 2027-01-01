// SPDX-License-Identifier: GPL-2.0-only
/*
 * Glassbone Linux Kernel Module entry point and /dev/glassbone interface.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/kthread.h>
#include <linux/file.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/capability.h>
#include <linux/mutex.h>

#include "../include/glassbone_uapi.h"
#include "driver_host.h"
#include "nt_wmi.h"
#include "nt_disk.h"
#include "nt_netcard.h"
#include "nt_power_settings.h"
#include "nt_sound.h"
#include "nt_pcw.h"
#include "nt_exports.h"
#include "win_fpu.h"
#include "nt_ob.h"
#include "nt_child.h"
#include "nt_se.h"
#include "nt_pause.h"
#include "nt_ps.h"
#include "nt_ke.h"
#include "nt_services.h"
#include "nt_section.h"
#include "nt_file.h"
#include "nt_image.h"
#include "nt_lookup.h"
#include "nt_codepage.h"
#include "nt_system_data.h"
#include "nt_system_info.h"
#include "nt_locale.h"
#include "nt_secure.h"
#include "nt_time_zone.h"
#include "nt_nls.h"
#include "nt_cm.h"
#include "nt_input.h"
#include "nt_volume.h"
#include "nt_audio.h"
#include "nt_battery.h"
#include "nt_gamepad.h"
#include "nt_condrv.h"
#include "nt_iocp.h"
#include "nt_shutdown.h"
#include "nt_wddm.h"
#include "nt_win32k_exports.h"

bool gb_trace_session;
module_param_named(trace_session, gb_trace_session, bool, 0600);
MODULE_PARM_DESC(trace_session, "Trace NT process startup, GUI conversion and missing port names");

bool gb_trace_nt;
module_param_named(trace_nt, gb_trace_nt, bool, 0644);
MODULE_PARM_DESC(trace_nt, "Log Ring-0 NT driver IAT lookups and key NT kernel API calls");

static long gb_ioctl_load(unsigned long arg)
{
	struct gb_load_driver req;
	u8 *raw;
	int rc;

	if (!capable(CAP_SYS_MODULE))
		return -EPERM;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.name[GLASSBONE_MAX_NAME - 1] = '\0';
	if (req.name[0] == '\0' || req.image_size == 0 ||
	    req.image_size > GLASSBONE_MAX_IMAGE_SZ || req.image_ptr == 0)
		return -EINVAL;

	raw = vmalloc(req.image_size);
	if (!raw)
		return -ENOMEM;

	if (copy_from_user(raw, (void __user *)(uintptr_t)req.image_ptr, req.image_size)) {
		vfree(raw);
		return -EFAULT;
	}

	rc = gb_host_load_driver(req.name, raw, req.image_size, &req);
	vfree(raw);

	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;

	return rc;
}

/* GLASSBONE_IOC_LOAD_IMAGE_SET: copy the set into the kernel, load it, report back. */
static long gb_ioctl_load_image_set(unsigned long arg)
{
	struct gb_load_image_set req;
	struct gb_image_set_entry *entries = NULL;
	struct gb_image_alias *aliases = NULL;
	char *report = NULL;
	u32 i, loaded = 0;
	long rc;

	if (!capable(CAP_SYS_MODULE))
		return -EPERM;
	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	if (req.entry_count == 0 || req.entry_count > GLASSBONE_MAX_IMAGE_SET ||
	    req.alias_count > GLASSBONE_MAX_IMAGE_ALIASES ||
	    req.report_len > GLASSBONE_MAX_IMAGE_REPORT)
		return -EINVAL;

	entries = kvcalloc(req.entry_count, sizeof(*entries), GFP_KERNEL);
	aliases = kvcalloc(req.alias_count ? req.alias_count : 1, sizeof(*aliases), GFP_KERNEL);
	report = req.report_len ? kvzalloc(req.report_len, GFP_KERNEL) : NULL;
	rc = -ENOMEM;
	if (!entries || !aliases || (req.report_len && !report))
		goto out;
	rc = -EFAULT;
	if (copy_from_user(entries, (void __user *)(uintptr_t)req.entries_ptr,
			   (size_t)req.entry_count * sizeof(*entries)) ||
	    (req.alias_count &&
	     copy_from_user(aliases, (void __user *)(uintptr_t)req.aliases_ptr,
			    (size_t)req.alias_count * sizeof(*aliases))))
		goto out;
	for (i = 0; i < req.alias_count; i++) {
		aliases[i].from[GLASSBONE_MAX_NAME - 1] = '\0';
		aliases[i].to[GLASSBONE_MAX_NAME - 1] = '\0';
	}
	/* Replace each user pointer with a kernel copy of the image. */
	for (loaded = 0; loaded < req.entry_count; loaded++) {
		struct gb_image_set_entry *e = &entries[loaded];
		void __user *src = (void __user *)(uintptr_t)e->image_ptr;
		u8 *raw;

		e->name[GLASSBONE_MAX_NAME - 1] = '\0';
		rc = -EINVAL;
		if (e->name[0] == '\0' || e->image_size == 0 ||
		    e->image_size > GLASSBONE_MAX_IMAGE_SZ || !src)
			goto out;
		rc = -ENOMEM;
		raw = vmalloc(e->image_size);
		if (!raw)
			goto out;
		e->image_ptr = (u64)(uintptr_t)raw;
		rc = -EFAULT;
		if (copy_from_user(raw, src, e->image_size)) {
			loaded++;
			goto out;
		}
	}

	rc = gb_host_load_image_set(&req, entries, aliases, report);
	gb_pcw_start();

	/* The images are mapped now; drop the raw copies (user pointers are not echoed). */
	for (i = 0; i < req.entry_count; i++) {
		vfree((void *)(uintptr_t)entries[i].image_ptr);
		entries[i].image_ptr = 0;
	}
	loaded = 0;
	if ((req.report_used &&
	     copy_to_user((void __user *)(uintptr_t)req.report_ptr, report, req.report_used)) ||
	    copy_to_user((void __user *)(uintptr_t)req.entries_ptr, entries,
			 (size_t)req.entry_count * sizeof(*entries)) ||
	    copy_to_user((void __user *)arg, &req, sizeof(req)))
		rc = rc ? rc : -EFAULT;
out:
	if (entries) {
		for (i = 0; i < loaded && i < req.entry_count; i++)
			vfree((void *)(uintptr_t)entries[i].image_ptr);
	}
	kvfree(entries);
	kvfree(aliases);
	kvfree(report);
	return rc;
}

static long gb_ioctl_unload(unsigned long arg)
{
	struct gb_unload_driver req;

	if (!capable(CAP_SYS_MODULE))
		return -EPERM;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.name[GLASSBONE_MAX_NAME - 1] = '\0';
	if (req.name[0] == '\0')
		return -EINVAL;

	return gb_host_unload_driver(req.name);
}

#define GB_MOST_DRIVERS_LISTED 1024U

static long gb_ioctl_list(unsigned long arg)
{
	struct gb_list_drivers req;
	struct gb_driver_info *drivers = NULL;
	u32 room, i;
	int rc = 0;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	room = min_t(u32, req.count, GB_MOST_DRIVERS_LISTED);
	if (room) {
		drivers = kvcalloc(room, sizeof(*drivers), GFP_KERNEL);
		if (!drivers)
			return -ENOMEM;
	}
	req.count = gb_host_list_drivers(drivers, room);
	room = min(room, req.count);
	for (i = 0; i < room && !capable(CAP_SYS_ADMIN); i++) {
		drivers[i].image_base = 0;
		drivers[i].entry_point = 0;
	}
	if (copy_to_user(u64_to_user_ptr(req.drivers_ptr), drivers, room * sizeof(*drivers)) ||
	    copy_to_user((void __user *)arg, &req, sizeof(req)))
		rc = -EFAULT;
	kvfree(drivers);
	return rc;
}

static long gb_ioctl_device(struct file *filp, unsigned long arg)
{
	struct gb_device_ioctl req;
	void *in_buf = NULL;
	void *out_buf = NULL;
	bool direct;
	int rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	req.device_name[GLASSBONE_MAX_NAME - 1] = '\0';
	if (req.device_name[0] == '\0' ||
	    req.in_len > GLASSBONE_MAX_IOCTL_BUF ||
	    req.out_len > GLASSBONE_MAX_IOCTL_BUF)
		return -EINVAL;

	if (req.in_len > 0) {
		if (!req.in_ptr)
			return -EINVAL;
		in_buf = kzalloc(req.in_len, GFP_KERNEL);
		if (!in_buf)
			return -ENOMEM;
		if (copy_from_user(in_buf, (void __user *)(uintptr_t)req.in_ptr, req.in_len)) {
			rc = -EFAULT;
			goto out;
		}
	}

	if (req.out_len > 0) {
		if (!req.out_ptr) {
			rc = -EINVAL;
			goto out;
		}
		out_buf = kzalloc(req.out_len, GFP_KERNEL);
		if (!out_buf) {
			rc = -ENOMEM;
			goto out;
		}
	}

	rc = gb_host_device_ioctl(filp, &req, in_buf, out_buf, &direct);
	if (!rc && out_buf && !direct && req.bytes_returned > 0) {
		if (req.bytes_returned > req.out_len)
			req.bytes_returned = req.out_len;
		if (copy_to_user((void __user *)(uintptr_t)req.out_ptr,
				 out_buf, req.bytes_returned))
			rc = -EFAULT;
	}
	if (!rc && copy_to_user((void __user *)arg, &req, sizeof(req)))
		rc = -EFAULT;

out:
	kfree(out_buf);
	kfree(in_buf);
	return rc;
}

static int gb_dev_open(struct inode *inode, struct file *filp)
{
	(void)inode;
	return gb_screen_viewer_open(filp);
}

static int gb_dev_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	gb_screen_viewer_release(filp);
	gb_sound_release(filp);
	gb_input_release(filp);
	gb_nt_unregister_process(filp, 0);
	gb_host_release_files(filp);
	return 0;
}

static long gb_ioctl_register_image(struct file *filp, unsigned long arg, bool guarded)
{
	struct gb_register_image_guarded __user *user = (void __user *)arg;
	struct gb_register_image_guarded req = { };

	if (copy_from_user(&req, user, guarded ? sizeof(req) : sizeof(req.image)))
		return -EFAULT;
	if (req.cookie)
		return -EINVAL;
	return gb_nt_register_image(filp, &req.image, guarded ? &user->cookie : NULL);
}

static long gb_ioctl_release_image(struct file *filp, unsigned long arg)
{
	struct gb_release_image req;

	if (copy_from_user(&req, (const void __user *)arg, sizeof(req)))
		return -EFAULT;
	return gb_nt_release_image(filp, &req);
}

static long gb_ioctl_register_process(struct file *filp, unsigned long arg, bool initial)
{
	struct gb_register_start *start;
	struct gb_register_process *req;
	struct gb_register_image *images = NULL;
	u64 cookie = 0;
	u32 i;
	int rc;

	start = kzalloc(sizeof(*start), GFP_KERNEL);
	if (!start)
		return -ENOMEM;
	req = &start->process;
	if (copy_from_user(start, (void __user *)arg, initial ? sizeof(*start) : sizeof(*req))) {
		rc = -EFAULT;
		goto out;
	}
	if (start->flags || start->image_count > 1024 ||
	    (!!start->images != !!start->image_count)) {
		rc = -EINVAL;
		goto out;
	}
	if (start->image_count) {
		if (!IS_ENABLED(CONFIG_MMU_NOTIFIER)) {
			rc = -EOPNOTSUPP;
			goto out;
		}
		images = vmemdup_user(u64_to_user_ptr(start->images),
				      array_size(start->image_count, sizeof(*images)));
		if (IS_ERR(images)) {
			rc = PTR_ERR(images);
			images = NULL;
			goto out;
		}
	}
	req->image_path[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	req->command_line[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	if (req->flags & GB_PROC_FLAG_START_SUSPENDED) {
		u32 sid = (req->flags >> GB_PROC_SESSION_SHIFT) & GB_PROC_SESSION_MASK;

		char image[GLASSBONE_MAX_WIN_PATH];

		if (gb_nt_registered_image(current, image, sizeof(image))) {
			rc = -EALREADY;
			goto out;
		}
		if (sid != gb_ps_process_session_id(gb_ps_current_process())) {
			rc = -EPERM;
			goto out;
		}
	}
	rc = gb_nt_register_process(filp, req, &cookie);
	if (rc)
		goto out;
	for (i = 0; i < start->image_count; ++i) {
		rc = gb_nt_register_image(filp, &images[i], NULL);
		if (rc) {
			gb_nt_unregister_process(filp, cookie);
			goto out;
		}
	}
	if (req->flags & GB_PROC_FLAG_START_SUSPENDED) {
		PETHREAD t = gb_ps_reference_thread_of_task(current);
		NTSTATUS status = t ? gb_ps_arm_start_suspended(t) : STATUS_INSUFFICIENT_RESOURCES;

		if (NT_SUCCESS(status))
			status = gb_ps_wait_for_start(t);
		if (unlikely(gb_trace_session) && NT_SUCCESS(status)) {
			PEPROCESS proc = gb_ps_current_process();
			u64 gdi = 0;
			int view = !req->peb_addr || get_user(gdi,
				(u64 __user *)(uintptr_t)(req->peb_addr + 0xf8)) ? -1 : !!gdi;

			pr_info("glassbone[session]: resume pid=%d cid=%u sid=%u w32p=%u callout=%u gdi=%d\n",
				task_tgid_vnr(current), (u32)(uintptr_t)gb_ps_process_id(proc),
				gb_ps_process_session_id(proc),
				!!READ_ONCE(*(PVOID *)gb_ps_field(proc, gb_ps_layout.eprocess_win32_process)),
				gb_ps_process_w32_callout_done(proc), view);
		}
		if (t)
			gb_ps_dereference(t);
		if (!NT_SUCCESS(status)) {
			/* A program that was ended before it began is cleaned up like all others, when its
			 * memory goes. Doing it here means to wait for win32k, which waits for this thread.
			 */
			if (!fatal_signal_pending(current))
				gb_nt_unregister_process(filp, cookie);
			rc = -EINTR;
		}
	}
out:
	kvfree(images);
	kfree(start);
	return rc;
}

static long gb_ioctl_handle(unsigned long arg)
{
	struct gb_handle_op op;
	int rc;

	if (copy_from_user(&op, (void __user *)arg, sizeof(op)))
		return -EFAULT;
	if (op.op == GB_HANDLE_OP_PREPARE_CHILD || op.op == GB_HANDLE_OP_PREPARE_INHERIT) {
		struct file *ticket = gb_child_prepare(&op);

		if (ticket) {
			int fd = get_unused_fd_flags(O_CLOEXEC);

			if (fd < 0) {
				fput(ticket);
				return fd;
			}
			op.handle = fd;
			if (copy_to_user((void __user *)arg, &op, sizeof(op))) {
				put_unused_fd(fd);
				fput(ticket);
				return -EFAULT;
			}
			fd_install(fd, ticket);
			return 0;
		}
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_REGISTER_THREAD ||
		   op.op == GB_HANDLE_OP_WAIT_RUNDOWN) {
		if (op.source_pid || op.target_pid || op.options || op.attributes ||
		    op.access || (op.op == GB_HANDLE_OP_WAIT_RUNDOWN && op.handle))
			op.nt_status = STATUS_INVALID_PARAMETER;
		else if (op.op == GB_HANDLE_OP_REGISTER_THREAD)
			op.nt_status = gb_ps_register_user_thread(op.handle);
		else
			op.nt_status = gb_ps_wait_for_rundown();
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_REGISTER_FRAME || op.op == GB_HANDLE_OP_PAUSE) {
		op.nt_status = op.op == GB_HANDLE_OP_PAUSE ? gb_pause_here(op.handle, &op.kind) :
							     gb_pause_register(op.handle);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_FIRST_CONTEXT) {
		op.nt_status = gb_pause_first_context(op.handle);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_AWAIT_START) {
		op.nt_status = gb_ps_await_start((HANDLE)(uintptr_t)op.handle);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_HOST_FILE) {
		HANDLE h = NULL;

		op.nt_status = gb_file_of_host((int)op.options, &h);
		op.handle = (u64)(uintptr_t)h;
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_TAKE_TEB) {
		op.handle = gb_ps_take_teb();
		op.nt_status = STATUS_SUCCESS;
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_SYSTEM_PROCESS) {
		op.nt_status = op.options > 1 ? STATUS_INVALID_PARAMETER :
			gb_se_bootstrap_system_process(op.kind, op.options != 0);
		if (NT_SUCCESS(op.nt_status) && op.options) {
			gb_ps_set_protection(gb_ps_current_process(), GB_PS_PROTECTED_WINTCB_LIGHT);
			op.access = GB_PS_PROTECTED_WINTCB_LIGHT;
		}
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_JOIN_USER) {
		op.nt_status = gb_se_join_user(op.kind, op.handle, op.options, &op.access);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_ADOPT_CHILD) {
		gb_child_adopt(&op);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_FINISH_CHILD) {
		gb_child_finish(&op);
		rc = 0;
	} else if (op.op == GB_HANDLE_OP_CLOSE) {
		op.nt_status = gb_svc_NtClose(&op.handle);
		rc = 0;
	} else {
		rc = -EINVAL;
	}
	if (rc)
		return rc;
	if (copy_to_user((void __user *)arg, &op, sizeof(op)))
		return -EFAULT;
	return 0;
}

static long gb_ioctl_boot(unsigned long arg)
{
	struct gb_boot *req;
	long rc = 0;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	if (copy_from_user(req, (void __user *)arg, sizeof(*req)))
		rc = -EFAULT;
	/* Booting needs privilege; an empty system root only asks what was booted */
	else if (req->system_root[0] && !capable(CAP_SYS_ADMIN))
		rc = -EPERM;
	else if (gb_cm_boot(req))
		rc = -EIO;
	else if (copy_to_user((void __user *)arg, req, sizeof(*req)))
		rc = -EFAULT;
	if (!rc && req->system_root[0] && NT_SUCCESS(req->nt_status)) {
		gb_power_say_states();
		gb_wmi_start();
		gb_netcards_start();
		gb_disks_start();
		gb_gamepads_start();
		gb_windows_started();
	}
	kfree(req);
	return rc;
}

static long gb_ioctl_service_lookup(unsigned long arg)
{
	struct gb_service_lookup req;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	gb_service_lookup_ioctl(&req);
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long gb_ioctl_service_call(unsigned long arg)
{
	struct gb_service_call req;
	int rc;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	gb_pause_in_service(true);
	rc = gb_service_call_ioctl(&req);
	gb_pause_in_service(false);
	if (rc)
		return rc;
	if (req.again) /* Linux handles the signal and comes back */
		return put_user(1, &((struct gb_service_call __user *)arg)->again) ? -EFAULT : -ERESTARTNOINTR;
	req.user_apc = gb_ke_user_apc_due();
	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long gb_ioctl_user_apc(unsigned long arg)
{
	struct gb_user_apc req;
	int rc;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	rc = gb_user_apc_ioctl(&req);
	if (rc)
		return rc;
	return copy_to_user((void __user *)arg, &req, sizeof(req)) ? -EFAULT : 0;
}

static long gb_ioctl_w32_syscall(unsigned long arg)
{
	struct gb_w32_syscall req;
	int rc;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	rc = gb_w32_syscall_ioctl(&req);
	if (rc)
		return rc;
	req.user_apc = gb_ke_user_apc_due();
	if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		if (req.cb_state == GB_W32_STATUS_CALLBACK)
			gb_w32_callback_undelivered(req.cb_token);
		return -EFAULT;
	}
	return 0;
}

static long gb_ioctl_w32_callback_return(unsigned long arg)
{
	struct gb_w32_callback_return req;
	int rc;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;
	rc = gb_w32_callback_return_ioctl(&req);
	if (rc)
		return rc;
	req.user_apc = gb_ke_user_apc_due();
	if (copy_to_user((void __user *)arg, &req, sizeof(req))) {
		if (req.cb_state == GB_W32_STATUS_CALLBACK)
			gb_w32_callback_undelivered(req.cb_token);
		return -EFAULT;
	}
	return 0;
}

static long gb_ioctl_get_fb_info(unsigned long arg)
{
	struct gb_fb_info info;

	gb_nt_boot_fb_info(&info);
	info.dpi = gb_wddm_monitor_dpi();
	info.locks = gb_input_locks();
	if (copy_to_user((void __user *)arg, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static long gb_ioctl_set_disk(unsigned long arg)
{
	struct gb_disk_info info;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
		return -EFAULT;
	return gb_disk_set(&info, u64_to_user_ptr(info.partition_list));
}

static long gb_ioctl_set_screen_size(unsigned long arg)
{
	struct gb_screen_size size;

	if (copy_from_user(&size, (void __user *)arg, sizeof(size)))
		return -EFAULT;
	if (!size.width || !size.height)
		return -EINVAL;
	gb_wddm_connect_monitor(&size);
	return 0;
}

static int gb_dev_mmap(struct file *filp, struct vm_area_struct *vma)
{
	(void)filp;
	if (vma->vm_pgoff == GB_MMAP_KUSER_SHARED_DATA >> PAGE_SHIFT)
		return gb_kuser_mmap(vma);
	return gb_nt_boot_fb_mmap(vma);
}

static long gb_ioctl_inject_input(struct file *filp, unsigned long arg)
{
	struct gb_input_event ev;
	int rc;

	if (copy_from_user(&ev, (const void __user *)arg, sizeof(ev)))
		return -EFAULT;
	rc = gb_input_inject(&ev, filp);
	if (rc)
		return rc;
	if (copy_to_user((void __user *)arg, &ev, sizeof(ev)))
		return -EFAULT;
	return 0;
}

static long gb_dev_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	switch (cmd) {
	case GLASSBONE_IOC_LOAD_DRIVER:
		return gb_ioctl_load(arg);
	case GLASSBONE_IOC_UNLOAD_DRIVER:
		return gb_ioctl_unload(arg);
	case GLASSBONE_IOC_LIST_DRIVERS:
		return gb_ioctl_list(arg);
	case GLASSBONE_IOC_DEVICE_IOCTL:
		return gb_ioctl_device(filp, arg);
	case GLASSBONE_IOC_REGISTER_PROCESS:
		return gb_ioctl_register_process(filp, arg, false);
	case GLASSBONE_IOC_REGISTER_START:
		return gb_ioctl_register_process(filp, arg, true);
	case GLASSBONE_IOC_REGISTER_IMAGE:
		return gb_ioctl_register_image(filp, arg, false);
	case GLASSBONE_IOC_REGISTER_IMAGE_GUARDED:
		return gb_ioctl_register_image(filp, arg, true);
	case GLASSBONE_IOC_RELEASE_IMAGE:
		return gb_ioctl_release_image(filp, arg);
	case GLASSBONE_IOC_LOAD_IMAGE_SET:
		return gb_ioctl_load_image_set(arg);
	case GLASSBONE_IOC_WORKER_START:
		return gb_iocp_worker_start(arg);
	case GLASSBONE_IOC_SYSTEM_DATA:
		return gb_system_data_ioctl(arg);
	case GLASSBONE_IOC_IMAGE_LAYOUT:
		return gb_image_layout_ioctl(arg);
	case GLASSBONE_IOC_PRIVATE_VM:
		return gb_section_private_update(arg);
	case GLASSBONE_IOC_HANDLE:
		return gb_ioctl_handle(arg);
	case GLASSBONE_IOC_SERVICE_LOOKUP:
		return gb_ioctl_service_lookup(arg);
	case GLASSBONE_IOC_SERVICE_CALL:
		return gb_ioctl_service_call(arg);
	case GLASSBONE_IOC_USER_APC:
		return gb_ioctl_user_apc(arg);
	case GLASSBONE_IOC_BOOT:
		return gb_ioctl_boot(arg);
	case GLASSBONE_IOC_W32_SYSCALL:
		return gb_ioctl_w32_syscall(arg);
	case GLASSBONE_IOC_W32_CALLBACK_RETURN:
		return gb_ioctl_w32_callback_return(arg);
	case GLASSBONE_IOC_GET_FB_INFO:
		return gb_ioctl_get_fb_info(arg);
	case GLASSBONE_IOC_GET_POINTER:
		return gb_ioctl_get_pointer(arg);
	case GLASSBONE_IOC_READ_SOUND:
		return gb_sound_read(filp, arg);
	case GLASSBONE_IOC_GIVE_SOUND:
		return gb_mic_give(filp, arg);
	case GLASSBONE_IOC_SET_DISK:
		return gb_ioctl_set_disk(arg);
	case GLASSBONE_IOC_SET_GRAPHICS_CARD:
		return gb_ioctl_set_graphics_card(arg);
	case GLASSBONE_IOC_GET_SCREEN:
		return gb_screen_get(filp, arg);
	case GLASSBONE_IOC_SCREEN_SHOWN:
		return gb_screen_shown(filp, arg);
	case GLASSBONE_IOC_SET_SCREEN_SIZE:
		return gb_ioctl_set_screen_size(arg);
	case GLASSBONE_IOC_INJECT_INPUT:
		return gb_ioctl_inject_input(filp, arg);
	case GLASSBONE_IOC_REGISTER_WDDM_GPU:
		if (!capable(CAP_SYS_MODULE))
			return -EPERM;
		return gb_wddm_register_gpu();
	default:
		return -ENOTTY;
	}
}

static const struct file_operations gb_fops = {
	.owner          = THIS_MODULE,
	.open           = gb_dev_open,
	.release        = gb_dev_release,
	.unlocked_ioctl = gb_dev_ioctl,
	.mmap           = gb_dev_mmap,
	.poll           = gb_screen_poll,
};

static struct miscdevice gb_misc_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "glassbone",
	.fops  = &gb_fops,
	.mode  = 0666,
};

static int __init glassbone_init(void)
{
	int rc;

	/* Before any Windows code runs */
	gb_sysinfo_init();
	rc = gb_wfpu_init();
	if (rc)
		return rc;

	rc = gb_driver_host_init();
	if (rc) {
		gb_wfpu_exit_module();
		return rc;
	}

	rc = gb_volume_init();
	if (!rc) {
		rc = gb_input_init();
		if (rc)
			gb_volume_exit();
	}
	if (rc) {
		gb_driver_host_exit();
		gb_wfpu_exit_module();
		return rc;
	}

	rc = gb_battery_init();
	if (!rc) {
		rc = gb_sound_init();
		if (!rc)
			rc = gb_audio_init();
		if (rc) {
			gb_sound_exit();
			gb_battery_exit();
		}
	}
	if (rc) {
		gb_input_exit();
		gb_volume_exit();
		gb_driver_host_exit();
		gb_wfpu_exit_module();
		return rc;
	}

	rc = misc_register(&gb_misc_dev);
	if (rc) {
		pr_err("glassbone: misc_register failed (%d)\n", rc);
		gb_audio_exit();
		gb_battery_exit();
		gb_input_exit();
		gb_volume_exit();
		gb_driver_host_exit();
		gb_wfpu_exit_module();
		return rc;
	}

	pr_info("glassbone: NT 10.0 zero-VM kernel host ready (/dev/glassbone)\n");
	return 0;
}

/*
 * A thread of the kernel, because Linux closes a file for good only when the thread that let go of it returns to its program. rmmod
 * would wait here for files that it has let go of itself. For threads of the kernel there is flush_delayed_fput().
 */
static int __exit gb_end_everything(void *done)
{
	misc_deregister(&gb_misc_dev);
	gb_ps_await_cleanups(); /* with every device still there */
	gb_gamepads_stop();
	gb_netcards_stop();
	gb_disks_exit();
	gb_audio_exit();
	gb_battery_exit();
	gb_input_exit();
	gb_wddm_quiesce();
	gb_volume_exit();
	gb_time_zone_exit();
	gb_driver_host_exit();
	gb_wddm_exit();
	gb_drives_close();
	gb_wfpu_exit_module();
	gb_system_data_exit();
	gb_nls_exit();
	gb_codepage_exit();
	gb_locale_exit();
	gb_secured_forget(0);
	pr_info("glassbone: unloaded cleanly\n");
	kthread_complete_and_exit(done, 0);
}

static void __exit glassbone_exit(void)
{
	DECLARE_COMPLETION_ONSTACK(done);
	struct task_struct *task;

	do {
		task = kthread_run(gb_end_everything, &done, "glassbone_exit");
		if (IS_ERR(task))
			msleep(100); /* there is no way back */
	} while (IS_ERR(task));
	wait_for_completion(&done);
}

module_init(glassbone_init);
module_exit(glassbone_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rennerdo30");
MODULE_DESCRIPTION("Glassbone: clean-room zero-virtualization NT 10.0 compatibility layer");
MODULE_VERSION("0.1.0");
