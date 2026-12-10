// SPDX-License-Identifier: GPL-2.0-only
/*
 * Glassbone Linux Kernel Module entry point and /dev/glassbone interface.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/capability.h>

#include "../include/glassbone_uapi.h"
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_syscall.h"

bool gb_trace_nt;
module_param_named(trace_nt, gb_trace_nt, bool, 0644);
MODULE_PARM_DESC(trace_nt, "Log Ring-0 NT driver IAT lookups and key NT kernel API calls");

char *gb_sysroot_dir = "/var/glassbone/glassbone-sysroot";
module_param_named(sysroot, gb_sysroot_dir, charp, 0644);
MODULE_PARM_DESC(sysroot, "Linux path to Windows sysroot containing Windows/System32");

char *gb_drive_c_dir = "/home/tom/.local/state/glassbone/drive_c";
module_param_named(drive_c, gb_drive_c_dir, charp, 0644);
MODULE_PARM_DESC(drive_c, "Linux path to Glassbone C: drive root");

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

static long gb_ioctl_list(unsigned long arg)
{
	struct gb_list_drivers *resp;
	int rc;

	resp = kzalloc(sizeof(*resp), GFP_KERNEL);
	if (!resp)
		return -ENOMEM;

	if (copy_from_user(resp, (void __user *)arg, sizeof(*resp))) {
		kfree(resp);
		return -EFAULT;
	}

	rc = gb_host_list_drivers(resp);
	if (!rc && !capable(CAP_SYS_ADMIN)) {
		u32 i;

		for (i = 0; i < resp->count && i < GLASSBONE_MAX_DRIVERS; i++) {
			resp->drivers[i].image_base = 0;
			resp->drivers[i].entry_point = 0;
		}
	}
	if (!rc && copy_to_user((void __user *)arg, resp, sizeof(*resp)))
		rc = -EFAULT;

	kfree(resp);
	return rc;
}

static long gb_ioctl_device(unsigned long arg)
{
	struct gb_device_ioctl req;
	void *in_buf = NULL;
	void *out_buf = NULL;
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

	rc = gb_host_device_ioctl(&req, in_buf, out_buf);
	if (!rc && out_buf && req.bytes_returned > 0) {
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
	struct gb_nt_process *proc;

	(void)inode;
	proc = gb_nt_process_create();
	if (!proc)
		return -ENOMEM;
	filp->private_data = proc;
	return 0;
}

static int gb_dev_release(struct inode *inode, struct file *filp)
{
	(void)inode;
	gb_nt_unregister_current_process();
	gb_nt_process_destroy(filp->private_data);
	filp->private_data = NULL;
	return 0;
}

static long gb_ioctl_register_process(unsigned long arg)
{
	struct gb_register_process *req;
	int rc;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	if (copy_from_user(req, (void __user *)arg, sizeof(*req))) {
		kfree(req);
		return -EFAULT;
	}
	req->image_path[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	req->command_line[GLASSBONE_MAX_WIN_PATH - 1] = '\0';
	rc = gb_nt_register_process(req);
	kfree(req);
	return rc;
}

static long gb_ioctl_nt_syscall(struct file *filp, unsigned long arg)
{
	struct gb_nt_syscall req;
	int rc;

	if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
		return -EFAULT;

	rc = gb_nt_dispatch_syscall(filp->private_data, &req);
	if (rc)
		return rc;

	if (copy_to_user((void __user *)arg, &req, sizeof(req)))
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
		return gb_ioctl_device(arg);
	case GLASSBONE_IOC_NT_SYSCALL:
		return gb_ioctl_nt_syscall(filp, arg);
	case GLASSBONE_IOC_REGISTER_PROCESS:
		return gb_ioctl_register_process(arg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations gb_fops = {
	.owner          = THIS_MODULE,
	.open           = gb_dev_open,
	.release        = gb_dev_release,
	.unlocked_ioctl = gb_dev_ioctl,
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

	rc = gb_driver_host_init();
	if (rc)
		return rc;

	rc = misc_register(&gb_misc_dev);
	if (rc) {
		pr_err("glassbone: misc_register failed (%d)\n", rc);
		return rc;
	}

	pr_info("glassbone: NT 10.0 zero-VM kernel host ready (/dev/glassbone)\n");
	return 0;
}

static void __exit glassbone_exit(void)
{
	misc_deregister(&gb_misc_dev);
	gb_driver_host_exit();
	pr_info("glassbone: unloaded cleanly\n");
}

module_init(glassbone_init);
module_exit(glassbone_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("rennerdo30");
MODULE_DESCRIPTION("Glassbone: clean-room zero-virtualization NT 10.0 compatibility layer");
MODULE_VERSION("0.1.0");
