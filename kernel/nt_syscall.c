// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room in-kernel NT 10.0 syscall executive for Glassbone.
 *
 * Handles raw x86_64 Windows 10/11 NT syscalls trapped from user-mode PE64
 * executables and real Windows ISO DLLs via PR_SET_SYSCALL_USER_DISPATCH.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/uaccess.h>
#include <linux/ktime.h>
#include <linux/delay.h>
#include <linux/mm.h>
#include <linux/cpumask.h>
#include <linux/string.h>
#include <linux/bits.h>
#include <linux/efi.h>
#include <linux/uuid.h>
#include <linux/sched/signal.h>

#include "nt_abi.h"
#include "nt_ps.h"
#include "nt_system_info.h"
#include "nt_pagefile.h"
#include "nt_topology.h"
#include "nt_syscall.h"
#include "driver_host.h"

#define GB_MAX_HANDLES 128

enum gb_handle_kind {
	GB_HND_NONE = 0,
	GB_HND_FILE,
	GB_HND_NT_DEVICE,
};

struct gb_handle_slot {
	enum gb_handle_kind kind;
	struct file        *filp;
	char                device_name[GLASSBONE_MAX_NAME];
};

struct gb_nt_process {
	struct pid *opener;
	struct mutex          lock;
	struct gb_handle_slot handles[GB_MAX_HANDLES];
};

/* Clean-room x64 NT 10.0 OBJECT_ATTRIBUTES (48 bytes) */
struct nt_object_attributes {
	ULONG           Length;
	ULONG           _pad0;
	HANDLE          RootDirectory;
	PUNICODE_STRING ObjectName;
	ULONG           Attributes;
	ULONG           _pad1;
	PVOID           SecurityDescriptor;
	PVOID           SecurityQualityOfService;
};

struct gb_nt_process *gb_nt_process_create(void)
{
	struct gb_nt_process *proc;

	proc = kzalloc(sizeof(*proc), GFP_KERNEL);
	if (!proc)
		return NULL;
	proc->opener = get_pid(task_tgid(current));
	mutex_init(&proc->lock);
	return proc;
}

void gb_nt_process_destroy(struct gb_nt_process *proc)
{
	int i;

	if (!proc)
		return;
	gb_host_release_files(proc);
	mutex_lock(&proc->lock);
	for (i = 0; i < GB_MAX_HANDLES; i++) {
		if (proc->handles[i].kind == GB_HND_FILE && proc->handles[i].filp)
			fput(proc->handles[i].filp);
		proc->handles[i].kind = GB_HND_NONE;
		proc->handles[i].filp = NULL;
	}
	mutex_unlock(&proc->lock);
	put_pid(proc->opener);
	kfree(proc);
}

/* The forked child holds the descriptor until exec. Never look up a
 * numeric parent supplied by the caller, or accept an unrelated opener.
 */
struct task_struct *gb_nt_inherit_parent(struct gb_nt_process *proc)
{
	struct task_struct *parent;

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	if (parent && proc->opener == task_tgid(parent) &&
		proc->opener != task_tgid(current))
		get_task_struct(parent);
	else
		parent = NULL;
	rcu_read_unlock();
	return parent;
}

/* NT handles are multiples of 4 starting at 0x100 so they never collide with std handles */
static u64 alloc_handle_locked(struct gb_nt_process *proc, enum gb_handle_kind kind,
			       struct file *filp, const char *dev_name)
{
	int i;

	for (i = 0; i < GB_MAX_HANDLES; i++) {
		if (proc->handles[i].kind == GB_HND_NONE) {
			proc->handles[i].kind = kind;
			proc->handles[i].filp = filp;
			if (dev_name)
				strscpy(proc->handles[i].device_name, dev_name,
					sizeof(proc->handles[i].device_name));
			else
				proc->handles[i].device_name[0] = '\0';
			return 0x100ULL + ((u64)i * 4ULL);
		}
	}
	return 0;
}

static struct gb_handle_slot *lookup_handle_locked(struct gb_nt_process *proc, u64 handle)
{
	u64 idx;

	if (handle < 0x100ULL || ((handle - 0x100ULL) & 3ULL) != 0)
		return NULL;
	idx = (handle - 0x100ULL) >> 2;
	if (idx >= GB_MAX_HANDLES || proc->handles[idx].kind == GB_HND_NONE)
		return NULL;
	return &proc->handles[idx];
}

static int read_user_unicode_ascii(u64 ustr_user_ptr, char *dst, size_t dst_size)
{
	UNICODE_STRING ustr;
	WCHAR wbuf[GLASSBONE_MAX_NAME];
	size_t chars;
	size_t i;

	if (!ustr_user_ptr || dst_size == 0)
		return -EINVAL;
	dst[0] = '\0';

	if (copy_from_user(&ustr, (const void __user *)(uintptr_t)ustr_user_ptr, sizeof(ustr)))
		return -EFAULT;
	if (!ustr.Buffer || ustr.Length == 0)
		return 0;

	chars = ustr.Length / sizeof(WCHAR);
	if (chars >= ARRAY_SIZE(wbuf))
		chars = ARRAY_SIZE(wbuf) - 1;
	if (chars >= dst_size)
		chars = dst_size - 1;

	if (copy_from_user(wbuf, (const void __user *)ustr.Buffer, chars * sizeof(WCHAR)))
		return -EFAULT;

	for (i = 0; i < chars; i++)
		dst[i] = (wbuf[i] < 0x80 && wbuf[i] >= 0x20) ? (char)wbuf[i] : '?';
	dst[chars] = '\0';
	return (int)chars;
}

static void write_iosb(u64 iosb_user_ptr, NTSTATUS st, ULONG_PTR info)
{
	IO_STATUS_BLOCK iosb;

	if (!iosb_user_ptr)
		return;
	iosb.Status = st;
	iosb.Information = info;
	if (copy_to_user((void __user *)(uintptr_t)iosb_user_ptr, &iosb, sizeof(iosb)))
		pr_debug("glassbone: failed to copy IO_STATUS_BLOCK to user\n");
}

/* Translate Windows NT path (\??\Z:\tmp\foo, \??\/tmp/foo, etc.) to Linux path */
static void nt_path_to_linux(const char *nt_path, char *out, size_t out_sz)
{
	const char *p = nt_path;
	size_t i = 0;

	if (strncasecmp(p, "\\??\\", 4) == 0 || strncasecmp(p, "\\\\?\\", 4) == 0)
		p += 4;
	if ((p[0] == 'Z' || p[0] == 'z') && p[1] == ':')
		p += 2;

	while (*p && i + 1 < out_sz) {
		out[i++] = (*p == '\\') ? '/' : *p;
		p++;
	}
	out[i] = '\0';
}

/* ---------------- Individual NT 10.0 Syscall Handlers ---------------- */

static NTSTATUS sys_nt_create_file(struct gb_nt_process *proc, const u64 *a)
{
	u64 out_handle_ptr = a[0];
	u64 obj_attr_ptr = a[2];
	u64 iosb_ptr = a[3];
	u32 disposition = (u32)a[7];
	struct nt_object_attributes oa;
	char nt_path[GLASSBONE_MAX_NAME];
	char linux_path[GLASSBONE_MAX_NAME];
	u64 handle = 0;

	if (!out_handle_ptr || !obj_attr_ptr)
		return STATUS_INVALID_PARAMETER;

	if (copy_from_user(&oa, (const void __user *)(uintptr_t)obj_attr_ptr, sizeof(oa)))
		return STATUS_INVALID_PARAMETER;

	if (read_user_unicode_ascii((u64)(uintptr_t)oa.ObjectName, nt_path, sizeof(nt_path)) < 0)
		return STATUS_INVALID_PARAMETER;

	/* Direct bridge to loaded Windows .sys devices (\Device\... or \??\Glassbone...) */
	if (strncasecmp(nt_path, "\\Device\\", 8) == 0 ||
	    strncasecmp(nt_path, "\\??\\", 4) == 0) {
		const char *probe = nt_path;

		if (strncasecmp(nt_path, "\\??\\", 4) == 0 &&
		    strncasecmp(nt_path + 4, "Glassbone", 9) == 0) {
			snprintf(linux_path, sizeof(linux_path), "\\Device\\%s", nt_path + 4);
			probe = linux_path;
		}
		if (gb_host_device_exists(probe)) {
			mutex_lock(&proc->lock);
			handle = alloc_handle_locked(proc, GB_HND_NT_DEVICE, NULL, probe);
			mutex_unlock(&proc->lock);
			if (!handle)
				return STATUS_INSUFFICIENT_RESOURCES;
			if (copy_to_user((void __user *)(uintptr_t)out_handle_ptr, &handle, sizeof(handle)))
				return STATUS_INVALID_PARAMETER;
			write_iosb(iosb_ptr, STATUS_SUCCESS, 1); /* FILE_OPENED */
			return STATUS_SUCCESS;
		}
		if (strncasecmp(nt_path, "\\Device\\", 8) == 0)
			return STATUS_NO_SUCH_DEVICE;
	}

	/* Regular Linux filesystem path */
	nt_path_to_linux(nt_path, linux_path, sizeof(linux_path));
	{
		int flags = O_RDWR;
		struct file *filp;

		if (disposition == 0 || disposition == 2 || disposition == 3 || disposition == 5)
			flags |= O_CREAT;
		if (disposition == 0 || disposition == 5)
			flags |= O_TRUNC;

		filp = filp_open(linux_path, flags | O_LARGEFILE, 0644);
		if (IS_ERR(filp)) {
			filp = filp_open(linux_path, O_RDONLY | O_LARGEFILE, 0);
			if (IS_ERR(filp))
				return STATUS_UNSUCCESSFUL;
		}

		mutex_lock(&proc->lock);
		handle = alloc_handle_locked(proc, GB_HND_FILE, filp, NULL);
		mutex_unlock(&proc->lock);
		if (!handle) {
			filp_close(filp, NULL);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}

	if (copy_to_user((void __user *)(uintptr_t)out_handle_ptr, &handle, sizeof(handle)))
		return STATUS_INVALID_PARAMETER;
	write_iosb(iosb_ptr, STATUS_SUCCESS, 1);
	return STATUS_SUCCESS;
}

static NTSTATUS sys_nt_write_file(struct gb_nt_process *proc, const u64 *a)
{
	u64 handle = a[0];
	u64 iosb_ptr = a[4];
	u64 buf_ptr = a[5];
	u32 len = (u32)a[6];
	struct file *filp = NULL;
	bool need_fput = false;
	void *kbuf;
	ssize_t written;
	loff_t pos;

	if (len > GLASSBONE_MAX_IOCTL_BUF)
		len = GLASSBONE_MAX_IOCTL_BUF;

	if (handle == GB_STD_OUTPUT_HANDLE || handle == 1ULL) {
		filp = fget(1);
		need_fput = true;
	} else if (handle == GB_STD_ERROR_HANDLE || handle == 2ULL) {
		filp = fget(2);
		need_fput = true;
	} else {
		struct gb_handle_slot *slot;

		mutex_lock(&proc->lock);
		slot = lookup_handle_locked(proc, handle);
		if (slot && slot->kind == GB_HND_FILE && slot->filp) {
			filp = get_file(slot->filp);
			need_fput = true;
		}
		mutex_unlock(&proc->lock);
	}

	if (!filp)
		return STATUS_INVALID_PARAMETER;

	if (!(filp->f_mode & FMODE_WRITE) || !(filp->f_mode & FMODE_CAN_WRITE)) {
		if (need_fput)
			fput(filp);
		write_iosb(iosb_ptr, STATUS_ACCESS_DENIED, 0);
		return STATUS_ACCESS_DENIED;
	}

	kbuf = kzalloc(len ? len : 1, GFP_KERNEL);
	if (!kbuf) {
		if (need_fput)
			fput(filp);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	if (len > 0 && copy_from_user(kbuf, (const void __user *)(uintptr_t)buf_ptr, len)) {
		kfree(kbuf);
		if (need_fput)
			fput(filp);
		return STATUS_INVALID_PARAMETER;
	}

	pos = filp->f_pos;
	written = kernel_write(filp, kbuf, len, &pos);
	if (written >= 0)
		filp->f_pos = pos;

	kfree(kbuf);
	if (need_fput)
		fput(filp);

	if (written < 0) {
		write_iosb(iosb_ptr, STATUS_UNSUCCESSFUL, 0);
		return STATUS_UNSUCCESSFUL;
	}

	write_iosb(iosb_ptr, STATUS_SUCCESS, (ULONG_PTR)written);
	return STATUS_SUCCESS;
}

static NTSTATUS sys_nt_read_file(struct gb_nt_process *proc, const u64 *a)
{
	u64 handle = a[0];
	u64 iosb_ptr = a[4];
	u64 buf_ptr = a[5];
	u32 len = (u32)a[6];
	struct file *filp = NULL;
	void *kbuf;
	ssize_t nread;
	loff_t pos;

	if (len > GLASSBONE_MAX_IOCTL_BUF)
		len = GLASSBONE_MAX_IOCTL_BUF;

	if (handle == GB_STD_INPUT_HANDLE || handle == 0ULL) {
		filp = fget(0);
	} else {
		struct gb_handle_slot *slot;

		mutex_lock(&proc->lock);
		slot = lookup_handle_locked(proc, handle);
		if (slot && slot->kind == GB_HND_FILE && slot->filp)
			filp = get_file(slot->filp);
		mutex_unlock(&proc->lock);
	}

	if (!filp)
		return STATUS_INVALID_PARAMETER;

	if (!(filp->f_mode & FMODE_READ) || !(filp->f_mode & FMODE_CAN_READ)) {
		fput(filp);
		write_iosb(iosb_ptr, STATUS_ACCESS_DENIED, 0);
		return STATUS_ACCESS_DENIED;
	}

	kbuf = kzalloc(len ? len : 1, GFP_KERNEL);
	if (!kbuf) {
		fput(filp);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	pos = filp->f_pos;
	nread = kernel_read(filp, kbuf, len, &pos);
	if (nread >= 0)
		filp->f_pos = pos;
	fput(filp);

	if (nread < 0) {
		kfree(kbuf);
		write_iosb(iosb_ptr, STATUS_UNSUCCESSFUL, 0);
		return STATUS_UNSUCCESSFUL;
	}

	if (nread > 0 && copy_to_user((void __user *)(uintptr_t)buf_ptr, kbuf, nread)) {
		kfree(kbuf);
		return STATUS_INVALID_PARAMETER;
	}

	kfree(kbuf);
	write_iosb(iosb_ptr, STATUS_SUCCESS, (ULONG_PTR)nread);
	return STATUS_SUCCESS;
}

static NTSTATUS sys_nt_device_ioctl(struct gb_nt_process *proc, const u64 *a)
{
	u64 handle = a[0];
	u64 iosb_ptr = a[4];
	u32 code = (u32)a[5];
	u64 in_ptr = a[6];
	u32 in_len = (u32)a[7];
	u64 out_ptr = a[8];
	u32 out_len = (u32)a[9];
	struct gb_device_ioctl dreq;
	void *in_buf = NULL;
	void *out_buf = NULL;
	bool direct;
	int rc;

	if (in_len > GLASSBONE_MAX_IOCTL_BUF || out_len > GLASSBONE_MAX_IOCTL_BUF)
		return STATUS_INVALID_PARAMETER;

	memset(&dreq, 0, sizeof(dreq));

	mutex_lock(&proc->lock);
	{
		struct gb_handle_slot *slot = lookup_handle_locked(proc, handle);

		if (!slot || slot->kind != GB_HND_NT_DEVICE) {
			mutex_unlock(&proc->lock);
			return STATUS_NO_SUCH_DEVICE;
		}
		strscpy(dreq.device_name, slot->device_name, sizeof(dreq.device_name));
	}
	mutex_unlock(&proc->lock);

	dreq.ioctl_code = code;
	dreq.in_len = in_len;
	dreq.in_ptr = in_ptr;
	dreq.out_len = out_len;
	dreq.out_ptr = out_ptr;

	if (in_len > 0) {
		in_buf = kzalloc(in_len, GFP_KERNEL);
		if (!in_buf)
			return STATUS_INSUFFICIENT_RESOURCES;
		if (copy_from_user(in_buf, (const void __user *)(uintptr_t)in_ptr, in_len)) {
			kfree(in_buf);
			return STATUS_INVALID_PARAMETER;
		}
	}

	if (out_len > 0) {
		out_buf = kzalloc(out_len, GFP_KERNEL);
		if (!out_buf) {
			kfree(in_buf);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}

	rc = gb_host_device_ioctl(proc, &dreq, in_buf, out_buf, &direct);
	if (rc == 0 && out_buf && !direct && dreq.bytes_returned > 0) {
		if (dreq.bytes_returned > dreq.out_len)
			dreq.bytes_returned = dreq.out_len;
		if (copy_to_user((void __user *)(uintptr_t)out_ptr, out_buf, dreq.bytes_returned))
			dreq.nt_status = STATUS_INVALID_PARAMETER;
	} else if (rc != 0) {
		dreq.nt_status = STATUS_UNSUCCESSFUL;
	}

	kfree(out_buf);
	kfree(in_buf);

	write_iosb(iosb_ptr, dreq.nt_status, dreq.bytes_returned);
	return dreq.nt_status;
}

static NTSTATUS sys_nt_close(struct gb_nt_process *proc, const u64 *a)
{
	u64 handle = a[0];
	struct gb_handle_slot *slot;

	mutex_lock(&proc->lock);
	slot = lookup_handle_locked(proc, handle);
	if (!slot) {
		mutex_unlock(&proc->lock);
		return STATUS_INVALID_PARAMETER;
	}
	if (slot->kind == GB_HND_FILE && slot->filp)
		fput(slot->filp);
	slot->kind = GB_HND_NONE;
	slot->filp = NULL;
	slot->device_name[0] = '\0';
	mutex_unlock(&proc->lock);
	return STATUS_SUCCESS;
}

struct gb_boot_environment gb_boot_env __ro_after_init;

void gb_nt_init_boot_environment(void)
{
	generate_random_guid(gb_boot_env.boot_id);
	gb_boot_env.firmware = efi_enabled(EFI_BOOT) ? 2 : 1;
}

/* Shared by the native loader and direct system calls. Never report data
 * for a class that the kernel does not implement. */
NTSTATUS gb_svc_NtQuerySystemInformation(const u64 *a)
{
	u32 info_class = (u32)a[0], len = (u32)a[2], need;
	void __user *out = (void __user *)(uintptr_t)a[1];
	u32 __user *ret = (u32 __user *)(uintptr_t)a[3];
	u64 numa[3] = { 0 }; /* HighestNodeNumber and padding, group 0 mask or bytes, group and padding */
	const u32 global_flags = 0; /* Same as RtlGetNtGlobalFlags. */
	const u32 write_policy[2] = { 0, 0 };
	const u64 manufacturing[3] = { 0 }; /* options 0 and an empty UNICODE_STRING */
	const u8 debugger[2] = { 0, 1 };
	const u32 integrity[2] = { 8, 0 }; /* NT code integrity is not enforced. */
	const void *data;

	if (info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO)
		return gb_topology_query(false, false, NULL, 0, (void *)(uintptr_t)a[1],
					 len, (u32 *)(uintptr_t)a[3]);
	if (gb_sysinfo_handles_class(info_class))
		return gb_sysinfo_query_user(a);
	if (info_class == GB_SYSINFO_PAGEFILE || info_class == GB_SYSINFO_PAGEFILE_EX)
		return gb_pagefile_query(a[1], len, a[3], info_class == GB_SYSINFO_PAGEFILE_EX);
	switch (info_class) {
	case 5: /* SystemProcessInformation */
		return gb_ps_query_system_process_info(a, false);
	case 0x39: /* SystemExtendedProcessInformation */
		return gb_ps_query_system_process_info(a, true);
	case 0xfc: /* SystemBasicProcessInformation */
		return gb_ps_query_basic_processes(a);
	case 0x94: /* SystemFullProcessInformation: with tokens, for administrators. Nobody gets it here. */
		return STATUS_ACCESS_DENIED;
	case 9: /* SystemFlagsInformation */
		data = &global_flags;
		need = sizeof(global_flags);
		break;
	case 0x23: /* SystemKernelDebuggerInformation */
		data = debugger;
		need = sizeof(debugger);
		break;
	case 0x37: /* SystemNumaProcessorMap */
	case 0x3c: /* SystemNumaAvailableMemory */
		/* The executive exposes one processor group in a single NUMA node.
		 * A caller may request just the highest node number (four bytes).
		 */
		data = numa;
		need = sizeof(u32);
		if (info_class == 0x37 && len >= sizeof(numa)) {
			numa[1] = gb_sysinfo_online_cpu_mask(NULL);
			need = sizeof(numa);
		} else if (info_class == 0x3c && len >= 2 * sizeof(u64)) {
			numa[1] = (u64)si_mem_available() << PAGE_SHIFT;
			need = 2 * sizeof(u64);
		}
		break;
	case 0x58: /* SystemProcessIdInformation */
		return gb_ps_query_name_by_id(a);
	case 0x5a: /* SystemBootEnvironmentInformation */
		data = &gb_boot_env;
		need = sizeof(gb_boot_env);
		break;
	case 0x9d: /* SystemManufacturingInformation: no factory profile */
		data = manufacturing;
		need = sizeof(manufacturing);
		break;
	case 0xc3: /* SystemWriteConstraintInformation: no write filter */
		data = write_policy;
		need = sizeof(write_policy);
		break;
	case 0x67: /* SystemCodeIntegrityInformation */
		data = integrity;
		need = sizeof(integrity);
		break;
	case 0xac: /* one code integrity policy */
	case 0xbd: /* all active code integrity policies */
	case 0xf1:
		/* None is active. ci.dll answers that with success and length 0, not
		 * with an empty list. The app package service asks before it registers
		 * a package and takes an error for a failed registration.
		 */
		data = integrity;
		need = 0;
		break;
	default:
		return STATUS_INVALID_INFO_CLASS;
	}
	if (ret && put_user(need, ret))
		return STATUS_ACCESS_VIOLATION;
	if (len < need)
		return STATUS_INFO_LENGTH_MISMATCH;
	return copy_to_user(out, data, need) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQuerySystemInformationEx(const u64 *a)
{
	const u64 basic[] = { a[0], a[3], a[4], a[5] };

	if (gb_topology_class_ex((u32)a[0]))
		return gb_topology_query_ex((u32)a[0], false, (const void *)(uintptr_t)a[1],
					    (u32)a[2], (void *)(uintptr_t)a[3], (u32)a[4],
					    (u32 *)(uintptr_t)a[5]);
	if ((u32)a[0] == GB_SYSINFO_CPU_SET)
		return gb_sysinfo_query_cpu_set_ex(a);
	return gb_svc_NtQuerySystemInformation(basic);
}

static NTSTATUS sys_nt_query_perf_counter(const u64 *a)
{
	u64 counter_ptr = a[0];
	u64 freq_ptr = a[1];
	s64 counter = (s64)(ktime_get_ns() / 100);
	s64 freq = 10000000LL;

	if (!counter_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_to_user((void __user *)(uintptr_t)counter_ptr, &counter, sizeof(counter)))
		return STATUS_INVALID_PARAMETER;
	if (freq_ptr && copy_to_user((void __user *)(uintptr_t)freq_ptr, &freq, sizeof(freq)))
		return STATUS_INVALID_PARAMETER;
	return STATUS_SUCCESS;
}

static NTSTATUS sys_nt_delay_execution(const u64 *a)
{
	u64 interval_ptr = a[1];
	s64 interval;

	if (!interval_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&interval, (const void __user *)(uintptr_t)interval_ptr, sizeof(interval)))
		return STATUS_INVALID_PARAMETER;
	if (interval < 0) {
		u64 usecs = (u64)(-interval) / 10ULL;

		if (usecs > 5000000ULL)
			usecs = 5000000ULL;
		if (usecs >= 1000)
			msleep_interruptible((unsigned int)(usecs / 1000ULL));
		else if (usecs > 0)
			usleep_range((unsigned long)usecs, (unsigned long)usecs + 50);
	}
	return STATUS_SUCCESS;
}

int gb_nt_dispatch_syscall(struct gb_nt_process *proc, struct gb_nt_syscall *req)
{
	if (!proc || !req)
		return -EINVAL;

	switch (req->ssn) {
	case NT_SSN_CREATE_FILE:
		req->nt_status = sys_nt_create_file(proc, req->args);
		return 0;
	case NT_SSN_WRITE_FILE:
		req->nt_status = sys_nt_write_file(proc, req->args);
		return 0;
	case NT_SSN_READ_FILE:
		req->nt_status = sys_nt_read_file(proc, req->args);
		return 0;
	case NT_SSN_DEVICE_IO_CONTROL_FILE:
		req->nt_status = sys_nt_device_ioctl(proc, req->args);
		return 0;
	case NT_SSN_CLOSE:
		req->nt_status = sys_nt_close(proc, req->args);
		return 0;
	case NT_SSN_QUERY_SYSTEM_INFORMATION:
		req->nt_status = gb_svc_NtQuerySystemInformation(req->args);
		return 0;
	case NT_SSN_QUERY_PERFORMANCE_COUNTER:
		req->nt_status = sys_nt_query_perf_counter(req->args);
		return 0;
	case NT_SSN_DELAY_EXECUTION:
		req->nt_status = sys_nt_delay_execution(req->args);
		return 0;
	default:
		pr_warn_ratelimited("glassbone: unimplemented NT syscall SSN=0x%04x\n", req->ssn);
		req->nt_status = STATUS_NOT_IMPLEMENTED;
		return 0;
	}
}
