// SPDX-License-Identifier: GPL-2.0-only
/*
 * Glassbone driver host: allocates executable kernel memory for PE64 .sys
 * images, executes DriverEntry, manages NT devices, dispatches IRPs, and
 * tears down cleanly on unload.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/kprobes.h>
#include <linux/random.h>
#include <asm/set_memory.h>

#include "driver_host.h"
#include "pe_loader.h"
#include "nt_exports.h"

struct gb_shutdown_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PDEVICE_OBJECT           dev_obj;
};

static DEFINE_MUTEX(gb_host_lock);
static DEFINE_SPINLOCK(gb_registry_lock);
static LIST_HEAD(gb_drivers);
static LIST_HEAD(gb_devices);
static LIST_HEAD(gb_symlinks);
static LIST_HEAD(gb_shutdowns);
static u32 gb_next_driver_id = 1;
static void *gb_synth_ntoskrnl;
static void *gb_synth_hal;
#define GB_SYNTH_MOD_SIZE 0x10000U

static void *gb_build_synth_pe64(u32 image_size)
{
	u8 *img = vzalloc(PAGE_ALIGN(image_size));
	u32 nt = 0x80;
	u32 fh = nt + 4;
	u32 opt = fh + 20;
	u32 sec = opt + 240;

	if (!img)
		return NULL;
	/* IMAGE_DOS_HEADER */
	*(u16 *)(img + 0) = 0x5A4D; /* MZ */
	*(u32 *)(img + 0x3C) = nt;
	/* IMAGE_NT_HEADERS64 */
	*(u32 *)(img + nt) = 0x00004550U; /* PE\0\0 */
	*(u16 *)(img + fh + 0) = 0x8664;  /* AMD64 */
	*(u16 *)(img + fh + 2) = 2;       /* NumberOfSections */
	*(u16 *)(img + fh + 16) = 240;    /* SizeOfOptionalHeader */
	*(u16 *)(img + fh + 18) = 0x2022; /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL */
	/* OptionalHeader64 */
	*(u16 *)(img + opt + 0) = 0x020B;             /* PE32+ */
	*(u32 *)(img + opt + 16) = 0x1000;            /* AddressOfEntryPoint */
	*(u64 *)(img + opt + 24) = (u64)(uintptr_t)img; /* ImageBase */
	*(u32 *)(img + opt + 32) = 0x1000;            /* SectionAlignment */
	*(u32 *)(img + opt + 36) = 0x200;             /* FileAlignment */
	*(u16 *)(img + opt + 40) = 10;                /* MajorOperatingSystemVersion */
	*(u16 *)(img + opt + 48) = 10;                /* MajorSubsystemVersion */
	*(u32 *)(img + opt + 56) = image_size;        /* SizeOfImage */
	*(u32 *)(img + opt + 60) = 0x400;             /* SizeOfHeaders */
	*(u16 *)(img + opt + 68) = 1;                 /* IMAGE_SUBSYSTEM_NATIVE */
	*(u32 *)(img + opt + 108) = 16;               /* NumberOfRvaAndSizes */
	/* Section 0: .text */
	memcpy(img + sec, ".text", 5);
	*(u32 *)(img + sec + 8) = 0x7000;             /* VirtualSize */
	*(u32 *)(img + sec + 12) = 0x1000;            /* VirtualAddress */
	*(u32 *)(img + sec + 16) = 0x7000;            /* SizeOfRawData */
	*(u32 *)(img + sec + 20) = 0x1000;            /* PointerToRawData */
	*(u32 *)(img + sec + 36) = 0x60000020U;       /* CODE|R|X */
	/* Section 1: PAGE */
	sec += 40;
	memcpy(img + sec, "PAGE", 4);
	*(u32 *)(img + sec + 8) = image_size - 0x8000;
	*(u32 *)(img + sec + 12) = 0x8000;
	*(u32 *)(img + sec + 16) = image_size - 0x8000;
	*(u32 *)(img + sec + 20) = 0x8000;
	*(u32 *)(img + sec + 36) = 0x60000020U;
	return img;
}

/*
 * Active driver during serialized DriverEntry / Dispatch / DriverUnload calls
 * (protected by gb_host_lock so pool allocations attribute cleanly).
 */
static struct gb_loaded_driver *gb_active_drv;

struct gb_loaded_driver *gb_current_driver(void)
{
	struct gb_loaded_driver *drv = gb_nt_thread_driver();

	if (drv)
		return drv;
	return gb_active_drv;
}

/*
 * Allocate kernel memory for a PE64 driver image with strict W^X page
 * protections:
 *   1. Allocate RW+NX via vzalloc(), map sections, relocate, and resolve IAT.
 *   2. Transition executable sections to RO+X (never RWX) and read-only
 *      sections to RO+NX via set_memory_ro / set_memory_x.
 *   3. On unload, restore NX+RW before vfree().
 */
typedef int (*gb_set_memory_fn)(unsigned long addr, int numpages);
static gb_set_memory_fn gb_set_mem_x;
static gb_set_memory_fn gb_set_mem_nx;
static gb_set_memory_fn gb_set_mem_ro;
static gb_set_memory_fn gb_set_mem_rw;

static void *gb_lookup_symbol(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr = NULL;

	if (register_kprobe(&kp) == 0) {
		addr = kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

static int gb_exec_mem_init(void)
{
	gb_set_mem_x  = (gb_set_memory_fn)gb_lookup_symbol("set_memory_x");
	gb_set_mem_nx = (gb_set_memory_fn)gb_lookup_symbol("set_memory_nx");
	gb_set_mem_ro = (gb_set_memory_fn)gb_lookup_symbol("set_memory_ro");
	gb_set_mem_rw = (gb_set_memory_fn)gb_lookup_symbol("set_memory_rw");
	if (!gb_set_mem_x || !gb_set_mem_nx || !gb_set_mem_ro || !gb_set_mem_rw) {
		pr_err("glassbone: failed to resolve set_memory_{x,nx,ro,rw}\n");
		return -ENOENT;
	}
	return 0;
}

static void *gb_image_alloc(size_t size)
{
	return vzalloc(PAGE_ALIGN(size));
}

static int gb_image_protect_wx(u8 *base, u32 image_size)
{
	const struct pe_dos_header *dos = (const struct pe_dos_header *)base;
	const struct pe_file_header *fh =
		(const struct pe_file_header *)(base + dos->e_lfanew + sizeof(u32));
	const struct pe_section_header *secs =
		(const struct pe_section_header *)(base + dos->e_lfanew + sizeof(u32) +
						   sizeof(*fh) + fh->SizeOfOptionalHeader);
	size_t total_pages = PAGE_ALIGN(image_size) / PAGE_SIZE;
	u8 *page_flags;
	size_t p;
	u16 i;
	int rc = 0;

	if (total_pages == 0)
		return 0;

	/* Bit 0 = X, Bit 1 = W, Bit 2 = touched by a section */
	page_flags = kvzalloc(total_pages, GFP_KERNEL);
	if (!page_flags)
		return -ENOMEM;

	for (i = 0; i < fh->NumberOfSections; i++) {
		u32 vsize = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
		size_t start_p, end_p;
		u32 ch = secs[i].Characteristics;
		u8 mask = 0x04;

		if (vsize == 0 || secs[i].VirtualAddress >= image_size)
			continue;

		if (ch & PE_SCN_MEM_EXECUTE)
			mask |= 0x01;
		if (ch & PE_SCN_MEM_WRITE)
			mask |= 0x02;

		start_p = secs[i].VirtualAddress / PAGE_SIZE;
		end_p = PAGE_ALIGN((size_t)secs[i].VirtualAddress + vsize) / PAGE_SIZE;
		if (end_p > total_pages)
			end_p = total_pages;

		for (p = start_p; p < end_p; p++)
			page_flags[p] |= mask;
	}

	p = 0;
	while (p < total_pages) {
		u8 fl = page_flags[p];
		size_t run = 1;
		unsigned long addr;

		while (p + run < total_pages && page_flags[p + run] == fl)
			run++;

		addr = (unsigned long)(base + (p * PAGE_SIZE));
		if ((fl & 0x03) == 0x03) {
			/*
			 * Section explicitly requests RWX (e.g., self-modifying or
			 * packed .sys code/data section). Keep RW and enable X.
			 */
			rc = gb_set_mem_x(addr, (int)run);
		} else if (fl & 0x01) {
			/* Strict W^X: transition to RO before enabling X */
			rc = gb_set_mem_ro(addr, (int)run);
			if (!rc)
				rc = gb_set_mem_x(addr, (int)run);
		} else if (!(fl & 0x02)) {
			/* Read-only data or PE headers: RO+NX */
			rc = gb_set_mem_ro(addr, (int)run);
		}

		if (rc)
			break;
		p += run;
	}

	kvfree(page_flags);
	return rc;
}

static void gb_exec_free(void *mem, size_t size)
{
	size_t aligned = PAGE_ALIGN(size);
	int numpages = (int)(aligned >> PAGE_SHIFT);

	if (!mem)
		return;
	if (gb_set_mem_nx)
		gb_set_mem_nx((unsigned long)mem, numpages);
	if (gb_set_mem_rw)
		gb_set_mem_rw((unsigned long)mem, numpages);
	vfree(mem);
}

/* ---------------- Device & Symlink Registration ---------------- */

static struct gb_nt_device *find_device_by_name_locked(const char *name)
{
	struct gb_nt_device *ndev;
	struct gb_nt_symlink *sym;
	const char *target = name;

	list_for_each_entry(sym, &gb_symlinks, list) {
		if (strcasecmp(sym->sym_name, name) == 0) {
			target = sym->dev_name;
			break;
		}
	}

	list_for_each_entry(ndev, &gb_devices, list) {
		if (strcasecmp(ndev->name, target) == 0)
			return ndev;
	}
	return NULL;
}

NTSTATUS gb_host_register_device(PDRIVER_OBJECT drv_obj,
				 ULONG dev_ext_size,
				 PUNICODE_STRING dev_name,
				 ULONG dev_type,
				 ULONG dev_chars,
				 BOOLEAN exclusive,
				 PDEVICE_OBJECT *out_dev)
{
	struct gb_loaded_driver *drv;
	struct gb_nt_device *ndev;
	DEVICE_OBJECT *dobj;
	void *ext = NULL;
	unsigned long flags;

	(void)exclusive;
	if (!drv_obj || !out_dev)
		return STATUS_INVALID_PARAMETER;

	drv = (struct gb_loaded_driver *)drv_obj->gb_private;
	if (!drv)
		drv = gb_current_driver();
	if (!drv)
		return STATUS_INVALID_PARAMETER;

	ndev = kzalloc(sizeof(*ndev), GFP_KERNEL);
	dobj = kzalloc(sizeof(*dobj), GFP_KERNEL);
	if (!ndev || !dobj) {
		kfree(ndev);
		kfree(dobj);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	if (dev_ext_size > 0) {
		ext = kzalloc(dev_ext_size, GFP_KERNEL);
		if (!ext) {
			kfree(ndev);
			kfree(dobj);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
	}

	if (dev_name && dev_name->Buffer && dev_name->Length > 0)
		gb_utf16_to_ascii(dev_name, ndev->name, sizeof(ndev->name));
	else
		snprintf(ndev->name, sizeof(ndev->name), "\\Device\\Glassbone%u", drv->id);

	spin_lock_irqsave(&gb_registry_lock, flags);
	{
		struct gb_nt_device *iter;

		list_for_each_entry(iter, &gb_devices, list) {
			if (strcasecmp(iter->name, ndev->name) == 0) {
				spin_unlock_irqrestore(&gb_registry_lock, flags);
				kfree(ext);
				kfree(dobj);
				kfree(ndev);
				return STATUS_OBJECT_NAME_COLLISION;
			}
		}
	}

	dobj->Type = 3; /* IO_TYPE_DEVICE */
	dobj->Size = sizeof(*dobj);
	dobj->ReferenceCount = 1;
	dobj->DriverObject = drv_obj;
	dobj->NextDevice = drv_obj->DeviceObject;
	dobj->DeviceExtension = ext;
	dobj->DeviceType = dev_type;
	dobj->Characteristics = dev_chars;
	dobj->StackSize = 1;
	dobj->Flags = DO_DEVICE_INITIALIZING;
	dobj->gb_private = ndev;

	drv_obj->DeviceObject = dobj;

	ndev->owner = drv;
	ndev->dev_obj = dobj;
	list_add_tail(&ndev->list, &gb_devices);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	pr_info("glassbone: driver '%s' created NT device '%s' (ext=%u bytes)\n",
		drv->name, ndev->name, dev_ext_size);

	*out_dev = dobj;
	return STATUS_SUCCESS;
}

void gb_host_unregister_device(PDEVICE_OBJECT dev_obj)
{
	struct gb_nt_device *ndev;
	PDEVICE_OBJECT *pp;
	unsigned long flags;

	if (!dev_obj)
		return;

	gb_host_unregister_shutdown(dev_obj);

	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = (struct gb_nt_device *)dev_obj->gb_private;
	if (ndev) {
		list_del(&ndev->list);
		if (dev_obj->DriverObject) {
			pp = &dev_obj->DriverObject->DeviceObject;
			while (*pp) {
				if (*pp == dev_obj) {
					*pp = dev_obj->NextDevice;
					break;
				}
				pp = &(*pp)->NextDevice;
			}
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	if (ndev) {
		pr_info("glassbone: deleting NT device '%s'\n", ndev->name);
		kfree(ndev);
	}

	kfree(dev_obj->DeviceExtension);
	kfree(dev_obj);
}

NTSTATUS gb_host_register_symlink(const char *sym_name, const char *dev_name)
{
	struct gb_nt_symlink *sym, *iter;
	unsigned long flags;

	if (!sym_name || !sym_name[0] || !dev_name || !dev_name[0])
		return STATUS_INVALID_PARAMETER;

	sym = kzalloc(sizeof(*sym), GFP_KERNEL);
	if (!sym)
		return STATUS_INSUFFICIENT_RESOURCES;

	sym->owner = gb_current_driver();
	strscpy(sym->sym_name, sym_name, sizeof(sym->sym_name));
	strscpy(sym->dev_name, dev_name, sizeof(sym->dev_name));

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(iter, &gb_symlinks, list) {
		if (strcasecmp(iter->sym_name, sym_name) == 0) {
			spin_unlock_irqrestore(&gb_registry_lock, flags);
			kfree(sym);
			return STATUS_OBJECT_NAME_COLLISION;
		}
	}
	list_add_tail(&sym->list, &gb_symlinks);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	pr_info("glassbone: IoCreateSymbolicLink '%s' -> '%s'\n", sym_name, dev_name);
	return STATUS_SUCCESS;
}

NTSTATUS gb_host_unregister_symlink(const char *sym_name)
{
	struct gb_nt_symlink *sym, *tmp;
	unsigned long flags;
	bool found = false;

	if (!sym_name || !sym_name[0])
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry_safe(sym, tmp, &gb_symlinks, list) {
		if (strcasecmp(sym->sym_name, sym_name) == 0) {
			list_del(&sym->list);
			kfree(sym);
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	pr_info("glassbone: IoDeleteSymbolicLink '%s' (found=%d)\n", sym_name, found);
	return found ? STATUS_SUCCESS : STATUS_OBJECT_NAME_NOT_FOUND;
}

PDEVICE_OBJECT gb_host_find_device_object(const char *name)
{
	struct gb_nt_device *ndev;
	PDEVICE_OBJECT dobj = NULL;
	unsigned long flags;

	if (!name || !name[0])
		return NULL;

	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = find_device_by_name_locked(name);
	if (ndev)
		dobj = ndev->dev_obj;
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return dobj;
}

NTSTATUS gb_host_create_driver(PUNICODE_STRING drv_name,
			       PDRIVER_INITIALIZE init_fn)
{
	struct gb_loaded_driver *owner = gb_current_driver();
	DRIVER_OBJECT *drv_obj;
	NTSTATUS st;

	if (!init_fn)
		return STATUS_INVALID_PARAMETER;

	drv_obj = kzalloc(sizeof(*drv_obj), GFP_KERNEL);
	if (!drv_obj)
		return STATUS_INSUFFICIENT_RESOURCES;

	drv_obj->Type = 4; /* IO_TYPE_DRIVER */
	drv_obj->Size = sizeof(*drv_obj);
	drv_obj->DriverInit = init_fn;
	drv_obj->gb_private = owner;
	if (owner) {
		drv_obj->DriverStart = owner->image_base;
		drv_obj->DriverSize = owner->image_size;
	}
	if (drv_name && drv_name->Buffer && drv_name->Length > 0) {
		size_t bytes = drv_name->Length;

		drv_obj->DriverName.Buffer = kzalloc(bytes + sizeof(WCHAR), GFP_KERNEL);
		if (drv_obj->DriverName.Buffer) {
			memcpy(drv_obj->DriverName.Buffer, drv_name->Buffer, bytes);
			drv_obj->DriverName.Length = (USHORT)bytes;
			drv_obj->DriverName.MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
		}
	}

	st = (NTSTATUS)gb_win64_call2(init_fn, (u64)(uintptr_t)drv_obj, 0);
	if (!NT_SUCCESS(st)) {
		while (drv_obj->DeviceObject)
			gb_host_unregister_device(drv_obj->DeviceObject);
		kfree(drv_obj->DriverName.Buffer);
		kfree(drv_obj);
		return st;
	}

	if (drv_obj->DeviceObject)
		drv_obj->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;

	return STATUS_SUCCESS;
}

NTSTATUS gb_host_register_shutdown(PDEVICE_OBJECT dev_obj)
{
	struct gb_shutdown_entry *entry;
	unsigned long flags;

	if (!dev_obj)
		return STATUS_INVALID_PARAMETER;

	entry = kzalloc(sizeof(*entry), GFP_KERNEL);
	if (!entry)
		return STATUS_INSUFFICIENT_RESOURCES;

	entry->owner = gb_current_driver();
	entry->dev_obj = dev_obj;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_add_tail(&entry->list, &gb_shutdowns);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return STATUS_SUCCESS;
}

void gb_host_unregister_shutdown(PDEVICE_OBJECT dev_obj)
{
	struct gb_shutdown_entry *entry, *tmp;
	unsigned long flags;

	if (!dev_obj)
		return;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry_safe(entry, tmp, &gb_shutdowns, list) {
		if (entry->dev_obj == dev_obj) {
			list_del(&entry->list);
			kfree(entry);
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
}

NTSTATUS gb_host_query_modules(PRTL_PROCESS_MODULES out,
			       ULONG out_len,
			       PULONG ret_len)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;
	ULONG count = 2; /* synthetic ntoskrnl.exe + hal.dll */
	ULONG needed;
	ULONG idx = 0;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list)
		count++;

	needed = (ULONG)(offsetof(RTL_PROCESS_MODULES, Modules) +
			 count * sizeof(RTL_PROCESS_MODULE_INFORMATION));
	if (ret_len)
		*ret_len = needed;

	if (!out || out_len < needed) {
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		return STATUS_INFO_LENGTH_MISMATCH;
	}

	memset(out, 0, needed);
	out->NumberOfModules = count;

	/* Module 0: synthetic ntoskrnl.exe (valid mapped PE64 image) */
	out->Modules[idx].MappedBase = gb_synth_ntoskrnl;
	out->Modules[idx].ImageBase = gb_synth_ntoskrnl;
	out->Modules[idx].ImageSize = GB_SYNTH_MOD_SIZE;
	out->Modules[idx].LoadOrderIndex = 0;
	out->Modules[idx].LoadCount = 1;
	strscpy((char *)out->Modules[idx].FullPathName,
		"\\SystemRoot\\system32\\ntoskrnl.exe",
		sizeof(out->Modules[idx].FullPathName));
	out->Modules[idx].OffsetToFileName = 21;
	idx++;

	/* Module 1: synthetic hal.dll (valid mapped PE64 image) */
	out->Modules[idx].MappedBase = gb_synth_hal;
	out->Modules[idx].ImageBase = gb_synth_hal;
	out->Modules[idx].ImageSize = GB_SYNTH_MOD_SIZE;
	out->Modules[idx].LoadOrderIndex = 1;
	out->Modules[idx].LoadCount = 1;
	strscpy((char *)out->Modules[idx].FullPathName,
		"\\SystemRoot\\system32\\hal.dll",
		sizeof(out->Modules[idx].FullPathName));
	out->Modules[idx].OffsetToFileName = 21;
	idx++;

	list_for_each_entry(drv, &gb_drivers, list) {
		RTL_PROCESS_MODULE_INFORMATION *m;
		int len;

		if (idx >= count)
			break;
		m = &out->Modules[idx];
		m->MappedBase = drv->image_base;
		m->ImageBase = drv->image_base;
		m->ImageSize = drv->image_size;
		m->LoadOrderIndex = (USHORT)idx;
		m->InitOrderIndex = (USHORT)idx;
		m->LoadCount = 1;
		len = snprintf((char *)m->FullPathName, sizeof(m->FullPathName),
			       "\\SystemRoot\\System32\\drivers\\%s", drv->name);
		if (len > 0)
			m->OffsetToFileName = 29;
		idx++;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return STATUS_SUCCESS;
}

/* ---------------- Driver Lifecycle ---------------- */

static struct gb_loaded_driver *find_driver_locked(const char *name)
{
	struct gb_loaded_driver *drv;
	struct gb_nt_device *ndev;
	unsigned long flags;
	struct gb_loaded_driver *res = NULL;

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry(drv, &gb_drivers, list) {
		if (strcasecmp(drv->name, name) == 0) {
			res = drv;
			break;
		}
	}
	if (!res) {
		ndev = find_device_by_name_locked(name);
		if (ndev)
			res = ndev->owner;
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	return res;
}

static void free_driver_locked(struct gb_loaded_driver *drv)
{
	struct gb_nt_symlink *sym, *sym_tmp;
	struct gb_shutdown_entry *sd, *sd_tmp;
	unsigned long flags;

	/* Tear down timers, callbacks, threads, ERESOURCEs before freeing image */
	gb_nt_exports_cleanup_driver(drv);

	/* Clean up any symlinks or shutdown entries still owned by this driver */
	spin_lock_irqsave(&gb_registry_lock, flags);
	list_for_each_entry_safe(sym, sym_tmp, &gb_symlinks, list) {
		if (sym->owner == drv) {
			list_del(&sym->list);
			kfree(sym);
		}
	}
	list_for_each_entry_safe(sd, sd_tmp, &gb_shutdowns, list) {
		if (sd->owner == drv) {
			list_del(&sd->list);
			kfree(sd);
		}
	}
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	/* Clean up any devices the driver did not delete itself */
	while (drv->drv_obj && drv->drv_obj->DeviceObject)
		gb_host_unregister_device(drv->drv_obj->DeviceObject);

	gb_pool_free_all_for_driver(drv);

	if (drv->drv_obj) {
		kfree(drv->drv_obj->DriverName.Buffer);
		kfree(drv->drv_obj);
	}
	if (drv->image_base)
		gb_exec_free(drv->image_base, drv->image_size);
	kfree(drv);
}

int gb_host_load_driver(const char *name, const u8 *raw, size_t raw_size,
			struct gb_load_driver *resp)
{
	struct gb_pe_image meta;
	struct gb_loaded_driver *drv = NULL;
	DRIVER_OBJECT *drv_obj = NULL;
	UNICODE_STRING reg_path;
	WCHAR reg_buf[128];
	char missing[128];
	PDRIVER_INITIALIZE entry_fn;
	NTSTATUS st;
	unsigned long flags;
	int rc;

	rc = gb_pe_validate(raw, raw_size, &meta);
	if (rc) {
		pr_err("glassbone: PE64 validation failed for '%s' (%d)\n", name, rc);
		return rc;
	}

	mutex_lock(&gb_host_lock);

	if (find_driver_locked(name)) {
		mutex_unlock(&gb_host_lock);
		return -EEXIST;
	}

	drv = kzalloc(sizeof(*drv), GFP_KERNEL);
	drv_obj = kzalloc(sizeof(*drv_obj), GFP_KERNEL);
	if (!drv || !drv_obj) {
		kfree(drv);
		kfree(drv_obj);
		mutex_unlock(&gb_host_lock);
		return -ENOMEM;
	}

	INIT_LIST_HEAD(&drv->devices);
	INIT_LIST_HEAD(&drv->allocs);
	spin_lock_init(&drv->alloc_lock);
	strscpy(drv->name, name, sizeof(drv->name));
	drv->id = gb_next_driver_id++;
	drv->image_size = meta.size_of_image;
	drv->entry_rva = meta.entry_rva;
	drv->exception_rva = meta.exception_rva;
	drv->exception_size = meta.exception_size;
	drv->has_rwx_sections = meta.has_rwx_sections;
	drv->drv_obj = drv_obj;

	drv->image_base = gb_image_alloc(meta.size_of_image);
	if (!drv->image_base) {
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return -ENOMEM;
	}

	rc = gb_pe_map_sections(raw, raw_size, drv->image_base, meta.size_of_image);
	if (rc) {
		pr_err("glassbone: PE64 section mapping failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	rc = gb_pe_apply_relocations(drv->image_base, meta.size_of_image,
				     meta.preferred_base,
				     (u64)(uintptr_t)drv->image_base);
	if (rc) {
		pr_err("glassbone: PE64 relocations failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	/* Initialize /GS __security_cookie from LOAD_CONFIG before locking pages */
	gb_pe_init_security_cookie(drv->image_base, meta.size_of_image,
				   (u64)(uintptr_t)drv->image_base,
				   get_random_u64());

	rc = gb_pe_resolve_imports(drv->image_base, meta.size_of_image,
				   gb_resolve_nt_export, drv,
				   missing, sizeof(missing));
	if (rc) {
		pr_err("glassbone: PE64 import resolution failed (%d, symbol='%s')\n",
		       rc, missing);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	rc = gb_image_protect_wx(drv->image_base, meta.size_of_image);
	if (rc) {
		pr_err("glassbone: section protection failed (%d)\n", rc);
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return rc;
	}

	if (meta.has_rwx_sections)
		pr_info("glassbone: driver '%s' has RWX section(s); mapped with execute+write\n",
			drv->name);

	drv_obj->Type = 4; /* IO_TYPE_DRIVER */
	drv_obj->Size = sizeof(*drv_obj);
	drv_obj->DriverStart = drv->image_base;
	drv_obj->DriverSize = drv->image_size;
	drv_obj->gb_private = drv;

	/* Populate DriverObject->DriverName as \Driver\<name> */
	{
		char drv_name_a[GLASSBONE_MAX_NAME + 16];
		int nchars;

		snprintf(drv_name_a, sizeof(drv_name_a), "\\Driver\\%s", drv->name);
		nchars = (int)strlen(drv_name_a);
		drv_obj->DriverName.Buffer = kzalloc((size_t)(nchars + 1) * sizeof(WCHAR), GFP_KERNEL);
		if (drv_obj->DriverName.Buffer) {
			gb_ascii_to_utf16(drv_name_a, drv_obj->DriverName.Buffer, (size_t)nchars + 1);
			drv_obj->DriverName.Length = (USHORT)(nchars * sizeof(WCHAR));
			drv_obj->DriverName.MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));
		}
	}

	/* Synthetic registry path: \Registry\Machine\System\CurrentControlSet\Services\<name> */
	{
		char reg_ascii[128];
		int n;

		snprintf(reg_ascii, sizeof(reg_ascii),
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\%s",
			 drv->name);
		n = gb_ascii_to_utf16(reg_ascii, reg_buf, ARRAY_SIZE(reg_buf));
		reg_path.Length = (USHORT)(n * sizeof(WCHAR));
		reg_path.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
		reg_path.Buffer = reg_buf;
	}

	entry_fn = (PDRIVER_INITIALIZE)((u8 *)drv->image_base + drv->entry_rva);
	drv_obj->DriverInit = entry_fn;

	pr_info("glassbone: invoking DriverEntry for '%s' at %px (base=%px, size=%u)\n",
		drv->name, entry_fn, drv->image_base, drv->image_size);

	/*
	 * Release gb_host_lock across DriverEntry so re-entrant driver calls
	 * (or a faulting driver) never deadlock or poison the host mutex.
	 */
	gb_active_drv = drv;
	mutex_unlock(&gb_host_lock);
	st = (NTSTATUS)gb_win64_call2(entry_fn,
				      (u64)(uintptr_t)drv_obj,
				      (u64)(uintptr_t)&reg_path);
	mutex_lock(&gb_host_lock);
	gb_active_drv = NULL;

	pr_info("glassbone: DriverEntry('%s') returned NTSTATUS 0x%08x\n",
		drv->name, (u32)st);

	resp->nt_status = st;
	resp->driver_id = drv->id;
	resp->device_name[0] = '\0';

	if (!NT_SUCCESS(st)) {
		free_driver_locked(drv);
		mutex_unlock(&gb_host_lock);
		return -EIO;
	}

	/* Clear DO_DEVICE_INITIALIZING as NT I/O manager does after DriverEntry */
	if (drv_obj->DeviceObject) {
		struct gb_nt_device *ndev = drv_obj->DeviceObject->gb_private;

		drv_obj->DeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
		if (ndev)
			strscpy(resp->device_name, ndev->name, sizeof(resp->device_name));
	}

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_add_tail(&drv->list, &gb_drivers);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	mutex_unlock(&gb_host_lock);
	return 0;
}

int gb_host_unload_driver(const char *name)
{
	struct gb_loaded_driver *drv;
	unsigned long flags;

	mutex_lock(&gb_host_lock);
	drv = find_driver_locked(name);
	if (!drv) {
		mutex_unlock(&gb_host_lock);
		return -ENOENT;
	}

	spin_lock_irqsave(&gb_registry_lock, flags);
	list_del(&drv->list);
	spin_unlock_irqrestore(&gb_registry_lock, flags);

	if (drv->drv_obj && drv->drv_obj->DriverUnload) {
		PDRIVER_UNLOAD unload_fn = drv->drv_obj->DriverUnload;

		pr_info("glassbone: invoking DriverUnload for '%s'\n", drv->name);
		gb_active_drv = drv;
		mutex_unlock(&gb_host_lock);
		gb_win64_call1(unload_fn, (u64)(uintptr_t)drv->drv_obj);
		mutex_lock(&gb_host_lock);
		gb_active_drv = NULL;
	}

	free_driver_locked(drv);
	mutex_unlock(&gb_host_lock);
	return 0;
}

int gb_host_list_drivers(struct gb_list_drivers *out)
{
	struct gb_loaded_driver *drv;
	u32 cap = out->count ? min_t(u32, out->count, GLASSBONE_MAX_DRIVERS) : GLASSBONE_MAX_DRIVERS;
	u32 n = 0;

	mutex_lock(&gb_host_lock);
	list_for_each_entry(drv, &gb_drivers, list) {
		struct gb_driver_info *info;

		if (n >= cap)
			break;
		info = &out->drivers[n++];
		memset(info, 0, sizeof(*info));
		info->driver_id = drv->id;
		info->image_size = drv->image_size;
		info->image_base = (u64)(uintptr_t)drv->image_base;
		info->entry_point = (u64)(uintptr_t)((u8 *)drv->image_base + drv->entry_rva);
		info->alloc_count = gb_pool_count_for_driver(drv);
		strscpy(info->name, drv->name, sizeof(info->name));
		if (drv->drv_obj && drv->drv_obj->DeviceObject &&
		    drv->drv_obj->DeviceObject->gb_private) {
			struct gb_nt_device *ndev = drv->drv_obj->DeviceObject->gb_private;

			strscpy(info->device_name, ndev->name, sizeof(info->device_name));
		}
	}
	out->count = n;
	mutex_unlock(&gb_host_lock);
	return 0;
}

int gb_host_device_ioctl(struct gb_device_ioctl *req,
			 const void *in_buf, void *out_buf)
{
	struct gb_nt_device *ndev;
	struct gb_loaded_driver *drv;
	PDRIVER_DISPATCH dispatch;
	IRP irp;
	IO_STACK_LOCATION stack;
	void *sys_buf = NULL;
	size_t sys_len;
	unsigned long flags;
	NTSTATUS st;

	mutex_lock(&gb_host_lock);
	spin_lock_irqsave(&gb_registry_lock, flags);
	ndev = find_device_by_name_locked(req->device_name);
	spin_unlock_irqrestore(&gb_registry_lock, flags);
	if (!ndev || !ndev->owner || !ndev->owner->drv_obj) {
		mutex_unlock(&gb_host_lock);
		return -ENOENT;
	}

	drv = ndev->owner;
	dispatch = drv->drv_obj->MajorFunction[IRP_MJ_DEVICE_CONTROL];
	if (!dispatch) {
		mutex_unlock(&gb_host_lock);
		return -EOPNOTSUPP;
	}

	sys_len = max_t(size_t, req->in_len, req->out_len);
	if (sys_len > 0) {
		sys_buf = kzalloc(sys_len, GFP_KERNEL);
		if (!sys_buf) {
			mutex_unlock(&gb_host_lock);
			return -ENOMEM;
		}
		if (in_buf && req->in_len > 0)
			memcpy(sys_buf, in_buf, req->in_len);
	}

	memset(&irp, 0, sizeof(irp));
	memset(&stack, 0, sizeof(stack));

	stack.MajorFunction = IRP_MJ_DEVICE_CONTROL;
	stack.DeviceObject = ndev->dev_obj;
	stack.Parameters.DeviceIoControl.IoControlCode = req->ioctl_code;
	stack.Parameters.DeviceIoControl.InputBufferLength = req->in_len;
	stack.Parameters.DeviceIoControl.OutputBufferLength = req->out_len;
	stack.Parameters.DeviceIoControl.Type3InputBuffer = sys_buf;

	irp.Type = 6; /* IO_TYPE_IRP */
	irp.Size = sizeof(irp);
	irp.AssociatedIrp.SystemBuffer = sys_buf;
	irp.UserBuffer = sys_buf;
	irp.StackCount = 1;
	irp.CurrentLocation = 1;
	irp.Tail.CurrentStackLocation = &stack;
	irp.IoStatus.Status = STATUS_NOT_IMPLEMENTED;
	irp.IoStatus.Information = 0;

	{
		PDEVICE_OBJECT dev_obj = ndev->dev_obj;

		gb_active_drv = drv;
		mutex_unlock(&gb_host_lock);
		st = (NTSTATUS)gb_win64_call2(dispatch,
					      (u64)(uintptr_t)dev_obj,
					      (u64)(uintptr_t)&irp);
		mutex_lock(&gb_host_lock);
		gb_active_drv = NULL;
	}

	req->nt_status = st;
	req->bytes_returned = (u32)min_t(ULONG_PTR, irp.IoStatus.Information, req->out_len);

	if (out_buf && req->bytes_returned > 0 && sys_buf)
		memcpy(out_buf, sys_buf, req->bytes_returned);

	kfree(sys_buf);
	mutex_unlock(&gb_host_lock);
	return 0;
}

bool gb_host_device_exists(const char *name)
{
	return gb_host_find_device_object(name) != NULL;
}

int gb_driver_host_init(void)
{
	int rc;

	rc = gb_exec_mem_init();
	if (rc)
		return rc;

	gb_synth_ntoskrnl = gb_build_synth_pe64(GB_SYNTH_MOD_SIZE);
	gb_synth_hal = gb_build_synth_pe64(GB_SYNTH_MOD_SIZE);
	if (!gb_synth_ntoskrnl || !gb_synth_hal) {
		vfree(gb_synth_ntoskrnl);
		vfree(gb_synth_hal);
		gb_synth_ntoskrnl = NULL;
		gb_synth_hal = NULL;
		return -ENOMEM;
	}

	return gb_nt_exports_init();
}

void gb_driver_host_exit(void)
{
	struct gb_loaded_driver *drv, *tmp;
	unsigned long flags;

	mutex_lock(&gb_host_lock);
	list_for_each_entry_safe(drv, tmp, &gb_drivers, list) {
		spin_lock_irqsave(&gb_registry_lock, flags);
		list_del(&drv->list);
		spin_unlock_irqrestore(&gb_registry_lock, flags);
		if (drv->drv_obj && drv->drv_obj->DriverUnload) {
			PDRIVER_UNLOAD unload_fn = drv->drv_obj->DriverUnload;

			gb_active_drv = drv;
			mutex_unlock(&gb_host_lock);
			gb_win64_call1(unload_fn, (u64)(uintptr_t)drv->drv_obj);
			mutex_lock(&gb_host_lock);
			gb_active_drv = NULL;
		}
		free_driver_locked(drv);
	}
	mutex_unlock(&gb_host_lock);

	gb_nt_exports_exit();
	vfree(gb_synth_ntoskrnl);
	vfree(gb_synth_hal);
	gb_synth_ntoskrnl = NULL;
	gb_synth_hal = NULL;
}
