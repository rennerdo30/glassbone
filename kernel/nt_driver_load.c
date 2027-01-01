// SPDX-License-Identifier: GPL-2.0-only
/*
 * NtLoadDriver and NtUnloadDriver. The service manager starts drivers with them when a service needs one.
 *
 * The registry says where the file of a driver is. The images that it imports and that are not loaded yet are loaded with
 * it, those first that others depend on. The kernel itself and the HAL are what glassbone.ko provides.
 *
 * Not done: starting drivers that nobody asks for (load order groups, boot flags), and checking signatures.
 */
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "driver_host.h"
#include "nt_cm.h"
#include "nt_driver_load.h"
#include "nt_exports.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "pe_loader.h"
#include "nt_caller.h"

#define STATUS_ALREADY_LOADED      ((NTSTATUS)0xC000010EL) /* STATUS_IMAGE_ALREADY_LOADED */
#define STATUS_NO_FUNCTION         ((NTSTATUS)0xC0000263L) /* STATUS_DRIVER_ENTRYPOINT_NOT_FOUND */
#define STATUS_NO_IMPORT           ((NTSTATUS)0xC000026CL) /* STATUS_DRIVER_UNABLE_TO_LOAD */
#define STATUS_NOT_AN_IMAGE        ((NTSTATUS)0xC000007BL) /* STATUS_INVALID_IMAGE_FORMAT */
#define PRIVILEGE_LOAD_DRIVER      10U
#define MOST_IMAGES                16U
#define MOST_CONTRACTS             32U
#define MOST_IMAGE_BYTES           (64U << 20)
#define MOST_PATH                  260U
#define PARTIAL_INFORMATION        2U
#define PARTIAL_HEADER             12U /* title, type, size */
#define DRIVERS_FOLDER             "\\SystemRoot\\System32\\drivers\\"
#define SYSTEM_FOLDER              "\\SystemRoot\\System32\\"

struct image_set {
	struct gb_image_set_entry entries[MOST_IMAGES];
	char seen[MOST_IMAGES][GLASSBONE_MAX_NAME]; /* also those whose imports are still looked at: drivers import each other */
	struct gb_image_alias contracts[MOST_CONTRACTS]; /* and the images behind them */
	u32 count, seen_count, contract_count;
};

/* What glassbone.ko stands for */
static bool is_kernel(const char *name)
{
	static const char *const names[] = { "ntoskrnl.exe", "ntkrnlmp.exe", "hal.dll", "halmacpi.dll", "kdcom.dll" };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(names); i++)
		if (!strcasecmp(name, names[i]))
			return true;
	return false;
}

/* "ext-ms-win-...": a contract, which some image fulfils */
static bool is_contract(const char *name)
{
	return !strncasecmp(name, "ext-", 4) || !strncasecmp(name, "api-", 4);
}

/* The image behind a contract. NULL when this Windows has none: then the driver does without. */
static const char *image_of(struct image_set *set, const char *contract)
{
	struct gb_image_alias *a = &set->contracts[set->contract_count];
	u32 i;

	for (i = 0; i < set->contract_count; i++)
		if (!strcasecmp(set->contracts[i].from, contract))
			return set->contracts[i].to[0] ? set->contracts[i].to : NULL;
	if (set->contract_count == MOST_CONTRACTS || !gb_host_apiset_host(contract, a->to, sizeof(a->to)))
		return NULL;
	strscpy(a->from, contract, sizeof(a->from));
	set->contract_count++;
	return a->to[0] ? a->to : NULL;
}

static bool is_loaded(const char *name)
{
	PVOID base;
	u32 size;

	return gb_host_find_loaded_image(name, &base, &size, NULL);
}

/* The whole file in new memory */
static NTSTATUS read_image(const char *path, u8 **image, u32 *size)
{
	struct file *f = gb_file_open_for_kernel(path);
	loff_t bytes, at = 0;
	NTSTATUS st = STATUS_SUCCESS;

	*image = NULL;
	if (IS_ERR(f))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	bytes = i_size_read(file_inode(f));
	if (bytes <= 0 || bytes > MOST_IMAGE_BYTES) {
		st = STATUS_NOT_AN_IMAGE;
	} else {
		*image = vmalloc(bytes);
		if (!*image)
			st = STATUS_INSUFFICIENT_RESOURCES;
		else if (kernel_read(f, *image, bytes, &at) != bytes)
			st = STATUS_NOT_AN_IMAGE;
	}
	filp_close(f, NULL);
	if (!NT_SUCCESS(st)) {
		vfree(*image);
		*image = NULL;
	}
	*size = (u32)bytes;
	return st;
}

static NTSTATUS add_image(struct image_set *set, const char *name, const char *path);

static int add_import(const char *module, void *context)
{
	struct image_set *set = context;
	char path[MOST_PATH];
	NTSTATUS st;

	if (is_contract(module))
		module = image_of(set, module);
	if (!module || is_kernel(module) || is_loaded(module))
		return 0;
	snprintf(path, sizeof(path), DRIVERS_FOLDER "%s", module);
	st = add_image(set, module, path);
	if (st == STATUS_OBJECT_NAME_NOT_FOUND) {
		snprintf(path, sizeof(path), SYSTEM_FOLDER "%s", module);
		st = add_image(set, module, path);
	}
	if (!NT_SUCCESS(st))
		pr_info("glassbone: a driver needs %s: %08x\n", module, (u32)st);
	return NT_SUCCESS(st) ? 0 : -ENOENT;
}

/* Puts an image into the set, after all those that it imports. */
static NTSTATUS add_image(struct image_set *set, const char *name, const char *path)
{
	struct gb_image_set_entry *e;
	u8 *raw;
	u32 size, i;
	NTSTATUS st;

	for (i = 0; i < set->seen_count; i++)
		if (!strcasecmp(set->seen[i], name))
			return STATUS_SUCCESS;
	if (set->seen_count == MOST_IMAGES)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = read_image(path, &raw, &size);
	if (!NT_SUCCESS(st))
		return st;
	strscpy(set->seen[set->seen_count++], name, GLASSBONE_MAX_NAME);
	if (gb_pe_for_each_import(raw, size, add_import, set)) {
		vfree(raw);
		return STATUS_NO_IMPORT;
	}
	e = &set->entries[set->count++];
	strscpy(e->name, name, sizeof(e->name));
	e->image_ptr = (u64)(uintptr_t)raw;
	e->image_size = size;
	e->flags = GB_IMAGE_CALL_DLL_INITIALIZE;
	return STATUS_SUCCESS;
}

/* A text value of the driver's key, without its end */
static bool text_value(HANDLE key, const char *name, char *text, size_t room)
{
	u8 found[PARTIAL_HEADER + 2 * MOST_PATH];
	WCHAR wide[32];
	UNICODE_STRING us;
	u32 needed = 0, bytes;
	const int n = gb_ascii_to_utf16(name, wide, ARRAY_SIZE(wide));

	if (!NT_SUCCESS(gb_cm_query_value(key, wide, n, PARTIAL_INFORMATION, found, sizeof(found), &needed)))
		return false;
	memcpy(&bytes, found + 8, sizeof(bytes));
	us.Length = us.MaximumLength = (USHORT)min_t(u32, bytes, 2 * MOST_PATH);
	us.Buffer = (WCHAR *)(found + PARTIAL_HEADER);
	while (us.Length && !us.Buffer[us.Length / 2 - 1])
		us.Length -= 2;
	return gb_utf16_to_ascii(&us, text, room) > 0;
}

/* Where the file of a driver is; the registry has several ways to write it. */
static NTSTATUS driver_file(const UNICODE_STRING *service, const char *name, char *path, size_t room)
{
	char *value = kmalloc(MOST_PATH, GFP_KERNEL);
	HANDLE key = NULL;
	NTSTATUS st;

	if (!value)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_cm_open_key(NULL, service->Buffer, service->Length / sizeof(WCHAR), GB_OBJ_KERNEL_HANDLE | GB_OBJ_CASE_INSENSITIVE,
			    &key);
	if (NT_SUCCESS(st)) {
		if (!text_value(key, "ImagePath", value, MOST_PATH))
			snprintf(path, room, DRIVERS_FOLDER "%s.sys", name);
		else if (value[0] == '\\')
			strscpy(path, value, room);
		else
			snprintf(path, room, "\\SystemRoot\\%s", value);
		gb_ob_close_handle(key);
	}
	kfree(value);
	return st;
}

static const char *last_part(const char *path)
{
	const char *slash = strrchr(path, '\\');

	return slash ? slash + 1 : path;
}

static NTSTATUS load(struct image_set *set)
{
	struct gb_load_image_set request = { .entry_count = set->count, .alias_count = set->contract_count, .failed_index = -1 };
	char *report = kzalloc(PAGE_SIZE, GFP_KERNEL);
	const struct gb_image_set_entry *root = &set->entries[set->count - 1];
	int rc;

	if (!report)
		return STATUS_INSUFFICIENT_RESOURCES;
	request.report_len = PAGE_SIZE - 1;
	rc = gb_host_load_image_set(&request, set->entries, set->contracts, report);
	if (request.missing_count)
		pr_info("glassbone: %s needs functions that are not there: %s\n", root->name, report);
	kfree(report);
	if (request.missing_count)
		return STATUS_NO_FUNCTION;
	return rc ? STATUS_NOT_AN_IMAGE : root->nt_status;
}

bool gb_driver_image(const UNICODE_STRING *service, char *name, size_t size)
{
	char *service_a = kmalloc(MOST_PATH, GFP_KERNEL), *path = kmalloc(MOST_PATH, GFP_KERNEL);
	const bool good = service_a && path && gb_utf16_to_ascii(service, service_a, MOST_PATH) > 0 &&
			  NT_SUCCESS(driver_file(service, last_part(service_a), path, MOST_PATH));

	if (good)
		strscpy(name, last_part(path), size);
	kfree(service_a);
	kfree(path);
	return good;
}

NTSTATUS gb_load_driver(const UNICODE_STRING *service)
{
	struct image_set *set;
	char *service_a, *path;
	const char *name;
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	u32 i;

	set = kvzalloc(sizeof(*set), GFP_KERNEL);
	service_a = kmalloc(MOST_PATH, GFP_KERNEL);
	path = kmalloc(MOST_PATH, GFP_KERNEL);
	if (!set || !service_a || !path) {
		st = STATUS_INSUFFICIENT_RESOURCES;
		goto out;
	}
	if (gb_utf16_to_ascii(service, service_a, MOST_PATH) <= 0)
		goto out;
	name = last_part(service_a);
	st = STATUS_ALREADY_LOADED;
	if (gb_host_is_builtin_driver(name))
		goto out;
	st = driver_file(service, name, path, MOST_PATH);
	if (!NT_SUCCESS(st))
		goto out;
	if (is_loaded(last_part(path))) { /* mapped with others, and not started yet, or running */
		st = gb_host_init_driver_by_name(name, NULL);
		goto out;
	}
	st = add_image(set, last_part(path), path);
	if (NT_SUCCESS(st)) {
		set->entries[set->count - 1].flags = GB_IMAGE_CALL_DRIVER_ENTRY;
		st = load(set);
		if (!NT_SUCCESS(st)) /* so that it can be tried again */
			gb_host_unload_driver(last_part(path));
	}
	pr_info("glassbone: NtLoadDriver('%s') -> %08x\n", name, (u32)st);
out:
	for (i = 0; set && i < set->count; i++)
		vfree((void *)(uintptr_t)set->entries[i].image_ptr);
	kvfree(set);
	kfree(service_a);
	kfree(path);
	return st;
}

/* The name of a service from the program's memory; the buffer has room for the end of the text. */
static NTSTATUS take_name(u64 user, UNICODE_STRING *name)
{
	UNICODE_STRING us;

	name->Buffer = NULL;
	if (!gb_se_single_privilege_check(PRIVILEGE_LOAD_DRIVER, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	if (copy_from_user(&us, u64_to_user_ptr(user), sizeof(us)))
		return STATUS_ACCESS_VIOLATION;
	if (!us.Length || us.Length % sizeof(WCHAR))
		return STATUS_INVALID_PARAMETER;
	name->Buffer = kzalloc(us.Length + sizeof(WCHAR), GFP_KERNEL);
	if (!name->Buffer)
		return STATUS_INSUFFICIENT_RESOURCES;
	name->Length = us.Length;
	name->MaximumLength = us.Length + sizeof(WCHAR);
	return copy_from_user(name->Buffer, (const void __user *)us.Buffer, us.Length) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtLoadDriver(const u64 *a)
{
	UNICODE_STRING name;
	NTSTATUS st = take_name(a[0], &name);

	if (NT_SUCCESS(st))
		st = gb_load_driver(&name);
	kfree(name.Buffer);
	return st;
}

NTSTATUS gb_svc_NtUnloadDriver(const u64 *a)
{
	char *service = kmalloc(MOST_PATH, GFP_KERNEL), *path = kmalloc(MOST_PATH, GFP_KERNEL);
	UNICODE_STRING name = { 0 };
	NTSTATUS st = service && path ? take_name(a[0], &name) : STATUS_INSUFFICIENT_RESOURCES;

	if (NT_SUCCESS(st) && gb_utf16_to_ascii(&name, service, MOST_PATH) <= 0)
		st = STATUS_INVALID_PARAMETER;
	if (NT_SUCCESS(st))
		st = driver_file(&name, last_part(service), path, MOST_PATH);
	if (NT_SUCCESS(st))
		st = !is_loaded(last_part(path)) ? STATUS_OBJECT_NAME_NOT_FOUND :
		     !gb_host_can_unload(last_part(path)) || gb_host_unload_driver(last_part(path)) ? STATUS_INVALID_DEVICE_REQUEST :
												      STATUS_SUCCESS;
	kfree(name.Buffer);
	kfree(service);
	kfree(path);
	return st;
}
