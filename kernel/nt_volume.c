// SPDX-License-Identifier: GPL-2.0-only
/*
 * The devices under the files: drivers find a file's volume in its File object, ask for the drive's
 * letter and tell a network drive from a disk by the device's type. Files themselves are served by
 * nt_file.c; nothing is ever sent to these devices. The other devices that nt_file.c serves are here
 * too, because programs look for them by name: Cygwin asks whether \Device\Null is there and not a link.
 *
 * The disks (nt_disk.c) have their devices here as well. The names are there as on Windows: bcd.dll goes through \Device for the disks,
 * and through each disk's folder for its partitions.
 */
#include <linux/ctype.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "driver_host.h"
#include "nt_condrv.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_volume.h"

#define IO_TYPE_DRIVER        4
/* FILE_DEVICE_x */
#define DEVICE_TYPE_DISK      0x07U
#define DEVICE_TYPE_MAILSLOT  0x0cU
#define DEVICE_TYPE_PIPE      0x11U
#define DEVICE_TYPE_NETWORK   0x12U
#define DEVICE_TYPE_NULL      0x15U
#define DEVICE_TYPE_UNKNOWN   0x22U
#define DEVICE_INITIALIZING   0x80U

const struct gb_volume gb_volumes[GB_VOLUMES] = {
	{ 'C', 1, "4742564f-0000-4000-8000-000000000001",
	  { 'D', 'M', 'I', 'O', ':', 'I', 'D', ':', 0x4f, 0x56, 0x42, 0x47, 0, 0, 0, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 1 } },
	{ 'Z', 2, "4742564f-0000-4000-8000-000000000002",
	  { 'D', 'M', 'I', 'O', ':', 'I', 'D', ':', 0x4f, 0x56, 0x42, 0x47, 0, 0, 0, 0x40, 0x80, 0, 0, 0, 0, 0, 0, 2 } },
};

static struct {
	const char letter; /* 0: not a drive */
	const u32 type;
	const WCHAR *name;
	PDEVICE_OBJECT device;
} volumes[] = {
	{ 'C', DEVICE_TYPE_DISK, L"\\Device\\HarddiskVolume1" },
	{ 'Z', DEVICE_TYPE_DISK, L"\\Device\\HarddiskVolume2" },
	{ 0, DEVICE_TYPE_NULL, L"\\Device\\Null" },
	{ 0, DEVICE_TYPE_PIPE, L"\\Device\\NamedPipe" },
	{ 0, DEVICE_TYPE_MAILSLOT, L"\\Device\\Mailslot" },
	{ 0, DEVICE_TYPE_PIPE, L"\\Device\\Afd" },
	{ 0, DEVICE_TYPE_NETWORK, L"\\Device\\Nsi" },
	{ 0, GB_CONDRV_DEVICE_TYPE, GB_CONDRV_DEVICE },
	{ 0, DEVICE_TYPE_UNKNOWN, L"\\Device\\MountPointManager" },
	{ 0, DEVICE_TYPE_UNKNOWN, L"\\Device\\DeviceApi" },
};

static PDRIVER_OBJECT volume_driver;

static NTSTATUS NTAPI volume_refuse(PDEVICE_OBJECT device, PIRP irp)
{
	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	gb_nt_complete_irp(irp);
	return STATUS_INVALID_DEVICE_REQUEST;
}

static bool ends_name(char c)
{
	return !c || c == '\\' || c == '/';
}

const struct gb_volume *gb_volume_of_path(const char *path, const char **rest)
{
	static const char * const dos[] = { "\\??\\", "\\\\?\\", "\\Global??\\", "\\DosDevices\\" };
	static const char volume[] = "Volume{";
	const size_t device_len = sizeof(GB_VOLUME_PREFIX) - 1, volume_len = sizeof(volume) - 1;
	const char *p = path;
	int i;

	if (!strncasecmp(p, GB_VOLUME_PREFIX, device_len)) {
		u32 number = 0;

		for (p += device_len; isdigit(*p) && number < U16_MAX; p++)
			number = number * 10 + *p - '0';
		for (i = 0; i < GB_VOLUMES; i++) {
			if (gb_volumes[i].number == number && ends_name(*p)) {
				*rest = p;
				return &gb_volumes[i];
			}
		}
		return NULL;
	}
	for (i = 0; i < ARRAY_SIZE(dos); i++) {
		if (!strncasecmp(p, dos[i], strlen(dos[i]))) {
			p += strlen(dos[i]);
			break;
		}
	}
	for (i = 0; i < GB_VOLUMES; i++) {
		const size_t guid_len = strlen(gb_volumes[i].guid);

		if (toupper(p[0]) == gb_volumes[i].letter && p[1] == ':' && ends_name(p[2])) {
			*rest = p + 2;
			return &gb_volumes[i];
		}
		if (p != path && !strncasecmp(p, volume, volume_len) &&
		    !strncasecmp(p + volume_len, gb_volumes[i].guid, guid_len) && p[volume_len + guid_len] == '}' &&
		    ends_name(p[volume_len + guid_len + 1])) {
			*rest = p + volume_len + guid_len + 1;
			return &gb_volumes[i];
		}
	}
	return NULL;
}

bool gb_volume_device_path(const char *path, char *out, size_t cap)
{
	const char *rest;
	const struct gb_volume *volume = gb_volume_of_path(path, &rest);

	if (volume)
		snprintf(out, cap, GB_VOLUME_PREFIX "%u%s", volume->number, rest);
	return volume;
}

bool gb_volume_dos_path(const char *path, char *out, size_t cap)
{
	const char *rest;
	const struct gb_volume *volume = gb_volume_of_path(path, &rest);

	if (volume)
		snprintf(out, cap, "%c:%s", volume->letter, rest);
	return volume;
}

PDEVICE_OBJECT gb_volume_device(char letter)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(volumes); i++)
		if (volumes[i].letter == letter)
			return volumes[i].device;
	return NULL;
}

PDEVICE_OBJECT gb_volume_disk_device(u32 number)
{
	WCHAR wide[48];
	UNICODE_STRING name = { .Buffer = wide };
	PDEVICE_OBJECT device;
	char text[48];

	snprintf(text, sizeof(text), "\\Device\\Harddisk%u\\DR%u", number, number);
	name.Length = (USHORT)(gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length;
	if (!volume_driver || !NT_SUCCESS(gb_ob_make_disk_folder(number)) ||
	    !NT_SUCCESS(gb_host_register_device(volume_driver, 0, &name, DEVICE_TYPE_DISK, 0, 0, &device)))
		return NULL;
	device->Flags &= ~DEVICE_INITIALIZING;
	return device;
}

bool gb_volume_is_ours(const DEVICE_OBJECT *device)
{
	return volume_driver && device->DriverObject == volume_driver;
}

char gb_volume_letter(const DEVICE_OBJECT *device)
{
	int i;

	for (i = 0; device && i < ARRAY_SIZE(volumes); i++)
		if (volumes[i].device == device)
			return volumes[i].letter;
	return 0;
}

void gb_volume_exit(void)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(volumes); i++)
		if (volumes[i].device)
			gb_host_unregister_device(volumes[i].device);
	for (i = 0; i < ARRAY_SIZE(volumes); i++)
		volumes[i].device = NULL;
	kfree(volume_driver);
	volume_driver = NULL;
}

int gb_volume_init(void)
{
	int i;

	volume_driver = kzalloc(sizeof(*volume_driver), GFP_KERNEL);
	if (!volume_driver)
		return -ENOMEM;
	volume_driver->Type = IO_TYPE_DRIVER;
	volume_driver->Size = sizeof(*volume_driver);
	for (i = 0; i < ARRAY_SIZE(volume_driver->MajorFunction); i++)
		volume_driver->MajorFunction[i] = volume_refuse;
	for (i = 0; i < ARRAY_SIZE(volumes); i++) {
		UNICODE_STRING name = { .Buffer = (WCHAR *)volumes[i].name };

		while (name.Buffer[name.Length / sizeof(WCHAR)])
			name.Length += sizeof(WCHAR);
		name.MaximumLength = name.Length + sizeof(WCHAR);
		if (!NT_SUCCESS(gb_host_register_device(volume_driver, 0, &name, volumes[i].type, 0, 0, &volumes[i].device))) {
			volumes[i].device = NULL;
			gb_volume_exit();
			return -ENOMEM;
		}
		volumes[i].device->Flags &= ~DEVICE_INITIALIZING;
	}
	return 0;
}
