// SPDX-License-Identifier: GPL-2.0-only
/*
 * The devices under the files: drivers find a file's volume in its File object, ask for the drive's
 * letter and tell a network drive from a disk by the device's type. Files themselves are served by
 * nt_file.c; nothing is ever sent to these devices.
 */
#include <linux/slab.h>
#include "driver_host.h"
#include "nt_exports.h"
#include "nt_volume.h"

#define IO_TYPE_DRIVER        4
#define DEVICE_TYPE_DISK      0x07U /* FILE_DEVICE_DISK */
#define DEVICE_INITIALIZING   0x80U

static struct {
	const char letter;
	PDEVICE_OBJECT device;
} volumes[] = { { 'C' }, { 'Z' } /* the Linux file system */ };

static PDRIVER_OBJECT volume_driver;

static NTSTATUS NTAPI volume_refuse(PDEVICE_OBJECT device, PIRP irp)
{
	irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
	irp->IoStatus.Information = 0;
	gb_nt_complete_irp(irp);
	return STATUS_INVALID_DEVICE_REQUEST;
}

PDEVICE_OBJECT gb_volume_device(char letter)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(volumes); i++)
		if (volumes[i].letter == letter)
			return volumes[i].device;
	return NULL;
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
		if (!NT_SUCCESS(gb_host_register_device(volume_driver, 0, NULL, DEVICE_TYPE_DISK, 0, 0,
							&volumes[i].device))) {
			volumes[i].device = NULL;
			gb_volume_exit();
			return -ENOMEM;
		}
		volumes[i].device->Flags &= ~DEVICE_INITIALIZING;
	}
	return 0;
}
