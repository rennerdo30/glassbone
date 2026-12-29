// SPDX-License-Identifier: GPL-2.0-only
/*
 * The WMI data of the kernel itself. It answers like a driver, through the device that programs use to ask.
 *
 * There is one block: the SMBIOS table (MSSmBios_RawSMBiosTables). mssmbios.sys reads it, writes what kind of computer this
 * is to the registry and describes the class for WMI.
 */
#include <linux/kernel.h>
#include <linux/string.h>

#include "nt_exports.h"
#include "nt_machine.h"
#include "nt_wmi_data.h"

#define PROVIDER_SMBIOS 0x52534D42U /* 'RSMB' */
#define INSTANCE        L"SMBiosData"

static const GUID smbios_block = { 0x8F680850U, 0xA584U, 0x11D1U, { 0xBF, 0x38, 0x00, 0xA0, 0xC9, 0x06, 0x29, 0x10 } };

static NTSTATUS smbios(const void **data, u32 *bytes)
{
	const struct gb_firmware_question q = { .provider = PROVIDER_SMBIOS, .action = GB_FIRMWARE_GET };

	return gb_machine_table(&q, data, bytes);
}

static NTSTATUS say_blocks(void *out, u32 room, u32 *bytes)
{
	static const WCHAR name[] = INSTANCE;
	const u16 name_bytes = sizeof(name) - sizeof(WCHAR);
	struct wmi_reg_info *info = out;
	const u32 place = struct_size(info, blocks, 1), needed = place + sizeof(name_bytes) + name_bytes;

	if (room < needed) {
		memcpy(out, &needed, sizeof(needed));
		*bytes = sizeof(needed);
		return STATUS_BUFFER_TOO_SMALL;
	}
	memset(out, 0, needed);
	info->bytes = needed;
	info->count = 1;
	info->blocks[0].guid = smbios_block;
	info->blocks[0].flags = WMI_REG_NAME_LIST;
	info->blocks[0].count = 1;
	info->blocks[0].names = place;
	memcpy((u8 *)out + place, &name_bytes, sizeof(name_bytes));
	memcpy((u8 *)out + place + sizeof(name_bytes), name, name_bytes);
	*bytes = needed;
	return STATUS_SUCCESS;
}

/* The table behind the head of the answer, at @place */
static NTSTATUS put_table(struct wnode *node, u32 place, u32 room, u32 *bytes, u32 *table_bytes)
{
	struct too_small *small = (struct too_small *)node;
	const void *data;
	NTSTATUS st = smbios(&data, table_bytes);

	if (!NT_SUCCESS(st))
		return st;
	*bytes = place + *table_bytes;
	if (*bytes > room) {
		small->head.bytes = sizeof(*small);
		small->head.flags |= WNODE_TOO_SMALL;
		small->needed = *bytes;
		*bytes = sizeof(*small);
		return STATUS_SUCCESS;
	}
	memcpy((u8 *)node + place, data, *table_bytes);
	node->bytes = *bytes;
	return STATUS_SUCCESS;
}

static NTSTATUS answer_question(const GUID *guid, void *out, u32 room, bool all, u32 *bytes)
{
	struct wnode_all *many = out;
	struct wnode_single *one = out;
	const u32 place = all ? sizeof(*many) : one->whole.data;
	u32 table_bytes;
	NTSTATUS st;

	if (memcmp(guid, &smbios_block, sizeof(*guid)))
		return STATUS_WMI_GUID_NOT_FOUND;
	if (!all && one->instance)
		return STATUS_WMI_INSTANCE_NOT_FOUND;
	st = put_table(out, place, room, bytes, &table_bytes);
	if (!NT_SUCCESS(st) || (many->head.flags & WNODE_TOO_SMALL))
		return st;
	if (all) {
		many->data = place;
		many->instances = 1;
		many->places[0] = place;
		many->places[1] = table_bytes;
	} else {
		one->whole.bytes = table_bytes;
	}
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI gb_wmi_own_control(PDEVICE_OBJECT device, PIRP irp)
{
	const IO_STACK_LOCATION *sl = irp->Tail.CurrentStackLocation;
	const u32 room = (u32)(uintptr_t)sl->Parameters.Others.Arg3;
	void *out = sl->Parameters.Others.Arg4;
	u32 bytes = 0;
	NTSTATUS st;

	(void)device;
	switch (sl->MinorFunction) {
	case WMI_ASK_BLOCKS:
	case WMI_ASK_BLOCKS_OLD:
		st = say_blocks(out, room, &bytes);
		break;
	case WMI_ASK_ALL:
	case WMI_ASK_ONE:
		st = answer_question(sl->Parameters.Others.Arg2, out, room, sl->MinorFunction == WMI_ASK_ALL, &bytes);
		break;
	default:
		st = STATUS_INVALID_DEVICE_REQUEST;
	}
	irp->IoStatus.Information = bytes;
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, 0);
	return st;
}
