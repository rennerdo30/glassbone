// SPDX-License-Identifier: GPL-2.0-only
/*
 * What Windows knows about the graphics card: its numbers on the PCI bus, its name, its memory and its entries in the registry.
 *
 * Games choose their settings by that, so it is all true: gbctl has asked Linux' driver (GLASSBONE_IOC_SET_GRAPHICS_CARD). Only the
 * names by which Windows looks for a driver are our own. With those of the real card Windows Update would install the driver of its
 * maker, and that one finds no card.
 */
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/pci_ids.h>
#include <linux/pci_regs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "linux_compat.h"
#include "nt_cm.h"
#include "nt_devnode.h"
#include "nt_exports.h"
#include "nt_ob.h"
#include "nt_wddm.h"

#define REGISTRY	"\\Registry\\Machine\\System\\CurrentControlSet\\"
#define INSTANCE	GB_WDDM_HARDWARE_ID "\\0000"
#define DISPLAY_CLASS	"{4d36e968-e325-11ce-bfc1-08002be10318}"
#define SYSTEM32	"C:\\Windows\\System32\\"
#define SYSWOW64	"C:\\Windows\\SysWOW64\\"
/* For Direct3D 9, 10, 11 and 12. <> is no driver: Windows runs Direct3D 9 on the one for Direct3D 12 then. */
#define VENERA(folder, tail) \
	"<>|" folder "venera_d3d11" tail "|" folder "venera_d3d11" tail "|" folder "venera_d3d12" tail
#define FOUR_TIMES(x)	x "|" x "|" x "|" x

/*
 * Some games refuse old drivers of the big makers, and each of those counts in its own way. This is newer than all of theirs for as
 * long as Windows 11 lasts. The first two parts belong to Windows: the version of its driver model.
 */
#define DRIVER_VERSION	"32.0.59999.9999"

/* Windows has room for 4 GB in one of its two values. The makers write this for a card with more. */
#define MOST_IN_32_BITS	0xfff00000U

static DEFINE_MUTEX(card_lock);
static bool card_used;
static struct gb_graphics_card card = {
	.vendor = PCI_VENDOR_ID_REDHAT_QUMRANET,
	.device = 0x1050,
	.subsystem_vendor = PCI_VENDOR_ID_REDHAT_QUMRANET,
	.subsystem = 0x1100,
	.revision = 1,
	.name = "Glassbone graphics",
};

/* Valid from the start of the graphics driver on */
const struct gb_graphics_card *gb_wddm_card(void)
{
	return &card;
}

long gb_ioctl_set_graphics_card(unsigned long arg)
{
	struct gb_graphics_card asked;
	long rc = 0;
	size_t i;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&asked, (void __user *)arg, sizeof(asked)))
		return -EFAULT;
	asked.name[sizeof(asked.name) - 1] = 0;
	for (i = 0; asked.name[i]; i++)
		if (asked.name[i] < ' ' || asked.name[i] > '~')
			return -EINVAL;
	if (!i || asked.reserved || asked.memory > GB_WDDM_MOST_CARD_MEMORY)
		return -EINVAL;
	asked.memory = round_down(asked.memory, SZ_1M);
	mutex_lock(&card_lock);
	if (card_used)
		rc = -EBUSY; /* Windows knows its card already */
	else
		card = asked;
	mutex_unlock(&card_lock);
	return rc;
}

/* GetBusData of BUS_INTERFACE_STANDARD: dxgkrnl reads the numbers of the card here, and programs get them from it. */
ULONG NTAPI gb_wddm_card_bus_data(PVOID context, ULONG space, PVOID buffer, ULONG at, ULONG length)
{
	u8 config[256] = {};

	if (!buffer || at >= sizeof(config) || (space && space != 4 /* PCI_WHICHSPACE_CONFIG */))
		return 0;
	put_unaligned_le16(card.vendor, config + PCI_VENDOR_ID);
	put_unaligned_le16(card.device, config + PCI_DEVICE_ID);
	put_unaligned_le16(PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER, config + PCI_COMMAND);
	put_unaligned_le16(PCI_STATUS_CAP_LIST, config + PCI_STATUS);
	config[PCI_REVISION_ID] = card.revision;
	put_unaligned_le16(PCI_CLASS_DISPLAY_VGA, config + PCI_CLASS_DEVICE);
	put_unaligned_le32(0xe0000000U | PCI_BASE_ADDRESS_MEM_TYPE_64 | PCI_BASE_ADDRESS_MEM_PREFETCH, config + PCI_BASE_ADDRESS_0);
	put_unaligned_le16(card.subsystem_vendor, config + PCI_SUBSYSTEM_VENDOR_ID);
	put_unaligned_le16(card.subsystem, config + PCI_SUBSYSTEM_ID);
	config[PCI_INTERRUPT_LINE] = 11;
	config[PCI_INTERRUPT_PIN] = 1;
	length = min_t(ULONG, length, sizeof(config) - at);
	memcpy(buffer, config + at, length);
	return length;
}

/* ---------------- The registry ---------------- */

enum { SZ = 1, EXPAND_SZ = 2, BINARY = 3, DWORD = 4, MULTI_SZ = 7, QWORD = 11 };

static void set_value(HANDLE key, const char *name, ULONG kind, const void *data, ULONG bytes)
{
	WCHAR wide[64];
	int length = gb_ascii_to_utf16(name, wide, ARRAY_SIZE(wide) - 1);
	NTSTATUS st = length > 0 ? gb_cm_set_value(key, wide, length, kind, data, bytes) : STATUS_INVALID_PARAMETER;

	if (!NT_SUCCESS(st))
		pr_warn("glassbone: graphics card: no value %s in the registry (0x%08x)\n", name, (u32)st);
}

/* The parts of a list are separated by | */
static void set_text(HANDLE key, const char *name, ULONG kind, const char *text)
{
	const int room = 512;
	WCHAR *wide = kcalloc(room + 2, sizeof(*wide), GFP_KERNEL);
	int i, length = wide ? gb_ascii_to_utf16(text, wide, room) : -1;

	if (length < 0) {
		kfree(wide);
		return;
	}
	for (i = 0; kind == MULTI_SZ && i < length; i++)
		if (wide[i] == '|')
			wide[i] = 0;
	set_value(key, name, kind, wide, (length + (kind == MULTI_SZ ? 2 : 1)) * sizeof(*wide));
	kfree(wide);
}

static void set_number(HANDLE key, const char *name, u32 value)
{
	set_value(key, name, DWORD, &value, sizeof(value));
}

/* A key that is there until Windows ends */
static HANDLE make_key(const char *path)
{
	WCHAR wide[128];
	int length = gb_ascii_to_utf16(path, wide, ARRAY_SIZE(wide) - 1);
	HANDLE key = NULL;
	ULONG found;

	if (length <= 0 || !NT_SUCCESS(gb_cm_create_key(NULL, wide, length, 0x240U, NULL, 0, 1, &key, &found)))
		return NULL;
	return key;
}

/* dxgkrnl reads the entry of the service. */
static void describe_service(void)
{
	HANDLE key = make_key(REGISTRY "Services\\gbwddm");

	if (!key)
		return;
	set_number(key, "Type", 1);
	set_number(key, "Start", 3); /* on demand: dxgkrnl wants that */
	set_text(key, "Group", SZ, "Video");
	set_text(key, "ImagePath", EXPAND_SZ, "\\SystemRoot\\System32\\drivers\\gbwddm.sys");
	gb_ob_close_handle(key);
}

static void describe_instance(void)
{
	static const char *const path[] = {
		REGISTRY "Enum\\PCI", REGISTRY "Enum\\" GB_WDDM_HARDWARE_ID, REGISTRY "Enum\\" INSTANCE,
	};
	HANDLE key = NULL;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(path); i++) {
		if (key)
			gb_ob_close_handle(key);
		key = make_key(path[i]);
		if (!key)
			return;
	}
	set_text(key, "Service", SZ, "gbwddm");
	set_text(key, "Class", SZ, "Display");
	set_text(key, "ClassGUID", SZ, DISPLAY_CLASS);
	set_text(key, "Driver", SZ, DISPLAY_CLASS "\\0099");
	set_text(key, "Mfg", SZ, "Glassbone");
	set_text(key, "DeviceDesc", SZ, card.name);
	set_text(key, "HardwareID", MULTI_SZ, GB_WDDM_HARDWARE_ID);
	set_number(key, "ConfigFlags", 0);
	set_number(key, "Capabilities", 0);
	gb_ob_close_handle(key);
}

/* 1 January 2026 */
static const u8 driver_date[8] = { 0x00, 0x00, 0x81, 0x92, 0xb1, 0x7a, 0xdc, 0x01 };

static void describe_driver(PDEVICE_OBJECT device, bool second)
{
	HANDLE key = NULL;
	NTSTATUS st = gb_pnp_open_dev_reg_key(device, 2U /* PLUGPLAY_REGKEY_DRIVER */, &key);

	if (!NT_SUCCESS(st) || !key) {
		pr_warn("glassbone: graphics card: no key for its driver (0x%08x)\n", (u32)st);
		return;
	}
	set_text(key, "UserModeDriverName", MULTI_SZ, second ?
		 VENERA(SYSTEM32, ".dll") : FOUR_TIMES(SYSTEM32 "glassbone_umd64.dll"));
	set_text(key, "InstalledDisplayDrivers", MULTI_SZ, second ?
		 "venera_d3d11|venera_d3d11|venera_d3d11|venera_d3d12" : FOUR_TIMES("glassbone_umd64"));
	set_text(key, "UserModeDriverNameWow", MULTI_SZ, second && gb_wddm_driver_there("SysWOW64\\venera_d3d11_32.dll") ?
		 VENERA(SYSWOW64, "_32.dll") : FOUR_TIMES(SYSWOW64 "glassbone_umd32.dll"));
	set_text(key, "VulkanDriverName", MULTI_SZ, SYSTEM32 "glassbone_vk64.json");
	set_text(key, "VulkanDriverNameWow", MULTI_SZ, SYSWOW64 "glassbone_vk32.json");
	/* opengl32.dll asks dxgkrnl for these. Without them it draws on the processor, with the OpenGL of 1997. */
	if (gb_wddm_driver_there("System32\\mesa_opengl.dll")) {
		set_text(key, "OpenGLDriverName", MULTI_SZ, SYSTEM32 "mesa_opengl.dll");
		if (gb_wddm_driver_there("SysWOW64\\mesa_opengl_32.dll")) {
			set_text(key, "OpenGLDriverNameWow", MULTI_SZ, SYSWOW64 "mesa_opengl_32.dll");
			set_number(key, "OpenGLVersionWow", 0x1000);
			set_number(key, "OpenGLFlagsWow", 3);
		}
		set_number(key, "OpenGLVersion", 0x1000);
		set_number(key, "OpenGLFlags", 3);
	}
	set_text(key, "UserModeDriverGUID", SZ, "{67627764-646D-41AF-1050-000000000001}");
	set_text(key, "MatchingDeviceId", SZ, GB_WDDM_HARDWARE_ID);
	set_text(key, "InfPath", SZ, "gbwddm.inf");
	set_text(key, "InfSection", SZ, "GbWddm_Inst");
	set_text(key, "ProviderName", SZ, "Glassbone");
	set_text(key, "DriverDesc", SZ, card.name);
	set_text(key, "DriverVersion", SZ, DRIVER_VERSION);
	set_text(key, "DriverDate", SZ, "1-1-2026");
	set_value(key, "DriverDateData", BINARY, driver_date, sizeof(driver_date));
	/* Windows keeps the texts among these as bytes. */
	set_text(key, "HardwareInformation.AdapterString", BINARY, card.name);
	set_text(key, "HardwareInformation.ChipType", BINARY, card.name);
	set_text(key, "HardwareInformation.DacType", BINARY, "Internal");
	set_text(key, "HardwareInformation.BiosString", BINARY, "Glassbone");
	set_number(key, "HardwareInformation.MemorySize", min_t(u64, card.memory, MOST_IN_32_BITS));
	set_value(key, "HardwareInformation.qwMemorySize", QWORD, &card.memory, sizeof(card.memory));
	set_number(key, "VgaCompatible", 0);
	set_number(key, "FeatureScore", 0xd1);
	set_number(key, "D3D11Support", 1);
	set_number(key, "ACGSupported", 1);
	gb_ob_close_handle(key);
}

/* ---------------- The properties of the device ---------------- */

struct property_key { /* DEVPROPKEY */
	GUID group;
	ULONG number;
};

/* The groups of devpkey.h */
static const GUID of_device = { 0xa45c254e, 0xdf1c, 0x4efd, { 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 } };
static const GUID of_driver = { 0xa8b865dd, 0x2e3d, 0x4094, { 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 } };
static const GUID of_install = { 0x83da6326, 0x97a6, 0x4088, { 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 } };
static const GUID of_instance = { 0x78c34fc8, 0x104a, 0x4aca, { 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 } };
static const GUID of_relations = { 0x4340a6c5, 0x93fa, 0x4706, { 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 } };
static const GUID of_container = { 0x8c7ed206, 0x3f8a, 0x4827, { 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c } };
static const GUID of_name = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };

/* DEVPROP_TYPE_* */
enum { IS_UINT32 = 0x07, IS_GUID = 0x0d, IS_FILETIME = 0x10, IS_BOOLEAN = 0x11, IS_STRING = 0x12, IS_STRING_LIST = 0x2012 };

static void set_property(PDEVICE_OBJECT device, const GUID *group, ULONG number, ULONG kind, const void *data, ULONG bytes)
{
	struct property_key key = { *group, number };

	BUILD_BUG_ON(sizeof(key) != 20);
	gb_pnp_set_dev_prop(device, &key, kind, bytes, (PVOID)data);
}

static void set_property_text(PDEVICE_OBJECT device, const GUID *group, ULONG number, const char *text)
{
	WCHAR wide[GB_GRAPHICS_NAME_BYTES] = {};
	int length = gb_ascii_to_utf16(text, wide, ARRAY_SIZE(wide) - 1);

	if (length >= 0)
		set_property(device, group, number, IS_STRING, wide, (length + 1) * sizeof(*wide));
}

static void describe_device(PDEVICE_OBJECT device)
{
	static const GUID display = { 0x4d36e968, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
	/* The container of everything that is built into the computer */
	static const GUID computer = { 0, 0, 0, { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } };
	static const u8 yes = 0xff, no = 0;
	const u32 rank = 0x00ff0001U;
	const struct {
		const GUID *group;
		ULONG number;
		const char *text;
	} texts[] = {
		{ &of_instance, 256, INSTANCE }, /* also how programs find the device by its name */
		{ &of_device, 2, card.name },    /* description */
		{ &of_device, 6, "gbwddm" },     /* service */
		{ &of_device, 9, "Display" },    /* class */
		{ &of_device, 11, DISPLAY_CLASS "\\0099" },
		{ &of_device, 13, "Glassbone" }, /* manufacturer */
		{ &of_device, 14, card.name },   /* friendly name */
		{ &of_device, 24, "PCI" },       /* enumerator */
		{ &of_relations, 8, "HTREE\\ROOT\\0" },
		{ &of_name, 10, card.name },
		{ &of_driver, 3, DRIVER_VERSION },
		{ &of_driver, 4, card.name },
		{ &of_driver, 5, "gbwddm.inf" },
		{ &of_driver, 6, "GbWddm_Inst" },
		{ &of_driver, 8, GB_WDDM_HARDWARE_ID },
		{ &of_driver, 9, "Glassbone" },
	};
	WCHAR ids[64] = {};
	int length = gb_ascii_to_utf16(GB_WDDM_HARDWARE_ID, ids, ARRAY_SIZE(ids) - 2);
	size_t i;

	for (i = 0; i < ARRAY_SIZE(texts); i++)
		set_property_text(device, texts[i].group, texts[i].number, texts[i].text);
	if (length > 0)
		set_property(device, &of_device, 3, IS_STRING_LIST, ids, (length + 2) * sizeof(*ids));
	set_property(device, &of_device, 10, IS_GUID, &display, sizeof(display));
	set_property(device, &of_container, 2, IS_GUID, &computer, sizeof(computer));
	set_property(device, &of_container, 4, IS_BOOLEAN, &yes, sizeof(yes));
	set_property(device, &of_driver, 2, IS_FILETIME, driver_date, sizeof(driver_date));
	set_property(device, &of_driver, 14, IS_UINT32, &rank, sizeof(rank));
	set_property(device, &of_install, 9, IS_BOOLEAN, &no, sizeof(no)); /* its installation is over */
	gb_devnode_started(device, 0, 0, 0);
}

/* @second: the drivers for WDDM 2.0 are on the drive */
void gb_wddm_card_describe(PDEVICE_OBJECT device, bool second)
{
	mutex_lock(&card_lock);
	card_used = true;
	mutex_unlock(&card_lock);
	describe_service();
	describe_instance();
	describe_driver(device, second);
	describe_device(device);
	pr_info("glassbone: graphics card: %s (%04x:%04x, %llu MB)\n", card.name, card.vendor, card.device, card.memory >> 20);
}
