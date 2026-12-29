// SPDX-License-Identifier: GPL-2.0-only
/*
 * The network cards of Linux as devices of Windows, and what Windows calls them.
 *
 * nt_nsi.c tells programs what goes through the cards. Windows' own network setup, WMI and Settings look for the devices
 * first: one of the class "Net" for each card, with an interface for network cards. The service "NetSetupSvc" finds a new
 * device and installs it: it notes the card below Control\NetworkSetup2 and in the key of the device's driver, and gives it a
 * number and a name such as "Ethernet". The kernel, on Windows ndis.sys, takes both from there. Only what the file of a driver
 * would say (INF) has to be written here, because the drivers of the cards are those of Linux.
 *
 * A card is the same one as long as Linux gives it the same name.
 *
 * Not done: questions to the driver of a card (NDIS_STATISTICS_VALUE, OIDs), switching a card off.
 */
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/string_helpers.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_devnode.h"
#include "nt_exports.h"
#include "nt_netcard.h"
#include "nt_netinfo.h"
#include "nt_nsi.h"
#include "nt_cm.h"

#define SYSTEM_KEY            "\\Registry\\Machine\\System\\ControlSet001\\"
#define NET_CLASS             "{4d36e972-e325-11ce-bfc1-08002be10318}"
#define CLASS_KEY             SYSTEM_KEY "Control\\Class\\" NET_CLASS "\\"
#define SETUP_KEY             SYSTEM_KEY "Control\\NetworkSetup2\\Interfaces\\"
#define ENUM_KEY              SYSTEM_KEY "Enum\\"
#define HARDWARE_ID           "ROOT\\GLASSBONE_NET"
#define MAKER                 "Linux"
#define FILE_DEVICE_NETWORK   0x17U /* FILE_DEVICE_PHYSICAL_NETCARD */
#define ETHERNET_TYPE         6U    /* IF_TYPE_ETHERNET_CSMACD */
#define ETHERNET_MEDIUM       0U    /* NdisMedium802_3 */
#define ETHERNET_PHYSICAL     14U   /* NdisPhysicalMedium802_3 */
#define IS_PHYSICAL           0x4U  /* NCF_PHYSICAL */
#define FIRST_NUMBER          0x8000U
#define MOST_DRIVER_KEYS      9999U
#define MOST_TEXT             128U
#define MOST_PATH             200U

struct card {
	struct list_head node;
	u32 index;
	bool seen;
	char name[IFNAMSIZ];
	PDEVICE_OBJECT device;
	struct gb_devnode_own own;
	char description[MOST_TEXT], instance[IFNAMSIZ], driver_key[8], guid[40], device_name[56];
};

/* What Windows calls a card. Stays when the card goes: it may come back. */
struct naming {
	struct list_head node;
	char name[IFNAMSIZ];
	u32 index, number;
	u64 read_at; /* the time of the last change that has been read */
	bool was_read;
	u16 alias_bytes;
	u16 alias[GB_NET_ALIAS_MAX];
};

static DEFINE_MUTEX(card_lock);
static LIST_HEAD(all_cards);
static PDRIVER_OBJECT driver;
static DEFINE_MUTEX(naming_lock);
static LIST_HEAD(all_namings);

/* ---- Names and numbers ---- */

static void tell_name(struct work_struct *work)
{
	(void)work;
	gb_nsi_renamed();
}
static DECLARE_WORK(tell_work, tell_name);

/* naming_lock held */
static struct naming *find_naming(const char *name)
{
	struct naming *n;

	list_for_each_entry(n, &all_namings, node)
		if (!strcmp(n->name, name))
			return n;
	return NULL;
}

/* naming_lock held. The first one that no card has */
static u32 free_number(void)
{
	const struct naming *n;
	u32 number = FIRST_NUMBER;
	bool taken;

	do {
		taken = false;
		list_for_each_entry(n, &all_namings, node)
			taken |= n->number == number;
		number += taken;
	} while (taken);
	return number;
}

/* naming_lock held. What the network setup of Windows has noted, when that is new. The number stays until the next start. */
static void read_naming(struct naming *n, const struct gb_net_card *card)
{
	const GUID guid = gb_nsi_card_guid(card);
	char key[MOST_PATH];
	u16 alias[GB_NET_ALIAS_MAX];
	u32 number = 0, bytes;
	u64 time;

	snprintf(key, sizeof(key), SETUP_KEY "{%pUL}\\Kernel", &guid);
	time = gb_cm_changed_at(key);
	if (n->was_read && time == n->read_at)
		return;
	if (!n->number) {
		gb_cm_read(key, "NetLuidIndex", &number, sizeof(number));
		n->number = number ? number : free_number();
	}
	bytes = gb_cm_read(key, "IfAlias", alias, sizeof(alias)) & ~1U;
	while (bytes && !alias[bytes / 2 - 1])
		bytes -= 2;
	if (bytes != n->alias_bytes || memcmp(alias, n->alias, bytes)) {
		memcpy(n->alias, alias, bytes);
		n->alias_bytes = bytes;
		if (n->was_read)
			schedule_work(&tell_work);
	}
	n->read_at = time;
	n->was_read = true;
}

void gb_netcards_name(struct gb_net_card *cards, u32 count)
{
	struct naming *n;
	u32 i;

	mutex_lock(&naming_lock);
	for (i = 0; i < count; i++) {
		cards[i].number = cards[i].index;
		if (cards[i].loopback)
			continue;
		n = find_naming(cards[i].name);
		if (!n) {
			n = kzalloc(sizeof(*n), GFP_KERNEL);
			if (!n)
				continue;
			strscpy(n->name, cards[i].name, sizeof(n->name));
			list_add_tail(&n->node, &all_namings);
		}
		n->index = cards[i].index;
		if (READ_ONCE(driver)) /* or else there is no registry yet */
			read_naming(n, &cards[i]);
		else if (!n->number)
			n->number = free_number();
		cards[i].number = n->number;
		cards[i].alias_bytes = n->alias_bytes;
		memcpy(cards[i].alias, n->alias, n->alias_bytes);
	}
	mutex_unlock(&naming_lock);
}

u32 gb_netcards_index(u32 number)
{
	const struct naming *n;
	u32 index = GB_NET_NO_CARD;

	mutex_lock(&naming_lock);
	list_for_each_entry(n, &all_namings, node)
		if (n->number == number)
			index = n->index;
	mutex_unlock(&naming_lock);
	return index;
}

static NTSTATUS NTAPI answer(PDEVICE_OBJECT device, PIRP irp)
{
	const u8 major = irp->Tail.CurrentStackLocation->MajorFunction;
	const NTSTATUS st = major == IRP_MJ_CREATE || major == IRP_MJ_CLEANUP || major == IRP_MJ_CLOSE ? STATUS_SUCCESS :
													   STATUS_INVALID_DEVICE_REQUEST;

	(void)device;
	irp->IoStatus.Information = 0;
	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, 0);
	return st;
}

/* ---- What the file of a driver would say ---- */

static void note_text(const char *key, const char *name, const char *value)
{
	WCHAR wide[MOST_TEXT + 1] = { };
	const int chars = gb_ascii_to_utf16(value, wide, MOST_TEXT);

	if (chars >= 0)
		gb_cm_write(key, name, GB_REG_SZ, wide, (chars + 1) * sizeof(WCHAR));
}

static void note_number(const char *key, const char *name, u32 value)
{
	gb_cm_write(key, name, GB_REG_DWORD, &value, sizeof(value));
}

/* The key that the driver of the device got before, or else the first free one: "0001" */
static void find_driver_key(struct card *c)
{
	char key[MOST_PATH], text[MOST_TEXT];
	WCHAR wide[MOST_TEXT];
	UNICODE_STRING had = { .Buffer = wide };
	u32 value, i;

	snprintf(key, sizeof(key), ENUM_KEY HARDWARE_ID "\\%s", c->instance);
	had.Length = (USHORT)gb_cm_read(key, "Driver", wide, sizeof(wide));
	if (had.Length > sizeof(WCHAR)) {
		had.Length -= sizeof(WCHAR); /* its end */
		if (gb_utf16_to_ascii(&had, text, sizeof(text)) == sizeof(NET_CLASS) + 4) {
			strscpy(c->driver_key, text + sizeof(NET_CLASS), sizeof(c->driver_key));
			return;
		}
	}
	for (i = 1; i < MOST_DRIVER_KEYS; i++) {
		snprintf(key, sizeof(key), CLASS_KEY "%04u", i);
		if (!gb_cm_read(key, "*IfType", &value, sizeof(value)))
			break;
	}
	snprintf(c->driver_key, sizeof(c->driver_key), "%04u", i);
}

static void make_notes(const struct card *c)
{
	const struct { const char *name; u32 value; } numbers[] = {
		{ "*IfType", ETHERNET_TYPE }, { "*MediaType", ETHERNET_MEDIUM }, { "*PhysicalMediaType", ETHERNET_PHYSICAL },
		{ "Characteristics", IS_PHYSICAL },
	};
	const struct { const char *name, *value; } texts[] = {
		{ "DriverDesc", c->description }, { "ProviderName", MAKER }, { "MatchingDeviceId", HARDWARE_ID },
		{ "NetSetupAnticipatedInstanceId", c->guid }, /* the card shall get the name that the tables have */
	};
	char key[MOST_PATH];
	size_t i;

	snprintf(key, sizeof(key), CLASS_KEY "%s", c->driver_key);
	if (!NT_SUCCESS(gb_cm_make_key(key)))
		return;
	for (i = 0; i < ARRAY_SIZE(texts); i++)
		note_text(key, texts[i].name, texts[i].value);
	for (i = 0; i < ARRAY_SIZE(numbers); i++)
		note_number(key, numbers[i].name, numbers[i].value);
}

/* ---- The devices ---- */

static void end_card(struct card *c)
{
	list_del(&c->node);
	if (c->device)
		gb_devnode_end_own(c->device, &c->own);
	kfree(c);
}

static bool make_device(struct card *c)
{
	static const struct gb_devnode_interface interfaces[] = {
		{ { 0xcac88484U, 0x7515U, 0x4c03U, { 0x82, 0xe6, 0x71, 0xa8, 0x7a, 0xba, 0xc3, 0x61 } } }, /* network cards */
		{ { 0xad498944U, 0x762fU, 0x11d0U, { 0x8d, 0xca, 0x00, 0xc0, 0x4f, 0xc3, 0x35, 0x8c } } }, /* those in a LAN */
	};
	WCHAR wide[MOST_TEXT];
	UNICODE_STRING name = { .Buffer = wide };

	c->own = (struct gb_devnode_own){
		.name = c->description, .id = HARDWARE_ID, .number = c->instance, .class_name = "Net",
		.class_guid = { 0x4d36e972U, 0xe325U, 0x11ceU, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } },
		.maker = MAKER, .driver_key = c->driver_key, .nt_name = c->device_name, .reference = c->guid,
		.interfaces = interfaces, .interface_count = ARRAY_SIZE(interfaces),
	};
	name.Length = (USHORT)(gb_ascii_to_utf16(c->device_name, wide, ARRAY_SIZE(wide)) * sizeof(WCHAR));
	name.MaximumLength = name.Length + sizeof(WCHAR);
	if (!NT_SUCCESS(gb_host_register_device(driver, 0, &name, FILE_DEVICE_NETWORK, 0, 0, &c->device)))
		return false;
	c->device->Flags &= ~DO_DEVICE_INITIALIZING;
	make_notes(c); /* before anybody hears of the device */
	if (NT_SUCCESS(gb_devnode_make_own(c->device, &c->own)))
		return true;
	gb_host_unregister_device(c->device);
	c->device = NULL;
	return false;
}

static void make_card(const struct gb_net_card *from)
{
	struct card *c = kzalloc(sizeof(*c), GFP_KERNEL);
	const GUID guid = gb_nsi_card_guid(from);

	if (!c)
		return;
	c->index = from->index;
	c->seen = true;
	strscpy(c->name, from->name, sizeof(c->name));
	strscpy(c->instance, from->name, sizeof(c->instance));
	string_upper(c->instance, c->instance);
	gb_nsi_card_description(from, c->description, sizeof(c->description));
	find_driver_key(c);
	snprintf(c->guid, sizeof(c->guid), "{%pUL}", &guid);
	snprintf(c->device_name, sizeof(c->device_name), "\\Device\\%s", c->guid);
	list_add_tail(&c->node, &all_cards);
	if (!make_device(c))
		end_card(c);
}

/* card_lock held */
static struct card *find_card(const struct gb_net_card *card)
{
	struct card *c;

	list_for_each_entry(c, &all_cards, node)
		if (c->index == card->index && !strcmp(c->name, card->name))
			return c;
	return NULL;
}

static void look(struct work_struct *work)
{
	struct gb_net_info network = { };
	struct card *c, *next;
	u32 i;

	(void)work;
	if (gb_net_read(&network, 0))
		return;
	mutex_lock(&card_lock);
	list_for_each_entry(c, &all_cards, node)
		c->seen = false;
	for (i = 0; driver && i < network.card_count; i++) {
		if (!network.cards[i].ethernet)
			continue;
		c = find_card(&network.cards[i]);
		if (c)
			c->seen = true;
	}
	list_for_each_entry_safe(c, next, &all_cards, node)
		if (!c->seen)
			end_card(c);
	for (i = 0; driver && i < network.card_count; i++)
		if (network.cards[i].ethernet && !find_card(&network.cards[i]))
			make_card(&network.cards[i]);
	mutex_unlock(&card_lock);
	gb_net_free(&network);
}
static DECLARE_WORK(look_work, look);

void gb_netcards_changed(void)
{
	if (READ_ONCE(driver))
		schedule_work(&look_work);
}

void gb_netcards_start(void)
{
	size_t i;

	mutex_lock(&card_lock);
	if (!driver) {
		driver = kzalloc(sizeof(*driver), GFP_KERNEL);
		if (driver) {
			driver->Type = 4;
			driver->Size = sizeof(*driver);
			for (i = 0; i < ARRAY_SIZE(driver->MajorFunction); i++)
				driver->MajorFunction[i] = (PVOID)answer;
		}
	}
	mutex_unlock(&card_lock);
	look(NULL);
	gb_nsi_listen();
}

void gb_netcards_stop(void)
{
	struct naming *n, *next_naming;
	struct card *c, *next;
	PDRIVER_OBJECT was;

	mutex_lock(&card_lock);
	was = driver;
	driver = NULL; /* no change counts any more */
	mutex_unlock(&card_lock);
	cancel_work_sync(&look_work);
	cancel_work_sync(&tell_work);
	mutex_lock(&card_lock);
	list_for_each_entry_safe(c, next, &all_cards, node)
		end_card(c);
	mutex_unlock(&card_lock);
	mutex_lock(&naming_lock);
	list_for_each_entry_safe(n, next_naming, &all_namings, node)
		kfree(n);
	INIT_LIST_HEAD(&all_namings);
	mutex_unlock(&naming_lock);
	kfree(was);
}
