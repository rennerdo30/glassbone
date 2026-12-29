// SPDX-License-Identifier: GPL-2.0-only
/*
 * The data that drivers offer to WMI: the tables of the mainboard, what a monitor says about itself, counters of a network
 * card. A driver tells with IoWMIRegistrationControl that a device of its has data. It is asked which (IRP_MN_REGINFO_EX):
 * blocks with a GUID, each with one or more instances that have names. After that every question of a program becomes a
 * request to the driver, IRP_MJ_SYSTEM_CONTROL, as the Windows Driver Kit describes it. Most drivers let WMILIB.SYS answer.
 *
 * Not done: telling programs that a driver with new classes has come, and providers without a device (tracing of old drivers
 * uses them).
 */
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "driver_host.h"
#include "nt_devnode.h"
#include "nt_exports.h"
#include "nt_file_attrs.h"
#include "nt_ke.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_wmi_data.h"
#include "nt_worker.h"

#define ACTION_DEREGISTER     2U
#define ACTION_REREGISTER     3U
#define ACTION_UPDATE         4U
#define ACTION_BLOCK_REQUESTS 5U
#define ACTION_MASK           0x0000FFFFU
#define WITH_CALLBACK         0x80000000U /* the "device" is a function */

#define USUAL_REG_BYTES       2048U
#define MOST_REG_BYTES        (1U << 20)
#define MOST_NAMES            4096U
#define MOST_NAME_CHARS       256U

#define NAMES_ALIGN           4U
#define ALL_ALIGN             16U
#define ONE_ALIGN             8U
#define SINGLE_HEAD           ((u32)offsetofend(struct wnode_single, whole))

/* The first of the descriptions that Windows lists: that of its own blocks. It is a file and no driver. */
#define OWN_FILE              L"kernelbase.dll"
#define OWN_RESOURCE          L"MofResourceName"
#define IS_A_FILE             1U

struct block {
	GUID guid;
	u32 flags, count;
	u8 *names; /* of all instances: the length in bytes, the text and its end */
	u32 name_bytes;
};
/* What a driver offers. Stays while somebody uses it, also when the driver offers something else now. */
struct offer {
	struct kref refs;
	WCHAR *key, *resource; /* where the description of the classes is, or NULL */
	u32 count;
	struct block blocks[] __counted_by(count);
};
struct provider {
	struct kref refs;
	struct list_head node;
	PDEVICE_OBJECT device;
	struct mutex learning;
	bool known, gone;  /* data_lock */
	u32 requests;      /* data_lock: that the driver has now */
	struct offer *offer;
};
struct match {
	struct provider *provider;
	struct offer *offer;
	const struct block *block;
};
struct wanted {
	struct list_head node;
	GUID guid;
	bool data;
	u32 count;
};

static DEFINE_MUTEX(data_lock);
static LIST_HEAD(all_providers);
static LIST_HEAD(all_wanted);
static DECLARE_WAIT_QUEUE_HEAD(request_over);

/* ---- What a driver offers ---- */

static void free_offer(struct kref *refs)
{
	struct offer *o = container_of(refs, struct offer, refs);
	u32 i;

	for (i = 0; i < o->count; i++)
		kvfree(o->blocks[i].names);
	kfree(o->key);
	kfree(o->resource);
	kvfree(o);
}

static void put_offer(struct offer *o)
{
	if (o)
		kref_put(&o->refs, free_offer);
}

static void free_provider(struct kref *refs)
{
	struct provider *p = container_of(refs, struct provider, refs);

	put_offer(p->offer);
	gb_ob_dereference(p->device);
	kfree(p);
}

/* data_lock held. The driver stays until end_request(). */
static bool begin_request(struct provider *p)
{
	if (p->gone)
		return false;
	p->requests++;
	kref_get(&p->refs);
	return true;
}

static void end_request(struct provider *p)
{
	mutex_lock(&data_lock);
	p->requests--;
	mutex_unlock(&data_lock);
	wake_up_all(&request_over);
	kref_put(&p->refs, free_provider);
}

/* Between begin_request() and end_request(). The request starts at the top of the device's stack. */
static NTSTATUS send(struct provider *p, u8 minor, const void *path, void *buffer, u32 room, u32 *bytes)
{
	PDEVICE_OBJECT top = gb_host_reference_stack(p->device, false);
	PIO_STACK_LOCATION sl;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	PIRP irp;

	*bytes = 0;
	if (!top)
		return STATUS_NO_SUCH_DEVICE;
	irp = gb_nt_alloc_irp((CCHAR)(top->StackSize + 1));
	if (irp) {
		irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
		sl = irp->Tail.CurrentStackLocation - 1;
		sl->MajorFunction = IRP_MJ_SYSTEM_CONTROL;
		sl->MinorFunction = minor;
		sl->Parameters.Others.Arg1 = p->device; /* who is meant */
		sl->Parameters.Others.Arg2 = (PVOID)path;
		sl->Parameters.Others.Arg3 = (PVOID)(uintptr_t)room;
		sl->Parameters.Others.Arg4 = buffer;
		st = gb_nt_call_driver_and_wait(top, irp);
		*bytes = (u32)min_t(u64, irp->IoStatus.Information, room);
		gb_nt_free_irp(irp);
	}
	gb_ob_dereference(top);
	return st;
}

/* A text with its length in front. The copy has an end. */
static WCHAR *copy_text(const struct wmi_reg_info *info, u32 room, u32 place)
{
	const u8 *at = (const u8 *)info + place;
	WCHAR *copy;
	u16 bytes;

	if (!place || place + sizeof(u16) > room)
		return NULL;
	memcpy(&bytes, at, sizeof(bytes));
	if (place + sizeof(u16) + bytes > room)
		return NULL;
	copy = kzalloc(bytes + sizeof(WCHAR), GFP_KERNEL);
	if (copy)
		memcpy(copy, at + sizeof(u16), bytes);
	return copy;
}

/* The name of instance number @i, without an end. Says how many characters it has, 0: there is none. */
static u32 make_name(const struct wmi_reg_info *info, u32 room, const struct wmi_reg_block *from, const char *pdo, u32 i, u32 *place,
		     WCHAR *out)
{
	const u8 *at = (const u8 *)info + *place;
	char number[16];
	u16 bytes;
	u32 chars, digits;

	if (from->flags & WMI_REG_PDO) {
		char whole[GB_DEVNODE_NAME + sizeof(number)];

		snprintf(whole, sizeof(whole), "%s_%u", pdo, i);
		return max(gb_ascii_to_utf16(whole, out, MOST_NAME_CHARS), 0);
	}
	if (*place + sizeof(u16) > room)
		return 0;
	memcpy(&bytes, at, sizeof(bytes));
	chars = bytes / sizeof(WCHAR);
	if (*place + sizeof(u16) + bytes > room || chars + sizeof(number) > MOST_NAME_CHARS)
		return 0;
	memcpy(out, at + sizeof(u16), chars * sizeof(WCHAR));
	while (chars && !out[chars - 1])
		chars--;
	if (from->flags & WMI_REG_NAME_LIST) {
		*place += sizeof(u16) + bytes; /* the next one */
		return chars;
	}
	digits = snprintf(number, sizeof(number), "%u", i);
	return chars + max(gb_ascii_to_utf16(number, out + chars, digits + 1), 0);
}

static bool fill_block(const struct wmi_reg_info *info, u32 room, const struct wmi_reg_block *from, struct block *b)
{
	char pdo[GB_DEVNODE_NAME] = "";
	WCHAR *name = kmalloc_array(MOST_NAME_CHARS + 1, sizeof(WCHAR), GFP_KERNEL);
	u32 i, chars, place = from->names, most;
	u16 bytes;
	bool ok = false;

	b->guid = from->guid;
	b->flags = from->flags;
	b->count = from->count;
	if ((from->flags & WMI_REG_PDO) && !gb_devnode_instance(from->pdo, pdo, sizeof(pdo)))
		goto out;
	if (!(from->flags & WMI_REG_STATIC) || !from->count) {
		ok = true;
		goto out;
	}
	if (!name || from->count > MOST_NAMES)
		goto out;
	most = from->count * (MOST_NAME_CHARS + 2) * sizeof(WCHAR);
	b->names = kvzalloc(most, GFP_KERNEL);
	if (!b->names)
		goto out;
	for (i = 0; i < from->count; i++) {
		chars = make_name(info, room, from, pdo, i, &place, name);
		if (!chars)
			goto out;
		name[chars++] = 0;
		bytes = (u16)(chars * sizeof(WCHAR));
		memcpy(b->names + b->name_bytes, &bytes, sizeof(bytes));
		memcpy(b->names + b->name_bytes + sizeof(bytes), name, bytes);
		b->name_bytes += sizeof(bytes) + bytes;
	}
	ok = true;
out:
	kfree(name);
	return ok;
}

/* @info: one or more of them, each says where the next is */
static struct offer *make_offer(const struct wmi_reg_info *info, u32 room)
{
	const struct wmi_reg_info *r;
	struct offer *o;
	u32 at, i, blocks = 0;

	for (at = 0; at + sizeof(*r) <= room; at += r->next) {
		r = (const void *)((const u8 *)info + at);
		if (struct_size(r, blocks, r->count) > room - at)
			return NULL;
		blocks += r->count;
		if (!r->next)
			break;
	}
	o = kvzalloc(struct_size(o, blocks, blocks), GFP_KERNEL);
	if (!o)
		return NULL;
	kref_init(&o->refs);
	o->count = blocks;
	blocks = 0;
	for (at = 0; at + sizeof(*r) <= room; at += r->next) {
		r = (const void *)((const u8 *)info + at);
		if (!o->key) {
			o->key = copy_text(r, room - at, r->key);
			o->resource = copy_text(r, room - at, r->resource);
		}
		for (i = 0; i < r->count; i++) {
			struct block *b = &o->blocks[blocks];

			if (!(r->blocks[i].flags & WMI_REG_REMOVED) && fill_block(r, room - at, &r->blocks[i], b)) {
				blocks++;
			} else {
				kvfree(b->names);
				memset(b, 0, sizeof(*b));
			}
			if ((r->blocks[i].flags & WMI_REG_PDO) && r->blocks[i].pdo)
				gb_ob_dereference(r->blocks[i].pdo); /* the driver took a reference for this */
		}
		if (!r->next)
			break;
	}
	o->count = blocks;
	return o;
}

/* Asks a driver what it offers. The first try may be too small. */
static struct offer *ask_offer(struct provider *p)
{
	u32 room = USUAL_REG_BYTES, bytes, needed;
	struct offer *o = NULL;
	u8 minor = WMI_ASK_BLOCKS;
	NTSTATUS st;
	int tries;

	for (tries = 0; tries < 4 && room <= MOST_REG_BYTES; tries++) {
		struct wmi_reg_info *info = kvzalloc(room, GFP_KERNEL);

		if (!info)
			break;
		st = send(p, minor, NULL, info, room, &bytes);
		memcpy(&needed, info, sizeof(needed));
		if (NT_SUCCESS(st) && bytes >= sizeof(*info))
			o = make_offer(info, bytes);
		kvfree(info);
		if (o)
			break;
		if (bytes == sizeof(needed) && needed > room)
			room = needed;
		else if (minor == WMI_ASK_BLOCKS)
			minor = WMI_ASK_BLOCKS_OLD;
		else
			break;
	}
	return o;
}

static bool is_wanted(const GUID *guid, bool data)
{
	const struct wanted *w;

	list_for_each_entry(w, &all_wanted, node)
		if (w->data == data && !memcmp(&w->guid, guid, sizeof(*guid)))
			return true;
	return false;
}

/* Between begin_request() and end_request() */
static void learn(struct provider *p)
{
	struct offer *o, *old;
	u32 i, bytes;
	bool events, data;

	mutex_lock(&p->learning);
	if (READ_ONCE(p->known)) {
		mutex_unlock(&p->learning);
		return;
	}
	WRITE_ONCE(p->known, true); /* unless it says meanwhile that something has changed */
	o = ask_offer(p);
	mutex_lock(&data_lock);
	old = p->offer;
	p->offer = o;
	if (o)
		kref_get(&o->refs);
	mutex_unlock(&data_lock);
	put_offer(old);
	mutex_unlock(&p->learning);
	for (i = 0; o && i < o->count; i++) {
		mutex_lock(&data_lock);
		events = is_wanted(&o->blocks[i].guid, false);
		data = (o->blocks[i].flags & WMI_REG_EXPENSIVE) && is_wanted(&o->blocks[i].guid, true);
		mutex_unlock(&data_lock);
		if (events)
			send(p, WMI_ENABLE_EVENTS, &o->blocks[i].guid, NULL, 0, &bytes);
		if (data)
			send(p, WMI_ENABLE_COLLECTION, &o->blocks[i].guid, NULL, 0, &bytes);
	}
	put_offer(o);
}

/* Asks all drivers that have something new. */
static void learn_all(void)
{
	struct provider *p;
	bool found;

	do {
		found = false;
		mutex_lock(&data_lock);
		list_for_each_entry(p, &all_providers, node)
			if (!p->known && begin_request(p)) {
				found = true;
				break;
			}
		mutex_unlock(&data_lock);
		if (found) {
			learn(p);
			end_request(p);
		}
	} while (found);
}

static void learn_on_worker(void *unused)
{
	(void)unused;
	learn_all();
}

/* A driver may register before it can answer. It is asked a little later, or when a program wants something first. */
static void learn_later(struct work_struct *work)
{
	(void)work;
	gb_on_system_worker(learn_on_worker, NULL);
}
static DECLARE_WORK(learn_work, learn_later);

static struct provider *find_provider(PDEVICE_OBJECT device)
{
	struct provider *p;

	list_for_each_entry(p, &all_providers, node)
		if (p->device == device)
			return p;
	return NULL;
}

static NTSTATUS add_provider(PDEVICE_OBJECT device)
{
	struct provider *p = kzalloc(sizeof(*p), GFP_KERNEL);

	if (!p)
		return STATUS_INSUFFICIENT_RESOURCES;
	kref_init(&p->refs);
	mutex_init(&p->learning);
	p->device = device;
	gb_ob_reference(device);
	mutex_lock(&data_lock);
	if (find_provider(device)) {
		mutex_unlock(&data_lock);
		kref_put(&p->refs, free_provider);
		return STATUS_SUCCESS;
	}
	list_add_tail(&p->node, &all_providers);
	mutex_unlock(&data_lock);
	schedule_work(&learn_work);
	return STATUS_SUCCESS;
}

/* The driver has no request any more after this. */
static NTSTATUS remove_provider(PDEVICE_OBJECT device)
{
	struct provider *p;

	mutex_lock(&data_lock);
	p = find_provider(device);
	if (p) {
		p->gone = true;
		list_del(&p->node);
	}
	mutex_unlock(&data_lock);
	if (!p)
		return STATUS_INVALID_PARAMETER;
	wait_event(request_over, !READ_ONCE(p->requests));
	kref_put(&p->refs, free_provider);
	return STATUS_SUCCESS;
}

NTSTATUS gb_wmi_register(PDEVICE_OBJECT device, u32 action)
{
	struct provider *p;

	if (action & WITH_CALLBACK)
		return STATUS_SUCCESS;
	switch (action & ACTION_MASK) {
	case WMI_ACTION_REGISTER:
		return add_provider(device);
	case ACTION_DEREGISTER:
	case ACTION_BLOCK_REQUESTS:
		return remove_provider(device);
	case ACTION_REREGISTER:
	case ACTION_UPDATE:
		mutex_lock(&data_lock);
		p = find_provider(device);
		if (p)
			WRITE_ONCE(p->known, false);
		mutex_unlock(&data_lock);
		if (!p)
			return STATUS_INVALID_PARAMETER;
		schedule_work(&learn_work);
		return STATUS_SUCCESS;
	default:
		return STATUS_INVALID_PARAMETER;
	}
}

void gb_wmi_forget(PDEVICE_OBJECT device)
{
	remove_provider(device);
}

void gb_wmi_data_stop(void)
{
	struct provider *p;
	PDEVICE_OBJECT device;

	cancel_work_sync(&learn_work);
	do {
		mutex_lock(&data_lock);
		p = list_first_entry_or_null(&all_providers, struct provider, node);
		device = p ? p->device : NULL;
		mutex_unlock(&data_lock);
		if (device)
			remove_provider(device);
	} while (device);
}

/* ---- Who has a block ---- */

static void end_matches(struct match *all, u32 count)
{
	u32 i;

	for (i = 0; i < count; i++) {
		put_offer(all[i].offer);
		end_request(all[i].provider);
	}
	kfree(all);
}

static struct match *find_matches(const GUID *guid, u32 *count)
{
	struct match *all = NULL;
	struct provider *p;
	u32 room = 0, n, i;

	learn_all();
	mutex_lock(&data_lock);
again:
	n = 0;
	list_for_each_entry(p, &all_providers, node)
		for (i = 0; p->offer && i < p->offer->count; i++) {
			if (memcmp(&p->offer->blocks[i].guid, guid, sizeof(*guid)))
				continue;
			if (all && n < room && begin_request(p)) {
				kref_get(&p->offer->refs);
				all[n] = (struct match){ p, p->offer, &p->offer->blocks[i] };
			}
			n++;
		}
	if (n && !all) {
		room = n;
		all = kcalloc(room, sizeof(*all), GFP_KERNEL);
		if (all)
			goto again;
		n = 0;
	}
	mutex_unlock(&data_lock);
	*count = n;
	return all;
}

bool gb_wmi_has_block(const GUID *guid)
{
	u32 count;
	struct match *all = find_matches(guid, &count);

	end_matches(all, count);
	return count;
}

/* ---- Questions ---- */

static u64 now(void)
{
	return ktime_get_real_ns() / 100 + GB_EPOCH_DIFF_100NS;
}

static u32 name_flags(const struct block *b)
{
	return !(b->flags & WMI_REG_STATIC) ? 0 : WNODE_STATIC_NAMES | (b->flags & WMI_REG_PDO ? WNODE_PDO_NAMES : 0);
}

/* A part of the answer that has this many bytes. Without room for it, it only counts. */
static bool take_room(struct gb_wmi_answer *a, u32 begin, u32 bytes)
{
	if (!a->full && begin + bytes <= a->room) {
		struct wnode *node = (struct wnode *)(a->out + begin);

		node->time = now();
		node->next = 0;
		if (a->last)
			a->last->next = (u32)((u8 *)node - (u8 *)a->last);
		a->last = node;
	} else {
		a->full = true;
	}
	a->needed = begin + bytes;
	a->parts++;
	return !a->full;
}

/* The names that the driver gave when it registered go behind its data. */
static void add_names(struct wnode_all *node, const struct block *b, u32 at)
{
	u32 *places = (u32 *)((u8 *)node + at), place = at + b->count * sizeof(u32), used = 0, i;
	u16 bytes;

	node->names = at;
	for (i = 0; i < b->count; i++) {
		places[i] = place + used;
		memcpy(&bytes, b->names + used, sizeof(bytes));
		used += sizeof(bytes) + bytes;
	}
	memcpy((u8 *)node + place, b->names, b->name_bytes);
}

static void ask_all_of(const struct match *m, struct gb_wmi_answer *a)
{
	struct wnode_all small, *node = &small;
	const u32 begin = ALIGN(a->needed, ONE_ALIGN), flags = name_flags(m->block);
	u32 room = sizeof(small), bytes, end;
	NTSTATUS st;

	if (!a->full && begin + sizeof(*node) <= a->room) {
		node = (struct wnode_all *)(a->out + begin);
		room = a->room - begin;
	}
	memset(node, 0, sizeof(*node));
	node->head.bytes = sizeof(node->head);
	node->head.guid = m->block->guid;
	node->head.flags = WNODE_ALL_DATA | flags;
	st = send(m->provider, WMI_ASK_ALL, &m->block->guid, node, room, &bytes);
	if (!NT_SUCCESS(st) || bytes < sizeof(struct wnode)) {
		a->problem = NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
		return;
	}
	end = node->head.flags & WNODE_TOO_SMALL ? ((struct too_small *)node)->needed : node->head.bytes;
	bytes = flags ? ALIGN(ALIGN(end, NAMES_ALIGN) + m->block->count * sizeof(u32) + m->block->name_bytes, ALL_ALIGN) : end;
	if (node == &small || (node->head.flags & WNODE_TOO_SMALL))
		a->full = true;
	if (!take_room(a, begin, bytes) || !flags)
		return;
	memset((u8 *)node + end, 0, bytes - end);
	add_names(node, m->block, ALIGN(end, NAMES_ALIGN));
	node->head.bytes = bytes;
}

NTSTATUS gb_wmi_ask_all(const GUID *guid, struct gb_wmi_answer *a)
{
	u32 count, i;
	struct match *all = find_matches(guid, &count);

	if (!count)
		a->problem = STATUS_WMI_GUID_NOT_FOUND;
	for (i = 0; i < count; i++)
		ask_all_of(&all[i], a);
	end_matches(all, count);
	return a->parts ? STATUS_SUCCESS : a->problem;
}

/* Which instance has this name? Capitals make no difference. */
static bool find_instance(const struct block *b, const WCHAR *name, u32 chars, u32 *instance)
{
	u32 at = 0, i, k;
	u16 bytes;

	for (i = 0; i < b->count; i++, at += sizeof(bytes) + bytes) {
		const WCHAR *here = (const WCHAR *)(b->names + at + sizeof(bytes));

		memcpy(&bytes, b->names + at, sizeof(bytes));
		if (bytes / sizeof(WCHAR) != chars + 1) /* it has an end */
			continue;
		for (k = 0; k < chars && gb_upcase_wchar(here[k]) == gb_upcase_wchar(name[k]); k++)
			;
		if (k == chars) {
			*instance = i;
			return true;
		}
	}
	return false;
}

/* Is this the driver for the instance? One that did not say the names of its instances has to look itself. */
static bool aim(const struct match *m, struct wnode_single *node, const WCHAR *name, u32 chars)
{
	const u32 flags = name_flags(m->block);

	node->head.flags = (node->head.flags & ~(WNODE_STATIC_NAMES | WNODE_PDO_NAMES)) | flags;
	return !flags || find_instance(m->block, name, chars, &node->instance);
}

NTSTATUS gb_wmi_ask_one(const GUID *guid, const UNICODE_STRING *name, struct gb_wmi_answer *a)
{
	const u32 begin = ALIGN(a->needed, ONE_ALIGN), chars = name->Length / sizeof(WCHAR);
	const u32 size = ALIGN(SINGLE_HEAD + (u32)sizeof(u16) + name->Length, ONE_ALIGN);
	struct match *all;
	struct wnode_single *node;
	u32 count, i, bytes, room;
	u8 *own = NULL;
	NTSTATUS st = STATUS_WMI_INSTANCE_NOT_FOUND;

	if (a->full || begin + size > a->room) {
		own = kzalloc(size, GFP_KERNEL);
		if (!own)
			return STATUS_INSUFFICIENT_RESOURCES;
	}
	node = (struct wnode_single *)(own ? own : a->out + begin);
	room = own ? size : a->room - begin;
	all = find_matches(guid, &count);
	if (!count)
		st = STATUS_WMI_GUID_NOT_FOUND;
	for (i = 0; i < count; i++) {
		memset(node, 0, size);
		node->head.bytes = size;
		node->head.guid = *guid;
		node->head.flags = WNODE_SINGLE_INSTANCE;
		node->name = SINGLE_HEAD;
		node->whole.data = size;
		memcpy((u8 *)node + node->name, &name->Length, sizeof(u16));
		memcpy((u8 *)node + node->name + sizeof(u16), name->Buffer, name->Length);
		if (!aim(&all[i], node, name->Buffer, chars))
			continue;
		st = send(all[i].provider, WMI_ASK_ONE, guid, node, room, &bytes);
		if (NT_SUCCESS(st) && bytes >= sizeof(struct wnode))
			break;
	}
	if (i < count) {
		if (own || (node->head.flags & WNODE_TOO_SMALL))
			a->full = true;
		take_room(a, begin, node->head.flags & WNODE_TOO_SMALL ? ((struct too_small *)node)->needed : node->head.bytes);
	} else {
		a->problem = st;
	}
	end_matches(all, count);
	kfree(own);
	return i < count ? STATUS_SUCCESS : st;
}

NTSTATUS gb_wmi_answer_end(struct gb_wmi_answer *a, const GUID *guid, u64 handle, u32 *bytes)
{
	struct too_small *small = (struct too_small *)a->out;

	*bytes = 0;
	if (!a->parts)
		return a->problem;
	*bytes = a->needed;
	if (!a->full)
		return STATUS_SUCCESS;
	memset(small, 0, sizeof(*small));
	small->head.bytes = sizeof(*small);
	small->head.time = handle;
	small->head.guid = *guid;
	small->head.flags = WNODE_TOO_SMALL;
	small->needed = a->needed;
	*bytes = sizeof(*small);
	return STATUS_SUCCESS;
}

NTSTATUS gb_wmi_change(const GUID *guid, struct wnode_single *node, u32 in, u32 room, u32 *bytes)
{
	const u32 kind = node->head.flags & (WNODE_SINGLE_INSTANCE | WNODE_SINGLE_ITEM | WNODE_METHOD);
	const u8 minor = kind == WNODE_SINGLE_INSTANCE ? WMI_CHANGE_INSTANCE : kind == WNODE_SINGLE_ITEM ? WMI_CHANGE_ITEM : WMI_EXECUTE_METHOD;
	const u32 data = kind == WNODE_SINGLE_INSTANCE ? node->whole.data : node->part.data;
	const u32 data_bytes = kind == WNODE_SINGLE_INSTANCE ? node->whole.bytes : node->part.bytes;
	struct match *all;
	const WCHAR *name;
	u32 count, i;
	u16 name_bytes;
	NTSTATUS st = STATUS_WMI_INSTANCE_NOT_FOUND;

	*bytes = 0;
	if (node->head.bytes != in || node->name > in - sizeof(u16) || data > in || data_bytes > in - data)
		return STATUS_UNSUCCESSFUL;
	memcpy(&name_bytes, (u8 *)node + node->name, sizeof(name_bytes));
	if (name_bytes > in - node->name - sizeof(u16))
		return STATUS_UNSUCCESSFUL;
	name = (const WCHAR *)((u8 *)node + node->name + sizeof(u16));
	node->head.guid = *guid;
	all = find_matches(guid, &count);
	if (!count)
		st = STATUS_WMI_GUID_NOT_FOUND;
	for (i = 0; i < count; i++) {
		if (!aim(&all[i], node, name, name_bytes / sizeof(WCHAR)))
			continue;
		st = send(all[i].provider, minor, guid, node, minor == WMI_EXECUTE_METHOD ? room : in, bytes);
		if (st != STATUS_WMI_INSTANCE_NOT_FOUND && st != STATUS_WMI_GUID_NOT_FOUND)
			break;
	}
	end_matches(all, count);
	return st;
}

/* ---- Who wants to know ---- */

static void tell(const GUID *guid, bool data, u8 minor)
{
	u32 count, i, bytes;
	struct match *all = find_matches(guid, &count);

	for (i = 0; i < count; i++)
		if (!data || (all[i].block->flags & WMI_REG_EXPENSIVE))
			send(all[i].provider, minor, guid, NULL, 0, &bytes);
	end_matches(all, count);
}

void gb_wmi_want(const GUID *guid, bool data)
{
	struct wanted *w, *more = kzalloc(sizeof(*more), GFP_KERNEL);

	if (!more)
		return;
	mutex_lock(&data_lock);
	list_for_each_entry(w, &all_wanted, node)
		if (w->data == data && !memcmp(&w->guid, guid, sizeof(*guid))) {
			w->count++;
			mutex_unlock(&data_lock);
			kfree(more);
			return;
		}
	more->guid = *guid;
	more->data = data;
	more->count = 1;
	list_add_tail(&more->node, &all_wanted);
	mutex_unlock(&data_lock);
	tell(guid, data, data ? WMI_ENABLE_COLLECTION : WMI_ENABLE_EVENTS);
}

void gb_wmi_unwant(const GUID *guid, bool data)
{
	struct wanted *w, *last = NULL;

	mutex_lock(&data_lock);
	list_for_each_entry(w, &all_wanted, node)
		if (w->data == data && !memcmp(&w->guid, guid, sizeof(*guid))) {
			if (!--w->count)
				last = w;
			break;
		}
	if (last)
		list_del(&last->node);
	mutex_unlock(&data_lock);
	if (last)
		tell(guid, data, data ? WMI_DISABLE_COLLECTION : WMI_DISABLE_EVENTS);
	kfree(last);
}

/* ---- Lists ---- */

struct listed_block {
	GUID guid;
	u32 rest[5];
};
struct block_list {
	u32 all, here;
	struct listed_block blocks[];
};

NTSTATUS gb_wmi_list_blocks(void *out, u32 room, u32 *bytes)
{
	struct block_list *list = out;
	const struct provider *p;
	u32 i, most, all = 0, here = 0;

	if (room < sizeof(*list))
		return STATUS_BUFFER_TOO_SMALL;
	learn_all();
	most = (room - sizeof(*list)) / sizeof(list->blocks[0]);
	mutex_lock(&data_lock);
	list_for_each_entry(p, &all_providers, node)
		for (i = 0; p->offer && i < p->offer->count; i++, all++)
			if (here < most) {
				memset(&list->blocks[here], 0, sizeof(list->blocks[0]));
				list->blocks[here++].guid = p->offer->blocks[i].guid;
			}
	mutex_unlock(&data_lock);
	list->all = all;
	list->here = here;
	*bytes = struct_size(list, blocks, here);
	return STATUS_SUCCESS;
}

struct description {
	u32 key, resource, kind;
};
struct description_list {
	u32 count;
	struct description all[];
};

static u32 text_bytes(const WCHAR *text)
{
	u32 chars = 0;

	while (text[chars])
		chars++;
	return (chars + 1) * sizeof(WCHAR);
}

static bool same_text(const WCHAR *a, const WCHAR *b)
{
	const u32 bytes = text_bytes(a);

	return bytes == text_bytes(b) && !memcmp(a, b, bytes);
}

/* data_lock held. Several devices of a driver have the same description. */
static bool is_first_with(const struct provider *p)
{
	const struct provider *other;

	if (!p->offer || !p->offer->key || !p->offer->resource)
		return false;
	list_for_each_entry(other, &all_providers, node) {
		if (other == p)
			return true;
		if (other->offer && other->offer->key && other->offer->resource && same_text(other->offer->key, p->offer->key) &&
		    same_text(other->offer->resource, p->offer->resource))
			return false;
	}
	return true;
}

static u32 put_text(u8 *out, u32 at, const WCHAR *text)
{
	const u32 bytes = text_bytes(text);

	memcpy(out + at, text, bytes);
	return at + bytes;
}

NTSTATUS gb_wmi_list_descriptions(void *out, u32 room, u32 *bytes)
{
	struct description_list *list = out;
	const struct provider *p;
	u32 count = 1, needed = sizeof(OWN_FILE) + sizeof(OWN_RESOURCE), at, i = 0;

	if (room < struct_size(list, all, 1))
		return STATUS_INVALID_PARAMETER;
	learn_all();
	mutex_lock(&data_lock);
	list_for_each_entry(p, &all_providers, node)
		if (is_first_with(p)) {
			count++;
			needed += text_bytes(p->offer->key) + text_bytes(p->offer->resource);
		}
	needed += struct_size(list, all, count);
	if (needed > room) {
		list->count = needed;
		*bytes = sizeof(*list);
	} else {
		list->count = count;
		at = struct_size(list, all, count);
		list->all[i].key = at;
		list->all[i].resource = put_text(out, at, OWN_FILE);
		at = put_text(out, list->all[i].resource, OWN_RESOURCE);
		list->all[i++].kind = IS_A_FILE;
		list_for_each_entry(p, &all_providers, node)
			if (is_first_with(p)) {
				list->all[i].key = at;
				list->all[i].resource = put_text(out, at, p->offer->key);
				at = put_text(out, list->all[i].resource, p->offer->resource);
				list->all[i++].kind = 0;
			}
		*bytes = needed;
	}
	mutex_unlock(&data_lock);
	return STATUS_SUCCESS;
}
