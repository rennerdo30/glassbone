// SPDX-License-Identifier: GPL-2.0-only
/*
 * What drivers learn about the network: the same tables as programs (nt_nsi.c). A driver asks NETIO.SYS, with functions such as
 * GetUnicastIpAddressTable or NsiAllocateAndGetTable, and this one asks the module of the network that has the table. On Windows
 * tcpip.sys brings those for IPv4, IPv6, TCP and UDP. Here they are Linux'.
 *
 * NETIO.SYS finds a module through its registrar. The module hands over a list of its tables: the sizes of the parts of a row, and
 * the functions that answer. How these are called is measured with a module of our own. A question does not say which table it is
 * about, so each table has functions of its own.
 *
 * Not done: the tables of NDIS (the cards themselves), which NDIS.SYS answers, and echo requests.
 */
#include <linux/kernel.h>
#include <linux/preempt.h>
#include <linux/string.h>

#include "driver_host.h"
#include "nt_abi.h"
#include "nt_exports.h"
#include "nt_nmr.h"
#include "nt_nsi.h"

#define STORE_NOW     1U /* the network as it is, not the settings that are kept: NETIO.SYS looks after those itself */
#define LAST_PART     2U
#define MOST_TABLES   40U

/* ---- The interface ---- */

struct table {
	u32 sizes[GB_NSI_PARTS];
	PVOID get_value, set_value, unknown[2];
	PVOID get, set, list, watch, unwatch;
	const void *security; /* who may ask */
	PVOID unknown2;
};
struct module {
	u16 version, size;
	u32 count;
	const struct table *tables;
};

struct part {
	u64 data;
	u32 size, rest;
};
/* All questions begin with it. */
struct entry {
	const struct module *module; /* what we said when we met, and what we gave then */
	const struct module *offered;
	u64 key;
	u32 key_size, rest;
};
struct get_question {
	struct entry about;
	u32 action, rest;
	struct part parts[GB_NSI_PARTS - 1];
};
struct list_question {
	struct get_question get;
	u32 count; /* of the rows that there is room for, and then of those that there are */
};
struct value_question {
	struct entry about;
	u32 part, rest;
	u64 data;
	u32 size, offset;
};
struct set_question {
	struct entry about;
	struct part value;
	u32 action;
};

/* ---- Our side ---- */

static struct {
	u8 id;
	struct module offered;
	struct table tables[MOST_TABLES];
	struct gb_nmr_module name;
	struct gb_nmr_provider provider;
	HANDLE registration;
} modules[] = { { GB_NSI_IPV4 }, { GB_NSI_IPV6 }, { GB_NSI_UDP }, { GB_NSI_TCP } };

/* The network is asked in a way that may sleep. */
static NTSTATUS about(const struct entry *entry, u32 table, u8 *module, struct gb_nsi_question *question)
{
	size_t i;

	if (in_atomic() || irqs_disabled()) {
		pr_warn_ratelimited("glassbone[nsi]: a driver asks for the network while it may not wait\n");
		return STATUS_UNSUCCESSFUL;
	}
	for (i = 0; i < ARRAY_SIZE(modules); i++) {
		if (entry->module != &modules[i].offered)
			continue;
		*module = modules[i].id;
		*question = (struct gb_nsi_question){ .table = table, .store = STORE_NOW };
		return STATUS_SUCCESS;
	}
	return STATUS_INVALID_PARAMETER;
}

static void take_parts(struct gb_nsi_part *to, const struct get_question *from)
{
	int i;

	to[0] = (struct gb_nsi_part){ .data = from->about.key, .size = from->about.key ? from->about.key_size : 0 };
	for (i = 1; i < GB_NSI_PARTS; i++)
		if (from->parts[i - 1].data)
			to[i] = (struct gb_nsi_part){ .data = from->parts[i - 1].data, .size = from->parts[i - 1].size };
}

static NTSTATUS get(u32 table, const struct get_question *q)
{
	struct gb_nsi_row ask = { };
	u8 module;
	NTSTATUS st = about(&q->about, table, &module, &ask.about);

	if (!NT_SUCCESS(st))
		return st;
	ask.about.action = q->action;
	take_parts(ask.part, q);
	return gb_nsi_row(module, &ask, true);
}

static NTSTATUS list(u32 table, struct list_question *q)
{
	struct gb_nsi_list ask = { };
	u8 module;
	NTSTATUS st = about(&q->get.about, table, &module, &ask.about);

	if (!NT_SUCCESS(st))
		return st;
	ask.about.action = q->get.action;
	ask.count = q->count;
	take_parts(ask.part, &q->get);
	st = gb_nsi_list(module, &ask, true);
	if (NT_SUCCESS(st))
		q->count = (u32)ask.count;
	return st;
}

static NTSTATUS get_value(u32 table, const struct value_question *q)
{
	struct gb_nsi_value ask = { .key = { .data = q->about.key, .size = q->about.key_size }, .part = q->part, .data = q->data,
				    .size = q->size, .offset = q->offset };
	u8 module;
	NTSTATUS st = about(&q->about, table, &module, &ask.about);

	return NT_SUCCESS(st) ? gb_nsi_value(module, &ask, true) : st;
}

static NTSTATUS set(u32 table, const struct set_question *q)
{
	struct gb_nsi_set ask = { .key = { .data = q->about.key, .size = q->about.key_size },
				  .value = { .data = q->value.data, .size = q->value.size } };
	u8 module;
	NTSTATUS st = about(&q->about, table, &module, &ask.about);

	if (!NT_SUCCESS(st))
		return st;
	ask.about.action = q->action;
	return gb_nsi_change_for_driver(module, &ask);
}

static NTSTATUS watch(u32 table, const struct entry *entry)
{
	return STATUS_SUCCESS;
}

static NTSTATUS unwatch(u32 table, const struct entry *entry)
{
	return STATUS_SUCCESS;
}

/* The numbers of all tables that any of the modules has (nt_nsi.c) */
#define ALL_TABLES(F) F(0) F(1) F(3) F(4) F(5) F(7) F(8) F(9) F(10) F(11) F(16) F(18) F(20) F(24) F(33) F(35)

#define FUNCTIONS(n)                                                                                            \
	static NTSTATUS NTAPI get_value_##n(const struct value_question *q) { return get_value(n, q); }         \
	static NTSTATUS NTAPI get_##n(const struct get_question *q) { return get(n, q); }                       \
	static NTSTATUS NTAPI set_##n(const struct set_question *q) { return set(n, q); }                       \
	static NTSTATUS NTAPI list_##n(struct list_question *q) { return list(n, q); }                          \
	static NTSTATUS NTAPI watch_##n(const struct entry *q) { return watch(n, q); }                          \
	static NTSTATUS NTAPI unwatch_##n(const struct entry *q) { return unwatch(n, q); }
ALL_TABLES(FUNCTIONS)

#define ENTRY(n) [n] = { .get_value = (PVOID)get_value_##n, .get = (PVOID)get_##n, .set = (PVOID)set_##n, \
			 .list = (PVOID)list_##n, .watch = (PVOID)watch_##n, .unwatch = (PVOID)unwatch_##n },
static const struct table functions[MOST_TABLES] = { ALL_TABLES(ENTRY) };

/* ---- Meeting NETIO.SYS ---- */

static const GUID interface = { 0x2227e806U, 0x8d8b, 0x11d4, { 0xab, 0xad, 0x00, 0x90, 0x27, 0x71, 0x9e, 0x09 } };
static const u32 kind = 4;

static NTSTATUS NTAPI attach_client(HANDLE binding, PVOID context, const struct gb_nmr_instance *instance, PVOID client_context,
				    const void *client, PVOID *provider_context, const void **provider)
{
	*provider_context = context;
	*provider = context;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI detach_client(PVOID provider_context)
{
	return STATUS_SUCCESS;
}

static void NTAPI cleanup_client(PVOID provider_context)
{
}

void gb_nsi_offer_to_drivers(void)
{
	size_t i;
	u32 n;

	BUILD_BUG_ON(sizeof(struct table) != 0x68 || offsetof(struct table, get) != 0x30 || sizeof(struct module) != 16);
	BUILD_BUG_ON(offsetof(struct get_question, parts) != 0x28 || offsetof(struct list_question, count) != 0x58);
	BUILD_BUG_ON(offsetof(struct value_question, size) != 0x30 || offsetof(struct set_question, action) != 0x30);
	for (i = 0; i < ARRAY_SIZE(modules); i++) {
		typeof(*modules) *m = &modules[i];
		u32 sizes[GB_NSI_PARTS];
		NTSTATUS st;

		if (m->registration)
			continue;
		m->offered = (struct module){ .size = sizeof(m->offered), .tables = m->tables };
		m->offered.count = min(gb_nsi_table_sizes(m->id, 0, sizes), MOST_TABLES);
		for (n = 0; n < m->offered.count; n++) {
			struct table *t = &m->tables[n];

			gb_nsi_table_sizes(m->id, n, sizes);
			if (!sizes[0])
				continue;
			*t = functions[n];
			memcpy(t->sizes, sizes, sizeof(sizes));
		}
		m->name = (struct gb_nmr_module){ .length = sizeof(m->name), .type = GB_NMR_BY_GUID,
			.guid = { 0xeb004a00U | m->id, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } };
		m->provider = (struct gb_nmr_provider){ .length = sizeof(m->provider), .attach = (PVOID)attach_client,
			.detach = (PVOID)detach_client, .cleanup = (PVOID)cleanup_client,
			.instance = { .size = sizeof(struct gb_nmr_instance), .interface = &interface, .module = &m->name, .specific = &kind } };
		st = gb_nmr_offer(&m->provider, &m->offered, &m->registration);
		if (!NT_SUCCESS(st))
			pr_warn("glassbone: drivers do not see the network (module %u): %08x\n", m->id, (u32)st);
	}
}
