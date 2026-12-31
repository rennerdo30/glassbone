/* SPDX-License-Identifier: GPL-2.0-only */
/* The registrar of NETIO.SYS (NMR), where the parts of the network find each other. Its interface is documented (netioddk.h). */
#ifndef _GLASSBONE_NT_NMR_H
#define _GLASSBONE_NT_NMR_H

#include "nt_abi.h"

struct gb_nmr_module {
	u16 length, rest;
	u32 type;
	GUID guid;
};
#define GB_NMR_BY_GUID 1U /* the type of a module's name */

struct gb_nmr_instance {
	u16 version, size;
	u32 rest;
	const GUID *interface;
	const struct gb_nmr_module *module;
	u32 number, rest2;
	const void *specific;
};
struct gb_nmr_provider {
	u16 version, length;
	u32 rest;
	PVOID attach, detach, cleanup;
	struct gb_nmr_instance instance;
};

/* Offers an interface to the drivers. On the thread of a driver, and only when NETIO.SYS is there. */
NTSTATUS gb_nmr_offer(const struct gb_nmr_provider *provider, PVOID context, HANDLE *registration);

/* The tables of the network for drivers (nt_nsi_driver.c) */
void gb_nsi_offer_to_drivers(void);

#endif
