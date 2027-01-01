/* SPDX-License-Identifier: GPL-2.0-only */
/* What drivers hear of devices that come and go (nt_pnp_notify.c) */
#ifndef _GLASSBONE_NT_PNP_NOTIFY_H
#define _GLASSBONE_NT_PNP_NOTIFY_H

#include "nt_abi.h"

struct gb_loaded_driver;

enum gb_pnp_target_event {
	GB_PNP_QUERY_REMOVE,
	GB_PNP_REMOVE_CANCELLED,
	GB_PNP_REMOVE_COMPLETE,
	GB_PNP_REMOVE_PENDING, /* only programs hear this */
};

/* An interface can be used now, or no longer */
void gb_pnp_tell_interface(const GUID *class, const char *link, bool is_there);
/* To everyone who has a device of this stack open and asked to hear of it. Only GB_PNP_QUERY_REMOVE can be refused. */
NTSTATUS gb_pnp_tell_target(PDEVICE_OBJECT pdo, enum gb_pnp_target_event event);
NTSTATUS gb_pnp_unregister_notification(PVOID listener);
/* NULL: of all drivers */
void gb_pnp_forget_listeners(const struct gb_loaded_driver *driver);

#endif
