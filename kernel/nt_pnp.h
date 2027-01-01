/* SPDX-License-Identifier: GPL-2.0-only */
/* The Plug and Play manager: devices come, get their drivers, and go (nt_pnp.c) */
#ifndef _GLASSBONE_NT_PNP_H
#define _GLASSBONE_NT_PNP_H

#include <linux/types.h>
#include "nt_abi.h"
#include "nt_devnode.h"

struct gb_loaded_driver;

int  gb_pnp_init(void);
void gb_pnp_begin_unload(void);
void gb_pnp_end_work(void);

/* A driver that runs now and adds devices: one without a bus gets its own device */
void gb_pnp_start_driver(struct gb_loaded_driver *drv);
/* NULL: of all drivers */
void gb_pnp_forget_children_of(const DRIVER_OBJECT *driver);
/* Waits until all devices that were reported so far have been started */
void gb_pnp_settle(void);
/* The same with a limit. False after that time */
bool gb_host_pnp_wait_idle(unsigned int timeout_ms);

/* The bus has other devices than before. */
void gb_pnp_invalidate_device_relations(PDEVICE_OBJECT bus, ULONG type);

/* What programs do with a device, for instance the Device Manager and setup */
enum gb_pnp_order {
	GB_PNP_START,     /* when it does not run: with the driver that it has in the registry now */
	GB_PNP_CONFIGURE, /* choose its driver again */
	GB_PNP_ENUMERATE, /* look what is connected to it. A device that was removed by hand starts again */
	GB_PNP_REMOVE,    /* stop it, until somebody starts it or looks for new devices */
	GB_PNP_DISABLE,
	GB_PNP_EJECT,
	GB_PNP_UNINSTALL, /* stop it and forget everything that was noted about it */
};

/* PNP_VETO_TYPE: who does not want that a device stops */
enum gb_pnp_objection {
	GB_PNP_OBJECTION_PROGRAM = 3,
	GB_PNP_OBJECTION_OPEN = 5,
	GB_PNP_OBJECTION_DEVICE = 6,
	GB_PNP_OBJECTION_DRIVER = 7,
	GB_PNP_OBJECTION_STAYS_ON = 10,
};

struct gb_pnp_veto {
	u32 by;                     /* enum gb_pnp_objection */
	char name[GB_DEVNODE_NAME]; /* the device in question, or the program */
};

/* @veto: may be NULL, and then nobody waits for the end of it */
NTSTATUS gb_pnp_order(const char *instance, enum gb_pnp_order order, struct gb_pnp_veto *veto);

/* Around the life of every file of a device: a device that was pulled out stays until the last one is closed. */
void gb_host_device_opened(PDEVICE_OBJECT device);
void gb_host_device_closed(PDEVICE_OBJECT device);

bool gb_pnp_is_root_driver(const DRIVER_OBJECT *driver);
/* Was this device reported by a bus? */
bool gb_pnp_is_child(PDEVICE_OBJECT device);
/* The driver of a device without a bus: its name without ".sys" */
bool gb_host_pdo_service_name(PDEVICE_OBJECT pdo, char *out, size_t size);

#endif
