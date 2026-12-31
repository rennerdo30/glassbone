/* SPDX-License-Identifier: GPL-2.0-only */
/* What bus.sys and driver_devices.c agree on */
#ifndef BUS_H
#define BUS_H

#include <stdint.h>

#define BUS_PLUG 0x00222000U /* a bus_child */
#define BUS_PULL 0x00222004U /* a bus_child, with what is connected to it */
#define BUS_LOG  0x00222008U /* returns bus_log and starts a new one */

enum bus_child {
	BUS_FIRST,
	BUS_BELOW, /* connected to the first */
	BUS_SECOND,
	BUS_CHILDREN
};

enum bus_step {
	BUS_STARTED,
	BUS_PULLED, /* IRP_MN_SURPRISE_REMOVAL */
	BUS_REMOVED /* IRP_MN_REMOVE_DEVICE */
};

#define BUS_LOG_SIZE  16U
#define BUS_NOTE(step, child) ((step) * 16U + (child) + 1U)

struct bus_log {
	uint32_t count;
	uint32_t notes[BUS_LOG_SIZE]; /* BUS_NOTE */
};

#endif
