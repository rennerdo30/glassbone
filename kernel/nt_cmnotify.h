/* SPDX-License-Identifier: GPL-2.0-only */
/* What programs hear of devices that come and go (nt_cmnotify.c) */
#ifndef _GLASSBONE_NT_CMNOTIFY_H
#define _GLASSBONE_NT_CMNOTIFY_H

#include "nt_abi.h"
#include "nt_pnp.h"
#include "nt_pnp_notify.h"

struct gb_cmnotify;

size_t gb_cmnotify_size(void);
struct gb_cmnotify *gb_cmnotify_create(void *storage);
void gb_cmnotify_exit(void);
void gb_cmnotify_close(struct gb_cmnotify *l);
void gb_cmnotify_free(struct gb_cmnotify *l);
NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *l, const u64 *a, u64 *info, bool *published);

/* An interface can be used now, or no longer. Does not sleep. */
void gb_cmnotify_interface(const GUID *class, const char *link, bool is_there);

enum gb_cm_device_event {
	GB_CM_DEVICE_FOUND,
	GB_CM_DEVICE_STARTED,
	GB_CM_DEVICE_REMOVED,
};

void gb_cmnotify_device(const char *device, enum gb_cm_device_event event);
/* A device stopped, but is still there. gb_cmnotify_device() does this, too. */
void gb_cmnotify_devices_changed(void);
/*
 * To the programs that have this device open. With GB_PNP_QUERY_REMOVE it waits for their answers, and when one of them
 * refuses @veto says who.
 */
NTSTATUS gb_cmnotify_target(PDEVICE_OBJECT pdo, enum gb_pnp_target_event event, struct gb_pnp_veto *veto);

#endif
