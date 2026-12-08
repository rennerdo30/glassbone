/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Glassbone driver host: manages loaded PE64 .sys drivers and NT devices.
 */
#ifndef _GLASSBONE_DRIVER_HOST_H
#define _GLASSBONE_DRIVER_HOST_H

#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/types.h>

#include "../include/glassbone_uapi.h"
#include "nt_abi.h"

struct gb_loaded_driver;

struct gb_nt_device {
	struct list_head          list;
	struct gb_loaded_driver  *owner;
	DEVICE_OBJECT            *dev_obj;
	char                      name[GLASSBONE_MAX_NAME];
};

struct gb_pool_alloc {
	struct list_head list;
	void            *ptr;
	size_t           size;
	u32              tag;
};

struct gb_loaded_driver {
	struct list_head   list;
	u32                id;
	char               name[GLASSBONE_MAX_NAME];
	void              *image_base;
	u32                image_size;
	u32                entry_rva;
	DRIVER_OBJECT     *drv_obj;
	struct list_head   devices;
	struct list_head   allocs;
	spinlock_t         alloc_lock;
};

int  gb_driver_host_init(void);
void gb_driver_host_exit(void);

int gb_host_load_driver(const char *name, const u8 *raw, size_t raw_size,
			struct gb_load_driver *resp);
int gb_host_unload_driver(const char *name);
int gb_host_list_drivers(struct gb_list_drivers *out);
int gb_host_device_ioctl(struct gb_device_ioctl *req,
			 const void *in_buf, void *out_buf);
bool gb_host_device_exists(const char *name);

/* Hooks called by nt_exports.c (IoCreateDevice / IoDeleteDevice) */
NTSTATUS gb_host_register_device(PDRIVER_OBJECT drv_obj,
				 ULONG dev_ext_size,
				 PUNICODE_STRING dev_name,
				 ULONG dev_type,
				 ULONG dev_chars,
				 BOOLEAN exclusive,
				 PDEVICE_OBJECT *out_dev);
void gb_host_unregister_device(PDEVICE_OBJECT dev_obj);

/* Current driver context during DriverEntry / dispatch for pool attribution */
struct gb_loaded_driver *gb_current_driver(void);

#endif /* _GLASSBONE_DRIVER_HOST_H */
