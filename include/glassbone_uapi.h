/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Glassbone UAPI - userspace <-> kernel interface for /dev/glassbone.
 */
#ifndef _GLASSBONE_UAPI_H
#define _GLASSBONE_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <linux/types.h>
#include <stdint.h>
#include <sys/ioctl.h>
#endif

#define GLASSBONE_DEVICE_PATH   "/dev/glassbone"
#define GLASSBONE_IOC_MAGIC     'G'

#define GLASSBONE_MAX_NAME      128
#define GLASSBONE_MAX_DRIVERS   32
#define GLASSBONE_MAX_IMAGE_SZ  (16U * 1024U * 1024U)
#define GLASSBONE_MAX_IOCTL_BUF (64U * 1024U)

struct gb_load_driver {
	char name[GLASSBONE_MAX_NAME];
	__u64 image_ptr;     /* userspace pointer to PE64 .sys bytes */
	__u32 image_size;    /* byte length of .sys file */
	__u32 flags;         /* reserved (0) */
	__s32 nt_status;     /* out: NTSTATUS returned by DriverEntry */
	__u32 driver_id;     /* out: assigned driver ID */
	char device_name[GLASSBONE_MAX_NAME]; /* out: first created NT device name */
};

struct gb_unload_driver {
	char name[GLASSBONE_MAX_NAME]; /* driver name or NT device name */
};

struct gb_driver_info {
	__u32 driver_id;
	__u32 image_size;
	__u64 image_base;
	__u64 entry_point;
	__u32 alloc_count;
	__u32 flags;
	char name[GLASSBONE_MAX_NAME];
	char device_name[GLASSBONE_MAX_NAME];
};

struct gb_list_drivers {
	__u32 count; /* in: capacity, out: actual count */
	__u32 reserved;
	struct gb_driver_info drivers[GLASSBONE_MAX_DRIVERS];
};

struct gb_device_ioctl {
	char device_name[GLASSBONE_MAX_NAME]; /* e.g. "\Device\GlassboneHello" */
	__u32 ioctl_code;                     /* Windows CTL_CODE */
	__u32 in_len;
	__u64 in_ptr;                         /* userspace input buffer */
	__u32 out_len;                        /* in: output buffer capacity */
	__u32 bytes_returned;                 /* out: IoStatus.Information */
	__u64 out_ptr;                        /* userspace output buffer */
	__s32 nt_status;                      /* out: IoStatus.Status / return */
	__u32 reserved;
};

#define GLASSBONE_IOC_LOAD_DRIVER   _IOWR(GLASSBONE_IOC_MAGIC, 1, struct gb_load_driver)
#define GLASSBONE_IOC_UNLOAD_DRIVER _IOW(GLASSBONE_IOC_MAGIC,  2, struct gb_unload_driver)
#define GLASSBONE_IOC_LIST_DRIVERS  _IOWR(GLASSBONE_IOC_MAGIC, 3, struct gb_list_drivers)
#define GLASSBONE_IOC_DEVICE_IOCTL  _IOWR(GLASSBONE_IOC_MAGIC, 4, struct gb_device_ioctl)

#endif /* _GLASSBONE_UAPI_H */
