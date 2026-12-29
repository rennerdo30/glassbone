/* SPDX-License-Identifier: GPL-2.0-only */
/* The data that drivers offer under a GUID, and asking them for it (nt_wmi_data.c). nt_wmi.c has the device for programs. */
#ifndef _GLASSBONE_NT_WMI_DATA_H
#define _GLASSBONE_NT_WMI_DATA_H

#include "nt_abi.h"

/* WNODE_HEADER: what every answer and every event begins with */
struct wnode {
	u32 bytes;
	u32 provider;
	u32 version;
	u32 next; /* where the next one is, 0 for the last */
	u64 time; /* in a request: the handle */
	GUID guid;
	u32 client;
	u32 flags;
};
#define WNODE_ALL_DATA        0x00000001U
#define WNODE_SINGLE_INSTANCE 0x00000002U
#define WNODE_SINGLE_ITEM     0x00000004U
#define WNODE_TOO_SMALL       0x00000020U
#define WNODE_STATIC_NAMES    0x00000080U
#define WNODE_METHOD          0x00008000U
#define WNODE_PDO_NAMES       0x00010000U
#define WNODE_TRACED          0x00020000U
struct too_small {
	struct wnode head;
	u32 needed, rest;
};
struct wnode_all {
	struct wnode head;
	u32 data, instances, names; /* where they are */
	u32 places[3];              /* where the data of each instance is and how long, or the length that all of them have */
};
struct wnode_single {
	struct wnode head;
	u32 name, instance;
	union {
		struct { u32 data, bytes; } whole;
		struct { u32 item, data, bytes; } part; /* also for a method */
	};
};

#define STATUS_WMI_GUID_NOT_FOUND     ((NTSTATUS)0xC0000295L)
#define STATUS_WMI_INSTANCE_NOT_FOUND ((NTSTATUS)0xC0000296L)

/* What a driver is asked: IRP_MJ_SYSTEM_CONTROL with one of these (IRP_MN_QUERY_ALL_DATA and those after it) */
#define IRP_MJ_SYSTEM_CONTROL  0x17
#define WMI_ASK_ALL            0U
#define WMI_ASK_ONE            1U
#define WMI_CHANGE_INSTANCE    2U
#define WMI_CHANGE_ITEM        3U
#define WMI_ENABLE_EVENTS      4U
#define WMI_DISABLE_EVENTS     5U
#define WMI_ENABLE_COLLECTION  6U
#define WMI_DISABLE_COLLECTION 7U
#define WMI_ASK_BLOCKS_OLD     8U
#define WMI_EXECUTE_METHOD     9U
#define WMI_ASK_BLOCKS         11U

/* WMIREGINFO: which blocks a driver has. Places count from its start; texts have their length in front. */
struct wmi_reg_block {
	GUID guid;
	u32 flags, count;
	union {
		u32 names;
		PDEVICE_OBJECT pdo;
	};
};
struct wmi_reg_info {
	u32 bytes, next, key, resource, count, rest;
	struct wmi_reg_block blocks[];
};
#define WMI_REG_EXPENSIVE      0x00000001U
#define WMI_REG_NAME_LIST      0x00000004U
#define WMI_REG_BASE_NAME      0x00000008U
#define WMI_REG_PDO            0x00000020U
#define WMI_REG_REMOVED        0x00010000U
#define WMI_REG_STATIC         (WMI_REG_NAME_LIST | WMI_REG_BASE_NAME | WMI_REG_PDO)
#define WMI_ACTION_REGISTER    1U

/* The kernel's own blocks: what its device does with IRP_MJ_SYSTEM_CONTROL (nt_wmi_own.c) */
NTSTATUS NTAPI gb_wmi_own_control(PDEVICE_OBJECT device, PIRP irp);

/* An answer that several drivers may have a part in */
struct gb_wmi_answer {
	u8 *out;
	u32 room;         /* at least a struct wnode_all */
	u32 needed;       /* so far, also when there was no room for it */
	u32 parts;        /* that came */
	bool full;
	struct wnode *last;
	NTSTATUS problem; /* of a driver that said nothing */
};

/* IoWMIRegistrationControl; and a device that goes away without a word */
NTSTATUS gb_wmi_register(PDEVICE_OBJECT device, u32 action);
void gb_wmi_forget(PDEVICE_OBJECT device);
void gb_wmi_data_stop(void);

bool gb_wmi_has_block(const GUID *guid);
/* All data of a block, and that of one instance. The name has no end. */
NTSTATUS gb_wmi_ask_all(const GUID *guid, struct gb_wmi_answer *a);
NTSTATUS gb_wmi_ask_one(const GUID *guid, const UNICODE_STRING *name, struct gb_wmi_answer *a);
/* What to return, in how many bytes: the answer, or how much room it needs. @handle: goes back to the caller */
NTSTATUS gb_wmi_answer_end(struct gb_wmi_answer *a, const GUID *guid, u64 handle, u32 *bytes);
/* Changes an instance or an item of it, or calls a method: @node is the request, and the answer of a method in up to @room bytes. */
NTSTATUS gb_wmi_change(const GUID *guid, struct wnode_single *node, u32 in, u32 room, u32 *bytes);

/* Somebody listens to an event or has a block open (@data). Its driver hears of the first and the last one. */
void gb_wmi_want(const GUID *guid, bool data);
void gb_wmi_unwant(const GUID *guid, bool data);

/* The names of all blocks, and where the descriptions of their classes are */
NTSTATUS gb_wmi_list_blocks(void *out, u32 room, u32 *bytes);
NTSTATUS gb_wmi_list_descriptions(void *out, u32 room, u32 *bytes);

#endif
