/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room Ring-0 WDDM 1.1 Hardware GPU Miniport Driver (\Driver\gbwddm)
 * registering directly with Microsoft's unmodified dxgkrnl.sys via
 * IOCTL_VIDEO_DDI_INITIALIZE (DxgkInitialize).
 *
 * For Windows it is a graphics card on the PCI bus with the numbers, the name and the memory of the real one.
 * The user-mode parts of the driver (Direct3D and Vulkan) draw through Linux' driver.
 */
#ifndef _GLASSBONE_NT_WDDM_H
#define _GLASSBONE_NT_WDDM_H

#include <linux/types.h>
#include "glassbone_uapi.h"
#include "nt_abi.h"

/* Register and start the clean-room Ring-0 WDDM GPU adapter with dxgkrnl.sys. */
int  gb_wddm_register_gpu(void);
/* The monitor of this size takes the place of the one before */
void gb_wddm_connect_monitor(const struct gb_screen_size *wanted);
u32 gb_wddm_monitor_dpi(void);

/*
 * nt_wddm_card.c: what Windows knows about the graphics card. This name is for the search for a driver only, programs see the real
 * numbers of the card.
 */
#define GB_WDDM_HARDWARE_ID		"PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01"
#define GB_WDDM_MOST_CARD_MEMORY	(1ULL << 40)
const struct gb_graphics_card *gb_wddm_card(void);
long gb_ioctl_set_graphics_card(unsigned long arg);
ULONG NTAPI gb_wddm_card_bus_data(PVOID context, ULONG space, PVOID buffer, ULONG at, ULONG length);
void gb_wddm_card_describe(PDEVICE_OBJECT device, bool second);
bool gb_wddm_driver_there(const char *name);

/* nt_pointer.c: DxgkDdiSetPointerShape, DxgkDdiSetPointerPosition, and who draws the pointer */
NTSTATUS NTAPI gb_ddi_set_pointer_shape(PVOID adapter, PVOID argument);
NTSTATUS NTAPI gb_ddi_set_pointer_position(PVOID adapter, PVOID argument);
long gb_ioctl_get_pointer(unsigned long arg);

/* Two parts of the card do work: one draws, one moves memory. */
#define GB_WDDM_NODES			2U
#define GB_WDDM_PAGING_NODE		1U
/* Segments of graphics memory: for pictures, and for page tables */
#define GB_WDDM_PICTURE_SEGMENT		1U
#define GB_WDDM_TABLE_SEGMENT		2U
#define GB_WDDM_SEG1_BASE_ADDR		0xC0000000ULL
#define GB_WDDM_SEG1_CPU_ADDR		0xFFFFFFFE00000000ULL
#define GB_WDDM_SEGMENT_BYTES		0x40000000U
#define GB_WDDM_CARD_BASE_ADDR		0x100000000ULL
#define GB_WDDM_PAGING_PRIVATE_BYTES	0x130U

/* nt_wddm_mmu.c: the graphics memory of WDDM 2.0 */
#define GB_WDDM_INIT_DATA_BYTES		0x340U /* DRIVER_INITIALIZATION_DATA of WDDM 2.0 */
NTSTATUS gb_wddm_mmu_start(void);
void gb_wddm_mmu_stop(void);
NTSTATUS gb_wddm_segments3(void *out, u32 room);
NTSTATUS gb_wddm_mmu_query(PVOID dxgk_device, u32 type, void *out, u32 room);
NTSTATUS gb_wddm_mmu_paging(u32 operation, const void *argument);
void gb_wddm_mmu_functions(u8 *init_data);

/* Quiesce the WDDM adapter's vsync timer/work before dxgkrnl.sys unloads. */
void gb_wddm_quiesce(void);
NTSTATUS NTAPI gb_wddm_live_dump(const WCHAR *component, u32 problem, u64 p1, u64 p2, u64 p3, u64 p4); /* DbgkWerCaptureLiveKernelDump */

/* Tear down the WDDM GPU adapter cleanly after dxgkrnl.sys unloads on rmmod. */
void gb_wddm_exit(void);

/* Returns true if dev is the clean-room WDDM GPU PCI PDO. */
bool gb_wddm_is_gpu_pdo(PDEVICE_OBJECT dev);

/* Returns true if the WDDM GPU adapter has been started with dxgkrnl.sys. */
bool gb_wddm_is_active(void);

#endif /* _GLASSBONE_NT_WDDM_H */
