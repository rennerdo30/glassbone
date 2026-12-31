/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room Ring-0 WDDM 1.1 Hardware GPU Miniport Driver (\Driver\gbwddm)
 * registering directly with Microsoft's unmodified dxgkrnl.sys via
 * IOCTL_VIDEO_DDI_INITIALIZE (DxgkInitialize).
 *
 * Exposes a PCI hardware GPU adapter (VirtIO 1.0 GPU, 1AF4:1050, 256 MiB VRAM)
 * with UserModeDriverName = glassbone_umd64.dll so unmodified Windows 11
 * dxgi.dll + d3d11.dll run Glassbone's clean-room Mesa OpenGL 4.3 WDDM UMD
 * behind real Ring-0 dxgkrnl.sys and dxgmms2.sys.
 */
#ifndef _GLASSBONE_NT_WDDM_H
#define _GLASSBONE_NT_WDDM_H

#include <linux/types.h>
#include "nt_abi.h"

/* Register and start the clean-room Ring-0 WDDM GPU adapter with dxgkrnl.sys. */
int  gb_wddm_register_gpu(void);
/* The monitor of this size takes the place of the one before */
void gb_wddm_connect_monitor(u32 width, u32 height, u32 dpi);
u32 gb_wddm_monitor_dpi(void);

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
#define GB_WDDM_PAGING_PRIVATE_BYTES	0x130U

/* nt_wddm_mmu.c: the graphics memory of WDDM 2.0 */
#define GB_WDDM_INIT_DATA_BYTES		0x340U /* DRIVER_INITIALIZATION_DATA of WDDM 2.0 */
NTSTATUS gb_wddm_mmu_start(void);
void gb_wddm_mmu_stop(void);
NTSTATUS gb_wddm_mmu_query(PVOID dxgk_device, u32 type, void *out, u32 room);
NTSTATUS gb_wddm_mmu_paging(u32 operation, const void *argument);
void gb_wddm_mmu_functions(u8 *init_data);

/* Quiesce the WDDM adapter's vsync timer/work before dxgkrnl.sys unloads. */
void gb_wddm_quiesce(void);

/* Tear down the WDDM GPU adapter cleanly after dxgkrnl.sys unloads on rmmod. */
void gb_wddm_exit(void);

/* Returns true if dev is the clean-room WDDM GPU PCI PDO. */
bool gb_wddm_is_gpu_pdo(PDEVICE_OBJECT dev);

/* Returns true if the WDDM GPU adapter has been started with dxgkrnl.sys. */
bool gb_wddm_is_active(void);

#endif /* _GLASSBONE_NT_WDDM_H */
