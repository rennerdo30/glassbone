// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room Ring-0 WDDM 1.1 Hardware GPU Miniport Driver (\Driver\gbwddm).
 *
 * Registers with unmodified Microsoft dxgkrnl.sys via the standard WDK
 * IOCTL_VIDEO_DDI_INITIALIZE (0x23003F) handshake on \Device\DxgKrnl and
 * exposes a PCI hardware GPU adapter (VirtIO 1.0 GPU, 1AF4:1050) pointing
 * unmodified dxgi.dll + d3d11.dll to glassbone_umd64.dll (Mesa OpenGL 4.3).
 */
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/atomic.h>
#include <linux/wait.h>
#include <linux/ktime.h>
#include <linux/version.h>
#include <linux/hrtimer.h>
#include <linux/workqueue.h>
#include <linux/math64.h>
#include <linux/uaccess.h>

#include "nt_devnode.h"
#include "nt_wddm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_cm.h"
#include "nt_ob.h"
#include "nt_file.h"
#include "nt_ps.h"
#include "driver_host.h"
#include "nt_wddm_blit.h"
#include "nt_wddm_linux.h"
#include "pe_loader.h"
#include "nt_worker.h"

/* Standard WDK IOCTL on \Device\DxgKrnl returning pfnDxgkInitialize */
#define IOCTL_VIDEO_DDI_INITIALIZE          0x0023003FU
#define IOCTL_VIDEO_DDI_INITIALIZE_V2       0x00230047U

#define DXGKDDI_INTERFACE_VERSION_WDDM1_3   0x4002U
#define DXGKDDI_WDDMv1_3                    0x1300U
#define DXGKDDI_INTERFACE_VERSION_WDDM2_0   0x5023U
#define DXGKDDI_WDDMv2                      0x2000U

/* DXGK_QUERYADAPTERINFOTYPE (WDK d3dkmddi.h) */
#define DXGKQAITYPE_UMDRIVERPRIVATE         0U
#define DXGKQAITYPE_DRIVERCAPS              1U
#define DXGKQAITYPE_QUERYSEGMENT            2U
#define DXGKQAITYPE_QUERYSEGMENT2           4U
#define DXGKQAITYPE_QUERYSEGMENT3           5U
#define DXGKQAITYPE_NUMPOWERCOMPONENTS      6U
#define DXGKQAITYPE_PREFERREDGPUNODE        8U
#define DXGKQAITYPE_HISTORYBUFFERPRECISION  10U
#define DXGKQAITYPE_NODEPERFDATA            24U
#define DXGKQAITYPE_ADAPTERPERFDATA         25U
#define DXGKQAITYPE_ADAPTERPERFDATA_CAPS    26U
#define DXGKQAITYPE_GPUVERSION              27U
#define DXGKQAITYPE_64BITONLYCAPS           47U

/* NODEPERFDATA: dxgkrnl passes a UINT32 NodeOrdinal; output is the packed
 * DXGK_NODE_PERFDATA prefix (3x ULONGLONG + 3x ULONG = 36B before WDDM 2.5). */
#define GB_QAI_NODE_ORDINAL_BYTES           4U
#define GB_QAI_NODE_PERFDATA_MIN_BYTES      36U

/* DXGK_INTERRUPT_TYPE (d3dkmddi.h) */
#define DXGK_INTERRUPT_DMA_COMPLETED        1U
#define DXGK_INTERRUPT_DMA_PREEMPTED        2U
#define DXGK_INTERRUPT_CRTC_VSYNC           3U
#define DXGK_INTERRUPT_DMA_FAULTED          4U

/* Single virtual display output (VidPn Source 0 -> Child/Target 0x100, 60Hz) */
#define GB_WDDM_VIDPN_SOURCE_ID             0U
#define GB_WDDM_VIDPN_TARGET_ID             0x100U
#define GB_WDDM_VSYNC_PERIOD_NS             16666667ULL
#define GB_WDDM_HIDDEN_FLIP_MS              100

/* WDK DXGKARG_ESCAPE private protocol for reading non-CPU-visible shared allocations */
#define GB_WDDM_ESCAPE_MAGIC                0x47424553U /* "GBES" */
#define GB_WDDM_ESCAPE_OP_READ_ALLOC        1U
#define GB_WDDM_ESCAPE_OP_LINUX_MEMORY      2U /* out_copied: a file for the memory (dma-buf) */

/* What the Direct3D drivers of the Venera project ask first (AdapterInfo in umd/common/viogpu_abi.h there): who we are, that allocations
 * can name memory of Linux, that Vulkan is there, and which adapter this is.
 */
#define GB_WDDM_DRIVER_INFO_WHO             0x656E6F627373616CULL /* "lassbone" */
struct gb_wddm_driver_info {
	u64 who;
	u32 flags, pad;
	u64 capsets;
	u32 luid_low;
	s32 luid_high;
	u64 host_visible;
};

struct gb_wddm_escape_read {
	u32 magic;
	u32 op;
	u32 h_alloc;
	u32 byte_offset;
	u32 byte_len;
	u32 out_copied;
};

/* WDK ntstatus.h Display / VidPn status codes */
#define GB_STATUS_MONITOR_NO_MORE_DESC      ((NTSTATUS)0xC01D0008)
#define GB_STATUS_NO_REC_VIDPN_TOPOLOGY     ((NTSTATUS)0xC01E031A)
#define GB_STATUS_NO_REC_FUNC_VIDPN         ((NTSTATUS)0xC01E0323)
#define GB_STATUS_DATASET_IS_EMPTY          ((NTSTATUS)0x401E034B)
#define GB_STATUS_NO_MORE_DATASET_ELEMENTS  ((NTSTATUS)0x401E034C)

/* WDK d3dkmdt.h Display / VidPn enums */
#define GB_D3DKMDT_VOT_DP_EXTERNAL          10U
#define GB_D3DKMDT_MOA_NONE                 1U
#define GB_HPD_AWARENESS_INTERRUPTIBLE      4U /* the driver says when something is plugged in */
#define GB_D3DKMDT_RMT_GRAPHICS             1U
#define GB_D3DKMDT_CB_SRGB                  2U
#define GB_D3DKMDT_PVAM_DIRECT              1U
#define GB_D3DKMDT_VSS_OTHER                255U
#define GB_D3DDDI_VSSLO_PROGRESSIVE         1U
#define GB_D3DKMDT_MP_PREFERRED             1U
#define GB_D3DKMDT_MP_NOTPREFERRED          2U
#define GB_D3DKMDT_MCO_DRIVER               5U
#define GB_D3DKMDT_VPPI_PRIMARY             1U
#define GB_D3DKMDT_VPPS_IDENTITY            1U
#define GB_D3DKMDT_VPPS_UNPINNED            254U
#define GB_D3DKMDT_VPPR_IDENTITY            1U
#define GB_D3DKMDT_VPPR_UNPINNED            254U
#define GB_D3DKMDT_VPPC_GRAPHICS            1U
#define GB_D3DKMDT_VPPMT_NOPROTECTION       1U
#define GB_D3DDDI_GAMMARAMP_DEFAULT         1U
#define GB_D3DKMDT_EPT_VIDPNSOURCE          1U
#define GB_D3DKMDT_EPT_VIDPNTARGET          2U
#define GB_D3DKMDT_EPT_SCALING              3U
#define GB_D3DKMDT_EPT_ROTATION             4U

/* D3DKMDT_GDISURFACETYPE (d3dkmdt.h) */
#define D3DKMDT_GDISURFACE_TEXTURE                              1U
#define D3DKMDT_GDISURFACE_STAGING_CPUVISIBLE                   2U
#define D3DKMDT_GDISURFACE_STAGING                              3U
#define D3DKMDT_GDISURFACE_LOOKUPTABLE                          4U
#define D3DKMDT_GDISURFACE_EXISTINGSYSMEM                       5U
#define D3DKMDT_GDISURFACE_TEXTURE_CPUVISIBLE                   6U
#define D3DKMDT_GDISURFACE_TEXTURE_CROSSADAPTER                 7U
#define D3DKMDT_GDISURFACE_TEXTURE_STAGING_CPUVISIBLE_XADAPTER  8U

/* Private flags stored in priv[6] of GBAL standard-allocation descriptors. */
#define GB_WDDM_ALLOC_FLAG_EXISTING_SYSMEM                      0x00000001U
#define GB_WDDM_ALLOC_FLAG_NON_BGRA32                           0x00000002U
#define GB_WDDM_ALLOC_FLAG_PRIMARY                              0x00000004U

/* DXGK_STANDARD_ALLOCATION_TYPE (d3dkmddi.h) */
#define D3DKMDT_STANDARDALLOCATION_SHAREDPRIMARYSURFACE 1U
#define D3DKMDT_STANDARDALLOCATION_SHADOWSURFACE        2U
#define D3DKMDT_STANDARDALLOCATION_STAGINGSURFACE       3U
#define D3DKMDT_STANDARDALLOCATION_GDISURFACE           4U

/* GUID_BUS_INTERFACE_STANDARD {496B8280-6F25-11D0-BEAF-08002BE2092F} */
static const GUID gb_guid_bus_iface_std = {
	0x496b8280U, 0x6f25U, 0x11d0U,
	{ 0xbe, 0xaf, 0x08, 0x00, 0x2b, 0xe2, 0x09, 0x2f }
};

/* GUID_BUS_TYPE_PCI {C8EBDFB0-B510-11D0-80E5-00A0C92542E3} */
static const u8 gb_guid_bus_pci[16] = {
	0xb0, 0xdf, 0xeb, 0xc8, 0x10, 0xb5, 0xd0, 0x11,
	0x80, 0xe5, 0x00, 0xa0, 0xc9, 0x25, 0x42, 0xe3
};

/* x64 DXGKRNL_INTERFACE, common fields through Windows 8. */
#define DXGKRNL_IFACE_OFF_DEVICE_HANDLE    0x08U
#define DXGKRNL_IFACE_OFF_CHILD_STATUS     0x20U
#define DXGKRNL_IFACE_OFF_QUEUE_DPC        0x30U
#define DXGKRNL_IFACE_OFF_SYNCHRONIZE      0x48U
#define DXGKRNL_IFACE_OFF_GET_HANDLE_DATA  0x68U
#define DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT 0x80U
#define DXGKRNL_IFACE_OFF_NOTIFY_DPC       0x88U
#define DXGKRNL_IFACE_OFF_QUERY_VIDPN      0x90U
#define DXGKRNL_IFACE_OFF_QUERY_MONITOR    0x98U
#define DXGKRNL_IFACE_OFF_ACQUIRE_HANDLE   0x120U /* since WDDM 2.0 */
#define DXGKRNL_IFACE_OFF_RELEASE_HANDLE   0x128U

/* Exact WDK x64 VidPn / Monitor / Child structures (dispmprt.h & d3dkmdt.h). */
struct gb_dxgk_child_descriptor {
	u32 child_device_type;
	u32 iface_technology;
	u32 orientation_awareness;
	u8  supports_sdtv;
	u8  pad[3];
	u32 hpd_awareness;
	u32 acpi_uid;
	u32 child_uid;
};

struct gb_d3dkmdt_vidpn_source_mode {
	u32 id;
	u32 type;
	u32 prim_cx;
	u32 prim_cy;
	u32 vis_cx;
	u32 vis_cy;
	u32 stride;
	u32 pixel_format;
	u32 color_basis;
	u32 access_mode;
};

struct gb_d3dkmdt_video_signal_info {
	u32 video_standard;
	u32 total_cx;
	u32 total_cy;
	u32 active_cx;
	u32 active_cy;
	u32 vsync_num;
	u32 vsync_den;
	u32 hsync_num;
	u32 hsync_den;
	u32 pad_before_pixel_rate;
	u64 pixel_rate;
	u32 scanline_ordering;
	u32 pad_tail;
};

struct gb_d3dkmdt_vidpn_target_mode {
	u32 id;
	u32 pad;
	struct gb_d3dkmdt_video_signal_info signal;
	u32 preference;
	u32 pad_tail;
};

struct gb_d3dkmdt_monitor_source_mode {
	u32 id;
	u32 pad;
	struct gb_d3dkmdt_video_signal_info signal;
	u32 color_basis;
	u32 c1, c2, c3, c4;
	u32 origin;
	u32 preference;
	u32 pad_tail;
};

struct gb_d3dkmdt_vidpn_present_path {
	u32 vidpn_source_id;
	u32 vidpn_target_id;
	u32 importance_ordinal;
	u32 scaling;
	u32 scaling_support;
	u32 rotation;
	u32 rotation_support;
	u32 vis_tl_x, vis_tl_y;
	u32 vis_br_x, vis_br_y;
	u32 target_color_basis;
	u32 c1, c2, c3, c4;
	u32 content;
	u32 copy_prot_type;
	u32 aps_trigger_bits;
	u8  oem_copy_prot[256];
	u32 copy_prot_support;
	u32 gamma_type;
	u32 gamma_pad;
	u64 gamma_data_size;
	PVOID gamma_raw;
};

/* WDK x64 DXGK_VIDPN_INTERFACE (d3dkmddi.h) */
struct gb_dxgk_vidpn_iface {
	u32   version;
	u32   pad;
	PVOID pfn_get_topology;
	PVOID pfn_acquire_source_mode_set;
	PVOID pfn_release_source_mode_set;
	PVOID pfn_create_new_source_mode_set;
	PVOID pfn_assign_source_mode_set;
	PVOID pfn_assign_msaa_set;
	PVOID pfn_acquire_target_mode_set;
	PVOID pfn_release_target_mode_set;
	PVOID pfn_create_new_target_mode_set;
	PVOID pfn_assign_target_mode_set;
};

/* WDK x64 DXGK_VIDPNTOPOLOGY_INTERFACE (d3dkmddi.h) */
struct gb_dxgk_vidpn_topo_iface {
	PVOID pfn_get_num_paths;
	PVOID pfn_get_num_paths_from_source;
	PVOID pfn_enum_path_targets_from_source;
	PVOID pfn_get_path_source_from_target;
	PVOID pfn_acquire_path_info;
	PVOID pfn_acquire_first_path_info;
	PVOID pfn_acquire_next_path_info;
	PVOID pfn_update_path_support_info;
	PVOID pfn_release_path_info;
	PVOID pfn_create_new_path_info;
	PVOID pfn_add_path;
	PVOID pfn_remove_path;
};

/* WDK x64 DXGK_VIDPNSOURCEMODESET_INTERFACE & TARGETMODESET_INTERFACE (identical layout) */
struct gb_dxgk_vidpn_modeset_iface {
	PVOID pfn_get_num_modes;
	PVOID pfn_acquire_first_mode_info;
	PVOID pfn_acquire_next_mode_info;
	PVOID pfn_acquire_pinned_mode_info;
	PVOID pfn_release_mode_info;
	PVOID pfn_create_new_mode_info;
	PVOID pfn_add_mode;
	PVOID pfn_pin_mode;
};

/* WDK x64 DXGK_MONITORSOURCEMODESET_INTERFACE (d3dkmddi.h) */
struct gb_dxgk_mon_modeset_iface {
	PVOID pfn_get_num_modes;
	PVOID pfn_acquire_preferred_mode_info;
	PVOID pfn_acquire_first_mode_info;
	PVOID pfn_acquire_next_mode_info;
	PVOID pfn_create_new_mode_info;
	PVOID pfn_add_mode;
	PVOID pfn_release_mode_info;
};

struct gb_wddm_display_mode {
	u32 width;
	u32 height;
	u32 htotal;
	u32 vtotal;
	u32 vsync_hz;
	u32 preferred;
};

/* The monitor is as large as the window that shows it. The others are for who wants another size. */
static const struct {
	u16 width, height;
} gb_wddm_sizes[] = {
	{ 800, 600 }, { 1024, 768 }, { 1280, 720 }, { 1280, 800 }, { 1280, 1024 }, { 1366, 768 }, { 1440, 900 }, { 1600, 900 },
	{ 1680, 1050 }, { 1920, 1080 }, { 1920, 1200 }, { 2560, 1440 }, { 2560, 1600 }, { 3440, 1440 }, { 3840, 2160 },
};

#define GB_WDDM_HZ 60U

/* The monitor: its size, and how close its dots are */
#define GB_WDDM_MONITOR(width, height, dpi) ((u64)(dpi) << 32 | (u64)(width) << 16 | (height))
static atomic64_t gb_wddm_monitor = ATOMIC64_INIT(GB_WDDM_MONITOR(GB_BOOT_FB_WIDTH, GB_BOOT_FB_HEIGHT, GB_SCREEN_USUAL_DPI));

/* The timing of VESA CVT with reduced blanking: 160 pixels, and lines for 460 microseconds */
static void gb_wddm_time_mode(struct gb_wddm_display_mode *m, u32 width, u32 height, bool preferred)
{
	const u32 blank_us = 460U, second_us = 1000000U;

	m->width = width;
	m->height = height;
	m->htotal = width + 160U;
	m->vtotal = height + DIV_ROUND_UP(height * blank_us * GB_WDDM_HZ, second_us - blank_us * GB_WDDM_HZ);
	m->vsync_hz = GB_WDDM_HZ;
	m->preferred = preferred ? GB_D3DKMDT_MP_PREFERRED : GB_D3DKMDT_MP_NOTPREFERRED;
}

/* Mode number @at: first that of the monitor, then the others. False after the last one */
static bool gb_wddm_mode_at(size_t at, struct gb_wddm_display_mode *m)
{
	const u64 monitor = atomic64_read(&gb_wddm_monitor);
	const u32 width = (u16)(monitor >> 16), height = (u16)monitor;
	size_t i;

	if (!at) {
		gb_wddm_time_mode(m, width, height, true);
		return true;
	}
	for (i = 0; i < ARRAY_SIZE(gb_wddm_sizes); i++) {
		if ((gb_wddm_sizes[i].width == width && gb_wddm_sizes[i].height == height) || --at)
			continue;
		gb_wddm_time_mode(m, gb_wddm_sizes[i].width, gb_wddm_sizes[i].height, false);
		return true;
	}
	return false;
}

#define GB_EDID_BYTES 128U

/* Dots per inch for the scales 125 % and 150 % */
#define GB_WDDM_DPI_125 120U
#define GB_WDDM_DPI_150 144U
/* The diagonal from which Windows takes a monitor for a television, which is looked at from far away: 34 inches, in millimeters */
#define GB_WDDM_TELEVISION 860U

/*
 * The size of the monitor in millimeters. Windows finds out from it how close the dots are, and draws letters larger when they are close:
 * 192 dots per inch are the scale 200 %. A monitor that does not know its size gets 100 %, a television 300 %.
 */
static void gb_wddm_monitor_size(const struct gb_wddm_display_mode *m, u32 dpi, u32 *wide, u32 *high)
{
	*wide = m->width * 254U / (dpi * 10U);
	*high = m->height * 254U / (dpi * 10U);
	if (dpi < GB_WDDM_DPI_125) {
		*wide = 0;
		*high = 0;
	} else if (dpi < GB_WDDM_DPI_150 && *wide * *wide + *high * *high >= GB_WDDM_TELEVISION * GB_WDDM_TELEVISION) {
		gb_wddm_monitor_size(m, GB_WDDM_DPI_150, wide, high); /* what Windows recommends for a large one with so many dots */
	}
}

/*
 * What the monitor says of itself (VESA EDID 1.3): maker "GBN", a serial number made of its size, so that each size is another monitor
 * for Windows and gets settings of its own, and one timing.
 */
static void gb_wddm_make_edid(u8 edid[GB_EDID_BYTES])
{
	static const u8 head[54] = {
		0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x1c, 0x4e, 0x50, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x24, 0x01, 0x03,
		0x80, 0x00, 0x00, 0x78, 0x0a, 0xee, 0x91, 0xa3, 0x54, 0x4c, 0x99, 0x26, 0x0f, 0x50, 0x54, 0x21, 0x08, 0x00, 0x01, 0x01,
		0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
	};
	/* 50 to 75 Hz, 30 to 160 kHz, 660 MHz; then the name, and an empty one */
	static const u8 tail[54] = {
		0x00, 0x00, 0x00, 0xfd, 0x00, 0x32, 0x4b, 0x1e, 0xa0, 0x42, 0x00, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00,
		0x00, 0xfc, 0x00, 'G', 'l', 'a', 's', 's', 'b', 'o', 'n', 'e', 0x0a, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x10,
	};
	struct gb_wddm_display_mode m;
	const u32 dpi = gb_wddm_monitor_dpi();
	u32 clock, hblank, vblank, mm_wide, mm_high, serial, i;
	u8 *t = edid + sizeof(head), sum = 0;

	gb_wddm_mode_at(0, &m);
	memset(edid, 0, GB_EDID_BYTES);
	memcpy(edid, head, sizeof(head));
	memcpy(edid + 72, tail, sizeof(tail));
	serial = m.height | m.width << 12 | dpi / 4U << 24;
	memcpy(edid + 12, &serial, sizeof(serial));
	gb_wddm_monitor_size(&m, dpi, &mm_wide, &mm_high);
	edid[21] = mm_wide / 10U;
	edid[22] = mm_high / 10U;
	clock = (u32)((u64)m.htotal * m.vtotal * m.vsync_hz / 10000U);
	hblank = m.htotal - m.width;
	vblank = m.vtotal - m.height;
	t[0] = clock;
	t[1] = clock >> 8;
	t[2] = m.width;
	t[3] = hblank;
	t[4] = (m.width >> 8) << 4 | hblank >> 8;
	t[5] = m.height;
	t[6] = vblank;
	t[7] = (m.height >> 8) << 4 | vblank >> 8;
	t[8] = 48; /* pixels before the pulse, and its length; then the same in lines */
	t[9] = 32;
	t[10] = 3 << 4 | 5;
	t[12] = mm_wide;
	t[13] = mm_high;
	t[14] = (mm_wide >> 8) << 4 | mm_high >> 8;
	t[17] = 0x1a; /* digital, with a positive horizontal pulse */
	for (i = 0; i < GB_EDID_BYTES - 1; i++)
		sum += edid[i];
	edid[GB_EDID_BYTES - 1] = -sum;
}

/* Common prefix of the interrupt union, zero-padded to cover Win11 WDDM 3.2
 * DXGKARGCB_NOTIFY_INTERRUPT_DATA so trailing DXGKCB_NOTIFY_INTERRUPT_DATA_FLAGS
 * reads as zero instead of uninitialized stack memory (776B total). */
struct gb_dxgk_notify_interrupt {
	u32 type;
	u32 pad;
	union {
		struct {
			u32 fence, node, engine;
		} completed;
		struct {
			u32 fence, last, node, engine;
		} preempted;
		struct {
			u32 fence;
			NTSTATUS status;
			u32 node, engine;
		} faulted;
		struct {
			u32 target_id;
			u32 pad2;
			u64 phys_addr;
			u32 adapter_mask;
		} crtc_vsync;
		u64 reserved[96];
	};
};

/* WDK x64 BUS_INTERFACE_STANDARD (wdm.h, 0x48 bytes) */
struct gb_bus_interface_standard {
	USHORT Size;
	USHORT Version;
	PVOID  Context;
	PVOID  InterfaceReference;
	PVOID  InterfaceDereference;
	PVOID  TranslateBusAddress;
	PVOID  GetDmaAdapter;
	PVOID  SetBusData;
	PVOID  GetBusData;
};

struct gb_wddm_adapter {
	PDEVICE_OBJECT          pdo;
	PVOID                   dxgk_device_handle;
	PVOID                   pfn_notify_interrupt;
	PVOID                   pfn_child_status;
	PVOID                   pfn_queue_dpc;
	PVOID                   pfn_notify_dpc;
	PVOID                   pfn_synchronize;
	PVOID                   pfn_get_handle_data;
	PVOID                   pfn_acquire_handle;
	PVOID                   pfn_release_handle;
	PVOID                   pfn_query_vidpn;
	PVOID                   pfn_query_monitor;
	spinlock_t              lock;
	struct mutex            paging;
	wait_queue_head_t       idle;
	struct list_head        allocs;
	struct list_head        resources;
	struct list_head        devices;
	struct hrtimer          vsync_timer;
	struct work_struct      vsync_work;
	u32                     last_fence;
	u64                     next_alloc_id;
	u64                     copies, faults;
	u32                     cur_width, cur_height;
	u32                     cur_htotal, cur_vtotal;
	u32                     cur_format;
	u32                     primary_segment;
	u64                     primary_addr;
	u64                     seen_addr; /* the address of the picture that can be seen, for the next interrupt */
	u64                     flip;      /* gb_screen_was_seen() tells when it is that of primary_addr */
	ktime_t                 flipped_at;
	PVOID                   primary_alloc;
	bool                    vsync_enabled;
	bool                    started;
	u32                     luid_low;
	s32                     luid_high;
};

static enum hrtimer_restart gb_wddm_vsync_timer_cb(struct hrtimer *timer);
static void gb_wddm_vsync_work_fn(struct work_struct *work);
static void gb_wddm_scanout_present(struct gb_wddm_adapter *adp, PVOID expected_alloc);

struct gb_wddm_resource {
	struct list_head link;
	u64 id;
};

struct gb_wddm_device {
	struct list_head        link;
	struct gb_wddm_adapter *adapter;
	PVOID                   h_dxgk_device;
	u32                     id;
	struct list_head        opens;
};

struct gb_wddm_open {
	struct list_head link;
	u64 allocation;
};

struct gb_wddm_context {
	struct gb_wddm_device  *dev;
	u32                     node_ordinal;
	u32                     engine_affinity;
};

struct gb_wddm_alloc {
	struct list_head link;
	u64 id;
	struct gb_wddm_surface surface;
	void *mapping; /* what surface.kva points into */
	struct gb_wddm_linux linux_memory; /* or this is the memory */
	u32 format;
	u32 users;
	size_t aperture_page;
	size_t mapped_pages;
	bool existing_sysmem;
	bool is_primary;
	bool blittable;
};

static void gb_wddm_free_alloc(struct gb_wddm_alloc *al)
{
	gb_nt_mdl_vunmap(al->mapping);
	gb_wddm_linux_put(&al->linux_memory);
	kfree(al);
}

static DEFINE_MUTEX(gb_wddm_mutex);
static bool gb_wddm_registered;
static DRIVER_OBJECT *gb_wddm_drv;
static DRIVER_EXTENSION *gb_wddm_drv_ext;
static u8 *gb_wddm_drv_sec;
static u8 *gb_wddm_sys_img;
static DRIVER_OBJECT *gb_wddm_bus_drv;
static DEVICE_OBJECT *gb_wddm_pdo;
static DEVOBJ_EXTENSION *gb_wddm_pdo_ext;
static struct gb_wddm_adapter *gb_wddm_cur_adapter;
static WCHAR gb_wddm_reg_buf[128];
static UNICODE_STRING gb_wddm_reg_path;
static WCHAR gb_wddm_drv_name_buf[32];
static WCHAR gb_wddm_svc_name_buf[16];
static WCHAR gb_wddm_full_dll_buf[64];
static WCHAR gb_wddm_base_dll_buf[24];
static atomic_t gb_wddm_next_dev = ATOMIC_INIT(1);
static atomic_t gb_wddm_trace_budget = ATOMIC_INIT(0);

static inline bool gb_wddm_trace_take(void)
{
	return unlikely(gb_trace_session) && atomic_inc_return(&gb_wddm_trace_budget) <= 100;
}

bool gb_wddm_is_gpu_pdo(PDEVICE_OBJECT dev)
{
	return dev && dev == gb_wddm_pdo;
}

bool gb_wddm_is_active(void)
{
	return gb_wddm_registered && gb_wddm_cur_adapter && gb_wddm_cur_adapter->started;
}

/* ---------------- PCI Bus PDO Interface (VirtIO 1.0 GPU 1AF4:1050) ---------------- */

static void NTAPI gb_wddm_iface_noop(PVOID ctx)
{
	(void)ctx;
}

static ULONG NTAPI gb_wddm_pci_get_bus_data(PVOID ctx, ULONG data_type,
					    PVOID buffer, ULONG offset, ULONG length)
{
	u8 cfg[256];
	u32 copy_len;

	(void)ctx;
	if (!buffer || length == 0 || offset >= sizeof(cfg))
		return 0;
	if (data_type != 4U /* PCI_WHICHSPACE_CONFIG */ && data_type != 0U)
		return 0;

	memset(cfg, 0, sizeof(cfg));
	/* PCI Header: VirtIO 1.0 GPU (Red Hat 1AF4:1050, Rev 01, VGA Display Controller) */
	*(u16 *)(cfg + 0x00) = 0x1AF4U;     /* VendorID */
	*(u16 *)(cfg + 0x02) = 0x1050U;     /* DeviceID */
	*(u16 *)(cfg + 0x04) = 0x0007U;     /* Command: IO | MEM | BusMaster */
	*(u16 *)(cfg + 0x06) = 0x0010U;     /* Status: Capabilities List */
	cfg[0x08]            = 0x01U;       /* RevisionID */
	cfg[0x09]            = 0x00U;       /* ProgIf */
	cfg[0x0A]            = 0x00U;       /* SubClass: VGA */
	cfg[0x0B]            = 0x03U;       /* BaseClass: Display Controller */
	cfg[0x0E]            = 0x00U;       /* HeaderType: Type 0 */
	*(u32 *)(cfg + 0x10) = 0xE000000CU; /* BAR0: 64-bit prefetchable mem */
	*(u16 *)(cfg + 0x2C) = 0x1AF4U;     /* SubVendorID */
	*(u16 *)(cfg + 0x2E) = 0x1100U;     /* SubSystemID */
	cfg[0x3C]            = 0x0BU;       /* InterruptLine */
	cfg[0x3D]            = 0x01U;       /* InterruptPin: INTA# */

	copy_len = min_t(u32, length, (u32)(sizeof(cfg) - offset));
	memcpy(buffer, cfg + offset, copy_len);
	return copy_len;
}

static ULONG NTAPI gb_wddm_pci_set_bus_data(PVOID ctx, ULONG data_type,
					    PVOID buffer, ULONG offset, ULONG length)
{
	(void)ctx;
	(void)data_type;
	(void)buffer;
	(void)offset;
	return length;
}

static NTSTATUS NTAPI gb_wddm_pdo_dispatch_pnp(PDEVICE_OBJECT dev, PIRP irp)
{
	PIO_STACK_LOCATION sl = irp->Tail.CurrentStackLocation;
	/*
	 * A request that a bus device does not know keeps its status: the drivers above may have answered
	 * it already. dxgkrnl reports its monitors that way (IRP_MN_QUERY_DEVICE_RELATIONS).
	 */
	NTSTATUS st = irp->IoStatus.Status;

	(void)dev;
	if (!sl) {
		irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
		gb_nt_complete_request(irp, IO_NO_INCREMENT);
		return STATUS_INVALID_DEVICE_REQUEST;
	}

	switch (sl->MinorFunction) {
	case IRP_MN_START_DEVICE:
	case IRP_MN_STOP_DEVICE:
	case IRP_MN_QUERY_REMOVE_DEVICE:
	case IRP_MN_REMOVE_DEVICE:
	case IRP_MN_SURPRISE_REMOVAL:
	case IRP_MN_QUERY_RESOURCES:
	case IRP_MN_QUERY_RESOURCE_REQUIREMENTS:
	case IRP_MN_FILTER_RESOURCE_REQUIREMENTS:
		st = STATUS_SUCCESS;
		break;
	case IRP_MN_QUERY_CAPABILITIES: {
		u8 *caps = (u8 *)sl->Parameters.Others.Arg1;

		if (caps)
			*(u32 *)(caps + 4) |= (1U << 6); /* SilentInstall */
		st = STATUS_SUCCESS;
		break;
	}
	case IRP_MN_QUERY_PNP_DEVICE_STATE:
		irp->IoStatus.Information = 0;
		st = STATUS_SUCCESS;
		break;
	case IRP_MN_QUERY_BUS_INFORMATION: {
		u8 *bi = gb_nt_pool_alloc(24, 0x49426E50U, true);

		if (bi) {
			memcpy(bi, gb_guid_bus_pci, 16);
			*(u32 *)(bi + 16) = 5U; /* PCIBus */
			*(u32 *)(bi + 20) = 0U; /* BusNumber 0 */
			irp->IoStatus.Information = (ULONG_PTR)bi;
			st = STATUS_SUCCESS;
		} else {
			st = STATUS_INSUFFICIENT_RESOURCES;
		}
		break;
	}
	case IRP_MN_QUERY_INTERFACE: {
		const GUID *iface_type = (const GUID *)sl->Parameters.Others.Arg1;
		USHORT size = (USHORT)((ULONG_PTR)sl->Parameters.Others.Arg2 & 0xFFFFU);
		PVOID iface_buf = sl->Parameters.Others.Arg3;

		if (iface_type && iface_buf &&
		    memcmp(iface_type, &gb_guid_bus_iface_std, sizeof(GUID)) == 0 &&
		    size >= sizeof(struct gb_bus_interface_standard)) {
			struct gb_bus_interface_standard *bus = iface_buf;

			memset(bus, 0, sizeof(*bus));
			bus->Size = sizeof(*bus);
			bus->Version = 1;
			bus->Context = dev;
			bus->InterfaceReference = gb_wddm_iface_noop;
			bus->InterfaceDereference = gb_wddm_iface_noop;
			bus->SetBusData = gb_wddm_pci_set_bus_data;
			bus->GetBusData = gb_wddm_pci_get_bus_data;
			st = STATUS_SUCCESS;
		}
		break;
	}
	default:
		break;
	}

	irp->IoStatus.Status = st;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return st;
}

static NTSTATUS NTAPI gb_wddm_pdo_dispatch_ok(PDEVICE_OBJECT dev, PIRP irp)
{
	(void)dev;
	irp->IoStatus.Status = STATUS_SUCCESS;
	gb_nt_complete_request(irp, IO_NO_INCREMENT);
	return STATUS_SUCCESS;
}

/* ---------------- What Windows reads about the driver in the registry ---------------- */

#define GB_SYSTEM32 "C:\\Windows\\System32\\"
#define GB_FOUR_TIMES(x) x "|" x "|" x "|" x

/* The Direct3D drivers on Vulkan are on the drive. They need WDDM 2.0. The older ones on OpenGL know only 1.3. */
static bool gb_wddm_second;

static u32 gb_wddm_nodes(void)
{
	return gb_wddm_second ? GB_WDDM_NODES : 1U;
}

static bool gb_wddm_drivers_there(void)
{
	struct file *f = gb_file_open_for_kernel("\\SystemRoot\\System32\\venera_d3d11.dll");

	if (IS_ERR(f))
		return false;
	filp_close(f, NULL);
	return true;
}

static void gb_wddm_set_reg_sz(HANDLE key, const char *name, const char *val, ULONG reg_type)
{
	WCHAR wname[64];
	WCHAR *wval;
	const size_t wval_cap = 512;
	NTSTATUS st = STATUS_INSUFFICIENT_RESOURCES;
	int nlen, vlen;

	nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);
	if (nlen <= 0)
		return;
	wval = kmalloc_array(wval_cap, sizeof(WCHAR), GFP_KERNEL);
	if (!wval)
		return;
	if (reg_type == 7U /* REG_MULTI_SZ: the parts of @val are separated by | */) {
		size_t pos, i;

		vlen = gb_ascii_to_utf16(val, wval, wval_cap - 2);
		if (vlen <= 0)
			goto out;
		pos = (size_t)vlen;
		for (i = 0; i < pos; i++)
			if (wval[i] == '|')
				wval[i] = 0;
		wval[pos++] = 0;
		wval[pos++] = 0;
		st = gb_cm_set_value(key, wname, (size_t)nlen, reg_type,
				     (const u8 *)wval, (ULONG)(pos * sizeof(WCHAR)));
	} else {
		vlen = gb_ascii_to_utf16(val, wval, wval_cap - 1);
		if (vlen < 0)
			goto out;
		wval[vlen] = 0;
		st = gb_cm_set_value(key, wname, (size_t)nlen, reg_type,
				     (const u8 *)wval, (ULONG)((vlen + 1) * sizeof(WCHAR)));
	}
	if (!NT_SUCCESS(st))
		pr_warn("glassbone: gbwddm: failed to set reg '%s' -> 0x%08x\n", name, (u32)st);
out:
	kfree(wval);
}

static void gb_wddm_set_reg_dword(HANDLE key, const char *name, u32 val)
{
	WCHAR wname[64];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0) {
		NTSTATUS st = gb_cm_set_value(key, wname, (size_t)nlen, 4U /* REG_DWORD */,
					      (const u8 *)&val, sizeof(val));
		if (!NT_SUCCESS(st))
			pr_warn("glassbone: gbwddm: failed to set reg '%s' -> 0x%08x\n",
				name, (u32)st);
	}
}

static void gb_wddm_set_reg_qword(HANDLE key, const char *name, u64 val)
{
	WCHAR wname[64];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0) {
		NTSTATUS st = gb_cm_set_value(key, wname, (size_t)nlen, 11U /* REG_QWORD */,
					      (const u8 *)&val, sizeof(val));
		if (!NT_SUCCESS(st))
			pr_warn("glassbone: gbwddm: failed to set reg '%s' -> 0x%08x\n",
				name, (u32)st);
	}
}

static void gb_wddm_set_reg_bin(HANDLE key, const char *name, const void *data, ULONG len)
{
	WCHAR wname[64];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0) {
		NTSTATUS st = gb_cm_set_value(key, wname, (size_t)nlen, 3U /* REG_BINARY */,
					      (const u8 *)data, len);
		if (!NT_SUCCESS(st))
			pr_warn("glassbone: gbwddm: failed to set reg '%s' -> 0x%08x\n",
				name, (u32)st);
	}
}

struct gb_wddm_devpropkey {
	GUID  fmtid;
	ULONG pid;
};

static void gb_wddm_set_dev_str(PDEVICE_OBJECT dev, const GUID *fmtid, ULONG pid,
				const char *ascii)
{
	WCHAR buf[128];
	struct gb_wddm_devpropkey k = { *fmtid, pid };
	int n = gb_ascii_to_utf16(ascii, buf, ARRAY_SIZE(buf) - 1);

	if (n < 0)
		return;
	buf[n] = 0;
	gb_pnp_set_dev_prop(dev, &k, 0x12U /* DEVPROP_TYPE_STRING */,
			    (ULONG)((n + 1) * sizeof(WCHAR)), buf);
}

static void gb_wddm_seed_dev_props(PDEVICE_OBJECT pdo, const u8 drv_date_data[8])
{
	/* DEVPKEY_Device_* namespace: {a45c254e-df1c-4efd-8020-67d146a850e0} */
	static const GUID fmt_dev = {
		0xa45c254eU, 0xdf1cU, 0x4efdU,
		{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
	};
	/* DEVPKEY_Device_Driver* namespace: {a8b865dd-2e3d-4094-ad97-e593a70c75d6} */
	static const GUID fmt_drv = {
		0xa8b865ddU, 0x2e3dU, 0x4094U,
		{ 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 }
	};
	/* DEVPKEY_DeviceContainer_InstallInProgress: {83da6326-97a6-4088-9453-a1923f573b29}, pid=9 */
	static const GUID fmt_inst = {
		0x83da6326U, 0x97a6U, 0x4088U,
		{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
	};
	/* DEVPKEY_Device_InstanceId: {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
	static const GUID fmt_iid = {
		0x78c34fc8U, 0x104aU, 0x4acaU,
		{ 0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57 }
	};
	/* DEVPKEY_Device_Parent: {4340a6c5-93fa-4706-972c-7b648008a5a7}, pid=8 */
	static const GUID fmt_rel = {
		0x4340a6c5U, 0x93faU, 0x4706U,
		{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
	};
	/* DEVPKEY_Device_ContainerId/InLocalMachineContainer: {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c}, pid=2,4 */
	static const GUID fmt_cont = {
		0x8c7ed206U, 0x3f8aU, 0x4827U,
		{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
	};
	/* DEVPKEY_NAME: {b725f130-47ef-101a-a5f1-02608c9eebac}, pid=10 */
	static const GUID fmt_name = {
		0xb725f130U, 0x47efU, 0x101aU,
		{ 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac }
	};
	/* Local-machine container GUID: {00000000-0000-0000-ffff-ffffffffffff} */
	static const GUID guid_local_cont = {
		0x00000000U, 0x0000U, 0x0000U,
		{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
	};
	/* GUID_DEVCLASS_DISPLAY: {4d36e968-e325-11ce-bfc1-08002be10318} */
	static const GUID cls_display = {
		0x4d36e968U, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	struct gb_wddm_devpropkey k_cls_guid = { fmt_dev, 10U };
	struct gb_wddm_devpropkey k_hwids = { fmt_dev, 3U };
	struct gb_wddm_devpropkey k_drv_date = { fmt_drv, 2U };
	struct gb_wddm_devpropkey k_drv_rank = { fmt_drv, 14U };
	struct gb_wddm_devpropkey k_inst_prog = { fmt_inst, 9U };
	struct gb_wddm_devpropkey k_cont_id = { fmt_cont, 2U };
	struct gb_wddm_devpropkey k_in_local = { fmt_cont, 4U };
	u32 drv_rank = 0x00FF0001U;
	u8 inst_prog = 0U; /* DEVPROP_FALSE */
	u8 dev_true = 0xFFU; /* DEVPROP_TRUE */
	WCHAR whwid[64];
	int hn;

	BUILD_BUG_ON(sizeof(struct gb_wddm_devpropkey) != 20);

	/* Seed InstanceId so CMApi / CMNotify / DevQuery resolve PCI\VEN_1AF4... -> gb_wddm_pdo. */
	gb_wddm_set_dev_str(pdo, &fmt_iid, 256U,
			    "PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\\0000");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 2U, "Glassbone VirtIO-GPU");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 6U, "gbwddm");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 9U, "Display");
	gb_pnp_set_dev_prop(pdo, &k_cls_guid, 0x0DU /* DEVPROP_TYPE_GUID */,
			    sizeof(cls_display), (PVOID)&cls_display);
	gb_wddm_set_dev_str(pdo, &fmt_dev, 11U,
			    "{4d36e968-e325-11ce-bfc1-08002be10318}\\0099");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 13U, "Glassbone");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 14U, "Glassbone VirtIO-GPU");
	gb_wddm_set_dev_str(pdo, &fmt_dev, 24U, "PCI");
	hn = gb_ascii_to_utf16("PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01",
			       whwid, ARRAY_SIZE(whwid) - 2);
	if (hn > 0) {
		whwid[hn] = 0;
		whwid[hn + 1] = 0;
		gb_pnp_set_dev_prop(pdo, &k_hwids, 0x2012U /* DEVPROP_TYPE_STRING_LIST */,
				    (ULONG)((hn + 2) * sizeof(WCHAR)), whwid);
	}
	gb_wddm_set_dev_str(pdo, &fmt_rel, 8U, "HTREE\\ROOT\\0");
	gb_devnode_started(pdo, 0, 0);
	gb_pnp_set_dev_prop(pdo, &k_cont_id, 0x0DU /* DEVPROP_TYPE_GUID */,
			    sizeof(guid_local_cont), (PVOID)&guid_local_cont);
	gb_pnp_set_dev_prop(pdo, &k_in_local, 0x11U /* DEVPROP_TYPE_BOOLEAN */, 1U, &dev_true);
	gb_wddm_set_dev_str(pdo, &fmt_name, 10U, "Glassbone VirtIO-GPU");

	gb_pnp_set_dev_prop(pdo, &k_drv_date, 0x10U /* DEVPROP_TYPE_FILETIME */,
			    8U, (PVOID)drv_date_data);
	gb_wddm_set_dev_str(pdo, &fmt_drv, 3U, "32.0.1.0");
	gb_wddm_set_dev_str(pdo, &fmt_drv, 4U, "Glassbone VirtIO-GPU");
	gb_wddm_set_dev_str(pdo, &fmt_drv, 5U, "gbwddm.inf");
	gb_wddm_set_dev_str(pdo, &fmt_drv, 6U, "GbWddm_Inst");
	gb_wddm_set_dev_str(pdo, &fmt_drv, 8U,
			    "PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01");
	gb_wddm_set_dev_str(pdo, &fmt_drv, 9U, "Glassbone");
	gb_pnp_set_dev_prop(pdo, &k_drv_rank, 0x07U /* DEVPROP_TYPE_UINT32 */,
			    sizeof(drv_rank), &drv_rank);

	gb_pnp_set_dev_prop(pdo, &k_inst_prog, 0x11U /* DEVPROP_TYPE_BOOLEAN */,
			    sizeof(inst_prog), &inst_prog);
}

static void gb_wddm_seed_driver_key(PDEVICE_OBJECT pdo)
{
	static const u8 drv_date_data[8] = {
		0x00, 0x00, 0x30, 0x6e, 0x8e, 0x7a, 0xdc, 0x01 /* 2026-01-01 FILETIME */
	};
	HANDLE kh = NULL;
	HANDLE svc_h = NULL;
	WCHAR wsvc[128];
	ULONG disp = 0;
	NTSTATUS st;
	int n;

	/* Create \Registry\Machine\System\CurrentControlSet\Services\gbwddm so
	 * dxgkrnl!DxgkAddDevice's RtlQueryRegistryValues succeeds cleanly. */
	n = gb_ascii_to_utf16("\\Registry\\Machine\\System\\CurrentControlSet\\Services\\gbwddm",
			      wsvc, ARRAY_SIZE(wsvc) - 1);
	if (n > 0) {
		st = gb_cm_create_key(NULL, wsvc, (size_t)n, 0x00000240U,
				      NULL, 0, 1 /* REG_OPTION_VOLATILE */, &svc_h, &disp);
		if (NT_SUCCESS(st) && svc_h) {
			gb_wddm_set_reg_dword(svc_h, "Type", 1U);
			gb_wddm_set_reg_dword(svc_h, "Start", 3U); /* SERVICE_DEMAND_START (required by dxgkrnl) */
			gb_wddm_set_reg_sz(svc_h, "Group", "Video", 1U);
			gb_wddm_set_reg_sz(svc_h, "ImagePath",
					   "\\SystemRoot\\System32\\drivers\\gbwddm.sys", 2U);
			gb_ob_close_handle(svc_h);
		}
	}

	/* Seed \Enum\PCI\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\0000 so
	 * dxgkrnl / PnP queries against the hardware device instance succeed. */
	{
		static const char *const enum_paths[3] = {
			"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI",
			"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01",
			"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\\0000",
		};
		HANDLE eh = NULL;
		int ei;

		for (ei = 0; ei < 3; ei++) {
			n = gb_ascii_to_utf16(enum_paths[ei], wsvc, ARRAY_SIZE(wsvc) - 1);
			if (n <= 0)
				break;
			eh = NULL;
			st = gb_cm_create_key(NULL, wsvc, (size_t)n, 0x00000240U,
					      NULL, 0, 1 /* REG_OPTION_VOLATILE */, &eh, &disp);
			if (!NT_SUCCESS(st) || !eh)
				break;
			if (ei == 2) {
				gb_wddm_set_reg_sz(eh, "Service", "gbwddm", 1U);
				gb_wddm_set_reg_sz(eh, "Class", "Display", 1U);
				gb_wddm_set_reg_sz(eh, "ClassGUID",
						   "{4d36e968-e325-11ce-bfc1-08002be10318}", 1U);
				gb_wddm_set_reg_sz(eh, "Driver",
						   "{4d36e968-e325-11ce-bfc1-08002be10318}\\0099", 1U);
				gb_wddm_set_reg_sz(eh, "Mfg", "Glassbone", 1U);
				gb_wddm_set_reg_sz(eh, "DeviceDesc", "Glassbone VirtIO-GPU", 1U);
				{
					static const char hwid_a[] =
						"PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01";
					WCHAR whwid[64];
					int hn = gb_ascii_to_utf16(hwid_a, whwid, ARRAY_SIZE(whwid) - 2);

					if (hn > 0) {
						WCHAR wn[16];
						int nn = gb_ascii_to_utf16("HardwareID", wn, ARRAY_SIZE(wn) - 1);

						whwid[hn] = 0;
						whwid[hn + 1] = 0;
						if (nn > 0)
							gb_cm_set_value(eh, wn, (size_t)nn, 7U /* REG_MULTI_SZ */,
									(const u8 *)whwid,
									(ULONG)((hn + 2) * sizeof(WCHAR)));
					}
				}
				gb_wddm_set_reg_dword(eh, "ConfigFlags", 0U);
				gb_wddm_set_reg_dword(eh, "Capabilities", 0U);
			}
			gb_ob_close_handle(eh);
		}
	}

	/* Open the PDO's driver key (\Control\Class\{4d36e968-...}\000X) via kernel CM */
	st = gb_pnp_open_dev_reg_key(pdo, 2U /* PLUGPLAY_REGKEY_DRIVER */, &kh);
	if (!NT_SUCCESS(st) || !kh) {
		pr_warn("glassbone: gbwddm: failed to open driver key (0x%08x)\n", (u32)st);
		return;
	}

	/* For Direct3D 9, 10, 11 and 12. <> is no driver: Windows runs Direct3D 9 on the one for Direct3D 12 then. */
	gb_wddm_set_reg_sz(kh, "UserModeDriverName", gb_wddm_second ?
			   "<>|" GB_SYSTEM32 "venera_d3d11.dll|" GB_SYSTEM32 "venera_d3d11.dll|" GB_SYSTEM32 "venera_d3d12.dll" :
			   GB_FOUR_TIMES(GB_SYSTEM32 "glassbone_umd64.dll"), 7U);
	gb_wddm_set_reg_sz(kh, "UserModeDriverNameWow", GB_FOUR_TIMES("C:\\Windows\\SysWOW64\\glassbone_umd32.dll"), 7U);
	gb_wddm_set_reg_sz(kh, "VulkanDriverName", GB_SYSTEM32 "glassbone_vk64.json", 7U);
	gb_wddm_set_reg_sz(kh, "UserModeDriverGUID", "{67627764-646D-41AF-1050-000000000001}", 1U);
	gb_wddm_set_reg_sz(kh, "InstalledDisplayDrivers", gb_wddm_second ?
			   "venera_d3d11|venera_d3d11|venera_d3d11|venera_d3d12" :
			   "glassbone_umd64|glassbone_umd64|glassbone_umd64|glassbone_umd64", 7U);
	gb_wddm_set_reg_sz(kh, "MatchingDeviceId", "PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01", 1U);
	gb_wddm_set_reg_sz(kh, "InfPath", "gbwddm.inf", 1U);
	gb_wddm_set_reg_sz(kh, "InfSection", "GbWddm_Inst", 1U);
	gb_wddm_set_reg_sz(kh, "ProviderName", "Glassbone", 1U);
	gb_wddm_set_reg_sz(kh, "DriverDesc", "Glassbone VirtIO-GPU", 1U);
	gb_wddm_set_reg_sz(kh, "DriverVersion", "32.0.1.0", 1U);
	gb_wddm_set_reg_sz(kh, "DriverDate", "01-01-2026", 1U);
	gb_wddm_set_reg_bin(kh, "DriverDateData", drv_date_data, sizeof(drv_date_data));
	/* Real Win11 stores HardwareInformation.* strings as REG_BINARY UTF-16LE. */
	gb_wddm_set_reg_sz(kh, "HardwareInformation.AdapterString", "Glassbone VirtIO-GPU", 3U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.ChipType", "VirtIO 1.0 GPU (Mesa OpenGL 4.3)", 3U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.DacType", "Internal", 3U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.BiosString", "Glassbone WDDM 1.3", 3U);
	gb_wddm_set_reg_dword(kh, "HardwareInformation.MemorySize", 0x10000000U); /* 256 MiB */
	gb_wddm_set_reg_qword(kh, "HardwareInformation.qwMemorySize", 0x10000000ULL);
	gb_wddm_set_reg_dword(kh, "VgaCompatible", 0U);
	gb_wddm_set_reg_dword(kh, "FeatureScore", 0x000000D1U);
	gb_wddm_set_reg_dword(kh, "D3D11Support", 1U);
	gb_wddm_set_reg_dword(kh, "ACGSupported", 1U);
	gb_ob_close_handle(kh);
	gb_wddm_seed_dev_props(pdo, drv_date_data);
	pr_info("glassbone: gbwddm: seeded driver key + DEVPKEYs (pdo=%px)\n", pdo);
}

/* ---------------- Clean-Room WDDM 1.1 KMD Callbacks (ms_abi) ---------------- */

static NTSTATUS NTAPI gb_ddi_add_device(PDEVICE_OBJECT pdo, PVOID *miniport_ctx)
{
	struct gb_wddm_display_mode first;
	struct gb_wddm_adapter *adp;

	if (!miniport_ctx)
		return STATUS_INVALID_PARAMETER;
	adp = kzalloc(sizeof(*adp), GFP_KERNEL);
	if (!adp)
		return STATUS_INSUFFICIENT_RESOURCES;

	spin_lock_init(&adp->lock);
	INIT_LIST_HEAD(&adp->allocs);
	INIT_LIST_HEAD(&adp->resources);
	INIT_LIST_HEAD(&adp->devices);
	mutex_init(&adp->paging);
	init_waitqueue_head(&adp->idle);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	hrtimer_setup(&adp->vsync_timer, gb_wddm_vsync_timer_cb,
		      CLOCK_MONOTONIC, HRTIMER_MODE_REL);
#else
	hrtimer_init(&adp->vsync_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	adp->vsync_timer.function = gb_wddm_vsync_timer_cb;
#endif
	INIT_WORK(&adp->vsync_work, gb_wddm_vsync_work_fn);
	adp->pdo = pdo;
	adp->next_alloc_id = 1;
	gb_wddm_mode_at(0, &first);
	adp->cur_width = first.width;
	adp->cur_height = first.height;
	adp->cur_htotal = first.htotal;
	adp->cur_vtotal = first.vtotal;
	adp->cur_format = 21U; /* D3DDDIFMT_A8R8G8B8 */
	adp->primary_addr = GB_WDDM_SEG1_BASE_ADDR;
	*miniport_ctx = adp;
	gb_wddm_cur_adapter = adp;
	pr_info("glassbone: gbwddm: DxgkDdiAddDevice(pdo=%px) -> ctx=%px\n", pdo, adp);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_start_device(PVOID miniport_ctx, PVOID dxgk_start_info,
					  PVOID dxgk_iface_ptr, PULONG num_vidpn_sources,
					  PULONG num_children)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	const u8 *iface = dxgk_iface_ptr;
	const u8 *sinfo = dxgk_start_info;
	u32 iface_sz;

	if (!adp || !iface)
		return STATUS_INVALID_PARAMETER;
	iface_sz = *(const u32 *)iface;
	if (iface_sz < DXGKRNL_IFACE_OFF_NOTIFY_DPC + sizeof(PVOID))
		return STATUS_INVALID_PARAMETER;

	adp->dxgk_device_handle = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_DEVICE_HANDLE);
	adp->pfn_notify_interrupt = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT);
	adp->pfn_child_status = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_CHILD_STATUS);
	adp->pfn_queue_dpc = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_QUEUE_DPC);
	adp->pfn_notify_dpc = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_NOTIFY_DPC);
	adp->pfn_synchronize = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_SYNCHRONIZE);
	adp->pfn_get_handle_data = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_GET_HANDLE_DATA);
	if (iface_sz >= DXGKRNL_IFACE_OFF_QUERY_VIDPN + sizeof(PVOID))
		adp->pfn_query_vidpn = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_QUERY_VIDPN);
	if (iface_sz >= DXGKRNL_IFACE_OFF_QUERY_MONITOR + sizeof(PVOID))
		adp->pfn_query_monitor = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_QUERY_MONITOR);
	if (gb_wddm_second && iface_sz >= DXGKRNL_IFACE_OFF_RELEASE_HANDLE + sizeof(PVOID)) {
		adp->pfn_acquire_handle = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_ACQUIRE_HANDLE);
		adp->pfn_release_handle = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_RELEASE_HANDLE);
	}
	if (!adp->dxgk_device_handle || !adp->pfn_notify_interrupt || !adp->pfn_queue_dpc ||
	    !adp->pfn_notify_dpc || !adp->pfn_synchronize || !adp->pfn_get_handle_data ||
	    (gb_wddm_second && (!adp->pfn_acquire_handle || !adp->pfn_release_handle)))
		return STATUS_INVALID_PARAMETER;
	if (sinfo) {
		adp->luid_low = *(const u32 *)(sinfo + 0x14);
		adp->luid_high = *(const s32 *)(sinfo + 0x18);
	}
	gb_nt_boot_fb_init();
	WRITE_ONCE(adp->started, true);

	/* WDDM 1.3 Display+Render adapter: 1 VidPn source (0) + 1 DisplayPort child (0x100). */
	if (num_vidpn_sources)
		*num_vidpn_sources = 1U;
	if (num_children)
		*num_children = 1U;

	pr_info("glassbone: gbwddm: DxgkDdiStartDevice(hDev=%px dmaq=%u luid=%u:%d vidpn=%px mon=%px) -> 1 src, 1 child\n",
		adp->dxgk_device_handle,
		sinfo ? *(const u32 *)(sinfo + 0x00) : 0U,
		sinfo ? *(const u32 *)(sinfo + 0x14) : 0U,
		sinfo ? *(const s32 *)(sinfo + 0x18) : 0,
		adp->pfn_query_vidpn, adp->pfn_query_monitor);
	return STATUS_SUCCESS;
}

static void gb_wddm_stop_vsync(struct gb_wddm_adapter *adp)
{
	if (!adp)
		return;
	WRITE_ONCE(adp->vsync_enabled, false);
	hrtimer_cancel(&adp->vsync_timer);
	cancel_work_sync(&adp->vsync_work);
}

static NTSTATUS NTAPI gb_ddi_stop_device(PVOID miniport_ctx)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	pr_info("glassbone: gbwddm: DxgkDdiStopDevice(ctx=%px, caller=%px)\n",
		adp, __builtin_return_address(0));
	if (adp) {
		WRITE_ONCE(adp->started, false);
		gb_wddm_stop_vsync(adp);
	}
	return STATUS_SUCCESS;
}

static void gb_wddm_free_adapter(struct gb_wddm_adapter *adp)
{
	struct gb_wddm_device *dev, *dnext;
	struct gb_wddm_open *op, *onext;
	struct gb_wddm_alloc *al, *next;
	struct gb_wddm_resource *res, *rnext;
	LIST_HEAD(dead_devs);
	unsigned long flags;

	if (!adp)
		return;
	WRITE_ONCE(adp->started, false);
	gb_wddm_stop_vsync(adp);
	/* The PnP owner has quiesced the device before removal. */
	spin_lock_irqsave(&adp->lock, flags);
	list_splice_init(&adp->devices, &dead_devs);
	spin_unlock_irqrestore(&adp->lock, flags);
	list_for_each_entry_safe(dev, dnext, &dead_devs, link) {
		list_del(&dev->link);
		list_for_each_entry_safe(op, onext, &dev->opens, link) {
			list_del(&op->link);
			kfree(op);
		}
		kfree(dev);
	}
	list_for_each_entry_safe(al, next, &adp->allocs, link) {
		list_del(&al->link);
		wait_event(adp->idle, !READ_ONCE(al->users));
		gb_wddm_free_alloc(al);
	}
	list_for_each_entry_safe(res, rnext, &adp->resources, link) {
		list_del(&res->link);
		kfree(res);
	}
	kfree(adp);
}

static NTSTATUS NTAPI gb_ddi_remove_device(PVOID miniport_ctx)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	if (adp) {
		if (gb_wddm_cur_adapter == adp)
			gb_wddm_cur_adapter = NULL;
		gb_wddm_free_adapter(adp);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_return_success(PVOID a1, PVOID a2, PVOID a3, PVOID a4)
{
	(void)a1; (void)a2; (void)a3; (void)a4;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_return_not_supported(PVOID a1, PVOID a2, PVOID a3, PVOID a4)
{
	(void)a1; (void)a2; (void)a3; (void)a4;
	return STATUS_NOT_SUPPORTED;
}

static BOOLEAN NTAPI gb_ddi_interrupt_routine(PVOID miniport_ctx, ULONG msg_num)
{
	(void)miniport_ctx;
	(void)msg_num;
	return 0;
}

static void NTAPI gb_ddi_dpc_routine(PVOID miniport_ctx)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	if (adp && adp->pfn_notify_dpc && adp->dxgk_device_handle)
		gb_win64_call4_raw(adp->pfn_notify_dpc, (u64)(uintptr_t)adp->dxgk_device_handle,
				   0, 0, 0);
}

static void NTAPI gb_ddi_unload(void)
{
}

static void NTAPI gb_ddi_control_etw_logging(BOOLEAN enable, ULONG flags, UCHAR level)
{
	(void)enable;
	(void)flags;
	(void)level;
}

/*
 * DxgkDdiGetNodeMetadata, DXGK_NODEMETADATA of 0x4C bytes. The flags at its end stay empty: with GpuMmuSupported Windows makes contexts
 * with addresses of their own for its screen driver, and DxgkDdiCreateContext refuses those.
 */
static NTSTATUS NTAPI gb_ddi_get_node_metadata(PVOID miniport_ctx, ULONG node_ordinal,
					       PVOID out_meta)
{
	u8 *meta = out_meta;
	char name_a[32];

	(void)miniport_ctx;
	if (!meta)
		return STATUS_INVALID_PARAMETER;
	memset(meta, 0, gb_wddm_second ? 0x4C : 0x48);
	if ((node_ordinal & 0xFFFFU) >= gb_wddm_nodes())
		return STATUS_INVALID_PARAMETER;
	*(u32 *)(meta + 0x00) = node_ordinal & 0xFFFFU ? 6U : 1U; /* DXGK_ENGINE_TYPE_COPY, DXGK_ENGINE_TYPE_3D */
	snprintf(name_a, sizeof(name_a), "%s", node_ordinal & 0xFFFFU ? "Copy" : "3D");
	gb_ascii_to_utf16(name_a, (WCHAR *)(meta + 0x04), 31);
	return STATUS_SUCCESS;
}

/* WDDM 1.3 DxgkDdiCalibrateGpuClock (DXGK_GPUCLOCKDATA, 0x18 bytes). */
static NTSTATUS NTAPI gb_ddi_calibrate_gpu_clock(PVOID miniport_ctx, ULONG node,
						 ULONG engine, PVOID out_clk)
{
	u8 *clk = out_clk;
	u64 ticks;

	(void)miniport_ctx;
	(void)node;
	(void)engine;
	if (!clk)
		return STATUS_INVALID_PARAMETER;
	ticks = ktime_get_ns() / 100ULL; /* 10 MHz QPC-rate ticks */
	*(u64 *)(clk + 0x00) = 10000000ULL; /* GpuFrequency */
	*(u64 *)(clk + 0x08) = ticks;       /* GpuClockCounter */
	*(u64 *)(clk + 0x10) = ticks;       /* CpuClockCounter */
	return STATUS_SUCCESS;
}

/* WDK d3dkmdt.h packed DXGK_ADAPTER_PERFDATA (53 bytes) & CAPS (28 bytes). */
struct gb_dxgk_adapter_perfdata {
	u64 memory_frequency;
	u64 max_memory_frequency;
	u64 max_memory_frequency_oc;
	u64 memory_bandwidth;
	u64 pcie_bandwidth;
	u32 fan_rpm;
	u32 power;
	u32 temperature;
	u8  power_state_override;
} __packed;

struct gb_dxgk_adapter_perfdatacaps {
	u64 max_memory_bandwidth;
	u64 max_pcie_bandwidth;
	u32 max_fan_rpm;
	u32 temperature_max;
	u32 temperature_warning;
} __packed;

static NTSTATUS NTAPI gb_ddi_query_adapter_info(PVOID miniport_ctx, PVOID p_query_ptr)
{
	u8 *q = p_query_ptr;
	ULONG type, in_sz, out_sz;
	const u8 *in;
	u8 *out;
	NTSTATUS st = STATUS_NOT_SUPPORTED;

	(void)miniport_ctx;
	BUILD_BUG_ON(sizeof(struct gb_dxgk_adapter_perfdata) != 53);
	BUILD_BUG_ON(sizeof(struct gb_dxgk_adapter_perfdatacaps) != 28);
	if (!q)
		return STATUS_INVALID_PARAMETER;

	/* DXGKARG_QUERYADAPTERINFO (x64):
	 * +0x00 ULONG Type
	 * +0x08 PVOID pInputData
	 * +0x10 UINT  InputDataSize
	 * +0x18 PVOID pOutputData
	 * +0x20 UINT  OutputDataSize
	 */
	type = *(ULONG *)(q + 0x00);
	in = *(const u8 **)(q + 0x08);
	in_sz = *(ULONG *)(q + 0x10);
	out = *(u8 **)(q + 0x18);
	out_sz = *(ULONG *)(q + 0x20);

	if (type == DXGKQAITYPE_UMDRIVERPRIVATE) {
		struct gb_wddm_adapter *adp = miniport_ctx;

		if (out && out_sz == sizeof(struct gb_wddm_driver_info)) {
			*(struct gb_wddm_driver_info *)out = (struct gb_wddm_driver_info) {
				.who = GB_WDDM_DRIVER_INFO_WHO, .flags = 0x80U, .capsets = 1U << 4,
				.luid_low = adp->luid_low, .luid_high = adp->luid_high,
			};
		} else if (out && out_sz >= 8) {
			memset(out, 0, out_sz);
			*(u32 *)(out + 0) = 0x5744444DU; /* "WDDM" */
			*(u32 *)(out + 4) = 0x00010001U; /* v1.1 */
		}
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_DRIVERCAPS) {
		if (!out || out_sz < 0x154) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		memset(out, 0, out_sz);
		/* Exact WDK x64 DXGK_DRIVERCAPS layout (d3dkmddi.h):
		 * +0x000 PHYSICAL_ADDRESS HighestAcceptableAddress (8B)
		 * +0x008 UINT MaxAllocationListSlotId (4B) [+4B pad]
		 * +0x010 SIZE_T ApertureSegmentCommitLimit (8B)
		 * +0x018 UINT MaxPointerWidth (4B)
		 * +0x01C UINT MaxPointerHeight (4B)
		 * +0x020 DXGK_POINTERFLAGS PointerCaps (4B)
		 * +0x024 UINT InterruptMessageNumber (4B)
		 * +0x028 UINT NumberOfSwizzlingRanges (4B)
		 * +0x02C UINT MaxOverlays (4B)
		 * +0x030 DXGK_GAMMARAMPCAPS / ColorTransformCaps (4B)
		 * +0x034 DXGK_PRESENTATIONCAPS PresentationCaps (4B)
		 * +0x038 UINT MaxQueuedFlipOnVSync (4B)
		 * +0x03C DXGK_FLIPCAPS FlipCaps (4B)
		 * +0x040 DXGK_VIDSCHCAPS SchedulingCaps (4B: bit 0 = MultiEngineAware)
		 * +0x044 DXGK_VIDMMCAPS MemoryManagementCaps (8B: Value @ +0x44, PagingNode @ +0x48)
		 * +0x04C DXGK_GPUENGINETOPOLOGY GpuEngineTopology (0x104B: NbAsymetricProcessingNodes + Reserved[64])
		 * +0x150 DXGK_WDDMVERSION WDDMVersion (4B)
		 * +0x154 DXGK_VIRTUALADDRESSCAPS_DEPRECATED Reserved (0x1CB = 28B, zero)
		 * +0x170 DXGK_DMABUFFERCAPS_DEPRECATED Reserved1 (0xA0B = 160B, zero)
		 * +0x210 D3DKMDT_PREEMPTION_CAPS PreemptionCaps (8B: Graphics + Compute granularity)
		 * +0x218 BOOLEAN SupportNonVGA, SupportSmoothRotation, SupportPerEngineTDR,
		 *                SupportDirectFlip, SupportMultiPlaneOverlay,
		 *                SupportRuntimePowerManagement, SupportSurpriseRemovalInHibernation
		 * +0x21F BOOLEAN HybridDiscrete (WDDM 1.3)
		 * +0x220 UINT    MaxOverlayPlanes (WDDM 1.3; struct size = 0x228)
		 */
		*(u64 *)(out + 0x000) = ~0ULL;                  /* HighestAcceptableAddress */
		*(u32 *)(out + 0x008) = 256U;                   /* MaxAllocationListSlotId */
		*(u64 *)(out + 0x010) = GB_WDDM_SEGMENT_BYTES;  /* ApertureSegmentCommitLimit (1 GiB, matches seg 1) */
		*(u32 *)(out + 0x018) = 64U;                    /* MaxPointerWidth */
		*(u32 *)(out + 0x01C) = 64U;                    /* MaxPointerHeight */
		*(u32 *)(out + 0x020) = 0x00000007U;            /* PointerCaps: Monochrome | Color | MaskedColor */
		/* PresentationCaps: NoScreenToScreenBlt (bit 0) | NoOverlapScreenBlt (bit 1) |
		 * DriverSupportsCddDwmInterop (bit 8). Omit GDI-accel bits (DxgkDdiRenderKm = NULL)
		 * and reserved bit 21 (SupportSoftwareDeviceBitmaps must be 0 in DXGK_PRESENTATIONCAPS). */
		*(u32 *)(out + 0x034) = 0x00000103U;            /* PresentationCaps */
		*(u32 *)(out + 0x038) = 1U;                     /* MaxQueuedFlipOnVSync */
		*(u32 *)(out + 0x03C) = 0x0000001AU;            /* FlipCaps: FlipOnVSyncMmIo | FlipImmediateMmIo | FlipIndependent (mandatory WDDM 1.3) */
		*(u32 *)(out + 0x040) = 0x00000015U;            /* SchedulingCaps: MultiEngineAware | PreemptionAware | CancelCommandAware */
		/* MemoryManagementCaps: OutOfOrderLock(0x1) | SectionBackedPrimary(0x8) | VirtualAddressingSupported(0x20) |
		 * GpuMmuSupported(0x40).
		 * Per WDK d3dkmddi.h, SectionBackedPrimary=1 is required for SHAREDPRIMARYSURFACE in an aperture segment. */
		*(u32 *)(out + 0x044) = gb_wddm_second ? 0x00000069U : 0x00000009U;
		*(u32 *)(out + 0x048) = gb_wddm_nodes() - 1U;   /* PagingNode */
		*(u32 *)(out + 0x04C) = gb_wddm_nodes();        /* GpuEngineTopology.NbAsymetricProcessingNodes */
		*(u32 *)(out + 0x150) = gb_wddm_second ? DXGKDDI_WDDMv2 : DXGKDDI_WDDMv1_3; /* WDDMVersion */
		if (out_sz >= 0x218) {
			/* D3DKMDT_GRAPHICS/COMPUTE_PREEMPTION_DMA_BUFFER_BOUNDARY = 100 (d3dkmdt.h) */
			*(u32 *)(out + 0x210) = 100U;           /* PreemptionCaps.GraphicsPreemptionGranularity */
			*(u32 *)(out + 0x214) = 100U;           /* PreemptionCaps.ComputePreemptionGranularity */
		}
		if (out_sz >= 0x220) {
			out[0x218] = 1U;                        /* SupportNonVGA (paired with PostDisplay + SystemDisplay DDIs) */
			out[0x21B] = 1U;                        /* SupportDirectFlip (mandatory WDDM 1.2/1.3; matches seg DirectFlip=0x400) */
		}
		pr_info("glassbone: gbwddm: QueryAdapterInfo(DRIVERCAPS, sz=0x%x) -> STATUS_SUCCESS\n",
			out_sz);
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_NUMPOWERCOMPONENTS) {
		/* WDDM 1.2 PoFx power component count: 0 (no runtime F-state components). */
		if (!out || out_sz < sizeof(u32)) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		*(u32 *)out = 0U;
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_PREFERREDGPUNODE) {
		/* DXGK_PREFERREDGPUNODE: single processing node 0. */
		if (!out || out_sz < sizeof(u32)) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		*(u32 *)out = 0U;
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_HISTORYBUFFERPRECISION) {
		/* DXGKARG_HISTORYBUFFERPRECISION: the bits of a time stamp, for each node */
		u32 node;

		if (!out || out_sz < sizeof(u32) * gb_wddm_nodes()) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		for (node = 0; node < gb_wddm_nodes(); node++)
			((u32 *)out)[node] = 64U;
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_NODEPERFDATA) {
		/* Input: UINT32 NodeOrdinal (4B, live dxgkrnl); an 8B form may append
		 * UINT32 PhysicalAdapterIndex (cf. D3DKMT_NODE_PERFDATA in d3dkmthk.h).
		 * Output: packed DXGK_NODE_PERFDATA: 36B pre-WDDM 2.5, 44B WDDM 2.5+
		 * (+0x24 ULONGLONG MaxTransitionLatency). */
		if (!in || in_sz < GB_QAI_NODE_ORDINAL_BYTES || *(const u32 *)in >= gb_wddm_nodes() ||
		    (in_sz >= GB_QAI_NODE_ORDINAL_BYTES + sizeof(u32) &&
		     *(const u32 *)(in + GB_QAI_NODE_ORDINAL_BYTES) != 0U)) {
			st = STATUS_INVALID_PARAMETER;
			goto out_log;
		}
		if (!out || out_sz < GB_QAI_NODE_PERFDATA_MIN_BYTES) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		memset(out, 0, out_sz);
		*(u64 *)(out + 0x00) = 1000000000ULL; /* Frequency (1 GHz) */
		*(u64 *)(out + 0x08) = 1000000000ULL; /* MaxFrequency */
		*(u64 *)(out + 0x10) = 1000000000ULL; /* MaxFrequencyOC */
		*(u32 *)(out + 0x18) = 1000U;         /* Voltage (mV) */
		*(u32 *)(out + 0x1c) = 1000U;         /* VoltageMax */
		*(u32 *)(out + 0x20) = 1000U;         /* VoltageMaxOC */
		/* MaxTransitionLatency (100 ns units) stays 0: fixed clock, no DVFS. */
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_ADAPTERPERFDATA) {
		struct gb_dxgk_adapter_perfdata pd = {
			.memory_frequency = 1000000000ULL,
			.max_memory_frequency = 1000000000ULL,
			.max_memory_frequency_oc = 1000000000ULL,
			.memory_bandwidth = 0ULL,
			.pcie_bandwidth = 0ULL,
			.fan_rpm = 0U,
			.power = 0U,
			.temperature = 400U, /* 40.0 C */
			.power_state_override = 1U,
		};

		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U) {
			st = STATUS_INVALID_PARAMETER;
			goto out_log;
		}
		if (!out || out_sz < sizeof(pd)) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		memset(out, 0, out_sz);
		memcpy(out, &pd, sizeof(pd));
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_ADAPTERPERFDATA_CAPS) {
		struct gb_dxgk_adapter_perfdatacaps caps = {
			.max_memory_bandwidth = 16ULL * 1024ULL * 1024ULL * 1024ULL,
			.max_pcie_bandwidth = 16ULL * 1024ULL * 1024ULL * 1024ULL,
			.max_fan_rpm = 0U,
			.temperature_max = 1000U,     /* 100.0 C */
			.temperature_warning = 850U,  /* 85.0 C */
		};

		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U) {
			st = STATUS_INVALID_PARAMETER;
			goto out_log;
		}
		if (!out || out_sz < sizeof(caps)) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		memset(out, 0, out_sz);
		memcpy(out, &caps, sizeof(caps));
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_GPUVERSION) {
		/* DXGK_GPUVERSION: WCHAR BiosVersion[32] + WCHAR GpuArchitecture[32] = 128B */
		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U) {
			st = STATUS_INVALID_PARAMETER;
			goto out_log;
		}
		if (!out || out_sz < 128U) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		memset(out, 0, out_sz);
		gb_ascii_to_utf16("Glassbone WDDM 1.3", (WCHAR *)(out + 0x00), 31);
		gb_ascii_to_utf16("VirtIO-GPU", (WCHAR *)(out + 0x40), 31);
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_64BITONLYCAPS) {
		/* Win11 24H2 (WDDM 3.2): 4B flags; 0 = supports both 64-bit and WoW64 UMDs. */
		if (!out || out_sz < sizeof(u32)) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		*(u32 *)out = 0U;
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (type == DXGKQAITYPE_QUERYSEGMENT || type == DXGKQAITYPE_QUERYSEGMENT2 ||
	    type == DXGKQAITYPE_QUERYSEGMENT3) {
		/*
		 * DXGK_QUERYSEGMENTOUT (0x20 bytes, WDDM 1.0/1.1):
		 *   +0x00 UINT NbSegment
		 *   +0x08 DXGK_SEGMENTDESCRIPTOR *pSegmentDescriptor
		 *   +0x10 UINT PagingBufferSegmentId
		 *   +0x14 UINT PagingBufferSize
		 *   +0x18 UINT PagingBufferPrivateDataSize
		 *
		 * DXGK_SEGMENTDESCRIPTOR (0x38 bytes on x64):
		 *   +0x00 PHYSICAL_ADDRESS BaseAddress
		 *   +0x08 PHYSICAL_ADDRESS CpuTranslatedAddress
		 *   +0x10 SIZE_T Size
		 *   +0x18 UINT NbOfBanks
		 *   +0x20 SIZE_T *pBankRangeTable
		 *   +0x28 SIZE_T CommitLimit
		 *   +0x30 DXGK_SEGMENTFLAGS Flags
		 */
		u8 *segs;

		if (!out || out_sz < 0x20) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_log;
		}
		segs = *(u8 **)(out + 0x08);
		if (!segs) {
			/* Pass 1: report 1 unified GPU memory segment (matches BasicRender.sys) */
			*(u32 *)(out + 0x00) = 1U;
			st = STATUS_SUCCESS;
			goto out_log;
		}
		*(u32 *)(out + 0x00) = 1U;
		*(u32 *)(out + 0x10) = 1U;       /* PagingBufferSegmentId = seg 1 */
		*(u32 *)(out + 0x14) = 0x1000U;  /* 4 KiB paging buffer (matches BasicRender.sys) */
		*(u32 *)(out + 0x18) = 0x130U;   /* PagingBufferPrivateDataSize */

		if (type != DXGKQAITYPE_QUERYSEGMENT3) {
			u8 *s0 = segs;

			memset(s0, 0, 0x38);
			*(u64 *)(s0 + 0x00) = GB_WDDM_SEG1_BASE_ADDR;
			*(u64 *)(s0 + 0x08) = 0xFFFFFFFE00000000ULL;
			*(u64 *)(s0 + 0x10) = 0x40000000ULL; /* 1 GiB */
			*(u64 *)(s0 + 0x28) = 0x40000000ULL;
			*(u32 *)(s0 + 0x30) = 0x00000415U;
		} else {
			/* DXGK_SEGMENTDESCRIPTOR3 (0x48 bytes):
			 * +0x00 DXGK_SEGMENTFLAGS Flags (4B + 4B pad)
			 * +0x08 PHYSICAL_ADDRESS  BaseAddress
			 * +0x10 PHYSICAL_ADDRESS  CpuTranslatedAddress
			 * +0x18 SIZE_T            Size
			 * +0x20 UINT              NbOfBanks (4B + 4B pad)
			 * +0x28 SIZE_T           *pBankRangeTable
			 * +0x30 SIZE_T            CommitLimit
			 * +0x38 SIZE_T            SystemMemoryEndAddress
			 * +0x40 SIZE_T            Reserved
			 */
			u8 *s0 = segs;

			memset(s0, 0, 0x48);
			*(u32 *)(s0 + 0x00) = 0x00000415U;          /* Aperture | CpuVisible | CacheCoherent | DirectFlip */
			*(u64 *)(s0 + 0x08) = GB_WDDM_SEG1_BASE_ADDR; /* BaseAddress */
			*(u64 *)(s0 + 0x10) = 0xFFFFFFFE00000000ULL;/* CpuTranslatedAddress */
			*(u64 *)(s0 + 0x18) = 0x40000000ULL;        /* Size (1 GiB) */
			*(u64 *)(s0 + 0x30) = 0x40000000ULL;        /* CommitLimit (1 GiB) */
		}
		pr_info("glassbone: gbwddm: QueryAdapterInfo(QUERYSEGMENT type=%u out_sz=0x%x) -> 1 seg (1 GiB)\n",
			type, out_sz);
		st = STATUS_SUCCESS;
		goto out_log;
	}

	if (gb_wddm_second)
		st = gb_wddm_mmu_query(((struct gb_wddm_adapter *)miniport_ctx)->dxgk_device_handle, type, out, out_sz);

out_log:
	if (!NT_SUCCESS(st) && gb_wddm_trace_take())
		pr_info("glassbone[wddm]: QueryAdapterInfo type=%u in=%u(in0=0x%x) out=%u -> 0x%08x\n",
			type, in_sz, (in && in_sz >= sizeof(u32)) ? *(const u32 *)in : 0U,
			out_sz, (u32)st);
	return st;
}

static NTSTATUS NTAPI gb_ddi_create_device(PVOID miniport_ctx, PVOID p_create_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	struct gb_wddm_device *dev;
	unsigned long flags;
	u8 *arg = p_create_ptr;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return STATUS_INSUFFICIENT_RESOURCES;
	dev->adapter = adp;
	dev->h_dxgk_device = *(PVOID *)(arg + 0x00);
	dev->id = (u32)atomic_inc_return(&gb_wddm_next_dev);
	INIT_LIST_HEAD(&dev->opens);
	spin_lock_irqsave(&adp->lock, flags);
	list_add_tail(&dev->link, &adp->devices);
	spin_unlock_irqrestore(&adp->lock, flags);

	/* DXGKARG_CREATEDEVICE (x64, WDDM 1.1+ MultiEngineAware):
	 * +0x00 HANDLE hDevice (in: dxgkrnl device handle, out: miniport device ptr)
	 * +0x08 DXGK_CREATEDEVICEFLAGS Flags (input bitfield; DMA caps live in CreateContext)
	 */
	*(PVOID *)(arg + 0x00) = dev;
	pr_info("glassbone: gbwddm: CreateDevice -> dev=%px (id=%u)\n", dev, dev->id);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_destroy_device(PVOID h_device)
{
	struct gb_wddm_device *dev = h_device;
	struct gb_wddm_open *op, *next;
	LIST_HEAD(retired);
	unsigned long flags;

	if (!dev)
		return STATUS_INVALID_HANDLE;
	if (dev->adapter) {
		spin_lock_irqsave(&dev->adapter->lock, flags);
		list_del(&dev->link);
		list_splice_init(&dev->opens, &retired);
		spin_unlock_irqrestore(&dev->adapter->lock, flags);
	} else {
		list_splice_init(&dev->opens, &retired);
	}
	list_for_each_entry_safe(op, next, &retired, link) {
		list_del(&op->link);
		kfree(op);
	}
	kfree(dev);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_create_context(PVOID h_device, PVOID p_create_ptr)
{
	struct gb_wddm_device *dev = h_device;
	struct gb_wddm_context *ctx;
	u8 *arg = p_create_ptr;
	u8 *info;

	if (!dev || !arg)
		return STATUS_INVALID_PARAMETER;
	/* Addresses of the card are only for the context with which Windows itself moves memory. */
	if ((*(u32 *)(arg + 0x10) & 5U) == 4U || *(u32 *)(arg + 0x08) >= gb_wddm_nodes())
		return STATUS_GRAPHICS_DRIVER_MISMATCH;
	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return STATUS_INSUFFICIENT_RESOURCES;
	ctx->dev = dev;
	ctx->node_ordinal = *(u32 *)(arg + 0x08);
	ctx->engine_affinity = *(u32 *)(arg + 0x0C);

	/* DXGKARG_CREATECONTEXT (x64):
	 * +0x00 HANDLE hContext (out)
	 * +0x08 UINT NodeOrdinal
	 * +0x0C UINT EngineAffinity
	 * +0x10 DXGK_CREATECONTEXTFLAGS Flags
	 * +0x18 PVOID pPrivateDriverData
	 * +0x20 UINT PrivateDriverDataSize
	 * +0x24 DXGK_CONTEXTINFO ContextInfo (out: 5 UINTs starting at +0x24)
	 */
	*(PVOID *)(arg + 0x00) = ctx;
	info = arg + 0x24;
	*(u32 *)(info + 0x00) = 0x10000U; /* DmaBufferSize */
	*(u32 *)(info + 0x04) = 1U;       /* DmaBufferSegmentSet = seg 1 (bit 0) */
	*(u32 *)(info + 0x08) = sizeof(struct gb_wddm_dma_present);
	*(u32 *)(info + 0x0C) = 64U;      /* AllocationListSize */
	*(u32 *)(info + 0x10) = 64U;      /* PatchLocationListSize */
	pr_info("glassbone: gbwddm: CreateContext(node=%u) -> ctx=%px\n", ctx->node_ordinal, ctx);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_destroy_context(PVOID h_context)
{
	kfree(h_context);
	return STATUS_SUCCESS;
}

static u32 gb_wddm_format_bpp(u32 fmt)
{
	switch (fmt) {
	case 21U:  /* D3DDDIFMT_A8R8G8B8 */
	case 22U:  /* D3DDDIFMT_X8R8G8B8 */
	case 31U:  /* D3DDDIFMT_A2B10G10R10 */
	case 32U:  /* D3DDDIFMT_A8B8G8R8 */
	case 33U:  /* D3DDDIFMT_X8B8G8R8 */
	case 34U:  /* D3DDDIFMT_G16R16 */
	case 35U:  /* D3DDDIFMT_A2R10G10B10 */
	case 112U: /* D3DDDIFMT_G16R16F */
	case 114U: /* D3DDDIFMT_R32F */
		return 4U;
	case 20U:  /* D3DDDIFMT_R8G8B8 */
		return 3U;
	case 23U:  /* D3DDDIFMT_R5G6B5 */
	case 24U:  /* D3DDDIFMT_X1R5G5B5 */
	case 25U:  /* D3DDDIFMT_A1R5G5B5 */
	case 26U:  /* D3DDDIFMT_A4R4G4B4 */
	case 40U:  /* D3DDDIFMT_A8P8 */
	case 51U:  /* D3DDDIFMT_A8L8 */
	case 111U: /* D3DDDIFMT_R16F */
		return 2U;
	case 28U:  /* D3DDDIFMT_A8 */
	case 41U:  /* D3DDDIFMT_P8 */
	case 50U:  /* D3DDDIFMT_L8 */
		return 1U;
	case 36U:  /* D3DDDIFMT_A16B16G16R16 */
	case 113U: /* D3DDDIFMT_A16B16G16R16F */
	case 115U: /* D3DDDIFMT_G32R32F */
		return 8U;
	case 116U: /* D3DDDIFMT_A32B32G32R32F */
		return 16U;
	default:
		return 0U;
	}
}

static NTSTATUS NTAPI gb_ddi_get_std_alloc_data(PVOID miniport_ctx, PVOID p_arg_ptr)
{
	u8 *arg = p_arg_ptr, *data;
	u32 type, *priv, width, height, pitch, format = 21U, bpp = 4U;
	u32 gdi_type = 0, alloc_flags = 0;
	u64 total_bytes;
	void *resource;

	if (!miniport_ctx || !arg)
		return STATUS_INVALID_PARAMETER;
	type = *(u32 *)arg;
	data = *(u8 **)(arg + 0x08);
	priv = *(u32 **)(arg + 0x10);
	resource = *(void **)(arg + 0x20);
	if (type < D3DKMDT_STANDARDALLOCATION_SHAREDPRIMARYSURFACE ||
	    type > D3DKMDT_STANDARDALLOCATION_GDISURFACE) {
		pr_warn_ratelimited("glassbone: gbwddm: GetStdAlloc unsupported type=%u\n", type);
		return STATUS_NOT_SUPPORTED;
	}
	if (!priv) {
		*(u32 *)(arg + 0x18) = 32U;
		*(u32 *)(arg + 0x28) = 16U;
		return STATUS_SUCCESS;
	}
	if (!data || *(u32 *)(arg + 0x18) < 32U ||
	    (resource && *(u32 *)(arg + 0x28) < 16U))
		return STATUS_INVALID_PARAMETER;

	width = *(u32 *)data;
	height = *(u32 *)(data + 4);
	if (type == D3DKMDT_STANDARDALLOCATION_GDISURFACE)
		gdi_type = *(u32 *)(data + 0x0c);

	/* Per WDK D3DKMDT_GDISURFACE_EXISTINGSYSMEM: Width carries the byte size
	 * of the pre-existing system memory buffer (can exceed 16384), Height is 1,
	 * and Format may be D3DDDIFMT_UNKNOWN (0). */
	if (type == D3DKMDT_STANDARDALLOCATION_GDISURFACE &&
	    gdi_type == D3DKMDT_GDISURFACE_EXISTINGSYSMEM) {
		format = *(u32 *)(data + 8);
		if (!width || !height || width > GB_WDDM_SEGMENT_BYTES ||
		    height > GB_WDDM_MAX_DIMENSION) {
			pr_warn_ratelimited("glassbone: gbwddm: GetStdAlloc ExistingSysMem bad dim %ux%u fmt=%u\n",
					    width, height, format);
			return STATUS_INVALID_PARAMETER;
		}
		if (format == 0U) {
			bpp = 1U;
			pitch = width;
		} else {
			bpp = gb_wddm_format_bpp(format);
			if (!bpp) {
				pr_warn_ratelimited("glassbone: gbwddm: GetStdAlloc ExistingSysMem bad fmt=%u\n",
						    format);
				return STATUS_NOT_SUPPORTED;
			}
			if ((u64)width * bpp > GB_WDDM_SEGMENT_BYTES)
				return STATUS_INVALID_PARAMETER;
			pitch = ALIGN(width * bpp, 4U);
		}
		total_bytes = (u64)pitch * height;
		if (!total_bytes || total_bytes > GB_WDDM_SEGMENT_BYTES)
			return STATUS_INVALID_PARAMETER;
		alloc_flags = GB_WDDM_ALLOC_FLAG_EXISTING_SYSMEM;
		if (format != 21U && format != 22U)
			alloc_flags |= GB_WDDM_ALLOC_FLAG_NON_BGRA32;
		*(u32 *)(data + 0x14) = pitch;
	} else {
		if (!width || width > GB_WDDM_MAX_DIMENSION ||
		    !height || height > GB_WDDM_MAX_DIMENSION) {
			pr_warn_ratelimited("glassbone: gbwddm: GetStdAlloc bad dim type=%u %ux%u\n",
					    type, width, height);
			return STATUS_INVALID_PARAMETER;
		}
		if (type != D3DKMDT_STANDARDALLOCATION_STAGINGSURFACE)
			format = *(u32 *)(data + 8);
		if (type == D3DKMDT_STANDARDALLOCATION_GDISURFACE &&
		    gdi_type == D3DKMDT_GDISURFACE_LOOKUPTABLE && format == 0U) {
			bpp = 1U;
		} else {
			bpp = gb_wddm_format_bpp(format);
			if (!bpp) {
				pr_warn_ratelimited("glassbone: gbwddm: GetStdAlloc unsupported type=%u gdi=%u fmt=%u %ux%u\n",
						    type, gdi_type, format, width, height);
				return STATUS_NOT_SUPPORTED;
			}
		}
		pitch = ALIGN(width * bpp, 4U);
		total_bytes = (u64)pitch * height;
		if (!total_bytes || total_bytes > GB_WDDM_SEGMENT_BYTES)
			return STATUS_INVALID_PARAMETER;
		if (format != 21U && format != 22U)
			alloc_flags |= GB_WDDM_ALLOC_FLAG_NON_BGRA32;
		if (type == D3DKMDT_STANDARDALLOCATION_SHAREDPRIMARYSURFACE)
			alloc_flags |= GB_WDDM_ALLOC_FLAG_PRIMARY;
		if (type == D3DKMDT_STANDARDALLOCATION_STAGINGSURFACE)
			*(u32 *)(data + 0x08) = pitch;
		else if (type == D3DKMDT_STANDARDALLOCATION_SHADOWSURFACE)
			*(u32 *)(data + 0x0c) = pitch;
		else if (type == D3DKMDT_STANDARDALLOCATION_GDISURFACE)
			*(u32 *)(data + 0x14) = pitch;
	}

	memset(priv, 0, 32);
	priv[0] = GB_WDDM_ALLOC_MAGIC;
	priv[1] = (u32)total_bytes;
	priv[2] = width;
	priv[3] = height;
	priv[4] = pitch;
	priv[5] = format;
	priv[6] = alloc_flags;
	priv[7] = (type == D3DKMDT_STANDARDALLOCATION_SHAREDPRIMARYSURFACE)
		  ? *(u32 *)(data + 0x14) : gdi_type;
	if (resource)
		memset(resource, 0, 16);
	if (gb_wddm_trace_take())
		pr_info("glassbone[wddm]: GetStdAlloc type=%u gdi=%u %ux%u pitch=%u fmt=%u aflags=0x%x src=%u bytes=%llu\n",
			type, gdi_type, width, height, pitch, format, alloc_flags, priv[7], total_bytes);
	return STATUS_SUCCESS;
}

/* Only look up handles in this adapter's live list. A queued packet carries
 * the generation, so a later allocation at a recycled address cannot match it.
 */
/* What this driver gave dxgkrnl for one of its handles. Drivers of WDDM 2.0 ask with a reference, which goes back with
 * gb_wddm_handle_done; to them the older question is not answered.
 */
struct gb_wddm_named {
	PVOID data;
	PVOID reference;
};

static struct gb_wddm_named gb_wddm_handle_data(struct gb_wddm_adapter *adp, u32 name, bool of_device)
{
	u32 query[3] = { name, 1U /* DXGK_HANDLE_ALLOCATION */, of_device /* DeviceSpecific */ };
	struct gb_wddm_named named = { };
	u64 data;

	if (adp->pfn_acquire_handle)
		data = gb_win64_call4_raw(adp->pfn_acquire_handle, (u64)(uintptr_t)query,
					  (u64)(uintptr_t)&named.reference, 0, 0);
	else
		data = gb_win64_call4_raw(adp->pfn_get_handle_data, (u64)(uintptr_t)query, 0, 0, 0);
	named.data = (PVOID)(uintptr_t)data;
	return named;
}

static void gb_wddm_handle_done(struct gb_wddm_adapter *adp, struct gb_wddm_named named)
{
	struct {
		PVOID reference;
		u32 type;
	} release = { named.reference, 1U /* DXGK_HANDLE_ALLOCATION */ };

	if (adp->pfn_acquire_handle && named.data)
		gb_win64_call4_raw(adp->pfn_release_handle, (u64)(uintptr_t)&release, 0, 0, 0);
}

static struct gb_wddm_alloc *gb_wddm_find_locked(struct gb_wddm_adapter *adp,
						 PVOID handle, u64 id)
{
	struct gb_wddm_alloc *al;

	list_for_each_entry(al, &adp->allocs, link)
		if (id ? al->id == id : al == handle)
			return al;
	return NULL;
}

static struct gb_wddm_resource *gb_wddm_find_res_locked(struct gb_wddm_adapter *adp,
							PVOID handle)
{
	struct gb_wddm_resource *res;

	list_for_each_entry(res, &adp->resources, link)
		if (res == handle)
			return res;
	return NULL;
}

static NTSTATUS NTAPI gb_ddi_create_allocation(PVOID miniport_ctx, PVOID p_create_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	struct gb_wddm_alloc *pending[64];
	struct gb_wddm_resource *new_res = NULL;
	u8 *arg = p_create_ptr, *infos;
	u32 count, create_flags, i;
	unsigned long flags;
	NTSTATUS status;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	count = *(u32 *)(arg + 0x0c);
	infos = *(u8 **)(arg + 0x10);
	create_flags = *(u32 *)(arg + 0x20);
	if (!infos || !count || count > ARRAY_SIZE(pending))
		return STATUS_INVALID_PARAMETER;

	/* DXGKARG_CREATEALLOCATION.Flags.Resource (bit 0): allocate a KMD resource
	 * handle when dxgkrnl creates a new shared/D3D11 resource container. */
	if ((create_flags & 1U) && !*(PVOID *)(arg + 0x18)) {
		new_res = kzalloc(sizeof(*new_res), GFP_KERNEL);
		if (!new_res)
			return STATUS_INSUFFICIENT_RESOURCES;
	}

	/* Allocate the whole batch before publishing any handles or list entries. */
	for (i = 0; i < count; i++) {
		u8 *ai = infos + (size_t)i * 0x58;
		const u32 *priv = *(const u32 **)ai;
		u32 len = *(u32 *)(ai + 8);
		struct gb_wddm_linux linux_memory = { };
		struct gb_wddm_surface surface;
		u32 format, aflags = 0;
		bool existing_sysmem = false, is_primary = false, blittable = true;

		if (gb_wddm_linux_is(priv, len)) {
			status = gb_wddm_linux_take(priv, &linux_memory, &surface, &format);
			if (!NT_SUCCESS(status))
				goto rollback;
			if (format == 32U || format == 33U)
				surface.pixels = GB_WDDM_RGBA8;
			else if (format == 31U)
				surface.pixels = GB_WDDM_RGB10A2;
			else
				blittable = format == 21U || format == 22U;
			goto known;
		}
		if (!priv || len < 16U || priv[0] != GB_WDDM_ALLOC_MAGIC) {
			pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation bad priv=%px len=%u magic=0x%x\n",
					    priv, len, (priv && len >= 4U) ? priv[0] : 0U);
			status = STATUS_INVALID_PARAMETER;
			goto rollback;
		}
		if (len >= 28U)
			aflags = priv[6];
		existing_sysmem = (aflags & GB_WDDM_ALLOC_FLAG_EXISTING_SYSMEM) != 0;
		is_primary = (aflags & GB_WDDM_ALLOC_FLAG_PRIMARY) != 0;
		format = (len >= 24U && (priv[5] || existing_sysmem)) ? priv[5] : 21U;

		if (existing_sysmem || (aflags & GB_WDDM_ALLOC_FLAG_NON_BGRA32)) {
			u32 w = priv[2], h = priv[3], sz = priv[1], p = priv[4];

			if (!w || !h || !sz || !p || sz > GB_WDDM_SEGMENT_BYTES ||
			    p > GB_WDDM_SEGMENT_BYTES || (u64)p * h > sz ||
			    (!existing_sysmem && (w > GB_WDDM_MAX_DIMENSION || h > GB_WDDM_MAX_DIMENSION))) {
				pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation bad GDI surf %ux%u pitch=%u sz=%u flags=0x%x\n",
						    w, h, p, sz, aflags);
				status = STATUS_INVALID_PARAMETER;
				goto rollback;
			}
			if (format && !gb_wddm_format_bpp(format)) {
				pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation unsupported fmt=%u\n",
						    format);
				status = STATUS_NOT_SUPPORTED;
				goto rollback;
			}
			surface = (struct gb_wddm_surface) {
				.width = w, .height = h, .pitch = p, .size = sz,
			};
			blittable = false;
		} else {
			status = gb_wddm_surface_init(&surface, priv, len);
			if (!NT_SUCCESS(status)) {
				pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation surface_init failed (0x%08x)\n",
						    (u32)status);
				goto rollback;
			}
			if (format != 21U && format != 22U) {
				if (!gb_wddm_format_bpp(format)) {
					pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation unsupported fmt=%u\n",
							    format);
					status = STATUS_NOT_SUPPORTED;
					goto rollback;
				}
				blittable = false;
			}
		}

known:
		pending[i] = kzalloc(sizeof(*pending[i]), GFP_KERNEL);
		if (!pending[i]) {
			gb_wddm_linux_put(&linux_memory);
			status = STATUS_INSUFFICIENT_RESOURCES;
			goto rollback;
		}
		pending[i]->linux_memory = linux_memory;
		pending[i]->surface = surface;
		pending[i]->format = format;
		pending[i]->existing_sysmem = existing_sysmem;
		pending[i]->is_primary = is_primary;
		pending[i]->blittable = blittable;
	}

	spin_lock_irqsave(&adp->lock, flags);
	if (new_res) {
		new_res->id = adp->next_alloc_id++;
		list_add_tail(&new_res->link, &adp->resources);
		*(PVOID *)(arg + 0x18) = new_res;
	}
	for (i = 0; i < count; i++) {
		u8 *ai = infos + (size_t)i * 0x58;
		struct gb_wddm_alloc *al = pending[i];
		u32 bytes = ALIGN(al->surface.size, 4096U);
		u32 ai_flags;

		al->id = adp->next_alloc_id++;
		list_add_tail(&al->link, &adp->allocs);
		*(u32 *)(ai + 0x0c) = 4096U;
		*(u64 *)(ai + 0x10) = bytes;
		/* Segment 1 does not set DXGK_SEGMENTFLAGS::PitchAlignment; WDK requires 0. */
		*(u64 *)(ai + 0x18) = 0ULL;
		*(u32 *)(ai + 0x24) = 1U; /* PreferredSegment = seg 1 */
		*(u32 *)(ai + 0x28) = 1U; /* SupportedReadSegmentSet */
		*(u32 *)(ai + 0x2c) = 1U; /* SupportedWriteSegmentSet */
		*(u32 *)(ai + 0x30) = 0U; /* EvictionSegmentSet: system memory */
		*(PVOID *)(ai + 0x38) = al;
		/* Flippable primary allocations MUST NOT set Flags.Cached (0x4) in WDDM! */
		ai_flags = al->is_primary ? 0x01U : (al->existing_sysmem ? 0x15U : 0x05U);
		if (al->linux_memory.buf) { /* Windows has nothing to keep for it but its place. */
			*(u64 *)(ai + 0x10) = PAGE_SIZE;
			/* Before WDDM 2.0 "no video memory" is the answer to one that is not Cached. */
			ai_flags = gb_wddm_second ? 0x01U : 0x05U;
		}
		if (gb_wddm_second)
			ai_flags |= 0x8000U; /* AccessedPhysically: DxgkDdiPresent and DxgkDdiRender name it in lists. */
		*(u32 *)(ai + 0x40) = ai_flags;
		*(PVOID *)(ai + 0x48) = NULL;      /* pAllocationUsageHint */
		*(u32 *)(ai + 0x50) = 0x78000000U; /* D3DDDI_ALLOCATIONPRIORITY_NORMAL */
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	if (gb_wddm_trace_take())
		pr_info("glassbone[wddm]: CreateAllocation cnt=%u cfl=0x%x hres=%px id=%llu al=%px %ux%u fmt=%u prim=%d esys=%d ai_fl=0x%x\n",
			count, create_flags, *(PVOID *)(arg + 0x18),
			pending[0]->id, pending[0], pending[0]->surface.width,
			pending[0]->surface.height, pending[0]->format,
			pending[0]->is_primary, pending[0]->existing_sysmem,
			*(u32 *)(infos + 0x40));
	return STATUS_SUCCESS;

rollback:
	while (i)
		gb_wddm_free_alloc(pending[--i]);
	kfree(new_res);
	return status;
}

static NTSTATUS NTAPI gb_ddi_destroy_allocation(PVOID miniport_ctx, PVOID p_destroy_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_destroy_ptr;
	u32 num, destroy_flags, i;
	struct gb_wddm_alloc **list;
	PVOID h_res;
	struct gb_wddm_resource *retired_res = NULL;
	LIST_HEAD(retired);
	struct gb_wddm_alloc *al, *next;
	unsigned long flags;
	NTSTATUS status = STATUS_SUCCESS;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	num = *(u32 *)arg;
	list = *(struct gb_wddm_alloc ***)(arg + 8);
	h_res = *(PVOID *)(arg + 0x10);
	destroy_flags = *(u32 *)(arg + 0x18);
	if ((num && !list) || num > 64)
		return STATUS_INVALID_PARAMETER;

	mutex_lock(&adp->paging);
	spin_lock_irqsave(&adp->lock, flags);
	for (i = 0; i < num; i++) {
		al = gb_wddm_find_locked(adp, list[i], 0);
		if (!al) {
			list_splice_init(&retired, &adp->allocs);
			status = STATUS_INVALID_HANDLE;
			break;
		}
		list_move(&al->link, &retired);
	}
	if (NT_SUCCESS(status) && (destroy_flags & 1U) && h_res) {
		retired_res = gb_wddm_find_res_locked(adp, h_res);
		if (retired_res)
			list_del(&retired_res->link);
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	list_for_each_entry_safe(al, next, &retired, link) {
		list_del(&al->link);
		wait_event(adp->idle, !READ_ONCE(al->users));
		gb_wddm_free_alloc(al);
	}
	kfree(retired_res);
	mutex_unlock(&adp->paging);
	return status;
}

static NTSTATUS NTAPI gb_ddi_describe_allocation(PVOID miniport_ctx, PVOID p_desc_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_desc_ptr;
	struct gb_wddm_alloc *al;
	unsigned long flags;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&adp->lock, flags);
	al = gb_wddm_find_locked(adp, *(PVOID *)arg, 0);
	if (al) {
		*(u32 *)(arg + 0x08) = al->surface.width;
		*(u32 *)(arg + 0x0c) = al->surface.height;
		*(u32 *)(arg + 0x10) = al->format;
		memset(arg + 0x14, 0, 0x18);
		*(u32 *)(arg + 0x1c) = 60U;
		*(u32 *)(arg + 0x20) = 1U;
		*(u32 *)(arg + 0x2c) = 1U;
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	return al ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
}

static struct gb_wddm_open *gb_wddm_open_locked(struct gb_wddm_device *dev, PVOID handle)
{
	struct gb_wddm_open *op;

	list_for_each_entry(op, &dev->opens, link)
		if (op == handle)
			return op;
	return NULL;
}

static NTSTATUS NTAPI gb_ddi_open_allocation(PVOID h_device, PVOID p_open_ptr)
{
	struct gb_wddm_device *dev = h_device;
	struct gb_wddm_adapter *adp;
	struct gb_wddm_open *pending[64];
	u8 *arg = p_open_ptr, *infos;
	u32 num, i;
	unsigned long flags;
	NTSTATUS status = STATUS_INVALID_HANDLE;

	if (!dev || !arg)
		return STATUS_INVALID_PARAMETER;
	adp = dev->adapter;
	num = *(u32 *)arg;
	infos = *(u8 **)(arg + 8);
	if (!infos || !num || num > ARRAY_SIZE(pending))
		return STATUS_INVALID_PARAMETER;
	for (i = 0; i < num; i++) {
		u8 *oi = infos + (size_t)i * 0x20;
		struct gb_wddm_named named = gb_wddm_handle_data(adp, *(u32 *)oi, false);
		struct gb_wddm_alloc *al;
		u64 id;

		spin_lock_irqsave(&adp->lock, flags);
		al = gb_wddm_find_locked(adp, named.data, 0);
		id = al ? al->id : 0;
		spin_unlock_irqrestore(&adp->lock, flags);
		gb_wddm_handle_done(adp, named);
		if (!id)
			goto rollback;
		pending[i] = kmalloc(sizeof(*pending[i]), GFP_KERNEL);
		if (!pending[i]) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			goto rollback;
		}
		pending[i]->allocation = id;
	}
	spin_lock_irqsave(&adp->lock, flags);
	/* A group of handles is published together, even if another thread
	 * retired the first allocation during a later callback.
	 */
	for (i = 0; i < num; i++) {
		if (!gb_wddm_find_locked(adp, NULL, pending[i]->allocation)) {
			spin_unlock_irqrestore(&adp->lock, flags);
			i = num;
			goto rollback;
		}
	}
	for (i = 0; i < num; i++) {
		list_add_tail(&pending[i]->link, &dev->opens);
		*(PVOID *)(infos + (size_t)i * 0x20 + 0x18) = pending[i];
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	return STATUS_SUCCESS;

rollback:
	if (gb_wddm_trace_take()) {
		u8 *oi = (i < num) ? (infos + (size_t)i * 0x20) : NULL;
		pr_info("glassbone[wddm]: OpenAllocation FAILED num=%u i=%u hobj=0x%x st=0x%08x\n",
			num, i, oi ? *(u32 *)oi : 0U, (u32)status);
	}
	while (i)
		kfree(pending[--i]);
	return status;
}

static NTSTATUS NTAPI gb_ddi_close_allocation(PVOID h_device, PVOID p_close_ptr)
{
	struct gb_wddm_device *dev = h_device;
	u8 *arg = p_close_ptr;
	PVOID *list;
	unsigned long flags;
	u32 num, i;
	LIST_HEAD(closed);
	struct gb_wddm_open *op, *next;
	NTSTATUS status = STATUS_SUCCESS;

	if (!dev || !arg)
		return STATUS_INVALID_PARAMETER;
	num = *(u32 *)arg;
	list = *(PVOID **)(arg + 8);
	if ((num && !list) || num > 64)
		return STATUS_INVALID_PARAMETER;
	spin_lock_irqsave(&dev->adapter->lock, flags);
	for (i = 0; i < num; i++) {
		op = gb_wddm_open_locked(dev, list[i]);
		if (!op) {
			list_splice_init(&closed, &dev->opens);
			status = STATUS_INVALID_HANDLE;
			break;
		}
		list_move(&op->link, &closed);
	}
	spin_unlock_irqrestore(&dev->adapter->lock, flags);
	list_for_each_entry_safe(op, next, &closed, link) {
		list_del(&op->link);
		kfree(op);
	}
	return status;
}

static struct gb_wddm_alloc *gb_wddm_resolve_locked(struct gb_wddm_device *dev, PVOID handle)
{
	struct gb_wddm_open *op = gb_wddm_open_locked(dev, handle);

	return op ? gb_wddm_find_locked(dev->adapter, NULL, op->allocation) : NULL;
}

static NTSTATUS NTAPI gb_ddi_render(PVOID h_context, PVOID p_render_ptr)
{
	struct gb_wddm_context *ctx = h_context;
	struct gb_wddm_device *dev;
	struct gb_wddm_adapter *adp;
	u8 *arg = p_render_ptr, *dma, *priv, *alloc_list, *patch_out;
	const u8 *patch_in;
	u32 dma_sz, priv_sz, alloc_cnt, patch_in_cnt, patch_out_cap;
	u32 i, out_cnt = 0U;
	unsigned long flags;
	NTSTATUS status = STATUS_SUCCESS;

	if (!ctx || !arg)
		return STATUS_INVALID_PARAMETER;
	dev = ctx->dev;
	adp = dev->adapter;
	dma = *(u8 **)(arg + 0x10);
	dma_sz = *(u32 *)(arg + 0x18);
	priv = *(u8 **)(arg + 0x20);
	priv_sz = *(u32 *)(arg + 0x28);
	alloc_list = *(u8 **)(arg + 0x30);
	alloc_cnt = *(u32 *)(arg + 0x38);
	patch_in = *(const u8 **)(arg + 0x40);
	patch_in_cnt = *(u32 *)(arg + 0x48);
	patch_out = *(u8 **)(arg + 0x50);
	patch_out_cap = *(u32 *)(arg + 0x58);

	if (!dma || !priv)
		return STATUS_INVALID_PARAMETER;
	if (dma_sz < GB_WDDM_DMA_SIZE || priv_sz < sizeof(u32))
		return GB_STATUS_INSUFFICIENT_DMA_BUFFER;

	if (patch_in && patch_in_cnt) {
		if (!patch_out || patch_out_cap < patch_in_cnt)
			return GB_STATUS_INSUFFICIENT_DMA_BUFFER;
		spin_lock_irqsave(&adp->lock, flags);
		for (i = 0; i < patch_in_cnt; i++) {
			u32 alloc_idx = *(const u32 *)(patch_in + (size_t)i * 0x18);
			u8 *po;

			if (!alloc_idx)
				continue;
			if (!alloc_list || alloc_idx >= alloc_cnt) {
				status = STATUS_INVALID_PARAMETER;
				break;
			}
			if (!gb_wddm_resolve_locked(dev, *(PVOID *)(alloc_list + (size_t)alloc_idx * 0x18))) {
				status = STATUS_INVALID_HANDLE;
				break;
			}
			po = patch_out + (size_t)out_cnt * 0x18;
			memset(po, 0, 0x18);
			*(u32 *)(po + 0x00) = alloc_idx;
			*(u32 *)(po + 0x04) = 1U + out_cnt;
			*(u32 *)(po + 0x10) = 4U;
			out_cnt++;
		}
		spin_unlock_irqrestore(&adp->lock, flags);
		if (!NT_SUCCESS(status))
			return status;
	} else if (alloc_list && alloc_cnt > 1U && patch_out) {
		spin_lock_irqsave(&adp->lock, flags);
		for (i = 1U; i < alloc_cnt; i++) {
			PVOID h_open = *(PVOID *)(alloc_list + (size_t)i * 0x18);
			u8 *po;

			if (!h_open || !gb_wddm_resolve_locked(dev, h_open))
				continue;
			if (out_cnt >= patch_out_cap) {
				status = GB_STATUS_INSUFFICIENT_DMA_BUFFER;
				break;
			}
			po = patch_out + (size_t)out_cnt * 0x18;
			memset(po, 0, 0x18);
			*(u32 *)(po + 0x00) = i;
			*(u32 *)(po + 0x04) = 1U + out_cnt;
			*(u32 *)(po + 0x10) = 4U;
			out_cnt++;
		}
		spin_unlock_irqrestore(&adp->lock, flags);
		if (!NT_SUCCESS(status))
			return status;
	}

	memset(dma, 0, GB_WDDM_DMA_SIZE);
	*(u32 *)dma = GB_WDDM_DMA_NOOP_MAGIC;
	*(u32 *)priv = GB_WDDM_DMA_NOOP_MAGIC;
	*(u8 **)(arg + 0x10) = dma + GB_WDDM_DMA_SIZE;
	*(u8 **)(arg + 0x20) = priv + sizeof(u32);
	if (patch_out)
		*(u8 **)(arg + 0x50) = patch_out + (size_t)out_cnt * 0x18;
	if (gb_wddm_trace_take())
		pr_info("glassbone[wddm]: Render allocs=%u in_patches=%u out_patches=%u\n",
			alloc_cnt, patch_in_cnt, out_cnt);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_present(PVOID h_context, PVOID p_present_ptr)
{
	struct gb_wddm_context *ctx = h_context;
	struct gb_wddm_device *dev;
	struct gb_wddm_adapter *adp;
	struct gb_wddm_dma_present cmd = { .magic = GB_WDDM_DMA_PRESENT_MAGIC };
	const struct gb_wddm_rect *clips;
	struct gb_wddm_alloc *src = NULL, *dst;
	u8 *arg = p_present_ptr, *dma, *patch, *list, *priv;
	u32 total, first, patch_count, i, raw_flags, op;
	NTSTATUS status;
	unsigned long flags;

	if (!ctx || !arg)
		return STATUS_INVALID_PARAMETER;
	dev = ctx->dev;
	adp = dev->adapter;
	raw_flags = *(u32 *)(arg + 0x6c);
	if (raw_flags & 4U /* DXGK_PRESENTFLAGS.Flip */) {
		/* With FlipOnVSyncMmIo, MMIO flips emit no DMA commands; leave pDmaBuffer
		 * untouched (NULL stays NULL; non-NULL means 0 bytes written) and let
		 * dxgkrnl dispatch the flip via DxgkDdiSetVidPnSourceAddress. */
		return STATUS_SUCCESS;
	}
	op = raw_flags & (GB_WDDM_BLT | GB_WDDM_COLOR_FILL);
	if ((raw_flags & (0x10U | 0x20U | 0x80U)) ||
	    (op != GB_WDDM_BLT && op != GB_WDDM_COLOR_FILL))
		return STATUS_NOT_SUPPORTED;
	cmd.flags = op;
	patch_count = cmd.flags == GB_WDDM_BLT ? 2 : 1;
	dma = *(u8 **)arg;
	priv = *(u8 **)(arg + 0x10);
	list = *(u8 **)(arg + 0x20);
	patch = *(u8 **)(arg + 0x28);
	if (!dma || !priv || !list || !patch)
		return STATUS_INVALID_PARAMETER;
	if (*(u32 *)(arg + 0x08) < GB_WDDM_DMA_SIZE || *(u32 *)(arg + 0x18) < sizeof(cmd) ||
	    *(u32 *)(arg + 0x30) < patch_count)
		return GB_STATUS_INSUFFICIENT_DMA_BUFFER;

	first = *(u32 *)(arg + 0x34);
	cmd.color = *(u32 *)(arg + 0x38);
	memcpy(&cmd.to, arg + 0x3c, sizeof(cmd.to));
	memcpy(&cmd.from, arg + 0x4c, sizeof(cmd.from));
	total = *(u32 *)(arg + 0x5c);
	clips = *(const struct gb_wddm_rect **)(arg + 0x60);
	status = gb_wddm_collect_clips(&cmd, clips, first, total);
	if (!NT_SUCCESS(status))
		return status;

	/* x64 DXGK_ALLOCATIONLIST entries are 24 bytes. The handle field
	 * references an OpenAllocation result for this particular device.
	 */
	spin_lock_irqsave(&adp->lock, flags);
	if (cmd.flags == GB_WDDM_BLT)
		src = gb_wddm_resolve_locked(dev, *(PVOID *)(list + 0x18));
	dst = gb_wddm_resolve_locked(dev, *(PVOID *)(list + 0x30));
	if (!dst || (!src && cmd.flags == GB_WDDM_BLT)) {
		status = STATUS_INVALID_HANDLE;
	} else if (!dst->blittable || (src && !src->blittable)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[wddm]: Present non-blittable src_fmt=%u(%u) dst_fmt=%u(%u)\n",
					    src ? src->format : 0U, src ? (u32)src->blittable : 1U,
					    dst->format, (u32)dst->blittable);
		status = STATUS_NOT_SUPPORTED;
	} else {
		cmd.src = src ? src->id : 0;
		cmd.dst = dst->id;
		status = gb_wddm_validate_copy(&cmd, src ? &src->surface : NULL, &dst->surface);
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	if (!NT_SUCCESS(status))
		return status;

	/* Only publish the command once all inputs and output sizes are known.
	 * Patch references make both surfaces resident before submission. The
	 * software engine addresses them through the MDLs, not GPU addresses.
	 */
	memcpy(priv, &cmd, sizeof(cmd));
	memset(dma, 0, GB_WDDM_DMA_SIZE);
	*(u32 *)dma = cmd.magic;
	for (i = 0; i < patch_count; i++) {
		u32 slot = 3 - patch_count + i;

		memset(patch, 0, 0x18);
		*(u32 *)patch = slot;
		*(u32 *)(patch + 4) = slot;
		*(u32 *)(patch + 0x10) = 4 * slot;
		patch += 0x18;
	}
	*(u8 **)arg = dma + GB_WDDM_DMA_SIZE;
	*(u8 **)(arg + 0x10) = priv + sizeof(cmd);
	*(u8 **)(arg + 0x28) = patch;
	if (first + cmd.count < total) {
		*(u32 *)(arg + 0x34) = first + cmd.count;
		return GB_STATUS_INSUFFICIENT_DMA_BUFFER;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_build_paging_buffer(PVOID miniport_ctx, PVOID p_arg)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_arg, *kva = NULL;
	void *mapping = NULL;
	struct gb_wddm_alloc *al;
	size_t page, pages, len = 0;
	bool shown;
	u32 op;
	PVOID handle;
	unsigned long flags;
	NTSTATUS status = STATUS_SUCCESS;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	op = *(u32 *)(arg + 0x1c);
	if (op == 2) /* DiscardContent: no preservation needed for unified memory. */
		return STATUS_SUCCESS;
	if (op == 0 || op == 7) /* Transfer / SpecialLockTransfer on unified aperture. */
		return STATUS_SUCCESS;
	if (op == 1) {
		/* DXGK_OPERATION_FILL: zero or pattern-fill aperture allocation.
		 * WDK x64 DXGKARG_BUILDPAGINGBUFFER union starts at +0x28; Fill has
		 * no hDevice field (unlike Map/UnmapApertureSegment):
		 * +0x28 HANDLE hAllocation, +0x30 SIZE_T FillSize, +0x38 UINT FillPattern. */
		handle = *(PVOID *)(arg + 0x28);
		if (!handle)
			return STATUS_SUCCESS;
		mutex_lock(&adp->paging);
		spin_lock_irqsave(&adp->lock, flags);
		al = gb_wddm_find_locked(adp, handle, 0);
		if (al && !al->linux_memory.buf && al->surface.kva && al->surface.kva_len > 0) {
			size_t fill_sz = min_t(size_t, *(size_t *)(arg + 0x30), al->surface.kva_len);
			u32 pat = *(u32 *)(arg + 0x38);
			u8 *dst = al->surface.kva;

			al->users++;
			shown = al == adp->primary_alloc;
			spin_unlock_irqrestore(&adp->lock, flags);
			if (pat == 0U) {
				memset(dst, 0, fill_sz);
			} else {
				u32 *w = (u32 *)dst;
				size_t nw = fill_sz / sizeof(u32), j;

				for (j = 0; j < nw; j++)
					w[j] = pat;
			}
			spin_lock_irqsave(&adp->lock, flags);
			al->users--;
			spin_unlock_irqrestore(&adp->lock, flags);
			wake_up_all(&adp->idle);
			if (shown)
				gb_wddm_scanout_present(adp, al);
		} else {
			spin_unlock_irqrestore(&adp->lock, flags);
		}
		mutex_unlock(&adp->paging);
		return STATUS_SUCCESS;
	}
	if (op == 11 || op == 12)
		return gb_wddm_mmu_paging(op, arg + 0x28);
	if (op != 5 && op != 6) {
		pr_warn_ratelimited("glassbone: gbwddm: BuildPagingBuffer unsupported op=%u\n", op);
		return STATUS_NOT_SUPPORTED;
	}
	handle = *(PVOID *)(arg + 0x30);
	page = *(size_t *)(arg + 0x40);
	pages = *(size_t *)(arg + 0x48);
	if (*(u32 *)(arg + 0x38) != 1 || !pages ||
	    (op == 5 && !*(PMDL *)(arg + 0x50)) ||
	    pages > GB_WDDM_SEGMENT_BYTES / PAGE_SIZE ||
	    page > GB_WDDM_SEGMENT_BYTES / PAGE_SIZE - pages) {
		pr_warn_ratelimited("glassbone: gbwddm: BuildPagingBuffer bad range op=%u seg=%u page=%zu pages=%zu\n",
				    op, *(u32 *)(arg + 0x38), page, pages);
		return STATUS_INVALID_PARAMETER;
	}
	/* The OS uses a null allocation for its own DMA buffer. The CPU engine
	 * already addresses those command buffers directly via the DDI.
	 */
	if (!handle)
		return STATUS_SUCCESS;

	/* Paging and destruction run at PASSIVE_LEVEL. Serialize retirement,
	 * but never hold a spinlock across a mapping, wait or frame copy.
	 */
	mutex_lock(&adp->paging);
	spin_lock_irqsave(&adp->lock, flags);
	al = gb_wddm_find_locked(adp, handle, 0);
	spin_unlock_irqrestore(&adp->lock, flags);
	if (!al) {
		status = STATUS_INVALID_HANDLE;
		goto done;
	}
	if (al->linux_memory.buf) {
		if (op == 6)
			goto done;
		spin_lock_irqsave(&adp->lock, flags);
		al->aperture_page = page;
		if (al == adp->primary_alloc)
			WRITE_ONCE(adp->primary_addr, GB_WDDM_SEG1_BASE_ADDR + ((u64)page * PAGE_SIZE));
		spin_unlock_irqrestore(&adp->lock, flags);
		goto done;
	}
	if (op == 5) {
		PMDL mdl = *(PMDL *)(arg + 0x50);
		size_t skip = (size_t)*(u32 *)(arg + 0x5c) << PAGE_SHIFT;

		if (al->blittable) {
			if (mdl->ByteOffset != 0) {
				pr_warn_ratelimited("glassbone: gbwddm: MapAperture bad ByteOffset=%u\n",
						    mdl->ByteOffset);
				status = STATUS_INVALID_PARAMETER;
				goto done;
			}
			status = gb_wddm_map_span(al->surface.size, pages, skip, mdl->ByteCount, &len);
			if (!NT_SUCCESS(status)) {
				pr_warn_ratelimited("glassbone: gbwddm: MapAperture span failed (0x%08x) sz=%u pages=%zu skip=%zu mdl=%u\n",
						    (u32)status, al->surface.size, pages, skip, mdl->ByteCount);
				goto done;
			}
		} else {
			/* ExistingSysMem and non-blittable GDI surfaces may arrive with
			 * sub-range page counts or non-zero MDL byte offsets. */
			if (skip >= mdl->ByteCount) {
				status = STATUS_INVALID_PARAMETER;
				goto done;
			}
			len = min_t(size_t, mdl->ByteCount - skip, pages * PAGE_SIZE);
		}
		mapping = gb_nt_mdl_vmap(mdl);
		if (!mapping) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			goto done;
		}
		kva = (u8 *)mapping + skip;
	} else if (!al->surface.kva || al->aperture_page != page ||
		   (al->blittable ? pages != DIV_ROUND_UP(al->surface.size, PAGE_SIZE)
				  : pages != al->mapped_pages)) {
		pr_warn_ratelimited("glassbone: gbwddm: UnmapAperture mismatch page=%zu/%zu pages=%zu/%zu\n",
				    page, al->aperture_page, pages, al->mapped_pages);
		status = STATUS_INVALID_PARAMETER;
		goto done;
	}

	spin_lock_irqsave(&adp->lock, flags);
	al->surface.kva = NULL;
	al->surface.kva_len = 0;
	al->mapped_pages = 0;
	spin_unlock_irqrestore(&adp->lock, flags);
	wait_event(adp->idle, !READ_ONCE(al->users));
	gb_nt_mdl_vunmap(al->mapping);
	al->mapping = mapping;
	if (kva) {
		bool is_primary;

		spin_lock_irqsave(&adp->lock, flags);
		al->surface.kva = kva;
		al->surface.kva_len = len;
		al->aperture_page = page;
		al->mapped_pages = pages;
		is_primary = (al == adp->primary_alloc);
		if (is_primary || (al->is_primary && !adp->primary_alloc)) {
			adp->primary_segment = 1U;
			WRITE_ONCE(adp->primary_addr,
				   GB_WDDM_SEG1_BASE_ADDR + ((u64)page * PAGE_SIZE));
		}
		spin_unlock_irqrestore(&adp->lock, flags);
		if (is_primary)
			gb_wddm_scanout_present(adp, al);
	}

done:
	mutex_unlock(&adp->paging);
	return status;
}

/* DRM_FORMAT_* for a D3DDDIFORMAT. What a screen shows has no holes, so alpha means nothing. */
static u32 gb_wddm_linux_format(u32 format)
{
	switch (format) {
	case 31U:
		return 0x30334258U; /* XB30 */
	case 32U:
		return 0x34324258U; /* XB24 */
	case 113U:
		return 0x48344258U; /* XB4H */
	default:
		return 0x34325258U; /* XR24 */
	}
}

/*
 * Shows a surface. Whoever changes the shown surface, or shows another one, calls this: Windows does not write to the surface it shows
 * without telling the driver. What Direct3D has drawn goes to the screen as it is, everything else is copied.
 */
static void gb_wddm_scanout_present(struct gb_wddm_adapter *adp, PVOID expected_alloc)
{
	struct gb_wddm_alloc *al;
	struct gb_wddm_surface surf;
	unsigned long flags;
	u32 rows;

	if (!adp)
		return;
	spin_lock_irqsave(&adp->lock, flags);
	al = gb_wddm_find_locked(adp, adp->primary_alloc, 0);
	if (al && al->linux_memory.buf && (!expected_alloc || al == expected_alloc)) {
		const struct gb_screen_picture picture = {
			.memory = al->id, .format = gb_wddm_linux_format(al->format),
			.width = al->surface.width, .height = al->surface.height, .pitch = al->surface.pitch,
		};

		adp->flip = gb_screen_flip(al->linux_memory.buf, &picture);
		adp->flipped_at = ktime_get();
		spin_unlock_irqrestore(&adp->lock, flags);
		return;
	}
	if (!al || (expected_alloc && al != expected_alloc) ||
	    !al->surface.kva || !al->surface.kva_len || !al->surface.pitch) {
		spin_unlock_irqrestore(&adp->lock, flags);
		return;
	}
	surf = al->surface;
	al->users++;
	spin_unlock_irqrestore(&adp->lock, flags);

	rows = min_t(u32, surf.height, (u32)(surf.kva_len / surf.pitch));
	gb_nt_boot_fb_present(surf.kva, surf.width, rows, surf.pitch);

	spin_lock_irqsave(&adp->lock, flags);
	al->users--;
	spin_unlock_irqrestore(&adp->lock, flags);
	wake_up_all(&adp->idle);
}

static NTSTATUS gb_wddm_exec_present(struct gb_wddm_adapter *adp,
				     const struct gb_wddm_dma_present *cmd)
{
	struct gb_wddm_alloc *src = NULL, *dst;
	struct gb_wddm_surface from = { 0 }, to;
	unsigned long flags;
	bool dst_is_primary;
	NTSTATUS status;

	/* Pin the two mapped views together. A simultaneous unmap unpublishes
	 * its view, then waits for these users before returning the MDL.
	 */
	spin_lock_irqsave(&adp->lock, flags);
	if (cmd->src)
		src = gb_wddm_find_locked(adp, NULL, cmd->src);
	dst = gb_wddm_find_locked(adp, NULL, cmd->dst);
	if (!dst || !dst->surface.kva ||
	    (cmd->flags == GB_WDDM_BLT && (!src || !src->surface.kva))) {
		spin_unlock_irqrestore(&adp->lock, flags);
		return STATUS_INVALID_HANDLE;
	}
	if (src) {
		from = src->surface;
		src->users++;
	}
	to = dst->surface;
	dst_is_primary = (dst == adp->primary_alloc);
	dst->users++;
	spin_unlock_irqrestore(&adp->lock, flags);

	status = gb_wddm_blit(cmd, &from, &to);

	spin_lock_irqsave(&adp->lock, flags);
	if (src)
		src->users--;
	dst->users--;
	spin_unlock_irqrestore(&adp->lock, flags);
	wake_up_all(&adp->idle);
	if (NT_SUCCESS(status) && dst_is_primary)
		gb_wddm_scanout_present(adp, dst);
	return status;
}

/* The allocation that a handle of the calling program names, in use until gb_wddm_release. The handle may be of an allocation that the
 * program made, or of one that it opened.
 */
static struct gb_wddm_alloc *gb_wddm_use_handle(struct gb_wddm_adapter *adp, u32 name)
{
	struct gb_wddm_named named = gb_wddm_handle_data(adp, name, false);
	struct gb_wddm_device *dev;
	struct gb_wddm_alloc *al;
	unsigned long flags;

	spin_lock_irqsave(&adp->lock, flags);
	al = named.data ? gb_wddm_find_locked(adp, named.data, 0) : NULL;
	if (al)
		al->users++;
	spin_unlock_irqrestore(&adp->lock, flags);
	gb_wddm_handle_done(adp, named);
	if (al)
		return al;

	named = gb_wddm_handle_data(adp, name, true); /* what DxgkDdiOpenAllocation returned */
	if (!named.data)
		return NULL;
	spin_lock_irqsave(&adp->lock, flags);
	list_for_each_entry(dev, &adp->devices, link) {
		al = gb_wddm_resolve_locked(dev, named.data);
		if (al) {
			al->users++;
			break;
		}
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	gb_wddm_handle_done(adp, named);
	return al;
}

static void gb_wddm_release(struct gb_wddm_adapter *adp, struct gb_wddm_alloc *al)
{
	unsigned long flags;

	spin_lock_irqsave(&adp->lock, flags);
	al->users--;
	spin_unlock_irqrestore(&adp->lock, flags);
	wake_up_all(&adp->idle);
}

/* The data of a request is a copy of dxgkrnl's, or still the program's own. */
static bool gb_wddm_escape_copy(u8 *data, void *own, size_t len, bool out)
{
	if ((uintptr_t)data >= TASK_SIZE_MAX) {
		memcpy(out ? (void *)data : own, out ? own : (void *)data, len);
		return true;
	}
	return out ? !copy_to_user((void __user *)data, own, len) : !copy_from_user(own, (void __user *)data, len);
}

/* Requests of our user-mode driver */
static NTSTATUS NTAPI gb_ddi_escape(PVOID miniport_ctx, PVOID p_escape_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_escape_ptr, *data;
	struct gb_wddm_escape_read ask;
	struct gb_wddm_alloc *al;
	NTSTATUS status = STATUS_SUCCESS;
	size_t len;
	u32 size;

	BUILD_BUG_ON(sizeof(ask) != 24);
	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	data = *(u8 **)(arg + 0x10);
	size = *(u32 *)(arg + 0x18);
	if (!data || size < sizeof(ask))
		return STATUS_SUCCESS;
	if (!gb_wddm_escape_copy(data, &ask, sizeof(ask), false))
		return STATUS_ACCESS_VIOLATION;
	if (ask.magic != GB_WDDM_ESCAPE_MAGIC)
		return STATUS_SUCCESS;
	ask.out_copied = 0;
	al = gb_wddm_use_handle(adp, ask.h_alloc);
	switch (ask.op) {
	case GB_WDDM_ESCAPE_OP_READ_ALLOC:
		if (!al || !al->surface.kva || ask.byte_offset >= al->surface.kva_len)
			break;
		len = min_t(size_t, min_t(u32, ask.byte_len, size - sizeof(ask)), al->surface.kva_len - ask.byte_offset);
		if (gb_wddm_escape_copy(data + sizeof(ask), al->surface.kva + ask.byte_offset, len, true))
			ask.out_copied = len;
		else
			status = STATUS_ACCESS_VIOLATION;
		break;
	case GB_WDDM_ESCAPE_OP_LINUX_MEMORY: {
		int file = al && al->linux_memory.buf ? gb_wddm_linux_file(al->linux_memory.buf) : -EBADF;

		if (file < 0)
			status = STATUS_INVALID_HANDLE;
		else
			ask.out_copied = file;
		break;
	}
	default:
		status = STATUS_NOT_SUPPORTED;
	}
	if (al)
		gb_wddm_release(adp, al);
	return gb_wddm_escape_copy(data, &ask, sizeof(ask), true) ? status : STATUS_ACCESS_VIOLATION;
}

struct gb_wddm_interrupt {
	struct gb_wddm_adapter *adp;
	struct gb_dxgk_notify_interrupt data;
};

static BOOLEAN NTAPI gb_wddm_signal_interrupt(PVOID context)
{
	struct gb_wddm_interrupt *irq = context;
	struct gb_wddm_adapter *adp = irq->adp;
	u64 device = (u64)(uintptr_t)adp->dxgk_device_handle;

	if (irq->data.type == DXGK_INTERRUPT_DMA_COMPLETED)
		WRITE_ONCE(adp->last_fence, irq->data.completed.fence);
	gb_win64_call4_raw(adp->pfn_notify_interrupt, device, (u64)(uintptr_t)&irq->data, 0, 0);
	/* A false return means there is already a DPC queued. */
	gb_win64_call4_raw(adp->pfn_queue_dpc, device, 0, 0, 0);
	return 1;
}

static NTSTATUS gb_wddm_notify(struct gb_wddm_interrupt *irq, u32 fence)
{
	struct gb_wddm_adapter *adp = irq->adp;
	BOOLEAN signalled = 0;
	NTSTATUS status;

	status = (NTSTATUS)gb_win64_call6_raw(adp->pfn_synchronize,
					     (u64)(uintptr_t)adp->dxgk_device_handle,
					     (u64)(uintptr_t)gb_wddm_signal_interrupt,
					     (u64)(uintptr_t)irq, 0,
					     (u64)(uintptr_t)&signalled, 0);
	if (!NT_SUCCESS(status) || !signalled) {
		pr_err_ratelimited("glassbone: gbwddm: interrupt dispatch failed fence=%u status=0x%x\n",
				   fence, status);
		return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_preempt_command(PVOID miniport_ctx, PVOID p_preempt_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	struct gb_wddm_interrupt irq = { .adp = adp };
	const u32 *arg = p_preempt_ptr;

	if (!adp || !arg || !READ_ONCE(adp->started))
		return STATUS_INVALID_PARAMETER;
	/* WDDM serializes SubmitCommand and PreemptCommand. This engine
	 * consumes its packets synchronously, so no earlier DMA is pending.
	 */
	irq.data.type = DXGK_INTERRUPT_DMA_PREEMPTED;
	irq.data.preempted.fence = arg[0];
	irq.data.preempted.last = READ_ONCE(adp->last_fence);
	irq.data.preempted.node = arg[1];
	irq.data.preempted.engine = arg[2];
	return gb_wddm_notify(&irq, arg[0]);
}

static NTSTATUS NTAPI gb_ddi_submit_command(PVOID miniport_ctx, PVOID p_submit_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	struct gb_wddm_interrupt irq = { .adp = adp };
	struct gb_wddm_submission sub;
	const struct gb_wddm_dma_present *cmd;
	u8 *arg = p_submit_ptr;
	u32 fence, node, engine;
	unsigned long flags;
	NTSTATUS status;
	u64 count;

	if (!adp || !arg || !READ_ONCE(adp->started))
		return STATUS_INVALID_PARAMETER;

	sub.dma_size = *(u32 *)(arg + 0x18);
	sub.dma_start = *(u32 *)(arg + 0x1c);
	sub.dma_end = *(u32 *)(arg + 0x20);
	sub.data = *(const struct gb_wddm_dma_present **)(arg + 0x28);
	sub.size = *(u32 *)(arg + 0x30);
	sub.start = *(u32 *)(arg + 0x34);
	sub.end = *(u32 *)(arg + 0x38);
	fence = *(u32 *)(arg + 0x3c);
	sub.flags = *(u32 *)(arg + 0x48);
	engine = *(u32 *)(arg + 0x4c);
	node = *(u32 *)(arg + 0x58);

	status = gb_wddm_decode(&sub, &cmd);
	if (NT_SUCCESS(status) && cmd)
		status = gb_wddm_exec_present(adp, cmd);

	/* DxgkDdiSubmitCommand errors trigger a scheduler bugcheck. A bad
	 * packet or a retired view is a DMA fault, never a completed fence.
	 */
	if (!NT_SUCCESS(status)) {
		irq.data.type = DXGK_INTERRUPT_DMA_FAULTED;
		irq.data.faulted.fence = fence;
		irq.data.faulted.status = status;
		irq.data.faulted.node = node;
		irq.data.faulted.engine = engine;
		spin_lock_irqsave(&adp->lock, flags);
		count = ++adp->faults;
		spin_unlock_irqrestore(&adp->lock, flags);
		pr_warn_ratelimited("glassbone: gbwddm: DMA fault fence=%u status=0x%x flags=0x%x dma=%u..%u/%u priv=%u..%u/%u faults=%llu\n",
				    fence, status, sub.flags, sub.dma_start, sub.dma_end,
				    sub.dma_size, sub.start, sub.end, sub.size, count);
	} else {
		irq.data.type = DXGK_INTERRUPT_DMA_COMPLETED;
		irq.data.completed.fence = fence;
		irq.data.completed.node = node;
		irq.data.completed.engine = engine;
		if (cmd) {
			spin_lock_irqsave(&adp->lock, flags);
			count = ++adp->copies;
			spin_unlock_irqrestore(&adp->lock, flags);
			pr_info_ratelimited("glassbone: gbwddm: DMA copy fence=%u src=%llu dst=%llu clips=%u copies=%llu\n",
					    fence, cmd->src, cmd->dst, cmd->count, count);
		}
	}

	return gb_wddm_notify(&irq, fence);
}

static NTSTATUS NTAPI gb_ddi_query_current_fence(PVOID miniport_ctx, PVOID p_arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_arg_ptr;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	*(u32 *)(arg + 0x00) = READ_ONCE(adp->last_fence);
	return STATUS_SUCCESS;
}

/* ---------------- WDDM 1.3 Display, Child/EDID, VidPn & VSync DDIs ---------------- */

static inline struct workqueue_struct *gb_wddm_dfl_wq(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	return system_dfl_wq;
#else
	return system_unbound_wq;
#endif
}

static enum hrtimer_restart gb_wddm_vsync_timer_cb(struct hrtimer *timer)
{
	struct gb_wddm_adapter *adp = container_of(timer, struct gb_wddm_adapter, vsync_timer);

	if (!READ_ONCE(adp->started) || !READ_ONCE(adp->vsync_enabled) || gb_ke_is_unloading())
		return HRTIMER_NORESTART;
	queue_work(gb_wddm_dfl_wq(), &adp->vsync_work);
	hrtimer_forward_now(timer, ns_to_ktime(GB_WDDM_VSYNC_PERIOD_NS));
	return HRTIMER_RESTART;
}

/*
 * The address of the picture that can be seen. Windows takes it as the end of a flip and draws in the picture before. So it has to be
 * the address before until the compositor shows the new picture. When Windows gives all pictures the same address, there is no
 * interrupt for so long. A compositor says nothing about a window that is hidden; then Windows goes on slowly.
 */
static bool gb_wddm_seen_address(struct gb_wddm_adapter *adp, u64 *address)
{
	bool is_seen, known;
	unsigned long flags;

	spin_lock_irqsave(&adp->lock, flags);
	is_seen = !adp->flip || gb_screen_was_seen(adp->flip) ||
		  ktime_ms_delta(ktime_get(), adp->flipped_at) >= GB_WDDM_HIDDEN_FLIP_MS;
	known = is_seen || adp->seen_addr != adp->primary_addr;
	if (is_seen) {
		adp->seen_addr = adp->primary_addr;
		adp->flip = 0;
	}
	*address = adp->seen_addr;
	spin_unlock_irqrestore(&adp->lock, flags);
	return known;
}

static void gb_wddm_vsync_work_fn(struct work_struct *work)
{
	struct gb_wddm_adapter *adp = container_of(work, struct gb_wddm_adapter, vsync_work);
	struct gb_wddm_interrupt irq;
	struct gb_driver_scope scope;
	BOOLEAN signalled = 0;
	u64 phys;

	if (!READ_ONCE(adp->started) || !READ_ONCE(adp->vsync_enabled) || gb_ke_is_unloading())
		return;
	if (!adp->pfn_synchronize || !adp->dxgk_device_handle)
		return;

	if (!gb_wddm_seen_address(adp, &phys))
		return;
	if (!phys)
		phys = GB_WDDM_SEG1_BASE_ADDR;

	memset(&irq, 0, sizeof(irq));
	irq.adp = adp;
	irq.data.type = DXGK_INTERRUPT_CRTC_VSYNC;
	irq.data.crtc_vsync.target_id = GB_WDDM_VIDPN_TARGET_ID;
	irq.data.crtc_vsync.phys_addr = phys;
	irq.data.crtc_vsync.adapter_mask = 0;

	if (gb_driver_callback_enter(&scope, adp->pfn_synchronize)) {
		gb_win64_call6(adp->pfn_synchronize,
			       (u64)(uintptr_t)adp->dxgk_device_handle,
			       (u64)(uintptr_t)gb_wddm_signal_interrupt,
			       (u64)(uintptr_t)&irq, 0,
			       (u64)(uintptr_t)&signalled, 0);
		gb_driver_scope_leave(&scope);
	}
}

static void gb_wddm_fill_signal_info(struct gb_d3dkmdt_video_signal_info *sig,
				     u32 width, u32 height, u32 htotal, u32 vtotal, u32 hz)
{
	memset(sig, 0, sizeof(*sig));
	sig->video_standard = GB_D3DKMDT_VSS_OTHER;
	sig->total_cx = htotal;
	sig->total_cy = vtotal;
	sig->active_cx = width;
	sig->active_cy = height;
	sig->vsync_num = hz;
	sig->vsync_den = 1U;
	sig->hsync_num = vtotal * hz;
	sig->hsync_den = 1U;
	sig->pixel_rate = (u64)htotal * (u64)vtotal * (u64)hz;
	sig->scanline_ordering = GB_D3DDDI_VSSLO_PROGRESSIVE;
}

static NTSTATUS NTAPI gb_ddi_query_child_relations(PVOID miniport_ctx, PVOID child_rels_ptr,
						   ULONG child_rels_sz)
{
	struct gb_dxgk_child_descriptor *descs = child_rels_ptr;

	(void)miniport_ctx;
	BUILD_BUG_ON(sizeof(struct gb_dxgk_child_descriptor) != 0x1c);
	BUILD_BUG_ON(offsetof(struct gb_dxgk_child_descriptor, hpd_awareness) != 0x10);
	BUILD_BUG_ON(offsetof(struct gb_dxgk_child_descriptor, child_uid) != 0x18);
	BUILD_BUG_ON(sizeof(struct gb_d3dkmdt_vidpn_source_mode) != 0x28);
	BUILD_BUG_ON(sizeof(struct gb_d3dkmdt_video_signal_info) != 0x38);
	BUILD_BUG_ON(offsetof(struct gb_d3dkmdt_video_signal_info, pixel_rate) != 0x28);
	BUILD_BUG_ON(sizeof(struct gb_d3dkmdt_vidpn_target_mode) != 0x48);
	BUILD_BUG_ON(offsetof(struct gb_d3dkmdt_vidpn_target_mode, preference) != 0x40);
	BUILD_BUG_ON(sizeof(struct gb_d3dkmdt_monitor_source_mode) != 0x60);
	BUILD_BUG_ON(offsetof(struct gb_d3dkmdt_monitor_source_mode, origin) != 0x54);
	BUILD_BUG_ON(sizeof(struct gb_d3dkmdt_vidpn_present_path) != 0x168);
	BUILD_BUG_ON(offsetof(struct gb_d3dkmdt_vidpn_present_path, gamma_type) != 0x150);

	if (!descs || child_rels_sz < 2U * sizeof(*descs))
		return STATUS_BUFFER_TOO_SMALL;

	memset(descs, 0, child_rels_sz);
	descs[0].child_device_type = 1U; /* TypeVideoOutput */
	descs[0].iface_technology = GB_D3DKMDT_VOT_DP_EXTERNAL;
	descs[0].orientation_awareness = GB_D3DKMDT_MOA_NONE;
	descs[0].supports_sdtv = 0;
	descs[0].hpd_awareness = GB_HPD_AWARENESS_INTERRUPTIBLE;
	descs[0].acpi_uid = GB_WDDM_VIDPN_TARGET_ID;
	descs[0].child_uid = GB_WDDM_VIDPN_TARGET_ID;
	/* descs[1] remains zero-terminated (TypeUninitialized = 0). */
	pr_info("glassbone: gbwddm: QueryChildRelations(sz=%u) -> 1 DisplayPort child (uid=0x%x)\n",
		child_rels_sz, GB_WDDM_VIDPN_TARGET_ID);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_query_child_status(PVOID miniport_ctx, PVOID child_status_ptr,
						BOOLEAN non_destructive_only)
{
	u8 *cs = child_status_ptr;
	u32 type, uid;

	(void)miniport_ctx;
	(void)non_destructive_only;
	if (!cs)
		return STATUS_INVALID_PARAMETER;
	type = *(u32 *)(cs + 0x00);
	uid = *(u32 *)(cs + 0x04);
	if (uid != GB_WDDM_VIDPN_TARGET_ID)
		return STATUS_INVALID_PARAMETER;
	if (type == 1U /* StatusConnection */) {
		cs[0x08] = 1U; /* HotPlug.Connected = TRUE */
		return STATUS_SUCCESS;
	}
	if (type == 2U /* StatusRotation */) {
		cs[0x08] = 0U; /* Angle = 0 */
		return STATUS_SUCCESS;
	}
	return STATUS_INVALID_PARAMETER;
}

static NTSTATUS NTAPI gb_ddi_query_device_descriptor(PVOID miniport_ctx, ULONG child_uid,
						     PVOID desc_ptr)
{
	u8 *d = desc_ptr, edid[GB_EDID_BYTES];
	u32 offset, length, copy_len;
	u8 *buf;

	(void)miniport_ctx;
	if (child_uid != GB_WDDM_VIDPN_TARGET_ID || !d)
		return STATUS_INVALID_PARAMETER;
	offset = *(u32 *)(d + 0x00);
	length = *(u32 *)(d + 0x04);
	buf = *(u8 **)(d + 0x08);
	if (!buf || !length)
		return STATUS_INVALID_PARAMETER;
	if (offset >= sizeof(edid))
		return GB_STATUS_MONITOR_NO_MORE_DESC;

	gb_wddm_make_edid(edid);
	copy_len = min_t(u32, length, (u32)(sizeof(edid) - offset));
	memcpy(buf, edid + offset, copy_len);
	*(u32 *)(d + 0x04) = copy_len;
	pr_info_ratelimited("glassbone: gbwddm: QueryDeviceDescriptor(uid=0x%x off=%u len=%u) -> %u bytes EDID\n",
			    child_uid, offset, length, copy_len);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_get_child_container_id(PVOID miniport_ctx, ULONG child_uid,
						    PVOID out_cid)
{
	static const GUID mon_cid = {
		0x67627764U, 0x646dU, 0x41afU,
		{ 0x10, 0x50, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00 }
	};
	u8 *cid = out_cid;

	(void)miniport_ctx;
	if (child_uid != GB_WDDM_VIDPN_TARGET_ID || !cid)
		return STATUS_INVALID_PARAMETER;
	memcpy(cid + 0x00, &mon_cid, sizeof(mon_cid));
	*(u64 *)(cid + 0x10) = GB_WDDM_VIDPN_TARGET_ID;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_wddm_add_source_mode(PVOID h_set,
					const struct gb_dxgk_vidpn_modeset_iface *iface,
					u32 width, u32 height, u32 fmt, u32 *out_id)
{
	struct gb_d3dkmdt_vidpn_source_mode *m = NULL;
	NTSTATUS st;
	u32 id;

	st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_create_new_mode_info,
					  (u64)(uintptr_t)h_set, (u64)(uintptr_t)&m, 0, 0);
	if (!NT_SUCCESS(st) || !m)
		return NT_SUCCESS(st) ? STATUS_NO_MEMORY : st;

	id = m->id;
	m->type = GB_D3DKMDT_RMT_GRAPHICS;
	m->prim_cx = width;
	m->prim_cy = height;
	m->vis_cx = width;
	m->vis_cy = height;
	m->stride = width * 4U;
	m->pixel_format = fmt;
	m->color_basis = GB_D3DKMDT_CB_SRGB;
	m->access_mode = GB_D3DKMDT_PVAM_DIRECT;

	st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_add_mode,
					  (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
	if (!NT_SUCCESS(st)) {
		gb_win64_call4_raw(iface->pfn_release_mode_info,
				   (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
		return st;
	}
	if (out_id)
		*out_id = id;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_wddm_add_target_mode(PVOID h_set,
					const struct gb_dxgk_vidpn_modeset_iface *iface,
					u32 width, u32 height, u32 htotal, u32 vtotal,
					u32 hz, u32 pref, u32 *out_id)
{
	struct gb_d3dkmdt_vidpn_target_mode *m = NULL;
	NTSTATUS st;
	u32 id;

	st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_create_new_mode_info,
					  (u64)(uintptr_t)h_set, (u64)(uintptr_t)&m, 0, 0);
	if (!NT_SUCCESS(st) || !m)
		return NT_SUCCESS(st) ? STATUS_NO_MEMORY : st;

	id = m->id;
	gb_wddm_fill_signal_info(&m->signal, width, height, htotal, vtotal, hz);
	m->preference = pref;

	st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_add_mode,
					  (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
	if (!NT_SUCCESS(st)) {
		gb_win64_call4_raw(iface->pfn_release_mode_info,
				   (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
		return st;
	}
	if (out_id)
		*out_id = id;
	return STATUS_SUCCESS;
}

/*
 * What a path can turn: nothing. Drivers of WDDM 2.0 say so in two parts (D3DKMDT_VIDPN_PRESENT_PATH_ROTATION_SUPPORT):
 * the picture is not turned (Identity) and the path adds no turn of its own (Offset0). Without the second part
 * Windows finds no mode that works.
 */
static u32 gb_wddm_rotations(void)
{
	return gb_wddm_second ? 0x11U : 0x1U;
}

static NTSTATUS gb_wddm_add_default_path(PVOID h_topo,
					 const struct gb_dxgk_vidpn_topo_iface *topo_iface)
{
	struct gb_d3dkmdt_vidpn_present_path *path = NULL;
	NTSTATUS st;

	st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_create_new_path_info,
					  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)&path, 0, 0);
	if (!NT_SUCCESS(st) || !path)
		return NT_SUCCESS(st) ? STATUS_NO_MEMORY : st;

	memset(path, 0, sizeof(*path));
	path->vidpn_source_id = GB_WDDM_VIDPN_SOURCE_ID;
	path->vidpn_target_id = GB_WDDM_VIDPN_TARGET_ID;
	path->importance_ordinal = GB_D3DKMDT_VPPI_PRIMARY;
	path->scaling = GB_D3DKMDT_VPPS_IDENTITY;
	path->scaling_support = 0x0FU; /* Identity | Centered | Stretched | AspectRatioCenteredMax */
	path->rotation = GB_D3DKMDT_VPPR_IDENTITY;
	path->rotation_support = gb_wddm_rotations();
	path->target_color_basis = GB_D3DKMDT_CB_SRGB;
	path->c1 = 8U;
	path->c2 = 8U;
	path->c3 = 8U;
	path->c4 = 0U;
	path->content = GB_D3DKMDT_VPPC_GRAPHICS;
	path->copy_prot_type = GB_D3DKMDT_VPPMT_NOPROTECTION;
	path->copy_prot_support = 0x1U; /* NoProtection */
	path->gamma_type = GB_D3DDDI_GAMMARAMP_DEFAULT;

	st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_add_path,
					  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path, 0, 0);
	if (!NT_SUCCESS(st))
		gb_win64_call4_raw(topo_iface->pfn_release_path_info,
				   (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path, 0, 0);
	return st;
}

static NTSTATUS NTAPI gb_ddi_is_supported_vidpn(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	PVOID h_vidpn, h_topo = NULL;
	const struct gb_dxgk_vidpn_iface *vidpn_iface = NULL;
	const struct gb_dxgk_vidpn_topo_iface *topo_iface = NULL;
	const struct gb_d3dkmdt_vidpn_present_path *path = NULL, *next = NULL;
	NTSTATUS st;
	bool supported = true;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	h_vidpn = *(PVOID *)(arg + 0x00);
	arg[0x08] = 0; /* IsVidPnSupported = FALSE */
	if (!h_vidpn) {
		arg[0x08] = 1;
		return STATUS_SUCCESS;
	}
	if (!adp->pfn_query_vidpn)
		return STATUS_NOT_SUPPORTED;

	st = (NTSTATUS)gb_win64_call4_raw(adp->pfn_query_vidpn,
					  (u64)(uintptr_t)h_vidpn, 1U /* V1 */,
					  (u64)(uintptr_t)&vidpn_iface, 0);
	if (!NT_SUCCESS(st) || !vidpn_iface)
		return st;

	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_get_topology,
					  (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)&h_topo,
					  (u64)(uintptr_t)&topo_iface, 0);
	if (!NT_SUCCESS(st) || !topo_iface)
		return st;

	st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_acquire_first_path_info,
					  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)&path, 0, 0);
	if (st == GB_STATUS_DATASET_IS_EMPTY || st == GB_STATUS_NO_MORE_DATASET_ELEMENTS) {
		arg[0x08] = 1;
		return STATUS_SUCCESS;
	}
	if (!NT_SUCCESS(st))
		return st;

	while (path) {
		if (path->vidpn_source_id != GB_WDDM_VIDPN_SOURCE_ID ||
		    path->vidpn_target_id != GB_WDDM_VIDPN_TARGET_ID) {
			if (gb_wddm_trace_take())
				pr_info("glassbone[wddm]: IsSupportedVidPn reject src=%u tgt=0x%x\n",
					path->vidpn_source_id, path->vidpn_target_id);
			supported = false;
		}

		next = NULL;
		st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_acquire_next_path_info,
						  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path,
						  (u64)(uintptr_t)&next, 0);
		gb_win64_call4_raw(topo_iface->pfn_release_path_info,
				   (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path, 0, 0);
		path = NULL;
		if (st == GB_STATUS_NO_MORE_DATASET_ELEMENTS)
			break;
		if (!NT_SUCCESS(st)) {
			if (gb_wddm_trace_take())
				pr_info("glassbone[wddm]: IsSupportedVidPn next_path -> 0x%08x\n",
					(u32)st);
			return st;
		}
		path = next;
	}

	arg[0x08] = supported ? 1U : 0U;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_recommend_vidpn_topology(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	PVOID h_vidpn, h_topo = NULL;
	const struct gb_dxgk_vidpn_iface *vidpn_iface = NULL;
	const struct gb_dxgk_vidpn_topo_iface *topo_iface = NULL;
	u32 src_id;
	size_t npaths = 0;
	NTSTATUS st;

	if (!adp || !arg || !adp->pfn_query_vidpn)
		return GB_STATUS_NO_REC_VIDPN_TOPOLOGY;
	h_vidpn = *(PVOID *)(arg + 0x00);
	src_id = *(u32 *)(arg + 0x08);
	if (!h_vidpn || src_id != GB_WDDM_VIDPN_SOURCE_ID)
		return GB_STATUS_NO_REC_VIDPN_TOPOLOGY;

	st = (NTSTATUS)gb_win64_call4_raw(adp->pfn_query_vidpn,
					  (u64)(uintptr_t)h_vidpn, 1U,
					  (u64)(uintptr_t)&vidpn_iface, 0);
	if (!NT_SUCCESS(st) || !vidpn_iface)
		return GB_STATUS_NO_REC_VIDPN_TOPOLOGY;

	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_get_topology,
					  (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)&h_topo,
					  (u64)(uintptr_t)&topo_iface, 0);
	if (!NT_SUCCESS(st) || !topo_iface)
		return GB_STATUS_NO_REC_VIDPN_TOPOLOGY;

	st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_get_num_paths,
					  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)&npaths, 0, 0);
	if (NT_SUCCESS(st) && npaths > 0)
		return STATUS_SUCCESS;

	st = gb_wddm_add_default_path(h_topo, topo_iface);
	return NT_SUCCESS(st) ? STATUS_SUCCESS : GB_STATUS_NO_REC_VIDPN_TOPOLOGY;
}

static NTSTATUS NTAPI gb_ddi_recommend_functional_vidpn(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	PVOID h_vidpn, h_topo = NULL, h_src_set = NULL, h_tgt_set = NULL;
	const struct gb_dxgk_vidpn_iface *vidpn_iface = NULL;
	const struct gb_dxgk_vidpn_topo_iface *topo_iface = NULL;
	const struct gb_dxgk_vidpn_modeset_iface *src_iface = NULL, *tgt_iface = NULL;
	u32 src_mode_id = 0, tgt_mode_id = 0;
	struct gb_wddm_display_mode mode;
	NTSTATUS st;

	if (!adp || !arg || !adp->pfn_query_vidpn)
		return GB_STATUS_NO_REC_FUNC_VIDPN;
	/* DXGKARG_RECOMMENDFUNCTIONALVIDPN: +0x00 NumTargets, +0x08 pTargets, +0x10 hVidPn */
	if (*(u32 *)(arg + 0x00) == 0U)
		return GB_STATUS_NO_REC_FUNC_VIDPN;
	h_vidpn = *(PVOID *)(arg + 0x10);
	if (!h_vidpn)
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	st = (NTSTATUS)gb_win64_call4_raw(adp->pfn_query_vidpn,
					  (u64)(uintptr_t)h_vidpn, 1U,
					  (u64)(uintptr_t)&vidpn_iface, 0);
	if (!NT_SUCCESS(st) || !vidpn_iface)
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_get_topology,
					  (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)&h_topo,
					  (u64)(uintptr_t)&topo_iface, 0);
	if (!NT_SUCCESS(st) || !topo_iface)
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	st = gb_wddm_add_default_path(h_topo, topo_iface);
	if (!NT_SUCCESS(st))
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	/* Create, populate, pin, and assign Source 0 mode set (the monitor's, A8R8G8B8). */
	gb_wddm_mode_at(0, &mode);
	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_create_new_source_mode_set,
					  (u64)(uintptr_t)h_vidpn, GB_WDDM_VIDPN_SOURCE_ID,
					  (u64)(uintptr_t)&h_src_set, (u64)(uintptr_t)&src_iface);
	if (!NT_SUCCESS(st) || !h_src_set || !src_iface)
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	st = gb_wddm_add_source_mode(h_src_set, src_iface,
				     mode.width, mode.height, 21U /* A8R8G8B8 */, &src_mode_id);
	if (NT_SUCCESS(st))
		st = (NTSTATUS)gb_win64_call4_raw(src_iface->pfn_pin_mode,
						  (u64)(uintptr_t)h_src_set, src_mode_id, 0, 0);
	if (NT_SUCCESS(st))
		st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_assign_source_mode_set,
						  (u64)(uintptr_t)h_vidpn, GB_WDDM_VIDPN_SOURCE_ID,
						  (u64)(uintptr_t)h_src_set, 0);
	if (!NT_SUCCESS(st)) {
		gb_win64_call4_raw(vidpn_iface->pfn_release_source_mode_set,
				   (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)h_src_set, 0, 0);
		return GB_STATUS_NO_REC_FUNC_VIDPN;
	}

	/* Create, populate, pin, and assign Target 0x100 mode set. */
	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_create_new_target_mode_set,
					  (u64)(uintptr_t)h_vidpn, GB_WDDM_VIDPN_TARGET_ID,
					  (u64)(uintptr_t)&h_tgt_set, (u64)(uintptr_t)&tgt_iface);
	if (!NT_SUCCESS(st) || !h_tgt_set || !tgt_iface)
		return GB_STATUS_NO_REC_FUNC_VIDPN;

	st = gb_wddm_add_target_mode(h_tgt_set, tgt_iface,
				     mode.width, mode.height, mode.htotal, mode.vtotal, mode.vsync_hz,
				     GB_D3DKMDT_MP_PREFERRED, &tgt_mode_id);
	if (NT_SUCCESS(st))
		st = (NTSTATUS)gb_win64_call4_raw(tgt_iface->pfn_pin_mode,
						  (u64)(uintptr_t)h_tgt_set, tgt_mode_id, 0, 0);
	if (NT_SUCCESS(st))
		st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_assign_target_mode_set,
						  (u64)(uintptr_t)h_vidpn, GB_WDDM_VIDPN_TARGET_ID,
						  (u64)(uintptr_t)h_tgt_set, 0);
	if (!NT_SUCCESS(st)) {
		gb_win64_call4_raw(vidpn_iface->pfn_release_target_mode_set,
				   (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)h_tgt_set, 0, 0);
		return GB_STATUS_NO_REC_FUNC_VIDPN;
	}

	pr_info("glassbone: gbwddm: RecommendFunctionalVidPn -> 0->0x%x %ux%u@%uHz\n",
		GB_WDDM_VIDPN_TARGET_ID, mode.width, mode.height, mode.vsync_hz);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_enum_vidpn_cofunc_modality(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	PVOID h_vidpn, h_topo = NULL;
	u32 pivot_type, pivot_src, pivot_tgt;
	const struct gb_dxgk_vidpn_iface *vidpn_iface = NULL;
	const struct gb_dxgk_vidpn_topo_iface *topo_iface = NULL;
	const struct gb_d3dkmdt_vidpn_present_path *path = NULL, *next = NULL;
	NTSTATUS st;

	if (!adp || !arg || !adp->pfn_query_vidpn)
		return STATUS_INVALID_PARAMETER;
	h_vidpn = *(PVOID *)(arg + 0x00);
	pivot_type = *(u32 *)(arg + 0x08);
	pivot_src = *(u32 *)(arg + 0x0c);
	pivot_tgt = *(u32 *)(arg + 0x10);
	if (!h_vidpn)
		return STATUS_INVALID_PARAMETER;

	st = (NTSTATUS)gb_win64_call4_raw(adp->pfn_query_vidpn,
					  (u64)(uintptr_t)h_vidpn, 1U,
					  (u64)(uintptr_t)&vidpn_iface, 0);
	if (!NT_SUCCESS(st) || !vidpn_iface)
		return st;

	st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_get_topology,
					  (u64)(uintptr_t)h_vidpn, (u64)(uintptr_t)&h_topo,
					  (u64)(uintptr_t)&topo_iface, 0);
	if (!NT_SUCCESS(st) || !topo_iface)
		return st;

	st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_acquire_first_path_info,
					  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)&path, 0, 0);
	if (st == GB_STATUS_DATASET_IS_EMPTY || st == GB_STATUS_NO_MORE_DATASET_ELEMENTS)
		return STATUS_SUCCESS;
	if (!NT_SUCCESS(st))
		return st;

	while (path) {
		PVOID h_src_set = NULL, h_tgt_set = NULL;
		const struct gb_dxgk_vidpn_modeset_iface *src_iface = NULL, *tgt_iface = NULL;
		const struct gb_d3dkmdt_vidpn_source_mode *pinned_src = NULL;
		const struct gb_d3dkmdt_vidpn_target_mode *pinned_tgt = NULL;
		u32 src_id = path->vidpn_source_id;
		u32 tgt_id = path->vidpn_target_id;
		u32 pin_src_w = 0, pin_src_h = 0, pin_tgt_w = 0, pin_tgt_h = 0;
		struct gb_d3dkmdt_vidpn_present_path local_path;
		struct gb_wddm_display_mode mode;
		bool path_mod = false;
		size_t mi;

		/* Inspect pinned target mode first so source modes can include its active size. */
		st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_acquire_target_mode_set,
						  (u64)(uintptr_t)h_vidpn, tgt_id,
						  (u64)(uintptr_t)&h_tgt_set,
						  (u64)(uintptr_t)&tgt_iface);
		if (NT_SUCCESS(st) && h_tgt_set && tgt_iface) {
			gb_win64_call4_raw(tgt_iface->pfn_acquire_pinned_mode_info,
					   (u64)(uintptr_t)h_tgt_set,
					   (u64)(uintptr_t)&pinned_tgt, 0, 0);
			if (pinned_tgt) {
				pin_tgt_w = pinned_tgt->signal.active_cx;
				pin_tgt_h = pinned_tgt->signal.active_cy;
			}
		}

		/* Inspect / populate source mode set. */
		st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_acquire_source_mode_set,
						  (u64)(uintptr_t)h_vidpn, src_id,
						  (u64)(uintptr_t)&h_src_set,
						  (u64)(uintptr_t)&src_iface);
		if (NT_SUCCESS(st) && h_src_set && src_iface) {
			gb_win64_call4_raw(src_iface->pfn_acquire_pinned_mode_info,
					   (u64)(uintptr_t)h_src_set,
					   (u64)(uintptr_t)&pinned_src, 0, 0);
			if (pinned_src) {
				pin_src_w = pinned_src->prim_cx;
				pin_src_h = pinned_src->prim_cy;
			}
			if (!(pivot_type == GB_D3DKMDT_EPT_VIDPNSOURCE && pivot_src == src_id) &&
			    !pinned_src) {
				gb_win64_call4_raw(vidpn_iface->pfn_release_source_mode_set,
						   (u64)(uintptr_t)h_vidpn,
						   (u64)(uintptr_t)h_src_set, 0, 0);
				h_src_set = NULL;
				src_iface = NULL;
				st = (NTSTATUS)gb_win64_call4_raw(
					vidpn_iface->pfn_create_new_source_mode_set,
					(u64)(uintptr_t)h_vidpn, src_id,
					(u64)(uintptr_t)&h_src_set, (u64)(uintptr_t)&src_iface);
				if (NT_SUCCESS(st) && h_src_set && src_iface) {
					bool seen_tgt = false;

					for (mi = 0; gb_wddm_mode_at(mi, &mode); mi++) {
						u32 w = mode.width;
						u32 h = mode.height;

						if (w == pin_tgt_w && h == pin_tgt_h)
							seen_tgt = true;
						gb_wddm_add_source_mode(h_src_set, src_iface,
									w, h, 21U, NULL);
						gb_wddm_add_source_mode(h_src_set, src_iface,
									w, h, 22U, NULL);
					}
					if (pin_tgt_w && pin_tgt_h && !seen_tgt) {
						gb_wddm_add_source_mode(h_src_set, src_iface,
									pin_tgt_w, pin_tgt_h,
									21U, NULL);
						gb_wddm_add_source_mode(h_src_set, src_iface,
									pin_tgt_w, pin_tgt_h,
									22U, NULL);
					}
					st = (NTSTATUS)gb_win64_call4_raw(
						vidpn_iface->pfn_assign_source_mode_set,
						(u64)(uintptr_t)h_vidpn, src_id,
						(u64)(uintptr_t)h_src_set, 0);
					if (NT_SUCCESS(st))
						h_src_set = NULL;
				}
			}
		}

		/* Populate target mode set when unpinned and not pivot. */
		if (h_tgt_set && tgt_iface &&
		    !(pivot_type == GB_D3DKMDT_EPT_VIDPNTARGET && pivot_tgt == tgt_id) &&
		    !pinned_tgt) {
			gb_win64_call4_raw(vidpn_iface->pfn_release_target_mode_set,
					   (u64)(uintptr_t)h_vidpn,
					   (u64)(uintptr_t)h_tgt_set, 0, 0);
			h_tgt_set = NULL;
			tgt_iface = NULL;
			st = (NTSTATUS)gb_win64_call4_raw(
				vidpn_iface->pfn_create_new_target_mode_set,
				(u64)(uintptr_t)h_vidpn, tgt_id,
				(u64)(uintptr_t)&h_tgt_set, (u64)(uintptr_t)&tgt_iface);
			if (NT_SUCCESS(st) && h_tgt_set && tgt_iface) {
				bool seen_src = false;

				for (mi = 0; gb_wddm_mode_at(mi, &mode); mi++) {
					const struct gb_wddm_display_mode *dm = &mode;

					if (dm->width == pin_src_w && dm->height == pin_src_h)
						seen_src = true;
					gb_wddm_add_target_mode(h_tgt_set, tgt_iface,
								dm->width, dm->height,
								dm->htotal, dm->vtotal,
								dm->vsync_hz, dm->preferred, NULL);
				}
				if (pin_src_w && pin_src_h && !seen_src)
					gb_wddm_add_target_mode(h_tgt_set, tgt_iface,
								pin_src_w, pin_src_h,
								pin_src_w + 160U, pin_src_h + 30U,
								60U, GB_D3DKMDT_MP_NOTPREFERRED,
								NULL);
				st = (NTSTATUS)gb_win64_call4_raw(
					vidpn_iface->pfn_assign_target_mode_set,
					(u64)(uintptr_t)h_vidpn, tgt_id,
					(u64)(uintptr_t)h_tgt_set, 0);
				if (NT_SUCCESS(st))
					h_tgt_set = NULL;
			}
		}

		if (pinned_src && h_src_set && src_iface)
			gb_win64_call4_raw(src_iface->pfn_release_mode_info,
					   (u64)(uintptr_t)h_src_set,
					   (u64)(uintptr_t)pinned_src, 0, 0);
		if (h_src_set)
			gb_win64_call4_raw(vidpn_iface->pfn_release_source_mode_set,
					   (u64)(uintptr_t)h_vidpn,
					   (u64)(uintptr_t)h_src_set, 0, 0);
		if (pinned_tgt && h_tgt_set && tgt_iface)
			gb_win64_call4_raw(tgt_iface->pfn_release_mode_info,
					   (u64)(uintptr_t)h_tgt_set,
					   (u64)(uintptr_t)pinned_tgt, 0, 0);
		if (h_tgt_set)
			gb_win64_call4_raw(vidpn_iface->pfn_release_target_mode_set,
					   (u64)(uintptr_t)h_vidpn,
					   (u64)(uintptr_t)h_tgt_set, 0, 0);

		/* Update path transformation support when scaling/rotation are unpinned/unspecified. */
		local_path = *path;
		if (!(pivot_type == GB_D3DKMDT_EPT_SCALING &&
		      pivot_src == src_id && pivot_tgt == tgt_id) &&
		    (path->scaling == GB_D3DKMDT_VPPS_UNPINNED || path->scaling == 255U)) {
			local_path.scaling_support = 0x0FU; /* Identity | Centered | Stretched | AspectRatioCenteredMax */
			path_mod = true;
		}
		if (!(pivot_type == GB_D3DKMDT_EPT_ROTATION &&
		      pivot_src == src_id && pivot_tgt == tgt_id) &&
		    (path->rotation == GB_D3DKMDT_VPPR_UNPINNED || path->rotation == 255U)) {
			local_path.rotation_support = gb_wddm_rotations();
			path_mod = true;
		}
		if (local_path.copy_prot_support == 0U) {
			local_path.copy_prot_support = 0x1U; /* NoProtection */
			path_mod = true;
		}
		if (path_mod) {
			st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_update_path_support_info,
							  (u64)(uintptr_t)h_topo,
							  (u64)(uintptr_t)&local_path, 0, 0);
			if (!NT_SUCCESS(st) && gb_wddm_trace_take())
				pr_info("glassbone[wddm]: EnumCofunc UpdatePathSupportInfo(sc=%u rot=%u) -> 0x%08x\n",
					path->scaling, path->rotation, (u32)st);
		}

		next = NULL;
		st = (NTSTATUS)gb_win64_call4_raw(topo_iface->pfn_acquire_next_path_info,
						  (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path,
						  (u64)(uintptr_t)&next, 0);
		gb_win64_call4_raw(topo_iface->pfn_release_path_info,
				   (u64)(uintptr_t)h_topo, (u64)(uintptr_t)path, 0, 0);
		path = NULL;
		if (st == GB_STATUS_NO_MORE_DATASET_ELEMENTS)
			break;
		if (!NT_SUCCESS(st))
			return st;
		path = next;
	}

	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_recommend_monitor_modes(PVOID miniport_ctx, PVOID arg_ptr)
{
	u8 *arg = arg_ptr;
	u32 target_id;
	PVOID h_set;
	const struct gb_dxgk_mon_modeset_iface *iface;
	struct gb_wddm_display_mode mode;
	size_t i;

	(void)miniport_ctx;
	if (!arg)
		return STATUS_INVALID_PARAMETER;
	target_id = *(u32 *)(arg + 0x00);
	h_set = *(PVOID *)(arg + 0x08);
	iface = *(const struct gb_dxgk_mon_modeset_iface **)(arg + 0x10);
	if (target_id != GB_WDDM_VIDPN_TARGET_ID || !h_set || !iface)
		return STATUS_INVALID_PARAMETER;

	for (i = 0; gb_wddm_mode_at(i, &mode); i++) {
		const struct gb_wddm_display_mode *dm = &mode;
		struct gb_d3dkmdt_monitor_source_mode *m = NULL;
		NTSTATUS st;

		st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_create_new_mode_info,
						  (u64)(uintptr_t)h_set, (u64)(uintptr_t)&m, 0, 0);
		if (!NT_SUCCESS(st) || !m)
			continue;

		gb_wddm_fill_signal_info(&m->signal, dm->width, dm->height,
					 dm->htotal, dm->vtotal, dm->vsync_hz);
		m->color_basis = GB_D3DKMDT_CB_SRGB;
		m->c1 = 8U;
		m->c2 = 8U;
		m->c3 = 8U;
		m->c4 = 0U;
		m->origin = GB_D3DKMDT_MCO_DRIVER;
		m->preference = dm->preferred;

		st = (NTSTATUS)gb_win64_call4_raw(iface->pfn_add_mode,
						  (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
		if (!NT_SUCCESS(st))
			gb_win64_call4_raw(iface->pfn_release_mode_info,
					   (u64)(uintptr_t)h_set, (u64)(uintptr_t)m, 0, 0);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_commit_vidpn(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	PVOID h_vidpn, h_primary, h_src_set = NULL, h_tgt_set = NULL;
	const struct gb_dxgk_vidpn_iface *vidpn_iface = NULL;
	const struct gb_dxgk_vidpn_modeset_iface *src_iface = NULL, *tgt_iface = NULL;
	const struct gb_d3dkmdt_vidpn_source_mode *pinned_src = NULL;
	const struct gb_d3dkmdt_vidpn_target_mode *pinned_tgt = NULL;
	u32 src_id, commit_flags;
	unsigned long flags;
	NTSTATUS st;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	/* DXGKARG_COMMITVIDPN: +0x00 hFunctionalVidPn, +0x08 AffectedVidPnSourceId,
	 * +0x0c MonitorConnectivityChecks, +0x10 hPrimaryAllocation, +0x18 Flags. */
	h_vidpn = *(PVOID *)(arg + 0x00);
	src_id = *(u32 *)(arg + 0x08);
	h_primary = *(PVOID *)(arg + 0x10);
	commit_flags = *(u32 *)(arg + 0x18);

	if (commit_flags & 2U /* PathPoweredOff */)
		return STATUS_SUCCESS;

	spin_lock_irqsave(&adp->lock, flags);
	adp->primary_alloc = h_primary;
	if (h_primary) {
		struct gb_wddm_alloc *al = gb_wddm_find_locked(adp, h_primary, 0);

		if (al && al->mapped_pages > 0) {
			adp->primary_segment = 1U;
			WRITE_ONCE(adp->primary_addr,
				   GB_WDDM_SEG1_BASE_ADDR + ((u64)al->aperture_page * PAGE_SIZE));
		}
	}
	spin_unlock_irqrestore(&adp->lock, flags);

	if (h_vidpn && adp->pfn_query_vidpn &&
	    (src_id == GB_WDDM_VIDPN_SOURCE_ID || src_id == 0xFFFFFFFFU /* D3DDDI_ID_ALL */)) {
		u32 q_src = GB_WDDM_VIDPN_SOURCE_ID;

		st = (NTSTATUS)gb_win64_call4_raw(adp->pfn_query_vidpn,
						  (u64)(uintptr_t)h_vidpn, 1U,
						  (u64)(uintptr_t)&vidpn_iface, 0);
		if (NT_SUCCESS(st) && vidpn_iface) {
			st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_acquire_source_mode_set,
							  (u64)(uintptr_t)h_vidpn, q_src,
							  (u64)(uintptr_t)&h_src_set,
							  (u64)(uintptr_t)&src_iface);
			if (NT_SUCCESS(st) && h_src_set && src_iface) {
				gb_win64_call4_raw(src_iface->pfn_acquire_pinned_mode_info,
						   (u64)(uintptr_t)h_src_set,
						   (u64)(uintptr_t)&pinned_src, 0, 0);
				if (pinned_src) {
					spin_lock_irqsave(&adp->lock, flags);
					adp->cur_width = pinned_src->prim_cx;
					adp->cur_height = pinned_src->prim_cy;
					adp->cur_format = pinned_src->pixel_format;
					spin_unlock_irqrestore(&adp->lock, flags);
					gb_win64_call4_raw(src_iface->pfn_release_mode_info,
							   (u64)(uintptr_t)h_src_set,
							   (u64)(uintptr_t)pinned_src, 0, 0);
				}
				gb_win64_call4_raw(vidpn_iface->pfn_release_source_mode_set,
						   (u64)(uintptr_t)h_vidpn,
						   (u64)(uintptr_t)h_src_set, 0, 0);
			}
			st = (NTSTATUS)gb_win64_call4_raw(vidpn_iface->pfn_acquire_target_mode_set,
							  (u64)(uintptr_t)h_vidpn,
							  GB_WDDM_VIDPN_TARGET_ID,
							  (u64)(uintptr_t)&h_tgt_set,
							  (u64)(uintptr_t)&tgt_iface);
			if (NT_SUCCESS(st) && h_tgt_set && tgt_iface) {
				gb_win64_call4_raw(tgt_iface->pfn_acquire_pinned_mode_info,
						   (u64)(uintptr_t)h_tgt_set,
						   (u64)(uintptr_t)&pinned_tgt, 0, 0);
				if (pinned_tgt) {
					spin_lock_irqsave(&adp->lock, flags);
					if (pinned_tgt->signal.total_cx)
						adp->cur_htotal = pinned_tgt->signal.total_cx;
					if (pinned_tgt->signal.total_cy)
						adp->cur_vtotal = pinned_tgt->signal.total_cy;
					spin_unlock_irqrestore(&adp->lock, flags);
					gb_win64_call4_raw(tgt_iface->pfn_release_mode_info,
							   (u64)(uintptr_t)h_tgt_set,
							   (u64)(uintptr_t)pinned_tgt, 0, 0);
				}
				gb_win64_call4_raw(vidpn_iface->pfn_release_target_mode_set,
						   (u64)(uintptr_t)h_vidpn,
						   (u64)(uintptr_t)h_tgt_set, 0, 0);
			}
		}
	}

	gb_screen_resize(READ_ONCE(adp->cur_width), READ_ONCE(adp->cur_height));
	gb_wddm_scanout_present(adp, NULL);
	pr_info("glassbone: gbwddm: CommitVidPn(src=%u primary=%px) -> %ux%u fmt=%u\n",
		src_id, h_primary, READ_ONCE(adp->cur_width),
		READ_ONCE(adp->cur_height), READ_ONCE(adp->cur_format));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_update_active_vidpn_present_path(PVOID miniport_ctx, PVOID arg_ptr)
{
	const struct gb_d3dkmdt_vidpn_present_path *p = arg_ptr;

	(void)miniport_ctx;
	if (!p)
		return STATUS_INVALID_PARAMETER;
	if (gb_wddm_trace_take())
		pr_info("glassbone[wddm]: UpdateActiveVidPnPresentPath src=%u tgt=0x%x sc=%u rot=%u gamma=%u -> 0x0\n",
			p->vidpn_source_id, p->vidpn_target_id, p->scaling,
			p->rotation, p->gamma_type);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_set_vidpn_source_address(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	unsigned long flags;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	if (*(u32 *)(arg + 0x00) != GB_WDDM_VIDPN_SOURCE_ID) {
		if (gb_wddm_trace_take())
			pr_info("glassbone[wddm]: SetVidPnSourceAddress bad src=%u\n",
				*(u32 *)(arg + 0x00));
		return STATUS_INVALID_PARAMETER;
	}

	spin_lock_irqsave(&adp->lock, flags);
	adp->primary_segment = *(u32 *)(arg + 0x04);
	WRITE_ONCE(adp->primary_addr, *(u64 *)(arg + 0x08));
	adp->primary_alloc = *(PVOID *)(arg + 0x10);
	spin_unlock_irqrestore(&adp->lock, flags);
	gb_wddm_scanout_present(adp, NULL);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_set_vidpn_source_visibility(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	if (*(u32 *)(arg + 0x00) != GB_WDDM_VIDPN_SOURCE_ID)
		return STATUS_INVALID_PARAMETER;
	if (arg[0x04])
		gb_wddm_scanout_present(adp, NULL);
	if (gb_wddm_trace_take())
		pr_info("glassbone[wddm]: SetVidPnSourceVisibility src=%u vis=%u\n",
			*(u32 *)(arg + 0x00), (u32)arg[0x04]);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_query_vidpn_hw_capability(PVOID miniport_ctx, PVOID arg_ptr)
{
	u8 *arg = arg_ptr;

	(void)miniport_ctx;
	if (!arg)
		return STATUS_INVALID_PARAMETER;
	/* DXGKARG_QUERYVIDPNHWCAPABILITY: +0x10 VidPnHWCaps (DriverScaling = bit 1). */
	*(u32 *)(arg + 0x10) = 0x00000002U;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_get_scan_line(PVOID miniport_ctx, PVOID arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = arg_ptr;
	u32 vtotal, vactive, line;
	u64 phase_ns;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	if (*(u32 *)(arg + 0x00) != GB_WDDM_VIDPN_TARGET_ID)
		return STATUS_INVALID_PARAMETER;

	vtotal = READ_ONCE(adp->cur_vtotal);
	vactive = READ_ONCE(adp->cur_height);
	if (!vtotal)
		vtotal = 750U;
	if (!vactive || vactive > vtotal)
		vactive = 720U;

	phase_ns = ktime_get_ns() % GB_WDDM_VSYNC_PERIOD_NS;
	line = (u32)div64_u64(phase_ns * (u64)vtotal, GB_WDDM_VSYNC_PERIOD_NS);
	if (line >= vactive) {
		arg[0x04] = 1U; /* InVerticalBlank = TRUE */
		*(u32 *)(arg + 0x08) = 0U;
	} else {
		arg[0x04] = 0U; /* InVerticalBlank = FALSE */
		*(u32 *)(arg + 0x08) = line;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_control_interrupt(PVOID miniport_ctx, ULONG irq_type, BOOLEAN enable)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	if (!adp)
		return STATUS_INVALID_PARAMETER;
	if (irq_type == DXGK_INTERRUPT_CRTC_VSYNC) {
		if (enable && READ_ONCE(adp->started)) {
			WRITE_ONCE(adp->vsync_enabled, true);
			hrtimer_start(&adp->vsync_timer,
				      ns_to_ktime(GB_WDDM_VSYNC_PERIOD_NS),
				      HRTIMER_MODE_REL);
		} else {
			WRITE_ONCE(adp->vsync_enabled, false);
			hrtimer_try_to_cancel(&adp->vsync_timer);
		}
		pr_info_ratelimited("glassbone: gbwddm: ControlInterrupt(CRTC_VSYNC, enable=%u)\n",
				    (u32)enable);
		return STATUS_SUCCESS;
	}
	return STATUS_NOT_IMPLEMENTED;
}

static NTSTATUS NTAPI gb_ddi_stop_device_release_post(PVOID miniport_ctx, ULONG target_id,
						      PVOID display_info_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *di = display_info_ptr;
	u32 w = adp ? READ_ONCE(adp->cur_width) : 1280U;
	u32 h = adp ? READ_ONCE(adp->cur_height) : 720U;

	(void)target_id;
	gb_ddi_stop_device(miniport_ctx);
	if (di) {
		memset(di, 0, 0x20);
		*(u32 *)(di + 0x00) = w;
		*(u32 *)(di + 0x04) = h;
		*(u32 *)(di + 0x08) = w * 4U;
		*(u32 *)(di + 0x0c) = 21U; /* D3DDDIFMT_A8R8G8B8 */
		*(u64 *)(di + 0x10) = adp ? READ_ONCE(adp->primary_addr) : 0ULL;
		*(u32 *)(di + 0x18) = GB_WDDM_VIDPN_TARGET_ID;
		*(u32 *)(di + 0x1c) = GB_WDDM_VIDPN_TARGET_ID;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_system_display_enable(PVOID miniport_ctx, ULONG target_id,
						   PVOID flags, PULONG width, PULONG height,
						   PULONG color_fmt)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	(void)target_id;
	(void)flags;
	if (width)
		*width = adp ? READ_ONCE(adp->cur_width) : 1280U;
	if (height)
		*height = adp ? READ_ONCE(adp->cur_height) : 720U;
	if (color_fmt)
		*color_fmt = 21U; /* D3DDDIFMT_A8R8G8B8 */
	return STATUS_SUCCESS;
}

static void NTAPI gb_ddi_system_display_write(PVOID miniport_ctx, PVOID source,
					      ULONG src_w, ULONG src_h, ULONG src_stride,
					      ULONG pos_x, ULONG pos_y)
{
	(void)miniport_ctx; (void)source; (void)src_w; (void)src_h;
	(void)src_stride; (void)pos_x; (void)pos_y;
}

/* ---------------- Registration & PnP Bring-Up with dxgkrnl.sys ---------------- */

/* dxgkrnl hands out its start function for display drivers. */
static NTSTATUS gb_wddm_query_dxgk_init(PDEVICE_OBJECT dxgkrnl, void **out_fn)
{
	static const ULONG codes[] = { IOCTL_VIDEO_DDI_INITIALIZE_V2, IOCTL_VIDEO_DDI_INITIALIZE };
	NTSTATUS st = STATUS_NOT_SUPPORTED;
	size_t i;

	*out_fn = NULL;
	for (i = 0; i < ARRAY_SIZE(codes); i++) {
		PIRP irp = gb_nt_alloc_irp((CCHAR)(dxgkrnl->StackSize + 1));
		PIO_STACK_LOCATION sl;

		if (!irp)
			return STATUS_INSUFFICIENT_RESOURCES;
		irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
		irp->UserBuffer = out_fn;
		irp->AssociatedIrp.SystemBuffer = out_fn;
		sl = irp->Tail.CurrentStackLocation - 1;
		sl->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
		sl->Parameters.DeviceIoControl.IoControlCode = codes[i];
		sl->Parameters.DeviceIoControl.OutputBufferLength = sizeof(*out_fn);
		st = gb_nt_call_driver_and_wait(dxgkrnl, irp);
		gb_nt_free_irp(irp);
		if (NT_SUCCESS(st) && *out_fn)
			return STATUS_SUCCESS;
		if (st != STATUS_INVALID_DEVICE_REQUEST)
			return st;
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS gb_wddm_send_pnp_start(PDEVICE_OBJECT top)
{
	PIRP irp = gb_nt_alloc_irp((CCHAR)(top->StackSize + 1));
	PIO_STACK_LOCATION sl;
	NTSTATUS st;

	if (!irp)
		return STATUS_INSUFFICIENT_RESOURCES;
	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	sl = irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = IRP_MJ_PNP;
	sl->MinorFunction = IRP_MN_START_DEVICE;
	st = gb_nt_call_driver_and_wait(top, irp);
	gb_nt_free_irp(irp);
	return st;
}

/* Windows looks at the driver's file and at its image: who made it, and which version it is. gbctl makes the file. */
static const char gb_wddm_image[] = "\\SystemRoot\\System32\\drivers\\gbwddm.sys";

static int gb_wddm_read_own_image(u8 *out, u32 size)
{
	struct file *f = gb_file_open_for_kernel(gb_wddm_image);
	struct gb_pe_image image;
	loff_t at = 0;
	ssize_t bytes;
	u8 *raw;
	int rc;

	if (IS_ERR(f))
		return PTR_ERR(f);
	raw = kmalloc(size, GFP_KERNEL);
	bytes = raw ? kernel_read(f, raw, size, &at) : -ENOMEM;
	filp_close(f, NULL);
	rc = bytes < 0 ? (int)bytes : gb_pe_validate(raw, bytes, &image);
	if (!rc)
		rc = image.size_of_image > size ? -EFBIG : gb_pe_map_sections(raw, bytes, out, image.size_of_image);
	kfree(raw);
	return rc;
}

static int gb_wddm_start_gpu(void)
{
	PDEVICE_OBJECT dxgkrnl, top;
	void *pfn_dxgk_init = NULL;
	u8 *init_data;
	NTSTATUS st;
	int n, i, rc;

	mutex_lock(&gb_wddm_mutex);
	if (gb_wddm_registered) {
		mutex_unlock(&gb_wddm_mutex);
		return 0;
	}

	dxgkrnl = gb_host_find_device_object("\\Device\\DxgKrnl");
	if (!dxgkrnl) {
		pr_warn("glassbone: gbwddm: \\Device\\DxgKrnl not loaded yet\n");
		mutex_unlock(&gb_wddm_mutex);
		return -ENODEV;
	}

	st = gb_wddm_query_dxgk_init(dxgkrnl, &pfn_dxgk_init);
	if (!NT_SUCCESS(st) || !pfn_dxgk_init) {
		pr_err("glassbone: gbwddm: IOCTL_VIDEO_DDI_INITIALIZE failed (0x%08x)\n", (u32)st);
		mutex_unlock(&gb_wddm_mutex);
		return -EIO;
	}

	gb_wddm_drv = kzalloc(sizeof(*gb_wddm_drv), GFP_KERNEL);
	gb_wddm_drv_ext = kzalloc(sizeof(*gb_wddm_drv_ext), GFP_KERNEL);
	gb_wddm_drv_sec = kzalloc(0x100, GFP_KERNEL);
	gb_wddm_sys_img = kzalloc(0x4000, GFP_KERNEL);
	gb_wddm_bus_drv = kzalloc(sizeof(*gb_wddm_bus_drv), GFP_KERNEL);
	gb_wddm_pdo = kzalloc(sizeof(*gb_wddm_pdo), GFP_KERNEL);
	gb_wddm_pdo_ext = kzalloc(sizeof(*gb_wddm_pdo_ext), GFP_KERNEL);
	init_data = kzalloc(GB_WDDM_INIT_DATA_BYTES, GFP_KERNEL);
	if (!gb_wddm_drv || !gb_wddm_drv_ext || !gb_wddm_drv_sec || !gb_wddm_sys_img ||
	    !gb_wddm_bus_drv || !gb_wddm_pdo || !gb_wddm_pdo_ext || !init_data) {
		kfree(init_data);
		goto err_free;
	}

	gb_wddm_second = gb_wddm_drivers_there();
	if (gb_wddm_second && !NT_SUCCESS(gb_wddm_mmu_start())) {
		kfree(init_data);
		goto err_free;
	}
	rc = gb_wddm_read_own_image(gb_wddm_sys_img, 0x4000);
	if (rc) {
		pr_err("glassbone: gbwddm: no %s (%d), gbctl boot puts it there\n", gb_wddm_image, rc);
		kfree(init_data);
		goto err_free;
	}

	n = gb_ascii_to_utf16("\\Driver\\gbwddm", gb_wddm_drv_name_buf,
			      ARRAY_SIZE(gb_wddm_drv_name_buf) - 1);
	gb_wddm_drv_name_buf[n] = 0;

	gb_wddm_drv->Type = 4;
	gb_wddm_drv->Size = sizeof(*gb_wddm_drv);
	gb_wddm_drv->DriverStart = gb_wddm_sys_img;
	gb_wddm_drv->DriverSize = 0x4000U;
	gb_wddm_drv->DriverSection = gb_wddm_drv_sec;
	gb_wddm_drv->DriverExtension = gb_wddm_drv_ext;
	gb_wddm_drv->DriverName.Buffer = gb_wddm_drv_name_buf;
	gb_wddm_drv->DriverName.Length = (USHORT)(n * sizeof(WCHAR));
	gb_wddm_drv->DriverName.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	gb_wddm_drv_ext->DriverObject = gb_wddm_drv;

	n = gb_ascii_to_utf16("gbwddm", gb_wddm_svc_name_buf,
			      ARRAY_SIZE(gb_wddm_svc_name_buf) - 1);
	gb_wddm_svc_name_buf[n] = 0;
	gb_wddm_drv_ext->ServiceKeyName.Buffer = gb_wddm_svc_name_buf;
	gb_wddm_drv_ext->ServiceKeyName.Length = (USHORT)(n * sizeof(WCHAR));
	gb_wddm_drv_ext->ServiceKeyName.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

	/* Populate x64 KLDR_DATA_TABLE_ENTRY for DriverObject->DriverSection:
	 * +0x00 InLoadOrderLinks, +0x30 DllBase, +0x38 EntryPoint, +0x40 SizeOfImage,
	 * +0x48 FullDllName, +0x58 BaseDllName, +0x6C LoadCount. */
	*(PVOID *)(gb_wddm_drv_sec + 0x00) = gb_wddm_drv_sec;
	*(PVOID *)(gb_wddm_drv_sec + 0x08) = gb_wddm_drv_sec;
	*(PVOID *)(gb_wddm_drv_sec + 0x30) = gb_wddm_sys_img;
	*(PVOID *)(gb_wddm_drv_sec + 0x38) = gb_wddm_sys_img + 0x1080;
	*(u32 *)(gb_wddm_drv_sec + 0x40) = 0x4000U;
	n = gb_ascii_to_utf16("\\SystemRoot\\System32\\drivers\\gbwddm.sys",
			      gb_wddm_full_dll_buf, ARRAY_SIZE(gb_wddm_full_dll_buf) - 1);
	gb_wddm_full_dll_buf[n] = 0;
	{
		UNICODE_STRING *full_u = (UNICODE_STRING *)(gb_wddm_drv_sec + 0x48);
		UNICODE_STRING *base_u = (UNICODE_STRING *)(gb_wddm_drv_sec + 0x58);

		full_u->Buffer = gb_wddm_full_dll_buf;
		full_u->Length = (USHORT)(n * sizeof(WCHAR));
		full_u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

		n = gb_ascii_to_utf16("gbwddm.sys", gb_wddm_base_dll_buf,
				      ARRAY_SIZE(gb_wddm_base_dll_buf) - 1);
		gb_wddm_base_dll_buf[n] = 0;
		base_u->Buffer = gb_wddm_base_dll_buf;
		base_u->Length = (USHORT)(n * sizeof(WCHAR));
		base_u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	}
	*(u16 *)(gb_wddm_drv_sec + 0x6C) = 1U;

	n = gb_ascii_to_utf16("\\Registry\\Machine\\System\\CurrentControlSet\\Services\\gbwddm",
			      gb_wddm_reg_buf, ARRAY_SIZE(gb_wddm_reg_buf) - 1);
	gb_wddm_reg_buf[n] = 0;
	gb_wddm_reg_path.Buffer = gb_wddm_reg_buf;
	gb_wddm_reg_path.Length = (USHORT)(n * sizeof(WCHAR));
	gb_wddm_reg_path.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));

	/* Build PCI bus PDO for VirtIO 1.0 GPU (1AF4:1050) */
	gb_wddm_bus_drv->Type = 4;
	gb_wddm_bus_drv->Size = sizeof(*gb_wddm_bus_drv);
	for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
		gb_wddm_bus_drv->MajorFunction[i] = gb_wddm_pdo_dispatch_ok;
	gb_wddm_bus_drv->MajorFunction[IRP_MJ_PNP] = gb_wddm_pdo_dispatch_pnp;

	gb_wddm_pdo_ext->Type = 13;
	gb_wddm_pdo_ext->Size = sizeof(*gb_wddm_pdo_ext);
	gb_wddm_pdo_ext->DeviceObject = gb_wddm_pdo;

	gb_wddm_pdo->Type = 3;
	gb_wddm_pdo->Size = sizeof(*gb_wddm_pdo);
	gb_wddm_pdo->ReferenceCount = 1;
	gb_wddm_pdo->DriverObject = gb_wddm_bus_drv;
	gb_wddm_pdo->DeviceType = 0x22; /* FILE_DEVICE_UNKNOWN */
	gb_wddm_pdo->StackSize = 1;
	gb_wddm_pdo->Flags = DO_BUS_ENUMERATED_DEVICE | DO_POWER_PAGABLE;
	gb_wddm_pdo->DeviceObjectExtension = gb_wddm_pdo_ext;

	/* Seed driver registry key BEFORE AddDevice/StartDevice so dxgkrnl reads UMD name */
	gb_wddm_seed_driver_key(gb_wddm_pdo);

	/* DRIVER_INITIALIZATION_DATA */
	*(u32 *)(init_data + 0x00) = gb_wddm_second ? DXGKDDI_INTERFACE_VERSION_WDDM2_0 : DXGKDDI_INTERFACE_VERSION_WDDM1_3;
	if (gb_wddm_second)
		gb_wddm_mmu_functions(init_data);
	*(PVOID *)(init_data + 0x08) = gb_ddi_add_device;
	*(PVOID *)(init_data + 0x10) = gb_ddi_start_device;
	*(PVOID *)(init_data + 0x18) = gb_ddi_stop_device;
	*(PVOID *)(init_data + 0x20) = gb_ddi_remove_device;
	*(PVOID *)(init_data + 0x28) = gb_ddi_return_not_supported; /* DispatchIoRequest */
	*(PVOID *)(init_data + 0x30) = gb_ddi_interrupt_routine;
	*(PVOID *)(init_data + 0x38) = gb_ddi_dpc_routine;
	*(PVOID *)(init_data + 0x40) = gb_ddi_query_child_relations;     /* QueryChildRelations */
	*(PVOID *)(init_data + 0x48) = gb_ddi_query_child_status;        /* QueryChildStatus */
	*(PVOID *)(init_data + 0x50) = gb_ddi_query_device_descriptor;   /* QueryDeviceDescriptor */
	*(PVOID *)(init_data + 0x58) = gb_ddi_return_success;       /* SetPowerState */
	*(PVOID *)(init_data + 0x60) = gb_ddi_return_success;       /* NotifyAcpiEvent */
	*(PVOID *)(init_data + 0x68) = gb_ddi_return_success;       /* ResetDevice */
	*(PVOID *)(init_data + 0x70) = gb_ddi_unload;
	*(PVOID *)(init_data + 0x78) = gb_ddi_return_not_supported; /* QueryInterface */
	*(PVOID *)(init_data + 0x80) = gb_ddi_control_etw_logging;
	*(PVOID *)(init_data + 0x88) = gb_ddi_query_adapter_info;
	*(PVOID *)(init_data + 0x90) = gb_ddi_create_device;
	*(PVOID *)(init_data + 0x98) = gb_ddi_create_allocation;
	*(PVOID *)(init_data + 0xA0) = gb_ddi_destroy_allocation;
	*(PVOID *)(init_data + 0xA8) = gb_ddi_describe_allocation;
	*(PVOID *)(init_data + 0xB0) = gb_ddi_get_std_alloc_data;
	*(PVOID *)(init_data + 0xC8) = gb_ddi_return_success;       /* Patch */
	*(PVOID *)(init_data + 0xD0) = gb_ddi_submit_command;
	*(PVOID *)(init_data + 0xD8) = gb_ddi_preempt_command;
	*(PVOID *)(init_data + 0xE0) = gb_ddi_build_paging_buffer;  /* BuildPagingBuffer */
	*(PVOID *)(init_data + 0xE8) = gb_ddi_return_success;       /* SetPalette */
	*(PVOID *)(init_data + 0xF0) = gb_ddi_set_pointer_position;
	*(PVOID *)(init_data + 0xF8) = gb_ddi_set_pointer_shape;
	*(PVOID *)(init_data + 0x100) = gb_ddi_return_success;      /* ResetFromTimeout */
	*(PVOID *)(init_data + 0x108) = gb_ddi_return_success;      /* RestartFromTimeout */
	*(PVOID *)(init_data + 0x110) = gb_ddi_escape;              /* Escape */
	*(PVOID *)(init_data + 0x118) = gb_ddi_return_success;      /* CollectDbgInfo */
	*(PVOID *)(init_data + 0x120) = gb_ddi_query_current_fence;
	*(PVOID *)(init_data + 0x128) = gb_ddi_is_supported_vidpn;          /* IsSupportedVidPn */
	*(PVOID *)(init_data + 0x130) = gb_ddi_recommend_functional_vidpn;  /* RecommendFunctionalVidPn */
	*(PVOID *)(init_data + 0x138) = gb_ddi_enum_vidpn_cofunc_modality;  /* EnumVidPnCofuncModality */
	*(PVOID *)(init_data + 0x140) = gb_ddi_set_vidpn_source_address;    /* SetVidPnSourceAddress */
	*(PVOID *)(init_data + 0x148) = gb_ddi_set_vidpn_source_visibility; /* SetVidPnSourceVisibility */
	*(PVOID *)(init_data + 0x150) = gb_ddi_commit_vidpn;                /* CommitVidPn */
	*(PVOID *)(init_data + 0x158) = gb_ddi_update_active_vidpn_present_path; /* UpdateActiveVidPnPresentPath */
	*(PVOID *)(init_data + 0x160) = gb_ddi_recommend_monitor_modes;     /* RecommendMonitorModes */
	*(PVOID *)(init_data + 0x168) = gb_ddi_recommend_vidpn_topology;    /* RecommendVidPnTopology */
	*(PVOID *)(init_data + 0x170) = gb_ddi_get_scan_line;               /* GetScanLine */
	*(PVOID *)(init_data + 0x178) = gb_ddi_return_success;              /* StopCapture */
	*(PVOID *)(init_data + 0x180) = gb_ddi_control_interrupt;           /* ControlInterrupt */
	*(PVOID *)(init_data + 0x190) = gb_ddi_destroy_device;
	*(PVOID *)(init_data + 0x198) = gb_ddi_open_allocation;
	*(PVOID *)(init_data + 0x1A0) = gb_ddi_close_allocation;
	*(PVOID *)(init_data + 0x1A8) = gb_ddi_render;              /* Render */
	*(PVOID *)(init_data + 0x1B0) = gb_ddi_present;             /* Present */
	*(PVOID *)(init_data + 0x1D0) = gb_ddi_create_context;
	*(PVOID *)(init_data + 0x1D8) = gb_ddi_destroy_context;
	/* WDDM 1.1/1.2/1.3 (0x4002) callbacks (dispmprt.h):
	 * +0x220 is DxgkDdiRenderKm (leave NULL for non-GDI-HW render adapter);
	 * +0x230 is DxgkDdiQueryVidPnHWCapability;
	 * +0x258 is DxgkDdiStopDeviceAndReleasePostDisplayOwnership (SupportNonVGA=1);
	 * +0x260 is DxgkDdiSystemDisplayEnable;
	 * +0x268 is DxgkDdiSystemDisplayWrite;
	 * +0x270 is DxgkDdiCancelCommand (mandatory for WDDM 1.2+);
	 * +0x278 is DxgkDdiGetChildContainerId;
	 * +0x290 is DxgkDdiNotifySurpriseRemoval;
	 * +0x298 is DxgkDdiGetNodeMetadata (mandatory for WDDM 1.3+);
	 * +0x2B8 is DxgkDdiCalibrateGpuClock (WDDM 1.3+). */
	*(PVOID *)(init_data + 0x230) = gb_ddi_query_vidpn_hw_capability;   /* QueryVidPnHWCapability */
	*(PVOID *)(init_data + 0x258) = gb_ddi_stop_device_release_post;    /* StopDeviceAndReleasePostDisplayOwnership */
	*(PVOID *)(init_data + 0x260) = gb_ddi_system_display_enable;       /* SystemDisplayEnable */
	*(PVOID *)(init_data + 0x268) = gb_ddi_system_display_write;        /* SystemDisplayWrite */
	*(PVOID *)(init_data + 0x270) = gb_ddi_return_success;              /* CancelCommand (WDDM 1.2) */
	*(PVOID *)(init_data + 0x278) = gb_ddi_get_child_container_id;      /* GetChildContainerId (WDDM 1.2) */
	*(PVOID *)(init_data + 0x290) = gb_ddi_return_success;              /* NotifySurpriseRemoval (WDDM 1.2) */
	*(PVOID *)(init_data + 0x298) = gb_ddi_get_node_metadata;           /* GetNodeMetadata (WDDM 1.3) */
	*(PVOID *)(init_data + 0x2B8) = gb_ddi_calibrate_gpu_clock;         /* CalibrateGpuClock (WDDM 1.3) */

	{
		KPROCESSOR_MODE prev_mode = gb_ps_set_previous_mode(KernelMode);

		st = (NTSTATUS)gb_win64_call4_raw(pfn_dxgk_init,
						  (u64)(uintptr_t)gb_wddm_drv,
						  (u64)(uintptr_t)&gb_wddm_reg_path,
						  (u64)(uintptr_t)init_data, 0);
		gb_ps_set_previous_mode(prev_mode);
	}
	kfree(init_data);
	pr_info("glassbone: gbwddm: DxgkInitialize -> 0x%08x (AddDevice=%px)\n",
		(u32)st, gb_wddm_drv->DriverExtension->AddDevice);
	if (!NT_SUCCESS(st) || !gb_wddm_drv->DriverExtension->AddDevice)
		goto err_free;

	{
		KPROCESSOR_MODE prev_mode = gb_ps_set_previous_mode(KernelMode);

		st = (NTSTATUS)gb_win64_call4_raw((void *)gb_wddm_drv->DriverExtension->AddDevice,
						  (u64)(uintptr_t)gb_wddm_drv,
						  (u64)(uintptr_t)gb_wddm_pdo, 0, 0);
		gb_ps_set_previous_mode(prev_mode);
	}
	pr_info("glassbone: gbwddm: AddDevice -> 0x%08x (attached=%px)\n",
		(u32)st, gb_wddm_pdo->AttachedDevice);
	if (!NT_SUCCESS(st) || !gb_wddm_pdo->AttachedDevice)
		goto err_free;

	top = gb_wddm_pdo;
	while (top->AttachedDevice)
		top = top->AttachedDevice;

	{
		KPROCESSOR_MODE prev_mode = gb_ps_set_previous_mode(KernelMode);

		st = gb_wddm_send_pnp_start(top);
		gb_ps_set_previous_mode(prev_mode);
	}
	pr_info("glassbone: gbwddm: START_DEVICE -> 0x%08x\n", (u32)st);
	if (!NT_SUCCESS(st)) {
		/*
		 * AddDevice already attached an FDO to gb_wddm_pdo; keep the
		 * objects pinned until gb_wddm_exit() runs after dxgkrnl teardown.
		 */
		if (gb_wddm_cur_adapter) {
			WRITE_ONCE(gb_wddm_cur_adapter->started, false);
			gb_wddm_stop_vsync(gb_wddm_cur_adapter);
		}
		mutex_unlock(&gb_wddm_mutex);
		return -EIO;
	}

	gb_wddm_registered = true;
	mutex_unlock(&gb_wddm_mutex);
	return 0;

err_free:
	gb_wddm_free_adapter(gb_wddm_cur_adapter);
	gb_wddm_cur_adapter = NULL;
	kfree(gb_wddm_pdo_ext);
	gb_wddm_pdo_ext = NULL;
	kfree(gb_wddm_pdo);
	gb_wddm_pdo = NULL;
	kfree(gb_wddm_bus_drv);
	gb_wddm_bus_drv = NULL;
	kfree(gb_wddm_sys_img);
	gb_wddm_sys_img = NULL;
	kfree(gb_wddm_drv_sec);
	gb_wddm_drv_sec = NULL;
	kfree(gb_wddm_drv_ext);
	gb_wddm_drv_ext = NULL;
	kfree(gb_wddm_drv);
	gb_wddm_drv = NULL;
	gb_wddm_mmu_stop();
	mutex_unlock(&gb_wddm_mutex);
	return -EIO;
}

static void gb_wddm_start_gpu_run(void *rc)
{
	*(int *)rc = gb_wddm_start_gpu();
}

int gb_wddm_register_gpu(void)
{
	int rc = 0;

	gb_on_system_worker(gb_wddm_start_gpu_run, &rc);
	return rc;
}

/* DXGK_CHILD_STATUS of a connector, with room for what newer versions put behind it */
struct gb_wddm_child_status {
	u32 type, child;
	u8 connected, more[23];
};

#define GB_WDDM_STATUS_CONNECTION 1U

/* The old monitor is gone, the new one is there. Windows reads its description then, and asks for the modes. */
static void gb_wddm_plug(void *arg)
{
	struct gb_wddm_adapter *adp = arg;
	struct gb_wddm_child_status status = { .type = GB_WDDM_STATUS_CONNECTION, .child = GB_WDDM_VIDPN_TARGET_ID };
	NTSTATUS out, in;

	out = (NTSTATUS)gb_win64_call4_raw(adp->pfn_child_status, (u64)(uintptr_t)adp->dxgk_device_handle, (u64)(uintptr_t)&status, 0, 0);
	status.connected = 1;
	in = (NTSTATUS)gb_win64_call4_raw(adp->pfn_child_status, (u64)(uintptr_t)adp->dxgk_device_handle, (u64)(uintptr_t)&status, 0, 0);
	pr_info("glassbone: gbwddm: the monitor is another one: %08x, %08x\n", (u32)out, (u32)in);
}

u32 gb_wddm_monitor_dpi(void)
{
	return atomic64_read(&gb_wddm_monitor) >> 32;
}

void gb_wddm_connect_monitor(u32 width, u32 height, u32 dpi)
{
	const u64 size = GB_WDDM_MONITOR(clamp(width, GB_SCREEN_MIN_WIDTH, GB_SCREEN_MAX_WIDTH) & ~1U,
					 clamp(height, GB_SCREEN_MIN_HEIGHT, GB_SCREEN_MAX_HEIGHT),
					 clamp(dpi ?: GB_SCREEN_USUAL_DPI, GB_SCREEN_USUAL_DPI, GB_SCREEN_MAX_DPI));

	if (atomic64_xchg(&gb_wddm_monitor, size) == size)
		return;
	mutex_lock(&gb_wddm_mutex);
	if (gb_wddm_cur_adapter && READ_ONCE(gb_wddm_cur_adapter->started) && gb_wddm_cur_adapter->pfn_child_status)
		gb_on_system_worker(gb_wddm_plug, gb_wddm_cur_adapter);
	mutex_unlock(&gb_wddm_mutex);
}

void gb_wddm_quiesce(void)
{
	mutex_lock(&gb_wddm_mutex);
	if (gb_wddm_cur_adapter) {
		WRITE_ONCE(gb_wddm_cur_adapter->started, false);
		gb_wddm_stop_vsync(gb_wddm_cur_adapter);
	}
	mutex_unlock(&gb_wddm_mutex);
}

void gb_wddm_exit(void)
{
	mutex_lock(&gb_wddm_mutex);
	gb_wddm_registered = false;
	if (gb_wddm_cur_adapter) {
		gb_wddm_cur_adapter->started = false;
		/* dxgkrnl teardown cleans up FDOs; free our structures cleanly after */
		gb_wddm_free_adapter(gb_wddm_cur_adapter);
		gb_wddm_cur_adapter = NULL;
	}
	kfree(gb_wddm_pdo_ext);
	gb_wddm_pdo_ext = NULL;
	kfree(gb_wddm_pdo);
	gb_wddm_pdo = NULL;
	kfree(gb_wddm_bus_drv);
	gb_wddm_bus_drv = NULL;
	kfree(gb_wddm_sys_img);
	gb_wddm_sys_img = NULL;
	kfree(gb_wddm_drv_sec);
	gb_wddm_drv_sec = NULL;
	kfree(gb_wddm_drv_ext);
	gb_wddm_drv_ext = NULL;
	kfree(gb_wddm_drv);
	gb_wddm_drv = NULL;
	gb_wddm_mmu_stop();
	mutex_unlock(&gb_wddm_mutex);
}
