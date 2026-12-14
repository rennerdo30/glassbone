// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room Ring-0 WDDM 1.1 Hardware GPU Miniport Driver (\Driver\gbwddm).
 *
 * Registers with unmodified Microsoft dxgkrnl.sys via the standard WDK
 * IOCTL_VIDEO_DDI_INITIALIZE (0x23003F) handshake on \Device\DxgKrnl and
 * exposes a PCI hardware GPU adapter (VirtIO 1.0 GPU, 1AF4:1050) pointing
 * unmodified dxgi.dll + d3d11.dll to glassbone_umd64.dll (Mesa OpenGL 4.3).
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/atomic.h>

#include "nt_wddm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_cm.h"
#include "nt_ob.h"
#include "driver_host.h"

/* Standard WDK IOCTL on \Device\DxgKrnl returning pfnDxgkInitialize */
#define IOCTL_VIDEO_DDI_INITIALIZE          0x0023003FU
#define IOCTL_VIDEO_DDI_INITIALIZE_V2       0x00230047U

/* WDDM 1.2 (Windows 8+, supports RenderOnly + dxgmms1.sys) DDI version (dispmprt.h) */
#define DXGKDDI_INTERFACE_VERSION_WIN8      0x300EU
#define DXGKDDI_WDDMv1_2                    0x1200U

/* DXGK_QUERYADAPTERINFOTYPE (d3dkmddi.h) */
#define DXGKQAITYPE_UMDRIVERPRIVATE         0U
#define DXGKQAITYPE_DRIVERCAPS              1U
#define DXGKQAITYPE_QUERYSEGMENT            2U
#define DXGKQAITYPE_QUERYSEGMENT3           5U
#define DXGKQAITYPE_ADAPTERREGISTRYINFO     6U

/* DXGK_INTERRUPT_TYPE (d3dkmddi.h) */
#define DXGK_INTERRUPT_DMA_COMPLETED        1U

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

/* Exact WDK x64 DXGKRNL_INTERFACE offsets (verified vs BasicRender.sys):
 * +0x00 ULONG  Size
 * +0x04 ULONG  Version
 * +0x08 HANDLE DeviceHandle
 * +0x80 DXGKCB_NOTIFY_INTERRUPT DxgkCbNotifyInterrupt
 * +0x88 DXGKCB_QUEUE_DPC        DxgkCbQueueDpc
 */
#define DXGKRNL_IFACE_OFF_DEVICE_HANDLE    0x08U
#define DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT 0x80U
#define DXGKRNL_IFACE_OFF_QUEUE_DPC        0x88U

/* WDK x64 DXGKARGCB_NOTIFY_INTERRUPT_DATA (d3dkmddi.h) */
struct gb_dxgk_notify_interrupt {
	ULONG InterruptType;
	ULONG Pad;
	struct {
		ULONG SubmissionFenceId;
		ULONG NodeOrdinal;
		ULONG EngineOrdinal;
		ULONG Pad2;
	} DmaCompleted;
	u64   Reserved[4];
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
	PVOID                   pfn_queue_dpc;
	spinlock_t              lock;
	struct list_head        allocs;
	u32                     last_fence;
	u32                     next_alloc_id;
	bool                    started;
};

struct gb_wddm_device {
	struct gb_wddm_adapter *adapter;
	PVOID                   h_dxgk_device;
	u32                     id;
};

struct gb_wddm_context {
	struct gb_wddm_device  *dev;
	u32                     node_ordinal;
	u32                     engine_affinity;
};

#define GB_WDDM_ALLOC_MAGIC       0x4742414CU /* "GBAL" */
#define GB_WDDM_DMA_PRESENT_MAGIC 0x47425052U /* "GBPR" */

struct gb_wddm_alloc {
	struct list_head        link;
	struct gb_wddm_adapter *adapter;
	u32                     magic;
	u32                     id;
	u32                     kmt_handle;
	u32                     size;
	u32                     width;
	u32                     height;
	u32                     pitch;
	u32                     format;
	u8                     *kva;
	size_t                  kva_len;
};

struct gb_wddm_dma_present {
	u32                     magic;
	u32                     flags;
	struct gb_wddm_alloc   *src;
	struct gb_wddm_alloc   *dst;
	s32                     dst_l, dst_t, dst_r, dst_b;
	s32                     src_l, src_t, src_r, src_b;
};

static DEFINE_MUTEX(gb_wddm_mutex);
static bool gb_wddm_registered;
static DRIVER_OBJECT *gb_wddm_drv;
static DRIVER_EXTENSION *gb_wddm_drv_ext;
static DRIVER_OBJECT *gb_wddm_bus_drv;
static DEVICE_OBJECT *gb_wddm_pdo;
static DEVOBJ_EXTENSION *gb_wddm_pdo_ext;
static struct gb_wddm_adapter *gb_wddm_cur_adapter;
static WCHAR gb_wddm_reg_buf[128];
static UNICODE_STRING gb_wddm_reg_path;
static WCHAR gb_wddm_drv_name_buf[32];
static atomic_t gb_wddm_next_dev = ATOMIC_INIT(1);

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
	NTSTATUS st = STATUS_NOT_SUPPORTED;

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

/* ---------------- Registry Seeding (UserModeDriverName -> glassbone_umd64.dll) ---------------- */

static void gb_wddm_set_reg_sz(HANDLE key, const char *name, const char *val, ULONG reg_type)
{
	WCHAR wname[64];
	WCHAR wval[256];
	int nlen, vlen;

	nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);
	if (nlen <= 0)
		return;
	if (reg_type == 7U /* REG_MULTI_SZ */) {
		/* Repeat UMD DLL name 4 times (DX9, DX10, DX11, DX11.1+) + double NUL */
		int pos = 0, i;

		for (i = 0; i < 4; i++) {
			vlen = gb_ascii_to_utf16(val, wval + pos, ARRAY_SIZE(wval) - pos - 2);
			if (vlen <= 0)
				return;
			pos += vlen;
			wval[pos++] = 0;
		}
		wval[pos++] = 0;
		gb_cm_set_value(key, wname, (size_t)nlen, reg_type,
				(const u8 *)wval, (ULONG)(pos * sizeof(WCHAR)));
	} else {
		vlen = gb_ascii_to_utf16(val, wval, ARRAY_SIZE(wval) - 1);
		if (vlen < 0)
			return;
		wval[vlen] = 0;
		gb_cm_set_value(key, wname, (size_t)nlen, reg_type,
				(const u8 *)wval, (ULONG)((vlen + 1) * sizeof(WCHAR)));
	}
}

static void gb_wddm_set_reg_dword(HANDLE key, const char *name, u32 val)
{
	WCHAR wname[64];
	int nlen = gb_ascii_to_utf16(name, wname, ARRAY_SIZE(wname) - 1);

	if (nlen > 0)
		gb_cm_set_value(key, wname, (size_t)nlen, 4U /* REG_DWORD */,
				(const u8 *)&val, sizeof(val));
}

static void gb_wddm_seed_driver_key(PDEVICE_OBJECT pdo)
{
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

	/* Open the PDO's driver key (\Control\Class\{4d36e968-...}\000X) via kernel CM */
	st = gb_pnp_open_dev_reg_key(pdo, 2U /* PLUGPLAY_REGKEY_DRIVER */, &kh);
	if (!NT_SUCCESS(st) || !kh) {
		pr_warn("glassbone: gbwddm: failed to open driver key (0x%08x)\n", (u32)st);
		return;
	}

	gb_wddm_set_reg_sz(kh, "UserModeDriverName", "glassbone_umd64.dll", 7U);
	gb_wddm_set_reg_sz(kh, "UserModeDriverNameWow", "glassbone_umd32.dll", 7U);
	gb_wddm_set_reg_sz(kh, "InstalledDisplayDrivers", "glassbone_umd64", 7U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.AdapterString", "Glassbone VirtIO-GPU", 1U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.ChipType", "VirtIO 1.0 GPU (Mesa OpenGL 4.3)", 1U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.DacType", "Internal", 1U);
	gb_wddm_set_reg_sz(kh, "HardwareInformation.BiosString", "Glassbone WDDM 1.1", 1U);
	gb_wddm_set_reg_dword(kh, "HardwareInformation.MemorySize", 0x10000000U); /* 256 MiB */
	gb_wddm_set_reg_dword(kh, "FeatureScore", 0x000000D1U);
	gb_wddm_set_reg_dword(kh, "D3D11Support", 1U);
	gb_ob_close_handle(kh);
}

/* ---------------- Clean-Room WDDM 1.1 KMD Callbacks (ms_abi) ---------------- */

static NTSTATUS NTAPI gb_ddi_add_device(PDEVICE_OBJECT pdo, PVOID *miniport_ctx)
{
	struct gb_wddm_adapter *adp;

	if (!miniport_ctx)
		return STATUS_INVALID_PARAMETER;
	adp = kzalloc(sizeof(*adp), GFP_KERNEL);
	if (!adp)
		return STATUS_INSUFFICIENT_RESOURCES;

	spin_lock_init(&adp->lock);
	INIT_LIST_HEAD(&adp->allocs);
	adp->pdo = pdo;
	adp->next_alloc_id = 1;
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

	(void)dxgk_start_info;
	if (!adp || !iface)
		return STATUS_INVALID_PARAMETER;

	adp->dxgk_device_handle = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_DEVICE_HANDLE);
	adp->pfn_notify_interrupt = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT);
	adp->pfn_queue_dpc = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_QUEUE_DPC);
	adp->started = true;

	/* Render-only hardware GPU adapter (BasicDisplay.sys owns \\.\DISPLAY1) */
	if (num_vidpn_sources)
		*num_vidpn_sources = 0;
	if (num_children)
		*num_children = 0;

	pr_info("glassbone: gbwddm: DxgkDdiStartDevice(hDev=%px) -> STATUS_SUCCESS\n",
		adp->dxgk_device_handle);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_stop_device(PVOID miniport_ctx)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	pr_info("glassbone: gbwddm: DxgkDdiStopDevice(ctx=%px, caller=%px)\n",
		adp, __builtin_return_address(0));
	if (adp)
		adp->started = false;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_remove_device(PVOID miniport_ctx)
{
	struct gb_wddm_adapter *adp = miniport_ctx;

	if (adp) {
		if (gb_wddm_cur_adapter == adp)
			gb_wddm_cur_adapter = NULL;
		kfree(adp);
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
	(void)miniport_ctx;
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

static NTSTATUS NTAPI gb_ddi_query_adapter_info(PVOID miniport_ctx, PVOID p_query_ptr)
{
	u8 *q = p_query_ptr;
	ULONG type, out_sz;
	u8 *out;

	(void)miniport_ctx;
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
	out = *(u8 **)(q + 0x18);
	out_sz = *(ULONG *)(q + 0x20);

	if (type == DXGKQAITYPE_UMDRIVERPRIVATE) {
		if (out && out_sz >= 8) {
			memset(out, 0, out_sz);
			*(u32 *)(out + 0) = 0x5744444DU; /* "WDDM" */
			*(u32 *)(out + 4) = 0x00010001U; /* v1.1 */
		}
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_DRIVERCAPS) {
		if (!out || out_sz < 0x154)
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, out_sz);
		/* Exact WDK x64 DXGK_DRIVERCAPS layout (d3dkmddi.h):
		 * +0x00 PHYSICAL_ADDRESS HighestAcceptableAddress
		 * +0x08 UINT MaxAllocationListSlotId
		 * +0x10 SIZE_T ApertureSegmentCommitLimit
		 * +0x18 UINT MaxPointerWidth
		 * +0x1C UINT MaxPointerHeight
		 * +0x34 DXGK_PRESENTATIONCAPS PresentationCaps
		 * +0x3C DXGK_FLIPCAPS FlipCaps
		 * +0x40 DXGK_SCHEDULINGCAPS SchedulingCaps (bit 0 = MultiEngineAware)
		 * +0x44 DXGK_MEMORYMANAGEMENTCAPS MemoryManagementCaps
		 * +0x48 DXGK_GPUENGINETOPOLOGY GpuEngineTopology (NbAsymetricProcessingNodes)
		 * +0x150 DXGK_WDDMVERSION WDDMVersion
		 */
		*(u64 *)(out + 0x00) = ~0ULL;          /* HighestAcceptableAddress */
		*(u32 *)(out + 0x08) = 256U;           /* MaxAllocationListSlotId */
		*(u64 *)(out + 0x10) = 0x10000000ULL;  /* ApertureSegmentCommitLimit (256 MiB) */
		*(u32 *)(out + 0x18) = 64U;            /* MaxPointerWidth */
		*(u32 *)(out + 0x1C) = 64U;            /* MaxPointerHeight */
		*(u32 *)(out + 0x34) = 0x0000C003U;    /* PresentationCaps */
		*(u32 *)(out + 0x3C) = 0x00000002U;    /* FlipCaps */
		*(u32 *)(out + 0x40) = 0x00000001U;    /* SchedulingCaps: MultiEngineAware */
		*(u32 *)(out + 0x44) = 0x00000000U;    /* MemoryManagementCaps */
		*(u32 *)(out + 0x4C) = 1U;             /* GpuEngineTopology.NbAsymetricProcessingNodes (+0x4C on Win11 x64!) */
		*(u32 *)(out + 0x150) = DXGKDDI_WDDMv1_2;
		if (out_sz >= 0x158)
			*(u32 *)(out + 0x154) = 0x00000001U;
		pr_info("glassbone: gbwddm: QueryAdapterInfo(DRIVERCAPS, sz=0x%x) -> STATUS_SUCCESS\n",
			out_sz);
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_QUERYSEGMENT || type == DXGKQAITYPE_QUERYSEGMENT3) {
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

		if (!out || out_sz < 0x20)
			return STATUS_BUFFER_TOO_SMALL;
		segs = *(u8 **)(out + 0x08);
		if (!segs) {
			/* Pass 1: report 1 unified GPU memory segment (matches BasicRender.sys) */
			*(u32 *)(out + 0x00) = 1U;
			return STATUS_SUCCESS;
		}
		*(u32 *)(out + 0x00) = 1U;
		*(u32 *)(out + 0x10) = 1U;       /* PagingBufferSegmentId = seg 1 */
		*(u32 *)(out + 0x14) = 0x1000U;  /* 4 KiB paging buffer (matches BasicRender.sys) */
		*(u32 *)(out + 0x18) = 0x130U;   /* PagingBufferPrivateDataSize */

		if (type == DXGKQAITYPE_QUERYSEGMENT) {
			u8 *s0 = segs;

			memset(s0, 0, 0x38);
			*(u64 *)(s0 + 0x00) = 0xC0000000ULL;
			*(u64 *)(s0 + 0x08) = 0xFFFFFFFE00000000ULL;
			*(u64 *)(s0 + 0x10) = 0x40000000ULL; /* 1 GiB */
			*(u64 *)(s0 + 0x28) = 0x40000000ULL;
			*(u32 *)(s0 + 0x30) = 0x00000415U;
		} else {
			/* Exact WDK x64 DXGK_SEGMENTDESCRIPTOR3 (0x38 bytes, verified vs BasicRender.sys):
			 * +0x00 DXGK_SEGMENTFLAGS Flags (4B + 4B pad)
			 * +0x08 PHYSICAL_ADDRESS  BaseAddress
			 * +0x10 PHYSICAL_ADDRESS  CpuTranslatedAddress
			 * +0x18 SIZE_T            Size
			 * +0x20 UINT              NbOfBanks (4B + 4B pad)
			 * +0x28 SIZE_T           *pBankRangeTable
			 * +0x30 SIZE_T            CommitLimit
			 */
			u8 *s0 = segs;

			memset(s0, 0, 0x38);
			*(u32 *)(s0 + 0x00) = 0x00000415U;          /* CpuVisible | Aperture | CacheCoherent | PopulatedFromSystemMemory */
			*(u64 *)(s0 + 0x08) = 0xC0000000ULL;        /* BaseAddress */
			*(u64 *)(s0 + 0x10) = 0xFFFFFFFE00000000ULL;/* CpuTranslatedAddress */
			*(u64 *)(s0 + 0x18) = 0x40000000ULL;        /* Size (1 GiB) */
			*(u64 *)(s0 + 0x30) = 0x40000000ULL;        /* CommitLimit (1 GiB) */
		}
		pr_info("glassbone: gbwddm: QueryAdapterInfo(QUERYSEGMENT type=%u out_sz=0x%x) -> 1 seg (1 GiB)\n",
			type, out_sz);
		return STATUS_SUCCESS;
	}

	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI gb_ddi_create_device(PVOID miniport_ctx, PVOID p_create_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	struct gb_wddm_device *dev;
	u8 *arg = p_create_ptr;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return STATUS_INSUFFICIENT_RESOURCES;
	dev->adapter = adp;
	dev->h_dxgk_device = *(PVOID *)(arg + 0x00);
	dev->id = (u32)atomic_inc_return(&gb_wddm_next_dev);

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
	kfree(h_device);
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
	*(u32 *)(info + 0x08) = 0x100U;   /* DmaBufferPrivateDataSize */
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

static NTSTATUS NTAPI gb_ddi_get_std_alloc_data(PVOID miniport_ctx, PVOID p_arg_ptr)
{
	u8 *arg = p_arg_ptr;
	u32 type;
	u32 *priv_sz, *res_sz;
	u8 *pdata;
	u32 *priv;
	u32 width = 0, height = 0, pitch = 0, size = 4096U;

	(void)miniport_ctx;
	if (!arg)
		return STATUS_INVALID_PARAMETER;
	/* DXGKARG_GETSTANDARDALLOCATIONDRIVERDATA (x64, verified vs BasicRender.sys):
	 * +0x00 UINT  Type (1=SharedPrimary, 2=Shadow, 3=Staging, 4=Gdi)
	 * +0x08 PVOID pCreate*Data
	 * +0x10 PVOID pAllocationPrivateDriverData
	 * +0x18 UINT  AllocationPrivateDriverDataSize
	 * +0x20 PVOID pResourcePrivateDriverData
	 * +0x28 UINT  ResourcePrivateDriverDataSize
	 */
	type = *(u32 *)(arg + 0x00);
	pdata = *(u8 **)(arg + 0x08);
	priv = *(u32 **)(arg + 0x10);
	priv_sz = (u32 *)(arg + 0x18);
	res_sz = (u32 *)(arg + 0x28);

	if (!priv) {
		*priv_sz = 32U;
		*res_sz = 16U;
		return STATUS_SUCCESS;
	}

	if (pdata) {
		width = *(u32 *)(pdata + 0x00);
		height = *(u32 *)(pdata + 0x04);
		if (width > 0 && width <= 16384U && height > 0 && height <= 16384U) {
			pitch = ALIGN(width * 4U, 4U);
			size = pitch * height;
			if (type == D3DKMDT_STANDARDALLOCATION_STAGINGSURFACE)
				*(u32 *)(pdata + 0x08) = pitch;
			else if (type == D3DKMDT_STANDARDALLOCATION_SHADOWSURFACE)
				*(u32 *)(pdata + 0x0C) = pitch;
		}
	}

	if (*priv_sz >= 32U) {
		memset(priv, 0, 32U);
		if (width > 0 && height > 0) {
			priv[0] = GB_WDDM_ALLOC_MAGIC;
			priv[1] = size;
			priv[2] = width;
			priv[3] = height;
			priv[4] = pitch;
		}
	}
	if (*(PVOID *)(arg + 0x20) && *res_sz >= 16U)
		memset(*(PVOID *)(arg + 0x20), 0, 16U);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_create_allocation(PVOID miniport_ctx, PVOID p_create_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_create_ptr;
	u32 num_allocs, i;
	u8 *alloc_infos;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	/* DXGKARG_CREATEALLOCATION (x64):
	 * +0x00 const VOID *pPrivateDriverData
	 * +0x08 UINT PrivateDriverDataSize
	 * +0x0C UINT NumAllocations
	 * +0x10 DXGK_ALLOCATIONINFO *pAllocationInfo
	 * +0x18 HANDLE hResource
	 * +0x20 DXGK_CREATEALLOCATIONFLAGS Flags
	 */
	num_allocs = *(u32 *)(arg + 0x0C);
	alloc_infos = *(u8 **)(arg + 0x10);
	if (!alloc_infos || num_allocs == 0 || num_allocs > 64)
		return STATUS_INVALID_PARAMETER;

	/* DXGK_ALLOCATIONINFO (WDDM 1.1/1.2 x64 = 0x58 bytes):
	 * +0x00 PVOID pPrivateDriverData
	 * +0x08 UINT  PrivateDriverDataSize
	 * +0x0C UINT  Alignment
	 * +0x10 SIZE_T Size
	 * +0x18 SIZE_T PitchAlignedSize
	 * +0x20 DXGK_SEGMENTBANKPREFERENCE HintedBank
	 * +0x24 DXGK_SEGMENTPREFERENCE PreferredSegment
	 * +0x28 UINT SupportedReadSegmentSet
	 * +0x2C UINT SupportedWriteSegmentSet
	 * +0x30 UINT EvictionSegmentSet
	 * +0x34 UINT MaximumRenamingListLength
	 * +0x38 HANDLE hAllocation (out)
	 * +0x40 DXGK_ALLOCATIONINFOFLAGS Flags
	 * +0x48 DXGK_ALLOCATIONUSAGEHINT *pAllocationUsageHint
	 * +0x50 UINT AllocationPriority
	 */
	for (i = 0; i < num_allocs; i++) {
		u8 *ai = alloc_infos + (size_t)i * 0x58;
		struct gb_wddm_alloc *al;
		u32 req_sz = 4096U;
		const u32 *priv = *(const u32 **)(ai + 0x00);
		u32 priv_sz = *(u32 *)(ai + 0x08);

		if (priv && priv_sz >= 16U && priv[0] == 0x4742414CU /* "GBAL" */ && priv[1] > 0)
			req_sz = ALIGN(priv[1], 4096U);
		al = kzalloc(sizeof(*al), GFP_KERNEL);
		if (!al)
			return STATUS_INSUFFICIENT_RESOURCES;
		al->adapter = adp;
		al->magic = GB_WDDM_ALLOC_MAGIC;
		al->id = ++adp->next_alloc_id;
		al->size = req_sz;
		if (priv && priv_sz >= 16U && priv[0] == GB_WDDM_ALLOC_MAGIC) {
			al->width = priv[2];
			al->height = priv[3];
			al->pitch = (priv_sz >= 20U && priv[4] >= priv[2] * 4U)
				    ? priv[4] : (priv[2] * 4U);
		}
		{
			unsigned long irqflags;

			spin_lock_irqsave(&adp->lock, irqflags);
			list_add_tail(&al->link, &adp->allocs);
			spin_unlock_irqrestore(&adp->lock, irqflags);
		}

		*(u32 *)(ai + 0x0C) = 4096U;   /* Alignment */
		*(u64 *)(ai + 0x10) = req_sz;  /* Size */
		*(u64 *)(ai + 0x18) = req_sz;  /* PitchAlignedSize */
		*(u32 *)(ai + 0x24) = 1U;      /* PreferredSegment = seg 1 */
		*(u32 *)(ai + 0x28) = 1U;      /* SupportedReadSegmentSet: seg 1 */
		*(u32 *)(ai + 0x2C) = 1U;      /* SupportedWriteSegmentSet: seg 1 */
		*(u32 *)(ai + 0x30) = 1U;      /* EvictionSegmentSet: seg 1 */
		*(PVOID *)(ai + 0x38) = al;    /* hAllocation */
		*(u32 *)(ai + 0x40) = 0x00000005U; /* CpuVisible | Cached */
		pr_info("glassbone: gbwddm: CreateAllocation(id=%u sz=%u %ux%u priv_sz=%u flags=0x%x)\n",
			al->id, req_sz, al->width, al->height, priv_sz, *(u32 *)(arg + 0x20));
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_destroy_allocation(PVOID miniport_ctx, PVOID p_destroy_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_destroy_ptr;
	u32 num, i;
	PVOID *list;

	if (!arg)
		return STATUS_INVALID_PARAMETER;
	num = *(u32 *)(arg + 0x00);
	list = *(PVOID **)(arg + 0x08);
	if (list && num <= 64) {
		for (i = 0; i < num; i++) {
			struct gb_wddm_alloc *al = list[i];

			if (al && adp) {
				unsigned long irqflags;

				spin_lock_irqsave(&adp->lock, irqflags);
				list_del_init(&al->link);
				spin_unlock_irqrestore(&adp->lock, irqflags);
			}
			kfree(al);
		}
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_describe_allocation(PVOID miniport_ctx, PVOID p_desc_ptr)
{
	u8 *arg = p_desc_ptr;
	struct gb_wddm_alloc *al;

	(void)miniport_ctx;
	if (!arg)
		return STATUS_INVALID_PARAMETER;
	al = *(struct gb_wddm_alloc **)(arg + 0x00);
	*(u32 *)(arg + 0x08) = (al && al->width) ? al->width : 640U;
	*(u32 *)(arg + 0x0C) = (al && al->height) ? al->height : 480U;
	*(u32 *)(arg + 0x10) = 21U; /* D3DDDIFMT_A8R8G8B8 */
	*(u32 *)(arg + 0x1C) = 60U; /* RefreshRate.Numerator */
	*(u32 *)(arg + 0x20) = 1U;  /* RefreshRate.Denominator */
	*(u32 *)(arg + 0x2C) = 1U;  /* D3DDDI_ROTATION_IDENTITY */
	pr_info("glassbone: gbwddm: DescribeAllocation(al=%px -> %ux%u)\n",
		al, *(u32 *)(arg + 0x08), *(u32 *)(arg + 0x0C));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_open_allocation(PVOID h_device, PVOID p_open_ptr)
{
	struct gb_wddm_device *dev = h_device;
	struct gb_wddm_adapter *adp = dev ? dev->adapter : gb_wddm_cur_adapter;
	u8 *arg = p_open_ptr;
	u32 num, i;
	u8 *infos;

	if (!arg)
		return STATUS_INVALID_PARAMETER;
	/* Exact WDK x64 DXGKARG_OPENALLOCATION:
	 * +0x00 UINT NumAllocations
	 * +0x08 DXGK_OPENALLOCATIONINFO *pOpenAllocation (0x20 bytes each):
	 *   +0x00 D3DKMT_HANDLE hAllocation
	 *   +0x08 const VOID *pPrivateDriverData
	 *   +0x10 UINT PrivateDriverDataSize
	 *   +0x18 HANDLE hDeviceSpecificAllocation (out)
	 */
	num = *(u32 *)(arg + 0x00);
	infos = *(u8 **)(arg + 0x08);
	if (infos && num <= 64 && adp) {
		unsigned long irqflags;

		spin_lock_irqsave(&adp->lock, irqflags);
		for (i = 0; i < num; i++) {
			u8 *oi = infos + (size_t)i * 0x20;
			u32 h_kmt = *(u32 *)(oi + 0x00);
			struct gb_wddm_alloc *found = NULL, *cur;

			list_for_each_entry(cur, &adp->allocs, link) {
				if (cur->kmt_handle == h_kmt) {
					found = cur;
					break;
				}
			}
			if (!found) {
				list_for_each_entry(cur, &adp->allocs, link) {
					if (cur->kmt_handle == 0) {
						cur->kmt_handle = h_kmt;
						found = cur;
						break;
					}
				}
			}
			*(PVOID *)(oi + 0x18) = found;
		}
		spin_unlock_irqrestore(&adp->lock, irqflags);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_close_allocation(PVOID h_device, PVOID p_close_ptr)
{
	(void)h_device;
	(void)p_close_ptr;
	return STATUS_SUCCESS;
}

static void gb_wddm_exec_present(const struct gb_wddm_dma_present *cmd)
{
	struct gb_wddm_alloc *src = cmd->src;
	struct gb_wddm_alloc *dst = cmd->dst;
	s32 sx, sy, dx, dy, sw, sh, dw, dh;
	u32 copy_w, copy_h, row, src_pitch, dst_pitch;

	if (!src || !dst || !src->kva || !dst->kva)
		return;
	if (src->magic != GB_WDDM_ALLOC_MAGIC || dst->magic != GB_WDDM_ALLOC_MAGIC)
		return;
	if (src->width == 0 || src->height == 0 || dst->width == 0 || dst->height == 0)
		return;

	sx = max_t(s32, cmd->src_l, 0);
	sy = max_t(s32, cmd->src_t, 0);
	dx = max_t(s32, cmd->dst_l, 0);
	dy = max_t(s32, cmd->dst_t, 0);
	sw = (cmd->src_r > sx) ? (cmd->src_r - sx) : (s32)src->width;
	sh = (cmd->src_b > sy) ? (cmd->src_b - sy) : (s32)src->height;
	dw = (cmd->dst_r > dx) ? (cmd->dst_r - dx) : (s32)dst->width;
	dh = (cmd->dst_b > dy) ? (cmd->dst_b - dy) : (s32)dst->height;

	if ((u32)sx >= src->width || (u32)sy >= src->height ||
	    (u32)dx >= dst->width || (u32)dy >= dst->height)
		return;

	copy_w = min_t(u32, (u32)min(sw, dw),
		       min_t(u32, src->width - (u32)sx, dst->width - (u32)dx));
	copy_h = min_t(u32, (u32)min(sh, dh),
		       min_t(u32, src->height - (u32)sy, dst->height - (u32)dy));
	src_pitch = src->pitch ? src->pitch : (src->width * 4U);
	dst_pitch = dst->pitch ? dst->pitch : (dst->width * 4U);

	for (row = 0; row < copy_h; row++) {
		size_t soff = (size_t)((u32)sy + row) * src_pitch + (size_t)sx * 4U;
		size_t doff = (size_t)((u32)dy + row) * dst_pitch + (size_t)dx * 4U;
		size_t bytes = (size_t)copy_w * 4U;
		size_t smax = min_t(size_t, src->size, src->kva_len);
		size_t dmax = min_t(size_t, dst->size, dst->kva_len);

		if (soff + bytes <= smax && doff + bytes <= dmax)
			memcpy(dst->kva + doff, src->kva + soff, bytes);
	}
}

static NTSTATUS NTAPI gb_ddi_present(PVOID h_context, PVOID p_present_ptr)
{
	u8 *arg = p_present_ptr;
	u8 *alloc_list;
	size_t stride;
	struct gb_wddm_alloc *src = NULL, *dst = NULL;
	struct gb_wddm_dma_present *priv;
	u32 priv_sz;
	u8 *dma;
	u32 dma_sz;

	(void)h_context;
	if (!arg)
		return STATUS_INVALID_PARAMETER;

	/* Exact WDK x64 DXGKARG_PRESENT offsets (verified vs BasicRender.sys):
	 * +0x00 PVOID pDmaBuffer (in/out), +0x08 UINT DmaSize
	 * +0x10 PVOID pDmaBufferPrivateData, +0x18 UINT DmaBufferPrivateDataSize
	 * +0x20 DXGK_ALLOCATIONLIST *pAllocationList
	 * +0x28 D3DDDI_PATCHLOCATIONLIST *pPatchLocationListOut (non-NULL -> stride 0x18)
	 * +0x3C RECT DstRect, +0x4C RECT SrcRect, +0x5C UINT SubRectCnt, +0x6C Flags
	 * Index 1 = DXGK_PRESENT_SOURCE_INDEX, Index 2 = DXGK_PRESENT_DESTINATION_INDEX
	 */
	alloc_list = *(u8 **)(arg + 0x20);
	stride = (*(PVOID *)(arg + 0x28)) ? 0x18U : 0x20U;
	if (alloc_list) {
		struct gb_wddm_alloc *a1 = *(struct gb_wddm_alloc **)(alloc_list + 1U * stride);
		struct gb_wddm_alloc *a2 = *(struct gb_wddm_alloc **)(alloc_list + 2U * stride);

		if (a1 && !IS_ERR(a1) && ((unsigned long)a1 >= PAGE_OFFSET) &&
		    a1->magic == GB_WDDM_ALLOC_MAGIC)
			src = a1;
		if (a2 && !IS_ERR(a2) && ((unsigned long)a2 >= PAGE_OFFSET) &&
		    a2->magic == GB_WDDM_ALLOC_MAGIC)
			dst = a2;
	}

	priv = *(struct gb_wddm_dma_present **)(arg + 0x10);
	priv_sz = *(u32 *)(arg + 0x18);
	if (priv && priv_sz >= sizeof(*priv) && src && dst) {
		priv->magic = GB_WDDM_DMA_PRESENT_MAGIC;
		priv->flags = *(u32 *)(arg + 0x6C);
		priv->src = src;
		priv->dst = dst;
		priv->dst_l = *(s32 *)(arg + 0x3C);
		priv->dst_t = *(s32 *)(arg + 0x40);
		priv->dst_r = *(s32 *)(arg + 0x44);
		priv->dst_b = *(s32 *)(arg + 0x48);
		priv->src_l = *(s32 *)(arg + 0x4C);
		priv->src_t = *(s32 *)(arg + 0x50);
		priv->src_r = *(s32 *)(arg + 0x54);
		priv->src_b = *(s32 *)(arg + 0x58);
		dma = *(u8 **)(arg + 0x00);
		dma_sz = *(u32 *)(arg + 0x08);
		if (dma && dma_sz >= 16U) {
			u8 *patch = *(u8 **)(arg + 0x28);
			u32 patch_cnt = *(u32 *)(arg + 0x30);

			memset(dma, 0, 16U);
			*(u32 *)dma = GB_WDDM_DMA_PRESENT_MAGIC;
			*(u8 **)(arg + 0x00) = dma + 16U;
			/* Emit D3DDDI_PATCHLOCATIONLIST entries for Src (index 1) and Dst (index 2)
			 * so dxgmms1.sys pages/maps both allocations into aperture before SubmitCommand. */
			if (patch && patch_cnt >= 2U) {
				memset(patch, 0, 0x30U);
				*(u32 *)(patch + 0x00) = 1U; /* AllocationIndex = 1 (SRC) */
				*(u32 *)(patch + 0x04) = 1U; /* SlotId = 1 */
				*(u32 *)(patch + 0x10) = 4U; /* PatchOffset = 4 */
				*(u32 *)(patch + 0x18) = 2U; /* AllocationIndex = 2 (DST) */
				*(u32 *)(patch + 0x1C) = 2U; /* SlotId = 2 */
				*(u32 *)(patch + 0x28) = 8U; /* PatchOffset = 8 */
				*(u8 **)(arg + 0x28) = patch + 0x30U;
			}
		}
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_build_paging_buffer(PVOID miniport_ctx, PVOID p_arg)
{
	u8 *arg = p_arg;
	u32 op;
	struct gb_wddm_alloc *al;

	(void)miniport_ctx;
	if (!arg)
		return STATUS_INVALID_PARAMETER;

	/* Exact WDK x64 DXGKARG_BUILDPAGINGBUFFER (verified vs BasicRender.sys):
	 * +0x1C UINT   Operation (5=MAP_APERTURE_SEGMENT, 6=UNMAP_APERTURE_SEGMENT)
	 * +0x30 HANDLE hAllocation
	 * +0x50 PMDL   pMdl
	 */
	op = *(u32 *)(arg + 0x1C);
	if (op == 5U /* MAP_APERTURE_SEGMENT */) {
		PMDL mdl = *(PMDL *)(arg + 0x50);

		al = *(struct gb_wddm_alloc **)(arg + 0x30);
		if (al && ((unsigned long)al >= PAGE_OFFSET) &&
		    al->magic == GB_WDDM_ALLOC_MAGIC && mdl) {
			u8 *kva = gb_nt_mdl_map_kernel(mdl);

			if (kva && mdl->ByteCount > 0) {
				al->kva = kva;
				al->kva_len = (size_t)mdl->ByteCount;
			}
		}
	} else if (op == 6U /* UNMAP_APERTURE_SEGMENT */) {
		al = *(struct gb_wddm_alloc **)(arg + 0x30);
		if (al && ((unsigned long)al >= PAGE_OFFSET) &&
		    al->magic == GB_WDDM_ALLOC_MAGIC) {
			al->kva = NULL;
			al->kva_len = 0;
		}
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_submit_command(PVOID miniport_ctx, PVOID p_submit_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_submit_ptr;
	struct gb_wddm_dma_present *priv;
	u32 fence_id, node_ord;
	unsigned long flags;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;

	/* Exact WDK x64 DXGKARG_SUBMITCOMMAND:
	 * +0x20 UINT  DmaBufferSubmissionEndOffset
	 * +0x28 PVOID pDmaBufferPrivateData
	 * +0x3C UINT  SubmissionFenceId
	 * +0x58 UINT  NodeOrdinal
	 */
	priv = *(struct gb_wddm_dma_present **)(arg + 0x28);
	if (priv && ((unsigned long)priv >= PAGE_OFFSET) &&
	    priv->magic == GB_WDDM_DMA_PRESENT_MAGIC) {
		gb_wddm_exec_present(priv);
		priv->magic = 0;
	}

	fence_id = *(u32 *)(arg + 0x3C);
	node_ord = *(u32 *)(arg + 0x58);

	spin_lock_irqsave(&adp->lock, flags);
	adp->last_fence = fence_id;
	spin_unlock_irqrestore(&adp->lock, flags);

	/* Immediately signal DMA fence completion to dxgmms2.sys */
	if (adp->pfn_notify_interrupt && adp->dxgk_device_handle) {
		struct gb_dxgk_notify_interrupt notif;

		memset(&notif, 0, sizeof(notif));
		notif.InterruptType = DXGK_INTERRUPT_DMA_COMPLETED;
		notif.DmaCompleted.SubmissionFenceId = fence_id;
		notif.DmaCompleted.NodeOrdinal = node_ord;
		notif.DmaCompleted.EngineOrdinal = 0;
		gb_win64_call4_raw(adp->pfn_notify_interrupt,
				   (u64)(uintptr_t)adp->dxgk_device_handle,
				   (u64)(uintptr_t)&notif, 0, 0);
	}
	if (adp->pfn_queue_dpc && adp->dxgk_device_handle) {
		gb_win64_call4_raw(adp->pfn_queue_dpc,
				   (u64)(uintptr_t)adp->dxgk_device_handle, 0, 0, 0);
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI gb_ddi_query_current_fence(PVOID miniport_ctx, PVOID p_arg_ptr)
{
	struct gb_wddm_adapter *adp = miniport_ctx;
	u8 *arg = p_arg_ptr;

	if (!adp || !arg)
		return STATUS_INVALID_PARAMETER;
	*(u32 *)(arg + 0x00) = adp->last_fence;
	return STATUS_SUCCESS;
}

/* ---------------- Registration & PnP Bring-Up with dxgkrnl.sys ---------------- */

static NTSTATUS gb_wddm_query_dxgk_init(PDEVICE_OBJECT dxgkrnl, void **out_fn)
{
	struct {
		KEVENT          ev;
		IO_STATUS_BLOCK iosb;
		void           *fn;
	} *ctx;
	PIRP irp;
	PIO_STACK_LOCATION sl;
	NTSTATUS st, wst = STATUS_SUCCESS;
	ULONG codes[2] = { IOCTL_VIDEO_DDI_INITIALIZE_V2, IOCTL_VIDEO_DDI_INITIALIZE };
	int i;

	*out_fn = NULL;
	for (i = 0; i < 2; i++) {
		ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
		if (!ctx)
			return STATUS_INSUFFICIENT_RESOURCES;
		irp = gb_nt_alloc_irp((CCHAR)(dxgkrnl->StackSize + 1));
		if (!irp) {
			kfree(ctx);
			return STATUS_INSUFFICIENT_RESOURCES;
		}
		ctx->ev.Header.Type = NotificationEvent;
		ctx->ev.Header.Size = sizeof(KEVENT) / sizeof(ULONG);
		ctx->ev.Header.SignalState = 0;
		ctx->ev.Header.WaitListHead.Flink = &ctx->ev.Header.WaitListHead;
		ctx->ev.Header.WaitListHead.Blink = &ctx->ev.Header.WaitListHead;
		ctx->iosb.Status = STATUS_NOT_SUPPORTED;

		irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
		irp->UserEvent = &ctx->ev;
		irp->UserIosb = &ctx->iosb;
		irp->UserBuffer = &ctx->fn;
		irp->AssociatedIrp.SystemBuffer = &ctx->fn;
		irp->RequestorMode = KernelMode;

		sl = irp->Tail.CurrentStackLocation - 1;
		sl->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
		sl->Parameters.DeviceIoControl.IoControlCode = codes[i];
		sl->Parameters.DeviceIoControl.InputBufferLength = 0;
		sl->Parameters.DeviceIoControl.OutputBufferLength = sizeof(void *);
		sl->Parameters.DeviceIoControl.Type3InputBuffer = NULL;

		st = gb_nt_call_driver(dxgkrnl, irp);
		if (st == STATUS_PENDING) {
			PVOID wait_obj = &ctx->ev;
			s64 to = -30000000LL; /* 3s bound */

			wst = gb_ke_wait(1, &wait_obj, WaitAny, KernelMode, false, &to);
			st = (wst == STATUS_TIMEOUT) ? STATUS_TIMEOUT : ctx->iosb.Status;
		}
		if (NT_SUCCESS(st) && ctx->fn)
			*out_fn = ctx->fn;
		if (wst != STATUS_TIMEOUT) {
			gb_nt_free_irp(irp);
			kfree(ctx);
		}
		if (*out_fn)
			return STATUS_SUCCESS;
		if (st != STATUS_INVALID_DEVICE_REQUEST)
			return st;
	}
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS gb_wddm_send_pnp_start(PDEVICE_OBJECT top)
{
	struct {
		KEVENT          ev;
		IO_STATUS_BLOCK iosb;
	} *ctx;
	PIRP irp;
	PIO_STACK_LOCATION sl;
	NTSTATUS st, wst = STATUS_SUCCESS;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return STATUS_INSUFFICIENT_RESOURCES;
	irp = gb_nt_alloc_irp((CCHAR)(top->StackSize + 1));
	if (!irp) {
		kfree(ctx);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	ctx->ev.Header.Type = NotificationEvent;
	ctx->ev.Header.Size = sizeof(KEVENT) / sizeof(ULONG);
	ctx->ev.Header.SignalState = 0;
	ctx->ev.Header.WaitListHead.Flink = &ctx->ev.Header.WaitListHead;
	ctx->ev.Header.WaitListHead.Blink = &ctx->ev.Header.WaitListHead;
	ctx->iosb.Status = STATUS_NOT_SUPPORTED;

	irp->IoStatus.Status = STATUS_NOT_SUPPORTED;
	irp->UserEvent = &ctx->ev;
	irp->UserIosb = &ctx->iosb;
	irp->RequestorMode = KernelMode;

	sl = irp->Tail.CurrentStackLocation - 1;
	sl->MajorFunction = IRP_MJ_PNP;
	sl->MinorFunction = IRP_MN_START_DEVICE;

	st = gb_nt_call_driver(top, irp);
	if (st == STATUS_PENDING) {
		PVOID wait_obj = &ctx->ev;
		s64 to = -50000000LL; /* 5s bound */

		wst = gb_ke_wait(1, &wait_obj, WaitAny, KernelMode, false, &to);
		st = (wst == STATUS_TIMEOUT) ? STATUS_TIMEOUT : ctx->iosb.Status;
	}
	if (wst != STATUS_TIMEOUT) {
		gb_nt_free_irp(irp);
		kfree(ctx);
	}
	return st;
}

int gb_wddm_register_gpu(void)
{
	PDEVICE_OBJECT dxgkrnl, top;
	void *pfn_dxgk_init = NULL;
	u8 *init_data;
	NTSTATUS st;
	int n, i;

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
	gb_wddm_bus_drv = kzalloc(sizeof(*gb_wddm_bus_drv), GFP_KERNEL);
	gb_wddm_pdo = kzalloc(sizeof(*gb_wddm_pdo), GFP_KERNEL);
	gb_wddm_pdo_ext = kzalloc(sizeof(*gb_wddm_pdo_ext), GFP_KERNEL);
	init_data = kzalloc(0x240, GFP_KERNEL);
	if (!gb_wddm_drv || !gb_wddm_drv_ext || !gb_wddm_bus_drv ||
	    !gb_wddm_pdo || !gb_wddm_pdo_ext || !init_data) {
		kfree(init_data);
		goto err_free;
	}

	n = gb_ascii_to_utf16("\\Driver\\gbwddm", gb_wddm_drv_name_buf,
			      ARRAY_SIZE(gb_wddm_drv_name_buf) - 1);
	gb_wddm_drv_name_buf[n] = 0;

	gb_wddm_drv->Type = 4;
	gb_wddm_drv->Size = sizeof(*gb_wddm_drv);
	gb_wddm_drv->DriverExtension = gb_wddm_drv_ext;
	gb_wddm_drv->DriverName.Buffer = gb_wddm_drv_name_buf;
	gb_wddm_drv->DriverName.Length = (USHORT)(n * sizeof(WCHAR));
	gb_wddm_drv->DriverName.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	gb_wddm_drv_ext->DriverObject = gb_wddm_drv;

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

	/* Populate WDDM 1.2 (0x300E) DRIVER_INITIALIZATION_DATA */
	*(u32 *)(init_data + 0x00) = DXGKDDI_INTERFACE_VERSION_WIN8;
	*(PVOID *)(init_data + 0x08) = gb_ddi_add_device;
	*(PVOID *)(init_data + 0x10) = gb_ddi_start_device;
	*(PVOID *)(init_data + 0x18) = gb_ddi_stop_device;
	*(PVOID *)(init_data + 0x20) = gb_ddi_remove_device;
	*(PVOID *)(init_data + 0x28) = gb_ddi_return_not_supported; /* DispatchIoRequest */
	*(PVOID *)(init_data + 0x30) = gb_ddi_interrupt_routine;
	*(PVOID *)(init_data + 0x38) = gb_ddi_dpc_routine;
	*(PVOID *)(init_data + 0x40) = gb_ddi_return_success;       /* QueryChildRelations */
	*(PVOID *)(init_data + 0x48) = gb_ddi_return_not_supported; /* QueryChildStatus */
	*(PVOID *)(init_data + 0x50) = gb_ddi_return_not_supported; /* QueryDeviceDescriptor */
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
	*(PVOID *)(init_data + 0xD8) = gb_ddi_return_success;       /* PreemptCommand */
	*(PVOID *)(init_data + 0xE0) = gb_ddi_build_paging_buffer;  /* BuildPagingBuffer */
	*(PVOID *)(init_data + 0x100) = gb_ddi_return_success;      /* ResetFromTimeout */
	*(PVOID *)(init_data + 0x108) = gb_ddi_return_success;      /* RestartFromTimeout */
	*(PVOID *)(init_data + 0x110) = gb_ddi_return_success;      /* Escape */
	*(PVOID *)(init_data + 0x118) = gb_ddi_return_success;      /* CollectDbgInfo */
	*(PVOID *)(init_data + 0x120) = gb_ddi_query_current_fence;
	*(PVOID *)(init_data + 0x180) = gb_ddi_return_success;      /* ControlInterrupt */
	*(PVOID *)(init_data + 0x190) = gb_ddi_destroy_device;
	*(PVOID *)(init_data + 0x198) = gb_ddi_open_allocation;
	*(PVOID *)(init_data + 0x1A0) = gb_ddi_close_allocation;
	*(PVOID *)(init_data + 0x1A8) = gb_ddi_return_success;      /* Render */
	*(PVOID *)(init_data + 0x1B0) = gb_ddi_present;             /* Present */
	*(PVOID *)(init_data + 0x1D0) = gb_ddi_create_context;
	*(PVOID *)(init_data + 0x1D8) = gb_ddi_destroy_context;
	*(PVOID *)(init_data + 0x220) = gb_ddi_return_success;      /* GetChildContainerId (WDDM 1.2) */

	st = (NTSTATUS)gb_win64_call4_raw(pfn_dxgk_init,
					  (u64)(uintptr_t)gb_wddm_drv,
					  (u64)(uintptr_t)&gb_wddm_reg_path,
					  (u64)(uintptr_t)init_data, 0);
	kfree(init_data);
	pr_info("glassbone: gbwddm: DxgkInitialize -> 0x%08x (AddDevice=%px)\n",
		(u32)st, gb_wddm_drv->DriverExtension->AddDevice);
	if (!NT_SUCCESS(st) || !gb_wddm_drv->DriverExtension->AddDevice)
		goto err_free;

	st = (NTSTATUS)gb_win64_call4_raw((void *)gb_wddm_drv->DriverExtension->AddDevice,
					  (u64)(uintptr_t)gb_wddm_drv,
					  (u64)(uintptr_t)gb_wddm_pdo, 0, 0);
	pr_info("glassbone: gbwddm: AddDevice -> 0x%08x (attached=%px)\n",
		(u32)st, gb_wddm_pdo->AttachedDevice);
	if (!NT_SUCCESS(st) || !gb_wddm_pdo->AttachedDevice)
		goto err_free;

	top = gb_wddm_pdo;
	while (top->AttachedDevice)
		top = top->AttachedDevice;

	st = gb_wddm_send_pnp_start(top);
	pr_info("glassbone: gbwddm: START_DEVICE -> 0x%08x\n", (u32)st);
	if (!NT_SUCCESS(st))
		goto err_free;

	gb_wddm_registered = true;
	mutex_unlock(&gb_wddm_mutex);
	return 0;

err_free:
	kfree(gb_wddm_cur_adapter);
	gb_wddm_cur_adapter = NULL;
	kfree(gb_wddm_pdo_ext);
	gb_wddm_pdo_ext = NULL;
	kfree(gb_wddm_pdo);
	gb_wddm_pdo = NULL;
	kfree(gb_wddm_bus_drv);
	gb_wddm_bus_drv = NULL;
	kfree(gb_wddm_drv_ext);
	gb_wddm_drv_ext = NULL;
	kfree(gb_wddm_drv);
	gb_wddm_drv = NULL;
	mutex_unlock(&gb_wddm_mutex);
	return -EIO;
}

void gb_wddm_exit(void)
{
	mutex_lock(&gb_wddm_mutex);
	if (!gb_wddm_registered) {
		mutex_unlock(&gb_wddm_mutex);
		return;
	}
	gb_wddm_registered = false;
	if (gb_wddm_cur_adapter) {
		gb_wddm_cur_adapter->started = false;
		/* dxgkrnl teardown cleans up FDOs; free our structures cleanly after */
		kfree(gb_wddm_cur_adapter);
		gb_wddm_cur_adapter = NULL;
	}
	kfree(gb_wddm_pdo_ext);
	gb_wddm_pdo_ext = NULL;
	kfree(gb_wddm_pdo);
	gb_wddm_pdo = NULL;
	kfree(gb_wddm_bus_drv);
	gb_wddm_bus_drv = NULL;
	kfree(gb_wddm_drv_ext);
	gb_wddm_drv_ext = NULL;
	kfree(gb_wddm_drv);
	gb_wddm_drv = NULL;
	mutex_unlock(&gb_wddm_mutex);
}
