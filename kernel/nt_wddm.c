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
#include <linux/wait.h>

#include "nt_wddm.h"
#include "nt_exports.h"
#include "nt_ke.h"
#include "nt_cm.h"
#include "nt_ob.h"
#include "driver_host.h"
#include "nt_wddm_blit.h"

/* Standard WDK IOCTL on \Device\DxgKrnl returning pfnDxgkInitialize */
#define IOCTL_VIDEO_DDI_INITIALIZE          0x0023003FU
#define IOCTL_VIDEO_DDI_INITIALIZE_V2       0x00230047U

/* WDDM 1.2 (Windows 8+, supports RenderOnly + dxgmms1.sys) DDI version (dispmprt.h) */
#define DXGKDDI_INTERFACE_VERSION_WIN8      0x300EU
#define DXGKDDI_WDDMv1_2                    0x1200U

/* DXGK_QUERYADAPTERINFOTYPE (WDK d3dkmddi.h) */
#define DXGKQAITYPE_UMDRIVERPRIVATE         0U
#define DXGKQAITYPE_DRIVERCAPS              1U
#define DXGKQAITYPE_QUERYSEGMENT            2U
#define DXGKQAITYPE_QUERYSEGMENT2           4U
#define DXGKQAITYPE_QUERYSEGMENT3           5U
#define DXGKQAITYPE_NUMPOWERCOMPONENTS      6U
#define DXGKQAITYPE_PREFERREDGPUNODE        8U
#define DXGKQAITYPE_NODEPERFDATA            24U
#define DXGKQAITYPE_ADAPTERPERFDATA         25U
#define DXGKQAITYPE_ADAPTERPERFDATA_CAPS    26U
#define DXGKQAITYPE_GPUVERSION              27U
#define DXGKQAITYPE_64BITONLYCAPS           47U

/* DXGK_INTERRUPT_TYPE (d3dkmddi.h) */
#define DXGK_INTERRUPT_DMA_COMPLETED        1U
#define DXGK_INTERRUPT_DMA_PREEMPTED        2U
#define DXGK_INTERRUPT_DMA_FAULTED          4U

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
#define DXGKRNL_IFACE_OFF_QUEUE_DPC        0x30U
#define DXGKRNL_IFACE_OFF_SYNCHRONIZE      0x48U
#define DXGKRNL_IFACE_OFF_GET_HANDLE_DATA  0x68U
#define DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT 0x80U
#define DXGKRNL_IFACE_OFF_NOTIFY_DPC       0x88U

/* Common prefix of the interrupt union, with zeroed space for later variants. */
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
		u64 reserved[16];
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
	PVOID                   pfn_queue_dpc;
	PVOID                   pfn_notify_dpc;
	PVOID                   pfn_synchronize;
	PVOID                   pfn_get_handle_data;
	spinlock_t              lock;
	struct mutex            paging;
	wait_queue_head_t       idle;
	struct list_head        allocs;
	struct list_head        resources;
	u32                     last_fence;
	u64                     next_alloc_id;
	u64                     copies, faults;
	bool                    started;
};

struct gb_wddm_resource {
	struct list_head link;
	u64 id;
};

struct gb_wddm_device {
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
	u32 format;
	u32 users;
	size_t aperture_page;
	size_t mapped_pages;
	bool existing_sysmem;
	bool blittable;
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
	gb_wddm_set_reg_sz(kh, "HardwareInformation.BiosString", "Glassbone WDDM 1.2", 1U);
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
	INIT_LIST_HEAD(&adp->resources);
	mutex_init(&adp->paging);
	init_waitqueue_head(&adp->idle);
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
	if (!adp || !iface || *(const u32 *)iface < DXGKRNL_IFACE_OFF_NOTIFY_DPC + sizeof(PVOID))
		return STATUS_INVALID_PARAMETER;

	adp->dxgk_device_handle = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_DEVICE_HANDLE);
	adp->pfn_notify_interrupt = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_NOTIFY_INTERRUPT);
	adp->pfn_queue_dpc = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_QUEUE_DPC);
	adp->pfn_notify_dpc = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_NOTIFY_DPC);
	adp->pfn_synchronize = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_SYNCHRONIZE);
	adp->pfn_get_handle_data = *(PVOID *)(iface + DXGKRNL_IFACE_OFF_GET_HANDLE_DATA);
	if (!adp->dxgk_device_handle || !adp->pfn_notify_interrupt || !adp->pfn_queue_dpc ||
	    !adp->pfn_notify_dpc || !adp->pfn_synchronize || !adp->pfn_get_handle_data)
		return STATUS_INVALID_PARAMETER;
	WRITE_ONCE(adp->started, true);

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
		WRITE_ONCE(adp->started, false);
	return STATUS_SUCCESS;
}

static void gb_wddm_free_adapter(struct gb_wddm_adapter *adp)
{
	struct gb_wddm_alloc *al, *next;
	struct gb_wddm_resource *res, *rnext;

	if (!adp)
		return;
	/* The PnP owner has quiesced the device before removal. */
	list_for_each_entry_safe(al, next, &adp->allocs, link) {
		list_del(&al->link);
		wait_event(adp->idle, !READ_ONCE(al->users));
		kfree(al);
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
		*(u64 *)(out + 0x00) = ~0ULL;                  /* HighestAcceptableAddress */
		*(u32 *)(out + 0x08) = 256U;                   /* MaxAllocationListSlotId */
		*(u64 *)(out + 0x10) = GB_WDDM_SEGMENT_BYTES;  /* ApertureSegmentCommitLimit (1 GiB, matches seg 1) */
		*(u32 *)(out + 0x18) = 64U;                    /* MaxPointerWidth */
		*(u32 *)(out + 0x1C) = 64U;                    /* MaxPointerHeight */
		*(u32 *)(out + 0x34) = 0x0000C003U;            /* PresentationCaps */
		*(u32 *)(out + 0x3C) = 0;                      /* Render-only, no MMIO flips */
		*(u32 *)(out + 0x40) = 0x00000001U;            /* SchedulingCaps: MultiEngineAware */
		*(u32 *)(out + 0x44) = 0x00000001U;            /* MemoryManagementCaps: OutOfOrderLock */
		*(u32 *)(out + 0x4C) = 1U;                     /* GpuEngineTopology.NbAsymetricProcessingNodes (+0x4C on Win11 x64!) */
		*(u32 *)(out + 0x150) = DXGKDDI_WDDMv1_2;
		if (out_sz >= 0x158)
			*(u32 *)(out + 0x154) = 0x00000001U;
		pr_info("glassbone: gbwddm: QueryAdapterInfo(DRIVERCAPS, sz=0x%x) -> STATUS_SUCCESS\n",
			out_sz);
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_NUMPOWERCOMPONENTS) {
		/* WDDM 1.2 PoFx power component count: 0 (no runtime F-state components). */
		if (!out || out_sz < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out = 0U;
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_PREFERREDGPUNODE) {
		/* DXGK_PREFERREDGPUNODE: single processing node 0. */
		if (!out || out_sz < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out = 0U;
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_NODEPERFDATA) {
		/* Input: { UINT32 NodeOrdinal; UINT32 PhysicalAdapterIndex; } (8B).
		 * Output: DXGK_NODE_PERFDATA (36B pre-WDDM 2.5, 44B WDDM 2.5+). */
		if (!in || in_sz < 8U || *(const u32 *)in != 0U || *(const u32 *)(in + 4) != 0U)
			return STATUS_INVALID_PARAMETER;
		if (!out || out_sz < 36U)
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, out_sz);
		*(u64 *)(out + 0x00) = 1000000000ULL; /* Frequency (1 GHz) */
		*(u64 *)(out + 0x08) = 1000000000ULL; /* MaxFrequency */
		*(u64 *)(out + 0x10) = 1000000000ULL; /* MaxFrequencyOC */
		*(u32 *)(out + 0x18) = 1000U;         /* Voltage (mV) */
		*(u32 *)(out + 0x1c) = 1000U;         /* VoltageMax */
		*(u32 *)(out + 0x20) = 1000U;         /* VoltageMaxOC */
		return STATUS_SUCCESS;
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

		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U)
			return STATUS_INVALID_PARAMETER;
		if (!out || out_sz < sizeof(pd))
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, out_sz);
		memcpy(out, &pd, sizeof(pd));
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_ADAPTERPERFDATA_CAPS) {
		struct gb_dxgk_adapter_perfdatacaps caps = {
			.max_memory_bandwidth = 16ULL * 1024ULL * 1024ULL * 1024ULL,
			.max_pcie_bandwidth = 16ULL * 1024ULL * 1024ULL * 1024ULL,
			.max_fan_rpm = 0U,
			.temperature_max = 1000U,     /* 100.0 C */
			.temperature_warning = 850U,  /* 85.0 C */
		};

		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U)
			return STATUS_INVALID_PARAMETER;
		if (!out || out_sz < sizeof(caps))
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, out_sz);
		memcpy(out, &caps, sizeof(caps));
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_GPUVERSION) {
		/* DXGK_GPUVERSION: WCHAR BiosVersion[32] + WCHAR GpuArchitecture[32] = 128B */
		if (!in || in_sz < sizeof(u32) || *(const u32 *)in != 0U)
			return STATUS_INVALID_PARAMETER;
		if (!out || out_sz < 128U)
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, out_sz);
		gb_ascii_to_utf16("Glassbone WDDM 1.2", (WCHAR *)(out + 0x00), 31);
		gb_ascii_to_utf16("VirtIO-GPU", (WCHAR *)(out + 0x40), 31);
		return STATUS_SUCCESS;
	}

	if (type == DXGKQAITYPE_64BITONLYCAPS) {
		/* Win11 24H2 (WDDM 3.2): 4B flags; 0 = supports both 64-bit and WoW64 UMDs. */
		if (!out || out_sz < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		*(u32 *)out = 0U;
		return STATUS_SUCCESS;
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

		if (type != DXGKQAITYPE_QUERYSEGMENT3) {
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

	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[wddm]: QueryAdapterInfo unhandled type=%u in=%u out=%u\n",
				    type, in_sz, out_sz);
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
	INIT_LIST_HEAD(&dev->opens);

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

	if (!dev)
		return STATUS_INVALID_HANDLE;
	list_for_each_entry_safe(op, next, &dev->opens, link) {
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
	priv[7] = gdi_type;
	if (resource)
		memset(resource, 0, 16);
	return STATUS_SUCCESS;
}

/* Only look up handles in this adapter's live list. A queued packet carries
 * the generation, so a later allocation at a recycled address cannot match it.
 */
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
		struct gb_wddm_surface surface;
		u32 format, aflags = 0;
		bool existing_sysmem = false, blittable = true;

		if (!priv || len < 16U || priv[0] != GB_WDDM_ALLOC_MAGIC) {
			pr_warn_ratelimited("glassbone: gbwddm: CreateAllocation bad priv=%px len=%u magic=0x%x\n",
					    priv, len, (priv && len >= 4U) ? priv[0] : 0U);
			status = STATUS_INVALID_PARAMETER;
			goto rollback;
		}
		if (len >= 28U)
			aflags = priv[6];
		existing_sysmem = (aflags & GB_WDDM_ALLOC_FLAG_EXISTING_SYSMEM) != 0;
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

		pending[i] = kzalloc(sizeof(*pending[i]), GFP_KERNEL);
		if (!pending[i]) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			goto rollback;
		}
		pending[i]->surface = surface;
		pending[i]->format = format;
		pending[i]->existing_sysmem = existing_sysmem;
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

		al->id = adp->next_alloc_id++;
		list_add_tail(&al->link, &adp->allocs);
		*(u32 *)(ai + 0x0c) = 4096U;
		*(u64 *)(ai + 0x10) = bytes;
		/* Segment 1 does not set DXGK_SEGMENTFLAGS::PitchAlignment; WDK requires 0. */
		*(u64 *)(ai + 0x18) = 0ULL;
		*(u32 *)(ai + 0x24) = 1U; /* Preferred, read, write, eviction segment */
		*(u32 *)(ai + 0x28) = 1U;
		*(u32 *)(ai + 0x2c) = 1U;
		*(u32 *)(ai + 0x30) = 1U;
		*(PVOID *)(ai + 0x38) = al;
		/* CpuVisible(0x1) | Cached(0x4) [| ExistingSysMem(0x10)] */
		*(u32 *)(ai + 0x40) = al->existing_sysmem ? 0x15U : 0x05U;
	}
	spin_unlock_irqrestore(&adp->lock, flags);
	return STATUS_SUCCESS;

rollback:
	while (i)
		kfree(pending[--i]);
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
		kfree(al);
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
		/* DXGK_HANDLE_ALLOCATION, DeviceSpecific = 0 */
		u32 query[3] = { *(u32 *)oi, 0, 0 };
		struct gb_wddm_alloc *al;
		PVOID handle;
		u64 id;

		handle = (PVOID)(uintptr_t)gb_win64_call4_raw(adp->pfn_get_handle_data,
							    (u64)(uintptr_t)query, 0, 0, 0);
		spin_lock_irqsave(&adp->lock, flags);
		al = gb_wddm_find_locked(adp, handle, 0);
		id = al ? al->id : 0;
		spin_unlock_irqrestore(&adp->lock, flags);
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

static NTSTATUS NTAPI gb_ddi_present(PVOID h_context, PVOID p_present_ptr)
{
	struct gb_wddm_context *ctx = h_context;
	struct gb_wddm_device *dev;
	struct gb_wddm_adapter *adp;
	struct gb_wddm_dma_present cmd = { .magic = GB_WDDM_DMA_PRESENT_MAGIC };
	const struct gb_wddm_rect *clips;
	struct gb_wddm_alloc *src = NULL, *dst;
	u8 *arg = p_present_ptr, *dma, *patch, *list, *priv;
	u32 total, first, patch_count, i;
	NTSTATUS status;
	unsigned long flags;

	if (!ctx || !arg)
		return STATUS_INVALID_PARAMETER;
	dev = ctx->dev;
	adp = dev->adapter;
	cmd.flags = *(u32 *)(arg + 0x6c);
	if (cmd.flags != GB_WDDM_BLT && cmd.flags != GB_WDDM_COLOR_FILL) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[wddm]: Present unsupported flags=0x%x\n",
					    cmd.flags);
		return STATUS_NOT_SUPPORTED;
	}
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
	struct gb_wddm_alloc *al;
	size_t page, pages, len = 0;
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
		 * +0x30 hAllocation, +0x38 FillSize, +0x40 FillPattern. */
		handle = *(PVOID *)(arg + 0x30);
		if (!handle)
			return STATUS_SUCCESS;
		mutex_lock(&adp->paging);
		spin_lock_irqsave(&adp->lock, flags);
		al = gb_wddm_find_locked(adp, handle, 0);
		if (al && al->surface.kva && al->surface.kva_len > 0) {
			size_t fill_sz = min_t(size_t, *(size_t *)(arg + 0x38), al->surface.kva_len);
			u32 pat = *(u32 *)(arg + 0x40);
			u8 *dst = al->surface.kva;

			al->users++;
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
		} else {
			spin_unlock_irqrestore(&adp->lock, flags);
		}
		mutex_unlock(&adp->paging);
		return STATUS_SUCCESS;
	}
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
		kva = gb_nt_mdl_map_kernel(mdl);
		if (!kva) {
			status = STATUS_INSUFFICIENT_RESOURCES;
			goto done;
		}
		kva += skip;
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
	if (kva) {
		spin_lock_irqsave(&adp->lock, flags);
		al->surface.kva = kva;
		al->surface.kva_len = len;
		al->aperture_page = page;
		al->mapped_pages = pages;
		spin_unlock_irqrestore(&adp->lock, flags);
	}

done:
	mutex_unlock(&adp->paging);
	return status;
}

static NTSTATUS gb_wddm_exec_present(struct gb_wddm_adapter *adp,
				     const struct gb_wddm_dma_present *cmd)
{
	struct gb_wddm_alloc *src = NULL, *dst;
	struct gb_wddm_surface from = { 0 }, to;
	unsigned long flags;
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
	dst->users++;
	spin_unlock_irqrestore(&adp->lock, flags);

	status = gb_wddm_blit(cmd, &from, &to);

	spin_lock_irqsave(&adp->lock, flags);
	if (src)
		src->users--;
	dst->users--;
	spin_unlock_irqrestore(&adp->lock, flags);
	wake_up_all(&adp->idle);
	return status;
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
		pr_warn_ratelimited("glassbone: gbwddm: DMA fault fence=%u status=0x%x flags=0x%x faults=%llu\n",
				    fence, status, sub.flags, count);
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
	*(PVOID *)(init_data + 0xD8) = gb_ddi_preempt_command;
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
	*(PVOID *)(init_data + 0x1A8) = gb_ddi_return_not_supported; /* Render */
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
	gb_wddm_free_adapter(gb_wddm_cur_adapter);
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
		gb_wddm_free_adapter(gb_wddm_cur_adapter);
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
