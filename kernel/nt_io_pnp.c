// SPDX-License-Identifier: GPL-2.0-only
/*
 * Plug and Play: interfaces, notifications, properties and registry keys of devices.
 */
#include "nt_exports_internal.h"

/* Real Device Interface registry (IoRegisterDeviceInterface / IoSetDeviceInterfaceState / IoGetDeviceInterfaces) */
struct gb_dev_iface_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	PDEVICE_OBJECT           pdo;
	GUID                     guid;
	bool                     enabled;
	char                     link[GLASSBONE_MAX_NAME];
};

static DEFINE_SPINLOCK(gb_dev_iface_lock);

static LIST_HEAD(gb_dev_ifaces);

static atomic_t gb_dev_iface_seq = ATOMIC_INIT(1);

#define GB_PNP_EVENT_CAT_DEV_IFACE     2U

#define GB_PNP_EVENT_CAT_TARGET_DEVICE 3U

#define GB_PNPNOTIFY_INCLUDE_EXISTING  0x00000001U

struct gb_dev_iface_change_notif {
	USHORT          Version;
	USHORT          Size;
	GUID            Event;
	GUID            InterfaceClassGuid;
	u32             _pad;
	PUNICODE_STRING SymbolicLinkName;
};

static const GUID gb_guid_dev_iface_arrival = {
	0xcb3a4004U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

static const GUID gb_guid_dev_iface_removal = {
	0xcb3a4005U, 0x46f0U, 0x11d0U,
	{ 0xb0, 0x8f, 0x00, 0x60, 0x97, 0x13, 0x05, 0x3f }
};

struct gb_pnp_notif_entry {
	struct list_head         list;
	struct gb_loaded_driver *owner;
	ULONG                    cat;
	GUID                     guid;
	PVOID                    target;
	PVOID                    cb_fn;
	PVOID                    ctx;
};

static DEFINE_SPINLOCK(gb_pnp_notif_lock);

static LIST_HEAD(gb_pnp_notifs);

static void gb_pnp_deliver_dev_iface_notif(PVOID cb_fn, PVOID ctx,
					   const GUID *iface_guid,
					   const char *link_a, bool arrival)
{
	struct gb_dev_iface_change_notif notif;
	UNICODE_STRING link_us;
	WCHAR *link_w;
	int nchars;
	NTSTATUS cst;

	if (!cb_fn || !iface_guid || !link_a || !link_a[0])
		return;
	link_w = kmalloc(GLASSBONE_MAX_NAME * sizeof(WCHAR), GFP_KERNEL);
	if (!link_w)
		return;
	nchars = gb_ascii_to_utf16(link_a, link_w, GLASSBONE_MAX_NAME);
	if (nchars < 0)
		nchars = 0;
	link_us.Buffer = link_w;
	link_us.Length = (USHORT)((size_t)nchars * sizeof(WCHAR));
	link_us.MaximumLength = (USHORT)(((size_t)nchars + 1) * sizeof(WCHAR));

	memset(&notif, 0, sizeof(notif));
	notif.Version = 1;
	notif.Size = sizeof(notif);
	notif.Event = arrival ? gb_guid_dev_iface_arrival : gb_guid_dev_iface_removal;
	notif.InterfaceClassGuid = *iface_guid;
	notif.SymbolicLinkName = &link_us;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PnP DevIface %s -> cb=%px guid=%08x-%04x-%04x link='%s'\n",
			arrival ? "ARRIVAL" : "REMOVAL", cb_fn,
			iface_guid->Data1, iface_guid->Data2, iface_guid->Data3, link_a);

	cst = (NTSTATUS)gb_win64_call2_catch(cb_fn, (u64)(uintptr_t)&notif, (u64)(uintptr_t)ctx);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: PnP DevIface cb=%px -> 0x%08x\n", cb_fn, (u32)cst);

	kfree(link_w);
}

static const char *gb_pnp_strip_dos_prefix(const char *link)
{
	if (!link)
		return "";
	if (strncasecmp(link, "\\GLOBAL??\\", 10) == 0)
		return link + 10;
	if ((link[0] == '\\' && link[1] == '?' && link[2] == '?' && link[3] == '\\') ||
	    (link[0] == '\\' && link[1] == '\\' && link[2] == '?' && link[3] == '\\'))
		return link + 4;
	return link;
}

static bool gb_pnp_iface_link_eq(const char *a, const char *b)
{
	if (!a || !b || !a[0] || !b[0])
		return false;
	return strcasecmp(gb_pnp_strip_dos_prefix(a), gb_pnp_strip_dos_prefix(b)) == 0;
}

PDEVICE_OBJECT gb_dev_iface_lookup_device(const char *link_name)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;

	if (!link_name || !link_name[0])
		return NULL;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (ent->enabled && gb_pnp_iface_link_eq(ent->link, link_name)) {
			pdo = gb_host_reference_stack(ent->pdo, false);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	return pdo;
}

NTSTATUS gb_dev_iface_register_builtin(PDEVICE_OBJECT pdo, const GUID *guid,
				       const char *link_name)
{
	struct gb_dev_iface_entry *ent;
	unsigned long flags;

	if (!pdo || !guid || !link_name || !link_name[0])
		return STATUS_INVALID_PARAMETER;
	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	ent->owner = NULL;
	ent->pdo = pdo;
	ent->guid = *guid;
	ent->enabled = true;
	strscpy(ent->link, link_name, sizeof(ent->link));

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_add_tail(&ent->list, &gb_dev_ifaces);
	gb_cmnotify_interface(&ent->guid, ent->link, true);
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	return STATUS_SUCCESS;
}

/* Called once per removed entry with gb_dev_iface_lock held. An explicit
 * disable already emitted the removal, so teardown must not send it again.
 */
static void gb_dev_iface_remove_locked(struct gb_dev_iface_entry *ent)
{
	list_del(&ent->list);
	if (ent->enabled)
		gb_cmnotify_interface(&ent->guid, ent->link, false);
	kfree(ent);
}

static void gb_pnp_props_remove_pdo(PDEVICE_OBJECT pdo);

void gb_dev_iface_unregister_pdo(PDEVICE_OBJECT pdo)
{
	struct gb_dev_iface_entry *ent, *tmp;
	unsigned long flags;

	if (!pdo)
		return;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry_safe(ent, tmp, &gb_dev_ifaces, list) {
		if (ent->pdo == pdo)
			gb_dev_iface_remove_locked(ent);
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	gb_pnp_props_remove_pdo(pdo);
}

static NTSTATUS NTAPI nt_IoRegisterDeviceInterface(PDEVICE_OBJECT pdo,
						   const GUID *iface_class_guid,
						   PUNICODE_STRING ref_str,
						   PUNICODE_STRING symbolic_link_name)
{
	struct gb_dev_iface_entry *ent, *known;
	char svc[64];
	char ref_a[48];
	size_t nchars;
	WCHAR *buf;
	unsigned long flags;
	u32 seq;

	if (!iface_class_guid || !symbolic_link_name)
		return STATUS_INVALID_PARAMETER;

	ent = kzalloc(sizeof(*ent), GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;

	ent->owner = gb_current_driver();
	ent->pdo = pdo;
	ent->guid = *iface_class_guid;
	ent->enabled = false;
	seq = (u32)atomic_inc_return(&gb_dev_iface_seq);
	if (!gb_host_pdo_service_name(pdo, svc, sizeof(svc)))
		snprintf(svc, sizeof(svc), "DEV%u", seq);
	ref_a[0] = '\0';
	if (ref_str && ref_str->Buffer && ref_str->Length > 0)
		gb_utf16_to_ascii(ref_str, ref_a, sizeof(ref_a));

	if (!gb_devnode_interface(pdo, iface_class_guid, ref_a, ent->link, sizeof(ent->link))) {
		snprintf(ent->link, sizeof(ent->link),
			 "\\??\\ROOT#%s#%04u#{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}%s%s",
			 svc, seq,
			 iface_class_guid->Data1, iface_class_guid->Data2, iface_class_guid->Data3,
			 iface_class_guid->Data4[0], iface_class_guid->Data4[1],
			 iface_class_guid->Data4[2], iface_class_guid->Data4[3],
			 iface_class_guid->Data4[4], iface_class_guid->Data4[5],
			 iface_class_guid->Data4[6], iface_class_guid->Data4[7],
			 ref_a[0] ? "\\" : "", ref_a);
	}

	nchars = strlen(ent->link);
	buf = gb_pool_alloc_common((nchars + 1) * sizeof(WCHAR), 0x66496F49U, true);
	if (!buf) {
		kfree(ent);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	gb_ascii_to_utf16(ent->link, buf, nchars + 1);
	symbolic_link_name->Buffer = buf;
	symbolic_link_name->Length = (USHORT)(nchars * sizeof(WCHAR));
	symbolic_link_name->MaximumLength = (USHORT)((nchars + 1) * sizeof(WCHAR));

	/* Whoever registers an interface again gets the path of the first time */
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(known, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(known->link, ent->link)) {
			spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
			kfree(ent);
			return STATUS_SUCCESS;
		}
	}
	list_add_tail(&ent->list, &gb_dev_ifaces);
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoRegisterDeviceInterface link_chars=%zu\n", nchars);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoSetDeviceInterfaceState(PUNICODE_STRING symbolic_link_name,
						   BOOLEAN enable)
{
	char link_a[GLASSBONE_MAX_NAME];
	struct gb_dev_iface_entry *ent;
	struct gb_pnp_notif_entry *ne;
	GUID iface_guid;
	bool found = false, changed = false;
	PVOID cbs[16];
	PVOID ctxs[16];
	size_t n_cbs = 0, i;
	unsigned long flags;

	if (!symbolic_link_name || !symbolic_link_name->Buffer || !symbolic_link_name->Length ||
	    (symbolic_link_name->Length & 1) || symbolic_link_name->Length > symbolic_link_name->MaximumLength ||
	    symbolic_link_name->Length / sizeof(WCHAR) >= sizeof(link_a))
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(symbolic_link_name, link_a, sizeof(link_a));

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (strcasecmp(ent->link, link_a) == 0) {
			bool new_en = (enable != 0);

			found = true;
			changed = (ent->enabled != new_en);
			ent->enabled = new_en;
			iface_guid = ent->guid;
			strscpy(link_a, ent->link, sizeof(link_a));
			if (changed)
				gb_cmnotify_interface(&ent->guid, ent->link, new_en);
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoSetDeviceInterfaceState enable=%u found=%u changed=%u\n",
			(unsigned int)enable, found, changed);

	if (found && changed) {
		spin_lock_irqsave(&gb_pnp_notif_lock, flags);
		list_for_each_entry(ne, &gb_pnp_notifs, list) {
			if (ne->cat == GB_PNP_EVENT_CAT_DEV_IFACE &&
			    ne->cb_fn &&
			    memcmp(&ne->guid, &iface_guid, sizeof(GUID)) == 0) {
				if (n_cbs < ARRAY_SIZE(cbs)) {
					cbs[n_cbs] = ne->cb_fn;
					ctxs[n_cbs] = ne->ctx;
					n_cbs++;
				}
			}
		}
		spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

		for (i = 0; i < n_cbs; i++)
			gb_pnp_deliver_dev_iface_notif(cbs[i], ctxs[i],
						       &iface_guid, link_a, enable != 0);
		return STATUS_SUCCESS;
	}
	return found && enable ? STATUS_OBJECT_NAME_EXISTS : STATUS_OBJECT_NAME_NOT_FOUND;
}

static NTSTATUS NTAPI nt_IoGetDeviceInterfaces(PVOID iface_guid, PDEVICE_OBJECT pdo,
					       ULONG flags_in, WCHAR **sym_list)
{
	struct gb_dev_iface_entry *ent;
	unsigned long flags;
	size_t total_chars = 1; /* trailing double-NUL */
	WCHAR *buf, *dst;
	u32 matched = 0;

	if (!iface_guid || !sym_list)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (pdo && ent->pdo != pdo)
			continue;
		if (!(flags_in & 1U) && !ent->enabled)
			continue;
		total_chars += strlen(ent->link) + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	buf = gb_pool_alloc_common((total_chars + 1) * sizeof(WCHAR), 0x66496F49U, true);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		size_t n;

		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (pdo && ent->pdo != pdo)
			continue;
		if (!(flags_in & 1U) && !ent->enabled)
			continue;
		n = strlen(ent->link);
		if ((size_t)(dst - buf) + n + 2 > total_chars + 1)
			break;
		gb_ascii_to_utf16(ent->link, dst, n + 1);
		dst += n + 1;
		matched++;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	*dst = 0;

	if (unlikely(gb_trace_nt)) {
		const GUID *g = (const GUID *)iface_guid;

		pr_info("glassbone[trace]: IoGetDeviceInterfaces({%08x-%04x-%04x-...}, pdo=%px, flags=%u) -> %u match(es)\n",
			g->Data1, g->Data2, g->Data3, pdo, flags_in, matched);
	}
	*sym_list = buf;
	return STATUS_SUCCESS;
}

static PDEVICE_OBJECT gb_pnp_find_pdo_by_instance_id(const char *instance_id);

/*
 * Query registered Ring-0 PnP device interfaces matching `iface_guid` (and
 * optionally filtered to `dev_inst_id`) as a kmalloc-allocated UTF-16LE
 * MULTI_SZ buffer (at least 2 bytes for an empty double-NUL list) for Ring-0
 * \Device\DeviceApi\CMApi (IOCTL 0x00470807).
 */
NTSTATUS gb_pnp_query_device_interfaces_utf16_filtered(const GUID *iface_guid,
						       const char *dev_inst_id,
						       bool present_only,
						       WCHAR **out_buf, size_t *out_bytes)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT filter_pdo = NULL;
	unsigned long flags;
	size_t total_chars = 1; /* trailing NUL */
	WCHAR *buf, *dst;

	if (!iface_guid || !out_buf || !out_bytes)
		return STATUS_INVALID_PARAMETER;

	if (dev_inst_id && dev_inst_id[0]) {
		filter_pdo = gb_pnp_find_pdo_by_instance_id(dev_inst_id);
		if (!filter_pdo) {
			buf = kcalloc(2, sizeof(WCHAR), GFP_KERNEL);
			if (!buf)
				return STATUS_INSUFFICIENT_RESOURCES;
			*out_buf = buf;
			*out_bytes = sizeof(WCHAR);
			return STATUS_SUCCESS;
		}
	}

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (present_only && !ent->enabled)
			continue;
		if (filter_pdo && ent->pdo != filter_pdo)
			continue;
		total_chars += strlen(ent->link) + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	buf = kcalloc(total_chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		size_t n;

		if (memcmp(&ent->guid, iface_guid, sizeof(GUID)) != 0)
			continue;
		if (present_only && !ent->enabled)
			continue;
		if (filter_pdo && ent->pdo != filter_pdo)
			continue;
		n = strlen(ent->link);
		if ((size_t)(dst - buf) + n + 2 > total_chars + 1)
			break;
		gb_ascii_to_utf16(ent->link, dst, n + 1);
		/* Present Win32 \\?\ device-namespace prefix to user-mode CMApi callers. */
		if (n >= 4 && dst[0] == '\\' && dst[1] == '?' &&
		    dst[2] == '?' && dst[3] == '\\')
			dst[1] = '\\';
		dst += n + 1;
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	*dst = 0;

	*out_buf = buf;
	*out_bytes = ((size_t)(dst - buf) + 1) * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_query_device_interfaces_utf16(const GUID *iface_guid, bool present_only,
					      WCHAR **out_buf, size_t *out_bytes)
{
	return gb_pnp_query_device_interfaces_utf16_filtered(iface_guid, NULL, present_only,
							     out_buf, out_bytes);
}

static DEFINE_SPINLOCK(gb_display_pdo_lock);

static PDEVICE_OBJECT gb_display_pdos[16];

static u32 gb_display_pdo_count;

static bool gb_pnp_is_service_pdo(PDEVICE_OBJECT dev, const char *want)
{
	char svc[64];

	return dev && gb_host_pdo_service_name(dev, svc, sizeof(svc)) &&
	       strcasecmp(svc, want) == 0;
}

static void gb_pnp_resolve_service_driver_key(const char *enum_rel, const char *fallback,
					      char *out, size_t cap)
{
	static const WCHAR val_driver[] = u"Driver";
	char full_a[256];
	WCHAR *full_w;
	u8 *vbuf;
	HANDLE kh = NULL;
	u32 needed = 0;
	int n;

	strscpy(out, fallback, cap);
	full_w = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);
	vbuf = kmalloc(512, GFP_KERNEL);
	if (!full_w || !vbuf) {
		kfree(full_w);
		kfree(vbuf);
		return;
	}
	snprintf(full_a, sizeof(full_a),
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s", enum_rel);
	n = gb_ascii_to_utf16(full_a, full_w, 255);
	if (n > 0 && NT_SUCCESS(gb_cm_open_key(NULL, full_w, (size_t)n, 0x00000240U, &kh))) {
		if (NT_SUCCESS(gb_cm_query_value(kh, val_driver, ARRAY_SIZE(val_driver) - 1,
						 2 /* KeyValuePartialInformation */,
						 vbuf, 512, &needed)) &&
		    needed >= 12) {
			u32 vtype = *(const u32 *)(vbuf + 4);
			u32 vlen = *(const u32 *)(vbuf + 8);

			if ((vtype == 1U || vtype == 2U) && vlen >= sizeof(WCHAR) &&
			    12U + vlen <= 512U) {
				const WCHAR *wsrc = (const WCHAR *)(vbuf + 12);
				size_t wchars = vlen / sizeof(WCHAR);

				while (wchars > 0 && wsrc[wchars - 1] == 0)
					wchars--;
				if (wchars > 0) {
					UNICODE_STRING us = {
						.Length = (USHORT)(wchars * sizeof(WCHAR)),
						.MaximumLength = (USHORT)vlen,
						.Buffer = (WCHAR *)wsrc,
					};
					char drv_a[128];

					gb_utf16_to_ascii(&us, drv_a, sizeof(drv_a));
					if (drv_a[0])
						strscpy(out, drv_a, cap);
				}
			}
		}
		gb_ob_close_handle(kh);
	}
	kfree(full_w);
	kfree(vbuf);
}

static u32 gb_display_pdo_index(PDEVICE_OBJECT dev)
{
	unsigned long flags;
	u32 i;

	if (!dev)
		return 0;
	/* Dedicated non-colliding display class index for \Driver\gbwddm so it
	 * never inherits stale 0000/0001 GPU values from a specialized Win11 hive. */
	if (gb_wddm_is_gpu_pdo(dev))
		return 99U;
	spin_lock_irqsave(&gb_display_pdo_lock, flags);
	for (i = 0; i < gb_display_pdo_count; i++) {
		if (gb_display_pdos[i] == dev) {
			spin_unlock_irqrestore(&gb_display_pdo_lock, flags);
			return i;
		}
	}
	if (gb_display_pdo_count < ARRAY_SIZE(gb_display_pdos)) {
		i = gb_display_pdo_count++;
		gb_display_pdos[i] = dev;
	} else {
		i = 0;
	}
	spin_unlock_irqrestore(&gb_display_pdo_lock, flags);
	return i;
}

static NTSTATUS NTAPI nt_IoGetDeviceProperty(PDEVICE_OBJECT dev, ULONG prop, ULONG buf_len,
					     PVOID buf, PULONG res_len)
{
	char ascii[128];
	WCHAR wide[128];
	const char *str = NULL;
	bool multi_sz = false;
	ULONG need = 0;

	if (!dev || !res_len)
		return STATUS_INVALID_PARAMETER;
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoGetDeviceProperty(dev=%px prop=%u len=%u)\n",
			dev, prop, buf_len);

	switch (prop) {
	case 0: /* DevicePropertyDeviceDescription */
		if (gb_wddm_is_gpu_pdo(dev))
			str = "Glassbone VirtIO-GPU";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay"))
			str = "Microsoft Basic Display Driver";
		else if (gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "Microsoft Basic Render Driver";
		else if (gb_audio_is_device(dev))
			str = "Glassbone Audio Speakers";
		else if (gb_input_device_kind(dev) == 1)
			str = "HID-compliant mouse";
		else if (gb_input_device_kind(dev) == 2)
			str = "Standard PS/2 Keyboard";
		else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii)))
			str = "Generic PnP Monitor";
		else
			str = "Glassbone Root Device";
		break;
	case 1: /* DevicePropertyHardwareID */
	case 2: /* DevicePropertyCompatibleIDs */
	{
		char svc[64];

		if (gb_wddm_is_gpu_pdo(dev)) {
			strscpy(ascii, "PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01",
				sizeof(ascii));
		} else if (gb_audio_is_device(dev)) {
			strscpy(ascii, "ROOT\\GBAUDIO", sizeof(ascii));
		} else if (gb_input_device_kind(dev) == 1) {
			strscpy(ascii, "ROOT\\GLASSBONE_MOU", sizeof(ascii));
		} else if (gb_input_device_kind(dev) == 2) {
			strscpy(ascii, "ROOT\\GLASSBONE_KBD", sizeof(ascii));
		} else if (gb_host_pdo_service_name(dev, svc, sizeof(svc))) {
			snprintf(ascii, sizeof(ascii), "ROOT\\%s", svc);
		} else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))) {
			/* The device id, then the hardware ids: "DISPLAY\\X MONITOR\\X" */
			char *words = ascii;
			const char *id = strsep(&words, " ");

			if (words && words[0])
				id = strsep(&words, " ");
			memmove(ascii, id, strlen(id) + 1);
		} else {
			strscpy(ascii, "ROOT\\UNKNOWN", sizeof(ascii));
		}
		str = ascii;
		multi_sz = true;
		break;
	}
	case 5: /* DevicePropertyClassName */
		if (gb_audio_is_device(dev))
			str = "MEDIA";
		else if (gb_input_device_kind(dev) == 1)
			str = "Mouse";
		else if (gb_input_device_kind(dev) == 2)
			str = "Keyboard";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
			 gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "System";
		else
			str = gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii)) ? "Monitor" : "Display";
		break;
	case 6: /* DevicePropertyClassGuid */
		if (gb_audio_is_device(dev))
			str = "{4d36e96c-e325-11ce-bfc1-08002be10318}";
		else if (gb_input_device_kind(dev) == 1)
			str = "{4d36e96f-e325-11ce-bfc1-08002be10318}";
		else if (gb_input_device_kind(dev) == 2)
			str = "{4d36e96b-e325-11ce-bfc1-08002be10318}";
		else if (gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
			 gb_pnp_is_service_pdo(dev, "BasicRender"))
			str = "{4d36e97d-e325-11ce-bfc1-08002be10318}";
		else
			str = gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))
				? "{4d36e96e-e325-11ce-bfc1-08002be10318}"
				: "{4d36e968-e325-11ce-bfc1-08002be10318}";
		break;
	case 7: /* DevicePropertyDriverKeyName */
		if (gb_audio_is_device(dev)) {
			str = "{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_input_device_kind(dev) == 1) {
			str = "{4d36e96f-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_input_device_kind(dev) == 2) {
			str = "{4d36e96b-e325-11ce-bfc1-08002be10318}\\0000";
		} else if (gb_pnp_is_service_pdo(dev, "BasicDisplay")) {
			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicDisplay\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9000",
				ascii, sizeof(ascii));
			str = ascii;
		} else if (gb_pnp_is_service_pdo(dev, "BasicRender")) {
			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicRender\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9001",
				ascii, sizeof(ascii));
			str = ascii;
		} else if (gb_host_child_pdo_hwids(dev, ascii, sizeof(ascii))) {
			str = "{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000";
		} else {
			snprintf(ascii, sizeof(ascii),
				 "{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
				 gb_display_pdo_index(dev));
			str = ascii;
		}
		break;
	case 8: /* DevicePropertyManufacturer */
		str = (gb_wddm_is_gpu_pdo(dev) || gb_audio_is_device(dev)) ? "Glassbone" : "Microsoft";
		break;
	case 9: /* DevicePropertyFriendlyName */
		if (gb_audio_is_device(dev))
			str = "Glassbone Speakers";
		else if (gb_wddm_is_gpu_pdo(dev))
			str = "Glassbone VirtIO-GPU";
		else {
			*res_len = 0;
			return STATUS_OBJECT_NAME_NOT_FOUND;
		}
		break;
	case 10: /* DevicePropertyLocationInformation */
		if (gb_audio_is_device(dev))
			str = "Internal Audio Bus";
		else if (gb_wddm_is_gpu_pdo(dev))
			str = "PCI bus 0, device 1, function 0";
		else
			str = "Root";
		break;
	case 11: /* DevicePropertyPhysicalDeviceObjectName */
		if (gb_wddm_is_gpu_pdo(dev)) {
			str = "\\Device\\NTPNP_PCI0000";
		} else if (gb_audio_is_device(dev)) {
			str = "\\Device\\GbAudio";
		} else if (gb_input_device_kind(dev) == 1) {
			str = "\\Device\\PointerClass0";
		} else if (gb_input_device_kind(dev) == 2) {
			str = "\\Device\\KeyboardClass0";
		} else {
			snprintf(ascii, sizeof(ascii), "\\Device\\NTPNP_ROOT_%p", dev);
			str = ascii;
		}
		break;
	case 12: /* DevicePropertyBusTypeGuid */
	{
		static const u8 root_bus_guid[16] = {
			0xc8, 0xeb, 0xdf, 0xc8, 0x05, 0x62, 0xd0, 0x11,
			0x9b, 0x05, 0x00, 0xa0, 0xc9, 0x11, 0xe8, 0xc3
		};
		static const u8 pci_bus_guid[16] = {
			0xb0, 0xdf, 0xeb, 0xc8, 0x10, 0xb5, 0xd0, 0x11,
			0x80, 0xe5, 0x00, 0xa0, 0xc9, 0x25, 0x42, 0xe3
		};
		*res_len = 16;
		if (!buf || buf_len < 16)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, gb_wddm_is_gpu_pdo(dev) ? pci_bus_guid : root_bus_guid, 16);
		return STATUS_SUCCESS;
	}
	case 13: /* DevicePropertyLegacyBusType */
	case 14: /* DevicePropertyBusNumber */
	case 16: /* DevicePropertyAddress */
	case 17: /* DevicePropertyUINumber */
	{
		u32 val = (prop == 13 && gb_wddm_is_gpu_pdo(dev)) ? 5U /* PCIBus */ : 0U;
		*res_len = sizeof(u32);
		if (!buf || buf_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, &val, sizeof(u32));
		return STATUS_SUCCESS;
	}
	case 15: /* DevicePropertyEnumeratorName */
		str = gb_wddm_is_gpu_pdo(dev) ? "PCI" : "ROOT";
		break;
	case 18: /* DevicePropertyInstallState */
	{
		u32 inst = 0U; /* InstallStateInstalled */

		*res_len = sizeof(u32);
		if (!buf || buf_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, &inst, sizeof(u32));
		return STATUS_SUCCESS;
	}
	case 22: /* DevicePropertyContainerID */
		str = "{00000000-0000-0000-ffff-ffffffffffff}";
		break;
	default:
		*res_len = 0;
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	if (str) {
		int n = gb_ascii_to_utf16(str, wide, ARRAY_SIZE(wide) - 2);

		if (n < 0)
			n = 0;
		wide[n] = 0;
		if (multi_sz) {
			wide[n + 1] = 0;
			need = (ULONG)((n + 2) * sizeof(WCHAR));
		} else {
			need = (ULONG)((n + 1) * sizeof(WCHAR));
		}
		*res_len = need;
		if (!buf || buf_len < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(buf, wide, need);
		return STATUS_SUCCESS;
	}

	*res_len = 0;
	return STATUS_OBJECT_NAME_NOT_FOUND;
}

/* Real PnP Device & Device-Interface Property Store (DEVPROPKEY = GUID + ULONG pid = 20B) */
struct gb_pnp_prop_entry {
	struct list_head list;
	bool             is_iface;
	PDEVICE_OBJECT   pdo;
	char             sym_link[GLASSBONE_MAX_NAME];
	u8               prop_key[20];
	ULONG            prop_type;
	ULONG            data_size;
	void            *data;
};

static DEFINE_SPINLOCK(gb_pnp_prop_lock);

static LIST_HEAD(gb_pnp_props);

static void gb_pnp_props_remove_pdo(PDEVICE_OBJECT pdo)
{
	struct gb_pnp_prop_entry *e, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	if (!pdo)
		return;
	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_pnp_props, list) {
		if (!e->is_iface && e->pdo == pdo)
			list_move_tail(&e->list, &dead);
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &dead, list) {
		list_del(&e->list);
		kfree(e->data);
		kfree(e);
	}
}

static NTSTATUS gb_pnp_prop_set_common(bool is_iface, PDEVICE_OBJECT pdo,
				       const char *sym_link, const void *prop_key,
				       ULONG prop_type, ULONG size, const void *data)
{
	struct gb_pnp_prop_entry *e, *tmp;
	void *copy = NULL;
	unsigned long flags;

	if (!prop_key || (is_iface && (!sym_link || !sym_link[0])) || (!is_iface && !pdo))
		return STATUS_INVALID_PARAMETER;
	if (size > (64U * 1024U))
		return STATUS_INVALID_PARAMETER;

	if (size > 0 && data) {
		copy = kmemdup(data, size, GFP_KERNEL);
		if (!copy)
			return STATUS_INSUFFICIENT_RESOURCES;
	}

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(e, tmp, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (memcmp(e->prop_key, prop_key, 20) == 0) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, sym_link) : (e->pdo == pdo));
		if (same) {
			if (size == 0 || !data) {
				list_del(&e->list);
				spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
				kfree(e->data);
				kfree(e);
				kfree(copy);
				return STATUS_SUCCESS;
			}
			kfree(e->data);
			e->data = copy;
			e->data_size = size;
			e->prop_type = prop_type;
			spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
			return STATUS_SUCCESS;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);

	if (size == 0 || !data)
		return STATUS_SUCCESS;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e) {
		kfree(copy);
		return STATUS_INSUFFICIENT_RESOURCES;
	}
	e->is_iface = is_iface;
	e->pdo = pdo;
	if (is_iface)
		strscpy(e->sym_link, sym_link, sizeof(e->sym_link));
	memcpy(e->prop_key, prop_key, 20);
	e->prop_type = prop_type;
	e->data_size = size;
	e->data = copy;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_add_tail(&e->list, &gb_pnp_props);
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_pnp_prop_get_common(bool is_iface, PDEVICE_OBJECT pdo,
				       const char *sym_link, const void *prop_key,
				       ULONG size, PVOID data, PULONG req_sz, PULONG type)
{
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	NTSTATUS st = STATUS_OBJECT_NAME_NOT_FOUND;

	if (req_sz)
		*req_sz = 0;
	if (type)
		*type = 0;
	if (!prop_key || (is_iface && (!sym_link || !sym_link[0])) || (!is_iface && !pdo))
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (memcmp(e->prop_key, prop_key, 20) == 0) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, sym_link) : (e->pdo == pdo));
		if (same) {
			if (req_sz)
				*req_sz = e->data_size;
			if (type)
				*type = e->prop_type;
			if (!data || size < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				if (e->data_size > 0 && e->data)
					memcpy(data, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return st;
}

NTSTATUS gb_pnp_set_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG type,
			     ULONG size, PVOID data)
{
	return gb_pnp_prop_set_common(false, pdo, NULL, prop_key, type, size, data);
}

NTSTATUS gb_pnp_get_dev_prop(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG size,
			     PVOID data, PULONG req_sz, PULONG type)
{
	return gb_pnp_prop_get_common(false, pdo, NULL, prop_key, size, data, req_sz, type);
}

NTSTATUS gb_pnp_set_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG type,
			       ULONG size, PVOID data)
{
	char link_a[GLASSBONE_MAX_NAME];
	NTSTATUS st;

	if (!sym_link || !sym_link->Buffer)
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(sym_link, link_a, sizeof(link_a));
	st = gb_pnp_prop_set_common(true, NULL, link_a, prop_key, type, size, data);
	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IoSetDeviceInterfacePropertyData('%s', type=%u, sz=%u) -> 0x%08x\n",
			link_a, type, size, (u32)st);
	return st;
}

NTSTATUS gb_pnp_get_iface_prop(PUNICODE_STRING sym_link, PVOID prop_key, ULONG size,
			       PVOID data, PULONG req_sz, PULONG type)
{
	char link_a[GLASSBONE_MAX_NAME];

	if (!sym_link || !sym_link->Buffer)
		return STATUS_INVALID_PARAMETER;
	gb_utf16_to_ascii(sym_link, link_a, sizeof(link_a));
	return gb_pnp_prop_get_common(true, NULL, link_a, prop_key, size, data, req_sz, type);
}

static NTSTATUS NTAPI nt_IoGetDevicePropertyData(PDEVICE_OBJECT pdo, PVOID prop_key, ULONG lcid,
						 ULONG flags, ULONG size, PVOID data,
						 PULONG req_sz, PULONG type)
{
	NTSTATUS st;

	(void)lcid;
	(void)flags;
	st = gb_pnp_get_dev_prop(pdo, prop_key, size, data, req_sz, type);
	if (unlikely(gb_trace_nt || (gb_trace_session && gb_wddm_is_gpu_pdo(pdo)))) {
		const u32 *pk = (const u32 *)prop_key;

		pr_info("glassbone[trace]: IoGetDevicePropertyData(pdo=%px key=%08x-%08x-%08x-%08x pid=%u) -> 0x%08x\n",
			pdo, pk ? pk[0] : 0, pk ? pk[1] : 0, pk ? pk[2] : 0, pk ? pk[3] : 0,
			pk ? pk[4] : 0, (u32)st);
	}
	return st;
}

static NTSTATUS gb_cm_open_or_create_path_ex(const char *path, ULONG handle_attrs,
					     bool create, PHANDLE reg_h)
{
	WCHAR *wide;
	char *prefix;
	const char *p;
	ULONG disp = 0;
	NTSTATUS st;
	int n;

	if (!path || !path[0] || !reg_h)
		return STATUS_INVALID_PARAMETER;
	*reg_h = NULL;

	wide = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	prefix = kmalloc(512, GFP_KERNEL);
	if (!wide || !prefix) {
		kfree(wide);
		kfree(prefix);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	if (n <= 0) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	st = gb_cm_open_key(NULL, wide, (size_t)n, handle_attrs, reg_h);
	if (NT_SUCCESS(st) || !create)
		goto out;

	/* Create missing intermediate components under \Registry\Machine\... */
	for (p = path + 1; *p; p++) {
		size_t plen;
		HANDLE tmp = NULL;

		if (*p != '\\')
			continue;
		plen = (size_t)(p - path);
		if (plen >= 512 || plen <= 17)
			continue;
		memcpy(prefix, path, plen);
		prefix[plen] = '\0';
		n = gb_ascii_to_utf16(prefix, wide, 511);
		if (n > 0 && NT_SUCCESS(gb_cm_create_key(NULL, wide, (size_t)n, 0x00000240U,
							 NULL, 0, 1, &tmp, &disp)))
			gb_ob_close_handle(tmp);
	}

	n = gb_ascii_to_utf16(path, wide, 511);
	st = gb_cm_create_key(NULL, wide, (size_t)n, handle_attrs,
			      NULL, 0, 1 /* REG_OPTION_VOLATILE */, reg_h, &disp);
out:
	kfree(wide);
	kfree(prefix);
	return st;
}

static NTSTATUS gb_cm_open_or_create_path(const char *path, PHANDLE reg_h)
{
	return gb_cm_open_or_create_path_ex(path, 0x00000240U, true, reg_h);
}

static void gb_pnp_build_dev_reg_path(PDEVICE_OBJECT dev, const char *instance_id,
				      ULONG key_type, char *out, size_t cap)
{
	char hwids[192];

	if (gb_audio_is_device(dev)) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96c-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GBAUDIO\\0001\\Device Parameters", cap);
	} else if (gb_input_device_kind(dev) == 1) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96f-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_MOU\\0001\\Device Parameters", cap);
	} else if (gb_input_device_kind(dev) == 2) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96b-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_KBD\\0001\\Device Parameters", cap);
	} else if (gb_pnp_is_service_pdo(dev, "BasicDisplay")) {
		if (key_type & 2) {
			char drv_key[128];

			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicDisplay\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9000",
				drv_key, sizeof(drv_key));
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s",
				 drv_key);
		} else {
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\BasicDisplay\\0000\\Device Parameters", cap);
		}
	} else if (gb_pnp_is_service_pdo(dev, "BasicRender")) {
		if (key_type & 2) {
			char drv_key[128];

			gb_pnp_resolve_service_driver_key(
				"ROOT\\BasicRender\\0000",
				"{4d36e97d-e325-11ce-bfc1-08002be10318}\\9001",
				drv_key, sizeof(drv_key));
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s",
				 drv_key);
		} else {
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\BasicRender\\0000\\Device Parameters", cap);
		}
	} else if (gb_wddm_is_gpu_pdo(dev)) {
		if (key_type & 2)
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
				 gb_display_pdo_index(dev));
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01\\0000\\Device Parameters", cap);
	} else if (dev && gb_host_child_pdo_hwids(dev, hwids, sizeof(hwids))) {
		if (key_type & 2)
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e96e-e325-11ce-bfc1-08002be10318}\\0000", cap);
		else if (gb_devnode_instance(dev, hwids, sizeof(hwids)))
			snprintf(out, cap,
				 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
				 hwids);
		else
			strscpy(out, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\DISPLAY\\Default_Monitor\\0000\\Device Parameters", cap);
	} else if (instance_id && instance_id[0] && !(key_type & 2)) {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\%s\\Device Parameters",
			 instance_id);
	} else if (key_type & 2) {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\%04u",
			 gb_display_pdo_index(dev));
	} else {
		snprintf(out, cap,
			 "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\GLASSBONE_DISP\\%04u\\Device Parameters",
			 gb_display_pdo_index(dev));
	}
}

static NTSTATUS NTAPI nt_IoOpenDeviceRegistryKey(PDEVICE_OBJECT dev, ULONG key_type,
						 ACCESS_MASK access, PHANDLE reg_h)
{
	char path[256];
	NTSTATUS st;

	(void)access;
	if (!reg_h)
		return STATUS_INVALID_PARAMETER;
	*reg_h = NULL;

	/*
	 * PLUGPLAY_REGKEY_DEVICE = 1, PLUGPLAY_REGKEY_DRIVER = 2.
	 * Separate child-PDO (e.g. monitor) keys from display-adapter keys so
	 * driver/device parameters never collide.
	 */
	gb_pnp_build_dev_reg_path(dev, NULL, key_type, path, sizeof(path));

	st = gb_cm_open_or_create_path(path, reg_h);
	if (unlikely(gb_trace_nt) ||
	    (unlikely(gb_trace_session) &&
	     (gb_wddm_is_gpu_pdo(dev) || gb_pnp_is_service_pdo(dev, "BasicDisplay") ||
	      gb_pnp_is_service_pdo(dev, "BasicRender"))))
		pr_info("glassbone[trace]: IoOpenDeviceRegistryKey(dev=%px type=%u '%s') -> 0x%08x h=%px\n",
			dev, key_type, path, (u32)st, *reg_h);
	return st;
}

NTSTATUS gb_pnp_open_dev_reg_key(PDEVICE_OBJECT dev, ULONG key_type, PHANDLE reg_h)
{
	return nt_IoOpenDeviceRegistryKey(dev, key_type, 0x000F003FU, reg_h);
}

/* DEVPKEY_Device_InstanceId: {78c34fc8-104a-4aca-9ea4-524d52996e57}, pid=256 */
static const u8 gb_devpkey_instance_id[20] = {
	0xc8, 0x4f, 0xc3, 0x78, 0x4a, 0x10, 0xca, 0x4a,
	0x9e, 0xa4, 0x52, 0x4d, 0x52, 0x99, 0x6e, 0x57,
	0x00, 0x01, 0x00, 0x00
};

/* DEVPKEY_Device_* fmtid: {a45c254e-df1c-4efd-8020-67d146a850e0} */
static const GUID gb_fmtid_dev_prop = {
	0xa45c254eU, 0xdf1cU, 0x4efdU,
	{ 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0 }
};

/* DEVPKEY_Device_DevNodeStatus / ProblemCode fmtid: {4340a6c5-93fa-4706-972c-7b648008a5a7} */
static const GUID gb_fmtid_dev_status = {
	0x4340a6c5U, 0x93faU, 0x4706U,
	{ 0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7 }
};

/* DEVPKEY_DeviceInterface_* fmtid: {026e516e-b814-414b-83cd-856d6fef4822} */
static const GUID gb_fmtid_iface_prop = {
	0x026e516eU, 0xb814U, 0x414bU,
	{ 0x83, 0xcd, 0x85, 0x6d, 0x6f, 0xef, 0x48, 0x22 }
};

/* DEVPKEY_Device_ContainerId / InLocalMachineContainer: {8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c} */
static const GUID gb_fmtid_container_prop = {
	0x8c7ed206U, 0x3f8aU, 0x4827U,
	{ 0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c }
};

/* DEVPKEY_Device_IsPresent / PostInstallInProgress / IsRebootRequired: {540b947e-8b40-45bc-a8a2-6a0b894cbda2} */
static const GUID gb_fmtid_present_prop = {
	0x540b947eU, 0x8b40U, 0x45bcU,
	{ 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2 }
};

/* DEVPKEY_DeviceContainer_InstallInProgress (9), DEVPKEY_Device_InstallDate (100..102): {83da6326-97a6-4088-9453-a1923f573b29} */
static const GUID gb_fmtid_install_prop = {
	0x83da6326U, 0x97a6U, 0x4088U,
	{ 0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29 }
};

/* DEVPKEY_NAME: {b725f130-47ef-101a-a5f1-02608c9eebac}, pid=10 */
static const GUID gb_fmtid_name_prop = {
	0xb725f130U, 0x47efU, 0x101aU,
	{ 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac }
};

/* Base computer ContainerId GUID: {00000000-0000-0000-ffff-ffffffffffff} */
static const GUID gb_base_container_guid = {
	0x00000000U, 0x0000U, 0x0000U,
	{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }
};

static bool gb_pnp_utf16_bytes_eq_ascii(const void *data, u32 data_size, const char *ascii)
{
	const WCHAR *w = data;
	size_t wchars, i;

	if (!data || !ascii || data_size < sizeof(WCHAR))
		return false;
	wchars = data_size / sizeof(WCHAR);
	while (wchars > 0 && w[wchars - 1] == 0)
		wchars--;
	for (i = 0; i < wchars && ascii[i]; i++) {
		WCHAR c1 = w[i];
		WCHAR c2 = (unsigned char)ascii[i];

		if (c1 >= 'a' && c1 <= 'z')
			c1 -= 32;
		if (c2 >= 'a' && c2 <= 'z')
			c2 -= 32;
		if (c1 != c2)
			return false;
	}
	return i == wchars && ascii[i] == '\0';
}

static PDEVICE_OBJECT gb_pnp_find_pdo_by_instance_id(const char *instance_id)
{
	struct gb_pnp_prop_entry *e;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;

	if (!instance_id || !instance_id[0])
		return NULL;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		if (e->is_iface || !e->pdo)
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		if (gb_pnp_utf16_bytes_eq_ascii(e->data, e->data_size, instance_id)) {
			pdo = e->pdo;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return pdo;
}

static bool gb_pnp_iface_lookup_meta(const char *sym_link, bool *out_enabled,
				     GUID *out_guid, PDEVICE_OBJECT *out_pdo)
{
	struct gb_dev_iface_entry *ent;
	struct gb_pnp_prop_entry *pe;
	unsigned long flags;
	bool found = false;

	if (!sym_link || !sym_link[0])
		return false;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(ent->link, sym_link)) {
			if (out_enabled)
				*out_enabled = ent->enabled;
			if (out_guid)
				*out_guid = ent->guid;
			if (out_pdo)
				*out_pdo = ent->pdo;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
	if (found)
		return true;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(pe, &gb_pnp_props, list) {
		if (pe->is_iface && gb_pnp_iface_link_eq(pe->sym_link, sym_link)) {
			if (out_enabled)
				*out_enabled = true;
			if (out_guid)
				memset(out_guid, 0, sizeof(*out_guid));
			if (out_pdo)
				*out_pdo = NULL;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return found;
}

bool gb_pnp_validate_dev_instance(const char *instance_id)
{
	if (!instance_id || !instance_id[0])
		return true; /* NULL/empty targets HTREE\ROOT\0 */
	if (strcasecmp(instance_id, "HTREE\\ROOT\\0") == 0)
		return true;
	return gb_pnp_find_pdo_by_instance_id(instance_id) != NULL;
}

static void gb_pnp_pdo_class_guid(PDEVICE_OBJECT dev, GUID *out);

static bool gb_pnp_pdo_matches_id_filter_locked(PDEVICE_OBJECT pdo, const WCHAR *inst_w,
						size_t inst_bytes, const char *filter,
						size_t flen, u32 flags_in)
{
	if (flen == 0)
		return true;

	if (flags_in & 0x00000001U) {
		/* CM_GETIDLIST_FILTER_ENUMERATOR: match prefix before '\' (or full prefix) */
		size_t wchars = inst_bytes / sizeof(WCHAR), i;
		bool match = wchars >= flen;

		for (i = 0; match && i < flen; i++) {
			WCHAR c1 = inst_w[i];
			WCHAR c2 = (unsigned char)filter[i];

			if (c1 >= 'a' && c1 <= 'z')
				c1 -= 32;
			if (c2 >= 'a' && c2 <= 'z')
				c2 -= 32;
			if (c1 != c2)
				match = false;
		}
		if (!match || (wchars > flen && inst_w[flen] != '\\' && inst_w[flen] != 0))
			return false;
	}

	if (flags_in & (0x00000200U | 0x00000080U)) {
		/* CM_GETIDLIST_FILTER_CLASS (Win32 0x200 / CMApi wire 0x80): match ClassGuid */
		static const u8 pk_cls[20] = {
			0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
			0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
			10, 0, 0, 0
		};
		struct gb_pnp_prop_entry *pe;
		GUID cls = {};
		bool have = false;
		char gstr[48];

		list_for_each_entry(pe, &gb_pnp_props, list) {
			if (!pe->is_iface && pe->pdo == pdo &&
			    memcmp(pe->prop_key, pk_cls, 20) == 0 &&
			    pe->data && pe->data_size == sizeof(GUID)) {
				memcpy(&cls, pe->data, sizeof(GUID));
				have = true;
				break;
			}
		}
		if (!have)
			gb_pnp_pdo_class_guid(pdo, &cls);
		snprintf(gstr, sizeof(gstr),
			 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 cls.Data1, cls.Data2, cls.Data3,
			 cls.Data4[0], cls.Data4[1], cls.Data4[2], cls.Data4[3],
			 cls.Data4[4], cls.Data4[5], cls.Data4[6], cls.Data4[7]);
		if (strcasecmp(gstr, filter) != 0)
			return false;
	}

	if (flags_in & 0x00000002U) {
		/* CM_GETIDLIST_FILTER_SERVICE: match DEVPKEY_Device_Service */
		static const u8 pk_svc[20] = {
			0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
			0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0,
			6, 0, 0, 0
		};
		struct gb_pnp_prop_entry *pe;
		bool matched = false;

		list_for_each_entry(pe, &gb_pnp_props, list) {
			if (!pe->is_iface && pe->pdo == pdo &&
			    memcmp(pe->prop_key, pk_svc, 20) == 0 &&
			    pe->data && pe->data_size >= sizeof(WCHAR)) {
				matched = gb_pnp_utf16_bytes_eq_ascii(pe->data, pe->data_size,
								      filter);
				break;
			}
		}
		if (!matched)
			return false;
	}

	return true;
}

NTSTATUS gb_pnp_query_device_ids_utf16(const char *filter, u32 flags_in,
				       WCHAR **out_buf, size_t *out_bytes)
{
	/* The root of the device tree has no driver and so no device object, but it is listed. */
	static const WCHAR root[] = u"HTREE\\ROOT\\0";
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	size_t total_chars = 1;
	WCHAR *buf, *dst;
	size_t flen = filter ? strlen(filter) : 0;
	bool with_root = !flen;

	if (!out_buf || !out_bytes)
		return STATUS_INVALID_PARAMETER;
	if (with_root)
		total_chars += ARRAY_SIZE(root);

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		size_t wchars;

		if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		if (!gb_pnp_pdo_matches_id_filter_locked(e->pdo, e->data, e->data_size,
							 filter, flen, flags_in))
			continue;
		wchars = e->data_size / sizeof(WCHAR);
		while (wchars > 0 && ((const WCHAR *)e->data)[wchars - 1] == 0)
			wchars--;
		if (wchars > 0)
			total_chars += wchars + 1;
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);

	buf = kcalloc(total_chars + 1, sizeof(WCHAR), GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	dst = buf;
	if (with_root) {
		memcpy(dst, root, sizeof(root));
		dst += ARRAY_SIZE(root);
	}
	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		const WCHAR *w;
		size_t wchars;

		if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
			continue;
		if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
			continue;
		w = e->data;
		if (!gb_pnp_pdo_matches_id_filter_locked(e->pdo, w, e->data_size,
							 filter, flen, flags_in))
			continue;
		wchars = e->data_size / sizeof(WCHAR);
		while (wchars > 0 && w[wchars - 1] == 0)
			wchars--;
		if (wchars == 0 || (size_t)(dst - buf) + wchars + 2 > total_chars + 1)
			continue;
		memcpy(dst, w, wchars * sizeof(WCHAR));
		dst[wchars] = 0;
		dst += wchars + 1;
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	*dst = 0;

	*out_buf = buf;
	*out_bytes = ((size_t)(dst - buf) + 1) * sizeof(WCHAR);
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_get_related_dev_instance(const char *instance_id, u32 relation,
					 WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_pnp_prop_entry *e;
	unsigned long flags;
	bool is_root;

	if (!req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	if (!instance_id || !instance_id[0])
		instance_id = "HTREE\\ROOT\\0";

	is_root = (strcasecmp(instance_id, "HTREE\\ROOT\\0") == 0);
	if (!is_root && !gb_pnp_find_pdo_by_instance_id(instance_id))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	if (relation == 1U) { /* Parent */
		static const WCHAR root_w[] = u"HTREE\\ROOT\\0";
		u32 need = sizeof(root_w);

		if (is_root)
			return STATUS_NO_SUCH_DEVICE;
		*req_bytes = need;
		if (!out_buf || cap_bytes < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out_buf, root_w, need);
		return STATUS_SUCCESS;
	}

	if (relation == 2U && is_root) { /* First child of HTREE\ROOT\0 */
		NTSTATUS st = STATUS_NO_SUCH_DEVICE;

		spin_lock_irqsave(&gb_pnp_prop_lock, flags);
		list_for_each_entry(e, &gb_pnp_props, list) {
			if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
				continue;
			if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
				continue;
			*req_bytes = e->data_size;
			if (!out_buf || cap_bytes < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				memcpy(out_buf, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return st;
	}

	if (relation == 3U && !is_root) { /* Next sibling under HTREE\ROOT\0 */
		bool seen_self = false;
		NTSTATUS st = STATUS_NO_SUCH_DEVICE;

		spin_lock_irqsave(&gb_pnp_prop_lock, flags);
		list_for_each_entry(e, &gb_pnp_props, list) {
			if (e->is_iface || !e->pdo || !e->data || e->data_size < sizeof(WCHAR))
				continue;
			if (memcmp(e->prop_key, gb_devpkey_instance_id, 20) != 0)
				continue;
			if (!seen_self) {
				if (gb_pnp_utf16_bytes_eq_ascii(e->data, e->data_size, instance_id))
					seen_self = true;
				continue;
			}
			*req_bytes = e->data_size;
			if (!out_buf || cap_bytes < e->data_size) {
				st = STATUS_BUFFER_TOO_SMALL;
			} else {
				memcpy(out_buf, e->data, e->data_size);
				st = STATUS_SUCCESS;
			}
			break;
		}
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return st;
	}

	return STATUS_NO_SUCH_DEVICE;
}

NTSTATUS gb_pnp_get_object_prop_keys(bool is_iface, const char *object_name,
				     void *out_keys, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_pnp_prop_entry *e;
	PDEVICE_OBJECT pdo = NULL;
	unsigned long flags;
	u32 count = 0, need;
	u8 *dst = out_keys;

	if (!object_name || !object_name[0] || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, NULL, NULL, NULL))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	/* Standard synthesized driver/INF keys reported on audio/PnP devices */
	static const u8 synth_audio_keys[][20] = {
		/* DEVPKEY_Device_ConfigFlags {a45c254e-...}, 12 */
		{ 0x4e, 0x25, 0x5c, 0xa4, 0x1c, 0xdf, 0xfd, 0x4e,
		  0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0, 12, 0, 0, 0 },
		/* DEVPKEY_Device_DriverDate {a8b865dd-...}, 2 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 2, 0, 0, 0 },
		/* DEVPKEY_Device_DriverDesc {a8b865dd-...}, 4 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 4, 0, 0, 0 },
		/* DEVPKEY_Device_DriverInfSection {a8b865dd-...}, 6 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 6, 0, 0, 0 },
		/* DEVPKEY_Device_MatchingDeviceId {a8b865dd-...}, 8 */
		{ 0xdd, 0x65, 0xb8, 0xa8, 0x3d, 0x2e, 0x94, 0x40,
		  0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6, 8, 0, 0, 0 },
		/* DEVPKEY_Device_HasProblem {540b947e-...}, 6 */
		{ 0x7e, 0x94, 0x0b, 0x54, 0x40, 0x8b, 0xbc, 0x45,
		  0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2, 6, 0, 0, 0 },
		/* DEVPKEY_Device_InLocalMachineContainer {8c7ed206-...}, 4 */
		{ 0x06, 0xd2, 0x7e, 0x8c, 0x8a, 0x3f, 0x27, 0x48,
		  0xb3, 0xab, 0xae, 0x9e, 0x1f, 0xae, 0xfc, 0x6c, 4, 0, 0, 0 },
		/* DEVPKEY_Device_SessionId {83da6326-...}, 6 */
		{ 0x26, 0x63, 0xda, 0x83, 0xa6, 0x97, 0x88, 0x40,
		  0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 6, 0, 0, 0 },
		/* DEVPKEY_Device_InstallDate {83da6326-...}, 100 */
		{ 0x26, 0x63, 0xda, 0x83, 0xa6, 0x97, 0x88, 0x40,
		  0x94, 0x53, 0xa1, 0x92, 0x3f, 0x57, 0x3b, 0x29, 100, 0, 0, 0 },
	};
	bool want_synth = (!is_iface && pdo && gb_audio_is_device(pdo));
	u32 si;

	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, object_name) : (e->pdo == pdo));
		if (same)
			count++;
	}
	if (want_synth) {
		for (si = 0; si < ARRAY_SIZE(synth_audio_keys); si++) {
			bool dup = false;

			list_for_each_entry(e, &gb_pnp_props, list) {
				if (!e->is_iface && e->pdo == pdo &&
				    memcmp(e->prop_key, synth_audio_keys[si], 20) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup)
				count++;
		}
	}
	need = count * 20U;
	*req_bytes = need;
	if (need > 0 && (!out_keys || cap_bytes < need)) {
		spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
		return STATUS_BUFFER_TOO_SMALL;
	}
	list_for_each_entry(e, &gb_pnp_props, list) {
		bool same = (e->is_iface == is_iface) &&
			    (is_iface ? gb_pnp_iface_link_eq(e->sym_link, object_name) : (e->pdo == pdo));
		if (same && dst) {
			memcpy(dst, e->prop_key, 20U);
			dst += 20U;
		}
	}
	if (want_synth && dst) {
		for (si = 0; si < ARRAY_SIZE(synth_audio_keys); si++) {
			bool dup = false;

			list_for_each_entry(e, &gb_pnp_props, list) {
				if (!e->is_iface && e->pdo == pdo &&
				    memcmp(e->prop_key, synth_audio_keys[si], 20) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup) {
				memcpy(dst, synth_audio_keys[si], 20U);
				dst += 20U;
			}
		}
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	return STATUS_SUCCESS;
}

static const char *gb_pnp_iface_ref_suffix(const char *sym_link)
{
	const char *rbrace;

	if (!sym_link)
		return "";
	rbrace = strrchr(sym_link, '}');
	if (!rbrace || rbrace[1] != '\\')
		return "";
	return rbrace + 2;
}

static void gb_pnp_pdo_class_guid(PDEVICE_OBJECT dev, GUID *out)
{
	static const GUID cls_media = {
		0x4d36e96cU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_mouse = {
		0x4d36e96fU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_kbd = {
		0x4d36e96bU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_monitor = {
		0x4d36e96eU, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	static const GUID cls_display = {
		0x4d36e968U, 0xe325U, 0x11ceU,
		{ 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 }
	};
	char hwids[64];

	if (gb_audio_is_device(dev))
		*out = cls_media;
	else if (gb_input_device_kind(dev) == 1)
		*out = cls_mouse;
	else if (gb_input_device_kind(dev) == 2)
		*out = cls_kbd;
	else if (gb_host_child_pdo_hwids(dev, hwids, sizeof(hwids)))
		*out = cls_monitor;
	else
		*out = cls_display;
}

NTSTATUS gb_pnp_get_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, void *out_data, u32 cap_bytes,
				u32 *req_bytes, u32 *prop_type)
{
	PDEVICE_OBJECT pdo = NULL;
	bool iface_enabled = false;
	GUID iface_guid = {};
	ULONG rsz = 0, ptype = 0;
	u32 pid = 0;
	NTSTATUS st;

	if (!object_name || !object_name[0] || !prop_key || !req_bytes || !prop_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*prop_type = 0;

	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, &iface_enabled, &iface_guid, &pdo))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	st = gb_pnp_prop_get_common(is_iface, pdo, object_name, prop_key,
				    cap_bytes, out_data, &rsz, &ptype);
	if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
		*req_bytes = (u32)rsz;
		*prop_type = (u32)ptype;
		return st;
	}

	memcpy(&pid, (const u8 *)prop_key + 16, sizeof(pid));

	/* Synthesize standard PnP interface properties backed by real Ring-0 state. */
	if (is_iface && memcmp(prop_key, &gb_fmtid_iface_prop, sizeof(GUID)) == 0) {
		if (pid == 3U) { /* DEVPKEY_DeviceInterface_Enabled */
			s8 val = iface_enabled ? -1 : 0;

			*req_bytes = sizeof(val);
			*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
			if (!out_data || cap_bytes < sizeof(val))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &val, sizeof(val));
			return STATUS_SUCCESS;
		}
		if (pid == 4U) { /* DEVPKEY_DeviceInterface_ClassGuid */
			*req_bytes = sizeof(GUID);
			*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
			if (!out_data || cap_bytes < sizeof(GUID))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &iface_guid, sizeof(GUID));
			return STATUS_SUCCESS;
		}
		if (pid == 5U) { /* DEVPKEY_DeviceInterface_ReferenceString */
			const char *ref = gb_pnp_iface_ref_suffix(object_name);
			WCHAR wide[96];
			int n;
			u32 need;

			if (!ref || !ref[0])
				return STATUS_NOT_FOUND;
			n = gb_ascii_to_utf16(ref, wide, ARRAY_SIZE(wide) - 1);
			if (n <= 0)
				return STATUS_NOT_FOUND;
			wide[n] = 0;
			need = (u32)((n + 1) * sizeof(WCHAR));
			*req_bytes = need;
			*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
			if (!out_data || cap_bytes < need)
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, wide, need);
			return STATUS_SUCCESS;
		}
		if (pid == 6U) { /* DEVPKEY_DeviceInterface_Restricted */
			s8 val = 0; /* DEVPROP_FALSE */

			*req_bytes = sizeof(val);
			*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
			if (!out_data || cap_bytes < sizeof(val))
				return STATUS_BUFFER_TOO_SMALL;
			memcpy(out_data, &val, sizeof(val));
			return STATUS_SUCCESS;
		}
		return STATUS_NOT_FOUND;
	}

	/*
	 * Windows PnP / DevQuery exposes owning device properties (InstanceId,
	 * ContainerId, ClassGuid, IsPresent, DevNodeStatus, FriendlyName, etc.)
	 * directly on DeviceInterface objects. Fall back to the parent PDO.
	 */
	if (is_iface && memcmp(prop_key, &gb_fmtid_name_prop, sizeof(GUID)) == 0 && pid == 10U) {
		u8 fk[20];
		u32 fpid = 2U; /* DEVPKEY_DeviceInterface_FriendlyName */

		memcpy(fk, &gb_fmtid_iface_prop, 16);
		memcpy(fk + 16, &fpid, 4);
		st = gb_pnp_prop_get_common(true, NULL, object_name, fk,
					    cap_bytes, out_data, &rsz, &ptype);
		if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
			*req_bytes = (u32)rsz;
			*prop_type = (u32)ptype;
			return st;
		}
	}

	if (is_iface && pdo) {
		st = gb_pnp_prop_get_common(false, pdo, NULL, prop_key,
					    cap_bytes, out_data, &rsz, &ptype);
		if (st != STATUS_OBJECT_NAME_NOT_FOUND) {
			*req_bytes = (u32)rsz;
			*prop_type = (u32)ptype;
			return st;
		}
	}

	if (pdo) {
		if (memcmp(prop_key, &gb_fmtid_dev_prop, sizeof(GUID)) == 0) {
			ULONG io_prop = 0xFFFFFFFFU;
			u32 out_ptype = 0x12U; /* DEVPROP_TYPE_STRING */

			if (pid == 10U) { /* DEVPKEY_Device_ClassGuid */
				GUID cls;

				gb_pnp_pdo_class_guid(pdo, &cls);
				*req_bytes = sizeof(cls);
				*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
				if (!out_data || cap_bytes < sizeof(cls))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &cls, sizeof(cls));
				return STATUS_SUCCESS;
			}
			if (pid == 12U) { /* DEVPKEY_Device_ConfigFlags */
				u32 val = 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 6U && gb_audio_is_device(pdo)) { /* DEVPKEY_Device_Service */
				static const WCHAR svc_w[] = u"gbaudio";
				u32 need = sizeof(svc_w);

				*req_bytes = need;
				*prop_type = 0x12U;
				if (!out_data || cap_bytes < need)
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, svc_w, need);
				return STATUS_SUCCESS;
			}
			if (pid == 38U) { /* DEVPKEY_Device_BaseContainerId */
				*req_bytes = sizeof(GUID);
				*prop_type = 0x0DU;
				if (!out_data || cap_bytes < sizeof(GUID))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &gb_base_container_guid, sizeof(GUID));
				return STATUS_SUCCESS;
			}
			switch (pid) {
			case 2U:  io_prop = 0U;  out_ptype = 0x12U;   break; /* DeviceDesc */
			case 3U:  io_prop = 1U;  out_ptype = 0x2012U; break; /* HardwareIds */
			case 4U:  io_prop = 2U;  out_ptype = 0x2012U; break; /* CompatibleIds */
			case 9U:  io_prop = 5U;  out_ptype = 0x12U;   break; /* Class */
			case 11U: io_prop = 7U;  out_ptype = 0x12U;   break; /* Driver */
			case 13U: io_prop = 8U;  out_ptype = 0x12U;   break; /* Manufacturer */
			case 14U: io_prop = 9U;  out_ptype = 0x12U;   break; /* FriendlyName */
			case 15U: io_prop = 10U; out_ptype = 0x12U;   break; /* LocationInfo */
			case 16U: io_prop = 11U; out_ptype = 0x12U;   break; /* PDOName */
			case 21U: io_prop = 12U; out_ptype = 0x0DU;   break; /* BusTypeGuid */
			case 22U: io_prop = 13U; out_ptype = 0x07U;   break; /* LegacyBusType */
			case 23U: io_prop = 14U; out_ptype = 0x07U;   break; /* BusNumber */
			case 24U: io_prop = 15U; out_ptype = 0x12U;   break; /* EnumeratorName */
			case 30U: io_prop = 16U; out_ptype = 0x07U;   break; /* Address */
			case 36U: io_prop = 18U; out_ptype = 0x07U;   break; /* InstallState */
			default:  break;
			}
			if (io_prop != 0xFFFFFFFFU) {
				st = nt_IoGetDeviceProperty(pdo, io_prop, cap_bytes,
							    out_data, &rsz);
				*req_bytes = (u32)rsz;
				*prop_type = out_ptype;
				return (st == STATUS_OBJECT_NAME_NOT_FOUND) ? STATUS_NOT_FOUND : st;
			}
		} else if (memcmp(prop_key, &gb_fmtid_dev_status, sizeof(GUID)) == 0) {
			if (pid == 2U || pid == 3U) { /* DevNodeStatus / ProblemCode */
				/* DN_DRIVER_LOADED | DN_STARTED | DN_NT_ENUMERATOR | DN_NT_DRIVER */
				u32 val = (pid == 2U) ? 0x0180000AU : 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 8U) { /* DEVPKEY_Device_Parent */
				static const WCHAR root_w[] = u"HTREE\\ROOT\\0";
				u32 need = sizeof(root_w);

				*req_bytes = need;
				*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
				if (!out_data || cap_bytes < need)
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, root_w, need);
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_present_prop, sizeof(GUID)) == 0) {
			if (pid == 5U || pid == 6U || pid == 13U || pid == 16U) {
				/*
				 * 5  = DEVPKEY_Device_IsPresent (TRUE)
				 * 6  = DEVPKEY_Device_HasProblem (FALSE)
				 * 13 = DEVPKEY_Device_PostInstallInProgress (FALSE)
				 * 16 = DEVPKEY_Device_IsRebootRequired (FALSE)
				 */
				s8 val = (pid == 5U) ? -1 : 0;

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_install_prop, sizeof(GUID)) == 0) {
			if (pid == 6U) { /* DEVPKEY_Device_SessionId */
				u32 val = 0U;

				*req_bytes = sizeof(val);
				*prop_type = 0x07U; /* DEVPROP_TYPE_UINT32 */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 9U) { /* DEVPKEY_DeviceContainer_InstallInProgress */
				s8 val = 0; /* DEVPROP_FALSE */

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
			if (pid == 100U || pid == 101U || pid == 102U) {
				/* InstallDate (100) / FirstInstallDate (101) / LastArrivalDate (102) */
				u64 ft = (ktime_get_real_ns() / 100ULL) + 116444736000000000ULL;

				*req_bytes = sizeof(ft);
				*prop_type = 0x10U; /* DEVPROP_TYPE_FILETIME */
				if (!out_data || cap_bytes < sizeof(ft))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &ft, sizeof(ft));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_container_prop, sizeof(GUID)) == 0) {
			if (pid == 2U) { /* DEVPKEY_Device_ContainerId */
				*req_bytes = sizeof(GUID);
				*prop_type = 0x0DU; /* DEVPROP_TYPE_GUID */
				if (!out_data || cap_bytes < sizeof(GUID))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &gb_base_container_guid, sizeof(GUID));
				return STATUS_SUCCESS;
			}
			if (pid == 4U) { /* DEVPKEY_Device_InLocalMachineContainer */
				s8 val = -1; /* DEVPROP_TRUE */

				*req_bytes = sizeof(val);
				*prop_type = 0x11U; /* DEVPROP_TYPE_BOOLEAN */
				if (!out_data || cap_bytes < sizeof(val))
					return STATUS_BUFFER_TOO_SMALL;
				memcpy(out_data, &val, sizeof(val));
				return STATUS_SUCCESS;
			}
		} else if (memcmp(prop_key, &gb_fmtid_name_prop, sizeof(GUID)) == 0 &&
			   pid == 10U) { /* DEVPKEY_NAME -> FriendlyName or DeviceDesc */
			st = nt_IoGetDeviceProperty(pdo, 9U, cap_bytes, out_data, &rsz);
			if (st == STATUS_OBJECT_NAME_NOT_FOUND)
				st = nt_IoGetDeviceProperty(pdo, 0U, cap_bytes, out_data, &rsz);
			*req_bytes = (u32)rsz;
			*prop_type = 0x12U; /* DEVPROP_TYPE_STRING */
			return (st == STATUS_OBJECT_NAME_NOT_FOUND) ? STATUS_NOT_FOUND : st;
		} else {
			/* DEVPKEY_Device_Driver* {a8b865dd-2e3d-4094-ad97-e593a70c75d6} */
			static const GUID fmt_drv = {
				0xa8b865ddU, 0x2e3dU, 0x4094U,
				{ 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6 }
			};

			if (memcmp(prop_key, &fmt_drv, sizeof(GUID)) == 0) {
				const char *dstr = NULL;

				if (pid == 2U) { /* DriverDate */
					u64 ft = 133500000000000000ULL;

					*req_bytes = sizeof(ft);
					*prop_type = 0x10U; /* FILETIME */
					if (!out_data || cap_bytes < sizeof(ft))
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, &ft, sizeof(ft));
					return STATUS_SUCCESS;
				}
				if (pid == 14U || pid == 15U) { /* DriverRank / DriverLogoLevel */
					u32 val = (pid == 14U) ? 0x00FF0001U : 1U;

					*req_bytes = sizeof(val);
					*prop_type = 0x07U; /* UINT32 */
					if (!out_data || cap_bytes < sizeof(val))
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, &val, sizeof(val));
					return STATUS_SUCCESS;
				}
				switch (pid) {
				case 3U: /* DriverVersion */
					dstr = "10.0.26100.1";
					break;
				case 4U: /* DriverDesc */
					dstr = gb_audio_is_device(pdo) ? "Glassbone Audio" :
									 "Glassbone Device";
					break;
				case 5U: /* DriverInfPath */
					dstr = gb_audio_is_device(pdo) ? "gbaudio.inf" :
									 "glassbone.inf";
					break;
				case 6U: /* DriverInfSection */
					dstr = gb_audio_is_device(pdo) ? "GbAudio.NT" :
									 "Glassbone.NT";
					break;
				case 8U: /* MatchingDeviceId */
					dstr = gb_audio_is_device(pdo) ? "ROOT\\GBAUDIO" :
					       (gb_input_device_kind(pdo) == 1) ? "ROOT\\GLASSBONE_MOU" :
					       (gb_input_device_kind(pdo) == 2) ? "ROOT\\GLASSBONE_KBD" :
										  "ROOT\\GLASSBONE";
					break;
				case 9U: /* DriverProvider */
					dstr = "Glassbone";
					break;
				default:
					break;
				}
				if (dstr) {
					WCHAR dw[96];
					int dn = gb_ascii_to_utf16(dstr, dw, ARRAY_SIZE(dw) - 1);
					u32 need;

					if (dn <= 0)
						return STATUS_NOT_FOUND;
					dw[dn] = 0;
					need = (u32)((dn + 1) * sizeof(WCHAR));
					*req_bytes = need;
					*prop_type = 0x12U; /* STRING */
					if (!out_data || cap_bytes < need)
						return STATUS_BUFFER_TOO_SMALL;
					memcpy(out_data, dw, need);
					return STATUS_SUCCESS;
				}
			}
		}
	}

	return STATUS_NOT_FOUND;
}

NTSTATUS gb_pnp_set_object_prop(bool is_iface, const char *object_name,
				const void *prop_key, u32 prop_type,
				const void *data, u32 data_size)
{
	PDEVICE_OBJECT pdo = NULL;

	if (!object_name || !object_name[0] || !prop_key)
		return STATUS_INVALID_PARAMETER;
	if (is_iface) {
		if (!gb_pnp_iface_lookup_meta(object_name, NULL, NULL, NULL))
			return STATUS_OBJECT_NAME_NOT_FOUND;
	} else {
		pdo = gb_pnp_find_pdo_by_instance_id(object_name);
		if (!pdo)
			return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	return gb_pnp_prop_set_common(is_iface, pdo, object_name, prop_key, prop_type,
				      (prop_type == 0U) ? 0U : data_size, data);
}

NTSTATUS gb_pnp_get_iface_alias(const char *sym_link, const GUID *alias_guid,
				WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes)
{
	struct gb_dev_iface_entry *ent;
	PDEVICE_OBJECT pdo = NULL;
	const char *want_ref;
	char match_link[256];
	unsigned long flags;
	bool src_found = false, alias_found = false;
	size_t n;
	u32 need;

	if (!sym_link || !sym_link[0] || !alias_guid || !req_bytes)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry(ent, &gb_dev_ifaces, list) {
		if (gb_pnp_iface_link_eq(ent->link, sym_link)) {
			pdo = ent->pdo;
			src_found = true;
			break;
		}
	}
	if (src_found) {
		want_ref = gb_pnp_iface_ref_suffix(sym_link);
		list_for_each_entry(ent, &gb_dev_ifaces, list) {
			if (ent->pdo != pdo)
				continue;
			if (memcmp(&ent->guid, alias_guid, sizeof(GUID)) != 0)
				continue;
			if (strcasecmp(gb_pnp_iface_ref_suffix(ent->link), want_ref) != 0)
				continue;
			strscpy(match_link, ent->link, sizeof(match_link));
			alias_found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

	if (!src_found)
		return STATUS_OBJECT_NAME_NOT_FOUND;
	if (!alias_found)
		return (NTSTATUS)0xC00002B9L; /* STATUS_NO_INTERFACE */

	n = strlen(match_link);
	need = (u32)((n + 1) * sizeof(WCHAR));
	*req_bytes = need;
	if (!out_buf || cap_bytes < need)
		return STATUS_BUFFER_TOO_SMALL;

	gb_ascii_to_utf16(match_link, out_buf, n + 1);
	if (n >= 4 && out_buf[0] == '\\' && out_buf[1] == '?' &&
	    out_buf[2] == '?' && out_buf[3] == '\\')
		out_buf[1] = '\\';
	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_get_dev_reg_prop(const char *instance_id, u32 cm_drp,
				 void *out_data, u32 cap_bytes,
				 u32 *req_bytes, u32 *reg_type)
{
	PDEVICE_OBJECT pdo;
	u8 pk[20];
	u32 pid = 0, ptype = 0, rsz = 0;
	NTSTATUS st;

	if (!instance_id || !instance_id[0] || !req_bytes || !reg_type)
		return STATUS_INVALID_PARAMETER;
	*req_bytes = 0;
	*reg_type = 0;

	pdo = gb_pnp_find_pdo_by_instance_id(instance_id);
	if (!pdo)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	switch (cm_drp) {
	case 1U:  pid = 2U;  *reg_type = 1U; break; /* CM_DRP_DEVICEDESC -> REG_SZ */
	case 2U:  pid = 3U;  *reg_type = 7U; break; /* CM_DRP_HARDWAREID -> REG_MULTI_SZ */
	case 3U:  pid = 4U;  *reg_type = 7U; break; /* CM_DRP_COMPATIBLEIDS -> REG_MULTI_SZ */
	case 5U:  pid = 6U;  *reg_type = 1U; break; /* CM_DRP_SERVICE -> REG_SZ */
	case 8U:  pid = 9U;  *reg_type = 1U; break; /* CM_DRP_CLASS -> REG_SZ */
	case 9U: { /* CM_DRP_CLASSGUID -> REG_SZ "{xxxxxxxx-...}" */
		GUID g = {};
		char g_a[48];
		WCHAR g_w[48];
		int n;
		u32 need;

		memcpy(pk, &gb_fmtid_dev_prop, 16);
		pid = 10U;
		memcpy(pk + 16, &pid, 4);
		st = gb_pnp_get_object_prop(false, instance_id, pk, &g, sizeof(g), &rsz, &ptype);
		if (!NT_SUCCESS(st) || rsz != sizeof(GUID))
			return STATUS_NOT_FOUND;
		snprintf(g_a, sizeof(g_a),
			 "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
			 g.Data1, g.Data2, g.Data3,
			 g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
			 g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
		n = gb_ascii_to_utf16(g_a, g_w, ARRAY_SIZE(g_w) - 1);
		if (n <= 0)
			return STATUS_NOT_FOUND;
		g_w[n] = 0;
		need = (u32)((n + 1) * sizeof(WCHAR));
		*req_bytes = need;
		*reg_type = 1U; /* REG_SZ */
		if (!out_data || cap_bytes < need)
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out_data, g_w, need);
		return STATUS_SUCCESS;
	}
	case 10U: pid = 11U; *reg_type = 1U; break; /* CM_DRP_DRIVER -> REG_SZ */
	case 12U: pid = 13U; *reg_type = 1U; break; /* CM_DRP_MFG -> REG_SZ */
	case 13U: pid = 14U; *reg_type = 1U; break; /* CM_DRP_FRIENDLYNAME -> REG_SZ */
	case 15U: pid = 16U; *reg_type = 1U; break; /* CM_DRP_PHYSICAL_DEVICE_OBJECT_NAME -> REG_SZ */
	case 23U: pid = 24U; *reg_type = 1U; break; /* CM_DRP_ENUMERATOR_NAME -> REG_SZ */
	default:
		return STATUS_NOT_FOUND;
	}

	memcpy(pk, &gb_fmtid_dev_prop, 16);
	memcpy(pk + 16, &pid, 4);
	st = gb_pnp_get_object_prop(false, instance_id, pk, out_data, cap_bytes, req_bytes, &ptype);
	if (!NT_SUCCESS(st) && st != STATUS_BUFFER_TOO_SMALL)
		*reg_type = 0;
	return st;
}

NTSTATUS gb_pnp_open_user_dev_key(const char *instance_id, u32 cm_flags,
				  bool create, PHANDLE out_h)
{
	PDEVICE_OBJECT pdo;
	char *path;
	ULONG key_type;
	NTSTATUS st;

	if (!instance_id || !instance_id[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	pdo = gb_pnp_find_pdo_by_instance_id(instance_id);
	if (!pdo)
		return STATUS_OBJECT_NAME_NOT_FOUND;

	gb_audio_seed_registry();

	/* cm_flags low nibble: 1 = Hardware/Device (0x11), 2 = Software/Driver (0x12) */
	key_type = ((cm_flags & 0x0FU) == 2U) ? 2U : 1U;
	path = kmalloc(384, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	gb_pnp_build_dev_reg_path(pdo, instance_id, key_type, path, 384);
	/* Registered PDOs materialize their volatile Device/Driver key lazily. */
	(void)create;
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, true, out_h);
	if (unlikely(gb_trace_session)) {
		static atomic_t open_dev_log_cnt = ATOMIC_INIT(0);

		if (atomic_inc_return(&open_dev_log_cnt) <= 40)
			pr_info("glassbone[pnp]: OPEN_DEV_KEY pid=%d inst='%s' flags=0x%x path='%s' -> st=0x%08x h=%px\n",
				task_pid_nr(current), instance_id, cm_flags, path, (u32)st, *out_h);
	}
	kfree(path);
	return st;
}

NTSTATUS gb_pnp_open_user_iface_key(const char *sym_link, bool create, PHANDLE out_h)
{
	const char *body, *lbrace, *rbrace, *ref;
	char *path;
	size_t guid_len, base_len;
	NTSTATUS st;

	if (!sym_link || !sym_link[0] || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	if (!gb_pnp_iface_lookup_meta(sym_link, NULL, NULL, NULL))
		return STATUS_OBJECT_NAME_NOT_FOUND;

	gb_audio_seed_registry();

	body = gb_pnp_strip_dos_prefix(sym_link);
	lbrace = strrchr(body, '{');
	rbrace = lbrace ? strchr(lbrace, '}') : NULL;
	if (!lbrace || !rbrace || rbrace <= lbrace)
		return STATUS_OBJECT_NAME_INVALID;
	guid_len = (size_t)(rbrace - lbrace + 1);
	base_len = (size_t)(rbrace - body + 1);
	ref = (rbrace[1] == '\\' && rbrace[2]) ? (rbrace + 2) : "";

	path = kmalloc(512, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	snprintf(path, 512,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\DeviceClasses\\%.*s\\##?#%.*s\\#%s\\Device Parameters",
		 (int)guid_len, lbrace, (int)base_len, body, ref);
	/* Registered interfaces materialize their volatile Device Parameters key lazily. */
	(void)create;
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, true, out_h);
	if (unlikely(gb_trace_session)) {
		static atomic_t open_if_log_cnt = ATOMIC_INIT(0);

		if (atomic_inc_return(&open_if_log_cnt) <= 40)
			pr_info("glassbone[pnp]: OPEN_IFACE_KEY pid=%d link='%s' path='%s' -> st=0x%08x h=%px\n",
				task_pid_nr(current), sym_link, path, (u32)st, *out_h);
	}
	kfree(path);
	return st;
}

NTSTATUS gb_pnp_open_user_class_key(bool is_iface_class, const char *guid_str,
				    bool create, PHANDLE out_h)
{
	char *path;
	NTSTATUS st;

	if (!guid_str || guid_str[0] != '{' || !out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;

	path = kmalloc(256, GFP_KERNEL);
	if (!path)
		return STATUS_INSUFFICIENT_RESOURCES;
	snprintf(path, 256,
		 "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\%s\\%s",
		 is_iface_class ? "DeviceClasses" : "Class", guid_str);
	st = gb_cm_open_or_create_path_ex(path, 0x00000040U, create, out_h);
	kfree(path);
	return st;
}

static NTSTATUS NTAPI nt_IoRegisterPlugPlayNotification(ULONG ev_cat, ULONG ev_flags,
							PVOID ev_data, PDRIVER_OBJECT drv,
							PVOID cb_fn, PVOID ctx, PVOID *entry)
{
	struct gb_pnp_notif_entry *ne;
	unsigned long flags;

	(void)drv;
	if (!cb_fn || !entry)
		return STATUS_INVALID_PARAMETER;

	ne = kzalloc(sizeof(*ne), GFP_KERNEL);
	if (!ne)
		return STATUS_INSUFFICIENT_RESOURCES;

	ne->owner = gb_current_driver();
	ne->cat = ev_cat;
	ne->cb_fn = cb_fn;
	ne->ctx = ctx;
	if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data) {
		ne->guid = *(const GUID *)ev_data;
	} else if (ev_cat == GB_PNP_EVENT_CAT_TARGET_DEVICE) {
		ne->target = ev_data;
	}

	spin_lock_irqsave(&gb_pnp_notif_lock, flags);
	list_add_tail(&ne->list, &gb_pnp_notifs);
	spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

	*entry = ne;

	if (unlikely(gb_trace_nt || (gb_trace_session && !strcmp(current->comm, "gbctl")))) {
		if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data) {
			const GUID *g = (const GUID *)ev_data;

			pr_info("glassbone[pnp]: IoRegisterPlugPlayNotification(cat=%u flags=0x%x guid=%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x cb=%px) -> %px\n",
				ev_cat, ev_flags, g->Data1, g->Data2, g->Data3,
				g->Data4[0], g->Data4[1], g->Data4[2], g->Data4[3],
				g->Data4[4], g->Data4[5], g->Data4[6], g->Data4[7],
				cb_fn, ne);
		} else {
			pr_info("glassbone[pnp]: IoRegisterPlugPlayNotification(cat=%u flags=0x%x data=%px cb=%px) -> %px\n",
				ev_cat, ev_flags, ev_data, cb_fn, ne);
		}
	}

	if (ev_cat == GB_PNP_EVENT_CAT_DEV_IFACE && ev_data &&
	    (ev_flags & GB_PNPNOTIFY_INCLUDE_EXISTING)) {
		struct gb_dev_iface_entry *di;
		char (*links)[GLASSBONE_MAX_NAME];
		size_t n_links = 0, i;
		GUID want = *(const GUID *)ev_data;

		links = kmalloc_array(16, GLASSBONE_MAX_NAME, GFP_KERNEL);
		if (links) {
			spin_lock_irqsave(&gb_dev_iface_lock, flags);
			list_for_each_entry(di, &gb_dev_ifaces, list) {
				if (di->enabled &&
				    memcmp(&di->guid, &want, sizeof(GUID)) == 0 &&
				    n_links < 16) {
					strscpy(links[n_links], di->link, GLASSBONE_MAX_NAME);
					n_links++;
				}
			}
			spin_unlock_irqrestore(&gb_dev_iface_lock, flags);

			for (i = 0; i < n_links; i++)
				gb_pnp_deliver_dev_iface_notif(cb_fn, ctx, &want,
							       links[i], true);
			kfree(links);
		}
	}

	return STATUS_SUCCESS;
}

NTSTATUS gb_pnp_unregister_notification(PVOID entry)
{
	struct gb_pnp_notif_entry *ne, *tmp;
	struct gb_pnp_notif_entry *victim = NULL;
	unsigned long flags;

	if (!entry)
		return STATUS_INVALID_PARAMETER;

	spin_lock_irqsave(&gb_pnp_notif_lock, flags);
	list_for_each_entry_safe(ne, tmp, &gb_pnp_notifs, list) {
		if (ne == (struct gb_pnp_notif_entry *)entry) {
			list_del(&ne->list);
			victim = ne;
			break;
		}
	}
	spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

	kfree(victim);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_IoUnregisterPlugPlayNotification(PVOID entry)
{
	return gb_pnp_unregister_notification(entry);
}

static void NTAPI nt_IoRequestDeviceEject(PDEVICE_OBJECT pdo)
{
	(void)pdo;
}

static PVOID NTAPI nt_IoGetDmaAdapter(PDEVICE_OBJECT pdo, PVOID dev_desc, PULONG num_map_regs)
{
	(void)pdo;
	(void)dev_desc;
	if (num_map_regs)
		*num_map_regs = 0;
	return NULL;
}

void gb_pnp_forget(struct gb_loaded_driver *drv)
{
	struct gb_dev_iface_entry *di, *di_next;
	struct gb_pnp_notif_entry *n, *next;
	unsigned long flags;

	spin_lock_irqsave(&gb_pnp_notif_lock, flags);
	list_for_each_entry_safe(n, next, &gb_pnp_notifs, list) {
		if (drv && n->owner != drv)
			continue;
		list_del(&n->list);
		kfree(n);
	}
	spin_unlock_irqrestore(&gb_pnp_notif_lock, flags);

	spin_lock_irqsave(&gb_dev_iface_lock, flags);
	list_for_each_entry_safe(di, di_next, &gb_dev_ifaces, list)
		if (!drv || di->owner == drv)
			gb_dev_iface_remove_locked(di);
	spin_unlock_irqrestore(&gb_dev_iface_lock, flags);
}

void gb_pnp_exit(void)
{
	struct gb_pnp_prop_entry *p, *next;
	unsigned long flags;

	gb_pnp_forget(NULL);
	spin_lock_irqsave(&gb_pnp_prop_lock, flags);
	list_for_each_entry_safe(p, next, &gb_pnp_props, list) {
		list_del(&p->list);
		kfree(p->data);
		kfree(p);
	}
	spin_unlock_irqrestore(&gb_pnp_prop_lock, flags);
	spin_lock_irqsave(&gb_display_pdo_lock, flags);
	gb_display_pdo_count = 0;
	memset(gb_display_pdos, 0, sizeof(gb_display_pdos));
	spin_unlock_irqrestore(&gb_display_pdo_lock, flags);
}

static const struct nt_export_entry exports[] = {
	{ "IoRegisterDeviceInterface", (void *)nt_IoRegisterDeviceInterface },
	{ "IoSetDeviceInterfaceState", (void *)nt_IoSetDeviceInterfaceState },
	{ "IoGetDeviceInterfaces", (void *)nt_IoGetDeviceInterfaces },
	{ "IoGetDeviceProperty", (void *)nt_IoGetDeviceProperty },
	{ "IoGetDevicePropertyData", (void *)nt_IoGetDevicePropertyData },
	{ "IoOpenDeviceRegistryKey", (void *)nt_IoOpenDeviceRegistryKey },
	{ "IoRegisterPlugPlayNotification", (void *)nt_IoRegisterPlugPlayNotification },
	{ "IoUnregisterPlugPlayNotification", (void *)nt_IoUnregisterPlugPlayNotification },
	{ "IoRequestDeviceEject", (void *)nt_IoRequestDeviceEject },
	{ "IoGetDmaAdapter", (void *)nt_IoGetDmaAdapter },
};

const struct gb_export_table gb_io_pnp_export_table = GB_EXPORT_TABLE(exports);
