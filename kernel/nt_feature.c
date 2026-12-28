// SPDX-License-Identifier: GPL-2.0-only
/*
 * Feature configuration: which of Windows' features are on, from the registry.
 */
#include "nt_exports_internal.h"

/*
 * Registry-backed Windows 11 FeatureManagement (Velocity) reader.
 * Reads \Registry\Machine\SYSTEM\CurrentControlSet\Control\FeatureManagement\
 * {Overrides\<priority>\<id>, Definitions\Associations\<group_id>} directly
 * from the mounted SYSTEM hive without hardcoding any feature IDs.
 */
struct gb_feat_assoc {
	u32 obf_id;
	u32 group_id;
};

struct gb_feat_cache_entry {
	u32  feature_id;
	u32  flags;
	u32  variant_payload;
	bool found;
	bool valid;
};

#define GB_FEAT_CACHE_SIZE 256

#define GB_FEAT_ASSOC_MAX  65536U

static DEFINE_MUTEX(gb_feat_lock);

static bool gb_feat_loaded;

static u32 gb_feat_bucket_mask;

static struct gb_feat_assoc *gb_feat_assocs;

static u32 gb_feat_assoc_count;

static DEFINE_SPINLOCK(gb_feat_cache_lock);

static struct gb_feat_cache_entry gb_feat_cache[GB_FEAT_CACHE_SIZE];

static u32 gb_feat_obfuscate_id(u32 fid)
{
	u32 x = swab32(fid ^ 0x74161A4EU) ^ 0x8FB23D4FU;

	return rol32(x, 1) ^ 0x833EA8FFU;
}

static size_t gb_feat_ascii_to_w(WCHAR *dst, size_t cap, const char *src)
{
	size_t i = 0;

	while (i < cap && src[i]) {
		dst[i] = (WCHAR)(u8)src[i];
		i++;
	}
	return i;
}

static bool gb_feat_parse_u32_w(const WCHAR *w, size_t chars, u32 *out)
{
	u64 acc = 0;
	size_t i;

	if (!chars || chars > 10)
		return false;
	for (i = 0; i < chars; i++) {
		if (w[i] < (WCHAR)'0' || w[i] > (WCHAR)'9')
			return false;
		acc = acc * 10ULL + (u64)(w[i] - (WCHAR)'0');
		if (acc > U32_MAX)
			return false;
	}
	*out = (u32)acc;
	return true;
}

static int gb_feat_assoc_cmp(const void *a, const void *b)
{
	const struct gb_feat_assoc *fa = a;
	const struct gb_feat_assoc *fb = b;

	if (fa->obf_id < fb->obf_id)
		return -1;
	if (fa->obf_id > fb->obf_id)
		return 1;
	if (fa->group_id < fb->group_id)
		return -1;
	if (fa->group_id > fb->group_id)
		return 1;
	return 0;
}

static void gb_feat_ensure_loaded_locked(void)
{
	static const char ov_path_a[] =
		"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Overrides";
	static const char assoc_path_a[] =
		"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Definitions\\Associations";
	WCHAR path_w[128];
	size_t wlen;
	HANDLE ov_h = NULL, assoc_h = NULL;
	u8 *ebuf;
	u32 idx, needed;
	struct gb_feat_assoc *arr = NULL;
	u32 count = 0, cap = 0;

	if (gb_feat_loaded)
		return;

	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), ov_path_a);
	if (!NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &ov_h)))
		return;

	ebuf = kmalloc(256, GFP_KERNEL);
	if (!ebuf) {
		gb_ob_close_handle(ov_h);
		return;
	}

	gb_feat_bucket_mask = 0;
	for (idx = 0; idx < 64; idx++) {
		NTSTATUS st;
		u32 nbytes, bucket;

		needed = 0;
		st = gb_cm_enumerate_key(ov_h, idx, 0 /* KeyBasicInformation */,
					 ebuf, 256, &needed);
		if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
			continue;
		if (!NT_SUCCESS(st))
			break;
		nbytes = *(u32 *)(ebuf + 12);
		if (nbytes > 240U || (nbytes & 1U))
			continue;
		if (gb_feat_parse_u32_w((const WCHAR *)(ebuf + 16), nbytes / 2U, &bucket) &&
		    bucket < 16U)
			gb_feat_bucket_mask |= (u32)BIT(bucket);
	}
	gb_ob_close_handle(ov_h);

	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), assoc_path_a);
	if (NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &assoc_h))) {
		u8 *vbuf = kmalloc(256, GFP_KERNEL);

		if (vbuf) {
			for (idx = 0; idx < 4096; idx++) {
				NTSTATUS st;
				u32 nbytes, group_id, vidx;
				HANDLE grp_h = NULL;

				needed = 0;
				st = gb_cm_enumerate_key(assoc_h, idx, 0, ebuf, 256, &needed);
				if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL)
					continue;
				if (!NT_SUCCESS(st))
					break;
				nbytes = *(u32 *)(ebuf + 12);
				if (nbytes > 240U || (nbytes & 1U))
					continue;
				if (!gb_feat_parse_u32_w((const WCHAR *)(ebuf + 16),
							 nbytes / 2U, &group_id))
					continue;
				if (!NT_SUCCESS(gb_cm_open_key(assoc_h,
							       (const WCHAR *)(ebuf + 16),
							       nbytes / 2U, 0x00000240U, &grp_h)))
					continue;
				for (vidx = 0; vidx < 4096 && count < GB_FEAT_ASSOC_MAX; vidx++) {
					NTSTATUS vst;
					u32 vnbytes, obf_id, vneeded = 0;

					vst = gb_cm_enumerate_value(grp_h, vidx,
								    0 /* KeyValueBasicInformation */,
								    vbuf, 256, &vneeded);
					if (vst == STATUS_BUFFER_OVERFLOW ||
					    vst == STATUS_BUFFER_TOO_SMALL)
						continue;
					if (!NT_SUCCESS(vst))
						break;
					vnbytes = *(u32 *)(vbuf + 8);
					if (vnbytes > 240U || (vnbytes & 1U))
						continue;
					if (!gb_feat_parse_u32_w((const WCHAR *)(vbuf + 12),
								 vnbytes / 2U, &obf_id))
						continue;
					if (count == cap) {
						u32 ncap = cap ? min(cap * 2U, GB_FEAT_ASSOC_MAX) : 256U;
						struct gb_feat_assoc *narr;

						if (ncap <= cap)
							break;
						narr = kvmalloc_array(ncap, sizeof(*narr), GFP_KERNEL);
						if (!narr)
							break;
						if (arr && count)
							memcpy(narr, arr, count * sizeof(*narr));
						kvfree(arr);
						arr = narr;
						cap = ncap;
					}
					arr[count].obf_id = obf_id;
					arr[count].group_id = group_id;
					count++;
				}
				gb_ob_close_handle(grp_h);
			}
			kfree(vbuf);
		}
		gb_ob_close_handle(assoc_h);
	}
	kfree(ebuf);

	if (arr && count > 1U)
		sort(arr, count, sizeof(*arr), gb_feat_assoc_cmp, NULL);
	gb_feat_assocs = arr;
	gb_feat_assoc_count = count;
	smp_store_release(&gb_feat_loaded, true);

	if (unlikely(gb_trace_session))
		pr_info("glassbone[feat]: loaded FeatureManagement buckets=0x%x assocs=%u\n",
			gb_feat_bucket_mask, gb_feat_assoc_count);
}

static bool gb_feat_query_dword_val(HANDLE kh, const WCHAR *name, size_t chars, u32 *out)
{
	u8 buf[32];
	u32 needed = 0, type, dlen;

	if (!NT_SUCCESS(gb_cm_query_value(kh, name, chars, 2 /* KeyValuePartialInformation */,
					  buf, sizeof(buf), &needed)))
		return false;
	type = *(u32 *)(buf + 4);
	dlen = *(u32 *)(buf + 8);
	if (type != 4U /* REG_DWORD */ || dlen < 4U)
		return false;
	*out = *(u32 *)(buf + 12);
	return true;
}

static bool gb_feat_has_val(HANDLE kh, const WCHAR *name, size_t chars)
{
	u8 buf[32];
	u32 needed = 0;
	NTSTATUS st;

	st = gb_cm_query_value(kh, name, chars, 2 /* KeyValuePartialInformation */,
			       buf, sizeof(buf), &needed);
	return NT_SUCCESS(st) || st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL;
}

static bool gb_feat_read_override_key(u32 bucket, u32 key_id, bool from_assoc,
				      u32 *out_flags, u32 *out_payload)
{
	static const WCHAR w_enabled_state[] = {
		'E', 'n', 'a', 'b', 'l', 'e', 'd', 'S', 't', 'a', 't', 'e'
	};
	static const WCHAR w_variant[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't'
	};
	static const WCHAR w_payload_kind[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't', 'P', 'a', 'y', 'l', 'o', 'a', 'd', 'K', 'i', 'n', 'd'
	};
	static const WCHAR w_payload[] = {
		'V', 'a', 'r', 'i', 'a', 'n', 't', 'P', 'a', 'y', 'l', 'o', 'a', 'd'
	};
	static const WCHAR w_flight_id[] = {
		'F', 'l', 'i', 'g', 'h', 't', 'I', 'd'
	};
	char path_a[128];
	WCHAR path_w[128];
	size_t wlen;
	HANDLE kh = NULL;
	u32 enabled_state = 0, variant = 0, payload_kind = 0, payload = 0;
	u32 rep_prio;
	bool has_state, has_var, has_pk, has_pay, has_flight;

	snprintf(path_a, sizeof(path_a),
		 "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\FeatureManagement\\Overrides\\%u\\%u",
		 bucket, key_id);
	wlen = gb_feat_ascii_to_w(path_w, ARRAY_SIZE(path_w), path_a);
	if (!NT_SUCCESS(gb_cm_open_key(NULL, path_w, wlen, 0x00000240U, &kh)))
		return false;

	has_state = gb_feat_query_dword_val(kh, w_enabled_state,
					    ARRAY_SIZE(w_enabled_state), &enabled_state);
	has_var = gb_feat_query_dword_val(kh, w_variant, ARRAY_SIZE(w_variant), &variant);
	has_pk = gb_feat_query_dword_val(kh, w_payload_kind,
					 ARRAY_SIZE(w_payload_kind), &payload_kind);
	has_pay = gb_feat_query_dword_val(kh, w_payload, ARRAY_SIZE(w_payload), &payload);
	has_flight = gb_feat_has_val(kh, w_flight_id, ARRAY_SIZE(w_flight_id));
	gb_ob_close_handle(kh);

	if (!has_state && !has_var && !has_pk && !has_pay)
		return false;
	if (enabled_state == 0U && variant == 0U && payload_kind == 0U && payload == 0U)
		return false;

	rep_prio = (from_assoc && bucket == 15U) ? 0U : (bucket & 0xFU);
	*out_flags = rep_prio |
		     ((enabled_state & 3U) * 16U) |
		     ((bucket == 4U || has_flight) ? (u32)BIT(6) : 0U) |
		     ((variant & 0x3FU) * 256U) |
		     ((payload_kind & 3U) * 16384U);
	*out_payload = payload;
	return true;
}

static bool gb_feat_lookup_locked(u32 feature_id, u32 *out_flags, u32 *out_payload)
{
	u32 obf_id = gb_feat_obfuscate_id(feature_id);
	u32 lo = 0, hi = gb_feat_assoc_count, first = gb_feat_assoc_count, last = gb_feat_assoc_count;
	int bucket;

	if (gb_feat_assocs && gb_feat_assoc_count) {
		while (lo < hi) {
			u32 mid = lo + (hi - lo) / 2U;

			if (gb_feat_assocs[mid].obf_id < obf_id)
				lo = mid + 1U;
			else
				hi = mid;
		}
		if (lo < gb_feat_assoc_count && gb_feat_assocs[lo].obf_id == obf_id) {
			first = lo;
			last = lo;
			while (last < gb_feat_assoc_count && gb_feat_assocs[last].obf_id == obf_id)
				last++;
		}
	}

	for (bucket = 15; bucket >= 0; bucket--) {
		u32 i;

		if (!(gb_feat_bucket_mask & (u32)BIT(bucket)))
			continue;
		if (gb_feat_read_override_key((u32)bucket, obf_id, false, out_flags, out_payload))
			return true;
		for (i = first; i < last; i++) {
			if (gb_feat_read_override_key((u32)bucket, gb_feat_assocs[i].group_id,
						      true, out_flags, out_payload))
				return true;
		}
	}
	return false;
}

void gb_feat_exit(void)
{
	unsigned long iflags;

	mutex_lock(&gb_feat_lock);
	kvfree(gb_feat_assocs);
	gb_feat_assocs = NULL;
	gb_feat_assoc_count = 0;
	gb_feat_bucket_mask = 0;
	smp_store_release(&gb_feat_loaded, false);
	mutex_unlock(&gb_feat_lock);

	spin_lock_irqsave(&gb_feat_cache_lock, iflags);
	memset(gb_feat_cache, 0, sizeof(gb_feat_cache));
	spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
}

static NTSTATUS NTAPI nt_RtlQueryFeatureConfiguration(ULONG feature_id,
						      ULONG config_type,
						      ULONGLONG *change_stamp,
						      PVOID feature_config)
{
	u32 flags = 0, payload = 0;
	bool found = false, cached = false;
	NTSTATUS st;
	unsigned long iflags;

	if (change_stamp)
		*change_stamp = 1ULL;

	if (smp_load_acquire(&gb_feat_loaded)) {
		struct gb_feat_cache_entry *ce;

		spin_lock_irqsave(&gb_feat_cache_lock, iflags);
		ce = &gb_feat_cache[feature_id & (GB_FEAT_CACHE_SIZE - 1)];
		if (ce->valid && ce->feature_id == (u32)feature_id) {
			found = ce->found;
			flags = ce->flags;
			payload = ce->variant_payload;
			cached = true;
		}
		spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
	}

	if (!cached && !in_atomic() && !irqs_disabled()) {
		bool loaded_now;

		mutex_lock(&gb_feat_lock);
		gb_feat_ensure_loaded_locked();
		loaded_now = gb_feat_loaded;
		if (loaded_now)
			found = gb_feat_lookup_locked((u32)feature_id, &flags, &payload);
		mutex_unlock(&gb_feat_lock);

		if (loaded_now) {
			struct gb_feat_cache_entry *ce;

			spin_lock_irqsave(&gb_feat_cache_lock, iflags);
			ce = &gb_feat_cache[feature_id & (GB_FEAT_CACHE_SIZE - 1)];
			ce->feature_id = (u32)feature_id;
			ce->flags = flags;
			ce->variant_payload = payload;
			ce->found = found;
			ce->valid = true;
			spin_unlock_irqrestore(&gb_feat_cache_lock, iflags);
		}
	}

	if (found) {
		if (feature_config) {
			*(u32 *)((u8 *)feature_config + 0) = (u32)feature_id;
			*(u32 *)((u8 *)feature_config + 4) = flags;
			*(u32 *)((u8 *)feature_config + 8) = payload;
		}
		st = STATUS_SUCCESS;
	} else {
		if (feature_config)
			memset(feature_config, 0, 12);
		st = STATUS_NOT_FOUND;
	}

	if (unlikely(gb_trace_session)) {
		static atomic_t feat_logs = ATOMIC_INIT(0);

		if (!strcmp(current->comm, "gbctl") || atomic_inc_return(&feat_logs) <= 40)
			pr_info("glassbone[feat]: RtlQueryFeatureConfiguration comm=%s pid=%d id=%u(0x%x) type=%u -> st=%08x flags=%08x pay=%08x\n",
				current->comm, task_pid_vnr(current),
				(u32)feature_id, (u32)feature_id, (u32)config_type,
				(u32)st, found ? flags : 0U, found ? payload : 0U);
	}
	return st;
}

static ULONGLONG NTAPI nt_RtlQueryFeatureConfigurationChangeStamp(void)
{
	return 1ULL;
}

static NTSTATUS NTAPI nt_RtlRegisterFeatureConfigurationChangeNotification(PVOID cb,
									   PVOID ctx,
									   ULONGLONG *stamp,
									   PVOID *out_reg)
{
	(void)cb;
	(void)ctx;
	if (stamp)
		*stamp = 1ULL;
	if (out_reg)
		*out_reg = &gb_opaque_handle_sentinel;
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureConfigurationChangeNotification(PVOID reg)
{
	(void)reg;
}

static NTSTATUS NTAPI nt_RtlRegisterFeatureUsageProvider(PVOID provider, PVOID *out_reg)
{
	(void)provider;
	if (out_reg)
		*out_reg = &gb_opaque_handle_sentinel;
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlUnregisterFeatureUsageProvider(PVOID reg)
{
	(void)reg;
}

static NTSTATUS NTAPI nt_RtlArmFeatureUsageProviderFlushNotification(PVOID reg, PVOID cb, PVOID ctx)
{
	(void)reg;
	(void)cb;
	(void)ctx;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlRecordFeatureUsage(PVOID report, ULONG count)
{
	(void)report;
	(void)count;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlNotifyFeatureUsage(PVOID report)
{
	(void)report;
	return STATUS_SUCCESS;
}

static ULONGLONG NTAPI nt_RtlGetEnabledExtendedFeatures(ULONGLONG mask)
{
	return mask & 0x7ULL; /* x87 | SSE | AVX */
}

static const struct nt_export_entry exports[] = {
	{ "RtlQueryFeatureConfiguration", (void *)nt_RtlQueryFeatureConfiguration },
	{ "RtlQueryFeatureConfigurationChangeStamp", (void *)nt_RtlQueryFeatureConfigurationChangeStamp },
	{ "RtlRegisterFeatureConfigurationChangeNotification", (void *)nt_RtlRegisterFeatureConfigurationChangeNotification },
	{ "RtlUnregisterFeatureConfigurationChangeNotification", (void *)nt_RtlUnregisterFeatureConfigurationChangeNotification },
	{ "RtlRegisterFeatureUsageProvider", (void *)nt_RtlRegisterFeatureUsageProvider },
	{ "RtlUnregisterFeatureUsageProvider", (void *)nt_RtlUnregisterFeatureUsageProvider },
	{ "RtlArmFeatureUsageProviderFlushNotification", (void *)nt_RtlArmFeatureUsageProviderFlushNotification },
	{ "RtlRecordFeatureUsage", (void *)nt_RtlRecordFeatureUsage },
	{ "RtlNotifyFeatureUsage", (void *)nt_RtlNotifyFeatureUsage },
	{ "RtlGetEnabledExtendedFeatures", (void *)nt_RtlGetEnabledExtendedFeatures },
};

const struct gb_export_table gb_feature_export_table = GB_EXPORT_TABLE(exports);
