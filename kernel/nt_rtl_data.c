// SPDX-License-Identifier: GPL-2.0-only
/*
 * Data structures of the runtime library: bitmaps, trees, tables, registry values, compression.
 */
#include "nt_exports_internal.h"

static ULONG     gb_init_safe_boot_mode;

static NTSTATUS NTAPI nt_RtlGetVersion(PRTL_OSVERSIONINFOW info)
{
	if (!info)
		return STATUS_INVALID_PARAMETER;

	if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: RtlGetVersion(size=%u)\n",
			info->dwOSVersionInfoSize);

	info->dwMajorVersion = 10;
	info->dwMinorVersion = 0;
	info->dwBuildNumber = READ_ONCE(gb_nt_build_number) & 0xffff;
	info->dwPlatformId = 2;      /* VER_PLATFORM_WIN32_NT */
	info->szCSDVersion[0] = 0;

	if (info->dwOSVersionInfoSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
		PRTL_OSVERSIONINFOEXW ex = (PRTL_OSVERSIONINFOEXW)info;

		ex->wServicePackMajor = 0;
		ex->wServicePackMinor = 0;
		ex->wSuiteMask = (USHORT)gb_kuser_read_u32(0x2d0);
		ex->wProductType = 1;    /* VER_NT_WORKSTATION */
		ex->wReserved = 0;
	}
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlRandomEx(PULONG seed)
{
	u64 s;

	if (!seed)
		return get_random_u32() & 0x7FFFFFFFU;
	if (*seed == 0)
		*seed = get_random_u32() | 1U;
	s = ((u64)(*seed) * 0x7FFFFFEDULL + 0x7FFFFFC3ULL) % 0x7FFFFFFFULL;
	*seed = (ULONG)s;
	return (ULONG)s;
}

static size_t gb_wstr_len(const WCHAR *s, size_t max_chars)
{
	size_t n = 0;

	if (!s)
		return 0;
	while (n < max_chars && s[n])
		n++;
	return n;
}

static size_t gb_rtl_reg_build_path(ULONG relative_to, const WCHAR *path,
				    WCHAR *out, size_t max_chars)
{
	static const char *const prefixes[] = {
		"",                                                          /* 0: ABSOLUTE */
		"\\Registry\\Machine\\System\\CurrentControlSet\\Services",  /* 1: SERVICES */
		"\\Registry\\Machine\\System\\CurrentControlSet\\Control",   /* 2: CONTROL */
		"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion", /* 3 */
		"\\Registry\\Machine\\Hardware\\DeviceMap",                  /* 4: DEVICEMAP */
		"\\Registry\\User\\.Default",                                /* 5: USER */
	};
	ULONG base = relative_to & 0x00FFFFFFU;
	size_t pos = 0;
	size_t plen = gb_wstr_len(path, 512);

	if (base < ARRAY_SIZE(prefixes) && prefixes[base][0]) {
		int n = gb_ascii_to_utf16(prefixes[base], out, max_chars - 1);

		if (n > 0)
			pos = (size_t)n;
		if (plen > 0 && path[0] != '\\' && pos + 1 < max_chars)
			out[pos++] = '\\';
	}
	if (plen > 0) {
		size_t copy = min(plen, max_chars - 1 - pos);

		memcpy(out + pos, path, copy * sizeof(WCHAR));
		pos += copy;
	}
	out[pos] = 0;
	return pos;
}

static NTSTATUS gb_rtl_reg_open_or_create(ULONG relative_to, const WCHAR *path,
					  bool create, HANDLE *out_h, bool *out_close)
{
	WCHAR *full;
	size_t n;
	NTSTATUS st;

	*out_h = NULL;
	*out_close = false;
	if (relative_to & 0x40000000U) { /* RTL_REGISTRY_HANDLE */
		*out_h = (HANDLE)path;
		return *out_h ? STATUS_SUCCESS : STATUS_INVALID_HANDLE;
	}

	full = kmalloc_array(512, sizeof(WCHAR), GFP_KERNEL);
	if (!full)
		return STATUS_INSUFFICIENT_RESOURCES;
	n = gb_rtl_reg_build_path(relative_to, path, full, 512);
	if (n == 0) {
		kfree(full);
		return STATUS_OBJECT_NAME_INVALID;
	}

	st = gb_cm_open_key(NULL, full, n, 0x00000240U, out_h);
	if (!NT_SUCCESS(st) && create) {
		ULONG disp = 0;
		size_t seg;

		/* Create any missing intermediate components cleanly */
		for (seg = 1; seg <= n; seg++) {
			if (seg == n || full[seg] == '\\') {
				HANDLE tmp = NULL;
				NTSTATUS cst = gb_cm_open_key(NULL, full, seg, 0x00000240U, &tmp);

				if (!NT_SUCCESS(cst)) {
					cst = gb_cm_create_key(NULL, full, seg, 0x00000240U,
							       NULL, 0, 0, &tmp, &disp);
					if (cst == STATUS_CHILD_MUST_BE_VOLATILE)
						cst = gb_cm_create_key(NULL, full, seg, 0x00000240U,
								       NULL, 0, 1, &tmp, &disp);
				}
				if (NT_SUCCESS(cst)) {
					if (seg == n) {
						*out_h = tmp;
						st = STATUS_SUCCESS;
					} else {
						gb_ob_close_handle(tmp);
					}
				} else if (seg == n) {
					st = cst;
				}
			}
		}
	}
	kfree(full);
	if (NT_SUCCESS(st))
		*out_close = true;
	return st;
}

static NTSTATUS gb_rtl_reg_invoke_cb(PRTL_QUERY_REGISTRY_TABLE ent,
				     WCHAR *name,
				     ULONG vtype,
				     const void *vdata,
				     ULONG vlen,
				     PVOID context)
{
	if (vtype == 7 /* REG_MULTI_SZ */ &&
	    !(ent->Flags & RTL_QUERY_REGISTRY_NOEXPAND)) {
		const WCHAR *p = (const WCHAR *)vdata;
		const WCHAR *end = (vdata && vlen >= sizeof(WCHAR)) ?
				   (p + (vlen / sizeof(WCHAR))) : p;
		bool called = false;

		while (p < end && *p != 0) {
			const WCHAR *q = p;
			size_t wlen;
			WCHAR *tmp = NULL;
			const WCHAR *arg = p;
			NTSTATUS cb_st;

			while (q < end && *q != 0)
				q++;
			wlen = (size_t)(q - p);
			if (q == end) {
				tmp = kmalloc_array(wlen + 1, sizeof(WCHAR), GFP_KERNEL);
				if (!tmp)
					return STATUS_INSUFFICIENT_RESOURCES;
				memcpy(tmp, p, wlen * sizeof(WCHAR));
				tmp[wlen] = 0;
				arg = tmp;
			}
			cb_st = (NTSTATUS)gb_win64_call6(
				ent->QueryRoutine,
				(u64)(uintptr_t)name,
				1ULL /* REG_SZ */,
				(u64)(uintptr_t)arg,
				(u64)((wlen + 1) * sizeof(WCHAR)),
				(u64)(uintptr_t)context,
				(u64)(uintptr_t)ent->EntryContext);
			kfree(tmp);
			called = true;
			if (!NT_SUCCESS(cb_st))
				return cb_st;
			p = (q < end) ? (q + 1) : end;
		}
		if (!called)
			return (NTSTATUS)gb_win64_call6(
				ent->QueryRoutine,
				(u64)(uintptr_t)name,
				1ULL /* REG_SZ */,
				0ULL,
				0ULL,
				(u64)(uintptr_t)context,
				(u64)(uintptr_t)ent->EntryContext);
		return STATUS_SUCCESS;
	}
	return (NTSTATUS)gb_win64_call6(
		ent->QueryRoutine,
		(u64)(uintptr_t)name,
		(u64)vtype,
		(u64)(uintptr_t)vdata,
		(u64)vlen,
		(u64)(uintptr_t)context,
		(u64)(uintptr_t)ent->EntryContext);
}

static NTSTATUS NTAPI nt_RtlQueryRegistryValues(ULONG relative_to,
						const WCHAR *path,
						PRTL_QUERY_REGISTRY_TABLE query_table,
						PVOID context,
						PVOID environment)
{
	HANDLE root_h = NULL, cur_h = NULL;
	bool close_root = false, close_cur = false;
	NTSTATUS st, ret = STATUS_SUCCESS;
	u8 *vbuf = NULL;
	WCHAR *ename = NULL;
	size_t idx;

	(void)environment;
	if (!query_table)
		return STATUS_INVALID_PARAMETER;

	st = gb_rtl_reg_open_or_create(relative_to, path, false, &root_h, &close_root);
	if (unlikely(gb_trace_nt || gb_trace_session)) {
		bool do_log = gb_trace_nt || !strcmp(current->comm, "gbctl");

		if (!do_log && strncmp(current->comm, "gb_w32", 6) == 0) {
			static atomic_t gb_rtl_w32_qreg_cnt = ATOMIC_INIT(0);

			if (atomic_inc_return(&gb_rtl_w32_qreg_cnt) <= 40)
				do_log = true;
		}
		if (do_log) {
			char p_a[160] = "<handle>";

			if (!(relative_to & 0x40000000U) && path) {
				size_t pn = gb_wstr_len(path, 150);
				UNICODE_STRING u = { (USHORT)(pn * 2), (USHORT)(pn * 2), (WCHAR *)path };

				gb_utf16_to_ascii(&u, p_a, sizeof(p_a));
			}
			pr_info("glassbone[reg]: RtlQueryRegistryValues(comm=%s rel=0x%x, '%s') open->0x%08x\n",
				current->comm, relative_to, p_a, (u32)st);
		}
	}
	if (!NT_SUCCESS(st)) {
		if (relative_to & 0x80000000U) /* RTL_REGISTRY_OPTIONAL */
			return STATUS_SUCCESS;
		return st;
	}
	cur_h = root_h;

	vbuf = kmalloc(8192, GFP_KERNEL);
	ename = kmalloc_array(260, sizeof(WCHAR), GFP_KERNEL);
	if (!vbuf || !ename) {
		kfree(vbuf);
		kfree(ename);
		if (close_root)
			gb_ob_close_handle(root_h);
		return STATUS_INSUFFICIENT_RESOURCES;
	}

	for (idx = 0; idx < 256; idx++) {
		PRTL_QUERY_REGISTRY_TABLE ent = &query_table[idx];
		bool have_val = false;
		ULONG vtype = 0, vlen = 0;
		ULONG expected_type = (ent->Flags & 0x00000100U) ?
				      ((ent->DefaultType >> 24) & 0xFFU) : 0U;
		const void *vdata = NULL;

		if (!ent->QueryRoutine && !ent->Name)
			break;

		if (ent->Flags & RTL_QUERY_REGISTRY_TOPKEY) {
			if (close_cur) {
				gb_ob_close_handle(cur_h);
				close_cur = false;
			}
			cur_h = root_h;
		}

		if (ent->Flags & RTL_QUERY_REGISTRY_SUBKEY) {
			if (close_cur) {
				gb_ob_close_handle(cur_h);
				close_cur = false;
			}
			cur_h = root_h;
			if (root_h && ent->Name && ent->Name[0]) {
				HANDLE sub = NULL;
				size_t sn = gb_wstr_len(ent->Name, 256);

				if (NT_SUCCESS(gb_cm_open_key(root_h, ent->Name, sn, 0x00000240U, &sub))) {
					cur_h = sub;
					close_cur = true;
				} else {
					cur_h = NULL;
					if (ent->Flags & RTL_QUERY_REGISTRY_REQUIRED) {
						ret = STATUS_OBJECT_NAME_NOT_FOUND;
						break;
					}
				}
			}
			continue;
		}

		/* NOVALUE with QueryRoutine (with or without Name): invoke directly with REG_NONE */
		if ((ent->Flags & RTL_QUERY_REGISTRY_NOVALUE) &&
		    !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT) &&
		    ent->QueryRoutine) {
			NTSTATUS cb_st = gb_rtl_reg_invoke_cb(ent, ent->Name, 0, NULL, 0, context);

			if (!NT_SUCCESS(cb_st)) {
				ret = cb_st;
				break;
			}
			continue;
		}

		/* Name == NULL with QueryRoutine: enumerate every value in cur_h */
		if (!ent->Name && ent->QueryRoutine && !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT)) {
			u32 vidx;

			if (ent->Flags & RTL_QUERY_REGISTRY_NOVALUE) {
				NTSTATUS cb_st = gb_rtl_reg_invoke_cb(ent, NULL, 0, NULL, 0, context);

				if (!NT_SUCCESS(cb_st)) {
					ret = cb_st;
					break;
				}
				continue;
			}
			for (vidx = 0; cur_h && vidx < 4096; vidx++) {
				u32 needed = 0;
				NTSTATUS est = gb_cm_enumerate_value(
					cur_h, vidx, 1 /* KeyValueFullInformation */,
					vbuf, 8192, &needed);
				u32 etype, doff, dlen, nlen;
				size_t nchars;
				NTSTATUS cb_st;

				if (est == STATUS_NO_MORE_ENTRIES)
					break;
				if (!NT_SUCCESS(est) || needed < 20)
					continue;
				etype = *(const u32 *)(vbuf + 4);
				doff = *(const u32 *)(vbuf + 8);
				dlen = *(const u32 *)(vbuf + 12);
				nlen = *(const u32 *)(vbuf + 16);
				if (20U + nlen > 8192U || (u64)doff + dlen > 8192U)
					continue;
				nchars = min((size_t)(nlen / sizeof(WCHAR)), (size_t)259);
				memcpy(ename, vbuf + 20, nchars * sizeof(WCHAR));
				ename[nchars] = 0;
				cb_st = gb_rtl_reg_invoke_cb(
					ent, ename, etype,
					dlen ? (vbuf + doff) : NULL, dlen, context);
				if (!NT_SUCCESS(cb_st)) {
					ret = cb_st;
					break;
				}
			}
			if (!NT_SUCCESS(ret))
				break;
			continue;
		}

		if (cur_h && ent->Name && !(ent->Flags & RTL_QUERY_REGISTRY_NOVALUE)) {
			u32 needed = 0;
			size_t vn = gb_wstr_len(ent->Name, 256);
			NTSTATUS qst = gb_cm_query_value(cur_h, ent->Name, vn,
							 2 /* KeyValuePartialInformation */,
							 vbuf, 8192, &needed);

			if (NT_SUCCESS(qst) && needed >= 12) {
				vtype = *(const u32 *)(vbuf + 4);
				vlen = *(const u32 *)(vbuf + 8);
				if (12U + vlen <= 8192U) {
					if (12U + vlen + 2U <= 8192U) {
						vbuf[12U + vlen] = 0;
						vbuf[12U + vlen + 1U] = 0;
					}
					if (expected_type != 0 && vtype != expected_type) {
						bool compat = false;

						if (expected_type == 1U /* REG_SZ */ &&
						    !(ent->Flags & RTL_QUERY_REGISTRY_NOEXPAND)) {
							if (vtype == 2U /* REG_EXPAND_SZ */)
								compat = true;
							else if (vtype == 7U /* REG_MULTI_SZ */ &&
								 !(ent->Flags & RTL_QUERY_REGISTRY_DIRECT) &&
								 ent->QueryRoutine)
								compat = true;
						}
						if (!compat) {
							ret = STATUS_OBJECT_TYPE_MISMATCH;
							break;
						}
					}
					vdata = vbuf + 12;
					have_val = true;
				}
			}
			if (unlikely(gb_trace_nt || gb_trace_session)) {
				char vn_a[96];
				UNICODE_STRING vu = { (USHORT)(vn * 2), (USHORT)(vn * 2),
						      (WCHAR *)ent->Name };

				gb_utf16_to_ascii(&vu, vn_a, sizeof(vn_a));
				if (gb_trace_nt || !strcmp(current->comm, "gbctl") ||
				    strncasecmp(vn_a, "UserModeDriverName", 18) == 0 ||
				    strcasecmp(vn_a, "InstalledDisplayDrivers") == 0)
					pr_info("glassbone[reg]:   RtlQueryReg val '%s' comm=%s flags=0x%x def=0x%x qst=0x%08x type=%u len=%u cb=%u\n",
						vn_a, current->comm, ent->Flags, ent->DefaultType,
						(u32)qst, have_val ? vtype : 0U,
						have_val ? vlen : 0U, !!ent->QueryRoutine);
			}
		}

		if (!have_val) {
			ULONG def_type = ent->DefaultType & 0x00FFFFFFU;

			if (ent->DefaultData && def_type != 0) {
				vtype = def_type;
				vdata = ent->DefaultData;
				vlen = ent->DefaultLength;
				if (vlen == 0) {
					if (vtype == 1 || vtype == 2)
						vlen = (ULONG)((gb_wstr_len((const WCHAR *)vdata, 1024) + 1) *
							       sizeof(WCHAR));
					else if (vtype == 7) {
						const WCHAR *ms = (const WCHAR *)vdata;
						size_t mw = 0;

						while (mw + 1 < 2048 && !(ms[mw] == 0 && ms[mw + 1] == 0))
							mw++;
						vlen = (ULONG)((mw + 2) * sizeof(WCHAR));
					} else if (vtype == 4)
						vlen = sizeof(ULONG);
					else if (vtype == 11)
						vlen = sizeof(u64);
				}
				have_val = true;
			} else if (ent->Flags & RTL_QUERY_REGISTRY_REQUIRED) {
				ret = STATUS_OBJECT_NAME_NOT_FOUND;
				break;
			} else {
				continue;
			}
		}

		if (ent->Flags & RTL_QUERY_REGISTRY_DIRECT) {
			if (!ent->EntryContext)
				continue;
			if (vtype == 4 && vlen >= sizeof(ULONG)) { /* REG_DWORD */
				*(ULONG *)ent->EntryContext = *(const ULONG *)vdata;
			} else if (vtype == 11 && vlen >= sizeof(u64)) { /* REG_QWORD */
				*(u64 *)ent->EntryContext = *(const u64 *)vdata;
			} else if (vtype == 1 || vtype == 2) { /* REG_SZ / REG_EXPAND_SZ */
				PUNICODE_STRING dst = (PUNICODE_STRING)ent->EntryContext;
				size_t bytes = vlen;

				if (bytes >= sizeof(WCHAR) &&
				    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 1] == 0)
					bytes -= sizeof(WCHAR);
				if (!dst->Buffer) {
					dst->Buffer = gb_pool_alloc_common(bytes + sizeof(WCHAR),
									   0x67655252U, true);
					if (dst->Buffer)
						dst->MaximumLength = (USHORT)(bytes + sizeof(WCHAR));
				}
				if (dst->Buffer && dst->MaximumLength >= sizeof(WCHAR)) {
					size_t cp = min(bytes, (size_t)dst->MaximumLength - sizeof(WCHAR));

					memcpy(dst->Buffer, vdata, cp);
					dst->Buffer[cp / sizeof(WCHAR)] = 0;
					dst->Length = (USHORT)cp;
				}
			} else if (vtype == 7) { /* REG_MULTI_SZ */
				PUNICODE_STRING dst = (PUNICODE_STRING)ent->EntryContext;
				size_t bytes = vlen;

				if (!dst->Buffer && bytes > 0) {
					size_t alloc_sz = bytes;

					if (bytes < 2 * sizeof(WCHAR) ||
					    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 1] != 0 ||
					    ((const WCHAR *)vdata)[bytes / sizeof(WCHAR) - 2] != 0)
						alloc_sz = bytes + 2 * sizeof(WCHAR);
					dst->Buffer = gb_pool_alloc_common(alloc_sz, 0x67655252U, true);
					if (dst->Buffer)
						dst->MaximumLength = (USHORT)alloc_sz;
				}
				if (dst->Buffer && dst->MaximumLength > 0) {
					if (bytes > (size_t)dst->MaximumLength) {
						ret = STATUS_BUFFER_TOO_SMALL;
						break;
					}
					memcpy(dst->Buffer, vdata, bytes);
					dst->Length = (USHORT)bytes;
				}
			} else if (vtype == 3) { /* REG_BINARY */
				LONG cap = *(LONG *)ent->EntryContext;

				if (cap < 0) {
					size_t cp = min((size_t)vlen, (size_t)(-cap));

					memcpy(ent->EntryContext, vdata, cp);
				} else if (cap >= 8) {
					size_t cp = min((size_t)vlen, (size_t)(cap - 8));

					((ULONG *)ent->EntryContext)[0] = (ULONG)cp;
					((ULONG *)ent->EntryContext)[1] = vtype;
					memcpy((u8 *)ent->EntryContext + 8, vdata, cp);
				}
			} else if (unlikely(gb_trace_session)) {
				pr_info_ratelimited("glassbone[reg]: RtlQueryRegistryValues DIRECT unhandled vtype=%u vlen=%u\n",
						    vtype, vlen);
			}
		} else if (ent->QueryRoutine) {
			NTSTATUS cb_st = gb_rtl_reg_invoke_cb(
				ent, ent->Name, vtype, vdata, vlen, context);

			if (!NT_SUCCESS(cb_st)) {
				ret = cb_st;
				break;
			}
		}
	}

	if (unlikely(gb_trace_session && !NT_SUCCESS(ret) && (current->flags & PF_KTHREAD)))
		pr_info_ratelimited("glassbone[reg]: kRtlQueryRegistryValues failed rel=0x%x idx=%zu -> 0x%08x\n",
				    relative_to, idx, (u32)ret);
	kfree(vbuf);
	kfree(ename);
	if (close_cur)
		gb_ob_close_handle(cur_h);
	if (close_root)
		gb_ob_close_handle(root_h);
	return ret;
}

/* RTL_BITMAP */
static void NTAPI nt_RtlInitializeBitMap(PRTL_BITMAP bm, PULONG buf, ULONG size_bits)
{
	if (!bm)
		return;
	bm->SizeOfBitMap = size_bits;
	bm->Buffer = buf;
}

static void NTAPI nt_RtlClearAllBits(PRTL_BITMAP bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0, ((size_t)bm->SizeOfBitMap + 31) / 32 * sizeof(ULONG));
}

static void NTAPI nt_RtlSetAllBits(PRTL_BITMAP bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0xFF, ((size_t)bm->SizeOfBitMap + 31) / 32 * sizeof(ULONG));
}

static void NTAPI nt_RtlSetBit(PRTL_BITMAP bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit >> 5] |= (1U << (bit & 31));
}

static void NTAPI nt_RtlClearBit(PRTL_BITMAP bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit >> 5] &= ~(1U << (bit & 31));
}

static ULONG NTAPI nt_RtlTestBit(const RTL_BITMAP *bm, ULONG bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return 0;
	return (bm->Buffer[bit >> 5] & (1U << (bit & 31))) ? 1 : 0;
}

static ULONG NTAPI nt_RtlNumberOfSetBits(const RTL_BITMAP *bm)
{
	ULONG i, count = 0;

	if (!bm || !bm->Buffer)
		return 0;
	for (i = 0; i < bm->SizeOfBitMap; i++) {
		if (bm->Buffer[i >> 5] & (1U << (i & 31)))
			count++;
	}
	return count;
}

static ULONG NTAPI nt_RtlFindNextForwardRunClear(const RTL_BITMAP *bm, ULONG from_idx,
						PULONG start_run_idx)
{
	ULONG i, start, len = 0;

	if (start_run_idx)
		*start_run_idx = 0;
	if (!bm || !bm->Buffer || from_idx >= bm->SizeOfBitMap)
		return 0;
	i = from_idx;
	while (i < bm->SizeOfBitMap && nt_RtlTestBit(bm, i))
		i++;
	if (i >= bm->SizeOfBitMap) {
		if (start_run_idx)
			*start_run_idx = bm->SizeOfBitMap;
		return 0;
	}
	start = i;
	while (i < bm->SizeOfBitMap && !nt_RtlTestBit(bm, i)) {
		len++;
		i++;
	}
	if (start_run_idx)
		*start_run_idx = start;
	return len;
}

static void NTAPI nt_RtlInitializeBitMapEx(PGB_RTL_BITMAP_EX bm, ULONG64 *buf, ULONG64 size_bits)
{
	if (!bm)
		return;
	bm->SizeOfBitMap = size_bits;
	bm->Buffer = buf;
}

static void NTAPI nt_RtlClearAllBitsEx(PGB_RTL_BITMAP_EX bm)
{
	if (!bm || !bm->Buffer || bm->SizeOfBitMap == 0)
		return;
	memset(bm->Buffer, 0, (size_t)(((bm->SizeOfBitMap + 63ULL) / 64ULL) * sizeof(ULONG64)));
}

void NTAPI nt_RtlSetBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit / 64ULL] |= BIT_ULL(bit & 63ULL);
}

void NTAPI nt_RtlClearBitEx(PGB_RTL_BITMAP_EX bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return;
	bm->Buffer[bit / 64ULL] &= ~BIT_ULL(bit & 63ULL);
}

bool gb_bm_ex_test(const GB_RTL_BITMAP_EX *bm, ULONG64 bit)
{
	if (!bm || !bm->Buffer || bit >= bm->SizeOfBitMap)
		return false;
	return (bm->Buffer[bit / 64ULL] & BIT_ULL(bit & 63ULL)) != 0ULL;
}

static ULONG NTAPI nt_RtlAreBitsClearEx(const GB_RTL_BITMAP_EX *bm, ULONG64 start, ULONG64 count)
{
	ULONG64 i;

	if (!bm || !bm->Buffer || count == 0 || start >= bm->SizeOfBitMap ||
	    count > bm->SizeOfBitMap - start)
		return 0;
	for (i = 0; i < count; i++) {
		if (gb_bm_ex_test(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG64 NTAPI nt_RtlFindSetBitsEx(const GB_RTL_BITMAP_EX *bm, ULONG64 count, ULONG64 hint)
{
	ULONG64 start, i, run = 0;

	if (!bm || !bm->Buffer || count == 0 || count > bm->SizeOfBitMap)
		return ~0ULL;
	start = (hint < bm->SizeOfBitMap) ? hint : 0ULL;
	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG64 idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (gb_bm_ex_test(bm, idx)) {
			if (++run == count)
				return idx + 1ULL - count;
		} else {
			run = 0;
		}
	}
	return ~0ULL;
}

static void NTAPI nt_RtlIntersectBitMapsEx(PGB_RTL_BITMAP_EX bm1, const GB_RTL_BITMAP_EX *bm2)
{
	ULONG64 i, n;

	if (!bm1 || !bm1->Buffer || !bm2 || !bm2->Buffer)
		return;
	n = min(bm1->SizeOfBitMap, bm2->SizeOfBitMap);
	for (i = 0; i < n; i++) {
		if (gb_bm_ex_test(bm1, i) && !gb_bm_ex_test(bm2, i))
			nt_RtlClearBitEx(bm1, i);
	}
	for (; i < bm1->SizeOfBitMap; i++)
		nt_RtlClearBitEx(bm1, i);
}

static SIZE_T NTAPI nt_RtlNumberOfSetBitsUlongPtr(ULONG_PTR target)
{
	return (SIZE_T)hweight_long(target);
}

static ULONG NTAPI nt_RtlFindClearBitsAndSet(PRTL_BITMAP bm, ULONG num_to_find, ULONG hint_index)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num_to_find == 0 || num_to_find > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint_index < bm->SizeOfBitMap) ? hint_index : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (!nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num_to_find) {
				ULONG base = idx + 1 - num_to_find;
				ULONG k;

				for (k = 0; k < num_to_find; k++)
					nt_RtlSetBit(bm, base + k);
				return base;
			}
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

static NTSTATUS NTAPI nt_RtlQueryRegistryValuesEx(ULONG relative_to,
						  const WCHAR *path,
						  PRTL_QUERY_REGISTRY_TABLE query_table,
						  PVOID context,
						  PVOID environment)
{
	return nt_RtlQueryRegistryValues(relative_to, path, query_table, context, environment);
}

static NTSTATUS NTAPI nt_RtlWriteRegistryValue(ULONG relative_to,
					       const WCHAR *path,
					       const WCHAR *value_name,
					       ULONG value_type,
					       PVOID value_data,
					       ULONG value_len)
{
	HANDLE h = NULL;
	bool close_h = false;
	NTSTATUS st;
	size_t vn;

	if (!value_name)
		return STATUS_INVALID_PARAMETER;
	st = gb_rtl_reg_open_or_create(relative_to, path, true, &h, &close_h);
	if (!NT_SUCCESS(st))
		return st;
	vn = gb_wstr_len(value_name, 256);
	st = gb_cm_set_value(h, value_name, vn, value_type, (const u8 *)value_data, value_len);
	if (unlikely(gb_trace_nt)) {
		char vn_a[96];
		UNICODE_STRING u = { (USHORT)(vn * 2), (USHORT)(vn * 2), (WCHAR *)value_name };

		gb_utf16_to_ascii(&u, vn_a, sizeof(vn_a));
		pr_info("glassbone[trace]: RtlWriteRegistryValue(rel=%u, '%s', type=%u, len=%u) -> 0x%08x\n",
			relative_to, vn_a, value_type, value_len, (u32)st);
	}
	if (close_h)
		gb_ob_close_handle(h);
	return st;
}

static bool gb_read_header_part(void *dst, unsigned long addr, size_t len)
{
	bool failed;

	if (gb_is_kernel_va(addr))
		return copy_from_kernel_nofault(dst, (void *)addr, len) == 0;
	failed = !current->mm || copy_from_user(dst, (void __user *)addr, len);
	gb_uac_restore_if_active();
	return !failed;
}

static PVOID gb_read_nt_header(PVOID base, u64 size, const char **reason)
{
	unsigned long addr = (unsigned long)base;
	struct pe_dos_header dos;
	u32 sig;

	*reason = "dos-range";
	if (!addr || size < sizeof(dos) || addr > ULONG_MAX - sizeof(dos))
		return NULL;
	*reason = "dos-read";
	if (!gb_read_header_part(&dos, addr, sizeof(dos)))
		return NULL;
	*reason = "dos-signature";
	if (dos.e_magic != PE_DOS_SIGNATURE)
		return NULL;
	*reason = "nt-offset";
	if (dos.e_lfanew < sizeof(dos) || dos.e_lfanew > SZ_1M ||
	    dos.e_lfanew > size - sizeof(sig) ||
	    dos.e_lfanew > ULONG_MAX - addr - sizeof(sig) ||
	    gb_is_kernel_va(addr) != gb_is_kernel_va(addr + dos.e_lfanew))
		return NULL;
	*reason = "nt-read";
	if (!gb_read_header_part(&sig, addr + dos.e_lfanew, sizeof(sig)))
		return NULL;
	*reason = "nt-signature";
	return sig == PE_NT_SIGNATURE ? (PVOID)(addr + dos.e_lfanew) : NULL;
}

static PVOID NTAPI nt_RtlImageNtHeader(PVOID base)
{
	const char *reason;

	return gb_read_nt_header(base, U64_MAX, &reason);
}

PVOID NTAPI nt_RtlImageDirectoryEntryToData(PVOID base, BOOLEAN mapped_as_image,
						   USHORT dir_entry, PULONG size)
{
	const u8 *b = (const u8 *)base;
	const u8 *nt = (const u8 *)nt_RtlImageNtHeader(base);
	u16 magic;
	u32 rva, sz;

	(void)mapped_as_image;
	if (size)
		*size = 0;
	if (!nt || dir_entry >= 16)
		return NULL;
	magic = *(const u16 *)(nt + 24);
	if (magic == 0x020B) {
		rva = *(const u32 *)(nt + 24 + 112 + (u32)dir_entry * 8);
		sz  = *(const u32 *)(nt + 24 + 116 + (u32)dir_entry * 8);
	} else if (magic == 0x010B) {
		rva = *(const u32 *)(nt + 24 + 96 + (u32)dir_entry * 8);
		sz  = *(const u32 *)(nt + 24 + 100 + (u32)dir_entry * 8);
	} else {
		return NULL;
	}
	if (rva == 0 || sz == 0)
		return NULL;
	if (size)
		*size = sz;
	return (PVOID)(b + rva);
}

static PVOID NTAPI nt_RtlFindExportedRoutineByName(PVOID base, const char *routine_name)
{
	const u8 *b = (const u8 *)base;
	ULONG exp_sz = 0;
	const u8 *exp = (const u8 *)nt_RtlImageDirectoryEntryToData(base, 1, 0, &exp_sz);
	u32 num_names, funcs_rva, names_rva, ords_rva, i;

	if (!exp || !routine_name)
		return NULL;
	num_names = *(const u32 *)(exp + 24);
	funcs_rva = *(const u32 *)(exp + 28);
	names_rva = *(const u32 *)(exp + 32);
	ords_rva  = *(const u32 *)(exp + 36);
	for (i = 0; i < num_names; i++) {
		u32 nrva = *(const u32 *)(b + names_rva + i * 4);
		const char *ename = (const char *)(b + nrva);

		if (strcmp(ename, routine_name) == 0) {
			u16 ord = *(const u16 *)(b + ords_rva + i * 2);
			u32 frva = *(const u32 *)(b + funcs_rva + (u32)ord * 4);

			return (PVOID)(b + frva);
		}
	}
	return NULL;
}

static ULONG NTAPI nt_RtlComputeCrc32(ULONG partial_crc, const void *buf, SIZE_T len)
{
	const u8 *p = (const u8 *)buf;
	u32 crc = ~partial_crc;
	SIZE_T i;

	if (!p)
		return partial_crc;
	for (i = 0; i < len; i++) {
		int b;

		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (0xEDB88320U & (u32)(-(s32)(crc & 1)));
	}
	return ~crc;
}

static NTSTATUS NTAPI nt_RtlCheckRegistryKey(ULONG rel_to, const WCHAR *path)
{
	bool close = false;
	HANDLE h = NULL;
	NTSTATUS st = gb_rtl_reg_open_or_create(rel_to, path, false, &h, &close);

	if (NT_SUCCESS(st) && close)
		gb_ob_close_handle(h);
	return st;
}

static NTSTATUS NTAPI nt_RtlCreateRegistryKey(ULONG rel_to, const WCHAR *path)
{
	bool close = false;
	HANDLE h = NULL;
	NTSTATUS st = gb_rtl_reg_open_or_create(rel_to, path, true, &h, &close);

	if (NT_SUCCESS(st) && close)
		gb_ob_close_handle(h);
	return st;
}

static NTSTATUS NTAPI nt_RtlDeleteRegistryValue(ULONG rel_to, const WCHAR *path, const WCHAR *val)
{
	UNICODE_STRING name;
	bool close = false;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!val)
		return STATUS_INVALID_PARAMETER;
	st = gb_rtl_reg_open_or_create(rel_to, path, false, &h, &close);
	if (!NT_SUCCESS(st))
		return st;
	name.Buffer = (WCHAR *)val;
	name.Length = (USHORT)(gb_wstr_len(val, 256) * sizeof(WCHAR));
	name.MaximumLength = name.Length;
	st = gb_cm_delete_value(h, name.Buffer, name.Length / sizeof(WCHAR));
	if (close)
		gb_ob_close_handle(h);
	return st;
}

static ULONG NTAPI nt_RtlIsNtDdiVersionAvailable(ULONG ver)
{
	return (ver <= 0x0A000010U) ? 1 : 0; /* NTDDI_WIN11_GE (24H2+) */
}

static ULONG NTAPI nt_RtlGetNtGlobalFlags(void)
{
	return 0;
}

static NTSTATUS NTAPI nt_RtlGetCompressionWorkSpaceSize(USHORT fmt_eng, PULONG comp_ws, PULONG frag_ws)
{
	(void)fmt_eng;
	if (comp_ws)
		*comp_ws = 4096;
	if (frag_ws)
		*frag_ws = 4096;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlDecompressBuffer(USHORT fmt, PUCHAR dst, ULONG dst_len,
					     const UCHAR *src, ULONG src_len, PULONG final_len)
{
	(void)fmt;
	(void)dst;
	(void)dst_len;
	(void)src;
	(void)src_len;
	if (final_len)
		*final_len = 0;
	return STATUS_NOT_SUPPORTED;
}

static NTSTATUS NTAPI nt_RtlDecompressBufferEx(USHORT fmt, PUCHAR dst, ULONG dst_len,
					       const UCHAR *src, ULONG src_len,
					       PULONG final_len, PVOID workspace)
{
	(void)workspace;
	return nt_RtlDecompressBuffer(fmt, dst, dst_len, src, src_len, final_len);
}

static ULONG NTAPI nt_RtlFindClearBits(PRTL_BITMAP bm, ULONG num, ULONG hint)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num == 0 || num > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint < bm->SizeOfBitMap) ? hint : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (!nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num)
				return idx + 1 - num;
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

static ULONG NTAPI nt_RtlFindSetBits(PRTL_BITMAP bm, ULONG num, ULONG hint)
{
	ULONG start, i, run = 0;

	if (!bm || !bm->Buffer || num == 0 || num > bm->SizeOfBitMap)
		return 0xFFFFFFFFU;
	start = (hint < bm->SizeOfBitMap) ? hint : 0;

	for (i = 0; i < bm->SizeOfBitMap; i++) {
		ULONG idx = (start + i) % bm->SizeOfBitMap;

		if (idx == 0)
			run = 0;
		if (nt_RtlTestBit(bm, idx)) {
			run++;
			if (run == num)
				return idx + 1 - num;
		} else {
			run = 0;
		}
	}
	return 0xFFFFFFFFU;
}

static void NTAPI nt_RtlClearBits(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer)
		return;
	for (i = 0; i < num && (start + i) < bm->SizeOfBitMap; i++)
		nt_RtlClearBit(bm, start + i);
}

static void NTAPI nt_RtlSetBits(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer)
		return;
	for (i = 0; i < num && (start + i) < bm->SizeOfBitMap; i++)
		nt_RtlSetBit(bm, start + i);
}

static ULONG NTAPI nt_RtlAreBitsClear(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer || start + num > bm->SizeOfBitMap)
		return 0;
	for (i = 0; i < num; i++) {
		if (nt_RtlTestBit(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG NTAPI nt_RtlAreBitsSet(PRTL_BITMAP bm, ULONG start, ULONG num)
{
	ULONG i;

	if (!bm || !bm->Buffer || start + num > bm->SizeOfBitMap)
		return 0;
	for (i = 0; i < num; i++) {
		if (!nt_RtlTestBit(bm, start + i))
			return 0;
	}
	return 1;
}

static ULONG NTAPI nt_RtlNumberOfClearBits(PRTL_BITMAP bm)
{
	if (!bm)
		return 0;
	return bm->SizeOfBitMap - nt_RtlNumberOfSetBits(bm);
}

static NTSTATUS NTAPI nt_RtlImageNtHeaderEx(ULONG flags, PVOID base, ULONGLONG size, PVOID *out_nt)
{
	const char *reason = "output";
	NTSTATUS st = STATUS_INVALID_PARAMETER;
	PVOID nt;

	if (out_nt) {
		/* RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK omits the size bound,
		 * but never bypasses the checked kernel or user copy.
		 */
		nt = gb_read_nt_header(base, flags & 1 ? U64_MAX : size, &reason);
		st = gb_vm_store(out_nt, &nt, sizeof(nt));
		if (!NT_SUCCESS(st))
			reason = "output";
		else if (!nt)
			st = STATUS_INVALID_IMAGE_FORMAT;
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st))) {
		PEPROCESS proc = gb_ps_current_process();
		struct task_struct *task = proc ? gb_ps_get_task(proc) : NULL;

		gb_trace_image_failure("RtlImageNtHeaderEx", flags, task, st, reason);
		if (task)
			put_task_struct(task);
	}
	return st;
}

static NTSTATUS NTAPI nt_RtlCompressBuffer(USHORT fmt_eng, const UCHAR *uncomp, ULONG uncomp_sz,
					   PUCHAR comp, ULONG comp_sz, ULONG chunk_sz,
					   PULONG final_sz, PVOID workspace)
{
	(void)fmt_eng;
	(void)uncomp;
	(void)uncomp_sz;
	(void)comp;
	(void)comp_sz;
	(void)chunk_sz;
	(void)workspace;
	if (final_sz)
		*final_sz = 0;
	return STATUS_NOT_SUPPORTED;
}

static CCHAR NTAPI nt_RtlFindMostSignificantBit(ULONGLONG set)
{
	return set ? (CCHAR)__fls(set) : -1;
}

static CCHAR NTAPI nt_RtlFindLeastSignificantBit(ULONGLONG set)
{
	return set ? (CCHAR)__ffs(set) : -1;
}

/* Clean-room RTL_AVL_TABLE (0x68B) & RTL_GENERIC_TABLE (0x48B) with exact WDK x64 ABI */
struct gb_rtl_table_node {
	struct list_head list;
	ULONG            buf_size;
	u8               data[];
};

struct gb_rtl_avl_table_hdr {
	struct list_head          head;          /* +0x00 (BalancedRoot.Parent/LeftChild) */
	PVOID                     _pad_10[2];    /* +0x10 (RightChild, Balance/Reserved) */
	struct gb_rtl_table_node *enum_cursor;   /* +0x20 (OrderedPointer) */
	ULONG                     which_ordered; /* +0x28 (WhichOrderedElement) */
	ULONG                     count;         /* +0x2C (NumberGenericTableElements) */
	ULONG                     depth;         /* +0x30 (DepthOfTree) */
	ULONG                     _pad_34;       /* +0x34 */
	PVOID                     restart_key;   /* +0x38 (RestartKey) */
	ULONG                     delete_count;  /* +0x40 (DeleteCount) */
	ULONG                     _pad_44;       /* +0x44 */
	void                     *compare_fn;    /* +0x48 (CompareRoutine) */
	void                     *alloc_fn;      /* +0x50 (AllocateRoutine) */
	void                     *free_fn;       /* +0x58 (FreeRoutine) */
	PVOID                     table_ctx;     /* +0x60 (TableContext) */
};

_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, count) == 0x2C, "RTL_AVL_TABLE.NumberGenericTableElements");

_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, compare_fn) == 0x48, "RTL_AVL_TABLE.CompareRoutine");

_Static_assert(offsetof(struct gb_rtl_avl_table_hdr, table_ctx) == 0x60, "RTL_AVL_TABLE.TableContext");

_Static_assert(sizeof(struct gb_rtl_avl_table_hdr) == 0x68, "sizeof(RTL_AVL_TABLE)");

struct gb_rtl_gen_table_hdr {
	PVOID                     table_root;    /* +0x00 (TableRoot) */
	struct list_head          head;          /* +0x08 (InsertOrderList) */
	struct gb_rtl_table_node *enum_cursor;   /* +0x18 (OrderedPointer) */
	ULONG                     which_ordered; /* +0x20 (WhichOrderedElement) */
	ULONG                     count;         /* +0x24 (NumberGenericTableElements) */
	void                     *compare_fn;    /* +0x28 (CompareRoutine) */
	void                     *alloc_fn;      /* +0x30 (AllocateRoutine) */
	void                     *free_fn;       /* +0x38 (FreeRoutine) */
	PVOID                     table_ctx;     /* +0x40 (TableContext) */
};

_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, count) == 0x24, "RTL_GENERIC_TABLE.NumberGenericTableElements");

_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, compare_fn) == 0x28, "RTL_GENERIC_TABLE.CompareRoutine");

_Static_assert(offsetof(struct gb_rtl_gen_table_hdr, table_ctx) == 0x40, "RTL_GENERIC_TABLE.TableContext");

_Static_assert(sizeof(struct gb_rtl_gen_table_hdr) == 0x48, "sizeof(RTL_GENERIC_TABLE)");

static PVOID gb_rtl_table_lookup(PVOID table, struct list_head *head, void *compare_fn, PVOID buf)
{
	struct gb_rtl_table_node *n;

	if (!table || !buf || !compare_fn)
		return NULL;
	list_for_each_entry(n, head, list) {
		ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
						  (u64)(uintptr_t)table,
						  (u64)(uintptr_t)buf,
						  (u64)(uintptr_t)n->data);
		if (cmp == 2) /* GenericEqual */
			return n->data;
	}
	return NULL;
}

static PVOID gb_rtl_table_insert(PVOID table, struct list_head *head, ULONG *count,
				 void *compare_fn, void *alloc_fn,
				 PVOID buf, ULONG buf_sz, PBOOLEAN new_elem)
{
	struct gb_rtl_table_node *n;
	PVOID existing;

	if (!table || !buf) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	existing = gb_rtl_table_lookup(table, head, compare_fn, buf);
	if (existing) {
		if (new_elem)
			*new_elem = 0;
		return existing;
	}
	if (alloc_fn)
		n = (struct gb_rtl_table_node *)(uintptr_t)gb_win64_call2(
			alloc_fn, (u64)(uintptr_t)table,
			(u64)(sizeof(*n) + buf_sz));
	else
		n = gb_pool_alloc_common(sizeof(*n) + buf_sz, 0x6C764152U, true);
	if (!n) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	n->buf_size = buf_sz;
	memcpy(n->data, buf, buf_sz);
	if (compare_fn) {
		struct gb_rtl_table_node *pos;
		bool inserted = false;

		list_for_each_entry(pos, head, list) {
			ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
							  (u64)(uintptr_t)table,
							  (u64)(uintptr_t)buf,
							  (u64)(uintptr_t)pos->data);
			if (cmp == 0) { /* GenericLessThan: insert before pos */
				list_add_tail(&n->list, &pos->list);
				inserted = true;
				break;
			}
		}
		if (!inserted)
			list_add_tail(&n->list, head);
	} else {
		list_add_tail(&n->list, head);
	}
	(*count)++;
	if (new_elem)
		*new_elem = 1;
	return n->data;
}

static BOOLEAN gb_rtl_table_delete(PVOID table, struct list_head *head, ULONG *count,
				   struct gb_rtl_table_node **cursor,
				   void *compare_fn, void *free_fn, PVOID buf)
{
	struct gb_rtl_table_node *n, *tmp;

	if (!table || !buf || !compare_fn)
		return 0;
	list_for_each_entry_safe(n, tmp, head, list) {
		ULONG cmp = (ULONG)gb_win64_call3(compare_fn,
						  (u64)(uintptr_t)table,
						  (u64)(uintptr_t)buf,
						  (u64)(uintptr_t)n->data);
		if (cmp == 2) {
			if (*cursor == n)
				*cursor = NULL;
			list_del(&n->list);
			if (*count > 0)
				(*count)--;
			if (free_fn)
				gb_win64_call2(free_fn, (u64)(uintptr_t)table, (u64)(uintptr_t)n);
			else
				nt_ExFreePool(n);
			return 1;
		}
	}
	return 0;
}

/* A table of zeros is an empty one: win32k cleans up processes whose tables were never set up. */
static bool gb_rtl_table_is_empty(const struct list_head *head)
{
	return !head->next || list_empty(head);
}

static PVOID gb_rtl_table_enum(struct list_head *head, struct gb_rtl_table_node **cursor,
			       BOOLEAN restart)
{
	if (gb_rtl_table_is_empty(head))
		return NULL;
	if (restart || !*cursor) {
		*cursor = list_first_entry(head, struct gb_rtl_table_node, list);
		return (*cursor)->data;
	}
	if (list_is_last(&(*cursor)->list, head)) {
		*cursor = NULL;
		return NULL;
	}
	*cursor = list_next_entry(*cursor, list);
	return (*cursor)->data;
}

static PVOID gb_rtl_table_enum_nosplay(struct list_head *head, PVOID *restart_key)
{
	struct gb_rtl_table_node *cur;

	if (!restart_key || gb_rtl_table_is_empty(head))
		return NULL;
	cur = (struct gb_rtl_table_node *)(*restart_key);
	if (!cur) {
		cur = list_first_entry(head, struct gb_rtl_table_node, list);
		*restart_key = cur;
		return cur->data;
	}
	if (list_is_last(&cur->list, head)) {
		*restart_key = NULL;
		return NULL;
	}
	cur = list_next_entry(cur, list);
	*restart_key = cur;
	return cur->data;
}

static PVOID gb_rtl_table_get_elem(struct list_head *head, ULONG idx)
{
	struct gb_rtl_table_node *n;
	ULONG i = 0;

	if (gb_rtl_table_is_empty(head))
		return NULL;
	list_for_each_entry(n, head, list) {
		if (i == idx)
			return n->data;
		i++;
	}
	return NULL;
}

static void NTAPI nt_RtlInitializeGenericTableAvl(PVOID table, void *compare_fn, void *alloc_fn,
						  void *free_fn, PVOID ctx)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	if (!t)
		return;
	memset(t, 0, sizeof(*t));
	INIT_LIST_HEAD(&t->head);
	t->compare_fn = compare_fn;
	t->alloc_fn = alloc_fn;
	t->free_fn = free_fn;
	t->table_ctx = ctx;
}

static PVOID NTAPI nt_RtlLookupElementGenericTableAvl(PVOID table, PVOID buf)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_lookup(table, &t->head, t->compare_fn, buf) : NULL;
}

static PVOID NTAPI nt_RtlInsertElementGenericTableAvl(PVOID table, PVOID buf, ULONG buf_sz,
						      PBOOLEAN new_elem)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	if (!t) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	return gb_rtl_table_insert(table, &t->head, &t->count, t->compare_fn, t->alloc_fn,
				   buf, buf_sz, new_elem);
}

static ULONG NTAPI nt_RtlDeleteElementGenericTableAvl(PVOID table, PVOID buf)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;
	BOOLEAN ok;

	if (!t)
		return 0;
	ok = gb_rtl_table_delete(table, &t->head, &t->count, &t->enum_cursor,
				 t->compare_fn, t->free_fn, buf);
	if (ok)
		t->delete_count++;
	return ok;
}

#ifndef STATUS_NO_MORE_MATCHES
#define STATUS_NO_MORE_MATCHES   ((NTSTATUS)0xC0000273L)
#endif

static PVOID NTAPI nt_RtlEnumerateGenericTableLikeADirectory(PVOID table,
							     void *match_fn,
							     PVOID match_data,
							     ULONG next_flag,
							     PVOID *restart_key,
							     PULONG delete_count,
							     PVOID buffer)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;
	struct gb_rtl_table_node *cur = NULL;
	bool key_valid = false;

	if (!t)
		return NULL;
	if (list_empty(&t->head)) {
		if (restart_key)
			*restart_key = NULL;
		if (delete_count)
			*delete_count = t->delete_count;
		return NULL;
	}

	if (restart_key && *restart_key &&
	    (!delete_count || *delete_count == t->delete_count)) {
		/* Verify *restart_key still lives in t->head before dereferencing. */
		struct gb_rtl_table_node *probe;

		list_for_each_entry(probe, &t->head, list) {
			if ((PVOID)probe == *restart_key) {
				cur = probe;
				key_valid = true;
				break;
			}
		}
	}

	if (key_valid) {
		if (next_flag) {
			if (list_is_last(&cur->list, &t->head)) {
				*restart_key = NULL;
				if (delete_count)
					*delete_count = t->delete_count;
				return NULL;
			}
			cur = list_next_entry(cur, list);
		}
	} else if (buffer && t->compare_fn) {
		struct gb_rtl_table_node *pos;

		list_for_each_entry(pos, &t->head, list) {
			ULONG cmp = (ULONG)gb_win64_call3(t->compare_fn,
							  (u64)(uintptr_t)table,
							  (u64)(uintptr_t)buffer,
							  (u64)(uintptr_t)pos->data);
			if (cmp == 2) { /* GenericEqual */
				if (!next_flag) {
					cur = pos;
				} else if (!list_is_last(&pos->list, &t->head)) {
					cur = list_next_entry(pos, list);
				}
				break;
			}
			if (cmp == 0) { /* buffer < pos->data: first element strictly greater */
				cur = pos;
				break;
			}
		}
	} else {
		cur = list_first_entry(&t->head, struct gb_rtl_table_node, list);
	}

	while (cur) {
		bool matched = true;

		if (match_fn) {
			NTSTATUS mst = (NTSTATUS)gb_win64_call3(match_fn,
								(u64)(uintptr_t)table,
								(u64)(uintptr_t)cur->data,
								(u64)(uintptr_t)match_data);
			if (mst == STATUS_NO_MORE_MATCHES) {
				if (restart_key)
					*restart_key = NULL;
				if (delete_count)
					*delete_count = t->delete_count;
				return NULL;
			}
			matched = (mst == STATUS_SUCCESS);
		}
		if (matched) {
			if (restart_key)
				*restart_key = cur;
			if (delete_count)
				*delete_count = t->delete_count;
			return cur->data;
		}
		if (list_is_last(&cur->list, &t->head))
			break;
		cur = list_next_entry(cur, list);
	}

	if (restart_key)
		*restart_key = NULL;
	if (delete_count)
		*delete_count = t->delete_count;
	return NULL;
}

struct gb_rtl_rb_node {
	struct gb_rtl_rb_node *children[2]; /* 0 = Left, 1 = Right */
	ULONG_PTR              parent_val;  /* bit 0 = Red, & ~3ULL = Parent */
};

struct gb_rtl_rb_tree {
	struct gb_rtl_rb_node *root;
	union {
		u8                     encoded; /* bit 0 = Encoded (pointer XOR) */
		struct gb_rtl_rb_node *min;
	};
};

static inline bool gb_rb_encoded(const struct gb_rtl_rb_tree *t)
{
	return (t->encoded & 1U) != 0;
}

static inline struct gb_rtl_rb_node *gb_rb_decode_ptr(bool enc, const void *base, ULONG_PTR raw)
{
	if (!raw)
		return NULL;
	return (struct gb_rtl_rb_node *)(enc ? (raw ^ (ULONG_PTR)base) : raw);
}

static inline ULONG_PTR gb_rb_encode_ptr(bool enc, const void *base, struct gb_rtl_rb_node *ptr)
{
	if (!ptr)
		return 0;
	return enc ? ((ULONG_PTR)ptr ^ (ULONG_PTR)base) : (ULONG_PTR)ptr;
}

static inline struct gb_rtl_rb_node *gb_rb_root(const struct gb_rtl_rb_tree *t)
{
	return gb_rb_decode_ptr(gb_rb_encoded(t), t, (ULONG_PTR)t->root);
}

static inline void gb_rb_set_root(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n)
{
	t->root = (struct gb_rtl_rb_node *)gb_rb_encode_ptr(gb_rb_encoded(t), t, n);
}

static inline struct gb_rtl_rb_node *gb_rb_min(const struct gb_rtl_rb_tree *t)
{
	ULONG_PTR raw = (ULONG_PTR)t->min & ~1ULL;

	return gb_rb_decode_ptr(gb_rb_encoded(t), t, raw);
}

static inline void gb_rb_set_min(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n)
{
	bool enc = gb_rb_encoded(t);
	ULONG_PTR raw = gb_rb_encode_ptr(enc, t, n);

	t->min = (struct gb_rtl_rb_node *)(raw | (enc ? 1ULL : 0ULL));
}

static inline struct gb_rtl_rb_node *gb_rb_child(const struct gb_rtl_rb_tree *t,
						 const struct gb_rtl_rb_node *n, int side)
{
	return gb_rb_decode_ptr(gb_rb_encoded(t), n, (ULONG_PTR)n->children[side]);
}

static inline void gb_rb_set_child(const struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *n,
				   int side, struct gb_rtl_rb_node *c)
{
	n->children[side] = (struct gb_rtl_rb_node *)gb_rb_encode_ptr(gb_rb_encoded(t), n, c);
}

static inline struct gb_rtl_rb_node *gb_rb_parent(const struct gb_rtl_rb_tree *t,
						  const struct gb_rtl_rb_node *n)
{
	ULONG_PTR raw = n->parent_val & ~3ULL;

	return gb_rb_decode_ptr(gb_rb_encoded(t), n, raw);
}

static inline bool gb_rb_is_red(const struct gb_rtl_rb_node *n)
{
	return n && (n->parent_val & 1ULL) != 0;
}

static inline void gb_rb_set_parent_color(const struct gb_rtl_rb_tree *t,
					  struct gb_rtl_rb_node *n,
					  struct gb_rtl_rb_node *p, bool red)
{
	ULONG_PTR raw = gb_rb_encode_ptr(gb_rb_encoded(t), n, p) & ~3ULL;

	n->parent_val = raw | (red ? 1ULL : 0ULL);
}

static inline void gb_rb_set_red(struct gb_rtl_rb_node *n, bool red)
{
	if (red)
		n->parent_val |= 1ULL;
	else
		n->parent_val &= ~1ULL;
}

static void gb_rb_rotate(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *x, int dir)
{
	int opp = dir ^ 1;
	struct gb_rtl_rb_node *y = gb_rb_child(t, x, opp);
	struct gb_rtl_rb_node *y_sub, *xp;

	if (!y)
		return;
	y_sub = gb_rb_child(t, y, dir);
	gb_rb_set_child(t, x, opp, y_sub);
	if (y_sub)
		gb_rb_set_parent_color(t, y_sub, x, gb_rb_is_red(y_sub));

	xp = gb_rb_parent(t, x);
	gb_rb_set_parent_color(t, y, xp, gb_rb_is_red(y));
	if (!xp)
		gb_rb_set_root(t, y);
	else if (gb_rb_child(t, xp, dir) == x)
		gb_rb_set_child(t, xp, dir, y);
	else
		gb_rb_set_child(t, xp, opp, y);

	gb_rb_set_child(t, y, dir, x);
	gb_rb_set_parent_color(t, x, y, gb_rb_is_red(x));
}

static void gb_rb_transplant(struct gb_rtl_rb_tree *t, struct gb_rtl_rb_node *u,
			     struct gb_rtl_rb_node *v)
{
	struct gb_rtl_rb_node *up = gb_rb_parent(t, u);

	if (!up)
		gb_rb_set_root(t, v);
	else if (gb_rb_child(t, up, 0) == u)
		gb_rb_set_child(t, up, 0, v);
	else
		gb_rb_set_child(t, up, 1, v);
	if (v)
		gb_rb_set_parent_color(t, v, up, gb_rb_is_red(v));
}

static void NTAPI nt_RtlRbInsertNodeEx(PVOID raw_tree, PVOID raw_parent,
				       BOOLEAN right, PVOID raw_node)
{
	struct gb_rtl_rb_tree *t = (struct gb_rtl_rb_tree *)raw_tree;
	struct gb_rtl_rb_node *parent = (struct gb_rtl_rb_node *)raw_parent;
	struct gb_rtl_rb_node *node = (struct gb_rtl_rb_node *)raw_node;
	struct gb_rtl_rb_node *p, *g, *u, *root;

	if (!t || !node)
		return;
	node->children[0] = NULL;
	node->children[1] = NULL;

	if (!parent) {
		gb_rb_set_parent_color(t, node, NULL, false);
		gb_rb_set_root(t, node);
		gb_rb_set_min(t, node);
		return;
	}

	gb_rb_set_parent_color(t, node, parent, true);
	gb_rb_set_child(t, parent, right ? 1 : 0, node);
	if (!right && parent == gb_rb_min(t))
		gb_rb_set_min(t, node);

	while ((p = gb_rb_parent(t, node)) != NULL && gb_rb_is_red(p)) {
		int p_side;

		g = gb_rb_parent(t, p);
		if (!g)
			break;
		p_side = (gb_rb_child(t, g, 0) == p) ? 0 : 1;
		u = gb_rb_child(t, g, p_side ^ 1);
		if (gb_rb_is_red(u)) {
			gb_rb_set_red(p, false);
			gb_rb_set_red(u, false);
			gb_rb_set_red(g, true);
			node = g;
		} else {
			if (gb_rb_child(t, p, p_side ^ 1) == node) {
				node = p;
				gb_rb_rotate(t, node, p_side);
				p = gb_rb_parent(t, node);
				g = p ? gb_rb_parent(t, p) : NULL;
			}
			if (p)
				gb_rb_set_red(p, false);
			if (g) {
				gb_rb_set_red(g, true);
				gb_rb_rotate(t, g, p_side ^ 1);
			}
			break;
		}
	}
	root = gb_rb_root(t);
	if (root)
		gb_rb_set_red(root, false);
}

static void NTAPI nt_RtlRbRemoveNode(PVOID raw_tree, PVOID raw_node)
{
	struct gb_rtl_rb_tree *t = (struct gb_rtl_rb_tree *)raw_tree;
	struct gb_rtl_rb_node *z = (struct gb_rtl_rb_node *)raw_node;
	struct gb_rtl_rb_node *y, *x, *xp, *left, *right, *root;
	bool y_orig_red;

	if (!t || !z)
		return;

	left = gb_rb_child(t, z, 0);
	right = gb_rb_child(t, z, 1);

	/* Update Min cache if z is the leftmost node. */
	if (gb_rb_min(t) == z) {
		struct gb_rtl_rb_node *next_min = right;

		if (next_min) {
			while (gb_rb_child(t, next_min, 0))
				next_min = gb_rb_child(t, next_min, 0);
		} else {
			next_min = gb_rb_parent(t, z);
		}
		gb_rb_set_min(t, next_min);
	}

	y = z;
	y_orig_red = gb_rb_is_red(y);
	if (!left) {
		x = right;
		xp = gb_rb_parent(t, z);
		gb_rb_transplant(t, z, right);
	} else if (!right) {
		x = left;
		xp = gb_rb_parent(t, z);
		gb_rb_transplant(t, z, left);
	} else {
		y = right;
		while (gb_rb_child(t, y, 0))
			y = gb_rb_child(t, y, 0);
		y_orig_red = gb_rb_is_red(y);
		x = gb_rb_child(t, y, 1);
		if (gb_rb_parent(t, y) == z) {
			xp = y;
		} else {
			xp = gb_rb_parent(t, y);
			gb_rb_transplant(t, y, x);
			gb_rb_set_child(t, y, 1, right);
			gb_rb_set_parent_color(t, right, y, gb_rb_is_red(right));
		}
		gb_rb_transplant(t, z, y);
		gb_rb_set_child(t, y, 0, left);
		gb_rb_set_parent_color(t, left, y, gb_rb_is_red(left));
		gb_rb_set_red(y, gb_rb_is_red(z));
	}

	if (!y_orig_red) {
		while (x != gb_rb_root(t) && !gb_rb_is_red(x)) {
			struct gb_rtl_rb_node *w;
			int side;

			if (!xp)
				break;
			side = (gb_rb_child(t, xp, 0) == x) ? 0 : 1;
			w = gb_rb_child(t, xp, side ^ 1);
			if (gb_rb_is_red(w)) {
				gb_rb_set_red(w, false);
				gb_rb_set_red(xp, true);
				gb_rb_rotate(t, xp, side);
				w = gb_rb_child(t, xp, side ^ 1);
			}
			if (!w || (!gb_rb_is_red(gb_rb_child(t, w, 0)) &&
				   !gb_rb_is_red(gb_rb_child(t, w, 1)))) {
				if (w)
					gb_rb_set_red(w, true);
				x = xp;
				xp = gb_rb_parent(t, x);
			} else {
				if (!gb_rb_is_red(gb_rb_child(t, w, side ^ 1))) {
					struct gb_rtl_rb_node *w_near = gb_rb_child(t, w, side);

					if (w_near)
						gb_rb_set_red(w_near, false);
					gb_rb_set_red(w, true);
					gb_rb_rotate(t, w, side ^ 1);
					w = gb_rb_child(t, xp, side ^ 1);
				}
				if (w) {
					struct gb_rtl_rb_node *w_far = gb_rb_child(t, w, side ^ 1);

					gb_rb_set_red(w, gb_rb_is_red(xp));
					if (w_far)
						gb_rb_set_red(w_far, false);
				}
				gb_rb_set_red(xp, false);
				gb_rb_rotate(t, xp, side);
				x = gb_rb_root(t);
				break;
			}
		}
		if (x)
			gb_rb_set_red(x, false);
	}
	root = gb_rb_root(t);
	if (root)
		gb_rb_set_red(root, false);
	z->children[0] = NULL;
	z->children[1] = NULL;
	z->parent_val = 0;
}

static PVOID NTAPI nt_RtlEnumerateGenericTableAvl(PVOID table, BOOLEAN restart)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_enum(&t->head, &t->enum_cursor, restart) : NULL;
}

static PVOID NTAPI nt_RtlEnumerateGenericTableWithoutSplayingAvl(PVOID table, PVOID *restart_key)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_enum_nosplay(&t->head, restart_key) : NULL;
}

static ULONG NTAPI nt_RtlNumberGenericTableElementsAvl(PVOID table)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? t->count : 0;
}

static ULONG NTAPI nt_RtlIsGenericTableEmptyAvl(PVOID table)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return (!t || t->count == 0) ? 1 : 0;
}

static PVOID NTAPI nt_RtlGetElementGenericTableAvl(PVOID table, ULONG idx)
{
	struct gb_rtl_avl_table_hdr *t = (struct gb_rtl_avl_table_hdr *)table;

	return t ? gb_rtl_table_get_elem(&t->head, idx) : NULL;
}

static void NTAPI nt_RtlInitializeGenericTable(PVOID table, void *compare_fn, void *alloc_fn,
					       void *free_fn, PVOID ctx)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	if (!t)
		return;
	memset(t, 0, sizeof(*t));
	INIT_LIST_HEAD(&t->head);
	t->compare_fn = compare_fn;
	t->alloc_fn = alloc_fn;
	t->free_fn = free_fn;
	t->table_ctx = ctx;
}

static PVOID NTAPI nt_RtlLookupElementGenericTable(PVOID table, PVOID buf)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_lookup(table, &t->head, t->compare_fn, buf) : NULL;
}

static PVOID NTAPI nt_RtlInsertElementGenericTable(PVOID table, PVOID buf, ULONG buf_sz,
						   PBOOLEAN new_elem)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	if (!t) {
		if (new_elem)
			*new_elem = 0;
		return NULL;
	}
	return gb_rtl_table_insert(table, &t->head, &t->count, t->compare_fn, t->alloc_fn,
				   buf, buf_sz, new_elem);
}

static ULONG NTAPI nt_RtlDeleteElementGenericTable(PVOID table, PVOID buf)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_delete(table, &t->head, &t->count, &t->enum_cursor,
				       t->compare_fn, t->free_fn, buf) : 0;
}

static PVOID NTAPI nt_RtlEnumerateGenericTable(PVOID table, BOOLEAN restart)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_enum(&t->head, &t->enum_cursor, restart) : NULL;
}

static PVOID NTAPI nt_RtlEnumerateGenericTableWithoutSplaying(PVOID table, PVOID *restart_key)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_enum_nosplay(&t->head, restart_key) : NULL;
}

static ULONG NTAPI nt_RtlNumberGenericTableElements(PVOID table)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? t->count : 0;
}

static ULONG NTAPI nt_RtlIsGenericTableEmpty(PVOID table)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return (!t || t->count == 0) ? 1 : 0;
}

static PVOID NTAPI nt_RtlGetElementGenericTable(PVOID table, ULONG idx)
{
	struct gb_rtl_gen_table_hdr *t = (struct gb_rtl_gen_table_hdr *)table;

	return t ? gb_rtl_table_get_elem(&t->head, idx) : NULL;
}

static const struct nt_export_entry exports[] = {
	{ "RtlGetVersion", (void *)nt_RtlGetVersion },
	{ "RtlRandomEx", (void *)nt_RtlRandomEx },
	{ "RtlRandom", (void *)nt_RtlRandomEx },
	{ "RtlQueryRegistryValues", (void *)nt_RtlQueryRegistryValues },
	{ "ExSemaphoreObjectType", (void *)&gb_ke_semaphore_type },
	{ "InitSafeBootMode", (void *)&gb_init_safe_boot_mode },
	{ "RtlInitializeBitMap", (void *)nt_RtlInitializeBitMap },
	{ "RtlClearAllBits", (void *)nt_RtlClearAllBits },
	{ "RtlSetAllBits", (void *)nt_RtlSetAllBits },
	{ "RtlSetBit", (void *)nt_RtlSetBit },
	{ "RtlClearBit", (void *)nt_RtlClearBit },
	{ "RtlTestBit", (void *)nt_RtlTestBit },
	{ "RtlNumberOfSetBits", (void *)nt_RtlNumberOfSetBits },
	{ "RtlFindNextForwardRunClear", (void *)nt_RtlFindNextForwardRunClear },
	{ "RtlInitializeBitMapEx", (void *)nt_RtlInitializeBitMapEx },
	{ "RtlClearAllBitsEx", (void *)nt_RtlClearAllBitsEx },
	{ "RtlSetBitEx", (void *)nt_RtlSetBitEx },
	{ "RtlClearBitEx", (void *)nt_RtlClearBitEx },
	{ "RtlAreBitsClearEx", (void *)nt_RtlAreBitsClearEx },
	{ "RtlFindSetBitsEx", (void *)nt_RtlFindSetBitsEx },
	{ "RtlIntersectBitMapsEx", (void *)nt_RtlIntersectBitMapsEx },
	{ "RtlNumberOfSetBitsUlongPtr", (void *)nt_RtlNumberOfSetBitsUlongPtr },
	{ "RtlFindClearBitsAndSet", (void *)nt_RtlFindClearBitsAndSet },
	{ "RtlQueryRegistryValuesEx", (void *)nt_RtlQueryRegistryValuesEx },
	{ "RtlWriteRegistryValue", (void *)nt_RtlWriteRegistryValue },
	{ "ExRaiseStatus", (void *)gb_win64_raise_status },
	{ "ExRaiseAccessViolation", (void *)gb_win64_raise_access_violation },
	{ "ExRaiseDatatypeMisalignment", (void *)gb_win64_raise_misalignment },
	{ "RtlLookupFunctionEntry", (void *)gb_seh_lookup_function_entry },
	{ "RtlVirtualUnwind", (void *)gb_seh_virtual_unwind },
	{ "RtlPcToFileHeader", (void *)gb_seh_pc_to_file_header },
	{ "RtlImageNtHeader", (void *)nt_RtlImageNtHeader },
	{ "RtlImageDirectoryEntryToData", (void *)nt_RtlImageDirectoryEntryToData },
	{ "RtlFindExportedRoutineByName", (void *)nt_RtlFindExportedRoutineByName },
	{ "RtlComputeCrc32", (void *)nt_RtlComputeCrc32 },
	{ "RtlCheckRegistryKey", (void *)nt_RtlCheckRegistryKey },
	{ "RtlCreateRegistryKey", (void *)nt_RtlCreateRegistryKey },
	{ "RtlDeleteRegistryValue", (void *)nt_RtlDeleteRegistryValue },
	{ "RtlIsNtDdiVersionAvailable", (void *)nt_RtlIsNtDdiVersionAvailable },
	{ "RtlGetNtGlobalFlags", (void *)nt_RtlGetNtGlobalFlags },
	{ "RtlDecompressBuffer", (void *)nt_RtlDecompressBuffer },
	{ "RtlDecompressBufferEx", (void *)nt_RtlDecompressBufferEx },
	{ "RtlGetCompressionWorkSpaceSize", (void *)nt_RtlGetCompressionWorkSpaceSize },
	{ "LpcPortObjectType", (void *)&gb_alpc_port_type },
	{ "RtlUnwind", (void *)gb_seh_unwind },
	{ "RtlUnwindEx", (void *)gb_seh_unwind_ex },
	{ "RtlRaiseException", (void *)gb_win64_raise_record },
	{ "RtlRaiseStatus", (void *)gb_win64_raise_status },
	{ "RtlFindClearBits", (void *)nt_RtlFindClearBits },
	{ "RtlFindSetBits", (void *)nt_RtlFindSetBits },
	{ "RtlClearBits", (void *)nt_RtlClearBits },
	{ "RtlSetBits", (void *)nt_RtlSetBits },
	{ "RtlAreBitsClear", (void *)nt_RtlAreBitsClear },
	{ "RtlAreBitsSet", (void *)nt_RtlAreBitsSet },
	{ "RtlNumberOfClearBits", (void *)nt_RtlNumberOfClearBits },
	{ "RtlImageNtHeaderEx", (void *)nt_RtlImageNtHeaderEx },
	{ "RtlCompressBuffer", (void *)nt_RtlCompressBuffer },
	{ "RtlFindMostSignificantBit", (void *)nt_RtlFindMostSignificantBit },
	{ "RtlFindLeastSignificantBit", (void *)nt_RtlFindLeastSignificantBit },
	{ "RtlInitializeGenericTableAvl", (void *)nt_RtlInitializeGenericTableAvl },
	{ "RtlInsertElementGenericTableAvl", (void *)nt_RtlInsertElementGenericTableAvl },
	{ "RtlLookupElementGenericTableAvl", (void *)nt_RtlLookupElementGenericTableAvl },
	{ "RtlDeleteElementGenericTableAvl", (void *)nt_RtlDeleteElementGenericTableAvl },
	{ "RtlEnumerateGenericTableAvl", (void *)nt_RtlEnumerateGenericTableAvl },
	{ "RtlEnumerateGenericTableWithoutSplayingAvl", (void *)nt_RtlEnumerateGenericTableWithoutSplayingAvl },
	{ "RtlNumberGenericTableElementsAvl", (void *)nt_RtlNumberGenericTableElementsAvl },
	{ "RtlIsGenericTableEmptyAvl", (void *)nt_RtlIsGenericTableEmptyAvl },
	{ "RtlGetElementGenericTableAvl", (void *)nt_RtlGetElementGenericTableAvl },
	{ "RtlInitializeGenericTable", (void *)nt_RtlInitializeGenericTable },
	{ "RtlInsertElementGenericTable", (void *)nt_RtlInsertElementGenericTable },
	{ "RtlLookupElementGenericTable", (void *)nt_RtlLookupElementGenericTable },
	{ "RtlDeleteElementGenericTable", (void *)nt_RtlDeleteElementGenericTable },
	{ "RtlEnumerateGenericTable", (void *)nt_RtlEnumerateGenericTable },
	{ "RtlEnumerateGenericTableWithoutSplaying", (void *)nt_RtlEnumerateGenericTableWithoutSplaying },
	{ "RtlNumberGenericTableElements", (void *)nt_RtlNumberGenericTableElements },
	{ "RtlIsGenericTableEmpty", (void *)nt_RtlIsGenericTableEmpty },
	{ "RtlGetElementGenericTable", (void *)nt_RtlGetElementGenericTable },
	{ "RtlEnumerateGenericTableLikeADirectory", (void *)nt_RtlEnumerateGenericTableLikeADirectory },
	{ "RtlRbInsertNodeEx", (void *)nt_RtlRbInsertNodeEx },
	{ "RtlRbRemoveNode", (void *)nt_RtlRbRemoveNode },
};

const struct gb_export_table gb_rtl_data_export_table = GB_EXPORT_TABLE(exports);
