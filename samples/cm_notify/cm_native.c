/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -ffreestanding -fno-stack-protector \
 *   -D_WIN32_WINNT=0x0A00 -nostdlib -e mainCRTStartup -Wl,--subsystem,console \
 *   -Wl,--dynamicbase -Wl,--nxcompat -o cm_native.exe samples/cm_notify/cm_native.c -lkernel32
 * Start with the sample interface disabled. After CM_READY, separately run
 * cm_notify on and cm_notify off. This application uses the real cfgmgr32.
 * An optional "shape" argument registers and immediately unregisters three
 * standard filter variants without waiting for hardware changes.
 * The "wnf" mode tests ntdll callback dispatch with no device dependency.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stddef.h>
#include "../native_endpoints/report.h"

/* Public CM_NOTIFY_FILTER and CM_NOTIFY_EVENT_DATA device-interface views.
 * Resolve dynamically for MinGW installations without these import symbols.
 * https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification
 */
struct interface_filter {
	DWORD bytes, flags, type, reserved;
	union {
		GUID device_class;
		WCHAR instance[200];
		HANDLE device;
	} u;
};
struct interface_data {
	DWORD type, reserved;
	GUID device_class;
	WCHAR link[];
};
typedef DWORD (CALLBACK *notify_fn)(HANDLE, void *, DWORD, struct interface_data *, DWORD);
typedef DWORD (WINAPI *register_fn)(struct interface_filter *, void *, notify_fn, HANDLE *);
typedef DWORD (WINAPI *unregister_fn)(HANDLE);

_Static_assert(sizeof(struct interface_filter) == 416 && offsetof(struct interface_data, link) == 24,
	       "x64 device-interface callback ABI");

static struct interface_filter filter = {
	.bytes = sizeof(filter),
	.u.device_class = {0x21d74987, 0x2d16, 0x49bb, {0x94, 0xec, 0x62, 0xe5, 0x03, 0x9c, 0x5b, 0x47}}
};
static struct {
	HANDLE done;
	volatile LONG count;
	DWORD length;
	WCHAR link[512];
} observed;

static DWORD CALLBACK device_change(HANDLE notification, void *context, DWORD action,
				    struct interface_data *data, DWORD size)
{
	DWORD i, n, header = offsetof(struct interface_data, link);
	const BYTE *expected = (const BYTE *)&filter.u.device_class;

	if (!notification || context != &observed || !data || size < header + 4 ||
	    data->type || data->reserved || action > 1)
		goto invalid;
	for (i = 0; i < sizeof(GUID); i++)
		if (((const BYTE *)&data->device_class)[i] != expected[i])
			goto invalid;
	n = (size - header) / sizeof(WCHAR);
	for (i = 0; i < n && i < 512 && data->link[i]; i++)
		;
	if (!i || i == n || i == 512)
		goto invalid;
	n = i;
	if (action == 0) { /* CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL */
		if (InterlockedCompareExchange(&observed.count, -1, 0))
			goto invalid;
		observed.length = n;
		for (i = 0; i <= n; i++)
			observed.link[i] = data->link[i];
		if (InterlockedCompareExchange(&observed.count, 1, -1) != -1)
			goto invalid;
		return ERROR_SUCCESS;
	}
	if (InterlockedCompareExchange(&observed.count, -1, 1) != 1 || observed.length != n)
		goto invalid;
	for (i = 0; i < n; i++)
		if (observed.link[i] != data->link[i])
			goto invalid;
	if (InterlockedCompareExchange(&observed.count, 2, -1) != -1)
		goto invalid;
	SetEvent(observed.done);
	return ERROR_SUCCESS;
invalid:
	InterlockedExchange(&observed.count, -2);
	SetEvent(observed.done);
	return ERROR_SUCCESS;
}

static int mode(const WCHAR *word)
{
	const WCHAR *p = GetCommandLineW(), *last = NULL;
	int quoted = 0;

	for (; *p; p++) {
		if (*p == L'"')
			quoted = !quoted;
		if (!quoted && (*p == L' ' || *p == L'\t'))
			last = p + 1;
	}
	if (!last)
		return 0;
	if (*last == L'"')
		last++;
	while (*word && *last == *word)
		last++, word++;
	return !*word && (!*last || (*last == L'"' && !last[1]));
}

/* Exercise ntdll's subscriber and dispatcher without cfgmgr32 or a driver.
 * https://ntdoc.m417z.com/rtlsubscribewnfstatechangenotification
 * https://ntdoc.m417z.com/wnf_user_callback
 * https://ntdoc.m417z.com/ntcreatewnfstatename
 */
typedef LONG (NTAPI *wnf_cb)(ULONGLONG, DWORD, const GUID *, void *, const BYTE *, DWORD);
typedef LONG (NTAPI *sub_fn)(void **, ULONGLONG, DWORD, wnf_cb, void *, const GUID *, DWORD, DWORD);
typedef LONG (NTAPI *unsub_fn)(void *);
typedef LONG (NTAPI *create_fn)(ULONGLONG *, DWORD, DWORD, BYTE, const GUID *, DWORD, void *);
typedef LONG (NTAPI *update_fn)(const ULONGLONG *, const void *, DWORD, const GUID *, const void *,
			       DWORD, DWORD);
typedef LONG (NTAPI *delete_fn)(const ULONGLONG *);
typedef LONG (NTAPI *query_fn)(HANDLE, DWORD, void *, DWORD, DWORD *);

static struct {
	ULONGLONG name;
	HANDLE ready;
	DWORD payload;
	volatile LONG count;
} wnf;

/* A self-relative DACL permits only this process user's SID to query,
 * update and delete the temporary state. The probe never logs the SID. */
struct state_sd {
	SECURITY_DESCRIPTOR_RELATIVE sd;
	ACL acl;
	ACCESS_ALLOWED_ACE ace;
	BYTE tail[68];
};
static struct state_sd security;

static DWORD caller_access(query_fn query)
{
	union { TOKEN_USER user; BYTE data[128]; } token;
	DWORD bytes, len, status;
	ULONG_PTR sid, base = (ULONG_PTR)&token;
	BYTE *dst = (BYTE *)&security + offsetof(struct state_sd, ace) +
		    offsetof(ACCESS_ALLOWED_ACE, SidStart);

	/* GetCurrentProcessToken pseudo-handle on Windows 10 and later. */
	status = query((HANDLE)(LONG_PTR)-4, TokenUser, &token, sizeof(token), &bytes);
	if (status)
		return status;
	sid = (ULONG_PTR)token.user.User.Sid;
	if (bytes > sizeof(token) || bytes < sizeof(TOKEN_USER) + 8 ||
	    sid < base + sizeof(TOKEN_USER) || sid > base + bytes - 8)
		return ERROR_INVALID_SID;
	len = 8 + 4 * ((const BYTE *)sid)[1];
	if (len > sizeof(security.tail) || len > bytes - (sid - base))
		return ERROR_INVALID_SID;
	security.sd.Revision = SECURITY_DESCRIPTOR_REVISION;
	security.sd.Control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
	security.sd.Dacl = offsetof(struct state_sd, acl);
	security.acl.AclRevision = ACL_REVISION;
	security.acl.AceCount = 1;
	security.ace.Header.AceType = ACCESS_ALLOWED_ACE_TYPE;
	security.ace.Header.AceSize = (WORD)(offsetof(ACCESS_ALLOWED_ACE, SidStart) + len);
	security.acl.AclSize = (WORD)(sizeof(ACL) + security.ace.Header.AceSize);
	security.ace.Mask = DELETE | 3;
	for (DWORD i = 0; i < len; i++)
		dst[i] = ((const BYTE *)sid)[i];
	return 0;
}

static LONG NTAPI state_change(ULONGLONG name, DWORD stamp, const GUID *type, void *context,
			       const BYTE *data, DWORD size)
{
	LONG index = InterlockedCompareExchange(&wnf.count, 0, 0);

	(void)type;
	if (context != &wnf || name != wnf.name || index < 0 || index >= 2 ||
	    stamp != (DWORD)index + 1 || (index ? size != 0 : size != sizeof(wnf.payload) || !data))
		goto invalid;
	for (DWORD i = 0; i < size; i++)
		if (data[i] != ((const BYTE *)&wnf.payload)[i])
			goto invalid;
	if (InterlockedCompareExchange(&wnf.count, index + 1, index) != index)
		goto invalid;
	SetEvent(wnf.ready);
	return 0;
invalid:
	InterlockedExchange(&wnf.count, -2);
	SetEvent(wnf.ready);
	return 0;
}

static void probe_wnf(void)
{
	HMODULE nt = GetModuleHandleW(L"ntdll.dll");
	union { FARPROC entry; query_fn call; } query;
	union { FARPROC entry; create_fn call; } create;
	union { FARPROC entry; delete_fn call; } remove;
	union { FARPROC entry; sub_fn call; } sub;
	union { FARPROC entry; unsub_fn call; } unsub;
	union { FARPROC entry; update_fn call; } update;
	const char *stage = "wnf.resolve";
	void *subscription = NULL;
	DWORD result = ERROR_PROC_NOT_FOUND, status;
	int created = 0;

	if (!nt)
		goto done;
	query.entry = GetProcAddress(nt, "NtQueryInformationToken");
	create.entry = GetProcAddress(nt, "NtCreateWnfStateName");
	remove.entry = GetProcAddress(nt, "NtDeleteWnfStateName");
	sub.entry = GetProcAddress(nt, "RtlSubscribeWnfStateChangeNotification");
	unsub.entry = GetProcAddress(nt, "RtlUnsubscribeWnfStateChangeNotification");
	update.entry = GetProcAddress(nt, "NtUpdateWnfStateData");
	if (!query.entry || !create.entry || !remove.entry || !sub.entry || !unsub.entry || !update.entry)
		goto done;
	stage = "wnf.access";
	result = caller_access(query.call);
	if (result)
		goto done;
	stage = "wnf.event";
	wnf.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
	if (!wnf.ready) {
		result = GetLastError();
		goto done;
	}
	stage = "wnf.create";
	/* WnfTemporaryStateName, WnfDataScopeSession, non-persistent. */
	result = create.call(&wnf.name, 3, 1, FALSE, NULL, sizeof(wnf.payload), &security);
	if (result)
		goto done;
	created = 1;
	wnf.payload = GetTickCount() ^ GetCurrentProcessId();
	stage = "wnf.subscribe";
	result = sub.call(&subscription, wnf.name, 0, state_change, &wnf, NULL, 0, 0);
	if (result || !subscription) {
		if (!result)
			result = ERROR_INVALID_HANDLE;
		subscription = NULL;
		goto done;
	}
	report("wnf.subscribed", 0, 0);
	for (int i = 0; i < 2; i++) {
		stage = i ? "wnf.publish.empty" : "wnf.publish.data";
		result = update.call(&wnf.name, i ? NULL : &wnf.payload, i ? 0 : sizeof(wnf.payload),
				     NULL, NULL, 0, 0);
		if (result)
			goto done;
		stage = i ? "wnf.wait.empty" : "wnf.wait.data";
		status = WaitForSingleObject(wnf.ready, 3000);
		if (status != WAIT_OBJECT_0) {
			result = status == WAIT_FAILED ? GetLastError() : status;
			goto done;
		}
		if (wnf.count != i + 1) {
			result = ERROR_INVALID_DATA;
			goto done;
		}
		report(i ? "wnf.empty" : "wnf.data", 0, (DWORD)wnf.count);
	}
	stage = "wnf.events";
done:
	if (subscription) {
		status = unsub.call(subscription);
		if (status) {
			report("wnf.unsubscribe", status, (DWORD)wnf.count);
			ExitProcess(1);
		}
	}
	if (created) {
		status = remove.call(&wnf.name);
		if (status && !result) {
			stage = "wnf.delete";
			result = status;
		}
	}
	if (wnf.ready)
		CloseHandle(wnf.ready);
	if (!result && wnf.count != 2)
		result = ERROR_INVALID_DATA;
	report(stage, result, (DWORD)wnf.count);
	ExitProcess(result ? 1 : 0);
}

static DWORD CALLBACK count_change(HANDLE h, void *ctx, DWORD action,
				   struct interface_data *data, DWORD size)
{
	(void)h;
	(void)action;
	(void)data;
	(void)size;
	if (ctx == &observed)
		InterlockedIncrement(&observed.count);
	return ERROR_SUCCESS;
}

static void probe_filters(register_fn reg, unregister_fn unreg)
{
	static struct interface_filter classes = { .bytes = sizeof(classes), .flags = 1 };
	static struct interface_filter instances = { .bytes = sizeof(instances), .flags = 2, .type = 2 };
	struct interface_filter *variants[3] = { &filter, &classes, &instances };
	const char *labels[3] = { "cm.shape.class", "cm.shape.interfaces", "cm.shape.instances" };
	int failed = 0;

	for (int i = 0; i < 3; i++) {
		HANDLE notification = NULL;
		DWORD st = reg(variants[i], &observed, count_change, &notification);

		if (!st)
			st = notification ? unreg(notification) : ERROR_INVALID_HANDLE;
		report(labels[i], st, (DWORD)observed.count);
		if (st)
			failed = 1;
	}
	ExitProcess(failed);
}

void mainCRTStartup(void)
{
	HMODULE cm;
	union { FARPROC entry; register_fn call; } reg;
	union { FARPROC entry; unregister_fn call; } unreg;
	const char *stage = "cm.load";
	HANDLE notification = NULL;
	DWORD result = 0, status, waited;

	if (mode(L"wnf"))
		probe_wnf();
	cm = LoadLibraryW(L"cfgmgr32.dll");
	if (!cm) {
		result = GetLastError();
		goto done;
	}
	stage = "cm.resolve";
	reg.entry = GetProcAddress(cm, "CM_Register_Notification");
	unreg.entry = GetProcAddress(cm, "CM_Unregister_Notification");
	if (!reg.entry || !unreg.entry) {
		result = ERROR_PROC_NOT_FOUND;
		goto done;
	}
	if (mode(L"shape"))
		probe_filters(reg.call, unreg.call);
	stage = "cm.event";
	observed.done = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!observed.done) {
		result = GetLastError();
		goto done;
	}
	stage = "cm.register";
	result = reg.call(&filter, &observed, device_change, &notification);
	if (result || !notification) {
		if (!result)
			result = ERROR_INVALID_HANDLE;
		goto done;
	}
	report("CM_READY", 0, 0);
	stage = "cm.wait";
	waited = WaitForSingleObject(observed.done, 8000);
	if (waited != WAIT_OBJECT_0)
		result = waited == WAIT_FAILED ? GetLastError() : waited;
	status = unreg.call(notification);
	if (status) {
		stage = "cm.unregister";
		result = status;
	} else if (!result) {
		stage = "cm.events";
		if (observed.count != 2)
			result = ERROR_INVALID_DATA;
	}
	if (!status)
		notification = NULL;
done:
	if (!notification) {
		if (observed.done)
			CloseHandle(observed.done);
		if (cm)
			FreeLibrary(cm);
	}
	report(stage, result, (DWORD)observed.count);
	ExitProcess(result ? 1 : 0);
}
