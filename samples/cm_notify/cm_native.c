/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -ffreestanding -fno-stack-protector \
 *   -D_WIN32_WINNT=0x0A00 -nostdlib -e mainCRTStartup -Wl,--subsystem,console \
 *   -Wl,--dynamicbase -Wl,--nxcompat -o cm_native.exe samples/cm_notify/cm_native.c -lkernel32
 * Start with the sample interface disabled. After CM_READY, separately run
 * cm_notify on and cm_notify off. This application uses the real cfgmgr32.
 * An optional "shape" argument registers and immediately unregisters three
 * standard filter variants without waiting for hardware changes.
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

static int shape_argument(void)
{
	const WCHAR *p = GetCommandLineW(), *last = NULL;

	for (; *p; p++)
		if (*p == L' ')
			last = p + 1;
	return last && last[0] == L's' && last[1] == L'h' && last[2] == L'a' &&
		last[3] == L'p' && last[4] == L'e' && !last[5];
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
	HMODULE cm = LoadLibraryW(L"cfgmgr32.dll");
	union { FARPROC entry; register_fn call; } reg;
	union { FARPROC entry; unregister_fn call; } unreg;
	const char *stage = "cm.load";
	HANDLE notification = NULL;
	DWORD result = 0, status, waited;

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
	if (shape_argument())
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
