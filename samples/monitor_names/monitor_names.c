// SPDX-License-Identifier: GPL-2.0-only
/* x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -Werror -municode samples/monitor_names/monitor_names.c \
 *	-o monitor_names.exe -luser32 -lcfgmgr32
 * Every monitor of the desktop has the name of its device. Windows' shell places app windows by it:
 * without one the Start menu stays hidden. Run it inside a session.   usage: monitor_names.exe [<output file>]
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <cfgmgr32.h>
#include <stdio.h>
#include <wchar.h>

#define MAX_PATHS 8
#define MAX_MODES 16
#define LIST_CHARS 4096
#define PREFIX L"\\\\?\\DISPLAY#"
#define HARDWARE L"MONITOR\\"

static const GUID monitor_class = { 0xe6f07b5f, 0xee97, 0x4a90, { 0xb0, 0x76, 0x33, 0xf5, 0x7b, 0xf4, 0xea, 0xa7 } };
static int passed, failed;

static void check(const wchar_t *what, int ok, const wchar_t *seen)
{
	if (ok) {
		passed++;
		return;
	}
	failed++;
	wprintf(L"FAIL %ls: '%ls'\n", what, seen);
}

static int listed(const wchar_t *list, const wchar_t *name)
{
	for (; *list; list += wcslen(list) + 1)
		if (!_wcsicmp(list, name))
			return 1;
	return 0;
}

/* The monitor that EnumDisplayDevices finds on a display, as an interface */
static void shown_by_gdi(const wchar_t *display, const wchar_t *path)
{
	DISPLAY_DEVICEW device = { .cb = sizeof(device) };

	if (!EnumDisplayDevicesW(display, 0, &device, EDD_GET_DEVICE_INTERFACE_NAME)) {
		check(L"EnumDisplayDevices finds the monitor", 0, display);
		return;
	}
	check(L"EnumDisplayDevices names the same monitor", !_wcsicmp(device.DeviceID, path), device.DeviceID);
	check(L"the monitor is active", !!(device.StateFlags & DISPLAY_DEVICE_ACTIVE), device.DeviceName);
	device.cb = sizeof(device);
	check(L"the monitor has a hardware id", EnumDisplayDevicesW(display, 0, &device, 0) &&
	      !wcsncmp(device.DeviceID, HARDWARE, ARRAYSIZE(HARDWARE) - 1), device.DeviceID);
}

int wmain(int argc, wchar_t **argv)
{
	static wchar_t list[LIST_CHARS];
	DISPLAYCONFIG_PATH_INFO paths[MAX_PATHS];
	DISPLAYCONFIG_MODE_INFO modes[MAX_MODES];
	UINT32 count = MAX_PATHS, mode_count = MAX_MODES, i;
	LONG error;

	if (argc > 1 && !_wfreopen(argv[1], L"w", stdout))
		return 2;
	error = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &count, paths, &mode_count, modes, NULL);
	check(L"QueryDisplayConfig finds a display", !error && count, L"");
	check(L"the configuration manager lists the monitors",
	      CM_Get_Device_Interface_ListW((GUID *)&monitor_class, NULL, list, LIST_CHARS,
					    CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS && *list, list);
	for (i = 0; !error && i < count; i++) {
		DISPLAYCONFIG_TARGET_DEVICE_NAME target = { 0 };
		DISPLAYCONFIG_SOURCE_DEVICE_NAME source = { 0 };
		const wchar_t *path = target.monitorDevicePath;

		target.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME;
		target.header.size = sizeof(target);
		target.header.adapterId = paths[i].targetInfo.adapterId;
		target.header.id = paths[i].targetInfo.id;
		source.header.type = DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME;
		source.header.size = sizeof(source);
		source.header.adapterId = paths[i].sourceInfo.adapterId;
		source.header.id = paths[i].sourceInfo.id;
		check(L"the display has a name", !DisplayConfigGetDeviceInfo(&source.header), source.viewGdiDeviceName);
		check(L"the monitor has a name", !DisplayConfigGetDeviceInfo(&target.header),
		      target.monitorFriendlyDeviceName);
		check(L"the monitor has a path", !wcsncmp(path, PREFIX, ARRAYSIZE(PREFIX) - 1), path);
		check(L"the path is in the list", listed(list, path), path);
		shown_by_gdi(source.viewGdiDeviceName, path);
	}
	wprintf(L"%d passed, %d failed\n", passed, failed);
	return failed != 0;
}
