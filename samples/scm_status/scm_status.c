/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Read-only Windows SCM client for scripts/check-native-session.py.
 * The sole output is one little-endian SCM1 record on standard output.
 * Build with MinGW-w64 from the repository root:
 *   x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror -ffreestanding \
 *     -fno-stack-protector -nostdlib -Wl,--entry,mainCRTStartup -Wl,--subsystem,console \
 *     samples/scm_status/scm_status.c -o scm_status.exe -ladvapi32 -lkernel32
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <winsvc.h>

static const WCHAR *const services[] = {
	L"RpcEptMapper", L"RpcSs", L"DcomLaunch", L"Power", L"PlugPlay", L"DeviceInstall",
	L"ProfSvc", L"CoreMessagingRegistrar", L"Themes", L"EventLog", L"StateRepository",
	L"DispBrokerDesktopSvc", L"SystemEventsBroker", L"LSM", L"UserManager", L"BrokerInfrastructure"
};
#define COUNT (sizeof(services) / sizeof(services[0]))

struct service_row {
	char name[32];
	DWORD open_error, query_error, state, type, win32_exit;
	DWORD host_pid, host_session, session_error;
};

static struct {
	DWORD magic, size, count, pid, session, session_error, manager_error, close_error;
	struct service_row rows[COUNT];
} packet;

_Static_assert(sizeof(struct service_row) == 64 && sizeof(packet) == 1056, "SCM1 layout");

static DWORD error_code(void)
{
	DWORD err = GetLastError();

	return err ? err : ERROR_GEN_FAILURE;
}

static void close_scm_handle(SC_HANDLE handle)
{
	if (!CloseServiceHandle(handle) && !packet.close_error)
		packet.close_error = error_code();
}

static BOOL query(SC_HANDLE manager, const WCHAR *name, struct service_row *row)
{
	SERVICE_STATUS_PROCESS status = {0};
	SC_HANDLE service;
	DWORD needed = 0;

	for (unsigned i = 0; i < sizeof(row->name) - 1 && name[i]; ++i)
		row->name[i] = (char)name[i];
	if (!manager)
		return FALSE;
	service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS);
	if (!service) {
		row->open_error = error_code();
		return FALSE;
	}
	if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status,
				  sizeof(status), &needed)) {
		row->query_error = error_code();
	} else {
		row->state = status.dwCurrentState;
		row->type = status.dwServiceType;
		row->win32_exit = status.dwWin32ExitCode;
		/* A pending or stopped service can have a stale process ID. */
		if (row->state == SERVICE_RUNNING) {
			row->host_pid = status.dwProcessId;
			row->host_session = MAXDWORD;
			if (!ProcessIdToSessionId(row->host_pid, &row->host_session))
				row->session_error = error_code();
		}
	}
	close_scm_handle(service);
	return row->state == SERVICE_RUNNING && row->host_pid && !row->session_error &&
	       row->host_session == 0 && (row->type & SERVICE_WIN32);
}

void mainCRTStartup(void)
{
	DWORD written = 0;
	SC_HANDLE manager;
	BOOL ready = TRUE;

	packet.magic = 0x314d4353;
	packet.size = sizeof(packet);
	packet.count = COUNT;
	packet.pid = GetCurrentProcessId();
	packet.session = MAXDWORD;
	if (!ProcessIdToSessionId(packet.pid, &packet.session))
		packet.session_error = error_code();
	manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
	if (!manager)
		packet.manager_error = error_code();
	for (unsigned i = 0; i < COUNT; ++i)
		if (!query(manager, services[i], &packet.rows[i]))
			ready = FALSE;
	if (manager)
		close_scm_handle(manager);
	if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &packet, sizeof(packet), &written, NULL)
	    || written != sizeof(packet))
		ExitProcess(2);
	ExitProcess(ready && !packet.session_error && !packet.session && !packet.close_error ? 0 : 1);
}
