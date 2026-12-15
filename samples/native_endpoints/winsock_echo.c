/* SPDX-License-Identifier: GPL-2.0-only */
/* Genuine Winsock client. Its sole destination is the observer's IPv4 loopback port. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include "report.h"

static unsigned int port_argument(void)
{
	const WCHAR *p = GetCommandLineW(), *last = NULL;
	unsigned int port = 0;

	for (; *p; ++p)
		if (*p == L' ')
			last = p + 1;
	if (!last)
		return 0;
	for (; *last; ++last) {
		if (*last < L'0' || *last > L'9')
			return 0;
		port = port * 10 + (*last - L'0');
		if (port > 65535)
			return 0;
	}
	return port;
}

static int socket_error(void)
{
	int err = WSAGetLastError();
	return err ? err : WSAEINVAL;
}

/* One five-second deadline for connect and all partial transfers. */
static int wait_ready(SOCKET s, BOOL reading, DWORD start)
{
	fd_set ready, except;
	DWORD elapsed = GetTickCount() - start;
	struct timeval timeout;
	int count, error = 0, size = sizeof(error);

	if (elapsed >= 5000)
		return WSAETIMEDOUT;
	timeout.tv_sec = (5000 - elapsed) / 1000;
	timeout.tv_usec = ((5000 - elapsed) % 1000) * 1000;
	FD_ZERO(&ready);
	FD_SET(s, &ready);
	FD_ZERO(&except);
	FD_SET(s, &except);
	count = select(0, reading ? &ready : NULL, reading ? NULL : &ready, &except, &timeout);
	if (count == SOCKET_ERROR)
		return socket_error();
	if (!count)
		return WSAETIMEDOUT;
	if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&error, &size) == SOCKET_ERROR)
		return socket_error();
	if (error)
		return error;
	return ready.fd_count == 1 && !except.fd_count ? 0 : WSAECONNABORTED;
}

static int transfer(SOCKET s, BOOL reading, char *buf, int left, DWORD start)
{
	while (left > 0) {
		int err = wait_ready(s, reading, start);
		if (err)
			return err;
		int n = reading ? recv(s, buf, left, 0) : send(s, buf, left, 0);
		if (n == SOCKET_ERROR) {
			err = socket_error();
			if (err == WSAEWOULDBLOCK)
				continue;
			return err;
		}
		if (!n)
			return WSAECONNRESET;
		left -= n;
		buf += n;
	}
	return 0;
}

void mainCRTStartup(void)
{
	WSADATA data;
	SOCKET s = INVALID_SOCKET;
	struct sockaddr_in dest = {0};
	unsigned int port = port_argument();
	u_long nonblocking = 1;
	char challenge[32], ack = 0;
	const char *stage = "winsock.startup";
	int err = WSAStartup(MAKEWORD(2, 2), &data);
	DWORD start = GetTickCount();

	if (err)
		goto done;
	stage = "winsock.port";
	if (!port) {
		err = WSAEINVAL;
		goto cleanup;
	}
	stage = "winsock.socket";
	s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (s == INVALID_SOCKET || ioctlsocket(s, FIONBIO, &nonblocking) == SOCKET_ERROR) {
		err = socket_error();
		goto cleanup;
	}

	stage = "winsock.connect";
	dest.sin_family = AF_INET;
	dest.sin_port = htons((u_short)port);
	dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(s, (struct sockaddr *)&dest, sizeof(dest)) == SOCKET_ERROR) {
		err = socket_error();
		if (err != WSAEWOULDBLOCK || (err = wait_ready(s, FALSE, start)) != 0)
			goto cleanup;
	}

	stage = "winsock.receive";
	err = transfer(s, TRUE, challenge, sizeof(challenge), start);
	if (err)
		goto cleanup;
	stage = "winsock.send";
	err = transfer(s, FALSE, challenge, sizeof(challenge), start);
	if (err)
		goto cleanup;
	stage = "winsock.ack";
	err = transfer(s, TRUE, &ack, 1, start);
	if (!err && ack != 6)
		err = WSAEINVAL;
cleanup:
	if (s != INVALID_SOCKET)
		closesocket(s);
	WSACleanup();
done:
	report(err ? stage : "winsock.echo", err, err ? 0 : sizeof(challenge));
	ExitProcess(err ? 1 : 0);
}
