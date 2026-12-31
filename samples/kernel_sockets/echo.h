/* SPDX-License-Identifier: GPL-2.0-only */
/* What echo.sys and kernel_sockets.c agree on */
#ifndef ECHO_H
#define ECHO_H

#include <stdint.h>

#define ECHO_START  0x00222000U /* a server that lives from events; returns its port */
#define ECHO_STOP   0x00222004U /* closes its listening socket */
#define ECHO_STATE  0x00222008U /* struct echo_state */
#define ECHO_SERVE  0x0022200CU /* a server for one connection that asks for everything; returns the number of bytes */
#define ECHO_ASK    0x00222010U /* a client: sends a text and waits for as many bytes */
#define ECHO_FIND   0x00222014U /* looks for the computer with the name in the text; its first address takes the place of the text */

#define ECHO_IPV4   2U /* the numbers of Windows */
#define ECHO_IPV6   23U
#define ECHO_LONGEST 256U /* of a text */

struct echo_where {
	uint32_t family;
	uint32_t port;
	uint32_t patience; /* in milliseconds; then the request that waits is cancelled */
	uint32_t length;   /* of the text for ECHO_ASK */
	uint8_t text[ECHO_LONGEST];
};
struct echo_state {
	uint32_t accepted, open; /* connections */
	uint64_t bytes;
};

#endif
