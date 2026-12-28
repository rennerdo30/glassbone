/* SPDX-License-Identifier: GPL-2.0-only */
/* Winsock Kernel: sockets for Windows' drivers (nt_wsk.c) */
#ifndef _GLASSBONE_NT_WSK_H
#define _GLASSBONE_NT_WSK_H

/* Offers the interface to drivers through NETIO.SYS, once that is there. */
void gb_wsk_start(void);
/* When no driver runs any more, and before their memory goes: nobody hears of the sockets that are left. */
void gb_wsk_stop(void);

#endif
