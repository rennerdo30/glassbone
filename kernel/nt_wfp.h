/* SPDX-License-Identifier: GPL-2.0-only */
/* \Device\WFP, the way of the firewall service to the filter engine in NETIO.SYS (nt_wfp.c) */
#ifndef _GLASSBONE_NT_WFP_H
#define _GLASSBONE_NT_WFP_H

/* Makes the device as soon as the engine is there. Called when drivers have been loaded. */
void gb_wfp_start(void);
/* Before the drivers are unloaded */
void gb_wfp_stop(void);

#endif
