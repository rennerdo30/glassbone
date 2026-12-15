/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_CMNOTIFY_H
#define _GLASSBONE_NT_CMNOTIFY_H

#include "nt_abi.h"

struct gb_cmnotify;
struct gb_cmnotify *gb_cmnotify_create(void);
void gb_cmnotify_close(struct gb_cmnotify *watch);
void gb_cmnotify_free(struct gb_cmnotify *watch);
void gb_cmnotify_interface(const GUID *guid, const char *link, bool arrival);
NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *watch, ACCESS_MASK grant, const u64 *a, u64 *info);

#endif
