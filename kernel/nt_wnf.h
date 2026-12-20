/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Windows Notification Facility (WNF) kernel state store and subscriptions
 * (docs/KERNEL.md, stage K6a).
 */
#ifndef _GLASSBONE_NT_WNF_H
#define _GLASSBONE_NT_WNF_H

#include <linux/types.h>
#include "nt_abi.h"

struct pid;
struct page;
struct gb_wnf_output {
	struct page *pages[2];
	unsigned int offset, count, size;
};

bool gb_wnf_pin_output(struct gb_wnf_output *out, u64 address, unsigned int size);
void gb_wnf_release_output(struct gb_wnf_output *out, const void *data);

struct gb_wnf_source {
	u64 name, scope;
};

/* Called under the WNF mutex, with no user addresses or File pointers. */
struct gb_wnf_source_ops {
	bool (*peek)(u64 name, void *out, u32 capacity, u32 *out_len, u32 *stamp);
	bool (*consume)(u64 name, u32 stamp);
};
NTSTATUS gb_wnf_source_create(struct gb_wnf_source *source, u32 capacity,
			      const struct gb_wnf_source_ops *ops);
void gb_wnf_source_publish(const struct gb_wnf_source *source);
void gb_wnf_source_clear(const struct gb_wnf_source *source, u32 stamp);
void gb_wnf_source_delete(struct gb_wnf_source *source);
void gb_wnf_process_exit(struct pid *owner, u64 exec_id);

int  gb_wnf_init(void);
void gb_wnf_quiesce(void);
void gb_wnf_exit(void);
NTSTATUS gb_wnf_create_kernel(u64 *state_name, u32 lifetime, u32 scope,
			      bool persist, const void *type_id,
			      u32 max_size, PVOID sd);
NTSTATUS gb_wnf_delete_kernel(const u64 *state_name);
NTSTATUS gb_wnf_query_info_kernel(const u64 *state_name, u32 info_class,
				  u64 explicit_scope, void *info_buf,
				  u32 info_len);
NTSTATUS gb_wnf_query_kernel(const u64 *state_name, u64 explicit_scope,
			     u32 *change_stamp, void *buf, u32 *buf_size);
NTSTATUS gb_wnf_update_kernel(const u64 *state_name, const void *buf, u32 len,
			      const void *type_id, u64 explicit_scope,
			      u32 match_stamp, bool check_stamp);
NTSTATUS gb_wnf_subscribe_kernel(u64 state_name, u32 event_mask,
				 u32 *io_stamp, u32 init_stamp,
				 PVOID callback, PVOID callback_ctx,
				 PVOID *out_sub);
void gb_wnf_unsubscribe_kernel(PVOID sub_ptr);
NTSTATUS gb_wnf_query_sub_kernel(PVOID sub_ptr, u32 *change_stamp,
				 void *buf, u32 *buf_size);

#endif /* _GLASSBONE_NT_WNF_H */
