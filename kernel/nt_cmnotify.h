/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_CMNOTIFY_H
#define _GLASSBONE_NT_CMNOTIFY_H

#include "nt_abi.h"

struct gb_cmnotify;
struct gb_file;

size_t gb_cmnotify_size(void);
struct gb_cmnotify *gb_cmnotify_create(void *storage);
void gb_cmnotify_exit(void);
void gb_cmnotify_close(struct gb_cmnotify *watch);
void gb_cmnotify_free(struct gb_cmnotify *watch);
void gb_cmnotify_interface(const GUID *guid, const char *link, bool arrival);
NTSTATUS gb_cmnotify_ioctl(struct gb_cmnotify *watch, ACCESS_MASK grant, const u64 *a,
			   u64 *info, bool *published);

bool gb_devquery_is_path(const char *nt_path);
NTSTATUS gb_devquery_open(struct gb_file *f);
void gb_devquery_close(struct gb_file *f);
NTSTATUS gb_devquery_ioctl(struct gb_file *f, u32 ioctl, u64 in_ptr, u32 in_len,
			   u64 out_ptr, u32 out_len, HANDLE ev_h, u64 apc_ctx,
			   u64 iosb_ptr);
void gb_devquery_notify_prop_change(bool is_iface, const char *obj_name);

bool gb_swdevice_is_path(const char *nt_path);
bool gb_swdevice_exists(const char *inst_id);
NTSTATUS gb_swdevice_open(struct gb_file *f);
void gb_swdevice_close(struct gb_file *f);
NTSTATUS gb_swdevice_ioctl(struct gb_file *f, u32 ioctl, u64 in_ptr, u32 in_len,
			   u64 out_ptr, u32 out_len, HANDLE ev_h, u64 apc_ctx,
			   u64 iosb_ptr);
NTSTATUS gb_swdevice_query_prop(bool is_iface, const char *obj_name, const void *prop_key,
				void *out_data, u32 cap_bytes, u32 *req_bytes, u32 *prop_type);
NTSTATUS gb_swdevice_query_prop_keys(bool is_iface, const char *obj_name,
				     void *out_keys, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_swdevice_set_prop_by_name(bool is_iface, const char *obj_name,
				      const void *prop_key, u32 prop_type,
				      const void *data, u32 data_size);
NTSTATUS gb_swdevice_append_device_ids_utf16(const char *filter, u32 flags_in,
					     WCHAR **io_buf, size_t *io_bytes);
NTSTATUS gb_swdevice_append_interfaces_utf16(const GUID *guid, const char *dev_inst_id,
					     bool present_only,
					     WCHAR **io_buf, size_t *io_bytes);
NTSTATUS gb_swdevice_open_reg_key(bool is_iface, const char *obj_name, u32 cm_flags,
				  bool create, PHANDLE out_h);
NTSTATUS gb_swdevice_get_iface_alias(const char *sym_link, const GUID *alias_guid,
				     WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_swdevice_get_parent_instance(const char *inst_id, WCHAR *out_buf,
					 u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_swdevice_get_related_dev_instance(const char *inst_id, u32 relation,
					      WCHAR *out_buf, u32 cap_bytes, u32 *req_bytes);
NTSTATUS gb_swdevice_query_children_prop(const char *parent_inst_id, void *out_data,
					 u32 cap_bytes, u32 *req_bytes, u32 *prop_type);
NTSTATUS gb_swdevice_get_dev_reg_prop(const char *inst_id, u32 cm_drp,
				      void *out_data, u32 cap_bytes,
				      u32 *req_bytes, u32 *reg_type);

void gb_file_post_iocp(struct gb_file *f, u64 apc_ctx, NTSTATUS st, u64 info);

#endif
