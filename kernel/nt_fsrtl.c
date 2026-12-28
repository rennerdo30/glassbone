// SPDX-License-Identifier: GPL-2.0-only
/*
 * File system helpers (FsRtl): extra create parameters and the like.
 */
#include "nt_exports_internal.h"

#define GB_ECP_LIST_SIG       0x4C504345U /* 'ECPL' */

#define GB_ECP_ENTRY_SIG      0x48504345U /* 'ECPH' */

#define GB_ECP_FLAG_ACK       0x00000001U

#define GB_ECP_FLAG_USERMODE  0x00000002U

struct gb_ecp_list {
	ULONG            signature;
	ULONG            flags;
	struct list_head entries;
};

struct gb_ecp_entry {
	ULONG            signature;
	ULONG            flags;
	struct list_head link;
	GUID             ecp_type;
	ULONG            ctx_size;
	ULONG            _pad;
	void            *cleanup_cb;
	u8               data[];
};

static NTSTATUS NTAPI nt_FsRtlAllocateExtraCreateParameterList(ULONG flags, PVOID *ecp_list)
{
	struct gb_ecp_list *list;

	if (!ecp_list)
		return STATUS_INVALID_PARAMETER;
	*ecp_list = NULL;
	list = kzalloc(sizeof(*list), GFP_KERNEL);
	if (!list)
		return STATUS_INSUFFICIENT_RESOURCES;
	list->signature = GB_ECP_LIST_SIG;
	list->flags = flags;
	INIT_LIST_HEAD(&list->entries);
	*ecp_list = list;
	return STATUS_SUCCESS;
}

static inline struct gb_ecp_entry *gb_ecp_from_ctx(PVOID ctx)
{
	return (struct gb_ecp_entry *)((u8 *)ctx - offsetof(struct gb_ecp_entry, data));
}

static void NTAPI nt_FsRtlFreeExtraCreateParameter(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature != GB_ECP_ENTRY_SIG)
		return;
	if (ent->cleanup_cb)
		gb_win64_call2(ent->cleanup_cb, (u64)(uintptr_t)ent->data,
			       (u64)(uintptr_t)&ent->ecp_type);
	ent->signature = 0;
	kfree(ent);
}

static void NTAPI nt_FsRtlFreeExtraCreateParameterList(PVOID raw_list)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *ent, *tmp;

	if (!list || list->signature != GB_ECP_LIST_SIG)
		return;
	list_for_each_entry_safe(ent, tmp, &list->entries, link) {
		list_del_init(&ent->link);
		nt_FsRtlFreeExtraCreateParameter(ent->data);
	}
	list->signature = 0;
	kfree(list);
}

static NTSTATUS NTAPI nt_FsRtlAllocateExtraCreateParameter(const GUID *ecp_type,
							   ULONG size_of_ctx,
							   ULONG flags,
							   void *cleanup_cb,
							   ULONG pool_tag,
							   PVOID *ecp_ctx)
{
	struct gb_ecp_entry *ent;

	(void)pool_tag;
	if (!ecp_type || !ecp_ctx)
		return STATUS_INVALID_PARAMETER;
	*ecp_ctx = NULL;
	ent = kzalloc(sizeof(*ent) + size_of_ctx, GFP_KERNEL);
	if (!ent)
		return STATUS_INSUFFICIENT_RESOURCES;
	ent->signature = GB_ECP_ENTRY_SIG;
	ent->flags = flags;
	INIT_LIST_HEAD(&ent->link);
	ent->ecp_type = *ecp_type;
	ent->ctx_size = size_of_ctx;
	ent->cleanup_cb = cleanup_cb;
	*ecp_ctx = ent->data;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_FsRtlInsertExtraCreateParameter(PVOID raw_list, PVOID ecp_ctx)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *ent, *pos;

	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_ctx)
		return STATUS_INVALID_PARAMETER;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature != GB_ECP_ENTRY_SIG)
		return STATUS_INVALID_PARAMETER;
	list_for_each_entry(pos, &list->entries, link) {
		if (memcmp(&pos->ecp_type, &ent->ecp_type, sizeof(GUID)) == 0)
			return STATUS_INVALID_PARAMETER;
	}
	list_add_tail(&ent->link, &list->entries);
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_FsRtlFindExtraCreateParameter(PVOID raw_list, const GUID *ecp_type,
						       PVOID *ecp_ctx, PULONG ecp_ctx_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *pos;

	if (ecp_ctx)
		*ecp_ctx = NULL;
	if (ecp_ctx_sz)
		*ecp_ctx_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_type)
		return STATUS_NOT_FOUND;
	list_for_each_entry(pos, &list->entries, link) {
		if (memcmp(&pos->ecp_type, ecp_type, sizeof(GUID)) == 0) {
			if (ecp_ctx)
				*ecp_ctx = pos->data;
			if (ecp_ctx_sz)
				*ecp_ctx_sz = pos->ctx_size;
			return STATUS_SUCCESS;
		}
	}
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI nt_FsRtlRemoveExtraCreateParameter(PVOID raw_list, const GUID *ecp_type,
							 PVOID *ecp_ctx, PULONG ecp_ctx_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *pos, *tmp;

	if (ecp_ctx)
		*ecp_ctx = NULL;
	if (ecp_ctx_sz)
		*ecp_ctx_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || !ecp_type)
		return STATUS_NOT_FOUND;
	list_for_each_entry_safe(pos, tmp, &list->entries, link) {
		if (memcmp(&pos->ecp_type, ecp_type, sizeof(GUID)) == 0) {
			list_del_init(&pos->link);
			if (ecp_ctx)
				*ecp_ctx = pos->data;
			if (ecp_ctx_sz)
				*ecp_ctx_sz = pos->ctx_size;
			return STATUS_SUCCESS;
		}
	}
	return STATUS_NOT_FOUND;
}

static NTSTATUS NTAPI nt_FsRtlGetNextExtraCreateParameter(PVOID raw_list, PVOID cur_ctx,
							  GUID *next_type, PVOID *next_ctx,
							  PULONG next_sz)
{
	struct gb_ecp_list *list = (struct gb_ecp_list *)raw_list;
	struct gb_ecp_entry *next = NULL;

	if (next_ctx)
		*next_ctx = NULL;
	if (next_sz)
		*next_sz = 0;
	if (!list || list->signature != GB_ECP_LIST_SIG || list_empty(&list->entries))
		return STATUS_NOT_FOUND;
	if (!cur_ctx) {
		next = list_first_entry(&list->entries, struct gb_ecp_entry, link);
	} else {
		struct gb_ecp_entry *cur = gb_ecp_from_ctx(cur_ctx);

		if (cur->signature != GB_ECP_ENTRY_SIG || list_is_last(&cur->link, &list->entries))
			return STATUS_NOT_FOUND;
		next = list_next_entry(cur, link);
	}
	if (next_type)
		*next_type = next->ecp_type;
	if (next_ctx)
		*next_ctx = next->data;
	if (next_sz)
		*next_sz = next->ctx_size;
	return STATUS_SUCCESS;
}

static void NTAPI nt_FsRtlAcknowledgeEcp(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature == GB_ECP_ENTRY_SIG)
		ent->flags |= GB_ECP_FLAG_ACK;
}

static ULONG NTAPI nt_FsRtlIsEcpAcknowledged(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return 0;
	ent = gb_ecp_from_ctx(ecp_ctx);
	return (ent->signature == GB_ECP_ENTRY_SIG && (ent->flags & GB_ECP_FLAG_ACK)) ? 1 : 0;
}

static ULONG NTAPI nt_FsRtlIsEcpFromUserMode(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return 0;
	ent = gb_ecp_from_ctx(ecp_ctx);
	return (ent->signature == GB_ECP_ENTRY_SIG && (ent->flags & GB_ECP_FLAG_USERMODE)) ? 1 : 0;
}

static void NTAPI nt_FsRtlPrepareToReuseEcp(PVOID ecp_ctx)
{
	struct gb_ecp_entry *ent;

	if (!ecp_ctx)
		return;
	ent = gb_ecp_from_ctx(ecp_ctx);
	if (ent->signature == GB_ECP_ENTRY_SIG)
		ent->flags &= ~GB_ECP_FLAG_ACK;
}

static ULONG NTAPI nt_FsRtlIsPagingFile(PVOID file_obj)
{
	(void)file_obj;
	return 0;
}

static const struct nt_export_entry exports[] = {
	{ "FsRtlIsPagingFile", (void *)nt_FsRtlIsPagingFile },
	{ "FsRtlPrepareToReuseEcp", (void *)nt_FsRtlPrepareToReuseEcp },
	{ "FsRtlAllocateExtraCreateParameterList", (void *)nt_FsRtlAllocateExtraCreateParameterList },
	{ "FsRtlFreeExtraCreateParameterList", (void *)nt_FsRtlFreeExtraCreateParameterList },
	{ "FsRtlAllocateExtraCreateParameter", (void *)nt_FsRtlAllocateExtraCreateParameter },
	{ "FsRtlFreeExtraCreateParameter", (void *)nt_FsRtlFreeExtraCreateParameter },
	{ "FsRtlInsertExtraCreateParameter", (void *)nt_FsRtlInsertExtraCreateParameter },
	{ "FsRtlFindExtraCreateParameter", (void *)nt_FsRtlFindExtraCreateParameter },
	{ "FsRtlRemoveExtraCreateParameter", (void *)nt_FsRtlRemoveExtraCreateParameter },
	{ "FsRtlGetNextExtraCreateParameter", (void *)nt_FsRtlGetNextExtraCreateParameter },
	{ "FsRtlAcknowledgeEcp", (void *)nt_FsRtlAcknowledgeEcp },
	{ "FsRtlIsEcpAcknowledged", (void *)nt_FsRtlIsEcpAcknowledged },
	{ "FsRtlIsEcpFromUserMode", (void *)nt_FsRtlIsEcpFromUserMode },
};

const struct gb_export_table gb_fsrtl_export_table = GB_EXPORT_TABLE(exports);
