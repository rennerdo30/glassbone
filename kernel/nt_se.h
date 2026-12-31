/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Security reference monitor and Token object type of the glassbone NT kernel
 * (docs/KERNEL.md, stage K4).
 *
 * Implements the Object Manager Token type, per-process primary tokens,
 * per-thread impersonation tokens, Ring-0 Se* / Ps*Token kernel interfaces,
 * and the NT token/access-check system services.
 */
#ifndef _GLASSBONE_NT_SE_H
#define _GLASSBONE_NT_SE_H

#include <linux/types.h>
#include "nt_abi.h"

/* Token access rights */
#define GB_TOKEN_ASSIGN_PRIMARY    0x0001U
#define GB_TOKEN_DUPLICATE         0x0002U
#define GB_TOKEN_IMPERSONATE       0x0004U
#define GB_TOKEN_QUERY             0x0008U
#define GB_TOKEN_QUERY_SOURCE      0x0010U
#define GB_TOKEN_ADJUST_PRIVILEGES 0x0020U
#define GB_TOKEN_ADJUST_GROUPS     0x0040U
#define GB_TOKEN_ADJUST_DEFAULT    0x0080U
#define GB_TOKEN_ADJUST_SESSIONID  0x0100U
#define GB_TOKEN_ALL_ACCESS        0x000F01FFU
#define GB_TOKEN_READ              0x00020008U
#define GB_TOKEN_WRITE             0x000200E0U
#define GB_TOKEN_EXECUTE           0x00020000U

/* Token types & impersonation levels */
#define GB_TOKEN_PRIMARY           1U
#define GB_TOKEN_IMPERSONATION     2U

#define GB_SEC_ANONYMOUS           0U
#define GB_SEC_IDENTIFICATION      1U
#define GB_SEC_IMPERSONATION       2U
#define GB_SEC_DELEGATION          3U

/* Group attributes */
#define GB_SE_GROUP_MANDATORY          0x00000001U
#define GB_SE_GROUP_ENABLED_BY_DEFAULT 0x00000002U
#define GB_SE_GROUP_ENABLED            0x00000004U
#define GB_SE_GROUP_OWNER              0x00000008U
#define GB_SE_GROUP_USE_FOR_DENY_ONLY  0x00000010U
#define GB_SE_GROUP_INTEGRITY          0x00000020U
#define GB_SE_GROUP_INTEGRITY_ENABLED  0x00000040U
#define GB_SE_GROUP_LOGON_ID           0xC0000000U

#define GB_SE_INCREASE_BASE_PRIORITY   14U /* SeIncreaseBasePriorityPrivilege */

/* Privilege attributes */
#define GB_SE_PRIV_ENABLED_BY_DEFAULT  0x00000001U
#define GB_SE_PRIV_ENABLED             0x00000002U
#define GB_SE_PRIV_REMOVED             0x00000004U
#define GB_SE_PRIV_USED_FOR_ACCESS     0x80000000U

/* Security NTSTATUS codes not in nt_abi.h */
#ifndef STATUS_NOT_ALL_ASSIGNED
#define STATUS_NOT_ALL_ASSIGNED        ((NTSTATUS)0x00000106L)
#endif
#ifndef STATUS_NO_IMPERSONATION_TOKEN
#define STATUS_NO_IMPERSONATION_TOKEN  ((NTSTATUS)0xC000005CL)
#endif
#ifndef STATUS_NO_SUCH_LOGON_SESSION
#define STATUS_NO_SUCH_LOGON_SESSION   ((NTSTATUS)0xC000005FL)
#endif
#ifndef STATUS_NO_SUCH_PRIVILEGE
#define STATUS_NO_SUCH_PRIVILEGE       ((NTSTATUS)0xC0000060L)
#endif
#ifndef STATUS_PRIVILEGE_NOT_HELD
#define STATUS_PRIVILEGE_NOT_HELD      ((NTSTATUS)0xC0000061L)
#endif
#ifndef STATUS_NO_TOKEN
#define STATUS_NO_TOKEN                ((NTSTATUS)0xC000007CL)
#endif
#ifndef STATUS_BAD_IMPERSONATION_LEVEL
#define STATUS_BAD_IMPERSONATION_LEVEL ((NTSTATUS)0xC00000A5L)
#endif
#ifndef STATUS_CANT_OPEN_ANONYMOUS
#define STATUS_CANT_OPEN_ANONYMOUS     ((NTSTATUS)0xC00000A6L)
#endif
#ifndef STATUS_CANT_ENABLE_DENY_ONLY
#define STATUS_CANT_ENABLE_DENY_ONLY   ((NTSTATUS)0xC00002B3L)
#endif

/* Windows SECURITY_SUBJECT_CONTEXT (32 bytes on x64) */
struct gb_se_subject_context {
	PVOID client_token;
	u32   impersonation_level;
	u32   _pad;
	PVOID primary_token;
	PVOID process_audit_id;
};

/* Windows GENERIC_MAPPING (16 bytes) */
struct gb_generic_mapping {
	u32 generic_read;
	u32 generic_write;
	u32 generic_execute;
	u32 generic_all;
};

/* Windows ACCESS_STATE (0xa0 bytes on x64, wdm.h) */
struct gb_access_state {
	u64 operation_id;                         /* +0x00 LUID */
	u8  security_evaluated;                   /* +0x08 BOOLEAN */
	u8  generate_audit;                       /* +0x09 BOOLEAN */
	u8  generate_on_close;                    /* +0x0a BOOLEAN */
	u8  privileges_allocated;                 /* +0x0b BOOLEAN */
	u32 flags;                                /* +0x0c ULONG */
	u32 remaining_desired_access;             /* +0x10 ACCESS_MASK */
	u32 previously_granted_access;            /* +0x14 ACCESS_MASK */
	u32 original_desired_access;              /* +0x18 ACCESS_MASK */
	u32 _pad1c;                               /* +0x1c */
	struct gb_se_subject_context subject_ctx; /* +0x20 (32 bytes) */
	PVOID security_descriptor;                /* +0x40 */
	PVOID aux_data;                           /* +0x48 */
	u8  privileges[44];                       /* +0x50 INITIAL_PRIVILEGE_SET */
	u8  audit_privileges;                     /* +0x7c BOOLEAN */
	u8  _pad7d[3];                            /* +0x7d */
	UNICODE_STRING object_name;               /* +0x80 */
	UNICODE_STRING object_type_name;          /* +0x90 */
};

#ifndef STATUS_NOT_APPCONTAINER
#define STATUS_NOT_APPCONTAINER        ((NTSTATUS)0xC000A200L)
#endif
#define GB_ACCESS_SYSTEM_SECURITY      0x01000000U
#define GB_SE_DEBUG_PRIVILEGE          20U
#define GB_SE_TIME_ZONE_PRIVILEGE      34U

/* The Object Manager Token type */
extern POBJECT_TYPE gb_se_token_type;

int  gb_se_init(void);
void gb_se_exit(void);
u64 gb_se_alloc_luid(void);

/* Kernel-mode process/thread token management (Ring-0 Ps* / Se* backing) */
PVOID gb_se_reference_primary_token(PEPROCESS process);
/* The one that counts for the calling thread: whose it stands for, else the one of its process. NULL: there is none */
PVOID gb_se_reference_effective_token(void);
u32 gb_se_token_session(PVOID token);
/* Whether a token has a capability of apps in containers. Tokens of other programs have all. */
bool gb_se_has_capability(PVOID token, const void *sid);
/* TOKEN_SECURITY_ATTRIBUTES_INFORMATION for a caller in kernel mode */
NTSTATUS gb_se_query_attributes(PVOID token, u64 names, u32 count, u64 buffer, u32 bytes, u32 *needed);
/* A driver wants to hear when the last token of a sign-in is gone. False if there is no such sign-in. */
bool gb_se_mark_logon(u64 luid);
/* It is (nt_se_session.c) */
void gb_se_logon_has_ended(u64 luid);
/* Whether a program without the rights to write somewhere shall get a place of its own instead. The token remembers it, nobody does it yet. */
NTSTATUS gb_se_set_virtualization(PEPROCESS process, bool on);
PVOID gb_se_reference_impersonation_token(PETHREAD thread, BOOLEAN *copy_on_open,
					  BOOLEAN *effective_only, u32 *level);
void  gb_se_dereference_token(PVOID token);
void  gb_se_revert_to_self(PETHREAD thread);

void     gb_se_capture_subject_context(struct gb_se_subject_context *ctx);
void     gb_se_capture_subject_context_ex(PETHREAD thread, PEPROCESS process,
					  struct gb_se_subject_context *ctx);
void     gb_se_release_subject_context(struct gb_se_subject_context *ctx);

/* A validated, immutable snapshot for named state with a user-mode DACL. */
struct gb_se_captured_sd;
NTSTATUS gb_se_capture_state_sd(u64 address, struct gb_se_captured_sd **out);
u32 gb_se_map_generic(u32 mask, const struct gb_generic_mapping *map);
/* gb_se_check_state_sd() that also says which rights those are: with MAXIMUM_ALLOWED all that there are */
NTSTATUS gb_se_state_sd_rights(const struct gb_se_captured_sd *sd, u32 access, const struct gb_generic_mapping *map, u32 *granted);
/*
 * The complete descriptor of a new object, in one piece: what its creator gave (@address, or 0 for nothing), and the rest from the
 * token. To be freed with kfree().
 */
bool gb_se_may_create_pipe(void);
NTSTATUS gb_se_make_creator_sd(u64 address, const struct gb_generic_mapping *map, bool label, u8 **sd, u32 *length);
NTSTATUS gb_se_capture_state_sd_blob(const u8 *data, size_t size, struct gb_se_captured_sd **out);
NTSTATUS gb_se_capture_state_sd_kernel(const void *sd_ptr, struct gb_se_captured_sd **out);
void gb_se_release_state_sd(struct gb_se_captured_sd *sd);
NTSTATUS gb_se_check_state_sd(const struct gb_se_captured_sd *sd, u32 access,
			      const struct gb_generic_mapping *map);

u32      gb_se_token_type_of(PVOID token);
#define GB_SE_SID_TEXT 184U /* the longest SID as text */
/* The SID of the app container a process runs in, as text; false for other processes */
bool     gb_se_app_container_name(PEPROCESS process, char *text, size_t room);
/* The SID of the user that the current thread works for, which is also the name of the user's part of the registry */
bool     gb_se_current_user_name(char *text, size_t room);
#define GB_SE_SID_ROOM 68U /* the longest SID */
u32      gb_se_current_user_sid(u8 *sid, u32 room);
BOOLEAN  gb_se_token_is_admin(PVOID token);
bool     gb_se_caller_is_admin(void);
NTSTATUS gb_se_query_modified_id(PVOID token, u64 *modified_id);
NTSTATUS gb_se_query_auth_id(PVOID token, u64 *auth_id);
NTSTATUS gb_se_query_token_id(PVOID token, u64 *token_id);
BOOLEAN  gb_se_single_privilege_check(u64 luid, u8 previous_mode);
NTSTATUS gb_se_may_audit(void);
BOOLEAN  gb_se_privilege_check_kernel(const void *required_privs,
				      struct gb_se_subject_context *ctx,
				      u8 access_mode);
NTSTATUS gb_se_query_information_kernel(PVOID token, u32 info_class, PVOID (*alloc)(size_t), void (*release)(void *), PVOID *answer);
BOOLEAN  gb_se_access_check_kernel(PVOID sd, struct gb_se_subject_context *ctx,
				   BOOLEAN subject_locked, u32 desired_access,
				   u32 previously_granted, PVOID *privileges_out,
				   const struct gb_generic_mapping *mapping,
				   u8 access_mode, u32 *granted_access,
				   NTSTATUS *access_status);
/* SeAccessCheckFromState, SeAccessCheckFromStateEx and SeTokenFromAccessInformation */
struct gb_token_info;
struct gb_token_stand_in;
BOOLEAN NTAPI gb_se_check_info(PVOID sd, const struct gb_token_info *primary, const struct gb_token_info *client, u32 desired,
			       u32 had, PVOID *privileges, const struct gb_generic_mapping *mapping, u8 mode, u32 *granted,
			       NTSTATUS *status);
BOOLEAN NTAPI gb_se_check_tokens(PVOID sd, PVOID primary, PVOID client, u32 desired, u32 had, PVOID *privileges,
				 const struct gb_generic_mapping *mapping, u8 mode, u32 *granted, NTSTATUS *status);
NTSTATUS NTAPI gb_se_token_from_info(const struct gb_token_info *info, struct gb_token_stand_in *token, ULONG size, PULONG needed);
u8      *gb_se_build_default_object_sd(u32 *out_len);
u8      *gb_se_parts_of_sd(const void *sd, u32 info, u32 *len);
/* SeCaptureSecurityDescriptor and its end, SeTokenImpersonationLevel, SeTokenIsRestricted */
NTSTATUS NTAPI gb_se_capture_for_driver(PVOID from, KPROCESSOR_MODE mode, ULONG pool_type, BOOLEAN force, PVOID *out);
void     NTAPI gb_se_release_for_driver(PVOID sd, KPROCESSOR_MODE mode, BOOLEAN force);
ULONG    NTAPI gb_se_token_level(PVOID token);
BOOLEAN  NTAPI gb_se_token_is_restricted(PVOID token);
NTSTATUS gb_se_needs_capability(HANDLE token);
/* ObGetObjectSecurity, ObSetSecurityObjectByPointer, ZwSetSecurityObject and SeSetSecurityDescriptorInfo */
NTSTATUS NTAPI gb_se_object_sd_for_driver(PVOID object, PVOID *sd, BOOLEAN *allocated);
NTSTATUS NTAPI gb_se_set_object_sd_for_driver(PVOID object, ULONG info, const void *sd);
NTSTATUS NTAPI gb_se_set_handle_sd_for_driver(HANDLE h, ULONG info, const void *sd);
NTSTATUS NTAPI gb_se_duplicate_for_driver(HANDLE from, ACCESS_MASK access, POBJECT_ATTRIBUTES oa, BOOLEAN effective_only, ULONG type,
					  PHANDLE out); /* ZwDuplicateToken */
/* SeAssignSecurity, SeAssignSecurityEx, ObAssignSecurity and ObSetSecurityDescriptorInfo */
NTSTATUS NTAPI gb_se_assign_for_driver(PVOID parent, PVOID wanted, PVOID *sd, BOOLEAN container, struct gb_se_subject_context *who,
				       const struct gb_generic_mapping *map, ULONG pool_type);
NTSTATUS NTAPI gb_se_assign_ex_for_driver(PVOID parent, PVOID wanted, PVOID *sd, PVOID type_guid, BOOLEAN container, ULONG inherit_flags,
					  struct gb_se_subject_context *who, const struct gb_generic_mapping *map, ULONG pool_type);
NTSTATUS NTAPI gb_se_assign_to_object(struct gb_access_state *state, PVOID parent, PVOID object, POBJECT_TYPE type);
NTSTATUS gb_se_begin_access(struct gb_access_state *state, ACCESS_MASK desired, u64 sd_ptr);
void gb_se_end_access(struct gb_access_state *state);
NTSTATUS NTAPI gb_se_set_info_of_object(PVOID object, const ULONG *info, const void *sd, PVOID *place, ULONG pool_type,
					const struct gb_generic_mapping *map);
NTSTATUS NTAPI gb_se_change_sd_for_driver(PVOID object, const ULONG *info, const void *change, PVOID *sd, ULONG pool_type,
					  const struct gb_generic_mapping *map);
/* The integrity level that the calling thread acts with */
u32      gb_se_current_level(void);
struct gb_se_attrs;
/* The security attributes of a Token object, referenced; NULL if it has none */
struct gb_se_attrs *gb_se_token_attrs(PVOID token);
/* Gives a new object the descriptor of the caller's OBJECT_ATTRIBUTES, if there is one. */
NTSTATUS gb_se_set_creator_sd(PVOID object, u64 oa_ptr);
/*
 * Who creates an object: the caller's token, and the descriptor at `sd_ptr` in user memory, 0 for
 * none. gb_se_new_container_sd makes the new object's descriptor from it and the parent's, NULL
 * without memory. Both results are freed by the caller.
 */
struct gb_se_creator;
NTSTATUS gb_se_capture_creator(u64 sd_ptr, struct gb_se_creator **out);
void gb_se_free_creator(struct gb_se_creator *creator);
bool gb_se_creator_has_sd(const struct gb_se_creator *creator);
/* What the root of a new registry file gets; an app hive's belongs to the caller. */
u8 *gb_se_new_hive_sd(bool is_app, u32 *len);
u8 *gb_se_new_container_sd(const u8 *parent, u32 parent_len, const struct gb_se_creator *creator,
			   const struct gb_generic_mapping *map, u32 *len);

/*
 * Snapshot a primary token for a child before publishing its process identity.
 * NULL inherits parent. U32_MAX keeps the parent's process session on
 * inheritance, or the supplied token's session on explicit assignment.
 * The caller authorizes creation in a new session and owns one reference
 * on success. Drop it with gb_se_dereference_token after installation.
 */
NTSTATUS gb_se_bootstrap_system_process(u32 session_id, bool initial);
/* The calling process, which Linux started, runs from now on as the user who is signed in there. The environment of this user's
 * programs goes to @room bytes at @environment in the caller; @bytes: how much that was, 0 if it does not fit. @environment 0:
 * only asks whether that is possible */
NTSTATUS gb_se_join_user(u32 session_id, u64 environment, u32 room, u32 *bytes);
/* Whether the calling process belongs to somebody who is known to Windows */
bool gb_se_caller_is_known(void);
NTSTATUS gb_se_prepare_child_token(PEPROCESS parent, HANDLE token_handle,
				    u32 *session_id, PVOID *out_token);
void gb_se_set_process_trust(PEPROCESS process, u8 protection);

/* Thread impersonation / Process primary token setters (invoked by nt_ps_svc.c) */
NTSTATUS gb_se_impersonate_handle(PETHREAD thread, u64 token);
NTSTATUS gb_se_set_thread_impersonation_token(PETHREAD thread, u64 info_ptr, u32 len);
NTSTATUS gb_se_set_process_access_token(PEPROCESS proc, u64 info_ptr, u32 len);

/* Whether a program runs as a user, or in a group that is switched on; impersonation does not count */
bool     gb_se_process_has_sid(PEPROCESS process, const void *sid);
/* Copies the raw User SID bytes from a referenced kernel Token object (used by nt_alpc.c). */
size_t   gb_se_copy_token_user_sid(PVOID token, u8 *out, size_t cap);
/* Impersonates a referenced primary or impersonation token on the calling thread. */
NTSTATUS gb_se_impersonate_token_kernel(PVOID token, u32 level);
/* Impersonates the Anonymous Logon (S-1-5-7) token on thread at the requested level. */
NTSTATUS gb_se_impersonate_anonymous_kernel(PETHREAD thread, u32 level);

/* Ring-0 Zw* / Rtl* token helpers (backed by real kernel Token objects). */
NTSTATUS gb_se_open_process_token_kernel(PEPROCESS proc, ACCESS_MASK access,
					 ULONG handle_attrs, PHANDLE out_h);
NTSTATUS gb_se_query_token_kernel(HANDLE token_h, ULONG info_class, PVOID buf,
				  ULONG len, PULONG ret_len);
NTSTATUS gb_se_check_token_membership_kernel(HANDLE token_h, PVOID sid,
					     BOOLEAN *is_member);

/* Boot Object Manager directory security descriptors (self-relative, kfree'd by caller). */
enum gb_se_boot_dir_sd {
	GB_SE_BOOT_DIR_ROOT = 0,          /* \ and \Device */
	GB_SE_BOOT_DIR_RPC_CONTROL,       /* \RPC Control */
	GB_SE_BOOT_DIR_BNO,               /* \BaseNamedObjects */
	GB_SE_BOOT_DIR_SESSION_BNO,       /* \Sessions\<N>\BaseNamedObjects */
	GB_SE_BOOT_DIR_KERNEL_OBJECTS,    /* \KernelObjects */
};

u8 *gb_se_build_boot_dir_sd(enum gb_se_boot_dir_sd kind, u32 session_id, u32 *out_len);
/* The folder with the drive letters of the token's user */
u8 *gb_se_build_dos_names_sd(PVOID token, u32 *out_len);

#endif /* _GLASSBONE_NT_SE_H */
