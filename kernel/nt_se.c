// SPDX-License-Identifier: GPL-2.0-only
/*
 * Security reference monitor and Token object type of the glassbone NT kernel
 * (docs/KERNEL.md, stage K4).
 *
 * Implements the Object Manager `Token` type, per-process primary tokens,
 * per-thread impersonation tokens, SID/DACL access checks, privilege checks,
 * Ring-0 Ps*Token / Se* exports, and NT security system services.
 */
#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/rwsem.h>
#include <linux/spinlock.h>
#include <linux/cred.h>
#include <linux/moduleparam.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/capability.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>
#endif

#include "../include/glassbone_uapi.h"
#include "driver_host.h"
#include "nt_se.h"
#include "nt_dos_names.h"
#include "nt_se_attr.h"
#include "nt_cm.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_services.h"
#include "nt_exports.h"
#include "nt_caller.h"

/* Pseudo token handles introduced in Windows 8+ */
#define GB_CURRENT_PROCESS_TOKEN_HANDLE   ((HANDLE)(uintptr_t)-4LL)
#define GB_CURRENT_THREAD_TOKEN_HANDLE    ((HANDLE)(uintptr_t)-5LL)
#define GB_CURRENT_EFFECTIVE_TOKEN_HANDLE ((HANDLE)(uintptr_t)-6LL)

#define GB_SE_MAX_SID_SUBAUTHS   15U
#define GB_SE_MAX_SID_LEN        (8U + GB_SE_MAX_SID_SUBAUTHS * 4U)
#define GB_SE_MAX_GROUPS         256U
#define GB_SE_MAX_PRIVS          128U
#define GB_SE_MAX_ACL_SIZE       65536U

/* Well-known privilege LUIDs */
#define GB_SE_ASSIGN_PRIMARY_PRIVILEGE 3ULL
#define GB_SE_CREATE_TOKEN_PRIVILEGE   2ULL
#define GB_SE_TCB_PRIVILEGE            7ULL
#define GB_SE_SECURITY_PRIVILEGE       8ULL
#define GB_SE_TAKE_OWNERSHIP_PRIVILEGE 9ULL
#define GB_SE_BACKUP_PRIVILEGE         17ULL
#define GB_SE_CHANGE_NOTIFY_PRIVILEGE  23ULL
#define GB_SE_INC_WORKING_SET_PRIVILEGE 33ULL
#define GB_SE_AUDIT_PRIVILEGE         21U

/* Standard / generic / special access mask bits */
#define GB_DELETE                 0x00010000U
#define GB_READ_CONTROL           0x00020000U
#define GB_WRITE_DAC              0x00040000U
#define GB_WRITE_OWNER            0x00080000U
#define GB_SYNCHRONIZE            0x00100000U
#define GB_ACCESS_SYSTEM_SECURITY 0x01000000U
#define GB_MAXIMUM_ALLOWED        0x02000000U
#define GB_GENERIC_ALL            0x10000000U
#define GB_GENERIC_EXECUTE        0x20000000U
#define GB_GENERIC_WRITE          0x40000000U
#define GB_GENERIC_READ           0x80000000U

/* ACE types & flags */
#define GB_ACCESS_ALLOWED_ACE_TYPE          0U
#define GB_ACCESS_DENIED_ACE_TYPE           1U
#define GB_SYSTEM_AUDIT_ACE_TYPE            2U
#define GB_SYSTEM_ALARM_ACE_TYPE            3U
#define GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE   5U
#define GB_ACCESS_DENIED_OBJECT_ACE_TYPE    6U
#define GB_ACCESS_ALLOWED_CALLBACK_ACE_TYPE        9U
#define GB_ACCESS_DENIED_CALLBACK_ACE_TYPE         10U
#define GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE 11U
#define GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE  12U
#define GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE         0x11U
#define GB_SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE      0x12U
#define GB_SYSTEM_SCOPED_POLICY_ID_ACE_TYPE        0x13U
#define GB_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE     0x14U
#define GB_ACE_FLAG_OI                             0x01U
#define GB_ACE_FLAG_CI                             0x02U
#define GB_OBJECT_INHERIT_ACE                      0x01U
#define GB_CONTAINER_INHERIT_ACE                   0x02U
#define GB_NO_PROPAGATE_INHERIT_ACE                0x04U
#define GB_INHERIT_ONLY_ACE                        0x08U
#define GB_INHERITED_ACE                           0x10U
#define GB_SE_ACE_SID                              8U /* where the SID of a simple entry is */
#define GB_SE_TRUST_SID_BYTES                      16U
#define GB_ACE_FLAG_OICIIO                         0x0BU
#define GB_SYSTEM_MANDATORY_LABEL_NO_WRITE_UP      0x00000001U

/* Security descriptor control bits beyond nt_abi.h */
#define GB_SE_OWNER_DEFAULTED       0x0001U
#define GB_SE_GROUP_DEFAULTED       0x0002U
#define STATUS_INVALID_SECURITY_DESCR ((NTSTATUS)0xC0000079L)
#define STATUS_NO_SECURITY_ON_OBJECT  ((NTSTATUS)0xC00000D7L)
#define GB_SD_POOL_TAG              0x64536553U /* SeSd */
#define GB_SE_SACL_PRESENT          0x0010U
#define GB_SE_SACL_DEFAULTED        0x0020U
#define GB_SE_DACL_AUTO_INHERITED   0x0400U
#define GB_SE_SACL_AUTO_INHERITED   0x0800U
#define GB_SE_DACL_PROTECTED        0x1000U
#define GB_SE_LOW                   0x1000U
#define GB_SE_MEDIUM                0x2000U /* the level of an ordinary program */
#define GB_LABEL_ACE_LEN            (8U + 12U) /* head and rights, then the SID of a level */
#define GB_SE_SACL_PROTECTED        0x2000U

/* SECURITY_INFORMATION bitmask */
#define GB_OWNER_SECURITY_INFORMATION            0x00000001U
#define GB_GROUP_SECURITY_INFORMATION            0x00000002U
#define GB_DACL_SECURITY_INFORMATION             0x00000004U
#define GB_SACL_SECURITY_INFORMATION             0x00000008U
#define GB_LABEL_SECURITY_INFORMATION            0x00000010U
#define GB_ATTRIBUTE_SECURITY_INFORMATION        0x00000020U
#define GB_SCOPE_SECURITY_INFORMATION            0x00000040U
#define GB_TRUST_LABEL_SECURITY_INFORMATION      0x00000080U
/* The parts of a descriptor that are entries of its system access list */
#define GB_SACL_PARTS                            0x000000F8U
#define GB_LABEL_NO_WRITE_UP                     1U
#define GB_LABEL_NO_READ_UP                      2U
#define GB_LABEL_NO_EXECUTE_UP                   4U
#define GB_SYSTEM_LEVEL                          0x4000U
#define GB_UNPROTECTED_SACL_SECURITY_INFORMATION 0x10000000U
#define GB_UNPROTECTED_DACL_SECURITY_INFORMATION 0x20000000U
#define GB_PROTECTED_SACL_SECURITY_INFORMATION   0x40000000U
#define GB_PROTECTED_DACL_SECURITY_INFORMATION   0x80000000U

/* Token information classes (exact Windows 11 26100 _TOKEN_INFORMATION_CLASS) */
#define GB_TOKEN_INFO_USER                     1U
#define GB_TOKEN_INFO_GROUPS                   2U
#define GB_TOKEN_INFO_PRIVILEGES               3U
#define GB_TOKEN_INFO_OWNER                    4U
#define GB_TOKEN_INFO_PRIMARY_GROUP            5U
#define GB_TOKEN_INFO_DEFAULT_DACL             6U
#define GB_TOKEN_INFO_SOURCE                   7U
#define GB_TOKEN_INFO_TYPE                     8U
#define GB_TOKEN_INFO_IMPERSONATION_LEVEL      9U
#define GB_TOKEN_INFO_STATISTICS               10U
#define GB_TOKEN_INFO_RESTRICTED_SIDS          11U
#define GB_TOKEN_INFO_SESSION_ID               12U
#define GB_TOKEN_INFO_GROUPS_AND_PRIVILEGES    13U
#define GB_TOKEN_INFO_SESSION_REFERENCE        14U
#define GB_TOKEN_INFO_SANDBOX_INERT            15U
#define GB_TOKEN_INFO_AUDIT_POLICY             16U
#define GB_TOKEN_INFO_ORIGIN                   17U
#define GB_TOKEN_INFO_ELEVATION_TYPE           18U
#define GB_TOKEN_INFO_LINKED_TOKEN             19U
#define GB_TOKEN_INFO_ELEVATION                20U
#define GB_TOKEN_INFO_HAS_RESTRICTIONS         21U
#define GB_TOKEN_INFO_ACCESS_INFORMATION       22U
#define GB_TOKEN_INFO_VIRTUALIZATION_ALLOWED   23U
#define GB_TOKEN_INFO_VIRTUALIZATION_ENABLED   24U
#define GB_TOKEN_INFO_INTEGRITY_LEVEL          25U
#define GB_TOKEN_INFO_UI_ACCESS                26U
#define GB_TOKEN_INFO_MANDATORY_POLICY         27U
#define GB_TOKEN_INFO_LOGON_SID                28U
#define GB_TOKEN_INFO_IS_APP_CONTAINER         29U
#define GB_TOKEN_INFO_CAPABILITIES             30U
#define GB_TOKEN_INFO_APP_CONTAINER_SID        31U
#define GB_TOKEN_INFO_APP_CONTAINER_NUMBER     32U
#define GB_TOKEN_INFO_USER_CLAIM_ATTRS         33U
#define GB_TOKEN_INFO_DEVICE_CLAIM_ATTRS       34U
#define GB_TOKEN_INFO_RESTR_USER_CLAIM_ATTRS   35U
#define GB_TOKEN_INFO_RESTR_DEVICE_CLAIM_ATTRS 36U
#define GB_TOKEN_INFO_DEVICE_GROUPS            37U
#define GB_TOKEN_INFO_RESTRICTED_DEVICE_GROUPS 38U
#define GB_TOKEN_INFO_SECURITY_ATTRIBUTES      39U
#define GB_TOKEN_INFO_IS_RESTRICTED            40U
#define GB_TOKEN_INFO_PROCESS_TRUST_LEVEL      41U
#define GB_TOKEN_INFO_PRIVATE_NAMESPACE        42U
#define GB_TOKEN_INFO_SINGLETON_ATTRIBUTES     43U
#define GB_TOKEN_INFO_BNO_ISOLATION            44U
#define GB_TOKEN_INFO_CHILD_PROCESS_FLAGS      45U
#define GB_TOKEN_INFO_IS_LESS_PRIV_AC          46U
#define GB_TOKEN_INFO_IS_SANDBOXED             47U
#define GB_TOKEN_INFO_IS_APP_SILO              48U
#define GB_TOKEN_INFO_LOGGING_INFORMATION      49U
#define GB_TOKEN_INFO_LEARNING_MODE            50U

/* NtFilterToken flags */
#define GB_FILTER_DISABLE_MAX_PRIVILEGE 0x01U
#define GB_FILTER_SANDBOX_INERT         0x02U
#define GB_FILTER_LUA_TOKEN             0x04U
#define GB_FILTER_WRITE_RESTRICTED      0x08U

/* NtSetInformationThread / NtSetInformationProcess classes handled here */
#define GB_THREAD_IMPERSONATION_TOKEN 5U
#define GB_PROCESS_ACCESS_TOKEN       9U

#ifndef STATUS_BAD_TOKEN_TYPE
#define STATUS_BAD_TOKEN_TYPE ((NTSTATUS)0xC00000A7L)
#endif

/* Well-known SIDs */
static const u8 gb_sid_local_system[12] = {
	1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0
};
static const u8 gb_sid_administrators[16] = {
	1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0
};
static const u8 gb_sid_users[16] = {
	1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0
};
static const u8 gb_sid_everyone[12] = {
	1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0
};
static const u8 gb_sid_authenticated_users[12] = {
	1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0
};
static const u8 gb_sid_principal_self[12] = {
	1, 1, 0, 0, 0, 0, 0, 5, 10, 0, 0, 0
};
static const u8 gb_sid_default_user[28] = {
	1, 5, 0, 0, 0, 0, 0, 5,
	21, 0, 0, 0,
	0xE8, 0x03, 0, 0,
	0xE8, 0x03, 0, 0,
	0xE8, 0x03, 0, 0,
	0xE9, 0x03, 0, 0
};
static const u8 gb_sid_label_system[12] = {
	1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x40, 0, 0
};
static const u8 gb_sid_label_high[12] = {
	1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0
};
static const u8 gb_sid_label_medium[12] = {
	1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20, 0, 0
};
static const u8 gb_sid_label_low[12] = {
	1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0
};
static const u8 gb_sid_label_untrusted[12] = {
	1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x00, 0, 0
};
static const u8 gb_sid_anonymous[12] = {
	1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0
};
static const u8 gb_sid_all_app_packages[16] = {
	1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0
};
static const u8 gb_sid_all_restr_app_packages[16] = {
	1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 2, 0, 0, 0
};
static const u8 gb_sid_restricted_code[12] = {
	1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0
};
static const u8 gb_sid_creator_group[12] = {
	1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0
};
static const u8 gb_sid_creator_owner[12] = {
	1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0
};

#define GB_ANONYMOUS_LOGON_LUID 0x3E6ULL
#define GB_SYSTEM_LOGON_LUID 0x3E7ULL
#define GB_DEFAULT_USER_LOGON_LUID 0x10000ULL /* of programs that run without a sign-in */
#define GB_SE_MAX_LOWBOX_HANDLES 64U

#define GB_GROUP_ON (GB_SE_GROUP_MANDATORY | GB_SE_GROUP_ENABLED_BY_DEFAULT | GB_SE_GROUP_ENABLED)
#define GB_LABEL_ON (GB_SE_GROUP_INTEGRITY | GB_SE_GROUP_INTEGRITY_ENABLED)
#define GB_PRIV_ON  (GB_SE_PRIV_ENABLED_BY_DEFAULT | GB_SE_PRIV_ENABLED)

struct gb_priv_init {
	u64 luid;
	u32 attrs;
};

/*
 * The 31 privileges of the system token. The service manager refuses a
 * service whose RequiredPrivileges name one that the account does not have
 * (ERROR 1297), so a missing entry keeps services from starting.
 */
static const struct gb_priv_init gb_local_system_privs[] = {
	{ 2, 0 },           /* SeCreateTokenPrivilege */
	{ 3, 0 },           /* SeAssignPrimaryTokenPrivilege */
	{ 4, GB_PRIV_ON },  /* SeLockMemoryPrivilege */
	{ 5, 0 },           /* SeIncreaseQuotaPrivilege */
	{ 7, GB_PRIV_ON },  /* SeTcbPrivilege */
	{ 8, 0 },           /* SeSecurityPrivilege */
	{ 9, 0 },           /* SeTakeOwnershipPrivilege */
	{ 10, 0 },          /* SeLoadDriverPrivilege */
	{ 11, GB_PRIV_ON }, /* SeSystemProfilePrivilege */
	{ 12, 0 },          /* SeSystemtimePrivilege */
	{ 13, GB_PRIV_ON }, /* SeProfileSingleProcessPrivilege */
	{ 14, GB_PRIV_ON }, /* SeIncreaseBasePriorityPrivilege */
	{ 15, GB_PRIV_ON }, /* SeCreatePagefilePrivilege */
	{ 16, GB_PRIV_ON }, /* SeCreatePermanentPrivilege */
	{ 17, 0 },          /* SeBackupPrivilege */
	{ 18, 0 },          /* SeRestorePrivilege */
	{ 19, 0 },          /* SeShutdownPrivilege */
	{ 20, GB_PRIV_ON }, /* SeDebugPrivilege */
	{ 21, GB_PRIV_ON }, /* SeAuditPrivilege */
	{ 22, 0 },          /* SeSystemEnvironmentPrivilege */
	{ 23, GB_PRIV_ON }, /* SeChangeNotifyPrivilege */
	{ 25, 0 },          /* SeUndockPrivilege */
	{ 28, 0 },          /* SeManageVolumePrivilege */
	{ 29, GB_PRIV_ON }, /* SeImpersonatePrivilege */
	{ 30, GB_PRIV_ON }, /* SeCreateGlobalPrivilege */
	{ 31, 0 },          /* SeTrustedCredManAccessPrivilege */
	{ 32, 0 },          /* SeRelabelPrivilege */
	{ 33, GB_PRIV_ON }, /* SeIncreaseWorkingSetPrivilege */
	{ 34, GB_PRIV_ON }, /* SeTimeZonePrivilege */
	{ 35, GB_PRIV_ON }, /* SeCreateSymbolicLinkPrivilege */
	{ 36, GB_PRIV_ON }, /* SeDelegateSessionUserImpersonatePrivilege */
};

static const struct gb_priv_init gb_user_privs[] = {
	{ 23, GB_PRIV_ON }, /* SeChangeNotifyPrivilege */
	{ 33, 0 },	    /* SeIncreaseWorkingSetPrivilege */
};
static const struct gb_priv_init gb_admin_privs[] = {
	{ 5, 0 },
	{ 8, 0 },
	{ 9, 0 },
	{ 10, 0 },
	{ 11, 0 },
	{ 12, 0 },
	{ 13, 0 },
	{ 14, 0 },
	{ 15, 0 },
	{ 17, 0 },
	{ 18, 0 },
	{ 19, 0 },
	{ 20, 0 },
	{ 22, 0 },
	{ 23, GB_PRIV_ON }, /* SeChangeNotifyPrivilege */
	{ 24, 0 },
	{ 25, 0 },
	{ 28, 0 },
	{ 29, GB_PRIV_ON }, /* SeImpersonatePrivilege */
	{ 30, GB_PRIV_ON }, /* SeCreateGlobalPrivilege */
	{ 33, 0 },
	{ 34, 0 },
	{ 35, 0 },
	{ 36, 0 },
};

/* Inline SID representation (max 68 bytes) */
struct gb_se_sid {
	u8 bytes[GB_SE_MAX_SID_LEN];
	u8 len;
};

struct gb_se_group {
	struct gb_se_sid sid;
	u32 attributes;
};

struct gb_se_priv {
	u64 luid;
	u32 attributes;
};

struct gb_se_token {
	struct rw_semaphore lock;
	u64 token_id;
	u64 auth_id;
	struct gb_se_logon *logon; /* of this id */
	u64 modified_id;
	/* Kernel-issued ParentTokenId (NT _TOKEN.ParentTokenId) tracks filtered
	 * and LowBox children across privilege/DACL adjustments and duplication.
	 */
	u64 parent_token_id;
	u64 origin_luid;
	s64 expiration_time;
	u32 token_type;
	u32 impersonation_level;
	u32 session_id;
	u32 elevated;
	u32 mandatory_policy;
	u32 is_restricted;
	u32 write_restricted;
	u32 sandbox_inert;
	u32 is_app_container;
	u32 is_less_privileged_ac;
	u32 app_container_number;
	u32 ui_access;
	u32 virtualization_allowed;
	u32 virtualization_enabled;
	u32 private_namespace;
	u32 child_process_flags;
	u32 bno_isolation_enabled;
	struct gb_se_sid user;
	u32 user_attributes; /* 0, or GB_SE_GROUP_USE_FOR_DENY_ONLY */
	struct gb_se_sid owner;
	struct gb_se_sid primary_group;
	struct gb_se_sid integrity;
	struct gb_se_sid app_container_sid;
	struct gb_se_sid trust_level_sid;
	struct gb_se_group *groups;
	u32 group_count;
	struct gb_se_group *capabilities;
	u32 capability_count;
	struct gb_se_group *restricted_sids;
	u32 restricted_sid_count;
	struct gb_se_priv *privileges;
	u32 privilege_count;
	PVOID *lowbox_objects;
	u32 lowbox_object_count;
	WCHAR *bno_isolation_prefix;
	u16 bno_isolation_prefix_bytes;
	u8 *default_dacl;
	u32 default_dacl_len;
	u8 source_name[8];
	u64 source_id;
	struct gb_se_attrs *attrs; /* shared, never changed; may be NULL */
};

/* Wire layouts matching x64 Windows headers */
struct gb_sid_and_attrs_u {
	u64 sid;
	u32 attributes;
	u32 pad;
};

struct __packed gb_luid_and_attrs_u {
	u64 luid;
	u32 attributes;
};

struct gb_sqos_u {
	u32 length;
	u32 impersonation_level;
	u8  context_tracking_mode;
	u8  effective_only;
	u16 pad;
};

struct gb_sd_relative_u {
	u8  revision;
	u8  sbz1;
	u16 control;
	u32 owner;
	u32 group;
	u32 sacl;
	u32 dacl;
};

POBJECT_TYPE gb_se_token_type;
static atomic64_t gb_se_luid_seq = ATOMIC64_INIT(0x00010000);
static atomic_t gb_se_ac_num_seq = ATOMIC_INIT(0);

u64 gb_se_alloc_luid(void)
{
	return (u64)atomic64_inc_return(&gb_se_luid_seq);
}

NTSTATUS gb_svc_NtAllocateLocallyUniqueId(const u64 *a)
{
	void __user *out = (void __user *)(uintptr_t)a[0];
	u64 id;

	if (!out)
		return STATUS_ACCESS_VIOLATION;
	/* A LUID is two 32-bit words. The caller need only provide 4-byte
	 * alignment. Never recycle a value after a partial copy.
	 */
	id = gb_se_alloc_luid();
	return copy_to_user(out, &id, sizeof(id)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- SID helpers ---- */

static void gb_se_sid_set(struct gb_se_sid *dst, const u8 *bytes, u8 len)
{
	memset(dst, 0, sizeof(*dst));
	if (len > GB_SE_MAX_SID_LEN)
		len = GB_SE_MAX_SID_LEN;
	memcpy(dst->bytes, bytes, len);
	dst->len = len;
}

static bool gb_se_sid_equal(const struct gb_se_sid *a, const struct gb_se_sid *b)
{
	return a->len == b->len && a->len >= 8 && !memcmp(a->bytes, b->bytes, a->len);
}

static bool gb_se_sid_equal_raw(const struct gb_se_sid *a, const u8 *raw, size_t len)
{
	return a->len == len && len >= 8 && !memcmp(a->bytes, raw, len);
}

static bool gb_se_sid_from_buf(const u8 *buf, size_t avail, struct gb_se_sid *out)
{
	u8 sub_count;
	size_t len;

	if (!buf || avail < 8)
		return false;
	if (buf[0] != SID_REVISION)
		return false;
	sub_count = buf[1];
	if (sub_count > GB_SE_MAX_SID_SUBAUTHS)
		return false;
	len = 8U + (size_t)sub_count * 4U;
	if (avail < len)
		return false;
	gb_se_sid_set(out, buf, (u8)len);
	return true;
}

static NTSTATUS gb_se_copy_sid_from_user(u64 user_ptr, struct gb_se_sid *out)
{
	u8 hdr[8];
	u8 sub_count;
	size_t len;

	if (!user_ptr)
		return STATUS_INVALID_SID;
	if (copy_from_user(hdr, (const void __user *)(uintptr_t)user_ptr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr[0] != SID_REVISION)
		return STATUS_INVALID_SID;
	sub_count = hdr[1];
	if (sub_count > GB_SE_MAX_SID_SUBAUTHS)
		return STATUS_INVALID_SID;
	len = 8U + (size_t)sub_count * 4U;
	memset(out, 0, sizeof(*out));
	memcpy(out->bytes, hdr, sizeof(hdr));
	if (len > 8 &&
	    copy_from_user(out->bytes + 8,
			   (const void __user *)(uintptr_t)(user_ptr + 8), len - 8))
		return STATUS_ACCESS_VIOLATION;
	out->len = (u8)len;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_copy_acl_from_user(u64 user_ptr, u8 **out_buf, u32 *out_len)
{
	ACL hdr;
	u8 *buf;

	*out_buf = NULL;
	*out_len = 0;
	if (!user_ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&hdr, (const void __user *)(uintptr_t)user_ptr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.AclSize < sizeof(ACL) || hdr.AclSize > GB_SE_MAX_ACL_SIZE)
		return STATUS_INVALID_ACL;
	buf = kmalloc(hdr.AclSize, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	if (copy_from_user(buf, (const void __user *)(uintptr_t)user_ptr, hdr.AclSize)) {
		kfree(buf);
		return STATUS_ACCESS_VIOLATION;
	}
	*out_buf = buf;
	*out_len = hdr.AclSize;
	return STATUS_SUCCESS;
}

/* Synthesizes a valid default DACL granting GENERIC_ALL to LocalSystem and the user SID. */
static NTSTATUS gb_se_build_default_dacl(const struct gb_se_sid *user, u8 **out_buf, u32 *out_len)
{
	bool same_as_sys = gb_se_sid_equal_raw(user, gb_sid_local_system,
					       sizeof(gb_sid_local_system));
	u16 ace1_sz = (u16)(8U + sizeof(gb_sid_local_system));
	u16 ace2_sz = same_as_sys ? 0 : (u16)(8U + user->len);
	u16 total = (u16)(sizeof(ACL) + ace1_sz + ace2_sz);
	u8 *buf;
	ACL *acl;
	u8 *p;

	buf = kzalloc(total, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	acl = (ACL *)buf;
	acl->AclRevision = ACL_REVISION;
	acl->AclSize = total;
	acl->AceCount = same_as_sys ? 1 : 2;

	p = buf + sizeof(ACL);
	p[0] = GB_ACCESS_ALLOWED_ACE_TYPE;
	p[1] = 0;
	*(u16 *)(p + 2) = ace1_sz;
	*(u32 *)(p + 4) = GB_GENERIC_ALL;
	memcpy(p + 8, gb_sid_local_system, sizeof(gb_sid_local_system));

	if (!same_as_sys) {
		p += ace1_sz;
		p[0] = GB_ACCESS_ALLOWED_ACE_TYPE;
		p[1] = 0;
		*(u16 *)(p + 2) = ace2_sz;
		*(u32 *)(p + 4) = GB_GENERIC_ALL;
		memcpy(p + 8, user->bytes, user->len);
	}
	*out_buf = buf;
	*out_len = total;
	return STATUS_SUCCESS;
}

/* ---- Logon sessions ---- */

/*
 * The tokens that one sign-in leads to. An administrator signs in twice, with all rights and without
 * them, and each of the two sessions knows the other one. That is why every copy of a token has another
 * half, and why the pair lasts as long as anybody uses a token of either session.
 */
struct gb_se_logon {
	struct list_head node;
	u64 luid;
	u32 tokens;                /* that belong to it, including the next one */
	struct gb_se_token *token; /* stands for this half of a pair: a copy that nobody else has */
	struct gb_se_logon *half;  /* the other one, or NULL */
};

static LIST_HEAD(gb_se_logons);
static DEFINE_SPINLOCK(gb_se_logon_lock);

static NTSTATUS gb_se_join_logon(struct gb_se_token *tok, u64 luid)
{
	struct gb_se_logon *fresh = kzalloc(sizeof(*fresh), GFP_KERNEL), *s;
	unsigned long flags;

	if (!fresh)
		return STATUS_NO_MEMORY;
	fresh->luid = luid;
	spin_lock_irqsave(&gb_se_logon_lock, flags);
	list_for_each_entry(s, &gb_se_logons, node)
		if (s->luid == luid)
			break;
	if (list_entry_is_head(s, &gb_se_logons, node)) {
		s = fresh;
		fresh = NULL;
		list_add_tail(&s->node, &gb_se_logons);
	}
	s->tokens++;
	spin_unlock_irqrestore(&gb_se_logon_lock, flags);
	kfree(fresh);
	tok->logon = s;
	tok->auth_id = luid;
	return STATUS_SUCCESS;
}

/* The caller holds the lock and gives up the two references afterwards. */
static void gb_se_part_logons(struct gb_se_logon *s, struct gb_se_token *gone[2])
{
	struct gb_se_logon *half = s->half;

	gone[0] = s->token;
	gone[1] = half->token;
	s->token = half->token = NULL;
	s->half = half->half = NULL;
}

static void gb_se_put_tokens(struct gb_se_token **tokens, u32 count)
{
	while (count--)
		if (tokens[count])
			gb_ob_dereference(tokens[count]);
}

static void gb_se_leave_logon(struct gb_se_token *tok)
{
	struct gb_se_logon *s = tok->logon;
	struct gb_se_token *gone[2] = { };
	unsigned long flags;
	u64 ended = 0;

	if (!s)
		return;
	spin_lock_irqsave(&gb_se_logon_lock, flags);
	s->tokens--;
	/* Only the two that stand for the halves are left. */
	if (s->half && s->tokens == 1 && s->half->tokens == 1)
		gb_se_part_logons(s, gone);
	if (s->tokens) {
		s = NULL;
	} else {
		list_del(&s->node);
		ended = s->luid;
	}
	spin_unlock_irqrestore(&gb_se_logon_lock, flags);
	kfree(s);
	if (ended)
		gb_dos_names_forget(ended);
	gb_se_put_tokens(gone, ARRAY_SIZE(gone));
}

/* The token that stands for the other half, referenced, or NULL */
static struct gb_se_token *gb_se_other_half(const struct gb_se_token *tok)
{
	struct gb_se_token *other = NULL;
	unsigned long flags;

	spin_lock_irqsave(&gb_se_logon_lock, flags);
	if (tok->logon && tok->logon->half) {
		other = tok->logon->half->token;
		gb_ob_reference(other);
	}
	spin_unlock_irqrestore(&gb_se_logon_lock, flags);
	return other;
}

/* TOKEN_ELEVATION_TYPE */
#define GB_ELEVATION_DEFAULT 1U /* no other half */
#define GB_ELEVATION_FULL    2U
#define GB_ELEVATION_LIMITED 3U

static u32 gb_se_elevation_type(const struct gb_se_token *tok)
{
	u32 type = GB_ELEVATION_DEFAULT;
	unsigned long flags;

	spin_lock_irqsave(&gb_se_logon_lock, flags);
	if (tok->logon && tok->logon->half)
		type = READ_ONCE(tok->logon->token->elevated) ? GB_ELEVATION_FULL : GB_ELEVATION_LIMITED;
	spin_unlock_irqrestore(&gb_se_logon_lock, flags);
	return type;
}

/* ---- Token object lifecycle ---- */

static void gb_se_token_delete(PVOID object)
{
	struct gb_se_token *tok = object;
	u32 i;

	for (i = 0; i < tok->lowbox_object_count; i++)
		if (tok->lowbox_objects && tok->lowbox_objects[i])
			gb_ob_unpin_object_handle(tok->lowbox_objects[i]);
	kfree(tok->lowbox_objects);
	gb_se_leave_logon(tok);
	kfree(tok->bno_isolation_prefix);
	kfree(tok->groups);
	kfree(tok->capabilities);
	kfree(tok->restricted_sids);
	kfree(tok->privileges);
	kfree(tok->default_dacl);
	gb_se_attrs_put(tok->attrs);
}

static const struct gb_ob_native_procs gb_se_token_procs = {
	.delete_proc = gb_se_token_delete,
};

static NTSTATUS gb_se_secure_token(struct gb_se_token *tok, struct gb_se_token *creator, const struct gb_se_sid *level, u64 sd_ptr);
static NTSTATUS gb_se_copy_client_token(PETHREAD thread, PVOID *token);
static NTSTATUS gb_se_acl_allow(u8 **acl, u32 *len, const void *sid, u32 sid_len, u32 rights);

static NTSTATUS gb_se_alloc_token(struct gb_se_token **out)
{
	PVOID obj = NULL;
	struct gb_se_token *tok;
	NTSTATUS st;

	st = gb_ob_create_object(gb_se_token_type, NULL, 0, NULL, sizeof(*tok), &obj);
	if (!NT_SUCCESS(st))
		return st;
	tok = obj;
	init_rwsem(&tok->lock);
	tok->token_id = gb_se_alloc_luid();
	tok->modified_id = gb_se_alloc_luid();
	tok->expiration_time = S64_MAX;
	tok->token_type = GB_TOKEN_PRIMARY;
	tok->impersonation_level = GB_SEC_ANONYMOUS;
	tok->elevated = 1;
	tok->mandatory_policy = 1; /* TOKEN_MANDATORY_POLICY_NO_WRITE_UP */
	memcpy(tok->source_name, "*SYSTEM*", 8);
	tok->source_id = 0x3E7ULL;
	*out = tok;
	return STATUS_SUCCESS;
}

/*
 * Whether a group is one that User Account Control takes away from an administrator
 * (Microsoft, "User Account Control architecture").
 */
static bool gb_se_group_elevates(const struct gb_se_sid *sid)
{
	static const u32 builtin[] = { 544, 547, 548, 549, 550, 551, 553, 554, 556, 569 };
	static const u32 domain[] = { 512, 516, 517, 518, 519, 520 };
	const u32 *rids = NULL;
	u32 count = 0, authority, rid, i;

	if (sid->len < 12 || sid->bytes[7] != 5) /* SECURITY_NT_AUTHORITY */
		return false;
	memcpy(&authority, sid->bytes + 8, sizeof(authority));
	memcpy(&rid, sid->bytes + sid->len - sizeof(rid), sizeof(rid));
	if (sid->len == 12)
		return rid == 114; /* a local account that is an administrator */
	if (authority == 32 && sid->len == 16) { /* BUILTIN */
		rids = builtin;
		count = ARRAY_SIZE(builtin);
	} else if (authority == 21) { /* an account domain */
		rids = domain;
		count = ARRAY_SIZE(domain);
	}
	for (i = 0; i < count; i++)
		if (rids[i] == rid)
			return true;
	return false;
}

/* Whether a new token is elevated: it is LocalSystem's, or it has one of these groups or privileges. */
static bool gb_se_grants_elevation(const struct gb_se_token *tok)
{
	/* CreateToken, Tcb, TakeOwnership, LoadDriver, Backup, Restore, Debug, Impersonate, Relabel */
	static const u64 privileges[] = { 2, 7, 9, 10, 17, 18, 20, 29, 32 };
	u32 i, j;

	if (gb_se_sid_equal_raw(&tok->user, gb_sid_local_system, sizeof(gb_sid_local_system)))
		return true;
	for (i = 0; i < tok->group_count; i++) {
		const struct gb_se_group *g = &tok->groups[i];

		if ((g->attributes & GB_SE_GROUP_ENABLED) && !(g->attributes & GB_SE_GROUP_USE_FOR_DENY_ONLY) &&
		    gb_se_group_elevates(&g->sid))
			return true;
	}
	for (i = 0; i < tok->privilege_count; i++)
		for (j = 0; j < ARRAY_SIZE(privileges); j++)
			if (tok->privileges[i].luid == privileges[j])
				return true;
	return false;
}

static void gb_se_derive_integrity(struct gb_se_token *tok)
{
	u32 i;

	for (i = 0; i < tok->group_count; i++) {
		if ((tok->groups[i].attributes & GB_SE_GROUP_INTEGRITY) &&
		    tok->groups[i].sid.len >= 12) {
			tok->integrity = tok->groups[i].sid;
			return;
		}
	}
	if (gb_se_sid_equal_raw(&tok->user, gb_sid_local_system, sizeof(gb_sid_local_system)))
		gb_se_sid_set(&tok->integrity, gb_sid_label_system, sizeof(gb_sid_label_system));
	else
		gb_se_sid_set(&tok->integrity, gb_sid_label_high, sizeof(gb_sid_label_high));
}

/* Who starts Windows as a rule: this user of Linux can start programs as the one who is signed in. Root can, too. */
static unsigned int gb_se_owner;
module_param_named(owner, gb_se_owner, uint, 0644);
MODULE_PARM_DESC(owner, "Number of the Linux user whose programs run as the signed-in user of Windows");

/*
 * LocalSystem, or somebody without an account: for tests, and for programs without a sign-in. Everybody can open the device, so
 * @trusted decides whether this one is an administrator.
 */
static NTSTATUS gb_se_create_builtin_token(bool system, bool trusted, struct gb_se_token **out)
{
	struct gb_se_token *tok = NULL;
	const struct gb_priv_init *pinits;
	u32 pcount, i;
	NTSTATUS st;

	st = gb_se_alloc_token(&tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_join_logon(tok, system ? GB_SYSTEM_LOGON_LUID : GB_DEFAULT_USER_LOGON_LUID);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(tok);
		return st;
	}

	if (system) {
		gb_se_sid_set(&tok->user, gb_sid_local_system, sizeof(gb_sid_local_system));
		gb_se_sid_set(&tok->owner, gb_sid_administrators, sizeof(gb_sid_administrators));
		gb_se_sid_set(&tok->primary_group, gb_sid_local_system,
			      sizeof(gb_sid_local_system));
		tok->session_id = GB_PS_SYSTEM_SESSION;
		pinits = gb_local_system_privs;
		pcount = ARRAY_SIZE(gb_local_system_privs);
	} else {
		gb_se_sid_set(&tok->user, gb_sid_default_user, sizeof(gb_sid_default_user));
		gb_se_sid_set(&tok->owner, gb_sid_default_user, sizeof(gb_sid_default_user));
		gb_se_sid_set(&tok->primary_group, gb_sid_default_user,
			      sizeof(gb_sid_default_user));
		tok->session_id = GB_PS_INTERACTIVE_SESSION;
		pinits = trusted ? gb_admin_privs : gb_user_privs;
		pcount = trusted ? ARRAY_SIZE(gb_admin_privs) : ARRAY_SIZE(gb_user_privs);
	}

	tok->groups = kcalloc(4, sizeof(*tok->groups), GFP_KERNEL);
	tok->privileges = kcalloc(pcount, sizeof(*tok->privileges), GFP_KERNEL);
	if (!tok->groups || !tok->privileges) {
		gb_ob_dereference(tok);
		return STATUS_NO_MEMORY;
	}
	tok->group_count = 4;
	if (trusted) {
		gb_se_sid_set(&tok->groups[0].sid, gb_sid_administrators, sizeof(gb_sid_administrators));
		tok->groups[0].attributes = GB_GROUP_ON | GB_SE_GROUP_OWNER;
	} else {
		gb_se_sid_set(&tok->groups[0].sid, gb_sid_users, sizeof(gb_sid_users));
		tok->groups[0].attributes = GB_GROUP_ON;
	}
	gb_se_sid_set(&tok->groups[1].sid, gb_sid_everyone, sizeof(gb_sid_everyone));
	tok->groups[1].attributes = GB_GROUP_ON;
	gb_se_sid_set(&tok->groups[2].sid, gb_sid_authenticated_users,
		      sizeof(gb_sid_authenticated_users));
	tok->groups[2].attributes = GB_GROUP_ON;
	if (system)
		gb_se_sid_set(&tok->groups[3].sid, gb_sid_label_system,
			      sizeof(gb_sid_label_system));
	else if (trusted)
		gb_se_sid_set(&tok->groups[3].sid, gb_sid_label_high, sizeof(gb_sid_label_high));
	else
		gb_se_sid_set(&tok->groups[3].sid, gb_sid_label_medium, sizeof(gb_sid_label_medium));
	tok->groups[3].attributes = GB_LABEL_ON;

	tok->privilege_count = pcount;
	for (i = 0; i < pcount; i++) {
		tok->privileges[i].luid = pinits[i].luid;
		tok->privileges[i].attributes = pinits[i].attrs;
	}

	gb_se_derive_integrity(tok);
	st = gb_se_build_default_dacl(&tok->user, &tok->default_dacl, &tok->default_dacl_len);
	if (NT_SUCCESS(st))
		st = gb_se_secure_token(tok, tok, NULL, 0);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(tok);
		return st;
	}
	*out = tok;
	return STATUS_SUCCESS;
}

/* The initial NT process is started by the host system administrator.
 * Do not take SIDs, groups or a privilege bitmap from the launcher. Only
 * boot needs SeLoadDriverPrivilege enabled before the first CREATE_SESSION.
 */
NTSTATUS gb_se_bootstrap_system_process(u32 session_id, bool initial)
{
	struct gb_se_token *tok;
	PEPROCESS proc;
	char image[GLASSBONE_MAX_WIN_PATH];
	NTSTATUS st;
	u32 i;

	if (!capable(CAP_SYS_BOOT) || current != current->group_leader ||
		gb_nt_registered_image(current, image, sizeof(image)))
		return STATUS_ACCESS_DENIED;
	if (session_id > GB_PROC_SESSION_MASK || (initial && session_id != GB_PS_SYSTEM_SESSION))
		return STATUS_INVALID_PARAMETER;
	proc = gb_ps_current_process();
	if (!proc)
		return STATUS_INSUFFICIENT_RESOURCES;
	st = gb_se_create_builtin_token(true, true, &tok);
	if (!NT_SUCCESS(st))
		return st;
	tok->session_id = session_id;
	if (initial)
		for (i = 0; i < tok->privilege_count; i++)
			if (tok->privileges[i].luid == 10)
				tok->privileges[i].attributes |= GB_SE_PRIV_ENABLED;
	st = gb_ps_set_primary_token_session(proc, tok, session_id);
	gb_se_dereference_token(tok);
	return st;
}

/* The attributes of a new process' own copy of a token */
static NTSTATUS gb_se_token_enter_process(struct gb_se_token *tok)
{
	static atomic64_t process_nr = ATOMIC64_INIT(0);
	struct gb_se_attrs *attrs;
	NTSTATUS st;

	st = gb_se_attrs_for_process(tok->attrs, (u64)atomic64_inc_return(&process_nr),
				     gb_se_alloc_luid(), &attrs);
	if (!NT_SUCCESS(st))
		return st;
	gb_se_attrs_put(tok->attrs);
	tok->attrs = attrs;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_duplicate_token_obj(struct gb_se_token *src, u32 new_type,
					  u32 new_level, bool effective_only,
					  bool restricting,
					  struct gb_se_token **out)
{
	struct gb_se_token *dst = NULL;
	u32 i, gcount = 0, pcount = 0;
	NTSTATUS st;

	st = gb_se_alloc_token(&dst);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_se_join_logon(dst, src->auth_id);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(dst);
		return st;
	}

	down_read(&src->lock);
	dst->parent_token_id = restricting ? src->token_id : src->parent_token_id;
	dst->origin_luid = src->origin_luid;
	dst->expiration_time = src->expiration_time;
	dst->token_type = new_type;
	dst->impersonation_level = (new_type == GB_TOKEN_IMPERSONATION) ? new_level : 0;
	dst->session_id = src->session_id;
	dst->elevated = src->elevated;
	dst->mandatory_policy = src->mandatory_policy;
	dst->is_restricted = src->is_restricted;
	dst->write_restricted = src->write_restricted;
	dst->sandbox_inert = src->sandbox_inert;
	dst->is_app_container = src->is_app_container;
	dst->is_less_privileged_ac = src->is_less_privileged_ac;
	dst->app_container_number = src->app_container_number;
	dst->ui_access = src->ui_access;
	dst->virtualization_allowed = src->virtualization_allowed;
	dst->virtualization_enabled = src->virtualization_enabled;
	dst->private_namespace = src->private_namespace;
	dst->child_process_flags = src->child_process_flags;
	dst->bno_isolation_enabled = src->bno_isolation_enabled;
	dst->user = src->user;
	dst->user_attributes = src->user_attributes;
	dst->owner = src->owner;
	dst->primary_group = src->primary_group;
	dst->integrity = src->integrity;
	dst->app_container_sid = src->app_container_sid;
	dst->trust_level_sid = src->trust_level_sid;
	memcpy(dst->source_name, src->source_name, sizeof(dst->source_name));
	dst->source_id = src->source_id;
	dst->attrs = gb_se_attrs_get(src->attrs);
	if (src->bno_isolation_prefix && src->bno_isolation_prefix_bytes > 0) {
		dst->bno_isolation_prefix = kmemdup(src->bno_isolation_prefix,
						    src->bno_isolation_prefix_bytes + sizeof(WCHAR),
						    GFP_KERNEL);
		if (!dst->bno_isolation_prefix) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		dst->bno_isolation_prefix_bytes = src->bno_isolation_prefix_bytes;
	}

	if (src->group_count > 0) {
		dst->groups = kcalloc(src->group_count, sizeof(*dst->groups), GFP_KERNEL);
		if (!dst->groups) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		for (i = 0; i < src->group_count; i++) {
			u32 a = src->groups[i].attributes;

			if (effective_only &&
			    !(a & (GB_SE_GROUP_ENABLED | GB_SE_GROUP_USE_FOR_DENY_ONLY |
				   GB_SE_GROUP_INTEGRITY | GB_SE_GROUP_MANDATORY)))
				continue;
			dst->groups[gcount++] = src->groups[i];
		}
		dst->group_count = gcount;
	}

	if (src->privilege_count > 0) {
		dst->privileges = kcalloc(src->privilege_count, sizeof(*dst->privileges),
					  GFP_KERNEL);
		if (!dst->privileges) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		for (i = 0; i < src->privilege_count; i++) {
			if (effective_only && !(src->privileges[i].attributes & GB_SE_PRIV_ENABLED))
				continue;
			dst->privileges[pcount++] = src->privileges[i];
		}
		dst->privilege_count = pcount;
	}

	if (src->capability_count > 0 && src->capabilities) {
		dst->capabilities = kmemdup(src->capabilities,
					    src->capability_count * sizeof(*dst->capabilities),
					    GFP_KERNEL);
		if (!dst->capabilities) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		dst->capability_count = src->capability_count;
	}

	if (src->restricted_sid_count > 0 && src->restricted_sids) {
		dst->restricted_sids = kmemdup(src->restricted_sids,
					       src->restricted_sid_count *
					       sizeof(*dst->restricted_sids),
					       GFP_KERNEL);
		if (!dst->restricted_sids) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		dst->restricted_sid_count = src->restricted_sid_count;
	}

	if (src->lowbox_object_count > 0 && src->lowbox_objects) {
		dst->lowbox_objects = kcalloc(src->lowbox_object_count,
					      sizeof(*dst->lowbox_objects), GFP_KERNEL);
		if (!dst->lowbox_objects) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		for (i = 0; i < src->lowbox_object_count; i++) {
			if (src->lowbox_objects[i]) {
				gb_ob_pin_object_handle(src->lowbox_objects[i]);
				dst->lowbox_objects[i] = src->lowbox_objects[i];
			}
		}
		dst->lowbox_object_count = src->lowbox_object_count;
	}

	if (src->default_dacl && src->default_dacl_len > 0) {
		dst->default_dacl = kmemdup(src->default_dacl, src->default_dacl_len, GFP_KERNEL);
		if (!dst->default_dacl) {
			up_read(&src->lock);
			gb_ob_dereference(dst);
			return STATUS_NO_MEMORY;
		}
		dst->default_dacl_len = src->default_dacl_len;
	}
	up_read(&src->lock);

	/* A program's own token. One that a program makes gets the creator's security instead. */
	st = gb_se_secure_token(dst, dst, NULL, 0);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(dst);
		return st;
	}
	*out = dst;
	return STATUS_SUCCESS;
}

/* ---- Process & thread token reference helpers ---- */

static bool gb_se_is_of_root(PEPROCESS process)
{
	struct task_struct *task = gb_ps_get_task(process);
	bool root = false;

	if (task) {
		rcu_read_lock();
		root = uid_eq(__task_cred(task)->euid, GLOBAL_ROOT_UID);
		rcu_read_unlock();
		put_task_struct(task);
	}
	return root;
}

u32 gb_se_token_session(PVOID token)
{
	return READ_ONCE(((struct gb_se_token *)token)->session_id);
}

PVOID gb_se_reference_primary_token(PEPROCESS process)
{
	PVOID tok;
	struct gb_se_token *fresh = NULL;
	bool is_sys;

	if (!process)
		process = gb_ps_current_process();
	if (!process)
		return NULL;

	tok = gb_ps_get_primary_token(process);
	if (tok)
		return tok;

	is_sys = (process == gb_ps_system_process());
	if (!NT_SUCCESS(gb_se_create_builtin_token(is_sys, is_sys || gb_se_is_of_root(process), &fresh)))
		return NULL;
	fresh->session_id = gb_ps_process_session_id(process);
	if (!gb_ps_install_primary_token_if_null(process, fresh)) {
		gb_ob_dereference(fresh);
		return gb_ps_get_primary_token(process);
	}
	/* Caller keeps fresh's creation reference; process keeps the installed ref. */
	return fresh;
}

NTSTATUS gb_se_set_virtualization(PEPROCESS process, bool on)
{
	struct gb_se_token *tok = gb_se_reference_primary_token(process);

	if (!tok)
		return STATUS_NO_TOKEN;
	down_write(&tok->lock);
	tok->virtualization_enabled = on && tok->virtualization_allowed;
	tok->modified_id = gb_se_alloc_luid();
	up_write(&tok->lock);
	gb_se_dereference_token(tok);
	return STATUS_SUCCESS;
}

PVOID gb_se_reference_impersonation_token(PETHREAD thread, BOOLEAN *copy_on_open,
					  BOOLEAN *effective_only, u32 *level)
{
	if (!thread)
		thread = gb_ps_current_thread();
	if (!thread)
		return NULL;
	return gb_ps_get_impersonation_token(thread, copy_on_open, effective_only, level);
}

void gb_se_dereference_token(PVOID token)
{
	if (token && gb_ob_is_object(token))
		gb_ob_dereference(token);
}

void gb_se_revert_to_self(PETHREAD thread)
{
	if (!thread)
		thread = gb_ps_current_thread();
	if (thread)
		gb_ps_set_impersonation_token(thread, NULL, 0, 0, 0);
}

/* Resolves a token HANDLE (including -4, -5, -6 pseudo handles) into a referenced token. */
static NTSTATUS gb_se_ref_token_handle(HANDLE h, struct gb_se_token **out, ACCESS_MASK *granted)
{
	PVOID tok = NULL;
	NTSTATUS st;

	if (granted)
		*granted = GB_TOKEN_ALL_ACCESS;

	if (h == GB_CURRENT_PROCESS_TOKEN_HANDLE) {
		tok = gb_se_reference_primary_token(gb_ps_current_process());
		if (!tok)
			return STATUS_NO_MEMORY;
		*out = tok;
		return STATUS_SUCCESS;
	}
	if (h == GB_CURRENT_THREAD_TOKEN_HANDLE) {
		u32 level = 0;

		tok = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, &level);
		if (!tok)
			return STATUS_NO_TOKEN;
		if (level == GB_SEC_ANONYMOUS) {
			gb_ob_dereference(tok);
			return STATUS_CANT_OPEN_ANONYMOUS;
		}
		*out = tok;
		return STATUS_SUCCESS;
	}
	if (h == GB_CURRENT_EFFECTIVE_TOKEN_HANDLE) {
		u32 level = 0;

		tok = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, &level);
		if (tok && level == GB_SEC_ANONYMOUS) {
			gb_ob_dereference(tok);
			return STATUS_CANT_OPEN_ANONYMOUS;
		}
		if (!tok)
			tok = gb_se_reference_primary_token(gb_ps_current_process());
		if (!tok)
			return STATUS_NO_MEMORY;
		*out = tok;
		return STATUS_SUCCESS;
	}

	st = gb_ob_reference_by_handle(h, gb_se_token_type, &tok, granted);
	if (!NT_SUCCESS(st))
		return st;
	*out = tok;
	return STATUS_SUCCESS;
}

PVOID gb_se_reference_effective_token(void)
{
	struct gb_se_token *tok;

	return NT_SUCCESS(gb_se_ref_token_handle(GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL)) ? tok : NULL;
}

/* ---- Privilege & SID matching (caller holds read lock on tok->lock) ---- */

static bool gb_se_token_has_priv_locked(const struct gb_se_token *tok, u64 luid)
{
	u32 i;

	for (i = 0; i < tok->privilege_count; i++) {
		if (tok->privileges[i].luid == luid &&
		    (tok->privileges[i].attributes & GB_SE_PRIV_ENABLED))
			return true;
	}
	return false;
}

/* Whether the token has the privilege at all, enabled or not */
static bool gb_se_token_lists_priv_locked(const struct gb_se_token *tok, u64 luid)
{
	u32 i;

	for (i = 0; i < tok->privilege_count; i++)
		if (tok->privileges[i].luid == luid)
			return true;
	return false;
}

/* The user and the groups */
static bool gb_se_matches_user_locked(const struct gb_se_token *tok, const struct gb_se_sid *sid, bool for_deny)
{
	u32 i;

	if (gb_se_sid_equal(&tok->user, sid) && (for_deny || !(tok->user_attributes & GB_SE_GROUP_USE_FOR_DENY_ONLY)))
		return true;
	for (i = 0; i < tok->group_count; i++) {
		u32 a = tok->groups[i].attributes;

		if (for_deny) {
			if (!(a & (GB_SE_GROUP_ENABLED | GB_SE_GROUP_USE_FOR_DENY_ONLY)))
				continue;
		} else {
			if (!(a & GB_SE_GROUP_ENABLED) || (a & GB_SE_GROUP_USE_FOR_DENY_ONLY))
				continue;
		}
		if (gb_se_sid_equal(&tok->groups[i].sid, sid))
			return true;
	}
	return false;
}

/* The app in a container, and what it is allowed to use */
static bool gb_se_matches_app_locked(const struct gb_se_token *tok, const struct gb_se_sid *sid)
{
	u32 i;

	if (!tok->is_app_container)
		return false;
	if (tok->app_container_sid.len >= 8 && gb_se_sid_equal(&tok->app_container_sid, sid))
		return true;
	if (!tok->is_less_privileged_ac && gb_se_sid_equal_raw(sid, gb_sid_all_app_packages, sizeof(gb_sid_all_app_packages)))
		return true;
	if (gb_se_sid_equal_raw(sid, gb_sid_all_restr_app_packages, sizeof(gb_sid_all_restr_app_packages)))
		return true;
	for (i = 0; i < tok->capability_count; i++)
		if ((tok->capabilities[i].attributes & GB_SE_GROUP_ENABLED) && gb_se_sid_equal(&tok->capabilities[i].sid, sid))
			return true;
	return false;
}

static bool gb_se_token_matches_sid_locked(const struct gb_se_token *tok,
					   const struct gb_se_sid *sid, bool for_deny)
{
	return gb_se_matches_user_locked(tok, sid, for_deny) || gb_se_matches_app_locked(tok, sid);
}

/* The second list of SIDs, which has to agree */
static bool gb_se_matches_restricting_locked(const struct gb_se_token *tok, const struct gb_se_sid *sid)
{
	u32 i;

	for (i = 0; i < tok->restricted_sid_count; i++)
		if (gb_se_sid_equal(&tok->restricted_sids[i].sid, sid))
			return true;
	return false;
}

u32 gb_se_map_generic(u32 mask, const struct gb_generic_mapping *map)
{
	if (!map)
		return mask;
	if (mask & GB_GENERIC_READ)
		mask = (mask & ~GB_GENERIC_READ) | map->generic_read;
	if (mask & GB_GENERIC_WRITE)
		mask = (mask & ~GB_GENERIC_WRITE) | map->generic_write;
	if (mask & GB_GENERIC_EXECUTE)
		mask = (mask & ~GB_GENERIC_EXECUTE) | map->generic_execute;
	if (mask & GB_GENERIC_ALL)
		mask = (mask & ~GB_GENERIC_ALL) | map->generic_all;
	return mask;
}

/* ---- [MS-DTYP] 2.4.4.17 Conditional ACE bytecode validator & evaluator ---- */

#define GB_SE_COND_MAX_STEPS     512U
#define GB_SE_COND_MAX_STACK     32U
#define GB_SE_COND_MAX_COMP_ELEM 64U

enum gb_se_cond_result {
	GB_COND_FALSE   = 0,
	GB_COND_TRUE    = 1,
	GB_COND_UNKNOWN = 2,
};

enum gb_se_cond_vkind {
	GB_COND_V_UNKNOWN     = 0,
	GB_COND_V_BOOL        = 1,
	GB_COND_V_INT         = 2,
	GB_COND_V_UNICODE     = 3,
	GB_COND_V_OCTET       = 4,
	GB_COND_V_SID         = 5,
	GB_COND_V_COMPOSITE   = 6,
	GB_COND_V_ABSENT_ATTR = 7,
};

struct gb_se_cond_val {
	u8 kind;
	u8 tri;
	bool attribute; /* not a literal: may stand for a truth value */
	u8 _pad;
	u32 len;
	union {
		s64 num;
		const u8 *ptr;
	};
};

static inline u32 gb_se_le32(const u8 *p)
{
	u32 v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static inline s64 gb_se_le64s(const u8 *p)
{
	s64 v;

	memcpy(&v, p, sizeof(v));
	return v;
}

static inline u16 gb_se_cond_tolower(u16 c)
{
	return (c >= 'A' && c <= 'Z') ? (u16)(c + 32U) : c;
}

/* Parse one literal token inside a composite payload (0x50). */
static bool gb_se_cond_read_lit(const u8 *buf, u32 len, u32 *pos,
				struct gb_se_cond_val *out, bool validate_only)
{
	u8 op;

	if (*pos >= len)
		return false;
	op = buf[(*pos)++];
	memset(out, 0, sizeof(*out));

	switch (op) {
	case 0x01: /* Signed Int8 */
	case 0x02: /* Signed Int16 */
	case 0x03: /* Signed Int32 */
	case 0x04: /* Signed Int64 */ {
		u8 sign, base;

		if (len - *pos < 10U)
			return false;
		sign = buf[*pos + 8U];
		base = buf[*pos + 9U];
		if (sign < 1U || sign > 3U || base < 1U || base > 3U)
			return false;
		out->kind = GB_COND_V_INT;
		out->num = gb_se_le64s(buf + *pos);
		*pos += 10U;
		return true;
	}
	case 0x10: /* Unicode string */ {
		u32 slen;

		if (len - *pos < 4U)
			return false;
		slen = gb_se_le32(buf + *pos);
		*pos += 4U;
		if ((slen & 1U) || slen > len - *pos)
			return false;
		out->kind = GB_COND_V_UNICODE;
		out->ptr = buf + *pos;
		out->len = slen;
		*pos += slen;
		return true;
	}
	case 0x18: /* Octet string */ {
		u32 slen;

		if (len - *pos < 4U)
			return false;
		slen = gb_se_le32(buf + *pos);
		*pos += 4U;
		if (slen > len - *pos)
			return false;
		out->kind = GB_COND_V_OCTET;
		out->ptr = buf + *pos;
		out->len = slen;
		*pos += slen;
		return true;
	}
	case 0x51: /* SID */ {
		u32 slen;
		struct gb_se_sid sid;

		if (len - *pos < 4U)
			return false;
		slen = gb_se_le32(buf + *pos);
		*pos += 4U;
		if (slen < 8U || slen > len - *pos)
			return false;
		if (validate_only &&
		    (!gb_se_sid_from_buf(buf + *pos, slen, &sid) || sid.len != slen))
			return false;
		out->kind = GB_COND_V_SID;
		out->ptr = buf + *pos;
		out->len = slen;
		*pos += slen;
		return true;
	}
	default:
		return false;
	}
}

/* Validate a composite literal payload (0x50) iteratively with bounded depth. */
static bool gb_se_cond_validate_composite(const u8 *buf, u32 len)
{
	struct {
		const u8 *ptr;
		u32 len;
		u32 pos;
	} frames[4];
	u32 sp = 0, steps = 0;

	if (!len)
		return false;
	frames[0].ptr = buf;
	frames[0].len = len;
	frames[0].pos = 0;
	sp = 1;

	while (sp > 0) {
		u32 f = sp - 1U;
		u8 op;

		if (frames[f].pos >= frames[f].len) {
			sp--;
			continue;
		}
		if (++steps > GB_SE_COND_MAX_STEPS)
			return false;
		op = frames[f].ptr[frames[f].pos];
		if (op == 0x50) {
			u32 slen;

			if (sp >= ARRAY_SIZE(frames) || frames[f].len - frames[f].pos < 5U)
				return false;
			slen = gb_se_le32(frames[f].ptr + frames[f].pos + 1U);
			frames[f].pos += 5U;
			if (!slen || slen > frames[f].len - frames[f].pos)
				return false;
			frames[sp].ptr = frames[f].ptr + frames[f].pos;
			frames[sp].len = slen;
			frames[sp].pos = 0;
			frames[f].pos += slen;
			sp++;
		} else {
			struct gb_se_cond_val dummy;

			if (!gb_se_cond_read_lit(frames[f].ptr, frames[f].len,
						 &frames[f].pos, &dummy, true))
				return false;
		}
	}
	return true;
}

/*
 * Validate [MS-DTYP] 2.4.4.17 conditional ACE ApplicationData.
 * Empty ApplicationData is valid and evaluates to TRUE.
 */
static bool gb_se_validate_cond_expr(const u8 *expr, u32 len)
{
	u32 pos = 4U, depth = 0, steps = 0;

	if (len == 0)
		return true;
	if (len < 4U || memcmp(expr, "artx", 4) != 0)
		return false;

	while (pos < len) {
		u8 op = expr[pos];

		if (++steps > GB_SE_COND_MAX_STEPS)
			return false;
		if (op == 0x00) {
			while (pos < len) {
				if (expr[pos++] != 0x00)
					return false;
			}
			break;
		}
		if (op >= 0x01 && op <= 0x04) {
			struct gb_se_cond_val dummy;

			if (depth >= GB_SE_COND_MAX_STACK ||
			    !gb_se_cond_read_lit(expr, len, &pos, &dummy, true))
				return false;
			depth++;
		} else if (op == 0x10 || op == 0x18 || op == 0x51) {
			struct gb_se_cond_val dummy;

			if (depth >= GB_SE_COND_MAX_STACK ||
			    !gb_se_cond_read_lit(expr, len, &pos, &dummy, true))
				return false;
			depth++;
		} else if (op == 0x50) {
			u32 slen;

			pos++;
			if (depth >= GB_SE_COND_MAX_STACK || len - pos < 4U)
				return false;
			slen = gb_se_le32(expr + pos);
			pos += 4U;
			if (!slen || slen > len - pos ||
			    !gb_se_cond_validate_composite(expr + pos, slen))
				return false;
			pos += slen;
			depth++;
		} else if (op >= 0xF8 && op <= 0xFB) {
			u32 slen;

			pos++;
			if (depth >= GB_SE_COND_MAX_STACK || len - pos < 4U)
				return false;
			slen = gb_se_le32(expr + pos);
			pos += 4U;
			if (!slen || (slen & 1U) || slen > len - pos)
				return false;
			pos += slen;
			depth++;
		} else if (op == 0x87 || op == 0x89 || op == 0x8A || op == 0x8B ||
			   op == 0x8C || op == 0x8D || op == 0x90 || op == 0x91 ||
			   op == 0x92 || op == 0x93 || op == 0xA2) {
			pos++;
			if (depth < 1U)
				return false;
		} else if ((op >= 0x80 && op <= 0x86) || op == 0x88 ||
			   op == 0x8E || op == 0x8F || op == 0xA0 || op == 0xA1) {
			pos++;
			if (depth < 2U)
				return false;
			depth--;
		} else {
			return false;
		}
	}
	return depth == 1U;
}

/* An attribute that stands alone (AuthzBasepEvaluateAttribute): is it not 0, or not empty? */
static enum gb_se_cond_result gb_se_cond_truth(const struct gb_se_cond_val *v)
{
	bool yes;

	if (v->kind == GB_COND_V_BOOL)
		return (enum gb_se_cond_result)v->tri;
	if (!v->attribute)
		return GB_COND_UNKNOWN;
	yes = v->kind == GB_COND_V_INT ? v->num != 0 : v->len != 0;
	return yes ? GB_COND_TRUE : GB_COND_FALSE;
}

/*
 * The attributes of the system itself. Windows has one: whether several users can be signed in at
 * a time, which is so on every desktop edition (KUSER_SHARED_DATA.SharedDataFlags).
 */
#define GB_KUSD_SHARED_FLAGS      0x2F0U
#define GB_KUSD_MULTI_SESSION_SKU BIT(8)

static bool gb_se_system_attribute(const u8 *name, u32 bytes, struct gb_se_cond_val *out)
{
	static const char multi_session[] = "win://ismultisessionsku";
	u32 i;

	if (bytes != 2U * (sizeof(multi_session) - 1U))
		return false;
	for (i = 0; multi_session[i]; i++) {
		u16 c;

		memcpy(&c, name + 2U * i, sizeof(c));
		if (gb_se_cond_tolower(c) != (u16)multi_session[i])
			return false;
	}
	out->kind = GB_COND_V_INT;
	out->num = !!(gb_kuser_read_u32(GB_KUSD_SHARED_FLAGS) & GB_KUSD_MULTI_SESSION_SKU);
	return true;
}

static enum gb_se_cond_result gb_se_cond_cmp_scalar(u8 op,
						    const struct gb_se_cond_val *lhs,
						    const struct gb_se_cond_val *rhs)
{
	int cmp;

	if (lhs->kind == GB_COND_V_UNKNOWN || rhs->kind == GB_COND_V_UNKNOWN ||
	    lhs->kind == GB_COND_V_ABSENT_ATTR || rhs->kind == GB_COND_V_ABSENT_ATTR)
		return GB_COND_UNKNOWN;
	if (lhs->kind != rhs->kind)
		return GB_COND_UNKNOWN;

	switch (lhs->kind) {
	case GB_COND_V_INT:
		cmp = (lhs->num < rhs->num) ? -1 : (lhs->num > rhs->num) ? 1 : 0;
		break;
	case GB_COND_V_UNICODE: {
		u32 n1 = lhs->len / 2U, n2 = rhs->len / 2U;
		u32 n = min_t(u32, n1, n2), i;

		cmp = 0;
		for (i = 0; i < n; i++) {
			u16 c1, c2;

			memcpy(&c1, lhs->ptr + i * 2U, 2);
			memcpy(&c2, rhs->ptr + i * 2U, 2);
			c1 = gb_se_cond_tolower(c1);
			c2 = gb_se_cond_tolower(c2);
			if (c1 != c2) {
				cmp = (c1 < c2) ? -1 : 1;
				break;
			}
		}
		if (!cmp && n1 != n2)
			cmp = (n1 < n2) ? -1 : 1;
		break;
	}
	case GB_COND_V_OCTET:
	case GB_COND_V_SID:
		if (op != 0x80 && op != 0x81)
			return GB_COND_UNKNOWN;
		cmp = (lhs->len == rhs->len && !memcmp(lhs->ptr, rhs->ptr, lhs->len)) ? 0 : 1;
		break;
	default:
		return GB_COND_UNKNOWN;
	}

	switch (op) {
	case 0x80: /* == */ return cmp == 0 ? GB_COND_TRUE : GB_COND_FALSE;
	case 0x81: /* != */ return cmp != 0 ? GB_COND_TRUE : GB_COND_FALSE;
	case 0x82: /* <  */ return cmp < 0 ? GB_COND_TRUE : GB_COND_FALSE;
	case 0x83: /* <= */ return cmp <= 0 ? GB_COND_TRUE : GB_COND_FALSE;
	case 0x84: /* >  */ return cmp > 0 ? GB_COND_TRUE : GB_COND_FALSE;
	case 0x85: /* >= */ return cmp >= 0 ? GB_COND_TRUE : GB_COND_FALSE;
	default:
		return GB_COND_UNKNOWN;
	}
}

/* Checks whether `needle` matches any element of scalar-or-composite `haystack`. */
static enum gb_se_cond_result gb_se_cond_in_set(const struct gb_se_cond_val *haystack,
						const struct gb_se_cond_val *needle)
{
	u32 pos = 0, elems = 0;

	if (haystack->kind != GB_COND_V_COMPOSITE)
		return gb_se_cond_cmp_scalar(0x80, haystack, needle);

	while (pos < haystack->len) {
		struct gb_se_cond_val item;
		enum gb_se_cond_result r;

		if (++elems > GB_SE_COND_MAX_COMP_ELEM ||
		    !gb_se_cond_read_lit(haystack->ptr, haystack->len, &pos, &item, false))
			return GB_COND_UNKNOWN;
		r = gb_se_cond_cmp_scalar(0x80, &item, needle);
		if (r == GB_COND_UNKNOWN)
			return GB_COND_UNKNOWN;
		if (r == GB_COND_TRUE)
			return GB_COND_TRUE;
	}
	return GB_COND_FALSE;
}

static enum gb_se_cond_result gb_se_cond_eval_set_op(u8 op,
						     const struct gb_se_cond_val *lhs,
						     const struct gb_se_cond_val *rhs)
{
	bool is_contains = (op == 0x86 || op == 0x8E);
	bool negate = (op == 0x8E || op == 0x8F);
	enum gb_se_cond_result res;

	if (lhs->kind == GB_COND_V_UNKNOWN || rhs->kind == GB_COND_V_UNKNOWN ||
	    lhs->kind == GB_COND_V_ABSENT_ATTR || rhs->kind == GB_COND_V_ABSENT_ATTR)
		return GB_COND_UNKNOWN;

	if (is_contains) {
		/* Contains: every element of RHS must appear in LHS. */
		if (rhs->kind != GB_COND_V_COMPOSITE) {
			res = gb_se_cond_in_set(lhs, rhs);
		} else {
			u32 pos = 0, elems = 0;

			res = GB_COND_TRUE;
			while (pos < rhs->len) {
				struct gb_se_cond_val item;
				enum gb_se_cond_result r;

				if (++elems > GB_SE_COND_MAX_COMP_ELEM ||
				    !gb_se_cond_read_lit(rhs->ptr, rhs->len, &pos, &item, false))
					return GB_COND_UNKNOWN;
				r = gb_se_cond_in_set(lhs, &item);
				if (r == GB_COND_UNKNOWN)
					return GB_COND_UNKNOWN;
				if (r == GB_COND_FALSE) {
					res = GB_COND_FALSE;
					break;
				}
			}
		}
	} else {
		/* Any_of: at least one element of LHS must appear in RHS. */
		if (lhs->kind != GB_COND_V_COMPOSITE) {
			res = gb_se_cond_in_set(rhs, lhs);
		} else {
			u32 pos = 0, elems = 0;

			res = GB_COND_FALSE;
			while (pos < lhs->len) {
				struct gb_se_cond_val item;
				enum gb_se_cond_result r;

				if (++elems > GB_SE_COND_MAX_COMP_ELEM ||
				    !gb_se_cond_read_lit(lhs->ptr, lhs->len, &pos, &item, false))
					return GB_COND_UNKNOWN;
				r = gb_se_cond_in_set(rhs, &item);
				if (r == GB_COND_UNKNOWN)
					return GB_COND_UNKNOWN;
				if (r == GB_COND_TRUE) {
					res = GB_COND_TRUE;
					break;
				}
			}
		}
	}

	if (res == GB_COND_UNKNOWN)
		return GB_COND_UNKNOWN;
	if (negate)
		return res == GB_COND_TRUE ? GB_COND_FALSE : GB_COND_TRUE;
	return res;
}

static enum gb_se_cond_result gb_se_cond_eval_member_locked(const struct gb_se_token *tok,
							    u8 op,
							    const struct gb_se_cond_val *arg)
{
	bool is_device = (op == 0x8A || op == 0x8C || op == 0x91 || op == 0x93);
	bool is_any = (op == 0x8B || op == 0x8C || op == 0x92 || op == 0x93);
	bool negate = (op == 0x90 || op == 0x91 || op == 0x92 || op == 0x93);
	bool matched_all = true, matched_any = false;
	u32 count = 0;

	if (arg->kind == GB_COND_V_SID) {
		struct gb_se_sid sid;
		bool m;

		if (!gb_se_sid_from_buf(arg->ptr, arg->len, &sid) || sid.len != arg->len)
			return GB_COND_UNKNOWN;
		m = !is_device && gb_se_token_matches_sid_locked(tok, &sid, false);
		matched_all = m;
		matched_any = m;
		count = 1U;
	} else if (arg->kind == GB_COND_V_COMPOSITE) {
		u32 pos = 0;

		while (pos < arg->len) {
			struct gb_se_cond_val item;
			struct gb_se_sid sid;
			bool m;

			if (++count > GB_SE_COND_MAX_COMP_ELEM ||
			    !gb_se_cond_read_lit(arg->ptr, arg->len, &pos, &item, false) ||
			    item.kind != GB_COND_V_SID ||
			    !gb_se_sid_from_buf(item.ptr, item.len, &sid) ||
			    sid.len != item.len)
				return GB_COND_UNKNOWN;
			m = !is_device && gb_se_token_matches_sid_locked(tok, &sid, false);
			if (m)
				matched_any = true;
			else
				matched_all = false;
		}
	} else {
		return GB_COND_UNKNOWN;
	}

	if (!count)
		return GB_COND_UNKNOWN;
	{
		bool res = is_any ? matched_any : matched_all;

		if (negate)
			res = !res;
		return res ? GB_COND_TRUE : GB_COND_FALSE;
	}
}

/*
 * Evaluate [MS-DTYP] 2.4.4.17 conditional ACE bytecode with 3-valued logic.
 * Caller holds down_read(&tok->lock).
 */
static enum gb_se_cond_result gb_se_eval_cond_expr_locked(const struct gb_se_token *tok,
							  const u8 *expr, u32 len)
{
	struct gb_se_cond_val stack[GB_SE_COND_MAX_STACK];
	u32 pos = 4U, sp = 0, steps = 0;

	if (len == 0)
		return GB_COND_TRUE;
	if (len < 4U || memcmp(expr, "artx", 4) != 0)
		return GB_COND_UNKNOWN;

	while (pos < len) {
		u8 op = expr[pos];

		if (++steps > GB_SE_COND_MAX_STEPS)
			return GB_COND_UNKNOWN;
		if (op == 0x00) {
			while (pos < len) {
				if (expr[pos++] != 0x00)
					return GB_COND_UNKNOWN;
			}
			break;
		}
		if ((op >= 0x01 && op <= 0x04) || op == 0x10 || op == 0x18 || op == 0x51) {
			if (sp >= GB_SE_COND_MAX_STACK ||
			    !gb_se_cond_read_lit(expr, len, &pos, &stack[sp], false))
				return GB_COND_UNKNOWN;
			sp++;
		} else if (op == 0x50) {
			u32 slen;

			pos++;
			if (sp >= GB_SE_COND_MAX_STACK || len - pos < 4U)
				return GB_COND_UNKNOWN;
			slen = gb_se_le32(expr + pos);
			pos += 4U;
			if (!slen || slen > len - pos)
				return GB_COND_UNKNOWN;
			memset(&stack[sp], 0, sizeof(stack[sp]));
			stack[sp].kind = GB_COND_V_COMPOSITE;
			stack[sp].ptr = expr + pos;
			stack[sp].len = slen;
			pos += slen;
			sp++;
		} else if (op >= 0xF8 && op <= 0xFB) {
			u32 slen, value_len, values;
			const u8 *name_ptr, *value;
			bool is_pkg = false;

			pos++;
			if (sp >= GB_SE_COND_MAX_STACK || len - pos < 4U)
				return GB_COND_UNKNOWN;
			slen = gb_se_le32(expr + pos);
			pos += 4U;
			if (!slen || (slen & 1U) || slen > len - pos)
				return GB_COND_UNKNOWN;
			name_ptr = expr + pos;
			pos += slen;
			/*
			 * A token's own security attributes come first. AppContainer tokens
			 * carry WIN://PKG; desktop/service tokens do not.
			 * Other unpopulated claims evaluate as absent attributes so Exists -> FALSE,
			 * Not_Exists -> TRUE ([MS-DTYP] 2.4.4.17.7), while comparisons remain UNKNOWN.
			 */
			if (tok->is_app_container && (op == 0xF8 || op == 0xF9) && slen == 18U) {
				static const char win_pkg[] = "win://pkg";
				u32 k;

				is_pkg = true;
				for (k = 0; k < 9U; k++) {
					u16 wc;

					memcpy(&wc, name_ptr + k * 2U, sizeof(wc));
					if (gb_se_cond_tolower(wc) != (u16)win_pkg[k]) {
						is_pkg = false;
						break;
					}
				}
			}
			memset(&stack[sp], 0, sizeof(stack[sp]));
			if (op == 0xF8 && gb_se_attrs_literals(tok->attrs, name_ptr, slen, &value,
							       &value_len, &values)) {
				u32 at = 0;

				if (values == 1U) {
					(void)gb_se_cond_read_lit(value, value_len, &at,
								  &stack[sp], false);
				} else {
					stack[sp].kind = GB_COND_V_COMPOSITE;
					stack[sp].ptr = value;
					stack[sp].len = value_len;
				}
			} else if (is_pkg) {
				stack[sp].kind = GB_COND_V_INT;
				stack[sp].num = 1;
			} else if (op != 0xF8 ||
				   !gb_se_system_attribute(name_ptr, slen, &stack[sp])) {
				stack[sp].kind = GB_COND_V_ABSENT_ATTR;
			}
			stack[sp].attribute = stack[sp].kind != GB_COND_V_ABSENT_ATTR;
			sp++;
		} else if (op == 0x87 || op == 0x8D) { /* Exists / Not_Exists */
			u8 k;
			enum gb_se_cond_result r;

			pos++;
			if (sp < 1U)
				return GB_COND_UNKNOWN;
			k = stack[sp - 1U].kind;
			if (k == GB_COND_V_ABSENT_ATTR)
				r = (op == 0x87) ? GB_COND_FALSE : GB_COND_TRUE;
			else if (k == GB_COND_V_UNKNOWN || k == GB_COND_V_BOOL)
				r = GB_COND_UNKNOWN;
			else
				r = (op == 0x87) ? GB_COND_TRUE : GB_COND_FALSE;
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else if (op == 0x89 || op == 0x8A || op == 0x8B || op == 0x8C ||
			   op == 0x90 || op == 0x91 || op == 0x92 || op == 0x93) {
			enum gb_se_cond_result r;

			pos++;
			if (sp < 1U)
				return GB_COND_UNKNOWN;
			r = gb_se_cond_eval_member_locked(tok, op, &stack[sp - 1U]);
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else if (op >= 0x80 && op <= 0x85) {
			enum gb_se_cond_result r;

			pos++;
			if (sp < 2U)
				return GB_COND_UNKNOWN;
			r = gb_se_cond_cmp_scalar(op, &stack[sp - 2U], &stack[sp - 1U]);
			sp--;
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else if (op == 0x86 || op == 0x88 || op == 0x8E || op == 0x8F) {
			enum gb_se_cond_result r;

			pos++;
			if (sp < 2U)
				return GB_COND_UNKNOWN;
			r = gb_se_cond_eval_set_op(op, &stack[sp - 2U], &stack[sp - 1U]);
			sp--;
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else if (op == 0xA0 || op == 0xA1) { /* && / || (Kleene 3-valued logic) */
			enum gb_se_cond_result a, b, r;

			pos++;
			if (sp < 2U)
				return GB_COND_UNKNOWN;
			a = gb_se_cond_truth(&stack[sp - 2U]);
			b = gb_se_cond_truth(&stack[sp - 1U]);
			if (op == 0xA0) {
				if (a == GB_COND_FALSE || b == GB_COND_FALSE)
					r = GB_COND_FALSE;
				else if (a == GB_COND_TRUE && b == GB_COND_TRUE)
					r = GB_COND_TRUE;
				else
					r = GB_COND_UNKNOWN;
			} else {
				if (a == GB_COND_TRUE || b == GB_COND_TRUE)
					r = GB_COND_TRUE;
				else if (a == GB_COND_FALSE && b == GB_COND_FALSE)
					r = GB_COND_FALSE;
				else
					r = GB_COND_UNKNOWN;
			}
			sp--;
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else if (op == 0xA2) { /* ! */
			enum gb_se_cond_result a, r;

			pos++;
			if (sp < 1U)
				return GB_COND_UNKNOWN;
			a = gb_se_cond_truth(&stack[sp - 1U]);
			r = (a == GB_COND_TRUE) ? GB_COND_FALSE :
			    (a == GB_COND_FALSE) ? GB_COND_TRUE : GB_COND_UNKNOWN;
			stack[sp - 1U].kind = GB_COND_V_BOOL;
			stack[sp - 1U].tri = (u8)r;
		} else {
			return GB_COND_UNKNOWN;
		}
	}

	return sp == 1U ? gb_se_cond_truth(&stack[0]) : GB_COND_UNKNOWN;
}

/* ---- Who may do what ---- */

#define GB_SE_LEVEL_MEDIUM 0x2000U

/* An object's security, as the decision needs it */
struct gb_se_rules {
	const u8 *dacl; /* NULL: everybody may do everything */
	u32 dacl_len;
	const struct gb_se_sid *owner, *self; /* or NULL */
	u32 level, policy; /* of its label */
};

/* Whose rights are looked for in the list. All of them have to agree. */
enum gb_se_side {
	GB_SE_SIDE_USER,
	GB_SE_SIDE_RESTRICTING,
	GB_SE_SIDE_APP,
};

/* What the entries of the list give to one side */
static u32 gb_se_walk_locked(struct gb_se_token *tok, const struct gb_se_rules *rules, enum gb_se_side side, const struct gb_generic_mapping *map)
{
	const ACL *acl = (const ACL *)rules->dacl;
	u32 granted = 0, denied = 0, off = sizeof(ACL);
	u16 idx;

	if (!acl)
		return side == GB_SE_SIDE_APP ? 0 : ~0U; /* An app needs to be mentioned. */
	for (idx = 0; idx < acl->AceCount && off + sizeof(ACE_HEADER) <= rules->dacl_len; idx++) {
		const u8 *entry = rules->dacl + off;
		const ACE_HEADER *ah = (const ACE_HEADER *)entry;
		const u32 size = ah->AceSize, type = ah->AceType;
		const bool of_object = type == GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE || type == GB_ACCESS_DENIED_OBJECT_ACE_TYPE ||
				       type == GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE || type == GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE;
		const bool conditional = type == GB_ACCESS_ALLOWED_CALLBACK_ACE_TYPE || type == GB_ACCESS_DENIED_CALLBACK_ACE_TYPE ||
					 type == GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE || type == GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE;
		const bool deny = type == GB_ACCESS_DENIED_ACE_TYPE || type == GB_ACCESS_DENIED_OBJECT_ACE_TYPE ||
				  type == GB_ACCESS_DENIED_CALLBACK_ACE_TYPE || type == GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE;
		u32 mask, sid_off = 8;
		struct gb_se_sid sid;
		bool meant;

		if (size < 8 || off + size > rules->dacl_len)
			break;
		off += size;
		if ((ah->AceFlags & GB_INHERIT_ONLY_ACE) ||
		    (!deny && type != GB_ACCESS_ALLOWED_ACE_TYPE && type != GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE &&
		     type != GB_ACCESS_ALLOWED_CALLBACK_ACE_TYPE && type != GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE))
			continue;
		if (of_object) {
			u32 flags;

			if (size < 12)
				continue;
			memcpy(&flags, entry + 8, sizeof(flags));
			sid_off = 12 + (flags & 1 ? 16 : 0) + (flags & 2 ? 16 : 0);
		}
		if (sid_off >= size || !gb_se_sid_from_buf(entry + sid_off, size - sid_off, &sid))
			continue;
		memcpy(&mask, entry + 4, sizeof(mask));
		mask = gb_se_map_generic(mask, map);

		if (side == GB_SE_SIDE_APP) {
			/* An entry that forbids something to the app itself does not count. */
			meant = !deny && gb_se_matches_app_locked(tok, &sid);
		} else if (side == GB_SE_SIDE_RESTRICTING) {
			meant = gb_se_matches_restricting_locked(tok, &sid);
		} else {
			if (rules->self && rules->self->len >= 8 && gb_se_sid_equal_raw(&sid, gb_sid_principal_self, sizeof(gb_sid_principal_self)))
				sid = *rules->self;
			meant = gb_se_matches_user_locked(tok, &sid, deny);
		}
		if (meant && conditional) {
			const u32 at = sid_off + sid.len;
			const enum gb_se_cond_result holds = gb_se_eval_cond_expr_locked(tok, entry + at, size - at);

			meant = deny ? holds != GB_COND_FALSE : holds == GB_COND_TRUE;
		}
		if (!meant)
			continue;
		if (deny)
			denied |= mask & ~granted;
		else
			granted |= mask & ~denied;
	}
	return granted;
}

/* What the label of an object leaves to those with less integrity. Writing is never among it. */
static u32 gb_se_below_label(u32 policy, const struct gb_generic_mapping *map)
{
	u32 left = 0;

	if (!(policy & GB_LABEL_NO_EXECUTE_UP))
		left |= map->generic_execute;
	if (policy & GB_LABEL_NO_READ_UP)
		left &= ~map->generic_read; /* also what both have in common */
	else
		left |= map->generic_read;
	return left;
}

static u32 gb_se_level_locked(const struct gb_se_token *tok)
{
	u32 level = GB_SE_LEVEL_MEDIUM;

	if (tok->integrity.len == 12 && !memcmp(tok->integrity.bytes, gb_sid_label_medium, 8))
		memcpy(&level, tok->integrity.bytes + 8, sizeof(level));
	/* What an app may do is said by the entries for apps. Only objects with more than medium are out of its reach. */
	return tok->is_app_container ? max(level, GB_SE_LEVEL_MEDIUM) : level;
}

/* Everything that the token may do with the object */
static u32 gb_se_rights_locked(struct gb_se_token *tok, const struct gb_se_rules *rules, const struct gb_generic_mapping *map)
{
	u32 can = gb_se_walk_locked(tok, rules, GB_SE_SIDE_USER, map);

	/* The owner may always read the security and change who may do what. */
	if (rules->owner && rules->owner->len >= 8 && gb_se_matches_user_locked(tok, rules->owner, false) &&
	    (!tok->restricted_sid_count || gb_se_matches_restricting_locked(tok, rules->owner)))
		can |= GB_READ_CONTROL | GB_WRITE_DAC;
	if (gb_se_token_has_priv_locked(tok, GB_SE_TAKE_OWNERSHIP_PRIVILEGE))
		can |= GB_WRITE_OWNER;
	if (tok->restricted_sid_count) {
		const u32 agreed = gb_se_walk_locked(tok, rules, GB_SE_SIDE_RESTRICTING, map);
		u32 free = 0;

		if (tok->write_restricted && map) /* The second list is asked only about changes. */
			free = ~((map->generic_write | GB_DELETE | GB_WRITE_DAC | GB_WRITE_OWNER) & ~(map->generic_read | map->generic_execute));
		can &= agreed | free;
	}
	if (tok->is_app_container)
		can &= gb_se_walk_locked(tok, rules, GB_SE_SIDE_APP, map);
	if (map && gb_se_level_locked(tok) < rules->level)
		can &= gb_se_below_label(rules->policy, map);
	return can;
}

static void gb_se_decide(struct gb_se_token *tok, const struct gb_se_rules *rules, u32 wish, const struct gb_generic_mapping *map, u32 *granted,
			 NTSTATUS *status)
{
	const u32 desired = gb_se_map_generic(wish, map), all = map ? map->generic_all : 0x001F0FFFU;
	const bool as_much = desired & GB_MAXIMUM_ALLOWED;
	const u32 explicit = desired & ~GB_MAXIMUM_ALLOWED;
	u32 can;

	*granted = 0;
	*status = STATUS_SUCCESS;
	down_read(&tok->lock);
	if ((explicit & GB_ACCESS_SYSTEM_SECURITY) && !gb_se_token_has_priv_locked(tok, GB_SE_SECURITY_PRIVILEGE))
		*status = STATUS_PRIVILEGE_NOT_HELD;
	/* An object without any security is open for all. */
	can = rules ? gb_se_rights_locked(tok, rules, map) : ~0U;
	up_read(&tok->lock);
	if (!NT_SUCCESS(*status))
		return;
	/* That right comes from the privilege alone. */
	can = (can & ~GB_ACCESS_SYSTEM_SECURITY) | (explicit & GB_ACCESS_SYSTEM_SECURITY);
	*granted = explicit;
	if (as_much)
		*granted |= rules && rules->dacl ? can : can & all;
	if ((explicit & ~can) || !*granted) { /* Who asks for nothing gets a no, too. */
		*granted = 0;
		*status = STATUS_ACCESS_DENIED;
	}
}

/* Copies owner SID and DACL bytes out of a user-mode SECURITY_DESCRIPTOR (self-relative or abs). */
static NTSTATUS gb_se_capture_sd_fields(u64 sd_ptr, bool *dacl_present_out,
					u8 **dacl_out, u32 *dacl_len_out,
					struct gb_se_sid *owner_out, bool *has_owner_out,
					u64 *state_sacl)
{
	struct gb_sd_relative_u rel;
	SECURITY_DESCRIPTOR abs_sd;
	u64 owner_ptr = 0, group_ptr = 0, dacl_ptr = 0;
	bool state_sd = state_sacl != NULL;
	NTSTATUS st;

	*dacl_present_out = false;
	*dacl_out = NULL;
	*dacl_len_out = 0;
	*has_owner_out = false;
	if (!sd_ptr)
		return STATUS_SUCCESS;

	if (copy_from_user(&rel, (const void __user *)(uintptr_t)sd_ptr, sizeof(rel)))
		return STATUS_ACCESS_VIOLATION;
	if (rel.revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_REVISION_MISMATCH;
	if (rel.control & SE_SELF_RELATIVE) {
		if (state_sd && ((rel.owner && rel.owner < sizeof(rel)) ||
				 (rel.group && rel.group < sizeof(rel)) ||
				 (rel.sacl && rel.sacl < sizeof(rel)) ||
				 (rel.dacl && rel.dacl < sizeof(rel))))
			return STATUS_INVALID_PARAMETER;
		if (state_sd && rel.sacl)
			*state_sacl = sd_ptr + rel.sacl;
		if (rel.owner)
			owner_ptr = sd_ptr + rel.owner;
		if (rel.group)
			group_ptr = sd_ptr + rel.group;
		if ((rel.control & SE_DACL_PRESENT) && rel.dacl)
			dacl_ptr = sd_ptr + rel.dacl;
	} else {
		if (copy_from_user(&abs_sd, (const void __user *)(uintptr_t)sd_ptr, sizeof(abs_sd)))
			return STATUS_ACCESS_VIOLATION;
		if (state_sd && (abs_sd.Revision != rel.revision || abs_sd.Control != rel.control))
			return STATUS_INVALID_PARAMETER;
		owner_ptr = (u64)(uintptr_t)abs_sd.Owner;
		group_ptr = (u64)(uintptr_t)abs_sd.Group;
		if (state_sd)
			*state_sacl = (u64)(uintptr_t)abs_sd.Sacl;
		if (rel.control & SE_DACL_PRESENT)
			dacl_ptr = (u64)(uintptr_t)abs_sd.Dacl;
	}

	if (state_sd && !!(rel.control & 0x10) != !!*state_sacl) /* SE_SACL_PRESENT */
		return STATUS_NOT_SUPPORTED;
	if (state_sd && ((owner_ptr | group_ptr | dacl_ptr | *state_sacl) & 3))
		return STATUS_DATATYPE_MISALIGNMENT;
	if (state_sd && group_ptr) {
		struct gb_se_sid group;

		st = gb_se_copy_sid_from_user(group_ptr, &group);
		if (!NT_SUCCESS(st))
			return st;
	}
	*dacl_present_out = (rel.control & SE_DACL_PRESENT) != 0;
	if (owner_ptr) {
		st = gb_se_copy_sid_from_user(owner_ptr, owner_out);
		if (!NT_SUCCESS(st))
			return st;
		*has_owner_out = true;
	}
	if (dacl_ptr) {
		st = gb_se_copy_acl_from_user(dacl_ptr, dacl_out, dacl_len_out);
		if (!NT_SUCCESS(st))
			return st;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_copy_sd_from_user(u64 sd_ptr, bool *present, u8 **dacl, u32 *len,
					struct gb_se_sid *owner, bool *has_owner)
{
	return gb_se_capture_sd_fields(sd_ptr, present, dacl, len, owner, has_owner, NULL);
}

struct gb_se_captured_sd {
	struct gb_se_sid owner;
	bool has_owner, present;
	u8 *dacl;
	u32 len;
	u32 integrity, policy;
};

void gb_se_release_state_sd(struct gb_se_captured_sd *sd)
{
	if (sd) {
		kfree_sensitive(sd->dacl);
		kfree_sensitive(sd);
	}
}

/*
 * RtlValidAcl's rules, as measured on Windows 11: revision 2 to 4, every entry inside the list and
 * a multiple of four bytes long, the SID inside its entry. Room behind the entries, spare bytes in
 * an entry and entries that do not take part in an access check are fine. Forms whose meaning
 * would be lost are refused: object entries, and conditions that cannot be evaluated.
 * Evaluate only the captured copy.
 */
static NTSTATUS gb_se_validate_state_acl(const struct gb_se_captured_sd *sd)
{
	const ACL *acl = (const ACL *)sd->dacl;
	const u32 sid_off = sizeof(ACE_HEADER) + sizeof(ACCESS_MASK);
	u32 off = sizeof(*acl), i;

	if (!acl)
		return STATUS_SUCCESS; /* An explicit NULL or absent DACL grants access. */
	if (acl->AclSize != sd->len || acl->AclRevision < ACL_REVISION || acl->AclRevision > 4)
		return STATUS_INVALID_ACL;
	for (i = 0; i < acl->AceCount; i++) {
		const ACE_HEADER *ah = (const ACE_HEADER *)(sd->dacl + off);
		struct gb_se_sid sid;

		if (sd->len - off < sizeof(*ah) || ah->AceSize < sizeof(*ah) ||
		    (ah->AceSize & 3) || ah->AceSize > sd->len - off)
			return STATUS_INVALID_ACL;
		switch (ah->AceType) {
		case GB_ACCESS_ALLOWED_ACE_TYPE:
		case GB_ACCESS_DENIED_ACE_TYPE:
		case GB_SYSTEM_AUDIT_ACE_TYPE:
		case GB_SYSTEM_ALARM_ACE_TYPE:
			if (ah->AceSize <= sid_off ||
			    !gb_se_sid_from_buf(sd->dacl + off + sid_off, ah->AceSize - sid_off,
						&sid))
				return STATUS_INVALID_ACL;
			break;
		case GB_ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
		case GB_ACCESS_DENIED_CALLBACK_ACE_TYPE:
			if (ah->AceSize <= sid_off ||
			    !gb_se_sid_from_buf(sd->dacl + off + sid_off, ah->AceSize - sid_off,
						&sid) ||
			    !gb_se_validate_cond_expr(sd->dacl + off + sid_off + sid.len,
						      ah->AceSize - sid_off - sid.len))
				return STATUS_INVALID_ACL;
			break;
		case GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE:
		case GB_ACCESS_DENIED_OBJECT_ACE_TYPE:
		case GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
		case GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
			return STATUS_NOT_SUPPORTED;
		default:
			break;
		}
		off += ah->AceSize;
	}
	return STATUS_SUCCESS;
}

/* The level of an object is in the first label of its list. What else is there, such as audits, is for others.
 * https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-system_mandatory_label_ace
 * https://learn.microsoft.com/windows/win32/secauthz/mandatory-integrity-control */
static NTSTATUS gb_se_read_label(const u8 *data, size_t size, u32 *level, u32 *policy)
{
	const ACL *acl = (const ACL *)data;
	u32 off = sizeof(*acl);
	u16 i;

	if (size < sizeof(*acl) || acl->AclSize > size || acl->AclSize < sizeof(*acl) ||
	    acl->AclRevision < ACL_REVISION || acl->AclRevision > 4)
		return STATUS_INVALID_ACL;
	for (i = 0; i < acl->AceCount; i++) {
		const ACCESS_ALLOWED_ACE *ace = (const ACCESS_ALLOWED_ACE *)(data + off);
		const u8 *sid = data + off + 8;

		if (off + sizeof(ace->Header) > acl->AclSize || ace->Header.AceSize < sizeof(ace->Header) ||
		    ace->Header.AceSize > acl->AclSize - off)
			return STATUS_INVALID_ACL;
		off += ace->Header.AceSize;
		if (ace->Header.AceType != GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE || (ace->Header.AceFlags & GB_INHERIT_ONLY_ACE))
			continue;
		if (ace->Header.AceSize < GB_LABEL_ACE_LEN)
			return STATUS_INVALID_ACL;
		if (memcmp(sid, gb_sid_label_medium, 8)) /* no level: Windows takes the list all the same */
			continue;
		memcpy(level, sid + 8, sizeof(*level));
		*policy = ace->Mask;
		break;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_state_label(struct gb_se_captured_sd *sd, const u8 *data, size_t size)
{
	return gb_se_read_label(data, size, &sd->integrity, &sd->policy);
}

/* The label in the descriptor of a program: medium when it has none that can be read */
static void gb_se_label_from_user(u64 sd_ptr, u32 *level, u32 *policy)
{
	struct gb_sd_relative_u rel;
	SECURITY_DESCRIPTOR abs_sd;
	u64 at = 0;
	u8 *acl = NULL;
	u32 len = 0;

	*level = GB_SE_LEVEL_MEDIUM;
	*policy = GB_LABEL_NO_WRITE_UP;
	if (!sd_ptr || copy_from_user(&rel, (const void __user *)(uintptr_t)sd_ptr, sizeof(rel)) || !(rel.control & GB_SE_SACL_PRESENT))
		return;
	if (rel.control & SE_SELF_RELATIVE)
		at = rel.sacl ? sd_ptr + rel.sacl : 0;
	else if (!copy_from_user(&abs_sd, (const void __user *)(uintptr_t)sd_ptr, sizeof(abs_sd)))
		at = (u64)(uintptr_t)abs_sd.Sacl;
	if (at && NT_SUCCESS(gb_se_copy_acl_from_user(at, &acl, &len)))
		(void)gb_se_read_label(acl, len, level, policy);
	kfree(acl);
}

static bool gb_se_state_integrity(const struct gb_se_token *tok, u32 *level)
{
	if (tok->integrity.len != 12 || memcmp(tok->integrity.bytes, gb_sid_label_medium, 8))
		return false;
	memcpy(level, tok->integrity.bytes + 8, sizeof(*level));
	return *level <= 0x4000;
}

NTSTATUS gb_se_capture_state_sd(u64 address, struct gb_se_captured_sd **out)
{
	struct gb_se_captured_sd *sd;
	u64 sacl = 0;
	NTSTATUS st;

	*out = NULL;
	if (!address)
		return STATUS_INVALID_PARAMETER;
	sd = kzalloc(sizeof(*sd), GFP_KERNEL_ACCOUNT);
	if (!sd)
		return STATUS_NO_MEMORY;
	st = gb_se_capture_sd_fields(address, &sd->present, &sd->dacl, &sd->len,
				     &sd->owner, &sd->has_owner, &sacl);
	if (NT_SUCCESS(st))
		st = gb_se_validate_state_acl(sd);
	if (NT_SUCCESS(st) && sacl) {
		u8 *acl;
		u32 len;

		st = gb_se_copy_acl_from_user(sacl, &acl, &len);
		if (NT_SUCCESS(st) && ((ACL *)acl)->AclSize != len)
			st = STATUS_INVALID_ACL;
		if (NT_SUCCESS(st))
			st = gb_se_state_label(sd, acl, len);
		kfree_sensitive(acl);
	}
	if (NT_SUCCESS(st)) {
		struct gb_se_subject_context ctx;
		struct gb_se_token *tok;
		u32 level;

		gb_se_capture_subject_context(&ctx);
		tok = ctx.client_token ? ctx.client_token : ctx.primary_token;
		st = STATUS_ACCESS_DENIED;
		if (tok && (!ctx.client_token || ctx.impersonation_level >= GB_SEC_IMPERSONATION)) {
			down_read(&tok->lock);
			if (gb_se_state_integrity(tok, &level) && sd->integrity <= level) {
				if (!sacl) {
					sd->integrity = level;
					sd->policy = 1; /* NO_WRITE_UP */
				}
				st = STATUS_SUCCESS;
			}
			up_read(&tok->lock);
		}
		gb_se_release_subject_context(&ctx);
	}
	if (NT_SUCCESS(st))
		*out = sd;
	else
		gb_se_release_state_sd(sd);
	return st;
}

/* Accept a complete standard self-relative descriptor at offset zero only.
 * https://learn.microsoft.com/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d */
NTSTATUS gb_se_capture_state_sd_blob(const u8 *data, size_t size, struct gb_se_captured_sd **out)
{
	const struct gb_sd_relative_u *rel = (const struct gb_sd_relative_u *)data;
	struct gb_se_captured_sd *sd;
	struct gb_se_sid group;
	const ACL *acl;
	NTSTATUS st;

	*out = NULL;
	if (unlikely(gb_trace_session) && size >= sizeof(*rel))
		pr_info_ratelimited("glassbone[wnf]: policy relative_v1=%d dacl=%d sacl=%d\n",
				    rel->revision == SECURITY_DESCRIPTOR_REVISION && !!(rel->control & SE_SELF_RELATIVE),
				    !!(rel->control & SE_DACL_PRESENT), !!(rel->control & 0x10));
	if (size < sizeof(*rel) || rel->revision != SECURITY_DESCRIPTOR_REVISION ||
	    !(rel->control & SE_SELF_RELATIVE) || !(rel->control & SE_DACL_PRESENT) ||
	    !!(rel->control & 0x10) != !!rel->sacl)
		return STATUS_NOT_SUPPORTED;
	if ((rel->dacl | rel->owner | rel->group | rel->sacl) & 3 ||
	    (rel->sacl && (rel->sacl < sizeof(*rel) || rel->sacl > size - sizeof(ACL))) ||
	    (rel->dacl && (rel->dacl < sizeof(*rel) || rel->dacl > size - sizeof(ACL))))
		return STATUS_INVALID_ACL;
	acl = rel->dacl ? (const ACL *)(data + rel->dacl) : NULL; /* without a list everybody may do everything */
	if (acl && (acl->AclSize < sizeof(ACL) || acl->AclSize > size - rel->dacl))
		return STATUS_INVALID_ACL;
	if (rel->group && (rel->group < sizeof(*rel) || rel->group >= size ||
	    !gb_se_sid_from_buf(data + rel->group, size - rel->group, &group)))
		return STATUS_INVALID_SID;
	sd = kzalloc(sizeof(*sd), GFP_KERNEL_ACCOUNT);
	if (!sd)
		return STATUS_NO_MEMORY;
	if (rel->owner) {
		if (rel->owner < sizeof(*rel) || rel->owner >= size ||
		    !gb_se_sid_from_buf(data + rel->owner, size - rel->owner, &sd->owner)) {
			gb_se_release_state_sd(sd);
			return STATUS_INVALID_SID;
		}
		sd->has_owner = true;
	}
	if (acl) {
		sd->present = true;
		sd->len = acl->AclSize;
		sd->dacl = kmemdup(acl, sd->len, GFP_KERNEL_ACCOUNT);
		st = sd->dacl ? gb_se_validate_state_acl(sd) : STATUS_NO_MEMORY;
	} else {
		st = STATUS_SUCCESS;
	}
	sd->integrity = 0x2000; /* Unlabeled, provisioned objects are medium. */
	sd->policy = 1;
	if (NT_SUCCESS(st) && rel->sacl) {
		if (rel->sacl < rel->dacl + sd->len && rel->dacl < rel->sacl + sizeof(ACL) + 20)
			st = STATUS_INVALID_ACL;
		else
			st = gb_se_state_label(sd, data + rel->sacl, size - rel->sacl);
		if (unlikely(gb_trace_session) && !NT_SUCCESS(st))
			pr_info_ratelimited("glassbone[wnf]: policy unsupported SACL status=%08x\n", (u32)st);
	}
	if (NT_SUCCESS(st))
		*out = sd;
	else
		gb_se_release_state_sd(sd);
	return st;
}

NTSTATUS gb_se_capture_state_sd_kernel(const void *sd_ptr, struct gb_se_captured_sd **out)
{
	struct gb_sd_relative_u rel;
	const void *owner_ptr = NULL, *dacl_ptr = NULL, *sacl_ptr = NULL;
	struct gb_se_captured_sd *sd;
	NTSTATUS st = STATUS_SUCCESS;

	if (!sd_ptr || !out)
		return STATUS_INVALID_PARAMETER;
	*out = NULL;
	if (copy_from_kernel_nofault(&rel, sd_ptr, sizeof(rel)))
		return STATUS_ACCESS_VIOLATION;
	if (rel.revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_REVISION_MISMATCH;
	if (rel.control & SE_SELF_RELATIVE) {
		if ((rel.owner && (rel.owner < sizeof(rel) || (rel.owner & 3))) ||
		    (rel.dacl && (rel.dacl < sizeof(rel) || (rel.dacl & 3))) ||
		    (rel.sacl && (rel.sacl < sizeof(rel) || (rel.sacl & 3))))
			return STATUS_INVALID_PARAMETER;
		if (rel.owner)
			owner_ptr = (const u8 *)sd_ptr + rel.owner;
		if (rel.dacl)
			dacl_ptr = (const u8 *)sd_ptr + rel.dacl;
		if (rel.sacl)
			sacl_ptr = (const u8 *)sd_ptr + rel.sacl;
	} else {
		SECURITY_DESCRIPTOR abs_sd;

		if (copy_from_kernel_nofault(&abs_sd, sd_ptr, sizeof(abs_sd)))
			return STATUS_ACCESS_VIOLATION;
		owner_ptr = abs_sd.Owner;
		dacl_ptr = abs_sd.Dacl;
		sacl_ptr = abs_sd.Sacl;
	}

	sd = kzalloc(sizeof(*sd), GFP_KERNEL_ACCOUNT);
	if (!sd)
		return STATUS_NO_MEMORY;
	sd->present = (rel.control & SE_DACL_PRESENT) != 0;
	sd->integrity = 0x2000;
	sd->policy = 1;

	if (owner_ptr) {
		u8 sid_buf[68];
		size_t sid_len;

		if (copy_from_kernel_nofault(sid_buf, owner_ptr, 8)) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_err;
		}
		if (sid_buf[0] != 1U || sid_buf[1] > 15U) {
			st = STATUS_INVALID_SID;
			goto out_err;
		}
		sid_len = 8U + (size_t)sid_buf[1] * 4U;
		if (sid_len > sizeof(sid_buf)) {
			st = STATUS_INVALID_SID;
			goto out_err;
		}
		if (copy_from_kernel_nofault(sid_buf, owner_ptr, sid_len)) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_err;
		}
		if (!gb_se_sid_from_buf(sid_buf, sid_len, &sd->owner)) {
			st = STATUS_INVALID_SID;
			goto out_err;
		}
		sd->has_owner = true;
	}

	if (sd->present && dacl_ptr) {
		ACL acl_hdr;

		if (copy_from_kernel_nofault(&acl_hdr, dacl_ptr, sizeof(acl_hdr))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_err;
		}
		if (acl_hdr.AclSize < sizeof(ACL) || acl_hdr.AclSize > 65536U) {
			st = STATUS_INVALID_ACL;
			goto out_err;
		}
		sd->dacl = kmalloc(acl_hdr.AclSize, GFP_KERNEL_ACCOUNT);
		if (!sd->dacl) {
			st = STATUS_NO_MEMORY;
			goto out_err;
		}
		if (copy_from_kernel_nofault(sd->dacl, dacl_ptr, acl_hdr.AclSize)) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_err;
		}
		sd->len = acl_hdr.AclSize;
		st = gb_se_validate_state_acl(sd);
		if (!NT_SUCCESS(st))
			goto out_err;
	}

	if ((rel.control & 0x10) && sacl_ptr) {
		ACL sacl_hdr;

		if (!copy_from_kernel_nofault(&sacl_hdr, sacl_ptr, sizeof(sacl_hdr)) &&
		    sacl_hdr.AclSize >= sizeof(ACL) && sacl_hdr.AclSize <= 4096U) {
			u8 *sacl_buf = kmalloc(sacl_hdr.AclSize, GFP_KERNEL_ACCOUNT);

			if (!sacl_buf) {
				st = STATUS_NO_MEMORY;
				goto out_err;
			}
			if (!copy_from_kernel_nofault(sacl_buf, sacl_ptr, sacl_hdr.AclSize)) {
				NTSTATUS lst = gb_se_state_label(sd, sacl_buf, sacl_hdr.AclSize);

				if (!NT_SUCCESS(lst) && lst != STATUS_NOT_SUPPORTED) {
					kfree_sensitive(sacl_buf);
					st = lst;
					goto out_err;
				}
			}
			kfree_sensitive(sacl_buf);
		}
	}

	*out = sd;
	return STATUS_SUCCESS;

out_err:
	gb_se_release_state_sd(sd);
	return st;
}

static void gb_se_sid_summary(const struct gb_se_sid *sid, char *out, size_t cap);

static struct gb_se_token *gb_se_ref_effective_token(void)
{
	PVOID tok;

	tok = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
	if (!tok)
		tok = gb_se_reference_primary_token(gb_ps_current_process());
	return tok;
}

#define GB_SID_HEADER 8U /* revision, count, authority */

static void gb_se_sid_text(const struct gb_se_sid *id, char *text, size_t room)
{
	const u8 *sid = id->bytes;
	const u32 parts = min_t(u32, sid[1], (id->len - GB_SID_HEADER) / sizeof(u32));
	size_t at = scnprintf(text, room, "S-%u-%llu", sid[0], (unsigned long long)get_unaligned_be48(sid + 2));
	u32 i;

	for (i = 0; i < parts; i++)
		at += scnprintf(text + at, room - at, "-%u", get_unaligned_le32(sid + GB_SID_HEADER + i * sizeof(u32)));
}

bool gb_se_current_user_name(char *text, size_t room)
{
	struct gb_se_token *tok = gb_se_ref_effective_token();
	const bool known = tok && tok->user.len >= GB_SID_HEADER;

	if (known)
		gb_se_sid_text(&tok->user, text, room);
	if (tok)
		gb_se_dereference_token(tok);
	return known;
}

/* The SID of the user that the thread acts for; its length, 0 when there is none or it does not fit */
u32 gb_se_current_user_sid(u8 *sid, u32 room)
{
	struct gb_se_token *tok = gb_se_ref_effective_token();
	const size_t len = tok ? gb_se_copy_token_user_sid(tok, sid, room) : 0;

	if (tok)
		gb_se_dereference_token(tok);
	return len <= room ? (u32)len : 0;
}

bool gb_se_app_container_name(PEPROCESS process, char *text, size_t room)
{
	struct gb_se_token *tok = process ? gb_se_reference_primary_token(process) : NULL;
	bool contained = false;

	if (!tok)
		return false;
	down_read(&tok->lock);
	if (tok->is_app_container && tok->app_container_sid.len >= GB_SID_HEADER) {
		gb_se_sid_text(&tok->app_container_sid, text, room);
		contained = true;
	}
	up_read(&tok->lock);
	gb_se_dereference_token(tok);
	return contained;
}

NTSTATUS gb_se_check_state_sd(const struct gb_se_captured_sd *sd, u32 access,
			      const struct gb_generic_mapping *map)
{
	u32 granted;

	return gb_se_state_sd_rights(sd, access, map, &granted);
}

NTSTATUS gb_se_state_sd_rights(const struct gb_se_captured_sd *sd, u32 access, const struct gb_generic_mapping *map, u32 *rights)
{
	struct gb_se_subject_context ctx;
	struct gb_se_token *tok;
	NTSTATUS st = STATUS_ACCESS_DENIED;
	u32 granted = 0;
	const char *deny_reason = "no_tok";
	u32 tok_il = 0;

	gb_se_capture_subject_context(&ctx);
	tok = ctx.client_token ? ctx.client_token : ctx.primary_token;
	if (ctx.client_token && ctx.impersonation_level < GB_SEC_IMPERSONATION) {
		/* The system event broker tells this apart from "no": its clients only identify themselves. */
		st = STATUS_BAD_IMPERSONATION_LEVEL;
		deny_reason = "level";
	} else if (tok) {
		const struct gb_se_rules rules = {
			.dacl = sd->present ? sd->dacl : NULL, .dacl_len = sd->len, .owner = sd->has_owner ? &sd->owner : NULL,
			.level = sd->integrity, .policy = sd->policy,
		};

		deny_reason = "rights";
		gb_se_decide(tok, &rules, access, map, &granted, &st);
		down_read(&tok->lock);
		tok_il = gb_se_level_locked(tok);
		up_read(&tok->lock);
	}
	if (unlikely(gb_trace_session && !NT_SUCCESS(st) && tok)) {
		char user_s[64] = "";
		struct gb_se_sid au_sid;
		bool has_au;
		u32 wr, rcnt, gcnt;

		gb_se_sid_set(&au_sid, gb_sid_authenticated_users,
			      sizeof(gb_sid_authenticated_users));
		down_read(&tok->lock);
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
		has_au = gb_se_token_matches_sid_locked(tok, &au_sid, false);
		wr = tok->write_restricted;
		rcnt = tok->restricted_sid_count;
		gcnt = tok->group_count;
		up_read(&tok->lock);
		pr_info_ratelimited("glassbone[se]: state_sd denied pid=%d comm=%s reason=%s user=%s access=0x%x has_au=%u wr=%u restr=%u grp=%u il=0x%x/0x%x\n",
				    task_tgid_vnr(current), current->comm, deny_reason,
				    user_s, access, has_au ? 1U : 0U, wr, rcnt, gcnt,
				    tok_il, sd->integrity);
	}
	gb_se_release_subject_context(&ctx);
	*rights = NT_SUCCESS(st) ? granted : 0;
	return st;
}

/* ---- Ring-0 Se* / Ps*Token backing implementations ---- */

void gb_se_capture_subject_context_ex(PETHREAD thread, PEPROCESS process,
				      struct gb_se_subject_context *ctx)
{
	u32 level = 0;

	if (!ctx)
		return;
	memset(ctx, 0, sizeof(*ctx));
	if (!process && thread)
		process = gb_ps_thread_process(thread);
	if (!process)
		process = gb_ps_current_process();
	ctx->primary_token = gb_se_reference_primary_token(process);
	if (thread) {
		ctx->client_token = gb_se_reference_impersonation_token(thread, NULL, NULL, &level);
		ctx->impersonation_level = ctx->client_token ? level : 0;
	}
	ctx->process_audit_id = process ? gb_ps_process_id(process) : NULL;
}

void gb_se_capture_subject_context(struct gb_se_subject_context *ctx)
{
	gb_se_capture_subject_context_ex(gb_ps_current_thread(), gb_ps_current_process(), ctx);
}

void gb_se_release_subject_context(struct gb_se_subject_context *ctx)
{
	if (!ctx)
		return;
	if (ctx->client_token) {
		gb_se_dereference_token(ctx->client_token);
		ctx->client_token = NULL;
	}
	if (ctx->primary_token) {
		gb_se_dereference_token(ctx->primary_token);
		ctx->primary_token = NULL;
	}
}

u32 gb_se_token_type_of(PVOID token)
{
	struct gb_se_token *tok = token;

	if (!tok || !gb_ob_is_object(tok))
		return GB_TOKEN_PRIMARY;
	return READ_ONCE(tok->token_type);
}

ULONG NTAPI gb_se_token_level(PVOID token)
{
	return READ_ONCE(((struct gb_se_token *)token)->impersonation_level);
}

/* With a second list of SIDs that must allow everything too */
BOOLEAN NTAPI gb_se_token_is_restricted(PVOID token)
{
	return READ_ONCE(((struct gb_se_token *)token)->restricted_sid_count) != 0;
}

BOOLEAN gb_se_token_is_admin(PVOID token)
{
	struct gb_se_token *tok = token;
	struct gb_se_sid admin_sid;
	char user_s[40] = "none";
	bool match;

	if (!tok || !gb_ob_is_object(tok))
		return 1;
	gb_se_sid_set(&admin_sid, gb_sid_administrators, sizeof(gb_sid_administrators));
	down_read(&tok->lock);
	match = gb_se_token_matches_sid_locked(tok, &admin_sid, false) ||
		gb_se_sid_equal_raw(&tok->user, gb_sid_local_system, sizeof(gb_sid_local_system));
	if (!match && unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
	up_read(&tok->lock);
	if (!match && unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		pr_info_ratelimited("glassbone[se]: ktoken_is_admin false comm=%s pid=%d user=%s\n",
				    current->comm, task_pid_vnr(current), user_s);
	return match ? 1 : 0;
}

enum gb_se_token_luid_kind {
	GB_SE_LUID_AUTH = 0,
	GB_SE_LUID_MODIFIED = 1,
	GB_SE_LUID_TOKEN = 2,
};

static NTSTATUS gb_se_query_token_luid(PVOID token, u64 *id, enum gb_se_token_luid_kind kind)
{
	struct gb_se_token *tok = token;

	if (!id)
		return STATUS_INVALID_PARAMETER;
	if (!tok || !gb_ob_is_object(tok) || gb_ob_type_of(tok) != gb_se_token_type)
		return STATUS_OBJECT_TYPE_MISMATCH;
	down_read(&tok->lock);
	if (kind == GB_SE_LUID_MODIFIED)
		*id = tok->modified_id;
	else if (kind == GB_SE_LUID_TOKEN)
		*id = tok->token_id;
	else
		*id = tok->auth_id;
	up_read(&tok->lock);
	return STATUS_SUCCESS;
}

NTSTATUS gb_se_query_auth_id(PVOID token, u64 *auth_id)
{
	return gb_se_query_token_luid(token, auth_id, GB_SE_LUID_AUTH);
}

NTSTATUS gb_se_query_modified_id(PVOID token, u64 *modified_id)
{
	return gb_se_query_token_luid(token, modified_id, GB_SE_LUID_MODIFIED);
}

NTSTATUS gb_se_query_token_id(PVOID token, u64 *token_id)
{
	return gb_se_query_token_luid(token, token_id, GB_SE_LUID_TOKEN);
}

/* The token that counts: the one of a client, or else that of the program */
bool gb_se_caller_is_admin(void)
{
	PETHREAD cur_th = gb_ps_current_thread();
	PEPROCESS cur_proc = gb_ps_current_process();
	u32 imp_level = 0;
	PVOID tok = cur_th ?
		gb_se_reference_impersonation_token(cur_th, NULL, NULL, &imp_level) : NULL;
	bool allowed = true;

	if (tok) {
		if (imp_level < GB_SEC_IMPERSONATION || !gb_se_token_is_admin(tok))
			allowed = false;
	} else if (cur_proc) {
		tok = gb_se_reference_primary_token(cur_proc);
		if (!tok || !gb_se_token_is_admin(tok))
			allowed = false;
	} else {
		allowed = false;
	}
	if (tok)
		gb_se_dereference_token(tok);
	return allowed;
}

BOOLEAN gb_se_single_privilege_check(u64 luid, u8 previous_mode)
{
	struct gb_se_token *tok;
	char user_s[40] = "none";
	bool has;

	if (previous_mode == KernelMode)
		return 1;
	tok = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
	if (!tok)
		tok = gb_se_reference_primary_token(gb_ps_current_process());
	if (!tok)
		return 0;
	down_read(&tok->lock);
	has = gb_se_token_has_priv_locked(tok, luid);
	if (!has && unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
	up_read(&tok->lock);
	gb_se_dereference_token(tok);
	if (!has && unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		pr_info_ratelimited("glassbone[se]: ksinglepriv denied comm=%s pid=%d luid=%llu mode=%u user=%s\n",
				    current->comm, task_pid_vnr(current),
				    (unsigned long long)luid, (u32)previous_mode, user_s);
	return has ? 1 : 0;
}

BOOLEAN gb_se_privilege_check_kernel(const void *required_privs,
				     struct gb_se_subject_context *ctx,
				     u8 access_mode)
{
	const u8 *p = required_privs;
	struct gb_se_token *tok;
	u32 count, control, i, matched = 0, priv_cnt = 0;
	u64 req0 = 0, req1 = 0, req2 = 0;
	char user_s[40] = "none";
	bool ok;

	if (access_mode == KernelMode || !p)
		return 1;
	tok = ctx ? (ctx->client_token ? ctx->client_token : ctx->primary_token) : NULL;
	if (!tok || !gb_ob_is_object(tok)) {
		if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
			pr_info_ratelimited("glassbone[se]: kprivcheck denied(notok) comm=%s pid=%d mode=%u\n",
					    current->comm, task_pid_vnr(current), (u32)access_mode);
		return 0;
	}

	count = *(const u32 *)p;
	control = *(const u32 *)(p + 4);
	if (count == 0)
		return 1;
	if (count > GB_SE_MAX_PRIVS)
		return 0;

	down_read(&tok->lock);
	for (i = 0; i < count; i++) {
		const struct gb_luid_and_attrs_u *la =
			(const struct gb_luid_and_attrs_u *)(p + 8 + i * sizeof(*la));

		if (i == 0)
			req0 = la->luid;
		else if (i == 1)
			req1 = la->luid;
		else if (i == 2)
			req2 = la->luid;
		if (gb_se_token_has_priv_locked(tok, la->luid))
			matched++;
	}
	ok = (control & 1) ? (matched == count) : (matched > 0);
	if (!ok && unlikely(gb_trace_session)) {
		priv_cnt = tok->privilege_count;
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
	}
	up_read(&tok->lock);

	if (!ok && unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[se]: kprivcheck denied comm=%s pid=%d mode=%u ctrl=%u cnt=%u matched=%u luid=%llu,%llu,%llu user=%s tok_privs=%u\n",
				    current->comm, task_pid_vnr(current), (u32)access_mode,
				    control, count, matched,
				    (unsigned long long)req0, (unsigned long long)req1,
				    (unsigned long long)req2, user_s, priv_cnt);
	return ok ? 1 : 0;
}

NTSTATUS gb_se_query_information_kernel(PVOID token, u32 info_class,
					PVOID (*alloc_zero)(size_t), PVOID *out_info)
{
	struct gb_se_token *tok = token;
	u8 *buf;

	if (!out_info || !alloc_zero)
		return STATUS_INVALID_PARAMETER;
	if (!tok || !gb_ob_is_object(tok))
		return STATUS_INVALID_PARAMETER;

	down_read(&tok->lock);
	switch (info_class) {
	case GB_TOKEN_INFO_USER:
		*out_info = NULL;
		buf = alloc_zero(16 + tok->user.len);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u64 *)buf = (u64)(uintptr_t)(buf + 16);
		*(u32 *)(buf + 8) = tok->user_attributes;
		memcpy(buf + 16, tok->user.bytes, tok->user.len);
		*out_info = buf;
		break;
	case GB_TOKEN_INFO_GROUPS: {
		size_t hdr_sz = 8 + (size_t)tok->group_count * 16;
		size_t sids_sz = 0, off;
		u32 i;

		*out_info = NULL;
		for (i = 0; i < tok->group_count; i++)
			sids_sz += ALIGN((size_t)tok->groups[i].sid.len, 4);
		buf = alloc_zero(hdr_sz + sids_sz);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u32 *)buf = tok->group_count;
		off = hdr_sz;
		for (i = 0; i < tok->group_count; i++) {
			struct gb_sid_and_attrs_u *sa =
				(struct gb_sid_and_attrs_u *)(buf + 8 + (size_t)i * 16);
			memcpy(buf + off, tok->groups[i].sid.bytes, tok->groups[i].sid.len);
			sa->sid = (u64)(uintptr_t)(buf + off);
			sa->attributes = tok->groups[i].attributes;
			off += ALIGN((size_t)tok->groups[i].sid.len, 4);
		}
		*out_info = buf;
		break;
	}
	case GB_TOKEN_INFO_PRIVILEGES: {
		size_t total = 4 + (size_t)tok->privilege_count * 12;
		u32 i;

		*out_info = NULL;
		buf = alloc_zero(total);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u32 *)buf = tok->privilege_count;
		for (i = 0; i < tok->privilege_count; i++) {
			struct gb_luid_and_attrs_u *la =
				(struct gb_luid_and_attrs_u *)(buf + 4 + (size_t)i * 12);
			la->luid = tok->privileges[i].luid;
			la->attributes = tok->privileges[i].attributes;
		}
		*out_info = buf;
		break;
	}
	case GB_TOKEN_INFO_OWNER:
		*out_info = NULL;
		buf = alloc_zero(8 + tok->owner.len);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u64 *)buf = (u64)(uintptr_t)(buf + 8);
		memcpy(buf + 8, tok->owner.bytes, tok->owner.len);
		*out_info = buf;
		break;
	case GB_TOKEN_INFO_PRIMARY_GROUP:
		*out_info = NULL;
		buf = alloc_zero(8 + tok->primary_group.len);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u64 *)buf = (u64)(uintptr_t)(buf + 8);
		memcpy(buf + 8, tok->primary_group.bytes, tok->primary_group.len);
		*out_info = buf;
		break;
	case GB_TOKEN_INFO_INTEGRITY_LEVEL: {
		/*
		 * SeQueryInformationToken(TokenIntegrityLevel) writes the 4-byte
		 * integrity RID directly into *(PULONG)TokenInformation (callers
		 * pass &ULONG on the stack, unlike NtQueryInformationToken which
		 * fills a TOKEN_MANDATORY_LABEL buffer).
		 */
		u32 rid = 0x2000U; /* SECURITY_MANDATORY_MEDIUM_RID */

		if (tok->integrity.len >= 12 && tok->integrity.bytes[1] >= 1) {
			u8 cnt = tok->integrity.bytes[1];
			size_t off = 8 + (size_t)(cnt - 1) * 4;

			if (off + 4 <= tok->integrity.len)
				memcpy(&rid, tok->integrity.bytes + off, sizeof(rid));
		}
		*(u32 *)out_info = rid;
		break;
	}
	case GB_TOKEN_INFO_APP_CONTAINER_SID:
		*out_info = NULL;
		if (tok->is_app_container && tok->app_container_sid.len >= 8) {
			buf = alloc_zero(8 + tok->app_container_sid.len);
			if (!buf) {
				up_read(&tok->lock);
				return STATUS_NO_MEMORY;
			}
			*(u64 *)buf = (u64)(uintptr_t)(buf + 8);
			memcpy(buf + 8, tok->app_container_sid.bytes, tok->app_container_sid.len);
		} else {
			buf = alloc_zero(8); /* TOKEN_APPCONTAINER_INFORMATION { PSID = NULL } */
			if (!buf) {
				up_read(&tok->lock);
				return STATUS_NO_MEMORY;
			}
		}
		*out_info = buf;
		break;
	case GB_TOKEN_INFO_CAPABILITIES: {
		size_t hdr_sz = 8 + (size_t)tok->capability_count * 16;
		size_t sids_sz = 0, off;
		u32 i;

		*out_info = NULL;
		for (i = 0; i < tok->capability_count; i++)
			sids_sz += ALIGN((size_t)tok->capabilities[i].sid.len, 4);
		buf = alloc_zero(hdr_sz + sids_sz);
		if (!buf) {
			up_read(&tok->lock);
			return STATUS_NO_MEMORY;
		}
		*(u32 *)buf = tok->capability_count;
		off = hdr_sz;
		for (i = 0; i < tok->capability_count; i++) {
			struct gb_sid_and_attrs_u *sa =
				(struct gb_sid_and_attrs_u *)(buf + 8 + (size_t)i * 16);
			memcpy(buf + off, tok->capabilities[i].sid.bytes,
			       tok->capabilities[i].sid.len);
			sa->sid = (u64)(uintptr_t)(buf + off);
			sa->attributes = tok->capabilities[i].attributes;
			off += ALIGN((size_t)tok->capabilities[i].sid.len, 4);
		}
		*out_info = buf;
		break;
	}
	/*
	 * Scalar ULONG classes in SeQueryInformationToken: Windows writes a 4-byte
	 * ULONG directly into *TokenInformation (not a pool allocation and not an
	 * 8-byte pointer write, since callers pass &ULONG on the stack).
	 */
	case GB_TOKEN_INFO_PROCESS_TRUST_LEVEL:
		*out_info = NULL;
		if (tok->trust_level_sid.len >= 8) {
			buf = alloc_zero(8 + tok->trust_level_sid.len);
			if (!buf) {
				up_read(&tok->lock);
				return STATUS_NO_MEMORY;
			}
			*(u64 *)buf = (u64)(uintptr_t)(buf + 8);
			memcpy(buf + 8, tok->trust_level_sid.bytes, tok->trust_level_sid.len);
		} else {
			buf = alloc_zero(8);
			if (!buf) {
				up_read(&tok->lock);
				return STATUS_NO_MEMORY;
			}
		}
		*out_info = buf;
		break;
	case GB_TOKEN_INFO_TYPE:
		*(u32 *)out_info = tok->token_type;
		break;
	case GB_TOKEN_INFO_IMPERSONATION_LEVEL:
		*(u32 *)out_info = tok->impersonation_level;
		break;
	case GB_TOKEN_INFO_SESSION_ID:
		*(u32 *)out_info = tok->session_id;
		break;
	case GB_TOKEN_INFO_SANDBOX_INERT:
		*(u32 *)out_info = tok->sandbox_inert;
		break;
	case GB_TOKEN_INFO_ELEVATION_TYPE:
		*(u32 *)out_info = gb_se_elevation_type(tok);
		break;
	case GB_TOKEN_INFO_ELEVATION:
		*(u32 *)out_info = tok->elevated;
		break;
	case GB_TOKEN_INFO_HAS_RESTRICTIONS:
	case GB_TOKEN_INFO_IS_RESTRICTED:
		*(u32 *)out_info = tok->is_restricted;
		break;
	case GB_TOKEN_INFO_MANDATORY_POLICY:
		*(u32 *)out_info = tok->mandatory_policy;
		break;
	case GB_TOKEN_INFO_VIRTUALIZATION_ALLOWED:
		*(u32 *)out_info = tok->virtualization_allowed;
		break;
	case GB_TOKEN_INFO_VIRTUALIZATION_ENABLED:
		*(u32 *)out_info = tok->virtualization_enabled;
		break;
	case GB_TOKEN_INFO_UI_ACCESS:
		*(u32 *)out_info = tok->ui_access;
		break;
	case GB_TOKEN_INFO_IS_APP_CONTAINER:
		*(u32 *)out_info = tok->is_app_container;
		break;
	case GB_TOKEN_INFO_APP_CONTAINER_NUMBER:
		*(u32 *)out_info = tok->app_container_number;
		break;
	case GB_TOKEN_INFO_IS_LESS_PRIV_AC:
		*(u32 *)out_info = tok->is_less_privileged_ac;
		break;
	case GB_TOKEN_INFO_IS_SANDBOXED:
		*(u32 *)out_info = (tok->is_app_container || tok->is_restricted) ? 1U : 0U;
		break;
	case GB_TOKEN_INFO_IS_APP_SILO:
	case GB_TOKEN_INFO_LEARNING_MODE:
		*(u32 *)out_info = 0;
		break;
	default:
		up_read(&tok->lock);
		pr_info_ratelimited("glassbone: SeQueryInformationToken(class=%u) -> STATUS_INVALID_INFO_CLASS\n",
				    info_class);
		return STATUS_INVALID_INFO_CLASS;
	}
	up_read(&tok->lock);
	return STATUS_SUCCESS;
}

static void gb_se_trace_kernel_access_denied(struct gb_se_token *tok,
					     const struct gb_se_sid *owner_sid,
					     u8 access_mode, u32 desired, u32 prev_granted,
					     u32 granted, NTSTATUS access_st,
					     bool dacl_present, const u8 *dacl, u32 dacl_len)
{
	static DEFINE_SPINLOCK(seen_lock);
	static struct {
		pid_t pid;
		u32 desired, st, dacl_len;
	} seen[32];
	static unsigned int seen_next;
	pid_t pid = task_pid_vnr(current);
	unsigned long flags;
	bool is_new = true;
	u32 i, grp_cnt = 0;
	u16 ace_cnt = 0;
	char user_s[40] = "none", owner_s[40] = "none", aces_s[224] = "";
	int apos = 0;

	spin_lock_irqsave(&seen_lock, flags);
	for (i = 0; i < ARRAY_SIZE(seen); i++) {
		if (seen[i].pid == pid && seen[i].desired == desired &&
		    seen[i].st == (u32)access_st && seen[i].dacl_len == dacl_len) {
			is_new = false;
			break;
		}
	}
	if (is_new) {
		unsigned int slot = seen_next++ % ARRAY_SIZE(seen);

		seen[slot].pid = pid;
		seen[slot].desired = desired;
		seen[slot].st = (u32)access_st;
		seen[slot].dacl_len = dacl_len;
	}
	spin_unlock_irqrestore(&seen_lock, flags);
	if (!is_new)
		return;

	if (tok) {
		down_read(&tok->lock);
		grp_cnt = tok->group_count;
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
		up_read(&tok->lock);
	}
	gb_se_sid_summary(owner_sid, owner_s, sizeof(owner_s));

	if (dacl_present && dacl && dacl_len >= sizeof(ACL)) {
		const ACL *acl = (const ACL *)dacl;
		u32 off = sizeof(ACL);
		u16 idx, shown = 0;

		ace_cnt = acl->AceCount;
		for (idx = 0; idx < ace_cnt && shown < 6 && off + sizeof(ACE_HEADER) <= dacl_len;
		     idx++) {
			const ACE_HEADER *ah = (const ACE_HEADER *)(dacl + off);
			u32 ace_sz = ah->AceSize;
			u32 mask, sid_off = 8;
			struct gb_se_sid asid;
			char asid_s[36] = "?";

			if (ace_sz < 8 || off + ace_sz > dacl_len)
				break;
			mask = *(const u32 *)(dacl + off + 4);
			if (ah->AceType == GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_DENIED_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE) {
				if (ace_sz >= 12) {
					u32 oflags = *(const u32 *)(dacl + off + 8);

					sid_off = 12 + ((oflags & 1) ? 16 : 0) +
						  ((oflags & 2) ? 16 : 0);
				}
			}
			if (sid_off < ace_sz &&
			    gb_se_sid_from_buf(dacl + off + sid_off, ace_sz - sid_off, &asid))
				gb_se_sid_summary(&asid, asid_s, sizeof(asid_s));
			apos += scnprintf(aces_s + apos, sizeof(aces_s) - apos,
					  "%s[t=%u m=%#x %s]",
					  shown ? " " : "", ah->AceType, mask, asid_s);
			shown++;
			off += ace_sz;
		}
	}

	pr_info("glassbone[se]: kaccess denied comm=%s pid=%d mode=%u desired=%#x prev=%#x granted=%#x st=%08x user=%s grp=%u owner=%s dacl=%u/%u(n=%u) %s\n",
		current->comm, pid, (u32)access_mode, desired, prev_granted, granted,
		(u32)access_st, user_s, grp_cnt, owner_s, (u32)dacl_present, dacl_len,
		ace_cnt, aces_s);
}

static BOOLEAN gb_se_check_token(struct gb_se_token *tok, PVOID sd, u32 desired_access, u32 previously_granted,
				 const struct gb_generic_mapping *mapping, u8 access_mode, u32 *granted_access,
				 NTSTATUS *access_status);

BOOLEAN gb_se_access_check_kernel(PVOID sd, struct gb_se_subject_context *ctx,
				  BOOLEAN subject_locked, u32 desired_access,
				  u32 previously_granted, PVOID *privileges_out,
				  const struct gb_generic_mapping *mapping,
				  u8 access_mode, u32 *granted_access,
				  NTSTATUS *access_status)
{
	struct gb_se_token *tok;

	(void)subject_locked;
	if (privileges_out)
		*privileges_out = NULL;
	if (!granted_access || !access_status)
		return 0;

	if (access_mode == KernelMode) {
		u32 m = gb_se_map_generic(desired_access, mapping);

		if (m & GB_MAXIMUM_ALLOWED)
			m = (m & ~GB_MAXIMUM_ALLOWED) |
			    (mapping ? mapping->generic_all : 0x001F0FFFU);
		*granted_access = m | previously_granted;
		*access_status = STATUS_SUCCESS;
		return 1;
	}

	tok = ctx ? (ctx->client_token ? ctx->client_token : ctx->primary_token) : NULL;
	if (!tok || !gb_ob_is_object(tok)) {
		*granted_access = 0;
		*access_status = STATUS_ACCESS_DENIED;
		if (unlikely(gb_trace_session))
			gb_se_trace_kernel_access_denied(NULL, NULL, access_mode, desired_access,
							 previously_granted, 0,
							 STATUS_ACCESS_DENIED, false, NULL, 0);
		return 0;
	}
	return gb_se_check_token(tok, sd, desired_access, previously_granted, mapping, access_mode, granted_access, access_status);
}

static BOOLEAN gb_se_check_token(struct gb_se_token *tok, PVOID sd, u32 desired_access, u32 previously_granted,
				 const struct gb_generic_mapping *mapping, u8 access_mode, u32 *granted_access,
				 NTSTATUS *access_status)
{
	struct gb_se_rules rules = { .level = GB_SE_LEVEL_MEDIUM, .policy = GB_LABEL_NO_WRITE_UP };
	bool dacl_present = false;
	const u8 *dacl = NULL;
	u32 dacl_len = 0;
	struct gb_se_sid owner_sid;
	bool has_owner = false;
	u32 mapped_desired, rem_desired, granted = 0;
	NTSTATUS st = STATUS_SUCCESS;

	if (sd) {
		const struct gb_sd_relative_u *rel = sd;
		const SECURITY_DESCRIPTOR *abs_sd = sd;
		const u8 *owner_p = NULL;
		const ACL *acl_p = NULL, *sacl_p = NULL;

		if (rel->revision == SECURITY_DESCRIPTOR_REVISION) {
			const bool audited = rel->control & GB_SE_SACL_PRESENT;

			dacl_present = (rel->control & SE_DACL_PRESENT) != 0;
			if (rel->control & SE_SELF_RELATIVE) {
				if (rel->owner)
					owner_p = (const u8 *)sd + rel->owner;
				if (dacl_present && rel->dacl)
					acl_p = (const ACL *)((const u8 *)sd + rel->dacl);
				if (audited && rel->sacl)
					sacl_p = (const ACL *)((const u8 *)sd + rel->sacl);
			} else {
				owner_p = abs_sd->Owner;
				if (dacl_present)
					acl_p = abs_sd->Dacl;
				if (audited)
					sacl_p = abs_sd->Sacl;
			}
			if (sacl_p)
				(void)gb_se_read_label((const u8 *)sacl_p, sacl_p->AclSize, &rules.level, &rules.policy);
			if (owner_p && gb_se_sid_from_buf(owner_p, GB_SE_MAX_SID_LEN, &owner_sid))
				has_owner = true;
			if (acl_p && acl_p->AclSize >= sizeof(ACL) &&
			    acl_p->AclSize <= GB_SE_MAX_ACL_SIZE) {
				dacl = (const u8 *)acl_p;
				dacl_len = acl_p->AclSize;
			}
		}
	}

	mapped_desired = gb_se_map_generic(desired_access, mapping);
	rem_desired = (mapped_desired & ~previously_granted) |
		      (desired_access & GB_MAXIMUM_ALLOWED);
	rules.dacl = dacl;
	rules.dacl_len = dacl_len;
	rules.owner = has_owner ? &owner_sid : NULL;
	if (rem_desired)
		gb_se_decide(tok, sd ? &rules : NULL, rem_desired, mapping, &granted, &st);
	if (NT_SUCCESS(st)) {
		*granted_access = granted | previously_granted;
		*access_status = STATUS_SUCCESS;
		return 1;
	}
	if (unlikely(gb_trace_session))
		gb_se_trace_kernel_access_denied(tok, has_owner ? &owner_sid : NULL,
						 access_mode, desired_access,
						 previously_granted, granted, st,
						 dacl_present, dacl, dacl_len);
	*granted_access = 0;
	*access_status = st;
	return 0;
}

/*
 * TOKEN_ACCESS_INFORMATION: what a check needs to know of a token. Drivers keep it instead of the token, and the filter
 * engine asks with it who a connection belongs to.
 */
struct gb_sid_hash {
	u32 count, pad;
	const struct gb_sid_and_attrs_u *rows;
	u64 hash[32];
};

struct gb_token_info {
	const struct gb_sid_hash *sids, *restricted; /* the first of the sids is the user */
	const u8 *privileges;                        /* a count, then gb_luid_and_attrs_u */
	u64 auth_id;
	u32 type, level, policy, flags, container_number, pad;
	const u8 *container;
	const struct gb_sid_hash *capabilities;
	const u8 *trust;
	const void *attributes;
};

#define GB_GROUP_IS_LEVEL 0x20U /* SE_GROUP_INTEGRITY */

static const u8 *gb_se_at(u64 address)
{
	return (const u8 *)(uintptr_t)address;
}

static struct gb_se_group *gb_se_groups_of(const struct gb_sid_hash *from, u32 skip, u32 *count)
{
	const u32 n = from && from->count > skip ? from->count - skip : 0;
	struct gb_se_group *groups = n ? kcalloc(n, sizeof(*groups), GFP_ATOMIC) : NULL;
	u32 i;

	*count = 0;
	for (i = 0; groups && i < n; i++) {
		if (!gb_se_sid_from_buf(gb_se_at(from->rows[skip + i].sid), GB_SE_MAX_SID_LEN, &groups[*count].sid))
			continue;
		groups[(*count)++].attributes = from->rows[skip + i].attributes;
	}
	return groups;
}

static void gb_se_forget_token_of(struct gb_se_token *tok)
{
	if (!tok)
		return;
	kfree(tok->groups);
	kfree(tok->restricted_sids);
	kfree(tok->capabilities);
	kfree(tok->privileges);
	kfree(tok);
}

/* A token for one check, at any level. NULL without memory or a user */
static struct gb_se_token *gb_se_token_of(const struct gb_token_info *info)
{
	struct gb_se_token *tok = info ? kzalloc(sizeof(*tok), GFP_ATOMIC) : NULL;
	u32 i, privileges = 0;

	if (!tok)
		return NULL;
	init_rwsem(&tok->lock);
	if (!info->sids || !info->sids->count ||
	    !gb_se_sid_from_buf(gb_se_at(info->sids->rows[0].sid), GB_SE_MAX_SID_LEN, &tok->user)) {
		kfree(tok);
		return NULL;
	}
	tok->user_attributes = info->sids->rows[0].attributes & GB_SE_GROUP_USE_FOR_DENY_ONLY;
	tok->owner = tok->user;
	tok->auth_id = info->auth_id;
	tok->token_type = info->type;
	tok->impersonation_level = info->level;
	tok->mandatory_policy = info->policy;
	tok->app_container_number = info->container_number;
	tok->groups = gb_se_groups_of(info->sids, 1, &tok->group_count);
	for (i = 0; i < tok->group_count; i++)
		if (tok->groups[i].attributes & GB_GROUP_IS_LEVEL)
			tok->integrity = tok->groups[i].sid;
	tok->restricted_sids = gb_se_groups_of(info->restricted, 0, &tok->restricted_sid_count);
	tok->is_restricted = tok->restricted_sid_count != 0;
	tok->capabilities = gb_se_groups_of(info->capabilities, 0, &tok->capability_count);
	tok->is_app_container = info->container && gb_se_sid_from_buf(info->container, GB_SE_MAX_SID_LEN, &tok->app_container_sid);
	if (info->trust)
		(void)gb_se_sid_from_buf(info->trust, GB_SE_MAX_SID_LEN, &tok->trust_level_sid);
	if (info->privileges)
		memcpy(&privileges, info->privileges, sizeof(privileges));
	tok->privileges = privileges ? kcalloc(privileges, sizeof(*tok->privileges), GFP_ATOMIC) : NULL;
	for (i = 0; tok->privileges && i < privileges; i++) {
		const struct gb_luid_and_attrs_u *row = (const void *)(info->privileges + sizeof(u32) + i * sizeof(*row));

		tok->privileges[tok->privilege_count++] = (struct gb_se_priv){ .luid = row->luid, .attributes = row->attributes };
	}
	return tok;
}

/* What a driver has instead of a token: it gives the memory, and the description has to stay */
struct gb_token_stand_in {
	u64 mark;
	const struct gb_token_info *info;
};

#define GB_STAND_IN_MARK 0x6E496B6F54734262ULL

NTSTATUS NTAPI gb_se_token_from_info(const struct gb_token_info *info, struct gb_token_stand_in *token, ULONG size, PULONG needed)
{
	if (size < sizeof(*token)) {
		*needed = sizeof(*token);
		return STATUS_BUFFER_TOO_SMALL;
	}
	if (!info || !token)
		return STATUS_INVALID_PARAMETER;
	*token = (struct gb_token_stand_in){ .mark = GB_STAND_IN_MARK, .info = info };
	return STATUS_SUCCESS;
}

BOOLEAN NTAPI gb_se_check_info(PVOID sd, const struct gb_token_info *primary, const struct gb_token_info *client, u32 desired,
			       u32 had, PVOID *privileges, const struct gb_generic_mapping *mapping, u8 mode, u32 *granted,
			       NTSTATUS *status)
{
	struct gb_se_token *tok;
	BOOLEAN ok;

	if (privileges)
		*privileges = NULL;
	tok = gb_se_token_of(client ? client : primary);
	if (!tok) {
		*granted = 0;
		*status = STATUS_ACCESS_DENIED;
		return 0;
	}
	ok = gb_se_check_token(tok, sd, desired, had, mapping, mode, granted, status);
	gb_se_forget_token_of(tok);
	return ok;
}

BOOLEAN NTAPI gb_se_check_tokens(PVOID sd, PVOID primary, PVOID client, u32 desired, u32 had, PVOID *privileges,
				 const struct gb_generic_mapping *mapping, u8 mode, u32 *granted, NTSTATUS *status)
{
	struct gb_token_stand_in *token = client ? client : primary;

	if (token && token->mark == GB_STAND_IN_MARK)
		return gb_se_check_info(sd, token->info, NULL, desired, had, privileges, mapping, mode, granted, status);
	if (privileges)
		*privileges = NULL;
	if (!token || gb_ob_type_of(token) != gb_se_token_type) {
		*granted = 0;
		*status = STATUS_ACCESS_DENIED;
		return 0;
	}
	return gb_se_check_token((struct gb_se_token *)token, sd, desired, had, mapping, mode, granted, status);
}

/* Assignment and duplication reject query-only token pseudo-handles. Resolve a
 * real caller handle and its granted access in the same handle-table lookup.
 */
static NTSTATUS gb_se_reference_user_token(HANDLE h, ACCESS_MASK required,
					   struct gb_se_token **out, ACCESS_MASK *rights)
{
	struct gb_se_token *tok;
	ACCESS_MASK granted = 0;
	PVOID obj = NULL;
	NTSTATUS st;

	if (!h || gb_ob_is_out_of_reach(h) || h == GB_CURRENT_PROCESS_TOKEN_HANDLE ||
	    h == GB_CURRENT_THREAD_TOKEN_HANDLE || h == GB_CURRENT_EFFECTIVE_TOKEN_HANDLE)
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(h, gb_se_token_type, &obj, &granted);
	if (!NT_SUCCESS(st))
		return st;
	tok = obj;
	if ((required & GB_TOKEN_ASSIGN_PRIMARY) && tok->token_type != GB_TOKEN_PRIMARY)
		st = STATUS_BAD_TOKEN_TYPE;
	else if ((granted & required) != required)
		st = STATUS_ACCESS_DENIED;
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(tok);
		return st;
	}
	if (rights)
		*rights = granted;
	*out = tok;
	return STATUS_SUCCESS;
}

static struct gb_se_token *gb_se_primary_snapshot(PEPROCESS proc, u32 *session)
{
	struct gb_se_token *tok;

	if (!proc)
		return NULL;
	tok = gb_ps_get_primary_token_session(proc, session);
	if (!tok) {
		/* Ensure lazy initialization, then read the pair under one lock. */
		tok = gb_se_reference_primary_token(proc);
		if (!tok)
			return NULL;
		gb_ob_dereference(tok);
		tok = gb_ps_get_primary_token_session(proc, session);
	}
	return tok;
}

static u32 gb_se_integrity_rid_locked(const struct gb_se_token *tok)
{
	u32 rid = 0x2000U; /* SECURITY_MANDATORY_MEDIUM_RID */

	if (tok->integrity.len >= 12 && tok->integrity.bytes[1] >= 1) {
		u8 cnt = tok->integrity.bytes[1];
		size_t off = 8 + (size_t)(cnt - 1) * 4;

		if (off + 4 <= tok->integrity.len)
			memcpy(&rid, tok->integrity.bytes + off, sizeof(rid));
	}
	return rid;
}

/* Never makes a token: this is asked while one is made. A level is one word, so the lock is not needed. */
u32 gb_se_current_level(void)
{
	PETHREAD thread = gb_ps_current_thread();
	struct gb_se_token *tok = NULL;
	BOOLEAN copy, effective;
	u32 level = GB_SYSTEM_LEVEL, how;

	if (thread)
		tok = gb_se_reference_impersonation_token(thread, &copy, &effective, &how);
	if (!tok)
		tok = gb_ps_get_primary_token_session(gb_ps_current_process(), NULL);
	if (tok) {
		level = gb_se_integrity_rid_locked(tok);
		gb_ob_dereference(tok);
	}
	return level;
}

static bool gb_se_caller_has_priv(u64 luid)
{
	struct gb_se_token *caller;
	bool has = false;

	caller = gb_se_reference_primary_token(gb_ps_current_process());
	if (caller) {
		down_read(&caller->lock);
		has = gb_se_token_has_priv_locked(caller, luid);
		up_read(&caller->lock);
		gb_se_dereference_token(caller);
	}
	return has || gb_se_single_privilege_check(luid, gb_caller_mode());
}

/* Match Windows NT PspAllocateProcess / SeIsChildTokenByPointer semantics:
 * a caller may assign a child (filtered/LowBox) or same-logon-session sibling
 * token in the same session at equal-or-lower integrity without holding
 * SeAssignPrimaryTokenPrivilege. For any other token NtCreateUserProcess turns
 * the privilege on by itself, on a copy of the process token (PspAllocateProcess,
 * RtlAcquirePrivilege). So the process token only has to list it, whatever the
 * thread impersonates: services.exe impersonates the service's own token here.
 * Without it there, the effective token has to have it enabled.
 */
static bool gb_se_child_assignable(struct gb_se_token *src, struct gb_se_token *copy)
{
	struct gb_se_token *caller;
	u32 session = U32_MAX;
	u32 copy_rid = gb_se_integrity_rid_locked(copy);
	bool allowed;

	caller = gb_se_primary_snapshot(gb_ps_current_process(), &session);
	if (!caller)
		return false;
	down_read(&caller->lock);
	allowed = gb_se_token_lists_priv_locked(caller, GB_SE_ASSIGN_PRIMARY_PRIVILEGE);
	if (!allowed && copy->session_id == session &&
	    copy_rid <= gb_se_integrity_rid_locked(caller)) {
		bool is_child = copy->parent_token_id &&
				copy->parent_token_id == caller->token_id;
		bool is_sibling = copy->auth_id &&
				  copy->auth_id == caller->auth_id &&
				  copy->parent_token_id == caller->parent_token_id &&
				  gb_se_sid_equal(&copy->user, &caller->user);

		allowed = src == caller || is_child || is_sibling;
	}
	up_read(&caller->lock);
	gb_ob_dereference(caller);
	return allowed || gb_se_single_privilege_check(GB_SE_ASSIGN_PRIMARY_PRIVILEGE, gb_caller_mode());
}

NTSTATUS gb_se_prepare_child_token(PEPROCESS parent, HANDLE token_handle,
				    u32 *session_id, PVOID *out_token)
{
	struct gb_se_token *src = NULL, *copy = NULL;
	ACCESS_MASK granted = 0;
	u32 session, inherited = U32_MAX;
	NTSTATUS st;

	if (!out_token)
		return STATUS_INVALID_PARAMETER;
	*out_token = NULL;
	if (!session_id || !parent || !gb_ps_is_process(parent))
		return STATUS_INVALID_PARAMETER;
	session = *session_id;
	if (token_handle) {
		st = gb_se_reference_user_token(token_handle, GB_TOKEN_ASSIGN_PRIMARY,
						&src, &granted);
		if (!NT_SUCCESS(st))
			return st;
	} else {
		src = gb_se_primary_snapshot(parent, &inherited);
		if (!src)
			return STATUS_NO_TOKEN;
		if (src->token_type != GB_TOKEN_PRIMARY) {
			gb_ob_dereference(src);
			return STATUS_BAD_TOKEN_TYPE;
		}
	}
	st = gb_se_duplicate_token_obj(src, GB_TOKEN_PRIMARY, 0, false, false, &copy);
	if (!NT_SUCCESS(st))
		goto out;
	if (session == U32_MAX)
		session = token_handle ? copy->session_id : inherited;
	if (session == U32_MAX) {
		st = STATUS_INVALID_PARAMETER;
		goto out;
	}
	if (token_handle) {
		if (!gb_se_child_assignable(src, copy)) {
			st = STATUS_PRIVILEGE_NOT_HELD;
			goto out;
		}
		if (session != copy->session_id) {
			if (!(granted & GB_TOKEN_ADJUST_SESSIONID)) {
				st = STATUS_ACCESS_DENIED;
				goto out;
			}
			if (!gb_se_caller_has_priv(GB_SE_TCB_PRIVILEGE)) {
				st = STATUS_PRIVILEGE_NOT_HELD;
				goto out;
			}
		}
	}
	st = gb_se_token_enter_process(copy);
	if (!NT_SUCCESS(st))
		goto out;
	/* The caller authorized session creation. Only the private copy moves. */
	copy->session_id = session;
	*session_id = session;
	*out_token = copy;
	copy = NULL;
out:
	gb_ob_dereference(src);
	if (copy)
		gb_ob_dereference(copy);
	return st;
}

bool gb_se_caller_is_known(void)
{
	struct gb_se_token *tok = gb_se_reference_primary_token(NULL);
	const bool known = tok && tok->auth_id != GB_DEFAULT_USER_LOGON_LUID;

	if (tok)
		gb_se_dereference_token(tok);
	return known;
}

/* Somebody with an account, S-1-5-21-... or S-1-12-1-..., who has signed in */
static bool gb_se_is_signed_in(const struct gb_se_token *tok)
{
	const u8 authority = tok->user.bytes[7];
	u32 first;

	if (tok->user.len < 28 || tok->auth_id == GB_DEFAULT_USER_LOGON_LUID || tok->token_type != GB_TOKEN_PRIMARY)
		return false;
	memcpy(&first, tok->user.bytes + 8, sizeof(first));
	return (authority == 5 && first == 21) || (authority == 12 && first == 1);
}

/*
 * On Windows a program that somebody starts is a child of the desktop's shell, or of what the shell started. For one that comes
 * from Linux the first process of the signed-in user takes that place: it is one of the desktop, and not one that asked for more
 * rights later.
 */
NTSTATUS gb_se_join_user(u32 session_id, u64 environment, u32 room, u32 *bytes)
{
	char image[GLASSBONE_MAX_WIN_PATH];
	PEPROCESS proc = gb_ps_current_process(), p, next;
	NTSTATUS st = STATUS_NO_SUCH_LOGON_SESSION;

	if (current != current->group_leader || gb_nt_registered_image(current, image, sizeof(image)) ||
	    !(capable(CAP_SYS_ADMIN) || __kuid_val(current_uid()) == READ_ONCE(gb_se_owner)))
		return STATUS_ACCESS_DENIED;
	if (!proc)
		return STATUS_INSUFFICIENT_RESOURCES;
	for (p = gb_ps_next_process(NULL); p; p = next) {
		struct gb_se_token *tok = NULL;
		u32 session = session_id;
		PVOID copy;

		if (p != proc && gb_ps_process_session_id(p) == session_id)
			tok = gb_ps_get_primary_token(p);
		if (tok && gb_se_is_signed_in(tok)) {
			st = environment ? gb_se_prepare_child_token(p, NULL, &session, &copy) : STATUS_SUCCESS;
			if (environment && NT_SUCCESS(st)) {
				st = gb_ps_set_primary_token_session(proc, copy, session);
				gb_se_dereference_token(copy);
			}
			*bytes = environment && NT_SUCCESS(st) ? gb_ps_copy_environment(p, environment, room) : 0;
			gb_se_dereference_token(tok);
			gb_ps_dereference(p);
			return st;
		}
		if (tok)
			gb_se_dereference_token(tok);
		next = gb_ps_next_process(p);
		gb_ps_dereference(p);
	}
	return st;
}

/*
 * The trust level of a protected process' own token, S-1-19-<type>-<level>, from its PS_PROTECTION
 * (SepSidFromProcessProtection); the token of any other process has none. ntdll compares it when
 * a program writes a security descriptor with a trust label.
 */
void gb_se_set_process_trust(PEPROCESS process, u8 protection)
{
	static const struct {
		u8 protection;
		u16 type;  /* 512: light, 1024: full protection */
		u16 level;
	} levels[] = {
		{ 0x12, 1024, 1024 }, /* Authenticode */
		{ 0x31, 512, 1536 },  /* Antimalware */
		{ 0x51, 512, 4096 },  /* Windows */
		{ 0x52, 1024, 4096 },
		{ 0x61, 512, 8192 },  /* WinTcb */
		{ 0x62, 1024, 8192 },
		{ 0x72, 1024, 8192 }, /* WinSystem */
		{ 0x81, 512, 2048 },  /* App */
	};
	struct gb_se_token *tok = gb_se_reference_primary_token(process);
	u8 raw[16] = { 1, 2, 0, 0, 0, 0, 0, 19 };
	struct gb_se_sid sid = { };
	u32 i;

	if (!tok)
		return;
	for (i = 0; i < ARRAY_SIZE(levels); i++) {
		if (levels[i].protection != protection)
			continue;
		*(u32 *)(raw + 8) = levels[i].type;
		*(u32 *)(raw + 12) = levels[i].level;
		(void)gb_se_sid_from_buf(raw, sizeof(raw), &sid);
	}
	down_write(&tok->lock);
	tok->trust_level_sid = sid;
	up_write(&tok->lock);
	gb_se_dereference_token(tok);
}

/* ProcessAccessToken. For another process this requires SeAssignPrimaryTokenPrivilege. */
static NTSTATUS gb_se_assign_primary_handle(PEPROCESS proc, HANDLE h)
{
	struct gb_se_token *src = NULL, *copy = NULL;
	NTSTATUS st;

	if (!proc)
		return STATUS_INVALID_CID;
	if (proc == gb_ps_system_process())
		return STATUS_ACCESS_DENIED;
	st = gb_se_reference_user_token(h, GB_TOKEN_ASSIGN_PRIMARY, &src, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (proc != gb_ps_current_process() &&
	    !gb_se_caller_has_priv(GB_SE_ASSIGN_PRIMARY_PRIVILEGE)) {
		gb_ob_dereference(src);
		return STATUS_PRIVILEGE_NOT_HELD;
	}
	st = gb_se_duplicate_token_obj(src, GB_TOKEN_PRIMARY, 0, false, false, &copy);
	gb_ob_dereference(src);
	if (!NT_SUCCESS(st))
		return st;
	st = copy->session_id == U32_MAX ? STATUS_INVALID_PARAMETER :
		gb_ps_set_primary_token_session(proc, copy, copy->session_id);
	gb_ob_dereference(copy);
	return st;
}

/* ---- NT system services ---- */

static NTSTATUS gb_se_write_handle_user(u64 out_ptr, HANDLE h)
{
	u64 val = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (copy_to_user((void __user *)(uintptr_t)out_ptr, &val, sizeof(val)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_open_proc_token_common(HANDLE proc_h, ACCESS_MASK access,
					     ULONG handle_attrs, u64 out_ptr)
{
	PEPROCESS proc = NULL;
	PVOID proc_obj = NULL;
	PVOID tok;
	HANDLE h = NULL;
	ACCESS_MASK granted;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (proc_h == GB_CURRENT_PROCESS_HANDLE) {
		proc = gb_ps_current_process();
		if (!proc)
			return STATUS_INVALID_HANDLE;
	} else {
		st = gb_ob_reference_by_handle(proc_h, gb_ps_process_type, &proc_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		proc = proc_obj;
	}
	tok = gb_se_reference_primary_token(proc);
	if (proc_obj)
		gb_ob_dereference(proc_obj);
	if (!tok)
		return STATUS_NO_MEMORY;

	st = gb_ob_check_open(tok, access, false, &granted);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(tok, granted, handle_attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

NTSTATUS gb_se_open_process_token_kernel(PEPROCESS proc, ACCESS_MASK access,
					 ULONG handle_attrs, PHANDLE out_h)
{
	PVOID tok;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_h)
		return STATUS_INVALID_PARAMETER;
	*out_h = NULL;
	if (!proc)
		return STATUS_INVALID_HANDLE;

	tok = gb_se_reference_primary_token(proc);
	if (!tok)
		return STATUS_NO_MEMORY;

	st = gb_ob_create_handle(tok, access ? access : GB_TOKEN_ALL_ACCESS,
				 (handle_attrs & GB_OBJ_INHERIT) | GB_OBJ_KERNEL_HANDLE, &h);
	gb_ob_dereference(tok);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[se]: kopenproctok failed comm=%s pid=%d proc=%px access=%#x st=%08x\n",
					    current->comm, task_pid_vnr(current),
					    proc, (u32)access, (u32)st);
		return st;
	}
	*out_h = h;
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtOpenProcessToken(const u64 *a)
{
	return gb_se_open_proc_token_common((HANDLE)(uintptr_t)a[0], (ACCESS_MASK)a[1], 0, a[2]);
}

NTSTATUS gb_svc_NtOpenProcessTokenEx(const u64 *a)
{
	return gb_se_open_proc_token_common((HANDLE)(uintptr_t)a[0], (ACCESS_MASK)a[1],
					    (ULONG)a[2], a[3]);
}

static NTSTATUS gb_se_open_thread_token_common(HANDLE thread_h, ACCESS_MASK access,
					       BOOLEAN open_as_self, ULONG handle_attrs,
					       u64 out_ptr)
{
	PETHREAD thread = NULL;
	PVOID thread_obj = NULL;
	PVOID tok;
	BOOLEAN copy = 0;
	ACCESS_MASK granted;
	u32 level = 0;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (thread_h == GB_CURRENT_THREAD_HANDLE) {
		thread = gb_ps_current_thread();
		if (!thread)
			return STATUS_INVALID_HANDLE;
	} else {
		st = gb_ob_reference_by_handle(thread_h, gb_ps_thread_type, &thread_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		thread = thread_obj;
	}

	tok = gb_se_reference_impersonation_token(thread, &copy, NULL, &level);
	if (tok && copy && level != GB_SEC_ANONYMOUS) {
		st = gb_se_copy_client_token(thread, &tok);
		if (!NT_SUCCESS(st)) {
			if (thread_obj)
				gb_ob_dereference(thread_obj);
			return st;
		}
	}
	if (thread_obj)
		gb_ob_dereference(thread_obj);
	if (!tok)
		return STATUS_NO_TOKEN;
	if (level == GB_SEC_ANONYMOUS) {
		gb_ob_dereference(tok);
		return STATUS_CANT_OPEN_ANONYMOUS;
	}

	st = gb_ob_check_open(tok, access, open_as_self, &granted);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(tok, granted, handle_attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

NTSTATUS gb_svc_NtOpenThreadToken(const u64 *a)
{
	return gb_se_open_thread_token_common((HANDLE)(uintptr_t)a[0], (ACCESS_MASK)a[1],
					      (BOOLEAN)(a[2] != 0), 0, a[3]);
}

NTSTATUS gb_svc_NtOpenThreadTokenEx(const u64 *a)
{
	return gb_se_open_thread_token_common((HANDLE)(uintptr_t)a[0], (ACCESS_MASK)a[1],
					      (BOOLEAN)(a[2] != 0), (ULONG)a[3], a[4]);
}

static NTSTATUS gb_se_read_oa_sqos(u64 oa_ptr, ULONG *handle_attrs,
				   bool *has_sqos, struct gb_sqos_u *sqos, u64 *sd_ptr)
{
	OBJECT_ATTRIBUTES oa;

	*sd_ptr = 0;
	*handle_attrs = 0;
	*has_sqos = false;
	memset(sqos, 0, sizeof(*sqos));
	if (!oa_ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	*handle_attrs = oa.Attributes;
	*sd_ptr = (u64)(uintptr_t)oa.SecurityDescriptor;
	if (oa.SecurityQualityOfService) {
		if (copy_from_user(sqos, (const void __user *)oa.SecurityQualityOfService,
				   sizeof(*sqos)))
			return STATUS_ACCESS_VIOLATION;
		*has_sqos = true;
	}
	return STATUS_SUCCESS;
}

/* A token cannot be used for more than the one it was made from. */
static NTSTATUS gb_se_new_duplicate(struct gb_se_token *src, u32 type, u32 level, bool effective_only, struct gb_se_token **dst)
{
	const u32 most = src->impersonation_level;

	if (src->token_type == GB_TOKEN_IMPERSONATION &&
	    (type == GB_TOKEN_IMPERSONATION ? level > most : most < GB_SEC_IMPERSONATION))
		return STATUS_BAD_IMPERSONATION_LEVEL;
	return gb_se_duplicate_token_obj(src, type, level, effective_only, false, dst);
}

/* ZwDuplicateToken */
NTSTATUS NTAPI gb_se_duplicate_for_driver(HANDLE from, ACCESS_MASK access, POBJECT_ATTRIBUTES oa, BOOLEAN effective_only, ULONG type,
					  PHANDLE out)
{
	const struct gb_sqos_u *sqos = oa ? oa->SecurityQualityOfService : NULL;
	const u32 level = sqos ? sqos->impersonation_level : GB_SEC_IMPERSONATION;
	struct gb_se_token *src, *dst = NULL;
	NTSTATUS st;

	*out = NULL;
	if (type != GB_TOKEN_PRIMARY && type != GB_TOKEN_IMPERSONATION)
		return STATUS_INVALID_PARAMETER;
	if (level > GB_SEC_DELEGATION)
		return STATUS_BAD_IMPERSONATION_LEVEL;
	st = gb_se_ref_token_handle(from, &src, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_new_duplicate(src, type, level, effective_only || (sqos && sqos->effective_only), &dst);
	gb_ob_dereference(src);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_secure_token(dst, NULL, NULL, 0);
	if (NT_SUCCESS(st) && oa && oa->SecurityDescriptor)
		st = gb_se_set_object_sd_for_driver(dst, GB_OWNER_SECURITY_INFORMATION | GB_GROUP_SECURITY_INFORMATION |
							 GB_DACL_SECURITY_INFORMATION, oa->SecurityDescriptor);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(dst, access && !(access & GB_MAXIMUM_ALLOWED) ? access : GB_TOKEN_ALL_ACCESS,
					 oa ? oa->Attributes & (GB_OBJ_KERNEL_HANDLE | GB_OBJ_INHERIT) : 0, out);
	gb_ob_dereference(dst);
	return st;
}

NTSTATUS gb_svc_NtDuplicateToken(const u64 *a)
{
	HANDLE existing_h = (HANDLE)(uintptr_t)a[0];
	ACCESS_MASK access = (ACCESS_MASK)a[1];
	ACCESS_MASK granted = 0;
	u64 oa_ptr = a[2];
	bool effective_only = (a[3] & 0xFF) != 0;
	u32 new_type = (u32)a[4];
	u64 out_ptr = a[5];
	struct gb_se_token *src = NULL, *dst = NULL;
	ULONG handle_attrs = 0;
	bool has_sqos = false;
	struct gb_sqos_u sqos;
	u32 new_level = GB_SEC_IMPERSONATION;
	u64 sd_ptr = 0;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (new_type != GB_TOKEN_PRIMARY && new_type != GB_TOKEN_IMPERSONATION)
		return STATUS_INVALID_PARAMETER;

	st = gb_se_read_oa_sqos(oa_ptr, &handle_attrs, &has_sqos, &sqos, &sd_ptr);
	if (!NT_SUCCESS(st))
		return st;
	if (has_sqos) {
		if (sqos.impersonation_level > GB_SEC_DELEGATION)
			return STATUS_BAD_IMPERSONATION_LEVEL;
		new_level = sqos.impersonation_level;
		if (sqos.effective_only)
			effective_only = true;
	}

	st = gb_se_reference_user_token(existing_h, GB_TOKEN_DUPLICATE, &src, &granted);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_new_duplicate(src, new_type, new_level, effective_only, &dst);
	gb_ob_dereference(src);
	if (!NT_SUCCESS(st))
		return st;

	if (access & GB_MAXIMUM_ALLOWED)
		access = GB_TOKEN_ALL_ACCESS;
	st = gb_se_secure_token(dst, NULL, NULL, sd_ptr);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(dst, access ? access : granted, handle_attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(dst);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

static NTSTATUS gb_se_copy_groups_from_user(u64 groups_ptr, struct gb_se_group **out_groups,
					    u32 *out_count)
{
	u32 count = 0, i;
	struct gb_se_group *arr;
	NTSTATUS st;

	*out_groups = NULL;
	*out_count = 0;
	if (!groups_ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&count, (const void __user *)(uintptr_t)groups_ptr, sizeof(count)))
		return STATUS_ACCESS_VIOLATION;
	if (count == 0)
		return STATUS_SUCCESS;
	if (count > GB_SE_MAX_GROUPS)
		return STATUS_INVALID_PARAMETER;

	arr = kcalloc(count, sizeof(*arr), GFP_KERNEL);
	if (!arr)
		return STATUS_NO_MEMORY;
	for (i = 0; i < count; i++) {
		struct gb_sid_and_attrs_u entry;

		if (copy_from_user(&entry,
				   (const void __user *)(uintptr_t)(groups_ptr + 8 +
								    (u64)i * sizeof(entry)),
				   sizeof(entry))) {
			kfree(arr);
			return STATUS_ACCESS_VIOLATION;
		}
		st = gb_se_copy_sid_from_user(entry.sid, &arr[i].sid);
		if (!NT_SUCCESS(st)) {
			kfree(arr);
			return st;
		}
		arr[i].attributes = entry.attributes;
	}
	*out_groups = arr;
	*out_count = count;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_copy_privs_from_user(u64 privs_ptr, struct gb_se_priv **out_privs,
					   u32 *out_count)
{
	u32 count = 0, i;
	struct gb_se_priv *arr;

	*out_privs = NULL;
	*out_count = 0;
	if (!privs_ptr)
		return STATUS_SUCCESS;
	if (copy_from_user(&count, (const void __user *)(uintptr_t)privs_ptr, sizeof(count)))
		return STATUS_ACCESS_VIOLATION;
	if (count == 0)
		return STATUS_SUCCESS;
	if (count > GB_SE_MAX_PRIVS)
		return STATUS_INVALID_PARAMETER;

	arr = kcalloc(count, sizeof(*arr), GFP_KERNEL);
	if (!arr)
		return STATUS_NO_MEMORY;
	for (i = 0; i < count; i++) {
		struct gb_luid_and_attrs_u entry;

		if (copy_from_user(&entry,
				   (const void __user *)(uintptr_t)(privs_ptr + 4 +
								    (u64)i * sizeof(entry)),
				   sizeof(entry))) {
			kfree(arr);
			return STATUS_ACCESS_VIOLATION;
		}
		arr[i].luid = entry.luid;
		arr[i].attributes = entry.attributes;
	}
	*out_privs = arr;
	*out_count = count;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_create_token_common(const u64 *a, bool is_ex)
{
	u64 out_ptr = a[0];
	ACCESS_MASK access = (ACCESS_MASK)a[1];
	u64 oa_ptr = a[2];
	u32 token_type = (u32)a[3];
	u64 auth_id_ptr = a[4];
	u64 exp_ptr = a[5];
	u64 user_ptr = a[6];
	u64 groups_ptr = a[7];
	u64 privs_ptr = a[8];
	u64 mandatory_ptr = is_ex ? a[12] : 0;
	u64 owner_ptr = is_ex ? a[13] : a[9];
	u64 pgroup_ptr = is_ex ? a[14] : a[10];
	u64 dacl_ptr = is_ex ? a[15] : a[11];
	u64 source_ptr = is_ex ? a[16] : a[12];
	struct gb_se_token *tok = NULL;
	struct gb_sid_and_attrs_u user_sa;
	ULONG handle_attrs = 0;
	bool has_sqos = false;
	struct gb_sqos_u sqos;
	HANDLE h = NULL;
	u64 auth_id, sd_ptr = 0;
	NTSTATUS st;

	if (!out_ptr || !auth_id_ptr || !user_ptr)
		return STATUS_INVALID_PARAMETER;
	if (token_type != GB_TOKEN_PRIMARY && token_type != GB_TOKEN_IMPERSONATION)
		return STATUS_INVALID_PARAMETER;

	st = gb_se_read_oa_sqos(oa_ptr, &handle_attrs, &has_sqos, &sqos, &sd_ptr);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_se_alloc_token(&tok);
	if (!NT_SUCCESS(st))
		return st;

	tok->token_type = token_type;
	tok->impersonation_level = (token_type == GB_TOKEN_IMPERSONATION) ?
		(has_sqos ? sqos.impersonation_level : GB_SEC_IMPERSONATION) : 0;
	tok->session_id = GB_PS_SYSTEM_SESSION;

	if (copy_from_user(&auth_id, (const void __user *)(uintptr_t)auth_id_ptr, sizeof(auth_id))) {
		st = STATUS_ACCESS_VIOLATION;
		goto err;
	}
	st = gb_se_join_logon(tok, auth_id);
	if (!NT_SUCCESS(st))
		goto err;
	if (exp_ptr && copy_from_user(&tok->expiration_time,
				      (const void __user *)(uintptr_t)exp_ptr,
				      sizeof(tok->expiration_time))) {
		st = STATUS_ACCESS_VIOLATION;
		goto err;
	}
	if (copy_from_user(&user_sa, (const void __user *)(uintptr_t)user_ptr, sizeof(user_sa))) {
		st = STATUS_ACCESS_VIOLATION;
		goto err;
	}
	st = gb_se_copy_sid_from_user(user_sa.sid, &tok->user);
	if (!NT_SUCCESS(st))
		goto err;

	st = gb_se_copy_groups_from_user(groups_ptr, &tok->groups, &tok->group_count);
	if (!NT_SUCCESS(st))
		goto err;
	st = gb_se_copy_privs_from_user(privs_ptr, &tok->privileges, &tok->privilege_count);
	if (!NT_SUCCESS(st))
		goto err;

	if (owner_ptr) {
		u64 sid_p = 0;

		if (copy_from_user(&sid_p, (const void __user *)(uintptr_t)owner_ptr,
				   sizeof(sid_p))) {
			st = STATUS_ACCESS_VIOLATION;
			goto err;
		}
		if (sid_p) {
			st = gb_se_copy_sid_from_user(sid_p, &tok->owner);
			if (!NT_SUCCESS(st))
				goto err;
		} else {
			tok->owner = tok->user;
		}
	} else {
		tok->owner = tok->user;
	}

	if (pgroup_ptr) {
		u64 sid_p = 0;

		if (copy_from_user(&sid_p, (const void __user *)(uintptr_t)pgroup_ptr,
				   sizeof(sid_p))) {
			st = STATUS_ACCESS_VIOLATION;
			goto err;
		}
		if (sid_p) {
			st = gb_se_copy_sid_from_user(sid_p, &tok->primary_group);
			if (!NT_SUCCESS(st))
				goto err;
		} else {
			tok->primary_group = tok->user;
		}
	} else {
		tok->primary_group = tok->user;
	}

	if (dacl_ptr) {
		u64 acl_p = 0;

		if (copy_from_user(&acl_p, (const void __user *)(uintptr_t)dacl_ptr,
				   sizeof(acl_p))) {
			st = STATUS_ACCESS_VIOLATION;
			goto err;
		}
		if (acl_p) {
			st = gb_se_copy_acl_from_user(acl_p, &tok->default_dacl,
						      &tok->default_dacl_len);
			if (!NT_SUCCESS(st))
				goto err;
		}
	}
	if (!tok->default_dacl) {
		st = gb_se_build_default_dacl(&tok->user, &tok->default_dacl,
					      &tok->default_dacl_len);
		if (!NT_SUCCESS(st))
			goto err;
	}

	if (mandatory_ptr && copy_from_user(&tok->mandatory_policy,
					    (const void __user *)(uintptr_t)mandatory_ptr,
					    sizeof(tok->mandatory_policy))) {
		st = STATUS_ACCESS_VIOLATION;
		goto err;
	}

	if (source_ptr) {
		u8 src_raw[16];

		if (copy_from_user(src_raw, (const void __user *)(uintptr_t)source_ptr,
				   sizeof(src_raw))) {
			st = STATUS_ACCESS_VIOLATION;
			goto err;
		}
		memcpy(tok->source_name, src_raw, 8);
		memcpy(&tok->source_id, src_raw + 8, 8);
	}

	gb_se_derive_integrity(tok);
	tok->elevated = gb_se_grants_elevation(tok);

	st = gb_se_secure_token(tok, NULL, NULL, sd_ptr);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(tok, access ? access : GB_TOKEN_ALL_ACCESS,
					 handle_attrs & GB_OBJ_INHERIT, &h);
	gb_ob_dereference(tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_write_handle_user(out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
err:
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtCreateToken(const u64 *a)
{
	return gb_se_create_token_common(a, false);
}

NTSTATUS gb_svc_NtCreateTokenEx(const u64 *a)
{
	return gb_se_create_token_common(a, true);
}

/* The group no longer grants anything, and it cannot be the owner of new objects. */
static void gb_se_only_denies(struct gb_se_token *tok, struct gb_se_group *g)
{
	g->attributes &= ~(GB_SE_GROUP_MANDATORY | GB_SE_GROUP_ENABLED_BY_DEFAULT | GB_SE_GROUP_ENABLED |
			   GB_SE_GROUP_OWNER);
	g->attributes |= GB_SE_GROUP_USE_FOR_DENY_ONLY;
	if (gb_se_sid_equal(&tok->owner, &g->sid))
		tok->owner = tok->user;
}

/* What a limited user keeps: Shutdown, ChangeNotify, Undock, IncreaseWorkingSet, TimeZone */
static bool gb_se_limited_user_keeps(u64 luid)
{
	return luid == 19 || luid == GB_SE_CHANGE_NOTIFY_PRIVILEGE || luid == 25 || luid == 33 || luid == 34;
}

NTSTATUS gb_svc_NtFilterToken(const u64 *a)
{
	HANDLE existing_h = (HANDLE)(uintptr_t)a[0];
	u32 flags = (u32)a[1];
	u64 sids_disable_ptr = a[2];
	u64 privs_del_ptr = a[3];
	u64 restricted_ptr = a[4];
	u64 out_ptr = a[5];
	struct gb_se_token *src = NULL, *dst = NULL;
	struct gb_se_group *disable_sids = NULL, *restr_sids = NULL;
	struct gb_se_priv *del_privs = NULL;
	u32 disable_cnt = 0, del_cnt = 0, restr_cnt = 0, i, j;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if ((flags & GB_FILTER_SANDBOX_INERT) && !gb_se_single_privilege_check(7, gb_caller_mode())) /* SeTcbPrivilege */
		flags &= ~GB_FILTER_SANDBOX_INERT; /* ignored without a word */

	st = gb_se_ref_token_handle(existing_h, &src, NULL);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_se_copy_groups_from_user(sids_disable_ptr, &disable_sids, &disable_cnt);
	if (!NT_SUCCESS(st))
		goto out_src;
	st = gb_se_copy_privs_from_user(privs_del_ptr, &del_privs, &del_cnt);
	if (!NT_SUCCESS(st))
		goto out_free;
	st = gb_se_copy_groups_from_user(restricted_ptr, &restr_sids, &restr_cnt);
	if (!NT_SUCCESS(st))
		goto out_free;

	st = gb_se_duplicate_token_obj(src, src->token_type, src->impersonation_level, false,
				       !(flags & GB_FILTER_SANDBOX_INERT) &&
				       (disable_cnt || restr_cnt || del_cnt ||
					(flags & (GB_FILTER_DISABLE_MAX_PRIVILEGE | GB_FILTER_LUA_TOKEN))), &dst);
	if (!NT_SUCCESS(st))
		goto out_free;

	if (flags & GB_FILTER_SANDBOX_INERT)
		dst->sandbox_inert = 1;
	if (flags & GB_FILTER_LUA_TOKEN)
		dst->elevated = 0;
	if (restr_cnt > 0 || disable_cnt > 0 || del_cnt > 0 ||
	    (flags & (GB_FILTER_WRITE_RESTRICTED | GB_FILTER_DISABLE_MAX_PRIVILEGE | GB_FILTER_LUA_TOKEN)))
		dst->is_restricted = 1;
	if (flags & GB_FILTER_WRITE_RESTRICTED) {
		if (!src->restricted_sid_count || src->write_restricted)
			dst->write_restricted = 1;
	} else if (restr_cnt > 0) {
		dst->write_restricted = 0;
	}
	if (restr_cnt > 0 && restr_sids) {
		kfree(dst->restricted_sids);
		dst->restricted_sids = restr_sids;
		dst->restricted_sid_count = restr_cnt;
		restr_sids = NULL;
	}

	for (j = 0; j < disable_cnt; j++) {
		if (gb_se_sid_equal(&dst->user, &disable_sids[j].sid))
			dst->user_attributes = GB_SE_GROUP_USE_FOR_DENY_ONLY;
		for (i = 0; i < dst->group_count; i++)
			if (gb_se_sid_equal(&dst->groups[i].sid, &disable_sids[j].sid))
				gb_se_only_denies(dst, &dst->groups[i]);
	}
	for (i = 0; (flags & GB_FILTER_LUA_TOKEN) && i < dst->group_count; i++)
		if (gb_se_group_elevates(&dst->groups[i].sid))
			gb_se_only_denies(dst, &dst->groups[i]);

	/* Delete privileges */
	if (flags & GB_FILTER_LUA_TOKEN) {
		u32 keep = 0;

		for (i = 0; i < dst->privilege_count; i++)
			if (gb_se_limited_user_keeps(dst->privileges[i].luid))
				dst->privileges[keep++] = dst->privileges[i];
		dst->privilege_count = keep;
	}
	if (flags & GB_FILTER_DISABLE_MAX_PRIVILEGE) {
		u32 keep = 0;

		for (i = 0; i < dst->privilege_count; i++) {
			if (dst->privileges[i].luid == GB_SE_CHANGE_NOTIFY_PRIVILEGE)
				dst->privileges[keep++] = dst->privileges[i];
		}
		dst->privilege_count = keep;
	} else if (del_cnt > 0) {
		u32 keep = 0;

		for (i = 0; i < dst->privilege_count; i++) {
			bool drop = false;

			for (j = 0; j < del_cnt; j++) {
				if (dst->privileges[i].luid == del_privs[j].luid) {
					drop = true;
					break;
				}
			}
			if (!drop)
				dst->privileges[keep++] = dst->privileges[i];
		}
		dst->privilege_count = keep;
	}

	st = gb_se_secure_token(dst, NULL, NULL, 0);
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(dst, GB_TOKEN_ALL_ACCESS, 0, &h);
	gb_ob_dereference(dst);
	if (NT_SUCCESS(st)) {
		st = gb_se_write_handle_user(out_ptr, h);
		if (!NT_SUCCESS(st))
			gb_ob_close_handle(h);
	}
out_free:
	kfree(disable_sids);
	kfree(del_privs);
	kfree(restr_sids);
out_src:
	gb_ob_dereference(src);
	return st;
}

/*
 * NtCreateLowBoxToken(PHANDLE TokenHandle, HANDLE ExistingTokenHandle,
 *                     ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
 *                     PSID PackageSid, ULONG CapabilityCount, PSID_AND_ATTRIBUTES Capabilities,
 *                     ULONG HandleCount, HANDLE *Handles)
 */
NTSTATUS gb_svc_NtCreateLowBoxToken(const u64 *a)
{
	u64 out_ptr = a[0];
	HANDLE existing_h = (HANDLE)(uintptr_t)a[1];
	ACCESS_MASK desired = (ACCESS_MASK)a[2];
	u64 oa_ptr = a[3];
	u64 pkg_sid_ptr = a[4];
	u32 cap_cnt = (u32)a[5];
	u64 caps_ptr = a[6];
	u32 handle_cnt = (u32)a[7];
	u64 handles_ptr = a[8];
	struct gb_se_token *src = NULL, *dst = NULL;
	struct gb_se_sid pkg_sid;
	struct gb_se_group *caps = NULL;
	PVOID *pinned = NULL;
	u32 pinned_cnt = 0;
	ULONG handle_attrs = 0;
	u64 sd_ptr = 0;
	HANDLE h = NULL;
	u32 i, keep;
	NTSTATUS st;

	if (!out_ptr || !pkg_sid_ptr)
		return STATUS_INVALID_PARAMETER;
	if (cap_cnt > GB_SE_MAX_GROUPS || handle_cnt > GB_SE_MAX_LOWBOX_HANDLES)
		return STATUS_INVALID_PARAMETER;
	if (cap_cnt > 0 && !caps_ptr)
		return STATUS_INVALID_PARAMETER;
	if (handle_cnt > 0 && !handles_ptr)
		return STATUS_INVALID_PARAMETER;

	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes & GB_OBJ_INHERIT;
		sd_ptr = (u64)(uintptr_t)oa.SecurityDescriptor;
	}

	st = gb_se_copy_sid_from_user(pkg_sid_ptr, &pkg_sid);
	if (!NT_SUCCESS(st))
		return st;

	st = gb_se_ref_token_handle(existing_h, &src, NULL);
	if (!NT_SUCCESS(st))
		return st;

	if (cap_cnt > 0) {
		caps = kcalloc(cap_cnt, sizeof(*caps), GFP_KERNEL);
		if (!caps) {
			st = STATUS_NO_MEMORY;
			goto out_src;
		}
		for (i = 0; i < cap_cnt; i++) {
			struct gb_sid_and_attrs_u sa;

			if (copy_from_user(&sa,
					   (const void __user *)(uintptr_t)(caps_ptr +
									    (u64)i * sizeof(sa)),
					   sizeof(sa))) {
				st = STATUS_ACCESS_VIOLATION;
				goto out_free;
			}
			st = gb_se_copy_sid_from_user(sa.sid, &caps[i].sid);
			if (!NT_SUCCESS(st))
				goto out_free;
			caps[i].attributes = sa.attributes ? sa.attributes :
				(GB_SE_GROUP_ENABLED | GB_SE_GROUP_ENABLED_BY_DEFAULT);
		}
	}

	if (handle_cnt > 0) {
		pinned = kcalloc(handle_cnt, sizeof(*pinned), GFP_KERNEL);
		if (!pinned) {
			st = STATUS_NO_MEMORY;
			goto out_free;
		}
		for (i = 0; i < handle_cnt; i++) {
			u64 raw_h = 0;
			PVOID obj = NULL;

			if (copy_from_user(&raw_h,
					   (const void __user *)(uintptr_t)(handles_ptr +
									    (u64)i * sizeof(raw_h)),
					   sizeof(raw_h))) {
				st = STATUS_ACCESS_VIOLATION;
				goto out_free;
			}
			if (!raw_h)
				continue;
			if (gb_ob_is_out_of_reach((HANDLE)(uintptr_t)raw_h)) {
				st = STATUS_INVALID_HANDLE;
				goto out_free;
			}
			st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)raw_h, NULL, &obj, NULL);
			if (!NT_SUCCESS(st))
				goto out_free;
			gb_ob_pin_object_handle(obj);
			gb_ob_dereference(obj);
			pinned[pinned_cnt++] = obj;
		}
	}

	/* It keeps the parent of its source: of a filtered token it is a brother, and can start a process like it. */
	st = gb_se_duplicate_token_obj(src, src->token_type, src->impersonation_level,
				       false, false, &dst);
	if (!NT_SUCCESS(st))
		goto out_free;

	dst->is_app_container = 1;
	dst->app_container_sid = pkg_sid;
	dst->app_container_number = (u32)atomic_inc_return(&gb_se_ac_num_seq);
	dst->elevated = 0;

	/* Drop integrity level to Low (S-1-16-4096) */
	gb_se_sid_set(&dst->integrity, gb_sid_label_low, sizeof(gb_sid_label_low));
	for (i = 0; i < dst->group_count; i++) {
		if (dst->groups[i].attributes & GB_SE_GROUP_INTEGRITY) {
			dst->groups[i].sid = dst->integrity;
			break;
		}
	}

	/* An app keeps two privileges. */
	keep = 0;
	for (i = 0; i < dst->privilege_count; i++) {
		if (dst->privileges[i].luid == GB_SE_CHANGE_NOTIFY_PRIVILEGE || dst->privileges[i].luid == GB_SE_INC_WORKING_SET_PRIVILEGE)
			dst->privileges[keep++] = dst->privileges[i];
	}
	dst->privilege_count = keep;

	/* Attach capabilities and pinned LowBox handles */
	kfree(dst->capabilities);
	dst->capabilities = caps;
	dst->capability_count = cap_cnt;
	caps = NULL;

	if (pinned_cnt > 0) {
		for (i = 0; i < dst->lowbox_object_count; i++)
			if (dst->lowbox_objects && dst->lowbox_objects[i])
				gb_ob_unpin_object_handle(dst->lowbox_objects[i]);
		kfree(dst->lowbox_objects);
		dst->lowbox_objects = pinned;
		dst->lowbox_object_count = pinned_cnt;
		pinned = NULL;
		pinned_cnt = 0;
	}

	/* What the program in the container makes, it may use. */
	st = dst->default_dacl ? gb_se_acl_allow(&dst->default_dacl, &dst->default_dacl_len, pkg_sid.bytes, pkg_sid.len,
						 GB_GENERIC_ALL) : STATUS_SUCCESS;
	if (NT_SUCCESS(st))
		st = gb_se_secure_token(dst, dst, &src->integrity, sd_ptr); /* The token itself is not one of the things that the app makes. */
	if (NT_SUCCESS(st))
		st = gb_ob_create_handle(dst, desired ? desired : GB_TOKEN_ALL_ACCESS, handle_attrs, &h);
	gb_ob_dereference(dst);
	if (NT_SUCCESS(st)) {
		st = gb_se_write_handle_user(out_ptr, h);
		if (!NT_SUCCESS(st))
			gb_ob_close_handle(h);
	}

out_free:
	for (i = 0; i < pinned_cnt; i++)
		gb_ob_unpin_object_handle(pinned[i]);
	kfree(pinned);
	kfree(caps);
out_src:
	gb_ob_dereference(src);
	return st;
}

/* ---- NtQueryInformationToken / ZwQueryInformationToken ---- */

static NTSTATUS gb_se_copy_out(bool is_kernel, u64 dst_ptr, const void *src, size_t n)
{
	if (!dst_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (is_kernel) {
		memcpy((void *)(uintptr_t)dst_ptr, src, n);
		return STATUS_SUCCESS;
	}
	return copy_to_user((void __user *)(uintptr_t)dst_ptr, src, n) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_se_write_ret_len(bool is_kernel, u64 ret_ptr, u32 req)
{
	if (!ret_ptr)
		return is_kernel ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
	return gb_se_copy_out(is_kernel, ret_ptr, &req, sizeof(req));
}

static NTSTATUS gb_se_out_u32(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr, u32 val)
{
	NTSTATUS st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(val));

	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < sizeof(val))
		return STATUS_BUFFER_TOO_SMALL;
	return gb_se_copy_out(is_kernel, out_ptr, &val, sizeof(val));
}

static NTSTATUS gb_se_out_u64(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr, u64 val)
{
	NTSTATUS st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(val));

	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < sizeof(val))
		return STATUS_BUFFER_TOO_SMALL;
	return gb_se_copy_out(is_kernel, out_ptr, &val, sizeof(val));
}

static NTSTATUS gb_se_out_sid_struct(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr,
				     u32 header_sz, u32 attrs, const struct gb_se_sid *sid)
{
	u32 req = header_sz + sid->len;
	u8 *buf;
	NTSTATUS st;

	st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < req)
		return STATUS_BUFFER_TOO_SMALL;
	buf = kzalloc(req, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	*(u64 *)buf = out_ptr + header_sz;
	if (header_sz >= 12)
		*(u32 *)(buf + 8) = attrs;
	memcpy(buf + header_sz, sid->bytes, sid->len);
	st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
	kfree(buf);
	return st;
}

static NTSTATUS gb_se_out_groups(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr,
				 const struct gb_se_group *groups, u32 count,
				 bool logon_only)
{
	u32 match_cnt = 0, sids_bytes = 0, array_end, req, i, idx = 0, sid_off;
	u8 *buf;
	NTSTATUS st;

	for (i = 0; i < count; i++) {
		if (logon_only && (groups[i].attributes & GB_SE_GROUP_LOGON_ID) != GB_SE_GROUP_LOGON_ID)
			continue;
		match_cnt++;
		sids_bytes += groups[i].sid.len;
	}
	if (logon_only && match_cnt == 0)
		return STATUS_NOT_FOUND;

	array_end = 8U + match_cnt * 16U;
	req = array_end + sids_bytes;
	st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < req)
		return STATUS_BUFFER_TOO_SMALL;

	buf = kzalloc(req, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	*(u32 *)buf = match_cnt;
	sid_off = array_end;
	for (i = 0; i < count; i++) {
		struct gb_sid_and_attrs_u *sa;

		if (logon_only && (groups[i].attributes & GB_SE_GROUP_LOGON_ID) != GB_SE_GROUP_LOGON_ID)
			continue;
		sa = (struct gb_sid_and_attrs_u *)(buf + 8U + idx * 16U);
		sa->sid = out_ptr + sid_off;
		sa->attributes = groups[i].attributes;
		memcpy(buf + sid_off, groups[i].sid.bytes, groups[i].sid.len);
		sid_off += groups[i].sid.len;
		idx++;
	}
	st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
	kfree(buf);
	return st;
}

static NTSTATUS gb_se_out_privs(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr,
				const struct gb_se_priv *privs, u32 count)
{
	u32 req = 4U + count * 12U, i;
	u8 *buf;
	NTSTATUS st;

	st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < req)
		return STATUS_BUFFER_TOO_SMALL;

	buf = kzalloc(req, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	*(u32 *)buf = count;
	for (i = 0; i < count; i++) {
		struct gb_luid_and_attrs_u *la = (struct gb_luid_and_attrs_u *)(buf + 4U + i * 12U);

		la->luid = privs[i].luid;
		la->attributes = privs[i].attributes;
	}
	st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
	kfree(buf);
	return st;
}

static NTSTATUS gb_se_out_groups_and_privs(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr,
					   const struct gb_se_token *tok)
{
	/*
	 * TOKEN_GROUPS_AND_PRIVILEGES (x64, 56 bytes):
	 *   +0x00 u32 SidCount (1 user + groups)
	 *   +0x04 u32 SidLength
	 *   +0x08 PSID_AND_ATTRIBUTES Sids
	 *   +0x10 u32 RestrictedSidCount (0)
	 *   +0x14 u32 RestrictedSidLength (0)
	 *   +0x18 PSID_AND_ATTRIBUTES RestrictedSids (NULL)
	 *   +0x20 u32 PrivilegeCount
	 *   +0x24 u32 PrivilegeLength
	 *   +0x28 PLUID_AND_ATTRIBUTES Privileges
	 *   +0x30 LUID AuthenticationId
	 */
	u32 sid_cnt = 1U + tok->group_count;
	u32 sids_arr_len = sid_cnt * 16U;
	u32 privs_arr_len = tok->privilege_count * 12U;
	u32 sids_data_len = tok->user.len;
	u32 sids_arr_off = 56U;
	u32 privs_arr_off, sids_data_off, req, i, cur;
	u8 *buf;
	NTSTATUS st;

	for (i = 0; i < tok->group_count; i++)
		sids_data_len += tok->groups[i].sid.len;

	privs_arr_off = sids_arr_off + sids_arr_len;
	sids_data_off = ALIGN(privs_arr_off + privs_arr_len, 8U);
	req = sids_data_off + sids_data_len;

	st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
	if (!NT_SUCCESS(st))
		return st;
	if (!out_ptr || len < req)
		return STATUS_BUFFER_TOO_SMALL;

	buf = kzalloc(req, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;

	*(u32 *)(buf + 0x00) = sid_cnt;
	*(u32 *)(buf + 0x04) = sids_arr_len + sids_data_len;
	*(u64 *)(buf + 0x08) = out_ptr + sids_arr_off;
	*(u32 *)(buf + 0x20) = tok->privilege_count;
	*(u32 *)(buf + 0x24) = privs_arr_len;
	*(u64 *)(buf + 0x28) = tok->privilege_count ? (out_ptr + privs_arr_off) : 0;
	*(u64 *)(buf + 0x30) = tok->auth_id;

	cur = sids_data_off;
	{
		struct gb_sid_and_attrs_u *sa = (struct gb_sid_and_attrs_u *)(buf + sids_arr_off);

		sa[0].sid = out_ptr + cur;
		sa[0].attributes = 0;
		memcpy(buf + cur, tok->user.bytes, tok->user.len);
		cur += tok->user.len;
		for (i = 0; i < tok->group_count; i++) {
			sa[i + 1].sid = out_ptr + cur;
			sa[i + 1].attributes = tok->groups[i].attributes;
			memcpy(buf + cur, tok->groups[i].sid.bytes, tok->groups[i].sid.len);
			cur += tok->groups[i].sid.len;
		}
	}
	for (i = 0; i < tok->privilege_count; i++) {
		struct gb_luid_and_attrs_u *la =
			(struct gb_luid_and_attrs_u *)(buf + privs_arr_off + i * 12U);

		la->luid = tok->privileges[i].luid;
		la->attributes = tok->privileges[i].attributes;
	}

	st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
	kfree(buf);
	return st;
}

static NTSTATUS gb_se_pair_logons(struct gb_se_token *a, struct gb_se_token *b)
{
	struct gb_se_token *own[2] = { }, *gone[4] = { };
	unsigned long flags;
	NTSTATUS st;

	if (!a->logon || !b->logon || a->logon == b->logon)
		return STATUS_INVALID_PARAMETER;
	st = gb_se_duplicate_token_obj(a, GB_TOKEN_PRIMARY, 0, false, false, &own[0]);
	if (NT_SUCCESS(st))
		st = gb_se_duplicate_token_obj(b, GB_TOKEN_PRIMARY, 0, false, false, &own[1]);
	if (!NT_SUCCESS(st)) {
		gb_se_put_tokens(own, ARRAY_SIZE(own));
		return st;
	}
	spin_lock_irqsave(&gb_se_logon_lock, flags);
	if (a->logon->half)
		gb_se_part_logons(a->logon, gone);
	if (b->logon->half)
		gb_se_part_logons(b->logon, gone + 2);
	a->logon->token = own[0];
	b->logon->token = own[1];
	a->logon->half = b->logon;
	b->logon->half = a->logon;
	spin_unlock_irqrestore(&gb_se_logon_lock, flags);
	gb_se_put_tokens(gone, ARRAY_SIZE(gone));
	return STATUS_SUCCESS;
}

/*
 * A new token each time: a primary one for the operating system, and for everybody else one that only
 * tells who it is.
 */
static NTSTATUS gb_se_out_other_half(bool is_kernel, u64 out_ptr, u32 len, u64 ret_ptr, struct gb_se_token *tok)
{
	const bool primary = is_kernel || gb_se_caller_has_priv(GB_SE_TCB_PRIVILEGE);
	struct gb_se_token *other, *copy;
	HANDLE h = NULL;
	NTSTATUS st;
	u64 value;

	st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(value));
	if (!NT_SUCCESS(st))
		return st;
	if (len != sizeof(value))
		return STATUS_INFO_LENGTH_MISMATCH;
	other = gb_se_other_half(tok);
	if (!other)
		return STATUS_NO_SUCH_LOGON_SESSION;
	st = gb_se_duplicate_token_obj(other, primary ? GB_TOKEN_PRIMARY : GB_TOKEN_IMPERSONATION,
				       primary ? 0 : GB_SEC_IDENTIFICATION, false, false, &copy);
	gb_ob_dereference(other);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_create_handle(copy, GB_TOKEN_ALL_ACCESS, is_kernel ? GB_OBJ_KERNEL_HANDLE : 0, &h);
	gb_ob_dereference(copy);
	if (!NT_SUCCESS(st))
		return st;
	value = (u64)(uintptr_t)h;
	st = gb_se_copy_out(is_kernel, out_ptr, &value, sizeof(value));
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	return st;
}

static NTSTATUS gb_se_query_token_common(HANDLE tok_h, u32 info_class, u64 out_ptr,
					 u32 len, u64 ret_ptr, bool is_kernel)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	if (!is_kernel && !ret_ptr)
		return STATUS_ACCESS_VIOLATION;

	st = gb_se_ref_token_handle(tok_h, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (info_class == GB_TOKEN_INFO_LINKED_TOKEN) { /* looks at the caller's token, which may be this one */
		st = gb_se_out_other_half(is_kernel, out_ptr, len, ret_ptr, tok);
		gb_se_dereference_token(tok);
		return st;
	}

	down_read(&tok->lock);
	switch (info_class) {
	case GB_TOKEN_INFO_USER:
		st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 16, tok->user_attributes, &tok->user);
		break;
	case GB_TOKEN_INFO_GROUPS:
		st = gb_se_out_groups(is_kernel, out_ptr, len, ret_ptr, tok->groups,
				      tok->group_count, false);
		break;
	case GB_TOKEN_INFO_PRIVILEGES:
		st = gb_se_out_privs(is_kernel, out_ptr, len, ret_ptr, tok->privileges,
				     tok->privilege_count);
		break;
	case GB_TOKEN_INFO_OWNER:
		st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 8, 0, &tok->owner);
		break;
	case GB_TOKEN_INFO_PRIMARY_GROUP:
		st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 8, 0,
					  &tok->primary_group);
		break;
	case GB_TOKEN_INFO_DEFAULT_DACL: {
		u32 dacl_len = tok->default_dacl ? tok->default_dacl_len : 0;
		u32 req = 8U + dacl_len;
		u8 *buf;

		st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < req) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		buf = kzalloc(req, GFP_KERNEL);
		if (!buf) {
			st = STATUS_NO_MEMORY;
			break;
		}
		if (dacl_len > 0) {
			*(u64 *)buf = out_ptr + 8U;
			memcpy(buf + 8U, tok->default_dacl, dacl_len);
		}
		st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
		kfree(buf);
		break;
	}
	case GB_TOKEN_INFO_SOURCE: {
		u8 src[16];

		st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(src));
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < sizeof(src)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		memcpy(src, tok->source_name, 8);
		memcpy(src + 8, &tok->source_id, 8);
		st = gb_se_copy_out(is_kernel, out_ptr, src, sizeof(src));
		break;
	}
	case GB_TOKEN_INFO_TYPE:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->token_type);
		break;
	case GB_TOKEN_INFO_IMPERSONATION_LEVEL:
		if (tok->token_type != GB_TOKEN_IMPERSONATION) {
			st = STATUS_INVALID_INFO_CLASS;
			break;
		}
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->impersonation_level);
		break;
	case GB_TOKEN_INFO_STATISTICS: {
		u8 stats[56];

		st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(stats));
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < sizeof(stats)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		memset(stats, 0, sizeof(stats));
		*(u64 *)(stats + 0) = tok->token_id;
		*(u64 *)(stats + 8) = tok->auth_id;
		*(s64 *)(stats + 16) = tok->expiration_time;
		*(u32 *)(stats + 24) = tok->token_type;
		*(u32 *)(stats + 28) = tok->impersonation_level;
		*(u32 *)(stats + 32) = 0x1000U;
		*(u32 *)(stats + 40) = tok->group_count;
		*(u32 *)(stats + 44) = tok->privilege_count;
		*(u64 *)(stats + 48) = tok->modified_id;
		st = gb_se_copy_out(is_kernel, out_ptr, stats, sizeof(stats));
		break;
	}
	case GB_TOKEN_INFO_RESTRICTED_SIDS:
		st = gb_se_out_groups(is_kernel, out_ptr, len, ret_ptr, tok->restricted_sids,
				      tok->restricted_sid_count, false);
		break;
	case GB_TOKEN_INFO_CAPABILITIES:
		st = gb_se_out_groups(is_kernel, out_ptr, len, ret_ptr, tok->capabilities,
				      tok->capability_count, false);
		break;
	case GB_TOKEN_INFO_DEVICE_GROUPS:
	case GB_TOKEN_INFO_RESTRICTED_DEVICE_GROUPS:
		st = gb_se_out_groups(is_kernel, out_ptr, len, ret_ptr, NULL, 0, false);
		break;
	case GB_TOKEN_INFO_SESSION_ID:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->session_id);
		break;
	case GB_TOKEN_INFO_GROUPS_AND_PRIVILEGES:
		st = gb_se_out_groups_and_privs(is_kernel, out_ptr, len, ret_ptr, tok);
		break;
	case GB_TOKEN_INFO_SANDBOX_INERT:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->sandbox_inert);
		break;
	case GB_TOKEN_INFO_ORIGIN:
		st = gb_se_out_u64(is_kernel, out_ptr, len, ret_ptr,
				   tok->origin_luid ? tok->origin_luid : tok->auth_id);
		break;
	case GB_TOKEN_INFO_ELEVATION_TYPE:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, gb_se_elevation_type(tok));
		break;
	case GB_TOKEN_INFO_ELEVATION: {
		u32 val = tok->elevated ? 1U : 0U;

		st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(val));
		if (!NT_SUCCESS(st))
			break;
		if (len != sizeof(val)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (!out_ptr) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = gb_se_copy_out(is_kernel, out_ptr, &val, sizeof(val));
		break;
	}
	case GB_TOKEN_INFO_HAS_RESTRICTIONS: {
		u8 val = tok->is_restricted ? 1U : 0U;

		st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(val));
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < sizeof(val)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		st = gb_se_copy_out(is_kernel, out_ptr, &val, sizeof(val));
		break;
	}
	case GB_TOKEN_INFO_IS_RESTRICTED:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->is_restricted);
		break;
	case GB_TOKEN_INFO_ACCESS_INFORMATION: {
		/*
		 * TOKEN_ACCESS_INFORMATION (x64, 0x58 bytes header) followed by
		 * SID_AND_ATTRIBUTES_HASH blocks (272 bytes each) + arrays + SIDs + privileges.
		 */
		u32 sid_cnt = 1U + tok->group_count;
		u32 r_cnt = tok->restricted_sid_count;
		u32 c_cnt = tok->capability_count;
		u32 hash_sz = 272U; /* u32 SidCount, u32 pad, u64 SidAttr, u64 Hash[32] */
		u32 off = 0x58U;
		u32 sid_hash_off = off;
		u32 restr_hash_off, cap_hash_off, privs_off;
		u32 sid_arr_off, restr_arr_off, cap_arr_off;
		u32 pkg_off = 0, trust_off = 0, data_off, req, i;
		u8 *buf;

		off += hash_sz;
		restr_hash_off = off;
		off += hash_sz;
		cap_hash_off = off;
		off += hash_sz;
		privs_off = off;
		off += ALIGN(4U + tok->privilege_count * 12U, 8U);
		sid_arr_off = off;
		off += sid_cnt * 16U;
		restr_arr_off = off;
		off += r_cnt * 16U;
		cap_arr_off = off;
		off += c_cnt * 16U;
		data_off = off;
		off += ALIGN(tok->user.len, 4U);
		for (i = 0; i < tok->group_count; i++)
			off += ALIGN(tok->groups[i].sid.len, 4U);
		for (i = 0; i < r_cnt; i++)
			off += ALIGN(tok->restricted_sids[i].sid.len, 4U);
		for (i = 0; i < c_cnt; i++)
			off += ALIGN(tok->capabilities[i].sid.len, 4U);
		if (tok->is_app_container && tok->app_container_sid.len >= 8) {
			pkg_off = off;
			off += ALIGN(tok->app_container_sid.len, 4U);
		}
		if (tok->trust_level_sid.len >= 8) {
			trust_off = off;
			off += ALIGN(tok->trust_level_sid.len, 4U);
		}
		req = off;
		st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < req) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		buf = kzalloc(req, GFP_KERNEL);
		if (!buf) {
			st = STATUS_NO_MEMORY;
			break;
		}
		*(u64 *)(buf + 0x00) = out_ptr + sid_hash_off;
		*(u64 *)(buf + 0x08) = out_ptr + restr_hash_off;
		*(u64 *)(buf + 0x10) = out_ptr + privs_off;
		*(u64 *)(buf + 0x18) = tok->auth_id;
		*(u32 *)(buf + 0x20) = tok->token_type;
		*(u32 *)(buf + 0x24) = tok->impersonation_level;
		*(u32 *)(buf + 0x28) = tok->mandatory_policy;
		*(u32 *)(buf + 0x2C) = tok->is_app_container ? 0x4000U : 0U;
		*(u32 *)(buf + 0x30) = tok->app_container_number;
		*(u64 *)(buf + 0x38) = pkg_off ? (out_ptr + pkg_off) : 0;
		*(u64 *)(buf + 0x40) = out_ptr + cap_hash_off;
		*(u64 *)(buf + 0x48) = trust_off ? (out_ptr + trust_off) : 0;

		/* Populate SidHash / RestrictedSidHash / CapabilitiesHash */
		*(u32 *)(buf + sid_hash_off) = sid_cnt;
		*(u64 *)(buf + sid_hash_off + 8) = out_ptr + sid_arr_off;
		*(u32 *)(buf + restr_hash_off) = r_cnt;
		*(u64 *)(buf + restr_hash_off + 8) = r_cnt ? (out_ptr + restr_arr_off) : 0;
		*(u32 *)(buf + cap_hash_off) = c_cnt;
		*(u64 *)(buf + cap_hash_off + 8) = c_cnt ? (out_ptr + cap_arr_off) : 0;

		/* Privileges */
		*(u32 *)(buf + privs_off) = tok->privilege_count;
		for (i = 0; i < tok->privilege_count; i++) {
			struct gb_luid_and_attrs_u *la =
				(struct gb_luid_and_attrs_u *)(buf + privs_off + 4U + i * 12U);
			la->luid = tok->privileges[i].luid;
			la->attributes = tok->privileges[i].attributes;
		}

		/* SID arrays & bodies */
		off = data_off;
		{
			struct gb_sid_and_attrs_u *sa =
				(struct gb_sid_and_attrs_u *)(buf + sid_arr_off);

			sa[0].sid = out_ptr + off;
			sa[0].attributes = 0;
			memcpy(buf + off, tok->user.bytes, tok->user.len);
			off += ALIGN(tok->user.len, 4U);
			for (i = 0; i < tok->group_count; i++) {
				sa[i + 1].sid = out_ptr + off;
				sa[i + 1].attributes = tok->groups[i].attributes;
				memcpy(buf + off, tok->groups[i].sid.bytes,
				       tok->groups[i].sid.len);
				off += ALIGN(tok->groups[i].sid.len, 4U);
			}
		}
		for (i = 0; i < r_cnt; i++) {
			struct gb_sid_and_attrs_u *sa =
				(struct gb_sid_and_attrs_u *)(buf + restr_arr_off + i * 16U);
			sa->sid = out_ptr + off;
			sa->attributes = tok->restricted_sids[i].attributes;
			memcpy(buf + off, tok->restricted_sids[i].sid.bytes,
			       tok->restricted_sids[i].sid.len);
			off += ALIGN(tok->restricted_sids[i].sid.len, 4U);
		}
		for (i = 0; i < c_cnt; i++) {
			struct gb_sid_and_attrs_u *sa =
				(struct gb_sid_and_attrs_u *)(buf + cap_arr_off + i * 16U);
			sa->sid = out_ptr + off;
			sa->attributes = tok->capabilities[i].attributes;
			memcpy(buf + off, tok->capabilities[i].sid.bytes,
			       tok->capabilities[i].sid.len);
			off += ALIGN(tok->capabilities[i].sid.len, 4U);
		}
		if (pkg_off)
			memcpy(buf + pkg_off, tok->app_container_sid.bytes,
			       tok->app_container_sid.len);
		if (trust_off)
			memcpy(buf + trust_off, tok->trust_level_sid.bytes,
			       tok->trust_level_sid.len);

		st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
		kfree(buf);
		break;
	}
	case GB_TOKEN_INFO_VIRTUALIZATION_ALLOWED:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->virtualization_allowed);
		break;
	case GB_TOKEN_INFO_VIRTUALIZATION_ENABLED:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->virtualization_enabled);
		break;
	case GB_TOKEN_INFO_UI_ACCESS:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->ui_access);
		break;
	case GB_TOKEN_INFO_IS_APP_CONTAINER:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->is_app_container);
		break;
	case GB_TOKEN_INFO_APP_CONTAINER_NUMBER:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->app_container_number);
		break;
	case GB_TOKEN_INFO_PRIVATE_NAMESPACE:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->private_namespace);
		break;
	case GB_TOKEN_INFO_CHILD_PROCESS_FLAGS:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->child_process_flags);
		break;
	case GB_TOKEN_INFO_IS_LESS_PRIV_AC:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->is_less_privileged_ac);
		break;
	case GB_TOKEN_INFO_IS_SANDBOXED:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr,
				   (tok->is_app_container || tok->is_restricted) ? 1U : 0U);
		break;
	case GB_TOKEN_INFO_IS_APP_SILO:
	case GB_TOKEN_INFO_LEARNING_MODE:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, 0);
		break;
	case GB_TOKEN_INFO_INTEGRITY_LEVEL:
		st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 16, GB_LABEL_ON,
					  &tok->integrity);
		break;
	case GB_TOKEN_INFO_MANDATORY_POLICY:
		st = gb_se_out_u32(is_kernel, out_ptr, len, ret_ptr, tok->mandatory_policy);
		break;
	case GB_TOKEN_INFO_LOGON_SID:
		st = gb_se_out_groups(is_kernel, out_ptr, len, ret_ptr, tok->groups,
				      tok->group_count, true);
		break;
	case GB_TOKEN_INFO_APP_CONTAINER_SID:
		if (tok->is_app_container && tok->app_container_sid.len >= 8)
			st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 8, 0,
						  &tok->app_container_sid);
		else
			st = gb_se_out_u64(is_kernel, out_ptr, len, ret_ptr, 0);
		break;
	case GB_TOKEN_INFO_PROCESS_TRUST_LEVEL:
		if (tok->trust_level_sid.len >= 8)
			st = gb_se_out_sid_struct(is_kernel, out_ptr, len, ret_ptr, 8, 0,
						  &tok->trust_level_sid);
		else
			st = gb_se_out_u64(is_kernel, out_ptr, len, ret_ptr, 0);
		break;
	case GB_TOKEN_INFO_BNO_ISOLATION: {
		u32 pfx_bytes = (tok->bno_isolation_prefix && tok->bno_isolation_prefix_bytes) ?
				(u32)tok->bno_isolation_prefix_bytes + sizeof(WCHAR) : 0;
		u32 req = 16U + pfx_bytes;
		u8 *buf;

		st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < req) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		buf = kzalloc(req, GFP_KERNEL);
		if (!buf) {
			st = STATUS_NO_MEMORY;
			break;
		}
		if (pfx_bytes > 0) {
			*(u64 *)(buf + 0) = out_ptr + 16U;
			memcpy(buf + 16U, tok->bno_isolation_prefix, pfx_bytes);
		}
		buf[8] = tok->bno_isolation_enabled ? 1 : 0;
		st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
		kfree(buf);
		break;
	}
	case GB_TOKEN_INFO_LOGGING_INFORMATION: {
		/* Minimal TOKEN_LOGGING_INFORMATION (x64, 0x38 bytes) + user/pkg SIDs */
		u32 user_off = 0x38U;
		u32 pkg_off = user_off + ALIGN(tok->user.len, 4U);
		u32 req = pkg_off + (tok->is_app_container ? ALIGN(tok->app_container_sid.len, 4U) : 0);
		u8 *buf;

		st = gb_se_write_ret_len(is_kernel, ret_ptr, req);
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < req) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		buf = kzalloc(req, GFP_KERNEL);
		if (!buf) {
			st = STATUS_NO_MEMORY;
			break;
		}
		*(u32 *)(buf + 0x00) = tok->token_type;
		*(u32 *)(buf + 0x04) = tok->impersonation_level;
		*(u64 *)(buf + 0x08) = out_ptr + user_off;
		memcpy(buf + user_off, tok->user.bytes, tok->user.len);
		if (tok->is_app_container && tok->app_container_sid.len >= 8) {
			*(u64 *)(buf + 0x10) = out_ptr + pkg_off;
			memcpy(buf + pkg_off, tok->app_container_sid.bytes,
			       tok->app_container_sid.len);
		}
		*(u32 *)(buf + 0x18) = tok->session_id;
		*(u32 *)(buf + 0x1C) = tok->app_container_number;
		*(u32 *)(buf + 0x20) = tok->is_app_container;
		*(u32 *)(buf + 0x24) = tok->is_restricted;
		*(u64 *)(buf + 0x28) = tok->auth_id;
		st = gb_se_copy_out(is_kernel, out_ptr, buf, req);
		kfree(buf);
		break;
	}
	case GB_TOKEN_INFO_SECURITY_ATTRIBUTES: {
		NTSTATUS written;
		u32 need;

		st = gb_se_attrs_copy_out(tok->attrs, 0, 0, is_kernel, out_ptr, len, &need);
		written = gb_se_write_ret_len(is_kernel, ret_ptr, need);
		if (!NT_SUCCESS(written))
			st = written;
		break;
	}
	case GB_TOKEN_INFO_USER_CLAIM_ATTRS:
	case GB_TOKEN_INFO_DEVICE_CLAIM_ATTRS:
	case GB_TOKEN_INFO_RESTR_USER_CLAIM_ATTRS:
	case GB_TOKEN_INFO_RESTR_DEVICE_CLAIM_ATTRS:
	case GB_TOKEN_INFO_SINGLETON_ATTRIBUTES: {
		u8 hdr[16];

		st = gb_se_write_ret_len(is_kernel, ret_ptr, sizeof(hdr));
		if (!NT_SUCCESS(st))
			break;
		if (!out_ptr || len < sizeof(hdr)) {
			st = STATUS_BUFFER_TOO_SMALL;
			break;
		}
		memset(hdr, 0, sizeof(hdr));
		*(u16 *)hdr = 1; /* CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1 */
		st = gb_se_copy_out(is_kernel, out_ptr, hdr, sizeof(hdr));
		break;
	}
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
	up_read(&tok->lock);
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtQueryInformationToken(const u64 *a)
{
	return gb_se_query_token_common((HANDLE)(uintptr_t)a[0], (u32)a[1],
					a[2], (u32)a[3], a[4], false);
}

NTSTATUS gb_se_query_token_kernel(HANDLE token_h, ULONG info_class, PVOID buf,
				  ULONG len, PULONG ret_len)
{
	NTSTATUS st = gb_se_query_token_common(token_h, info_class,
					       (u64)(uintptr_t)buf, len,
					       (u64)(uintptr_t)ret_len, true);

	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) &&
		     st != STATUS_BUFFER_TOO_SMALL)) {
		static DEFINE_SPINLOCK(qseen_lock);
		static struct {
			pid_t pid;
			u32 info_class;
			u32 st;
		} qseen[32];
		static unsigned int qseen_next;
		pid_t pid = task_pid_vnr(current);
		unsigned long flags;
		bool is_new = true;
		u32 i;

		spin_lock_irqsave(&qseen_lock, flags);
		for (i = 0; i < ARRAY_SIZE(qseen); i++) {
			if (qseen[i].pid == pid && qseen[i].info_class == info_class &&
			    qseen[i].st == (u32)st) {
				is_new = false;
				break;
			}
		}
		if (is_new) {
			unsigned int slot = qseen_next++ % ARRAY_SIZE(qseen);

			qseen[slot].pid = pid;
			qseen[slot].info_class = info_class;
			qseen[slot].st = (u32)st;
		}
		spin_unlock_irqrestore(&qseen_lock, flags);
		if (is_new)
			pr_info("glassbone[se]: kquerytok comm=%s pid=%d h=%px class=%u len=%u ret=%u st=%08x\n",
				current->comm, pid, token_h, info_class, len,
				ret_len ? *ret_len : 0U, (u32)st);
	}
	return st;
}

bool gb_se_process_has_sid(PEPROCESS process, const void *sid)
{
	const u8 *raw = sid;
	struct gb_se_token *token = gb_se_reference_primary_token(process);
	struct gb_se_sid wanted;
	bool has;

	if (!token)
		return false;
	gb_se_sid_set(&wanted, raw, (u8)(8U + (size_t)raw[1] * 4U));
	down_read(&token->lock);
	has = gb_se_token_matches_sid_locked(token, &wanted, false);
	up_read(&token->lock);
	gb_se_dereference_token(token);
	return has;
}

NTSTATUS gb_se_check_token_membership_kernel(HANDLE token_h, PVOID sid,
					     BOOLEAN *is_member)
{
	const u8 *raw = sid;
	struct gb_se_sid target_sid;
	struct gb_se_token *tok = NULL;
	char user_s[40] = "none", target_s[40] = "none";
	u32 grp_cnt = 0, restr_cnt = 0;
	bool matched;
	NTSTATUS st;

	if (!sid || !is_member)
		return STATUS_INVALID_PARAMETER;
	*is_member = 0;

	if (raw[0] != SID_REVISION || raw[1] > GB_SE_MAX_SID_SUBAUTHS)
		return STATUS_INVALID_SID;
	gb_se_sid_set(&target_sid, raw, (u8)(8U + (size_t)raw[1] * 4U));

	st = gb_se_ref_token_handle(token_h ? token_h : GB_CURRENT_EFFECTIVE_TOKEN_HANDLE,
				    &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;

	down_read(&tok->lock);
	matched = gb_se_token_matches_sid_locked(tok, &target_sid, false);
	if (matched && tok->restricted_sid_count > 0 && !tok->write_restricted) {
		u32 i;
		bool restr_match = false;

		for (i = 0; i < tok->restricted_sid_count; i++) {
			u32 a = tok->restricted_sids[i].attributes;

			if (!(a & GB_SE_GROUP_ENABLED) || (a & GB_SE_GROUP_USE_FOR_DENY_ONLY))
				continue;
			if (gb_se_sid_equal(&tok->restricted_sids[i].sid, &target_sid)) {
				restr_match = true;
				break;
			}
		}
		matched = restr_match;
	}
	if (!matched && unlikely(gb_trace_session && (current->flags & PF_KTHREAD))) {
		grp_cnt = tok->group_count;
		restr_cnt = tok->restricted_sid_count;
		gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
		gb_se_sid_summary(&target_sid, target_s, sizeof(target_s));
	}
	up_read(&tok->lock);
	gb_ob_dereference(tok);

	if (!matched && unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		pr_info_ratelimited("glassbone[se]: kcheckmember false comm=%s pid=%d h=%px user=%s target=%s grp=%u restr=%u\n",
				    current->comm, task_pid_vnr(current), token_h,
				    user_s, target_s, grp_cnt, restr_cnt);

	*is_member = matched ? 1 : 0;
	return STATUS_SUCCESS;
}

/* Whether a program with this token needs capabilities, STATUS_NOT_APPCONTAINER if not. NULL: the caller's */
NTSTATUS gb_se_needs_capability(HANDLE token)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st = gb_se_ref_token_handle(token ? token : GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL);

	if (st)
		return st;
	if (token && tok->token_type != GB_TOKEN_IMPERSONATION)
		st = STATUS_NO_IMPERSONATION_TOKEN;
	else if (!tok->is_app_container)
		st = STATUS_NOT_APPCONTAINER;
	gb_ob_dereference(tok);
	return st;
}

/* ---- NtSetInformationToken ---- */

struct gb_se_attrs *gb_se_token_attrs(PVOID token)
{
	struct gb_se_token *tok = token;
	struct gb_se_attrs *attrs;

	if (!tok)
		return NULL;
	down_read(&tok->lock);
	attrs = gb_se_attrs_get(tok->attrs);
	up_read(&tok->lock);
	return attrs;
}

/* TokenSecurityAttributes: the arguments, then the privilege, then their meaning */
static NTSTATUS gb_se_set_security_attributes(struct gb_se_token *tok, ACCESS_MASK granted,
					      u64 info_ptr, u32 len)
{
	struct gb_se_attr_change *change;
	struct gb_se_attrs *attrs;
	NTSTATUS st;

	if (!info_ptr || len < 2U * sizeof(u64))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (!(granted & GB_TOKEN_ADJUST_DEFAULT))
		return STATUS_ACCESS_DENIED;
	st = gb_se_attr_change_capture(info_ptr, &change);
	if (!NT_SUCCESS(st))
		return st;
	if (gb_se_caller_has_priv(GB_SE_TCB_PRIVILEGE)) {
		down_write(&tok->lock);
		st = gb_se_attrs_apply(tok->attrs, change, &attrs);
		if (NT_SUCCESS(st)) {
			gb_se_attrs_put(tok->attrs);
			tok->attrs = attrs;
			tok->modified_id = gb_se_alloc_luid();
		}
		up_write(&tok->lock);
	} else {
		st = STATUS_PRIVILEGE_NOT_HELD;
	}
	gb_se_attr_change_free(change);
	return st;
}

NTSTATUS gb_svc_NtSetInformationToken(const u64 *a)
{
	HANDLE tok_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 info_ptr = a[2];
	u32 len = (u32)a[3];
	struct gb_se_token *tok = NULL;
	ACCESS_MASK granted = 0;
	NTSTATUS st;

	st = gb_se_ref_token_handle(tok_h, &tok, &granted);
	if (!NT_SUCCESS(st))
		return st;

	switch (info_class) {
	case GB_TOKEN_INFO_SECURITY_ATTRIBUTES:
		st = gb_se_set_security_attributes(tok, granted, info_ptr, len);
		break;
	case GB_TOKEN_INFO_SESSION_ID: {
		u32 sid_val = 0;

		if (!info_ptr || len < sizeof(sid_val)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&sid_val, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(sid_val))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		down_write(&tok->lock);
		tok->session_id = sid_val;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_OWNER:
	case GB_TOKEN_INFO_PRIMARY_GROUP: {
		u64 sid_ptr = 0;
		struct gb_se_sid sid;

		if (!info_ptr || len < sizeof(sid_ptr)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&sid_ptr, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(sid_ptr))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = gb_se_copy_sid_from_user(sid_ptr, &sid);
		if (!NT_SUCCESS(st))
			break;
		down_write(&tok->lock);
		if (info_class == GB_TOKEN_INFO_OWNER)
			tok->owner = sid;
		else
			tok->primary_group = sid;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_DEFAULT_DACL: {
		u64 acl_ptr = 0;
		u8 *new_dacl = NULL;
		u32 new_len = 0;

		if (!info_ptr || len < sizeof(acl_ptr)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&acl_ptr, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(acl_ptr))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (acl_ptr) {
			st = gb_se_copy_acl_from_user(acl_ptr, &new_dacl, &new_len);
			if (!NT_SUCCESS(st))
				break;
		}
		down_write(&tok->lock);
		kfree(tok->default_dacl);
		tok->default_dacl = new_dacl;
		tok->default_dacl_len = new_len;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_INTEGRITY_LEVEL: {
		struct gb_sid_and_attrs_u sa;
		struct gb_se_sid sid;
		u32 i;

		if (!info_ptr || len < sizeof(sa)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&sa, (const void __user *)(uintptr_t)info_ptr, sizeof(sa))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		st = gb_se_copy_sid_from_user(sa.sid, &sid);
		if (!NT_SUCCESS(st))
			break;
		down_write(&tok->lock);
		tok->integrity = sid;
		for (i = 0; i < tok->group_count; i++) {
			if (tok->groups[i].attributes & GB_SE_GROUP_INTEGRITY) {
				tok->groups[i].sid = sid;
				break;
			}
		}
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_MANDATORY_POLICY: {
		u32 pol = 0;

		if (!info_ptr || len < sizeof(pol)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&pol, (const void __user *)(uintptr_t)info_ptr, sizeof(pol))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		down_write(&tok->lock);
		tok->mandatory_policy = pol;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_SANDBOX_INERT:
	case GB_TOKEN_INFO_VIRTUALIZATION_ALLOWED:
	case GB_TOKEN_INFO_VIRTUALIZATION_ENABLED:
	case GB_TOKEN_INFO_UI_ACCESS:
	case GB_TOKEN_INFO_PRIVATE_NAMESPACE:
	case GB_TOKEN_INFO_CHILD_PROCESS_FLAGS:
	case GB_TOKEN_INFO_IS_LESS_PRIV_AC: {
		u32 val = 0;

		if (!info_ptr || len < sizeof(val)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&val, (const void __user *)(uintptr_t)info_ptr, sizeof(val))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		down_write(&tok->lock);
		switch (info_class) {
		case GB_TOKEN_INFO_SANDBOX_INERT:
			tok->sandbox_inert = val ? 1U : 0U;
			break;
		case GB_TOKEN_INFO_VIRTUALIZATION_ALLOWED:
			tok->virtualization_allowed = val ? 1U : 0U;
			break;
		case GB_TOKEN_INFO_VIRTUALIZATION_ENABLED:
			tok->virtualization_enabled = val ? 1U : 0U;
			break;
		case GB_TOKEN_INFO_UI_ACCESS:
			tok->ui_access = val ? 1U : 0U;
			break;
		case GB_TOKEN_INFO_PRIVATE_NAMESPACE:
			tok->private_namespace = val ? 1U : 0U;
			break;
		case GB_TOKEN_INFO_CHILD_PROCESS_FLAGS:
			tok->child_process_flags = val;
			break;
		case GB_TOKEN_INFO_IS_LESS_PRIV_AC:
			tok->is_less_privileged_ac = val ? 1U : 0U;
			break;
		}
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_ORIGIN: {
		u64 luid = 0;

		if (!info_ptr || len < sizeof(luid)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&luid, (const void __user *)(uintptr_t)info_ptr, sizeof(luid))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		down_write(&tok->lock);
		tok->origin_luid = luid;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_LINKED_TOKEN: {
		u64 lh_val = 0;
		struct gb_se_token *other;

		if (len != sizeof(lh_val)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&lh_val, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(lh_val))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		if (!gb_se_caller_has_priv(GB_SE_CREATE_TOKEN_PRIVILEGE)) {
			st = STATUS_PRIVILEGE_NOT_HELD;
			break;
		}
		st = gb_se_ref_token_handle((HANDLE)(uintptr_t)lh_val, &other, NULL);
		if (!NT_SUCCESS(st))
			break;
		st = gb_se_pair_logons(tok, other);
		gb_ob_dereference(other);
		break;
	}
	case GB_TOKEN_INFO_PROCESS_TRUST_LEVEL: {
		u64 sid_ptr = 0;
		struct gb_se_sid sid;

		if (!info_ptr || len < sizeof(sid_ptr)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(&sid_ptr, (const void __user *)(uintptr_t)info_ptr,
				   sizeof(sid_ptr))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		memset(&sid, 0, sizeof(sid));
		if (sid_ptr) {
			st = gb_se_copy_sid_from_user(sid_ptr, &sid);
			if (!NT_SUCCESS(st))
				break;
		}
		down_write(&tok->lock);
		tok->trust_level_sid = sid;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
		break;
	}
	case GB_TOKEN_INFO_BNO_ISOLATION: {
		u8 bno[16];
		u64 pfx_ptr;
		WCHAR *new_pfx = NULL;
		u16 new_bytes = 0;

		if (!info_ptr || len < sizeof(bno)) {
			st = STATUS_INFO_LENGTH_MISMATCH;
			break;
		}
		if (copy_from_user(bno, (const void __user *)(uintptr_t)info_ptr, sizeof(bno))) {
			st = STATUS_ACCESS_VIOLATION;
			break;
		}
		pfx_ptr = *(u64 *)bno;
		if (pfx_ptr) {
			WCHAR tmp[128];
			u32 n = 0;

			while (n < 127) {
				if (copy_from_user(&tmp[n],
						   (const void __user *)(uintptr_t)(pfx_ptr +
										    n * 2),
						   2)) {
					st = STATUS_ACCESS_VIOLATION;
					goto bno_done;
				}
				if (tmp[n] == 0)
					break;
				n++;
			}
			tmp[n] = 0;
			new_bytes = (u16)(n * sizeof(WCHAR));
			new_pfx = kmemdup(tmp, new_bytes + sizeof(WCHAR), GFP_KERNEL);
			if (!new_pfx) {
				st = STATUS_NO_MEMORY;
				goto bno_done;
			}
		}
		down_write(&tok->lock);
		kfree(tok->bno_isolation_prefix);
		tok->bno_isolation_prefix = new_pfx;
		tok->bno_isolation_prefix_bytes = new_bytes;
		tok->bno_isolation_enabled = bno[8] ? 1U : 0U;
		tok->modified_id = gb_se_alloc_luid();
		up_write(&tok->lock);
		st = STATUS_SUCCESS;
bno_done:
		break;
	}
	case GB_TOKEN_INFO_SESSION_REFERENCE:
	case GB_TOKEN_INFO_AUDIT_POLICY:
		st = STATUS_SUCCESS;
		break;
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}

	gb_ob_dereference(tok);
	return st;
}

/* ---- NtAdjustPrivilegesToken ---- */

NTSTATUS gb_svc_NtAdjustPrivilegesToken(const u64 *a)
{
	HANDLE tok_h = (HANDLE)(uintptr_t)a[0];
	bool disable_all = (a[1] & 0xFF) != 0;
	u64 new_state_ptr = a[2];
	u32 prev_buf_len = (u32)a[3];
	u64 prev_state_ptr = a[4];
	u64 ret_len_ptr = a[5];
	struct gb_se_token *tok = NULL;
	struct gb_se_priv *req_privs = NULL;
	struct gb_se_priv *prev_list = NULL;
	u32 req_cnt = 0, prev_cnt = 0, i, j;
	bool all_assigned = true;
	NTSTATUS st;

	if (!disable_all && !new_state_ptr)
		return STATUS_INVALID_PARAMETER;

	st = gb_se_ref_token_handle(tok_h, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;

	if (!disable_all) {
		st = gb_se_copy_privs_from_user(new_state_ptr, &req_privs, &req_cnt);
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(tok);
			return st;
		}
	}

	down_write(&tok->lock);

	if (prev_state_ptr) {
		u32 max_prev = disable_all ? tok->privilege_count : req_cnt;

		if (max_prev > 0) {
			prev_list = kcalloc(max_prev, sizeof(*prev_list), GFP_KERNEL);
			if (!prev_list) {
				up_write(&tok->lock);
				kfree(req_privs);
				gb_ob_dereference(tok);
				return STATUS_NO_MEMORY;
			}
		}
	}

	/* First pass: collect previous states and verify output buffer size before mutating */
	if (disable_all) {
		for (i = 0; i < tok->privilege_count; i++) {
			if (tok->privileges[i].attributes & GB_SE_PRIV_ENABLED) {
				if (prev_list)
					prev_list[prev_cnt] = tok->privileges[i];
				prev_cnt++;
			}
		}
	} else {
		for (j = 0; j < req_cnt; j++) {
			bool found = false;

			for (i = 0; i < tok->privilege_count; i++) {
				if (tok->privileges[i].luid == req_privs[j].luid) {
					found = true;
					if (prev_list)
						prev_list[prev_cnt] = tok->privileges[i];
					prev_cnt++;
					break;
				}
			}
			if (!found)
				all_assigned = false;
		}
	}

	if (prev_state_ptr) {
		u32 needed = 4U + prev_cnt * 12U;

		if (ret_len_ptr &&
		    copy_to_user((void __user *)(uintptr_t)ret_len_ptr, &needed, sizeof(needed))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_unlock;
		}
		if (prev_buf_len < needed) {
			st = STATUS_BUFFER_TOO_SMALL;
			goto out_unlock;
		}
	} else if (ret_len_ptr) {
		u32 zero = 0;

		if (copy_to_user((void __user *)(uintptr_t)ret_len_ptr, &zero, sizeof(zero))) {
			st = STATUS_ACCESS_VIOLATION;
			goto out_unlock;
		}
	}

	/* Second pass: apply mutations */
	if (disable_all) {
		for (i = 0; i < tok->privilege_count; i++)
			tok->privileges[i].attributes &= ~GB_SE_PRIV_ENABLED;
	} else {
		u32 keep = 0;

		for (j = 0; j < req_cnt; j++) {
			for (i = 0; i < tok->privilege_count; i++) {
				if (tok->privileges[i].luid != req_privs[j].luid)
					continue;
				if (req_privs[j].attributes & GB_SE_PRIV_REMOVED) {
					tok->privileges[i].attributes |= GB_SE_PRIV_REMOVED;
				} else if (req_privs[j].attributes & GB_SE_PRIV_ENABLED) {
					tok->privileges[i].attributes |= GB_SE_PRIV_ENABLED;
				} else {
					tok->privileges[i].attributes &= ~GB_SE_PRIV_ENABLED;
				}
				break;
			}
		}
		for (i = 0; i < tok->privilege_count; i++) {
			if (!(tok->privileges[i].attributes & GB_SE_PRIV_REMOVED))
				tok->privileges[keep++] = tok->privileges[i];
		}
		tok->privilege_count = keep;
	}
	tok->modified_id = gb_se_alloc_luid();

	if (prev_state_ptr) {
		u32 needed = 4U + prev_cnt * 12U;
		u8 *out_buf = kzalloc(needed, GFP_KERNEL);

		if (!out_buf) {
			st = STATUS_NO_MEMORY;
			goto out_unlock;
		}
		*(u32 *)out_buf = prev_cnt;
		for (i = 0; i < prev_cnt; i++) {
			struct gb_luid_and_attrs_u *la =
				(struct gb_luid_and_attrs_u *)(out_buf + 4U + i * 12U);

			la->luid = prev_list[i].luid;
			la->attributes = prev_list[i].attributes;
		}
		if (copy_to_user((void __user *)(uintptr_t)prev_state_ptr, out_buf, needed)) {
			kfree(out_buf);
			st = STATUS_ACCESS_VIOLATION;
			goto out_unlock;
		}
		kfree(out_buf);
	}

	st = all_assigned ? STATUS_SUCCESS : STATUS_NOT_ALL_ASSIGNED;
out_unlock:
	up_write(&tok->lock);
	kfree(prev_list);
	kfree(req_privs);
	gb_ob_dereference(tok);
	return st;
}

/* ---- NtAdjustGroupsToken ---- */

NTSTATUS gb_svc_NtAdjustGroupsToken(const u64 *a)
{
	HANDLE tok_h = (HANDLE)(uintptr_t)a[0];
	bool reset = (a[1] & 0xFF) != 0;
	u64 new_state_ptr = a[2];
	u32 prev_buf_len = (u32)a[3];
	u64 prev_state_ptr = a[4];
	u64 ret_len_ptr = a[5];
	struct gb_se_token *tok = NULL;
	struct gb_se_group *req_groups = NULL;
	struct gb_se_group *prev_groups = NULL;
	u32 req_cnt = 0, prev_cnt = 0, i, j;
	bool all_assigned = true;
	NTSTATUS st;

	if (!reset && !new_state_ptr)
		return STATUS_INVALID_PARAMETER;

	st = gb_se_ref_token_handle(tok_h, &tok, NULL);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: NtAdjustGroupsToken pid=%d h=%#lx -> %08x\n",
					    task_tgid_vnr(current), (unsigned long)(uintptr_t)tok_h,
					    (u32)st);
		return st;
	}

	if (!reset) {
		st = gb_se_copy_groups_from_user(new_state_ptr, &req_groups, &req_cnt);
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(tok);
			return st;
		}
	}

	down_write(&tok->lock);

	/* Validate requested SIDs: detect unknown SIDs and deny-only enable attempts */
	if (!reset) {
		for (j = 0; j < req_cnt; j++) {
			bool found = false;

			for (i = 0; i < tok->group_count; i++) {
				if (!gb_se_sid_equal(&tok->groups[i].sid, &req_groups[j].sid))
					continue;
				found = true;
				if ((tok->groups[i].attributes & GB_SE_GROUP_USE_FOR_DENY_ONLY) &&
				    (req_groups[j].attributes & GB_SE_GROUP_ENABLED)) {
					st = STATUS_CANT_ENABLE_DENY_ONLY;
					goto out_unlock;
				}
				break;
			}
			if (!found)
				all_assigned = false;
		}
	}

	if (prev_state_ptr && tok->group_count > 0) {
		prev_groups = kcalloc(tok->group_count, sizeof(*prev_groups), GFP_KERNEL);
		if (!prev_groups) {
			up_write(&tok->lock);
			kfree(req_groups);
			gb_ob_dereference(tok);
			return STATUS_NO_MEMORY;
		}
	}

	/* Snapshot groups that will change */
	for (i = 0; i < tok->group_count; i++) {
		u32 cur = tok->groups[i].attributes;
		u32 next = cur;

		if (cur & (GB_SE_GROUP_MANDATORY | GB_SE_GROUP_INTEGRITY |
			   GB_SE_GROUP_USE_FOR_DENY_ONLY))
			continue;
		if (reset) {
			next = (cur & GB_SE_GROUP_ENABLED_BY_DEFAULT) ?
				(cur | GB_SE_GROUP_ENABLED) : (cur & ~GB_SE_GROUP_ENABLED);
		} else {
			for (j = 0; j < req_cnt; j++) {
				if (gb_se_sid_equal(&tok->groups[i].sid, &req_groups[j].sid)) {
					next = (cur & ~GB_SE_GROUP_ENABLED) |
					       (req_groups[j].attributes & GB_SE_GROUP_ENABLED);
					break;
				}
			}
		}
		if (next != cur) {
			if (prev_groups)
				prev_groups[prev_cnt] = tok->groups[i];
			prev_cnt++;
		}
	}

	if (prev_state_ptr) {
		st = gb_se_out_groups(false, prev_state_ptr, prev_buf_len, ret_len_ptr,
				      prev_groups, prev_cnt, false);
		if (!NT_SUCCESS(st))
			goto out_unlock;
	}

	/* Apply changes */
	for (i = 0; i < tok->group_count; i++) {
		u32 cur = tok->groups[i].attributes;

		if (cur & (GB_SE_GROUP_MANDATORY | GB_SE_GROUP_INTEGRITY |
			   GB_SE_GROUP_USE_FOR_DENY_ONLY))
			continue;
		if (reset) {
			tok->groups[i].attributes = (cur & GB_SE_GROUP_ENABLED_BY_DEFAULT) ?
				(cur | GB_SE_GROUP_ENABLED) : (cur & ~GB_SE_GROUP_ENABLED);
		} else {
			for (j = 0; j < req_cnt; j++) {
				if (gb_se_sid_equal(&tok->groups[i].sid, &req_groups[j].sid)) {
					tok->groups[i].attributes =
						(cur & ~GB_SE_GROUP_ENABLED) |
						(req_groups[j].attributes & GB_SE_GROUP_ENABLED);
					break;
				}
			}
		}
	}
	tok->modified_id = gb_se_alloc_luid();
	st = all_assigned ? STATUS_SUCCESS : STATUS_NOT_ALL_ASSIGNED;

out_unlock:
	up_write(&tok->lock);
	kfree(prev_groups);
	kfree(req_groups);
	gb_ob_dereference(tok);
	if (unlikely(gb_trace_session && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: NtAdjustGroupsToken pid=%d reset=%u cnt=%u -> %08x\n",
				    task_tgid_vnr(current), (u32)reset, req_cnt, (u32)st);
	return st;
}

/* ---- NtPrivilegeCheck ---- */

NTSTATUS gb_svc_NtPrivilegeCheck(const u64 *a)
{
	HANDLE tok_h = (HANDLE)(uintptr_t)a[0];
	u64 pset_ptr = a[1];
	u64 result_ptr = a[2];
	struct gb_se_token *tok = NULL;
	u32 hdr[2];
	u32 count, control, i, matched = 0;
	struct gb_luid_and_attrs_u *entries = NULL;
	u8 res;
	NTSTATUS st;

	if (!pset_ptr || !result_ptr)
		return STATUS_INVALID_PARAMETER;

	st = gb_se_ref_token_handle(tok_h, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;

	if (copy_from_user(hdr, (const void __user *)(uintptr_t)pset_ptr, sizeof(hdr))) {
		gb_ob_dereference(tok);
		return STATUS_ACCESS_VIOLATION;
	}
	count = hdr[0];
	control = hdr[1];
	if (count > GB_SE_MAX_PRIVS) {
		gb_ob_dereference(tok);
		return STATUS_INVALID_PARAMETER;
	}
	if (count > 0) {
		entries = kmalloc_array(count, sizeof(*entries), GFP_KERNEL);
		if (!entries) {
			gb_ob_dereference(tok);
			return STATUS_NO_MEMORY;
		}
		if (copy_from_user(entries, (const void __user *)(uintptr_t)(pset_ptr + 8),
				   count * sizeof(*entries))) {
			kfree(entries);
			gb_ob_dereference(tok);
			return STATUS_ACCESS_VIOLATION;
		}
	}

	down_read(&tok->lock);
	for (i = 0; i < count; i++) {
		if (gb_se_token_has_priv_locked(tok, entries[i].luid)) {
			entries[i].attributes |= GB_SE_PRIV_USED_FOR_ACCESS;
			matched++;
		} else {
			entries[i].attributes &= ~GB_SE_PRIV_USED_FOR_ACCESS;
		}
	}
	up_read(&tok->lock);

	if (count > 0 &&
	    copy_to_user((void __user *)(uintptr_t)(pset_ptr + 8), entries,
			 count * sizeof(*entries))) {
		kfree(entries);
		gb_ob_dereference(tok);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(entries);

	if (count == 0)
		res = 1;
	else if (control & 1) /* PRIVILEGE_SET_ALL_NECESSARY */
		res = (matched == count) ? 1 : 0;
	else
		res = (matched > 0) ? 1 : 0;

	st = copy_to_user((void __user *)(uintptr_t)result_ptr, &res, sizeof(res)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	gb_ob_dereference(tok);
	return st;
}

/* ---- NtCompareTokens ---- */

NTSTATUS gb_svc_NtCompareTokens(const u64 *a)
{
	HANDLE h1 = (HANDLE)(uintptr_t)a[0];
	HANDLE h2 = (HANDLE)(uintptr_t)a[1];
	u64 equal_ptr = a[2];
	struct gb_se_token *t1 = NULL, *t2 = NULL;
	u8 eq = 0;
	NTSTATUS st;

	if (!equal_ptr)
		return STATUS_ACCESS_VIOLATION;

	st = gb_se_ref_token_handle(h1, &t1, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_ref_token_handle(h2, &t2, NULL);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(t1);
		return st;
	}

	if (t1 == t2) {
		eq = 1;
	} else {
		/* Lock in pointer order to prevent ABBA deadlock */
		struct gb_se_token *first = (t1 < t2) ? t1 : t2;
		struct gb_se_token *second = (t1 < t2) ? t2 : t1;
		u32 i, j;

		down_read(&first->lock);
		down_read(&second->lock);
		eq = gb_se_sid_equal(&t1->user, &t2->user) &&
		     t1->is_restricted == t2->is_restricted &&
		     t1->write_restricted == t2->write_restricted &&
		     t1->is_app_container == t2->is_app_container &&
		     t1->is_less_privileged_ac == t2->is_less_privileged_ac &&
		     (!t1->is_app_container ||
		      gb_se_sid_equal(&t1->app_container_sid, &t2->app_container_sid)) &&
		     gb_se_sid_equal(&t1->integrity, &t2->integrity);
		/* Compare enabled groups both directions */
		for (i = 0; eq && i < t1->group_count; i++) {
			if (!(t1->groups[i].attributes & GB_SE_GROUP_ENABLED))
				continue;
			if (!gb_se_token_matches_sid_locked(t2, &t1->groups[i].sid, false))
				eq = 0;
		}
		for (i = 0; eq && i < t2->group_count; i++) {
			if (!(t2->groups[i].attributes & GB_SE_GROUP_ENABLED))
				continue;
			if (!gb_se_token_matches_sid_locked(t1, &t2->groups[i].sid, false))
				eq = 0;
		}
		/* Compare enabled privileges both directions */
		for (i = 0; eq && i < t1->privilege_count; i++) {
			if (!(t1->privileges[i].attributes & GB_SE_PRIV_ENABLED))
				continue;
			if (!gb_se_token_has_priv_locked(t2, t1->privileges[i].luid))
				eq = 0;
		}
		for (j = 0; eq && j < t2->privilege_count; j++) {
			if (!(t2->privileges[j].attributes & GB_SE_PRIV_ENABLED))
				continue;
			if (!gb_se_token_has_priv_locked(t1, t2->privileges[j].luid))
				eq = 0;
		}
		up_read(&second->lock);
		up_read(&first->lock);
	}

	st = copy_to_user((void __user *)(uintptr_t)equal_ptr, &eq, sizeof(eq)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	gb_ob_dereference(t2);
	gb_ob_dereference(t1);
	return st;
}

/* ---- NtAccessCheck / NtAccessCheckByType / *AndAuditAlarm ---- */

static void gb_se_sid_summary(const struct gb_se_sid *sid, char *out, size_t cap)
{
	u32 rid = 0;
	u8 auth, sub_cnt;

	if (!sid || sid->len < 8) {
		strscpy(out, "none", cap);
		return;
	}
	auth = sid->bytes[7];
	sub_cnt = sid->bytes[1];
	if (sub_cnt >= 1 && 8U + (size_t)sub_cnt * 4U <= sid->len)
		memcpy(&rid, sid->bytes + 8U + (size_t)(sub_cnt - 1) * 4U, sizeof(rid));
	snprintf(out, cap, "S-1-%u-(n=%u,rid=%u)", auth, sub_cnt, rid);
}

static void gb_se_trace_access_denied(u64 tok_h, struct gb_se_token *tok,
				      const struct gb_se_sid *owner_sid,
				      u32 desired, u32 granted, NTSTATUS access_st,
				      bool dacl_present, const u8 *dacl, u32 dacl_len)
{
	static DEFINE_SPINLOCK(seen_lock);
	static struct {
		pid_t pid;
		u32 desired, st, dacl_len;
	} seen[32];
	static unsigned int seen_next;
	pid_t pid = task_tgid_vnr(current);
	unsigned long flags;
	bool is_new = true;
	u32 i, grp_cnt = 0;
	u16 ace_cnt = 0;
	char user_s[40], owner_s[40], aces_s[160] = "";
	int apos = 0;

	spin_lock_irqsave(&seen_lock, flags);
	for (i = 0; i < ARRAY_SIZE(seen); i++) {
		if (seen[i].pid == pid && seen[i].desired == desired &&
		    seen[i].st == (u32)access_st && seen[i].dacl_len == dacl_len) {
			is_new = false;
			break;
		}
	}
	if (is_new) {
		unsigned int slot = seen_next++ % ARRAY_SIZE(seen);

		seen[slot].pid = pid;
		seen[slot].desired = desired;
		seen[slot].st = (u32)access_st;
		seen[slot].dacl_len = dacl_len;
	}
	spin_unlock_irqrestore(&seen_lock, flags);
	if (!is_new)
		return;

	down_read(&tok->lock);
	grp_cnt = tok->group_count;
	gb_se_sid_summary(&tok->user, user_s, sizeof(user_s));
	up_read(&tok->lock);
	gb_se_sid_summary(owner_sid, owner_s, sizeof(owner_s));

	if (dacl_present && dacl && dacl_len >= sizeof(ACL)) {
		const ACL *acl = (const ACL *)dacl;
		u32 off = sizeof(ACL);
		u16 idx, shown = 0;

		ace_cnt = acl->AceCount;
		for (idx = 0; idx < ace_cnt && shown < 4 && off + sizeof(ACE_HEADER) <= dacl_len;
		     idx++) {
			const ACE_HEADER *ah = (const ACE_HEADER *)(dacl + off);
			u32 ace_sz = ah->AceSize;
			u32 mask, sid_off = 8;
			struct gb_se_sid asid;
			char asid_s[36] = "?";

			if (ace_sz < 8 || off + ace_sz > dacl_len)
				break;
			mask = *(const u32 *)(dacl + off + 4);
			if (ah->AceType == GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_DENIED_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE ||
			    ah->AceType == GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE) {
				if (ace_sz >= 12) {
					u32 oflags = *(const u32 *)(dacl + off + 8);

					sid_off = 12 + ((oflags & 1) ? 16 : 0) +
						  ((oflags & 2) ? 16 : 0);
				}
			}
			if (sid_off < ace_sz &&
			    gb_se_sid_from_buf(dacl + off + sid_off, ace_sz - sid_off, &asid))
				gb_se_sid_summary(&asid, asid_s, sizeof(asid_s));
			apos += scnprintf(aces_s + apos, sizeof(aces_s) - apos,
					  "%s[t=%u m=%#x %s]",
					  shown ? " " : "", ah->AceType, mask, asid_s);
			shown++;
			off += ace_sz;
		}
	}

	pr_info("glassbone[se]: AccessCheck denied pid=%d h=%#llx desired=%#x granted=%#x st=%08x tok=%u/%u user=%s grp=%u owner=%s dacl=%u/%u(n=%u) %s\n",
		pid, (unsigned long long)tok_h, desired, granted, (u32)access_st,
		tok->token_type, tok->impersonation_level, user_s, grp_cnt, owner_s,
		(u32)dacl_present, dacl_len, ace_cnt, aces_s);
}

static NTSTATUS gb_se_access_check_user(u64 sd_ptr, u64 principal_sid_ptr,
					u64 tok_h, struct gb_se_token *tok, u32 desired_access,
					u64 mapping_ptr, bool has_privset,
					u64 privset_ptr, u64 privset_len_ptr,
					u64 granted_ptr, u64 access_status_ptr,
					u64 gen_on_close_ptr)
{
	struct gb_generic_mapping map;
	bool has_map = false;
	bool dacl_present = false, has_owner = false, has_pself = false;
	u8 *dacl = NULL;
	u32 dacl_len = 0;
	struct gb_se_sid owner_sid, pself_sid;
	struct gb_se_rules rules = { };
	u32 granted = 0;
	NTSTATUS access_st = STATUS_SUCCESS;
	NTSTATUS st;

	if (!granted_ptr || !access_status_ptr)
		return STATUS_INVALID_PARAMETER;

	if (mapping_ptr) {
		if (copy_from_user(&map, (const void __user *)(uintptr_t)mapping_ptr, sizeof(map)))
			return STATUS_ACCESS_VIOLATION;
		has_map = true;
	}
	if (principal_sid_ptr) {
		st = gb_se_copy_sid_from_user(principal_sid_ptr, &pself_sid);
		if (!NT_SUCCESS(st))
			return st;
		has_pself = true;
	}
	if (sd_ptr) {
		st = gb_se_copy_sd_from_user(sd_ptr, &dacl_present, &dacl, &dacl_len,
					     &owner_sid, &has_owner);
		if (!NT_SUCCESS(st)) {
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[session]: AccessCheck bad SD pid=%d st=%08x\n",
						    task_tgid_vnr(current), (u32)st);
			return st;
		}
	}

	/*
	 * Validate PRIVILEGE_SET output buffer (empirically verified on Windows 11 x64):
	 * - Minimum required size is sizeof(PRIVILEGE_SET) == 20 bytes; smaller sizes
	 *   write 20 into *PrivilegeSetLength and return STATUS_BUFFER_TOO_SMALL without
	 *   touching GrantedAccess / AccessStatus.
	 * - When >= 20 bytes and no privileges are used, zero the 8-byte header
	 *   (PrivilegeCount=0, Control=0) and leave *PrivilegeSetLength unchanged.
	 */
	if (has_privset) {
		u32 pset_len = 0;
		u32 min_len = 20U;
		u8 zero_hdr[8] = { };

		if (!privset_len_ptr) {
			kfree(dacl);
			return STATUS_ACCESS_VIOLATION;
		}
		if (copy_from_user(&pset_len, (const void __user *)(uintptr_t)privset_len_ptr,
				   sizeof(pset_len))) {
			kfree(dacl);
			return STATUS_ACCESS_VIOLATION;
		}
		if (pset_len < min_len) {
			if (copy_to_user((void __user *)(uintptr_t)privset_len_ptr, &min_len,
					 sizeof(min_len))) {
				kfree(dacl);
				return STATUS_ACCESS_VIOLATION;
			}
			kfree(dacl);
			return STATUS_BUFFER_TOO_SMALL;
		}
		if (!privset_ptr ||
		    copy_to_user((void __user *)(uintptr_t)privset_ptr, zero_hdr,
				 sizeof(zero_hdr))) {
			kfree(dacl);
			return STATUS_ACCESS_VIOLATION;
		}
	}

	gb_se_label_from_user(sd_ptr, &rules.level, &rules.policy);
	rules.dacl = dacl_present ? dacl : NULL;
	rules.dacl_len = dacl_len;
	rules.owner = has_owner ? &owner_sid : NULL;
	rules.self = has_pself ? &pself_sid : NULL;
	gb_se_decide(tok, sd_ptr ? &rules : NULL, desired_access, has_map ? &map : NULL, &granted, &access_st);
	if (unlikely((gb_trace_session || gb_trace_nt) && !NT_SUCCESS(access_st)))
		gb_se_trace_access_denied(tok_h, tok, has_owner ? &owner_sid : NULL,
					  desired_access, granted, access_st,
					  dacl_present, dacl, dacl_len);
	kfree(dacl);

	if (copy_to_user((void __user *)(uintptr_t)granted_ptr, &granted, sizeof(granted)) ||
	    copy_to_user((void __user *)(uintptr_t)access_status_ptr, &access_st,
			 sizeof(access_st)))
		return STATUS_ACCESS_VIOLATION;

	if (gen_on_close_ptr) {
		u8 zero = 0;

		if (copy_to_user((void __user *)(uintptr_t)gen_on_close_ptr, &zero, sizeof(zero)))
			return STATUS_ACCESS_VIOLATION;
	}
	return STATUS_SUCCESS;
}

/* The token of somebody else, whom a server asks about: it has to be one to play that user with. */
static NTSTATUS gb_se_ref_client_token(u64 handle, struct gb_se_token **tok)
{
	NTSTATUS st = gb_se_ref_token_handle((HANDLE)(uintptr_t)handle, tok, NULL);

	if (st || (s64)handle < 0) /* the caller's own tokens have fixed handles */
		return st;
	if ((*tok)->token_type != GB_TOKEN_IMPERSONATION)
		st = STATUS_NO_IMPERSONATION_TOKEN;
	else if ((*tok)->impersonation_level == GB_SEC_ANONYMOUS)
		st = STATUS_BAD_IMPERSONATION_LEVEL;
	if (st)
		gb_ob_dereference(*tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheck(const u64 *a)
{
	/* (SD, ClientToken, DesiredAccess, GenericMapping, PrivSet, PrivSetLen, Granted, Status) */
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	st = gb_se_ref_client_token(a[1], &tok);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[session]: NtAccessCheck bad-tok pid=%d h=%#llx st=%08x\n",
					    task_tgid_vnr(current), (unsigned long long)a[1],
					    (u32)st);
		return st;
	}
	st = gb_se_access_check_user(a[0], 0, a[1], tok, (u32)a[2], a[3], true,
				     a[4], a[5], a[6], a[7], 0);
	if (unlikely((gb_trace_session || gb_trace_nt) && !NT_SUCCESS(st)))
		pr_info_ratelimited("glassbone[session]: NtAccessCheck err pid=%d h=%#llx desired=%#x st=%08x\n",
				    task_tgid_vnr(current), (unsigned long long)a[1],
				    (u32)a[2], (u32)st);
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheckByType(const u64 *a)
{
	/*
	 * (SD, PrincipalSelfSid, ClientToken, DesiredAccess, ObjTypeList, ObjTypeListLen,
	 *  GenericMapping, PrivSet, PrivSetLen, Granted, AccessStatus)
	 */
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	st = gb_se_ref_client_token(a[2], &tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_access_check_user(a[0], a[1], a[2], tok, (u32)a[3], a[6], true,
				     a[7], a[8], a[9], a[10], 0);
	gb_ob_dereference(tok);
	return st;
}

/*
 * Audits are written by servers, about the client they act for. Whether they may is asked of their process: the client
 * itself has no such right.
 */
NTSTATUS gb_se_may_audit(void)
{
	struct gb_se_token *own = gb_se_reference_primary_token(gb_ps_current_process());
	bool may;

	if (!own)
		return STATUS_NO_TOKEN;
	down_read(&own->lock);
	may = gb_se_token_has_priv_locked(own, GB_SE_AUDIT_PRIVILEGE);
	up_read(&own->lock);
	gb_se_dereference_token(own);
	return may ? STATUS_SUCCESS : STATUS_PRIVILEGE_NOT_HELD;
}

/* The client that a check with an audit is about */
static NTSTATUS gb_se_ref_audited_client(struct gb_se_token **tok)
{
	NTSTATUS st;

	*tok = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
	if (!*tok)
		return STATUS_NO_IMPERSONATION_TOKEN;
	st = (*tok)->impersonation_level == GB_SEC_ANONYMOUS ? STATUS_BAD_IMPERSONATION_LEVEL : gb_se_may_audit();
	if (st)
		gb_ob_dereference(*tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheckAndAuditAlarm(const u64 *a)
{
	/*
	 * (SubsystemName, HandleId, ObjectTypeName, ObjectName, SD, DesiredAccess,
	 *  GenericMapping, ObjectCreation, GrantedAccess, AccessStatus, GenerateOnClose)
	 */
	struct gb_se_token *tok;
	NTSTATUS st = gb_se_ref_audited_client(&tok);

	if (st)
		return st;
	st = gb_se_access_check_user(a[4], 0, (u64)(uintptr_t)GB_CURRENT_EFFECTIVE_TOKEN_HANDLE,
				     tok, (u32)a[5], a[6], false, 0, 0, a[8], a[9], a[10]);
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheckByTypeAndAuditAlarm(const u64 *a)
{
	/*
	 * (SubsystemName, HandleId, ObjectTypeName, ObjectName, SD, PrincipalSelfSid,
	 *  DesiredAccess, AuditType, Flags, ObjTypeList, ObjTypeListLen, GenericMapping,
	 *  ObjectCreation, GrantedAccess, AccessStatus, GenerateOnClose)
	 */
	struct gb_se_token *tok;
	NTSTATUS st = gb_se_ref_audited_client(&tok);

	if (st)
		return st;
	st = gb_se_access_check_user(a[4], a[5], (u64)(uintptr_t)GB_CURRENT_EFFECTIVE_TOKEN_HANDLE,
				     tok, (u32)a[6], a[11], false, 0, 0, a[13], a[14], a[15]);
	gb_ob_dereference(tok);
	return st;
}

static NTSTATUS gb_se_access_check_result_list_user(u64 sd_ptr, u64 principal_sid_ptr,
						    u64 tok_h, struct gb_se_token *tok,
						    u32 desired_access,
						    u32 obj_type_cnt, u64 mapping_ptr,
						    u64 privset_ptr, u64 privset_len_ptr,
						    u64 granted_list_ptr, u64 status_list_ptr,
						    u64 gen_on_close_ptr)
{
	u32 cnt = obj_type_cnt ? min_t(u32, obj_type_cnt, 256U) : 1U;
	u32 granted = 0;
	NTSTATUS access_st = STATUS_SUCCESS;
	u32 *glist;
	NTSTATUS *slist;
	u32 i;
	NTSTATUS st;

	if (!granted_list_ptr || !status_list_ptr)
		return STATUS_INVALID_PARAMETER;

	/* Evaluate once using our single-result helper into stack locals via kernel path */
	{
		struct gb_generic_mapping map;
		bool has_map = false, dacl_present = false, has_owner = false, has_pself = false;
		u8 *dacl = NULL;
		u32 dacl_len = 0;
		struct gb_se_sid owner_sid, pself_sid;
		struct gb_se_rules rules = { };

		if (mapping_ptr) {
			if (copy_from_user(&map, (const void __user *)(uintptr_t)mapping_ptr,
					   sizeof(map)))
				return STATUS_ACCESS_VIOLATION;
			has_map = true;
		}
		if (principal_sid_ptr) {
			st = gb_se_copy_sid_from_user(principal_sid_ptr, &pself_sid);
			if (!NT_SUCCESS(st))
				return st;
			has_pself = true;
		}
		if (sd_ptr) {
			st = gb_se_copy_sd_from_user(sd_ptr, &dacl_present, &dacl, &dacl_len,
						     &owner_sid, &has_owner);
			if (!NT_SUCCESS(st))
				return st;
		}
		if (privset_len_ptr) {
			u32 pset_len = 0, min_len = 20U;
			u8 zero_hdr[8] = { };

			if (copy_from_user(&pset_len,
					   (const void __user *)(uintptr_t)privset_len_ptr,
					   sizeof(pset_len))) {
				kfree(dacl);
				return STATUS_ACCESS_VIOLATION;
			}
			if (pset_len < min_len) {
				if (copy_to_user((void __user *)(uintptr_t)privset_len_ptr,
						 &min_len, sizeof(min_len))) {
					kfree(dacl);
					return STATUS_ACCESS_VIOLATION;
				}
				kfree(dacl);
				return STATUS_BUFFER_TOO_SMALL;
			}
			if (!privset_ptr ||
			    copy_to_user((void __user *)(uintptr_t)privset_ptr, zero_hdr,
					 sizeof(zero_hdr))) {
				kfree(dacl);
				return STATUS_ACCESS_VIOLATION;
			}
		}
		gb_se_label_from_user(sd_ptr, &rules.level, &rules.policy);
		rules.dacl = dacl_present ? dacl : NULL;
		rules.dacl_len = dacl_len;
		rules.owner = has_owner ? &owner_sid : NULL;
		rules.self = has_pself ? &pself_sid : NULL;
		gb_se_decide(tok, sd_ptr ? &rules : NULL, desired_access, has_map ? &map : NULL, &granted, &access_st);
		if (unlikely((gb_trace_session || gb_trace_nt) && !NT_SUCCESS(access_st)))
			gb_se_trace_access_denied(tok_h, tok, has_owner ? &owner_sid : NULL,
						  desired_access, granted, access_st,
						  dacl_present, dacl, dacl_len);
		kfree(dacl);
	}

	glist = kcalloc(cnt, sizeof(*glist), GFP_KERNEL);
	slist = kcalloc(cnt, sizeof(*slist), GFP_KERNEL);
	if (!glist || !slist) {
		kfree(glist);
		kfree(slist);
		return STATUS_NO_MEMORY;
	}
	for (i = 0; i < cnt; i++) {
		glist[i] = granted;
		slist[i] = access_st;
	}
	st = (copy_to_user((void __user *)(uintptr_t)granted_list_ptr, glist,
			   cnt * sizeof(*glist)) ||
	      copy_to_user((void __user *)(uintptr_t)status_list_ptr, slist,
			   cnt * sizeof(*slist))) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	kfree(glist);
	kfree(slist);
	if (NT_SUCCESS(st) && gen_on_close_ptr) {
		u8 zero = 0;

		if (copy_to_user((void __user *)(uintptr_t)gen_on_close_ptr, &zero, sizeof(zero)))
			return STATUS_ACCESS_VIOLATION;
	}
	return st;
}

NTSTATUS gb_svc_NtAccessCheckByTypeResultList(const u64 *a)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	st = gb_se_ref_client_token(a[2], &tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_access_check_result_list_user(a[0], a[1], a[2], tok, (u32)a[3], (u32)a[5],
						 a[6], a[7], a[8], a[9], a[10], 0);
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheckByTypeResultListAndAuditAlarm(const u64 *a)
{
	struct gb_se_token *tok;
	NTSTATUS st = gb_se_ref_audited_client(&tok);

	if (st)
		return st;
	st = gb_se_access_check_result_list_user(a[4], a[5],
						 (u64)(uintptr_t)GB_CURRENT_EFFECTIVE_TOKEN_HANDLE,
						 tok, (u32)a[6], (u32)a[10],
						 a[11], 0, 0, a[13], a[14], a[15]);
	gb_ob_dereference(tok);
	return st;
}

NTSTATUS gb_svc_NtAccessCheckByTypeResultListAndAuditAlarmByHandle(const u64 *a)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	st = gb_se_ref_client_token(a[2], &tok);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_may_audit();
	if (st) {
		gb_ob_dereference(tok);
		return st;
	}
	st = gb_se_access_check_result_list_user(a[5], a[6], a[2], tok, (u32)a[7], (u32)a[11],
						 a[12], 0, 0, a[14], a[15], a[16]);
	gb_ob_dereference(tok);
	return st;
}

/* Both write to the security log if the policy says so. The policy is not to; the right to do it is needed anyway. */
NTSTATUS gb_svc_NtPrivilegedServiceAuditAlarm(const u64 *a)
{
	(void)a;
	return gb_se_may_audit();
}

NTSTATUS gb_svc_NtPrivilegeObjectAuditAlarm(const u64 *a)
{
	return gb_svc_NtPrivilegedServiceAuditAlarm(a);
}

NTSTATUS gb_svc_NtQuerySecurityAttributesToken(const u64 *a)
{
	/* (TokenHandle, Attributes, NumberOfAttributes, Buffer, Length, ReturnLength) */
	HANDLE tok_h = (HANDLE)(uintptr_t)a[0];
	u32 num_attrs = (u32)a[2];
	u64 buf_ptr = a[3];
	u32 buf_len = (u32)a[4];
	u64 ret_ptr = a[5];
	struct gb_se_token *tok = NULL;
	NTSTATUS st, written;
	u32 need;

	if (!ret_ptr)
		return STATUS_ACCESS_VIOLATION;
	st = gb_se_ref_token_handle(tok_h, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (!num_attrs != !a[1]) {
		gb_ob_dereference(tok);
		return STATUS_INVALID_PARAMETER;
	}
	down_read(&tok->lock);
	st = gb_se_attrs_copy_out(tok->attrs, a[1], num_attrs, false, buf_ptr, buf_len, &need);
	up_read(&tok->lock);
	gb_ob_dereference(tok);
	written = gb_se_write_ret_len(false, ret_ptr, need);
	return NT_SUCCESS(written) ? st : written;
}

/* ---- Thread impersonation & Process primary token helpers ---- */

NTSTATUS gb_se_set_thread_impersonation_token(PETHREAD thread, u64 info_ptr, u32 len)
{
	u64 tok_h_val = 0;

	if (!thread)
		return STATUS_INVALID_HANDLE;
	if (!info_ptr || len != sizeof(HANDLE))
		return STATUS_INFO_LENGTH_MISMATCH;

	if (copy_from_user(&tok_h_val, (const void __user *)(uintptr_t)info_ptr, sizeof(tok_h_val)))
		return STATUS_ACCESS_VIOLATION;
	return gb_se_impersonate_handle(thread, tok_h_val);
}

/* Without a handle the thread acts for its own program again. */
NTSTATUS gb_se_impersonate_handle(PETHREAD thread, u64 tok_h_val)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	if (tok_h_val == 0) {
		gb_ps_set_impersonation_token(thread, NULL, 0, 0, 0);
		return STATUS_SUCCESS;
	}

	st = gb_se_ref_token_handle((HANDLE)(uintptr_t)tok_h_val, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (tok->token_type != GB_TOKEN_IMPERSONATION) {
		gb_ob_dereference(tok);
		return STATUS_BAD_TOKEN_TYPE;
	}
	gb_ps_set_impersonation_token(thread, tok, 0, 0, tok->impersonation_level);
	gb_ob_dereference(tok);
	return STATUS_SUCCESS;
}

NTSTATUS gb_se_set_process_access_token(PEPROCESS proc, u64 info_ptr, u32 len)
{
	u64 pat[2]; /* PROCESS_ACCESS_TOKEN { HANDLE Token; HANDLE Thread; } */

	if (!proc)
		return STATUS_INVALID_HANDLE;
	if (!info_ptr || len != sizeof(pat))
		return STATUS_INFO_LENGTH_MISMATCH;

	if (copy_from_user(pat, (const void __user *)(uintptr_t)info_ptr, sizeof(pat)))
		return STATUS_ACCESS_VIOLATION;

	return gb_se_assign_primary_handle(proc, (HANDLE)(uintptr_t)pat[0]);
}

size_t gb_se_copy_token_user_sid(PVOID token, u8 *out, size_t cap)
{
	struct gb_se_token *tok = token;
	size_t len = 0;

	if (!tok || !gb_ob_is_object(tok))
		return 0;
	down_read(&tok->lock);
	len = tok->user.len;
	if (out && cap >= len && len > 0)
		memcpy(out, tok->user.bytes, len);
	up_read(&tok->lock);
	return len;
}

NTSTATUS gb_se_impersonate_token_kernel(PVOID token, u32 level)
{
	struct gb_se_token *src = token;
	struct gb_se_token *imp = NULL;
	PETHREAD cur = gb_ps_current_thread();
	NTSTATUS st;

	if (!cur)
		return STATUS_INVALID_HANDLE;
	if (!src || !gb_ob_is_object(src))
		return STATUS_NO_TOKEN;
	if (src->token_type == GB_TOKEN_IMPERSONATION &&
	    src->impersonation_level <= level) {
		gb_ps_set_impersonation_token(cur, src, 1, 0, src->impersonation_level);
		return STATUS_SUCCESS;
	}
	if (src->token_type == GB_TOKEN_IMPERSONATION)
		level = min_t(u32, level, src->impersonation_level);
	st = gb_se_duplicate_token_obj(src, GB_TOKEN_IMPERSONATION, level, false, false, &imp);
	if (!NT_SUCCESS(st))
		return st;
	gb_ps_set_impersonation_token(cur, imp, 1, 0, level);
	gb_ob_dereference(imp);
	return STATUS_SUCCESS;
}

/*
 * NtImpersonateThread(HANDLE ServerThreadHandle, HANDLE ClientThreadHandle,
 *                     PSECURITY_QUALITY_OF_SERVICE SecurityQos)
 */
NTSTATUS gb_svc_NtImpersonateThread(const u64 *a)
{
	HANDLE server_h = (HANDLE)(uintptr_t)a[0];
	HANDLE client_h = (HANDLE)(uintptr_t)a[1];
	u64 qos_ptr = a[2];
	PETHREAD server = NULL, client = NULL;
	PVOID server_obj = NULL, client_obj = NULL;
	struct gb_sqos_u sqos;
	u32 level = GB_SEC_IMPERSONATION;
	BOOLEAN effective_only = 0;
	PVOID src_tok = NULL;
	struct gb_se_token *src, *imp = NULL;
	u32 src_level = GB_SEC_DELEGATION;
	NTSTATUS st = STATUS_SUCCESS;

	if (!qos_ptr)
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&sqos, (const void __user *)(uintptr_t)qos_ptr, sizeof(sqos)))
		return STATUS_ACCESS_VIOLATION;
	if (sqos.impersonation_level <= GB_SEC_DELEGATION)
		level = sqos.impersonation_level;
	effective_only = sqos.effective_only ? 1 : 0;

	if (server_h == GB_CURRENT_THREAD_HANDLE) {
		server = gb_ps_current_thread();
		if (!server)
			return STATUS_INVALID_HANDLE;
	} else {
		st = gb_ob_reference_by_handle(server_h, gb_ps_thread_type, &server_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		server = server_obj;
	}

	if (client_h == GB_CURRENT_THREAD_HANDLE) {
		client = gb_ps_current_thread();
		if (!client) {
			st = STATUS_INVALID_HANDLE;
			goto out_server;
		}
	} else {
		st = gb_ob_reference_by_handle(client_h, gb_ps_thread_type, &client_obj, NULL);
		if (!NT_SUCCESS(st))
			goto out_server;
		client = client_obj;
	}

	src_tok = gb_se_reference_impersonation_token(client, NULL, NULL, &src_level);
	if (!src_tok) {
		PEPROCESS cproc = gb_ps_thread_process(client);

		if (cproc)
			src_tok = gb_se_reference_primary_token(cproc);
	}
	if (!src_tok) {
		st = STATUS_NO_TOKEN;
		goto out_client;
	}
	src = src_tok;
	if (src->token_type == GB_TOKEN_IMPERSONATION)
		level = min_t(u32, level, src_level);
	st = gb_se_duplicate_token_obj(src, GB_TOKEN_IMPERSONATION, level,
				       effective_only != 0, false, &imp);
	gb_ob_dereference(src_tok);
	if (NT_SUCCESS(st)) {
		gb_ps_set_impersonation_token(server, imp, 0, effective_only, level);
		gb_ob_dereference(imp);
	}

out_client:
	if (client_obj)
		gb_ob_dereference(client_obj);
out_server:
	if (server_obj)
		gb_ob_dereference(server_obj);
	return st;
}

NTSTATUS gb_se_impersonate_anonymous_kernel(PETHREAD thread, u32 level)
{
	struct gb_se_token *tok = NULL;
	struct gb_se_token *cur_prim;
	NTSTATUS st;

	if (!thread)
		return STATUS_INVALID_HANDLE;
	if (level > GB_SEC_DELEGATION)
		return STATUS_BAD_IMPERSONATION_LEVEL;

	st = gb_se_alloc_token(&tok);
	if (!NT_SUCCESS(st))
		return st;

	tok->token_type = GB_TOKEN_IMPERSONATION;
	tok->impersonation_level = level;
	st = gb_se_join_logon(tok, GB_ANONYMOUS_LOGON_LUID);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(tok);
		return st;
	}
	tok->elevated = 0;
	cur_prim = gb_se_reference_primary_token(gb_ps_current_process());
	if (cur_prim) {
		tok->session_id = READ_ONCE(cur_prim->session_id);
		gb_ob_dereference(cur_prim);
	}
	gb_se_sid_set(&tok->user, gb_sid_anonymous, sizeof(gb_sid_anonymous));
	gb_se_sid_set(&tok->owner, gb_sid_anonymous, sizeof(gb_sid_anonymous));
	gb_se_sid_set(&tok->primary_group, gb_sid_anonymous, sizeof(gb_sid_anonymous));
	gb_se_sid_set(&tok->integrity, gb_sid_label_untrusted, sizeof(gb_sid_label_untrusted));

	tok->groups = kcalloc(2, sizeof(*tok->groups), GFP_KERNEL);
	if (!tok->groups) {
		gb_ob_dereference(tok);
		return STATUS_NO_MEMORY;
	}
	tok->group_count = 2;
	gb_se_sid_set(&tok->groups[0].sid, gb_sid_everyone, sizeof(gb_sid_everyone));
	tok->groups[0].attributes = GB_GROUP_ON;
	gb_se_sid_set(&tok->groups[1].sid, gb_sid_label_untrusted, sizeof(gb_sid_label_untrusted));
	tok->groups[1].attributes = GB_LABEL_ON;

	gb_ps_set_impersonation_token(thread, tok, 0, 0, level);
	gb_ob_dereference(tok);
	return STATUS_SUCCESS;
}

/* NtImpersonateAnonymousToken(HANDLE ThreadHandle) */
NTSTATUS gb_svc_NtImpersonateAnonymousToken(const u64 *a)
{
	HANDLE thread_h = (HANDLE)(uintptr_t)a[0];
	PETHREAD thread = NULL;
	PVOID thread_obj = NULL;
	NTSTATUS st;

	if (thread_h == GB_CURRENT_THREAD_HANDLE) {
		thread = gb_ps_current_thread();
		if (!thread)
			return STATUS_INVALID_HANDLE;
	} else {
		st = gb_ob_reference_by_handle(thread_h, gb_ps_thread_type, &thread_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		thread = thread_obj;
	}

	st = gb_se_impersonate_anonymous_kernel(thread, GB_SEC_IMPERSONATION);

	if (thread_obj)
		gb_ob_dereference(thread_obj);
	return st;
}

struct gb_se_ace_spec {
	u8 type;
	u8 flags;
	u32 mask;
	const u8 *sid;
	u8 sid_len;
};

static u8 *gb_se_pack_sd_specs(const u8 *owner, u8 owner_len,
			       const u8 *group, u8 group_len,
			       u16 extra_ctrl,
			       const struct gb_se_ace_spec *dacl_aces, u32 dacl_count,
			       const struct gb_se_ace_spec *sacl_aces, u32 sacl_count,
			       u32 *out_len)
{
	u32 owner_off = 0, group_off = 0, dacl_off = 0, sacl_off = 0;
	u32 dacl_sz = 0, sacl_sz = 0, total = sizeof(struct gb_sd_relative_u), i;
	u8 *buf, *p;
	struct gb_sd_relative_u *hdr;
	ACL *acl;

	if (owner && owner_len >= 8) {
		owner_off = total;
		total += owner_len;
	}
	if (group && group_len >= 8) {
		group_off = total;
		total += group_len;
	}
	if (dacl_aces && dacl_count > 0) {
		dacl_sz = sizeof(ACL);
		for (i = 0; i < dacl_count; i++)
			dacl_sz += 8U + dacl_aces[i].sid_len;
		dacl_off = total;
		total += dacl_sz;
	}
	if (sacl_aces && sacl_count > 0) {
		sacl_sz = sizeof(ACL);
		for (i = 0; i < sacl_count; i++)
			sacl_sz += 8U + sacl_aces[i].sid_len;
		sacl_off = total;
		total += sacl_sz;
	}

	buf = kzalloc(total, GFP_KERNEL);
	if (!buf)
		return NULL;
	hdr = (struct gb_sd_relative_u *)buf;
	hdr->revision = SECURITY_DESCRIPTOR_REVISION;
	hdr->control = (u16)(SE_SELF_RELATIVE | extra_ctrl |
			     (dacl_off ? SE_DACL_PRESENT : 0U) |
			     (sacl_off ? GB_SE_SACL_PRESENT : 0U));
	hdr->owner = owner_off;
	hdr->group = group_off;
	hdr->dacl = dacl_off;
	hdr->sacl = sacl_off;

	if (owner_off)
		memcpy(buf + owner_off, owner, owner_len);
	if (group_off)
		memcpy(buf + group_off, group, group_len);
	if (dacl_off) {
		acl = (ACL *)(buf + dacl_off);
		acl->AclRevision = ACL_REVISION;
		acl->AclSize = (u16)dacl_sz;
		acl->AceCount = (u16)dacl_count;
		p = buf + dacl_off + sizeof(ACL);
		for (i = 0; i < dacl_count; i++) {
			u16 ace_sz = (u16)(8U + dacl_aces[i].sid_len);

			p[0] = dacl_aces[i].type;
			p[1] = dacl_aces[i].flags;
			*(u16 *)(p + 2) = ace_sz;
			*(u32 *)(p + 4) = dacl_aces[i].mask;
			memcpy(p + 8, dacl_aces[i].sid, dacl_aces[i].sid_len);
			p += ace_sz;
		}
	}
	if (sacl_off) {
		acl = (ACL *)(buf + sacl_off);
		acl->AclRevision = ACL_REVISION;
		acl->AclSize = (u16)sacl_sz;
		acl->AceCount = (u16)sacl_count;
		p = buf + sacl_off + sizeof(ACL);
		for (i = 0; i < sacl_count; i++) {
			u16 ace_sz = (u16)(8U + sacl_aces[i].sid_len);

			p[0] = sacl_aces[i].type;
			p[1] = sacl_aces[i].flags;
			*(u16 *)(p + 2) = ace_sz;
			*(u32 *)(p + 4) = sacl_aces[i].mask;
			memcpy(p + 8, sacl_aces[i].sid, sacl_aces[i].sid_len);
			p += ace_sz;
		}
	}
	*out_len = total;
	return buf;
}

/*
 * Builds Windows 11 self-relative security descriptors for permanent boot
 * Object Manager directories (including inheritable OICIIO ACEs on \RPC Control
 * and mandatory integrity labels).
 */
u8 *gb_se_build_boot_dir_sd(enum gb_se_boot_dir_sd kind, u32 session_id, u32 *out_len)
{
	static const u32 dir_ccdc = 0x00000003U;
	static const u32 dir_dc = 0x00000002U;
	static const u32 dir_ccdcrc = 0x00020003U;
	static const u32 dir_ccdclcswrc = 0x0002000FU;
	static const u32 dir_all = 0x000F000FU;
	static const u32 gxgwgr = GB_GENERIC_READ | GB_GENERIC_WRITE | GB_GENERIC_EXECUTE;
	static const struct gb_se_ace_spec low_label[1] = {
		{ GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE, 0,
		  GB_SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
		  gb_sid_label_low, sizeof(gb_sid_label_low) },
	};
	u8 sid_dwm[20] = {
		1, 3, 0, 0, 0, 0, 0, 5,
		90, 0, 0, 0,
		0, 0, 0, 0,
		(u8)(session_id & 0xFFU),
		(u8)((session_id >> 8) & 0xFFU),
		(u8)((session_id >> 16) & 0xFFU),
		(u8)((session_id >> 24) & 0xFFU),
	};

	*out_len = 0;
	switch (kind) {
	case GB_SE_BOOT_DIR_ROOT: {
		/* \ and \Device */
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdcrc,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdcrc,
			  gb_sid_restricted_code, sizeof(gb_sid_restricted_code) },
		};
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   0, dacl, ARRAY_SIZE(dacl), NULL, 0, out_len);
	}
	case GB_SE_BOOT_DIR_RPC_CONTROL: {
		/* \RPC Control */
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdclcswrc,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdclcswrc,
			  gb_sid_restricted_code, sizeof(gb_sid_restricted_code) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, gxgwgr,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, gxgwgr,
			  gb_sid_restricted_code, sizeof(gb_sid_restricted_code) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, GB_GENERIC_ALL,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, GB_GENERIC_ALL,
			  gb_sid_creator_owner, sizeof(gb_sid_creator_owner) },
		};
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   GB_SE_SACL_AUTO_INHERITED,
					   dacl, ARRAY_SIZE(dacl),
					   low_label, ARRAY_SIZE(low_label), out_len);
	}
	case GB_SE_BOOT_DIR_BNO: {
		/* \BaseNamedObjects */
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdclcswrc,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_dc,
			  gb_sid_restricted_code, sizeof(gb_sid_restricted_code) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  sid_dwm, sizeof(sid_dwm) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
		};
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   GB_SE_SACL_AUTO_INHERITED,
					   dacl, ARRAY_SIZE(dacl),
					   low_label, ARRAY_SIZE(low_label), out_len);
	}
	case GB_SE_BOOT_DIR_SESSION_BNO: {
		/* \Sessions\<N>\BaseNamedObjects */
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  sid_dwm, sizeof(sid_dwm) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, GB_GENERIC_ALL,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, GB_GENERIC_ALL,
			  gb_sid_creator_owner, sizeof(gb_sid_creator_owner) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdclcswrc,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdclcswrc,
			  gb_sid_authenticated_users, sizeof(gb_sid_authenticated_users) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_CI, dir_ccdc,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_dc,
			  gb_sid_restricted_code, sizeof(gb_sid_restricted_code) },
		};
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   0, dacl, ARRAY_SIZE(dacl),
					   low_label, ARRAY_SIZE(low_label), out_len);
	}
	case GB_SE_BOOT_DIR_KERNEL_OBJECTS: {
		/* \KernelObjects */
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_ccdcrc,
			  gb_sid_everyone, sizeof(gb_sid_everyone) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
		};
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   0, dacl, ARRAY_SIZE(dacl), NULL, 0, out_len);
	}
	default:
		return NULL;
	}
}

u8 *gb_se_build_dos_names_sd(PVOID token, u32 *out_len)
{
	static const u32 dir_all = 0x000F000FU;
	struct gb_se_sid user, group;
	struct gb_se_token *tok = token;

	down_read(&tok->lock);
	user = tok->user;
	group = tok->primary_group;
	up_read(&tok->lock);
	{
		const struct gb_se_ace_spec dacl[] = {
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OI | GB_ACE_FLAG_CI, dir_all,
			  gb_sid_local_system, sizeof(gb_sid_local_system) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OI | GB_ACE_FLAG_CI, dir_all,
			  gb_sid_administrators, sizeof(gb_sid_administrators) },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, dir_all, user.bytes, user.len },
			{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_ACE_FLAG_OICIIO, GB_GENERIC_ALL,
			  gb_sid_creator_owner, sizeof(gb_sid_creator_owner) },
		};

		return gb_se_pack_sd_specs(user.bytes, user.len, group.bytes, group.len, 0, dacl, ARRAY_SIZE(dacl), NULL, 0,
					   out_len);
	}
}

/* Builds a self-relative default SD (Owner=SYSTEM, Group=SYSTEM, permissive DACL). */
u8 *gb_se_build_default_object_sd(u32 *out_len)
{
	static const struct gb_se_ace_spec dacl[] = {
		{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_GENERIC_ALL,
		  gb_sid_local_system, sizeof(gb_sid_local_system) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_GENERIC_ALL,
		  gb_sid_administrators, sizeof(gb_sid_administrators) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_GENERIC_ALL,
		  gb_sid_everyone, sizeof(gb_sid_everyone) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_GENERIC_ALL,
		  gb_sid_all_app_packages, sizeof(gb_sid_all_app_packages) },
	};

	return gb_se_pack_sd_specs(gb_sid_local_system, sizeof(gb_sid_local_system),
				   gb_sid_local_system, sizeof(gb_sid_local_system),
				   0, dacl, ARRAY_SIZE(dacl), NULL, 0, out_len);
}

struct gb_se_label {
	u32 level, mask;
};

struct gb_se_rel_sd_view {
	u16 ctrl;
	struct gb_se_sid owner;
	bool has_owner;
	struct gb_se_sid group;
	bool has_group;
	const u8 *dacl;
	u32 dacl_len;
	const u8 *sacl;
	u32 sacl_len;
};

static bool gb_se_parse_rel_sd(const u8 *sd, u32 sd_len, struct gb_se_rel_sd_view *v)
{
	const struct gb_sd_relative_u *rel;

	memset(v, 0, sizeof(*v));
	if (!sd || sd_len < sizeof(*rel))
		return false;
	rel = (const struct gb_sd_relative_u *)sd;
	if (rel->revision != SECURITY_DESCRIPTOR_REVISION ||
	    !(rel->control & SE_SELF_RELATIVE))
		return false;
	v->ctrl = rel->control;
	if (rel->owner >= sizeof(*rel) && rel->owner < sd_len &&
	    gb_se_sid_from_buf(sd + rel->owner, sd_len - rel->owner, &v->owner))
		v->has_owner = true;
	if (rel->group >= sizeof(*rel) && rel->group < sd_len &&
	    gb_se_sid_from_buf(sd + rel->group, sd_len - rel->group, &v->group))
		v->has_group = true;
	if ((rel->control & SE_DACL_PRESENT) && rel->dacl >= sizeof(*rel) &&
	    rel->dacl <= sd_len - sizeof(ACL)) {
		const ACL *acl = (const ACL *)(sd + rel->dacl);

		if (acl->AclSize >= sizeof(ACL) && acl->AclSize <= sd_len - rel->dacl) {
			v->dacl = (const u8 *)acl;
			v->dacl_len = acl->AclSize;
		}
	}
	if ((rel->control & GB_SE_SACL_PRESENT) && rel->sacl >= sizeof(*rel) &&
	    rel->sacl <= sd_len - sizeof(ACL)) {
		const ACL *acl = (const ACL *)(sd + rel->sacl);

		if (acl->AclSize >= sizeof(ACL) && acl->AclSize <= sd_len - rel->sacl) {
			v->sacl = (const u8 *)acl;
			v->sacl_len = acl->AclSize;
		}
	}
	return true;
}

/* Which SECURITY_INFORMATION an entry of a system access list belongs to */
static u32 gb_se_sacl_part(u8 ace_type)
{
	switch (ace_type) {
	case GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE:
		return GB_LABEL_SECURITY_INFORMATION;
	case GB_SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE:
		return GB_ATTRIBUTE_SECURITY_INFORMATION;
	case GB_SYSTEM_SCOPED_POLICY_ID_ACE_TYPE:
		return GB_SCOPE_SECURITY_INFORMATION;
	case GB_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE:
		return GB_TRUST_LABEL_SECURITY_INFORMATION;
	default:
		return GB_SACL_SECURITY_INFORMATION;
	}
}

static bool gb_se_trust_dominates(const struct gb_se_sid *own, const struct gb_se_sid *other)
{
	/* S-1-19-<type>-<level> */
	const u32 *mine = (const u32 *)(own->bytes + 8), *theirs = (const u32 *)(other->bytes + 8);

	return own->len == GB_SE_TRUST_SID_BYTES && other->len == GB_SE_TRUST_SID_BYTES && mine[0] >= theirs[0] && mine[1] >= theirs[1];
}

/*
 * A trust label says how much a process has to be protected to change an object. Windows' deployment service gives one to the folder of
 * each package whose signature it has checked, and an app without it does not start. So only a process that has at least this trust
 * itself can give it. @label_only: it is all that is to be set; then a process without any trust cannot do it, not even take it away.
 */
static bool gb_se_may_give_trust(const u8 *sacl, u32 len, bool label_only)
{
	const ACL *acl = (const ACL *)sacl;
	struct gb_se_sid own = { }, wanted;
	struct gb_se_token *tok;
	u32 at = sizeof(ACL), i;

	if (gb_caller_is_kernel())
		return true;
	tok = gb_se_reference_primary_token(gb_ps_current_process());
	if (tok) {
		down_read(&tok->lock);
		own = tok->trust_level_sid;
		up_read(&tok->lock);
		gb_se_dereference_token(tok);
	}
	if (label_only && !own.len)
		return false;
	for (i = 0; sacl && len >= sizeof(ACL) && i < acl->AceCount && at + GB_SE_ACE_SID <= len; i++) {
		const ACE_HEADER *ace = (const ACE_HEADER *)(sacl + at);

		if (ace->AceSize < GB_SE_ACE_SID || ace->AceSize > len - at)
			return false;
		if (ace->AceType == GB_SYSTEM_PROCESS_TRUST_LABEL_ACE_TYPE &&
		    (!gb_se_sid_from_buf(sacl + at + GB_SE_ACE_SID, ace->AceSize - GB_SE_ACE_SID, &wanted) ||
		     !gb_se_trust_dominates(&own, &wanted)))
			return false;
		at += ace->AceSize;
	}
	return true;
}

static NTSTATUS gb_se_filter_sacl(const u8 *src, u32 src_len,
				  u32 parts,
				  u8 **out_acl, u32 *out_len, bool *out_present)
{
	const ACL *acl;
	u32 off, aces_sz = 0, count = 0, i;
	u8 *buf, *dst;
	ACL *oacl;

	*out_acl = NULL;
	*out_len = 0;
	*out_present = false;
	if (!src || src_len < sizeof(ACL))
		return STATUS_SUCCESS;
	acl = (const ACL *)src;
	if (acl->AclSize < sizeof(ACL) || acl->AclSize > src_len)
		return STATUS_SUCCESS;
	if (parts == GB_SACL_PARTS) {
		buf = kmemdup(src, acl->AclSize, GFP_KERNEL);
		if (!buf)
			return STATUS_NO_MEMORY;
		*out_acl = buf;
		*out_len = acl->AclSize;
		*out_present = true;
		return STATUS_SUCCESS;
	}

	off = sizeof(ACL);
	for (i = 0; i < acl->AceCount; i++) {
		const ACE_HEADER *ah;
		bool keep;

		if (off + sizeof(*ah) > acl->AclSize)
			break;
		ah = (const ACE_HEADER *)(src + off);
		if (ah->AceSize < sizeof(*ah) || ah->AceSize > acl->AclSize - off)
			break;
		keep = parts & gb_se_sacl_part(ah->AceType);
		if (keep) {
			aces_sz += ah->AceSize;
			count++;
		}
		off += ah->AceSize;
	}
	if (count == 0) {
		if (parts & GB_SACL_SECURITY_INFORMATION && acl->AceCount == 0) {
			buf = kmemdup(src, sizeof(ACL), GFP_KERNEL);
			if (!buf)
				return STATUS_NO_MEMORY;
			oacl = (ACL *)buf;
			oacl->AclSize = sizeof(ACL);
			oacl->AceCount = 0;
			*out_acl = buf;
			*out_len = sizeof(ACL);
			*out_present = true;
		}
		return STATUS_SUCCESS;
	}
	if (sizeof(ACL) + aces_sz > 0xFFFFU)
		return STATUS_INVALID_ACL;
	buf = kzalloc(sizeof(ACL) + aces_sz, GFP_KERNEL);
	if (!buf)
		return STATUS_NO_MEMORY;
	oacl = (ACL *)buf;
	oacl->AclRevision = acl->AclRevision;
	oacl->AclSize = (u16)(sizeof(ACL) + aces_sz);
	oacl->AceCount = (u16)count;
	dst = buf + sizeof(ACL);
	off = sizeof(ACL);
	for (i = 0; i < acl->AceCount; i++) {
		const ACE_HEADER *ah;
		bool keep;

		if (off + sizeof(*ah) > acl->AclSize)
			break;
		ah = (const ACE_HEADER *)(src + off);
		if (ah->AceSize < sizeof(*ah) || ah->AceSize > acl->AclSize - off)
			break;
		keep = parts & gb_se_sacl_part(ah->AceType);
		if (keep) {
			memcpy(dst, ah, ah->AceSize);
			dst += ah->AceSize;
		}
		off += ah->AceSize;
	}
	*out_acl = buf;
	*out_len = (u32)(sizeof(ACL) + aces_sz);
	*out_present = true;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_merge_sacl(const u8 *old_sacl, u32 old_len,
				 const u8 *new_sacl, u32 new_len,
				 u32 parts,
				 u8 **out_acl, u32 *out_len, bool *out_present)
{
	u8 *keep_old = NULL, *take_new = NULL, *merged = NULL;
	u32 keep_len = 0, take_len = 0;
	bool keep_present = false, take_present = false;
	const ACL *a1, *a2;
	u32 aces1 = 0, aces2 = 0, total_sz, total_cnt;
	ACL *oacl;
	NTSTATUS st;

	*out_acl = NULL;
	*out_len = 0;
	*out_present = false;

	st = gb_se_filter_sacl(old_sacl, old_len, GB_SACL_PARTS & ~parts,
			       &keep_old, &keep_len, &keep_present);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_filter_sacl(new_sacl, new_len, parts,
			       &take_new, &take_len, &take_present);
	if (!NT_SUCCESS(st)) {
		kfree(keep_old);
		return st;
	}
	if (!keep_present && !take_present) {
		kfree(keep_old);
		kfree(take_new);
		return STATUS_SUCCESS;
	}
	if (keep_present && !take_present) {
		*out_acl = keep_old;
		*out_len = keep_len;
		*out_present = true;
		kfree(take_new);
		return STATUS_SUCCESS;
	}
	if (!keep_present && take_present) {
		*out_acl = take_new;
		*out_len = take_len;
		*out_present = true;
		kfree(keep_old);
		return STATUS_SUCCESS;
	}

	a1 = (const ACL *)keep_old;
	a2 = (const ACL *)take_new;
	aces1 = keep_len - sizeof(ACL);
	aces2 = take_len - sizeof(ACL);
	total_sz = sizeof(ACL) + aces1 + aces2;
	total_cnt = (u32)a1->AceCount + (u32)a2->AceCount;
	if (total_sz > 0xFFFFU || total_cnt > 0xFFFFU) {
		kfree(keep_old);
		kfree(take_new);
		return STATUS_INVALID_ACL;
	}
	merged = kzalloc(total_sz, GFP_KERNEL);
	if (!merged) {
		kfree(keep_old);
		kfree(take_new);
		return STATUS_NO_MEMORY;
	}
	oacl = (ACL *)merged;
	oacl->AclRevision = max(a1->AclRevision, a2->AclRevision);
	oacl->AclSize = (u16)total_sz;
	oacl->AceCount = (u16)total_cnt;
	if (aces1)
		memcpy(merged + sizeof(ACL), keep_old + sizeof(ACL), aces1);
	if (aces2)
		memcpy(merged + sizeof(ACL) + aces1, take_new + sizeof(ACL), aces2);
	kfree(keep_old);
	kfree(take_new);
	*out_acl = merged;
	*out_len = total_sz;
	*out_present = true;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_se_parse_user_sd_set(u64 sd_ptr, u32 sec_info,
					u16 *ctrl_out,
					struct gb_se_sid *owner_out, bool *has_owner_out,
					struct gb_se_sid *group_out, bool *has_group_out,
					bool *dacl_present_out, u8 **dacl_out, u32 *dacl_len_out,
					bool *sacl_present_out, u8 **sacl_out, u32 *sacl_len_out)
{
	struct gb_sd_relative_u rel;
	SECURITY_DESCRIPTOR abs_sd;
	u64 owner_ptr = 0, group_ptr = 0, dacl_ptr = 0, sacl_ptr = 0;
	bool want_owner = (sec_info & GB_OWNER_SECURITY_INFORMATION) != 0;
	bool want_group = (sec_info & GB_GROUP_SECURITY_INFORMATION) != 0;
	bool want_dacl = (sec_info & GB_DACL_SECURITY_INFORMATION) != 0;
	bool want_sacl = (sec_info & GB_SACL_PARTS) != 0;
	NTSTATUS st;

	*ctrl_out = 0;
	*has_owner_out = false;
	*has_group_out = false;
	*dacl_present_out = false;
	*dacl_out = NULL;
	*dacl_len_out = 0;
	*sacl_present_out = false;
	*sacl_out = NULL;
	*sacl_len_out = 0;

	if (copy_from_user(&rel, (const void __user *)(uintptr_t)sd_ptr, sizeof(rel)))
		return STATUS_ACCESS_VIOLATION;
	if (rel.revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_REVISION_MISMATCH;
	*ctrl_out = rel.control;

	if (rel.control & SE_SELF_RELATIVE) {
		if (rel.owner)
			owner_ptr = sd_ptr + rel.owner;
		if (rel.group)
			group_ptr = sd_ptr + rel.group;
		if ((rel.control & SE_DACL_PRESENT) && rel.dacl)
			dacl_ptr = sd_ptr + rel.dacl;
		if ((rel.control & GB_SE_SACL_PRESENT) && rel.sacl)
			sacl_ptr = sd_ptr + rel.sacl;
	} else {
		if (copy_from_user(&abs_sd, (const void __user *)(uintptr_t)sd_ptr, sizeof(abs_sd)))
			return STATUS_ACCESS_VIOLATION;
		owner_ptr = (u64)(uintptr_t)abs_sd.Owner;
		group_ptr = (u64)(uintptr_t)abs_sd.Group;
		if (rel.control & SE_DACL_PRESENT)
			dacl_ptr = (u64)(uintptr_t)abs_sd.Dacl;
		if (rel.control & GB_SE_SACL_PRESENT)
			sacl_ptr = (u64)(uintptr_t)abs_sd.Sacl;
	}

	if (want_owner && owner_ptr) {
		st = gb_se_copy_sid_from_user(owner_ptr, owner_out);
		if (!NT_SUCCESS(st))
			return st;
		*has_owner_out = true;
	}
	if (want_group && group_ptr) {
		st = gb_se_copy_sid_from_user(group_ptr, group_out);
		if (!NT_SUCCESS(st))
			return st;
		*has_group_out = true;
	}
	if (want_dacl) {
		*dacl_present_out = (rel.control & SE_DACL_PRESENT) != 0;
		if (dacl_ptr) {
			st = gb_se_copy_acl_from_user(dacl_ptr, dacl_out, dacl_len_out);
			if (!NT_SUCCESS(st))
				return st;
		}
	}
	if (want_sacl) {
		*sacl_present_out = (rel.control & GB_SE_SACL_PRESENT) != 0;
		if (sacl_ptr) {
			st = gb_se_copy_acl_from_user(sacl_ptr, sacl_out, sacl_len_out);
			if (!NT_SUCCESS(st)) {
				kfree(*dacl_out);
				*dacl_out = NULL;
				*dacl_len_out = 0;
				return st;
			}
		}
	}
	return STATUS_SUCCESS;
}

/*
 * Processes, threads, tokens and jobs always have an integrity label, also when their security does not say so: the
 * level of the program, or of the one who made the token or job (samples/se_services). Others cannot write to what is
 * above their level, and not read processes. Browsers look the label up and make it stricter.
 */
static bool gb_se_usual_label(PVOID object, struct gb_se_label *label)
{
	struct gb_se_token *tok;

	label->mask = GB_LABEL_NO_WRITE_UP;
	if (gb_ps_is_process(object) || gb_ps_is_thread(object)) {
		tok = gb_ps_reference_token_of(object);
		label->level = tok ? gb_se_integrity_rid_locked(tok) : GB_SYSTEM_LEVEL;
		label->mask |= GB_LABEL_NO_READ_UP;
		if (tok)
			gb_ob_dereference(tok);
		return true;
	}
	if (!gb_ob_is_object(object) ||
	    (gb_ob_type_of(object) != gb_se_token_type && gb_ob_type_of(object) != gb_ps_job_type))
		return false;
	label->level = gb_ob_creator_level(object);
	return true;
}

static bool gb_se_has_label(const u8 *sacl, u32 len)
{
	const ACL *acl = (const ACL *)sacl;
	u32 at = sizeof(ACL), i;

	for (i = 0; sacl && i < acl->AceCount && at + sizeof(ACE_HEADER) <= len; i++) {
		const ACE_HEADER *ace = (const ACE_HEADER *)(sacl + at);

		if (ace->AceType == GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE)
			return true;
		if (ace->AceSize < sizeof(*ace))
			break;
		at += ace->AceSize;
	}
	return false;
}

/* Adds a label to a list that has none, or makes one. */
static NTSTATUS gb_se_add_label(const struct gb_se_label *label, u8 **sacl, u32 *len)
{
	struct {
		ACL acl;
		ACE_HEADER ace;
		__le32 mask;
		u8 sid[8];
		__le32 level;
	} __packed one = {
		.acl = { .AclRevision = ACL_REVISION, .AclSize = sizeof(one), .AceCount = 1 },
		.ace = { .AceType = GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE, .AceSize = sizeof(one) - sizeof(ACL) },
		.mask = cpu_to_le32(label->mask),
		.level = cpu_to_le32(label->level),
	};
	u8 *merged = NULL;
	u32 merged_len = 0;
	bool present;
	NTSTATUS st;

	memcpy(one.sid, gb_sid_label_medium, sizeof(one.sid));
	st = gb_se_merge_sacl(*sacl, *len, (const u8 *)&one, sizeof(one), GB_LABEL_SECURITY_INFORMATION, &merged, &merged_len, &present);
	if (NT_SUCCESS(st)) {
		kfree(*sacl);
		*sacl = merged;
		*len = merged_len;
	}
	return st;
}

/* The descriptors of keys and files are stored with them, any other object carries its own. */
static NTSTATUS gb_se_load_sd(PVOID object, u8 **sd, u32 *len)
{
	NTSTATUS st;

	if (gb_cm_is_key_object(object))
		return gb_cm_load_security(object, sd, len);
	st = gb_file_load_security(object, sd, len);
	return NT_SUCCESS(st) && !*sd ? gb_ob_get_security_desc(object, sd, len) : st;
}

/* The rights that a handle needs to read or change parts of a descriptor */
static ACCESS_MASK gb_se_rights_for(u32 sec_info, bool change)
{
	const u32 plain = GB_OWNER_SECURITY_INFORMATION | GB_GROUP_SECURITY_INFORMATION | GB_LABEL_SECURITY_INFORMATION;
	ACCESS_MASK rights = 0;

	if (sec_info & plain)
		rights |= change ? GB_WRITE_OWNER : GB_READ_CONTROL;
	if (sec_info & (GB_DACL_SECURITY_INFORMATION | GB_ATTRIBUTE_SECURITY_INFORMATION | GB_TRUST_LABEL_SECURITY_INFORMATION))
		rights |= change ? GB_WRITE_DAC : GB_READ_CONTROL;
	if (change && sec_info & GB_SCOPE_SECURITY_INFORMATION)
		rights |= GB_ACCESS_SYSTEM_SECURITY;
	else if (sec_info & GB_SCOPE_SECURITY_INFORMATION)
		rights |= GB_READ_CONTROL;
	if (sec_info & GB_SACL_SECURITY_INFORMATION)
		rights |= GB_ACCESS_SYSTEM_SECURITY;
	return rights;
}

/* NtQuerySecurityObject(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, ULONG, PULONG) */
NTSTATUS gb_svc_NtQuerySecurityObject(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u32 sec_info = (u32)a[1];
	u64 out_ptr = a[2];
	u32 out_len = (u32)a[3];
	u64 needed_ptr = a[4];
	bool want_owner = (sec_info & GB_OWNER_SECURITY_INFORMATION) != 0;
	bool want_group = (sec_info & GB_GROUP_SECURITY_INFORMATION) != 0;
	bool want_dacl = (sec_info & GB_DACL_SECURITY_INFORMATION) != 0;
	bool want_label = (sec_info & GB_LABEL_SECURITY_INFORMATION) != 0;
	PVOID obj = NULL;
	bool deref = false;
	u8 *sd = NULL, *filt_sacl = NULL, *out_sd = NULL;
	u32 sd_len = 0, filt_sacl_len = 0;
	bool filt_sacl_present = false;
	struct gb_se_rel_sd_view v;
	struct gb_se_label label;
	bool labelled = false, secured;
	u32 owner_off = 0, group_off = 0, dacl_off = 0, sacl_off = 0;
	u32 total = sizeof(struct gb_sd_relative_u);
	u16 out_ctrl = SE_SELF_RELATIVE;
	struct gb_sd_relative_u *hdr;
	NTSTATUS st;

	if (!needed_ptr)
		return STATUS_ACCESS_VIOLATION;

	if (h == GB_CURRENT_PROCESS_HANDLE) {
		obj = gb_ps_current_process();
	} else if (h == GB_CURRENT_THREAD_HANDLE) {
		obj = gb_ps_current_thread();
	} else if (h == GB_CURRENT_PROCESS_TOKEN_HANDLE ||
		   h == GB_CURRENT_THREAD_TOKEN_HANDLE ||
		   h == GB_CURRENT_EFFECTIVE_TOKEN_HANDLE) {
		struct gb_se_token *tok = NULL;

		st = gb_se_ref_token_handle(h, &tok, NULL);
		if (!NT_SUCCESS(st))
			return st;
		obj = tok;
		deref = true;
	} else {
		ACCESS_MASK granted = 0, needed = gb_se_rights_for(sec_info, false);

		st = gb_ob_reference_by_handle(h, NULL, &obj, &granted);
		if (!NT_SUCCESS(st))
			return st;
		if ((granted & needed) != needed && !gb_caller_is_kernel()) {
			gb_ob_dereference(obj);
			return STATUS_ACCESS_DENIED;
		}
		deref = true;
	}

	st = gb_se_load_sd(obj, &sd, &sd_len);
	labelled = want_label && gb_se_usual_label(obj, &label);
	secured = sd || gb_ob_has_security(obj);
	if (deref)
		gb_ob_dereference(obj);
	if (!NT_SUCCESS(st))
		return st;

	if (!secured) {
		memset(&v, 0, sizeof(v));
	} else if (!sd || sd_len == 0 || !gb_se_parse_rel_sd(sd, sd_len, &v)) {
		kfree(sd);
		sd = gb_se_build_default_object_sd(&sd_len);
		if (!sd)
			return STATUS_NO_MEMORY;
		gb_se_parse_rel_sd(sd, sd_len, &v);
	}

	if (want_owner) {
		out_ctrl |= v.ctrl & GB_SE_OWNER_DEFAULTED;
		if (v.has_owner && v.owner.len >= 8) {
			owner_off = total;
			total += v.owner.len;
		}
	}
	if (want_group) {
		out_ctrl |= v.ctrl & GB_SE_GROUP_DEFAULTED;
		if (v.has_group && v.group.len >= 8) {
			group_off = total;
			total += v.group.len;
		}
	}
	if (want_dacl) {
		out_ctrl |= v.ctrl & (SE_DACL_PRESENT | SE_DACL_DEFAULTED |
				      GB_SE_DACL_AUTO_INHERITED | GB_SE_DACL_PROTECTED);
		if ((v.ctrl & SE_DACL_PRESENT) && v.dacl && v.dacl_len >= sizeof(ACL)) {
			dacl_off = total;
			total += v.dacl_len;
		}
	}
	if ((sec_info & GB_SACL_PARTS) && (v.ctrl & GB_SE_SACL_PRESENT)) {
		if (v.sacl && v.sacl_len >= sizeof(ACL)) {
			st = gb_se_filter_sacl(v.sacl, v.sacl_len, sec_info & GB_SACL_PARTS,
					       &filt_sacl, &filt_sacl_len, &filt_sacl_present);
			if (!NT_SUCCESS(st))
				goto out_free;
			/* There is a list, only nothing of what was asked for. */
			if (!filt_sacl_present && !labelled) {
				ACL *none = kzalloc(sizeof(*none), GFP_KERNEL);

				if (!none) {
					st = STATUS_NO_MEMORY;
					goto out_free;
				}
				none->AclRevision = ACL_REVISION;
				none->AclSize = sizeof(*none);
				filt_sacl = (u8 *)none;
				filt_sacl_len = sizeof(*none);
				filt_sacl_present = true;
			}
			if (filt_sacl_present)
				out_ctrl |= GB_SE_SACL_PRESENT |
					    (v.ctrl & (GB_SE_SACL_DEFAULTED |
						       GB_SE_SACL_AUTO_INHERITED |
						       GB_SE_SACL_PROTECTED));
		} else {
			out_ctrl |= GB_SE_SACL_PRESENT |
				    (v.ctrl & (GB_SE_SACL_DEFAULTED |
					       GB_SE_SACL_AUTO_INHERITED |
					       GB_SE_SACL_PROTECTED));
		}
	}

	if (labelled && !gb_se_has_label(filt_sacl, filt_sacl_len)) {
		st = gb_se_add_label(&label, &filt_sacl, &filt_sacl_len);
		if (!NT_SUCCESS(st))
			goto out_free;
		out_ctrl |= GB_SE_SACL_PRESENT | GB_SE_SACL_AUTO_INHERITED;
		filt_sacl_present = true;
	}
	if (filt_sacl_present) {
		sacl_off = total;
		total += filt_sacl_len;
	}

	st = gb_se_write_ret_len(false, needed_ptr, total);
	if (!NT_SUCCESS(st))
		goto out_free;
	if (!out_ptr || out_len < total) {
		st = STATUS_BUFFER_TOO_SMALL;
		goto out_free;
	}

	out_sd = kzalloc(total, GFP_KERNEL);
	if (!out_sd) {
		st = STATUS_NO_MEMORY;
		goto out_free;
	}
	hdr = (struct gb_sd_relative_u *)out_sd;
	hdr->revision = SECURITY_DESCRIPTOR_REVISION;
	hdr->control = out_ctrl;
	hdr->owner = owner_off;
	hdr->group = group_off;
	hdr->dacl = dacl_off;
	hdr->sacl = sacl_off;
	if (owner_off)
		memcpy(out_sd + owner_off, v.owner.bytes, v.owner.len);
	if (group_off)
		memcpy(out_sd + group_off, v.group.bytes, v.group.len);
	if (dacl_off)
		memcpy(out_sd + dacl_off, v.dacl, v.dacl_len);
	if (sacl_off && filt_sacl)
		memcpy(out_sd + sacl_off, filt_sacl, filt_sacl_len);

	if (copy_to_user((void __user *)(uintptr_t)out_ptr, out_sd, total))
		st = STATUS_ACCESS_VIOLATION;

out_free:
	kfree(out_sd);
	kfree(filt_sacl);
	kfree(sd);
	return st;
}

/* A self-relative descriptor made of these parts */
static u8 *gb_se_pack_sd(u16 ctrl, const struct gb_se_sid *owner, const struct gb_se_sid *group,
			 const u8 *dacl, u32 dacl_len, const u8 *sacl, u32 sacl_len, u32 *len)
{
	u32 owner_off = 0, group_off = 0, dacl_off = 0, sacl_off = 0;
	u32 total = sizeof(struct gb_sd_relative_u);
	struct gb_sd_relative_u *hdr;
	u8 *packed;

	if (owner && owner->len >= 8) {
		owner_off = total;
		total += owner->len;
	}
	if (group && group->len >= 8) {
		group_off = total;
		total += group->len;
	}
	if (dacl && dacl_len >= sizeof(ACL)) {
		dacl_off = total;
		total += dacl_len;
	}
	if (sacl && sacl_len >= sizeof(ACL)) {
		sacl_off = total;
		total += sacl_len;
	}

	packed = kzalloc(total, GFP_KERNEL);
	if (!packed)
		return NULL;
	hdr = (struct gb_sd_relative_u *)packed;
	hdr->revision = SECURITY_DESCRIPTOR_REVISION;
	hdr->control = ctrl;
	hdr->owner = owner_off;
	hdr->group = group_off;
	hdr->dacl = dacl_off;
	hdr->sacl = sacl_off;
	if (owner_off)
		memcpy(packed + owner_off, owner->bytes, owner->len);
	if (group_off)
		memcpy(packed + group_off, group->bytes, group->len);
	if (dacl_off)
		memcpy(packed + dacl_off, dacl, dacl_len);
	if (sacl_off)
		memcpy(packed + sacl_off, sacl, sacl_len);
	*len = total;
	return packed;
}

static NTSTATUS gb_se_store_packed(PVOID object, const u8 *packed, u32 total)
{
	NTSTATUS st;

	if (gb_cm_is_key_object(object))
		return gb_cm_store_security(object, packed, total);
	st = gb_file_store_security(object, packed, total);
	return NT_SUCCESS(st) ? gb_ob_set_security_desc(object, packed, total) : st;
}

/* Stores a descriptor made of these parts as the object's own. */
static NTSTATUS gb_se_store_sd(PVOID object, u16 ctrl, const struct gb_se_sid *owner,
			       const struct gb_se_sid *group, const u8 *dacl, u32 dacl_len,
			       const u8 *sacl, u32 sacl_len)
{
	u32 total;
	u8 *packed = gb_se_pack_sd(ctrl, owner, group, dacl, dacl_len, sacl, sacl_len, &total);
	NTSTATUS st;

	if (!packed)
		return STATUS_NO_MEMORY;
	st = gb_se_store_packed(object, packed, total);
	kfree(packed);
	return st;
}

static bool gb_se_ace_has_mask(u8 type)
{
	switch (type) {
	case GB_ACCESS_ALLOWED_ACE_TYPE:
	case GB_ACCESS_DENIED_ACE_TYPE:
	case GB_ACCESS_ALLOWED_OBJECT_ACE_TYPE:
	case GB_ACCESS_DENIED_OBJECT_ACE_TYPE:
	case GB_ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
	case GB_ACCESS_DENIED_CALLBACK_ACE_TYPE:
	case GB_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
	case GB_ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
		return true;
	default:
		return false;
	}
}

/*
 * Turns the masks of an access list into the ones an object of this type stores: generic rights
 * become the type's own, and rights its GENERIC_ALL does not include go. Entries that are only
 * there to be inherited stay as they are.
 */
static void gb_se_map_acl(u8 *acl_bytes, u32 len, const struct gb_generic_mapping *map)
{
	const u32 generic = GB_GENERIC_READ | GB_GENERIC_WRITE | GB_GENERIC_EXECUTE |
			    GB_GENERIC_ALL;
	u32 off = sizeof(ACL), i;

	for (i = 0; i < ((const ACL *)acl_bytes)->AceCount && off + 8U <= len; i++) {
		const ACE_HEADER *ace = (const ACE_HEADER *)(acl_bytes + off);
		u32 size = ace->AceSize, mask, own;

		if (size < 8U || off + size > len)
			return;
		if (gb_se_ace_has_mask(ace->AceType) && !(ace->AceFlags & GB_INHERIT_ONLY_ACE)) {
			memcpy(&mask, acl_bytes + off + sizeof(*ace), sizeof(mask));
			own = mask & ~generic;
			if (mask & GB_GENERIC_READ)
				own |= map->generic_read;
			if (mask & GB_GENERIC_WRITE)
				own |= map->generic_write;
			if (mask & GB_GENERIC_EXECUTE)
				own |= map->generic_execute;
			if (mask & GB_GENERIC_ALL)
				own |= map->generic_all;
			own &= map->generic_all | GB_ACCESS_SYSTEM_SECURITY;
			memcpy(acl_bytes + off + sizeof(*ace), &own, sizeof(own));
		}
		off += size;
	}
}

/* What a driver was refused, for the trace of a session */
static NTSTATUS gb_se_note(const char *what, NTSTATUS st)
{
	if (unlikely(gb_trace_session) && !NT_SUCCESS(st))
		pr_info("glassbone[se]: %s for a driver -> %08x (%s, %pS)\n", what, (u32)st, current->comm,
			__builtin_return_address(0));
	return st;
}

/* ---- The same for drivers, whose descriptors are in kernel memory ---- */

struct gb_sd_parts {
	u16 control;
	struct gb_se_sid owner, group; /* without a length if there is none */
	const u8 *dacl, *sacl;
	u32 dacl_len, sacl_len;
};

static const u8 *gb_se_acl_at(const u8 *acl, u32 *len)
{
	*len = acl ? ((const ACL *)acl)->AclSize : 0;
	return *len >= sizeof(ACL) ? acl : NULL;
}

/* Absolute or self-relative */
static bool gb_se_take_apart(const void *sd, struct gb_sd_parts *parts)
{
	const SECURITY_DESCRIPTOR *abs = sd;
	const struct gb_sd_relative_u *rel = sd;
	const u8 *owner, *group, *dacl, *sacl;

	memset(parts, 0, sizeof(*parts));
	if (!sd || rel->revision != SECURITY_DESCRIPTOR_REVISION)
		return false;
	parts->control = rel->control;
	if (rel->control & SE_SELF_RELATIVE) {
		owner = rel->owner ? (const u8 *)sd + rel->owner : NULL;
		group = rel->group ? (const u8 *)sd + rel->group : NULL;
		dacl = rel->dacl ? (const u8 *)sd + rel->dacl : NULL;
		sacl = rel->sacl ? (const u8 *)sd + rel->sacl : NULL;
	} else {
		owner = (const u8 *)abs->Owner;
		group = (const u8 *)abs->Group;
		dacl = (const u8 *)abs->Dacl;
		sacl = (const u8 *)abs->Sacl;
	}
	if ((owner && !gb_se_sid_from_buf(owner, GB_SE_MAX_SID_LEN, &parts->owner)) ||
	    (group && !gb_se_sid_from_buf(group, GB_SE_MAX_SID_LEN, &parts->group)))
		return false;
	if (rel->control & SE_DACL_PRESENT)
		parts->dacl = gb_se_acl_at(dacl, &parts->dacl_len);
	if (rel->control & GB_SE_SACL_PRESENT)
		parts->sacl = gb_se_acl_at(sacl, &parts->sacl_len);
	return true;
}

#define GB_DACL_CONTROL (SE_DACL_PRESENT | SE_DACL_DEFAULTED | GB_SE_DACL_AUTO_INHERITED | GB_SE_DACL_PROTECTED)
#define GB_SACL_CONTROL (GB_SE_SACL_PRESENT | GB_SE_SACL_AUTO_INHERITED | GB_SE_SACL_PROTECTED)

/* @old with the parts of @change that @info names. A new label replaces the whole audit list. */
static u8 *gb_se_changed_sd(const void *old, u32 info, const void *change, const struct gb_generic_mapping *map, u32 *len)
{
	struct gb_sd_parts now, next;
	u8 *packed;

	(void)gb_se_take_apart(old, &now);
	if (!gb_se_take_apart(change, &next))
		return NULL;
	if (info & GB_OWNER_SECURITY_INFORMATION)
		now.owner = next.owner;
	if (info & GB_GROUP_SECURITY_INFORMATION)
		now.group = next.group;
	if (info & GB_DACL_SECURITY_INFORMATION) {
		now.dacl = next.dacl;
		now.dacl_len = next.dacl_len;
		now.control = (now.control & ~GB_DACL_CONTROL) | (next.control & GB_DACL_CONTROL);
	}
	if (info & GB_SACL_PARTS) {
		now.sacl = next.sacl;
		now.sacl_len = next.sacl_len;
		now.control = (now.control & ~GB_SACL_CONTROL) | (next.control & GB_SACL_CONTROL);
	}
	packed = gb_se_pack_sd(now.control | SE_SELF_RELATIVE, &now.owner, &now.group, now.dacl, now.dacl_len, now.sacl,
			       now.sacl_len, len);
	if (packed && map && (info & GB_DACL_SECURITY_INFORMATION) && now.dacl)
		gb_se_map_acl(packed + ((const struct gb_sd_relative_u *)packed)->dacl, now.dacl_len, map);
	return packed;
}

/* The parts of @sd that @info names, self-relative. To be freed with kfree(), or NULL */
u8 *gb_se_parts_of_sd(const void *sd, u32 info, u32 *len)
{
	return gb_se_changed_sd(NULL, info, sd, NULL, len);
}

/* A copy in pool memory, which the caller gives back with ObReleaseObjectSecurity */
NTSTATUS NTAPI gb_se_object_sd_for_driver(PVOID object, PVOID *sd, BOOLEAN *allocated)
{
	u8 *own = NULL;
	u32 len = 0;
	NTSTATUS st = gb_se_load_sd(object, &own, &len);

	*sd = NULL;
	*allocated = 0;
	if (!NT_SUCCESS(st))
		return gb_se_note("ObGetObjectSecurity", st);
	if (!own)
		own = gb_se_build_default_object_sd(&len);
	*sd = own ? gb_nt_pool_alloc(len, GB_SD_POOL_TAG, false) : NULL;
	if (*sd)
		memcpy(*sd, own, len);
	kfree(own);
	*allocated = *sd != NULL;
	return gb_se_note("ObGetObjectSecurity", *sd ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES);
}

NTSTATUS NTAPI gb_se_set_object_sd_for_driver(PVOID object, ULONG info, const void *sd)
{
	struct gb_sd_parts parts;
	u8 *own = NULL, *next;
	u32 len = 0;
	NTSTATUS st = gb_se_load_sd(object, &own, &len);

	if (!NT_SUCCESS(st))
		return gb_se_note("ObSetSecurityObjectByPointer", st);
	if (!own)
		own = gb_se_build_default_object_sd(&len);
	next = gb_se_changed_sd(own, info, sd, NULL, &len);
	st = next && gb_se_take_apart(next, &parts) ?
		gb_se_store_sd(object, parts.control, &parts.owner, &parts.group, parts.dacl, parts.dacl_len, parts.sacl,
			       parts.sacl_len) : STATUS_INVALID_SECURITY_DESCR;
	kfree(next);
	kfree(own);
	return gb_se_note("ObSetSecurityObjectByPointer", st);
}

NTSTATUS NTAPI gb_se_set_handle_sd_for_driver(HANDLE h, ULONG info, const void *sd)
{
	ACCESS_MASK granted;
	PVOID object;
	NTSTATUS st = gb_ob_reference_by_handle(h, NULL, &object, &granted);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_set_object_sd_for_driver(object, info, sd);
	gb_ob_dereference(object);
	return st;
}

/*
 * SeCaptureSecurityDescriptor: what a program passed, in one piece in the pool, where nobody changes it any more. The kernel's
 * own descriptors stay where they are, unless the driver wants a copy.
 */
NTSTATUS NTAPI gb_se_capture_for_driver(PVOID from, KPROCESSOR_MODE mode, ULONG pool_type, BOOLEAN force, PVOID *out)
{
	struct gb_se_sid owner = { }, group = { };
	bool has_owner, has_group, has_dacl, has_sacl;
	u32 dacl_len = 0, sacl_len = 0, len = 0;
	u8 *dacl = NULL, *sacl = NULL, *packed;
	KPROCESSOR_MODE before;
	u16 control;
	NTSTATUS st;

	(void)pool_type;
	*out = from;
	if (!from || (mode == KernelMode && !force))
		return STATUS_SUCCESS;
	*out = NULL;
	before = gb_ps_set_previous_mode(mode);
	st = gb_se_parse_user_sd_set((u64)(uintptr_t)from, GB_OWNER_SECURITY_INFORMATION | GB_GROUP_SECURITY_INFORMATION |
				     GB_DACL_SECURITY_INFORMATION | GB_SACL_SECURITY_INFORMATION, &control, &owner, &has_owner, &group,
				     &has_group, &has_dacl, &dacl, &dacl_len, &has_sacl, &sacl, &sacl_len);
	gb_ps_set_previous_mode(before);
	if (st)
		return gb_se_note("SeCaptureSecurityDescriptor", st);
	packed = gb_se_pack_sd(control | SE_SELF_RELATIVE, &owner, &group, dacl, dacl_len, sacl, sacl_len, &len);
	kfree(dacl);
	kfree(sacl);
	*out = packed ? gb_nt_pool_alloc(len, GB_SD_POOL_TAG, false) : NULL;
	if (*out)
		memcpy(*out, packed, len);
	kfree(packed);
	return *out ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

void NTAPI gb_se_release_for_driver(PVOID sd, KPROCESSOR_MODE mode, BOOLEAN force)
{
	if (sd && (mode != KernelMode || force))
		gb_nt_pool_free(sd);
}

/* Gives the driver a new descriptor for its object. The old one stays the caller's. */
NTSTATUS NTAPI gb_se_change_sd_for_driver(PVOID object, const ULONG *info, const void *change, PVOID *sd, ULONG pool_type,
					  const struct gb_generic_mapping *map)
{
	u32 len = 0;
	u8 *next;
	PVOID copy;

	(void)object;
	(void)pool_type;
	if (!*sd)
		return gb_se_note("SeSetSecurityDescriptorInfo", STATUS_NO_SECURITY_ON_OBJECT);
	next = gb_se_changed_sd(*sd, *info, change, map, &len);
	if (!next)
		return gb_se_note("SeSetSecurityDescriptorInfo", STATUS_INVALID_SECURITY_DESCR);
	copy = gb_nt_pool_alloc(len, GB_SD_POOL_TAG, false);
	if (copy) {
		memcpy(copy, next, len);
		*sd = copy;
	}
	kfree(next);
	return gb_se_note("SeSetSecurityDescriptorInfo", copy ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES);
}

/* NtSetSecurityObject(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR) */
NTSTATUS gb_svc_NtSetSecurityObject(const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u32 sec_info = (u32)a[1];
	u64 sd_ptr = a[2];
	bool set_owner = (sec_info & GB_OWNER_SECURITY_INFORMATION) != 0;
	bool set_group = (sec_info & GB_GROUP_SECURITY_INFORMATION) != 0;
	bool set_dacl = (sec_info & GB_DACL_SECURITY_INFORMATION) != 0;
	const u32 set_parts = sec_info & GB_SACL_PARTS;
	PVOID obj = NULL;
	bool deref = false;
	u16 new_ctrl = 0, out_ctrl = SE_SELF_RELATIVE;
	struct gb_se_sid new_owner = { 0 }, new_group = { 0 };
	bool has_new_owner = false, has_new_group = false;
	bool new_dacl_present = false, new_sacl_present = false;
	u8 *new_dacl = NULL, *new_sacl = NULL, *old_sd = NULL;
	u8 *merged_sacl = NULL;
	u32 new_dacl_len = 0, new_sacl_len = 0, old_len = 0, merged_sacl_len = 0;
	bool merged_sacl_present = false;
	struct gb_se_rel_sd_view old_v;
	struct gb_se_sid fin_owner = { 0 }, fin_group = { 0 };
	bool has_fin_owner = false, has_fin_group = false;
	const u8 *fin_dacl = NULL, *fin_sacl = NULL;
	u32 fin_dacl_len = 0, fin_sacl_len = 0;
	NTSTATUS st;

	if (!sd_ptr)
		return STATUS_INVALID_PARAMETER;

	if (h == GB_CURRENT_PROCESS_HANDLE) {
		obj = gb_ps_current_process();
	} else if (h == GB_CURRENT_THREAD_HANDLE) {
		obj = gb_ps_current_thread();
	} else if (h == GB_CURRENT_PROCESS_TOKEN_HANDLE ||
		   h == GB_CURRENT_THREAD_TOKEN_HANDLE ||
		   h == GB_CURRENT_EFFECTIVE_TOKEN_HANDLE) {
		struct gb_se_token *tok = NULL;

		st = gb_se_ref_token_handle(h, &tok, NULL);
		if (!NT_SUCCESS(st))
			return st;
		obj = tok;
		deref = true;
	} else {
		ACCESS_MASK granted = 0, needed = gb_se_rights_for(sec_info, true);

		st = gb_ob_reference_by_handle(h, NULL, &obj, &granted);
		if (!NT_SUCCESS(st))
			return st;
		if ((granted & needed) != needed && !gb_caller_is_kernel()) {
			gb_ob_dereference(obj);
			return STATUS_ACCESS_DENIED;
		}
		deref = true;
	}

	st = gb_se_parse_user_sd_set(sd_ptr, sec_info, &new_ctrl,
				     &new_owner, &has_new_owner,
				     &new_group, &has_new_group,
				     &new_dacl_present, &new_dacl, &new_dacl_len,
				     &new_sacl_present, &new_sacl, &new_sacl_len);
	if (!NT_SUCCESS(st))
		goto out_deref;

	if (set_parts & GB_TRUST_LABEL_SECURITY_INFORMATION && !gb_se_may_give_trust(new_sacl, new_sacl_len, true)) {
		st = STATUS_ACCESS_DENIED;
		goto out_free;
	}
	if (!(set_owner || set_group || set_dacl || set_parts)) {
		st = STATUS_SUCCESS;
		goto out_free;
	}

	st = gb_se_load_sd(obj, &old_sd, &old_len);
	if (!NT_SUCCESS(st))
		goto out_free;
	if (!old_sd || old_len == 0 || !gb_se_parse_rel_sd(old_sd, old_len, &old_v)) {
		kfree(old_sd);
		old_sd = gb_se_build_default_object_sd(&old_len);
		if (!old_sd) {
			st = STATUS_NO_MEMORY;
			goto out_free;
		}
		gb_se_parse_rel_sd(old_sd, old_len, &old_v);
	}

	/* Owner */
	if (set_owner) {
		out_ctrl |= new_ctrl & GB_SE_OWNER_DEFAULTED;
		if (has_new_owner) {
			fin_owner = new_owner;
			has_fin_owner = true;
		}
	} else {
		out_ctrl |= old_v.ctrl & GB_SE_OWNER_DEFAULTED;
		if (old_v.has_owner) {
			fin_owner = old_v.owner;
			has_fin_owner = true;
		}
	}

	/* Group */
	if (set_group) {
		out_ctrl |= new_ctrl & GB_SE_GROUP_DEFAULTED;
		if (has_new_group) {
			fin_group = new_group;
			has_fin_group = true;
		}
	} else {
		out_ctrl |= old_v.ctrl & GB_SE_GROUP_DEFAULTED;
		if (old_v.has_group) {
			fin_group = old_v.group;
			has_fin_group = true;
		}
	}

	/* DACL */
	if (set_dacl) {
		struct gb_generic_mapping map;

		if (new_dacl && gb_ob_generic_mapping(obj, &map))
			gb_se_map_acl(new_dacl, new_dacl_len, &map);
		out_ctrl |= new_ctrl & (SE_DACL_PRESENT | SE_DACL_DEFAULTED |
					GB_SE_DACL_AUTO_INHERITED | GB_SE_DACL_PROTECTED);
		if (sec_info & GB_PROTECTED_DACL_SECURITY_INFORMATION)
			out_ctrl |= GB_SE_DACL_PROTECTED;
		else if (sec_info & GB_UNPROTECTED_DACL_SECURITY_INFORMATION)
			out_ctrl &= (u16)~GB_SE_DACL_PROTECTED;
		if (new_dacl_present && new_dacl && new_dacl_len >= sizeof(ACL)) {
			fin_dacl = new_dacl;
			fin_dacl_len = new_dacl_len;
		}
	} else {
		out_ctrl |= old_v.ctrl & (SE_DACL_PRESENT | SE_DACL_DEFAULTED |
					  GB_SE_DACL_AUTO_INHERITED | GB_SE_DACL_PROTECTED);
		if ((old_v.ctrl & SE_DACL_PRESENT) && old_v.dacl && old_v.dacl_len >= sizeof(ACL)) {
			fin_dacl = old_v.dacl;
			fin_dacl_len = old_v.dacl_len;
		}
	}

	/* SACL and labels */
	if (!set_parts) {
		out_ctrl |= old_v.ctrl & (GB_SE_SACL_PRESENT | GB_SE_SACL_DEFAULTED |
					  GB_SE_SACL_AUTO_INHERITED | GB_SE_SACL_PROTECTED);
		if ((old_v.ctrl & GB_SE_SACL_PRESENT) && old_v.sacl &&
		    old_v.sacl_len >= sizeof(ACL)) {
			fin_sacl = old_v.sacl;
			fin_sacl_len = old_v.sacl_len;
		}
	} else if (set_parts == GB_SACL_PARTS) {
		out_ctrl |= new_ctrl & (GB_SE_SACL_PRESENT | GB_SE_SACL_DEFAULTED |
					GB_SE_SACL_AUTO_INHERITED | GB_SE_SACL_PROTECTED);
		if (sec_info & GB_PROTECTED_SACL_SECURITY_INFORMATION)
			out_ctrl |= GB_SE_SACL_PROTECTED;
		else if (sec_info & GB_UNPROTECTED_SACL_SECURITY_INFORMATION)
			out_ctrl &= (u16)~GB_SE_SACL_PROTECTED;
		if (new_sacl_present && new_sacl && new_sacl_len >= sizeof(ACL)) {
			fin_sacl = new_sacl;
			fin_sacl_len = new_sacl_len;
		}
	} else {
		st = gb_se_merge_sacl(old_v.sacl, old_v.sacl_len,
				      new_sacl_present ? new_sacl : NULL,
				      new_sacl_present ? new_sacl_len : 0,
				      set_parts,
				      &merged_sacl, &merged_sacl_len, &merged_sacl_present);
		if (!NT_SUCCESS(st))
			goto out_free;
		if (merged_sacl_present) {
			out_ctrl |= GB_SE_SACL_PRESENT |
				    ((old_v.ctrl | new_ctrl) &
				     (GB_SE_SACL_AUTO_INHERITED | GB_SE_SACL_PROTECTED));
			fin_sacl = merged_sacl;
			fin_sacl_len = merged_sacl_len;
		} else if (new_sacl_present) {
			out_ctrl |= GB_SE_SACL_PRESENT; /* a list, but without entries: it is not kept */
		}
		if (sec_info & GB_PROTECTED_SACL_SECURITY_INFORMATION)
			out_ctrl |= GB_SE_SACL_PROTECTED;
		else if (sec_info & GB_UNPROTECTED_SACL_SECURITY_INFORMATION)
			out_ctrl &= (u16)~GB_SE_SACL_PROTECTED;
	}

	st = gb_se_store_sd(obj, out_ctrl, has_fin_owner ? &fin_owner : NULL,
			    has_fin_group ? &fin_group : NULL,
			    fin_dacl, fin_dacl_len, fin_sacl, fin_sacl_len);
out_free:
	kfree(merged_sacl);
	kfree(old_sd);
	kfree(new_dacl);
	kfree(new_sacl);
out_deref:
	if (deref)
		gb_ob_dereference(obj);
	return st;
}

/*
 * Whoever has less trust than an ordinary program marks what it creates: the object gets the level of the creator, or else the
 * creator could not write to it. A list that has a label already stays as it is. @always: also for an ordinary creator
 */
static NTSTATUS gb_se_label_as_creator(const struct gb_se_sid *integrity, bool always, u8 **sacl, u32 *sacl_len)
{
	const ACL *old = *sacl && *sacl_len >= sizeof(ACL) ? (const ACL *)*sacl : NULL;
	const u32 used = old ? *sacl_len : (u32)sizeof(ACL);
	const u32 forbids = GB_SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;
	u32 level, off = sizeof(ACL);
	ACE_HEADER *ace;
	ACL *list;
	u16 n;

	if (integrity->len != GB_LABEL_ACE_LEN - 8U)
		return STATUS_SUCCESS;
	memcpy(&level, integrity->bytes + 8, sizeof(level));
	if (level >= GB_SE_MEDIUM && !always)
		return STATUS_SUCCESS;
	for (n = 0; old && n < old->AceCount && off + sizeof(*ace) <= used; n++) {
		const ACE_HEADER *had = (const ACE_HEADER *)(*sacl + off);

		if (had->AceType == GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE)
			return STATUS_SUCCESS;
		off += max_t(u32, had->AceSize, sizeof(*had));
	}
	list = kzalloc(used + GB_LABEL_ACE_LEN, GFP_KERNEL);
	if (!list)
		return STATUS_NO_MEMORY;
	if (old)
		memcpy(list, old, used);
	else
		list->AclRevision = ACL_REVISION;
	ace = (ACE_HEADER *)((u8 *)list + used);
	ace->AceType = GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE;
	ace->AceSize = GB_LABEL_ACE_LEN;
	memcpy((u8 *)ace + sizeof(*ace), &forbids, sizeof(forbids));
	memcpy((u8 *)ace + 8, integrity->bytes, integrity->len);
	list->AclSize = used + GB_LABEL_ACE_LEN;
	list->AceCount++;
	kfree(*sacl);
	*sacl = (u8 *)list;
	*sacl_len = used + GB_LABEL_ACE_LEN;
	return STATUS_SUCCESS;
}

/*
 * The descriptor in a caller's OBJECT_ATTRIBUTES becomes the new object's own. An owner, group or
 * access list it leaves out comes from the caller's token. Without a descriptor the object keeps
 * the default one. @label: the object gets the level of any creator, as a job does.
 */
NTSTATUS gb_se_make_creator_sd(u64 address, const struct gb_generic_mapping *map, bool label, u8 **sd, u32 *length)
{
	struct gb_se_token *tok = NULL;
	struct gb_se_sid owner = { 0 }, group = { 0 };
	bool has_owner = false, has_group = false, has_dacl = false, has_sacl = false;
	u8 *dacl = NULL, *sacl = NULL;
	u32 dacl_len = 0, sacl_len = 0;
	u16 given = 0, ctrl = SE_SELF_RELATIVE | SE_DACL_PRESENT;
	NTSTATUS st = STATUS_SUCCESS;

	*sd = NULL;
	if (address)
		st = gb_se_parse_user_sd_set(address,
					     GB_OWNER_SECURITY_INFORMATION | GB_GROUP_SECURITY_INFORMATION |
					     GB_DACL_SECURITY_INFORMATION | GB_SACL_SECURITY_INFORMATION,
					     &given, &owner, &has_owner, &group, &has_group,
					     &has_dacl, &dacl, &dacl_len, &has_sacl, &sacl, &sacl_len);
	if (!NT_SUCCESS(st))
		return st;
	if (!gb_se_may_give_trust(sacl, sacl_len, false)) {
		st = STATUS_ACCESS_DENIED;
		goto out;
	}

	st = gb_se_ref_token_handle(GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL);
	if (!NT_SUCCESS(st))
		goto out;
	down_read(&tok->lock);
	if (!has_owner)
		owner = tok->owner;
	if (!has_group)
		group = tok->primary_group;
	if (!has_dacl && tok->default_dacl && tok->default_dacl_len) {
		dacl = kmemdup(tok->default_dacl, tok->default_dacl_len, GFP_KERNEL);
		dacl_len = dacl ? tok->default_dacl_len : 0;
		st = dacl ? STATUS_SUCCESS : STATUS_NO_MEMORY;
	}
	if (NT_SUCCESS(st))
		st = gb_se_label_as_creator(&tok->integrity, label, &sacl, &sacl_len);
	up_read(&tok->lock);
	gb_ob_dereference(tok);
	if (!NT_SUCCESS(st))
		goto out;
	if (has_dacl)
		ctrl |= given & GB_SE_DACL_PROTECTED;
	if (has_sacl || sacl)
		ctrl |= GB_SE_SACL_PRESENT | GB_SE_SACL_AUTO_INHERITED |
			(given & GB_SE_SACL_PROTECTED);
	if (dacl && map)
		gb_se_map_acl(dacl, dacl_len, map);
	*sd = gb_se_pack_sd(ctrl, &owner, &group, dacl, dacl_len, sacl, sacl_len, length);
	st = *sd ? STATUS_SUCCESS : STATUS_NO_MEMORY;
out:
	kfree(dacl);
	kfree(sacl);
	return st;
}

/* The level of who acts now */
static u32 gb_se_own_level(void)
{
	struct gb_se_token *tok;
	u32 level = GB_SE_MEDIUM;

	if (!NT_SUCCESS(gb_se_ref_token_handle(GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL)))
		return level;
	down_read(&tok->lock);
	if (!gb_se_state_integrity(tok, &level))
		level = GB_SE_MEDIUM;
	up_read(&tok->lock);
	gb_ob_dereference(tok);
	return level;
}

/* Nobody below "low" gets a pipe, whatever the security of the pipe would be. */
bool gb_se_may_create_pipe(void)
{
	return gb_se_own_level() >= GB_SE_LOW;
}

/* Whether an object without a descriptor needs one: it has a name or is of a type with security. Others get it when they need it. */
static bool gb_se_wants_own_sd(PVOID object, const OBJECT_ATTRIBUTES *oa, bool job)
{
	UNICODE_STRING name;

	if (job)
		return true;
	if (gb_ob_needs_security(object))
		return gb_se_own_level() < GB_SE_MEDIUM;
	return oa->ObjectName && !copy_from_user(&name, (const void __user *)oa->ObjectName, sizeof(name)) && name.Length &&
	       gb_se_own_level() < GB_SE_MEDIUM;
}

NTSTATUS gb_se_set_creator_sd(PVOID object, u64 oa_ptr)
{
	const bool job = gb_ob_type_of(object) == gb_ps_job_type;
	struct gb_generic_mapping map;
	OBJECT_ATTRIBUTES oa = { };
	NTSTATUS st;
	u32 length;
	u8 *sd;

	if (oa_ptr && copy_from_user(&oa, (const void __user *)(uintptr_t)oa_ptr, sizeof(oa)))
		return STATUS_ACCESS_VIOLATION;
	if (!oa.SecurityDescriptor && !gb_se_wants_own_sd(object, &oa, job))
		return STATUS_SUCCESS;
	st = gb_se_make_creator_sd((u64)(uintptr_t)oa.SecurityDescriptor, gb_ob_generic_mapping(object, &map) ? &map : NULL, job, &sd,
				   &length);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_store_packed(object, sd, length);
	kfree(sd);
	return st;
}

/* ---- The security of a new object below another one, as SeAssignSecurity makes it ---- */

struct gb_se_creator {
	bool             has_sd, has_owner, has_group, has_dacl, has_sacl;
	u16              control;
	struct gb_se_sid owner, group; /* the descriptor's, or the token's defaults */
	struct gb_se_sid integrity;
	u8              *dacl, *sacl;
	u32              dacl_len, sacl_len;
	u8              *default_dacl;
	u32              default_dacl_len;
};

void gb_se_free_creator(struct gb_se_creator *c)
{
	if (!c)
		return;
	kfree(c->dacl);
	kfree(c->sacl);
	kfree(c->default_dacl);
	kfree(c);
}

bool gb_se_creator_has_sd(const struct gb_se_creator *c)
{
	return c && c->has_sd;
}

static NTSTATUS gb_se_capture_creator_token(struct gb_se_token *tok, u64 sd_ptr, struct gb_se_creator **out)
{
	struct gb_se_creator *c = kzalloc(sizeof(*c), GFP_KERNEL);
	NTSTATUS st = STATUS_SUCCESS;

	*out = NULL;
	if (!c)
		return STATUS_NO_MEMORY;
	if (sd_ptr) {
		st = gb_se_parse_user_sd_set(sd_ptr,
					     GB_OWNER_SECURITY_INFORMATION |
					     GB_GROUP_SECURITY_INFORMATION |
					     GB_DACL_SECURITY_INFORMATION |
					     GB_SACL_SECURITY_INFORMATION,
					     &c->control, &c->owner, &c->has_owner, &c->group,
					     &c->has_group, &c->has_dacl, &c->dacl, &c->dacl_len,
					     &c->has_sacl, &c->sacl, &c->sacl_len);
		c->has_sd = true;
		if (NT_SUCCESS(st) && !gb_se_may_give_trust(c->sacl, c->sacl_len, false))
			st = STATUS_ACCESS_DENIED;
	}
	if (NT_SUCCESS(st)) {
		down_read(&tok->lock);
		c->integrity = tok->integrity;
		if (!c->has_owner)
			c->owner = tok->owner;
		if (!c->has_group)
			c->group = tok->primary_group;
		if (tok->default_dacl && tok->default_dacl_len) {
			c->default_dacl = kmemdup(tok->default_dacl, tok->default_dacl_len,
						  GFP_KERNEL);
			c->default_dacl_len = tok->default_dacl_len;
			if (!c->default_dacl)
				st = STATUS_NO_MEMORY;
		}
		up_read(&tok->lock);
	}
	if (NT_SUCCESS(st))
		*out = c;
	else
		gb_se_free_creator(c);
	return st;
}

NTSTATUS gb_se_capture_creator(u64 sd_ptr, struct gb_se_creator **out)
{
	struct gb_se_token *tok = NULL;
	NTSTATUS st;

	*out = NULL;
	st = gb_se_ref_token_handle(GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL);
	if (!NT_SUCCESS(st))
		return st;
	st = gb_se_capture_creator_token(tok, sd_ptr, out);
	gb_ob_dereference(tok);
	return st;
}

static u32 gb_se_map_mask(u32 mask, const struct gb_generic_mapping *map)
{
	u32 own = mask & ~(GB_GENERIC_READ | GB_GENERIC_WRITE | GB_GENERIC_EXECUTE | GB_GENERIC_ALL);

	if (mask & GB_GENERIC_READ)
		own |= map->generic_read;
	if (mask & GB_GENERIC_WRITE)
		own |= map->generic_write;
	if (mask & GB_GENERIC_EXECUTE)
		own |= map->generic_execute;
	if (mask & GB_GENERIC_ALL)
		own |= map->generic_all;
	return own;
}

/* Both as on Windows 11: ntoskrnl!CmpHiveRootSecurityDescriptor, and measured for app hives. */
u8 *gb_se_new_hive_sd(bool is_app, u32 *len)
{
	static const u8 restricted[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 };
	/* The capability "registryRead" of app packages, S-1-15-3-1024-1065365936-... */
	static const u8 registry_read[48] = {
		1, 10, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 0x00, 0x04, 0x00, 0x00,
		0xb0, 0x31, 0x80, 0x3f, 0x6c, 0xbc, 0x63, 0x4c, 0x3c, 0xe0, 0x50, 0xd1, 0x97, 0x0c, 0xa1, 0x62,
		0x0f, 0x01, 0xcb, 0x19, 0x7e, 0x7a, 0xa6, 0xc0, 0xfa, 0xe6, 0x97, 0xf1, 0x19, 0xa3, 0x0c, 0xce,
	};
	static const u8 low_label[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 };
	static const struct gb_se_ace_spec named[] = {
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x000F003FU,
		  gb_sid_local_system, sizeof(gb_sid_local_system) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x000F003FU,
		  gb_sid_administrators, sizeof(gb_sid_administrators) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x00020019U,
		  gb_sid_everyone, sizeof(gb_sid_everyone) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x00020019U,
		  restricted, sizeof(restricted) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x00020019U,
		  gb_sid_all_app_packages, sizeof(gb_sid_all_app_packages) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x00020019U,
		  registry_read, sizeof(registry_read) },
	};
	static const struct gb_se_ace_spec app[] = {
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x000F003FU,
		  gb_sid_everyone, sizeof(gb_sid_everyone) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x000F003FU,
		  gb_sid_all_app_packages, sizeof(gb_sid_all_app_packages) },
		{ GB_ACCESS_ALLOWED_ACE_TYPE, GB_CONTAINER_INHERIT_ACE, 0x000F003FU,
		  restricted, sizeof(restricted) },
	};
	static const struct gb_se_ace_spec label[] = {
		{ GB_SYSTEM_MANDATORY_LABEL_ACE_TYPE, 0, GB_SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
		  low_label, sizeof(low_label) },
	};
	struct gb_se_token *tok = NULL;
	struct gb_se_sid user;

	if (!is_app)
		return gb_se_pack_sd_specs(gb_sid_administrators, sizeof(gb_sid_administrators),
					   gb_sid_local_system, sizeof(gb_sid_local_system),
					   0, named, ARRAY_SIZE(named), NULL, 0, len);
	if (!NT_SUCCESS(gb_se_ref_token_handle(GB_CURRENT_EFFECTIVE_TOKEN_HANDLE, &tok, NULL)))
		return NULL;
	down_read(&tok->lock);
	user = tok->user;
	up_read(&tok->lock);
	gb_ob_dereference(tok);
	return gb_se_pack_sd_specs(user.bytes, user.len, user.bytes, user.len, 0,
				   app, ARRAY_SIZE(app), label, ARRAY_SIZE(label), len);
}

/* Appends an entry with these flags, rights and, if not NULL, this SID in the place of its own. */
static u32 gb_se_put_ace(u8 *acl, u32 at, const u8 *ace, u8 flags, u32 mask, bool has_mask,
			 const struct gb_se_sid *sid)
{
	ACE_HEADER *to = (ACE_HEADER *)(acl + at);
	u32 size = ((const ACE_HEADER *)ace)->AceSize;

	memcpy(to, ace, size);
	if (sid) {
		size = GB_SE_ACE_SID + sid->len;
		memcpy((u8 *)to + GB_SE_ACE_SID, sid->bytes, sid->len);
	}
	if (has_mask)
		memcpy((u8 *)to + sizeof(*to), &mask, sizeof(mask));
	to->AceFlags = flags;
	to->AceSize = (USHORT)size;
	((ACL *)acl)->AceCount++;
	return at + size;
}

/*
 * The entries of a parent's list that a new object gets, NULL if there are none. In a container they keep their
 * inheritance flags and are not marked as inherited (measured on Windows 11). An entry that means
 * something else for the new object itself than for what comes below it (CREATOR OWNER, generic
 * rights) becomes two there.
 */
static u8 *gb_se_inherit_acl(const u8 *parent, u32 len, const struct gb_se_creator *c, bool container,
			     const struct gb_generic_mapping *map, u32 *out_len)
{
	const u8 below = GB_OBJECT_INHERIT_ACE | GB_CONTAINER_INHERIT_ACE |
			 GB_NO_PROPAGATE_INHERIT_ACE | GB_INHERIT_ONLY_ACE;
	u32 off = sizeof(ACL), used = sizeof(ACL), i;
	size_t room;
	u8 *acl;

	if (!parent || len < sizeof(ACL))
		return NULL;
	room = 2 * (size_t)len + ((const ACL *)parent)->AceCount * (size_t)GB_SE_MAX_SID_LEN;
	acl = kzalloc(room, GFP_KERNEL);
	if (!acl)
		return NULL;
	((ACL *)acl)->AclRevision = ((const ACL *)parent)->AclRevision;
	for (i = 0; i < ((const ACL *)parent)->AceCount && off + GB_SE_ACE_SID <= len; i++) {
		const u8 *ace = parent + off;
		const ACE_HEADER *h = (const ACE_HEADER *)ace;
		const u8 flags = h->AceFlags & ~GB_INHERITED_ACE;
		const bool has_mask = gb_se_ace_has_mask(h->AceType);
		const struct gb_se_sid *sid = NULL;
		u32 mask, own;

		if (h->AceSize < GB_SE_ACE_SID || off + h->AceSize > len)
			break;
		off += h->AceSize;
		memcpy(&mask, ace + sizeof(*h), sizeof(mask));
		if (!(flags & (container ? GB_CONTAINER_INHERIT_ACE : GB_OBJECT_INHERIT_ACE))) {
			/* Only for leaves further down */
			if (container && (flags & GB_OBJECT_INHERIT_ACE) && !(flags & GB_NO_PROPAGATE_INHERIT_ACE))
				used = gb_se_put_ace(acl, used, ace, flags | GB_INHERIT_ONLY_ACE,
						     mask, has_mask, NULL);
			continue;
		}
		own = has_mask ? gb_se_map_mask(mask, map) : mask;
		if (h->AceType <= GB_ACCESS_DENIED_ACE_TYPE &&
		    h->AceSize == GB_SE_ACE_SID + sizeof(gb_sid_creator_owner)) {
			if (!memcmp(ace + GB_SE_ACE_SID, gb_sid_creator_owner,
				    sizeof(gb_sid_creator_owner)))
				sid = &c->owner;
			else if (!memcmp(ace + GB_SE_ACE_SID, gb_sid_creator_group,
					 sizeof(gb_sid_creator_group)))
				sid = &c->group;
		}
		if (!container || (flags & GB_NO_PROPAGATE_INHERIT_ACE)) {
			used = gb_se_put_ace(acl, used, ace, flags & ~below, own, has_mask, sid);
		} else if (own == mask && !sid) {
			used = gb_se_put_ace(acl, used, ace, flags & ~GB_INHERIT_ONLY_ACE, own,
					     has_mask, NULL);
		} else {
			used = gb_se_put_ace(acl, used, ace, flags & ~below, own, has_mask, sid);
			used = gb_se_put_ace(acl, used, ace, flags | GB_INHERIT_ONLY_ACE, mask,
					     has_mask, NULL);
		}
	}
	if (used == sizeof(ACL) || used > U16_MAX) {
		kfree(acl);
		return NULL;
	}
	((ACL *)acl)->AclSize = (USHORT)used;
	*out_len = used;
	return acl;
}

static u8 *gb_se_new_object_sd(const u8 *parent, u32 parent_len, const struct gb_se_creator *c, bool container,
			       const struct gb_generic_mapping *map, u32 *len)
{
	const u8 *dacl = c->dacl, *sacl = c->sacl;
	u32 dacl_len = c->dacl_len, sacl_len = c->sacl_len;
	u16 ctrl = SE_SELF_RELATIVE | SE_DACL_PRESENT;
	u8 *own_dacl = NULL, *own_sacl = NULL, *sd;
	struct gb_se_rel_sd_view v = { 0 };

	if (parent)
		gb_se_parse_rel_sd(parent, parent_len, &v);
	if (c->has_dacl) {
		ctrl |= c->control & GB_SE_DACL_PROTECTED;
	} else {
		own_dacl = gb_se_inherit_acl(v.dacl, v.dacl_len, c, container, map, &dacl_len);
		dacl = own_dacl;
		if (!dacl) {
			dacl = c->default_dacl;
			dacl_len = c->default_dacl_len;
		}
	}
	if (c->has_sacl) {
		ctrl |= GB_SE_SACL_PRESENT | (c->control & GB_SE_SACL_PROTECTED);
	} else {
		own_sacl = gb_se_inherit_acl(v.sacl, v.sacl_len, c, container, map, &sacl_len);
	}
	if (c->has_sacl && c->sacl)
		own_sacl = kmemdup(c->sacl, c->sacl_len, GFP_KERNEL);
	gb_se_label_as_creator(&c->integrity, false, &own_sacl, &sacl_len);
	if (own_sacl) {
		sacl = own_sacl;
		ctrl |= GB_SE_SACL_PRESENT;
	}
	sd = gb_se_pack_sd(ctrl, &c->owner, &c->group, dacl, dacl_len, sacl, sacl_len, len);
	kfree(own_dacl);
	kfree(own_sacl);
	if (sd && gb_se_parse_rel_sd(sd, *len, &v) && v.dacl)
		gb_se_map_acl((u8 *)v.dacl, v.dacl_len, map);
	return sd;
}

u8 *gb_se_new_container_sd(const u8 *parent, u32 parent_len, const struct gb_se_creator *c,
			   const struct gb_generic_mapping *map, u32 *len)
{
	return gb_se_new_object_sd(parent, parent_len, c, true, map, len);
}

/* ---- Descriptors for new objects of drivers ---- */

/* From the one that was asked for, the parent's and the defaults of who makes the object */
static u8 *gb_se_new_sd_for_driver(const void *parent, const void *wanted, bool container, struct gb_se_token *tok,
				   const struct gb_generic_mapping *map, u32 *len)
{
	struct gb_se_creator *c;
	struct gb_sd_parts p;
	u8 *above = NULL, *sd = NULL;
	u32 above_len = 0;

	if (!NT_SUCCESS(gb_se_capture_creator_token(tok, 0, &c)))
		return NULL;
	if (gb_se_take_apart(wanted, &p)) {
		c->has_sd = true;
		c->control = p.control;
		c->has_owner = p.owner.len != 0;
		if (c->has_owner)
			c->owner = p.owner;
		c->has_group = p.group.len != 0;
		if (c->has_group)
			c->group = p.group;
		c->has_dacl = (p.control & SE_DACL_PRESENT) != 0;
		c->dacl = p.dacl ? kmemdup(p.dacl, p.dacl_len, GFP_KERNEL) : NULL;
		c->dacl_len = p.dacl_len;
		c->has_sacl = (p.control & GB_SE_SACL_PRESENT) != 0;
		c->sacl = p.sacl ? kmemdup(p.sacl, p.sacl_len, GFP_KERNEL) : NULL;
		c->sacl_len = p.sacl_len;
		if ((p.dacl && !c->dacl) || (p.sacl && !c->sacl))
			goto out;
	}
	if (gb_se_take_apart(parent, &p)) {
		above = gb_se_pack_sd(p.control | SE_SELF_RELATIVE, &p.owner, &p.group, p.dacl, p.dacl_len, p.sacl, p.sacl_len,
				      &above_len);
		if (!above)
			goto out;
	}
	sd = gb_se_new_object_sd(above, above_len, c, container, map, len);
out:
	kfree(above);
	gb_se_free_creator(c);
	return sd;
}

NTSTATUS NTAPI gb_se_assign_for_driver(PVOID parent, PVOID wanted, PVOID *sd, BOOLEAN container, struct gb_se_subject_context *who,
				       const struct gb_generic_mapping *map, ULONG pool_type)
{
	struct gb_se_token *tok = who ? (who->client_token ? who->client_token : who->primary_token) : NULL;
	u32 len = 0;
	u8 *made;

	(void)pool_type;
	*sd = NULL;
	if (!tok || !gb_ob_is_object(tok) || !map)
		return gb_se_note("SeAssignSecurity", STATUS_NO_TOKEN);
	made = gb_se_new_sd_for_driver(parent, wanted, container, tok, map, &len);
	*sd = made ? gb_nt_pool_alloc(len, GB_SD_POOL_TAG, false) : NULL;
	if (*sd)
		memcpy(*sd, made, len);
	kfree(made);
	return gb_se_note("SeAssignSecurity", *sd ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES);
}

NTSTATUS NTAPI gb_se_assign_ex_for_driver(PVOID parent, PVOID wanted, PVOID *sd, PVOID type_guid, BOOLEAN container, ULONG inherit_flags,
					  struct gb_se_subject_context *who, const struct gb_generic_mapping *map, ULONG pool_type)
{
	(void)type_guid;
	(void)inherit_flags;
	return gb_se_assign_for_driver(parent, wanted, sd, container, who, map, pool_type);
}

/* The new object, a leaf, gets its descriptor. */
NTSTATUS NTAPI gb_se_assign_to_object(struct gb_access_state *state, PVOID parent, PVOID object, POBJECT_TYPE type)
{
	struct gb_se_subject_context *who = &state->subject_ctx;
	struct gb_se_token *tok = who->client_token ? who->client_token : who->primary_token;
	struct gb_generic_mapping map;
	u32 len = 0;
	NTSTATUS st;
	u8 *sd;

	(void)type;
	if (!tok || !gb_ob_is_object(tok) || !gb_ob_generic_mapping(object, &map))
		return gb_se_note("ObAssignSecurity", STATUS_NO_TOKEN);
	sd = gb_se_new_sd_for_driver(parent, state->security_descriptor, false, tok, &map, &len);
	st = sd ? gb_ob_set_security_desc(object, sd, len) : STATUS_INSUFFICIENT_RESOURCES;
	kfree(sd);
	return gb_se_note("ObAssignSecurity", st);
}

/* Who asks for a new object, which rights, and the descriptor at @sd_ptr in the program's memory, 0 for none */
NTSTATUS gb_se_begin_access(struct gb_access_state *state, ACCESS_MASK desired, u64 sd_ptr)
{
	struct gb_se_sid owner = { 0 }, group = { 0 };
	bool has_owner = false, has_group = false, has_dacl = false, has_sacl = false;
	u8 *dacl = NULL, *sacl = NULL;
	u32 dacl_len = 0, sacl_len = 0, len;
	u16 control = 0;
	NTSTATUS st = STATUS_SUCCESS;

	memset(state, 0, sizeof(*state));
	state->original_desired_access = state->remaining_desired_access = desired;
	if (sd_ptr)
		st = gb_se_parse_user_sd_set(sd_ptr,
					     GB_OWNER_SECURITY_INFORMATION | GB_GROUP_SECURITY_INFORMATION |
					     GB_DACL_SECURITY_INFORMATION | GB_SACL_SECURITY_INFORMATION,
					     &control, &owner, &has_owner, &group, &has_group, &has_dacl, &dacl, &dacl_len,
					     &has_sacl, &sacl, &sacl_len);
	if (NT_SUCCESS(st) && sd_ptr) {
		control = (control & (GB_SE_DACL_PROTECTED | GB_SE_SACL_PROTECTED)) | SE_SELF_RELATIVE |
			  (has_dacl ? SE_DACL_PRESENT : 0) | (has_sacl ? GB_SE_SACL_PRESENT : 0);
		state->security_descriptor = gb_se_pack_sd(control, has_owner ? &owner : NULL, has_group ? &group : NULL, dacl,
							   dacl_len, sacl, sacl_len, &len);
		if (!state->security_descriptor)
			st = STATUS_NO_MEMORY;
	}
	kfree(dacl);
	kfree(sacl);
	if (NT_SUCCESS(st))
		gb_se_capture_subject_context(&state->subject_ctx);
	return st;
}

void gb_se_end_access(struct gb_access_state *state)
{
	gb_se_release_subject_context(&state->subject_ctx);
	kfree(state->security_descriptor);
	state->security_descriptor = NULL;
}

/* Drivers pass the place in the object's header where Windows has the descriptor. Here the object manager keeps it. */
NTSTATUS NTAPI gb_se_set_info_of_object(PVOID object, const ULONG *info, const void *sd, PVOID *place, ULONG pool_type,
					const struct gb_generic_mapping *map)
{
	(void)place;
	(void)pool_type;
	(void)map;
	return gb_se_set_object_sd_for_driver(object, *info, sd);
}

/* Whether a list lets administrators look at a token */
static bool gb_se_admins_may_query(const u8 *dacl, u32 len)
{
	u32 off = sizeof(ACL), i;

	for (i = 0; i < ((const ACL *)dacl)->AceCount && off + GB_SE_ACE_SID <= len; i++) {
		const ACE_HEADER *ace = (const ACE_HEADER *)(dacl + off);
		u32 mask;

		if (ace->AceSize < GB_SE_ACE_SID || off + ace->AceSize > len)
			break;
		memcpy(&mask, ace + 1, sizeof(mask));
		if (ace->AceType == GB_ACCESS_ALLOWED_ACE_TYPE && (mask & (GB_TOKEN_QUERY | GB_GENERIC_ALL)) &&
		    ace->AceSize == GB_SE_ACE_SID + sizeof(gb_sid_administrators) &&
		    !memcmp((const u8 *)ace + GB_SE_ACE_SID, gb_sid_administrators, sizeof(gb_sid_administrators)))
			return true;
		off += ace->AceSize;
	}
	return false;
}

/* Where the entries of a list end. There may be unused room behind them. */
static u32 gb_se_acl_used(const u8 *acl, u32 len)
{
	u32 used = sizeof(ACL), i;

	for (i = 0; i < ((const ACL *)acl)->AceCount && used + sizeof(ACE_HEADER) <= len; i++) {
		const u32 size = ((const ACE_HEADER *)(acl + used))->AceSize;

		if (size < sizeof(ACE_HEADER) || used + size > len)
			break;
		used += size;
	}
	return used;
}

/* Appends an entry that allows something to a list in memory of its own. */
static NTSTATUS gb_se_acl_allow(u8 **acl, u32 *len, const void *sid, u32 sid_len, u32 rights)
{
	const u32 size = GB_SE_ACE_SID + sid_len, used = gb_se_acl_used(*acl, *len);
	ACE_HEADER *ace;
	u8 *grown;

	if (used + size > GB_SE_MAX_ACL_SIZE)
		return STATUS_INVALID_PARAMETER;
	grown = krealloc(*acl, used + size, GFP_KERNEL);
	if (!grown)
		return STATUS_NO_MEMORY;
	ace = (ACE_HEADER *)(grown + used);
	*ace = (ACE_HEADER){ .AceType = GB_ACCESS_ALLOWED_ACE_TYPE, .AceSize = (USHORT)size };
	memcpy(ace + 1, &rights, sizeof(rights));
	memcpy((u8 *)ace + GB_SE_ACE_SID, sid, sid_len);
	*acl = grown;
	*len = used + size;
	((ACL *)grown)->AclSize = (USHORT)*len;
	((ACL *)grown)->AceCount++;
	return STATUS_SUCCESS;
}

/*
 * The security of a token, as on Windows 11 (samples/token_security): the descriptor at `sd_ptr` in user memory if there
 * is one, else what the creator gives out by default. Administrators may always look at the token then. The creator is
 * the calling thread; the token of a process counts as its own.
 */
/* @level: of whom the label is, if not of the creator */
static NTSTATUS gb_se_secure_token(struct gb_se_token *tok, struct gb_se_token *creator, const struct gb_se_sid *level, u64 sd_ptr)
{
	struct gb_se_creator *c = NULL;
	struct gb_generic_mapping map;
	u32 len = 0;
	NTSTATUS st;
	u8 *sd;

	st = creator ? gb_se_capture_creator_token(creator, sd_ptr, &c) : gb_se_capture_creator(sd_ptr, &c);
	if (!NT_SUCCESS(st))
		return st;
	if (level)
		c->integrity = *level;
	if (!c->has_dacl && c->default_dacl && !gb_se_admins_may_query(c->default_dacl, c->default_dacl_len))
		st = gb_se_acl_allow(&c->default_dacl, &c->default_dacl_len, gb_sid_administrators,
				     sizeof(gb_sid_administrators), GB_TOKEN_QUERY);
	if (NT_SUCCESS(st)) {
		sd = gb_ob_generic_mapping(tok, &map) ? gb_se_new_container_sd(NULL, 0, c, &map, &len) : NULL;
		st = sd ? gb_ob_set_security_desc(tok, sd, len) : STATUS_NO_MEMORY;
		kfree(sd);
	}
	gb_se_free_creator(c);
	return st;
}

static struct gb_se_ace_spec gb_se_all_token_rights(const struct gb_se_sid *sid)
{
	return (struct gb_se_ace_spec){ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_TOKEN_ALL_ACCESS, sid->bytes, sid->len };
}

/*
 * A thread that acts for a client and opens the client's token gets a token of its own each time. Everything with it
 * may do the server's user, the client, administrators and the system. An app container needs a line of its own: without
 * it a service that acts for an app cannot look at the app's token.
 */
static NTSTATUS gb_se_copy_client_token(PETHREAD thread, PVOID *token)
{
	struct gb_se_token *client = *token, *own = NULL, *primary;
	struct gb_se_sid server, app = { };
	struct gb_se_ace_spec dacl[6];
	u32 len = 0, count = 4;
	NTSTATUS st;
	u8 *sd;

	primary = gb_se_reference_primary_token(gb_ps_thread_process(thread));
	if (!primary)
		return STATUS_NO_TOKEN;
	down_read(&primary->lock);
	server = primary->user;
	if (primary->is_app_container)
		app = primary->app_container_sid;
	up_read(&primary->lock);
	gb_ob_dereference(primary);
	st = gb_se_duplicate_token_obj(client, GB_TOKEN_IMPERSONATION, client->impersonation_level, false, false, &own);
	if (!NT_SUCCESS(st))
		goto out;
	dacl[0] = gb_se_all_token_rights(&server);
	dacl[1] = gb_se_all_token_rights(&own->user);
	dacl[2] = (struct gb_se_ace_spec){ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_TOKEN_ALL_ACCESS, gb_sid_administrators,
					   sizeof(gb_sid_administrators) };
	dacl[3] = (struct gb_se_ace_spec){ GB_ACCESS_ALLOWED_ACE_TYPE, 0, GB_TOKEN_ALL_ACCESS, gb_sid_local_system,
					   sizeof(gb_sid_local_system) };
	if (app.len) /* the server */
		dacl[count++] = gb_se_all_token_rights(&app);
	if (own->is_app_container && (own->app_container_sid.len != app.len || memcmp(own->app_container_sid.bytes, app.bytes, app.len)))
		dacl[count++] = gb_se_all_token_rights(&own->app_container_sid);
	sd = gb_se_pack_sd_specs(own->owner.bytes, own->owner.len, own->primary_group.bytes, own->primary_group.len, 0,
				 dacl, count, NULL, 0, &len);
	st = sd ? gb_ob_set_security_desc(own, sd, len) : STATUS_NO_MEMORY;
	kfree(sd);
	if (!NT_SUCCESS(st)) {
		gb_ob_dereference(own);
		own = NULL;
	}
out:
	gb_ob_dereference(client);
	*token = own;
	return st;
}

/* ---- Module init / exit ---- */

int gb_se_init(void)
{
	static const WCHAR token_name[] = { 'T', 'o', 'k', 'e', 'n', 0 };
	struct gb_object_type_initializer init;
	NTSTATUS st;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_UNNAMED_ONLY | GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = GB_TOKEN_READ;
	init.GenericMapping[1] = GB_TOKEN_WRITE;
	init.GenericMapping[2] = GB_TOKEN_EXECUTE;
	init.GenericMapping[3] = GB_TOKEN_ALL_ACCESS;
	init.ValidAccessMask = 0x001F01FFU;

	st = gb_ob_create_type(token_name, &init, &gb_se_token_procs, &gb_se_token_type);
	return NT_SUCCESS(st) ? 0 : -ENOMEM;
}

void gb_se_exit(void)
{
	gb_se_token_type = NULL;
}
