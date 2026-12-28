// SPDX-License-Identifier: GPL-2.0-only
/*
 * Security for drivers: tokens, SIDs, access lists, descriptors.
 */
#include "nt_exports_internal.h"

/* Security Descriptors, ACLs & SIDs */
static ULONG NTAPI nt_RtlLengthRequiredSid(ULONG sub_auth_count)
{
	return (ULONG)(offsetof(SID, SubAuthority) + sub_auth_count * sizeof(ULONG));
}

static ULONG NTAPI nt_RtlLengthSid(PSID sid)
{
	if (!sid)
		return 0;
	return nt_RtlLengthRequiredSid(sid->SubAuthorityCount);
}

static NTSTATUS NTAPI nt_RtlInitializeSid(PSID sid,
					  PSID_IDENTIFIER_AUTHORITY ident_auth,
					  UCHAR sub_auth_count)
{
	if (!sid || !ident_auth || sub_auth_count > 15)
		return STATUS_INVALID_PARAMETER;
	sid->Revision = SID_REVISION;
	sid->SubAuthorityCount = sub_auth_count;
	memcpy(&sid->IdentifierAuthority, ident_auth, sizeof(*ident_auth));
	return STATUS_SUCCESS;
}

static PULONG NTAPI nt_RtlSubAuthoritySid(PSID sid, ULONG sub_auth_idx)
{
	if (!sid)
		return NULL;
	return &sid->SubAuthority[sub_auth_idx];
}

static ULONG NTAPI nt_RtlEqualSid(PSID s1, PSID s2)
{
	ULONG len1, len2;

	if (!s1 || !s2)
		return 0;
	len1 = nt_RtlLengthSid(s1);
	len2 = nt_RtlLengthSid(s2);
	if (len1 != len2 || len1 == 0)
		return 0;
	return memcmp(s1, s2, len1) == 0 ? 1 : 0;
}

static NTSTATUS NTAPI nt_RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR sd, ULONG revision)
{
	if (!sd)
		return STATUS_INVALID_PARAMETER;
	if (revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_REVISION_MISMATCH;
	memset(sd, 0, sizeof(*sd));
	sd->Revision = SECURITY_DESCRIPTOR_REVISION;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR sd,
						      BOOLEAN dacl_present,
						      PACL dacl,
						      BOOLEAN dacl_defaulted)
{
	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	if (dacl_present) {
		sd->Control |= SE_DACL_PRESENT;
		sd->Dacl = dacl;
		if (dacl_defaulted)
			sd->Control |= SE_DACL_DEFAULTED;
		else
			sd->Control &= ~SE_DACL_DEFAULTED;
	} else {
		sd->Control &= ~(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
		sd->Dacl = NULL;
	}
	if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl"))) {
		static atomic_t sd_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&sd_logs) <= 20)
			pr_info("glassbone[se]: RtlSetDaclSecurityDescriptor sd=%px present=%u dacl=%px aces=%u\n",
				sd, (u32)dacl_present, dacl,
				dacl ? (u32)dacl->AceCount : 0U);
	}
	return STATUS_SUCCESS;
}

#ifndef SE_OWNER_DEFAULTED
#define SE_OWNER_DEFAULTED              0x0001U
#endif

#ifndef SE_GROUP_DEFAULTED
#define SE_GROUP_DEFAULTED              0x0002U
#endif

#ifndef SE_SACL_PRESENT
#define SE_SACL_PRESENT                 0x0010U
#endif

#ifndef SE_SACL_DEFAULTED
#define SE_SACL_DEFAULTED               0x0020U
#endif

#ifndef ACCESS_DENIED_ACE_TYPE
#define ACCESS_DENIED_ACE_TYPE          1U
#endif

static void gb_sd_get_ptrs(PVOID raw_sd, PSID *owner, PSID *group, PACL *sacl, PACL *dacl)
{
	PSECURITY_DESCRIPTOR abs = (PSECURITY_DESCRIPTOR)raw_sd;
	struct gb_sd_rel *rel = (struct gb_sd_rel *)raw_sd;

	if (abs->Control & SE_SELF_RELATIVE) {
		if (owner)
			*owner = rel->Owner ? (PSID)((u8 *)raw_sd + rel->Owner) : NULL;
		if (group)
			*group = rel->Group ? (PSID)((u8 *)raw_sd + rel->Group) : NULL;
		if (sacl)
			*sacl = ((rel->Control & SE_SACL_PRESENT) && rel->Sacl) ?
				(PACL)((u8 *)raw_sd + rel->Sacl) : NULL;
		if (dacl)
			*dacl = ((rel->Control & SE_DACL_PRESENT) && rel->Dacl) ?
				(PACL)((u8 *)raw_sd + rel->Dacl) : NULL;
	} else {
		if (owner)
			*owner = (PSID)abs->Owner;
		if (group)
			*group = (PSID)abs->Group;
		if (sacl)
			*sacl = (abs->Control & SE_SACL_PRESENT) ? abs->Sacl : NULL;
		if (dacl)
			*dacl = (abs->Control & SE_DACL_PRESENT) ? abs->Dacl : NULL;
	}
}

static NTSTATUS NTAPI nt_RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR sd,
						      BOOLEAN *dacl_present,
						      PACL *dacl,
						      BOOLEAN *dacl_defaulted)
{
	PACL resolved = NULL;

	if (!sd || !dacl_present || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_DACL_PRESENT) {
		gb_sd_get_ptrs(sd, NULL, NULL, NULL, &resolved);
		*dacl_present = 1;
		if (dacl)
			*dacl = resolved;
		if (dacl_defaulted)
			*dacl_defaulted = (sd->Control & SE_DACL_DEFAULTED) ? 1 : 0;
	} else {
		*dacl_present = 0;
		if (dacl)
			*dacl = NULL;
		if (dacl_defaulted)
			*dacl_defaulted = 0;
	}
	return STATUS_SUCCESS;
}

static ULONG NTAPI nt_RtlLengthSecurityDescriptor(PSECURITY_DESCRIPTOR sd)
{
	PSID owner = NULL, group = NULL;
	PACL sacl = NULL, dacl = NULL;
	ULONG total;

	if (!sd)
		return 0;
	gb_sd_get_ptrs(sd, &owner, &group, &sacl, &dacl);
	total = (sd->Control & SE_SELF_RELATIVE) ?
		(ULONG)sizeof(struct gb_sd_rel) : (ULONG)sizeof(SECURITY_DESCRIPTOR);
	if (owner)
		total += ALIGN(nt_RtlLengthSid(owner), 4U);
	if (group)
		total += ALIGN(nt_RtlLengthSid(group), 4U);
	if (sacl)
		total += ALIGN((ULONG)sacl->AclSize, 4U);
	if (dacl)
		total += ALIGN((ULONG)dacl->AclSize, 4U);
	return total;
}

static NTSTATUS NTAPI nt_RtlCreateAcl(PACL acl, ULONG acl_len, ULONG acl_rev)
{
	if (!acl || acl_len < sizeof(ACL) || acl_len > 0xFFFFU)
		return STATUS_INVALID_PARAMETER;
	if (acl_rev < ACL_REVISION)
		return STATUS_REVISION_MISMATCH;
	memset(acl, 0, acl_len);
	acl->AclRevision = (UCHAR)acl_rev;
	acl->AclSize = (USHORT)acl_len;
	acl->AceCount = 0;
	return STATUS_SUCCESS;
}

static NTSTATUS gb_rtl_add_std_ace(PACL acl, UCHAR ace_type, UCHAR ace_flags,
				   ACCESS_MASK access_mask, PSID sid)
{
	ULONG sid_len, ace_size;
	size_t off;
	USHORT i;
	PACCESS_ALLOWED_ACE ace;

	if (!acl || !sid)
		return STATUS_INVALID_PARAMETER;
	sid_len = nt_RtlLengthSid(sid);
	ace_size = ALIGN((ULONG)(offsetof(ACCESS_ALLOWED_ACE, SidStart) + sid_len), 4);

	off = sizeof(ACL);
	for (i = 0; i < acl->AceCount; i++) {
		PACE_HEADER hdr;

		if (off + sizeof(ACE_HEADER) > acl->AclSize)
			return STATUS_INVALID_ACL;
		hdr = (PACE_HEADER)((u8 *)acl + off);
		if (hdr->AceSize < sizeof(ACE_HEADER) || off + hdr->AceSize > acl->AclSize)
			return STATUS_INVALID_ACL;
		off += hdr->AceSize;
	}

	if (off + ace_size > acl->AclSize)
		return STATUS_ALLOTTED_SPACE_EXCEEDED;

	ace = (PACCESS_ALLOWED_ACE)((u8 *)acl + off);
	ace->Header.AceType = ace_type;
	ace->Header.AceFlags = ace_flags;
	ace->Header.AceSize = (USHORT)ace_size;
	ace->Mask = access_mask;
	memcpy((u8 *)ace + offsetof(ACCESS_ALLOWED_ACE, SidStart), sid, sid_len);
	acl->AceCount++;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAddAccessAllowedAce(PACL acl, ULONG ace_rev,
						ACCESS_MASK access_mask, PSID sid)
{
	NTSTATUS st;

	(void)ace_rev;
	st = gb_rtl_add_std_ace(acl, ACCESS_ALLOWED_ACE_TYPE, 0, access_mask, sid);
	if (unlikely(gb_trace_session && !strcmp(current->comm, "gbctl"))) {
		static atomic_t ace_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&ace_logs) <= 30) {
			const u8 *s = (const u8 *)sid;
			u32 sub0 = (s && s[1] >= 1) ? *(const u32 *)(s + 8) : 0U;

			pr_info("glassbone[se]: RtlAddAccessAllowedAce acl=%px mask=0x%x sid_auth=%u sid_cnt=%u sub0=%u -> 0x%08x\n",
				acl, (u32)access_mask, s ? (u32)s[7] : 0U,
				s ? (u32)s[1] : 0U, sub0, (u32)st);
		}
	}
	return st;
}

/* Security (Se*) & Configuration Manager (Cm*) APIs */
static PVOID gb_se_pool_alloc_zero(size_t size)
{
	return gb_pool_alloc_common(size, 0x6B546553U, true);
}

static ULONG NTAPI nt_SeSinglePrivilegeCheck(LUID priv, KPROCESSOR_MODE prev_mode)
{
	u64 luid = ((u64)(u32)priv.HighPart * 0x100000000ULL) | (u64)priv.LowPart;
	BOOLEAN ok = gb_se_single_privilege_check(luid, (u8)prev_mode);

	if (unlikely(gb_trace_session && !ok)) {
		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSeSinglePrivilegeCheck denied luid=%llu mode=%u\n",
				(unsigned long long)luid, (u32)prev_mode);
		else
			pr_info_ratelimited("glassbone[se]: SeSinglePrivilegeCheck denied luid=%llu mode=%u\n",
					    (unsigned long long)luid, (u32)prev_mode);
	}
	return ok;
}

static NTSTATUS NTAPI nt_SeQueryAuthenticationIdToken(PVOID token, PLUID auth_id)
{
	u64 id = 0;
	NTSTATUS st;

	if (!auth_id)
		return STATUS_INVALID_PARAMETER;
	st = gb_se_query_auth_id(token, &id);
	if (NT_SUCCESS(st)) {
		auth_id->LowPart = (ULONG)(id & 0xFFFFFFFFULL);
		auth_id->HighPart = (LONG)(id >> 32);
	}
	return st;
}

static NTSTATUS NTAPI nt_SeQueryInformationToken(PVOID token, ULONG info_class, PVOID *out_info)
{
	NTSTATUS st = gb_se_query_information_kernel(token, info_class, gb_se_pool_alloc_zero, out_info);

	if (unlikely(gb_trace_nt ||
		     (gb_trace_session && (!NT_SUCCESS(st) || (current->flags & PF_KTHREAD)))))
		pr_info("glassbone[se]: SeQueryInformationToken(class=%u) -> 0x%08x\n",
			info_class, (u32)st);
	return st;
}

static void NTAPI nt_SeCaptureSubjectContext(PVOID ctx)
{
	gb_se_capture_subject_context(ctx);
}

static void NTAPI nt_SeCaptureSubjectContextEx(PETHREAD thread, PEPROCESS proc, PVOID ctx)
{
	gb_se_capture_subject_context_ex(thread, proc, ctx);
	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD) && proc))
		pr_info("glassbone[se]: kSeCaptureSubjectContextEx pid=%d\n",
			gb_ps_process_linux_tgid(proc));
}

static void NTAPI nt_SeReleaseSubjectContext(PVOID ctx)
{
	gb_se_release_subject_context(ctx);
}

static ULONG NTAPI nt_SePrivilegeCheck(PVOID req_privs, PVOID subj_ctx, KPROCESSOR_MODE mode)
{
	BOOLEAN ok = gb_se_privilege_check_kernel(req_privs, subj_ctx, (u8)mode);

	if (unlikely(gb_trace_session && !ok)) {
		u32 cnt = req_privs ? *(const u32 *)req_privs : 0;
		u32 ctrl = req_privs ? *(const u32 *)((const u8 *)req_privs + 4) : 0;
		u64 luid0 = (req_privs && cnt > 0) ? *(const u64 *)((const u8 *)req_privs + 8) : 0;

		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSePrivilegeCheck denied cnt=%u ctrl=%u luid0=%llu mode=%u\n",
				cnt, ctrl, (unsigned long long)luid0, (u32)mode);
		else
			pr_info_ratelimited("glassbone[se]: SePrivilegeCheck denied cnt=%u ctrl=%u luid0=%llu mode=%u\n",
					    cnt, ctrl, (unsigned long long)luid0, (u32)mode);
	}
	return ok;
}

static ULONG NTAPI nt_SeTokenIsAdmin(PVOID token)
{
	BOOLEAN ok = gb_se_token_is_admin(token);

	if (unlikely(gb_trace_session && (current->flags & PF_KTHREAD)))
		pr_info("glassbone[se]: kSeTokenIsAdmin tok=%px -> %u\n", token, (u32)ok);
	return ok;
}

static ULONG NTAPI nt_SeTokenType(PVOID token)
{
	return gb_se_token_type_of(token);
}

/* Static well-known NT SIDs for the kernel SeExports table (WDK SE_EXPORTS layout) */
struct gb_sid_1 { u8 rev; u8 count; u8 auth[6]; u32 sub[1]; };

struct gb_sid_2 { u8 rev; u8 count; u8 auth[6]; u32 sub[2]; };

struct gb_sid_6 { u8 rev; u8 count; u8 auth[6]; u32 sub[6]; };

struct gb_sid_0 { u8 rev; u8 count; u8 auth[6]; };

static const struct gb_sid_1 gb_sid_null             = { 1, 1, {0,0,0,0,0,0},  { 0 } };

static const struct gb_sid_1 gb_sid_world            = { 1, 1, {0,0,0,0,0,1},  { 0 } };

static const struct gb_sid_1 gb_sid_local            = { 1, 1, {0,0,0,0,0,2},  { 0 } };

static const struct gb_sid_1 gb_sid_creator_owner    = { 1, 1, {0,0,0,0,0,3},  { 0 } };

static const struct gb_sid_1 gb_sid_creator_group    = { 1, 1, {0,0,0,0,0,3},  { 1 } };

static const struct gb_sid_1 gb_sid_owner_rights     = { 1, 1, {0,0,0,0,0,3},  { 4 } };

static const struct gb_sid_0 gb_sid_nt_authority     = { 1, 0, {0,0,0,0,0,5} };

static const struct gb_sid_1 gb_sid_dialup           = { 1, 1, {0,0,0,0,0,5},  { 1 } };

static const struct gb_sid_1 gb_sid_network          = { 1, 1, {0,0,0,0,0,5},  { 2 } };

static const struct gb_sid_1 gb_sid_batch            = { 1, 1, {0,0,0,0,0,5},  { 3 } };

static const struct gb_sid_1 gb_sid_interactive      = { 1, 1, {0,0,0,0,0,5},  { 4 } };

static const struct gb_sid_1 gb_sid_anon_logon       = { 1, 1, {0,0,0,0,0,5},  { 7 } };

static const struct gb_sid_1 gb_sid_auth_users       = { 1, 1, {0,0,0,0,0,5},  { 11 } };

static const struct gb_sid_1 gb_sid_restricted       = { 1, 1, {0,0,0,0,0,5},  { 12 } };

static const struct gb_sid_1 gb_sid_iuser            = { 1, 1, {0,0,0,0,0,5},  { 17 } };

static const struct gb_sid_1 gb_sid_local_system     = { 1, 1, {0,0,0,0,0,5},  { 18 } };

static const struct gb_sid_1 gb_sid_local_service    = { 1, 1, {0,0,0,0,0,5},  { 19 } };

static const struct gb_sid_1 gb_sid_network_service  = { 1, 1, {0,0,0,0,0,5},  { 20 } };

static const struct gb_sid_2 gb_sid_alias_admins     = { 1, 2, {0,0,0,0,0,5},  { 32, 544 } };

static const struct gb_sid_2 gb_sid_alias_users      = { 1, 2, {0,0,0,0,0,5},  { 32, 545 } };

static const struct gb_sid_2 gb_sid_alias_guests     = { 1, 2, {0,0,0,0,0,5},  { 32, 546 } };

static const struct gb_sid_2 gb_sid_alias_power      = { 1, 2, {0,0,0,0,0,5},  { 32, 547 } };

static const struct gb_sid_2 gb_sid_alias_acct_ops   = { 1, 2, {0,0,0,0,0,5},  { 32, 548 } };

static const struct gb_sid_2 gb_sid_alias_sys_ops    = { 1, 2, {0,0,0,0,0,5},  { 32, 549 } };

static const struct gb_sid_2 gb_sid_alias_print_ops  = { 1, 2, {0,0,0,0,0,5},  { 32, 550 } };

static const struct gb_sid_2 gb_sid_alias_backup_ops = { 1, 2, {0,0,0,0,0,5},  { 32, 551 } };

static const struct gb_sid_2 gb_sid_all_app_pkgs     = { 1, 2, {0,0,0,0,0,15}, { 2, 1 } };

static const struct gb_sid_2 gb_sid_app_silo         = { 1, 2, {0,0,0,0,0,15}, { 2, 2 } };

static const struct gb_sid_1 gb_sid_ml_untrusted     = { 1, 1, {0,0,0,0,0,16}, { 0 } };

static const struct gb_sid_1 gb_sid_ml_low           = { 1, 1, {0,0,0,0,0,16}, { 0x1000 } };

static const struct gb_sid_1 gb_sid_ml_medium        = { 1, 1, {0,0,0,0,0,16}, { 0x2000 } };

static const struct gb_sid_1 gb_sid_ml_high          = { 1, 1, {0,0,0,0,0,16}, { 0x3000 } };

static const struct gb_sid_1 gb_sid_ml_system        = { 1, 1, {0,0,0,0,0,16}, { 0x4000 } };

static const struct gb_sid_2 gb_sid_proc_trust_tcb   = { 1, 2, {0,0,0,0,0,19}, { 512, 8192 } };

static const struct gb_sid_6 gb_sid_um_drivers       = { 1, 6, {0,0,0,0,0,5},  { 84, 0, 0, 0, 0, 0 } };

static const struct gb_sid_1 gb_sid_trusted_inst     = { 1, 1, {0,0,0,0,0,5},  { 80 } };

struct gb_se_exports_s {
	LUID SeCreateTokenPrivilege;                /* 0x000 */
	LUID SeAssignPrimaryTokenPrivilege;         /* 0x008 */
	LUID SeLockMemoryPrivilege;                 /* 0x010 */
	LUID SeIncreaseQuotaPrivilege;              /* 0x018 */
	LUID SeUnsolicitedInputPrivilege;           /* 0x020 */
	LUID SeTcbPrivilege;                        /* 0x028 */
	LUID SeSecurityPrivilege;                   /* 0x030 */
	LUID SeTakeOwnershipPrivilege;              /* 0x038 */
	LUID SeLoadDriverPrivilege;                 /* 0x040 */
	LUID SeCreatePagefilePrivilege;             /* 0x048 */
	LUID SeIncreaseBasePriorityPrivilege;       /* 0x050 */
	LUID SeSystemProfilePrivilege;              /* 0x058 */
	LUID SeSystemtimePrivilege;                 /* 0x060 */
	LUID SeProfileSingleProcessPrivilege;       /* 0x068 */
	LUID SeCreatePermanentPrivilege;            /* 0x070 */
	LUID SeBackupPrivilege;                     /* 0x078 */
	LUID SeRestorePrivilege;                    /* 0x080 */
	LUID SeShutdownPrivilege;                   /* 0x088 */
	LUID SeDebugPrivilege;                      /* 0x090 */
	LUID SeAuditPrivilege;                      /* 0x098 */
	LUID SeSystemEnvironmentPrivilege;          /* 0x0a0 */
	LUID SeChangeNotifyPrivilege;               /* 0x0a8 */
	LUID SeRemoteShutdownPrivilege;             /* 0x0b0 */
	const void *SeNullSid;                      /* 0x0b8 */
	const void *SeWorldSid;                     /* 0x0c0 */
	const void *SeLocalSid;                     /* 0x0c8 */
	const void *SeCreatorOwnerSid;              /* 0x0d0 */
	const void *SeCreatorGroupSid;              /* 0x0d8 */
	const void *SeNtAuthoritySid;               /* 0x0e0 */
	const void *SeDialupSid;                    /* 0x0e8 */
	const void *SeNetworkSid;                   /* 0x0f0 */
	const void *SeBatchSid;                     /* 0x0f8 */
	const void *SeInteractiveSid;               /* 0x100 */
	const void *SeLocalSystemSid;               /* 0x108 */
	const void *SeAliasAdminsSid;               /* 0x110 */
	const void *SeAliasUsersSid;                /* 0x118 */
	const void *SeAliasGuestsSid;               /* 0x120 */
	const void *SeAliasPowerUsersSid;           /* 0x128 */
	const void *SeAliasAccountOpsSid;           /* 0x130 */
	const void *SeAliasSystemOpsSid;            /* 0x138 */
	const void *SeAliasPrintOpsSid;             /* 0x140 */
	const void *SeAliasBackupOpsSid;            /* 0x148 */
	const void *SeAuthenticatedUsersSid;        /* 0x150 */
	const void *SeRestrictedSid;                /* 0x158 */
	const void *SeAnonymousLogonSid;            /* 0x160 */
	LUID SeUndockPrivilege;                     /* 0x168 */
	LUID SeSyncAgentPrivilege;                  /* 0x170 */
	LUID SeEnableDelegationPrivilege;           /* 0x178 */
	const void *SeLocalServiceSid;              /* 0x180 */
	const void *SeNetworkServiceSid;            /* 0x188 */
	LUID SeManageVolumePrivilege;               /* 0x190 */
	LUID SeImpersonatePrivilege;                /* 0x198 */
	LUID SeCreateGlobalPrivilege;               /* 0x1a0 */
	LUID SeTrustedCredManAccessPrivilege;       /* 0x1a8 */
	LUID SeRelabelPrivilege;                    /* 0x1b0 */
	LUID SeIncreaseWorkingSetPrivilege;         /* 0x1b8 */
	LUID SeTimeZonePrivilege;                   /* 0x1c0 */
	LUID SeCreateSymbolicLinkPrivilege;         /* 0x1c8 */
	const void *SeIUserSid;                     /* 0x1d0 */
	const void *SeUntrustedMandatorySid;        /* 0x1d8 */
	const void *SeLowMandatorySid;              /* 0x1e0 */
	const void *SeMediumMandatorySid;           /* 0x1e8 */
	const void *SeHighMandatorySid;             /* 0x1f0 */
	const void *SeSystemMandatorySid;           /* 0x1f8 */
	const void *SeOwnerRightsSid;               /* 0x200 */
	const void *SeAllAppPackagesSid;            /* 0x208 */
	const void *SeUserModeDriversSid;           /* 0x210 */
	const void *SeProcTrustWinTcbSid;           /* 0x218 */
	const void *SeTrustedInstallerSid;          /* 0x220 */
	LUID SeDelegateSessionUserImpersonatePrivilege; /* 0x228 */
	const void *SeAppSiloSid;                   /* 0x230 */
	const void *SeAppSiloVolumeRootMinimalCapabilitySid; /* 0x238 */
	const void *SeAppSiloProfilesRootMinimalCapabilitySid; /* 0x240 */
};

static struct gb_se_exports_s gb_se_exports_table = {
	.SeCreateTokenPrivilege                = { 2, 0 },
	.SeAssignPrimaryTokenPrivilege         = { 3, 0 },
	.SeLockMemoryPrivilege                 = { 4, 0 },
	.SeIncreaseQuotaPrivilege              = { 5, 0 },
	.SeUnsolicitedInputPrivilege           = { 6, 0 },
	.SeTcbPrivilege                        = { 7, 0 },
	.SeSecurityPrivilege                   = { 8, 0 },
	.SeTakeOwnershipPrivilege              = { 9, 0 },
	.SeLoadDriverPrivilege                 = { 10, 0 },
	.SeCreatePagefilePrivilege             = { 15, 0 },
	.SeIncreaseBasePriorityPrivilege       = { 14, 0 },
	.SeSystemProfilePrivilege              = { 11, 0 },
	.SeSystemtimePrivilege                 = { 12, 0 },
	.SeProfileSingleProcessPrivilege       = { 13, 0 },
	.SeCreatePermanentPrivilege            = { 16, 0 },
	.SeBackupPrivilege                     = { 17, 0 },
	.SeRestorePrivilege                    = { 18, 0 },
	.SeShutdownPrivilege                   = { 19, 0 },
	.SeDebugPrivilege                      = { 20, 0 },
	.SeAuditPrivilege                      = { 21, 0 },
	.SeSystemEnvironmentPrivilege          = { 22, 0 },
	.SeChangeNotifyPrivilege               = { 23, 0 },
	.SeRemoteShutdownPrivilege             = { 24, 0 },
	.SeNullSid                             = &gb_sid_null,
	.SeWorldSid                            = &gb_sid_world,
	.SeLocalSid                            = &gb_sid_local,
	.SeCreatorOwnerSid                     = &gb_sid_creator_owner,
	.SeCreatorGroupSid                     = &gb_sid_creator_group,
	.SeNtAuthoritySid                      = &gb_sid_nt_authority,
	.SeDialupSid                           = &gb_sid_dialup,
	.SeNetworkSid                          = &gb_sid_network,
	.SeBatchSid                            = &gb_sid_batch,
	.SeInteractiveSid                      = &gb_sid_interactive,
	.SeLocalSystemSid                      = &gb_sid_local_system,
	.SeAliasAdminsSid                      = &gb_sid_alias_admins,
	.SeAliasUsersSid                       = &gb_sid_alias_users,
	.SeAliasGuestsSid                      = &gb_sid_alias_guests,
	.SeAliasPowerUsersSid                  = &gb_sid_alias_power,
	.SeAliasAccountOpsSid                  = &gb_sid_alias_acct_ops,
	.SeAliasSystemOpsSid                   = &gb_sid_alias_sys_ops,
	.SeAliasPrintOpsSid                    = &gb_sid_alias_print_ops,
	.SeAliasBackupOpsSid                   = &gb_sid_alias_backup_ops,
	.SeAuthenticatedUsersSid               = &gb_sid_auth_users,
	.SeRestrictedSid                       = &gb_sid_restricted,
	.SeAnonymousLogonSid                   = &gb_sid_anon_logon,
	.SeUndockPrivilege                     = { 25, 0 },
	.SeSyncAgentPrivilege                  = { 26, 0 },
	.SeEnableDelegationPrivilege           = { 27, 0 },
	.SeLocalServiceSid                     = &gb_sid_local_service,
	.SeNetworkServiceSid                   = &gb_sid_network_service,
	.SeManageVolumePrivilege               = { 28, 0 },
	.SeImpersonatePrivilege                = { 29, 0 },
	.SeCreateGlobalPrivilege               = { 30, 0 },
	.SeTrustedCredManAccessPrivilege       = { 31, 0 },
	.SeRelabelPrivilege                    = { 32, 0 },
	.SeIncreaseWorkingSetPrivilege         = { 33, 0 },
	.SeTimeZonePrivilege                   = { 34, 0 },
	.SeCreateSymbolicLinkPrivilege         = { 35, 0 },
	.SeIUserSid                            = &gb_sid_iuser,
	.SeUntrustedMandatorySid               = &gb_sid_ml_untrusted,
	.SeLowMandatorySid                     = &gb_sid_ml_low,
	.SeMediumMandatorySid                  = &gb_sid_ml_medium,
	.SeHighMandatorySid                    = &gb_sid_ml_high,
	.SeSystemMandatorySid                  = &gb_sid_ml_system,
	.SeOwnerRightsSid                      = &gb_sid_owner_rights,
	.SeAllAppPackagesSid                   = &gb_sid_all_app_pkgs,
	.SeUserModeDriversSid                  = &gb_sid_um_drivers,
	.SeProcTrustWinTcbSid                  = &gb_sid_proc_trust_tcb,
	.SeTrustedInstallerSid                 = &gb_sid_trusted_inst,
	.SeDelegateSessionUserImpersonatePrivilege = { 36, 0 },
	.SeAppSiloSid                          = &gb_sid_app_silo,
	.SeAppSiloVolumeRootMinimalCapabilitySid   = &gb_sid_app_silo,
	.SeAppSiloProfilesRootMinimalCapabilitySid = &gb_sid_app_silo,
};

static PVOID gb_se_exports_ptr = &gb_se_exports_table;

static void NTAPI nt_CmCallbackReleaseKeyObjectIDEx(PCUNICODE_STRING obj_name)
{
	(void)obj_name;
}

static ULONG NTAPI nt_RtlValidSid(PVOID sid)
{
	const u8 *s = (const u8 *)sid;

	return (s && s[0] == 1 && s[1] <= 15) ? 1 : 0;
}

static NTSTATUS NTAPI nt_RtlCopySid(ULONG dst_len, PVOID dst_sid, PVOID src_sid)
{
	ULONG need;

	if (!dst_sid || !src_sid || !nt_RtlValidSid(src_sid))
		return STATUS_INVALID_PARAMETER;
	need = 8U + (ULONG)((const u8 *)src_sid)[1] * 4U;
	if (dst_len < need)
		return STATUS_BUFFER_TOO_SMALL;
	memcpy(dst_sid, src_sid, need);
	return STATUS_SUCCESS;
}

static PUCHAR NTAPI nt_RtlSubAuthorityCountSid(PVOID sid)
{
	return sid ? ((PUCHAR)sid + 1) : NULL;
}

static NTSTATUS NTAPI nt_RtlSetOwnerSecurityDescriptor(PVOID raw_sd, PVOID owner, BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	sd->Owner = owner;
	if (defaulted)
		sd->Control |= SE_OWNER_DEFAULTED;
	else
		sd->Control &= ~SE_OWNER_DEFAULTED;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetGroupSecurityDescriptor(PVOID raw_sd, PVOID group, BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	sd->Group = group;
	if (defaulted)
		sd->Control |= SE_GROUP_DEFAULTED;
	else
		sd->Control &= ~SE_GROUP_DEFAULTED;
	return STATUS_SUCCESS;
}

static ULONG gb_key_obj_type_val     = 0x4B455954U;

static PVOID gb_cm_key_obj_type      = &gb_key_obj_type_val;

static NTSTATUS NTAPI nt_SeCreateAccessStateEx(PETHREAD thread, PEPROCESS process, PVOID access_state,
					       PVOID aux_data, ACCESS_MASK desired, PVOID generic_map)
{
	struct gb_access_state *as = access_state;
	const u32 *gm = generic_map;
	ACCESS_MASK mapped = desired;

	BUILD_BUG_ON(sizeof(struct gb_access_state) != 0xa0);
	if (!as)
		return STATUS_SUCCESS;
	memset(as, 0, sizeof(*as));
	gb_se_capture_subject_context_ex(thread, process, &as->subject_ctx);
	as->original_desired_access = desired;
	if (gm) {
		if (mapped & 0x80000000U)
			mapped |= gm[0];
		if (mapped & 0x40000000U)
			mapped |= gm[1];
		if (mapped & 0x20000000U)
			mapped |= gm[2];
		if (mapped & 0x10000000U)
			mapped |= gm[3];
		mapped &= 0x0FFFFFFFU;
		if (aux_data) {
			memset(aux_data, 0, 0x20);
			memcpy((u8 *)aux_data + 0x08, gm, sizeof(struct gb_generic_mapping));
		}
	}
	as->remaining_desired_access = mapped;
	as->aux_data = aux_data;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_SeCreateAccessState(PVOID access_state, PVOID aux_data, ACCESS_MASK desired, PVOID generic_map)
{
	return nt_SeCreateAccessStateEx(gb_ps_current_thread(), gb_ps_current_process(), access_state, aux_data, desired, generic_map);
}

static void NTAPI nt_SeDeleteAccessState(PVOID access_state)
{
	struct gb_access_state *as = access_state;

	if (as)
		gb_se_release_subject_context(&as->subject_ctx);
}

static ULONG NTAPI nt_SeAccessCheck(PVOID sd, PVOID subj_ctx, BOOLEAN locked,
				      ACCESS_MASK desired, ACCESS_MASK prev_granted,
				      PVOID *privs, PVOID generic_map, KPROCESSOR_MODE mode,
				      ACCESS_MASK *granted, NTSTATUS *status)
{
	BOOLEAN ok = gb_se_access_check_kernel(sd, subj_ctx, locked, desired, prev_granted, privs,
					       generic_map, (u8)mode, granted, status);

	if (unlikely(gb_trace_session && !ok)) {
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		if (current->flags & PF_KTHREAD)
			pr_info("glassbone[se]: kSeAccessCheck denied desired=0x%x prev=0x%x mode=%u st=0x%08x caller=%px+0x%lx\n",
				(u32)desired, (u32)prev_granted, (u32)mode,
				status ? (u32)*status : 0U, img,
				img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
		else
			pr_info_ratelimited("glassbone[se]: SeAccessCheck denied desired=0x%x mode=%u st=0x%08x\n",
					    (u32)desired, (u32)mode, status ? (u32)*status : 0U);
	}
	return ok;
}

static void NTAPI nt_SeLockSubjectContext(PVOID subj_ctx)
{
	(void)subj_ctx;
}

static void NTAPI nt_SeUnlockSubjectContext(PVOID subj_ctx)
{
	(void)subj_ctx;
}

static NTSTATUS NTAPI nt_SeDeassignSecurity(PVOID *sd)
{
	if (sd && *sd) {
		nt_ExFreePool(*sd);
		*sd = NULL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetOwnerSecurityDescriptor(PVOID raw_sd, PVOID *owner, PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PSID resolved = NULL;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(raw_sd, &resolved, NULL, NULL, NULL);
	if (owner)
		*owner = resolved;
	if (defaulted)
		*defaulted = (sd->Control & SE_OWNER_DEFAULTED) ? 1 : 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetGroupSecurityDescriptor(PVOID raw_sd, PVOID *group, PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PSID resolved = NULL;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(raw_sd, NULL, &resolved, NULL, NULL);
	if (group)
		*group = resolved;
	if (defaulted)
		*defaulted = (sd->Control & SE_GROUP_DEFAULTED) ? 1 : 0;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetSaclSecurityDescriptor(PVOID raw_sd, PBOOLEAN present, PVOID *sacl,
						      PBOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;
	PACL resolved = NULL;

	if (!sd || !present || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SACL_PRESENT) {
		gb_sd_get_ptrs(raw_sd, NULL, NULL, &resolved, NULL);
		*present = 1;
		if (sacl)
			*sacl = resolved;
		if (defaulted)
			*defaulted = (sd->Control & SE_SACL_DEFAULTED) ? 1 : 0;
	} else {
		*present = 0;
		if (sacl)
			*sacl = NULL;
		if (defaulted)
			*defaulted = 0;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetSaclSecurityDescriptor(PVOID raw_sd, BOOLEAN present, PVOID sacl,
						      BOOLEAN defaulted)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (sd->Control & SE_SELF_RELATIVE)
		return STATUS_BAD_DESCRIPTOR_FORMAT;
	if (present) {
		sd->Control |= SE_SACL_PRESENT;
		sd->Sacl = (PACL)sacl;
		if (defaulted)
			sd->Control |= SE_SACL_DEFAULTED;
		else
			sd->Control &= ~SE_SACL_DEFAULTED;
	} else {
		sd->Control &= ~(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
		sd->Sacl = NULL;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlGetControlSecurityDescriptor(PVOID raw_sd, PUSHORT ctrl, PULONG rev)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	if (ctrl)
		*ctrl = sd->Control;
	if (rev)
		*rev = sd->Revision;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSetControlSecurityDescriptor(PVOID raw_sd, USHORT bits_of_int, USHORT bits_to_set)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)raw_sd;

	if (!sd || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	sd->Control = (USHORT)((sd->Control & ~bits_of_int) | (bits_to_set & bits_of_int));
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlAddAccessAllowedAceEx(PVOID acl, ULONG rev, ULONG flags,
						  ACCESS_MASK mask, PVOID sid)
{
	(void)rev;
	return gb_rtl_add_std_ace((PACL)acl, ACCESS_ALLOWED_ACE_TYPE, (UCHAR)flags, mask, (PSID)sid);
}

static NTSTATUS NTAPI nt_RtlAddAccessDeniedAce(PACL acl, ULONG ace_rev,
					       ACCESS_MASK access_mask, PSID sid)
{
	(void)ace_rev;
	return gb_rtl_add_std_ace(acl, ACCESS_DENIED_ACE_TYPE, 0, access_mask, sid);
}

static NTSTATUS NTAPI nt_RtlAddAccessDeniedAceEx(PVOID acl, ULONG rev, ULONG flags,
						 ACCESS_MASK mask, PVOID sid)
{
	(void)rev;
	return gb_rtl_add_std_ace((PACL)acl, ACCESS_DENIED_ACE_TYPE, (UCHAR)flags, mask, (PSID)sid);
}

static NTSTATUS NTAPI nt_RtlGetAce(PVOID raw_acl, ULONG idx, PVOID *ace)
{
	PACL acl = (PACL)raw_acl;
	size_t off;
	ULONG i;

	if (!acl || !ace || idx >= acl->AceCount)
		return STATUS_INVALID_PARAMETER;
	off = sizeof(ACL);
	for (i = 0; i < idx; i++) {
		PACE_HEADER hdr;

		if (off + sizeof(ACE_HEADER) > acl->AclSize)
			return STATUS_INVALID_ACL;
		hdr = (PACE_HEADER)((u8 *)acl + off);
		if (hdr->AceSize < sizeof(ACE_HEADER) || off + hdr->AceSize > acl->AclSize)
			return STATUS_INVALID_ACL;
		off += hdr->AceSize;
	}
	if (off + sizeof(ACE_HEADER) > acl->AclSize)
		return STATUS_INVALID_ACL;
	*ace = (u8 *)acl + off;
	return STATUS_SUCCESS;
}

NTSTATUS NTAPI nt_RtlAbsoluteToSelfRelativeSD(PVOID abs_sd, PVOID rel_sd, PULONG buf_len)
{
	PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)abs_sd;
	PSID owner = NULL, group = NULL;
	PACL sacl = NULL, dacl = NULL;
	ULONG owner_sz = 0, group_sz = 0, sacl_sz = 0, dacl_sz = 0;
	ULONG total, off;
	struct gb_sd_rel *out;

	if (!sd || !buf_len || sd->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(abs_sd, &owner, &group, &sacl, &dacl);
	if (owner)
		owner_sz = nt_RtlLengthSid(owner);
	if (group)
		group_sz = nt_RtlLengthSid(group);
	if (sacl)
		sacl_sz = sacl->AclSize;
	if (dacl)
		dacl_sz = dacl->AclSize;
	total = (ULONG)sizeof(struct gb_sd_rel) +
		ALIGN(owner_sz, 4U) + ALIGN(group_sz, 4U) +
		ALIGN(sacl_sz, 4U) + ALIGN(dacl_sz, 4U);
	if (!rel_sd || *buf_len < total) {
		*buf_len = total;
		return STATUS_BUFFER_TOO_SMALL;
	}
	memset(rel_sd, 0, total);
	out = (struct gb_sd_rel *)rel_sd;
	out->Revision = sd->Revision;
	out->Control = (USHORT)(sd->Control | SE_SELF_RELATIVE);
	off = (ULONG)sizeof(struct gb_sd_rel);
	if (owner && owner_sz) {
		out->Owner = off;
		memcpy((u8 *)rel_sd + off, owner, owner_sz);
		off += ALIGN(owner_sz, 4U);
	}
	if (group && group_sz) {
		out->Group = off;
		memcpy((u8 *)rel_sd + off, group, group_sz);
		off += ALIGN(group_sz, 4U);
	}
	if (sacl && sacl_sz) {
		out->Sacl = off;
		memcpy((u8 *)rel_sd + off, sacl, sacl_sz);
		off += ALIGN(sacl_sz, 4U);
	}
	if (dacl && dacl_sz) {
		out->Dacl = off;
		memcpy((u8 *)rel_sd + off, dacl, dacl_sz);
		off += ALIGN(dacl_sz, 4U);
	}
	*buf_len = total;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI nt_RtlSelfRelativeToAbsoluteSD(PVOID rel_sd, PVOID abs_sd, PULONG abs_len,
						     PVOID dacl, PULONG dacl_len, PVOID sacl,
						     PULONG sacl_len, PVOID owner, PULONG owner_len,
						     PVOID group, PULONG group_len)
{
	PSECURITY_DESCRIPTOR src = (PSECURITY_DESCRIPTOR)rel_sd;
	PSECURITY_DESCRIPTOR dst = (PSECURITY_DESCRIPTOR)abs_sd;
	PSID s_owner = NULL, s_group = NULL;
	PACL s_sacl = NULL, s_dacl = NULL;
	ULONG req_abs = (ULONG)sizeof(SECURITY_DESCRIPTOR);
	ULONG req_dacl = 0, req_sacl = 0, req_owner = 0, req_group = 0;
	bool too_small = false;

	if (!src || !abs_len || src->Revision != SECURITY_DESCRIPTOR_REVISION)
		return STATUS_INVALID_PARAMETER;
	gb_sd_get_ptrs(rel_sd, &s_owner, &s_group, &s_sacl, &s_dacl);
	if (s_dacl)
		req_dacl = s_dacl->AclSize;
	if (s_sacl)
		req_sacl = s_sacl->AclSize;
	if (s_owner)
		req_owner = nt_RtlLengthSid(s_owner);
	if (s_group)
		req_group = nt_RtlLengthSid(s_group);

	if (!dst || *abs_len < req_abs)
		too_small = true;
	if (req_dacl && (!dacl || !dacl_len || *dacl_len < req_dacl))
		too_small = true;
	if (req_sacl && (!sacl || !sacl_len || *sacl_len < req_sacl))
		too_small = true;
	if (req_owner && (!owner || !owner_len || *owner_len < req_owner))
		too_small = true;
	if (req_group && (!group || !group_len || *group_len < req_group))
		too_small = true;

	*abs_len = req_abs;
	if (dacl_len)
		*dacl_len = req_dacl;
	if (sacl_len)
		*sacl_len = req_sacl;
	if (owner_len)
		*owner_len = req_owner;
	if (group_len)
		*group_len = req_group;
	if (too_small)
		return STATUS_BUFFER_TOO_SMALL;

	memset(dst, 0, sizeof(*dst));
	dst->Revision = src->Revision;
	dst->Control = (USHORT)(src->Control & ~SE_SELF_RELATIVE);
	if (req_dacl) {
		memcpy(dacl, s_dacl, req_dacl);
		dst->Dacl = (PACL)dacl;
	}
	if (req_sacl) {
		memcpy(sacl, s_sacl, req_sacl);
		dst->Sacl = (PACL)sacl;
	}
	if (req_owner) {
		memcpy(owner, s_owner, req_owner);
		dst->Owner = owner;
	}
	if (req_group) {
		memcpy(group, s_group, req_group);
		dst->Group = group;
	}
	return STATUS_SUCCESS;
}

static void NTAPI nt_RtlMapGenericMask(ACCESS_MASK *mask, const ULONG *generic_map)
{
	if (!mask || !generic_map)
		return;
	if (*mask & 0x80000000U)
		*mask |= generic_map[0];
	if (*mask & 0x40000000U)
		*mask |= generic_map[1];
	if (*mask & 0x20000000U)
		*mask |= generic_map[2];
	if (*mask & 0x10000000U)
		*mask |= generic_map[3];
	*mask &= 0x0FFFFFFFU;
}

PVOID gb_se_ref_kernel_token_handle(HANDLE tok)
{
	PVOID tok_obj = NULL;
	s64 hv = (s64)(intptr_t)tok;

	if (hv == -4)
		return gb_se_reference_primary_token(gb_ps_current_process());
	if (hv == -5)
		return gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
	if (hv == -6) {
		tok_obj = gb_se_reference_impersonation_token(gb_ps_current_thread(), NULL, NULL, NULL);
		if (!tok_obj)
			tok_obj = gb_se_reference_primary_token(gb_ps_current_process());
		return tok_obj;
	}
	if (!tok)
		return NULL;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(tok, gb_se_token_type, &tok_obj, NULL)))
		return NULL;
	return tok_obj;
}

static void NTAPI nt_SeAuditHardLinkCreation(PUNICODE_STRING file_name, PUNICODE_STRING link_name,
					     BOOLEAN ok)
{
	(void)file_name;
	(void)link_name;
	(void)ok;
}

static NTSTATUS NTAPI nt_SeQuerySecurityDescriptorInfo(PULONG sec_info, PVOID sd, PULONG len,
						       PVOID *obj_sd)
{
	if (!len)
		return STATUS_INVALID_PARAMETER;
	return obj_sd && *obj_sd ? nt_RtlAbsoluteToSelfRelativeSD(*obj_sd, sd, len) : STATUS_NO_SECURITY_ON_OBJECT;
}

static const struct nt_export_entry exports[] = {
	{ "RtlLengthRequiredSid", (void *)nt_RtlLengthRequiredSid },
	{ "RtlLengthSid", (void *)nt_RtlLengthSid },
	{ "RtlInitializeSid", (void *)nt_RtlInitializeSid },
	{ "RtlSubAuthoritySid", (void *)nt_RtlSubAuthoritySid },
	{ "RtlEqualSid", (void *)nt_RtlEqualSid },
	{ "RtlCreateSecurityDescriptor", (void *)nt_RtlCreateSecurityDescriptor },
	{ "RtlSetDaclSecurityDescriptor", (void *)nt_RtlSetDaclSecurityDescriptor },
	{ "RtlGetDaclSecurityDescriptor", (void *)nt_RtlGetDaclSecurityDescriptor },
	{ "RtlLengthSecurityDescriptor", (void *)nt_RtlLengthSecurityDescriptor },
	{ "RtlCreateAcl", (void *)nt_RtlCreateAcl },
	{ "RtlAddAccessAllowedAce", (void *)nt_RtlAddAccessAllowedAce },
	{ "SeSinglePrivilegeCheck", (void *)nt_SeSinglePrivilegeCheck },
	{ "SeQueryAuthenticationIdToken", (void *)nt_SeQueryAuthenticationIdToken },
	{ "SeQueryInformationToken", (void *)nt_SeQueryInformationToken },
	{ "SeCaptureSubjectContext", (void *)nt_SeCaptureSubjectContext },
	{ "SeCaptureSubjectContextEx", (void *)nt_SeCaptureSubjectContextEx },
	{ "SeReleaseSubjectContext", (void *)nt_SeReleaseSubjectContext },
	{ "SePrivilegeCheck", (void *)nt_SePrivilegeCheck },
	{ "SeTokenIsAdmin", (void *)nt_SeTokenIsAdmin },
	{ "SeTokenType", (void *)nt_SeTokenType },
	{ "SeExports", (void *)&gb_se_exports_ptr },
	{ "CmCallbackReleaseKeyObjectIDEx", (void *)nt_CmCallbackReleaseKeyObjectIDEx },
	{ "RtlValidSid", (void *)nt_RtlValidSid },
	{ "RtlCopySid", (void *)nt_RtlCopySid },
	{ "RtlSubAuthorityCountSid", (void *)nt_RtlSubAuthorityCountSid },
	{ "RtlSetOwnerSecurityDescriptor", (void *)nt_RtlSetOwnerSecurityDescriptor },
	{ "RtlSetGroupSecurityDescriptor", (void *)nt_RtlSetGroupSecurityDescriptor },
	{ "SeTokenObjectType", (void *)&gb_se_token_type },
	{ "CmKeyObjectType", (void *)&gb_cm_key_obj_type },
	{ "SeCreateAccessState", (void *)nt_SeCreateAccessState },
	{ "SeCreateAccessStateEx", (void *)nt_SeCreateAccessStateEx },
	{ "SeDeleteAccessState", (void *)nt_SeDeleteAccessState },
	{ "SeAccessCheck", (void *)nt_SeAccessCheck },
	{ "SeLockSubjectContext", (void *)nt_SeLockSubjectContext },
	{ "SeUnlockSubjectContext", (void *)nt_SeUnlockSubjectContext },
	{ "SeAssignSecurity", (void *)gb_se_assign_for_driver },
	{ "SeAssignSecurityEx", (void *)gb_se_assign_ex_for_driver },
	{ "SeDeassignSecurity", (void *)nt_SeDeassignSecurity },
	{ "RtlGetOwnerSecurityDescriptor", (void *)nt_RtlGetOwnerSecurityDescriptor },
	{ "RtlGetGroupSecurityDescriptor", (void *)nt_RtlGetGroupSecurityDescriptor },
	{ "RtlGetSaclSecurityDescriptor", (void *)nt_RtlGetSaclSecurityDescriptor },
	{ "RtlSetSaclSecurityDescriptor", (void *)nt_RtlSetSaclSecurityDescriptor },
	{ "RtlGetControlSecurityDescriptor", (void *)nt_RtlGetControlSecurityDescriptor },
	{ "RtlSetControlSecurityDescriptor", (void *)nt_RtlSetControlSecurityDescriptor },
	{ "RtlAddAccessAllowedAceEx", (void *)nt_RtlAddAccessAllowedAceEx },
	{ "RtlAddAccessDeniedAce", (void *)nt_RtlAddAccessDeniedAce },
	{ "RtlAddAccessDeniedAceEx", (void *)nt_RtlAddAccessDeniedAceEx },
	{ "RtlGetAce", (void *)nt_RtlGetAce },
	{ "RtlAbsoluteToSelfRelativeSD", (void *)nt_RtlAbsoluteToSelfRelativeSD },
	{ "RtlSelfRelativeToAbsoluteSD", (void *)nt_RtlSelfRelativeToAbsoluteSD },
	{ "RtlMapGenericMask", (void *)nt_RtlMapGenericMask },
	{ "SeAuditHardLinkCreation", (void *)nt_SeAuditHardLinkCreation },
	{ "SeQuerySecurityDescriptorInfo", (void *)nt_SeQuerySecurityDescriptorInfo },
	{ "SeSetSecurityDescriptorInfo", (void *)gb_se_change_sd_for_driver },
};

const struct gb_export_table gb_se_driver_export_table = GB_EXPORT_TABLE(exports);
