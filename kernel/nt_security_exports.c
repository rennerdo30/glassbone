// SPDX-License-Identifier: GPL-2.0-only
/*
 * Security for drivers: descriptors and lists that they get from programs, capabilities of apps, and whether somebody may have an
 * object. The work is done in nt_se.c and nt_ob.c, the rules are in nt_fact_rules.h.
 */
#include <crypto/sha2.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "driver_host.h"
#include "nt_fact_rules.h"
#include "nt_nls.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_security_exports.h"

static BOOLEAN NTAPI nt_RtlValidAcl(const void *acl)
{
	return gb_acl_is_valid(acl);
}

static BOOLEAN NTAPI nt_RtlValidSecurityDescriptor(const void *sd)
{
	return gb_sd_is_valid(sd);
}

/* ---- Descriptors in one piece of a known size ---- */

#define SD_HEAD             20U
#define OWNER_IS_REQUIRED   1U /* SECURITY_INFORMATION */
#define GROUP_IS_REQUIRED   2U

static bool sid_within(const u8 *sd, u32 at, u32 length)
{
	return at + GB_SID_HEAD <= length && gb_sid_is_valid(sd + at) && at + GB_SID_HEAD + sd[at + 1] * 4U <= length;
}

static bool list_within(const u8 *sd, u32 at, u32 length)
{
	return at + GB_ACL_HEAD <= length && at + *(const u16 *)(sd + at + 2) <= length && gb_acl_is_valid(sd + at);
}

static BOOLEAN NTAPI nt_RtlValidRelativeSecurityDescriptor(const void *descriptor, ULONG length, ULONG required)
{
	const u8 *sd = descriptor;
	const u32 *at = descriptor;
	u16 control;

	if (!sd || length < SD_HEAD || length > S32_MAX || sd[0] != 1)
		return false;
	control = *(const u16 *)(sd + 2);
	if (!(control & GB_SD_SELF_RELATIVE))
		return false;
	if (at[1] ? at[1] >= length || !sid_within(sd, at[1], length) : required & OWNER_IS_REQUIRED)
		return false;
	if (at[2] ? at[2] >= length || !sid_within(sd, at[2], length) : required & GROUP_IS_REQUIRED)
		return false;
	/* A list that is said to be there and is not lets everybody in. */
	if ((control & GB_SD_HAS_SACL) && at[3] && (at[3] >= length || !list_within(sd, at[3], length)))
		return false;
	return !((control & GB_SD_HAS_DACL) && at[4] && (at[4] >= length || !list_within(sd, at[4], length)));
}

/* ---- App containers and capabilities ---- */

static NTSTATUS NTAPI nt_RtlGetAppContainerSidType(const u8 *sid, PULONG type)
{
	*type = gb_app_container_sid_type(sid);
	return *type == GB_SID_CHILD_APP_CONTAINER || *type == GB_SID_PARENT_APP_CONTAINER ? STATUS_SUCCESS : STATUS_NOT_APPCONTAINER;
}

#define CAPABILITY_GROUP_BYTES (12 + SHA256_DIGEST_SIZE)
#define CAPABILITY_BYTES       (16 + SHA256_DIGEST_SIZE)

/*
 * The two SIDs of a capability: those for groups, S-1-5-32-..., and for app packages, S-1-15-3-1024-..., with the
 * SHA-256 of the name in capitals. The oldest capabilities have a number of their own in the second.
 */
static NTSTATUS NTAPI nt_RtlDeriveCapabilitySidsFromName(PUNICODE_STRING name, PVOID group, PVOID capability)
{
	static const char *const numbered[] = {
		"INTERNETCLIENT", "INTERNETCLIENTSERVER", "PRIVATENETWORKCLIENTSERVER", "PICTURESLIBRARY", "VIDEOSLIBRARY",
		"MUSICLIBRARY", "DOCUMENTSLIBRARY", "ENTERPRISEAUTHENTICATION", "SHAREDUSERCERTIFICATES", "REMOVABLESTORAGE",
		"APPOINTMENTS", "CONTACTS",
	};
	const u32 chars = name ? name->Length / sizeof(WCHAR) : 0;
	u8 hash[SHA256_DIGEST_SIZE], *sid;
	WCHAR *upper;
	u32 i, j;

	if (!chars || !name->Buffer || !group || !capability)
		return STATUS_INVALID_PARAMETER;
	upper = kmalloc_array(chars, sizeof(*upper), GFP_KERNEL);
	if (!upper)
		return STATUS_NO_MEMORY;
	for (i = 0; i < chars; i++)
		upper[i] = gb_upcase_wchar(name->Buffer[i]);
	sha256((const u8 *)upper, chars * sizeof(*upper), hash);

	sid = group;
	memcpy(sid, "\x01\x09\0\0\0\0\0\x05", GB_SID_HEAD);
	*(u32 *)(sid + 8) = 32U; /* SECURITY_BUILTIN_DOMAIN_RID */
	memcpy(sid + 12, hash, sizeof(hash));
	sid = capability;
	memcpy(sid, "\x01\x0a\0\0\0\0\0\x0f", GB_SID_HEAD);
	*(u32 *)(sid + 8) = 3U; /* SECURITY_CAPABILITY_BASE_RID */
	*(u32 *)(sid + 12) = 1024U; /* SECURITY_CAPABILITY_APP_RID */
	memcpy(sid + 16, hash, sizeof(hash));
	for (i = 0; i < ARRAY_SIZE(numbered); i++) {
		for (j = 0; j < chars && numbered[i][j] && upper[j] == (u8)numbered[i][j]; j++)
			;
		if (j == chars && !numbered[i][j]) {
			sid[1] = 2;
			*(u32 *)(sid + 12) = i + 1;
		}
	}
	kfree(upper);
	return STATUS_SUCCESS;
}

/* Only programs in an app container need capabilities. */
static NTSTATUS NTAPI nt_RtlCapabilityCheck(HANDLE token, PUNICODE_STRING name, BOOLEAN *has)
{
	u8 group[CAPABILITY_GROUP_BYTES], capability[CAPABILITY_BYTES];
	NTSTATUS st;

	*has = false;
	st = gb_se_needs_capability(token);
	if (st == STATUS_NOT_APPCONTAINER) {
		*has = true;
		return STATUS_SUCCESS;
	}
	if (!st)
		st = nt_RtlDeriveCapabilitySidsFromName(name, group, capability);
	if (!st)
		st = gb_se_check_token_membership_kernel(token, capability, has);
	if (!st && !*has)
		st = gb_se_check_token_membership_kernel(token, group, has);
	return st;
}

/* ---- Whether somebody may have an object ---- */

/* What is granted moves from the wishes to the rights that the opener has. */
static bool check(PVOID object, struct gb_access_state *state, ACCESS_MASK wanted, KPROCESSOR_MODE mode, bool for_creation, NTSTATUS *status)
{
	ACCESS_MASK granted = 0;

	*status = STATUS_SUCCESS;
	if (!wanted)
		return true;
	*status = gb_ob_check_access(object, &state->subject_ctx, wanted, for_creation ? 0 : state->previously_granted_access, mode,
				     &granted);
	if (unlikely(gb_trace_session))
		pr_info("glassbone[se]: %s checks %x of %px: %08x, %x\n", current->comm, wanted, object, (u32)*status, granted);
	if (*status)
		return false;
	if (!for_creation) {
		state->previously_granted_access |= granted;
		state->remaining_desired_access &= ~(granted | GB_MAXIMUM_ALLOWED);
	}
	return true;
}

static BOOLEAN NTAPI nt_ObCheckObjectAccess(PVOID object, struct gb_access_state *state, BOOLEAN locked, KPROCESSOR_MODE mode,
					    NTSTATUS *status)
{
	(void)locked;
	return check(object, state, state->remaining_desired_access, mode, false, status);
}

/* Whether @state's owner may put something new into @directory */
static BOOLEAN NTAPI nt_ObCheckCreateObjectAccess(PVOID directory, ACCESS_MASK needed, struct gb_access_state *state,
						  PUNICODE_STRING name, BOOLEAN locked, KPROCESSOR_MODE mode, NTSTATUS *status)
{
	(void)name;
	(void)locked;
	return check(directory, state, needed, mode, true, status);
}

static const struct nt_export_entry exports[] = {
	{ "RtlValidAcl", (void *)nt_RtlValidAcl },
	{ "RtlValidSecurityDescriptor", (void *)nt_RtlValidSecurityDescriptor },
	{ "RtlValidRelativeSecurityDescriptor", (void *)nt_RtlValidRelativeSecurityDescriptor },
	{ "SeCaptureSecurityDescriptor", (void *)gb_se_capture_for_driver },
	{ "SeReleaseSecurityDescriptor", (void *)gb_se_release_for_driver },
	{ "SeTokenIsRestricted", (void *)gb_se_token_is_restricted },
	{ "SeTokenImpersonationLevel", (void *)gb_se_token_level },
	{ "RtlGetAppContainerSidType", (void *)nt_RtlGetAppContainerSidType },
	{ "RtlDeriveCapabilitySidsFromName", (void *)nt_RtlDeriveCapabilitySidsFromName },
	{ "RtlCapabilityCheck", (void *)nt_RtlCapabilityCheck },
	{ "RtlCapabilityCheckForSingleSessionSku", (void *)nt_RtlCapabilityCheck },
	{ "ObCheckObjectAccess", (void *)nt_ObCheckObjectAccess },
	{ "ObCheckCreateObjectAccess", (void *)nt_ObCheckCreateObjectAccess },
};

const struct gb_export_table gb_security_export_table = GB_EXPORT_TABLE(exports);
