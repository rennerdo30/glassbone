/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Rules without any state: RtlVerifyVersionInfo, RtlGetAppContainerSidType, RtlValidAcl and RtlValidSecurityDescriptor. They come
 * from the documentation and from asking Windows 11: tests/test_fact_rules.c runs the same questions there and here.
 */
#ifndef _GLASSBONE_NT_FACT_RULES_H
#define _GLASSBONE_NT_FACT_RULES_H

/* What RtlVerifyVersionInfo compares, VER_* */
#define GB_VER_MINOR         0x01U
#define GB_VER_MAJOR         0x02U
#define GB_VER_BUILD         0x04U
#define GB_VER_PLATFORM      0x08U
#define GB_VER_SP_MINOR      0x10U
#define GB_VER_SP_MAJOR      0x20U
#define GB_VER_SUITE         0x40U
#define GB_VER_PRODUCT       0x80U
#define GB_VER_BITS_PER_KIND 3
#define GB_VER_CONDITION     7U

enum { GB_VER_EQUAL = 1, GB_VER_GREATER, GB_VER_GREATER_EQUAL, GB_VER_LESS, GB_VER_LESS_EQUAL, GB_VER_AND, GB_VER_OR };

struct gb_version {
	u32 major, minor, build, platform;
	u16 sp_major, sp_minor, suite;
	u8  product;
};

#define GB_VER_MARK          (1ULL << 63) /* in every set of conditions that VerSetConditionMask made */

/* VerSetConditionMask: of several kinds only the highest gets the condition, and what is there stays. */
static inline u64 gb_ver_set_condition(u64 conditions, u32 kinds, u32 condition)
{
	if (!kinds)
		return conditions;
	return conditions | GB_VER_MARK | (u64)(condition & GB_VER_CONDITION) << ((31 - (u32)__builtin_clz(kinds)) * GB_VER_BITS_PER_KIND % 64);
}

/* @kind: one of GB_VER_* */
static inline u32 gb_ver_condition(u64 conditions, u32 kind)
{
	return (u32)(conditions >> (__builtin_ctz(kind) * GB_VER_BITS_PER_KIND)) & GB_VER_CONDITION;
}

static inline bool gb_ver_holds(u32 now, u32 wanted, u32 condition)
{
	switch (condition) {
	case GB_VER_GREATER:
		return now > wanted;
	case GB_VER_GREATER_EQUAL:
		return now >= wanted;
	case GB_VER_LESS:
		return now < wanted;
	case GB_VER_LESS_EQUAL:
		return now <= wanted;
	default:
		return condition == GB_VER_EQUAL && now == wanted;
	}
}

static inline NTSTATUS gb_ver_check_suite(u16 now, u16 wanted, u32 condition)
{
	if (!wanted)
		return STATUS_SUCCESS;
	if (condition == GB_VER_AND)
		return (now & wanted) == wanted ? STATUS_SUCCESS : STATUS_REVISION_MISMATCH;
	if (condition == GB_VER_OR)
		return now & wanted ? STATUS_SUCCESS : STATUS_REVISION_MISMATCH;
	return STATUS_INVALID_PARAMETER;
}

static inline NTSTATUS gb_ver_check(const struct gb_version *now, const struct gb_version *wanted, u32 kinds, u64 conditions)
{
	const struct { u32 kind, now, wanted; } steps[] = {
		{ GB_VER_MAJOR, now->major, wanted->major },
		{ GB_VER_MINOR, now->minor, wanted->minor },
		{ GB_VER_SP_MAJOR, now->sp_major, wanted->sp_major },
		{ GB_VER_SP_MINOR, now->sp_minor, wanted->sp_minor },
	};
	u32 condition = GB_VER_EQUAL, i;
	NTSTATUS st;

	if (!kinds)
		return STATUS_INVALID_PARAMETER;
	if (kinds & GB_VER_SUITE) {
		st = gb_ver_check_suite(now->suite, wanted->suite, gb_ver_condition(conditions, GB_VER_SUITE));
		if (st)
			return st;
	}
	/*
	 * The first one that differs decides about the version. A condition other than EQUAL counts for all that follow: 10.0 is
	 * later than 6.1. Two equal versions do for every condition, unless the last kind of all is asked for.
	 */
	for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		if (!(kinds & steps[i].kind))
			continue;
		if (condition == GB_VER_EQUAL)
			condition = gb_ver_condition(conditions, steps[i].kind);
		if (steps[i].now == steps[i].wanted && steps[i].kind != GB_VER_SP_MINOR)
			continue;
		if (!gb_ver_holds(steps[i].now, steps[i].wanted, condition))
			return STATUS_REVISION_MISMATCH;
		break;
	}
	if (((kinds & GB_VER_BUILD) && !gb_ver_holds(now->build, wanted->build, gb_ver_condition(conditions, GB_VER_BUILD))) ||
	    ((kinds & GB_VER_PLATFORM) &&
	     !gb_ver_holds(now->platform, wanted->platform, gb_ver_condition(conditions, GB_VER_PLATFORM))) ||
	    ((kinds & GB_VER_PRODUCT) &&
	     !gb_ver_holds(now->product, wanted->product, gb_ver_condition(conditions, GB_VER_PRODUCT))))
		return STATUS_REVISION_MISMATCH;
	return STATUS_SUCCESS;
}

/* ---- SIDs of app containers: S-1-15-2-... ---- */

#define GB_SID_HEAD                8U
#define GB_SID_MAX_PARTS           15U
#define GB_AUTHORITY_APP_PACKAGE   15U
#define GB_APP_PACKAGE_BASE        2U
#define GB_APP_CONTAINER_PARTS     8U
#define GB_APP_CONTAINER_KID_PARTS 12U

enum { GB_SID_NO_APP_CONTAINER, GB_SID_CHILD_APP_CONTAINER, GB_SID_PARENT_APP_CONTAINER, GB_SID_BAD_APP_CONTAINER };

static inline u32 gb_app_container_sid_type(const u8 *sid)
{
	static const u8 authority[6] = { 0, 0, 0, 0, 0, GB_AUTHORITY_APP_PACKAGE };
	const u32 *parts = (const u32 *)(sid + GB_SID_HEAD);

	if (memcmp(sid + 2, authority, sizeof(authority)) || sid[1] < 2 || parts[0] != GB_APP_PACKAGE_BASE)
		return GB_SID_NO_APP_CONTAINER;
	return sid[1] == GB_APP_CONTAINER_KID_PARTS ? GB_SID_CHILD_APP_CONTAINER :
	       sid[1] == GB_APP_CONTAINER_PARTS ? GB_SID_PARENT_APP_CONTAINER : GB_SID_BAD_APP_CONTAINER;
}

/* ---- Lists and descriptors in the caller's memory ---- */

#define GB_ACL_HEAD         8U
#define GB_ACL_MIN_REVISION 2U
#define GB_ACL_MAX_REVISION 4U
#define GB_ACE_HEAD         4U

static inline bool gb_sid_is_valid(const u8 *sid)
{
	return sid && sid[0] == 1 && sid[1] <= GB_SID_MAX_PARTS;
}

/* Bytes of the SID at @at of an entry with @size bytes, 0 if it is none */
static inline u32 gb_ace_sid_bytes(const u8 *ace, u32 at, u32 size)
{
	if (at + GB_SID_HEAD > size || !gb_sid_is_valid(ace + at) || at + GB_SID_HEAD + ace[at + 1] * 4U > size)
		return 0;
	return GB_SID_HEAD + ace[at + 1] * 4U;
}

/* What an entry holds behind its four bytes and the rights */
#define GB_ACE_LAST_KNOWN   0x17U
#define GB_ACE_SID          8U
#define GB_ACE_OBJECT_FLAGS 8U /* which of the two GUIDs are there */
#define GB_ACE_OBJECT_GUIDS 12U
#define GB_ACE_GUID_BYTES   16U
#define GB_ACE_CLAIM_BYTES  16U /* without the values */

static inline bool gb_ace_is_valid(const u8 *ace, u32 size)
{
	u32 at, sid;

	if (ace[0] <= GB_ACE_LAST_KNOWN && size % 4)
		return false;
	switch (ace[0]) {
	case 0x00: case 0x01: case 0x02: case 0x03: /* allowed, denied, audit, alarm */
	case 0x09: case 0x0a: case 0x0d: case 0x0e: /* the same with a condition */
	case 0x11: case 0x14: case 0x17: /* integrity label, trust label, and a new one */
		return gb_ace_sid_bytes(ace, GB_ACE_SID, size) != 0;
	case 0x05: case 0x06: case 0x07: case 0x08: /* for a kind of object */
	case 0x0b: case 0x0c: case 0x0f: case 0x10:
		if (size < GB_ACE_OBJECT_GUIDS)
			return false;
		at = GB_ACE_OBJECT_GUIDS + ((ace[GB_ACE_OBJECT_FLAGS] & 1) + (ace[GB_ACE_OBJECT_FLAGS] >> 1 & 1)) * GB_ACE_GUID_BYTES;
		return gb_ace_sid_bytes(ace, at, size) != 0;
	case 0x04: /* for a server and its client: two SIDs */
		sid = gb_ace_sid_bytes(ace, GB_ACE_OBJECT_GUIDS, size);
		return sid && gb_ace_sid_bytes(ace, GB_ACE_OBJECT_GUIDS + sid, size);
	case 0x12: /* an attribute of the object behind the SID: place of the name, type */
		sid = gb_ace_sid_bytes(ace, GB_ACE_SID, size);
		at = GB_ACE_SID + sid;
		return sid && at + GB_ACE_CLAIM_BYTES <= size && *(const u32 *)(ace + at) && *(const u16 *)(ace + at + 4);
	case 0x13: /* a central policy */
		return gb_ace_sid_bytes(ace, GB_ACE_SID, size) > GB_SID_HEAD;
	case 0x15: case 0x16: /* a condition behind the SID that filters */
		sid = gb_ace_sid_bytes(ace, GB_ACE_SID, size);
		return sid && GB_ACE_SID + sid + 4 <= size && !memcmp(ace + GB_ACE_SID + sid, "artx", 4);
	default:
		return true; /* nobody knows what it holds */
	}
}

static inline bool gb_acl_is_valid(const u8 *acl)
{
	u32 size, count, at = GB_ACL_HEAD, i;

	if (!acl || acl[0] < GB_ACL_MIN_REVISION || acl[0] > GB_ACL_MAX_REVISION)
		return false;
	size = *(const u16 *)(acl + 2);
	count = *(const u16 *)(acl + 4);
	if (size < GB_ACL_HEAD)
		return false;
	for (i = 0; i < count; i++) {
		u32 ace;

		if (at + GB_ACE_HEAD > size)
			return false;
		ace = *(const u16 *)(acl + at + 2);
		if (ace < GB_ACE_HEAD || at + ace > size || !gb_ace_is_valid(acl + at, ace))
			return false;
		at += ace;
	}
	return true;
}

#define GB_SD_HAS_DACL      0x0004U
#define GB_SD_HAS_SACL      0x0010U
#define GB_SD_SELF_RELATIVE 0x8000U

/* Owner, group, audit list and access list, in this order: places in the block, or addresses */
static inline const u8 *gb_sd_part(const u8 *sd, u32 which)
{
	u32 place;

	if (!(*(const u16 *)(sd + 2) & GB_SD_SELF_RELATIVE))
		return ((const u8 *const *)(sd + 8))[which];
	place = ((const u32 *)(sd + 4))[which];
	return place ? sd + place : NULL;
}

static inline bool gb_sd_is_valid(const u8 *sd)
{
	const u8 *part;
	u16 control;

	if (!sd || sd[0] != 1)
		return false;
	control = *(const u16 *)(sd + 2);
	part = gb_sd_part(sd, 0);
	if (part && !gb_sid_is_valid(part))
		return false;
	part = gb_sd_part(sd, 1);
	if (part && !gb_sid_is_valid(part))
		return false;
	part = control & GB_SD_HAS_SACL ? gb_sd_part(sd, 2) : NULL;
	if (part && !gb_acl_is_valid(part))
		return false;
	part = control & GB_SD_HAS_DACL ? gb_sd_part(sd, 3) : NULL;
	return !part || gb_acl_is_valid(part);
}

#endif /* _GLASSBONE_NT_FACT_RULES_H */
