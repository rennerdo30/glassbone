// SPDX-License-Identifier: GPL-2.0-only
/*
 * Identifiers (UUID, GUID): random ones for drivers, and what programs need to make those of version 1, which hold the time.
 *
 * NtAllocateUuids gives a caller a piece of time that nobody else gets. Measured on Windows 11 (samples/small_services): each call
 * gets a millisecond, the first one that of a second ago. Who asks faster than time goes by comes closer to the present, and has to
 * wait there.
 */
#include <linux/ktime.h>
#include <linux/random.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include "nt_exports_internal.h"
#include "nt_services.h"
#include "nt_caller.h"

#define GB_UUID_SEED_BYTES     6
#define GB_UUID_PIECE          10000ULL    /* a millisecond, in 100 ns */
#define GB_UUID_START          10000000ULL /* a second */
#define GB_UUID_NOT_AN_ADDRESS 0x03U       /* in its first byte: a group of network cards, and one that is not from a factory */
#define GB_FILETIME_OF_1970    116444736000000000ULL
#define RPC_NT_UUID_LOCAL_ONLY ((NTSTATUS)0x40020056L)
#define STATUS_RETRY           ((NTSTATUS)0xC000022DL)

static DEFINE_SPINLOCK(gb_uuid_lock);
static u8 gb_uuid_seed[GB_UUID_SEED_BYTES];
static bool gb_uuid_has_seed;
static u32 gb_uuid_sequence;
static u64 gb_uuid_time; /* the end of what was given away */

/* NtAllocateUuids(PULARGE_INTEGER Time, PULONG Range, PULONG Sequence, PUCHAR Seed) */
NTSTATUS gb_svc_NtAllocateUuids(const u64 *a)
{
	const u64 now = ktime_get_real_ns() / 100 + GB_FILETIME_OF_1970;
	u8 seed[GB_UUID_SEED_BYTES];
	u32 sequence;
	u64 time;

	spin_lock(&gb_uuid_lock);
	if (!gb_uuid_sequence)
		gb_uuid_sequence = get_random_u32() | 1U;
	if (!gb_uuid_has_seed) {
		get_random_bytes(gb_uuid_seed, sizeof(gb_uuid_seed));
		gb_uuid_seed[0] &= ~GB_UUID_NOT_AN_ADDRESS;
		gb_uuid_has_seed = true;
	}
	time = max(gb_uuid_time, now - GB_UUID_START);
	if (time > now + GB_UUID_START) { /* the clock was set back */
		gb_uuid_sequence++;
		time = now - GB_UUID_START;
	} else if (time > now) {
		spin_unlock(&gb_uuid_lock);
		return STATUS_RETRY;
	}
	gb_uuid_time = time + GB_UUID_PIECE;
	sequence = gb_uuid_sequence;
	memcpy(seed, gb_uuid_seed, sizeof(seed));
	spin_unlock(&gb_uuid_lock);
	if (put_user(time, (u64 __user *)a[0]) || put_user((u32)GB_UUID_PIECE, (u32 __user *)a[1]) || put_user(sequence, (u32 __user *)a[2]) ||
	    copy_to_user((void __user *)a[3], seed, sizeof(seed)))
		return STATUS_ACCESS_VIOLATION;
	return RPC_NT_UUID_LOCAL_ONLY;
}

/* NtSetUuidSeed(PUCHAR Seed) */
NTSTATUS gb_svc_NtSetUuidSeed(const u64 *a)
{
	u8 seed[GB_UUID_SEED_BYTES];

	if (!a[0])
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(seed, (const void __user *)a[0], sizeof(seed)))
		return STATUS_ACCESS_VIOLATION;
	spin_lock(&gb_uuid_lock);
	memcpy(gb_uuid_seed, seed, sizeof(seed));
	gb_uuid_has_seed = true;
	spin_unlock(&gb_uuid_lock);
	return STATUS_SUCCESS;
}

/* ExUuidCreate: a random one (RFC 4122, version 4) */
NTSTATUS NTAPI gb_ExUuidCreate(PGUID uuid)
{
	if (!uuid)
		return STATUS_INVALID_PARAMETER;
	get_random_bytes(uuid, sizeof(*uuid));
	uuid->Data3 = (USHORT)((uuid->Data3 & 0x0FFFU) | 0x4000U);
	uuid->Data4[0] = (UCHAR)((uuid->Data4[0] & 0x3FU) | 0x80U);
	return STATUS_SUCCESS;
}
