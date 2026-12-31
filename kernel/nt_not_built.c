// SPDX-License-Identifier: GPL-2.0-only
/*
 * What drivers can ask for and nothing stands behind yet. A driver that hears "no" does without it or does not start. One that
 * hears "yes" waits for calls that never come, or believes that something is written. The log says once what was asked for.
 *
 * Whoever builds one of these takes it out of the list.
 */
#include <linux/bitops.h>
#include <linux/kernel.h>

#include "nt_not_built.h"

#define NOT_BUILT(X) \
	X(CmRegisterCallback)            /* a driver that watches the registry */ \
	X(CmRegisterCallbackEx) \
	X(CmUnRegisterCallback) \
	X(CmCallbackGetKeyObjectID) \
	X(CmCallbackGetKeyObjectIDEx) \
	X(DbgkWerCaptureLiveKernelDump) \
	X(FsRtlIsExtentDangling)         /* files whose memory is the disk itself */ \
	X(IoGetSymlinkSupportInformation) \
	X(IoVolumeDeviceToGuid) \
	X(IoWMISetNotificationCallback) \
	X(MmRotatePhysicalView) \
	X(PoRequestPowerIrp)             /* the driver's routine would have to be called at the end */ \
	X(PsGetContextThread) \
	X(PsSetContextThread) \
	X(SeGetLinkedToken) \
	X(SeQuerySecurityAttributesTokenAccessInformation) \
	X(SeSetSessionIdTokenWithLinked) \
	X(WmiQueryTraceInformation) \
	X(ZwAlertThread) \
	X(ZwEnumerateBootEntries)        /* they belong to the Linux system */ \
	X(ZwFlushVirtualMemory) \
	X(ZwLockVirtualMemory) \
	X(ZwQueryBootEntryOrder) \
	X(ZwSetSystemTime)               /* Linux keeps the clock */ \
	X(ZwUnlockVirtualMemory)

#define X(name) NO_##name,
enum { NOT_BUILT(X) COUNT };
#undef X

static NTSTATUS refuse(int which, const char *name, const void *caller)
{
	static DECLARE_BITMAP(said, COUNT);

	if (!test_and_set_bit(which, said))
		pr_warn("glassbone: a driver asks for %s, which is not built (%pS)\n", name, caller);
	return STATUS_NOT_SUPPORTED;
}

#define X(name) \
	static NTSTATUS NTAPI no_##name(void) \
	{ \
		return refuse(NO_##name, #name, __builtin_return_address(0)); \
	}
NOT_BUILT(X)
#undef X

#define X(name) { #name, (void *)no_##name },
static const struct nt_export_entry exports[] = { NOT_BUILT(X) };
#undef X

const struct gb_export_table gb_not_built_export_table = GB_EXPORT_TABLE(exports);
