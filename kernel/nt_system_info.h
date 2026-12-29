/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room NT 10.0/11 x64 system information queries backed by real Linux
 * kernel capabilities and accounting (SystemBasicInformation,
 * SystemProcessorInformation, SystemPerformanceInformation, and
 * SystemProcessorPerformanceInformation).
 */
#ifndef _GLASSBONE_NT_SYSTEM_INFO_H
#define _GLASSBONE_NT_SYSTEM_INFO_H

#include <linux/types.h>
#include "nt_abi.h"

/* SYSTEM_INFORMATION_CLASS values owned by nt_system_info.c */
#define GB_SYSINFO_BASIC                 0U
#define GB_SYSINFO_PROCESSOR             1U
#define GB_SYSINFO_PERFORMANCE           2U
#define GB_SYSINFO_TIME_OF_DAY           3U
#define GB_SYSINFO_DEVICES               7U
#define GB_SYSINFO_MODULES               11U
#define GB_SYSINFO_MODULES_EX            77U
#define GB_SYSINFO_TIME_ADJUSTMENT       28U
#define GB_SYSINFO_PROCESSOR_PERFORMANCE 8U
#define GB_SYSINFO_PRIORITY_SEPARATION   0x27U
#define GB_SYSINFO_TIME_ZONE             0x2cU
#define GB_SYSINFO_TIME_SLIP_NOTIFICATION 0x2eU
#define GB_SYSINFO_EMULATION_BASIC       0x3eU
#define GB_SYSINFO_EMULATION_PROCESSOR   0x3fU
#define GB_SYSINFO_DYNAMIC_TIME_ZONE     0x66U
#define GB_SYSINFO_CODEINTEGRITY_POLICY      0xa4U
#define GB_SYSINFO_ALLOWED_CPU_SETS          0xa8U
#define GB_SYSINFO_CPU_SET                   0xafU
#define GB_SYSINFO_MEMORY_USAGE              0xb6U
#define GB_SYSINFO_WORKLOAD_ALLOWED_CPU_SETS 0xccU
#define GB_SYSINFO_PROCESSOR_FEATURES_BITMAP 0xfaU

/* NT group-0 logical processor ceiling for KAFFINITY / CCHAR NumberOfProcessors */
#define GB_SYSINFO_MAX_GROUP_CPUS        64U

/* NT PROCESSOR_ARCHITECTURE_* constants */
#define GB_PROC_ARCH_INTEL               0U
#define GB_PROC_ARCH_AMD64               9U
#define GB_PROC_ARCH_ARM64               12U
#define GB_PROC_ARCH_UNKNOWN             0xFFFFU

/* Versioned SYSTEM_PERFORMANCE_INFORMATION sizes (identical on x86 and x64) */
#define GB_SYSINFO_PERF_SIZE_V1          0x138U /* NT 3.10 - 6.0 (312 bytes) */
#define GB_SYSINFO_PERF_SIZE_V2          0x148U /* Win 7 / 6.1   (328 bytes) */
#define GB_SYSINFO_PERF_SIZE_V3          0x158U /* Win 8+ / 6.2+ (344 bytes) */

/*
 * Clean-room x64 SYSTEM_BASIC_INFORMATION (0x40 = 64 bytes).
 * Public layout verified against NT 10.0/11 x64 ABI.
 */
struct gb_sysinfo_basic {
	ULONG     Reserved;                     /* 0x00 */
	ULONG     TimerResolution;              /* 0x04: 100ns units */
	ULONG     PageSize;                     /* 0x08 */
	ULONG     NumberOfPhysicalPages;        /* 0x0C */
	ULONG     LowestPhysicalPageNumber;     /* 0x10 */
	ULONG     HighestPhysicalPageNumber;    /* 0x14 */
	ULONG     AllocationGranularity;        /* 0x18 */
	ULONG     _pad0;                        /* 0x1C */
	ULONG_PTR MinimumUserModeAddress;       /* 0x20 */
	ULONG_PTR MaximumUserModeAddress;       /* 0x28 */
	KAFFINITY ActiveProcessorsAffinityMask; /* 0x30 */
	CCHAR     NumberOfProcessors;           /* 0x38 */
	UCHAR     _pad1[7];                     /* 0x39 */
};

/*
 * Clean-room x64 SYSTEM_PROCESSOR_INFORMATION (0x0C = 12 bytes).
 */
struct gb_sysinfo_processor {
	USHORT ProcessorArchitecture; /* 0x00 */
	USHORT ProcessorLevel;        /* 0x02 */
	USHORT ProcessorRevision;     /* 0x04 */
	USHORT MaximumProcessors;     /* 0x06 */
	ULONG  ProcessorFeatureBits;  /* 0x08 */
};

/*
 * Clean-room x64 SYSTEM_PERFORMANCE_INFORMATION (0x158 = 344 bytes on Win 8+/10/11).
 * Fields not tracked or not exported by the host Linux kernel remain zero.
 */
struct gb_sysinfo_performance {
	LARGE_INTEGER IdleProcessTime;             /* 0x000 */
	LARGE_INTEGER IoReadTransferCount;         /* 0x008 */
	LARGE_INTEGER IoWriteTransferCount;        /* 0x010 */
	LARGE_INTEGER IoOtherTransferCount;        /* 0x018 */
	ULONG         IoReadOperationCount;        /* 0x020 */
	ULONG         IoWriteOperationCount;       /* 0x024 */
	ULONG         IoOtherOperationCount;       /* 0x028 */
	ULONG         AvailablePages;              /* 0x02C */
	ULONG         CommittedPages;              /* 0x030 */
	ULONG         CommitLimit;                 /* 0x034 */
	ULONG         PeakCommitment;              /* 0x038 */
	ULONG         PageFaultCount;              /* 0x03C */
	ULONG         CopyOnWriteCount;            /* 0x040 */
	ULONG         TransitionCount;             /* 0x044 */
	ULONG         CacheTransitionCount;        /* 0x048 */
	ULONG         DemandZeroCount;             /* 0x04C */
	ULONG         PageReadCount;               /* 0x050 */
	ULONG         PageReadIoCount;             /* 0x054 */
	ULONG         CacheReadCount;              /* 0x058 */
	ULONG         CacheIoCount;                /* 0x05C */
	ULONG         DirtyPagesWriteCount;        /* 0x060 */
	ULONG         DirtyWriteIoCount;           /* 0x064 */
	ULONG         MappedPagesWriteCount;       /* 0x068 */
	ULONG         MappedWriteIoCount;          /* 0x06C */
	ULONG         PagedPoolPages;              /* 0x070 */
	ULONG         NonPagedPoolPages;           /* 0x074 */
	ULONG         PagedPoolAllocs;             /* 0x078 */
	ULONG         PagedPoolFrees;              /* 0x07C */
	ULONG         NonPagedPoolAllocs;          /* 0x080 */
	ULONG         NonPagedPoolFrees;           /* 0x084 */
	ULONG         FreeSystemPtes;              /* 0x088 */
	ULONG         ResidentSystemCodePage;      /* 0x08C */
	ULONG         TotalSystemDriverPages;      /* 0x090 */
	ULONG         TotalSystemCodePages;        /* 0x094 */
	ULONG         NonPagedPoolLookasideHits;   /* 0x098 */
	ULONG         PagedPoolLookasideHits;      /* 0x09C */
	ULONG         AvailablePagedPoolPages;     /* 0x0A0 */
	ULONG         ResidentSystemCachePage;     /* 0x0A4 */
	ULONG         ResidentPagedPoolPage;       /* 0x0A8 */
	ULONG         ResidentSystemDriverPage;    /* 0x0AC */
	ULONG         CcFastReadNoWait;            /* 0x0B0 */
	ULONG         CcFastReadWait;              /* 0x0B4 */
	ULONG         CcFastReadResourceMiss;      /* 0x0B8 */
	ULONG         CcFastReadNotPossible;       /* 0x0BC */
	ULONG         CcFastMdlReadNoWait;         /* 0x0C0 */
	ULONG         CcFastMdlReadWait;           /* 0x0C4 */
	ULONG         CcFastMdlReadResourceMiss;   /* 0x0C8 */
	ULONG         CcFastMdlReadNotPossible;    /* 0x0CC */
	ULONG         CcMapDataNoWait;             /* 0x0D0 */
	ULONG         CcMapDataWait;               /* 0x0D4 */
	ULONG         CcMapDataNoWaitMiss;         /* 0x0D8 */
	ULONG         CcMapDataWaitMiss;           /* 0x0DC */
	ULONG         CcPinMappedDataCount;        /* 0x0E0 */
	ULONG         CcPinReadNoWait;             /* 0x0E4 */
	ULONG         CcPinReadWait;               /* 0x0E8 */
	ULONG         CcPinReadNoWaitMiss;         /* 0x0EC */
	ULONG         CcPinReadWaitMiss;           /* 0x0F0 */
	ULONG         CcCopyReadNoWait;            /* 0x0F4 */
	ULONG         CcCopyReadWait;              /* 0x0F8 */
	ULONG         CcCopyReadNoWaitMiss;        /* 0x0FC */
	ULONG         CcCopyReadWaitMiss;          /* 0x100 */
	ULONG         CcMdlReadNoWait;             /* 0x104 */
	ULONG         CcMdlReadWait;               /* 0x108 */
	ULONG         CcMdlReadNoWaitMiss;         /* 0x10C */
	ULONG         CcMdlReadWaitMiss;           /* 0x110 */
	ULONG         CcReadAheadIos;              /* 0x114 */
	ULONG         CcLazyWriteIos;              /* 0x118 */
	ULONG         CcLazyWritePages;            /* 0x11C */
	ULONG         CcDataFlushes;               /* 0x120 */
	ULONG         CcDataPages;                 /* 0x124 */
	ULONG         ContextSwitches;             /* 0x128 */
	ULONG         FirstLevelTbFills;           /* 0x12C */
	ULONG         SecondLevelTbFills;          /* 0x130 */
	ULONG         SystemCalls;                 /* 0x134 */
	ULONGLONG     CcTotalDirtyPages;           /* 0x138 (Win 7+) */
	ULONGLONG     CcDirtyPageThreshold;        /* 0x140 (Win 7+) */
	LONGLONG      ResidentAvailablePages;      /* 0x148 (Win 8+) */
	ULONGLONG     SharedCommittedPages;        /* 0x150 (Win 8+) */
};

/*
 * Clean-room x64 SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION (0x30 = 48 bytes).
 * Per NT ABI, KernelTime includes IdleTime, DpcTime, and InterruptTime.
 */
struct gb_sysinfo_processor_performance {
	LARGE_INTEGER IdleTime;       /* 0x00 */
	LARGE_INTEGER KernelTime;     /* 0x08 */
	LARGE_INTEGER UserTime;       /* 0x10 */
	LARGE_INTEGER DpcTime;        /* 0x18 */
	LARGE_INTEGER InterruptTime;  /* 0x20 */
	ULONG         InterruptCount; /* 0x28 */
	ULONG         _pad0;          /* 0x2C */
};

/*
 * Clean-room x64 SYSTEM_CPU_SET_INFORMATION (0x20 = 32 bytes).
 * Public layout verified against GetSystemCpuSetInformation / NT 10.0/11 x64 ABI.
 */
struct gb_sysinfo_cpu_set {
	ULONG     Size;                  /* 0x00: 32 */
	ULONG     Type;                  /* 0x04: 0 (CpuSetInformation) */
	ULONG     Id;                    /* 0x08: 0x100 + logical index */
	USHORT    Group;                 /* 0x0C: 0 */
	UCHAR     LogicalProcessorIndex; /* 0x0E */
	UCHAR     CoreIndex;             /* 0x0F */
	UCHAR     LastLevelCacheIndex;   /* 0x10 */
	UCHAR     NumaNodeIndex;         /* 0x11 */
	UCHAR     EfficiencyClass;       /* 0x12 */
	UCHAR     AllFlags;              /* 0x13 */
	UCHAR     SchedulingClass;       /* 0x14 */
	UCHAR     Reserved[3];           /* 0x15 */
	ULONGLONG AllocationTag;         /* 0x18 */
};

/* SystemBootEnvironmentInformation */
struct gb_boot_environment {
	u8 boot_id[16];
	u32 firmware;
	u32 reserved;
	u64 flags;
};
/* nt_bootcfg.c */
void gb_sysinfo_init(void);

/* nt_time_slip.c: the event at @address is set when the clock has jumped */
NTSTATUS gb_time_slip_notify(u64 address, u32 length);
int  gb_time_slip_init(void);
void gb_time_slip_exit(void);
void gb_boot_environment(struct gb_boot_environment *out);

/* Returns true iff info_class is implemented by this module. */
bool gb_sysinfo_handles_class(u32 info_class);
bool gb_sysinfo_handles_set_class(u32 info_class);

/* Group-0 online processor affinity mask and count (1..64). */
u64 gb_sysinfo_online_cpu_mask(u32 *out_count);

/* In bytes */
struct gb_sysinfo_memory {
	u64 total, available, resident_available, committed, shared, limit, peak;
};
void gb_sysinfo_memory_snapshot(struct gb_sysinfo_memory *out);

/* How long each processor had nothing to do, in units of 100 ns. The number of processors */
u32 gb_sysinfo_idle_times(u64 *out, u32 room);

/* Direct in-kernel snapshot helpers (no user/driver copyout). */
void gb_sysinfo_snapshot_basic(struct gb_sysinfo_basic *out);
void gb_sysinfo_snapshot_processor(struct gb_sysinfo_processor *out);
void gb_sysinfo_snapshot_performance(struct gb_sysinfo_performance *out);
u32  gb_sysinfo_snapshot_processor_performance(
	struct gb_sysinfo_processor_performance *out,
	u32 max_entries,
	u32 *total_cpus);

/*
 * User-mode system service dispatcher (GLASSBONE_IOC_SERVICE_CALL /
 * NtQuerySystemInformation):
 *   a[0] = SystemInformationClass (ULONG)
 *   a[1] = SystemInformation (void __user *)
 *   a[2] = SystemInformationLength (ULONG)
 *   a[3] = ReturnLength (ULONG __user *, optional)
 */
NTSTATUS gb_svc_NtQuerySystemInformation(const u64 *a);
NTSTATUS gb_svc_NtQuerySystemInformationEx(const u64 *a);
NTSTATUS gb_sysinfo_query_user(const u64 *a);
NTSTATUS gb_sysinfo_query_cpu_set_ex(const u64 *a);
NTSTATUS gb_sysinfo_set_user(const u64 *a);
u32 gb_nt_current_processor(void);
NTSTATUS gb_svc_NtGetCurrentProcessorNumber(const u64 *a);
NTSTATUS gb_svc_NtGetCurrentProcessorNumberEx(const u64 *a);
NTSTATUS gb_svc_NtQuerySystemTime(const u64 *a);

/*
 * Sibling kernel/driver copyout API for ZwQuerySystemInformation.
 * Validates kernel buffer/return pointers before writing.
 */
NTSTATUS gb_sysinfo_query_kernel(ULONG info_class,
				 PVOID buf,
				 ULONG len,
				 PULONG ret_len);

#endif /* _GLASSBONE_NT_SYSTEM_INFO_H */
