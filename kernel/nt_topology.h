/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Clean-room NT 10.0/11 x64 logical processor topology queries:
 *   - SystemLogicalProcessorInformation (0x49)
 *   - SystemLogicalProcessorInformationEx (0x6B)
 */
#ifndef _GLASSBONE_NT_TOPOLOGY_H
#define _GLASSBONE_NT_TOPOLOGY_H

#include <linux/types.h>
#include "nt_abi.h"

#define GB_SYSINFO_LOGICAL_PROCESSOR_INFO    0x49U
#define GB_SYSINFO_LOGICAL_PROCESSOR_INFO_EX 0x6BU
#define GB_SYSINFO_SUPPORTED_ARCHITECTURES   0xB5U
#define GB_SYSINFO_SUPPORTED_ARCHITECTURES2  0xE6U
#define GB_TOPO_MAX_GROUP_CPUS               64U

/* NT LOGICAL_PROCESSOR_RELATIONSHIP values */
#define GB_REL_PROCESSOR_CORE                0U
#define GB_REL_NUMA_NODE                     1U
#define GB_REL_CACHE                         2U
#define GB_REL_PROCESSOR_PACKAGE             3U
#define GB_REL_GROUP                         4U
#define GB_REL_PROCESSOR_DIE                 5U
#define GB_REL_NUMA_NODE_EX                  6U
#define GB_REL_PROCESSOR_MODULE              7U
#define GB_REL_ALL                           0xFFFFU

#define GB_LTP_PC_SMT                        1U

/* NT PROCESSOR_CACHE_TYPE values */
#define GB_CACHE_UNIFIED                     0U
#define GB_CACHE_INSTRUCTION                 1U
#define GB_CACHE_DATA                        2U
#define GB_CACHE_TRACE                       3U
#define GB_CACHE_FULLY_ASSOCIATIVE           0xFFU

/*
 * Query NT logical processor topology for 0x49 (extended=false) or 0x6B
 * (extended=true). kernel=true is used for kernel driver buffers only.
 */
NTSTATUS gb_topology_query(bool extended,
			   bool kernel,
			   const void *input,
			   u32 input_len,
			   void *output,
			   u32 output_len,
			   u32 *return_len);

/* For drivers: what one processor belongs to, or all of them */
#define GB_TOPO_ALL_CPUS U32_MAX
NTSTATUS gb_topology_of_processor(u32 cpu, u32 relation, void *output, u32 output_len, u32 *return_len);

static inline bool gb_topology_class_ex(u32 info_class)
{
	return info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO_EX ||
	       info_class == GB_SYSINFO_SUPPORTED_ARCHITECTURES ||
	       info_class == GB_SYSINFO_SUPPORTED_ARCHITECTURES2;
}

NTSTATUS gb_topology_query_ex(u32 info_class, bool kernel, const void *input, u32 input_len,
			      void *output, u32 output_len, u32 *return_len);

#endif /* _GLASSBONE_NT_TOPOLOGY_H */
