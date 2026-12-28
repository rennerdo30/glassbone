// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room NT 10.0/11 x64 logical processor topology queries backed by
 * exported Linux topology maps (cpu_sibling_map, cpu_core_map, cpu_to_node)
 * and verified x86-64 CPUID deterministic cache geometry (0x8000001D / 0x04).
 */
#include <linux/bitops.h>
#include <linux/bits.h>
#include <linux/build_bug.h>
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/topology.h>
#include <linux/uaccess.h>
#ifdef CONFIG_X86
#include <linux/log2.h>
#include <linux/overflow.h>
#include <linux/smp.h>
#include <asm/processor.h>
#if __has_include(<asm/cpuid/api.h>)
#include <asm/cpuid/api.h>
#endif
#endif

#include "nt_topology.h"
#include "nt_ob.h"
#include "nt_ps.h"

#define GB_TOPO_MAX_CPU_CACHES 8U
#define GB_TOPO_MAX_SUBLEAVES  32U

/* Public x64 NT 10.0/11 ABI wire structures (verified by static_assert) */
struct gb_group_affinity {
	KAFFINITY Mask;
	USHORT    Group;
	USHORT    Reserved[3];
};

struct gb_lpi_legacy {
	ULONG_PTR ProcessorMask;
	ULONG     Relationship;
	ULONG     _pad0;
	union {
		struct { UCHAR Flags; } ProcessorCore;
		struct { ULONG NodeNumber; } NumaNode;
		struct {
			UCHAR  Level, Associativity;
			USHORT LineSize;
			ULONG  Size, Type;
		} Cache;
		ULONGLONG Reserved[2];
	};
};

struct gb_lpi_ex_proc {
	ULONG                    Relationship, Size;
	UCHAR                    Flags, EfficiencyClass, Reserved[20];
	USHORT                   GroupCount;
	struct gb_group_affinity GroupMask;
};

struct gb_lpi_ex_numa {
	ULONG                    Relationship, Size, NodeNumber;
	UCHAR                    Reserved[18];
	USHORT                   GroupCount;
	struct gb_group_affinity GroupMask;
};

struct gb_lpi_ex_cache {
	ULONG                    Relationship, Size;
	UCHAR                    Level, Associativity;
	USHORT                   LineSize;
	ULONG                    CacheSize, Type;
	UCHAR                    Reserved[18];
	USHORT                   GroupCount;
	struct gb_group_affinity GroupMask;
};

struct gb_lpi_ex_group {
	ULONG     Relationship, Size;
	USHORT    MaximumGroupCount, ActiveGroupCount;
	UCHAR     Reserved0[20], MaximumProcessorCount, ActiveProcessorCount, Reserved1[38];
	KAFFINITY ActiveProcessorMask;
};

static_assert(sizeof(struct gb_group_affinity) == 0x10);
static_assert(sizeof(struct gb_lpi_legacy) == 0x20);
static_assert(offsetof(struct gb_lpi_legacy, Relationship) == 0x08);
static_assert(offsetof(struct gb_lpi_legacy, Cache) == 0x10);
static_assert(offsetof(struct gb_lpi_legacy, Cache.Type) == 0x18);
static_assert(sizeof(struct gb_lpi_ex_proc) == 0x30);
static_assert(offsetof(struct gb_lpi_ex_proc, GroupCount) == 0x1E);
static_assert(offsetof(struct gb_lpi_ex_proc, GroupMask) == 0x20);
static_assert(sizeof(struct gb_lpi_ex_numa) == 0x30);
static_assert(offsetof(struct gb_lpi_ex_numa, NodeNumber) == 0x08);
static_assert(offsetof(struct gb_lpi_ex_numa, GroupCount) == 0x1E);
static_assert(offsetof(struct gb_lpi_ex_numa, GroupMask) == 0x20);
static_assert(sizeof(struct gb_lpi_ex_cache) == 0x38);
static_assert(offsetof(struct gb_lpi_ex_cache, CacheSize) == 0x0C);
static_assert(offsetof(struct gb_lpi_ex_cache, Type) == 0x10);
static_assert(offsetof(struct gb_lpi_ex_cache, GroupCount) == 0x26);
static_assert(offsetof(struct gb_lpi_ex_cache, GroupMask) == 0x28);
static_assert(sizeof(struct gb_lpi_ex_group) == 0x50);
static_assert(offsetof(struct gb_lpi_ex_group, MaximumProcessorCount) == 0x20);
static_assert(offsetof(struct gb_lpi_ex_group, ActiveProcessorMask) == 0x48);

struct gb_topo_cache {
	u64 mask;
	u32 cache_size, type;
	u16 line_size;
	u8  level, associativity;
};

struct gb_topo_snapshot {
	u32 ncpus, max_cpus, core_count, pkg_count, numa_count, cache_count;
	u64 all_mask;
	u32 linux_cpu[GB_TOPO_MAX_GROUP_CPUS];
	u8  cpu_core_idx[GB_TOPO_MAX_GROUP_CPUS];
	u8  cpu_pkg_idx[GB_TOPO_MAX_GROUP_CPUS];
	u32 die_count, module_count;
	u64 die_masks[GB_TOPO_MAX_GROUP_CPUS];
	u64 module_masks[GB_TOPO_MAX_GROUP_CPUS];
	u64 core_masks[GB_TOPO_MAX_GROUP_CPUS];
	u64 pkg_masks[GB_TOPO_MAX_GROUP_CPUS];
	u32 numa_nodes[GB_TOPO_MAX_GROUP_CPUS];
	u64 numa_masks[GB_TOPO_MAX_GROUP_CPUS];
	struct gb_topo_cache *caches;
};

static bool gb_topo_kptr_valid(const void *ptr, size_t len)
{
	uintptr_t addr = (uintptr_t)ptr;
	size_t off;
	u8 probe;

	if (!ptr || len == 0 || addr + len < addr)
		return false;
	if (access_ok((__force const void __user *)ptr, len))
		return false;
	for (off = 0; off < len; off += PAGE_SIZE) {
		if (copy_from_kernel_nofault(&probe, (const u8 *)ptr + off, 1) != 0)
			return false;
		if (off > SIZE_MAX - PAGE_SIZE)
			break;
	}
	return len == 1 ||
	       copy_from_kernel_nofault(&probe, (const u8 *)ptr + len - 1, 1) == 0;
}

static NTSTATUS gb_topo_read_in(bool kernel, const void *src, void *dst, u32 len)
{
	if (kernel) {
		if (!gb_topo_kptr_valid(src, len))
			return STATUS_ACCESS_VIOLATION;
		memcpy(dst, src, len);
		return STATUS_SUCCESS;
	}
	return (!src || copy_from_user(dst, (__force const void __user *)src, len)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_topo_write_ret(bool kernel, u32 *ret_len, u32 val)
{
	if (!ret_len)
		return STATUS_SUCCESS;
	if (kernel) {
		if (!gb_topo_kptr_valid(ret_len, sizeof(*ret_len)))
			return STATUS_ACCESS_VIOLATION;
		*ret_len = val;
		return STATUS_SUCCESS;
	}
	return put_user(val, (__force u32 __user *)ret_len) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

static NTSTATUS gb_topo_complete_mismatch(bool kernel, u32 *ret_len, u32 req)
{
	NTSTATUS st = gb_topo_write_ret(kernel, ret_len, req);

	return NT_SUCCESS(st) ? STATUS_INFO_LENGTH_MISMATCH : st;
}

static NTSTATUS gb_topo_complete_copy(bool kernel, void *dst, u32 dst_len,
				      const void *src, u32 bytes, u32 *ret_len)
{
	if (ret_len && (kernel ? !gb_topo_kptr_valid(ret_len, sizeof(*ret_len)) :
			!access_ok((__force void __user *)ret_len, sizeof(*ret_len))))
		return STATUS_ACCESS_VIOLATION;
	if (bytes == 0) {
		if (dst_len > 0 && (kernel ? !gb_topo_kptr_valid(dst, dst_len) :
		    (!dst || !access_ok((__force void __user *)dst, dst_len))))
			return STATUS_ACCESS_VIOLATION;
		return gb_topo_write_ret(kernel, ret_len, 0);
	}
	if (kernel) {
		if (!gb_topo_kptr_valid(dst, bytes))
			return STATUS_ACCESS_VIOLATION;
		memcpy(dst, src, bytes);
	} else if (!dst || copy_to_user((__force void __user *)dst, src, bytes)) {
		return STATUS_ACCESS_VIOLATION;
	}
	return gb_topo_write_ret(kernel, ret_len, bytes);
}

#ifdef CONFIG_X86
struct gb_cache_entry {
	struct gb_topo_cache c;
	u32 cache_id, max_sharing;
	u8  pkg_idx;
};

struct gb_cpu_cpuid_probe {
	bool ok, has_apic_id;
	u32  apic_id, count;
	struct gb_cache_entry caches[GB_TOPO_MAX_CPU_CACHES];
};

static void gb_topo_cpuid_probe_fn(void *arg)
{
	static const unsigned int x2apic_leaves[2] = { 0x1FU, 0x0BU };
	static const u8 nt_types[4] = {
		0, GB_CACHE_DATA, GB_CACHE_INSTRUCTION, GB_CACHE_UNIFIED
	};
	struct gb_cpu_cpuid_probe *p = arg;
	unsigned int max_leaf = 0, max_ext = 0, eax, ebx, ecx, edx;
	unsigned int cache_leaf = 0;
	bool is_amd, has_topoext = false;
	u32 sub;

	memset(p, 0, sizeof(*p));
	cpuid(0, &max_leaf, &ebx, &ecx, &edx);
	/* "AuthenticAMD" or "HygonGenuine" */
	is_amd = (ebx == 0x68747541U && edx == 0x69746E65U && ecx == 0x444D4163U) ||
		 (ebx == 0x6F677948U && edx == 0x6E65476EU && ecx == 0x656E6975U);

	cpuid(0x80000000U, &max_ext, &ebx, &ecx, &edx);
	if ((max_ext & 0xFFFF0000U) != 0x80000000U)
		max_ext = 0;
	if (max_ext >= 0x80000001U) {
		cpuid(0x80000001U, &eax, &ebx, &ecx, &edx);
		has_topoext = (ecx & BIT(22)) != 0;
	}

	for (sub = 0; sub < ARRAY_SIZE(x2apic_leaves) && !p->has_apic_id; sub++) {
		if (max_leaf >= x2apic_leaves[sub]) {
			cpuid_count(x2apic_leaves[sub], 0, &eax, &ebx, &ecx, &edx);
			if (ebx & 0xFFFFU) {
				p->apic_id = edx;
				p->has_apic_id = true;
			}
		}
	}
	if (!p->has_apic_id && is_amd && has_topoext && max_ext >= 0x8000001EU) {
		cpuid(0x8000001EU, &eax, &ebx, &ecx, &edx);
		p->apic_id = eax;
		p->has_apic_id = true;
	} else if (!p->has_apic_id && max_leaf >= 0x01U) {
		cpuid(0x01U, &eax, &ebx, &ecx, &edx);
		p->apic_id = (ebx >> 24) & 0xFFU;
		p->has_apic_id = true;
	}
	if (!p->has_apic_id)
		return;

	if (is_amd && has_topoext && max_ext >= 0x8000001DU) {
		cpuid_count(0x8000001DU, 0, &eax, &ebx, &ecx, &edx);
		if (eax & 0x1FU)
			cache_leaf = 0x8000001DU;
	}
	if (!cache_leaf && max_leaf >= 0x04U) {
		cpuid_count(0x04U, 0, &eax, &ebx, &ecx, &edx);
		if (eax & 0x1FU)
			cache_leaf = 0x04U;
	}
	if (!cache_leaf) {
		p->ok = true;
		return;
	}

	for (sub = 0; sub < GB_TOPO_MAX_SUBLEAVES; sub++) {
		u32 raw_type, nt_type, level, max_sharing, line_sz, parts, ways;
		u32 shift, dup;
		u64 wpl, total_sz;
		struct gb_cache_entry *dst;

		cpuid_count(cache_leaf, (int)sub, &eax, &ebx, &ecx, &edx);
		raw_type = eax & 0x1FU;
		if (raw_type == 0)
			break;
		if (raw_type > 3U)
			return;
		nt_type = nt_types[raw_type];
		level = (eax >> 5) & 0x7U;
		max_sharing = ((eax >> 14) & 0xFFFU) + 1U;
		line_sz = (ebx & 0xFFFU) + 1U;
		parts = ((ebx >> 12) & 0x3FFU) + 1U;
		ways = ((ebx >> 22) & 0x3FFU) + 1U;
		if (level == 0 || level > 4U ||
		    line_sz < 16U || line_sz > 4096U || !is_power_of_2(line_sz))
			return;

		wpl = (u64)ways * (u64)parts * (u64)line_sz;
		if (check_mul_overflow(wpl, (u64)ecx + 1ULL, &total_sz) ||
		    total_sz < 1024ULL || total_sz > U32_MAX)
			return;

		shift = (max_sharing <= 1U) ? 0U : (u32)fls(max_sharing - 1U);
		if (shift >= 32U || p->count >= GB_TOPO_MAX_CPU_CACHES)
			return;
		for (dup = 0; dup < p->count; dup++) {
			if ((u32)p->caches[dup].c.level == level &&
			    p->caches[dup].c.type == nt_type)
				return;
		}

		dst = &p->caches[p->count++];
		dst->c.level = (u8)level;
		dst->c.associativity = (eax & BIT(9)) ? GB_CACHE_FULLY_ASSOCIATIVE :
			(u8)min_t(u32, ways, GB_CACHE_FULLY_ASSOCIATIVE);
		dst->c.line_size = (u16)line_sz;
		dst->c.cache_size = (u32)total_sz;
		dst->c.type = nt_type;
		dst->max_sharing = max_sharing;
		dst->cache_id = p->apic_id >> shift;
	}
	p->ok = true;
}

static bool gb_cache_before(const struct gb_topo_cache *a,
			    const struct gb_topo_cache *b)
{
	unsigned long fa = __ffs64(a->mask), fb = __ffs64(b->mask);

	if (fa != fb)
		return fa < fb;
	return a->level != b->level ? a->level < b->level : a->type < b->type;
}

/* Caller must hold cpus_read_lock(). Omits unverified caches cleanly. */
static int gb_topo_capture_caches_locked(struct gb_topo_snapshot *snap)
{
	struct gb_cpu_cpuid_probe *probes;
	struct gb_cache_entry *acc = NULL;
	u32 i, j, k, total_raw = 0, acc_count = 0;
	int err = 0;

	if (snap->ncpus == 0 || boot_cpu_data.cpuid_level < 0)
		return 0;

	probes = kcalloc(snap->ncpus, sizeof(*probes), GFP_KERNEL);
	if (!probes)
		return -ENOMEM;

	for (i = 0; i < snap->ncpus; i++) {
		if (smp_call_function_single(snap->linux_cpu[i],
					     gb_topo_cpuid_probe_fn,
					     &probes[i], 1) != 0 ||
		    !probes[i].ok || !probes[i].has_apic_id)
			goto out_free;
		for (j = 0; j < i; j++) {
			if (probes[i].apic_id == probes[j].apic_id)
				goto out_free;
		}
		total_raw += probes[i].count;
	}
	if (total_raw == 0)
		goto out_free;

	acc = kcalloc(total_raw, sizeof(*acc), GFP_KERNEL);
	if (!acc) {
		err = -ENOMEM;
		goto out_free;
	}

	for (i = 0; i < snap->ncpus; i++) {
		for (j = 0; j < probes[i].count; j++) {
			const struct gb_cache_entry *r = &probes[i].caches[j];

			for (k = 0; k < acc_count; k++) {
				if (acc[k].c.level == r->c.level &&
				    acc[k].c.type == r->c.type &&
				    acc[k].cache_id == r->cache_id)
					break;
			}
			if (k < acc_count) {
				if (acc[k].pkg_idx != snap->cpu_pkg_idx[i] ||
				    acc[k].c.line_size != r->c.line_size ||
				    acc[k].c.cache_size != r->c.cache_size ||
				    acc[k].c.associativity != r->c.associativity ||
				    acc[k].max_sharing != r->max_sharing ||
				    (acc[k].c.mask & BIT_ULL(i)))
					goto out_free;
				acc[k].c.mask |= BIT_ULL(i);
			} else {
				acc[acc_count] = *r;
				acc[acc_count].c.mask = BIT_ULL(i);
				acc[acc_count].pkg_idx = snap->cpu_pkg_idx[i];
				acc_count++;
			}
		}
	}

	for (k = 0; k < acc_count; k++) {
		u32 members = hweight64(acc[k].c.mask);
		u64 level_union = 0;

		if (members == 0 || members > acc[k].max_sharing)
			goto out_free;
		if (acc[k].c.level == 1 && acc[k].c.type == GB_CACHE_DATA &&
		    (acc[k].c.mask & ~snap->core_masks[snap->cpu_core_idx[__ffs64(acc[k].c.mask)]]))
			goto out_free;
		for (j = 0; j < acc_count; j++) {
			if (acc[j].c.level == acc[k].c.level &&
			    acc[j].c.type == acc[k].c.type)
				level_union |= acc[j].c.mask;
		}
		if (level_union != snap->all_mask)
			goto out_free;
	}

	snap->caches = kcalloc(acc_count, sizeof(*snap->caches), GFP_KERNEL);
	if (!snap->caches) {
		err = -ENOMEM;
		goto out_free;
	}
	for (k = 0; k < acc_count; k++)
		snap->caches[k] = acc[k].c;
	snap->cache_count = acc_count;

	for (i = 1; i < snap->cache_count; i++) {
		struct gb_topo_cache key = snap->caches[i];

		for (j = i; j > 0 && gb_cache_before(&key, &snap->caches[j - 1]); j--)
			snap->caches[j] = snap->caches[j - 1];
		snap->caches[j] = key;
	}

out_free:
	kfree(acc);
	kfree(probes);
	return err;
}
#else
static int gb_topo_capture_caches_locked(struct gb_topo_snapshot *snap)
{
	return 0;
}
#endif

static u32 gb_topo_partition_locked(const struct gb_topo_snapshot *snap,
				    u32 rel, u64 *masks, u8 *cpu_to_idx)
{
	u64 assigned = 0;
	u32 count = 0, i, j;

	for (i = 0; i < snap->ncpus; i++) {
		const struct cpumask *peers;
		u64 mask;
		u32 idx;

		if (assigned & BIT_ULL(i))
			continue;
		idx = count++;
		mask = BIT_ULL(i);
		if (cpu_to_idx)
			cpu_to_idx[i] = (u8)idx;
		switch (rel) {
		case GB_REL_PROCESSOR_PACKAGE:
			peers = topology_core_cpumask(snap->linux_cpu[i]);
			break;
		case GB_REL_PROCESSOR_DIE:
			peers = topology_die_cpumask(snap->linux_cpu[i]);
			break;
		case GB_REL_PROCESSOR_MODULE:
			/* The Linux cluster map groups cores sharing a hardware
			 * module. Without one, preserve the core's SMT siblings. */
			peers = topology_cluster_cpumask(snap->linux_cpu[i]);
			if (!peers || !cpumask_test_cpu(snap->linux_cpu[i], peers) ||
			    !cpumask_subset(topology_sibling_cpumask(snap->linux_cpu[i]), peers))
				peers = topology_sibling_cpumask(snap->linux_cpu[i]);
			break;
		default:
			peers = topology_sibling_cpumask(snap->linux_cpu[i]);
			break;
		}
		for (j = i + 1; peers && j < snap->ncpus; j++) {
			if (!(assigned & BIT_ULL(j)) &&
			    cpumask_test_cpu(snap->linux_cpu[j], peers)) {
				mask |= BIT_ULL(j);
				if (cpu_to_idx)
					cpu_to_idx[j] = (u8)idx;
			}
		}
		masks[idx] = mask;
		assigned |= mask;
	}
	return count;
}

static int gb_topo_capture(struct gb_topo_snapshot *snap, bool need_caches)
{
	unsigned int cpu;
	u32 i, j;
	int err = 0;

	cpus_read_lock();
	for_each_online_cpu(cpu) {
		if (snap->ncpus >= GB_TOPO_MAX_GROUP_CPUS)
			break;
		snap->linux_cpu[snap->ncpus++] = cpu;
	}
	if (snap->ncpus == 0) {
		cpus_read_unlock();
		return -ENODEV;
	}

	snap->all_mask = (snap->ncpus == GB_TOPO_MAX_GROUP_CPUS) ?
		~0ULL : (BIT_ULL(snap->ncpus) - 1ULL);
	snap->max_cpus = max_t(u32, snap->ncpus,
			       min_t(u32, num_possible_cpus(), GB_TOPO_MAX_GROUP_CPUS));
	snap->core_count = gb_topo_partition_locked(snap, GB_REL_PROCESSOR_CORE,
						    snap->core_masks, snap->cpu_core_idx);
	snap->pkg_count = gb_topo_partition_locked(snap, GB_REL_PROCESSOR_PACKAGE,
						   snap->pkg_masks, snap->cpu_pkg_idx);
	snap->die_count = gb_topo_partition_locked(snap, GB_REL_PROCESSOR_DIE,
						  snap->die_masks, NULL);
	snap->module_count = gb_topo_partition_locked(snap, GB_REL_PROCESSOR_MODULE,
						     snap->module_masks, NULL);

	for (i = 0; i < snap->ncpus; i++) {
		int raw = cpu_to_node(snap->linux_cpu[i]);
		u32 node = raw >= 0 ? (u32)raw : 0U;

		for (j = 0; j < snap->numa_count && snap->numa_nodes[j] != node; j++)
			;
		if (j == snap->numa_count)
			snap->numa_nodes[snap->numa_count++] = node;
		snap->numa_masks[j] |= BIT_ULL(i);
	}
	for (i = 1; i < snap->numa_count; i++) {
		u32 kn = snap->numa_nodes[i];
		u64 km = snap->numa_masks[i];

		for (j = i; j > 0 && snap->numa_nodes[j - 1] > kn; j--) {
			snap->numa_nodes[j] = snap->numa_nodes[j - 1];
			snap->numa_masks[j] = snap->numa_masks[j - 1];
		}
		snap->numa_nodes[j] = kn;
		snap->numa_masks[j] = km;
	}

	if (need_caches)
		err = gb_topo_capture_caches_locked(snap);
	cpus_read_unlock();
	return err;
}

static NTSTATUS gb_topo_emit_legacy(const struct gb_topo_snapshot *snap,
				    bool kernel, void *output, u32 output_len,
				    u32 *return_len)
{
	u32 total = snap->core_count + snap->cache_count +
		    snap->numa_count + snap->pkg_count;
	u32 req = total * (u32)sizeof(struct gb_lpi_legacy), idx = 0, i;
	struct gb_lpi_legacy *recs;
	NTSTATUS st;

	if (output_len < req)
		return gb_topo_complete_mismatch(kernel, return_len, req);
	recs = kvzalloc(req, GFP_KERNEL);
	if (!recs)
		return STATUS_INSUFFICIENT_RESOURCES;

	for (i = 0; i < snap->core_count; i++, idx++) {
		recs[idx].ProcessorMask = (ULONG_PTR)snap->core_masks[i];
		recs[idx].Relationship = GB_REL_PROCESSOR_CORE;
		recs[idx].ProcessorCore.Flags =
			hweight64(snap->core_masks[i]) > 1U ? GB_LTP_PC_SMT : 0;
	}
	for (i = 0; i < snap->cache_count; i++, idx++) {
		recs[idx].ProcessorMask = (ULONG_PTR)snap->caches[i].mask;
		recs[idx].Relationship = GB_REL_CACHE;
		recs[idx].Cache.Level = snap->caches[i].level;
		recs[idx].Cache.Associativity = snap->caches[i].associativity;
		recs[idx].Cache.LineSize = snap->caches[i].line_size;
		recs[idx].Cache.Size = snap->caches[i].cache_size;
		recs[idx].Cache.Type = snap->caches[i].type;
	}
	for (i = 0; i < snap->numa_count; i++, idx++) {
		recs[idx].ProcessorMask = (ULONG_PTR)snap->numa_masks[i];
		recs[idx].Relationship = GB_REL_NUMA_NODE;
		recs[idx].NumaNode.NodeNumber = snap->numa_nodes[i];
	}
	for (i = 0; i < snap->pkg_count; i++, idx++) {
		recs[idx].ProcessorMask = (ULONG_PTR)snap->pkg_masks[i];
		recs[idx].Relationship = GB_REL_PROCESSOR_PACKAGE;
	}

	st = gb_topo_complete_copy(kernel, output, output_len, recs, req, return_len);
	kvfree(recs);
	return st;
}

static u32 gb_emit_ex_proc_list(u8 *buf, u32 off, u32 rel,
				const u64 *masks, u32 count, bool smt)
{
	u32 i;

	for (i = 0; i < count; i++, off += sizeof(struct gb_lpi_ex_proc)) {
		struct gb_lpi_ex_proc *r = (struct gb_lpi_ex_proc *)(buf + off);

		r->Relationship = rel;
		r->Size = sizeof(*r);
		r->Flags = (smt && hweight64(masks[i]) > 1U) ? GB_LTP_PC_SMT : 0;
		r->GroupCount = 1;
		r->GroupMask.Mask = (KAFFINITY)masks[i];
	}
	return off;
}

static NTSTATUS gb_topo_emit_ex(const struct gb_topo_snapshot *snap, u32 rel,
				bool kernel, void *output, u32 output_len,
				u32 *return_len)
{
	bool w_core = (rel == GB_REL_PROCESSOR_CORE || rel == GB_REL_ALL);
	bool w_cache = (rel == GB_REL_CACHE || rel == GB_REL_ALL);
	bool w_numa = rel == GB_REL_NUMA_NODE || rel == GB_REL_NUMA_NODE_EX || rel == GB_REL_ALL;
	/* Build 26300 enumerates modules in RelationAll. Dies are available
	 * via the explicit filter. Both NUMA filters emit RelationNumaNode. */
	bool w_die = rel == GB_REL_PROCESSOR_DIE;
	bool w_module = rel == GB_REL_PROCESSOR_MODULE || rel == GB_REL_ALL;
	bool w_pkg = (rel == GB_REL_PROCESSOR_PACKAGE || rel == GB_REL_ALL);
	bool w_grp = (rel == GB_REL_GROUP || rel == GB_REL_ALL);
	u32 req = (w_core ? snap->core_count * (u32)sizeof(struct gb_lpi_ex_proc) : 0U) +
		  (w_die ? snap->die_count * (u32)sizeof(struct gb_lpi_ex_proc) : 0U) +
		  (w_module ? snap->module_count * (u32)sizeof(struct gb_lpi_ex_proc) : 0U) +
		  (w_cache ? snap->cache_count * (u32)sizeof(struct gb_lpi_ex_cache) : 0U) +
		  (w_numa ? snap->numa_count * (u32)sizeof(struct gb_lpi_ex_numa) : 0U) +
		  (w_pkg ? snap->pkg_count * (u32)sizeof(struct gb_lpi_ex_proc) : 0U) +
		  (w_grp ? (u32)sizeof(struct gb_lpi_ex_group) : 0U);
	u32 off = 0, i;
	u8 *buf;
	NTSTATUS st;

	if (output_len < req)
		return gb_topo_complete_mismatch(kernel, return_len, req);
	if (req == 0)
		return gb_topo_complete_copy(kernel, output, output_len, NULL, 0, return_len);

	buf = kvzalloc(req, GFP_KERNEL);
	if (!buf)
		return STATUS_INSUFFICIENT_RESOURCES;

	if (w_die)
		off = gb_emit_ex_proc_list(buf, off, GB_REL_PROCESSOR_DIE,
					   snap->die_masks, snap->die_count, false);
	if (w_module)
		off = gb_emit_ex_proc_list(buf, off, GB_REL_PROCESSOR_MODULE,
					   snap->module_masks, snap->module_count, false);
	if (w_core)
		off = gb_emit_ex_proc_list(buf, off, GB_REL_PROCESSOR_CORE,
					   snap->core_masks, snap->core_count, true);
	if (w_cache) {
		for (i = 0; i < snap->cache_count; i++, off += sizeof(struct gb_lpi_ex_cache)) {
			struct gb_lpi_ex_cache *r = (struct gb_lpi_ex_cache *)(buf + off);

			r->Relationship = GB_REL_CACHE;
			r->Size = sizeof(*r);
			r->Level = snap->caches[i].level;
			r->Associativity = snap->caches[i].associativity;
			r->LineSize = snap->caches[i].line_size;
			r->CacheSize = snap->caches[i].cache_size;
			r->Type = snap->caches[i].type;
			r->GroupCount = 1;
			r->GroupMask.Mask = (KAFFINITY)snap->caches[i].mask;
		}
	}
	if (w_numa) {
		for (i = 0; i < snap->numa_count; i++, off += sizeof(struct gb_lpi_ex_numa)) {
			struct gb_lpi_ex_numa *r = (struct gb_lpi_ex_numa *)(buf + off);

			r->Relationship = GB_REL_NUMA_NODE;
			r->Size = sizeof(*r);
			r->NodeNumber = snap->numa_nodes[i];
			r->GroupCount = 1;
			r->GroupMask.Mask = (KAFFINITY)snap->numa_masks[i];
		}
	}
	if (w_pkg)
		off = gb_emit_ex_proc_list(buf, off, GB_REL_PROCESSOR_PACKAGE,
					   snap->pkg_masks, snap->pkg_count, false);
	if (w_grp) {
		struct gb_lpi_ex_group *r = (struct gb_lpi_ex_group *)(buf + off);

		r->Relationship = GB_REL_GROUP;
		r->Size = sizeof(*r);
		r->MaximumGroupCount = 1;
		r->ActiveGroupCount = 1;
		r->MaximumProcessorCount = (UCHAR)snap->max_cpus;
		r->ActiveProcessorCount = (UCHAR)snap->ncpus;
		r->ActiveProcessorMask = (KAFFINITY)snap->all_mask;
		off += sizeof(*r);
	}

	st = gb_topo_complete_copy(kernel, output, output_len, buf, off, return_len);
	kvfree(buf);
	return st;
}

static u32 gb_topo_keep(u64 *masks, u32 *ids, u32 count, u64 wanted)
{
	u32 i, kept = 0;

	for (i = 0; i < count; i++) {
		if (!(masks[i] & wanted))
			continue;
		if (ids)
			ids[kept] = ids[i];
		masks[kept++] = masks[i];
	}
	return kept;
}

/* Only what the processor @cpu belongs to. Its group stays whole. */
static void gb_topo_only(struct gb_topo_snapshot *snap, u32 cpu)
{
	const u64 wanted = BIT_ULL(cpu);
	u32 i, kept = 0;

	snap->core_count = gb_topo_keep(snap->core_masks, NULL, snap->core_count, wanted);
	snap->pkg_count = gb_topo_keep(snap->pkg_masks, NULL, snap->pkg_count, wanted);
	snap->die_count = gb_topo_keep(snap->die_masks, NULL, snap->die_count, wanted);
	snap->module_count = gb_topo_keep(snap->module_masks, NULL, snap->module_count, wanted);
	snap->numa_count = gb_topo_keep(snap->numa_masks, snap->numa_nodes, snap->numa_count, wanted);
	for (i = 0; i < snap->cache_count; i++)
		if (snap->caches[i].mask & wanted)
			snap->caches[kept++] = snap->caches[i];
	snap->cache_count = kept;
}

NTSTATUS gb_topology_of_processor(u32 cpu, u32 relation, void *output, u32 output_len, u32 *return_len)
{
	struct gb_topo_snapshot *snap;
	NTSTATUS st;
	int err;

	if (relation > GB_REL_PROCESSOR_MODULE && relation != GB_REL_ALL)
		return STATUS_INVALID_PARAMETER;
	snap = kzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return STATUS_INSUFFICIENT_RESOURCES;
	err = gb_topo_capture(snap, relation == GB_REL_CACHE || relation == GB_REL_ALL);
	if (err) {
		st = err == -ENOMEM ? STATUS_INSUFFICIENT_RESOURCES : STATUS_UNSUCCESSFUL;
	} else if (cpu != GB_TOPO_ALL_CPUS && cpu >= snap->ncpus) {
		st = STATUS_INVALID_PARAMETER;
	} else {
		if (cpu != GB_TOPO_ALL_CPUS)
			gb_topo_only(snap, cpu);
		st = gb_topo_emit_ex(snap, relation, true, output, output_len, return_len);
	}
	kfree(snap->caches);
	kfree(snap);
	return st;
}

NTSTATUS gb_topology_query(bool extended, bool kernel, const void *input,
			   u32 input_len, void *output, u32 output_len,
			   u32 *return_len)
{
	struct gb_topo_snapshot *snap;
	ULONG rel = GB_REL_ALL;
	bool need_caches;
	NTSTATUS st;
	int err;

	if (extended) {
		if (!input || input_len < sizeof(ULONG))
			return STATUS_INVALID_PARAMETER;
		st = gb_topo_read_in(kernel, input, &rel, sizeof(rel));
		if (!NT_SUCCESS(st))
			return st;
		if (rel > GB_REL_PROCESSOR_MODULE && rel != GB_REL_ALL) {
			st = gb_topo_write_ret(kernel, return_len, 0);
			return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
		}
		need_caches = (rel == GB_REL_CACHE || rel == GB_REL_ALL);
	} else {
		if (input_len != 0)
			return STATUS_INVALID_PARAMETER;
		need_caches = true;
	}

	snap = kzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return STATUS_INSUFFICIENT_RESOURCES;

	err = gb_topo_capture(snap, need_caches);
	if (err == -ENOMEM)
		st = STATUS_INSUFFICIENT_RESOURCES;
	else if (err != 0)
		st = STATUS_UNSUCCESSFUL;
	else if (extended)
		st = gb_topo_emit_ex(snap, rel, kernel, output, output_len, return_len);
	else
		st = gb_topo_emit_legacy(snap, kernel, output, output_len, return_len);

	kfree(snap->caches);
	kfree(snap);
	return st;
}

/* The list is system-wide. Only an explicit process handle marks its active
 * architecture. Null input value means no process, not the current process.
 * On x64 the kernel runs AMD64, with I386 as the WoW64 container. */
NTSTATUS gb_topology_query_ex(u32 info_class, bool kernel, const void *input, u32 input_len,
			      void *output, u32 output_len, u32 *return_len)
{
	u32 machines[] = {
		0x8664U | BIT(16) | BIT(17) | BIT(18), /* kernel, user, native */
		0x014cU | BIT(17) | BIT(20),           /* user, WoW64 container */
		0
	};
	HANDLE handle;
	NTSTATUS st;

	if (info_class == GB_SYSINFO_LOGICAL_PROCESSOR_INFO_EX)
		return gb_topology_query(true, kernel, input, input_len,
					 output, output_len, return_len);
	if (!gb_topology_class_ex(info_class))
		return STATUS_INVALID_INFO_CLASS;
	if (!input || input_len != sizeof(handle))
		return STATUS_INVALID_PARAMETER;
	st = gb_topo_read_in(kernel, input, &handle, sizeof(handle));
	if (!NT_SUCCESS(st))
		return st;
	if (handle) {
		PEPROCESS proc;
		PVOID obj = NULL;
		ACCESS_MASK rights = 0;
		bool wow;

		if (handle == (HANDLE)(uintptr_t)U64_MAX) {
			proc = gb_ps_current_process();
			if (!proc)
				return STATUS_INVALID_HANDLE;
		} else {
			if (!kernel && gb_ob_is_out_of_reach(handle))
				return STATUS_INVALID_HANDLE;
			st = gb_ob_reference_by_handle(handle, gb_ps_process_type, &obj, &rights);
			if (!NT_SUCCESS(st))
				return st;
			/* PROCESS_QUERY_INFORMATION also grants limited query. */
			if (!kernel && !(rights & (0x400U | 0x1000U))) {
				gb_ob_dereference(obj);
				return STATUS_ACCESS_DENIED;
			}
			proc = obj;
		}
		wow = READ_ONCE(*(u64 *)gb_ps_field(proc, gb_ps_layout.eprocess_wow64_process)) != 0;
		machines[wow ? 1 : 0] |= BIT(19);
		if (obj)
			gb_ob_dereference(obj);
	}
	if (output_len < sizeof(machines)) {
		st = gb_topo_write_ret(kernel, return_len, sizeof(machines));
		return NT_SUCCESS(st) ? STATUS_BUFFER_TOO_SMALL : st;
	}
	return gb_topo_complete_copy(kernel, output, output_len, machines,
				     sizeof(machines), return_len);
}
