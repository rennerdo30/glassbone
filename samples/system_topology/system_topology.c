// SPDX-License-Identifier: GPL-2.0-only
/*
 * Direct Linux test fixture for NT logical processor topology queries:
 *   - NtQuerySystemInformation   class 0x49 (SystemLogicalProcessorInformation)
 *   - NtQuerySystemInformationEx class 0x6B (SystemLogicalProcessorInformationEx)
 *
 * Validates ABI layouts, bounds/copyout safety, invalid filters, cross-class
 * coherence (0x49 vs 0x6B filters vs RelationAll), repeated-call determinism,
 * and live Linux guest sysfs topology where available.
 *
 * Build: cc -O2 -Wall -Wextra -I../../include -o system_topology system_topology.c
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "glassbone_uapi.h"

#define STATUS_SUCCESS              ((int32_t)0x00000000)
#define STATUS_INFO_LENGTH_MISMATCH ((int32_t)0xC0000004)
#define STATUS_ACCESS_VIOLATION     ((int32_t)0xC0000005)
#define STATUS_UNSUCCESSFUL         ((int32_t)0xC0000001)
#define STATUS_BUFFER_TOO_SMALL     ((int32_t)0xC0000023)
#define STATUS_INVALID_PARAMETER    ((int32_t)0xC000000D)

#define CLS_LPI                     0x49U
#define CLS_LPI_EX                  0x6BU

#define REL_CORE                    0U
#define REL_NUMA                    1U
#define REL_CACHE                   2U
#define REL_PACKAGE                 3U
#define REL_GROUP                   4U
#define REL_DIE                     5U
#define REL_NUMA_EX                 6U
#define REL_MODULE                  7U
#define REL_ALL                     0xFFFFU

#define LTP_PC_SMT                  1U
#define MAX_GROUP_CPUS              64U
#define MAX_CACHES                  512U
#define CANARY_BYTE                 0xA5U
#define PTR(x)                      ((uint64_t)(uintptr_t)(x))

/* Independent x64 NT ABI layout checks */
struct abi_lpi_legacy {
	uint64_t mask;
	uint32_t rel;
	uint32_t pad0;
	uint8_t  payload[16];
};
_Static_assert(sizeof(struct abi_lpi_legacy) == 0x20, "LPI legacy size");

struct abi_lpi_ex_hdr {
	uint32_t rel;
	uint32_t size;
};
_Static_assert(sizeof(struct abi_lpi_ex_hdr) == 0x08, "LPI EX hdr size");

struct decoded_cache {
	uint64_t mask;
	uint32_t size;
	uint32_t type;
	uint16_t line_size;
	uint8_t  level;
	uint8_t  assoc;
};

struct decoded_topo {
	uint64_t module_mask, die_mask;
	uint32_t module_count, die_count;
	uint32_t core_count;
	uint64_t core_masks[MAX_GROUP_CPUS];
	uint8_t  core_flags[MAX_GROUP_CPUS];

	uint32_t numa_count;
	uint32_t numa_nodes[MAX_GROUP_CPUS];
	uint64_t numa_masks[MAX_GROUP_CPUS];

	uint32_t pkg_count;
	uint64_t pkg_masks[MAX_GROUP_CPUS];

	uint32_t cache_count;
	struct decoded_cache caches[MAX_CACHES];

	uint32_t group_count;
	uint16_t max_groups;
	uint16_t active_groups;
	uint8_t  max_procs;
	uint8_t  active_procs;
	uint64_t group_mask;
};

struct guest_truth {
	int      has_sysfs_topo;
	int      has_sysfs_numa;
	uint32_t ncpus;
	uint32_t max_cpus;
	uint64_t all_mask;
	uint32_t linux_cpu[MAX_GROUP_CPUS];
	uint32_t core_count;
	uint64_t core_masks[MAX_GROUP_CPUS];
	uint32_t pkg_count;
	uint64_t pkg_masks[MAX_GROUP_CPUS];
	uint32_t numa_count;
	uint32_t numa_nodes[MAX_GROUP_CPUS];
	uint64_t numa_masks[MAX_GROUP_CPUS];
};

static int g_fd = -1;
static int32_t g_svc_qsi = -1;
static int32_t g_svc_qsi_ex = -1;
static int g_pass;
static int g_fail;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		g_fail++; \
	} \
} while (0)

static uint64_t bit_u64(uint32_t n)
{
	return 1ULL<<(n);
}

static int32_t svc_lookup(const char *name)
{
	struct gb_service_lookup req;

	memset(&req, 0, sizeof(req));
	snprintf(req.name, sizeof(req.name), "%s", name);
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_LOOKUP, &req) < 0)
		return -1;
	return req.service;
}

static int32_t qsi_raw(uint32_t cls, uint64_t buf_ptr, uint32_t len, uint64_t ret_ptr)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc_qsi;
	req.args[0] = cls;
	req.args[1] = buf_ptr;
	req.args[2] = len;
	req.args[3] = ret_ptr;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int32_t qsi_ex_raw(uint32_t cls, uint64_t in_ptr, uint32_t in_len,
			  uint64_t out_ptr, uint32_t out_len, uint64_t ret_ptr)
{
	struct gb_service_call req;

	memset(&req, 0, sizeof(req));
	req.service = (uint32_t)g_svc_qsi_ex;
	req.args[0] = cls;
	req.args[1] = in_ptr;
	req.args[2] = in_len;
	req.args[3] = out_ptr;
	req.args[4] = out_len;
	req.args[5] = ret_ptr;
	if (ioctl(g_fd, GLASSBONE_IOC_SERVICE_CALL, &req) < 0)
		return (int32_t)0xC0000001;
	return req.nt_status;
}

static int is_all_byte(const uint8_t *p, size_t n, uint8_t val)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i] != val)
			return 0;
	}
	return 1;
}

static uint16_t rd_u16(const uint8_t *p, size_t off)
{
	uint16_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

static uint32_t rd_u32(const uint8_t *p, size_t off)
{
	uint32_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

static uint64_t rd_u64(const uint8_t *p, size_t off)
{
	uint64_t v;

	memcpy(&v, p + off, sizeof(v));
	return v;
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
	FILE *f = fopen(path, "r");
	size_t n;

	if (!f)
		return 0;
	n = fread(buf, 1, cap - 1, f);
	fclose(f);
	buf[n] = '\0';
	return n > 0;
}

/* Parse Linux cpulist format ("0-3,6,8-9") into ascending list up to cap. */
static uint32_t parse_id_list(const char *s, uint32_t *out, uint32_t cap)
{
	uint32_t count = 0;
	const char *p = s;

	while (*p && count < cap) {
		char *end = NULL;
		unsigned long a, b;

		while (*p == ' ' || *p == ',' || *p == '\n' || *p == '\r')
			p++;
		if (!*p)
			break;
		a = strtoul(p, &end, 10);
		if (end == p)
			break;
		p = end;
		b = a;
		if (*p == '-') {
			p++;
			b = strtoul(p, &end, 10);
			if (end == p)
				break;
			p = end;
		}
		for (unsigned long v = a; v <= b && count < cap; v++)
			out[count++] = (uint32_t)v;
	}
	return count;
}

static int find_guest_cpu_idx(const struct guest_truth *gt, uint32_t linux_cpu)
{
	for (uint32_t i = 0; i < gt->ncpus; i++) {
		if (gt->linux_cpu[i] == linux_cpu)
			return (int)i;
	}
	return -1;
}

static uint64_t cpulist_to_dense_mask(const struct guest_truth *gt, const char *list)
{
	uint32_t ids[1024];
	uint32_t n = parse_id_list(list, ids, 1024);
	uint64_t mask = 0;

	for (uint32_t i = 0; i < n; i++) {
		int idx = find_guest_cpu_idx(gt, ids[i]);

		if (idx >= 0)
			mask |= bit_u64((uint32_t)idx);
	}
	return mask;
}

static void add_unique_mask(uint64_t *arr, uint32_t *count, uint64_t mask)
{
	if (mask == 0)
		return;
	for (uint32_t i = 0; i < *count; i++) {
		if (arr[i] == mask)
			return;
	}
	if (*count < MAX_GROUP_CPUS)
		arr[(*count)++] = mask;
}

static void gather_guest_truth(struct guest_truth *gt)
{
	char buf[1024];
	long nconf;

	memset(gt, 0, sizeof(*gt));
	if (read_text_file("/sys/devices/system/cpu/online", buf, sizeof(buf))) {
		gt->ncpus = parse_id_list(buf, gt->linux_cpu, MAX_GROUP_CPUS);
	} else {
		long onln = sysconf(_SC_NPROCESSORS_ONLN);

		gt->ncpus = (onln > 0) ?
			(uint32_t)(onln > (long)MAX_GROUP_CPUS ? (long)MAX_GROUP_CPUS : onln) : 1U;
		for (uint32_t i = 0; i < gt->ncpus; i++)
			gt->linux_cpu[i] = i;
	}
	gt->all_mask = (gt->ncpus == MAX_GROUP_CPUS) ? ~0ULL : (bit_u64(gt->ncpus) - 1ULL);

	if (read_text_file("/sys/devices/system/cpu/possible", buf, sizeof(buf))) {
		uint32_t tmp[1024];
		uint32_t nposs = parse_id_list(buf, tmp, 1024);

		gt->max_cpus = nposs > MAX_GROUP_CPUS ? MAX_GROUP_CPUS : nposs;
	} else {
		nconf = sysconf(_SC_NPROCESSORS_CONF);
		gt->max_cpus = (nconf > 0) ?
			(uint32_t)(nconf > (long)MAX_GROUP_CPUS ? (long)MAX_GROUP_CPUS : nconf) :
			gt->ncpus;
	}
	if (gt->max_cpus < gt->ncpus)
		gt->max_cpus = gt->ncpus;

	/* Read per-CPU core and package sibling lists from sysfs */
	gt->has_sysfs_topo = 1;
	for (uint32_t i = 0; i < gt->ncpus; i++) {
		char path[160];
		uint64_t m;

		snprintf(path, sizeof(path),
			 "/sys/devices/system/cpu/cpu%u/topology/core_cpus_list",
			 gt->linux_cpu[i]);
		if (!read_text_file(path, buf, sizeof(buf))) {
			snprintf(path, sizeof(path),
				 "/sys/devices/system/cpu/cpu%u/topology/thread_siblings_list",
				 gt->linux_cpu[i]);
			if (!read_text_file(path, buf, sizeof(buf))) {
				gt->has_sysfs_topo = 0;
				break;
			}
		}
		m = cpulist_to_dense_mask(gt, buf);
		add_unique_mask(gt->core_masks, &gt->core_count, m);

		snprintf(path, sizeof(path),
			 "/sys/devices/system/cpu/cpu%u/topology/package_cpus_list",
			 gt->linux_cpu[i]);
		if (!read_text_file(path, buf, sizeof(buf))) {
			snprintf(path, sizeof(path),
				 "/sys/devices/system/cpu/cpu%u/topology/core_siblings_list",
				 gt->linux_cpu[i]);
			if (!read_text_file(path, buf, sizeof(buf))) {
				gt->has_sysfs_topo = 0;
				break;
			}
		}
		m = cpulist_to_dense_mask(gt, buf);
		add_unique_mask(gt->pkg_masks, &gt->pkg_count, m);
	}

	/* Read NUMA node CPU lists from sysfs if present */
	if (read_text_file("/sys/devices/system/node/online", buf, sizeof(buf))) {
		uint32_t nodes[256];
		uint32_t nn = parse_id_list(buf, nodes, 256);

		gt->has_sysfs_numa = 1;
		for (uint32_t i = 0; i < nn && gt->numa_count < MAX_GROUP_CPUS; i++) {
			char path[160];
			uint64_t m;

			snprintf(path, sizeof(path),
				 "/sys/devices/system/node/node%u/cpulist", nodes[i]);
			if (!read_text_file(path, buf, sizeof(buf))) {
				gt->has_sysfs_numa = 0;
				break;
			}
			m = cpulist_to_dense_mask(gt, buf);
			if (m != 0) {
				gt->numa_nodes[gt->numa_count] = nodes[i];
				gt->numa_masks[gt->numa_count] = m;
				gt->numa_count++;
			}
		}
	}
}

static int mask_sets_equal(const uint64_t *a, uint32_t na,
			   const uint64_t *b, uint32_t nb)
{
	if (na != nb)
		return 0;
	for (uint32_t i = 0; i < na; i++) {
		int found = 0;

		for (uint32_t j = 0; j < nb; j++) {
			if (a[i] == b[j]) {
				found = 1;
				break;
			}
		}
		if (!found)
			return 0;
	}
	return 1;
}

static void check_partition(const uint64_t *masks, uint32_t count,
			    uint64_t expected_all, const char *label)
{
	uint64_t acc = 0;
	int ok = (count > 0);

	for (uint32_t i = 0; i < count; i++) {
		if (masks[i] == 0 || (acc & masks[i]) != 0)
			ok = 0;
		acc |= masks[i];
	}
	CHECK(ok && acc == expected_all, label);
}

static void check_caches(const struct decoded_topo *t, uint64_t all_mask,
			 const char *prefix)
{
	char msg[160];

	for (uint32_t i = 0; i < t->cache_count; i++) {
		const struct decoded_cache *c = &t->caches[i];
		uint64_t lvl_union = 0;
		int disjoint = 1, in_pkg = 0;

		snprintf(msg, sizeof(msg), "%s: cache[%u] valid geometry", prefix, i);
		CHECK(c->mask != 0 && (c->mask & ~all_mask) == 0 &&
		      c->level >= 1 && c->level <= 4 && c->type <= 2U &&
		      c->assoc > 0 && c->line_size >= 16 &&
		      (c->line_size & (c->line_size - 1)) == 0 &&
		      c->size >= 1024U, msg);

		for (uint32_t j = 0; j < t->cache_count; j++) {
			if (t->caches[j].level == c->level && t->caches[j].type == c->type) {
				if (lvl_union & t->caches[j].mask)
					disjoint = 0;
				lvl_union |= t->caches[j].mask;
			}
		}
		snprintf(msg, sizeof(msg), "%s: cache[%u] level/type disjoint & covers all_mask",
			 prefix, i);
		CHECK(disjoint && lvl_union == all_mask, msg);

		for (uint32_t p = 0; p < t->pkg_count; p++) {
			if ((c->mask & ~t->pkg_masks[p]) == 0)
				in_pkg = 1;
		}
		if (t->pkg_count > 0) {
			snprintf(msg, sizeof(msg), "%s: cache[%u] contained in single package",
				 prefix, i);
			CHECK(in_pkg, msg);
		}
		if (c->level == 1 && c->type == 2U && t->core_count > 0) {
			int in_core = 0;

			for (uint32_t k = 0; k < t->core_count; k++) {
				if ((c->mask & ~t->core_masks[k]) == 0)
					in_core = 1;
			}
			snprintf(msg, sizeof(msg), "%s: L1D cache[%u] contained in single core",
				 prefix, i);
			CHECK(in_core, msg);
		}
	}
}

static void decode_legacy(const uint8_t *buf, uint32_t bytes,
			  struct decoded_topo *out)
{
	uint32_t n = bytes / 0x20U;

	memset(out, 0, sizeof(*out));
	CHECK((bytes % 0x20U) == 0 && n > 0, "0x49: output size is non-zero multiple of 0x20");

	for (uint32_t i = 0; i < n; i++) {
		const uint8_t *r = buf + i * 0x20U;
		uint64_t mask = rd_u64(r, 0x00);
		uint32_t rel = rd_u32(r, 0x08);
		uint32_t pad0 = rd_u32(r, 0x0C);

		CHECK(pad0 == 0, "0x49: _pad0 is zero");
		CHECK(rel <= REL_PACKAGE, "0x49: Relationship in {0,1,2,3} (no RelationGroup)");
		if (rel == REL_CORE && out->core_count < MAX_GROUP_CPUS) {
			uint8_t flags = r[0x10];

			CHECK(is_all_byte(r + 0x11, 15, 0), "0x49: Core trailing bytes zeroed");
			CHECK((uint32_t)flags == (__builtin_popcountll(mask) > 1 ? LTP_PC_SMT : 0U),
			      "0x49: Core LTP_PC_SMT matches mask popcount > 1");
			out->core_masks[out->core_count] = mask;
			out->core_flags[out->core_count] = flags;
			out->core_count++;
		} else if (rel == REL_NUMA && out->numa_count < MAX_GROUP_CPUS) {
			CHECK(is_all_byte(r + 0x14, 12, 0), "0x49: Numa trailing bytes zeroed");
			out->numa_nodes[out->numa_count] = rd_u32(r, 0x10);
			out->numa_masks[out->numa_count] = mask;
			out->numa_count++;
		} else if (rel == REL_CACHE && out->cache_count < MAX_CACHES) {
			struct decoded_cache *c = &out->caches[out->cache_count++];

			CHECK(is_all_byte(r + 0x1C, 4, 0), "0x49: Cache trailing bytes zeroed");
			c->mask = mask;
			c->level = r[0x10];
			c->assoc = r[0x11];
			c->line_size = rd_u16(r, 0x12);
			c->size = rd_u32(r, 0x14);
			c->type = rd_u32(r, 0x18);
		} else if (rel == REL_PACKAGE && out->pkg_count < MAX_GROUP_CPUS) {
			CHECK(is_all_byte(r + 0x10, 16, 0), "0x49: Package union zeroed");
			out->pkg_masks[out->pkg_count++] = mask;
		}
	}
}

static void decode_ex(const uint8_t *buf, uint32_t bytes, uint32_t filter,
		      struct decoded_topo *out)
{
	uint32_t off = 0;

	memset(out, 0, sizeof(*out));
	while (off + 8U <= bytes) {
		const uint8_t *r = buf + off;
		uint32_t rel = rd_u32(r, 0x00);
		uint32_t sz = rd_u32(r, 0x04);

		CHECK(sz >= 8U && (sz % 8U) == 0 && off + sz <= bytes,
		      "0x6B: record Size valid and 8-byte aligned");
		if (sz < 8U || off + sz > bytes)
			break;
		if (filter != REL_ALL)
			CHECK(rel == (filter == REL_NUMA_EX ? REL_NUMA : filter),
			      "0x6B: record Relationship matches requested filter");

		if (rel == REL_CORE) {
			uint64_t mask = rd_u64(r, 0x20);
			uint8_t flags = r[0x08];

			CHECK(sz == 0x30U, "0x6B Core: Size == 0x30");
			CHECK(r[0x09] == 0 && is_all_byte(r + 0x0A, 20, 0),
			      "0x6B Core: EfficiencyClass/Reserved zeroed");
			CHECK(rd_u16(r, 0x1E) == 1 && rd_u16(r, 0x28) == 0 &&
			      is_all_byte(r + 0x2A, 6, 0),
			      "0x6B Core: GroupCount==1, Group==0, GroupMask.Reserved==0");
			CHECK((uint32_t)flags == (__builtin_popcountll(mask) > 1 ? LTP_PC_SMT : 0U),
			      "0x6B Core: LTP_PC_SMT matches mask popcount > 1");
			if (out->core_count < MAX_GROUP_CPUS) {
				out->core_masks[out->core_count] = mask;
				out->core_flags[out->core_count] = flags;
				out->core_count++;
			}
		} else if (rel == REL_NUMA) {
			CHECK(sz == 0x30U, "0x6B Numa: Size == 0x30");
			CHECK(is_all_byte(r + 0x0C, 18, 0), "0x6B Numa: Reserved zeroed");
			CHECK(rd_u16(r, 0x1E) == 1 && rd_u16(r, 0x28) == 0 &&
			      is_all_byte(r + 0x2A, 6, 0),
			      "0x6B Numa: GroupCount==1, Group==0, GroupMask.Reserved==0");
			if (out->numa_count < MAX_GROUP_CPUS) {
				out->numa_nodes[out->numa_count] = rd_u32(r, 0x08);
				out->numa_masks[out->numa_count] = rd_u64(r, 0x20);
				out->numa_count++;
			}
		} else if (rel == REL_CACHE) {
			CHECK(sz == 0x38U, "0x6B Cache: Size == 0x38");
			CHECK(is_all_byte(r + 0x14, 18, 0), "0x6B Cache: Reserved zeroed");
			CHECK(rd_u16(r, 0x26) == 1 && rd_u16(r, 0x30) == 0 &&
			      is_all_byte(r + 0x32, 6, 0),
			      "0x6B Cache: GroupCount==1, Group==0, GroupMask.Reserved==0");
			if (out->cache_count < MAX_CACHES) {
				struct decoded_cache *c = &out->caches[out->cache_count++];

				c->level = r[0x08];
				c->assoc = r[0x09];
				c->line_size = rd_u16(r, 0x0A);
				c->size = rd_u32(r, 0x0C);
				c->type = rd_u32(r, 0x10);
				c->mask = rd_u64(r, 0x28);
			}
		} else if (rel == REL_MODULE || rel == REL_DIE) {
			uint64_t *seen = rel == REL_MODULE ? &out->module_mask : &out->die_mask;
			uint64_t mask;

			CHECK(sz == 0x30U, "0x6B Die/Module: size");
			if (sz != 0x30U)
				break;
			mask = rd_u64(r, 0x20);
			CHECK(is_all_byte(r + 8, 22, 0) && rd_u16(r, 0x1e) == 1 &&
			      is_all_byte(r + 0x28, 8, 0), "0x6B Die/Module: one group with zero padding");
			CHECK(mask && !(mask & *seen), "0x6B Die/Module: non-overlapping affinity");
			*seen |= mask;
			if (rel == REL_MODULE)
				out->module_count++;
			else
				out->die_count++;
		} else if (rel == REL_PACKAGE) {
			CHECK(sz == 0x30U, "0x6B Package: Size == 0x30");
			CHECK(r[0x08] == 0 && r[0x09] == 0 && is_all_byte(r + 0x0A, 20, 0),
			      "0x6B Package: Flags/Reserved zeroed");
			CHECK(rd_u16(r, 0x1E) == 1 && rd_u16(r, 0x28) == 0 &&
			      is_all_byte(r + 0x2A, 6, 0),
			      "0x6B Package: GroupCount==1, Group==0, GroupMask.Reserved==0");
			if (out->pkg_count < MAX_GROUP_CPUS)
				out->pkg_masks[out->pkg_count++] = rd_u64(r, 0x20);
		} else if (rel == REL_GROUP) {
			CHECK(sz == 0x50U, "0x6B Group: Size == 0x50");
			CHECK(is_all_byte(r + 0x0C, 20, 0) && is_all_byte(r + 0x22, 38, 0),
			      "0x6B Group: Reserved fields zeroed");
			out->group_count++;
			out->max_groups = rd_u16(r, 0x08);
			out->active_groups = rd_u16(r, 0x0A);
			out->max_procs = r[0x20];
			out->active_procs = r[0x21];
			out->group_mask = rd_u64(r, 0x48);
		} else {
			CHECK(0, "0x6B: unexpected Relationship value");
		}
		off += sz;
	}
	CHECK(off == bytes, "0x6B: record walk consumes exact ReturnLength");
}

static void test_legacy_0x49(const struct guest_truth *gt,
			     struct decoded_topo *out_legacy,
			     uint8_t **out_raw, uint32_t *out_len)
{
	uint32_t req = 0, ret_len = 0;
	uint8_t *buf;

	CHECK(qsi_raw(CLS_LPI, 0, 0, PTR(&req)) == STATUS_INFO_LENGTH_MISMATCH &&
	      req >= 0x60U && (req % 0x20U) == 0,
	      "0x49: len=0 probe returns required size >= 96 and multiple of 32");
	CHECK(qsi_raw(CLS_LPI, 0, 0, 0) == STATUS_INFO_LENGTH_MISMATCH,
	      "0x49: len=0 probe with NULL ReturnLength returns mismatch");
	CHECK(qsi_raw(CLS_LPI, 0, 0, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "0x49: bad ReturnLength on probe faults cleanly");

	buf = malloc(req + 128U);
	CHECK(buf != NULL, "0x49: allocate test buffer");
	if (!buf)
		return;

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_raw(CLS_LPI, PTR(buf), req - 1U, PTR(&ret_len)) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == req && is_all_byte(buf, req + 128U, CANARY_BYTE),
	      "0x49: req-1 fails without touching buffer");

	ret_len = 0x12345678U;
	CHECK(qsi_raw(CLS_LPI, 0, req, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION &&
	      ret_len == 0x12345678U,
	      "0x49: NULL output with sufficient len faults without clobbering ReturnLength");
	CHECK(qsi_raw(CLS_LPI, 1ULL, req, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
	      "0x49: bad user buffer faults");
	CHECK(qsi_raw(CLS_LPI, PTR(buf), req, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "0x49: bad ReturnLength faults");

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_raw(CLS_LPI, PTR(buf), req, PTR(&ret_len)) == STATUS_SUCCESS &&
	      ret_len == req && is_all_byte(buf + req, 128U, CANARY_BYTE),
	      "0x49: exact size succeeds and preserves trailing canary");

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_raw(CLS_LPI, PTR(buf), req + 128U, PTR(&ret_len)) == STATUS_SUCCESS &&
	      ret_len == req && is_all_byte(buf + req, 128U, CANARY_BYTE),
	      "0x49: oversized buffer writes exact required bytes");
	CHECK(qsi_raw(CLS_LPI, PTR(buf), req, 0) == STATUS_SUCCESS,
	      "0x49: NULL ReturnLength succeeds");

	decode_legacy(buf, req, out_legacy);
	check_partition(out_legacy->core_masks, out_legacy->core_count, gt->all_mask,
			"0x49: Core masks disjoint and union to dense all_mask");
	check_partition(out_legacy->numa_masks, out_legacy->numa_count, gt->all_mask,
			"0x49: NUMA masks disjoint and union to dense all_mask");
	check_partition(out_legacy->pkg_masks, out_legacy->pkg_count, gt->all_mask,
			"0x49: Package masks disjoint and union to dense all_mask");
	check_caches(out_legacy, gt->all_mask, "0x49");

	if (gt->has_sysfs_topo) {
		CHECK(mask_sets_equal(out_legacy->core_masks, out_legacy->core_count,
				      gt->core_masks, gt->core_count),
		      "0x49: Core masks match live Linux sysfs core_cpus_list");
		CHECK(mask_sets_equal(out_legacy->pkg_masks, out_legacy->pkg_count,
				      gt->pkg_masks, gt->pkg_count),
		      "0x49: Package masks match live Linux sysfs package_cpus_list");
	}
	if (gt->has_sysfs_numa) {
		CHECK(out_legacy->numa_count == gt->numa_count &&
		      memcmp(out_legacy->numa_nodes, gt->numa_nodes,
			     gt->numa_count * sizeof(uint32_t)) == 0 &&
		      memcmp(out_legacy->numa_masks, gt->numa_masks,
			     gt->numa_count * sizeof(uint64_t)) == 0,
		      "0x49: NUMA node IDs and masks match live Linux sysfs");
	}

	*out_raw = buf;
	*out_len = req;
}

static void test_ex_invalid_inputs(void)
{
	static const uint32_t bad_lens[] = { 0U, 1U, 2U, 3U };
	static const uint32_t bad_rels[] = { 8U, 99U, 0xFFFEU, 0x10000U, 0xFFFFFFFFU };
	uint32_t rel = REL_ALL, ret_len;
	uint8_t buf[128];

	memset(buf, CANARY_BYTE, sizeof(buf));
	ret_len = 0xDEADBEEFU;
	CHECK(qsi_ex_raw(CLS_LPI_EX, 0, 0, PTR(buf), sizeof(buf), PTR(&ret_len)) ==
	      STATUS_INVALID_PARAMETER && ret_len == 0xDEADBEEFU &&
	      is_all_byte(buf, sizeof(buf), CANARY_BYTE),
	      "0x6B: NULL input + len=0 returns STATUS_INVALID_PARAMETER");

	CHECK(qsi_ex_raw(CLS_LPI_EX, 0, 4, PTR(buf), sizeof(buf), PTR(&ret_len)) ==
	      STATUS_INVALID_PARAMETER && ret_len == 0xDEADBEEFU,
	      "0x6B: NULL input + len=4 returns STATUS_INVALID_PARAMETER");

	for (size_t i = 0; i < sizeof(bad_lens) / sizeof(bad_lens[0]); i++) {
		CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), bad_lens[i],
				 PTR(buf), sizeof(buf), PTR(&ret_len)) == STATUS_INVALID_PARAMETER &&
		      ret_len == 0xDEADBEEFU && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
		      "0x6B: short input rejected without touching output");
	}

	CHECK(qsi_ex_raw(CLS_LPI_EX, 1ULL, 4, PTR(buf), sizeof(buf), PTR(&ret_len)) ==
	      STATUS_ACCESS_VIOLATION && ret_len == 0xDEADBEEFU,
	      "0x6B: faulting input pointer returns STATUS_ACCESS_VIOLATION");

	for (size_t i = 0; i < sizeof(bad_rels) / sizeof(bad_rels[0]); i++) {
		uint32_t r = bad_rels[i];

		ret_len = 0xdeadbeef;
		CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&r), sizeof(r), PTR(buf), sizeof(buf),
				 PTR(&ret_len)) == STATUS_UNSUCCESSFUL &&
		      ret_len == 0 && is_all_byte(buf, sizeof(buf), CANARY_BYTE),
		      "0x6B: unsupported relationship fails with zero returned bytes");
	}
	for (uint32_t n = 5; n <= 16; n++) {
		uint32_t in[4] = { REL_GROUP, 0, 0, 0 };

		CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(in), n, PTR(buf), sizeof(buf),
				 PTR(&ret_len)) == STATUS_SUCCESS && ret_len == 0x50 &&
		      rd_u32(buf, 0) == REL_GROUP, "0x6B: extended input accepts a valid ULONG prefix");
	}
}

static uint32_t query_ex_checked(uint32_t rel, struct decoded_topo *out,
				 uint8_t **out_raw)
{
	uint32_t req = 0, ret_len = 0;
	int32_t st;
	uint8_t *buf;

	st = qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel), 0, 0, PTR(&req));
	if (rel == REL_CACHE && st == STATUS_SUCCESS && req == 0) {
		uint8_t canary[64];

		memset(canary, CANARY_BYTE, sizeof(canary));
		ret_len = 0x55U;
		CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
				 PTR(canary), sizeof(canary), PTR(&ret_len)) == STATUS_SUCCESS &&
		      ret_len == 0 && is_all_byte(canary, sizeof(canary), CANARY_BYTE),
		      "0x6B Cache (0 records): succeeds with ret_len=0 and untouched buffer");
		CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
				 0, sizeof(canary), PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
		      "0x6B Cache (0 records): NULL buffer with non-zero len faults");
		memset(out, 0, sizeof(*out));
		if (out_raw)
			*out_raw = NULL;
		return 0;
	}

	CHECK(st == STATUS_INFO_LENGTH_MISMATCH && req > 0 && (req % 8U) == 0,
	      "0x6B: len=0 probe reports required size > 0 (8-byte aligned)");
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel), 0, 0, 1ULL) ==
	      STATUS_ACCESS_VIOLATION, "0x6B: bad ReturnLength on probe faults");

	buf = malloc(req + 128U);
	CHECK(buf != NULL, "0x6B: allocate output buffer");
	if (!buf)
		return 0;

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 PTR(buf), req - 1U, PTR(&ret_len)) == STATUS_INFO_LENGTH_MISMATCH &&
	      ret_len == req && is_all_byte(buf, req + 128U, CANARY_BYTE),
	      "0x6B: req-1 fails without touching buffer");

	ret_len = 0xABCDEF01U;
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 0, req, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION &&
	      ret_len == 0xABCDEF01U,
	      "0x6B: NULL output with sufficient len faults without clobbering ReturnLength");
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 1ULL, req, PTR(&ret_len)) == STATUS_ACCESS_VIOLATION,
	      "0x6B: bad user output buffer faults");
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 PTR(buf), req, 1ULL) == STATUS_ACCESS_VIOLATION,
	      "0x6B: bad ReturnLength faults");

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 PTR(buf), req + 128U, PTR(&ret_len)) == STATUS_SUCCESS &&
	      ret_len == req && is_all_byte(buf + req, 128U, CANARY_BYTE),
	      "0x6B: oversized buffer succeeds and preserves trailing canary");

	memset(buf, CANARY_BYTE, req + 128U);
	ret_len = 0;
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 PTR(buf), req, PTR(&ret_len)) == STATUS_SUCCESS &&
	      ret_len == req && is_all_byte(buf + req, 128U, CANARY_BYTE),
	      "0x6B: exact size succeeds");
	CHECK(qsi_ex_raw(CLS_LPI_EX, PTR(&rel), sizeof(rel),
			 PTR(buf), req, 0) == STATUS_SUCCESS,
	      "0x6B: NULL ReturnLength succeeds");

	decode_ex(buf, req, rel, out);
	if (out_raw)
		*out_raw = buf;
	else
		free(buf);
	return req;
}

static void test_ex_0x6b(const struct guest_truth *gt,
			 const struct decoded_topo *legacy,
			 uint8_t **out_all_raw, uint32_t *out_all_len)
{
	struct decoded_topo d_core, d_numa, d_cache, d_pkg, d_grp, d_all, d_die, d_mod, d_ne;
	uint32_t sz_core, sz_numa, sz_cache, sz_pkg, sz_grp, sz_all, sz_mod;

	test_ex_invalid_inputs();

	sz_core = query_ex_checked(REL_CORE, &d_core, NULL);
	sz_numa = query_ex_checked(REL_NUMA, &d_numa, NULL);
	sz_cache = query_ex_checked(REL_CACHE, &d_cache, NULL);
	sz_pkg = query_ex_checked(REL_PACKAGE, &d_pkg, NULL);
	sz_grp = query_ex_checked(REL_GROUP, &d_grp, NULL);
	sz_mod = query_ex_checked(REL_MODULE, &d_mod, NULL);
	CHECK(query_ex_checked(REL_DIE, &d_die, NULL) > 0 && d_die.die_count &&
	      d_die.die_mask == gt->all_mask, "0x6B Die covers all online processors");
	CHECK(query_ex_checked(REL_NUMA_EX, &d_ne, NULL) == sz_numa &&
	      !memcmp(&d_ne, &d_numa, sizeof(d_ne)), "0x6B extended NUMA on one group");
	sz_all = query_ex_checked(REL_ALL, &d_all, out_all_raw);

	CHECK(sz_all == sz_core + sz_numa + sz_cache + sz_pkg + sz_grp + sz_mod && !d_all.die_count &&
	      d_mod.module_count && d_mod.module_mask == gt->all_mask &&
	      d_all.module_count == d_mod.module_count && d_all.module_mask == gt->all_mask,
	      "0x6B: RelationAll includes modules and excludes explicit-only dies");
	CHECK(d_core.core_count == legacy->core_count &&
	      memcmp(d_core.core_masks, legacy->core_masks,
		     legacy->core_count * sizeof(uint64_t)) == 0 &&
	      memcmp(d_core.core_flags, legacy->core_flags, legacy->core_count) == 0,
	      "0x6B Core matches 0x49 Core masks and SMT flags");
	CHECK(d_numa.numa_count == legacy->numa_count &&
	      memcmp(d_numa.numa_nodes, legacy->numa_nodes,
		     legacy->numa_count * sizeof(uint32_t)) == 0 &&
	      memcmp(d_numa.numa_masks, legacy->numa_masks,
		     legacy->numa_count * sizeof(uint64_t)) == 0,
	      "0x6B Numa matches 0x49 NUMA node IDs and masks");
	CHECK(d_pkg.pkg_count == legacy->pkg_count &&
	      memcmp(d_pkg.pkg_masks, legacy->pkg_masks,
		     legacy->pkg_count * sizeof(uint64_t)) == 0,
	      "0x6B Package matches 0x49 Package masks");
	CHECK(d_cache.cache_count == legacy->cache_count &&
	      memcmp(d_cache.caches, legacy->caches,
		     legacy->cache_count * sizeof(struct decoded_cache)) == 0,
	      "0x6B Cache matches 0x49 Cache descriptors and masks");

	CHECK(d_grp.group_count == 1 && d_grp.max_groups == 1 && d_grp.active_groups == 1,
	      "0x6B Group: single active group 0");
	CHECK((uint32_t)d_grp.active_procs == gt->ncpus &&
	      (uint32_t)d_grp.max_procs == gt->max_cpus &&
	      d_grp.group_mask == gt->all_mask,
	      "0x6B Group: counts and dense mask match live Linux guest");

	CHECK(d_all.core_count == d_core.core_count &&
	      d_all.numa_count == d_numa.numa_count &&
	      d_all.pkg_count == d_pkg.pkg_count &&
	      d_all.cache_count == d_cache.cache_count &&
	      d_all.group_count == 1 &&
	      d_all.group_mask == gt->all_mask,
	      "0x6B RelationAll contains every individual filter set");
	check_caches(&d_all, gt->all_mask, "0x6B");

	*out_all_len = sz_all;
}

static void test_repeated_calls(const uint8_t *ref_legacy, uint32_t len_legacy,
				const uint8_t *ref_all, uint32_t len_all)
{
	uint8_t *buf_l = malloc(len_legacy);
	uint8_t *buf_e = malloc(len_all);
	uint32_t rel_all = REL_ALL;
	int legacy_same = 1, ex_same = 1;

	CHECK(buf_l != NULL && buf_e != NULL, "Repeated: allocate comparison buffers");
	if (!buf_l || !buf_e) {
		free(buf_l);
		free(buf_e);
		return;
	}

	for (int iter = 0; iter < 16; iter++) {
		uint32_t r1 = 0, r2 = 0;

		if (qsi_raw(CLS_LPI, PTR(buf_l), len_legacy, PTR(&r1)) != STATUS_SUCCESS ||
		    r1 != len_legacy || memcmp(buf_l, ref_legacy, len_legacy) != 0)
			legacy_same = 0;

		if (qsi_ex_raw(CLS_LPI_EX, PTR(&rel_all), sizeof(rel_all),
			       PTR(buf_e), len_all, PTR(&r2)) != STATUS_SUCCESS ||
		    r2 != len_all || memcmp(buf_e, ref_all, len_all) != 0)
			ex_same = 0;
	}

	CHECK(legacy_same, "Repeated: 16x 0x49 calls return byte-identical output");
	CHECK(ex_same, "Repeated: 16x 0x6B RelationAll calls return byte-identical output");
	free(buf_l);
	free(buf_e);
}

static void test_architectures(void)
{
	const uint32_t classes[] = { 0xb5, 0xe6 };

	for (size_t i = 0; i < 2; i++) {
		uint32_t c = classes[i], ret = 0, out[4] = { 0, 0, 1, 42 };
		uint64_t h = 0;

		CHECK(qsi_ex_raw(c, PTR(&h), 4, PTR(out), 12, PTR(&ret)) == STATUS_INVALID_PARAMETER,
		      "architectures require a native handle input");
		CHECK(qsi_ex_raw(c, 1, 8, PTR(out), 12, PTR(&ret)) == STATUS_ACCESS_VIOLATION,
		      "architecture handle must be readable");
		CHECK(qsi_ex_raw(c, PTR(&h), 8, PTR(out), 8, PTR(&ret)) == STATUS_BUFFER_TOO_SMALL &&
		      ret == 12 && !out[0] && !out[1] && out[2] == 1, "short architecture list is untouched");
		CHECK(!qsi_ex_raw(c, PTR(&h), 8, PTR(out), sizeof(out), PTR(&ret)) &&
		      ret == 12 && out[0] == 0x78664 && out[1] == 0x12014c && !out[2] && out[3] == 42,
		      "architecture list for no target");
		h = UINT64_MAX;
		CHECK(!qsi_ex_raw(c, PTR(&h), 8, PTR(out), 12, PTR(&ret)) && out[0] == 0xf8664 &&
		      out[1] == 0x12014c && !out[2], "current process architecture marked explicitly");
		h = 0x8000000000000004ULL;
		CHECK(qsi_ex_raw(c, PTR(&h), 8, PTR(out), 12, PTR(&ret)) == (int32_t)0xc0000008,
		      "architecture query rejects kernel handles");
	}
}

int main(void)
{
	struct guest_truth gt;
	struct decoded_topo legacy;
	uint8_t *raw_legacy = NULL, *raw_all = NULL;
	uint32_t len_legacy = 0, len_all = 0;

	g_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_fd < 0) {
		perror("open " GLASSBONE_DEVICE_PATH);
		return 1;
	}

	g_svc_qsi = svc_lookup("NtQuerySystemInformation");
	g_svc_qsi_ex = svc_lookup("NtQuerySystemInformationEx");
	CHECK(g_svc_qsi >= 0, "Lookup NtQuerySystemInformation service");
	CHECK(g_svc_qsi_ex >= 0, "Lookup NtQuerySystemInformationEx service");
	if (g_svc_qsi < 0 || g_svc_qsi_ex < 0) {
		close(g_fd);
		return 1;
	}

	test_architectures();
	gather_guest_truth(&gt);
	test_legacy_0x49(&gt, &legacy, &raw_legacy, &len_legacy);
	if (raw_legacy)
		test_ex_0x6b(&gt, &legacy, &raw_all, &len_all);
	if (raw_legacy && raw_all)
		test_repeated_calls(raw_legacy, len_legacy, raw_all, len_all);

	printf("system_topology: ncpus=%u cores=%u pkgs=%u numa=%u caches=%u (%d passed, %d failed)\n",
	       gt.ncpus, legacy.core_count, legacy.pkg_count,
	       legacy.numa_count, legacy.cache_count, g_pass, g_fail);

	free(raw_legacy);
	free(raw_all);
	close(g_fd);
	return g_fail ? 1 : 0;
}
