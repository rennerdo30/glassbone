// SPDX-License-Identifier: GPL-2.0-only
/*
 * What dxgkrnl.sys wants to know about graphics memory from a driver of WDDM 2.0, which Direct3D 12 needs.
 *
 * Since that version Windows gives each process its own addresses on the graphics card and tells the driver to write them into
 * page tables. Linux' driver does all of that for the real card. So nobody reads these tables. But Windows manages them, wants
 * memory for them, and checks what it gets. The drawing itself goes to Linux from the program, see crates/gbexec/src/vulkan.
 *
 * Structures: d3dkmddi.h of the WDK.
 */
#include <linux/gfp.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "nt_abi.h"
#include "nt_wddm.h"

/* DXGK_QUERYADAPTERINFOTYPE */
#define QUERYSEGMENT4			11U
#define GPUMMUCAPS			13U
#define PAGETABLELEVELDESC		14U
#define PHYSICALADAPTERCAPS		15U
#define DISPLAY_DRIVERCAPS_EXTENSION	16U

/* DXGK_BUILDPAGINGBUFFER_OPERATION */
#define UPDATE_PAGE_TABLE		11U
#define FLUSH_TLB			12U

/* DXGK_SEGMENTFLAGS */
#define SEGMENT_APERTURE		0x001U
#define SEGMENT_CPU_VISIBLE		0x004U
#define SEGMENT_CACHE_COHERENT		0x010U
#define SEGMENT_FROM_SYSTEM_MEMORY	0x040U
#define SEGMENT_DIRECT_FLIP		0x400U

/* Two levels for addresses of 32 bits: 4 KB pages, and 1024 entries in a table */
#define ADDRESS_BITS	32U
#define LEVELS		2U
#define INDEX_BITS	10U
#define ENTRIES		(1U << INDEX_BITS)

struct page_table_entry { /* DXGK_PTE */
	u64 flags, address;
};

struct segment { /* DXGK_SEGMENTDESCRIPTOR4 */
	u32 flags, pad;
	u64 base, size, commit_limit, system_memory_end, cpu_address;
	u64 banks[5];
	u32 vpr_reserve, pad2;
};

struct segment3 { /* DXGK_SEGMENTDESCRIPTOR3, before WDDM 2.0 */
	u32 flags, pad;
	u64 base, cpu_address, size;
	u64 banks[2];
	u64 commit_limit, system_memory_end, reserved;
};

struct query_segments3 { /* DXGK_QUERYSEGMENTOUT3 */
	u32 count, pad;
	struct segment3 *descriptors;
	u32 paging_buffer_segment, paging_buffer_size, paging_buffer_private_size, pad2;
};

struct query_segments { /* DXGK_QUERYSEGMENTOUT4 */
	u32 count, pad;
	u8 *descriptors;
	u32 paging_buffer_segment, paging_buffer_size, paging_buffer_private_size, pad2;
	u64 stride;
};

struct update_page_table { /* DXGK_BUILDPAGINGBUFFER_UPDATEPAGETABLE */
	u32 level, pad;
	void *allocation;
	struct page_table_entry *table;
	u64 table_high;
	const struct page_table_entry *entries;
	u32 start, count, reserved, flags;
	u64 protection, offset;
	void *process;
	u32 mode;
};
#define UPDATE_REPEAT		1U
#define UPDATE_64KB_PAGES	8U

/* The memory for the tables. Each takes 16 KB and covers 4 MB. */
static struct page *table_pages;
static unsigned int table_order;

NTSTATUS gb_wddm_mmu_start(void)
{
	if (table_pages)
		return STATUS_SUCCESS;
	for (table_order = MAX_PAGE_ORDER; table_order >= 8; table_order--) {
		table_pages = alloc_pages(GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN | __GFP_NORETRY, table_order);
		if (table_pages)
			return STATUS_SUCCESS;
	}
	return STATUS_INSUFFICIENT_RESOURCES;
}

void gb_wddm_mmu_stop(void)
{
	if (table_pages)
		__free_pages(table_pages, table_order);
	table_pages = NULL;
}

#define APERTURE_FLAGS	(SEGMENT_APERTURE | SEGMENT_CPU_VISIBLE | SEGMENT_CACHE_COHERENT | SEGMENT_DIRECT_FLIP)

/*
 * The memory on the graphics card itself. Linux' driver hands it out, so nothing of Windows ever goes there. But Windows tells programs
 * by this segment how much the card has, and games choose their textures by that.
 */
static bool has_card_segment(void)
{
	return gb_wddm_card()->memory;
}

/* The segments for a driver of WDDM 1.3 */
NTSTATUS gb_wddm_segments3(void *out, u32 room)
{
	const u32 count = 1 + has_card_segment();
	struct query_segments3 *q = out;
	struct segment3 *s;

	BUILD_BUG_ON(sizeof(struct segment3) != 0x48 || sizeof(*q) != 0x20);
	if (room < sizeof(*q))
		return STATUS_BUFFER_TOO_SMALL;
	q->count = count;
	if (!q->descriptors)
		return STATUS_SUCCESS;
	q->paging_buffer_segment = GB_WDDM_PICTURE_SEGMENT;
	q->paging_buffer_size = PAGE_SIZE;
	q->paging_buffer_private_size = GB_WDDM_PAGING_PRIVATE_BYTES;
	s = q->descriptors;
	memset(s, 0, count * sizeof(*s));
	s[0].flags = APERTURE_FLAGS;
	s[0].base = GB_WDDM_SEG1_BASE_ADDR;
	s[0].cpu_address = GB_WDDM_SEG1_CPU_ADDR;
	s[0].size = GB_WDDM_SEGMENT_BYTES;
	s[0].commit_limit = GB_WDDM_SEGMENT_BYTES;
	if (has_card_segment()) {
		s[1].base = GB_WDDM_CARD_BASE_ADDR;
		s[1].size = gb_wddm_card()->memory;
		s[1].commit_limit = s[1].size;
	}
	return STATUS_SUCCESS;
}

static NTSTATUS segments(struct query_segments *q, u32 room)
{
	const u32 count = GB_WDDM_TABLE_SEGMENT + has_card_segment();
	struct segment *s;

	BUILD_BUG_ON(sizeof(struct segment) != 0x60 || sizeof(*q) != 0x28);
	if (room < sizeof(*q))
		return STATUS_BUFFER_TOO_SMALL;
	if (!q->count) {
		q->count = count;
		return STATUS_SUCCESS;
	}
	if (q->count != count || !q->descriptors || q->stride < sizeof(struct segment) || q->stride > PAGE_SIZE)
		return STATUS_INVALID_PARAMETER;
	memset(q->descriptors, 0, count * q->stride);
	q->paging_buffer_segment = GB_WDDM_PICTURE_SEGMENT;
	q->paging_buffer_size = PAGE_SIZE;
	q->paging_buffer_private_size = GB_WDDM_PAGING_PRIVATE_BYTES;

	s = (struct segment *)q->descriptors;
	s->flags = APERTURE_FLAGS;
	s->base = GB_WDDM_SEG1_BASE_ADDR;
	s->cpu_address = GB_WDDM_SEG1_CPU_ADDR;
	s->size = GB_WDDM_SEGMENT_BYTES;
	s->commit_limit = GB_WDDM_SEGMENT_BYTES;

	/* The tables. Windows writes to this one itself. */
	s = (struct segment *)(q->descriptors + q->stride);
	s->flags = SEGMENT_CPU_VISIBLE | SEGMENT_CACHE_COHERENT | SEGMENT_FROM_SYSTEM_MEMORY;
	s->cpu_address = page_to_phys(table_pages);
	s->size = PAGE_SIZE << table_order;
	s->system_memory_end = s->size;

	if (has_card_segment()) {
		s = (struct segment *)(q->descriptors + 2 * q->stride);
		s->base = GB_WDDM_CARD_BASE_ADDR;
		s->size = gb_wddm_card()->memory;
		s->commit_limit = s->size;
	}
	return STATUS_SUCCESS;
}

/* The answers for WDDM 2.0. STATUS_NOT_SUPPORTED: not a question for this file */
NTSTATUS gb_wddm_mmu_query(PVOID dxgk_device, u32 type, void *out, u32 room)
{
	u32 *words = out;

	switch (type) {
	case QUERYSEGMENT4:
		return out && table_pages ? segments(out, room) : STATUS_INVALID_PARAMETER;
	case GPUMMUCAPS: {
		/* flags, how tables are changed (0: by the processor), bits of an address, 64 KB pages, levels */
		const u32 caps[6] = { 0x10U, 0, ADDRESS_BITS, 0, LEVELS };

		if (!out || room < sizeof(caps))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out, caps, sizeof(caps));
		return STATUS_SUCCESS;
	}
	case PAGETABLELEVELDESC: {
		const u32 level[5] = {
			INDEX_BITS, GB_WDDM_TABLE_SEGMENT, GB_WDDM_TABLE_SEGMENT, ENTRIES * sizeof(struct page_table_entry), 0,
		};

		if (!out || room < sizeof(level))
			return STATUS_BUFFER_TOO_SMALL;
		memcpy(out, level, sizeof(level));
		return STATUS_SUCCESS;
	}
	case PHYSICALADAPTERCAPS:
		if (!out || room < 0x14)
			return STATUS_BUFFER_TOO_SMALL;
		memset(out, 0, room);
		words[0] = GB_WDDM_NODES | GB_WDDM_PAGING_NODE << 16;
		*(PVOID *)(words + 2) = dxgk_device;
		words[4] = 2U; /* GpuMmuSupported */
		return STATUS_SUCCESS;
	case DISPLAY_DRIVERCAPS_EXTENSION:
		if (!out || room < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		words[0] = 0;
		return STATUS_SUCCESS;
	default:
		return STATUS_NOT_SUPPORTED;
	}
}

/* The part of DxgkDdiBuildPagingBuffer for page tables; @argument is what is behind its head */
NTSTATUS gb_wddm_mmu_paging(u32 operation, const void *argument)
{
	const struct update_page_table *u = argument;
	u32 i;

	BUILD_BUG_ON(offsetof(struct update_page_table, mode) != 0x50);
	if (operation == FLUSH_TLB)
		return STATUS_SUCCESS;
	if (operation != UPDATE_PAGE_TABLE || u->mode || u->flags & UPDATE_64KB_PAGES)
		return STATUS_NOT_SUPPORTED;
	if (u->level >= LEVELS || u->start > ENTRIES || u->count > ENTRIES - u->start)
		return STATUS_INVALID_PARAMETER;
	if (!u->count)
		return STATUS_SUCCESS;
	if (!u->table || !u->entries)
		return STATUS_INVALID_PARAMETER;
	if (!(u->flags & UPDATE_REPEAT)) {
		memcpy(u->table + u->start, u->entries, u->count * sizeof(*u->entries));
		return STATUS_SUCCESS;
	}
	for (i = 0; i < u->count; i++)
		u->table[u->start + i] = *u->entries;
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI create_process(PVOID adapter, PVOID argument)
{
	PVOID *handles = argument; /* that of dxgkrnl, and ours */

	if (!adapter || !handles)
		return STATUS_INVALID_PARAMETER;
	handles[1] = handles[0];
	return STATUS_SUCCESS;
}

static NTSTATUS NTAPI destroy_process(PVOID adapter, PVOID process)
{
	return STATUS_SUCCESS;
}

static void NTAPI set_root_page_table(PVOID adapter, PVOID argument)
{
}

static SIZE_T NTAPI get_root_page_table_size(PVOID adapter, PVOID argument)
{
	const u32 in_a_page = PAGE_SIZE / sizeof(struct page_table_entry);
	u32 *count = argument;

	if (!count)
		return 0;
	*count = round_up(max(*count, 1U), in_a_page);
	return (SIZE_T)*count * sizeof(struct page_table_entry);
}

/* Contexts with addresses of their own are refused in DxgkDdiCreateContext. */
static NTSTATUS NTAPI not_for_this_driver(PVOID adapter, PVOID argument)
{
	return STATUS_NOT_IMPLEMENTED;
}

static void NTAPI set_stable_power_state(PVOID adapter, PVOID argument)
{
}

/* The functions of DRIVER_INITIALIZATION_DATA that WDDM 2.0 adds */
void gb_wddm_mmu_functions(u8 *init_data)
{
	const struct {
		u32 at;
		void *function;
	} functions[] = {
		{ 0x2c8, not_for_this_driver }, /* DxgkDdiRenderGdi */
		{ 0x2d0, not_for_this_driver }, /* DxgkDdiSubmitCommandVirtual */
		{ 0x2d8, set_root_page_table },
		{ 0x2e0, get_root_page_table_size },
		{ 0x2e8, not_for_this_driver }, /* DxgkDdiMapCpuHostAperture */
		{ 0x2f0, not_for_this_driver }, /* DxgkDdiUnmapCpuHostAperture */
		{ 0x300, create_process },
		{ 0x308, destroy_process },
		{ 0x330, set_stable_power_state },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(functions); i++)
		*(void **)(init_data + functions[i].at) = functions[i].function;
}
