// SPDX-License-Identifier: GPL-2.0-only
/* Build with a host C compiler. Exercises the same packet and surface code as the KMD. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef int64_t s64;
typedef int32_t NTSTATUS;
#define STATUS_SUCCESS ((NTSTATUS)0)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xc000000d)
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xc0000008)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xc00000bb)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xc0000023)
#define NT_SUCCESS(status) ((status) >= 0)

#include "../kernel/nt_wddm_blit.h"

static void test_descriptors(void)
{
	struct gb_wddm_surface s;
	u32 p[] = { GB_WDDM_ALLOC_MAGIC, 48, 3, 3, 16 };

	assert(gb_wddm_surface_init(&s, p, sizeof(p)) == STATUS_SUCCESS);
	assert(s.width == 3 && s.height == 3 && s.pitch == 16 && s.size == 48);
	assert(gb_wddm_surface_init(&s, p, 16) == STATUS_SUCCESS && s.pitch == 12);
	assert(gb_wddm_surface_init(&s, p, 15) == STATUS_INVALID_PARAMETER);
	assert(gb_wddm_surface_init(&s, NULL, 20) == STATUS_INVALID_PARAMETER);
	p[0] = 0;
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
	p[0] = GB_WDDM_ALLOC_MAGIC;
	p[1] = UINT32_MAX;
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
	p[1] = 43; /* Last pixel spans bytes 40..43. */
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
	p[1] = 48;
	p[2] = 0x40000001U;
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
	p[2] = 3;
	p[4] = 11;
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
	p[4] = 0xfffffff0U;
	assert(gb_wddm_surface_init(&s, p, 20) == STATUS_INVALID_PARAMETER);
}

static void test_residency(void)
{
	size_t len = 0;
	struct gb_wddm_dma_present cmd = { .to = { 0, 0, 3, 3 } };
	struct gb_wddm_rect clips[13] = { [0] = { 1, 2, 3, 4 }, [12] = { 5, 6, 7, 8 } };

	assert(sizeof(cmd) == 256);
	assert(gb_wddm_map_span(4200, 2, 4096, 16384, &len) == STATUS_SUCCESS && len == 8192);
	assert(gb_wddm_map_span(4200, 2, 4096, 8296, &len) == STATUS_SUCCESS && len == 4200);
	assert(gb_wddm_map_span(4200, 2, 4096, 8295, &len) == STATUS_INVALID_PARAMETER);
	assert(gb_wddm_map_span(4200, 1, 4096, 16384, &len) == STATUS_NOT_SUPPORTED);
	assert(gb_wddm_map_span(4200, 2, SIZE_MAX, 8192, &len) == STATUS_INVALID_PARAMETER);
	assert(gb_wddm_collect_clips(&cmd, NULL, 0, 0) == STATUS_SUCCESS);
	assert(cmd.count == 1 && cmd.clips[0].bottom == 3);
	assert(gb_wddm_collect_clips(&cmd, NULL, 0, 1) == STATUS_INVALID_PARAMETER);
	assert(gb_wddm_collect_clips(&cmd, clips, 0, 13) == STATUS_SUCCESS);
	assert(cmd.count == 12 && cmd.clips[0].left == 1);
	assert(gb_wddm_collect_clips(&cmd, clips, cmd.count, 13) == STATUS_SUCCESS);
	assert(cmd.count == 1 && cmd.clips[0].left == 5);
	assert(gb_wddm_collect_clips(&cmd, clips, 13, 13) == STATUS_INVALID_PARAMETER);
}

static void test_submit(void)
{
	struct gb_wddm_dma_present cmd = { .magic = GB_WDDM_DMA_PRESENT_MAGIC };
	const struct gb_wddm_dma_present *found = NULL;
	struct gb_wddm_submission sub = {
		.dma_size = 65536, .dma_end = GB_WDDM_DMA_SIZE,
		.data = &cmd, .size = sizeof(cmd), .end = sizeof(cmd),
		.flags = GB_WDDM_SUBMIT_PRESENT,
	};

	assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && found == &cmd);
	sub.end--;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER && !found);
	sub.end += 2;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER);
	sub.end = sizeof(cmd);
	sub.start = 4;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER);
	sub.start = 1;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER && !found);
	sub.start = 0;
	sub.dma_end = sub.dma_size + 1;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER);
	sub.dma_end = GB_WDDM_DMA_SIZE;
	cmd.magic = 0;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER);
	sub.data = NULL;
	assert(gb_wddm_decode(&sub, &found) == STATUS_INVALID_PARAMETER);
	sub.flags = GB_WDDM_SUBMIT_PAGING;
	assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && !found);
	sub.flags = GB_WDDM_SUBMIT_SWITCH;
	assert(gb_wddm_decode(&sub, &found) == STATUS_NOT_SUPPORTED);
	sub.dma_end = 0;
	assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && !found);
	{
		u32 noop_magic = GB_WDDM_DMA_NOOP_MAGIC;
		struct gb_wddm_submission noop = {
			.dma_size = 65536, .dma_end = GB_WDDM_DMA_SIZE,
			.data = (const struct gb_wddm_dma_present *)&noop_magic,
			.size = sizeof(noop_magic), .end = sizeof(noop_magic),
			.flags = 0U,
		};

		assert(gb_wddm_decode(&noop, &found) == STATUS_SUCCESS && !found);
		noop.end = sizeof(noop_magic) - 1;
		assert(gb_wddm_decode(&noop, &found) == STATUS_INVALID_PARAMETER && !found);
		noop.end = sizeof(noop_magic);
		noop_magic = 0U;
		assert(gb_wddm_decode(&noop, &found) == STATUS_INVALID_PARAMETER && !found);

		/* MMIO flip, flip-no-wait, redirected present, resubmission, null rendering */
		struct gb_wddm_submission empty = {
			.dma_size = 65536, .dma_start = 0, .dma_end = 0,
			.flags = GB_WDDM_SUBMIT_FLIP,
		};
		assert(gb_wddm_decode(&empty, &found) == STATUS_SUCCESS && !found);
		empty.flags = GB_WDDM_SUBMIT_PRESENT | GB_WDDM_SUBMIT_FLIP;
		assert(gb_wddm_decode(&empty, &found) == STATUS_SUCCESS && !found);
		empty.flags = GB_WDDM_SUBMIT_FLIP_NO_WAIT;
		assert(gb_wddm_decode(&empty, &found) == STATUS_SUCCESS && !found);
		empty.flags = GB_WDDM_SUBMIT_REDIRECTED_PRESENT;
		assert(gb_wddm_decode(&empty, &found) == STATUS_SUCCESS && !found);
		empty.flags = 0x1000U;
		assert(gb_wddm_decode(&empty, &found) == STATUS_NOT_SUPPORTED && !found);

		cmd.magic = GB_WDDM_DMA_PRESENT_MAGIC;
		sub.data = &cmd;
		sub.size = sizeof(cmd);
		sub.start = 0;
		sub.end = sizeof(cmd);
		sub.dma_start = 0;
		sub.dma_end = GB_WDDM_DMA_SIZE;
		sub.flags = GB_WDDM_SUBMIT_REDIRECTED_PRESENT;
		assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && found == &cmd);
		sub.flags = GB_WDDM_SUBMIT_PRESENT | GB_WDDM_SUBMIT_RESUBMISSION;
		assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && found == &cmd);
		sub.flags = GB_WDDM_SUBMIT_PRESENT | GB_WDDM_SUBMIT_NULL_RENDERING;
		assert(gb_wddm_decode(&sub, &found) == STATUS_SUCCESS && !found);
		sub.flags = 0x1000U;
		assert(gb_wddm_decode(&sub, &found) == STATUS_NOT_SUPPORTED && !found);

		noop_magic = GB_WDDM_DMA_NOOP_MAGIC;
		noop.flags = GB_WDDM_SUBMIT_REDIRECTED_PRESENT;
		assert(gb_wddm_decode(&noop, &found) == STATUS_SUCCESS && !found);
	}
}

static void test_copy(void)
{
	u32 source[] = { 1, 2, 3, 0, 4, 5, 6, 0, 7, 8, 9, 0 };
	u32 destination[15], before[15];
	struct gb_wddm_surface s = {
		.width = 3, .height = 3, .pitch = 16, .size = sizeof(source),
		.kva = (u8 *)source, .kva_len = sizeof(source),
	};
	struct gb_wddm_surface d = {
		.width = 4, .height = 3, .pitch = 20, .size = sizeof(destination),
		.kva = (u8 *)destination, .kva_len = sizeof(destination),
	};
	struct gb_wddm_dma_present p = {
		.magic = GB_WDDM_DMA_PRESENT_MAGIC,
		.flags = GB_WDDM_BLT, .src = 1, .dst = 2,
		.from = { 0, 0, 3, 3 }, .to = { 1, 0, 4, 3 },
		.count = 2, .clips = { { 1, 0, 2, 1 }, { 2, 1, 4, 3 } },
	};

	memset(destination, 0xff, sizeof(destination));
	memcpy(before, destination, sizeof(before));
	/* A bad final rectangle or short final row must leave earlier pixels alone. */
	p.clips[1].right = 5;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_INVALID_PARAMETER);
	assert(!memcmp(before, destination, sizeof(before)));
	p.clips[1].right = 4;
	d.kva_len = 55;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_INVALID_PARAMETER);
	assert(!memcmp(before, destination, sizeof(before)));
	d.kva_len = sizeof(destination);
	s.kva = NULL;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_INVALID_PARAMETER);
	assert(!memcmp(before, destination, sizeof(before)));
	s.kva = (u8 *)source;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_SUCCESS);
	assert(destination[1] == 1 && destination[2] == UINT32_MAX);
	assert(destination[7] == 5 && destination[8] == 6);
	assert(destination[12] == 8 && destination[13] == 9 && destination[14] == UINT32_MAX);
	p.to.left = INT32_MIN;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_INVALID_PARAMETER);
	p.to = (struct gb_wddm_rect){ -1, 0, 2, 3 };
	p.count = 1;
	p.clips[0] = (struct gb_wddm_rect){ 0, 0, 2, 3 };
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_SUCCESS);
	assert(destination[0] == 2 && destination[1] == 3 && destination[10] == 8);
	p.to = (struct gb_wddm_rect){ 0, 0, 4, 3 };
	p.clips[0] = p.to;
	assert(gb_wddm_blit(&p, &s, &d) == STATUS_SUCCESS);
	assert(destination[0] == 1 && destination[1] == 1 && destination[2] == 2 && destination[3] == 3);
	p.flags = GB_WDDM_COLOR_FILL;
	p.src = 0;
	p.color = 0x12345678;
	assert(gb_wddm_blit(&p, NULL, &d) == STATUS_SUCCESS);
	assert(destination[0] == p.color && destination[13] == p.color && destination[14] == UINT32_MAX);
	p.flags = GB_WDDM_BLT;
	p.src = p.dst;
	p.from = (struct gb_wddm_rect){ 0, 0, 3, 2 };
	p.to = (struct gb_wddm_rect){ 0, 1, 3, 3 };
	p.clips[0] = p.to;
	assert(gb_wddm_blit(&p, &s, &s) == STATUS_SUCCESS);
	assert(source[4] == 1 && source[8] == 4 && source[10] == 6);
	p.flags = 4; /* Flip requires an actual scanout device. */
	assert(gb_wddm_blit(&p, &s, &s) == STATUS_NOT_SUPPORTED);
}

/* What a graphics interface gives in its own order arrives in the order of the screen. */
static void test_pixels(void)
{
	u32 rgba[] = { 0x80332211U, 0xff0000ffU, 0x00ff0000U }, tens[] = { 0xffc003ffU, 0U, 0x000ffc00U }, out[3] = { 0 };
	struct gb_wddm_surface src = { .width = 3, .height = 1, .pitch = 12, .size = 12, .pixels = GB_WDDM_RGBA8,
				       .kva = (u8 *)rgba, .kva_len = 12 };
	struct gb_wddm_surface dst = { .width = 3, .height = 1, .pitch = 12, .size = 12, .kva = (u8 *)out, .kva_len = 12 };
	struct gb_wddm_dma_present cmd = {
		.magic = GB_WDDM_DMA_PRESENT_MAGIC, .flags = GB_WDDM_BLT, .src = 1, .dst = 2,
		.from = { 0, 0, 3, 1 }, .to = { 0, 0, 3, 1 }, .count = 1, .clips = { { 0, 0, 3, 1 } },
	};

	assert(gb_wddm_blit(&cmd, &src, &dst) == STATUS_SUCCESS);
	assert(out[0] == 0x80112233U && out[1] == 0xffff0000U && out[2] == 0x000000ffU);
	cmd.from.right = 1; /* stretched */
	assert(gb_wddm_blit(&cmd, &src, &dst) == STATUS_SUCCESS);
	assert(out[0] == 0x80112233U && out[2] == 0x80112233U);
	cmd.from.right = 3;
	src.pixels = GB_WDDM_RGB10A2;
	src.kva = (u8 *)tens;
	assert(gb_wddm_blit(&cmd, &src, &dst) == STATUS_SUCCESS);
	assert(out[0] == 0xffff00ffU && out[1] == 0xff000000U && out[2] == 0xff00ff00U);
	dst.pixels = GB_WDDM_RGBA8;
	assert(gb_wddm_blit(&cmd, &src, &dst) == STATUS_NOT_SUPPORTED);
}

int main(void)
{
	test_pixels();
	test_descriptors();
	test_residency();
	test_submit();
	test_copy();
	puts("WDDM descriptors, DMA windows, clipping, pitch, stretch, overlap and rollback passed");
	return 0;
}
