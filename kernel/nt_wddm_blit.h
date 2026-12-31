/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GB_NT_WDDM_BLIT_H
#define GB_NT_WDDM_BLIT_H

/* Private to the glassbone WDDM miniport. All surfaces have 32-bit pixels. Copies end in blue, green, red. */
#define GB_WDDM_ALLOC_MAGIC       0x4742414CU
#define GB_WDDM_DMA_PRESENT_MAGIC 0x47425052U
#define GB_WDDM_DMA_NOOP_MAGIC    0x47424E50U
#define GB_WDDM_DMA_SIZE          16U
#define GB_WDDM_BLT               1U
#define GB_WDDM_COLOR_FILL        2U
#define GB_WDDM_SUBMIT_PAGING             0x01U
#define GB_WDDM_SUBMIT_PRESENT            0x02U
#define GB_WDDM_SUBMIT_REDIRECTED_PRESENT 0x04U
#define GB_WDDM_SUBMIT_NULL_RENDERING     0x08U
#define GB_WDDM_SUBMIT_FLIP               0x10U
#define GB_WDDM_SUBMIT_FLIP_NO_WAIT       0x20U
#define GB_WDDM_SUBMIT_SWITCH             0x40U
#define GB_WDDM_SUBMIT_RESUBMISSION       0x80U
#define GB_WDDM_SUBMIT_KNOWN_MASK         0xFFU
#define GB_WDDM_MAX_CLIPS         12U
#define GB_WDDM_MAX_DIMENSION     16384U
#ifndef GB_WDDM_SEGMENT_BYTES
#define GB_WDDM_SEGMENT_BYTES     0x40000000U
#endif
#define GB_STATUS_INSUFFICIENT_DMA_BUFFER ((NTSTATUS)0xc01e0001)

/* The order in which a pixel has its colours, from the lowest bit on */
enum gb_wddm_pixels {
	GB_WDDM_BGRA8,
	GB_WDDM_RGBA8,
	GB_WDDM_RGB10A2,
};

struct gb_wddm_surface {
	u32 width, height, pitch, size;
	enum gb_wddm_pixels pixels;
	u8 *kva;
	size_t kva_len;
};

struct gb_wddm_rect {
	s32 left, top, right, bottom;
};

/* Index allocated by this adapter, never a pointer into a freed allocation.
 * Each command must fit the 256 bytes reserved in DxgkDdiCreateContext.
 */
struct gb_wddm_dma_present {
	u32 magic, flags;
	u64 src, dst;
	struct gb_wddm_rect from, to;
	u32 count, color;
	struct gb_wddm_rect clips[GB_WDDM_MAX_CLIPS];
};

struct gb_wddm_submission {
	u32 dma_size, dma_start, dma_end;
	const struct gb_wddm_dma_present *data;
	u32 size, start, end, flags;
};

static inline bool gb_wddm_valid_surface(const struct gb_wddm_surface *s)
{
	return s && s->width && s->width <= GB_WDDM_MAX_DIMENSION &&
		s->height && s->height <= GB_WDDM_MAX_DIMENSION &&
		s->size <= GB_WDDM_SEGMENT_BYTES && s->pitch <= GB_WDDM_SEGMENT_BYTES &&
		!(s->pitch & 3U) &&
		s->pitch >= s->width * 4U &&
		(u64)(s->height - 1) * s->pitch + s->width * 4U <= s->size;
}

static inline NTSTATUS gb_wddm_surface_init(struct gb_wddm_surface *s,
					    const u32 *priv, u32 len)
{
	if (!priv || len < 16U || priv[0] != GB_WDDM_ALLOC_MAGIC)
		return STATUS_INVALID_PARAMETER;
	*s = (struct gb_wddm_surface) {
		.width = priv[2], .height = priv[3], .size = priv[1],
		.pitch = len >= 20U && priv[4] ? priv[4] : priv[2] * 4U,
	};
	return gb_wddm_valid_surface(s) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* Only a complete aperture view can back this adapter's linear CPU blits.
 * Preserve the MDL offset and bound the view to the requested page count.
 */
static inline NTSTATUS gb_wddm_map_span(u32 size, size_t pages, size_t skip,
				       size_t mdl_bytes, size_t *len)
{
	if (!size || size > GB_WDDM_SEGMENT_BYTES ||
	    pages != ((size_t)size + 4095U) / 4096U)
		return STATUS_NOT_SUPPORTED;
	if ((skip & 4095U) || skip >= mdl_bytes || mdl_bytes - skip < size)
		return STATUS_INVALID_PARAMETER;
	*len = mdl_bytes - skip;
	if (*len > pages * 4096U)
		*len = pages * 4096U;
	return STATUS_SUCCESS;
}

static inline NTSTATUS gb_wddm_decode(const struct gb_wddm_submission *s,
				      const struct gb_wddm_dma_present **out)
{
	u32 f, magic;

	*out = NULL;
	if (s->dma_start > s->dma_end || s->dma_end > s->dma_size)
		return STATUS_INVALID_PARAMETER;
	if (s->flags & ~GB_WDDM_SUBMIT_KNOWN_MASK)
		return STATUS_NOT_SUPPORTED;
	f = s->flags & ~GB_WDDM_SUBMIT_RESUBMISSION;
	/* Paging work happens synchronously at BuildPagingBuffer. */
	if (f & GB_WDDM_SUBMIT_PAGING)
		return !(f & ~(GB_WDDM_SUBMIT_PAGING | GB_WDDM_SUBMIT_SWITCH |
			       GB_WDDM_SUBMIT_NULL_RENDERING)) ?
			STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
	/* Empty DMA: MMIO flip, context switch, null rendering, or sync/fence packet. */
	if (s->dma_start == s->dma_end)
		return STATUS_SUCCESS;
	if (f & GB_WDDM_SUBMIT_SWITCH)
		return STATUS_NOT_SUPPORTED;
	if (s->dma_end - s->dma_start != GB_WDDM_DMA_SIZE || !s->data ||
	    s->start > s->end || s->end > s->size ||
	    s->end - s->start < sizeof(u32) || (s->start & 3U) != 0)
		return STATUS_INVALID_PARAMETER;
	magic = *(const u32 *)((const u8 *)s->data + s->start);
	if (f & (GB_WDDM_SUBMIT_PRESENT | GB_WDDM_SUBMIT_REDIRECTED_PRESENT)) {
		if (magic == GB_WDDM_DMA_PRESENT_MAGIC) {
			if (s->end - s->start < sizeof(*s->data))
				return STATUS_INVALID_PARAMETER;
			if (!(f & GB_WDDM_SUBMIT_NULL_RENDERING))
				*out = (const struct gb_wddm_dma_present *)
					((const u8 *)s->data + s->start);
			return STATUS_SUCCESS;
		}
		if ((f & GB_WDDM_SUBMIT_REDIRECTED_PRESENT) &&
		    magic == GB_WDDM_DMA_NOOP_MAGIC)
			return STATUS_SUCCESS;
		return STATUS_INVALID_PARAMETER;
	}
	if (f == 0U || f == GB_WDDM_SUBMIT_NULL_RENDERING)
		return (magic == GB_WDDM_DMA_NOOP_MAGIC) ?
			STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	return STATUS_NOT_SUPPORTED;
}

static inline NTSTATUS gb_wddm_collect_clips(struct gb_wddm_dma_present *cmd,
					    const struct gb_wddm_rect *clips,
					    u32 first, u32 total)
{
	if (!total) {
		clips = &cmd->to;
		total = 1;
	}
	if (!clips || first >= total)
		return STATUS_INVALID_PARAMETER;
	cmd->count = total - first;
	if (cmd->count > GB_WDDM_MAX_CLIPS)
		cmd->count = GB_WDDM_MAX_CLIPS;
	memcpy(cmd->clips, clips + first, cmd->count * sizeof(*clips));
	return STATUS_SUCCESS;
}

static inline bool gb_wddm_valid_rect(const struct gb_wddm_rect *r)
{
	return r->left < r->right && r->top < r->bottom &&
		(s64)r->right - r->left <= GB_WDDM_MAX_DIMENSION &&
		(s64)r->bottom - r->top <= GB_WDDM_MAX_DIMENSION;
}

static inline bool gb_wddm_inside(const struct gb_wddm_rect *r,
				   const struct gb_wddm_surface *s)
{
	return gb_wddm_valid_rect(r) && r->left >= 0 && r->top >= 0 &&
		(u32)r->right <= s->width && (u32)r->bottom <= s->height;
}

static inline NTSTATUS gb_wddm_validate_copy(const struct gb_wddm_dma_present *cmd,
					     const struct gb_wddm_surface *src,
					     const struct gb_wddm_surface *dst)
{
	u32 i;

	if (cmd->flags != GB_WDDM_BLT && cmd->flags != GB_WDDM_COLOR_FILL)
		return STATUS_NOT_SUPPORTED;
	if (cmd->magic != GB_WDDM_DMA_PRESENT_MAGIC || !cmd->dst ||
	    !!cmd->src != (cmd->flags == GB_WDDM_BLT) ||
	    !cmd->count || cmd->count > GB_WDDM_MAX_CLIPS ||
	    !gb_wddm_valid_surface(dst) || !gb_wddm_valid_rect(&cmd->to))
		return STATUS_INVALID_PARAMETER;
	if (cmd->flags == GB_WDDM_BLT) {
		if (!gb_wddm_valid_surface(src) || !gb_wddm_inside(&cmd->from, src))
			return STATUS_INVALID_PARAMETER;
		if (dst->pixels != GB_WDDM_BGRA8)
			return STATUS_NOT_SUPPORTED;
		/* A stretched or fragmented in-place copy requires a snapshot. */
		if (cmd->src == cmd->dst &&
		    (cmd->count != 1 ||
		     cmd->from.right - cmd->from.left != cmd->to.right - cmd->to.left ||
		     cmd->from.bottom - cmd->from.top != cmd->to.bottom - cmd->to.top))
			return STATUS_NOT_SUPPORTED;
	}
	for (i = 0; i < cmd->count; i++) {
		const struct gb_wddm_rect *r = &cmd->clips[i];

		if (!gb_wddm_inside(r, dst) ||
		    r->left < cmd->to.left || r->top < cmd->to.top ||
		    r->right > cmd->to.right || r->bottom > cmd->to.bottom)
			return STATUS_INVALID_PARAMETER;
	}
	return STATUS_SUCCESS;
}

static inline u32 gb_wddm_pixel(u32 p, enum gb_wddm_pixels pixels)
{
	switch (pixels) {
	case GB_WDDM_RGBA8:
		return (p & 0xff00ff00U) | (p & 0xffU) << 16 | (p >> 16 & 0xffU);
	case GB_WDDM_RGB10A2:
		return 0xff000000U | (p >> 2 & 0xffU) << 16 | (p >> 12 & 0xffU) << 8 | (p >> 22 & 0xffU);
	default:
		return p;
	}
}

static inline void gb_wddm_row(u32 *d, const u32 *s, u32 n, enum gb_wddm_pixels pixels)
{
	u32 x;

	if (pixels == GB_WDDM_BGRA8) {
		memmove(d, s, (size_t)n * 4U);
		return;
	}
	for (x = 0; x < n; x++)
		d[x] = gb_wddm_pixel(s[x], pixels);
}

/* Validate every clip and both complete mappings before the first store. */
static inline NTSTATUS gb_wddm_blit(const struct gb_wddm_dma_present *cmd,
				    const struct gb_wddm_surface *src,
				    const struct gb_wddm_surface *dst)
{
	NTSTATUS status = gb_wddm_validate_copy(cmd, src, dst);
	u32 i, sw = 0, sh = 0, dw, dh;
	bool backwards = false;

	if (!NT_SUCCESS(status))
		return status;
	if (!dst->kva || dst->kva_len < dst->size)
		return STATUS_INVALID_PARAMETER;
	if (cmd->flags == GB_WDDM_BLT) {
		if (!src->kva || src->kva_len < src->size)
			return STATUS_INVALID_PARAMETER;
		sw = cmd->from.right - cmd->from.left;
		sh = cmd->from.bottom - cmd->from.top;
		backwards = cmd->src == cmd->dst && cmd->to.top > cmd->from.top;
	}
	dw = cmd->to.right - cmd->to.left;
	dh = cmd->to.bottom - cmd->to.top;
	for (i = 0; i < cmd->count; i++) {
		const struct gb_wddm_rect *r = &cmd->clips[i];
		u32 y, x, n = r->right - r->left;

		for (y = 0; y < (u32)(r->bottom - r->top); y++) {
			s32 dy = backwards ? r->bottom - 1 - (s32)y : r->top + (s32)y;
			u32 *d = (u32 *)(dst->kva + (size_t)dy * dst->pitch) + r->left;
			const u32 *s;
			u32 sy, x0 = r->left - cmd->to.left;

			if (cmd->flags == GB_WDDM_COLOR_FILL) {
				for (x = 0; x < n; x++)
					d[x] = cmd->color;
				continue;
			}
			sy = cmd->from.top + (dy - cmd->to.top) * sh / dh;
			s = (const u32 *)(src->kva + (size_t)sy * src->pitch) + cmd->from.left;
			if (sw == dw)
				gb_wddm_row(d, s + x0, n, src->pixels);
			else
				for (x = 0; x < n; x++)
					d[x] = gb_wddm_pixel(s[(x0 + x) * sw / dw], src->pixels);
		}
	}
	return STATUS_SUCCESS;
}

#endif /* GB_NT_WDDM_BLIT_H */
