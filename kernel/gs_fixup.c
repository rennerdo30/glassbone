// SPDX-License-Identifier: GPL-2.0-only
/*
 * Load-time binding of the Windows per-processor reads in kernel images.
 *
 * Windows kernel code finds the current thread through the KPCR at GS:
 * KeGetCurrentThread() is `mov reg, gs:[0x188]` (KPRCB.CurrentThread) and
 * the current TEB is `mov reg, gs:[0x30]` (KPCR.Used_Self). In Linux ring 0
 * GS points at Linux's per-CPU area, so these reads would return Linux data.
 *
 * Each such 9-byte instruction (65 REX.W 8B /r with a disp32-only address)
 * is rewritten at load time into a 5-byte call to a per-register stub plus a
 * 4-byte NOP. The stub saves the flags and the caller-saved registers, calls
 * a C helper that returns the emulated object, and puts the result into the
 * destination register. The stubs live in a page behind the image so every
 * call site reaches them with a rel32 displacement.
 */
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/mm.h>

#include "gs_fixup.h"
#include "nt_ps.h"
#include "pe_loader.h"

/* The three KPCR reads that are bound */
#define GB_GS_KPCR_CURRENT_THREAD 0x188U /* KPCR.Prcb.CurrentThread */
#define GB_GS_KPCR_USED_SELF      0x30U  /* KPCR.Used_Self: the user TEB */
#define GB_GS_KPCR_CPU_NUMBER     0x1A4U /* KPCR.Prcb.Number (KeGetCurrentProcessorNumber) */

enum gb_gs_kind {
	GB_GS_KIND_THREAD,
	GB_GS_KIND_TEB,
	GB_GS_KIND_CPU,
	GB_GS_KIND_COUNT,
};

/* Instruction encoding of `mov r64/r32, gs:[disp32]` */
#define GB_GS_PREFIX          0x65
#define GB_GS_REX_BASE        0x40
#define GB_GS_REX_W           0x48
#define GB_GS_REX_R           0x04
#define GB_GS_OPCODE_MOV_LOAD 0x8B
#define GB_GS_MODRM_SIB_MASK  0xC7 /* mod and rm bits */
#define GB_GS_MODRM_SIB       0x04 /* mod 00, rm 100: a SIB byte follows */
#define GB_GS_SIB_DISP32_ONLY 0x25 /* no index, no base: disp32 */
#define GB_GS_MIN_INSN_LEN    8
#define GB_GS_INSN_LEN        9
#define GB_GS_REG_RSP         4

/* x86 instruction bytes used for the rewrite and the stubs */
#define X86_CALL_REL32 0xE8
#define X86_CALL_LEN   5
#define X86_PUSHFQ     0x9C
#define X86_POPFQ      0x9D
#define X86_RET        0xC3
#define X86_PUSH_RAX   0x50
#define X86_POP_RAX    0x58
#define X86_REX_B      0x41
#define X86_REX_W      0x48
#define X86_REX_WB     0x49

/* One 128-byte stub per kind and destination register */
#define GB_GS_REGS      16
#define GB_GS_STUB_SIZE 128

/* Caller-saved registers in push order: rax rcx rdx rsi rdi r8 r9 r10 r11 */
static const u8 gb_gs_saved_regs[] = { 0, 1, 2, 6, 7, 8, 9, 10, 11 };

static u64 gb_gs_current_thread(void)
{
	return (u64)(uintptr_t)gb_ps_current_thread();
}

static u64 gb_gs_current_teb(void)
{
	PETHREAD thread = gb_ps_current_thread();

	if (!thread)
		return 0;
	return *(u64 *)gb_ps_field(thread, gb_ps_layout.kthread_teb);
}

static u64 gb_gs_current_cpu(void)
{
	return (u64)raw_smp_processor_id();
}

static u8 *gb_gs_emit(u8 *p, const u8 *bytes, size_t n)
{
	memcpy(p, bytes, n);
	return p + n;
}

static u8 *gb_gs_emit_push(u8 *p, u8 reg)
{
	if (reg >= 8)
		*p++ = X86_REX_B;
	*p++ = X86_PUSH_RAX + (reg & 7);
	return p;
}

static u8 *gb_gs_emit_pop(u8 *p, u8 reg)
{
	if (reg >= 8)
		*p++ = X86_REX_B;
	*p++ = X86_POP_RAX + (reg & 7);
	return p;
}

/* Stack slot of a saved register, counted from rsp after all pushes */
static int gb_gs_saved_slot(u8 reg)
{
	int i, n = ARRAY_SIZE(gb_gs_saved_regs);

	for (i = 0; i < n; i++) {
		if (gb_gs_saved_regs[i] == reg)
			return (n - 1 - i) * 8;
	}
	return -1;
}

static void gb_gs_emit_stub(u8 *p, u8 reg, u64 (*helper)(void))
{
	/* push rbp; mov rbp, rsp; and rsp, -16 (16-byte aligned call) */
	static const u8 align_enter[] = { 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0 };
	/* mov rsp, rbp; pop rbp */
	static const u8 align_leave[] = { 0x48, 0x89, 0xEC, 0x5D };
	/* call rax */
	static const u8 call_rax[] = { 0xFF, 0xD0 };
	u64 target = (u64)(uintptr_t)helper;
	int slot = gb_gs_saved_slot(reg);
	int i;

	*p++ = X86_PUSHFQ;
	for (i = 0; i < (int)ARRAY_SIZE(gb_gs_saved_regs); i++)
		p = gb_gs_emit_push(p, gb_gs_saved_regs[i]);
	p = gb_gs_emit(p, align_enter, sizeof(align_enter));
	/* movabs rax, helper */
	*p++ = X86_REX_W;
	*p++ = 0xB8;
	memcpy(p, &target, sizeof(target));
	p += sizeof(target);
	p = gb_gs_emit(p, call_rax, sizeof(call_rax));
	p = gb_gs_emit(p, align_leave, sizeof(align_leave));
	if (slot >= 0) {
		/* mov [rsp + slot], rax: the pops below load the result */
		static const u8 store[] = { 0x48, 0x89, 0x44, 0x24 };

		p = gb_gs_emit(p, store, sizeof(store));
		*p++ = (u8)slot;
	} else {
		/* mov reg, rax for the callee-saved registers */
		*p++ = reg >= 8 ? X86_REX_WB : X86_REX_W;
		*p++ = 0x89;
		*p++ = 0xC0 | (reg & 7);
	}
	for (i = ARRAY_SIZE(gb_gs_saved_regs) - 1; i >= 0; i--)
		p = gb_gs_emit_pop(p, gb_gs_saved_regs[i]);
	*p++ = X86_POPFQ;
	*p = X86_RET;
}

static u8 *gb_gs_stub(u8 *stubs, enum gb_gs_kind kind, u8 reg)
{
	return stubs + ((size_t)kind * GB_GS_REGS + reg) * GB_GS_STUB_SIZE;
}

/* Decodes a GS read at p (remaining bytes = avail); returns its kind or GB_GS_KIND_COUNT. */
static enum gb_gs_kind gb_gs_match(const u8 *p, u32 avail, u8 *reg, u32 *insn_len)
{
	u32 disp;

	if (avail < GB_GS_MIN_INSN_LEN || p[0] != GB_GS_PREFIX)
		return GB_GS_KIND_COUNT;

	/* 8-byte 32-bit load: 65 8B /r 25 disp32 (regs 0..7) */
	if (p[1] == GB_GS_OPCODE_MOV_LOAD &&
	    (p[2] & GB_GS_MODRM_SIB_MASK) == GB_GS_MODRM_SIB &&
	    p[3] == GB_GS_SIB_DISP32_ONLY) {
		memcpy(&disp, p + 4, sizeof(disp));
		if (disp == GB_GS_KPCR_CPU_NUMBER) {
			*reg = (p[2] >> 3) & 7;
			*insn_len = 8;
			return GB_GS_KIND_CPU;
		}
		return GB_GS_KIND_COUNT;
	}

	/* 9-byte REX load: 65 REX 8B /r 25 disp32 */
	if (avail < GB_GS_INSN_LEN)
		return GB_GS_KIND_COUNT;
	if ((p[1] & ~GB_GS_REX_R) == GB_GS_REX_BASE &&
	    p[2] == GB_GS_OPCODE_MOV_LOAD &&
	    (p[3] & GB_GS_MODRM_SIB_MASK) == GB_GS_MODRM_SIB &&
	    p[4] == GB_GS_SIB_DISP32_ONLY) {
		memcpy(&disp, p + 5, sizeof(disp));
		if (disp == GB_GS_KPCR_CPU_NUMBER) {
			*reg = ((p[3] >> 3) & 7) | ((p[1] & GB_GS_REX_R) ? 8 : 0);
			*insn_len = 9;
			return GB_GS_KIND_CPU;
		}
		return GB_GS_KIND_COUNT;
	}
	if ((p[1] & ~GB_GS_REX_R) != GB_GS_REX_W ||
	    p[2] != GB_GS_OPCODE_MOV_LOAD || (p[3] & GB_GS_MODRM_SIB_MASK) != GB_GS_MODRM_SIB ||
	    p[4] != GB_GS_SIB_DISP32_ONLY)
		return GB_GS_KIND_COUNT;
	memcpy(&disp, p + 5, sizeof(disp));
	*reg = ((p[3] >> 3) & 7) | ((p[1] & GB_GS_REX_R) ? 8 : 0);
	*insn_len = 9;
	if (disp == GB_GS_KPCR_CURRENT_THREAD)
		return GB_GS_KIND_THREAD;
	if (disp == GB_GS_KPCR_USED_SELF)
		return GB_GS_KIND_TEB;
	if (disp == GB_GS_KPCR_CPU_NUMBER)
		return GB_GS_KIND_CPU;
	return GB_GS_KIND_COUNT;
}

int gb_gs_fixup_image(u8 *base, u32 image_size, u8 *stubs, const char *name)
{
	/* 3-byte NOP: nop dword [rax]; 4-byte NOP: nop dword [rax+0] */
	static const u8 nop3[] = { 0x0F, 0x1F, 0x00 };
	static const u8 nop4[] = { 0x0F, 0x1F, 0x40, 0x00 };
	static u64 (*const helpers[GB_GS_KIND_COUNT])(void) = {
		[GB_GS_KIND_THREAD] = gb_gs_current_thread,
		[GB_GS_KIND_TEB] = gb_gs_current_teb,
		[GB_GS_KIND_CPU] = gb_gs_current_cpu,
	};
	const struct pe_dos_header *dos = (const struct pe_dos_header *)base;
	const struct pe_file_header *fh =
		(const struct pe_file_header *)(base + dos->e_lfanew + sizeof(u32));
	const struct pe_section_header *secs =
		(const struct pe_section_header *)(base + dos->e_lfanew + sizeof(u32) +
						   sizeof(*fh) + fh->SizeOfOptionalHeader);
	unsigned int counts[GB_GS_KIND_COUNT] = { 0 };
	int kind, reg;
	u16 i;

	BUILD_BUG_ON(GB_GS_KIND_COUNT * GB_GS_REGS * GB_GS_STUB_SIZE > GB_GS_STUB_AREA_SIZE);

	for (kind = 0; kind < GB_GS_KIND_COUNT; kind++)
		for (reg = 0; reg < GB_GS_REGS; reg++)
			if (reg != GB_GS_REG_RSP)
				gb_gs_emit_stub(gb_gs_stub(stubs, kind, reg), reg, helpers[kind]);

	for (i = 0; i < fh->NumberOfSections; i++) {
		u32 start = secs[i].VirtualAddress;
		u32 size = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
		u32 off;

		if (!(secs[i].Characteristics & PE_SCN_MEM_EXECUTE) || start >= image_size)
			continue;
		size = min(size, image_size - start);
		for (off = 0; off + GB_GS_MIN_INSN_LEN <= size; off++) {
			u8 *insn = base + start + off;
			enum gb_gs_kind k;
			u8 dst;
			u32 ilen = 0;
			s64 rel;
			s32 rel32;

			k = gb_gs_match(insn, size - off, &dst, &ilen);
			if (k == GB_GS_KIND_COUNT)
				continue;
			if (dst == GB_GS_REG_RSP) {
				pr_warn("glassbone: %s+%#x loads rsp from gs; left unbound\n",
					name, start + off);
				continue;
			}
			rel = (s64)(gb_gs_stub(stubs, k, dst) - (insn + X86_CALL_LEN));
			if (rel != (s32)rel)
				return -ERANGE;
			rel32 = (s32)rel;
			insn[0] = X86_CALL_REL32;
			memcpy(insn + 1, &rel32, sizeof(rel32));
			if (ilen == 8)
				memcpy(insn + X86_CALL_LEN, nop3, sizeof(nop3));
			else
				memcpy(insn + X86_CALL_LEN, nop4, sizeof(nop4));
			counts[k]++;
			off += ilen - 1;
		}
	}
	if (counts[GB_GS_KIND_THREAD] || counts[GB_GS_KIND_TEB] || counts[GB_GS_KIND_CPU])
		pr_info("glassbone: %s: bound %u KTHREAD, %u TEB, %u CPU reads\n", name,
			counts[GB_GS_KIND_THREAD], counts[GB_GS_KIND_TEB], counts[GB_GS_KIND_CPU]);
	return (int)(counts[GB_GS_KIND_THREAD] + counts[GB_GS_KIND_TEB] + counts[GB_GS_KIND_CPU]);
}
