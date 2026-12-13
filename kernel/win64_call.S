/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Windows x64 (ms_abi) Ring-0 call trampolines with guaranteed 16-byte stack
 * alignment.
 *
 * Linux x86_64 kernels build with -mpreferred-stack-boundary=3 (8-byte stack
 * alignment), whereas the Microsoft x64 ABI requires RSP % 16 == 0 before
 * CALL (so RSP % 16 == 8 at callee entry) plus 32 bytes of shadow/home space.
 * PE64 kernel drivers executing aligned SSE/XMM instructions such as
 * `movaps [rsp+0x40], xmm0` fault with #GP(0) if RSP is only 8-byte aligned.
 */
#include <linux/linkage.h>
#include <asm/nospec-branch.h>
#include <asm/ibt.h>

	.text

/*
 * u64 gb_win64_call4_raw(void *fn, u64 a1, u64 a2, u64 a3, u64 a4)
 *   SysV in:  %rdi=fn, %rsi=a1, %rdx=a2, %rcx=a3, %r8=a4
 *   Win64 out: %rcx=a1, %rdx=a2, %r8=a3, %r9=a4, [rsp+0..32)=home space
 */
SYM_FUNC_START(gb_win64_call4_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	andq	$-16, %rsp
	subq	$32, %rsp
	movq	%rdi, %r11
	movq	%r8,  %r9
	movq	%rcx, %r8
	movq	%rsi, %rcx
	CALL_NOSPEC r11
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call4_raw)

/*
 * u64 gb_win64_call6_raw(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6)
 *   SysV in:  %rdi=fn, %rsi=a1, %rdx=a2, %rcx=a3, %r8=a4, %r9=a5, 16(%rbp)=a6
 *   Win64 out: %rcx=a1, %rdx=a2, %r8=a3, %r9=a4, 32(%rsp)=a5, 40(%rsp)=a6
 */
SYM_FUNC_START(gb_win64_call6_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	andq	$-16, %rsp
	subq	$48, %rsp
	movq	%r9, 32(%rsp)
	movq	16(%rbp), %rax
	movq	%rax, 40(%rsp)
	movq	%rdi, %r11
	movq	%r8,  %r9
	movq	%rcx, %r8
	movq	%rsi, %rcx
	CALL_NOSPEC r11
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call6_raw)

/*
 * Win64 math exports (called from Windows PE64 drivers while FPU/SSE is active):
 *   double sqrt(double x)  : %xmm0 -> %xmm0
 *   float  sqrtf(float x)  : %xmm0 -> %xmm0
 */
SYM_FUNC_START(gb_win_sqrt)
	ENDBR
	sqrtsd	%xmm0, %xmm0
	RET
SYM_FUNC_END(gb_win_sqrt)

SYM_FUNC_START(gb_win_sqrtf)
	ENDBR
	sqrtss	%xmm0, %xmm0
	RET
SYM_FUNC_END(gb_win_sqrtf)
