/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Exceptions of drivers, the parts that need the registers (seh.c has the rest), and the
 * memory functions drivers call: a bad address in those is an exception in the driver.
 */
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/nospec-branch.h>
#include <asm/ibt.h>
#include <asm/smap.h>

#include "seh_layout.h"

	.text

/* What a probe returns to instead of the probed function: straight back to its caller. */
SYM_FUNC_START(gb_seh_skip_function)
	ENDBR
	RET
SYM_FUNC_END(gb_seh_skip_function)

/*
 * void NTAPI gb_win64_raise_status(NTSTATUS status)
 * void NTAPI gb_win64_raise_record(PEXCEPTION_RECORD record)
 *   Called by drivers. Only registers a function may change are lost here, so the caller's
 *   frame can be unwound from what is stored.
 */
SYM_FUNC_START(gb_win64_raise_status)
	ENDBR
	movl	$GB_SEH_STATUS, %r11d
	jmp	.Lgb_raise
SYM_FUNC_END(gb_win64_raise_status)

SYM_FUNC_START(gb_win64_raise_record)
	ENDBR
	movl	$GB_SEH_RECORD, %r11d
.Lgb_raise:
	movq	%rsp, %r10
	pushfq
	popq	%rax
	subq	$(GB_SEH_TRAP_SIZE + 8), %rsp	/* 16-byte alignment: the entry had 8 */
	movq	%r15, 0x00(%rsp)
	movq	%r14, 0x08(%rsp)
	movq	%r13, 0x10(%rsp)
	movq	%r12, 0x18(%rsp)
	movq	%rbp, 0x20(%rsp)
	movq	%rbx, 0x28(%rsp)
	movq	%r9,  0x40(%rsp)
	movq	%r8,  0x48(%rsp)
	movq	%rcx, 0x58(%rsp)
	movq	%rsi, 0x68(%rsp)
	movq	%rdi, 0x70(%rsp)
	movq	%rax, 0x90(%rsp)		/* flags */
	movq	%r11, GB_SEH_TRAP_KIND(%rsp)
	movq	%rcx, GB_SEH_TRAP_VALUE(%rsp)
	xorl	%eax, %eax
	movq	%rax, 0x30(%rsp)		/* r11, r10, rax, rdx */
	movq	%rax, 0x38(%rsp)
	movq	%rax, 0x50(%rsp)
	movq	%rax, 0x60(%rsp)
	movq	%rax, GB_SEH_TRAP_ERROR(%rsp)
	movq	(%r10), %rax
	movq	%rax, 0x80(%rsp)		/* the caller's address */
	leaq	8(%r10), %rax
	movq	%rax, 0x98(%rsp)		/* and its stack pointer */
	movq	%rsp, %rdi
	jmp	.Lgb_run
SYM_FUNC_END(gb_win64_raise_record)
STACK_FRAME_NON_STANDARD(gb_win64_raise_status)
STACK_FRAME_NON_STANDARD(gb_win64_raise_record)

/* A fault in a driver goes on here, on its stack, with a struct gb_seh_trap in rdi. */
SYM_FUNC_START(gb_win64_fault_entry)
	ENDBR
.Lgb_run:
	ASM_CLAC
	cld
	subq	$GB_SEH_WORK_SIZE, %rsp
	andq	$-16, %rsp
	movq	%rsp, %rsi
	movaps	%xmm0,  (GB_CONTEXT_XMM + 0x00)(%rsi)
	movaps	%xmm1,  (GB_CONTEXT_XMM + 0x10)(%rsi)
	movaps	%xmm2,  (GB_CONTEXT_XMM + 0x20)(%rsi)
	movaps	%xmm3,  (GB_CONTEXT_XMM + 0x30)(%rsi)
	movaps	%xmm4,  (GB_CONTEXT_XMM + 0x40)(%rsi)
	movaps	%xmm5,  (GB_CONTEXT_XMM + 0x50)(%rsi)
	movaps	%xmm6,  (GB_CONTEXT_XMM + 0x60)(%rsi)
	movaps	%xmm7,  (GB_CONTEXT_XMM + 0x70)(%rsi)
	movaps	%xmm8,  (GB_CONTEXT_XMM + 0x80)(%rsi)
	movaps	%xmm9,  (GB_CONTEXT_XMM + 0x90)(%rsi)
	movaps	%xmm10, (GB_CONTEXT_XMM + 0xa0)(%rsi)
	movaps	%xmm11, (GB_CONTEXT_XMM + 0xb0)(%rsi)
	movaps	%xmm12, (GB_CONTEXT_XMM + 0xc0)(%rsi)
	movaps	%xmm13, (GB_CONTEXT_XMM + 0xd0)(%rsi)
	movaps	%xmm14, (GB_CONTEXT_XMM + 0xe0)(%rsi)
	movaps	%xmm15, (GB_CONTEXT_XMM + 0xf0)(%rsi)
	call	gb_seh_run
	ud2					/* nobody handled it: a kernel bug */
SYM_FUNC_END(gb_win64_fault_entry)
STACK_FRAME_NON_STANDARD(gb_win64_fault_entry)

/*
 * void gb_win64_restore_context(const struct gb_win_context *context)
 *   Goes on with these registers. The context lies further down on the same stack, and an
 *   interrupt may use everything below the stack pointer, so that one moves last.
 */
SYM_FUNC_START(gb_win64_restore_context)
	movaps	(GB_CONTEXT_XMM + 0x00)(%rdi), %xmm0
	movaps	(GB_CONTEXT_XMM + 0x10)(%rdi), %xmm1
	movaps	(GB_CONTEXT_XMM + 0x20)(%rdi), %xmm2
	movaps	(GB_CONTEXT_XMM + 0x30)(%rdi), %xmm3
	movaps	(GB_CONTEXT_XMM + 0x40)(%rdi), %xmm4
	movaps	(GB_CONTEXT_XMM + 0x50)(%rdi), %xmm5
	movaps	(GB_CONTEXT_XMM + 0x60)(%rdi), %xmm6
	movaps	(GB_CONTEXT_XMM + 0x70)(%rdi), %xmm7
	movaps	(GB_CONTEXT_XMM + 0x80)(%rdi), %xmm8
	movaps	(GB_CONTEXT_XMM + 0x90)(%rdi), %xmm9
	movaps	(GB_CONTEXT_XMM + 0xa0)(%rdi), %xmm10
	movaps	(GB_CONTEXT_XMM + 0xb0)(%rdi), %xmm11
	movaps	(GB_CONTEXT_XMM + 0xc0)(%rdi), %xmm12
	movaps	(GB_CONTEXT_XMM + 0xd0)(%rdi), %xmm13
	movaps	(GB_CONTEXT_XMM + 0xe0)(%rdi), %xmm14
	movaps	(GB_CONTEXT_XMM + 0xf0)(%rdi), %xmm15
	movq	GB_CONTEXT_RSP(%rdi), %rax
	movq	GB_CONTEXT_RIP(%rdi), %rcx
	movq	%rcx, -0x08(%rax)
	movl	GB_CONTEXT_FLAGS(%rdi), %ecx
	movq	%rcx, -0x10(%rax)
	movq	GB_CONTEXT_RAX(%rdi), %rcx
	movq	%rcx, -0x18(%rax)
	movq	GB_CONTEXT_RDI(%rdi), %rcx
	movq	%rcx, -0x20(%rax)
	movq	GB_CONTEXT_RCX(%rdi), %rcx
	movq	GB_CONTEXT_RDX(%rdi), %rdx
	movq	GB_CONTEXT_RBX(%rdi), %rbx
	movq	GB_CONTEXT_RBP(%rdi), %rbp
	movq	GB_CONTEXT_RSI(%rdi), %rsi
	movq	(GB_CONTEXT_R8 + 0x00)(%rdi), %r8
	movq	(GB_CONTEXT_R8 + 0x08)(%rdi), %r9
	movq	(GB_CONTEXT_R8 + 0x10)(%rdi), %r10
	movq	(GB_CONTEXT_R8 + 0x18)(%rdi), %r11
	movq	(GB_CONTEXT_R8 + 0x20)(%rdi), %r12
	movq	(GB_CONTEXT_R8 + 0x28)(%rdi), %r13
	movq	(GB_CONTEXT_R8 + 0x30)(%rdi), %r14
	movq	(GB_CONTEXT_R8 + 0x38)(%rdi), %r15
	leaq	-0x20(%rax), %rsp
	popq	%rdi
	popq	%rax
	popfq					/* with the driver's access to user memory (AC) */
	RET
SYM_FUNC_END(gb_win64_restore_context)
STACK_FRAME_NON_STANDARD(gb_win64_restore_context)

/*
 * u64 gb_win64_seh_call(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, bool user_access)
 *   Calls a handler, filter or __finally block of a driver.
 */
SYM_FUNC_START(gb_win64_seh_call)
	pushq	%rbp
	movq	%rsp, %rbp
	pushfq
	andq	$-16, %rsp
	subq	$32, %rsp
	movq	%rdi, %r11
	movl	%r9d, %eax
	movq	%r8, %r9
	movq	%rcx, %r8
	movq	%rsi, %rcx
	testl	%eax, %eax
	jz	1f
	ASM_STAC
1:
	CALL_NOSPEC r11
	leaq	-8(%rbp), %rsp
	popfq
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_seh_call)
STACK_FRAME_NON_STANDARD(gb_win64_seh_call)

/*
 * void NTAPI gb_win64_probe_for_read(const void *address, SIZE_T length, ULONG alignment)
 * void NTAPI gb_win64_probe_for_write(PVOID address, SIZE_T length, ULONG alignment)
 *   The check returns a status; anything but success is raised as if the driver's call did it.
 */
.macro GB_PROBE name, check
SYM_FUNC_START(\name)
	ENDBR
	subq	$40, %rsp
	call	\check
	addq	$40, %rsp
	testl	%eax, %eax
	jnz	1f
	RET
1:
	movl	%eax, %ecx
	jmp	gb_win64_raise_status
SYM_FUNC_END(\name)
STACK_FRAME_NON_STANDARD(\name)
.endm

GB_PROBE gb_win64_probe_for_read, gb_probe_for_read
GB_PROBE gb_win64_probe_for_write, gb_probe_for_write
/* MmProbeAndLockPages and MmProbeAndLockProcessPages: up to four arguments, in registers */
GB_PROBE gb_win64_probe_and_lock, gb_mdl_probe_and_lock
GB_PROBE gb_win64_probe_and_lock_process, gb_mdl_probe_and_lock_process

/*
 * Functions that can raise an exception: up to eight arguments. The status of the exception is the upper half of what they
 * return, and the exception is raised at the call of the driver.
 */
.macro GB_RAISING name, function
SYM_FUNC_START(\name)
	ENDBR
	subq	$0x48, %rsp
	movq	0x70(%rsp), %rax
	movq	%rax, 0x20(%rsp)
	movq	0x78(%rsp), %rax
	movq	%rax, 0x28(%rsp)
	movq	0x80(%rsp), %rax
	movq	%rax, 0x30(%rsp)
	movq	0x88(%rsp), %rax
	movq	%rax, 0x38(%rsp)
	call	\function
	addq	$0x48, %rsp
	movq	%rax, %rcx
	shrq	$32, %rcx
	jnz	1f
	RET
1:
	jmp	gb_win64_raise_status
SYM_FUNC_END(\name)
STACK_FRAME_NON_STANDARD(\name)
.endm

GB_RAISING gb_win64_cc_initialize, gb_cc_initialize
GB_RAISING gb_win64_cc_copy_read, gb_cc_copy_read
GB_RAISING gb_win64_cc_async_copy_read, gb_cc_async_copy_read
GB_RAISING gb_win64_cc_fast_copy_read, gb_cc_fast_copy_read
GB_RAISING gb_win64_cc_copy_write, gb_cc_copy_write
GB_RAISING gb_win64_cc_fast_copy_write, gb_cc_fast_copy_write
GB_RAISING gb_win64_cc_zero_data, gb_cc_zero_data
GB_RAISING gb_win64_cc_mdl_read, gb_cc_mdl_read
GB_RAISING gb_win64_cc_prepare_mdl_write, gb_cc_prepare_mdl_write

SYM_FUNC_START(gb_win64_raise_access_violation)
	ENDBR
	movl	$0xC0000005, %ecx
	jmp	gb_win64_raise_status
SYM_FUNC_END(gb_win64_raise_access_violation)

SYM_FUNC_START(gb_win64_raise_misalignment)
	ENDBR
	movl	$0x80000002, %ecx
	jmp	gb_win64_raise_status
SYM_FUNC_END(gb_win64_raise_misalignment)

/*
 * Memory functions of drivers. They leave the stack alone, so a fault in them unwinds like one
 * at the call. Between gb_seh_rep_start and gb_seh_rep_end, r10 and r11 hold the rdi and rsi
 * that belong to the caller.
 */
SYM_CODE_START_NOALIGN(gb_seh_rep_start)
	ANNOTATE_NOENDBR
	int3
SYM_CODE_END(gb_seh_rep_start)

/* PVOID NTAPI gb_driver_memcpy(PVOID dst, const void *src, SIZE_T n) */
SYM_FUNC_START(gb_driver_memcpy)
	ENDBR
.Lgb_forward:
	movq	%rdi, %r10
	movq	%rsi, %r11
	movq	%rcx, %rax
	movq	%rcx, %rdi
	movq	%rdx, %rsi
	movq	%r8, %rcx
	rep movsb
	movq	%r10, %rdi
	movq	%r11, %rsi
	RET
SYM_FUNC_END(gb_driver_memcpy)

/* PVOID NTAPI gb_driver_memset(PVOID dst, int c, SIZE_T n) */
SYM_FUNC_START(gb_driver_memset)
	ENDBR
.Lgb_fill:
	movq	%rdi, %r10
	movq	%rsi, %r11
	movq	%rcx, %r9
	movq	%rcx, %rdi
	movl	%edx, %eax
	movq	%r8, %rcx
	rep stosb
	movq	%r9, %rax
	movq	%r10, %rdi
	RET
SYM_FUNC_END(gb_driver_memset)

SYM_CODE_START_NOALIGN(gb_seh_rep_end)
	ANNOTATE_NOENDBR
	int3
SYM_CODE_END(gb_seh_rep_end)

/* void NTAPI gb_driver_zero_memory(PVOID dst, SIZE_T n) */
SYM_FUNC_START(gb_driver_zero_memory)
	ENDBR
	movq	%rdx, %r8
	xorl	%edx, %edx
	jmp	.Lgb_fill
SYM_FUNC_END(gb_driver_zero_memory)

/* void NTAPI gb_driver_fill_memory(PVOID dst, SIZE_T n, UCHAR c) */
SYM_FUNC_START(gb_driver_fill_memory)
	ENDBR
	xchgq	%rdx, %r8
	jmp	.Lgb_fill
SYM_FUNC_END(gb_driver_fill_memory)

/* PVOID NTAPI gb_driver_memmove(PVOID dst, const void *src, SIZE_T n) */
SYM_FUNC_START(gb_driver_memmove)
	ENDBR
	movq	%rcx, %r9
	subq	%rdx, %r9
	cmpq	%r8, %r9
	jae	.Lgb_forward		/* the start of dst is not inside src */
	movq	%rcx, %rax
1:
	subq	$8, %r8
	jb	2f
	movq	(%rdx,%r8), %r9
	movq	%r9, (%rcx,%r8)
	jmp	1b
2:
	addq	$8, %r8
	jz	4f
3:
	movb	-1(%rdx,%r8), %r9b
	movb	%r9b, -1(%rcx,%r8)
	decq	%r8
	jnz	3b
4:
	RET
SYM_FUNC_END(gb_driver_memmove)

/* int NTAPI gb_driver_memcmp(const void *a, const void *b, SIZE_T n) */
SYM_FUNC_START(gb_driver_memcmp)
	ENDBR
	xorl	%r9d, %r9d
1:
	cmpq	$8, %r8
	jb	2f
	movq	(%rcx,%r9), %rax
	cmpq	(%rdx,%r9), %rax
	jne	2f
	addq	$8, %r9
	subq	$8, %r8
	jmp	1b
2:
	testq	%r8, %r8
	jz	3f
	movzbl	(%rcx,%r9), %eax
	movzbl	(%rdx,%r9), %r10d
	incq	%r9
	decq	%r8
	subl	%r10d, %eax
	jz	2b
	RET
3:
	xorl	%eax, %eax
	RET
SYM_FUNC_END(gb_driver_memcmp)

SYM_CODE_START_NOALIGN(gb_seh_leaf_end)
	ANNOTATE_NOENDBR
	int3
SYM_CODE_END(gb_seh_leaf_end)
