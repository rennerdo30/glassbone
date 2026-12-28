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
#include <linux/objtool.h>
#include <asm/nospec-branch.h>
#include <asm/ibt.h>
#include <asm/smap.h>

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
 * u64 gb_win64_call_varargs_raw(void *fn, const u64 *args, u32 nargs)
 *   SysV in:  %rdi=fn, %rsi=args, %edx=nargs (clamped to 20)
 *   Win64 out: %rcx=args[0], %rdx=args[1], %r8=args[2], %r9=args[3],
 *              32(%rsp)..152(%rsp)=args[4..19]
 */
SYM_FUNC_START(gb_win64_call_varargs_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	andq	$-16, %rsp
	subq	$160, %rsp		/* 32B home + 16*8B stack args (16B aligned) */
	movq	%rdi, %r11		/* fn */
	movl	%edx, %r10d		/* nargs */
	cmpl	$20, %r10d
	jbe	1f
	movl	$20, %r10d
1:
	/* Copy stack args args[4..nargs-1] to 32(%rsp).. */
	cmpl	$4, %r10d
	jbe	3f
	movl	$4, %eax
2:
	movq	(%rsi,%rax,8), %rcx
	movq	%rcx, (%rsp,%rax,8)	/* offset = idx*8 = 32, 40, ... */
	incl	%eax
	cmpl	%r10d, %eax
	jb	2b
3:
	/* Load register args 0..3 (default 0 when idx >= nargs) */
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	cmpl	$1, %r10d
	jb	4f
	movq	0(%rsi), %rcx
	cmpl	$2, %r10d
	jb	4f
	movq	8(%rsi), %rdx
	cmpl	$3, %r10d
	jb	4f
	movq	16(%rsi), %r8
	cmpl	$4, %r10d
	jb	4f
	movq	24(%rsi), %r9
4:
	CALL_NOSPEC r11
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call_varargs_raw)

/*
 * u64 gb_win64_call2_catch_raw(void *fn, u64 a1, u64 a2, u64 save[8])
 *   SysV in: %rdi=fn, %rsi=a1, %rdx=a2, %rcx=save
 *   Saves callee-saved regs + rsp + unwind target into save[0..7], then calls
 *   Win64 fn(a1, a2). If nt_KeBugCheckEx invokes gb_win64_bugcheck_unwind_raw,
 *   control resumes at .Lgb_bc_unwind with %rax = STATUS_UNSUCCESSFUL.
 */
SYM_FUNC_START(gb_win64_call2_catch_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	movq	%rbx,  0(%rcx)
	movq	%rbp,  8(%rcx)
	movq	%r12, 16(%rcx)
	movq	%r13, 24(%rcx)
	movq	%r14, 32(%rcx)
	movq	%r15, 40(%rcx)
	movq	%rsp, 48(%rcx)
	leaq	.Lgb_bc_unwind(%rip), %rax
	movq	%rax, 56(%rcx)
	andq	$-16, %rsp
	subq	$32, %rsp
	movq	%rdi, %r11
	movq	%rsi, %rcx
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	CALL_NOSPEC r11
.Lgb_bc_unwind:
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call2_catch_raw)

/*
 * u64 gb_win64_call_varargs_uac_raw(void *fn, const u64 *args, u32 nargs, u64 save[8],
 *				     void *stack_top)
 *   Same as gb_win64_call_varargs_raw, plus SMAP user-access window (STAC/CLAC)
 *   and bugcheck unwind frame so Microsoft's win32k.sys/win32kbase.sys/win32kfull.sys
 *   can directly access user-mode TEB/PEB/syscall buffers during 0x1000+ syscalls.
 *   The call runs on the stack that ends at stack_top, or on the current one for NULL.
 *   SysV in: %rdi=fn, %rsi=args, %edx=nargs, %rcx=save, %r8=stack_top
 */
SYM_FUNC_START(gb_win64_call_varargs_uac_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	movq	%rbx,  0(%rcx)
	movq	%rbp,  8(%rcx)
	movq	%r12, 16(%rcx)
	movq	%r13, 24(%rcx)
	movq	%r14, 32(%rcx)
	movq	%r15, 40(%rcx)
	movq	%rsp, 48(%rcx)
	leaq	.Lgb_uac_unwind(%rip), %rax
	movq	%rax, 56(%rcx)
	testq	%r8, %r8
	jz	5f
	movq	%r8, %rsp
5:
	andq	$-16, %rsp
	subq	$160, %rsp
	movq	%rdi, %r11
	movl	%edx, %r10d
	cmpl	$20, %r10d
	jbe	1f
	movl	$20, %r10d
1:
	cmpl	$4, %r10d
	jbe	3f
	movl	$4, %eax
2:
	movq	(%rsi,%rax,8), %rcx
	movq	%rcx, (%rsp,%rax,8)
	incl	%eax
	cmpl	%r10d, %eax
	jb	2b
3:
	xorl	%ecx, %ecx
	xorl	%edx, %edx
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	cmpl	$1, %r10d
	jb	4f
	movq	0(%rsi), %rcx
	cmpl	$2, %r10d
	jb	4f
	movq	8(%rsi), %rdx
	cmpl	$3, %r10d
	jb	4f
	movq	16(%rsi), %r8
	cmpl	$4, %r10d
	jb	4f
	movq	24(%rsi), %r9
4:
	ASM_STAC
	CALL_NOSPEC r11
.Lgb_uac_unwind:
	ASM_CLAC
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call_varargs_uac_raw)
STACK_FRAME_NON_STANDARD(gb_win64_call_varargs_uac_raw)

/*
 * void gb_on_stack_raw(struct gb_stack_job *job, void *stack_top)
 *   Runs the job on the stack that ends at stack_top.
 */
SYM_FUNC_START(gb_on_stack_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	movq	%rsi, %rsp
	andq	$-16, %rsp
	call	gb_stack_job_run
	movq	%rbp, %rsp
	popq	%rbp
	RET
SYM_FUNC_END(gb_on_stack_raw)
STACK_FRAME_NON_STANDARD(gb_on_stack_raw)

/*
 * void gb_win64_bugcheck_unwind_raw(const u64 save[8], u64 retval)
 */
SYM_FUNC_START(gb_win64_bugcheck_unwind_raw)
	ASM_CLAC
	movq	%rsi, %rax
	movq	 0(%rdi), %rbx
	movq	 8(%rdi), %rbp
	movq	16(%rdi), %r12
	movq	24(%rdi), %r13
	movq	32(%rdi), %r14
	movq	40(%rdi), %r15
	movq	48(%rdi), %rsp
	movq	56(%rdi), %rcx
	JMP_NOSPEC rcx
SYM_FUNC_END(gb_win64_bugcheck_unwind_raw)
STACK_FRAME_NON_STANDARD(gb_win64_bugcheck_unwind_raw)

SYM_FUNC_START(gb_uac_rearm)
	ASM_STAC
	RET
SYM_FUNC_END(gb_uac_rearm)

SYM_FUNC_START(gb_uac_clear)
	ASM_CLAC
	RET
SYM_FUNC_END(gb_uac_clear)

/*
 * void gb_win64_call_finally_raw(void *fn, void *frame, u32 rearm_ac)
 *   SysV in: %rdi = fn (Windows __finally funclet), %rsi = establisher frame, %edx = rearm_ac
 *   Calls MS-ABI fn(BOOLEAN AbnormalTermination = 1, PVOID EstablisherFrame = frame).
 */
SYM_FUNC_START(gb_win64_call_finally_raw)
	pushq	%rbp
	movq	%rsp, %rbp
	pushq	%rbx
	movl	%edx, %ebx
	andq	$-16, %rsp
	subq	$32, %rsp		/* MS-ABI 32-byte home space */
	movq	%rdi, %r11
	movl	$1, %ecx		/* AbnormalTermination = TRUE */
	movq	%rsi, %rdx		/* EstablisherFrame */
	testl	%ebx, %ebx
	jz	1f
	ASM_STAC
1:
	CALL_NOSPEC r11
	testl	%ebx, %ebx
	jz	2f
	ASM_CLAC
2:
	leaq	-8(%rbp), %rsp
	popq	%rbx
	popq	%rbp
	RET
SYM_FUNC_END(gb_win64_call_finally_raw)
STACK_FRAME_NON_STANDARD(gb_win64_call_finally_raw)

/*
 * void NTAPI gb_win64_local_unwind_raw(PVOID target_frame, PVOID target_ip)
 *   MS-ABI in: %rcx = target_frame, %rdx = target_ip, (%rsp) = caller return_ip
 *   Runs exiting __finally handlers from the caller's .pdata C_SCOPE_TABLE, then
 *   transfers control directly to target_ip with all MS-ABI callee-saved GPRs
 *   and RFLAGS (including SMAP AC) preserved.
 */
SYM_FUNC_START(gb_win64_local_unwind_raw)
	ENDBR
	pushfq
	ASM_CLAC
	pushq	%rbx
	pushq	%rbp
	pushq	%rsi
	pushq	%rdi
	pushq	%r12
	pushq	%r13
	pushq	%r14
	pushq	%r15
	pushq	%rdx			/* +0x00: target_ip; +0x48: rflags; +0x50: return_ip */
	movq	%rcx, %rdi		/* SysV arg1: target_frame */
	movq	0x00(%rsp), %rsi	/* SysV arg2: target_ip */
	movq	0x50(%rsp), %rdx	/* SysV arg3: return_ip */
	movq	0x48(%rsp), %rcx	/* SysV arg4: saved rflags */
	subq	$8, %rsp		/* 16-byte stack alignment */
	call	gb_local_unwind_run
	addq	$8, %rsp
	popq	%rax			/* target_ip */
	popq	%r15
	popq	%r14
	popq	%r13
	popq	%r12
	popq	%rdi
	popq	%rsi
	popq	%rbp
	popq	%rbx
	popfq				/* restores original RFLAGS (including SMAP AC) */
	addq	$8, %rsp		/* pop caller's return_ip */
	JMP_NOSPEC rax
SYM_FUNC_END(gb_win64_local_unwind_raw)
STACK_FRAME_NON_STANDARD(gb_win64_local_unwind_raw)
STACK_FRAME_NON_STANDARD(gb_uac_rearm)
STACK_FRAME_NON_STANDARD(gb_uac_clear)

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
