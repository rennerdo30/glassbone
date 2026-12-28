// SPDX-License-Identifier: GPL-2.0-only
/*
 * Structured exception handling for drivers (x64).
 *
 * A driver may touch user memory that is gone, or pass a bad pointer to ProbeForWrite; its
 * __except block then goes on. Every function of a driver has a record of what it did to the
 * stack and the registers (.pdata and .xdata in the image), and functions with __try also name a
 * handler. An exception is offered to the handlers from the innermost call outwards. Once one
 * accepts it, the calls in between are unwound, their __finally blocks run, and the accepting
 * function goes on in its __except block.
 *
 * Exceptions come from the functions drivers raise them with, and from faults: Linux looks for an
 * entry in its exception tables before it reports a kernel bug, and a probe on that lookup sends
 * faults of drivers here. Only addresses of user space count. A bad kernel address stays a kernel
 * bug, as on Windows.
 *
 * Our own functions have no such records, so an exception cannot pass through them: when a driver
 * calls the kernel and that calls the driver back, the search ends at the kernel.
 */
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/trap_pf.h>
#include <asm/trapnr.h>

#include "driver_host.h"
#include "seh.h"
#include "seh_layout.h"
#include "win_fpu.h"

#define GB_STATUS_DIVIDE_BY_ZERO    ((NTSTATUS)0xC0000094L)

/* Exception flags */
#define GB_EXC_NONCONTINUABLE       0x01U
#define GB_EXC_UNWINDING            0x02U
#define GB_EXC_EXIT_UNWIND          0x04U
#define GB_EXC_TARGET_UNWIND        0x20U

/* What a handler returns */
#define GB_EXC_CONTINUE_EXECUTION   0U
#define GB_EXC_CONTINUE_SEARCH      1U

/* What a filter returns, and the "filter" of __except(EXCEPTION_EXECUTE_HANDLER) */
#define GB_FILTER_CONTINUE_SEARCH   0
#define GB_FILTER_EXECUTE_HANDLER   1U

/* Unwind information: flags and codes */
#define GB_UNW_EHANDLER             1U
#define GB_UNW_UHANDLER             2U
#define GB_UNW_CHAINED              4U
#define GB_UNW_INDIRECT             1U /* in the record itself */

#define GB_UWOP_PUSH_NONVOL         0U
#define GB_UWOP_ALLOC_LARGE         1U
#define GB_UWOP_ALLOC_SMALL         2U
#define GB_UWOP_SET_FPREG           3U
#define GB_UWOP_SAVE_NONVOL         4U
#define GB_UWOP_SAVE_NONVOL_FAR     5U
#define GB_UWOP_EPILOG              6U
#define GB_UWOP_SPARE               7U
#define GB_UWOP_SAVE_XMM128         8U
#define GB_UWOP_SAVE_XMM128_FAR     9U
#define GB_UWOP_PUSH_MACHFRAME      10U

#define GB_SEH_MAX_FRAMES           256U
#define GB_SEH_MAX_CHAIN            32U
#define GB_SEH_SHOWN_FRAMES         24U
#define GB_SEH_STACK_NEEDED         (GB_SEH_WORK_SIZE + SZ_4K) /* a Linux stack has 16 KiB */
#define GB_SEH_MAGIC                0x4845532d42474c47ULL

#define GB_PE_LFANEW                0x3cU
#define GB_PE_SIGNATURE             0x00004550U
#define GB_PE_OPTIONAL              24U
#define GB_PE_PLUS                  0x20bU
#define GB_PE_EXCEPTION_DIR         136U /* from the optional header on */

struct gb_win_context {
	u64 home[6];
	u32 context_flags;
	u32 mxcsr;
	u16 segments[6];
	u32 eflags;
	u64 debug[6];
	u64 gpr[16];           /* rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8 to r15 */
	u64 rip;
	u8  fx_header[0xa0];
	u64 xmm[16][2];
	u8  fx_rest[0x60];
	u8  vector[0x1a0];
	u64 vector_control;
	u64 debug_control;
	u64 last_branch[4];
} __aligned(16);

#define GB_RSP 4
#define GB_RBP 5

struct gb_win_exception {
	u32 code;
	u32 flags;
	u64 nested;
	u64 address;
	u32 count;
	u32 pad;
	u64 information[15];
};

struct gb_win_dispatcher {
	u64 pc;
	u64 image_base;
	u64 function;
	u64 frame;
	u64 target;
	u64 context;
	u64 handler;
	u64 handler_data;
	u64 history;
	u32 scope;
	u32 pad;
};

struct gb_win_pointers {
	struct gb_win_exception *record;
	struct gb_win_context *context;
};

struct gb_win_function {
	u32 begin;
	u32 end;
	u32 unwind;
};

struct gb_win_unwind {
	u8  version_flags;
	u8  prolog;
	u8  count;
	u8  frame;             /* register, offset / 16 */
	u16 codes[];           /* offset in the prolog, operation, its information */
};

struct gb_win_scope {
	u32 begin;
	u32 end;
	u32 handler;           /* filter, __finally block or GB_FILTER_EXECUTE_HANDLER */
	u32 target;            /* the __except block, 0 for __finally */
};

struct gb_seh_trap {
	struct pt_regs regs;
	u64 kind;
	u64 value;
	u64 error;
};

/* One exception. seh_entry.S makes room for it and fills in the XMM registers. */
struct gb_seh_work {
	struct gb_win_context context; /* where it happened */
	struct gb_win_context at;      /* the frame looked at */
	struct gb_win_context before;  /* that frame before it was unwound */
	struct gb_win_exception record;
	struct gb_win_dispatcher dispatcher;
	u64 magic;
};

/*
 * The registers of a fault between the probe and our entry. They cannot wait on the stack: the CPU
 * and the fault handler are still using it, right below the driver's frame.
 */
#define GB_SEH_SLOTS 64

static struct gb_seh_slot {
	struct gb_seh_trap trap;
	atomic_t used;
} gb_seh_slots_of_faults[GB_SEH_SLOTS];

struct gb_seh_frame {
	u64 pc;
	u64 image_base;
	const struct gb_win_function *function;
	u64 frame;
	u64 handler;
	u64 handler_data;
};

/* seh_entry.S */
void gb_win64_fault_entry(void);
void gb_seh_skip_function(void);
void __noreturn gb_win64_restore_context(const struct gb_win_context *context);
u64  gb_win64_seh_call(void *fn, u64 a1, u64 a2, u64 a3, u64 a4, bool user_access);
void gb_seh_run(struct gb_seh_trap *trap, struct gb_seh_work *w);
extern const char gb_seh_rep_start[], gb_seh_rep_end[], gb_seh_leaf_end[];

/* ---- Unwinding one call ---- */

static const struct gb_win_function *gb_seh_find_function(u64 pc, u64 *image_base)
{
	const u8 *base = gb_host_find_image_base_for_ptr((PVOID)(uintptr_t)pc);
	const struct gb_win_function *table, *f;
	u32 pe, rva, size, low = 0, high, at;

	*image_base = (u64)(uintptr_t)base;
	if (!base || base[0] != 'M' || base[1] != 'Z')
		return NULL;
	pe = *(const u32 *)(base + GB_PE_LFANEW);
	if (pe > PAGE_SIZE || *(const u32 *)(base + pe) != GB_PE_SIGNATURE ||
	    *(const u16 *)(base + pe + GB_PE_OPTIONAL) != GB_PE_PLUS)
		return NULL;
	rva = *(const u32 *)(base + pe + GB_PE_OPTIONAL + GB_PE_EXCEPTION_DIR);
	size = *(const u32 *)(base + pe + GB_PE_OPTIONAL + GB_PE_EXCEPTION_DIR + 4);
	if (!rva)
		return NULL;
	table = (const struct gb_win_function *)(base + rva);
	high = size / sizeof(*table);
	at = (u32)(pc - *image_base);
	while (low < high) {
		u32 middle = low + (high - low) / 2;

		f = &table[middle];
		if (at < f->begin)
			high = middle;
		else if (at >= f->end)
			low = middle + 1;
		else
			return f->unwind & GB_UNW_INDIRECT ?
			       (const void *)(base + (f->unwind & ~GB_UNW_INDIRECT)) : f;
	}
	return NULL;
}

static bool gb_seh_on_stack(u64 at, u32 bytes)
{
	uintptr_t low, high;

	gb_driver_stack_limits((uintptr_t)&low, &low, &high);
	return at >= low && at + bytes <= high && !(at & 7);
}

static bool gb_seh_load(u64 at, u64 *value)
{
	if (!gb_seh_on_stack(at, sizeof(*value)))
		return false;
	*value = *(const u64 *)(uintptr_t)at;
	return true;
}

static bool gb_seh_pop(struct gb_win_context *c, u64 *value)
{
	if (!gb_seh_load(c->gpr[GB_RSP], value))
		return false;
	c->gpr[GB_RSP] += sizeof(*value);
	return true;
}

/* How many of the 16-bit slots a code takes */
static u32 gb_seh_slots(u32 op, u32 info)
{
	switch (op) {
	case GB_UWOP_ALLOC_LARGE:
		return info ? 3 : 2;
	case GB_UWOP_SAVE_NONVOL:
	case GB_UWOP_SAVE_XMM128:
	case GB_UWOP_EPILOG:
		return 2;
	case GB_UWOP_SAVE_NONVOL_FAR:
	case GB_UWOP_SPARE:
	case GB_UWOP_SAVE_XMM128_FAR:
		return 3;
	default:
		return 1;
	}
}

/* Takes back what one code of a prolog did. `frame` is where the function's locals begin. */
static bool gb_seh_undo(struct gb_win_context *c, const struct gb_win_unwind *u, u32 i, u64 frame,
			bool *machine_frame)
{
	const u32 op = (u->codes[i] >> 8) & 15, info = u->codes[i] >> 12;
	const bool far = op == GB_UWOP_SAVE_NONVOL_FAR || op == GB_UWOP_SAVE_XMM128_FAR ||
			 (op == GB_UWOP_ALLOC_LARGE && info);
	u64 *rsp = &c->gpr[GB_RSP];
	u64 operand = 0;

	if (far)
		operand = u->codes[i + 1] | (u32)u->codes[i + 2] << 16;
	else if (gb_seh_slots(op, info) == 2)
		operand = u->codes[i + 1];

	switch (op) {
	case GB_UWOP_PUSH_NONVOL:
		return gb_seh_pop(c, &c->gpr[info]);
	case GB_UWOP_ALLOC_LARGE:
		*rsp += far ? operand : operand * 8;
		return true;
	case GB_UWOP_ALLOC_SMALL:
		*rsp += info * 8 + 8;
		return true;
	case GB_UWOP_SET_FPREG:
		*rsp = c->gpr[u->frame & 15] - (u->frame >> 4) * 16;
		return true;
	case GB_UWOP_SAVE_NONVOL:
	case GB_UWOP_SAVE_NONVOL_FAR:
		return gb_seh_load(frame + (far ? operand : operand * 8), &c->gpr[info]);
	case GB_UWOP_SAVE_XMM128:
	case GB_UWOP_SAVE_XMM128_FAR:
		frame += far ? operand : operand * 16;
		return gb_seh_load(frame, &c->xmm[info][0]) &&
		       gb_seh_load(frame + 8, &c->xmm[info][1]);
	case GB_UWOP_PUSH_MACHFRAME:
		if (info)
			*rsp += 8;
		*machine_frame = true;
		return gb_seh_load(*rsp, &c->rip) && gb_seh_load(*rsp + 24, rsp);
	default:
		return true; /* the places of epilogs */
	}
}

/*
 * Turns the registers inside a function into those of its caller, right after the call. `wanted`
 * selects handlers for the search or for the unwinding.
 */
static bool gb_seh_unwind_call(struct gb_win_context *c, u32 wanted, struct gb_seh_frame *f)
{
	const u8 *base = (const u8 *)(uintptr_t)f->image_base;
	const struct gb_win_function *fn = f->function;
	const struct gb_win_unwind *u = (const void *)(base + fn->unwind);
	const u32 offset = (u32)(f->pc - f->image_base) - fn->begin;
	const bool in_prolog = offset < u->prolog;
	bool machine_frame = false, first = true;
	u32 i, depth, tail;

	f->frame = c->gpr[GB_RSP];
	if (u->frame & 15) {
		bool is_set = !in_prolog || (u->version_flags >> 3) & GB_UNW_CHAINED;

		for (i = 0; !is_set && i < u->count;
		     i += gb_seh_slots((u->codes[i] >> 8) & 15, u->codes[i] >> 12))
			is_set = ((u->codes[i] >> 8) & 15) == GB_UWOP_SET_FPREG &&
				 (u->codes[i] & 0xff) <= offset;
		if (is_set)
			f->frame = c->gpr[u->frame & 15] - (u->frame >> 4) * 16;
	}
	for (depth = 0; ; depth++, first = false) {
		for (i = 0; i < u->count;
		     i += gb_seh_slots((u->codes[i] >> 8) & 15, u->codes[i] >> 12)) {
			/* In a prolog, only what it has done so far */
			if (first && in_prolog && (u->codes[i] & 0xff) > offset)
				continue;
			if (!gb_seh_undo(c, u, i, f->frame, &machine_frame))
				return false;
		}
		tail = ALIGN(u->count, 2);
		if (!((u->version_flags >> 3) & GB_UNW_CHAINED))
			break;
		if (depth == GB_SEH_MAX_CHAIN)
			return false;
		fn = (const void *)&u->codes[tail];
		u = (const void *)(base + fn->unwind);
	}
	if (!machine_frame && !gb_seh_pop(c, &c->rip))
		return false;
	if (!in_prolog && (u->version_flags >> 3) & wanted) {
		f->handler = f->image_base + *(const u32 *)&u->codes[tail];
		f->handler_data = (u64)(uintptr_t)&u->codes[tail + 2];
	}
	return true;
}

/* The next frame: false when the code is not a driver's, or its stack makes no sense */
static bool gb_seh_step(struct gb_win_context *c, u32 wanted, struct gb_seh_frame *f)
{
	memset(f, 0, sizeof(*f));
	f->pc = c->rip;
	f->function = gb_seh_find_function(f->pc, &f->image_base);
	if (!f->image_base)
		return false;
	/* A function without a record neither moves the stack nor keeps registers in it. */
	return f->function ? gb_seh_unwind_call(c, wanted, f) : gb_seh_pop(c, &c->rip);
}

/* ---- Search and unwinding ---- */

static bool gb_seh_user_access(const struct gb_seh_work *w)
{
	return w->context.eflags & X86_EFLAGS_AC;
}

static u32 gb_seh_call_handler(struct gb_seh_work *w, const struct gb_seh_frame *f, u64 target)
{
	struct gb_win_dispatcher *d = &w->dispatcher;

	*d = (struct gb_win_dispatcher){
		.pc = f->pc, .image_base = f->image_base,
		.function = (u64)(uintptr_t)f->function, .frame = f->frame, .target = target,
		.context = (u64)(uintptr_t)&w->at, .handler = f->handler,
		.handler_data = f->handler_data,
	};
	return (u32)gb_win64_seh_call((void *)(uintptr_t)f->handler, (u64)(uintptr_t)&w->record,
				      f->frame, (u64)(uintptr_t)&w->context, (u64)(uintptr_t)d,
				      gb_seh_user_access(w));
}

static void gb_seh_report(struct gb_seh_work *w, const char *what)
{
	struct gb_seh_frame f;
	char name[64];
	unsigned long rva;
	u32 i;

	pr_err("glassbone: driver exception 0x%08x %s (%s), information %llx %llx\n",
	       w->record.code, what, current->comm, w->record.information[0],
	       w->record.information[1]);
	pr_err("glassbone: rax %llx rcx %llx rdx %llx rbx %llx rsp %llx rbp %llx rsi %llx rdi %llx\n",
	       w->context.gpr[0], w->context.gpr[1], w->context.gpr[2], w->context.gpr[3],
	       w->context.gpr[4], w->context.gpr[5], w->context.gpr[6], w->context.gpr[7]);
	w->at = w->context;
	for (i = 0; i < GB_SEH_SHOWN_FRAMES; i++) {
		if (!gb_host_describe_ptr((PVOID)(uintptr_t)w->at.rip, name, sizeof(name), &rva))
			break;
		pr_err("glassbone:   frame %u: %s+0x%lx rsp %llx\n", i, name, rva,
		       w->at.gpr[GB_RSP]);
		if (!gb_seh_step(&w->at, 0, &f))
			break;
	}
}

/* Unwinds to the function with this frame, which goes on at `target`. Returns only on failure. */
static void gb_seh_unwind_to(struct gb_seh_work *w, u64 frame, u64 target, u64 value)
{
	struct gb_seh_frame f;
	u32 i;

	w->record.flags |= GB_EXC_UNWINDING;
	w->at = w->context;
	for (i = 0; i < GB_SEH_MAX_FRAMES; i++) {
		w->before = w->at;
		if (!gb_seh_step(&w->at, GB_UNW_UHANDLER, &f))
			break;
		if (f.function && f.frame > frame)
			break;
		if (f.function && f.frame == frame)
			w->record.flags |= GB_EXC_TARGET_UNWIND;
		if (f.handler)
			gb_seh_call_handler(w, &f, target);
		if (w->record.flags & GB_EXC_TARGET_UNWIND) {
			w->before.gpr[0] = value;
			w->before.rip = target;
			gb_win64_restore_context(&w->before);
		}
	}
	gb_seh_report(w, "lost its handler while unwinding");
	gb_driver_exception_unhandled((NTSTATUS)w->record.code, (void *)(uintptr_t)w->context.rip);
}

static void gb_seh_build(struct gb_seh_trap *trap, struct gb_seh_work *w)
{
	const struct pt_regs *r = &trap->regs;
	struct gb_win_context *c = &w->context;
	const u64 gpr[16] = {
		r->ax, r->cx, r->dx, r->bx, r->sp, r->bp, r->si, r->di,
		r->r8, r->r9, r->r10, r->r11, r->r12, r->r13, r->r14, r->r15,
	};
	const uintptr_t ip = r->ip;
	u64 xmm[16][2];

	memcpy(xmm, c->xmm, sizeof(xmm));
	memset(w, 0, sizeof(*w));
	memcpy(c->xmm, xmm, sizeof(xmm));
	w->magic = GB_SEH_MAGIC;
	c->context_flags = 0x0010000bU; /* control, integer and floating point registers */
	c->eflags = (u32)r->flags & ~(u32)(X86_EFLAGS_DF | X86_EFLAGS_TF);
	memcpy(c->gpr, gpr, sizeof(gpr));
	c->rip = ip;
	if (ip >= (uintptr_t)gb_seh_rep_start && ip < (uintptr_t)gb_seh_leaf_end) {
		/* In one of the memory functions: the exception is the driver's at the call. */
		if (ip < (uintptr_t)gb_seh_rep_end) {
			c->gpr[7] = r->r10;
			c->gpr[6] = r->r11;
		}
		gb_seh_pop(c, &c->rip);
	}
	switch (trap->kind) {
	case GB_SEH_FAULT:
		w->record.code = (u32)STATUS_ACCESS_VIOLATION;
		w->record.count = 2;
		w->record.information[0] = trap->error & X86_PF_INSTR ? 8 :
					   trap->error & X86_PF_WRITE ? 1 : 0;
		w->record.information[1] = trap->value;
		break;
	case GB_SEH_DIVIDE:
		w->record.code = (u32)GB_STATUS_DIVIDE_BY_ZERO;
		break;
	case GB_SEH_STATUS:
		w->record.code = (u32)trap->value;
		w->record.flags = GB_EXC_NONCONTINUABLE;
		break;
	default:
		memcpy(&w->record, (const void *)(uintptr_t)trap->value, sizeof(w->record));
		break;
	}
	w->record.address = c->rip;
	if ((void *)trap >= (void *)gb_seh_slots_of_faults &&
	    (void *)trap < (void *)&gb_seh_slots_of_faults[GB_SEH_SLOTS])
		atomic_set_release(&container_of(trap, struct gb_seh_slot, trap)->used, 0);
}

/*
 * Called by seh_entry.S. It returns only when nobody handles the exception and there is no guarded
 * driver call to end; that is a kernel bug then, as every fault of a driver was before.
 */
void gb_seh_run(struct gb_seh_trap *trap, struct gb_seh_work *w)
{
	struct gb_seh_frame f;
	u32 i;

	BUILD_BUG_ON(sizeof(struct gb_seh_trap) != GB_SEH_TRAP_SIZE);
	BUILD_BUG_ON(offsetof(struct gb_seh_trap, kind) != GB_SEH_TRAP_KIND);
	BUILD_BUG_ON(offsetof(struct gb_seh_trap, value) != GB_SEH_TRAP_VALUE);
	BUILD_BUG_ON(offsetof(struct gb_seh_trap, error) != GB_SEH_TRAP_ERROR);
	BUILD_BUG_ON(sizeof(struct gb_seh_work) > GB_SEH_WORK_SIZE);
	BUILD_BUG_ON(sizeof(struct gb_win_context) != 0x4d0);
	BUILD_BUG_ON(offsetof(struct gb_win_context, eflags) != GB_CONTEXT_FLAGS);
	BUILD_BUG_ON(offsetof(struct gb_win_context, gpr) != GB_CONTEXT_RAX);
	BUILD_BUG_ON(offsetof(struct gb_win_context, rip) != GB_CONTEXT_RIP);
	BUILD_BUG_ON(offsetof(struct gb_win_context, xmm) != GB_CONTEXT_XMM);
	BUILD_BUG_ON(sizeof(struct gb_win_exception) != 0x98);
	BUILD_BUG_ON(sizeof(struct gb_win_dispatcher) != 0x50);

	gb_seh_build(trap, w);
	w->at = w->context;
	for (i = 0; i < GB_SEH_MAX_FRAMES && gb_seh_step(&w->at, GB_UNW_EHANDLER, &f); i++) {
		if (!f.handler)
			continue;
		if (gb_seh_call_handler(w, &f, 0) == GB_EXC_CONTINUE_EXECUTION)
			gb_win64_restore_context(&w->context);
	}
	gb_seh_report(w, "that nobody handles");
	gb_driver_exception_unhandled((NTSTATUS)w->record.code, (void *)(uintptr_t)w->context.rip);
}

/* The work area of the exception this record belongs to, NULL for a record of somebody else */
static struct gb_seh_work *gb_seh_work_of(PVOID record)
{
	struct gb_seh_work *w = container_of(record, struct gb_seh_work, record);

	return gb_seh_on_stack((u64)(uintptr_t)w, sizeof(*w)) && w->magic == GB_SEH_MAGIC ? w : NULL;
}

/* ---- Exports ---- */

/* The handler of functions with __try blocks. Their blocks are listed from the inside out. */
ULONG NTAPI gb_seh_c_specific_handler(PVOID record, PVOID frame, PVOID context, PVOID dispatcher)
{
	struct gb_win_pointers pointers = { record, context };
	struct gb_win_dispatcher *d = dispatcher;
	const u32 *table = (const u32 *)(uintptr_t)d->handler_data;
	const struct gb_win_scope *scopes = (const struct gb_win_scope *)(table + 1);
	const u32 pc = (u32)(d->pc - d->image_base), target = (u32)(d->target - d->image_base);
	struct gb_seh_work *w = gb_seh_work_of(record);
	u32 i;

	if (!w)
		return GB_EXC_CONTINUE_SEARCH;
	for (i = d->scope; i < *table; i++) {
		const struct gb_win_scope *s = &scopes[i];
		void *handler = (void *)(uintptr_t)(d->image_base + s->handler);
		s32 answer = GB_FILTER_EXECUTE_HANDLER;

		if (pc < s->begin || pc >= s->end)
			continue;
		if (w->record.flags & (GB_EXC_UNWINDING | GB_EXC_EXIT_UNWIND)) {
			/* A block around the place where the function goes on is not left. */
			if (w->record.flags & GB_EXC_TARGET_UNWIND &&
			    ((target >= s->begin && target < s->end) || target == s->target))
				break;
			if (s->target)
				continue;
			d->scope = i + 1;
			gb_win64_seh_call(handler, true, (u64)(uintptr_t)frame, 0, 0,
					  gb_seh_user_access(w));
			continue;
		}
		if (!s->target)
			continue;
		if (s->handler != GB_FILTER_EXECUTE_HANDLER)
			answer = (s32)gb_win64_seh_call(handler, (u64)(uintptr_t)&pointers,
							(u64)(uintptr_t)frame, 0, 0,
							gb_seh_user_access(w));
		if (answer == GB_FILTER_CONTINUE_SEARCH)
			continue;
		if (answer < 0)
			return GB_EXC_CONTINUE_EXECUTION;
		gb_seh_unwind_to(w, (u64)(uintptr_t)frame, d->image_base + s->target,
				 w->record.code);
	}
	return GB_EXC_CONTINUE_SEARCH;
}

void NTAPI gb_seh_unwind_ex(PVOID frame, PVOID target, PVOID record, PVOID value, PVOID context,
			    PVOID history)
{
	struct gb_seh_work *w = record ? gb_seh_work_of(record) : NULL;

	if (w)
		gb_seh_unwind_to(w, (u64)(uintptr_t)frame, (u64)(uintptr_t)target,
				 (u64)(uintptr_t)value);
	pr_warn_ratelimited("glassbone: RtlUnwindEx outside of an exception\n");
}

void NTAPI gb_seh_unwind(PVOID frame, PVOID target, PVOID record, PVOID value)
{
	gb_seh_unwind_ex(frame, target, record, value, NULL, NULL);
}

PVOID NTAPI gb_seh_lookup_function_entry(u64 pc, u64 *image_base, PVOID history)
{
	u64 base;
	const struct gb_win_function *f = gb_seh_find_function(pc, &base);

	*image_base = base;
	return (PVOID)f;
}

PVOID NTAPI gb_seh_virtual_unwind(ULONG handler_type, u64 image_base, u64 pc, PVOID function,
				  PVOID context, PVOID *handler_data, u64 *frame, PVOID pointers)
{
	struct gb_seh_frame f = { .pc = pc, .image_base = image_base, .function = function };

	if (!gb_seh_unwind_call(context, handler_type & (GB_UNW_EHANDLER | GB_UNW_UHANDLER), &f))
		((struct gb_win_context *)context)->rip = 0; /* the walk ends here */
	*handler_data = (PVOID)(uintptr_t)f.handler_data;
	*frame = f.frame;
	return (PVOID)(uintptr_t)f.handler;
}

/* Who called the Windows function that is at @pc with the stack at @sp, who called that one, and so on. How many these are */
u32 gb_seh_callers(u64 pc, u64 sp, u64 rbp, PVOID *callers, u32 most)
{
	struct gb_win_context c = { .rip = pc, .gpr = { [GB_RSP] = sp, [GB_RBP] = rbp } };
	u32 n = 0;

	while (n < most) {
		struct gb_seh_frame f = { .pc = c.rip };

		f.function = gb_seh_find_function(f.pc, &f.image_base);
		if (!f.function || !gb_seh_unwind_call(&c, 0, &f) || !c.rip)
			break;
		callers[n++] = (PVOID)(uintptr_t)c.rip;
	}
	return n;
}

PVOID NTAPI gb_seh_pc_to_file_header(PVOID pc, PVOID *image_base)
{
	*image_base = gb_host_find_image_base_for_ptr(pc);
	return *image_base;
}

/* ---- Faults ---- */

static bool gb_seh_takes_fault(const struct pt_regs *fault, unsigned long trap, unsigned long address)
{
	const uintptr_t ip = fault->ip;
	uintptr_t low, high;

	if (trap != X86_TRAP_DE && (trap != X86_TRAP_PF || address >= TASK_SIZE_MAX))
		return false;
	if (!(fault->flags & X86_EFLAGS_IF) || in_interrupt())
		return false;
	if (!(ip >= (uintptr_t)gb_seh_rep_start && ip < (uintptr_t)gb_seh_leaf_end) &&
	    !gb_host_find_image_base_for_ptr((PVOID)ip))
		return false;
	gb_driver_stack_limits(fault->sp, &low, &high);
	return fault->sp > low + GB_SEH_STACK_NEEDED && fault->sp < high;
}

/* int fixup_exception(struct pt_regs *regs, int trapnr, unsigned long error, unsigned long address) */
static int gb_seh_fault_probe(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *fault = (struct pt_regs *)regs->di;
	const unsigned long trap = (u32)regs->si, error = regs->dx, address = regs->cx;
	struct gb_seh_trap *t;
	u32 i;

	if (!fault || user_mode(fault) || !gb_seh_takes_fault(fault, trap, address))
		return 0;
	for (i = 0; i < GB_SEH_SLOTS; i++)
		if (!atomic_cmpxchg_acquire(&gb_seh_slots_of_faults[i].used, 0, 1))
			break;
	if (i == GB_SEH_SLOTS)
		return 0;
	t = &gb_seh_slots_of_faults[i].trap;
	t->regs = *fault;
	t->kind = trap == X86_TRAP_DE ? GB_SEH_DIVIDE : GB_SEH_FAULT;
	t->value = address;
	t->error = error;
	fault->ip = (uintptr_t)gb_win64_fault_entry;
	fault->sp = ALIGN_DOWN(fault->sp - 64, 16);
	fault->di = (uintptr_t)t;
	/* "Fixed": the caller returns to the code that faulted, which now is our entry. */
	regs->ax = 1;
	instruction_pointer_set(regs, (uintptr_t)gb_seh_skip_function);
	return 1;
}

/* Only its presence matters: the probe then may change where the function goes on. */
static void gb_seh_after_probe(struct kprobe *kp, struct pt_regs *regs, unsigned long flags)
{
}

static struct kprobe gb_seh_probe = {
	.symbol_name  = "fixup_exception",
	.pre_handler  = gb_seh_fault_probe,
	.post_handler = gb_seh_after_probe,
};
static bool gb_seh_probe_on;

int gb_seh_init(void)
{
	int rc = register_kprobe(&gb_seh_probe);

	gb_seh_probe_on = !rc;
	if (rc)
		pr_err("glassbone: drivers cannot handle faults, no probe on %s (%d)\n",
		       gb_seh_probe.symbol_name, rc);
	return rc;
}

void gb_seh_exit(void)
{
	if (gb_seh_probe_on)
		unregister_kprobe(&gb_seh_probe);
	gb_seh_probe_on = false;
}
