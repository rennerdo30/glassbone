// SPDX-License-Identifier: GPL-2.0-only
/*
 * A driver that tests exceptions: __try, __except and __finally as Microsoft's compiler makes them.
 * It runs its checks in DriverEntry and prints the result (dmesg). MinGW has no __try, so this one
 * is built with Visual Studio, in a "x64 Native Tools" prompt:
 *
 *	lib /nologo /def:ntoskrnl.def /machine:x64 /out:ntoskrnl.lib
 *	cl /nologo /c /O2 /W4 /GS- /kernel seh_drv.c
 *	link /nologo /driver /subsystem:native /entry:DriverEntry /nodefaultlib seh_drv.obj ntoskrnl.lib
 *
 * Then, on Linux: gbctl load seh_drv.sys && gbctl unload seh_drv
 */
#include <excpt.h>
#include <immintrin.h>

typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned __int64 ULONG64;

typedef struct {
	NTSTATUS code;
	ULONG flags;
	void *nested, *address;
	ULONG count;
	ULONG64 information[15];
} RECORD;

typedef struct {
	RECORD *record;
	void *context;
} POINTERS;

__declspec(dllimport) ULONG __cdecl DbgPrint(const char *format, ...);
__declspec(dllimport) void __stdcall ExRaiseStatus(NTSTATUS status);
__declspec(dllimport) void __stdcall RtlRaiseException(RECORD *record);
__declspec(dllimport) void __stdcall ProbeForRead(const volatile void *address, ULONG64 length, ULONG alignment);
__declspec(dllimport) void __stdcall ProbeForWrite(volatile void *address, ULONG64 length, ULONG alignment);
__declspec(dllimport) void *__cdecl memcpy(void *to, const void *from, size_t bytes);
__declspec(dllimport) void *__cdecl memmove(void *to, const void *from, size_t bytes);
__declspec(dllimport) void *__cdecl memset(void *to, int byte, size_t bytes);
__declspec(dllimport) int __cdecl memcmp(const void *a, const void *b, size_t bytes);
#pragma function(memcpy, memset, memcmp)

#define ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#define MISALIGNMENT     ((NTSTATUS)0x80000002L)
#define DIVIDE_BY_ZERO   ((NTSTATUS)0xC0000094L)
#define OWN_STATUS       ((NTSTATUS)0xC0001234L)
#define BAD              ((volatile int *)0x10)
#define KERNEL_ADDRESS   ((void *)0xFFFF800000001000ULL)

static int passed, failed;
static char trail[32];
static int steps;

static void check(int ok, const char *what)
{
	if (ok)
		passed++;
	else {
		failed++;
		DbgPrint("seh_drv: FAIL %s\n", what);
	}
}

static void step(char c)
{
	if (steps < (int)sizeof(trail) - 1)
		trail[steps++] = c;
	trail[steps] = 0;
}

static int took(const char *path)
{
	int same = 1, i;

	for (i = 0; path[i] || i < steps; i++)
		same &= i < (int)sizeof(trail) && path[i] == trail[i];
	steps = 0;
	return same;
}

static void test_faults(void)
{
	volatile int zero = 0, value = 1;
	NTSTATUS code = 0;

	__try {
		value = *BAD;
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		code = GetExceptionCode();
	}
	check(code == ACCESS_VIOLATION && value == 1, "a bad address is read");
	code = 0;
	__try {
		*BAD = 5;
	} __except (GetExceptionCode() == ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
		code = GetExceptionCode();
	}
	check(code == ACCESS_VIOLATION, "a bad address is written, with a filter");
	code = 0;
	__try {
		value = 7 / zero;
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		code = GetExceptionCode();
	}
	check(code == DIVIDE_BY_ZERO, "division by zero");
}

static int look(POINTERS *p, RECORD *seen)
{
	*seen = *p->record;
	return EXCEPTION_EXECUTE_HANDLER;
}

static void test_record(void)
{
	RECORD seen = { 0 };

	__try {
		*(volatile char *)0x12345 = 1;
	} __except (look((POINTERS *)GetExceptionInformation(), &seen)) {
	}
	check(seen.code == ACCESS_VIOLATION && seen.count == 2 && seen.information[0] == 1 &&
	      seen.information[1] == 0x12345, "the record tells the address and that it was a write");
}

static __declspec(noinline) void inner(void)
{
	__try {
		step('a');
		__try {
			step('b');
			*BAD = 1;
			step('!');
		} __finally {
			step(AbnormalTermination() ? 'c' : '!');
		}
		step('!');
	} __except (step('d'), GetExceptionCode() == OWN_STATUS) {
		step('!');
	}
	step('!');
}

static void test_nesting(void)
{
	__try {
		__try {
			inner();
			step('!');
		} __finally {
			step('e');
		}
		step('!');
	} __except (step('f'), EXCEPTION_EXECUTE_HANDLER) {
		step('g');
	}
	/* First all filters, from the inside out, then the __finally blocks on the way */
	check(took("abdfceg"), "filters and __finally blocks in their order");

	__try {
		__try {
			step('h');
		} __finally {
			step(AbnormalTermination() ? '!' : 'i');
		}
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		step('!');
	}
	check(took("hi"), "__finally without an exception");
}

/* Uses every register a function has to keep, then fails before it can restore them. */
static __declspec(noinline) ULONG64 thrash(volatile ULONG64 *v)
{
	ULONG64 a = v[0], b = v[1], c = v[2], d = v[3], e = v[4], f = v[5], g = v[6], h = v[7];
	__m128i x[10];
	int i;

	for (i = 0; i < 10; i++)
		x[i] = _mm_set1_epi64x((__int64)v[i & 7]);
	for (i = 0; i < 3; i++) {
		x[0] = _mm_add_epi64(x[0], x[1]);
		x[2] = _mm_xor_si128(x[2], x[3]);
		x[4] = _mm_add_epi64(x[4], x[5]);
		x[6] = _mm_xor_si128(x[6], x[7]);
		x[8] = _mm_add_epi64(x[8], x[9]);
		a += b * c;
		d ^= e + f;
		g += h * a;
		step('t');
	}
	*BAD = (int)a;
	return a + b + c + d + e + f + g + h + (ULONG64)_mm_cvtsi128_si64(_mm_add_epi64(
		_mm_add_epi64(x[0], x[2]), _mm_add_epi64(x[4], _mm_add_epi64(x[6], x[8]))));
}

static __declspec(noinline) void survive(volatile ULONG64 *v)
{
	__try {
		thrash(v);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		step('s');
	}
}

static void test_registers(void)
{
	volatile ULONG64 v[8] = { 11, 22, 33, 44, 55, 66, 77, 88 };
	ULONG64 a = v[0] * 3, b = v[1] * 5, c = v[2] * 7, d = v[3] * 9;
	__m128i x = _mm_set1_epi64x((__int64)a), y = _mm_set1_epi64x((__int64)b), z = _mm_set1_epi64x((__int64)c);
	int i;

	for (i = 0; i < 4; i++)
		survive(v);
	check(a == 33 && b == 110 && c == 231 && d == 396, "integer registers come back");
	check(_mm_cvtsi128_si64(x) == 33 && _mm_cvtsi128_si64(y) == 110 && _mm_cvtsi128_si64(z) == 231,
	      "XMM registers come back");
	steps = 0;
}

static __declspec(noinline) int dive(int depth, volatile char *room)
{
	volatile char own[60];
	int result;

	own[depth] = room[0];
	if (!depth)
		return *BAD;
	__try {
		result = dive(depth - 1, own) + own[depth];
	} __finally {
		step('.');
	}
	return result;
}

static void test_depth(void)
{
	volatile char room[1] = { 0 };
	NTSTATUS code = 0;

	__try {
		dive(20, room); /* on a stack of 16 KiB in all */
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		code = GetExceptionCode();
	}
	check(code == ACCESS_VIOLATION && took("...................."), "twenty calls are unwound");
}

static NTSTATUS raised(void (*what)(void))
{
	NTSTATUS code = 0;

	__try {
		what();
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		code = GetExceptionCode();
	}
	return code;
}

static char buffer[256], copy[256];

static void raise_own(void)      { ExRaiseStatus(OWN_STATUS); }
static void probe_read(void)     { ProbeForRead(KERNEL_ADDRESS, 4, 4); }
static void probe_odd(void)      { ProbeForRead((void *)0x10001, 4, 4); }
static void probe_wrap(void)     { ProbeForWrite((void *)0x10000, ~0ULL, 1); }
static void probe_missing(void)  { ProbeForWrite((void *)0x10000, 4, 4); }
static void probe_nothing(void)  { ProbeForWrite((void *)1, 0, 4); ProbeForRead(KERNEL_ADDRESS, 0, 1); }
static void copy_from_bad(void)  { memcpy(buffer, (void *)BAD, 40); }
static void copy_to_bad(void)    { memcpy((void *)BAD, buffer, 40); }
static void move_from_bad(void)  { memmove(buffer, (void *)BAD, 40); }
static void fill_bad(void)       { memset((void *)BAD, 1, 40); }
static void compare_bad(void)    { buffer[0] = (char)memcmp(buffer, (void *)BAD, 40); }

static void test_raising(void)
{
	check(raised(raise_own) == OWN_STATUS, "ExRaiseStatus");
	check(raised(probe_read) == ACCESS_VIOLATION, "ProbeForRead of a kernel address");
	check(raised(probe_odd) == MISALIGNMENT, "ProbeForRead of an odd address");
	check(raised(probe_wrap) == ACCESS_VIOLATION, "ProbeForWrite beyond the end");
	check(raised(probe_missing) == ACCESS_VIOLATION, "ProbeForWrite where nothing is");
	check(raised(probe_nothing) == 0, "probes of no bytes");
	check(raised(copy_from_bad) == ACCESS_VIOLATION, "memcpy from a bad address");
	check(raised(copy_to_bad) == ACCESS_VIOLATION, "memcpy to a bad address");
	check(raised(move_from_bad) == ACCESS_VIOLATION, "memmove from a bad address");
	check(raised(fill_bad) == ACCESS_VIOLATION, "memset of a bad address");
	check(raised(compare_bad) == ACCESS_VIOLATION, "memcmp with a bad address");
}

static void test_memory(void)
{
	int i, ok = 1, n;

	for (n = 0; n < 40; n++) {
		for (i = 0; i < 256; i++)
			buffer[i] = copy[i] = (char)i;
		ok &= memmove(buffer + 5, buffer + 2, n) == buffer + 5;
		for (i = 0; i < 256; i++)
			ok &= buffer[i] == (i >= 5 && i < 5 + n ? copy[i - 3] : copy[i]);
		for (i = 0; i < 256; i++)
			buffer[i] = (char)i;
		ok &= memmove(buffer + 2, buffer + 5, n) == buffer + 2;
		for (i = 0; i < 256; i++)
			ok &= buffer[i] == (i >= 2 && i < 2 + n ? copy[i + 3] : copy[i]);
		ok &= memset(buffer, 0x5a, n) == buffer && memcpy(copy, buffer, n) == copy && !memcmp(copy, buffer, n);
		if (n) {
			copy[n - 1] = 0x5b;
			ok &= memcmp(copy, buffer, n) > 0 && memcmp(buffer, copy, n) < 0;
		}
	}
	check(ok, "memmove, memcpy, memset and memcmp");
}

static int go_on(POINTERS *p)
{
	step((char)p->record->information[0]);
	return EXCEPTION_CONTINUE_EXECUTION;
}

static void test_continue(void)
{
	RECORD record = { 0 };

	record.code = OWN_STATUS;
	record.count = 1;
	record.information[0] = 'r';
	__try {
		RtlRaiseException(&record);
		step('c');
	} __except (go_on((POINTERS *)GetExceptionInformation())) {
		step('!');
	}
	check(took("rc"), "a filter lets the code go on");
}

static void __stdcall unload(void *driver)
{
	(void)driver;
}

NTSTATUS __stdcall DriverEntry(void *driver, void *registry_path)
{
	(void)registry_path;
	*(void **)((char *)driver + 0x68) = unload; /* DRIVER_OBJECT.DriverUnload */
	_stac(); /* win32k also runs with access to user memory */
	test_faults();
	test_record();
	test_nesting();
	test_registers();
	test_depth();
	test_raising();
	test_memory();
	test_continue();
	_clac();
	DbgPrint("seh_drv: %d passed, %d failed\n", passed, failed);
	return 0;
}
