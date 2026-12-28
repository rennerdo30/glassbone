// SPDX-License-Identifier: GPL-2.0-only
/*
 * Performance counters of the kernel. Windows' own driver pcw.sys keeps the counter sets and answers the programs that
 * ask for them. Drivers register their sets with ntoskrnl (PcwRegister), which only passes the calls on to an
 * extension that pcw.sys offers. So does this file, and it is the source of the sets that ntoskrnl itself has:
 *
 *   "Processor Information"     what each processor does; Task Manager shows its CPU load from here
 *   "Process V2"                what each program uses
 *   "FileSystem Disk Activity"  bytes read and written
 *
 * The interface is that of wdm.h. Which counters there are, their sizes, the instances and what the totals mean is
 * measured on Windows 11.
 *
 * Not done: the sets about locks, trace sessions and thermal zones.
 */
#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/kernel.h>
#include <linux/kernel_stat.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vmstat.h>
#include <asm/tsc.h>
#include "driver_host.h"
#include "nt_abi.h"
#include "nt_pcw.h"
#include "nt_ps.h"
#include "nt_system_info.h"
#include "nt_win32k_exports.h"
#include "nt_worker.h"

/* The extension of pcw.sys and its functions */
#define PCW_EXTENSION         1U
#define PCW_EXTENSION_VERSION 1U
enum pcw_function { PCW_REGISTER, PCW_UNREGISTER, PCW_CREATE_INSTANCE, PCW_CLOSE_INSTANCE, PCW_ADD_INSTANCE, PCW_FUNCTIONS };

#define PCW_VERSION_1         0x100U

struct counter {
	u16 id, part, offset, size;
};
struct registration {
	u32 version;
	const UNICODE_STRING *name;
	u32 count;
	const struct counter *counters;
	PVOID callback, context;
};
struct part {
	const void *data;
	u32 size;
};
/* To both of these the callback answers by adding all instances. */
enum question { ADD_COUNTER, REMOVE_COUNTER, ENUMERATE_INSTANCES, COLLECT_DATA };
struct question_about_instances {
	u64 counters;
	const UNICODE_STRING *instances;
	u32 id;
	u8 several;
	PVOID buffer;
	PVOID cancelled;
};

#define NAME_CHARS 80
#define NS_PER_100NS 100U
#define SECTOR_BYTES 512U
#define KHZ_PER_MHZ 1000U
#define PERCENT 100U
#define TICKS_PER_SECOND 10000000ULL /* of 100 ns */
/* Bases of averages have 32 bits. Windows counts them in 1.6 us. */
#define BASE_SHIFT 4

static PVOID *pcw_functions(void)
{
	return gb_ext_table(PCW_EXTENSION, PCW_EXTENSION_VERSION, PCW_FUNCTIONS);
}

static u64 ask_pcw(PVOID function, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5)
{
	const u64 args[] = { a1, a2, a3, a4, a5, 0 };

	return gb_win64_call_on_worker(function, args, ARRAY_SIZE(args));
}

/* ---- What ntoskrnl exports. Without pcw.sys nobody asks for counters. ---- */

NTSTATUS NTAPI gb_PcwRegister(PVOID *registration, PVOID information)
{
	PVOID *f = pcw_functions();

	if (f)
		return (NTSTATUS)ask_pcw(f[PCW_REGISTER], (u64)(uintptr_t)registration, (u64)(uintptr_t)information, 0, 0, 0);
	if (registration)
		*registration = NULL;
	return STATUS_SUCCESS;
}

void NTAPI gb_PcwUnregister(PVOID registration)
{
	PVOID *f = pcw_functions();

	if (f && registration)
		ask_pcw(f[PCW_UNREGISTER], (u64)(uintptr_t)registration, 0, 0, 0, 0);
}

NTSTATUS NTAPI gb_PcwCreateInstance(PVOID *instance, PVOID registration, PUNICODE_STRING name, ULONG count, PVOID data)
{
	PVOID *f = pcw_functions();

	if (f && registration)
		return (NTSTATUS)ask_pcw(f[PCW_CREATE_INSTANCE], (u64)(uintptr_t)instance, (u64)(uintptr_t)registration,
						(u64)(uintptr_t)name, count, (u64)(uintptr_t)data);
	if (instance)
		*instance = NULL;
	return STATUS_SUCCESS;
}

void NTAPI gb_PcwCloseInstance(PVOID instance)
{
	PVOID *f = pcw_functions();

	if (f && instance)
		ask_pcw(f[PCW_CLOSE_INSTANCE], (u64)(uintptr_t)instance, 0, 0, 0, 0);
}

NTSTATUS NTAPI gb_PcwAddInstance(PVOID buffer, PUNICODE_STRING name, ULONG id, ULONG count, PVOID data)
{
	PVOID *f = pcw_functions();

	return f ? (NTSTATUS)ask_pcw(f[PCW_ADD_INSTANCE], (u64)(uintptr_t)buffer, (u64)(uintptr_t)name, id, count,
					    (u64)(uintptr_t)data) :
		   STATUS_NOT_SUPPORTED;
}

/* ---- The kernel's own sets ---- */

static NTSTATUS add_instance(PVOID buffer, u32 id, const void *data, u32 size, const WCHAR *name, u32 chars)
{
	struct part part = { .data = data, .size = size };
	UNICODE_STRING text = {
		.Length = (USHORT)(chars * sizeof(WCHAR)), .MaximumLength = (USHORT)(chars * sizeof(WCHAR)), .Buffer = (WCHAR *)name,
	};

	return gb_PcwAddInstance(buffer, &text, id, 1, &part);
}

static u32 widen(WCHAR *to, const char *from)
{
	u32 n;

	for (n = 0; from[n] && n < NAME_CHARS; n++)
		to[n] = (u8)from[n];
	return n;
}

struct processor {
	u64 idle, user, privileged, dpc, interrupt, without_priority;
	u32 interrupts, dpcs, frequency, percent;
	u64 performance, utility, privileged_utility, speed;
	u32 busy_base, time_base;
	u64 nothing;
};

#define AT(counter_id, field) { counter_id, 0, offsetof(struct processor, field), sizeof_field(struct processor, field) }
#define NONE(counter_id, bytes) { counter_id, 0, offsetof(struct processor, nothing), bytes }
static const struct counter processor_counters[] = {
	AT(0, idle), /* "% Processor Time", as the time without work */
	AT(1, user),
	AT(2, privileged),
	AT(3, interrupts),
	AT(4, dpc),
	AT(5, interrupt),
	AT(6, dpcs),
	NONE(7, 4), /* "DPC Rate", of the last tick */
	AT(8, idle),
	AT(9, idle), /* "% C1 Time": Linux does not say which state */
	NONE(10, 8), NONE(11, 8), NONE(12, 8), NONE(13, 8), NONE(14, 8),
	AT(15, without_priority),
	NONE(16, 4), /* "Parking Status" */
	AT(17, frequency),
	AT(18, percent),
	NONE(19, 4), /* "Processor State Flags" */
	NONE(20, 4), NONE(21, 8), NONE(22, 8), NONE(23, 8), /* clock interrupts and periods without work, not known */
	AT(24, performance), AT(25, busy_base),
	AT(26, utility), AT(27, time_base),
	AT(28, privileged_utility), AT(29, time_base),
	AT(30, percent), /* "% Performance Limit": none */
	NONE(31, 4), NONE(32, 8),
	AT(33, speed), AT(34, busy_base), /* "Actual Frequency" */
};
#undef AT
#undef NONE

static void fill_processor(struct processor *p, const struct gb_sysinfo_processor_performance *t, unsigned int cpu)
{
	const u32 rated = tsc_khz / KHZ_PER_MHZ, now = cpufreq_quick_get(cpu) / KHZ_PER_MHZ;
	const u32 speed = now ? now : rated, percent = rated ? speed * PERCENT / rated : PERCENT;
	u64 busy, all;
	u32 i;

	memset(p, 0, sizeof(*p));
	p->idle = t->IdleTime.QuadPart;
	p->user = t->UserTime.QuadPart;
	p->privileged = t->KernelTime.QuadPart - t->IdleTime.QuadPart;
	p->dpc = t->DpcTime.QuadPart;
	p->interrupt = t->InterruptTime.QuadPart;
	p->without_priority = p->idle;
	p->interrupts = t->InterruptCount;
	for (i = 0; i < NR_SOFTIRQS; i++)
		p->dpcs += READ_ONCE(kstat_cpu(cpu).softirqs[i]);
	p->frequency = rated;
	p->percent = PERCENT;
	busy = (p->user + p->privileged) >> BASE_SHIFT;
	all = busy + (p->idle >> BASE_SHIFT);
	p->busy_base = (u32)busy;
	p->time_base = (u32)all;
	p->performance = busy * percent;
	p->utility = busy * percent;
	p->privileged_utility = (p->privileged >> BASE_SHIFT) * percent;
	p->speed = busy * speed;
}

/* Times and percentages of all processors are averages, events are added up. */
static void add_processor(struct processor *sum, const struct processor *p, u32 count)
{
	sum->idle += div_u64(p->idle, count);
	sum->user += div_u64(p->user, count);
	sum->privileged += div_u64(p->privileged, count);
	sum->dpc += div_u64(p->dpc, count);
	sum->interrupt += div_u64(p->interrupt, count);
	sum->without_priority += div_u64(p->without_priority, count);
	sum->interrupts += p->interrupts;
	sum->dpcs += p->dpcs;
	sum->frequency = p->frequency;
	sum->percent = p->percent;
	sum->performance += div_u64(p->performance, count);
	sum->utility += div_u64(p->utility, count);
	sum->privileged_utility += div_u64(p->privileged_utility, count);
	sum->speed += div_u64(p->speed, count);
}

static NTSTATUS NTAPI ask_processors(u32 question, struct question_about_instances *ask, PVOID context)
{
	struct gb_sysinfo_processor_performance *times;
	struct processor one, all = { };
	u32 count, i, cpu, chars, online;
	WCHAR name[NAME_CHARS];
	NTSTATUS st = STATUS_SUCCESS;
	u64 busy = 0, whole = 0;
	char text[16];

	if (question != ENUMERATE_INSTANCES && question != COLLECT_DATA)
		return STATUS_SUCCESS;
	times = kcalloc(GB_SYSINFO_MAX_GROUP_CPUS, sizeof(*times), GFP_KERNEL);
	if (!times)
		return STATUS_INSUFFICIENT_RESOURCES;
	count = gb_sysinfo_snapshot_processor_performance(times, GB_SYSINFO_MAX_GROUP_CPUS, &online);
	cpu = cpumask_first(cpu_online_mask);
	for (i = 0; i < count && NT_SUCCESS(st); i++) {
		fill_processor(&one, &times[i], cpu);
		add_processor(&all, &one, count);
		busy += (one.user + one.privileged) >> BASE_SHIFT;
		whole += (one.user + one.privileged + one.idle) >> BASE_SHIFT;
		snprintf(text, sizeof(text), "0,%u", i);
		chars = widen(name, text);
		st = add_instance(ask->buffer, i, &one, sizeof(one), name, chars);
		cpu = cpumask_next(cpu, cpu_online_mask);
		if (cpu >= nr_cpu_ids)
			cpu = cpumask_first(cpu_online_mask);
	}
	kfree(times);
	if (!count || !NT_SUCCESS(st))
		return st;
	all.busy_base = (u32)div_u64(busy, count);
	all.time_base = (u32)div_u64(whole, count);
	chars = widen(name, "0,_Total");
	st = add_instance(ask->buffer, count, &all, sizeof(all), name, chars);
	if (!NT_SUCCESS(st))
		return st;
	chars = widen(name, "_Total");
	return add_instance(ask->buffer, count + 1, &all, sizeof(all), name, chars);
}

struct program {
	u64 time, user, kernel;
	u64 most_virtual, virtual_size;
	u64 most_resident, resident, most_committed, committed;
	u64 private_resident;
	u64 paged, nonpaged;
	u64 reads, writes, both, others, read_bytes, written_bytes, both_bytes, other_bytes;
	u64 began, clock_rate, clock;
	u32 faults, threads, priority, id, parent, handles;
};

#define AT(counter_id, field) { counter_id, 0, offsetof(struct program, field), sizeof_field(struct program, field) }
static const struct counter program_counters[] = {
	AT(0, time), AT(1, user), AT(2, kernel), AT(3, most_virtual), AT(4, virtual_size), AT(5, faults), AT(6, most_resident),
	AT(7, resident), AT(8, most_committed), AT(9, committed), AT(10, committed), AT(11, threads), AT(12, priority),
	AT(13, began), AT(14, id), AT(15, parent), AT(16, paged), AT(17, nonpaged), AT(18, handles), AT(19, reads),
	AT(20, writes), AT(21, both), AT(22, others), AT(23, read_bytes), AT(24, written_bytes), AT(25, both_bytes),
	AT(26, other_bytes), AT(27, private_resident), AT(28, clock_rate), AT(29, clock),
};
#undef AT

/* The name without ".exe", and the number of the program */
static u32 program_name(WCHAR *to, const SYSTEM_PROCESS_INFORMATION *p)
{
	static const char ending[] = ".exe";
	const u32 room = NAME_CHARS - 14; /* a colon and a number */
	u32 chars = p->ImageName.Length / sizeof(WCHAR), i, same = 0;
	char number[16];

	if (!chars)
		return widen(to, "Idle:0");
	for (i = 0; i < sizeof(ending) - 1 && chars > sizeof(ending) - 1; i++)
		same += (p->ImageName.Buffer[chars - sizeof(ending) + 1 + i] | 0x20) == (ending[i] | 0x20);
	if (same == sizeof(ending) - 1)
		chars -= same;
	chars = min(chars, room);
	memcpy(to, p->ImageName.Buffer, chars * sizeof(WCHAR));
	snprintf(number, sizeof(number), ":%u", (u32)(uintptr_t)p->UniqueProcessId);
	for (i = 0; number[i]; i++)
		to[chars++] = (u8)number[i];
	return chars;
}

static NTSTATUS add_program(PVOID buffer, const SYSTEM_PROCESS_INFORMATION *p, u64 now, u64 clock)
{
	const u64 age = now - min_t(u64, p->CreateTime.QuadPart, now);
	struct program c = {
		.time = p->UserTime.QuadPart + p->KernelTime.QuadPart, .user = p->UserTime.QuadPart,
		.kernel = p->KernelTime.QuadPart, .most_virtual = p->PeakVirtualSize, .virtual_size = p->VirtualSize,
		.most_resident = p->PeakWorkingSetSize, .resident = p->WorkingSetSize,
		.most_committed = p->PeakPagefileUsage, .committed = p->PagefileUsage,
		.private_resident = p->WorkingSetPrivateSize.QuadPart, .paged = p->QuotaPagedPoolUsage,
		.nonpaged = p->QuotaNonPagedPoolUsage, .reads = p->ReadOperationCount.QuadPart,
		.writes = p->WriteOperationCount.QuadPart,
		.both = p->ReadOperationCount.QuadPart + p->WriteOperationCount.QuadPart,
		.others = p->OtherOperationCount.QuadPart, .read_bytes = p->ReadTransferCount.QuadPart,
		.written_bytes = p->WriteTransferCount.QuadPart,
		.both_bytes = p->ReadTransferCount.QuadPart + p->WriteTransferCount.QuadPart,
		.other_bytes = p->OtherTransferCount.QuadPart, .began = clock - min(age, clock),
		.clock_rate = TICKS_PER_SECOND, .clock = clock, .faults = p->PageFaultCount, .threads = p->NumberOfThreads,
		.priority = p->BasePriority, .id = (u32)(uintptr_t)p->UniqueProcessId,
		.parent = (u32)(uintptr_t)p->InheritedFromUniqueProcessId, .handles = p->HandleCount,
	};
	WCHAR name[NAME_CHARS];
	u32 chars = program_name(name, p);

	return add_instance(buffer, c.id, &c, sizeof(c), name, chars);
}

static NTSTATUS NTAPI ask_programs(u32 question, struct question_about_instances *ask, PVOID context)
{
	const u64 clock = div_u64(ktime_get_boottime_ns(), NS_PER_100NS), now = gb_ps_nt_time_now();
	ULONG size = 0;
	NTSTATUS st;
	u8 *list = NULL;
	int attempt;
	u32 at = 0;

	if (question != ENUMERATE_INSTANCES && question != COLLECT_DATA)
		return STATUS_SUCCESS;
	/* Programs start and end while this asks. */
	st = gb_ps_query_system_process_info_kernel(NULL, 0, &size, false);
	for (attempt = 0; attempt < 4 && st == STATUS_INFO_LENGTH_MISMATCH; attempt++) {
		kvfree(list);
		size += size / 4;
		list = kvmalloc(size, GFP_KERNEL);
		if (!list)
			return STATUS_INSUFFICIENT_RESOURCES;
		st = gb_ps_query_system_process_info_kernel(list, size, &size, false);
	}
	while (NT_SUCCESS(st)) {
		const SYSTEM_PROCESS_INFORMATION *p = (void *)(list + at);

		st = add_program(ask->buffer, p, now, clock);
		if (!p->NextEntryOffset)
			break;
		at += p->NextEntryOffset;
	}
	kvfree(list);
	return st;
}

struct disk {
	u64 read, written;
};
static const struct counter disk_counters[] = {
	{ 0, 0, offsetof(struct disk, read), sizeof(u64) },
	{ 1, 0, offsetof(struct disk, written), sizeof(u64) },
};

static NTSTATUS NTAPI ask_disk(u32 question, struct question_about_instances *ask, PVOID context)
{
	struct disk c = { };
	WCHAR name[NAME_CHARS];
	u32 chars;

	if (question != ENUMERATE_INSTANCES && question != COLLECT_DATA)
		return STATUS_SUCCESS;
#ifdef CONFIG_VM_EVENT_COUNTERS
	{
		unsigned long *events = kcalloc(NR_VM_EVENT_ITEMS, sizeof(*events), GFP_KERNEL);

		if (!events)
			return STATUS_INSUFFICIENT_RESOURCES;
		all_vm_events(events);
		c.read = (u64)events[PGPGIN] * SECTOR_BYTES;
		c.written = (u64)events[PGPGOUT] * SECTOR_BYTES;
		kfree(events);
	}
#endif
	/* The library of the program that asks adds up a total itself. */
	chars = widen(name, "default");
	return add_instance(ask->buffer, 0, &c, sizeof(c), name, chars);
}

static const struct {
	const char *name;
	const struct counter *counters;
	u32 count;
	PVOID callback;
} sets[] = {
	{ "Processor Information", processor_counters, ARRAY_SIZE(processor_counters), (PVOID)ask_processors },
	{ "Process V2", program_counters, ARRAY_SIZE(program_counters), (PVOID)ask_programs },
	{ "FileSystem Disk Activity", disk_counters, ARRAY_SIZE(disk_counters), (PVOID)ask_disk },
};

/* Registers the kernel's sets once pcw.sys is there. It keeps them for as long as it runs. */
void gb_pcw_start(void)
{
	static DEFINE_MUTEX(lock);
	static bool started;
	PVOID registered;
	size_t i;

	mutex_lock(&lock);
	if (started || !pcw_functions())
		goto out;
	started = true;
	for (i = 0; i < ARRAY_SIZE(sets); i++) {
		WCHAR text[NAME_CHARS];
		const u32 chars = widen(text, sets[i].name);
		UNICODE_STRING name = {
			.Length = (USHORT)(chars * sizeof(WCHAR)), .MaximumLength = (USHORT)(chars * sizeof(WCHAR)), .Buffer = text,
		};
		struct registration about = {
			.version = PCW_VERSION_1, .name = &name, .count = sets[i].count, .counters = sets[i].counters,
			.callback = sets[i].callback,
		};
		const NTSTATUS st = gb_PcwRegister(&registered, &about);

		if (!NT_SUCCESS(st))
			pr_warn("glassbone[pcw]: pcw.sys does not take \"%s\": 0x%08x\n", sets[i].name, (u32)st);
	}
out:
	mutex_unlock(&lock);
}
