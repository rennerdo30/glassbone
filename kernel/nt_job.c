// SPDX-License-Identifier: GPL-2.0-only
/*
 * What a job is asked and told beyond its limits: freezing, usage, wake-ups, identity.
 *
 * Windows runs every app from a package in a job of its own. The service for the life cycle of apps
 * freezes the job when the app goes to the background and looks at what it uses. Lengths, contents and
 * statuses were measured on Windows 11 (samples/job_services). Some settings are kept without an
 * effect, because Linux decides these things: background mode, I/O limits and the priority limits.
 */
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/nospec.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "nt_exports.h"
#include "nt_job.h"
#include "nt_net_exports.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_se.h"
#include "nt_wnf.h"
#include "nt_caller.h"

/* JOBOBJECTINFOCLASS */
#define JOB_BASIC_LIMIT        2U
#define JOB_UI_RESTRICTIONS    4U
#define JOB_END_OF_TIME        6U
#define JOB_EXTENDED_LIMIT     9U
#define JOB_NOTIFICATION_LIMIT 12U
#define JOB_CPU_RATE           15U
#define JOB_MESSAGE_FILTER     16U
#define JOB_NET_RATE           32U
#define JOB_NOTIFICATION_LIMIT_2 33U
#define JOB_FREEZE             18U
#define JOB_EXTENDED_USAGE     19U
#define JOB_WAKE               20U
#define JOB_BACKGROUND         21U
#define JOB_VIRTUAL_TIMERS     23U
#define JOB_CLEAR_EVENT        25U
#define JOB_INTERFERENCE       26U
#define JOB_CLEAR_PEAK         27U
#define JOB_MEMORY             28U
#define JOB_SHARED_COMMIT      29U
#define JOB_CONTAINER_ID       30U
#define JOB_IO_RATE            31U
#define JOB_IO_ATTRIBUTION     42U
#define JOB_TELEMETRY_ID       44U
#define JOB_ENERGY_TRACKING    46U
#define JOB_IO_PRIORITY        48U
#define JOB_PAGE_PRIORITY      49U

/*
 * What Windows 11 says to a class: the lengths that it takes for a question and for a setting, and the
 * status that follows for a job that is not a silo. Another length is a mismatch, and nothing is
 * returned then. Most structures grew at the end, so that two lengths fit.
 */
#define NO_LENGTH              0U
#define NO_DATA                0xFFFFU /* fits a request without data */
#define ANY_LENGTH             0xFFFEU /* a list, or not measured: up to the class itself */

#define NOT_A_CLASS            STATUS_INVALID_INFO_CLASS
#define NOT_A_SILO             ((NTSTATUS)0xC0000509)

struct job_class {
	u16 ask[2];
	NTSTATUS asked;
	u16 tell[2];
	NTSTATUS told;
};

static const struct job_class job_classes[] = {
	[1]  = { { 48 },         0,           { 48 },         NOT_A_CLASS },
	[2]  = { { 64 },         0,           { 64 },         0 },
	[3]  = { { ANY_LENGTH }, 0,           { 16 },         NOT_A_CLASS },
	[4]  = { { 4 },          0,           { 4 },          0 },
	[5]  = { { ANY_LENGTH }, 0,           { 40, 44 },     STATUS_NOT_SUPPORTED },
	[6]  = { { 4 },          0,           { 4 },          0 },
	[7]  = { { 16 },         NOT_A_CLASS, { 16 },         0 },
	[8]  = { { 96 },         0,           { 96 },         NOT_A_CLASS },
	[9]  = { { 144, 152 },   0,           { 144, 152 },   0 },
	[10] = { { 4 },          0,           { 4 },          NOT_A_CLASS },
	[11] = { { ANY_LENGTH }, 0,           { ANY_LENGTH }, 0 },
	[12] = { { 48, 56 },     0,           { 48, 56 },     0 },
	[13] = { { 80, 88 },     0,           { NO_DATA },    NOT_A_CLASS },
	[14] = { { ANY_LENGTH }, 0,           { ANY_LENGTH }, 0 },
	[15] = { { 8 },          0,           { 8 },          0 },
	[16] = { { 4 },          0,           { 4 },          0 },
	[17] = { { 8 },          0,           { 8 },          NOT_A_CLASS },
	[18] = { { 16 },         0,           { 16 },         0 },
	[19] = { { 432, 448 },   0,           { 432 },        NOT_A_CLASS },
	[20] = { { 40, 64 },     0,           { NO_DATA },    NOT_A_CLASS },
	[21] = { { NO_LENGTH },  0,           { 1 },          0 },
	[22] = { { NO_LENGTH },  0,           { 1 },          STATUS_INVALID_PARAMETER },
	[23] = { { NO_LENGTH },  0,           { 1 },          0 },
	[24] = { { 8 },          NOT_A_CLASS, { 8 },          STATUS_INVALID_PARAMETER },
	[25] = { { NO_DATA },    NOT_A_CLASS, { NO_DATA },    0 },
	[26] = { { 8 },          0,           { 8 },          NOT_A_CLASS },
	[27] = { { NO_DATA },    NOT_A_CLASS, { NO_DATA },    0 },
	[28] = { { 16, 40 },     0,           { 16 },         NOT_A_CLASS },
	[29] = { { 8 },          0,           { 8 },          NOT_A_CLASS },
	[30] = { { 16, 36 },     0,           { NO_DATA },    NOT_A_CLASS },
	[31] = { { 144, 148 },   STATUS_NOT_IMPLEMENTED, { 48, 96 }, 0 },
	[32] = { { 16 },         0,           { 16 },         0 },
	[33] = { { 72 },         0,           { 72 },         0 },
	[34] = { { 104 },        0,           { 104 },        NOT_A_CLASS },
	/* From here on mostly about silos (containers). A job cannot become one here. */
	[35] = { { NO_DATA },    NOT_A_CLASS, { ANY_LENGTH }, NOT_A_CLASS },
	[36] = { { 16 },         NOT_A_SILO,  { 16 },         NOT_A_CLASS },
	[37] = { { 16, 20 },     NOT_A_SILO,  { 16 },         STATUS_PRIVILEGE_NOT_HELD },
	[38] = { { 32, 40 },     NOT_A_SILO,  { 40 },         NOT_A_CLASS },
	[39] = { { NO_LENGTH },  0,           { NO_LENGTH },  0 },
	[40] = { { 16 },         NOT_A_CLASS, { ANY_LENGTH }, NOT_A_CLASS },
	[41] = { { 4 },          NOT_A_CLASS, { 4 },          STATUS_INVALID_PARAMETER },
	[42] = { { 72 },         0,           { 72 },         0 },
	[43] = { { NO_LENGTH },  0,           { 8 },          STATUS_INVALID_HANDLE },
	[44] = { { 16 },         0,           { 16 },         0 },
	[45] = { { 16 },         NOT_A_CLASS, { 16 },         NOT_A_SILO },
	[46] = { { 8 },          0,           { 8 },          0 },
	[47] = { { NO_LENGTH },  0,           { NO_LENGTH },  0 },
	[48] = { { 8 },          0,           { 8 },          0 },
	[49] = { { 8 },          0,           { 8 },          0 },
	[50] = { { 52 },         NOT_A_SILO,  { 52 },         NOT_A_CLASS },
};

NTSTATUS gb_job_check(u32 info_class, u32 len, bool set, bool *fits)
{
	const struct job_class *c;
	const u16 *lengths;
	int i;

	*fits = false;
	if (!info_class || info_class >= ARRAY_SIZE(job_classes))
		return NOT_A_CLASS;
	c = &job_classes[array_index_nospec(info_class, ARRAY_SIZE(job_classes))];
	lengths = set ? c->tell : c->ask;
	for (i = 0; i < ARRAY_SIZE(c->ask); i++)
		*fits |= lengths[i] == ANY_LENGTH || (len ? lengths[i] == len : lengths[i] == NO_DATA);
	return *fits ? (set ? c->told : c->asked) : STATUS_INFO_LENGTH_MISMATCH;
}

/* JOBOBJECT_FREEZE_INFORMATION */
#define FREEZE_OPERATION       0x1U
#define FILTER_OPERATION       0x2U
#define SWAP_OPERATION         0x4U
#define FREEZE_NOT_FROZEN      0x8U /* only in answers */

struct job_freeze {
	u32 flags;
	u8 freeze;
	u8 swap;
	u8 reserved[2];
	u32 wake_high;
	u32 wake_low;
};

struct job_io_counters {
	u64 reads, writes, others;
	u64 read_bytes, written_bytes, other_bytes;
};

/* JOBOBJECT_EXTENDED_ACCOUNTING_INFORMATION; the later version ends with two more words. */
struct job_extended_usage {
	struct gb_job_accounting basic;
	struct job_io_counters io;
	u64 disk_read_bytes, disk_written_bytes, disk_reads, disk_writes, disk_flushes;
	u64 context_switches;
	u64 cycles;
	u64 ready_time;
	u64 energy_cycles[4][2]; /* by quality of service: everything runs with the usual one */
	u64 energy_other[26];
	u64 later[2];
};

#define JOB_ENERGY_USUAL_QOS   1U

struct job_wake {
	u64 channel; /* a WNF state name */
	u64 counters[7];
};

struct job_memory {
	u64 used, peak;
	u64 shared;
	u64 reserved[2];
};

struct job_container {
	u8 id[16];
	u8 telemetry_id[16];
	u32 job_id;
};

struct job_attribution {
	u32 control;
	u32 reserved;
	u64 counters[8];
};

#define ATTRIBUTION_ENABLE     0x1U
#define ATTRIBUTION_DISABLE    0x2U

static_assert(sizeof(struct job_freeze) == 16);
static_assert(sizeof(struct gb_job_accounting) == 48);
static_assert(sizeof(struct job_extended_usage) == 448);
static_assert(sizeof(struct job_wake) == 64);
static_assert(sizeof(struct job_memory) == 40);
static_assert(sizeof(struct job_container) == 36);
static_assert(sizeof(struct job_attribution) == 72);

#define WNF_LIFETIME_TEMPORARY 3U
#define WNF_SCOPE_MACHINE      4U
#define DEFAULT_IO_PRIORITY    5U
#define DEFAULT_PAGE_PRIORITY  8U
#define NS_PER_NT_TICK         100U

static atomic_t job_ids = ATOMIC_INIT(0);

void gb_job_init(struct gb_ps_job *job)
{
	get_random_bytes(job->container_id, sizeof(job->container_id));
	job->job_id = (u32)atomic_inc_return(&job_ids);
	job->io_priority[1] = DEFAULT_IO_PRIORITY;
	job->page_priority[1] = DEFAULT_PAGE_PRIORITY;
}

void gb_job_exit(struct gb_ps_job *job)
{
	gb_free_properties(job->properties);
	if (job->wake_channel)
		(void)gb_wnf_delete_kernel(&job->wake_channel);
}

void gb_job_accounting(struct gb_ps_job *job, struct gb_job_accounting *out, struct gb_ps_job_usage *use)
{
	gb_ps_job_usage(job, use);
	memset(out, 0, sizeof(*out));
	out->user_time = out->period_user_time = use->user_ns / NS_PER_NT_TICK;
	out->kernel_time = out->period_kernel_time = use->kernel_ns / NS_PER_NT_TICK;
	out->page_faults = (u32)use->page_faults;
	gb_ps_job_lock_acquire();
	out->total_processes = job->total_processes;
	out->active_processes = job->active_processes;
	out->terminated_processes = job->total_terminated_processes;
	gb_ps_job_lock_release();
}

/* Windows makes the name with the job. Here most jobs are never asked for it. */
static NTSTATUS job_wake_channel(struct gb_ps_job *job, u64 *name)
{
	NTSTATUS st = STATUS_SUCCESS;
	u64 fresh = 0;

	gb_ps_job_lock_acquire();
	*name = job->wake_channel;
	gb_ps_job_lock_release();
	if (*name)
		return STATUS_SUCCESS;
	st = gb_wnf_create_kernel(&fresh, WNF_LIFETIME_TEMPORARY, WNF_SCOPE_MACHINE, false, NULL,
				  sizeof(struct job_wake), NULL);
	if (!NT_SUCCESS(st))
		return st;
	gb_ps_job_lock_acquire();
	if (!job->wake_channel)
		swap(job->wake_channel, fresh);
	*name = job->wake_channel;
	gb_ps_job_lock_release();
	if (fresh)
		(void)gb_wnf_delete_kernel(&fresh);
	return STATUS_SUCCESS;
}

static void job_extended_usage(struct gb_ps_job *job, struct job_extended_usage *out)
{
	struct gb_ps_job_usage use;

	memset(out, 0, sizeof(*out));
	gb_job_accounting(job, &out->basic, &use);
	out->io.reads = use.reads;
	out->io.writes = use.writes;
	out->io.read_bytes = use.read_bytes;
	out->io.written_bytes = use.written_bytes;
	out->disk_read_bytes = use.disk_read_bytes;
	out->disk_written_bytes = use.disk_written_bytes;
	out->context_switches = use.context_switches;
	out->cycles = use.cycles;
	out->energy_cycles[JOB_ENERGY_USUAL_QOS][0] = use.cycles;
}

/* The answer for a class of this file. gb_job_check() has accepted its length. */
NTSTATUS gb_job_query(struct gb_ps_job *job, u32 info_class, union gb_job_answer *answer)
{
	struct gb_ps_job_usage use;
	NTSTATUS st = STATUS_SUCCESS;

	BUILD_BUG_ON(sizeof(struct job_extended_usage) > sizeof(*answer));
	memset(answer, 0, sizeof(*answer));
	switch (info_class) {
	case JOB_EXTENDED_USAGE:
		job_extended_usage(job, (void *)answer);
		return STATUS_SUCCESS;
	case JOB_WAKE:
		return job_wake_channel(job, &((struct job_wake *)answer)->channel);
	case JOB_INTERFERENCE: /* nothing takes the processor from an app on purpose */
		return STATUS_SUCCESS;
	case JOB_SHARED_COMMIT:
		gb_ps_job_usage(job, &use);
		answer->words[0] = use.shared_bytes >> PAGE_SHIFT;
		return STATUS_SUCCESS;
	case JOB_MEMORY: {
		struct job_memory *out = (void *)answer;

		gb_ps_job_usage(job, &use);
		out->used = use.private_bytes;
		out->peak = use.peak_private_bytes;
		out->shared = use.shared_bytes;
		return STATUS_SUCCESS;
	}
	}

	gb_ps_job_lock_acquire();
	switch (info_class) {
	case JOB_FREEZE: {
		struct job_freeze *out = (void *)answer;

		out->flags = FREEZE_OPERATION | FILTER_OPERATION | SWAP_OPERATION |
			     (job->frozen ? 0U : FREEZE_NOT_FROZEN);
		out->freeze = job->frozen;
		out->swap = job->swapped;
		out->wake_high = job->wake_filter[0];
		out->wake_low = job->wake_filter[1];
		break;
	}
	case JOB_CONTAINER_ID: {
		struct job_container *out = (void *)answer;

		memcpy(out->id, job->container_id, sizeof(out->id));
		memcpy(out->telemetry_id, job->telemetry_id, sizeof(out->telemetry_id));
		out->job_id = job->job_id;
		break;
	}
	case JOB_IO_ATTRIBUTION:
		if (job->io_attribution)
			((struct job_attribution *)answer)->control = ATTRIBUTION_ENABLE;
		else
			st = STATUS_NOT_FOUND;
		break;
	case JOB_TELEMETRY_ID:
		memcpy(answer, job->telemetry_id, sizeof(job->telemetry_id));
		break;
	case JOB_ENERGY_TRACKING:
		memcpy(answer, job->energy_tracking, sizeof(job->energy_tracking));
		break;
	case JOB_IO_PRIORITY:
		memcpy(answer, job->io_priority, sizeof(job->io_priority));
		break;
	case JOB_PAGE_PRIORITY:
		memcpy(answer, job->page_priority, sizeof(job->page_priority));
		break;
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
	gb_ps_job_lock_release();
	return st;
}

static NTSTATUS job_set_freeze(struct gb_ps_job *job, const struct job_freeze *in)
{
	NTSTATUS st = STATUS_SUCCESS;

	/* A request of its own, for a job that stands still; only noted, as Linux swaps when it needs to. */
	if (in->flags == SWAP_OPERATION) {
		gb_ps_job_lock_acquire();
		if (job->frozen && in->swap <= 1U && in->swap != job->swapped)
			job->swapped = in->swap;
		else
			st = STATUS_INVALID_PARAMETER;
		gb_ps_job_lock_release();
		return st;
	}
	if (!in->flags || (in->flags & ~(FREEZE_OPERATION | FILTER_OPERATION)) || in->freeze > 1U)
		return STATUS_INVALID_PARAMETER;
	if (in->flags & FREEZE_OPERATION)
		st = gb_ps_job_freeze(job, in->freeze);
	if (NT_SUCCESS(st) && (in->flags & FILTER_OPERATION)) {
		gb_ps_job_lock_acquire();
		job->wake_filter[0] = in->wake_high;
		job->wake_filter[1] = in->wake_low;
		gb_ps_job_lock_release();
	}
	return st;
}

/* JOBOBJECT_BASIC_LIMIT_INFORMATION and what follows it in the extended one */
#define LIMIT_BASIC_SIZE       64U
#define LIMIT_FLAGS            16U /* offsets */
#define LIMIT_ACTIVE_PROCESSES 40U
#define LIMIT_PRIORITY_CLASS   56U
#define LIMIT_SCHEDULING_CLASS 60U
#define LIMIT_MEMORY           112U /* of a program and of the job */
#define LIMIT_HAS_ACTIVE_PROCESSES 0x08U
#define LIMIT_HAS_PRIORITY_CLASS   0x20U
#define LIMIT_HAS_SCHEDULING_CLASS 0x80U
#define SCHEDULING_CLASS_USUAL 5U
#define SCHEDULING_CLASS_LAST  9U

/* Fields without their flag read back as nothing, the scheduling class as the usual one. */
static NTSTATUS job_set_limits(struct gb_ps_job *job, const u8 *in, u32 len)
{
	u32 flags, scheduling_class, none = 0;
	u8 basic[LIMIT_BASIC_SIZE];

	memcpy(basic, in, sizeof(basic));
	memcpy(&flags, basic + LIMIT_FLAGS, sizeof(flags));
	memcpy(&scheduling_class, basic + LIMIT_SCHEDULING_CLASS, sizeof(scheduling_class));
	if (!(flags & LIMIT_HAS_SCHEDULING_CLASS))
		scheduling_class = SCHEDULING_CLASS_USUAL;
	if (scheduling_class > SCHEDULING_CLASS_LAST)
		return STATUS_INVALID_PARAMETER;
	if (scheduling_class > SCHEDULING_CLASS_USUAL &&
	    !gb_se_single_privilege_check(GB_SE_INCREASE_BASE_PRIORITY, gb_caller_mode()))
		return STATUS_PRIVILEGE_NOT_HELD;
	memcpy(basic + LIMIT_SCHEDULING_CLASS, &scheduling_class, sizeof(scheduling_class));
	if (!(flags & LIMIT_HAS_ACTIVE_PROCESSES))
		memcpy(basic + LIMIT_ACTIVE_PROCESSES, &none, sizeof(none));
	if (!(flags & LIMIT_HAS_PRIORITY_CLASS))
		memcpy(basic + LIMIT_PRIORITY_CLASS, &none, sizeof(none));
	gb_ps_job_lock_acquire();
	memcpy(job->extended_limits, basic, sizeof(basic));
	if (len > LIMIT_BASIC_SIZE)
		memcpy(job->extended_limits + LIMIT_MEMORY, in + LIMIT_MEMORY, 2 * sizeof(u64));
	gb_ps_job_lock_release();
	return STATUS_SUCCESS;
}

/* JOBOBJECT_CPU_RATE_CONTROL_INFORMATION */
#define CPU_RATE_ENABLE        0x01U
#define CPU_RATE_WEIGHT        0x02U
#define CPU_RATE_MIN_MAX       0x10U
#define CPU_RATE_FLAGS         0x3FU
#define CPU_RATE_FULL          10000U /* hundredths of a percent */
#define CPU_WEIGHT_LAST        9U

/* Job lock held. Kept without an effect. Turning off what was never on is an error. */
static NTSTATUS job_set_cpu_rate(struct gb_ps_job *job, const u32 *in)
{
	const u32 flags = in[0], low = in[1] & 0xFFFFU, high = in[1] >> 16;
	bool ok;

	if (flags & ~CPU_RATE_FLAGS)
		return STATUS_INVALID_PARAMETER;
	if (!(flags & CPU_RATE_ENABLE)) {
		memset(job->cpu_rate_control, 0, sizeof(job->cpu_rate_control));
		return flags || job->cpu_rate_used ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	}
	if (flags & CPU_RATE_WEIGHT)
		ok = in[1] >= 1U && in[1] <= CPU_WEIGHT_LAST;
	else if (flags & CPU_RATE_MIN_MAX)
		ok = low <= high && high >= 1U && high <= CPU_RATE_FULL;
	else
		ok = in[1] >= 1U && in[1] <= CPU_RATE_FULL;
	if (!ok)
		return STATUS_INVALID_PARAMETER;
	memcpy(job->cpu_rate_control, in, sizeof(job->cpu_rate_control));
	job->cpu_rate_used = true;
	return STATUS_SUCCESS;
}

/* JOBOBJECT_NET_RATE_CONTROL_INFORMATION */
struct job_net_rate {
	u64 bandwidth;
	u32 flags;
	u8 tag;
	u8 reserved[3];
};

#define NET_RATE_ENABLE        0x1U
#define NET_RATE_BANDWIDTH     0x2U
#define NET_RATE_TAG           0x4U
#define NET_RATE_WHAT          (NET_RATE_BANDWIDTH | NET_RATE_TAG)
#define NET_TAG_END            64U

/* Job lock held. Kept without an effect. A tag and a bandwidth can be set one after the other. */
static NTSTATUS job_set_net_rate(struct gb_ps_job *job, const struct job_net_rate *in)
{
	struct job_net_rate now;

	BUILD_BUG_ON(sizeof(now) != sizeof(job->net_rate_control));
	if (!(in->flags & NET_RATE_WHAT) || (in->flags & ~(NET_RATE_ENABLE | NET_RATE_WHAT)) ||
	    ((in->flags & NET_RATE_TAG) && in->tag >= NET_TAG_END))
		return STATUS_INVALID_PARAMETER;
	if (!(in->flags & NET_RATE_ENABLE)) {
		memset(job->net_rate_control, 0, sizeof(job->net_rate_control));
		return STATUS_SUCCESS;
	}
	memcpy(&now, job->net_rate_control, sizeof(now));
	if (in->flags & NET_RATE_BANDWIDTH)
		now.bandwidth = in->bandwidth;
	if (in->flags & NET_RATE_TAG)
		now.tag = in->tag;
	now.flags |= in->flags;
	memcpy(job->net_rate_control, &now, sizeof(now));
	return STATUS_SUCCESS;
}

/* A setting. gb_job_check() has accepted its length. */
NTSTATUS gb_job_set(struct gb_ps_job *job, u32 info_class, u64 user_ptr, u32 len)
{
	union gb_job_answer in = {};
	NTSTATUS st = STATUS_SUCCESS;

	if (WARN_ON_ONCE(len > sizeof(in)))
		return STATUS_INFO_LENGTH_MISMATCH;
	if (len && (!user_ptr || copy_from_user(&in, u64_to_user_ptr(user_ptr), len)))
		return STATUS_ACCESS_VIOLATION;
	if (info_class == JOB_FREEZE)
		return job_set_freeze(job, (const struct job_freeze *)&in);
	if (info_class == JOB_BASIC_LIMIT || info_class == JOB_EXTENDED_LIMIT)
		return job_set_limits(job, in.bytes, len);

	gb_ps_job_lock_acquire();
	switch (info_class) {
	case JOB_UI_RESTRICTIONS:
		job->ui_restrictions = (u32)in.words[0];
		break;
	case JOB_END_OF_TIME:
		job->end_of_job_action = (u32)in.words[0];
		break;
	case JOB_NOTIFICATION_LIMIT:
	case JOB_NOTIFICATION_LIMIT_2:
		memcpy(job->notification_limit, &in, sizeof(job->notification_limit));
		break;
	case JOB_CPU_RATE:
		st = job_set_cpu_rate(job, (const u32 *)&in);
		break;
	case JOB_MESSAGE_FILTER:
		job->completion_filter = (u32)in.words[0];
		break;
	case JOB_NET_RATE:
		st = job_set_net_rate(job, (const struct job_net_rate *)&in);
		break;
	case JOB_BACKGROUND:
		job->background = in.bytes[0] != 0;
		break;
	case JOB_VIRTUAL_TIMERS: /* cannot be turned off again */
		if (in.bytes[0] != 1)
			st = STATUS_INVALID_PARAMETER;
		break;
	case JOB_CLEAR_EVENT:
		job->header.SignalState = 0;
		break;
	case JOB_CLEAR_PEAK:
		job->peak_private_bytes = 0;
		break;
	case JOB_IO_ATTRIBUTION: {
		const u32 control = ((const struct job_attribution *)&in)->control;

		if (control != ATTRIBUTION_ENABLE && control != ATTRIBUTION_DISABLE)
			st = STATUS_INVALID_PARAMETER;
		else
			job->io_attribution = control == ATTRIBUTION_ENABLE;
		break;
	}
	case JOB_TELEMETRY_ID:
		memcpy(job->telemetry_id, &in, sizeof(job->telemetry_id));
		break;
	case JOB_ENERGY_TRACKING:
		memcpy(job->energy_tracking, &in, sizeof(job->energy_tracking));
		break;
	case JOB_IO_PRIORITY:
		memcpy(job->io_priority, &in, sizeof(job->io_priority));
		break;
	case JOB_PAGE_PRIORITY:
		memcpy(job->page_priority, &in, sizeof(job->page_priority));
		break;
	case JOB_IO_RATE:
		break;
	default:
		st = STATUS_INVALID_INFO_CLASS;
		break;
	}
	gb_ps_job_lock_release();
	return st;
}
