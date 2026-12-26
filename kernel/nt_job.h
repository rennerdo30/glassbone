/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * What a job is asked and told beyond its limits (nt_job.c). Membership is in nt_ps.c.
 */
#ifndef _GLASSBONE_NT_JOB_H
#define _GLASSBONE_NT_JOB_H

#include <linux/types.h>
#include "nt_abi.h"
#include "nt_ps.h"

/* JOBOBJECT_BASIC_ACCOUNTING_INFORMATION */
struct gb_job_accounting {
	u64 user_time, kernel_time;
	u64 period_user_time, period_kernel_time;
	u32 page_faults;
	u32 total_processes, active_processes, terminated_processes;
};

/* Room for the longest answer */
union gb_job_answer {
	u8 bytes[448];
	u64 words[56];
};

void gb_job_init(struct gb_ps_job *job);
void gb_job_exit(struct gb_ps_job *job);
void gb_job_accounting(struct gb_ps_job *job, struct gb_job_accounting *out, struct gb_ps_job_usage *use);
/*
 * Whether a class takes this length, to ask (or @set) something: a mismatch if not, a class's fixed
 * refusal, or success for what the caller answers itself.
 */
NTSTATUS gb_job_check(u32 info_class, u32 len, bool set, bool *fits);
NTSTATUS gb_job_query(struct gb_ps_job *job, u32 info_class, union gb_job_answer *answer);
NTSTATUS gb_job_set(struct gb_ps_job *job, u32 info_class, u64 user_ptr, u32 len);

#endif
