// SPDX-License-Identifier: GPL-2.0-only
/*
 * Events, semaphores, mutexes and waiting for them.
 */
#include "nt_exports_internal.h"

void NTAPI nt_KeInitializeEvent(PKEVENT event, ULONG type, BOOLEAN state)
{
	gb_ke_initialize_event(event, type, state != 0);
}

LONG NTAPI nt_KeSetEvent(PKEVENT event, LONG increment, BOOLEAN wait)
{
	(void)increment;
	(void)wait;
	return gb_ke_set_event(event);
}

static void NTAPI nt_KeClearEvent(PKEVENT event)
{
	(void)gb_ke_reset_event(event);
}

LONG NTAPI nt_KeResetEvent(PKEVENT event)
{
	return gb_ke_reset_event(event);
}

static void NTAPI nt_KeInitializeMutex(PKMUTEX mutex, ULONG level)
{
	(void)level;
	gb_ke_initialize_mutant(mutex, false);
}

static void NTAPI nt_KeInitializeMutant(PKMUTANT mutant, BOOLEAN initial_owner)
{
	gb_ke_initialize_mutant(mutant, initial_owner != 0);
}

static LONG NTAPI nt_KeReleaseMutant(PKMUTANT mutant, KPRIORITY increment,
				     BOOLEAN abandoned, BOOLEAN wait)
{
	LONG prev = 0;

	(void)increment;
	(void)wait;
	(void)gb_ke_release_mutant(mutant, abandoned != 0, &prev);
	return prev;
}

static LONG NTAPI nt_KeReleaseMutex(PKMUTEX mutex, BOOLEAN wait)
{
	return nt_KeReleaseMutant(mutex, 1, 0, wait);
}

static PETHREAD NTAPI nt_KeQueryOwnerMutant(PKMUTANT mutant)
{
	return gb_ke_mutant_owner(mutant);
}

NTSTATUS NTAPI nt_KeWaitForSingleObject(PVOID object,
					       ULONG wait_reason,
					       KPROCESSOR_MODE wait_mode,
					       BOOLEAN alertable,
					       PLARGE_INTEGER timeout)
{
	NTSTATUS st;

	(void)wait_reason;
	if (!object)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);

	if (unlikely(gb_trace_nt) &&
	    READ_ONCE(((DISPATCHER_HEADER *)object)->SignalState) <= 0) {
		DISPATCHER_HEADER *hdr = (DISPATCHER_HEADER *)object;
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		pr_info("glassbone[trace]: KeWaitForSingleObject tid=%d obj=%px type=%u state=%d timeout=%lld caller=%px(img=%px+0x%lx)\n",
			task_pid_vnr(current), object, hdr->Type,
			READ_ONCE(hdr->SignalState),
			timeout ? timeout->QuadPart : 0LL,
			ra, img, img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
	}

	st = gb_ke_wait(1, &object, WaitAny, wait_mode, alertable != 0,
			timeout ? &timeout->QuadPart : NULL);
	gb_maybe_terminate_stopping_kthread(st);
	gb_uac_restore_if_active();
	return st;
}

NTSTATUS NTAPI nt_KeWaitForMultipleObjects(ULONG count,
						  PVOID objects[],
						  ULONG wait_type,
						  ULONG wait_reason,
						  KPROCESSOR_MODE wait_mode,
						  BOOLEAN alertable,
						  PLARGE_INTEGER timeout,
						  PVOID wait_block_array)
{
	NTSTATUS st;

	(void)wait_reason;
	(void)wait_block_array;

	if (count == 0 || count > GB_KE_MAXIMUM_WAIT_OBJECTS || !objects)
		return STATUS_INVALID_PARAMETER;
	gb_maybe_terminate_stopping_kthread(STATUS_SUCCESS);

	if (unlikely(gb_trace_nt)) {
		DISPATCHER_HEADER *h0 = (DISPATCHER_HEADER *)objects[0];
		DISPATCHER_HEADER *h1 = count > 1 ? (DISPATCHER_HEADER *)objects[1] : NULL;
		void *ra = __builtin_return_address(0);
		PVOID img = gb_host_find_image_base_for_ptr(ra);

		pr_info_ratelimited("glassbone[trace]: KeWaitForMultipleObjects tid=%d cnt=%u o0=%px(t=%u,s=%d) o1=%px(t=%u,s=%d) mode=%u alert=%u to=%lld caller=%px(img=%px+0x%lx)\n",
				    task_pid_vnr(current), count,
				    objects[0], h0 ? h0->Type : 0, h0 ? READ_ONCE(h0->SignalState) : -1,
				    count > 1 ? objects[1] : NULL, h1 ? h1->Type : 0, h1 ? READ_ONCE(h1->SignalState) : -1,
				    wait_mode, alertable,
				    timeout ? timeout->QuadPart : 0LL,
				    ra, img, img ? (unsigned long)((u8 *)ra - (u8 *)img) : 0UL);
	}

	st = gb_ke_wait(count, objects, wait_type, wait_mode, alertable != 0,
			timeout ? &timeout->QuadPart : NULL);
	gb_maybe_terminate_stopping_kthread(st);
	gb_uac_restore_if_active();
	return st;
}

static LONG NTAPI nt_KeReadStateEvent(PKEVENT event)
{
	return event ? gb_ke_read_state(&event->Header) : 0;
}

static void NTAPI nt_KeInitializeSemaphore(PKSEMAPHORE sem, LONG count, LONG limit)
{
	gb_ke_initialize_semaphore(sem, count, limit > 0 ? limit : 1);
}

static LONG NTAPI nt_KeReleaseSemaphore(PKSEMAPHORE sem, KPRIORITY inc,
					LONG adjustment, BOOLEAN wait)
{
	LONG prev = 0;

	(void)inc;
	(void)wait;
	if (!sem || adjustment <= 0)
		return 0;
	(void)gb_ke_release_semaphore(sem, adjustment, &prev);
	return prev;
}

static LONG NTAPI nt_KeReadStateMutex(PVOID mutex)
{
	return mutex ? gb_ke_read_state(&((PKMUTANT)mutex)->Header) : 1;
}

static LONG NTAPI nt_KeReadStateSemaphore(PVOID sem)
{
	return sem ? gb_ke_read_state(&((PKSEMAPHORE)sem)->Header) : 0;
}

static LONG NTAPI nt_KePulseEvent(PKEVENT ev, LONG inc, BOOLEAN wait)
{
	(void)inc;
	(void)wait;
	return gb_ke_pulse_event(ev);
}

static const struct nt_export_entry exports[] = {
	{ "ExEventObjectType", (void *)&gb_ke_event_type },
	{ "KeWaitForSingleObject", (void *)nt_KeWaitForSingleObject },
	{ "KeWaitForMultipleObjects", (void *)nt_KeWaitForMultipleObjects },
	{ "KeInitializeEvent", (void *)nt_KeInitializeEvent },
	{ "KeSetEvent", (void *)nt_KeSetEvent },
	{ "KeClearEvent", (void *)nt_KeClearEvent },
	{ "KeResetEvent", (void *)nt_KeResetEvent },
	{ "KeInitializeMutex", (void *)nt_KeInitializeMutex },
	{ "KeInitializeMutant", (void *)nt_KeInitializeMutant },
	{ "KeReleaseMutex", (void *)nt_KeReleaseMutex },
	{ "KeReleaseMutant", (void *)nt_KeReleaseMutant },
	{ "KeQueryOwnerMutant", (void *)nt_KeQueryOwnerMutant },
	{ "KeReadStateEvent", (void *)nt_KeReadStateEvent },
	{ "KeInitializeSemaphore", (void *)nt_KeInitializeSemaphore },
	{ "KeReleaseSemaphore", (void *)nt_KeReleaseSemaphore },
	{ "KeReadStateMutex", (void *)nt_KeReadStateMutex },
	{ "KeReadStateSemaphore", (void *)nt_KeReadStateSemaphore },
	{ "KePulseEvent", (void *)nt_KePulseEvent },
};

const struct gb_export_table gb_ke_wait_export_table = GB_EXPORT_TABLE(exports);
