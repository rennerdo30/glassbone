// SPDX-License-Identifier: GPL-2.0-only
/*
 * ntoskrnl.exe and hal.dll for drivers: finding their functions by name, start and end. The functions are in files by topic,
 * each with a table of its own.
 */
#include "nt_machine.h"
#include "nt_power.h"
#include "nt_power_request.h"
#include "nt_exports_internal.h"
#include "nt_feature.h"
#include "nt_shutdown.h"
#include "nt_small_svc.h"

/* Consume only the matching loader registration. No vm_munmap here: it
 * takes a new mmap write lock and could remove a later occupant. The loader
 * serializes the validation and the exact-length unmap with its VM changes.
 */
int gb_nt_release_image(struct file *owner, const struct gb_release_image *req)
{
	struct mm_struct *mm = current->mm;
	struct gb_win_proc *wp;
	struct gb_image_watch *image;
	unsigned long flags;
	int err = -ESTALE;

	if (!req || req->flags || !req->cookie || !req->image_size ||
	    req->address < req->image_base || req->address - req->image_base >= req->image_size)
		return -EINVAL;
	wp = gb_get_image_process(current, mm);
	if (!wp)
		return -EPERM;
	down_write(&wp->image_lock);
	if (wp->owner != owner || wp->image_base == req->image_base) {
		err = -EPERM;
		goto out;
	}
	image = gb_find_image(wp, req->address);
	if (!image) {
		err = -ENOENT;
		goto out;
	}
	if (image == wp->image || image->base != req->image_base || image->size != req->image_size ||
	    image->cookie != req->cookie || READ_ONCE(image->retired))
		goto out;
	mmap_read_lock(mm);
	if (gb_image_extent(mm, image, NULL) &&
	    gb_image_header_bytes(mm, image->base, image->header, image->header_len, true)) {
		spin_lock_irqsave(&gb_win_proc_lock, flags);
		if (gb_win_proc_find_locked(wp->tgid) == wp && gb_win_proc_matches(wp, current, mm) &&
		    !READ_ONCE(image->retired)) {
			list_del(&image->node);
			err = 0;
		}
		spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	}
	mmap_read_unlock(mm);
	if (!err)
		gb_unwatch_image(image);
out:
	up_write(&wp->image_lock);
	gb_win_proc_put(wp);
	return err;
}

/* Real PnP Notification registry (IoRegisterPlugPlayNotification / IoUnregisterPlugPlayNotification) */
#define GB_PNP_EVENT_CAT_HW_PROFILE    1U

#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES            ((NTSTATUS)0x80000006U)
#endif

#ifndef STATUS_NOT_SUPPORTED
#endif

#ifndef STATUS_NAME_TOO_LONG
#endif

#ifndef STATUS_FLT_NO_DEVICE_OBJECT
#define STATUS_FLT_NO_DEVICE_OBJECT     ((NTSTATUS)0xC01C0019U)
#endif

#define FILE_ALL_OF_IT 0x001F01FFU /* FILE_ALL_ACCESS */

#define THREAD_IMPERSONATION_TOKEN 5U

#ifndef STATUS_NO_MATCH
#define STATUS_NO_MATCH          ((NTSTATUS)0xC0000272L)
#endif

/* Every file has its functions for drivers in a table of its own. */
static const struct gb_export_table *const gb_ntoskrnl_tables[] = {
	&gb_feature_export_table,
	&gb_fsrtl_export_table,
	&gb_irp_ext_export_table,
	&gb_prefix_export_table,
	&gb_io_share_export_table,
	&gb_fsrtl_lock_export_table,
	&gb_fsrtl_oplock_export_table,
	&gb_fsrtl_misc_export_table,
	&gb_unc_export_table,
	&gb_cache_export_table,
	&gb_se_session_export_table,
	&gb_power_request_export_table,
	&gb_ex_pool_export_table,
	&gb_ex_lock_export_table,
	&gb_ex_resource_export_table,
	&gb_ke_time_export_table,
	&gb_ke_dpc_export_table,
	&gb_ke_apc_export_table,
	&gb_ke_timer_export_table,
	&gb_mm_driver_export_table,
	&gb_mdl_export_table,
	&gb_ps_driver_export_table,
	&gb_ke_wait_export_table,
	&gb_callbacks_export_table,
	&gb_ke_cpu_export_table,
	&gb_io_pnp_export_table,
	&gb_io_irp_export_table,
	&gb_ob_driver_export_table,
	&gb_zw_driver_export_table,
	&gb_se_driver_export_table,
	&gb_rtl_text_export_table,
	&gb_rtl_data_export_table,
	&gb_zw_export_table,
	&gb_codepage_export_table,
	&gb_status_error_export_table,
	&gb_version_export_table,
	&gb_time_zone_export_table,
	&gb_locale_export_table,
	&gb_security_export_table,
	&gb_etw_drivers_export_table,
	&gb_secure_export_table,
	&gb_not_built_export_table,
	&gb_ps_export_table,
	&gb_ob_export_table,
	&gb_cm_export_table,
	&gb_win32k_rt_export_table,
	&gb_win32k_export_table,
	&gb_net_export_table,
	&gb_server_export_table,
	&gb_hash_export_table,
};

/* All functions by name. The compiler cannot see when two files offer the same one, so the start fails then. */
static const struct nt_export_entry **gb_export_index;

static size_t gb_export_count;

static int gb_export_order(const void *a, const void *b)
{
	const struct nt_export_entry *const *x = a, *const *y = b;

	return strcmp((*x)->name, (*y)->name);
}

static void gb_exports_drop_index(void)
{
	kvfree(gb_export_index);
	gb_export_index = NULL;
	gb_export_count = 0;
}

static int gb_exports_index(void)
{
	size_t total = 0, i, j;
	int rc = 0;

	for (i = 0; i < ARRAY_SIZE(gb_ntoskrnl_tables); i++)
		total += gb_ntoskrnl_tables[i]->count;
	gb_export_index = kvmalloc_array(total, sizeof(*gb_export_index), GFP_KERNEL);
	if (!gb_export_index)
		return -ENOMEM;
	for (i = 0; i < ARRAY_SIZE(gb_ntoskrnl_tables); i++)
		for (j = 0; j < gb_ntoskrnl_tables[i]->count; j++)
			gb_export_index[gb_export_count++] = &gb_ntoskrnl_tables[i]->entries[j];
	sort(gb_export_index, gb_export_count, sizeof(*gb_export_index), gb_export_order, NULL);
	for (i = 1; i < gb_export_count; i++) {
		if (strcmp(gb_export_index[i - 1]->name, gb_export_index[i]->name))
			continue;
		pr_err("glassbone: %s is offered twice: %ps and %ps\n", gb_export_index[i]->name, gb_export_index[i - 1]->fn, gb_export_index[i]->fn);
		rc = -EEXIST;
	}
	return rc;
}

void *gb_ntoskrnl_lookup(const char *symbol_name)
{
	const struct nt_export_entry wanted = { .name = symbol_name }, *key = &wanted, **found;

	found = gb_export_index ? bsearch(&key, gb_export_index, gb_export_count, sizeof(*gb_export_index), gb_export_order) : NULL;
	return found ? (*found)->fn : NULL;
}

static bool mod_name_is_ntoskrnl(const char *mod)
{
	return strcasecmp(mod, "ntoskrnl.exe") == 0 ||
	       strcasecmp(mod, "hal.dll") == 0 ||
	       strcasecmp(mod, "halmacpi.dll") == 0 ||
	       strcasecmp(mod, "kdcom.dll") == 0 ||
	       strcasecmp(mod, "ntkrnlpa.exe") == 0 ||
	       strcasecmp(mod, "ntkrnlmp.exe") == 0 ||
	       strcasecmp(mod, "ntkrpamp.exe") == 0;
}

void *gb_lookup_nt_export(const char *module_name, const char *symbol_name)
{
	if (!module_name || !symbol_name || !mod_name_is_ntoskrnl(module_name))
		return NULL;
	return gb_ntoskrnl_lookup(symbol_name);
}

void *gb_resolve_nt_export(const char *module_name,
			   const char *symbol_name,
			   void *ctx)
{
	void *fn = NULL;

	(void)ctx;
	if (!module_name || !symbol_name)
		return NULL;

	if (mod_name_is_ntoskrnl(module_name)) {
		fn = gb_ntoskrnl_lookup(symbol_name);
	} else {
		PVOID base = NULL;
		u32 sz = 0;

		if (gb_host_find_loaded_image(module_name, &base, &sz, NULL)) {
			fn = gb_pe_find_export(base, sz, symbol_name);
			if (fn)
				return fn;
		}
		pr_warn("glassbone: unsupported import module '%s' (symbol '%s')\n",
			module_name, symbol_name);
		return NULL;
	}

	if (!fn)
		pr_warn("glassbone: unresolved import %s!%s\n", module_name, symbol_name);
	else if (unlikely(gb_trace_nt))
		pr_info("glassbone[trace]: IAT %s!%s -> %px\n", module_name, symbol_name, fn);
	return fn;
}

/* The order of the start, and what undoes each step */
static const struct {
	int  (*start)(void);
	void (*end)(void);
} gb_steps[] = {
	{ gb_ke_init_driver_data, NULL },
	{ gb_exports_index, gb_exports_drop_index },
	{ gb_ke_init, gb_ke_exit },
	{ gb_ps_init, gb_ps_exit },
	{ gb_ob_init, gb_ob_exit },
	{ gb_ps_types_init, gb_ps_types_exit },
	{ gb_ke_obj_init, gb_ke_obj_exit },
	{ gb_small_services_init, NULL },
	{ gb_se_init, gb_se_exit },
	{ gb_iocp_init, gb_iocp_exit },
	{ gb_power_request_init, gb_power_request_exit },
	{ gb_time_slip_init, gb_time_slip_exit },
	{ gb_alpc_init, gb_alpc_exit },
	{ gb_file_init, gb_file_exit },
	{ gb_section_init, gb_section_exit },
	{ gb_zw_init, NULL },
	{ gb_cm_init, gb_cm_exit },
	{ gb_machine_start, gb_machine_stop },
	{ gb_wnf_init, gb_wnf_exit },
	{ gb_power_init, gb_power_exit },
	{ gb_etw_init, gb_etw_exit },
	{ gb_win32k_exports_init, gb_win32k_exports_exit },
	{ gb_dpc_init, gb_dpc_exit },
	{ gb_timers_init, gb_timers_exit },
	{ gb_work_init, gb_work_exit },
	{ gb_ps_init_driver_data, gb_ps_exit_driver_data },
};

/* The end has an order of its own: what still holds something of others goes first. */
static void (*const gb_ends[])(void) = {
	gb_win_procs_exit, /* first, so that no process adds work to the queues that end next */
	gb_timers_exit, gb_work_exit, gb_dpc_exit, gb_driver_requests_drain, gb_callbacks_exit, gb_pnp_exit, gb_pool_exit, gb_irp_exit, gb_ps_exit_driver_data,
	gb_feat_exit, gb_po_setting_exit, gb_boot_fb_exit, gb_win32k_exports_exit, gb_section_exit, gb_file_exit,
	gb_power_exit, gb_alpc_exit, gb_wnf_exit, gb_etw_exit, gb_license_exit, gb_ps_exit, gb_machine_stop, gb_cm_exit, gb_ke_obj_exit, gb_iocp_exit, gb_se_exit,
	gb_shutdown_exit, gb_time_slip_exit, gb_power_request_exit, gb_ps_types_exit, gb_ob_exit, gb_ke_exit, gb_exports_drop_index,
};

static bool gb_has_started(void (*end)(void), size_t steps)
{
	while (steps--)
		if (gb_steps[steps].end == end)
			return true;
	return false;
}

int gb_nt_exports_init(void)
{
	size_t i, j;
	int rc;

	for (i = 0; i < ARRAY_SIZE(gb_steps); i++) {
		rc = gb_steps[i].start();
		if (!rc)
			continue;
		pr_err("glassbone: %ps failed: %d\n", gb_steps[i].start, rc);
		/* The index of the functions is there even when it has mistakes. */
		if (gb_steps[i].start == gb_exports_index)
			gb_exports_drop_index();
		for (j = 0; j < ARRAY_SIZE(gb_ends); j++)
			if (gb_has_started(gb_ends[j], i))
				gb_ends[j]();
		return rc;
	}
	return 0;
}

void gb_nt_exports_exit(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(gb_ends); i++)
		gb_ends[i]();
}

/* Before the first driver goes: nothing of them runs any more while all of their code is still there. */
void gb_nt_exports_quiesce_all(void)
{
	gb_cm_quiesce(); /* tells drivers that wait for a change, with a work item */
	gb_timers_forget(NULL);
	gb_dpc_flush();
	gb_work_flush();
	/* Threads of drivers may sleep in one of these. */
	gb_wnf_quiesce();
	gb_alpc_quiesce();
	gb_iocp_quiesce();
	gb_sys_threads_stop(NULL);
}

void gb_nt_exports_cleanup_driver(struct gb_loaded_driver *drv)
{
	if (!drv)
		return;
	gb_timers_forget(drv);
	gb_dpc_flush();
	if (drv->initialized)
		gb_work_flush();
	gb_sys_threads_stop(drv);
	gb_notify_forget(drv);
	gb_excb_forget(drv);
	gb_se_forget_listeners(drv);
	gb_pnp_forget(drv);
	if (drv->drv_obj)
		gb_drv_ext_forget(drv->drv_obj);
}
