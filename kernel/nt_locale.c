// SPDX-License-Identifier: GPL-2.0-only
/*
 * Languages and regions. The installation has a language and a region for the system. Every session has those of its user, which
 * win32k and the sign-in tell the kernel. Until then those for nobody (.DEFAULT) and of the system count.
 */
#include <linux/kernel.h>
#include <linux/kstrtox.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>

#include "driver_host.h"
#include "nt_cm.h"
#include "nt_locale.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_services.h"
#include "nt_caller.h"

#define NLS_KEY  "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\"
#define USERS_KEY "\\Registry\\User\\"
#define REGION_KEY "\\Control Panel\\International" /* of a user */

#define ENGLISH_US    0x0409U /* for an installation whose registry does not say */
#define ID_ROOM       16      /* characters of a number like 00000409 */
#define MAX_LOCALE_ID 0xfffffU

static DEFINE_XARRAY(session_locales);      /* by session, as values */
static DEFINE_XARRAY(session_ui_languages);

/* The registry has these numbers as text, in hexadecimal. 0: there is none. */
static u32 read_id(const char *key, const char *value)
{
	WCHAR wide[ID_ROOM] = { };
	char text[ID_ROOM + 1] = { };
	u32 id = 0, i;

	gb_cm_read(key, value, wide, sizeof(wide));
	for (i = 0; i < ID_ROOM && wide[i] && wide[i] < 0x80; i++)
		text[i] = (char)wide[i];
	return kstrtou32(text, 16, &id) ? 0 : id;
}

static u32 session_id(void)
{
	PEPROCESS process = gb_ps_current_process();

	return process ? gb_ps_process_session_id(process) : 0;
}

/* A setting that was made for the session, or 0 */
static u32 of_session(struct xarray *settings)
{
	void *entry = xa_load(settings, session_id());

	return xa_is_value(entry) ? (u32)xa_to_value(entry) : 0;
}

static NTSTATUS set_for_session(struct xarray *settings, u32 id)
{
	if (id > MAX_LOCALE_ID)
		return STATUS_INVALID_PARAMETER;
	if (id)
		return xa_is_err(xa_store(settings, session_id(), xa_mk_value(id), GFP_KERNEL)) ? STATUS_NO_MEMORY : STATUS_SUCCESS;
	xa_erase(settings, session_id());
	return STATUS_SUCCESS;
}

static u32 system_locale(void)
{
	return read_id(NLS_KEY "Locale", "(Default)") ?: ENGLISH_US;
}

static u32 user_locale(void)
{
	return of_session(&session_locales) ?: read_id(USERS_KEY ".DEFAULT" REGION_KEY, "Locale") ?: system_locale();
}

USHORT gb_locale_ui_language(void)
{
	return (USHORT)(of_session(&session_ui_languages) ?: read_id(NLS_KEY "Language", "Default") ?: ENGLISH_US);
}

USHORT gb_locale_install_language(void)
{
	return (USHORT)(read_id(NLS_KEY "Language", "InstallLanguage") ?: ENGLISH_US);
}

void gb_locale_exit(void)
{
	xa_destroy(&session_locales);
	xa_destroy(&session_ui_languages);
}

/* ---- For programs ---- */

NTSTATUS gb_svc_NtQueryDefaultLocale(const u64 *a)
{
	const u32 id = (u8)a[0] ? user_locale() : system_locale();

	return put_user(id, (u32 __user *)a[1]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQueryDefaultUILanguage(const u64 *a)
{
	return put_user(gb_locale_ui_language(), (USHORT __user *)a[0]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtQueryInstallUILanguage(const u64 *a)
{
	return put_user(gb_locale_install_language(), (USHORT __user *)a[0]) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- For drivers ---- */

static u32 locale_of_current_user(void)
{
	char key[sizeof(USERS_KEY) + GB_SE_SID_TEXT + sizeof(REGION_KEY)] = USERS_KEY;

	if (!gb_se_current_user_name(key + sizeof(USERS_KEY) - 1, GB_SE_SID_TEXT))
		return 0;
	strlcat(key, REGION_KEY, sizeof(key));
	return read_id(key, "Locale");
}

/*
 * The region of the user, 0 for the one in the settings of the user that the caller works for: win32k says so at every sign-in.
 * The region of the system changes with the next start only, as in the registry.
 */
static NTSTATUS NTAPI zw_SetDefaultLocale(BOOLEAN user, ULONG id)
{
	if (user && !id)
		id = locale_of_current_user();
	if (unlikely(gb_trace_session))
		pr_info("glassbone[nls]: region of the %s in session %u: %x\n", user ? "user" : "system", session_id(), id);
	return user ? set_for_session(&session_locales, id) : STATUS_NOT_SUPPORTED;
}

/* 0: the user has no wish of their own. A list of preferred languages (PreferredUILanguages) is not looked at yet. */
static NTSTATUS NTAPI zw_SetDefaultUILanguage(USHORT id)
{
	if (unlikely(gb_trace_session))
		pr_info("glassbone[nls]: language in session %u: %x\n", session_id(), id);
	return set_for_session(&session_ui_languages, id);
}

/* The languages of a thread, in the order of its wishes. No program can set its own yet. */
static NTSTATUS NTAPI nt_RtlGetThreadLangIdByIndex(PETHREAD thread, ULONG index, USHORT *language, PULONG flags)
{
	(void)thread;
	if (index)
		return STATUS_NO_MORE_ENTRIES;
	if (language)
		*language = gb_locale_ui_language();
	if (flags)
		*flags = 0;
	return STATUS_SUCCESS;
}

static const struct nt_export_entry exports[] = {
	{ "ZwSetDefaultLocale", (void *)zw_SetDefaultLocale },
	{ "ZwSetDefaultUILanguage", (void *)zw_SetDefaultUILanguage },
	{ "RtlGetThreadLangIdByIndex", (void *)nt_RtlGetThreadLangIdByIndex },
};

const struct gb_export_table gb_locale_export_table = GB_EXPORT_TABLE(exports);
