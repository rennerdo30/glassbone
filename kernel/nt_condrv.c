// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clean-room kernel Console Driver (ConDrv) for Glassbone.
 *
 * Implements the public Windows 10/11 ConDrv wire protocol (FILE_DEVICE_CONSOLE
 * = 0x50, IOCTL_CONDRV_*, CD_USER_DEFINED_IO / CD_IO_BUFFER, and L1/L2/L3
 * CONSOLE_MSG_HEADER console API messages) in Ring 0 so unmodified Windows CUI
 * executables (e.g. wevtutil.exe, cmd.exe, sc.exe) initialize cleanly through
 * kernelbase.dll!ConDllInitialize without user-mode stubs or shims.
 */
#include <linux/kernel.h>
#include <linux/build_bug.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/refcount.h>
#include <linux/wait.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/minmax.h>

#include "nt_condrv.h"
#include "nt_file.h"
#include "nt_ob.h"
#include "nt_ke.h"
#include "nt_exports.h"

/* ---- Public ConDrv IOCTL codes (FILE_DEVICE_CONSOLE = 0x50) ---- */
#define GB_CONDRV_CTL(fn, method) \
	((GB_FILE_DEVICE_CONSOLE << 16) | ((u32)(fn) << 2) | (u32)(method))

#define GB_IOCTL_CONDRV_READ_IO                 GB_CONDRV_CTL(1,  3) /* 0x00500007 */
#define GB_IOCTL_CONDRV_COMPLETE_IO             GB_CONDRV_CTL(2,  3) /* 0x0050000B */
#define GB_IOCTL_CONDRV_READ_INPUT              GB_CONDRV_CTL(3,  3) /* 0x0050000F */
#define GB_IOCTL_CONDRV_WRITE_OUTPUT            GB_CONDRV_CTL(4,  3) /* 0x00500013 */
#define GB_IOCTL_CONDRV_ISSUE_USER_IO           GB_CONDRV_CTL(5,  2) /* 0x00500016 */
#define GB_IOCTL_CONDRV_DISCONNECT_PIPE         GB_CONDRV_CTL(6,  3) /* 0x0050001B */
#define GB_IOCTL_CONDRV_SET_SERVER_INFORMATION  GB_CONDRV_CTL(7,  3) /* 0x0050001F */
#define GB_IOCTL_CONDRV_GET_SERVER_PID          GB_CONDRV_CTL(8,  3) /* 0x00500023 */
#define GB_IOCTL_CONDRV_GET_DISPLAY_SIZE        GB_CONDRV_CTL(9,  3) /* 0x00500027 */
#define GB_IOCTL_CONDRV_UPDATE_DISPLAY          GB_CONDRV_CTL(10, 3) /* 0x0050002B */
#define GB_IOCTL_CONDRV_SET_CURSOR              GB_CONDRV_CTL(11, 3) /* 0x0050002F */
#define GB_IOCTL_CONDRV_ALLOW_VIA_UIACCESS      GB_CONDRV_CTL(12, 3) /* 0x00500033 */
#define GB_IOCTL_CONDRV_LAUNCH_SERVER           GB_CONDRV_CTL(13, 3) /* 0x00500037 */
#define GB_IOCTL_CONDRV_GET_FONT_SIZE           GB_CONDRV_CTL(14, 3) /* 0x0050003B */

#define GB_STATUS_PIPE_DISCONNECTED             ((NTSTATUS)0xC00000B0L)

/* Public Console API message numbers (L1 / L2 / L3) */
#define GB_CONAPI_L1_GET_CP                     0x01000001U
#define GB_CONAPI_L1_GET_MODE                   0x01000002U
#define GB_CONAPI_L1_SET_MODE                   0x01000003U
#define GB_CONAPI_L1_READ_INPUT                 0x01000004U
#define GB_CONAPI_L1_READ_CONSOLE               0x01000005U
#define GB_CONAPI_L1_WRITE_CONSOLE              0x01000006U
#define GB_CONAPI_L1_SET_TEB_LANGID             0x01000007U

#define GB_CONAPI_L2_FILL_OUTPUT                0x02000001U
#define GB_CONAPI_L2_GEN_CTRL_EVENT             0x02000002U
#define GB_CONAPI_L2_SET_ACTIVE_BUF             0x02000003U
#define GB_CONAPI_L2_FLUSH_INPUT                0x02000004U
#define GB_CONAPI_L2_SET_CP                     0x02000005U
#define GB_CONAPI_L2_GET_CURSOR_INFO            0x02000006U
#define GB_CONAPI_L2_SET_CURSOR_INFO            0x02000007U
#define GB_CONAPI_L2_GET_SCREEN_BUF_INFO        0x02000008U
#define GB_CONAPI_L2_SET_SCREEN_BUF_INFO        0x02000009U
#define GB_CONAPI_L2_SET_SCREEN_BUF_SIZE        0x0200000AU
#define GB_CONAPI_L2_SET_CURSOR_POS             0x0200000BU
#define GB_CONAPI_L2_GET_LARGEST_WIN_SIZE       0x0200000CU
#define GB_CONAPI_L2_SCROLL_SCREEN_BUF          0x0200000DU
#define GB_CONAPI_L2_SET_TEXT_ATTR              0x0200000EU
#define GB_CONAPI_L2_SET_WINDOW_INFO            0x0200000FU
#define GB_CONAPI_L2_READ_OUTPUT_STR            0x02000010U
#define GB_CONAPI_L2_WRITE_INPUT                0x02000011U
#define GB_CONAPI_L2_WRITE_OUTPUT_STR           0x02000012U
#define GB_CONAPI_L2_WRITE_OUTPUT               0x02000013U
#define GB_CONAPI_L2_READ_OUTPUT                0x02000014U
#define GB_CONAPI_L2_GET_TITLE                  0x02000015U
#define GB_CONAPI_L2_SET_TITLE                  0x02000016U

#define GB_CONAPI_L3_GET_MOUSE_BUTTONS          0x03000001U
#define GB_CONAPI_L3_GET_FONT_SIZE              0x03000002U
#define GB_CONAPI_L3_GET_FONT_INFO              0x03000003U
#define GB_CONAPI_L3_GET_FONT_EX                0x03000004U
#define GB_CONAPI_L3_SET_FONT_EX                0x03000005U
#define GB_CONAPI_L3_GET_CURRENT_FONT           0x03000006U
#define GB_CONAPI_L3_GET_PROCESS_LIST           0x0300000AU
#define GB_CONAPI_L3_GET_CONSOLE_WINDOW         0x0300000DU
#define GB_CONAPI_L3_GET_SELECTION_INFO         0x0300000EU
#define GB_CONAPI_L3_GET_NUM_INPUT_EVENTS       0x0300000FU
#define GB_CONAPI_L3_GET_DISPLAY_MODE           0x03000012U
#define GB_CONAPI_L3_SET_DISPLAY_MODE           0x03000013U
#define GB_CONAPI_L3_GET_HISTORY_INFO           0x0300001CU
#define GB_CONAPI_L3_SET_HISTORY_INFO           0x0300001DU

/* Default Windows console modes */
#define GB_CON_DEFAULT_INPUT_MODE               0x000000F7U
#define GB_CON_DEFAULT_OUTPUT_MODE              0x00000003U
#define GB_CON_DEFAULT_CP                       437U

/* ConDrv handle object kinds */
enum gb_condrv_kind {
	GB_CONDRV_ROOT = 0,
	GB_CONDRV_SERVER,
	GB_CONDRV_CONNECT,
	GB_CONDRV_REFERENCE,
	GB_CONDRV_INPUT,
	GB_CONDRV_OUTPUT,
	GB_CONDRV_CURRENT_IN,
	GB_CONDRV_CURRENT_OUT,
	GB_CONDRV_CONSOLE,
	GB_CONDRV_BROKER,
};

/* Exact x64 ConDrv wire structures */
struct gb_cd_io_buffer {
	u32 size;
	u32 _pad;
	u64 buffer;
};
static_assert(sizeof(struct gb_cd_io_buffer) == 16);

struct gb_cd_user_defined_io {
	u64 client;
	u32 input_count;
	u32 output_count;
};
static_assert(sizeof(struct gb_cd_user_defined_io) == 16);

struct gb_console_msg_header {
	u32 api_number;
	u32 api_descriptor_size;
};
static_assert(sizeof(struct gb_console_msg_header) == 8);

struct gb_condrv_coord {
	s16 x;
	s16 y;
};
static_assert(sizeof(struct gb_condrv_coord) == 4);

struct gb_condrv_server {
	struct list_head node;
	refcount_t ref;
	struct mutex lock;
	wait_queue_head_t io_wq;
	bool disconnected;
	bool launched;
	bool uiaccess_allowed;
	u32 server_pid;
	u32 input_cp;
	u32 output_cp;
	u32 input_mode;
	u32 output_mode;
	s16 buf_cols;
	s16 buf_rows;
	s16 cursor_x;
	s16 cursor_y;
	u32 cursor_size;
	bool cursor_visible;
	u16 text_attrs;
	u16 popup_attrs;
	u32 color_table[16];
	u32 display_width;
	u32 display_height;
	u16 teb_lang_id;
	u32 history_buf_size;
	u32 history_num_bufs;
	u32 history_flags;
	WCHAR title[260];
	u32 title_chars;
	WCHAR orig_title[260];
	u32 orig_title_chars;
	PVOID input_event;
	u8 input_ring[1024];
	u32 input_head;
	u32 input_tail;
};

struct gb_condrv_handle {
	struct list_head node;
	struct gb_condrv_server *server;
	enum gb_condrv_kind kind;
	bool closed;
};

static DEFINE_SPINLOCK(gb_condrv_list_lock);
static LIST_HEAD(gb_condrv_servers);
static LIST_HEAD(gb_condrv_handles);
static bool gb_condrv_stopping;

static const u32 gb_condrv_default_palette[16] = {
	0x00000000U, 0x00800000U, 0x00008000U, 0x00808000U,
	0x00000080U, 0x00800080U, 0x00008080U, 0x00C0C0C0U,
	0x00808080U, 0x00FF0000U, 0x0000FF00U, 0x00FFFF00U,
	0x000000FFU, 0x00FF00FFU, 0x0000FFFFU, 0x00FFFFFFU,
};

/* ---- Path parsing ---- */

static const char *gb_condrv_strip_device_prefix(const char *nt_path)
{
	const char *dev;

	if (!nt_path || strncasecmp(nt_path, "\\Device\\", 8) != 0)
		return NULL;
	dev = nt_path + 8;
	if (strncasecmp(dev, "ConDrv", 6) != 0)
		return NULL;
	if (dev[6] != '\0' && dev[6] != '\\')
		return NULL;
	return dev + 6;
}

static bool gb_condrv_parse_subpath(const char *sub, enum gb_condrv_kind *out_kind,
				    const char **out_canon_suffix)
{
	while (*sub == '\\' || *sub == '/')
		sub++;
	if (*sub == '\0') {
		*out_kind = GB_CONDRV_ROOT;
		*out_canon_suffix = "";
		return true;
	}
	if (!strcasecmp(sub, "Server")) {
		*out_kind = GB_CONDRV_SERVER;
		*out_canon_suffix = "\\Server";
		return true;
	}
	if (!strcasecmp(sub, "Connect")) {
		*out_kind = GB_CONDRV_CONNECT;
		*out_canon_suffix = "\\Connect";
		return true;
	}
	if (!strcasecmp(sub, "Reference")) {
		*out_kind = GB_CONDRV_REFERENCE;
		*out_canon_suffix = "\\Reference";
		return true;
	}
	if (!strcasecmp(sub, "Input")) {
		*out_kind = GB_CONDRV_INPUT;
		*out_canon_suffix = "\\Input";
		return true;
	}
	if (!strcasecmp(sub, "Output")) {
		*out_kind = GB_CONDRV_OUTPUT;
		*out_canon_suffix = "\\Output";
		return true;
	}
	if (!strcasecmp(sub, "CurrentIn")) {
		*out_kind = GB_CONDRV_CURRENT_IN;
		*out_canon_suffix = "\\CurrentIn";
		return true;
	}
	if (!strcasecmp(sub, "CurrentOut")) {
		*out_kind = GB_CONDRV_CURRENT_OUT;
		*out_canon_suffix = "\\CurrentOut";
		return true;
	}
	if (!strcasecmp(sub, "Console")) {
		*out_kind = GB_CONDRV_CONSOLE;
		*out_canon_suffix = "\\Console";
		return true;
	}
	if (!strcasecmp(sub, "Broker")) {
		*out_kind = GB_CONDRV_BROKER;
		*out_canon_suffix = "\\Broker";
		return true;
	}
	return false;
}

bool gb_condrv_is_path(const char *nt_path)
{
	const char *sub = gb_condrv_strip_device_prefix(nt_path);
	enum gb_condrv_kind kind;
	const char *suffix;

	if (!sub)
		return false;
	return gb_condrv_parse_subpath(sub, &kind, &suffix);
}

bool gb_condrv_is_rel_subpath(const char *rel_path)
{
	enum gb_condrv_kind kind;
	const char *suffix;

	if (!rel_path)
		return true;
	return gb_condrv_parse_subpath(rel_path, &kind, &suffix);
}

static bool gb_condrv_is_input_kind(enum gb_condrv_kind kind)
{
	return kind == GB_CONDRV_INPUT || kind == GB_CONDRV_CURRENT_IN;
}

/* ---- Server object lifecycle ---- */

static struct gb_condrv_server *gb_condrv_server_alloc(void)
{
	static const char def_title[] = "Glassbone Console";
	struct gb_condrv_server *srv;
	unsigned long flags;
	size_t i;

	srv = kzalloc(sizeof(*srv), GFP_KERNEL);
	if (!srv)
		return NULL;
	INIT_LIST_HEAD(&srv->node);
	refcount_set(&srv->ref, 1);
	mutex_init(&srv->lock);
	init_waitqueue_head(&srv->io_wq);
	srv->server_pid = (u32)current->tgid;
	srv->input_cp = GB_CON_DEFAULT_CP;
	srv->output_cp = GB_CON_DEFAULT_CP;
	srv->input_mode = GB_CON_DEFAULT_INPUT_MODE;
	srv->output_mode = GB_CON_DEFAULT_OUTPUT_MODE;
	srv->buf_cols = 80;
	srv->buf_rows = 25;
	srv->cursor_size = 25;
	srv->cursor_visible = true;
	srv->text_attrs = 0x0007U;
	srv->popup_attrs = 0x00F5U;
	memcpy(srv->color_table, gb_condrv_default_palette, sizeof(srv->color_table));
	srv->display_width = 80;
	srv->display_height = 25;
	srv->history_buf_size = 50;
	srv->history_num_bufs = 4;
	for (i = 0; i < sizeof(def_title) - 1; i++) {
		srv->title[i] = (WCHAR)(unsigned char)def_title[i];
		srv->orig_title[i] = srv->title[i];
	}
	srv->title_chars = (u32)(sizeof(def_title) - 1);
	srv->orig_title_chars = srv->title_chars;

	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	if (gb_condrv_stopping) {
		spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
		kfree(srv);
		return NULL;
	}
	list_add_tail(&srv->node, &gb_condrv_servers);
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
	return srv;
}

static void gb_condrv_server_put(struct gb_condrv_server *srv)
{
	unsigned long flags;

	if (!srv)
		return;
	if (!refcount_dec_and_test(&srv->ref))
		return;
	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	if (!list_empty(&srv->node))
		list_del_init(&srv->node);
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
	if (srv->input_event) {
		gb_ob_dereference(srv->input_event);
		srv->input_event = NULL;
	}
	kfree(srv);
}

NTSTATUS gb_condrv_open(struct gb_condrv_handle **out,
			struct gb_condrv_handle *parent,
			const char *nt_path,
			u64 ea_ptr, u32 ea_len,
			char *out_canonical_nt, size_t canonical_sz)
{
	const char *sub;
	const char *suffix = "";
	enum gb_condrv_kind kind = GB_CONDRV_ROOT;
	struct gb_condrv_handle *h;
	struct gb_condrv_server *srv;

	(void)ea_ptr;
	(void)ea_len;
	if (!out)
		return STATUS_INVALID_PARAMETER;
	*out = NULL;

	if (parent) {
		if (!nt_path || !nt_path[0]) {
			kind = (parent->kind == GB_CONDRV_SERVER) ?
			       GB_CONDRV_REFERENCE : parent->kind;
			suffix = (kind == GB_CONDRV_REFERENCE) ? "\\Reference" : "";
		} else {
			if (!gb_condrv_parse_subpath(nt_path, &kind, &suffix))
				return STATUS_OBJECT_NAME_NOT_FOUND;
			if (kind == GB_CONDRV_ROOT) {
				kind = GB_CONDRV_REFERENCE;
				suffix = "\\Reference";
			}
		}
		srv = parent->server;
		if (!srv)
			return STATUS_INVALID_HANDLE;
		refcount_inc(&srv->ref);
	} else {
		sub = gb_condrv_strip_device_prefix(nt_path);
		if (!sub || !gb_condrv_parse_subpath(sub, &kind, &suffix))
			return STATUS_OBJECT_NAME_NOT_FOUND;
		srv = gb_condrv_server_alloc();
		if (!srv)
			return STATUS_NO_MEMORY;
	}

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h) {
		gb_condrv_server_put(srv);
		return STATUS_NO_MEMORY;
	}
	INIT_LIST_HEAD(&h->node);
	h->server = srv;
	h->kind = kind;
	{
		unsigned long flags;

		spin_lock_irqsave(&gb_condrv_list_lock, flags);
		list_add_tail(&h->node, &gb_condrv_handles);
		spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
	}
	if (out_canonical_nt && canonical_sz > 0)
		snprintf(out_canonical_nt, canonical_sz, "%s%s%s",
			 "\\Device\\", "ConDrv", suffix);
	*out = h;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[condrv]: open kind=%u parent=%d path=%s pid=%d\n",
				    (u32)kind, parent != NULL,
				    out_canonical_nt ? out_canonical_nt : "",
				    current->tgid);
	return STATUS_SUCCESS;
}

void gb_condrv_close(struct gb_condrv_handle *h)
{
	if (!h || h->closed)
		return;
	h->closed = true;
	if (h->kind == GB_CONDRV_SERVER && h->server) {
		mutex_lock(&h->server->lock);
		h->server->disconnected = true;
		mutex_unlock(&h->server->lock);
		wake_up_all(&h->server->io_wq);
	}
}

void gb_condrv_free(struct gb_condrv_handle *h)
{
	unsigned long flags;

	if (!h)
		return;
	gb_condrv_close(h);
	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	if (!list_empty(&h->node))
		list_del_init(&h->node);
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
	gb_condrv_server_put(h->server);
	h->server = NULL;
	kfree(h);
}

/* ---- Console text output tracking ---- */

static void gb_condrv_advance_cursor(struct gb_condrv_server *srv,
				     const u8 *data, size_t len, bool is_utf16)
{
	size_t step = is_utf16 ? 2 : 1;
	size_t i;

	for (i = 0; i + step <= len; i += step) {
		u16 ch = is_utf16 ? (u16)(data[i] | ((u16)data[i + 1] << 8)) : (u16)data[i];

		if (ch == '\r') {
			srv->cursor_x = 0;
		} else if (ch == '\n') {
			srv->cursor_x = 0;
			if (srv->cursor_y + 1 < srv->buf_rows)
				srv->cursor_y++;
		} else if (ch == '\t') {
			srv->cursor_x = (s16)((srv->cursor_x + 8) & ~7);
			if (srv->cursor_x >= srv->buf_cols) {
				srv->cursor_x = 0;
				if (srv->cursor_y + 1 < srv->buf_rows)
					srv->cursor_y++;
			}
		} else if (ch >= 0x20U) {
			srv->cursor_x++;
			if (srv->cursor_x >= srv->buf_cols) {
				srv->cursor_x = 0;
				if (srv->cursor_y + 1 < srv->buf_rows)
					srv->cursor_y++;
			}
		}
	}
}

/* ---- IOCTL_CONDRV_ISSUE_USER_IO (0x00500016) dispatch ---- */

static NTSTATUS gb_condrv_handle_user_io(struct gb_condrv_handle *h,
					 u64 in_ptr, u32 in_len, u64 *out_info)
{
	struct gb_cd_user_defined_io hdr;
	struct gb_cd_io_buffer *bufs = NULL;
	struct gb_console_msg_header msg_hdr;
	u8 msg_body[256];
	u32 total_bufs, msg_in_len, msg_out_len, copy_len;
	u32 data_in_idx, data_out_idx;
	bool has_data_in = false, has_data_out = false;
	struct gb_cd_io_buffer data_in = { 0 }, data_out = { 0 };
	struct gb_condrv_server *srv = h->server;
	struct gb_condrv_handle *target_h = h;
	PVOID client_obj = NULL;
	bool is_input;
	NTSTATUS st = STATUS_SUCCESS;

	*out_info = 0;
	if (!in_ptr || in_len < sizeof(hdr))
		return STATUS_INVALID_PARAMETER;
	if (copy_from_user(&hdr, u64_to_user_ptr(in_ptr), sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.input_count == 0 || hdr.input_count > 16U || hdr.output_count > 16U)
		return STATUS_INVALID_PARAMETER;

	total_bufs = hdr.input_count + hdr.output_count;
	if (in_len < sizeof(hdr) + total_bufs * sizeof(*bufs))
		return STATUS_INVALID_PARAMETER;
	bufs = kmalloc_array(total_bufs, sizeof(*bufs), GFP_KERNEL);
	if (!bufs)
		return STATUS_NO_MEMORY;
	if (copy_from_user(bufs, u64_to_user_ptr(in_ptr + sizeof(hdr)),
			   total_bufs * sizeof(*bufs))) {
		kfree(bufs);
		return STATUS_ACCESS_VIOLATION;
	}

	if (bufs[0].size < sizeof(msg_hdr) || !bufs[0].buffer) {
		kfree(bufs);
		return STATUS_INVALID_PARAMETER;
	}
	if (copy_from_user(&msg_hdr, u64_to_user_ptr(bufs[0].buffer), sizeof(msg_hdr))) {
		kfree(bufs);
		return STATUS_ACCESS_VIOLATION;
	}

	memset(msg_body, 0, sizeof(msg_body));
	if (bufs[0].size > sizeof(msg_hdr)) {
		msg_in_len = min_t(u32, bufs[0].size - (u32)sizeof(msg_hdr),
				   (u32)sizeof(msg_body));
		if (copy_from_user(msg_body, u64_to_user_ptr(bufs[0].buffer + sizeof(msg_hdr)),
				   msg_in_len)) {
			kfree(bufs);
			return STATUS_ACCESS_VIOLATION;
		}
		data_in_idx = 1;
	} else if (hdr.input_count >= 2 && bufs[1].buffer && bufs[1].size > 0) {
		msg_in_len = min_t(u32, bufs[1].size, (u32)sizeof(msg_body));
		if (copy_from_user(msg_body, u64_to_user_ptr(bufs[1].buffer), msg_in_len)) {
			kfree(bufs);
			return STATUS_ACCESS_VIOLATION;
		}
		data_in_idx = 2;
	} else {
		msg_in_len = 0;
		data_in_idx = 1;
	}

	if (data_in_idx < hdr.input_count) {
		data_in = bufs[data_in_idx];
		has_data_in = true;
	}
	msg_out_len = (hdr.output_count >= 1) ? bufs[hdr.input_count].size : 0U;
	data_out_idx = hdr.input_count + 1U;
	if (hdr.output_count >= 2) {
		data_out = bufs[data_out_idx];
		has_data_out = true;
	}

	if (hdr.client) {
		struct gb_condrv_handle *ch =
			gb_file_ref_condrv((HANDLE)(uintptr_t)hdr.client, &client_obj);
		if (ch) {
			target_h = ch;
			if (ch->server)
				srv = ch->server;
		}
	}
	is_input = gb_condrv_is_input_kind(target_h->kind);

	mutex_lock(&srv->lock);
	switch (msg_hdr.api_number) {
	case GB_CONAPI_L1_GET_CP: {
		/* CONSOLE_GETCP_MSG: u32 CodePage; u8 Output; */
		u8 output = (msg_in_len >= 5) ? msg_body[4] : 0U;
		u32 cp = output ? srv->output_cp : srv->input_cp;

		memcpy(msg_body + 0, &cp, 4);
		break;
	}
	case GB_CONAPI_L2_SET_CP: {
		/* CONSOLE_SETCP_MSG: u32 CodePage; u8 Output; */
		if (msg_in_len >= 5) {
			u32 cp;

			memcpy(&cp, msg_body + 0, 4);
			if (cp) {
				if (msg_body[4])
					srv->output_cp = cp;
				else
					srv->input_cp = cp;
			}
		}
		break;
	}
	case GB_CONAPI_L1_GET_MODE: {
		/* CONSOLE_MODE_MSG: u32 Mode; */
		u32 mode = is_input ? srv->input_mode : srv->output_mode;

		memcpy(msg_body + 0, &mode, 4);
		break;
	}
	case GB_CONAPI_L1_SET_MODE: {
		/* CONSOLE_MODE_MSG: u32 Mode; */
		if (msg_in_len >= 4) {
			u32 mode;

			memcpy(&mode, msg_body + 0, 4);
			if (is_input)
				srv->input_mode = mode;
			else
				srv->output_mode = mode;
		}
		break;
	}
	case GB_CONAPI_L1_WRITE_CONSOLE: {
		/* CONSOLE_WRITECONSOLE_MSG: u32 NumBytes; u8 Unicode; */
		u8 unicode = (msg_in_len >= 5) ? msg_body[4] : 0U;
		u32 nbytes = (has_data_in && data_in.buffer) ? data_in.size : 0U;

		if (nbytes > 0) {
			u32 sample = min_t(u32, nbytes, 4096U);
			u8 *tmp = kmalloc(sample, GFP_KERNEL);

			if (tmp) {
				if (!copy_from_user(tmp, u64_to_user_ptr(data_in.buffer), sample))
					gb_condrv_advance_cursor(srv, tmp, sample, unicode != 0);
				kfree(tmp);
			}
		}
		memcpy(msg_body + 0, &nbytes, 4);
		*out_info = nbytes;
		break;
	}
	case GB_CONAPI_L1_READ_CONSOLE: {
		/* CONSOLE_READCONSOLE_MSG: return 0 bytes cleanly (non-blocking headless). */
		u32 zero = 0U;

		if (sizeof(msg_body) >= 16)
			memcpy(msg_body + 8, &zero, 4); /* NumBytes */
		*out_info = 0;
		break;
	}
	case GB_CONAPI_L1_READ_INPUT: {
		/* CONSOLE_GETCONSOLEINPUT_MSG: NumRecords = 0 */
		u32 zero = 0U;

		memcpy(msg_body + 0, &zero, 4);
		*out_info = 0;
		break;
	}
	case GB_CONAPI_L1_SET_TEB_LANGID: {
		if (msg_in_len >= 2)
			memcpy(&srv->teb_lang_id, msg_body + 0, 2);
		break;
	}
	case GB_CONAPI_L2_GET_CURSOR_INFO: {
		/* CONSOLE_GETCURSORINFO_MSG: u32 CursorSize; u8 Visible; */
		memcpy(msg_body + 0, &srv->cursor_size, 4);
		msg_body[4] = srv->cursor_visible ? 1U : 0U;
		break;
	}
	case GB_CONAPI_L2_SET_CURSOR_INFO: {
		if (msg_in_len >= 5) {
			u32 sz;

			memcpy(&sz, msg_body + 0, 4);
			if (sz >= 1U && sz <= 100U)
				srv->cursor_size = sz;
			srv->cursor_visible = (msg_body[4] != 0U);
		}
		break;
	}
	case GB_CONAPI_L2_GET_SCREEN_BUF_INFO: {
		/*
		 * CONSOLE_SCREENBUFFERINFO_MSG (88B):
		 *   +0x00 COORD Size
		 *   +0x04 COORD CursorPosition
		 *   +0x08 COORD ScrollPosition
		 *   +0x0C WORD  Attributes
		 *   +0x0E COORD CurrentWindowSize
		 *   +0x12 COORD MaximumWindowSize
		 *   +0x16 WORD  PopupAttributes
		 *   +0x18 BOOL  FullscreenSupported (1B + 3B pad)
		 *   +0x1C DWORD ColorTable[16] (64B)
		 */
		struct gb_condrv_coord sz = { srv->buf_cols, srv->buf_rows };
		struct gb_condrv_coord cur = { srv->cursor_x, srv->cursor_y };
		struct gb_condrv_coord scr = { 0, 0 };

		memcpy(msg_body + 0x00, &sz, 4);
		memcpy(msg_body + 0x04, &cur, 4);
		memcpy(msg_body + 0x08, &scr, 4);
		memcpy(msg_body + 0x0C, &srv->text_attrs, 2);
		memcpy(msg_body + 0x0E, &sz, 4);
		memcpy(msg_body + 0x12, &sz, 4);
		memcpy(msg_body + 0x16, &srv->popup_attrs, 2);
		msg_body[0x18] = 0U;
		memcpy(msg_body + 0x1C, srv->color_table, sizeof(srv->color_table));
		break;
	}
	case GB_CONAPI_L2_SET_SCREEN_BUF_INFO: {
		if (msg_in_len >= 0x18) {
			struct gb_condrv_coord sz, cur;

			memcpy(&sz, msg_body + 0x00, 4);
			memcpy(&cur, msg_body + 0x04, 4);
			if (sz.x > 0 && sz.y > 0) {
				srv->buf_cols = sz.x;
				srv->buf_rows = sz.y;
			}
			if (cur.x >= 0 && cur.y >= 0) {
				srv->cursor_x = cur.x;
				srv->cursor_y = cur.y;
			}
			memcpy(&srv->text_attrs, msg_body + 0x0C, 2);
			memcpy(&srv->popup_attrs, msg_body + 0x16, 2);
			if (msg_in_len >= 0x5C)
				memcpy(srv->color_table, msg_body + 0x1C, sizeof(srv->color_table));
		}
		break;
	}
	case GB_CONAPI_L2_SET_SCREEN_BUF_SIZE: {
		if (msg_in_len >= 4) {
			struct gb_condrv_coord sz;

			memcpy(&sz, msg_body + 0, 4);
			if (sz.x > 0 && sz.y > 0) {
				srv->buf_cols = sz.x;
				srv->buf_rows = sz.y;
			}
		}
		break;
	}
	case GB_CONAPI_L2_SET_CURSOR_POS: {
		if (msg_in_len >= 4) {
			struct gb_condrv_coord cur;

			memcpy(&cur, msg_body + 0, 4);
			if (cur.x >= 0 && cur.y >= 0) {
				srv->cursor_x = cur.x;
				srv->cursor_y = cur.y;
			}
		}
		break;
	}
	case GB_CONAPI_L2_GET_LARGEST_WIN_SIZE: {
		struct gb_condrv_coord sz = { srv->buf_cols, srv->buf_rows };

		memcpy(msg_body + 0, &sz, 4);
		break;
	}
	case GB_CONAPI_L2_SET_TEXT_ATTR: {
		if (msg_in_len >= 2)
			memcpy(&srv->text_attrs, msg_body + 0, 2);
		break;
	}
	case GB_CONAPI_L2_GET_TITLE: {
		/* CONSOLE_GETTITLE_MSG: u32 TitleLength; u8 Unicode; u8 Original; */
		u8 unicode = (msg_in_len >= 5) ? msg_body[4] : 1U;
		u8 original = (msg_in_len >= 6) ? msg_body[5] : 0U;
		const WCHAR *src = original ? srv->orig_title : srv->title;
		u32 chars = original ? srv->orig_title_chars : srv->title_chars;
		u32 bytes_written = 0;

		if (has_data_out && data_out.buffer && data_out.size > 0) {
			if (unicode) {
				u32 avail_chars = data_out.size / sizeof(WCHAR);
				u32 n = min_t(u32, chars, avail_chars);

				bytes_written = n * (u32)sizeof(WCHAR);
				if (bytes_written &&
				    copy_to_user(u64_to_user_ptr(data_out.buffer),
						 src, bytes_written))
					st = STATUS_ACCESS_VIOLATION;
			} else {
				u32 n = min_t(u32, chars, data_out.size);
				u8 *abuf = kmalloc(n ? n : 1, GFP_KERNEL);

				if (abuf) {
					u32 j;

					for (j = 0; j < n; j++)
						abuf[j] = (src[j] < 0x80U) ? (u8)src[j] : '?';
					if (n && copy_to_user(u64_to_user_ptr(data_out.buffer),
							      abuf, n))
						st = STATUS_ACCESS_VIOLATION;
					kfree(abuf);
					bytes_written = n;
				}
			}
		}
		memcpy(msg_body + 0, &bytes_written, 4);
		*out_info = bytes_written;
		break;
	}
	case GB_CONAPI_L2_SET_TITLE: {
		u8 unicode = (msg_in_len >= 1) ? msg_body[0] : 1U;

		if (has_data_in && data_in.buffer && data_in.size > 0) {
			if (unicode) {
				u32 n = min_t(u32, data_in.size / sizeof(WCHAR),
					      (u32)ARRAY_SIZE(srv->title) - 1U);

				if (n && !copy_from_user(srv->title, u64_to_user_ptr(data_in.buffer),
							 n * sizeof(WCHAR))) {
					srv->title[n] = 0;
					srv->title_chars = n;
				}
			} else {
				u32 n = min_t(u32, data_in.size, (u32)ARRAY_SIZE(srv->title) - 1U);
				u8 *abuf = kmalloc(n ? n : 1, GFP_KERNEL);

				if (abuf) {
					if (n && !copy_from_user(abuf,
								 u64_to_user_ptr(data_in.buffer),
								 n)) {
						u32 j;

						for (j = 0; j < n; j++)
							srv->title[j] = (WCHAR)abuf[j];
						srv->title[n] = 0;
						srv->title_chars = n;
					}
					kfree(abuf);
				}
			}
		}
		break;
	}
	case GB_CONAPI_L2_FILL_OUTPUT:
	case GB_CONAPI_L2_GEN_CTRL_EVENT:
	case GB_CONAPI_L2_SET_ACTIVE_BUF:
	case GB_CONAPI_L2_FLUSH_INPUT:
	case GB_CONAPI_L2_SCROLL_SCREEN_BUF:
	case GB_CONAPI_L2_SET_WINDOW_INFO:
	case GB_CONAPI_L2_READ_OUTPUT_STR:
	case GB_CONAPI_L2_WRITE_INPUT:
	case GB_CONAPI_L2_WRITE_OUTPUT_STR:
	case GB_CONAPI_L2_WRITE_OUTPUT:
	case GB_CONAPI_L2_READ_OUTPUT:
		break;
	case GB_CONAPI_L3_GET_MOUSE_BUTTONS: {
		u32 buttons = 2U;

		memcpy(msg_body + 0, &buttons, 4);
		break;
	}
	case GB_CONAPI_L3_GET_FONT_SIZE: {
		struct gb_condrv_coord fsz = { 8, 16 };

		memcpy(msg_body + 4, &fsz, 4);
		break;
	}
	case GB_CONAPI_L3_GET_CURRENT_FONT: {
		struct gb_condrv_coord fsz = { 8, 16 };
		u32 idx = 0U;

		memcpy(msg_body + 0, &idx, 4);
		memcpy(msg_body + 4, &fsz, 4);
		break;
	}
	case GB_CONAPI_L3_GET_FONT_EX: {
		/* CONSOLE_FONT_INFOEX body: nFont=0, dwFontSize={8,16}, FontFamily=54, FontWeight=400 */
		struct gb_condrv_coord fsz = { 8, 16 };
		u32 family = 54U, weight = 400U;

		memcpy(msg_body + 4, &fsz, 4);
		memcpy(msg_body + 8, &family, 4);
		memcpy(msg_body + 12, &weight, 4);
		break;
	}
	case GB_CONAPI_L3_GET_PROCESS_LIST: {
		u32 pid = (u32)current->tgid;
		u32 count = 1U;

		if (has_data_out && data_out.buffer && data_out.size >= sizeof(u32)) {
			if (copy_to_user(u64_to_user_ptr(data_out.buffer), &pid, sizeof(pid)))
				st = STATUS_ACCESS_VIOLATION;
		}
		memcpy(msg_body + 0, &count, 4);
		break;
	}
	case GB_CONAPI_L3_GET_CONSOLE_WINDOW: {
		u64 hwnd = 0ULL;

		memcpy(msg_body + 0, &hwnd, 8);
		break;
	}
	case GB_CONAPI_L3_GET_NUM_INPUT_EVENTS: {
		u32 zero = 0U;

		memcpy(msg_body + 0, &zero, 4);
		break;
	}
	case GB_CONAPI_L3_GET_HISTORY_INFO: {
		memcpy(msg_body + 0, &srv->history_buf_size, 4);
		memcpy(msg_body + 4, &srv->history_num_bufs, 4);
		memcpy(msg_body + 8, &srv->history_flags, 4);
		break;
	}
	case GB_CONAPI_L3_SET_HISTORY_INFO: {
		if (msg_in_len >= 12) {
			memcpy(&srv->history_buf_size, msg_body + 0, 4);
			memcpy(&srv->history_num_bufs, msg_body + 4, 4);
			memcpy(&srv->history_flags, msg_body + 8, 4);
		}
		break;
	}
	case GB_CONAPI_L3_GET_FONT_INFO:
	case GB_CONAPI_L3_SET_FONT_EX:
	case GB_CONAPI_L3_GET_SELECTION_INFO:
	case GB_CONAPI_L3_GET_DISPLAY_MODE:
	case GB_CONAPI_L3_SET_DISPLAY_MODE:
		break;
	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[condrv]: user_io api=0x%08x desc=%u in=%u out=%u\n",
					    msg_hdr.api_number, msg_hdr.api_descriptor_size,
					    hdr.input_count, hdr.output_count);
		break;
	}
	mutex_unlock(&srv->lock);

	if (client_obj)
		gb_ob_dereference(client_obj);
	if (!NT_SUCCESS(st)) {
		kfree(bufs);
		return st;
	}

	if (hdr.output_count >= 1 && bufs[hdr.input_count].buffer && msg_out_len > 0) {
		copy_len = min_t(u32, msg_out_len, (u32)sizeof(msg_body));
		if (copy_to_user(u64_to_user_ptr(bufs[hdr.input_count].buffer),
				 msg_body, copy_len)) {
			kfree(bufs);
			return STATUS_ACCESS_VIOLATION;
		}
	}
	kfree(bufs);
	return STATUS_SUCCESS;
}

/* ---- IOCTL_CONDRV_* dispatcher ---- */

NTSTATUS gb_condrv_ioctl(struct gb_condrv_handle *h,
			 ACCESS_MASK grant,
			 u32 ioctl_code,
			 u64 in_ptr, u32 in_len,
			 u64 out_ptr, u32 out_len,
			 u64 *out_info)
{
	struct gb_condrv_server *srv;

	(void)grant;
	if (!h || !h->server || !out_info)
		return STATUS_INVALID_HANDLE;
	srv = h->server;
	*out_info = 0;

	switch (ioctl_code) {
	case GB_IOCTL_CONDRV_ISSUE_USER_IO:
		return gb_condrv_handle_user_io(h, in_ptr, in_len, out_info);

	case GB_IOCTL_CONDRV_READ_IO: {
		int rc;

		if (READ_ONCE(srv->disconnected) || READ_ONCE(gb_condrv_stopping))
			return GB_STATUS_PIPE_DISCONNECTED;
		rc = wait_event_interruptible(srv->io_wq,
					      READ_ONCE(srv->disconnected) ||
					      READ_ONCE(gb_condrv_stopping));
		if (rc == -ERESTARTSYS)
			return STATUS_CANCELLED;
		return GB_STATUS_PIPE_DISCONNECTED;
	}

	case GB_IOCTL_CONDRV_COMPLETE_IO:
	case GB_IOCTL_CONDRV_READ_INPUT:
	case GB_IOCTL_CONDRV_WRITE_OUTPUT:
	case GB_IOCTL_CONDRV_UPDATE_DISPLAY:
		return STATUS_SUCCESS;

	case GB_IOCTL_CONDRV_DISCONNECT_PIPE:
		mutex_lock(&srv->lock);
		srv->disconnected = true;
		mutex_unlock(&srv->lock);
		wake_up_all(&srv->io_wq);
		return STATUS_SUCCESS;

	case GB_IOCTL_CONDRV_SET_SERVER_INFORMATION: {
		u64 ev_val = 0;
		PVOID ev_obj = NULL, old_ev = NULL;

		if (in_ptr && in_len >= sizeof(ev_val)) {
			if (copy_from_user(&ev_val, u64_to_user_ptr(in_ptr), sizeof(ev_val)))
				return STATUS_ACCESS_VIOLATION;
			if (ev_val && !gb_ob_is_kernel_handle((HANDLE)(uintptr_t)ev_val)) {
				NTSTATUS st = gb_ob_reference_by_handle(
					(HANDLE)(uintptr_t)ev_val, gb_ke_event_type,
					&ev_obj, NULL);
				if (!NT_SUCCESS(st))
					return st;
			}
		}
		mutex_lock(&srv->lock);
		old_ev = srv->input_event;
		srv->input_event = ev_obj;
		srv->server_pid = (u32)current->tgid;
		mutex_unlock(&srv->lock);
		if (old_ev)
			gb_ob_dereference(old_ev);
		return STATUS_SUCCESS;
	}

	case GB_IOCTL_CONDRV_GET_SERVER_PID: {
		u64 pid64;
		u32 pid32;

		if (!out_ptr || out_len < sizeof(u32))
			return STATUS_BUFFER_TOO_SMALL;
		mutex_lock(&srv->lock);
		pid32 = srv->server_pid ? srv->server_pid : (u32)current->tgid;
		mutex_unlock(&srv->lock);
		if (out_len >= sizeof(u64)) {
			pid64 = pid32;
			if (copy_to_user(u64_to_user_ptr(out_ptr), &pid64, sizeof(pid64)))
				return STATUS_ACCESS_VIOLATION;
			*out_info = sizeof(pid64);
		} else {
			if (copy_to_user(u64_to_user_ptr(out_ptr), &pid32, sizeof(pid32)))
				return STATUS_ACCESS_VIOLATION;
			*out_info = sizeof(pid32);
		}
		return STATUS_SUCCESS;
	}

	case GB_IOCTL_CONDRV_GET_DISPLAY_SIZE: {
		u32 dims[2];

		if (!out_ptr || out_len < sizeof(dims))
			return STATUS_BUFFER_TOO_SMALL;
		mutex_lock(&srv->lock);
		dims[0] = srv->display_width;
		dims[1] = srv->display_height;
		mutex_unlock(&srv->lock);
		if (copy_to_user(u64_to_user_ptr(out_ptr), dims, sizeof(dims)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(dims);
		return STATUS_SUCCESS;
	}

	case GB_IOCTL_CONDRV_SET_CURSOR: {
		struct {
			u32 column;
			u32 row;
			u32 height;
			u8 visible;
		} cur;

		if (in_ptr && in_len >= sizeof(cur)) {
			if (copy_from_user(&cur, u64_to_user_ptr(in_ptr), sizeof(cur)))
				return STATUS_ACCESS_VIOLATION;
			mutex_lock(&srv->lock);
			srv->cursor_x = (s16)cur.column;
			srv->cursor_y = (s16)cur.row;
			if (cur.height >= 1U && cur.height <= 100U)
				srv->cursor_size = cur.height;
			srv->cursor_visible = (cur.visible != 0U);
			mutex_unlock(&srv->lock);
		}
		return STATUS_SUCCESS;
	}

	case GB_IOCTL_CONDRV_ALLOW_VIA_UIACCESS: {
		u8 allow = 1U;

		if (in_ptr && in_len >= 1U) {
			if (copy_from_user(&allow, u64_to_user_ptr(in_ptr), 1U))
				return STATUS_ACCESS_VIOLATION;
		}
		mutex_lock(&srv->lock);
		srv->uiaccess_allowed = (allow != 0U);
		mutex_unlock(&srv->lock);
		return STATUS_SUCCESS;
	}

	case GB_IOCTL_CONDRV_LAUNCH_SERVER:
		mutex_lock(&srv->lock);
		srv->launched = true;
		if (!srv->server_pid)
			srv->server_pid = (u32)current->tgid;
		mutex_unlock(&srv->lock);
		return STATUS_SUCCESS;

	case GB_IOCTL_CONDRV_GET_FONT_SIZE: {
		u32 fsz[2] = { 8U, 16U };

		if (!out_ptr || out_len < sizeof(fsz))
			return STATUS_BUFFER_TOO_SMALL;
		if (copy_to_user(u64_to_user_ptr(out_ptr), fsz, sizeof(fsz)))
			return STATUS_ACCESS_VIOLATION;
		*out_info = sizeof(fsz);
		return STATUS_SUCCESS;
	}

	default:
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[condrv]: unhandled ioctl=0x%08x in=%u out=%u\n",
					    ioctl_code, in_len, out_len);
		return STATUS_INVALID_DEVICE_REQUEST;
	}
}

/* ---- Direct NtReadFile / NtWriteFile / NtQueryInformationFile ---- */

NTSTATUS gb_condrv_read(struct gb_condrv_handle *h, u64 user_buf, u32 len, u64 *out_bytes)
{
	struct gb_condrv_server *srv;
	u8 *tmp;
	u32 avail = 0, copied = 0;

	if (!out_bytes)
		return STATUS_INVALID_PARAMETER;
	*out_bytes = 0;
	if (!h || !h->server)
		return STATUS_INVALID_HANDLE;
	if (len == 0)
		return STATUS_SUCCESS;
	if (!user_buf)
		return STATUS_INVALID_PARAMETER;

	srv = h->server;
	mutex_lock(&srv->lock);
	avail = (srv->input_tail - srv->input_head) % (u32)sizeof(srv->input_ring);
	if (avail == 0) {
		mutex_unlock(&srv->lock);
		return STATUS_END_OF_FILE;
	}
	copied = min_t(u32, len, avail);
	tmp = kmalloc(copied, GFP_KERNEL);
	if (!tmp) {
		mutex_unlock(&srv->lock);
		return STATUS_NO_MEMORY;
	}
	{
		u32 i;

		for (i = 0; i < copied; i++) {
			tmp[i] = srv->input_ring[srv->input_head];
			srv->input_head = (srv->input_head + 1U) % (u32)sizeof(srv->input_ring);
		}
	}
	mutex_unlock(&srv->lock);

	if (copy_to_user(u64_to_user_ptr(user_buf), tmp, copied)) {
		kfree(tmp);
		return STATUS_ACCESS_VIOLATION;
	}
	kfree(tmp);
	*out_bytes = copied;
	return STATUS_SUCCESS;
}

NTSTATUS gb_condrv_write(struct gb_condrv_handle *h, u64 user_buf, u32 len, u64 *out_bytes)
{
	struct gb_condrv_server *srv;
	u32 sample;
	u8 *tmp;

	if (!out_bytes)
		return STATUS_INVALID_PARAMETER;
	*out_bytes = 0;
	if (!h || !h->server)
		return STATUS_INVALID_HANDLE;
	if (len == 0)
		return STATUS_SUCCESS;
	if (!user_buf)
		return STATUS_INVALID_PARAMETER;

	sample = min_t(u32, len, 4096U);
	tmp = kmalloc(sample, GFP_KERNEL);
	if (!tmp)
		return STATUS_NO_MEMORY;
	if (copy_from_user(tmp, u64_to_user_ptr(user_buf), sample)) {
		kfree(tmp);
		return STATUS_ACCESS_VIOLATION;
	}
	srv = h->server;
	mutex_lock(&srv->lock);
	gb_condrv_advance_cursor(srv, tmp, sample, false);
	mutex_unlock(&srv->lock);
	kfree(tmp);

	*out_bytes = len;
	return STATUS_SUCCESS;
}

NTSTATUS gb_condrv_query_info(struct gb_condrv_handle *h,
			      u32 granted_access, u32 mode,
			      u32 info_class, u8 *buf, u32 len,
			      u32 *out_written)
{
	if (!h || !out_written)
		return STATUS_INVALID_PARAMETER;
	*out_written = 0;

	switch (info_class) {
	case 4: { /* FileBasicInformation (40B) */
		FILE_BASIC_INFORMATION bi;

		if (len < sizeof(bi))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&bi, 0, sizeof(bi));
		bi.FileAttributes = 0x00000080U; /* FILE_ATTRIBUTE_NORMAL */
		memcpy(buf, &bi, sizeof(bi));
		*out_written = sizeof(bi);
		return STATUS_SUCCESS;
	}
	case 5: { /* FileStandardInformation (24B) */
		FILE_STANDARD_INFORMATION si;

		if (len < sizeof(si))
			return STATUS_INFO_LENGTH_MISMATCH;
		memset(&si, 0, sizeof(si));
		si.NumberOfLinks = 1;
		si.DeletePending = 0;
		si.Directory = 0;
		memcpy(buf, &si, sizeof(si));
		*out_written = sizeof(si);
		return STATUS_SUCCESS;
	}
	case 7: { /* FileEaInformation (4B) */
		u32 ea = 0;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &ea, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 8: { /* FileAccessInformation (4B) */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &granted_access, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 14: { /* FilePositionInformation (8B) */
		s64 pos = 0;

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &pos, 8);
		*out_written = 8;
		return STATUS_SUCCESS;
	}
	case 16: { /* FileModeInformation (4B) */
		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &mode, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 17: { /* FileAlignmentInformation (4B) */
		u32 align = 0;

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &align, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 35: { /* FileAttributeTagInformation (8B) */
		u32 tag[2] = { 0x00000080U, 0U };

		if (len < 8)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, tag, 8);
		*out_written = 8;
		return STATUS_SUCCESS;
	}
	case 43: { /* FileIoPriorityHintInformation (4B) */
		u32 prio = 2U; /* IoPriorityNormal */

		if (len < 4)
			return STATUS_INFO_LENGTH_MISMATCH;
		memcpy(buf, &prio, 4);
		*out_written = 4;
		return STATUS_SUCCESS;
	}
	case 51: { /* FileIsRemoteDeviceInformation (1B) */
		if (len < 1)
			return STATUS_INFO_LENGTH_MISMATCH;
		buf[0] = 0;
		*out_written = 1;
		return STATUS_SUCCESS;
	}
	default:
		/* Also support FileFsDeviceInformation-style 8B query if invoked on device class */
		if (info_class == 0xFFFFFFFFU) {
			u32 dev_info[2] = { GB_FILE_DEVICE_CONSOLE, 0U };

			if (len < sizeof(dev_info))
				return STATUS_INFO_LENGTH_MISMATCH;
			memcpy(buf, dev_info, sizeof(dev_info));
			*out_written = sizeof(dev_info);
			return STATUS_SUCCESS;
		}
		return STATUS_INVALID_INFO_CLASS;
	}
}

/* ---- Module init / exit ---- */

int gb_condrv_init(void)
{
	unsigned long flags;

	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	gb_condrv_stopping = false;
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
	return 0;
}

void gb_condrv_stop(void)
{
	struct gb_condrv_server *srv;
	unsigned long flags;

	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	gb_condrv_stopping = true;
	list_for_each_entry(srv, &gb_condrv_servers, node) {
		srv->disconnected = true;
		wake_up_all(&srv->io_wq);
		if (srv->input_event) {
			PVOID ev = srv->input_event;

			srv->input_event = NULL;
			spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
			gb_ob_dereference(ev);
			spin_lock_irqsave(&gb_condrv_list_lock, flags);
			/* Restart scan safely since lock was dropped */
			break;
		}
	}
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);

	/* Drain any remaining input_event refs cleanly while Ob is still live. */
	for (;;) {
		PVOID ev = NULL;

		spin_lock_irqsave(&gb_condrv_list_lock, flags);
		list_for_each_entry(srv, &gb_condrv_servers, node) {
			if (srv->input_event) {
				ev = srv->input_event;
				srv->input_event = NULL;
				break;
			}
		}
		spin_unlock_irqrestore(&gb_condrv_list_lock, flags);
		if (!ev)
			break;
		gb_ob_dereference(ev);
	}
}

void gb_condrv_exit(void)
{
	struct gb_condrv_server *srv, *tmp_srv;
	struct gb_condrv_handle *h, *tmp_h;
	LIST_HEAD(orphan_servers);
	LIST_HEAD(orphan_handles);
	unsigned long flags;

	spin_lock_irqsave(&gb_condrv_list_lock, flags);
	gb_condrv_stopping = true;
	list_for_each_entry_safe(h, tmp_h, &gb_condrv_handles, node)
		list_move_tail(&h->node, &orphan_handles);
	list_for_each_entry_safe(srv, tmp_srv, &gb_condrv_servers, node) {
		srv->disconnected = true;
		wake_up_all(&srv->io_wq);
		list_move_tail(&srv->node, &orphan_servers);
	}
	spin_unlock_irqrestore(&gb_condrv_list_lock, flags);

	list_for_each_entry_safe(h, tmp_h, &orphan_handles, node) {
		list_del_init(&h->node);
		kfree(h);
	}
	list_for_each_entry_safe(srv, tmp_srv, &orphan_servers, node) {
		list_del_init(&srv->node);
		kfree(srv);
	}
}
