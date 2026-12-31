// SPDX-License-Identifier: GPL-2.0-only
/*
 * Kernel ALPC (Advanced Local Procedure Call) subsystem of glassbone.ko
 * (docs/KERNEL.md, stage K6c).
 *
 * Implements the real Object Manager `ALPC Port` type, zero-socket cross-process
 * message passing (sync requests, async requests/replies, datagrams, connection
 * handshakes), direct delivery to K6b kernel IoCompletion ports, shmem-backed
 * ALPC port sections & section views (via shmem_file_setup + vm_mmap/vm_munmap),
 * real sender-token impersonation / sender process & thread open / SID query,
 * and the built-in kernel SRM (\SeRmCommandPort <-> \SeLsaCommandPort) and
 * Power Manager (\PowerPort) ports.
 */
#include <linux/kernel.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/wait.h>
#include <linux/kthread.h>
#include <linux/refcount.h>
#include <linux/atomic.h>
#include <linux/ctype.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/vmalloc.h>
#include <linux/file.h>
#include <linux/shmem_fs.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <linux/uaccess.h>
#include <linux/pagemap.h>
#include <linux/timekeeping.h>

/* Neither the numeric address nor the state of another driver may
 * authorize kernel copies. Keep the entry mode through nested buffers. */
static inline bool gb_alpc_is_kptr(bool from_kernel, u64 ptr)
{
	return from_kernel && ptr >= (u64)PAGE_OFFSET;
}

static inline unsigned long gb_alpc_copy_in(bool from_kernel, void *dst, u64 ptr, size_t n)
{
	if (!ptr)
		return n;
	if (gb_alpc_is_kptr(from_kernel, ptr)) {
		memcpy(dst, (const void *)(uintptr_t)ptr, n);
		return 0;
	}
	return copy_from_user(dst, (const void __user *)(uintptr_t)ptr, n);
}

static inline unsigned long gb_alpc_copy_out(bool from_kernel, u64 ptr, const void *src, size_t n)
{
	if (!ptr)
		return n;
	if (gb_alpc_is_kptr(from_kernel, ptr)) {
		memcpy((void *)(uintptr_t)ptr, src, n);
		return 0;
	}
	return copy_to_user((void __user *)(uintptr_t)ptr, src, n);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
static inline struct file *gb_shmem_file_setup(const char *name, loff_t size)
{
	vma_flags_t flags = { };

	return shmem_file_setup(name, size, flags);
}
#else
static inline struct file *gb_shmem_file_setup(const char *name, loff_t size)
{
	return shmem_file_setup(name, size, 0);
}
#endif

#include "nt_alpc.h"
#include "nt_file.h"
#include "nt_ke.h"
#include "nt_ob.h"
#include "nt_ps.h"
#include "nt_se.h"
#include "nt_iocp.h"
#include "nt_section.h"
#include "nt_services.h"
#include "nt_exports.h"
#include "nt_power.h"
#include "nt_win32k_exports.h"
#include "nt_caller.h"
#include "nt_worker.h"

static bool gb_alpc_exiting;

static inline bool gb_alpc_kthread_stopping(void)
{
	return (current->flags & PF_KTHREAD) &&
	       (kthread_should_stop() || gb_ke_is_unloading() ||
		READ_ONCE(gb_alpc_exiting) || gb_call_is_aborted());
}

/* ---- NT ALPC ABI constants (exact x64 Windows 11 26100 layouts) ---- */

#define GB_PORT_MESSAGE_LEN          0x28U
#define GB_PORT_MESSAGE32_LEN        0x18U
#define GB_MAX_PORT_MESSAGE_TOTAL    0xFFFFU
#define GB_ALPC_PORT_ALL_ACCESS      0x001F0001U
#define GB_OBJ_INHERIT               0x00000002U

#define GB_LPC_REQUEST               1U
#define GB_LPC_REPLY                 2U
#define GB_LPC_DATAGRAM              3U
#define GB_LPC_PORT_CLOSED           5U
#define GB_LPC_CLIENT_DIED           6U /* data: when the thread was made */
#define GB_LPC_ERROR_EVENT           9U
#define GB_LPC_CONNECTION_REQUEST    10U
#define GB_LPC_CONNECTION_REPLY      11U
#define GB_LPC_CANCELED              12U /* takes the place of a request that ended */
#define GB_LPC_PROCESS_MOVED         13U /* data: the id of a process that has a new exception port */
#define GB_LPC_TYPE_MASK             0x00FFU
#define GB_LPC_CONTINUATION_REQUIRED 0x2000U
#define GB_LPC_WOW64_MESSAGE         0x1000U /* the message has the 32-bit layout */
#define GB_LPC_NO_IMPERSONATE        0x4000U
#define GB_LPC_KERNELMODE_MESSAGE    0x8000U

#define GB_ALPC_MSGFLG_RELEASE_MESSAGE 0x00010000U
#define GB_ALPC_MSGFLG_SYNC_REQUEST  0x00020000U
#define GB_ALPC_MSGFLG_WOW64_CALL    0x80000000U /* attributes use the 32-bit layout */
#define GB_ALPC_MSGFLG_MESSAGE64     0x40000000U /* ... but the message header is the x64 one */

#define GB_ALPC_ATTR_SECURITY        0x80000000U
#define GB_ALPC_ATTR_VIEW            0x40000000U
#define GB_ALPC_ATTR_CONTEXT         0x20000000U
#define GB_ALPC_ATTR_HANDLE          0x10000000U
#define GB_ALPC_ATTR_TOKEN           0x08000000U
#define GB_ALPC_ATTR_DIRECT          0x04000000U
#define GB_ALPC_ATTR_WORK_ON_BEHALF  0x02000000U

#define GB_ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS 0x00010000U
#define GB_ALPC_HANDLEFLG_INDIRECT              0x00040000U
#define GB_ALPC_HANDLEFLG_DUPLICATE_INHERIT     0x00080000U
#define GB_ALPC_PORFLG_LPC_MODE                0x00001000U
#define GB_ALPC_PORFLG_ALLOW_IMPERSONATION     0x00010000U
#define GB_ALPC_PORFLG_ALLOW_LPC_REQUESTS      0x00020000U
#define GB_ALPC_PORFLG_WAITABLE_PORT           0x00040000U
#define GB_ALPC_PORFLG_ALLOW_MULTIHANDLE_ATTR   0x02000000U
/* The view that came with the message goes when the message is given back. */
#define GB_ALPC_VIEWFLG_UNMAP_EXISTING          0x00010000U
/* The sender is done with its view. */
#define GB_ALPC_VIEWFLG_AUTO_RELEASE            0x00020000U
#define GB_ALPC_MAX_ATTACHED_HANDLES            16U

#define GB_ALPC_INFO_BASIC           0U
#define GB_ALPC_INFO_PORT            1U
#define GB_ALPC_INFO_ASSOC_IOCP      2U
#define GB_ALPC_INFO_CONNECTED_SID   3U
#define GB_ALPC_INFO_MESSAGE_ZONE    5U
#define GB_ALPC_INFO_REGISTER_LIST   6U
#define GB_ALPC_INFO_UNREGISTER_LIST 7U
#define GB_ALPC_INFO_CALLBACK        9U
#define GB_ALPC_INFO_RUNDOWN_LIST    10U
#define GB_ALPC_INFO_SERVER_SESSION  12U

#define GB_ALPC_MSG_INFO_SID         0U
#define GB_ALPC_MSG_INFO_MODIFIED_ID 1U
#define GB_ALPC_MSG_INFO_HANDLE      3U

#define GB_STATUS_KERNEL_APC              ((NTSTATUS)0x00000100L)
#define GB_STATUS_PORT_CONNECTION_REFUSED ((NTSTATUS)0xC0000041L)
#define GB_STATUS_PORT_DISCONNECTED       ((NTSTATUS)0xC0000037L)
#define GB_ALPC_SENDER_IS_GONE            ((NTSTATUS)0xE0000037L) /* never leaves this file */
#define GB_STATUS_PORT_ALREADY_SET        ((NTSTATUS)0xC0000048L)
#define GB_STATUS_MESSAGE_NOT_FOUND       ((NTSTATUS)0xC0000109L)
#define GB_STATUS_MESSAGE_LOST            ((NTSTATUS)0xC0000701L)
#define GB_STATUS_INVALID_MESSAGE         ((NTSTATUS)0xC0000702L)
#define GB_STATUS_PORT_MESSAGE_TOO_LONG   ((NTSTATUS)0xC000002FL)
#define GB_STATUS_REPLY_LOST              ((NTSTATUS)0xC0000253L)
#define GB_STATUS_REQUEST_CANCELED        ((NTSTATUS)0xC0000703L)
#define GB_STATUS_MESSAGE_RETRIEVED       ((NTSTATUS)0x4000002EL)
#define GB_STATUS_REPLY_MESSAGE_MISMATCH  ((NTSTATUS)0xC000021FL)
#define GB_STATUS_INVALID_VIEW_SIZE       ((NTSTATUS)0xC000001FL)
#define GB_STATUS_INVALID_ADDRESS         ((NTSTATUS)0xC0000141L)
#define GB_STATUS_SERVER_SID_MISMATCH     ((NTSTATUS)0xC00002A0L)

#define GB_ALPC_MAX_SID_SUBAUTHS          15U
#define GB_ALPC_MAX_SID_LEN               (8U + GB_ALPC_MAX_SID_SUBAUTHS * 4U)

/* Session-trace bounds for full kernel-server connection payload dumps */
#define GB_ALPC_TRACE_NZ_MAX              128U /* nonzero dwords per payload */
#define GB_ALPC_TRACE_NZ_PER_LINE         12U
#define GB_ALPC_TRACE_NZ_PAYLOADS         8 /* payloads per call site */

POBJECT_TYPE gb_alpc_port_type;

/* Exact x64 PORT_MESSAGE (0x28 = 40 bytes) */
struct gb_port_message_u {
	u16 data_length;
	u16 total_length;
	u16 type;
	u16 data_info_offset;
	u64 unique_process;
	u64 unique_thread;
	u32 message_id;
	u32 _pad0;
	u32 callback_id;
	u32 _pad1;
};

/* The x64 LPC error notification carries four pointer-sized arguments.
 * String arguments reference UNICODE_STRINGs in the sending process, whose
 * CID the transport supplies. Never publish a kernel pointer in the packet.
 */
struct gb_hard_error_message {
	struct gb_port_message_u header;
	NTSTATUS status;
	u32 reserved;
	u64 timestamp;
	u32 options;
	u32 response;
	u32 count;
	u32 string_mask;
	u64 params[4];
};
static_assert(sizeof(struct gb_hard_error_message) == 0x68);

/* ALPC_MESSAGE_ATTRIBUTES header (8 bytes) */
struct gb_alpc_attr_hdr_u {
	u32 allocated;
	u32 valid;
};

/* ALPC_CONTEXT_ATTR (0x20 = 32 bytes) */
struct gb_alpc_ctx_attr_u {
	u64 port_context;
	u64 message_context;
	u32 sequence;
	u32 message_id;
	u32 callback_id;
	u32 _pad;
};

/* ALPC_DATA_VIEW_ATTR (0x20 = 32 bytes) */
struct gb_alpc_view_attr_u {
	u32 flags;
	u32 _pad;
	u64 section_handle;
	u64 view_base;
	u64 view_size;
};

/* ALPC_SECURITY_ATTR (0x18 = 24 bytes) */
struct gb_alpc_sec_attr_u {
	u32 flags;
	u32 _pad;
	u64 qos_ptr;
	u64 context_handle;
};
static_assert(sizeof(struct gb_alpc_sec_attr_u) == 0x18);

/* ALPC_DIRECT_ATTR (0x08 = 8 bytes) */
struct gb_alpc_direct_attr_u {
	u64 event_handle;
};
static_assert(sizeof(struct gb_alpc_direct_attr_u) == 0x08);

/* ALPC_WORK_ON_BEHALF_ATTR (0x08 = 8 bytes) */
struct gb_alpc_wob_attr_u {
	u32 thread_id;
	u32 thread_creation_time_low;
};
static_assert(sizeof(struct gb_alpc_wob_attr_u) == 0x08);

/* ALPC_HANDLE_ATTR (0x18 = 24 bytes, single-handle or indirect header) */
struct gb_alpc_handle_attr_u {
	u32 flags;
	u32 _pad;
	u64 handle;
	u32 object_type;
	u32 desired_access;
};
static_assert(sizeof(struct gb_alpc_handle_attr_u) == 0x18);

/* ALPC_HANDLE_ATTR32 (0x10 = 16 bytes, element of ALPC_HANDLEFLG_INDIRECT array) */
struct gb_alpc_handle_attr32_u {
	u32 flags;
	u32 handle;
	u32 object_type;
	u32 desired_access;
};
static_assert(sizeof(struct gb_alpc_handle_attr32_u) == 0x10);

/* ALPC_MESSAGE_HANDLE_INFORMATION (0x14 = 20 bytes, class 3) */
struct gb_alpc_msg_handle_info_u {
	u32 index;
	u32 flags;
	u32 handle;
	u32 object_type;
	u32 granted_access;
};
static_assert(sizeof(struct gb_alpc_msg_handle_info_u) == 0x14);

struct gb_alpc_attached_handle {
	PVOID obj;
	ACCESS_MASK access;
	u32 flags;
	u32 obj_type;
};

struct gb_alpc_delivered_handle {
	u32 handle;
	u32 flags;
	u32 obj_type;
	u32 granted_access;
};

/* ALPC_TOKEN_ATTR (0x18 = 24 bytes) */
struct gb_alpc_token_attr_u {
	u64 token_id;
	u64 auth_id;
	u64 modified_id;
};
static_assert(sizeof(struct gb_alpc_token_attr_u) == 0x18);

/* ALPC_PORT_ASSOCIATE_COMPLETION_PORT (16 bytes) */
/* ALPC_PORT_ATTRIBUTES, for NtAlpcSetInformation(AlpcPortInformation) */
#define GB_ALPC_PORT_ATTRIBUTES_BYTES 72U
#define GB_ALPC_PORFLG_UNKNOWN        0xFC00FFFFU
#define GB_ALPC_MESSAGE_ZONE_BYTES    16U

struct gb_alpc_list_u {
	u64 buffer;
	u32 size;
	u32 concurrency;
	u32 attributes;
	u32 pad;
};

#define GB_ALPC_LIST_MIN_BYTES      0x4000U
#define GB_ALPC_LIST_MAX_BYTES      0x40000000U
#define GB_ALPC_LIST_NO_ATTRIBUTES  0x55FFFFFFU /* what a list cannot carry */

struct gb_alpc_assoc_iocp_u {
	u64 completion_key;
	u64 completion_port;
};

/* ALPC_PORT_CALLBACK_INFORMATION (class 9, 16 bytes) */
struct gb_alpc_cb_info_u {
	u64 callback_object;
	u64 callback_context;
};

/* ALPC_BASIC_INFORMATION (16 bytes) */
struct gb_alpc_basic_info_u {
	u32 flags;
	u32 sequence_no;
	u64 port_context;
};

enum gb_alpc_port_kind {
	GB_ALPC_CONNECTION = 0,
	GB_ALPC_SERVER_COMM,
	GB_ALPC_CLIENT_COMM,
};

#define GB_ALPC_GAVE_UP 3U /* refuse_reason: one side ended before there was an answer */

struct gb_alpc_conn;

struct gb_alpc_inbox {
	refcount_t refs;
	spinlock_t lock;
	wait_queue_head_t wq;
	struct list_head msgs;
	struct list_head ports; /* gb_alpc_port.inbox_node attached to this inbox */
	PVOID iocp_obj; /* referenced kernel IoCompletion, or NULL */
	u64 iocp_key;
	PVOID cb_obj;   /* PCALLBACK_OBJECT from AlpcPortCallbackInformation (class 9) */
	PVOID cb_ctx;   /* CallbackContext passed as Argument1 to ExNotifyCallback */
	PEPROCESS cb_proc; /* referenced: who sent the last message, for the callback */
	u32 cb_pending; /* queued notifications awaiting callback delivery */
	struct work_struct cb_work;
	bool closed;
	atomic_t numbered; /* connection requests and messages without a connection so far */
};

struct gb_alpc_conn {
	refcount_t refs;
	u64 id;
	u32 client_impersonation_level;
	bool allow_impersonation;
	bool dynamic_tracking;
	bool static_bad_imp;
	u32 static_level;
	PVOID static_token;
	struct gb_alpc_inbox *server_inbox;
	struct gb_alpc_inbox *client_inbox;
	atomic_t to_server, to_client; /* messages so far; see gb_alpc_counter */
	bool server_gone; /* the server's end is disconnected or closed */
	/* Under the lock of the end's inbox: its number is final, nothing comes any more */
	bool server_over, client_over;
	bool refusal_counted; /* under the lock of the client's inbox */
	u64 port_context;
	bool established;
	bool disconnected;
	bool async_connect;
	bool is_kernel_srm;
	bool is_kernel_power;
	bool is_kernel_pdc;
	spinlock_t lock;
	wait_queue_head_t connect_wq;
	int connect_state; /* 0 = pending, 1 = accepted, -1 = rejected/lost */
	u32 connect_msg_id;
	u64 connect_msg_ctx;
	u64 client_port_handle;
	u8 *connect_reply;
	u32 connect_reply_len;
	bool wants_client_view;
	NTSTATUS client_view_status; /* set before connect_state */
	u64 client_view_remote_base;
	struct file *server_view_file;
	u64 server_view_off;
	u64 server_view_size;
	struct gb_alpc_attached_handle server_handles[GB_ALPC_MAX_ATTACHED_HANDLES];
	u32 server_handle_cnt;
	u32 server_pid;
	u32 server_tid;
	u32 server_session_id;
	PEPROCESS client_proc;
	PEPROCESS server_proc;
	u8  refuse_reason; /* 1=server_reject, 2=accept_err, GB_ALPC_GAVE_UP */
	pid_t refuse_pid;
	NTSTATUS refuse_status;
};

struct gb_alpc_msg {
	struct list_head node;
	u64 conn_id;
	struct gb_alpc_conn *conn;
	u32 msg_id;
	u32 callback_id;
	u16 msg_type;
	bool no_context; /* has no context attribute for its receiver */
	u32 sequence;    /* place among the messages of its port, from 1 */
	u32 sender_pid;
	u32 sender_tid;
	u32 sender_level;
	bool has_sec_ctx;
	bool sender_bad_imp;
	PEPROCESS sender_proc;
	PETHREAD sender_thread;
	PVOID sender_token;
	u64 port_context;
	u64 message_context;
	struct file *view_file;
	u64 view_offset;
	u64 view_size;
	struct gb_alpc_attached_handle handles[GB_ALPC_MAX_ATTACHED_HANDLES];
	u32 handle_cnt;
	u32 data_len;
	u8 *data;
};

struct gb_alpc_port {
	DISPATCHER_HEADER header; /* offset 0 so port is waitable */
	bool waitable;            /* counts its messages; other ports are always signalled */
	enum gb_alpc_port_kind kind;
	char name_key[256];
	struct list_head reg_node;
	struct list_head inbox_node;
	bool registered;
	bool closing; /* gb_alpc_lock serializes resource publication with last close */
	bool ended;   /* the last handle is closed, not only disconnected */
	bool has_iocp; /* a completion port was associated */
	struct gb_alpc_inbox *inbox;
	struct gb_alpc_conn *conn;
	PEPROCESS owner_proc; /* referenced creator/owner of GB_ALPC_CONNECTION */
	u64 port_context;
	u32 max_msg_len;
	u32 port_flags;
};

/* These references move from a queued message only after the entire receive
 * succeeded. Their lifetime ends with the request, never a numeric CID.
 */
struct gb_alpc_sender {
	bool delivered;
	bool has_sec_ctx;
	bool allow_impersonation;
	bool bad_imp_level;
	bool no_impersonate;
	u32 pid, tid, callback;
	u32 impersonation_level;
	u32 conn_level;
	PEPROCESS process;
	PETHREAD thread;
	PVOID token;
};

struct gb_alpc_sender_diag {
	u32 conn_level;
	bool has_sec_ctx;
	bool allow_impersonation;
	bool bad_imp_level;
	bool no_impersonate;
};

struct gb_alpc_pending_conn {
	struct list_head node;
	u32 msg_id;
	struct gb_alpc_conn *conn;
	struct gb_alpc_sender sender;
};

struct gb_alpc_sync_waiter {
	struct list_head node;
	struct gb_alpc_inbox *request_inbox;
	struct gb_alpc_inbox *reply_inbox;
	u32 msg_id;
	u64 conn_id;
	wait_queue_head_t wq;
	bool done;
	NTSTATUS err;
	struct gb_alpc_msg *reply;
	/* While Linux handles a signal of the thread that waits, see gb_service_hold() */
	struct list_head held_node;
	struct pid *owner;
	u64 message_context;
};

struct gb_alpc_awaiting {
	struct list_head node;
	/* Pinned by conn, the connectionless reply inbox or the kernel waiter. */
	struct gb_alpc_inbox *request_inbox;
	u32 msg_id;
	u32 callback_id;
	u64 conn_id;
	struct gb_alpc_conn *conn;
	struct gb_alpc_inbox *reply_inbox;
	u64 message_context;
	bool waited;   /* a thread waits for the answer, or gave up on it */
	bool canceled; /* only its receiver still knows it */
	struct gb_alpc_sender sender;
};

/* The endpoint removes these records before final object release. Never
 * use its pointer after dropping gb_alpc_lock without an object reference.
 * Pin mm_count so a recycled PID or an exec cannot adopt another view.
 */
struct gb_alpc_owner {
	struct gb_alpc_port *port;
	struct pid *pid;
	struct mm_struct *mm;
	u64 exec_id;
};

struct gb_alpc_section {
	struct list_head node;
	u64 id;
	struct gb_alpc_owner owner;
	struct file *file;
	u64 size;
};

/*
 * A view belongs to the port at which its process made or received it, for a server mostly the listening port. It stays when
 * the connection ends, until the process takes it away or closes that port. If it goes earlier, the next view gets its
 * address, and csrss.exe, which takes the views of ended programs away some time later, hits that one. While the process has
 * the message that brought a view, taking it away only marks it (samples/port_views).
 */
struct gb_alpc_view {
	struct list_head node;
	struct gb_alpc_owner owner;
	u32 msg_id;   /* of the message that brought it, 0 for none */
	bool leaving; /* taken away, goes with that message */
	bool is_kernel;
	u64 base;
	u64 size;
	u64 map_base;
	u64 map_len;
	u64 offset;
	struct file *file;
	struct page **pages;
	unsigned int npages;
};

/* How many views are marked, so that nobody looks for them in vain */
static atomic_t gb_alpc_leaving = ATOMIC_INIT(0);

static void *gb_alpc_map_kernel_view(struct file *file, u64 page_off, u64 map_len,
				     struct page ***out_pages, unsigned int *out_npages)
{
	unsigned int npages = (unsigned int)(PAGE_ALIGN(map_len) >> PAGE_SHIFT);
	pgoff_t start_pg = (pgoff_t)(page_off >> PAGE_SHIFT);
	struct page **pages;
	unsigned int i;
	void *va;

	if (!file || !shmem_mapping(file->f_mapping) || !npages ||
	    map_len > ((u64)65536 << PAGE_SHIFT))
		return NULL;
	pages = kvcalloc(npages, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return NULL;
	for (i = 0; i < npages; i++) {
		struct page *pg = shmem_read_mapping_page(file->f_mapping, start_pg + (pgoff_t)i);

		if (IS_ERR(pg)) {
			while (i--)
				put_page(pages[i]);
			kvfree(pages);
			return NULL;
		}
		pages[i] = pg;
	}
	va = vmap(pages, npages, VM_MAP, PAGE_KERNEL);
	if (!va) {
		for (i = 0; i < npages; i++)
			put_page(pages[i]);
		kvfree(pages);
		return NULL;
	}
	*out_pages = pages;
	*out_npages = npages;
	return va;
}

static void gb_alpc_owner_init(struct gb_alpc_owner *owner, bool kernel)
{
	if (!kernel) {
		owner->pid = get_pid(task_tgid(current));
		owner->exec_id = READ_ONCE(current->self_exec_id);
		owner->mm = current->mm;
		mmgrab(owner->mm);
	}
}

static void gb_alpc_owner_put(struct gb_alpc_owner *owner)
{
	if (owner->mm)
		mmdrop(owner->mm);
	put_pid(owner->pid);
}

static bool gb_alpc_owned(const struct gb_alpc_owner *owner, bool kernel)
{
	if (kernel)
		return !owner->pid;
	return owner->pid == task_tgid(current) && owner->mm == current->mm &&
		   owner->exec_id == READ_ONCE(current->self_exec_id);
}

static void gb_alpc_free_section(struct gb_alpc_section *sec)
{
	gb_alpc_owner_put(&sec->owner);
	fput(sec->file);
	kfree(sec);
}

static void gb_alpc_unmap_view_free(struct gb_alpc_view *v, bool unmap_user)
{
	unsigned int i;

	if (!v)
		return;
	if (v->leaving)
		atomic_dec(&gb_alpc_leaving);
	if (v->is_kernel) {
		if (v->map_base)
			vunmap((void *)(uintptr_t)v->map_base);
		for (i = 0; i < v->npages; i++)
			put_page(v->pages[i]);
		kvfree(v->pages);
	} else if (unmap_user && v->map_base) {
		gb_section_unmap_shared_file(v->owner.mm, v->file, v->offset & PAGE_MASK,
									  v->map_base, v->map_len);
	}
	gb_alpc_owner_put(&v->owner);
	fput(v->file);
	kfree(v);
}

/* Return a private, owned mapping. The caller publishes it only after all
 * output probes/copies succeed and the request is still live. */
static NTSTATUS gb_alpc_map_view(struct file *file, u64 off, u64 size, bool kernel,
								 struct gb_alpc_view **out)
{
	u64 page_off = off & PAGE_MASK, delta = off - page_off;
	struct gb_alpc_view *v;
	unsigned long mapped;
	loff_t bytes = i_size_read(file_inode(file));

	*out = NULL;
	if (!size || bytes <= 0 || off >= (u64)bytes || size > (u64)bytes - off)
		return GB_STATUS_INVALID_VIEW_SIZE;
	if (!kernel && !current->mm)
		return STATUS_INVALID_PARAMETER;
	v = kzalloc(sizeof(*v), GFP_KERNEL);
	if (!v)
		return STATUS_NO_MEMORY;
	v->map_len = PAGE_ALIGN(delta + size);
	v->file = get_file(file);
	v->offset = off;
	v->size = size;
	v->is_kernel = kernel;
	gb_alpc_owner_init(&v->owner, kernel);
	if (kernel)
		mapped = (unsigned long)gb_alpc_map_kernel_view(file, page_off, v->map_len,
													   &v->pages, &v->npages);
	else
		mapped = gb_section_map_shared(file, page_off, v->map_len, PROT_READ | PROT_WRITE);
	if (!mapped || IS_ERR_VALUE(mapped)) {
		gb_alpc_unmap_view_free(v, false);
		return mapped == -EACCES || mapped == -EPERM ? STATUS_ACCESS_DENIED : STATUS_NO_MEMORY;
	}
	v->map_base = mapped;
	v->base = mapped + delta;
	*out = v;
	return STATUS_SUCCESS;
}

static DEFINE_MUTEX(gb_alpc_lock);
static LIST_HEAD(gb_alpc_ports);
static LIST_HEAD(gb_alpc_pending_conns);
static LIST_HEAD(gb_alpc_sync_waiters);
static LIST_HEAD(gb_alpc_held_waiters);
static LIST_HEAD(gb_alpc_awaiting_list);

/* A hard error listener belongs to a Windows session. A reference protects
 * each port until its final handle is closed or the connection is broken.
 */
struct gb_error_listener {
	struct list_head node;
	u32 session;
	struct gb_alpc_port *port;
};
static LIST_HEAD(gb_error_listeners);
struct gb_alpc_sec_ctx {
	struct list_head node;
	u64 id;
	struct gb_alpc_port *port;
	PVOID token;
	u32 level;
	bool dynamic_tracking;
	bool bad_imp;
	bool revoked;
};

struct gb_alpc_delivered_msg {
	struct list_head node;
	struct gb_alpc_port *port;
	u32 msg_id;
	u64 conn_id;
	bool is_reply;
	bool is_datagram;
	bool canceled; /* its sender has gone */
	u32 handle_cnt;
	struct gb_alpc_delivered_handle handles[GB_ALPC_MAX_ATTACHED_HANDLES];
};

static LIST_HEAD(gb_alpc_sections);
static LIST_HEAD(gb_alpc_views);
static LIST_HEAD(gb_alpc_sec_ctxs);
static LIST_HEAD(gb_alpc_delivered_msgs);

/* Windows 11 x64 ALPC_OBJTYPE_* bitmask codes (empirically verified via NtAlpcSendWaitReceivePort). */
static u32 gb_alpc_obj_type_code(PVOID obj)
{
	POBJECT_TYPE t;
	const UNICODE_STRING *tn;

	if (!obj)
		return 0U;
	t = gb_ob_type_of(obj);
	if (!t)
		return 0U;
	if (t == gb_io_file_object_type)
		return 0x0001U;
	if (t == gb_ps_thread_type)
		return 0x0004U;
	if (t == gb_ke_semaphore_type)
		return 0x0008U;
	if (t == gb_ke_event_type)
		return 0x0010U;
	if (t == gb_ps_process_type)
		return 0x0020U;
	if (t == gb_ke_mutant_type)
		return 0x0040U;
	if (t == gb_mm_section_object_type)
		return 0x0080U;
	if (t == gb_se_token_type)
		return 0x0200U;
	if (t == gb_ex_composition_type)
		return 0x0400U;
	tn = gb_ob_type_name(t);
	if (tn && tn->Buffer && tn->Length == 6U &&
	    tn->Buffer[0] == 'K' && tn->Buffer[1] == 'e' && tn->Buffer[2] == 'y')
		return 0x0100U;
	if (tn && tn->Buffer && tn->Length == 6U &&
	    tn->Buffer[0] == 'J' && tn->Buffer[1] == 'o' && tn->Buffer[2] == 'b')
		return 0x0800U;
	return 0U;
}

static void gb_alpc_attached_handles_put(struct gb_alpc_attached_handle *arr, u32 *cnt)
{
	u32 i;

	for (i = 0; i < *cnt && i < GB_ALPC_MAX_ATTACHED_HANDLES; i++) {
		if (arr[i].obj) {
			gb_ob_dereference(arr[i].obj);
			arr[i].obj = NULL;
		}
	}
	*cnt = 0U;
}

/* Drain with no ALPC lock held. Teardown can require work on another mm.
 */
static void gb_alpc_drain(struct gb_alpc_port *port, struct pid *pid, u64 exec_id)
{
	struct gb_alpc_section *sec, *stmp;
	struct gb_alpc_view *v, *tmp;
	LIST_HEAD(sections);
	LIST_HEAD(views);

	mutex_lock(&gb_alpc_lock);
	list_for_each_entry_safe(v, tmp, &gb_alpc_views, node) {
		if ((port && v->owner.port == port) ||
			(pid && v->owner.pid == pid && v->owner.exec_id == exec_id))
			list_move_tail(&v->node, &views);
	}
	list_for_each_entry_safe(sec, stmp, &gb_alpc_sections, node) {
		if ((port && sec->owner.port == port) ||
			(pid && sec->owner.pid == pid && sec->owner.exec_id == exec_id))
			list_move_tail(&sec->node, &sections);
	}
	mutex_unlock(&gb_alpc_lock);

	list_for_each_entry_safe(v, tmp, &views, node) {
		list_del(&v->node);
		gb_alpc_unmap_view_free(v, !pid);
	}
	list_for_each_entry_safe(sec, stmp, &sections, node) {
		list_del(&sec->node);
		gb_alpc_free_section(sec);
	}
}

/*
 * Whether the process still has the message that brought the view. A question and its answer have the same number, so the
 * side counts as well. Under gb_alpc_lock.
 */
static bool gb_alpc_message_is_out(const struct gb_alpc_view *v)
{
	const struct gb_alpc_inbox *in = v->owner.port->inbox;
	const struct gb_alpc_pending_conn *pc;
	const struct gb_alpc_delivered_msg *dm;
	const struct gb_alpc_awaiting *aw;

	if (!v->msg_id)
		return false;
	list_for_each_entry(pc, &gb_alpc_pending_conns, node)
		if (pc->msg_id == v->msg_id && pc->conn->server_inbox == in)
			return true;
	list_for_each_entry(aw, &gb_alpc_awaiting_list, node)
		if (aw->msg_id == v->msg_id && aw->request_inbox == in)
			return true;
	list_for_each_entry(dm, &gb_alpc_delivered_msgs, node)
		if (dm->msg_id == v->msg_id && dm->port->inbox == in)
			return true;
	return false;
}

/* Takes marked views away whose messages are no longer out. After a message has ended, without gb_alpc_lock. */
static void gb_alpc_reap_views(void)
{
	struct gb_alpc_view *v, *next;
	LIST_HEAD(views);

	if (!atomic_read(&gb_alpc_leaving))
		return;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry_safe(v, next, &gb_alpc_views, node)
		if (v->leaving && !gb_alpc_message_is_out(v))
			list_move_tail(&v->node, &views);
	mutex_unlock(&gb_alpc_lock);
	list_for_each_entry_safe(v, next, &views, node) {
		list_del(&v->node);
		gb_alpc_unmap_view_free(v, true);
	}
}

/* Under gb_alpc_lock. gb_alpc_reap_views() does the rest. */
static void gb_alpc_mark_view(struct gb_alpc_view *v)
{
	if (v->leaving)
		return;
	v->leaving = true;
	atomic_inc(&gb_alpc_leaving);
}

/* The view that came with a message, for whoever gives the message back. Under gb_alpc_lock. */
static struct gb_alpc_view *gb_alpc_view_of_message(const struct gb_alpc_port *port, u32 msg_id)
{
	struct gb_alpc_view *v;

	list_for_each_entry(v, &gb_alpc_views, node)
		if (v->msg_id == msg_id && v->owner.port->inbox == port->inbox)
			return v;
	return NULL;
}

static NTSTATUS gb_alpc_take_view(struct gb_alpc_port *port, u64 base, bool kernel)
{
	NTSTATUS st = GB_STATUS_INVALID_ADDRESS;
	struct gb_alpc_view *v;

	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(v, &gb_alpc_views, node) {
		if (v->base != base || v->owner.port != port || !gb_alpc_owned(&v->owner, kernel))
			continue;
		st = v->leaving ? STATUS_DELETE_PENDING : STATUS_SUCCESS;
		gb_alpc_mark_view(v);
		break;
	}
	mutex_unlock(&gb_alpc_lock);
	gb_alpc_reap_views();
	return st;
}

static void gb_alpc_drop_waiter(void *held);

void gb_alpc_process_exit(struct pid *owner, u64 exec_id)
{
	struct gb_alpc_sync_waiter *sw, *next;
	LIST_HEAD(left);

	if (!owner)
		return;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry_safe(sw, next, &gb_alpc_held_waiters, held_node)
		if (sw->owner == owner)
			list_move(&sw->held_node, &left);
	mutex_unlock(&gb_alpc_lock);
	list_for_each_entry_safe(sw, next, &left, held_node)
		gb_alpc_drop_waiter(sw);
	gb_alpc_drain(NULL, owner, exec_id);
}

static atomic64_t gb_alpc_next_conn_id = ATOMIC64_INIT(1);
static atomic_t gb_alpc_next_msg_id = ATOMIC_INIT(1);
static atomic_t gb_alpc_next_callback_id = ATOMIC_INIT(0);
static atomic64_t gb_alpc_next_sec_id = ATOMIC64_INIT(0x50000);
static atomic64_t gb_alpc_next_ctx_id = ATOMIC64_INIT(0x60000);
static atomic64_t gb_alpc_next_res_id = ATOMIC64_INIT(0x70000);

/* Kernel SRM connect-back to \SeLsaCommandPort */
static struct delayed_work gb_alpc_srm_work;
static struct gb_alpc_conn *gb_alpc_srm_lsa_conn;
static int gb_alpc_srm_retries;
static struct workqueue_struct *gb_alpc_cb_wq;

static void gb_alpc_inbox_get(struct gb_alpc_inbox *in);
static void gb_alpc_inbox_put(struct gb_alpc_inbox *in);

/*
 * Windows calls the callback of a port while it delivers a message, in the
 * thread that sends it. Here a worker does, in the context of the sender's
 * process: win32k looks its ports up by the session of that process.
 */
static void gb_alpc_inbox_cb_work_fn(struct work_struct *work)
{
	struct gb_alpc_inbox *in = container_of(work, struct gb_alpc_inbox, cb_work);
	unsigned long flags;

	for (;;) {
		PVOID cb_obj = NULL, cb_ctx = NULL;
		PEPROCESS cb_proc = NULL, prev_proc = NULL;
		PETHREAD thr = NULL;

		if (READ_ONCE(gb_alpc_exiting) || gb_ke_is_unloading())
			break;
		spin_lock_irqsave(&in->lock, flags);
		if (!in->closed && in->cb_obj && !list_empty(&in->msgs) && in->cb_pending > 0) {
			in->cb_pending--;
			cb_obj = in->cb_obj;
			cb_ctx = in->cb_ctx;
			if (in->cb_proc && gb_ps_reference(in->cb_proc))
				cb_proc = in->cb_proc;
		} else if (list_empty(&in->msgs)) {
			in->cb_pending = 0;
		}
		spin_unlock_irqrestore(&in->lock, flags);

		if (!cb_obj)
			break;

		if (cb_proc) {
			thr = gb_ps_current_thread();
			if (thr) {
				prev_proc = gb_ps_thread_apc_process(thr);
				gb_ps_set_thread_apc_process(thr, cb_proc);
			}
		}
		gb_ex_notify_callback(cb_obj, cb_ctx, NULL);
		if (thr && cb_proc)
			gb_ps_set_thread_apc_process(thr, prev_proc);
		if (cb_proc)
			gb_ps_dereference(cb_proc);
	}
	gb_alpc_inbox_put(in);
}

static void gb_alpc_schedule_cb(struct gb_alpc_inbox *in)
{
	if (!in || !gb_alpc_cb_wq || READ_ONCE(gb_alpc_exiting) || gb_ke_is_unloading())
		return;
	gb_alpc_inbox_get(in);
	if (!queue_work(gb_alpc_cb_wq, &in->cb_work))
		gb_alpc_inbox_put(in);
}

/* ---- Refcounted helper constructors / destructors ---- */

static struct gb_alpc_inbox *gb_alpc_inbox_alloc(void)
{
	struct gb_alpc_inbox *in = kzalloc(sizeof(*in), GFP_KERNEL);

	if (!in)
		return NULL;
	refcount_set(&in->refs, 1);
	spin_lock_init(&in->lock);
	init_waitqueue_head(&in->wq);
	INIT_LIST_HEAD(&in->msgs);
	INIT_LIST_HEAD(&in->ports);
	INIT_WORK(&in->cb_work, gb_alpc_inbox_cb_work_fn);
	return in;
}

/*
 * How a port signals, measured on Windows 11 x64:
 *  - A port created with ALPC_PORFLG_WAITABLE_PORT waits like a semaphore. Every
 *    queued message adds one signal, every satisfied wait takes one. Receiving a
 *    message leaves the count alone, so it can be ahead of the queue.
 *  - A receive on such a port never blocks: an empty queue is STATUS_UNSUCCESSFUL,
 *    whatever the timeout. CoreMessaging depends on it after a spare signal.
 *  - Every other port, and every server communication port, is always signalled.
 *  - With a completion port, messages come as completion packets and not as signals.
 */
static void gb_alpc_inbox_signal_locked(struct gb_alpc_inbox *in)
{
	struct gb_alpc_port *p;

	if (in->iocp_obj)
		return;
	list_for_each_entry(p, &in->ports, inbox_node) {
		if (!p->waitable)
			continue;
		gb_ke_add_signal(&p->header);
		gb_iocp_on_object_signaled(&p->header);
	}
}

static void gb_alpc_inbox_get(struct gb_alpc_inbox *in)
{
	if (in)
		refcount_inc(&in->refs);
}

static void gb_alpc_msg_free(struct gb_alpc_msg *m);

static void gb_alpc_inbox_put(struct gb_alpc_inbox *in)
{
	struct gb_alpc_msg *m, *tmp;

	if (!in || !refcount_dec_and_test(&in->refs))
		return;
	list_for_each_entry_safe(m, tmp, &in->msgs, node) {
		list_del(&m->node);
		gb_alpc_msg_free(m);
	}
	if (in->iocp_obj)
		gb_ob_dereference(in->iocp_obj);
	if (in->cb_proc)
		gb_ps_dereference(in->cb_proc);
	kfree(in);
}

static void gb_alpc_port_attach_inbox(struct gb_alpc_port *port, struct gb_alpc_inbox *in,
				      bool take_ref)
{
	unsigned long flags;

	port->waitable = port->kind != GB_ALPC_SERVER_COMM &&
			 (port->port_flags & GB_ALPC_PORFLG_WAITABLE_PORT);
	port->header.Type = port->waitable ? SemaphoreObject : NotificationEvent;
	INIT_LIST_HEAD(&port->inbox_node);
	if (!in)
		return;
	if (take_ref)
		gb_alpc_inbox_get(in);
	port->inbox = in;
	spin_lock_irqsave(&in->lock, flags);
	list_add_tail(&port->inbox_node, &in->ports);
	gb_ke_update_signal_state(&port->header,
				  port->waitable ? (LONG)list_count_nodes(&in->msgs) : 1);
	spin_unlock_irqrestore(&in->lock, flags);
}

/* A connect request that the server turned down or never answered */
static bool gb_alpc_port_refused(const struct gb_alpc_port *port)
{
	const struct gb_alpc_conn *c = port->conn;

	return port->kind == GB_ALPC_CLIENT_COMM && c && READ_ONCE(c->async_connect) &&
	       !READ_ONCE(c->established) && smp_load_acquire(&c->connect_state) == -1 &&
	       READ_ONCE(c->refuse_reason) != GB_ALPC_GAVE_UP;
}

/* Ports whose owner is told about messages, by signal or completion port, only poll. */
static bool gb_alpc_port_only_polls(const struct gb_alpc_port *port)
{
	return port->waitable ||
	       (port->kind != GB_ALPC_SERVER_COMM && READ_ONCE(port->inbox->iocp_obj));
}

static void gb_alpc_port_detach_inbox(struct gb_alpc_port *port)
{
	struct gb_alpc_inbox *in = port->inbox;
	struct gb_alpc_msg *m, *next;
	LIST_HEAD(unread);
	unsigned long flags;

	if (!in)
		return;
	spin_lock_irqsave(&in->lock, flags);
	list_del_init(&port->inbox_node);
	/* Nobody can receive any more. Each message pins its connection, and that pins this queue. */
	if (list_empty(&in->ports)) {
		in->closed = true;
		list_splice_init(&in->msgs, &unread);
	}
	spin_unlock_irqrestore(&in->lock, flags);
	list_for_each_entry_safe(m, next, &unread, node) {
		list_del(&m->node);
		gb_alpc_msg_free(m);
	}
	port->inbox = NULL;
	gb_alpc_inbox_put(in);
}

static struct gb_alpc_conn *gb_alpc_conn_alloc(struct gb_alpc_inbox *srv,
					       struct gb_alpc_inbox *cli)
{
	struct gb_alpc_conn *c = kzalloc(sizeof(*c), GFP_KERNEL);

	if (!c)
		return NULL;
	refcount_set(&c->refs, 1);
	c->id = (u64)atomic64_inc_return(&gb_alpc_next_conn_id);
	c->client_impersonation_level = GB_SEC_IMPERSONATION;
	c->allow_impersonation = true;
	c->dynamic_tracking = true;
	c->server_inbox = srv;
	c->client_inbox = cli;
	gb_alpc_inbox_get(srv);
	gb_alpc_inbox_get(cli);
	spin_lock_init(&c->lock);
	init_waitqueue_head(&c->connect_wq);
	return c;
}

static void gb_alpc_conn_get(struct gb_alpc_conn *c)
{
	if (c)
		refcount_inc(&c->refs);
}

static void gb_alpc_conn_put(struct gb_alpc_conn *c)
{
	if (!c || !refcount_dec_and_test(&c->refs))
		return;
	gb_alpc_inbox_put(c->server_inbox);
	gb_alpc_inbox_put(c->client_inbox);
	if (c->server_view_file)
		fput(c->server_view_file);
	gb_alpc_attached_handles_put(c->server_handles, &c->server_handle_cnt);
	if (c->static_token)
		gb_ob_dereference(c->static_token);
	if (c->client_proc)
		gb_ps_dereference(c->client_proc);
	if (c->server_proc)
		gb_ps_dereference(c->server_proc);
	kfree(c->connect_reply);
	kfree(c);
}

static void gb_alpc_msg_free(struct gb_alpc_msg *m)
{
	if (!m)
		return;
	gb_alpc_conn_put(m->conn);
	if (m->sender_proc)
		gb_ps_dereference(m->sender_proc);
	if (m->sender_thread)
		gb_ps_dereference(m->sender_thread);
	if (m->sender_token)
		gb_ob_dereference(m->sender_token);
	if (m->view_file)
		fput(m->view_file);
	gb_alpc_attached_handles_put(m->handles, &m->handle_cnt);
	kfree(m->data);
	kfree(m);
}

static void gb_alpc_sender_put(struct gb_alpc_sender *sender)
{
	if (sender->process)
		gb_ps_dereference(sender->process);
	if (sender->thread)
		gb_ps_dereference(sender->thread);
	if (sender->token)
		gb_ob_dereference(sender->token);
}

static void gb_alpc_awaiting_put(struct gb_alpc_awaiting *aw)
{
	gb_alpc_sender_put(&aw->sender);
	gb_alpc_conn_put(aw->conn);
	gb_alpc_inbox_put(aw->reply_inbox);
	kfree(aw);
}

/* The listener and its own server communication port share an inbox.
 * A sibling communication port in that inbox belongs to another client.
 */
static bool gb_alpc_receiver_matches(const struct gb_alpc_port *port,
				      const struct gb_alpc_awaiting *aw)
{
	return port->inbox && port->inbox == aw->request_inbox &&
	       (!port->conn || port->conn == aw->conn);
}

static void gb_alpc_cancel_request(struct gb_alpc_inbox *dst, u32 id);

/* The port context that comes with an answer: a client sees its own handle. */
static u64 gb_alpc_answer_context(const struct gb_alpc_awaiting *aw)
{
	if (!aw->conn)
		return 0;
	return aw->request_inbox == aw->conn->server_inbox ?
	       READ_ONCE(aw->conn->client_port_handle) : READ_ONCE(aw->conn->port_context);
}

static u32 gb_alpc_alloc_msg_id(void)
{
	u32 id;

	do {
		id = (u32)atomic_inc_return(&gb_alpc_next_msg_id);
	} while (id == 0);
	return id;
}

/* Every new message gets the next number; the one in the sender's header does not count. */
static u32 gb_alpc_alloc_callback_id(void)
{
	u32 id;

	do {
		id = (u32)atomic_inc_return(&gb_alpc_next_callback_id);
	} while (id == 0);
	return id;
}

static void gb_alpc_conn_init_client_sec(struct gb_alpc_conn *conn, u32 level,
					 bool allow_imp, bool dynamic_tracking)
{
	conn->client_impersonation_level = level;
	conn->allow_impersonation = allow_imp;
	conn->dynamic_tracking = dynamic_tracking;
	if (!dynamic_tracking) {
		PETHREAD thr = gb_ps_current_thread();
		PEPROCESS prc = gb_ps_current_process();
		u32 imp_lvl = GB_SEC_IMPERSONATION;
		PVOID stok = NULL;

		if (thr)
			stok = gb_se_reference_impersonation_token(thr, NULL, NULL, &imp_lvl);
		if (stok) {
			conn->static_token = stok;
			conn->static_level = imp_lvl;
			conn->static_bad_imp = imp_lvl < GB_SEC_IMPERSONATION;
		} else if (prc) {
			conn->static_token = gb_se_reference_primary_token(prc);
			conn->static_level = GB_SEC_IMPERSONATION;
		}
	}
}

static void gb_alpc_capture_sender_ex(struct gb_alpc_msg *m, bool use_static)
{
	PEPROCESS proc = gb_ps_current_process();
	PETHREAD thrd = gb_ps_current_thread();

	m->sender_pid = proc ? (u32)(uintptr_t)gb_ps_process_id(proc) :
			       (u32)(uintptr_t)gb_ps_encode_cid(task_tgid_vnr(current));
	m->sender_tid = thrd ? (u32)(uintptr_t)gb_ps_thread_id(thrd) :
			       (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
	if (proc && gb_ps_reference(proc))
		m->sender_proc = proc;
	if (thrd && gb_ps_reference(thrd))
		m->sender_thread = thrd;
	m->sender_level = GB_SEC_IMPERSONATION;
	m->sender_bad_imp = false;
	if (use_static && m->conn && !m->conn->dynamic_tracking && m->conn->static_token) {
		gb_ob_reference(m->conn->static_token);
		m->sender_token = m->conn->static_token;
		m->sender_level = m->conn->static_level;
		m->sender_bad_imp = m->conn->static_bad_imp;
		return;
	}
	if (thrd) {
		u32 imp_lvl = GB_SEC_IMPERSONATION;

		m->sender_token = gb_se_reference_impersonation_token(thrd, NULL, NULL,
								     &imp_lvl);
		if (m->sender_token) {
			m->sender_level = imp_lvl;
			m->sender_bad_imp = imp_lvl < GB_SEC_IMPERSONATION;
		}
	}
	if (!m->sender_token && proc)
		m->sender_token = gb_se_reference_primary_token(proc);
}

static void gb_alpc_capture_sender(struct gb_alpc_msg *m)
{
	gb_alpc_capture_sender_ex(m, false);
}

/*
 * What a port counts, measured on Windows 11 x64: every message that is queued for it, and the
 * answer to a waiting call. The server's end counts what its client sends, the listener only
 * connection requests. AlpcBasicInformation tells the number and each message carries its own.
 *
 * rpcrt4 disconnects a port, asks for the number, handles that many completions and frees the
 * memory they point to. One packet more than the number says runs into freed memory. So the number
 * is final when the disconnect returns, whatever the other end is doing at that moment.
 */
static atomic_t *gb_alpc_counter(struct gb_alpc_inbox *in, struct gb_alpc_conn *c, u16 type)
{
	if (!c || (type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST)
		return &in->numbered;
	return in == c->server_inbox ? &c->to_server : &c->to_client;
}

/* Under the inbox's lock: whether the end of the connection that would get the message is gone. */
static bool gb_alpc_end_is_over(const struct gb_alpc_inbox *in, const struct gb_alpc_conn *c, u16 type)
{
	if (!c || (type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST)
		return false;
	return in == c->server_inbox ? c->server_over : c->client_over;
}

/* The last step of a disconnect */
static void gb_alpc_end_counting(struct gb_alpc_port *port)
{
	unsigned long flags;

	spin_lock_irqsave(&port->inbox->lock, flags);
	if (port->kind == GB_ALPC_SERVER_COMM)
		port->conn->server_over = true;
	else
		port->conn->client_over = true;
	spin_unlock_irqrestore(&port->inbox->lock, flags);
}

static void gb_alpc_inbox_push(struct gb_alpc_inbox *in, struct gb_alpc_msg *m)
{
	const u16 type = m->msg_type & GB_LPC_TYPE_MASK;
	PEPROCESS sender = NULL;
	PVOID iocp_ref = NULL;
	u64 iocp_key = 0;
	bool fire_cb = false;
	unsigned long flags;

	if (!in) {
		gb_alpc_msg_free(m);
		return;
	}
	spin_lock_irqsave(&in->lock, flags);
	if (in->closed || gb_alpc_end_is_over(in, m->conn, type) ||
	    (m->conn && READ_ONCE(m->conn->disconnected) &&
	     type != GB_LPC_PORT_CLOSED && type != GB_LPC_CANCELED)) {
		spin_unlock_irqrestore(&in->lock, flags);
		gb_alpc_msg_free(m);
		return;
	}
	if (!m->sequence)
		m->sequence = (u32)atomic_inc_return(gb_alpc_counter(in, m->conn, type));
	list_add_tail(&m->node, &in->msgs);
	gb_alpc_inbox_signal_locked(in);
	if (in->iocp_obj) {
		iocp_ref = in->iocp_obj;
		gb_ob_reference(iocp_ref);
		iocp_key = in->iocp_key;
	}
	if (in->cb_obj) {
		in->cb_pending++;
		fire_cb = true;
		sender = gb_ps_current_process();
		if (sender && gb_ps_reference(sender))
			swap(in->cb_proc, sender);
		else
			sender = NULL;
	}
	wake_up_interruptible(&in->wq);
	spin_unlock_irqrestore(&in->lock, flags);

	if (iocp_ref) {
		gb_iocp_post(iocp_ref, iocp_key, 0, STATUS_SUCCESS, 0);
		gb_ob_dereference(iocp_ref);
	}
	if (sender)
		gb_ps_dereference(sender); /* the one before */
	if (fire_cb)
		gb_alpc_schedule_cb(in);
}

/* ---- Port name normalization ---- */

static bool gb_alpc_read_ustr_key(bool from_kernel, u64 ustr_ptr, char *out_key, size_t cap)
{
	UNICODE_STRING us;
	WCHAR *wbuf;
	size_t nchars, i, pos = 0;

	out_key[0] = '\0';
	if (!ustr_ptr)
		return false;
	if (gb_alpc_copy_in(from_kernel, &us, ustr_ptr, sizeof(us)))
		return false;
	if (us.Length == 0 || !us.Buffer)
		return false;
	nchars = us.Length / sizeof(WCHAR);
	if (nchars > 512)
		nchars = 512;
	wbuf = kmalloc_array(nchars, sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return false;
	if (gb_alpc_copy_in(from_kernel, wbuf, (u64)(uintptr_t)us.Buffer, nchars * sizeof(WCHAR))) {
		kfree(wbuf);
		return false;
	}
	/* Strip leading backslashes/slashes. */
	i = 0;
	while (i < nchars && (wbuf[i] == '\\' || wbuf[i] == '/'))
		i++;
	for (; i < nchars && pos + 1 < cap; i++) {
		WCHAR c = wbuf[i];

		if (c == '/')
			c = '\\';
		if (c < 128)
			out_key[pos++] = (char)c;
	}
	out_key[pos] = '\0';
	kfree(wbuf);
	return pos > 0;
}

static bool gb_alpc_append_wstr_norm(const WCHAR *wbuf, size_t nchars,
				     char *out_key, size_t cap, size_t *io_pos)
{
	size_t i = 0, pos = *io_pos;

	while (i < nchars && (wbuf[i] == '\\' || wbuf[i] == '/'))
		i++;
	for (; i < nchars && pos + 1 < cap; i++) {
		WCHAR c = wbuf[i];

		if (c == '/')
			c = '\\';
		if (c < 128)
			out_key[pos++] = (char)c;
	}
	while (pos > 0 && out_key[pos - 1] == '\\')
		pos--;
	out_key[pos] = '\0';
	*io_pos = pos;
	return pos > 0;
}

static bool gb_alpc_read_oa_key(bool from_kernel, u64 oa_ptr, char *out_key, size_t cap, ULONG *out_attrs)
{
	OBJECT_ATTRIBUTES oa;
	UNICODE_STRING us;
	WCHAR *wbuf = NULL;
	size_t nchars, pos = 0;
	bool is_abs = false;

	out_key[0] = '\0';
	if (out_attrs)
		*out_attrs = 0;
	if (!oa_ptr || cap < 2)
		return false;
	if (gb_alpc_copy_in(from_kernel, &oa, oa_ptr, sizeof(oa)))
		return false;
	if (out_attrs)
		*out_attrs = oa.Attributes &
			     (gb_alpc_is_kptr(from_kernel, oa_ptr) ?
			      (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE) : GB_OBJ_INHERIT);
	if (!oa.ObjectName)
		return false;
	if (gb_alpc_copy_in(from_kernel, &us, (u64)(uintptr_t)oa.ObjectName, sizeof(us)))
		return false;
	if (!us.Buffer || us.Length < 2)
		return false;
	nchars = us.Length / sizeof(WCHAR);
	if (nchars > 255)
		nchars = 255;
	wbuf = kmalloc_array(nchars, sizeof(WCHAR), GFP_KERNEL);
	if (!wbuf)
		return false;
	if (gb_alpc_copy_in(from_kernel, wbuf, (u64)(uintptr_t)us.Buffer, nchars * sizeof(WCHAR))) {
		kfree(wbuf);
		return false;
	}
	is_abs = (wbuf[0] == '\\' || wbuf[0] == '/');

	if (!is_abs && oa.RootDirectory) {
		PVOID dir_obj = NULL;

		if ((from_kernel || !gb_ob_is_kernel_handle(oa.RootDirectory)) &&
		    NT_SUCCESS(gb_ob_reference_by_handle(oa.RootDirectory, NULL,
							 &dir_obj, NULL))) {
			WCHAR *dir_wbuf = kmalloc_array(256, sizeof(WCHAR), GFP_KERNEL);

			if (dir_wbuf) {
				UNICODE_STRING dir_us;

				memset(&dir_us, 0, sizeof(dir_us));
				if (NT_SUCCESS(gb_ob_query_name(dir_obj, &dir_us, dir_wbuf, 256)) &&
				    dir_us.Length >= sizeof(WCHAR)) {
					gb_alpc_append_wstr_norm(dir_wbuf,
								 dir_us.Length / sizeof(WCHAR),
								 out_key, cap, &pos);
					if (pos > 0 && pos + 1 < cap) {
						out_key[pos++] = '\\';
						out_key[pos] = '\0';
					}
				}
				kfree(dir_wbuf);
			}
			gb_ob_dereference(dir_obj);
		}
	}

	gb_alpc_append_wstr_norm(wbuf, nchars, out_key, cap, &pos);
	kfree(wbuf);
	return pos > 0;
}

/* The name in the namespace. The caller frees it. */
static NTSTATUS gb_alpc_port_path(const char *key, UNICODE_STRING *path)
{
	const size_t chars = strlen(key) + 1;
	size_t i;

	path->Buffer = kmalloc_array(chars, sizeof(WCHAR), GFP_KERNEL);
	if (!path->Buffer)
		return STATUS_NO_MEMORY;
	path->Buffer[0] = '\\';
	for (i = 1; i < chars; i++)
		path->Buffer[i] = (unsigned char)key[i - 1];
	path->Length = path->MaximumLength = (USHORT)(chars * sizeof(WCHAR));
	return STATUS_SUCCESS;
}

/*
 * Finds a connection port as an app from a package does, too: its "RPC Control" is a directory of its
 * own, and what is missing there comes from the directory in its shadow. The caller owns the reference
 * and drops it without gb_alpc_lock.
 */
static NTSTATUS gb_alpc_open_port(const char *key, struct gb_alpc_port **out)
{
	UNICODE_STRING path;
	PVOID port = NULL;
	NTSTATUS st = gb_alpc_port_path(key, &path);

	*out = NULL;
	if (!NT_SUCCESS(st))
		return st;
	st = gb_ob_reference_by_name(&path, GB_OBJ_CASE_INSENSITIVE, gb_alpc_port_type, &port);
	kfree(path.Buffer);
	if (NT_SUCCESS(st))
		*out = port;
	return st;
}

/* ---- Message headers of 32-bit callers ---- */

/* 32-bit rpcrt4 builds x64 headers and says so. Other 32-bit callers, such as
 * CoreMessaging, pass the header their own ntdll declares.
 */
struct gb_port_message32_u {
	u16 data_length;
	u16 total_length;
	u16 type;
	u16 data_info_offset;
	u32 unique_process;
	u32 unique_thread;
	u32 message_id;
	u32 callback_id;
};
static_assert(sizeof(struct gb_port_message32_u) == GB_PORT_MESSAGE32_LEN);

static u32 gb_alpc_header_len(u32 msg_flags)
{
	return (msg_flags & (GB_ALPC_MSGFLG_WOW64_CALL | GB_ALPC_MSGFLG_MESSAGE64)) ==
	       GB_ALPC_MSGFLG_WOW64_CALL ? GB_PORT_MESSAGE32_LEN : GB_PORT_MESSAGE_LEN;
}

/* Nonzero on a fault, like the copy helpers. */
static int gb_alpc_header_in(bool from_kernel, u32 hdr_len, struct gb_port_message_u *pm, u64 ptr)
{
	struct gb_port_message32_u n;

	if (hdr_len == GB_PORT_MESSAGE_LEN)
		return gb_alpc_copy_in(from_kernel, pm, ptr, sizeof(*pm)) ? 1 : 0;
	if (gb_alpc_copy_in(from_kernel, &n, ptr, sizeof(n)))
		return 1;
	*pm = (struct gb_port_message_u){
		.data_length = n.data_length, .total_length = n.total_length, .type = n.type,
		.data_info_offset = n.data_info_offset, .unique_process = n.unique_process,
		.unique_thread = n.unique_thread, .message_id = n.message_id,
		.callback_id = n.callback_id,
	};
	return 0;
}

/* A received message that comes back to a service without a layout flag: its type tells the layout. */
static int gb_alpc_received_header_in(bool from_kernel, struct gb_port_message_u *pm, u64 ptr)
{
	u16 type;

	if (gb_alpc_copy_in(from_kernel, &type, ptr + offsetof(struct gb_port_message_u, type), sizeof(type)))
		return 1;
	return gb_alpc_header_in(from_kernel, type & GB_LPC_WOW64_MESSAGE ? GB_PORT_MESSAGE32_LEN :
				 GB_PORT_MESSAGE_LEN, pm, ptr);
}

static int gb_alpc_header_out(bool from_kernel, u32 hdr_len, u64 ptr,
			      const struct gb_port_message_u *pm)
{
	struct gb_port_message32_u n = {
		.data_length = pm->data_length, .total_length = pm->total_length, .type = pm->type,
		.data_info_offset = pm->data_info_offset, .unique_process = (u32)pm->unique_process,
		.unique_thread = (u32)pm->unique_thread, .message_id = pm->message_id,
		.callback_id = pm->callback_id,
	};

	if (hdr_len == GB_PORT_MESSAGE_LEN)
		return gb_alpc_copy_out(from_kernel, ptr, pm, sizeof(*pm)) ? 1 : 0;
	return gb_alpc_copy_out(from_kernel, ptr, &n, sizeof(n)) ? 1 : 0;
}

/* ---- Attribute offset layout (matches ntdll!AlpcGetHeaderSize) ---- */

static const struct {
	u32 flag;
	u32 size;
	u32 size32;
} gb_alpc_attr_layout[] = {
	{ GB_ALPC_ATTR_SECURITY,       0x18U, 0x0CU },
	{ GB_ALPC_ATTR_VIEW,           0x20U, 0x10U },
	{ GB_ALPC_ATTR_CONTEXT,        0x20U, 0x14U },
	{ GB_ALPC_ATTR_HANDLE,         0x18U, 0x10U },
	{ GB_ALPC_ATTR_TOKEN,          0x18U, 0x18U },
	{ GB_ALPC_ATTR_DIRECT,         0x08U, 0x04U },
	{ GB_ALPC_ATTR_WORK_ON_BEHALF, 0x08U, 0x08U },
};

/* wow64.dll converts the message of a 32-bit caller but hands its attribute
 * buffer over as it is, marked by ALPC_MSGFLG_WOW64_CALL. Fields keep their
 * order; pointer-sized ones are 32 bits wide.
 */
union gb_alpc_attr32 {
	struct { u32 flags, qos_ptr, context_handle; } security;
	struct { u32 flags, section_handle, view_base, view_size; } view;
	struct { u32 port_context, message_context, sequence, message_id, callback_id; } context;
	struct gb_alpc_handle_attr32_u handle;
	struct { u32 event_handle; } direct;
	u8 largest[0x20];
};
static_assert(sizeof_field(union gb_alpc_attr32, security) == 0x0C);
static_assert(sizeof_field(union gb_alpc_attr32, view) == 0x10);
static_assert(sizeof_field(union gb_alpc_attr32, context) == 0x14);
static_assert(sizeof_field(union gb_alpc_attr32, direct) == 0x04);

static u32 gb_alpc_attr_size(bool wow, u32 flag)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(gb_alpc_attr_layout); i++)
		if (gb_alpc_attr_layout[i].flag == flag)
			return wow ? gb_alpc_attr_layout[i].size32 : gb_alpc_attr_layout[i].size;
	return 0;
}

/* Reads one attribute into its x64 structure. Nonzero on a fault. */
static int gb_alpc_attr_in(bool from_kernel, bool wow, u32 flag, void *native, u64 ptr)
{
	union gb_alpc_attr32 n = { };

	if (!wow)
		return gb_alpc_copy_in(from_kernel, native, ptr, gb_alpc_attr_size(false, flag)) ? 1 : 0;
	if (gb_alpc_copy_in(from_kernel, &n, ptr, gb_alpc_attr_size(true, flag)))
		return 1;
	switch (flag) {
	case GB_ALPC_ATTR_SECURITY: /* a handle: -2 asks for an inline context */
		*(struct gb_alpc_sec_attr_u *)native = (struct gb_alpc_sec_attr_u){
			.flags = n.security.flags, .qos_ptr = n.security.qos_ptr,
			.context_handle = (u64)(s64)(s32)n.security.context_handle,
		};
		return 0;
	case GB_ALPC_ATTR_VIEW:
		*(struct gb_alpc_view_attr_u *)native = (struct gb_alpc_view_attr_u){
			.flags = n.view.flags, .section_handle = n.view.section_handle,
			.view_base = n.view.view_base, .view_size = n.view.view_size,
		};
		return 0;
	case GB_ALPC_ATTR_CONTEXT:
		*(struct gb_alpc_ctx_attr_u *)native = (struct gb_alpc_ctx_attr_u){
			.port_context = n.context.port_context,
			.message_context = n.context.message_context,
			.sequence = n.context.sequence, .message_id = n.context.message_id,
			.callback_id = n.context.callback_id,
		};
		return 0;
	case GB_ALPC_ATTR_HANDLE:
		*(struct gb_alpc_handle_attr_u *)native = (struct gb_alpc_handle_attr_u){
			.flags = n.handle.flags, .handle = n.handle.handle,
			.object_type = n.handle.object_type,
			.desired_access = n.handle.desired_access,
		};
		return 0;
	default:
		return 1;
	}
}

/* Writes one attribute from its x64 structure. Nonzero on a fault. */
static int gb_alpc_attr_out(bool from_kernel, bool wow, u32 flag, u64 ptr, const void *native)
{
	union gb_alpc_attr32 n = { };

	if (wow) {
		switch (flag) {
		case GB_ALPC_ATTR_VIEW: {
			const struct gb_alpc_view_attr_u *v = native;

			n.view.flags = v->flags;
			n.view.section_handle = (u32)v->section_handle;
			n.view.view_base = (u32)v->view_base;
			n.view.view_size = (u32)v->view_size;
			native = &n;
			break;
		}
		case GB_ALPC_ATTR_CONTEXT: {
			const struct gb_alpc_ctx_attr_u *c = native;

			n.context.port_context = (u32)c->port_context;
			n.context.message_context = (u32)c->message_context;
			n.context.sequence = c->sequence;
			native = &n;
			break;
		}
		case GB_ALPC_ATTR_HANDLE: {
			const struct gb_alpc_handle_attr_u *h = native;

			n.handle.flags = h->flags;
			n.handle.handle = (u32)h->handle;
			n.handle.object_type = h->object_type;
			n.handle.desired_access = h->desired_access;
			native = &n;
			break;
		}
		default: /* TOKEN has one layout */
			break;
		}
	}
	if (flag == GB_ALPC_ATTR_CONTEXT) /* the rest of it stays as it was */
		return gb_alpc_copy_out(from_kernel, ptr, native,
					wow ? offsetof(union gb_alpc_attr32, context.message_id) :
					      offsetofend(struct gb_alpc_ctx_attr_u, callback_id)) ? 1 : 0;
	return gb_alpc_copy_out(from_kernel, ptr, native, gb_alpc_attr_size(wow, flag)) ? 1 : 0;
}

static bool gb_alpc_attr_offset(bool wow, u32 allocated, u32 flag, u32 *out_off)
{
	u32 off = sizeof(struct gb_alpc_attr_hdr_u);
	size_t i;

	if (!(allocated & flag))
		return false;
	for (i = 0; i < ARRAY_SIZE(gb_alpc_attr_layout); i++) {
		if (gb_alpc_attr_layout[i].flag == flag) {
			*out_off = off;
			return true;
		}
		if (allocated & gb_alpc_attr_layout[i].flag)
			off += wow ? gb_alpc_attr_layout[i].size32 : gb_alpc_attr_layout[i].size;
	}
	return false;
}

/* ---- Requests that end without an answer ---- */

static void gb_alpc_push_canceled(struct gb_alpc_conn *c, struct gb_alpc_inbox *in, u32 msg_id,
				  u32 callback_id, u64 port_context, u64 message_context)
{
	struct gb_alpc_msg *m = kzalloc(sizeof(*m), GFP_KERNEL);

	if (!m)
		return;
	if (c) {
		m->conn = c;
		m->conn_id = c->id;
		gb_alpc_conn_get(c);
	}
	m->msg_id = msg_id;
	m->callback_id = callback_id;
	m->msg_type = GB_LPC_CANCELED;
	m->port_context = port_context;
	m->message_context = message_context;
	gb_alpc_inbox_push(in, m);
}

/* Takes a request out of the queue. Its number is counted and its completion packet is on the way,
 * so with `keep` a "canceled" message takes its place.
 */
static void gb_alpc_cancel_queued(struct gb_alpc_inbox *in, u32 id, bool keep)
{
	struct gb_alpc_msg *note = keep ? kzalloc(sizeof(*note), GFP_KERNEL) : NULL;
	struct gb_alpc_msg *m, *found = NULL;
	unsigned long flags;

	spin_lock_irqsave(&in->lock, flags);
	list_for_each_entry(m, &in->msgs, node) {
		if (m->msg_id != id || (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_CANCELED)
			continue;
		found = m;
		if (!note) {
			list_del_init(&m->node);
			break;
		}
		note->msg_id = id;
		note->callback_id = m->callback_id;
		note->msg_type = GB_LPC_CANCELED;
		note->sequence = m->sequence;
		note->port_context = m->port_context;
		note->no_context = (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST;
		note->conn = m->conn;
		note->conn_id = m->conn_id;
		m->conn = NULL; /* reference moved */
		list_replace_init(&m->node, &note->node);
		note = NULL;
		break;
	}
	spin_unlock_irqrestore(&in->lock, flags);
	kfree(note);
	gb_alpc_msg_free(found);
}

/* Ends a request; gb_alpc_finish_cancels does the rest. Under gb_alpc_lock. With `remember`, a
 * receiver that has the message may still look at its sender, but its answer is refused.
 */
static void gb_alpc_cancel_locked(struct gb_alpc_awaiting *aw, struct list_head *ended, bool remember)
{
	struct gb_alpc_sync_waiter *sw;
	struct gb_alpc_awaiting *left;

	list_move_tail(&aw->node, ended);
	list_for_each_entry(sw, &gb_alpc_sync_waiters, node) {
		if (sw->msg_id != aw->msg_id || sw->done)
			continue;
		sw->err = GB_STATUS_MESSAGE_LOST;
		aw->waited = true;
		WRITE_ONCE(sw->done, true);
		wake_up(&sw->wq);
		break;
	}
	if (!remember || !aw->sender.delivered)
		return;
	left = kzalloc(sizeof(*left), GFP_KERNEL);
	if (!left)
		return;
	left->canceled = true;
	left->msg_id = aw->msg_id;
	left->request_inbox = aw->request_inbox;
	left->conn_id = aw->conn_id;
	left->conn = aw->conn;
	gb_alpc_conn_get(left->conn);
	left->sender = aw->sender;
	memset(&aw->sender, 0, sizeof(aw->sender));
	list_add_tail(&left->node, &gb_alpc_awaiting_list);
}

/* Tells both sides about ended requests, without gb_alpc_lock. `keep`: see gb_alpc_cancel_queued. */
static void gb_alpc_finish_cancels(struct list_head *ended, bool keep)
{
	struct gb_alpc_awaiting *aw, *next;

	list_for_each_entry_safe(aw, next, ended, node) {
		list_del(&aw->node);
		if (!aw->canceled) {
			gb_alpc_cancel_queued(aw->request_inbox, aw->msg_id, keep);
			if (!aw->waited && aw->reply_inbox)
				gb_alpc_push_canceled(aw->conn, aw->reply_inbox, aw->msg_id,
						      aw->callback_id, gb_alpc_answer_context(aw),
						      aw->message_context);
		}
		gb_alpc_awaiting_put(aw);
	}
	gb_alpc_reap_views();
}

/* ---- Disconnect & Object Manager Close/Delete ---- */

static void gb_alpc_fail_conn_locked(struct gb_alpc_conn *c, struct list_head *failed)
{
	struct gb_alpc_pending_conn *pc, *pctmp;
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	c->disconnected = true;
	if (c->connect_state == 0) {
		if (!c->refuse_reason) {
			c->refuse_reason = GB_ALPC_GAVE_UP;
			c->refuse_pid = task_tgid_vnr(current);
		}
		c->connect_state = -1;
		wake_up_interruptible_all(&c->connect_wq);
	}
	spin_unlock_irqrestore(&c->lock, flags);

	list_for_each_entry_safe(pc, pctmp, &gb_alpc_pending_conns, node) {
		if (pc->conn == c)
			list_move_tail(&pc->node, failed);
	}
}

/* A refused client gets a completion packet without a message, any other failure a "canceled" one. */
static void gb_alpc_notify_async_connect_failed(struct gb_alpc_conn *c)
{
	struct gb_alpc_inbox *in;
	PVOID iocp_ref = NULL;
	u64 iocp_key = 0;
	unsigned long flags;

	if (!c || !READ_ONCE(c->async_connect) || !c->client_inbox)
		return;
	in = c->client_inbox;
	if (READ_ONCE(c->refuse_reason) == GB_ALPC_GAVE_UP) {
		gb_alpc_push_canceled(c, in, c->connect_msg_id, 0, READ_ONCE(c->client_port_handle),
				      c->connect_msg_ctx);
		return;
	}
	spin_lock_irqsave(&in->lock, flags);
	if (c->client_over || c->refusal_counted) {
		spin_unlock_irqrestore(&in->lock, flags);
		return;
	}
	c->refusal_counted = true; /* a completion port that comes later gets the packet then */
	atomic_inc(&c->to_client);
	if (in->iocp_obj) {
		iocp_ref = in->iocp_obj;
		gb_ob_reference(iocp_ref);
		iocp_key = in->iocp_key;
	}
	gb_alpc_inbox_signal_locked(in);
	wake_up_interruptible_all(&in->wq);
	spin_unlock_irqrestore(&in->lock, flags);
	if (iocp_ref) {
		gb_iocp_post(iocp_ref, iocp_key, 0, STATUS_SUCCESS, 0);
		gb_ob_dereference(iocp_ref);
	}
}

/* Dropping a token may release other objects. Do that outside gb_alpc_lock. */
static void gb_alpc_release_failed_connects(struct list_head *failed)
{
	struct gb_alpc_pending_conn *pc, *tmp;

	list_for_each_entry_safe(pc, tmp, failed, node) {
		list_del(&pc->node);
		if (!pc->sender.delivered)
			gb_alpc_cancel_request(pc->conn->server_inbox, pc->msg_id);
		gb_alpc_notify_async_connect_failed(pc->conn);
		gb_alpc_sender_put(&pc->sender);
		gb_alpc_conn_put(pc->conn);
		kfree(pc);
	}
	gb_alpc_reap_views();
}

static void gb_alpc_abort_connect(struct gb_alpc_conn *c)
{
	LIST_HEAD(failed);

	mutex_lock(&gb_alpc_lock);
	gb_alpc_fail_conn_locked(c, &failed);
	mutex_unlock(&gb_alpc_lock);
	gb_alpc_release_failed_connects(&failed);
}

static void gb_alpc_sec_ctx_free(struct gb_alpc_sec_ctx *ctx)
{
	if (!ctx)
		return;
	if (ctx->token)
		gb_ob_dereference(ctx->token);
	kfree(ctx);
}

/*
 * Disconnects a port, or ends it when its last handle is closed (`last`). As on Windows 11:
 *   - Nobody is told about a disconnect. The server gets "port closed" when the client closes,
 *     unless its own end is gone by then.
 *   - Whoever sent a request cancels it by disconnecting, whoever received it only by closing.
 *   - The sender of a canceled request gets a "canceled" message, a waiting call ends instead.
 * Returns whether the port was connected until now.
 */
static bool gb_alpc_disconnect_port_obj(struct gb_alpc_port *port, bool last)
{
	struct gb_alpc_conn *c = port->conn;
	struct gb_alpc_msg *closed_msg = NULL;
	struct gb_error_listener *listener, *removed = NULL;
	struct gb_alpc_awaiting *aw, *next;
	struct gb_alpc_sec_ctx *sctx, *sctx_tmp;
	struct gb_alpc_delivered_msg *dm, *dm_tmp;
	bool first, ending, tell_server = false;
	LIST_HEAD(failed);
	LIST_HEAD(sent);
	LIST_HEAD(received);
	LIST_HEAD(dead_ctxs);
	LIST_HEAD(dead_dms);

	mutex_lock(&gb_alpc_lock);
	first = !port->closing;
	ending = last && !port->ended;
	port->closing = true;
	port->ended |= last;
	if (port->kind == GB_ALPC_CONNECTION) {
		list_for_each_entry(listener, &gb_error_listeners, node) {
			if (listener->port == port) {
				list_del(&listener->node);
				removed = listener;
				break;
			}
		}
		if (port->registered) {
			list_del_init(&port->reg_node);
			port->registered = false;
		}
		if (!strcasecmp(port->name_key, "SeLsaCommandPort") && gb_alpc_srm_lsa_conn) {
			gb_alpc_conn_put(gb_alpc_srm_lsa_conn);
			gb_alpc_srm_lsa_conn = NULL;
		}
		if (port->inbox) {
			unsigned long flags;

			spin_lock_irqsave(&port->inbox->lock, flags);
			port->inbox->closed = true;
			gb_alpc_inbox_signal_locked(port->inbox);
			wake_up_interruptible_all(&port->inbox->wq);
			spin_unlock_irqrestore(&port->inbox->lock, flags);
		}
		/* Fail any pending connection requests targeting this connection port's inbox. */
		{
			struct gb_alpc_pending_conn *pc, *tmp;

			list_for_each_entry_safe(pc, tmp, &gb_alpc_pending_conns, node) {
				if (pc->conn->server_inbox == port->inbox)
					gb_alpc_fail_conn_locked(pc->conn, &failed);
			}
		}
	} else if (c) {
		if (first) {
			if (port->kind == GB_ALPC_SERVER_COMM)
				c->server_gone = true;
			gb_alpc_fail_conn_locked(c, &failed);
			if (port->kind == GB_ALPC_SERVER_COMM && c->client_inbox)
				wake_up_interruptible_all(&c->client_inbox->wq);
		}
		tell_server = ending && port->kind == GB_ALPC_CLIENT_COMM && c->established &&
			      !c->server_gone && !c->is_kernel_srm && !c->is_kernel_power &&
			      !c->is_kernel_pdc;
	}
	list_for_each_entry_safe(aw, next, &gb_alpc_awaiting_list, node) {
		bool receiver = port->inbox && aw->request_inbox == port->inbox;

		if (port->kind == GB_ALPC_CONNECTION ? !receiver : !c || aw->conn != c)
			continue;
		if (aw->canceled) {
			if (receiver && ending)
				list_move_tail(&aw->node, &received);
		} else if (receiver ? ending : first) {
			gb_alpc_cancel_locked(aw, receiver ? &received : &sent, !receiver);
		}
	}
	list_for_each_entry_safe(sctx, sctx_tmp, &gb_alpc_sec_ctxs, node) {
		if (sctx->port == port)
			list_move_tail(&sctx->node, &dead_ctxs);
	}
	list_for_each_entry_safe(dm, dm_tmp, &gb_alpc_delivered_msgs, node) {
		if (dm->port == port)
			list_move_tail(&dm->node, &dead_dms);
		else if (c && dm->is_datagram && dm->conn_id == c->id)
			dm->canceled = true;
	}
	mutex_unlock(&gb_alpc_lock);

	list_for_each_entry_safe(sctx, sctx_tmp, &dead_ctxs, node) {
		list_del(&sctx->node);
		gb_alpc_sec_ctx_free(sctx);
	}
	list_for_each_entry_safe(dm, dm_tmp, &dead_dms, node) {
		list_del(&dm->node);
		kfree(dm);
	}

	if (last)
		gb_alpc_drain(port, NULL, 0);
	gb_alpc_release_failed_connects(&failed);
	gb_alpc_finish_cancels(&sent, true);
	gb_alpc_finish_cancels(&received, false);
	if (removed) {
		gb_ob_dereference(removed->port);
		kfree(removed);
	}
	if (tell_server) {
		closed_msg = kzalloc(sizeof(*closed_msg), GFP_KERNEL);
		if (closed_msg) {
			closed_msg->conn_id = c->id;
			closed_msg->conn = c;
			gb_alpc_conn_get(c);
			closed_msg->msg_id = gb_alpc_alloc_msg_id();
			closed_msg->callback_id = gb_alpc_alloc_callback_id();
			closed_msg->msg_type = GB_LPC_PORT_CLOSED;
			closed_msg->port_context = READ_ONCE(c->port_context);
			if (c->client_proc) {
				u64 start = READ_ONCE(*(u64 *)gb_ps_field(c->client_proc,
							gb_ps_layout.eprocess_create_time));

				closed_msg->data = kmemdup(&start, sizeof(start), GFP_KERNEL);
				closed_msg->data_len = closed_msg->data ? sizeof(start) : 0;
			}
			gb_alpc_inbox_push(c->server_inbox, closed_msg);
		}
	}
	if (port->inbox && c) {
		if (first)
			gb_alpc_end_counting(port);
		wake_up_interruptible_all(&port->inbox->wq);
	}
	return first;
}

static void gb_alpc_port_close(PEPROCESS proc, PVOID obj, ULONG handle_count)
{
	struct gb_alpc_port *port = obj;

	if (handle_count <= 1 ||
	    (port->kind == GB_ALPC_CONNECTION && port->owner_proc &&
	     proc == port->owner_proc && port->owner_proc != gb_ps_system_process() &&
	     !gb_ob_find_handle_for_object(port->owner_proc, obj,
					   gb_alpc_port_type, 0, 0, NULL)))
		gb_alpc_disconnect_port_obj(port, true);
}

static void gb_alpc_port_delete(PVOID obj)
{
	struct gb_alpc_port *port = obj;

	gb_alpc_disconnect_port_obj(port, true);
	gb_alpc_conn_put(port->conn);
	port->conn = NULL;
	gb_alpc_port_detach_inbox(port);
	if (port->owner_proc) {
		gb_ps_dereference(port->owner_proc);
		port->owner_proc = NULL;
	}
}

static const struct gb_ob_native_procs gb_alpc_port_procs = {
	.close_proc  = gb_alpc_port_close,
	.delete_proc = gb_alpc_port_delete,
};

/* ---- Kernel SRM connect-back worker (\SeLsaCommandPort) ---- */

static inline struct workqueue_struct *gb_alpc_dfl_wq(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	return system_dfl_wq;
#else
	return system_unbound_wq;
#endif
}

static void gb_alpc_srm_connect_fn(struct work_struct *work)
{
	struct gb_alpc_port *lsa_port;
	struct gb_alpc_inbox *srv_inbox = NULL;
	struct gb_alpc_inbox *cli_inbox = NULL;
	struct gb_alpc_conn *conn = NULL;
	struct gb_alpc_msg *req = NULL;
	struct gb_alpc_pending_conn *pc = NULL;
	u32 msg_id;

	(void)work;
	gb_alpc_open_port("SeLsaCommandPort", &lsa_port);
	mutex_lock(&gb_alpc_lock);
	if (gb_alpc_exiting || gb_alpc_srm_lsa_conn) {
		mutex_unlock(&gb_alpc_lock);
		if (lsa_port)
			gb_ob_dereference(lsa_port);
		return;
	}
	if (lsa_port && lsa_port->inbox && !lsa_port->closing) {
		srv_inbox = lsa_port->inbox;
		gb_alpc_inbox_get(srv_inbox);
	}
	mutex_unlock(&gb_alpc_lock);
	if (lsa_port)
		gb_ob_dereference(lsa_port);

	if (!srv_inbox) {
		if (!READ_ONCE(gb_alpc_exiting) && gb_alpc_srm_retries++ < 80)
			queue_delayed_work(gb_alpc_dfl_wq(), &gb_alpc_srm_work,
					   msecs_to_jiffies(100));
		return;
	}

	cli_inbox = gb_alpc_inbox_alloc();
	if (!cli_inbox) {
		gb_alpc_inbox_put(srv_inbox);
		return;
	}
	conn = gb_alpc_conn_alloc(srv_inbox, cli_inbox);
	gb_alpc_inbox_put(srv_inbox);
	gb_alpc_inbox_put(cli_inbox);
	if (!conn)
		return;

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	pc = kzalloc(sizeof(*pc), GFP_KERNEL);
	if (!req || !pc) {
		kfree(req);
		kfree(pc);
		gb_alpc_conn_put(conn);
		return;
	}
	msg_id = gb_alpc_alloc_msg_id();
	req->conn_id = conn->id;
	req->conn = conn;
	gb_alpc_conn_get(conn);
	req->msg_id = msg_id;
	req->msg_type = GB_LPC_CONNECTION_REQUEST | GB_LPC_CONTINUATION_REQUIRED |
			GB_LPC_KERNELMODE_MESSAGE;
	req->sender_pid = GB_PS_SYSTEM_PROCESS_ID;
	req->sender_tid = GB_PS_SYSTEM_PROCESS_ID;

	pc->msg_id = msg_id;
	pc->conn = conn;
	gb_alpc_conn_get(conn);

	mutex_lock(&gb_alpc_lock);
	gb_alpc_srm_lsa_conn = conn; /* keeps connection alive */
	list_add_tail(&pc->node, &gb_alpc_pending_conns);
	mutex_unlock(&gb_alpc_lock);

	gb_alpc_inbox_push(conn->server_inbox, req);
}

/* ---- Message delivery to user space ---- */

/* Session trace: every nonzero dword of a payload as +offset=value, so a
 * kernel server's connection request and its reply can be compared field by
 * field. Offsets are relative to the start of buf. */
void gb_alpc_trace_nonzero(const char *tag, u32 id, const void *buf, size_t len)
{
	char line[GB_ALPC_TRACE_NZ_PER_LINE * 16U + 1U];
	const u8 *p = buf;
	size_t off, pos = 0;
	unsigned int shown = 0, in_line = 0;

	if (!buf)
		return;
	line[0] = '\0';
	for (off = 0; off + sizeof(u32) <= len && shown < GB_ALPC_TRACE_NZ_MAX;
	     off += sizeof(u32)) {
		u32 v;

		memcpy(&v, p + off, sizeof(v));
		if (!v)
			continue;
		pos += scnprintf(line + pos, sizeof(line) - pos, " +%03zx=%08x", off, v);
		shown++;
		if (++in_line == GB_ALPC_TRACE_NZ_PER_LINE) {
			pr_info("glassbone[alpc]: %s id=%u len=%zu nz%s\n", tag, id, len, line);
			pos = 0;
			in_line = 0;
			line[0] = '\0';
		}
	}
	if (in_line || !shown)
		pr_info("glassbone[alpc]: %s id=%u len=%zu nz%s%s\n", tag, id, len, line,
			shown ? "" : " (all zero)");
}

static NTSTATUS gb_alpc_record_delivery(struct gb_alpc_port *port, struct gb_alpc_msg *m,
					struct gb_alpc_view *view,
					struct gb_alpc_delivered_msg **dm_ptr)
{
	struct gb_alpc_sender *sender = NULL;
	struct gb_alpc_delivered_msg *dm = dm_ptr ? *dm_ptr : NULL;
	bool connecting = (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST;

	if (!view && !dm && !(m->msg_type & GB_LPC_CONTINUATION_REQUIRED))
		return STATUS_SUCCESS;
	mutex_lock(&gb_alpc_lock);
	if (connecting) {
		struct gb_alpc_pending_conn *pc;

		list_for_each_entry(pc, &gb_alpc_pending_conns, node) {
			if (pc->msg_id == m->msg_id && pc->conn == m->conn &&
			    pc->conn->server_inbox == port->inbox) {
				sender = &pc->sender;
				break;
			}
		}
	} else if (m->msg_type & GB_LPC_CONTINUATION_REQUIRED) {
		struct gb_alpc_awaiting *aw;

		list_for_each_entry(aw, &gb_alpc_awaiting_list, node) {
			if (aw->msg_id == m->msg_id && aw->conn == m->conn &&
			    gb_alpc_receiver_matches(port, aw)) {
				sender = &aw->sender;
				break;
			}
		}
	}
	/* A port that is only disconnected still hands out what waits for it. */
	if (port->ended || (connecting && (!sender || sender->delivered)) ||
		(view && m->conn && m->conn->disconnected)) {
		const NTSTATUS st = port->ended ? GB_STATUS_PORT_DISCONNECTED : GB_ALPC_SENDER_IS_GONE;

		mutex_unlock(&gb_alpc_lock);
		return st;
	}
	if (view) {
		view->owner.port = port;
		view->msg_id = m->msg_id;
		if (connecting)
			m->conn->client_view_remote_base = view->base;
		list_add_tail(&view->node, &gb_alpc_views);
	}
	if (dm) {
		list_add_tail(&dm->node, &gb_alpc_delivered_msgs);
		*dm_ptr = NULL; /* ownership transferred */
	}
	if (sender && !sender->delivered) {
		u32 req_level;

		sender->pid = m->sender_pid;
		sender->tid = m->sender_tid;
		sender->callback = m->callback_id;
		sender->process = m->sender_proc;
		sender->thread = m->sender_thread;
		sender->token = m->sender_token;
		sender->impersonation_level = min_t(u32, m->sender_level, GB_SEC_IMPERSONATION);
		sender->conn_level = m->conn ? m->conn->client_impersonation_level :
					       GB_SEC_IMPERSONATION;
		sender->has_sec_ctx = m->has_sec_ctx;
		sender->no_impersonate = (m->msg_type & GB_LPC_NO_IMPERSONATE) != 0;
		sender->allow_impersonation = !sender->no_impersonate &&
					      (m->has_sec_ctx || !m->conn ||
					       m->conn->server_inbox != port->inbox ||
					       m->conn->allow_impersonation);
		req_level = m->has_sec_ctx ? sender->impersonation_level :
					     (m->conn && m->conn->server_inbox == port->inbox ?
					      m->conn->client_impersonation_level :
					      GB_SEC_IMPERSONATION);
		sender->bad_imp_level = m->sender_bad_imp && (req_level > GB_SEC_ANONYMOUS);
		if (!m->has_sec_ctx && m->conn && m->conn->server_inbox == port->inbox)
			sender->impersonation_level = min(sender->impersonation_level,
							 m->conn->client_impersonation_level);
		m->sender_proc = NULL;
		m->sender_thread = NULL;
		m->sender_token = NULL;
		sender->delivered = true;
	}
	mutex_unlock(&gb_alpc_lock);
	return STATUS_SUCCESS;
}

static NTSTATUS gb_alpc_deliver_msg(bool from_kernel, bool wow, u32 hdr_len,
				    struct gb_alpc_port *port, struct gb_alpc_msg *m,
				    u64 recv_msg_ptr, u64 buf_len_ptr, u64 recv_attr_ptr,
				    size_t max_total)
{
	struct gb_port_message_u pm;
	struct gb_alpc_view *view = NULL;
	struct gb_alpc_delivered_msg *dm = NULL;
	HANDLE dup_h[GB_ALPC_MAX_ATTACHED_HANDLES];
	u32 dup_cnt = 0;
	u32 recv_alloc = 0, recv_valid = 0;
	u64 tok_auth = 0, tok_id = 0;
	bool is_reply = (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_REPLY;
	bool is_dgram = (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_DATAGRAM;
	bool indirect_handles =
		(READ_ONCE(port->port_flags) & GB_ALPC_PORFLG_ALLOW_MULTIHANDLE_ATTR) != 0U;
	bool reply_cont = (is_reply || is_dgram) &&
			  ((m->view_file && m->view_size > 0) || m->handle_cnt > 0U);
	NTSTATUS st;
	size_t total = hdr_len + m->data_len;

	if (total > max_total) {
		if (buf_len_ptr &&
		    gb_alpc_copy_out(from_kernel, buf_len_ptr, &total, sizeof(total)))
			return STATUS_ACCESS_VIOLATION;
		return STATUS_BUFFER_TOO_SMALL;
	}

	memset(&pm, 0, sizeof(pm));
	pm.data_length = (u16)m->data_len;
	pm.total_length = (u16)total;
	pm.type = m->msg_type | (reply_cont ? GB_LPC_CONTINUATION_REQUIRED : 0U) |
		  (hdr_len == GB_PORT_MESSAGE32_LEN ? GB_LPC_WOW64_MESSAGE : 0U);
	/* Programs from before ALPC compare the whole type. */
	if (READ_ONCE(port->port_flags) & GB_ALPC_PORFLG_LPC_MODE)
		pm.type &= GB_LPC_TYPE_MASK;
	pm.unique_process = m->sender_pid;
	pm.unique_thread = m->sender_tid;
	pm.message_id = m->msg_id;
	pm.callback_id = m->callback_id;

	if (gb_alpc_header_out(from_kernel, hdr_len, recv_msg_ptr, &pm))
		return STATUS_ACCESS_VIOLATION;
	if (m->data_len > 0 && m->data) {
		if (gb_alpc_copy_out(from_kernel, (recv_msg_ptr + hdr_len), m->data, m->data_len))
			return STATUS_ACCESS_VIOLATION;
	}
	/* Whoever waits for an answer gets its size. For others the size of the buffer stays; the message has its own. */
	if (is_reply && buf_len_ptr && gb_alpc_copy_out(from_kernel, buf_len_ptr, &total, sizeof(total)))
		return STATUS_ACCESS_VIOLATION;

	if (recv_attr_ptr) {
		struct gb_alpc_attr_hdr_u hdr;
		u32 valid = 0, off = 0;

		if (gb_alpc_copy_in(from_kernel, &hdr, recv_attr_ptr, sizeof(hdr)))
			return STATUS_ACCESS_VIOLATION;
		recv_alloc = hdr.allocated;

		if (!m->no_context &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_CONTEXT, &off)) {
			struct gb_alpc_ctx_attr_u ctx;

			memset(&ctx, 0, sizeof(ctx));
			ctx.port_context = m->port_context;
			ctx.message_context = m->message_context;
			ctx.sequence = m->sequence;
			ctx.message_id = m->msg_id;
			ctx.callback_id = m->callback_id;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_CONTEXT, recv_attr_ptr + off, &ctx))
				goto fault;
			/* written, but not told, for a port that is not connected yet */
			if ((m->msg_type & GB_LPC_TYPE_MASK) != GB_LPC_CONNECTION_REQUEST)
				valid |= GB_ALPC_ATTR_CONTEXT;
		}

		if (m->view_file && m->view_size > 0 &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_VIEW, &off)) {
			struct gb_alpc_view_attr_u va = { };

			st = gb_alpc_map_view(m->view_file, m->view_offset, m->view_size,
								  gb_alpc_is_kptr(from_kernel, recv_attr_ptr), &view);
			if (!NT_SUCCESS(st))
				goto rollback;
			va.view_base = view->base;
			va.view_size = view->size;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_VIEW, recv_attr_ptr + off, &va))
				goto fault;
			valid |= GB_ALPC_ATTR_VIEW;
		}

		if (m->handle_cnt > 0U &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_HANDLE, &off)) {
			struct gb_alpc_handle_attr_u ha = { };
			bool is_k = gb_alpc_is_kptr(from_kernel, recv_attr_ptr);
			u32 i;

			for (i = 0; i < m->handle_cnt && i < GB_ALPC_MAX_ATTACHED_HANDLES; i++) {
				ULONG h_attrs = (is_k ? GB_OBJ_KERNEL_HANDLE : 0U) |
						((m->handles[i].flags & GB_ALPC_HANDLEFLG_DUPLICATE_INHERIT) ?
						 GB_OBJ_INHERIT : 0U);

				dup_h[i] = NULL;
				st = gb_ob_create_handle(m->handles[i].obj, m->handles[i].access,
							 h_attrs, &dup_h[i]);
				if (!NT_SUCCESS(st))
					goto rollback;
				dup_cnt = i + 1U;
			}
			if (indirect_handles || dup_cnt >= 2U) {
				/* Empirically verified on Windows 11 x64: ports with
				 * ALPC_PORFLG_ALLOW_MULTIHANDLE_ATTRIBUTE (0x02000000)
				 * always deliver handles as Indirect=1, Handle=0,
				 * ObjectType=HandleCount (even for dup_cnt == 1), and
				 * receivers query each via AlpcMessageHandleInformation (3). */
				ha.flags = GB_ALPC_HANDLEFLG_INDIRECT;
				ha.handle = 0ULL;
				ha.object_type = dup_cnt;
				ha.desired_access = 0U;
			} else {
				ha.flags = 0U;
				ha.handle = (u64)(uintptr_t)dup_h[0];
				ha.object_type = m->handles[0].obj_type;
				ha.desired_access = m->handles[0].access;
			}
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_HANDLE, recv_attr_ptr + off, &ha))
				goto fault;
			valid |= GB_ALPC_ATTR_HANDLE;
		}

		if (m->sender_token &&
		    (m->msg_type & GB_LPC_TYPE_MASK) != GB_LPC_REPLY &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_TOKEN, &off)) {
			struct gb_alpc_token_attr_u ta = { };

			(void)gb_se_query_token_id(m->sender_token, &ta.token_id);
			(void)gb_se_query_auth_id(m->sender_token, &ta.auth_id);
			(void)gb_se_query_modified_id(m->sender_token, &ta.modified_id);
			tok_id = ta.token_id;
			tok_auth = ta.auth_id;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_TOKEN, recv_attr_ptr + off, &ta))
				goto fault;
			valid |= GB_ALPC_ATTR_TOKEN;
		}

		/*
		 * No message has the attributes DIRECT and WORK_ON_BEHALF here, and like every attribute that a
		 * message does not have they stay unwritten: the 32-bit rpcrt4.dll asks for more of them than
		 * its buffer on the stack has room for.
		 */
		if (gb_alpc_copy_out(from_kernel, recv_attr_ptr + 4, &valid, sizeof(valid)))
			goto fault;
		recv_valid = valid;
	}
	if (unlikely(gb_trace_session && from_kernel &&
		     (m->msg_type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST)) {
		PETHREAD cur_thr = gb_ps_current_thread();
		int cur_pmode = cur_thr ? (int)*(const s8 *)gb_ps_field(cur_thr, gb_ps_layout.kthread_previous_mode) : -1;
		PEPROCESS apc_p = cur_thr ? gb_ps_thread_apc_process(cur_thr) : NULL;
		PEPROCESS own_p = cur_thr ? gb_ps_thread_process(cur_thr) : NULL;
		static atomic_t connreq_nz_logs = ATOMIC_INIT(0);
		u32 w[16] = { };
		char asc[65];
		size_t cp = min_t(size_t, m->data_len, sizeof(w));
		size_t k, ao = 0;

		if (m->sender_token && !tok_id) {
			(void)gb_se_query_token_id(m->sender_token, &tok_id);
			(void)gb_se_query_auth_id(m->sender_token, &tok_auth);
		}
		if (m->data && cp)
			memcpy(w, m->data, cp);
		if (m->data && m->data_len > 32) {
			const u8 *raw = (const u8 *)m->data + 32;
			size_t rlen = min_t(size_t, m->data_len - 32, 128);

			for (k = 0; k + 1 < rlen && ao + 1 < sizeof(asc); k += 2) {
				if (raw[k] >= 0x20 && raw[k] <= 0x7E && raw[k + 1] == 0)
					asc[ao++] = (char)raw[k];
				else if (raw[k] == 0 && raw[k + 1] == 0)
					break;
				else
					asc[ao++] = '.';
			}
		}
		asc[ao] = '\0';
		pr_info("glassbone[alpc]: kconnreq id=%u cb_tid=%d pmode=%d apc_pid=%llu proc_pid=%llu pid=%u tid=%u dlen=%u pm_type=0x%x pctx=%llx clvl=%u allow=%u recv_alloc=0x%x recv_valid=0x%x tok_auth=%llx tok_id=%llx w0=%08x %08x %08x %08x %08x %08x %08x %08x w8=%08x %08x %08x %08x %08x %08x %08x %08x str='%s'\n",
			m->msg_id, task_pid_vnr(current), cur_pmode,
			apc_p ? (unsigned long long)(uintptr_t)gb_ps_process_id(apc_p) : 0ULL,
			own_p ? (unsigned long long)(uintptr_t)gb_ps_process_id(own_p) : 0ULL,
			m->sender_pid, m->sender_tid, m->data_len,
			(u32)pm.type, (unsigned long long)m->port_context,
			m->conn ? m->conn->client_impersonation_level : 0U,
			(m->conn && m->conn->allow_impersonation) ? 1U : 0U,
			recv_alloc, recv_valid,
			(unsigned long long)tok_auth, (unsigned long long)tok_id,
			w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7],
			w[8], w[9], w[10], w[11], w[12], w[13], w[14], w[15], asc);
		if (m->data && atomic_inc_return(&connreq_nz_logs) <= GB_ALPC_TRACE_NZ_PAYLOADS)
			gb_alpc_trace_nonzero("kconnreq", m->msg_id, m->data, m->data_len);
	} else if (unlikely(gb_trace_session && from_kernel)) {
		static atomic_t kmsg_logs = ATOMIC_INIT(0);

		if (atomic_inc_return(&kmsg_logs) <= 40) {
			u32 w[8] = { };
			size_t cp = min_t(size_t, m->data_len, sizeof(w));

			if (m->data && cp)
				memcpy(w, m->data, cp);
			pr_info("glassbone[alpc]: kmsg comm=%s id=%u pid=%u type=0x%x dlen=%u pctx=%llx w=%08x %08x %08x %08x %08x %08x %08x %08x\n",
				current->comm, m->msg_id, m->sender_pid, (u32)pm.type,
				m->data_len, (unsigned long long)m->port_context,
				w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
		}
	}
	if (reply_cont || (dup_cnt > 0U && (indirect_handles || dup_cnt >= 2U))) {
		u32 store_cnt = (indirect_handles || dup_cnt >= 2U) ? dup_cnt : 0U;
		u32 i;

		dm = kzalloc(sizeof(*dm), GFP_KERNEL);
		if (!dm) {
			st = STATUS_NO_MEMORY;
			goto rollback;
		}
		dm->port = port;
		dm->msg_id = m->msg_id;
		dm->conn_id = m->conn ? m->conn->id : 0;
		dm->is_reply = is_reply || is_dgram;
		dm->is_datagram = is_dgram;
		dm->handle_cnt = store_cnt;
		for (i = 0; i < store_cnt; i++) {
			dm->handles[i].handle = (u32)(uintptr_t)dup_h[i];
			dm->handles[i].flags = 0U;
			dm->handles[i].obj_type = m->handles[i].obj_type;
			dm->handles[i].granted_access = m->handles[i].access;
		}
	}
	st = gb_alpc_record_delivery(port, m, view, &dm);
	if (NT_SUCCESS(st))
		return st;
	goto rollback;
fault:
	st = STATUS_ACCESS_VIOLATION;
rollback:
	kfree(dm);
	while (dup_cnt > 0U)
		gb_ob_close_handle(dup_h[--dup_cnt]);
	gb_alpc_unmap_view_free(view, true);
	return st;
}

/* Failed copies cannot consume a request. Its sender still owns a wait,
 * so make the original message available to a subsequent receive. */
static void gb_alpc_end_receive(struct gb_alpc_port *port, struct gb_alpc_msg *m, NTSTATUS st)
{
	if ((st == STATUS_ACCESS_VIOLATION || st == STATUS_NO_MEMORY) &&
		(m->msg_type & GB_LPC_CONTINUATION_REQUIRED))
		gb_alpc_inbox_push(port->inbox, m);
	else
		gb_alpc_msg_free(m);
}

static NTSTATUS gb_alpc_write_handle_user(bool from_kernel, u64 out_ptr, HANDLE h)
{
	u64 v = (u64)(uintptr_t)h;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	return gb_alpc_copy_out(from_kernel, out_ptr, &v, sizeof(v)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- NT ALPC System Services ---- */

/* ALPC_PORT_ATTRIBUTES prefix (first 24 bytes: Flags, SecurityQos, MaxMessageLength) */
struct gb_alpc_port_attrs_u {
	u32 flags;
	u32 qos_len;
	u32 qos_imp;
	u8  qos_ctx;
	u8  qos_eff;
	u16 qos_pad;
	u64 max_msg_len;
};

/* Legacy LPC supplies SECURITY_QUALITY_OF_SERVICE directly and defaults to
 * SecurityImpersonation when omitted. ALPC embeds SECURITY_QUALITY_OF_SERVICE
 * after Flags and defaults to SecurityAnonymous when PortAttributes or QoS is
 * omitted (empirically verified on Windows 11 x64).
 */
static void gb_alpc_trace_client_level(u32 pa_flags, u32 qos_len, u32 qos_lvl,
				       u8 trk, u32 eff_lvl, bool allow_imp, bool had_addr)
{
	static DEFINE_SPINLOCK(lock);
	static struct {
		pid_t pid;
		u32 pa_flags;
		u32 qos_len;
		u32 qos_lvl;
		u32 eff_lvl;
		u8 trk;
		bool allow_imp;
		bool had_addr;
	} seen[64];
	static unsigned int count;
	pid_t pid = task_tgid_vnr(current);
	unsigned long irq;
	unsigned int i;
	bool emit = false;

	spin_lock_irqsave(&lock, irq);
	for (i = 0; i < count; i++) {
		if (seen[i].pid == pid && seen[i].pa_flags == pa_flags &&
		    seen[i].qos_len == qos_len && seen[i].qos_lvl == qos_lvl &&
		    seen[i].trk == trk && seen[i].eff_lvl == eff_lvl &&
		    seen[i].allow_imp == allow_imp && seen[i].had_addr == had_addr)
			break;
	}
	if (i == count) {
		if (count < ARRAY_SIZE(seen)) {
			seen[count].pid = pid;
			seen[count].pa_flags = pa_flags;
			seen[count].qos_len = qos_len;
			seen[count].qos_lvl = qos_lvl;
			seen[count].trk = trk;
			seen[count].eff_lvl = eff_lvl;
			seen[count].allow_imp = allow_imp;
			seen[count].had_addr = had_addr;
			count++;
		}
		emit = true;
	}
	spin_unlock_irqrestore(&lock, irq);
	if (emit)
		pr_info("glassbone[alpc]: client_level pid=%d addr=%u pa_flags=%#x qos_len=%u qos_lvl=%u trk=%u allow=%u -> lvl=%u\n",
			pid, had_addr ? 1U : 0U, pa_flags, qos_len, qos_lvl,
			(u32)trk, allow_imp ? 1U : 0U, eff_lvl);
}

static NTSTATUS gb_alpc_client_level(bool from_kernel, u64 address, bool alpc,
				     u32 *level, bool *allow_imp, bool *dynamic_tracking,
				     u32 *pa_flags_out)
{
	struct {
		u32 length, level;
		u8 tracking, effective_only;
		u16 pad;
	} qos;
	u32 pa_flags = 0;

	*level = alpc ? GB_SEC_ANONYMOUS : GB_SEC_IMPERSONATION;
	*allow_imp = true;
	*dynamic_tracking = true;
	if (pa_flags_out)
		*pa_flags_out = 0;
	if (!address) {
		if (unlikely(gb_trace_session && alpc))
			gb_alpc_trace_client_level(0, 0, 0, 1, *level, *allow_imp, false);
		return STATUS_SUCCESS;
	}
	if (alpc) {
		struct {
			u32 flags;
			u32 length, level;
			u8 tracking, effective_only;
			u16 pad;
		} alpc_head;

		if (gb_alpc_copy_in(from_kernel, &alpc_head, address, sizeof(alpc_head)))
			return STATUS_ACCESS_VIOLATION;
		pa_flags = alpc_head.flags;
		if (pa_flags_out)
			*pa_flags_out = pa_flags;
		/* ALPC_PORFLG_ALLOW_IMPERSONATION (0x10000) gates connection-level impersonation. */
		*allow_imp = (pa_flags & 0x10000U) != 0;
		qos.length = alpc_head.length;
		qos.level = alpc_head.level;
		qos.tracking = alpc_head.tracking;
		qos.effective_only = alpc_head.effective_only;
		qos.pad = alpc_head.pad;
	} else {
		if (gb_alpc_copy_in(from_kernel, &qos, address, sizeof(qos)))
			return STATUS_ACCESS_VIOLATION;
	}
	if (!alpc && !qos.length)
		return STATUS_SUCCESS;
	if ((!alpc && qos.length < sizeof(qos)) || qos.level > GB_SEC_DELEGATION)
		return STATUS_BAD_IMPERSONATION_LEVEL;
	*level = min_t(u32, qos.level, GB_SEC_IMPERSONATION);
	*dynamic_tracking = qos.tracking != 0;
	if (unlikely(gb_trace_session && alpc))
		gb_alpc_trace_client_level(pa_flags, qos.length, qos.level, qos.tracking,
					   *level, *allow_imp, true);
	return STATUS_SUCCESS;
}

struct gb_alpc_send_attrs {
	u64 msg_ctx;
	u64 ctx_ptr; /* the sender's context attribute, 0 without one */
	struct file *view_file;
	u64 view_off;
	u64 view_sz;
	bool unmap_existing;
	bool auto_release;
	u64 own_view;
	struct gb_alpc_attached_handle handles[GB_ALPC_MAX_ATTACHED_HANDLES];
	u32 handle_cnt;
	PVOID sec_token;
	u32 sec_level;
	bool has_sec_ctx;
	bool sec_bad_imp;
};

static void gb_alpc_send_attrs_put(struct gb_alpc_send_attrs *sa)
{
	if (sa->view_file) {
		fput(sa->view_file);
		sa->view_file = NULL;
	}
	gb_alpc_attached_handles_put(sa->handles, &sa->handle_cnt);
	if (sa->sec_token) {
		gb_ob_dereference(sa->sec_token);
		sa->sec_token = NULL;
	}
}

/* The message has the section now. If the sender wants that, its own view goes. */
static void gb_alpc_leave_view(struct gb_alpc_port *port, struct gb_alpc_send_attrs *sa, bool kernel)
{
	sa->view_file = NULL;
	if (sa->auto_release)
		gb_alpc_take_view(port, sa->own_view, kernel);
}

static void gb_alpc_move_handles(struct gb_alpc_attached_handle *dst, u32 *dst_cnt,
				 struct gb_alpc_send_attrs *sa)
{
	u32 i;

	*dst_cnt = sa->handle_cnt;
	for (i = 0; i < sa->handle_cnt && i < GB_ALPC_MAX_ATTACHED_HANDLES; i++) {
		dst[i] = sa->handles[i];
		sa->handles[i].obj = NULL;
	}
	sa->handle_cnt = 0U;
}

static void gb_alpc_apply_send_sec(struct gb_alpc_msg *msg,
				   struct gb_alpc_send_attrs *sa)
{
	if (!sa->has_sec_ctx)
		return;
	if (sa->sec_token) {
		if (msg->sender_token)
			gb_ob_dereference(msg->sender_token);
		msg->sender_token = sa->sec_token;
		sa->sec_token = NULL;
	}
	msg->sender_level = sa->sec_level;
	msg->sender_bad_imp = sa->sec_bad_imp;
	msg->has_sec_ctx = true;
}

static NTSTATUS gb_alpc_read_send_attrs(bool from_kernel, bool wow, struct gb_alpc_port *port,
					u64 send_attr_ptr, u32 default_sec_level,
					struct gb_alpc_send_attrs *out);

struct gb_alpc_sid {
	u8 bytes[GB_ALPC_MAX_SID_LEN];
	u8 len;
};

static NTSTATUS gb_alpc_capture_sid(bool from_kernel, u64 sid_ptr,
				    struct gb_alpc_sid *out)
{
	u8 hdr[8];
	u8 sub_count;
	size_t len;

	memset(out, 0, sizeof(*out));
	if (!sid_ptr)
		return STATUS_INVALID_SID;
	if (sid_ptr > U64_MAX - sizeof(hdr) ||
	    gb_alpc_copy_in(from_kernel, hdr, sid_ptr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr[0] != SID_REVISION)
		return STATUS_INVALID_SID;
	sub_count = hdr[1];
	if (sub_count > GB_ALPC_MAX_SID_SUBAUTHS)
		return STATUS_INVALID_SID;
	len = 8U + (size_t)sub_count * 4U;
	if (sid_ptr > U64_MAX - len)
		return STATUS_ACCESS_VIOLATION;
	memcpy(out->bytes, hdr, sizeof(hdr));
	if (len > sizeof(hdr) &&
	    gb_alpc_copy_in(from_kernel, out->bytes + sizeof(hdr),
			    sid_ptr + sizeof(hdr), len - sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	out->len = (u8)len;
	return STATUS_SUCCESS;
}

/* Verify the required SID against the listener's primary process identity only.
 * Never fall back to the caller's process or any thread impersonation token.
 */
static NTSTATUS gb_alpc_verify_server_sid(PEPROCESS srv_proc,
					  const struct gb_alpc_sid *req_sid)
{
	PVOID srv_tok;
	u8 srv_sid[GB_ALPC_MAX_SID_LEN];
	size_t srv_len;

	if (!srv_proc)
		return GB_STATUS_SERVER_SID_MISMATCH;
	srv_tok = gb_se_reference_primary_token(srv_proc);
	if (!srv_tok)
		return STATUS_INSUFFICIENT_RESOURCES;
	srv_len = gb_se_copy_token_user_sid(srv_tok, srv_sid, sizeof(srv_sid));
	gb_se_dereference_token(srv_tok);
	if (srv_len < 8 || srv_len != req_sid->len ||
	    memcmp(srv_sid, req_sid->bytes, srv_len) != 0)
		return GB_STATUS_SERVER_SID_MISMATCH;
	return STATUS_SUCCESS;
}

/* NtAlpcCreatePort(PHANDLE PortHandle, POBJECT_ATTRIBUTES OA, PALPC_PORT_ATTRIBUTES PortAttrs) */
NTSTATUS gb_svc_NtAlpcCreatePort(const u64 *a)
{
	return gb_alpc_NtAlpcCreatePort(false, a);
}

static NTSTATUS gb_alpc_create_port(bool from_kernel, u64 out_ptr, u64 oa_ptr, u32 max_msg_len, u32 pa_flags);

/* NtCreatePort and NtCreateWaitablePort(PortHandle, OA, MaxConnectionInfoLength, MaxMessageLength, MaxPoolUsage) */
NTSTATUS gb_svc_NtCreatePort(const u64 *a)
{
	const u32 most = (u32)a[3];

	return gb_alpc_create_port(false, a[0], a[1],
				   most >= GB_PORT_MESSAGE_LEN && most <= GB_MAX_PORT_MESSAGE_TOTAL ? most : GB_MAX_PORT_MESSAGE_TOTAL,
				   GB_ALPC_PORFLG_LPC_MODE | GB_ALPC_PORFLG_ALLOW_IMPERSONATION);
}

NTSTATUS gb_alpc_NtAlpcCreatePort(bool from_kernel, const u64 *a)
{
	u32 max_msg_len = GB_MAX_PORT_MESSAGE_TOTAL;
	u32 flags = 0;

	if (a[2]) {
		struct gb_alpc_port_attrs_u pa;

		if (!gb_alpc_copy_in(from_kernel, &pa, a[2], sizeof(pa))) {
			flags = pa.flags;
			if (pa.max_msg_len >= GB_PORT_MESSAGE_LEN &&
			    pa.max_msg_len <= GB_MAX_PORT_MESSAGE_TOTAL)
				max_msg_len = (u32)pa.max_msg_len;
		}
	}
	return gb_alpc_create_port(from_kernel, a[0], a[1], max_msg_len, flags);
}

static NTSTATUS gb_alpc_create_port(bool from_kernel, u64 out_ptr, u64 oa_ptr, u32 max_msg_len, u32 pa_flags)
{
	char key[256];
	ULONG handle_attrs = 0;
	bool has_name;
	PVOID obj = NULL;
	PEPROCESS owner_proc = NULL;
	UNICODE_STRING path = {};
	struct gb_alpc_port *port;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	has_name = gb_alpc_read_oa_key(from_kernel, oa_ptr, key, sizeof(key), &handle_attrs);
	if (gb_alpc_is_kptr(from_kernel, out_ptr))
		handle_attrs |= GB_OBJ_KERNEL_HANDLE;
	owner_proc = (handle_attrs & GB_OBJ_KERNEL_HANDLE) ?
		     gb_ps_system_process() : gb_ps_current_process();
	if (!owner_proc || !gb_ps_reference(owner_proc))
		return STATUS_NO_MEMORY;

	if (has_name) {
		st = gb_alpc_port_path(key, &path);
		if (!NT_SUCCESS(st)) {
			gb_ps_dereference(owner_proc);
			return st;
		}
	}
	st = gb_ob_create_object(gb_alpc_port_type, has_name ? &path : NULL, handle_attrs, NULL,
				 sizeof(*port), &obj);
	kfree(path.Buffer);
	if (!NT_SUCCESS(st)) {
		gb_ps_dereference(owner_proc);
		return st;
	}
	port = obj;
	port->header.Type = NotificationEvent;
	port->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	port->header.WaitListHead.Flink = &port->header.WaitListHead;
	port->header.WaitListHead.Blink = &port->header.WaitListHead;
	port->kind = GB_ALPC_CONNECTION;
	port->owner_proc = owner_proc; /* ref transferred; dropped in gb_alpc_port_delete */
	INIT_LIST_HEAD(&port->reg_node);
	port->max_msg_len = max_msg_len;
	port->port_flags = pa_flags;
	{
		struct gb_alpc_inbox *in = gb_alpc_inbox_alloc();

		if (!in) {
			gb_ob_dereference(obj);
			return STATUS_NO_MEMORY;
		}
		gb_alpc_port_attach_inbox(port, in, false); /* ref transferred */
	}

	if (has_name)
		strscpy(port->name_key, key, sizeof(port->name_key));
	/* From here on others can find it. */
	st = gb_ob_insert(obj, GB_ALPC_PORT_ALL_ACCESS, 0, &obj, &h);
	if (NT_SUCCESS(st)) {
		if (has_name) {
			mutex_lock(&gb_alpc_lock);
			if (!port->closing) {
				list_add_tail(&port->reg_node, &gb_alpc_ports);
				port->registered = true;
			}
			mutex_unlock(&gb_alpc_lock);
		}
		gb_ob_dereference(obj);
	} else {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[alpc]: create pid=%d name=%*pE st=%08x\n",
				task_tgid_vnr(current),
				has_name ? (int)strnlen(key, 255) : 6,
				has_name ? key : "<anon>", (u32)st);
		return st;
	}
	st = gb_alpc_write_handle_user(from_kernel, out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[alpc]: create pid=%d name=%*pE st=%08x\n",
			task_tgid_vnr(current),
			has_name ? (int)strnlen(key, 255) : 6,
			has_name ? key : "<anon>", (u32)st);
	return st;
}

static NTSTATUS gb_alpc_connect_common(bool from_kernel, const char *key, const u64 *a,
				       u64 required_sid_ptr)
{
	u64 out_ptr = a[0];
	u32 conn_flags = (u32)a[4];
	const bool wow = conn_flags & GB_ALPC_MSGFLG_WOW64_CALL;
	const u32 hdr_len = gb_alpc_header_len(conn_flags);
	u64 conn_msg_ptr = a[6];
	u64 buf_len_ptr = a[7];
	u64 out_attr_ptr = a[8];
	u64 in_attr_ptr = a[9];
	u64 to_ptr = a[10];
	bool sync_connect;
	s64 to_val = 0;
	const s64 *timeout = NULL;
	bool is_srm = !strcasecmp(key, "SeRmCommandPort");
	bool is_power = !strcasecmp(key, "PowerPort");
	bool is_pdc = false;
	bool has_req_sid = false;
	struct gb_alpc_sid req_sid;
	struct gb_alpc_send_attrs out_sa = { };
	struct gb_alpc_view *remote_view = NULL;
	HANDLE dup_h = NULL;
	PEPROCESS srv_proc = NULL;
	struct gb_alpc_inbox *srv_inbox = NULL, *cli_inbox = NULL;
	struct gb_alpc_conn *conn = NULL;
	PVOID port_obj = NULL;
	struct gb_alpc_port *cli_port;
	HANDLE h = NULL;
	u8 *req_data = NULL;
	u32 req_len = 0;
	u32 level = GB_SEC_IMPERSONATION;
	u32 pa_flags = 0;
	bool allow_imp = true, dyn_tracking = true;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_INVALID_PARAMETER;
	st = gb_alpc_client_level(from_kernel, a[3], true, &level, &allow_imp, &dyn_tracking,
				  &pa_flags);
	if (!NT_SUCCESS(st))
		return st;
	if (required_sid_ptr) {
		st = gb_alpc_capture_sid(from_kernel, required_sid_ptr, &req_sid);
		if (!NT_SUCCESS(st))
			return st;
		has_req_sid = true;
	}
	if (to_ptr) {
		if (gb_alpc_copy_in(from_kernel, &to_val, to_ptr, sizeof(to_val)))
			return STATUS_ACCESS_VIOLATION;
		timeout = &to_val;
	}
	if (out_attr_ptr) {
		st = gb_alpc_read_send_attrs(from_kernel, wow, NULL, out_attr_ptr, level, &out_sa);
		if (!NT_SUCCESS(st))
			return st;
	}
	if (conn_msg_ptr) {
		struct gb_port_message_u pm;

		if (gb_alpc_header_in(from_kernel, hdr_len, &pm, conn_msg_ptr)) {
			gb_alpc_send_attrs_put(&out_sa);
			return STATUS_ACCESS_VIOLATION;
		}
		req_len = pm.data_length;
		if (req_len > GB_MAX_PORT_MESSAGE_TOTAL - hdr_len) {
			gb_alpc_send_attrs_put(&out_sa);
			return STATUS_INVALID_PARAMETER;
		}
		if (req_len > 0) {
			req_data = kmalloc(req_len, GFP_KERNEL);
			if (!req_data) {
				gb_alpc_send_attrs_put(&out_sa);
				return STATUS_NO_MEMORY;
			}
			if (gb_alpc_copy_in(from_kernel, req_data, (conn_msg_ptr +
									    hdr_len), req_len)) {
				kfree(req_data);
				gb_alpc_send_attrs_put(&out_sa);
				return STATUS_ACCESS_VIOLATION;
			}
		}
	}

	if (is_srm || is_power) {
		srv_proc = gb_ps_system_process();
		if (srv_proc && !gb_ps_reference(srv_proc))
			srv_proc = NULL;
	} else {
		struct gb_alpc_port *srv;
		NTSTATUS missing = gb_alpc_open_port(key, &srv);

		if (srv) {
			missing = STATUS_OBJECT_NAME_NOT_FOUND;
			mutex_lock(&gb_alpc_lock);
			if (srv->inbox && !srv->closing) {
				srv_inbox = srv->inbox;
				gb_alpc_inbox_get(srv_inbox);
				if (srv->owner_proc && gb_ps_reference(srv->owner_proc))
					srv_proc = srv->owner_proc;
			}
			mutex_unlock(&gb_alpc_lock);
			gb_ob_dereference(srv);
		}
		if (!srv_inbox) {
			if (!strcasecmp(key, "PdcPort")) {
				/* Yield to pdc.sys whenever it is loaded; otherwise serve
				 * \PdcPort from the built-in Ring-0 Power Manager. */
				if (srv_proc)
					gb_ps_dereference(srv_proc);
				srv_proc = gb_ps_system_process();
				if (srv_proc && !gb_ps_reference(srv_proc))
					srv_proc = NULL;
				is_pdc = true;
			} else {
				if (srv_proc)
					gb_ps_dereference(srv_proc);
				if (unlikely(gb_trace_session))
					pr_info_ratelimited("glassbone[session]: missing ALPC pid=%d name=%*pE\n",
						task_tgid_vnr(current), (int)strnlen(key, 255), key);
				kfree(req_data);
				gb_alpc_send_attrs_put(&out_sa);
				return missing;
			}
		}
	}

	if (has_req_sid) {
		st = gb_alpc_verify_server_sid(srv_proc, &req_sid);
		if (!NT_SUCCESS(st)) {
			if (srv_proc)
				gb_ps_dereference(srv_proc);
			gb_alpc_inbox_put(srv_inbox);
			kfree(req_data);
			gb_alpc_send_attrs_put(&out_sa);
			return st;
		}
	}
	if (srv_proc) {
		gb_ps_dereference(srv_proc);
		srv_proc = NULL;
	}

	cli_inbox = gb_alpc_inbox_alloc();
	if (!cli_inbox) {
		gb_alpc_inbox_put(srv_inbox);
		kfree(req_data);
		gb_alpc_send_attrs_put(&out_sa);
		return STATUS_NO_MEMORY;
	}
	conn = gb_alpc_conn_alloc(srv_inbox, cli_inbox);
	gb_alpc_inbox_put(srv_inbox);
	if (!conn) {
		gb_alpc_inbox_put(cli_inbox);
		kfree(req_data);
		gb_alpc_send_attrs_put(&out_sa);
		return STATUS_NO_MEMORY;
	}

	gb_alpc_conn_init_client_sec(conn, level, allow_imp, dyn_tracking);
	{
		PEPROCESS cproc = gb_ps_current_process();

		if (cproc && gb_ps_reference(cproc))
			conn->client_proc = cproc;
	}
	if (is_srm || is_power || is_pdc) {
		PEPROCESS sproc = gb_ps_system_process();

		conn->is_kernel_srm = is_srm;
		conn->is_kernel_power = is_power;
		conn->is_kernel_pdc = is_pdc;
		conn->established = true;
		conn->connect_state = 1;
		atomic_set(&conn->to_client, 1); /* the connection reply */
		conn->server_pid = GB_PS_SYSTEM_PROCESS_ID;
		conn->server_tid = GB_PS_SYSTEM_PROCESS_ID;
		conn->server_session_id = GB_PS_SYSTEM_SESSION;
		if (sproc && gb_ps_reference(sproc))
			conn->server_proc = sproc;
		if (is_pdc && req_data && req_len > 0) {
			gb_power_pdc_handle_connect(req_data, req_len);
			conn->connect_reply = req_data;
			conn->connect_reply_len = req_len;
			req_data = NULL;
		} else {
			kfree(req_data);
			req_data = NULL;
		}
		gb_alpc_send_attrs_put(&out_sa);
		if (is_srm) {
			mutex_lock(&gb_alpc_lock);
			if (gb_alpc_srm_lsa_conn) {
				gb_alpc_conn_put(gb_alpc_srm_lsa_conn);
				gb_alpc_srm_lsa_conn = NULL;
			}
			if (!gb_alpc_exiting) {
				gb_alpc_srm_retries = 0;
				mod_delayed_work(gb_alpc_dfl_wq(), &gb_alpc_srm_work,
						 msecs_to_jiffies(20));
			}
			mutex_unlock(&gb_alpc_lock);
		}
	} else {
		struct gb_alpc_msg *msg = kzalloc(sizeof(*msg), GFP_KERNEL);
		struct gb_alpc_pending_conn *pc = kzalloc(sizeof(*pc), GFP_KERNEL);
		u32 msg_id;
		int wait_rc = 0;

		if (!msg || !pc) {
			kfree(msg);
			kfree(pc);
			kfree(req_data);
			gb_alpc_send_attrs_put(&out_sa);
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return STATUS_NO_MEMORY;
		}
		msg_id = gb_alpc_alloc_msg_id();
		msg->conn_id = conn->id;
		msg->conn = conn;
		gb_alpc_conn_get(conn);
		msg->msg_id = msg_id;
		msg->msg_type = GB_LPC_CONNECTION_REQUEST | GB_LPC_CONTINUATION_REQUIRED |
				(gb_alpc_is_kptr(from_kernel, out_ptr) ? GB_LPC_KERNELMODE_MESSAGE : 0U);
		gb_alpc_capture_sender_ex(msg, true);
		gb_alpc_apply_send_sec(msg, &out_sa);
		msg->message_context = out_sa.msg_ctx;
		msg->view_file = out_sa.view_file;
		msg->view_offset = out_sa.view_off;
		msg->view_size = out_sa.view_sz;
		gb_alpc_move_handles(msg->handles, &msg->handle_cnt, &out_sa);
		out_sa.view_file = NULL;
		msg->data = req_data;
		msg->data_len = req_len;
		req_data = NULL;

		pc->msg_id = msg_id;
		pc->conn = conn;
		gb_alpc_conn_get(conn);

		sync_connect = (conn_flags & GB_ALPC_MSGFLG_SYNC_REQUEST) != 0;
		if (!sync_connect) {
			st = gb_ob_create_object(gb_alpc_port_type, NULL, 0, NULL,
						 sizeof(*cli_port), &port_obj);
			if (!NT_SUCCESS(st)) {
				gb_alpc_msg_free(msg);
				gb_alpc_conn_put(pc->conn);
				kfree(pc);
				gb_alpc_conn_put(conn);
				gb_alpc_inbox_put(cli_inbox);
				return st;
			}
			cli_port = port_obj;
			cli_port->header.Type = NotificationEvent;
			cli_port->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
			cli_port->header.WaitListHead.Flink = &cli_port->header.WaitListHead;
			cli_port->header.WaitListHead.Blink = &cli_port->header.WaitListHead;
			cli_port->kind = GB_ALPC_CLIENT_COMM;
			INIT_LIST_HEAD(&cli_port->reg_node);
			cli_port->conn = conn; /* ref transferred */
			cli_port->max_msg_len = GB_MAX_PORT_MESSAGE_TOTAL;
			cli_port->port_flags = pa_flags;
			gb_alpc_port_attach_inbox(cli_port, cli_inbox, false); /* ref transferred */

			conn->async_connect = true;
			conn->connect_msg_id = msg_id;
			conn->connect_msg_ctx = out_sa.msg_ctx;

			st = gb_ob_create_handle(port_obj, GB_ALPC_PORT_ALL_ACCESS,
						 gb_alpc_is_kptr(from_kernel, out_ptr) ?
						 GB_OBJ_KERNEL_HANDLE : 0, &h);
			gb_ob_dereference(port_obj);
			if (!NT_SUCCESS(st)) {
				gb_alpc_msg_free(msg);
				gb_alpc_conn_put(pc->conn);
				kfree(pc);
				return st;
			}
			WRITE_ONCE(conn->client_port_handle, (u64)(uintptr_t)h);
			st = gb_alpc_write_handle_user(from_kernel, out_ptr, h);
			if (!NT_SUCCESS(st)) {
				gb_ob_close_handle(h);
				gb_alpc_msg_free(msg);
				gb_alpc_conn_put(pc->conn);
				kfree(pc);
				return st;
			}

			mutex_lock(&gb_alpc_lock);
			if (READ_ONCE(conn->server_inbox->closed)) {
				mutex_unlock(&gb_alpc_lock);
				gb_ob_close_handle(h);
				gb_alpc_msg_free(msg);
				gb_alpc_conn_put(pc->conn);
				kfree(pc);
				return GB_STATUS_PORT_DISCONNECTED;
			}
			list_add_tail(&pc->node, &gb_alpc_pending_conns);
			mutex_unlock(&gb_alpc_lock);

			gb_alpc_inbox_push(conn->server_inbox, msg);
			return STATUS_SUCCESS;
		}

		mutex_lock(&gb_alpc_lock);
		list_add_tail(&pc->node, &gb_alpc_pending_conns);
		mutex_unlock(&gb_alpc_lock);

		gb_alpc_inbox_push(conn->server_inbox, msg);

		if (!timeout) {
			wait_rc = wait_event_interruptible(conn->connect_wq,
							   READ_ONCE(conn->connect_state) != 0 ||
							   gb_alpc_kthread_stopping());
			if (gb_alpc_kthread_stopping())
				wait_rc = -EINTR;
		} else {
			ktime_t deadline = 0;

			if (!gb_ke_compute_deadline(*timeout, &deadline)) {
				wait_rc = -ETIME;
			} else {
				for (;;) {
					ktime_t now, rem;

					if (gb_alpc_kthread_stopping()) {
						wait_rc = -EINTR;
						break;
					}
					if (READ_ONCE(conn->connect_state) != 0) {
						wait_rc = 0;
						break;
					}
					now = ktime_get();
					if (ktime_compare(now, deadline) >= 0) {
						wait_rc = -ETIME;
						break;
					}
					rem = ktime_sub(deadline, now);
					wait_rc = wait_event_interruptible_hrtimeout(
						conn->connect_wq,
						READ_ONCE(conn->connect_state) != 0 ||
						gb_alpc_kthread_stopping(), rem);
					if (gb_alpc_kthread_stopping()) {
						wait_rc = -EINTR;
						break;
					}
					if (wait_rc == 0 || wait_rc == -ETIME || wait_rc < 0)
						break;
				}
			}
		}

		if (wait_rc == -ETIME) {
			gb_alpc_abort_connect(conn);
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return STATUS_TIMEOUT;
		}
		if (wait_rc < 0) {
			gb_alpc_abort_connect(conn);
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return GB_STATUS_KERNEL_APC;
		}
		if (smp_load_acquire(&conn->connect_state) != 1) {
			if (conn_msg_ptr && conn->connect_reply && conn->connect_reply_len > 0) {
				struct gb_port_message_u pm;
				size_t cap = hdr_len + conn->connect_reply_len;
				size_t copy_n;

				if (!buf_len_ptr ||
				    !gb_alpc_copy_in(from_kernel, &cap, buf_len_ptr, sizeof(cap))) {
					copy_n = cap > hdr_len ?
						 min_t(size_t, conn->connect_reply_len,
						       cap - hdr_len) : 0;
					memset(&pm, 0, sizeof(pm));
					pm.data_length = (u16)copy_n;
					pm.total_length = (u16)(hdr_len + copy_n);
					pm.type = GB_LPC_REPLY;
					pm.unique_process = conn->server_pid;
					pm.unique_thread = conn->server_tid;
					(void)gb_alpc_header_out(from_kernel, hdr_len, conn_msg_ptr, &pm);
					if (copy_n > 0)
						(void)gb_alpc_copy_out(from_kernel,
								       conn_msg_ptr + hdr_len,
								       conn->connect_reply, copy_n);
					if (buf_len_ptr) {
						size_t total = hdr_len + copy_n;

						(void)gb_alpc_copy_out(from_kernel, buf_len_ptr,
								       &total, sizeof(total));
					}
				}
			}
			if (unlikely(gb_trace_nt || gb_trace_session)) {
				PEPROCESS cproc = gb_ps_current_process();
				u32 rw[4] = { };

				if (conn->connect_reply && conn->connect_reply_len > 0)
					memcpy(rw, conn->connect_reply,
					       min_t(size_t, conn->connect_reply_len, sizeof(rw)));
				pr_info_ratelimited("glassbone[alpc]: refused pid=%d sid=%u name=%*pE reason=%u srv_pid=%d accept_st=%08x rlen=%u w=%08x %08x %08x %08x\n",
					task_tgid_vnr(current),
					cproc ? gb_ps_process_session_id(cproc) : 0U,
					(int)strnlen(key, 255), key,
					(u32)conn->refuse_reason, conn->refuse_pid,
					(u32)conn->refuse_status, conn->connect_reply_len,
					rw[0], rw[1], rw[2], rw[3]);
			}
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return GB_STATUS_PORT_CONNECTION_REFUSED;
		}
	}

	if (conn_msg_ptr) {
		struct gb_port_message_u pm;
		size_t cap = hdr_len + conn->connect_reply_len;
		size_t copy_n;

		if (buf_len_ptr &&
		    gb_alpc_copy_in(from_kernel, &cap, buf_len_ptr, sizeof(cap))) {
			gb_alpc_abort_connect(conn);
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return STATUS_ACCESS_VIOLATION;
		}
		copy_n = cap > hdr_len ?
			 min_t(size_t, conn->connect_reply_len, cap - hdr_len) : 0;
		memset(&pm, 0, sizeof(pm));
		pm.data_length = (u16)copy_n;
		pm.total_length = (u16)(hdr_len + copy_n);
		pm.type = GB_LPC_CONNECTION_REPLY |
			  (hdr_len == GB_PORT_MESSAGE32_LEN ? GB_LPC_WOW64_MESSAGE : 0U);
		pm.unique_process = conn->server_pid;
		pm.unique_thread = conn->server_tid;
		if (gb_alpc_header_out(from_kernel, hdr_len, conn_msg_ptr, &pm) ||
		    (copy_n > 0 && conn->connect_reply &&
		     gb_alpc_copy_out(from_kernel, (conn_msg_ptr + hdr_len), conn->connect_reply, copy_n))) {
			gb_alpc_abort_connect(conn);
			gb_alpc_conn_put(conn);
			gb_alpc_inbox_put(cli_inbox);
			return STATUS_ACCESS_VIOLATION;
		}
		if (buf_len_ptr) {
			size_t total = hdr_len + copy_n;

			if (gb_alpc_copy_out(from_kernel, buf_len_ptr, &total,
					 sizeof(total))) {
				gb_alpc_abort_connect(conn);
				gb_alpc_conn_put(conn);
				gb_alpc_inbox_put(cli_inbox);
				return STATUS_ACCESS_VIOLATION;
			}
		}
	}

	if (in_attr_ptr) {
		struct gb_alpc_attr_hdr_u hdr;
		u32 valid = 0, off = 0;

		if (gb_alpc_copy_in(from_kernel, &hdr, in_attr_ptr, sizeof(hdr))) {
			st = STATUS_ACCESS_VIOLATION;
			goto connect_attr_fail;
		}
		if (gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_CONTEXT, &off)) {
			struct gb_alpc_ctx_attr_u ctx = { };

			ctx.message_context = out_sa.msg_ctx;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_CONTEXT, in_attr_ptr + off, &ctx)) {
				st = STATUS_ACCESS_VIOLATION;
				goto connect_attr_fail;
			}
			valid |= GB_ALPC_ATTR_CONTEXT;
		}
		if (conn->server_view_file && conn->server_view_size > 0 &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_VIEW, &off)) {
			struct gb_alpc_view_attr_u va = { };

			st = gb_alpc_map_view(conn->server_view_file, conn->server_view_off,
					      conn->server_view_size,
					      gb_alpc_is_kptr(from_kernel, in_attr_ptr),
					      &remote_view);
			if (!NT_SUCCESS(st))
				goto connect_attr_fail;
			va.view_base = remote_view->base;
			va.view_size = remote_view->size;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_VIEW, in_attr_ptr + off, &va)) {
				st = STATUS_ACCESS_VIOLATION;
				goto connect_attr_fail;
			}
			valid |= GB_ALPC_ATTR_VIEW;
		}
		if (conn->server_handle_cnt > 0U &&
		    gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_HANDLE, &off)) {
			struct gb_alpc_handle_attr_u ha = { };
			ULONG h_attrs = (gb_alpc_is_kptr(from_kernel, in_attr_ptr) ?
					 GB_OBJ_KERNEL_HANDLE : 0U) |
					((conn->server_handles[0].flags & GB_ALPC_HANDLEFLG_DUPLICATE_INHERIT) ?
					 GB_OBJ_INHERIT : 0U);

			st = gb_ob_create_handle(conn->server_handles[0].obj,
						 conn->server_handles[0].access, h_attrs, &dup_h);
			if (!NT_SUCCESS(st))
				goto connect_attr_fail;
			ha.handle = (u64)(uintptr_t)dup_h;
			ha.object_type = conn->server_handles[0].obj_type;
			ha.desired_access = conn->server_handles[0].access;
			if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_HANDLE, in_attr_ptr + off, &ha)) {
				st = STATUS_ACCESS_VIOLATION;
				goto connect_attr_fail;
			}
			valid |= GB_ALPC_ATTR_HANDLE;
		}
		if (gb_alpc_copy_out(from_kernel, in_attr_ptr + 4, &valid, sizeof(valid))) {
			st = STATUS_ACCESS_VIOLATION;
			goto connect_attr_fail;
		}
	}

	st = gb_ob_create_object(gb_alpc_port_type, NULL, 0, NULL, sizeof(*cli_port), &port_obj);
	if (!NT_SUCCESS(st)) {
connect_attr_fail:
		if (dup_h)
			gb_ob_close_handle(dup_h);
		gb_alpc_unmap_view_free(remote_view, true);
		gb_alpc_abort_connect(conn);
		gb_alpc_conn_put(conn);
		gb_alpc_inbox_put(cli_inbox);
		return st;
	}
	cli_port = port_obj;
	cli_port->header.Type = NotificationEvent;
	cli_port->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	cli_port->header.WaitListHead.Flink = &cli_port->header.WaitListHead;
	cli_port->header.WaitListHead.Blink = &cli_port->header.WaitListHead;
	cli_port->kind = GB_ALPC_CLIENT_COMM;
	INIT_LIST_HEAD(&cli_port->reg_node);
	cli_port->conn = conn;       /* ref transferred */
	cli_port->max_msg_len = GB_MAX_PORT_MESSAGE_TOTAL;
	cli_port->port_flags = pa_flags;
	gb_alpc_port_attach_inbox(cli_port, cli_inbox, false); /* ref transferred */
	if (remote_view) {
		mutex_lock(&gb_alpc_lock);
		remote_view->owner.port = cli_port;
		list_add_tail(&remote_view->node, &gb_alpc_views);
		mutex_unlock(&gb_alpc_lock);
	}

	st = gb_ob_create_handle(port_obj, GB_ALPC_PORT_ALL_ACCESS,
				 gb_alpc_is_kptr(from_kernel, out_ptr) ? GB_OBJ_KERNEL_HANDLE : 0, &h);
	gb_ob_dereference(port_obj);
	if (!NT_SUCCESS(st)) {
		if (dup_h)
			gb_ob_close_handle(dup_h);
		return st;
	}
	WRITE_ONCE(conn->client_port_handle, (u64)(uintptr_t)h);
	st = gb_alpc_write_handle_user(from_kernel, out_ptr, h);
	if (!NT_SUCCESS(st)) {
		if (dup_h)
			gb_ob_close_handle(dup_h);
		gb_ob_close_handle(h);
	}
	return st;
}

static void gb_alpc_trace_connect(const char *key, NTSTATUS st)
{
	static DEFINE_SPINLOCK(seen_lock);
	static struct {
		pid_t pid;
		u32 st;
		char key[128];
	} seen[32];
	static unsigned int seen_next;
	pid_t pid;
	unsigned long flags;
	unsigned int i;
	bool is_new = true;

	if (likely(!gb_trace_session))
		return;
	if (NT_SUCCESS(st)) {
		pr_info_ratelimited("glassbone[alpc]: connect pid=%d name=%*pE st=%08x\n",
			task_tgid_vnr(current), (int)strnlen(key, 255), key, (u32)st);
		return;
	}
	pid = task_tgid_vnr(current);
	spin_lock_irqsave(&seen_lock, flags);
	for (i = 0; i < ARRAY_SIZE(seen); i++) {
		if (seen[i].pid == pid && seen[i].st == (u32)st &&
		    !strncmp(seen[i].key, key, sizeof(seen[i].key) - 1)) {
			is_new = false;
			break;
		}
	}
	if (is_new) {
		unsigned int slot = seen_next++ % ARRAY_SIZE(seen);

		seen[slot].pid = pid;
		seen[slot].st = (u32)st;
		strscpy(seen[slot].key, key, sizeof(seen[slot].key));
	}
	spin_unlock_irqrestore(&seen_lock, flags);
	if (is_new)
		pr_info_ratelimited("glassbone[alpc]: connect-fail pid=%d name=%*pE st=%08x\n",
			pid, (int)strnlen(key, 255), key, (u32)st);
}

/* NtAlpcConnectPort(PortHandle, PUNICODE_STRING PortName, ..., PSID RequiredServerSid, ...) */
NTSTATUS gb_svc_NtAlpcConnectPort(const u64 *a)
{
	return gb_alpc_NtAlpcConnectPort(false, a);
}

NTSTATUS gb_alpc_NtAlpcConnectPort(bool from_kernel, const u64 *a)
{
	char key[256];
	NTSTATUS st;

	if (!gb_alpc_read_ustr_key(from_kernel, a[1], key, sizeof(key))) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[alpc]: connect pid=%d bad-key\n",
					    task_tgid_vnr(current));
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	st = gb_alpc_connect_common(from_kernel, key, a, a[5]);
	gb_alpc_trace_connect(key, st);
	return st;
}

/* NtAlpcConnectPortEx(PortHandle, POBJECT_ATTRIBUTES ConnectionPortOA, ...,
 *                     PSECURITY_DESCRIPTOR ServerSecurityRequirements, ...)
 * Parameter a[5] is a security descriptor, never a PSID.
 */
NTSTATUS gb_svc_NtAlpcConnectPortEx(const u64 *a)
{
	return gb_alpc_NtAlpcConnectPortEx(false, a);
}

NTSTATUS gb_alpc_NtAlpcConnectPortEx(bool from_kernel, const u64 *a)
{
	char key[256];
	NTSTATUS st;

	if (!gb_alpc_read_oa_key(from_kernel, a[1], key, sizeof(key), NULL)) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[alpc]: connect pid=%d bad-key\n",
					    task_tgid_vnr(current));
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}
	st = gb_alpc_connect_common(from_kernel, key, a, 0);
	gb_alpc_trace_connect(key, st);
	return st;
}

/* x64 legacy LPC PORT_VIEW (0x30 = 48 bytes) & REMOTE_PORT_VIEW (0x18 = 24 bytes) */
struct gb_lpc_port_view_u {
	u32 length;
	u32 _pad0;
	u64 section_handle;
	u32 section_offset;
	u32 _pad1;
	u64 view_size;
	u64 view_base;
	u64 view_remote_base;
};

struct gb_lpc_remote_view_u {
	u32 length;
	u32 _pad0;
	u64 view_size;
	u64 view_base;
};

/*
 * Legacy LPC NtConnectPort / NtSecureConnectPort (used by ntdll!CsrpConnectToServer
 * to connect to csrss.exe's \Windows\ApiPort over ALPC with shared capture views).
 */
static NTSTATUS gb_alpc_legacy_connect(bool from_kernel, const u64 *a, bool secure)
{
	u64 out_ptr = a[0], cli_view_ptr = a[3];
	u64 required_sid_ptr = secure ? a[4] : 0;
	u64 srv_view_ptr = a[secure ? 5 : 4];
	u64 max_msg_ptr = a[secure ? 6 : 5];
	u64 conn_info_ptr = a[secure ? 7 : 6];
	u64 conn_len_ptr = a[secure ? 8 : 7];
	bool kernel = gb_alpc_is_kptr(from_kernel, out_ptr);
	bool has_req_sid = false;
	struct gb_alpc_sid req_sid;
	PEPROCESS srv_proc = NULL;
	char key[256];
	struct gb_alpc_port *srv, *cli;
	struct gb_alpc_inbox *listener = NULL, *inbox = NULL;
	struct gb_alpc_conn *conn = NULL;
	struct gb_alpc_msg *msg = NULL;
	struct gb_alpc_pending_conn *pc = NULL;
	struct gb_alpc_view *local = NULL, *remote = NULL;
	struct gb_lpc_port_view_u cv = { };
	struct gb_lpc_remote_view_u rv = { };
	u32 req_len = 0, max_msg = 0x200, level = GB_SEC_IMPERSONATION;
	bool allow_imp = true, dyn_tracking = true;
	PVOID obj = NULL;
	HANDLE h = NULL;
	NTSTATUS st;

	if (!out_ptr)
		return STATUS_ACCESS_VIOLATION;
	if (!gb_alpc_read_ustr_key(from_kernel, a[1], key, sizeof(key)))
		return STATUS_OBJECT_NAME_NOT_FOUND;
	st = gb_alpc_client_level(from_kernel, a[2], false, &level, &allow_imp, &dyn_tracking,
				  NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (required_sid_ptr) {
		st = gb_alpc_capture_sid(from_kernel, required_sid_ptr, &req_sid);
		if (!NT_SUCCESS(st))
			return st;
		has_req_sid = true;
	}
	if (cli_view_ptr) {
		if (gb_alpc_copy_in(from_kernel, &cv, cli_view_ptr, sizeof(cv)))
			return STATUS_ACCESS_VIOLATION;
		if (cv.length != sizeof(cv))
			return STATUS_INVALID_PARAMETER;
	}
	if (srv_view_ptr) {
		if (gb_alpc_copy_in(from_kernel, &rv, srv_view_ptr, sizeof(rv)))
			return STATUS_ACCESS_VIOLATION;
		if (rv.length != sizeof(rv))
			return STATUS_INVALID_PARAMETER;
	}
	if (conn_len_ptr && gb_alpc_copy_in(from_kernel, &req_len, conn_len_ptr, sizeof(req_len)))
		return STATUS_ACCESS_VIOLATION;
	if (req_len > GB_MAX_PORT_MESSAGE_TOTAL - GB_PORT_MESSAGE_LEN ||
		(req_len && !conn_info_ptr) || (conn_info_ptr && !conn_len_ptr))
		return STATUS_INVALID_PARAMETER;

	st = gb_alpc_open_port(key, &srv);
	if (!srv)
		return st;
	mutex_lock(&gb_alpc_lock);
	if (srv->inbox && !srv->closing) {
		listener = srv->inbox;
		gb_alpc_inbox_get(listener);
		if (srv->owner_proc && gb_ps_reference(srv->owner_proc))
			srv_proc = srv->owner_proc;
		if (srv->max_msg_len)
			max_msg = srv->max_msg_len;
	}
	mutex_unlock(&gb_alpc_lock);
	gb_ob_dereference(srv);
	if (!listener) {
		if (srv_proc)
			gb_ps_dereference(srv_proc);
		return STATUS_OBJECT_NAME_NOT_FOUND;
	}

	if (has_req_sid) {
		st = gb_alpc_verify_server_sid(srv_proc, &req_sid);
		if (!NT_SUCCESS(st))
			goto done;
	}
	if (srv_proc) {
		gb_ps_dereference(srv_proc);
		srv_proc = NULL;
	}

	st = STATUS_NO_MEMORY;
	msg = kzalloc(sizeof(*msg), GFP_KERNEL);
	pc = kzalloc(sizeof(*pc), GFP_KERNEL);
	inbox = gb_alpc_inbox_alloc();
	if (!msg || !pc || !inbox)
		goto done;
	conn = gb_alpc_conn_alloc(listener, inbox);
	if (!conn)
		goto done;
	if (req_len) {
		msg->data = kmalloc(req_len, GFP_KERNEL);
		if (!msg->data)
			goto done;
		if (gb_alpc_copy_in(from_kernel, msg->data, conn_info_ptr, req_len)) {
			st = STATUS_ACCESS_VIOLATION;
			goto done;
		}
		msg->data_len = req_len;
	}
	if (cli_view_ptr) {
		u64 size, offset = cv.section_offset;

		st = gb_section_ref_port_file((HANDLE)(uintptr_t)cv.section_handle, kernel,
									  &msg->view_file, &size);
		if (!NT_SUCCESS(st))
			goto done;
		if (offset >= size || cv.view_size > size - offset) {
			st = GB_STATUS_INVALID_VIEW_SIZE;
			goto done;
		}
		msg->view_offset = offset;
		msg->view_size = cv.view_size ?: size - offset;
		st = gb_alpc_map_view(msg->view_file, offset, msg->view_size, kernel, &local);
		if (!NT_SUCCESS(st))
			goto done;
		conn->wants_client_view = true;
	}

	gb_alpc_conn_init_client_sec(conn, level, allow_imp, dyn_tracking);
	{
		PEPROCESS cproc = gb_ps_current_process();

		if (cproc && gb_ps_reference(cproc))
			conn->client_proc = cproc;
	}
	msg->conn_id = conn->id;
	msg->conn = conn;
	gb_alpc_conn_get(conn);
	msg->msg_id = gb_alpc_alloc_msg_id();
	msg->msg_type = GB_LPC_CONNECTION_REQUEST | GB_LPC_CONTINUATION_REQUIRED |
					(kernel ? GB_LPC_KERNELMODE_MESSAGE : 0U);
	gb_alpc_capture_sender_ex(msg, true);
	pc->msg_id = msg->msg_id;
	mutex_lock(&gb_alpc_lock);
	if (listener->closed) {
		mutex_unlock(&gb_alpc_lock);
		st = GB_STATUS_PORT_DISCONNECTED;
		goto done;
	}
	gb_alpc_conn_get(conn);
	pc->conn = conn;
	list_add_tail(&pc->node, &gb_alpc_pending_conns);
	mutex_unlock(&gb_alpc_lock);
	pc = NULL;
	gb_alpc_inbox_push(listener, msg);
	msg = NULL;

	if (wait_event_interruptible(conn->connect_wq,
				     READ_ONCE(conn->connect_state) ||
				     gb_alpc_kthread_stopping()) ||
	    gb_alpc_kthread_stopping()) {
		st = GB_STATUS_KERNEL_APC;
		goto abort;
	}
	if (smp_load_acquire(&conn->connect_state) != 1) {
		if (unlikely(gb_trace_nt || gb_trace_session)) {
			PEPROCESS cproc = gb_ps_current_process();

			pr_info_ratelimited("glassbone[alpc]: lpc-refused pid=%d sid=%u name=%*pE reason=%u srv_pid=%d accept_st=%08x\n",
				task_tgid_vnr(current),
				cproc ? gb_ps_process_session_id(cproc) : 0U,
				(int)strnlen(key, 255), key,
				(u32)conn->refuse_reason, conn->refuse_pid,
				(u32)conn->refuse_status);
		}
		st = GB_STATUS_PORT_CONNECTION_REFUSED;
		goto done;
	}
	st = conn->client_view_status;
	if (!NT_SUCCESS(st))
		goto abort;
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[session]: LPC connect pid=%d server=%u request=%u reply=%u view=%u/%u size=%llu remote=%u server_view=%u/%u\n",
					task_tgid_vnr(current), conn->server_pid, req_len, conn->connect_reply_len,
					!!cli_view_ptr, !!local, local ? local->size : 0,
					!!conn->client_view_remote_base, !!srv_view_ptr, !!conn->server_view_file);

	/* Before any post-accept fault, install a communication endpoint. Its
	 * last release tells the server that the client could not finish. */
	st = gb_ob_create_object(gb_alpc_port_type, NULL, 0, NULL, sizeof(*cli), &obj);
	if (!NT_SUCCESS(st))
		goto abort;
	cli = obj;
	cli->header.Type = NotificationEvent;
	cli->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	cli->header.WaitListHead.Flink = &cli->header.WaitListHead;
	cli->header.WaitListHead.Blink = &cli->header.WaitListHead;
	cli->kind = GB_ALPC_CLIENT_COMM;
	INIT_LIST_HEAD(&cli->reg_node);
	cli->conn = conn;
	gb_alpc_conn_get(conn);
	cli->max_msg_len = max_msg;
	cli->port_flags = GB_ALPC_PORFLG_LPC_MODE | GB_ALPC_PORFLG_ALLOW_IMPERSONATION;
	gb_alpc_port_attach_inbox(cli, inbox, true);

	if (srv_view_ptr && conn->server_view_file) {
		st = gb_alpc_map_view(conn->server_view_file, conn->server_view_off,
							  conn->server_view_size, kernel, &remote);
		if (!NT_SUCCESS(st))
			goto done;
		rv.view_size = remote->size;
		rv.view_base = remote->base;
	}
	st = STATUS_ACCESS_VIOLATION;
	if (local) {
		cv.view_size = local->size;
		cv.view_base = local->base;
		cv.view_remote_base = conn->client_view_remote_base;
		if (gb_alpc_copy_out(from_kernel, cli_view_ptr, &cv, sizeof(cv)))
			goto done;
	}
	if (remote && gb_alpc_copy_out(from_kernel, srv_view_ptr, &rv, sizeof(rv)))
		goto done;
	if (max_msg_ptr && gb_alpc_copy_out(from_kernel, max_msg_ptr, &max_msg, sizeof(max_msg)))
		goto done;
	if (conn_len_ptr) {
		u32 copy_n = min(req_len, conn->connect_reply_len);

		if ((copy_n && gb_alpc_copy_out(from_kernel, conn_info_ptr, conn->connect_reply, copy_n)) ||
			gb_alpc_copy_out(from_kernel, conn_len_ptr, &copy_n, sizeof(copy_n)))
			goto done;
	}

	/* Link both views to the unpublished object, then publish the handle
	 * last. On failure the object's destructor owns both unmaps. */
	mutex_lock(&gb_alpc_lock);
	if (local) {
		local->owner.port = cli;
		list_add_tail(&local->node, &gb_alpc_views);
		local = NULL;
	}
	if (remote) {
		remote->owner.port = cli;
		list_add_tail(&remote->node, &gb_alpc_views);
		remote = NULL;
	}
	mutex_unlock(&gb_alpc_lock);
	st = gb_ob_create_handle(obj, GB_ALPC_PORT_ALL_ACCESS, kernel ? GB_OBJ_KERNEL_HANDLE : 0, &h);
	if (!NT_SUCCESS(st))
		goto done;
	st = gb_alpc_write_handle_user(from_kernel, out_ptr, h);
	if (!NT_SUCCESS(st))
		gb_ob_close_handle(h);
	goto done;

abort:
	gb_alpc_abort_connect(conn);
done:
	if (srv_proc)
		gb_ps_dereference(srv_proc);
	if (obj)
		gb_ob_dereference(obj);
	gb_alpc_unmap_view_free(remote, true);
	gb_alpc_unmap_view_free(local, true);
	kfree(pc);
	gb_alpc_msg_free(msg);
	gb_alpc_conn_put(conn);
	gb_alpc_inbox_put(inbox);
	gb_alpc_inbox_put(listener);
	if (unlikely(gb_trace_session))
		pr_info_ratelimited("glassbone[alpc]: connect pid=%d name=%*pE st=%08x\n",
			task_tgid_vnr(current), (int)strnlen(key, 255), key, (u32)st);
	return st;
}

NTSTATUS gb_svc_NtConnectPort(const u64 *a)
{
	return gb_alpc_legacy_connect(false, a, false);
}

NTSTATUS gb_svc_NtSecureConnectPort(const u64 *a)
{
	return gb_alpc_NtSecureConnectPort(false, a);
}

NTSTATUS gb_alpc_NtSecureConnectPort(bool from_kernel, const u64 *a)
{
	return gb_alpc_legacy_connect(from_kernel, a, true);
}

/*
 * NtAlpcAcceptConnectPort(PHANDLE PortHandle, HANDLE ConnectionPort, ULONG Flags,
 *                         POBJECT_ATTRIBUTES OA, PALPC_PORT_ATTRIBUTES PortAttrs,
 *                         PVOID PortContext, PPORT_MESSAGE ConnectionRequest,
 *                         PALPC_MESSAGE_ATTRIBUTES ConnMsgAttrs, BOOLEAN Accept)
 */
NTSTATUS gb_svc_NtAlpcAcceptConnectPort(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[1]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcAcceptConnectPort(false, a);
}

static NTSTATUS gb_alpc_accept(bool from_kernel, const u64 *a, bool old);

NTSTATUS gb_alpc_NtAlpcAcceptConnectPort(bool from_kernel, const u64 *a)
{
	return gb_alpc_accept(from_kernel, a, false);
}

/*
 * NtAcceptConnectPort(PHANDLE PortHandle, PVOID PortContext, PPORT_MESSAGE ConnectionRequest, BOOLEAN Accept,
 *                     PPORT_VIEW ServerView, PREMOTE_PORT_VIEW ClientView)
 * Sections do not go along: nothing in Windows 11 uses that any more.
 */
NTSTATUS gb_svc_NtAcceptConnectPort(const u64 *a)
{
	const u64 b[9] = { [0] = a[0], [5] = a[1], [6] = a[2], [8] = (u8)a[3] };

	if (a[4] || a[5])
		return STATUS_NOT_IMPLEMENTED;
	return gb_alpc_accept(false, b, true);
}

/* The listening port of the caller that has received this connection request, referenced */
static struct gb_alpc_port *gb_alpc_asked_port(u32 msg_id)
{
	const PEPROCESS process = gb_ps_current_process();
	struct gb_alpc_pending_conn *pc;
	struct gb_alpc_port *port, *found = NULL;

	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(pc, &gb_alpc_pending_conns, node) {
		if (pc->msg_id != msg_id || !pc->sender.delivered || !pc->conn->server_inbox)
			continue;
		list_for_each_entry(port, &pc->conn->server_inbox->ports, inbox_node) {
			if (port->kind == GB_ALPC_CONNECTION && port->owner_proc == process && !port->closing) {
				gb_ob_reference(port);
				found = port;
				break;
			}
		}
		break;
	}
	mutex_unlock(&gb_alpc_lock);
	return found;
}

/* @old: the caller does not say at which port, only which request it means. */
static NTSTATUS gb_alpc_accept(bool from_kernel, const u64 *a, bool old)
{
	u64 out_ptr = a[0];
	HANDLE listen_h = (HANDLE)(uintptr_t)a[1];
	u64 oa_ptr = a[3];
	u64 pa_ptr = a[4];
	u64 port_context = a[5];
	u64 req_ptr = a[6];
	u64 conn_attr_ptr = a[7];
	bool accept = (a[8] & 0xFF) != 0;
	struct gb_alpc_send_attrs sa = { };
	ULONG handle_attrs = 0;
	u32 max_msg_len = 0;
	u32 pa_flags = 0;
	bool has_pa = false;
	PVOID listen_obj = NULL, srv_obj = NULL;
	struct gb_alpc_port *listen_port, *srv_port;
	struct gb_port_message_u pm;
	u8 *reply_data = NULL;
	u32 reply_len = 0;
	struct gb_alpc_pending_conn *pc, *found_pc = NULL;
	struct gb_alpc_conn *conn = NULL;
	unsigned long flags;
	HANDLE h = NULL;
	const u32 hdr_len = gb_alpc_header_len((u32)a[2]);
	NTSTATUS st;

	if (!req_ptr)
		return STATUS_INVALID_PARAMETER;
	if (gb_alpc_header_in(from_kernel, hdr_len, &pm, req_ptr))
		return STATUS_ACCESS_VIOLATION;
	if (oa_ptr) {
		OBJECT_ATTRIBUTES oa;

		if (gb_alpc_copy_in(from_kernel, &oa, oa_ptr, sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		handle_attrs = oa.Attributes &
			       (gb_alpc_is_kptr(from_kernel, oa_ptr) ?
				(GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE) : GB_OBJ_INHERIT);
	}
	if (gb_alpc_is_kptr(from_kernel, out_ptr))
		handle_attrs |= GB_OBJ_KERNEL_HANDLE;
	if (pa_ptr) {
		struct gb_alpc_port_attrs_u pa;

		if (gb_alpc_copy_in(from_kernel, &pa, pa_ptr, sizeof(pa)))
			return STATUS_ACCESS_VIOLATION;
		pa_flags = pa.flags;
		has_pa = true;
		if (pa.max_msg_len >= hdr_len &&
		    pa.max_msg_len <= GB_MAX_PORT_MESSAGE_TOTAL)
			max_msg_len = (u32)pa.max_msg_len;
	}
	reply_len = pm.data_length;
	if (reply_len > GB_MAX_PORT_MESSAGE_TOTAL - hdr_len)
		return STATUS_INVALID_PARAMETER;
	if (reply_len > 0) {
		reply_data = kmalloc(reply_len, GFP_KERNEL);
		if (!reply_data)
			return STATUS_NO_MEMORY;
		if (gb_alpc_copy_in(from_kernel, reply_data, (req_ptr + hdr_len), reply_len)) {
			kfree(reply_data);
			return STATUS_ACCESS_VIOLATION;
		}
	}

	if (old) {
		listen_obj = pm.message_id ? gb_alpc_asked_port(pm.message_id) : NULL;
		st = listen_obj ? STATUS_SUCCESS : pm.message_id ? GB_STATUS_INVALID_MESSAGE : GB_STATUS_REPLY_MESSAGE_MISMATCH;
	} else {
		st = gb_ob_reference_by_handle(listen_h, gb_alpc_port_type, &listen_obj, NULL);
	}
	if (!NT_SUCCESS(st)) {
		kfree(reply_data);
		return st;
	}
	listen_port = listen_obj;
	if (!from_kernel && listen_port->kind == GB_ALPC_CONNECTION &&
	    listen_port->owner_proc && gb_ps_current_process() != listen_port->owner_proc) {
		gb_ob_dereference(listen_obj);
		kfree(reply_data);
		return STATUS_ACCESS_DENIED;
	}

	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(pc, &gb_alpc_pending_conns, node) {
		if (pc->msg_id == pm.message_id && pc->sender.delivered &&
		    listen_port->kind == GB_ALPC_CONNECTION &&
		    pc->conn->server_inbox == listen_port->inbox) {
			list_del(&pc->node);
			found_pc = pc;
			break;
		}
	}
	if (found_pc && accept && found_pc->conn->wants_client_view) {
		const struct gb_alpc_view *view = gb_alpc_view_of_message(listen_port, pm.message_id);

		/* The server never looked at the view, or has taken it away: it gets its connection, the client does not. */
		if (!view)
			found_pc->conn->client_view_status = STATUS_ACCESS_DENIED;
		else if (view->leaving)
			found_pc->conn->client_view_status = STATUS_INSUFFICIENT_RESOURCES;
	}
	mutex_unlock(&gb_alpc_lock);

	if (!found_pc) {
		gb_ob_dereference(listen_obj);
		kfree(reply_data);
		if (unlikely(gb_trace_session && from_kernel))
			pr_info("glassbone[alpc]: kaccept accept=%u msg_id=%u reply_len=%u port_ctx=%llx st=%08x\n",
				(u32)accept, pm.message_id, reply_len,
				(unsigned long long)port_context,
				(u32)GB_STATUS_REPLY_MESSAGE_MISMATCH);
		return GB_STATUS_REPLY_MESSAGE_MISMATCH;
	}
	conn = found_pc->conn; /* ref transferred */
	gb_alpc_sender_put(&found_pc->sender);
	kfree(found_pc);

	if (!accept) {
		PEPROCESS proc = gb_ps_current_process();
		PETHREAD thrd = gb_ps_current_thread();

		if (unlikely(gb_trace_session && from_kernel && reply_data && reply_len >= 4)) {
			static atomic_t reject_nz_logs = ATOMIC_INIT(0);
			u32 rw[16] = { };
			size_t cp = min_t(size_t, reply_len, sizeof(rw));

			memcpy(rw, reply_data, cp);
			pr_info("glassbone[alpc]: kreject id=%u rlen=%u type=0x%x cid=%llx.%llx w0=%08x %08x %08x %08x %08x %08x %08x %08x w8=%08x %08x %08x %08x %08x %08x %08x %08x\n",
				pm.message_id, reply_len, (u32)pm.type,
				(unsigned long long)pm.unique_process,
				(unsigned long long)pm.unique_thread,
				rw[0], rw[1], rw[2], rw[3], rw[4], rw[5], rw[6], rw[7],
				rw[8], rw[9], rw[10], rw[11], rw[12], rw[13], rw[14], rw[15]);
			/* Full reply (compare with the kconnreq dump of the same id) */
			if (atomic_inc_return(&reject_nz_logs) <= GB_ALPC_TRACE_NZ_PAYLOADS)
				gb_alpc_trace_nonzero("kreject", pm.message_id, reply_data, reply_len);
		}
		st = STATUS_SUCCESS; /* and the place for the handle stays as it is */
		spin_lock_irqsave(&conn->lock, flags);
		conn->refuse_reason = 1U; /* server_reject */
		conn->refuse_pid = task_tgid_vnr(current);
		conn->refuse_status = st;
		if (reply_data && reply_len > 0) {
			conn->server_pid = proc ? (u32)(uintptr_t)gb_ps_process_id(proc) :
						  (u32)(uintptr_t)gb_ps_encode_cid(task_tgid_vnr(current));
			conn->server_tid = thrd ? (u32)(uintptr_t)gb_ps_thread_id(thrd) :
						  (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
			conn->connect_reply = reply_data;
			conn->connect_reply_len = reply_len;
			reply_data = NULL;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		goto refuse;
	}
	if (!out_ptr) {
		st = STATUS_ACCESS_VIOLATION;
		goto refuse;
	}
	st = gb_alpc_read_send_attrs(from_kernel, (u32)a[2] & GB_ALPC_MSGFLG_WOW64_CALL,
				     listen_port, conn_attr_ptr,
				     GB_SEC_ANONYMOUS, &sa);
	if (!NT_SUCCESS(st))
		goto refuse;
	st = gb_ob_create_object(gb_alpc_port_type, NULL, 0, NULL, sizeof(*srv_port), &srv_obj);
	if (!NT_SUCCESS(st))
		goto refuse;
	srv_port = srv_obj;
	srv_port->header.Type = NotificationEvent;
	srv_port->header.Size = sizeof(DISPATCHER_HEADER) / sizeof(u32);
	srv_port->header.WaitListHead.Flink = &srv_port->header.WaitListHead;
	srv_port->header.WaitListHead.Blink = &srv_port->header.WaitListHead;
	srv_port->kind = GB_ALPC_SERVER_COMM;
	INIT_LIST_HEAD(&srv_port->reg_node);
	srv_port->conn = conn;
	gb_alpc_conn_get(conn);
	srv_port->max_msg_len = max_msg_len ? max_msg_len : listen_port->max_msg_len;
	srv_port->port_flags = has_pa ? pa_flags : listen_port->port_flags;
	gb_alpc_port_attach_inbox(srv_port, listen_port->inbox, true);

	st = gb_ob_create_handle(srv_obj, GB_ALPC_PORT_ALL_ACCESS, handle_attrs, &h);
	if (!NT_SUCCESS(st))
		goto refuse;
	if ((u32)a[2] & GB_ALPC_MSGFLG_WOW64_CALL) {
		const u32 narrow = (u32)(uintptr_t)h;

		/* wow64.dll passes on where the program wants its handle: only that much is there */
		st = gb_alpc_copy_out(from_kernel, out_ptr, &narrow, sizeof(narrow)) ? STATUS_ACCESS_VIOLATION :
										       STATUS_SUCCESS;
	} else {
		st = gb_alpc_write_handle_user(from_kernel, out_ptr, h);
	}
	if (!NT_SUCCESS(st))
		goto refuse;
	if (!port_context) /* a port without a context has its handle */
		port_context = (u64)(uintptr_t)h;
	srv_port->port_context = port_context;

	/* Do not wake the client before its peer actually has a handle.
	 * A concurrent cancelled connect or last close wins over acceptance. */
	mutex_lock(&gb_alpc_lock);
	if (conn->disconnected || listen_port->closing || srv_port->closing) {
		mutex_unlock(&gb_alpc_lock);
		st = GB_STATUS_PORT_DISCONNECTED;
		goto refuse;
	}
	if (unlikely(gb_trace_session && from_kernel && reply_data && reply_len >= 4)) {
		u32 rw[16] = { };
		size_t cp = min_t(size_t, reply_len, sizeof(rw));

		memcpy(rw, reply_data, cp);
		pr_info("glassbone[alpc]: kaccept-reply id=%u rlen=%u w0=%08x %08x %08x %08x %08x %08x %08x %08x w8=%08x %08x %08x %08x %08x %08x %08x %08x\n",
			pm.message_id, reply_len,
			rw[0], rw[1], rw[2], rw[3], rw[4], rw[5], rw[6], rw[7],
			rw[8], rw[9], rw[10], rw[11], rw[12], rw[13], rw[14], rw[15]);
	}
	{
		PEPROCESS proc = gb_ps_current_process();
		PETHREAD thrd = gb_ps_current_thread();
		struct gb_alpc_msg *crep = NULL;

		if (READ_ONCE(conn->async_connect)) {
			crep = kzalloc(sizeof(*crep), GFP_ATOMIC);
			if (!crep) {
				mutex_unlock(&gb_alpc_lock);
				st = STATUS_NO_MEMORY;
				goto refuse;
			}
		}

		spin_lock_irqsave(&conn->lock, flags);
		conn->port_context = port_context;
		conn->established = true;
		conn->server_pid = proc ? (u32)(uintptr_t)gb_ps_process_id(proc) :
					  (u32)(uintptr_t)gb_ps_encode_cid(task_tgid_vnr(current));
		conn->server_tid = thrd ? (u32)(uintptr_t)gb_ps_thread_id(thrd) :
					  (u32)(uintptr_t)gb_ps_encode_cid(task_pid_vnr(current));
		conn->server_session_id = proc ? gb_ps_process_session_id(proc) : 0U;
		if (proc && !conn->server_proc && gb_ps_reference(proc))
			conn->server_proc = proc;
		if (crep) {
			crep->conn_id = conn->id;
			crep->conn = conn;
			gb_alpc_conn_get(conn);
			crep->msg_id = conn->connect_msg_id;
			crep->msg_type = GB_LPC_CONNECTION_REPLY;
			crep->sender_pid = conn->server_pid;
			crep->sender_tid = conn->server_tid;
			crep->port_context = READ_ONCE(conn->client_port_handle);
			crep->message_context = conn->connect_msg_ctx;
			crep->view_file = sa.view_file;
			crep->view_offset = sa.view_off;
			crep->view_size = sa.view_sz;
			gb_alpc_move_handles(crep->handles, &crep->handle_cnt, &sa);
			crep->data = reply_data;
			crep->data_len = reply_len;
			reply_data = NULL;
		} else {
			atomic_inc(&conn->to_client); /* the reply counts, though the connecting call takes it */
			conn->connect_reply = reply_data;
			conn->connect_reply_len = reply_len;
			conn->server_view_file = sa.view_file;
			conn->server_view_off = sa.view_off;
			conn->server_view_size = sa.view_sz;
			gb_alpc_move_handles(conn->server_handles, &conn->server_handle_cnt, &sa);
			reply_data = NULL;
		}
		smp_store_release(&conn->connect_state, 1);
		spin_unlock_irqrestore(&conn->lock, flags);
		mutex_unlock(&gb_alpc_lock);
		gb_alpc_leave_view(listen_port, &sa, gb_alpc_is_kptr(from_kernel, conn_attr_ptr));
		if (crep)
			gb_alpc_inbox_push(conn->client_inbox, crep);
		wake_up_interruptible_all(&conn->connect_wq);
	}
	goto done;

refuse:
	spin_lock_irqsave(&conn->lock, flags);
	if (!conn->refuse_reason) {
		conn->refuse_reason = 2U; /* accept_err */
		conn->refuse_pid = task_tgid_vnr(current);
		conn->refuse_status = st;
	}
	spin_unlock_irqrestore(&conn->lock, flags);
	gb_alpc_abort_connect(conn);
	gb_alpc_notify_async_connect_failed(conn);
	if (h)
		gb_ob_close_handle(h);
	gb_alpc_send_attrs_put(&sa);
	kfree(reply_data);
done:
	if (unlikely(gb_trace_session && from_kernel))
		pr_info("glassbone[alpc]: kaccept accept=%u msg_id=%u reply_len=%u port_ctx=%llx h=%px st=%08x\n",
			(u32)accept, pm.message_id, reply_len,
			(unsigned long long)port_context, h, (u32)st);
	if (srv_obj)
		gb_ob_dereference(srv_obj);
	gb_ob_dereference(listen_obj);
	gb_alpc_conn_put(conn);
	gb_alpc_reap_views();
	return st;
}

/* A listener connection port and its accepted server communication ports
 * share the same inbox and can manage/send each other's port sections and views.
 * Two distinct client connections on the same listener remain isolated. */
static bool gb_alpc_same_port_group(struct gb_alpc_port *a, struct gb_alpc_port *b)
{
	if (!a || !b)
		return false;
	if (a == b)
		return true;
	if (!a->inbox || a->inbox != b->inbox)
		return false;
	return a->kind == GB_ALPC_CONNECTION || b->kind == GB_ALPC_CONNECTION;
}

static bool gb_alpc_has_view(struct gb_alpc_port *port, struct gb_alpc_view *view, bool kernel)
{
	return !view->leaving && gb_alpc_owned(&view->owner, kernel) &&
	       gb_alpc_same_port_group(port, view->owner.port);
}

static NTSTATUS gb_alpc_read_send_attrs(bool from_kernel, bool wow, struct gb_alpc_port *port,
					u64 send_attr_ptr, u32 default_sec_level,
					struct gb_alpc_send_attrs *out)
{
	struct gb_alpc_attr_hdr_u hdr;
	u32 off = 0;

	memset(out, 0, sizeof(*out));
	if (!send_attr_ptr)
		return STATUS_SUCCESS;
	if (gb_alpc_copy_in(from_kernel, &hdr, send_attr_ptr, sizeof(hdr)))
		return STATUS_ACCESS_VIOLATION;
	if (hdr.valid & ~hdr.allocated)
		return STATUS_INVALID_PARAMETER;
	if ((hdr.valid & GB_ALPC_ATTR_SECURITY) &&
		gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_SECURITY, &off)) {
		struct gb_alpc_sec_attr_u sa;
		struct gb_alpc_sec_ctx *ctx;
		bool found = false, dyn = false;
		PVOID tok = NULL;
		u32 lvl = GB_SEC_IMPERSONATION;

		if (gb_alpc_attr_in(from_kernel, wow, GB_ALPC_ATTR_SECURITY, &sa, send_attr_ptr + off))
			return STATUS_ACCESS_VIOLATION;
		if (sa.context_handle == (u64)(s64)-2) {
			/*
			 * Empirically verified on Windows 11 x64 (and used by msrpc.sys):
			 * ALPC_CREATE_SECURITY_CONTEXT sentinel (-2) creates an inline
			 * per-message security context from pQoS (or SecurityAnonymous if
			 * pQoS == NULL). Combining with ALPC_SECFLG_RELEASE_HANDLE (0x10000)
			 * returns STATUS_INVALID_HANDLE.
			 */
			PETHREAD thr = gb_ps_current_thread();
			PEPROCESS prc = gb_ps_current_process();
			u32 cur_lvl = GB_SEC_IMPERSONATION;
			bool bad_imp = false;

			if (sa.flags & 0x10000U)
				return STATUS_INVALID_HANDLE;
			if (sa.qos_ptr) {
				struct {
					u32 length, level;
					u8 tracking, effective_only;
					u16 pad;
				} qos;

				if (gb_alpc_copy_in(from_kernel, &qos, sa.qos_ptr, sizeof(qos)))
					return STATUS_ACCESS_VIOLATION;
				if (qos.level > GB_SEC_DELEGATION)
					return STATUS_BAD_IMPERSONATION_LEVEL;
				lvl = min_t(u32, qos.level, GB_SEC_IMPERSONATION);
			} else {
				/*
				 * Empirically verified on Windows 11 x64: ContextHandle == -2
				 * (ALPC_CREATE_SECURITY_CONTEXT) with pQoS == NULL inherits the
				 * port/connection SecurityQos ImpersonationLevel (e.g.
				 * SecurityIdentification=1 for dwm.exe -> CoreMessagingRegistrar,
				 * or SecurityAnonymous=0 when PortAttributes was omitted).
				 */
				lvl = min_t(u32, default_sec_level, GB_SEC_IMPERSONATION);
			}
			if (unlikely(gb_trace_session) && lvl == GB_SEC_ANONYMOUS &&
			    default_sec_level > GB_SEC_ANONYMOUS)
				pr_info_ratelimited("glassbone[alpc]: sec_ctx=-2 downgrade pid=%d flags=%#x qos=%llx def_lvl=%u -> lvl=%u\n",
						    task_tgid_vnr(current), sa.flags,
						    (unsigned long long)sa.qos_ptr,
						    default_sec_level, lvl);
			if (thr)
				tok = gb_se_reference_impersonation_token(
					thr, NULL, NULL, &cur_lvl);
			if (tok)
				bad_imp = cur_lvl < GB_SEC_IMPERSONATION;
			if (!tok && prc)
				tok = gb_se_reference_primary_token(prc);
			out->sec_token = tok;
			out->sec_level = min(lvl, cur_lvl);
			out->sec_bad_imp = (lvl != GB_SEC_ANONYMOUS) && bad_imp;
			out->has_sec_ctx = true;
		} else if (sa.context_handle) {
			bool bad_imp = false;

			mutex_lock(&gb_alpc_lock);
			list_for_each_entry(ctx, &gb_alpc_sec_ctxs, node) {
				bool port_ok = !port || ctx->port == port ||
					       (ctx->port && port->inbox &&
						ctx->port->inbox == port->inbox);

				if (ctx->id == sa.context_handle && !ctx->revoked && port_ok) {
					found = true;
					dyn = ctx->dynamic_tracking;
					lvl = ctx->level;
					bad_imp = ctx->bad_imp;
					if (!dyn && ctx->token) {
						gb_ob_reference(ctx->token);
						tok = ctx->token;
					}
					break;
				}
			}
			mutex_unlock(&gb_alpc_lock);
			if (!found) {
				if (unlikely(gb_trace_session))
					pr_info_ratelimited("glassbone[alpc]: bad-sec-attr pid=%d flags=%#x qos=%llx ctx=%llx kind=%u\n",
							    task_tgid_vnr(current), sa.flags,
							    (unsigned long long)sa.qos_ptr,
							    (unsigned long long)sa.context_handle,
							    port ? (u32)port->kind : 99U);
				return STATUS_INVALID_HANDLE;
			}
			if (dyn) {
				PETHREAD thr = gb_ps_current_thread();
				PEPROCESS prc = gb_ps_current_process();
				u32 cur_lvl = GB_SEC_IMPERSONATION;

				if (thr)
					tok = gb_se_reference_impersonation_token(
						thr, NULL, NULL, &cur_lvl);
				if (tok)
					bad_imp = cur_lvl < GB_SEC_IMPERSONATION;
				if (!tok && prc)
					tok = gb_se_reference_primary_token(prc);
				lvl = min(lvl, cur_lvl);
			}
			out->sec_token = tok;
			out->sec_level = lvl;
			out->sec_bad_imp = bad_imp;
			out->has_sec_ctx = true;
		} else {
			/*
			 * Empirically verified on Windows 11 x64: sending a valid
			 * ALPC_MESSAGE_SECURITY_ATTRIBUTE with ContextHandle == 0
			 * returns STATUS_INVALID_HANDLE (0xC0000008).
			 */
			if (unlikely(gb_trace_session))
				pr_info_ratelimited("glassbone[alpc]: zero-sec-attr pid=%d flags=%#x qos=%llx kind=%u\n",
						    task_tgid_vnr(current), sa.flags,
						    (unsigned long long)sa.qos_ptr,
						    port ? (u32)port->kind : 99U);
			return STATUS_INVALID_HANDLE;
		}
	}
	if ((hdr.valid & GB_ALPC_ATTR_CONTEXT) &&
		gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_CONTEXT, &off)) {
		struct gb_alpc_ctx_attr_u ctx;

		if (gb_alpc_attr_in(from_kernel, wow, GB_ALPC_ATTR_CONTEXT, &ctx, send_attr_ptr + off)) {
			gb_alpc_send_attrs_put(out);
			return STATUS_ACCESS_VIOLATION;
		}
		out->msg_ctx = ctx.message_context;
		out->ctx_ptr = send_attr_ptr + off;
		/* It is written again once the message has its number: see gb_alpc_return_context. */
		if (gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_CONTEXT, out->ctx_ptr, &ctx)) {
			gb_alpc_send_attrs_put(out);
			return STATUS_ACCESS_VIOLATION;
		}
	}
	if ((hdr.valid & GB_ALPC_ATTR_HANDLE) &&
		gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_HANDLE, &off)) {
		struct gb_alpc_handle_attr_u ha;

		if (gb_alpc_attr_in(from_kernel, wow, GB_ALPC_ATTR_HANDLE, &ha, send_attr_ptr + off)) {
			gb_alpc_send_attrs_put(out);
			return STATUS_ACCESS_VIOLATION;
		}
		if (ha.flags & GB_ALPC_HANDLEFLG_INDIRECT) {
			u32 cnt = ha.object_type;
			u32 i;

			if (!ha.handle || cnt == 0U || cnt > GB_ALPC_MAX_ATTACHED_HANDLES) {
				gb_alpc_send_attrs_put(out);
				return STATUS_INVALID_PARAMETER;
			}
			/* Windows 11 x64 indirect handle arrays use 16-byte ALPC_HANDLE_ATTR32 entries. */
			for (i = 0; i < cnt; i++) {
				struct gb_alpc_handle_attr32_u e;
				HANDLE src_h;
				PVOID hobj = NULL;
				ACCESS_MASK granted = 0;
				NTSTATUS st;

				if (gb_alpc_copy_in(from_kernel, &e,
						    ha.handle + (u64)i * sizeof(e), sizeof(e))) {
					gb_alpc_send_attrs_put(out);
					return STATUS_ACCESS_VIOLATION;
				}
				src_h = (HANDLE)(uintptr_t)e.handle;
				if (!src_h || (!from_kernel && gb_ob_is_kernel_handle(src_h))) {
					gb_alpc_send_attrs_put(out);
					return STATUS_INVALID_HANDLE;
				}
				st = gb_ob_reference_by_handle(src_h, NULL, &hobj, &granted);
				if (!NT_SUCCESS(st)) {
					gb_alpc_send_attrs_put(out);
					return st;
				}
				out->handles[out->handle_cnt].obj = hobj;
				out->handles[out->handle_cnt].access =
					(e.flags & GB_ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) ?
					granted :
					(e.desired_access ? (e.desired_access & granted) : granted);
				out->handles[out->handle_cnt].flags =
					e.flags & ~GB_ALPC_HANDLEFLG_INDIRECT;
				out->handles[out->handle_cnt].obj_type = gb_alpc_obj_type_code(hobj);
				out->handle_cnt++;
			}
		} else if (ha.handle) {
			HANDLE src_h = (HANDLE)(uintptr_t)ha.handle;
			PVOID hobj = NULL;
			ACCESS_MASK granted = 0;
			NTSTATUS st;

			if (!from_kernel && gb_ob_is_kernel_handle(src_h)) {
				gb_alpc_send_attrs_put(out);
				return STATUS_INVALID_HANDLE;
			}
			st = gb_ob_reference_by_handle(src_h, NULL, &hobj, &granted);
			if (!NT_SUCCESS(st)) {
				gb_alpc_send_attrs_put(out);
				return st;
			}
			out->handles[0].obj = hobj;
			out->handles[0].access =
				(ha.flags & GB_ALPC_HANDLEFLG_DUPLICATE_SAME_ACCESS) ?
				granted :
				(ha.desired_access ? (ha.desired_access & granted) : granted);
			out->handles[0].flags = ha.flags;
			out->handles[0].obj_type = gb_alpc_obj_type_code(hobj);
			out->handle_cnt = 1U;
		}
	}
	if ((hdr.valid & GB_ALPC_ATTR_VIEW) &&
		gb_alpc_attr_offset(wow, hdr.allocated, GB_ALPC_ATTR_VIEW, &off)) {
		struct gb_alpc_view_attr_u va;
		struct gb_alpc_view *v;
		bool kernel = gb_alpc_is_kptr(from_kernel, send_attr_ptr);
		NTSTATUS st = GB_STATUS_INVALID_VIEW_SIZE;

		if (!port) {
			gb_alpc_send_attrs_put(out);
			return GB_STATUS_INVALID_VIEW_SIZE;
		}
		if (gb_alpc_attr_in(from_kernel, wow, GB_ALPC_ATTR_VIEW, &va, send_attr_ptr + off)) {
			gb_alpc_send_attrs_put(out);
			return STATUS_ACCESS_VIOLATION;
		}
		out->unmap_existing = va.flags & GB_ALPC_VIEWFLG_UNMAP_EXISTING;
		/* Without a section nothing goes along: this is only about the message that is given back. */
		if (!va.section_handle)
			return STATUS_SUCCESS;
		mutex_lock(&gb_alpc_lock);
		list_for_each_entry(v, &gb_alpc_views, node) {
			u64 rel = va.view_base - v->base;

			if (!gb_alpc_has_view(port, v, kernel) || va.view_base < v->base ||
				rel >= v->size || va.view_size > v->size - rel)
				continue;
			out->view_file = get_file(v->file);
			out->view_off = v->offset + rel;
			out->view_sz = va.view_size ?: v->size - rel;
			out->auto_release = va.flags & GB_ALPC_VIEWFLG_AUTO_RELEASE;
			out->own_view = v->base;
			st = STATUS_SUCCESS;
			break;
		}
		mutex_unlock(&gb_alpc_lock);
		if (!NT_SUCCESS(st)) {
			if (unlikely(gb_trace_session))
				pr_info("glassbone[alpc]: bad-view-attr pid=%d kind=%u k=%u va_flags=%#x sec=%llx base=%llx sz=%llx\n",
					task_tgid_vnr(current), (u32)port->kind,
					kernel ? 1U : 0U, va.flags,
					(unsigned long long)va.section_handle,
					(unsigned long long)va.view_base,
					(unsigned long long)va.view_size);
			gb_alpc_send_attrs_put(out);
		}
		return st;
	}
	return STATUS_SUCCESS;
}

static struct gb_alpc_msg *gb_alpc_pop_matching(struct gb_alpc_inbox *in, u32 hdr_len,
						u64 only_conn_id,
						size_t max_total, size_t *too_small_need)
{
	struct gb_alpc_msg *m;
	unsigned long flags;

	*too_small_need = 0;
	spin_lock_irqsave(&in->lock, flags);
	list_for_each_entry(m, &in->msgs, node) {
		if (only_conn_id && m->conn_id != only_conn_id)
			continue;
		if (hdr_len + m->data_len > max_total) {
			*too_small_need = hdr_len + m->data_len;
			spin_unlock_irqrestore(&in->lock, flags);
			return NULL;
		}
		list_del(&m->node);
		spin_unlock_irqrestore(&in->lock, flags);
		return m;
	}
	spin_unlock_irqrestore(&in->lock, flags);
	return NULL;
}

/* Where a receive wants its message */
struct gb_alpc_receiver {
	bool   from_kernel, wow;
	u32    header;
	size_t most;
	u64    message, length, attributes, port_context;
};

/*
 * The next message for the port, if there is one. The sender may have gone since it was sent. Nobody would hear an answer then, and
 * for a request to connect there is nothing to accept: it is as if it had never come, and no error of the receiver.
 */
static bool gb_alpc_receive_next(const struct gb_alpc_receiver *to, struct gb_alpc_port *port, u64 only_conn, size_t *need, NTSTATUS *st)
{
	struct gb_alpc_msg *m;

	while ((m = gb_alpc_pop_matching(port->inbox, to->header, only_conn, to->most, need))) {
		*st = gb_alpc_deliver_msg(to->from_kernel, to->wow, to->header, port, m, to->message, to->length, to->attributes,
					  to->most);
		if (*st == GB_ALPC_SENDER_IS_GONE) {
			gb_alpc_msg_free(m);
			continue;
		}
		if (NT_SUCCESS(*st) && to->port_context &&
		    gb_alpc_copy_out(to->from_kernel, to->port_context, &m->port_context, sizeof(m->port_context)))
			*st = STATUS_ACCESS_VIOLATION;
		gb_alpc_end_receive(port, m, *st);
		return true;
	}
	return false;
}

static bool gb_alpc_inbox_has_matching(struct gb_alpc_inbox *in, u64 only_conn_id)
{
	struct gb_alpc_msg *m;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&in->lock, flags);
	if (in->closed) {
		spin_unlock_irqrestore(&in->lock, flags);
		return true;
	}
	list_for_each_entry(m, &in->msgs, node) {
		if (!only_conn_id || m->conn_id == only_conn_id) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&in->lock, flags);
	return found;
}

/*
 * NtAlpcSendWaitReceivePort(HANDLE PortHandle, ULONG Flags, PPORT_MESSAGE SendMessage,
 *                           PALPC_MESSAGE_ATTRIBUTES SendAttr, PPORT_MESSAGE ReceiveMessage,
 *                           PSIZE_T BufferLength, PALPC_MESSAGE_ATTRIBUTES RecvAttr,
 *                           PLARGE_INTEGER Timeout)
 */
/* What a message is: with ALPC its header says it, before ALPC the call did. */
enum gb_alpc_sends {
	GB_ALPC_SENDS_ANY,
	GB_LPC_SENDS_NOTE,
	GB_LPC_SENDS_QUESTION,
	GB_LPC_SENDS_ANSWER,
};

static NTSTATUS gb_alpc_swr_impl(bool from_kernel, const u64 *a, u64 port_ctx_out_ptr, enum gb_alpc_sends what);

NTSTATUS gb_svc_NtAlpcSendWaitReceivePort(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_swr_impl(false, a, 0, GB_ALPC_SENDS_ANY);
}

NTSTATUS gb_alpc_NtAlpcSendWaitReceivePort(bool from_kernel, const u64 *a)
{
	return gb_alpc_swr_impl(from_kernel, a, 0, GB_ALPC_SENDS_ANY);
}

/* ---- The port calls from before ALPC, as samples/old_ports measured them on Windows 11 ---- */

static NTSTATUS gb_lpc_call(u64 port, u32 flags, u64 send, enum gb_alpc_sends what, u64 receive, u64 context, u64 timeout)
{
	const u64 a[11] = { [0] = port, [1] = flags, [2] = send, [4] = receive, [7] = timeout };

	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)port))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_swr_impl(false, a, context, what);
}

/* The header of a message to send: its number and type count only for an answer. */
static NTSTATUS gb_lpc_check_header(const struct gb_alpc_port *port, struct gb_port_message_u *pm, enum gb_alpc_sends what)
{
	if (GB_PORT_MESSAGE_LEN + pm->data_length > pm->total_length)
		return STATUS_INVALID_PARAMETER;
	if (GB_PORT_MESSAGE_LEN + pm->data_length > port->max_msg_len)
		return GB_STATUS_PORT_MESSAGE_TOO_LONG;
	if (what == GB_LPC_SENDS_NOTE) {
		if (pm->type & GB_LPC_TYPE_MASK)
			return STATUS_INVALID_PARAMETER;
		pm->type = GB_LPC_DATAGRAM;
	}
	if (what != GB_LPC_SENDS_ANSWER)
		pm->message_id = 0;
	return STATUS_SUCCESS;
}

/* NtReplyWaitReceivePort(Port, PortContext, ReplyMessage, ReceiveMessage) */
NTSTATUS gb_svc_NtReplyWaitReceivePort(const u64 *a)
{
	return a[3] ? gb_lpc_call(a[0], 0, a[2], GB_LPC_SENDS_ANSWER, a[3], a[1], 0) : STATUS_INVALID_PARAMETER;
}

/* NtReplyWaitReceivePortEx(Port, PortContext, ReplyMessage, ReceiveMessage, Timeout) */
NTSTATUS gb_svc_NtReplyWaitReceivePortEx(const u64 *a)
{
	return a[3] ? gb_lpc_call(a[0], 0, a[2], GB_LPC_SENDS_ANSWER, a[3], a[1], a[4]) : STATUS_INVALID_PARAMETER;
}

/* NtRequestWaitReplyPort(Port, RequestMessage, ReplyMessage) */
NTSTATUS gb_svc_NtRequestWaitReplyPort(const u64 *a)
{
	const NTSTATUS st = gb_lpc_call(a[0], GB_ALPC_MSGFLG_SYNC_REQUEST, a[1], GB_LPC_SENDS_QUESTION, a[2], 0, 0);

	return st == GB_STATUS_REQUEST_CANCELED || st == GB_STATUS_MESSAGE_LOST ? GB_STATUS_REPLY_LOST : st;
}

/* NtRequestPort(Port, RequestMessage) */
NTSTATUS gb_svc_NtRequestPort(const u64 *a)
{
	return a[1] ? gb_lpc_call(a[0], 0, a[1], GB_LPC_SENDS_NOTE, 0, 0, 0) : STATUS_ACCESS_VIOLATION;
}

/* NtReplyPort(Port, ReplyMessage) */
NTSTATUS gb_svc_NtReplyPort(const u64 *a)
{
	return a[1] ? gb_lpc_call(a[0], 0, a[1], GB_LPC_SENDS_ANSWER, 0, 0, 0) : STATUS_ACCESS_VIOLATION;
}

/* NtListenPort(Port, ConnectionRequest): other messages that come are thrown away. */
NTSTATUS gb_svc_NtListenPort(const u64 *a)
{
	struct gb_port_message_u pm;
	NTSTATUS st;

	do {
		st = a[1] ? gb_lpc_call(a[0], 0, 0, GB_LPC_SENDS_ANSWER, a[1], 0, 0) : STATUS_ACCESS_VIOLATION;
		if (st == STATUS_SUCCESS && gb_alpc_header_in(false, GB_PORT_MESSAGE_LEN, &pm, a[1]))
			st = STATUS_ACCESS_VIOLATION;
	} while (st == STATUS_SUCCESS && (pm.type & GB_LPC_TYPE_MASK) != GB_LPC_CONNECTION_REQUEST);
	return st;
}

/* NtCompleteConnectPort(Port): the client goes on as soon as it is accepted, so nothing is left to do here. */
NTSTATUS gb_svc_NtCompleteConnectPort(const u64 *a)
{
	return STATUS_SUCCESS;
}

/* NtImpersonateClientOfPort(Port, Message) */
NTSTATUS gb_svc_NtImpersonateClientOfPort(const u64 *a)
{
	const u64 b[3] = { a[0], a[1], 0 };
	const NTSTATUS st = gb_svc_NtAlpcImpersonateClientOfPort(b);

	return st == GB_STATUS_INVALID_MESSAGE ? GB_STATUS_REPLY_MESSAGE_MISMATCH : st;
}

/* NtReadRequestData and NtWriteRequestData: memory of the client that a message names. Windows 11 does not do it either. */
NTSTATUS gb_svc_NtReadRequestData(const u64 *a)
{
	return STATUS_NOT_SUPPORTED;
}

/* NtQueryInformationPort(Port, Class, Buffer, Length, ReturnLength): there is nothing to know, but the port has to exist. */
NTSTATUS gb_svc_NtQueryInformationPort(const u64 *a)
{
	PVOID port;
	NTSTATUS st = gb_ob_reference_by_handle((HANDLE)(uintptr_t)a[0], gb_alpc_port_type, &port, NULL);

	if (NT_SUCCESS(st))
		gb_ob_dereference(port);
	return st;
}

/*
 * A sender finds the numbers of its message in the context attribute it sent, its header stays as
 * it is. NtAlpcCancelMessage takes that attribute, and rpcrt4 waits for the numbers before it
 * cancels a call; so they are there before the receiver can see the message.
 */
static void gb_alpc_return_context(bool from_kernel, bool wow, const struct gb_alpc_send_attrs *sa,
				   const struct gb_alpc_port *port, u32 msg_id, u32 callback_id)
{
	const struct gb_alpc_ctx_attr_u ctx = {
		.port_context = port->kind == GB_ALPC_CLIENT_COMM && port->conn ?
				READ_ONCE(port->conn->client_port_handle) : port->port_context,
		.message_context = sa->msg_ctx,
		.message_id = msg_id,
		.callback_id = callback_id,
	};

	if (sa->ctx_ptr)
		gb_alpc_attr_out(from_kernel, wow, GB_ALPC_ATTR_CONTEXT, sa->ctx_ptr, &ctx);
}

/*
 * Queues a request whose number its sender knows already. A cancel may have come in between and
 * found nothing in the queue.
 */
static void gb_alpc_push_known(struct gb_alpc_inbox *in, struct gb_alpc_msg *msg, u32 id)
{
	const struct gb_alpc_awaiting *aw;
	bool wanted = false;

	gb_alpc_inbox_push(in, msg);
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(aw, &gb_alpc_awaiting_list, node)
		wanted |= aw->msg_id == id && !aw->canceled;
	mutex_unlock(&gb_alpc_lock);
	if (!wanted)
		gb_alpc_cancel_queued(in, id, true);
}

/* ---- Waiting for the answer to a request ---- */

static struct gb_alpc_sync_waiter *gb_alpc_new_waiter(u32 msg_id, u64 conn_id, struct gb_alpc_inbox *dst,
						      struct gb_alpc_inbox *replies)
{
	struct gb_alpc_sync_waiter *sw = kzalloc(sizeof(*sw), GFP_KERNEL);

	if (!sw)
		return NULL;
	INIT_LIST_HEAD(&sw->node);
	INIT_LIST_HEAD(&sw->held_node);
	init_waitqueue_head(&sw->wq);
	sw->msg_id = msg_id;
	sw->conn_id = conn_id;
	sw->request_inbox = dst;
	sw->reply_inbox = replies;
	gb_alpc_inbox_get(dst);
	gb_alpc_inbox_get(replies);
	return sw;
}

static void gb_alpc_free_waiter(struct gb_alpc_sync_waiter *sw)
{
	if (sw->reply)
		gb_alpc_msg_free(sw->reply);
	gb_alpc_inbox_put(sw->request_inbox);
	gb_alpc_inbox_put(sw->reply_inbox);
	kfree(sw);
}

/* Nobody waits any more. */
static void gb_alpc_unlist_waiter(struct gb_alpc_sync_waiter *sw)
{
	mutex_lock(&gb_alpc_lock);
	list_del_init(&sw->node);
	list_del_init(&sw->held_node);
	mutex_unlock(&gb_alpc_lock);
	if (!sw->reply)
		gb_alpc_cancel_request(sw->request_inbox, sw->msg_id);
}

static void gb_alpc_drop_waiter(void *held)
{
	gb_alpc_unlist_waiter(held);
	gb_alpc_free_waiter(held);
}

/* A signal of Linux may take the thread away in between: the request stays, and the thread comes back here for its answer. */
static NTSTATUS gb_alpc_await_reply(const struct gb_alpc_receiver *to, struct gb_alpc_port *port,
				    struct gb_alpc_sync_waiter *sw, const s64 *timeout)
{
	ktime_t deadline = 0;
	NTSTATUS st;
	int rc;

	if (timeout && !gb_ke_compute_deadline(*timeout, &deadline))
		rc = READ_ONCE(sw->done) ? 0 : -ETIME;
	else
		rc = wait_event_interruptible_hrtimeout(sw->wq, READ_ONCE(sw->done) || gb_alpc_kthread_stopping(),
							timeout ? ktime_sub(deadline, ktime_get()) : KTIME_MAX);
	if (rc == -ERESTARTSYS && !to->from_kernel) {
		mutex_lock(&gb_alpc_lock);
		sw->owner = task_tgid(current);
		list_move(&sw->held_node, &gb_alpc_held_waiters);
		mutex_unlock(&gb_alpc_lock);
		if (gb_service_hold(sw, gb_alpc_drop_waiter))
			return GB_STATUS_KERNEL_APC;
	}
	gb_alpc_unlist_waiter(sw);
	if (sw->reply) {
		sw->reply->message_context = sw->message_context;
		st = gb_alpc_deliver_msg(to->from_kernel, to->wow, to->header, port, sw->reply, to->message, to->length,
					 to->attributes, to->most);
		if (st == GB_ALPC_SENDER_IS_GONE)
			st = GB_STATUS_PORT_DISCONNECTED;
	} else {
		st = sw->err ? sw->err : rc == -ETIME ? STATUS_TIMEOUT : GB_STATUS_KERNEL_APC;
	}
	gb_alpc_free_waiter(sw);
	return st;
}

static NTSTATUS gb_alpc_swr_impl(bool from_kernel, const u64 *a, u64 port_ctx_out_ptr, enum gb_alpc_sends what)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	u32 flags = (u32)a[1];
	const bool wow = flags & GB_ALPC_MSGFLG_WOW64_CALL;
	const u32 hdr_len = gb_alpc_header_len(flags);
	u64 send_msg_ptr = a[2];
	u64 send_attr_ptr = a[3];
	u64 recv_msg_ptr = a[4];
	u64 buf_len_ptr = a[5];
	u64 recv_attr_ptr = a[6];
	u64 to_ptr = a[7];
	s64 to_val = 0;
	const s64 *timeout = NULL;
	size_t max_total = GB_MAX_PORT_MESSAGE_TOTAL;
	PVOID port_obj = NULL;
	struct gb_alpc_port *port;
	struct gb_alpc_sync_waiter *sw;
	struct gb_alpc_receiver to = {
		.from_kernel = from_kernel, .wow = wow, .header = hdr_len, .message = recv_msg_ptr,
		.length = buf_len_ptr, .attributes = recv_attr_ptr, .port_context = port_ctx_out_ptr,
	};
	NTSTATUS st = STATUS_SUCCESS;

	if (to_ptr) {
		if (gb_alpc_copy_in(from_kernel, &to_val, to_ptr, sizeof(to_val)))
			return STATUS_ACCESS_VIOLATION;
		if (!from_kernel)
			gb_service_time_left(&to_val);
		timeout = &to_val;
	}
	if (buf_len_ptr) {
		if (gb_alpc_copy_in(from_kernel, &max_total, buf_len_ptr, sizeof(max_total)))
			return STATUS_ACCESS_VIOLATION;
	}
	to.most = max_total;
	sw = from_kernel ? NULL : gb_service_held();

	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st)) {
		if (sw)
			gb_alpc_drop_waiter(sw);
		return st;
	}
	port = port_obj;
	if (sw) {
		st = gb_alpc_await_reply(&to, port, sw, timeout);
		gb_ob_dereference(port_obj);
		return st;
	}
	if (!from_kernel && port->kind == GB_ALPC_CONNECTION &&
	    port->owner_proc && gb_ps_current_process() != port->owner_proc) {
		gb_ob_dereference(port_obj);
		return STATUS_ACCESS_DENIED;
	}

	if (send_msg_ptr && (from_kernel || !gb_service_step_is_over())) {
		struct gb_port_message_u pm;
		u8 *payload = NULL;
		struct gb_alpc_send_attrs sa = { };
		struct gb_alpc_awaiting *aw = NULL, *late = NULL, *iter;

		if (gb_alpc_header_in(from_kernel, hdr_len, &pm, send_msg_ptr)) {
			gb_ob_dereference(port_obj);
			return STATUS_ACCESS_VIOLATION;
		}
		if (what != GB_ALPC_SENDS_ANY)
			st = gb_lpc_check_header(port, &pm, what);
		else if (pm.data_length > GB_MAX_PORT_MESSAGE_TOTAL - hdr_len)
			st = STATUS_INVALID_PARAMETER;
		if (st) {
			gb_ob_dereference(port_obj);
			return st;
		}
		if (pm.data_length > 0) {
			payload = kmalloc(pm.data_length, GFP_KERNEL);
			if (!payload) {
				gb_ob_dereference(port_obj);
				return STATUS_NO_MEMORY;
			}
			if (gb_alpc_copy_in(from_kernel, payload, (send_msg_ptr +
									    hdr_len), pm.data_length)) {
				kfree(payload);
				gb_ob_dereference(port_obj);
				return STATUS_ACCESS_VIOLATION;
			}
		}
		st = gb_alpc_read_send_attrs(from_kernel, wow, port, send_attr_ptr,
					     (port->kind == GB_ALPC_CLIENT_COMM && port->conn) ?
					     port->conn->client_impersonation_level :
					     GB_SEC_ANONYMOUS, &sa);
		if (!NT_SUCCESS(st)) {
			kfree(payload);
			gb_ob_dereference(port_obj);
			return st;
		}

		/* Check if this send is a REPLY to a previously received message_id. */
		if (pm.message_id != 0) {
			mutex_lock(&gb_alpc_lock);
			list_for_each_entry(iter, &gb_alpc_awaiting_list, node) {
				if (iter->msg_id == pm.message_id) {
					if (!iter->sender.delivered ||
					    !gb_alpc_receiver_matches(port, iter)) {
						st = GB_STATUS_REPLY_MESSAGE_MISMATCH;
						break;
					}
					list_del(&iter->node);
					if (sa.unmap_existing) {
						struct gb_alpc_view *view = gb_alpc_view_of_message(port, pm.message_id);

						if (view)
							gb_alpc_mark_view(view);
					}
					if (iter->canceled) {
						late = iter;
						st = GB_STATUS_REQUEST_CANCELED;
					} else {
						aw = iter;
					}
					break;
				}
			}
			mutex_unlock(&gb_alpc_lock);
			if (late)
				gb_alpc_awaiting_put(late);
			if (aw || late)
				gb_alpc_reap_views();
		}
		if (what == GB_LPC_SENDS_ANSWER && !aw)
			st = GB_STATUS_INVALID_MESSAGE;

		/* The executive originates error and connection notifications. */
		if (st || (!aw && ((pm.type & GB_LPC_TYPE_MASK) == GB_LPC_ERROR_EVENT ||
				  (pm.type & GB_LPC_TYPE_MASK) == GB_LPC_CONNECTION_REQUEST))) {
			kfree(payload);
			gb_alpc_send_attrs_put(&sa);
			gb_ob_dereference(port_obj);
			return st ? st : GB_STATUS_REPLY_MESSAGE_MISMATCH;
		}
		if (aw) {
			struct gb_alpc_msg *rep = kzalloc(sizeof(*rep), GFP_KERNEL);
			struct gb_alpc_sync_waiter *found_sw = NULL;

			u32 rep_w[8] = { };
			u64 rep_pctx = 0;
			u32 rep_mid = aw->msg_id;
			bool do_krep_log = false;

			if (!rep) {
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				gb_alpc_awaiting_put(aw);
				gb_ob_dereference(port_obj);
				return STATUS_NO_MEMORY;
			}
			rep->conn_id = aw->conn_id;
			rep->conn = aw->conn;
			gb_alpc_conn_get(aw->conn);
			rep->msg_id = aw->msg_id;
			rep->callback_id = aw->callback_id ? aw->callback_id : pm.callback_id;
			gb_alpc_return_context(from_kernel, wow, &sa, port, rep->msg_id,
					       rep->callback_id);
			rep->msg_type = GB_LPC_REPLY |
					(gb_alpc_is_kptr(from_kernel, send_msg_ptr) ? GB_LPC_KERNELMODE_MESSAGE : 0U);
			gb_alpc_capture_sender(rep);
			rep->port_context = gb_alpc_answer_context(aw);
			rep->message_context = aw->message_context;
			rep->view_file = sa.view_file;
			rep->view_offset = sa.view_off;
			rep->view_size = sa.view_sz;
			gb_alpc_move_handles(rep->handles, &rep->handle_cnt, &sa);
			gb_alpc_leave_view(port, &sa, gb_alpc_is_kptr(from_kernel, send_attr_ptr));
			rep->data = payload;
			rep->data_len = pm.data_length;
			if (unlikely(gb_trace_session && from_kernel)) {
				static atomic_t krep_logs = ATOMIC_INIT(0);

				if (atomic_inc_return(&krep_logs) <= 40) {
					size_t cp = min_t(size_t, pm.data_length, sizeof(rep_w));

					if (payload && cp)
						memcpy(rep_w, payload, cp);
					rep_pctx = aw->conn ? READ_ONCE(aw->conn->port_context) : 0;
					do_krep_log = true;
				}
			}

			mutex_lock(&gb_alpc_lock);
			{
				struct gb_alpc_delivered_msg *dm, *dm_tmp;

				list_for_each_entry_safe(dm, dm_tmp, &gb_alpc_delivered_msgs, node) {
					if (!dm->is_reply && dm->msg_id == aw->msg_id &&
					    gb_alpc_same_port_group(port, dm->port)) {
						list_del(&dm->node);
						kfree(dm);
						break;
					}
				}
			}
			list_for_each_entry(sw, &gb_alpc_sync_waiters, node) {
				if (sw->msg_id == aw->msg_id && !sw->done) {
					list_del_init(&sw->node);
					found_sw = sw;
					break;
				}
			}
			if (found_sw) {
				if (aw->reply_inbox)
					rep->sequence = (u32)atomic_inc_return(
						gb_alpc_counter(aw->reply_inbox, aw->conn, rep->msg_type));
				found_sw->reply = rep;
				WRITE_ONCE(found_sw->done, true);
				wake_up(&found_sw->wq);
			}
			mutex_unlock(&gb_alpc_lock);

			if (!found_sw) {
				if (!aw->reply_inbox ||
				    (aw->conn && READ_ONCE(aw->conn->disconnected))) {
					gb_alpc_msg_free(rep);
					st = GB_STATUS_PORT_DISCONNECTED;
				} else {
					gb_alpc_inbox_push(aw->reply_inbox, rep);
				}
			}

			if (unlikely(do_krep_log))
				pr_info("glassbone[alpc]: kreply comm=%s id=%u dlen=%u pctx=%llx w=%08x %08x %08x %08x %08x %08x %08x %08x st=%08x\n",
					current->comm, rep_mid, (u32)pm.data_length,
					(unsigned long long)rep_pctx,
					rep_w[0], rep_w[1], rep_w[2], rep_w[3],
					rep_w[4], rep_w[5], rep_w[6], rep_w[7],
					(u32)st);

			gb_alpc_awaiting_put(aw);

			if (!NT_SUCCESS(st)) {
				gb_ob_dereference(port_obj);
				return st;
			}
		} else {
			/* A reply (or ALPC_MSGFLG_RELEASE_MESSAGE on a message_id) with no
			 * awaiting request is never a new outgoing request.
			 * Empirically verified on Windows 11 x64: when a client previously
			 * received a reply with LPC_CONTINUATION_REQUIRED (because the reply
			 * carried a view or handle attribute), calling NtAlpcSendWaitReceivePort
			 * with SendMessage=(LPC_REPLY, msg_id) and flags=0 gives that reply back
			 * and returns STATUS_SUCCESS. */
			if ((pm.type & GB_LPC_TYPE_MASK) == GB_LPC_REPLY ||
			    (pm.message_id != 0 &&
			     (flags & 0x00010000U /* ALPC_MSGFLG_RELEASE_MESSAGE */) != 0)) {
				struct gb_alpc_delivered_msg *dm, *dm_found = NULL;

				if (pm.message_id != 0) {
					mutex_lock(&gb_alpc_lock);
					list_for_each_entry(dm, &gb_alpc_delivered_msgs, node) {
						if (dm->is_reply && dm->msg_id == pm.message_id &&
						    gb_alpc_same_port_group(port, dm->port)) {
							list_del(&dm->node);
							dm_found = dm;
							break;
						}
					}
					if (dm_found && sa.unmap_existing) {
						struct gb_alpc_view *view = gb_alpc_view_of_message(port, pm.message_id);

						if (view)
							gb_alpc_mark_view(view);
					}
					mutex_unlock(&gb_alpc_lock);
				}
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				if (dm_found) {
					st = dm_found->canceled ? GB_STATUS_REQUEST_CANCELED : STATUS_SUCCESS;
					kfree(dm_found);
					gb_alpc_reap_views();
					if (st || !recv_msg_ptr) {
						gb_ob_dereference(port_obj);
						return st;
					}
					goto after_send;
				}
				if ((flags & 0x00010000U /* ALPC_MSGFLG_RELEASE_MESSAGE */) != 0)
					goto after_send;
				gb_ob_dereference(port_obj);
				return GB_STATUS_REPLY_MESSAGE_MISMATCH;
			}
			/* New outgoing request/datagram on a communication port. */
			struct gb_alpc_conn *conn = port->conn;
			bool sync = (flags & GB_ALPC_MSGFLG_SYNC_REQUEST) != 0;
			const u16 sent_type = pm.type & GB_LPC_TYPE_MASK;
			const bool datagram = !sync &&
				(sent_type == GB_LPC_DATAGRAM ||
				 ((flags & GB_ALPC_MSGFLG_RELEASE_MESSAGE) &&
				  sent_type <= GB_LPC_REQUEST));
			bool needs_reply = !datagram;
			struct gb_alpc_inbox *dst_inbox;
			struct gb_alpc_inbox *reply_inbox;
			struct gb_alpc_msg *msg;
			u32 new_id, new_callback;

			if (!conn) {
				if (pm.message_id == 0 && !sync &&
				    port->kind == GB_ALPC_CONNECTION && port->inbox) {
					struct gb_alpc_msg *self_msg;

					self_msg = kzalloc(sizeof(*self_msg), GFP_KERNEL);
					if (!self_msg) {
						kfree(payload);
						gb_alpc_send_attrs_put(&sa);
						gb_ob_dereference(port_obj);
						return STATUS_NO_MEMORY;
					}
					self_msg->msg_id = gb_alpc_alloc_msg_id();
					self_msg->callback_id = gb_alpc_alloc_callback_id();
					gb_alpc_return_context(from_kernel, wow, &sa, port,
							       self_msg->msg_id,
							       self_msg->callback_id);
					self_msg->msg_type = ((pm.type & GB_LPC_TYPE_MASK) ?
						(pm.type & GB_LPC_TYPE_MASK) : GB_LPC_DATAGRAM) |
						(pm.type & GB_LPC_NO_IMPERSONATE) |
						(gb_alpc_is_kptr(from_kernel, send_msg_ptr) ? GB_LPC_KERNELMODE_MESSAGE : 0U);
					gb_alpc_capture_sender(self_msg);
					gb_alpc_apply_send_sec(self_msg, &sa);
					self_msg->port_context = port->port_context;
					self_msg->message_context = sa.msg_ctx;
					self_msg->view_file = sa.view_file;
					self_msg->view_offset = sa.view_off;
					self_msg->view_size = sa.view_sz;
					gb_alpc_move_handles(self_msg->handles, &self_msg->handle_cnt, &sa);
					gb_alpc_leave_view(port, &sa, gb_alpc_is_kptr(from_kernel, send_attr_ptr));
					self_msg->data = payload;
					self_msg->data_len = pm.data_length;
					gb_alpc_inbox_push(port->inbox, self_msg);
					goto after_send;
				}
				if (!(pm.message_id == 0 && sync &&
				      port->kind == GB_ALPC_CONNECTION && port->inbox)) {
					kfree(payload);
					gb_alpc_send_attrs_put(&sa);
					gb_ob_dereference(port_obj);
					return GB_STATUS_REPLY_MESSAGE_MISMATCH;
				}
			}

			/* Fast path for built-in kernel SRM / Power Manager / PDC ports */
			if (conn && conn->is_kernel_pdc) {
				struct gb_alpc_msg *krep = NULL;
				u32 rep_id = pm.message_id ? pm.message_id : gb_alpc_alloc_msg_id();

				if (payload && pm.data_length > 0)
					gb_power_pdc_handle_request(payload, pm.data_length, rep_id);

				if ((sync && recv_msg_ptr) || needs_reply) {
					krep = kzalloc(sizeof(*krep), GFP_KERNEL);
					if (!krep) {
						kfree(payload);
						gb_alpc_send_attrs_put(&sa);
						gb_ob_dereference(port_obj);
						return STATUS_NO_MEMORY;
					}
					krep->msg_type = GB_LPC_REPLY;
					krep->msg_id = rep_id;
					krep->callback_id = pm.callback_id;
					krep->sender_pid = GB_PS_SYSTEM_PROCESS_ID;
					krep->sender_tid = GB_PS_SYSTEM_PROCESS_ID;
					krep->message_context = sa.msg_ctx;
					if (payload && pm.data_length > 0) {
						krep->data = payload;
						krep->data_len = pm.data_length;
						payload = NULL;
					} else {
						krep->data = kzalloc(4, GFP_KERNEL);
						krep->data_len = krep->data ? 4 : 0;
					}
				}
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				if (sync && recv_msg_ptr) {
					krep->sequence = (u32)atomic_inc_return(&conn->to_client);
					st = gb_alpc_deliver_msg(from_kernel, wow, hdr_len, port, krep, recv_msg_ptr,
								 buf_len_ptr, recv_attr_ptr,
								 max_total);
					gb_alpc_msg_free(krep);
					gb_ob_dereference(port_obj);
					return st;
				}
				if (krep)
					gb_alpc_inbox_push(conn->client_inbox, krep);
				if (!recv_msg_ptr) {
					gb_ob_dereference(port_obj);
					return STATUS_SUCCESS;
				}
				goto after_send;
			}
			if (conn && (conn->is_kernel_srm || conn->is_kernel_power)) {
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				if (sync && recv_msg_ptr) {
					struct gb_alpc_msg *krep = kzalloc(sizeof(*krep), GFP_KERNEL);

					if (!krep) {
						gb_ob_dereference(port_obj);
						return STATUS_NO_MEMORY;
					}
					krep->msg_type = GB_LPC_REPLY;
					krep->sender_pid = GB_PS_SYSTEM_PROCESS_ID;
					krep->sender_tid = GB_PS_SYSTEM_PROCESS_ID;
					krep->message_context = sa.msg_ctx;
					krep->data = kzalloc(4, GFP_KERNEL);
					krep->data_len = krep->data ? 4 : 0;
					krep->sequence = (u32)atomic_inc_return(&conn->to_client);
					st = gb_alpc_deliver_msg(from_kernel, wow, hdr_len, port, krep, recv_msg_ptr,
								 buf_len_ptr, recv_attr_ptr,
								 max_total);
					gb_alpc_msg_free(krep);
					gb_ob_dereference(port_obj);
					return st;
				}
				if (!recv_msg_ptr) {
					gb_ob_dereference(port_obj);
					return STATUS_SUCCESS;
				}
			}

			dst_inbox = conn && port->kind != GB_ALPC_CLIENT_COMM ? conn->client_inbox :
				    conn ? conn->server_inbox : port->inbox;
			if ((conn && READ_ONCE(conn->disconnected)) || READ_ONCE(dst_inbox->closed)) {
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				gb_ob_dereference(port_obj);
				return GB_STATUS_PORT_DISCONNECTED;
			}

			reply_inbox = conn && port->kind != GB_ALPC_CLIENT_COMM ? conn->server_inbox :
				      conn ? conn->client_inbox : port->inbox;

			msg = kzalloc(sizeof(*msg), GFP_KERNEL);
			if (!msg) {
				kfree(payload);
				gb_alpc_send_attrs_put(&sa);
				gb_ob_dereference(port_obj);
				return STATUS_NO_MEMORY;
			}
			new_id = gb_alpc_alloc_msg_id();
			msg->conn_id = conn ? conn->id : 0;
			msg->conn = conn;
			gb_alpc_conn_get(conn);
			msg->msg_id = new_id;
			new_callback = gb_alpc_alloc_callback_id();
			msg->callback_id = new_callback;
			msg->msg_type = datagram ? GB_LPC_DATAGRAM : sent_type ? sent_type : GB_LPC_REQUEST;
			if (needs_reply)
				msg->msg_type |= GB_LPC_CONTINUATION_REQUIRED;
			msg->msg_type |= (pm.type & GB_LPC_NO_IMPERSONATE);
			if (gb_alpc_is_kptr(from_kernel, send_msg_ptr))
				msg->msg_type |= GB_LPC_KERNELMODE_MESSAGE;
			gb_alpc_capture_sender_ex(msg, port->kind == GB_ALPC_CLIENT_COMM);
			gb_alpc_apply_send_sec(msg, &sa);
			msg->port_context = !conn ? port->port_context :
					    ((port->kind == GB_ALPC_CLIENT_COMM) ?
					     READ_ONCE(conn->port_context) : 0);
			msg->message_context = 0;
			msg->view_file = sa.view_file;
			msg->view_offset = sa.view_off;
			msg->view_size = sa.view_sz;
			gb_alpc_move_handles(msg->handles, &msg->handle_cnt, &sa);
			gb_alpc_leave_view(port, &sa, gb_alpc_is_kptr(from_kernel, send_attr_ptr));
			msg->data = payload;
			msg->data_len = pm.data_length;

			if (needs_reply) {
				struct gb_alpc_awaiting *new_aw = kzalloc(sizeof(*new_aw),
									  GFP_KERNEL);

				if (!new_aw) {
					gb_alpc_msg_free(msg);
					gb_ob_dereference(port_obj);
					return STATUS_NO_MEMORY;
				}
				new_aw->msg_id = new_id;
				new_aw->callback_id = new_callback;
				new_aw->request_inbox = dst_inbox;
				new_aw->conn_id = conn ? conn->id : 0;
				new_aw->conn = conn;
				gb_alpc_conn_get(conn);
				new_aw->reply_inbox = reply_inbox;
				gb_alpc_inbox_get(reply_inbox);
				new_aw->message_context = sa.msg_ctx;

				if (sync) {
					sw = recv_msg_ptr ? gb_alpc_new_waiter(new_id, conn ? conn->id : 0, dst_inbox, reply_inbox) : NULL;
					if (!sw) {
						gb_alpc_msg_free(msg);
						gb_alpc_awaiting_put(new_aw);
						gb_ob_dereference(port_obj);
						return recv_msg_ptr ? STATUS_NO_MEMORY : STATUS_INVALID_PARAMETER;
					}
					sw->message_context = sa.msg_ctx;
					new_aw->waited = true;

					mutex_lock(&gb_alpc_lock);
					if (gb_alpc_exiting || READ_ONCE(dst_inbox->closed) ||
					    (conn && READ_ONCE(conn->disconnected))) {
						mutex_unlock(&gb_alpc_lock);
						gb_alpc_free_waiter(sw);
						gb_alpc_msg_free(msg);
						gb_alpc_awaiting_put(new_aw);
						gb_ob_dereference(port_obj);
						return GB_STATUS_PORT_DISCONNECTED;
					}
					list_add_tail(&new_aw->node, &gb_alpc_awaiting_list);
					list_add_tail(&sw->node, &gb_alpc_sync_waiters);
					mutex_unlock(&gb_alpc_lock);

					gb_alpc_return_context(from_kernel, wow, &sa, port, new_id,
							       new_callback);
					if (sa.ctx_ptr)
						gb_alpc_push_known(dst_inbox, msg, new_id);
					else
						gb_alpc_inbox_push(dst_inbox, msg);
					st = gb_alpc_await_reply(&to, port, sw, timeout);
					gb_ob_dereference(port_obj);
					return st;
				}

				mutex_lock(&gb_alpc_lock);
				if (gb_alpc_exiting || READ_ONCE(dst_inbox->closed) ||
				    (conn && READ_ONCE(conn->disconnected))) {
					mutex_unlock(&gb_alpc_lock);
					gb_alpc_msg_free(msg);
					gb_alpc_awaiting_put(new_aw);
					gb_ob_dereference(port_obj);
					return GB_STATUS_PORT_DISCONNECTED;
				}
				list_add_tail(&new_aw->node, &gb_alpc_awaiting_list);
				mutex_unlock(&gb_alpc_lock);
			}

			gb_alpc_return_context(from_kernel, wow, &sa, port, new_id, new_callback);
			if (needs_reply && sa.ctx_ptr)
				gb_alpc_push_known(dst_inbox, msg, new_id);
			else
				gb_alpc_inbox_push(dst_inbox, msg);
		}
	}

after_send:
	if (!from_kernel)
		gb_service_step_over();
	if (!recv_msg_ptr) {
		gb_ob_dereference(port_obj);
		return STATUS_SUCCESS;
	}

	/* Receive path */
	{
		u64 only_conn = (port->kind == GB_ALPC_SERVER_COMM && port->conn) ?
				port->conn->id : 0;
		ktime_t deadline = 0;
		bool has_deadline = false;

		if (timeout) {
			if (!gb_ke_compute_deadline(*timeout, &deadline)) {
				size_t need = 0;

				if (gb_alpc_receive_next(&to, port, only_conn, &need, &st)) {
					/* that was it */
				} else if (need) {
					if (buf_len_ptr &&
					    gb_alpc_copy_out(from_kernel, buf_len_ptr, &need, sizeof(need)))
						st = STATUS_ACCESS_VIOLATION;
					else
						st = STATUS_BUFFER_TOO_SMALL;
				} else if (gb_alpc_port_refused(port)) {
					st = GB_STATUS_PORT_CONNECTION_REFUSED;
				} else {
					st = gb_alpc_port_only_polls(port) ? STATUS_UNSUCCESSFUL :
									     STATUS_TIMEOUT;
				}
				gb_ob_dereference(port_obj);
				return st;
			}
			has_deadline = true;
		}

		for (;;) {
			size_t need = 0;
			int rc;

			if (gb_alpc_receive_next(&to, port, only_conn, &need, &st))
				break;
			if (need) {
				if (buf_len_ptr &&
				    gb_alpc_copy_out(from_kernel, buf_len_ptr, &need,
						 sizeof(need)))
					st = STATUS_ACCESS_VIOLATION;
				else
					st = STATUS_BUFFER_TOO_SMALL;
				break;
			}
			if (gb_alpc_port_refused(port)) {
				st = GB_STATUS_PORT_CONNECTION_REFUSED;
				break;
			}
			if (gb_alpc_port_only_polls(port)) {
				st = STATUS_UNSUCCESSFUL;
				break;
			}
			if (READ_ONCE(port->inbox->closed) ||
			    (port->conn && READ_ONCE(port->conn->disconnected))) {
				st = GB_STATUS_PORT_DISCONNECTED;
				break;
			}
			/*
			 * Callback-driven kernel ALPC ports (AlpcPortCallbackInformation,
			 * class 9) drain queued messages non-blockingly when called with
			 * Timeout == NULL and expect STATUS_TIMEOUT when the inbox is empty.
			 */
			if (!has_deadline && READ_ONCE(port->inbox->cb_obj) != NULL) {
				st = STATUS_TIMEOUT;
				break;
			}

			if (gb_alpc_kthread_stopping()) {
				st = STATUS_ALERTED;
				break;
			}
			if (!has_deadline) {
				rc = wait_event_interruptible(
					port->inbox->wq,
					gb_alpc_inbox_has_matching(port->inbox, only_conn) ||
					(port->conn && READ_ONCE(port->conn->disconnected)) ||
					gb_alpc_kthread_stopping());
			} else {
				ktime_t now = ktime_get();

				if (ktime_compare(now, deadline) >= 0) {
					st = STATUS_TIMEOUT;
					break;
				}
				rc = wait_event_interruptible_hrtimeout(
					port->inbox->wq,
					gb_alpc_inbox_has_matching(port->inbox, only_conn) ||
					(port->conn && READ_ONCE(port->conn->disconnected)) ||
					gb_alpc_kthread_stopping(),
					ktime_sub(deadline, now));
				if (rc == -ETIME) {
					st = STATUS_TIMEOUT;
					break;
				}
			}
			if (gb_alpc_kthread_stopping()) {
				st = STATUS_ALERTED;
				break;
			}
			if (rc < 0) {
				st = GB_STATUS_KERNEL_APC;
				break;
			}
		}
	}

	gb_ob_dereference(port_obj);
	return st;
}

/*
 * A completion list lets a busy server take its messages from memory it shares with the kernel. It is not
 * implemented, and the caller must know: rpcrt4 then stays with NtAlpcSendWaitReceivePort. Told that there
 * is a list, it would never ask the port again and answer nobody.
 */
static NTSTATUS gb_alpc_register_list(const struct gb_alpc_port *port, const struct gb_alpc_list_u *list)
{
	if (port->kind != GB_ALPC_CONNECTION || !PAGE_ALIGNED(list->buffer) || !PAGE_ALIGNED((u64)list->size) ||
	    list->size < GB_ALPC_LIST_MIN_BYTES || list->size > GB_ALPC_LIST_MAX_BYTES || !list->concurrency ||
	    (list->attributes & GB_ALPC_LIST_NO_ATTRIBUTES))
		return STATUS_INVALID_PARAMETER;
	return STATUS_NOT_IMPLEMENTED;
}

/* The classes besides the completion port and the kernel's callback */
static NTSTATUS gb_alpc_set_other(struct gb_alpc_port *port, bool from_kernel, u32 info_class, u64 buf_ptr,
				  u32 buf_len)
{
	struct gb_alpc_list_u list;
	unsigned long flags;
	u32 port_flags;

	switch (info_class) {
	case GB_ALPC_INFO_PORT:
		if (buf_len != GB_ALPC_PORT_ATTRIBUTES_BYTES)
			return STATUS_INFO_LENGTH_MISMATCH;
		if (gb_alpc_copy_in(from_kernel, &port_flags, buf_ptr, sizeof(port_flags)))
			return STATUS_ACCESS_VIOLATION;
		if (port_flags & GB_ALPC_PORFLG_UNKNOWN)
			return STATUS_INVALID_PARAMETER;
		/* The only thing about a port that can change */
		spin_lock_irqsave(&port->inbox->lock, flags);
		WRITE_ONCE(port->port_flags, (port->port_flags & ~GB_ALPC_PORFLG_ALLOW_LPC_REQUESTS) |
						     (port_flags & GB_ALPC_PORFLG_ALLOW_LPC_REQUESTS));
		spin_unlock_irqrestore(&port->inbox->lock, flags);
		return STATUS_SUCCESS;
	case GB_ALPC_INFO_MESSAGE_ZONE: /* Windows 11 still takes one and does nothing with it. */
		return buf_len == GB_ALPC_MESSAGE_ZONE_BYTES ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
	case GB_ALPC_INFO_REGISTER_LIST:
		if (buf_len != sizeof(list))
			return STATUS_INVALID_PARAMETER;
		if (gb_alpc_copy_in(from_kernel, &list, buf_ptr, sizeof(list)))
			return STATUS_ACCESS_VIOLATION;
		return gb_alpc_register_list(port, &list);
	case GB_ALPC_INFO_UNREGISTER_LIST: /* also without one */
		return buf_len ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
	default: /* The rest needs a list or does not exist. */
		return STATUS_INVALID_PARAMETER;
	}
}

/* NtAlpcSetInformation(HANDLE PortHandle, ULONG Class, PVOID Info, ULONG Length) */
NTSTATUS gb_svc_NtAlpcSetInformation(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcSetInformation(false, a);
}

NTSTATUS gb_alpc_NtAlpcSetInformation(bool from_kernel, const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	PVOID port_obj = NULL, iocp_obj = NULL;
	struct gb_alpc_port *port;
	struct gb_alpc_assoc_iocp_u assoc;
	struct gb_alpc_msg *m;
	u32 n_queued = 0, i;
	unsigned long flags;
	NTSTATUS st;

	if (!port_h || (!buf_ptr && info_class != GB_ALPC_INFO_UNREGISTER_LIST &&
			info_class != GB_ALPC_INFO_RUNDOWN_LIST))
		return STATUS_INVALID_PARAMETER;
	if (!from_kernel && buf_len > GB_ALPC_PORT_ATTRIBUTES_BYTES)
		return STATUS_INFO_LENGTH_MISMATCH;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = port_obj;

	if (info_class == GB_ALPC_INFO_CALLBACK) {
		struct gb_alpc_cb_info_u cb;
		PEPROCESS new_proc = gb_ps_current_process();
		PEPROCESS old_proc = NULL;
		u32 queued_cnt = 0;

		if (!from_kernel || buf_len < sizeof(cb)) {
			gb_ob_dereference(port_obj);
			return STATUS_INVALID_PARAMETER;
		}
		if (gb_alpc_copy_in(from_kernel, &cb, buf_ptr, sizeof(cb))) {
			gb_ob_dereference(port_obj);
			return STATUS_ACCESS_VIOLATION;
		}
		if (new_proc && !gb_ps_reference(new_proc))
			new_proc = NULL;
		spin_lock_irqsave(&port->inbox->lock, flags);
		old_proc = port->inbox->cb_proc;
		port->inbox->cb_obj = (PVOID)(uintptr_t)cb.callback_object;
		port->inbox->cb_ctx = (PVOID)(uintptr_t)cb.callback_context;
		port->inbox->cb_proc = cb.callback_object ? new_proc : NULL;
		if (!cb.callback_object) {
			port->inbox->cb_pending = 0;
			if (new_proc) {
				gb_ps_dereference(new_proc);
				new_proc = NULL;
			}
		} else {
			list_for_each_entry(m, &port->inbox->msgs, node)
				queued_cnt++;
			port->inbox->cb_pending = queued_cnt;
		}
		spin_unlock_irqrestore(&port->inbox->lock, flags);
		if (old_proc)
			gb_ps_dereference(old_proc);
		if (queued_cnt > 0)
			gb_alpc_schedule_cb(port->inbox);
		if (unlikely(gb_trace_session || gb_trace_nt))
			pr_info("glassbone[alpc]: ksetinfo class=%u cb=%px ctx=%px proc=%llu queued=%u st=00000000\n",
				info_class, (PVOID)(uintptr_t)cb.callback_object,
				(PVOID)(uintptr_t)cb.callback_context,
				new_proc ? (unsigned long long)(uintptr_t)gb_ps_process_id(new_proc) : 0ULL,
				queued_cnt);
		gb_ob_dereference(port_obj);
		return STATUS_SUCCESS;
	}

	if (info_class != GB_ALPC_INFO_ASSOC_IOCP) {
		st = gb_alpc_set_other(port, from_kernel, info_class, buf_ptr, buf_len);
		if (unlikely(gb_trace_session && from_kernel))
			pr_info("glassbone[alpc]: ksetinfo class=%u len=%u -> %08x\n", info_class, buf_len,
				(u32)st);
		gb_ob_dereference(port_obj);
		return st;
	}
	if (buf_len != sizeof(assoc)) {
		gb_ob_dereference(port_obj);
		return STATUS_INFO_LENGTH_MISMATCH;
	}
	if (gb_alpc_copy_in(from_kernel, &assoc, buf_ptr, sizeof(assoc))) {
		gb_ob_dereference(port_obj);
		return STATUS_ACCESS_VIOLATION;
	}

	if (!assoc.completion_port) {
		gb_ob_dereference(port_obj);
		return STATUS_INVALID_PARAMETER;
	} else {
		if (!from_kernel && gb_ob_is_kernel_handle((HANDLE)(uintptr_t)assoc.completion_port)) {
			gb_ob_dereference(port_obj);
			return STATUS_INVALID_HANDLE;
		}
		st = gb_ob_reference_granted((HANDLE)(uintptr_t)assoc.completion_port,
						 gb_io_completion_type,
						 gb_alpc_is_kptr(from_kernel, buf_ptr) ? 0 : GB_IOCP_MODIFY_STATE,
						 &iocp_obj);
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(port_obj);
			return st;
		}
	}

	spin_lock_irqsave(&port->inbox->lock, flags);
	/* The server's end takes a completion port as well, but its messages stay with the listener's. */
	if (port->has_iocp || port->kind == GB_ALPC_SERVER_COMM) {
		st = port->has_iocp ? GB_STATUS_PORT_ALREADY_SET : STATUS_SUCCESS;
		port->has_iocp = true;
		spin_unlock_irqrestore(&port->inbox->lock, flags);
		gb_ob_dereference(iocp_obj);
		gb_ob_dereference(port_obj);
		return st;
	}
	port->has_iocp = true;
	port->inbox->iocp_obj = iocp_obj;
	port->inbox->iocp_key = assoc.completion_key;
	list_for_each_entry(m, &port->inbox->msgs, node)
		n_queued++;
	if (port->kind == GB_ALPC_CLIENT_COMM && port->conn && port->conn->refusal_counted)
		n_queued++;
	gb_ob_reference(iocp_obj);
	spin_unlock_irqrestore(&port->inbox->lock, flags);

	for (i = 0; i < n_queued; i++)
		gb_iocp_post(iocp_obj, assoc.completion_key, 0, STATUS_SUCCESS, 0);
	gb_ob_dereference(iocp_obj);
	if (unlikely(gb_trace_session && from_kernel))
		pr_info("glassbone[alpc]: ksetinfo class=%u iocp=%px key=%llx queued=%u st=00000000\n",
			info_class, iocp_obj, (unsigned long long)assoc.completion_key, n_queued);
	gb_ob_dereference(port_obj);
	return STATUS_SUCCESS;
}

/* NtAlpcQueryInformation(HANDLE PortHandle, ULONG Class, PVOID Buffer, ULONG Length, PULONG RetLen) */
NTSTATUS gb_svc_NtAlpcQueryInformation(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcQueryInformation(false, a);
}

NTSTATUS gb_alpc_NtAlpcQueryInformation(bool from_kernel, const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	u32 info_class = (u32)a[1];
	u64 buf_ptr = a[2];
	u32 buf_len = (u32)a[3];
	u64 ret_ptr = a[4];
	PVOID port_obj = NULL;
	struct gb_alpc_port *port;
	struct gb_alpc_basic_info_u basic;
	u32 need = sizeof(basic);
	NTSTATUS st;

	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = port_obj;

	if (info_class == GB_ALPC_INFO_CONNECTED_SID) {
		struct gb_alpc_sid req_sid;
		PEPROCESS peer_proc = NULL;
		u32 zero_ret = 0;

		if (!buf_ptr || buf_len == 0) {
			gb_ob_dereference(port_obj);
			return STATUS_INVALID_PARAMETER;
		}
		st = gb_alpc_capture_sid(from_kernel, buf_ptr, &req_sid);
		if (!NT_SUCCESS(st)) {
			gb_ob_dereference(port_obj);
			if (st != STATUS_ACCESS_VIOLATION && ret_ptr &&
			    gb_alpc_copy_out(from_kernel, ret_ptr, &zero_ret, sizeof(zero_ret)))
				return STATUS_ACCESS_VIOLATION;
			return st;
		}
		mutex_lock(&gb_alpc_lock);
		if (port->kind == GB_ALPC_CONNECTION)
			peer_proc = port->owner_proc;
		else if (port->kind == GB_ALPC_CLIENT_COMM && port->conn)
			peer_proc = port->conn->server_proc;
		else if (port->kind == GB_ALPC_SERVER_COMM && port->conn)
			peer_proc = port->conn->client_proc;
		if (peer_proc && !gb_ps_reference(peer_proc))
			peer_proc = NULL;
		mutex_unlock(&gb_alpc_lock);
		gb_ob_dereference(port_obj);

		st = gb_alpc_verify_server_sid(peer_proc, &req_sid);
		if (peer_proc)
			gb_ps_dereference(peer_proc);
		if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &zero_ret, sizeof(zero_ret)))
			return STATUS_ACCESS_VIOLATION;
		return st;
	}
	if (info_class == GB_ALPC_INFO_SERVER_SESSION) {
		struct {
			u32 session_id;
			u32 process_id;
		} ssi = { };
		u32 ssi_need = sizeof(ssi);

		if (!port->conn || !READ_ONCE(port->conn->established)) {
			gb_ob_dereference(port_obj);
			return GB_STATUS_PORT_DISCONNECTED;
		}
		ssi.session_id = READ_ONCE(port->conn->server_session_id);
		ssi.process_id = READ_ONCE(port->conn->server_pid);
		gb_ob_dereference(port_obj);

		if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &ssi_need, sizeof(ssi_need)))
			return STATUS_ACCESS_VIOLATION;
		if (!buf_ptr || buf_len < sizeof(ssi))
			return STATUS_BUFFER_TOO_SMALL;
		return gb_alpc_copy_out(from_kernel, buf_ptr, &ssi, sizeof(ssi)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (info_class != GB_ALPC_INFO_BASIC) {
		if (unlikely(gb_trace_session))
			pr_info_ratelimited("glassbone[alpc]: queryinfo unhandled pid=%d k=%u class=%u len=%u -> %08x\n",
				task_tgid_vnr(current), from_kernel ? 1U : 0U,
				info_class, buf_len, (u32)STATUS_NOT_SUPPORTED);
		gb_ob_dereference(port_obj);
		return STATUS_NOT_SUPPORTED;
	}
	memset(&basic, 0, sizeof(basic));
	basic.flags = READ_ONCE(port->port_flags);
	if (port->kind == GB_ALPC_CONNECTION || !port->conn)
		basic.sequence_no = port->inbox ? (u32)atomic_read(&port->inbox->numbered) : 0;
	else
		basic.sequence_no = (u32)atomic_read(port->kind == GB_ALPC_SERVER_COMM ?
						     &port->conn->to_server : &port->conn->to_client);
	basic.port_context = READ_ONCE(port->port_context);
	if (unlikely(gb_trace_session && port->conn && port->conn->is_kernel_pdc))
		pr_info("glassbone[alpc]: pdc-qbasic pid=%d kind=%u flags=0x%x seq=%u ctx=%llx closing=%u iocp=%d\n",
			task_tgid_vnr(current), (u32)port->kind, basic.flags,
			basic.sequence_no, (unsigned long long)basic.port_context,
			port->closing ? 1U : 0U,
			(port->inbox && port->inbox->iocp_obj) ? 1 : 0);
	gb_ob_dereference(port_obj);

	if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &need, sizeof(need)))
		return STATUS_ACCESS_VIOLATION;
	if (!buf_ptr || buf_len < sizeof(basic))
		return STATUS_BUFFER_TOO_SMALL;
	return gb_alpc_copy_out(from_kernel, buf_ptr, &basic, sizeof(basic)) ?
		STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

enum gb_sender_object {
	GB_SENDER_PROCESS,
	GB_SENDER_THREAD,
	GB_SENDER_TOKEN,
};

/* The receiver supplies a key, never a process to look up. Acquire the
 * requested reference while reply, cancellation and disconnect are excluded.
 */
static NTSTATUS gb_alpc_reference_sender(HANDLE handle, const struct gb_port_message_u *pm,
					 enum gb_sender_object kind, PVOID *out, u32 *level,
					 struct gb_alpc_sender_diag *diag)
{
	struct gb_alpc_port *port;
	struct gb_alpc_awaiting *aw;
	struct gb_alpc_pending_conn *pc;
	struct gb_alpc_sender *sender = NULL;
	PVOID obj = NULL;
	NTSTATUS st;

	*out = NULL;
	st = gb_ob_reference_by_handle(handle, gb_alpc_port_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = obj;
	mutex_lock(&gb_alpc_lock);
	st = kind == GB_SENDER_TOKEN && !pm->message_id ? STATUS_INVALID_PARAMETER : GB_STATUS_INVALID_MESSAGE;
	if (gb_alpc_exiting || !port->inbox || READ_ONCE(port->inbox->closed) ||
	    (port->conn && READ_ONCE(port->conn->disconnected))) {
		st = GB_STATUS_PORT_DISCONNECTED;
		goto done;
	}
	if (!pm->message_id)
		goto done;
	list_for_each_entry(aw, &gb_alpc_awaiting_list, node) {
		if (aw->msg_id == pm->message_id && gb_alpc_receiver_matches(port, aw)) {
			sender = &aw->sender;
			break;
		}
	}
	if (!sender && port->kind == GB_ALPC_CONNECTION) {
		list_for_each_entry(pc, &gb_alpc_pending_conns, node) {
			if (pc->msg_id == pm->message_id && pc->conn->server_inbox == port->inbox) {
				sender = &pc->sender;
				break;
			}
		}
	}
	if (!sender || !sender->delivered || sender->callback != pm->callback_id)
		goto done;
	st = kind == GB_SENDER_PROCESS ? STATUS_INVALID_CID :
	     kind == GB_SENDER_TOKEN ? STATUS_NO_TOKEN : STATUS_ACCESS_DENIED;
	/* The token is that of the message, whatever else its header says */
	if (kind != GB_SENDER_TOKEN && (sender->pid != pm->unique_process || sender->tid != pm->unique_thread))
		goto done;
	if (kind == GB_SENDER_TOKEN) {
		if (sender->token) {
			gb_ob_reference(sender->token);
			*out = sender->token;
			if (level)
				*level = sender->impersonation_level;
			if (diag) {
				diag->conn_level = sender->conn_level;
				diag->has_sec_ctx = sender->has_sec_ctx;
				diag->allow_impersonation = sender->allow_impersonation;
				diag->bad_imp_level = sender->bad_imp_level;
				diag->no_impersonate = sender->no_impersonate;
			}
		}
	} else {
		PVOID target = kind == GB_SENDER_PROCESS ? (PVOID)sender->process :
							 (PVOID)sender->thread;

		if (target && gb_ps_reference(target))
			*out = target;
	}
	if (*out)
		st = STATUS_SUCCESS;
done:
	mutex_unlock(&gb_alpc_lock);
	gb_ob_dereference(obj);
	return st;
}

/* NtAlpcQueryInformationMessage(HANDLE Port, PPORT_MESSAGE Msg, ULONG Class, PVOID Buf, ULONG Len, PULONG RetLen) */
NTSTATUS gb_svc_NtAlpcQueryInformationMessage(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcQueryInformationMessage(false, a);
}

NTSTATUS gb_alpc_NtAlpcQueryInformationMessage(bool from_kernel, const u64 *a)
{
	u64 msg_ptr = a[1];
	u32 info_class = (u32)a[2];
	u64 buf_ptr = a[3];
	u32 buf_len = (u32)a[4];
	u64 ret_ptr = a[5];
	struct gb_port_message_u pm;
	PVOID tok = NULL;
	NTSTATUS st;

	memset(&pm, 0, sizeof(pm));
	if (msg_ptr && gb_alpc_received_header_in(from_kernel, &pm, msg_ptr))
		return STATUS_ACCESS_VIOLATION;
	if (info_class == GB_ALPC_MSG_INFO_HANDLE) {
		HANDLE port_h = (HANDLE)(uintptr_t)a[0];
		PVOID port_obj = NULL;
		struct gb_alpc_port *port;
		struct gb_alpc_delivered_msg *dm;
		struct gb_alpc_msg_handle_info_u hi;
		u32 need = sizeof(hi);
		bool found = false;

		if (!msg_ptr || !buf_ptr)
			return STATUS_INVALID_PARAMETER;
		if (buf_len < sizeof(hi)) {
			if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &need, sizeof(need)))
				return STATUS_ACCESS_VIOLATION;
			return STATUS_BUFFER_TOO_SMALL;
		}
		if (gb_alpc_copy_in(from_kernel, &hi, buf_ptr, sizeof(hi)))
			return STATUS_ACCESS_VIOLATION;
		st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
		if (!NT_SUCCESS(st))
			return st;
		port = port_obj;
		mutex_lock(&gb_alpc_lock);
		list_for_each_entry(dm, &gb_alpc_delivered_msgs, node) {
			if (dm->msg_id == pm.message_id &&
			    gb_alpc_same_port_group(port, dm->port)) {
				if (hi.index < dm->handle_cnt) {
					hi.flags = dm->handles[hi.index].flags;
					hi.handle = dm->handles[hi.index].handle;
					hi.object_type = dm->handles[hi.index].obj_type;
					hi.granted_access = dm->handles[hi.index].granted_access;
					found = true;
				}
				break;
			}
		}
		mutex_unlock(&gb_alpc_lock);
		gb_ob_dereference(port_obj);
		if (!found)
			return STATUS_INVALID_HANDLE;
		if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &need, sizeof(need)))
			return STATUS_ACCESS_VIOLATION;
		return gb_alpc_copy_out(from_kernel, buf_ptr, &hi, sizeof(hi)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
	if (info_class != GB_ALPC_MSG_INFO_SID && info_class != GB_ALPC_MSG_INFO_MODIFIED_ID) {
		if (unlikely(gb_trace_session && from_kernel))
			pr_info_ratelimited("glassbone[alpc]: kQueryInfoMsg unimpl class=%u mid=%u -> NOT_SUPPORTED\n",
					    info_class, pm.message_id);
		return STATUS_NOT_SUPPORTED;
	}
	st = gb_alpc_reference_sender((HANDLE)(uintptr_t)a[0], &pm, GB_SENDER_TOKEN, &tok, NULL, NULL);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session && from_kernel))
			pr_info_ratelimited("glassbone[alpc]: kQueryInfoMsg class=%u mid=%u ref_sender -> 0x%08x\n",
					    info_class, pm.message_id, (u32)st);
		return st;
	}
	if (info_class == GB_ALPC_MSG_INFO_SID) {
		u8 sid[68];
		u32 sid_len;

		sid_len = (u32)gb_se_copy_token_user_sid(tok, sid, sizeof(sid));
		gb_ob_dereference(tok);
		if (ret_ptr &&
		    gb_alpc_copy_out(from_kernel, ret_ptr, &sid_len, sizeof(sid_len)))
			return STATUS_ACCESS_VIOLATION;
		if (!buf_ptr || buf_len < sid_len)
			return STATUS_BUFFER_TOO_SMALL;
		return gb_alpc_copy_out(from_kernel, buf_ptr, sid, sid_len) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	} else {
		u64 luid = 0;
		u32 need = sizeof(luid);

		st = gb_se_query_modified_id(tok, &luid);
		gb_ob_dereference(tok);
		if (!NT_SUCCESS(st))
			return st;
		if (ret_ptr && gb_alpc_copy_out(from_kernel, ret_ptr, &need, sizeof(need)))
			return STATUS_ACCESS_VIOLATION;
		if (!buf_ptr || buf_len < sizeof(luid))
			return STATUS_BUFFER_TOO_SMALL;
		return gb_alpc_copy_out(from_kernel, buf_ptr, &luid, sizeof(luid)) ?
			STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	}
}

/* NtAlpcDisconnectPort(HANDLE PortHandle, ULONG Flags) */
NTSTATUS gb_svc_NtAlpcDisconnectPort(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcDisconnectPort(false, a);
}

#define GB_ALPC_DISCONNECT_VALID 1U /* 1: do not flush the port when it closes */

NTSTATUS gb_alpc_NtAlpcDisconnectPort(bool from_kernel, const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	u32 disc_flags = (u32)a[1];
	PVOID port_obj = NULL;
	struct gb_alpc_port *port;
	NTSTATUS st;

	if (disc_flags & ~GB_ALPC_DISCONNECT_VALID)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = port_obj;
	if (unlikely(gb_trace_session))
		pr_info("glassbone[alpc]: disconnect pid=%d kind=%u dflags=0x%x pflags=0x%x pdc=%u iocp=%d\n",
			task_tgid_vnr(current), (u32)port->kind, disc_flags,
			READ_ONCE(port->port_flags),
			(port->conn && port->conn->is_kernel_pdc) ? 1U : 0U,
			(port->inbox && port->inbox->iocp_obj) ? 1 : 0);
	st = gb_alpc_disconnect_port_obj(port, false) ? STATUS_SUCCESS : GB_STATUS_PORT_DISCONNECTED;
	gb_ob_dereference(port_obj);
	return st;
}

/* NtAlpcCreatePortSection(HANDLE Port, ULONG Flags, HANDLE Section, SIZE_T Size, PHANDLE OutSec, PSIZE_T ActualSize) */
NTSTATUS gb_svc_NtAlpcCreatePortSection(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcCreatePortSection(false, a);
}

NTSTATUS gb_alpc_NtAlpcCreatePortSection(bool from_kernel, const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0], nt_sec = (HANDLE)(uintptr_t)a[2];
	u64 size = a[3], out_handle = a[4], out_size = a[5];
	bool kernel = gb_alpc_is_kptr(from_kernel, out_handle);
	PVOID obj = NULL;
	struct gb_alpc_port *port;
	struct gb_alpc_section *sec;
	struct file *file;
	u64 rounded;
	NTSTATUS st;

	if (!out_handle)
		return STATUS_INVALID_PARAMETER;
	st = gb_ob_reference_by_handle(h, gb_alpc_port_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = obj;

	if (nt_sec) {
		u64 bytes;

		st = gb_section_ref_port_file(nt_sec, kernel, &file, &bytes);
		if (!NT_SUCCESS(st))
			goto out;
		if (!bytes || size > bytes) {
			fput(file);
			st = GB_STATUS_INVALID_VIEW_SIZE;
			goto out;
		}
		rounded = size ? min_t(u64, PAGE_ALIGN(size), bytes) : bytes;
	} else {
		if (!size || size > 256ULL * 1024 * 1024) {
			st = GB_STATUS_INVALID_VIEW_SIZE;
			goto out;
		}
		rounded = PAGE_ALIGN(size);
		file = gb_shmem_file_setup("gb_alpc", rounded);
		if (IS_ERR(file)) {
			st = STATUS_NO_MEMORY;
			goto out;
		}
	}

	sec = kzalloc(sizeof(*sec), GFP_KERNEL);
	if (!sec) {
		fput(file);
		st = STATUS_NO_MEMORY;
		goto out;
	}
	sec->id = (u64)atomic64_inc_return(&gb_alpc_next_sec_id);
	gb_alpc_owner_init(&sec->owner, kernel);
	sec->owner.port = port;
	sec->file = file;
	sec->size = rounded;
	if ((out_size && gb_alpc_copy_out(from_kernel, out_size, &rounded, sizeof(rounded))) ||
		gb_alpc_copy_out(from_kernel, out_handle, &sec->id, sizeof(sec->id))) {
		gb_alpc_free_section(sec);
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}
	mutex_lock(&gb_alpc_lock);
	if (port->closing)
		st = GB_STATUS_PORT_DISCONNECTED;
	else
		list_add_tail(&sec->node, &gb_alpc_sections);
	mutex_unlock(&gb_alpc_lock);
	if (!NT_SUCCESS(st))
		gb_alpc_free_section(sec);
out:
	gb_ob_dereference(obj);
	return st;
}

/* NtAlpcDeletePortSection(HANDLE Port, ULONG Flags, HANDLE SectionHandle) */
NTSTATUS gb_svc_NtAlpcDeletePortSection(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcDeletePortSection(false, a);
}

NTSTATUS gb_alpc_NtAlpcDeletePortSection(bool from_kernel, const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	PVOID obj = NULL;
	bool kernel = from_kernel;
	struct gb_alpc_section *sec, *found = NULL;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_alpc_port_type, &obj, NULL);

	if (!NT_SUCCESS(st))
		return st;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(sec, &gb_alpc_sections, node) {
		if (sec->id == a[2] && gb_alpc_same_port_group(obj, sec->owner.port) &&
			gb_alpc_owned(&sec->owner, kernel)) {
			list_del(&sec->node);
			found = sec;
			break;
		}
	}
	mutex_unlock(&gb_alpc_lock);
	gb_ob_dereference(obj);
	if (!found)
		return STATUS_INVALID_HANDLE;
	gb_alpc_free_section(found);
	return STATUS_SUCCESS;
}

/* NtAlpcCreateSectionView(HANDLE Port, ULONG Flags, PALPC_DATA_VIEW_ATTR ViewAttr) */
NTSTATUS gb_svc_NtAlpcCreateSectionView(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcCreateSectionView(false, a);
}

NTSTATUS gb_alpc_NtAlpcCreateSectionView(bool from_kernel, const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	u64 view_ptr = a[2];
	bool kernel = gb_alpc_is_kptr(from_kernel, view_ptr);
	struct gb_alpc_view_attr_u va;
	struct gb_alpc_section *sec;
	struct gb_alpc_view *view = NULL;
	struct gb_alpc_port *port;
	PVOID obj = NULL;
	struct file *file = NULL;
	u64 bytes = 0;
	NTSTATUS st;

	if (gb_alpc_copy_in(from_kernel, &va, view_ptr, sizeof(va)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle(h, gb_alpc_port_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = obj;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(sec, &gb_alpc_sections, node) {
		if (sec->id == va.section_handle &&
			gb_alpc_same_port_group(port, sec->owner.port) &&
			gb_alpc_owned(&sec->owner, kernel)) {
			file = get_file(sec->file);
			bytes = sec->size;
			break;
		}
	}
	mutex_unlock(&gb_alpc_lock);
	st = STATUS_INVALID_HANDLE;
	if (!file)
		goto out;
	st = GB_STATUS_INVALID_VIEW_SIZE;
	if (va.view_size > bytes)
		goto out;
	st = gb_alpc_map_view(file, 0, va.view_size ?: bytes, kernel, &view);
	if (!NT_SUCCESS(st))
		goto out;
	view->owner.port = port;
	va.view_base = view->base;
	va.view_size = view->size;
	if (gb_alpc_copy_out(from_kernel, view_ptr, &va, sizeof(va))) {
		st = STATUS_ACCESS_VIOLATION;
		goto out;
	}

	mutex_lock(&gb_alpc_lock);
	if (port->closing) {
		st = GB_STATUS_PORT_DISCONNECTED;
	} else {
		list_add_tail(&view->node, &gb_alpc_views);
		view = NULL;
	}
	mutex_unlock(&gb_alpc_lock);
out:
	if (file)
		fput(file);
	gb_alpc_unmap_view_free(view, true);
	gb_ob_dereference(obj);
	return st;
}

/* NtAlpcDeleteSectionView(HANDLE Port, ULONG Flags, PVOID ViewBase) */
NTSTATUS gb_svc_NtAlpcDeleteSectionView(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcDeleteSectionView(false, a);
}

NTSTATUS gb_alpc_NtAlpcDeleteSectionView(bool from_kernel, const u64 *a)
{
	HANDLE h = (HANDLE)(uintptr_t)a[0];
	bool kernel = gb_alpc_is_kptr(from_kernel, a[2]);
	PVOID obj = NULL;
	NTSTATUS st = gb_ob_reference_by_handle(h, gb_alpc_port_type, &obj, NULL);

	if (!NT_SUCCESS(st))
		return st;
	st = gb_alpc_take_view(obj, a[2], kernel);
	gb_ob_dereference(obj);
	return st;
}

/* NtAlpcCreateSecurityContext(HANDLE Port, ULONG Flags, PALPC_SECURITY_ATTR SecAttr) */
NTSTATUS gb_svc_NtAlpcCreateSecurityContext(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcCreateSecurityContext(false, a);
}

NTSTATUS gb_alpc_NtAlpcCreateSecurityContext(bool from_kernel, const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	u64 attr_ptr = a[2];
	struct gb_alpc_sec_attr_u sa;
	struct gb_alpc_sec_ctx *ctx;
	PVOID port_obj = NULL, tok = NULL;
	u32 level = GB_SEC_IMPERSONATION, imp_lvl = GB_SEC_IMPERSONATION;
	bool dyn = false;
	PETHREAD thr;
	PEPROCESS prc;
	NTSTATUS st;

	if (!attr_ptr)
		return STATUS_INVALID_PARAMETER;
	if (gb_alpc_copy_in(from_kernel, &sa, attr_ptr, sizeof(sa)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	if (sa.qos_ptr) {
		struct {
			u32 length, level;
			u8 tracking, effective_only;
			u16 pad;
		} qos;

		if (gb_alpc_copy_in(from_kernel, &qos, sa.qos_ptr, sizeof(qos))) {
			gb_ob_dereference(port_obj);
			return STATUS_ACCESS_VIOLATION;
		}
		if (qos.length) {
			if (qos.length < sizeof(qos) || qos.level > GB_SEC_DELEGATION) {
				gb_ob_dereference(port_obj);
				return STATUS_BAD_IMPERSONATION_LEVEL;
			}
			level = min_t(u32, qos.level, GB_SEC_IMPERSONATION);
			dyn = qos.tracking != 0;
		}
	}
	thr = gb_ps_current_thread();
	prc = gb_ps_current_process();
	if (thr)
		tok = gb_se_reference_impersonation_token(thr, NULL, NULL, &imp_lvl);
	if (tok)
		level = min(level, imp_lvl);
	else if (prc)
		tok = gb_se_reference_primary_token(prc);

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx) {
		if (tok)
			gb_ob_dereference(tok);
		gb_ob_dereference(port_obj);
		return STATUS_NO_MEMORY;
	}
	ctx->id = (u64)atomic64_inc_return(&gb_alpc_next_ctx_id);
	ctx->port = port_obj;
	ctx->token = tok;
	ctx->level = level;
	ctx->dynamic_tracking = dyn;
	ctx->bad_imp = !dyn && (imp_lvl < GB_SEC_IMPERSONATION);

	sa.context_handle = ctx->id;
	if (gb_alpc_copy_out(from_kernel, attr_ptr, &sa, sizeof(sa))) {
		gb_alpc_sec_ctx_free(ctx);
		gb_ob_dereference(port_obj);
		return STATUS_ACCESS_VIOLATION;
	}
	mutex_lock(&gb_alpc_lock);
	if (((struct gb_alpc_port *)port_obj)->closing) {
		mutex_unlock(&gb_alpc_lock);
		gb_alpc_sec_ctx_free(ctx);
		gb_ob_dereference(port_obj);
		return GB_STATUS_PORT_DISCONNECTED;
	}
	list_add_tail(&ctx->node, &gb_alpc_sec_ctxs);
	mutex_unlock(&gb_alpc_lock);
	gb_ob_dereference(port_obj);
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtAlpcDeleteSecurityContext(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcDeleteSecurityContext(false, a);
}

NTSTATUS gb_alpc_NtAlpcDeleteSecurityContext(bool from_kernel, const u64 *a)
{
	u64 ctx_id = a[2];
	struct gb_alpc_sec_ctx *ctx, *found = NULL;

	(void)from_kernel;
	if (!ctx_id)
		return STATUS_SUCCESS;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(ctx, &gb_alpc_sec_ctxs, node) {
		if (ctx->id == ctx_id) {
			list_del(&ctx->node);
			found = ctx;
			break;
		}
	}
	mutex_unlock(&gb_alpc_lock);
	gb_alpc_sec_ctx_free(found);
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtAlpcRevokeSecurityContext(const u64 *a)
{
	u64 ctx_id = a[2];
	struct gb_alpc_sec_ctx *ctx;

	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	if (!ctx_id)
		return STATUS_SUCCESS;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(ctx, &gb_alpc_sec_ctxs, node) {
		if (ctx->id == ctx_id) {
			ctx->revoked = true;
			break;
		}
	}
	mutex_unlock(&gb_alpc_lock);
	return STATUS_SUCCESS;
}

/* NtAlpcCreateResourceReserve(HANDLE Port, ULONG Flags, SIZE_T MsgSize, PHANDLE OutResource) */
NTSTATUS gb_svc_NtAlpcCreateResourceReserve(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcCreateResourceReserve(false, a);
}

NTSTATUS gb_alpc_NtAlpcCreateResourceReserve(bool from_kernel, const u64 *a)
{
	u64 out_ptr = a[3];
	u64 res_id = (u64)atomic64_inc_return(&gb_alpc_next_res_id);

	if (out_ptr && gb_alpc_copy_out(from_kernel, out_ptr, &res_id, sizeof(res_id)))
		return STATUS_ACCESS_VIOLATION;
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtAlpcDeleteResourceReserve(const u64 *a)
{
	(void)a;
	return STATUS_SUCCESS;
}

NTSTATUS gb_svc_NtAlpcCancelMessage(const u64 *a)
{
	if (gb_ob_is_kernel_handle((HANDLE)(uintptr_t)a[0]))
		return STATUS_INVALID_HANDLE;
	return gb_alpc_NtAlpcCancelMessage(false, a);
}

/*
 * NtAlpcCancelMessage(Port, Flags, PALPC_CONTEXT_ATTR): ends a request without an answer.
 * As measured: the receiver gets STATUS_PENDING and the sender a "canceled" message. A sender that
 * cancels what was received already gets STATUS_MESSAGE_RETRIEVED and no message.
 */
NTSTATUS gb_alpc_NtAlpcCancelMessage(bool from_kernel, const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	struct gb_alpc_ctx_attr_u context;
	struct gb_alpc_awaiting *aw;
	struct gb_alpc_port *port;
	bool receiver = false;
	PVOID obj = NULL;
	LIST_HEAD(ended);
	NTSTATUS st;

	if (gb_alpc_copy_in(from_kernel, &context, a[2], sizeof(context)))
		return STATUS_ACCESS_VIOLATION;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = obj;
	/* Answered or never sent. rpcrt4 ends its program when it gets anything else here. */
	st = context.message_id ? GB_STATUS_INVALID_MESSAGE : GB_STATUS_MESSAGE_NOT_FOUND;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(aw, &gb_alpc_awaiting_list, node) {
		if (aw->msg_id != context.message_id ||
		    (aw->callback_id && aw->callback_id != context.callback_id))
			continue;
		receiver = aw->sender.delivered && gb_alpc_receiver_matches(port, aw);
		if (!receiver && !(port->conn && aw->conn == port->conn &&
				   aw->request_inbox != port->inbox))
			continue;
		if (aw->canceled) {
			st = GB_STATUS_REQUEST_CANCELED;
			break;
		}
		st = receiver ? STATUS_PENDING :
		     aw->sender.delivered ? GB_STATUS_MESSAGE_RETRIEVED : STATUS_SUCCESS;
		aw->waited |= !receiver;
		gb_alpc_cancel_locked(aw, &ended, true);
		break;
	}
	mutex_unlock(&gb_alpc_lock);
	gb_alpc_finish_cancels(&ended, true);
	gb_ob_dereference(obj);
	return st;
}

/* Both open operations share the same x64 arguments. Preserve a zero
 * desired mask instead of silently granting full process or thread access.
 */
static NTSTATUS gb_alpc_open_sender(bool from_kernel, const u64 *a,
				    enum gb_sender_object kind)
{
	HANDLE port = (HANDLE)(uintptr_t)a[1], h = NULL;
	struct gb_port_message_u pm;
	ULONG attrs = 0, raw_oa_attrs = 0;
	PVOID target = NULL;
	NTSTATUS st;

	if (!a[0] || !a[2])
		return STATUS_INVALID_PARAMETER;
	if (!from_kernel && gb_ob_is_kernel_handle(port))
		return STATUS_INVALID_HANDLE;
	if (gb_alpc_header_in(from_kernel, gb_alpc_header_len((u32)a[3]), &pm, a[2]))
		return STATUS_ACCESS_VIOLATION;
	if (a[5]) {
		OBJECT_ATTRIBUTES oa;

		if (gb_alpc_copy_in(from_kernel, &oa, a[5], sizeof(oa)))
			return STATUS_ACCESS_VIOLATION;
		raw_oa_attrs = oa.Attributes;
		attrs = oa.Attributes &
			(gb_alpc_is_kptr(from_kernel, a[5]) ?
			 (GB_OBJ_INHERIT | GB_OBJ_KERNEL_HANDLE) : GB_OBJ_INHERIT);
	}
	if (gb_alpc_is_kptr(from_kernel, a[0]))
		attrs |= GB_OBJ_KERNEL_HANDLE;
	st = gb_alpc_reference_sender(port, &pm, kind, &target, NULL, NULL);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session && from_kernel))
			pr_info("glassbone[alpc]: kopensender kind=%s msg_id=%u desired=%08x st=%08x\n",
				kind == GB_SENDER_PROCESS ? "proc" : "thrd",
				pm.message_id, (u32)a[4], (u32)st);
		return st;
	}
	{
		u64 target_id = kind == GB_SENDER_PROCESS ?
				(u64)(uintptr_t)gb_ps_process_id(target) :
				(u64)(uintptr_t)gb_ps_thread_id(target);

		st = gb_ob_create_handle(target, (ACCESS_MASK)a[4], attrs, &h);
		gb_ps_dereference(target);
		if (!NT_SUCCESS(st)) {
			if (unlikely((gb_trace_session || gb_trace_nt) && from_kernel))
				pr_info("glassbone[alpc]: kopensender kind=%s msg_id=%u desired=%08x st=%08x\n",
					kind == GB_SENDER_PROCESS ? "proc" : "thrd",
					pm.message_id, (u32)a[4], (u32)st);
			return st;
		}
		st = gb_alpc_write_handle_user(from_kernel, a[0], h);
		if (!NT_SUCCESS(st)) {
			gb_ob_close_handle(h);
			if (unlikely((gb_trace_session || gb_trace_nt) && from_kernel))
				pr_info("glassbone[alpc]: kopensender kind=%s msg_id=%u desired=%08x st=%08x\n",
					kind == GB_SENDER_PROCESS ? "proc" : "thrd",
					pm.message_id, (u32)a[4], (u32)st);
			return st;
		}
		if (unlikely((gb_trace_session || gb_trace_nt) && from_kernel))
			pr_info("glassbone[alpc]: kopensender kind=%s msg_id=%u tid=%llu flg=%x oa=%llx(%x) desired=%08x h=%px st=00000000\n",
				kind == GB_SENDER_PROCESS ? "proc" : "thrd",
				pm.message_id, (unsigned long long)target_id,
				(u32)a[3], (unsigned long long)a[5],
				raw_oa_attrs, (u32)a[4], h);
	}
	return STATUS_SUCCESS;
}

NTSTATUS gb_alpc_NtAlpcOpenSenderProcess(bool from_kernel, const u64 *a)
{
	return gb_alpc_open_sender(from_kernel, a, GB_SENDER_PROCESS);
}

NTSTATUS gb_alpc_NtAlpcOpenSenderThread(bool from_kernel, const u64 *a)
{
	return gb_alpc_open_sender(from_kernel, a, GB_SENDER_THREAD);
}

NTSTATUS gb_svc_NtAlpcOpenSenderProcess(const u64 *a)
{
	return gb_alpc_NtAlpcOpenSenderProcess(false, a);
}

NTSTATUS gb_svc_NtAlpcOpenSenderThread(const u64 *a)
{
	return gb_alpc_NtAlpcOpenSenderThread(false, a);
}

static void gb_alpc_trace_impersonate(u32 flags, u32 level, const struct gb_alpc_sender_diag *diag,
				      u32 mid, NTSTATUS st)
{
	static DEFINE_SPINLOCK(lock);
	static struct {
		pid_t pid;
		u32 flags;
		u32 level;
		u32 conn_lvl;
		u32 st;
		bool has_sec_ctx;
		bool allow_imp;
		bool bad_imp;
		bool no_imp;
	} seen[64];
	static unsigned int count;
	pid_t pid = task_tgid_vnr(current);
	u32 conn_lvl = diag ? diag->conn_level : 0;
	bool has_sec_ctx = diag ? diag->has_sec_ctx : false;
	bool allow_imp = diag ? diag->allow_impersonation : false;
	bool bad_imp = diag ? diag->bad_imp_level : false;
	bool no_imp = diag ? diag->no_impersonate : false;
	unsigned long irq;
	unsigned int i;
	bool emit = false;

	spin_lock_irqsave(&lock, irq);
	for (i = 0; i < count; i++) {
		if (seen[i].pid == pid && seen[i].flags == flags &&
		    seen[i].level == level && seen[i].conn_lvl == conn_lvl &&
		    seen[i].has_sec_ctx == has_sec_ctx && seen[i].allow_imp == allow_imp &&
		    seen[i].bad_imp == bad_imp && seen[i].no_imp == no_imp &&
		    seen[i].st == (u32)st)
			break;
	}
	if (i == count) {
		if (count < ARRAY_SIZE(seen)) {
			seen[count].pid = pid;
			seen[count].flags = flags;
			seen[count].level = level;
			seen[count].conn_lvl = conn_lvl;
			seen[count].has_sec_ctx = has_sec_ctx;
			seen[count].allow_imp = allow_imp;
			seen[count].bad_imp = bad_imp;
			seen[count].no_imp = no_imp;
			seen[count].st = (u32)st;
			count++;
		}
		emit = true;
	}
	spin_unlock_irqrestore(&lock, irq);
	if (emit)
		pr_info("glassbone[alpc]: imp pid=%d flags=%#x level=%u conn_lvl=%u allow=%u noimp=%u sec_ctx=%u bad_imp=%u mid=%u st=%08x\n",
			pid, flags, level, conn_lvl, allow_imp ? 1U : 0U,
			no_imp ? 1U : 0U, has_sec_ctx ? 1U : 0U, bad_imp ? 1U : 0U,
			mid, (u32)st);
}

NTSTATUS gb_alpc_NtAlpcImpersonateClientOfPort(bool from_kernel, const u64 *a)
{
	HANDLE port = (HANDLE)(uintptr_t)a[0];
	struct gb_port_message_u pm;
	struct gb_alpc_sender_diag diag = { };
	PVOID tok = NULL;
	u32 flags = (u32)a[2];
	u32 level = 0;
	NTSTATUS st;

	if (!from_kernel && gb_ob_is_kernel_handle(port))
		return STATUS_INVALID_HANDLE;
	if (!a[1])
		return STATUS_NO_TOKEN;
	if (gb_alpc_received_header_in(from_kernel, &pm, a[1]))
		return STATUS_ACCESS_VIOLATION;
	st = gb_alpc_reference_sender(port, &pm, GB_SENDER_TOKEN, &tok, &level, &diag);
	if (!NT_SUCCESS(st)) {
		if (unlikely(gb_trace_session))
			gb_alpc_trace_impersonate(flags, 0, NULL, pm.message_id, st);
		return st;
	}
	if (flags & ~0xfU) {
		st = STATUS_INVALID_PARAMETER;
	} else if (!diag.allow_impersonation) {
		/*
		 * Empirically verified on Windows 11 x64: when a client supplies
		 * ALPC_PORT_ATTRIBUTES without ALPC_PORFLG_ALLOW_IMPERSONATION
		 * (0x10000) and does not attach a per-message ALPC_ATTR_SECURITY
		 * context, all impersonation attempts return STATUS_ACCESS_DENIED.
		 */
		st = STATUS_ACCESS_DENIED;
	} else if (diag.bad_imp_level) {
		/*
		 * Empirically verified on Windows 11 x64: when the client thread
		 * was itself impersonating below SecurityImpersonation while
		 * sending on a non-anonymous security context, flags=0/2/4/8
		 * return STATUS_BAD_IMPERSONATION_LEVEL (0xC00000A5), whereas
		 * flags=1 (ALPC_IMPERSONATEFLG_ANONYMOUS) falls back to
		 * SecurityAnonymous (0).
		 */
		if (flags == 0x1U)
			st = gb_se_impersonate_anonymous_kernel(gb_ps_current_thread(),
								 GB_SEC_ANONYMOUS);
		else
			st = STATUS_BAD_IMPERSONATION_LEVEL;
	} else {
		u32 target = level;

		/*
		 * Empirically verified on Windows 11 x64:
		 * - Bit 0 (ALPC_IMPERSONATEFLG_ANONYMOUS) enables anonymous
		 *   fallback on bad client impersonation level without replacing
		 *   a valid client's real token.
		 * - Bits 1..3 select an explicit target impersonation level
		 *   (0x2/0x3 = Anonymous, 0x4..0x7 = Identification, 0x8..0xb =
		 *   Impersonation, 0xc..0xf = Delegation). Never upgrade past the
		 *   client's granted SQOS level (returns STATUS_ACCESS_DENIED).
		 * - Anonymous impersonation (S-1-5-7 at SecurityAnonymous) is used
		 *   only when the effective target level is SecurityAnonymous (0).
		 */
		if (flags & 0xeU) {
			u32 req = (flags & 0xcU) >> 2;

			if (level < req) {
				gb_ob_dereference(tok);
				if (unlikely(gb_trace_session))
					gb_alpc_trace_impersonate(flags, level, &diag,
								  pm.message_id,
								  STATUS_ACCESS_DENIED);
				return STATUS_ACCESS_DENIED;
			}
			target = req;
		}
		if (target == GB_SEC_ANONYMOUS)
			st = gb_se_impersonate_anonymous_kernel(gb_ps_current_thread(),
								 GB_SEC_ANONYMOUS);
		else
			st = gb_se_impersonate_token_kernel(tok, target);
	}
	gb_ob_dereference(tok);
	if (unlikely(gb_trace_session))
		gb_alpc_trace_impersonate(flags, level, &diag, pm.message_id, st);
	return st;
}

NTSTATUS gb_svc_NtAlpcImpersonateClientOfPort(const u64 *a)
{
	return gb_alpc_NtAlpcImpersonateClientOfPort(false, a);
}

/* gb_alpc_lock serializes registration, lookup and disconnect. */
static struct gb_error_listener *gb_find_error_listener(u32 session)
{
	struct gb_error_listener *listener;

	list_for_each_entry(listener, &gb_error_listeners, node)
		if (listener->session == session)
			return listener;
	return NULL;
}

/* NtSetDefaultHardErrorPort(HANDLE DefaultHardErrorPort) */
NTSTATUS gb_svc_NtSetDefaultHardErrorPort(const u64 *a)
{
	HANDLE port_h = (HANDLE)(uintptr_t)a[0];
	struct gb_error_listener *listener;
	struct gb_alpc_port *port;
	PVOID port_obj = NULL;
	NTSTATUS st;

	if (!gb_se_single_privilege_check(7, gb_caller_mode())) /* SeTcbPrivilege */
		return STATUS_PRIVILEGE_NOT_HELD;
	if (!port_h || gb_ob_is_kernel_handle(port_h))
		return STATUS_INVALID_HANDLE;
	st = gb_ob_reference_by_handle(port_h, gb_alpc_port_type, &port_obj, NULL);
	if (!NT_SUCCESS(st))
		return st;
	port = port_obj;
	listener = kzalloc(sizeof(*listener), GFP_KERNEL);
	if (!listener) {
		gb_ob_dereference(port);
		return STATUS_NO_MEMORY;
	}
	listener->port = port;
	listener->session = gb_ps_process_session_id(gb_ps_current_process());
	mutex_lock(&gb_alpc_lock);
	if (gb_alpc_exiting || port->kind != GB_ALPC_CONNECTION ||
	    !port->registered || !port->inbox || READ_ONCE(port->inbox->closed))
		st = GB_STATUS_PORT_DISCONNECTED;
	else if (port->max_msg_len < sizeof(struct gb_hard_error_message))
		st = STATUS_BUFFER_TOO_SMALL;
	else if (gb_find_error_listener(listener->session))
		st = STATUS_UNSUCCESSFUL;
	else {
		struct gb_error_listener *entry;

		/* A duplicate handle cannot redirect a second session here. */
		list_for_each_entry(entry, &gb_error_listeners, node) {
			if (entry->port == port) {
				st = STATUS_UNSUCCESSFUL;
				break;
			}
		}
		if (!st)
			list_add_tail(&listener->node, &gb_error_listeners);
	}
	mutex_unlock(&gb_alpc_lock);
	if (st) {
		gb_ob_dereference(port);
		kfree(listener);
	} else {
		static const WCHAR err_ready_path[] = L"\\KernelObjects\\SystemErrorPortReady";
		UNICODE_STRING us = {
			.Length = (u16)(sizeof(err_ready_path) - sizeof(WCHAR)),
			.MaximumLength = (u16)sizeof(err_ready_path),
			.Buffer = (WCHAR *)err_ready_path,
		};
		PVOID ev = NULL;

		if (NT_SUCCESS(gb_ob_reference_by_name(&us, GB_OBJ_CASE_INSENSITIVE,
						       gb_ke_event_type, &ev))) {
			gb_ke_set_event((PKEVENT)ev);
			gb_ob_dereference(ev);
		}
	}
	return st;
}

static struct gb_alpc_port *gb_reference_error_port(void)
{
	PEPROCESS process = gb_ps_current_process();
	struct gb_alpc_port *port;
	struct gb_error_listener *listener;
	u32 session;

	if (!process)
		return NULL;
	port = gb_ps_reference_exception_port(process, NULL);
	if (port)
		return port;
	session = gb_ps_process_session_id(process);
	mutex_lock(&gb_alpc_lock);
	listener = gb_find_error_listener(session);
	if (listener) {
		port = listener->port;
		gb_ob_reference(port);
	}
	mutex_unlock(&gb_alpc_lock);
	return port;
}

/* NtRaiseHardError(Status, Count, UnicodeMask, Parameters, Options, Response).
 * Only the registered receiver supplies a response. A missing, unresponsive
 * or disconnected port must not appear to have acknowledged an error.
 */
#define GB_HARD_ERROR_OVERRIDE 0x10000000U /* HARDERROR_OVERRIDE_ERRORMODE, in the status */

NTSTATUS gb_svc_NtRaiseHardError(const u64 *a)
{
	struct gb_hard_error_message req = { 0 }, reply;
	struct gb_ps_proc_attrs *attrs;
	struct gb_alpc_port *port;
	u32 __user *response = (u32 __user *)(uintptr_t)a[5];
	size_t size = sizeof(reply);
	NTSTATUS st;
	u32 i;

	req.count = (u32)a[1];
	req.string_mask = (u32)a[2];
	req.options = (u32)a[4];
	if (req.count > ARRAY_SIZE(req.params) || req.string_mask >> req.count ||
	    req.options > 8)
		return STATUS_INVALID_PARAMETER;
	if (!response || !access_ok(response, sizeof(*response)))
		return STATUS_ACCESS_VIOLATION;
	if (req.options == 6) { /* OptionShutdownSystem */
		if (!gb_se_single_privilege_check(19, gb_caller_mode())) /* SeShutdownPrivilege */
			return STATUS_PRIVILEGE_NOT_HELD;
		return STATUS_NOT_SUPPORTED;
	}
	if (req.count && copy_from_user(req.params, (const void __user *)(uintptr_t)a[3],
					req.count * sizeof(req.params[0])))
		return STATUS_ACCESS_VIOLATION;
	if (unlikely(gb_trace_session))
		pr_info("glassbone[harderr]: pid=%d status=0x%08x cnt=%u mask=0x%x opt=%u p0=0x%llx p1=0x%llx p2=0x%llx p3=0x%llx\n",
			task_tgid_vnr(current), (u32)a[0], req.count, req.string_mask, req.options,
			(unsigned long long)req.params[0], (unsigned long long)req.params[1],
			(unsigned long long)req.params[2], (unsigned long long)req.params[3]);
	for (i = 0; i < req.count; i++) {
		UNICODE_STRING str;

		if (!(req.string_mask & BIT(i)))
			continue;
		if (copy_from_user(&str, (const void __user *)(uintptr_t)req.params[i],
				   sizeof(str)))
			return STATUS_ACCESS_VIOLATION;
		if ((str.Length & 1) || str.Length > str.MaximumLength)
			return STATUS_INVALID_PARAMETER;
		if (str.Length && (!access_ok((const void __user *)str.Buffer, str.Length) ||
				   fault_in_readable((const char __user *)str.Buffer, str.Length)))
			return STATUS_ACCESS_VIOLATION;
	}
	attrs = gb_ps_process_attrs(gb_ps_current_process());
	if (attrs && !(READ_ONCE(attrs->default_hard_error_mode) & GB_PS_SHOWS_HARD_ERRORS) &&
	    !((u32)a[0] & GB_HARD_ERROR_OVERRIDE)) /* nobody is asked, the program goes on */
		return put_user(0U, response) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
	port = gb_reference_error_port();
	if (!port)
		return GB_STATUS_PORT_DISCONNECTED;
	req.header.data_length = sizeof(req) - sizeof(req.header);
	req.header.total_length = sizeof(req);
	req.header.type = GB_LPC_ERROR_EVENT;
	req.status = (NTSTATUS)a[0];
	req.timestamp = ktime_get_real_ns() / 100 + 116444736000000000ULL;
	req.response = 1; /* ResponseNotHandled */
	st = gb_alpc_kernel_send_wait_reply(port, &req, &reply, &size, NULL);
	gb_ob_dereference(port);
	if (st == STATUS_TIMEOUT)
		return (NTSTATUS)0xC00000B5L; /* STATUS_IO_TIMEOUT */
	if (st)
		return NT_SUCCESS(st) ? STATUS_CANCELLED : st;
	if (size != sizeof(reply) || reply.response > 10)
		return GB_STATUS_REPLY_MESSAGE_MISMATCH;
	return put_user(reply.response, response) ? STATUS_ACCESS_VIOLATION : STATUS_SUCCESS;
}

/* ---- Module init / exit ---- */

int gb_alpc_init(void)
{
	static const WCHAR port_name[] = {
		'A', 'L', 'P', 'C', ' ', 'P', 'o', 'r', 't', 0
	};
	struct gb_object_type_initializer init;
	NTSTATUS st;

	gb_alpc_exiting = false;
	INIT_DELAYED_WORK(&gb_alpc_srm_work, gb_alpc_srm_connect_fn);
	gb_alpc_cb_wq = alloc_workqueue("gb_alpc_cb", WQ_UNBOUND, 4);
	if (!gb_alpc_cb_wq)
		return -ENOMEM;

	memset(&init, 0, sizeof(init));
	init.Length = sizeof(init);
	init.ObjectTypeFlags = GB_OBTYPE_MAINTAIN_HANDLES;
	init.GenericMapping[0] = 0x00020001U;
	init.GenericMapping[1] = 0x00010001U;
	init.GenericMapping[2] = 0x00120001U;
	init.GenericMapping[3] = GB_ALPC_PORT_ALL_ACCESS;
	init.ValidAccessMask = GB_ALPC_PORT_ALL_ACCESS;

	st = gb_ob_create_type(port_name, &init, &gb_alpc_port_procs, &gb_alpc_port_type);
	return NT_SUCCESS(st) ? 0 : -ENOMEM;
}

void gb_alpc_quiesce(void)
{
	struct gb_alpc_port *p;
	struct gb_alpc_sync_waiter *sw;
	struct gb_alpc_pending_conn *pc;

	WRITE_ONCE(gb_alpc_exiting, true);
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(p, &gb_alpc_ports, reg_node) {
		if (p->inbox)
			wake_up_all(&p->inbox->wq);
	}
	list_for_each_entry(sw, &gb_alpc_sync_waiters, node) {
		sw->err = STATUS_ALERTED;
		WRITE_ONCE(sw->done, true);
		wake_up_all(&sw->wq);
	}
	list_for_each_entry(pc, &gb_alpc_pending_conns, node) {
		if (pc->conn)
			wake_up_all(&pc->conn->connect_wq);
	}
	mutex_unlock(&gb_alpc_lock);
	if (gb_alpc_cb_wq)
		flush_workqueue(gb_alpc_cb_wq);
}

void gb_alpc_exit(void)
{
	struct gb_alpc_awaiting *aw, *awtmp;
	struct gb_alpc_section *sec, *stmp;
	struct gb_alpc_view *v, *vtmp;
	struct gb_alpc_sec_ctx *sctx, *sctx_tmp;
	struct gb_alpc_delivered_msg *dm, *dm_tmp;
	struct gb_error_listener *listener, *next;
	LIST_HEAD(listeners);
	LIST_HEAD(failed);
	LIST_HEAD(abandoned);
	LIST_HEAD(dead_ctxs);
	LIST_HEAD(dead_dms);

	WRITE_ONCE(gb_alpc_exiting, true);
	cancel_delayed_work_sync(&gb_alpc_srm_work);
	if (gb_alpc_cb_wq) {
		destroy_workqueue(gb_alpc_cb_wq);
		gb_alpc_cb_wq = NULL;
	}

	mutex_lock(&gb_alpc_lock);
	list_splice_init(&gb_error_listeners, &listeners);
	if (gb_alpc_srm_lsa_conn) {
		gb_alpc_conn_put(gb_alpc_srm_lsa_conn);
		gb_alpc_srm_lsa_conn = NULL;
	}
	list_splice_init(&gb_alpc_pending_conns, &failed);
	list_splice_init(&gb_alpc_awaiting_list, &abandoned);
	list_for_each_entry_safe(sec, stmp, &gb_alpc_sections, node) {
		list_del(&sec->node);
		gb_alpc_free_section(sec);
	}
	list_for_each_entry_safe(v, vtmp, &gb_alpc_views, node) {
		list_del(&v->node);
		gb_alpc_unmap_view_free(v, false);
	}
	list_splice_init(&gb_alpc_sec_ctxs, &dead_ctxs);
	list_splice_init(&gb_alpc_delivered_msgs, &dead_dms);
	mutex_unlock(&gb_alpc_lock);
	list_for_each_entry_safe(sctx, sctx_tmp, &dead_ctxs, node) {
		list_del(&sctx->node);
		gb_alpc_sec_ctx_free(sctx);
	}
	list_for_each_entry_safe(dm, dm_tmp, &dead_dms, node) {
		list_del(&dm->node);
		kfree(dm);
	}
	gb_alpc_release_failed_connects(&failed);
	list_for_each_entry_safe(aw, awtmp, &abandoned, node) {
		list_del(&aw->node);
		gb_alpc_awaiting_put(aw);
	}
	list_for_each_entry_safe(listener, next, &listeners, node) {
		list_del(&listener->node);
		gb_ob_dereference(listener->port);
		kfree(listener);
	}

	gb_alpc_port_type = NULL;
}

static struct gb_alpc_inbox *gb_alpc_target_inbox_for_port(struct gb_alpc_port *port)
{
	if (!port)
		return NULL;
	if (port->kind == GB_ALPC_CONNECTION)
		return port->inbox;
	if (!port->conn || READ_ONCE(port->conn->disconnected))
		return NULL;
	return (port->kind == GB_ALPC_CLIENT_COMM) ?
		port->conn->server_inbox : port->conn->client_inbox;
}

NTSTATUS gb_alpc_kernel_request_port(PVOID port_obj, const void *kmsg)
{
	struct gb_alpc_port *port;
	struct gb_alpc_inbox *dst;
	struct gb_port_message_u pm;
	struct gb_alpc_msg *msg;
	u8 *payload = NULL;

	if (!port_obj || !kmsg || gb_ob_type_of(port_obj) != gb_alpc_port_type)
		return STATUS_INVALID_HANDLE;
	port = port_obj;
	dst = gb_alpc_target_inbox_for_port(port);
	if (!dst)
		return GB_STATUS_PORT_DISCONNECTED;

	memcpy(&pm, kmsg, sizeof(pm));
	if (pm.data_length > GB_MAX_PORT_MESSAGE_TOTAL - GB_PORT_MESSAGE_LEN)
		return STATUS_INVALID_PARAMETER;
	if (pm.data_length > 0) {
		payload = kmemdup((const u8 *)kmsg + GB_PORT_MESSAGE_LEN,
				  pm.data_length, GFP_KERNEL);
		if (!payload)
			return STATUS_NO_MEMORY;
	}

	msg = kzalloc(sizeof(*msg), GFP_KERNEL);
	if (!msg) {
		kfree(payload);
		return STATUS_NO_MEMORY;
	}
	msg->msg_id = gb_alpc_alloc_msg_id();
	msg->callback_id = pm.callback_id;
	msg->msg_type = (pm.type & GB_LPC_TYPE_MASK) == GB_LPC_PROCESS_MOVED ?
			GB_LPC_PROCESS_MOVED : GB_LPC_DATAGRAM | (pm.type & 0x8000U);
	if (port->conn) {
		msg->conn_id = port->conn->id;
		msg->conn = port->conn;
		gb_alpc_conn_get(port->conn);
		msg->port_context = (port->kind == GB_ALPC_CLIENT_COMM) ?
				    READ_ONCE(port->conn->port_context) : 0;
	}
	gb_alpc_capture_sender(msg);
	msg->data = payload;
	msg->data_len = pm.data_length;
	gb_alpc_inbox_push(dst, msg);
	return STATUS_SUCCESS;
}

/* Tells the owner of a process's former exception port that the process has another one now. */
void gb_alpc_send_process_moved(PVOID port_obj, PEPROCESS process)
{
	struct {
		struct gb_port_message_u header;
		u64 process_id;
	} req = {
		.header = {
			.data_length = sizeof(req.process_id),
			.total_length = sizeof(req),
			.type = GB_LPC_PROCESS_MOVED,
		},
		.process_id = (u64)(uintptr_t)gb_ps_process_id(process),
	};

	gb_alpc_kernel_request_port(port_obj, &req);
}

/*
 * A thread has ended: tells a port that it was registered with, or the exception port of its process. csrss.exe has every program and its
 * first thread open until it hears this.
 */
void gb_alpc_send_client_died(PVOID port_obj, PETHREAD thread)
{
	struct gb_alpc_port *port = port_obj;
	struct gb_alpc_inbox *dst = gb_alpc_target_inbox_for_port(port);
	struct gb_alpc_msg *msg = dst ? kzalloc(sizeof(*msg), GFP_KERNEL) : NULL;

	if (!msg)
		return;
	msg->data = kmemdup(gb_ps_field(thread, gb_ps_layout.ethread_create_time), sizeof(u64), GFP_KERNEL);
	msg->data_len = msg->data ? sizeof(u64) : 0;
	msg->msg_id = gb_alpc_alloc_msg_id();
	msg->msg_type = GB_LPC_CLIENT_DIED;
	msg->sender_pid = (u32)(uintptr_t)gb_ps_thread_process_id(thread);
	msg->sender_tid = (u32)(uintptr_t)gb_ps_thread_id(thread);
	if (port->conn) {
		msg->conn_id = port->conn->id;
		msg->conn = port->conn;
		gb_alpc_conn_get(port->conn);
		msg->port_context = port->kind == GB_ALPC_CLIENT_COMM ? READ_ONCE(port->conn->port_context) : 0;
	}
	gb_alpc_inbox_push(dst, msg);
}

/* The caller of a request gives up on the answer, or a connection attempt ends. Neither the queue
 * nor the reply slots may keep its process, token or pointers.
 */
static void gb_alpc_cancel_request(struct gb_alpc_inbox *dst, u32 id)
{
	struct gb_alpc_awaiting *aw;
	LIST_HEAD(ended);

	mutex_lock(&gb_alpc_lock);
	list_for_each_entry(aw, &gb_alpc_awaiting_list, node) {
		if (aw->msg_id == id && aw->request_inbox == dst && !aw->canceled) {
			aw->waited = true;
			gb_alpc_cancel_locked(aw, &ended, true);
			break;
		}
	}
	mutex_unlock(&gb_alpc_lock);
	if (list_empty(&ended))
		gb_alpc_cancel_queued(dst, id, true);
	else
		gb_alpc_finish_cancels(&ended, true);
}

NTSTATUS gb_alpc_kernel_send_wait_reply(PVOID port_obj, const void *send_msg,
					void *recv_msg, size_t *io_buf_len,
					const LARGE_INTEGER *timeout)
{
	struct gb_alpc_port *port;
	struct gb_alpc_inbox *dst;
	struct gb_port_message_u pm;
	struct gb_alpc_msg *msg;
	struct gb_alpc_awaiting *aw;
	struct gb_alpc_sync_waiter sw;
	u8 *payload = NULL;
	u32 new_id;
	unsigned long wait_jiffies = msecs_to_jiffies(5000);
	int wait_rc;

	if (!port_obj || !send_msg || gb_ob_type_of(port_obj) != gb_alpc_port_type)
		return STATUS_INVALID_HANDLE;
	if (!recv_msg)
		return gb_alpc_kernel_request_port(port_obj, send_msg);

	if (timeout && timeout->QuadPart < 0) {
		u64 rel_ms = div_u64((u64)(-timeout->QuadPart) + 9999ULL, 10000ULL);

		wait_jiffies = msecs_to_jiffies((unsigned int)min_t(u64, rel_ms, 30000ULL));
	}

	port = port_obj;
	dst = gb_alpc_target_inbox_for_port(port);
	if (!dst)
		return GB_STATUS_PORT_DISCONNECTED;

	memcpy(&pm, send_msg, sizeof(pm));
	if (pm.data_length > GB_MAX_PORT_MESSAGE_TOTAL - GB_PORT_MESSAGE_LEN)
		return STATUS_INVALID_PARAMETER;
	if (pm.data_length > 0) {
		payload = kmemdup((const u8 *)send_msg + GB_PORT_MESSAGE_LEN,
				  pm.data_length, GFP_KERNEL);
		if (!payload)
			return STATUS_NO_MEMORY;
	}

	msg = kzalloc(sizeof(*msg), GFP_KERNEL);
	aw = kzalloc(sizeof(*aw), GFP_KERNEL);
	if (!msg || !aw) {
		kfree(msg);
		kfree(aw);
		kfree(payload);
		return STATUS_NO_MEMORY;
	}

	new_id = gb_alpc_alloc_msg_id();
	msg->msg_id = new_id;
	msg->callback_id = pm.callback_id;
	msg->msg_type = GB_LPC_REQUEST | GB_LPC_CONTINUATION_REQUIRED | (pm.type & 0x8000U);
	if ((pm.type & GB_LPC_TYPE_MASK) == GB_LPC_ERROR_EVENT) {
		msg->msg_type = GB_LPC_ERROR_EVENT | GB_LPC_CONTINUATION_REQUIRED;
	}
	if (port->conn) {
		msg->conn_id = port->conn->id;
		msg->conn = port->conn;
		gb_alpc_conn_get(port->conn);
		msg->port_context = (port->kind == GB_ALPC_CLIENT_COMM) ?
				    READ_ONCE(port->conn->port_context) : 0;
	}
	gb_alpc_capture_sender(msg);
	msg->data = payload;
	msg->data_len = pm.data_length;

	aw->msg_id = new_id;
	aw->request_inbox = dst;
	if (port->conn) {
		aw->conn_id = port->conn->id;
		aw->conn = port->conn;
		gb_alpc_conn_get(port->conn);
	}

	memset(&sw, 0, sizeof(sw));
	INIT_LIST_HEAD(&sw.node);
	sw.msg_id = new_id;
	sw.conn_id = aw->conn_id;
	sw.request_inbox = dst;
	sw.reply_inbox = port->inbox;
	init_waitqueue_head(&sw.wq);

	mutex_lock(&gb_alpc_lock);
	if (gb_alpc_exiting || READ_ONCE(dst->closed) ||
	    (port->conn && READ_ONCE(port->conn->disconnected))) {
		sw.err = GB_STATUS_PORT_DISCONNECTED;
		sw.done = true;
	}
	list_add_tail(&aw->node, &gb_alpc_awaiting_list);
	list_add_tail(&sw.node, &gb_alpc_sync_waiters);
	mutex_unlock(&gb_alpc_lock);

	if (READ_ONCE(sw.done))
		gb_alpc_msg_free(msg);
	else
		gb_alpc_inbox_push(dst, msg);

	wait_rc = wait_event_killable_timeout(sw.wq, READ_ONCE(sw.done) || gb_alpc_kthread_stopping(), wait_jiffies);
	mutex_lock(&gb_alpc_lock);
	list_del_init(&sw.node);
	mutex_unlock(&gb_alpc_lock);

	if (!sw.reply) {
		gb_alpc_cancel_request(dst, new_id);
		if (sw.err)
			return sw.err;
		return wait_rc < 0 ? GB_STATUS_KERNEL_APC : STATUS_TIMEOUT;
	}

	{
		struct gb_port_message_u rpm;
		size_t total = GB_PORT_MESSAGE_LEN + sw.reply->data_len;
		size_t cap = (io_buf_len && *io_buf_len >= GB_PORT_MESSAGE_LEN) ?
			     *io_buf_len : GB_MAX_PORT_MESSAGE_TOTAL;
		size_t copy_data = sw.reply->data_len;

		if (total > cap) {
			if (io_buf_len)
				*io_buf_len = total;
			gb_alpc_msg_free(sw.reply);
			return STATUS_BUFFER_TOO_SMALL;
		}
		memset(&rpm, 0, sizeof(rpm));
		rpm.data_length = (u16)copy_data;
		rpm.total_length = (u16)total;
		rpm.type = (u16)sw.reply->msg_type;
		rpm.unique_process = sw.reply->sender_pid;
		rpm.unique_thread = sw.reply->sender_tid;
		rpm.message_id = sw.reply->msg_id;
		rpm.callback_id = sw.reply->callback_id;
		memcpy(recv_msg, &rpm, sizeof(rpm));
		if (copy_data > 0 && sw.reply->data)
			memcpy((u8 *)recv_msg + GB_PORT_MESSAGE_LEN,
			       sw.reply->data, copy_data);
		if (io_buf_len)
			*io_buf_len = total;
		gb_alpc_msg_free(sw.reply);
	}
	return STATUS_SUCCESS;
}

/* Who waits for whom: every request without an answer. A hanging program is often only the last
 * one of a row, and a request over an asynchronous call has no thread that waits for it. The
 * numbers are Linux process and thread ids.
 */
static int gb_alpc_requests_get(char *buf, const struct kernel_param *kp)
{
	const struct gb_alpc_awaiting *aw;
	int len = 0;

	(void)kp;
	mutex_lock(&gb_alpc_lock);
	list_for_each_entry_reverse(aw, &gb_alpc_awaiting_list, node) { /* there is only room for the newest */
		if (len >= (int)PAGE_SIZE - 1)
			break;
		len += scnprintf(buf + len, PAGE_SIZE - len, "%u owes %u.%u request %u%s%s\n",
				 aw->conn ? aw->conn->server_pid / 4 : 0, aw->sender.pid / 4,
				 aw->sender.tid / 4, aw->msg_id, aw->sender.delivered ? "" : " not read",
				 aw->canceled ? " canceled" : "");
	}
	mutex_unlock(&gb_alpc_lock);
	return len;
}

static const struct kernel_param_ops gb_alpc_requests_ops = {
	.get = gb_alpc_requests_get,
};
module_param_cb(alpc_requests, &gb_alpc_requests_ops, NULL, 0400);
