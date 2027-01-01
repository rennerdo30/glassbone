// SPDX-License-Identifier: GPL-2.0-only
/*
 * Programs: which processes are registered, and the images in their memory.
 */
#include "nt_section.h"
#include "nt_exports_internal.h"
#include "nt_peb.h"

DEFINE_SPINLOCK(gb_win_proc_lock);

static LIST_HEAD(gb_win_procs);

static atomic64_t gb_registration_seq = ATOMIC64_INIT(0);

static u64 gb_registration_cookie(void)
{
	u64 cookie;

	do {
		cookie = atomic64_inc_return(&gb_registration_seq);
	} while (!cookie);
	return cookie;
}

struct gb_win_proc *gb_win_proc_find_locked(pid_t tgid)
{
	struct gb_win_proc *wp;

	list_for_each_entry(wp, &gb_win_procs, list) {
		if (wp->tgid == tgid)
			return wp;
	}
	return NULL;
}

bool gb_win_proc_matches(const struct gb_win_proc *wp, struct task_struct *task,
				struct mm_struct *mm)
{
	return wp && mm && wp->registered_mm == mm && READ_ONCE(task->mm) == mm &&
	       wp->leader == task->group_leader && wp->exec_id == READ_ONCE(task->self_exec_id) &&
	       wp->leader_start == task->group_leader->start_time;
}

static struct gb_image_watch *gb_watch_main_image(struct gb_win_proc *wp);

static void gb_unwatch_images(struct gb_win_proc *wp);

void gb_win_proc_put(struct gb_win_proc *wp)
{
	if (wp && refcount_dec_and_test(&wp->refs)) {
		gb_unwatch_images(wp);
		iput(wp->image_inode);
		mmu_notifier_unregister(&wp->mm_exit, wp->registered_mm);
		gb_ps_dereference(wp->process);
		kfree(wp);
	}
}

static void gb_win_proc_exit(struct gb_win_proc *wp);

static void gb_win_proc_exit_begins(struct gb_win_proc *wp)
{
	gb_ps_cleanup_begins();
	wp->of_session = gb_w32_exit_begins(wp->process);
}

static void gb_win_proc_exit_work(struct work_struct *work)
{
	struct gb_win_proc *wp = container_of(work, struct gb_win_proc, exit_work);

	gb_win_proc_exit(wp);
}

/* An inherited descriptor may keep the file live long after the original
 * address space exits. Transfer only this registration's registry reference.
 * Explicit unregister also invokes ->release, after the entry was detached.
 */
static void gb_win_proc_mm_exit(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct gb_win_proc *wp = container_of(mn, struct gb_win_proc, mm_exit);
	unsigned long flags;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	if (wp->registered_mm == mm && gb_win_proc_find_locked(wp->tgid) == wp) {
		list_del_init(&wp->list);
		gb_win_proc_exit_begins(wp);
		queue_work(gb_work_wq, &wp->exit_work);
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
}

static const struct mmu_notifier_ops gb_win_proc_mm_ops = {
	.release = gb_win_proc_mm_exit,
};

/* The File object of a program that starts, referenced, or NULL */
static PVOID gb_image_file_object(PUNICODE_STRING path)
{
	OBJECT_ATTRIBUTES oa = {
		.Length = sizeof(oa), .ObjectName = path, .Attributes = GB_OBJ_CASE_INSENSITIVE | GB_OBJ_KERNEL_HANDLE,
	};
	IO_STATUS_BLOCK iosb;
	PVOID file = NULL;
	HANDLE h;

	if (!NT_SUCCESS(gb_file_create_kernel(&h, GB_READ_ATTRIBUTES, &oa, &iosb, 0, GB_SHARE_ALL,
					      GB_DISPOSITION_OPEN, 0)))
		return NULL;
	if (!NT_SUCCESS(gb_ob_reference_by_handle(h, gb_io_file_object_type, &file, NULL)))
		file = NULL;
	gb_ob_close_handle(h);
	return file;
}

static struct inode *gb_image_inode(const char *path)
{
	UNICODE_STRING name = { .MaximumLength = GLASSBONE_MAX_WIN_PATH * sizeof(WCHAR) };
	struct inode *inode = NULL;
	struct file *filp;
	PVOID file = NULL;
	int chars;

	name.Buffer = kmalloc(name.MaximumLength, GFP_KERNEL);
	if (!name.Buffer)
		return NULL;
	chars = utf8s_to_utf16s(path, strlen(path), UTF16_LITTLE_ENDIAN, (wchar_t *)name.Buffer,
				GLASSBONE_MAX_WIN_PATH);
	if (chars > 0) {
		name.Length = chars * sizeof(WCHAR);
		file = gb_image_file_object(&name);
	}
	kfree(name.Buffer);
	if (!file)
		return NULL;
	filp = gb_file_ref_object_filp(file, NULL);
	if (filp) {
		inode = igrab(file_inode(filp));
		fput(filp);
	}
	gb_ob_dereference(file);
	return inode;
}

/* Whether a program that still runs was started from this file */
bool gb_nt_process_runs_file(PEPROCESS process, const struct file *filp)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	bool same = false;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_for_each_entry(wp, &gb_win_procs, list)
		if (wp->process == process) {
			same = wp->image_inode && wp->image_inode == file_inode(filp);
			break;
		}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return same;
}

static void gb_tell_driver(PVOID routine, u64 a1, u64 a2, u64 a3)
{
	const u64 args[] = { a1, a2, a3 };

	gb_win64_call_on_worker(routine, args, ARRAY_SIZE(args));
}

int gb_nt_register_process(struct file *owner, const struct gb_register_process *req, u64 *cookie)
{
	struct gb_win_proc *wp, *old;
	struct gb_notify_snap snaps[32];
	pid_t tgid = task_tgid_vnr(current);
	pid_t ppid;
	const char *base;
	unsigned long flags;
	size_t n_proc, n_img, i;
	WCHAR *img_w = NULL;
	WCHAR *cmd_w = NULL;

	if (!owner || !req || !cookie || !current->mm)
		return -EINVAL;

	wp = kzalloc(sizeof(*wp), GFP_KERNEL);
	if (!wp)
		return -ENOMEM;

	wp->owner = owner;
	wp->cookie = gb_registration_cookie();
	wp->process = gb_ps_current_process();
	if (!wp->process || wp->process != gb_ps_thread_process(gb_ps_current_thread()) ||
	    !gb_ps_reference(wp->process)) {
		kfree(wp);
		return -EPERM;
	}
	wp->tgid = tgid;
	wp->leader = current->group_leader;
	wp->registered_mm = current->mm;
	INIT_WORK(&wp->exit_work, gb_win_proc_exit_work);
	rcu_read_lock();
	wp->ppid = ppid = task_tgid_vnr(rcu_dereference(current->real_parent));
	rcu_read_unlock();
	{
		int err;

		wp->mm_exit.ops = &gb_win_proc_mm_ops;
		err = mmu_notifier_register(&wp->mm_exit, wp->registered_mm);
		if (err) {
			gb_ps_dereference(wp->process);
			kfree(wp);
			return err;
		}
	}
	wp->exec_id = READ_ONCE(current->self_exec_id);
	wp->leader_start = current->group_leader->start_time;
	wp->peb_addr = req->peb_addr;
	wp->wow64_peb_addr = req->wow64_peb_addr;
	wp->image_base = req->image_base;
	wp->image_size = req->image_size;
	wp->flags = req->flags;
	strscpy(wp->image_path, req->image_path, sizeof(wp->image_path));
	strscpy(wp->command_line, req->command_line, sizeof(wp->command_line));

	base = strrchr(wp->image_path, '\\');
	if (!base)
		base = strrchr(wp->image_path, '/');
	strscpy(wp->image_basename, base ? base + 1 : wp->image_path,
		sizeof(wp->image_basename));

	/* Raw clients may legitimately register without an inspectable PE. */
	init_rwsem(&wp->image_lock);
	INIT_LIST_HEAD(&wp->loader_images);
	wp->image = gb_watch_main_image(wp);
	wp->image_inode = gb_image_inode(wp->image_path);
	refcount_set(&wp->refs, 1);
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	old = gb_win_proc_find_locked(tgid);
	if (gb_win_proc_matches(old, current, current->mm) && old->owner != owner) {
		spin_unlock_irqrestore(&gb_win_proc_lock, flags);
		gb_win_proc_put(wp);
		return -EALREADY;
	}
	if (old)
		list_del(&old->list);
	refcount_inc(&wp->refs);
	list_add_tail(&wp->list, &gb_win_procs);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	gb_win_proc_put(old);
	*cookie = wp->cookie;
	gb_ps_set_current_process_image(req->peb_addr, req->wow64_peb_addr,
					req->image_base, req->image_size, wp->image_basename,
					req->image_path);
	if (gb_ps_current_process())
		gb_peb_begin(gb_ps_current_process(), req->peb_addr, req->wow64_peb_addr);
	if (req->flags & GB_PROC_FLAG_HAS_SESSION) {
		PEPROCESS cur_p = gb_ps_current_process();

		if (cur_p)
			gb_ps_set_process_session_id(
				cur_p,
				(req->flags >> GB_PROC_SESSION_SHIFT) & GB_PROC_SESSION_MASK);
	}

	down_read(&gb_notify_exec_rwsem);
	n_proc = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), true, false);
	if (n_proc > 0) {
		UNICODE_STRING img_u, cmd_u;
		PS_CREATE_NOTIFY_INFO info;
		size_t img_chars = strlen(req->image_path);
		size_t cmd_chars = strlen(req->command_line);

		img_w = kcalloc(img_chars + 1, sizeof(WCHAR), GFP_KERNEL);
		cmd_w = kcalloc(cmd_chars + 1, sizeof(WCHAR), GFP_KERNEL);
		if (img_w && cmd_w) {
			gb_ascii_to_utf16(req->image_path, img_w, img_chars + 1);
			gb_ascii_to_utf16(req->command_line, cmd_w, cmd_chars + 1);

			img_u.Length = (USHORT)(img_chars * sizeof(WCHAR));
			img_u.MaximumLength = (USHORT)((img_chars + 1) * sizeof(WCHAR));
			img_u.Buffer = img_w;

			cmd_u.Length = (USHORT)(cmd_chars * sizeof(WCHAR));
			cmd_u.MaximumLength = (USHORT)((cmd_chars + 1) * sizeof(WCHAR));
			cmd_u.Buffer = cmd_w;

			memset(&info, 0, sizeof(info));
			info.Size = sizeof(info);
			info.Flags = 1; /* FileOpenNameAvailable */
			info.ParentProcessId = gb_ps_encode_cid(ppid);
			info.CreatingThreadId.UniqueProcess = gb_ps_encode_cid(ppid);
			info.CreatingThreadId.UniqueThread = gb_ps_encode_cid(ppid);
			info.ImageFileName = &img_u;
			info.CommandLine = &cmd_u;
			info.CreationStatus = STATUS_SUCCESS;

			for (i = 0; i < n_proc; i++) {
				HANDLE win_pid = gb_ps_encode_cid(tgid);
				HANDLE win_ppid = gb_ps_encode_cid(ppid);

				if (unlikely(gb_trace_nt))
					pr_info("glassbone[trace]: PsNotify CREATE pid=%d ppid=%d kind=%d fn=%px img='%s'\n",
						tgid, ppid, (int)snaps[i].kind,
						snaps[i].routine, req->image_path);
				if (snaps[i].kind == GB_NOTIFY_PROC) {
					gb_tell_driver(snaps[i].routine,
						       (u64)(uintptr_t)win_ppid,
						       (u64)(uintptr_t)win_pid,
						       1ULL);
				} else {
					gb_tell_driver(snaps[i].routine,
						       (u64)(uintptr_t)gb_ps_current_process(),
						       (u64)(uintptr_t)win_pid,
						       (u64)(uintptr_t)&info);
				}
			}
		}
	}

	n_img = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), false, true);
	if (n_img > 0 && req->image_base != 0) {
		UNICODE_STRING img_u;
		/* Drivers go from the inner structure to the outer one, which names the file. */
		IMAGE_INFO_EX image = { .Size = sizeof(image) };
		size_t img_chars = strlen(req->image_path);

		if (!img_w) {
			img_w = kcalloc(img_chars + 1, sizeof(WCHAR), GFP_KERNEL);
			if (img_w)
				gb_ascii_to_utf16(req->image_path, img_w, img_chars + 1);
		}
		if (img_w) {
			img_u.Length = (USHORT)(img_chars * sizeof(WCHAR));
			img_u.MaximumLength = (USHORT)((img_chars + 1) * sizeof(WCHAR));
			img_u.Buffer = img_w;

			image.ImageInfo.Properties = IMAGE_ADDRESSING_MODE_64BIT | IMAGE_INFO_EXTENDED;
			image.ImageInfo.ImageBase = (PVOID)(uintptr_t)req->image_base;
			image.ImageInfo.ImageSize = (SIZE_T)req->image_size;
			image.FileObject = gb_image_file_object(&img_u);

			for (i = 0; i < n_img; i++) {
				if (unlikely(gb_trace_nt))
					pr_info("glassbone[trace]: PsNotify IMAGE pid=%d fn=%px base=0x%llx img='%s'\n",
						tgid, snaps[i].routine,
						(unsigned long long)req->image_base,
						req->image_path);
				gb_tell_driver(snaps[i].routine,
					       (u64)(uintptr_t)&img_u,
					       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
					       (u64)(uintptr_t)&image.ImageInfo);
			}
			if (image.FileObject)
				gb_ob_dereference(image.FileObject);
		}
	}
	up_read(&gb_notify_exec_rwsem);

	kfree(cmd_w);
	kfree(img_w);
	gb_win_proc_put(wp);
	return 0;
}

static void gb_win_proc_exit(struct gb_win_proc *wp)
{
	struct gb_notify_snap snaps[32];
	pid_t tgid = wp->tgid, ppid = wp->ppid;
	KAPC_STATE attached;
	size_t n_proc, i;

	/* In Windows win32k has cleaned up by then and had dxgkrnl destroy its object of the process.
	 * dxgkrnl's callback would destroy it as well, and win32k does not hear of that.
	 */
	gb_w32_wait_process_exit(wp->process);
	/* Windows calls the exit callbacks in the process that ends. dxgkrnl looks up its
	 * own state of the current process there, and a system worker has none.
	 */
	gb_ke_attach_common(wp->process, &attached);
	down_read(&gb_notify_exec_rwsem);
	n_proc = gb_snapshot_notifies(snaps, ARRAY_SIZE(snaps), true, false);
	for (i = 0; i < n_proc; i++) {
		if (unlikely(gb_trace_nt))
			pr_info("glassbone[trace]: PsNotify EXIT pid=%d kind=%d fn=%px\n",
				tgid, (int)snaps[i].kind, snaps[i].routine);
		if (snaps[i].kind == GB_NOTIFY_PROC) {
			gb_tell_driver(snaps[i].routine,
				       (u64)(uintptr_t)gb_ps_encode_cid(ppid),
				       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
				       0ULL);
		} else {
			gb_tell_driver(snaps[i].routine,
				       (u64)(uintptr_t)wp->process,
				       (u64)(uintptr_t)gb_ps_encode_cid(tgid),
				       0ULL);
		}
	}
	up_read(&gb_notify_exec_rwsem);
	gb_ke_detach_common(&attached);
	gb_w32_exit_is_over(wp->of_session);
	gb_win_proc_put(wp);
	gb_ps_cleanup_is_over();
}

/* A rollback names a single attempt. Final file release retires only this
 * file description's registrations, even in another process or a worker.
 */
void gb_nt_unregister_process(struct file *owner, u64 cookie)
{
	struct gb_win_proc *wp, *tmp;
	unsigned long flags;
	LIST_HEAD(dead);

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, tmp, &gb_win_procs, list) {
		if (wp->owner == owner && (!cookie || wp->cookie == cookie))
			list_move_tail(&wp->list, &dead);
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, tmp, &dead, list) {
		list_del_init(&wp->list);
		gb_win_proc_exit_begins(wp);
		/* An exiting task can reach final fput after its NT thread has
		 * already been retired. Driver callbacks require a current thread.
		 * Run these on a live system worker, using the saved process and
		 * CID, just like mm teardown through an inherited descriptor.
		 */
		if ((current->flags & PF_EXITING) || !current->mm ||
		    !gb_win_proc_matches(wp, current, current->mm)) {
			queue_work(gb_work_wq, &wp->exit_work);
			continue;
		}
		if (!cookie)
			gb_w32_teardown_current_process();
		gb_win_proc_exit(wp);
	}
}

u64 gb_win_proc_peb32(PEPROCESS process)
{
	return (u64)(uintptr_t)nt_PsGetProcessWow64Process(process);
}

/* A Ps lookup can create an EPROCESS for an arbitrary Linux task. Only
 * publish an image from the registration of this exact thread group.
 */
bool gb_nt_registered_image(struct task_struct *task, char *dst, size_t cap)
{
	struct gb_win_proc *wp;
	unsigned long flags;
	bool found = false;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(task_tgid_vnr(task));
	if (gb_win_proc_matches(wp, task, READ_ONCE(task->mm)) && wp->peb_addr &&
	    wp->image_base && wp->image_basename[0]) {
		const char *name = strrchr(wp->image_path, '\\');

		if (!name)
			name = strrchr(wp->image_path, '/');
		found = strscpy(dst, name ? name + 1 : wp->image_path, cap) > 0;
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return found;
}

/* The loader's PE mappings are private anonymous memory with separate Linux
 * protections for each section. Neither a Linux executable VMA nor a
 * userspace registration alone establishes MEM_IMAGE. Remember only a
 * validated PE layout and retire it on any unmap, including MAP_FIXED and
 * mremap. A later mapping at the same address is a different allocation.
 */
#define GB_MAX_LOADER_IMAGES 1024U

#define GB_MAX_LOADER_HEADER_BYTES SZ_4M

static void gb_image_set_charge(struct gb_image_watch *image, u64 charge)
{
	atomic64_add(charge - atomic64_xchg(&image->charge, charge), &image->wp->image_commit);
}

static bool gb_image_invalidate(struct mmu_interval_notifier *interval,
				const struct mmu_notifier_range *range, unsigned long seq)
{
	struct gb_image_watch *image = container_of(interval, struct gb_image_watch, interval);

	/* Protections, COW and page migration do not replace the allocation.
	 * No secondary translations are cached, only this one-way latch.
	 */
	if (range->event == MMU_NOTIFY_UNMAP || range->event == MMU_NOTIFY_RELEASE) {
		WRITE_ONCE(image->retired, true);
		gb_image_set_charge(image, 0);
	}
	/* The per-mm registration owns the whole list. Its release work
	 * unregisters every interval after this invalidation finishes.
	 */
	return true;
}

static const struct mmu_interval_notifier_ops gb_image_watch_ops = {
	.invalidate = gb_image_invalidate,
};

void gb_unwatch_image(struct gb_image_watch *image)
{
	if (image) {
		mmu_interval_notifier_remove(&image->interval);
		gb_image_set_charge(image, 0);
		kvfree(image->header);
		kfree(image);
	}
}

static void gb_unwatch_images(struct gb_win_proc *wp)
{
	struct gb_image_watch *image, *tmp;

	/* The last reference excludes all queries and registrations. */
	gb_unwatch_image(wp->image);
	list_for_each_entry_safe(image, tmp, &wp->loader_images, node) {
		list_del(&image->node);
		gb_unwatch_image(image);
	}
}

/* The loader's own pages, or a private view of a layout that all programs share. */
static bool gb_image_vma(struct vm_area_struct *vma, unsigned long addr)
{
	return vma && vma->vm_start <= addr && addr < vma->vm_end &&
	       (vma->vm_file ? gb_image_is_shared(vma->vm_file) : vma_is_anonymous(vma)) &&
	       !(vma->vm_flags & (VM_SHARED | VM_IO | VM_PFNMAP | VM_MIXEDMAP));
}

/* The caller holds mmap_read_lock for this entire snapshot, through the
 * final retirement check. An unmap must never splice two allocations.
 */
bool gb_image_extent(struct mm_struct *mm, const struct gb_image_watch *image, u64 *commit)
{
	unsigned long pos = image->base, end = pos + image->size;
	u64 charge = 0;

	while (pos < end) {
		struct vm_area_struct *vma = find_vma(mm, pos);
		unsigned long next;

		if (!gb_image_vma(vma, pos))
			return false;
		next = min(vma->vm_end, end);
		if (vma->vm_flags & (VM_WRITE | VM_ACCOUNT))
			charge += next - pos;
		pos = next;
	}
	if (commit)
		*commit = charge;
	return true;
}

/* Read only the selected mm's readable header pages. They may be swapped out, or
 * not yet read from a shared layout; both only take memory to bring in.
 * Caller holds mmap_read_lock. Never bypass protections, use another
 * task's current mm or keep page references across queries.
 */
bool gb_image_header_bytes(struct mm_struct *mm, unsigned long addr, void *buf,
				  size_t len, bool compare)
{
	while (len) {
		struct vm_area_struct *vma = find_vma(mm, addr);
		size_t off = offset_in_page(addr), n = min_t(size_t, PAGE_SIZE - off, len);
		struct page *page;
		const u8 *mapping;
		bool equal = true;
		long got;

		if (!gb_image_vma(vma, addr) || !(vma->vm_flags & VM_READ))
			return false;
		got = get_user_pages_remote(mm, addr & PAGE_MASK, 1, 0, &page,
					    NULL);
		if (got != 1)
			return false;
		mapping = kmap_local_page(page);
		if (compare)
			equal = !memcmp(buf, mapping + off, n);
		else
			memcpy(buf, mapping + off, n);
		kunmap_local(mapping);
		put_page(page);
		if (!equal)
			return false;
		addr += n;
		buf = (u8 *)buf + n;
		len -= n;
	}
	return true;
}

struct gb_image_prefix {
	u32 signature;
	struct pe_file_header file;
} __packed;

static bool gb_image_layout(struct mm_struct *mm, struct gb_image_watch *image,
			    u32 nt, const struct gb_image_prefix *prefix)
{
	const struct pe_dos_header *dos = (const void *)image->header;
	const struct pe_file_header *file = &prefix->file;
	const u8 *optional = image->header + nt + sizeof(*prefix);
	const struct pe_optional_header64 *opt = (const void *)optional;
	const struct pe_section_header *rows = (const void *)(optional + file->SizeOfOptionalHeader);
	bool pe32 = file->Machine == 0x14c;
	u32 first_dir = pe32 ? 96 : 112, dirs, entry, i;
	bool executable_entry = false;

	/* Recheck the sizing reads against the captured header. The fields
	 * accessed through opt have identical offsets for PE32 and PE32+.
	 */
	if (dos->e_magic != PE_DOS_SIGNATURE || dos->e_lfanew != nt ||
	    memcmp(image->header + nt, prefix, sizeof(*prefix)) ||
	    !(file->Characteristics & 2) || file->SizeOfOptionalHeader < first_dir ||
	    file->Machine != (pe32 ? 0x14c : PE_MACHINE_AMD64) ||
	    opt->Magic != (pe32 ? 0x10b : PE_OPT_MAGIC_PE32PLUS) ||
	    (pe32 && image->base > (1ULL << 32) - image->size) ||
	    opt->SizeOfImage != image->size || opt->SizeOfHeaders < image->header_len ||
	    opt->SizeOfHeaders > image->size || !is_power_of_2(opt->SectionAlignment) ||
	    opt->SectionAlignment < PAGE_SIZE || !IS_ALIGNED(image->size, opt->SectionAlignment) ||
	    !is_power_of_2(opt->FileAlignment) || opt->FileAlignment < 512 ||
	    opt->FileAlignment > SZ_64K || opt->FileAlignment > opt->SectionAlignment ||
	    !IS_ALIGNED(opt->SizeOfHeaders, opt->FileAlignment))
		return false;
	memcpy(&dirs, optional + first_dir - 4, sizeof(dirs));
	if (dirs > 16 || first_dir + dirs * sizeof(struct pe_data_directory) >
	    file->SizeOfOptionalHeader)
		return false;
	for (i = 0; i < dirs; i++) {
		const struct pe_data_directory *dir = (const void *)(optional + first_dir + i * 8);

		/* The certificate table uses a file offset, not a mapped RVA. */
		if (i != 4 && dir->Size && (dir->VirtualAddress >= image->size ||
				      dir->Size > image->size - dir->VirtualAddress))
			return false;
	}
	image->spans[0].end = PAGE_ALIGN(opt->SizeOfHeaders);
	image->count = 1;
	entry = opt->AddressOfEntryPoint;
	for (i = 0; i < file->NumberOfSections; ++i) {
		struct gb_image_span *prev = &image->spans[image->count - 1];
		u32 start = rows[i].VirtualAddress;
		u32 len = rows[i].VirtualSize ?: rows[i].SizeOfRawData;

		if (!len)
			continue;
		if (!IS_ALIGNED(start, opt->SectionAlignment) || start < prev->end ||
		    start >= image->size || len > image->size - start)
			return false;
		if (start != prev->end) {
			prev = &image->spans[image->count++];
			prev->start = start;
		}
		prev->end = PAGE_ALIGN(start + len);
		if (entry >= start && entry - start < min(len, rows[i].SizeOfRawData) &&
		    (rows[i].Characteristics & PE_SCN_MEM_EXECUTE))
			executable_entry = true;
	}
	if (entry) {
		struct vm_area_struct *vma;

		if (!executable_entry)
			return false;
		vma = find_vma(mm, image->base + entry);
		if (!gb_image_vma(vma, image->base + entry) || !(vma->vm_flags & VM_EXEC))
			return false;
	}
	return image->spans[image->count - 1].end > PAGE_ALIGN(opt->SizeOfHeaders);
}

static struct gb_image_watch *gb_watch_image(struct gb_win_proc *wp, unsigned long base,
					    u32 size, const char *path, bool primary)
{
	struct mm_struct *mm = wp->registered_mm;
	struct gb_image_watch *image;
	struct pe_dos_header dos;
	struct gb_image_prefix prefix;
	u64 charge = 0;
	int err;
	u32 nt;
	bool valid;

	if (!mm || mm != current->mm || !IS_ALIGNED(base, PAGE_SIZE) ||
	    base < SZ_64K || base >= TASK_SIZE_MAX || size < PAGE_SIZE ||
	    size > SZ_1G || size > TASK_SIZE_MAX - base)
		return ERR_PTR(-EINVAL);
	image = kzalloc(sizeof(*image), GFP_KERNEL_ACCOUNT);
	if (!image)
		return ERR_PTR(-ENOMEM);
	image->wp = wp;
	image->base = base;
	image->size = size;
	strscpy(image->path, path, sizeof(image->path));
	err = mmu_interval_notifier_insert(&image->interval, mm, base, size, &gb_image_watch_ops);
	if (err) {
		kfree(image);
		return ERR_PTR(err);
	}
	err = -ENOEXEC;
	mmap_read_lock(mm);
	if (!gb_image_extent(mm, image, NULL) ||
	    !gb_image_header_bytes(mm, base, &dos, sizeof(dos), false) ||
	    dos.e_magic != PE_DOS_SIGNATURE)
		goto unlock;
	nt = dos.e_lfanew;
	if (nt < sizeof(dos) || nt > SZ_64K || nt > size - sizeof(prefix) ||
	    !gb_image_header_bytes(mm, base + nt, &prefix, sizeof(prefix), false) ||
	    prefix.signature != PE_NT_SIGNATURE || !prefix.file.NumberOfSections ||
	    (primary && (prefix.file.Machine == 0x14c) != !!(wp->flags & GB_PROC_FLAG_WOW64)) ||
	    prefix.file.NumberOfSections >= ARRAY_SIZE(image->spans))
		goto unlock;
	image->header_len = nt + sizeof(prefix) + prefix.file.SizeOfOptionalHeader +
			    prefix.file.NumberOfSections * sizeof(struct pe_section_header);
	if (image->header_len > size || image->header_len > SZ_128K)
		goto unlock;
	mmap_read_unlock(mm);
	image->header = kvmalloc(image->header_len, GFP_KERNEL_ACCOUNT);
	if (!image->header) {
		err = -ENOMEM;
		goto fail;
	}
	mmap_read_lock(mm);
	valid = !READ_ONCE(image->retired) &&
		gb_image_header_bytes(mm, base, image->header, image->header_len, false) &&
		gb_image_layout(mm, image, nt, &prefix) && gb_image_extent(mm, image, &charge);
	mmap_read_unlock(mm);
	if (valid) {
		gb_image_set_charge(image, charge);
		if (READ_ONCE(image->retired)) /* set before the callback takes the charge away */
			gb_image_set_charge(image, 0);
		return image;
	}
	goto fail;
unlock:
	mmap_read_unlock(mm);
fail:
	gb_unwatch_image(image);
	return ERR_PTR(err);
}

static struct gb_image_watch *gb_watch_main_image(struct gb_win_proc *wp)
{
	struct gb_image_watch *image;

	if (!wp->peb_addr || !wp->image_basename[0])
		return NULL;
	image = gb_watch_image(wp, wp->image_base, wp->image_size, wp->image_path, true);
	return IS_ERR(image) ? NULL : image;
}

struct gb_win_proc *gb_get_image_process(struct task_struct *task, struct mm_struct *mm)
{
	struct gb_win_proc *wp;
	unsigned long flags;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	wp = gb_win_proc_find_locked(task_tgid_vnr(task));
	if (gb_win_proc_matches(wp, task, mm))
		refcount_inc(&wp->refs);
	else
		wp = NULL;
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	return wp;
}

static bool gb_image_overlaps(const struct gb_register_image *req, u64 base, u32 size)
{
	if (!size || !req->image_size)
		return false;
	return req->image_base >= base ? req->image_base - base < size :
		base - req->image_base < req->image_size;
}

int gb_nt_register_image(struct file *owner, const struct gb_register_image *req,
			 __u64 __user *cookie_out)
{
	struct gb_image_watch *image, *tmp;
	struct gb_win_proc *wp;
	unsigned long flags;
	u64 cookie = 0;
	u32 count = 0, headers = 0;
	int err = -EEXIST;

	if (!req || req->flags || !req->image_path[0] ||
	    !memchr(req->image_path, '\0', sizeof(req->image_path)))
		return -EINVAL;
	wp = gb_get_image_process(current, current->mm);
	if (!wp)
		return -EPERM;
	if (wp->owner != owner) {
		gb_win_proc_put(wp);
		return -EPERM;
	}
	/* Publish no watch until the caller can receive its cookie. A failed
	 * ioctl never activates this value, even if the output was writable.
	 * Faulting user copies cannot run under the loader or mmap locks.
	 */
	if (cookie_out) {
		cookie = gb_registration_cookie();
		if (put_user(cookie, cookie_out)) {
			gb_win_proc_put(wp);
			return -EFAULT;
		}
	}

	/* One installation at a time bounds even outstanding allocations.
	 * No registry spinlock across header capture or notifier removal.
	 */
	down_write(&wp->image_lock);
	if (gb_image_overlaps(req, wp->image_base, wp->image_size))
		goto out;
	list_for_each_entry_safe(image, tmp, &wp->loader_images, node) {
		if (READ_ONCE(image->retired)) {
			list_del(&image->node);
			gb_unwatch_image(image);
			continue;
		}
		if (gb_image_overlaps(req, image->base, image->size))
			goto out;
		count++;
		headers += image->header_len;
	}
	if (count >= GB_MAX_LOADER_IMAGES || headers >= GB_MAX_LOADER_HEADER_BYTES) {
		err = -ENOSPC;
		goto out;
	}
	image = gb_watch_image(wp, req->image_base, req->image_size, req->image_path, false);
	if (IS_ERR(image)) {
		err = PTR_ERR(image);
		goto out;
	}
	if (image->header_len > GB_MAX_LOADER_HEADER_BYTES - headers) {
		err = -ENOSPC;
		goto drop;
	}
	image->cookie = cookie;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	if (gb_win_proc_find_locked(wp->tgid) != wp ||
	    !gb_win_proc_matches(wp, current, current->mm) || READ_ONCE(image->retired))
		err = -ESTALE;
	else {
		list_add_tail(&image->node, &wp->loader_images);
		err = 0;
	}
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
drop:
	if (err)
		gb_unwatch_image(image);
out:
	up_write(&wp->image_lock);
	gb_win_proc_put(wp);
	return err;
}

struct gb_image_watch *gb_find_image(struct gb_win_proc *wp, unsigned long addr)
{
	struct gb_image_watch *image = wp->image;

	if (image && addr >= image->base && addr - image->base < image->size)
		return image;
	list_for_each_entry(image, &wp->loader_images, node)
		if (addr >= image->base && addr - image->base < image->size)
			return image;
	return NULL;
}

u64 gb_nt_image_commit(struct task_struct *task, struct mm_struct *mm)
{
	struct gb_win_proc *wp = gb_get_image_process(task, mm);
	s64 commit = 0;

	if (wp) {
		commit = atomic64_read(&wp->image_commit);
		gb_win_proc_put(wp);
	}
	return max_t(s64, commit, 0);
}

bool gb_nt_query_registered_image(struct task_struct *task, struct mm_struct *mm,
				  unsigned long addr, bool whole, struct gb_registered_image_info *out, u64 *commit)
{
	struct gb_image_watch *image;
	struct gb_win_proc *wp;
	struct vm_area_struct *vma;
	unsigned long flags, page = addr & PAGE_MASK;
	u32 i, rva, protect, end = 0;
	u64 charge = 0, region;
	bool valid = false;

	if (!task || !mm || !out || addr >= TASK_SIZE_MAX)
		return false;
	wp = gb_get_image_process(task, mm);
	if (!wp)
		return false;

	down_read(&wp->image_lock);
	image = gb_find_image(wp, addr);
	if (!image || READ_ONCE(image->retired))
		goto out;
	rva = addr - image->base;
	for (i = 0; i < image->count; i++) {
		if (rva >= image->spans[i].start && rva < image->spans[i].end) {
			end = image->spans[i].end;
			break;
		}
	}
	if (!end)
		goto out;
	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (!gb_image_vma(vma, addr) || (commit && !gb_image_extent(mm, image, &charge)) ||
	    !gb_image_header_bytes(mm, image->base, image->header, image->header_len, true))
		goto unlock;
	region = gb_section_region_end(mm, page, image->base + end, true, whole, &protect) - page;
	spin_lock_irqsave(&gb_win_proc_lock, flags);
	valid = gb_win_proc_find_locked(wp->tgid) == wp && gb_win_proc_matches(wp, task, mm) &&
		!READ_ONCE(image->retired);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	if (valid) {
		if (commit)
			*commit = charge;
		memset(out, 0, sizeof(*out));
		out->base = image->base;
		out->size = image->size;
		strscpy(out->path, image->path, sizeof(out->path));
		out->basic.BaseAddress = (PVOID)page;
		out->basic.AllocationBase = (PVOID)image->base;
		out->basic.AllocationProtect = 0x80; /* PAGE_EXECUTE_WRITECOPY */
		out->basic.RegionSize = region;
		out->basic.State = MEM_COMMIT;
		out->basic.Protect = protect;
		out->basic.Type = MEM_IMAGE;
	}
unlock:
	mmap_read_unlock(mm);
out:
	up_read(&wp->image_lock);
	gb_win_proc_put(wp);
	return valid;
}

void gb_win_procs_exit(void)
{
	struct gb_win_proc *wp, *next;
	LIST_HEAD(gone);
	unsigned long flags;

	spin_lock_irqsave(&gb_win_proc_lock, flags);
	list_splice_init(&gb_win_procs, &gone);
	spin_unlock_irqrestore(&gb_win_proc_lock, flags);
	list_for_each_entry_safe(wp, next, &gone, list) {
		list_del(&wp->list);
		gb_win_proc_put(wp);
	}
}
