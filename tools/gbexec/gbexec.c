/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gbexec: Native zero-virtualization, zero-Wine x86_64 Windows PE64 .exe loader.
 *
 * Features:
 *   - Maps PE32+ (.exe and optional --sysroot Windows ISO .dlls) with strict W^X
 *   - Initializes real x86_64 Windows TEB + PEB on %gs (ARCH_SET_GS)
 *   - Traps raw Windows NT 10.0 `syscall` instructions via Linux
 *     PR_SET_SYSCALL_USER_DISPATCH and routes them straight to glassbone.ko
 *   - Provides clean-room NT 10.0 kernel32/ntdll shims backed by glassbone.ko
 */
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#include "../../include/glassbone_uapi.h"
#include "../../kernel/nt_abi.h"
#include "../../kernel/pe_loader.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF          0
#define PR_SYS_DISPATCH_ON           1
#define SYSCALL_DISPATCH_FILTER_ALLOW 0
#define SYSCALL_DISPATCH_FILTER_BLOCK 1
#endif

#ifndef ARCH_SET_GS
#define ARCH_SET_GS 0x1001
#endif

#define GB_MAX_MODULES 32

struct loaded_module {
	char     name[128];
	uint8_t *base;
	uint32_t size;
	uint32_t entry_rva;
};

static int g_gb_fd = -1;
static const char *g_sysroot = NULL;
static bool g_trace_syscalls = false;
static volatile char g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
static struct loaded_module g_modules[GB_MAX_MODULES];
static int g_module_count = 0;

/* Minimal x64 Windows OBJECT_ATTRIBUTES for Win32 -> NT shim translation */
struct user_object_attributes {
	uint32_t Length;
	uint32_t _pad0;
	uint64_t RootDirectory;
	uint64_t ObjectName;
	uint32_t Attributes;
	uint32_t _pad1;
	uint64_t SecurityDescriptor;
	uint64_t SecurityQualityOfService;
};

/* ---------------- Direct glassbone.ko NT Syscall Helper ---------------- */

static int32_t invoke_kernel_nt_syscall(uint32_t ssn, const uint64_t args[11])
{
	struct gb_nt_syscall req;

	memset(&req, 0, sizeof(req));
	req.ssn = ssn;
	memcpy(req.args, args, sizeof(req.args));

	if (g_gb_fd < 0)
		return STATUS_UNSUCCESSFUL;
	if (ioctl(g_gb_fd, GLASSBONE_IOC_NT_SYSCALL, &req) < 0)
		return STATUS_UNSUCCESSFUL;
	return req.nt_status;
}

static int32_t handle_nt_alloc_vm(const uint64_t a[11])
{
	/* NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits, *RegionSize, AllocType, Protect) */
	uint64_t *base_ptr = (uint64_t *)(uintptr_t)a[1];
	uint64_t *size_ptr = (uint64_t *)(uintptr_t)a[3];
	uint32_t protect = (uint32_t)a[5];
	size_t req_size;
	size_t aligned;
	int prot = PROT_READ | PROT_WRITE;
	void *hint;
	void *mapped;

	if (!base_ptr || !size_ptr)
		return STATUS_INVALID_PARAMETER;
	req_size = (size_t)(*size_ptr);
	if (req_size == 0)
		return STATUS_INVALID_PARAMETER;
	aligned = (req_size + 4095UL) & ~4095UL;

	if (protect == 0x40 || protect == 0x20) /* PAGE_EXECUTE_READWRITE / PAGE_EXECUTE_READ */
		prot |= PROT_EXEC;

	hint = (void *)(uintptr_t)(*base_ptr);
	mapped = mmap(hint, aligned, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapped == MAP_FAILED)
		return STATUS_INSUFFICIENT_RESOURCES;

	*base_ptr = (uint64_t)(uintptr_t)mapped;
	*size_ptr = (uint64_t)aligned;
	return STATUS_SUCCESS;
}

static int32_t handle_nt_free_vm(const uint64_t a[11])
{
	/* NtFreeVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, FreeType) */
	uint64_t *base_ptr = (uint64_t *)(uintptr_t)a[1];
	uint64_t *size_ptr = (uint64_t *)(uintptr_t)a[2];
	size_t sz;

	if (!base_ptr || !(*base_ptr))
		return STATUS_INVALID_PARAMETER;
	sz = (size_ptr && *size_ptr) ? (size_t)(*size_ptr) : 4096UL;
	munmap((void *)(uintptr_t)(*base_ptr), (sz + 4095UL) & ~4095UL);
	return STATUS_SUCCESS;
}

static int32_t handle_nt_protect_vm(const uint64_t a[11])
{
	/* NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *RegionSize, NewProtect, *OldProtect) */
	uint64_t *base_ptr = (uint64_t *)(uintptr_t)a[1];
	uint64_t *size_ptr = (uint64_t *)(uintptr_t)a[2];
	uint32_t new_prot = (uint32_t)a[3];
	uint32_t *old_prot = (uint32_t *)(uintptr_t)a[4];
	int prot = PROT_READ;

	if (!base_ptr || !size_ptr)
		return STATUS_INVALID_PARAMETER;
	if (new_prot == 0x04 || new_prot == 0x40)
		prot |= PROT_WRITE;
	if (new_prot == 0x20 || new_prot == 0x40)
		prot |= PROT_EXEC;
	if (mprotect((void *)((uintptr_t)(*base_ptr) & ~4095UL),
		     ((size_t)(*size_ptr) + 4095UL) & ~4095UL, prot) != 0)
		return STATUS_UNSUCCESSFUL;
	if (old_prot)
		*old_prot = 0x04;
	return STATUS_SUCCESS;
}

#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000
#endif

/*
 * Dedicated rt_sigreturn trampoline whose address range is exempted in
 * PR_SET_SYSCALL_USER_DISPATCH so returning from SIGSYS with the SUD
 * selector armed (BLOCK) never traps rt_sigreturn itself.
 */
extern void gb_sigreturn_restorer(void);
extern void gb_sigreturn_restorer_end(void);
__asm__(
	".text\n"
	".p2align 4\n"
	"gb_sigreturn_restorer:\n"
	"  movl $15, %eax\n" /* __NR_rt_sigreturn */
	"  syscall\n"
	"  nop\n"
	"  nop\n"
	"gb_sigreturn_restorer_end:\n"
);

/* ---------------- PR_SET_SYSCALL_USER_DISPATCH SIGSYS Handler ---------------- */

static void gb_sigsys_handler(int sig, siginfo_t *info, void *uctx)
{
	ucontext_t *uc = (ucontext_t *)uctx;
	uint32_t ssn;
	uint64_t args[11];
	uint64_t *rsp;
	int32_t status;

	(void)sig;
	(void)info;

	/* Allow real Linux syscalls while inside our handler */
	g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	ssn = (uint32_t)uc->uc_mcontext.gregs[REG_RAX];
	args[0] = (uint64_t)uc->uc_mcontext.gregs[REG_R10];
	args[1] = (uint64_t)uc->uc_mcontext.gregs[REG_RDX];
	args[2] = (uint64_t)uc->uc_mcontext.gregs[REG_R8];
	args[3] = (uint64_t)uc->uc_mcontext.gregs[REG_R9];

	rsp = (uint64_t *)(uintptr_t)uc->uc_mcontext.gregs[REG_RSP];
	for (int i = 0; i < 7; i++)
		args[4 + i] = rsp[5 + i];

	if (g_trace_syscalls)
		fprintf(stderr, "[gbexec] trapped NT syscall SSN=0x%04x (a0=0x%llx, a1=0x%llx)\n",
			ssn, (unsigned long long)args[0], (unsigned long long)args[1]);

	switch (ssn) {
	case NT_SSN_TERMINATE_PROCESS:
		_exit((int)(int32_t)args[1]);
		break;
	case NT_SSN_ALLOCATE_VIRTUAL_MEMORY:
		status = handle_nt_alloc_vm(args);
		break;
	case NT_SSN_FREE_VIRTUAL_MEMORY:
		status = handle_nt_free_vm(args);
		break;
	case NT_SSN_PROTECT_VIRTUAL_MEMORY:
		status = handle_nt_protect_vm(args);
		break;
	default:
		status = invoke_kernel_nt_syscall(ssn, args);
		break;
	}

	uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(int64_t)status;

	/* Re-arm Windows syscall trapping before resuming PE64 execution */
	g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
}

/* ---------------- Built-in Clean-Room Win32 / NT 10.0 Shims ---------------- */

#define SHIM_ENTER() char _prev_sud = g_sud_selector; g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW
#define SHIM_LEAVE() g_sud_selector = _prev_sud

static void *NTAPI w32_GetStdHandle(uint32_t nStdHandle)
{
	return (void *)(uintptr_t)nStdHandle;
}

static int NTAPI w32_WriteFile(void *hFile, const void *buf, uint32_t len,
			       uint32_t *written, void *overlapped)
{
	SHIM_ENTER();
	IO_STATUS_BLOCK iosb;
	uint64_t args[11] = {0};
	int32_t st;

	(void)overlapped;
	memset(&iosb, 0, sizeof(iosb));
	args[0] = (uint64_t)(uintptr_t)hFile;
	args[4] = (uint64_t)(uintptr_t)&iosb;
	args[5] = (uint64_t)(uintptr_t)buf;
	args[6] = len;

	st = invoke_kernel_nt_syscall(NT_SSN_WRITE_FILE, args);
	if (written)
		*written = (uint32_t)iosb.Information;
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? 1 : 0;
}

static int NTAPI w32_ReadFile(void *hFile, void *buf, uint32_t len,
			      uint32_t *nread, void *overlapped)
{
	SHIM_ENTER();
	IO_STATUS_BLOCK iosb;
	uint64_t args[11] = {0};
	int32_t st;

	(void)overlapped;
	memset(&iosb, 0, sizeof(iosb));
	args[0] = (uint64_t)(uintptr_t)hFile;
	args[4] = (uint64_t)(uintptr_t)&iosb;
	args[5] = (uint64_t)(uintptr_t)buf;
	args[6] = len;

	st = invoke_kernel_nt_syscall(NT_SSN_READ_FILE, args);
	if (nread)
		*nread = (uint32_t)iosb.Information;
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? 1 : 0;
}

static void *NTAPI w32_CreateFileA(const char *path, uint32_t access, uint32_t share,
				   void *sec, uint32_t disp, uint32_t flags, void *tmpl)
{
	SHIM_ENTER();
	WCHAR wpath[GLASSBONE_MAX_NAME];
	UNICODE_STRING ustr;
	struct user_object_attributes oa;
	IO_STATUS_BLOCK iosb;
	uint64_t out_handle = (uint64_t)-1;
	uint64_t args[11] = {0};
	char nt_buf[GLASSBONE_MAX_NAME];
	size_t n = 0;
	int32_t st;

	(void)sec;
	(void)tmpl;
	if (!path) {
		SHIM_LEAVE();
		return (void *)(uintptr_t)-1;
	}

	/* Convert \\.\GlassboneHello -> \Device\GlassboneHello or \??\path */
	if (strncmp(path, "\\\\.\\", 4) == 0)
		snprintf(nt_buf, sizeof(nt_buf), "\\??\\%s", path + 4);
	else if (path[0] == '\\')
		snprintf(nt_buf, sizeof(nt_buf), "%s", path);
	else
		snprintf(nt_buf, sizeof(nt_buf), "\\??\\%s", path);

	while (nt_buf[n] && n < GLASSBONE_MAX_NAME - 1) {
		wpath[n] = (WCHAR)(unsigned char)nt_buf[n];
		n++;
	}
	wpath[n] = 0;
	ustr.Length = (USHORT)(n * sizeof(WCHAR));
	ustr.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
	ustr.Buffer = wpath;

	memset(&oa, 0, sizeof(oa));
	oa.Length = sizeof(oa);
	oa.ObjectName = (uint64_t)(uintptr_t)&ustr;

	memset(&iosb, 0, sizeof(iosb));
	args[0] = (uint64_t)(uintptr_t)&out_handle;
	args[1] = access;
	args[2] = (uint64_t)(uintptr_t)&oa;
	args[3] = (uint64_t)(uintptr_t)&iosb;
	args[6] = share;
	args[7] = (disp == 2) ? 5 : ((disp == 3) ? 1 : 3); /* CREATE_ALWAYS->OVERWRITE_IF, OPEN_EXISTING->OPEN */
	args[8] = flags;

	st = invoke_kernel_nt_syscall(NT_SSN_CREATE_FILE, args);
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? (void *)(uintptr_t)out_handle : (void *)(uintptr_t)-1;
}

static int NTAPI w32_DeviceIoControl(void *hDev, uint32_t code,
				     void *in_buf, uint32_t in_len,
				     void *out_buf, uint32_t out_len,
				     uint32_t *bytes_ret, void *overlapped)
{
	SHIM_ENTER();
	IO_STATUS_BLOCK iosb;
	uint64_t args[11] = {0};
	int32_t st;

	(void)overlapped;
	memset(&iosb, 0, sizeof(iosb));
	args[0] = (uint64_t)(uintptr_t)hDev;
	args[4] = (uint64_t)(uintptr_t)&iosb;
	args[5] = code;
	args[6] = (uint64_t)(uintptr_t)in_buf;
	args[7] = in_len;
	args[8] = (uint64_t)(uintptr_t)out_buf;
	args[9] = out_len;

	st = invoke_kernel_nt_syscall(NT_SSN_DEVICE_IO_CONTROL_FILE, args);
	if (bytes_ret)
		*bytes_ret = (uint32_t)iosb.Information;
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? 1 : 0;
}

static int NTAPI w32_CloseHandle(void *hObj)
{
	SHIM_ENTER();
	uint64_t args[11] = {0};
	int32_t st;

	args[0] = (uint64_t)(uintptr_t)hObj;
	st = invoke_kernel_nt_syscall(NT_SSN_CLOSE, args);
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? 1 : 0;
}

static void *NTAPI w32_VirtualAlloc(void *addr, size_t size, uint32_t alloc_type, uint32_t protect)
{
	SHIM_ENTER();
	uint64_t base = (uint64_t)(uintptr_t)addr;
	uint64_t sz = (uint64_t)size;
	uint64_t args[11] = {0};
	int32_t st;

	args[0] = (uint64_t)-1;
	args[1] = (uint64_t)(uintptr_t)&base;
	args[3] = (uint64_t)(uintptr_t)&sz;
	args[4] = alloc_type;
	args[5] = protect;
	st = handle_nt_alloc_vm(args);
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? (void *)(uintptr_t)base : NULL;
}

static int NTAPI w32_VirtualFree(void *addr, size_t size, uint32_t free_type)
{
	SHIM_ENTER();
	uint64_t base = (uint64_t)(uintptr_t)addr;
	uint64_t sz = (uint64_t)size;
	uint64_t args[11] = {0};
	int32_t st;

	args[0] = (uint64_t)-1;
	args[1] = (uint64_t)(uintptr_t)&base;
	args[2] = (uint64_t)(uintptr_t)&sz;
	args[3] = free_type;
	st = handle_nt_free_vm(args);
	SHIM_LEAVE();
	return NT_SUCCESS(st) ? 1 : 0;
}

static uint64_t NTAPI w32_GetTickCount64(void)
{
	SHIM_ENTER();
	int64_t cnt = 0, freq = 1;
	uint64_t args[11] = {0};

	args[0] = (uint64_t)(uintptr_t)&cnt;
	args[1] = (uint64_t)(uintptr_t)&freq;
	invoke_kernel_nt_syscall(NT_SSN_QUERY_PERFORMANCE_COUNTER, args);
	SHIM_LEAVE();
	return (freq > 0) ? (uint64_t)(cnt * 1000LL / freq) : 0;
}

static void NTAPI w32_Sleep(uint32_t ms)
{
	SHIM_ENTER();
	int64_t rel = -(int64_t)ms * 10000LL;
	uint64_t args[11] = {0};

	args[1] = (uint64_t)(uintptr_t)&rel;
	invoke_kernel_nt_syscall(NT_SSN_DELAY_EXECUTION, args);
	SHIM_LEAVE();
}

static uint32_t NTAPI w32_GetCurrentProcessId(void)
{
	SHIM_ENTER();
	uint32_t pid = (uint32_t)getpid();
	SHIM_LEAVE();
	return pid;
}

static void NTAPI w32_ExitProcess(uint32_t code)
{
	g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;
	_exit((int)code);
}

struct shim_entry {
	const char *name;
	void       *fn;
};

static const struct shim_entry k32_shims[] = {
	{ "GetStdHandle",        (void *)w32_GetStdHandle },
	{ "WriteFile",           (void *)w32_WriteFile },
	{ "ReadFile",            (void *)w32_ReadFile },
	{ "CreateFileA",         (void *)w32_CreateFileA },
	{ "DeviceIoControl",     (void *)w32_DeviceIoControl },
	{ "CloseHandle",         (void *)w32_CloseHandle },
	{ "VirtualAlloc",        (void *)w32_VirtualAlloc },
	{ "VirtualFree",         (void *)w32_VirtualFree },
	{ "GetTickCount64",      (void *)w32_GetTickCount64 },
	{ "Sleep",               (void *)w32_Sleep },
	{ "GetCurrentProcessId", (void *)w32_GetCurrentProcessId },
	{ "ExitProcess",         (void *)w32_ExitProcess },
};

/* ---------------- PE64 User-Mode Loader (+ --sysroot ISO DLLs) ---------------- */

static int load_pe_module(const char *path, const char *mod_name, struct loaded_module **out_mod);

static struct loaded_module *find_loaded_module(const char *name)
{
	for (int i = 0; i < g_module_count; i++) {
		if (strcasecmp(g_modules[i].name, name) == 0)
			return &g_modules[i];
	}
	return NULL;
}

static bool find_in_sysroot(const char *dll_name, char *out_path, size_t out_sz)
{
	DIR *d;
	struct dirent *ent;

	if (!g_sysroot)
		return false;
	d = opendir(g_sysroot);
	if (!d)
		return false;
	while ((ent = readdir(d)) != NULL) {
		if (strcasecmp(ent->d_name, dll_name) == 0) {
			snprintf(out_path, out_sz, "%s/%s", g_sysroot, ent->d_name);
			closedir(d);
			return true;
		}
	}
	closedir(d);
	return false;
}

static void *user_import_resolver(const char *mod_name, const char *sym_name, void *ctx)
{
	struct loaded_module *m;
	char dll_path[512];

	(void)ctx;

	/* 1. Try real Windows ISO DLL from --sysroot if available */
	m = find_loaded_module(mod_name);
	if (!m && find_in_sysroot(mod_name, dll_path, sizeof(dll_path))) {
		if (load_pe_module(dll_path, mod_name, &m) != 0)
			m = NULL;
	}
	if (m) {
		void *exp = gb_pe_find_export(m->base, m->size, sym_name);

		if (exp)
			return exp;
	}

	/* 2. Fall back to Glassbone built-in NT 10.0 / Win32 shims */
	if (strcasecmp(mod_name, "kernel32.dll") == 0 ||
	    strcasecmp(mod_name, "kernelbase.dll") == 0) {
		for (size_t i = 0; i < sizeof(k32_shims) / sizeof(k32_shims[0]); i++) {
			if (strcmp(k32_shims[i].name, sym_name) == 0)
				return k32_shims[i].fn;
		}
	}

	fprintf(stderr, "gbexec: unresolved import %s!%s\n", mod_name, sym_name);
	return NULL;
}

static void protect_pe_sections_wx(uint8_t *base, uint32_t image_size)
{
	const struct pe_dos_header *dos = (const struct pe_dos_header *)base;
	const struct pe_file_header *fh =
		(const struct pe_file_header *)(base + dos->e_lfanew + sizeof(uint32_t));
	const struct pe_section_header *secs =
		(const struct pe_section_header *)(base + dos->e_lfanew + sizeof(uint32_t) +
						   sizeof(*fh) + fh->SizeOfOptionalHeader);

	for (uint16_t i = 0; i < fh->NumberOfSections; i++) {
		uint32_t vsize = secs[i].VirtualSize ? secs[i].VirtualSize : secs[i].SizeOfRawData;
		uintptr_t start;
		uintptr_t end;
		int prot = PROT_READ;

		if (vsize == 0 || secs[i].VirtualAddress >= image_size)
			continue;

		start = (uintptr_t)(base + secs[i].VirtualAddress) & ~4095UL;
		end = ((uintptr_t)(base + secs[i].VirtualAddress + vsize) + 4095UL) & ~4095UL;
		if (end <= start)
			continue;

		if (secs[i].Characteristics & PE_SCN_MEM_EXECUTE)
			prot = PROT_READ | PROT_EXEC; /* strict W^X */
		else if (secs[i].Characteristics & PE_SCN_MEM_WRITE)
			prot = PROT_READ | PROT_WRITE;

		mprotect((void *)start, end - start, prot);
	}
}

static int load_pe_module(const char *path, const char *mod_name, struct loaded_module **out_mod)
{
	struct stat st;
	struct gb_pe_image meta;
	FILE *fp;
	uint8_t *raw;
	uint8_t *img;
	char missing[128];
	int rc;

	if (g_module_count >= GB_MAX_MODULES)
		return -ENOMEM;

	if (stat(path, &st) != 0) {
		perror(path);
		return -errno;
	}
	raw = malloc((size_t)st.st_size);
	if (!raw)
		return -ENOMEM;

	fp = fopen(path, "rb");
	if (!fp) {
		perror(path);
		free(raw);
		return -errno;
	}
	if (fread(raw, 1, (size_t)st.st_size, fp) != (size_t)st.st_size) {
		fclose(fp);
		free(raw);
		return -EIO;
	}
	fclose(fp);

	rc = gb_pe_validate(raw, (size_t)st.st_size, &meta);
	if (rc != 0) {
		fprintf(stderr, "gbexec: '%s' is not a valid x86_64 PE32+ binary (%d)\n", path, rc);
		free(raw);
		return rc;
	}

	img = mmap((void *)(uintptr_t)meta.preferred_base,
		   (meta.size_of_image + 4095U) & ~4095U,
		   PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (img == MAP_FAILED) {
		free(raw);
		return -ENOMEM;
	}

	rc = gb_pe_map_sections(raw, (size_t)st.st_size, img, meta.size_of_image);
	free(raw);
	if (rc != 0)
		return rc;

	rc = gb_pe_apply_relocations(img, meta.size_of_image,
				     meta.preferred_base, (uint64_t)(uintptr_t)img);
	if (rc != 0) {
		fprintf(stderr, "gbexec: relocation failed for '%s' (%d)\n", path, rc);
		return rc;
	}

	struct loaded_module *mod = &g_modules[g_module_count++];
	memset(mod, 0, sizeof(*mod));
	snprintf(mod->name, sizeof(mod->name), "%s", mod_name);
	mod->base = img;
	mod->size = meta.size_of_image;
	mod->entry_rva = meta.entry_rva;

	rc = gb_pe_resolve_imports(img, meta.size_of_image,
				   user_import_resolver, NULL,
				   missing, sizeof(missing));
	if (rc != 0) {
		fprintf(stderr, "gbexec: missing import '%s' while loading '%s'\n", missing, path);
		return rc;
	}

	protect_pe_sections_wx(img, meta.size_of_image);

	if (out_mod)
		*out_mod = mod;
	return 0;
}

/* ---------------- Real x86_64 Windows TEB + PEB on %gs ---------------- */

static int setup_teb_peb(uint8_t *image_base)
{
	uint8_t *teb = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *peb = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint8_t *params = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t v;
	uint32_t v32;
	uint16_t v16;

	if (teb == MAP_FAILED || peb == MAP_FAILED || params == MAP_FAILED)
		return -ENOMEM;

	/* RTL_USER_PROCESS_PARAMETERS standard handles */
	v = GB_STD_INPUT_HANDLE;  memcpy(params + 0x20, &v, 8);
	v = GB_STD_OUTPUT_HANDLE; memcpy(params + 0x28, &v, 8);
	v = GB_STD_ERROR_HANDLE;  memcpy(params + 0x30, &v, 8);

	/* PEB x64 offsets: +0x10 ImageBase, +0x20 ProcessParameters, +0xB8 OSVersion (10.0.22631) */
	v = (uint64_t)(uintptr_t)image_base; memcpy(peb + 0x10, &v, 8);
	v = (uint64_t)(uintptr_t)params;     memcpy(peb + 0x20, &v, 8);
	v32 = 10;    memcpy(peb + 0xB8, &v32, 4); /* OSMajorVersion = 10 */
	v32 = 0;     memcpy(peb + 0xBC, &v32, 4); /* OSMinorVersion = 0 */
	v16 = 22631; memcpy(peb + 0xC0, &v16, 2); /* OSBuildNumber = 22631 (Win11 23H2) */

	/* TEB x64 offsets: +0x30 Self, +0x40 UniqueProcess, +0x48 UniqueThread, +0x60 PEB */
	v = (uint64_t)(uintptr_t)teb;        memcpy(teb + 0x30, &v, 8);
	v = (uint64_t)getpid();              memcpy(teb + 0x40, &v, 8);
	v = (uint64_t)syscall(SYS_gettid);   memcpy(teb + 0x48, &v, 8);
	v = (uint64_t)(uintptr_t)peb;        memcpy(teb + 0x60, &v, 8);

	if (syscall(SYS_arch_prctl, ARCH_SET_GS, (unsigned long)teb) != 0) {
		perror("arch_prctl(ARCH_SET_GS)");
		return -errno;
	}
	return 0;
}

typedef uint32_t (NTAPI *pe_entry_fn)(void);

/* Raw Linux x86_64 kernel_sigaction so glibc never overwrites sa_restorer */
struct gb_kernel_sigaction {
	void (*handler)(int, siginfo_t *, void *);
	unsigned long flags;
	void (*restorer)(void);
	uint64_t mask;
};

int main(int argc, char **argv)
{
	const char *exe_path = NULL;
	struct loaded_module *main_mod = NULL;
	struct gb_kernel_sigaction ksa;
	pe_entry_fn entry;
	uint32_t exit_code;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--sysroot") == 0 && i + 1 < argc) {
			g_sysroot = argv[++i];
		} else if (strcmp(argv[i], "--trace") == 0) {
			g_trace_syscalls = true;
		} else if (!exe_path) {
			exe_path = argv[i];
		}
	}

	if (!exe_path) {
		fprintf(stderr, "usage: %s [--sysroot <Windows/System32>] [--trace] <app.exe>\n", argv[0]);
		return 2;
	}

	g_gb_fd = open(GLASSBONE_DEVICE_PATH, O_RDWR);
	if (g_gb_fd < 0) {
		perror("gbexec: open " GLASSBONE_DEVICE_PATH " (is glassbone.ko loaded?)");
		return 1;
	}

	if (load_pe_module(exe_path, exe_path, &main_mod) != 0)
		return 1;

	if (setup_teb_peb(main_mod->base) != 0)
		return 1;

	/*
	 * Install SIGSYS directly via SYS_rt_sigaction so our exempted
	 * gb_sigreturn_restorer trampoline is preserved verbatim.
	 */
	memset(&ksa, 0, sizeof(ksa));
	ksa.handler = gb_sigsys_handler;
	ksa.flags = SA_SIGINFO | SA_RESTORER;
	ksa.restorer = gb_sigreturn_restorer;
	if (syscall(SYS_rt_sigaction, SIGSYS, &ksa, NULL, sizeof(ksa.mask)) != 0) {
		perror("rt_sigaction(SIGSYS)");
		return 1;
	}

	if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON,
		  (unsigned long)gb_sigreturn_restorer,
		  (unsigned long)((uintptr_t)gb_sigreturn_restorer_end -
				  (uintptr_t)gb_sigreturn_restorer),
		  (unsigned long)&g_sud_selector) != 0) {
		perror("prctl(PR_SET_SYSCALL_USER_DISPATCH)");
		return 1;
	}

	entry = (pe_entry_fn)(main_mod->base + main_mod->entry_rva);

	/* Flip SUD filter to BLOCK and jump natively into Windows x86_64 PE64 code! */
	g_sud_selector = SYSCALL_DISPATCH_FILTER_BLOCK;
	exit_code = entry();
	g_sud_selector = SYSCALL_DISPATCH_FILTER_ALLOW;

	close(g_gb_fd);
	return (int)exit_code;
}
