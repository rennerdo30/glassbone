// SPDX-License-Identifier: GPL-2.0-only
/*
 * Two native-subsystem PE64s. Run native_parent.exe using its absolute
 * guest path, with native_child.exe next to it, under the Windows loader.
 * Only the parent imports NtCreateUserProcess. No CRT or Win32 subsystem.
 * The standalone native_image.exe probe expects the sample hello driver.
 */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t handle;
typedef uint32_t status;
struct string { uint16_t length, capacity; wchar_t *text; };
struct params {
	uint8_t prefix[0x10];
	handle console;
	uint8_t console_flags_and_padding[8];
	handle input, out;
	uint8_t reserved[0x30];
	struct string image, command;
	uint8_t window[0x24];
	uint32_t window_flags, show;
};
struct peb {
	uint8_t prefix[0x10];
	uint64_t base, loader;
	struct params *params;
};
struct client_id { uint64_t process, thread; };
struct basic {
	status exit_status;
	uint32_t pad;
	uint64_t peb, affinity, priority, pid, parent;
};
_Static_assert(offsetof(struct params, image) == 0x60 && sizeof(wchar_t) == 2, "PE64");

#define IMPORT __declspec(dllimport)
#define SELF UINT64_MAX
#define COUNT(a) (sizeof(a) / sizeof(*(a)))
#define CHILD_NAME L"native_child.exe"
#define PREFIX CHILD_NAME L" "
#define CHILD_EXIT 0x1234565aU /* must survive the host's eight-bit exit status */
#define EXPECT(expr, expected) do { \
	status actual_ = (expr); if (actual_ != (status)(expected)) fail(__LINE__, actual_); \
} while (0)
#define OK(expr) EXPECT(expr, 0)
#define CHECK(test) do { if (!(test)) fail(__LINE__, 0); } while (0)

IMPORT status NtQueryInformationProcess(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQueryInformationToken(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtOpenProcessToken(handle, uint32_t, handle *);
IMPORT status NtWriteFile(handle, handle, void *, void *, void *, const void *, uint32_t,
			  void *, void *);
IMPORT status NtTerminateProcess(handle, status);
IMPORT status NtWaitForSingleObject(handle, uint8_t, const int64_t *);
IMPORT status NtClose(handle);

static handle output;
#ifdef PARENT
static handle process;
#endif

static void report(const char *message, uint32_t size)
{
	uint64_t iosb[2];
	NtWriteFile(output, 0, NULL, NULL, iosb, message, size, NULL, NULL);
}

__attribute__((noreturn)) static void finish(status code)
{
	NtTerminateProcess(SELF, code);
	__builtin_trap();
}

__attribute__((noreturn)) static void fail(unsigned line, status actual)
{
	char message[] = "native_child FAIL line=0000 status=0x00000000\n";
	unsigned i;

	for (i = 0; i < 4; i++, line /= 10)
		message[sizeof("native_child FAIL line=") - 1 + 3 - i] = '0' + line % 10;
	for (i = 0; i < 8; i++, actual >>= 4)
		message[sizeof(message) - 3 - i] = "0123456789abcdef"[actual & 15];
	report(message, sizeof(message) - 1);
#ifdef PARENT
	if (process && process != SELF) {
		int64_t limit = -20000000;
		NtTerminateProcess(process, 1);
		NtWaitForSingleObject(process, 0, &limit);
	}
#endif
	finish(1);
}

/* Compare the actual PEB passed to the native entry point with the
 * executive's address, and the process session with the primary token. */
static uint32_t identity(struct peb *peb)
{
	struct basic self;
	uint32_t session = UINT32_MAX, token_session = UINT32_MAX, used = 0;
	handle token = 0;

	output = peb->params->out;
	OK(NtQueryInformationProcess(SELF, 0, &self, sizeof(self), NULL));
	CHECK(self.pid && self.peb == (uintptr_t)peb && peb->base);
	OK(NtQueryInformationProcess(SELF, 24, &session, sizeof(session), NULL));
	OK(NtOpenProcessToken(SELF, 8, &token)); /* TOKEN_QUERY */
	OK(NtQueryInformationToken(token, 12, &token_session, sizeof(token_session), &used));
	CHECK(used == sizeof(token_session));
	OK(NtClose(token));
	CHECK(session != UINT32_MAX && session == token_session);
	return session;
}

#if defined(LEADER_EXIT)
/* The initial thread is allowed to leave before another thread loads a DLL.
 * Wait on an actual thread handle, keep the same process identity, then issue
 * both a bad output probe and a normal SEC_IMAGE request from the worker. */
struct oa { uint32_t len, pad; handle root; struct string *name; uint32_t flags, pad2; void *sd, *qos; };
struct tbi { uint64_t status, teb; struct client_id id; uint64_t mask, priority; };
IMPORT status NtCreateThreadEx(handle *, uint32_t, void *, handle, status (*)(void *), void *,
			       uint32_t, uint64_t, uint64_t, uint64_t, void *);
IMPORT status NtOpenThread(handle *, uint32_t, struct oa *, struct client_id *);
IMPORT status NtQueryInformationThread(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtTerminateThread(handle, status);
IMPORT status NtDelayExecution(uint8_t, const int64_t *);
IMPORT status NtOpenFile(handle *, uint32_t, struct oa *, void *, uint32_t, uint32_t);
IMPORT status NtCreateSection(handle *, uint32_t, void *, void *, uint32_t, uint32_t, handle);
IMPORT status NtMapViewOfSection(handle, handle, void **, uint64_t, uint64_t, void *, uint64_t *,
				  uint32_t, uint32_t, uint32_t);
IMPORT status NtUnmapViewOfSection(handle, void *);
IMPORT status NtQueryVirtualMemory(handle, void *, uint32_t, void *, uint64_t, uint64_t *);
IMPORT void RtlInitUnicodeString(struct string *, const wchar_t *);

static handle leader;
static struct client_id initial;

static status after_exit(void *ctx)
{
	static const char pass[] = "native_rundown PASS leader exited, live thread mapped and released SEC_IMAGE\n";
	const int64_t limit = -50000000, settle = -500000;
	struct string path;
	struct oa object = { .len = sizeof(object), .name = &path, .flags = 0x40 };
	struct tbi current;
	uint64_t io[2], bytes = 0, mbi[6], used = 0;
	handle file = 0, section = 0;
	void *base = NULL;
	status mapped;

	OK(NtWaitForSingleObject(leader, 0, &limit));
	OK(NtDelayExecution(0, &settle));
	OK(NtClose(leader));
	OK(NtQueryInformationThread(SELF - 1, 0, &current, sizeof(current), NULL));
	CHECK(current.id.process == initial.process && current.id.thread != initial.thread);
	CHECK(identity(ctx) != UINT32_MAX);
	RtlInitUnicodeString(&path, L"\\??\\C:\\Windows\\System32\\sxs.dll");
	OK(NtOpenFile(&file, 0x100021, &object, io, 5, 0x60));
	OK(NtCreateSection(&section, 0xd, NULL, NULL, 0x10, 0x1000000, file));
	OK(NtClose(file));
	EXPECT(NtMapViewOfSection(section, SELF, (void **)(uintptr_t)1, 0, 0, NULL, &bytes,
				  1, 0, 0x20), 0xc0000005);
	CHECK(!bytes);
	mapped = NtMapViewOfSection(section, SELF, &base, 0, 0, NULL, &bytes, 1, 0, 0x20);
	if (mapped && mapped != 0x40000003)
		fail(__LINE__, mapped);
	CHECK(base && !((uintptr_t)base & 0xffff) && bytes);
	OK(NtClose(section));
	OK(NtQueryVirtualMemory(SELF, base, 0, mbi, sizeof(mbi), &used));
	CHECK(used == sizeof(mbi) && mbi[1] == (uintptr_t)base && (uint32_t)mbi[5] == 0x1000000);
	OK(NtUnmapViewOfSection(SELF, base));
	report(pass, sizeof(pass) - 1);
	finish(0);
}

void NtProcessStartup(struct peb *peb)
{
	struct oa empty = { .len = sizeof(empty) };
	struct tbi thread;
	handle worker = 0;

	identity(peb);
	OK(NtQueryInformationThread(SELF - 1, 0, &thread, sizeof(thread), NULL));
	initial = thread.id;
	OK(NtOpenThread(&leader, 0x100040, &empty, &initial));
	OK(NtCreateThreadEx(&worker, 0x1fffff, NULL, SELF, after_exit, peb, 0, 0, 0, 0, NULL));
	OK(NtClose(worker));
	fail(__LINE__, NtTerminateThread(SELF - 1, 0));
}

#elif defined(IMAGE_VM)
IMPORT status NtCreateFile(handle *, uint32_t, void *, void *, void *, uint32_t, uint32_t,
			   uint32_t, uint32_t, void *, uint32_t);
IMPORT status NtDeviceIoControlFile(handle, handle, void *, void *, void *, uint32_t,
				    const void *, uint32_t, void *, uint32_t);

void NtProcessStartup(struct peb *peb)
{
	static wchar_t path[] = L"\\Device\\GlassboneHello";
	static const char expected[] = "PASS image VM";
	static const char ok[] = "native_image PASS driver image queries\n";
	struct string name = { sizeof(path) - 2, sizeof(path), path };
	uint64_t oa[6] = { sizeof(oa), 0, (uintptr_t)&name };
	uint64_t iosb[2] = { UINT64_MAX, UINT64_MAX };
	char result[sizeof(expected)] = { 0 };
	handle driver = 0;

	identity(peb);
	OK(NtCreateFile(&driver, 0xc0000000, oa, iosb, NULL, 0, 0, 1, 0, NULL, 0));
	CHECK(driver && driver != SELF);
	EXPECT(NtDeviceIoControlFile(driver, 0, NULL, NULL, iosb, 0x00222010,
				     NULL, 0, result, sizeof(result) - 1), 0xc0000023);
	OK(NtDeviceIoControlFile(driver, 0, NULL, NULL, iosb, 0x00222010,
				 NULL, 0, result, sizeof(result)));
	CHECK((status)iosb[0] == 0 && iosb[1] == sizeof(result));
	for (unsigned i = 0; i < sizeof(result); i++)
		CHECK(result[i] == expected[i]);
	OK(NtClose(driver));
	report(ok, sizeof(ok) - 1);
	finish(0);
}

#elif !defined(PARENT)
IMPORT status NtQueryEvent(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQueryObject(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtSetEvent(handle, int32_t *);

static uint64_t parse_hex(const wchar_t *p, unsigned n)
{
	uint64_t value = 0;
	for (unsigned i = 0; i < n; i++) {
		wchar_t c = p[i];
		CHECK((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
		value = value * 16 + (c <= '9' ? c - '0' : c - 'a' + 10);
	}
	return value;
}

void NtProcessStartup(struct peb *peb)
{
	uint32_t session = identity(peb);
	struct string cmd = peb->params->command;
	const unsigned start = COUNT(PREFIX) - 1;
	uint8_t flags[2] = { 0, 0 };
	int32_t state[2] = { -1, -1 }, previous = -1;
	handle event;

	CHECK(cmd.length == (start + 16 + 1 + 8) * 2 && cmd.text);
	for (unsigned i = 0; i < start; i++)
		CHECK(cmd.text[i] == PREFIX[i]);
	event = parse_hex(cmd.text + start, 16);
	CHECK(event && cmd.text[start + 16] == ' ');
	CHECK(parse_hex(cmd.text + start + 17, 8) == session);
	OK(NtQueryObject(event, 4, flags, sizeof(flags), NULL)); /* ObjectHandleFlagInformation */
	CHECK(flags[0] && !flags[1]);
	OK(NtQueryEvent(event, 0, state, sizeof(state), NULL));
	CHECK(!state[0] && !state[1]); /* unsignaled notification event */
	OK(NtSetEvent(event, &previous));
	CHECK(previous == 0);
	OK(NtClose(event));
	finish(CHILD_EXIT);
}
#else
struct attributes { uint32_t size, pad; handle root; void *name; uint32_t flags, pad2; void *sd, *sqos; };
struct attribute { uint64_t id, size, value, *written; };
struct list { uint64_t size; struct attribute attr[5]; };
struct creation {
	uint64_t size;
	uint32_t state, pad;
	uint64_t flags;
	handle file, section;
	uint64_t params, wow_flags, peb, reserved[3];
};
struct image_info {
	uint64_t entry, zero_bits, stack_reserve, stack_commit;
	uint32_t subsystem, subsystem_version, os_version;
	uint16_t characteristics, dll_characteristics, machine;
	uint8_t code, flags;
	uint32_t loader_flags, image_size, checksum;
};
struct thread_info {
	uint64_t exit_status, teb;
	struct client_id cid;
	uint64_t affinity, priorities;
};
_Static_assert(sizeof(struct creation) == 0x58 && sizeof(struct image_info) == 64, "native ABI");

IMPORT void RtlInitUnicodeString(struct string *, const wchar_t *);
IMPORT status RtlCreateProcessParametersEx(struct params **, const struct string *,
	const struct string *, const struct string *, const struct string *, void *,
	const struct string *, const struct string *, const struct string *, const struct string *,
	uint32_t);
IMPORT status RtlDestroyProcessParameters(struct params *);
IMPORT status NtCreateEvent(handle *, uint32_t, const struct attributes *, uint32_t, uint8_t);
IMPORT status NtCreateUserProcess(handle *, handle *, uint32_t, uint32_t,
	const struct attributes *, const struct attributes *, uint32_t, uint32_t,
	struct params *, struct creation *, const struct list *);
IMPORT status NtQueryInformationThread(handle, uint32_t, void *, uint32_t, uint32_t *);
IMPORT status NtQuerySection(handle, uint32_t, void *, uint64_t, uint64_t *);
IMPORT status NtQueryVirtualMemory(handle, uint64_t, uint32_t, void *, uint64_t, uint64_t *);
IMPORT status NtReadVirtualMemory(handle, uint64_t, void *, uint64_t, uint64_t *);
IMPORT status NtResumeThread(handle, uint32_t *);
IMPORT status NtDuplicateObject(handle, handle, handle, handle *, uint32_t, uint32_t, uint32_t);
IMPORT status NtAllocateVirtualMemory(handle, uint64_t *, uint64_t, uint64_t *, uint32_t, uint32_t);
IMPORT status NtFreeVirtualMemory(handle, uint64_t *, uint64_t *, uint32_t);
IMPORT status NtWriteVirtualMemory(handle, uint64_t, const void *, uint64_t, uint64_t *);

/* Search the child's allocations through an actual process handle while
 * the initial thread is still suspended. Its loader lists may be empty.
 * ASLR means no local address can be assumed to identify its ntdll.
 */
static void check_suspended_images(handle target, uint64_t executable)
{
	struct region {
		uint64_t base, allocation;
		uint32_t initial, partition;
		uint64_t size;
		uint32_t state, protect, type, pad;
	} r;
	struct {
		struct string path;
		wchar_t chars[600];
	} name;
	struct { uint64_t base, size; uint32_t flags, pad; } image;
	static const wchar_t suffix[] = L"\\ntdll.dll";
	uint64_t addr = 0x10000, bytes;

	OK(NtQueryVirtualMemory(target, executable, 6, &image, sizeof(image), &bytes));
	CHECK(bytes == sizeof(image) && image.base == executable && image.size);
	for (unsigned int i = 0; i < 4096 && addr < 0x7fffffff0000ULL; ++i) {
		OK(NtQueryVirtualMemory(target, addr, 0, &r, sizeof(r), &bytes));
		CHECK(bytes == sizeof(r) && r.size && r.base + r.size > addr);
		addr = r.base + r.size;
		if (r.type != 0x1000000 || r.base != r.allocation || r.allocation == executable)
			continue;
		OK(NtQueryVirtualMemory(target, r.base, 2, &name, sizeof(name), &bytes));
		size_t n = name.path.length / sizeof(wchar_t);
		CHECK(name.path.text == name.chars && n < COUNT(name.chars));
		if (n < COUNT(suffix) - 1)
			continue;
		size_t j;
		for (j = 0; j < COUNT(suffix) - 1; ++j) {
			wchar_t c = name.chars[n - (COUNT(suffix) - 1) + j];

			if (c >= L'A' && c <= L'Z')
				c += L'a' - L'A';
			if (c != suffix[j])
				break;
		}
		if (j == COUNT(suffix) - 1) {
			OK(NtQueryVirtualMemory(target, r.base, 6, &image, sizeof(image), &bytes));
			CHECK(bytes == sizeof(image) && image.base == r.allocation && image.size >= r.size);
			return;
		}
	}
	fail(__LINE__, 0);
}

static void check_remote_vm(handle target)
{
	uint64_t base = 0, size = 4097, bytes = 0, observed = 1, address;
	const uint64_t marker = 0xe32a1b2391ff117dULL;
	handle query = 0;

	OK(NtDuplicateObject(SELF, target, SELF, &query, 0x400, 0, 0));
	EXPECT(NtAllocateVirtualMemory(query, &base, 0, &size, 0x3000, 4), 0xc0000022U);
	CHECK(!base && size == 4097);
	EXPECT(NtAllocateVirtualMemory(target, &base, 0, &size, 0x3000, 0x40), 0xc0000045U);
	CHECK(!base && size == 4097);
	OK(NtAllocateVirtualMemory(target, &base, 0, &size, 0x3000, 4));
	CHECK(base && !(base & 65535) && size == 8192);
	OK(NtReadVirtualMemory(target, base + 4093, &observed, sizeof(observed), &bytes));
	CHECK(bytes == sizeof(observed) && !observed);
	OK(NtWriteVirtualMemory(target, base + 4093, &marker, sizeof(marker), &bytes));
	CHECK(bytes == sizeof(marker));
	address = base + 4093;
	size = sizeof(marker);
	OK(NtAllocateVirtualMemory(target, &address, 0, &size, 0x1000, 4));
	CHECK(address == base && size == 8192);
	size = 0;
	EXPECT(NtFreeVirtualMemory(query, &address, &size, 0x8000), 0xc0000022U);
	CHECK(address == base);
	address += 4096;
	EXPECT(NtFreeVirtualMemory(target, &address, &size, 0x8000), 0xc00000a0U);
	OK(NtReadVirtualMemory(target, base + 4093, &observed, sizeof(observed), &bytes));
	CHECK(bytes == sizeof(observed) && observed == marker);
	address = base;
	OK(NtFreeVirtualMemory(target, &address, &size, 0x8000));
	EXPECT(NtFreeVirtualMemory(target, &base, &size, 0x8000), 0xc00000a0U);
	OK(NtClose(query));
}

static void hex(wchar_t *p, unsigned n, uint64_t value)
{
	while (n) {
		p[--n] = L"0123456789abcdef"[value & 15];
		value >>= 4;
	}
}

static handle thread;
static struct creation info;
static struct list attrs;
static struct params *params;

static status launch(void)
{
	info.size = sizeof(info);
	info.state = 0;
	info.flags = 0;
	/* Query, VM operations, synchronize, terminate on failure. Thread query + resume. */
	return NtCreateUserProcess(&process, &thread, 0x100439, 0x42, NULL, NULL,
				   4 /* inherit handles */, 1 /* start suspended */,
				   params, &info, &attrs);
}

void NtProcessStartup(struct peb *peb)
{
	static wchar_t path[512] = L"\\??\\";
	static wchar_t cmd[] = PREFIX L"0000000000000000 00000000";
	static const char pass[] = "native_child PASS suspended PEB IDs session image event exit=0x1234565a remote-vm startup suspended-ntdll\n";
	uint32_t session = identity(peb), remote_session = UINT32_MAX, previous = 0;
	struct string parent = peb->params->image, nt, dos, command;
	struct attributes oa = { .size = sizeof(oa), .flags = 2 }; /* OBJ_INHERIT */
	struct client_id cid = { 0 };
	struct basic self, child;
	struct thread_info t;
	struct image_info image = { 0 };
	struct { uint64_t base; uint32_t attrs, pad; uint64_t size; } section;
	struct peb remote;
	uint64_t cid_size = 0, image_size = 0, bytes = 0;
	handle event = 0;
	int64_t short_wait = -250000, finish_wait = -50000000, poll = 0;
	size_t n = parent.length / 2;

	CHECK(parent.text && n >= 3 && parent.text[1] == ':' && parent.text[2] == '\\');
	while (n && parent.text[n - 1] != '\\')
		n--;
	CHECK(n && 4 + n + COUNT(CHILD_NAME) <= COUNT(path));
	for (size_t i = 0; i < n; i++)
		path[4 + i] = parent.text[i];
	for (size_t i = 0; i < COUNT(CHILD_NAME); i++)
		path[4 + n + i] = CHILD_NAME[i];
	RtlInitUnicodeString(&nt, path);
	RtlInitUnicodeString(&dos, path + 4);
	OK(NtCreateEvent(&event, 0x100003, &oa, 0, 0));
	hex(cmd + COUNT(PREFIX) - 1, 16, event);
	hex(cmd + COUNT(PREFIX) - 1 + 17, 8, session);
	RtlInitUnicodeString(&command, cmd);
	OK(RtlCreateProcessParametersEx(&params, &dos, NULL, NULL, &command,
					NULL, NULL, NULL, NULL, NULL, 1));

	params->console = UINT64_MAX; /* RTL_USER_PROC_DETACHED_PROCESS */
	params->input = event; /* an explicitly inherited handle */
	params->window_flags = 0x101;
	params->show = 3;
	attrs.size = sizeof(attrs);
	attrs.attr[0] = (struct attribute){ 0x20005, nt.length, (uintptr_t)nt.text, NULL };
	attrs.attr[1] = (struct attribute){ 0x10003, sizeof(cid), (uintptr_t)&cid, &cid_size };
	attrs.attr[2] = (struct attribute){ 6, sizeof(image), (uintptr_t)&image, &image_size };
	attrs.attr[3] = (struct attribute){ 0x2000b, sizeof(event), (uintptr_t)&event, NULL };
	attrs.attr[4] = (struct attribute){ 0x60002, sizeof(handle), (handle)-4, NULL };
	EXPECT(launch(), 0xc0000008U); /* query-only pseudo token cannot be assigned */
	CHECK(!process && !thread && !cid.process);
	attrs.size -= sizeof(struct attribute);
	attrs.attr[3].size = 1;
	EXPECT(launch(), 0xc000000dU); /* truncated handle list */
	CHECK(!process && !thread && !cid.process);
	attrs.attr[3].size = sizeof(event);
	OK(launch());
	CHECK(process && thread && cid.process && cid.thread && cid_size == sizeof(cid));
	CHECK(info.state == 6 && info.file && info.section && info.params && info.peb);
	OK(RtlDestroyProcessParameters(params));
	OK(NtQueryInformationProcess(SELF, 0, &self, sizeof(self), NULL));
	OK(NtQueryInformationProcess(process, 0, &child, sizeof(child), NULL));
	CHECK(child.exit_status == 0x103 && child.pid == cid.process && child.parent == self.pid);
	CHECK(child.pid != self.pid && child.peb == info.peb);
	OK(NtQueryInformationProcess(process, 24, &remote_session, sizeof(remote_session), NULL));
	CHECK(remote_session == session);
	OK(NtQueryInformationThread(thread, 0, &t, sizeof(t), NULL));
	CHECK(t.cid.process == cid.process && t.cid.thread == cid.thread);
	OK(NtQueryInformationThread(thread, 35, &previous, sizeof(previous), NULL));
	CHECK(previous == 1);
	OK(NtReadVirtualMemory(process, child.peb, &remote, sizeof(remote), &bytes));
	CHECK(bytes == sizeof(remote) && remote.base && (uintptr_t)remote.params == info.params);
	{
		uint32_t version[3];
		struct params captured;

		OK(NtReadVirtualMemory(process, info.peb + 0x128, version, sizeof(version), &bytes));
		CHECK(bytes == sizeof(version) && version[0] == image.subsystem);
		CHECK(version[1] == (image.subsystem_version >> 16));
		CHECK(version[2] == (image.subsystem_version & 0xffff));
		OK(NtReadVirtualMemory(process, info.params, &captured, sizeof(captured), &bytes));
		CHECK(bytes == sizeof(captured) && captured.input == event);
		CHECK(captured.console == UINT64_MAX && captured.window_flags == 0x101 && captured.show == 3);
	}
	check_remote_vm(process);
	OK(NtQuerySection(info.section, 0, &section, sizeof(section), NULL));
	CHECK((section.attrs & 0x1000000) && section.size);
	CHECK(image_size == sizeof(image) && image.machine == 0x8664 && image.subsystem == 1);
	CHECK(image.code && image.entry >= remote.base && image.entry - remote.base < section.size);
	check_suspended_images(process, remote.base);
	OK(NtClose(info.file));
	OK(NtClose(info.section));
	EXPECT(NtWaitForSingleObject(event, 0, &short_wait), 0x102);
	EXPECT(NtWaitForSingleObject(process, 0, &poll), 0x102);
	previous = 0;
	OK(NtResumeThread(thread, &previous));
	CHECK(previous == 1);
	OK(NtWaitForSingleObject(process, 0, &finish_wait));
	OK(NtQueryInformationProcess(process, 0, &child, sizeof(child), NULL));
	EXPECT(child.exit_status, CHILD_EXIT);
	{
		struct image_info after = { 0 };
		uint32_t returned = 0;

		OK(NtQueryInformationProcess(process, 37, &after, sizeof(after), &returned));
		CHECK(returned == sizeof(after));
		for (unsigned i = 0; i < sizeof(after); i++)
			CHECK(((unsigned char *)&after)[i] == ((unsigned char *)&image)[i]);
	}
	OK(NtWaitForSingleObject(event, 0, &poll));
	OK(NtClose(event));
	OK(NtClose(thread));
	OK(NtClose(process));
	process = 0;
	report(pass, sizeof(pass) - 1);
	finish(0);
}
#endif
