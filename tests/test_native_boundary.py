"""Admission checks for Windows user mode. Run with a stock Python 3 interpreter."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXEC = ROOT / "crates/gbexec/src"

# The only system calls that the loader has a part in: something has to happen inside of the program itself.
LOADER_CALLS = {
    # its memory
    "NtAllocateVirtualMemory", "NtAllocateVirtualMemoryEx", "NtFreeVirtualMemory", "NtProtectVirtualMemory",
    "NtGetWriteWatch", "NtResetWriteWatch", "NtMapViewOfSection", "NtMapViewOfSectionEx", "NtUnmapViewOfSection",
    "NtUnmapViewOfSectionEx", "NtLockVirtualMemory", "NtUnlockVirtualMemory", "NtInitializeNlsFiles",
    "NtGetNlsSectionPtr", "NtFlushProcessWriteBuffers",
    # its threads
    "NtCreateThreadEx", "NtTerminateThread", "NtCreateWorkerFactory", "NtSetInformationProcess",
    "NtGetContextThread", "NtSetContextThread",
    # its end, and other programs
    "NtTerminateProcess", "NtRaiseException", "NtRaiseHardError", "NtCreateUserProcess", "NtDeviceIoControlFile",
    # its debug output
    "NtQueryDebugFilterState",
}
# They have no service in the kernel, the loader does all of the work.
WITHOUT_SERVICE = {"NtAllocateVirtualMemoryEx", "NtGetWriteWatch", "NtResetWriteWatch", "NtInitializeNlsFiles",
                   "NtGetNlsSectionPtr", "NtFlushProcessWriteBuffers", "NtRaiseException", "NtCreateUserProcess"}


def loader_calls():
    services = (EXEC / "nt_syscalls/services.rs").read_text(encoding="utf-8")
    table = services.split("fn own_part(", 1)[1].split("\n}\n", 1)[0]
    return set(re.findall(r'"(Nt\w+)"(?=[^\n]*(?:=>|\|)|\s*(?:=>|\|))', table))


def kernel_services():
    table = (ROOT / "kernel/nt_services.c").read_text(encoding="utf-8")
    return set(re.findall(r'\{ "(Nt\w+)",', table))

# Reject known substitution mechanisms in production, including alternate loaders.
# The checks are a regression net. Behavioral tests exercise the actual call sites.
RULES = {
    "fabricated device": r"(?:NtObject|Self)::(?:DeviceApi|ConDrv)",
    "console device outside the kernel": r"\\{1,2}device\\{1,2}condrv",
    "PID-based remote allocation": r"(?:crate::)?remote_vm::|/dev/shm/gb_(?:arena|rvm)_",
    "per-process system identifier": r'\bNEXT_LUID\b|"NtAllocateLocallyUniqueId"\s*=>\s*\{',
    "local security driver": r"(?:NtObject|Self)::(?:KsecDD|CngDevice)|cng_BCrypt|cng_exports|parse_ksec_cng|IOCTL_KSEC_ENCRYPT_MEMORY",
    "selectable emulation": r"allow[_-]stubs|glassbone_(?:no_bridge|legacy_gui_bridge)",
    "in-memory DLL rewrite": r"diag_break|GLASSBONE_BREAK|patch_(?:mapped|wow64|dll|pe_|imports|exports)|is_bridge_dll|resolve_bridge_target",
    "synthetic imports": r"resolve_\w*shim|synthetic_(?:dll|hmodule)|alloc_stub\s*\(|bridge_default_ret",
    "service substitution": r"open_builtin_scm|scm_alpc|scmalpcport|dispatch_scmr|spawn_scm_user|build_scm_start|ensure_csr_shared|install_process_activation_context",
    "app-level COM provider": r"glassbone_(?:nlm|audio)\w*|build_glassbone_(?:nlm|audio)",
    "graphics bypass": r"dispatch_nt_gdi_dddi|present_hwnd_(?:pixels|dmabuf)|dispatch_d3dkmt",
    "insecure child startup": r'GLASSBONE_WIN_ENV_FILE|GLASSBONE_START_SUSPENDED|PS_ATTRIBUTE_SECURITY_CAPABILITIES_NUMBER|impersonate_alpc_client|/dev/shm/gb_wenv_',
    "session impersonation": r'--spawn-umfd|--enable-themes|bootstrap_session_if_requested|sb_create_session|s0_winsta\.exe',
    "shared driver files": r'["\x27]/(?:var/)?tmp/glassbone_umd(?:32|64)\.dll',
    "process-specific shortcuts": r'(?:==|!=|eq_ignore_ascii_case\s*\()\s*"(?:werfault(?:secure)?|smss|csrss|lsass|services|svchost|dwm|winlogon|wininit)\.exe"',
    "third-party translation": r'["/\\](?:wine(?:server|64|boot)?|dxvk|vkd3d)(?:[\\/."_-]|\b)',
}
PATTERNS = [(key, re.compile(value, re.I)) for key, value in RULES.items()]
# The kernel's own console driver, the file system that finds it by name, and its test. The loader is not among them, except for
# the terminal: that opens the device of the kernel as Windows Terminal does, and starts the real conhost.exe with it.
CONSOLE_DRIVER = {"kernel/nt_condrv.c", "kernel/nt_condrv.h", "kernel/nt_file.c", "samples/console_driver/console_driver.c",
                  "crates/gbexec/src/terminal.rs"}


def violations(source, name=""):
    # Preserve line numbers across line breaks in calls. Do not skip lines
    # starting with an asterisk, which can be a C or Rust pointer write.
    code = re.sub(r"(?m)^[ \t]*(?://|# )[^\n]*", "", source)
    for reason, pattern in PATTERNS:
        if name in CONSOLE_DRIVER and reason == "console device outside the kernel":
            continue
        for hit in pattern.finditer(code):
            yield f"{1 + code.count(chr(10), 0, hit.start())} {reason}"


class Architecture(unittest.TestCase):
    def test_detector(self):
        for sample in (
            'let x = "--allow-stubs";', 'env::var("GLASSBONE_LEGACY_GUI_BRIDGE")',
            "alloc_handle(NtObject::DeviceApi)", r'open("\\Device\\ConDrv\\Server")',
            "crate::remote_vm::alloc(pid, size)", 'file("/dev/shm/gb_arena_{pid}")',
            "alloc_handle(NtObject::KsecDD);", "Self::CngDevice",
            'cmd.env("GLASSBONE_START_SUSPENDED", "1")', 'impersonate_alpc_client(args);',
            'let id = PS_ATTRIBUTE_SECURITY_CAPABILITIES_NUMBER;', 'env::var("GLASSBONE_WIN_ENV_FILE")',
            "diag_break::arm(module);", 'var("GLASSBONE_BREAK")',
            "patch_mapped_bridge_pe(name, image, meta);", "resolve_new_api_shim()",
            "return ensure_csr_shared_section();", 'activate("glassbone_audio64.dll");',
            "present_hwnd_pixels(hwnd, ...);", 'spawn("wine64");',
            "let a = alloc_stub\n  (ptr);", '* p = resolve_network_shim();',
            'if name.eq_ignore_ascii_case(\n "smss.exe") {}',
            'let driver = "/tmp/glassbone_umd32.dll";',
        ):
            with self.subTest(sample=sample):
                self.assertTrue(list(violations(sample)))
        self.assertEqual(list(violations('load("glassbone_umd64.dll");\nscan_syscall_stubs();')), [])
        console = r'open("\\Device\\ConDrv\\Server")'
        self.assertEqual(list(violations(console, "kernel/nt_condrv.c")), [])
        self.assertTrue(list(violations(console, "crates/gbexec/src/nt_syscalls/console.rs")))

    def test_no_user_mode_substitution(self):
        problems = []
        sources = [*sorted((ROOT / "crates").glob("*/src/**/*.rs")),
                   *sorted((ROOT / "kernel").glob("**/*.[ch]")),
                   *sorted((ROOT / "crates").glob("*/build.rs")),
                   *sorted((ROOT / "samples").glob("**/*.[ch]")),
                   *sorted(path for path in (ROOT / "scripts").rglob("*")
                           if path.suffix in {".sh", ".ps1"})]
        self.assertIn(EXEC / "main.rs", sources)
        for path in sources:
            name = path.relative_to(ROOT).as_posix()
            for failure in violations(path.read_text(encoding="utf-8"), name):
                problems.append(f"{name}:{failure}")
        self.assertFalse(bool(problems), f"{len(problems)} forbidden sites\n" + "\n".join(problems[:25]))

    def test_the_kernel_answers_all_but_a_few_system_calls(self):
        self.assertEqual(loader_calls(), LOADER_CALLS)
        self.assertEqual(LOADER_CALLS - kernel_services(), WITHOUT_SERVICE)
        services = (EXEC / "nt_syscalls/services.rs").read_text(encoding="utf-8")
        self.assertIn("kernel_service(name).map_or(Answer::Nobody, Answer::Module)", services)
        self.assertRegex(services, r"Answer::Nobody => \{\s*trace::unknown\(name, args\);\s*STATUS_NOT_IMPLEMENTED")
        for file in EXEC.glob("**/*.rs"):
            code = file.read_text(encoding="utf-8")
            for relic in ("NtObject", "/dev/shm", "named_events", "RegfHive", "GLASSBONE_IOC_NT_SYSCALL"):
                with self.subTest(source=file.name, relic=relic):
                    self.assertFalse(relic in code, "the loader has objects of its own again")

    def test_presenter_only_observes_an_existing_session(self):
        code = (ROOT / "samples/seamless_host/seamless_host.c").read_text(encoding="utf-8")
        for forbidden in ("CreateWindowStation", "CreateDesktop", "RegisterLogonProcess",
                          "CreateProcess", "ThemeUserLogon", "NtGdiExtEscape"):
            self.assertTrue(forbidden not in code, forbidden)

    def test_process_start_requires_a_kernel_identity_and_image(self):
        code = (EXEC / "nt_syscalls/creation.rs").read_text(encoding="utf-8")
        self.assertNotIn("GB_HANDLE_OP_INHERIT", code)
        self.assertNotIn("ioctl(", code.split("cmd.pre_exec(", 1)[1].split("cmd.spawn(", 1)[0])
        for route in ("GB_HANDLE_OP_PREPARE_CHILD", "GB_HANDLE_OP_ADOPT_CHILD", "GB_HANDLE_OP_PREPARE_INHERIT",
                      "kernel_await_start(", '"NtQueryInformationProcess"',
                      '"NtResumeThread"', '"NtCreateSection"'):
            self.assertIn(route, code)
        for shortcut in ("alloc_handle(", "0x0001_4000_1000", "SIGCONT", "SIGSTOP", "token.to_spec("):
            self.assertNotIn(shortcut, code)
        self.assertNotRegex(code, r'\.env\(\s*"GLASSBONE_TOKEN(?:_SPEC)?"')
        exports = (ROOT / "kernel/nt_exports.c").read_text(encoding="utf-8")
        self.assertNotIn("gb_map_pe_image_from_file", exports)

    def test_process_lifetime_and_tls_are_kernel_owned(self):
        sources = {p.name: p.read_text(encoding="utf-8") for p in (
            EXEC / "nt_syscalls.rs", EXEC / "runtime.rs", EXEC / "main.rs",
            EXEC / "nt_syscalls/kernel_ps.rs", EXEC / "nt_syscalls/creation.rs")}
        for name, code in sources.items():
            for shortcut in ("gb_exit_", "NtObject::Process", "pid_is_alive_non_zombie",
                             "record_process_exit_code", "ProcessTlsReplaceVector", "SYS_KILL"):
                with self.subTest(source=name, shortcut=shortcut):
                    self.assertFalse(shortcut in code, f"Retired process path in {name}")
        ps = sources["kernel_ps.rs"]
        self.assertIn("kernel_service_reply", ps)
        self.assertIn("kernel_wait_rundown", ps)
        self.assertGreaterEqual(sources["main.rs"].count("kernel_register_thread("), 2)
        executive = (ROOT / "kernel/nt_ps_svc.c").read_text(encoding="utf-8")
        self.assertIn("case GB_PROC_INFO_TLS:", executive)
        self.assertIn("gb_ps_terminate_self(", executive)

    def test_memory_queries_use_the_target_process(self):
        self.assertIn("NtQueryVirtualMemory", kernel_services())
        views = (EXEC / "nt_syscalls/views.rs").read_text(encoding="utf-8")
        main = (EXEC / "main.rs").read_text(encoding="utf-8")
        self.assertIn("GLASSBONE_IOC_REGISTER_START", main)
        self.assertLess(main.index("nt_syscalls::initial_dlls("), main.index("GLASSBONE_IOC_REGISTER_START"))
        self.assertIn("GLASSBONE_IOC_REGISTER_IMAGE_GUARDED", views)
        self.assertIn("GLASSBONE_IOC_RELEASE_IMAGE", views)
        entry = (ROOT / "kernel/glassbone_main.c").read_text(encoding="utf-8")
        self.assertLess(entry.index("gb_nt_register_image(filp, &images[i]"), entry.index("gb_ps_arm_start_suspended("))
        core = (ROOT / "kernel/nt_section.c").read_text(encoding="utf-8")
        self.assertIn("gb_ps_get_vm_target(proc, target)", core)
        self.assertIn("gb_sec_get_target(handle, GB_SEC_PROCESS_QUERY, &proc, &target)", core)
        self.assertIn("GB_SEC_PROCESS_VM_OPERATION, &proc, &target)", core)
        runtime = (EXEC / "runtime.rs").read_text(encoding="utf-8")
        self.assertIn('kernel_service("NtProtectVirtualMemory")', runtime)
        self.assertIn("gb_nt_query_registered_image(target->task, mm, addr, info,", core)
        self.assertIn("gb_private_query(mm, task_tgid_vnr(target->task)", core)

    def test_job_objects_belong_to_the_kernel(self):
        services = (ROOT / "kernel/nt_services.c").read_text(encoding="utf-8")
        for name in ("NtCreateJobObject", "NtOpenJobObject", "NtAssignProcessToJobObject",
                     "NtTerminateJobObject", "NtIsProcessInJob", "NtQueryInformationJobObject",
                     "NtSetInformationJobObject", "NtCompareObjects"):
            self.assertIn(f"gb_svc_{name} }}", services)
        child = (ROOT / "kernel/nt_child.c").read_text(encoding="utf-8")
        self.assertIn("gb_ps_job_inherit(c->parent_process, proc, c->breakaway)", child)

    def test_kernel_queues_are_the_only_source_of_native_worker_starts(self):
        iocp = (EXEC / "nt_syscalls/kernel_iocp.rs").read_text(encoding="utf-8")
        kernel = (ROOT / "kernel/nt_iocp.c").read_text(encoding="utf-8")
        wait = kernel.split("NTSTATUS gb_svc_NtWaitForWorkViaWorkerFactory(", 1)[1]
        self.assertLess(wait.index("gb_ob_reference_user_granted("), wait.index("gb_wf_defer(a[4])"))
        self.assertLess(wait.index("gb_wf_defer(a[4])"), wait.index("gb_iocp_pop_batch("))
        self.assertIn("gb_svc_NtAlpcSendWaitReceivePort(send)", kernel)
        # The deferred work goes out once, also when Linux makes the call again.
        self.assertIn("gb_service_step_is_over() ? STATUS_SUCCESS : gb_wf_defer(a[4])", wait)
        self.assertIn("worker_start(GB_WORKER_WAIT, 0)", iocp)
        self.assertIn("worker_start(GB_WORKER_JOIN, ticket)", iocp)
        self.assertIn("worker_start(GB_WORKER_DROP, req.ticket)", iocp)
        main = (EXEC / "main.rs").read_text(encoding="utf-8")
        self.assertLess(main.index("nt_syscalls::attach_worker(ticket)"), main.index("tid_ready.send(tid)"))

    def test_windows_notifications_have_no_local_shadow(self):
        for call in ("NtCreateWnfStateName", "NtQueryWnfStateData", "NtDeleteWnfStateName",
                     "NtUpdateWnfStateData", "NtDeleteWnfStateData", "NtSetWnfProcessNotificationEvent",
                     "NtSubscribeWnfStateChange", "NtUnsubscribeWnfStateChange",
                     "NtQueryWnfStateNameInformation", "NtGetCompleteWnfStateSubscription"):
            with self.subTest(call=call):
                self.assertIn(call, kernel_services())

    def test_kernel_routes_are_required(self):
        errors = (EXEC / "nt_syscalls/errors.rs").read_text(encoding="utf-8")
        hard_error = errors.split("pub fn raise_hard_error(", 1)[1]
        self.assertIn('ask_kernel("NtRaiseHardError", args)', hard_error)
        self.assertNotIn("STATUS_SUCCESS", hard_error)
        self.assertNotIn("read_unicode_string", hard_error)
        loader = (EXEC / "main.rs").read_text(encoding="utf-8")
        self.assertTrue('ImportSymbol::Name("LdrInitializeThunk")' in loader)
        # The generated display driver is written into the program's own copy, never into a shared layout.
        views = (EXEC / "nt_syscalls/views.rs").read_text(encoding="utf-8")
        self.assertRegex(views, r"is_generated_driver\(name\) \{\s*let image = view\.bytes_to_change\(")
        self.assertIn("check_boot_root(&root)?", (EXEC / "nt_syscalls.rs").read_text(encoding="utf-8"))
        self.assertTrue("load_apiset_and_nls(peb)" in loader, "load_apiset_and_nls(peb)")
        self.assertTrue("req.hives_loaded != 5" in (EXEC / "runtime.rs").read_text(encoding="utf-8"), "req.hives_loaded != 5")
        for name in ("diag_break", "actctx", "advapi32", "bridge_pe", "msvcrt", "sspicli", "win32",
                     "dpapi", "gdi32", "user32", "stubs", "ws2", "wasapi", "opengl32", "dxgi"):
            with self.subTest(name=name):
                self.assertFalse((EXEC / f"{name}.rs").exists(), "Retired replacement module")


if __name__ == "__main__":
    unittest.main()
