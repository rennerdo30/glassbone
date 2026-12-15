//! Access tokens, thread impersonation, privilege checks, and DACL access checks
//! served by `glassbone.ko` (docs/KERNEL.md, stage K4).

use super::token::TokenData;
use super::{
    NtObject, ObjectAttributes, STATUS_INFO_LENGTH_MISMATCH, STATUS_NOT_IMPLEMENTED,
    STATUS_SUCCESS, with_nt,
};
use crate::runtime::{
    kernel_close_handle, kernel_open_process_token, kernel_service, kernel_service_call,
    kernel_service_call_slice, kernel_set_process_token,
};
use std::ptr;

const STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_THREAD: u64 = u64::MAX - 1;
const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
const TOKEN_PRIMARY: u32 = 1;
const TOKEN_IMPERSONATION: u32 = 2;
const SECURITY_IMPERSONATION: u32 = 2;
const OBJ_INHERIT: u32 = 0x2;
const THREAD_IMPERSONATION_TOKEN: u32 = 5;
const PROCESS_ACCESS_TOKEN: u32 = 9;
const PM_UNIQUE_PROCESS: usize = 0x08;

/// Whether the running kernel exposes the K4 security & token system services.
pub fn is_available() -> bool {
    kernel_service("NtOpenProcessToken").is_some()
}

/// Initializes this process's real kernel primary token when launched with
/// `GLASSBONE_TOKEN_SPEC` (from `NtCreateUserProcess` `PS_ATTRIBUTE_TOKEN`) or
/// `GLASSBONE_TOKEN=system` (for top-level system services like `lsass.exe` / `services.exe`).
pub fn init() -> Result<(), i32> {
    if !is_available() {
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    if let Ok(spec) = std::env::var("GLASSBONE_TOKEN_SPEC") {
        let token = TokenData::from_spec(&spec).ok_or(super::STATUS_INVALID_PARAMETER)?;
        return install_primary_token(&token);
    }
    if std::env::var("GLASSBONE_TOKEN").is_ok_and(|v| v.eq_ignore_ascii_case("system")) {
        return install_primary_token(&TokenData::local_system());
    }
    Ok(())
}

/// Materializes `data` as a real kernel `Token` object and installs it as this
/// process's primary token.
fn install_primary_token(data: &TokenData) -> Result<(), i32> {
    let Some(create_id) = kernel_service("NtCreateToken") else {
        return Err(STATUS_NOT_IMPLEMENTED);
    };
    let Some(set_tok_id) = kernel_service("NtSetInformationToken") else {
        return Err(STATUS_NOT_IMPLEMENTED);
    };
    let Some(set_proc_id) = kernel_service("NtSetInformationProcess") else {
        return Err(STATUS_NOT_IMPLEMENTED);
    };

    #[repr(C)]
    struct SidAndAttrs {
        sid: u64,
        attrs: u32,
        pad: u32,
    }

    let user = SidAndAttrs {
        sid: data.user.as_ptr() as u64,
        attrs: 0,
        pad: 0,
    };

    let mut groups_buf = vec![0u8; 8 + data.groups.len() * 16];
    groups_buf[0..4].copy_from_slice(&(data.groups.len() as u32).to_le_bytes());
    for (i, (sid, attrs)) in data.groups.iter().enumerate() {
        let off = 8 + i * 16;
        groups_buf[off..off + 8].copy_from_slice(&(sid.as_ptr() as u64).to_le_bytes());
        groups_buf[off + 8..off + 12].copy_from_slice(&attrs.to_le_bytes());
    }

    let mut privs_buf = vec![0u8; 4 + data.privileges.len() * 12];
    privs_buf[0..4].copy_from_slice(&(data.privileges.len() as u32).to_le_bytes());
    for (i, &(luid, attrs)) in data.privileges.iter().enumerate() {
        let off = 4 + i * 12;
        privs_buf[off..off + 8].copy_from_slice(&luid.to_le_bytes());
        privs_buf[off + 8..off + 12].copy_from_slice(&attrs.to_le_bytes());
    }

    let owner_ptr: u64 = data.owner.as_ptr() as u64;
    let pgroup_ptr: u64 = data.primary_group.as_ptr() as u64;
    let auth_id: u64 = data.auth_id;
    let exp: i64 = i64::MAX;
    let mut source = [0u8; 16];
    source[0..8].copy_from_slice(b"*SYSTEM*");
    source[8..16].copy_from_slice(&auth_id.to_le_bytes());

    let mut tok_h: u64 = 0;
    let create_args: [u64; 13] = [
        (&mut tok_h as *mut u64) as u64,
        u64::from(TOKEN_ALL_ACCESS),
        0,
        u64::from(TOKEN_PRIMARY),
        (&auth_id as *const u64) as u64,
        (&exp as *const i64) as u64,
        (&user as *const SidAndAttrs) as u64,
        groups_buf.as_ptr() as u64,
        privs_buf.as_ptr() as u64,
        (&owner_ptr as *const u64) as u64,
        (&pgroup_ptr as *const u64) as u64,
        0,
        source.as_ptr() as u64,
    ];
    let st = kernel_service_call_slice(create_id, &create_args);
    if st < 0 {
        return Err(st);
    }

    let sess = data.session_id;
    let mut set_tok_args = [0u64; 11];
    set_tok_args[0] = tok_h;
    set_tok_args[1] = 12; // TokenSessionId
    set_tok_args[2] = (&sess as *const u32) as u64;
    set_tok_args[3] = 4;
    let _ = kernel_service_call(set_tok_id, &set_tok_args);

    let pat: [u64; 2] = [tok_h, 0];
    let mut set_proc_args = [0u64; 11];
    set_proc_args[0] = CURRENT_PROCESS;
    set_proc_args[1] = u64::from(PROCESS_ACCESS_TOKEN);
    set_proc_args[2] = pat.as_ptr() as u64;
    set_proc_args[3] = 16;
    let st2 = kernel_service_call(set_proc_id, &set_proc_args);
    let _ = kernel_close_handle(tok_h);
    if st2 < 0 { Err(st2) } else { Ok(()) }
}

fn query_token_buf(tok_h: u64, class: u32) -> Option<Vec<u8>> {
    let id = kernel_service("NtQueryInformationToken")?;
    let mut ret_len: u32 = 0;
    let mut args = [0u64; 11];
    args[0] = tok_h;
    args[1] = u64::from(class);
    args[4] = (&mut ret_len as *mut u32) as u64;
    let _ = kernel_service_call(id, &args);
    if ret_len == 0 || ret_len > 65536 {
        return None;
    }
    let mut buf = vec![0u8; ret_len as usize];
    args[2] = buf.as_mut_ptr() as u64;
    args[3] = u64::from(ret_len);
    let st = kernel_service_call(id, &args);
    if st >= 0 { Some(buf) } else { None }
}

unsafe fn copy_sid_from_ptr(p: u64) -> Option<Vec<u8>> {
    if p == 0 {
        return None;
    }
    let ptr = p as *const u8;
    let rev = unsafe { *ptr };
    let sub_cnt = unsafe { *ptr.add(1) };
    if rev != 1 || sub_cnt > 15 {
        return None;
    }
    let len = 8 + usize::from(sub_cnt) * 4;
    Some(unsafe { core::slice::from_raw_parts(ptr, len) }.to_vec())
}

/// Reads a kernel `Token` handle's identity fields (used by `NtCreateUserProcess`
/// `PS_ATTRIBUTE_TOKEN` until Stage K3 moves process creation into the kernel).
pub fn read_token_data(tok_h: u64) -> Option<TokenData> {
    if !is_available() {
        return None;
    }
    let user_buf = query_token_buf(tok_h, 1)?;
    let user_ptr = u64::from_le_bytes(user_buf.get(0..8)?.try_into().ok()?);
    let user = unsafe { copy_sid_from_ptr(user_ptr)? };

    let owner = query_token_buf(tok_h, 4)
        .and_then(|b| {
            let p = u64::from_le_bytes(b.get(0..8)?.try_into().ok()?);
            unsafe { copy_sid_from_ptr(p) }
        })
        .unwrap_or_else(|| user.clone());

    let primary_group = query_token_buf(tok_h, 5)
        .and_then(|b| {
            let p = u64::from_le_bytes(b.get(0..8)?.try_into().ok()?);
            unsafe { copy_sid_from_ptr(p) }
        })
        .unwrap_or_else(|| user.clone());

    let mut groups = Vec::new();
    if let Some(gbuf) = query_token_buf(tok_h, 2)
        && gbuf.len() >= 8
    {
        let cnt = u32::from_le_bytes(gbuf[0..4].try_into().unwrap()) as usize;
        for i in 0..cnt {
            let off = 8 + i * 16;
            if off + 12 > gbuf.len() {
                break;
            }
            let sid_p = u64::from_le_bytes(gbuf[off..off + 8].try_into().unwrap());
            let attrs = u32::from_le_bytes(gbuf[off + 8..off + 12].try_into().unwrap());
            if let Some(sid) = unsafe { copy_sid_from_ptr(sid_p) } {
                groups.push((sid, attrs));
            }
        }
    }

    let mut privileges = Vec::new();
    if let Some(pbuf) = query_token_buf(tok_h, 3)
        && pbuf.len() >= 4
    {
        let cnt = u32::from_le_bytes(pbuf[0..4].try_into().unwrap()) as usize;
        for i in 0..cnt {
            let off = 4 + i * 12;
            if off + 12 > pbuf.len() {
                break;
            }
            let luid = u64::from_le_bytes(pbuf[off..off + 8].try_into().unwrap());
            let attrs = u32::from_le_bytes(pbuf[off + 8..off + 12].try_into().unwrap());
            privileges.push((luid, attrs));
        }
    }

    let auth_id = query_token_buf(tok_h, 10)
        .and_then(|b| b.get(8..16)?.try_into().ok().map(u64::from_le_bytes))
        .unwrap_or(0x3E7);

    let session_id = query_token_buf(tok_h, 12)
        .and_then(|b| b.get(0..4)?.try_into().ok().map(u32::from_le_bytes))
        .unwrap_or(0);

    Some(TokenData {
        user,
        groups,
        privileges,
        owner,
        primary_group,
        auth_id,
        session_id,
    })
}

/// Whether `glassbone.ko` serves this security / token system call.
pub fn routes(name: &str, args: &[u64; 11]) -> bool {
    if !is_available() {
        return false;
    }
    match name {
        "NtOpenProcessToken"
        | "NtOpenProcessTokenEx"
        | "NtOpenThreadToken"
        | "NtOpenThreadTokenEx"
        | "NtDuplicateToken"
        | "NtCreateToken"
        | "NtCreateTokenEx"
        | "NtCreateLowBoxToken"
        | "NtFilterToken"
        | "NtQueryInformationToken"
        | "NtSetInformationToken"
        | "NtAdjustPrivilegesToken"
        | "NtAdjustGroupsToken"
        | "NtPrivilegeCheck"
        | "NtCompareTokens"
        | "NtAccessCheck"
        | "NtAccessCheckByType"
        | "NtAccessCheckAndAuditAlarm"
        | "NtAccessCheckByTypeAndAuditAlarm"
        | "NtAccessCheckByTypeResultList"
        | "NtAccessCheckByTypeResultListAndAuditAlarm"
        | "NtAccessCheckByTypeResultListAndAuditAlarmByHandle"
        | "NtPrivilegedServiceAuditAlarm"
        | "NtQuerySecurityAttributesToken"
        | "NtAlpcImpersonateClientOfPort"
        | "NtAlpcImpersonateClientContainerOfPort"
        | "NtImpersonateThread"
        | "NtImpersonateAnonymousToken"
        | "NtSetUuidSeed" => true,
        "NtQuerySecurityObject" | "NtSetSecurityObject" => {
            super::kernel_sync::is_kernel_handle(args[0]) || args[0] >= (u64::MAX - 5)
        }
        "NtSetInformationThread" => (args[1] as u32) == THREAD_IMPERSONATION_TOKEN,
        "NtSetInformationProcess" => (args[1] as u32) == PROCESS_ACCESS_TOKEN,
        _ => false,
    }
}

fn resolve_gbexec_process_pid(proc_h: u64) -> Option<u32> {
    if proc_h == CURRENT_PROCESS {
        return None;
    }
    with_nt(|st| match st.handles.get(&proc_h) {
        Some(NtObject::Process { pid, .. }) => Some(crate::runtime::win_cid_from_linux(*pid)),
        _ => None,
    })
}

fn is_current_thread_handle(thread_h: u64) -> bool {
    if thread_h == CURRENT_THREAD {
        return true;
    }
    let cur_tid = crate::runtime::current_win_tid();
    with_nt(|st| match st.handles.get(&thread_h) {
        Some(NtObject::Thread { tid, .. }) => *tid == cur_tid,
        _ => false,
    })
}

fn impersonate_alpc_client(args: &[u64; 11]) -> i32 {
    // NtAlpcImpersonateClientOfPort(PortHandle, PortMessage, Flags)
    let msg_ptr = args[1] as *const u8;
    let client_pid = if !msg_ptr.is_null() {
        let mut b = [0u8; 8];
        unsafe { ptr::copy_nonoverlapping(msg_ptr.add(PM_UNIQUE_PROCESS), b.as_mut_ptr(), 8) };
        u64::from_le_bytes(b) as u32
    } else {
        0
    };

    let prim_h = match kernel_open_process_token(client_pid, TOKEN_ALL_ACCESS, false) {
        Ok(h) => h,
        Err(_) => match kernel_open_process_token(0, TOKEN_ALL_ACCESS, false) {
            Ok(h) => h,
            Err(st) => return st,
        },
    };

    #[repr(C)]
    struct Sqos {
        length: u32,
        level: u32,
        tracking: u8,
        effective_only: u8,
        pad: u16,
    }
    let sqos = Sqos {
        length: core::mem::size_of::<Sqos>() as u32,
        level: SECURITY_IMPERSONATION,
        tracking: 0,
        effective_only: 0,
        pad: 0,
    };
    let oa = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        _pad0: 0,
        root_directory: 0,
        object_name: ptr::null(),
        attributes: 0,
        _pad1: 0,
        security_descriptor: ptr::null(),
        security_qos: (&sqos as *const Sqos) as *const core::ffi::c_void,
    };

    let Some(dup_id) = kernel_service("NtDuplicateToken") else {
        let _ = kernel_close_handle(prim_h);
        return STATUS_NOT_IMPLEMENTED;
    };
    let Some(set_id) = kernel_service("NtSetInformationThread") else {
        let _ = kernel_close_handle(prim_h);
        return STATUS_NOT_IMPLEMENTED;
    };

    let mut imp_h: u64 = 0;
    let mut dup_args = [0u64; 11];
    dup_args[0] = prim_h;
    dup_args[1] = u64::from(TOKEN_ALL_ACCESS);
    dup_args[2] = (&oa as *const ObjectAttributes) as u64;
    dup_args[3] = 0;
    dup_args[4] = u64::from(TOKEN_IMPERSONATION);
    dup_args[5] = (&mut imp_h as *mut u64) as u64;
    let st = kernel_service_call(dup_id, &dup_args);
    let _ = kernel_close_handle(prim_h);
    if st < 0 {
        return st;
    }

    let mut set_args = [0u64; 11];
    set_args[0] = CURRENT_THREAD;
    set_args[1] = u64::from(THREAD_IMPERSONATION_TOKEN);
    set_args[2] = (&imp_h as *const u64) as u64;
    set_args[3] = 8;
    let st2 = kernel_service_call(set_id, &set_args);
    let _ = kernel_close_handle(imp_h);
    st2
}

fn call_with_stack_args(name: &str, args: &[u64; 11], total: usize) -> i32 {
    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let mut full = [0u64; 17];
    full[..11].copy_from_slice(args);
    let n = total.min(17);
    for (i, slot) in full.iter_mut().enumerate().take(n).skip(11) {
        *slot = crate::nt_syscall_stack_arg(i);
    }
    kernel_service_call_slice(id, &full[..n])
}

/// Dispatches a routed security / token system call to `glassbone.ko`.
pub fn call(name: &str, args: &[u64; 11]) -> i32 {
    match name {
        "NtOpenProcessToken" | "NtOpenProcessTokenEx" => {
            if let Some(pid) = resolve_gbexec_process_pid(args[0]) {
                let desired = args[1] as u32;
                let (inherit, out_ptr) = if name == "NtOpenProcessTokenEx" {
                    ((args[2] as u32 & OBJ_INHERIT) != 0, args[3] as *mut u64)
                } else {
                    (false, args[2] as *mut u64)
                };
                if out_ptr.is_null() {
                    return STATUS_ACCESS_VIOLATION;
                }
                return match kernel_open_process_token(pid, desired, inherit) {
                    Ok(h) => {
                        unsafe { *out_ptr = h };
                        STATUS_SUCCESS
                    }
                    Err(st) => st,
                };
            }
        }
        "NtOpenThreadToken" | "NtOpenThreadTokenEx" => {
            if args[0] != CURRENT_THREAD && is_current_thread_handle(args[0]) {
                let mut adj = *args;
                adj[0] = CURRENT_THREAD;
                let Some(id) = kernel_service(name) else {
                    return STATUS_NOT_IMPLEMENTED;
                };
                return kernel_service_call(id, &adj);
            }
        }
        "NtSetInformationThread" => {
            if args[0] != CURRENT_THREAD && is_current_thread_handle(args[0]) {
                let mut adj = *args;
                adj[0] = CURRENT_THREAD;
                let Some(id) = kernel_service(name) else {
                    return STATUS_NOT_IMPLEMENTED;
                };
                return kernel_service_call(id, &adj);
            }
        }
        "NtImpersonateThread" => {
            let mut adj = *args;
            if adj[0] != CURRENT_THREAD && is_current_thread_handle(adj[0]) {
                adj[0] = CURRENT_THREAD;
            }
            if adj[1] != CURRENT_THREAD && is_current_thread_handle(adj[1]) {
                adj[1] = CURRENT_THREAD;
            }
            let Some(id) = kernel_service(name) else {
                return STATUS_NOT_IMPLEMENTED;
            };
            return kernel_service_call(id, &adj);
        }
        "NtImpersonateAnonymousToken" => {
            let mut adj = *args;
            if adj[0] != CURRENT_THREAD && is_current_thread_handle(adj[0]) {
                adj[0] = CURRENT_THREAD;
            }
            let Some(id) = kernel_service(name) else {
                return STATUS_NOT_IMPLEMENTED;
            };
            return kernel_service_call(id, &adj);
        }
        "NtSetInformationProcess" => {
            if let Some(pid) = resolve_gbexec_process_pid(args[0]) {
                let info = args[2] as *const u64;
                let len = args[3] as u32;
                if info.is_null() || len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let tok_h = unsafe { ptr::read_unaligned(info) };
                return kernel_set_process_token(pid, tok_h);
            }
        }
        "NtCreateToken" => return call_with_stack_args(name, args, 13),
        "NtCreateTokenEx" => return call_with_stack_args(name, args, 17),
        "NtAccessCheckByTypeAndAuditAlarm" | "NtAccessCheckByTypeResultListAndAuditAlarm" => {
            return call_with_stack_args(name, args, 16);
        }
        "NtAccessCheckByTypeResultListAndAuditAlarmByHandle" => {
            return call_with_stack_args(name, args, 17);
        }
        "NtAlpcImpersonateClientOfPort" | "NtAlpcImpersonateClientContainerOfPort" => {
            if super::kernel_alpc::is_available() && super::kernel_sync::is_kernel_handle(args[0]) {
                let Some(id) = kernel_service(name) else {
                    return STATUS_NOT_IMPLEMENTED;
                };
                return kernel_service_call(id, args);
            }
            return impersonate_alpc_client(args);
        }
        _ => {}
    }

    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    kernel_service_call(id, args)
}
