//! Access tokens, thread impersonation, privilege checks, and DACL access checks
//! served by `glassbone.ko` (docs/KERNEL.md, stage K4).

use super::token::TokenData;
use super::{NtObject, STATUS_NOT_IMPLEMENTED, with_nt};
use crate::runtime::{kernel_service, kernel_service_call, kernel_service_call_slice};

const CURRENT_THREAD: u64 = u64::MAX - 1;
const THREAD_IMPERSONATION_TOKEN: u32 = 5;
const PROCESS_ACCESS_TOKEN: u32 = 9;

/// Whether the running kernel exposes the K4 security & token system services.
pub fn is_available() -> bool {
    kernel_service("NtOpenProcessToken").is_some()
}

/// Native children have already adopted a kernel-captured primary token.
/// An explicit standalone system launch needs authority in the host kernel.
pub fn init() -> Result<(), i32> {
    if !is_available() {
        return Err(STATUS_NOT_IMPLEMENTED);
    }
    if crate::is_created_child() {
        return Ok(());
    }
    if std::env::var_os("GLASSBONE_TOKEN_SPEC").is_some() {
        return Err(super::STATUS_INVALID_PARAMETER);
    }
    let initial = std::env::var("GLASSBONE_BOOT_PROCESS").as_deref() == Ok("1");
    if std::env::var("GLASSBONE_TOKEN").is_ok_and(|v| v.eq_ignore_ascii_case("system")) {
        let mut op = glassbone_uapi::GbHandleOp {
            op: glassbone_uapi::GB_HANDLE_OP_SYSTEM_PROCESS,
            kind: crate::process_session_id(),
            options: u32::from(initial),
            ..Default::default()
        };
        super::creation::handle_op(&mut op)?;
        super::creation::set_own_protection(&op);
        return Ok(());
    }
    if initial {
        return Err(super::STATUS_INVALID_PARAMETER);
    }
    Ok(())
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
        | "NtAllocateLocallyUniqueId"
        | "NtSetUuidSeed" => true,
        "NtQuerySecurityObject" | "NtSetSecurityObject" => true,
        "NtSetInformationThread" => (args[1] as u32) == THREAD_IMPERSONATION_TOKEN,
        "NtSetInformationProcess" => (args[1] as u32) == PROCESS_ACCESS_TOKEN,
        _ => false,
    }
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

pub(super) fn call_with_stack_args(name: &str, args: &[u64; 11], total: usize) -> i32 {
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
        "NtCreateToken" => return call_with_stack_args(name, args, 13),
        "NtCreateTokenEx" => return call_with_stack_args(name, args, 17),
        "NtAccessCheckByTypeAndAuditAlarm" | "NtAccessCheckByTypeResultListAndAuditAlarm" => {
            return call_with_stack_args(name, args, 16);
        }
        "NtAccessCheckByTypeResultListAndAuditAlarmByHandle" => {
            return call_with_stack_args(name, args, 17);
        }
        _ => {}
    }

    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let st = kernel_service_call(id, args);
    if crate::runtime::TRACE_SYSCALLS.load(std::sync::atomic::Ordering::Relaxed) != 0 {
        match name {
            "NtAccessCheck" if st == 0 && args[7] != 0 => {
                let ast = unsafe { *(args[7] as *const u32) };
                if ast != 0 {
                    let g = if args[6] != 0 {
                        unsafe { *(args[6] as *const u32) }
                    } else {
                        0
                    };
                    eprintln!(
                        "[gbexec-ac] NtAccessCheck(tok={:#x}, desired={:#x}) -> access_st={ast:#x} granted={g:#x}",
                        args[1], args[2]
                    );
                }
            }
            "NtAccessCheckAndAuditAlarm" if st == 0 && args[9] != 0 => {
                let ast = unsafe { *(args[9] as *const u32) };
                if ast != 0 {
                    let g = if args[8] != 0 {
                        unsafe { *(args[8] as *const u32) }
                    } else {
                        0
                    };
                    eprintln!(
                        "[gbexec-ac] NtAccessCheckAndAuditAlarm(desired={:#x}) -> access_st={ast:#x} granted={g:#x}",
                        args[5]
                    );
                }
            }
            "NtQueryInformationToken" if st == 0 && args[1] == 12 && args[2] != 0 => {
                let sid = unsafe { *(args[2] as *const u32) };
                eprintln!("[gbexec-tok] TokenSessionId(h={:#x}) -> {sid}", args[0]);
            }
            _ => {}
        }
    }
    st
}
