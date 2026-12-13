//! Windows Notification Facility (WNF) system calls served by `glassbone.ko`
//! (docs/KERNEL.md, stage K6a).
//!
//! All WNF state names, versioned payloads (`ChangeStamp` + optional CAS),
//! subscriptions, and process notification events live in the kernel so
//! updates published by one Windows process (`services.exe`, `lsass.exe`,
//! `svchost.exe`) are immediately visible to every other process.

use super::{STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, kernel_sync};
use crate::runtime::{kernel_service, kernel_service_call};

/// Whether the running kernel exposes the K6a WNF system services.
pub fn is_available() -> bool {
    kernel_service("NtQueryWnfStateData").is_some()
}

/// Dispatches Stage K6a WNF system calls directly to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtCreateWnfStateName"
        | "NtDeleteWnfStateName"
        | "NtQueryWnfStateData"
        | "NtUpdateWnfStateData"
        | "NtDeleteWnfStateData"
        | "NtQueryWnfStateNameInformation"
        | "NtSubscribeWnfStateChange"
        | "NtUnsubscribeWnfStateChange"
        | "NtGetCompleteWnfStateSubscription" => {
            let id = kernel_service(name)?;
            Some(kernel_service_call(id, args))
        }
        "NtSetWnfProcessNotificationEvent" => {
            if args[0] != 0 && !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_SUCCESS);
            }
            let id = kernel_service(name)?;
            let st = kernel_service_call(id, args);
            if st == STATUS_NOT_IMPLEMENTED {
                None
            } else {
                Some(st)
            }
        }
        _ => None,
    }
}
