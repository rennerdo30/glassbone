//! Windows Notification Facility (WNF) system calls served by `glassbone.ko`
//! (docs/KERNEL.md, stage K6a).
//!
//! All WNF state names, versioned payloads (`ChangeStamp` + optional CAS),
//! subscriptions, and process notification events live in the kernel so
//! updates published by one Windows process (`services.exe`, `lsass.exe`,
//! `svchost.exe`) are immediately visible to every other process.

use super::STATUS_NOT_IMPLEMENTED;
use crate::runtime::{kernel_service, kernel_service_call};

/// Dispatches Stage K6a WNF system calls directly to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    match name {
        "NtCreateWnfStateName"
        | "NtDeleteWnfStateName"
        | "NtQueryWnfStateData"
        | "NtUpdateWnfStateData"
        | "NtDeleteWnfStateData"
        | "NtQueryWnfStateNameInformation"
        | "NtSubscribeWnfStateChange"
        | "NtUnsubscribeWnfStateChange"
        | "NtGetCompleteWnfStateSubscription"
        | "NtSetWnfProcessNotificationEvent" => Some(
            kernel_service(name)
                .map(|id| kernel_service_call(id, args))
                .unwrap_or(STATUS_NOT_IMPLEMENTED),
        ),
        _ => None,
    }
}
