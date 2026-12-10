//! In-process Local Security Authority RPC responder (`lsarpc`, MS-LSAD / MS-LSAT).
//!
//! Windows clients reach LSA through LRPC on `\RPC Control\lsarpc_endpoint`; advapi32's
//! account lookups (LookupAccountSid/Name, LsaOpenPolicy) and combase use it. Glassbone has
//! no lsass, so the built-in RPC port answers the lsarpc interface here. Replies are NDR20
//! stubs; unimplemented operations get a "procedure number out of range" fault so callers
//! fail fast instead of hanging.

use std::io::Write;
use std::sync::atomic::{AtomicU32, Ordering};

/// lsarpc interface: 12345778-1234-abcd-ef00-0123456789ab (little-endian GUID bytes).
pub(super) const LSARPC_UUID: [u8; 16] = [
    0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
];

/// RPC_S_PROCNUM_OUT_OF_RANGE
pub(super) const RPC_S_PROCNUM_OUT_OF_RANGE: u32 = 1745;

const STATUS_SUCCESS: u32 = 0;
/// sizeof(LSAPR_HANDLE) on the wire: context handle attributes + UUID.
const CONTEXT_HANDLE_LEN: usize = 20;

// MS-LSAD / MS-LSAT opnums
const LSAR_CLOSE: u32 = 0;
const LSAR_OPEN_POLICY: u32 = 6;
const LSAR_OPEN_POLICY2: u32 = 44;

fn trace_on() -> bool {
    std::env::var_os("GLASSBONE_TRACE_ALPC").is_some()
        || std::env::var_os("GLASSBONE_TRACE_LSA").is_some()
}

/// A fresh, non-null policy context handle.
fn new_policy_handle() -> [u8; CONTEXT_HANDLE_LEN] {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    const POLICY_HANDLE_TAG: u32 = 0x4c53_4131; // "LSA1"
    let mut h = [0u8; CONTEXT_HANDLE_LEN];
    h[4..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    h[8..12].copy_from_slice(&POLICY_HANDLE_TAG.to_le_bytes());
    h
}

/// Handle one lsarpc request. Returns the NDR reply stub, or None for an RPC fault.
pub(super) fn dispatch(opnum: u32, stub: &[u8]) -> Option<Vec<u8>> {
    let reply = match opnum {
        LSAR_OPEN_POLICY | LSAR_OPEN_POLICY2 => {
            // [out] LSAPR_HANDLE *PolicyHandle; return NTSTATUS
            let mut out = new_policy_handle().to_vec();
            out.extend_from_slice(&STATUS_SUCCESS.to_le_bytes());
            Some(out)
        }
        LSAR_CLOSE => {
            // [in, out] LSAPR_HANDLE *ObjectHandle -> zeroed; return NTSTATUS
            let mut out = vec![0u8; CONTEXT_HANDLE_LEN];
            out.extend_from_slice(&STATUS_SUCCESS.to_le_bytes());
            Some(out)
        }
        _ => None,
    };
    if trace_on() {
        let preview: String = stub.iter().take(48).map(|b| format!("{b:02x}")).collect();
        let _ = writeln!(
            std::io::stderr(),
            "[gbexec-lsa] opnum={opnum} stub_len={} {} [{preview}]",
            stub.len(),
            if reply.is_some() {
                "ok"
            } else {
                "FAULT(unimplemented)"
            }
        );
    }
    reply
}
