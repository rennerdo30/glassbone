//! Access tokens: who a process or thread acts as.
//!
//! A process gets its primary token from its creator (Windows: inherited, or the token
//! passed to NtCreateUserProcess). gbexec carries it to the child process in
//! `GLASSBONE_TOKEN_SPEC`; `GLASSBONE_TOKEN=system` starts a process as LocalSystem the
//! way Windows starts its system processes; otherwise a process runs as the interactive
//! user. LSA creates further tokens with NtCreateToken[Ex] (service and user logons) and
//! duplicates them into its callers; they travel between processes as a `tok` handle spec.

use core::ptr;
use std::sync::{Arc, OnceLock};

/// S-1-5-21-1000-1000-1000-1001: the interactive user.
pub(super) const DEFAULT_USER_SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, // S-1-5 (SECURITY_NT_AUTHORITY)
    21, 0, 0, 0, // 21 (SECURITY_NT_NON_UNIQUE)
    0xE8, 0x03, 0, 0, // 1000
    0xE8, 0x03, 0, 0, // 1000
    0xE8, 0x03, 0, 0, // 1000
    0xE9, 0x03, 0, 0, // 1001
];
/// S-1-5-18 (LocalSystem).
pub(super) const LOCAL_SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
/// S-1-5-32-544 (BUILTIN\Administrators).
pub(super) const ADMINISTRATORS_SID: [u8; 16] =
    [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
const EVERYONE_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
const AUTHENTICATED_USERS_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
const MANDATORY_LABEL_AUTHORITY: u8 = 16;
pub(super) const SECURITY_MANDATORY_HIGH_RID: u32 = 0x3000;
pub(super) const SECURITY_MANDATORY_SYSTEM_RID: u32 = 0x4000;

const SE_GROUP_MANDATORY: u32 = 0x1;
const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x2;
const SE_GROUP_ENABLED: u32 = 0x4;
const SE_GROUP_OWNER: u32 = 0x8;
pub(super) const SE_GROUP_INTEGRITY: u32 = 0x20;
const SE_GROUP_INTEGRITY_ENABLED: u32 = 0x40;
const GROUP_ON: u32 = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
const LABEL_ON: u32 = SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED;

const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x1;
const SE_PRIVILEGE_ENABLED: u32 = 0x2;
const PRIV_ON: u32 = SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED;
/// LocalSystem's privileges (LUID, attributes) as Windows assigns them.
const LOCAL_SYSTEM_PRIVILEGES: [(u64, u32); 28] = [
    (2, 0),        // SeCreateTokenPrivilege
    (3, 0),        // SeAssignPrimaryTokenPrivilege
    (4, PRIV_ON),  // SeLockMemoryPrivilege
    (5, 0),        // SeIncreaseQuotaPrivilege
    (7, PRIV_ON),  // SeTcbPrivilege
    (8, 0),        // SeSecurityPrivilege
    (9, 0),        // SeTakeOwnershipPrivilege
    (10, 0),       // SeLoadDriverPrivilege
    (11, PRIV_ON), // SeSystemProfilePrivilege
    (12, 0),       // SeSystemtimePrivilege
    (13, PRIV_ON), // SeProfileSingleProcessPrivilege
    (14, PRIV_ON), // SeIncreaseBasePriorityPrivilege
    (15, PRIV_ON), // SeCreatePagefilePrivilege
    (16, PRIV_ON), // SeCreatePermanentPrivilege
    (17, 0),       // SeBackupPrivilege
    (18, 0),       // SeRestorePrivilege
    (19, 0),       // SeShutdownPrivilege
    (20, PRIV_ON), // SeDebugPrivilege
    (21, PRIV_ON), // SeAuditPrivilege
    (22, 0),       // SeSystemEnvironmentPrivilege
    (23, PRIV_ON), // SeChangeNotifyPrivilege
    (25, 0),       // SeUndockPrivilege
    (28, 0),       // SeManageVolumePrivilege
    (29, PRIV_ON), // SeImpersonatePrivilege
    (30, PRIV_ON), // SeCreateGlobalPrivilege
    (33, PRIV_ON), // SeIncreaseWorkingSetPrivilege
    (34, PRIV_ON), // SeTimeZonePrivilege
    (35, PRIV_ON), // SeCreateSymbolicLinkPrivilege
];
/// An elevated administrator's privileges: present, mostly disabled until adjusted.
const ADMIN_PRIVILEGES: [(u64, u32); 24] = [
    (5, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (17, 0),
    (18, 0),
    (19, 0),
    (20, 0),
    (22, 0),
    (23, PRIV_ON), // SeChangeNotifyPrivilege
    (24, 0),
    (25, 0),
    (28, 0),
    (29, PRIV_ON), // SeImpersonatePrivilege
    (30, PRIV_ON), // SeCreateGlobalPrivilege
    (33, 0),
    (34, 0),
    (35, 0),
    (36, 0),
];
/// Logon sessions: LocalSystem's (SYSTEM_LUID) and the interactive user's.
pub(super) const SYSTEM_LOGON_LUID: u64 = 0x3E7;
pub(super) const USER_LOGON_LUID: u64 = 0x0001_0000;
const SYSTEM_SESSION: u32 = 0;
const USER_SESSION: u32 = 1;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct TokenData {
    pub user: Vec<u8>,
    /// (SID, SE_GROUP_* attributes); the mandatory label is the SE_GROUP_INTEGRITY entry.
    pub groups: Vec<(Vec<u8>, u32)>,
    /// (LUID, SE_PRIVILEGE_* attributes).
    pub privileges: Vec<(u64, u32)>,
    pub owner: Vec<u8>,
    pub primary_group: Vec<u8>,
    /// Logon session (TOKEN_STATISTICS.AuthenticationId).
    pub auth_id: u64,
    pub session_id: u32,
}

fn label_sid(rid: u32) -> Vec<u8> {
    let mut s = vec![1, 1, 0, 0, 0, 0, 0, MANDATORY_LABEL_AUTHORITY];
    s.extend_from_slice(&rid.to_le_bytes());
    s
}

impl TokenData {
    pub fn local_system() -> Self {
        Self {
            user: LOCAL_SYSTEM_SID.to_vec(),
            groups: vec![
                (ADMINISTRATORS_SID.to_vec(), GROUP_ON | SE_GROUP_OWNER),
                (EVERYONE_SID.to_vec(), GROUP_ON),
                (AUTHENTICATED_USERS_SID.to_vec(), GROUP_ON),
                (label_sid(SECURITY_MANDATORY_SYSTEM_RID), LABEL_ON),
            ],
            privileges: LOCAL_SYSTEM_PRIVILEGES.to_vec(),
            owner: ADMINISTRATORS_SID.to_vec(),
            primary_group: LOCAL_SYSTEM_SID.to_vec(),
            auth_id: SYSTEM_LOGON_LUID,
            session_id: SYSTEM_SESSION,
        }
    }

    pub fn interactive_user() -> Self {
        Self {
            user: DEFAULT_USER_SID.to_vec(),
            groups: vec![
                (ADMINISTRATORS_SID.to_vec(), GROUP_ON | SE_GROUP_OWNER),
                (EVERYONE_SID.to_vec(), GROUP_ON),
                (AUTHENTICATED_USERS_SID.to_vec(), GROUP_ON),
                (label_sid(SECURITY_MANDATORY_HIGH_RID), LABEL_ON),
            ],
            privileges: ADMIN_PRIVILEGES.to_vec(),
            owner: DEFAULT_USER_SID.to_vec(),
            primary_group: DEFAULT_USER_SID.to_vec(),
            auth_id: USER_LOGON_LUID,
            session_id: USER_SESSION,
        }
    }

    pub fn is_local_system(&self) -> bool {
        self.user == LOCAL_SYSTEM_SID
    }

    /// The mandatory label's RID (TokenIntegrityLevel).
    pub fn integrity_rid(&self) -> u32 {
        self.groups
            .iter()
            .find(|(s, a)| a & SE_GROUP_INTEGRITY != 0 && s.len() == 12)
            .map(|(s, _)| u32::from_le_bytes(s[8..12].try_into().unwrap()))
            .unwrap_or(if self.is_local_system() {
                SECURITY_MANDATORY_SYSTEM_RID
            } else {
                SECURITY_MANDATORY_HIGH_RID
            })
    }

    /// NtAdjustGroupsToken: set each named group's enabled state (mandatory groups stay
    /// on); `reset` returns every group to its enabled-by-default state first.
    pub fn adjust_groups(&mut self, reset: bool, changes: &[(Vec<u8>, u32)]) {
        for (sid, attrs) in &mut self.groups {
            if reset && *attrs & SE_GROUP_INTEGRITY == 0 {
                *attrs = if *attrs & SE_GROUP_ENABLED_BY_DEFAULT != 0 {
                    *attrs | SE_GROUP_ENABLED
                } else {
                    *attrs & !SE_GROUP_ENABLED
                };
            }
            if let Some((_, want)) = changes.iter().find(|(s, _)| s == sid)
                && *attrs & SE_GROUP_MANDATORY == 0
            {
                *attrs = (*attrs & !SE_GROUP_ENABLED) | (want & SE_GROUP_ENABLED);
            }
        }
    }

    /// One-line text form for the environment and cross-process handle specs.
    pub fn to_spec(&self) -> String {
        let list = |items: Vec<String>| {
            if items.is_empty() {
                "-".to_string()
            } else {
                items.join(",")
            }
        };
        format!(
            "{} {:x} {:x} {} {} {} {}",
            hex(&self.user),
            self.auth_id,
            self.session_id,
            hex(&self.owner),
            hex(&self.primary_group),
            list(
                self.groups
                    .iter()
                    .map(|(s, a)| format!("{}:{a:x}", hex(s)))
                    .collect()
            ),
            list(
                self.privileges
                    .iter()
                    .map(|(l, a)| format!("{l:x}:{a:x}"))
                    .collect()
            ),
        )
    }

    pub fn from_spec(spec: &str) -> Option<Self> {
        let f: Vec<&str> = spec.split_whitespace().collect();
        let [user, auth, session, owner, pgroup, groups, privs] = f.as_slice() else {
            return None;
        };
        let pairs = |s: &str| -> Option<Vec<(String, u32)>> {
            if s == "-" {
                return Some(Vec::new());
            }
            s.split(',')
                .map(|e| {
                    let (k, v) = e.split_once(':')?;
                    Some((k.to_string(), u32::from_str_radix(v, 16).ok()?))
                })
                .collect()
        };
        Some(Self {
            user: unhex(user)?,
            auth_id: u64::from_str_radix(auth, 16).ok()?,
            session_id: u32::from_str_radix(session, 16).ok()?,
            owner: unhex(owner)?,
            primary_group: unhex(pgroup)?,
            groups: pairs(groups)?
                .into_iter()
                .map(|(s, a)| Some((unhex(&s)?, a)))
                .collect::<Option<_>>()?,
            privileges: pairs(privs)?
                .into_iter()
                .map(|(l, a)| Some((u64::from_str_radix(&l, 16).ok()?, a)))
                .collect::<Option<_>>()?,
        })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// This process's primary token.
pub(super) fn process_token() -> Arc<TokenData> {
    static TOKEN: OnceLock<Arc<TokenData>> = OnceLock::new();
    Arc::clone(TOKEN.get_or_init(|| {
        let data = std::env::var("GLASSBONE_TOKEN_SPEC")
            .ok()
            .and_then(|s| TokenData::from_spec(&s))
            .unwrap_or_else(|| {
                if std::env::var("GLASSBONE_TOKEN").is_ok_and(|v| v.eq_ignore_ascii_case("system"))
                {
                    TokenData::local_system()
                } else {
                    TokenData::interactive_user()
                }
            });
        Arc::new(data)
    }))
}

/// Length of the SID at `p` (8 + 4 per sub-authority).
unsafe fn sid_at(p: *const u8) -> Option<Vec<u8>> {
    const SID_HEADER_LEN: usize = 8;
    const MAX_SUB_AUTHORITIES: usize = 15;
    if p.is_null() {
        return None;
    }
    let count = usize::from(unsafe { *p.add(1) });
    if unsafe { *p } != 1 || count > MAX_SUB_AUTHORITIES {
        return None;
    }
    let len = SID_HEADER_LEN + 4 * count;
    Some(unsafe { core::slice::from_raw_parts(p, len) }.to_vec())
}

unsafe fn read_u64(p: *const u8) -> u64 {
    unsafe { ptr::read_unaligned(p as *const u64) }
}

unsafe fn read_u32(p: *const u8) -> u32 {
    unsafe { ptr::read_unaligned(p as *const u32) }
}

/// The (SID, attributes) entries of a TOKEN_GROUPS structure.
pub(super) unsafe fn group_changes(groups: *const u8) -> Vec<(Vec<u8>, u32)> {
    const MAX_ENTRIES: usize = 1024;
    const ARRAY_OFF: usize = 8;
    const ENTRY_LEN: usize = 16;
    if groups.is_null() {
        return Vec::new();
    }
    let n = (unsafe { read_u32(groups) } as usize).min(MAX_ENTRIES);
    (0..n)
        .filter_map(|i| {
            let e = unsafe { groups.add(ARRAY_OFF + i * ENTRY_LEN) };
            let sid = unsafe { sid_at(read_u64(e) as *const u8)? };
            Some((sid, unsafe { read_u32(e.add(8)) }))
        })
        .collect()
}

/// NtCreateToken[Ex]: the token built from the caller's TOKEN_USER, TOKEN_GROUPS,
/// TOKEN_PRIVILEGES, TOKEN_OWNER and TOKEN_PRIMARY_GROUP and its logon session LUID.
pub(super) unsafe fn from_create_args(
    auth_id: *const u8,
    user: *const u8,
    groups: *const u8,
    privileges: *const u8,
    owner: *const u8,
    primary_group: *const u8,
) -> Option<TokenData> {
    const MAX_ENTRIES: usize = 1024;
    const SID_AND_ATTRIBUTES_LEN: usize = 16;
    const TOKEN_GROUPS_ARRAY_OFF: usize = 8;
    const LUID_AND_ATTRIBUTES_LEN: usize = 12;
    if user.is_null() || auth_id.is_null() {
        return None;
    }
    let user_sid = unsafe { sid_at(read_u64(user) as *const u8)? };
    let mut group_list = Vec::new();
    if !groups.is_null() {
        let n = (unsafe { read_u32(groups) } as usize).min(MAX_ENTRIES);
        for i in 0..n {
            let e = unsafe { groups.add(TOKEN_GROUPS_ARRAY_OFF + i * SID_AND_ATTRIBUTES_LEN) };
            let sid = unsafe { sid_at(read_u64(e) as *const u8)? };
            group_list.push((sid, unsafe { read_u32(e.add(8)) }));
        }
    }
    let mut priv_list = Vec::new();
    if !privileges.is_null() {
        let n = (unsafe { read_u32(privileges) } as usize).min(MAX_ENTRIES);
        for i in 0..n {
            let e = unsafe { privileges.add(4 + i * LUID_AND_ATTRIBUTES_LEN) };
            priv_list.push((unsafe { read_u64(e) }, unsafe { read_u32(e.add(8)) }));
        }
    }
    let sid_field = |p: *const u8| {
        if p.is_null() {
            None
        } else {
            unsafe { sid_at(read_u64(p) as *const u8) }
        }
    };
    Some(TokenData {
        owner: sid_field(owner).unwrap_or_else(|| user_sid.clone()),
        primary_group: sid_field(primary_group).unwrap_or_else(|| user_sid.clone()),
        user: user_sid,
        groups: group_list,
        privileges: priv_list,
        auth_id: unsafe { read_u64(auth_id) },
        session_id: SYSTEM_SESSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs_round_trip_and_reject_garbage() {
        for t in [TokenData::local_system(), TokenData::interactive_user()] {
            assert_eq!(TokenData::from_spec(&t.to_spec()), Some(t));
        }
        let mut bare = TokenData::interactive_user();
        bare.groups.clear();
        bare.privileges.clear();
        assert_eq!(TokenData::from_spec(&bare.to_spec()), Some(bare));
        assert_eq!(TokenData::from_spec("zz 1 2"), None);
        assert_eq!(
            TokenData::local_system().integrity_rid(),
            SECURITY_MANDATORY_SYSTEM_RID
        );
    }

    #[test]
    fn adjusting_groups_toggles_optional_groups_only() {
        let optional = SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
        let mut t = TokenData::interactive_user();
        t.groups.push((EVERYONE_SID.to_vec(), optional));
        t.adjust_groups(false, &[(EVERYONE_SID.to_vec(), 0)]);
        // The mandatory Everyone entry stays on; the optional one turns off.
        assert_eq!(t.groups[1].1 & SE_GROUP_ENABLED, SE_GROUP_ENABLED);
        assert_eq!(t.groups.last().unwrap().1 & SE_GROUP_ENABLED, 0);
        t.adjust_groups(true, &[]);
        assert_eq!(t.groups.last().unwrap().1, optional);
    }

    #[test]
    fn create_args_build_the_token_lsa_describes() {
        let user_sid = LOCAL_SYSTEM_SID;
        let user = (user_sid.as_ptr() as u64).to_le_bytes();
        let mut groups = [0u8; 8 + 16];
        groups[0..4].copy_from_slice(&1u32.to_le_bytes());
        groups[8..16].copy_from_slice(&(EVERYONE_SID.as_ptr() as u64).to_le_bytes());
        groups[16..20].copy_from_slice(&GROUP_ON.to_le_bytes());
        let mut privs = [0u8; 4 + 12];
        privs[0..4].copy_from_slice(&1u32.to_le_bytes());
        privs[4..12].copy_from_slice(&7u64.to_le_bytes());
        privs[12..16].copy_from_slice(&PRIV_ON.to_le_bytes());
        let auth = 0x1234u64.to_le_bytes();
        let t = unsafe {
            from_create_args(
                auth.as_ptr(),
                user.as_ptr(),
                groups.as_ptr(),
                privs.as_ptr(),
                ptr::null(),
                ptr::null(),
            )
        }
        .unwrap();
        assert!(t.is_local_system());
        assert_eq!(t.groups, vec![(EVERYONE_SID.to_vec(), GROUP_ON)]);
        assert_eq!(t.privileges, vec![(7, PRIV_ON)]);
        assert_eq!(t.auth_id, 0x1234);
        assert_eq!(t.owner, LOCAL_SYSTEM_SID.to_vec());
    }
}
