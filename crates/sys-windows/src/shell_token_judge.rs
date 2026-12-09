use crate::shell_token_types::{AccountFacts, GroupEntry, ShellTokenError, TokenExpectation, TokenFacts, TokenStage};
use std::collections::HashSet;


pub const SHELL_ACCOUNT: &str = "ostyr-shell";


pub const SID_TYPE_USER: u32 = 1;


pub const ELEVATION_DEFAULT: u32 = 1;


pub const IMPERSONATION_MINIMUM: u32 = 2;


pub const SE_GROUP_ENABLED: u32 = 0x4;


pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;


pub const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;


pub const NONE_GROUP_RID: &str = "513";


pub const PRIVILEGE_SHUTDOWN: u64 = 19;


pub const PRIVILEGE_CHANGE_NOTIFY: u64 = 23;


pub const PRIVILEGE_UNDOCK: u64 = 25;


pub const PRIVILEGE_INCREASE_WORKING_SET: u64 = 33;


pub const PRIVILEGE_TIME_ZONE: u64 = 34;


const REFUSED_RIDS: [u32; 4] = [500, 501, 503, 504];


const LOGON_ID_PREFIX: &str = "S-1-5-5-";


const LABEL_MEDIUM: &str = "S-1-16-8192";


const LABEL_PREFIX: &str = "S-1-16-";


const DOMAIN_GROUP_PREFIX: &str = "S-1-5-21-";


const ALLOWED_GROUPS: [&str; 8] = [
    "S-1-1-0",
    "S-1-5-32-545",
    "S-1-5-2",
    "S-1-5-11",
    "S-1-5-15",
    "S-1-5-113",
    "S-1-5-64-10",
    "S-1-18-2",
];


const RAW_PRIVILEGES: [u64; 5] = [
    PRIVILEGE_SHUTDOWN,
    PRIVILEGE_CHANGE_NOTIFY,
    PRIVILEGE_UNDOCK,
    PRIVILEGE_INCREASE_WORKING_SET,
    PRIVILEGE_TIME_ZONE,
];


const NAMED_GROUPS: [(&str, &str); 11] = [
    ("S-1-5-114", "local account and member of Administrators"),
    ("S-1-5-32-544", "Administrators"),
    ("S-1-5-32-546", "Guests"),
    ("S-1-5-32-551", "Backup Operators"),
    ("S-1-5-32-555", "Remote Desktop Users"),
    ("S-1-5-32-578", "Hyper-V Administrators"),
    ("S-1-18-1", "authentication authority asserted identity"),
    ("S-1-2-0", "local"),
    ("S-1-5-4", "interactive"),
    ("S-1-2-1", "console logon"),
    ("S-1-5-6", "service"),
];


const NAMED_PRIVILEGES: [(u64, &str); 27] = [
    (2, "SeCreateTokenPrivilege"),
    (3, "SeAssignPrimaryTokenPrivilege"),
    (4, "SeLockMemoryPrivilege"),
    (5, "SeIncreaseQuotaPrivilege"),
    (7, "SeTcbPrivilege"),
    (8, "SeSecurityPrivilege"),
    (9, "SeTakeOwnershipPrivilege"),
    (10, "SeLoadDriverPrivilege"),
    (11, "SeSystemProfilePrivilege"),
    (12, "SeSystemtimePrivilege"),
    (13, "SeProfileSingleProcessPrivilege"),
    (14, "SeIncreaseBasePriorityPrivilege"),
    (15, "SeCreatePagefilePrivilege"),
    (16, "SeCreatePermanentPrivilege"),
    (17, "SeBackupPrivilege"),
    (18, "SeRestorePrivilege"),
    (19, "SeShutdownPrivilege"),
    (20, "SeDebugPrivilege"),
    (21, "SeAuditPrivilege"),
    (23, "SeChangeNotifyPrivilege"),
    (25, "SeUndockPrivilege"),
    (28, "SeManageVolumePrivilege"),
    (29, "SeImpersonatePrivilege"),
    (30, "SeCreateGlobalPrivilege"),
    (33, "SeIncreaseWorkingSetPrivilege"),
    (34, "SeTimeZonePrivilege"),
    (35, "SeCreateSymbolicLinkPrivilege"),
];


enum GroupClass {
    Fixed,
    LogonId,
    Label,
    NoneGroup,
}


/// The SID string of the machine's None group (primary group of every local account).
pub fn none_group_sid(domain: &str) -> String {
    format!("{domain}-{NONE_GROUP_RID}")
}


fn is_logon_id(sid: &str) -> bool {
    sid.strip_prefix(LOGON_ID_PREFIX)
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(first, second)| first.parse::<u32>().is_ok() && second.parse::<u32>().is_ok())
}


fn refusal_reason(sid: &str) -> &'static str {
    NAMED_GROUPS
        .iter()
        .find(|(listed, _)| *listed == sid)
        .map(|(_, reason)| *reason)
        .or_else(|| sid.starts_with(LABEL_PREFIX).then_some("mandatory level other than Medium"))
        .or_else(|| {
            sid.starts_with(DOMAIN_GROUP_PREFIX)
                .then_some("group of a domain or machine other than the None group")
        })
        .unwrap_or("not on the allowlist")
}


fn classify(sid: &str, domain: &str) -> Result<GroupClass, ShellTokenError> {
    let refused = || ShellTokenError::ForbiddenGroup {
        sid: sid.to_string(),
        reason: refusal_reason(sid),
    };
    if ALLOWED_GROUPS.contains(&sid) {
        Ok(GroupClass::Fixed)
    } else if is_logon_id(sid) {
        Ok(GroupClass::LogonId)
    } else if sid == LABEL_MEDIUM {
        Ok(GroupClass::Label)
    } else if sid == none_group_sid(domain) {
        Ok(GroupClass::NoneGroup)
    } else {
        Err(refused())
    }
}


fn judge_group(entry: &GroupEntry, expectation: &TokenExpectation) -> Result<GroupClass, ShellTokenError> {
    let class = classify(&entry.sid, &expectation.domain)?;
    let logon_id_unmarked = matches!(class, GroupClass::LogonId) && entry.attributes & SE_GROUP_LOGON_ID != SE_GROUP_LOGON_ID;
    let none_not_denied = matches!(class, GroupClass::NoneGroup)
        && expectation.stage == TokenStage::Final
        && (entry.attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0 || entry.attributes & SE_GROUP_ENABLED != 0);
    (!logon_id_unmarked)
        .then_some(())
        .ok_or_else(|| ShellTokenError::LogonIdAttributes { sid: entry.sid.clone() })?;
    (!none_not_denied)
        .then_some(())
        .ok_or_else(|| ShellTokenError::NoneGroup { sid: entry.sid.clone() })?;
    Ok(class)
}


fn judge_groups(groups: &[GroupEntry], expectation: &TokenExpectation) -> Result<(), ShellTokenError> {
    let mut seen = HashSet::new();
    let duplicate = groups.iter().find(|entry| !seen.insert(entry.sid.as_str()));
    duplicate.map_or(Ok(()), |entry| Err(ShellTokenError::DuplicateGroup { sid: entry.sid.clone() }))?;
    let classes = groups
        .iter()
        .map(|entry| judge_group(entry, expectation))
        .collect::<Result<Vec<_>, _>>()?;
    let logon_ids = classes.iter().filter(|class| matches!(class, GroupClass::LogonId)).count();
    let labels = classes.iter().filter(|class| matches!(class, GroupClass::Label)).count();
    (logon_ids == 1)
        .then_some(())
        .ok_or(ShellTokenError::LogonIdGroups { count: logon_ids })?;
    (labels == 1).then_some(()).ok_or(ShellTokenError::LabelGroups { count: labels })?;
    Ok(())
}


/// The name of a privilege LUID, or its number when it has no listed name.
pub fn privilege_name(luid: u64) -> String {
    NAMED_PRIVILEGES
        .iter()
        .find(|(listed, _)| *listed == luid)
        .map_or_else(|| format!("LUID {luid}"), |(_, name)| (*name).to_string())
}


fn judge_privileges(privileges: &[u64], stage: TokenStage) -> Result<(), ShellTokenError> {
    let allowed: &[u64] = match stage {
        TokenStage::Raw => &RAW_PRIVILEGES,
        TokenStage::Final => &[PRIVILEGE_CHANGE_NOTIFY],
    };
    privileges
        .iter()
        .find(|luid| !allowed.contains(luid))
        .map_or(Ok(()), |luid| Err(ShellTokenError::ForbiddenPrivilege { name: privilege_name(*luid) }))?;
    (stage == TokenStage::Raw || privileges.contains(&PRIVILEGE_CHANGE_NOTIFY))
        .then_some(())
        .ok_or(ShellTokenError::MissingChangeNotify)
}


fn judge_type(facts: &TokenFacts, stage: TokenStage) -> Result<(), ShellTokenError> {
    let identification = stage == TokenStage::Raw && facts.impersonation_level.is_some_and(|level| level < IMPERSONATION_MINIMUM);
    let not_primary = stage == TokenStage::Final && facts.impersonation_level.is_some();
    (!identification).then_some(()).ok_or(ShellTokenError::Identification)?;
    (!not_primary).then_some(()).ok_or(ShellTokenError::NotPrimary)
}


fn judge_user(facts: &TokenFacts, expectation: &TokenExpectation) -> Result<(), ShellTokenError> {
    (facts.user == expectation.user)
        .then_some(())
        .ok_or_else(|| ShellTokenError::WrongUser { found: facts.user.clone() })
}


fn judge_identity(facts: &TokenFacts, expectation: &TokenExpectation) -> Result<(), ShellTokenError> {
    (facts.owner == expectation.user)
        .then_some(())
        .ok_or_else(|| ShellTokenError::WrongOwner { found: facts.owner.clone() })?;
    (facts.elevation_type == ELEVATION_DEFAULT && !facts.elevated)
        .then_some(())
        .ok_or(ShellTokenError::Elevated {
            elevation_type: facts.elevation_type,
            elevated: facts.elevated,
        })?;
    (facts.session_id == 0)
        .then_some(())
        .ok_or(ShellTokenError::WrongSession { session: facts.session_id })
}


fn judge_restrictions(facts: &TokenFacts) -> Result<(), ShellTokenError> {
    (facts.restricted_sids == 0).then_some(()).ok_or(ShellTokenError::RestrictedSids {
        count: facts.restricted_sids,
    })?;
    (!facts.app_container).then_some(()).ok_or(ShellTokenError::AppContainer)?;
    (facts.capabilities == 0)
        .then_some(())
        .ok_or(ShellTokenError::Capabilities { count: facts.capabilities })?;
    (!facts.ui_access).then_some(()).ok_or(ShellTokenError::UiAccess)?;
    (facts.device_groups == 0)
        .then_some(())
        .ok_or(ShellTokenError::DeviceGroups { count: facts.device_groups })
}


/// Judges one token's facts: user, owner, elevation, session, restrictions, every group against the allowlist, privileges.
pub fn judge_token(facts: &TokenFacts, expectation: &TokenExpectation) -> Result<(), ShellTokenError> {
    judge_type(facts, expectation.stage)?;
    judge_user(facts, expectation)?;
    judge_restrictions(facts)?;
    judge_groups(&facts.groups, expectation)?;
    judge_privileges(&facts.privileges, expectation.stage)?;
    judge_identity(facts, expectation)
}


/// Judges the looked-up account before any logon: a user of the machine's own account domain, not a built-in account, not on a domain controller.
pub fn judge_account(facts: &AccountFacts) -> Result<(), ShellTokenError> {
    let refused = |reason| ShellTokenError::Account { reason };
    (!facts.domain_controller)
        .then_some(())
        .ok_or_else(|| refused("this machine is a domain controller"))?;
    (facts.name_use == SID_TYPE_USER)
        .then_some(())
        .ok_or_else(|| refused("the name is not a user"))?;
    let rid = facts
        .sid
        .strip_prefix(facts.domain.as_str())
        .and_then(|rest| rest.strip_prefix('-'))
        .and_then(|rest| rest.parse::<u32>().ok())
        .ok_or_else(|| refused("the SID is not directly under the machine's account domain"))?;
    (!REFUSED_RIDS.contains(&rid)).then_some(()).ok_or_else(|| refused("a built-in account"))
}


fn logon_id_of(facts: &TokenFacts) -> Result<&str, ShellTokenError> {
    let ids = facts
        .groups
        .iter()
        .filter(|entry| entry.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
        .collect::<Vec<_>>();
    match ids.as_slice() {
        [only] => Ok(only.sid.as_str()),
        other => Err(ShellTokenError::LogonIdGroups { count: other.len() }),
    }
}


/// Compares the token of the started shell process with the judged token: same user SID and same logon id SID, else a named refusal.
pub fn check_child_token(judged: &TokenFacts, child: &TokenFacts) -> Result<(), ShellTokenError> {
    (child.user == judged.user)
        .then_some(())
        .ok_or(ShellTokenError::ChildToken { what: "user" })?;
    (logon_id_of(child)? == logon_id_of(judged)?)
        .then_some(())
        .ok_or(ShellTokenError::ChildToken { what: "logon id" })
}
