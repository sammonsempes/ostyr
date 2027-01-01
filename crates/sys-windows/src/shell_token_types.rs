use crate::types::DirAclError;
use thiserror::Error;


/// One entry of a token's group list: SID string and raw attribute bits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupEntry {
    pub sid: String,
    pub attributes: u32,
}


/// Everything the judge reads from one token handle, each field read once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenFacts {
    pub user: String,
    pub owner: String,
    pub groups: Vec<GroupEntry>,
    pub restricted_sids: usize,
    pub privileges: Vec<u64>,
    pub elevation_type: u32,
    pub elevated: bool,
    pub session_id: u32,
    pub app_container: bool,
    pub capabilities: usize,
    pub ui_access: bool,
    pub device_groups: usize,
    pub impersonation_level: Option<u32>,
}


/// Which token is judged: the one `LsaLogonUser` returned, or the restricted primary token handed to the spawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenStage {
    Raw,
    Final,
}


/// What the judge compares a token with: the looked-up account SID and the account-domain SID of the machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenExpectation {
    pub user: String,
    pub domain: String,
    pub stage: TokenStage,
}


/// What `LookupAccountNameW` and the machine said about the account, judged before any logon.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountFacts {
    pub sid: String,
    pub domain: String,
    pub name_use: u32,
    pub domain_controller: bool,
}


#[derive(Debug, Error)]
pub enum ShellTokenError {
    #[error("the shell account is refused: {reason}")]
    Account { reason: &'static str },
    #[error("the shell account may not log on over the network (1385): grant SeNetworkLogonRight")]
    LogonNotGranted,
    #[error("the shell account is disabled")]
    AccountDisabled,
    #[error("the logon returned an Identification-level token")]
    Identification,
    #[error("the final token is not a primary token")]
    NotPrimary,
    #[error("the token user is {found}, not the shell account")]
    WrongUser { found: String },
    #[error("the token is elevated or filtered (type {elevation_type}, elevated {elevated})")]
    Elevated { elevation_type: u32, elevated: bool },
    #[error("the token belongs to session {session}, not session 0")]
    WrongSession { session: u32 },
    #[error("the token owner is {found}, not the shell account")]
    WrongOwner { found: String },
    #[error("the token holds {count} restricting SIDs")]
    RestrictedSids { count: usize },
    #[error("the token is an AppContainer token")]
    AppContainer,
    #[error("the token holds {count} capabilities")]
    Capabilities { count: usize },
    #[error("the token grants UI access")]
    UiAccess,
    #[error("the token holds {count} device groups")]
    DeviceGroups { count: usize },
    #[error("the token holds group {sid}: {reason}")]
    ForbiddenGroup { sid: String, reason: &'static str },
    #[error("the token lists group {sid} twice")]
    DuplicateGroup { sid: String },
    #[error("the token holds {count} logon id groups, not one")]
    LogonIdGroups { count: usize },
    #[error("the logon id group {sid} is not marked as a logon id")]
    LogonIdAttributes { sid: String },
    #[error("the token holds {count} mandatory labels, not one")]
    LabelGroups { count: usize },
    #[error("the group {sid} is not deny-only in the final token")]
    NoneGroup { sid: String },
    #[error("the token holds the privilege {name}")]
    ForbiddenPrivilege { name: String },
    #[error("the final token lost SeChangeNotify")]
    MissingChangeNotify,
    #[error("the shell process token differs from the judged token: {what}")]
    ChildToken { what: &'static str },
    #[error("the computer name does not fit the account lookup")]
    NameTooLong,
    #[error("token data is malformed: {0}")]
    Malformed(&'static str),
    #[error("invalid SID in the token")]
    Sid(#[from] DirAclError),
    #[error("{operation} failed with code {code:#010x}")]
    Windows { operation: &'static str, code: u32 },
}
