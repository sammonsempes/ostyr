//! The roles Zitadel holds for the user of an open session (AC2S): one bounded read of his grants and the checks of its reply.

use crate::model::ApiState;
use crate::zitadel_login::{send, Call, CallLimits, ZitadelRuntime, BODY_SESSION_BYTES, ID_MAX_DIGITS};
use openidconnect::http::{Method, StatusCode};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use thiserror::Error;


pub const GRANTS_PATH: &str = "/zitadel.authorization.v2.AuthorizationService/ListAuthorizations";


/// The grants of one user in one project a check reads; one more is asked for, so a longer list shows.
pub const MAX_GRANTS: usize = 20;


pub const MAX_ROLE_KEYS: usize = 64;


pub const ROLE_KEY_MAX_BYTES: usize = 128;


pub const STATE_ACTIVE: &str = "STATE_ACTIVE";


pub const STATE_INACTIVE: &str = "STATE_INACTIVE";


/// Why the roles are not known although the session is good: fixed text, no reply byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RolesFault {
    #[error("roles unreadable")]
    Unreadable,
    #[error("right missing")]
    RightMissing,
    #[error("login client refused")]
    ClientRefused,
}


/// One counter per class, so the first fault of each class is always warned.
#[derive(Debug, Default)]
pub struct RolesFaultCounts {
    pub unreadable: AtomicU64,
    pub right_missing: AtomicU64,
    pub client_refused: AtomicU64,
}


/// Whose grants are read, and in which project and organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantScope<'a> {
    pub user: &'a str,
    pub project: &'a str,
    pub organisation: &'a str,
}


#[derive(Deserialize)]
pub struct GrantsReply<'a> {
    #[serde(borrow)]
    pub pagination: &'a RawValue,
    #[serde(borrow, default)]
    pub authorizations: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantsPage {
    #[serde(default)]
    pub total_result: Option<String>,
}


#[derive(Deserialize)]
pub struct Named {
    pub id: String,
}


#[derive(Deserialize)]
pub struct Grant<'a> {
    pub user: Named,
    pub project: Named,
    pub organization: Named,
    pub state: String,
    #[serde(borrow, default)]
    pub roles: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
pub struct RoleKey {
    pub key: String,
}


/// Drops the parser's text, which can repeat bytes of the reply.
pub fn unreadable(_error: serde_json::Error) -> RolesFault {
    RolesFault::Unreadable
}


/// The text of a JSON object and nothing else: serde also reads a structure from an array.
pub fn object_text(text: &str) -> Result<&str, RolesFault> {
    text.trim_start().starts_with('{').then_some(text).ok_or(RolesFault::Unreadable)
}


/// The total of a page: a string of digits, absent when zero.
pub fn total_of(page: &GrantsPage) -> Result<usize, RolesFault> {
    match page.total_result.as_deref() {
        None => Ok(0),
        Some(text) if text.bytes().all(|byte| byte.is_ascii_digit()) => text.parse().map_err(|_| RolesFault::Unreadable),
        Some(_) => Err(RolesFault::Unreadable),
    }
}


pub fn role_key(item: &RawValue) -> Result<String, RolesFault> {
    let role: RoleKey = serde_json::from_str(object_text(item.get())?).map_err(unreadable)?;
    (role.key.len() <= ROLE_KEY_MAX_BYTES).then_some(role.key).ok_or(RolesFault::Unreadable)
}


/// The role keys one grant gives now; a grant of another user, project or organisation makes the reply unreadable.
pub fn keys_of(item: &RawValue, scope: GrantScope) -> Result<BTreeSet<String>, RolesFault> {
    let grant: Grant = serde_json::from_str(object_text(item.get())?).map_err(unreadable)?;
    let listed = grant.roles;
    let named = GrantScope {
        user: &grant.user.id,
        project: &grant.project.id,
        organisation: &grant.organization.id,
    };
    match grant.state.as_str() {
        _ if named != scope || listed.len() > MAX_ROLE_KEYS => Err(RolesFault::Unreadable),
        STATE_ACTIVE => listed.into_iter().map(role_key).collect(),
        STATE_INACTIVE => Ok(BTreeSet::new()),
        _ => Err(RolesFault::Unreadable),
    }
}


/// Every role key of a complete reply; a total with no list is how Zitadel answers a client that may not read the grants.
pub fn granted_keys(body: &[u8], scope: GrantScope) -> Result<BTreeSet<String>, RolesFault> {
    let text = std::str::from_utf8(body).map_err(|_| RolesFault::Unreadable)?;
    let reply: GrantsReply = serde_json::from_str(object_text(text)?).map_err(unreadable)?;
    let page: GrantsPage = serde_json::from_str(object_text(reply.pagination.get())?).map_err(unreadable)?;
    let total = total_of(&page)?;
    let listed = reply.authorizations;
    if listed.is_empty() && total > 0 {
        Err(RolesFault::RightMissing)
    } else if listed.len() > MAX_GRANTS || total != listed.len() {
        Err(RolesFault::Unreadable)
    } else {
        let keys: Vec<BTreeSet<String>> = listed.into_iter().map(|item| keys_of(item, scope)).collect::<Result<_, _>>()?;
        Ok(keys.into_iter().flatten().collect())
    }
}


/// The one read of the grants, under what is left of the check's deadline; with nothing left it is not sent.
pub fn read_roles(runtime: &ZitadelRuntime, (token, scope): (&SecretString, GrantScope), left: Duration) -> Result<BTreeSet<String>, RolesFault> {
    let filters = json!([
        {"inUserIds": {"ids": [scope.user]}},
        {"projectId": {"id": scope.project}},
        {"organizationId": {"id": scope.organisation}},
    ]);
    let call = Call {
        method: Method::POST,
        url: format!("{}{GRANTS_PATH}", runtime.origin),
        token: Some(token),
        body: json!({"filters": filters, "pagination": {"limit": MAX_GRANTS + 1}})
            .to_string()
            .into_bytes(),
    };
    let limits = CallLimits {
        max_bytes: BODY_SESSION_BYTES,
        deadline: left,
    };
    let reply = (!left.is_zero())
        .then(|| send(runtime, limits, call))
        .and_then(Result::ok)
        .ok_or(RolesFault::Unreadable)?;
    match reply.status() {
        StatusCode::OK => granted_keys(reply.body(), scope),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(RolesFault::ClientRefused),
        _ => Err(RolesFault::Unreadable),
    }
}


/// Counts an unread set of roles in its class and warns when the count is a power of two.
pub fn note_unread(app: &ApiState, fault: RolesFault) -> u64 {
    let counts = &app.idp_roles_unread;
    let counter = match fault {
        RolesFault::Unreadable => &counts.unreadable,
        RolesFault::RightMissing => &counts.right_missing,
        RolesFault::ClientRefused => &counts.client_refused,
    };
    let count = crate::middleware::count_refusal(counter);
    if count.is_power_of_two() {
        let class = fault.to_string();
        tracing::dispatcher::with_default(&app.dispatch, || {
            tracing::warn!(count, class, "identity provider roles not read, request refused");
        });
    }
    count
}


/// The project whose grants are read is digits and one the ID token already names as an audience.
pub fn valid_project(project: &str, audiences: &[String]) -> bool {
    crate::zitadel_login::is_digits(project, ID_MAX_DIGITS) && audiences.iter().any(|audience| audience == project)
}
