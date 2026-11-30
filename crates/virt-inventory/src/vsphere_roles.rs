use crate::error::{FetchError, VsphereReadOnlyError};
use crate::fetch::{call_body, remaining, Call, STATUS_OK};
use crate::limits::{MAX_ROLE_GRANTS, MAX_ROLE_PRIVILEGES, MAX_VSPHERE_ROLES};
use crate::readonly::MAX_REPORTED;
use crate::vsphere_check::vi_url;
use crate::vsphere_entities::{collect_entities, create_view, unreadable, Entities, Query};
use crate::vsphere_fetch::SESSION_HEADER;
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::collections::BTreeMap;
use ureq::http::Method;


pub const ALLOWED_PRIVILEGES: [&str; 3] = ["System.Anonymous", "System.View", "System.Read"];


pub const REQUIRED_PRIVILEGES: [&str; 2] = ["System.View", "System.Read"];


pub const MAX_PRIVILEGE_NAME_BYTES: usize = 128;


pub const PRIVILEGE_PUNCTUATION: &str = "._";


/// One role of `AuthorizationManager.roleList`; the other members are ignored.
#[derive(Debug, Deserialize)]
pub struct Role {
    #[serde(rename = "roleId")]
    pub role_id: i32,
    #[serde(default)]
    pub privilege: Vec<String>,
}


#[derive(Deserialize)]
struct RoleCount {
    #[serde(default)]
    privilege: Vec<IgnoredAny>,
}


pub fn role_error(error: VsphereReadOnlyError) -> FetchError {
    FetchError::VsphereReadOnly(error)
}


fn insert_role(mut known: BTreeMap<i32, Role>, role: Role) -> Result<BTreeMap<i32, Role>, FetchError> {
    match known.insert(role.role_id, role) {
        None => Ok(known),
        Some(_) => Err(role_error(VsphereReadOnlyError::DuplicateRole)),
    }
}


/// Roles, privileges per role and the running total are counted before any role is built; a `roleId` listed twice is refused.
pub fn parse_roles(body: &[u8]) -> Result<BTreeMap<i32, Role>, FetchError> {
    let listed: Vec<IgnoredAny> = serde_json::from_slice(body).map_err(unreadable)?;
    if listed.len() > MAX_VSPHERE_ROLES {
        Err(role_error(VsphereReadOnlyError::TooManyRoles { max: MAX_VSPHERE_ROLES }))
    } else {
        let counted: Vec<RoleCount> = serde_json::from_slice(body).map_err(unreadable)?;
        check_grants(&counted)?;
        let roles: Vec<Role> = serde_json::from_slice(body).map_err(unreadable)?;
        roles.into_iter().try_fold(BTreeMap::new(), insert_role)
    }
}


fn add_privileges(sum: usize, role: &RoleCount) -> Result<usize, FetchError> {
    if role.privilege.len() > MAX_ROLE_PRIVILEGES {
        Err(role_error(VsphereReadOnlyError::TooManyRolePrivileges { max: MAX_ROLE_PRIVILEGES }))
    } else {
        Ok(sum + role.privilege.len())
    }
}


fn check_grants(counted: &[RoleCount]) -> Result<(), FetchError> {
    let total = counted.iter().try_fold(0, add_privileges)?;
    if total > MAX_ROLE_GRANTS {
        Err(role_error(VsphereReadOnlyError::TooManyRoleGrants { max: MAX_ROLE_GRANTS }))
    } else {
        Ok(())
    }
}


/// `GET .../AuthorizationManager/<moId>/roleList`.
pub fn fetch_roles(query: &Query) -> Result<BTreeMap<i32, Role>, FetchError> {
    let url = vi_url(
        &query.settings.api_url,
        "AuthorizationManager",
        &query.refs.authorization_manager,
        "roleList",
    );
    let call = Call {
        method: Method::GET,
        url: &url,
        headers: &[(SESSION_HEADER, &query.session.id)],
        body: &[],
        accepted: &[STATUS_OK],
    };
    let body = call_body(&query.session.agent, &call, query.settings.limits.max_bytes, remaining(query.deadline))?;
    parse_roles(&body)
}


pub fn reportable(privilege: &str) -> bool {
    !privilege.is_empty()
        && privilege.len() <= MAX_PRIVILEGE_NAME_BYTES
        && privilege
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || PRIVILEGE_PUNCTUATION.contains(character))
}


pub fn proven(role: &Role) -> Result<(), VsphereReadOnlyError> {
    if REQUIRED_PRIVILEGES
        .iter()
        .all(|required| role.privilege.iter().any(|held| held == required))
    {
        Ok(())
    } else {
        Err(VsphereReadOnlyError::UnprovenRole)
    }
}


/// The root folder is not in its own view: an answer that leaves it out would hide a grant made on it.
pub fn root_answered(entities: &Entities, root: &str) -> Result<(), FetchError> {
    if entities.seen.contains(root) {
        Ok(())
    } else {
        Err(role_error(VsphereReadOnlyError::RootNotAnswered))
    }
}


/// By privileges only: every role id must resolve, hold nothing beyond the read-only set, and hold `System.View` and `System.Read`.
pub fn judge(entities: &Entities, roles: &BTreeMap<i32, Role>) -> Result<(), VsphereReadOnlyError> {
    if entities.roles.is_empty() {
        Err(VsphereReadOnlyError::NoRights)
    } else {
        let resolved = entities
            .roles
            .iter()
            .map(|(id, entity)| roles.get(id).map(|role| (role, entity)).ok_or(VsphereReadOnlyError::UnknownRole))
            .collect::<Result<Vec<_>, _>>()?;
        let mut writes: BTreeMap<&str, &str> = BTreeMap::new();
        resolved.iter().for_each(|(role, entity)| {
            role.privilege
                .iter()
                .filter(|privilege| !ALLOWED_PRIVILEGES.contains(&privilege.as_str()))
                .for_each(|privilege| {
                    writes.entry(privilege.as_str()).or_insert(entity.as_str());
                });
        });
        match writes.values().next() {
            None => resolved.iter().try_for_each(|(role, _)| proven(role)),
            Some(entity) => {
                let privileges: Vec<String> = writes
                    .keys()
                    .filter(|privilege| reportable(privilege))
                    .take(MAX_REPORTED)
                    .map(|privilege| (*privilege).to_owned())
                    .collect();
                Err(VsphereReadOnlyError::HasWriteRights {
                    omitted: writes.len() - privileges.len(),
                    entity: (*entity).to_owned(),
                    privileges,
                })
            }
        }
    }
}


/// The view over every entity, the effective roles, the role list and the verdict; the view guard drops before the session.
pub fn judge_account(query: &Query) -> Result<(), FetchError> {
    let guard = create_view(query)?;
    let entities = collect_entities(query, &guard)?;
    root_answered(&entities, &query.refs.root_folder)?;
    let roles = fetch_roles(query)?;
    judge(&entities, &roles).map_err(role_error)
}
