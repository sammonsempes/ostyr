use crate::error::{FetchError, VsphereReadOnlyError};
use crate::fetch::{read_body, read_secret_body, remaining, send, Call, STATUS_OK};
use crate::limits::{MAX_LOGIN_BODY_BYTES, MAX_MOID_BYTES, MAX_SERVICE_CONTENT_BYTES};
use crate::vsphere_entities::Query;
use crate::vsphere_fetch::{check_printable, check_session_id, DropDeadlines, VsphereSettings, SESSION_HEADER, STATUS_NO_CONTENT};
use crate::vsphere_roles::judge_account;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::{Duration, Instant};
use tracing::warn;
use ureq::http::{Method, Response};
use ureq::{Agent, Body};
use zeroize::Zeroizing;


pub const VI_JSON_RELEASE: &str = "8.0.1.0";


pub const STATUS_NOT_FOUND: u16 = 404;


pub const MOID_PUNCTUATION: &str = "._:[]-";


pub const CONTENT_TYPE_HEADER: &str = "Content-Type";


pub const JSON_TYPE: &str = "application/json";


pub const LOGIN_BODY_OVERHEAD: usize = 32;


pub const ESCAPE_FACTOR: usize = 2;


/// One `ManagedObjectReference` of the answer; the other members (`_typeName`) are ignored.
#[derive(Debug, Deserialize)]
pub struct Reference {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}


/// The five members of `ServiceContent` the check reads; every other member is ignored.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceContent {
    pub root_folder: Reference,
    pub property_collector: Reference,
    pub view_manager: Reference,
    pub authorization_manager: Reference,
    pub session_manager: Reference,
}


/// The five object ids, each checked against its type and the moId grammar.
#[derive(Debug, PartialEq, Eq)]
pub struct ServiceRefs {
    pub root_folder: String,
    pub property_collector: String,
    pub view_manager: String,
    pub authorization_manager: String,
    pub session_manager: String,
}


#[derive(Serialize)]
struct LoginBody<'a> {
    #[serde(rename = "userName")]
    user_name: &'a str,
    password: &'a str,
}


/// A live VI session; dropping it sends the logout.
pub struct ViSession {
    pub agent: Agent,
    pub logout_url: String,
    pub id: Zeroizing<String>,
    pub deadlines: DropDeadlines,
}


fn bad_reference() -> FetchError {
    FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference)
}


/// First character `[A-Za-z0-9]`, then `[A-Za-z0-9._:\[\]-]`, 1 to `MAX_MOID_BYTES` in all: no `.`, `..`, `/`, `?`, `#` or space can reach a path.
pub fn check_moid(moid: &str) -> Result<(), FetchError> {
    let mut characters = moid.chars();
    let first_sound = characters.next().is_some_and(|character| character.is_ascii_alphanumeric());
    let rest_sound = characters.all(|character| character.is_ascii_alphanumeric() || MOID_PUNCTUATION.contains(character));
    let short = moid.len() <= MAX_MOID_BYTES;
    if first_sound && rest_sound && short {
        Ok(())
    } else {
        Err(bad_reference())
    }
}


/// `[` and `]` are percent-encoded; nothing else the grammar admits needs it.
pub fn path_segment(moid: &str) -> String {
    moid.replace('[', "%5B").replace(']', "%5D")
}


/// `<api_url>/sdk/vim25/<release>/<type>/<moId>/<method>`; only a checked moId is ever passed in.
pub fn vi_url(api_url: &str, type_name: &str, moid: &str, method: &str) -> String {
    format!(
        "{}/sdk/vim25/{VI_JSON_RELEASE}/{type_name}/{}/{method}",
        api_url.trim_end_matches('/'),
        path_segment(moid)
    )
}


/// The type must be exactly the expected one and the value must pass the moId grammar.
pub fn checked_reference(reference: Reference, expected: &str) -> Result<String, FetchError> {
    check_moid(&reference.value)?;
    if reference.kind == expected {
        Ok(reference.value)
    } else {
        Err(bad_reference())
    }
}


pub fn service_refs(content: ServiceContent) -> Result<ServiceRefs, FetchError> {
    Ok(ServiceRefs {
        root_folder: checked_reference(content.root_folder, "Folder")?,
        property_collector: checked_reference(content.property_collector, "PropertyCollector")?,
        view_manager: checked_reference(content.view_manager, "ViewManager")?,
        authorization_manager: checked_reference(content.authorization_manager, "AuthorizationManager")?,
        session_manager: checked_reference(content.session_manager, "SessionManager")?,
    })
}


/// Unauthenticated `GET .../ServiceInstance/ServiceInstance/content`; a 404 is `PrivilegeSourceUnavailable` and its body is never read.
pub fn fetch_service_refs(agent: &Agent, api_url: &str, remaining_time: Duration) -> Result<ServiceRefs, FetchError> {
    let url = format!(
        "{}/sdk/vim25/{VI_JSON_RELEASE}/ServiceInstance/ServiceInstance/content",
        api_url.trim_end_matches('/')
    );
    let call = Call {
        method: Method::GET,
        url: &url,
        headers: &[],
        body: &[],
        accepted: &[STATUS_OK, STATUS_NOT_FOUND],
    };
    let response = send(agent, &call, remaining_time)?;
    if response.status().as_u16() == STATUS_NOT_FOUND {
        Err(FetchError::PrivilegeSourceUnavailable)
    } else {
        let body = read_body(&mut response.into_body().into_reader(), MAX_SERVICE_CONTENT_BYTES)?;
        let content =
            serde_json::from_slice::<ServiceContent>(&body).map_err(|_| FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableAnswer))?;
        service_refs(content)
    }
}


/// The worst case of the JSON text: every byte of the username and the password escaped to two bytes, plus the fixed frame.
pub fn login_body_capacity(username: &str, password: &[u8]) -> usize {
    (username.len() + password.len()) * ESCAPE_FACTOR + LOGIN_BODY_OVERHEAD
}


/// The Login body, serialised by serde_json into one zeroized buffer that never reallocates.
pub fn login_body(username: &str, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, FetchError> {
    let text = std::str::from_utf8(password).map_err(|_| FetchError::CredentialShape)?;
    check_printable(password)?;
    let mut body = Zeroizing::new(Vec::with_capacity(login_body_capacity(username, password)));
    write_login_body(&mut *body, username, text)?;
    Ok(body)
}


/// The JSON text of the Login body, written by serde_json; the writer is injected so its failure can be tested.
pub fn write_login_body(writer: &mut dyn Write, username: &str, password: &str) -> Result<(), FetchError> {
    let body = LoginBody {
        user_name: username,
        password,
    };
    serde_json::to_writer(writer, &body).map_err(|_| FetchError::Request)
}


/// The single `vmware-api-session-id` header, in the session id grammar; missing, repeated or ill-shaped is `SessionShape`.
pub fn session_id_header(response: &Response<Body>) -> Result<Zeroizing<String>, FetchError> {
    let mut values = response.headers().get_all(SESSION_HEADER).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => check_session_id(value.to_str().map_err(|_| FetchError::SessionShape)?),
        _ => Err(FetchError::SessionShape),
    }
}


/// `POST .../SessionManager/<moId>/Login`; the guard exists as soon as the id is read, so a refused body still logs out.
pub fn vi_login(
    agent: &Agent,
    settings: &VsphereSettings,
    password: &[u8],
    refs: &ServiceRefs,
    remaining_time: Duration,
) -> Result<ViSession, FetchError> {
    let url = vi_url(&settings.api_url, "SessionManager", &refs.session_manager, "Login");
    let body = login_body(&settings.username, password)?;
    let call = Call {
        method: Method::POST,
        url: &url,
        headers: &[(CONTENT_TYPE_HEADER, JSON_TYPE)],
        body: &body,
        accepted: &[STATUS_OK],
    };
    let response = send(agent, &call, remaining_time)?;
    let session = ViSession {
        agent: agent.clone(),
        logout_url: vi_url(&settings.api_url, "SessionManager", &refs.session_manager, "Logout"),
        id: session_id_header(&response)?,
        deadlines: settings.drop_deadlines,
    };
    read_secret_body(&mut response.into_body().into_reader(), MAX_LOGIN_BODY_BYTES)?;
    Ok(session)
}


/// `POST .../SessionManager/<moId>/Logout` under its own short deadline.
pub fn vi_logout(session: &ViSession) -> Result<(), FetchError> {
    let call = Call {
        method: Method::POST,
        url: &session.logout_url,
        headers: &[(SESSION_HEADER, &session.id)],
        body: &[],
        accepted: &[STATUS_OK, STATUS_NO_CONTENT],
    };
    send(&session.agent, &call, session.deadlines.logout).map(|_| ())
}


impl Drop for ViSession {
    fn drop(&mut self) {
        if let Err(error) = vi_logout(self) {
            let text = error.to_string();
            warn!("vsphere check logout failed: {text}");
        }
    }
}


/// ServiceContent, a VI Login, the verdict over every entity and role, then the view and the session end; `Ok` only for a proven read-only account.
pub fn vi_privilege_check(agent: &Agent, settings: &VsphereSettings, password: &[u8], deadline: Instant) -> Result<(), FetchError> {
    let refs = fetch_service_refs(agent, &settings.api_url, remaining(deadline))?;
    let session = vi_login(agent, settings, password, &refs, remaining(deadline))?;
    let query = Query {
        session: &session,
        settings,
        refs: &refs,
        deadline,
    };
    judge_account(&query)
}
