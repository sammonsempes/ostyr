use crate::error::FetchError;
use crate::fetch::{build_agent_for, call_body, call_secret_body, endpoint_of, remaining, send, Call, STATUS_OK};
use crate::inventory::{build_inventory, Inventory};
use crate::limits::Limits;
use crate::model::{Parsed, Skipped};
use crate::settings::validate_common;
use crate::types::CheckFn;
use crate::vsphere::{parse_hosts, parse_vms};
use crate::vsphere_check::vi_privilege_check;
use crate::vsphere_entities::DESTROY_VIEW_DEADLINE;
use core_config::load::load_file;
use core_pg::password::read_password;
use data_encoding::BASE64;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;
use ureq::http::Method;
use ureq::Agent;
use zeroize::Zeroizing;


pub const SESSION_PATH: &str = "/api/session";


pub const VM_PATH: &str = "/api/vcenter/vm";


pub const HOST_PATH: &str = "/api/vcenter/host";


pub const SESSION_HEADER: &str = "vmware-api-session-id";


pub const AUTH_HEADER: &str = "Authorization";


pub const BASIC_SCHEME: &str = "Basic ";


pub const STATUS_CREATED: u16 = 201;


pub const STATUS_NO_CONTENT: u16 = 204;


pub const MAX_SESSION_BODY_BYTES: u64 = 256;


pub const MAX_SESSION_ID_BYTES: usize = 128;


pub const MAX_USERNAME_BYTES: usize = 128;


pub const USERNAME_PUNCTUATION: &str = "@._-\\";


pub const LOGOUT_SECONDS: u64 = 5;


pub const LOGOUT_DEADLINE: Duration = Duration::from_secs(LOGOUT_SECONDS);


pub const FIRST_PRINTABLE: u8 = 0x20;


pub const LAST_PRINTABLE: u8 = 0x7e;


/// The password is only a path here, read afresh at every run.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VsphereSettings {
    pub api_url: String,
    pub ca_file: PathBuf,
    pub username: String,
    pub password_file: PathBuf,
    pub tenant: String,
    pub cluster: String,
    pub timeout_ms: u64,
    #[serde(default)]
    pub limits: Limits,
    #[serde(skip)]
    pub drop_deadlines: DropDeadlines,
}


/// The deadlines of the requests sent from a `Drop`; not a file setting, production keeps the consts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DropDeadlines {
    pub destroy_view: Duration,
    pub logout: Duration,
}


impl Default for DropDeadlines {
    fn default() -> Self {
        Self {
            destroy_view: DESTROY_VIEW_DEADLINE,
            logout: LOGOUT_DEADLINE,
        }
    }
}


/// A live vCenter session; dropping it sends the logout.
pub struct Session {
    pub agent: Agent,
    pub base: String,
    pub url: String,
    pub id: Zeroizing<String>,
    pub logout_deadline: Duration,
}


/// The username is an ASCII allowlist without `:`, so it cannot split the Basic value.
pub fn check_username(username: &str) -> Result<(), FetchError> {
    let sound = [
        !username.is_empty(),
        username.len() <= MAX_USERNAME_BYTES,
        username
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || USERNAME_PUNCTUATION.contains(character)),
    ];
    if sound.iter().all(|check| *check) {
        Ok(())
    } else {
        Err(FetchError::Username)
    }
}


/// The URL, the scope, the deadline, the byte cap and the username are checked before any file is opened.
pub fn validate_vsphere_settings(settings: &VsphereSettings) -> Result<(), FetchError> {
    validate_common(
        &settings.api_url,
        &settings.tenant,
        &settings.cluster,
        settings.timeout_ms,
        &settings.limits,
    )?;
    check_username(&settings.username)
}


/// Strict YAML through core-config (unknown fields refused), then validated.
pub fn load_vsphere_settings(path: &Path) -> Result<VsphereSettings, FetchError> {
    let settings = load_file::<VsphereSettings>(path)?;
    validate_vsphere_settings(&settings)?;
    Ok(settings)
}


/// `Authorization: Basic base64(username:password)`, encoded into one zeroized buffer sized up front; the password is printable ASCII, so no control byte or line break reaches a header.
pub fn basic_header(username: &str, password: &[u8]) -> Result<Zeroizing<String>, FetchError> {
    check_printable(password)?;
    let mut pair = Zeroizing::new(Vec::with_capacity(username.len() + password.len() + 1));
    pair.extend_from_slice(username.as_bytes());
    pair.push(b':');
    pair.extend_from_slice(password);
    let mut header = Zeroizing::new(String::with_capacity(BASIC_SCHEME.len() + BASE64.encode_len(pair.len())));
    header.push_str(BASIC_SCHEME);
    BASE64.encode_append(&pair, &mut header);
    Ok(header)
}


/// The password is 1 or more printable ASCII bytes, so no control byte or line break reaches a header or needs more than a two byte escape in JSON.
pub fn check_printable(password: &[u8]) -> Result<(), FetchError> {
    let printable = password.iter().all(|byte| (FIRST_PRINTABLE..=LAST_PRINTABLE).contains(byte));
    if printable && !password.is_empty() {
        Ok(())
    } else {
        Err(FetchError::CredentialShape)
    }
}


/// A session id of 1 to `MAX_SESSION_ID_BYTES` in `[A-Za-z0-9._-]`; the value is never named.
pub fn check_session_id(text: &str) -> Result<Zeroizing<String>, FetchError> {
    let sound = [
        !text.is_empty(),
        text.len() <= MAX_SESSION_ID_BYTES,
        text.chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')),
    ];
    if sound.iter().all(|check| *check) {
        Ok(Zeroizing::new(text.to_owned()))
    } else {
        Err(FetchError::SessionShape)
    }
}


/// A JSON string that passes `check_session_id`; the serde error is never kept.
pub fn parse_session_id(body: &[u8]) -> Result<Zeroizing<String>, FetchError> {
    let text = Zeroizing::new(serde_json::from_slice::<String>(body).map_err(|_| FetchError::SessionShape)?);
    check_session_id(&text)
}


/// `POST /api/session` with the Basic value; 200 and 201 are the success statuses, a 401, 403 or 3xx is `Status` and no body is read.
pub fn login(agent: &Agent, api_url: &str, header: &str, remaining_time: Duration, logout_deadline: Duration) -> Result<Session, FetchError> {
    let url = endpoint_of(api_url, SESSION_PATH);
    let call = Call {
        method: Method::POST,
        url: &url,
        headers: &[(AUTH_HEADER, header)],
        body: &[],
        accepted: &[STATUS_OK, STATUS_CREATED],
    };
    let body = call_secret_body(agent, &call, MAX_SESSION_BODY_BYTES, remaining_time)?;
    let id = parse_session_id(&body)?;
    Ok(Session {
        agent: agent.clone(),
        base: api_url.to_owned(),
        url,
        id,
        logout_deadline,
    })
}


/// `DELETE /api/session` under its own short deadline.
pub fn logout(session: &Session) -> Result<(), FetchError> {
    let call = Call {
        method: Method::DELETE,
        url: &session.url,
        headers: &[(SESSION_HEADER, &session.id)],
        body: &[],
        accepted: &[STATUS_OK, STATUS_NO_CONTENT],
    };
    send(&session.agent, &call, session.logout_deadline).map(|_| ())
}


impl Drop for Session {
    fn drop(&mut self) {
        if let Err(error) = logout(self) {
            let text = error.to_string();
            warn!("vsphere logout failed: {text}");
        }
    }
}


pub fn get_list(session: &Session, path: &str, max: u64, remaining_time: Duration) -> Result<Vec<u8>, FetchError> {
    let url = endpoint_of(&session.base, path);
    let call = Call {
        method: Method::GET,
        url: &url,
        headers: &[(SESSION_HEADER, &session.id)],
        body: &[],
        accepted: &[STATUS_OK],
    };
    call_body(&session.agent, &call, max, remaining_time)
}


/// Items concatenated, every skip counter summed, the refused keys of both lists kept.
pub fn merge_parsed(first: Parsed, second: Parsed) -> Parsed {
    let mut refused_keys = first.skipped.refused_keys;
    refused_keys.extend(second.skipped.refused_keys);
    let mut items = first.items;
    items.extend(second.items);
    Parsed {
        items,
        skipped: Skipped {
            unparsable: first.skipped.unparsable + second.skipped.unparsable,
            bad_field: first.skipped.bad_field + second.skipped.bad_field,
            duplicate: first.skipped.duplicate + second.skipped.duplicate,
            other_type: first.skipped.other_type + second.skipped.other_type,
            key_lost: first.skipped.key_lost + second.skipped.key_lost,
            name_dropped: first.skipped.name_dropped + second.skipped.name_dropped,
            field_dropped: first.skipped.field_dropped + second.skipped.field_dropped,
            refused_keys,
        },
    }
}


/// The VM list, then the host list, each under what is left of the one deadline, merged into one inventory of the settings' tenant and cluster.
pub fn read_inventory(session: &Session, settings: &VsphereSettings, deadline: Instant) -> Result<Inventory, FetchError> {
    let max = settings.limits.max_bytes;
    let vm_body = get_list(session, VM_PATH, max, remaining(deadline))?;
    let vms = parse_vms(vm_body.as_slice(), &settings.limits).map_err(FetchError::Resources)?;
    let host_body = get_list(session, HOST_PATH, max, remaining(deadline))?;
    let hosts = parse_hosts(host_body.as_slice(), &settings.limits).map_err(FetchError::Resources)?;
    Ok(build_inventory(&settings.tenant, &settings.cluster, merge_parsed(vms, hosts))?)
}


/// Settings, CA and password once, then the check (its own VI session, logged out inside it), and only on `Ok` the Automation session and the lists.
pub fn run_with_check(settings: &VsphereSettings, check: CheckFn) -> Result<Inventory, FetchError> {
    validate_vsphere_settings(settings)?;
    let agent = build_agent_for(&settings.ca_file)?;
    let password = read_password(&settings.password_file).map_err(FetchError::PasswordFile)?;
    let header = basic_header(&settings.username, &password)?;
    let deadline = Instant::now() + Duration::from_millis(settings.timeout_ms);
    check(&agent, settings, &password, deadline)?;
    let session = login(&agent, &settings.api_url, &header, remaining(deadline), settings.drop_deadlines.logout)?;
    read_inventory(&session, settings, deadline)
}


pub fn run_vsphere_fetch(settings: &VsphereSettings) -> Result<Inventory, FetchError> {
    run_with_check(settings, vi_privilege_check)
}


/// No inventory on any error; a failure is logged with its fixed text.
pub fn fetch_with_check(settings: &VsphereSettings, check: CheckFn) -> Result<Inventory, FetchError> {
    let outcome = run_with_check(settings, check);
    if let Err(error) = &outcome {
        let text = error.to_string();
        warn!("vsphere fetch refused: {text}");
    }
    outcome
}


pub fn fetch_vsphere_inventory(settings: &VsphereSettings) -> Result<Inventory, FetchError> {
    fetch_with_check(settings, vi_privilege_check)
}
