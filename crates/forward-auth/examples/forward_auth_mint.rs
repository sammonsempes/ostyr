//! Live-proof helper: `forward_auth_mint <service.yaml> <subject> <host> <group,group>` prints a session cookie value minted now.

#[cfg(unix)]
use core_auth::random::os_random;
#[cfg(unix)]
use forward_auth::keyfile::load_session_keys;
#[cfg(unix)]
use forward_auth::serve::unix_now;
#[cfg(unix)]
use forward_auth::service_settings::{key_files_of, load_service_settings};
#[cfg(unix)]
use forward_auth::session::mint_cookie;
#[cfg(unix)]
use forward_auth::types::{MintRequest, SessionSettings};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::Path;


#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [service, subject, host, groups] = arguments.as_slice() else {
        Err("usage: forward_auth_mint <service.yaml> <subject> <host> <groups>")?
    };
    let settings = load_service_settings(Path::new(service))?;
    let keys = load_session_keys(&key_files_of(&settings))?;
    let member_of: Vec<String> = groups.split(',').filter(|group| !group.is_empty()).map(str::to_owned).collect();
    let request = MintRequest {
        subject,
        groups: &member_of,
        host,
        sign_in_end: None,
    };
    let now = unix_now();
    let cookie = mint_cookie(
        &keys,
        &SessionSettings {
            session_seconds: settings.session_seconds,
        },
        &request,
        &move || now,
        os_random,
    )?;
    writeln!(std::io::stdout(), "{}", cookie.value)?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
