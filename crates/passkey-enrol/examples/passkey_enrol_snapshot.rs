//! Lab tool: reads the enrol settings, builds the production Zitadel transport and runs `get_user` for one tenant's user (T1128B3b2 live proof).

use core_api::types::TokenFn;
use core_api::zitadel_login::read_token;
use passkey_enrol::limits::DIGEST_BYTES;
use passkey_enrol::serve::real_http;
use passkey_enrol::settings::{load_enrol_settings, zitadel_origin};
use passkey_enrol::store::Claim;
use passkey_enrol::zitadel::{get_user, ZitadelTarget};
use secrecy::SecretBox;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;


const USAGE: &str = "usage: passkey_enrol_snapshot <enrol.yaml> <tenant> <user-id>";


const ARG_FILE: usize = 1;


const ARG_TENANT: usize = 2;


const ARG_USER: usize = 3;


/// The origin and the result line go to stdout; any failure is one line on stderr.
fn run(arguments: &[String]) -> Result<String, String> {
    let (file, tenant, user) = match (arguments.get(ARG_FILE), arguments.get(ARG_TENANT), arguments.get(ARG_USER)) {
        (Some(file), Some(tenant), Some(user)) => Ok((file, tenant, user)),
        _ => Err(USAGE.to_owned()),
    }?;
    let settings = load_enrol_settings(Path::new(file)).map_err(|error| error.to_string())?;
    let http = real_http(&settings).map_err(|error| error.to_string())?;
    let origin = zitadel_origin(&settings).map_err(|error| error.to_string())?;
    let organisation = settings
        .tenants
        .iter()
        .find(|entry| &entry.tenant == tenant)
        .ok_or("the tenant is not listed")?;
    let token_file = settings.credential_token_file.clone();
    let token: TokenFn = Box::new(move || read_token(&token_file));
    let target = ZitadelTarget {
        origin: &origin,
        organisation_id: &organisation.organisation_id,
        http: &http,
        token: &token,
    };
    let claim = Claim {
        tenant: tenant.clone(),
        user_id: user.clone(),
        digest: SecretBox::new(Box::new([0; DIGEST_BYTES])),
        generation: 1,
    };
    Ok(format!("{origin} {:?}", get_user(&target, &claim)))
}


fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    match run(&arguments) {
        Ok(line) => writeln!(stdout(), "{line}").map_or(ExitCode::FAILURE, |()| ExitCode::SUCCESS),
        Err(line) => writeln!(stderr(), "{line}").map_or(ExitCode::FAILURE, |()| ExitCode::FAILURE),
    }
}
