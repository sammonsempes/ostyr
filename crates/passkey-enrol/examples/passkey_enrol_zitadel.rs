//! Lab tool: runs the real Zitadel client functions against a Zitadel and prints one result line (T1128B2 live proof).

use core_api::oidc::provider_agent;
use core_api::types::{TokenFn, ZitadelHttpFn};
use core_api::zitadel_login::{read_token, zitadel_call};
use passkey_enrol::ceremony::{creation_options, parse_credential};
use passkey_enrol::limits::DIGEST_BYTES;
use passkey_enrol::store::Claim;
use passkey_enrol::zitadel::{get_user, passkey_name, start_passkey, verify, ZitadelTarget};
use secrecy::SecretBox;
use serde_json::json;
use std::io::{stderr, stdin, stdout, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;


const USAGE: &str =
    "usage: passkey_enrol_zitadel <origin> <ca.pem> <token-file> <organisation> <rp-id> check|start|verify <user> [passkey-id date] < credential";


const ARG_ORIGIN: usize = 1;


const ARG_CA: usize = 2;


const ARG_TOKEN: usize = 3;


const ARG_ORGANISATION: usize = 4;


const ARG_RP: usize = 5;


const ARG_COMMAND: usize = 6;


const ARG_USER: usize = 7;


const ARG_PASSKEY: usize = 8;


const ARG_DATE: usize = 9;


const CEREMONY_SECONDS: u64 = 300;


const CREDENTIAL_READ_MAX: u64 = 65_536;


fn argument(arguments: &[String], index: usize) -> Result<&str, String> {
    arguments.get(index).map(String::as_str).ok_or_else(|| USAGE.to_owned())
}


fn claim_of(user: &str) -> Claim {
    Claim {
        tenant: "lab".to_owned(),
        user_id: user.to_owned(),
        digest: SecretBox::new(Box::new([0; DIGEST_BYTES])),
        generation: 1,
    }
}


fn run_command(arguments: &[String]) -> Result<String, String> {
    let ca = std::fs::read(argument(arguments, ARG_CA)?).map_err(|error| error.to_string())?;
    let agent = provider_agent(Some(&ca)).map_err(|error| error.to_string())?;
    let http: ZitadelHttpFn = Box::new(move |request, limits| zitadel_call(&agent, request, limits));
    let token_file = PathBuf::from(argument(arguments, ARG_TOKEN)?);
    let token: TokenFn = Box::new(move || read_token(&token_file));
    let target = ZitadelTarget {
        origin: argument(arguments, ARG_ORIGIN)?,
        organisation_id: argument(arguments, ARG_ORGANISATION)?,
        http: &http,
        token: &token,
    };
    let rp_id = argument(arguments, ARG_RP)?;
    let claim = claim_of(argument(arguments, ARG_USER)?);
    match argument(arguments, ARG_COMMAND)? {
        "check" => Ok(format!("{:?}", get_user(&target, &claim))),
        "start" => start_passkey(&target, &claim, rp_id)
            .map(|started| {
                json!({"passkeyId": started.passkey_id, "options": creation_options(&started.options, (rp_id, "Ostyr"), CEREMONY_SECONDS)})
                    .to_string()
            })
            .map_err(|error| error.to_string()),
        "verify" => {
            let mut body = Vec::new();
            stdin()
                .take(CREDENTIAL_READ_MAX)
                .read_to_end(&mut body)
                .map_err(|error| error.to_string())?;
            let credential = parse_credential(&body).map_err(|error| error.to_string())?;
            let name = passkey_name(argument(arguments, ARG_DATE)?);
            Ok(format!(
                "{:?}",
                verify(&target, (&claim, argument(arguments, ARG_PASSKEY)?), (&credential, &name))
            ))
        }
        _other => Err(USAGE.to_owned()),
    }
}


fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    match run_command(&arguments) {
        Ok(line) => match writeln!(stdout(), "{line}") {
            Ok(()) => ExitCode::SUCCESS,
            Err(_error) => ExitCode::FAILURE,
        },
        Err(message) => {
            let written = writeln!(stderr(), "{message}");
            if written.is_err() {
                tracing::error!("stderr is closed");
            }
            ExitCode::FAILURE
        }
    }
}
