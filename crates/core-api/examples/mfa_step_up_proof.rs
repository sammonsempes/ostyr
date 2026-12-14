//! Live proof driver (AC2C): the MFA step-up through the real Zitadel, signed by a helper script that holds software authenticators.

use arc_swap::ArcSwapOption;
use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::mfa_step_up::{
    begin_step_up, complete_step_up, mfa_proof_of, PendingRequest, StepUpCaller, StepUpError, StepUpOrigin, StepUpTarget, STEP_UP_PROOF_SECONDS,
};
use core_api::model::{ApiConfig, ApiState, Limits, OidcFiles};
use core_api::oidc::load_oidc;
use core_api::state::{build_state_from_files, MAX_TRACKED_ATTEMPTS, MAX_TRACKED_SOURCES, RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS};
use core_auth::model::IdpBinding;
use core_auth::rbac::builtin_catalog;
use std::env;
use std::error::Error;
use std::fs;
use std::io::{stdout, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;


const REQUEST_ID: &str = "00000000000000000000000000000001";


const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));


const SECOND_REQUEST_ID: &str = "00000000000000000000000000000002";


const SOURCE: &str = "198.51.100.7";


const FLAGS_GOOD: &str = "5";


const ROW_AGE_SECONDS: i64 = 5;


const OWNER_ONLY: u32 = 0o600;


const KEY_BYTES: usize = 32;


const KEY_FILL: u8 = 7;


const TIMEOUT: Duration = Duration::from_millis(300);


const TEST_CONNECTIONS: usize = 2;


const SUBJECT_VARIABLE: &str = "PROOF_SUBJECT";


struct Signer<'a> {
    script: &'a str,
    states: &'a str,
    origin: &'a str,
}


fn row(_tenant: &str, request_id: &str) -> Result<Option<PendingRequest>, StepUpError> {
    let subject = env::var(SUBJECT_VARIABLE).map_err(|_| StepUpError::Internal)?;
    Ok([REQUEST_ID, SECOND_REQUEST_ID].contains(&request_id).then(|| PendingRequest {
        requester: format!("oidc:{subject}"),
        created_at: OffsetDateTime::now_utc().unix_timestamp() - ROW_AGE_SECONDS,
        pending: true,
    }))
}


fn sign(signer: &Signer, who: &str, challenge: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let output = Command::new("python3")
        .args([signer.script, signer.states, who, challenge, signer.origin, FLAGS_GOOD])
        .output()?;
    Ok(output.stdout)
}


fn say(name: &str, text: &str) -> Result<(), Box<dyn Error>> {
    writeln!(stdout(), "scenario={name} {text}")?;
    Ok(())
}


fn outcome<Okay>(result: &Result<Okay, StepUpError>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("err={error}"),
    }
}


fn lab_state(directory: &Path) -> Result<ApiState, Box<dyn Error>> {
    let key_file = directory.join("store.key");
    fs::write(&key_file, [KEY_FILL; KEY_BYTES])?;
    set_mode(&key_file, OWNER_ONLY)?;
    let compromised_list = directory.join("compromised.txt");
    fs::write(&compromised_list, "passwordpassword\n")?;
    let config = ApiConfig {
        module: "example".to_owned(),
        tenant: "acme".to_owned(),
        address: "127.0.0.1:0".parse()?,
        tls: None,
        accounts_store: directory.join("accounts.json"),
        audit_log: directory.join("audit.log"),
        key_file: key_file.display().to_string(),
        compromised_list,
        header_read_timeout: TIMEOUT,
        limits: Limits {
            rate_max_requests: RATE_MAX_REQUESTS,
            rate_window_seconds: RATE_WINDOW_SECONDS,
            max_sources: MAX_TRACKED_SOURCES,
            max_attempts: MAX_TRACKED_ATTEMPTS,
            body_read_timeout: TIMEOUT,
            max_connections_per_source: TEST_CONNECTIONS,
        },
        log_level: DEFAULT_LOG_LEVEL,
        oidc: None,
    };
    Ok(build_state_from_files(&config, Default::default(), Vec::new())?)
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [config, secret_file, ca_file, zitadel, signer_script, states, origin, subject, directory] = arguments.as_slice() else {
        Err("usage: mfa_step_up_proof <oidc.yaml> <secret> <ca pem> <zitadel.yaml> <signer.py> <states.json> <origin> <subject id> <directory>")?
    };
    env::set_var(SUBJECT_VARIABLE, subject);
    let files = OidcFiles {
        config: PathBuf::from(config),
        ca_file: Some(PathBuf::from(ca_file)),
        secret_file: PathBuf::from(secret_file),
        zitadel_login: Some(PathBuf::from(zitadel)),
    };
    let runtime = load_oidc(&files, &builtin_catalog())?;
    let fingerprint = runtime.zitadel.as_ref().ok_or("no zitadel_login runtime")?.fingerprint.clone();
    fs::create_dir_all(directory)?;
    let built = lab_state(Path::new(directory))?;
    let state = Arc::new(ApiState {
        oidc: ArcSwapOption::from_pointee(runtime),
        ..built
    });
    let signer = Signer {
        script: signer_script,
        states,
        origin,
    };
    let caller = StepUpCaller {
        tenant: "acme".to_owned(),
        user: format!("oidc:{subject}"),
        binding: Some(IdpBinding {
            session_id: "0".to_owned(),
            subject: subject.clone(),
            runtime_fingerprint: fingerprint,
            last_checked: OffsetDateTime::now_utc(),
        }),
    };
    let origin_of_request = StepUpOrigin {
        request_id: "proof-request".to_owned(),
        peer: PEER,
        source: SOURCE.to_owned(),
    };
    let target = StepUpTarget {
        request_id: REQUEST_ID.to_owned(),
        pending: Arc::new(row),
    };
    let parties = (&caller, &origin_of_request);
    say("before", &format!("proof={:?}", mfa_proof_of(&state, &caller, REQUEST_ID)))?;
    let first = begin_step_up(&state, parties, &target).await;
    say("begin", &outcome(&first))?;
    let challenge = first.map(|started| started.challenge).map_err(|error| error.to_string())?;
    let good = sign(&signer, "alice", &challenge)?;
    let done = complete_step_up(&state, parties, &target, good.clone()).await;
    say("good_complete", &format!("{} proof={:?}", outcome(&done), done.as_ref().ok()))?;
    say(
        "read_back",
        &format!("proof={:?} lifetime={STEP_UP_PROOF_SECONDS}", mfa_proof_of(&state, &caller, REQUEST_ID)),
    )?;
    let replay = complete_step_up(&state, parties, &target, good.clone()).await;
    say("same_ceremony_replay", &outcome(&replay))?;
    let again = begin_step_up(&state, parties, &target).await;
    say("begin_again", &outcome(&again))?;
    let replayed = complete_step_up(&state, parties, &target, good).await;
    say("old_assertion_on_new_ceremony", &outcome(&replayed))?;
    let second_target = StepUpTarget {
        request_id: SECOND_REQUEST_ID.to_owned(),
        pending: Arc::new(row),
    };
    let third = begin_step_up(&state, parties, &second_target).await;
    say("begin_for_other_user_test", &outcome(&third))?;
    let challenge_three = third.map(|started| started.challenge).map_err(|error| error.to_string())?;
    let foreign = sign(&signer, "bob", &challenge_three)?;
    let refused = complete_step_up(&state, parties, &second_target, foreign).await;
    say("other_users_assertion", &outcome(&refused))?;
    say("unknown_refusals", &format!("count={}", unknown_refusals(&state)))?;
    Ok(())
}


fn unknown_refusals(state: &ApiState) -> u64 {
    state
        .oidc
        .load_full()
        .and_then(|runtime| {
            runtime
                .zitadel
                .as_ref()
                .map(|zitadel| zitadel.unknown_refusals.load(std::sync::atomic::Ordering::SeqCst))
        })
        .unwrap_or(0)
}


#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) -> Result<(), Box<dyn Error>> {
    Ok(())
}
