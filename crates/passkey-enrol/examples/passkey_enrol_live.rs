//! Lab tool for `tests/live-store.sh`: runs the real store functions against a PostgreSQL and prints one result line.

use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use passkey_enrol::code::digest_of;
use passkey_enrol::error::EnrolError;
use passkey_enrol::seal::code_key;
use passkey_enrol::store::{claim, issue, revoke_user, spend, Claim, MIGRATIONS, MIGRATION_NAMESPACE};
use passkey_enrol::types::CodeKey;
use secrecy::{ExposeSecret, SecretBox, SecretSlice};
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_postgres::Client;


const USAGE: &str = "usage: passkey_enrol_live <pg.yaml> (enrol.key, 32 bytes, lies beside it) migrate-first | migrate | issue <tenant> <user> <ttl> | issue-many <tenant> <first-user> <count> | claim <tenant> <code> <ceremony> | spend <tenant> <code> <ceremony> <generation> | revoke <tenant> <user>";


const DEADLINE: Duration = Duration::from_secs(30);


const MAX_ISSUES: u64 = 1_000;


const ISSUE_TTL: Duration = Duration::from_secs(300);


const ARG_SETTINGS: usize = 1;


const ARG_COMMAND: usize = 2;


const ARG_TENANT: usize = 3;


const ARG_THIRD: usize = 4;


const ARG_FOURTH: usize = 5;


const ARG_FIFTH: usize = 6;


fn argument(arguments: &[String], index: usize) -> Result<&str, String> {
    arguments.get(index).map(String::as_str).ok_or_else(|| USAGE.to_owned())
}


fn number(arguments: &[String], index: usize) -> Result<u64, String> {
    argument(arguments, index)?.parse::<u64>().map_err(|error| error.to_string())
}


fn outcome_line<Done>(outcome: Result<Done, EnrolError>, done: impl FnOnce(Done) -> String) -> Result<String, String> {
    match outcome {
        Ok(value) => Ok(done(value)),
        Err(EnrolError::NotUsable) => Ok("not_usable".to_owned()),
        Err(EnrolError::Rejected { reason, user_id }) => Ok(format!("{reason} {user_id}")),
        Err(EnrolError::ClaimLost) => Ok("claim_lost".to_owned()),
        Err(EnrolError::TenantFull) => Ok("tenant_full".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}


fn key_beside(settings: &str) -> Result<CodeKey, String> {
    let bytes = std::fs::read(Path::new(settings).with_file_name("enrol.key")).map_err(|error| error.to_string())?;
    code_key(&SecretSlice::from(bytes)).map_err(|error| error.to_string())
}


fn epoch_seconds() -> Result<i64, String> {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?;
    i64::try_from(since.as_secs()).map_err(|error| error.to_string())
}


async fn issue_many(client: &Client, key: &CodeKey, tenant: &str, first: u64, count: u64) -> Result<String, String> {
    let refusals = AtomicU64::new(0);
    let mut issued = 0u64;
    let mut full = 0u64;
    let mut failure = None;
    let mut offset = 0u64;
    while failure.is_none() && offset < count && offset < MAX_ISSUES {
        let user = (first + offset).to_string();
        match issue(client, tenant, &user, ISSUE_TTL, &refusals, key, DEADLINE).await {
            Ok(_code) => issued += 1,
            Err(EnrolError::TenantFull) => full += 1,
            Err(error) => failure = Some(error.to_string()),
        }
        offset += 1;
    }
    failure.map_or_else(|| Ok(format!("issued={issued} full={full}")), Err)
}


async fn run_command(arguments: &[String]) -> Result<String, String> {
    let settings = load_settings(Path::new(argument(arguments, ARG_SETTINGS)?)).map_err(|error| error.to_string())?;
    let client = connect(&settings).await.map_err(|error| error.to_string())?;
    let tenant = argument(arguments, ARG_TENANT).unwrap_or("none");
    let key = || key_beside(argument(arguments, ARG_SETTINGS)?);
    match argument(arguments, ARG_COMMAND)? {
        "migrate-first" => migrate(&client, MIGRATION_NAMESPACE, MIGRATIONS.get(..1).ok_or("no first migration")?, DEADLINE)
            .await
            .map(|applied| format!("migrated {}", applied.len()))
            .map_err(|error| error.to_string()),
        "migrate" => migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE)
            .await
            .map(|applied| format!("migrated {}", applied.len()))
            .map_err(|error| error.to_string()),
        "issue" => {
            let ttl = Duration::from_secs(number(arguments, ARG_FOURTH)?);
            let outcome = issue(
                &client,
                tenant,
                argument(arguments, ARG_THIRD)?,
                ttl,
                &AtomicU64::new(0),
                &key()?,
                DEADLINE,
            )
            .await;
            outcome_line(outcome, |code| format!("code {}", code.expose_secret()))
        }
        "issue-many" => issue_many(&client, &key()?, tenant, number(arguments, ARG_THIRD)?, number(arguments, ARG_FOURTH)?).await,
        "claim" => {
            let scope = tenant_scope(tenant).map_err(|error| error.to_string())?;
            let ceremony = Duration::from_secs(number(arguments, ARG_FOURTH)?);
            let outcome = claim(
                &client,
                &scope,
                argument(arguments, ARG_THIRD)?,
                ceremony,
                (&key()?, epoch_seconds()?),
                DEADLINE,
            )
            .await;
            outcome_line(outcome, |held| format!("claimed {} {}", held.user_id, held.generation))
        }
        "spend" => {
            let code = argument(arguments, ARG_THIRD)?;
            let generation = i32::try_from(number(arguments, ARG_FIFTH)?).map_err(|error| error.to_string())?;
            let held = Claim {
                tenant: tenant.to_owned(),
                user_id: String::new(),
                digest: SecretBox::new(Box::new(digest_of(code))),
                generation,
            };
            outcome_line(spend(&client, &held, DEADLINE).await, |()| "spent".to_owned())
        }
        "revoke" => outcome_line(revoke_user(&client, tenant, argument(arguments, ARG_THIRD)?, DEADLINE).await, |()| {
            "revoked".to_owned()
        }),
        _other => Err(USAGE.to_owned()),
    }
}


#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    match run_command(&arguments).await {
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
