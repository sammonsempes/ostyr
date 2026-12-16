//! Usage: `rdesk_claim <pg.yaml> <tenant> claim|ends <n> <agent> <accepted|missing> <now> | sql | parallel <n> <count> <agent> <now>`; the live proof of the claim statement.
use core_pg::connect::connect;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::{parse_settings, PgSettings};
use futures_util::future::join_all;
use remote_desktop::claim_model::{ClaimRequest, Refusal};
use remote_desktop::claim_responder::{claim_statement, CLAIM_SQL};
use remote_desktop::register::consent_of;
use remote_shell::backend::pg_execute;
use remote_shell::store_model::Statement;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio::task::JoinHandle;


const USAGE: &str =
    "usage: rdesk_claim <pg.yaml> <tenant> claim|ends <n> <agent> <accepted|missing> <now> | sql | parallel <n> <count> <agent> <now>";


const DEADLINE: Duration = Duration::from_secs(30);


fn word_of(outcome: &Result<remote_desktop::claim_model::Claimed, Refusal>) -> String {
    match outcome {
        Ok(claimed) => format!("issued {}", claimed.asset),
        Err(Refusal::Consent) => "refused".to_owned(),
        Err(Refusal::NotClaimable) => "none".to_owned(),
        Err(error) => format!("error {error}"),
    }
}


async fn claim_alone(settings: PgSettings, scope: TenantScope, session: String, agent: String, now: u64) -> String {
    match connect(&settings).await {
        Ok(client) => {
            let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&client, DEADLINE, bound.clone(), statement);
            let request = ClaimRequest {
                session_id: &session,
                consent: remote_desktop::register_model::ConsentWord::Accepted,
                now,
                agent: &agent,
            };
            word_of(&claim_statement(&mut exec, &scope, &request).await)
        }
        Err(error) => format!("ConnectFailed {error}"),
    }
}


async fn scenario(settings_file: &Path, tenant: &str, command: &[String]) -> Result<(), Box<dyn Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let scope = tenant_scope(tenant)?;
    let mut out = stdout();
    match command {
        [verb, number, agent, consent, now] if verb == "claim" => {
            let client = connect(&settings).await?;
            let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&client, DEADLINE, bound.clone(), statement);
            let session = format!("{:032x}", number.parse::<u128>()?);
            let request = ClaimRequest {
                session_id: &session,
                consent: consent_of(consent)?,
                now: now.parse()?,
                agent,
            };
            writeln!(out, "{}", word_of(&claim_statement(&mut exec, &scope, &request).await))?;
        }
        [verb, number, agent, consent, now] if verb == "ends" => {
            let client = connect(&settings).await?;
            let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&client, DEADLINE, bound.clone(), statement);
            let session = format!("{:032x}", number.parse::<u128>()?);
            let request = ClaimRequest {
                session_id: &session,
                consent: consent_of(consent)?,
                now: now.parse()?,
                agent,
            };
            match claim_statement(&mut exec, &scope, &request).await {
                Ok(claimed) => writeln!(out, "live_until {}", claimed.live_until)?,
                Err(error) => writeln!(out, "{}", word_of(&Err(error)))?,
            }
        }
        [verb, number, count, agent, now] if verb == "parallel" => {
            let session = format!("{:032x}", number.parse::<u128>()?);
            let at: u64 = now.parse()?;
            let handles: Vec<JoinHandle<String>> = (0..count.parse::<u32>()?)
                .map(|_attempt| tokio::spawn(claim_alone(settings.clone(), scope.clone(), session.clone(), agent.clone(), at)))
                .collect();
            for joined in join_all(handles).await {
                writeln!(out, "result {}", joined?)?;
            }
        }
        [verb] if verb == "sql" => writeln!(out, "{CLAIM_SQL}")?,
        _ => writeln!(out, "{USAGE}")?,
    }
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [settings, tenant, command @ ..] if !command.is_empty() => {
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
            match runtime.block_on(scenario(Path::new(settings), tenant, command)) {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
            }
        }
        _ => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
    }
}
