//! Usage: `rdesk_register <pg.yaml> <tenant> migrate | open <n> <requester> <agent> <rule> <now> | parallel <count> <same|distinct> <now> | issue <n> <consent> <now> | refuse <n> <reason> | close <n> <now> | get <n> | page <limit> [<cursor>]`; the live proof of the register.
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::{parse_settings, PgSettings};
use futures_util::future::join_all;
use remote_desktop::register::{get_session, list_page, mark_closed, mark_issued, mark_refused, open_session, MIGRATIONS, MIGRATION_NAMESPACE};
use remote_desktop::register_model::{ConsentRule, ConsentWord, ListFilter, OpenRow, RefusalReason, RegisterError};
use remote_shell::backend::pg_execute;
use remote_shell::store_model::Statement;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio::task::JoinHandle;


const USAGE: &str =
    "usage: rdesk_register <pg.yaml> <tenant> migrate | open <n> <requester> <agent> <rule> <now> | parallel <count> <same|distinct> <now> \
    | issue <n> <consent> <now> | refuse <n> <reason> | close <n> <now> | get <n> | page <limit> [<cursor>]";


const DEADLINE: Duration = Duration::from_secs(30);


const ASSET: &str = "host-1";


const MAX_SECONDS: u32 = 3_600;


const ORDER_LIFETIME: i64 = 60;


const ACCOUNT: &str = "alice";


fn session_of(number: &str) -> Result<String, Box<dyn Error>> {
    Ok(format!("{:032x}", number.parse::<u128>()?))
}


fn rule_of(word: &str) -> Result<ConsentRule, Box<dyn Error>> {
    match word {
        "required" => Ok(ConsentRule::Required),
        "not_required" => Ok(ConsentRule::NotRequired),
        _ => Err("unknown rule".into()),
    }
}


fn consent_of(word: &str) -> Result<ConsentWord, Box<dyn Error>> {
    match word {
        "accepted" => Ok(ConsentWord::Accepted),
        "refused" => Ok(ConsentWord::Refused),
        "missing" => Ok(ConsentWord::Missing),
        _ => Err("unknown consent".into()),
    }
}


fn reason_of(word: &str) -> Result<RefusalReason, Box<dyn Error>> {
    match word {
        "consent_refused" => Ok(RefusalReason::ConsentRefused),
        "consent_missing" => Ok(RefusalReason::ConsentMissing),
        "rejected" => Ok(RefusalReason::Rejected),
        _ => Err("unknown reason".into()),
    }
}


fn open_row(number: &str, requester: &str, agent: &str, rule: ConsentRule, now: i64) -> Result<OpenRow, Box<dyn Error>> {
    Ok(OpenRow {
        session_id: session_of(number)?,
        requester: requester.to_owned(),
        asset: ASSET.to_owned(),
        agent_id: agent.to_owned(),
        max_seconds: MAX_SECONDS,
        consent_rule: rule,
        opened_at: now,
        order_expires_at: (now + ORDER_LIFETIME).unsigned_abs(),
    })
}


fn word_of(outcome: &Result<(), RegisterError>) -> String {
    match outcome {
        Ok(()) => "Opened".to_owned(),
        Err(error) => format!("{error:?}"),
    }
}


async fn open_alone(settings: PgSettings, scope: TenantScope, row: OpenRow, now: i64) -> String {
    match connect(&settings).await {
        Ok(client) => {
            let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&client, DEADLINE, bound.clone(), statement);
            word_of(&open_session(&mut exec, &scope, &row, now).await)
        }
        Err(error) => format!("ConnectFailed {error}"),
    }
}


async fn parallel(settings: &PgSettings, scope: &TenantScope, count: u32, same_account: bool, now: i64) -> Result<(), Box<dyn Error>> {
    let rows = (0..count)
        .map(|number| {
            let requester = if same_account { ACCOUNT.to_owned() } else { format!("user{number}") };
            open_row(
                &format!("{}", number + 1),
                &requester,
                &format!("agent{number}"),
                ConsentRule::Required,
                now,
            )
        })
        .collect::<Result<Vec<OpenRow>, Box<dyn Error>>>()?;
    let handles: Vec<JoinHandle<String>> = rows
        .into_iter()
        .map(|row| tokio::spawn(open_alone(settings.clone(), scope.clone(), row, now)))
        .collect();
    let mut out = stdout();
    for joined in join_all(handles).await {
        writeln!(out, "result {}", joined?)?;
    }
    Ok(())
}


async fn scenario(settings_file: &Path, tenant: &str, command: &[String]) -> Result<(), Box<dyn Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let client = connect(&settings).await?;
    let scope = tenant_scope(tenant)?;
    let mut exec = |bound: &TenantScope, statement: Statement| pg_execute(&client, DEADLINE, bound.clone(), statement);
    let mut out = stdout();
    match command {
        [verb] if verb == "migrate" => {
            migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
            writeln!(out, "migrated")?;
        }
        [verb, number, requester, agent, rule, now] if verb == "open" => {
            let row = open_row(number, requester, agent, rule_of(rule)?, now.parse()?)?;
            open_session(&mut exec, &scope, &row, now.parse()?).await?;
            writeln!(out, "opened {number}")?;
        }
        [verb, count, mode, now] if verb == "parallel" => {
            parallel(&settings, &scope, count.parse()?, mode == "same", now.parse()?).await?;
        }
        [verb, number, consent, now] if verb == "issue" => {
            mark_issued(&mut exec, &scope, &session_of(number)?, consent_of(consent)?, now.parse()?).await?;
            writeln!(out, "issued {number}")?;
        }
        [verb, number, reason] if verb == "refuse" => {
            mark_refused(&mut exec, &scope, &session_of(number)?, reason_of(reason)?, None).await?;
            writeln!(out, "refused {number}")?;
        }
        [verb, number, now] if verb == "close" => {
            mark_closed(&mut exec, &scope, &session_of(number)?, now.parse()?).await?;
            writeln!(out, "closed {number}")?;
        }
        [verb, number] if verb == "get" => {
            let found = get_session(&mut exec, &scope, &session_of(number)?).await?;
            writeln!(out, "{found:?}")?;
        }
        [verb, limit, after @ ..] if verb == "page" => {
            let page = list_page(
                &mut exec,
                &scope,
                &ListFilter::default(),
                after.first().map(String::as_str),
                limit.parse()?,
            )
            .await?;
            page.rows
                .iter()
                .try_for_each(|row| writeln!(out, "{}\t{}\t{:?}\t{}", row.session_id, row.requester, row.state, row.opened_at))?;
            writeln!(out, "rows={} skipped={} next={:?}", page.rows.len(), page.skipped, page.next_cursor)?;
        }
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
