//! Usage: `rshell_request <pg.yaml> <tenant> create <requester> <kind> <asset> <ticket> <now> | consume <id> <requester> <kind> <now> | read <id> | pending <caller> <kind> <now>`; the live proof of the request registry.
use agent_command::sign::os_random;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::error::StoreError;
use remote_shell::request::{consume_request, create_request, kind_of, pending_page, read_request};
use remote_shell::request_model::NewRequest;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::Statement;
use remote_shell::types::Row;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str =
    "usage: rshell_request <pg.yaml> <tenant> create <requester> <kind> <asset> <ticket> <now> | consume <id> <requester> <kind> <now> | read <id> | pending <caller> <kind> <now>";


const DEADLINE: Duration = Duration::from_secs(30);


async fn execute(client: &Client, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    pg_execute(client, DEADLINE, scope, statement).await
}


async fn scenario(settings_file: &Path, tenant: &str, command: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
    let scope = tenant_scope(tenant)?;
    let mut exec = |bound: &TenantScope, statement: Statement| execute(&client, bound.clone(), statement);
    let mut out = stdout();
    match command {
        [verb, requester, kind, asset, ticket, now] if verb == "create" => {
            let chosen = kind_of(kind).ok_or("unknown kind")?;
            let new = NewRequest {
                requester,
                kind: chosen,
                asset,
                ticket,
            };
            let created = create_request(&mut exec, &scope, &new, now.parse()?, os_random).await?;
            writeln!(out, "created {} at {}", created.request_id, created.created_at)?;
        }
        [verb, id, requester, kind, now] if verb == "consume" => {
            let chosen = kind_of(kind).ok_or("unknown kind")?;
            let used = consume_request(&mut exec, &scope, id, requester, chosen, now.parse()?).await?;
            writeln!(out, "consumed {} asset={} ticket={}", used.request_id, used.asset, used.ticket)?;
        }
        [verb, id] if verb == "read" => {
            let found = read_request(&mut exec, &scope, id).await?;
            writeln!(out, "{found:?}")?;
        }
        [verb, caller, kind, now] if verb == "pending" => {
            let chosen = kind_of(kind).ok_or("unknown kind")?;
            let page = pending_page(&mut exec, &scope, chosen, caller, now.parse()?).await?;
            writeln!(
                out,
                "pending rows={} skipped={} truncated={}",
                page.rows.len(),
                page.skipped,
                page.truncated
            )?;
        }
        _ => writeln!(out, "{USAGE}")?,
    }
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [settings, tenant, command @ ..] if !command.is_empty() => {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            match runtime.block_on(scenario(Path::new(settings), tenant, command)) {
                Ok(()) => Ok(ExitCode::SUCCESS),
                Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
            }
        }
        _ => writeln!(stderr(), "{USAGE}").map(|()| ExitCode::FAILURE),
    }
}
