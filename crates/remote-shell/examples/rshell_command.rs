//! Usage: `rshell_command <pg.yaml> <tenant> create <requester> <asset> <ticket> <action> <digest> <summary> <now> | consume <id> <requester> <asset> <action> <digest> <now> | read <id> | pending <caller> <now>`; the live proof of the command request.
use agent_command::sign::os_random;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::command_request::{command_pending_page, consume_command_request, create_command_request, read_command_request};
use remote_shell::command_request_model::{CommandBinding, NewCommandRequest};
use remote_shell::error::StoreError;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::Statement;
use remote_shell::types::Row;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_command <pg.yaml> <tenant> create <requester> <asset> <ticket> <action> <digest> <summary> <now> \
    | consume <id> <requester> <asset> <action> <digest> <now> | read <id> | pending <caller> <now>";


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
        [verb, requester, asset, ticket, action, digest, summary, now] if verb == "create" => {
            let new = NewCommandRequest {
                requester,
                asset,
                ticket,
                action,
                digest,
                summary,
            };
            let id = create_command_request(&mut exec, &scope, &new, now.parse()?, os_random).await?;
            writeln!(out, "created {id}")?;
        }
        [verb, id, requester, asset, action, digest, now] if verb == "consume" => {
            let binding = CommandBinding { asset, action, digest };
            let used = consume_command_request(&mut exec, &scope, id, requester, &binding, now.parse()?).await?;
            writeln!(out, "consumed {} action={} digest={}", used.request.request_id, used.action, used.digest)?;
        }
        [verb, id] if verb == "read" => {
            let found = read_command_request(&mut exec, &scope, id).await?;
            writeln!(out, "{found:?}")?;
        }
        [verb, caller, now] if verb == "pending" => {
            let page = command_pending_page(&mut exec, &scope, caller, now.parse()?).await?;
            writeln!(out, "rows={} skipped={} truncated={}", page.rows.len(), page.skipped, page.truncated)?;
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
