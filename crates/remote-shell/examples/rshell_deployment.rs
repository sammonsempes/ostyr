//! Usage: `rshell_deployment <pg.yaml> <tenant> migrate <count or all> | create <requester> <deployment> <digest> <now> | consume <id> <requester> <deployment> <digest> <now> | plain <id> <requester> <now> | read <id>`; the live proof of the deployment request.
use agent_command::sign::os_random;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::deployment_request::{consume_deployment_request, create_deployment_request, read_deployment_request};
use remote_shell::deployment_request_model::{DeploymentBinding, NewDeploymentRequest};
use remote_shell::error::StoreError;
use remote_shell::request::consume_request;
use remote_shell::request_model::RequestKind;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::Statement;
use remote_shell::types::Row;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_deployment <pg.yaml> <tenant> migrate <count or all> | create <requester> <deployment> <digest> <now> \
    | consume <id> <requester> <deployment> <digest> <now> | plain <id> <requester> <now> | read <id>";


const DEADLINE: Duration = Duration::from_secs(30);


async fn execute(client: &Client, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    pg_execute(client, DEADLINE, scope, statement).await
}


async fn scenario(settings_file: &Path, tenant: &str, command: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let client = connect(&settings).await?;
    let scope = tenant_scope(tenant)?;
    let mut exec = |bound: &TenantScope, statement: Statement| execute(&client, bound.clone(), statement);
    let mut out = stdout();
    match command {
        [verb, wanted] if verb == "migrate" => {
            let count = if wanted == "all" { MIGRATIONS.len() } else { wanted.parse()? };
            let plan = MIGRATIONS.get(..count).ok_or("no such migration count")?;
            let applied = migrate(&client, MIGRATION_NAMESPACE, plan, DEADLINE).await?;
            writeln!(out, "applied {} {applied:?}", applied.len())?;
        }
        [verb, requester, deployment, digest, now] if verb == "create" => {
            let new = NewDeploymentRequest {
                requester,
                deployment,
                digest,
            };
            let created = create_deployment_request(&mut exec, &scope, &new, now.parse()?, os_random).await?;
            writeln!(out, "created {}", created.request_id)?;
        }
        [verb, id, requester, deployment, digest, now] if verb == "consume" => {
            let binding = DeploymentBinding { deployment, digest };
            let used = consume_deployment_request(&mut exec, &scope, id, requester, &binding, now.parse()?).await?;
            writeln!(
                out,
                "consumed {} deployment={} digest={}",
                used.request.request_id, used.request.asset, used.digest
            )?;
        }
        [verb, id, requester, now] if verb == "plain" => {
            let used = consume_request(&mut exec, &scope, id, requester, RequestKind::Deployment, now.parse()?).await?;
            writeln!(out, "consumed {}", used.request_id)?;
        }
        [verb, id] if verb == "read" => {
            let found = read_deployment_request(&mut exec, &scope, id).await?;
            writeln!(out, "{found:?}")?;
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
