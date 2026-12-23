//! Usage: `rshell_approval <pg.yaml> <tenant> record <id> <kind> <approver> <now> | evidence <id> <kind> <now> | purge <now>`; the live proof of the approval store.
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::approval::{evidence_of, purge_approvals, record_approval};
use remote_shell::approval_model::ApproverStanding;
use remote_shell::backend::pg_execute;
use remote_shell::error::StoreError;
use remote_shell::open::AccessKind;
use remote_shell::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use remote_shell::store_model::Statement;
use remote_shell::types::Row;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_approval <pg.yaml> <tenant> record <id> <kind> <approver> <now> | evidence <id> <kind> <now> | purge <now>";


const DEADLINE: Duration = Duration::from_secs(30);


async fn execute(client: &Client, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    pg_execute(client, DEADLINE, scope, statement).await
}


fn kind_named(name: &str) -> Result<AccessKind, &'static str> {
    match name {
        "shell" => Ok(AccessKind::Shell),
        "desktop" => Ok(AccessKind::Desktop),
        "command" => Ok(AccessKind::Command),
        "deployment" => Ok(AccessKind::Deployment),
        _ => Err("unknown kind"),
    }
}


fn every_approver_holds_the_role(_tenant: &str, _approver: &str) -> ApproverStanding {
    ApproverStanding {
        roles: vec!["approver".to_owned()],
        sessions_valid_after: None,
    }
}


async fn scenario(settings_file: &Path, tenant: &str, command: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, &settings_file.display().to_string())?;
    let client = connect(&settings).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, DEADLINE).await?;
    let scope = tenant_scope(tenant)?;
    let mut exec = |bound: &TenantScope, statement: Statement| execute(&client, bound.clone(), statement);
    let mut out = stdout();
    match command {
        [verb, id, kind, approver, now] if verb == "record" => {
            let approval = record_approval(&mut exec, &scope, id, kind_named(kind)?, approver, now.parse()?).await?;
            writeln!(
                out,
                "approved {} by {} at {}",
                approval.request_id, approval.approver, approval.approved_at
            )?;
        }
        [verb, id, kind, now] if verb == "evidence" => {
            let evidence = evidence_of(
                &mut exec,
                &scope,
                id,
                kind_named(kind)?,
                None,
                &every_approver_holds_the_role,
                now.parse()?,
            )
            .await?;
            let names: Vec<&str> = evidence.approvals.iter().map(|approval| approval.approver.as_str()).collect();
            writeln!(
                out,
                "approvals={} approvers={} roles={}",
                evidence.approvals.len(),
                names.join(","),
                evidence.approver_roles.len()
            )?;
        }
        [verb, now] if verb == "purge" => {
            writeln!(out, "purged {}", purge_approvals(&mut exec, &scope, now.parse()?).await?)?;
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
