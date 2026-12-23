//! Usage: `rshell_retention sql <due | mark | kept | abandoned> | sweep <pg.yaml> <dir> <audit.log> <now> <tenant>... | stale <pg.yaml> <dir> <now> <tenant>`; one retention tick, or one sweep of abandoned sessions, over the real store, for the live proof.
use core_audit::log::open_file_log;
use core_pg::connect::connect;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::bridge::close_stale;
use remote_shell::bridge_model::StaleParts;
use remote_shell::open_store::CLOSE_ABANDONED_SQL;
use remote_shell::policy::ValidatedPolicy;
use remote_shell::recording_files::open_recording_dir;
use remote_shell::retention::{sweep_recordings, DUE_SQL, KEPT_IDS_SQL, MARK_DELETED_SQL};
use remote_shell::retention_model::SweepParts;
use remote_shell::serve::list_page;
use remote_shell::store::MAX_PAGE;
use remote_shell::store_model::{ListFilter, Statement};
use remote_shell::types::{Seconds, StoreFuture, SweepGate};
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::Client;


const USAGE: &str = "usage: rshell_retention sql <due | mark | kept | abandoned> | sweep <pg.yaml> <dir> <audit.log> <now> <tenant>... | stale <pg.yaml> <dir> <now> <tenant>";


const DEADLINE: Duration = Duration::from_secs(30);


fn register_link(client: Arc<Client>) -> impl FnMut(&TenantScope, Statement) -> StoreFuture + Send {
    move |scope: &TenantScope, wanted: Statement| -> StoreFuture {
        let (held, bound) = (Arc::clone(&client), scope.clone());
        Box::pin(async move { pg_execute(&held, DEADLINE, bound, wanted).await })
    }
}


/// Lists the tenant's open rows and closes the stale ones, as the platform's tick does.
fn stale(settings_file: &str, directory: &str, now: Seconds, tenant: &str) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let mut exec = register_link(Arc::new(runtime.block_on(connect(&settings))?));
    let dir = open_recording_dir(Path::new(directory))?;
    let scope = tenant_scope(tenant)?;
    let open_only = ListFilter {
        open_only: true,
        ..ListFilter::default()
    };
    let page = runtime.block_on(list_page(&mut exec, &scope, &open_only, None, MAX_PAGE))?;
    let parts = StaleParts { dir: &dir, exec: &mut exec };
    let swept = runtime.block_on(close_stale(parts, &scope, &page.rows, &ValidatedPolicy::default(), now));
    Ok(writeln!(stdout(), "stale {tenant} {swept:?}")?)
}


fn sweep(settings_file: &str, directory: &str, audit_file: &str, now: Seconds, tenants: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let client = Arc::new(runtime.block_on(connect(&settings))?);
    let dir = open_recording_dir(Path::new(directory))?;
    let audit = open_file_log(Path::new(audit_file))?;
    let gate = SweepGate::default();
    let scopes = tenants
        .iter()
        .map(|tenant| tenant_scope(tenant))
        .collect::<Result<Vec<TenantScope>, _>>()?;
    let mut exec = register_link(client);
    let parts = SweepParts {
        gate: &gate,
        dir: &dir,
        exec: &mut exec,
        audit: &audit,
    };
    let outcome = runtime.block_on(sweep_recordings(parts, &scopes, now))?;
    for swept in &outcome.tenants {
        writeln!(stdout(), "swept {} {:?}", swept.tenant, swept.result)?;
    }
    writeln!(stdout(), "orphans {:?}", outcome.orphans)?;
    Ok(())
}


fn dispatch(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [verb, name] if verb == "sql" => {
            let found = [
                ("due", DUE_SQL),
                ("mark", MARK_DELETED_SQL),
                ("kept", KEPT_IDS_SQL),
                ("abandoned", CLOSE_ABANDONED_SQL),
            ];
            let (_name, sql) = found.iter().find(|(known, _sql)| known == name).ok_or(USAGE)?;
            Ok(writeln!(stdout(), "{sql}")?)
        }
        [verb, settings, directory, audit, now, tenants @ ..] if verb == "sweep" => sweep(settings, directory, audit, now.parse()?, tenants),
        [verb, settings, directory, now, tenant] if verb == "stale" => stale(settings, directory, now.parse()?, tenant),
        _ => Err(USAGE.into()),
    }
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
