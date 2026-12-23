//! Usage: `rshell_retention sql <due | mark | kept> | sweep <pg.yaml> <dir> <audit.log> <now> <tenant>...`; one retention tick over the real store and audit log, for the live proof.
use core_audit::log::open_file_log;
use core_pg::connect::connect;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::backend::pg_execute;
use remote_shell::recording_files::open_recording_dir;
use remote_shell::retention::{sweep_recordings, DUE_SQL, KEPT_IDS_SQL, MARK_DELETED_SQL};
use remote_shell::retention_model::SweepParts;
use remote_shell::store_model::Statement;
use remote_shell::types::{Seconds, StoreFuture, SweepGate};
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;


const USAGE: &str = "usage: rshell_retention sql <due | mark | kept> | sweep <pg.yaml> <dir> <audit.log> <now> <tenant>...";


const DEADLINE: Duration = Duration::from_secs(30);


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
    let mut exec = move |scope: &TenantScope, wanted: Statement| -> StoreFuture {
        let (held, bound) = (Arc::clone(&client), scope.clone());
        Box::pin(async move { pg_execute(&held, DEADLINE, bound, wanted).await })
    };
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
            let found = [("due", DUE_SQL), ("mark", MARK_DELETED_SQL), ("kept", KEPT_IDS_SQL)];
            let (_name, sql) = found.iter().find(|(known, _sql)| known == name).ok_or(USAGE)?;
            Ok(writeln!(stdout(), "{sql}")?)
        }
        [verb, settings, directory, audit, now, tenants @ ..] if verb == "sweep" => sweep(settings, directory, audit, now.parse()?, tenants),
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
