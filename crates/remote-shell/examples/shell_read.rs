//! Usage: `shell_read <pg.yaml> <dir> <audit.log> <tenant> <session> <reader>`; an audited read of one recording: its frame count, its final hash and the register's verdict, never its content.
use core_audit::log::open_file_log;
use core_pg::connect::connect;
use core_pg::scope::{tenant_scope, TenantScope};
use core_pg::settings::parse_settings;
use remote_shell::api::hex;
use remote_shell::backend::pg_execute;
use remote_shell::recording_files::open_recording_dir;
use remote_shell::recording_read::{prove_recording, read_recording_file};
use remote_shell::recording_read_model::{HashVerdict, ReadParts};
use remote_shell::store_model::Statement;
use remote_shell::types::StoreFuture;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use time::OffsetDateTime;


const USAGE: &str = "usage: shell_read <pg.yaml> <dir> <audit.log> <tenant> <session> <reader>";


const DEADLINE: Duration = Duration::from_secs(30);


fn print_proof(args: &[String]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let [settings_file, directory, audit_file, tenant, session, reader] = args else {
        Err(USAGE)?
    };
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let client = std::sync::Arc::new(runtime.block_on(connect(&settings))?);
    let dir = open_recording_dir(Path::new(directory))?;
    let audit = open_file_log(Path::new(audit_file))?;
    let scope = tenant_scope(tenant)?;
    let mut exec = move |bound: &TenantScope, wanted: Statement| -> StoreFuture {
        let (held, owned) = (std::sync::Arc::clone(&client), bound.clone());
        Box::pin(async move { pg_execute(&held, DEADLINE, owned, wanted).await })
    };
    let parts = ReadParts {
        dir: &dir,
        exec: &mut exec,
        audit: &audit,
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let opened = runtime.block_on(read_recording_file(parts, &scope, session, reader, now))?;
    let proof = prove_recording(opened)?;
    writeln!(
        stdout(),
        "frames={} final_hash={} register={:?}",
        proof.frames,
        hex(&proof.final_hash),
        proof.verdict
    )?;
    Ok(if proof.verdict == HashVerdict::Mismatch {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match print_proof(&args) {
        Ok(code) => Ok(code),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
