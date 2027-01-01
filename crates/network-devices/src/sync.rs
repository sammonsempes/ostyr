use crate::cmdb_write::write_devices;
use crate::devices::name_ok;
use crate::error::SyncError;
use crate::load::load_devices;
use crate::model::{Device, LoadResult};
use crate::plan::polling_plan;
use crate::types::{OpenFuture, OpenerFn};
use alerts::backend::{lease, MAX_CONNECTIONS};
use alerts::model::Lease;
use alerts::settings::open_pg_engine_from;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use cmdb::backend::ACTOR;
use cmdb::model::Limits;
use cmdb::pg::pg_executor;
use cmdb::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use cmdb::types::Executor;
use core_config::load::load_module;
use core_pg::migrate::migrate_now;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;


pub const MAX_MISSING_NAMES: usize = 100;


/// Opens the lease of the module file's PostgreSQL and brings the alerts and CMDB schemas up to date.
pub async fn open_lease(module_file: &str) -> Result<Lease, SyncError> {
    let loaded = load_module(Path::new(module_file))?;
    let (opened, _pg_file) = open_pg_engine_from(Path::new(module_file), &loaded, core_api::server::new_listener(), ACTOR)?;
    let engine = Arc::new(opened);
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let held = lease(&engine, &permits).await?;
    migrate_now(&held.client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, held.deadline).await?;
    migrate_now(&held.client, MIGRATION_NAMESPACE, &MIGRATIONS, held.deadline).await?;
    Ok(held)
}


/// The production opener: a function pointer so tests pass their own.
pub fn open_postgres(module_file: &str) -> OpenFuture<'_> {
    Box::pin(open_lease(module_file))
}


/// Prints the devices, the load warnings and the polling plan.
pub fn print_loaded(loaded: &LoadResult, out: &mut dyn Write) -> Result<(), SyncError> {
    for device in &loaded.devices {
        writeln!(
            out,
            "device {} tenant {} kind {:?} addresses {:?} agent {}",
            device.name, device.tenant, device.kind, device.addresses, device.agent_managed
        )?;
    }
    for warning in &loaded.warnings {
        writeln!(out, "warning: {warning}")?;
    }
    for entry in polling_plan(&loaded.devices) {
        writeln!(
            out,
            "poll {} {} {:?} credentials {}",
            entry.tenant, entry.name, entry.version, entry.credentials
        )?;
    }
    Ok(())
}


/// The devices the store knows and the files no longer name: at most `MAX_MISSING_NAMES` names, a stored name that is no device name only counted.
pub fn print_missing(tenant: &str, missing: &[String], out: &mut dyn Write) -> Result<(), SyncError> {
    if !missing.is_empty() {
        writeln!(out, "tenant {tenant}: {} device(s) known and no longer in the files:", missing.len())?;
        let printable: Vec<&String> = missing.iter().filter(|name| name_ok(name)).collect();
        for name in printable.iter().take(MAX_MISSING_NAMES) {
            writeln!(out, "  {name}")?;
        }
        let others = printable.len().saturating_sub(MAX_MISSING_NAMES);
        if others > 0 {
            writeln!(out, "  and {others} more")?;
        }
        let hidden = missing.len() - printable.len();
        if hidden > 0 {
            writeln!(out, "  {hidden} name(s) not printable")?;
        }
    }
    Ok(())
}


/// Writes the devices through the executor, prints one line per tenant and returns the number of tenants not fully written.
pub async fn sync_report(executor: Executor<'_, '_>, devices: &[Device], now_micros: u64, out: &mut dyn Write) -> Result<usize, SyncError> {
    let report = write_devices(executor, devices, &Default::default(), &Limits::default(), now_micros).await;
    for (tenant, tenant_report) in &report.tenants {
        writeln!(
            out,
            "cmdb tenant {tenant}: created {} updated {} unchanged {} refused {} alerts {} failed {}",
            tenant_report.created,
            tenant_report.updated,
            tenant_report.unchanged,
            tenant_report.refused,
            tenant_report.alerts_inserted,
            tenant_report.failed.unwrap_or("no")
        )?;
        for name in &tenant_report.agent_hosts {
            writeln!(
                out,
                "warning: tenant {tenant} device {name} is declared without an agent but a CMDB host reports its address"
            )?;
        }
        print_missing(tenant, &tenant_report.missing, out)?;
    }
    Ok(report.tenants.values().filter(|tenant_report| tenant_report.failed.is_some()).count())
}


/// Microseconds since the Unix epoch; a clock before it or beyond the range of a `u64` is an error.
pub fn micros_of(now: SystemTime) -> Result<u64, SyncError> {
    Ok(u64::try_from(now.duration_since(UNIX_EPOCH)?.as_micros())?)
}


/// `ostyr-netdev-sync <devices directory> <module.yaml>`: loads the directory, prints it, writes it into the CMDB; failure when any tenant was not fully written.
pub async fn sync_command(arguments: &[String], out: &mut dyn Write, opener: OpenerFn) -> Result<ExitCode, SyncError> {
    let (directory, module_file) = match arguments {
        [directory, module_file] => Ok((directory, module_file)),
        _ => Err(SyncError::Usage),
    }?;
    let loaded = load_devices(Path::new(directory))?;
    print_loaded(&loaded, out)?;
    if loaded.devices.is_empty() {
        writeln!(out, "no device in {directory}: nothing written")?;
        Ok(ExitCode::FAILURE)
    } else {
        write_loaded(&loaded.devices, module_file, out, opener).await
    }
}


/// Opens the database, writes the devices and turns the number of failed tenants into the exit code.
pub async fn write_loaded(devices: &[Device], module_file: &str, out: &mut dyn Write, opener: OpenerFn) -> Result<ExitCode, SyncError> {
    let held = opener(module_file).await?;
    let executor = pg_executor(&held.client, held.deadline);
    let now_micros = micros_of(SystemTime::now())?;
    let failed = sync_report(&executor, devices, now_micros, out).await?;
    if failed == 0 {
        Ok(ExitCode::SUCCESS)
    } else {
        writeln!(out, "{failed} tenant(s) not fully written")?;
        Ok(ExitCode::FAILURE)
    }
}


/// The exit code of a run; an error is written to `err` and counts as a failure.
pub fn exit_of(result: Result<ExitCode, SyncError>, err: &mut dyn Write) -> ExitCode {
    match result {
        Ok(code) => code,
        Err(error) => {
            if writeln!(err, "{error}").is_err() {
                tracing::warn!("the error report could not be written");
            }
            ExitCode::FAILURE
        }
    }
}


/// The binary's whole body: a stderr log subscriber, then the command against the real PostgreSQL.
pub async fn main_exit(arguments: Vec<String>) -> ExitCode {
    let installed = tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(stderr).finish()).is_ok();
    if !installed {
        tracing::warn!("a log subscriber was already installed");
    }
    exit_of(sync_command(&arguments, &mut stdout(), open_postgres).await, &mut stderr())
}
