//! Usage: sla_api <module.yaml> <pg.yaml>. Serves the stored SLA report routes through core-api over one PostgreSQL connection.

use core_api::config::DEFAULT_LOG_LEVEL;
use core_api::logging::reloadable_dispatch;
use core_api::server::{new_listener, run_loaded, stop_listener};
use core_api::types::SharedListener;
use core_config::load::load_module;
use core_pg::connect::connect_with_driver;
use core_pg::settings::load_settings;
use sla_report::api::{new_state, sla_access, sla_document, sla_router, MAX_CONCURRENT_READS};
use sla_report::session::pg_rows_fn;
use std::error::Error;
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const SHUTDOWN_GRACE_SECONDS: u64 = 5;


const STATEMENT_SECONDS: u64 = 10;


const USAGE: &str = "usage: sla_api <module.yaml> <pg.yaml>";


async fn stop_on_interrupt(listener: SharedListener) {
    match tokio::signal::ctrl_c().await {
        Ok(()) => stop_listener(&listener, Some(Duration::from_secs(SHUTDOWN_GRACE_SECONDS))),
        Err(error) => tracing::error!(%error, "cannot listen for the interrupt signal"),
    }
}


async fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let module_file = arguments.first().ok_or(USAGE)?;
    let pg_file = arguments.get(1).ok_or(USAGE)?;
    let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
    tracing::dispatcher::set_global_default(dispatch)?;
    let loaded = load_module(Path::new(module_file))?;
    let settings = load_settings(Path::new(pg_file))?;
    let (client, _driver) = connect_with_driver(&settings).await?;
    let state = new_state(pg_rows_fn(Arc::new(client), Duration::from_secs(STATEMENT_SECONDS)), MAX_CONCURRENT_READS);
    let listener = new_listener();
    tokio::spawn(stop_on_interrupt(listener.clone()));
    run_loaded(
        Path::new(module_file),
        loaded,
        (sla_router(state), sla_access(), vec![sla_document()]),
        &[],
        listener,
        Some(log),
        Vec::new(),
    )
    .await?;
    Ok(())
}


#[tokio::main]
async fn main() -> std::io::Result<ExitCode> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments).await {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
