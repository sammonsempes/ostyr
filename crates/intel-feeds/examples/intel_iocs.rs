//! Usage: intel_iocs <listen-addr> <tenant> <url> <user> <password-file> <ca-file or -> <database> <table>. Serves `GET /intel/iocs` for one fixed tenant, no login: a lab driver.

use axum::{Extension, Router};
use core_api::model::ApiIdentity;
use intel_feeds::api::{intel_router, ioc_backend, ioc_page, MAX_IOC_READS};
use intel_feeds::export_config::ExportReader;
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{stderr, Write};
use std::process::ExitCode;
use std::sync::Arc;
use tokio::net::TcpListener;


const ARGUMENT_COUNT: usize = 8;


const TIMEOUT_MS: u64 = 10_000;


const NO_CA: &str = "-";


const USAGE: &str = "usage: intel_iocs <listen-addr> <tenant> <url> <user> <password-file> <ca-file or -> <database> <table>";


async fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let parts: &[String; ARGUMENT_COUNT] = arguments.try_into().map_err(|_| USAGE)?;
    let [address, tenant, url, user, password_file, ca_file, database, table] = parts;
    let reader = ExportReader {
        url: url.clone(),
        user: user.clone(),
        password_file: password_file.into(),
        ca_file: (ca_file != NO_CA).then(|| ca_file.into()),
        database: database.clone(),
        table: table.clone(),
        timeout_ms: TIMEOUT_MS,
    };
    let readers: BTreeMap<String, ExportReader> = [(tenant.clone(), reader)].into();
    let backend = ioc_backend(readers, &[], ioc_page, MAX_IOC_READS)?;
    let identity = Arc::new(ApiIdentity {
        module: "intel".to_owned(),
        tenant: tenant.clone(),
        generation: 1,
    });
    let router: Router = intel_router(backend).layer(Extension(identity));
    let listener = TcpListener::bind(address).await?;
    axum::serve(listener, router).await?;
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
