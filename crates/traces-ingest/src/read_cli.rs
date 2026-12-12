use crate::read::{fetch_trace, load_read_settings, trace_sql, READ_DEADLINE};
use crate::read_model::{parse_trace_query, TraceError};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use std::io::{self, Write};
use std::path::Path;
use thiserror::Error;


pub const USAGE: &str = "usage: trace_read <settings.yaml> <tenant> <trace=hex> <retention_seconds>";


#[derive(Debug, Error)]
pub enum ReadCliError {
    #[error("{USAGE}")]
    Usage,
    #[error("the tenant is not valid")]
    Tenant(#[source] PgError),
    #[error("the retention is not a number")]
    Retention,
    #[error("the read failed: {0}")]
    Read(#[from] TraceError),
    #[error("the reply could not be written")]
    Output(#[from] io::Error),
    #[error("the reply could not be encoded")]
    Encode(#[from] serde_json::Error),
}


pub fn run_read(settings: &str, tenant: &str, query: &str, retention: &str, now_seconds: u64, out: &mut dyn Write) -> Result<(), ReadCliError> {
    let scope = tenant_scope(tenant).map_err(ReadCliError::Tenant)?;
    let retention_seconds = retention.parse::<u64>().map_err(|_source| ReadCliError::Retention)?;
    let trace = parse_trace_query(Some(query))?;
    let loaded = load_read_settings(Path::new(settings))?;
    let reply = fetch_trace(&loaded, &trace_sql(&scope, &trace, now_seconds, retention_seconds)?, READ_DEADLINE)?;
    writeln!(out, "{}", serde_json::to_string(&reply)?)?;
    Ok(())
}


pub fn run_read_cli(args: &[String], now_seconds: u64, out: &mut dyn Write) -> Result<(), ReadCliError> {
    match args {
        [settings, tenant, query, retention] => run_read(settings, tenant, query, retention, now_seconds, out),
        _ => Err(ReadCliError::Usage),
    }
}
