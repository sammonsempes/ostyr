use core_pg::connect::connect;
use core_pg::error::{reduce, PgError};
use core_pg::query::scoped_query;
use core_pg::scope::TenantScope;
use core_pg::settings::parse_settings;
use hunt_packs::coverage::{FindingsRow, RunRow};
use hunt_packs::indicator::coverage_indicator;
use hunt_packs::packs::load_packs_partial;
use hunt_packs::store::{Param, STATEMENT_DEADLINE};
use std::io::{stderr, stdout, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row};


const USAGE: &str = "usage: hunt_indicator <pg-settings.yaml> <packs-dir> <tenant> <now-seconds>";


const MICROS_PER_SECOND: u64 = 1_000_000;


const KIND_COLUMN: usize = 0;


const ID_COLUMN: usize = 1;


const VALUE_COLUMN: usize = 2;


const MATCHES_COLUMN: usize = 3;


const SATURATED_COLUMN: usize = 4;


const NEGATIVE_COLUMN: usize = 5;


async fn query_rows(client: &Client, scope: &TenantScope, sql: &'static str, params: Vec<Param>, deadline: Duration) -> Result<Vec<Row>, PgError> {
    let boxed: Vec<Box<dyn ToSql + Sync>> = params
        .into_iter()
        .map(|param| -> Box<dyn ToSql + Sync> {
            match param {
                Param::Text(text) => Box::new(text),
                Param::Int(number) => Box::new(number),
                Param::TextArray(items) => Box::new(items),
            }
        })
        .collect();
    let refs: Vec<&(dyn ToSql + Sync)> = boxed.iter().map(|value| value.as_ref() as &(dyn ToSql + Sync)).collect();
    scoped_query(client, scope, sql, &refs, deadline).await
}


fn run_row(row: &Row) -> Result<RunRow, PgError> {
    Ok(RunRow {
        kind: row.try_get(KIND_COLUMN).map_err(reduce)?,
        pack_id: row.try_get(ID_COLUMN).map_err(reduce)?,
        value: row.try_get(VALUE_COLUMN).map_err(reduce)?,
    })
}


fn findings_row(row: &Row) -> Result<FindingsRow, PgError> {
    Ok(FindingsRow {
        kind: row.try_get(KIND_COLUMN).map_err(reduce)?,
        pack_id: row.try_get(ID_COLUMN).map_err(reduce)?,
        windows: row.try_get(VALUE_COLUMN).map_err(reduce)?,
        matches: row.try_get(MATCHES_COLUMN).map_err(reduce)?,
        saturated: row.try_get(SATURATED_COLUMN).map_err(reduce)?,
        negative: row.try_get(NEGATIVE_COLUMN).map_err(reduce)?,
    })
}


async fn scenario(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let [settings_file, dir, tenant, now_seconds] = args else { Err(USAGE)? };
    let deadline = STATEMENT_DEADLINE;
    let now_micros = now_seconds.parse::<u64>()?.checked_mul(MICROS_PER_SECOND).ok_or(USAGE)?;
    let settings = parse_settings(&std::fs::read_to_string(settings_file)?, settings_file)?;
    let set = load_packs_partial(Path::new(dir))?;
    let client = connect(&settings).await?;
    let mut runs_exec = |scope: &TenantScope, sql: &'static str, params: Vec<Param>| {
        let client_ref = &client;
        let bound = scope.clone();
        async move {
            query_rows(client_ref, &bound, sql, params, deadline)
                .await?
                .iter()
                .map(run_row)
                .collect::<Result<Vec<_>, _>>()
        }
    };
    let mut findings_exec = |scope: &TenantScope, sql: &'static str, params: Vec<Param>| {
        let client_ref = &client;
        let bound = scope.clone();
        async move {
            query_rows(client_ref, &bound, sql, params, deadline)
                .await?
                .iter()
                .map(findings_row)
                .collect::<Result<Vec<_>, _>>()
        }
    };
    let outcome = coverage_indicator(&mut runs_exec, &mut findings_exec, tenant, &set, now_micros).await?;
    writeln!(stdout(), "{outcome:?}")?;
    Ok(())
}


fn main() -> std::io::Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match runtime.block_on(scenario(&args)) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
    }
}
