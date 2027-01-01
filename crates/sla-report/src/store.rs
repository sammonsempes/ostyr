//! Finished reports in PostgreSQL: one plpgsql function stores, caps and evicts under a per-tenant advisory lock.

use crate::error::StoreError;
use crate::model::{NewReport, StoreOutcome};
use crate::types::ExecFn;
use core_pg::error::PgError;
use core_pg::migrate::Migration;
use core_pg::scope::{tenant_of, TenantScope};


pub const MIGRATION_NAMESPACE: &str = "sla_report";


pub const MIGRATIONS: [Migration; 1] = [Migration {
    version: "sla_report_0001",
    sql: include_str!("../sql/sla_report_0001.sql"),
}];


/// Largest stored body in bytes of `to_json`; a larger one is refused, never cut. The table CHECK holds the same number.
pub const MAX_BODY_BYTES: usize = 1_048_576;


pub const DEFAULT_MAX_REPORTS: u64 = 1_000;


pub const MAX_REPORTS_LIMIT: u64 = 10_000;


pub const OUTCOME_STORED: &str = "stored";


pub const OUTCOME_ALREADY: &str = "already_stored";


pub const OUTCOME_CONFLICT: &str = "conflict";


/// Params: `$1` tenant, `$2` report id, `$3` definition id, `$4` period start, `$5` period end, `$6` body, `$7` cap.
pub const STORE_SQL: &str = "SELECT outcome, evicted FROM sla_report_store($1, $2, $3, $4::text::bigint, $5::text::bigint, $6, $7::text::bigint)";


pub fn default_max_reports() -> u64 {
    DEFAULT_MAX_REPORTS
}


pub fn decode_store_row(rows: &[Vec<String>]) -> Result<StoreOutcome, StoreError> {
    let cells = match rows {
        [row] => row.as_slice(),
        _ => &[],
    };
    match cells {
        [outcome, evicted] if outcome == OUTCOME_STORED => Ok(StoreOutcome::Stored {
            evicted: evicted.parse().map_err(|_error| StoreError::BadRow)?,
        }),
        [outcome, _evicted] if outcome == OUTCOME_ALREADY => Ok(StoreOutcome::AlreadyStored { conflict: false }),
        [outcome, _evicted] if outcome == OUTCOME_CONFLICT => Ok(StoreOutcome::AlreadyStored { conflict: true }),
        _ => Err(StoreError::BadRow),
    }
}


/// The tenant and the body size are checked before any statement; a cap above `MAX_REPORTS_LIMIT` is lowered to it.
pub fn store_report(exec: &ExecFn<'_>, scope: &TenantScope, report: &NewReport, cap: u64) -> Result<StoreOutcome, StoreError> {
    (tenant_of(scope) == report.tenant).then_some(()).ok_or(StoreError::TenantMismatch)?;
    (report.body.len() <= MAX_BODY_BYTES).then_some(()).ok_or(StoreError::TooLarge {
        bytes: report.body.len(),
        max: MAX_BODY_BYTES,
    })?;
    let params = vec![
        report.report_id.clone(),
        report.definition_id.clone(),
        report.start.to_string(),
        report.end.to_string(),
        report.body.clone(),
        cap.min(MAX_REPORTS_LIMIT).to_string(),
    ];
    decode_store_row(&exec(STORE_SQL, params)?)
}


/// Every database failure becomes a fixed variant: only a checked SQLSTATE survives, never the driver error or its text.
pub fn store_failure(error: &PgError) -> StoreError {
    match error {
        PgError::Server { code, .. } => StoreError::Database { code: code.clone() },
        PgError::ConnectTimeout { .. } | PgError::StatementTimeout { .. } | PgError::ClientDeadline { .. } => StoreError::Deadline,
        _ => StoreError::Unavailable,
    }
}


/// Fixed category of a store failure for the log line.
pub fn store_category(error: &StoreError) -> &'static str {
    match error {
        StoreError::TooLarge { .. } => "store_too_large",
        _ => "store",
    }
}
