//! One triage record per reported message, per tenant; the caps are enforced by the store at commit (migration trigger).

use crate::model::Triage;
use crate::report_error::ReportError;
use crate::triage::REPORTER_FORWARD;
use alerts::types::Executor;
use core_pg::error::PgError;
use core_pg::migrate::Migration;
use core_pg::scope::TenantScope;
use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};


pub const MIGRATION_NAMESPACE: &str = "phishing";


pub const MIGRATIONS: [Migration; 1] = [Migration {
    version: "phishing_0001",
    sql: include_str!("../migrations/001_phishing_reports.sql"),
}];


pub const INSERT_SQL: &str = "INSERT INTO phishing_reports (tenant, id, received_micros, reporter_key, record) \
VALUES ($1::text, $2, $3::text::bigint, $4, $5::text::jsonb) ON CONFLICT (tenant, id) DO NOTHING RETURNING id";


pub const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;


pub const MAX_REPORTS_PER_TENANT: usize = 2000;


pub const MAX_REPORTS_PER_REPORTER: usize = 200;


pub const MAX_REPORTER_KEY_BYTES: usize = 320;


pub const UNVERIFIED_REPORTER: &str = "unverified";


pub const SQLSTATE_TENANT_FULL: &str = "PH001";


pub const SQLSTATE_REPORTER_FULL: &str = "PH002";


pub const SQLSTATE_UNSTORABLE: &str = "22P05";


/// The id of a record: SHA-256 over the length-prefixed tenant and the raw bytes, so another tenant posting the same bytes gets another id.
pub fn report_id(tenant: &str, raw: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update((tenant.len() as u64).to_be_bytes());
    hasher.update(tenant.as_bytes());
    hasher.update(raw);
    HEXLOWER.encode(&hasher.finalize())
}


/// The verified forwarder's address in lower case; every other record shares the one `unverified` bucket.
pub fn reporter_key(triage: &Triage) -> String {
    let verified = (triage.reporter == REPORTER_FORWARD)
        .then(|| triage.levels.first().and_then(|level| level.sender.as_deref()))
        .flatten()
        .map(str::to_ascii_lowercase)
        .filter(|address| !address.is_empty() && address.len() <= MAX_REPORTER_KEY_BYTES);
    verified.unwrap_or_else(|| UNVERIFIED_REPORTER.to_owned())
}


/// One record to store: its id, the time, the sub-cap key and the record as JSON text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReport {
    pub id: String,
    pub received_micros: i64,
    pub reporter_key: String,
    pub record: String,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    Created,
    Existing,
}


/// The refusal a SQLSTATE of the cap trigger or of jsonb stands for.
pub fn refusal_of(error: PgError) -> ReportError {
    match &error {
        PgError::Server { code, .. } if code == SQLSTATE_TENANT_FULL => ReportError::TenantFull,
        PgError::Server { code, .. } if code == SQLSTATE_REPORTER_FULL => ReportError::ReporterFull,
        PgError::Server { code, .. } if code == SQLSTATE_UNSTORABLE => ReportError::Unstorable,
        _ => ReportError::Pg(error),
    }
}


/// A new row answers its id; no row means the same message is already stored for this tenant.
pub async fn insert_report(executor: Executor<'_, '_>, scope: &TenantScope, report: &NewReport) -> Result<Stored, ReportError> {
    (report.record.len() <= MAX_RECORD_BYTES)
        .then_some(())
        .ok_or(ReportError::RecordTooLarge)?;
    let parameters = vec![
        report.id.clone(),
        report.received_micros.to_string(),
        report.reporter_key.clone(),
        report.record.clone(),
    ];
    let rows = executor(scope.clone(), INSERT_SQL, parameters).await.map_err(refusal_of)?;
    Ok(if rows.is_empty() { Stored::Existing } else { Stored::Created })
}
