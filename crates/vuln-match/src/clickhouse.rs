//! The real transport of the ClickHouse inventory reader (T1177B): reader settings and password read once per round, one agent, one POST per call.

use crate::error::SourceError;
use crate::source::{read_inventory, Call, ReadLimits, Scan};
use crate::types::StopProbe;
use core_clickhouse::client::{post_statement, Statement};
use core_clickhouse::error::InsertClass;
use core_clickhouse::reader_profile::{changed_statement, url_settings, violations};
use metric_alerts::fetch::{agent_for, escape_param, load_fetch_settings, read_key, FetchSettings};
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;
use tracing::warn;
use ureq::Agent;


pub const CODE_ROWS: u32 = 158;


pub const CODE_BYTES: u32 = 307;


pub const CODE_TIME: u32 = 159;


pub const CODE_TOO_SLOW: u32 = 160;


pub const CODE_RESULT: u32 = 396;


pub const CODE_PROFILE_CONSTRAINT: u32 = 452;


pub const TIMEOUT_SECONDS: u64 = 30;


pub const CHECK_BYTES: u64 = 4_096;


pub const MAX_BODY_BYTES: u64 = 33_554_432;


/// A read limit is a named round refusal, a profile constraint is a profile refusal, a lost or slow server is unavailable, anything else refused.
pub fn failure_of(code: Option<u32>, class: InsertClass) -> SourceError {
    match (code, class) {
        (Some(CODE_ROWS | CODE_BYTES | CODE_TIME | CODE_TOO_SLOW | CODE_RESULT), _) => SourceError::ReadLimit,
        (Some(CODE_PROFILE_CONSTRAINT), _) => SourceError::ProfileChanged(1),
        (_, InsertClass::Timeout | InsertClass::Unavailable) => SourceError::Unavailable,
        _ => SourceError::Refused,
    }
}


/// The URL settings and the `param_` values are added here; the server's own message is never read.
pub fn post(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    statement: &str,
    params: &[(&str, &str)],
    max_bytes: u64,
) -> Result<Vec<u8>, SourceError> {
    let urls = url_settings(settings.database.as_deref());
    let named: Vec<(String, String)> = params
        .iter()
        .map(|(name, value)| (format!("param_{name}"), escape_param(value)))
        .chain(urls.iter().map(|(name, value)| ((*name).to_owned(), value.clone())))
        .collect();
    let pairs: Vec<(&str, &str)> = named.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let posted = post_statement(
        &Statement {
            agent,
            url: &settings.url,
            params: &pairs,
            user: &settings.user,
            key: password,
            timeout: Duration::from_secs(TIMEOUT_SECONDS),
        },
        statement.as_bytes().to_vec(),
    )
    .map_err(|class| failure_of(None, class))?;
    match posted.class {
        Some(class) => Err(failure_of(posted.code, class)),
        None => {
            let mut bytes = Vec::new();
            posted
                .response
                .into_body()
                .into_reader()
                .take(max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(|_source| SourceError::Unavailable)?;
            Ok(bytes)
        }
    }
}


/// The reader settings and the password file are read once, here; a failure of either is `Setup`, never its text.
pub fn read_over_http(file: PathBuf, tenant: String, now_secs: i64, max_age_secs: i64, stop: StopProbe) -> Result<Scan, SourceError> {
    let settings = load_fetch_settings(&file).map_err(|_source| {
        warn!("the reader settings file cannot be used");
        SourceError::Setup
    })?;
    let password = read_key(&settings).map_err(|_source| {
        warn!("the reader password file cannot be used");
        SourceError::Setup
    })?;
    let agent = agent_for(&settings).map_err(|_source| {
        warn!("the reader client cannot be built");
        SourceError::Setup
    })?;
    let profile = |own: &[(&'static str, String)]| {
        let bytes = post(&agent, &settings, &password, &changed_statement(), &[], CHECK_BYTES)?;
        match violations(&bytes, own, settings.database.as_deref()) {
            0 => Ok(()),
            found => Err(SourceError::ProfileChanged(found)),
        }
    };
    let send = |call: &Call| {
        let params: Vec<(&str, &str)> = call.params.iter().map(|(name, value)| (*name, value.as_str())).collect();
        post(
            &agent,
            &settings,
            &password,
            &call.statement,
            &params,
            call.max_body_bytes.min(MAX_BODY_BYTES),
        )
    };
    read_inventory(&profile, &send, &tenant, now_secs, max_age_secs, &ReadLimits::default(), &stop)
}
