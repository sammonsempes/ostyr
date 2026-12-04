//! `ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>]`: prints the tenant, the code once and the platform CA digest.

use crate::error::CliError;
use crate::limits::{DEFAULT_TTL_MINUTES, MAX_TTL_DIGITS, MAX_TTL_MINUTES, MIN_TTL_MINUTES, SECONDS_PER_MINUTE};
use crate::settings::{ca_digest, load_agent_enrol_settings, ACTOR, DEFAULT_SETTINGS_FILE};
use crate::store::{issue_with, MIGRATIONS, MIGRATION_NAMESPACE};
use crate::types::FillFn;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::is_customer_tenant;
use core_pg::connect::connect;
use core_pg::migrate::migrate;
use core_pg::settings::load_settings;
use secrecy::ExposeSecret;
use siem_ingest::tenant::is_tenant_char;
use std::io::{Result as IoResult, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use time::OffsetDateTime;
use tokio_postgres::Client;


pub const ISSUE_COMMAND: &str = "issue-code";


pub const SETTINGS_FLAG: &str = "--settings";


pub const TTL_FLAG: &str = "--ttl";


pub const ISSUE_ACTION: &str = "enrol.code.issue";


pub const REQUEST_ID: &str = "agent-enrol-issue-code";


pub const DECLARED_KEYS: [&str; 1] = ["ttl_minutes"];


/// What the command line asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    pub settings: PathBuf,
    pub tenant: String,
    pub ttl_minutes: u32,
}


/// core-audit customer tenant (grammar and at most 64 bytes, not reserved), and every character one of siem-ingest tenant characters: no `.`.
pub fn check_tenant(tenant: &str) -> Result<(), CliError> {
    if is_customer_tenant(tenant) && tenant.chars().all(is_tenant_char) {
        Ok(())
    } else {
        Err(CliError::Tenant)
    }
}


/// Plain digits only (no sign, no space), 1 to 1440.
pub fn parse_ttl(text: &str) -> Result<u32, CliError> {
    let digits_only = !text.is_empty() && text.len() <= MAX_TTL_DIGITS && text.bytes().all(|byte| byte.is_ascii_digit());
    text.parse::<u32>()
        .ok()
        .filter(|minutes| digits_only && (MIN_TTL_MINUTES..=MAX_TTL_MINUTES).contains(minutes))
        .ok_or(CliError::Ttl)
}


pub fn split_command<'a>(rest: &[&'a str]) -> Result<(&'a str, u32), CliError> {
    match rest {
        [command, tenant] if *command == ISSUE_COMMAND => Ok((*tenant, DEFAULT_TTL_MINUTES)),
        [command, tenant, flag, minutes] if *command == ISSUE_COMMAND && *flag == TTL_FLAG => Ok((*tenant, parse_ttl(minutes)?)),
        _other => Err(CliError::Usage),
    }
}


pub fn parse_arguments(arguments: &[String]) -> Result<IssueRequest, CliError> {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (settings, rest) = match words.as_slice() {
        [flag, path, rest @ ..] if *flag == SETTINGS_FLAG => (PathBuf::from(path), rest),
        rest => (PathBuf::from(DEFAULT_SETTINGS_FILE), rest),
    };
    let (tenant, ttl_minutes) = split_command(rest)?;
    check_tenant(tenant)?;
    Ok(IssueRequest {
        settings,
        tenant: tenant.to_owned(),
        ttl_minutes,
    })
}


/// The audit record of one issue: tenant and lifetime only, never the code or its digest.
pub fn issue_entry(tenant: &str, ttl_minutes: u32) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: ACTOR.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: ACTOR.to_owned(),
        action: ISSUE_ACTION.to_owned(),
        target: tenant.to_owned(),
        outcome: Outcome::Success,
        request_id: REQUEST_ID.to_owned(),
        justification: None,
        parameters: [("ttl_minutes".to_owned(), ttl_minutes.to_string())].into(),
    }
}


/// Issues, audits, and prints only after the audit record is written: a code that cannot be audited is never shown.
pub async fn issue_audited<Audit: Write, Output: Write>(
    client: &Client,
    audit: &AuditLog<Audit>,
    request: &IssueRequest,
    ca_digest: &str,
    out: &mut Output,
    fill: FillFn,
    deadline: Duration,
) -> Result<(), CliError> {
    let ttl = Duration::from_secs(u64::from(request.ttl_minutes) * SECONDS_PER_MINUTE);
    let code = issue_with(client, &request.tenant, ttl, &AtomicU64::new(0), fill, deadline).await?;
    append_declared(audit, issue_entry(&request.tenant, request.ttl_minutes), &DECLARED_KEYS)?;
    writeln!(out, "{}", request.tenant)?;
    writeln!(out, "{}", code.expose_secret())?;
    writeln!(out, "{ca_digest}")?;
    Ok(())
}


/// Checks everything that needs no database first (arguments, settings, CA file, database settings, audit log), then migrates and issues.
pub async fn run_with<Output: Write>(arguments: &[String], out: &mut Output, fill: FillFn) -> Result<(), CliError> {
    let request = parse_arguments(arguments)?;
    let settings = load_agent_enrol_settings(&request.settings)?;
    let digest = ca_digest(&settings.ca_file)?;
    let pg = load_settings(&settings.pg_settings)?;
    let audit = open_file_log(&settings.audit_log)?;
    let client = connect(&pg).await?;
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
    issue_audited(&client, &audit, &request, &digest, out, fill, deadline).await
}


pub async fn run<Output: Write>(arguments: &[String], out: &mut Output) -> Result<(), CliError> {
    run_with(arguments, out, getrandom::fill).await
}


/// The exit status: 0 on success, 1 after the fixed error text is written to `err`.
pub fn finish_code<Error: Write>(result: Result<(), CliError>, err: &mut Error) -> IoResult<u8> {
    match result {
        Ok(()) => Ok(0),
        Err(error) => writeln!(err, "{error}").map(|()| 1),
    }
}
