//! `ostyr-agent-enrol [--settings <file>] issue-code <tenant> [--ttl <minutes>]`: prints the tenant, the code once and the platform CA digest.

use crate::error::CliError;
use crate::limits::{DEFAULT_TTL_MINUTES, LOCK_ATTEMPTS, LOCK_PAUSE_MILLIS, MAX_TTL_DIGITS, MAX_TTL_MINUTES, MIN_TTL_MINUTES, SECONDS_PER_MINUTE};
use crate::settings::{ca_digest, load_agent_enrol_settings, ACTOR, DEFAULT_SETTINGS_FILE};
use crate::store::{issue_with, MIGRATIONS, MIGRATION_NAMESPACE};
use crate::types::{AppendFn, FillFn, OpenFn};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, continue_locked_log, AuditLog};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::is_customer_tenant;
use core_pg::connect::connect;
use core_pg::migrate::migrate_now;
use core_pg::settings::load_settings;
use secrecy::ExposeSecret;
use siem_ingest::tenant::is_tenant_char;
use std::fs::{File, TryLockError};
use std::io::{ErrorKind, Result as IoResult, Write};
use std::path::{Path, PathBuf};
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


/// The random source and the append function one issue uses.
#[derive(Clone, Copy)]
pub struct Tools<Audit> {
    pub fill: FillFn,
    pub append: AppendFn<Audit>,
}


/// Issues, audits, and prints only after the audit record is written: a code that cannot be audited is never shown.
pub async fn issue_audited<Audit: Write, Output: Write>(
    client: &Client,
    audit: &AuditLog<Audit>,
    request: &IssueRequest,
    ca_digest: &str,
    out: &mut Output,
    tools: Tools<Audit>,
    deadline: Duration,
) -> Result<(), CliError> {
    let ttl = Duration::from_secs(u64::from(request.ttl_minutes) * SECONDS_PER_MINUTE);
    let code = issue_with(client, &request.tenant, ttl, &AtomicU64::new(0), tools.fill, deadline).await?;
    (tools.append)(audit, issue_entry(&request.tenant, request.ttl_minutes), &DECLARED_KEYS)?;
    writeln!(out, "{}", request.tenant)?;
    writeln!(out, "{}", code.expose_secret())?;
    writeln!(out, "{ca_digest}")?;
    Ok(())
}


/// Everything the command takes from outside the arguments, so a test can replace each part.
pub struct Deps<'pause> {
    pub fill: FillFn,
    pub open: OpenFn,
    pub append: AppendFn<File>,
    pub lock_attempts: u32,
    pub pause: &'pause mut dyn FnMut(),
}


#[cfg(unix)]
pub fn open_audit_file(path: &Path) -> Result<File, CliError> {
    Ok(core_audit::log::open_checked(path, &core_audit::log::SYSTEM_OPENER)?)
}


#[cfg(not(unix))]
pub fn open_audit_file(path: &Path) -> Result<File, CliError> {
    Ok(core_audit::log::open_checked(path)?)
}


/// Two first runs can both find the log absent: the one that loses the creation opens the file the other made.
pub fn open_racing(path: &Path, open: OpenFn) -> Result<File, CliError> {
    match open(path) {
        Err(CliError::Audit(AuditError::Io(error))) if error.kind() == ErrorKind::AlreadyExists => open(path),
        other => other,
    }
}


/// An exclusive lock on the handle itself, tried a capped number of times with a pause after each refusal.
pub fn lock_file(file: &File, attempts: u32, pause: &mut dyn FnMut()) -> Result<(), CliError> {
    (0..attempts)
        .find_map(|_attempt| match file.try_lock() {
            Ok(()) => Some(Ok(())),
            Err(TryLockError::WouldBlock) => {
                pause();
                None
            }
            Err(TryLockError::Error(error)) => Some(Err(CliError::Lock(error))),
        })
        .unwrap_or(Err(CliError::AuditLockBusy))
}


/// Checked open, then the exclusive lock on that same handle, then the chain is verified and continued: one critical section.
pub fn open_issue_audit(path: &Path, deps: &mut Deps<'_>) -> Result<AuditLog<File>, CliError> {
    let file = open_racing(path, deps.open)?;
    lock_file(&file, deps.lock_attempts, &mut *deps.pause)?;
    Ok(continue_locked_log(path, file)?)
}


/// The production pause between two tries of the lock.
pub fn pause_between_tries() {
    std::thread::sleep(Duration::from_millis(LOCK_PAUSE_MILLIS));
}


/// Checks what needs no database, then locks the audit log, connects, migrates and issues; the lock is held until the code is printed.
pub async fn run_deps<Output: Write>(arguments: &[String], out: &mut Output, deps: &mut Deps<'_>) -> Result<(), CliError> {
    let request = parse_arguments(arguments)?;
    let settings = load_agent_enrol_settings(&request.settings)?;
    let digest = ca_digest(&settings.ca_file)?;
    let pg = load_settings(&settings.pg_settings)?;
    let audit = open_issue_audit(&settings.audit_log, deps)?;
    let tools = Tools {
        fill: deps.fill,
        append: deps.append,
    };
    let client = connect(&pg).await?;
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    migrate_now(&client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
    issue_audited(&client, &audit, &request, &digest, out, tools, deadline).await
}


pub async fn run_with<Output: Write>(arguments: &[String], out: &mut Output, fill: FillFn) -> Result<(), CliError> {
    let mut deps = Deps {
        fill,
        open: open_audit_file,
        append: append_declared::<File>,
        lock_attempts: LOCK_ATTEMPTS,
        pause: &mut pause_between_tries,
    };
    run_deps(arguments, out, &mut deps).await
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
