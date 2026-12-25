//! The operator commands `issue` and `revoke`: one enrolment link on stdout, logs on stderr, every action audited in the CLI's own log.

use crate::ceremony::canonical_origin;
use crate::decoy::{generate_point, run_decoy, DECOY_COMMAND};
use crate::error::{CliError, EnrolError, ZitadelFault};
use crate::recorded::read_decoy;
use crate::seal::code_key;
use crate::serve::real_http;
use crate::settings::{load_enrol_settings, zitadel_origin, EnrolSettings, ACTOR};
use crate::store::{check_user, issue_with, revoke_user};
use crate::types::{AppendFn, CodeKey, FillFn, HttpBuilder, OpenFn, PublicKeyFn};
use crate::zitadel::{get_user_id, ZitadelTarget};
use core_api::config::{api_config, SETTING_AUDIT_LOG};
use core_api::error::StartupError;
use core_api::state::read_configured_key;
use core_api::types::TokenFn;
use core_api::zitadel_login::read_token;
use core_audit::error::AuditError;
use core_audit::log::{append_declared, continue_locked_log, AuditLog};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::load::load_module;
use core_config::model::ModuleConfig;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use core_pg::settings::load_settings;
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use std::fs::{File, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use time::OffsetDateTime;
use tokio_postgres::Client;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const ISSUE_COMMAND: &str = "issue";


pub const REVOKE_COMMAND: &str = "revoke";


pub const TTL_FLAG: &str = "--ttl-minutes";


pub const DEFAULT_TTL_MINUTES: u64 = 60;


pub const TTL_DIGITS_MAX: usize = 4;


pub const TTL_MINUTES_MIN: u64 = 5;


pub const TTL_MINUTES_MAX: u64 = 1_440;


pub const SECONDS_PER_MINUTE: u64 = 60;


pub const LOCK_ATTEMPTS: u32 = 20;


pub const LOCK_PAUSE_MILLIS: u64 = 250;


pub const CLI_AUDIT_FILE: &str = "audit-cli.log";


pub const CLI_ACTOR: &str = "passkey-enrol-cli";


pub const CLI_REQUEST: &str = "passkey-enrol-cli";


pub const ISSUE_ACTION: &str = "enrol.issue";


pub const REVOKE_ACTION: &str = "enrol.revoke";


pub const AUDIT_KEYS: [&str; 3] = ["tenant", "reason", "expires_unix"];


pub const REASON_ISSUED: &str = "issued";


pub const REASON_PRINT_FAILED: &str = "print_failed";


pub const REASON_REVOKED: &str = "revoked";


pub const LINK_PATH: &str = "/enrol#";


pub const LINK_PUNCTUATION: &[u8] = b"._:/#-";


pub const UNDEFINED_TABLE: &str = "42P01";


pub const UNDEFINED_COLUMN: &str = "42703";


/// Which command the first argument named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    Issue,
    Revoke,
    Decoy,
}


/// A checked command line; `ttl_minutes` is only read by `issue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub kind: CommandKind,
    pub module: PathBuf,
    pub enrol: PathBuf,
    pub tenant: String,
    pub user_id: String,
    pub ttl_minutes: u64,
}


/// Everything a command reads from outside the arguments, so a test can replace each part.
pub struct Deps {
    pub build_http: HttpBuilder,
    pub append: AppendFn,
    pub open: OpenFn,
    pub clock: fn() -> OffsetDateTime,
    pub fill: FillFn,
    pub generate_key: PublicKeyFn,
    pub lock_attempts: u32,
    pub lock_pause: Duration,
}


pub const PRODUCTION: Deps = Deps {
    build_http: real_http,
    append: append_declared::<File>,
    open: open_audit_file,
    clock: OffsetDateTime::now_utc,
    fill: getrandom::fill,
    generate_key: generate_point,
    lock_attempts: LOCK_ATTEMPTS,
    lock_pause: Duration::from_millis(LOCK_PAUSE_MILLIS),
};


/// What `prepare` read: both settings files (the module as the service reads it), the tenant's organisation and the two audit log paths.
pub struct Prepared {
    pub module: ModuleConfig,
    pub settings: EnrolSettings,
    pub organisation: String,
    pub service_log: PathBuf,
    pub cli_log: PathBuf,
}


/// True when the first argument is a command of this module; any other first argument is the service.
pub fn is_command(arguments: &[String]) -> bool {
    arguments
        .first()
        .is_some_and(|first| first == ISSUE_COMMAND || first == REVOKE_COMMAND || first == DECOY_COMMAND)
}


pub fn ensure(ok: bool, refusal: CliError) -> Result<(), CliError> {
    ok.then_some(()).ok_or(refusal)
}


/// One to four ASCII digits, from 5 to 1440: never `u64::from_str` alone, which accepts `+60`.
pub fn parse_ttl(text: &str) -> Result<u64, CliError> {
    let digits = (1..=TTL_DIGITS_MAX).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
    digits
        .then(|| text.parse::<u64>().ok())
        .flatten()
        .filter(|minutes| (TTL_MINUTES_MIN..=TTL_MINUTES_MAX).contains(minutes))
        .ok_or(CliError::InvalidTtl)
}


pub fn kind_of(command: &str) -> Result<CommandKind, CliError> {
    match command {
        ISSUE_COMMAND => Ok(CommandKind::Issue),
        REVOKE_COMMAND => Ok(CommandKind::Revoke),
        DECOY_COMMAND => Ok(CommandKind::Decoy),
        _ => Err(CliError::Usage),
    }
}


/// `issue|revoke <module> <enrol> <tenant> <user-id>`, and for `issue` alone `--ttl-minutes N` as the last two arguments; `decoy <module> <enrol> <tenant>` takes no user id.
pub fn parse_arguments(arguments: &[String]) -> Result<Request, CliError> {
    let (command, rest) = arguments.split_first().ok_or(CliError::Usage)?;
    let kind = kind_of(command)?;
    let (module, enrol, tenant, user, minutes) = match (kind, rest) {
        (CommandKind::Decoy, [first, second, third]) => Ok((first, second, third, None, None)),
        (CommandKind::Issue | CommandKind::Revoke, [first, second, third, fourth]) => Ok((first, second, third, Some(fourth), None)),
        (CommandKind::Issue, [first, second, third, fourth, flag, text]) if flag == TTL_FLAG => Ok((first, second, third, Some(fourth), Some(text))),
        _ => Err(CliError::Usage),
    }?;
    ensure(
        ![Some(module), Some(enrol), Some(tenant), user]
            .iter()
            .flatten()
            .any(|argument| argument.starts_with('-')),
        CliError::Argument,
    )?;
    ensure(tenant_scope(tenant).is_ok() && !tenant.contains('.'), CliError::InvalidTenant)?;
    let user_id = user.map_or(Ok(String::new()), |text| {
        check_user(text).map(|()| text.clone()).map_err(|_refused| CliError::InvalidUser)
    })?;
    let ttl_minutes = minutes.map_or(Ok(DEFAULT_TTL_MINUTES), |text| parse_ttl(text))?;
    Ok(Request {
        kind,
        module: PathBuf::from(module),
        enrol: PathBuf::from(enrol),
        tenant: tenant.clone(),
        user_id,
        ttl_minutes,
    })
}


/// The CLI's own log sits beside the service's and never is it.
pub fn cli_log_path(service_log: &Path) -> Result<PathBuf, CliError> {
    let beside = service_log.parent().map(|directory| directory.join(CLI_AUDIT_FILE));
    beside.filter(|path| path != service_log).ok_or(CliError::AuditPath)
}


/// Both files through the service's strict loaders, the tenant in the map and no `.` in it, the two audit paths.
pub fn prepare(request: &Request) -> Result<Prepared, CliError> {
    let module = load_module(&request.module)?;
    let service_log = module.settings.get(SETTING_AUDIT_LOG).map(PathBuf::from).ok_or(CliError::NoAuditLog)?;
    let settings = load_enrol_settings(&request.enrol)?;
    let organisation = settings
        .tenants
        .iter()
        .find(|entry| entry.tenant == request.tenant)
        .map(|entry| entry.organisation_id.clone())
        .ok_or(CliError::UnknownTenant)?;
    let cli_log = cli_log_path(&service_log)?;
    Ok(Prepared {
        module,
        settings,
        organisation,
        service_log,
        cli_log,
    })
}


/// `<canonical origin>/enrol#<tenant>.`: built and checked before anything is issued, so a refusal leaves no row.
pub fn link_prefix(rp_origin: &str, tenant: &str) -> Result<String, CliError> {
    let origin = canonical_origin(rp_origin).ok_or(CliError::Link)?;
    let prefix = format!("{origin}{LINK_PATH}{tenant}.");
    ensure(
        prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || LINK_PUNCTUATION.contains(&byte)),
        CliError::Link,
    )
    .map(|()| prefix)
}


pub fn fault_refusal(fault: ZitadelFault) -> CliError {
    match fault {
        ZitadelFault::NotUsable => CliError::UserNotUsable,
        ZitadelFault::Unavailable | ZitadelFault::Options => CliError::ZitadelUnavailable,
    }
}


/// The enrolment token reads the user: in the tenant's organisation, human and active.
pub fn check_user_usable(prepared: &Prepared, request: &Request, build_http: HttpBuilder) -> Result<(), CliError> {
    with_target(prepared, build_http, |target| {
        get_user_id(target, &request.user_id).map_err(fault_refusal)
    })
}


/// Builds the Zitadel transport, origin and token reader of the tenant, then runs `work` against them.
pub fn with_target<Output>(
    prepared: &Prepared,
    build_http: HttpBuilder,
    work: impl FnOnce(&ZitadelTarget) -> Result<Output, CliError>,
) -> Result<Output, CliError> {
    let http = build_http(&prepared.settings)?;
    let origin = zitadel_origin(&prepared.settings)?;
    let token_file = prepared.settings.credential_token_file.clone();
    let token: TokenFn = Box::new(move || read_token(&token_file));
    let target = ZitadelTarget {
        origin: &origin,
        organisation_id: &prepared.organisation,
        http: &http,
        token: &token,
    };
    work(&target)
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
        Err(CliError::Audit(AuditError::Io(error))) if error.kind() == std::io::ErrorKind::AlreadyExists => open(path),
        other => other,
    }
}


/// An exclusive lock held for the life of the file, tried a capped number of times.
pub fn lock_file(file: &File, attempts: u32, pause: Duration) -> Result<(), CliError> {
    (0..attempts)
        .find_map(|_attempt| match file.try_lock() {
            Ok(()) => Some(Ok(())),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(pause);
                None
            }
            Err(TryLockError::Error(error)) => Some(Err(CliError::Lock(error))),
        })
        .unwrap_or(Err(CliError::AuditBusy))
}


#[cfg(unix)]
pub fn is_same_file(file: &File, other: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().and_then(|ours| {
        std::fs::metadata(other)
            .map(|theirs| (ours.dev(), ours.ino()) == (theirs.dev(), theirs.ino()))
            .or_else(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Ok(false)
                } else {
                    Err(error)
                }
            })
    })
}


#[cfg(not(unix))]
pub fn is_same_file(_file: &File, _other: &Path) -> std::io::Result<bool> {
    Ok(false)
}


/// Opened through the checked open, locked, judged against the service's log by file identity, then its chain is verified and continued.
pub fn open_cli_audit(prepared: &Prepared, deps: &Deps) -> Result<AuditLog<File>, CliError> {
    let file = open_racing(&prepared.cli_log, deps.open)?;
    lock_file(&file, deps.lock_attempts, deps.lock_pause)?;
    let same = is_same_file(&file, &prepared.service_log).map_err(CliError::Identity)?;
    ensure(!same, CliError::AuditPath)?;
    Ok(continue_locked_log(&prepared.cli_log, file)?)
}


/// One record: the fixed reason, the tenant and, for an issued code, its expiry; never the code or a digest.
pub fn record(log: &AuditLog<File>, deps: &Deps, request: &Request, what: (&str, Outcome, &str, Option<i64>)) -> Result<(), CliError> {
    let (action, outcome, reason, expires) = what;
    let entry = NewEntry {
        timestamp: (deps.clock)(),
        actor: Actor {
            kind: ActorKind::System,
            id: CLI_ACTOR.to_owned(),
        },
        tenant: request.tenant.clone(),
        module: ACTOR.to_owned(),
        action: action.to_owned(),
        target: request.user_id.clone(),
        outcome,
        request_id: CLI_REQUEST.to_owned(),
        justification: None,
        parameters: [("tenant".to_owned(), request.tenant.clone()), ("reason".to_owned(), reason.to_owned())]
            .into_iter()
            .chain(expires.map(|unix| ("expires_unix".to_owned(), unix.to_string())))
            .collect(),
    };
    (deps.append)(log, entry, &AUDIT_KEYS).map(|_written| ()).map_err(CliError::Audit)
}


/// The database as the service reaches it, from the same `pg_settings` file: no migration is ever run here.
pub async fn connect_store(settings: &EnrolSettings) -> Result<(Client, Duration), CliError> {
    let pg = load_settings(&settings.pg_settings)?;
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    let client = connect(&pg).await?;
    Ok((client, deadline))
}


/// A missing table and one from before the signature are named refusals; every other store error keeps its own fixed text.
pub fn store_refusal(error: EnrolError) -> CliError {
    match error {
        EnrolError::Pg(PgError::Server { ref code, .. }) if code == UNDEFINED_TABLE => CliError::NoTable,
        EnrolError::Pg(PgError::Server { ref code, .. }) if code == UNDEFINED_COLUMN => CliError::OldTable,
        other => CliError::Store(other),
    }
}


/// Removes the user's codes after a failure and returns the failure; a failed removal is logged.
pub async fn withdraw(client: &Client, request: &Request, deadline: Duration, failure: CliError) -> Result<(), CliError> {
    if let Err(error) = revoke_user(client, &request.tenant, &request.user_id, deadline).await {
        let reason = error.to_string();
        tracing::warn!(reason, "the code could not be withdrawn after a failure");
    }
    Err(failure)
}


pub fn print_line(out: &mut dyn Write, line: &SecretString) -> Result<(), CliError> {
    writeln!(out, "{}", line.expose_secret())
        .and_then(|()| out.flush())
        .map_err(CliError::Print)
}


/// The audit record, then the line: either failing withdraws the code, so no row stays usable that the operator never saw.
pub async fn deliver(
    (client, deadline): (&Client, Duration),
    (log, deps, request): (&AuditLog<File>, &Deps, &Request),
    (line, expires): (&SecretString, i64),
    out: &mut dyn Write,
) -> Result<(), CliError> {
    match record(log, deps, request, (ISSUE_ACTION, Outcome::Success, REASON_ISSUED, Some(expires))) {
        Err(error) => withdraw(client, request, deadline, error).await,
        Ok(()) => match print_line(out, line) {
            Ok(()) => Ok(()),
            Err(error) => {
                let failed = withdraw(client, request, deadline, error).await;
                if let Err(noted) = record(log, deps, request, (ISSUE_ACTION, Outcome::Failure, REASON_PRINT_FAILED, None)) {
                    let reason = noted.to_string();
                    tracing::warn!(reason, "the failed print could not be audited");
                }
                failed
            }
        },
    }
}


/// Refuses the recorded login decoy by name, and refuses everything when the decoy cannot be read (fail closed); no Zitadel, audit or store call before it.
pub fn refuse_decoy(prepared: &Prepared, request: &Request) -> Result<(), CliError> {
    let decoy = read_decoy(&prepared.settings.recorded_ids_file).map_err(|error| {
        let reason = error.to_string();
        tracing::warn!(reason, "the recorded decoy cannot be read");
        CliError::DecoyUnrecorded
    })?;
    ensure(decoy != request.user_id, CliError::DecoyUser)
}


/// The module's key file as the service reads it, the empty setting included.
pub fn read_store_key(module: &ModuleConfig) -> Result<SecretSlice<u8>, StartupError> {
    Ok(read_configured_key(&api_config(module)?)?)
}


/// The key that signs the codes, read at each run, so a new key file is used by the next command.
pub fn signing_key(prepared: &Prepared) -> Result<CodeKey, CliError> {
    let store_key = read_store_key(&prepared.module).map_err(|error| CliError::CodeKey(Box::new(error)))?;
    Ok(code_key(&store_key)?)
}


/// Reads the signing key, checks the user, takes the audit lock, issues, audits, then prints the link as the only stdout line.
pub async fn run_issue(request: &Request, prepared: &Prepared, deps: &Deps, out: &mut dyn Write) -> Result<(), CliError> {
    let prefix = link_prefix(&prepared.settings.rp_origin, &request.tenant)?;
    refuse_decoy(prepared, request)?;
    let key = signing_key(prepared)?;
    check_user_usable(prepared, request, deps.build_http)?;
    let log = open_cli_audit(prepared, deps)?;
    let (client, deadline) = connect_store(&prepared.settings).await?;
    let ttl_seconds = request.ttl_minutes.saturating_mul(SECONDS_PER_MINUTE);
    let refusals = AtomicU64::new(0);
    let code = issue_with(
        &client,
        &request.tenant,
        &request.user_id,
        Duration::from_secs(ttl_seconds),
        &refusals,
        (&key, deps.fill),
        deadline,
    )
    .await
    .map_err(store_refusal)?;
    let line = SecretString::from(format!("{prefix}{}", code.expose_secret()));
    let expires = (deps.clock)().unix_timestamp().saturating_add_unsigned(ttl_seconds);
    deliver((&client, deadline), (&log, deps, request), (&line, expires), out).await
}


/// Takes the audit lock, revokes every code of the user, audits; Zitadel is never called, so a deleted user's code stays revocable.
pub async fn run_revoke(request: &Request, prepared: &Prepared, deps: &Deps) -> Result<(), CliError> {
    let log = open_cli_audit(prepared, deps)?;
    let (client, deadline) = connect_store(&prepared.settings).await?;
    revoke_user(&client, &request.tenant, &request.user_id, deadline)
        .await
        .map_err(store_refusal)?;
    record(&log, deps, request, (REVOKE_ACTION, Outcome::Success, REASON_REVOKED, None))
}


pub async fn run_request(request: &Request, deps: &Deps, out: &mut dyn Write) -> Result<(), CliError> {
    let prepared = prepare(request)?;
    match request.kind {
        CommandKind::Issue => run_issue(request, &prepared, deps, out).await,
        CommandKind::Revoke => run_revoke(request, &prepared, deps).await,
        CommandKind::Decoy => run_decoy(request, &prepared, deps),
    }
}


pub async fn run_checked(arguments: &[String], deps: &Deps, out: &mut dyn Write) -> Result<(), CliError> {
    let request = parse_arguments(arguments)?;
    run_request(&request, deps, out).await
}


/// The exit code: 0 for success, 1 with one line on `err` for a refusal or a failure.
pub fn finish_line(result: Result<(), CliError>, err: &mut dyn Write) -> std::io::Result<u8> {
    match result {
        Ok(()) => Ok(0),
        Err(failure) => writeln!(err, "{failure}").map(|()| 1),
    }
}


/// Parses and runs one command line with the given parts.
pub async fn run_command(arguments: &[String], deps: &Deps, (out, err): (&mut dyn Write, &mut dyn Write)) -> std::io::Result<u8> {
    finish_line(run_checked(arguments, deps, out).await, err)
}


/// The binary's command mode: the log on stderr, then the command with the production parts.
pub async fn run_cli(arguments: &[String], (out, err): (&mut dyn Write, &mut dyn Write)) -> std::io::Result<u8> {
    let result = match install_stderr_log() {
        Ok(()) => run_checked(arguments, &PRODUCTION, out).await,
        Err(failure) => Err(failure),
    };
    finish_line(result, err)
}


/// The log of a command goes to stderr: stdout carries the link and nothing else.
pub fn install_stderr_log() -> Result<(), CliError> {
    let subscriber = tracing_subscriber::fmt().with_writer(BoxMakeWriter::new(std::io::stderr)).finish();
    Ok(tracing::subscriber::set_global_default(subscriber)?)
}
