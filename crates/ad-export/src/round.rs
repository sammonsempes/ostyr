//! One round over the tenants: plan the targets once, then per tenant resolve the secret, search, write, and log one line.

use crate::audit::{record, Audit};
use crate::collect::{search_domain_with, Collected, SearchCounts};
use crate::credential::bind_secret;
use crate::directory::{Deadlines, BIND_SECONDS, CONNECT_SECONDS, TLS_SECONDS};
use crate::error::{CredentialError, WriteError};
use crate::isolate::Isolation;
use crate::outcome::{Bound, ConnectOutcome, SearchOutcome};
use crate::search::{default_caps, page_deadline};
use crate::settings::{AdExportSettings, TenantEntry};
use crate::target::{plan_targets, Target};
use crate::types::{Classes, SearchFn, SecretFn, StopFn, WriteFn};
use crate::write::{write_snapshot, Written};
use ad_posture::limits::Limits;
use core_config::sops::{SopsFailure, SopsSettings};
use core_config::sops_run::SopsRun;
use secrecy::SecretString;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tracing::{info, warn};


pub const CLASS_CREDENTIAL: &str = "credential";


/// The three steps of a tenant as trait objects, so a test counts the calls.
pub struct RoundSteps<'a> {
    pub secret: &'a SecretFn<'a>,
    pub search: &'a SearchFn<'a>,
    pub write: &'a WriteFn<'a>,
}


/// What the real steps need: the isolation programs, the SOPS settings and the SOPS program.
pub struct Context {
    pub isolation: Isolation,
    pub sops: SopsSettings,
    pub run: SopsRun,
}


/// What one round runs on: the settings snapshot, the settings file, the euid that owns the output directories and the stop test.
pub struct Round<'a> {
    pub settings: &'a AdExportSettings,
    pub settings_file: &'a Path,
    pub euid: u32,
    pub steps: &'a RoundSteps<'a>,
    pub context: &'a Context,
    pub stop: &'a StopFn<'a>,
    pub audit: &'a Audit<'a>,
}


#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub written: usize,
    pub failed: usize,
    pub skipped: usize,
}


/// The fixed class of a failure and, on the WARN line only, the `io::ErrorKind` of a write step or the fixed label of a credential cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub class: &'static str,
    pub kind: Option<io::ErrorKind>,
    pub cause: Option<&'static str>,
}


/// Connect, TLS and bind each at most the total; the total is `deadline_seconds`.
pub fn deadlines_of(settings: &AdExportSettings) -> Deadlines {
    let total = Duration::from_secs(settings.deadline_seconds);
    Deadlines {
        connect: Duration::from_secs(CONNECT_SECONDS).min(total),
        tls: Duration::from_secs(TLS_SECONDS).min(total),
        bind: Duration::from_secs(BIND_SECONDS).min(total),
        total,
    }
}


pub fn connect_class(outcome: ConnectOutcome) -> &'static str {
    match outcome {
        ConnectOutcome::BadUrl => "bad_url",
        ConnectOutcome::BadCredential => "bad_credential",
        ConnectOutcome::CaRefused => "ca_refused",
        ConnectOutcome::TlsUntrusted => "tls_untrusted",
        ConnectOutcome::TlsFailed => "tls_failed",
        ConnectOutcome::Refused => "refused",
        ConnectOutcome::Unreachable => "unreachable",
        ConnectOutcome::Timeout => "timeout",
        ConnectOutcome::BindDenied => "bind_denied",
        ConnectOutcome::BindOther => "bind_other",
        ConnectOutcome::Protocol => "protocol",
        ConnectOutcome::ChildFailed => "child_failed",
        ConnectOutcome::ChildUnwaitable => "child_unwaitable",
        ConnectOutcome::ProgramRefused => "program_refused",
    }
}


pub fn bound_class(bound: Bound) -> &'static str {
    match bound {
        Bound::Entries => "over_cap_entries",
        Bound::Bytes => "over_cap_bytes",
        Bound::Values => "over_cap_values",
        Bound::References => "over_cap_references",
    }
}


pub fn search_class(outcome: SearchOutcome) -> &'static str {
    match outcome {
        SearchOutcome::Connect(connect) => connect_class(connect),
        SearchOutcome::Empty => "empty",
        SearchOutcome::NoDomainObject => "no_domain_object",
        SearchOutcome::OverCap { bound, .. } => bound_class(bound),
        SearchOutcome::PageLoop => "page_loop",
        SearchOutcome::PagingMissing => "paging_missing",
        SearchOutcome::ResultFailed => "result_failed",
        SearchOutcome::RangeFailed => "range_failed",
    }
}


pub fn search_failure(outcome: SearchOutcome) -> Failure {
    Failure {
        class: search_class(outcome),
        kind: None,
        cause: None,
    }
}


/// The fixed label of a SOPS refusal: never the reference, a path or tool output.
pub fn sops_label(failure: &SopsFailure) -> &'static str {
    match failure {
        SopsFailure::Grammar => "grammar",
        SopsFailure::VaultUnsupported => "vault_unsupported",
        SopsFailure::File(_) => "file_refused",
        SopsFailure::Io { step: "sops home", .. } => "home_unreadable",
        SopsFailure::Io { .. } => "io",
        SopsFailure::Key(_) => "key_refused",
        SopsFailure::KeySourceRefused(_) => "key_source_refused",
        SopsFailure::Target(_) => "target_refused",
        SopsFailure::ToolRefused(_) => "tool_refused",
        SopsFailure::Spawn(_) => "spawn",
        SopsFailure::Timeout => "timeout",
        SopsFailure::Decrypt { .. } => "decrypt",
        SopsFailure::TooLarge => "too_large",
        SopsFailure::Empty => "empty",
        SopsFailure::NotUtf8 => "not_utf8",
        SopsFailure::Busy => "busy",
    }
}


/// The class is always `credential`; the cause is the fixed label of the SOPS refusal.
pub fn credential_failure(error: CredentialError) -> Failure {
    let CredentialError::Sops(inner) = error;
    Failure {
        class: CLASS_CREDENTIAL,
        kind: None,
        cause: Some(sops_label(&inner.kind)),
    }
}


/// Every write variant has its own class; the `io::ErrorKind` is kept apart from it.
pub fn write_failure(error: WriteError) -> Failure {
    let (class, kind) = match error {
        WriteError::BadEntry => ("bad_entry", None),
        WriteError::OverCap => ("document_over_cap", None),
        WriteError::BadClock => ("bad_clock", None),
        WriteError::BadTarget => ("bad_target", None),
        WriteError::DirRefused(_) => ("dir_refused", None),
        WriteError::DirFailed(kind) => ("dir_failed", Some(kind)),
        WriteError::Collision(_) => ("collision", None),
        WriteError::TempRefused(kind) => ("temp_refused", Some(kind)),
        WriteError::TempSwapped => ("temp_swapped", None),
        WriteError::TempProtected => ("temp_protected", None),
        WriteError::ModeFailed(kind) => ("mode_failed", Some(kind)),
        WriteError::WriteFailed(kind) => ("write_failed", Some(kind)),
        WriteError::SyncFailed(kind) => ("sync_failed", Some(kind)),
        WriteError::RenameFailed(kind) => ("rename_failed", Some(kind)),
        WriteError::DirSyncFailed(kind) => ("dir_sync_failed", Some(kind)),
    };
    Failure { class, kind, cause: None }
}


/// A target that failed is skipped before its secret is resolved; the password is dropped when the search returns, before the write.
pub fn tenant_result(round: &Round, entry: &TenantEntry, planned: Result<Target, WriteError>) -> Result<SearchCounts, Failure> {
    let target = planned.map_err(write_failure)?;
    let secret = (round.steps.secret)(round.context, entry).map_err(credential_failure)?;
    let deadlines = deadlines_of(round.settings);
    let page = page_deadline().min(deadlines.total);
    let found = (round.steps.search)(round.context, entry, &secret, &deadlines, &Limits::default(), page);
    drop(secret);
    let collected = found.map_err(search_failure)?;
    (round.steps.write)(round.context, &collected, &target).map_err(write_failure)?;
    Ok(collected.counts)
}


/// A WARN line and one `failed` audit record once per change of class, kept by tenant index.
pub fn note_failure(tenant: &str, index: usize, failure: Failure, classes: &mut Classes, audit: &Audit) {
    let changed = classes.insert(index, failure.class) != Some(failure.class);
    let class = failure.class;
    let cause = failure.cause.map_or_else(String::new, str::to_owned);
    let kind = failure.kind.map_or(cause, |found| format!("{found:?}"));
    if changed {
        warn!(tenant, class, kind, "the tenant snapshot was not written");
        record(audit, tenant, Some(class));
    }
}


/// The per-tenant INFO line, and one line and one `ok` audit record when the tenant returns to ok.
pub fn note_success(tenant: &str, index: usize, counts: SearchCounts, elapsed: Duration, classes: &mut Classes, audit: &Audit) {
    if classes.remove(&index).is_some() {
        info!(tenant, "the tenant snapshot is written again");
        record(audit, tenant, None);
    }
    let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
    let (entries, pages, references, null_values) = (counts.entries, counts.pages, counts.references, counts.null_values);
    info!(tenant, entries, pages, references, null_values, elapsed_ms, "tenant snapshot written");
}


pub fn run_tenant(round: &Round, index: usize, entry: &TenantEntry, planned: Result<Target, WriteError>, classes: &mut Classes) -> bool {
    let started = Instant::now();
    match tenant_result(round, entry, planned) {
        Ok(counts) => {
            note_success(&entry.name, index, counts, started.elapsed(), classes, round.audit);
            true
        }
        Err(failure) => {
            note_failure(&entry.name, index, failure, classes, round.audit);
            false
        }
    }
}


/// One pass: the stop is tested before each tenant, the remaining tenants are counted and skipped.
pub fn run_round(round: &Round, classes: &mut Classes) -> Summary {
    let targets = plan_targets(round.settings, round.settings_file, round.euid);
    let mut summary = Summary::default();
    for (index, (entry, planned)) in round.settings.tenants.iter().zip(targets).enumerate() {
        if (round.stop)() {
            summary.skipped += 1;
        } else if run_tenant(round, index, entry, planned, classes) {
            summary.written += 1;
        } else {
            summary.failed += 1;
        }
    }
    let skipped = summary.skipped;
    if skipped > 0 {
        warn!(skipped, "stop: tenants skipped");
    }
    summary
}


/// The bind password of the round's own settings entry, through the real SOPS run.
pub fn real_secret(context: &Context, entry: &TenantEntry) -> Result<SecretString, CredentialError> {
    bind_secret(entry, &context.sops, &context.run)
}


/// The real isolated search with the default caps.
pub fn real_search(
    context: &Context,
    entry: &TenantEntry,
    password: &SecretString,
    deadlines: &Deadlines,
    limits: &Limits,
    page: Duration,
) -> Result<Collected, SearchOutcome> {
    search_domain_with(&context.isolation, entry, password, (deadlines, limits, default_caps(), page))
}


/// The real sealed write, stamped with the platform's clock.
pub fn real_write(_context: &Context, collected: &Collected, target: &Target) -> Result<Written, WriteError> {
    write_snapshot(collected, OffsetDateTime::now_utc(), target)
}


/// The production steps.
pub const REAL_ROUND_STEPS: RoundSteps<'static> = RoundSteps {
    secret: &real_secret,
    search: &real_search,
    write: &real_write,
};
