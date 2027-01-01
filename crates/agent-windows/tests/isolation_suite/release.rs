#![cfg(unix)]


use crate::agent;
use crate::isolation_common as isolation;
use crate::session_support;
use crate::types;
use agent::install_agent_file;
use agent_channel::agent_app::AgentFile;
use agent_channel::blocking::spawn_named;
use agent_channel::error::AppError;
use agent_channel::model::Executors;
use agent_channel::spool_dirs::{accept_any_entries, SpoolDirs};
use agent_windows::agent_file::platform_openers;
use agent_windows::error::RunError;
use agent_windows::isolation::{FILTERS_ABSENT, FILTERS_UNKNOWN, REASON_MISMATCH, REASON_WFP_UNAVAILABLE};
use agent_windows::lock::LockError;
use agent_windows::metrics_system::no_metrics;
use agent_windows::model::{RunEnd, RunRequest};
use agent_windows::release::{
    filters_after, named_start_error, parse_action, release_audited, release_result, run_isolation_with, start_state, state_at_start,
    IsolationAction, IsolationOps, RESULT_ABSENT, RESULT_FAILED, RESULT_OK,
};
use agent_windows::serve::{dispatch, keep_stage, parse_mode, start_site, start_with_isolation, Mode, ServeError, StartError, Started, NO_HOOKS};
use agent_windows::session::SessionConfig;
use core_audit::log::{genesis_log, new_log};
use core_audit::model::GENESIS_HASH;
use isolation::{agent_with, isolation_env, listed_isolated, ranged};
use session_support::Boxed;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use sys_windows::isolation_types::{
    Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, ListedStatus, MismatchReason, PortRanges, RangeCheck, ReleaseOutcome, Verdict,
};
use tempfile::tempdir;
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const GOOD: &str = "audit_file: audit-log\n";


pub const HANG_GUARD_SECONDS: u64 = 120;


const PARKED_SECONDS: u64 = 3_600;


pub const MANY_ROUNDS: u64 = 1_000_000;


const DENIED_CODE: u32 = 5;


const TWO_RECORDS: usize = 2;


const THREE_RECORDS: usize = 3;


pub const MANY_CYCLES: u64 = 1_000_000;


const OUTCOME_ACTION: &str = "\"isolation.release\"";


const STARTED_ACTION: &str = "\"isolation.release.started\"";


const STARTED_PARAMETERS: &str = "\"parameters\":{\"result\":\"started\"}";


const REQUEST_ID: &str = "\"request_id\":\"isolation-release\"";


static UNAUDITED_RELEASE: OnceLock<()> = OnceLock::new();


static RELEASE_BEFORE_A_LOST_OUTCOME: OnceLock<()> = OnceLock::new();


static RELEASE_ON_A_DAMAGED_LOG: OnceLock<()> = OnceLock::new();


struct Broken;


impl std::io::Write for Broken {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("closed"))
    }
}


pub fn never_pause(_delay: Duration) -> agent_channel::types::PauseFuture {
    Box::pin(std::future::pending())
}


pub struct Site {
    pub state: PathBuf,
    pub spool: PathBuf,
}


pub fn site(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
    let made = fresh_site(root)?;
    drop(start_site(&made.state, &made.spool, accept_any_entries)?);
    Ok(made)
}


fn listing_of(directory: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(directory)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<String>, std::io::Error>>()?;
    names.sort();
    Ok(names)
}


fn fresh_site(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    fs::write(state.join("settings.yaml"), GOOD)?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok(Site {
        state,
        spool: spool_dir.join("spool"),
    })
}


fn audit_text(made: &Site) -> Result<String, Box<dyn std::error::Error>> {
    Ok(fs::read_to_string(made.state.join("audit-log"))?)
}


fn status_of(verdict: Verdict, findings: Vec<Finding>) -> IsolationStatus {
    IsolationStatus { verdict, findings }
}


fn release_done() -> Result<ReleaseOutcome, IsolationError> {
    Ok(ReleaseOutcome::Released)
}


fn release_unaudited() -> Result<ReleaseOutcome, IsolationError> {
    UNAUDITED_RELEASE.get_or_init(|| ());
    release_done()
}


fn release_before_a_lost_outcome() -> Result<ReleaseOutcome, IsolationError> {
    RELEASE_BEFORE_A_LOST_OUTCOME.get_or_init(|| ());
    release_done()
}


fn release_on_a_damaged_log() -> Result<ReleaseOutcome, IsolationError> {
    RELEASE_ON_A_DAMAGED_LOG.get_or_init(|| ());
    release_done()
}


/// A sync that fails once the outcome record is in the file, so the `.started` record alone is accepted.
fn sync_refusing_the_outcome(file: &mut fs::File) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    if text.contains(OUTCOME_ACTION) {
        Err(std::io::Error::other("disk"))
    } else {
        Ok(())
    }
}


fn release_nothing() -> Result<ReleaseOutcome, IsolationError> {
    Ok(ReleaseOutcome::Absent)
}


fn release_engine_down() -> Result<ReleaseOutcome, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


fn release_refused() -> Result<ReleaseOutcome, IsolationError> {
    Err(IsolationError::Windows {
        operation: "FwpmFilterDeleteById0",
        code: DENIED_CODE,
    })
}


/// A read-back that only answers for the unranged call release makes: handed a range it fails.
fn listing_absent(_plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    match ranges {
        None => Ok(ListedStatus {
            status: status_of(Verdict::Absent, Vec::new()),
            range: RangeCheck::Unverified,
        }),
        Some(_) => Err(IsolationError::EmptyPlan),
    }
}


fn listing_mismatch(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Ok(ListedStatus {
        status: status_of(Verdict::Mismatch(MismatchReason::PortRangeChanged), Vec::new()),
        range: RangeCheck::Checked,
    })
}


fn listing_broken(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(IsolationError::Unreadable { what: "listing" })
}


fn ops_with(release: agent_windows::types::ReleaseFn, listing: agent_windows::types::ListingFn) -> IsolationOps {
    IsolationOps {
        release,
        listing,
        range: ranged,
    }
}


fn run_command(action: IsolationAction, made: &Site, ops: &IsolationOps) -> (Result<(), ServeError>, String) {
    let mut out = Vec::new();
    let result = run_isolation_with(
        action,
        (&made.state, &made.spool),
        (accept_any_entries, &platform_openers(), ops),
        &mut out,
    );
    (result, String::from_utf8_lossy(&out).into_owned())
}


#[test]
fn the_isolation_mode_is_parsed_before_anything_is_opened() -> TestResult {
    let words = |text: &[&str]| text.iter().map(|word| (*word).to_owned()).collect::<Vec<String>>();
    assert_eq!(parse_action("release"), Some(IsolationAction::Release));
    assert_eq!(parse_action("status"), Some(IsolationAction::Status));
    assert_eq!(parse_action("isolate"), None);
    assert_eq!(
        parse_mode(&words(&["isolation", "release", "state", "spool"]))?,
        Mode::Isolation {
            action: IsolationAction::Release,
            state_dir: "state".into(),
            spool: "spool".into()
        }
    );
    assert!(matches!(
        parse_mode(&words(&["isolation", "status", "state", "spool"])),
        Ok(Mode::Isolation {
            action: IsolationAction::Status,
            ..
        })
    ));
    assert!(matches!(
        parse_mode(&words(&["isolation", "isolate", "state", "spool"])),
        Err(ServeError::Usage)
    ));
    assert!(matches!(parse_mode(&words(&["isolation", "release", "state"])), Err(ServeError::Usage)));
    assert!(matches!(parse_mode(&words(&["isolation", "state"])), Err(ServeError::Usage)));
    Ok(())
}


#[test]
fn a_second_start_on_the_same_state_directory_is_agent_running_until_the_first_is_dropped() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let first = start_site(&made.state, &made.spool, accept_any_entries)?;
    let second = start_site(&made.state, &made.spool, accept_any_entries).err();
    assert!(matches!(&second, Some(StartError::Lock(_))), "{second:?}");
    assert_eq!(second.map(|failure| failure.to_string()), Some("agent lock".to_owned()));
    drop(first);
    start_site(&made.state, &made.spool, accept_any_entries)?;
    Ok(())
}


#[test]
fn a_release_while_the_service_holds_the_lock_does_nothing_and_says_agent_running() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let service = start_site(&made.state, &made.spool, accept_any_entries)?;
    let before = audit_text(&made)?;
    let (result, out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    let refused = result.err().ok_or("the release ran while the service held the lock")?;
    let line = agent_windows::serve::error_line(&refused);
    assert!(line.contains("agent_running"), "{line}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(audit_text(&made)?, before);
    drop(service);
    let (after, written) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    assert!(after.is_ok(), "{after:?}");
    assert_eq!(written, "isolation release ok\n");
    Ok(())
}


#[test]
fn a_release_is_audited_once_with_its_filters_and_a_second_one_is_absent() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let (first, written) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    assert!(first.is_ok(), "{first:?}");
    assert_eq!(written, "isolation release ok\n");
    let audit = audit_text(&made)?;
    assert_eq!(audit.matches(OUTCOME_ACTION).count(), 1, "{audit}");
    assert_eq!(audit.matches(STARTED_ACTION).count(), 1, "{audit}");
    let started = audit.lines().find(|line| line.contains(STARTED_ACTION)).ok_or("no started record")?;
    assert!(started.contains(STARTED_PARAMETERS) && started.contains(REQUEST_ID), "{started}");
    assert!(audit.find(STARTED_ACTION) < audit.find(OUTCOME_ACTION), "{audit}");
    assert!(audit.contains("filters_absent"), "{audit}");
    let (second, again) = run_command(IsolationAction::Release, &made, &ops_with(release_nothing, listing_absent));
    assert!(second.is_ok(), "{second:?}");
    assert_eq!(again, "isolation release absent\n");
    let both = audit_text(&made)?;
    assert_eq!(both.matches(OUTCOME_ACTION).count(), TWO_RECORDS, "{both}");
    assert!(both.matches("absent").count() > TWO_RECORDS, "{both}");
    Ok(())
}


#[test]
fn a_release_that_fails_is_audited_failed_with_its_reason_and_the_filters_word_and_exits_with_an_error() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let (result, out) = run_command(IsolationAction::Release, &made, &ops_with(release_engine_down, listing_broken));
    assert!(matches!(result, Err(ServeError::ReleaseFailed(REASON_WFP_UNAVAILABLE))), "{result:?}");
    assert!(out.is_empty());
    let audit = audit_text(&made)?;
    assert!(audit.contains(OUTCOME_ACTION), "{audit}");
    assert!(
        audit.contains(REASON_WFP_UNAVAILABLE) && audit.contains(FILTERS_UNKNOWN) && audit.contains("failed"),
        "{audit}"
    );
    Ok(())
}


#[test]
fn the_read_back_decides_the_release_words() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    assert_eq!(filters_after(&started.agent, listing_absent), FILTERS_ABSENT);
    assert_eq!(filters_after(&started.agent, listing_mismatch), FILTERS_UNKNOWN);
    assert_eq!(filters_after(&started.agent, listing_broken), FILTERS_UNKNOWN);
    assert_eq!(filters_after(&started.agent, listed_isolated), FILTERS_UNKNOWN);
    let refused = agent_with(&made.state, "not-an-endpoint")?;
    assert_eq!(filters_after(&refused, listing_absent), FILTERS_UNKNOWN);
    assert_eq!(release_result(release_done(), FILTERS_ABSENT), Ok(RESULT_OK));
    assert_eq!(release_result(release_nothing(), FILTERS_ABSENT), Ok(RESULT_ABSENT));
    assert_eq!(release_result(release_done(), FILTERS_UNKNOWN), Err(REASON_MISMATCH));
    assert_eq!(release_result(release_nothing(), FILTERS_UNKNOWN), Err(REASON_MISMATCH));
    assert_eq!(release_result(release_refused(), FILTERS_ABSENT), Err("failed"));
    assert_eq!(release_result(release_engine_down(), FILTERS_ABSENT), Err(REASON_WFP_UNAVAILABLE));
    assert_eq!(RESULT_FAILED, "failed");
    Ok(())
}


#[test]
fn a_release_whose_read_back_still_shows_filters_is_a_failed_mismatch_in_the_audit() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let (result, _out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_mismatch));
    assert!(matches!(result, Err(ServeError::ReleaseFailed(REASON_MISMATCH))), "{result:?}");
    let audit = audit_text(&made)?;
    assert!(
        audit.contains(OUTCOME_ACTION) && audit.contains(REASON_MISMATCH) && audit.contains(FILTERS_UNKNOWN),
        "{audit}"
    );
    Ok(())
}


#[test]
fn a_release_that_cannot_be_audited_is_an_error_and_a_failed_output_is_a_report_error() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let read_only = fs::OpenOptions::new().read(true).open(made.state.join("settings.yaml"))?;
    let broken = Started {
        audit: Arc::new(genesis_log(read_only)),
        ..started
    };
    let result = release_audited(&broken, &ops_with(release_unaudited, listing_absent));
    assert!(matches!(result, Err(ServeError::ReleaseAudit(_))), "{result:?}");
    assert!(UNAUDITED_RELEASE.get().is_none(), "the filters were lifted without a record");
    drop(broken);
    let mut out = Broken;
    let written = run_isolation_with(
        IsolationAction::Release,
        (&made.state, &made.spool),
        (accept_any_entries, &platform_openers(), &ops_with(release_done, listing_absent)),
        &mut out,
    );
    assert!(matches!(written, Err(ServeError::Report(_))), "{written:?}");
    let shown = run_isolation_with(
        IsolationAction::Status,
        (&made.state, &made.spool),
        (accept_any_entries, &platform_openers(), &ops_with(release_done, listed_isolated)),
        &mut out,
    );
    assert!(matches!(shown, Err(ServeError::Report(_))), "{shown:?}");
    Ok(())
}


#[test]
fn a_release_whose_outcome_record_fails_leaves_its_started_record() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let file = fs::OpenOptions::new().read(true).append(true).open(made.state.join("audit-log"))?;
    let failing = Started {
        audit: Arc::new(new_log(file, GENESIS_HASH, sync_refusing_the_outcome)),
        ..started
    };
    let result = release_audited(&failing, &ops_with(release_before_a_lost_outcome, listing_absent));
    assert!(matches!(result, Err(ServeError::ReleaseAudit(_))), "{result:?}");
    assert!(RELEASE_BEFORE_A_LOST_OUTCOME.get().is_some(), "the release never ran");
    assert_eq!(audit_text(&made)?.matches(STARTED_ACTION).count(), 1);
    Ok(())
}


#[test]
fn a_release_on_a_log_damaged_in_the_middle_is_refused_and_touches_nothing() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let (first, _out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    assert!(first.is_ok(), "{first:?}");
    let damaged = audit_text(&made)?.replacen("\"started\"", "\"stopped\"", 1);
    fs::write(made.state.join("audit-log"), &damaged)?;
    let names = listing_of(&made.state)?;
    let (result, out) = run_command(IsolationAction::Release, &made, &ops_with(release_on_a_damaged_log, listing_absent));
    assert!(
        matches!(
            result,
            Err(ServeError::Start(StartError::Audit(core_audit::error::AuditError::Broken { .. })))
        ),
        "{result:?}"
    );
    assert!(out.is_empty(), "{out}");
    assert!(
        RELEASE_ON_A_DAMAGED_LOG.get().is_none(),
        "the filters were lifted on a log that does not verify"
    );
    assert_eq!(audit_text(&made)?, damaged);
    assert_eq!(listing_of(&made.state)?, names);
    Ok(())
}


#[test]
fn status_prints_one_line_writes_no_audit_and_runs_beside_the_service() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let service = start_site(&made.state, &made.spool, accept_any_entries)?;
    let before = audit_text(&made)?;
    let (result, out) = run_command(IsolationAction::Status, &made, &ops_with(release_done, listed_isolated));
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(
        out,
        "isolation=active range=checked read=ok foreign_sublayers=0 hard_permits=0 callouts=0\n"
    );
    assert_eq!(audit_text(&made)?, before);
    drop(service);
    Ok(())
}


#[test]
fn status_names_a_refused_state_directory_agent_file_and_endpoint() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let missing = Site {
        state: root.path().join("none"),
        spool: made.spool.clone(),
    };
    let (absent, _out) = run_command(IsolationAction::Status, &missing, &ops_with(release_done, listed_isolated));
    assert!(matches!(absent, Err(ServeError::Start(StartError::StateDir(_)))), "{absent:?}");
    fs::write(made.state.join("agent.yaml"), "tenant: lab\n")?;
    let (refused, _shown) = run_command(IsolationAction::Status, &made, &ops_with(release_done, listed_isolated));
    assert!(matches!(refused, Err(ServeError::Start(StartError::AgentFile(_)))), "{refused:?}");
    fs::write(made.state.join("agent.yaml"), endpoints_text(&made, "not-an-endpoint"))?;
    let (plan, out) = run_command(IsolationAction::Status, &made, &ops_with(release_done, listed_isolated));
    assert!(matches!(plan, Err(ServeError::Start(StartError::AgentFile(_)))), "{plan:?}");
    assert!(out.is_empty(), "{out}");
    Ok(())
}


fn endpoints_text(made: &Site, server: &str) -> String {
    agent::agent_text(&made.state, &made.spool).replace("127.0.0.1:8443", server)
}


#[test]
fn the_production_commands_run_through_dispatch_and_say_the_engine_is_missing() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let words = |action: &str| {
        ["isolation", action]
            .iter()
            .map(|word| (*word).to_owned())
            .chain([made.state.display().to_string(), made.spool.display().to_string()])
            .collect::<Vec<String>>()
    };
    assert!(dispatch(&words("status")).is_ok());
    let released = dispatch(&words("release"));
    assert!(matches!(released, Err(ServeError::ReleaseFailed(REASON_WFP_UNAVAILABLE))), "{released:?}");
    assert!(audit_text(&made)?.contains(OUTCOME_ACTION));
    Ok(())
}


fn isolated_with_findings(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    listed_isolated(plan, ranges).map(|mut listed| {
        listed.status.findings.push(Finding::CalloutFilter {
            layer: Layer::ConnectV4,
            sublayer: 1,
        });
        listed
    })
}


fn parts(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: 0 })
}


#[tokio::test]
async fn the_state_found_at_start_is_audited_unless_the_filters_are_absent() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    let env_with = |listing: agent_windows::types::ListingFn| -> Result<_, Box<dyn std::error::Error>> {
        Ok(agent_windows::isolation::IsolationEnv {
            listing,
            ..isolation_env(&made.state)?
        })
    };
    let audited = |text: &str| -> Result<usize, Box<dyn std::error::Error>> { Ok(audit_text(&made)?.matches(text).count()) };
    state_at_start(&env_with(listing_absent_ranged)?, &started.audit).await;
    assert_eq!(audited("isolation.state_at_start")?, 0);
    state_at_start(&env_with(isolated_with_findings)?, &started.audit).await;
    assert_eq!(audited("isolation.state_at_start")?, 1);
    assert_eq!(audited("active_overridable")?, 1);
    assert_eq!(audited("callouts=1")?, 1);
    state_at_start(&env_with(listing_mismatch)?, &started.audit).await;
    assert_eq!(audited("isolation.state_at_start")?, TWO_RECORDS);
    state_at_start(&env_with(parts)?, &started.audit).await;
    assert_eq!(audited("isolation.state_at_start")?, THREE_RECORDS);
    assert_eq!(audited("wfp_unavailable")?, 1);
    let read_only = fs::OpenOptions::new().read(true).open(made.state.join("settings.yaml"))?;
    state_at_start(&env_with(listed_isolated)?, &genesis_log(read_only)).await;
    assert_eq!(audited("isolation.state_at_start")?, THREE_RECORDS);
    Ok(())
}


fn listing_absent_ranged(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Ok(ListedStatus {
        status: status_of(Verdict::Absent, Vec::new()),
        range: RangeCheck::Checked,
    })
}


#[test]
fn the_start_words_are_fixed() -> TestResult {
    let present = Ok(ListedStatus {
        status: status_of(Verdict::Isolated, Vec::new()),
        range: RangeCheck::Checked,
    });
    assert_eq!(
        start_state(&present),
        ("active", None, Some("foreign_sublayers=0 hard_permits=0 callouts=0".to_owned()))
    );
    assert_eq!(start_state(&Err("busy")), ("unknown", Some("busy"), None));
    Ok(())
}


pub fn empty_output(_request: &RunRequest<'_>, _sink: &mut dyn FnMut(&[u8])) -> Result<RunEnd, RunError> {
    Ok(RunEnd::Done)
}


pub fn parked(_seconds: u64) -> Duration {
    Duration::from_secs(PARKED_SECONDS)
}


pub fn applied_fake(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Ok(())
}


fn ending_session<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, _executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    Box::pin(async { 1 })
}


const VERSION_FILE: &str = "executors-version";


fn recording_session<'a>(agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    let recorded = agent
        .state_file
        .parent()
        .map(|directory| directory.join(VERSION_FILE))
        .ok_or_else(|| std::io::Error::other("state file has no parent"))
        .and_then(|path| fs::write(path, executors.version));
    Box::pin(async move {
        recorded
            .inspect_err(|error| tracing::error!(%error, "version not recorded"))
            .map_or(0, |()| 1)
    })
}


#[test]
fn the_entry_point_hands_the_session_the_compiled_version_the_heartbeat_sends() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: recording_session,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(std::future::pending()), &NO_HOOKS, None, config, None),
                (
                    applied_fake,
                    listed_isolated,
                    ranged,
                    spawn_named,
                    keep_stage,
                    no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime.block_on(guarded).map_err(|_| "hang guard: the start did not end")?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    let recorded = fs::read_to_string(made.state.join(VERSION_FILE))?;
    assert_eq!(recorded, agent_windows::dispatch::AGENT_WINDOWS_VERSION);
    Ok(())
}


#[test]
fn the_start_audits_the_found_state_before_it_reports_running() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let audit_path = made.state.join("audit-log");
    let seen_before_running = AtomicBool::new(false);
    let running = || -> Result<(), ServeError> {
        let text = fs::read_to_string(&audit_path).map_err(ServeError::Report)?;
        seen_before_running.store(text.contains("isolation.state_at_start") && text.contains("active"), Ordering::SeqCst);
        Ok(())
    };
    let hooks = agent_windows::serve::Hooks {
        running: &running,
        stopping: NO_HOOKS.stopping,
    };
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: ending_session,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(std::future::pending()), &hooks, None, config, None),
                (
                    applied_fake,
                    listed_isolated,
                    ranged,
                    spawn_named,
                    keep_stage,
                    no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime.block_on(guarded).map_err(|_| "hang guard: the start did not end")?;
    assert!(matches!(result, Err(ServeError::RoundCap)), "{result:?}");
    assert!(seen_before_running.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_refusal_for_lack_of_rights_is_not_elevated_and_every_other_start_error_keeps_its_name() -> TestResult {
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let other = || std::io::Error::other("disk");
    assert!(matches!(
        named_start_error(StartError::StateDir(AppError::Io(denied()))),
        ServeError::NotElevated
    ));
    assert!(matches!(
        named_start_error(StartError::Lock(LockError::NotElevated(denied()))),
        ServeError::NotElevated
    ));
    assert!(matches!(
        named_start_error(StartError::StateDir(AppError::Io(other()))),
        ServeError::Start(StartError::StateDir(_))
    ));
    assert!(matches!(
        named_start_error(StartError::Lock(LockError::AgentRunning)),
        ServeError::Start(StartError::Lock(LockError::AgentRunning))
    ));
    assert!(matches!(
        named_start_error(StartError::SpoolDir(AppError::Io(denied()))),
        ServeError::Start(StartError::SpoolDir(_))
    ));
    assert!(ServeError::NotElevated.to_string().starts_with("not_elevated"));
    Ok(())
}


#[test]
fn a_release_on_a_site_never_started_is_refused_and_creates_nothing() -> TestResult {
    let root = tempdir()?;
    let made = fresh_site(root.path())?;
    let before = (listing_of(&made.state)?, listing_of(made.spool.parent().ok_or("no parent")?)?);
    let (result, out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    let refused = result.err().ok_or("the release ran on a site never started")?;
    assert!(matches!(refused, ServeError::SiteNotStarted), "{refused:?}");
    assert_eq!(
        agent_windows::serve::error_line(&refused),
        "site_not_started: start the Ostyr service once, then run isolation release"
    );
    assert!(out.is_empty(), "{out}");
    let after = (listing_of(&made.state)?, listing_of(made.spool.parent().ok_or("no parent")?)?);
    assert_eq!(before, after);
    assert!(!made.state.join("agent.lock").exists());
    assert!(!made.state.join("audit-log").exists());
    Ok(())
}


#[test]
fn a_release_with_a_lock_but_no_audit_file_is_the_same_refusal_and_creates_no_audit() -> TestResult {
    let root = tempdir()?;
    let made = fresh_site(root.path())?;
    fs::write(made.state.join("agent.lock"), b"")?;
    let before = listing_of(&made.state)?;
    let (result, out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    assert!(matches!(result, Err(ServeError::SiteNotStarted)), "{result:?}");
    assert!(out.is_empty(), "{out}");
    assert_eq!(before, listing_of(&made.state)?);
    assert!(!made.state.join("audit-log").exists());
    Ok(())
}


#[test]
fn a_service_start_on_a_fresh_site_creates_the_lock_and_the_audit_file() -> TestResult {
    let root = tempdir()?;
    let made = fresh_site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    assert!(made.state.join("agent.lock").is_file());
    assert!(made.state.join("audit-log").is_file());
    drop(started);
    Ok(())
}


#[test]
fn a_release_on_a_lock_that_is_a_directory_keeps_its_own_error() -> TestResult {
    let root = tempdir()?;
    let made = fresh_site(root.path())?;
    fs::create_dir(made.state.join("agent.lock"))?;
    let (result, _out) = run_command(IsolationAction::Release, &made, &ops_with(release_done, listing_absent));
    let refused = result.err().ok_or("accepted")?;
    assert!(!matches!(refused, ServeError::SiteNotStarted), "{refused:?}");
    Ok(())
}


#[test]
fn only_a_missing_file_is_the_site_not_started_refusal() -> TestResult {
    let missing = || std::io::Error::from(std::io::ErrorKind::NotFound);
    let other = || std::io::Error::other("disk");
    assert!(matches!(
        named_start_error(StartError::Lock(LockError::Io(missing()))),
        ServeError::SiteNotStarted
    ));
    assert!(matches!(
        named_start_error(StartError::Audit(core_audit::error::AuditError::Io(missing()))),
        ServeError::SiteNotStarted
    ));
    assert!(matches!(
        named_start_error(StartError::Lock(LockError::Io(other()))),
        ServeError::Start(StartError::Lock(LockError::Io(_)))
    ));
    assert!(matches!(
        named_start_error(StartError::Audit(core_audit::error::AuditError::Io(other()))),
        ServeError::Start(StartError::Audit(_))
    ));
    Ok(())
}


const UPDATE_VERSION: &str = "999.0.0";


const UPDATE_PARTS: [u16; 4] = [999, 0, 0, 0];


const RELEASE_SEED: u8 = 1;


const SEED_BYTES: usize = 32;


const NONCE_BYTES: usize = 16;


const UPDATE_NOW: u64 = 1_000;


const FAR_FUTURE: u64 = u64::MAX / 2;


const KEYS: &str = "keys:\n  - id: release-1\n    public_key: iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=\n    not_before: 0\n    not_after: 4611686018427387903\n    revoked: false\n";


fn update_content() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    crate::pe::pe_file(&crate::pe::VersionSpec {
        version: UPDATE_PARTS,
        ..crate::pe::sysmon_spec()
    })
}


fn update_now() -> u64 {
    UPDATE_NOW
}


fn fetch_the_content(sha256: &str, size: u64, directory: &Path) -> Result<agent_channel::model::Staged, agent_channel::error::FetchError> {
    let content = update_content().map_err(|_error| agent_channel::error::FetchError::Connect)?;
    fs::write(directory.join(format!("{sha256}.exe")), content).map_err(|_error| agent_channel::error::FetchError::Connect)?;
    Ok(agent_channel::model::Staged {
        path: directory.join(sha256),
        sha256: sha256.to_owned(),
        size,
    })
}


fn good_stage(stage: &mut agent_windows::update_stage::StageEnv) {
    stage.now = update_now;
    stage.protect = isolation::protect_plain;
    stage.fetch = Box::new(|_runtime, sha256, size, directory| fetch_the_content(sha256, size, directory));
    match isolation::fake_swap(&stage.state_dir) {
        Ok(swap) => stage.swap = swap,
        Err(error) => tracing::error!(%error, "the fixture program directory was not made"),
    }
}


fn update_command() -> Result<agent_command::model::Command, Box<dyn std::error::Error>> {
    let content = update_content()?;
    let sha256 = agent_windows::install::hex_text(&sys_windows::service_plan::executable_digest(&content));
    let size = u64::try_from(content.len())?;
    let release_signature = agent_command::release::sign_release(&[RELEASE_SEED; SEED_BYTES], "windows", UPDATE_VERSION, &sha256, size)?;
    Ok(agent_command::model::Command {
        key_id: "k".to_owned(),
        key_class: agent_command::model::KeyClass::Sensitive,
        agent_id: "pc01".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: 1,
        expires_at: FAR_FUTURE,
        sequence: 1,
        nonce: [0; NONCE_BYTES],
        action: agent_command::model::Action::Update {
            version: UPDATE_VERSION.to_owned(),
            sha256,
            size,
            release_signature,
        },
    })
}


fn send_update(executors: &Executors<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let update = executors.update.ok_or("no update executor")?;
    update(update_command()?).map_err(|refused| refused.to_string())?;
    Ok(())
}


fn update_then_wait<'a>(_agent: &'a AgentFile, _dirs: &'a SpoolDirs, executors: &'a Executors<'a>, _config: &'a SessionConfig) -> Boxed<'a> {
    let sent = send_update(executors);
    Box::pin(async move {
        match sent {
            Ok(()) => std::future::pending::<u64>().await,
            Err(error) => {
                tracing::error!(%error, "the update was not sent");
                1
            }
        }
    })
}


#[test]
fn an_installed_update_ends_the_service_with_the_restart_error_through_the_production_wiring() -> TestResult {
    isolation::force_logging()?;
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::write(made.state.join("release-keys.yaml"), KEYS)?;
    fs::write(made.state.join("command.state"), "")?;
    let config = SessionConfig {
        pause: never_pause,
        max_cycles: MANY_CYCLES,
        cycles: update_then_wait,
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guarded = async {
        tokio::time::timeout(
            Duration::from_secs(HANG_GUARD_SECONDS),
            start_with_isolation(
                &made.state,
                &made.spool,
                MANY_ROUNDS,
                (empty_output, parked, accept_any_entries),
                (Box::pin(std::future::pending()), &NO_HOOKS, None, config, None),
                (
                    applied_fake,
                    listed_isolated,
                    ranged,
                    spawn_named,
                    good_stage,
                    no_metrics,
                    agent_windows::deploy_slot::unsupported_body,
                ),
            ),
        )
        .await
    };
    let result = runtime
        .block_on(guarded)
        .map_err(|_| "hang guard: the installed update never ended the service")?;
    assert!(matches!(result, Err(ServeError::UpdateRestart)), "{result:?}");
    assert_eq!(agent_windows::serve::exit_number(&result), agent_windows::serve::EXIT_UPDATE_RESTART);
    let program = made.state.join("program");
    assert_eq!(fs::read(program.join(isolation::PROGRAM_FILE_NAME))?, update_content()?);
    assert_eq!(fs::read(program.join("ostyr-agent-windows.previous.exe"))?, isolation::OLD_IMAGE);
    assert!(made.state.join("update").join("pending").is_file());
    let spooled = fs::read_to_string(&made.spool)?;
    assert!(spooled.contains("update_installing"), "{spooled}");
    Ok(())
}


async fn ready_interrupt() -> std::io::Result<()> {
    Ok(())
}


#[tokio::test]
async fn a_stop_that_is_ready_with_the_update_end_wins_and_the_end_alone_sets_the_flag() -> TestResult {
    let root = tempdir()?;
    let stage = isolation::stage_base(root.path())?;
    let flag = AtomicBool::new(false);
    stage.end.notify_one();
    agent_windows::serve::interrupt_or_update(Box::pin(ready_interrupt()), &stage, &flag).await?;
    assert!(!flag.load(Ordering::SeqCst));
    assert!(matches!(agent_windows::serve::update_exit(Ok(()), &flag), Ok(())));
    agent_windows::serve::interrupt_or_update(Box::pin(std::future::pending()), &stage, &flag).await?;
    assert!(flag.load(Ordering::SeqCst));
    assert!(matches!(agent_windows::serve::update_exit(Ok(()), &flag), Err(ServeError::UpdateRestart)));
    assert!(matches!(
        agent_windows::serve::update_exit(Err(ServeError::RoundCap), &flag),
        Err(ServeError::RoundCap)
    ));
    Ok(())
}
