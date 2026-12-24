#![cfg(unix)]


use crate::agent;
use crate::isolation_common as isolation;
use crate::types;
use agent::install_agent_file;
use agent_channel::spool_dirs::accept_any_entries;
use agent_command::model::KeyClass;
use agent_windows::dispatch::{run_admin_worker, run_settled, AdminEnv, AdminKind, AdminOrder, COMMAND_DECLARED_KEYS, MAX_ORDER_POLLS};
use agent_windows::isolation::{
    apply, channel_listed, counts_text, engine_missing_isolate, engine_missing_listing, engine_missing_range, filters_word, head_text, isolate_order,
    isolation_head, isolation_read, prepare, range_word, read_listing, read_word, reason_of, settle_applied, state_check, state_word, Applied,
    IsolationEnv, FILTERS_ABSENT, FILTERS_APPLIED, FILTERS_UNKNOWN, ISOLATE_FN, ISOLATION_READ_SECONDS, LISTING_FN, MAX_RANGE_WORKERS,
    MAX_STATUS_READS, RANGE_FN, READ_BUSY, READ_FAILED, READ_PLAN_REFUSED, READ_TIMEOUT, READ_WFP_UNAVAILABLE, REASON_ENDPOINT_NOT_LISTED,
    REASON_FAILED, REASON_MISMATCH, REASON_PLAN_REFUSED, REASON_RANGE_UNAVAILABLE, REASON_STATE_ABSENT, REASON_STATE_REFUSED, REASON_WFP_UNAVAILABLE,
    REASON_WORKER_LOST, REASON_WORKER_UNAVAILABLE, STATE_ABSENT, STATE_ACTIVE, STATE_ACTIVE_OVERRIDABLE, STATE_MISMATCH, STATE_UNKNOWN,
};
use agent_windows::serve::{admin_env, start_site, Started};
use core_audit::log::genesis_log;
use core_config::reload::{ReloadContext, RELOAD_DECLARED_KEYS};
use isolation::{
    agent_with, applied, dropping_spawn, isolated, isolation_env, listed_isolated, machine_ranges, ranged, refusing_spawn, LISTED_SERVER, WORKER_CAP,
};
use std::fs::{self, OpenOptions};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use sys_windows::isolation_plan::render_plan;
use sys_windows::isolation_types::{
    Field, Finding, IsolationError, IsolationPlan, IsolationStatus, Layer, MatchType, MismatchReason, ObjectFault, PlanFault, PortRange, PortRanges,
    Verdict,
};
use sys_windows::isolation_types::{ListedStatus, PortRangeFault, RangeCheck};
use sys_windows::range_workers::{claim_worker, range_workers};
use sys_windows::types::{DirAclError, RangeWorkers};
use tempfile::tempdir;
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const SEQUENCE: u64 = 9;


const ZERO_BYTE: u8 = 0;


const TOO_MANY: usize = 9;


const CAP: usize = 5;


const SECOND: u64 = 2;


const EXPECTED_CAP: usize = 2;


const LOW: u16 = 49_152;


const HIGH: u16 = 65_535;


const ENGINE_CODE: u32 = 1_722;


const OTHER_SERVER: &str = "192.0.2.77:8443";


const V6_SERVER: &str = "[2001:db8::1]:8443";


fn windows_failure() -> IsolationError {
    IsolationError::Windows { operation: "test", code: 1 }
}


fn failing(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(windows_failure())
}


fn unavailable(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::EngineUnavailable { code: ENGINE_CODE })
}


fn mismatching(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::Mismatch(MismatchReason::Differs { missing: 1, extra: 1 }))
}


fn panicking(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    std::panic::resume_unwind(Box::new(ZERO_BYTE))
}


fn absent(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Absent,
        findings: Vec::new(),
    })
}


fn listed_absent(plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    absent(plan).map(|status| ListedStatus {
        status,
        range: RangeCheck::Checked,
    })
}


fn listed_unreadable(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(windows_failure())
}


fn listed_unavailable(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(IsolationError::EngineUnavailable { code: ENGINE_CODE })
}


fn listed_panicking(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    std::panic::resume_unwind(Box::new(ZERO_BYTE))
}


fn listed_refused(_plan: &IsolationPlan, _ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    Err(IsolationError::EmptyPlan)
}


fn listed_overridable(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    overridable(plan).map(|status| ListedStatus {
        status,
        range: ranges.map_or(RangeCheck::Unverified, |_given| RangeCheck::Checked),
    })
}


fn range_unreadable(_workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    Err(IsolationError::PortRange(PortRangeFault::Unreadable))
}


fn mismatched(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Mismatch(MismatchReason::PortRangeChanged),
        findings: Vec::new(),
    })
}


fn objected(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Object(ObjectFault::ProviderMissing),
        findings: Vec::new(),
    })
}


fn unreadable(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Err(windows_failure())
}


fn refusing_judge(_paths: &[PathBuf]) -> Result<(), DirAclError> {
    Err(DirAclError::Open {
        path: PathBuf::new(),
        kind: std::io::ErrorKind::PermissionDenied,
    })
}


fn overridable(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Isolated,
        findings: vec![Finding::HardPermit {
            layer: Layer::ConnectV4,
            sublayer: 0,
        }],
    })
}


fn address(text: &str) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    Ok(text.parse()?)
}


fn rendered(servers: &[&str]) -> Result<Vec<sys_windows::isolation_types::FilterSpec>, Box<dyn std::error::Error>> {
    let endpoints = servers.iter().map(|text| address(text)).collect::<Result<Vec<_>, _>>()?;
    let range = PortRange { low: LOW, high: HIGH };
    Ok(render_plan(&IsolationPlan { endpoints }, &PortRanges { v4: range, v6: range })?)
}


fn with_state(root: &Path) -> Result<IsolationEnv, Box<dyn std::error::Error>> {
    fs::write(root.join("command.state"), "")?;
    isolation_env(root)
}


#[test]
fn the_fixed_reason_of_each_error_never_carries_its_text() -> TestResult {
    let refused = [
        IsolationError::EmptyPlan,
        IsolationError::TooManyEndpoints { count: TOO_MANY, max: CAP },
        IsolationError::Endpoint {
            index: 0,
            fault: PlanFault::Loopback,
        },
    ];
    refused.iter().for_each(|error| assert_eq!(reason_of(error), REASON_PLAN_REFUSED));
    assert_eq!(
        reason_of(&IsolationError::EngineUnavailable { code: ENGINE_CODE }),
        REASON_WFP_UNAVAILABLE
    );
    assert_eq!(reason_of(&IsolationError::Mismatch(MismatchReason::PortRangeChanged)), REASON_MISMATCH);
    assert_eq!(reason_of(&windows_failure()), REASON_FAILED);
    assert_eq!(reason_of(&IsolationError::PortRange(PortRangeFault::Busy)), REASON_RANGE_UNAVAILABLE);
    assert_eq!(reason_of(&IsolationError::PortRange(PortRangeFault::Timeout)), REASON_RANGE_UNAVAILABLE);
    assert_eq!(reason_of(&IsolationError::Unrenderable), REASON_FAILED);
    Ok(())
}


#[test]
fn the_channel_is_listed_only_when_every_address_has_its_connect_and_inbound_permit() -> TestResult {
    let both = rendered(&[LISTED_SERVER, V6_SERVER])?;
    assert!(channel_listed(&[address(LISTED_SERVER)?, address(V6_SERVER)?], &both));
    assert!(!channel_listed(&[address(OTHER_SERVER)?], &both));
    assert!(!channel_listed(&[address(LISTED_SERVER)?, address(OTHER_SERVER)?], &both));
    assert!(!channel_listed(&[address("192.0.2.1:8444")?], &both));
    assert!(!channel_listed(&[], &both));
    let only_v4 = rendered(&[LISTED_SERVER])?;
    assert!(!channel_listed(&[address(V6_SERVER)?], &only_v4));
    let without_inbound: Vec<_> = both.iter().filter(|spec| spec.layer != Layer::InboundTransportV4).cloned().collect();
    assert!(!channel_listed(&[address(LISTED_SERVER)?], &without_inbound));
    let mut ranged = both.clone();
    ranged
        .iter_mut()
        .flat_map(|spec| spec.conditions.iter_mut())
        .filter(|condition| condition.field == Field::RemotePort)
        .for_each(|condition| condition.match_type = MatchType::Range);
    assert!(!channel_listed(&[address(LISTED_SERVER)?], &ranged));
    let without_connect: Vec<_> = both.iter().filter(|spec| spec.layer != Layer::ConnectV6).cloned().collect();
    assert!(!channel_listed(&[address(V6_SERVER)?], &without_connect));
    Ok(())
}


#[test]
fn the_state_file_must_exist_and_every_entry_must_pass_the_judge() -> TestResult {
    let root = tempdir()?;
    let absent_state = isolation_env(root.path())?;
    assert_eq!(state_check(&absent_state), Err(REASON_STATE_ABSENT));
    let present = with_state(root.path())?;
    assert_eq!(state_check(&present), Ok(()));
    let refused = IsolationEnv {
        judge: refusing_judge,
        ..with_state(root.path())?
    };
    assert_eq!(state_check(&refused), Err(REASON_STATE_REFUSED));
    let mut beneath_a_file = with_state(root.path())?;
    beneath_a_file.agent.state_file = root.path().join("command.state").join("below");
    assert_eq!(state_check(&beneath_a_file), Err(REASON_STATE_REFUSED));
    Ok(())
}


#[test]
fn every_check_runs_before_any_wfp_call_and_names_its_reason() -> TestResult {
    let root = tempdir()?;
    let failing_env = |env: IsolationEnv| IsolationEnv {
        isolate: failing,
        listing: listed_unreadable,
        ..env
    };
    assert_eq!(prepare(&failing_env(isolation_env(root.path())?)).err(), Some(REASON_STATE_ABSENT));
    let good = with_state(root.path())?;
    assert_eq!(prepare(&good)?.endpoints, vec![address(LISTED_SERVER)?]);
    let loopback = IsolationEnv {
        agent: agent_with(root.path(), "127.0.0.1:8443")?,
        ..with_state(root.path())?
    };
    assert_eq!(prepare(&loopback).err(), Some(REASON_PLAN_REFUSED));
    let unparsable = IsolationEnv {
        agent: agent_with(root.path(), "not-an-endpoint")?,
        ..with_state(root.path())?
    };
    assert_eq!(prepare(&unparsable).err(), Some(REASON_PLAN_REFUSED));
    let unlisted = IsolationEnv {
        channel: vec![address(OTHER_SERVER)?],
        ..with_state(root.path())?
    };
    assert_eq!(prepare(&unlisted).err(), Some(REASON_ENDPOINT_NOT_LISTED));
    let nothing = IsolationEnv {
        channel: Vec::new(),
        ..with_state(root.path())?
    };
    assert_eq!(prepare(&nothing).err(), Some(REASON_ENDPOINT_NOT_LISTED));
    Ok(())
}


#[tokio::test]
async fn a_refused_order_never_reaches_the_wfp_calls() -> TestResult {
    let root = tempdir()?;
    let loud = |env: IsolationEnv| IsolationEnv {
        isolate: failing,
        listing: listed_unreadable,
        ..env
    };
    let unlisted = loud(IsolationEnv {
        channel: vec![address(OTHER_SERVER)?],
        ..with_state(root.path())?
    });
    assert_eq!(isolate_order(&unlisted).await, (Err(REASON_ENDPOINT_NOT_LISTED), None));
    let other = tempdir()?;
    let no_state = loud(isolation_env(other.path())?);
    assert_eq!(isolate_order(&no_state).await, (Err(REASON_STATE_ABSENT), None));
    Ok(())
}


#[test]
fn the_read_back_runs_once_after_an_apply_that_may_have_left_filters_and_never_after_a_refusal() -> TestResult {
    let plan = IsolationPlan {
        endpoints: vec![address(LISTED_SERVER)?],
    };
    let workers = range_workers(WORKER_CAP);
    let done = apply((applied, listed_isolated, ranged), &workers, &plan);
    assert!(done.applied.is_ok() && matches!(done.read, Some(Ok(_))));
    assert!(apply((unavailable, listed_isolated, ranged), &workers, &plan).read.is_none());
    assert!(apply((refused_plan, listed_isolated, ranged), &workers, &plan).read.is_none());
    assert!(apply((mismatching, listed_isolated, ranged), &workers, &plan).read.is_some());
    assert!(apply((failing, listed_absent, ranged), &workers, &plan).read.is_some());
    Ok(())
}


fn refused_plan(_plan: &IsolationPlan, _ranges: &PortRanges) -> Result<(), IsolationError> {
    Err(IsolationError::EmptyPlan)
}


#[test]
fn the_state_and_filters_words_are_fixed_and_the_counts_name_no_foreign_object() -> TestResult {
    assert_eq!(state_word(&isolated(&plan()?)?), STATE_ACTIVE);
    assert_eq!(state_word(&overridable(&plan()?)?), STATE_ACTIVE_OVERRIDABLE);
    assert_eq!(state_word(&absent(&plan()?)?), STATE_ABSENT);
    assert_eq!(state_word(&mismatched(&plan()?)?), STATE_MISMATCH);
    assert_eq!(state_word(&objected(&plan()?)?), STATE_UNKNOWN);
    assert_eq!(filters_word(&isolated(&plan()?)), FILTERS_APPLIED);
    assert_eq!(filters_word(&mismatched(&plan()?)), FILTERS_APPLIED);
    assert_eq!(filters_word(&absent(&plan()?)), FILTERS_ABSENT);
    assert_eq!(filters_word(&objected(&plan()?)), FILTERS_UNKNOWN);
    assert_eq!(filters_word(&unreadable(&plan()?)), FILTERS_UNKNOWN);
    assert_eq!(counts_text(&overridable(&plan()?)?), "foreign_sublayers=0 hard_permits=1 callouts=0");
    let all = IsolationStatus {
        verdict: Verdict::Isolated,
        findings: vec![
            Finding::ForeignTopSublayer { key: 1 },
            Finding::CalloutFilter {
                layer: Layer::ConnectV6,
                sublayer: SECOND.into(),
            },
            Finding::CalloutFilter {
                layer: Layer::ConnectV4,
                sublayer: SECOND.into(),
            },
        ],
    };
    assert_eq!(counts_text(&all), "foreign_sublayers=1 hard_permits=0 callouts=2");
    Ok(())
}


fn plan() -> Result<IsolationPlan, Box<dyn std::error::Error>> {
    Ok(IsolationPlan {
        endpoints: vec![address(LISTED_SERVER)?],
    })
}


fn done(result: Result<(), IsolationError>, read: Option<Result<IsolationStatus, IsolationError>>) -> Applied {
    Applied { applied: result, read }
}


#[test]
fn only_an_active_read_back_makes_the_isolate_ok_and_any_other_answer_is_a_mismatch_with_filters_left() -> TestResult {
    let (ok, filters) = settle_applied(done(Ok(()), Some(isolated(&plan()?))));
    assert_eq!(
        ok,
        Ok("isolated isolation=active foreign_sublayers=0 hard_permits=0 callouts=0".to_owned())
    );
    assert_eq!(filters, Some(FILTERS_APPLIED));
    let (overridable_ok, _) = settle_applied(done(Ok(()), Some(overridable(&plan()?))));
    assert!(overridable_ok?.contains("isolation=active_overridable"));
    assert_eq!(
        settle_applied(done(Ok(()), Some(absent(&plan()?)))),
        (Err(REASON_MISMATCH), Some(FILTERS_ABSENT))
    );
    assert_eq!(
        settle_applied(done(Ok(()), Some(mismatched(&plan()?)))),
        (Err(REASON_MISMATCH), Some(FILTERS_APPLIED))
    );
    assert_eq!(
        settle_applied(done(Ok(()), Some(unreadable(&plan()?)))),
        (Err(REASON_MISMATCH), Some(FILTERS_UNKNOWN))
    );
    assert_eq!(settle_applied(done(Ok(()), None)), (Err(REASON_MISMATCH), Some(FILTERS_UNKNOWN)));
    Ok(())
}


#[test]
fn an_apply_failure_carries_its_reason_and_the_filters_word_of_the_read_back() -> TestResult {
    let failed = settle_applied(done(Err(windows_failure()), Some(isolated(&plan()?))));
    assert_eq!(failed, (Err(REASON_FAILED), Some(FILTERS_APPLIED)));
    let mismatch = settle_applied(done(
        Err(IsolationError::Mismatch(MismatchReason::PortRangeChanged)),
        Some(absent(&plan()?)),
    ));
    assert_eq!(mismatch, (Err(REASON_MISMATCH), Some(FILTERS_ABSENT)));
    let unknown = settle_applied(done(Err(windows_failure()), Some(unreadable(&plan()?))));
    assert_eq!(unknown, (Err(REASON_FAILED), Some(FILTERS_UNKNOWN)));
    let unavailable_engine = settle_applied(done(Err(IsolationError::EngineUnavailable { code: ENGINE_CODE }), None));
    assert_eq!(unavailable_engine, (Err(REASON_WFP_UNAVAILABLE), None));
    Ok(())
}


#[tokio::test]
async fn the_order_applies_on_the_blocking_pool_and_reports_what_the_read_back_found() -> TestResult {
    let root = tempdir()?;
    let good = with_state(root.path())?;
    let (ok, filters) = isolate_order(&good).await;
    assert!(ok?.starts_with("isolated isolation=active"));
    assert_eq!(filters, Some(FILTERS_APPLIED));
    let broken = IsolationEnv {
        isolate: failing,
        listing: listed_absent,
        ..with_state(root.path())?
    };
    assert_eq!(isolate_order(&broken).await, (Err(REASON_FAILED), Some(FILTERS_ABSENT)));
    let stopped_engine = IsolationEnv {
        isolate: unavailable,
        ..with_state(root.path())?
    };
    assert_eq!(isolate_order(&stopped_engine).await, (Err(REASON_WFP_UNAVAILABLE), None));
    let crashed = IsolationEnv {
        isolate: panicking,
        ..with_state(root.path())?
    };
    assert_eq!(isolate_order(&crashed).await, (Err(REASON_WORKER_LOST), Some(FILTERS_UNKNOWN)));
    Ok(())
}


#[tokio::test]
async fn a_thread_that_cannot_start_or_is_lost_is_a_fixed_reason_and_a_refused_start_touches_no_filter() -> TestResult {
    let root = tempdir()?;
    let refused = IsolationEnv {
        spawn: refusing_spawn,
        ..with_state(root.path())?
    };
    assert_eq!(isolate_order(&refused).await, (Err(REASON_WORKER_UNAVAILABLE), None));
    let lost = IsolationEnv {
        spawn: dropping_spawn,
        ..with_state(root.path())?
    };
    assert_eq!(isolate_order(&lost).await, (Err(REASON_WORKER_LOST), Some(FILTERS_UNKNOWN)));
    Ok(())
}


#[tokio::test]
async fn a_read_whose_thread_cannot_start_or_is_lost_fails_and_gives_its_claim_back() -> TestResult {
    let root = tempdir()?;
    let one_slot = range_workers(1);
    let refused = IsolationEnv {
        spawn: refusing_spawn,
        reads: one_slot.clone(),
        ..with_state(root.path())?
    };
    assert_eq!(isolation_read(&refused).await.map(|listed| listed.range), Err(READ_FAILED));
    let lost = IsolationEnv {
        spawn: dropping_spawn,
        reads: one_slot.clone(),
        ..with_state(root.path())?
    };
    assert_eq!(isolation_read(&lost).await.map(|listed| listed.range), Err(READ_FAILED));
    let next = IsolationEnv {
        reads: one_slot,
        ..with_state(root.path())?
    };
    assert_eq!(isolation_read(&next).await.map(|listed| listed.range), Ok(RangeCheck::Checked));
    Ok(())
}


#[test]
fn the_command_keys_are_the_reload_keys_plus_filters_and_the_desktop_keys() -> TestResult {
    assert_eq!(
        COMMAND_DECLARED_KEYS.get(..RELOAD_DECLARED_KEYS.len()),
        Some(RELOAD_DECLARED_KEYS.as_slice())
    );
    assert_eq!(
        COMMAND_DECLARED_KEYS.get(RELOAD_DECLARED_KEYS.len()..),
        Some(["filters", "requester", "session_id", "sid"].as_slice())
    );
    Ok(())
}


struct Logged {
    env: AdminEnv,
    log_path: PathBuf,
    _root: tempfile::TempDir,
}


fn logged(isolate: agent_windows::types::IsolateWithFn, listing: agent_windows::types::ListingFn) -> Result<Logged, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), "audit_file: audit-log\n")?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let isolation = IsolationEnv {
        isolate,
        listing,
        ..with_state(root.path())?
    };
    Ok(Logged {
        env: AdminEnv {
            state_dir: root.path().to_path_buf(),
            status: agent_windows::dispatch::judged_status,
            audit: Arc::new(genesis_log(writer)),
            context: ReloadContext {
                actor_id: "agent_windows_command".to_owned(),
                tenant: "lab".to_owned(),
                module: "agent_windows_command".to_owned(),
                target: "settings.yaml".to_owned(),
                origin: "reload".to_owned(),
            },
            isolation,
            restart: Arc::new(tokio::sync::Notify::new()),
            last_isolate: tokio::sync::Mutex::new(None),
            outcomes: isolation::sink_at(&root.path().join("spool")),
            terminate: agent_windows::dispatch::TERMINATE_FN,
            policy: isolation::policy_env(root.path()),
            update: isolation::update_env(root.path())?,
            deploy: isolation::deploy_env(root.path()),
        },
        log_path,
        _root: root,
    })
}


async fn audited(made: &Logged) -> Result<String, Box<dyn std::error::Error>> {
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    queue.try_send(AdminOrder {
        kind: AdminKind::Isolate,
        key_class: KeyClass::Routine,
        sequence: SEQUENCE,
        issued_at: 1,
    })?;
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    Ok(fs::read_to_string(&made.log_path)?)
}


#[tokio::test]
async fn the_audit_record_of_an_isolate_reads_back_the_filters_word_and_never_redacts_it() -> TestResult {
    let done_ok = audited(&logged(applied, listed_isolated)?).await?;
    assert!(done_ok.contains("command.isolate") && done_ok.contains("sequence 9"), "{done_ok}");
    assert!(done_ok.contains("filters_applied") && !done_ok.contains("REDACTED"), "{done_ok}");
    let failed = audited(&logged(mismatching, listed_isolated)?).await?;
    assert!(failed.contains("\"reason\":\"mismatch\"") || failed.contains("mismatch"), "{failed}");
    assert!(failed.contains("filters_applied") && !failed.contains("REDACTED"), "{failed}");
    let gone = audited(&logged(failing, listed_absent)?).await?;
    assert!(gone.contains("filters_absent"), "{gone}");
    let refused = audited(&logged(unavailable, listed_isolated)?).await?;
    assert!(refused.contains("wfp_unavailable") && !refused.contains("filters"), "{refused}");
    Ok(())
}


#[tokio::test]
async fn run_settled_gives_no_filters_word_to_the_other_orders() -> TestResult {
    let made = logged(applied, listed_isolated)?;
    let ping = run_settled(
        &made.env,
        AdminOrder {
            kind: AdminKind::Ping,
            key_class: KeyClass::Routine,
            sequence: 1,
            issued_at: 1,
        },
    )
    .await;
    assert_eq!(ping, (Ok("pong".to_owned()), None));
    let status = run_settled(
        &made.env,
        AdminOrder {
            kind: AdminKind::CollectStatus,
            key_class: KeyClass::Routine,
            sequence: SECOND,
            issued_at: 1,
        },
    )
    .await;
    assert!(status.0?.starts_with("isolation=active range=checked read=ok") && status.1.is_none());
    Ok(())
}


#[test]
fn off_windows_the_production_calls_say_the_engine_is_missing() -> TestResult {
    let one = plan()?;
    let ranges = machine_ranges();
    let workers = range_workers(WORKER_CAP);
    assert!(matches!(
        engine_missing_isolate(&one, &ranges),
        Err(IsolationError::EngineUnavailable { code: 0 })
    ));
    assert!(matches!(
        engine_missing_listing(&one, None),
        Err(IsolationError::EngineUnavailable { code: 0 })
    ));
    assert!(matches!(
        engine_missing_range(&workers),
        Err(IsolationError::EngineUnavailable { code: 0 })
    ));
    assert!(matches!((ISOLATE_FN)(&one, &ranges), Err(IsolationError::EngineUnavailable { .. })));
    assert!(matches!((LISTING_FN)(&one, Some(&ranges)), Err(IsolationError::EngineUnavailable { .. })));
    assert!(matches!((RANGE_FN)(&workers), Err(IsolationError::EngineUnavailable { .. })));
    Ok(())
}


fn site(root: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    fs::write(state.join("settings.yaml"), "audit_file: audit-log\n")?;
    install_agent_file(&state, &spool_dir.join("spool"))?;
    Ok((state, spool_dir.join("spool")))
}


#[test]
fn the_production_admin_env_uses_the_session_endpoints_and_an_unreadable_one_lists_nothing() -> TestResult {
    let root = tempdir()?;
    let (state, spool) = site(root.path())?;
    let started = Arc::new(start_site(&state, &spool, accept_any_entries)?);
    let env = admin_env(&started, &state, &spool, accept_any_entries, Arc::new(tokio::sync::Notify::new()));
    assert_eq!(env.isolation.read_timeout, std::time::Duration::from_secs(ISOLATION_READ_SECONDS));
    assert_eq!(claim_pair(&env.isolation.workers), EXPECTED_CAP);
    assert_eq!(claim_pair(&env.isolation.reads), EXPECTED_CAP);
    assert_eq!((MAX_RANGE_WORKERS, MAX_STATUS_READS), (EXPECTED_CAP, EXPECTED_CAP));
    assert_eq!(env.isolation.channel, vec![address("127.0.0.1:8443")?]);
    assert_eq!(env.isolation.agent.tenant, "lab");
    assert!(Arc::ptr_eq(&env.update.swap.image, &started.image));
    assert_eq!(env.update.swap.program_dir, Path::new(agent_windows::install::PROGRAM_DIRECTORY));
    drop(env);
    let owned = Arc::try_unwrap(started).map_err(|_| "the started site is still shared")?;
    let broken = Arc::new(Started {
        agent: agent_with(&state, "not-an-endpoint")?,
        ..owned
    });
    let none = admin_env(&broken, &state, &spool, accept_any_entries, Arc::new(tokio::sync::Notify::new()));
    assert!(none.isolation.channel.is_empty());
    Ok(())
}


async fn redial_asked(made: &Logged, kind: AdminKind) -> bool {
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    let sent = queue.try_send(AdminOrder {
        kind,
        key_class: KeyClass::Routine,
        sequence: SEQUENCE,
        issued_at: 1,
    });
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    sent.is_ok() && tokio::time::timeout(std::time::Duration::ZERO, made.env.restart.notified()).await.is_ok()
}


#[tokio::test]
async fn a_successful_isolate_asks_the_channel_to_redial_and_nothing_else_does() -> TestResult {
    assert!(redial_asked(&logged(applied, listed_isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(mismatching, listed_isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(failing, listed_absent)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(unavailable, listed_isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(applied, listed_isolated)?, AdminKind::Ping).await);
    assert!(!redial_asked(&logged(applied, listed_isolated)?, AdminKind::CollectStatus).await);
    Ok(())
}


fn claim_pair(workers: &RangeWorkers) -> usize {
    let claims: Vec<_> = (0..=MAX_STATUS_READS.max(MAX_RANGE_WORKERS) + 1)
        .map_while(|_| claim_worker(workers))
        .collect();
    claims.len()
}


#[test]
fn the_range_is_read_once_and_the_apply_and_the_read_back_both_get_exactly_that_range() -> TestResult {
    let workers = range_workers(WORKER_CAP);
    let done = apply((applied, listed_isolated, ranged), &workers, &plan()?);
    assert!(done.applied.is_ok(), "the apply got another range");
    assert!(matches!(done.read, Some(Ok(_))), "the read-back got another range");
    Ok(())
}


fn listed_only_with_range(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    match ranges {
        Some(_) => listed_isolated(plan, ranges),
        None => Err(IsolationError::EmptyPlan),
    }
}


#[test]
fn the_read_back_of_an_apply_is_never_asked_without_the_range() -> TestResult {
    let workers = range_workers(WORKER_CAP);
    let done = apply((applied, listed_only_with_range, ranged), &workers, &plan()?);
    assert!(matches!(done.read, Some(Ok(_))), "the read-back was asked without the range");
    Ok(())
}


fn ranged_through_pool(workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    match claim_worker(workers) {
        Some(_claim) => ranged(workers),
        None => Err(IsolationError::PortRange(PortRangeFault::Busy)),
    }
}


#[tokio::test]
async fn the_status_range_read_draws_on_the_shared_range_pool() -> TestResult {
    let root = tempdir()?;
    let env = IsolationEnv {
        range: ranged_through_pool,
        workers: range_workers(1),
        ..with_state(root.path())?
    };
    assert!(isolation_head(&env).await.starts_with("isolation=active range=checked read=ok"));
    let held = claim_worker(&env.workers).ok_or("the pool had no free slot")?;
    assert!(isolation_head(&env).await.starts_with("isolation=active range=unverified read=ok"));
    drop(held);
    assert!(isolation_head(&env).await.starts_with("isolation=active range=checked read=ok"));
    Ok(())
}


fn ranged_once(workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    match claim_worker(workers) {
        Some(claim) => {
            std::mem::forget(claim);
            ranged(workers)
        }
        None => Err(IsolationError::PortRange(PortRangeFault::Busy)),
    }
}


#[test]
fn the_range_is_asked_for_exactly_once_per_apply() -> TestResult {
    let workers = range_workers(1);
    let done = apply((applied, listed_isolated, ranged_once), &workers, &plan()?);
    assert!(done.applied.is_ok() && matches!(done.read, Some(Ok(_))), "a second range read was made");
    Ok(())
}


#[test]
fn no_range_means_no_apply_and_no_read_back_and_a_named_reason_without_a_filters_word() -> TestResult {
    let workers = range_workers(WORKER_CAP);
    let done = apply((panicking, listed_isolated, range_unreadable), &workers, &plan()?);
    assert!(matches!(done.applied, Err(IsolationError::PortRange(PortRangeFault::Unreadable))) && done.read.is_none());
    assert_eq!(settle_applied(done), (Err(REASON_RANGE_UNAVAILABLE), None));
    Ok(())
}


fn text_of(answer: &Result<ListedStatus, &'static str>) -> String {
    head_text(answer)
}


#[test]
fn the_head_of_the_status_line_is_fixed_words_and_counts_only() -> TestResult {
    let checked = listed_overridable(&plan()?, Some(&machine_ranges()));
    assert_eq!(
        text_of(&checked.map_err(|_| READ_FAILED)),
        "isolation=active_overridable range=checked read=ok foreign_sublayers=0 hard_permits=1 callouts=0"
    );
    let unverified = listed_overridable(&plan()?, None);
    assert!(text_of(&unverified.map_err(|_| READ_FAILED)).contains("range=unverified"));
    let absent_listing = listed_absent(&plan()?, None);
    assert!(text_of(&absent_listing.map_err(|_| READ_FAILED)).starts_with("isolation=absent range=checked read=ok"));
    [READ_PLAN_REFUSED, READ_WFP_UNAVAILABLE, READ_FAILED, READ_TIMEOUT, READ_BUSY]
        .iter()
        .for_each(|word| {
            assert_eq!(text_of(&Err(word)), format!("isolation=unknown range=none read={word}"));
        });
    assert_eq!(range_word(RangeCheck::Checked), "checked");
    assert_eq!(range_word(RangeCheck::Unverified), "unverified");
    Ok(())
}


#[test]
fn a_failed_read_is_a_named_word_and_never_the_state_absent() -> TestResult {
    assert_eq!(read_word(&IsolationError::EmptyPlan), READ_PLAN_REFUSED);
    assert_eq!(read_word(&IsolationError::EngineUnavailable { code: 1 }), READ_WFP_UNAVAILABLE);
    assert_eq!(read_word(&windows_failure()), READ_FAILED);
    assert_eq!(read_word(&IsolationError::PortRange(PortRangeFault::Busy)), READ_FAILED);
    let root = tempdir()?;
    let env = with_state(root.path())?;
    let workers = range_workers(WORKER_CAP);
    let failed = read_listing(&env.agent, (listed_unreadable, ranged), &workers);
    assert_eq!(failed.err(), Some(READ_FAILED));
    let refused = read_listing(&env.agent, (listed_refused, ranged), &workers);
    assert_eq!(refused.err(), Some(READ_PLAN_REFUSED));
    let unparsable = agent_with(root.path(), "not-an-endpoint")?;
    assert_eq!(
        read_listing(&unparsable, (listed_isolated, ranged), &workers).err(),
        Some(READ_PLAN_REFUSED)
    );
    Ok(())
}


#[test]
fn a_failed_range_read_lists_without_it_and_says_so() -> TestResult {
    let root = tempdir()?;
    let env = with_state(root.path())?;
    let workers = range_workers(WORKER_CAP);
    let listed = read_listing(&env.agent, (listed_isolated, range_unreadable), &workers).map_err(|word| word.to_owned())?;
    assert_eq!(listed.range, RangeCheck::Unverified);
    let checked = read_listing(&env.agent, (listed_isolated, ranged), &workers).map_err(|word| word.to_owned())?;
    assert_eq!(checked.range, RangeCheck::Checked);
    Ok(())
}


#[tokio::test]
async fn the_isolation_head_names_every_read_outcome() -> TestResult {
    let root = tempdir()?;
    let env = with_state(root.path())?;
    assert!(isolation_head(&env).await.starts_with("isolation=active range=checked read=ok"));
    let down = IsolationEnv {
        listing: listed_unavailable,
        ..with_state(root.path())?
    };
    assert_eq!(isolation_head(&down).await, "isolation=unknown range=none read=wfp_unavailable");
    let broken = IsolationEnv {
        listing: listed_unreadable,
        ..with_state(root.path())?
    };
    assert_eq!(isolation_head(&broken).await, "isolation=unknown range=none read=failed");
    let crashed = IsolationEnv {
        listing: listed_panicking,
        ..with_state(root.path())?
    };
    assert_eq!(isolation_head(&crashed).await, "isolation=unknown range=none read=failed");
    let none = IsolationEnv {
        reads: range_workers(0),
        ..with_state(root.path())?
    };
    assert_eq!(isolation_head(&none).await, "isolation=unknown range=none read=busy");
    let fallback = IsolationEnv {
        range: range_unreadable,
        ..with_state(root.path())?
    };
    assert!(isolation_head(&fallback).await.starts_with("isolation=active range=unverified read=ok"));
    Ok(())
}


static GATE: std::sync::LazyLock<std::sync::Barrier> = std::sync::LazyLock::new(|| std::sync::Barrier::new(2));


fn listed_held(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    GATE.wait();
    listed_isolated(plan, ranges)
}


const SHORT_READ_MILLIS: u64 = 20;


const HANG_GUARD_SECONDS: u64 = 60;


#[test]
fn a_read_that_does_not_answer_is_cut_abandoned_and_keeps_its_slot_until_it_ends() -> TestResult {
    let root = tempdir()?;
    let env = IsolationEnv {
        listing: listed_held,
        read_timeout: std::time::Duration::from_millis(SHORT_READ_MILLIS),
        reads: range_workers(1),
        ..with_state(root.path())?
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build()?;
    let guard = std::time::Duration::from_secs(HANG_GUARD_SECONDS);
    let heads = runtime.block_on(async {
        let first = tokio::time::timeout(guard, isolation_head(&env)).await;
        let second = tokio::time::timeout(guard, isolation_head(&env)).await;
        let _release = std::thread::spawn(|| GATE.wait());
        (first, second)
    });
    runtime.shutdown_timeout(guard);
    assert_eq!(heads.0?, "isolation=unknown range=none read=timeout");
    assert_eq!(heads.1?, "isolation=unknown range=none read=busy");
    Ok(())
}


#[tokio::test]
async fn the_last_isolate_is_kept_for_every_outcome_and_only_by_an_isolate() -> TestResult {
    let ask = |kind: AdminKind, sequence: u64| AdminOrder {
        kind,
        key_class: KeyClass::Routine,
        sequence,
        issued_at: 1,
    };
    let made = logged(applied, listed_isolated)?;
    assert!(made.env.last_isolate.lock().await.is_none());
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    queue.try_send(ask(AdminKind::Isolate, SEQUENCE))?;
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(*made.env.last_isolate.lock().await, Some((SEQUENCE, Ok(()))));
    let status = run_settled(&made.env, ask(AdminKind::CollectStatus, SECOND)).await.0?;
    assert!(status.contains("last_isolate=ok last_isolate_sequence=9 version="), "{status}");
    let failing_run = logged(failing, listed_absent)?;
    let (failed_queue, failed_orders) = agent_windows::dispatch::admin_queue();
    failed_queue.try_send(ask(AdminKind::Isolate, SECOND))?;
    drop(failed_queue);
    run_admin_worker(failed_orders, &failing_run.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(*failing_run.env.last_isolate.lock().await, Some((SECOND, Err(REASON_FAILED))));
    let failed_status = run_settled(&failing_run.env, ask(AdminKind::CollectStatus, 1)).await.0?;
    assert!(
        failed_status.contains("last_isolate=failed:failed last_isolate_sequence=2 version="),
        "{failed_status}"
    );
    let (ping_queue, ping_orders) = agent_windows::dispatch::admin_queue();
    ping_queue.try_send(ask(AdminKind::Ping, 1))?;
    drop(ping_queue);
    run_admin_worker(ping_orders, &failing_run.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(*failing_run.env.last_isolate.lock().await, Some((SECOND, Err(REASON_FAILED))));
    Ok(())
}


#[tokio::test]
async fn a_refusal_before_any_wfp_call_and_a_missing_range_are_also_the_last_isolate() -> TestResult {
    let made = logged(applied, listed_isolated)?;
    fs::remove_file(made.env.isolation.agent.state_file.clone())?;
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    queue.try_send(AdminOrder {
        kind: AdminKind::Isolate,
        key_class: KeyClass::Routine,
        sequence: SEQUENCE,
        issued_at: 1,
    })?;
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(*made.env.last_isolate.lock().await, Some((SEQUENCE, Err(REASON_STATE_ABSENT))));
    let no_range = logged(applied, listed_isolated)?;
    let mut env = no_range.env;
    env.isolation.range = range_unreadable;
    let (range_queue, range_orders) = agent_windows::dispatch::admin_queue();
    range_queue.try_send(AdminOrder {
        kind: AdminKind::Isolate,
        key_class: KeyClass::Routine,
        sequence: SECOND,
        issued_at: 1,
    })?;
    drop(range_queue);
    run_admin_worker(range_orders, &env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    assert_eq!(*env.last_isolate.lock().await, Some((SECOND, Err(REASON_RANGE_UNAVAILABLE))));
    let line = fs::read_to_string(&no_range.log_path)?;
    assert!(line.contains(REASON_RANGE_UNAVAILABLE) && !line.contains("filters"), "{line}");
    Ok(())
}
