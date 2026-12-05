#![cfg(unix)]


#[path = "common/agent.rs"]
mod agent;
#[path = "common/isolation.rs"]
mod isolation;
#[path = "common/types.rs"]
mod types;


use agent::install_agent_file;
use agent_channel::spool_dirs::accept_any_entries;
use agent_windows::dispatch::{run_admin_worker, run_settled, AdminEnv, AdminKind, AdminOrder, COMMAND_DECLARED_KEYS, MAX_ORDER_POLLS};
use agent_windows::isolation::{
    apply, channel_listed, counts_text, engine_missing_isolate, engine_missing_status, filters_word, isolate_order, prepare, reason_of,
    settle_applied, state_check, state_word, Applied, IsolationEnv, FILTERS_ABSENT, FILTERS_APPLIED, FILTERS_UNKNOWN, ISOLATE_FN,
    ISOLATION_STATUS_FN, REASON_ENDPOINT_NOT_LISTED, REASON_FAILED, REASON_MISMATCH, REASON_PLAN_REFUSED, REASON_STATE_ABSENT, REASON_STATE_REFUSED,
    REASON_WFP_UNAVAILABLE, STATE_ABSENT, STATE_ACTIVE, STATE_ACTIVE_OVERRIDABLE, STATE_MISMATCH, STATE_UNKNOWN,
};
use agent_windows::serve::{admin_env, start_site, Started};
use core_audit::log::genesis_log;
use core_config::reload::{ReloadContext, RELOAD_DECLARED_KEYS};
use isolation::{agent_with, applied, isolated, isolation_env, LISTED_SERVER};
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
use sys_windows::types::DirAclError;
use tempfile::tempdir;
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const SEQUENCE: u64 = 9;


const ZERO_BYTE: u8 = 0;


const TOO_MANY: usize = 9;


const CAP: usize = 5;


const SECOND: u64 = 2;


const LOW: u16 = 49_152;


const HIGH: u16 = 65_535;


const ENGINE_CODE: u32 = 1_722;


const OTHER_SERVER: &str = "192.0.2.77:8443";


const V6_SERVER: &str = "[2001:db8::1]:8443";


fn windows_failure() -> IsolationError {
    IsolationError::Windows { operation: "test", code: 1 }
}


fn failing(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    Err(windows_failure())
}


fn unavailable(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    Err(IsolationError::EngineUnavailable { code: ENGINE_CODE })
}


fn mismatching(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    Err(IsolationError::Mismatch(MismatchReason::Differs { missing: 1, extra: 1 }))
}


fn panicking(_plan: &IsolationPlan) -> Result<(), IsolationError> {
    std::panic::resume_unwind(Box::new(ZERO_BYTE))
}


fn absent(_plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    Ok(IsolationStatus {
        verdict: Verdict::Absent,
        findings: Vec::new(),
    })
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
        status: unreadable,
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
        status: unreadable,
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
    let done = apply(applied, isolated, &plan);
    assert!(done.applied.is_ok() && matches!(done.read, Some(Ok(_))));
    assert!(apply(unavailable, isolated, &plan).read.is_none());
    assert!(apply(refused_plan, isolated, &plan).read.is_none());
    assert!(apply(mismatching, isolated, &plan).read.is_some());
    assert!(apply(failing, absent, &plan).read.is_some());
    Ok(())
}


fn refused_plan(_plan: &IsolationPlan) -> Result<(), IsolationError> {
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
        status: absent,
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
    assert_eq!(isolate_order(&crashed).await, (Err(REASON_FAILED), Some(FILTERS_UNKNOWN)));
    Ok(())
}


#[test]
fn the_command_keys_are_the_reload_keys_plus_filters() -> TestResult {
    assert_eq!(
        COMMAND_DECLARED_KEYS.get(..RELOAD_DECLARED_KEYS.len()),
        Some(RELOAD_DECLARED_KEYS.as_slice())
    );
    assert_eq!(COMMAND_DECLARED_KEYS.last(), Some(&"filters"));
    assert_eq!(COMMAND_DECLARED_KEYS.len(), RELOAD_DECLARED_KEYS.len() + 1);
    Ok(())
}


struct Logged {
    env: AdminEnv,
    log_path: PathBuf,
    _root: tempfile::TempDir,
}


fn logged(isolate: agent_windows::types::IsolateFn, status: agent_windows::types::IsolationStatusFn) -> Result<Logged, Box<dyn std::error::Error>> {
    let root = tempdir()?;
    fs::write(root.path().join("settings.yaml"), "audit_file: audit-log\n")?;
    let log_path = root.path().join("channel.log");
    let writer = OpenOptions::new().create(true).append(true).open(&log_path)?;
    let isolation = IsolationEnv {
        isolate,
        status,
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
                request_id: "reload".to_owned(),
            },
            isolation,
            restart: Arc::new(tokio::sync::Notify::new()),
        },
        log_path,
        _root: root,
    })
}


async fn audited(made: &Logged) -> Result<String, Box<dyn std::error::Error>> {
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    queue.try_send(AdminOrder {
        kind: AdminKind::Isolate,
        sequence: SEQUENCE,
    })?;
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    Ok(fs::read_to_string(&made.log_path)?)
}


#[tokio::test]
async fn the_audit_record_of_an_isolate_reads_back_the_filters_word_and_never_redacts_it() -> TestResult {
    let done_ok = audited(&logged(applied, isolated)?).await?;
    assert!(done_ok.contains("command.isolate") && done_ok.contains("sequence 9"), "{done_ok}");
    assert!(done_ok.contains("filters_applied") && !done_ok.contains("REDACTED"), "{done_ok}");
    let failed = audited(&logged(mismatching, isolated)?).await?;
    assert!(failed.contains("\"reason\":\"mismatch\"") || failed.contains("mismatch"), "{failed}");
    assert!(failed.contains("filters_applied") && !failed.contains("REDACTED"), "{failed}");
    let gone = audited(&logged(failing, absent)?).await?;
    assert!(gone.contains("filters_absent"), "{gone}");
    let refused = audited(&logged(unavailable, isolated)?).await?;
    assert!(refused.contains("wfp_unavailable") && !refused.contains("filters"), "{refused}");
    Ok(())
}


#[tokio::test]
async fn run_settled_gives_no_filters_word_to_the_other_orders() -> TestResult {
    let made = logged(applied, isolated)?;
    let ping = run_settled(
        &made.env,
        AdminOrder {
            kind: AdminKind::Ping,
            sequence: 1,
        },
    )
    .await;
    assert_eq!(ping, (Ok("pong".to_owned()), None));
    let status = run_settled(
        &made.env,
        AdminOrder {
            kind: AdminKind::CollectStatus,
            sequence: SECOND,
        },
    )
    .await;
    assert!(status.0?.starts_with("isolation=unsupported") && status.1.is_none());
    Ok(())
}


#[test]
fn off_windows_the_production_calls_say_the_engine_is_missing() -> TestResult {
    let one = plan()?;
    assert!(matches!(engine_missing_isolate(&one), Err(IsolationError::EngineUnavailable { code: 0 })));
    assert!(matches!(engine_missing_status(&one), Err(IsolationError::EngineUnavailable { code: 0 })));
    assert!(matches!((ISOLATE_FN)(&one), Err(IsolationError::EngineUnavailable { .. })));
    assert!(matches!((ISOLATION_STATUS_FN)(&one), Err(IsolationError::EngineUnavailable { .. })));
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
    let started = start_site(&state, &spool, accept_any_entries)?;
    let env = admin_env(&started, &state, accept_any_entries, Arc::new(tokio::sync::Notify::new()));
    assert_eq!(env.isolation.channel, vec![address("127.0.0.1:8443")?]);
    assert_eq!(env.isolation.agent.tenant, "lab");
    let broken = Started {
        agent: agent_with(&state, "not-an-endpoint")?,
        ..started
    };
    let none = admin_env(&broken, &state, accept_any_entries, Arc::new(tokio::sync::Notify::new()));
    assert!(none.isolation.channel.is_empty());
    Ok(())
}


async fn redial_asked(made: &Logged, kind: AdminKind) -> bool {
    let (queue, orders) = agent_windows::dispatch::admin_queue();
    let sent = queue.try_send(AdminOrder { kind, sequence: SEQUENCE });
    drop(queue);
    run_admin_worker(orders, &made.env, &AtomicBool::new(false), MAX_ORDER_POLLS).await;
    sent.is_ok() && tokio::time::timeout(std::time::Duration::ZERO, made.env.restart.notified()).await.is_ok()
}


#[tokio::test]
async fn a_successful_isolate_asks_the_channel_to_redial_and_nothing_else_does() -> TestResult {
    assert!(redial_asked(&logged(applied, isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(mismatching, isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(failing, absent)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(unavailable, isolated)?, AdminKind::Isolate).await);
    assert!(!redial_asked(&logged(applied, isolated)?, AdminKind::Ping).await);
    assert!(!redial_asked(&logged(applied, isolated)?, AdminKind::CollectStatus).await);
    Ok(())
}
