mod common;


use alerts::error::StoreError;
use alerts::model::Alert;
use cases::error::CaseStoreError;
use cases::model::Case;
use common::types::TestResult;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use hunt_packs::finding_alerts::{
    day_of, Publication, Target, MAX_FINDING_ENTITIES, MAX_HUNT_CASES_PER_DAY, MAX_HUNT_ENTITY_ALERTS_PER_DAY, OVERFLOW_TITLE,
};
use hunt_packs::model::EntityKind;
use hunt_packs::publish::{
    publish_window, running, CaseCounts, PublishError, Published, Stage, ADD_SQL, BUDGET_KEEP_DAYS, CASE_ADD_SQL, CASE_LOCK_SQL, CASE_PRUNE_SQL,
    CASE_USED_SQL, IDLE_SQL, LOCK_SQL, PRUNE_SQL, USED_SQL,
};
use hunt_packs::schedule::RunWindow;
use hunt_packs::store::{Param, FINDING_CONFLICT, FINDING_INSERTED, FINDING_REPLAY, FINDING_SQL, SET_SQL, STATEMENT_DEADLINE};
use hunt_packs::types::{CaseFuture, ControlFuture, ExecFuture, InsertFuture};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::ready;
use std::rc::Rc;


const END: i64 = 1_700_000_000;


const START: i64 = END - 3_600;


const NOW_MICROS: u64 = 1_700_000_100_000_000;


const MANY: usize = 60;


const EXPECTED_IDLE_MILLIS: u128 = 10_000;


const THREE: usize = 3;


const KEPT_DAYS: i64 = 8;


const FAILING_STATEMENTS: usize = 11;


#[derive(Clone, Copy)]
enum CaseMode {
    Open,
    Join,
    Full,
    Raced,
    Refused,
    Database,
}


/// What the fake store answers and where it fails.
#[derive(Clone)]
struct Script {
    fail_sql: &'static str,
    finding: Vec<i64>,
    lock: Vec<i64>,
    used: Vec<i64>,
    case_used: Vec<i64>,
    case_lock: Vec<i64>,
    case_add: Vec<i64>,
    case_mode: CaseMode,
    add: Vec<i64>,
    done: Vec<i64>,
    insert: InsertMode,
    control_fail: &'static str,
    control_deadline: bool,
    stop_after: usize,
    names: Vec<String>,
    target: Target,
    matches: u64,
}


#[derive(Clone, Copy)]
enum InsertMode {
    Count,
    Nothing,
    Database,
    Refused,
}


fn script() -> Script {
    Script {
        fail_sql: "",
        finding: vec![FINDING_INSERTED],
        lock: vec![1],
        used: Vec::new(),
        case_used: Vec::new(),
        case_lock: vec![1],
        case_add: vec![1],
        case_mode: CaseMode::Open,
        add: vec![1],
        done: vec![END],
        insert: InsertMode::Count,
        control_fail: "",
        control_deadline: false,
        stop_after: usize::MAX,
        names: vec!["h1".to_owned(), "h2".to_owned()],
        target: Target::Entities(EntityKind::Host),
        matches: 1,
    }
}


fn publication(plan: &Script) -> Publication {
    Publication {
        tenant: "a".to_owned(),
        pack_id: "rarity.rare".to_owned(),
        finding_id: "rarity.rare".to_owned(),
        window: RunWindow { start: START, end: END },
        matches: plan.matches,
        baseline: 0,
        target: plan.target,
        names: plan.names.clone(),
        wide: BTreeMap::new(),
        now_micros: NOW_MICROS,
    }
}


fn label(sql: &str) -> &'static str {
    [
        (LOCK_SQL, "lock"),
        (USED_SQL, "used"),
        (ADD_SQL, "add"),
        (PRUNE_SQL, "prune"),
        (CASE_LOCK_SQL, "case_lock"),
        (CASE_USED_SQL, "case_used"),
        (CASE_ADD_SQL, "case_add"),
        (CASE_PRUNE_SQL, "case_prune"),
        (FINDING_SQL, "finding"),
        (SET_SQL, "done"),
        (BEGIN_SQL, "begin"),
        (IDLE_SQL, "idle"),
        (COMMIT_SQL, "commit"),
        (ROLLBACK_SQL, "rollback"),
    ]
    .iter()
    .find(|(text, _)| *text == sql)
    .map_or("other", |(_, name)| name)
}


struct Outcome {
    result: Result<Published, PublishError>,
    events: Vec<String>,
    alerts: Vec<Alert>,
    cases: Vec<(String, String)>,
}


async fn drive(plan: &Script, publication: &Publication) -> Outcome {
    let events: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let sent: Rc<RefCell<Vec<Alert>>> = Rc::new(RefCell::new(Vec::new()));
    let opened: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&events);
    let answers = plan.clone();
    let mut exec = move |_scope: &TenantScope, sql: &'static str, params: Vec<Param>| -> ExecFuture<'static> {
        log.borrow_mut().push(label(sql).to_owned());
        let reply = if sql == answers.fail_sql {
            Err(PgError::LegacyRecords)
        } else {
            match (sql, params.as_slice()) {
                (FINDING_SQL, _) => Ok(answers.finding.clone()),
                (LOCK_SQL, _) => Ok(answers.lock.clone()),
                (USED_SQL, _) => Ok(answers.used.clone()),
                (ADD_SQL, [Param::Text(_), Param::Int(_), Param::Int(added)]) => {
                    let mut rows = answers.add.clone();
                    rows.push(*added);
                    rows.truncate(answers.add.len());
                    Ok(rows)
                }
                (PRUNE_SQL, _) => Ok(vec![0]),
                (CASE_LOCK_SQL, _) => Ok(answers.case_lock.clone()),
                (CASE_USED_SQL, _) => Ok(answers.case_used.clone()),
                (CASE_ADD_SQL, [Param::Int(_), Param::Int(added)]) => {
                    let mut rows = answers.case_add.clone();
                    rows.push(*added);
                    rows.truncate(answers.case_add.len());
                    Ok(rows)
                }
                (CASE_PRUNE_SQL, _) => Ok(vec![0]),
                (SET_SQL, _) => Ok(answers.done.clone()),
                _ => Err(PgError::InvalidTenant),
            }
        };
        Box::pin(ready(reply))
    };
    let insert_log = Rc::clone(&events);
    let insert_sent = Rc::clone(&sent);
    let mode = plan.insert;
    let mut insert = move |_scope: &TenantScope, found: Vec<Alert>| -> InsertFuture<'static> {
        insert_log.borrow_mut().push("insert".to_owned());
        let count = found.len();
        insert_sent.borrow_mut().extend(found);
        Box::pin(ready(match mode {
            InsertMode::Count => Ok(count),
            InsertMode::Nothing => Ok(0),
            InsertMode::Database => Err(StoreError::Pg(PgError::LegacyRecords)),
            InsertMode::Refused => Err(StoreError::BadSummary),
        }))
    };
    let case_log = Rc::clone(&events);
    let case_calls = Rc::clone(&opened);
    let case_mode = plan.case_mode;
    let mut cases = move |_scope: &TenantScope, case: Case, key: String, _alert: String| -> CaseFuture<'static> {
        case_log.borrow_mut().push("case".to_owned());
        case_calls.borrow_mut().push((key, case.title));
        Box::pin(ready(match case_mode {
            CaseMode::Open => Ok(true),
            CaseMode::Join => Ok(false),
            CaseMode::Full => Err(CaseStoreError::Full { what: "alerts", limit: 1 }),
            CaseMode::Raced => Err(CaseStoreError::ClosedRace),
            CaseMode::Refused => Err(CaseStoreError::BadAlertId),
            CaseMode::Database => Err(CaseStoreError::Pg(PgError::LegacyRecords)),
        }))
    };
    let control_log = Rc::clone(&events);
    let (failing, deadline) = (plan.control_fail, plan.control_deadline);
    let mut control = move |sql: &'static str| -> ControlFuture<'static> {
        control_log.borrow_mut().push(label(sql).to_owned());
        Box::pin(ready(if sql == failing {
            Err(if deadline {
                PgError::ClientDeadline { seconds: 1 }
            } else {
                PgError::LegacyRecords
            })
        } else {
            Ok(())
        }))
    };
    let watched = Rc::clone(&events);
    let limit = plan.stop_after;
    let stopped = move || watched.borrow().len() >= limit;
    let result = publish_window(&mut exec, &mut insert, &mut cases, &mut control, &stopped, publication).await;
    let seen = events.borrow().clone();
    let written = sent.borrow().clone();
    let attached = opened.borrow().clone();
    Outcome {
        result,
        events: seen,
        alerts: written,
        cases: attached,
    }
}


fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|text| (*text).to_owned()).collect()
}


#[tokio::test]
async fn the_statements_run_in_one_transaction_in_the_prescribed_order() -> TestResult {
    let plan = script();
    let outcome = drive(&plan, &publication(&plan)).await;
    assert_eq!(
        outcome.events,
        names(&[
            "begin",
            "idle",
            "finding",
            "lock",
            "used",
            "insert",
            "insert",
            "add",
            "prune",
            "case_lock",
            "case_used",
            "case",
            "case",
            "case_add",
            "case_prune",
            "done",
            "commit"
        ])
    );
    let published = outcome.result?;
    assert_eq!((published.stored, published.inserted, published.omitted), (END, HALF_COUNT, 0));
    assert_eq!((published.refusal, published.alerts_refused), (None, 0));
    assert_eq!(outcome.alerts.len(), HALF_COUNT);
    Ok(())
}


const HALF_COUNT: usize = 2;


#[tokio::test]
async fn record_done_comes_after_the_alert_insert_and_the_commit_last() -> TestResult {
    let plan = script();
    let outcome = drive(&plan, &publication(&plan)).await;
    let position = |name: &str| outcome.events.iter().position(|event| event == name);
    assert!(position("insert") < position("done"));
    assert!(position("finding") < position("insert"));
    assert!(position("add") < position("done"));
    assert!(position("done") < position("commit"));
    assert_eq!(outcome.events.last().map(String::as_str), Some("commit"));
    assert!(!outcome.events.iter().any(|event| event == "rollback"));
    Ok(())
}


#[tokio::test]
async fn a_replayed_finding_still_writes_its_alerts() -> TestResult {
    let plan = Script {
        finding: vec![FINDING_REPLAY],
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    let published = outcome.result?;
    assert_eq!(published.inserted, HALF_COUNT);
    assert_eq!(outcome.alerts.len(), HALF_COUNT);
    Ok(())
}


#[tokio::test]
async fn a_conflicting_finding_writes_no_alert_and_records_the_window() -> TestResult {
    let plan = Script {
        finding: vec![FINDING_CONFLICT],
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    assert_eq!(outcome.events, names(&["begin", "idle", "finding", "done", "commit"]));
    let published = outcome.result?;
    assert_eq!((published.refusal, published.inserted, published.stored), (Some("conflict"), 0, END));
    assert!(outcome.alerts.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_day_budget_limits_the_alerts_and_adds_one_more_alert_for_the_rest() -> TestResult {
    let many: Vec<String> = (0..MANY).map(|index| format!("h{index}")).collect();
    let plan = Script {
        names: many,
        used: vec![0],
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    let published = outcome.result?;
    let granted = MAX_HUNT_ENTITY_ALERTS_PER_DAY.min(MAX_FINDING_ENTITIES);
    assert_eq!(published.inserted, granted + 1);
    assert_eq!(published.omitted, MANY - granted);
    let spent = Script {
        used: vec![MAX_HUNT_ENTITY_ALERTS_PER_DAY as i64],
        ..plan.clone()
    };
    let exhausted = drive(&spent, &publication(&spent)).await;
    assert_eq!(exhausted.result?.inserted, 1);
    assert_eq!(exhausted.alerts.len(), 1);
    assert!(exhausted.alerts.iter().all(|alert| alert.rule_id.ends_with(".more")));
    Ok(())
}


#[tokio::test]
async fn the_budget_is_read_after_its_lock_and_spent_by_the_rows_the_insert_returned() -> TestResult {
    let plan = Script::clone(&script());
    let outcome = drive(&plan, &publication(&plan)).await;
    let position = |name: &str| outcome.events.iter().position(|event| event == name);
    assert!(position("lock") < position("used"));
    assert!(position("used") < position("insert"));
    assert!(position("insert") < position("add"));
    assert!(position("add") < position("prune"));
    assert!(LOCK_SQL.contains("hashtextextended('hunt_alert_budget/' || $1::text || '/' || $2::text, 0::bigint)"));
    assert!(LOCK_SQL.contains("pg_advisory_xact_lock"));
    assert!(ADD_SQL.contains("used = hunt_alert_budget.used + EXCLUDED.used"));
    assert_eq!(BUDGET_KEEP_DAYS, KEPT_DAYS);
    assert_eq!(day_of(END), END.div_euclid(hunt_packs::finding_alerts::SECONDS_PER_DAY));
    Ok(())
}


#[tokio::test]
async fn an_entity_less_finding_takes_no_budget() -> TestResult {
    let plan = Script {
        target: Target::Plain,
        names: Vec::new(),
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    assert_eq!(
        outcome.events,
        names(&[
            "begin",
            "idle",
            "finding",
            "insert",
            "case_lock",
            "case_used",
            "case",
            "case_add",
            "case_prune",
            "done",
            "commit"
        ])
    );
    assert_eq!(
        outcome.cases.iter().map(|(key, _title)| key.as_str()).collect::<Vec<_>>(),
        vec!["hunt-pack:rarity.rare"]
    );
    assert_eq!(outcome.result?.inserted, 1);
    let bound = Script {
        target: Target::Bound,
        ..script()
    };
    assert_eq!(drive(&bound, &publication(&bound)).await.alerts.len(), 1);
    let empty_names = Script {
        names: Vec::new(),
        ..script()
    };
    let nothing = drive(&empty_names, &publication(&empty_names)).await;
    assert!(!nothing.events.iter().any(|event| event == "lock"));
    assert_eq!(nothing.result?.inserted, 0);
    Ok(())
}


#[tokio::test]
async fn every_failing_statement_rolls_back_and_names_its_stage() -> TestResult {
    let cases: [(&'static str, Stage, bool); FAILING_STATEMENTS] = [
        (CASE_LOCK_SQL, Stage::Cases, true),
        (CASE_USED_SQL, Stage::Cases, true),
        (CASE_ADD_SQL, Stage::Cases, true),
        (CASE_PRUNE_SQL, Stage::Cases, true),
        (FINDING_SQL, Stage::Finding, true),
        (LOCK_SQL, Stage::Alerts, true),
        (USED_SQL, Stage::Alerts, true),
        (ADD_SQL, Stage::Alerts, true),
        (PRUNE_SQL, Stage::Alerts, true),
        (SET_SQL, Stage::Done, true),
        ("insert", Stage::Alerts, true),
    ];
    for (sql, stage, rolled) in cases {
        let plan = Script {
            fail_sql: sql,
            insert: if sql == "insert" { InsertMode::Database } else { InsertMode::Count },
            ..script()
        };
        let outcome = drive(&plan, &publication(&plan)).await;
        let error = outcome.result.err().ok_or("accepted")?;
        assert_eq!(error.stage, stage, "{sql}");
        assert!(!error.broken, "{sql}");
        assert_eq!(outcome.events.last().map(String::as_str), Some("rollback"), "{sql}");
        assert!(!outcome.events.iter().any(|event| event == "commit"), "{sql}");
        assert_eq!(rolled, outcome.events.iter().any(|event| event == "rollback"));
    }
    Ok(())
}


#[tokio::test]
async fn a_failure_after_the_alert_insert_leaves_the_done_state_unwritten() -> TestResult {
    let plan = Script {
        fail_sql: ADD_SQL,
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    assert!(!outcome.events.iter().any(|event| event == "done"));
    assert!(outcome.result.is_err());
    Ok(())
}


#[tokio::test]
async fn begin_and_the_idle_setting_failures_roll_back() -> TestResult {
    let begin = Script {
        control_fail: BEGIN_SQL,
        ..script()
    };
    let outcome = drive(&begin, &publication(&begin)).await;
    assert_eq!(outcome.result.err().map(|error| error.stage), Some(Stage::Begin));
    assert_eq!(outcome.events, names(&["begin", "rollback"]));
    let idle = Script {
        control_fail: IDLE_SQL,
        ..script()
    };
    let second = drive(&idle, &publication(&idle)).await;
    assert_eq!(second.result.err().map(|error| error.stage), Some(Stage::Begin));
    assert_eq!(second.events, names(&["begin", "idle", "rollback"]));
    Ok(())
}


#[tokio::test]
async fn the_idle_timeout_is_the_statement_deadline() -> TestResult {
    assert_eq!(
        IDLE_SQL,
        format!("SET LOCAL idle_in_transaction_session_timeout = {}", STATEMENT_DEADLINE.as_millis())
    );
    assert_eq!(STATEMENT_DEADLINE.as_millis(), EXPECTED_IDLE_MILLIS);
    Ok(())
}


#[tokio::test]
async fn a_failed_rollback_marks_the_connection_broken() -> TestResult {
    let plan = Script {
        fail_sql: FINDING_SQL,
        control_fail: ROLLBACK_SQL,
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    let error = outcome.result.err().ok_or("accepted")?;
    assert_eq!(error.stage, Stage::Finding);
    assert!(error.broken);
    Ok(())
}


#[tokio::test]
async fn a_commit_that_fails_is_a_stage_and_an_unknown_outcome_marks_the_connection_broken() -> TestResult {
    let refused = Script {
        control_fail: COMMIT_SQL,
        ..script()
    };
    let first = drive(&refused, &publication(&refused)).await;
    let error = first.result.err().ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (Stage::Commit, false));
    assert!(!first.events.iter().any(|event| event == "rollback"));
    let unknown = Script {
        control_fail: COMMIT_SQL,
        control_deadline: true,
        ..script()
    };
    let second = drive(&unknown, &publication(&unknown)).await;
    let late = second.result.err().ok_or("accepted")?;
    assert_eq!((late.stage, late.broken), (Stage::Commit, true));
    Ok(())
}


#[tokio::test]
async fn a_stop_is_honoured_at_each_statement_boundary_and_rolls_back() -> TestResult {
    let reference = script();
    let total = drive(&reference, &publication(&reference)).await.events.len();
    for limit in THREE..total {
        let plan = Script {
            stop_after: limit,
            ..script()
        };
        let outcome = drive(&plan, &publication(&plan)).await;
        if let Err(error) = &outcome.result {
            assert_eq!(error.stage, Stage::Stopped, "{limit}");
            assert_eq!(outcome.events.last().map(String::as_str), Some("rollback"));
            assert!(!outcome.events.iter().any(|event| event == "done" || event == "commit"), "{limit}");
        }
    }
    let early = Script { stop_after: 1, ..script() };
    assert_eq!(
        drive(&early, &publication(&early)).await.result.err().map(|error| error.stage),
        Some(Stage::Stopped)
    );
    let last = Script {
        stop_after: total - HALF_COUNT,
        ..script()
    };
    assert_eq!(
        drive(&last, &publication(&last)).await.result.err().map(|error| error.stage),
        Some(Stage::Stopped)
    );
    assert!(running(&|| false).is_ok());
    assert_eq!(running(&|| true).err().map(|error| error.stage), Some(Stage::Stopped));
    Ok(())
}


#[tokio::test]
async fn bad_replies_of_the_budget_statements_fail_the_alert_step() -> TestResult {
    let cases = [
        Script {
            lock: Vec::new(),
            ..script()
        },
        Script {
            used: vec![1, HALF_COUNT as i64],
            ..script()
        },
        Script { used: vec![-1], ..script() },
        Script { add: Vec::new(), ..script() },
    ];
    for plan in &cases {
        let outcome = drive(plan, &publication(plan)).await;
        let error = outcome.result.err().ok_or("accepted")?;
        assert_eq!(error.stage, Stage::Alerts);
        assert_eq!(outcome.events.last().map(String::as_str), Some("rollback"));
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_alert_insert_keeps_the_finding_and_the_window() -> TestResult {
    let plan = Script {
        insert: InsertMode::Refused,
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    assert!(outcome.events.iter().any(|event| event == "commit"));
    let published = outcome.result?;
    assert_eq!(
        (published.refusal, published.inserted, published.stored),
        (Some("alerts refused"), 0, END)
    );
    Ok(())
}


#[tokio::test]
async fn a_bad_tenant_and_a_bad_finding_reply_are_refused_before_any_alert() -> TestResult {
    let plan = script();
    let mut bad = publication(&plan);
    bad.tenant = "-x".to_owned();
    let outcome = drive(&plan, &bad).await;
    assert_eq!(outcome.result.err().map(|error| error.stage), Some(Stage::Begin));
    assert!(outcome.events.iter().any(|event| event == "rollback"));
    let odd = Script {
        finding: Vec::new(),
        ..script()
    };
    let second = drive(&odd, &publication(&odd)).await;
    assert_eq!(second.result.err().map(|error| error.stage), Some(Stage::Finding));
    assert!(tenant_of(&core_pg::scope::tenant_scope("a")?) == "a");
    Ok(())
}


#[tokio::test]
async fn a_count_that_does_not_fit_the_store_is_a_refusal_not_a_failure() -> TestResult {
    let plan = Script {
        matches: u64::MAX,
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    let published = outcome.result?;
    assert_eq!(published.refusal, Some("count out of range"));
    assert_eq!(outcome.alerts.len(), 0);
    Ok(())
}


#[tokio::test]
async fn a_new_alert_opens_its_keyed_low_case_in_key_order_with_a_pack_title() -> TestResult {
    let plan = Script {
        names: (0..EIGHT).map(|index| format!("host{index}")).collect(),
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    let published = outcome.result?;
    assert_eq!(
        published.cases,
        CaseCounts {
            opened: EIGHT,
            ..CaseCounts::default()
        }
    );
    let keys: Vec<&str> = outcome.cases.iter().map(|(key, _title)| key.as_str()).collect();
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted);
    assert!(keys
        .iter()
        .all(|key| key.starts_with("hunt-entity:host:") && key.len() == "hunt-entity:host:".len() + SHA_HEX));
    assert!(outcome.cases.iter().all(|(_key, title)| title == "Hunt finding: rarity.rare"));
    Ok(())
}


#[tokio::test]
async fn replayed_alerts_open_no_case_and_take_no_case_lock() -> TestResult {
    let plan = Script {
        insert: InsertMode::Nothing,
        ..script()
    };
    let outcome = drive(&plan, &publication(&plan)).await;
    assert!(outcome.cases.is_empty());
    assert!(!outcome.events.iter().any(|event| event.starts_with("case")));
    assert_eq!(outcome.result?.cases, CaseCounts::default());
    Ok(())
}


#[tokio::test]
async fn past_the_daily_case_budget_the_alerts_go_to_the_day_overflow_case() -> TestResult {
    let spent = Script {
        case_used: vec![MAX_HUNT_CASES_PER_DAY as i64],
        ..script()
    };
    let outcome = drive(&spent, &publication(&spent)).await;
    let day = day_of(END);
    assert!(outcome
        .cases
        .iter()
        .all(|(key, title)| *key == format!("hunt-overflow:{day}") && title == OVERFLOW_TITLE));
    let published = outcome.result?;
    assert_eq!((published.cases.opened, published.cases.overflow), (HALF_COUNT, HALF_COUNT));
    let last_one = Script {
        case_used: vec![MAX_HUNT_CASES_PER_DAY as i64 - 1],
        ..script()
    };
    let split = drive(&last_one, &publication(&last_one)).await;
    assert_eq!(split.cases.iter().filter(|(key, _title)| key.starts_with("hunt-entity:")).count(), 1);
    assert_eq!(split.result?.cases.overflow, 1);
    Ok(())
}


#[tokio::test]
async fn a_case_outcome_other_than_a_database_failure_leaves_only_the_alert_unattached() -> TestResult {
    let expected = [
        (CaseMode::Join, CaseCounts::default()),
        (
            CaseMode::Full,
            CaseCounts {
                full: HALF_COUNT,
                ..CaseCounts::default()
            },
        ),
        (
            CaseMode::Raced,
            CaseCounts {
                closed_race: HALF_COUNT,
                ..CaseCounts::default()
            },
        ),
        (
            CaseMode::Refused,
            CaseCounts {
                refused: HALF_COUNT,
                ..CaseCounts::default()
            },
        ),
    ];
    for (mode, counts) in expected {
        let plan = Script { case_mode: mode, ..script() };
        let outcome = drive(&plan, &publication(&plan)).await;
        assert!(outcome.events.iter().any(|event| event == "commit"));
        assert_eq!(outcome.result?.cases, counts);
    }
    let failing = Script {
        case_mode: CaseMode::Database,
        ..script()
    };
    let outcome = drive(&failing, &publication(&failing)).await;
    assert_eq!(outcome.result.err().map(|error| error.stage), Some(Stage::Cases));
    assert!(!outcome.events.iter().any(|event| event == "done" || event == "commit"));
    assert_eq!(outcome.events.last().map(String::as_str), Some("rollback"));
    Ok(())
}


#[tokio::test]
async fn bad_replies_of_the_case_budget_statements_and_a_stop_in_the_case_step_roll_back() -> TestResult {
    let bad = [
        Script {
            case_used: vec![1, HALF_COUNT as i64],
            ..script()
        },
        Script {
            case_used: vec![-1],
            ..script()
        },
        Script {
            case_lock: Vec::new(),
            ..script()
        },
        Script {
            case_add: Vec::new(),
            ..script()
        },
    ];
    for plan in &bad {
        let outcome = drive(plan, &publication(plan)).await;
        assert_eq!(outcome.result.err().map(|error| error.stage), Some(Stage::Cases));
    }
    let plan = script();
    let full = drive(&plan, &publication(&plan)).await;
    let before_cases = full.events.iter().position(|event| event == "case_lock").ok_or("no case step")?;
    let after_cases = full.events.iter().position(|event| event == "case_prune").ok_or("no case end")?;
    for limit in before_cases..=after_cases {
        let stopping = Script {
            stop_after: limit,
            ..script()
        };
        let outcome = drive(&stopping, &publication(&stopping)).await;
        assert_eq!(outcome.result.err().map(|error| error.stage), Some(Stage::Stopped), "{limit}");
        assert!(!outcome.events.iter().any(|event| event == "done"), "{limit}");
    }
    Ok(())
}


#[test]
fn the_case_budget_statements_are_tenant_led_and_keyed_on_the_day() -> TestResult {
    assert!(CASE_LOCK_SQL.contains("hashtextextended('hunt_case_budget/' || $1::text, 0::bigint)"));
    assert!(CASE_USED_SQL.contains("WHERE tenant = $1 AND day = $2"));
    assert!(CASE_ADD_SQL.contains("ON CONFLICT (tenant, day) DO UPDATE SET opened = hunt_case_budget.opened + EXCLUDED.opened"));
    assert!(CASE_PRUNE_SQL.contains("DELETE FROM hunt_case_budget WHERE tenant = $1 AND day < $2"));
    assert_eq!(MAX_HUNT_CASES_PER_DAY, HUNDRED);
    Ok(())
}


const SHA_HEX: usize = 64;


const EIGHT: usize = 8;


const HUNDRED: u64 = 100;
