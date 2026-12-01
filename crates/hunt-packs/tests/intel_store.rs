mod common;


use common::types::TestResult;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::{BEGIN_SQL, COMMIT_SQL, ROLLBACK_SQL};
use hunt_packs::intel_store::{
    arrays, counted, settle_round, single, values_at, Round, SettleError, SettleStage, Settled, BUDGET_PRUNE_SQL, BUDGET_RESERVE_SQL, COUNT_SQL,
    DAILY_CAP, DELETE_SQL, INSERT_SQL, LOCK_SQL, MAX_HUNTED_PER_TENANT, MAX_INTEL_HUNT_ALERTS_PER_DAY, NEW_SQL, UNHUNTED_COUNT_CAP, UNHUNTED_SQL,
};
use hunt_packs::publish::IDLE_SQL;
use hunt_packs::store::Param;
use hunt_packs::types::{ControlFuture, ExecFuture};
use intel_feeds::limits::MAX_READ_ROWS;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::ready;
use std::io::Write;
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const NOW: i64 = 1_700_000_000;


const DAY_SECONDS: i64 = 86_400;


const FIVE: usize = 5;


const ROOM: usize = 10;


const TWO: usize = 2;


const THREE: usize = 3;


#[derive(Default)]
struct World {
    rows: BTreeMap<(String, String, String), (i64, bool)>,
    budget: BTreeMap<(String, i64), i64>,
    log: Vec<&'static str>,
    tenants: Vec<String>,
    fail_at: Option<&'static str>,
    wrong_reply: Option<&'static str>,
    count_override: Option<i64>,
    budget_reply: Option<i64>,
    fail_control: Option<(&'static str, bool)>,
}


const LABELS: [(&str, &str); 12] = [
    (LOCK_SQL, "lock"),
    (DELETE_SQL, "delete"),
    (INSERT_SQL, "insert"),
    (NEW_SQL, "new"),
    (UNHUNTED_SQL, "unhunted"),
    (COUNT_SQL, "count"),
    (BUDGET_RESERVE_SQL, "budget_add"),
    (BUDGET_PRUNE_SQL, "prune"),
    (BEGIN_SQL, "BEGIN"),
    (IDLE_SQL, "idle"),
    (COMMIT_SQL, "COMMIT"),
    (ROLLBACK_SQL, "ROLLBACK"),
];


fn label_of(sql: &str) -> &'static str {
    LABELS.iter().find(|(text, _)| *text == sql).map_or("unknown", |(_, label)| label)
}


fn live(values: &[(&'static str, &str)]) -> BTreeSet<(&'static str, String)> {
    values.iter().map(|(ioc_type, value)| (*ioc_type, (*value).to_owned())).collect()
}


fn pairs(params: &[Param]) -> Vec<(String, String)> {
    match params {
        [Param::TextArray(types), Param::TextArray(values), ..] => types.iter().cloned().zip(values.iter().cloned()).collect(),
        _ => Vec::new(),
    }
}


fn last_int(params: &[Param]) -> i64 {
    match params.last() {
        Some(Param::Int(number)) => *number,
        _ => 0,
    }
}


fn unhunted_positions(world: &World, tenant: &str, params: &[Param]) -> Vec<i64> {
    let listed = pairs(params);
    let positions = listed.iter().enumerate().filter(|(_, (ioc_type, value))| {
        !world
            .rows
            .get(&(tenant.to_owned(), ioc_type.clone(), value.clone()))
            .is_some_and(|(_, hunted)| *hunted)
    });
    positions.map(|(index, _)| i64::try_from(index + 1).unwrap_or(i64::MAX)).collect()
}


fn answer(world: &mut World, tenant: &str, label: &'static str, params: &[Param]) -> Result<Vec<i64>, PgError> {
    let listed = pairs(params);
    let count = |number: usize| vec![i64::try_from(number).unwrap_or(i64::MAX)];
    match label {
        "lock" => Ok(vec![1]),
        "delete" => {
            let gone: Vec<(String, String, String)> = world
                .rows
                .keys()
                .filter(|(row_tenant, ioc_type, value)| row_tenant == tenant && !listed.contains(&(ioc_type.clone(), value.clone())))
                .cloned()
                .collect();
            gone.iter().for_each(|key| {
                world.rows.remove(key);
            });
            Ok(count(gone.len()))
        }
        "insert" => {
            let now = last_int(params);
            let before = world.rows.len();
            listed.iter().for_each(|(ioc_type, value)| {
                world
                    .rows
                    .entry((tenant.to_owned(), ioc_type.clone(), value.clone()))
                    .or_insert((now, false));
            });
            Ok(count(world.rows.len() - before))
        }
        "new" => {
            let limit = usize::try_from(last_int(params)).unwrap_or(0);
            Ok(unhunted_positions(world, tenant, params).into_iter().take(limit).collect())
        }
        "unhunted" => {
            let cap = usize::try_from(last_int(params)).unwrap_or(0);
            Ok(count(unhunted_positions(world, tenant, params).len().min(cap)))
        }
        "count" => Ok(world
            .count_override
            .map_or_else(|| count(world.rows.keys().filter(|key| key.0 == tenant).count()), |forced| vec![forced])),
        "budget_add" if world.budget_reply.is_some() => Ok(world.budget_reply.into_iter().collect()),
        "budget_add" => match params {
            [Param::Int(day), Param::Int(reserve), Param::Int(cap)] => {
                let total = world.budget.entry((tenant.to_owned(), *day)).or_insert(0);
                if *total + *reserve > *cap {
                    Ok(Vec::new())
                } else {
                    *total += *reserve;
                    Ok(vec![*total])
                }
            }
            _ => Ok(Vec::new()),
        },
        _ => {
            let oldest = last_int(params);
            let before = world.budget.len();
            world.budget.retain(|(row_tenant, day), _| row_tenant != tenant || *day >= oldest);
            Ok(count(before - world.budget.len()))
        }
    }
}


fn run_of(shared: &Rc<RefCell<World>>) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> ExecFuture<'static> {
    let world = Rc::clone(shared);
    move |scope, sql, params| {
        let label = label_of(sql);
        let mut held = world.borrow_mut();
        held.log.push(label);
        held.tenants.push(tenant_of(scope).to_owned());
        let result = if held.fail_at == Some(label) {
            Err(PgError::InvalidTenant)
        } else if held.wrong_reply == Some(label) {
            Ok(vec![0, 0])
        } else {
            answer(&mut held, tenant_of(scope), label, &params)
        };
        Box::pin(ready(result))
    }
}


fn control_of(shared: &Rc<RefCell<World>>) -> impl FnMut(&'static str) -> ControlFuture<'static> {
    let world = Rc::clone(shared);
    move |sql| {
        let label = label_of(sql);
        let mut held = world.borrow_mut();
        held.log.push(label);
        let result = match held.fail_control {
            Some((failing, deadline)) if failing == label => Err(if deadline {
                PgError::ClientDeadline { seconds: 1 }
            } else {
                PgError::InvalidTenant
            }),
            _ => Ok(()),
        };
        Box::pin(ready(result))
    }
}


async fn settle(
    shared: &Rc<RefCell<World>>,
    tenant: &str,
    set: &BTreeSet<(&'static str, String)>,
    spent: usize,
    max_new: usize,
) -> Result<Settled, SettleError> {
    let mut run = run_of(shared);
    let mut control = control_of(shared);
    let round = Round {
        tenant,
        live: set,
        now: NOW,
        max_new,
        reserve: spent,
    };
    settle_round(&mut run, &mut control, &round).await
}


fn world() -> Rc<RefCell<World>> {
    LazyLock::force(&ANCHOR);
    Rc::new(RefCell::new(World::default()))
}


fn hunt(shared: &Rc<RefCell<World>>, tenant: &str, ioc_type: &str, value: &str) -> TestResult {
    let mut held = shared.borrow_mut();
    let row = held
        .rows
        .get_mut(&(tenant.to_owned(), ioc_type.to_owned(), value.to_owned()))
        .ok_or("no such row")?;
    row.1 = true;
    Ok(())
}


fn three() -> BTreeSet<(&'static str, String)> {
    live(&[("ipv4", "1.1.1.1"), ("ipv4", "2.2.2.2"), ("cidr", "10.0.0.0/8")])
}


#[tokio::test]
async fn a_first_round_stores_every_value_pending_and_lists_them_in_order_in_one_locked_transaction() -> TestResult {
    let shared = world();
    let settled = settle(&shared, "a", &three(), 0, ROOM).await?;
    let expected: Vec<(String, String)> = three().into_iter().map(|(ioc_type, value)| (ioc_type.to_owned(), value)).collect();
    assert_eq!(settled.new, expected);
    assert_eq!((settled.pending, settled.deleted, settled.inserted, settled.stored), (0, 0, THREE, THREE));
    assert_eq!(settled.budget_left, MAX_INTEL_HUNT_ALERTS_PER_DAY);
    let held = shared.borrow();
    assert_eq!(
        held.log,
        [
            "BEGIN",
            "idle",
            "lock",
            "delete",
            "insert",
            "new",
            "unhunted",
            "count",
            "budget_add",
            "prune",
            "COMMIT"
        ]
    );
    assert!(held.tenants.iter().all(|tenant| tenant == "a"));
    assert!(held.rows.values().all(|(first_live, hunted)| *first_live == NOW && !hunted));
    Ok(())
}


#[tokio::test]
async fn only_max_new_values_are_listed_and_the_rest_is_counted_pending() -> TestResult {
    let shared = world();
    let settled = settle(&shared, "a", &three(), 0, TWO).await?;
    assert_eq!((settled.new.len(), settled.pending), (TWO, 1));
    Ok(())
}


#[tokio::test]
async fn a_hunted_value_is_not_new_again() -> TestResult {
    let shared = world();
    settle(&shared, "a", &three(), 0, ROOM).await?;
    hunt(&shared, "a", "ipv4", "1.1.1.1")?;
    let settled = settle(&shared, "a", &three(), 0, ROOM).await?;
    assert_eq!((settled.new.len(), settled.inserted, settled.pending), (TWO, 0, 0));
    assert!(!settled.new.contains(&("ipv4".to_owned(), "1.1.1.1".to_owned())));
    Ok(())
}


#[tokio::test]
async fn a_value_that_leaves_is_deleted_and_is_new_again_when_it_returns() -> TestResult {
    let shared = world();
    let both = live(&[("ipv4", "1.1.1.1"), ("ipv4", "2.2.2.2")]);
    settle(&shared, "a", &both, 0, ROOM).await?;
    hunt(&shared, "a", "ipv4", "1.1.1.1")?;
    let only_second = live(&[("ipv4", "2.2.2.2")]);
    let gone = settle(&shared, "a", &only_second, 0, ROOM).await?;
    assert_eq!((gone.deleted, gone.stored), (1, 1));
    let back = settle(&shared, "a", &both, 0, ROOM).await?;
    assert_eq!((back.deleted, back.inserted), (0, 1));
    assert!(back.new.contains(&("ipv4".to_owned(), "1.1.1.1".to_owned())));
    Ok(())
}


#[tokio::test]
async fn another_tenants_same_value_is_never_shared() -> TestResult {
    let shared = world();
    let one = live(&[("ipv4", "1.1.1.1")]);
    settle(&shared, "a", &one, 0, ROOM).await?;
    hunt(&shared, "a", "ipv4", "1.1.1.1")?;
    let other = settle(&shared, "b", &one, 0, ROOM).await?;
    assert_eq!((other.new.len(), other.inserted), (1, 1));
    let emptied = settle(&shared, "b", &BTreeSet::new(), 0, ROOM).await?;
    assert_eq!((emptied.deleted, emptied.stored), (1, 0));
    assert_eq!(shared.borrow().rows.len(), 1);
    Ok(())
}


#[tokio::test]
async fn more_live_values_than_the_cap_are_refused_before_any_statement() -> TestResult {
    let shared = world();
    let big: BTreeSet<(&'static str, String)> = (0..=MAX_HUNTED_PER_TENANT).map(|number| ("ipv4", number.to_string())).collect();
    let error = settle(&shared, "a", &big, 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(error.stage, SettleStage::Cap);
    assert!(shared.borrow().log.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_cap_counted_under_the_lock_rolls_the_round_back() -> TestResult {
    let shared = world();
    shared.borrow_mut().count_override = Some(i64::try_from(MAX_HUNTED_PER_TENANT)? + 1);
    let error = settle(&shared, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (SettleStage::Cap, false));
    let held = shared.borrow();
    assert_eq!(held.log.last(), Some(&"ROLLBACK"));
    let at = |name: &str| held.log.iter().position(|label| *label == name);
    assert!(at("lock").is_some() && at("lock") < at("count") && at("count").is_some() && !held.log.contains(&"COMMIT"));
    Ok(())
}


#[tokio::test]
async fn a_failing_or_malformed_statement_rolls_back_at_its_stage() -> TestResult {
    let stages = [
        ("lock", SettleStage::Lock),
        ("delete", SettleStage::Delete),
        ("insert", SettleStage::Insert),
        ("new", SettleStage::Select),
        ("unhunted", SettleStage::Select),
        ("count", SettleStage::Count),
        ("budget_add", SettleStage::Budget),
        ("prune", SettleStage::Budget),
    ];
    for (label, stage) in stages {
        for malformed in [false, true] {
            let shared = world();
            {
                let mut held = shared.borrow_mut();
                if malformed {
                    held.wrong_reply = Some(label);
                } else {
                    held.fail_at = Some(label);
                }
            }
            let error = settle(&shared, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
            assert_eq!((error.stage, error.broken), (stage, false), "{label} {malformed}");
            let held = shared.borrow();
            assert_eq!(held.log.last(), Some(&"ROLLBACK"), "{label}");
            assert!(!held.log.contains(&"COMMIT"));
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_transaction_boundaries_fail_by_name_and_mark_the_connection() -> TestResult {
    let shared = world();
    shared.borrow_mut().fail_control = Some(("BEGIN", false));
    let begin = settle(&shared, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(begin.stage, SettleStage::Begin);
    assert_eq!(shared.borrow().log, ["BEGIN"]);
    let shared_idle = world();
    shared_idle.borrow_mut().fail_control = Some(("idle", false));
    let idle = settle(&shared_idle, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(idle.stage, SettleStage::Begin);
    assert_eq!(shared_idle.borrow().log, ["BEGIN", "idle", "ROLLBACK"]);
    for (deadline, broken) in [(true, true), (false, false)] {
        let shared_commit = world();
        shared_commit.borrow_mut().fail_control = Some(("COMMIT", deadline));
        let commit = settle(&shared_commit, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
        assert_eq!((commit.stage, commit.broken), (SettleStage::Commit, broken));
        assert!(!shared_commit.borrow().log.contains(&"ROLLBACK"));
    }
    let shared_rollback = world();
    {
        let mut held = shared_rollback.borrow_mut();
        held.fail_at = Some("delete");
        held.fail_control = Some(("ROLLBACK", false));
    }
    let rollback = settle(&shared_rollback, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!((rollback.stage, rollback.broken), (SettleStage::Delete, true));
    Ok(())
}


#[tokio::test]
async fn a_tenant_the_store_refuses_runs_nothing() -> TestResult {
    let shared = world();
    let error = settle(&shared, "-x", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(error.stage, SettleStage::Begin);
    assert!(shared.borrow().log.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_daily_budget_counts_the_spent_alerts_prunes_old_days_and_names_the_end() -> TestResult {
    let shared = world();
    shared.borrow_mut().budget.insert(("a".to_owned(), 0), THREE as i64);
    let first = settle(&shared, "a", &three(), FIVE, ROOM).await?;
    assert_eq!(first.budget_left, MAX_INTEL_HUNT_ALERTS_PER_DAY - FIVE);
    assert!(!shared.borrow().budget.contains_key(&("a".to_owned(), 0)));
    assert_eq!(first.reserved, FIVE);
    let spent_all = settle(&shared, "a", &three(), MAX_INTEL_HUNT_ALERTS_PER_DAY - FIVE, ROOM).await?;
    assert_eq!(spent_all.budget_left, 0);
    assert_eq!(spent_all.reserved, MAX_INTEL_HUNT_ALERTS_PER_DAY - FIVE);
    let kept = shared.borrow().budget.get(&("a".to_owned(), NOW / DAY_SECONDS)).copied();
    assert_eq!(kept, Some(i64::try_from(MAX_INTEL_HUNT_ALERTS_PER_DAY)?));
    Ok(())
}


#[tokio::test]
async fn a_reservation_past_the_daily_cap_is_refused_by_name_and_rolls_the_round_back() -> TestResult {
    let shared = world();
    let first = settle(&shared, "a", &three(), MAX_INTEL_HUNT_ALERTS_PER_DAY - FIVE, ROOM).await?;
    assert_eq!(first.budget_left, FIVE);
    let rows_before = shared.borrow().rows.len();
    let refused = settle(&shared, "a", &live(&[("ipv4", "9.9.9.9")]), FIVE + 1, ROOM)
        .await
        .err()
        .ok_or("accepted")?;
    assert_eq!(refused.stage, SettleStage::Budget);
    assert!(refused.reason.contains("daily cap"), "{refused}");
    assert!(!refused.broken);
    assert_eq!(shared.borrow().log.last().copied(), Some("ROLLBACK"));
    let held = shared.borrow().budget.get(&("a".to_owned(), NOW / DAY_SECONDS)).copied();
    assert_eq!(held, Some(i64::try_from(MAX_INTEL_HUNT_ALERTS_PER_DAY - FIVE)?));
    assert!(rows_before > 0);
    let exact = settle(&shared, "a", &three(), FIVE, ROOM).await?;
    assert_eq!(exact.budget_left, 0);
    let over = settle(&shared, "b", &three(), MAX_INTEL_HUNT_ALERTS_PER_DAY + 1, ROOM)
        .await
        .err()
        .ok_or("accepted")?;
    assert_eq!(over.stage, SettleStage::Budget);
    Ok(())
}


#[tokio::test]
async fn a_count_that_does_not_fit_the_store_is_refused_at_its_stage() -> TestResult {
    let shared = world();
    let negative = world();
    negative.borrow_mut().budget_reply = Some(-1);
    let refused = settle(&negative, "a", &three(), 1, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(refused.stage, SettleStage::Budget);
    let budget = settle(&shared, "a", &three(), usize::MAX, ROOM).await.err().ok_or("accepted")?;
    assert_eq!(budget.stage, SettleStage::Budget);
    let select = settle(&shared, "a", &three(), 0, usize::MAX).await.err().ok_or("accepted")?;
    assert_eq!(select.stage, SettleStage::Select);
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn the_budget_end_and_a_failed_rollback_are_logged_by_tenant() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let shared = world();
    settle(&shared, "tc", &three(), MAX_INTEL_HUNT_ALERTS_PER_DAY, ROOM).await?;
    let failing = world();
    {
        let mut held = failing.borrow_mut();
        held.fail_at = Some("delete");
        held.fail_control = Some(("ROLLBACK", false));
    }
    settle(&failing, "a", &three(), 0, ROOM).await.err().ok_or("accepted")?;
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("intel trigger tc: intel_alert_budget spent for today"), "{text}");
    assert!(text.contains("intel trigger rollback failed:"), "{text}");
    Ok(())
}


#[test]
fn the_helpers_refuse_what_a_statement_cannot_return() -> TestResult {
    let set = three();
    let found = values_at(&set, &[1, THREE as i64])?;
    assert_eq!(
        found,
        [("cidr".to_owned(), "10.0.0.0/8".to_owned()), ("ipv4".to_owned(), "2.2.2.2".to_owned())]
    );
    for position in [0, -1, THREE as i64 + 1] {
        assert!(values_at(&set, &[position]).is_err(), "{position}");
    }
    assert_eq!(single(&[TWO as i64])?, TWO as i64);
    assert!(single(&[]).is_err() && single(&[1, TWO as i64]).is_err());
    assert!(counted(Ok(vec![-1]), SettleStage::Count).is_err());
    assert_eq!(counted(Ok(vec![TWO as i64]), SettleStage::Count)?, TWO);
    assert_eq!(
        arrays(&live(&[("ipv4", "1.1.1.1")])),
        vec![Param::TextArray(vec!["ipv4".to_owned()]), Param::TextArray(vec!["1.1.1.1".to_owned()])]
    );
    Ok(())
}


#[test]
fn the_statements_read_the_whole_set_from_arrays_and_lock_per_tenant_on_64_bits() -> TestResult {
    assert_eq!(MAX_HUNTED_PER_TENANT, MAX_READ_ROWS);
    assert_eq!(usize::try_from(UNHUNTED_COUNT_CAP)?, MAX_HUNTED_PER_TENANT);
    assert!(LOCK_SQL.contains("pg_advisory_xact_lock(hashtextextended('hunt_intel_hunted/' || $1::text, 0::bigint))"));
    for sql in [DELETE_SQL, INSERT_SQL, NEW_SQL, UNHUNTED_SQL] {
        assert!(sql.contains("unnest($2::text[], $3::text[])"), "{sql}");
        assert!(sql.contains("tenant = $1") || sql.contains("SELECT $1::text, l.ioc_type"), "{sql}");
    }
    assert!(DELETE_SQL.contains("NOT EXISTS"));
    assert_eq!(
        INSERT_SQL,
        "WITH added AS (INSERT INTO hunt_intel_hunted (tenant, ioc_type, value, first_live_at) \
    SELECT $1::text, l.ioc_type, l.value, $4::bigint FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) \
    ON CONFLICT (tenant, ioc_type, value) DO NOTHING RETURNING 1) SELECT count(*)::bigint FROM added"
    );
    assert!(!INSERT_SQL.contains("EXISTS"));
    for sql in [NEW_SQL, UNHUNTED_SQL] {
        assert!(!sql.contains("EXISTS") && !sql.contains(" JOIN "), "{sql}");
        assert!(sql
            .contains("(SELECT h.hunted_at FROM hunt_intel_hunted h WHERE h.tenant = $1 AND h.ioc_type = l.ioc_type AND h.value = l.value) IS NULL"));
    }
    assert!(BUDGET_RESERVE_SQL.contains("RETURNING used") && BUDGET_RESERVE_SQL.contains("hunt_intel_alert_budget.used + EXCLUDED.used <= $4"));
    assert!(BUDGET_RESERVE_SQL.contains("WHERE $3::bigint <= $4::bigint"));
    assert_eq!(usize::try_from(DAILY_CAP)?, MAX_INTEL_HUNT_ALERTS_PER_DAY);
    assert!(COUNT_SQL.contains("WHERE tenant = $1") && BUDGET_RESERVE_SQL.contains("$1") && BUDGET_PRUNE_SQL.contains("tenant = $1"));
    Ok(())
}
