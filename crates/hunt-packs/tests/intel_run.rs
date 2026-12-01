mod common;
#[path = "common/intel_world.rs"]
mod intel_world;


use alerts::error::StoreError;
use alerts::model::Alert;
use common::types::TestResult;
use core_pg::scope::TenantScope;
use hunt_packs::finding_alerts::day_of;
use hunt_packs::intel_run::{
    choose, hunt_tenant, owners_of, prepare, record_outcome, retro_category, run_new, wall_elapsed, window_of, Hunt, IntelRunError, Pending,
    RecordStage, RoundReport, RunOutcome, BUDGET_RETURN_SQL, MAX_INTEL_ALERTS_PER_ROUND, RECORD_SQL, STOP_TRUNCATED, STOP_UNEXPECTED_INDICATOR,
};
use hunt_packs::intel_store::{settle_round, Round, Settled, MAX_INTEL_HUNT_ALERTS_PER_DAY};
use hunt_packs::intel_trigger::ReaderUseError;
use hunt_packs::types::InsertFuture;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::limits::MAX_RETRO_VALUES;
use intel_feeds::load::LoadError;
use intel_feeds::retro::{hex_of, RetroError, RetroReply, RetroRequest, RetroSettings};
use intel_feeds::store::StoreError as FeedStoreError;
use intel_feeds::types::ElapsedFn;
use intel_world::{control_of, live, run_of, world, World, ANCHOR};
use serde_json::json;
use siem_ingest::error::InsertClass;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::future::ready;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tracing::Dispatch;
use ureq::http::StatusCode;


const NOW: i64 = 1_700_000_000;


const HISTORY: u64 = 2_592_000;


const SECONDS_PER_DAY: i64 = 86_400;


const FIRST_TIME: u32 = 1_699_000_000;


const LAST_OFFSET: u32 = 60;


const TIMEOUT_MS: u64 = 5_000;


const MATCHES: usize = 10;


const EXEC_SECONDS: u32 = 30;


const READ_ROWS: u64 = 1_000_000;


const GROUP_ROWS: u64 = 10_000;


const DICTIONARY_PORT: u16 = 9440;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const EIGHT: usize = 8;


const GRANT: usize = MAX_INTEL_ALERTS_PER_ROUND;


const ROOM: usize = 1_000;


const BATCH_VALUES: usize = 1_000;


const BYTE_RANGE: usize = 256;


const UNIX_FAR: i64 = 5_000_000_000;


const CLEAN_NAMES: [&str; 19] = [
    "readonly",
    "max_result_rows",
    "timeout_overflow_mode",
    "timeout_overflow_mode_leaf",
    "read_overflow_mode",
    "read_overflow_mode_leaf",
    "group_by_overflow_mode",
    "result_overflow_mode",
    "sort_overflow_mode",
    "set_overflow_mode",
    "distinct_overflow_mode",
    "join_overflow_mode",
    "transfer_overflow_mode",
    "limit",
    "offset",
    "additional_result_filter",
    "filter",
    "additional_table_filters",
    "date_time_output_format",
];


struct Script {
    queue: RefCell<VecDeque<Result<RetroReply, RetroError>>>,
    seen: RefCell<Vec<RetroRequest>>,
}


fn script(replies: VecDeque<Result<RetroReply, RetroError>>) -> Script {
    Script {
        queue: RefCell::new(replies),
        seen: RefCell::new(Vec::new()),
    }
}


fn send_of(script: &Script) -> impl Fn(&RetroRequest) -> Result<RetroReply, RetroError> + '_ {
    |request| {
        script.seen.borrow_mut().push(request.clone());
        script
            .queue
            .borrow_mut()
            .pop_front()
            .unwrap_or(Err(RetroError::Refused(InsertClass::Rejected)))
    }
}


fn text(body: &str) -> Result<RetroReply, RetroError> {
    Ok(RetroReply {
        status: StatusCode::OK,
        code: None,
        body: Box::new(Cursor::new(body.as_bytes().to_vec())),
    })
}


fn batch(body: &str) -> VecDeque<Result<RetroReply, RetroError>> {
    VecDeque::from(vec![text(&format!("{}\n", CLEAN_NAMES.join("\n"))), text("0\n"), text("0\n"), text(body)])
}


fn batches(bodies: &[&str]) -> VecDeque<Result<RetroReply, RetroError>> {
    bodies.iter().flat_map(|body| batch(body)).collect()
}


fn row(indicator: &str, ip: &str, host: &str) -> String {
    format!(
        "{}\n",
        json!({
            "indicator": indicator,
            "feed": "feed-one",
            "tlp": "amber",
            "matched_ip": ip,
            "direction": "source",
            "host": host,
            "host_was_cut": 0,
            "entity_source": host,
            "entity_mixed": 0,
            "event_day": "2026-11-03",
            "foreign": 0,
            "matches": 1,
            "first_time": FIRST_TIME,
            "last_time": FIRST_TIME + LAST_OFFSET,
        })
    )
}


fn reader(tenant: &str) -> Result<ClickhouseConfig, serde_json::Error> {
    serde_json::from_value(json!({
        "url": "http://127.0.0.1:8123",
        "user": "reader_a",
        "password_file": "/nonexistent/password",
        "database": "ostyr",
        "table": "iocs",
        "dictionary": "ioc_trie",
        "dictionary_user": "ostyr_dict",
        "dictionary_port": DICTIONARY_PORT,
        "timeout_ms": TIMEOUT_MS,
        "tenant": tenant,
    }))
}


fn settings(tenant: &str) -> Result<RetroSettings, serde_json::Error> {
    Ok(RetroSettings {
        reader: reader(tenant)?,
        events_database: "ostyr".to_owned(),
        events_table: "events".to_owned(),
        max_matches: MATCHES,
        max_execution_seconds: EXEC_SECONDS,
        max_rows_to_read: READ_ROWS,
        max_rows_to_group_by: GROUP_ROWS,
    })
}


fn zero_elapsed() -> Box<ElapsedFn<'static>> {
    Box::new(|| Duration::ZERO)
}


fn loader_file(dir: &Path, user: &str) -> Result<PathBuf, std::io::Error> {
    let file = dir.join("ch.yaml");
    std::fs::write(&file, format!("url: https://127.0.0.1:8443\nuser: {user}\npassword_file: /p\n"))?;
    Ok(file)
}


fn hunt_of<'hunt>(retro: &'hunt RetroSettings, file: &'hunt Path) -> Hunt<'hunt> {
    Hunt {
        settings: retro,
        history_seconds: HISTORY,
        clickhouse_settings: file,
        elapsed_for: zero_elapsed,
    }
}


fn set_of(values: &[&str]) -> BTreeSet<(&'static str, String)> {
    live(&values.iter().map(|value| ("ipv4", *value)).collect::<Vec<_>>())
}


fn many() -> BTreeSet<(&'static str, String)> {
    (0..BATCH_VALUES)
        .map(|index| ("ipv4", format!("10.{}.{}.1", index / BYTE_RANGE, index % BYTE_RANGE)))
        .collect()
}


fn insert_of(shared: &Rc<RefCell<World>>, failing: &Rc<Cell<bool>>) -> impl FnMut(&TenantScope, Vec<Alert>) -> InsertFuture<'static> {
    let world_ref = Rc::clone(shared);
    let fail = Rc::clone(failing);
    move |_scope, found| {
        let mut held = world_ref.borrow_mut();
        held.log.push("alerts");
        let result = if fail.get() {
            Err(StoreError::TooManyAlerts { limit: 1 })
        } else {
            Ok(found.iter().filter(|alert| held.alerts.insert(alert.id.clone())).count())
        };
        Box::pin(ready(result))
    }
}


struct Setup {
    shared: Rc<RefCell<World>>,
    failing: Rc<Cell<bool>>,
    dir: tempfile::TempDir,
}


fn setup() -> Result<Setup, std::io::Error> {
    let dir = tempfile::tempdir()?;
    loader_file(dir.path(), "hunt_loader")?;
    Ok(Setup {
        shared: world(),
        failing: Rc::new(Cell::new(false)),
        dir,
    })
}


async fn go(
    stand: &Setup,
    tenant: &str,
    live: &BTreeSet<(&'static str, String)>,
    reserve: usize,
    retro: &RetroSettings,
    replies: VecDeque<Result<RetroReply, RetroError>>,
) -> (Result<RoundReport, IntelRunError>, Script) {
    let scripted = script(replies);
    let mut run = run_of(&stand.shared);
    let mut control = control_of(&stand.shared);
    let mut insert = insert_of(&stand.shared, &stand.failing);
    let round = Round {
        tenant,
        live,
        now: NOW,
        max_new: ROOM,
        reserve,
    };
    let file = stand.dir.path().join("ch.yaml");
    let hunt = hunt_of(retro, &file);
    let result = {
        let sender = send_of(&scripted);
        hunt_tenant(&mut run, &mut insert, &mut control, &round, &hunt, &sender).await
    };
    (result, scripted)
}


fn hunted(stand: &Setup) -> BTreeSet<String> {
    stand
        .shared
        .borrow()
        .rows
        .iter()
        .filter(|(_, (_, done))| *done)
        .map(|(key, _)| key.2.clone())
        .collect()
}


fn used_today(stand: &Setup, tenant: &str) -> Option<i64> {
    stand.shared.borrow().budget.get(&(tenant.to_owned(), day_of(NOW))).copied()
}


fn position(stand: &Setup, label: &str) -> Option<usize> {
    stand.shared.borrow().log.iter().position(|seen| *seen == label)
}


fn match_params(scripted: &Script) -> Option<Vec<(&'static str, String)>> {
    scripted.seen.borrow().get(THREE).map(|request| request.params.clone())
}


#[tokio::test]
async fn three_new_values_one_matching_gives_one_alert_records_all_and_returns_the_unused_reservation() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1"))).await;
    let report = result?;
    assert_eq!(report.settled.reserved, GRANT);
    assert_eq!(
        (report.recorded.hunted, report.recorded.inserted, report.recorded.returned),
        (THREE, 1, GRANT - 1)
    );
    assert_eq!(report.stop, None);
    assert_eq!(hunted(&stand).len(), THREE);
    assert_eq!(stand.shared.borrow().alerts.len(), 1);
    assert_eq!(used_today(&stand, "a"), Some(1));
    assert_eq!(scripted.seen.borrow().len(), FOUR);
    let params = match_params(&scripted).ok_or("no match request")?;
    let hex = format!("['{}','{}','{}']", hex_of("1.1.1.1"), hex_of("2.2.2.2"), hex_of("3.3.3.3"));
    assert!(params.contains(&("values_hex", hex)));
    assert!(params.contains(&("tenant", "a".to_owned())));
    assert!(params.contains(&("end", NOW.to_string())));
    assert!(params.contains(&("start", (NOW - i64::try_from(HISTORY)?).to_string())));
    let tail: Vec<&str> = stand.shared.borrow().log.iter().rev().take(FOUR).rev().copied().collect();
    assert_eq!(tail, ["alerts", "record", "return", "COMMIT"]);
    let again = go(&stand, "a", &live, GRANT, &retro, VecDeque::new()).await.0?;
    assert_eq!((again.recorded.hunted, again.recorded.inserted, again.counts.batches), (0, 0, 0));
    assert_eq!(used_today(&stand, "a"), Some(1));
    Ok(())
}


#[tokio::test]
async fn the_alerts_are_inserted_before_the_hunted_rows_inside_one_locked_transaction() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1"]);
    go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1")))
        .await
        .0?;
    let held = stand.shared.borrow();
    let after_settle = held.log.iter().rposition(|label| *label == "BEGIN").ok_or("no begin")?;
    let record_log: Vec<&str> = held.log.iter().skip(after_settle).copied().collect();
    assert_eq!(record_log, ["BEGIN", "idle", "lock", "alerts", "record", "return", "COMMIT"]);
    Ok(())
}


#[tokio::test]
async fn two_values_with_one_canonical_text_share_the_alert_and_are_both_recorded() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live: BTreeSet<(&'static str, String)> = [("ipv4", "1.1.1.1".to_owned()), ("ipv6", "1.1.1.1".to_owned())].into_iter().collect();
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1"))).await;
    let report = result?;
    assert_eq!((report.recorded.hunted, report.recorded.inserted), (TWO, 1));
    let hex = hex_of("1.1.1.1");
    let params = match_params(&scripted).ok_or("no match request")?;
    assert!(params.contains(&("values_hex", format!("['{hex}','{hex}']"))));
    Ok(())
}


#[tokio::test]
async fn a_thousand_values_run_in_two_batches_and_a_truncated_second_batch_keeps_the_first() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = many();
    let overflow: String = (0..=MATCHES).map(|index| row("10.0.0.1", "10.0.0.1", &format!("web-{index}"))).collect();
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batches(&["", &overflow])).await;
    let report = result?;
    assert_eq!(report.stop, Some(STOP_TRUNCATED));
    assert_eq!((report.recorded.hunted, report.counts.batches), (MAX_RETRO_VALUES, 1));
    assert_eq!(scripted.seen.borrow().len(), EIGHT);
    let first: BTreeSet<String> = live.iter().take(MAX_RETRO_VALUES).map(|(_, value)| value.clone()).collect();
    assert_eq!(hunted(&stand), first);
    assert_eq!(used_today(&stand, "a"), Some(0));
    let first_hex = match_params(&scripted)
        .and_then(|params| params.into_iter().find(|(name, _)| *name == "values_hex"))
        .ok_or("no values")?
        .1;
    assert_eq!(first_hex.matches(',').count() + 1, MAX_RETRO_VALUES);
    Ok(())
}


#[tokio::test]
async fn a_truncated_first_batch_records_nothing_and_never_sends_the_second() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = many();
    let overflow: String = (0..=MATCHES).map(|index| row("10.0.0.1", "10.0.0.1", &format!("web-{index}"))).collect();
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batches(&[&overflow, ""])).await;
    let report = result?;
    assert_eq!((report.stop, report.recorded.hunted, report.counts.batches), (Some(STOP_TRUNCATED), 0, 0));
    assert_eq!(scripted.seen.borrow().len(), FOUR);
    assert!(hunted(&stand).is_empty());
    assert_eq!((report.recorded.returned, used_today(&stand, "a")), (GRANT, Some(0)));
    assert!(stand.shared.borrow().alerts.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_indicator_that_is_no_value_of_the_batch_stops_the_round_there() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = many();
    let stranger = row("9.9.9.9", "9.9.9.9", "web-1");
    let (result, _) = go(&stand, "a", &live, GRANT, &retro, batches(&["", &stranger])).await;
    let report = result?;
    assert_eq!(report.stop, Some(STOP_UNEXPECTED_INDICATOR));
    assert_eq!(hunted(&stand).len(), MAX_RETRO_VALUES);
    assert!(stand.shared.borrow().alerts.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_batch_failing_with_a_timeout_still_returns_the_whole_grant() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, VecDeque::from(vec![Err(RetroError::Timeout)])).await;
    let report = result?;
    assert_eq!(
        (report.stop, report.recorded.hunted, report.recorded.returned),
        (Some("timeout"), 0, GRANT)
    );
    assert_eq!(used_today(&stand, "a"), Some(0));
    assert!(hunted(&stand).is_empty());
    assert_eq!(scripted.seen.borrow().len(), 1);
    assert!(position(&stand, "record").is_some());
    Ok(())
}


#[tokio::test]
async fn a_value_whose_alerts_do_not_fit_stays_pending_and_the_next_round_inserts_them() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2"]);
    let body = format!(
        "{}{}{}",
        row("1.1.1.1", "1.1.1.1", "web-1"),
        row("2.2.2.2", "2.2.2.2", "web-1"),
        row("2.2.2.2", "2.2.2.2", "web-2")
    );
    let (first, _) = go(&stand, "a", &live, TWO, &retro, batch(&body)).await;
    let report = first?;
    assert_eq!(
        (report.settled.reserved, report.recorded.inserted, report.counts.over_budget),
        (TWO, 1, 1)
    );
    assert_eq!(hunted(&stand), BTreeSet::from(["1.1.1.1".to_owned()]));
    assert_eq!(used_today(&stand, "a"), Some(1));
    let second_body = format!("{}{}", row("2.2.2.2", "2.2.2.2", "web-1"), row("2.2.2.2", "2.2.2.2", "web-2"));
    let (second, scripted) = go(&stand, "a", &live, TWO, &retro, batch(&second_body)).await;
    let next = second?;
    assert_eq!((next.recorded.hunted, next.recorded.inserted, next.counts.over_budget), (1, TWO, 0));
    assert_eq!(hunted(&stand).len(), TWO);
    assert_eq!(stand.shared.borrow().alerts.len(), THREE);
    let params = match_params(&scripted).ok_or("no match request")?;
    assert!(params.contains(&("values_hex", format!("['{}']", hex_of("2.2.2.2")))));
    assert_eq!(used_today(&stand, "a"), Some(THREE as i64));
    Ok(())
}


#[tokio::test]
async fn a_value_that_does_not_fit_is_skipped_and_the_next_ones_are_still_tried() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]);
    let body = format!(
        "{}{}{}{}",
        row("1.1.1.1", "1.1.1.1", "web-1"),
        row("1.1.1.1", "1.1.1.1", "web-2"),
        row("1.1.1.1", "1.1.1.1", "web-3"),
        row("2.2.2.2", "2.2.2.2", "web-1")
    );
    let report = go(&stand, "a", &live, TWO, &retro, batch(&body)).await.0?;
    assert_eq!((report.recorded.hunted, report.recorded.inserted, report.counts.over_budget), (TWO, 1, 1));
    assert_eq!(hunted(&stand), BTreeSet::from(["2.2.2.2".to_owned(), "3.3.3.3".to_owned()]));
    Ok(())
}


#[tokio::test]
async fn a_value_refused_by_the_canonical_check_is_recorded_without_an_alert_and_counted() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["999.1.1.1"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, VecDeque::new()).await;
    let report = result?;
    assert_eq!(
        (report.counts.refused_values, report.recorded.hunted, report.recorded.inserted),
        (1, 1, 0)
    );
    assert_eq!(scripted.seen.borrow().len(), 0);
    assert_eq!(hunted(&stand), BTreeSet::from(["999.1.1.1".to_owned()]));
    assert_eq!(used_today(&stand, "a"), Some(0));
    Ok(())
}


#[tokio::test]
async fn a_reader_of_another_tenant_runs_nothing_and_the_grant_goes_back() -> TestResult {
    let stand = setup()?;
    let retro = settings("b")?;
    let live = set_of(&["1.1.1.1"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1"))).await;
    assert!(matches!(result, Err(IntelRunError::ReaderTenant)));
    assert_eq!(scripted.seen.borrow().len(), 0);
    assert!(hunted(&stand).is_empty());
    assert_eq!(used_today(&stand, "a"), Some(0));
    Ok(())
}


#[tokio::test]
async fn a_reader_on_the_loader_user_or_an_unreadable_loader_file_runs_nothing() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1"]);
    loader_file(stand.dir.path(), "reader_a")?;
    let (same, scripted) = go(&stand, "a", &live, GRANT, &retro, batch("")).await;
    assert!(matches!(same, Err(IntelRunError::Reader(ReaderUseError::SameUser))));
    assert_eq!(scripted.seen.borrow().len(), 0);
    std::fs::remove_file(stand.dir.path().join("ch.yaml"))?;
    let (missing, _) = go(&stand, "a", &live, GRANT, &retro, batch("")).await;
    assert!(matches!(missing, Err(IntelRunError::Reader(ReaderUseError::Loader(_)))));
    assert_eq!(used_today(&stand, "a"), Some(0));
    Ok(())
}


#[tokio::test]
async fn a_tenant_the_store_refuses_is_refused_before_any_send() -> TestResult {
    let stand = setup()?;
    let retro = settings("-x")?;
    let file = stand.dir.path().join("ch.yaml");
    let hunt = hunt_of(&retro, &file);
    let round = Round {
        tenant: "-x",
        live: &set_of(&["1.1.1.1"]),
        now: NOW,
        max_new: ROOM,
        reserve: GRANT,
    };
    let settled = Settled {
        reserved: GRANT,
        new: vec![("ipv4".to_owned(), "1.1.1.1".to_owned())],
        pending: 0,
        deleted: 0,
        inserted: 0,
        stored: 0,
        budget_left: 0,
    };
    let scripted = script(VecDeque::new());
    let sender = send_of(&scripted);
    assert!(matches!(run_new(&round, &hunt, &settled, &sender), Err(IntelRunError::Tenant(_))));
    assert_eq!(scripted.seen.borrow().len(), 0);
    Ok(())
}


#[test]
fn a_window_outside_the_supported_range_is_named_and_nothing_runs() -> TestResult {
    assert!(window_of(NOW, HISTORY).is_ok());
    let (start, end) = window_of(NOW, HISTORY)?.0;
    assert_eq!(
        (end.unix_timestamp(), end.unix_timestamp() - start.unix_timestamp()),
        (NOW, i64::try_from(HISTORY)?)
    );
    for (now, history) in [
        (i64::MAX, HISTORY),
        (NOW, u64::MAX),
        (NOW, u64::try_from(i64::MAX)?),
        (NOW, u64::try_from(NOW)? + 1),
        (UNIX_FAR, HISTORY),
    ] {
        assert!(matches!(window_of(now, history), Err(IntelRunError::Window)), "{now} {history}");
    }
    Ok(())
}


#[tokio::test]
async fn an_unusable_window_leaves_the_values_pending_and_returns_the_grant() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1"]);
    let file = stand.dir.path().join("ch.yaml");
    let hunt = Hunt {
        history_seconds: u64::MAX,
        ..hunt_of(&retro, &file)
    };
    let mut run = run_of(&stand.shared);
    let mut control = control_of(&stand.shared);
    let mut insert = insert_of(&stand.shared, &stand.failing);
    let round = Round {
        tenant: "a",
        live: &live,
        now: NOW,
        max_new: ROOM,
        reserve: GRANT,
    };
    let scripted = script(VecDeque::new());
    let sender = send_of(&scripted);
    let result = hunt_tenant(&mut run, &mut insert, &mut control, &round, &hunt, &sender).await;
    assert!(matches!(result, Err(IntelRunError::Window)));
    assert!(hunted(&stand).is_empty());
    assert_eq!(used_today(&stand, "a"), Some(0));
    Ok(())
}


#[tokio::test]
async fn an_exhausted_budget_runs_no_batch_and_opens_no_record_transaction() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    stand
        .shared
        .borrow_mut()
        .budget
        .insert(("a".to_owned(), day_of(NOW)), i64::try_from(MAX_INTEL_HUNT_ALERTS_PER_DAY)?);
    let live = set_of(&["1.1.1.1"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1"))).await;
    let report = result?;
    assert_eq!((report.settled.reserved, report.settled.budget_left, report.recorded.hunted), (0, 0, 0));
    assert_eq!(scripted.seen.borrow().len(), 0);
    assert!(position(&stand, "record").is_none() && position(&stand, "alerts").is_none());
    assert!(hunted(&stand).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failing_settle_runs_nothing_else() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    stand.shared.borrow_mut().fail_at = Some("delete");
    let live = set_of(&["1.1.1.1"]);
    let (result, scripted) = go(&stand, "a", &live, GRANT, &retro, batch("")).await;
    assert!(matches!(result, Err(IntelRunError::Settle(_))));
    assert_eq!(scripted.seen.borrow().len(), 0);
    assert!(position(&stand, "record").is_none());
    Ok(())
}


async fn outcome_for(
    stand: &Setup,
    retro: &RetroSettings,
    live: &BTreeSet<(&'static str, String)>,
) -> Result<(RunOutcome, Settled), Box<dyn std::error::Error>> {
    let mut run = run_of(&stand.shared);
    let mut control = control_of(&stand.shared);
    let round = Round {
        tenant: "a",
        live,
        now: NOW,
        max_new: ROOM,
        reserve: GRANT,
    };
    let settled = settle_round(&mut run, &mut control, &round).await?;
    let file = stand.dir.path().join("ch.yaml");
    let hunt = hunt_of(retro, &file);
    let scripted = script(batch(&row("1.1.1.1", "1.1.1.1", "web-1")));
    let sender = send_of(&scripted);
    let outcome = run_new(&round, &hunt, &settled, &sender)?;
    Ok((outcome, settled))
}


#[tokio::test]
async fn the_record_transaction_failing_at_any_statement_rolls_everything_back() -> TestResult {
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2"]);
    let cases = [
        ("lock", RecordStage::Lock, false),
        ("lock", RecordStage::Lock, true),
        ("record", RecordStage::Hunted, false),
        ("record", RecordStage::Hunted, true),
        ("return", RecordStage::Budget, false),
    ];
    for (label, stage, wrong) in cases {
        {
            let stand = setup()?;
            let (outcome, settled) = outcome_for(&stand, &retro, &live).await?;
            assert_eq!(outcome.alerts.len(), 1);
            {
                let mut held = stand.shared.borrow_mut();
                held.log.clear();
                if wrong {
                    held.wrong_reply = Some(label);
                } else {
                    held.fail_at = Some(label);
                }
            }
            let round = Round {
                tenant: "a",
                live: &live,
                now: NOW,
                max_new: ROOM,
                reserve: GRANT,
            };
            let mut run = run_of(&stand.shared);
            let mut control = control_of(&stand.shared);
            let mut insert = insert_of(&stand.shared, &stand.failing);
            let error = record_outcome(&mut run, &mut insert, &mut control, &round, settled.reserved, &outcome)
                .await
                .err()
                .ok_or("accepted")?;
            assert_eq!((error.stage, error.broken), (stage, false), "{label} {wrong}");
            assert!(hunted(&stand).is_empty(), "{label}");
            assert!(stand.shared.borrow().alerts.is_empty(), "{label}: the insert is rolled back too");
            assert_eq!(used_today(&stand, "a"), Some(i64::try_from(GRANT)?));
            assert_eq!(stand.shared.borrow().log.last(), Some(&"ROLLBACK"));
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_failing_alert_insert_records_no_hunted_row_and_logs_its_stage() -> TestResult {
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1"]);
    let stand = setup()?;
    stand.failing.set(true);
    let (result, _) = go(&stand, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "web-1"))).await;
    let error = match result {
        Err(IntelRunError::Record(error)) => Ok(error),
        other => Err(format!("unexpected {other:?}")),
    }?;
    assert_eq!((error.stage, error.broken), (RecordStage::Alerts, false));
    assert!(hunted(&stand).is_empty());
    assert!(position(&stand, "record").is_none());
    assert_eq!(used_today(&stand, "a"), Some(i64::try_from(GRANT)?));
    Ok(())
}


#[tokio::test]
async fn the_transaction_boundaries_fail_by_name_and_a_commit_deadline_is_never_retried() -> TestResult {
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1"]);
    let cases = [
        ("BEGIN", false, RecordStage::Begin, false),
        ("idle", false, RecordStage::Begin, false),
        ("COMMIT", true, RecordStage::Commit, true),
        ("COMMIT", false, RecordStage::Commit, false),
    ];
    for (label, deadline, stage, broken) in cases {
        let stand = setup()?;
        let (outcome, settled) = outcome_for(&stand, &retro, &live).await?;
        stand.shared.borrow_mut().log.clear();
        stand.shared.borrow_mut().fail_control = Some((label, deadline));
        let round = Round {
            tenant: "a",
            live: &live,
            now: NOW,
            max_new: ROOM,
            reserve: GRANT,
        };
        let mut run = run_of(&stand.shared);
        let mut control = control_of(&stand.shared);
        let mut insert = insert_of(&stand.shared, &stand.failing);
        let error = record_outcome(&mut run, &mut insert, &mut control, &round, settled.reserved, &outcome)
            .await
            .err()
            .ok_or("accepted")?;
        assert_eq!((error.stage, error.broken), (stage, broken), "{label} {deadline}");
        let commits = stand.shared.borrow().log.iter().filter(|seen| **seen == "COMMIT").count();
        assert_eq!(commits, usize::from(label == "COMMIT"));
        assert_eq!(stand.shared.borrow().log.contains(&"ROLLBACK"), label == "idle");
    }
    let stand = setup()?;
    let (outcome, settled) = outcome_for(&stand, &retro, &live).await?;
    {
        let mut held = stand.shared.borrow_mut();
        held.fail_at = Some("record");
        held.fail_control = Some(("ROLLBACK", false));
    }
    let round = Round {
        tenant: "a",
        live: &live,
        now: NOW,
        max_new: ROOM,
        reserve: GRANT,
    };
    let mut run = run_of(&stand.shared);
    let mut control = control_of(&stand.shared);
    let mut insert = insert_of(&stand.shared, &stand.failing);
    let error = record_outcome(&mut run, &mut insert, &mut control, &round, settled.reserved, &outcome)
        .await
        .err()
        .ok_or("accepted")?;
    assert_eq!((error.stage, error.broken), (RecordStage::Hunted, true));
    let begin = {
        let mut run_begin = run_of(&stand.shared);
        let mut control_begin = control_of(&stand.shared);
        let mut insert_begin = insert_of(&stand.shared, &stand.failing);
        let refused = Round { tenant: "-x", ..round };
        record_outcome(&mut run_begin, &mut insert_begin, &mut control_begin, &refused, GRANT, &outcome).await
    };
    assert_eq!(begin.err().map(|refused_at| refused_at.stage), Some(RecordStage::Begin));
    Ok(())
}


#[tokio::test]
async fn a_midnight_round_returns_the_reservation_to_the_day_it_was_taken_on() -> TestResult {
    let stand = setup()?;
    let retro = settings("a")?;
    let last_second = (day_of(NOW) + 1) * SECONDS_PER_DAY - 1;
    let live = set_of(&["1.1.1.1"]);
    let scripted = script(batch(&row("1.1.1.1", "1.1.1.1", "web-1")));
    let mut run = run_of(&stand.shared);
    let mut control = control_of(&stand.shared);
    let mut insert = insert_of(&stand.shared, &stand.failing);
    let round = Round {
        tenant: "a",
        live: &live,
        now: last_second,
        max_new: ROOM,
        reserve: GRANT,
    };
    let file = stand.dir.path().join("ch.yaml");
    let retro_used = hunt_of(&retro, &file);
    let sender = send_of(&scripted);
    let report = hunt_tenant(&mut run, &mut insert, &mut control, &round, &retro_used, &sender).await?;
    assert_eq!(report.recorded.returned, GRANT - 1);
    let held = stand.shared.borrow();
    assert_eq!(held.budget.get(&("a".to_owned(), day_of(NOW))).copied(), Some(1));
    assert_eq!(held.budget.len(), 1);
    assert_eq!(held.rows.values().filter(|(_, done)| *done).count(), 1);
    Ok(())
}


#[test]
fn every_retro_failure_has_a_fixed_category() -> TestResult {
    let errors = [
        (RetroError::Timeout, "timeout"),
        (RetroError::TooManyRowsOrGroups, "too_many_rows_or_groups"),
        (RetroError::TooManyRows(1), "too_many_rows_or_groups"),
        (RetroError::TooManyBytes(1), "too_many_rows_or_groups"),
        (RetroError::ForeignDictionary, "foreign_dictionary"),
        (RetroError::DictionaryOutdatedOrBadQuery, "dictionary_outdated_or_bad_query"),
        (RetroError::MalformedReply, "malformed_reply"),
        (RetroError::Malformed, "malformed_reply"),
        (RetroError::Body(std::io::ErrorKind::BrokenPipe), "malformed_reply"),
        (RetroError::ReaderProfileChanged(1), "reader_profile_changed"),
        (RetroError::Refused(InsertClass::Rejected), "refused"),
        (RetroError::UrlTooLong, "url_too_long"),
        (RetroError::Window, "window"),
        (
            RetroError::Setup(LoadError::Statement(FeedStoreError::Identifier("x".to_owned()))),
            "setup",
        ),
        (RetroError::Statement(FeedStoreError::Identifier("x".to_owned())), "setup"),
        (RetroError::Settings("max_matches"), "setup"),
        (RetroError::NoValues, "setup"),
        (RetroError::TooManyValues(1), "setup"),
        (RetroError::ValueHex(1), "setup"),
    ];
    for (error, category) in errors {
        assert_eq!(retro_category(&error), category);
    }
    Ok(())
}


#[test]
fn the_helpers_group_choose_and_prepare() -> TestResult {
    const { assert!(MAX_INTEL_ALERTS_PER_ROUND <= MAX_INTEL_HUNT_ALERTS_PER_DAY) };
    let clock = wall_elapsed();
    assert!(clock() < Duration::from_secs(MAX_INTEL_HUNT_ALERTS_PER_DAY as u64));
    let (pending, refused) = prepare(&[
        ("ipv4".to_owned(), "1.1.1.1".to_owned()),
        ("ipv4".to_owned(), "a'b".to_owned()),
        ("cidr".to_owned(), "10.0.0.0/8".to_owned()),
    ]);
    assert_eq!(refused, [("ipv4".to_owned(), "a'b".to_owned())]);
    assert_eq!(
        pending.iter().map(|value| value.canonical.as_str()).collect::<Vec<_>>(),
        ["1.1.1.1", "10.0.0.0/8"]
    );
    let twins = [
        Pending {
            value: ("ipv4".to_owned(), "1.1.1.1".to_owned()),
            canonical: "1.1.1.1".to_owned(),
        },
        Pending {
            value: ("ipv6".to_owned(), "1.1.1.1".to_owned()),
            canonical: "1.1.1.1".to_owned(),
        },
    ];
    assert_eq!(owners_of(&twins).get("1.1.1.1"), Some(&vec![0, 1]));
    let ids = [
        BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        BTreeSet::from(["c".to_owned()]),
        BTreeSet::new(),
    ];
    assert_eq!(choose(&ids, TWO, 0), (vec![true, false, true], TWO));
    assert_eq!(choose(&ids, THREE, 1), (vec![true, false, true], THREE));
    assert_eq!(choose(&ids, 0, 0), (vec![false, false, true], 0));
    assert!(RECORD_SQL.contains("WHERE h.tenant = $1 AND h.hunted_at IS NULL AND h.ioc_type = ANY($2::text[]) AND h.value = ANY($3::text[])"));
    assert!(RECORD_SQL.contains(
        "AND EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS l(ioc_type, value) WHERE l.ioc_type = h.ioc_type AND l.value = h.value)"
    ));
    assert!(
        !RECORD_SQL.contains(" JOIN ") && !RECORD_SQL.contains("UPDATE hunt_intel_hunted h SET hunted_at = $4::bigint, outcome = 'complete' FROM")
    );
    assert_eq!(
        BUDGET_RETURN_SQL,
        "UPDATE hunt_intel_alert_budget SET used = GREATEST(used - $3::bigint, 0) WHERE tenant = $1 AND day = $2"
    );
    Ok(())
}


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
async fn the_loud_lines_name_the_tenant_and_the_category_and_never_a_value() -> TestResult {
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
    let retro = settings("a")?;
    let live = set_of(&["1.1.1.1", "2.2.2.2"]);
    let stand = setup()?;
    let body = format!(
        "{}{}{}",
        row("1.1.1.1", "1.1.1.1", "w"),
        row("2.2.2.2", "2.2.2.2", "w1"),
        row("2.2.2.2", "2.2.2.2", "w2")
    );
    go(&stand, "a", &live, 1, &retro, batch(&body)).await.0?;
    let other = setup()?;
    go(&other, "a", &live, GRANT, &retro, VecDeque::from(vec![Err(RetroError::Timeout)]))
        .await
        .0?;
    let failing = setup()?;
    failing.failing.set(true);
    go(&failing, "a", &live, GRANT, &retro, batch(&row("1.1.1.1", "1.1.1.1", "w")))
        .await
        .0
        .err()
        .ok_or("accepted")?;
    let broken = setup()?;
    let reader_b = settings("b")?;
    go(&broken, "a", &live, GRANT, &reader_b, VecDeque::new())
        .await
        .0
        .err()
        .ok_or("accepted")?;
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("intel hunt a: intel_alert_budget left 1 value(s) pending"), "{text}");
    assert!(text.contains("intel hunt a: stopped at timeout"), "{text}");
    assert!(
        text.contains("intel hunt a: record failed at Alerts, 200 reserved alert(s) left unreturned"),
        "{text}"
    );
    assert!(
        text.contains("intel hunt a: not run: the reader's tenant is not the round's tenant"),
        "{text}"
    );
    assert!(!text.contains("1.1.1.1") && !text.contains("2.2.2.2"), "{text}");
    Ok(())
}
