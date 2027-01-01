use crate::common::types::TestResult;
use crate::sets::{ask, live_of, minutes, names_of, param, pass, round_of, sample, stored, text_of, Bench, Capture, Row, ANCHOR, NOW};
use core_pg::scope::tenant_scope;
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{parse_sets, NonFiniteBucket, NonFiniteKind, SeriesData, MAX_FETCH_BYTES, MAX_FETCH_POINTS};
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::round::{RoundOutcome, RoundStates, MAX_ROUND_FIRINGS};
use metric_alerts::rules::parse_rules;
use metric_alerts::sets::{data_sql, list_sql, minutes_of, MAX_SETS_PER_HOST, MAX_SETS_PER_RULE};
use metric_alerts::share::{shares_of, Figures};
use metric_alerts::state::AlertState;
use metric_alerts::types::TenantStates;
use serde_json::Value;
use siem_schema::metrics::{MetricsRetention, MetricsTable};
use std::collections::BTreeMap;
use std::error::Error;
use std::sync::LazyLock;
use tracing::Dispatch;


const NOW_MINUTE: u64 = 1_699_999_980;


const MINUTE: u64 = 60;


const HOLD: u64 = 600;


const FIVE_MINUTES: u64 = 300;


const LOW: f64 = 0.05;


const ROOM: f64 = 0.08;


const TERABYTE: f64 = 1e12;


const HALF_GIGABYTE: f64 = 5e8;


const FOUR_PERCENT: f64 = 0.04;


const NINE_PERCENT: f64 = 0.09;


const LOW_PERCENT: f64 = 4.9;


const UNDER_CLEAR_PERCENT: f64 = 7.9;


const OVER_CLEAR_PERCENT: f64 = 8.1;


const NOTHING: f64 = 0.0;


const ONE: f64 = 1.0;


const LONGEST_NAME: usize = 256;


const HUNDRED: f64 = 100.0;


const FOUR: f64 = 4.0;


const FIFTY: f64 = 50.0;


const HUGE: f64 = 1e300;


const TINY: f64 = 1e-300;


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const TEN: u64 = 10;


const TWELVE: usize = 12;


const HALF_THE_MOUNTS: usize = 32;


const MANY_MOUNTS: usize = 64;


const MOST_FIRINGS: usize = 2_005;


const ENCODED_LABEL: usize = 768;


const LONGEST_TIMESTAMP: usize = 10;


const LONGEST_FLOAT: usize = 24;


/// The reply of ClickHouse 26.8 to the data query of a rule with `share_of`, saved on the lab.
const REAL_SHARE_ROWS: &str = include_str!("../fixtures/clickhouse_share_rows.tsv");


const REAL_NOW: u64 = 1_798_367_310;


fn below(threshold: f64, clear: f64) -> Condition {
    Condition::Threshold {
        direction: Direction::Below,
        threshold,
        clear: Some(clear),
    }
}


fn low(hold_for: u64) -> Rule {
    Rule {
        id: "low".to_owned(),
        metric: "disk.free".to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(vec!["host.id".to_owned(), "mountpoint".to_owned()]),
        except: BTreeMap::new(),
        share_of: Some("disk.size".to_owned()),
        condition: below(LOW, ROOM),
        hold_for,
        close_after: FIVE_MINUTES,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


fn row(metric: &str, (host, mount): (&str, &str), ts: u64, value: f64) -> Row {
    Row {
        metric: metric.to_owned(),
        ..sample(host, mount, ts, value)
    }
}


fn free(place: (&str, &str), ts: u64, value: f64) -> Row {
    row("disk.free", place, ts, value)
}


fn size(place: (&str, &str), ts: u64, value: f64) -> Row {
    row("disk.size", place, ts, value)
}


fn disk(place: (&str, &str), ts: u64, left: f64, whole: f64) -> [Row; TWO] {
    [free(place, ts, left), size(place, ts, whole)]
}


fn titles(bench: &Bench) -> Result<Vec<String>, Box<dyn Error>> {
    let mut found: Vec<String> = stored(bench)?
        .iter()
        .map(|doc| text_of(doc, "rule_title").replace("Metric alert low ", ""))
        .collect();
    found.sort();
    Ok(found)
}


/// The summary of the only alert of the bench.
fn summary(bench: &Bench) -> Result<Value, Box<dyn Error>> {
    let docs = stored(bench)?;
    assert_eq!(docs.len(), 1, "{docs:?}");
    summary_of(docs.first().ok_or("no alert")?)
}


fn summary_of(doc: &Value) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(&text_of(doc, "summary"))?)
}


fn number(summary: &Value, name: &str) -> Option<f64> {
    summary.get(name).and_then(Value::as_f64)
}


fn states_of(states: &RoundStates) -> Vec<AlertState> {
    states.states.values().copied().collect()
}


fn not_watched(outcome: &RoundOutcome) -> Vec<String> {
    let told = outcome.firings.iter().filter(|firing| firing.labels.contains_key("not_watched"));
    told.map(|firing| firing.labels.get("host.id").cloned().unwrap_or_else(String::new))
        .collect()
}


#[tokio::test]
async fn four_percent_left_is_told_on_a_large_and_on_a_small_disk_and_nine_is_not() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![low(FIVE_MINUTES)]);
    let feed = |now: u64| {
        let disks = [
            ("/big", FOUR_PERCENT, TERABYTE),
            ("/boot", FOUR_PERCENT, HALF_GIGABYTE),
            ("/data", NINE_PERCENT, TERABYTE),
            ("/small", NINE_PERCENT, HALF_GIGABYTE),
        ];
        disks
            .iter()
            .flat_map(|(mount, share, whole)| disk(("pc01", mount), now, share * whole, *whole))
            .collect()
    };
    minutes(&bench, &live, &mut TenantStates::new(), (0, TEN), &feed).await;
    assert_eq!(titles(&bench)?, vec!["host.id=pc01 mountpoint=/big", "host.id=pc01 mountpoint=/boot"]);
    Ok(())
}


#[tokio::test]
async fn an_alert_stays_until_the_share_passes_the_clear_level() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![low(0)]);
    let mut states = TenantStates::new();
    let mut seen = Vec::new();
    for (minute, percent) in [(0, LOW_PERCENT), (1, UNDER_CLEAR_PERCENT), (TWO as u64, OVER_CLEAR_PERCENT)] {
        let feed = |now: u64| disk(("pc01", "/"), now, percent * TERABYTE / HUNDRED, TERABYTE).to_vec();
        minutes(&bench, &live, &mut states, (minute, minute), &feed).await;
        seen.extend(states_of(states.get("a").ok_or("no states")?));
    }
    let firing = AlertState::Firing { since: NOW_MINUTE };
    let over = AlertState::Resolved {
        at: NOW + TWO as u64 * MINUTE,
    };
    assert_eq!(seen, vec![firing, firing, over]);
    assert_eq!(stored(&bench)?.len(), 1);
    Ok(())
}


#[test]
fn a_minute_without_a_total_takes_the_one_before_it_and_never_a_later_one() -> TestResult {
    let bench = Bench::default();
    let at = |back: u64| NOW - back * MINUTE;
    let place = ("pc01", "/");
    bench.rows.borrow_mut().extend([
        free(place, at(FIVE as u64), FOUR),
        free(place, at(FOUR as u64), FIFTY),
        size(place, at(FOUR as u64), HUNDRED),
        free(place, at(THREE as u64), FOUR),
        free(place, at(TWO as u64), FOUR),
        size(place, at(1), FIFTY),
        free(place, at(1), FIVE as f64),
        free(place, at(0), FOUR),
    ]);
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![low(FIVE_MINUTES)], NOW, &mut states)?;
    let since = NOW_MINUTE - THREE as u64 * MINUTE;
    assert_eq!(
        states_of(&states),
        vec![AlertState::Inactive],
        "10 % of its own total, then 8 % of the same one"
    );
    assert_eq!((outcome.counts.capacity_missing, not_watched(&outcome).len()), (1, 0));
    bench.rows.borrow_mut().retain(|row| row.ts != at(1));
    let mut fresh = RoundStates::default();
    let again = round_of(&bench, vec![low(FIVE_MINUTES)], NOW, &mut fresh)?;
    assert_eq!(again.counts.capacity_missing, 1);
    assert_eq!(states_of(&fresh), vec![AlertState::Pending { since }]);
    Ok(())
}


fn series(points: &[(u64, f64)]) -> SeriesData {
    points.to_vec().into()
}


#[test]
fn a_bad_total_hides_the_ones_before_it_and_a_good_one_ends_that() -> TestResult {
    let values = series(&[(1, FOUR), (TWO as u64, FOUR), (THREE as u64, FOUR), (FIVE as u64, FOUR)]);
    let mut totals = series(&[(FIVE as u64, FIFTY), (1, HUNDRED)]);
    totals.non_finite.push(NonFiniteBucket {
        ts: TWO as u64,
        kind: NonFiniteKind::Undefined,
    });
    let shared = shares_of(&values, &totals);
    assert_eq!(shared.points, vec![(1, FOUR / HUNDRED), (FIVE as u64, FOUR / FIFTY)]);
    assert!(shared.missing && !shared.unwatched);
    let whole = shares_of(&series(&[(1, FOUR)]), &series(&[(1, HUNDRED)]));
    assert!(!whole.missing && !whole.unwatched);
    let empty = shares_of(&series(&[]), &series(&[]));
    assert_eq!((empty.newest, empty.missing, empty.unwatched), (None, false, false));
    Ok(())
}


/// A set with a bad total keeps each state it can have, though it is past its `for`, and is counted once.
#[test]
fn a_total_that_is_no_size_gives_no_verdict_and_keeps_the_state() -> TestResult {
    let since = NOW - HOLD;
    let kept = [
        AlertState::Inactive,
        AlertState::Pending { since },
        AlertState::Firing { since },
        AlertState::Resolved { at: since },
        AlertState::Closed,
    ];
    for total in [NOTHING, -ONE, f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        for (state, left) in kept.iter().flat_map(|state| [(state, FOUR), (state, FIFTY), (state, -FOUR)]) {
            let bench = Bench::default();
            let mut states = RoundStates::default();
            bench.rows.borrow_mut().extend(disk(("pc01", "/"), NOW, FIFTY, HUNDRED));
            round_of(&bench, vec![low(FIVE_MINUTES)], NOW, &mut states)?;
            states.states.values_mut().for_each(|old| *old = *state);
            let bad = (0..THREE as u64).flat_map(|back| disk(("pc01", "/"), NOW - back * MINUTE, left, total));
            let rows: Vec<Row> = bad.collect();
            *bench.rows.borrow_mut() = rows;
            let outcome = round_of(&bench, vec![low(FIVE_MINUTES)], NOW, &mut states)?;
            assert_eq!(states_of(&states), vec![*state], "total {total}, {left} left");
            assert_eq!((outcome.counts.capacity_missing, outcome.counts.sets_without_total), (1, 1));
            assert_eq!(not_watched(&outcome), vec!["pc01"]);
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_set_heard_without_its_total_waits_and_a_silent_one_is_dropped() -> TestResult {
    let place = ("pc01", "/");
    let both = |now: u64| disk(place, now, FOUR, HUNDRED).to_vec();
    let bare = |now: u64| vec![free(place, now, FOUR)];
    for (heard, wanted) in [(true, AlertState::Pending { since: NOW_MINUTE }), (false, AlertState::Inactive)] {
        let bench = Bench::default();
        let live = live_of(&["a"], vec![low(FIVE_MINUTES)]);
        let mut states = TenantStates::new();
        minutes(&bench, &live, &mut states, (0, TWO as u64), &both).await;
        bench.rows.borrow_mut().retain(|row| row.metric == "disk.free");
        let feed: &dyn Fn(u64) -> Vec<Row> = if heard { &bare } else { &|_now| Vec::new() };
        minutes(&bench, &live, &mut states, (THREE as u64, TEN), feed).await;
        assert_eq!(states_of(states.get("a").ok_or("no states")?), vec![wanted], "heard: {heard}");
        minutes(&bench, &live, &mut states, (TEN + 1, TEN + 1), &both).await;
        let levels = titles(&bench)?.iter().filter(|title| title.contains("mountpoint")).count();
        assert_eq!(levels, usize::from(heard));
    }
    Ok(())
}


#[tokio::test]
async fn a_disk_whose_total_never_comes_names_its_machine_once_a_day() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![low(0)]);
    let feed = |now: u64| {
        let mut rows = disk(("srv", "/"), now, FIFTY, HUNDRED).to_vec();
        rows.extend([free(("pc01", "/"), now, FOUR), free(("pc01", "/home"), now, FOUR)]);
        rows
    };
    let mut states = TenantStates::new();
    minutes(&bench, &live, &mut states, (0, FIVE as u64), &feed).await;
    pass(&bench, &live, NOW + TEN * MINUTE, &mut TenantStates::new()).await;
    assert_eq!(titles(&bench)?, vec!["host.id=pc01 not_watched=some"]);
    let doc = stored(&bench)?.first().cloned().ok_or("no alert")?;
    assert_eq!(
        (text_of(&doc, "host_name"), text_of(&doc, "severity")),
        ("pc01".to_owned(), "high".to_owned())
    );
    let words = summary(&bench)?.get("causes").map(ToString::to_string);
    assert_eq!(words.as_deref(), Some("[\"no_total\"]"));
    Ok(())
}


#[test]
fn the_total_of_one_mount_is_never_used_for_another() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().extend(disk(("pc01", "/"), NOW, FIFTY, HUNDRED));
    bench
        .rows
        .borrow_mut()
        .extend([free(("pc01", "/home"), NOW, FOUR), free(("pc02", "/"), NOW, FOUR)]);
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![low(0)], NOW, &mut states)?;
    assert_eq!(states_of(&states), vec![AlertState::Inactive; THREE]);
    assert_eq!(not_watched(&outcome), vec!["pc01", "pc02"]);
    assert_eq!((outcome.counts.capacity_missing, outcome.counts.sets_without_total), (TWO, TWO));
    Ok(())
}


#[test]
fn two_hundred_sets_have_every_minute_of_both_metrics() -> TestResult {
    let bench = Bench::default();
    let places: Vec<(String, String)> = (0..MAX_SETS_PER_RULE)
        .map(|index| (format!("h{}", index / MAX_SETS_PER_HOST), format!("m{:02}", index % MAX_SETS_PER_HOST)))
        .collect();
    let feed = (0..TWELVE as u64).flat_map(|back| places.iter().map(move |place| (back, place)));
    let rows: Vec<Row> = feed
        .flat_map(|(back, (host, mount))| disk((host, mount), NOW - back * MINUTE, FOUR, HUNDRED))
        .collect();
    bench.rows.borrow_mut().extend(rows);
    let rule = low(HOLD);
    let (scope, settings) = (tenant_scope("a")?, MetricsRetention::default());
    let data = ask(&bench, &data_sql(&rule, names_of(&rule)?, &scope, NOW, &settings)?)?;
    assert_eq!(data.len(), MAX_SETS_PER_RULE * TWO);
    assert!(data.values().all(|series| series.points.len() == TWELVE));
    let outcome = round_of(&bench, vec![rule], NOW, &mut RoundStates::default())?;
    assert_eq!(outcome.firings.len(), MAX_SETS_PER_RULE);
    assert_eq!((outcome.counts.sets_not_watched, outcome.counts.capacity_missing), (0, 0));
    Ok(())
}


/// Mounts with a total alone take room under the bound of their machine; they are listed, so the machine is named and no other one loses a set.
#[test]
fn totals_without_a_value_never_push_a_listed_disk_out_in_silence() -> TestResult {
    let bench = Bench::default();
    let lone: Vec<Row> = (0..MANY_MOUNTS)
        .map(|index| size(("a-nas", &format!("m{index:02}")), NOW, HUNDRED))
        .collect();
    bench.rows.borrow_mut().extend(lone);
    bench.rows.borrow_mut().extend(disk(("a-nas", "z"), NOW, FOUR, HUNDRED));
    bench.rows.borrow_mut().extend(disk(("srv", "/"), NOW, FOUR, HUNDRED));
    let outcome = round_of(&bench, vec![low(0)], NOW, &mut RoundStates::default())?;
    let labels: Vec<String> = outcome.firings.iter().map(|firing| format!("{:?}", firing.labels)).collect();
    assert_eq!(
        labels,
        vec![
            r#"{"host.id": "a-nas", "not_watched": "some"}"#,
            r#"{"host.id": "srv", "mountpoint": "/"}"#
        ]
    );
    Ok(())
}


#[test]
fn half_the_mounts_of_a_machine_without_a_total_leave_the_others_judged() -> TestResult {
    let bench = Bench::default();
    let mounts: Vec<String> = (0..MANY_MOUNTS).map(|index| format!("m{index:02}")).collect();
    let rows = mounts.iter().enumerate().flat_map(|(index, mount)| {
        let all = disk(("pc01", mount), NOW, FOUR, HUNDRED);
        all.into_iter().take(1 + index % TWO)
    });
    bench.rows.borrow_mut().extend(rows);
    let outcome = round_of(&bench, vec![low(0)], NOW, &mut RoundStates::default())?;
    assert_eq!(outcome.firings.len(), HALF_THE_MOUNTS / TWO + 1);
    let counts = (outcome.counts.sets_without_total, outcome.counts.sets_not_watched);
    assert_eq!(counts, (HALF_THE_MOUNTS / TWO, 1));
    Ok(())
}


const RULE_HEAD: &str = "rules:\n  - id: r\n    metric: disk.free\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


const EACH: &str = "    for_each: [host.id, mountpoint]\n";


fn parsed(body: &str) -> Result<RuleFile, RuleError> {
    parse_rules(&mut format!("{RULE_HEAD}{body}").as_bytes(), "rules.yaml")
}


fn level(kind: &str, threshold: &str, clear: &str) -> String {
    format!("    condition: {{kind: {kind}, direction: below, threshold: {threshold}, clear: {clear}}}\n")
}


#[test]
fn each_wrong_share_of_is_refused_by_name() -> TestResult {
    let good = level("threshold", "0.05", "0.08");
    let of = "    share_of: disk.size\n";
    let long = "a".repeat(LONGEST_NAME + 1);
    let refused = [
        (format!("{EACH}{of}{}", level("rate", "0.05", "0.08")), "only with a threshold condition"),
        (format!("{of}{good}"), "only with for_each"),
        (format!("{EACH}{of}{}", level("threshold", "5", "6")), "a threshold above 0 and below 1"),
        (format!("{EACH}{of}{}", level("threshold", "1", "1")), "a threshold above 0 and below 1"),
        (
            format!("{EACH}{of}{}", level("threshold", "0", "0.08")),
            "a threshold above 0 and below 1",
        ),
        (format!("{EACH}{of}{}", level("threshold", "0.05", "1")), "a clear above 0 and below 1"),
        (
            format!("{EACH}{of}    condition: {{kind: threshold, direction: above, threshold: 0.9, clear: 0}}\n"),
            "a clear above 0 and below 1",
        ),
        (format!("{EACH}    share_of: disk.free\n{good}"), "the metric of the rule itself"),
        (format!("{EACH}    share_of: {long}\n{good}"), "a metric name of 1 to 256 bytes"),
        (format!("{EACH}    share_of: ''\n{good}"), "a metric name of 1 to 256 bytes"),
        (format!("{EACH}    share_of:\n{good}"), "a metric name of 1 to 256 bytes"),
    ];
    for (body, wanted) in &refused {
        let error = parsed(body).err().ok_or_else(|| format!("accepted: {body}"))?.to_string();
        assert_eq!(error, format!("rules.yaml: rule `r`: invalid `share_of: {wanted}`"));
    }
    let longest = "a".repeat(LONGEST_NAME);
    let accepted = [
        format!("{EACH}{of}{good}"),
        format!("{EACH}    share_of: {longest}\n{good}"),
        format!("{EACH}{of}    condition: {{kind: threshold, direction: above, threshold: 0.9}}\n"),
        format!("{EACH}{good}"),
    ];
    let named = accepted
        .iter()
        .map(|body| Ok(parsed(body)?.rules.iter().filter(|rule| rule.share_of.is_some()).count()))
        .collect::<Result<Vec<usize>, RuleError>>()?;
    assert_eq!(named, vec![1, 1, 1, 0]);
    Ok(())
}


#[tokio::test]
async fn the_summary_holds_the_figures_of_the_first_alert() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![low(MINUTE)]);
    let mut states = TenantStates::new();
    let feed = |now: u64| disk(("pc01", "/"), now, FOUR - ((now - NOW) / MINUTE) as f64, HUNDRED).to_vec();
    minutes(&bench, &live, &mut states, (0, 0), &feed).await;
    assert!(stored(&bench)?.is_empty());
    minutes(&bench, &live, &mut states, (1, THREE as u64), &feed).await;
    let told = summary(&bench)?;
    let left = THREE as f64;
    let figures = ["value", "total", "share"].map(|name| number(&told, name));
    assert_eq!(figures, [Some(left), Some(HUNDRED), Some(left / HUNDRED)]);
    assert_eq!(
        told.get("labels").map(ToString::to_string).as_deref(),
        Some(r#"{"host.id":"pc01","mountpoint":"/"}"#)
    );
    assert!(told.get("causes").is_none());
    let title = stored(&bench)?.first().map(|doc| text_of(doc, "rule_title"));
    assert_eq!(title.as_deref(), Some("Metric alert low host.id=pc01 mountpoint=/"));
    Ok(())
}


#[test]
fn the_value_is_the_worst_of_its_minute_and_the_total_the_largest() -> TestResult {
    let bench = Bench::default();
    let place = ("pc01", "/");
    bench.rows.borrow_mut().extend(disk(place, NOW_MINUTE, FOUR, HUNDRED));
    bench.rows.borrow_mut().extend(disk(place, NOW_MINUTE + TEN, FIFTY, FIFTY));
    let mut states = RoundStates::default();
    round_of(&bench, vec![low(0)], NOW, &mut states)?;
    assert_eq!(states_of(&states), vec![AlertState::Firing { since: NOW_MINUTE }]);
    let full = Rule {
        condition: Condition::Threshold {
            direction: Direction::Above,
            threshold: NINE_PERCENT,
            clear: None,
        },
        ..low(0)
    };
    let outcome = round_of(&bench, vec![full], NOW, &mut RoundStates::default())?;
    let shown = outcome.firings.first().map(|firing| format!("{:?}", firing.detail));
    let wanted = Figures {
        value: FIFTY,
        total: HUNDRED,
        share: FIFTY / HUNDRED,
    };
    assert_eq!(shown, Some(format!("Share({wanted:?})")));
    Ok(())
}


#[tokio::test]
async fn a_share_out_of_0_to_1_is_judged_and_written_as_a_number() -> TestResult {
    for (left, whole, told, share) in [
        (HUGE, TINY, 0, f64::MAX),
        (-HUGE, TINY, 1, f64::MIN),
        (-FOUR, HUNDRED, 1, -FOUR / HUNDRED),
        (HUNDRED, FIFTY, 0, HUNDRED / FIFTY),
        (NOTHING, HUNDRED, 1, NOTHING),
        (TERABYTE, ONE, 0, TERABYTE),
    ] {
        let bench = Bench::default();
        let live = live_of(&["a"], vec![low(0)]);
        let feed = |now: u64| disk(("pc01", "/"), now, left, whole).to_vec();
        minutes(&bench, &live, &mut TenantStates::new(), (0, 1), &feed).await;
        assert_eq!(stored(&bench)?.len(), told, "{left} of {whole}");
        let docs = stored(&bench)?;
        let shares = docs
            .iter()
            .map(|doc| Ok(number(&summary_of(doc)?, "share")))
            .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
        assert_eq!(shares, vec![Some(share); told]);
    }
    Ok(())
}


fn logged(bench: &Bench, rule: Rule) -> Result<String, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    tracing::dispatcher::with_default(&dispatch, || round_of(bench, vec![rule], NOW, &mut RoundStates::default()))?;
    let text = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(text)
}


#[tokio::test]
async fn each_cause_has_its_word_in_the_log_and_in_the_alert() -> TestResult {
    let crowd = |whole: bool| {
        (0..=MAX_SETS_PER_HOST)
            .flat_map(|index| {
                let rows = disk(("pc01", &format!("m{index:02}")), NOW, FIFTY, HUNDRED);
                rows.into_iter().take(1 + usize::from(whole))
            })
            .collect::<Vec<Row>>()
    };
    let (many, none) = ("at_least=1 cause=\"too_many\"", "cause=\"no_total\"");
    let cases = [
        (crowd(true), vec![many], vec![none, "capacity_missing"], r#"["too_many"]"#),
        (
            vec![free(("pc01", "/"), NOW, FIFTY)],
            vec!["without_total=1 cause=\"no_total\"", "capacity_missing=1"],
            vec!["too_many"],
            r#"["no_total"]"#,
        ),
        (
            crowd(false),
            vec![many, "without_total=32 cause=\"no_total\"", "capacity_missing=32"],
            vec![],
            r#"["too_many","no_total"]"#,
        ),
    ];
    for (rows, wanted, absent, words) in cases {
        let bench = Bench::default();
        bench.rows.borrow_mut().extend(rows);
        let text = logged(&bench, low(HOLD))?;
        assert!(wanted.iter().all(|part| text.contains(part)), "{text}");
        assert!(!absent.iter().any(|part| text.contains(part)) && !text.contains("pc01"), "{text}");
        pass(&bench, &live_of(&["a"], vec![low(HOLD)]), NOW, &mut TenantStates::new()).await;
        assert_eq!(summary(&bench)?.get("causes").map(ToString::to_string).as_deref(), Some(words));
    }
    let calm = Bench::default();
    calm.rows.borrow_mut().extend(disk(("pc01", "/"), NOW, FIFTY, HUNDRED));
    assert_eq!(logged(&calm, low(HOLD))?, "");
    Ok(())
}


#[test]
fn the_non_finite_buckets_of_both_metrics_are_counted() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().extend(disk(("pc01", "/"), NOW, f64::NAN, f64::INFINITY));
    bench.rows.borrow_mut().extend(disk(("pc01", "/"), NOW - MINUTE, FIFTY, HUNDRED));
    let outcome = round_of(&bench, vec![low(FIVE_MINUTES)], NOW, &mut RoundStates::default())?;
    assert_eq!((outcome.counts.non_finite_buckets, outcome.counts.capacity_missing), (TWO, 0));
    Ok(())
}


#[tokio::test]
async fn two_tenants_never_share_a_total() -> TestResult {
    let bench = Bench::default();
    let foreign = size(("pc01", "/"), NOW, HUNDRED);
    bench.rows.borrow_mut().extend([
        free(("pc01", "/"), NOW, FOUR),
        Row {
            tenant: "b".to_owned(),
            ..foreign
        },
    ]);
    pass(&bench, &live_of(&["a", "b"], vec![low(0)]), NOW, &mut TenantStates::new()).await;
    assert_eq!(titles(&bench)?, vec!["host.id=pc01 not_watched=some"]);
    Ok(())
}


#[test]
fn the_text_of_both_queries_is_pinned() -> TestResult {
    let rule = low(HOLD);
    let (scope, settings) = (tenant_scope("a")?, MetricsRetention::default());
    let list = list_sql(&rule, names_of(&rule)?, &scope, NOW, &settings)?;
    let both = "WHERE `tenant` = {tenant:String}\n    AND `metric` IN ({metric:String}, {share_of:String})\n    AND ";
    assert!(list.query.sql.contains(both), "{}", list.query.sql);
    assert!(list.query.sql.ends_with("\nLIMIT 33 BY `labels`[{set_name_0:String}]\nLIMIT 207\n"));
    assert_eq!(list.label_columns, TWO);
    let data = data_sql(&rule, names_of(&rule)?, &scope, NOW, &settings)?;
    let expected = "SELECT encodeURLComponent(`labels`[{set_name_0:String}]) AS `set_0`, encodeURLComponent(`labels`[{set_name_1:String}]) AS `set_1`, if(`metric` = {share_of:String}, '1', '0') AS `part`, toUnixTimestamp(toStartOfMinute(`@timestamp`)) AS `ts`, if(`metric` = {share_of:String}, max(`value`), min(`value`)) AS `value`\nFROM `metric_samples`\nWHERE `tenant` = {tenant:String}\n    AND `metric` IN ({metric:String}, {share_of:String})\n    AND `@timestamp` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `@timestamp` <= toDateTime64({to:UInt64}, 3, 'UTC')\n    AND `labels`[{set_name_0:String}] != ''\n    AND `labels`[{set_name_1:String}] != ''\nGROUP BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}], `metric`, `ts`\nORDER BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}], `metric`, `ts`\nLIMIT 768 BY `labels`[{set_name_0:String}]\nLIMIT 4800\n";
    assert_eq!(data.query.sql, expected);
    assert_eq!((data.query.table, data.label_columns), (MetricsTable::Raw, THREE));
    for query in [&list, &data] {
        let named = ["tenant", "metric", "share_of"].map(|name| param(query, name));
        assert_eq!(named, ["a", "disk.free", "disk.size"]);
    }
    Ok(())
}


#[test]
fn a_reply_with_both_metrics_at_the_bounds_fits_the_fetch() -> TestResult {
    let rows = MAX_SETS_PER_RULE * TWO * minutes_of(&low(HOLD)) as usize;
    assert_eq!(rows, MAX_SETS_PER_RULE * TWO * TWELVE);
    assert!(rows <= MAX_FETCH_POINTS);
    let row = TWO * (ENCODED_LABEL + 1) + "1\t".len() + LONGEST_TIMESTAMP + 1 + LONGEST_FLOAT + 1;
    assert!(((rows + 1) * row) as u64 <= MAX_FETCH_BYTES, "{}", (rows + 1) * row);
    Ok(())
}


/// Five rules, 200 machines and one more, every disk full, then no total at all: each machine is told beside its disk.
#[test]
fn a_round_whose_totals_all_went_away_has_the_most_firings() -> TestResult {
    let bench = Bench::default();
    let hosts: Vec<String> = (0..=MAX_SETS_PER_RULE).map(|index| format!("m{index:03}")).collect();
    let rows = |now: u64| -> Vec<Row> { hosts.iter().flat_map(|host| disk((host, "/"), now, FOUR, HUNDRED)).collect() };
    bench.rows.borrow_mut().extend(rows(NOW));
    let rules = || -> Vec<Rule> {
        (0..FIVE)
            .map(|index| Rule {
                id: format!("r{index}"),
                ..low(0)
            })
            .collect()
    };
    let mut states = RoundStates::default();
    round_of(&bench, rules(), NOW, &mut states)?;
    *bench.rows.borrow_mut() = rows(NOW + MINUTE).into_iter().filter(|row| row.metric == "disk.free").collect();
    let outcome = round_of(&bench, rules(), NOW + MINUTE, &mut states)?;
    assert_eq!(outcome.firings.len(), MOST_FIRINGS);
    const { assert!(MOST_FIRINGS + FIVE == MAX_ROUND_FIRINGS) };
    Ok(())
}


/// The rows of a real reply, given to the double, come back the same.
#[test]
fn the_double_answers_as_the_real_store_did() -> TestResult {
    let bench = Bench::default();
    let real = parse_sets(REAL_SHARE_ROWS, THREE)?;
    let lines = REAL_SHARE_ROWS.lines().map(|line| line.split('\t').collect::<Vec<&str>>());
    let rows = lines.filter_map(|cells| match cells.as_slice() {
        [host, _, "0", ts, value] => Some(free((host, "/"), ts.parse().ok()?, value.parse().ok()?)),
        [host, _, "1", ts, value] => Some(size((host, "/"), ts.parse().ok()?, value.parse().ok()?)),
        _ => None,
    });
    bench.rows.borrow_mut().extend(rows);
    let rule = low(HOLD);
    let (scope, settings) = (tenant_scope("a")?, MetricsRetention::default());
    let answered = ask(&bench, &data_sql(&rule, names_of(&rule)?, &scope, REAL_NOW, &settings)?)?;
    assert_eq!(answered, real);
    let judged = |host: &str| {
        let part = |name: &str| real.get(&vec![host.to_owned(), "/".to_owned(), name.to_owned()]).cloned();
        let empty = || SeriesData::from(Vec::new());
        let shared = shares_of(&part("0").unwrap_or_else(empty), &part("1").unwrap_or_else(empty));
        (shared.newest.map(|figures| figures.share), shared.unwatched)
    };
    let hosts = ["a3-huge", "b-inf", "b-nan", "d-low", "e-cross"];
    let wanted = [
        (Some(f64::MAX), false),
        (None, true),
        (None, true),
        (Some(FOUR_PERCENT), false),
        (None, true),
    ];
    assert_eq!(hosts.map(judged), wanted);
    Ok(())
}
