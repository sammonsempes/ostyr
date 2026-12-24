use crate::types::TestResult;
use alerts::model::Alert;
use intel_feeds::config::{ClickhouseConfig, FeedsFile, RetroSection};
use intel_feeds::limits::{MAX_RETRO_IGNORED_NETWORKS, MAX_RETRO_MATCHES};
use intel_feeds::retro::{
    mapped_networks, retro_run, retro_run_for, IndicatorCut, NetworksRefusal, RetroError, RetroReply, RetroRequest, RetroRun, RetroSettings,
    BUILTIN_NETWORKS,
};
use intel_feeds::retro_alerts::{RETRO_RULE_ID, TRUNCATED_RULE_ID};
use intel_feeds::retro_schedule::{run_schedule, Hooks, RoundOutcome, ScheduleState};
use serde_json::{json, Value};
use siem_ingest::error::InsertClass;
use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Read, Write};
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use time::macros::{date, datetime};
use time::{Date, OffsetDateTime};
use tracing::Dispatch;
use ureq::http::StatusCode;


const START: OffsetDateTime = datetime!(2026-11-03 00:00:00 UTC);


const END: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const START_EPOCH: u32 = 1_793_664_000;


const DAY: Date = date!(2026 - 11 - 03);


const NEXT_DAY: Date = date!(2026 - 11 - 04);


const DICTIONARY_PORT: u16 = 9440;


const TIMEOUT_MS: u64 = 5_000;


const EXEC_SECONDS: u32 = 30;


const READ_ROWS: u64 = 1_000_000;


const GROUP_ROWS: u64 = 10_000;


const INTERVAL: u64 = 3_600;


const WINDOW: u64 = 86_400;


const MARGIN: u64 = 300;


const KEPT_PER_DAY: u32 = 20;


const NOT_AN_IP: u64 = 5;


const IGNORED_EVENTS: u64 = 4_321;


const MATCHED: u32 = 17;


const REQUESTS: usize = 5;


const PAIR: usize = 2;


const PASSES: u64 = 2;


const CODE_TIMEOUT: u32 = 159;


const CLEAN_NAMES: &str = "readonly\nmax_result_rows\ntimeout_overflow_mode\ntimeout_overflow_mode_leaf\nread_overflow_mode\n\
    read_overflow_mode_leaf\ngroup_by_overflow_mode\nresult_overflow_mode\nsort_overflow_mode\nset_overflow_mode\ndistinct_overflow_mode\n\
    join_overflow_mode\ntransfer_overflow_mode\nlimit\noffset\nadditional_result_filter\nfilter\nadditional_table_filters\ndate_time_output_format\n";


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// A match reply that notes when it has been read to its end.
struct Noted {
    body: Cursor<Vec<u8>>,
    events: Rc<RefCell<Vec<&'static str>>>,
}


impl Read for Noted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.body.read(buffer)?;
        if count == 0 {
            self.events.borrow_mut().push("match read");
        }
        Ok(count)
    }
}


fn settings() -> RetroSettings {
    RetroSettings {
        reader: ClickhouseConfig {
            url: "http://127.0.0.1:8123".to_owned(),
            user: "retro_reader".to_owned(),
            password_file: "/nonexistent/password".into(),
            ca_file: None,
            database: "ostyr".to_owned(),
            table: "iocs".to_owned(),
            dictionary: "ioc_trie".to_owned(),
            dictionary_user: "ostyr_dict".to_owned(),
            dictionary_port: DICTIONARY_PORT,
            timeout_ms: TIMEOUT_MS,
            tenant: "tenant-a".to_owned(),
        },
        events_database: "ostyr".to_owned(),
        events_table: "events".to_owned(),
        max_matches: MAX_RETRO_MATCHES,
        max_execution_seconds: EXEC_SECONDS,
        max_rows_to_read: READ_ROWS,
        max_rows_to_group_by: GROUP_ROWS,
    }
}


fn section(networks: &[&str]) -> RetroSection {
    let base = settings();
    RetroSection {
        reader: base.reader,
        events_database: base.events_database,
        events_table: base.events_table,
        max_matches: base.max_matches,
        max_execution_seconds: base.max_execution_seconds,
        max_rows_to_read: base.max_rows_to_read,
        max_rows_to_group_by: base.max_rows_to_group_by,
        interval_seconds: INTERVAL,
        window_seconds: WINDOW,
        margin_seconds: MARGIN,
        pg_settings: "pg.yaml".into(),
        ignore_networks: strings(networks),
    }
}


fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}


fn row(indicator: &str, host: &str, day: Date, day_groups: u32) -> Value {
    json!({
        "indicator": indicator,
        "feed": "feed-one",
        "tlp": "red",
        "matched_ip": "::ffff:203.0.113.9",
        "direction": "source",
        "host": host,
        "host_was_cut": 0,
        "entity_source": host,
        "entity_mixed": 0,
        "event_day": day.to_string(),
        "foreign": 0,
        "matches": 1,
        "first_time": START_EPOCH,
        "last_time": START_EPOCH,
        "day_groups": day_groups,
        "indicators_matched": MATCHED,
    })
}


fn lines(rows: &[Value]) -> String {
    rows.iter().map(|value| format!("{value}\n")).collect()
}


fn ok(body: &str) -> RetroReply {
    RetroReply {
        status: StatusCode::OK,
        code: None,
        body: Box::new(Cursor::new(body.as_bytes().to_vec())),
    }
}


fn is_match(request: &RetroRequest) -> bool {
    request.statement.contains("GROUP BY `indicator`") && request.params.iter().any(|(name, _)| *name == "limit")
}


fn networks_in(text: &str) -> usize {
    text.matches("isIPAddressInRange(`key`, ").count()
}


fn bound_of(request: &RetroRequest) -> Option<&str> {
    request
        .params
        .iter()
        .find(|(name, _)| *name == "ignored")
        .map(|(_, value)| value.as_str())
}


/// Answers by what the request says: its statement, its window and the networks it carries; an incomplete request is refused.
fn answer(request: &RetroRequest, matches: &str, ignored: Result<RetroReply, RetroError>) -> Result<RetroReply, RetroError> {
    let statement = request.statement.as_str();
    let windowed = ["tenant", "start", "end"]
        .iter()
        .all(|name| request.params.iter().any(|(found, _)| found == name));
    let bound = bound_of(request).map_or(0, |value| value.matches("'::ffff:").count());
    let complete = networks_in(statement) == BUILTIN_NETWORKS.len() + bound;
    if statement.contains("`system`.`settings`") {
        Ok(ok(CLEAN_NAMES))
    } else if statement.contains("`iocs_v2`") {
        Ok(ok("0\n"))
    } else if statement.contains("countIf(") && windowed {
        Ok(ok(&format!("{NOT_AN_IP}\n")))
    } else if is_match(request) && windowed && complete {
        Ok(ok(matches))
    } else if statement.starts_with("SELECT count() FROM (SELECT 'source'") && windowed && complete {
        ignored
    } else {
        Err(RetroError::Refused(InsertClass::Rejected))
    }
}


fn counted() -> Result<RetroReply, RetroError> {
    Ok(ok(&format!("{IGNORED_EVENTS}\n")))
}


fn run_with(networks: &[String], matches: &str) -> (Result<RetroRun, RetroError>, Vec<RetroRequest>) {
    let seen = RefCell::new(Vec::new());
    let result = retro_run(&settings(), networks, START, END, None, &|| Duration::ZERO, &|request| {
        seen.borrow_mut().push(request.clone());
        answer(request, matches, counted())
    });
    (result, seen.into_inner())
}


#[test]
fn every_operator_network_is_bound_once_and_indexed_from_one() -> TestResult {
    let networks: Vec<String> = (0..MAX_RETRO_IGNORED_NETWORKS).map(|index| format!("203.0.{index}.0/24")).collect();
    let mapped: Vec<String> = (0..MAX_RETRO_IGNORED_NETWORKS)
        .map(|index| format!("'::ffff:203.0.{index}.0/120'"))
        .collect();
    let (result, seen) = run_with(&networks, "");
    assert_eq!(result?.summary.ignored, Some(IGNORED_EVENTS));
    let carrying: Vec<&RetroRequest> = seen.iter().filter(|request| bound_of(request).is_some()).collect();
    assert_eq!(carrying.len(), PAIR);
    carrying.iter().for_each(|request| {
        assert_eq!(bound_of(request), Some(format!("[{}]", mapped.join(",")).as_str()));
        (1..=MAX_RETRO_IGNORED_NETWORKS).for_each(|index| {
            assert_eq!(
                request.statement.matches(&format!("{{ignored:Array(String)}}[{index}])")).count(),
                1,
                "{index}"
            );
        });
        assert_eq!(request.statement.matches("{ignored:Array(String)}").count(), MAX_RETRO_IGNORED_NETWORKS);
        assert!(!request.statement.contains("203.0."));
        assert!(!request.statement.contains("arrayExists"));
    });
    Ok(())
}


#[test]
fn no_operator_network_sends_no_ignored_parameter() -> TestResult {
    let (result, seen) = run_with(&[], "");
    assert_eq!(result?.summary.ignored, Some(IGNORED_EVENTS));
    assert_eq!(seen.len(), REQUESTS);
    assert!(seen
        .iter()
        .all(|request| bound_of(request).is_none() && !request.statement.contains("{ignored")));
    Ok(())
}


#[test]
fn an_ipv6_network_is_kept_and_an_ipv4_one_is_mapped() -> TestResult {
    let (_, seen) = run_with(&strings(&["2001:db8:1::/48", "203.0.113.7/32", "203.0.0.0/16"]), "");
    let carried = seen.iter().find(|request| is_match(request)).and_then(bound_of);
    assert_eq!(carried, Some("['2001:db8:1::/48','::ffff:203.0.113.7/128','::ffff:203.0.0.0/112']"));
    Ok(())
}


#[test]
fn a_bad_ignored_network_is_refused_before_any_request() -> TestResult {
    let bad = [
        "",
        "10.0.0.5",
        "0.0.0.0/0",
        "::ffff:10.0.0.0/112",
        "82.0.0.0/8",
        "82.64.0.0/15",
        "2a01:e0a::/31",
        "64:ff9b::808:0/111",
        "10.1.2.3/16",
        "2001:DB8::/32",
        "82.64.0.0/16'",
        "82.64.0.0/\u{ff11}6",
    ];
    bad.iter().for_each(|entry| {
        let (result, seen) = run_with(&strings(&["203.0.113.0/24", entry]), "");
        assert!(matches!(result, Err(RetroError::Settings("ignore_networks"))), "{entry:?}");
        assert!(seen.is_empty());
    });
    let many = vec!["203.0.113.0/24".to_owned(); MAX_RETRO_IGNORED_NETWORKS + 1];
    let (result, seen) = run_with(&many, "");
    assert!(matches!(result, Err(RetroError::Settings("ignore_networks"))));
    assert!(seen.is_empty());
    let refused = mapped_networks(&strings(&["203.0.113.0/24", "82.0.0.0/8"]));
    assert_eq!(refused, Err(NetworksRefusal::Entry(1)));
    assert!(NetworksRefusal::Entry(1)
        .to_string()
        .starts_with("ignore_networks[1] is not a canonical network"));
    assert_eq!(mapped_networks(&many), Err(NetworksRefusal::TooMany));
    Ok(())
}


fn cuts_after(rows: &[Value]) -> Result<Vec<IndicatorCut>, RetroError> {
    run_with(&[], &lines(rows)).0.map(|run| run.summary.cut)
}


#[test]
fn an_indicator_over_the_day_bound_is_a_cut_named_once() -> TestResult {
    let hosts: Vec<String> = (0..KEPT_PER_DAY).map(|index| format!("host-{index}")).collect();
    let over = |day: Date| hosts.iter().map(move |host| row("8.8.8.8", host, day, KEPT_PER_DAY + 1));
    let one = cuts_after(&over(DAY).collect::<Vec<Value>>())?;
    let named = |event_day: Date| IndicatorCut {
        indicator: "8.8.8.8".to_owned(),
        event_day,
        groups: KEPT_PER_DAY + 1,
    };
    assert_eq!(one, [named(DAY)]);
    assert_eq!(
        cuts_after(&over(DAY).chain(over(NEXT_DAY)).collect::<Vec<Value>>())?,
        [named(DAY), named(NEXT_DAY)]
    );
    let exact: Vec<Value> = hosts.iter().map(|host| row("8.8.8.8", host, DAY, KEPT_PER_DAY)).collect();
    assert!(cuts_after(&exact)?.is_empty());
    Ok(())
}


#[test]
fn the_indicators_matched_and_shown_reach_the_summary() -> TestResult {
    let rows = [
        row("192.0.2.66", "a", DAY, PAIR as u32),
        row("192.0.2.66", "b", DAY, PAIR as u32),
        row("8.8.8.8", "a", DAY, 1),
    ];
    let run = run_with(&[], &lines(&rows)).0?;
    assert_eq!((run.summary.indicators_matched, run.summary.indicators_shown), (Some(MATCHED), PAIR));
    let empty = run_with(&[], "").0?;
    assert_eq!((empty.summary.indicators_matched, empty.summary.indicators_shown), (Some(0), 0));
    Ok(())
}


#[test]
fn an_indicator_of_the_row_cut_by_max_matches_is_not_counted_as_shown() -> TestResult {
    let body = lines(&[
        row("192.0.2.66", "a", DAY, PAIR as u32),
        row("192.0.2.66", "b", DAY, PAIR as u32),
        row("8.8.8.8", "a", DAY, 1),
    ]);
    let capped = RetroSettings {
        max_matches: PAIR,
        ..settings()
    };
    let run = retro_run(&capped, &[], START, END, None, &|| Duration::ZERO, &|request| {
        answer(request, &body, counted())
    })?;
    assert_eq!((run.summary.groups, run.summary.truncated, run.summary.indicators_shown), (PAIR, true, 1));
    Ok(())
}


fn without(fields: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
    let mut bare = row("192.0.2.66", "a", DAY, 1);
    let object = bare.as_object_mut().ok_or("no object")?;
    fields.iter().for_each(|field| {
        object.remove(*field);
    });
    Ok(bare)
}


#[test]
fn a_scheduled_row_without_its_counts_is_malformed() -> TestResult {
    ["day_groups", "indicators_matched"].iter().try_for_each(|field| -> TestResult {
        let rows = lines(&[row("8.8.8.8", "a", DAY, 1), without(&[field])?]);
        assert!(matches!(run_with(&[], &rows).0, Err(RetroError::MalformedReply)), "{field}");
        Ok(())
    })
}


#[test]
fn a_hunt_row_without_day_groups_is_accepted() -> TestResult {
    let body = lines(&[without(&["day_groups", "indicators_matched"])?]);
    let run = retro_run_for(&settings(), &strings(&["31"]), START, END, None, &|| Duration::ZERO, &|request| {
        if is_match(request) {
            Ok(ok(&body))
        } else {
            answer(request, "", counted())
        }
    })?;
    assert_eq!(
        (run.groups.len(), run.summary.indicators_matched, run.summary.ignored),
        (1, None, Some(0))
    );
    Ok(())
}


#[test]
fn the_ignored_count_is_asked_for_last_once_the_match_reply_is_read() -> TestResult {
    let events = Rc::new(RefCell::new(Vec::new()));
    let body = lines(&[row("192.0.2.66", "a", DAY, 1)]);
    let run = retro_run(&settings(), &[], START, END, None, &|| Duration::ZERO, &|request| {
        if is_match(request) {
            events.borrow_mut().push("match sent");
            Ok(RetroReply {
                body: Box::new(Noted {
                    body: Cursor::new(body.clone().into_bytes()),
                    events: Rc::clone(&events),
                }),
                ..ok("")
            })
        } else {
            if request.statement.starts_with("SELECT count() FROM (SELECT 'source'") {
                events.borrow_mut().push("ignored sent");
            }
            answer(request, "", counted())
        }
    })?;
    assert_eq!(run.summary.ignored, Some(IGNORED_EVENTS));
    assert_eq!(events.borrow().first(), Some(&"match sent"));
    assert_eq!(events.borrow().last(), Some(&"ignored sent"));
    assert!(events.borrow().contains(&"match read"));
    Ok(())
}


/// The text logged by `action`, captured under the permanent anchor.
pub fn logged_during(action: &dyn Fn()) -> Result<String, Box<dyn std::error::Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    tracing::subscriber::with_default(subscriber, action);
    let bytes = capture.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


/// What one scheduled round stored, saved and logged, the retro run being the real one over the `send` double.
struct Observed {
    stored: Vec<Alert>,
    saved: Vec<OffsetDateTime>,
    outcomes: usize,
    logged: String,
}


fn observe(
    networks: &[&str],
    elapsed: &dyn Fn() -> Duration,
    matches: &str,
    ignored: &dyn Fn() -> Result<RetroReply, RetroError>,
) -> Result<Observed, Box<dyn std::error::Error>> {
    let config = Arc::new(FeedsFile {
        retro: Some(section(networks)),
        ..FeedsFile::default()
    });
    let stored = RefCell::new(Vec::new());
    let saved = RefCell::new(Vec::new());
    let outcomes = Cell::new(0);
    let hooks = Hooks {
        snapshot: &|| Some(Arc::clone(&config)),
        clock: &|| END,
        wait: &|_| (),
        stop: &|| false,
        run: &|settings, list, start, end, previous| {
            retro_run(settings, list, start, end, previous, elapsed, &|request| {
                answer(request, matches, ignored())
            })
        },
        insert: &|_, batch| {
            stored.borrow_mut().extend(batch.to_vec());
            Ok(batch.len())
        },
        save: &|_, end| {
            saved.borrow_mut().push(end);
            Ok(())
        },
    };
    let logged = logged_during(&|| {
        run_schedule(&hooks, ScheduleState::default(), 1, &mut |outcome| {
            outcomes.set(outcomes.get() + usize::from(matches!(outcome, RoundOutcome::Done { .. })));
        });
    })?;
    Ok(Observed {
        stored: stored.into_inner(),
        saved: saved.into_inner(),
        outcomes: outcomes.get(),
        logged,
    })
}


fn line_with<'a>(logged: &'a str, text: &str) -> Result<&'a str, Box<dyn std::error::Error>> {
    Ok(logged.lines().find(|line| line.contains(text)).ok_or("no such line")?)
}


#[test]
fn the_round_line_carries_the_figures_and_no_indicator() -> TestResult {
    let rows: Vec<Value> = (0..KEPT_PER_DAY)
        .map(|index| row("192.0.2.66", &format!("h{index}"), DAY, KEPT_PER_DAY + 1))
        .collect();
    let seen = observe(&["203.0.113.0/24", "198.51.100.0/24"], &|| Duration::ZERO, &lines(&rows), &counted)?;
    let round = line_with(&seen.logged, "retro round done")?;
    [
        "groups=20",
        "cut_indicators=1",
        "indicators_matched=17",
        "ignored=4321",
        "ignored_unknown=false",
        "ignored_networks=2",
    ]
    .iter()
    .for_each(|field| assert!(round.contains(field), "{field} in {round}"));
    assert!(
        round.ends_with("retro round done ignored=4321 ignored_unknown=false ignored_networks=2"),
        "{round}"
    );
    let matched = line_with(&seen.logged, "retro match done")?;
    ["returned=20", "not_an_ip=5", "cut_indicators=1", "ignored=4321"]
        .iter()
        .for_each(|field| assert!(matched.contains(field), "{field} in {matched}"));
    assert!(!seen.logged.contains("192.0.2.66"));
    assert_eq!(seen.stored.iter().filter(|alert| alert.rule_id == TRUNCATED_RULE_ID).count(), 1);
    Ok(())
}


struct Failure<'a> {
    elapsed: &'a dyn Fn() -> Duration,
    ignored: &'a dyn Fn() -> Result<RetroReply, RetroError>,
    named: &'a str,
}


fn failure<'a>(elapsed: &'a dyn Fn() -> Duration, ignored: &'a dyn Fn() -> Result<RetroReply, RetroError>, named: &'a str) -> Failure<'a> {
    Failure { elapsed, ignored, named }
}


#[test]
fn a_failed_ignored_count_keeps_the_alerts_and_the_cursor_and_is_named() -> TestResult {
    let calls = Cell::new(0);
    let spent = || {
        calls.set(calls.get() + 1);
        if calls.get() < REQUESTS {
            Duration::ZERO
        } else {
            Duration::from_millis(TIMEOUT_MS)
        }
    };
    let free = || Duration::ZERO;
    let refused = || {
        Ok(RetroReply {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: Some(CODE_TIMEOUT),
            body: Box::new(Cursor::new(b"secret-marker".to_vec())),
        })
    };
    let bad = || Ok(ok("many\n"));
    let broken = || Err(RetroError::Refused(InsertClass::Unavailable));
    let cases = [
        failure(&free, &refused, "error=timeout"),
        failure(&spent, &counted, "error=timeout"),
        failure(&free, &bad, "error=a count reply is not a number"),
        failure(&free, &broken, "error=the read was refused: Unavailable"),
    ];
    cases.iter().try_for_each(|Failure { elapsed, ignored, named }| -> TestResult {
        let seen = observe(&[], *elapsed, &lines(&[row("192.0.2.66", "a", DAY, 1)]), *ignored)?;
        assert_eq!(seen.outcomes, 1);
        assert_eq!(
            seen.stored.iter().map(|alert| alert.rule_id.as_str()).collect::<Vec<&str>>(),
            [RETRO_RULE_ID]
        );
        assert_eq!(seen.saved, [END]);
        let warned = line_with(&seen.logged, "ignored events not counted")?;
        assert!(warned.contains("WARN") && warned.contains(named), "{warned}");
        let round = line_with(&seen.logged, "retro round done")?;
        assert!(round.contains("ignored_unknown=true") && !round.contains("ignored="), "{round}");
        assert!(!seen.logged.contains("secret-marker"));
        Ok(())
    })
}


#[test]
fn the_round_passes_the_ignore_list_of_the_snapshot_and_a_reload_changes_it() -> TestResult {
    let snapshot_of = |networks: &[&str]| {
        Arc::new(FeedsFile {
            retro: Some(section(networks)),
            ..FeedsFile::default()
        })
    };
    let current = RefCell::new(snapshot_of(&["203.0.113.0/24"]));
    let now = Cell::new(END);
    let received = RefCell::new(Vec::new());
    let hooks = Hooks {
        snapshot: &|| Some(Arc::clone(&current.borrow())),
        clock: &|| now.get(),
        wait: &|_| (),
        stop: &|| false,
        run: &|settings, list, start, end, previous| {
            received.borrow_mut().push(list.to_vec());
            *current.borrow_mut() = snapshot_of(&["198.51.100.0/24"]);
            now.set(now.get() + Duration::from_secs(INTERVAL));
            retro_run(settings, list, start, end, previous, &|| Duration::ZERO, &|request| {
                answer(request, "", counted())
            })
        },
        insert: &|_, _| Ok(0),
        save: &|_, _| Ok(()),
    };
    let networks = RefCell::new(Vec::new());
    run_schedule(&hooks, ScheduleState::default(), PASSES, &mut |outcome| {
        networks.borrow_mut().push(matches!(outcome, RoundOutcome::Done { .. }));
    });
    assert_eq!(networks.into_inner(), [true, true]);
    assert_eq!(received.into_inner(), [strings(&["203.0.113.0/24"]), strings(&["198.51.100.0/24"])]);
    Ok(())
}
