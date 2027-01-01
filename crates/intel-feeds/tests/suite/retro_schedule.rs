use crate::retro_ignore::logged_during;
use crate::types::TestResult;
use alerts::error::StoreError;
use core_pg::error::PgError;
use intel_feeds::config::{ClickhouseConfig, FeedsFile, RetroSection};
use intel_feeds::limits::MAX_CAUSE_LINKS;
use intel_feeds::retro::{retro_run, Gap, RetroError, RetroReply, RetroRun, RetroSummary};
use intel_feeds::retro_alerts::AlertsError;
use intel_feeds::retro_schedule::{
    cause_text, due_in, pass, round, run_schedule, window_of, Hooks, RoundFailure, RoundOutcome, ScheduleState, WAIT_SLICE_SECONDS,
};
use std::cell::{Cell, RefCell};
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;
use time::macros::datetime;
use time::OffsetDateTime;
use ureq::http::StatusCode;


const DICTIONARY_PORT: u16 = 9440;


const TIMEOUT_MS: u64 = 5_000;


const MATCHES: usize = 3;


const EXEC_SECONDS: u32 = 30;


const READ_ROWS: u64 = 1_000_000;


const GROUP_ROWS: u64 = 10_000;


const FAR_FUTURE: OffsetDateTime = datetime!(9999-12-31 23:59:59 UTC);


const HOUR: i64 = 3_600;


const TEN: i64 = 10;


const PAIR: usize = 2;


const PAIR_RUNS: u32 = 2;


const PASS_CAP: u64 = 300;


const T0: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const INTERVAL: u64 = 600;


const WINDOW: u64 = 900;


const MARGIN: u64 = 300;


fn section() -> RetroSection {
    RetroSection {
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
        max_matches: MATCHES,
        max_execution_seconds: EXEC_SECONDS,
        max_rows_to_read: READ_ROWS,
        max_rows_to_group_by: GROUP_ROWS,
        interval_seconds: INTERVAL,
        window_seconds: WINDOW,
        margin_seconds: MARGIN,
        pg_settings: "pg.yaml".into(),
        ignore_networks: Vec::new(),
    }
}


fn run_of(start: OffsetDateTime, end: OffsetDateTime, gap: Option<Gap>) -> RetroRun {
    RetroRun {
        groups: Vec::new(),
        summary: RetroSummary {
            tenant: "tenant-a".to_owned(),
            window_start: start,
            window_end: end,
            groups: 0,
            more_than: None,
            truncated: false,
            not_an_ip: 0,
            gap,
            cut: Vec::new(),
            indicators_matched: Some(0),
            indicators_shown: 0,
            ignored: Some(0),
        },
    }
}


fn after(seconds: i64) -> OffsetDateTime {
    T0 + time::Duration::seconds(seconds)
}


#[test]
fn the_window_ends_now_and_covers_the_interval_plus_the_margin() -> TestResult {
    let (start, end) = window_of(&section(), T0).ok_or("window")?;
    assert_eq!((start, end), (after(-(WINDOW as i64)), T0));
    let mut huge = section();
    huge.window_seconds = u64::MAX;
    assert_eq!(window_of(&huge, T0), None);
    huge.window_seconds = i64::MAX as u64;
    assert_eq!(window_of(&huge, T0), None);
    Ok(())
}


#[test]
fn a_round_is_due_when_the_interval_since_the_last_start_has_passed() -> TestResult {
    let mut state = ScheduleState::default();
    assert_eq!(due_in(&section(), &state, T0), None);
    state.last_started = Some(T0);
    assert_eq!(due_in(&section(), &state, after(1)), Some(Duration::from_secs(INTERVAL - 1)));
    assert_eq!(due_in(&section(), &state, after(INTERVAL as i64)), None);
    assert_eq!(due_in(&section(), &state, after(INTERVAL as i64 + 1)), None);
    let mut unbounded = section();
    unbounded.interval_seconds = u64::MAX;
    assert_eq!(due_in(&unbounded, &state, T0), None);
    state.last_started = Some(FAR_FUTURE);
    assert_eq!(due_in(&section(), &state, T0), None);
    Ok(())
}


#[test]
fn a_good_round_moves_the_cursor_and_a_failed_one_does_not() -> TestResult {
    let calls = RefCell::new(Vec::new());
    let ok = |_settings: &_, _: &_, start, end, previous: Option<OffsetDateTime>| {
        calls.borrow_mut().push((start, end, previous));
        Ok(run_of(start, end, None))
    };
    let (first, outcome) = round(&section(), ScheduleState::default(), T0, &ok, &|_, _| Ok(0));
    assert_eq!(first.previous_end, Some(T0));
    assert_eq!(first.last_started, Some(T0));
    assert!(matches!(outcome, RoundOutcome::Done { report, .. } if report.inserted == 0));
    let (_second, _) = round(&section(), first.clone(), after(INTERVAL as i64), &ok, &|_, _| Ok(0));
    assert_eq!(calls.borrow().get(1).map(|call| call.2), Some(Some(T0)));
    let failing = |_: &_, _: &_, _, _, _| Err(RetroError::Timeout);
    let (kept, failed) = round(&section(), first.clone(), after(INTERVAL as i64), &failing, &|_, _| Ok(0));
    assert_eq!(kept.previous_end, Some(T0));
    assert_eq!(kept.last_started, Some(after(INTERVAL as i64)));
    assert!(matches!(failed, RoundOutcome::Failed(RoundFailure::Run(RetroError::Timeout))));
    let (stuck, store_failed) = round(&section(), ScheduleState::default(), T0, &ok, &|_, _| {
        Err(alerts::error::StoreError::Busy)
    });
    assert_eq!(stuck.previous_end, None);
    assert!(matches!(store_failed, RoundOutcome::Failed(RoundFailure::Store(AlertsError::Insert(_)))));
    let mut huge = section();
    huge.window_seconds = u64::MAX;
    let (_, window) = round(&huge, ScheduleState::default(), T0, &ok, &|_, _| Ok(0));
    assert!(matches!(window, RoundOutcome::Failed(RoundFailure::Window)));
    Ok(())
}


#[test]
fn a_gap_is_logged_and_the_summary_keeps_it() -> TestResult {
    let gap = Gap {
        from: after(-HOUR),
        to: after(-(WINDOW as i64)),
    };
    let found = |_: &_, _: &_, start, end, _| Ok(run_of(start, end, Some(gap)));
    let (_, outcome) = round(&section(), ScheduleState::default(), T0, &found, &|_, _| Ok(0));
    assert!(matches!(outcome, RoundOutcome::Done { summary, .. } if summary.gap == Some(gap)));
    Ok(())
}


fn hooks_run<'a>(
    config: &'a (dyn Fn() -> Option<Arc<FeedsFile>> + 'a),
    clock: &'a (dyn Fn() -> OffsetDateTime + 'a),
    wait: &'a (dyn Fn(Duration) + 'a),
    stop: &'a (dyn Fn() -> bool + 'a),
    run: &'a intel_feeds::types::RunRetroFn<'a>,
    insert: &'a intel_feeds::types::AlertInsertFn<'a>,
) -> Hooks<'a> {
    hooks_saving(config, clock, wait, stop, run, insert, &|_, _| Ok(()))
}


fn hooks_saving<'a>(
    config: &'a (dyn Fn() -> Option<Arc<FeedsFile>> + 'a),
    clock: &'a (dyn Fn() -> OffsetDateTime + 'a),
    wait: &'a (dyn Fn(Duration) + 'a),
    stop: &'a (dyn Fn() -> bool + 'a),
    run: &'a intel_feeds::types::RunRetroFn<'a>,
    insert: &'a intel_feeds::types::AlertInsertFn<'a>,
    save: &'a intel_feeds::types::SaveEndFn<'a>,
) -> Hooks<'a> {
    Hooks {
        snapshot: config,
        clock,
        wait,
        stop,
        run,
        insert,
        save,
    }
}


#[test]
fn passes_wait_when_idle_or_not_due_and_run_when_due() -> TestResult {
    let with_section = Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    });
    let without = Arc::new(FeedsFile::default());
    let current: RefCell<Option<Arc<FeedsFile>>> = RefCell::new(None);
    let now = Cell::new(T0);
    let waited = RefCell::new(Vec::new());
    let runs = Cell::<u32>::default();
    let snapshot = || current.borrow().clone();
    let clock = || now.get();
    let wait = |span: Duration| waited.borrow_mut().push(span);
    let stop = || false;
    let run = |_: &_, _: &_, start, end, _| {
        runs.set(runs.get() + 1);
        Ok(run_of(start, end, None))
    };
    let insert = |_: &_, _: &_| Ok(0);
    let hooks = hooks_run(&snapshot, &clock, &wait, &stop, &run, &insert);
    let (state, outcome) = pass(&hooks, ScheduleState::default());
    assert!(outcome.is_none());
    *current.borrow_mut() = Some(without);
    pass(&hooks, state.clone());
    assert_eq!(waited.borrow().as_slice(), [Duration::from_secs(WAIT_SLICE_SECONDS); PAIR]);
    *current.borrow_mut() = Some(Arc::clone(&with_section));
    let (started, done) = pass(&hooks, state);
    assert!(matches!(done, Some(RoundOutcome::Done { .. })));
    now.set(after(TEN));
    let (same, idle) = pass(&hooks, started.clone());
    assert!(idle.is_none() && same == started);
    assert_eq!(waited.borrow().last(), Some(&Duration::from_secs(WAIT_SLICE_SECONDS)));
    now.set(after(INTERVAL as i64 - 1));
    pass(&hooks, started.clone());
    assert_eq!(waited.borrow().last(), Some(&Duration::from_secs(1)));
    now.set(after(INTERVAL as i64));
    let (later, again) = pass(&hooks, started);
    assert!(again.is_some());
    assert_eq!(later.previous_end, Some(after(INTERVAL as i64)));
    assert_eq!(runs.get(), PAIR_RUNS);
    Ok(())
}


#[test]
fn the_schedule_stops_on_the_stop_test_or_after_its_pass_cap_and_picks_up_a_reload() -> TestResult {
    let current: RefCell<Option<Arc<FeedsFile>>> = RefCell::new(Some(Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    })));
    let now = Cell::new(T0);
    let runs = Cell::<u32>::default();
    let passes = Cell::<u32>::default();
    let seen = RefCell::new(Vec::new());
    let snapshot = || current.borrow().clone();
    let clock = || now.get();
    let wait = |span: Duration| now.set(now.get() + time::Duration::try_from(span).unwrap_or(time::Duration::ZERO));
    let never = || false;
    let run = |_: &_, _: &_, start, end, _| {
        runs.set(runs.get() + 1);
        if runs.get() == PAIR_RUNS {
            let mut faster = section();
            faster.interval_seconds = MARGIN;
            *current.borrow_mut() = Some(Arc::new(FeedsFile {
                retro: Some(faster),
                ..FeedsFile::default()
            }));
        }
        Ok(run_of(start, end, None))
    };
    let insert = |_: &_, _: &_| Ok(0);
    let hooks = hooks_run(&snapshot, &clock, &wait, &never, &run, &insert);
    let end_state = run_schedule(&hooks, ScheduleState::default(), PASS_CAP, &mut |outcome| {
        seen.borrow_mut().push(matches!(outcome, RoundOutcome::Done { .. }))
    });
    assert!(runs.get() > PAIR_RUNS);
    assert!(seen.borrow().iter().all(|done| *done));
    assert!(end_state.previous_end.is_some());
    let counting_stop = || {
        passes.set(passes.get() + 1);
        passes.get() > 1
    };
    let stopping = hooks_run(&snapshot, &clock, &wait, &counting_stop, &run, &insert);
    let before = runs.get();
    run_schedule(&stopping, ScheduleState::default(), PASS_CAP, &mut |_| ());
    assert_eq!(runs.get(), before + 1);
    assert_eq!(passes.get(), PAIR_RUNS);
    Ok(())
}


#[test]
fn a_good_round_saves_its_end_a_failed_round_saves_nothing_and_a_failed_save_does_not_stop_the_schedule() -> TestResult {
    let current: RefCell<Option<Arc<FeedsFile>>> = RefCell::new(Some(Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    })));
    let saved = RefCell::new(Vec::new());
    let broken = Cell::new(false);
    let failing = Cell::new(false);
    let snapshot = || current.borrow().clone();
    let clock = || T0;
    let wait = |_: Duration| ();
    let never = || false;
    let run = |_: &_, _: &_, start, end, _| {
        if failing.get() {
            Err(RetroError::Timeout)
        } else {
            Ok(run_of(start, end, None))
        }
    };
    let insert = |_: &_, _: &_| Ok(0);
    let save = |tenant: &str, end| {
        saved.borrow_mut().push((tenant.to_owned(), end));
        if broken.get() {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        } else {
            Ok(())
        }
    };
    let hooks = hooks_saving(&snapshot, &clock, &wait, &never, &run, &insert, &save);
    let (state, done) = pass(&hooks, ScheduleState::default());
    assert!(matches!(done, Some(RoundOutcome::Done { .. })));
    assert_eq!(saved.borrow().as_slice(), [("tenant-a".to_owned(), T0)]);
    failing.set(true);
    pass(&hooks, ScheduleState::default());
    assert_eq!(saved.borrow().len(), 1);
    failing.set(false);
    broken.set(true);
    let (after_broken, again) = pass(&hooks, ScheduleState::default());
    assert!(matches!(again, Some(RoundOutcome::Done { .. })));
    assert_eq!(after_broken.previous_end, state.previous_end);
    assert_eq!(saved.borrow().len(), PAIR);
    Ok(())
}


#[test]
fn the_first_round_after_a_restart_gets_the_saved_end_as_its_previous_end() -> TestResult {
    let current: RefCell<Option<Arc<FeedsFile>>> = RefCell::new(Some(Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    })));
    let seen = RefCell::new(Vec::new());
    let passes = Cell::<u32>::default();
    let snapshot = || current.borrow().clone();
    let clock = || T0;
    let wait = |_: Duration| ();
    let stop = || {
        passes.set(passes.get() + 1);
        passes.get() > 1
    };
    let run = |_: &_, _: &_, start, end, previous| {
        seen.borrow_mut().push(previous);
        Ok(run_of(start, end, None))
    };
    let insert = |_: &_, _: &_| Ok(0);
    let hooks = hooks_run(&snapshot, &clock, &wait, &stop, &run, &insert);
    let initial = ScheduleState {
        previous_end: Some(after(-HOUR)),
        ..ScheduleState::default()
    };
    run_schedule(&hooks, initial, PASS_CAP, &mut |_| ());
    assert_eq!(seen.borrow().as_slice(), [Some(after(-HOUR))]);
    Ok(())
}


#[test]
fn a_reload_that_changes_the_tenant_drops_the_previous_end_and_saves_under_the_new_tenant() -> TestResult {
    let other = {
        let mut changed = section();
        changed.reader.tenant = "tenant-b".to_owned();
        Arc::new(FeedsFile {
            retro: Some(changed),
            ..FeedsFile::default()
        })
    };
    let current: RefCell<Option<Arc<FeedsFile>>> = RefCell::new(Some(Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    })));
    let seen = RefCell::new(Vec::new());
    let saved = RefCell::new(Vec::new());
    let now = Cell::new(T0);
    let snapshot = || current.borrow().clone();
    let clock = || now.get();
    let wait = |_: Duration| ();
    let never = || false;
    let run = |_: &_, _: &_, start, end, previous| {
        seen.borrow_mut().push(previous);
        Ok(run_of(start, end, None))
    };
    let insert = |_: &_, _: &_| Ok(0);
    let save = |tenant: &str, end| {
        saved.borrow_mut().push((tenant.to_owned(), end));
        Ok(())
    };
    let hooks = hooks_saving(&snapshot, &clock, &wait, &never, &run, &insert, &save);
    let initial = ScheduleState {
        tenant: Some("tenant-a".to_owned()),
        previous_end: Some(after(-HOUR)),
        ..ScheduleState::default()
    };
    let (first, _) = pass(&hooks, initial);
    *current.borrow_mut() = Some(other);
    now.set(after(INTERVAL as i64));
    let (second, _) = pass(&hooks, first);
    now.set(after(INTERVAL as i64 + INTERVAL as i64));
    pass(&hooks, second);
    assert_eq!(seen.borrow().as_slice(), [Some(after(-HOUR)), None, Some(after(INTERVAL as i64))]);
    let tenants: Vec<String> = saved.borrow().iter().map(|(tenant, _)| tenant.clone()).collect();
    assert_eq!(tenants, ["tenant-a", "tenant-b", "tenant-b"]);
    Ok(())
}


const RETRY: i64 = 300;


const LASTS: i64 = 40;


const MINUTE: u64 = 60;


const DAY: i64 = 86_400;


const SLICES: i64 = 10;


const JUMP_WAIT: usize = 2;


const HOURLY: u64 = 3_600;


const LONG_CODE: usize = 300;


const FITTING_CODE: usize = 105;


const CODE_UNKNOWN: u32 = 1_002;


#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    Good,
    RunFails,
    StoreFails,
}


/// What a scripted schedule did: the start of each round and the previous end it received, in seconds from `T0`, and its log.
struct Played {
    starts: Vec<i64>,
    previous: Vec<Option<i64>>,
    logged: String,
}


fn offset_of(at: OffsetDateTime) -> i64 {
    (at - T0).whole_seconds()
}


/// Plays the script (how each round ends, how many seconds the clock moves in it) until one more good round has started; `jump` moves the clock in one wait of the pause before the last scripted round.
fn play(interval: u64, script: &[(Ends, i64)], jump: Option<i64>) -> Result<Played, Box<dyn std::error::Error>> {
    let config = Arc::new(FeedsFile {
        retro: Some(RetroSection {
            interval_seconds: interval,
            ..section()
        }),
        ..FeedsFile::default()
    });
    let now = Cell::new(T0);
    let waits = Cell::new(0);
    let calls = RefCell::new(Vec::new());
    let ending = Cell::new(Ends::Good);
    let hooks = Hooks {
        snapshot: &|| Some(Arc::clone(&config)),
        clock: &|| now.get(),
        wait: &|span| {
            let last_pause = calls.borrow().len() + 1 == script.len();
            waits.set(waits.get() + usize::from(last_pause));
            let moved = jump.filter(|_| last_pause && waits.get() == JUMP_WAIT).unwrap_or(0);
            now.set(now.get() + span + time::Duration::seconds(moved));
        },
        stop: &|| calls.borrow().len() > script.len(),
        run: &|_, _, start, end, previous: Option<OffsetDateTime>| {
            let (ends, moves) = script.get(calls.borrow().len()).copied().unwrap_or((Ends::Good, 0));
            calls.borrow_mut().push((offset_of(end), previous.map(offset_of)));
            ending.set(ends);
            now.set(now.get() + time::Duration::seconds(moves));
            if ends == Ends::RunFails {
                Err(RetroError::Timeout)
            } else {
                Ok(run_of(start, end, None))
            }
        },
        insert: &|_, _| {
            if ending.get() == Ends::StoreFails {
                Err(StoreError::Busy)
            } else {
                Ok(0)
            }
        },
        save: &|_, _| Ok(()),
    };
    let logged = logged_during(&|| {
        run_schedule(&hooks, ScheduleState::default(), PASS_CAP * SLICES as u64, &mut |_| ());
    })?;
    let (starts, previous) = calls.into_inner().into_iter().unzip();
    Ok(Played { starts, previous, logged })
}


#[test]
fn a_failed_round_is_retried_five_minutes_after_it_ended() -> TestResult {
    let run_failed = play(HOURLY, &[(Ends::RunFails, LASTS)], None)?;
    assert_eq!(run_failed.starts, [0, LASTS + RETRY]);
    let store_failed = play(HOURLY, &[(Ends::Good, 0), (Ends::StoreFails, LASTS), (Ends::RunFails, 0)], None)?;
    assert_eq!(store_failed.starts, [0, HOUR, HOUR + LASTS + RETRY, HOUR + LASTS + RETRY + RETRY]);
    assert_eq!(store_failed.previous, [None, Some(0), Some(0), Some(0)]);
    assert!(!store_failed.logged.contains("clock_set_back"));
    Ok(())
}


#[test]
fn a_short_interval_is_never_lengthened_by_the_retry() -> TestResult {
    let played = play(MINUTE, &[(Ends::RunFails, LASTS)], None)?;
    assert_eq!(played.starts, [0, LASTS + MINUTE as i64]);
    Ok(())
}


#[test]
fn a_good_round_clears_the_failure() -> TestResult {
    let played = play(HOURLY, &[(Ends::RunFails, 0), (Ends::Good, LASTS)], None)?;
    assert_eq!(played.starts, [0, RETRY, RETRY + HOUR]);
    Ok(())
}


#[test]
fn a_clock_set_back_makes_the_round_due_once() -> TestResult {
    let back = SLICES - DAY;
    let after_good = play(HOURLY, &[(Ends::Good, 0), (Ends::Good, 0)], Some(-DAY))?;
    assert_eq!(after_good.starts, [0, back, back + HOUR]);
    assert_eq!(after_good.previous, [None, Some(0), Some(back)]);
    assert_eq!(after_good.logged.matches("clock_set_back").count(), 1);
    let after_failure = play(HOURLY, &[(Ends::RunFails, 0), (Ends::Good, 0)], Some(-DAY))?;
    assert_eq!(after_failure.starts, [0, back, back + HOUR]);
    assert_eq!(after_failure.previous, [None, None, Some(back)]);
    assert_eq!(after_failure.logged.matches("clock_set_back").count(), 1);
    let good_then_failure = play(HOURLY, &[(Ends::Good, 0), (Ends::RunFails, 0), (Ends::Good, 0)], Some(-DAY))?;
    assert_eq!(good_then_failure.starts, [0, HOUR, HOUR + back, HOUR + back + HOUR]);
    assert_eq!(good_then_failure.previous, [None, Some(0), Some(0), Some(HOUR + back)]);
    assert_eq!(good_then_failure.logged.matches("clock_set_back").count(), 1);
    let failing_again = play(HOURLY, &[(Ends::RunFails, 0), (Ends::RunFails, 0)], Some(-DAY))?;
    assert_eq!(failing_again.starts, [0, back, back + RETRY]);
    assert_eq!(failing_again.logged.matches("clock_set_back").count(), 1);
    Ok(())
}


#[test]
fn a_clock_set_back_during_a_round_is_seen_from_the_time_the_round_kept() -> TestResult {
    let good = play(HOURLY, &[(Ends::Good, -DAY), (Ends::Good, 0)], None)?;
    assert_eq!(good.starts, [0, -DAY, HOUR - DAY]);
    assert_eq!(good.logged.matches("clock_set_back").count(), 1);
    let failed = play(HOURLY, &[(Ends::RunFails, -DAY)], None)?;
    assert_eq!(failed.starts, [0, RETRY - DAY]);
    assert_eq!(failed.logged.matches("clock_set_back").count(), 0);
    Ok(())
}


fn cause_logged(run: &intel_feeds::types::RunRetroFn, insert: &intel_feeds::types::AlertInsertFn) -> Result<String, Box<dyn std::error::Error>> {
    let config = Arc::new(FeedsFile {
        retro: Some(section()),
        ..FeedsFile::default()
    });
    let snapshot = || Some(Arc::clone(&config));
    let hooks = hooks_run(&snapshot, &|| T0, &|_| (), &|| false, run, insert);
    logged_during(&|| {
        run_schedule(&hooks, ScheduleState::default(), 1, &mut |_| ());
    })
}


fn server_error(code: String) -> StoreError {
    StoreError::Pg(PgError::Server { code, class: "other" })
}


#[test]
fn the_cause_of_a_failed_round_is_logged_bounded_and_escaped() -> TestResult {
    let answered = |code: Option<u32>| {
        cause_logged(
            &|settings, ignored, start, end, previous| {
                retro_run(settings, ignored, start, end, previous, &|| Duration::ZERO, &|_| {
                    Ok(RetroReply {
                        status: StatusCode::INTERNAL_SERVER_ERROR,
                        code,
                        body: Box::new(Cursor::new(b"secret-marker".to_vec())),
                    })
                })
            },
            &|_, _| Ok(0),
        )
    };
    let refused = answered(Some(CODE_UNKNOWN))?;
    let line = refused.lines().last().ok_or("no line")?;
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.ends_with("retro round failed cause=\"the retro run failed: the read was refused: Unavailable\""),
        "{line}"
    );
    assert!(!refused.contains("secret-marker"));
    let good = |_: &_, _: &_, start, end, _| Ok(run_of(start, end, None));
    let stored = cause_logged(&good, &|_, _| Err(server_error("23505".to_owned())))?;
    assert!(
        stored.contains("cause=\"the alerts could not be stored: the alert insert failed: database: server error 23505: other\""),
        "{stored}"
    );
    let hostile = cause_logged(&good, &|_, _| Err(server_error(format!("\u{1b}[31m{}", "x".repeat(LONG_CODE)))))?;
    assert!(!hostile.contains('\u{1b}'));
    assert!(hostile.contains("u{1b}[31mxxx") && hostile.contains("omitted]"), "{hostile}");
    assert!(!hostile.contains(&"x".repeat(LONG_CODE)));
    Ok(())
}


#[test]
fn a_cause_cut_from_one_link_is_read_in_the_next() -> TestResult {
    let long = server_error("7".repeat(FITTING_CODE));
    let text = cause_text(&long);
    assert!(text.contains("omitted]: server error 777"), "{text}");
    assert!(text.ends_with("7: other"), "{text}");
    Ok(())
}


#[derive(Debug, thiserror::Error)]
#[error("{text}")]
struct Link {
    text: String,
    source: Option<Box<Link>>,
}


fn chain_of(texts: &[&str]) -> Result<Link, Box<dyn std::error::Error>> {
    let head = texts.iter().rev().fold(None, |source, text| {
        Some(Box::new(Link {
            text: (*text).to_owned(),
            source,
        }))
    });
    Ok(*head.ok_or("no link")?)
}


#[test]
fn the_cause_chain_is_cut_at_eight_links() -> TestResult {
    let texts = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"];
    assert_eq!(MAX_CAUSE_LINKS, "abcdefgh".len());
    assert_eq!(cause_text(&chain_of(&texts)?), "a: b: c: d: e: f: g: h");
    Ok(())
}


#[test]
fn a_link_is_compared_with_the_last_printed_one() -> TestResult {
    assert_eq!(cause_text(&chain_of(&["x: y", "y", "x", "z"])?), "x: y: z");
    assert_eq!(cause_text(&chain_of(&["x", "z", "x"])?), "x: z: x");
    Ok(())
}
