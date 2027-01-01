use crate::commands_site::{capture, logged};
use crate::desktop_claim::start_held;
use crate::shell_open::{path_of, runtime_of, shell_site};
use crate::terminal_caps::terms;
use crate::types::{Asked, Entries, Ledger, LedgerHook, StatementFault, TestError, TestResult};
use alerts::error::StoreError as LeaseError;
use command_issue::limits::ISSUE_LIFETIME_SECONDS;
use core_api::server::new_listener;
use core_audit::model::{ActorKind, NewEntry, Outcome};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use platform::error::PlatformError;
use platform::model::Module;
use platform::terminal_caps::{new_table, reserve, session_sides, stop_table, CapLimits, CapTable, LiveKey, Reservation};
use platform::terminal_sweeps::{
    add_sweep, is_lost, lasting_fault, sweep_loop, sweep_turn, sweep_work, turn_store, wall_seconds, watch_turn, SweepWork, RETENTION_TURNS,
    SWEEP_SECONDS,
};
use platform::types::MountedFn;
use remote_shell::bridge_model::StaleSweep;
use remote_shell::error::StoreError;
use remote_shell::open_store::{open_rows, OPEN_ROWS_SQL};
use remote_shell::recording_files_model::FilesError;
use remote_shell::retention::{DUE_SQL, KEPT_IDS_SQL, MARK_DELETED_SQL};
use remote_shell::retention_model::{RECORDING_RETENTION_DAYS, RETENTION_SWEEP_SECONDS};
use remote_shell::sign::SIGN_LIFETIME_SECONDS;
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::{Row, SharedStore, StoreFuture};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::yield_now;
use tokio::time::{timeout, Instant};


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "umbrella";


const NOW: i64 = 1_900_000_000;


const DAY: i64 = 86_400;


/// Opened, signed to start in a minute and to run an hour: over long before `NOW`.
const LONG_AGO: i64 = NOW - DAY;


const HOUR: i64 = 3_600;


const HALF_AN_HOUR: i64 = 1_800;


const SECOND: usize = 2;


const THIRD: usize = 3;


const FOURTH: usize = 4;


const DUE: usize = 9;


const TWICE: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(300);


/// The guard on a clock that the test moves by itself.
const LONG_GUARD: Duration = Duration::from_secs(3_000);


const YIELDS: u32 = 60_000;


const PAUSE: Duration = Duration::from_millis(1);


const SLACK: Duration = Duration::from_millis(50);


const NULL_COLUMNS: usize = 8;


fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn id_of(number: usize) -> String {
    format!("{number:032x}")
}


/// The register: the ids still open, the ids another process closes first, the closed ones that are due; each statement with its time.
#[derive(Default)]
pub struct Register {
    open: Vec<String>,
    raced: BTreeSet<String>,
    due: Vec<String>,
    asked: Asked,
    fault: Option<StatementFault>,
    hook: Option<(&'static str, LedgerHook)>,
}


/// The word of a statement: any that is not a read of the sweeps is the close of one row.
fn word_of(sql: &str) -> &'static str {
    [
        (OPEN_ROWS_SQL, "open"),
        (DUE_SQL, "due"),
        (KEPT_IDS_SQL, "kept"),
        (MARK_DELETED_SQL, "mark"),
    ]
    .iter()
    .find_map(|(text, word)| (*text == sql).then_some(*word))
    .unwrap_or("close")
}


fn open_cells(id: &str) -> Row {
    let mut row: Row = [id, "alice", "web01", "INC-1"].map(|text| Cell::Text(text.to_owned())).into();
    row.push(Cell::Int(LONG_AGO));
    row.extend(vec![Cell::Null; NULL_COLUMNS]);
    row.extend([Cell::Int(LONG_AGO + SIGN_LIFETIME_SECONDS), Cell::Int(HOUR)]);
    row
}


fn answer(register: &mut Register, word: &str, params: &[Param]) -> Vec<Row> {
    let named = params.iter().find_map(|param| match param {
        Param::Text(text) => Some(text.clone()),
        _other => None,
    });
    let one = |id: String| vec![vec![Cell::Text(id)]];
    match (word, named) {
        ("open", _) => register.open.iter().map(|id| open_cells(id)).collect(),
        ("due", _) => {
            let closed_at = NOW - (RECORDING_RETENTION_DAYS + 1) * DAY;
            let cells = |id: &String| vec![Cell::Text(id.clone()), Cell::Int(closed_at), Cell::Null];
            register.due.iter().map(cells).collect()
        }
        ("close", Some(id)) if register.open.contains(&id) && !register.raced.contains(&id) => {
            register.open.retain(|kept| *kept != id);
            one(id)
        }
        ("mark", Some(id)) => {
            register.due.retain(|kept| *kept != id);
            one(id)
        }
        _nothing => Vec::new(),
    }
}


fn store_of(ledger: &Ledger) -> SharedStore {
    let shared = Arc::clone(ledger);
    Arc::new(move |_scope, statement: Statement| -> StoreFuture {
        let word = word_of(statement.sql);
        let hook = locked(&shared)
            .hook
            .as_ref()
            .and_then(|(wanted, run)| (*wanted == word).then(|| Arc::clone(run)));
        if let Some(run) = hook {
            run();
        }
        let mut register = locked(&shared);
        register.asked.push((word, Instant::now()));
        let refused = register.fault.and_then(|(wanted, error)| (wanted == word).then(error));
        let told = match refused {
            Some(error) => Err(error),
            None => Ok(answer(&mut register, word, &statement.params)),
        };
        Box::pin(async move { told })
    })
}


fn asked(ledger: &Ledger) -> Vec<&'static str> {
    locked(ledger).asked.iter().map(|(word, _at)| *word).collect()
}


/// The work of production over the register double, with a fixed clock, and the site it stands on.
struct Bench {
    _site: crate::commands::Site,
    work: SweepWork,
    ledger: Ledger,
    entries: Entries,
}


async fn bench() -> Result<Bench, TestError> {
    let site = shell_site().await?;
    let path = path_of(&site, 1)?;
    let (ledger, entries) = (Ledger::default(), Entries::default());
    let kept = Arc::clone(&entries);
    let semaphores = vec![(Module::RemoteShell, Arc::clone(&path.permits))];
    let made = sweep_work(&path.runtime, &path.engine, &semaphores, tenant_scope(TENANT)?, site.listener.clone())?;
    let append = Arc::clone(&made.append);
    let work = SweepWork {
        mounted: |_dir| Ok(true),
        store: store_of(&ledger),
        clock: || NOW,
        append: Arc::new(move |app, entry: NewEntry| {
            locked(&kept).push(entry.clone());
            append(app, entry)
        }),
        ..made
    };
    Ok(Bench {
        _site: site,
        work,
        ledger,
        entries,
    })
}


fn live(table: &Arc<CapTable>, tenant: &str, id: &str) -> Result<Arc<Reservation>, TestError> {
    let key = LiveKey {
        tenant: tenant.to_owned(),
        subject: "alice".to_owned(),
        session: id.to_owned(),
    };
    Ok(reserve(table, key, terms(), session_sides().1)?)
}


/// One turn on a blocking thread, as the loop runs it; what it logs goes to the test's own capture.
async fn turned(bench: Bench, turn: u64) -> Result<Bench, TestError> {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let run = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || sweep_turn(&bench.work, turn));
        bench
    });
    Ok(timeout(HANG_GUARD, run).await??)
}


fn count(log: &str, words: &str) -> usize {
    log.lines().filter(|line| line.contains(words)).count()
}


/// Three rows past their deadline: one lives in this process; another has a namesake of another tenant; the last has nobody.
#[tokio::test]
async fn a_session_that_lives_here_is_never_closed_and_the_others_are_once() -> TestResult {
    let bench = bench().await?;
    let _living = live(&bench.work.table, TENANT, &id_of(1))?;
    let _namesake = live(&bench.work.table, OTHER_TENANT, &id_of(SECOND))?;
    locked(&bench.ledger).open = vec![id_of(1), id_of(SECOND), id_of(THIRD)];
    let swept = turned(bench, 1).await?;
    assert_eq!(asked(&swept.ledger), ["open", "close", "close"]);
    assert_eq!(locked(&swept.ledger).open, [id_of(1)]);
    let entries = locked(&swept.entries).clone();
    assert_eq!(
        entries.iter().map(|entry| entry.target.clone()).collect::<Vec<_>>(),
        [id_of(SECOND), id_of(THIRD)]
    );
    for entry in entries {
        assert_eq!((entry.action.as_str(), entry.outcome), ("shell.close", Outcome::Success));
        assert_eq!((entry.actor.kind, entry.actor.id.as_str()), (ActorKind::System, "platform"));
        let told: Vec<_> = entry.parameters.iter().map(|(key, value)| (key.as_str(), value.as_str())).collect();
        for expected in [("reason", "abandoned"), ("row", "closed"), ("shell_id", entry.target.as_str())] {
            assert!(told.contains(&expected), "{told:?}");
        }
    }
    Ok(())
}


/// Its deadline is the end signed for it: a row of this hour that nobody holds here waits, one that nobody confirmed too.
#[tokio::test]
async fn a_young_row_waits_for_its_deadline() -> TestResult {
    let mut bench = bench().await?;
    bench.work.clock = || LONG_AGO + HALF_AN_HOUR;
    locked(&bench.ledger).open = vec![id_of(1)];
    let swept = turned(bench, 1).await?;
    assert_eq!(asked(&swept.ledger), ["open"]);
    assert!(locked(&swept.entries).is_empty());
    Ok(())
}


/// The session opens while the register answers: it is not in the rows' past, and the list of the living is read after them.
#[tokio::test]
async fn a_session_that_opens_during_the_read_is_not_closed() -> TestResult {
    let bench = bench().await?;
    let (table, kept) = (Arc::clone(&bench.work.table), Arc::new(Mutex::new(Vec::new())));
    let holder = Arc::clone(&kept);
    locked(&bench.ledger).open = vec![id_of(1)];
    let opens: LedgerHook = Arc::new(move || locked(&holder).extend(live(&table, TENANT, &id_of(1)).ok()));
    locked(&bench.ledger).hook = Some(("open", opens));
    let swept = turned(bench, 1).await?;
    assert_eq!(locked(&kept).len(), 1);
    assert_eq!(asked(&swept.ledger), ["open"]);
    assert_eq!(locked(&swept.ledger).open, [id_of(1)]);
    Ok(())
}


/// No volume, or no answer about it: no statement, so no row closed and no recording deleted; the ERROR comes at turns 1, 2 and 4.
#[tokio::test]
async fn without_its_volume_nothing_is_swept() -> TestResult {
    const REFUSED: [MountedFn; 2] = [|_dir| Ok(false), |_dir| Err(FilesError::MountUnknown)];
    const FIVE: u64 = 5;
    const SAID: usize = 3;
    for mounted in REFUSED {
        let (_guard, buffer) = capture();
        let mut bench = bench().await?;
        bench.work.mounted = mounted;
        locked(&bench.ledger).open = vec![id_of(1)];
        locked(&bench.ledger).due = vec![id_of(SECOND)];
        for _turn in 0..FIVE {
            sweep_turn(&bench.work, 0);
        }
        assert!(asked(&bench.ledger).is_empty() && locked(&bench.entries).is_empty());
        let log = logged(&buffer);
        assert_eq!(count(&log, "terminal_recordings_not_mounted"), SAID, "{log}");
        bench.work.mounted = |_dir| Ok(true);
        let swept = turned(bench, 0).await?;
        assert_eq!(asked(&swept.ledger), ["open", "close", "due", "mark"]);
    }
    Ok(())
}


/// A row another process closed first has no record of ours; a record that fails is one ERROR with its session, and the sweep goes on.
#[tokio::test]
async fn each_closed_row_has_one_record() -> TestResult {
    let (_guard, buffer) = capture();
    let bench = bench().await?;
    locked(&bench.ledger).open = vec![id_of(1), id_of(SECOND)];
    locked(&bench.ledger).raced = [id_of(1)].into();
    let mut swept = turned(bench, 1).await?;
    assert_eq!(
        locked(&swept.entries).iter().map(|entry| entry.target.clone()).collect::<Vec<_>>(),
        [id_of(SECOND)]
    );
    let log = logged(&buffer);
    assert_eq!(count(&log, "terminal_stale_sweep=\"StaleSweep { closed: 1"), 1, "{log}");
    assert_eq!(count(&log, "terminal_close_unaudited"), 0, "{log}");
    swept.work.append = Arc::new(|_app, _entry| Err("the disk is full".into()));
    locked(&swept.ledger).open = vec![id_of(THIRD), id_of(FOURTH)];
    let failed = turned(swept, 1).await?;
    assert!(locked(&failed.ledger).open.is_empty());
    let said = logged(&buffer);
    assert_eq!(count(&said, "terminal_close_unaudited"), TWICE, "{said}");
    assert!(said
        .lines()
        .any(|line| line.contains("ERROR") && line.contains(&id_of(FOURTH)) && line.contains("the disk is full")));
    Ok(())
}


/// Each counter is added to its own: no two of these sums are the same.
#[test]
fn every_counter_of_a_sweep_is_added() -> TestResult {
    const ONE: StaleSweep = StaleSweep {
        closed: 11,
        abandoned_no_file: 12,
        no_header: 13,
        not_regular: 14,
        foreign: 15,
        already_closed: 16,
        bad_id: 17,
        failed: 18,
    };
    const SUM: StaleSweep = StaleSweep {
        closed: 22,
        abandoned_no_file: 24,
        no_header: 26,
        not_regular: 28,
        foreign: 30,
        already_closed: 32,
        bad_id: 34,
        failed: 36,
    };
    let mut total = StaleSweep::default();
    add_sweep(&mut total, &ONE);
    assert_eq!(total, ONE);
    add_sweep(&mut total, &ONE);
    assert_eq!(total, SUM);
    Ok(())
}


/// The record goes through the declared keys and the real audit log.
#[tokio::test]
async fn the_record_of_production_is_written() -> TestResult {
    let bench = bench().await?;
    locked(&bench.ledger).open = vec![id_of(1)];
    let swept = turned(bench, 1).await?;
    let audit = std::fs::read_to_string(swept._site.dir.path().join("audit.log"))?;
    let line = audit.lines().find(|line| line.contains("shell.close")).ok_or("no record")?;
    assert!(
        line.contains("abandoned") && line.contains(&id_of(1)) && line.contains("system"),
        "{line}"
    );
    Ok(())
}


fn busy() -> StoreError {
    StoreError::Lease(LeaseError::Busy)
}


fn row_fault() -> StoreError {
    StoreError::Pg(PgError::Server {
        code: "23514".to_owned(),
        class: "constraint",
    })
}


/// 500 rows: the database lost at the first read, or at the first close, is asked nothing more, not even for the second sweep; the fault of one row stops nothing.
#[tokio::test]
async fn a_lost_database_is_asked_once() -> TestResult {
    const ROWS: usize = 500;
    let cases: [(StatementFault, usize); THIRD] = [(("open", busy), 1), (("close", busy), TWICE), (("close", row_fault), ROWS + TWICE)];
    for ((word, fault), statements) in cases {
        let (_guard, buffer) = capture();
        let bench = bench().await?;
        locked(&bench.ledger).open = (0..ROWS).map(id_of).collect();
        locked(&bench.ledger).fault = Some((word, fault));
        let swept = turned(bench, 0).await?;
        assert_eq!(asked(&swept.ledger).len(), statements, "{word}");
        assert_eq!(locked(&swept.ledger).open.len(), ROWS);
        let log = logged(&buffer);
        assert_eq!(count(&log, "terminal_stale_sweep_failed"), usize::from(word == "open"), "{log}");
    }
    Ok(())
}


#[test]
fn only_a_fault_of_the_connection_lasts() -> TestResult {
    let server = |code: &str| PgError::Server {
        code: code.to_owned(),
        class: "class",
    };
    for lost in ["08006", "53300", "57P01"] {
        assert!(is_lost(&server(lost)), "{lost}");
    }
    for kept in ["23514", "40001", "42501"] {
        assert!(!is_lost(&server(kept)), "{kept}");
    }
    assert!(is_lost(&PgError::StatementTimeout { seconds: 1 }));
    assert!(matches!(lasting_fault(&busy()), Some(StoreError::Lease(LeaseError::Busy))));
    let refused = StoreError::Lease(LeaseError::Pg(PgError::ConnectTimeout { seconds: 1 }));
    assert!(matches!(lasting_fault(&refused), Some(StoreError::Lease(LeaseError::TaskFailed))));
    assert!(lasting_fault(&row_fault()).is_none());
    let closed = StoreError::AlreadyClosed { session_id: id_of(1) };
    assert!(lasting_fault(&closed).is_none());
    Ok(())
}


/// The stop comes with a statement: the others are not asked, and the second sweep does not start.
#[tokio::test]
async fn the_stop_ends_a_turn_at_its_statement() -> TestResult {
    for (rows, word, expected) in [(THIRD, "close", vec!["open", "close"]), (0, "open", vec!["open"])] {
        let (_guard, buffer) = capture();
        let bench = bench().await?;
        locked(&bench.ledger).open = (0..rows).map(id_of).collect();
        locked(&bench.ledger).due = vec![id_of(DUE)];
        let table = Arc::clone(&bench.work.table);
        let stops: LedgerHook = Arc::new(move || {
            stop_table(&table);
        });
        locked(&bench.ledger).hook = Some((word, stops));
        let swept = turned(bench, 0).await?;
        assert_eq!(asked(&swept.ledger), expected);
        assert_eq!(locked(&swept.entries).len(), usize::from(rows > 0));
        let log = logged(&buffer);
        assert_eq!(count(&log, "recording_sweep"), 0, "{log}");
    }
    Ok(())
}


fn assert_at(measured: Duration, seconds: u64) {
    let expected = Duration::from_secs(seconds);
    assert!(measured >= expected && measured <= expected + SLACK, "{measured:?} for {expected:?}");
}


/// An hour of turns: the stale sweep every 300 s, the retention at 0 and 3 600 s only.
#[tokio::test]
async fn the_stale_sweep_runs_every_five_minutes_and_the_retention_every_hour() -> TestResult {
    let bench = bench().await?;
    tokio::time::pause();
    let began = Instant::now();
    let Bench { work, ledger, _site, .. } = bench;
    let table = Arc::clone(&work.table);
    sweep_loop(Arc::new(move |turn| sweep_turn(&work, turn)), table, RETENTION_TURNS + 1).await;
    let times = |wanted: &str| -> Vec<Duration> {
        let register = locked(&ledger);
        let found = register.asked.iter().filter(|(word, _at)| *word == wanted);
        found.map(|(_word, at)| at.duration_since(began)).collect()
    };
    let (stale, retention) = (times("open"), times("due"));
    assert_eq!(stale.len(), usize::try_from(RETENTION_TURNS)? + 1);
    (0..).zip(&stale).for_each(|(turn, at)| assert_at(*at, turn * SWEEP_SECONDS));
    assert_eq!(retention.len(), TWICE);
    [0, RETENTION_SWEEP_SECONDS]
        .iter()
        .zip(&retention)
        .for_each(|(seconds, at)| assert_at(*at, *seconds));
    Ok(())
}


/// Lets the loop's task and its thread go on without moving the clock.
async fn settled(condition: impl Fn() -> bool) -> TestResult {
    let mut met = condition();
    for _turn in 0..YIELDS {
        if !met {
            std::thread::sleep(PAUSE);
            yield_now().await;
            met = condition();
        }
    }
    met.then_some(()).ok_or_else(|| "the condition was not reached".into())
}


/// Turn 0 hangs: one ERROR at 300 s, no thread beside it for an hour, and the next turn once it ends. Turn 1 panics: one ERROR, and turn 2 runs.
#[tokio::test]
async fn a_turn_that_hangs_is_said_once_and_a_panicked_one_stops_nothing() -> TestResult {
    const HOUR_OF_TURNS: usize = 12;
    const THREE_TURNS: u64 = 3;
    let (_guard, buffer) = capture();
    tokio::time::pause();
    let (release, wait) = channel::<()>();
    let (held, started) = (Mutex::new(wait), Arc::new(AtomicUsize::new(0)));
    let runs = Arc::clone(&started);
    let run = move |turn: u64| {
        runs.fetch_add(1, Ordering::SeqCst);
        match turn {
            0 => assert!(locked(&held).recv_timeout(HANG_GUARD).is_ok()),
            1 => resume_unwind(Box::new("a turn that panics")),
            _later => {}
        }
    };
    let looping = tokio::spawn(sweep_loop(Arc::new(run), new_table(CapLimits::default()), THREE_TURNS));
    yield_now().await;
    tokio::time::advance(PAUSE).await;
    settled(|| started.load(Ordering::SeqCst) == 1).await?;
    tokio::time::advance(Duration::from_secs(SWEEP_SECONDS - 1)).await;
    yield_now().await;
    assert_eq!(count(&logged(&buffer), "terminal_sweep_stuck"), 0);
    for _turn in 0..HOUR_OF_TURNS {
        tokio::time::advance(Duration::from_secs(SWEEP_SECONDS)).await;
        yield_now().await;
    }
    settled(|| count(&logged(&buffer), "terminal_sweep_stuck") == 1).await?;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    release.send(())?;
    timeout(LONG_GUARD, looping).await??;
    assert_eq!(started.load(Ordering::SeqCst), THIRD);
    let log = logged(&buffer);
    assert_eq!((count(&log, "terminal_sweep_stuck"), count(&log, "terminal_sweep_lost")), (1, 1), "{log}");
    assert!(log.contains("panicked=true") && !log.contains("a turn that panics"), "{log}");
    Ok(())
}


/// Stopped between two turns: none starts any more, and the loop ends. Stopped during one: the loop ends with it, without waiting.
#[tokio::test]
async fn no_turn_starts_after_the_stop() -> TestResult {
    const FOR_EVER: u64 = 1_000;
    let (table, started) = (new_table(CapLimits::default()), Arc::new(AtomicUsize::new(0)));
    let runs = Arc::clone(&started);
    let run = move |_turn: u64| {
        runs.fetch_add(1, Ordering::SeqCst);
    };
    let looping = tokio::spawn(sweep_loop(Arc::new(run), Arc::clone(&table), FOR_EVER));
    settled(|| started.load(Ordering::SeqCst) == 1).await?;
    tokio::time::pause();
    stop_table(&table);
    timeout(LONG_GUARD, looping).await??;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    let (stopping, began) = (new_table(CapLimits::default()), Instant::now());
    let own = Arc::clone(&stopping);
    let stops = move |_turn: u64| {
        stop_table(&own);
    };
    sweep_loop(Arc::new(stops), stopping, FOR_EVER).await;
    assert_at(began.elapsed(), 0);
    Ok(())
}


/// The one gate of the process is taken, then the clock is out of range: one WARN each, no deletion; the next turn works.
#[tokio::test]
async fn a_retention_that_cannot_run_is_one_warning() -> TestResult {
    let (_guard, buffer) = capture();
    let bench = bench().await?;
    locked(&bench.ledger).due = vec![id_of(1)];
    let Bench {
        _site,
        work,
        ledger,
        entries,
    } = bench;
    let shared = Arc::new(work);
    let held = shared.gate.lock().await;
    let (turning, dispatch) = (Arc::clone(&shared), tracing::dispatcher::get_default(Clone::clone));
    let run = tokio::task::spawn_blocking(move || tracing::dispatcher::with_default(&dispatch, || sweep_turn(&turning, 0)));
    timeout(HANG_GUARD, run).await??;
    drop(held);
    assert_eq!(asked(&ledger), ["open"]);
    assert_eq!(count(&logged(&buffer), "terminal_retention_skipped"), 1);
    let mut refused = Bench {
        _site,
        work: Arc::into_inner(shared).ok_or("the work is still shared")?,
        ledger,
        entries,
    };
    refused.work.clock = || i64::MAX;
    let mut skewed = turned(refused, 0).await?;
    assert_eq!(count(&logged(&buffer), "terminal_retention_skipped"), TWICE);
    assert_eq!(locked(&skewed.ledger).due, [id_of(1)]);
    skewed.work.clock = || NOW;
    let swept = turned(skewed, 0).await?;
    assert!(locked(&swept.ledger).due.is_empty());
    assert_eq!(count(&logged(&buffer), "terminal_retention_skipped"), TWICE);
    Ok(())
}


#[tokio::test]
async fn a_turn_before_the_audit_log_is_open_does_nothing() -> TestResult {
    let (_guard, buffer) = capture();
    let mut bench = bench().await?;
    bench.work.listener = new_listener();
    locked(&bench.ledger).open = vec![id_of(1)];
    let swept = turned(bench, 0).await?;
    assert!(asked(&swept.ledger).is_empty());
    assert_eq!(count(&logged(&buffer), "the audit log is not open"), 1);
    Ok(())
}


/// The bounds a crashed row is judged by are those the orders are signed with; the production parts ask the real mount and read the real clock.
#[tokio::test]
async fn the_production_values() -> TestResult {
    assert_eq!(u64::try_from(SIGN_LIFETIME_SECONDS)?, ISSUE_LIFETIME_SECONDS);
    assert_eq!(RETENTION_TURNS * SWEEP_SECONDS, RETENTION_SWEEP_SECONDS);
    let site = shell_site().await?;
    let runtime = runtime_of(&site)?;
    assert!(matches!((runtime.mounted)(&runtime.recordings), Ok(false)));
    let engine = path_of(&site, 1)?.engine.clone();
    let semaphores = vec![
        (Module::Commands, Arc::new(Semaphore::new(1))),
        (Module::RemoteShell, Arc::new(Semaphore::new(0))),
    ];
    let work = sweep_work(runtime, &engine, &semaphores, tenant_scope(TENANT)?, site.listener.clone())?;
    let refused = open_rows(&mut turn_store(&work), &work.scope).await;
    assert!(
        matches!(refused, Err(StoreError::Lease(LeaseError::Busy))),
        "the places of another module"
    );
    let without = sweep_work(runtime, &engine, &Vec::new(), tenant_scope(TENANT)?, site.listener.clone());
    assert!(matches!(without, Err(PlatformError::MissingPermits)));
    assert!(matches!((work.mounted)(&work.dir), Ok(false)));
    assert!(Arc::ptr_eq(&work.table, &runtime.terminal) && Arc::ptr_eq(&work.dir, &runtime.recordings));
    let before = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    let (told, after) = ((work.clock)(), wall_seconds());
    assert!(before <= told && told <= after, "{before} {told} {after}");
    let lost = tokio::spawn(async { resume_unwind(Box::new("lost")) });
    timeout(HANG_GUARD, watch_turn(0, lost)).await?;
    Ok(())
}


/// Through `run_on`: the listener held shut, nothing is swept; released, the first turn says once that the folder is no volume.
#[tokio::test(flavor = "multi_thread")]
async fn the_served_platform_sweeps_only_once_its_audit_log_is_open() -> TestResult {
    const QUIET: Duration = Duration::from_secs(2);
    const WORDS: &str = "terminal_recordings_not_mounted";
    let nats = crate::nats_stub::start_stub(None, |_| {})?;
    let dir = tempfile::tempdir()?;
    let (fake, ca_pem) = crate::binary::fake_with(crate::binary::accepting()).await?;
    let module_file = crate::shell_open::live_site(dir.path(), fake.port, &ca_pem, nats.port)?;
    let mut held = start_held(&module_file)?;
    let reader = BufReader::new(held.child.stdout.take().ok_or("no stdout")?);
    let mut input = held.child.stdin.take().ok_or("no stdin")?;
    let (sender, lines) = channel();
    std::thread::spawn(move || reader.lines().map_while(Result::ok).try_for_each(|line| sender.send(line)));
    tokio::task::block_in_place(|| -> TestResult {
        let heard = lines.iter().take_while(|line| line.trim() != "held");
        assert_eq!(heard.filter(|line| line.contains(WORDS)).count(), 0);
        std::thread::sleep(QUIET);
        assert_eq!(lines.try_iter().filter(|line| line.contains(WORDS)).count(), 0);
        writeln!(input)?;
        input.flush()?;
        let told = lines.iter().find(|line| line.contains(WORDS)).ok_or("the sweep never ran")?;
        assert!(told.contains("ERROR"), "{told}");
        std::thread::sleep(QUIET);
        assert_eq!(lines.try_iter().filter(|line| line.contains(WORDS)).count(), 0);
        Ok(())
    })?;
    drop(input);
    drop(held);
    Ok(())
}
