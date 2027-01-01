use crate::binary::{address_of, fake_with, guarded_start, start_lines, write_site, CLOSED_PORT};
use crate::commands::{body_of, code_of, post, site, Site};
use crate::commands_site::{capture, commands_lines, logged, STATUS_CONFLICT, STATUS_CREATED};
use crate::events::{accept_guarded, bound_port, read_request, respond, write_settings, write_settings_timed, CLEAN_NAMES, PATIENT_TIMEOUT_MS};
use crate::fixture::{config_in, login, seed_accounts, ANALYST, PASSWORD, READER};
use crate::shell_claim::run_listener;
use crate::shell_open::http;
use crate::types::{Captured, RoundOf, StandHandle, TestError, TestResult};
use agent_command::model::KeyClass;
use alerts::error::StoreError;
use command_issue::confirm::{AnsweredNumber, Raised, RAISE_SQL, ROWS_SQL};
use command_issue::limits::{MAX_RAISES_PER_CALL, RAISE_BUDGET_SECONDS};
use command_issue::types::MonotonicFn;
use core_api::server::new_listener;
use core_pg::scope::{tenant_of, tenant_scope};
use hunt_packs::answered::{AnsweredClass, AnsweredRead, AnsweredRow, ANSWERED_WINDOW_SECONDS};
use hunt_packs::command_outcome::OutcomeReadError;
use hunt_packs::events::{load_events_settings, FetchSettings, LimitKind};
use pg_fake::fake::{int8_cell, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use platform::command_confirm::{
    confirm_round, confirm_when_open, confirm_work, fault, lease_fault, note_failure, pg_raise, read_fault, run_confirm, settle_round,
    start_confirm_when_open, ConfirmWork, RoundFault, RoundLedger, RoundReport, CONFIRM_TICK_SECONDS, WORD_BUSY, WORD_DATABASE, WORD_READ_LIMIT,
    WORD_STORE,
};
use platform::events::{open_events, EventsRuntime, SETTING_EVENTS_SETTINGS};
use platform::model::Module;
use platform::permits::module_semaphores;
use platform::types::Permits;
use std::future::ready;
use std::io::BufReader;
use std::iter::from_fn;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Semaphore;
use tokio::time::timeout;


const TENANT: &str = "acme";


const AGENT: &str = "agent1";


const PING: &str = "/commands/ping";


const NOW: u64 = 1_800_000_000;


const PLACES: usize = 4;


const STATUS_OK: u16 = 200;


const STATUS_UNAVAILABLE: u16 = 503;


const LIMIT: i64 = 900;


const ROUTINE_NUMBER: u64 = 41;


const SENSITIVE_NUMBER: u64 = 7;


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const FIVE: usize = 5;


const SIX: usize = 6;


const EIGHT: usize = 8;


const TWO_SKIPPED: u64 = 2;


const ROUNDS_IN_WINDOW: u64 = 8;


const HANG_GUARD: Duration = Duration::from_secs(60);


const TURNS: usize = 200;


const MAX_STATEMENTS: usize = 10_000;


const ROUND_SECONDS: [u64; THREE] = [0, 900, 1_800];


const STEP: Duration = Duration::from_secs(1);


const RAISED: usize = 11;


const CURRENT: usize = 12;


const UNKNOWN: usize = 13;


const REFUSED: usize = 14;


const DEFERRED: usize = 15;


const SKIPPED: u64 = 16;


const BROKEN_STORE: u8 = 0;


const FLOODED_STORE: u8 = 1;


const NO_EVENTS: &str = "confirmed order numbers cannot rise without the events module: a machine takes 900 orders of each class";


/// What the doubles saw, in the order it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Read {
        tenant: String,
        now: u64,
        snapshot: u64,
    },
    Raise {
        tenant: String,
        answered: Vec<AnsweredNumber>,
        events_free: usize,
    },
}


/// What each round of the doubles answers; the last one is repeated.
#[derive(Clone)]
struct Answers {
    reads: Vec<Result<AnsweredRead, u8>>,
    raises: Vec<Result<Raised, RoundFault>>,
}


struct Bench {
    work: ConfirmWork,
    seen: Arc<Mutex<Vec<Seen>>>,
    places: Arc<Semaphore>,
    _dir: tempfile::TempDir,
}


fn read_error(kind: u8) -> OutcomeReadError {
    match kind {
        FLOODED_STORE => OutcomeReadError::ReadLimit(LimitKind::Rows),
        _ => OutcomeReadError::Unavailable,
    }
}


fn held<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The answer of this turn, the last one once they are used up.
fn next_answer<Value: Clone>(values: &[Value], turn: &Mutex<usize>) -> Option<Value> {
    let mut index = held(turn);
    let answer = values.get(*index).or(values.last()).cloned();
    *index += 1;
    answer
}


fn row(class: AnsweredClass, sequence: u64) -> AnsweredRow {
    AnsweredRow {
        agent: AGENT.to_owned(),
        class,
        sequence,
    }
}


fn both_classes() -> AnsweredRead {
    AnsweredRead {
        rows: vec![
            row(AnsweredClass::Routine, ROUTINE_NUMBER),
            row(AnsweredClass::Sensitive, SENSITIVE_NUMBER),
        ],
        skipped: 0,
    }
}


fn number(agent: &str, class: KeyClass, sequence: u64) -> AnsweredNumber {
    AnsweredNumber {
        agent_id: agent.to_owned(),
        class,
        sequence,
    }
}


fn both_numbers() -> Vec<AnsweredNumber> {
    vec![
        number(AGENT, KeyClass::Routine, ROUTINE_NUMBER),
        number(AGENT, KeyClass::Sensitive, SENSITIVE_NUMBER),
    ]
}


fn fixed_now() -> u64 {
    NOW
}


fn good() -> Answers {
    Answers {
        reads: vec![Ok(both_classes())],
        raises: vec![Ok(Raised::default())],
    }
}


/// The rounds over two doubles that write down what they are given; each settings snapshot carries its own number in `timeout_ms`.
fn bench(answers: Answers) -> Result<Bench, TestError> {
    let dir = tempfile::tempdir()?;
    let first = load_events_settings(&write_settings(dir.path(), CLOSED_PORT)?)?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let places = Arc::new(Semaphore::new(PLACES));
    let snapshots = AtomicU64::new(0);
    let (read_seen, raise_seen, raise_places) = (Arc::clone(&seen), Arc::clone(&seen), Arc::clone(&places));
    let (read_turn, raise_turn) = (Mutex::new(0), Mutex::new(0));
    let Answers { reads, raises } = answers;
    let work = ConfirmWork {
        settings: Arc::new(move || FetchSettings {
            timeout_ms: snapshots.fetch_add(1, Ordering::SeqCst),
            ..first.clone()
        }),
        scope: tenant_scope(TENANT)?,
        clock: fixed_now,
        events_permits: Arc::clone(&places),
        read: Arc::new(move |settings, scope, now| {
            held(&read_seen).push(Seen::Read {
                tenant: tenant_of(scope).to_owned(),
                now,
                snapshot: settings.timeout_ms,
            });
            next_answer(&reads, &read_turn).unwrap_or(Err(BROKEN_STORE)).map_err(read_error)
        }),
        raise: Arc::new(move |scope, answered| {
            held(&raise_seen).push(Seen::Raise {
                tenant: tenant_of(&scope).to_owned(),
                answered,
                events_free: raise_places.available_permits(),
            });
            let answer = next_answer(&raises, &raise_turn).unwrap_or_else(|| Err(fault(WORD_DATABASE, "no answer")));
            Box::pin(async move { answer })
        }),
    };
    Ok(Bench {
        work,
        seen,
        places,
        _dir: dir,
    })
}


fn seen_of(bench: &Bench) -> Vec<Seen> {
    held(&bench.seen).clone()
}


#[tokio::test(start_paused = true)]
async fn the_rounds_start_at_once_then_every_fifteen_minutes() -> TestResult {
    let bench = bench(good())?;
    let started = tokio::time::Instant::now();
    let moments = Arc::new(Mutex::new(Vec::new()));
    let (written, settings) = (Arc::clone(&moments), Arc::clone(&bench.work.settings));
    let work = ConfirmWork {
        settings: Arc::new(move || {
            held(&written).push(started.elapsed().as_secs());
            settings()
        }),
        ..bench.work
    };
    run_confirm(work, u32::try_from(THREE)?).await;
    assert_eq!(*held(&moments), ROUND_SECONDS);
    assert_eq!(CONFIRM_TICK_SECONDS * ROUNDS_IN_WINDOW, ANSWERED_WINDOW_SECONDS);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_failed_round_is_not_tried_again_before_the_next_one() -> TestResult {
    let bench = bench(Answers {
        reads: vec![Err(BROKEN_STORE), Ok(both_classes())],
        raises: vec![Err(fault(WORD_DATABASE, "x")), Ok(Raised::default())],
    })?;
    let started = tokio::time::Instant::now();
    run_confirm(bench.work.clone(), u32::try_from(THREE)?).await;
    assert_eq!(Some(&started.elapsed().as_secs()), ROUND_SECONDS.last());
    let reads = seen_of(&bench).iter().filter(|event| matches!(event, Seen::Read { .. })).count();
    assert_eq!((reads, seen_of(&bench).len()), (THREE, FIVE));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_round_reads_then_writes_what_was_read_for_the_tenant_at_the_injected_time() -> TestResult {
    let bench = bench(good())?;
    confirm_when_open(Box::pin(ready(())), bench.work.clone(), u32::try_from(TWO)?).await;
    let read = |snapshot| Seen::Read {
        tenant: TENANT.to_owned(),
        now: NOW,
        snapshot,
    };
    let raise = Seen::Raise {
        tenant: TENANT.to_owned(),
        answered: both_numbers(),
        events_free: PLACES,
    };
    assert_eq!(seen_of(&bench), [read(0), raise.clone(), read(1), raise]);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_empty_list_still_asks_the_table_for_the_machines_at_the_limit() -> TestResult {
    let bench = bench(Answers {
        reads: vec![Ok(AnsweredRead {
            rows: Vec::new(),
            skipped: TWO_SKIPPED,
        })],
        raises: vec![Ok(Raised {
            full: 1,
            ..Raised::default()
        })],
    })?;
    let report = confirm_round(&bench.work).await.map_err(|failed| failed.detail)?;
    assert_eq!((report.raised.full, report.skipped), (1, TWO_SKIPPED));
    assert_eq!(seen_of(&bench).len(), TWO);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_place_of_events_is_held_by_the_read_and_a_full_pool_skips_the_round() -> TestResult {
    let bench = bench(good())?;
    let taken = Arc::clone(&bench.places).try_acquire_many_owned(u32::try_from(PLACES)?)?;
    assert_eq!(confirm_round(&bench.work).await, Err(fault(WORD_BUSY, "events")));
    assert!(seen_of(&bench).is_empty());
    drop(taken);
    let inside = Arc::new(Mutex::new(None));
    let (noted, places, read) = (Arc::clone(&inside), Arc::clone(&bench.places), Arc::clone(&bench.work.read));
    let watched = ConfirmWork {
        read: Arc::new(move |settings, scope, now| {
            *held(&noted) = Some(places.available_permits());
            read(settings, scope, now)
        }),
        ..bench.work.clone()
    };
    assert!(confirm_round(&watched).await.is_ok());
    assert_eq!(*held(&inside), Some(PLACES - 1));
    assert_eq!(seen_of(&bench).len(), TWO);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn each_failure_of_the_read_writes_nothing_and_has_its_word() -> TestResult {
    for (kind, expected) in [
        (FLOODED_STORE, fault(WORD_READ_LIMIT, "read_limit")),
        (BROKEN_STORE, fault(WORD_STORE, "unavailable")),
    ] {
        let failing = bench(Answers {
            reads: vec![Err(kind)],
            ..good()
        })?;
        assert_eq!(confirm_round(&failing.work).await, Err(expected));
        assert_eq!(seen_of(&failing).len(), 1);
    }
    let panicking = bench(good())?;
    let lost = ConfirmWork {
        read: Arc::new(|_settings, _scope, _now| std::panic::resume_unwind(Box::new("lost"))),
        ..panicking.work.clone()
    };
    assert_eq!(confirm_round(&lost).await, Err(fault(WORD_STORE, "task")));
    assert!(seen_of(&panicking).is_empty());
    assert_eq!(panicking.places.available_permits(), PLACES);
    Ok(())
}


#[test]
fn every_other_store_error_is_the_store_and_a_lease_is_busy_or_the_database() -> TestResult {
    for error in [
        OutcomeReadError::BodyOverCap,
        OutcomeReadError::MalformedReply,
        OutcomeReadError::ProfileChanged(1),
        OutcomeReadError::Refused,
        OutcomeReadError::Setup,
        OutcomeReadError::Window,
    ] {
        assert_eq!(read_fault(&error).word, WORD_STORE);
    }
    assert_eq!(lease_fault(&StoreError::Busy), fault(WORD_BUSY, "commands"));
    assert_eq!(lease_fault(&StoreError::TaskFailed).word, WORD_DATABASE);
    Ok(())
}


fn lines_of(buffer: &Captured, level: &str) -> Vec<String> {
    logged(buffer).lines().filter(|line| line.contains(level)).map(str::to_owned).collect()
}


fn warnings(buffer: &Captured) -> Vec<String> {
    lines_of(buffer, " WARN ")
}


#[tokio::test(start_paused = true)]
async fn the_failures_are_counted_across_rounds_and_end_at_the_first_good_one() -> TestResult {
    let (_guard, buffer) = capture();
    let mut reads = vec![Err(BROKEN_STORE); THREE];
    reads.extend([Err(FLOODED_STORE), Ok(both_classes()), Err(BROKEN_STORE)]);
    let bench = bench(Answers { reads, ..good() })?;
    run_confirm(bench.work.clone(), u32::try_from(SIX)?).await;
    let warned = warnings(&buffer);
    let expected = [
        ("\"store\"", "count=1"),
        ("\"store\"", "count=2"),
        ("\"read_limit\"", "count=4"),
        ("\"store\"", "count=1"),
    ];
    assert_eq!(warned.len(), expected.len(), "{warned:?}");
    for (line, (word, count)) in warned.iter().zip(expected) {
        assert!(line.contains(word) && line.contains(count), "{line}");
        assert_eq!(
            line.contains("one machine may be flooding the store"),
            word.contains("read_limit"),
            "{line}"
        );
    }
    let again = lines_of(&buffer, " INFO ");
    assert_eq!(again.len(), 1, "{again:?}");
    assert!(
        again.iter().all(|line| line.contains("read again") && line.contains("failures=4")),
        "{again:?}"
    );
    Ok(())
}


#[test]
fn a_failure_warns_at_each_power_of_two_only() -> TestResult {
    let (_guard, buffer) = capture();
    let failed = fault(WORD_DATABASE, "a detail");
    let last = (0..EIGHT).fold(0, |count, _round| note_failure(count, &failed));
    assert_eq!(last, u64::try_from(EIGHT)?);
    let warned = warnings(&buffer);
    assert_eq!(warned.len(), FOUR, "{warned:?}");
    assert!(warned.iter().all(|line| line.contains("\"database\"") && line.contains("a detail")));
    assert_eq!(note_failure(u64::MAX, &failed), u64::MAX);
    Ok(())
}


fn log_of(raised: Raised, skipped: u64) -> String {
    let (_guard, buffer) = capture();
    settle_round(RoundLedger::default(), Ok(RoundReport { raised, skipped }));
    logged(&buffer)
}


#[test]
fn a_round_logs_each_count_under_its_name_and_leaves_out_the_zeros() -> TestResult {
    let every = Raised {
        raised: RAISED,
        current: CURRENT,
        unknown: UNKNOWN,
        refused: REFUSED,
        deferred: DEFERRED,
        ..Raised::default()
    };
    let line = log_of(every, SKIPPED);
    for part in ["raised=11", "unknown=13", "refused=14", "deferred=15", "skipped=16"] {
        assert!(line.contains(part), "{line}");
    }
    assert!(!line.contains("=12") && !line.contains("failures"), "{line}");
    let nothing_new = Raised {
        current: CURRENT,
        ..Raised::default()
    };
    assert_eq!(log_of(nothing_new, 0), "");
    let one = |change: fn(&mut Raised)| {
        let mut raised = Raised::default();
        change(&mut raised);
        raised
    };
    for (raised, skipped, name) in [
        (one(|counts| counts.raised = 1), 0, "raised"),
        (one(|counts| counts.unknown = 1), 0, "unknown"),
        (one(|counts| counts.refused = 1), 0, "refused"),
        (one(|counts| counts.deferred = 1), 0, "deferred"),
        (Raised::default(), 1, "skipped"),
    ] {
        let alone = log_of(raised, skipped);
        assert!(alone.contains(" INFO ") && alone.contains(&format!("{name}=1")), "{alone}");
        assert_eq!(alone.matches('=').count(), 1, "{alone}");
    }
    Ok(())
}


fn names(agents: &[&str]) -> Vec<String> {
    agents.iter().map(|agent| (*agent).to_owned()).collect()
}


fn full_round(full: usize, agents: &[&str]) -> Raised {
    Raised {
        full,
        full_agents: names(agents),
        ..Raised::default()
    }
}


fn ahead_round(ahead: usize, agents: &[&str]) -> Raised {
    Raised {
        ahead,
        ahead_agents: names(agents),
        ..Raised::default()
    }
}


#[test]
fn the_machines_at_the_limit_and_ahead_are_named_when_they_change_and_not_at_every_round() -> TestResult {
    let kinds: [(RoundOf, &str); TWO] = [
        (
            full_round,
            "machines at the order limit with no recent answer: see the repair in the README",
        ),
        (
            ahead_round,
            "agents answered a number never issued: a restored database, a machine that lies, or a stolen identity",
        ),
    ];
    for (round, text) in kinds {
        let (_guard, buffer) = capture();
        let told = || warnings(&buffer).into_iter().filter(|line| line.contains(text)).collect::<Vec<_>>();
        let steps = [
            (Some(round(1, &["pc01"])), 1),
            (Some(round(1, &["pc01"])), 1),
            (Some(round(TWO, &["pc01", "pc02"])), TWO),
            (None, TWO),
            (Some(round(TWO, &["pc01", "pc02"])), TWO),
            (Some(round(TWO, &["pc01", "pc03"])), THREE),
            (Some(round(0, &[])), THREE),
            (Some(round(1, &["pc01"])), FOUR),
        ];
        let mut ledger = RoundLedger::default();
        for (index, (counts, expected)) in steps.into_iter().enumerate() {
            let outcome = counts
                .map(|raised| RoundReport { raised, skipped: 0 })
                .ok_or_else(|| fault(WORD_BUSY, "events"));
            ledger = settle_round(ledger, outcome);
            assert_eq!(told().len(), expected, "{index}: {:?}", told());
        }
        assert!(
            told()
                .get(1)
                .is_some_and(|line| line.contains("count=2") && line.contains("\"pc01,pc02\"")),
            "{:?}",
            told()
        );
        assert_eq!(ledger.failures, 0);
    }
    Ok(())
}


fn events_runtime(site: &Site, port: u16) -> Result<EventsRuntime, TestError> {
    let file = write_settings_timed(site.dir.path(), port, PATIENT_TIMEOUT_MS)?;
    Ok(open_events(&file, TENANT, "platform", &site.listener)?)
}


fn sequence_cells(agent: &str, class: &str, last: i64) -> Vec<Option<Vec<u8>>> {
    vec![
        Some(agent.as_bytes().to_vec()),
        Some(class.as_bytes().to_vec()),
        int8_cell(last),
        int8_cell(0),
    ]
}


fn both_permits() -> Permits {
    module_semaphores(&[Module::Commands, Module::Events])
}


fn places_of(permits: &Permits, module: Module) -> Result<Arc<Semaphore>, TestError> {
    let found = permits.iter().find(|(holder, _places)| *holder == module);
    Ok(found.map(|(_module, places)| Arc::clone(places)).ok_or("no places")?)
}


fn real_clock() -> Arc<MonotonicFn> {
    Arc::new(Instant::now)
}


/// A monotonic clock that moves by `step` at each look.
fn stepping_clock(step: Duration) -> Arc<MonotonicFn> {
    let (start, spent) = (Instant::now(), Mutex::new(Duration::ZERO));
    Arc::new(move || {
        let mut passed = held(&spent);
        let moment = start + *passed;
        *passed += step;
        moment
    })
}


fn writes_of(site: &mut Site) -> usize {
    from_fn(|| site.fake.statements.try_recv().ok())
        .filter(|statement| statement.contains(RAISE_SQL))
        .count()
}


#[tokio::test]
async fn a_full_pool_of_commands_writes_nothing_and_opens_no_connection() -> TestResult {
    let mut site = site().await?;
    let places = Arc::new(Semaphore::new(1));
    let raise = pg_raise(&site.engine, &places, &real_clock());
    let taken = Arc::clone(&places).try_acquire_owned()?;
    assert_eq!(raise(tenant_scope(TENANT)?, both_numbers()).await, Err(fault(WORD_BUSY, "commands")));
    assert!(site.fake.statements.try_recv().is_err());
    drop(taken);
    *held(&site.script.sequence_rows) = vec![sequence_cells(AGENT, "routine", LIMIT)];
    let raised = raise(tenant_scope(TENANT)?, both_numbers()).await.map_err(|failed| failed.detail)?;
    assert_eq!((raised.raised, raised.unknown), (1, 1));
    assert_eq!(writes_of(&mut site), 1);
    *held(&site.script.failing) = Some(ROWS_SQL);
    let refused = raise(tenant_scope(TENANT)?, both_numbers()).await.err().ok_or("raised")?;
    assert_eq!(refused.word, WORD_DATABASE);
    assert_eq!(places.available_permits(), 1);
    Ok(())
}


/// Once the budget is spent, the clock is looked at once for each write the cap lets through.
#[tokio::test]
async fn the_production_write_stops_at_its_budget_and_at_its_cap() -> TestResult {
    let mut site = site().await?;
    let events = events_runtime(&site, CLOSED_PORT)?;
    *held(&site.script.sequence_rows) = vec![sequence_cells(AGENT, "routine", LIMIT)];
    let budget = Duration::from_secs(RAISE_BUDGET_SECONDS);
    for (step, expected) in [(budget, (0, 1)), (budget - STEP, (1, 0))] {
        let work = confirm_work(&site.runtime, &events, &site.engine, &both_permits(), TENANT, &stepping_clock(step))?;
        let numbers = vec![number(AGENT, KeyClass::Routine, ROUTINE_NUMBER)];
        let raised = (work.raise)(work.scope.clone(), numbers).await.map_err(|failed| failed.detail)?;
        assert_eq!((raised.raised, raised.deferred), expected);
    }
    assert_eq!(writes_of(&mut site), 1);
    let agents = (0..=MAX_RAISES_PER_CALL).map(|index| format!("pc{index}")).collect::<Vec<_>>();
    *held(&site.script.sequence_rows) = agents.iter().map(|agent| sequence_cells(agent, "routine", LIMIT)).collect();
    let many = agents.iter().map(|agent| number(agent, KeyClass::Routine, 1)).collect();
    let (looks, clock) = (Arc::new(AtomicUsize::new(0)), stepping_clock(budget));
    let counted = Arc::clone(&looks);
    let counting: Arc<MonotonicFn> = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        clock()
    });
    let work = confirm_work(&site.runtime, &events, &site.engine, &both_permits(), TENANT, &counting)?;
    let late = (work.raise)(work.scope.clone(), many).await.map_err(|failed| failed.detail)?;
    assert_eq!((late.raised, late.deferred), (0, agents.len()));
    assert_eq!(looks.load(Ordering::SeqCst), MAX_RAISES_PER_CALL + 1);
    Ok(())
}


#[tokio::test]
async fn the_production_work_takes_the_places_the_clock_and_the_tenant_it_is_given() -> TestResult {
    let site = site().await?;
    let events = events_runtime(&site, CLOSED_PORT)?;
    let permits = both_permits();
    let mut runtime = site.runtime.clone();
    runtime.clock = fixed_now;
    let work = confirm_work(&runtime, &events, &site.engine, &permits, TENANT, &real_clock())?;
    assert_eq!((tenant_of(&work.scope), (work.clock)()), (TENANT, NOW));
    assert!(Arc::ptr_eq(&places_of(&permits, Module::Events)?, &work.events_permits));
    let _all = places_of(&permits, Module::Commands)?.try_acquire_many_owned(u32::try_from(PLACES)?)?;
    assert_eq!((work.raise)(work.scope.clone(), Vec::new()).await, Err(fault(WORD_BUSY, "commands")));
    for lonely in [Module::Commands, Module::Events] {
        let half = module_semaphores(&[lonely]);
        assert!(confirm_work(&runtime, &events, &site.engine, &half, TENANT, &real_clock()).is_err());
    }
    let refused = start_confirm_when_open(Some(&runtime), Some(&events), &site.engine, &permits, "-x", &real_clock(), new_listener());
    assert!(refused.is_err());
    Ok(())
}


#[tokio::test]
async fn one_missing_module_starts_no_task_and_only_missing_events_is_said() -> TestResult {
    let site = site().await?;
    let events = events_runtime(&site, CLOSED_PORT)?;
    let (_guard, buffer) = capture();
    for (commands, reader, said) in [(None, Some(&events), 0), (None, None, 0), (Some(&site.runtime), None, 1)] {
        let started = start_confirm_when_open(commands, reader, &site.engine, &both_permits(), TENANT, &real_clock(), new_listener())?;
        assert!(started.is_none());
        assert_eq!(warnings(&buffer).iter().filter(|line| line.contains(NO_EVENTS)).count(), said);
    }
    Ok(())
}


/// A ClickHouse double for one read: the settings check, then one answered number; it gives back both requests.
fn store_double(listener: TcpListener, class: &str, sequence: i64) -> StandHandle {
    let line = serde_json::json!({"out_agent": AGENT, "out_class": class, "out_sequence": sequence.to_string()});
    std::thread::spawn(move || {
        let mut first = accept_guarded(&listener)?;
        let check = read_request(&mut first)?;
        respond(&mut first, format!("{}\n", CLEAN_NAMES.join("\n")).as_bytes())?;
        let mut second = accept_guarded(&listener)?;
        let asked = read_request(&mut second)?;
        respond(&mut second, format!("{line}\n").as_bytes())?;
        Ok(vec![check, asked])
    })
}


/// The parameters of the first write of the table.
async fn written(statements: &mut UnboundedReceiver<String>) -> Option<String> {
    let mut writing = false;
    let mut parameters = None;
    for _statement in 0..MAX_STATEMENTS {
        if parameters.is_none() {
            let statement = statements.recv().await?;
            if writing && statement.starts_with("PARAMS ") {
                parameters = Some(statement);
            } else {
                writing = writing || statement.contains(RAISE_SQL);
            }
        }
    }
    parameters
}


/// A round that began too early would hold one place of `events` for as long as the store double, not started yet, does not answer it.
#[tokio::test]
async fn nothing_is_read_before_the_listener_is_open_then_a_refused_machine_gets_its_order() -> TestResult {
    let mut site = site().await?;
    let token = login(&site.router, ANALYST).await?;
    *held(&site.script.row) = Some((LIMIT, 0));
    *held(&site.script.sequence_rows) = vec![sequence_cells(AGENT, "routine", LIMIT)];
    let refused = post(&site, Some(&token), PING, body_of(AGENT)).await?;
    assert_eq!((refused.0, code_of(&refused.1)), (STATUS_CONFLICT, "sequence_gap"));
    let text = "900 orders of this class have no confirmed answer yet: answers are read every 15 minutes";
    assert!(refused.1.to_string().contains(text), "{}", refused.1);
    let (door, port) = bound_port()?;
    let events = events_runtime(&site, port)?;
    let permits = both_permits();
    let places = places_of(&permits, Module::Events)?;
    let listener = new_listener();
    let started = start_confirm_when_open(
        Some(&site.runtime),
        Some(&events),
        &site.engine,
        &permits,
        TENANT,
        &real_clock(),
        listener.clone(),
    )?;
    for _turn in 0..TURNS {
        tokio::task::yield_now().await;
        assert_eq!(places.available_permits(), PLACES);
    }
    let double = store_double(door, "routine", LIMIT);
    let dir = tempfile::tempdir()?;
    let serving = run_listener(&listener, dir.path()).await?;
    let write = timeout(HANG_GUARD, written(&mut site.fake.statements)).await?.ok_or("no write")?;
    assert_eq!(write, format!("PARAMS {TENANT}|{AGENT}|routine|{LIMIT}"));
    let requests = double.join().map_err(|_panic| "the store double failed")??;
    assert!(requests.iter().any(|request| request.contains("param_tenant=acme")), "{requests:?}");
    let answered = post(&site, Some(&token), PING, body_of(AGENT)).await?;
    assert_eq!(answered.0, STATUS_CREATED, "{}", answered.1);
    core_api::server::stop_listener(&listener, None);
    serving.await?;
    drop(started);
    Ok(())
}


fn table_handler() -> Handler {
    Arc::new(|sql| {
        if sql.contains(ROWS_SQL) {
            Reply::Typed {
                parameters: vec![TEXT_OID],
                columns: vec![TEXT_OID, TEXT_OID, INT8_OID, INT8_OID],
                rows: vec![sequence_cells(AGENT, "sensitive", LIMIT)],
            }
        } else if sql.contains(RAISE_SQL) {
            Reply::Typed {
                parameters: vec![TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID],
                columns: vec![INT8_OID],
                rows: vec![vec![int8_cell(LIMIT)]],
            }
        } else {
            Reply::Done
        }
    })
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_raises_an_answered_number_and_without_events_says_that_none_can_rise() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (mut fake, ca_pem) = fake_with(table_handler()).await?;
    let (door, port) = bound_port()?;
    let settings = write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?;
    let lines = commands_lines(dir.path())?;
    let with_events = format!("{lines}  {SETTING_EVENTS_SETTINGS}: {}\n", settings.display());
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "commands, events", &with_events)?;
    let double = store_double(door, "sensitive", LIMIT);
    let mut running = guarded_start(&module_file)?;
    let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
    tokio::task::block_in_place(|| address_of(&mut reader))?;
    let write = timeout(HANG_GUARD, written(&mut fake.statements)).await?.ok_or("no write")?;
    assert_eq!(write, format!("PARAMS {TENANT}|{AGENT}|sensitive|{LIMIT}"));
    let requests = tokio::task::block_in_place(|| double.join()).map_err(|_panic| "the store double failed")??;
    assert_eq!(requests.len(), TWO);
    drop(running);
    let alone = write_site(dir.path(), fake.port, &ca_pem, "commands", &lines)?;
    let said = tokio::task::block_in_place(|| start_lines(&alone))?;
    assert_eq!(said.iter().filter(|line| line.contains(NO_EVENTS)).count(), 1, "{said:?}");
    Ok(())
}


/// A ClickHouse double that answers every settings check, then holds the first `PLACES` reads until it is told to answer them, each with an empty page.
fn holding_store(listener: TcpListener, held: Sender<()>, release: Receiver<()>) -> std::thread::JoinHandle<std::io::Result<()>> {
    std::thread::spawn(move || {
        let mut reads = Vec::with_capacity(PLACES);
        for _connection in 0..PLACES * TWO {
            let mut stream = accept_guarded(&listener).or_else(|_late| accept_guarded(&listener))?;
            if read_request(&mut stream)?.contains("`system`.`settings`") {
                respond(&mut stream, format!("{}\n", CLEAN_NAMES.join("\n")).as_bytes())?;
            } else {
                reads.push(stream);
                held.send(()).map_err(std::io::Error::other)?;
            }
        }
        release.recv_timeout(HANG_GUARD).map_err(std::io::Error::other)?;
        reads.iter_mut().try_for_each(|stream| respond(stream, b""))
    })
}


/// The round of the served program holds one of the places of `events`, so of `PLACES` reads of the route one is refused; with places of its own, none would be.
#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_gives_the_tick_and_the_routes_one_budget() -> TestResult {
    let dir = tempfile::tempdir()?;
    seed_accounts(&config_in(&dir)?)?;
    let (fake, ca_pem) = fake_with(table_handler()).await?;
    let (door, port) = bound_port()?;
    let settings = write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?;
    let extra = format!("{}  {SETTING_EVENTS_SETTINGS}: {}\n", commands_lines(dir.path())?, settings.display());
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "commands, events", &extra)?;
    tokio::task::block_in_place(|| -> TestResult {
        let (held, reads_held) = channel();
        let (release, released) = channel();
        let store = holding_store(door, held, released);
        let mut running = guarded_start(&module_file)?;
        let mut reader = BufReader::new(running.child.stdout.take().ok_or("no stdout")?);
        let address = address_of(&mut reader)?;
        reads_held.recv_timeout(HANG_GUARD)?;
        let asked = serde_json::json!({"username": READER, "password": PASSWORD}).to_string();
        let (_status, payload) = http(address, "POST", "/auth/login", None, &asked)?;
        let session: serde_json::Value = serde_json::from_str(&payload)?;
        let token = session.get("token").and_then(serde_json::Value::as_str).ok_or("no token")?.to_owned();
        let (answered, answers) = channel();
        for _reader in 0..PLACES {
            let (told, bearer) = (answered.clone(), token.clone());
            std::thread::spawn(move || {
                told.send(
                    http(address, "GET", "/events/search", Some(&bearer), "")
                        .ok()
                        .map(|(status, _page)| status),
                )
            });
        }
        let first = answers.recv_timeout(HANG_GUARD)?;
        release.send(())?;
        assert_eq!(first, Some(STATUS_UNAVAILABLE), "one read of the route finds no place left");
        let others: Vec<Option<u16>> = (1..PLACES).filter_map(|_other| answers.recv_timeout(HANG_GUARD).ok()).collect();
        assert_eq!(others, [Some(STATUS_OK); PLACES - 1]);
        store.join().map_err(|_panic| "the store double failed")??;
        Ok(())
    })
}
