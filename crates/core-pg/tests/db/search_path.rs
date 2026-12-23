use crate::drain;
use crate::fake::Reply;
use crate::migrate::committed;
use crate::query::client_with;
use crate::types::Handler;
use core_pg::error::PgError;
use core_pg::migrate::{
    check_search_paths, cut_signature, cut_sql, digest_of, functions_sql, migrate, migrate_now, migrate_plan, read_search_paths, real_pause,
    wait_for_search_paths, Migration, CUT_MARKER, MAX_APPLIED_ROWS, MAX_ROW_CHARS, MAX_SIGNATURE_CHARS,
};
use core_pg::types::{PauseFn, PauseFuture, SearchPathFuture};
use std::convert::Infallible;
use std::error::Error;
use std::future::{pending, ready};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{advance, pause, resume, sleep, timeout, Instant};
use tracing::dispatcher::set_default;
use tracing::Dispatch;


const DEADLINE: Duration = Duration::from_secs(30);


const NAMESPACE: &str = "store";


const GOOD: &str = "search_path=pg_catalog, public, pg_temp";


const SHORT_BAD: usize = 144;


const LONG_BAD: usize = 300;


const EXPECTED_SQL: &str = "\
    SELECT CASE WHEN pg_catalog.char_length(p.oid::pg_catalog.regprocedure::pg_catalog.text) \
    OPERATOR(pg_catalog.>) 256 THEN pg_catalog.left(p.oid::pg_catalog.regprocedure::pg_catalog.text, 255) \
    OPERATOR(pg_catalog.||) '…' ELSE p.oid::pg_catalog.regprocedure::pg_catalog.text END, CASE WHEN \
    pg_catalog.char_length(coalesce((SELECT s FROM pg_catalog.unnest(p.proconfig) AS s WHERE \
    pg_catalog.starts_with(s, 'search_path=') LIMIT 1), '')) OPERATOR(pg_catalog.>) 256 THEN \
    pg_catalog.left(coalesce((SELECT s FROM pg_catalog.unnest(p.proconfig) AS s WHERE pg_catalog.starts_with(s, \
    'search_path=') LIMIT 1), ''), 255) OPERATOR(pg_catalog.||) '…' ELSE coalesce((SELECT s FROM \
    pg_catalog.unnest(p.proconfig) AS s WHERE pg_catalog.starts_with(s, 'search_path=') LIMIT 1), '') END FROM \
    pg_catalog.pg_proc p WHERE p.pronamespace OPERATOR(pg_catalog.=) 'public'::pg_catalog.regnamespace AND \
    p.prokind OPERATOR(pg_catalog.=) ANY (ARRAY['f'::pg_catalog.\"char\", 'p'::pg_catalog.\"char\"]) AND NOT EXISTS \
    (SELECT 1 FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_extension x ON x.oid OPERATOR(pg_catalog.=) \
    d.refobjid WHERE d.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass AND d.objid \
    OPERATOR(pg_catalog.=) p.oid AND d.refclassid OPERATOR(pg_catalog.=) \
    'pg_catalog.pg_extension'::pg_catalog.regclass AND d.deptype OPERATOR(pg_catalog.=) 'e'::pg_catalog.\"char\" AND \
    x.extowner OPERATOR(pg_catalog.<>) (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname \
    OPERATOR(pg_catalog.=) current_user)) ORDER BY 1 LIMIT 10001";


const MANY: usize = 25;


const NAMED: usize = 20;


const FIRST: Migration = Migration {
    version: "0001_init",
    sql: "SELECT 1;",
};


fn function(signature: &str, setting: &str) -> Vec<String> {
    vec![signature.to_owned(), setting.to_owned()]
}


fn handler(applied: bool, functions: Reply) -> Handler {
    handler_of(applied, move || functions.clone())
}


fn handler_of(applied: bool, functions: impl Fn() -> Reply + Send + Sync + 'static) -> Handler {
    committed(Arc::new(move |sql| {
        if sql.contains("information_schema.columns") {
            Reply::Rows(vec![vec!["namespace".to_owned()]])
        } else if sql.contains("FROM public.schema_migrations") {
            Reply::Rows(if applied {
                vec![vec![NAMESPACE.to_owned(), FIRST.version.to_owned(), digest_of(FIRST.sql)]]
            } else {
                Vec::new()
            })
        } else if sql.contains("FROM pg_catalog.pg_proc") {
            functions()
        } else {
            Reply::Done
        }
    }))
}


/// The pending migration creates the unpinned function: clean until its record is inserted, then bad for `bad_reads` reads.
fn unpinned_by_the_migration(bad_reads: usize) -> Handler {
    let recorded = Arc::new(AtomicBool::new(false));
    let seen = AtomicUsize::new(0);
    let inserted = Arc::clone(&recorded);
    let inner = handler_of(false, move || {
        let bad = inserted.load(Ordering::SeqCst) && seen.fetch_add(1, Ordering::SeqCst) < bad_reads;
        let setting = if bad { "" } else { GOOD };
        Reply::Rows(vec![function("f(text)", setting)])
    });
    Arc::new(move |sql| {
        if sql.contains("INSERT INTO public.schema_migrations") {
            recorded.store(true, Ordering::SeqCst);
        }
        inner(sql)
    })
}


async fn run(applied: bool, functions: Reply) -> Result<Result<Vec<String>, PgError>, Box<dyn Error>> {
    let (client, _fake, _dir) = client_with(handler(applied, functions)).await?;
    Ok(migrate_now(&client, NAMESPACE, &[FIRST], DEADLINE).await)
}


#[tokio::test]
async fn no_function_and_a_compliant_function_start() -> Result<(), Box<dyn Error>> {
    assert_eq!(run(false, Reply::Rows(Vec::new())).await??, ["0001_init"]);
    assert_eq!(run(false, Reply::Rows(vec![function("f(text)", GOOD)])).await??, ["0001_init"]);
    Ok(())
}


#[tokio::test]
async fn a_function_without_pg_temp_is_refused_named_by_signature() -> Result<(), Box<dyn Error>> {
    let result = run(false, Reply::Rows(vec![function("f(text)", "search_path=pg_catalog, public")])).await?;
    let error = result.err().ok_or("expected a refusal")?;
    assert!(matches!(&error, PgError::FunctionSearchPath { total: 1, functions } if functions == "f(text)"));
    assert!(error.to_string().contains("any module"), "{error}");
    Ok(())
}


#[tokio::test]
async fn the_check_runs_when_no_migration_is_pending() -> Result<(), Box<dyn Error>> {
    let result = run(true, Reply::Rows(vec![function("g(int4)", "")])).await?;
    assert!(matches!(result, Err(PgError::FunctionSearchPath { total: 1, .. })));
    assert!(run(true, Reply::Rows(vec![function("g(int4)", GOOD)])).await??.is_empty());
    Ok(())
}


#[tokio::test]
async fn only_the_canonical_text_passes() -> Result<(), Box<dyn Error>> {
    let forms = [
        "search_path=pg_catalog, public, pg_temp, extra",
        "search_path=pg_catalog, pg_temp, public",
        "search_path=pg_catalog, public, \"pg_temp\"",
        "search_path=pg_catalog,  public, pg_temp",
        "search_path=public, pg_temp",
        "enable_sort=off",
        "",
    ];
    forms.iter().for_each(|form| {
        let result = check_search_paths(&[("f()".to_owned(), (*form).to_owned())]);
        assert!(matches!(result, Err(PgError::FunctionSearchPath { .. })), "{form}");
    });
    assert!(check_search_paths(&[("f()".to_owned(), GOOD.to_owned())]).is_ok());
    Ok(())
}


#[tokio::test]
async fn twenty_five_bad_functions_name_twenty_and_count_all() -> Result<(), Box<dyn Error>> {
    let rows: Vec<Vec<String>> = (0..MANY).map(|index| function(&format!("f{index:02}()"), "")).collect();
    let result = run(false, Reply::Rows(rows)).await?;
    assert!(matches!(&result, Err(PgError::FunctionSearchPath { total, functions })
        if *total == MANY && functions.split(", ").count() == NAMED && functions.contains("f19()") && !functions.contains("f20()")));
    Ok(())
}


#[tokio::test]
async fn a_hostile_signature_is_escaped_and_cut() -> Result<(), Box<dyn Error>> {
    let hostile = format!("\u{1b}[31m{}", "x".repeat(MAX_APPLIED_ROWS));
    let result = check_search_paths(&[(hostile, String::new())]);
    assert!(matches!(&result, Err(PgError::FunctionSearchPath { functions, .. })
        if !functions.contains('\u{1b}') && functions.chars().count() < MAX_APPLIED_ROWS));
    Ok(())
}


#[tokio::test]
async fn a_signature_over_the_limit_keeps_its_prefix_and_ends_with_the_marker() -> Result<(), Box<dyn Error>> {
    let cases = [SHORT_BAD, MAX_ROW_CHARS, LONG_BAD].map(|length| "a".repeat(length));
    let cut: Vec<String> = cases.iter().map(|signature| cut_signature(signature)).collect();
    assert!(cut
        .iter()
        .all(|text| text.chars().count() == MAX_SIGNATURE_CHARS && text.ends_with(CUT_MARKER)));
    assert!(cut.iter().all(|text| text.starts_with(&"a".repeat(MAX_SIGNATURE_CHARS - 1))));
    let exact = "b".repeat(MAX_SIGNATURE_CHARS);
    assert_eq!(cut_signature(&exact), exact);
    let named = check_search_paths(&[("c".repeat(SHORT_BAD), String::new())]);
    assert!(matches!(&named, Err(PgError::FunctionSearchPath { functions, .. }) if functions.ends_with(CUT_MARKER)));
    Ok(())
}


#[tokio::test]
async fn a_malformed_row_and_too_many_rows_are_errors() -> Result<(), Box<dyn Error>> {
    let (client, _fake, _dir) = client_with(handler(true, Reply::IntRows(vec![1]))).await?;
    assert!(read_search_paths(&client, DEADLINE).await.is_err());
    let rows = vec![function("f()", GOOD); MAX_APPLIED_ROWS + 1];
    let (second, _other, _second_dir) = client_with(handler(true, Reply::Rows(rows))).await?;
    assert!(matches!(read_search_paths(&second, DEADLINE).await, Err(PgError::TooManyRecords { .. })));
    Ok(())
}


#[tokio::test]
async fn the_query_reads_public_functions_outside_extensions_in_the_same_connection() -> Result<(), Box<dyn Error>> {
    let (client, mut fake, _dir) = client_with(handler(true, Reply::Rows(Vec::new()))).await?;
    assert!(migrate(&client, NAMESPACE, &[FIRST], DEADLINE).await?.is_empty());
    let sql = functions_sql();
    assert!(drain(&mut fake.statements).iter().any(|statement| statement == &sql));
    assert!(sql.contains("'public'::pg_catalog.regnamespace") && sql.contains("pg_catalog.pg_extension") && sql.contains("LIMIT 10001"));
    Ok(())
}


#[tokio::test]
async fn the_whole_statement_is_pinned_so_every_qualification_is_a_failing_mutant() -> Result<(), Box<dyn Error>> {
    assert_eq!(functions_sql(), EXPECTED_SQL);
    Ok(())
}


#[tokio::test]
async fn a_cut_row_ends_with_a_visible_marker() -> Result<(), Box<dyn Error>> {
    let sql = cut_sql("x");
    assert!(sql.contains("pg_catalog.char_length(x) OPERATOR(pg_catalog.>) 256") && sql.contains("pg_catalog.left(x, 255)"));
    assert!(sql.contains("OPERATOR(pg_catalog.||) '…' ELSE x END"));
    Ok(())
}


const HOUR_SECONDS: u64 = 3600;


const HOUR: Duration = Duration::from_secs(HOUR_SECONDS);


const PAUSE: Duration = Duration::from_secs(5);


const HOUR_READS: usize = 721;


const SLOW_READ: Duration = Duration::from_secs(60);


const SLOW_READS: usize = 56;


const SLOW_SECONDS: u64 = 3635;


const SLOW_END: Duration = Duration::from_secs(SLOW_SECONDS);


const EXACT_READ: Duration = Duration::from_secs(98);


const EXACT_READS: usize = 35;


const REPAIRED_READ: usize = 4;


const REPAIRED_END: Duration = Duration::from_secs(15);


const LOGGED_READS: usize = 25;


const LOGGED_LINES: usize = 3;


const TWO_READS: usize = 2;


/// Lets a start that does not pause read again before the clock moves; a start that pauses passes whatever this lasts.
const BEFORE_THE_CLOCK_MOVES: Duration = Duration::from_secs(1);


const HANG_GUARD: Duration = Duration::from_secs(60);


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


struct Waited {
    result: Result<(), PgError>,
    reads: usize,
    elapsed: Duration,
}


struct Capture {
    text: Arc<Mutex<String>>,
    waiting: Arc<Notify>,
}


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let line = String::from_utf8_lossy(bytes);
        self.text.lock().unwrap_or_else(PoisonError::into_inner).push_str(&line);
        if line.contains("not started") {
            self.waiting.notify_one();
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Dispatch, Arc<Mutex<String>>, Arc<Notify>) {
    LazyLock::force(&ANCHOR);
    let text = Arc::new(Mutex::new(String::new()));
    let waiting = Arc::new(Notify::new());
    let (shared_text, shared_waiting) = (Arc::clone(&text), Arc::clone(&waiting));
    let writer = move || Capture {
        text: Arc::clone(&shared_text),
        waiting: Arc::clone(&shared_waiting),
    };
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(writer).finish());
    (dispatch, text, waiting)
}


fn text_of(text: &Mutex<String>) -> String {
    text.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn refused(signature: &str) -> Result<(), PgError> {
    check_search_paths(&[(signature.to_owned(), String::new())])
}


fn clean_from(first_clean: usize) -> impl Fn(usize) -> Result<(), PgError> + Send + Sync {
    move |read| if read < first_clean { refused("f()") } else { Ok(()) }
}


fn frozen_pause(_length: Duration) -> PauseFuture {
    Box::pin(ready(()))
}


async fn waited(answer: impl Fn(usize) -> Result<(), PgError> + Send + Sync, cost: Option<Duration>, pause_with: PauseFn) -> Waited {
    let started = Instant::now();
    let mut reads = 0;
    let mut read = || -> SearchPathFuture<'_> {
        reads += 1;
        let outcome = answer(reads);
        Box::pin(async move {
            if let Some(length) = cost {
                sleep(length).await;
            }
            outcome
        })
    };
    let result = wait_for_search_paths(NAMESPACE, &mut read, pause_with).await;
    Waited {
        result,
        reads,
        elapsed: started.elapsed(),
    }
}


#[tokio::test(start_paused = true)]
async fn an_unrepaired_function_ends_the_wait_at_the_deadline_by_name() -> Result<(), Box<dyn Error>> {
    let end = waited(|_read| refused("f(text)"), None, real_pause).await;
    assert_eq!((end.reads, end.elapsed), (HOUR_READS, HOUR));
    let error = end.result.err().ok_or("expected a refusal")?;
    assert!(matches!(&error, PgError::SearchPathWait { seconds: HOUR_SECONDS, total: 1, functions } if functions == "f(text)"));
    assert_eq!(
        error.to_string(),
        "after 3600 s, 1 function(s) of any module in public still lack exactly `SET search_path = pg_catalog, public, pg_temp`: f(text)"
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn slow_reads_count_against_the_deadline() -> Result<(), Box<dyn Error>> {
    let end = waited(|_read| refused("f()"), Some(SLOW_READ), real_pause).await;
    assert_eq!((end.reads, end.elapsed), (SLOW_READS, SLOW_END));
    assert!(matches!(end.result, Err(PgError::SearchPathWait { seconds: SLOW_SECONDS, .. })));
    let exact = waited(|_read| refused("f()"), Some(EXACT_READ), real_pause).await;
    assert_eq!((exact.reads, exact.elapsed), (EXACT_READS, HOUR));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_clock_that_does_not_move_still_ends() -> Result<(), Box<dyn Error>> {
    let end = waited(|_read| refused("f()"), None, frozen_pause).await;
    assert_eq!((end.reads, end.elapsed), (HOUR_READS, Duration::ZERO));
    assert!(matches!(end.result, Err(PgError::SearchPathWait { seconds: 0, .. })));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_repair_ends_the_wait_at_the_next_read() -> Result<(), Box<dyn Error>> {
    let first = waited(clean_from(1), None, real_pause).await;
    assert_eq!((first.reads, first.elapsed), (1, Duration::ZERO));
    first.result?;
    let early = waited(clean_from(REPAIRED_READ), None, real_pause).await;
    assert_eq!((early.reads, early.elapsed), (REPAIRED_READ, REPAIRED_END));
    early.result?;
    let last = waited(clean_from(HOUR_READS), None, real_pause).await;
    assert_eq!((last.reads, last.elapsed), (HOUR_READS, HOUR));
    last.result?;
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_changing_list_does_not_restart_the_deadline() -> Result<(), Box<dyn Error>> {
    let end = waited(|read| refused(&format!("f{read}()")), None, real_pause).await;
    assert_eq!((end.reads, end.elapsed), (HOUR_READS, HOUR));
    assert!(matches!(&end.result, Err(PgError::SearchPathWait { functions, .. }) if functions == "f721()"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn another_error_while_waiting_is_returned_at_once() -> Result<(), Box<dyn Error>> {
    let stopped = |read| {
        if read == 1 {
            refused("f()")
        } else {
            Err(PgError::Server {
                code: "57P01".to_owned(),
                class: "operator intervention",
            })
        }
    };
    let server = waited(stopped, None, real_pause).await;
    assert_eq!((server.reads, server.elapsed), (TWO_READS, PAUSE));
    assert!(matches!(&server.result, Err(PgError::Server { code, .. }) if code == "57P01"));
    let crowded = |read| {
        if read == 1 {
            refused("f()")
        } else {
            Err(PgError::TooManyRecords { limit: MAX_APPLIED_ROWS })
        }
    };
    let many = waited(crowded, None, real_pause).await;
    assert_eq!((many.reads, many.elapsed), (TWO_READS, PAUSE));
    assert!(matches!(many.result, Err(PgError::TooManyRecords { limit: MAX_APPLIED_ROWS })));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_wait_is_logged_once_a_minute_and_its_end_once() -> Result<(), Box<dyn Error>> {
    let (dispatch, text, _waiting) = capture();
    let _guard = set_default(&dispatch);
    let answer = |read| if read < LOGGED_READS { refused("\u{1b}[31m\nforged()") } else { Ok(()) };
    waited(answer, None, real_pause).await.result?;
    let log = text_of(&text);
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), LOGGED_LINES, "{log}");
    assert!(!log.contains('\u{1b}'), "{log:?}");
    let warned = "not started: waiting for these functions to be repaired, see the log of the service that owns them namespace=\"store\"";
    let named = "refusal=1 function(s) of any module in public lack exactly";
    [(0, " reads=1 "), (1, " reads=13 ")].iter().for_each(|(index, reads)| {
        let line = lines.get(*index).copied().unwrap_or("");
        assert!(line.contains("WARN") && line.contains(warned) && line.contains(reads), "{line}");
        assert!(line.contains(named) && line.contains("forged()"), "{line}");
    });
    let end = lines.last().copied().unwrap_or("");
    assert!(
        end.contains("INFO") && end.contains("function search paths repaired, starting namespace=\"store\" reads=25 waited_secs=120"),
        "{end}"
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_first_clean_read_logs_nothing_and_a_failed_wait_never_says_repaired() -> Result<(), Box<dyn Error>> {
    let (dispatch, text, _waiting) = capture();
    let _guard = set_default(&dispatch);
    waited(clean_from(1), None, real_pause).await.result?;
    assert_eq!(text_of(&text), "");
    let end = waited(|_read| refused("f()"), None, real_pause).await;
    assert!(end.result.is_err());
    let log = text_of(&text);
    assert!(log.contains("not started") && !log.contains("starting"), "{log}");
    Ok(())
}


#[tokio::test]
async fn migrate_waits_and_starts_after_the_repair() -> Result<(), Box<dyn Error>> {
    let (dispatch, text, waiting) = capture();
    let _guard = set_default(&dispatch);
    let (client, mut fake, _dir) = client_with(unpinned_by_the_migration(1)).await?;
    let embedded = [FIRST];
    let starting = migrate(&client, NAMESPACE, &embedded, DEADLINE);
    let moving = async {
        waiting.notified().await;
        sleep(BEFORE_THE_CLOCK_MOVES).await;
        pause();
        advance(PAUSE).await;
        resume();
        pending::<Infallible>().await
    };
    let applied = timeout(HANG_GUARD, async {
        tokio::select! {
            applied = starting => applied,
            never = moving => match never {},
        }
    })
    .await?;
    assert_eq!(applied?, ["0001_init"]);
    let sql = functions_sql();
    let statements = drain(&mut fake.statements);
    assert_eq!(statements.iter().filter(|statement| *statement == &sql).count(), TWO_READS);
    assert_eq!(statements.last(), Some(&sql));
    let log = text_of(&text);
    assert!(
        log.contains("function search paths repaired, starting namespace=\"store\" reads=2"),
        "{log}"
    );
    assert!(!log.contains("waited_secs=0"), "{log}");
    Ok(())
}


#[tokio::test]
async fn migrate_now_refuses_at_the_first_read() -> Result<(), Box<dyn Error>> {
    let (client, mut fake, _dir) = client_with(unpinned_by_the_migration(usize::MAX)).await?;
    let result = timeout(HANG_GUARD, migrate_now(&client, NAMESPACE, &[FIRST], DEADLINE)).await?;
    assert!(matches!(&result, Err(PgError::FunctionSearchPath { total: 1, functions }) if functions == "f(text)"));
    let sql = functions_sql();
    let statements = drain(&mut fake.statements);
    assert_eq!(statements.iter().filter(|statement| *statement == &sql).count(), 1);
    assert_eq!(statements.last(), Some(&sql));
    Ok(())
}


const OTHER: &str = "other";


const REPAIR: Migration = Migration {
    version: "0002_repair",
    sql: "SELECT 'repair';",
};


/// `f(text)` is bad until `REPAIR` is recorded; a statement that holds `failing` answers a server error.
fn repaired_by_the_plan(failing: &'static str) -> Handler {
    let repaired = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&repaired);
    let inner = handler_of(false, move || {
        let setting = if seen.load(Ordering::SeqCst) { GOOD } else { "" };
        Reply::Rows(vec![function("f(text)", setting)])
    });
    Arc::new(move |sql| {
        if sql.contains(failing) {
            Reply::Error("42501")
        } else {
            repaired.fetch_or(sql.contains(REPAIR.sql), Ordering::SeqCst);
            inner(sql)
        }
    })
}


#[tokio::test]
async fn a_plan_applies_every_namespace_before_its_one_check() -> Result<(), Box<dyn Error>> {
    let (client, mut fake, _dir) = client_with(repaired_by_the_plan("no such statement")).await?;
    let plan: &[(&str, &[Migration])] = &[(NAMESPACE, &[FIRST]), (OTHER, &[FIRST, REPAIR])];
    let applied = timeout(HANG_GUARD, migrate_plan(&client, plan, DEADLINE)).await??;
    let expected = [
        (NAMESPACE, vec![FIRST.version.to_owned()]),
        (OTHER, vec![FIRST.version.to_owned(), REPAIR.version.to_owned()]),
    ];
    assert_eq!(applied, expected);
    let sql = functions_sql();
    let statements = drain(&mut fake.statements);
    let inserts: Vec<bool> = statements
        .iter()
        .filter(|statement| statement.contains("INSERT INTO public.schema_migrations"))
        .map(|statement| statement.contains("('store', "))
        .collect();
    assert_eq!(inserts, [true, false, false]);
    assert_eq!(statements.iter().filter(|statement| *statement == &sql).count(), 1);
    assert_eq!(statements.last(), Some(&sql));
    Ok(())
}


#[tokio::test]
async fn a_plan_stops_at_its_first_error_and_reads_no_function() -> Result<(), Box<dyn Error>> {
    let (client, mut fake, _dir) = client_with(repaired_by_the_plan("('other', ")).await?;
    let plan: &[(&str, &[Migration])] = &[(NAMESPACE, &[FIRST]), (OTHER, &[FIRST]), ("third", &[REPAIR])];
    let result = timeout(HANG_GUARD, migrate_plan(&client, plan, DEADLINE)).await?;
    assert!(matches!(&result, Err(PgError::MigrationDenied { namespace, version }) if namespace == OTHER && version == FIRST.version));
    let statements = drain(&mut fake.statements);
    assert!(statements.iter().any(|statement| statement.contains("('store', ")));
    assert!(statements
        .iter()
        .all(|statement| !statement.contains("third") && statement != &functions_sql()));
    Ok(())
}


#[tokio::test]
async fn a_plan_that_repairs_nothing_waits_and_names_its_namespaces() -> Result<(), Box<dyn Error>> {
    let (dispatch, text, waiting) = capture();
    let _guard = set_default(&dispatch);
    let (client, _fake, _dir) = client_with(handler(true, Reply::Rows(vec![function("f(text)", "")]))).await?;
    let plan: &[(&str, &[Migration])] = &[(NAMESPACE, &[FIRST]), (OTHER, &[])];
    let starting = migrate_plan(&client, plan, DEADLINE);
    let served = timeout(HANG_GUARD, async {
        tokio::select! {
            result = starting => Some(result.map(|_applied| ())),
            () = waiting.notified() => None,
        }
    })
    .await?;
    assert!(served.is_none(), "{served:?}");
    let log = text_of(&text);
    assert!(log.contains("namespace=\"store,other\"") && log.contains("f(text)"), "{log}");
    Ok(())
}


#[tokio::test]
async fn an_empty_plan_still_checks_the_functions() -> Result<(), Box<dyn Error>> {
    let (client, mut fake, _dir) = client_with(handler(true, Reply::Rows(vec![function("f(text)", GOOD)]))).await?;
    assert!(migrate_plan(&client, &[], DEADLINE).await?.is_empty());
    assert_eq!(drain(&mut fake.statements).last(), Some(&functions_sql()));
    Ok(())
}


#[tokio::test]
async fn a_plan_whose_function_read_fails_is_refused() -> Result<(), Box<dyn Error>> {
    let (client, _fake, _dir) = client_with(handler(true, Reply::Error("42501"))).await?;
    let result = timeout(HANG_GUARD, migrate_plan(&client, &[(NAMESPACE, &[FIRST])], DEADLINE)).await?;
    assert!(matches!(&result, Err(PgError::Server { code, .. }) if code == "42501"));
    Ok(())
}
