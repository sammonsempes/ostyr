#![cfg(unix)]


#[path = "common/loader.rs"]
mod loader;
#[path = "common/process.rs"]
mod process;
#[path = "common/service/types.rs"]
mod service_types;
#[path = "common/types.rs"]
mod types;


use alerts::store::INSERT_SQL;
use core_config::thread::spawn_job_named;
use intel_feeds::retro_store::new_runtime;
use intel_feeds::retro_thread::{RetroEdges, RETRO_STALL_SECONDS};
use intel_feeds::serve::{run_service, LoopEnd, ServiceEdges, ServiceError};
use intel_feeds::types::StopWaitFn;
use loader::{read_request, reply_body};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{start as start_fake, Fake, Mode, Reply};
use process::{signal, start, wait_exit, wait_for, HANG_GUARD};
use rcgen::SanType;
use rustix::process::{getpid, kill_process, Signal};
use service_types::{Problem, Script};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::OpenOptionsExt;
use std::panic::resume_unwind;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::{park_timeout, sleep, spawn};
use std::time::{Duration, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use time::macros::datetime;
use time::OffsetDateTime;
use tokio::runtime::Runtime;
use tracing::dispatcher::{with_default, Dispatch};
use types::TestResult;


const NOW: OffsetDateTime = datetime!(2026-11-03 12:00:00 UTC);


const PASSWORD_MODE: u32 = 0o600;


const PG_PASSWORD: &str = "RETROSVC-61fd2b0c";


const WRONG_PASSWORD: &str = "WRONGPW-0a7be4";


const HOSTILE: &str = "\u{1b}[31mHOSTILEMARK-3c9d";


const FAKE_ERROR_TEXT: &str = "secret-parameter-text";


const SQLSTATE: &str = "XX000";


const INDICATOR: &str = "203.0.113.0/24";


const RULE: &str = "intel.retro_match.ip";


const IGNORED_ENCODED: &str = "&param_ignored=%5B%27%3A%3Affff%3A82.64.12.0%2F120%27%5D";


const SETTINGS_TABLE: &str = "`system`.`settings`";


const CLEAN_NAMES: &str = "readonly\nmax_result_rows\ntimeout_overflow_mode\ntimeout_overflow_mode_leaf\nread_overflow_mode\n\
    read_overflow_mode_leaf\ngroup_by_overflow_mode\nresult_overflow_mode\nsort_overflow_mode\nset_overflow_mode\ndistinct_overflow_mode\n\
    join_overflow_mode\ntransfer_overflow_mode\nlimit\noffset\nadditional_result_filter\nfilter\nadditional_table_filters\ndate_time_output_format\n";


const ROW: &str = r#"{"indicator":"203.0.113.0/24","feed":"feed-one","tlp":"amber","matched_ip":"::ffff:203.0.113.9","direction":"destination","host":"web-1","host_was_cut":0,"entity_source":"web-1","entity_mixed":0,"event_day":"2026-11-03","foreign":0,"matches":3,"first_time":1793664060,"last_time":1793664120,"day_groups":1,"indicators_matched":1}"#;


const MAX_REQUESTS: usize = 10_000;


const REQUESTS_PER_ROUND: usize = 5;


const PARK: Duration = Duration::from_millis(5);


const AN_HOUR: Duration = Duration::from_secs(3_600);


const RETRY_SECONDS: i64 = 60;


const TWO_HOURS_SECONDS: i64 = 7_200;


const SETTLE: Duration = Duration::from_millis(300);


const LOG_POLL: Duration = Duration::from_millis(10);


const MAX_LOG_POLLS: usize = 12_000;


const SECOND: usize = 2;


const THIRD: usize = 3;


const FOURTH: usize = 4;


const FIFTH: usize = 5;


const SIXTH: usize = 6;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Copy, PartialEq, Eq)]
enum Reader {
    Good,
    Hostile,
}


/// What every double of one test shares: what was seen, what is held and the hand-moved clocks.
struct State {
    reader: Reader,
    requests: Vec<String>,
    parks: usize,
    insert_held: bool,
    insert_refused: bool,
    inserts: usize,
    feeds_wait: bool,
    now: OffsetDateTime,
    uptime: Duration,
}


struct Board {
    state: Mutex<State>,
    changed: Condvar,
}


fn look(board: &Board) -> MutexGuard<'_, State> {
    board.state.lock().unwrap_or_else(PoisonError::into_inner)
}


fn change(board: &Board, edit: impl FnOnce(&mut State)) {
    edit(&mut look(board));
    board.changed.notify_all();
}


fn wait_until(board: &Board, reached: impl Fn(&State) -> bool) -> TestResult {
    let (_state, waited) = board
        .changed
        .wait_timeout_while(look(board), HANG_GUARD, |state| !reached(state))
        .unwrap_or_else(PoisonError::into_inner);
    if waited.timed_out() {
        Err("hang guard: the awaited event never came".into())
    } else {
        Ok(())
    }
}


fn rounds(state: &State) -> usize {
    state.requests.iter().filter(|request| request.contains(SETTINGS_TABLE)).count()
}


/// The thread waits again after round `number`: its outcome is recorded by then.
fn after_round(board: &Board, number: usize) -> TestResult {
    wait_until(board, |state| rounds(state) >= number)?;
    let parks = look(board).parks;
    wait_until(board, |state| state.parks > parks)
}


struct Rig {
    dir: TempDir,
    beats: TempDir,
    fake: Fake,
    board: Arc<Board>,
    settings: PathBuf,
    _runtime: Runtime,
}


fn reader_answer(board: &Board, request: &str) -> (&'static str, String) {
    if look(board).reader == Reader::Hostile {
        ("500 Internal Server Error", HOSTILE.to_owned())
    } else if request.contains(SETTINGS_TABLE) {
        ("200 OK", CLEAN_NAMES.to_owned())
    } else if request.contains("SELECT dictGet(") {
        ("200 OK", format!("{ROW}\n"))
    } else {
        ("200 OK", "0\n".to_owned())
    }
}


fn answer(mut stream: TcpStream, reply: &dyn Fn(&str) -> (&'static str, String)) -> io::Result<()> {
    let request = read_request(&mut stream)?;
    let (status, body) = reply(&request);
    stream.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
}


/// Answers every request on its own listener until the test process ends.
fn listen(reply: impl Fn(&str) -> (&'static str, String) + Send + 'static) -> io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    spawn(move || {
        listener.incoming().take(MAX_REQUESTS).flatten().for_each(|stream| {
            if let Err(error) = answer(stream, &reply) {
                tracing::debug!(%error, "request not answered");
            }
        });
    });
    Ok(port)
}


fn write_password(at: &Path, text: &str) -> io::Result<()> {
    let staging = at.join("pg.new");
    let mut file = OpenOptions::new().write(true).create_new(true).mode(PASSWORD_MODE).open(&staging)?;
    writeln!(file, "{text}")?;
    fs::rename(staging, at.join("pg.pw"))
}


fn section(dir: &TempDir, user: &str, port: u16) -> String {
    format!(
        "url: http://127.0.0.1:{port}\n    user: {user}\n    password_file: {}/ch.pw\n    database: d\n    table: t\n    dictionary: dd\n    tenant: tenant-a\n",
        dir.path().display()
    )
}


/// A hold set before the insert keeps the server's answer, and with it the round, until the test releases it.
fn store_answer(board: &Board, sql: &str) -> Reply {
    if sql.contains(INSERT_SQL) {
        change(board, |state| state.inserts += 1);
        let released = wait_until(board, |state| !state.insert_held).is_ok();
        tracing::debug!(released, "insert answered");
        if look(board).insert_refused {
            Reply::Error(SQLSTATE)
        } else {
            Reply::Rows(vec![vec!["1".to_owned()]])
        }
    } else {
        Reply::Done
    }
}


fn rig() -> Result<Rig, Problem> {
    let (dir, beats) = (tempdir()?, tempdir()?);
    let board = Arc::new(Board {
        state: Mutex::new(State {
            reader: Reader::Good,
            requests: Vec::new(),
            parks: 0,
            insert_held: false,
            insert_refused: false,
            inserts: 0,
            feeds_wait: false,
            now: NOW,
            uptime: Duration::ZERO,
        }),
        changed: Condvar::new(),
    });
    let seen = Arc::clone(&board);
    let reader = listen(move |request| {
        change(&seen, |state| state.requests.push(request.to_owned()));
        reader_answer(&seen, request)
    })?;
    let loader = listen(|request| ("200 OK", reply_body(request)))?;
    let runtime = Runtime::new()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let stored = Arc::clone(&board);
    let fake = runtime.block_on(start_fake(
        Mode::Tls(pki.server),
        PG_PASSWORD,
        Arc::new(move |sql| store_answer(&stored, sql)),
    ))?;
    let at = dir.path().display().to_string();
    write_password(dir.path(), PG_PASSWORD)?;
    fs::write(dir.path().join("pg.ca"), pki.ca_pem)?;
    let mut clickhouse_password = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PASSWORD_MODE)
        .open(dir.path().join("ch.pw"))?;
    writeln!(clickhouse_password, "clickhouse-password")?;
    fs::write(dir.path().join("good.txt"), "192.0.2.1\n")?;
    fs::write(
        dir.path().join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: intel\npassword_file: {at}/pg.pw\nca_file: {at}/pg.ca\n",
            fake.port
        ),
    )?;
    fs::write(
        dir.path().join("feeds.yaml"),
        format!(
            "feeds:\n  - name: good\n    format: crowdsec\n    path: good.txt\n    ttl_seconds: 4000000000\nclickhouse:\n    {}retro:\n  reader:\n    {}  \
             events_database: d\n  events_table: events\n  interval_seconds: 60\n  window_seconds: 600\n  pg_settings: {at}/pg.yaml\n  \
             ignore_networks:\n    - 82.64.12.0/24\n",
            section(&dir, "ostyr", loader),
            section(&dir, "reader", reader)
        ),
    )?;
    let settings = dir.path().join("settings.yaml");
    let rig = Rig {
        dir,
        beats,
        fake,
        board,
        settings,
        _runtime: runtime,
    };
    write_settings(&rig, true)?;
    Ok(rig)
}


fn write_settings(rig: &Rig, beating: bool) -> io::Result<()> {
    let at = rig.dir.path().display().to_string();
    let heartbeat = if beating {
        format!("heartbeat_file: {}\n", beat(rig).display())
    } else {
        String::new()
    };
    fs::write(
        &rig.settings,
        format!(
            "feeds_file: {at}/feeds.yaml\naudit_file: {at}/audit.jsonl\ninterval_seconds: 3600\nretro_state_file: {}\n{heartbeat}",
            state_file(rig).display()
        ),
    )
}


fn beat(rig: &Rig) -> PathBuf {
    rig.beats.path().join("beat")
}


fn state_file(rig: &Rig) -> PathBuf {
    rig.dir.path().join("retro.state")
}


fn args(rig: &Rig) -> Vec<String> {
    vec![rig.settings.display().to_string()]
}


/// Sets the date of the heartbeat file back; it may not exist yet.
fn age(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(PASSWORD_MODE)
        .open(path)?
        .set_modified(UNIX_EPOCH)
}


fn touched(path: &Path) -> io::Result<bool> {
    Ok(File::open(path)?.metadata()?.modified()? > UNIX_EPOCH)
}


fn statements(rig: &mut Rig) -> Vec<String> {
    std::iter::from_fn(|| rig.fake.statements.try_recv().ok()).collect()
}


fn count_of(seen: &[String], text: &str) -> usize {
    seen.iter().filter(|line| line.contains(text)).count()
}


#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn text_of(captured: &Captured) -> String {
    String::from_utf8_lossy(&captured.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
}


fn park_on(board: &Arc<Board>, most: Duration) -> RetroEdges {
    let (clock, uptime, parked) = (Arc::clone(board), Arc::clone(board), Arc::clone(board));
    RetroEdges {
        clock: Arc::new(move || look(&clock).now),
        uptime: Arc::new(move || look(&uptime).uptime),
        park: Arc::new(move |_left| {
            change(&parked, |state| state.parks += 1);
            park_timeout(most);
        }),
        runtime: new_runtime,
        spawn: spawn_job_named,
    }
}


/// Runs the whole service in this process: `script` is the wait of the feed loop, called with the number of the pause step; its error ends the service and the test.
fn play(rig: &Rig, retro: RetroEdges, captured: &Captured, script: Arc<Script>) -> Result<LoopEnd, Problem> {
    let problem = Arc::new(Mutex::new(None));
    let (steps, told) = (Arc::new(Mutex::<usize>::default()), Arc::clone(&problem));
    let feeds = Arc::clone(&rig.board);
    let edges = ServiceEdges {
        clock: Arc::new(move || {
            if look(&feeds).feeds_wait {
                let waited = after_round(&feeds, 1).is_ok();
                tracing::debug!(waited, "feed round held");
            }
            NOW
        }),
        open_stop: Arc::new(move || {
            let (count, failure, played) = (Arc::clone(&steps), Arc::clone(&told), Arc::clone(&script));
            let wait: Box<StopWaitFn<'static>> = Box::new(move |_left| {
                let mut step = count.lock().unwrap_or_else(PoisonError::into_inner);
                let outcome = played(*step);
                *step += 1;
                outcome.unwrap_or_else(|error| {
                    *failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(format!("step {}: {error}", *step - 1));
                    true
                })
            });
            Ok((wait, None))
        }),
        retro,
    };
    let writer = captured.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    LazyLock::force(&ANCHOR);
    let ended = with_default(&dispatch, || run_service(&args(rig), &edges))?;
    let failure = problem.lock().unwrap_or_else(PoisonError::into_inner).take();
    failure.map_or(Ok(ended), |text| Err(text.into()))
}


fn expect(found: bool, what: &str) -> TestResult {
    if found {
        Ok(())
    } else {
        Err(what.into())
    }
}


fn lines_with(log: &str, text: &str) -> usize {
    log.lines().filter(|line| line.contains(text)).count()
}


#[test]
fn a_match_becomes_one_alert_of_the_tenant_and_the_operator_networks_reach_the_query() -> TestResult {
    let mut rig = rig()?;
    let (board, log) = (Arc::clone(&rig.board), Captured::default());
    let script = Arc::new(move |_step: usize| after_round(&board, 1).map(|()| true));
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    let seen = statements(&mut rig);
    assert_eq!(count_of(&seen, INSERT_SQL), 1, "{seen:?}");
    let bound: Vec<&String> = seen
        .iter()
        .filter(|sql| sql.starts_with("PARAMS tenant-a|") && sql.contains(RULE))
        .collect();
    assert_eq!(bound.len(), 1, "{seen:?}");
    assert!(bound.iter().all(|sql| sql.contains(INDICATOR) && sql.contains("web-1")), "{bound:?}");
    let requests = look(&rig.board).requests.clone();
    assert_eq!(requests.len(), REQUESTS_PER_ROUND);
    let carrying: Vec<bool> = requests.iter().map(|request| request.contains(IGNORED_ENCODED)).collect();
    assert_eq!(carrying, [false, false, false, true, true]);
    assert_eq!(fs::read_to_string(state_file(&rig))?, format!("tenant-a {}", NOW.unix_timestamp()));
    let text = text_of(&log);
    assert!(
        text.contains("no_previous_run") && text.contains("retro on") && !text.contains("resumed"),
        "{text}"
    );
    assert_eq!(lines_with(&text, "retro stopped"), 1, "{text}");
    Ok(())
}


#[test]
fn a_store_that_refuses_at_start_fails_the_round_and_a_later_round_stores_and_touches_again() -> TestResult {
    let mut rig = rig()?;
    write_password(rig.dir.path(), WRONG_PASSWORD)?;
    let (board, log, at) = (Arc::clone(&rig.board), Captured::default(), rig.dir.path().to_path_buf());
    let (path, state) = (beat(&rig), state_file(&rig));
    let script = Arc::new(move |step: usize| {
        match step {
            0 => {
                after_round(&board, 1)?;
                age(&path)?;
            }
            1 => {
                expect(!touched(&path)?, "touched after a failed retro round")?;
                expect(!state.exists(), "the window end was saved without an insert")?;
                write_password(&at, PG_PASSWORD)?;
                change(&board, |shared| shared.now += time::Duration::seconds(RETRY_SECONDS));
                after_round(&board, SECOND)?;
            }
            SECOND => {
                expect(touched(&path)?, "not touched after a good retro round")?;
                expect(state.exists(), "the window end was not saved")?;
                change(&board, |shared| shared.now += time::Duration::seconds(RETRY_SECONDS));
                after_round(&board, THIRD)?;
            }
            _ => {}
        }
        Ok(step > SECOND)
    });
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    let seen = statements(&mut rig);
    assert_eq!(count_of(&seen, INSERT_SQL), SECOND, "{seen:?}");
    let first_insert = seen.iter().position(|sql| sql.contains(INSERT_SQL));
    let last_migration = seen.iter().rposition(|sql| sql.contains("schema_migrations"));
    assert!(last_migration.is_some() && last_migration < first_insert, "{seen:?}");
    let saved = NOW + time::Duration::seconds(RETRY_SECONDS) + time::Duration::seconds(RETRY_SECONDS);
    assert_eq!(fs::read_to_string(state_file(&rig))?, format!("tenant-a {}", saved.unix_timestamp()));
    let text = text_of(&log);
    assert_eq!(lines_with(&text, "to=\"retro_failed\""), 1, "{text}");
    assert_eq!(lines_with(&text, "from=\"retro_failed\" to=\"good\""), 1, "{text}");
    Ok(())
}


#[test]
fn rounds_that_keep_failing_are_named_once_and_never_touch_and_one_that_alternates_is_named_each_time() -> TestResult {
    let rig = rig()?;
    change(&rig.board, |state| {
        state.reader = Reader::Hostile;
        state.feeds_wait = true;
    });
    let (board, log, path) = (Arc::clone(&rig.board), Captured::default(), beat(&rig));
    let script = Arc::new(move |step: usize| {
        if step == 0 {
            expect(!path.exists(), "touched by the feed round after a failed retro round")?;
        } else {
            let good_before = step == FIFTH;
            expect(touched(&path)? == good_before, "the file does not follow the last retro round")?;
        }
        let reader = if step == FOURTH { Reader::Good } else { Reader::Hostile };
        let seconds = if step == 0 { 0 } else { RETRY_SECONDS };
        let before = look(&board).requests.len();
        change(&board, |state| {
            state.reader = reader;
            state.now += time::Duration::seconds(seconds);
        });
        wait_until(&board, |state| step == 0 || state.requests.len() > before)?;
        after_round(&board, step + 1)?;
        age(&path)?;
        Ok(step == SIXTH)
    });
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    let text = text_of(&log);
    assert_eq!(lines_with(&text, "to=\"retro_failed\""), SECOND, "{text}");
    assert_eq!(lines_with(&text, "to=\"good\""), 1, "{text}");
    assert!(!text.contains("HOSTILEMARK") && !text.contains('\u{1b}'), "{text}");
    Ok(())
}


#[test]
fn a_round_that_outlasts_its_deadlines_is_stuck_until_the_thread_passes_again() -> TestResult {
    let rig = rig()?;
    change(&rig.board, |state| state.insert_held = true);
    let (board, log, path) = (Arc::clone(&rig.board), Captured::default(), beat(&rig));
    let script = Arc::new(move |step: usize| {
        match step {
            0 => wait_until(&board, |state| state.inserts == 1)?,
            1 => {
                expect(touched(&path)?, "a first round in flight held the file")?;
                change(&board, |state| state.uptime = Duration::from_secs(RETRO_STALL_SECONDS));
            }
            SECOND => {
                expect(touched(&path)?, "stuck at the bound")?;
                change(&board, |state| state.uptime += Duration::from_secs(1));
            }
            THIRD => {
                expect(!touched(&path)?, "touched while stuck")?;
                change(&board, |state| state.insert_held = false);
                after_round(&board, 1)?;
            }
            FOURTH => {
                expect(touched(&path)?, "not touched once the thread passed again")?;
                change(&board, |state| state.now += time::Duration::seconds(RETRY_SECONDS));
                after_round(&board, SECOND)?;
            }
            _ => expect(touched(&path)?, "the deadline of a run counts from the start of the thread")?,
        }
        age(&path)?;
        Ok(step == FIFTH)
    });
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    let text = text_of(&log);
    assert_eq!(lines_with(&text, "from=\"no_round_yet\" to=\"retro_stuck\""), 1, "{text}");
    assert_eq!(lines_with(&text, "from=\"retro_stuck\" to=\"good\""), 1, "{text}");
    Ok(())
}


#[test]
fn a_thread_that_panics_is_named_without_a_heartbeat_file_and_again_at_the_stop() -> TestResult {
    let rig = rig()?;
    write_settings(&rig, false)?;
    let log = Captured::default();
    let script = {
        let seen = log.clone();
        Arc::new(move |step: usize| {
            expect(step < MAX_LOG_POLLS, "hang guard: the end of the thread was never named")?;
            let named = text_of(&seen).contains("to=\"retro_ended\"");
            if !named {
                sleep(LOG_POLL);
            }
            Ok(named)
        })
    };
    let edges = RetroEdges {
        park: Arc::new(|_left| resume_unwind(Box::new("the wait is gone"))),
        ..park_on(&rig.board, PARK)
    };
    assert_eq!(play(&rig, edges, &log, script)?, LoopEnd::Stopped);
    let text = text_of(&log);
    assert_eq!(lines_with(&text, "to=\"retro_ended\""), 1, "{text}");
    assert!(text.lines().any(|line| line.contains("ERROR") && line.contains("retro_ended")), "{text}");
    assert_eq!(lines_with(&text, "retro stopped"), 0, "{text}");
    Ok(())
}


#[test]
fn a_stop_wakes_a_thread_parked_for_an_hour() -> TestResult {
    let rig = rig()?;
    let board = Arc::clone(&rig.board);
    let script = Arc::new(move |_step: usize| wait_until(&board, |state| state.parks > 0).map(|()| true));
    let (sender, ended) = channel();
    spawn(move || {
        let outcome = play(&rig, park_on(&rig.board, AN_HOUR), &Captured::default(), script).map_err(|error| error.to_string());
        drop(sender.send((outcome, look(&rig.board).parks)));
    });
    let (outcome, parks) = ended.recv_timeout(HANG_GUARD)?;
    assert_eq!((outcome?, parks), (LoopEnd::Stopped, 1));
    Ok(())
}


#[test]
fn a_heartbeat_already_good_is_not_touched_once_a_later_round_fails_within_the_same_pause() -> TestResult {
    let rig = rig()?;
    let (board, path) = (Arc::clone(&rig.board), beat(&rig));
    let script = Arc::new(move |step: usize| {
        if step == 0 {
            after_round(&board, 1)?;
            age(&path)?;
        } else if step == 1 {
            expect(touched(&path)?, "not touched after a good round")?;
            change(&board, |state| {
                state.insert_refused = true;
                state.now += time::Duration::seconds(RETRY_SECONDS);
            });
            after_round(&board, SECOND)?;
            age(&path)?;
        } else {
            expect(!touched(&path)?, "the retro health was not read in the pause")?;
        }
        Ok(step == SECOND)
    });
    let log = Captured::default();
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    assert_eq!(lines_with(&text_of(&log), "from=\"good\" to=\"retro_failed\""), 1);
    Ok(())
}


#[test]
fn a_refused_thread_refuses_the_start_and_no_round_runs() -> TestResult {
    let mut rig = rig()?;
    let edges = RetroEdges {
        spawn: |_name, _job| Err(io::Error::from(io::ErrorKind::WouldBlock)),
        ..park_on(&rig.board, PARK)
    };
    let started = play(&rig, edges, &Captured::default(), Arc::new(|_step: usize| Err("a feed round ran".into())));
    let refused = started.err().ok_or("the service started without its retro thread")?;
    assert!(
        matches!(refused.downcast_ref::<ServiceError>(), Some(ServiceError::RetroThread(cause)) if cause.kind() == io::ErrorKind::WouldBlock),
        "{refused:?}"
    );
    assert_eq!(statements(&mut rig).len(), 0);
    Ok(())
}


#[test]
fn a_runtime_that_cannot_be_built_is_a_failed_round() -> TestResult {
    let mut rig = rig()?;
    let (board, log) = (Arc::clone(&rig.board), Captured::default());
    let script = Arc::new(move |step: usize| after_round(&board, 1).map(|()| step == 1));
    let edges = RetroEdges {
        runtime: || Err(io::Error::from(io::ErrorKind::OutOfMemory)),
        ..park_on(&rig.board, PARK)
    };
    assert_eq!(play(&rig, edges, &log, script)?, LoopEnd::Stopped);
    assert_eq!(statements(&mut rig).len(), 0);
    assert_eq!(lines_with(&text_of(&log), "to=\"retro_failed\""), 1);
    Ok(())
}


#[test]
fn a_state_file_ahead_of_the_clock_is_named_at_a_restart_and_replaced_by_the_next_good_round() -> TestResult {
    let rig = rig()?;
    let ahead = NOW + time::Duration::seconds(TWO_HOURS_SECONDS);
    fs::write(state_file(&rig), format!("tenant-a {}", ahead.unix_timestamp()))?;
    let (board, log) = (Arc::clone(&rig.board), Captured::default());
    let script = Arc::new(move |_step: usize| after_round(&board, 1).map(|()| true));
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &log, script)?, LoopEnd::Stopped);
    let text = text_of(&log);
    assert!(text.contains("state_ahead") && !text.contains("resumed"), "{text}");
    assert_eq!(fs::read_to_string(state_file(&rig))?, format!("tenant-a {}", NOW.unix_timestamp()));
    Ok(())
}


fn ignore_network(rig: &Rig, old: &str, new: &str) -> io::Result<()> {
    let feeds = rig.dir.path().join("feeds.yaml");
    fs::write(&feeds, fs::read_to_string(&feeds)?.replace(old, new))
}


fn audited(audit: &Path) -> bool {
    (0..MAX_LOG_POLLS).any(|_| {
        fs::read_to_string(audit).is_ok_and(|text| text.contains("\"result\":\"applied\"")) || {
            sleep(LOG_POLL);
            false
        }
    })
}


#[test]
fn a_reload_of_the_ignored_networks_reaches_the_next_round() -> TestResult {
    let rig = rig()?;
    let (board, feeds, audit) = (
        Arc::clone(&rig.board),
        rig.dir.path().join("feeds.yaml"),
        rig.dir.path().join("audit.jsonl"),
    );
    let script = Arc::new(move |_step: usize| {
        after_round(&board, 1)?;
        fs::write(&feeds, fs::read_to_string(&feeds)?.replace("82.64.12.0/24", "82.64.13.0/24"))?;
        kill_process(getpid(), Signal::HUP)?;
        expect(audited(&audit), "the reload was not applied")?;
        change(&board, |state| state.now += time::Duration::seconds(RETRY_SECONDS));
        after_round(&board, SECOND)?;
        Ok(true)
    });
    assert_eq!(play(&rig, park_on(&rig.board, PARK), &Captured::default(), script)?, LoopEnd::Stopped);
    let requests = look(&rig.board).requests.clone();
    assert_eq!((count_of(&requests, "82.64.12.0"), count_of(&requests, "82.64.13.0")), (SECOND, SECOND));
    Ok(())
}


#[test]
fn sigterm_while_idle_ends_with_zero_and_a_restart_resumes_the_saved_end() -> TestResult {
    let mut rig = rig()?;
    let old = OffsetDateTime::now_utc().unix_timestamp() - TWO_HOURS_SECONDS;
    fs::write(state_file(&rig), format!("tenant-a {old}"))?;
    let mut first = start(&rig.settings)?;
    wait_for(&mut first, "retro round done")?;
    wait_for(&mut first, "intel round done")?;
    let gap = wait_for(&mut first, "retro gap")?;
    let end_of = |seconds: i64| OffsetDateTime::from_unix_timestamp(seconds).map(|at| at.to_string());
    assert!(gap.contains(&format!("from={}", end_of(old)?)), "{gap}");
    assert_eq!(first.seen.iter().filter(|line| line.contains("resumed")).count(), 1);
    signal(&first, Signal::TERM)?;
    assert_eq!(wait_exit(&mut first)?.code(), Some(0));
    wait_for(&mut first, "retro stopped")?;
    let saved = fs::read_to_string(state_file(&rig))?;
    let end: i64 = saved.strip_prefix("tenant-a ").ok_or("another tenant")?.parse()?;
    assert!(end > old);
    assert!(look(&rig.board)
        .requests
        .iter()
        .any(|request| request.contains(&format!("&param_end={end}&"))));
    let mut second = start(&rig.settings)?;
    wait_for(&mut second, "resumed")?;
    wait_for(&mut second, "retro round done")?;
    signal(&second, Signal::TERM)?;
    assert_eq!(wait_exit(&mut second)?.code(), Some(0));
    wait_for(&mut second, "retro stopped")?;
    assert!(!second
        .seen
        .iter()
        .any(|line| line.contains("retro gap") || line.contains("no_previous_run")));
    assert_eq!(count_of(&statements(&mut rig), INSERT_SQL), SECOND);
    Ok(())
}


#[test]
fn a_stop_during_an_insert_waits_for_its_answer_and_the_saved_end_while_reloads_go_on_until_it() -> TestResult {
    let rig = rig()?;
    change(&rig.board, |state| state.insert_held = true);
    let mut running = start(&rig.settings)?;
    wait_until(&rig.board, |state| state.inserts == 1)?;
    wait_for(&mut running, "intel round done")?;
    ignore_network(&rig, "82.64.12.0/24", "82.64.13.0/24")?;
    signal(&running, Signal::HUP)?;
    wait_for(&mut running, "configuration reloaded")?;
    signal(&running, Signal::TERM)?;
    wait_for(&mut running, "retro stopping")?;
    ignore_network(&rig, "82.64.13.0/24", "82.64.14.0/24")?;
    signal(&running, Signal::HUP)?;
    sleep(SETTLE);
    assert!(running.child.try_wait()?.is_none(), "the process left its insert behind");
    assert!(!state_file(&rig).exists());
    change(&rig.board, |state| state.insert_held = false);
    assert_eq!(wait_exit(&mut running)?.code(), Some(0));
    wait_for(&mut running, "retro stopped")?;
    assert!(state_file(&rig).exists());
    assert_eq!(running.seen.iter().filter(|line| line.contains("configuration reloaded")).count(), 1);
    Ok(())
}


#[test]
fn the_cause_of_a_failed_round_is_logged_once_without_any_text_of_the_server() -> TestResult {
    let rig = rig()?;
    change(&rig.board, |state| state.insert_refused = true);
    let mut running = start(&rig.settings)?;
    let failed = wait_for(&mut running, "retro round failed")?;
    assert!(failed.contains(SQLSTATE), "{failed}");
    wait_for(&mut running, "intel round done")?;
    signal(&running, Signal::TERM)?;
    assert_eq!(wait_exit(&mut running)?.code(), Some(0));
    wait_for(&mut running, "retro stopped")?;
    assert_eq!(
        running.seen.iter().filter(|line| line.contains(SQLSTATE)).count(),
        1,
        "{:?}",
        running.seen
    );
    let written = format!("{}{}", running.seen.join("\n"), fs::read_to_string(rig.dir.path().join("audit.jsonl"))?);
    assert!(!written.contains(FAKE_ERROR_TEXT) && !written.contains(PG_PASSWORD), "{written}");
    assert!(!state_file(&rig).exists());
    Ok(())
}
