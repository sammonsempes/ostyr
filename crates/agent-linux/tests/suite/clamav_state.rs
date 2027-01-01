use crate::av_scan::{listen, make_directory, scan_env, serve, HANG_GUARD};
use crate::support::{captured_logs, epoch_now, scoped_logging};
use crate::types::TestResult;
use agent_channel::types::PauseFuture;
use agent_linux::av_scan::AvScanEnv;
use agent_linux::clamav_state::{
    after_line, after_refusal, answer_of, ask, ask_clamd, ask_fault, findings_of, freshclam_state, has_signatures, look, no_pong, no_version,
    production_clamav_state_env, run_clamav_state, signature_age, state_line, write_state, AskFault, ClamavStateEnv,
};
use agent_linux::clamd::ClamdVersion;
use agent_linux::error::{ClamdError, SensorError};
use agent_linux::lanes::lanes_ceiling;
use agent_linux::model::{ClamavFacts, ClamavMemory, ClamavSettings, ClamdAnswer, CommandSpec, OutcomeSink, SourceSettings};
use agent_linux::quarantine::{fault, unavailable_fault};
use agent_linux::sensor::run_update_command;
use agent_linux::types::{SpoolLock, UpdateFuture, UpdateRunFn};
use arc_swap::ArcSwap;
use serde_json::{json, Value};
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{Builder, TempDir};


/// `Tue Dec 29 06:25:39 2026`, read as UTC.
const BUILT: u64 = 1_798_525_539;


const BUILT_TEXT: &str = "Tue Dec 29 06:25:39 2026";


const VERSION_REPLY: &[u8] = b"ClamAV 1.5.5/28225/Tue Dec 29 06:25:39 2026\0";


const PONG: &[u8] = b"PONG\0";


const LIMIT_HOURS: u64 = 72;


const LIMIT_SECONDS: u64 = 259_200;


const HOUR: u64 = 3_600;


const DAY: u64 = 86_400;


const FOUR_WEEKS: u64 = 2_419_200;


const AGE: u64 = 7_200;


const SPOOL_BOUND: u64 = 65_536;


const BOUND: usize = SPOOL_BOUND as usize;


const LAST_LOOK_AGAIN: u32 = 5;


const OPEN_DIRECTORY: u32 = 0o755;


const LOOSE_DIRECTORY: u32 = 0o777;


const LOOSE_SOCKET: u32 = 0o666;


const MINUTE: Duration = Duration::from_secs(60);


const FIVE_SECONDS: Duration = Duration::from_secs(5);


const REST_OF_A_MINUTE: Duration = Duration::from_secs(47);


const SLOW_SECONDS: u64 = 13;


/// The first look and five more.
const LOOKS: u64 = 6;


const HOUR_POLLS: u64 = 60;


const SHORT_INTERVAL: u64 = 300;


const SHORT_POLLS: u64 = 5;


const LONG_HOURS: u64 = 100;


const NINE_SECONDS: u64 = 9_000;


const SIX_SECONDS: u64 = 6_000;


const DRIP_MILLIS: u64 = 1_000;


const DRIPPED: usize = 10;


/// Fewer than the longest reply has bytes.
const DRIPS: usize = 900;


const DRIP_PAUSE: Duration = Duration::from_millis(100);


const TEN_SECONDS: u64 = 10_000;


const FLOOD: usize = 10_000_000;


const COMMAND_CAP: u64 = 16;


const TWO: u64 = 2;


const THREE: u64 = 3;


const ELEVEN: usize = 11;


const LONG_ANSWER: usize = 65;


const ACCEPTED_CODES: [i32; 3] = [0, 3, 4];


const PERL: &str = "/usr/bin/perl";


const WORDS: [&str; 7] = [
    "clamd_unreachable",
    "clamd_socket_untrusted",
    "version_unreadable",
    "signature_date_refused",
    "signatures_stale",
    "signatures_missing",
    "freshclam_not_active",
];


struct Rig {
    dir: TempDir,
    env: Arc<ClamavStateEnv>,
    ticks: Arc<AtomicU64>,
}


/// Says `active` to the one question asked of systemd, and fails for any other.
fn active(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    let expected = [OsString::from("is-active"), OsString::from("clamav-freshclam.service")];
    let asked = spec.program == Path::new("/usr/bin/systemctl") && spec.arguments == expected && spec.environment.is_some();
    let exact = asked && deadline == FIVE_SECONDS && spec.accepted_codes == ACCEPTED_CODES;
    Box::pin(async move { exact.then(|| b"active\n".to_vec()).ok_or(SensorError::Parse) })
}


fn failed_unit(_spec: CommandSpec, _deadline: Duration) -> UpdateFuture {
    Box::pin(async { Ok(b"failed\n".to_vec()) })
}


fn sink_of(root: &Path) -> OutcomeSink {
    let settings = SourceSettings {
        max_spool_bytes: SPOOL_BOUND,
        ..SourceSettings::default()
    };
    OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(settings)),
        lock: SpoolLock::default(),
        spool: root.join("events"),
        sending: root.join("events.sending"),
        now: epoch_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    }
}


fn rig_with(sink: impl FnOnce(OutcomeSink) -> OutcomeSink, run: UpdateRunFn) -> Result<Rig, Box<dyn Error>> {
    let dir = Builder::new().prefix("clam-").tempdir()?;
    let root = dir.path();
    let ticks = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&ticks);
    let audit = Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned));
    let scan = AvScanEnv {
        clock: Box::new(move || clock.load(Ordering::SeqCst)),
        ..scan_env(root, sink(sink_of(root)), audit)?
    };
    make_directory(&root.join("db"), OPEN_DIRECTORY)?;
    fs::write(root.join("db/daily.cvd"), "signatures")?;
    let env = Arc::new(ClamavStateEnv {
        scan: Arc::new(scan),
        database_dir: root.join("db"),
        run,
    });
    Ok(Rig { dir, env, ticks })
}


fn rig() -> Result<Rig, Box<dyn Error>> {
    rig_with(|sink| sink, active)
}


fn socket_of(rig: &Rig) -> PathBuf {
    rig.dir.path().join("run/clamd.ctl")
}


/// The one command of a connection, up to its terminator.
pub fn command_of(stream: &mut UnixStream) -> std::io::Result<String> {
    let mut read = Vec::new();
    BufReader::new(Read::by_ref(stream).take(COMMAND_CAP)).read_until(0, &mut read)?;
    String::from_utf8(read)
        .map(|text| text.trim_end_matches('\0').to_owned())
        .map_err(std::io::Error::other)
}


/// A clamd whose answer depends on the command and on the number of the connection; it tells each command it got.
fn clamd(rig: &Rig, answer: impl Fn(&str, u64, &mut UnixStream) -> std::io::Result<()> + Send + 'static) -> Result<Receiver<String>, Box<dyn Error>> {
    let (sender, received) = channel();
    let count = AtomicU64::new(0);
    serve(listen(&socket_of(rig))?, move |mut stream| {
        let asked = command_of(&mut stream)?;
        let told = sender.send(asked.clone()).is_ok();
        tracing::debug!(told, "command received");
        answer(&asked, count.fetch_add(1, Ordering::SeqCst), &mut stream)
    });
    Ok(received)
}


fn replying(rig: &Rig, ping: &'static [u8], version: &'static [u8]) -> Result<Receiver<String>, Box<dyn Error>> {
    clamd(rig, move |asked, _count, stream| {
        stream.write_all(if asked == "zPING" { ping } else { version })
    })
}


/// Sends a byte now and then, so no timeout of a single read ends the exchange, until the agent cuts it; false when it never does.
fn drips_until_cut(stream: &mut UnixStream) -> bool {
    (0..DRIPS).any(|_| {
        std::thread::sleep(DRIP_PAUSE);
        stream.write_all(b"P").is_err()
    })
}


fn known(age_seconds: u64) -> ClamdAnswer {
    ClamdAnswer::Known {
        version: ClamdVersion {
            engine_version: "1.5.5".to_owned(),
            database_version: "28225".to_owned(),
            database_date_text: BUILT_TEXT.to_owned(),
        },
        age_seconds,
    }
}


fn ask_rig(rig: &Rig) -> Option<ClamdAnswer> {
    ask_clamd(&rig.env.scan, &rig.env.scan.settings.load(), BUILT + AGE)
}


/// What the agent says of a clamd with these two replies, and the commands that clamd got.
fn asked_with(ping: &'static [u8], version: &'static [u8]) -> Result<(Option<ClamdAnswer>, Vec<String>), Box<dyn Error>> {
    let rig = rig()?;
    let received = replying(&rig, ping, version)?;
    let answer = ask_rig(&rig);
    Ok((answer, received.try_iter().collect()))
}


fn spool_text(rig: &Rig) -> Result<String, Box<dyn Error>> {
    let spool = &rig.env.scan.sink.spool;
    Ok(if spool.exists() { fs::read_to_string(spool)? } else { String::new() })
}


fn lines_of(rig: &Rig) -> Result<Vec<Value>, Box<dyn Error>> {
    spool_text(rig)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


/// The findings of each line of the spool, joined.
fn findings_told(rig: &Rig) -> Result<Vec<String>, Box<dyn Error>> {
    let lines = lines_of(rig)?;
    let words = lines.iter().map(|line| {
        let found = line.pointer("/ostyr/clamav/findings").and_then(Value::as_array);
        found.into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(",")
    });
    Ok(words.collect())
}


async fn look_once(rig: &Rig) -> Result<ClamavMemory, Box<dyn Error>> {
    Ok(look(&rig.env, rig.env.scan.settings.load_full(), ClamavMemory::default(), 1, BUILT + AGE).await?)
}


fn change_settings(env: &ClamavStateEnv, change: impl FnOnce(ClamavSettings) -> ClamavSettings) {
    let current = env.scan.settings.load().as_ref().clone();
    env.scan.settings.store(Arc::new(change(current)));
}


/// Runs the producer on a clock that its pauses move and that clamd may move too; `at_pause` is given the number of each pause.
async fn run_polls(
    rig: &Rig,
    clock: &Arc<AtomicU64>,
    polls: u64,
    at_pause: impl Fn(u64) + Send + Sync + 'static,
) -> Result<Vec<Duration>, Box<dyn Error>> {
    let pauses = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let (moved, kept) = (Arc::clone(clock), Arc::clone(&pauses));
    let pause = move |spent: Duration| -> PauseFuture {
        moved.fetch_add(spent.as_secs(), Ordering::SeqCst);
        let number = {
            let mut told = kept.lock();
            told.push(spent);
            told.len() as u64
        };
        at_pause(number);
        Box::pin(async {})
    };
    let read = Arc::clone(clock);
    run_clamav_state(&rig.env, polls, &pause, &move || read.load(Ordering::SeqCst), &|| BUILT + AGE).await?;
    let told = pauses.lock().clone();
    Ok(told)
}


async fn run_plain(rig: &Rig, polls: u64) -> Result<Vec<Duration>, Box<dyn Error>> {
    run_polls(rig, &Arc::new(AtomicU64::new(0)), polls, |_number| ()).await
}


#[tokio::test]
async fn a_healthy_host_gives_one_exact_line_with_an_empty_array() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let received = replying(&rig, PONG, VERSION_REPLY)?;
    let after = look_once(&rig).await?;
    assert_eq!(
        after,
        ClamavMemory {
            looked_at: Some(1),
            again: 0,
            refused: 0
        }
    );
    assert_eq!(received.try_iter().collect::<Vec<_>>(), ["zPING", "zVERSION"]);
    let text = spool_text(&rig)?;
    let mut lines = lines_of(&rig)?;
    assert_eq!(lines.len(), 1);
    let mut line = lines.pop().ok_or("no line")?;
    let stamp = line.as_object_mut().and_then(|fields| fields.remove("@timestamp"));
    assert!(stamp.is_some_and(|value| value.is_string()));
    assert_eq!(
        line,
        json!({
            "ecs": {"version": core_audit::ecs::ECS_VERSION},
            "event": {"kind": "state", "category": ["host"], "type": ["info"], "action": "antimalware_state", "dataset": "ostyr.linux.clamav"},
            "ostyr": {"clamav": {
                "findings": [],
                "engine_version": "1.5.5",
                "database_version": "28225",
                "signature_age_seconds": AGE,
                "freshclam_state": "active",
            }},
            "host": {"name": "pc-seven", "hostname": "pc-seven"},
        })
    );
    siem_ingest::parse::check_message(text.trim_end().as_bytes(), BOUND)?;
    Ok(())
}


#[test]
fn the_words_are_fixed_each_has_its_cause_and_they_come_in_one_order() -> TestResult {
    let whole = ClamavFacts {
        clamd: known(AGE),
        signatures_present: true,
        freshclam: "active",
    };
    let with = |clamd: ClamdAnswer| ClamavFacts { clamd, ..whole.clone() };
    assert!(findings_of(&whole, LIMIT_HOURS).is_empty());
    let cases = [
        with(ClamdAnswer::Unreachable),
        with(ClamdAnswer::Untrusted),
        with(ClamdAnswer::NoVersion),
        with(ClamdAnswer::DateRefused),
        with(known(LIMIT_SECONDS + 1)),
        ClamavFacts {
            signatures_present: false,
            ..whole.clone()
        },
        ClamavFacts {
            freshclam: "inactive",
            ..whole.clone()
        },
    ];
    let alone: Vec<Vec<&str>> = cases.iter().map(|facts| findings_of(facts, LIMIT_HOURS)).collect();
    assert_eq!(alone, WORDS.map(|word| vec![word]));
    let clamd_words = WORDS.iter().zip(&cases).take(SHORT_POLLS as usize);
    for (word, facts) in clamd_words {
        let worst = ClamavFacts {
            signatures_present: false,
            freshclam: "failed",
            ..facts.clone()
        };
        assert_eq!(findings_of(&worst, LIMIT_HOURS), [*word, "signatures_missing", "freshclam_not_active"]);
        let line: Value = serde_json::from_str(&state_line(&worst, &findings_of(&worst, LIMIT_HOURS), "2026-12-29T10:00:00Z", None))?;
        let aged = line.pointer("/ostyr/clamav/signature_age_seconds").is_some();
        assert_eq!(aged, *word == "signatures_stale");
        assert_eq!(line.pointer("/ostyr/clamav/engine_version").is_some(), aged);
        assert_eq!(line.pointer("/ostyr/clamav/freshclam_state"), Some(&json!("failed")));
        siem_ingest::parse::check_message(line.to_string().as_bytes(), BOUND)?;
    }
    Ok(())
}


#[test]
fn the_age_limit_is_not_stale_and_one_second_more_is() -> TestResult {
    let facts = |age| ClamavFacts {
        clamd: known(age),
        signatures_present: true,
        freshclam: "active",
    };
    assert!(findings_of(&facts(LIMIT_SECONDS), LIMIT_HOURS).is_empty());
    assert_eq!(findings_of(&facts(LIMIT_SECONDS + 1), LIMIT_HOURS), ["signatures_stale"]);
    assert_eq!(findings_of(&facts(LIMIT_SECONDS), LIMIT_HOURS - 1), ["signatures_stale"]);
    assert!(findings_of(&facts(u64::MAX), u64::MAX).is_empty());
    Ok(())
}


#[test]
fn a_date_is_read_as_utc_and_never_fresh_by_default() -> TestResult {
    assert_eq!(signature_age(BUILT_TEXT, BUILT + AGE), Some(AGE));
    assert_eq!(signature_age(BUILT_TEXT, BUILT), Some(0));
    assert_eq!(signature_age(BUILT_TEXT, BUILT - (DAY - HOUR)), Some(0));
    assert_eq!(signature_age(BUILT_TEXT, BUILT - DAY), Some(0));
    assert_eq!(signature_age(BUILT_TEXT, BUILT - DAY - 1), None);
    assert_eq!(signature_age(BUILT_TEXT, BUILT - DAY - HOUR), None);
    assert_eq!(signature_age(BUILT_TEXT, 0), None);
    assert_eq!(signature_age("Tue Dec  1 06:25:39 2026", BUILT), Some(FOUR_WEEKS));
    let refused = [
        "Sat Jan  1 00:00:00 0000",
        "Fri Dec 31 23:59:59 9999",
        "Wed Dec 31 23:59:59 1969",
        "Mon Dec 29 06:25:39 2026",
        "Tue Dec 1 06:25:39 2026",
        "Tue Dec 01 06:25:39 2026",
        "tue dec 29 06:25:39 2026",
        "Tue Dec 29 06:25:39 +2026",
        "Tue Dec 29 06:25:39 2026\n",
        "",
    ];
    assert!(refused.iter().all(|text| signature_age(text, BUILT).is_none()));
    Ok(())
}


#[test]
fn a_failed_ping_is_the_end_of_the_round_and_no_version_is_asked() -> TestResult {
    let _logging = scoped_logging();
    for refused in [b"PING\0".as_slice(), b"PONG\n\0", b"PONG", b"", b"COMMAND UNAVAILABLE\0"] {
        let (answer, commands) = asked_with(refused, VERSION_REPLY)?;
        assert_eq!(answer, Some(ClamdAnswer::Unreachable));
        assert_eq!(commands, ["zPING"]);
    }
    Ok(())
}


#[test]
fn a_reply_to_version_that_is_not_a_fresh_date_is_named() -> TestResult {
    let _logging = scoped_logging();
    let cases: [(&[u8], ClamdAnswer); ELEVEN] = [
        (VERSION_REPLY, known(AGE)),
        (b"COMMAND UNAVAILABLE\0", ClamdAnswer::NoVersion),
        (b"ClamAV 1.5.5\0", ClamdAnswer::NoVersion),
        (b"unknown command ERROR\0", ClamdAnswer::NoVersion),
        (b"ClamAV 1.5\x1b[2J/28225/Tue Dec 29 06:25:39 2026\0", ClamdAnswer::NoVersion),
        (b"ClamAV 1.5.5\n/28225/Tue Dec 29 06:25:39 2026\0", ClamdAnswer::NoVersion),
        (b"ClamAV 1.5.5/28225/Tue Dec 29 06:25:39 2027\0", ClamdAnswer::DateRefused),
        (b"ClamAV 1.5.5/28225/Wed Dec 29 06:25:39 2027\0", ClamdAnswer::DateRefused),
        (b"ClamAV 1.5.5/28225/never\0", ClamdAnswer::DateRefused),
        (b"ClamAV 1.5.5/28225/Tue Dec 29", ClamdAnswer::Unreachable),
        (b"", ClamdAnswer::Unreachable),
    ];
    for (reply, expected) in cases {
        let (answer, commands) = asked_with(PONG, reply)?;
        assert_eq!(answer, Some(expected));
        assert_eq!(commands, ["zPING", "zVERSION"]);
    }
    Ok(())
}


#[test]
fn a_reply_of_ten_megabytes_is_cut_at_the_bound() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    clamd(&rig, |asked, _count, stream| {
        if asked == "zPING" {
            stream.write_all(PONG)
        } else {
            stream.write_all(&vec![b'1'; FLOOD])
        }
    })?;
    assert_eq!(ask_rig(&rig), Some(ClamdAnswer::NoVersion));
    Ok(())
}


#[test]
fn a_peer_that_drips_is_cut_when_the_clock_passes_ten_seconds() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (ended, end) = channel();
    let ticks = Arc::clone(&rig.ticks);
    clamd(&rig, move |_asked, _count, stream| {
        (0..DRIPPED).try_for_each(|_| {
            ticks.fetch_add(DRIP_MILLIS, Ordering::SeqCst);
            stream.write_all(b"P")
        })?;
        ended.send(drips_until_cut(stream)).map_err(std::io::Error::other)
    })?;
    assert_eq!(ask_rig(&rig), Some(ClamdAnswer::Unreachable));
    assert!(end.recv_timeout(HANG_GUARD)?);
    Ok(())
}


#[test]
fn both_exchanges_share_the_ten_seconds() -> TestResult {
    let _logging = scoped_logging();
    let slow = rig()?;
    let (ended, end) = channel();
    let ticks = Arc::clone(&slow.ticks);
    clamd(&slow, move |asked, _count, stream| {
        ticks.fetch_add(SIX_SECONDS, Ordering::SeqCst);
        if asked == "zPING" {
            stream.write_all(PONG)
        } else {
            ended.send(drips_until_cut(stream)).map_err(std::io::Error::other)
        }
    })?;
    assert_eq!(ask_rig(&slow), Some(ClamdAnswer::Unreachable));
    assert!(end.recv_timeout(HANG_GUARD)?);
    let in_time = rig()?;
    let moved = Arc::clone(&in_time.ticks);
    clamd(&in_time, move |asked, _count, stream| {
        if asked == "zPING" {
            moved.fetch_add(NINE_SECONDS, Ordering::SeqCst);
            stream.write_all(PONG)
        } else {
            stream.write_all(VERSION_REPLY)
        }
    })?;
    assert_eq!(ask_rig(&in_time), Some(known(AGE)));
    Ok(())
}


fn answered_at_once(_stream: UnixStream) -> Result<(), ClamdError> {
    Ok(())
}


#[test]
fn an_answer_at_the_deadline_does_not_count() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let _received = replying(&rig, PONG, VERSION_REPLY)?;
    let bounded = ClamavSettings {
        deadline_seconds: TEN_SECONDS / DRIP_MILLIS,
        ..rig.env.scan.settings.load().as_ref().clone()
    };
    let asked = |ticks: u64| {
        rig.ticks.store(ticks, Ordering::SeqCst);
        ask(&rig.env.scan, &bounded, 0, answered_at_once, no_pong)
    };
    assert_eq!(asked(TEN_SECONDS - 1), Ok(()));
    assert_eq!(asked(TEN_SECONDS), Err(AskFault::Answer(ClamdAnswer::Unreachable)));
    Ok(())
}


#[test]
fn an_absent_clamd_is_unreachable_and_a_socket_of_others_is_untrusted_without_a_byte() -> TestResult {
    let _logging = scoped_logging();
    let absent = rig()?;
    assert_eq!(ask_rig(&absent), Some(ClamdAnswer::Unreachable));
    let loose = rig()?;
    let received = replying(&loose, PONG, VERSION_REPLY)?;
    fs::set_permissions(socket_of(&loose), Permissions::from_mode(LOOSE_SOCKET))?;
    assert_eq!(ask_rig(&loose), Some(ClamdAnswer::Untrusted));
    assert_eq!(received.try_iter().count(), 0);
    Ok(())
}


#[test]
fn a_thread_the_agent_could_not_start_says_nothing_of_clamd() -> TestResult {
    let _logging = scoped_logging();
    let refused = ask_fault(unavailable_fault(&std::io::Error::other("no thread")));
    assert_eq!(refused, AskFault::NoThread);
    assert_eq!(answer_of(Err(refused), BUILT), None);
    assert_eq!(ask_fault(fault("clamd_socket_untrusted")), AskFault::Answer(ClamdAnswer::Untrusted));
    assert_eq!(ask_fault(fault("io_failed")), AskFault::Answer(ClamdAnswer::Unreachable));
    Ok(())
}


#[test]
fn only_a_regular_daily_base_with_something_in_it_counts() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let (passwd, directory) = (&rig.env.scan.passwd, &rig.env.database_dir);
    let (cvd, cld) = (directory.join("daily.cvd"), directory.join("daily.cld"));
    let present = || has_signatures(passwd, directory);
    assert!(present());
    fs::rename(&cvd, &cld)?;
    assert!(present());
    fs::rename(&cld, directory.join("main.cvd"))?;
    assert!(!present());
    symlink("main.cvd", &cvd)?;
    assert!(!present());
    fs::remove_file(&cvd)?;
    fs::create_dir(&cvd)?;
    fs::write(cvd.join("x"), "x")?;
    assert!(!present());
    fs::write(&cld, "")?;
    assert!(!present());
    fs::write(&cld, "x")?;
    assert!(present());
    assert!(!has_signatures(&rig.dir.path().join("no-passwd"), directory));
    fs::set_permissions(directory, Permissions::from_mode(LOOSE_DIRECTORY))?;
    assert!(!present());
    assert!(!has_signatures(passwd, &rig.dir.path().join("absent")));
    Ok(())
}


/// The real runner on a program that prints a text and ends with a code, under the bounds of the question.
fn perl(spec: CommandSpec, deadline: Duration, script: String) -> UpdateFuture {
    run_update_command(
        CommandSpec {
            program: PathBuf::from(PERL),
            arguments: vec![OsString::from("-e"), OsString::from(script)],
            ..spec
        },
        deadline.max(HANG_GUARD),
    )
}


fn stopped_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(inactive\\n); exit 3".to_owned())
}


fn broken_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(failed\\n); exit 3".to_owned())
}


fn starting_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(activating\\n); exit 3".to_owned())
}


fn running_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(active\\n)".to_owned())
}


fn absent_unit(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(inactive\\n); exit 4".to_owned())
}


fn another_word(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(reloading\\n); exit 3".to_owned())
}


fn two_words(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(active\\nactive\\n)".to_owned())
}


fn unended_word(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(active)".to_owned())
}


fn another_code(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, "print qq(active\\n); exit 1".to_owned())
}


fn long_answer(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    perl(spec, deadline, format!("print q(a) x {LONG_ANSWER}"))
}


#[tokio::test]
async fn each_word_of_systemd_is_kept_with_its_real_exit_code_and_nothing_else_is() -> TestResult {
    let _logging = scoped_logging();
    let cases: [(UpdateRunFn, &str); ELEVEN] = [
        (active, "active"),
        (running_unit, "active"),
        (stopped_unit, "inactive"),
        (broken_unit, "failed"),
        (starting_unit, "activating"),
        (absent_unit, "inactive"),
        (another_word, "unknown"),
        (two_words, "unknown"),
        (unended_word, "unknown"),
        (another_code, "unknown"),
        (long_answer, "unknown"),
    ];
    for (run, word) in cases {
        assert_eq!(freshclam_state(run).await, word);
    }
    Ok(())
}


#[tokio::test]
async fn a_line_is_sent_at_the_start_then_once_an_interval() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    replying(&rig, PONG, VERSION_REPLY)?;
    let pauses = run_plain(&rig, HOUR_POLLS).await?;
    assert_eq!(findings_told(&rig)?, [""]);
    assert!(pauses.iter().all(|pause| *pause == MINUTE));
    run_plain(&rig, HOUR_POLLS + 1).await?;
    assert_eq!(findings_told(&rig)?, ["", "", ""]);
    Ok(())
}


#[tokio::test]
async fn a_slow_look_shortens_its_pause() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let clock = Arc::new(AtomicU64::new(0));
    let moved = Arc::clone(&clock);
    clamd(&rig, move |asked, _count, stream| {
        if asked == "zPING" {
            moved.fetch_add(SLOW_SECONDS, Ordering::SeqCst);
        }
        stream.write_all(if asked == "zPING" { PONG } else { VERSION_REPLY })
    })?;
    assert_eq!(run_polls(&rig, &clock, TWO, |_number| ()).await?, [REST_OF_A_MINUTE, MINUTE]);
    Ok(())
}


#[tokio::test]
async fn a_clamd_that_was_loading_gives_one_healthy_line() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    clamd(&rig, |asked, count, stream| match (asked, count) {
        (_, 0 | 1) => Ok(()),
        ("zPING", _) => stream.write_all(PONG),
        _ => stream.write_all(VERSION_REPLY),
    })?;
    run_plain(&rig, TWO).await?;
    assert_eq!(findings_told(&rig)?, Vec::<String>::new());
    let ready = rig_with(|sink| sink, active)?;
    clamd(&ready, |asked, count, stream| match (asked, count) {
        (_, 0 | 1) => Ok(()),
        ("zPING", _) => stream.write_all(PONG),
        _ => stream.write_all(VERSION_REPLY),
    })?;
    run_plain(&ready, HOUR_POLLS).await?;
    assert_eq!(findings_told(&ready)?, [""]);
    Ok(())
}


#[tokio::test]
async fn a_clamd_that_stays_away_is_told_once_after_six_looks_in_each_round() -> TestResult {
    let _logging = scoped_logging();
    for (polls, told, looks) in [
        (LOOKS - 1, 0, LOOKS - 1),
        (LOOKS, 1, LOOKS),
        (HOUR_POLLS + TWO * SHORT_POLLS, 1, TWO * LOOKS - 1),
        (HOUR_POLLS + TWO * SHORT_POLLS + 1, TWO, TWO * LOOKS),
    ] {
        let rig = rig()?;
        let received = replying(&rig, b"", b"")?;
        run_plain(&rig, polls).await?;
        assert_eq!(findings_told(&rig)?.len() as u64, told);
        assert!(findings_told(&rig)?.iter().all(|words| words == "clamd_unreachable"));
        assert_eq!(received.try_iter().count() as u64, looks);
    }
    Ok(())
}


#[tokio::test]
async fn old_signatures_are_told_once_after_six_looks_and_not_when_they_are_refreshed() -> TestResult {
    let _logging = scoped_logging();
    let old = b"ClamAV 1.5.5/27870/Sun Jan  4 07:26:26 2026\0".as_slice();
    let stays = rig()?;
    replying(&stays, PONG, old)?;
    run_plain(&stays, LOOKS - 1).await?;
    assert_eq!(findings_told(&stays)?, Vec::<String>::new());
    run_plain(&stays, LOOKS).await?;
    assert_eq!(findings_told(&stays)?, ["signatures_stale"]);
    let refreshed = rig()?;
    clamd(&refreshed, move |asked, count, stream| match (asked, count) {
        ("zPING", _) => stream.write_all(PONG),
        (_, 0..=THREE) => stream.write_all(old),
        _ => stream.write_all(VERSION_REPLY),
    })?;
    run_plain(&refreshed, LOOKS).await?;
    assert_eq!(findings_told(&refreshed)?, [""]);
    Ok(())
}


#[tokio::test]
async fn any_other_finding_is_told_at_the_first_look() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(|sink| sink, failed_unit)?;
    replying(&rig, PONG, b"COMMAND UNAVAILABLE\0")?;
    fs::remove_file(rig.env.database_dir.join("daily.cvd"))?;
    run_plain(&rig, 1).await?;
    assert_eq!(findings_told(&rig)?, ["version_unreadable,signatures_missing,freshclam_not_active"]);
    Ok(())
}


#[tokio::test]
async fn a_reload_changes_the_interval_and_the_limit_of_the_next_round() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    replying(&rig, PONG, VERSION_REPLY)?;
    let env = Arc::clone(&rig.env);
    let reload = move |number: u64| {
        if number == 1 {
            change_settings(&env, |current| ClamavSettings {
                state_interval_seconds: SHORT_INTERVAL,
                stale_after_hours: 1,
                ..current
            });
        } else if number == SHORT_POLLS + LOOKS {
            change_settings(&env, |current| ClamavSettings {
                stale_after_hours: LONG_HOURS,
                ..current
            });
        }
    };
    let polls = SHORT_POLLS + LOOKS + SHORT_POLLS;
    run_polls(&rig, &Arc::new(AtomicU64::new(0)), polls, reload).await?;
    assert_eq!(findings_told(&rig)?, ["", "signatures_stale", ""]);
    Ok(())
}


#[tokio::test]
async fn a_section_turned_off_asks_nothing_and_starts_afresh_when_it_is_on_again() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let received = replying(&rig, PONG, VERSION_REPLY)?;
    change_settings(&rig.env, |current| ClamavSettings { enabled: false, ..current });
    let pauses = run_plain(&rig, THREE).await?;
    assert_eq!(pauses, [MINUTE, MINUTE, MINUTE]);
    assert_eq!(received.try_iter().count(), 0);
    let env = Arc::clone(&rig.env);
    let switch = move |number: u64| {
        change_settings(&env, |current| ClamavSettings {
            enabled: number != TWO,
            ..current
        })
    };
    run_polls(&rig, &Arc::new(AtomicU64::new(0)), SHORT_POLLS, switch).await?;
    assert_eq!(findings_told(&rig)?, ["", ""]);
    Ok(())
}


/// Real lines up to `bytes`, the last one padded.
fn filled(bytes: usize) -> String {
    let line = "{\"message\":\"kept\"}\n";
    let whole = line.repeat(bytes / line.len());
    format!("{}{whole}", " ".repeat(bytes - whole.len()))
}


#[tokio::test]
async fn a_full_spool_asks_clamd_nothing_is_told_once_and_leaves_the_spool_as_it_was() -> TestResult {
    let rig = rig()?;
    let received = replying(&rig, PONG, VERSION_REPLY)?;
    let sink = &rig.env.scan.sink;
    let before = filled(BOUND - 1);
    fs::write(&sink.spool, &before)?;
    fs::write(&sink.sending, "x")?;
    let mut memory = ClamavMemory {
        looked_at: Some(0),
        ..ClamavMemory::default()
    };
    let _logging = scoped_logging();
    for round in 1..=TWO {
        memory = look(&rig.env, rig.env.scan.settings.load_full(), memory, round, BUILT).await?;
        assert_eq!(
            memory,
            ClamavMemory {
                looked_at: None,
                again: 0,
                refused: round
            }
        );
    }
    assert_eq!(received.try_iter().count(), 0);
    assert_eq!(spool_text(&rig)?, before);
    fs::remove_file(&sink.sending)?;
    memory = look(&rig.env, rig.env.scan.settings.load_full(), memory, THREE, BUILT).await?;
    assert_eq!((memory.looked_at, memory.refused), (None, THREE));
    assert_eq!(received.try_iter().count() as u64, TWO);
    assert_eq!(spool_text(&rig)?, before);
    let real = filled(BOUND / WORDS.len());
    fs::write(&sink.spool, &real)?;
    memory = look(&rig.env, rig.env.scan.settings.load_full(), memory, THREE, BUILT).await?;
    assert_eq!((memory.looked_at, memory.refused), (Some(THREE), 0));
    let text = spool_text(&rig)?;
    let added = text.strip_prefix(&real).ok_or("the lines of others were changed")?;
    assert_eq!(added.lines().count(), 1);
    assert!(added.contains("ostyr.linux.clamav"));
    Ok(())
}


/// The lanes that ordinary users fill may bring the spool to their ceiling, and one segment more: the state of the antivirus is still told.
#[tokio::test]
async fn the_lanes_of_the_users_at_their_ceiling_never_silence_the_state() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let sink = &rig.env.scan.sink;
    let ceiling = usize::try_from(lanes_ceiling(SPOOL_BOUND))?;
    let flood = filled(ceiling + ceiling);
    fs::write(&sink.spool, &flood)?;
    let memory = ClamavMemory {
        again: LAST_LOOK_AGAIN,
        ..ClamavMemory::default()
    };
    let after = look(&rig.env, rig.env.scan.settings.load_full(), memory, 1, BUILT + AGE).await?;
    assert_eq!((after.looked_at, after.again, after.refused), (Some(1), 0, 0));
    let text = spool_text(&rig)?;
    let added = text.strip_prefix(&flood).ok_or("the lines of others were changed")?;
    let line: Value = serde_json::from_str(added)?;
    assert_eq!(line.pointer("/ostyr/clamav/findings"), Some(&json!(["clamd_unreachable"])));
    Ok(())
}


/// The spool is full at the last look of a clamd that is away, then has room: the line leaves a minute later, without five looks more.
#[tokio::test]
async fn a_refused_line_is_tried_again_at_the_next_poll() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let received = replying(&rig, b"", b"")?;
    let (spool, looks) = (rig.env.scan.sink.spool.clone(), LOOKS);
    let full = filled(BOUND);
    let written = Arc::new(AtomicU64::new(0));
    let done = Arc::clone(&written);
    let at_pause = move |number: u64| {
        let changed = if number == looks - 1 {
            fs::write(&spool, &full).is_ok()
        } else {
            number == looks && fs::write(&spool, "").is_ok()
        };
        done.fetch_add(u64::from(changed), Ordering::SeqCst);
    };
    run_polls(&rig, &Arc::new(AtomicU64::new(0)), LOOKS + 1, at_pause).await?;
    assert_eq!(written.load(Ordering::SeqCst), TWO);
    assert_eq!(findings_told(&rig)?, ["clamd_unreachable"]);
    assert_eq!(received.try_iter().count() as u64, LOOKS);
    Ok(())
}


#[test]
fn a_full_spool_is_logged_at_each_change_only() -> TestResult {
    let mut memory = ClamavMemory::default();
    let first = captured_logs(|| {
        memory = after_refusal(memory);
    })?;
    assert_eq!(first.matches("no room in the spool").count(), 1);
    let second = captured_logs(|| {
        memory = after_refusal(memory);
    })?;
    assert_eq!(second.matches("no room in the spool").count(), 0);
    assert_eq!(memory.refused, TWO);
    let again = captured_logs(|| {
        memory = after_line(after_line(memory));
    })?;
    assert_eq!(again.matches("room in the spool again").count(), 1);
    assert!(again.contains("refused=2"));
    assert_eq!(memory, ClamavMemory::default());
    Ok(())
}


fn no_thread(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    Err(std::io::Error::other("no thread"))
}


#[tokio::test]
async fn a_refused_thread_is_a_failed_round_and_never_the_end_of_the_agent() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(|sink| OutcomeSink { spawn: no_thread, ..sink }, active)?;
    let after = look_once(&rig).await?;
    assert_eq!(after, ClamavMemory::default());
    let retry = ClamavMemory { refused: TWO, ..after };
    let settled = ClamavMemory { looked_at: Some(1), ..retry };
    assert_eq!(write_state(&rig.env, "line".to_owned(), settled, retry).await?, retry);
    assert_eq!(run_plain(&rig, THREE).await?.len() as u64, THREE);
    assert_eq!(spool_text(&rig)?, "");
    Ok(())
}


#[tokio::test]
async fn a_spool_that_cannot_be_used_ends_the_agent() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    fs::create_dir(&rig.env.scan.sink.spool)?;
    assert!(look_once(&rig).await.is_err());
    assert!(write_state(&rig.env, "line".to_owned(), ClamavMemory::default(), ClamavMemory::default())
        .await
        .is_err());
    assert!(run_plain(&rig, 1).await.is_err());
    Ok(())
}


#[test]
fn production_reads_the_directory_of_the_package() -> TestResult {
    let rig = rig()?;
    let env = production_clamav_state_env(Arc::clone(&rig.env.scan), active);
    assert_eq!(env.database_dir, Path::new("/var/lib/clamav"));
    assert!(Arc::ptr_eq(&env.scan, &rig.env.scan));
    Ok(())
}


#[test]
fn each_failure_after_the_pong_has_its_answer() -> TestResult {
    let kind = std::io::ErrorKind::ConnectionReset;
    let answers = [
        ClamdError::Write(kind),
        ClamdError::Read(kind),
        ClamdError::ReplyCut,
        ClamdError::UnreadableDate,
        ClamdError::ReplyTooLong,
        ClamdError::Unrecognised,
    ]
    .map(no_version);
    let expected = [
        ClamdAnswer::Unreachable,
        ClamdAnswer::Unreachable,
        ClamdAnswer::Unreachable,
        ClamdAnswer::DateRefused,
        ClamdAnswer::NoVersion,
        ClamdAnswer::NoVersion,
    ];
    assert_eq!(answers, expected);
    Ok(())
}
