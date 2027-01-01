#![cfg(target_os = "linux")]


#[path = "common/capture.rs"]
mod capture;
#[path = "common/localhost.rs"]
mod localhost;
#[path = "common/private.rs"]
mod private;
#[path = "common/sink.rs"]
mod sink;
#[path = "common/types.rs"]
mod types;
#[path = "watch/bus.rs"]
mod watch_bus;
#[path = "watch/ends.rs"]
mod watch_ends;


use alert_meanings::model::Language;
use capture::{Capture, ANCHOR};
use localhost::test_pki;
use oncall::channel::validate_channel;
use oncall::error::{FileFault, StackError, TransportError, TransportKind};
use oncall::model::{Channel, ChannelKind, Message};
use oncall::settings::TransportSettings;
use oncall::stack_disks::{available_bytes, free_space};
use oncall::stack_docker::{exit_failure, production_tools, run_capped};
use oncall::stack_files::read_fault;
use oncall::stack_model::{BusState, EndRecord, ServiceRecord, StackSettings, StackState, Tools, WatchedDisk, WatchedFile};
use oncall::stack_run::{check_webhook, choose_settings, watch, watch_log, watch_transport};
use oncall::stack_settings::read_watch_settings;
use oncall::stack_state::{load_state, new_state_path, read_state, store_state};
use oncall::transport::send_discord;
use oncall::types::SendFn;
use private::write_private;
use serde_json::{json, Value};
use sink::spawn_sink;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::{tempdir, TempDir};
use tracing::Level;
use types::TestResult;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-stack-watch");


const SHIPPED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/compose/config/stack-watch.yaml");


const SHIPPED_DISK_BYTES: u64 = 21_474_836_480;


const GOOD_SECRET: &str = "123456789012345678/AbC-_9";


const MARKER: &str = "TOKENMARKERzz9876";


const ESCAPE: char = '\u{1b}';


const COMPLETE: u8 = 0;


const FAILED: u8 = 1;


const NO_WEBHOOK: u8 = 3;


const NOT_SENT: u8 = 4;


const BOOT: u64 = 5_000;


const TICK: u64 = 60;


const HOUR_TICKS: u64 = 60;


const UNHEALTHY_AFTER: u64 = 600;


const NOT_SERVING_AFTER: u64 = 2_100;


const SETTLED_AFTER: u64 = 1_800;


const REPEAT_AFTER: u64 = 86_400;


const SEND_TIMEOUT_MILLIS: u64 = 10_000;


/// The minutes at which an unrecorded message leaves again: at once, then after 2, 4, 8 and 15 minutes.
const SEND_MINUTES: [u64; 7] = [0, 1, 3, 7, 15, 30, 45];


const SHORT_LIMIT: u64 = 1;


/// The minutes after the third try of a message at which it is tried again.
const LATER_TRIES: [u64; 4] = [4, 12, 27, 42];


/// The directory of the host that the child of `a_log_line_that_cannot_be_written_never_stops_the_message` watches.
const FULL_LOG_ROOT: &str = "OSTYR_TEST_FULL_LOG_ROOT";


const FULL_LOG_TEST: &str = "a_log_line_that_cannot_be_written_never_stops_the_message";


const CHILD_LIMIT: &str = "60";


const TEST_LIMIT: u64 = 60;


/// Another figure than `TEST_LIMIT`, so the stub `timeout` tells the two apart.
const RESTART_LIMIT: u64 = 61;


const ID_WIDTH: usize = 64;


const MAX_IDS: usize = 128;


const MAX_RECORDS: usize = 273;


const MAX_OUTPUT: usize = 65_536;


const MAX_SETTINGS: usize = 16_384;


const MAX_STATE: usize = 131_072;


const MAX_CLOCK: usize = 64;


const CHAIN_DEPTH: usize = 8;


const PRIVATE_BITS: u32 = 0o600;


const OPEN_BITS: u32 = 0o644;


const PERMISSION_BITS: u32 = 0o777;


const EXECUTABLE_BITS: u32 = 0o755;


const KILL_SIGNAL: i32 = 9;


/// Exit code of `timeout` when it ended the command itself.
const TIMED_OUT: i32 = 124;


const STATUS_NO_CONTENT: u16 = 204;


const STATUS_BAD_REQUEST: u16 = 400;


const MAX_FILES: usize = 8;


const MAX_FILE_PATH: usize = 256;


const MIN_FILE_AGE: u64 = 3_600;


const MAX_FILE_AGE: u64 = 2_678_400;


const MAX_AHEAD: u64 = 300;


const DOCKER_LIMIT: u64 = 10;


const DOCKER_KILL: u64 = 2;


const PRODUCTION_RESTART_LIMIT: u64 = 45;


const MAX_DISKS: usize = 4;


const MAX_ENDS: usize = 64;


const MAX_END_NAME: usize = 140;


const MAX_END_SECONDS: u64 = 253_402_300_799;


const LARGEST_STEP: u64 = 30;


const MIN_FREE: u64 = 1_073_741_824;


const MAX_FREE: u64 = 17_592_186_044_416;


/// Figures of a file system whose two sizes and two counts differ, and what they give.
const BLOCK_SIZE: u64 = 1_048_576;


const FRAGMENT_SIZE: u64 = 4_096;


const FREE_BLOCKS: u64 = 11;


const AVAILABLE_BLOCKS: u64 = 3;


const AVAILABLE_BYTES: u64 = 12_288;


/// Twenty-nine minutes above the limit: one less than what settles a disk.
const ALMOST_SETTLED: u64 = 1_740;


/// The wall clock of every run: far from the uptime, and fixed.
const WALL_SECONDS: u64 = 1_800_000_000;


/// The start of what follows a service that is told, as it is sent.
const UPDATED: &str = "\nRestart nothing if you have just updated Ostyr: the database may still be working\\.\nIn deploy/compose, read its log: ";


const SETTINGS: &str = "expected: []
ignored: []
unhealthy_after_seconds: 600
not_serving_after_seconds: 2100
settled_after_seconds: 1800
repeat_after_seconds: 86400
";


/// As `docker` does: an id that is gone gives no line and exit code 1; `restart` and `start` follow the file of that name (exit code, state left, `block`).
const DOCKER_STUB: &str = r#"#!/bin/sh
here=${0%/*}
printf '%s\n' "$@" -- >> "$here/calls"
/usr/bin/cat "/proc/$$/environ" > "$here/environ"
/usr/bin/readlink "/proc/$$/fd/0" "/proc/$$/fd/2" > "$here/streams"
mode=$(/usr/bin/cat "$here/mode")
[ "$mode" != hang ] || exec /usr/bin/sleep 600
[ "$mode" != down ] || exit 1
if [ "$3" = restart ] || [ "$3" = start ]; then
    for id; do :; done
    printf '%s\n' "$*" >> "$here/acts"
    /usr/bin/cp "$here/run/state.json" "$here/at-act"
    read -r code after store < "$here/$3"
    [ "$code" != hang ] || exec /usr/bin/sleep 600
    /usr/bin/sed -i "s/^$id [a-z]* /$id $after /" "$here/lines"
    [ "$store" != block ] || /usr/bin/mkdir "$here/run/state.json.new"
    printf 'DOCKERTEXTMARKER\n'
    printf 'DOCKERTEXTMARKER\n' >&2
    exit "$code"
fi
if [ "$3" = ps ]; then
    exec /usr/bin/cat "$here/ids"
fi
if [ "$mode" = once ]; then
    printf ok > "$here/mode"
    exit 1
fi
shift 7
status=0
for id; do
    /usr/bin/grep "^$id " "$here/lines" || status=1
done
[ "$mode" != padded ] || /usr/bin/cat "$here/pad"
[ "$mode" != endless ] || exec /usr/bin/yes
exit $status
"#;


const TIMEOUT_STUB: &str = r#"#!/bin/sh
here=${0%/*}
printf '%s\n' "$1" "$2" >> "$here/limits"
shift 2
exec "$@"
"#;


static EXECUTABLES: LazyLock<Result<TempDir, String>> = LazyLock::new(|| write_executables().map_err(|error| error.to_string()));


fn write_executables() -> Result<TempDir, Box<dyn Error>> {
    let directory = tempdir()?;
    [("docker", DOCKER_STUB), ("timeout", TIMEOUT_STUB)]
        .iter()
        .try_for_each(|(name, text)| -> TestResult {
            let path = directory.path().join(name);
            fs::write(&path, text)?;
            fs::set_permissions(&path, PermissionsExt::from_mode(EXECUTABLE_BITS))?;
            Ok(())
        })?;
    Ok(directory)
}


struct Host {
    directory: TempDir,
    tools: Tools,
}


fn at(host: &Host, name: &str) -> PathBuf {
    host.directory.path().join(name)
}


fn put(host: &Host, name: &str, text: impl AsRef<[u8]>) -> TestResult {
    Ok(fs::write(at(host, name), text)?)
}


fn text_of(host: &Host, name: &str) -> Result<String, Box<dyn Error>> {
    Ok(fs::read_to_string(at(host, name))?)
}


fn host() -> Result<Host, Box<dyn Error>> {
    let shared = EXECUTABLES.as_ref().map_err(Clone::clone)?;
    let directory = tempdir()?;
    symlink(shared.path().join("docker"), directory.path().join("docker"))?;
    let made = Host {
        tools: Tools {
            timeout: PathBuf::from("/usr/bin/timeout"),
            docker: directory.path().join("docker"),
            limit_seconds: TEST_LIMIT,
            restart_limit_seconds: RESTART_LIMIT,
            kill_after_seconds: SHORT_LIMIT,
            free_space: given_free,
        },
        directory,
    };
    fs::create_dir(at(&made, "run"))?;
    fs::create_dir(at(&made, "hook"))?;
    write_private(&at(&made, "hook/discord"), GOOD_SECRET)?;
    put(&made, "settings.yaml", SETTINGS)?;
    put(&made, "mode", "ok")?;
    put(&made, "answer", "ok")?;
    put(&made, "sent", "")?;
    put(&made, "acts", "")?;
    put(&made, "restart", "0 running\n")?;
    put(&made, "start", "0 running\n")?;
    containers(&made, &[])?;
    Ok(made)
}


/// The reader double: the free bytes of a path are the number written in the file of that path.
fn given_free(path: &Path) -> Result<u64, FileFault> {
    let text = fs::read_to_string(path).map_err(read_fault)?;
    text.parse().map_err(|_error| FileFault::NotRegular)
}


fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(WALL_SECONDS)
}


/// Sixty-four hex digits made from a small number.
fn id(number: usize) -> String {
    format!("{number:0>ID_WIDTH$x}")
}


fn line(number: usize, state: &str, restarts: u64, service: &str) -> String {
    format!("{} {state} 0 {restarts} unless-stopped {service}\n", id(number))
}


fn containers(host: &Host, lines: &[String]) -> TestResult {
    let ids: String = lines
        .iter()
        .filter_map(|text| text.split_once(' '))
        .map(|(first, _)| format!("{first}\n"))
        .collect();
    put(host, "ids", ids)?;
    put(host, "lines", lines.concat())
}


/// The sender double: it keeps what it was given and the state file it found, then answers as the file `answer` says.
fn double(settings: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    let hook = settings.secret_dirs.get("default").ok_or(TransportError::NoSecretsDir)?;
    let root = Path::new(hook).parent().ok_or(TransportError::Target)?;
    let state = root.join("run/state.json");
    let entry = json!({
        "subject": message.subject, "body": message.body, "timeout": settings.timeout_millis, "ca": settings.ca_file,
        "channel": [channel.name.as_str(), channel.tenant.as_str(), channel.target.as_str()], "secret_file": channel.secret_file,
        "discord": channel.kind == ChannelKind::Discord, "valid": validate_channel(channel).is_ok(),
        "state": fs::read_to_string(&state).map_err(TransportError::Io)?,
    });
    OpenOptions::new()
        .append(true)
        .open(root.join("sent"))
        .and_then(|mut sent| writeln!(sent, "{entry}"))
        .map_err(TransportError::Io)?;
    match fs::read_to_string(root.join("answer")).map_err(TransportError::Io)?.as_str() {
        "limited" => Err(TransportError::RateLimited),
        "timeout" => Err(TransportError::Request(TransportKind::Timeout)),
        "format" => Err(TransportError::SecretFormat),
        "drop" => fs::remove_dir_all(root.join("run")).map_err(TransportError::Io),
        "fill" => fs::write(root.join("volume"), "0").map_err(TransportError::Io),
        "block" => fs::create_dir(new_state_path(&state)).map_err(TransportError::Io),
        _ => Ok(()),
    }
}


/// The real Discord sender pointed at the local stub whose port is in the file `port`.
fn local_send(settings: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    let hook = settings.secret_dirs.get("default").ok_or(TransportError::NoSecretsDir)?;
    let file = Path::new(hook).parent().ok_or(TransportError::Target)?.join("port");
    let port: u16 = fs::read_to_string(file)
        .map_err(TransportError::Io)?
        .parse()
        .map_err(|_error| TransportError::Target)?;
    let local = Channel {
        target: format!("https://localhost:{port}/api/webhooks"),
        ..channel.clone()
    };
    send_discord(settings, &local, message, "localhost", Some(port))
}


fn arguments(host: &Host) -> Vec<String> {
    ["settings.yaml", "run/state.json", "hook"]
        .iter()
        .map(|name| at(host, name).display().to_string())
        .collect()
}


fn tick_with(host: &Host, now: u64, send: SendFn) -> Result<u8, Box<dyn Error>> {
    put(host, "clock", format!("{now}.99 12.34\n"))?;
    Ok(watch(&arguments(host), &host.tools, &at(host, "clock"), wall, send))
}


fn tick(host: &Host, now: u64) -> Result<u8, Box<dyn Error>> {
    tick_with(host, now, double)
}


fn sent(host: &Host) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(text_of(host, "sent")?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn field(entry: &Value, name: &str) -> String {
    entry.get(name).and_then(Value::as_str).map_or_else(String::new, str::to_string)
}


fn bodies(host: &Host) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(sent(host)?.iter().map(|entry| field(entry, "body")).collect())
}


fn last_body(host: &Host) -> Result<String, Box<dyn Error>> {
    Ok(bodies(host)?.pop().ok_or("nothing was sent")?)
}


fn state(host: &Host) -> Result<StackState, Box<dyn Error>> {
    Ok(load_state(&at(host, "run/state.json"))?)
}


fn record(host: &Host, name: &str) -> Result<ServiceRecord, Box<dyn Error>> {
    Ok(state(host)?.records.get(name).cloned().ok_or("no such record")?)
}


/// A host whose start message is sent, one tick before `BOOT`.
fn started(lines: &[String]) -> Result<Host, Box<dyn Error>> {
    let made = host()?;
    containers(&made, lines)?;
    assert_eq!(tick(&made, BOOT - TICK)?, COMPLETE);
    put(&made, "sent", "")?;
    put(&made, "calls", "")?;
    Ok(made)
}


fn logged(level: Level, run: impl FnOnce() -> Result<u8, Box<dyn Error>>) -> Result<(u8, String), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let capture = Capture(Arc::new(Mutex::new(Vec::new())));
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let code = tracing::subscriber::with_default(subscriber, run)?;
    let bytes = capture.0.lock().map_err(|error| error.to_string())?.clone();
    Ok((code, String::from_utf8(bytes)?))
}


fn chain(error: &(dyn Error + 'static)) -> String {
    std::iter::successors(Some(error), |inner| (*inner).source())
        .take(CHAIN_DEPTH)
        .map(|inner| format!("{inner} {inner:?} "))
        .collect()
}


#[test]
fn a_run_with_everything_serving_sends_only_the_start_message() -> TestResult {
    let host = host()?;
    containers(&host, &[line(1, "running healthy", 0, "web"), line(1 + 1, "running none", 0, "nats")])?;
    assert_eq!(tick(&host, BOOT)?, COMPLETE);
    assert_eq!(sent(&host)?.len(), 1);
    assert!(last_body(&host)?.starts_with("Ostyr now watches its own services"));
    assert!(state(&host)?.started_sent);
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT + TICK))?;
    assert_eq!((code, log.as_str()), (COMPLETE, ""));
    assert_eq!(sent(&host)?.len(), 1);
    Ok(())
}


#[test]
fn a_problem_is_sent_once_and_stored() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    assert_eq!(tick(&host, BOOT + UNHEALTHY_AFTER - TICK - 1)?, COMPLETE);
    assert!(sent(&host)?.is_empty());
    let now = BOOT + UNHEALTHY_AFTER - TICK;
    let (code, log) = logged(Level::INFO, || tick(&host, now))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("WARN") && log.contains("web: unhealthy for 10 min"));
    assert!(last_body(&host)?.starts_with(&format!("Ostyr's pages \\(web\\): not working for 10 min{UPDATED}")));
    assert_eq!(record(&host, "web")?.reported_at, Some(now));
    let (_, quiet) = logged(Level::INFO, || tick(&host, now + TICK))?;
    assert_eq!(quiet, "");
    assert_eq!(sent(&host)?.len(), 1);
    assert_eq!(tick(&host, now + REPEAT_AFTER)?, COMPLETE);
    assert_eq!(sent(&host)?.len(), 1 + 1);
    Ok(())
}


#[test]
fn the_sender_gets_the_fixed_channel_the_deadline_and_the_ca_file() -> TestResult {
    let host = host()?;
    put(&host, "settings.yaml", format!("{SETTINGS}ca_file: /etc/lab/ca.pem\n"))?;
    tick(&host, BOOT)?;
    let entry = sent(&host)?.pop().ok_or("nothing was sent")?;
    assert_eq!(entry.get("timeout"), Some(&json!(SEND_TIMEOUT_MILLIS)));
    assert_eq!(field(&entry, "ca"), "/etc/lab/ca.pem");
    assert_eq!(entry.get("valid"), Some(&json!(true)));
    assert_eq!(entry.get("discord"), Some(&json!(true)));
    assert_eq!(field(&entry, "secret_file"), "discord");
    assert_eq!(
        entry.get("channel"),
        Some(&json!(["stack-watch", "default", "https://discord.com/api/webhooks"]))
    );
    Ok(())
}


#[test]
fn a_failed_send_is_tried_again_at_the_next_run() -> TestResult {
    let host = host()?;
    containers(&host, &[line(1, "running unhealthy", 0, "web")])?;
    put(&host, "answer", "limited")?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, NOT_SENT);
    assert!(log.contains("the message was not sent: the receiver rate-limited the request"));
    assert!(!state(&host)?.started_sent);
    put(&host, "answer", "ok")?;
    assert_eq!(tick(&host, BOOT + TICK)?, COMPLETE);
    assert!(bodies(&host)?.iter().all(|body| body.starts_with("Ostyr now watches its own services")));
    assert_eq!((state(&host)?.send_tries, state(&host)?.last_try), (0, 0));

    let due = BOOT + UNHEALTHY_AFTER;
    put(&host, "answer", "timeout")?;
    assert_eq!(tick(&host, due)?, NOT_SENT);
    assert_eq!(record(&host, "web")?.reported_at, None);
    assert_eq!((state(&host)?.send_tries, state(&host)?.last_try), (1, due));
    put(&host, "answer", "ok")?;
    assert_eq!(tick(&host, due + TICK)?, COMPLETE);
    assert!(last_body(&host)?.starts_with("Ostyr's pages \\(web\\): not working for 11 min"));

    containers(&host, &[line(1, "running healthy", 0, "web")])?;
    let steady = due + TICK + TICK;
    tick(&host, steady)?;
    put(&host, "answer", "timeout")?;
    assert_eq!(tick(&host, steady + SETTLED_AFTER)?, NOT_SENT);
    put(&host, "answer", "ok")?;
    assert_eq!(tick(&host, steady + SETTLED_AFTER + TICK)?, COMPLETE);
    assert_eq!(last_body(&host)?, "Ostyr's pages \\(web\\): works again");
    assert_eq!(record(&host, "web")?.reported_at, None);
    let count = sent(&host)?.len();
    tick(&host, steady + SETTLED_AFTER + TICK + TICK)?;
    assert_eq!(sent(&host)?.len(), count);
    Ok(())
}


/// The minutes of one hour at which a message left, one run a minute.
fn send_minutes(host: &Host) -> Result<Vec<u64>, Box<dyn Error>> {
    (0..HOUR_TICKS).try_fold(Vec::new(), |mut minutes, minute| {
        let before = sent(host)?.len();
        let leftover = new_state_path(&at(host, "run/state.json"));
        if leftover.is_dir() {
            fs::remove_dir(&leftover)?;
        }
        tick(host, BOOT + minute * TICK)?;
        if sent(host)?.len() > before {
            minutes.push(minute);
        }
        Ok(minutes)
    })
}


#[test]
fn an_unrecorded_delivery_is_not_repeated_every_minute() -> TestResult {
    ["timeout", "block"].iter().try_for_each(|answer| -> TestResult {
        let host = host()?;
        put(&host, "answer", answer)?;
        assert_eq!(send_minutes(&host)?, SEND_MINUTES, "{answer}");
        Ok(())
    })?;
    let host = host()?;
    put(&host, "answer", "drop")?;
    assert_eq!(send_minutes(&host)?, [0]);
    Ok(())
}


#[test]
fn a_failure_after_a_recovery_that_was_refused_is_sent_once() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    let first = BOOT + UNHEALTHY_AFTER;
    assert_eq!(tick(&host, first)?, COMPLETE);
    containers(&host, &[line(1, "running healthy", 0, "web")])?;
    let steady = first + TICK;
    tick(&host, steady)?;
    put(&host, "answer", "timeout")?;
    let settled = steady + SETTLED_AFTER;
    assert_eq!(tick(&host, settled)?, NOT_SENT);
    assert_eq!(tick(&host, settled + TICK)?, NOT_SENT);
    assert_eq!(last_body(&host)?, "Ostyr's pages \\(web\\): works again");

    containers(&host, &[line(1, "running unhealthy", 0, "web")])?;
    let failing = settled + TICK + TICK;
    assert_eq!(tick(&host, failing)?, COMPLETE);
    let due = failing + UNHEALTHY_AFTER;
    put(&host, "sent", "")?;
    assert_eq!(tick(&host, due - 1)?, COMPLETE);
    assert!(sent(&host)?.is_empty());
    assert_eq!(tick(&host, due)?, NOT_SENT);
    assert!(last_body(&host)?.starts_with("Ostyr's pages \\(web\\): not working for 10 min"));
    let tried = (1..HOUR_TICKS).try_fold(Vec::new(), |mut minutes, minute| {
        let before = sent(&host)?.len();
        if LATER_TRIES.last() == Some(&minute) {
            put(&host, "answer", "ok")?;
        }
        tick(&host, due + minute * TICK)?;
        if sent(&host)?.len() > before {
            minutes.push(minute);
        }
        Ok::<_, Box<dyn Error>>(minutes)
    })?;
    assert_eq!(tried, LATER_TRIES);
    Ok(())
}


#[test]
fn a_message_that_waits_is_named_and_leaves_once_the_wait_is_over() -> TestResult {
    let host = host()?;
    put(&host, "answer", "timeout")?;
    tick(&host, BOOT)?;
    tick(&host, BOOT + TICK)?;
    put(&host, "answer", "ok")?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT + TICK + TICK))?;
    assert_eq!(code, NOT_SENT);
    assert!(log.contains("a message is due and waits for its next try"));
    assert_eq!(sent(&host)?.len(), 1 + 1);
    assert_eq!(tick(&host, BOOT + TICK + TICK + TICK)?, COMPLETE);
    assert!(state(&host)?.started_sent);
    Ok(())
}


#[test]
fn nothing_is_sent_when_the_state_cannot_be_stored() -> TestResult {
    let host = host()?;
    fs::remove_dir(at(&host, "run"))?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, FAILED);
    assert!(log.contains("the run failed: the state file cannot be written (entity not found)"));
    assert!(sent(&host)?.is_empty());
    Ok(())
}


#[test]
fn the_clocks_are_stored_before_the_send_and_the_result_after_it() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    let now = BOOT + UNHEALTHY_AFTER;
    assert_eq!(tick(&host, now)?, COMPLETE);
    let entry = sent(&host)?.pop().ok_or("nothing was sent")?;
    let seen: StackState = serde_json::from_str(&field(&entry, "state"))?;
    let web = seen.records.get("web").ok_or("no record")?;
    assert_eq!((web.unhealthy_since, web.reported_at), (Some(BOOT - TICK), None));
    assert_eq!((seen.send_tries, seen.last_try), (1, now));
    assert_eq!(record(&host, "web")?.reported_at, Some(now));
    assert_eq!(state(&host)?.send_tries, 0);
    Ok(())
}


#[test]
fn docker_that_hangs_is_reported_and_the_services_keep_their_clocks() -> TestResult {
    let mut host = started(&[line(1, "running starting", 0, "web")])?;
    let before = record(&host, "web")?;
    put(&host, "mode", "hang")?;
    host.tools.limit_seconds = SHORT_LIMIT;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("the containers are read again") && log.contains("the state of the containers cannot be read"));
    assert!(log.contains("a Docker command ended with exit code 124"));
    put(&host, "mode", "down")?;
    assert_eq!(tick(&host, BOOT + UNHEALTHY_AFTER)?, COMPLETE);
    assert!(last_body(&host)?.starts_with("Ostyr cannot see its services for 10 min: is Docker running?"));
    assert_eq!(record(&host, "web")?, before);
    Ok(())
}


#[test]
fn a_container_that_goes_away_is_read_again() -> TestResult {
    let host = started(&[line(1, "running healthy", 0, "web")])?;
    put(&host, "mode", "once")?;
    assert_eq!(tick(&host, BOOT)?, COMPLETE);
    assert_eq!(record(&host, "(docker)")?.not_serving_since, None);
    let one_line = line(1, "running healthy", 0, "web");
    put(&host, "ids", format!("{}\n{}\n", id(1), id(1 + 1)))?;
    put(&host, "lines", one_line)?;
    assert_eq!(tick(&host, BOOT + TICK)?, COMPLETE);
    assert_eq!(record(&host, "(docker)")?.not_serving_since, Some(BOOT + TICK));
    Ok(())
}


#[test]
fn a_talkative_docker_is_cut() -> TestResult {
    let one = line(1, "running healthy", 0, "web");
    let host = started(std::slice::from_ref(&one))?;
    put(&host, "mode", "padded")?;
    put(&host, "pad", "x".repeat(MAX_OUTPUT - one.len()))?;
    tick(&host, BOOT)?;
    assert_eq!(record(&host, "(docker)")?.not_serving_since, None);
    assert_eq!(record(&host, "(lines)")?.not_serving_since, Some(BOOT));
    put(&host, "pad", "x".repeat(MAX_OUTPUT - one.len() + 1))?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + TICK))?;
    assert!(log.contains("a Docker command printed more than 65536 bytes"));
    assert_eq!(record(&host, "(docker)")?.not_serving_since, Some(BOOT + TICK));
    put(&host, "mode", "endless")?;
    let (_, endless) = logged(Level::INFO, || tick(&host, BOOT + TICK + TICK))?;
    assert!(endless.contains("a Docker command printed more than 65536 bytes"));
    let limit = TEST_LIMIT.to_string();
    let (status, bytes) = run_capped(
        Command::new("/usr/bin/timeout")
            .args([limit.as_str(), "/usr/bin/yes"])
            .stdout(Stdio::piped()),
    )?;
    assert_eq!(bytes.len(), MAX_OUTPUT + 1);
    assert!(!status.success() && status.code() != Some(TIMED_OUT));
    Ok(())
}


#[test]
fn a_list_that_is_not_ids_or_too_long_is_not_read() -> TestResult {
    let many: Vec<String> = (0..=MAX_IDS).map(|number| line(number, "running healthy", 0, "web")).collect();
    let host = started(many.get(..MAX_IDS).ok_or("too few")?)?;
    assert_eq!(record(&host, "(docker)")?.not_serving_since, None);
    assert_eq!(record(&host, "(lines)")?.not_serving_since, None);
    let refused = [
        many.iter().map(|text| text.split_at(ID_WIDTH).0).collect::<Vec<_>>().join("\n"),
        "--privileged\n".to_string(),
        format!("{}\r\n", id(1)),
        format!("{}\n\n", id(1)),
    ];
    refused.iter().enumerate().try_for_each(|(index, ids)| -> TestResult {
        put(&host, "ids", ids)?;
        put(&host, "calls", "")?;
        let now = BOOT + REPEAT_AFTER * (1 + index as u64);
        let (_, log) = logged(Level::INFO, || tick(&host, now))?;
        assert!(log.contains("the container list is not a list of at most 128 ids"), "{ids}");
        assert!(!text_of(&host, "calls")?.contains("inspect"), "{ids}");
        Ok(())
    })
}


#[test]
fn no_container_at_all_is_a_reading_and_an_expected_service_is_missing() -> TestResult {
    let host = started(&[])?;
    put(&host, "settings.yaml", SETTINGS.replace("expected: []", "expected: [web]"))?;
    tick(&host, BOOT)?;
    assert!(!text_of(&host, "calls")?.contains("inspect"));
    assert_eq!(record(&host, "(docker)")?.not_serving_since, None);
    assert_eq!(tick(&host, BOOT + NOT_SERVING_AFTER)?, COMPLETE);
    assert!(last_body(&host)?.starts_with("Ostyr's pages \\(web\\): stopped for 35 min\nTo start it, in deploy/compose: "));
    Ok(())
}


#[test]
fn a_refused_settings_file_keeps_the_last_accepted_one() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    put(&host, "settings.yaml", SETTINGS.replace(": 600", ": 60"))?;
    let accepted = tick(&host, BOOT).and_then(|_code| state(&host))?.accepted;
    assert_eq!(accepted.as_ref().map(|settings| settings.unhealthy_after_seconds), Some(TICK));
    put(&host, "sent", "")?;
    put(&host, "settings.yaml", "expected: [web\n")?;
    fs::remove_file(at(&host, "run/state.json"))?;
    let kept = StackState {
        accepted: accepted.clone(),
        started_sent: true,
        ..StackState::default()
    };
    store_state(&at(&host, "run/state.json"), &kept)?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("the settings file is refused, the last accepted settings are used: settings:"));
    assert_eq!(tick(&host, BOOT + TICK)?, COMPLETE);
    assert!(last_body(&host)?.starts_with("Ostyr's pages \\(web\\): not working for 1 min"));
    assert_eq!(state(&host)?.accepted, accepted);
    assert_eq!(record(&host, "(settings)")?.not_serving_since, Some(BOOT));
    assert_eq!(tick(&host, BOOT + NOT_SERVING_AFTER)?, COMPLETE);
    assert!(last_body(&host)?.starts_with("config/stack\\-watch\\.yaml is refused for 35 min: the old settings are still used"));
    Ok(())
}


#[test]
fn without_an_accepted_settings_file_the_defaults_are_used() -> TestResult {
    let host = host()?;
    containers(&host, &[line(1, "running unhealthy", 0, "web")])?;
    fs::remove_file(at(&host, "settings.yaml"))?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert!(log.contains("are used: cannot be read (entity not found)"));
    assert_eq!(state(&host)?.accepted, None);
    tick(&host, BOOT + UNHEALTHY_AFTER - 1)?;
    assert_eq!(sent(&host)?.len(), 1);
    tick(&host, BOOT + UNHEALTHY_AFTER)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    let defaults = StackSettings {
        expected: Vec::new(),
        ignored: Vec::new(),
        unhealthy_after_seconds: UNHEALTHY_AFTER,
        not_serving_after_seconds: NOT_SERVING_AFTER,
        settled_after_seconds: SETTLED_AFTER,
        repeat_after_seconds: REPEAT_AFTER,
        language: Language::English,
        ca_file: None,
        restart_nats_after_full_disk: None,
        disks: Vec::new(),
        files: Vec::new(),
        ends_file: None,
    };
    assert_eq!(choose_settings(Err(StackError::NotUtf8), None), (defaults, None));
    Ok(())
}


#[test]
fn a_settings_change_applies_at_the_next_run() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    put(&host, "settings.yaml", SETTINGS.replace("ignored: []", "ignored: [web]"))?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT + UNHEALTHY_AFTER))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("INFO") && log.contains("settings accepted, changed: ignored\n"));
    assert!(sent(&host)?.is_empty() && !state(&host)?.records.contains_key("web"));
    let every = "expected: [a]\nlanguage: fr\nignored: []\nunhealthy_after_seconds: 61\nnot_serving_after_seconds: 62\nsettled_after_seconds: 63\n\
                 repeat_after_seconds: 64\nca_file: /ca\nrestart_nats_after_full_disk: d\n\
                 disks: [{name: d, path: /, min_free_bytes: 1073741824}]\nfiles: [{name: b, path: /b, max_age_seconds: 3600}]\n";
    put(&host, "settings.yaml", every)?;
    let (_, all) = logged(Level::INFO, || tick(&host, BOOT + UNHEALTHY_AFTER))?;
    let fields =
        "expected, language, ignored, unhealthy_after_seconds, not_serving_after_seconds, settled_after_seconds, repeat_after_seconds, ca_file, \
                  restart_nats_after_full_disk, disks, files";
    assert!(all.contains(&format!("changed: {fields}\n")));
    Ok(())
}


fn names(count: usize) -> String {
    (0..count).map(|number| format!("s{number}")).collect::<Vec<_>>().join(", ")
}


fn is_accepted(host: &Host, settings: &[u8]) -> Result<bool, Box<dyn Error>> {
    put(host, "settings.yaml", settings)?;
    store_state(&at(host, "run/state.json"), &StackState::default())?;
    tick(host, BOOT)?;
    Ok(state(host)?.accepted.is_some())
}


#[test]
fn a_settings_file_past_a_bound_is_refused() -> TestResult {
    let host = host()?;
    let padded = |size: usize| format!("{SETTINGS}{}", " ".repeat(size - SETTINGS.len()));
    let expected = |list: &str| SETTINGS.replace("expected: []", &format!("expected: [{list}]"));
    let ignored = |list: &str| SETTINGS.replace("ignored: []", &format!("ignored: [{list}]"));
    let good = [
        padded(MAX_SETTINGS),
        expected(&names(MAX_IDS)),
        ignored(&names(MAX_IDS)),
        SETTINGS.replace("86400", "604800"),
        SETTINGS.replace("600", "60"),
        format!("{SETTINGS}ca_file: /{}\n", "a".repeat(MAX_IDS)),
    ];
    good.iter().try_for_each(|text| -> TestResult {
        assert!(is_accepted(&host, text.as_bytes())?, "{text}");
        Ok(())
    })?;
    let times = ["600", "2100", "1800", "86400"];
    let out_of_bounds = times.iter().flat_map(|time| {
        ["59", "604801", "-1", "1e3"]
            .iter()
            .map(|bad| SETTINGS.replace(&format!(": {time}\n"), &format!(": {bad}\n")))
            .collect::<Vec<_>>()
    });
    let refused = [
        padded(MAX_SETTINGS + 1),
        expected(&names(MAX_IDS + 1)),
        ignored(&names(MAX_IDS + 1)),
        expected("web, web"),
        ignored("web, web"),
        expected("\"(docker)\""),
        ignored("\"a b\""),
        expected("&a x, *a"),
        format!("{SETTINGS}other: 1\n"),
        format!("{SETTINGS}ca_file: ca.pem\n"),
        format!("{SETTINGS}ca_file: \"\"\n"),
        SETTINGS.replace("ignored: []\n", ""),
        String::new(),
    ];
    refused.into_iter().chain(out_of_bounds).try_for_each(|text| -> TestResult {
        assert!(!is_accepted(&host, text.as_bytes())?, "{text}");
        Ok(())
    })?;
    assert!(!is_accepted(&host, b"\xff\xfe")?);
    Ok(())
}


/// The largest state a run can store: every name, every container id and every path at full length.
fn largest_state(records: usize) -> StackState {
    let long = |prefix: char, number: usize| format!("{prefix}{number:0>width$}", width = ID_WIDTH - 1);
    StackState {
        records: (0..records)
            .map(|number| {
                (
                    if number < MAX_FILES + MAX_DISKS {
                        format!("({})", long('f', number))
                    } else {
                        long('r', number)
                    },
                    ServiceRecord {
                        container: Some(id(number)),
                        restarts: i64::MAX as u64,
                        not_serving_since: Some(u64::from(u32::MAX)),
                        unhealthy_since: Some(u64::from(u32::MAX)),
                        serving_since: Some(u64::from(u32::MAX)),
                        reported_at: Some(u64::from(u32::MAX)),
                        settled: false,
                    },
                )
            })
            .collect(),
        accepted: Some(StackSettings {
            expected: (0..MAX_IDS).map(|number| long('e', number)).collect(),
            ignored: (0..MAX_IDS).map(|number| long('i', number)).collect(),
            restart_nats_after_full_disk: Some(long('d', 0)),
            disks: (0..MAX_DISKS)
                .map(|number| WatchedDisk {
                    name: long('d', number),
                    path: format!("/{}", "p".repeat(MAX_FILE_PATH - 1)),
                    min_free_bytes: MAX_FREE,
                })
                .collect(),
            files: (0..MAX_FILES)
                .map(|number| WatchedFile {
                    name: long('f', number),
                    path: format!("/{}", "p".repeat(MAX_FILE_PATH - 1)),
                    max_age_seconds: MAX_FILE_AGE,
                })
                .collect(),
            ends_file: Some(format!("/{}", "p".repeat(MAX_FILE_PATH - 1))),
            ..StackSettings::default()
        }),
        started_sent: true,
        send_tries: usize::MAX,
        last_try: u64::from(u32::MAX),
        bus: Some(BusState {
            armed: true,
            room_since: Some(u64::from(u32::MAX)),
            last_restart: Some(u64::from(u32::MAX)),
            tried: Some(id(1)),
        }),
        ends: (0..MAX_ENDS)
            .map(|number| {
                (
                    format!("e{number:0>width$}", width = MAX_END_NAME - 1),
                    EndRecord {
                        end: MAX_END_SECONDS,
                        told: Some(LARGEST_STEP),
                    },
                )
            })
            .collect(),
    }
}


#[test]
fn a_broken_state_file_starts_again() -> TestResult {
    let host = host()?;
    let path = at(&host, "run/state.json");
    let largest = largest_state(MAX_RECORDS);
    store_state(&path, &largest)?;
    assert_eq!(load_state(&path)?, largest);
    let text = serde_json::to_string(&largest)?;
    let spaces = MAX_STATE.checked_sub(text.len()).ok_or("the largest state does not fit")?;
    fs::write(&path, format!("{text}{}", " ".repeat(spaces)))?;
    assert_eq!(read_state(&path), largest);
    let bad_settings = StackState {
        accepted: Some(StackSettings {
            expected: vec!["@everyone".to_string()],
            ..StackSettings::default()
        }),
        ..StackState::default()
    };
    let refused: Vec<(Vec<u8>, &str)> = vec![
        (format!("{text}{}", " ".repeat(spaces + 1)).into_bytes(), "larger than 131072 bytes"),
        (serde_json::to_vec(&largest_state(MAX_RECORDS + 1))?, "more than 273 records"),
        (b"not json".to_vec(), "not a state of this program"),
        (b"\xff".to_vec(), "not a state of this program"),
        (Vec::new(), "not a state of this program"),
        (b"{\"records\":{},\"other\":1}".to_vec(), "not a state of this program"),
        (serde_json::to_vec(&bad_settings)?, "the setting `expected` is not valid"),
    ];
    refused.iter().try_for_each(|(bytes, reason)| -> TestResult {
        fs::write(&path, bytes)?;
        let before = sent(&host)?.len();
        let (code, log) = logged(Level::WARN, || tick(&host, BOOT))?;
        assert_eq!(code, COMPLETE);
        assert!(
            log.contains("the state file is refused, every clock starts again") && log.contains(reason),
            "{reason}: {log}"
        );
        assert!(sent(&host)?.len() == before + 1 && last_body(&host)?.starts_with("Ostyr now watches its own services"));
        assert_eq!(record(&host, "(docker)")?.serving_since, Some(BOOT));
        Ok(())
    })?;
    fs::remove_file(&path)?;
    let (_, absent) = logged(Level::INFO, || Ok(u8::from(read_state(&path) == StackState::default())))?;
    assert_eq!(absent, "");
    let (_, unreadable) = logged(Level::INFO, || {
        Ok(u8::from(read_state(&at(&host, "clock/state.json")) == StackState::default()))
    })?;
    assert!(unreadable.contains("the state file is refused"));
    Ok(())
}


#[test]
fn a_path_that_is_not_a_file_never_blocks_the_run() -> TestResult {
    let host = host()?;
    let path = at(&host, "run/state.json");
    let fifo = |target: &Path| rustix::fs::mknodat(rustix::fs::CWD, target, rustix::fs::FileType::Fifo, PRIVATE_BITS.into(), 0);
    fifo(&path)?;
    fs::remove_file(at(&host, "settings.yaml"))?;
    fifo(&at(&host, "settings.yaml"))?;
    let (code, log) = logged(Level::WARN, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("not a regular file"));
    assert!(fs::symlink_metadata(&path)?.is_file());
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    put(&host, "sent", "")?;
    assert_eq!(tick(&host, BOOT)?, FAILED);
    assert!(sent(&host)?.is_empty());
    Ok(())
}


#[test]
fn the_state_is_private_and_a_leftover_is_never_followed() -> TestResult {
    let host = host()?;
    let path = at(&host, "run/state.json");
    put(&host, "victim", "untouched")?;
    symlink(at(&host, "victim"), new_state_path(&path))?;
    assert_eq!(tick(&host, BOOT)?, COMPLETE);
    assert_eq!(text_of(&host, "victim")?, "untouched");
    assert_eq!(fs::symlink_metadata(&path)?.permissions().mode() & PERMISSION_BITS, PRIVATE_BITS);
    fs::write(new_state_path(&path), "x".repeat(MAX_STATE))?;
    fs::set_permissions(new_state_path(&path), PermissionsExt::from_mode(OPEN_BITS))?;
    assert_eq!(tick(&host, BOOT + TICK)?, COMPLETE);
    assert_eq!(fs::symlink_metadata(&path)?.permissions().mode() & PERMISSION_BITS, PRIVATE_BITS);
    assert_eq!(state(&host)?.records.len(), "dls".len());
    Ok(())
}


#[test]
fn a_leftover_that_cannot_be_removed_is_named_and_nothing_is_sent() -> TestResult {
    let host = host()?;
    fs::create_dir(new_state_path(&at(&host, "run/state.json")))?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert!(code == FAILED && sent(&host)?.is_empty());
    assert!(log.contains("the state file cannot be written (is a directory)"), "{log}");
    Ok(())
}


#[test]
fn the_uptime_is_the_first_number_and_nothing_is_done_without_it() -> TestResult {
    let host = host()?;
    let run = |clock: &[u8]| -> Result<u8, Box<dyn Error>> {
        put(&host, "clock", clock)?;
        Ok(watch(&arguments(&host), &host.tools, &at(&host, "clock"), wall, double))
    };
    let refused: Vec<&[u8]> = vec![b"", b"\n", b"+5000.1 2.2\n", b"\xff.1 2\n", b"18446744073709551616.1 2\n", b".5 2\n"];
    refused.iter().try_for_each(|clock| -> TestResult {
        let (code, log) = logged(Level::INFO, || run(clock))?;
        assert_eq!(code, FAILED);
        assert!(log.contains("the run failed: the uptime cannot be read"));
        Ok(())
    })?;
    let padded = |size: usize| format!("{:<size$}", "5000.99 12.34");
    assert_eq!(run(padded(MAX_CLOCK + 1).as_bytes())?, FAILED);
    assert!(sent(&host)?.is_empty() && !at(&host, "run/state.json").exists() && !at(&host, "calls").exists());
    assert_eq!(run(padded(MAX_CLOCK).as_bytes())?, COMPLETE);
    assert_eq!(state(&host)?.records.get("(docker)").and_then(|docker| docker.serving_since), Some(BOOT));
    Ok(())
}


#[test]
fn the_environment_of_docker_is_empty() -> TestResult {
    let host = started(&[line(1, "running healthy", 0, "web")])?;
    tick(&host, BOOT)?;
    assert_eq!(text_of(&host, "environ")?, "");
    assert_eq!(text_of(&host, "streams")?, "/dev/null\n/dev/null\n");
    Ok(())
}


#[test]
fn the_two_commands_are_the_measured_ones() -> TestResult {
    let mut host = started(&[line(1, "running healthy", 0, "web"), line(1 + 1, "running none", 0, "nats")])?;
    let shared = EXECUTABLES.as_ref().map_err(Clone::clone)?;
    symlink(shared.path().join("timeout"), at(&host, "timeout"))?;
    host.tools.timeout = at(&host, "timeout");
    tick(&host, BOOT)?;
    assert_eq!(text_of(&host, "limits")?, "--kill-after=1\n60\n--kill-after=1\n60\n");
    let template = "{{.ID}} {{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.State.ExitCode}} \
                    {{.RestartCount}} {{or .HostConfig.RestartPolicy.Name \"no\"}} {{index .Config.Labels \"com.docker.compose.service\"}}";
    let host_option = "--host\nunix:///var/run/docker.sock";
    let filters = "--filter\nlabel=com.docker.compose.project=ostyr\n--filter\nlabel=com.docker.compose.oneoff=False";
    assert_eq!(
        text_of(&host, "calls")?,
        format!(
            "{host_option}\nps\n--all\n--no-trunc\n--quiet\n{filters}\n--\n{host_option}\ninspect\n--type\ncontainer\n--format\n{template}\n{}\n{}\n--\n",
            id(1),
            id(1 + 1)
        )
    );
    Ok(())
}


/// Between one byte and the size of the disk.
fn is_a_real_figure(read: Result<u64, FileFault>, path: &Path) -> TestResult {
    let free = read?;
    let figures = rustix::fs::statvfs(path)?;
    assert!(free > 0 && free <= figures.f_blocks * figures.f_frsize, "{free}");
    Ok(())
}


#[test]
fn the_production_tools_are_fixed() -> TestResult {
    let tools = production_tools();
    assert_eq!((tools.timeout, tools.docker), ("/usr/bin/timeout".into(), "/usr/bin/docker".into()));
    assert_eq!((tools.limit_seconds, tools.kill_after_seconds), (DOCKER_LIMIT, DOCKER_KILL));
    assert_eq!(tools.restart_limit_seconds, PRODUCTION_RESTART_LIMIT);
    let host = host()?;
    is_a_real_figure((tools.free_space)(host.directory.path()), host.directory.path())?;
    assert_eq!(
        (tools.free_space)(&at(&host, "absent")),
        Err(FileFault::Read { kind: ErrorKind::NotFound })
    );
    Ok(())
}


#[test]
fn a_command_that_cannot_run_is_named_without_its_cause() -> TestResult {
    let mut host = host()?;
    host.tools.timeout = at(&host, "absent");
    let (code, log) = logged(Level::TRACE, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("a Docker command cannot be run (entity not found)") && !log.contains("os error"));
    let no_pipe = run_capped(Command::new("/usr/bin/true").stdout(Stdio::null()));
    assert_eq!(no_pipe.map(|_done| ()).map_err(|error| error.kind()), Err(ErrorKind::Other));
    assert!(matches!(exit_failure(ExitStatus::from_raw(KILL_SIGNAL)), StackError::Killed));
    Ok(())
}


#[test]
fn a_webhook_that_cannot_be_used_is_told_at_every_run_and_the_message_waits() -> TestResult {
    let host = host()?;
    let hook = at(&host, "hook/discord");
    let malformed = ["", "\n", "https://discord.com/api/webhooks/1/abc", "abc"];
    malformed.iter().enumerate().try_for_each(|(index, secret)| -> TestResult {
        write_private(&hook, secret)?;
        let (code, log) = logged(Level::INFO, || tick(&host, BOOT + TICK * index as u64))?;
        assert_eq!(code, NO_WEBHOOK);
        assert!(log.contains("no usable Discord webhook: nobody is told"));
        Ok(())
    })?;
    assert!(sent(&host)?.is_empty());
    assert_eq!((state(&host)?.send_tries, state(&host)?.started_sent), (0, false));
    fs::remove_file(&hook)?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT + HOUR_TICKS * TICK))?;
    assert_eq!(code, FAILED);
    assert!(log.contains("the run failed: nobody is told, the webhook file cannot be used"));
    assert_eq!(record(&host, "(docker)")?.serving_since, Some(BOOT));
    write_private(&hook, GOOD_SECRET)?;
    assert_eq!(tick(&host, BOOT + HOUR_TICKS * TICK + 1)?, COMPLETE);
    assert_eq!(sent(&host)?.len(), 1);
    write_private(&hook, "")?;
    assert_eq!(tick(&host, BOOT + HOUR_TICKS * TICK + TICK)?, NO_WEBHOOK);
    Ok(())
}


#[test]
fn a_webhook_emptied_before_the_send_ends_with_its_own_code() -> TestResult {
    let host = host()?;
    put(&host, "answer", "format")?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, NO_WEBHOOK);
    assert!(log.contains("no usable Discord webhook: nobody is told"));
    assert!(!state(&host)?.started_sent);
    Ok(())
}


#[test]
fn the_binary_refuses_wrong_arguments_before_it_reads_anything() -> TestResult {
    EXECUTABLES.as_ref().map_err(Clone::clone)?;
    let cases: Vec<&[&str]> = vec![&[], &["a", "b"], &["a", "b", "c", "d"]];
    cases.iter().try_for_each(|given| -> TestResult {
        let output = Command::new(PROGRAM).args(*given).output()?;
        assert_eq!(output.status.code(), Some(i32::from(FAILED)));
        assert!(output.stdout.is_empty());
        let told = String::from_utf8(output.stderr)?;
        assert!(told.contains("ERROR") && told.contains("usage: ostyr-stack-watch <settings.yaml> <state.json> <webhook-dir>"));
        assert!(!told.contains(ESCAPE), "a colour code would reach the journal");
        assert_eq!(told.lines().count(), 1);
        Ok(())
    })
}


#[test]
fn the_binary_ends_with_its_own_code_when_its_log_is_full() -> TestResult {
    let full = OpenOptions::new().write(true).open("/dev/full")?;
    let status = Command::new(PROGRAM).stderr(full).status()?;
    assert_eq!(status.code(), Some(i32::from(FAILED)));
    Ok(())
}


/// The run of the child: the log of the program on a full standard error, the doubles for the rest.
fn watch_with_full_log(root: &Path) -> TestResult {
    tracing::subscriber::set_global_default(watch_log())?;
    let given: Vec<String> = ["settings.yaml", "run/state.json", "hook"]
        .iter()
        .map(|name| root.join(name).display().to_string())
        .collect();
    let tools = Tools {
        timeout: PathBuf::from("/usr/bin/timeout"),
        docker: root.join("docker"),
        limit_seconds: TEST_LIMIT,
        restart_limit_seconds: RESTART_LIMIT,
        kill_after_seconds: SHORT_LIMIT,
        free_space: given_free,
    };
    let code = watch(&given, &tools, &root.join("clock"), wall, double);
    Ok(fs::write(root.join("code"), code.to_string())?)
}


#[test]
fn a_log_line_that_cannot_be_written_never_stops_the_message() -> TestResult {
    if let Some(root) = std::env::var_os(FULL_LOG_ROOT) {
        watch_with_full_log(Path::new(&root))
    } else {
        let host = started(&[line(1, "running unhealthy", 0, "web")])?;
        put(&host, "clock", format!("{}.0 1.0\n", BOOT + UNHEALTHY_AFTER))?;
        let status = Command::new("/usr/bin/timeout")
            .arg(CHILD_LIMIT)
            .arg(std::env::current_exe()?)
            .args(["--exact", FULL_LOG_TEST, "--nocapture"])
            .env(FULL_LOG_ROOT, host.directory.path())
            .stdout(Stdio::null())
            .stderr(OpenOptions::new().write(true).open("/dev/full")?)
            .status()?;
        assert!(last_body(&host)?.starts_with("Ostyr's pages \\(web\\): not working for 11 min"));
        assert_eq!(text_of(&host, "code")?, COMPLETE.to_string());
        assert!(status.success());
        Ok(())
    }
}


#[test]
fn the_binary_uses_the_real_paths_and_the_real_sender() -> TestResult {
    let source = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/ostyr-stack-watch.rs"))?;
    let body = source.split_once("fn main()").ok_or("no main")?.1;
    let call: String = body.split_whitespace().collect();
    assert!(call.ends_with("Ok(ExitCode::from(watch(&arguments,&production_tools(),Path::new(UPTIME_FILE),SystemTime::now,send_one,)))}"));
    assert!(source.contains("use std::time::SystemTime;\n"));
    assert!(source.contains("use oncall::stack_docker::production_tools;\nuse oncall::stack_run::{watch, watch_log, UPTIME_FILE};\n"));
    assert!(source.contains("use oncall::transport::send_one;\n"));
    assert_eq!(source.matches("fn ").count(), 1);
    assert_eq!(oncall::stack_run::UPTIME_FILE, "/proc/uptime");
    Ok(())
}


#[test]
fn no_line_and_no_error_holds_the_webhook() -> TestResult {
    let pki = test_pki()?;
    let sink = spawn_sink(
        pki.server_config.clone(),
        vec![(STATUS_BAD_REQUEST, String::new()), (STATUS_NO_CONTENT, String::new())],
    )?;
    let host = host()?;
    write_private(&at(&host, "hook/discord"), format!("1/{MARKER}"))?;
    put(&host, "port", sink.port.to_string())?;
    put(&host, "ca.pem", &pki.ca_pem)?;
    put(&host, "settings.yaml", format!("{SETTINGS}ca_file: {}\n", at(&host, "ca.pem").display()))?;
    let (refused, first) = logged(Level::TRACE, || tick_with(&host, BOOT, local_send))?;
    assert_eq!(refused, NOT_SENT);
    let stored = text_of(&host, "run/state.json")?;
    let (accepted, second) = logged(Level::TRACE, || tick_with(&host, BOOT + TICK, local_send))?;
    assert_eq!(accepted, COMPLETE);
    let seen = sink.seen.join().map_err(|_panic| "sink panicked")??;
    assert_eq!(seen.iter().filter(|request| request.request_line.contains(MARKER)).count(), 1 + 1);

    let transport = watch_transport(&at(&host, "hook").display().to_string(), &StackSettings::default());
    write_private(&at(&host, "hook/discord"), format!("1/{MARKER}/x"))?;
    let malformed = check_webhook(&transport).err().ok_or("a malformed webhook was accepted")?;
    let (code, third) = logged(Level::TRACE, || tick(&host, BOOT + TICK + TICK))?;
    assert_eq!(code, NO_WEBHOOK);
    fs::set_permissions(at(&host, "hook/discord"), PermissionsExt::from_mode(OPEN_BITS))?;
    let open = check_webhook(&transport).err().ok_or("an open webhook file was accepted")?;
    let (_, fourth) = logged(Level::TRACE, || tick(&host, BOOT + TICK + TICK + TICK))?;
    assert!(first.contains("the message was not sent") && third.contains("nobody is told") && fourth.contains("secret-file checks"));
    let texts = [
        first,
        second,
        third,
        fourth,
        stored,
        text_of(&host, "run/state.json")?,
        chain(&StackError::Webhook(malformed)),
        chain(&StackError::Webhook(open)),
    ];
    texts.iter().for_each(|text| {
        assert!(!text.contains(MARKER) && !text.contains("api/webhooks"), "{text}");
    });
    Ok(())
}


/// Settings with one `files` entry for each name, path and age.
fn with_files(entries: &[(&str, &str, u64)]) -> String {
    let list: String = entries
        .iter()
        .map(|(name, path, age)| format!("  - name: \"{name}\"\n    path: \"{path}\"\n    max_age_seconds: {age}\n"))
        .collect();
    format!("{SETTINGS}files:\n{list}")
}


fn path_of(host: &Host, name: &str) -> String {
    at(host, name).display().to_string()
}


/// A settings file with the entry `backup`, whose path is `stamp`.
fn watch_stamp(host: &Host) -> TestResult {
    put(host, "settings.yaml", with_files(&[("backup", &path_of(host, "stamp"), MIN_FILE_AGE)]))
}


fn stamp_at(host: &Host, time: SystemTime) -> TestResult {
    put(host, "stamp", "")?;
    Ok(OpenOptions::new().write(true).open(at(host, "stamp"))?.set_modified(time)?)
}


fn stamp_aged(host: &Host, seconds: u64) -> TestResult {
    stamp_at(host, wall() - Duration::from_secs(seconds))
}


/// One message at the threshold and not before, with its exact text; the path and the fault are in the one journal line only.
fn told_at_the_threshold(host: &Host, text: &str, words: &str, fault: &str) -> TestResult {
    assert_eq!(tick(host, BOOT)?, COMPLETE);
    assert_eq!(tick(host, BOOT + NOT_SERVING_AFTER - 1)?, COMPLETE);
    assert!(sent(host)?.is_empty(), "{fault}");
    let (code, log) = logged(Level::INFO, || tick(host, BOOT + NOT_SERVING_AFTER))?;
    assert_eq!(code, COMPLETE);
    assert_eq!(bodies(host)?, [format!("\\(backup\\): {words} for 35 min")]);
    assert_eq!(log.lines().count(), 1, "{log}");
    let line = format!("(backup): {text} for 35 min, {}: {fault}\n", path_of(host, "stamp"));
    assert!(log.contains(" WARN ") && log.ends_with(&line), "{log}");
    let message = text_of(host, "sent")?;
    let told: Value = serde_json::from_str(&message)?;
    assert!(["subject", "body"].iter().all(|name| !field(&told, name).contains("stamp")));
    Ok(())
}


#[test]
fn a_file_is_fresh_up_to_its_limit_and_too_old_one_second_later() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    stamp_aged(&host, MIN_FILE_AGE)?;
    tick(&host, BOOT)?;
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    assert_eq!(record(&host, "(backup)")?.not_serving_since, None);
    assert!(sent(&host)?.is_empty());
    let old = started(&[])?;
    watch_stamp(&old)?;
    stamp_aged(&old, MIN_FILE_AGE + 1)?;
    told_at_the_threshold(&old, "its last success has been too old", "last success too old", "older than its limit")
}


#[test]
fn a_path_that_is_not_a_regular_file_is_not_trusted_and_never_opened() -> TestResult {
    let unread = "its file is absent or cannot be trusted";
    let absent = started(&[])?;
    watch_stamp(&absent)?;
    told_at_the_threshold(&absent, unread, unread, "cannot be read (entity not found)")?;

    let directory = started(&[])?;
    watch_stamp(&directory)?;
    fs::create_dir(at(&directory, "stamp"))?;
    told_at_the_threshold(&directory, unread, unread, "not a regular file")?;

    let link = started(&[])?;
    stamp_aged(&link, 0)?;
    fs::rename(at(&link, "stamp"), at(&link, "fresh"))?;
    symlink(at(&link, "fresh"), at(&link, "stamp"))?;
    watch_stamp(&link)?;
    told_at_the_threshold(&link, unread, unread, "not a regular file")?;

    let fifo = started(&[])?;
    rustix::fs::mknodat(rustix::fs::CWD, at(&fifo, "stamp"), rustix::fs::FileType::Fifo, PRIVATE_BITS.into(), 0)?;
    watch_stamp(&fifo)?;
    told_at_the_threshold(&fifo, unread, unread, "not a regular file")
}


#[test]
fn a_stamp_below_a_plain_file_is_not_trusted() -> TestResult {
    let host = started(&[])?;
    put(&host, "plain", "")?;
    let below = format!("{}/stamp", path_of(&host, "plain"));
    put(&host, "settings.yaml", with_files(&[("below", &below, MIN_FILE_AGE)]))?;
    tick(&host, BOOT)?;
    assert_eq!(record(&host, "(below)")?.not_serving_since, Some(BOOT));
    Ok(())
}


#[test]
fn a_character_device_is_not_trusted() -> TestResult {
    let host = started(&[])?;
    put(&host, "settings.yaml", with_files(&[("device", "/dev/null", MAX_FILE_AGE)]))?;
    tick(&host, BOOT)?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + NOT_SERVING_AFTER))?;
    assert!(log.contains("/dev/null: not a regular file"), "{log}");
    Ok(())
}


#[test]
fn a_file_dated_ahead_of_the_clock_is_trusted_for_five_minutes_only() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    stamp_at(&host, wall() + Duration::from_secs(MAX_AHEAD))?;
    tick(&host, BOOT)?;
    assert_eq!(record(&host, "(backup)")?.not_serving_since, None);
    let late = started(&[])?;
    watch_stamp(&late)?;
    stamp_at(&late, wall() + Duration::from_secs(MAX_AHEAD + 1))?;
    told_at_the_threshold(
        &late,
        "its file is absent or cannot be trusted",
        "its file is absent or cannot be trusted",
        "dated ahead of the clock",
    )
}


#[test]
fn the_cause_told_is_the_one_of_this_run_on_one_clock() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    stamp_aged(&host, MIN_FILE_AGE + 1)?;
    tick(&host, BOOT)?;
    fs::remove_file(at(&host, "stamp"))?;
    tick(&host, BOOT + TICK)?;
    assert_eq!(state(&host)?.records.len(), "dls".len() + 1);
    assert_eq!(record(&host, "(backup)")?.not_serving_since, Some(BOOT));
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    let text = "\\(backup\\): its file is absent or cannot be trusted for 35 min";
    assert_eq!(bodies(&host)?, [text]);
    Ok(())
}


#[test]
fn files_are_judged_while_docker_cannot_be_read() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    stamp_aged(&host, MIN_FILE_AGE + 1)?;
    put(&host, "mode", "down")?;
    tick(&host, BOOT)?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + NOT_SERVING_AFTER))?;
    let docker = "Ostyr cannot see its services for 35 min: is Docker running?";
    let file = "\\(backup\\): last success too old for 35 min";
    assert_eq!(bodies(&host)?, [format!("{docker}\n{file}")]);
    assert!(log.contains("(docker): the state of the containers cannot be read for 35 min\n"), "{log}");
    Ok(())
}


#[test]
fn files_are_judged_while_the_settings_file_is_refused() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    stamp_aged(&host, 0)?;
    tick(&host, BOOT)?;
    put(&host, "settings.yaml", "files: [\n")?;
    stamp_aged(&host, MIN_FILE_AGE + 1)?;
    tick(&host, BOOT + TICK)?;
    tick(&host, BOOT + TICK + NOT_SERVING_AFTER)?;
    assert!(last_body(&host)?.contains("\\(backup\\): last success too old for 35 min"));
    Ok(())
}


#[test]
fn a_name_taken_out_of_the_settings_leaves_even_without_docker() -> TestResult {
    let host = started(&[line(1, "running starting", 0, "web"), "garbage\n".to_string()])?;
    put(&host, "ids", format!("{}\n", id(1)))?;
    watch_stamp(&host)?;
    tick(&host, BOOT)?;
    let before = state(&host)?.records;
    assert!(before.contains_key("(backup)"));
    put(&host, "mode", "down")?;
    put(&host, "settings.yaml", with_files(&[("feeds", "/absent", MIN_FILE_AGE)]))?;
    tick(&host, BOOT + TICK)?;
    let after = state(&host)?.records;
    assert_eq!(after.keys().collect::<Vec<_>>(), ["(docker)", "(feeds)", "(lines)", "(settings)", "web"]);
    assert_eq!((after.get("web"), after.get("(lines)")), (before.get("web"), before.get("(lines)")));
    put(&host, "mode", "ok")?;
    put(&host, "settings.yaml", SETTINGS)?;
    tick(&host, BOOT + TICK + TICK)?;
    assert!(!state(&host)?.records.contains_key("(feeds)"));
    Ok(())
}


#[test]
fn a_file_is_repeated_after_a_day_and_its_recovery_is_told_once() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    tick(&host, BOOT)?;
    let told = BOOT + NOT_SERVING_AFTER;
    tick(&host, told)?;
    tick(&host, told + REPEAT_AFTER - 1)?;
    assert_eq!(sent(&host)?.len(), 1);
    tick(&host, told + REPEAT_AFTER)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    stamp_aged(&host, 0)?;
    let steady = told + REPEAT_AFTER + TICK;
    tick(&host, steady)?;
    tick(&host, steady + SETTLED_AFTER - 1)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    tick(&host, steady + SETTLED_AFTER)?;
    assert_eq!(last_body(&host)?, "\\(backup\\): back to normal");
    tick(&host, steady + SETTLED_AFTER + TICK)?;
    assert_eq!(sent(&host)?.len(), 1 + 1 + 1);
    Ok(())
}


#[test]
fn a_file_and_a_service_of_one_name_are_two_records() -> TestResult {
    let host = started(&[line(1, "running starting", 0, "back_up")])?;
    put(&host, "settings.yaml", with_files(&[("back_up", "/absent/back", MIN_FILE_AGE)]))?;
    tick(&host, BOOT)?;
    assert_eq!(record(&host, "back_up")?.container, Some(id(1)));
    assert_eq!(record(&host, "(back_up)")?.container, None);
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + NOT_SERVING_AFTER))?;
    let file = "\\(back\\_up\\): its file is absent or cannot be trusted for 35 min";
    let expected = format!("{file}\nback\\_up: keeps restarting for 36 min{UPDATED}");
    assert!(last_body(&host)?.starts_with(&expected) && sent(&host)?.len() == 1);
    assert!(log.contains("back_up: not steady for 36 min\n"), "{log}");
    Ok(())
}


#[test]
fn the_files_of_the_settings_have_bounds_and_a_grammar() -> TestResult {
    let host = host()?;
    let one = |name: &str, path: &str, age: u64| with_files(&[(name, path, age)]);
    let many = |count: usize| -> String {
        let named: Vec<String> = (0..count).map(|number| format!("f{number}")).collect();
        with_files(&named.iter().map(|name| (name.as_str(), "/a", MIN_FILE_AGE)).collect::<Vec<_>>())
    };
    let long = |bytes: usize| format!("/{}", "a".repeat(bytes - 1));
    let good = [
        many(MAX_FILES),
        one("backup", &long(MAX_FILE_PATH), MIN_FILE_AGE),
        one("backup", "/var/lib/.a/...b_C-9", MAX_FILE_AGE),
        one(&"n".repeat(ID_WIDTH), "/a", MIN_FILE_AGE),
        format!("{SETTINGS}files: []\n"),
    ];
    good.iter().try_for_each(|text| -> TestResult {
        assert!(is_accepted(&host, text.as_bytes())?, "{text}");
        Ok(())
    })?;
    let bad_names = [
        "docker",
        "ends",
        "events",
        "lines",
        "settings",
        "",
        "a b",
        "-a",
        "**a**",
        "a\\nb",
        "(backup)",
        "@everyone",
        &"n".repeat(ID_WIDTH + 1),
    ];
    let bad_paths = [
        "a/b", "/a/./b", "/a/../b", "/a/..", "/a b", "/a//b", "/a/b/", "/", "//a", "/\u{e9}", "/a*",
    ];
    let name_reason = "the setting `files.name` is not valid";
    let path_reason = "the setting `files.path` is not valid";
    let named = bad_names.iter().map(|name| (one(name, "/a", MIN_FILE_AGE), name_reason));
    let pathed = bad_paths.iter().map(|path| (one("backup", path, MIN_FILE_AGE), path_reason));
    let others = [
        (many(MAX_FILES + 1), "files: 9 is outside 0..=8"),
        (with_files(&[("a", "/a", MIN_FILE_AGE), ("a", "/b", MIN_FILE_AGE)]), name_reason),
        (one("backup", "", MIN_FILE_AGE), "files.path: 0 is outside 1..=256"),
        (
            one("backup", &long(MAX_FILE_PATH + 1), MIN_FILE_AGE),
            "files.path: 257 is outside 1..=256",
        ),
        (
            one("backup", "/a", MIN_FILE_AGE - 1),
            "files.max_age_seconds: 3599 is outside 3600..=2678400",
        ),
        (
            one("backup", "/a", MAX_FILE_AGE + 1),
            "files.max_age_seconds: 2678401 is outside 3600..=2678400",
        ),
        (format!("{}    other: 1\n", one("backup", "/a", MIN_FILE_AGE)), "unknown field"),
        (format!("{SETTINGS}files: [{{name: a, path: /a}}]\n"), "max_age_seconds"),
    ];
    named.chain(pathed).chain(others).try_for_each(|(text, reason)| -> TestResult {
        let (_, log) = logged(Level::INFO, || Ok(u8::from(is_accepted(&host, text.as_bytes())?)))?;
        assert!(log.contains("the settings file is refused") && log.contains(reason), "{text}\n{log}");
        assert_eq!(state(&host)?.accepted, None);
        Ok(())
    })
}


#[test]
fn a_state_without_files_is_read_and_a_new_one_puts_them_last() -> TestResult {
    let host = host()?;
    let older = r#"{"records":{},"accepted":{"expected":["web"],"ignored":[],"unhealthy_after_seconds":600,"not_serving_after_seconds":2100,"settled_after_seconds":1800,"repeat_after_seconds":86400,"ca_file":null},"started_sent":true,"send_tries":0,"last_try":0}"#;
    put(&host, "run/state.json", older)?;
    let entry = with_files(&[("backup", "/absent", MIN_FILE_AGE)]);
    put(&host, "settings.yaml", entry.replace("expected: []", "expected: [web]"))?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!(code, COMPLETE);
    assert!(log.contains("settings accepted, changed: files\n") && !log.contains("refused"), "{log}");
    assert!(sent(&host)?.is_empty());
    let text = text_of(&host, "run/state.json")?;
    assert!(text.contains(r#""accepted":{"expected":["web"],"ignored":[],"#), "{text}");
    assert!(
        text.contains(r#""ca_file":null,"files":[{"name":"backup","path":"/absent","max_age_seconds":3600}]},"started_sent""#),
        "{text}"
    );
    Ok(())
}


#[test]
fn a_full_state_is_written_by_a_run_and_read_by_the_next_one() -> TestResult {
    let host = started(&[])?;
    let entries: Vec<String> = (0..MAX_FILES).map(|number| format!("f{number}")).collect();
    let files: Vec<(&str, &str, u64)> = entries.iter().map(|name| (name.as_str(), "/absent", MIN_FILE_AGE)).collect();
    let disks = [
        ("d0", "/absent", MIN_FREE),
        ("d1", "/absent", MIN_FREE),
        ("d2", "/absent", MIN_FREE),
        ("d3", "/absent", MIN_FREE),
    ];
    put(
        &host,
        "settings.yaml",
        format!(
            "{}restart_nats_after_full_disk: d0\nends_file: /absent\n{}",
            with_files(&files),
            disk_list(&disks)
        )
        .replace("expected: []", &format!("expected: [{}]", names(MAX_IDS))),
    )?;
    let lines: Vec<String> = (0..MAX_IDS)
        .map(|number| line(number, "running none", 0, &format!("c{number}")))
        .collect();
    containers(&host, &lines)?;
    tick(&host, BOOT)?;
    assert_eq!(state(&host)?.records.len(), MAX_RECORDS);
    put(&host, "mode", "down")?;
    let (_, log) = logged(Level::WARN, || tick(&host, BOOT + TICK))?;
    assert!(!log.contains("the state file is refused"), "{log}");
    assert_eq!(state(&host)?.records.len(), MAX_RECORDS);
    assert_eq!(record(&host, "(f7)")?.not_serving_since, Some(BOOT));
    assert_eq!(record(&host, "(d3)")?.not_serving_since, Some(BOOT));
    Ok(())
}


#[test]
fn a_forged_name_in_the_state_never_reaches_a_message() -> TestResult {
    let host = started(&[])?;
    let due = ServiceRecord {
        not_serving_since: Some(0),
        reported_at: Some(0),
        settled: true,
        ..ServiceRecord::default()
    };
    let mut forged = state(&host)?;
    forged.records.insert("(@everyone)".to_string(), due.clone());
    forged.records.insert("(backup)".to_string(), due);
    store_state(&at(&host, "run/state.json"), &forged)?;
    put(&host, "mode", "down")?;
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    assert!(sent(&host)?.is_empty());
    assert_eq!(state(&host)?.records.keys().collect::<Vec<_>>(), ["(docker)", "(lines)", "(settings)"]);
    Ok(())
}


#[test]
fn the_files_of_a_stored_state_are_checked_again() -> TestResult {
    let host = started(&[])?;
    watch_stamp(&host)?;
    tick(&host, BOOT)?;
    let path = at(&host, "run/state.json");
    load_state(&path)?;
    let kept = text_of(&host, "run/state.json")?;
    let forged = kept.replace("\"name\":\"backup\"", "\"name\":\"@everyone\\nx\"");
    assert_ne!(forged, kept);
    put(&host, "run/state.json", forged)?;
    assert!(load_state(&path).is_err());
    Ok(())
}


/// The `disks` part of a settings file, one entry for each name, path and limit.
fn disk_list(entries: &[(&str, &str, u64)]) -> String {
    let list: String = entries
        .iter()
        .map(|(name, path, limit)| format!("  - name: \"{name}\"\n    path: \"{path}\"\n    min_free_bytes: {limit}\n"))
        .collect();
    format!("disks:\n{list}")
}


fn with_disks(entries: &[(&str, &str, u64)]) -> String {
    format!("{SETTINGS}{}", disk_list(entries))
}


/// A started host that watches the disk `data`, whose free bytes are the number in the file `volume`.
fn watching(free: u64) -> Result<Host, Box<dyn Error>> {
    let made = started(&[])?;
    put(&made, "settings.yaml", with_disks(&[("data", &path_of(&made, "volume"), MIN_FREE)]))?;
    put(&made, "volume", free.to_string())?;
    Ok(made)
}


#[test]
fn a_low_disk_is_told_once_at_ten_minutes_and_its_figures_stay_in_the_journal() -> TestResult {
    let host = watching(MIN_FREE - 1)?;
    assert_eq!(tick(&host, BOOT)?, COMPLETE);
    assert_eq!(tick(&host, BOOT + UNHEALTHY_AFTER - 1)?, COMPLETE);
    assert!(sent(&host)?.is_empty());
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT + UNHEALTHY_AFTER))?;
    assert_eq!(code, COMPLETE);
    let text = "less free space than its limit for 10 min";
    assert_eq!(bodies(&host)?, ["\\(data\\): disk nearly full for 10 min"]);
    let line = format!(
        "(data): {text}, {}: 1073741823 bytes free, its limit is 1073741824\n",
        path_of(&host, "volume")
    );
    assert!(log.lines().count() == 1 && log.contains(" WARN ") && log.ends_with(&line), "{log}");
    let told = sent(&host)?.pop().ok_or("nothing was sent")?;
    assert!(["subject", "body"]
        .iter()
        .all(|name| !field(&told, name).contains("volume") && !field(&told, name).contains("10737")));
    tick(&host, BOOT + UNHEALTHY_AFTER)?;
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    assert_eq!(sent(&host)?.len(), 1);
    Ok(())
}


#[test]
fn a_disk_with_exactly_its_limit_is_not_low() -> TestResult {
    let host = watching(MIN_FREE)?;
    tick(&host, BOOT)?;
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    assert!(sent(&host)?.is_empty());
    assert_eq!(record(&host, "(data)")?.serving_since, Some(BOOT));
    put(&host, "volume", (MIN_FREE - 1).to_string())?;
    let low = BOOT + NOT_SERVING_AFTER + TICK;
    tick(&host, low)?;
    let bad = record(&host, "(data)")?;
    assert_eq!((bad.unhealthy_since, bad.not_serving_since), (Some(low), Some(low)));
    Ok(())
}


#[test]
fn the_free_space_is_what_an_ordinary_process_can_write() -> TestResult {
    let directory = tempdir()?;
    is_a_real_figure(free_space(directory.path()), directory.path())?;
    let read = rustix::fs::statvfs(directory.path())?;
    let figures = rustix::fs::StatVfs {
        f_bsize: BLOCK_SIZE,
        f_frsize: FRAGMENT_SIZE,
        f_bfree: FREE_BLOCKS,
        f_bavail: AVAILABLE_BLOCKS,
        ..read
    };
    assert_eq!(available_bytes(&figures), AVAILABLE_BYTES);
    let huge = rustix::fs::StatVfs {
        f_bavail: u64::MAX,
        ..figures
    };
    assert_eq!(available_bytes(&huge), u64::MAX);
    Ok(())
}


#[test]
fn a_disk_that_cannot_be_read_is_told_at_35_minutes_and_not_as_low() -> TestResult {
    let host = watching(0)?;
    fs::remove_file(at(&host, "volume"))?;
    tick(&host, BOOT)?;
    tick(&host, BOOT + UNHEALTHY_AFTER)?;
    tick(&host, BOOT + NOT_SERVING_AFTER - 1)?;
    assert!(sent(&host)?.is_empty());
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT + NOT_SERVING_AFTER))?;
    let text = "its free space cannot be read for 35 min";
    assert_eq!(bodies(&host)?, ["\\(data\\): free space cannot be read for 35 min"]);
    let line = format!("(data): {text}, {}: cannot be read (entity not found)\n", path_of(&host, "volume"));
    assert!(log.ends_with(&line), "{log}");
    Ok(())
}


#[test]
fn a_disk_that_goes_from_unread_to_low_gets_its_own_ten_minutes() -> TestResult {
    let host = watching(0)?;
    fs::remove_file(at(&host, "volume"))?;
    tick(&host, BOOT)?;
    let low = BOOT + UNHEALTHY_AFTER;
    put(&host, "volume", "0")?;
    tick(&host, low)?;
    tick(&host, low + UNHEALTHY_AFTER - 1)?;
    assert!(sent(&host)?.is_empty());
    tick(&host, low + UNHEALTHY_AFTER)?;
    assert_eq!(bodies(&host)?, ["\\(data\\): disk nearly full for 10 min"]);
    Ok(())
}


#[test]
fn a_low_disk_is_told_without_docker_and_with_a_refused_settings_file() -> TestResult {
    let host = watching(MIN_FREE)?;
    tick(&host, BOOT)?;
    put(&host, "mode", "down")?;
    put(&host, "settings.yaml", "disks: [\n")?;
    put(&host, "volume", "0")?;
    let low = BOOT + TICK;
    tick(&host, low)?;
    tick(&host, low + UNHEALTHY_AFTER)?;
    let docker = "Ostyr cannot see its services for 10 min: is Docker running?";
    let disk = "\\(data\\): disk nearly full for 10 min";
    assert_eq!(bodies(&host)?, [format!("{docker}\n{disk}")]);
    Ok(())
}


#[test]
fn a_low_disk_is_the_first_line_of_a_message_that_is_cut() -> TestResult {
    let host = watching(0)?;
    let lines: Vec<String> = (0..MAX_IDS)
        .map(|number| line(number, "running unhealthy", 0, &format!("a-service-with-a-name-{number}")))
        .collect();
    containers(&host, &lines)?;
    tick(&host, BOOT)?;
    tick(&host, BOOT + UNHEALTHY_AFTER)?;
    let body = last_body(&host)?;
    assert_eq!(body.lines().next(), Some("\\(data\\): disk nearly full for 10 min"), "{body}");
    assert!(body.contains(" more: sudo docker compose") && body.contains(UPDATED), "{body}");
    Ok(())
}


#[test]
fn a_disk_around_its_limit_is_told_once_until_it_has_room_for_30_minutes() -> TestResult {
    let host = watching(0)?;
    tick(&host, BOOT)?;
    let told = BOOT + UNHEALTHY_AFTER;
    tick(&host, told)?;
    assert_eq!(sent(&host)?.len(), 1);
    put(&host, "volume", MIN_FREE.to_string())?;
    let room = told + TICK;
    tick(&host, room)?;
    tick(&host, room + ALMOST_SETTLED)?;
    put(&host, "volume", "0")?;
    let again = room + ALMOST_SETTLED + TICK;
    tick(&host, again)?;
    tick(&host, again + NOT_SERVING_AFTER)?;
    assert_eq!(sent(&host)?.len(), 1);
    put(&host, "volume", MIN_FREE.to_string())?;
    let steady = again + NOT_SERVING_AFTER + TICK;
    tick(&host, steady)?;
    tick(&host, steady + SETTLED_AFTER - 1)?;
    assert_eq!(sent(&host)?.len(), 1);
    tick(&host, steady + SETTLED_AFTER)?;
    assert_eq!(last_body(&host)?, "\\(data\\): back to normal");
    tick(&host, steady + SETTLED_AFTER + TICK)?;
    assert_eq!(sent(&host)?.len(), 1 + 1);
    Ok(())
}


#[test]
fn the_disks_of_the_settings_have_bounds_and_a_grammar() -> TestResult {
    let host = host()?;
    let one = |name: &str, path: &str, limit: u64| with_disks(&[(name, path, limit)]);
    let many = |count: usize| -> String {
        let named: Vec<String> = (0..count).map(|number| format!("d{number}")).collect();
        with_disks(&named.iter().map(|name| (name.as_str(), "/a", MIN_FREE)).collect::<Vec<_>>())
    };
    let long = |bytes: usize| format!("/{}", "a".repeat(bytes - 1));
    let good = [
        many(MAX_DISKS),
        one("data", "/", MIN_FREE),
        one("data", &long(MAX_FILE_PATH), MAX_FREE),
        one(&"n".repeat(ID_WIDTH), "/var/lib/docker", MIN_FREE),
        format!("{SETTINGS}disks: []\n"),
        format!("{}{}", with_files(&[("a", "/a", MIN_FILE_AGE)]), disk_list(&[("b", "/a", MIN_FREE)])),
    ];
    good.iter().try_for_each(|text| -> TestResult {
        assert!(is_accepted(&host, text.as_bytes())?, "{text}");
        Ok(())
    })?;
    let bad_names = [
        "docker",
        "ends",
        "events",
        "lines",
        "settings",
        "",
        "a b",
        "**a**",
        "a\\nb",
        "(data)",
        "@everyone",
    ];
    let bad_paths = ["a", "/a/../b", "/..", "../", "/.", "//", "/a/", "/a b", "/a\\nb"];
    let name_reason = "the setting `disks.name` is not valid";
    let path_reason = "the setting `disks.path` is not valid";
    let named = bad_names.iter().map(|name| (one(name, "/a", MIN_FREE), name_reason));
    let pathed = bad_paths.iter().map(|path| (one("data", path, MIN_FREE), path_reason));
    let shared = format!("{}{}", with_files(&[("a", "/a", MIN_FILE_AGE)]), disk_list(&[("a", "/b", MIN_FREE)]));
    let others = [
        (many(MAX_DISKS + 1), "disks: 5 is outside 0..=4"),
        (with_disks(&[("a", "/a", MIN_FREE), ("a", "/b", MIN_FREE)]), name_reason),
        (shared, name_reason),
        (one("data", "", MIN_FREE), "disks.path: 0 is outside 1..=256"),
        (one("data", &long(MAX_FILE_PATH + 1), MIN_FREE), "disks.path: 257 is outside 1..=256"),
        (
            one("data", "/a", MIN_FREE - 1),
            "disks.min_free_bytes: 1073741823 is outside 1073741824..=17592186044416",
        ),
        (
            one("data", "/a", MAX_FREE + 1),
            "disks.min_free_bytes: 17592186044417 is outside 1073741824..=17592186044416",
        ),
        (format!("{}    other: 1\n", one("data", "/a", MIN_FREE)), "unknown field"),
        (format!("{SETTINGS}disks: [{{name: a, path: /a}}]\n"), "min_free_bytes"),
        (with_files(&[("a", "/", MIN_FILE_AGE)]), "the setting `files.path` is not valid"),
    ];
    named.chain(pathed).chain(others).try_for_each(|(text, reason)| -> TestResult {
        let (_, log) = logged(Level::INFO, || Ok(u8::from(is_accepted(&host, text.as_bytes())?)))?;
        assert!(log.contains("the settings file is refused") && log.contains(reason), "{text}\n{log}");
        assert_eq!(state(&host)?.accepted, None);
        Ok(())
    })
}


#[test]
fn a_disk_is_read_with_the_settings_of_its_run_and_leaves_with_them() -> TestResult {
    let host = watching(0)?;
    tick(&host, BOOT)?;
    assert_eq!(record(&host, "(data)")?.unhealthy_since, Some(BOOT));
    let text = text_of(&host, "run/state.json")?;
    let entry = format!(
        "\"ca_file\":null,\"disks\":[{{\"name\":\"data\",\"path\":\"{}\",\"min_free_bytes\":1073741824}}],\"files\":[]}}",
        path_of(&host, "volume")
    );
    assert!(text.contains(&entry), "{text}");
    put(&host, "mode", "down")?;
    put(&host, "settings.yaml", SETTINGS)?;
    tick(&host, BOOT + TICK)?;
    assert_eq!(state(&host)?.records.keys().collect::<Vec<_>>(), ["(docker)", "(lines)", "(settings)"]);
    Ok(())
}


#[test]
fn without_disks_the_state_and_the_message_are_those_of_before() -> TestResult {
    let host = host()?;
    let older = r#"{"records":{"(docker)":{"container":null,"restarts":0,"not_serving_since":null,"unhealthy_since":null,"serving_since":4940,"reported_at":null,"settled":false},"(lines)":{"container":null,"restarts":0,"not_serving_since":null,"unhealthy_since":null,"serving_since":4940,"reported_at":null,"settled":false},"(settings)":{"container":null,"restarts":0,"not_serving_since":null,"unhealthy_since":null,"serving_since":4940,"reported_at":null,"settled":false}},"accepted":{"expected":[],"ignored":[],"unhealthy_after_seconds":600,"not_serving_after_seconds":2100,"settled_after_seconds":1800,"repeat_after_seconds":86400,"ca_file":null,"files":[]},"started_sent":true,"send_tries":0,"last_try":0}"#;
    put(&host, "run/state.json", older)?;
    let (code, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert_eq!((code, log.as_str()), (COMPLETE, ""));
    assert!(sent(&host)?.is_empty());
    assert_eq!(text_of(&host, "run/state.json")?, older);
    Ok(())
}


#[test]
fn the_disks_of_a_stored_state_are_checked_again() -> TestResult {
    let host = watching(0)?;
    tick(&host, BOOT)?;
    let path = at(&host, "run/state.json");
    load_state(&path)?;
    let kept = text_of(&host, "run/state.json")?;
    let forged = kept.replace("\"name\":\"data\"", "\"name\":\"@everyone\\nx\"");
    assert_ne!(forged, kept);
    put(&host, "run/state.json", forged)?;
    assert!(load_state(&path).is_err());
    Ok(())
}


/// The settings of the tests in the language `language`.
fn in_language(language: &str) -> String {
    SETTINGS.replace("ignored: []", &format!("language: {language}\nignored: []"))
}


#[test]
fn the_words_follow_the_last_accepted_language_when_the_file_is_refused() -> TestResult {
    let host = host()?;
    containers(&host, &[line(1, "running healthy", 0, "web")])?;
    put(&host, "settings.yaml", in_language("fr"))?;
    let (_, log) = logged(Level::INFO, || tick(&host, BOOT))?;
    assert!(log.contains("changed: language\n"), "{log}");
    assert!(last_body(&host)?.starts_with("Ostyr surveille ses propres services"));
    for broken in [in_language("de"), in_language("Fr"), String::from("expected: [\n")] {
        put(&host, "settings.yaml", broken)?;
        tick(&host, BOOT + TICK)?;
    }
    tick(&host, BOOT + TICK + NOT_SERVING_AFTER)?;
    let french = "config/stack\\-watch\\.yaml est refusé depuis 35 min : les anciens réglages servent encore";
    assert_eq!((sent(&host)?.len(), last_body(&host)?.as_str()), (1 + 1, french));
    Ok(())
}


#[test]
fn a_file_refused_from_the_first_run_speaks_english() -> TestResult {
    let host = host()?;
    put(&host, "settings.yaml", in_language("de"))?;
    tick(&host, BOOT)?;
    assert!(last_body(&host)?.starts_with("Ostyr now watches its own services"));
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    assert!(last_body(&host)?.starts_with("config/stack\\-watch\\.yaml is refused for 35 min"));
    Ok(())
}


#[test]
fn english_is_not_written_so_an_older_binary_still_reads_the_state() -> TestResult {
    let host = started(&[])?;
    let text = |found: &Host| -> Result<String, Box<dyn Error>> { Ok(fs::read_to_string(at(found, "run/state.json"))?) };
    assert!(!text(&host)?.contains("language"));
    put(&host, "settings.yaml", in_language("fr"))?;
    tick(&host, BOOT + TICK)?;
    assert!(text(&host)?.contains(r#""accepted":{"expected":[],"language":"fr","ignored":[]"#));
    put(&host, "settings.yaml", in_language("en"))?;
    tick(&host, BOOT + TICK + TICK)?;
    assert!(!text(&host)?.contains("language"));
    Ok(())
}


#[test]
fn a_problem_told_by_the_version_before_is_not_told_again_in_french() -> TestResult {
    let host = started(&[line(1, "running unhealthy", 0, "web")])?;
    let now = BOOT + UNHEALTHY_AFTER;
    tick(&host, now)?;
    assert_eq!(sent(&host)?.len(), 1);
    let before = state(&host)?.accepted.is_some();
    put(&host, "settings.yaml", in_language("fr"))?;
    let (_, log) = logged(Level::INFO, || tick(&host, now + TICK))?;
    assert!(!log.contains("the state file is refused"), "{log}");
    assert!(before && state(&host)?.accepted.is_some());
    assert_eq!(sent(&host)?.len(), 1);
    containers(&host, &[line(1, "running healthy", 0, "web")])?;
    tick(&host, now + TICK + TICK)?;
    tick(&host, now + TICK + TICK + SETTLED_AFTER)?;
    assert_eq!(last_body(&host)?, "Les pages d'Ostyr \\(web\\) : marche de nouveau");
    assert_eq!(sent(&host)?.len(), 1 + 1);
    Ok(())
}


#[test]
fn a_service_that_was_stopped_is_told_as_stopped_with_the_line_that_starts_it() -> TestResult {
    let host = started(&[line(1, "exited healthy", 0, "metricalerts")])?;
    tick(&host, BOOT + NOT_SERVING_AFTER)?;
    let body = last_body(&host)?.replace('\\', "");
    assert!(
        body.starts_with("The search for attacks and failures (metricalerts): stopped for 36 min\nFree some room first if the disk is full. "),
        "{body}"
    );
    assert!(
        body.contains(" To start it: sudo docker start ostyr-metricalerts-1\nRestart nothing"),
        "{body}"
    );
    Ok(())
}


#[test]
fn the_shipped_settings_watch_the_data_disk_and_restart_the_bus() -> TestResult {
    let settings = read_watch_settings(Path::new(SHIPPED))?;
    let disks: Vec<(&str, &str, u64)> = settings
        .disks
        .iter()
        .map(|disk| (disk.name.as_str(), disk.path.as_str(), disk.min_free_bytes))
        .collect();
    assert_eq!(disks, [("data-disk", "/var/lib/docker/volumes", SHIPPED_DISK_BYTES)]);
    assert_eq!(settings.restart_nats_after_full_disk.as_deref(), Some("data-disk"));
    assert_eq!(settings.language, Language::English);
    Ok(())
}
