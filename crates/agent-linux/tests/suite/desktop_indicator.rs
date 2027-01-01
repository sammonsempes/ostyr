use crate::desktop::{audit_rows, claim_ok, order_for, rig, run_ok, Rig};
use crate::support::{captured_logs, captured_logs_at, ANCHOR};
use crate::types::TestResult;
use agent_channel::types::{ClockFn, PauseFn};
use agent_command::model::MAX_DESKTOP_SECONDS;
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_linux::desktop::{desktop_execute_fn, desktop_queue, run_desktop_worker, settle_order, DesktopEnv, NOTICE_TEXT};
use agent_linux::desktop_consent::{MAX_NOTICE_CHARS, NOTIFY_DEADLINE_SECONDS};
use agent_linux::desktop_indicator::{
    advance, advance_observed, advance_unknown, boottime_seconds, capped, endpoint_pids, entries, established_inode, new_state, notice_text, observe,
    observe_with, read_capped, read_line, read_table, relay_inodes, start_time, IndicatorEnv, Line, NoticeKind, Observation, Phase, Step, WatchState,
    CGROUP_PROCS, ENDPOINT_EXE, FINAL_WATCH_SECONDS, MAX_CGROUP_PROCS_BYTES, MAX_ENDPOINT_PIDS, MAX_FD_ENTRIES, MAX_NET_LINE_BYTES,
    MAX_NOTICES_PER_SESSION, NO_START_SECONDS, REARM_SECONDS, RELAY_PORT,
};
use agent_linux::error::SensorError;
use agent_linux::model::CommandSpec;
use agent_linux::types::UpdateFuture;
use parking_lot::Mutex;
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::{BufReader, Cursor, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::current;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Notify;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const SECOND_SESSION: &str = "fedcba9876543210fedcba9876543210";


const MAX: u32 = 600;


const THIRD_SESSION: &str = "00112233445566778899aabbccddeeff";


const UID: u32 = 1000;


const EXPIRES: u64 = 1010;


const EXTRA_ROUNDS: usize = 2;


const BUSY_WORKER_ORDERS: u64 = 2;


const FIVE_POLLS: usize = 5;


const TWO_POLLS: usize = 2;


const EIGHT_POLLS: usize = 8;


const LONG: u64 = 1000;


const GENUINE_PID: u32 = 10;


const FORGED_PID: u32 = 11;


const WRONG_EXE_PID: u32 = 12;


const WEB_PID: u32 = 13;


const NO_STAT_PID: u32 = 14;


const BAD_STAT_PID: u32 = 15;


const START_TICKS: u64 = 4242;


const CLAIMED: u64 = 1000;


const STEP: u64 = 10;


const CONNECTION_ONE: u64 = 111;


const CONNECTION_TWO: u64 = 222;


const CONNECTION_THREE: u64 = 333;


const BASELINE_CONNECTION: u64 = 900;


const WEB_PORT: u16 = 80;


const ESTABLISHED: &str = "01";


const TIME_WAIT: &str = "06";


const TOO_LONG: usize = 300;


const SMALL_CAP: u64 = 10;


const WRITTEN: usize = 100;


const THREE_FILES: usize = 3;


const TWO_FILES: usize = 2;


const MINUTES_FOR_MAX: &str = "10 min";


const SIXTY_ONE: u32 = 61;


const TWO_MINUTES: &str = "2 min";


const ID_BASE: u32 = 100;


const END_INDEX: usize = 2;


const SECOND_TICK: u64 = 2;


const THIRD_TICK: u64 = 3;


const SLOT_POLL_MILLIS: u64 = 5;


const SLOT_POLL_CAP: u32 = 1_000_000;


const FAKE_UID_STEP: u32 = 1;


const FAKE_PID_BASE: u32 = 20;


const IN_UNIT: &str = "in-unit";


const OTHER_OWNER_ROWS: usize = 5000;


const TCP_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";


#[derive(Debug, Clone)]
struct Recorded {
    text: String,
    replace: Option<String>,
    id: u32,
    deadline: Duration,
    machine: String,
}


fn notice_file() -> PathBuf {
    let name = format!("notices-{:?}", current().id()).replace(['(', ')'], "");
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}


fn clock_of(values: &[u64]) -> &'static ClockFn {
    let script = Mutex::new(values.iter().copied().collect::<VecDeque<u64>>());
    let clock: Box<ClockFn> = Box::new(move || {
        let mut queue = script.lock();
        let next = queue.front().copied().unwrap_or(0);
        if queue.len() > 1 {
            queue.pop_front();
        }
        next
    });
    Box::leak(clock)
}


fn notices_sent() -> Vec<Recorded> {
    fs::read_to_string(notice_file())
        .map(|text| {
            text.lines()
                .filter_map(|line| {
                    let mut fields = line.split('\t');
                    Some(Recorded {
                        id: fields.next()?.parse().ok()?,
                        deadline: Duration::from_secs(fields.next()?.parse().ok()?),
                        machine: fields.next()?.to_owned(),
                        replace: Some(fields.next()?.to_owned()).filter(|field| !field.is_empty()),
                        text: fields.next()?.to_owned(),
                    })
                })
                .collect()
        })
        .unwrap_or_else(|error| {
            tracing::debug!(%error, "no notice was recorded");
            Vec::new()
        })
}


fn run_notice(spec: CommandSpec, deadline: Duration) -> UpdateFuture {
    let arguments: Vec<String> = spec.arguments.iter().map(|argument| argument.to_string_lossy().into_owned()).collect();
    let is_notice = arguments.iter().any(|argument| argument.ends_with("notify-send"));
    if is_notice {
        let text = arguments.last().cloned().unwrap_or_else(String::new);
        let replace = arguments.iter().find_map(|argument| argument.strip_prefix("--replace-id=")).unwrap_or("");
        let machine = arguments.first().cloned().unwrap_or_else(String::new);
        let failing = text.contains("FAILREQ");
        let path = notice_file();
        let id = fs::read_to_string(&path).map_or(ID_BASE, |recorded| ID_BASE + recorded.lines().count() as u32);
        let line = format!("{id}\t{}\t{machine}\t{replace}\t{text}\n", deadline.as_secs());
        let written = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut file| file.write_all(line.as_bytes()));
        Box::pin(async move {
            if failing || written.is_err() {
                Err(SensorError::Timeout)
            } else {
                Ok(format!("{id}\n").into_bytes())
            }
        })
    } else {
        run_ok(spec, deadline)
    }
}


fn ramp(steps: usize, then: u64) -> Vec<u64> {
    (0..=steps).map(|index| CLAIMED + index as u64 * STEP).chain([CLAIMED + then]).collect()
}


fn overrun_clock() -> Vec<u64> {
    let max = u64::from(MAX);
    vec![
        CLAIMED,
        CLAIMED + STEP,
        CLAIMED + STEP + STEP,
        CLAIMED + max + max,
        CLAIMED + max + max + max,
    ]
}


fn pause_with(steps: Vec<Box<dyn Fn() + Send + Sync>>) -> &'static PauseFn {
    let called = AtomicUsize::new(0);
    let pause: Box<PauseFn> = Box::new(move |_wait| {
        if let Some(step) = steps.get(called.fetch_add(1, Ordering::SeqCst)) {
            step();
        }
        Box::pin(async {})
    });
    Box::leak(pause)
}


fn tcp_line(slot: usize, remote_port: u16, state: &str, inode: u64) -> String {
    format!("   {slot}: 0100007F:C350 0100007F:{remote_port:04X} {state} 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0\n")
}


fn write_net(proc: &Path, name: &str, rows: &[(u64, &str, u16)]) -> TestResult {
    let mut text = TCP_HEADER.to_owned();
    rows.iter()
        .enumerate()
        .for_each(|(slot, (inode, state, port))| text.push_str(&tcp_line(slot, *port, state, *inode)));
    fs::create_dir_all(proc.join("net"))?;
    fs::write(proc.join(name), text)?;
    Ok(())
}


fn add_process(proc: &Path, pid: u32, cgroup: &str, exe: &str, comm: &str, sockets: &[u64]) -> TestResult {
    let directory = proc.join(pid.to_string());
    fs::create_dir_all(directory.join("fd"))?;
    fs::write(directory.join("cgroup"), format!("{cgroup}\n"))?;
    if cgroup == IN_UNIT {
        let mut listing = fs::OpenOptions::new().create(true).append(true).open(proc.join("cgroup.procs"))?;
        writeln!(listing, "{pid}")?;
    }
    symlink(exe, directory.join("exe"))?;
    fs::write(directory.join("status"), format!("Name:\t{pid}\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\n"))?;
    fs::write(
        directory.join("stat"),
        format!("{pid} ({comm}) S 1 1 1 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 {START_TICKS} 1000 1 0\n"),
    )?;
    sockets
        .iter()
        .enumerate()
        .try_for_each(|(index, inode)| symlink(format!("socket:[{inode}]"), directory.join("fd").join(index.to_string())))?;
    Ok(())
}


fn genuine(proc: &Path, pid: u32, sockets: &[u64]) -> TestResult {
    add_process(proc, pid, IN_UNIT, ENDPOINT_EXE, "rustdesk", sockets)
}


fn set_connections(proc: &Path, inodes: &[u64]) -> TestResult {
    let rows: Vec<(u64, &str, u16)> = inodes.iter().map(|inode| (*inode, ESTABLISHED, RELAY_PORT)).collect();
    write_net(proc, "net/tcp", &rows)
}


fn set_sockets(proc: &Path, pid: u32, inodes: &[u64]) -> TestResult {
    let directory = proc.join(pid.to_string()).join("fd");
    fs::remove_dir_all(&directory)?;
    fs::create_dir_all(&directory)?;
    inodes
        .iter()
        .enumerate()
        .try_for_each(|(index, inode)| symlink(format!("socket:[{inode}]"), directory.join(index.to_string())))?;
    Ok(())
}


fn connect(proc: &Path, inode: u64) -> Box<dyn Fn() + Send + Sync> {
    let owned = proc.to_path_buf();
    Box::new(move || {
        let done = set_connections(&owned, &[inode]).and_then(|()| set_sockets(&owned, GENUINE_PID, &[inode]));
        assert!(done.is_ok());
    })
}


fn disconnect(proc: &Path) -> Box<dyn Fn() + Send + Sync> {
    let owned = proc.to_path_buf();
    Box::new(move || assert!(set_connections(&owned, &[]).is_ok()))
}


fn nothing() -> Box<dyn Fn() + Send + Sync> {
    Box::new(|| {})
}


struct Watched {
    rig: Rig,
    proc: std::path::PathBuf,
}


fn watched(
    marker: &str,
    clock: &[u64],
    steps: Vec<Box<dyn Fn() + Send + Sync>>,
) -> Result<(Watched, agent_linux::desktop::OpenOrder), Box<dyn std::error::Error>> {
    std::sync::LazyLock::force(&ANCHOR);
    let mut rig = rig()?;
    let proc = rig.dir.path().join("proc");
    set_connections(&proc, &[])?;
    genuine(&proc, GENUINE_PID, &[])?;
    rig.env.run = run_notice;
    if notice_file().exists() {
        fs::remove_file(notice_file())?;
    }
    rig.env.indicator = IndicatorEnv {
        proc_root: proc.clone(),
        cgroup_procs: proc.join("cgroup.procs"),
        clock: clock_of(clock),
        pause: pause_with(steps),
    };
    let mut order = order_for(SESSION);
    order.requester = marker.to_owned();
    Ok((Watched { rig, proc }, order))
}


fn kind_of(text: &str) -> &'static str {
    if text.contains("has ended") {
        "ended"
    } else if text.contains("not observed") {
        "not_observed"
    } else if text.contains("past its time limit") {
        "overrun"
    } else if text.contains("may still be active") {
        "may_be_active"
    } else if text.contains("is active on this screen") {
        "start"
    } else if text == NOTICE_TEXT {
        "opening"
    } else {
        "other"
    }
}


fn kinds() -> Vec<&'static str> {
    notices_sent().iter().map(|notice| kind_of(&notice.text)).collect()
}


fn seen(inodes: &[u64]) -> Observation {
    Observation::Live(live(inodes))
}


fn everything() -> BTreeSet<u64> {
    live(&[CONNECTION_ONE, CONNECTION_TWO, CONNECTION_THREE])
}


fn live(inodes: &[u64]) -> BTreeSet<u64> {
    inodes.iter().copied().collect()
}


fn poll(state: WatchState, inodes: &[u64], elapsed: u64) -> Step {
    advance(state, &live(inodes), elapsed, MAX)
}


fn observed(proc: &Path, uid: u32) -> Observation {
    observe(proc, &proc.join("cgroup.procs"), uid)
}


fn end_of(state: WatchState, at: u64) -> Step {
    let first = poll(state, &[], at);
    poll(first.state, &[], at)
}


fn notice_rows(rig: &Rig, action: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(audit_rows(rig)?
        .into_iter()
        .filter(|(name, _word)| name == action)
        .map(|(_name, word)| word)
        .collect())
}


#[test]
fn a_line_of_the_tcp_table_is_a_start_only_when_established_to_the_relay_port_with_an_inode() -> TestResult {
    let wanted = tcp_line(0, RELAY_PORT, ESTABLISHED, CONNECTION_ONE);
    assert_eq!(established_inode(&wanted), Some(CONNECTION_ONE));
    assert_eq!(established_inode(&tcp_line(0, WEB_PORT, ESTABLISHED, CONNECTION_ONE)), None);
    assert_eq!(established_inode(&tcp_line(0, RELAY_PORT, TIME_WAIT, CONNECTION_ONE)), None);
    assert_eq!(established_inode(&tcp_line(0, RELAY_PORT, ESTABLISHED, 0)), None);
    assert_eq!(established_inode("0: 0100007F:C350"), None);
    assert_eq!(established_inode("0: a b 01"), None);
    assert_eq!(established_inode("0: a b"), None);
    assert_eq!(established_inode("0: a nocolon 01 x x x x x x notanumber"), None);
    let table = format!("{TCP_HEADER}{wanted}{}", tcp_line(1, WEB_PORT, ESTABLISHED, CONNECTION_TWO));
    assert_eq!(
        read_table(&mut table.as_bytes(), MAX_NET_LINE_BYTES, &live(&[CONNECTION_ONE, CONNECTION_THREE])),
        seen(&[CONNECTION_ONE])
    );
    Ok(())
}


#[test]
fn both_tcp_tables_are_read_and_a_missing_one_is_only_logged() -> TestResult {
    let directory = tempdir()?;
    assert_eq!(relay_inodes(directory.path(), &everything()), seen(&[]));
    write_net(directory.path(), "net/tcp", &[(CONNECTION_ONE, ESTABLISHED, RELAY_PORT)])?;
    assert_eq!(relay_inodes(directory.path(), &everything()), seen(&[CONNECTION_ONE]));
    write_net(directory.path(), "net/tcp6", &[(CONNECTION_TWO, ESTABLISHED, RELAY_PORT)])?;
    assert_eq!(relay_inodes(directory.path(), &everything()), seen(&[CONNECTION_ONE, CONNECTION_TWO]));
    Ok(())
}


#[test]
fn a_capped_read_returns_the_first_bytes_and_a_missing_file_nothing() -> TestResult {
    let directory = tempdir()?;
    fs::write(directory.path().join("big"), vec![b'x'; WRITTEN])?;
    assert_eq!(
        read_capped(&directory.path().join("big"), SMALL_CAP).map(|bytes| bytes.len()),
        Some(usize::try_from(SMALL_CAP)?)
    );
    let logged = captured_logs_at(tracing::Level::DEBUG, || {
        assert_eq!(read_capped(&directory.path().join("absent"), SMALL_CAP), None);
    })?;
    assert!(logged.contains("could not be read"));
    Ok(())
}


#[test]
fn a_directory_listing_is_capped_and_a_missing_directory_is_empty() -> TestResult {
    let directory = tempdir()?;
    (0..THREE_FILES).try_for_each(|index| fs::write(directory.path().join(index.to_string()), "x"))?;
    assert_eq!(entries(directory.path(), TWO_FILES).len(), TWO_FILES);
    let logged = captured_logs_at(tracing::Level::DEBUG, || {
        assert!(entries(&directory.path().join("absent"), TWO_FILES).is_empty())
    })?;
    assert!(logged.contains("could not be listed"));
    Ok(())
}


#[test]
fn the_start_time_is_read_after_the_last_parenthesis_of_a_hostile_command_name() -> TestResult {
    let directory = tempdir()?;
    add_process(directory.path(), FORGED_PID, "x", "y", "rustdesk\"),(a) S 9 9", &[])?;
    assert_eq!(start_time(directory.path(), FORGED_PID), Some(START_TICKS));
    assert_eq!(start_time(directory.path(), BAD_STAT_PID), None);
    fs::create_dir_all(directory.path().join(BAD_STAT_PID.to_string()))?;
    fs::write(directory.path().join(BAD_STAT_PID.to_string()).join("stat"), "no parenthesis")?;
    assert_eq!(start_time(directory.path(), BAD_STAT_PID), None);
    fs::write(directory.path().join(BAD_STAT_PID.to_string()).join("stat"), "1 (a) S 1")?;
    assert_eq!(start_time(directory.path(), BAD_STAT_PID), None);
    Ok(())
}


#[test]
fn only_the_endpoint_of_the_session_user_holding_the_relay_socket_is_taken_never_a_forged_process() -> TestResult {
    let directory = tempdir()?;
    let proc = directory.path();
    write_net(
        proc,
        "net/tcp",
        &[
            (CONNECTION_ONE, ESTABLISHED, RELAY_PORT),
            (CONNECTION_TWO, ESTABLISHED, RELAY_PORT),
            (CONNECTION_THREE, ESTABLISHED, WEB_PORT),
        ],
    )?;
    genuine(proc, GENUINE_PID, &[CONNECTION_ONE, CONNECTION_THREE])?;
    add_process(
        proc,
        FORGED_PID,
        "0::/user.slice/x.service",
        ENDPOINT_EXE,
        "rustdesk\"),(",
        &[CONNECTION_TWO],
    )?;
    add_process(proc, WRONG_EXE_PID, IN_UNIT, "/usr/bin/sleep", "rustdesk", &[CONNECTION_TWO])?;
    genuine(proc, WEB_PID, &[CONNECTION_THREE])?;
    genuine(proc, NO_STAT_PID, &[CONNECTION_TWO])?;
    fs::remove_file(proc.join(NO_STAT_PID.to_string()).join("stat"))?;
    genuine(proc, BAD_STAT_PID, &[CONNECTION_TWO])?;
    fs::write(proc.join(BAD_STAT_PID.to_string()).join("stat"), "broken")?;
    fs::create_dir_all(proc.join("self"))?;
    fs::write(proc.join("version"), "x")?;
    let directory_of_genuine = proc.join(GENUINE_PID.to_string()).join("fd");
    symlink("pipe:[5]", directory_of_genuine.join("pipe"))?;
    symlink("socket:[notanumber]", directory_of_genuine.join("bad"))?;
    symlink("socket:[12", directory_of_genuine.join("open"))?;
    symlink(std::ffi::OsStr::from_bytes(b"socket:[\xff]"), directory_of_genuine.join("binary"))?;
    fs::write(directory_of_genuine.join("plain"), "x")?;
    fs::create_dir_all(proc.join(std::ffi::OsStr::from_bytes(b"\xff7")))?;
    fs::create_dir_all(proc.join(NO_CGROUP_PID.to_string()))?;
    assert_eq!(observed(proc, UID), seen(&[CONNECTION_ONE]));
    assert_eq!(observed(proc, UID + FAKE_UID_STEP), seen(&[]));
    let status = proc.join(GENUINE_PID.to_string()).join("status");
    fs::write(&status, format!("Uid:\t{UID}\t{}\t{UID}\t{UID}\n", UID + FAKE_UID_STEP))?;
    assert_eq!(observed(proc, UID), seen(&[]));
    fs::write(&status, "Name:\tx\n")?;
    assert_eq!(observed(proc, UID), seen(&[]));
    fs::write(&status, format!("Uid:\t{UID}\n"))?;
    assert_eq!(observed(proc, UID), seen(&[]));
    fs::write(&status, "Uid:\t1000\tx\n")?;
    assert_eq!(observed(proc, UID), seen(&[]));
    Ok(())
}


#[test]
fn a_process_whose_start_time_changed_between_the_two_reads_is_dropped() -> TestResult {
    fn other_start(_proc: &Path, _pid: u32) -> Option<u64> {
        Some(START_TICKS + 1)
    }
    let directory = tempdir()?;
    set_connections(directory.path(), &[CONNECTION_ONE])?;
    genuine(directory.path(), GENUINE_PID, &[CONNECTION_ONE])?;
    assert_eq!(
        observe_with(directory.path(), &directory.path().join("cgroup.procs"), UID, start_time),
        seen(&[CONNECTION_ONE])
    );
    assert_eq!(
        observe_with(directory.path(), &directory.path().join("cgroup.procs"), UID, other_start),
        seen(&[])
    );
    Ok(())
}


#[test]
fn no_relay_connection_means_no_process_is_even_read() -> TestResult {
    let directory = tempdir()?;
    genuine(directory.path(), GENUINE_PID, &[CONNECTION_ONE])?;
    assert_eq!(observed(directory.path(), UID), seen(&[]));
    Ok(())
}


#[test]
fn the_boot_clock_is_the_one_proc_uptime_reports_which_counts_the_time_asleep() -> TestResult {
    let uptime = || -> Result<u64, Box<dyn std::error::Error>> {
        let text = fs::read_to_string("/proc/uptime")?;
        Ok(text.split('.').next().ok_or("no uptime")?.parse()?)
    };
    let before = uptime()?;
    let reading = boottime_seconds();
    let after = uptime()? + 1;
    assert!(reading >= before && reading <= after, "{before} {reading} {after}");
    Ok(())
}


#[test]
fn the_start_waits_for_a_new_connection_and_a_connection_from_before_the_write_never_starts_it() -> TestResult {
    let first = poll(new_state(live(&[BASELINE_CONNECTION])), &[BASELINE_CONNECTION], STEP);
    assert!(first.notices.is_empty() && first.state.phase == Phase::Waiting);
    let second = poll(first.state, &[BASELINE_CONNECTION, CONNECTION_ONE], STEP + 1);
    assert_eq!(second.notices, [NoticeKind::Start]);
    assert_eq!(second.state.phase, Phase::Active);
    let third = poll(second.state, &[BASELINE_CONNECTION], STEP + SECOND_TICK);
    assert!(third.notices.is_empty());
    let fourth = end_of(third.state, STEP + THIRD_TICK);
    assert_eq!(fourth.notices, [NoticeKind::Ended]);
    Ok(())
}


#[test]
fn a_grant_that_never_connects_gets_the_not_observed_notices_then_the_end() -> TestResult {
    let before = poll(new_state(BTreeSet::new()), &[], NO_START_SECONDS - 1);
    assert!(before.notices.is_empty() && before.state.phase == Phase::Waiting);
    let at = poll(before.state, &[], NO_START_SECONDS);
    assert_eq!(at.notices, [NoticeKind::NotObserved, NoticeKind::Ended]);
    assert_eq!(at.state.phase, Phase::Finished);
    let short = advance(new_state(BTreeSet::new()), &BTreeSet::new(), SIXTY_ONE.into(), SIXTY_ONE);
    assert_eq!(short.state.phase, Phase::Waiting);
    Ok(())
}


#[test]
fn two_end_signals_give_one_end_notice_and_the_watch_ends_after_the_rearm_window() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let ended = end_of(started.state, STEP + 1);
    assert_eq!(ended.notices, [NoticeKind::Ended]);
    let again = poll(ended.state, &[], STEP + SECOND_TICK);
    assert!(again.notices.is_empty() && again.state.phase == Phase::Ended);
    let over = poll(again.state, &[], STEP + 1 + REARM_SECONDS);
    assert!(over.notices.is_empty());
    assert_eq!(over.state.phase, Phase::Finished);
    let after = poll(over.state, &[CONNECTION_TWO], STEP + 1 + REARM_SECONDS + 1);
    assert!(after.notices.is_empty());
    Ok(())
}


#[test]
fn the_end_is_sent_only_once_every_tracked_connection_is_gone() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let both = poll(started.state, &[CONNECTION_ONE, CONNECTION_TWO], STEP + 1);
    assert!(both.notices.is_empty());
    let one = poll(both.state, &[CONNECTION_TWO], STEP + SECOND_TICK);
    assert!(one.notices.is_empty() && one.state.phase == Phase::Active);
    let none = end_of(one.state, STEP + THIRD_TICK);
    assert_eq!(none.notices, [NoticeKind::Ended]);
    Ok(())
}


#[test]
fn a_reconnection_after_the_end_gives_a_new_start_notice() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let ended = end_of(started.state, STEP + 1);
    let again = poll(ended.state, &[CONNECTION_TWO], STEP + SECOND_TICK);
    assert_eq!(again.notices, [NoticeKind::Start]);
    assert_eq!(again.state.phase, Phase::Active);
    let known = end_of(again.state, STEP + THIRD_TICK);
    assert_eq!(known.notices, [NoticeKind::Ended]);
    Ok(())
}


#[test]
fn a_connection_still_up_at_the_deadline_is_an_overrun_once_and_never_ended() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let before = poll(started.state, &[CONNECTION_ONE], u64::from(MAX) - 1);
    assert!(before.notices.is_empty() && !before.overrun);
    let at = poll(before.state, &[CONNECTION_ONE], MAX.into());
    assert_eq!(at.notices, [NoticeKind::Overrun]);
    assert!(at.overrun);
    let more = poll(at.state, &[CONNECTION_ONE], u64::from(MAX) + 1);
    assert!(more.notices.is_empty() && !more.overrun);
    let gone = end_of(more.state, u64::from(MAX) + SECOND_TICK);
    assert_eq!(gone.notices, [NoticeKind::Ended]);
    Ok(())
}


#[test]
fn the_watch_ends_with_a_may_still_be_active_notice_at_the_longest_signed_duration_plus_the_grace() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let before = advance(started.state, &live(&[CONNECTION_ONE]), FINAL_WATCH_SECONDS - 1, MAX_DESKTOP_SECONDS);
    assert_eq!(before.notices, [NoticeKind::Overrun]);
    let last = advance(before.state, &live(&[CONNECTION_ONE]), FINAL_WATCH_SECONDS, MAX_DESKTOP_SECONDS);
    assert_eq!(last.notices, [NoticeKind::MayStillBeActive]);
    assert_eq!(last.state.phase, Phase::Finished);
    Ok(())
}


#[test]
fn a_reconnection_after_the_deadline_is_an_overrun_and_an_end_after_it_closes_the_watch() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let ended = end_of(started.state, STEP + 1);
    let late = poll(ended.state.clone(), &[CONNECTION_TWO], u64::from(MAX));
    assert_eq!(late.notices, [NoticeKind::Overrun]);
    assert!(late.overrun && late.state.overrun_sent);
    let closed = poll(ended.state, &[], u64::from(MAX));
    assert!(closed.notices.is_empty() && closed.state.phase == Phase::Finished);
    Ok(())
}


#[test]
fn the_notices_of_a_session_are_capped_and_the_last_one_says_it_may_still_be_active() -> TestResult {
    assert_eq!(capped(0, NoticeKind::Start), Some(NoticeKind::Start));
    let logged = captured_logs(|| assert_eq!(capped(MAX_NOTICES_PER_SESSION - 1, NoticeKind::Ended), Some(NoticeKind::MayStillBeActive)))?;
    assert!(logged.contains("notice cap"));
    assert_eq!(capped(MAX_NOTICES_PER_SESSION, NoticeKind::Start), None);
    let mut state = new_state(BTreeSet::new());
    let mut seen: Vec<NoticeKind> = Vec::new();
    (0..MAX_NOTICES_PER_SESSION + EXTRA_ROUNDS).for_each(|round| {
        let inode = CONNECTION_ONE + round as u64;
        let started = advance(state.clone(), &live(&[inode]), STEP, MAX);
        let ended = end_of(started.state.clone(), STEP);
        seen.extend(started.notices);
        seen.extend(ended.notices);
        state = WatchState {
            phase: Phase::Ended,
            ..ended.state
        };
    });
    assert_eq!(seen.len(), MAX_NOTICES_PER_SESSION);
    assert_eq!(seen.last(), Some(&NoticeKind::MayStillBeActive));
    assert_eq!(state.notices, MAX_NOTICES_PER_SESSION);
    Ok(())
}


#[test]
fn the_notice_text_holds_only_fixed_parts_the_filtered_requester_and_the_duration() -> TestResult {
    let hostile = "ali\u{1b}[31mce\nbob\u{202e}<b>&amp;";
    let texts: Vec<String> = [
        NoticeKind::Start,
        NoticeKind::NotObserved,
        NoticeKind::Ended,
        NoticeKind::Overrun,
        NoticeKind::MayStillBeActive,
    ]
    .into_iter()
    .map(|kind| notice_text(kind, hostile, MAX))
    .collect();
    for text in &texts {
        assert!(text.contains("ali31mcebobbamp"), "{text}");
        assert!(!text.contains('\u{1b}') && !text.contains('\n') && !text.contains('\u{202e}') && !text.contains('<') && !text.contains('&'));
    }
    assert!(texts.first().is_some_and(|text| text.contains(MINUTES_FOR_MAX)));
    assert!(texts
        .get(1)
        .is_some_and(|text| text.contains(MINUTES_FOR_MAX) && text.contains("connection not observed")));
    assert!(notice_text(NoticeKind::Start, "alice", SIXTY_ONE).contains(TWO_MINUTES));
    assert!(notice_text(NoticeKind::Start, &"x".repeat(TOO_LONG), MAX_DESKTOP_SECONDS).chars().count() < MAX_NOTICE_CHARS);
    Ok(())
}


#[tokio::test]
async fn a_normal_close_shows_the_start_notice_replacing_the_opening_one_then_one_end_notice() -> TestResult {
    let (mut watched_rig, order) = watched("normal-close", &ramp(FIVE_POLLS, LONG), Vec::new())?;
    let proc = watched_rig.proc.clone();
    watched_rig.rig.env.indicator.pause = pause_with(vec![connect(&proc, CONNECTION_ONE), nothing(), disconnect(&proc)]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "ended"]);
    let sent = notices_sent();
    let opening = sent.first().ok_or("no opening notice")?;
    let start = sent.get(1).ok_or("no start notice")?;
    let end = sent.get(END_INDEX).ok_or("no end notice")?;
    assert_eq!(start.replace, Some(opening.id.to_string()));
    assert_eq!(end.replace, Some(start.id.to_string()));
    assert!(start.text.contains("normal-close") && start.text.contains(MINUTES_FOR_MAX));
    assert!(sent
        .iter()
        .all(|notice| notice.machine == format!("--machine={UID}@.host") && notice.deadline == Duration::from_secs(NOTIFY_DEADLINE_SECONDS)));
    assert!(notice_rows(&watched_rig.rig, "desktop.notice")?.is_empty());
    assert!(watched_rig.rig.dir.path().join("expired").exists());
    Ok(())
}


#[tokio::test]
async fn a_forged_process_with_its_own_relay_socket_never_starts_the_session() -> TestResult {
    let (watched_rig, order) = watched("forged-case", &ramp(TWO_POLLS, LONG), Vec::new())?;
    add_process(
        &watched_rig.proc,
        FAKE_PID_BASE,
        "0::/user.slice/x.service",
        ENDPOINT_EXE,
        "rustdesk\"),(",
        &[CONNECTION_TWO],
    )?;
    set_connections(&watched_rig.proc, &[CONNECTION_TWO])?;
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "not_observed", "ended"]);
    Ok(())
}


#[tokio::test]
async fn a_connection_present_before_the_write_does_not_start_it_and_is_logged_by_count() -> TestResult {
    let (watched_rig, order) = watched("baseline-case", &ramp(TWO_POLLS, LONG), Vec::new())?;
    set_connections(&watched_rig.proc, &[BASELINE_CONNECTION])?;
    set_sockets(&watched_rig.proc, GENUINE_PID, &[BASELINE_CONNECTION])?;
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "not_observed", "ended"]);
    Ok(())
}


#[tokio::test]
async fn a_viewer_that_kills_the_server_and_reconnects_never_leaves_ended_on_screen() -> TestResult {
    let (mut watched_rig, order) = watched("reconnect-case", &ramp(EIGHT_POLLS, LONG), Vec::new())?;
    let proc = watched_rig.proc.clone();
    watched_rig.rig.env.indicator.pause = pause_with(vec![
        connect(&proc, CONNECTION_ONE),
        disconnect(&proc),
        nothing(),
        connect(&proc, CONNECTION_TWO),
        nothing(),
        disconnect(&proc),
    ]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "ended", "start", "ended"]);
    Ok(())
}


#[tokio::test]
async fn a_connection_still_up_at_the_deadline_sends_an_overrun_notice_and_an_audit_record() -> TestResult {
    let (mut watched_rig, order) = watched("overrun-case", &overrun_clock(), Vec::new())?;
    let proc = watched_rig.proc.clone();
    watched_rig.rig.env.indicator.pause = pause_with(vec![connect(&proc, CONNECTION_ONE), nothing(), nothing(), disconnect(&proc)]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "overrun", "ended"]);
    assert_eq!(notice_rows(&watched_rig.rig, "desktop.overrun")?, ["overrun"]);
    Ok(())
}


#[tokio::test]
async fn a_failed_notice_is_audited_and_never_stops_the_session_or_its_expiry() -> TestResult {
    let (watched_rig, order) = watched("FAILREQ", &ramp(TWO_POLLS, LONG), Vec::new())?;
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(notice_rows(&watched_rig.rig, "desktop.notice")?, ["notice_failed", "notice_failed"]);
    assert_eq!(notice_rows(&watched_rig.rig, "desktop.open")?, ["handed_off"]);
    assert!(watched_rig.rig.dir.path().join("expired").exists());
    let sent = notices_sent();
    assert_eq!(
        sent.get(1).and_then(|notice| notice.replace.clone()),
        sent.first().map(|notice| notice.id.to_string())
    );
    assert_eq!(
        sent.get(END_INDEX).and_then(|notice| notice.replace.clone()),
        sent.first().map(|notice| notice.id.to_string())
    );
    Ok(())
}


#[tokio::test]
async fn the_watch_is_part_of_the_worker_so_a_second_order_is_busy_while_it_runs_and_admitted_after() -> TestResult {
    let (watched_rig, _order) = watched(
        "busy-case",
        &[
            CLAIMED,
            CLAIMED,
            CLAIMED + LONG,
            CLAIMED + LONG + LONG,
            CLAIMED + LONG + LONG,
            CLAIMED + LONG + LONG + LONG,
        ],
        Vec::new(),
    )?;
    let mut rig = watched_rig.rig;
    let reached = Arc::new(Notify::new());
    let released = Arc::new(Notify::new());
    let (reached_inner, released_inner) = (Arc::clone(&reached), Arc::clone(&released));
    let pause: Box<PauseFn> = Box::new(move |_wait| {
        let (reached_now, released_now) = (Arc::clone(&reached_inner), Arc::clone(&released_inner));
        Box::pin(async move {
            reached_now.notify_one();
            released_now.notified().await;
        })
    });
    rig.env.indicator.pause = Box::leak(pause);
    rig.env.claim = claim_ok;
    let slot = Arc::new(AtomicBool::new(false));
    let (sender, orders) = desktop_queue();
    let execute = desktop_execute_fn(Arc::clone(&slot), sender, Arc::new(|| true));
    let env: &DesktopEnv<'_> = &rig.env;
    let worker = run_desktop_worker(orders, env, &slot);
    let driver = async {
        assert!(execute(command_for(SESSION, 1)).is_ok());
        reached.notified().await;
        assert!(execute(command_for(SECOND_SESSION, SECOND_TICK)).is_err());
        released.notify_one();
        let mut polls = 0;
        while slot.load(Ordering::SeqCst) && polls < SLOT_POLL_CAP {
            tokio::time::sleep(Duration::from_millis(SLOT_POLL_MILLIS)).await;
            polls += 1;
        }
        assert!(!slot.load(Ordering::SeqCst));
        assert!(execute(command_for(THIRD_SESSION, THIRD_TICK)).is_ok());
        released.notify_one();
        drop(execute);
    };
    let (count, ()) = tokio::time::timeout(Duration::from_secs(HANG_GUARD), async { tokio::join!(worker, driver) }).await?;
    assert_eq!(count, BUSY_WORKER_ORDERS);
    Ok(())
}


const HANG_GUARD: u64 = 30;


fn command_for(session: &str, sequence: u64) -> Command {
    Command {
        key_id: "desktop-1".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "a1".to_owned(),
        tenant: "t1".to_owned(),
        issued_at: 0,
        expires_at: EXPIRES,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action: Action::OpenDesktop {
            session_id: session.to_owned(),
            requester: "busy-case".to_owned(),
            max_seconds: MAX,
        },
    }
}


#[tokio::test]
async fn a_watch_that_never_sees_the_end_stops_at_its_poll_cap() -> TestResult {
    let (mut watched_rig, order) = watched("cap-case", &[CLAIMED], Vec::new())?;
    let proc = watched_rig.proc.clone();
    watched_rig.rig.env.indicator.pause = pause_with(vec![connect(&proc, CONNECTION_ONE)]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start"]);
    Ok(())
}


const SMALL_MAX: u32 = 20;


const NO_CGROUP_PID: u32 = 77_001;


const LATE_CONNECTION: u64 = 30;


const BIG_TABLE_ROWS: usize = 40_000;


const FOUR_MEBIBYTES: u64 = 4 * 1024 * 1024;


const SMALL_BUFFER: usize = 64;


struct FailingRead;


impl Read for FailingRead {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected"))
    }
}


struct FailsAfter {
    left: usize,
}


impl Read for FailsAfter {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            Err(std::io::Error::other("injected"))
        } else {
            let count = buffer.len().min(self.left);
            buffer.iter_mut().take(count).for_each(|byte| *byte = b'z');
            self.left -= count;
            Ok(count)
        }
    }
}


#[test]
fn a_connection_first_seen_after_the_signed_duration_is_a_start_then_an_overrun_then_an_end() -> TestResult {
    let waiting = advance(new_state(BTreeSet::new()), &BTreeSet::new(), LATE_CONNECTION, SMALL_MAX);
    assert!(waiting.notices.is_empty() && waiting.state.phase == Phase::Waiting);
    let started = advance(waiting.state, &live(&[CONNECTION_ONE]), LATE_CONNECTION, SMALL_MAX);
    assert_eq!(started.notices, [NoticeKind::Start]);
    let overrun = advance(started.state, &live(&[CONNECTION_ONE]), LATE_CONNECTION + 1, SMALL_MAX);
    assert_eq!(overrun.notices, [NoticeKind::Overrun]);
    assert!(overrun.overrun);
    let first_miss = advance(overrun.state, &BTreeSet::new(), LATE_CONNECTION + SECOND_TICK, SMALL_MAX);
    let ended = advance(first_miss.state, &BTreeSet::new(), LATE_CONNECTION + SECOND_TICK, SMALL_MAX);
    assert_eq!(ended.notices, [NoticeKind::Ended]);
    Ok(())
}


#[test]
fn after_an_end_past_the_deadline_the_watch_still_waits_for_a_reconnection_for_the_rearm_window() -> TestResult {
    let started = advance(new_state(BTreeSet::new()), &live(&[CONNECTION_ONE]), LATE_CONNECTION, SMALL_MAX);
    let first_miss = advance(started.state, &BTreeSet::new(), LATE_CONNECTION + 1, SMALL_MAX);
    let ended = advance(first_miss.state, &BTreeSet::new(), LATE_CONNECTION + 1, SMALL_MAX);
    assert_eq!(ended.notices, [NoticeKind::Ended]);
    let waiting = advance(ended.state, &BTreeSet::new(), LATE_CONNECTION + REARM_SECONDS, SMALL_MAX);
    assert!(waiting.notices.is_empty() && waiting.state.phase == Phase::Ended);
    let again = advance(waiting.state, &live(&[CONNECTION_TWO]), LATE_CONNECTION + REARM_SECONDS, SMALL_MAX);
    assert_eq!(again.notices, [NoticeKind::Overrun]);
    Ok(())
}


#[tokio::test]
async fn through_the_worker_a_connection_at_thirty_seconds_with_twenty_signed_gives_start_overrun_end() -> TestResult {
    let clock = [
        CLAIMED,
        CLAIMED,
        CLAIMED + LATE_CONNECTION,
        CLAIMED + LATE_CONNECTION + 1,
        CLAIMED + LATE_CONNECTION + SECOND_TICK,
        CLAIMED + LATE_CONNECTION + SECOND_TICK + REARM_SECONDS,
    ];
    let (mut watched_rig, mut order) = watched("late-case", &clock, Vec::new())?;
    order.max_seconds = SMALL_MAX;
    let proc = watched_rig.proc.clone();
    watched_rig.rig.env.indicator.pause = pause_with(vec![nothing(), connect(&proc, CONNECTION_ONE), nothing(), disconnect(&proc)]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "overrun", "ended"]);
    assert_eq!(notice_rows(&watched_rig.rig, "desktop.overrun")?, ["overrun"]);
    Ok(())
}


#[test]
fn a_table_over_four_mebibytes_with_the_endpoint_row_at_the_end_is_seen() -> TestResult {
    let directory = tempdir()?;
    let rows: Vec<(u64, &str, u16)> = (0..BIG_TABLE_ROWS).map(|index| (index as u64 + 1, ESTABLISHED, WEB_PORT)).collect();
    let mut all = rows;
    all.push((CONNECTION_ONE, ESTABLISHED, RELAY_PORT));
    write_net(directory.path(), "net/tcp", &all)?;
    assert!(fs::metadata(directory.path().join("net/tcp"))?.len() > FOUR_MEBIBYTES);
    assert_eq!(relay_inodes(directory.path(), &everything()), seen(&[CONNECTION_ONE]));
    Ok(())
}


#[test]
fn a_line_over_the_cap_or_a_read_error_is_unknown_never_empty() -> TestResult {
    let long = format!("{}\n", "x".repeat(MAX_NET_LINE_BYTES + 1));
    let logged = captured_logs(|| assert_eq!(read_table(&mut long.as_bytes(), MAX_NET_LINE_BYTES, &everything()), Observation::Unknown))?;
    assert!(logged.contains("unknown") && !logged.contains("xxxx"));
    let unterminated = "y".repeat(MAX_NET_LINE_BYTES + 1);
    assert_eq!(
        read_table(&mut unterminated.as_bytes(), MAX_NET_LINE_BYTES, &everything()),
        Observation::Unknown
    );
    assert_eq!(
        read_table(&mut BufReader::new(FailingRead), MAX_NET_LINE_BYTES, &everything()),
        Observation::Unknown
    );
    let mut failing_skip = BufReader::with_capacity(
        SMALL_BUFFER,
        FailsAfter {
            left: MAX_NET_LINE_BYTES + SMALL_BUFFER,
        },
    );
    assert_eq!(read_table(&mut failing_skip, MAX_NET_LINE_BYTES, &everything()), Observation::Unknown);
    let last = tcp_line(0, RELAY_PORT, ESTABLISHED, CONNECTION_ONE);
    let without_newline = last.trim_end();
    assert_eq!(
        read_table(&mut without_newline.as_bytes(), MAX_NET_LINE_BYTES, &everything()),
        seen(&[CONNECTION_ONE])
    );
    let mut reader = Cursor::new(b"ab\ncd".to_vec());
    assert_eq!(read_line(&mut reader, MAX_NET_LINE_BYTES), Some(Line::Text(b"ab\n".to_vec())));
    assert_eq!(read_line(&mut reader, MAX_NET_LINE_BYTES), Some(Line::Text(b"cd".to_vec())));
    assert_eq!(read_line(&mut reader, MAX_NET_LINE_BYTES), None);
    Ok(())
}


#[test]
fn a_table_that_cannot_be_opened_or_listed_is_unknown_and_one_unknown_table_makes_the_poll_unknown() -> TestResult {
    let directory = tempdir()?;
    fs::write(directory.path().join("net"), "a file where a directory should be")?;
    let logged = captured_logs(|| assert_eq!(relay_inodes(directory.path(), &everything()), Observation::Unknown))?;
    assert!(logged.contains("could not be opened"));
    let second = tempdir()?;
    write_net(second.path(), "net/tcp", &[(CONNECTION_ONE, ESTABLISHED, RELAY_PORT)])?;
    fs::create_dir(second.path().join("net/tcp6"))?;
    assert_eq!(relay_inodes(second.path(), &everything()), Observation::Unknown);
    genuine(second.path(), GENUINE_PID, &[CONNECTION_ONE])?;
    assert_eq!(observed(second.path(), UID), Observation::Unknown);
    Ok(())
}


#[test]
fn an_unknown_poll_never_ends_the_session_the_first_one_says_it_may_be_active_and_latches() -> TestResult {
    let started = advance_observed(new_state(BTreeSet::new()), &seen(&[CONNECTION_ONE]), STEP, MAX);
    let unknown = advance_observed(started.state.clone(), &Observation::Unknown, STEP + 1, MAX);
    assert_eq!(unknown.notices, [NoticeKind::MayStillBeActive]);
    assert!(unknown.state.phase == Phase::Active && unknown.state.unknown_seen);
    let again = advance_observed(unknown.state, &Observation::Unknown, STEP + SECOND_TICK, MAX);
    assert!(again.notices.is_empty() && again.state.phase == Phase::Active);
    let ended = advance_observed(
        end_of(started.state, STEP + 1).state,
        &Observation::Unknown,
        STEP + REARM_SECONDS + 1,
        MAX,
    );
    assert_eq!(ended.notices, [NoticeKind::MayStillBeActive]);
    assert_eq!(ended.state.phase, Phase::Ended);
    let last = advance_unknown(new_state(BTreeSet::new()), FINAL_WATCH_SECONDS);
    assert_eq!(last.notices, [NoticeKind::MayStillBeActive]);
    assert_eq!(last.state.phase, Phase::Finished);
    let done = advance_unknown(last.state, FINAL_WATCH_SECONDS + 1);
    assert!(done.notices.is_empty());
    Ok(())
}


#[test]
fn after_an_unknown_poll_a_later_empty_live_poll_never_says_not_observed() -> TestResult {
    let unknown = advance_observed(new_state(BTreeSet::new()), &Observation::Unknown, STEP, MAX);
    assert_eq!(unknown.notices, [NoticeKind::MayStillBeActive]);
    assert_eq!(unknown.state.phase, Phase::Waiting);
    let empty = poll(unknown.state, &[], NO_START_SECONDS + 1);
    assert!(empty.notices.is_empty() && empty.state.phase == Phase::Waiting);
    let started = poll(empty.state, &[CONNECTION_ONE], NO_START_SECONDS + SECOND_TICK);
    assert_eq!(started.notices, [NoticeKind::Start]);
    Ok(())
}


#[test]
fn one_poll_that_misses_the_connection_never_ends_the_session_two_in_a_row_do() -> TestResult {
    let started = poll(new_state(BTreeSet::new()), &[CONNECTION_ONE], STEP);
    let miss = poll(started.state, &[], STEP + 1);
    assert!(miss.notices.is_empty() && miss.state.phase == Phase::Active && miss.state.empty_polls == 1);
    let back = poll(miss.state, &[CONNECTION_ONE], STEP + SECOND_TICK);
    assert!(back.notices.is_empty() && back.state.empty_polls == 0);
    let again = poll(back.state, &[], STEP + THIRD_TICK);
    assert!(again.notices.is_empty() && again.state.phase == Phase::Active);
    let gone = poll(again.state, &[], STEP + THIRD_TICK + 1);
    assert_eq!(gone.notices, [NoticeKind::Ended]);
    Ok(())
}


#[tokio::test]
async fn through_the_worker_an_unreadable_table_never_gives_an_end_notice() -> TestResult {
    let (mut watched_rig, order) = watched("unknown-case", &ramp(FIVE_POLLS, LONG), Vec::new())?;
    let proc = watched_rig.proc.clone();
    let broken: Box<dyn Fn() + Send + Sync> = {
        let owned = proc.clone();
        Box::new(move || {
            let done = fs::remove_file(owned.join("net/tcp")).and_then(|()| fs::create_dir(owned.join("net/tcp")));
            assert!(done.is_ok());
        })
    };
    watched_rig.rig.env.indicator.pause = pause_with(vec![connect(&proc, CONNECTION_ONE), broken]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "may_be_active"]);
    Ok(())
}


#[tokio::test]
async fn a_refused_poll_thread_is_unknown_and_the_poll_runs_off_the_worker() -> TestResult {
    let (mut watched_rig, order) = watched("spawn-case", &ramp(TWO_POLLS, LONG), Vec::new())?;
    watched_rig.rig.env.spawn = refuse_poll;
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "may_be_active"]);
    Ok(())
}


fn refuse_poll(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == agent_linux::blocking::OBSERVE_THREAD {
        Err(std::io::Error::other("no thread"))
    } else {
        agent_channel::blocking::spawn_named(name, job)
    }
}


fn old_access_time(path: &Path) -> TestResult {
    let file = fs::OpenOptions::new().write(true).open(path)?;
    let times = fs::FileTimes::new()
        .set_accessed(std::time::UNIX_EPOCH + Duration::from_secs(1))
        .set_modified(std::time::SystemTime::now());
    file.set_times(times)?;
    Ok(())
}


fn was_read(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(fs::metadata(path)?.accessed()? > std::time::UNIX_EPOCH + Duration::from_secs(SECOND_TICK))
}


#[test]
fn no_table_is_read_when_the_endpoint_holds_no_socket() -> TestResult {
    let directory = tempdir()?;
    write_net(directory.path(), "net/tcp", &[(CONNECTION_THREE, ESTABLISHED, WEB_PORT)])?;
    genuine(directory.path(), GENUINE_PID, &[CONNECTION_THREE])?;
    let table = directory.path().join("net/tcp");
    old_access_time(&table)?;
    assert_eq!(observed(directory.path(), UID), seen(&[]));
    assert!(was_read(&table)?);
    let empty = tempdir()?;
    write_net(empty.path(), "net/tcp", &[(CONNECTION_THREE, ESTABLISHED, RELAY_PORT)])?;
    genuine(empty.path(), GENUINE_PID, &[])?;
    let other_table = empty.path().join("net/tcp");
    old_access_time(&other_table)?;
    assert_eq!(observed(empty.path(), UID), seen(&[]));
    assert!(!was_read(&other_table)?);
    Ok(())
}


#[test]
fn the_unit_cgroup_file_is_a_const_path_and_a_missing_one_is_no_process() -> TestResult {
    assert_eq!(CGROUP_PROCS, "/sys/fs/cgroup/system.slice/ostyr-rd-endpoint.service/cgroup.procs");
    let directory = tempdir()?;
    assert_eq!(endpoint_pids(&directory.path().join("absent")), Some(Vec::new()));
    assert_eq!(observed(directory.path(), UID), seen(&[]));
    Ok(())
}


#[test]
fn a_cgroup_file_that_is_cut_malformed_unreadable_or_unopenable_is_unknown() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("cgroup.procs");
    fs::write(&path, "10\n11\n")?;
    assert_eq!(endpoint_pids(&path), Some(vec![GENUINE_PID, FORGED_PID]));
    fs::write(&path, "10\nnot-a-pid\n")?;
    assert_eq!(endpoint_pids(&path), None);
    let over_count: String = (0..=MAX_ENDPOINT_PIDS).map(|index| format!("{}\n", index + 1)).collect();
    fs::write(&path, over_count)?;
    assert_eq!(endpoint_pids(&path), None);
    let over_bytes = "1\n".repeat(usize::try_from(MAX_CGROUP_PROCS_BYTES)?);
    fs::write(&path, over_bytes)?;
    assert_eq!(endpoint_pids(&path), None);
    fs::remove_file(&path)?;
    fs::create_dir(&path)?;
    assert_eq!(endpoint_pids(&path), None);
    let under_file = directory.path().join("plain");
    fs::write(&under_file, "x")?;
    let logged = captured_logs(|| assert_eq!(endpoint_pids(&under_file.join("cgroup.procs")), None))?;
    assert!(logged.contains("could not be opened"));
    let logged_observe = captured_logs(|| assert_eq!(observe(directory.path(), &path, UID), Observation::Unknown))?;
    assert!(logged_observe.contains("could not be listed"));
    Ok(())
}


#[test]
fn a_descriptor_table_over_its_cap_is_unknown_and_a_pid_that_is_gone_is_skipped() -> TestResult {
    let directory = tempdir()?;
    let proc = directory.path();
    genuine(proc, GENUINE_PID, &[CONNECTION_ONE])?;
    let mut listing = fs::OpenOptions::new().append(true).open(proc.join("cgroup.procs"))?;
    writeln!(listing, "{NO_CGROUP_PID}")?;
    set_connections(proc, &[CONNECTION_ONE])?;
    assert_eq!(observed(proc, UID), seen(&[CONNECTION_ONE]));
    let inodes: Vec<u64> = (0..=MAX_FD_ENTRIES).map(|index| index as u64 + 1).collect();
    set_sockets(proc, GENUINE_PID, &inodes)?;
    assert_eq!(observed(proc, UID), Observation::Unknown);
    Ok(())
}


#[test]
fn rows_of_other_owners_never_reach_a_cap_so_a_flood_cannot_hide_the_endpoint() -> TestResult {
    let directory = tempdir()?;
    let proc = directory.path();
    let flood: Vec<(u64, &str, u16)> = (0..OTHER_OWNER_ROWS)
        .map(|index| (index as u64 + CONNECTION_THREE + 1, ESTABLISHED, RELAY_PORT))
        .chain([(CONNECTION_ONE, ESTABLISHED, RELAY_PORT)])
        .collect();
    write_net(proc, "net/tcp", &flood)?;
    genuine(proc, GENUINE_PID, &[CONNECTION_ONE])?;
    assert_eq!(observed(proc, UID), seen(&[CONNECTION_ONE]));
    Ok(())
}


#[tokio::test]
async fn through_the_worker_a_flood_of_other_rows_never_hides_the_session_nor_says_not_observed() -> TestResult {
    let (mut watched_rig, order) = watched("flood-case", &ramp(FIVE_POLLS, LONG), Vec::new())?;
    let proc = watched_rig.proc.clone();
    let flood: Vec<(u64, &str, u16)> = (0..OTHER_OWNER_ROWS)
        .map(|index| (index as u64 + CONNECTION_THREE + 1, ESTABLISHED, RELAY_PORT))
        .collect();
    write_net(&proc, "net/tcp6", &flood)?;
    watched_rig.rig.env.indicator.pause = pause_with(vec![connect(&proc, CONNECTION_ONE), nothing(), disconnect(&proc)]);
    settle_order(&watched_rig.rig.env, order).await;
    assert_eq!(kinds(), ["opening", "start", "ended"]);
    Ok(())
}
