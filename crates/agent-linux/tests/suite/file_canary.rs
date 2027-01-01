use crate::support::scoped_logging;
use crate::types::TestResult;
use agent_linux::file_canary::{
    canary_drain, canary_fault, child_outcome, count_round, exec_verdict, kill_and_reap, note_failure, open_canary, publish_transition, spawn_touch,
    split_canary, start_round, static_health, verdict, window_loss, CanaryEnv, CanaryPoll, CanaryState, CanaryTarget, ChildOutcome, Evidence,
    StateChange, CANARY_FILE_NAME, FILE_CANARY_DRAINS, FILE_CANARY_SECONDS, REASON_EXIT, REASON_LOSS, REASON_NAMESPACE, REASON_SPAWN, REASON_TIMEOUT,
    REASON_UNAVAILABLE, REASON_UNSEEN,
};
use agent_linux::file_events::{FileHealth, FileState, OwnProcess};
use agent_linux::model::StateDir;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::{decode_exec, ExecRecord, FileRecord, EXEC_RECORD_BYTES};
use ebpf_probes::shape::{EXEC_PROBE, FILE_PROBE};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command};
use std::sync::mpsc::channel;
use tempfile::tempdir;


const INODE: u64 = 4242;


const TWO_PERIODS: u64 = 2;


const EXIT_ONE: i32 = 1 << 8;


const SPLIT_PID: u32 = 5;


const OTHER_PID: u32 = 6;


const SPLIT_KEPT: usize = 2;


const SPLIT_ALL: usize = 3;


const HELD_ROUND: u64 = 5;


const MODE_PRIVATE: u32 = 0o600;


const MODE_GROUP_READ: u32 = 0o640;


const MODE_OTHER_WRITE: u32 = 0o602;


const MODE_BITS: u32 = 0o777;


const MODE_OPEN: u32 = 0o666;


const OTHER_INODE: u64 = 77;


const HANG_GUARD_TIME: std::time::Duration = std::time::Duration::from_secs(60);


const OWN_PID: u32 = 1_000_000;


fn spawn_exited_true(_path: &Path) -> io::Result<Child> {
    let mut child = Command::new("/usr/bin/true").spawn()?;
    child.wait()?;
    Ok(child)
}


fn spawn_exited_false(_path: &Path) -> io::Result<Child> {
    let mut child = Command::new("/usr/bin/false").spawn()?;
    child.wait()?;
    Ok(child)
}


fn spawn_hung(_path: &Path) -> io::Result<Child> {
    Command::new("/usr/bin/sleep").arg("1000").spawn()
}


fn spawn_refused(_path: &Path) -> io::Result<Child> {
    Err(io::Error::other("no processes"))
}


fn environment(spawn: agent_linux::types::CanarySpawnFn) -> CanaryEnv {
    CanaryEnv {
        target: Some(CanaryTarget {
            path: "/nonexistent/file-probe-canary".into(),
            inode: INODE,
        }),
        fallback: None,
        spawn,
    }
}


fn own() -> OwnProcess {
    OwnProcess {
        pid: OWN_PID,
        initial_namespace: true,
    }
}


fn report() -> DrainReport {
    DrainReport {
        delivered: 0,
        refused: 0,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: RecursionMisses::Unsupported,
        more_pending: false,
    }
}


fn record(pid: u32, inode: u64) -> FileRecord {
    FileRecord {
        pid,
        uid: 0,
        flags: 1,
        mode: 0,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy: false,
        monotonic_ns: 0,
        device: 1,
        inode,
        mount_namespace: 0,
        path: "/x".to_owned(),
    }
}


fn drain(records: Vec<FileRecord>, report: DrainReport) -> Drained<FileRecord> {
    Drained { records, report }
}


fn quiet() -> Drained<FileRecord> {
    drain(Vec::new(), report())
}


fn pid_of(state: &CanaryState) -> Result<u32, Box<dyn std::error::Error>> {
    Ok(state.round.as_ref().ok_or("no round")?.child.child.id())
}


fn health_of(state: &CanaryState) -> Result<FileHealth, Box<dyn std::error::Error>> {
    Ok(state.health.ok_or("no verdict")?)
}


fn lossy_report() -> DrainReport {
    DrainReport {
        kernel_dropped: KernelDropped::Counted(1),
        ..report()
    }
}


fn start(env: &CanaryEnv) -> Result<CanaryState, Box<dyn std::error::Error>> {
    let (state, _, seen) = file_only(CanaryState::default(), env, &own(), 0, &quiet());
    assert_eq!(seen, 0);
    Ok(state)
}


fn run_drains(state: CanaryState, env: &CanaryEnv, count: u32) -> CanaryState {
    (0..count).fold(state, |current, _| file_only(current, env, &own(), 0, &quiet()).0)
}


fn run_to_the_last_drain(env: &CanaryEnv, last: Drained<FileRecord>) -> Result<(CanaryState, u64), Box<dyn std::error::Error>> {
    let started = start(env)?;
    let waiting = run_drains(started, env, FILE_CANARY_DRAINS - 1);
    let (settled, _, seen) = file_only(waiting, env, &own(), 0, &last);
    Ok((settled, seen))
}


#[test]
fn seen_in_the_last_drain_is_attached() -> TestResult {
    let env = environment(spawn_exited_true);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    let waiting = run_drains(started, &env, FILE_CANARY_DRAINS - 1);
    let (settled, others, seen) = file_only(waiting, &env, &own(), 0, &drain(vec![record(pid, INODE)], report()));
    assert_eq!((seen, others.records.len()), (1, 0));
    assert_eq!(health_of(&settled)?.state, FileState::Attached);
    assert_eq!(health_of(&settled)?.reason, None);
    assert!(settled.round.is_none());
    Ok(())
}


#[test]
fn one_drain_late_is_stalled() -> TestResult {
    let env = environment(spawn_exited_true);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    let waiting = run_drains(started, &env, FILE_CANARY_DRAINS);
    let (settled, others, seen) = file_only(waiting, &env, &own(), 0, &drain(vec![record(pid, INODE)], report()));
    assert_eq!(
        health_of(&settled)?,
        FileHealth {
            state: FileState::Stalled,
            reason: Some(REASON_UNSEEN)
        }
    );
    assert_eq!((seen, others.records.len()), (0, 1));
    Ok(())
}


#[test]
fn a_canary_inode_opened_by_another_pid_does_not_confirm() -> TestResult {
    let env = environment(spawn_exited_true);
    let (settled, seen) = run_to_the_last_drain(&env, drain(vec![record(u32::MAX, INODE)], report()))?;
    assert_eq!(seen, 0);
    assert_eq!(health_of(&settled)?.state, FileState::Stalled);
    Ok(())
}


#[test]
fn the_child_writing_another_inode_does_not_confirm() -> TestResult {
    let env = environment(spawn_exited_true);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    let waiting = run_drains(started, &env, FILE_CANARY_DRAINS - 1);
    let (settled, others, seen) = file_only(waiting, &env, &own(), 0, &drain(vec![record(pid, OTHER_INODE)], report()));
    assert_eq!((seen, others.records.len()), (0, 1));
    assert_eq!(health_of(&settled)?.state, FileState::Stalled);
    Ok(())
}


#[test]
fn a_window_with_kernel_drops_is_unconfirmed_never_stalled() -> TestResult {
    let env = environment(spawn_exited_true);
    let (settled, _) = run_to_the_last_drain(&env, drain(Vec::new(), lossy_report()))?;
    assert_eq!(
        health_of(&settled)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_LOSS)
        }
    );
    Ok(())
}


#[test]
fn a_loss_early_in_the_window_still_counts_at_its_end() -> TestResult {
    let env = environment(spawn_exited_true);
    let started = start(&env)?;
    let lossy = file_only(started, &env, &own(), 0, &drain(Vec::new(), lossy_report())).0;
    let settled = run_drains(lossy, &env, FILE_CANARY_DRAINS - 1);
    assert_eq!(health_of(&settled)?.reason, Some(REASON_LOSS));
    Ok(())
}


#[test]
fn a_seen_open_stays_seen_to_the_end_of_the_window() -> TestResult {
    let env = environment(spawn_exited_true);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    let seen = file_only(started, &env, &own(), 0, &drain(vec![record(pid, INODE)], report())).0;
    let settled = run_drains(seen, &env, FILE_CANARY_DRAINS - 1);
    assert_eq!(health_of(&settled)?.state, FileState::Attached);
    Ok(())
}


#[test]
fn every_kind_of_loss_is_a_loss_and_a_clean_report_is_not() -> TestResult {
    let clean = report();
    assert!(!window_loss(&clean));
    assert!(!window_loss(&DrainReport {
        recursion_misses: RecursionMisses::Counted(0),
        ..report()
    }));
    assert!(window_loss(&DrainReport { limited: 1, ..report() }));
    assert!(window_loss(&DrainReport { refused: 1, ..report() }));
    assert!(window_loss(&DrainReport {
        kernel_dropped: KernelDropped::Counted(1),
        ..report()
    }));
    assert!(window_loss(&DrainReport {
        kernel_dropped: KernelDropped::Unknown,
        ..report()
    }));
    assert!(window_loss(&DrainReport {
        kernel_dropped: KernelDropped::CounterWentDown,
        ..report()
    }));
    assert!(window_loss(&DrainReport {
        recursion_misses: RecursionMisses::Counted(1),
        ..report()
    }));
    assert!(window_loss(&DrainReport {
        recursion_misses: RecursionMisses::Unknown,
        ..report()
    }));
    assert!(window_loss(&DrainReport {
        recursion_misses: RecursionMisses::CounterWentDown,
        ..report()
    }));
    Ok(())
}


#[test]
fn a_spawn_error_is_unconfirmed_and_the_next_try_waits_a_full_period() -> TestResult {
    let env = environment(spawn_refused);
    let (failed, _, _) = file_only(CanaryState::default(), &env, &own(), 0, &quiet());
    assert_eq!(
        health_of(&failed)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_SPAWN)
        }
    );
    assert!(failed.round.is_none());
    let (waiting, _, _) = file_only(failed, &env, &own(), FILE_CANARY_SECONDS - 1, &quiet());
    assert_eq!(waiting.next_round, FILE_CANARY_SECONDS);
    let healthy = environment(spawn_exited_true);
    let (started, _, _) = file_only(waiting, &healthy, &own(), FILE_CANARY_SECONDS - 1, &quiet());
    assert!(started.round.is_none());
    let (again, _, _) = file_only(started, &healthy, &own(), FILE_CANARY_SECONDS, &quiet());
    assert!(again.round.is_some());
    assert_eq!(again.next_round, FILE_CANARY_SECONDS * TWO_PERIODS);
    Ok(())
}


#[test]
fn a_child_that_exits_non_zero_is_canary_exit() -> TestResult {
    let env = environment(spawn_exited_false);
    let (settled, _) = run_to_the_last_drain(&env, quiet())?;
    assert_eq!(
        health_of(&settled)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_EXIT)
        }
    );
    Ok(())
}


fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}


#[test]
fn a_hung_canary_child_is_killed_and_reaped() -> TestResult {
    let _log = scoped_logging();
    let env = environment(spawn_hung);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    assert!(!gone(pid));
    let (done, finished) = channel();
    let worker = std::thread::spawn(move || {
        let ended = run_drains(started, &env, FILE_CANARY_DRAINS);
        done.send(ended).inspect_err(|_| tracing::warn!("test receiver gone")).ok();
    });
    let waiting = finished.recv_timeout(HANG_GUARD_TIME)?;
    worker.join().map_err(|_| "worker panicked")?;
    assert_eq!(
        health_of(&waiting)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_TIMEOUT)
        }
    );
    assert!(gone(pid), "the child {pid} was not reaped");
    Ok(())
}


#[test]
fn dropping_a_round_kills_and_reaps_its_child() -> TestResult {
    let env = environment(spawn_hung);
    let started = start(&env)?;
    let pid = pid_of(&started)?;
    drop(started);
    assert!(gone(pid));
    Ok(())
}


#[test]
fn no_round_runs_outside_the_initial_pid_namespace() -> TestResult {
    let env = environment(spawn_exited_true);
    let elsewhere = OwnProcess {
        initial_namespace: false,
        ..own()
    };
    let batch = drain(vec![record(1, INODE)], report());
    let (state, others, seen) = file_only(CanaryState::default(), &env, &elsewhere, 0, &batch);
    assert_eq!((seen, others.records.len()), (0, 1));
    assert!(state.round.is_none());
    assert_eq!(
        health_of(&state)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_NAMESPACE)
        }
    );
    Ok(())
}


#[test]
fn a_missing_canary_file_is_canary_unavailable_and_nothing_is_spawned() -> TestResult {
    let env = CanaryEnv {
        target: None,
        fallback: None,
        spawn: spawn_exited_true,
    };
    let (state, _, _) = file_only(CanaryState::default(), &env, &own(), 0, &quiet());
    assert!(state.round.is_none());
    assert_eq!(
        health_of(&state)?,
        FileHealth {
            state: FileState::Unconfirmed,
            reason: Some(REASON_UNAVAILABLE)
        }
    );
    assert_eq!(static_health(&environment(spawn_exited_true), &own()), None);
    Ok(())
}


#[test]
fn the_verdict_table() -> TestResult {
    let word = |health: FileHealth| (health.state, health.reason);
    assert_eq!(word(verdict(true, true, ChildOutcome::Failed)).0, FileState::Attached);
    assert_eq!(
        word(verdict(false, true, ChildOutcome::Succeeded)),
        (FileState::Unconfirmed, Some(REASON_LOSS))
    );
    assert_eq!(
        word(verdict(false, false, ChildOutcome::Failed)),
        (FileState::Unconfirmed, Some(REASON_EXIT))
    );
    assert_eq!(
        word(verdict(false, false, ChildOutcome::Running)),
        (FileState::Unconfirmed, Some(REASON_TIMEOUT))
    );
    assert_eq!(
        word(verdict(false, false, ChildOutcome::Succeeded)),
        (FileState::Stalled, Some(REASON_UNSEEN))
    );
    Ok(())
}


#[test]
fn a_child_outcome_reads_every_wait_result() -> TestResult {
    let _log = scoped_logging();
    assert_eq!(child_outcome(Ok(Some(ExitStatusExt::from_raw(0)))), ChildOutcome::Succeeded);
    assert_eq!(child_outcome(Ok(Some(ExitStatusExt::from_raw(EXIT_ONE)))), ChildOutcome::Failed);
    assert_eq!(child_outcome(Ok(None)), ChildOutcome::Running);
    assert_eq!(child_outcome(Err(io::Error::other("wait"))), ChildOutcome::Failed);
    Ok(())
}


#[test]
fn a_failed_step_is_logged_and_reported() -> TestResult {
    let _log = scoped_logging();
    assert!(note_failure(Ok(()), "kill"));
    assert!(!note_failure(Err(io::Error::other("kill")), "kill"));
    Ok(())
}


#[test]
fn killing_an_already_reaped_child_is_harmless() -> TestResult {
    let _log = scoped_logging();
    let mut child = spawn_exited_true(Path::new("/"))?;
    kill_and_reap(&mut child);
    Ok(())
}


#[test]
fn the_canary_record_is_split_from_the_drain_by_pid_and_inode() -> TestResult {
    let batch = drain(
        vec![record(SPLIT_PID, INODE), record(SPLIT_PID, OTHER_INODE), record(OTHER_PID, INODE)],
        report(),
    );
    let (others, seen) = split_canary(batch.clone(), Some(SPLIT_PID), INODE);
    assert_eq!((seen, others.records.len()), (1, SPLIT_KEPT));
    let (all, none) = split_canary(batch, None, INODE);
    assert_eq!((none, all.records.len()), (0, SPLIT_ALL));
    Ok(())
}


#[test]
fn counting_a_drain_with_no_round_changes_nothing() -> TestResult {
    let state = count_round(CanaryState::default(), 1, &report(), Evidence::default());
    assert!(state.round.is_none() && state.health.is_none());
    let idle = start_round(
        CanaryState {
            next_round: HELD_ROUND,
            ..CanaryState::default()
        },
        &CanaryEnv {
            target: None,
            fallback: None,
            spawn: spawn_refused,
        },
        0,
    );
    assert_eq!(idle.next_round, HELD_ROUND);
    Ok(())
}


#[test]
fn a_change_of_verdict_is_sent_once() -> TestResult {
    let _log = scoped_logging();
    let (sender, receiver) = channel();
    let health = FileHealth {
        state: FileState::Attached,
        reason: None,
    };
    let first = publish_transition(
        CanaryState {
            health: Some(health),
            ..CanaryState::default()
        },
        &sender,
    );
    let second = publish_transition(first, &sender);
    let silent = publish_transition(CanaryState::default(), &sender);
    assert_eq!(receiver.try_iter().collect::<Vec<_>>(), vec![StateChange { probe: "file", health }]);
    assert_eq!(second.published, Some(health));
    assert_eq!(silent.published, None);
    let stalled = FileHealth {
        state: FileState::Stalled,
        reason: Some(REASON_UNSEEN),
    };
    drop(receiver);
    let gone = publish_transition(
        CanaryState {
            health: Some(stalled),
            published: Some(health),
            ..CanaryState::default()
        },
        &sender,
    );
    assert_eq!(gone.published, Some(stalled));
    Ok(())
}


#[test]
fn the_real_child_touches_the_file_and_exits_clean() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join(CANARY_FILE_NAME);
    File::create(&path)?;
    let mut child = spawn_touch(&path)?;
    let deadline = std::time::Instant::now() + HANG_GUARD_TIME;
    let status = std::iter::repeat(())
        .take_while(|()| std::time::Instant::now() < deadline)
        .find_map(|()| {
            std::thread::sleep(std::time::Duration::from_millis(1));
            child.try_wait().ok().flatten()
        });
    assert!(status.ok_or("hang guard: touch never ended")?.success());
    Ok(())
}


#[test]
fn a_missing_directory_gives_a_failing_child_not_a_spawn_error() -> TestResult {
    let mut child = spawn_touch(Path::new("/nonexistent-canary-directory/file"))?;
    let status = child.wait()?;
    assert!(!status.success());
    Ok(())
}


#[test]
fn the_fault_table_refuses_what_is_not_private_and_regular() -> TestResult {
    assert!(!canary_fault(true, 0, 0, MODE_PRIVATE));
    assert!(canary_fault(false, 0, 0, MODE_PRIVATE));
    assert!(canary_fault(true, 1, 0, MODE_PRIVATE));
    assert!(canary_fault(true, 0, 0, MODE_GROUP_READ));
    assert!(canary_fault(true, 0, 0, MODE_OTHER_WRITE));
    Ok(())
}


fn state_dir(path: &Path) -> Result<StateDir, io::Error> {
    Ok(StateDir { handle: File::open(path)? })
}


#[test]
fn the_canary_is_created_private_and_reopened_with_the_same_inode() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let state = state_dir(directory.path())?;
    let cursor = directory.path().join("cursor");
    let first = open_canary(&state, &cursor).ok_or("not created")?;
    let second = open_canary(&state, &cursor).ok_or("not reopened")?;
    assert_eq!(first, second);
    assert_eq!(first.path, directory.path().join(CANARY_FILE_NAME));
    let mode = fs::metadata(&first.path)?.permissions().mode() & MODE_BITS;
    assert_eq!(mode, MODE_PRIVATE);
    Ok(())
}


#[test]
fn a_canary_that_is_open_to_others_or_not_a_file_or_a_link_is_refused() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let state = state_dir(directory.path())?;
    let cursor = directory.path().join("cursor");
    let canary = directory.path().join(CANARY_FILE_NAME);
    File::create(&canary)?;
    fs::set_permissions(&canary, fs::Permissions::from_mode(MODE_OPEN))?;
    assert_eq!(open_canary(&state, &cursor), None);
    fs::remove_file(&canary)?;
    fs::create_dir(&canary)?;
    assert_eq!(open_canary(&state, &cursor), None);
    fs::remove_dir(&canary)?;
    std::os::unix::fs::symlink(directory.path().join("elsewhere"), &canary)?;
    assert_eq!(open_canary(&state, &cursor), None);
    Ok(())
}


#[test]
fn a_state_handle_that_is_not_a_directory_gives_no_canary() -> TestResult {
    let _log = scoped_logging();
    let directory = tempdir()?;
    let plain = directory.path().join("plain");
    File::create(&plain)?;
    let state = state_dir(&plain)?;
    assert_eq!(open_canary(&state, &plain), None);
    Ok(())
}


fn published_round(
    state: CanaryState,
    env: &CanaryEnv,
    now: u64,
    seen: bool,
    states: &std::sync::mpsc::Sender<StateChange>,
) -> Result<CanaryState, Box<dyn std::error::Error>> {
    let (started, _, _) = file_only(state, env, &own(), now, &quiet());
    let pid = pid_of(&started)?;
    let published = publish_transition(started, states);
    let waiting = (1..FILE_CANARY_DRAINS).fold(published, |current, _| {
        publish_transition(file_only(current, env, &own(), now, &quiet()).0, states)
    });
    let last = if seen { drain(vec![record(pid, INODE)], report()) } else { quiet() };
    let (settled, _, _) = file_only(waiting, env, &own(), now, &last);
    Ok(publish_transition(settled, states))
}


fn two_rounds_publish_once(env: &CanaryEnv, seen: bool, expected: FileState) -> TestResult {
    let (sender, receiver) = channel();
    let first = published_round(CanaryState::default(), env, 0, seen, &sender)?;
    assert_eq!(health_of(&first)?.state, expected);
    let second = published_round(first, env, FILE_CANARY_SECONDS, seen, &sender)?;
    assert_eq!(health_of(&second)?.state, expected);
    assert_eq!(second.next_round, FILE_CANARY_SECONDS + FILE_CANARY_SECONDS);
    drop(sender);
    let messages: Vec<StateChange> = receiver.try_iter().filter(|change| change.probe == "file").collect();
    assert_eq!(messages.len(), 1, "{messages:?}");
    Ok(())
}


#[test]
fn two_stalled_rounds_publish_the_same_verdict_once() -> TestResult {
    let _log = scoped_logging();
    two_rounds_publish_once(&environment(spawn_exited_true), false, FileState::Stalled)
}


#[test]
fn two_attached_rounds_publish_the_same_verdict_once() -> TestResult {
    let _log = scoped_logging();
    two_rounds_publish_once(&environment(spawn_exited_true), true, FileState::Attached)
}


/// A whole round of both probes, published at each drain; the child shows in both last drains only when `seen`.
fn published_round_of_both(
    state: CanaryState,
    env: &CanaryEnv,
    now: u64,
    seen: bool,
    states: &std::sync::mpsc::Sender<StateChange>,
) -> Result<CanaryState, Box<dyn std::error::Error>> {
    let (silent_file, silent_exec) = (quiet(), execs(&[], report())?);
    let poll = |current: CanaryState, file: &Drained<FileRecord>, exec: &Drained| {
        let drains = CanaryPoll {
            file: file.clone(),
            file_available: true,
            exec: Some(exec),
        };
        publish_transition(canary_drain(current, env, &own(), now, drains).0, states)
    };
    let started = poll(state, &silent_file, &silent_exec);
    let pid = pid_of(&started)?;
    let waiting = (1..FILE_CANARY_DRAINS).fold(started, |current, _| poll(current, &silent_file, &silent_exec));
    let (last_file, last_exec) = if seen {
        (drain(vec![record(pid, INODE)], report()), execs(&[pid], report())?)
    } else {
        (silent_file, silent_exec)
    };
    Ok(poll(waiting, &last_file, &last_exec))
}


#[test]
fn a_probe_once_attached_that_stops_seeing_the_child_is_told_stalled() -> TestResult {
    let _log = scoped_logging();
    let env = environment(spawn_exited_true);
    let (sender, receiver) = channel();
    let first = published_round_of_both(CanaryState::default(), &env, 0, true, &sender)?;
    assert_eq!((first.health, first.exec_health), (EXEC_ATTACHED, EXEC_ATTACHED));
    let second = published_round_of_both(first, &env, FILE_CANARY_SECONDS, false, &sender)?;
    assert_eq!((second.health, second.exec_health), (EXEC_STALLED, EXEC_STALLED));
    drop(sender);
    let told: Vec<(&str, Option<FileHealth>)> = receiver.try_iter().map(|change| (change.probe, Some(change.health))).collect();
    assert_eq!(
        told,
        [
            (FILE_PROBE.name, EXEC_ATTACHED),
            (EXEC_PROBE.name, EXEC_ATTACHED),
            (FILE_PROBE.name, EXEC_STALLED),
            (EXEC_PROBE.name, EXEC_STALLED)
        ]
    );
    Ok(())
}


/// One poll whose exec drain is missing: only the file side is under test.
fn file_only(
    state: CanaryState,
    env: &CanaryEnv,
    process: &OwnProcess,
    now: u64,
    file: &Drained<FileRecord>,
) -> (CanaryState, Drained<FileRecord>, u64) {
    canary_drain(
        state,
        env,
        process,
        now,
        CanaryPoll {
            file: file.clone(),
            file_available: true,
            exec: None,
        },
    )
}


/// The exec drain of one poll with these pids, all of one program name.
fn execs(pids: &[u32], report: DrainReport) -> Result<Drained, Box<dyn std::error::Error>> {
    let blank = decode_exec(&[0; EXEC_RECORD_BYTES])?;
    Ok(Drained {
        records: pids
            .iter()
            .map(|pid| ExecRecord {
                pid: *pid,
                comm: "touch".to_owned(),
                ..blank.clone()
            })
            .collect(),
        report,
    })
}


fn both_probes(state: CanaryState, env: &CanaryEnv, exec: &Drained, file_available: bool) -> CanaryState {
    let file = quiet();
    let poll = CanaryPoll {
        file: file.clone(),
        file_available,
        exec: Some(exec),
    };
    canary_drain(state, env, &own(), 0, poll).0
}


/// A whole round: the child is started, then the given exec drains follow the quiet ones, the last of them being the last drain of the round.
fn exec_round(
    env: &CanaryEnv,
    file_available: bool,
    last: &dyn Fn(u32) -> Result<Vec<Drained>, Box<dyn std::error::Error>>,
) -> Result<CanaryState, Box<dyn std::error::Error>> {
    let silent = execs(&[], report())?;
    let started = both_probes(CanaryState::default(), env, &silent, file_available);
    assert_eq!(started.exec_health, None);
    let drains = last(pid_of(&started)?)?;
    let before = FILE_CANARY_DRAINS - u32::try_from(drains.len())?;
    let waiting = (0..before).fold(started, |state, _| both_probes(state, env, &silent, file_available));
    assert_eq!(waiting.exec_health, None);
    Ok(drains.iter().fold(waiting, |state, drain| both_probes(state, env, drain, file_available)))
}


const EXEC_ATTACHED: Option<FileHealth> = Some(FileHealth {
    state: FileState::Attached,
    reason: None,
});


const EXEC_STALLED: Option<FileHealth> = Some(FileHealth {
    state: FileState::Stalled,
    reason: Some(REASON_UNSEEN),
});


fn doubtful(reason: &'static str) -> Option<FileHealth> {
    Some(FileHealth {
        state: FileState::Unconfirmed,
        reason: Some(reason),
    })
}


#[test]
fn the_exec_record_of_the_child_makes_the_exec_probe_attached() -> TestResult {
    let env = environment(spawn_exited_true);
    let at_the_end = exec_round(&env, true, &|pid| Ok(vec![execs(&[pid], report())?]))?;
    assert_eq!(at_the_end.exec_health, EXEC_ATTACHED);
    let beside_another = exec_round(&env, true, &|pid| Ok(vec![execs(&[OTHER_PID, pid, SPLIT_PID], report())?]))?;
    assert_eq!(beside_another.exec_health, EXEC_ATTACHED);
    let early_then_lossy = exec_round(&env, true, &|pid| Ok(vec![execs(&[pid], report())?, execs(&[], lossy_report())?]))?;
    assert_eq!(early_then_lossy.exec_health, EXEC_ATTACHED);
    Ok(())
}


#[test]
fn a_record_one_drain_late_or_of_another_pid_leaves_the_exec_probe_stalled() -> TestResult {
    let env = environment(spawn_exited_true);
    let unseen = exec_round(&env, true, &|_| Ok(vec![execs(&[], report())?]))?;
    assert_eq!(unseen.exec_health, EXEC_STALLED);
    let same_program = exec_round(&env, true, &|_| Ok(vec![execs(&[u32::MAX], report())?]))?;
    assert_eq!(same_program.exec_health, EXEC_STALLED);
    let late = both_probes(same_program, &env, &execs(&[u32::MAX], report())?, true);
    assert_eq!(late.exec_health, EXEC_STALLED);
    Ok(())
}


#[test]
fn an_unseen_child_with_any_loss_leaves_the_exec_probe_unconfirmed() -> TestResult {
    let env = environment(spawn_exited_true);
    let losses = [
        DrainReport { limited: 1, ..report() },
        DrainReport { refused: 1, ..report() },
        lossy_report(),
        DrainReport {
            recursion_misses: RecursionMisses::Counted(1),
            ..report()
        },
    ];
    losses.into_iter().try_for_each(|loss| -> TestResult {
        let settled = exec_round(&env, true, &|_| Ok(vec![execs(&[], loss)?, execs(&[], report())?]))?;
        assert_eq!(settled.exec_health, doubtful(REASON_LOSS), "{loss:?}");
        Ok(())
    })?;
    let missing = run_drains(start(&env)?, &env, FILE_CANARY_DRAINS);
    assert_eq!(missing.exec_health, doubtful(REASON_LOSS));
    Ok(())
}


#[test]
fn what_became_of_the_child_never_excuses_the_exec_probe() -> TestResult {
    let _log = scoped_logging();
    [spawn_exited_false as agent_linux::types::CanarySpawnFn, spawn_hung]
        .into_iter()
        .try_for_each(|spawn| -> TestResult {
            let env = environment(spawn);
            assert_eq!(exec_round(&env, true, &|_| Ok(vec![execs(&[], report())?]))?.exec_health, EXEC_STALLED);
            Ok(())
        })?;
    let refused = both_probes(CanaryState::default(), &environment(spawn_refused), &execs(&[], report())?, true);
    assert_eq!(refused.exec_health, doubtful(REASON_SPAWN));
    Ok(())
}


#[test]
fn without_the_file_probe_the_round_still_judges_the_exec_probe() -> TestResult {
    let env = environment(spawn_exited_true);
    let seen = exec_round(&env, false, &|pid| Ok(vec![execs(&[pid], report())?]))?;
    assert_eq!((seen.exec_health, seen.health), (EXEC_ATTACHED, None));
    let blind = exec_round(&env, false, &|_| Ok(vec![execs(&[], report())?]))?;
    assert_eq!((blind.exec_health, blind.health), (EXEC_STALLED, None));
    Ok(())
}


#[test]
fn without_the_canary_file_a_child_is_started_on_the_fallback_for_the_exec_probe() -> TestResult {
    let env = CanaryEnv {
        target: None,
        fallback: Some("/fallback/.".into()),
        spawn: spawn_on_the_fallback_only,
    };
    let seen = exec_round(&env, true, &|pid| Ok(vec![execs(&[pid], report())?]))?;
    assert_eq!((seen.exec_health, seen.health), (EXEC_ATTACHED, doubtful(REASON_UNAVAILABLE)));
    let nowhere = CanaryEnv { fallback: None, ..env };
    let state = both_probes(CanaryState::default(), &nowhere, &execs(&[], report())?, true);
    assert!(state.round.is_none());
    assert_eq!(
        (state.exec_health, state.health),
        (doubtful(REASON_UNAVAILABLE), doubtful(REASON_UNAVAILABLE))
    );
    Ok(())
}


fn spawn_on_the_fallback_only(path: &Path) -> io::Result<Child> {
    if path == Path::new("/fallback/.") {
        spawn_exited_true(path)
    } else {
        spawn_refused(path)
    }
}


#[test]
fn outside_the_initial_pid_namespace_both_probes_say_so() -> TestResult {
    let elsewhere = OwnProcess {
        initial_namespace: false,
        ..own()
    };
    let file = quiet();
    let exec = execs(&[], report())?;
    let states = [true, false].map(|file_available| {
        let poll = CanaryPoll {
            file: file.clone(),
            file_available,
            exec: Some(&exec),
        };
        let (state, _, _) = canary_drain(CanaryState::default(), &environment(spawn_exited_true), &elsewhere, 0, poll);
        (state.exec_health, state.health)
    });
    assert_eq!(
        states,
        [
            (doubtful(REASON_NAMESPACE), doubtful(REASON_NAMESPACE)),
            (doubtful(REASON_NAMESPACE), None)
        ]
    );
    Ok(())
}


#[test]
fn the_exec_verdict_table() -> TestResult {
    let word = |matched, loss| Some(exec_verdict(Evidence { matched, loss }));
    assert_eq!((word(true, true), word(true, false)), (EXEC_ATTACHED, EXEC_ATTACHED));
    assert_eq!((word(false, true), word(false, false)), (doubtful(REASON_LOSS), EXEC_STALLED));
    Ok(())
}


#[test]
fn the_real_child_on_the_directory_itself_exits_clean_and_creates_nothing() -> TestResult {
    let directory = tempdir()?;
    let mut child = spawn_touch(&directory.path().join("."))?;
    assert!(child.wait()?.success());
    assert_eq!(fs::read_dir(directory.path())?.count(), 0);
    Ok(())
}


/// The drains of one round, 250 ms apart: the time a child has to be seen.
const ROUND_DRAINS: u32 = 40;


#[test]
fn a_round_ends_well_before_the_next_one_starts() -> TestResult {
    assert_eq!(FILE_CANARY_DRAINS, ROUND_DRAINS);
    let round = std::time::Duration::from_millis(ebpf_probes::drain::POLL_INTERVAL_MILLIS) * FILE_CANARY_DRAINS;
    assert!(round < std::time::Duration::from_secs(FILE_CANARY_SECONDS));
    Ok(())
}


#[test]
fn a_round_in_flight_takes_nothing_out_of_a_drain_it_must_not_judge() -> TestResult {
    let env = environment(spawn_exited_true);
    let elsewhere = OwnProcess {
        initial_namespace: false,
        ..own()
    };
    [(own(), false), (elsewhere, true)]
        .into_iter()
        .try_for_each(|(process, file_available)| -> TestResult {
            let started = start(&env)?;
            let file = drain(vec![record(pid_of(&started)?, INODE)], report());
            let poll = CanaryPoll {
                file: file.clone(),
                file_available,
                exec: None,
            };
            let (state, others, seen) = canary_drain(started, &env, &process, 0, poll);
            assert_eq!((others.records.len(), seen), (1, 0));
            assert_eq!(state.round.is_some(), process.initial_namespace);
            Ok(())
        })
}
