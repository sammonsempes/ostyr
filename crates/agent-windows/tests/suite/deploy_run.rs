#[path = "../deploy_support/types.rs"]
mod support;


use crate::types::TestResult;
use agent_windows::deploy_run::{
    deploy_environment, end_of_step, exit_wait, follow, keep_head, step_result, take_look, tree_runs, working_millis, Capture, CaptureMode, Followed,
    Look, StepEnd, StepWatch, WorkTime, DEPLOY_ENVIRONMENT, DEPLOY_ENVIRONMENT_PAIRS, DEPLOY_INSTALL_SECONDS, DEPLOY_TEMP, DEPLOY_TREE_SECONDS,
    DRAIN_GRACE_SECONDS, MAX_SLEEP_JUMPS, MUTATING_CAP_BYTES, PROBE_CAP_BYTES, SLEEP_JUMP_MILLIS, WINGET_PROBE_SECONDS,
};
use agent_windows::error::DeployRunError;
use agent_windows::model::{MAX_READ_ROUNDS, STOP_POLL_MILLIS};
use secrecy::ExposeSecret;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs::File;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use support::{SceneExit, SceneRead, SceneTree};
use sys_windows::types::ConsoleError;


const VCLIBS: &str = r"C:\Program Files\WindowsApps\Microsoft.VCLibs";


const INSTALL_SECONDS: u64 = 900;


const PROBE_SECONDS: u64 = 60;


const GRACE_SECONDS: u64 = 5;


const GRACE_MILLIS: u64 = 5_000;


const CAP: usize = 65_536;


const SMALL_CAP: usize = 4;


const OVER_BY: u64 = 2;


const WINGET_EXIT: u32 = 0x8A15_0014;


const LONG_DEADLINE_SECONDS: u64 = 9_000;


const DEADLINE_SECONDS: u64 = 60;


const DEADLINE_MILLIS: u64 = 60_000;


const PAST_WAIT_CAP_MILLIS: u64 = 40_000;


const STARTED: u64 = 10_000_000_000;


const BUFFER: usize = 16;


const HUGE: usize = 104_857_600;


const CHUNK: usize = 1_048_576;


const MARKER: &str = "PEERBYTES";


const WINDOWS_CODE: u32 = 5;


const FAILED_READS: u64 = 3;


const TREE_SECONDS: u64 = 120;


const TREE_MILLIS: u64 = 120_000;


const TREE_ENDS_AFTER: u64 = 10_100;


const EXIT_AFTER: u64 = 2_000;


/// More looks than a wait of `TREE_MILLIS` takes.
const MAX_TREE_LOOKS: u64 = 1_000;


/// The child of a run: what each look finds, on a clock only the looks move.
struct Scene<'a> {
    read: SceneRead<'a>,
    exited: SceneExit<'a>,
    stopped: &'a dyn Fn(&Cell<u64>) -> bool,
}


fn play_with_tree(scene: &Scene<'_>, tree: SceneTree<'_>, mode: CaptureMode, deadline_seconds: u64) -> Result<Followed, ConsoleError> {
    play_on(scene, tree, mode, (deadline_seconds, BUFFER))
}


fn play(scene: &Scene<'_>, mode: CaptureMode, deadline_seconds: u64, size: usize) -> Result<(StepEnd, Capture), ConsoleError> {
    let followed = play_on(scene, &|_now| Ok(0), mode, (deadline_seconds, size))?;
    assert!(!followed.tree_running);
    Ok((followed.end, followed.capture))
}


fn play_on(scene: &Scene<'_>, tree: SceneTree<'_>, mode: CaptureMode, sizes: (u64, usize)) -> Result<Followed, ConsoleError> {
    let (deadline_seconds, size) = sizes;
    let now = Cell::new(STARTED);
    let mut watch = StepWatch {
        read: &mut |chunk, wait| (scene.read)(chunk, wait, &now),
        exited: &mut |wait| (scene.exited)(wait, &now),
        tree: &|| tree(&now),
        pause: &|wait| {
            assert!(wait <= Duration::from_millis(STOP_POLL_MILLIS));
            spend(&now, wait);
        },
        clock: &|| now.get(),
        stopped: &|| (scene.stopped)(&now),
    };
    let mut buffer = vec![0; size];
    follow(&mut watch, &mut buffer, mode, STARTED, deadline_seconds)
}


fn spend(now: &Cell<u64>, wait: Duration) {
    now.set(now.get().saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)));
}


fn idle(_chunk: &mut [u8], wait: Duration, now: &Cell<u64>) -> Result<Look, ConsoleError> {
    spend(now, wait);
    Ok(Look::Idle)
}


fn at_end(_chunk: &mut [u8], _wait: Duration, _now: &Cell<u64>) -> Result<Look, ConsoleError> {
    Ok(Look::End)
}


fn running(wait: Duration, now: &Cell<u64>) -> Result<Option<u32>, ConsoleError> {
    spend(now, wait);
    Ok(None)
}


fn ended(_wait: Duration, _now: &Cell<u64>) -> Result<Option<u32>, ConsoleError> {
    Ok(Some(WINGET_EXIT))
}


fn never(_now: &Cell<u64>) -> bool {
    false
}


fn broken() -> ConsoleError {
    ConsoleError::Windows {
        operation: "ReadFile",
        code: WINDOWS_CODE,
    }
}


fn followed(end: StepEnd, capture: Capture) -> Followed {
    Followed {
        end,
        capture,
        tree_running: false,
        sleeps: 0,
    }
}


fn capture(open: bool, dropped: u64) -> Capture {
    Capture {
        head: Vec::new(),
        dropped,
        open,
    }
}


#[test]
fn the_deadlines_and_the_caps_are_the_prescribed_ones() -> TestResult {
    assert_eq!(DEPLOY_INSTALL_SECONDS, INSTALL_SECONDS);
    assert_eq!(WINGET_PROBE_SECONDS, PROBE_SECONDS);
    assert_eq!((DRAIN_GRACE_SECONDS, DEPLOY_TREE_SECONDS), (GRACE_SECONDS, TREE_SECONDS));
    assert_eq!((PROBE_CAP_BYTES, MUTATING_CAP_BYTES), (CAP, CAP));
    Ok(())
}


#[test]
fn the_whole_environment_is_six_pairs_and_its_temp_is_closed_to_users() -> TestResult {
    let expected = [
        ("PATH", VCLIBS),
        ("SystemRoot", r"C:\Windows"),
        ("windir", r"C:\Windows"),
        ("SystemDrive", "C:"),
        ("TEMP", r"C:\Windows\SystemTemp"),
        ("TMP", r"C:\Windows\SystemTemp"),
    ];
    assert_eq!(DEPLOY_ENVIRONMENT_PAIRS, expected.len());
    assert_eq!(deploy_environment(VCLIBS), expected);
    assert_eq!(expected.get(1..), Some(&DEPLOY_ENVIRONMENT[..]));
    assert!(!DEPLOY_TEMP.eq_ignore_ascii_case(r"C:\Windows\Temp"));
    Ok(())
}


#[test]
fn a_mutating_step_past_the_cap_keeps_the_head_counts_the_rest_and_gives_the_u32_exit_code() -> TestResult {
    let left = Cell::new(HUGE);
    let read = |chunk: &mut [u8], _wait: Duration, now: &Cell<u64>| {
        let count = left.get().min(chunk.len());
        chunk.iter_mut().take(count).for_each(|byte| *byte = b'x');
        left.set(left.get() - count);
        now.set(now.get() + 1);
        Ok(if count == 0 { Look::End } else { Look::Bytes(count) })
    };
    let exited = |_wait: Duration, _now: &Cell<u64>| Ok((left.get() == 0).then_some(WINGET_EXIT));
    let scene = Scene {
        read: &read,
        exited: &exited,
        stopped: &never,
    };
    let mode = CaptureMode::Mutating(MUTATING_CAP_BYTES);
    let (end, kept) = play(&scene, mode, DEADLINE_SECONDS, CHUNK)?;
    let result = step_result(mode, followed(end, kept))?;
    assert_eq!(result.exit, WINGET_EXIT);
    assert_eq!(result.head.expose_secret(), vec![b'x'; CAP]);
    assert_eq!(result.dropped, u64::try_from(HUGE - CAP)?);
    assert!(!result.pipe_held);
    Ok(())
}


#[test]
fn one_byte_writes_past_every_read_round_never_end_a_mutating_step_before_its_deadline() -> TestResult {
    let reads = Cell::new(0usize);
    let read = |chunk: &mut [u8], _wait: Duration, now: &Cell<u64>| {
        chunk.iter_mut().take(1).for_each(|byte| *byte = b'.');
        reads.set(reads.get() + 1);
        now.set(now.get() + 1);
        Ok(Look::Bytes(1))
    };
    let still = |_wait: Duration, _now: &Cell<u64>| Ok(None);
    let scene = Scene {
        read: &read,
        exited: &still,
        stopped: &never,
    };
    let (end, kept) = play(&scene, CaptureMode::Mutating(MUTATING_CAP_BYTES), LONG_DEADLINE_SECONDS, BUFFER)?;
    assert_eq!(end, StepEnd::Deadline);
    assert!(reads.get() > MAX_READ_ROUNDS, "{}", reads.get());
    assert_eq!(kept.head.len(), CAP);
    assert_eq!(kept.dropped, u64::try_from(reads.get() - CAP)?);
    Ok(())
}


#[test]
fn a_child_that_closed_its_output_is_waited_for_past_the_wait_cap_of_the_plain_runner() -> TestResult {
    let slow = |wait: Duration, now: &Cell<u64>| {
        spend(now, wait);
        Ok((now.get() >= STARTED + PAST_WAIT_CAP_MILLIS).then_some(0))
    };
    let scene = Scene {
        read: &at_end,
        exited: &slow,
        stopped: &never,
    };
    let (end, _kept) = play(&scene, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS, BUFFER)?;
    assert_eq!(end, StepEnd::Exited { exit: 0, pipe_held: false });
    Ok(())
}


#[test]
fn a_probe_past_its_cap_is_too_large_and_one_at_its_cap_is_kept() -> TestResult {
    let judged = |written: usize| -> Result<(StepEnd, Capture), ConsoleError> {
        let left = Cell::new(written);
        let read = |_chunk: &mut [u8], _wait: Duration, _now: &Cell<u64>| {
            let count = left.replace(0);
            Ok(if count == 0 { Look::End } else { Look::Bytes(count) })
        };
        let scene = Scene {
            read: &read,
            exited: &ended,
            stopped: &never,
        };
        play(&scene, CaptureMode::Probe(SMALL_CAP), DEADLINE_SECONDS, BUFFER)
    };
    let (over, kept) = judged(SMALL_CAP + 1)?;
    assert_eq!((over, kept.dropped), (StepEnd::TooLarge, 1));
    let (exact, whole) = judged(SMALL_CAP)?;
    assert_eq!(
        exact,
        StepEnd::Exited {
            exit: WINGET_EXIT,
            pipe_held: false
        }
    );
    assert_eq!((whole.head.len(), whole.dropped), (SMALL_CAP, 0));
    Ok(())
}


#[test]
fn a_silent_child_ends_at_the_deadline_and_no_look_waits_past_it() -> TestResult {
    let waits = RefCell::new(Vec::new());
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        waits.borrow_mut().push(wait);
        let moved = now.get();
        let look = idle(chunk, wait, now);
        assert!(now.get() - moved <= STOP_POLL_MILLIS && now.get() <= STARTED + DEADLINE_MILLIS);
        look
    };
    let polled = |wait: Duration, _now: &Cell<u64>| {
        assert_eq!(wait, Duration::ZERO);
        Ok(None)
    };
    let scene = Scene {
        read: &read,
        exited: &polled,
        stopped: &never,
    };
    let (end, _kept) = play(&scene, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS, BUFFER)?;
    assert_eq!(end, StepEnd::Deadline);
    assert_eq!(waits.borrow().len(), usize::try_from(DEADLINE_MILLIS / STOP_POLL_MILLIS)?);
    Ok(())
}


#[test]
fn a_stop_ends_the_step_at_the_next_look_and_wins_over_the_deadline() -> TestResult {
    let looks = Cell::new(0u64);
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        idle(chunk, wait, now)
    };
    let flagged = |now: &Cell<u64>| now.get() >= STARTED + STOP_POLL_MILLIS;
    let scene = Scene {
        read: &read,
        exited: &running,
        stopped: &flagged,
    };
    assert_eq!(
        play(&scene, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS, BUFFER)?.0,
        StepEnd::Stopped
    );
    assert_eq!(looks.get(), 1);
    assert_eq!(play(&scene, CaptureMode::Mutating(SMALL_CAP), 0, BUFFER)?.0, StepEnd::Deadline);
    let always = |_now: &Cell<u64>| true;
    let both = Scene {
        read: &idle,
        exited: &running,
        stopped: &always,
    };
    assert_eq!(play(&both, CaptureMode::Mutating(SMALL_CAP), 0, BUFFER)?.0, StepEnd::Stopped);
    Ok(())
}


#[test]
fn a_pipe_held_by_another_process_ends_the_step_after_the_grace_with_the_first_exit_code() -> TestResult {
    let exits = Cell::new(0u32);
    let once = |_wait: Duration, _now: &Cell<u64>| {
        exits.set(exits.get() + 1);
        Ok(Some(WINGET_EXIT))
    };
    let clock = Cell::new(0);
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        let look = idle(chunk, wait, now);
        clock.set(now.get());
        look
    };
    let scene = Scene {
        read: &read,
        exited: &once,
        stopped: &never,
    };
    let (end, _kept) = play(&scene, CaptureMode::Mutating(SMALL_CAP), 1, BUFFER)?;
    assert_eq!(
        end,
        StepEnd::Exited {
            exit: WINGET_EXIT,
            pipe_held: true
        }
    );
    assert_eq!(exits.get(), 1);
    assert!(clock.get() >= STARTED + GRACE_MILLIS, "{}", clock.get());
    Ok(())
}


#[test]
fn a_failed_read_never_ends_the_child_and_the_exit_is_waited_for_meanwhile() -> TestResult {
    let failures = Cell::new(0u64);
    let read = |_chunk: &mut [u8], _wait: Duration, _now: &Cell<u64>| {
        failures.set(failures.get() + 1);
        if failures.get() <= FAILED_READS {
            Err(broken())
        } else {
            Ok(Look::End)
        }
    };
    let waits = RefCell::new(Vec::new());
    let exited = |wait: Duration, _now: &Cell<u64>| {
        waits.borrow_mut().push(wait);
        Ok((failures.get() > FAILED_READS).then_some(0))
    };
    let scene = Scene {
        read: &read,
        exited: &exited,
        stopped: &never,
    };
    let (end, _kept) = play(&scene, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS, BUFFER)?;
    assert_eq!(end, StepEnd::Exited { exit: 0, pipe_held: false });
    let slice = Duration::from_millis(STOP_POLL_MILLIS);
    assert_eq!(*waits.borrow(), vec![slice, slice, slice, Duration::ZERO]);
    assert_eq!((exit_wait(true, slice), exit_wait(false, slice)), (Duration::ZERO, slice));
    Ok(())
}


#[test]
fn an_exit_that_cannot_be_read_is_an_error_not_an_end() -> TestResult {
    let blind = |_wait: Duration, _now: &Cell<u64>| Err(broken());
    let scene = Scene {
        read: &idle,
        exited: &blind,
        stopped: &never,
    };
    let refused = play(&scene, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS, BUFFER);
    assert!(matches!(refused, Err(ConsoleError::Windows { code: WINDOWS_CODE, .. })));
    Ok(())
}


#[test]
fn the_end_of_a_step_follows_the_child_first_then_the_stop_and_the_deadline_only_while_it_runs() -> TestResult {
    let mutating = CaptureMode::Mutating(SMALL_CAP);
    let probe = CaptureMode::Probe(SMALL_CAP);
    let done = |pipe_held| Some(StepEnd::Exited { exit: 1, pipe_held });
    let cases = [
        (probe, capture(false, 1), Some((1, 0)), true, true, Some(StepEnd::TooLarge)),
        (mutating, capture(false, 1), Some((1, 0)), true, true, done(false)),
        (mutating, capture(true, 0), Some((1, GRACE_MILLIS)), true, false, Some(StepEnd::Stopped)),
        (mutating, capture(true, 0), Some((1, GRACE_MILLIS)), false, true, done(true)),
        (mutating, capture(true, 0), Some((1, GRACE_MILLIS - 1)), false, true, None),
        (mutating, capture(false, 0), None, true, true, Some(StepEnd::Stopped)),
        (mutating, capture(false, 1), None, false, true, Some(StepEnd::Deadline)),
        (mutating, capture(false, 1), None, false, false, None),
    ];
    cases.iter().enumerate().for_each(|(i, (mode, kept, exited, stopped, late, expected))| {
        assert_eq!(end_of_step(*mode, kept, *exited, *stopped, *late), *expected, "case {i}");
    });
    Ok(())
}


#[test]
fn the_head_fills_across_reads_and_a_look_books_only_what_it_found() -> TestResult {
    let mut kept = capture(true, 0);
    keep_head(&mut kept, SMALL_CAP, b"abc");
    keep_head(&mut kept, SMALL_CAP, b"def");
    assert_eq!((kept.head.as_slice(), kept.dropped), (&b"abcd"[..], OVER_BY));
    let mut lost = false;
    take_look(&mut kept, SMALL_CAP, b"xyz", Ok(Look::Bytes(1)), &mut lost);
    take_look(&mut kept, SMALL_CAP, b"xyz", Ok(Look::Idle), &mut lost);
    assert_eq!((kept.dropped, kept.open, lost), (FAILED_READS, true, false));
    take_look(&mut kept, SMALL_CAP, b"xyz", Err(broken()), &mut lost);
    take_look(&mut kept, SMALL_CAP, b"xyz", Err(broken()), &mut lost);
    assert!(kept.open && lost);
    take_look(&mut kept, SMALL_CAP, b"xyz", Ok(Look::End), &mut lost);
    assert!(!kept.open);
    Ok(())
}


fn texts_of(error: &(dyn Error + 'static)) -> String {
    let cause = error.source().map_or_else(String::new, |inner| format!("{inner} {inner:?}"));
    format!("{error} {error:?} {cause}")
}


#[test]
fn no_output_byte_reaches_a_debug_text_or_an_error() -> TestResult {
    let marked = || Capture {
        head: MARKER.as_bytes().to_vec(),
        dropped: 1,
        open: true,
    };
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let ends = [
        (StepEnd::Deadline, "the step was still running at its deadline"),
        (StepEnd::Stopped, "the service stopped during the step"),
        (StepEnd::TooLarge, "the step printed more than 4 bytes"),
    ];
    ends.iter().try_for_each(|(end, text)| -> TestResult {
        let refused = step_result(mode, followed(*end, marked())).err().ok_or("an end without an exit code")?;
        assert_eq!(refused.to_string(), *text);
        let written = texts_of(&refused);
        assert!(!written.contains(MARKER) && !written.contains("80, 69"), "{written}");
        Ok(())
    })?;
    let job = texts_of(&DeployRunError::from(broken()));
    assert!(job.contains("the deployment step could not be run") && job.contains("ReadFile"), "{job}");
    let good = step_result(mode, followed(StepEnd::Exited { exit: 0, pipe_held: true }, marked()))?;
    let shown = format!("{good:?}");
    assert!(!shown.contains(MARKER) && !shown.contains("80, 69"), "{shown}");
    assert!(good.pipe_held && good.dropped == 1 && !good.tree_running);
    Ok(())
}


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


/// What the work logs on this thread.
pub fn logged(work: impl FnOnce()) -> Result<String, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("log");
    let subscriber = tracing_subscriber::fmt().with_writer(Arc::new(File::create(&path)?)).finish();
    tracing::subscriber::with_default(subscriber, work);
    Ok(std::fs::read_to_string(&path)?)
}


#[test]
fn a_read_that_keeps_failing_is_logged_once_per_run() -> TestResult {
    let log = logged(|| {
        let (mut kept, mut lost) = (capture(true, 0), false);
        (0..FAILED_READS).for_each(|_| take_look(&mut kept, SMALL_CAP, b"", Err(broken()), &mut lost));
    })?;
    assert_eq!(log.matches("deploy output read failed").count(), 1, "{log}");
    Ok(())
}


/// The program ends `EXIT_AFTER` into the run, its output with it.
fn ended_later(wait: Duration, now: &Cell<u64>) -> Result<Option<u32>, ConsoleError> {
    spend(now, wait);
    Ok((now.get() >= STARTED + EXIT_AFTER).then_some(0))
}


const QUIET: Scene<'static> = Scene {
    read: &at_end,
    exited: &ended_later,
    stopped: &never,
};


#[test]
fn a_mutating_step_waits_for_the_tree_its_program_left_and_not_longer() -> TestResult {
    let seen = Cell::new(0);
    let tree = |now: &Cell<u64>| {
        seen.set(now.get());
        Ok(usize::from(now.get() < STARTED + TREE_ENDS_AFTER))
    };
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let done = play_with_tree(&QUIET, &tree, mode, DEADLINE_SECONDS)?;
    assert_eq!(done.end, StepEnd::Exited { exit: 0, pipe_held: false });
    assert!(!done.tree_running);
    assert!((STARTED + TREE_ENDS_AFTER..STARTED + TREE_ENDS_AFTER + STOP_POLL_MILLIS).contains(&seen.get()));
    assert!(!step_result(mode, done)?.tree_running);
    Ok(())
}


#[test]
fn a_tree_that_never_ends_is_left_at_the_tree_bound_or_at_the_deadline_of_the_step() -> TestResult {
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let bounds = [
        (LONG_DEADLINE_SECONDS, EXIT_AFTER + TREE_MILLIS),
        (DEADLINE_SECONDS, DEADLINE_MILLIS),
        (1, EXIT_AFTER),
    ];
    bounds.iter().try_for_each(|(deadline_seconds, expected)| -> TestResult {
        let seen = Cell::new(0);
        let looks = Cell::new(0u64);
        let tree = |now: &Cell<u64>| {
            seen.set(now.get());
            looks.set(looks.get() + 1);
            assert!(looks.get() <= MAX_TREE_LOOKS, "the bound is ignored");
            Ok(1)
        };
        let late = Scene {
            exited: if *deadline_seconds == 1 {
                &ended_past_the_deadline
            } else {
                &ended_later
            },
            ..QUIET
        };
        let left = play_with_tree(&late, &tree, mode, *deadline_seconds)?;
        assert_eq!(seen.get(), STARTED + expected);
        let result = step_result(mode, left)?;
        assert!(result.tree_running && result.exit == 0);
        Ok(())
    })
}


/// One look at the exit that lasts past the deadline of a one-second step.
fn ended_past_the_deadline(_wait: Duration, now: &Cell<u64>) -> Result<Option<u32>, ConsoleError> {
    now.set(STARTED + EXIT_AFTER);
    Ok(Some(0))
}


#[test]
fn a_stop_during_the_wait_leaves_the_tree_at_the_next_look() -> TestResult {
    let flagged = |now: &Cell<u64>| now.get() >= STARTED + TREE_ENDS_AFTER;
    let stopped = Scene { stopped: &flagged, ..QUIET };
    let seen = Cell::new(0);
    let tree = |now: &Cell<u64>| {
        seen.set(now.get());
        Ok(1)
    };
    let left = play_with_tree(&stopped, &tree, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS)?;
    assert_eq!(left.end, StepEnd::Exited { exit: 0, pipe_held: false });
    assert!(left.tree_running);
    assert!((STARTED + TREE_ENDS_AFTER..STARTED + TREE_ENDS_AFTER + STOP_POLL_MILLIS).contains(&seen.get()));
    Ok(())
}


#[test]
fn a_probe_and_a_step_that_did_not_end_by_itself_never_look_at_the_tree() -> TestResult {
    let looks = Cell::new(0u32);
    let tree = |_now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        Ok(1)
    };
    let probe = play_with_tree(&QUIET, &tree, CaptureMode::Probe(SMALL_CAP), DEADLINE_SECONDS)?;
    assert_eq!(probe.end, StepEnd::Exited { exit: 0, pipe_held: false });
    let silent = Scene {
        read: &idle,
        exited: &running,
        ..QUIET
    };
    let late = play_with_tree(&silent, &tree, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS)?;
    assert_eq!(late.end, StepEnd::Deadline);
    assert_eq!((probe.tree_running, late.tree_running, looks.get()), (false, false, 0));
    Ok(())
}


/// The process left behind writes on: were its pipe not read, it would block and be cut at the bound.
#[test]
fn a_held_pipe_is_read_while_the_tree_is_waited_for() -> TestResult {
    let grace_ends = STARTED + STOP_POLL_MILLIS + GRACE_MILLIS;
    let writes = Cell::new(0u64);
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        if now.get() < grace_ends {
            idle(chunk, wait, now)
        } else {
            writes.set(writes.get() + 1);
            match writes.get() {
                1 => Err(broken()),
                FAILED_READS => Ok(Look::End),
                _ => Ok(Look::Bytes(BUFFER)),
            }
        }
    };
    let noisy = Scene {
        read: &read,
        exited: &ended,
        stopped: &never,
    };
    let ends_at = grace_ends + STOP_POLL_MILLIS + STOP_POLL_MILLIS;
    let tree = |now: &Cell<u64>| Ok(usize::from(now.get() < ends_at));
    let done = play_with_tree(&noisy, &tree, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS)?;
    assert_eq!(
        done.end,
        StepEnd::Exited {
            exit: WINGET_EXIT,
            pipe_held: true
        }
    );
    assert_eq!((writes.get(), done.tree_running, done.capture.open), (FAILED_READS, false, false));
    assert_eq!(
        (done.capture.head.len(), done.capture.dropped),
        (SMALL_CAP, u64::try_from(BUFFER - SMALL_CAP)?)
    );
    Ok(())
}


#[test]
fn a_job_that_cannot_be_read_is_taken_as_running_and_logged_once() -> TestResult {
    let looks = Cell::new(0u64);
    let tree = |_now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        if looks.get() <= FAILED_READS {
            Err(broken())
        } else {
            Ok(0)
        }
    };
    let ends = RefCell::new(Vec::new());
    let log = logged(|| {
        ends.borrow_mut()
            .push(play_with_tree(&QUIET, &tree, CaptureMode::Mutating(SMALL_CAP), DEADLINE_SECONDS))
    })?;
    let done = ends.borrow_mut().pop().ok_or("no run")??;
    assert_eq!((done.tree_running, looks.get()), (false, FAILED_READS + 1));
    assert_eq!(log.matches("deploy job not readable").count(), 1, "{log}");
    Ok(())
}


#[test]
fn a_job_runs_from_its_first_process_and_when_it_cannot_be_read() -> TestResult {
    let mut blind = false;
    assert!(!tree_runs(Ok(0), &mut blind));
    assert!(tree_runs(Ok(1), &mut blind));
    assert!(!blind);
    assert!(tree_runs(Err(broken()), &mut blind));
    assert!(blind);
    Ok(())
}


/// The pipe is held past the grace, then every read of it fails, and the tree never ends.
#[test]
fn a_held_pipe_whose_reads_fail_paces_the_wait_keeps_its_bound_and_logs_once() -> TestResult {
    let exited_at = STARTED + STOP_POLL_MILLIS;
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        if now.get() < exited_at + GRACE_MILLIS {
            idle(chunk, wait, now)
        } else {
            Err(broken())
        }
    };
    let failing = Scene {
        read: &read,
        exited: &ended,
        stopped: &never,
    };
    let seen = Cell::new(0);
    let looks = Cell::new(0u64);
    let tree = |now: &Cell<u64>| {
        seen.set(now.get());
        looks.set(looks.get() + 1);
        assert!(looks.get() <= MAX_TREE_LOOKS, "the wait is not paced");
        Ok(1)
    };
    let runs = RefCell::new(Vec::new());
    let log = logged(|| {
        runs.borrow_mut()
            .push(play_with_tree(&failing, &tree, CaptureMode::Mutating(SMALL_CAP), LONG_DEADLINE_SECONDS))
    })?;
    let left = runs.borrow_mut().pop().ok_or("no run")??;
    assert!(left.tree_running);
    assert_eq!(seen.get(), exited_at + TREE_MILLIS);
    assert_eq!(log.matches("deploy output read failed").count(), 1, "{log}");
    Ok(())
}


const JUMP_LIMIT: u64 = 30_000;


const JUMP_COUNT: u32 = 16;


const HOUR_MILLIS: u64 = 3_600_000;


const SLEEPS_AFTER: u64 = 100_000;


const WORKS_FOR: u64 = 200_000;


const INSTALL_MILLIS: u64 = 900_000;


/// Of each kind: more looks than a step of `INSTALL_SECONDS` takes when each gap of the clock is a whole look.
const MAX_LOOKS: u64 = 10_000;


/// One long gap of the clock during the first look at the exit from `SLEEPS_AFTER` on; the whole look, its own wait included, is then no work.
fn asleep_once(wait: Duration, now: &Cell<u64>, slept: &Cell<u64>, gap: u64) {
    spend(now, wait);
    if slept.get() == 0 && now.get() >= STARTED + SLEEPS_AFTER {
        now.set(now.get() + gap);
        slept.set(gap);
    }
}


#[test]
fn the_bounds_of_a_sleep_are_the_prescribed_ones() -> TestResult {
    assert_eq!((SLEEP_JUMP_MILLIS, MAX_SLEEP_JUMPS), (JUMP_LIMIT, JUMP_COUNT));
    Ok(())
}


#[test]
fn an_install_that_sleeps_an_hour_and_ends_after_200_seconds_of_work_has_its_exit_code() -> TestResult {
    let slept = Cell::new(0);
    let exited = |wait: Duration, now: &Cell<u64>| {
        asleep_once(wait, now, &slept, HOUR_MILLIS);
        Ok((now.get() >= STARTED + slept.get() + WORKS_FOR).then_some(0))
    };
    let scene = Scene {
        read: &at_end,
        exited: &exited,
        stopped: &never,
    };
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let done = play_with_tree(&scene, &|_now| Ok(0), mode, INSTALL_SECONDS)?;
    assert_eq!(done.end, StepEnd::Exited { exit: 0, pipe_held: false });
    assert_eq!(slept.get(), HOUR_MILLIS);
    assert_eq!(step_result(mode, done)?.sleeps, 1);
    Ok(())
}


#[test]
fn an_install_that_sleeps_and_never_ends_is_cut_at_900_seconds_of_work() -> TestResult {
    let slept = Cell::new(0);
    let looks = Cell::new(0u64);
    let ended_at = Cell::new(0);
    let exited = |wait: Duration, now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        assert!(looks.get() <= MAX_LOOKS, "nothing is counted any more");
        asleep_once(wait, now, &slept, HOUR_MILLIS);
        ended_at.set(now.get());
        Ok(None)
    };
    let scene = Scene {
        read: &at_end,
        exited: &exited,
        stopped: &never,
    };
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let cut = play_with_tree(&scene, &|_now| Ok(0), mode, INSTALL_SECONDS)?;
    assert_eq!(cut.end, StepEnd::Deadline);
    assert_eq!(ended_at.get(), STARTED + HOUR_MILLIS + STOP_POLL_MILLIS + INSTALL_MILLIS);
    assert!(matches!(step_result(mode, cut), Err(DeployRunError::Deadline(1))));
    Ok(())
}


#[test]
fn a_gap_of_30_000_ms_is_work_and_one_more_is_sleep() -> TestResult {
    let after = |gap: u64| {
        let mut work = WorkTime {
            last: STARTED,
            jumps: 0,
            asleep: 0,
        };
        let worked = working_millis(&mut work, STARTED + gap) - STARTED;
        (worked, work.jumps, working_millis(&mut work, STARTED + gap + 1) - STARTED)
    };
    assert_eq!(after(JUMP_LIMIT - 1), (JUMP_LIMIT - 1, 0, JUMP_LIMIT));
    assert_eq!(after(JUMP_LIMIT), (JUMP_LIMIT, 0, JUMP_LIMIT + 1));
    assert_eq!(after(JUMP_LIMIT + 1), (0, 1, 1));
    Ok(())
}


#[test]
fn a_clock_that_goes_back_moves_nothing() -> TestResult {
    let mut work = WorkTime {
        last: STARTED,
        jumps: 0,
        asleep: 0,
    };
    let still = [STARTED + 1, STARTED, STARTED + HOUR_MILLIS, STARTED + 1].map(|now| working_millis(&mut work, now));
    assert!(still.iter().all(|worked| *worked == STARTED + 1), "{still:?}");
    let next = working_millis(&mut work, STARTED + HOUR_MILLIS + 1);
    assert_eq!((next, work.jumps), (STARTED + 1 + 1, 1));
    Ok(())
}


/// Every look at the exit lasts one gap, a machine too loaded to look in time or an agent somebody suspends.
#[test]
fn the_seventeenth_gap_counts_so_a_step_always_ends() -> TestResult {
    let looks = Cell::new(0u64);
    let ended_at = Cell::new(0);
    let gap = JUMP_LIMIT + 1;
    let exited = |_wait: Duration, now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        assert!(looks.get() <= MAX_LOOKS, "the step never ends");
        now.set(now.get() + gap);
        ended_at.set(now.get());
        Ok(None)
    };
    let scene = Scene {
        read: &at_end,
        exited: &exited,
        stopped: &never,
    };
    let mode = CaptureMode::Mutating(SMALL_CAP);
    let cut = play_with_tree(&scene, &|_now| Ok(0), mode, DEADLINE_SECONDS)?;
    let counted = DEADLINE_MILLIS.div_ceil(gap);
    assert_eq!((cut.end, cut.sleeps), (StepEnd::Deadline, JUMP_COUNT));
    assert_eq!(looks.get(), u64::from(JUMP_COUNT) + counted);
    assert_eq!(ended_at.get(), STARTED + looks.get() * gap);
    Ok(())
}


/// Sixteen gaps before the exit of the program, one in the wait for its tree: the bound is the one of the step, so the last gap counts and ends the wait.
#[test]
fn the_wait_for_the_tree_goes_on_with_the_gaps_the_step_has_left() -> TestResult {
    let sleep_in_the_tree = |before: u32| -> Result<(bool, u32), Box<dyn Error>> {
        let looks = Cell::new(0u32);
        let exited = |wait: Duration, now: &Cell<u64>| {
            looks.set(looks.get() + 1);
            if looks.get() <= before {
                now.set(now.get() + HOUR_MILLIS);
                Ok(None)
            } else {
                spend(now, wait);
                Ok(Some(0))
            }
        };
        let scene = Scene {
            read: &at_end,
            exited: &exited,
            stopped: &never,
        };
        let seen = Cell::new(0u64);
        let tree = |now: &Cell<u64>| {
            seen.set(seen.get() + 1);
            if seen.get() == 1 {
                now.set(now.get() + HOUR_MILLIS);
            }
            Ok(usize::from(seen.get() <= FAILED_READS))
        };
        let done = play_with_tree(&scene, &tree, CaptureMode::Mutating(SMALL_CAP), INSTALL_SECONDS)?;
        assert_eq!(done.end, StepEnd::Exited { exit: 0, pipe_held: false });
        Ok((done.tree_running, done.sleeps))
    };
    assert_eq!(sleep_in_the_tree(0)?, (false, 1));
    assert_eq!(sleep_in_the_tree(JUMP_COUNT - 1)?, (false, JUMP_COUNT));
    assert_eq!(sleep_in_the_tree(JUMP_COUNT)?, (true, JUMP_COUNT));
    Ok(())
}


/// The raw clock is far past the exit plus the tree bound, the work is not: the tree still gets its whole wait.
#[test]
fn a_sleep_after_the_exit_leaves_the_tree_its_whole_wait() -> TestResult {
    let looks = Cell::new(0u64);
    let seen = Cell::new(0);
    let tree = |now: &Cell<u64>| {
        looks.set(looks.get() + 1);
        assert!(looks.get() <= MAX_TREE_LOOKS, "the bound is ignored");
        if looks.get() == FAILED_READS {
            now.set(now.get() + HOUR_MILLIS);
        }
        seen.set(now.get());
        Ok(1)
    };
    let left = play_with_tree(&QUIET, &tree, CaptureMode::Mutating(SMALL_CAP), INSTALL_SECONDS)?;
    assert!(left.tree_running);
    assert_eq!(
        (seen.get(), left.sleeps),
        (STARTED + EXIT_AFTER + HOUR_MILLIS + STOP_POLL_MILLIS + TREE_MILLIS, 1)
    );
    Ok(())
}


#[test]
fn a_sleep_during_the_grace_of_a_held_pipe_does_not_end_the_grace() -> TestResult {
    let slept = Cell::new(false);
    let last = Cell::new(0);
    let read = |chunk: &mut [u8], wait: Duration, now: &Cell<u64>| {
        let look = idle(chunk, wait, now);
        if !slept.get() && now.get() > STARTED + STOP_POLL_MILLIS {
            slept.set(true);
            now.set(now.get() + HOUR_MILLIS);
        }
        last.set(now.get());
        look
    };
    let scene = Scene {
        read: &read,
        exited: &ended,
        stopped: &never,
    };
    let done = play_with_tree(&scene, &|_now| Ok(0), CaptureMode::Mutating(SMALL_CAP), INSTALL_SECONDS)?;
    assert_eq!(
        done.end,
        StepEnd::Exited {
            exit: WINGET_EXIT,
            pipe_held: true
        }
    );
    assert_eq!(
        (last.get(), done.sleeps),
        (STARTED + STOP_POLL_MILLIS + HOUR_MILLIS + STOP_POLL_MILLIS + GRACE_MILLIS, 1)
    );
    Ok(())
}


#[test]
fn a_stop_asked_as_the_machine_wakes_up_ends_the_step_at_once() -> TestResult {
    let slept = Cell::new(0);
    let woke_at = Cell::new(0);
    let exited = |wait: Duration, now: &Cell<u64>| {
        asleep_once(wait, now, &slept, HOUR_MILLIS);
        woke_at.set(now.get());
        Ok(None)
    };
    let flagged = |now: &Cell<u64>| now.get() >= STARTED + HOUR_MILLIS;
    let scene = Scene {
        read: &at_end,
        exited: &exited,
        stopped: &flagged,
    };
    let stopped = play_with_tree(&scene, &|_now| Ok(0), CaptureMode::Mutating(SMALL_CAP), INSTALL_SECONDS)?;
    assert_eq!((stopped.end, stopped.sleeps), (StepEnd::Stopped, 1));
    assert_eq!(woke_at.get(), STARTED + SLEEPS_AFTER + HOUR_MILLIS);
    Ok(())
}
