#[path = "../deploy_support/types.rs"]
mod support;


use crate::types::TestResult;
use agent_windows::deploy_run::{
    deploy_environment, end_of_step, exit_wait, follow, keep_head, step_result, take_look, Capture, CaptureMode, Look, StepEnd, StepWatch,
    DEPLOY_ENVIRONMENT, DEPLOY_ENVIRONMENT_PAIRS, DEPLOY_INSTALL_SECONDS, DEPLOY_TEMP, DRAIN_GRACE_SECONDS, MUTATING_CAP_BYTES, PROBE_CAP_BYTES,
    WINGET_PROBE_SECONDS,
};
use agent_windows::error::DeployRunError;
use agent_windows::model::{MAX_READ_ROUNDS, STOP_POLL_MILLIS};
use secrecy::ExposeSecret;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs::File;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use support::{SceneExit, SceneRead};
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


const STARTED: u64 = 77;


const BUFFER: usize = 16;


const HUGE: usize = 104_857_600;


const CHUNK: usize = 1_048_576;


const MARKER: &str = "PEERBYTES";


const WINDOWS_CODE: u32 = 5;


const FAILED_READS: u64 = 3;


/// The child of a run: what each look finds, on a clock only the looks move.
struct Scene<'a> {
    read: SceneRead<'a>,
    exited: SceneExit<'a>,
    stopped: &'a dyn Fn(&Cell<u64>) -> bool,
}


fn play(scene: &Scene<'_>, mode: CaptureMode, deadline_seconds: u64, size: usize) -> Result<(StepEnd, Capture), ConsoleError> {
    let now = Cell::new(STARTED);
    let mut watch = StepWatch {
        read: &mut |chunk, wait| (scene.read)(chunk, wait, &now),
        exited: &mut |wait| (scene.exited)(wait, &now),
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
    assert_eq!(DRAIN_GRACE_SECONDS, GRACE_SECONDS);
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
    let result = step_result(mode, end, kept)?;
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
        let refused = step_result(mode, *end, marked()).err().ok_or("an end without an exit code")?;
        assert_eq!(refused.to_string(), *text);
        let written = texts_of(&refused);
        assert!(!written.contains(MARKER) && !written.contains("80, 69"), "{written}");
        Ok(())
    })?;
    let job = texts_of(&DeployRunError::from(broken()));
    assert!(job.contains("the deployment step could not be run") && job.contains("ReadFile"), "{job}");
    let good = step_result(mode, StepEnd::Exited { exit: 0, pipe_held: true }, marked())?;
    let shown = format!("{good:?}");
    assert!(!shown.contains(MARKER) && !shown.contains("80, 69"), "{shown}");
    assert!(good.pipe_held && good.dropped == 1);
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
