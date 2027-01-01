use crate::common::types::TestResult;
use crate::common::{
    capture_dispatch, command, engine_at, private_file, routine_envelope, sensitive_envelope, setup, verifier_with, Setup, SharedBuffer, NOW, SECOND,
};
use agent_command::error::{CommandError, StoreError};
use agent_command::model::{Action, ResetMemory, Sequences, Verifier, CLOCK_SKEW_SECONDS, MAX_SEQUENCE_ADVANCE};
use agent_command::store::{check_state_private, file_saver, load_sequences, save_sequences};
use agent_command::verify::{open_verifier, open_verifier_with, verify_command};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const STORED: u64 = 7;


const OPEN_NOW: u64 = NOW - CLOCK_SKEW_SECONDS - 1;


const OPEN_GAP: u64 = 100;


const OPEN_FLOOR: u64 = NOW;


const WARNINGS_EXPECTED: usize = 2;


fn both(sequence: u64) -> Sequences {
    Sequences {
        routine: sequence,
        sensitive: sequence,
        floor: 0,
    }
}


#[test]
fn a_missing_file_is_a_fresh_agent() -> TestResult {
    let dir = tempdir()?;
    assert_eq!(load_sequences(&dir.path().join("sequence"))?, (Sequences::default(), true));
    Ok(())
}


#[test]
fn a_saved_sequence_is_loaded_back() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("sequence");
    let split = Sequences {
        routine: STORED,
        sensitive: STORED + 1,
        floor: 0,
    };
    save_sequences(&path, &split)?;
    assert_eq!(load_sequences(&path)?, (split, false));
    save_sequences(&path, &both(STORED + 1))?;
    assert_eq!(load_sequences(&path)?, (both(STORED + 1), false));
    assert_eq!(fs::read_dir(dir.path())?.count(), 1, "no staging file is left behind");
    Ok(())
}


#[test]
fn a_corrupt_or_unreadable_store_is_an_error_never_zero() -> TestResult {
    let dir = tempdir()?;
    let corrupt = dir.path().join("corrupt");
    fs::write(&corrupt, "garbage")?;
    assert!(matches!(load_sequences(&corrupt), Err(StoreError::Corrupt { .. })));
    assert!(matches!(load_sequences(dir.path()), Err(StoreError::Io { .. })));
    fs::write(&corrupt, "routine x sensitive 1")?;
    assert!(matches!(load_sequences(&corrupt), Err(StoreError::Corrupt { .. })));
    fs::write(&corrupt, "routine 1 sensitive y")?;
    assert!(matches!(load_sequences(&corrupt), Err(StoreError::Corrupt { .. })));
    fs::write(&corrupt, "1 2")?;
    assert!(matches!(load_sequences(&corrupt), Err(StoreError::Layout { .. })));
    fs::write(&corrupt, "")?;
    assert!(matches!(load_sequences(&corrupt), Err(StoreError::Layout { .. })));
    Ok(())
}


#[test]
fn saving_fails_for_a_missing_directory_and_for_a_directory_target() -> TestResult {
    let dir = tempdir()?;
    assert!(save_sequences(&dir.path().join("missing").join("sequence"), &both(1)).is_err());
    assert!(save_sequences(dir.path(), &both(1)).is_err());
    assert!(file_saver(dir.path().join("missing").join("sequence"))(&both(1)).is_err());
    Ok(())
}


#[test]
fn the_sequence_survives_reopening_the_store() -> TestResult {
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    let first = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    )?;
    let bytes = routine_envelope(&command(STORED, Action::Ping))?;
    assert!(verify_command(&first, &bytes, NOW).is_ok());
    assert_eq!(
        load_sequences(&state)?,
        (
            Sequences {
                routine: STORED,
                sensitive: 0,
                floor: OPEN_FLOOR,
            },
            false
        )
    );
    let reopened = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    )?;
    assert!(matches!(verify_command(&reopened, &bytes, NOW), Err(CommandError::ReplayedSequence)));
    let next = routine_envelope(&command(STORED + 1, Action::Ping))?;
    assert!(verify_command(&reopened, &next, NOW).is_ok());
    Ok(())
}


#[test]
fn opening_with_a_corrupt_store_fails() -> TestResult {
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    private_file(&state, "garbage")?;
    let opened = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    );
    assert!(matches!(opened, Err(StoreError::Corrupt { .. })));
    Ok(())
}


#[test]
fn a_failing_store_refuses_the_command_and_does_not_advance() -> TestResult {
    let setup = setup()?;
    let failing = Arc::new(AtomicBool::new(true));
    let switch = Arc::clone(&failing);
    let verifier = open_verifier_with(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        (Sequences::default(), false),
        &Arc::default(),
        0,
        Box::new(move |_sequences| {
            if switch.load(Ordering::SeqCst) {
                Err(io::Error::other("disk full"))
            } else {
                Ok(())
            }
        }),
    );
    let bytes = routine_envelope(&command(1, Action::Ping))?;
    assert!(matches!(verify_command(&verifier, &bytes, NOW), Err(CommandError::Store(_))));
    failing.store(false, Ordering::SeqCst);
    assert!(verify_command(&verifier, &bytes, NOW).is_ok());
    Ok(())
}


#[test]
fn the_engine_helper_and_the_verifier_helper_agree() -> TestResult {
    let setup = setup()?;
    let engine = engine_at(&setup.keys_path)?;
    let verifier = verifier_with(engine, 0);
    assert!(verify_command(&verifier, &routine_envelope(&command(1, Action::Ping))?, NOW).is_ok());
    Ok(())
}


#[test]
fn an_old_single_sequence_file_is_read_as_both_classes() -> TestResult {
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    private_file(&state, "7\n")?;
    assert_eq!(load_sequences(&state)?, (both(STORED), false));
    let verifier = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    )?;
    let replay = routine_envelope(&command(STORED, Action::Ping))?;
    assert!(matches!(verify_command(&verifier, &replay, NOW), Err(CommandError::ReplayedSequence)));
    let replay_sensitive = sensitive_envelope(&command(STORED, Action::Isolate))?;
    assert!(matches!(
        verify_command(&verifier, &replay_sensitive, NOW),
        Err(CommandError::ReplayedSequence)
    ));
    Ok(())
}


#[test]
fn the_classes_have_independent_sequences_on_disk() -> TestResult {
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    let verifier = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    )?;
    assert!(verify_command(&verifier, &routine_envelope(&command(STORED, Action::Ping))?, NOW).is_ok());
    assert!(verify_command(&verifier, &sensitive_envelope(&command(1, Action::Isolate))?, NOW).is_ok());
    assert_eq!(
        load_sequences(&state)?,
        (
            Sequences {
                routine: STORED,
                sensitive: 1,
                floor: OPEN_FLOOR,
            },
            false
        )
    );
    assert!(verify_command(&verifier, &sensitive_envelope(&command(SECOND, Action::Isolate))?, NOW).is_ok());
    assert_eq!(
        load_sequences(&state)?,
        (
            Sequences {
                routine: STORED,
                sensitive: SECOND,
                floor: OPEN_FLOOR,
            },
            false
        )
    );
    Ok(())
}


#[test]
fn a_jump_over_the_cap_is_refused_without_advancing_anything() -> TestResult {
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    save_sequences(&state, &both(0))?;
    let verifier = open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW,
    )?;
    let jumps = [u64::MAX, MAX_SEQUENCE_ADVANCE + 1];
    jumps.iter().try_for_each(|jump| -> TestResult {
        let refusal = verify_command(&verifier, &routine_envelope(&command(*jump, Action::Ping))?, NOW);
        assert!(matches!(refusal, Err(CommandError::SequenceJump)));
        Ok(())
    })?;
    assert_eq!(load_sequences(&state)?, (both(0), false));
    assert!(verify_command(&verifier, &sensitive_envelope(&command(1, Action::Isolate))?, NOW).is_ok());
    assert!(verify_command(&verifier, &routine_envelope(&command(MAX_SEQUENCE_ADVANCE, Action::Ping))?, NOW).is_ok());
    assert_eq!(
        load_sequences(&state)?,
        (
            Sequences {
                routine: MAX_SEQUENCE_ADVANCE,
                sensitive: 1,
                floor: 0,
            },
            false
        )
    );
    Ok(())
}


#[cfg(unix)]
const MODE_MASK: u32 = 0o777;


#[cfg(unix)]
const PRIVATE: u32 = 0o600;


#[cfg(unix)]
const GROUP_READ: u32 = 0o640;


#[cfg(unix)]
const OTHER_READ: u32 = 0o606;


#[cfg(unix)]
const GROUP_WRITE: u32 = 0o664;


#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> io::Result<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & MODE_MASK)
}


#[cfg(unix)]
#[test]
fn the_state_file_and_its_temporary_file_are_created_private() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("sequence");
    save_sequences(&path, &both(1))?;
    assert_eq!(mode_of(&path)?, PRIVATE);
    let probe = dir.path().join("probe");
    agent_command::store::private_options().open(&probe)?;
    assert_eq!(mode_of(&probe)?, PRIVATE);
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_state_file_open_to_group_or_other_is_refused() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let setup = setup()?;
    let state = setup.keys_path.with_file_name("sequence");
    save_sequences(&state, &both(1))?;
    [GROUP_READ, OTHER_READ, GROUP_WRITE].iter().try_for_each(|mode| -> TestResult {
        fs::set_permissions(&state, fs::Permissions::from_mode(*mode))?;
        let opened = open_verifier(
            crate::common::AGENT,
            crate::common::TENANT,
            Arc::clone(&setup.engine),
            &state,
            &Arc::default(),
            OPEN_NOW,
        );
        assert!(matches!(opened, Err(StoreError::Insecure { .. })), "mode {mode:o}");
        Ok(())
    })?;
    fs::set_permissions(&state, fs::Permissions::from_mode(PRIVATE))?;
    assert!(open_verifier(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        &state,
        &Arc::default(),
        OPEN_NOW
    )
    .is_ok());
    Ok(())
}


#[test]
fn an_unreadable_state_path_is_an_io_error() -> TestResult {
    let with_a_nul_byte = std::path::Path::new("sequence\0state");
    assert!(matches!(check_state_private(with_a_nul_byte), Err(StoreError::Io { .. })));
    Ok(())
}


fn absent_path(setup: &Setup, name: &str) -> PathBuf {
    setup.keys_path.with_file_name(name)
}


fn open_at(setup: &Setup, state: &Path, memory: &Arc<ResetMemory>, now: u64) -> Result<Verifier, StoreError> {
    open_verifier(crate::common::AGENT, crate::common::TENANT, Arc::clone(&setup.engine), state, memory, now)
}


fn issued(sequence: u64, issued_at: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut ping = command(sequence, Action::Ping);
    ping.issued_at = issued_at;
    ping.expires_at = issued_at + crate::common::LIFETIME;
    routine_envelope(&ping)
}


fn issued_sensitive(sequence: u64, issued_at: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut isolate = command(sequence, Action::Isolate);
    isolate.issued_at = issued_at;
    isolate.expires_at = issued_at + crate::common::LIFETIME;
    sensitive_envelope(&isolate)
}


fn refused_by_floor(verifier: &Verifier, bytes: &[u8], now: u64) -> bool {
    matches!(verify_command(verifier, bytes, now), Err(CommandError::IssuedBeforeStateReset))
}


#[test]
fn absent_state_refuses_an_envelope_issued_before_open() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "absent-1");
    let verifier = open_at(&setup, &state, &Arc::default(), NOW)?;
    assert!(refused_by_floor(&verifier, &issued_sensitive(1, NOW)?, NOW));
    assert!(refused_by_floor(&verifier, &issued(1, NOW)?, NOW));
    assert!(!state.exists());
    Ok(())
}


#[test]
fn present_state_accepts_an_envelope_issued_before_open() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "present-1");
    save_sequences(&state, &both(0))?;
    let verifier = open_at(&setup, &state, &Arc::default(), NOW)?;
    assert_eq!(verifier.issued_floor, 0);
    assert!(verify_command(&verifier, &issued_sensitive(1, NOW)?, NOW).is_ok());
    Ok(())
}


#[test]
fn the_floor_is_one_past_open_time_plus_the_skew_and_the_boundary_is_accepted() -> TestResult {
    let setup = setup()?;
    let at_boundary = open_at(&setup, &absent_path(&setup, "absent-2"), &Arc::default(), NOW - CLOCK_SKEW_SECONDS - 1)?;
    assert_eq!(at_boundary.issued_floor, NOW);
    assert!(verify_command(&at_boundary, &issued(1, NOW)?, NOW).is_ok());
    let beyond = open_at(&setup, &absent_path(&setup, "absent-3"), &Arc::default(), NOW - CLOCK_SKEW_SECONDS)?;
    assert_eq!(beyond.issued_floor, NOW + 1);
    assert!(refused_by_floor(&beyond, &issued(1, NOW)?, NOW));
    assert!(verify_command(&beyond, &issued(1, NOW + 1)?, NOW + 1).is_ok());
    Ok(())
}


#[test]
fn a_refusal_by_the_floor_burns_no_number_and_the_sequence_is_accepted_once_past_it() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "absent-4");
    let verifier = open_at(&setup, &state, &Arc::default(), NOW)?;
    assert!(refused_by_floor(&verifier, &issued_sensitive(1, NOW)?, NOW));
    assert!(!state.exists());
    let past = NOW + CLOCK_SKEW_SECONDS + 1;
    assert!(verify_command(&verifier, &issued_sensitive(1, past)?, past).is_ok());
    assert_eq!(load_sequences(&state)?.0.sensitive, 1);
    Ok(())
}


#[test]
fn the_floor_holds_for_the_verifier_after_a_command_was_accepted() -> TestResult {
    let setup = setup()?;
    let verifier = open_at(&setup, &absent_path(&setup, "absent-5"), &Arc::default(), NOW)?;
    let past = NOW + CLOCK_SKEW_SECONDS + 1;
    assert!(verify_command(&verifier, &issued(1, past)?, past).is_ok());
    assert!(refused_by_floor(&verifier, &issued(SECOND, NOW)?, NOW));
    Ok(())
}


#[test]
fn two_absent_opens_share_the_first_open_time() -> TestResult {
    let setup = setup()?;
    let memory = Arc::new(ResetMemory::default());
    let state = absent_path(&setup, "absent-6");
    open_at(&setup, &state, &memory, NOW)?;
    let second = open_at(&setup, &state, &memory, NOW + OPEN_GAP)?;
    assert_eq!(second.issued_floor, NOW + CLOCK_SKEW_SECONDS + 1);
    let envelope = issued(1, NOW + CLOCK_SKEW_SECONDS + 1)?;
    assert!(verify_command(&second, &envelope, NOW + CLOCK_SKEW_SECONDS + 1).is_ok());
    let early = open_at(&setup, &absent_path(&setup, "absent-7"), &memory, NOW + OPEN_GAP)?;
    assert!(refused_by_floor(&early, &issued(1, NOW + CLOCK_SKEW_SECONDS)?, NOW + CLOCK_SKEW_SECONDS));
    Ok(())
}


#[test]
fn an_accepted_issue_time_raises_the_floor_after_the_file_is_deleted() -> TestResult {
    let setup = setup()?;
    let memory = Arc::new(ResetMemory::default());
    let state = absent_path(&setup, "absent-8");
    let first = open_at(&setup, &state, &memory, NOW)?;
    let accepted_at = NOW + CLOCK_SKEW_SECONDS + CLOCK_SKEW_SECONDS;
    let envelope = issued(1, accepted_at)?;
    assert!(verify_command(&first, &envelope, accepted_at).is_ok());
    assert!(verify_command(&first, &issued(SECOND, accepted_at - 1)?, accepted_at - 1).is_ok());
    assert_eq!(memory.inner.lock().map_err(|_| "poisoned")?.accepted_max, Some(accepted_at));
    fs::remove_file(&state)?;
    let reopened = open_at(&setup, &state, &memory, accepted_at + OPEN_GAP)?;
    assert_eq!(reopened.issued_floor, accepted_at + 1);
    assert!(refused_by_floor(&reopened, &envelope, accepted_at));
    assert!(verify_command(&reopened, &issued(SECOND + 1, accepted_at + 1)?, accepted_at + 1).is_ok());
    Ok(())
}


#[test]
fn a_present_open_sets_the_first_open_time_and_clears_nothing() -> TestResult {
    let setup = setup()?;
    let memory = Arc::new(ResetMemory::default());
    let state = absent_path(&setup, "present-2");
    save_sequences(&state, &both(0))?;
    open_at(&setup, &state, &memory, NOW)?;
    fs::remove_file(&state)?;
    let reopened = open_at(&setup, &state, &memory, NOW + OPEN_GAP)?;
    assert_eq!(reopened.issued_floor, NOW + CLOCK_SKEW_SECONDS + 1);
    assert!(verify_command(&reopened, &issued(1, NOW + CLOCK_SKEW_SECONDS + 1)?, NOW + CLOCK_SKEW_SECONDS + 1).is_ok());
    assert!(refused_by_floor(
        &reopened,
        &issued(SECOND, NOW + CLOCK_SKEW_SECONDS - 1)?,
        NOW + CLOCK_SKEW_SECONDS - 1
    ));
    Ok(())
}


#[test]
fn a_present_open_keeps_the_accepted_issue_time() -> TestResult {
    let setup = setup()?;
    let memory = Arc::new(ResetMemory::default());
    let state = absent_path(&setup, "absent-9");
    let first = open_at(&setup, &state, &memory, NOW)?;
    let accepted_at = NOW + CLOCK_SKEW_SECONDS + CLOCK_SKEW_SECONDS;
    let envelope = issued(1, accepted_at)?;
    assert!(verify_command(&first, &envelope, accepted_at).is_ok());
    open_at(&setup, &state, &memory, accepted_at + 1)?;
    fs::remove_file(&state)?;
    let reopened = open_at(&setup, &state, &memory, accepted_at + OPEN_GAP)?;
    assert!(refused_by_floor(&reopened, &envelope, accepted_at));
    assert!(verify_command(&reopened, &issued(SECOND, accepted_at + 1)?, accepted_at + 1).is_ok());
    Ok(())
}


fn warnings_of(work: impl FnOnce() -> TestResult) -> Result<usize, Box<dyn std::error::Error>> {
    let captured = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = captured.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    tracing::dispatcher::with_default(&dispatch, work)?;
    let text = String::from_utf8(captured.0.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(text.matches("verifier state absent").count())
}


#[test]
fn the_absent_warning_is_logged_once_per_floor_and_never_names_a_value() -> TestResult {
    let setup = setup()?;
    let memory = Arc::new(ResetMemory::default());
    let state = absent_path(&setup, "absent-10");
    let accepted_at = NOW + CLOCK_SKEW_SECONDS + CLOCK_SKEW_SECONDS;
    let count = warnings_of(|| {
        let first = open_at(&setup, &state, &memory, NOW)?;
        open_at(&setup, &state, &memory, NOW + 1)?;
        open_at(&setup, &state, &memory, NOW + SECOND)?;
        assert!(verify_command(&first, &issued(1, accepted_at)?, accepted_at).is_ok());
        fs::remove_file(&state)?;
        open_at(&setup, &state, &memory, accepted_at + 1)?;
        open_at(&setup, &state, &memory, accepted_at + SECOND)?;
        Ok(())
    })?;
    assert_eq!(count, WARNINGS_EXPECTED);
    Ok(())
}


#[test]
fn a_present_state_logs_no_absent_warning() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "present-3");
    save_sequences(&state, &both(0))?;
    let count = warnings_of(|| {
        open_at(&setup, &state, &Arc::default(), NOW)?;
        Ok(())
    })?;
    assert_eq!(count, 0);
    Ok(())
}


const SAVED_ROUTINE: u64 = 3;


const PARSED_SENSITIVE: u64 = 2;


const PARSED_FLOOR: u64 = 3;


const SAVED_SENSITIVE: u64 = 5;


const ACCEPTED_AFTER_OPEN: u64 = 40;


const EARLIER_THAN_ACCEPTED: u64 = 20;


#[test]
fn the_first_accepted_command_saves_the_floor_and_a_restart_keeps_it() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "floor-1");
    let first = open_at(&setup, &state, &Arc::default(), NOW)?;
    assert!(!state.exists());
    let floor = NOW + CLOCK_SKEW_SECONDS + 1;
    assert!(verify_command(&first, &issued(1, NOW + ACCEPTED_AFTER_OPEN)?, NOW + ACCEPTED_AFTER_OPEN).is_ok());
    assert_eq!(fs::read_to_string(&state)?, format!("routine 1 sensitive 0 floor {floor}\n"));
    let restarted = open_at(&setup, &state, &Arc::default(), NOW + OPEN_GAP)?;
    assert_eq!(restarted.issued_floor, floor);
    let early = NOW + EARLIER_THAN_ACCEPTED;
    assert!(refused_by_floor(&restarted, &issued_sensitive(1, early)?, NOW + ACCEPTED_AFTER_OPEN));
    assert!(refused_by_floor(&restarted, &issued(SECOND, early)?, NOW + ACCEPTED_AFTER_OPEN));
    assert!(verify_command(&restarted, &issued_sensitive(1, floor)?, NOW + ACCEPTED_AFTER_OPEN).is_ok());
    Ok(())
}


#[test]
fn a_save_after_a_present_open_keeps_the_stored_floor() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "floor-2");
    let floor = NOW + CLOCK_SKEW_SECONDS;
    save_sequences(
        &state,
        &Sequences {
            routine: SAVED_ROUTINE,
            sensitive: SAVED_SENSITIVE,
            floor,
        },
    )?;
    let verifier = open_at(&setup, &state, &Arc::default(), NOW + OPEN_GAP)?;
    assert!(verify_command(&verifier, &issued(SAVED_ROUTINE + 1, floor)?, NOW + ACCEPTED_AFTER_OPEN).is_ok());
    assert_eq!(load_sequences(&state)?.0.floor, floor);
    let restarted = open_at(&setup, &state, &Arc::default(), NOW + OPEN_GAP)?;
    assert!(refused_by_floor(
        &restarted,
        &issued(SAVED_ROUTINE + SECOND, floor - 1)?,
        NOW + ACCEPTED_AFTER_OPEN
    ));
    Ok(())
}


#[test]
fn a_never_reset_save_keeps_the_old_line_exactly() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("sequence");
    save_sequences(&path, &both(STORED))?;
    assert_eq!(fs::read_to_string(&path)?, format!("routine {STORED} sensitive {STORED}\n"));
    Ok(())
}


#[test]
fn the_floor_form_is_parsed_and_every_variant_of_it_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("sequence");
    fs::write(&path, "routine 1 sensitive 2 floor 3\n")?;
    assert_eq!(
        load_sequences(&path)?,
        (
            Sequences {
                routine: 1,
                sensitive: PARSED_SENSITIVE,
                floor: PARSED_FLOOR
            },
            false
        )
    );
    let refused = [
        "routine 1 sensitive 2 floor",
        "routine 1 sensitive 2 floor 3 floor 4",
        "routine 1 floor 3 sensitive 2",
        "floor 3 routine 1 sensitive 2",
        "routine 1 sensitive 2 floor 3 4",
        "routine 1 sensitive 2 floor x",
        "routine 1 sensitive 2 bogus 3",
        "routine 1 sensitive 2 floor -1",
        "routine 1 sensitive 2 3",
    ];
    refused.iter().try_for_each(|text| -> TestResult {
        fs::write(&path, text)?;
        assert!(load_sequences(&path).is_err(), "{text}");
        Ok(())
    })
}


#[test]
fn a_present_state_with_a_stored_floor_logs_nothing() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "floor-3");
    save_sequences(
        &state,
        &Sequences {
            routine: 1,
            sensitive: 1,
            floor: NOW,
        },
    )?;
    let count = warnings_of(|| {
        open_at(&setup, &state, &Arc::default(), NOW)?;
        Ok(())
    })?;
    assert_eq!(count, 0);
    Ok(())
}


const ADOPTED: u64 = 5_000;


const FAR: u64 = MAX_SEQUENCE_ADVANCE + 1;


fn sequence_of(result: Result<agent_command::model::Command, CommandError>) -> Option<CommandError> {
    result.err()
}


fn adopt_open(setup: &Setup, state: &Path, memory: &Arc<ResetMemory>) -> Result<Verifier, StoreError> {
    open_at(setup, state, memory, OPEN_NOW)
}


fn ping(sequence: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    routine_envelope(&command(sequence, Action::Ping))
}


fn isolate(sequence: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sensitive_envelope(&command(sequence, Action::Isolate))
}


#[test]
fn an_absent_state_adopts_a_high_sequence_once_then_the_cap_applies() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-1");
    let verifier = adopt_open(&setup, &state, &Arc::default())?;
    assert!(verify_command(&verifier, &ping(ADOPTED)?, NOW).is_ok());
    assert!(verify_command(&verifier, &ping(ADOPTED + 1)?, NOW).is_ok());
    assert!(matches!(
        sequence_of(verify_command(&verifier, &ping(ADOPTED + 1 + FAR)?, NOW)),
        Some(CommandError::SequenceJump)
    ));
    assert_eq!(load_sequences(&state)?.0.routine, ADOPTED + 1);
    Ok(())
}


#[test]
fn a_present_state_never_adopts() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-2");
    save_sequences(&state, &both(OPEN_GAP))?;
    let verifier = adopt_open(&setup, &state, &Arc::default())?;
    assert!(matches!(
        sequence_of(verify_command(&verifier, &ping(ADOPTED)?, NOW)),
        Some(CommandError::SequenceJump)
    ));
    assert!(matches!(
        sequence_of(verify_command(&verifier, &isolate(ADOPTED)?, NOW)),
        Some(CommandError::SequenceJump)
    ));
    Ok(())
}


#[test]
fn adoption_then_deletion_resumes_from_memory_without_a_second_adoption() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-3");
    let memory = Arc::new(ResetMemory::default());
    let first = adopt_open(&setup, &state, &memory)?;
    assert!(verify_command(&first, &ping(ADOPTED)?, NOW).is_ok());
    fs::remove_file(&state)?;
    let reopened = adopt_open(&setup, &state, &memory)?;
    let later = NOW + 1;
    let replay = verify_command(&reopened, &issued(ADOPTED, later)?, later);
    assert!(matches!(sequence_of(replay), Some(CommandError::ReplayedSequence)));
    assert!(verify_command(&reopened, &issued(ADOPTED + 1, later)?, later).is_ok());
    let jump = verify_command(&reopened, &issued(ADOPTED + 1 + FAR, later)?, later);
    assert!(matches!(sequence_of(jump), Some(CommandError::SequenceJump)));
    Ok(())
}


#[test]
fn a_class_accepted_normally_then_deleted_does_not_adopt() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-4");
    save_sequences(&state, &both(0))?;
    let memory = Arc::new(ResetMemory::default());
    let first = adopt_open(&setup, &state, &memory)?;
    assert!(verify_command(&first, &ping(1)?, NOW).is_ok());
    fs::remove_file(&state)?;
    let reopened = adopt_open(&setup, &state, &memory)?;
    let later = NOW + 1;
    let jump = verify_command(&reopened, &issued(ADOPTED, later)?, later);
    assert!(matches!(sequence_of(jump), Some(CommandError::SequenceJump)));
    assert!(verify_command(&reopened, &issued_sensitive(ADOPTED, later)?, later).is_ok());
    Ok(())
}


#[test]
fn two_verifiers_on_one_memory_adopt_an_envelope_only_once() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-5");
    let memory = Arc::new(ResetMemory::default());
    let first = adopt_open(&setup, &state, &memory)?;
    let second = adopt_open(&setup, &state, &memory)?;
    let envelope = ping(ADOPTED)?;
    assert!(verify_command(&first, &envelope, NOW).is_ok());
    assert!(matches!(
        sequence_of(verify_command(&second, &envelope, NOW)),
        Some(CommandError::ReplayedSequence)
    ));
    Ok(())
}


#[test]
fn the_adoption_bound_is_i64_max() -> TestResult {
    let setup = setup()?;
    let limit = i64::MAX as u64;
    let refused = [limit + 1, u64::MAX];
    refused.iter().try_for_each(|sequence| -> TestResult {
        let verifier = adopt_open(&setup, &absent_path(&setup, "adopt-6"), &Arc::default())?;
        assert!(matches!(
            sequence_of(verify_command(&verifier, &ping(*sequence)?, NOW)),
            Some(CommandError::SequenceJump)
        ));
        Ok(())
    })?;
    let verifier = adopt_open(&setup, &absent_path(&setup, "adopt-6"), &Arc::default())?;
    assert!(verify_command(&verifier, &ping(limit)?, NOW).is_ok());
    Ok(())
}


#[test]
fn routine_and_sensitive_adopt_independently() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-7");
    let verifier = adopt_open(&setup, &state, &Arc::default())?;
    assert!(verify_command(&verifier, &ping(ADOPTED)?, NOW).is_ok());
    assert!(sequence_of(verify_command(&verifier, &isolate(ADOPTED + FAR)?, NOW)).is_none());
    assert!(matches!(
        sequence_of(verify_command(&verifier, &ping(ADOPTED + FAR)?, NOW)),
        Some(CommandError::SequenceJump)
    ));
    Ok(())
}


#[test]
fn an_order_issued_before_the_floor_is_refused_whatever_its_sequence() -> TestResult {
    let setup = setup()?;
    let verifier = open_at(&setup, &absent_path(&setup, "adopt-8"), &Arc::default(), NOW)?;
    assert!(refused_by_floor(&verifier, &issued(ADOPTED, NOW)?, NOW));
    Ok(())
}


#[test]
fn a_failed_save_leaves_the_adoption_open() -> TestResult {
    let setup = setup()?;
    let failing = Arc::new(AtomicBool::new(true));
    let switch = Arc::clone(&failing);
    let memory = Arc::new(ResetMemory::default());
    let verifier = open_verifier_with(
        crate::common::AGENT,
        crate::common::TENANT,
        Arc::clone(&setup.engine),
        (Sequences::default(), true),
        &memory,
        OPEN_NOW,
        Box::new(move |_sequences| {
            if switch.load(Ordering::SeqCst) {
                Err(io::Error::other("disk full"))
            } else {
                Ok(())
            }
        }),
    );
    assert!(matches!(
        sequence_of(verify_command(&verifier, &ping(ADOPTED)?, NOW)),
        Some(CommandError::Store(_))
    ));
    assert_eq!(memory.inner.lock().map_err(|_| "poisoned")?.accepted_sequences.routine, None);
    failing.store(false, Ordering::SeqCst);
    assert!(verify_command(&verifier, &ping(ADOPTED)?, NOW).is_ok());
    Ok(())
}


#[test]
fn the_adoption_warning_names_the_class_only() -> TestResult {
    let setup = setup()?;
    let buffer = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        let verifier = adopt_open(&setup, &absent_path(&setup, "adopt-9"), &Arc::default())?;
        assert!(verify_command(&verifier, &ping(ADOPTED)?, NOW).is_ok());
        assert!(verify_command(&verifier, &ping(ADOPTED + 1)?, NOW).is_ok());
        Ok(())
    })?;
    let text = String::from_utf8(buffer.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("sequence adopted after state loss").count(), 1);
    assert!(text.contains("routine"));
    assert!(!text.contains(&ADOPTED.to_string()));
    Ok(())
}


#[test]
fn a_fresh_install_first_order_within_the_cap_logs_no_adoption() -> TestResult {
    let setup = setup()?;
    let buffer = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        let verifier = adopt_open(&setup, &absent_path(&setup, "adopt-10"), &Arc::default())?;
        assert!(verify_command(&verifier, &ping(1)?, NOW).is_ok());
        Ok(())
    })?;
    let text = String::from_utf8(buffer.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("sequence adopted").count(), 0);
    Ok(())
}


#[test]
fn the_adoption_warning_names_the_sensitive_class() -> TestResult {
    let setup = setup()?;
    let buffer = SharedBuffer(Arc::new(Mutex::new(Vec::new())));
    let sink = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || sink.clone()));
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        let verifier = adopt_open(&setup, &absent_path(&setup, "adopt-11"), &Arc::default())?;
        assert!(verify_command(&verifier, &isolate(ADOPTED)?, NOW).is_ok());
        Ok(())
    })?;
    let text = String::from_utf8(buffer.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("sequence adopted after state loss").count(), 1);
    assert!(text.contains("class=\"sensitive\""));
    assert!(!text.contains("class=\"routine\""));
    Ok(())
}


#[test]
fn a_second_verifier_refuses_another_high_envelope_then_accepts_the_next() -> TestResult {
    let setup = setup()?;
    let state = absent_path(&setup, "adopt-12");
    let memory = Arc::new(ResetMemory::default());
    let first = adopt_open(&setup, &state, &memory)?;
    let second = adopt_open(&setup, &state, &memory)?;
    assert!(verify_command(&first, &ping(ADOPTED)?, NOW).is_ok());
    assert!(matches!(
        sequence_of(verify_command(&second, &ping(ADOPTED + FAR + 1)?, NOW)),
        Some(CommandError::SequenceJump)
    ));
    assert_eq!(load_sequences(&state)?.0.routine, ADOPTED);
    assert!(verify_command(&second, &ping(ADOPTED + 1)?, NOW).is_ok());
    Ok(())
}
