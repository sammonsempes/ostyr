use crate::types::TestResult;
use agent_command::desktop_claim::Grant;
use agent_windows::desktop_handoff::{
    create_error, directory_error, expire_handoff_with, owner_fits, write_handoff_with, Expiry, HandoffOps, HANDOFF_DIRECTORY,
    HANDOFF_EXPIRY_SECONDS, HANDOFF_NAME, MAX_HANDOFF_BYTES, SESSION_LINE_BYTES,
};
use agent_windows::error::HandoffError;
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use sys_windows::types::{DirAclError, ParsedDescriptor, ProtectedDir, UpdateFileError};
use tempfile::tempdir;


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const NEWER_SESSION: &str = "fedcba9876543210fedcba9876543210";


const PASSWORD: &str = "00112233445566778899aabbccddeeff";


const TOKEN: &str = "tokenMARKER-abc_DEF123";


const SYSTEM: &str = "S-1-5-18";


const ADMINISTRATORS: &str = "S-1-5-32-544";


const USER: &str = "S-1-5-21-1-2-3-1001";


const OTHER_CODE: u32 = 1234;


const DENIED_CODE: u32 = 5;


const MAX_TOKEN: usize = 512;


const EXPECTED_MAX_BYTES: usize = 579;


const EXPECTED_EXPIRY: u64 = 65;


const EXPECTED_SESSION_LINE: u64 = 33;


const TWO_LINKS: u32 = 2;


const CALLS_OF_A_WRITE: [&str; 5] = ["judge", "create", "dispose_true", "sync", "dispose_false"];


const CALLS_OF_A_REMOVAL: [&str; 5] = ["judge", "open_expiry", "descriptor", "links", "delete"];


struct Fake {
    directory: PathBuf,
    calls: RefCell<Vec<&'static str>>,
    judge_error: RefCell<Option<UpdateFileError>>,
    create_error: RefCell<Option<UpdateFileError>>,
    open_error: RefCell<Option<UpdateFileError>>,
    delete_error: RefCell<Option<UpdateFileError>>,
    links_error: RefCell<Option<UpdateFileError>>,
    descriptor_fails: bool,
    create_unwritable: bool,
    open_unreadable: bool,
    set_fails: bool,
    clear_fails: bool,
    sync_fails: bool,
    links: u32,
    owner: &'static str,
}


fn fake(directory: &Path) -> Fake {
    Fake {
        directory: directory.to_path_buf(),
        calls: RefCell::new(Vec::new()),
        judge_error: RefCell::new(None),
        create_error: RefCell::new(None),
        open_error: RefCell::new(None),
        delete_error: RefCell::new(None),
        links_error: RefCell::new(None),
        descriptor_fails: false,
        create_unwritable: false,
        open_unreadable: false,
        set_fails: false,
        clear_fails: false,
        sync_fails: false,
        links: 1,
        owner: SYSTEM,
    }
}


fn grant(token: &str, password: &str) -> Grant {
    Grant {
        device_token: token.to_owned().into(),
        password: password.to_owned().into(),
    }
}


fn good() -> Grant {
    grant(TOKEN, PASSWORD)
}


fn io_failure(error: &std::io::Error) -> UpdateFileError {
    UpdateFileError::Io {
        operation: "test",
        kind: error.kind(),
    }
}


fn run<Out>(state: &Fake, body: impl FnOnce(&HandoffOps<'_>) -> Out) -> Out {
    let note = |call: &'static str| state.calls.borrow_mut().push(call);
    let path = state.directory.join(HANDOFF_NAME);
    let judge = |directory: &Path| {
        note("judge");
        state.judge_error.take().map_or_else(
            || {
                std::env::current_exe()
                    .and_then(File::open)
                    .map(|handle| ProtectedDir {
                        path: directory.to_path_buf(),
                        handle,
                    })
                    .map_err(|error| io_failure(&error))
            },
            Err,
        )
    };
    let create = |_directory: &ProtectedDir, _name: &str| {
        note("create");
        state.create_error.take().map_or_else(
            || {
                let created = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|error| match error.kind() {
                        ErrorKind::AlreadyExists => UpdateFileError::Exists,
                        _ => io_failure(&error),
                    })?;
                if state.create_unwritable {
                    drop(created);
                    File::open(&path).map_err(|error| io_failure(&error))
                } else {
                    Ok(created)
                }
            },
            Err,
        )
    };
    let disposition = |_file: &File, delete: bool| {
        note(if delete { "dispose_true" } else { "dispose_false" });
        let refused = if delete { state.set_fails } else { state.clear_fails };
        if refused {
            Err(UpdateFileError::Windows {
                operation: "test",
                code: OTHER_CODE,
            })
        } else {
            Ok(())
        }
    };
    let sync = |_file: &File| {
        note("sync");
        if state.sync_fails {
            Err(std::io::Error::from(ErrorKind::StorageFull))
        } else {
            Ok(())
        }
    };
    let open_expiry = |_directory: &ProtectedDir, _name: &str| {
        note("open_expiry");
        state.open_error.take().map_or_else(
            || {
                let mut options = OpenOptions::new();
                if state.open_unreadable {
                    options.write(true);
                } else {
                    options.read(true);
                }
                options.open(&path).map_err(|error| io_failure(&error))
            },
            Err,
        )
    };
    let links = |_file: &File| {
        note("links");
        state.links_error.take().map_or(Ok(state.links), Err)
    };
    let descriptor = |_file: &File| {
        note("descriptor");
        if state.descriptor_fails {
            Err(DirAclError::Malformed("test"))
        } else {
            Ok(ParsedDescriptor {
                owner: state.owner.to_owned(),
                dacl: None,
            })
        }
    };
    let delete = |file: File| {
        note("delete");
        drop(file);
        state
            .delete_error
            .take()
            .map_or_else(|| std::fs::remove_file(&path).map_err(|error| io_failure(&error)), Err)
    };
    let ops = HandoffOps {
        judge: &judge,
        create: &create,
        disposition: &disposition,
        sync: &sync,
        open_expiry: &open_expiry,
        links: &links,
        descriptor: &descriptor,
        delete: &delete,
    };
    body(&ops)
}


fn write(state: &Fake, session: &str, secrets: &Grant) -> Result<(), HandoffError> {
    run(state, |ops| write_handoff_with(&state.directory, session, secrets, ops))
}


fn expire(state: &Fake, session: &str) -> Result<Expiry, HandoffError> {
    run(state, |ops| expire_handoff_with(&state.directory, session, ops))
}


fn calls(state: &Fake) -> Vec<&'static str> {
    state.calls.borrow().clone()
}


fn content(directory: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    File::open(directory.join(HANDOFF_NAME))?.read_to_string(&mut text)?;
    Ok(text)
}


fn written(directory: &Path) -> Result<Fake, Box<dyn std::error::Error>> {
    let state = fake(directory);
    write(&state, SESSION, &good())?;
    state.calls.borrow_mut().clear();
    Ok(state)
}


#[test]
fn the_contract_constants_are_pinned() -> TestResult {
    assert_eq!(HANDOFF_EXPIRY_SECONDS, EXPECTED_EXPIRY);
    assert_eq!(MAX_HANDOFF_BYTES, EXPECTED_MAX_BYTES);
    assert_eq!(SESSION_LINE_BYTES, EXPECTED_SESSION_LINE);
    assert_eq!(HANDOFF_NAME, "handoff");
    assert_eq!(HANDOFF_DIRECTORY, "C:\\ProgramData\\Ostyr\\rd");
    Ok(())
}


#[test]
fn a_handoff_is_three_ascii_lines_created_marked_synced_then_released() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    write(&state, SESSION, &good())?;
    assert_eq!(content(root.path())?, format!("{SESSION}\n{TOKEN}\n{PASSWORD}\n"));
    assert_eq!(calls(&state), CALLS_OF_A_WRITE);
    Ok(())
}


#[test]
fn the_longest_grant_fits_the_maximum_size() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    write(&state, SESSION, &grant(&"a".repeat(MAX_TOKEN), PASSWORD))?;
    assert_eq!(content(root.path())?.len(), MAX_HANDOFF_BYTES);
    Ok(())
}


#[test]
fn a_token_outside_its_grammar_is_refused_before_any_call() -> TestResult {
    let root = tempdir()?;
    let hostile = [
        "a\rb".to_owned(),
        "a\nb".to_owned(),
        "a\0b".to_owned(),
        "a=b".to_owned(),
        "a+b".to_owned(),
        "a/b".to_owned(),
        "a b".to_owned(),
        "a:b".to_owned(),
        String::new(),
        "a".repeat(MAX_TOKEN + 1),
    ];
    hostile.iter().try_for_each(|token| {
        let state = fake(root.path());
        assert!(matches!(write(&state, SESSION, &grant(token, PASSWORD)), Err(HandoffError::Field)));
        assert!(calls(&state).is_empty());
        Ok::<(), std::io::Error>(())
    })?;
    Ok(())
}


#[test]
fn a_password_outside_its_grammar_is_refused_before_any_call() -> TestResult {
    let root = tempdir()?;
    let hostile = [
        "0011223344556677889900aabbccdd0".to_owned(),
        "00112233445566778899aabbccddeeff0".to_owned(),
        "00112233445566778899AABBCCDDEEFF".to_owned(),
        "00112233445566778899aabbccddeegg".to_owned(),
        "00112233445566778899aabbccddee\n\n".to_owned(),
    ];
    hostile.iter().try_for_each(|password| {
        let state = fake(root.path());
        assert!(matches!(write(&state, SESSION, &grant(TOKEN, password)), Err(HandoffError::Field)));
        assert!(calls(&state).is_empty());
        Ok::<(), std::io::Error>(())
    })?;
    Ok(())
}


#[test]
fn a_session_id_outside_its_grammar_is_refused_before_any_call() -> TestResult {
    let root = tempdir()?;
    [
        "",
        "0123",
        "0123456789ABCDEF0123456789ABCDEF",
        "0123456789abcdef0123456789abcde\n",
        "0123456789abcdef0123456789abcdeg",
    ]
    .iter()
    .try_for_each(|session| {
        let state = fake(root.path());
        assert!(matches!(write(&state, session, &good()), Err(HandoffError::Field)));
        assert!(calls(&state).is_empty());
        Ok::<(), std::io::Error>(())
    })?;
    Ok(())
}


#[test]
fn an_absent_directory_is_named_and_nothing_is_created() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.judge_error.borrow_mut() = Some(UpdateFileError::Io {
        operation: "open",
        kind: ErrorKind::NotFound,
    });
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::NoDirectory)));
    assert_eq!(calls(&state), ["judge"]);
    assert!(content(root.path()).is_err());
    Ok(())
}


#[test]
fn a_directory_the_judge_refuses_creates_nothing() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.judge_error.borrow_mut() = Some(UpdateFileError::DirectoryRefused { reason: "users can write" });
    assert!(matches!(
        write(&state, SESSION, &good()),
        Err(HandoffError::Update(UpdateFileError::DirectoryRefused { .. }))
    ));
    assert_eq!(calls(&state), ["judge"]);
    assert!(content(root.path()).is_err());
    let other = fake(root.path());
    *other.judge_error.borrow_mut() = Some(UpdateFileError::Io {
        operation: "open",
        kind: ErrorKind::PermissionDenied,
    });
    assert!(matches!(expire(&other, SESSION), Err(HandoffError::Update(_))));
    assert_eq!(calls(&other), ["judge"]);
    Ok(())
}


#[test]
fn a_file_that_already_exists_is_busy_and_is_never_opened_or_changed() -> TestResult {
    let root = tempdir()?;
    std::fs::write(root.path().join(HANDOFF_NAME), "planted")?;
    let state = fake(root.path());
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Busy)));
    assert_eq!(calls(&state), ["judge", "create"]);
    assert_eq!(content(root.path())?, "planted");
    Ok(())
}


#[test]
fn a_second_write_is_busy_and_keeps_the_first_file() -> TestResult {
    let root = tempdir()?;
    let first = written(root.path())?;
    assert!(matches!(write(&first, NEWER_SESSION, &good()), Err(HandoffError::Busy)));
    assert_eq!(content(root.path())?, format!("{SESSION}\n{TOKEN}\n{PASSWORD}\n"));
    Ok(())
}


#[test]
fn a_create_refused_with_access_denied_is_busy_and_other_codes_are_kept() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.create_error.borrow_mut() = Some(UpdateFileError::Windows {
        operation: "CreateFileW",
        code: DENIED_CODE,
    });
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Busy)));
    let other = fake(root.path());
    *other.create_error.borrow_mut() = Some(UpdateFileError::Windows {
        operation: "CreateFileW",
        code: OTHER_CODE,
    });
    assert!(matches!(
        write(&other, SESSION, &good()),
        Err(HandoffError::Update(UpdateFileError::Windows { code: OTHER_CODE, .. }))
    ));
    assert!(matches!(create_error(UpdateFileError::Exists), HandoffError::Busy));
    Ok(())
}


#[test]
fn a_write_that_fails_midway_never_clears_the_delete_disposition() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        create_unwritable: true,
        ..fake(root.path())
    };
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Io(_))));
    assert_eq!(calls(&state), ["judge", "create", "dispose_true"]);
    Ok(())
}


#[test]
fn a_sync_that_fails_never_clears_the_delete_disposition() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        sync_fails: true,
        ..fake(root.path())
    };
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Io(ErrorKind::StorageFull))));
    assert_eq!(calls(&state), ["judge", "create", "dispose_true", "sync"]);
    Ok(())
}


#[test]
fn a_disposition_that_cannot_be_set_writes_nothing() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        set_fails: true,
        ..fake(root.path())
    };
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Update(_))));
    assert_eq!(calls(&state), ["judge", "create", "dispose_true"]);
    assert_eq!(content(root.path())?, "");
    Ok(())
}


#[test]
fn a_disposition_that_cannot_be_cleared_is_an_error() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        clear_fails: true,
        ..fake(root.path())
    };
    assert!(matches!(write(&state, SESSION, &good()), Err(HandoffError::Update(_))));
    assert_eq!(calls(&state), CALLS_OF_A_WRITE);
    Ok(())
}


#[test]
fn no_error_shows_a_secret_in_display_or_debug() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        sync_fails: true,
        ..fake(root.path())
    };
    let failure = write(&state, SESSION, &good()).err().ok_or("no error")?;
    let shown = [format!("{failure}"), format!("{failure:?}")];
    shown.iter().for_each(|text| {
        assert!(!text.contains("MARKER") && !text.contains(PASSWORD) && !text.contains(SESSION));
    });
    let refused = write(&state, SESSION, &grant("tokenMARKER\n", PASSWORD)).err().ok_or("no error")?;
    assert!(!format!("{refused:?}").contains("MARKER"));
    Ok(())
}


#[test]
fn directory_errors_map_to_fixed_variants() -> TestResult {
    assert!(matches!(
        directory_error(UpdateFileError::Io {
            operation: "x",
            kind: ErrorKind::NotFound
        }),
        HandoffError::NoDirectory
    ));
    assert!(matches!(
        directory_error(UpdateFileError::Absent),
        HandoffError::Update(UpdateFileError::Absent)
    ));
    Ok(())
}


#[test]
fn an_unread_file_of_the_same_session_is_removed_by_its_handle() -> TestResult {
    let root = tempdir()?;
    let state = written(root.path())?;
    assert_eq!(expire(&state, SESSION)?, Expiry::Removed);
    assert_eq!(calls(&state), CALLS_OF_A_REMOVAL);
    assert!(content(root.path()).is_err());
    Ok(())
}


#[test]
fn administrators_and_system_owners_are_both_accepted() -> TestResult {
    let root = tempdir()?;
    [SYSTEM, ADMINISTRATORS].iter().try_for_each(|owner| {
        let state = written(root.path())?;
        let judged = Fake { owner, ..state };
        assert_eq!(expire(&judged, SESSION)?, Expiry::Removed);
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    assert!(owner_fits(&ParsedDescriptor {
        owner: SYSTEM.to_owned(),
        dacl: None
    }));
    Ok(())
}


#[test]
fn a_newer_sessions_file_is_left_alone() -> TestResult {
    let root = tempdir()?;
    let state = written(root.path())?;
    assert_eq!(expire(&state, NEWER_SESSION)?, Expiry::OtherSession);
    assert_eq!(calls(&state), ["judge", "open_expiry", "descriptor", "links"]);
    assert_eq!(content(root.path())?, format!("{SESSION}\n{TOKEN}\n{PASSWORD}\n"));
    Ok(())
}


#[test]
fn a_session_prefix_without_its_newline_is_not_the_session() -> TestResult {
    let root = tempdir()?;
    std::fs::write(root.path().join(HANDOFF_NAME), SESSION)?;
    let state = fake(root.path());
    assert_eq!(expire(&state, SESSION)?, Expiry::OtherSession);
    assert_eq!(content(root.path())?, SESSION);
    Ok(())
}


#[test]
fn a_file_with_a_second_hard_link_is_never_removed_or_read() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        links: TWO_LINKS,
        ..written(root.path())?
    };
    assert!(matches!(expire(&state, SESSION), Err(HandoffError::NotOurs)));
    assert_eq!(calls(&state), ["judge", "open_expiry", "descriptor", "links"]);
    assert!(content(root.path()).is_ok());
    Ok(())
}


#[test]
fn a_file_of_another_owner_is_never_removed() -> TestResult {
    let root = tempdir()?;
    let state = Fake {
        owner: USER,
        ..written(root.path())?
    };
    assert!(matches!(expire(&state, SESSION), Err(HandoffError::NotOurs)));
    assert!(content(root.path()).is_ok());
    assert!(!owner_fits(&ParsedDescriptor {
        owner: USER.to_owned(),
        dacl: None
    }));
    Ok(())
}


#[test]
fn an_unreadable_descriptor_or_link_count_refuses_the_expiry() -> TestResult {
    let root = tempdir()?;
    let blind = Fake {
        descriptor_fails: true,
        ..written(root.path())?
    };
    assert!(matches!(expire(&blind, SESSION), Err(HandoffError::Descriptor)));
    let state = fake(root.path());
    *state.links_error.borrow_mut() = Some(UpdateFileError::Windows {
        operation: "x",
        code: OTHER_CODE,
    });
    assert!(matches!(expire(&state, SESSION), Err(HandoffError::Update(_))));
    assert!(content(root.path()).is_ok());
    Ok(())
}


#[test]
fn a_missing_file_is_absent() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.open_error.borrow_mut() = Some(UpdateFileError::Absent);
    assert_eq!(expire(&state, SESSION)?, Expiry::Absent);
    assert_eq!(calls(&state), ["judge", "open_expiry"]);
    Ok(())
}


#[test]
fn a_file_the_reader_holds_is_in_use_and_never_retried() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.open_error.borrow_mut() = Some(UpdateFileError::InUse);
    assert_eq!(expire(&state, SESSION)?, Expiry::InUse);
    assert_eq!(calls(&state), ["judge", "open_expiry"]);
    Ok(())
}


#[test]
fn an_access_denied_open_is_a_refusal_never_done() -> TestResult {
    let root = tempdir()?;
    let state = fake(root.path());
    *state.open_error.borrow_mut() = Some(UpdateFileError::AccessDenied);
    assert!(matches!(expire(&state, SESSION), Err(HandoffError::Refused)));
    let other = fake(root.path());
    *other.open_error.borrow_mut() = Some(UpdateFileError::ReparsePoint { role: "secret" });
    assert!(matches!(
        expire(&other, SESSION),
        Err(HandoffError::Update(UpdateFileError::ReparsePoint { .. }))
    ));
    Ok(())
}


#[test]
fn a_session_id_outside_its_grammar_expires_nothing() -> TestResult {
    let root = tempdir()?;
    let state = written(root.path())?;
    assert!(matches!(expire(&state, "short"), Err(HandoffError::Field)));
    assert!(calls(&state).is_empty());
    Ok(())
}


#[test]
fn a_read_failure_and_a_delete_failure_are_errors_and_keep_the_file() -> TestResult {
    let root = tempdir()?;
    let unreadable = Fake {
        open_unreadable: true,
        ..written(root.path())?
    };
    assert!(matches!(expire(&unreadable, SESSION), Err(HandoffError::Io(_))));
    let stuck = fake(root.path());
    *stuck.delete_error.borrow_mut() = Some(UpdateFileError::Windows {
        operation: "x",
        code: OTHER_CODE,
    });
    assert!(matches!(expire(&stuck, SESSION), Err(HandoffError::Update(_))));
    assert!(content(root.path()).is_ok());
    Ok(())
}
