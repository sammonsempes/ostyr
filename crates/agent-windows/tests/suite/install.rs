use crate::types;
use agent_command::release::MAX_RELEASE_KEYS_BYTES;
use agent_windows::install::{
    hex_text, install_with, read_keys_capped, read_program_capped, service_spec, InstallOps, DATA_DIRECTORIES, PROGRAM_DIRECTORY, PROGRAM_PATH,
    SPOOL_FILE, STATE_DIRECTORY,
};
use agent_windows::serve::{ServeError, SERVICE_WORD};
use std::cell::RefCell;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use sys_windows::service_plan::{expected_failure, ACTION_RESTART, MAX_EXECUTABLE_BYTES, SERVICE_MODE_WORD};
use sys_windows::types::{Installed, ProtectedDir, ServiceError, ServiceSpec};
use tempfile::tempdir;
use types::TestResult;


const HEX_SAMPLE: [u8; 2] = [0x0a, 0xff];


const CALLS_AT_PROGRAM_DIRECTORY: usize = 2;


const CALLS_AT_EXECUTABLE: usize = 3;


const KEYS_BYTES: &[u8] = b"keys:\n  - id: release-1\n    public_key: iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=\n    not_before: 0\n    not_after: 4611686018427387903\n    revoked: false\n";


const PROGRAM_BYTES: &[u8] = b"program bytes";


const PROGRAM_SHA256: &str = "d65a3f878bd10ea32143bb3168cf9747b1927b358b3da52dc4d616eebb40b7cc";


fn protected(path: &Path) -> Result<ProtectedDir, ServiceError> {
    std::env::current_exe()
        .and_then(File::open)
        .map(|handle| ProtectedDir {
            path: path.to_path_buf(),
            handle,
        })
        .map_err(|error| ServiceError::Io {
            operation: "open",
            kind: error.kind(),
        })
}


struct Failing;


impl Write for Failing {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


struct Scenario {
    calls: RefCell<Vec<String>>,
    volume_ok: bool,
    current_exe: bool,
    fail_directory: Option<&'static str>,
    outcome: fn(PathBuf) -> Installed,
    installed_name: &'static str,
    install_error: bool,
    register_error: bool,
    read_error: bool,
    keys_file: Option<&'static str>,
    keys_unreadable: bool,
    keys_bytes: &'static [u8],
    keys_exist: bool,
}


fn created(path: PathBuf) -> Installed {
    Installed::Created(path)
}


fn reused(path: PathBuf) -> Installed {
    Installed::Reused(path)
}


fn scenario() -> Scenario {
    Scenario {
        calls: RefCell::new(Vec::new()),
        volume_ok: true,
        current_exe: true,
        fail_directory: None,
        outcome: created,
        installed_name: PROGRAM_PATH,
        install_error: false,
        register_error: false,
        read_error: false,
        keys_file: None,
        keys_unreadable: false,
        keys_bytes: KEYS_BYTES,
        keys_exist: false,
    }
}


fn run(scenario: &Scenario) -> (Result<(), ServeError>, String) {
    let mut out = Vec::new();
    let note = |text: String| scenario.calls.borrow_mut().push(text);
    let result = install_with(
        &InstallOps {
            system_volume_ok: &|| scenario.volume_ok,
            current_exe: &|| {
                note("current_exe".into());
                if scenario.current_exe {
                    Ok(PathBuf::from("source.exe"))
                } else {
                    Err(std::io::Error::other("no image"))
                }
            },
            create_directory: &|path| {
                note(format!("dir {}", path.display()));
                if scenario.fail_directory == path.to_str() {
                    Err(ServiceError::NotElevated)
                } else {
                    protected(path)
                }
            },
            install_executable: &|source, directory| {
                note(format!("exe {} into {}", source.display(), directory.path.display()));
                if scenario.install_error {
                    Err(ServiceError::BinaryRefused {
                        path: "x".into(),
                        reason: "other content".into(),
                    })
                } else {
                    Ok((scenario.outcome)(PathBuf::from(scenario.installed_name)))
                }
            },
            register: &|spec: &ServiceSpec| {
                note(format!("register {} {} {:?}", spec.name, spec.executable, spec.arguments));
                if scenario.register_error {
                    Err(ServiceError::AlreadyInstalled)
                } else {
                    Ok(())
                }
            },
            read_program: &|path| {
                note(format!("read {}", path.display()));
                if scenario.read_error {
                    Err(std::io::Error::other("unreadable"))
                } else {
                    Ok(PROGRAM_BYTES.to_vec())
                }
            },
            read_keys: &|path| {
                note(format!("read keys {}", path.display()));
                if scenario.keys_unreadable {
                    Err(std::io::Error::other("unreadable"))
                } else {
                    Ok(scenario.keys_bytes.to_vec())
                }
            },
            write_keys: &|directory, bytes| {
                note(format!("write keys {} {}", directory.path.display(), bytes.len()));
                if scenario.keys_exist {
                    Err(ServeError::ReleaseKeysExist)
                } else {
                    Ok(())
                }
            },
        },
        scenario.keys_file.map(Path::new),
        &mut out,
    );
    (result, String::from_utf8_lossy(&out).into_owned())
}


#[test]
fn a_fresh_install_runs_in_order_and_registers_last_with_the_three_arguments() -> TestResult {
    let made = scenario();
    let (result, out) = run(&made);
    result?;
    let expected: Vec<String> = [
        "current_exe".to_string(),
        format!("dir {PROGRAM_DIRECTORY}"),
        format!("exe source.exe into {PROGRAM_DIRECTORY}"),
    ]
    .into_iter()
    .chain(DATA_DIRECTORIES.iter().map(|path| format!("dir {path}")))
    .chain([
        format!("read {PROGRAM_PATH}"),
        format!("register OstyrAgent {PROGRAM_PATH} {:?}", ["service", STATE_DIRECTORY, SPOOL_FILE]),
    ])
    .collect();
    assert_eq!(*made.calls.borrow(), expected);
    assert_eq!(out, format!("installed {PROGRAM_PATH} (created) sha256 {PROGRAM_SHA256}\n"));
    assert_eq!(hex_text(&HEX_SAMPLE), "0aff");
    Ok(())
}


#[test]
fn a_reused_program_is_reported_as_reused() -> TestResult {
    let mut made = scenario();
    made.outcome = reused;
    let (result, out) = run(&made);
    result?;
    assert!(out.contains("(reused)"), "{out}");
    Ok(())
}


#[test]
fn the_installer_paths_are_consts_and_the_environment_is_never_read() -> TestResult {
    assert_eq!(PROGRAM_PATH, "C:\\Program Files\\Ostyr\\ostyr-agent-windows.exe");
    assert_eq!(STATE_DIRECTORY, "C:\\ProgramData\\Ostyr\\state");
    assert_eq!(SPOOL_FILE, "C:\\ProgramData\\Ostyr\\spool\\spool");
    let source = include_str!("../../src/install.rs");
    assert!(!source.contains("env::var"));
    assert!(!source.contains("SHGetKnownFolderPath"));
    Ok(())
}


#[test]
fn a_system_volume_other_than_c_is_refused_before_anything_is_touched() -> TestResult {
    let mut made = scenario();
    made.volume_ok = false;
    let (result, out) = run(&made);
    let refused = result.err().ok_or("the install went on")?;
    assert!(matches!(refused, ServeError::SystemVolume));
    assert_eq!(
        refused.to_string(),
        r"C:\Windows\System32\wevtutil.exe is missing (or the system volume is not C:), the installer refuses"
    );
    assert!(made.calls.borrow().is_empty());
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn an_unreadable_current_image_stops_before_any_directory() -> TestResult {
    let mut made = scenario();
    made.current_exe = false;
    let (result, _out) = run(&made);
    assert!(matches!(result, Err(ServeError::Program(_))));
    assert_eq!(*made.calls.borrow(), vec!["current_exe".to_string()]);
    Ok(())
}


#[test]
fn not_elevated_on_the_program_directory_creates_nothing_and_registers_nothing() -> TestResult {
    let mut made = scenario();
    made.fail_directory = Some(PROGRAM_DIRECTORY);
    let (result, out) = run(&made);
    assert!(matches!(result, Err(ServeError::Service(ServiceError::NotElevated))));
    assert_eq!(made.calls.borrow().len(), CALLS_AT_PROGRAM_DIRECTORY);
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_tampered_target_is_refused_and_nothing_after_it_runs() -> TestResult {
    let mut made = scenario();
    made.install_error = true;
    let (result, _out) = run(&made);
    assert!(matches!(result, Err(ServeError::Service(ServiceError::BinaryRefused { .. }))));
    assert_eq!(made.calls.borrow().len(), CALLS_AT_EXECUTABLE);
    Ok(())
}


#[test]
fn an_installed_program_with_another_name_is_refused_before_the_data_directories() -> TestResult {
    let mut made = scenario();
    made.installed_name = "C:\\Program Files\\Ostyr\\other.exe";
    let (result, _out) = run(&made);
    assert!(matches!(result, Err(ServeError::ProgramName)));
    assert_eq!(made.calls.borrow().len(), CALLS_AT_EXECUTABLE);
    Ok(())
}


#[test]
fn each_data_directory_failure_stops_before_the_service_is_registered() -> TestResult {
    DATA_DIRECTORIES.iter().try_for_each(|failing| -> TestResult {
        let mut made = scenario();
        made.fail_directory = Some(failing);
        let (result, _out) = run(&made);
        assert!(matches!(result, Err(ServeError::Service(ServiceError::NotElevated))), "{failing}");
        assert!(
            made.calls
                .borrow()
                .iter()
                .all(|call| !call.starts_with("register") && !call.starts_with("read")),
            "{failing}"
        );
        Ok(())
    })
}


#[test]
fn an_unreadable_installed_program_registers_nothing() -> TestResult {
    let mut made = scenario();
    made.read_error = true;
    let (result, _out) = run(&made);
    assert!(matches!(result, Err(ServeError::Program(_))));
    assert!(made.calls.borrow().iter().all(|call| !call.starts_with("register")));
    Ok(())
}


#[test]
fn an_existing_service_is_already_installed_and_prints_nothing() -> TestResult {
    let mut made = scenario();
    made.register_error = true;
    let (result, out) = run(&made);
    assert!(matches!(result, Err(ServeError::Service(ServiceError::AlreadyInstalled))));
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn a_report_that_cannot_be_written_is_a_named_error() -> TestResult {
    let made = scenario();
    let result = install_with(
        &InstallOps {
            system_volume_ok: &|| made.volume_ok,
            current_exe: &|| Ok(PathBuf::from("source.exe")),
            create_directory: &protected,
            install_executable: &|_source, _directory| Ok(Installed::Created(PathBuf::from(PROGRAM_PATH))),
            register: &|_spec| Ok(()),
            read_program: &|_path| Ok(PROGRAM_BYTES.to_vec()),
            read_keys: &|_path| Ok(KEYS_BYTES.to_vec()),
            write_keys: &|_directory, _bytes| Ok(()),
        },
        None,
        &mut Failing,
    );
    assert!(matches!(result, Err(ServeError::Report(_))));
    Ok(())
}


#[test]
fn the_registration_word_is_the_sys_windows_word_and_the_failure_actions_end_in_a_restart() -> TestResult {
    assert_eq!(SERVICE_WORD, SERVICE_MODE_WORD);
    let spec = service_spec(Path::new(PROGRAM_PATH));
    assert_eq!(spec.arguments.first().map(String::as_str), Some(SERVICE_MODE_WORD));
    assert_eq!(expected_failure().actions.last().map(|action| action.0), Some(ACTION_RESTART));
    Ok(())
}


#[test]
fn the_program_is_read_whole_and_a_missing_file_is_an_error() -> TestResult {
    let root = tempdir()?;
    let file = root.path().join("program.exe");
    std::fs::write(&file, PROGRAM_BYTES)?;
    assert_eq!(read_program_capped(&file)?, PROGRAM_BYTES);
    assert!(read_program_capped(&root.path().join("missing.exe")).is_err());
    let big = root.path().join("big.exe");
    File::create(&big)?.set_len(MAX_EXECUTABLE_BYTES + 1)?;
    assert!(read_program_capped(&big).is_err());
    let exact = root.path().join("exact.exe");
    File::create(&exact)?.set_len(MAX_EXECUTABLE_BYTES)?;
    assert_eq!(read_program_capped(&exact)?.len(), usize::try_from(MAX_EXECUTABLE_BYTES)?);
    Ok(())
}


#[test]
#[cfg(not(windows))]
fn off_windows_the_install_mode_is_a_named_refusal() -> TestResult {
    let result = agent_windows::install::run_install_mode(None);
    assert!(matches!(result, Err(ServeError::InstallUnavailable)));
    Ok(())
}


#[test]
fn the_release_keys_go_into_the_state_directory_only_after_it_is_made_and_before_the_service_is_registered() -> TestResult {
    let mut made = scenario();
    made.keys_file = Some("operator-keys.yaml");
    let (result, out) = run(&made);
    assert!(result.is_ok(), "{result:?}");
    let calls = made.calls.borrow();
    let position = |prefix: &str| calls.iter().position(|call| call.starts_with(prefix));
    assert_eq!(calls.iter().filter(|call| call.starts_with("write keys")).count(), 1);
    assert_eq!(
        calls.get(position("write keys").ok_or("no write")?),
        Some(&format!("write keys {STATE_DIRECTORY} {}", KEYS_BYTES.len()))
    );
    assert!(position("read keys") < position("current_exe"));
    assert!(position(&format!("dir {STATE_DIRECTORY}")) < position("write keys"));
    assert!(position("write keys") < position("register"));
    assert!(out.ends_with("release keys installed\n"), "{out}");
    Ok(())
}


#[test]
fn an_install_without_keys_writes_none_and_says_nothing_of_them() -> TestResult {
    let made = scenario();
    let (result, out) = run(&made);
    assert!(result.is_ok());
    assert!(made.calls.borrow().iter().all(|call| !call.contains("keys")));
    assert!(!out.contains("release keys"));
    Ok(())
}


#[test]
fn keys_that_are_unreadable_or_not_a_keys_file_change_nothing() -> TestResult {
    let mut unreadable = scenario();
    unreadable.keys_file = Some("operator-keys.yaml");
    unreadable.keys_unreadable = true;
    let (read_result, out) = run(&unreadable);
    assert!(matches!(read_result, Err(ServeError::ReleaseKeysRead(_))), "{read_result:?}");
    assert_eq!(*unreadable.calls.borrow(), ["read keys operator-keys.yaml"]);
    assert!(out.is_empty());
    let mut junk = scenario();
    junk.keys_file = Some("operator-keys.yaml");
    junk.keys_bytes = b"not: [a keys file";
    let (parse_result, _out) = run(&junk);
    assert!(matches!(parse_result, Err(ServeError::ReleaseKeysInvalid)), "{parse_result:?}");
    assert_eq!(*junk.calls.borrow(), ["read keys operator-keys.yaml"]);
    Ok(())
}


#[test]
fn an_existing_keys_file_stops_the_install_before_the_registration() -> TestResult {
    let mut made = scenario();
    made.keys_file = Some("operator-keys.yaml");
    made.keys_exist = true;
    let (result, out) = run(&made);
    assert!(matches!(result, Err(ServeError::ReleaseKeysExist)), "{result:?}");
    assert!(made.calls.borrow().iter().all(|call| !call.starts_with("register")));
    assert!(out.is_empty());
    Ok(())
}


#[test]
fn the_keys_file_is_read_whole_up_to_its_cap_and_no_further() -> TestResult {
    let root = tempdir()?;
    let file = root.path().join("keys.yaml");
    fs::write(&file, KEYS_BYTES)?;
    assert_eq!(read_keys_capped(&file)?, KEYS_BYTES);
    assert!(read_keys_capped(&root.path().join("missing.yaml")).is_err());
    let exact = root.path().join("exact.yaml");
    File::create(&exact)?.set_len(MAX_RELEASE_KEYS_BYTES)?;
    assert_eq!(read_keys_capped(&exact)?.len(), usize::try_from(MAX_RELEASE_KEYS_BYTES)?);
    let big = root.path().join("big.yaml");
    File::create(&big)?.set_len(MAX_RELEASE_KEYS_BYTES + 1)?;
    assert!(read_keys_capped(&big).is_err());
    Ok(())
}
