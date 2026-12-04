#![cfg(unix)]


#[path = "common/agent.rs"]
mod agent;
#[path = "common/types.rs"]
mod types;


use agent::{agent_text, install_agent_file};
use agent_channel::spool_dirs::{accept_any_entries, held_directories};
use agent_windows::agent_file::{
    agent_file_path, check_paths, judge_files, note_absent_state, open_plain, platform_openers, read_agent_file, AgentFileError, Openers,
};
use agent_windows::serve::{error_line, start_site, start_site_with, StartError};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use sys_windows::types::DirAclError;
use tempfile::tempdir;
use types::TestResult;


const OWNER_ONLY: u32 = 0o700;


const MIN_HELD_DIRECTORIES: usize = 2;


struct Site {
    state: PathBuf,
    spool: PathBuf,
    pki: PathBuf,
}


fn site(root: &Path) -> Result<Site, Box<dyn std::error::Error>> {
    let state = root.join("state");
    let spool_dir = root.join("spool");
    [&state, &spool_dir].iter().try_for_each(|directory| {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    fs::write(state.join("settings.yaml"), "audit_file: audit-log\n")?;
    let spool = spool_dir.join("spool");
    install_agent_file(&state, &spool)?;
    Ok(Site {
        pki: root.join("pki"),
        state,
        spool,
    })
}


fn refused_by_marker(path: &Path, kind: &str) -> Result<fs::File, DirAclError> {
    let name = path.file_name().map_or_else(String::new, |text| text.to_string_lossy().into_owned());
    if path.with_file_name(format!("refuse-{kind}-{name}")).exists() {
        Err(DirAclError::UntrustedOwner {
            path: path.to_path_buf(),
            sid: "S-1-5-21-1".to_owned(),
        })
    } else {
        open_plain(path)
    }
}


fn trusted_marked(path: &Path) -> Result<fs::File, DirAclError> {
    refused_by_marker(path, "trusted")
}


fn secret_marked(path: &Path) -> Result<fs::File, DirAclError> {
    refused_by_marker(path, "secret")
}


const MARKED: Openers = Openers {
    trusted: trusted_marked,
    secret: secret_marked,
};


fn start_with_agent_text(made: &Site, text: &str) -> Result<StartError, Box<dyn std::error::Error>> {
    fs::write(made.state.join("agent.yaml"), text)?;
    let refused = start_site(&made.state, &made.spool, accept_any_entries)
        .err()
        .ok_or("the start was accepted")?;
    assert!(!made.state.join("audit-log").exists(), "a refused agent file must leave no audit file");
    Ok(refused)
}


fn refused_agent_error(error: StartError) -> Result<AgentFileError, Box<dyn std::error::Error>> {
    match error {
        StartError::AgentFile(inner) => Ok(inner),
        other => Err(format!("another refusal: {other:?}").into()),
    }
}


fn forced_untrusted(path: &Path) -> Result<fs::File, DirAclError> {
    Err(DirAclError::UntrustedOwner {
        path: path.to_path_buf(),
        sid: "S-1-5-21-1".to_owned(),
    })
}


#[test]
fn a_good_agent_file_starts_and_the_start_keeps_what_the_session_needs() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let started = start_site(&made.state, &made.spool, accept_any_entries)?;
    assert_eq!(started.agent.tenant, "lab");
    assert!(held_directories(&started.spool_dirs) >= MIN_HELD_DIRECTORIES);
    assert!(made.state.join("audit-log").is_file());
    Ok(())
}


#[test]
fn a_missing_agent_file_is_refused_and_a_plain_open_is_the_platform_default_off_windows() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::remove_file(agent_file_path(&made.state))?;
    let refused = start_site(&made.state, &made.spool, accept_any_entries).err().ok_or("accepted")?;
    assert!(matches!(refused_agent_error(refused)?, AgentFileError::Refused(_)));
    let openers = platform_openers();
    assert!((openers.trusted)(&made.pki.join("agent.pem")).is_ok());
    assert!((openers.secret)(&made.pki.join("agent.key")).is_ok());
    Ok(())
}


#[test]
fn an_unknown_field_an_unreadable_file_or_a_bad_endpoint_is_refused_by_name() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let good = agent_text(&made.state, &made.spool);
    let with_extra = format!("{good}extra: 1\n");
    assert!(matches!(
        refused_agent_error(start_with_agent_text(&made, &with_extra)?)?,
        AgentFileError::Read(_)
    ));
    assert!(matches!(
        refused_agent_error(start_with_agent_text(&made, "server: [")?)?,
        AgentFileError::Read(_)
    ));
    let bad_server = good.replace("127.0.0.1:8443", "127.0.0.1:0");
    assert!(matches!(
        refused_agent_error(start_with_agent_text(&made, &bad_server)?)?,
        AgentFileError::Endpoints(_)
    ));
    Ok(())
}


#[test]
fn a_spool_file_other_than_the_argument_is_a_named_mismatch() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let spool_text = made.spool.display().to_string();
    let other = agent_text(&made.state, &made.spool).replace(&spool_text, &format!("{spool_text}2"));
    let refused = refused_agent_error(start_with_agent_text(&made, &other)?)?;
    assert!(matches!(refused, AgentFileError::SpoolMismatch));
    assert!(refused.to_string().contains("spool_mismatch"));
    let dotted = agent_text(&made.state, &made.spool).replace("/spool/spool", "/spool/./spool");
    assert!(matches!(
        refused_agent_error(start_with_agent_text(&made, &dotted)?)?,
        AgentFileError::SpoolMismatch
    ));
    Ok(())
}


#[test]
fn every_fixed_path_is_the_const_under_the_state_directory_byte_for_byte() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let state_text = made.state.display().to_string();
    let cases = [
        ("audit_file", "channel-audit.log"),
        ("state_file", "command.state"),
        ("executed_file", "executed.log"),
        ("sequence_file", "spool.sequence"),
    ];
    cases.iter().try_for_each(|(field, name)| -> TestResult {
        let good = format!("{state_text}/{name}");
        let variants = [
            format!("{state_text}/{}", name.to_uppercase()),
            format!("{state_text}/./{name}"),
            format!("{state_text}/{name}."),
            format!("{state_text}/../state/{name}"),
            format!("{}/{name}", root.path().join("spool").display()),
            format!("{state_text}/settings.yaml"),
            format!("{state_text}/agent.log"),
        ];
        variants.iter().try_for_each(|variant| -> TestResult {
            let text = agent_text(&made.state, &made.spool).replace(&good, variant);
            let refused = refused_agent_error(start_with_agent_text(&made, &text)?)?;
            assert!(
                matches!(refused, AgentFileError::PathNotExpected { field: named } if named == *field),
                "{field} {variant}: {refused:?}"
            );
            assert!(refused.to_string().contains("path_not_expected"));
            Ok(())
        })
    })
}


#[test]
fn the_path_check_accepts_exactly_the_consts() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    let file = read_agent_file(&made.state, &made.spool, &MARKED)?;
    check_paths(&file, &made.state, &made.spool)?;
    assert!(check_paths(&file, &made.state, Path::new("elsewhere")).is_err());
    assert!(check_paths(&file, root.path(), &made.spool).is_err());
    Ok(())
}


#[test]
fn each_trusted_file_is_opened_through_the_judged_trusted_open() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    [
        ("agent.pem", "certificate"),
        ("platform-ca.pem", "platform_ca"),
        ("keys.yaml", "keys_file"),
    ]
    .iter()
    .try_for_each(|(name, field)| -> TestResult {
        let marker = made.pki.join(format!("refuse-trusted-{name}"));
        fs::write(&marker, "")?;
        let refused = start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)
            .err()
            .ok_or("accepted")?;
        assert!(matches!(refused_agent_error(refused)?, AgentFileError::Judge { field: named, .. } if named == *field));
        fs::remove_file(marker)?;
        Ok(())
    })?;
    assert!(!made.state.join("audit-log").exists());
    Ok(())
}


#[test]
fn the_private_key_is_opened_through_the_secret_open_and_never_the_trusted_one() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::write(made.pki.join("refuse-trusted-agent.key"), "")?;
    start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)?;
    fs::write(made.pki.join("refuse-secret-agent.key"), "")?;
    let refused = start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)
        .err()
        .ok_or("accepted")?;
    assert!(matches!(refused_agent_error(refused)?, AgentFileError::Judge { field: "key", .. }));
    fs::write(made.pki.join("refuse-secret-agent.pem"), "")?;
    fs::remove_file(made.pki.join("refuse-secret-agent.key"))?;
    start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)?;
    Ok(())
}


#[test]
fn the_agent_file_itself_is_read_from_the_judged_trusted_handle() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    fs::write(made.state.join("refuse-trusted-agent.yaml"), "")?;
    let refused = start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)
        .err()
        .ok_or("accepted")?;
    assert!(matches!(refused_agent_error(refused)?, AgentFileError::Refused(_)));
    fs::remove_file(made.state.join("refuse-trusted-agent.yaml"))?;
    fs::write(made.state.join("refuse-secret-agent.yaml"), "")?;
    start_site_with(&made.state, &made.spool, accept_any_entries, &MARKED)?;
    let none = Openers {
        trusted: forced_untrusted,
        secret: forced_untrusted,
    };
    let file = read_agent_file(&made.state, &made.spool, &MARKED)?;
    assert!(matches!(judge_files(&file, &none), Err(AgentFileError::Judge { field: "keys_file", .. })));
    assert!(read_agent_file(&made.state, &made.spool, &none).is_err());
    Ok(())
}


fn refuse_command_state(paths: &[PathBuf]) -> Result<(), DirAclError> {
    paths
        .iter()
        .find(|path| path.file_name().is_some_and(|name| name == "command.state") && path.exists())
        .map_or(Ok(()), |path| {
            Err(DirAclError::UntrustedOwner {
                path: path.clone(),
                sid: "S-1-5-21-1".to_owned(),
            })
        })
}


#[test]
fn the_channel_directories_and_their_entries_are_judged_once_at_start() -> TestResult {
    let root = tempdir()?;
    let made = site(root.path())?;
    start_site(&made.state, &made.spool, refuse_command_state)?;
    fs::write(made.state.join("command.state"), "")?;
    let refused = start_site(&made.state, &made.spool, refuse_command_state).err().ok_or("accepted")?;
    assert!(matches!(refused, StartError::ChannelDirs(_)));
    assert!(error_line(&refused).contains("command.state"));
    Ok(())
}


#[test]
fn an_absent_verifier_state_is_one_warning_and_a_present_one_is_none() -> TestResult {
    let root = tempdir()?;
    let state_file = root.path().join("command.state");
    assert!(note_absent_state(&state_file));
    fs::write(&state_file, "")?;
    assert!(!note_absent_state(&state_file));
    assert!(!note_absent_state(&state_file.join("beneath-a-file")));
    Ok(())
}
