use crate::deploy::{line_for, text_of, Site};
use crate::deploy_executor::{
    audit_at_each_line, records, run_on, says, scripted, steps, wanted, LIST_ABSENT, LIST_WANTED, NO_PACKAGE, SHOW_WIX, STATE,
};
use crate::types::TestResult;
use agent_windows::deploy_interrupted::settle_interrupted;
use agent_windows::deploy_state::{
    create_deploy_state, deploy_state_text, held_links, parse_deploy_state, read_state_bytes, DeployState, DEPLOY_BAD_FILE, MAX_DEPLOY_STATE_BYTES,
};
use agent_windows::dispatch::AdminKind;
use agent_windows::error::DeployStateError;
use agent_windows::serve::deploy_env;
use agent_windows::types::{LinksFn, OpenFn};
use agent_windows::update_confirm::TRUSTED_OPEN;
use core_audit::log::genesis_log;
use serde_json::{json, Value};
use std::error::Error;
use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use sys_windows::types::{DirAclError, ServiceError};


const LINE: &str = "7 sensitive 1700000000 GitHub.cli 2.107.0 wix 2.106.0\n";


const PLUS_ID: &str = "Notepad++.Notepad++";


const CUT_SEQUENCE: u64 = 7;


const CUT_ISSUED_AT: u64 = 1_700_000_000;


const DIGITS: usize = 20;


const ID_BYTES: usize = 128;


const VERSION_BYTES: usize = 64;


const LONGEST_LINE: usize = 320;


const ONE_TIB: u64 = 1_099_511_627_776;


fn start(made: &Site) {
    settle_interrupted(&made.env.deploy, (&made.env.audit, &made.env.context, &made.env.outcomes));
}


fn planted(text: &[u8]) -> Result<Site, Box<dyn Error>> {
    let (made, _asked) = scripted(Vec::new())?;
    fs::write(made.root.path().join(STATE), text)?;
    Ok(made)
}


/// Every settled outcome as the platform reads it.
fn commands(made: &Site) -> Result<Vec<Value>, Box<dyn Error>> {
    let lines: Vec<Value> = text_of(&made.spool).lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    Ok(lines.iter().filter_map(|line| line.pointer("/agent/command").cloned()).collect())
}


fn cut_line() -> Value {
    json!({
        "kind": "deploy_package", "key_class": "sensitive", "sequence": CUT_SEQUENCE, "issued_at": CUT_ISSUED_AT, "reason": "interrupted"
    })
}


/// The action, outcome, target, request, parameters and justification of the only record.
fn only_record(made: &Site) -> Result<Value, Box<dyn Error>> {
    let all = records(made)?;
    assert_eq!(all.len(), 1);
    let record = all.first().ok_or("no record")?;
    let kept = ["action", "outcome", "target", "request_id", "parameters", "justification"];
    Ok(kept
        .iter()
        .map(|key| ((*key).to_owned(), record.get(*key).cloned().unwrap_or(Value::Null)))
        .collect())
}


fn corrupt_record(target: &str, request: &str) -> Value {
    json!({
        "action": "command.deploy.interrupted", "outcome": "failure", "target": target, "request_id": request,
        "parameters": {"result": "failed", "reason": "state_corrupt"}, "justification": null
    })
}


fn cut_state(previous: Option<&str>) -> DeployState {
    DeployState {
        order: agent_windows::dispatch::AdminOrder {
            sequence: CUT_SEQUENCE,
            issued_at: CUT_ISSUED_AT,
            ..crate::deploy::order(AdminKind::DeployPackage, CUT_SEQUENCE)
        },
        package: "GitHub.cli".to_owned(),
        version: "2.107.0".to_owned(),
        installer_type: "wix",
        previous: previous.map(str::to_owned),
    }
}


#[test]
fn a_run_the_end_of_the_service_cut_is_reported_once_and_nothing_is_run() -> TestResult {
    [(Some("2.106.0"), "2.106.0"), (None, "-")]
        .iter()
        .try_for_each(|(previous, shown)| -> TestResult {
            let (made, asked) = scripted(vec![says(0, SHOW_WIX)])?;
            let root = made.root.path();
            create_deploy_state(root, made.env.deploy.protect, &cut_state(*previous))?;
            start(&made);
            start(&made);
            assert_eq!(commands(&made)?, [cut_line()]);
            let line = line_for(&made, "deploy_package", CUT_SEQUENCE).ok_or("no line")?;
            assert_eq!(line.pointer("/event/outcome"), Some(&json!("failure")));
            assert_eq!(
                only_record(&made)?,
                json!({
                    "action": "command.deploy.interrupted", "outcome": "failure", "target": "sequence 7", "request_id": "command-deploy_package-7",
                    "parameters": {"result": "failed", "reason": "interrupted"},
                    "justification": format!("package=GitHub.cli version=2.107.0 installer=wix previous={shown}")
                })
            );
            assert!(!root.join(STATE).exists() && !root.join(DEPLOY_BAD_FILE).exists());
            assert_eq!(steps(&asked)?, "");
            Ok(())
        })
}


fn plus_state() -> DeployState {
    DeployState {
        package: PLUS_ID.to_owned(),
        ..cut_state(Some("2.106.0"))
    }
}


#[test]
fn a_state_with_a_plus_in_its_id_is_written_and_read_back_equal() -> TestResult {
    let (made, _asked) = scripted(Vec::new())?;
    let root = made.root.path();
    create_deploy_state(root, made.env.deploy.protect, &plus_state())?;
    let held = (made.env.deploy.protect)(root)?;
    let bytes = read_state_bytes(&held, (made.env.deploy.open, made.env.deploy.links))?;
    assert_eq!(parse_deploy_state(std::str::from_utf8(&bytes)?), Some(plus_state()));
    Ok(())
}


#[test]
fn a_cut_run_of_an_id_with_a_plus_is_reported_interrupted() -> TestResult {
    let (made, asked) = scripted(Vec::new())?;
    let root = made.root.path();
    create_deploy_state(root, made.env.deploy.protect, &plus_state())?;
    start(&made);
    assert_eq!(commands(&made)?, [cut_line()]);
    assert_eq!(
        only_record(&made)?,
        json!({
            "action": "command.deploy.interrupted", "outcome": "failure", "target": "sequence 7", "request_id": "command-deploy_package-7",
            "parameters": {"result": "failed", "reason": "interrupted"},
            "justification": "package=Notepad++.Notepad++ version=2.107.0 installer=wix previous=2.106.0"
        })
    );
    assert!(!root.join(STATE).exists() && !root.join(DEPLOY_BAD_FILE).exists());
    assert_eq!(steps(&asked)?, "");
    Ok(())
}


#[test]
fn a_state_file_edited_to_an_id_starting_with_a_plus_is_corrupt() -> TestResult {
    assert_eq!(settles_malformed(b"7 sensitive 1700000000 +x.y 2.107.0 wix 2.106.0\n")?, [cut_line()]);
    Ok(())
}


#[test]
fn a_cut_run_is_in_the_audit_before_its_line() -> TestResult {
    let mut made = planted(LINE.as_bytes())?;
    let seen = audit_at_each_line(&mut made);
    start(&made);
    assert_eq!(commands(&made)?, [cut_line()]);
    let logs = seen.lock().map_err(|_poisoned| "poisoned")?;
    assert_eq!(logs.len(), 1);
    assert!(logs.iter().all(|log| log.contains("\"command.deploy.interrupted\"")), "{logs:?}");
    Ok(())
}


#[test]
fn a_state_file_far_over_its_cap_is_read_no_further_than_the_cap() -> TestResult {
    let made = planted(b"")?;
    fs::OpenOptions::new().write(true).open(made.root.path().join(STATE))?.set_len(ONE_TIB)?;
    let held = (made.env.deploy.protect)(made.root.path())?;
    let read = read_state_bytes(&held, (made.env.deploy.open, made.env.deploy.links));
    assert!(matches!(read, Err(DeployStateError::TooLarge)), "{read:?}");
    Ok(())
}


#[test]
fn the_next_order_starts_from_what_the_machine_shows() -> TestResult {
    let replies = vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b""), says(0, LIST_WANTED)];
    let (made, asked) = scripted(replies)?;
    fs::write(made.root.path().join(STATE), LINE)?;
    start(&made);
    run_on(&made, &wanted());
    let reasons: Vec<Option<Value>> = commands(&made)?.iter().map(|line| line.get("reason").cloned()).collect();
    assert_eq!(reasons, [Some(json!("interrupted")), Some(json!("ok"))]);
    assert_eq!(steps(&asked)?, "show list install list");
    assert!(!made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn a_start_without_a_state_file_says_nothing() -> TestResult {
    let (made, _asked) = scripted(Vec::new())?;
    start(&made);
    assert!(commands(&made)?.is_empty() && records(&made)?.is_empty());
    assert!(!made.root.path().join(DEPLOY_BAD_FILE).exists());
    Ok(())
}


/// What a malformed file of the agent leaves: its lines, one record, and its text under the other name.
fn settles_malformed(text: &[u8]) -> Result<Vec<Value>, Box<dyn Error>> {
    let made = planted(text)?;
    let root = made.root.path();
    fs::write(root.join(DEPLOY_BAD_FILE), "an earlier one")?;
    start(&made);
    let lines = commands(&made)?;
    let expected = if lines.is_empty() {
        corrupt_record("deploy-state", "command-deploy-state")
    } else {
        corrupt_record("sequence 7", "command-deploy_package-7")
    };
    assert_eq!(only_record(&made)?, expected);
    assert!(!root.join(STATE).exists());
    assert_eq!(fs::read(root.join(DEPLOY_BAD_FILE))?, text);
    Ok(lines)
}


#[test]
fn a_malformed_line_is_answered_only_when_its_order_can_still_be_named() -> TestResult {
    let named: Vec<&[u8]> = vec![
        b"7 sensitive 1700000000 GitHub 2.107.0 wix 2.106.0\n",
        b"7 sensitive 1700000000 GitHub.cli latest wix 2.106.0\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 setup 2.106.0\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 wix $(id)\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 wix\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 wix - -\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 wix -",
        b"7 sensitive 1700000000 GitHub.cli  2.107.0 wix -\n",
        b"7 sensitive 1700000000 GitHub.cli 2.107.0 wix -\n\n",
        b"7 sensitive 1700000000 ",
        b"7 sensitive 1700000000 \xff\xfe\n",
    ];
    named.iter().try_for_each(|text| -> TestResult {
        assert_eq!(settles_malformed(text)?, [cut_line()], "{}", String::from_utf8_lossy(text));
        Ok(())
    })?;
    [
        "",
        "7",
        "7 sensitive 1700000000",
        "x sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "07 sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "+7 sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "18446744073709551616 sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "7 routine 1700000000 GitHub.cli 2.107.0 wix -\n",
        "7 Sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "7 sensitive 01700000000 GitHub.cli 2.107.0 wix -\n",
        "7 sensitive soon GitHub.cli 2.107.0 wix -\n",
        "7  sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
        "\u{feff}7 sensitive 1700000000 GitHub.cli 2.107.0 wix -\n",
    ]
    .iter()
    .try_for_each(|text| -> TestResult {
        assert!(settles_malformed(text.as_bytes())?.is_empty(), "{text}");
        Ok(())
    })
}


/// Puts something that is not the agent's own file under the state name.
fn plant_foreign(root: &Path, shape: &str) -> TestResult {
    let state = root.join(STATE);
    let other = root.join("other-file");
    fs::write(&other, LINE)?;
    match shape {
        "dangling" => symlink(root.join("nowhere"), &state)?,
        "hard link" => fs::hard_link(&other, &state)?,
        "directory" => fs::create_dir(&state)?,
        _ => fs::write(&state, format!("{LINE}{}", " ".repeat(usize::try_from(MAX_DEPLOY_STATE_BYTES)?)))?,
    }
    Ok(())
}


#[test]
fn a_file_the_agent_did_not_write_names_no_order_and_is_set_aside() -> TestResult {
    ["dangling", "hard link", "directory", "oversized"]
        .iter()
        .try_for_each(|shape| -> TestResult {
            let (made, _asked) = scripted(Vec::new())?;
            let root = made.root.path();
            plant_foreign(root, shape)?;
            let before = fs::symlink_metadata(root.join(STATE))?.file_type();
            start(&made);
            start(&made);
            assert!(commands(&made)?.is_empty(), "{shape}");
            assert_eq!(only_record(&made)?, corrupt_record("deploy-state", "command-deploy-state"), "{shape}");
            assert!(fs::symlink_metadata(root.join(STATE)).is_err(), "{shape}");
            assert_eq!(fs::symlink_metadata(root.join(DEPLOY_BAD_FILE))?.file_type(), before, "{shape}");
            assert_eq!(text_of(&root.join("other-file")), LINE);
            Ok(())
        })
}


fn refusing_open(path: &Path) -> Result<File, DirAclError> {
    Err(DirAclError::ReparsePoint { path: path.to_path_buf() })
}


fn failing_links(_file: &File) -> std::io::Result<u64> {
    Err(std::io::Error::other("no count"))
}


#[test]
fn a_file_its_judge_refuses_is_never_read_for_an_order() -> TestResult {
    [
        (refusing_open as OpenFn, held_links as LinksFn),
        (crate::isolation_common::open_plain, failing_links),
    ]
    .iter()
    .try_for_each(|(open, links)| -> TestResult {
        let mut made = planted(LINE.as_bytes())?;
        let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
        (env.open, env.links) = (*open, *links);
        start(&made);
        assert!(commands(&made)?.is_empty());
        assert_eq!(only_record(&made)?, corrupt_record("deploy-state", "command-deploy-state"));
        assert_eq!(text_of(&made.root.path().join(DEPLOY_BAD_FILE)), LINE);
        Ok(())
    })
}


#[test]
fn a_file_under_the_cap_is_read_and_one_byte_more_is_not() -> TestResult {
    let cap = usize::try_from(MAX_DEPLOY_STATE_BYTES)?;
    [(cap, 1), (cap + 1, 0)].iter().try_for_each(|(length, lines)| -> TestResult {
        let made = planted(format!("{LINE}{}", " ".repeat(length - LINE.len())).as_bytes())?;
        start(&made);
        assert_eq!(commands(&made)?.len(), *lines);
        Ok(())
    })
}


#[test]
fn the_longest_line_an_order_can_give_is_far_under_the_cap() -> TestResult {
    let long = |count: usize| "1".repeat(count);
    let state = DeployState {
        order: agent_windows::dispatch::AdminOrder {
            sequence: u64::MAX,
            issued_at: u64::MAX,
            ..cut_state(None).order
        },
        package: long(ID_BYTES),
        version: long(VERSION_BYTES),
        installer_type: "nullsoft",
        previous: Some(long(VERSION_BYTES)),
    };
    assert_eq!(u64::MAX.to_string().len(), DIGITS);
    assert_eq!(deploy_state_text(&state).len(), LONGEST_LINE);
    Ok(())
}


#[test]
fn a_state_directory_that_is_refused_keeps_the_file_and_names_no_order() -> TestResult {
    let mut made = planted(LINE.as_bytes())?;
    Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?.protect = |_path| Err(ServiceError::NotElevated);
    start(&made);
    assert!(commands(&made)?.is_empty());
    assert_eq!(only_record(&made)?, corrupt_record("deploy-state", "command-deploy-state"));
    assert_eq!(text_of(&made.root.path().join(STATE)), LINE);
    Ok(())
}


#[test]
fn a_state_directory_that_cannot_be_looked_into_is_not_taken_for_an_absent_file() -> TestResult {
    let (mut made, _asked) = scripted(Vec::new())?;
    let file = made.root.path().join("command.state");
    let env = Arc::get_mut(&mut made.env.deploy).ok_or("the environment is shared")?;
    env.state_dir = file;
    start(&made);
    assert_eq!(only_record(&made)?, corrupt_record("deploy-state", "command-deploy-state"));
    Ok(())
}


#[test]
fn a_name_that_cannot_be_freed_makes_every_later_order_unwritable_and_is_never_overwritten() -> TestResult {
    let (made, asked) = scripted(vec![says(0, SHOW_WIX), says(NO_PACKAGE, LIST_ABSENT), says(0, b"")])?;
    let root = made.root.path();
    fs::create_dir(root.join(DEPLOY_BAD_FILE))?;
    fs::write(root.join(STATE), "garbage")?;
    start(&made);
    run_on(&made, &wanted());
    let reasons: Vec<Option<Value>> = commands(&made)?.iter().map(|line| line.get("reason").cloned()).collect();
    assert_eq!(reasons, [Some(json!("state_unwritable"))]);
    assert_eq!(steps(&asked)?, "show list");
    assert_eq!(text_of(&root.join(STATE)), "garbage");
    Ok(())
}


#[test]
fn a_malformed_file_whose_line_is_lost_waits_for_the_next_start() -> TestResult {
    let text = "7 sensitive 1700000000 GitHub\n";
    let made = planted(text.as_bytes())?;
    let root = made.root.path();
    fs::create_dir(&made.spool)?;
    start(&made);
    assert_eq!(text_of(&root.join(STATE)), text);
    fs::remove_dir(&made.spool)?;
    start(&made);
    assert_eq!(commands(&made)?, [cut_line()]);
    assert_eq!(text_of(&root.join(DEPLOY_BAD_FILE)), text);
    Ok(())
}


#[test]
fn a_record_that_cannot_be_written_does_not_stop_the_line() -> TestResult {
    let mut made = planted(LINE.as_bytes())?;
    made.env.audit = Arc::new(genesis_log(File::open("/dev/null")?));
    start(&made);
    assert_eq!(commands(&made)?, [cut_line()]);
    assert!(!made.root.path().join(STATE).exists());
    Ok(())
}


#[test]
fn production_reads_the_state_file_through_the_judged_open_and_counts_its_names() -> TestResult {
    let env = deploy_env(Path::new("unused"), &Arc::new(AtomicBool::new(false)));
    assert!(std::ptr::fn_addr_eq(env.open, TRUSTED_OPEN));
    assert!(std::ptr::fn_addr_eq(env.links, held_links as LinksFn));
    Ok(())
}
