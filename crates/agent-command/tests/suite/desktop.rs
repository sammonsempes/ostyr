use crate::common::types::TestResult;
use crate::common::{
    command, engine_at, key_entry, public_hex, replace_file, routine_envelope, sensitive_command, sensitive_envelope, setup, signing_key,
    verifier_with, AGENT, NOW, SECOND, SEED_LENGTH, SENSITIVE_ID, SENSITIVE_SEED, TENANT, THIRD,
};
use agent_command::action::{valid_desktop_session_id, validate_action};
use agent_command::cli::{parse_action, write_signed};
use agent_command::codec::signing_message;
use agent_command::error::{ActionError, CliError, CommandError, KeyFileError, SignError};
use agent_command::keys::trusted_key_with;
use agent_command::model::{
    Action, Command, Envelope, KeyClass, RawKey, Verifier, ACTION_NAMES, DESKTOP_SESSION_ID_HEX, EXCLUSIVE_ACTIONS, MAX_DESKTOP_SECONDS,
    MAX_SUBJECT_BYTES, SENSITIVE_ACTION_NAMES,
};
use agent_command::sign::{memory_signer, os_random, sign_command};
use agent_command::verify::{action_is_sensitive, action_name, verify_command};
use data_encoding::HEXLOWER;
use ed25519_dalek::Signer;
use std::path::Path;
use tempfile::tempdir;


const BEFORE: u64 = 0;


const AFTER: u64 = u64::MAX;


const MARKER: &str = "zq9marker";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const ENVELOPE_LIMIT_BYTES: usize = 1_024;


const PINNED_COMMAND_HEX: &str = "0b73656e7369746976652d3101076167656e742d310461636d6580e2cfaa06bce2cfaa0601010101010101010101010101010101010f20303132333435363738396162636465663031323334353637383961626364656605616c69636580e101";


const PINNED_MAXIMUM_ENVELOPE_BYTES: usize = 435;


const FAR: u64 = 1_000;


const TWO_BYTES: usize = 2;


fn desktop(session_id: &str, requester: &str, max_seconds: u32) -> Action {
    Action::OpenDesktop {
        session_id: session_id.to_owned(),
        requester: requester.to_owned(),
        max_seconds,
    }
}


fn valid() -> Action {
    desktop(SESSION, "alice", MAX_DESKTOP_SECONDS)
}


fn scoped_verifier(dir: &Path, actions: Option<&str>) -> Result<Verifier, Box<dyn std::error::Error>> {
    let path = dir.join("keys.yaml");
    let suffix = actions.map_or_else(String::new, |list| format!("    actions: {list}\n"));
    let entry = key_entry(SENSITIVE_ID, "sensitive", SENSITIVE_SEED, BEFORE, AFTER, false);
    replace_file(&path, &format!("keys:\n{entry}{suffix}"))?;
    Ok(verifier_with(engine_at(&path)?, 0))
}


fn hand_built(action: Action) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let bytes = postcard::to_stdvec(&sensitive_command(1, action))?;
    let signature = signing_key(SENSITIVE_SEED).sign(&signing_message(&bytes)).to_bytes().to_vec();
    Ok(postcard::to_stdvec(&Envelope {
        key_id: SENSITIVE_ID.to_owned(),
        command: bytes,
        signature,
    })?)
}


fn refused_at_both(action: &Action, expected: &ActionError, dir: &Path) -> TestResult {
    let signer = memory_signer(signing_key(SENSITIVE_SEED));
    let at_signing = sign_command(&sensitive_command(1, action.clone()), SENSITIVE_ID, &signer);
    let signing_text = at_signing.as_ref().err().map(ToString::to_string).ok_or("signed")?;
    assert!(
        matches!(&at_signing, Err(SignError::Action(found)) if found == expected),
        "{at_signing:?}"
    );
    let verifier = scoped_verifier(dir, Some("[open_desktop]"))?;
    let at_check = verify_command(&verifier, &hand_built(action.clone())?, NOW);
    let check_text = at_check.as_ref().err().map(ToString::to_string).ok_or("accepted")?;
    assert!(
        matches!(&at_check, Err(CommandError::InvalidAction(found)) if found == expected),
        "{at_check:?}"
    );
    assert!(!signing_text.contains(MARKER) && !check_text.contains(MARKER));
    assert_eq!(validate_action(action).as_ref(), Err(expected));
    Ok(())
}


#[test]
fn a_scoped_key_opens_a_desktop_once_and_a_replay_is_refused() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[open_desktop]"))?;
    let sent = sensitive_command(1, valid());
    let envelope = sensitive_envelope(&sent)?;
    assert_eq!(verify_command(&verifier, &envelope, NOW)?, sent);
    assert!(matches!(verify_command(&verifier, &envelope, NOW), Err(CommandError::ReplayedSequence)));
    Ok(())
}


#[test]
fn an_expired_a_misaddressed_and_a_wrong_tenant_desktop_command_is_refused() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[open_desktop]"))?;
    let envelope = sensitive_envelope(&sensitive_command(1, valid()))?;
    let late = verify_command(&verifier, &envelope, NOW + FAR);
    assert!(matches!(late, Err(CommandError::Expired)), "{late:?}");
    let early = verify_command(&verifier, &envelope, NOW - FAR);
    assert!(matches!(early, Err(CommandError::IssuedInFuture)), "{early:?}");
    let floored = Verifier {
        issued_floor: NOW + 1,
        ..scoped_verifier(dir.path(), Some("[open_desktop]"))?
    };
    let before_floor = verify_command(&floored, &envelope, NOW);
    assert!(matches!(before_floor, Err(CommandError::IssuedBeforeStateReset)), "{before_floor:?}");
    let other = |agent: &str, tenant: &str, sequence: u64| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        sensitive_envelope(&Command {
            agent_id: agent.to_owned(),
            tenant: tenant.to_owned(),
            ..sensitive_command(sequence, valid())
        })
    };
    let wrong_agent = verify_command(&verifier, &other("agent-2", TENANT, SECOND)?, NOW);
    assert!(matches!(wrong_agent, Err(CommandError::WrongAgent)), "{wrong_agent:?}");
    let wrong_tenant = verify_command(&verifier, &other(AGENT, "globex", THIRD)?, NOW);
    assert!(matches!(wrong_tenant, Err(CommandError::WrongTenant)), "{wrong_tenant:?}");
    Ok(())
}


#[test]
fn a_routine_key_cannot_open_a_desktop() -> TestResult {
    let setup = setup()?;
    let envelope = routine_envelope(&command(1, valid()))?;
    let refused = verify_command(&setup.verifier, &envelope, NOW);
    assert!(matches!(refused, Err(CommandError::SensitiveActionNeedsSensitiveKey)), "{refused:?}");
    Ok(())
}


#[test]
fn an_unscoped_or_other_scoped_sensitive_key_cannot_open_a_desktop() -> TestResult {
    let dir = tempdir()?;
    let envelope = sensitive_envelope(&sensitive_command(1, valid()))?;
    ["[open_shell]", "[isolate]", "[install_updates, reboot]"]
        .iter()
        .try_for_each(|scope| -> TestResult {
            let verifier = scoped_verifier(dir.path(), Some(scope))?;
            let refused = verify_command(&verifier, &envelope, NOW);
            assert!(matches!(refused, Err(CommandError::ActionOutOfScope("open_desktop"))), "{refused:?}");
            Ok(())
        })?;
    let unscoped = scoped_verifier(dir.path(), None)?;
    let refused = verify_command(&unscoped, &envelope, NOW);
    assert!(matches!(refused, Err(CommandError::ActionOutOfScope("open_desktop"))), "{refused:?}");
    let desktop_key = scoped_verifier(dir.path(), Some("[open_desktop]"))?;
    let other = sensitive_envelope(&sensitive_command(1, Action::Isolate))?;
    assert!(matches!(
        verify_command(&desktop_key, &other, NOW),
        Err(CommandError::ActionOutOfScope("isolate"))
    ));
    Ok(())
}


#[test]
fn an_open_desktop_scope_beside_another_kind_is_refused_at_load() -> TestResult {
    let raw = |list: &[&str]| RawKey {
        id: "k".to_owned(),
        class: KeyClass::Sensitive,
        public_key: public_hex(SENSITIVE_SEED),
        not_before: BEFORE,
        not_after: 1,
        revoked: false,
        actions: Some(Some(list.iter().map(|name| (*name).to_owned()).collect())),
    };
    ["open_shell", "reboot"].iter().try_for_each(|other| -> TestResult {
        assert!(matches!(
            trusted_key_with(&raw(&["open_desktop", other]), EXCLUSIVE_ACTIONS),
            Err(KeyFileError::ActionsExclusive { .. })
        ));
        Ok(())
    })?;
    assert!(trusted_key_with(&raw(&["open_desktop"]), EXCLUSIVE_ACTIONS).is_ok());
    Ok(())
}


#[test]
fn the_session_id_must_be_32_lowercase_hex() -> TestResult {
    let dir = tempdir()?;
    assert!(valid_desktop_session_id(SESSION) && valid_desktop_session_id(&"f".repeat(DESKTOP_SESSION_ID_HEX)));
    let body = "a".repeat(DESKTOP_SESSION_ID_HEX - 1);
    let short = "a".repeat(DESKTOP_SESSION_ID_HEX - 1);
    let long = "a".repeat(DESKTOP_SESSION_ID_HEX + 1);
    let upper = "A".repeat(DESKTOP_SESSION_ID_HEX);
    let dash = format!("-{body}");
    let newline = format!("{body}\n");
    let nul = format!("{body}\0");
    let letter = format!("{body}g");
    let wide = format!("{}\u{e9}", "a".repeat(DESKTOP_SESSION_ID_HEX - TWO_BYTES));
    ["", &short, &long, &upper, &dash, &newline, &nul, &letter, &wide, MARKER]
        .iter()
        .try_for_each(|session| -> TestResult {
            assert!(!valid_desktop_session_id(session), "{session:?}");
            refused_at_both(&desktop(session, "alice", 1), &ActionError::DesktopSessionId, dir.path())
        })
}


#[test]
fn the_requester_grammar_has_sharp_edges() -> TestResult {
    let dir = tempdir()?;
    let long = "a".repeat(MAX_SUBJECT_BYTES + 1);
    let marked = format!("{MARKER}\n");
    [
        "",
        "-x",
        "a b",
        "a\0",
        "a\n",
        "a\u{3164}",
        "caf\u{e9}",
        "a;b",
        long.as_str(),
        marked.as_str(),
    ]
    .iter()
    .try_for_each(|text| -> TestResult { refused_at_both(&desktop(SESSION, text, 1), &ActionError::DesktopRequester, dir.path()) })?;
    let longest = "a".repeat(MAX_SUBJECT_BYTES);
    validate_action(&desktop(SESSION, &longest, 1))?;
    validate_action(&desktop(SESSION, "auth0|12@x.org", 1))?;
    Ok(())
}


#[test]
fn the_duration_limits_are_enforced() -> TestResult {
    let dir = tempdir()?;
    [0, MAX_DESKTOP_SECONDS + 1, u32::MAX]
        .iter()
        .try_for_each(|max| -> TestResult { refused_at_both(&desktop(SESSION, "alice", *max), &ActionError::DesktopMaxSeconds, dir.path()) })?;
    validate_action(&desktop(SESSION, "alice", MAX_DESKTOP_SECONDS))?;
    validate_action(&desktop(SESSION, "alice", 1))?;
    Ok(())
}


#[test]
fn open_desktop_is_sensitive_exclusive_and_named() -> TestResult {
    let action = valid();
    assert!(action_is_sensitive(&action));
    assert_eq!(action_name(&action), "open_desktop");
    assert!(
        ACTION_NAMES.ends_with(&["open_desktop", "av_scan", "deploy_package"])
            && SENSITIVE_ACTION_NAMES.ends_with(&["open_desktop", "av_scan", "deploy_package"])
    );
    assert!(EXCLUSIVE_ACTIONS.contains(&"open_desktop"));
    Ok(())
}


#[test]
fn the_cli_signs_and_verifies_an_open_desktop() -> TestResult {
    let seed = HEXLOWER.encode(&[SENSITIVE_SEED; SEED_LENGTH]);
    let parameter = format!("{SESSION},alice,28800");
    assert_eq!(parse_action("open_desktop", Some(&parameter)).ok(), Some(valid()));
    ["", "a,b", "a,b,1,2", "a,b,1,", "a,b,+60", "a,b,-1", "a,b, 1", "a,b,x", "a,b,99999999999"]
        .iter()
        .for_each(|text| {
            let refused = parse_action("open_desktop", Some(text));
            assert!(matches!(refused, Err(CliError::Parameter(_) | CliError::Number)), "{text:?}: {refused:?}");
        });
    assert!(matches!(parse_action("open_desktop", None), Err(CliError::Parameter(_))));
    assert!(matches!(parse_action("open_desktop", Some("a,b,+60")), Err(CliError::Number)));
    let mut out = Vec::new();
    let signed = [
        seed.as_str(),
        SENSITIVE_ID,
        "sensitive",
        AGENT,
        TENANT,
        "1",
        "open_desktop",
        parameter.as_str(),
    ];
    write_signed(&signed, NOW, os_random, &mut out)?;
    assert!(!out.is_empty());
    let invalid = [
        seed.as_str(),
        SENSITIVE_ID,
        "sensitive",
        AGENT,
        TENANT,
        "1",
        "open_desktop",
        "s-1,alice,1",
    ];
    let refused = write_signed(&invalid, NOW, os_random, &mut Vec::new());
    assert!(matches!(refused, Err(CliError::Sign(SignError::Action(ActionError::DesktopSessionId)))));
    Ok(())
}


#[test]
fn the_encoded_envelope_with_every_field_at_its_maximum_is_small_and_the_command_bytes_are_pinned() -> TestResult {
    let longest = "a".repeat(MAX_SUBJECT_BYTES);
    let envelope = sensitive_envelope(&sensitive_command(u64::MAX, desktop(SESSION, &longest, MAX_DESKTOP_SECONDS)))?;
    assert_eq!(envelope.len(), PINNED_MAXIMUM_ENVELOPE_BYTES);
    assert!(envelope.len() <= ENVELOPE_LIMIT_BYTES, "{}", envelope.len());
    let bytes = postcard::to_stdvec(&sensitive_command(1, valid()))?;
    assert_eq!(HEXLOWER.encode(&bytes), PINNED_COMMAND_HEX);
    Ok(())
}
