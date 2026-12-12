use crate::common::types::TestResult;
use crate::common::{
    command, engine_at, key_entry, policy_action, replace_file, sensitive_command, sensitive_envelope, signing_key, update_action, verifier_with,
    NOW, PLACEHOLDER_SIGNATURE, SEED_LENGTH, SENSITIVE_ID, SENSITIVE_SEED, UPDATE_SHA256, UPDATE_SIZE,
};
use agent_command::action::{valid_policy_text, valid_release_version, validate_action, validate_change_policy, validate_update};
use agent_command::cli::{parse_action, parse_change_policy, parse_update, percent_decode, write_signed};
use agent_command::codec::{decode_exact, signing_message};
use agent_command::error::{ActionError, CliError, CommandError, SignError};
use agent_command::model::{
    Action, Command, Envelope, Verifier, EXCLUSIVE_ACTIONS, MAX_PACKAGE_BYTES, MAX_POLICY_BYTES, MAX_POLICY_VERSION, RELEASE_SIGNATURE_BYTES,
};
use agent_command::sign::{memory_signer, os_random, sign_command};
use agent_command::verify::{action_is_sensitive, verify_command};
use data_encoding::HEXLOWER;
use ed25519_dalek::Signer;
use std::path::Path;
use tempfile::tempdir;


const BEFORE: u64 = 0;


const AFTER: u64 = u64::MAX;


const MARKER: &str = "zq9marker";


const UPDATE_PIN: &str = "0505312e322e3340303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465668020abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab";


const POLICY_PIN: &str = "07011973657474696e67733a0a2020696e74657276616c3a2033300a";


const OLD_UPDATE: [u8; 3] = [5, 1, b'1'];


const OLD_POLICY: [u8; 3] = [7, 1, b'p'];


const PING_TAG_LENGTH: usize = 1;


const PACKAGE_CAP: u64 = 134_217_728;


const POLICY_CAP: usize = 16_384;


const SIZE_PIN: u64 = 4_096;


fn verifier_for(dir: &Path, actions: Option<&str>) -> Result<Verifier, Box<dyn std::error::Error>> {
    let path = dir.join("keys.yaml");
    let entry = key_entry(SENSITIVE_ID, "sensitive", SENSITIVE_SEED, BEFORE, AFTER, false);
    let text = match actions {
        Some(list) => format!("keys:\n{entry}    actions: {list}\n"),
        None => format!("keys:\n{entry}"),
    };
    replace_file(&path, &text)?;
    Ok(verifier_with(engine_at(&path)?, 0))
}


fn update_with(version: &str, sha256: &str, size: u64) -> Action {
    Action::Update {
        version: version.to_owned(),
        sha256: sha256.to_owned(),
        size,
        release_signature: PLACEHOLDER_SIGNATURE,
    }
}


fn policy_with(version: u64, policy: &str) -> Action {
    Action::ChangePolicy {
        version,
        policy: policy.to_owned(),
    }
}


#[test]
fn the_version_grammar_has_sharp_edges() -> TestResult {
    ["0.0.0", "999999999.0.0", "1.2.3", "10.20.30", "0.999999999.999999999"]
        .iter()
        .for_each(|good| assert!(valid_release_version(good), "{good}"));
    [
        "",
        "1.2",
        "01.2.3",
        "1.02.3",
        "1.2.03",
        "1000000000.0.0",
        "-1.2.3",
        ".1.2",
        "1.2.3.4",
        "1..3",
        "1.2.3 ",
        "a.b.c",
        "1.2.-3",
        "+1.2.3",
        "1.2.3.",
        "\u{661}.0.0",
    ]
    .iter()
    .for_each(|bad| {
        assert!(!valid_release_version(bad), "{bad}");
        assert_eq!(validate_update(bad, UPDATE_SHA256, 1), Err(ActionError::UpdateVersion), "{bad}");
    });
    Ok(())
}


#[test]
fn the_update_digest_and_size_grammar_has_sharp_edges() -> TestResult {
    let sixty_three = UPDATE_SHA256.get(1..).ok_or("short")?;
    let sixty_five = format!("{UPDATE_SHA256}0");
    let upper = UPDATE_SHA256.to_uppercase();
    [sixty_three, sixty_five.as_str(), upper.as_str(), ""]
        .iter()
        .for_each(|bad| assert_eq!(validate_update("1.0.0", bad, 1), Err(ActionError::UpdateSha256), "{bad}"));
    assert_eq!(validate_update("1.0.0", UPDATE_SHA256, 0), Err(ActionError::UpdateSize));
    assert_eq!(
        validate_update("1.0.0", UPDATE_SHA256, MAX_PACKAGE_BYTES + 1),
        Err(ActionError::UpdateSize)
    );
    assert_eq!(validate_update("1.0.0", UPDATE_SHA256, u64::MAX), Err(ActionError::UpdateSize));
    assert_eq!(validate_update("1.0.0", UPDATE_SHA256, 1), Ok(()));
    assert_eq!(validate_update("1.0.0", UPDATE_SHA256, MAX_PACKAGE_BYTES), Ok(()));
    assert_eq!(MAX_PACKAGE_BYTES, PACKAGE_CAP);
    assert_eq!(validate_action(&update_action()), Ok(()));
    Ok(())
}


#[test]
fn the_policy_grammar_has_sharp_edges() -> TestResult {
    assert_eq!(validate_change_policy(0, "a: 1"), Err(ActionError::PolicyVersion));
    assert_eq!(validate_change_policy(MAX_POLICY_VERSION + 1, "a: 1"), Err(ActionError::PolicyVersion));
    assert_eq!(validate_change_policy(MAX_POLICY_VERSION, "a: 1"), Ok(()));
    assert_eq!(MAX_POLICY_VERSION, i64::MAX as u64);
    assert_eq!(validate_change_policy(1, ""), Err(ActionError::PolicySize));
    assert_eq!(validate_change_policy(1, &"a".repeat(MAX_POLICY_BYTES)), Ok(()));
    assert_eq!(validate_change_policy(1, &"a".repeat(MAX_POLICY_BYTES + 1)), Err(ActionError::PolicySize));
    assert_eq!(MAX_POLICY_BYTES, POLICY_CAP);
    let bad_tail = format!("{}!", "a".repeat(MAX_POLICY_BYTES - 1));
    assert_eq!(validate_change_policy(1, &bad_tail), Err(ActionError::PolicyCharset));
    let oversized_bad = format!("{}!", "a".repeat(MAX_POLICY_BYTES));
    assert_eq!(validate_change_policy(1, &oversized_bad), Err(ActionError::PolicySize));
    [
        "a\tb",
        "a\rb",
        "a: !tag",
        "a: &x 1",
        "a: *x",
        "a\\b",
        "a: |",
        "a: >",
        "a: 1\n<<: x",
        "---",
        "a: 1\n---\nb: 2",
        "a: 1\n...",
        "a\u{e9}",
        "a\0b",
        "a\u{7f}b",
    ]
    .iter()
    .for_each(|bad| {
        assert!(!valid_policy_text(bad), "{bad:?}");
        assert_eq!(validate_change_policy(1, bad), Err(ActionError::PolicyCharset), "{bad:?}");
    });
    [
        "a: 1\nb:\n  - x\n  - y\n",
        "a--b",
        "a..b",
        "a < b",
        "- item",
        "k: 'v, w'",
        "k: \"v\"",
        "~ }{[]",
    ]
    .iter()
    .for_each(|good| assert!(valid_policy_text(good), "{good:?}"));
    assert_eq!(validate_action(&policy_action()), Ok(()));
    Ok(())
}


#[test]
fn a_refusal_never_echoes_the_value() -> TestResult {
    let policy = format!("{MARKER}: !x");
    let refused = validate_change_policy(1, &policy).err().ok_or("accepted")?;
    let version = validate_update(&format!("{MARKER}.1.1"), UPDATE_SHA256, 1).err().ok_or("accepted")?;
    let digest = validate_update("1.0.0", MARKER, 1).err().ok_or("accepted")?;
    [refused, version, digest].iter().for_each(|error| {
        assert!(!format!("{error}").contains(MARKER) && !format!("{error:?}").contains(MARKER));
    });
    let signing = sign_command(
        &sensitive_command(1, policy_with(1, &policy)),
        SENSITIVE_ID,
        &memory_signer(signing_key(SENSITIVE_SEED)),
    );
    let text = format!("{signing:?}{}", signing.as_ref().err().map_or_else(String::new, ToString::to_string));
    assert!(matches!(signing, Err(SignError::Action(ActionError::PolicyCharset))));
    assert!(!text.contains(MARKER));
    Ok(())
}


#[test]
fn a_good_command_round_trips_through_sign_and_check() -> TestResult {
    let dir = tempdir()?;
    let update = sensitive_command(1, update_action());
    assert_eq!(
        verify_command(&verifier_for(dir.path(), Some("[update]"))?, &sensitive_envelope(&update)?, NOW)?,
        update
    );
    let policy = sensitive_command(1, policy_action());
    assert_eq!(
        verify_command(&verifier_for(dir.path(), Some("[change_policy]"))?, &sensitive_envelope(&policy)?, NOW)?,
        policy
    );
    Ok(())
}


#[test]
fn a_bad_field_is_refused_at_sign_and_at_verify() -> TestResult {
    let dir = tempdir()?;
    let bad = [
        (update_with("1.2", UPDATE_SHA256, 1), ActionError::UpdateVersion),
        (update_with("1.2.3", "ab", 1), ActionError::UpdateSha256),
        (update_with("1.2.3", UPDATE_SHA256, 0), ActionError::UpdateSize),
        (policy_with(0, "a: 1"), ActionError::PolicyVersion),
        (policy_with(1, ""), ActionError::PolicySize),
        (policy_with(1, "a: &x"), ActionError::PolicyCharset),
    ];
    bad.iter().zip(1..).try_for_each(|((action, expected), sequence)| -> TestResult {
        let signed = sign_command(
            &sensitive_command(sequence, action.clone()),
            SENSITIVE_ID,
            &memory_signer(signing_key(SENSITIVE_SEED)),
        );
        assert!(matches!(signed, Err(SignError::Action(ref found)) if found == expected), "{action:?}");
        let command_bytes = postcard::to_stdvec(&sensitive_command(sequence, action.clone()))?;
        let signature = signing_key(SENSITIVE_SEED).sign(&signing_message(&command_bytes)).to_bytes().to_vec();
        let envelope = postcard::to_stdvec(&Envelope {
            key_id: SENSITIVE_ID.to_owned(),
            command: command_bytes,
            signature,
        })?;
        let scope = if matches!(action, Action::Update { .. }) {
            "[update]"
        } else {
            "[change_policy]"
        };
        let refused = verify_command(&verifier_for(dir.path(), Some(scope))?, &envelope, NOW);
        assert!(
            matches!(refused, Err(CommandError::InvalidAction(ref found)) if found == expected),
            "{refused:?}"
        );
        Ok(())
    })
}


fn old_layout_envelope(old_action: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = postcard::to_stdvec(&sensitive_command(1, Action::Ping))?;
    bytes.truncate(bytes.len() - PING_TAG_LENGTH);
    bytes.extend_from_slice(old_action);
    let signature = signing_key(SENSITIVE_SEED).sign(&signing_message(&bytes)).to_bytes().to_vec();
    Ok(postcard::to_stdvec(&Envelope {
        key_id: SENSITIVE_ID.to_owned(),
        command: bytes,
        signature,
    })?)
}


#[test]
fn an_old_layout_envelope_is_refused_at_decode_and_burns_no_sequence() -> TestResult {
    let dir = tempdir()?;
    let verifier = verifier_for(dir.path(), Some("[update]"))?;
    [OLD_UPDATE, OLD_POLICY].iter().try_for_each(|old| -> TestResult {
        let refused = verify_command(&verifier, &old_layout_envelope(old)?, NOW);
        assert!(matches!(refused, Err(CommandError::Malformed(_))), "{refused:?}");
        assert_eq!(verifier.last_sequences.lock().map_err(|_| "lock")?.sensitive, 0);
        Ok(())
    })?;
    assert!(verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, update_action()))?, NOW).is_ok());
    Ok(())
}


#[test]
fn a_63_byte_signature_does_not_decode() -> TestResult {
    let bytes = postcard::to_stdvec(&update_action())?;
    let short = bytes.get(..bytes.len() - 1).ok_or("short")?;
    assert!(decode_exact::<Action>(short).is_err());
    let mut long = bytes.clone();
    long.push(0);
    assert!(decode_exact::<Action>(&long).is_err());
    assert_eq!(decode_exact::<Action>(&bytes)?, update_action());
    Ok(())
}


#[test]
fn an_unscoped_sensitive_key_signs_neither_action() -> TestResult {
    let dir = tempdir()?;
    let verifier = verifier_for(dir.path(), None)?;
    let update = verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, update_action()))?, NOW);
    assert!(matches!(update, Err(CommandError::ActionOutOfScope("update"))), "{update:?}");
    let policy = verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, policy_action()))?, NOW);
    assert!(matches!(policy, Err(CommandError::ActionOutOfScope("change_policy"))), "{policy:?}");
    assert_eq!(verifier.last_sequences.lock().map_err(|_| "lock")?.sensitive, 0);
    Ok(())
}


#[test]
fn a_key_scoped_to_one_action_signs_that_action_only() -> TestResult {
    let dir = tempdir()?;
    let verifier = verifier_for(dir.path(), Some("[update]"))?;
    let refused = verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, policy_action()))?, NOW);
    assert!(matches!(refused, Err(CommandError::ActionOutOfScope("change_policy"))), "{refused:?}");
    let other = verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, Action::Isolate))?, NOW);
    assert!(matches!(other, Err(CommandError::ActionOutOfScope("isolate"))), "{other:?}");
    assert!(verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, update_action()))?, NOW).is_ok());
    let policy_dir = tempdir()?;
    let policy_verifier = verifier_for(policy_dir.path(), Some("[change_policy]"))?;
    assert!(verify_command(&policy_verifier, &sensitive_envelope(&sensitive_command(1, policy_action()))?, NOW).is_ok());
    let beside = verifier_for(policy_dir.path(), Some("[update, ping]"));
    assert!(beside.is_err());
    Ok(())
}


#[test]
fn both_actions_are_sensitive_and_exclusive() -> TestResult {
    assert!(action_is_sensitive(&update_action()) && action_is_sensitive(&policy_action()));
    assert!(EXCLUSIVE_ACTIONS.contains(&"update") && EXCLUSIVE_ACTIONS.contains(&"change_policy"));
    let setup = crate::common::setup()?;
    let routine = verify_command(&setup.verifier, &crate::common::routine_envelope(&command(1, update_action()))?, NOW);
    assert!(matches!(routine, Err(CommandError::SensitiveActionNeedsSensitiveKey)), "{routine:?}");
    Ok(())
}


#[test]
fn the_postcard_layout_is_pinned() -> TestResult {
    assert_eq!(HEXLOWER.encode(&postcard::to_stdvec(&update_action())?), UPDATE_PIN);
    assert_eq!(HEXLOWER.encode(&postcard::to_stdvec(&policy_action())?), POLICY_PIN);
    assert_eq!(decode_exact::<Action>(&HEXLOWER.decode(UPDATE_PIN.as_bytes())?)?, update_action());
    assert_eq!(decode_exact::<Action>(&HEXLOWER.decode(POLICY_PIN.as_bytes())?)?, policy_action());
    assert_eq!(PLACEHOLDER_SIGNATURE.len(), RELEASE_SIGNATURE_BYTES);
    assert_eq!(UPDATE_SIZE, SIZE_PIN);
    Ok(())
}


fn signature_hex() -> String {
    HEXLOWER.encode(&PLACEHOLDER_SIGNATURE)
}


#[test]
fn the_update_cli_form_parses() -> TestResult {
    let text = format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE},{}", signature_hex());
    assert_eq!(parse_update(&text)?, update_action());
    assert_eq!(parse_action("update", Some(&text))?, update_action());
    assert!(matches!(parse_action("update", None), Err(CliError::Parameter(_))));
    assert!(matches!(
        parse_update(&format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE}")),
        Err(CliError::Parameter(_))
    ));
    assert!(matches!(
        parse_update(&format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE},{},x", signature_hex())),
        Err(CliError::Parameter(_))
    ));
    assert!(matches!(
        parse_update(&format!("1.2.3,{UPDATE_SHA256},x,{}", signature_hex())),
        Err(CliError::Number)
    ));
    let short = HEXLOWER.encode(PLACEHOLDER_SIGNATURE.get(..RELEASE_SIGNATURE_BYTES - 1).ok_or("short")?);
    assert!(matches!(
        parse_update(&format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE},{short}")),
        Err(CliError::Parameter(_))
    ));
    assert!(matches!(
        parse_update(&format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE},zz")),
        Err(CliError::Hex(_))
    ));
    Ok(())
}


#[test]
fn the_policy_cli_form_percent_decodes() -> TestResult {
    assert_eq!(
        parse_change_policy("1,a%0Ab%2cc%25,d")?,
        Action::ChangePolicy {
            version: 1,
            policy: "a\nb,c%,d".to_owned()
        }
    );
    assert_eq!(parse_action("change_policy", Some("1,settings:%0A  interval: 30%0A"))?, policy_action());
    assert!(matches!(parse_change_policy("1"), Err(CliError::Parameter(_))));
    assert!(matches!(parse_action("change_policy", None), Err(CliError::Parameter(_))));
    assert!(matches!(parse_change_policy("x,p"), Err(CliError::Number)));
    assert!(matches!(parse_change_policy("1,%4"), Err(CliError::Percent)));
    assert!(matches!(parse_change_policy("1,%"), Err(CliError::Percent)));
    assert!(matches!(parse_change_policy("1,%zz"), Err(CliError::Hex(_))));
    assert!(matches!(parse_change_policy("1,%+1"), Err(CliError::Hex(_))));
    assert!(matches!(parse_change_policy("1,%a\u{e9}"), Err(CliError::Percent)));
    assert!(matches!(percent_decode("%ff"), Err(CliError::Percent)));
    assert_eq!(percent_decode("")?, "");
    Ok(())
}


#[test]
fn the_cli_signs_both_actions_for_a_scoped_key() -> TestResult {
    let dir = tempdir()?;
    let seed = HEXLOWER.encode(&[SENSITIVE_SEED; SEED_LENGTH]);
    let update = format!("1.2.3,{UPDATE_SHA256},{UPDATE_SIZE},{}", signature_hex());
    let signed = |scope: &str, name: &str, parameter: &str| -> Result<Command, Box<dyn std::error::Error>> {
        let verifier = verifier_for(dir.path(), Some(scope))?;
        let mut out = Vec::new();
        write_signed(
            &[
                &seed,
                SENSITIVE_ID,
                "sensitive",
                crate::common::AGENT,
                crate::common::TENANT,
                "1",
                name,
                parameter,
            ],
            NOW,
            os_random,
            &mut out,
        )?;
        let bytes = HEXLOWER.decode(String::from_utf8(out)?.trim().as_bytes())?;
        Ok(verify_command(&verifier, &bytes, NOW)?)
    };
    assert_eq!(signed("[update]", "update", &update)?.action, update_action());
    assert_eq!(
        signed("[change_policy]", "change_policy", "1,settings:%0A  interval: 30%0A")?.action,
        policy_action()
    );
    let refused = signed("[update]", "update", &update.replacen("1.2.3", "1.2", 1));
    assert!(refused.is_err());
    Ok(())
}
