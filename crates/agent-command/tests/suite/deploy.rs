use crate::common::types::TestResult;
use crate::common::{
    command, engine_at, key_entry, replace_file, routine_envelope, sensitive_command, sensitive_envelope, setup, sign_with, signing_key,
    verifier_with, AGENT, NOW, ROUTINE_SEED, SEED_LENGTH, SENSITIVE_ID, SENSITIVE_SEED, TENANT,
};
use crate::scope::all_actions;
use agent_command::action::{is_hidden_character, validate_action};
use agent_command::cli::{parse_action, verify_session, write_signed};
use agent_command::codec::{decode_exact, signing_message};
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_MAX_RUN_SECONDS, DEPLOY_SUCCESS_WORDS, MAX_SETTLE_SECONDS};
use agent_command::error::{ActionError, CliError, CommandError, SignError};
use agent_command::lookalike::SEPARATOR_LOOKALIKES;
use agent_command::model::{Action, Command, Envelope, PackageManager, Verifier, EXCLUSIVE_ACTIONS};
use agent_command::release::release_message;
use agent_command::sign::{memory_signer, os_random, sign_command};
use agent_command::verify::{action_is_sensitive, action_name, verify_command};
use data_encoding::HEXLOWER;
use ed25519_dalek::Signer;
use std::collections::BTreeSet;
use std::path::Path;
use tempfile::tempdir;


const BEFORE: u64 = 0;


const AFTER: u64 = u64::MAX;


const MARKER: &str = "zq9marker";


const APT_PIN: &str = "1100056e67696e780f313a322e332d317e62706f31322b31010d6e67696e782e73657276696365ac02";


const WINGET_PIN: &str = "11010f4d6f7a696c6c612e46697265666f78073132382e302e330000";


const UNKNOWN_MANAGER: [u8; 7] = [17, 2, 1, b'a', 1, b'1', 0];


const VARIANTS: usize = 18;


const NAME_BYTES: usize = 14;


const NAME_LIMIT: usize = 64;


const PLACES: usize = 3;


const WINGET_ID_LIMIT: usize = 128;


const SETTLE_LIMIT: u32 = 300;


const RUN_LIMIT: u64 = 4_500;


const LONGEST_LIFETIME: u64 = 600;


const FAR: u64 = 1_000;


const HUGE_BYTES: usize = 10_000_000;


const ASCII_END: u8 = 0x80;


const FULLWIDTH: &str =
    "\u{FF0D}\u{FF1D}\u{FF0C}\u{FF0B}\u{207A}\u{FF1A}\u{FF5E}\u{FF20}\u{FF3F}\u{FF11}\u{FF41}\u{2010}\u{2011}\u{2212}\u{212A}\u{E9}";


const OVERLONG_DOT: [u8; 2] = [0xC0, 0xAE];


const FAILURE_WORDS: [&str; 36] = [
    "unsupported",
    "busy",
    "reason_invalid",
    "apply_failed",
    "wrong_manager",
    "protected_package",
    "state_unwritable",
    "state_pending",
    "lock_busy",
    "previous_unreadable",
    "unknown_package",
    "unknown_version",
    "name_unverified",
    "install_failed",
    "install_unrecognised",
    "install_deadline",
    "install_killed",
    "would_remove",
    "would_downgrade",
    "held_package",
    "dpkg_interrupted",
    "health_version",
    "health_service",
    "show_unreadable",
    "no_applicable_installer",
    "download_failed",
    "newer_installed",
    "service_name_refused",
    "rolled_back",
    "rollback_failed",
    "rollback_unavailable",
    "rollback_unsupported",
    "interrupted",
    "protected_package_lost",
    "repair_after_restart",
    "installer_aborted",
];


fn deploy(manager: PackageManager, package: &str, version: &str, service: Option<&str>, settle_seconds: u32) -> Action {
    Action::DeployPackage {
        manager,
        package: package.to_owned(),
        version: version.to_owned(),
        service: service.map(str::to_owned),
        settle_seconds,
    }
}


fn apt() -> Action {
    deploy(PackageManager::Apt, "nginx", "1:2.3-1~bpo12+1", Some("nginx.service"), SETTLE_LIMIT)
}


fn winget() -> Action {
    deploy(PackageManager::Winget, "Mozilla.Firefox", "128.0.3", None, 0)
}


fn apt_package(text: &str) -> Action {
    deploy(PackageManager::Apt, text, "1.0", None, 0)
}


fn apt_version(text: &str) -> Action {
    deploy(PackageManager::Apt, "nginx", text, None, 0)
}


fn winget_package(text: &str) -> Action {
    deploy(PackageManager::Winget, text, "1.0", None, 0)
}


fn winget_version(text: &str) -> Action {
    deploy(PackageManager::Winget, "Mozilla.Firefox", text, None, 0)
}


fn apt_service(text: &str) -> Action {
    deploy(PackageManager::Apt, "nginx", "1.0", Some(text), 0)
}


fn winget_service(text: &str) -> Action {
    deploy(PackageManager::Winget, "Mozilla.Firefox", "1.0", Some(text), 0)
}


struct Field {
    build: fn(&str) -> Action,
    refusal: ActionError,
    sample: &'static str,
    inside: &'static str,
    first: &'static str,
    last: &'static str,
}


const LOWER_DIGITS: &str = "abcdefghijklmnopqrstuvwxyz0123456789";


const DIGITS: &str = "0123456789";


const ALPHANUMERIC: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";


fn fields() -> Vec<Field> {
    vec![
        Field {
            build: apt_package,
            refusal: ActionError::DeployPackageName,
            sample: "ab",
            inside: "+.-",
            first: LOWER_DIGITS,
            last: "+.",
        },
        Field {
            build: apt_version,
            refusal: ActionError::DeployVersion,
            sample: "12",
            inside: ".+~:-",
            first: DIGITS,
            last: ".~:",
        },
        Field {
            build: winget_package,
            refusal: ActionError::DeployPackageName,
            sample: "ab.cd",
            inside: "_+-.",
            first: ALPHANUMERIC,
            last: "_+-",
        },
        Field {
            build: winget_version,
            refusal: ActionError::DeployVersion,
            sample: "12",
            inside: "._+-",
            first: ALPHANUMERIC,
            last: "._+-",
        },
        Field {
            build: apt_service,
            refusal: ActionError::DeployService,
            sample: "ab",
            inside: "_.@-",
            first: ALPHANUMERIC,
            last: "_.@-",
        },
        Field {
            build: winget_service,
            refusal: ActionError::DeployService,
            sample: "ab",
            inside: "_.@-",
            first: ALPHANUMERIC,
            last: "_.@-",
        },
    ]
}


fn letters_of(field: &Field) -> &'static str {
    if field.sample == "ab" && field.refusal == ActionError::DeployPackageName {
        LOWER_DIGITS
    } else {
        ALPHANUMERIC
    }
}


fn placed(sample: &str, character: char) -> Result<[String; PLACES], Box<dyn std::error::Error>> {
    let head = sample.get(..1).ok_or("short sample")?;
    let tail = sample.get(1..).ok_or("short sample")?;
    Ok([
        format!("{character}{sample}"),
        format!("{head}{character}{tail}"),
        format!("{sample}{character}"),
    ])
}


fn scoped_verifier(dir: &Path, actions: Option<&str>) -> Result<Verifier, Box<dyn std::error::Error>> {
    let path = dir.join("keys.yaml");
    let suffix = actions.map_or_else(String::new, |list| format!("    actions: {list}\n"));
    let entry = key_entry(SENSITIVE_ID, "sensitive", SENSITIVE_SEED, BEFORE, AFTER, false);
    replace_file(&path, &format!("keys:\n{entry}{suffix}"))?;
    Ok(verifier_with(engine_at(&path)?, 0))
}


fn sealed(command_bytes: Vec<u8>) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let signature = signing_key(SENSITIVE_SEED).sign(&signing_message(&command_bytes)).to_bytes().to_vec();
    Ok(postcard::to_stdvec(&Envelope {
        key_id: SENSITIVE_ID.to_owned(),
        command: command_bytes,
        signature,
    })?)
}


fn hand_built(action: &Action) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed(postcard::to_stdvec(&sensitive_command(1, action.clone()))?)
}


fn refused_at_both(action: &Action, expected: &ActionError, verifier: &Verifier) -> TestResult {
    let signer = memory_signer(signing_key(SENSITIVE_SEED));
    let at_signing = sign_command(&sensitive_command(1, action.clone()), SENSITIVE_ID, &signer);
    let signing_text = at_signing.as_ref().err().map(ToString::to_string).ok_or("signed")?;
    assert!(
        matches!(&at_signing, Err(SignError::Action(found)) if found == expected),
        "{signing_text}, not {expected}"
    );
    let at_check = verify_command(verifier, &hand_built(action)?, NOW);
    let check_text = at_check.as_ref().err().map(ToString::to_string).ok_or("accepted")?;
    assert!(
        matches!(&at_check, Err(CommandError::InvalidAction(found)) if found == expected),
        "{check_text}, not {expected}"
    );
    assert!(!signing_text.contains(MARKER) && !check_text.contains(MARKER));
    Ok(())
}


fn all_refused(build: fn(&str) -> Action, texts: &[&str], expected: &ActionError) -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    texts
        .iter()
        .try_for_each(|text| refused_at_both(&build(text), expected, &verifier).map_err(|error| format!("{text:?}: {error}").into()))
}


fn all_accepted(actions: &[Action]) -> TestResult {
    let dir = tempdir()?;
    actions.iter().try_for_each(|action| -> TestResult {
        let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
        let sent = sensitive_command(1, action.clone());
        assert_eq!(verify_command(&verifier, &sensitive_envelope(&sent)?, NOW)?, sent);
        Ok(())
    })
}


#[test]
fn every_ascii_character_is_judged_by_its_place_in_each_field() -> TestResult {
    fields().iter().try_for_each(|field| -> TestResult {
        (0..ASCII_END).map(char::from).try_for_each(|character| -> TestResult {
            let letter = letters_of(field).contains(character);
            let expected = [
                field.first.contains(character),
                letter || field.inside.contains(character),
                letter || field.last.contains(character),
            ];
            placed(field.sample, character)?.iter().zip(expected).for_each(|(text, admitted)| {
                let verdict = validate_action(&(field.build)(text));
                assert_eq!(verdict.as_ref().err(), (!admitted).then_some(&field.refusal), "{text:?}");
            });
            Ok(())
        })
    })
}


#[test]
fn every_lookalike_and_hidden_character_is_refused_in_every_field() -> TestResult {
    let hidden = ('\u{80}'..='\u{1FFFF}')
        .chain('\u{E0000}'..='\u{E0FFF}')
        .filter(|character| is_hidden_character(*character));
    let characters: Vec<char> = SEPARATOR_LOOKALIKES
        .iter()
        .copied()
        .chain(hidden)
        .chain(FULLWIDTH.chars())
        .filter(|character| !character.is_ascii())
        .collect();
    assert!(characters.len() > SEPARATOR_LOOKALIKES.len() + FULLWIDTH.chars().count());
    fields().iter().try_for_each(|field| {
        characters.iter().try_for_each(|character| -> TestResult {
            placed(field.sample, *character)?.iter().for_each(|text| {
                assert_eq!(validate_action(&(field.build)(text)).as_ref(), Err(&field.refusal), "{text:?}");
            });
            Ok(())
        })
    })
}


#[test]
fn injections_are_refused_at_signing_and_at_check_in_every_field() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    let marked = format!("{MARKER} x");
    let texts = [
        "",
        "-o",
        "--",
        "-",
        "a b",
        "1.0 evil",
        "1.0,evil",
        "1.0=2",
        "a=b",
        "a;b",
        "1;b",
        "a$(x)",
        "a`x`",
        "../x",
        "1/../x",
        ".hidden",
        "a.b\0",
        "1\0",
        "a.b\r",
        "1\n",
        "a.b\u{FF0E}c",
        "1\u{2215}2",
        "a.{b}",
        "a.b\\c",
        "a/b",
        marked.as_str(),
    ];
    fields().iter().try_for_each(|field| {
        texts
            .iter()
            .try_for_each(|text| refused_at_both(&(field.build)(text), &field.refusal, &verifier))
    })?;
    assert_eq!(verify_command(&verifier, &hand_built(&apt())?, NOW)?.sequence, 1);
    Ok(())
}


#[test]
fn the_first_invalid_field_in_order_is_the_one_named() -> TestResult {
    let bad =
        |package: &str, version: &str, service: &str| validate_action(&deploy(PackageManager::Winget, package, version, Some(service), u32::MAX));
    assert_eq!(bad("-", "-", "-"), Err(ActionError::DeployPackageName));
    assert_eq!(bad("a.b", "-", "-"), Err(ActionError::DeployVersion));
    assert_eq!(bad("a.b", "1", "-"), Err(ActionError::DeployService));
    assert_eq!(bad("a.b", "1", "s"), Err(ActionError::DeploySettleSeconds));
    Ok(())
}


#[test]
fn a_huge_field_is_refused_and_never_echoed() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    let huge = "1".repeat(HUGE_BYTES);
    fields().iter().for_each(|field| {
        assert!(
            validate_action(&(field.build)(&huge)).as_ref() == Err(&field.refusal),
            "{}",
            field.refusal
        )
    });
    refused_at_both(&apt_version(&huge), &ActionError::DeployVersion, &verifier)
}


#[test]
fn the_apt_grammars_have_sharp_edges() -> TestResult {
    let longest = "a".repeat(NAME_LIMIT);
    let too_long = "a".repeat(NAME_LIMIT + 1);
    all_refused(
        apt_package,
        &[
            "a",
            "foo-",
            "Foo",
            "fOo",
            "+ab",
            ".ab",
            "a_b",
            "a:b",
            "a~b",
            "a^",
            "a*",
            too_long.as_str(),
        ],
        &ActionError::DeployPackageName,
    )?;
    let longest_version = "1".repeat(NAME_LIMIT);
    let too_long_version = "1".repeat(NAME_LIMIT + 1);
    all_refused(
        apt_version,
        &[
            "1.0-",
            "1.0+",
            "1-",
            "a1",
            ":1",
            "~1",
            "1_0",
            "latest",
            "LATEST",
            "Latest",
            "unknown",
            too_long_version.as_str(),
        ],
        &ActionError::DeployVersion,
    )?;
    all_accepted(&[
        apt(),
        apt_package("g++"),
        apt_package("0ad"),
        apt_package("libstdc++6"),
        apt_package("ab"),
        apt_package("python3.11"),
        apt_package("apt-utils"),
        apt_package(&longest),
        apt_version("1"),
        apt_version("1:2.3-1~bpo12+1"),
        apt_version("2.0~rc1"),
        apt_version("0.latest"),
        apt_version(&longest_version),
    ])
}


#[test]
fn the_winget_grammars_have_sharp_edges() -> TestResult {
    let longest = format!("a.{}", "b".repeat(WINGET_ID_LIMIT - "a.".len()));
    let too_long = format!("{longest}b");
    let longest_plus = format!("a.b{}", "+".repeat(WINGET_ID_LIMIT - "a.b".len()));
    let too_long_plus = format!("{longest_plus}+");
    all_refused(
        winget_package,
        &[
            "nginx",
            "a.b.c.d.e",
            "a..b",
            ".a.b",
            "a.b.",
            "a.-b",
            "a._b",
            "-a.b",
            "_a.b",
            "+",
            "+x.y",
            "a.+b",
            "a.b.c.d+.e",
            "a.+",
            "a.++",
            "+.a",
            "a.-",
            "a.b+\n",
            "a.b+\0",
            "a.b+\"",
            "a.b+ --override x",
            "a.b&c",
            "a.b:c",
            "Mozilla/Firefox",
            "Mozilla.Fire/fox",
            "{a}.b",
            "a.b\\c",
            too_long.as_str(),
            too_long_plus.as_str(),
        ],
        &ActionError::DeployPackageName,
    )?;
    let longest_version = "a".repeat(NAME_LIMIT);
    let too_long_version = "a".repeat(NAME_LIMIT + 1);
    all_refused(
        winget_version,
        &[
            "latest",
            "LATEST",
            "Latest",
            "unknown",
            "UNKNOWN",
            "Unknown",
            "_1",
            "+1",
            ".1",
            "1:2",
            "1~2",
            "> 1.0",
            too_long_version.as_str(),
        ],
        &ActionError::DeployVersion,
    )?;
    all_accepted(&[
        winget(),
        winget_package("7zip.7zip"),
        winget_package("a.b.c.d"),
        winget_package("a.b+"),
        winget_package("a+.b"),
        winget_package("Microsoft.VisualStudio_Code-x"),
        winget_package(&longest),
        winget_package(&longest_plus),
        winget_version("1"),
        winget_version("v1.0_beta+2-3"),
        winget_version("latest1"),
        winget_version("unknown-1"),
        winget_version(&longest_version),
    ])
}


#[test]
fn the_winget_ids_with_a_plus_are_accepted() -> TestResult {
    all_accepted(&[
        winget_package("Notepad++.Notepad++"),
        winget_package("Microsoft.VCRedist.2015+.x64"),
        winget_package("ECSoftware.Help+Manual.10"),
    ])
}


#[test]
fn a_name_of_one_manager_is_refused_for_the_other() -> TestResult {
    all_refused(apt_package, &["Mozilla.Firefox", "7zip.7Zip"], &ActionError::DeployPackageName)?;
    all_refused(winget_package, &["nginx", "g++"], &ActionError::DeployPackageName)
}


#[test]
fn the_service_and_the_settle_time_are_bounded() -> TestResult {
    let longest = "a".repeat(NAME_LIMIT);
    let too_long = "a".repeat(NAME_LIMIT + 1);
    [apt_service as fn(&str) -> Action, winget_service].iter().try_for_each(|build| {
        all_refused(
            *build,
            &["", "@a", "_a", ".a", "a\\x2d", "Print Spooler", "a:b", "a+b", too_long.as_str()],
            &ActionError::DeployService,
        )?;
        all_accepted(&[build("getty@tty1.service"), build("Spooler"), build("a"), build("a_b-c"), build(&longest)])
    })?;
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    [SETTLE_LIMIT + 1, u32::MAX].iter().try_for_each(|settle| -> TestResult {
        let on_apt = deploy(PackageManager::Apt, "nginx", "1.0", None, *settle);
        let on_winget = deploy(PackageManager::Winget, "Mozilla.Firefox", "1.0", None, *settle);
        refused_at_both(&on_apt, &ActionError::DeploySettleSeconds, &verifier)?;
        refused_at_both(&on_winget, &ActionError::DeploySettleSeconds, &verifier)
    })?;
    all_accepted(&[
        deploy(PackageManager::Apt, "nginx", "1.0", None, 0),
        deploy(PackageManager::Winget, "Mozilla.Firefox", "1.0", None, SETTLE_LIMIT),
    ])
}


#[test]
fn only_a_key_scoped_to_deploy_alone_signs_and_a_refusal_burns_no_sequence() -> TestResult {
    let routine_setup = setup()?;
    let by_routine = verify_command(&routine_setup.verifier, &routine_envelope(&command(1, apt()))?, NOW);
    assert!(
        matches!(by_routine, Err(CommandError::SensitiveActionNeedsSensitiveKey)),
        "{by_routine:?}"
    );
    let dir = tempdir()?;
    let sent = sensitive_command(1, apt());
    let envelope = sensitive_envelope(&sent)?;
    [
        None,
        Some("[update]"),
        Some("[open_shell]"),
        Some("[open_desktop]"),
        Some("[change_policy]"),
        Some("[install_updates, reboot]"),
    ]
    .iter()
    .try_for_each(|scope| -> TestResult {
        let verifier = scoped_verifier(dir.path(), *scope)?;
        let refused = verify_command(&verifier, &envelope, NOW);
        assert!(
            matches!(refused, Err(CommandError::ActionOutOfScope("deploy_package"))),
            "{scope:?} {refused:?}"
        );
        assert_eq!(verifier.last_sequences.lock().map_err(|_| "lock")?.sensitive, 0);
        Ok(())
    })?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    let other = verify_command(&verifier, &sensitive_envelope(&sensitive_command(1, Action::Isolate))?, NOW);
    assert!(matches!(other, Err(CommandError::ActionOutOfScope("isolate"))), "{other:?}");
    assert_eq!(verify_command(&verifier, &envelope, NOW)?, sent);
    let replayed = verify_command(&verifier, &envelope, NOW);
    assert!(matches!(replayed, Err(CommandError::ReplayedSequence)), "{replayed:?}");
    Ok(())
}


#[test]
fn a_keys_file_listing_deploy_beside_another_kind_is_refused_at_load() -> TestResult {
    let dir = tempdir()?;
    ["[deploy_package, reboot]", "[update, deploy_package]", "[deploy_package, deploy_package]"]
        .iter()
        .for_each(|scope| assert!(scoped_verifier(dir.path(), Some(scope)).is_err(), "{scope}"));
    let path = dir.path().join("routine.yaml");
    let entry = key_entry("r", "routine", ROUTINE_SEED, BEFORE, AFTER, false);
    replace_file(&path, &format!("keys:\n{entry}    actions: [deploy_package]\n"))?;
    assert!(engine_at(&path).is_err());
    Ok(())
}


#[test]
fn another_signer_target_or_lifetime_is_refused() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    let sent = sensitive_command(1, apt());
    let refusal = |bytes: Vec<u8>, now: u64| verify_command(&verifier, &bytes, now).err().ok_or("accepted");
    let foreign = refusal(sign_with(&sent, SENSITIVE_ID, ROUTINE_SEED)?, NOW)?;
    assert!(matches!(foreign, CommandError::BadSignature), "{foreign:?}");
    let release = signing_key(SENSITIVE_SEED).sign(&release_message("linux", "1.0.0", &"0".repeat(NAME_LIMIT), 1));
    let as_release = refusal(
        postcard::to_stdvec(&Envelope {
            key_id: SENSITIVE_ID.to_owned(),
            command: postcard::to_stdvec(&sent)?,
            signature: release.to_bytes().to_vec(),
        })?,
        NOW,
    )?;
    assert!(matches!(as_release, CommandError::BadSignature), "{as_release:?}");
    let for_agent = refusal(
        sensitive_envelope(&Command {
            agent_id: "agent-2".to_owned(),
            ..sent.clone()
        })?,
        NOW,
    )?;
    assert!(matches!(for_agent, CommandError::WrongAgent), "{for_agent:?}");
    let for_tenant = refusal(
        sensitive_envelope(&Command {
            tenant: "globex".to_owned(),
            ..sent.clone()
        })?,
        NOW,
    )?;
    assert!(matches!(for_tenant, CommandError::WrongTenant), "{for_tenant:?}");
    let lasting = |seconds: u64| {
        sensitive_envelope(&Command {
            expires_at: NOW + seconds,
            ..sent.clone()
        })
    };
    let too_long = refusal(lasting(LONGEST_LIFETIME + 1)?, NOW)?;
    assert!(matches!(too_long, CommandError::LifetimeTooLong), "{too_long:?}");
    let late = refusal(sensitive_envelope(&sent)?, NOW + FAR)?;
    assert!(matches!(late, CommandError::Expired), "{late:?}");
    assert!(verify_command(&verifier, &lasting(LONGEST_LIFETIME)?, NOW).is_ok());
    Ok(())
}


#[test]
fn an_overlong_utf8_separator_is_refused_at_decode() -> TestResult {
    let dir = tempdir()?;
    let verifier = scoped_verifier(dir.path(), Some("[deploy_package]"))?;
    let text = "abZZcd";
    let clean = postcard::to_stdvec(&sensitive_command(1, winget_package(text)))?;
    let start = clean.windows(text.len()).position(|window| window == text.as_bytes()).ok_or("no field")? + "ab".len();
    let overlong: Vec<u8> = clean
        .iter()
        .take(start)
        .chain(OVERLONG_DOT.iter())
        .chain(clean.iter().skip(start + OVERLONG_DOT.len()))
        .copied()
        .collect();
    assert_eq!(overlong.len(), clean.len());
    let refused = verify_command(&verifier, &sealed(overlong)?, NOW);
    assert!(matches!(refused, Err(CommandError::Malformed(_))), "{refused:?}");
    Ok(())
}


#[test]
fn every_discriminant_is_pinned_and_the_deploy_bytes_never_change() -> TestResult {
    let actions = all_actions();
    assert_eq!(actions.len(), VARIANTS);
    actions.iter().enumerate().try_for_each(|(index, action)| -> TestResult {
        assert_eq!(postcard::to_stdvec(action)?.first().copied().map(usize::from), Some(index), "{action:?}");
        Ok(())
    })?;
    let expected_names = [
        "ping",
        "collect_status",
        "isolate",
        "kill",
        "run_script",
        "update",
        "uninstall",
        "change_policy",
        "install_updates",
        "reboot",
        "open_shell",
        "stop",
        "quarantine",
        "restore_quarantine",
        "scan",
        "open_desktop",
        "av_scan",
        "deploy_package",
    ];
    assert_eq!(actions.iter().map(action_name).collect::<Vec<_>>(), expected_names);
    [(apt(), APT_PIN), (winget(), WINGET_PIN)]
        .iter()
        .try_for_each(|(action, pin)| -> TestResult {
            assert_eq!(HEXLOWER.encode(&postcard::to_stdvec(action)?), *pin);
            assert_eq!(decode_exact::<Action>(&HEXLOWER.decode(pin.as_bytes())?)?, *action);
            Ok(())
        })?;
    assert!(decode_exact::<Action>(&UNKNOWN_MANAGER).is_err());
    Ok(())
}


#[test]
fn deploy_package_is_sensitive_exclusive_and_named() -> TestResult {
    [apt(), winget()].iter().for_each(|action| {
        assert!(action_is_sensitive(action));
        assert_eq!(action_name(action), "deploy_package");
        assert_eq!(action_name(action).len(), NAME_BYTES);
    });
    assert!(EXCLUSIVE_ACTIONS.contains(&"deploy_package"));
    Ok(())
}


#[test]
fn the_shared_words_and_limits_are_pinned() -> TestResult {
    assert_eq!(DEPLOY_SUCCESS_WORDS, ["ok"]);
    assert_eq!(DEPLOY_FAILURE_WORDS, FAILURE_WORDS);
    let words: BTreeSet<&str> = DEPLOY_SUCCESS_WORDS.iter().chain(DEPLOY_FAILURE_WORDS).copied().collect();
    assert_eq!(words.len(), DEPLOY_SUCCESS_WORDS.len() + DEPLOY_FAILURE_WORDS.len());
    words.iter().for_each(|word| {
        assert!((1..=NAME_LIMIT).contains(&word.len()), "{word}");
        assert!(
            word.chars().all(|character| LOWER_DIGITS.contains(character) || character == '_'),
            "{word}"
        );
    });
    assert_eq!((DEPLOY_MAX_RUN_SECONDS, MAX_SETTLE_SECONDS), (RUN_LIMIT, SETTLE_LIMIT));
    Ok(())
}


#[test]
fn the_cli_signs_a_deploy_that_only_its_own_key_verifies() -> TestResult {
    let parameter = "apt,nginx,1:2.3-1~bpo12+1,nginx.service,300";
    assert_eq!(parse_action("deploy_package", Some(parameter))?, apt());
    assert_eq!(parse_action("deploy_package", Some("winget,Mozilla.Firefox,128.0.3,-,0"))?, winget());
    [
        "",
        "apt,a,1,-",
        "apt,a,1,-,0,0",
        "apt,nginx,1.0,evil,-,0",
        "yum,ab,1,-,0",
        "Apt,ab,1,-,0",
        ",ab,1,-,0",
    ]
    .iter()
    .for_each(|text| {
        let refused = parse_action("deploy_package", Some(text));
        assert!(matches!(refused, Err(CliError::Parameter(_))), "{text:?}: {refused:?}");
    });
    ["", "+1", "-1", " 1", "x", "4294967296", "99999999999999999999"]
        .iter()
        .for_each(|settle| {
            let refused = parse_action("deploy_package", Some(&format!("apt,ab,1,-,{settle}")));
            assert!(matches!(refused, Err(CliError::Number)), "{settle:?}: {refused:?}");
        });
    let seed = HEXLOWER.encode(&[SENSITIVE_SEED; SEED_LENGTH]);
    let arguments = |text: &'static str| [seed.clone(), text.to_owned()];
    let sign = |text: &'static str, out: &mut Vec<u8>| {
        let [seed_text, parameter_text] = arguments(text);
        let words = [
            seed_text.as_str(),
            SENSITIVE_ID,
            "sensitive",
            AGENT,
            TENANT,
            "1",
            "deploy_package",
            parameter_text.as_str(),
        ];
        write_signed(&words, NOW, os_random, out)
    };
    let mut line = Vec::new();
    sign(parameter, &mut line)?;
    let dir = tempdir()?;
    let session = |scope: Option<&str>| -> Result<String, Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        verify_session(&scoped_verifier(dir.path(), scope)?, line.as_slice(), &mut out, || NOW)?;
        Ok(String::from_utf8(out)?)
    };
    assert_eq!(session(Some("[deploy_package]"))?, "accepted deploy_package\n");
    assert_eq!(
        session(None)?,
        "refused action `deploy_package` is outside the scope of the signing key\n"
    );
    let refused = sign("apt,nginx-,1.0,-,0", &mut Vec::new());
    assert!(matches!(refused, Err(CliError::Sign(SignError::Action(ActionError::DeployPackageName)))));
    Ok(())
}
