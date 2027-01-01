use crate::key::{chain, seed_file, seed_hex};
use crate::order::new_log;
use crate::roles::{
    agent_for, assert_nothing_burnt, base_of, decoded, deploy_action, deploy_pair, desktop_action, desktop_pair, issue_logged, issue_one, keys_yaml,
    policy_action, scan_action, scan_pair, shell_action, shell_pair, single, update_action,
};
use crate::support::{
    drain, locked, pair_of, rig, sensitive_key, Rig, AGENT, KEY_ID, POLICY_KEY_ID, POLICY_SEED_BYTE, RELEASE_KEY_ID, RELEASE_SEED_BYTE, SCAN_KEY_ID,
    SCAN_SEED_BYTE, SEED_BYTE, START, TENANT,
};
use crate::types::KeyChange;
use agent_command::error::{ActionError, CommandError};
use agent_command::keys::keys_loader;
use agent_command::model::{Action, Command, KeyClass, MAX_AGENT_PATH_BYTES};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::{action_name, check};
use arc_swap::ArcSwap;
use command_issue::error::{IssueError, KeyRefusal, PairError};
use command_issue::issue::{action_of, IssueAction};
use command_issue::key::{class_of, lifetime_of, load_pair, scope_of, Pair, Role};
use command_issue::limits::AV_SCAN_ACTIONS;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use tempfile::tempdir;


const SCAN_LIFETIME: u64 = 60;


const UNCONFIRMED_CAP: i64 = 900;


const OTHER_PAIRS: usize = 6;


const OTHER_ACTIONS: usize = 7;


fn scan(path: &str) -> IssueAction {
    IssueAction::AvScan { path: path.to_owned() }
}


fn other_actions() -> [IssueAction; OTHER_ACTIONS] {
    [
        IssueAction::Ping,
        IssueAction::CollectStatus,
        update_action(),
        policy_action(),
        desktop_action(),
        shell_action(),
        deploy_action(),
    ]
}


fn other_pairs() -> [(Role, Pair, IssueAction); OTHER_PAIRS] {
    [
        (Role::Routine, pair_of(SEED_BYTE, KEY_ID), IssueAction::Ping),
        (Role::Release, pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID), update_action()),
        (Role::Policy, pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID), policy_action()),
        (Role::Desktop, desktop_pair(), desktop_action()),
        (Role::Shell, shell_pair(), shell_action()),
        (Role::Deploy, deploy_pair(), deploy_action()),
    ]
}


fn put(rig: &mut Rig, role: Role, pair: Pair) {
    let holder = ArcSwap::from_pointee(pair);
    match role {
        Role::Routine => rig.pairs = holder,
        Role::Release => rig.release = Some(holder),
        Role::Policy => rig.policy = Some(holder),
        Role::Desktop => rig.desktop = Some(holder),
        Role::Shell => rig.shell = Some(holder),
        Role::Deploy => rig.deploy = Some(holder),
        Role::AvScan => rig.av_scan = Some(holder),
    }
}


async fn key_refusal(rig: &mut Rig, action: IssueAction) -> Result<KeyRefusal, Box<dyn Error>> {
    let (events, orders) = new_log();
    let refused = issue_logged(rig, action, &events, &orders).await.err().ok_or("issued")?;
    assert_nothing_burnt(rig, &orders).await;
    match refused {
        IssueError::KeyUnusable(found) => Ok(found),
        other => Err(other.into()),
    }
}


#[tokio::test]
async fn a_scan_order_is_signed_by_its_own_key() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let order = issue_one(&rig, scan_action()).await?;
    let (envelope, command) = decoded(&order)?;
    let accepted = check(&agent.verifier, &order.payload, START)?;
    assert_eq!(accepted, command);
    assert_eq!((envelope.key_id.as_str(), accepted.key_id.as_str()), (SCAN_KEY_ID, SCAN_KEY_ID));
    assert_eq!(action_name(&accepted.action), "av_scan");
    assert_eq!(
        accepted.action,
        Action::AvScan {
            path: "/srv/a.bin".to_owned()
        }
    );
    assert_eq!(accepted.key_class, KeyClass::Sensitive);
    assert_eq!((accepted.issued_at, accepted.expires_at), (START, START + SCAN_LIFETIME));
    assert_eq!((accepted.tenant.as_str(), accepted.agent_id.as_str()), (TENANT, AGENT));
    assert_eq!(order.message_id, format!("{TENANT}:{AGENT}:sensitive:1"));
    assert_eq!(order.subject, format!("orders.{TENANT}.{AGENT}"));
    Ok(())
}


#[tokio::test]
async fn the_agent_refuses_a_scan_under_every_other_key_and_every_other_action_under_the_scan_key() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let (_, command) = decoded(&issue_one(&rig, scan_action()).await?)?;
    other_pairs()
        .into_iter()
        .try_for_each(|(role, pair, _action)| -> Result<(), Box<dyn Error>> {
            let forged = Command {
                key_id: pair.key_id.clone(),
                key_class: class_of(role),
                ..command.clone()
            };
            let bytes = sign_command(&forged, &pair.key_id, &memory_signer(pair.signing_key))?;
            let refused = check(&agent.verifier, &bytes, START).err().ok_or("accepted")?;
            assert!(
                matches!(
                    (role, &refused),
                    (Role::Routine, CommandError::SensitiveActionNeedsSensitiveKey) | (_, CommandError::ActionOutOfScope("av_scan"))
                ),
                "{role:?}: {refused:?}"
            );
            Ok(())
        })?;
    other_actions().iter().try_for_each(|action| -> Result<(), Box<dyn Error>> {
        let forged = Command {
            action: action_of(action),
            ..command.clone()
        };
        let bytes = sign_command(&forged, SCAN_KEY_ID, &memory_signer(scan_pair().signing_key))?;
        let refused = check(&agent.verifier, &bytes, START).err().ok_or("accepted")?;
        assert!(matches!(refused, CommandError::ActionOutOfScope(_)), "{action:?}: {refused:?}");
        Ok(())
    })
}


#[test]
fn the_scan_role_is_sensitive_for_a_minute_and_scoped_to_av_scan_alone() -> Result<(), Box<dyn Error>> {
    assert_eq!(scope_of(Role::AvScan), BTreeSet::from(["av_scan".to_owned()]));
    assert_eq!(AV_SCAN_ACTIONS, ["av_scan"]);
    assert_eq!(class_of(Role::AvScan), KeyClass::Sensitive);
    assert_eq!(lifetime_of(Role::AvScan), SCAN_LIFETIME);
    assert_eq!(Role::AvScan.to_string(), "commands.av_scan_seed_file");
    Ok(())
}


#[tokio::test]
async fn each_role_signs_only_its_own_action() -> Result<(), Box<dyn Error>> {
    for (role, pair, action) in other_pairs() {
        let expected = if role == Role::Routine {
            KeyRefusal::WrongClass
        } else {
            KeyRefusal::WrongScope
        };
        let mut in_scan_slot = rig().await?;
        put(&mut in_scan_slot, Role::AvScan, pair.clone());
        assert_eq!(key_refusal(&mut in_scan_slot, scan_action()).await?, expected, "{role:?} pair");
        let mut under_scan_id = rig().await?;
        let renamed = Pair {
            key_id: SCAN_KEY_ID.to_owned(),
            ..pair
        };
        put(&mut under_scan_id, Role::AvScan, renamed);
        let mismatch = key_refusal(&mut under_scan_id, scan_action()).await?;
        assert_eq!(mismatch, KeyRefusal::PublicKeyMismatch, "{role:?} seed under scan-1");
        let mut elsewhere = rig().await?;
        put(&mut elsewhere, role, scan_pair());
        assert_eq!(key_refusal(&mut elsewhere, action).await?, expected, "scan pair in {role:?}");
    }
    Ok(())
}


#[tokio::test]
async fn a_scan_without_its_pair_writes_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.av_scan = None;
    let (events, orders) = new_log();
    let refused = issue_logged(&rig, scan_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::NoKey), "{refused}");
    assert_nothing_burnt(&mut rig, &orders).await;
    for action in other_actions() {
        issue_logged(&rig, action, &events, &orders).await?;
    }
    assert_eq!(locked(&orders).len(), OTHER_ACTIONS);
    Ok(())
}


#[tokio::test]
async fn a_bad_scan_path_takes_no_sequence() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let long = format!("/{}", "a".repeat(MAX_AGENT_PATH_BYTES));
    let longest = format!("/{}", "a".repeat(MAX_AGENT_PATH_BYTES - 1));
    let hostile = [
        "",
        "/",
        " ",
        "   ",
        "relative",
        "-x",
        "/a/../b",
        "/a//b",
        "/a\nb",
        "/a\0b",
        "/a\u{202E}b",
        "C:",
        "C:a",
        "C:/a",
        "C:\\a\\..\\b",
        "C:\\con",
        "\\\\host\\share",
        "\\\\.\\PhysicalDrive0",
        &long,
    ];
    let (events, orders) = new_log();
    for path in hostile {
        let refused = issue_logged(&rig, scan(path), &events, &orders)
            .await
            .err()
            .ok_or(format!("issued {path:?}"))?;
        assert!(
            matches!(&refused, IssueError::InvalidAction(ActionError::AvScanPath)),
            "{path:?}: {refused}"
        );
        assert_eq!(refused.to_string(), "the action payload is refused");
        assert!(drain(&mut rig.fake.statements).is_empty(), "{path:?}");
    }
    assert!(locked(&orders).is_empty());
    for path in ["C:\\", "/srv/a.bin", &longest] {
        let order = issue_logged(&rig, scan(path), &events, &orders).await?;
        assert_eq!(decoded(&order)?.1.action, Action::AvScan { path: path.to_owned() });
    }
    Ok(())
}


#[tokio::test]
async fn a_scan_key_unusable_in_the_keys_file_refuses_the_issue_and_burns_nothing() -> Result<(), Box<dyn Error>> {
    let wider = Some(BTreeSet::from(["av_scan".to_owned(), "update".to_owned()]));
    let cases: Vec<(KeyRefusal, KeyChange)> = vec![
        (KeyRefusal::WrongScope, Box::new(move |key| key.actions.clone_from(&wider))),
        (
            KeyRefusal::WrongScope,
            Box::new(|key| key.actions = Some(BTreeSet::from(["scan".to_owned()]))),
        ),
        (KeyRefusal::WrongScope, Box::new(|key| key.actions = Some(BTreeSet::new()))),
        (KeyRefusal::WrongScope, Box::new(|key| key.actions = None)),
        (KeyRefusal::WrongClass, Box::new(|key| key.class = KeyClass::Routine)),
        (KeyRefusal::Revoked, Box::new(|key| key.revoked = true)),
        (KeyRefusal::NotYetValid, Box::new(|key| key.not_before = START + 1)),
        (KeyRefusal::ExpiresTooSoon, Box::new(|key| key.not_after = START + SCAN_LIFETIME - 1)),
    ];
    for (expected, change) in cases {
        let mut rig = rig().await?;
        change(rig.keys.keys.get_mut(SCAN_KEY_ID).ok_or("no scan key")?);
        assert_eq!(key_refusal(&mut rig, scan_action()).await?, expected);
    }
    Ok(())
}


#[tokio::test]
async fn scans_share_the_sensitive_budget_of_900_with_the_other_sensitive_actions() -> Result<(), Box<dyn Error>> {
    let mut full = rig().await?;
    *locked(&full.script.row) = Some((UNCONFIRMED_CAP, 0));
    let (events, orders) = new_log();
    for action in [scan_action(), update_action(), deploy_action()] {
        let refused = issue_logged(&full, action, &events, &orders).await.err().ok_or("issued")?;
        assert!(matches!(refused, IssueError::SequenceGap), "{refused}");
    }
    assert_nothing_burnt(&mut full, &orders).await;
    let last_free = rig().await?;
    *locked(&last_free.script.row) = Some((UNCONFIRMED_CAP - 1, 0));
    last_free.script.counter.store(UNCONFIRMED_CAP - 1, std::sync::atomic::Ordering::SeqCst);
    issue_one(&last_free, scan_action()).await?;
    let after_the_scan = issue_one(&last_free, update_action()).await;
    assert!(matches!(after_the_scan, Err(IssueError::SequenceGap)), "the scan was not counted");
    Ok(())
}


#[test]
fn the_update_seed_never_loads_as_the_scan_key() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let release = pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID);
    let (scanner, scan_key) = base_of(Role::AvScan);
    let mut keys = single(&scanner, scan_key);
    keys.keys.insert(RELEASE_KEY_ID.to_owned(), sensitive_key(release.public_key, "update"));
    let scan_seed = seed_file(dir.path(), "scan.seed", &seed_hex(SCAN_SEED_BYTE))?;
    let loaded = load_pair(&scan_seed, SCAN_KEY_ID, &keys, START, Role::AvScan)?;
    assert_eq!((loaded.pair.public_key, loaded.out_of_dates), (scanner.public_key, None));
    let update_seed = seed_file(dir.path(), "update.seed", &seed_hex(RELEASE_SEED_BYTE))?;
    [(SCAN_KEY_ID, KeyRefusal::PublicKeyMismatch), (RELEASE_KEY_ID, KeyRefusal::WrongScope)]
        .iter()
        .try_for_each(|(key_id, expected)| -> Result<(), Box<dyn Error>> {
            let refused = load_pair(&update_seed, key_id, &keys, START, Role::AvScan).err().ok_or("loaded")?;
            assert!(matches!(&refused, PairError::Key(found) if found == expected), "{key_id}: {refused}");
            assert!(!chain(&refused).contains(&seed_hex(RELEASE_SEED_BYTE)));
            Ok(())
        })?;
    keys.keys.insert(SCAN_KEY_ID.to_owned(), sensitive_key(release.public_key, "av_scan"));
    let path = dir.path().join("keys.yaml");
    fs::write(&path, keys_yaml(&keys)?)?;
    let shared = keys_loader(path)().err().ok_or("one public key under two ids was read")?;
    let text = chain(&shared);
    assert!(text.contains(SCAN_KEY_ID) && text.contains(RELEASE_KEY_ID), "{text}");
    Ok(())
}
