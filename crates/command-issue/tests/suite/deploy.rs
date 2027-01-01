use crate::key::{chain, seed_file, seed_hex};
use crate::order::{new_log, recording};
use crate::roles::{
    agent_for, assert_nothing_burnt, base_of, decoded, deploy_action, deploy_pair, desktop_action, desktop_pair, issue_logged, issue_one,
    policy_action, scope_with, shell_action, shell_pair, single, update_action, DEPLOY_NAME, DEPLOY_SETTLE, DEPLOY_VERSION,
};
use crate::support::{
    drain, locked, order_issuer_with, pair_of, request, rig, sensitive_key, AGENT, DEPLOY_KEY_ID, DEPLOY_SEED_BYTE, KEY_ID, POLICY_KEY_ID,
    POLICY_SEED_BYTE, RELEASE_KEY_ID, RELEASE_SEED_BYTE, SEED_BYTE, START, TENANT,
};
use crate::types::KeyChange;
use agent_command::deploy::MAX_SETTLE_SECONDS;
use agent_command::error::CommandError;
use agent_command::model::{Action, Command, KeyClass, PackageManager};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::types::BoxError;
use agent_command::verify::check;
use arc_swap::ArcSwap;
use command_issue::error::{IssueError, KeyRefusal, PairError};
use command_issue::issue::{action_of, IssueAction, Issued};
use command_issue::key::{class_of, lifetime_of, load_pair, scope_of, swap_pair, Pair, Role};
use command_issue::limits::DEPLOY_ACTIONS;
use command_issue::order::issue_order;
use std::collections::BTreeSet;
use std::error::Error;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;


const SENSITIVE_LIFETIME: u64 = 60;


const UNCONFIRMED_CAP: i64 = 900;


const OTHER_PAIRS: usize = 5;


const OTHER_ACTIONS: usize = 6;


const LONG_NAME: usize = 65;


const WINGET_ID: &str = "Mozilla.Firefox";


const WINGET_VERSION: &str = "133.0.3";


fn deploy(manager: PackageManager, package: &str, version: &str, service: Option<&str>, settle_seconds: u32) -> IssueAction {
    IssueAction::DeployPackage {
        manager,
        package: package.to_owned(),
        version: version.to_owned(),
        service: service.map(str::to_owned),
        settle_seconds,
    }
}


#[tokio::test]
async fn a_deploy_order_is_signed_with_the_deploy_pair_and_refused_under_every_other_key() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let order = issue_one(&rig, deploy_action()).await?;
    let (envelope, command) = decoded(&order)?;
    assert_eq!(envelope.key_id, DEPLOY_KEY_ID);
    assert_eq!(command.key_id, DEPLOY_KEY_ID);
    assert_eq!(command.key_class, KeyClass::Sensitive);
    assert_eq!((command.issued_at, command.expires_at), (START, START + SENSITIVE_LIFETIME));
    assert_eq!(
        command.action,
        Action::DeployPackage {
            manager: PackageManager::Apt,
            package: "nginx".to_owned(),
            version: "1.24.0-2ubuntu7.5".to_owned(),
            service: Some("nginx.service".to_owned()),
            settle_seconds: DEPLOY_SETTLE,
        }
    );
    assert_eq!(order.message_id, format!("{TENANT}:{AGENT}:sensitive:1"));
    assert_eq!(check(&agent.verifier, &order.payload, START)?, command);
    let others: [(Pair, KeyClass); OTHER_PAIRS] = [
        (pair_of(SEED_BYTE, KEY_ID), KeyClass::Routine),
        (pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID), KeyClass::Sensitive),
        (pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID), KeyClass::Sensitive),
        (desktop_pair(), KeyClass::Sensitive),
        (shell_pair(), KeyClass::Sensitive),
    ];
    others.into_iter().try_for_each(|(pair, class)| -> Result<(), Box<dyn Error>> {
        let forged = Command {
            key_id: pair.key_id.clone(),
            key_class: class,
            sequence: command.sequence + 1,
            ..command.clone()
        };
        let bytes = sign_command(&forged, &pair.key_id, &memory_signer(pair.signing_key.clone()))?;
        let refused = check(&agent.verifier, &bytes, START).err().ok_or("accepted")?;
        assert!(
            matches!(
                (class, &refused),
                (KeyClass::Routine, CommandError::SensitiveActionNeedsSensitiveKey)
                    | (KeyClass::Sensitive, CommandError::ActionOutOfScope("deploy_package"))
            ),
            "{}: {refused:?}",
            pair.key_id
        );
        Ok(())
    })
}


#[tokio::test]
async fn the_deploy_key_signs_no_other_action_the_agent_accepts() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let (_, command) = decoded(&issue_one(&rig, deploy_action()).await?)?;
    let others: [IssueAction; OTHER_ACTIONS] = [
        IssueAction::Ping,
        IssueAction::CollectStatus,
        update_action(),
        policy_action(),
        desktop_action(),
        shell_action(),
    ];
    others.iter().try_for_each(|action| -> Result<(), Box<dyn Error>> {
        let forged = Command {
            action: action_of(action),
            ..command.clone()
        };
        let bytes = sign_command(&forged, DEPLOY_KEY_ID, &memory_signer(deploy_pair().signing_key))?;
        let refused = check(&agent.verifier, &bytes, START).err().ok_or("accepted")?;
        assert!(matches!(refused, CommandError::ActionOutOfScope(_)), "{action:?}: {refused:?}");
        Ok(())
    })
}


#[tokio::test]
async fn a_winget_order_without_a_service_reaches_the_agent_as_given() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let order = issue_one(&rig, deploy(PackageManager::Winget, WINGET_ID, WINGET_VERSION, None, 0)).await?;
    assert_eq!(
        check(&agent.verifier, &order.payload, START)?.action,
        Action::DeployPackage {
            manager: PackageManager::Winget,
            package: WINGET_ID.to_owned(),
            version: WINGET_VERSION.to_owned(),
            service: None,
            settle_seconds: 0,
        }
    );
    Ok(())
}


#[test]
fn the_deploy_role_is_sensitive_for_a_minute_and_scoped_to_deploy_package_alone() -> Result<(), Box<dyn Error>> {
    assert_eq!(scope_of(Role::Deploy), BTreeSet::from(["deploy_package".to_owned()]));
    assert_eq!(DEPLOY_ACTIONS, ["deploy_package"]);
    assert_eq!(class_of(Role::Deploy), KeyClass::Sensitive);
    assert_eq!(lifetime_of(Role::Deploy), SENSITIVE_LIFETIME);
    assert_eq!(Role::Deploy.to_string(), "commands.deploy_seed_file");
    Ok(())
}


#[tokio::test]
async fn an_absent_deploy_slot_refuses_deploy_package_only_and_burns_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.deploy = None;
    let (events, orders) = new_log();
    let refused = issue_logged(&rig, deploy_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::NoKey), "{refused}");
    assert_nothing_burnt(&mut rig, &orders).await;
    let others = [IssueAction::Ping, update_action(), policy_action(), desktop_action(), shell_action()];
    assert_eq!(others.len(), OTHER_PAIRS);
    for action in others {
        issue_logged(&rig, action, &events, &orders).await?;
    }
    assert_eq!(locked(&orders).len(), OTHER_PAIRS);
    Ok(())
}


#[tokio::test]
async fn an_invalid_deploy_payload_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let apt = |package: &str, version: &str| deploy(PackageManager::Apt, package, version, None, 0);
    let winget = |package: &str, version: &str| deploy(PackageManager::Winget, package, version, None, 0);
    let long = "a".repeat(LONG_NAME);
    let hostile = [
        apt("--allow-downgrades", DEPLOY_VERSION),
        apt("-o", DEPLOY_VERSION),
        apt("", DEPLOY_VERSION),
        apt("nginx-", DEPLOY_VERSION),
        apt("nginx vim", DEPLOY_VERSION),
        apt("nginx;id", DEPLOY_VERSION),
        apt("./nginx.deb", DEPLOY_VERSION),
        apt(&long, DEPLOY_VERSION),
        apt(DEPLOY_NAME, ""),
        apt(DEPLOY_NAME, "-1"),
        apt(DEPLOY_NAME, "1.0+"),
        apt(DEPLOY_NAME, "latest"),
        winget("--source", WINGET_VERSION),
        winget("Firefox", WINGET_VERSION),
        winget(WINGET_ID, "latest"),
        winget(WINGET_ID, "-1"),
        deploy(PackageManager::Apt, DEPLOY_NAME, DEPLOY_VERSION, Some("-H"), 0),
        deploy(PackageManager::Apt, DEPLOY_NAME, DEPLOY_VERSION, Some(""), 0),
        deploy(PackageManager::Apt, DEPLOY_NAME, DEPLOY_VERSION, None, MAX_SETTLE_SECONDS + 1),
    ];
    let (events, orders) = new_log();
    for action in hostile {
        let refused = issue_logged(&rig, action.clone(), &events, &orders).await.err().ok_or("issued")?;
        assert!(matches!(&refused, IssueError::InvalidAction(_)), "{action:?}: {refused}");
        assert_eq!(refused.to_string(), "the action payload is refused");
        assert!(drain(&mut rig.fake.statements).is_empty(), "{action:?}");
    }
    assert!(locked(&orders).is_empty());
    issue_logged(
        &rig,
        deploy(PackageManager::Apt, DEPLOY_NAME, DEPLOY_VERSION, None, MAX_SETTLE_SECONDS),
        &events,
        &orders,
    )
    .await?;
    assert_eq!(locked(&orders).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_deploy_key_unusable_in_the_keys_file_refuses_the_issue_and_burns_nothing() -> Result<(), Box<dyn Error>> {
    let cases: Vec<(KeyRefusal, KeyChange)> = vec![
        (KeyRefusal::WrongScope, Box::new(|key| key.actions = scope_with(Role::Deploy, "update"))),
        (KeyRefusal::WrongScope, Box::new(|key| key.actions = scope_with(Role::Deploy, "scan"))),
        (KeyRefusal::WrongScope, Box::new(|key| key.actions = None)),
        (KeyRefusal::WrongClass, Box::new(|key| key.class = KeyClass::Routine)),
        (KeyRefusal::Revoked, Box::new(|key| key.revoked = true)),
        (KeyRefusal::NotYetValid, Box::new(|key| key.not_before = START + 1)),
        (KeyRefusal::ExpiresTooSoon, Box::new(|key| key.not_after = START + SENSITIVE_LIFETIME - 1)),
    ];
    for (expected, change) in cases {
        let mut rig = rig().await?;
        change(rig.keys.keys.get_mut(DEPLOY_KEY_ID).ok_or("no deploy key")?);
        let (events, orders) = new_log();
        let refused = issue_logged(&rig, deploy_action(), &events, &orders).await.err().ok_or("issued")?;
        assert!(
            matches!(&refused, IssueError::KeyUnusable(found) if *found == expected),
            "{expected:?}: {refused:?}"
        );
        assert_nothing_burnt(&mut rig, &orders).await;
    }
    let mut last_minute = rig().await?;
    last_minute.keys.keys.get_mut(DEPLOY_KEY_ID).ok_or("no deploy key")?.not_after = START + SENSITIVE_LIFETIME;
    issue_one(&last_minute, deploy_action()).await?;
    Ok(())
}


#[tokio::test]
async fn deployments_share_the_sensitive_budget_of_900_with_the_other_sensitive_actions() -> Result<(), Box<dyn Error>> {
    let mut full = rig().await?;
    *locked(&full.script.row) = Some((UNCONFIRMED_CAP, 0));
    let (events, orders) = new_log();
    for action in [deploy_action(), update_action(), policy_action(), desktop_action(), shell_action()] {
        let refused = issue_logged(&full, action, &events, &orders).await.err().ok_or("issued")?;
        assert!(matches!(refused, IssueError::SequenceGap), "{refused}");
    }
    assert_nothing_burnt(&mut full, &orders).await;
    let last_free = rig().await?;
    *locked(&last_free.script.row) = Some((UNCONFIRMED_CAP - 1, 0));
    issue_one(&last_free, deploy_action()).await?;
    Ok(())
}


#[test]
fn a_deploy_seed_loads_in_the_deploy_slot_only_and_another_seed_never_does() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let (pair, key) = base_of(Role::Deploy);
    let mut keys = single(&pair, key);
    keys.keys.insert(
        RELEASE_KEY_ID.to_owned(),
        sensitive_key(pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID).public_key, "update"),
    );
    let path = seed_file(dir.path(), "deploy.seed", &seed_hex(DEPLOY_SEED_BYTE))?;
    let other = seed_file(dir.path(), "release.seed", &seed_hex(RELEASE_SEED_BYTE))?;
    let loaded = load_pair(&path, DEPLOY_KEY_ID, &keys, START, Role::Deploy)?.pair;
    assert_eq!(loaded.public_key, pair.public_key);
    let as_release = load_pair(&path, DEPLOY_KEY_ID, &keys, START, Role::Release).err().ok_or("loaded")?;
    assert!(matches!(as_release, PairError::Key(KeyRefusal::WrongScope)), "{as_release}");
    let holder = ArcSwap::from_pointee(loaded);
    let cases = [(DEPLOY_KEY_ID, KeyRefusal::PublicKeyMismatch), (RELEASE_KEY_ID, KeyRefusal::WrongScope)];
    cases.iter().try_for_each(|(key_id, expected)| -> Result<(), Box<dyn Error>> {
        let refused = swap_pair(&holder, &other, key_id, &keys, START, Role::Deploy).err().ok_or("swapped")?;
        assert!(matches!(&refused, PairError::Key(found) if found == expected), "{refused}");
        assert!(!chain(&refused).contains(&seed_hex(RELEASE_SEED_BYTE)));
        assert_eq!(holder.load().public_key, pair.public_key);
        Ok(())
    })
}


#[tokio::test]
async fn an_issued_deploy_record_prints_no_seed() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let (events, orders) = new_log();
    let audited: Arc<Mutex<Vec<Issued>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&audited);
    let hook = move |issued: &Issued| -> Result<(), BoxError> {
        locked(&seen).push(issued.clone());
        Ok(())
    };
    let publish = recording(&events, &orders, Ok(()));
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let issued = issue_order(&issuer, &request(AGENT, deploy_action())).await?;
    assert_eq!(
        (issued.sequence, issued.issued_at, issued.expires_at),
        (1, START, START + SENSITIVE_LIFETIME)
    );
    assert_eq!(issued.action, deploy_action());
    assert_eq!(locked(&audited).as_slice(), std::slice::from_ref(&issued));
    let text = format!("{issued:?} {:?}", rig.deploy.as_ref().map(|holder| holder.load_full()));
    assert!(text.contains(DEPLOY_NAME));
    assert!(!text.contains(&seed_hex(DEPLOY_SEED_BYTE)), "{text}");
    Ok(())
}
