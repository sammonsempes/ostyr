use crate::dates::ROLES;
use crate::key::{chain, seed_file, seed_hex};
use crate::order::{logging_hook, new_log, recording};
use crate::support::{
    capture, count_of, drain, locked, logged, order_issuer_with, pair_of, request, rig, routine_key, sensitive_key, Rig, AGENT, DEPLOY_KEY_ID,
    DEPLOY_SEED_BYTE, DESKTOP_KEY_ID, DESKTOP_SEED_BYTE, KEY_ID, POLICY_KEY_ID, POLICY_SEED_BYTE, RELEASE_KEY_ID, RELEASE_SEED_BYTE, SCAN_KEY_ID,
    SCAN_SEED_BYTE, SEED_BYTE, SHELL_KEY_ID, SHELL_SEED_BYTE, START, TENANT,
};
use crate::types::{Events, KeyChange, Orders};
use agent_command::codec::decode_exact;
use agent_command::error::CommandError;
use agent_command::keys::{class_name, open_keys_engine};
use agent_command::model::{
    Command, Envelope, KeyClass, PackageManager, Sequences, TrustedKey, TrustedKeys, Verifier, MAX_PACKAGE_BYTES, MAX_POLICY_BYTES,
    MAX_POLICY_VERSION, RELEASE_SIGNATURE_BYTES,
};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::{check, open_verifier_with};
use arc_swap::ArcSwap;
use command_issue::error::{IssueError, KeyRefusal, PairError};
use command_issue::issue::{IssueAction, IssueRequest};
use command_issue::key::{check_key, class_of, lifetime_of, load_pair, scope_of, swap_pair, Pair, Role};
use command_issue::limits::{ISSUE_LIFETIME_SECONDS, LIFETIME_SECONDS, POLICY_ACTIONS, RELEASE_ACTIONS};
use command_issue::order::{issue_order, Order};
use core_audit::log::{append, genesis_log};
use core_config::reload::ReloadContext;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const VERSION: &str = "1.2.3";


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const UPDATE_SIZE: u64 = 4_096;


const POLICY: &str = "settings:\n  interval: 30\n";


const SIGNATURE_BYTE: u8 = 0xAB;


const SENSITIVE_LIFETIME: u64 = 60;


const ROUTINE_LIFETIME: u64 = 300;


const SLACK: u64 = 1;


const THIRD: usize = 3;


pub fn update_action() -> IssueAction {
    IssueAction::Update {
        version: VERSION.to_owned(),
        sha256: DIGEST.to_owned(),
        size: UPDATE_SIZE,
        release_signature: [SIGNATURE_BYTE; RELEASE_SIGNATURE_BYTES],
    }
}


pub fn policy_action() -> IssueAction {
    IssueAction::ChangePolicy {
        version: 1,
        policy: POLICY.to_owned(),
    }
}


pub const DESKTOP_SECONDS: u32 = 600;


pub const DESKTOP_SESSION: &str = "0123456789abcdef0123456789abcdef";


pub fn desktop_action() -> IssueAction {
    IssueAction::OpenDesktop {
        session_id: DESKTOP_SESSION.to_owned(),
        requester: "alice".to_owned(),
        max_seconds: DESKTOP_SECONDS,
    }
}


pub struct Agent {
    pub _dir: TempDir,
    pub verifier: Verifier,
}


pub fn keys_yaml(keys: &TrustedKeys) -> Result<String, Box<dyn Error>> {
    let mut text = String::from("keys:\n");
    keys.keys.iter().try_for_each(|(id, key)| -> Result<(), Box<dyn Error>> {
        writeln!(text, "  - id: {id}")?;
        writeln!(text, "    class: {}", class_name(key.class))?;
        writeln!(text, "    public_key: {}", data_encoding::HEXLOWER.encode(&key.public_key.to_bytes()))?;
        writeln!(text, "    not_before: {}", key.not_before)?;
        writeln!(text, "    not_after: {}", key.not_after)?;
        writeln!(text, "    revoked: {}", key.revoked)?;
        writeln!(text, "    actions:")?;
        key.actions.iter().flatten().try_for_each(|name| writeln!(text, "      - {name}"))?;
        Ok(())
    })?;
    Ok(text)
}


pub fn agent_for(keys: &TrustedKeys) -> Result<Agent, Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("keys.yaml");
    fs::write(&path, keys_yaml(keys)?)?;
    let log = genesis_log(io::sink());
    let context = ReloadContext {
        actor_id: "command-issue".to_owned(),
        tenant: TENANT.to_owned(),
        module: "command-issue".to_owned(),
        target: "keys.yaml".to_owned(),
        origin: "keys-reload".to_owned(),
    };
    let engine = Arc::new(open_keys_engine(path, Box::new(move |entry| append(&log, entry)), context)?);
    let verifier = open_verifier_with(
        AGENT,
        TENANT,
        engine,
        (Sequences::default(), false),
        &Arc::default(),
        0,
        Box::new(|_sequences| Ok(())),
    );
    Ok(Agent { _dir: dir, verifier })
}


pub fn decoded(order: &Order) -> Result<(Envelope, Command), Box<dyn Error>> {
    let envelope = decode_exact::<Envelope>(&order.payload)?;
    let command = decode_exact::<Command>(&envelope.command)?;
    Ok((envelope, command))
}


pub async fn issue_one(rig: &Rig, action: IssueAction) -> Result<Order, IssueError> {
    let (events, orders) = new_log();
    issue_logged(rig, action, &events, &orders).await
}


pub async fn issue_logged(rig: &Rig, action: IssueAction, events: &Events, orders: &Orders) -> Result<Order, IssueError> {
    let hook = logging_hook(events);
    let publish = recording(events, orders, Ok(()));
    let issuer = order_issuer_with(rig, &rig.client, &hook, &publish);
    issue_order(&issuer, &request(AGENT, action)).await?;
    locked(orders).last().cloned().ok_or(IssueError::Range)
}


#[tokio::test]
async fn update_and_policy_are_signed_with_their_own_pairs_and_the_agent_accepts_each() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let cases = [
        (update_action(), RELEASE_KEY_ID, "update"),
        (policy_action(), POLICY_KEY_ID, "change_policy"),
        (IssueAction::Ping, KEY_ID, "ping"),
    ];
    for (action, key_id, name) in cases {
        let order = issue_one(&rig, action.clone()).await?;
        let (envelope, command) = decoded(&order)?;
        assert_eq!(envelope.key_id, key_id, "{name}");
        assert_eq!(command.key_id, key_id);
        assert_eq!(command.action, command_issue::issue::action_of(&action));
        let expected_class = if name == "ping" { KeyClass::Routine } else { KeyClass::Sensitive };
        assert_eq!(command.key_class, expected_class, "{name}");
        let expected_life = if name == "ping" { ROUTINE_LIFETIME } else { SENSITIVE_LIFETIME };
        assert_eq!(command.expires_at - command.issued_at, expected_life, "{name}");
        assert_eq!(command.issued_at, START);
        let accepted = check(&agent.verifier, &order.payload, START)?;
        assert_eq!(accepted, command);
    }
    Ok(())
}


#[test]
fn the_lifetimes_are_named_and_distinct_per_role() -> Result<(), Box<dyn Error>> {
    assert_eq!(ISSUE_LIFETIME_SECONDS, SENSITIVE_LIFETIME);
    assert_eq!(LIFETIME_SECONDS, ROUTINE_LIFETIME);
    assert_eq!(lifetime_of(Role::Routine), ROUTINE_LIFETIME);
    assert_eq!(
        (lifetime_of(Role::Release), lifetime_of(Role::Policy)),
        (SENSITIVE_LIFETIME, SENSITIVE_LIFETIME)
    );
    assert_eq!(
        (class_of(Role::Routine), class_of(Role::Release), class_of(Role::Policy)),
        (KeyClass::Routine, KeyClass::Sensitive, KeyClass::Sensitive)
    );
    assert_eq!(
        scope_of(Role::Release),
        RELEASE_ACTIONS.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()
    );
    assert_eq!(
        scope_of(Role::Policy),
        POLICY_ACTIONS.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<String>>()
    );
    Ok(())
}


#[tokio::test]
async fn an_order_signed_by_the_other_sensitive_pair_or_the_routine_pair_is_refused_by_the_agent() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let update = decoded(&issue_one(&rig, update_action()).await?)?.1;
    let policy = decoded(&issue_one(&rig, policy_action()).await?)?.1;
    let release_pair = pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID);
    let policy_pair = pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID);
    let routine_pair = pair_of(SEED_BYTE, KEY_ID);
    let swapped_update = Command {
        key_id: POLICY_KEY_ID.to_owned(),
        ..update.clone()
    };
    let update_bytes = sign_command(&swapped_update, POLICY_KEY_ID, &memory_signer(policy_pair.signing_key.clone()))?;
    assert!(matches!(
        check(&agent.verifier, &update_bytes, START),
        Err(CommandError::ActionOutOfScope("update"))
    ));
    let swapped_policy = Command {
        key_id: RELEASE_KEY_ID.to_owned(),
        ..policy.clone()
    };
    let policy_bytes = sign_command(&swapped_policy, RELEASE_KEY_ID, &memory_signer(release_pair.signing_key.clone()))?;
    assert!(matches!(
        check(&agent.verifier, &policy_bytes, START),
        Err(CommandError::ActionOutOfScope("change_policy"))
    ));
    let routine_update = Command {
        key_id: KEY_ID.to_owned(),
        key_class: KeyClass::Routine,
        ..update
    };
    let routine_bytes = sign_command(&routine_update, KEY_ID, &memory_signer(routine_pair.signing_key))?;
    assert!(check(&agent.verifier, &routine_bytes, START).is_err());
    Ok(())
}


pub const SHELL_SESSION: &str = "shell-session-1";


pub const SHELL_MAX_SECONDS: u32 = 600;


pub const SHELL_IDLE_SECONDS: u32 = 120;


pub fn shell_action() -> IssueAction {
    IssueAction::OpenShell {
        session_id: SHELL_SESSION.to_owned(),
        asset: "srv-1".to_owned(),
        ticket: "CHG-100".to_owned(),
        requester: "alice".to_owned(),
        approvers: vec!["bob".to_owned()],
        max_seconds: SHELL_MAX_SECONDS,
        idle_seconds: SHELL_IDLE_SECONDS,
    }
}


pub fn shell_pair() -> Pair {
    pair_of(SHELL_SEED_BYTE, SHELL_KEY_ID)
}


pub fn desktop_pair() -> Pair {
    pair_of(DESKTOP_SEED_BYTE, DESKTOP_KEY_ID)
}


pub const DEPLOY_NAME: &str = "nginx";


pub const DEPLOY_VERSION: &str = "1.24.0-2ubuntu7.5";


pub const DEPLOY_SERVICE: &str = "nginx.service";


pub const DEPLOY_SETTLE: u32 = 30;


pub fn deploy_action() -> IssueAction {
    IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: DEPLOY_NAME.to_owned(),
        version: DEPLOY_VERSION.to_owned(),
        service: Some(DEPLOY_SERVICE.to_owned()),
        settle_seconds: DEPLOY_SETTLE,
    }
}


pub fn deploy_pair() -> Pair {
    pair_of(DEPLOY_SEED_BYTE, DEPLOY_KEY_ID)
}


pub fn scan_action() -> IssueAction {
    IssueAction::AvScan {
        path: "/srv/a.bin".to_owned(),
    }
}


pub fn scan_pair() -> Pair {
    pair_of(SCAN_SEED_BYTE, SCAN_KEY_ID)
}


pub fn base_of(role: Role) -> (Pair, TrustedKey) {
    match role {
        Role::Routine => {
            let pair = pair_of(SEED_BYTE, KEY_ID);
            let key = routine_key(pair.public_key);
            (pair, key)
        }
        Role::Release => {
            let pair = pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID);
            let key = sensitive_key(pair.public_key, "update");
            (pair, key)
        }
        Role::Policy => {
            let pair = pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID);
            let key = sensitive_key(pair.public_key, "change_policy");
            (pair, key)
        }
        Role::Desktop => {
            let pair = pair_of(DESKTOP_SEED_BYTE, DESKTOP_KEY_ID);
            let key = sensitive_key(pair.public_key, "open_desktop");
            (pair, key)
        }
        Role::Shell => {
            let pair = pair_of(SHELL_SEED_BYTE, SHELL_KEY_ID);
            let key = sensitive_key(pair.public_key, "open_shell");
            (pair, key)
        }
        Role::Deploy => {
            let pair = deploy_pair();
            let key = sensitive_key(pair.public_key, "deploy_package");
            (pair, key)
        }
        Role::AvScan => {
            let pair = scan_pair();
            let key = sensitive_key(pair.public_key, "av_scan");
            (pair, key)
        }
    }
}


pub fn single(pair: &Pair, key: TrustedKey) -> TrustedKeys {
    TrustedKeys {
        keys: std::collections::BTreeMap::from([(pair.key_id.clone(), key)]),
    }
}


pub fn scope_with(role: Role, extra: &str) -> Option<BTreeSet<String>> {
    let mut scope = scope_of(role);
    scope.insert(extra.to_owned());
    Some(scope)
}


#[test]
fn every_key_refusal_is_named_for_each_role() -> Result<(), Box<dyn Error>> {
    ROLES
        .into_iter()
        .map(|(role, _byte)| role)
        .try_for_each(|role| -> Result<(), Box<dyn Error>> {
            let foreign = if role == Role::Release { "change_policy" } else { "update" };
            let other_class = if role == Role::Routine { KeyClass::Sensitive } else { KeyClass::Routine };
            let other = pair_of(SEED_BYTE + RELEASE_SEED_BYTE + POLICY_SEED_BYTE, KEY_ID);
            let cases: Vec<(KeyRefusal, KeyChange)> = vec![
                (KeyRefusal::WrongClass, Box::new(move |key| key.class = other_class)),
                (KeyRefusal::WrongScope, Box::new(|key| key.actions = None)),
                (KeyRefusal::WrongScope, Box::new(move |key| key.actions = scope_with(role, "isolate"))),
                (
                    KeyRefusal::WrongScope,
                    Box::new(move |key| key.actions = Some(BTreeSet::from([foreign.to_owned()]))),
                ),
                (KeyRefusal::Revoked, Box::new(|key| key.revoked = true)),
                (KeyRefusal::NotYetValid, Box::new(|key| key.not_before = START + SLACK)),
                (
                    KeyRefusal::ExpiresTooSoon,
                    Box::new(move |key| key.not_after = START + lifetime_of(role) - SLACK),
                ),
                (KeyRefusal::PublicKeyMismatch, Box::new(move |key| key.public_key = other.public_key)),
            ];
            cases.iter().try_for_each(|(expected, change)| -> Result<(), Box<dyn Error>> {
                let (pair, mut key) = base_of(role);
                change(&mut key);
                let keys = single(&pair, key);
                assert_eq!(check_key(&keys, &pair, START, role), Err(*expected), "{role:?}");
                Ok(())
            })?;
            let (pair, mut key) = base_of(role);
            key.not_after = START + lifetime_of(role);
            let keys = single(&pair, key);
            check_key(&keys, &pair, START, role)?;
            assert_eq!(check_key(&keys, &pair, u64::MAX, role), Err(KeyRefusal::ExpiresTooSoon));
            let unknown = Pair {
                key_id: "unknown".to_owned(),
                ..pair
            };
            assert_eq!(check_key(&keys, &unknown, START, role), Err(KeyRefusal::UnknownKey));
            Ok(())
        })
}


#[test]
fn a_sensitive_key_valid_for_a_minute_is_enough_for_the_release_role_only() -> Result<(), Box<dyn Error>> {
    let (pair, mut key) = base_of(Role::Release);
    key.not_after = START + SENSITIVE_LIFETIME;
    let keys = single(&pair, key);
    check_key(&keys, &pair, START, Role::Release)?;
    let (routine_pair, mut routine) = base_of(Role::Routine);
    routine.not_after = START + SENSITIVE_LIFETIME;
    assert_eq!(
        check_key(&single(&routine_pair, routine), &routine_pair, START, Role::Routine),
        Err(KeyRefusal::ExpiresTooSoon)
    );
    Ok(())
}


pub async fn assert_nothing_burnt(rig: &mut Rig, orders: &Orders) {
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "INSERT INTO agent_command_sequences"), 0);
    assert_eq!(count_of(&statements, "COMMIT"), 0);
    assert!(locked(orders).is_empty());
}


#[tokio::test]
async fn a_pair_in_the_wrong_slot_refuses_its_actions_and_burns_nothing() -> Result<(), Box<dyn Error>> {
    let routine = pair_of(SEED_BYTE, KEY_ID);
    let release = pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID);
    let policy = pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID);
    let routine_under_release_id = Pair {
        key_id: RELEASE_KEY_ID.to_owned(),
        ..routine.clone()
    };
    let routine_under_deploy_id = Pair {
        key_id: DEPLOY_KEY_ID.to_owned(),
        ..routine.clone()
    };
    let cases = [
        (Role::Release, routine.clone(), update_action(), KeyRefusal::WrongClass),
        (Role::Release, routine_under_release_id, update_action(), KeyRefusal::PublicKeyMismatch),
        (Role::Release, policy.clone(), update_action(), KeyRefusal::WrongScope),
        (Role::Policy, release.clone(), policy_action(), KeyRefusal::WrongScope),
        (Role::Policy, routine.clone(), policy_action(), KeyRefusal::WrongClass),
        (Role::Routine, release.clone(), IssueAction::Ping, KeyRefusal::WrongClass),
        (Role::Routine, policy.clone(), IssueAction::CollectStatus, KeyRefusal::WrongClass),
        (Role::Desktop, routine.clone(), desktop_action(), KeyRefusal::WrongClass),
        (Role::Desktop, release.clone(), desktop_action(), KeyRefusal::WrongScope),
        (Role::Desktop, policy.clone(), desktop_action(), KeyRefusal::WrongScope),
        (Role::Release, desktop_pair(), update_action(), KeyRefusal::WrongScope),
        (Role::Policy, desktop_pair(), policy_action(), KeyRefusal::WrongScope),
        (Role::Shell, routine.clone(), shell_action(), KeyRefusal::WrongClass),
        (Role::Shell, release.clone(), shell_action(), KeyRefusal::WrongScope),
        (Role::Shell, policy.clone(), shell_action(), KeyRefusal::WrongScope),
        (Role::Shell, desktop_pair(), shell_action(), KeyRefusal::WrongScope),
        (Role::Desktop, shell_pair(), desktop_action(), KeyRefusal::WrongScope),
        (Role::Release, shell_pair(), update_action(), KeyRefusal::WrongScope),
        (Role::Policy, shell_pair(), policy_action(), KeyRefusal::WrongScope),
        (Role::Deploy, routine.clone(), deploy_action(), KeyRefusal::WrongClass),
        (Role::Deploy, routine_under_deploy_id, deploy_action(), KeyRefusal::PublicKeyMismatch),
        (Role::Deploy, release.clone(), deploy_action(), KeyRefusal::WrongScope),
        (Role::Deploy, policy.clone(), deploy_action(), KeyRefusal::WrongScope),
        (Role::Deploy, desktop_pair(), deploy_action(), KeyRefusal::WrongScope),
        (Role::Deploy, shell_pair(), deploy_action(), KeyRefusal::WrongScope),
        (Role::Routine, deploy_pair(), IssueAction::Ping, KeyRefusal::WrongClass),
        (Role::Release, deploy_pair(), update_action(), KeyRefusal::WrongScope),
        (Role::Policy, deploy_pair(), policy_action(), KeyRefusal::WrongScope),
        (Role::Desktop, deploy_pair(), desktop_action(), KeyRefusal::WrongScope),
        (Role::Shell, deploy_pair(), shell_action(), KeyRefusal::WrongScope),
    ];
    for (slot, pair, action, expected) in cases {
        let mut rig = rig().await?;
        match slot {
            Role::Release => rig.release = Some(ArcSwap::from_pointee(pair)),
            Role::Policy => rig.policy = Some(ArcSwap::from_pointee(pair)),
            Role::Routine => rig.pairs = ArcSwap::from_pointee(pair),
            Role::Desktop => rig.desktop = Some(ArcSwap::from_pointee(pair)),
            Role::Shell => rig.shell = Some(ArcSwap::from_pointee(pair)),
            Role::Deploy => rig.deploy = Some(ArcSwap::from_pointee(pair)),
            Role::AvScan => rig.av_scan = Some(ArcSwap::from_pointee(pair)),
        }
        let (events, orders) = new_log();
        let refused = issue_logged(&rig, action, &events, &orders).await.err().ok_or("issued")?;
        assert!(
            matches!(&refused, IssueError::KeyUnusable(found) if *found == expected),
            "{slot:?}: {refused}"
        );
        assert_nothing_burnt(&mut rig, &orders).await;
    }
    Ok(())
}


#[tokio::test]
async fn an_absent_optional_pair_refuses_only_its_own_actions() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.release = None;
    let (events, orders) = new_log();
    let no_release = issue_logged(&rig, update_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(no_release, IssueError::NoKey), "{no_release}");
    assert_eq!(no_release.to_string(), "no signing key is configured for this action");
    assert_nothing_burnt(&mut rig, &orders).await;
    issue_logged(&rig, policy_action(), &events, &orders).await?;
    issue_logged(&rig, IssueAction::Ping, &events, &orders).await?;
    rig.policy = None;
    let no_policy = issue_logged(&rig, policy_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(no_policy, IssueError::NoKey), "{no_policy}");
    issue_logged(&rig, IssueAction::CollectStatus, &events, &orders).await?;
    assert_eq!(locked(&orders).len(), THIRD);
    Ok(())
}


#[tokio::test]
async fn revoking_the_release_key_stops_update_on_the_next_request_and_leaves_the_other_pairs() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    issue_one(&rig, update_action()).await?;
    rig.keys.keys.get_mut(RELEASE_KEY_ID).ok_or("no release key")?.revoked = true;
    let release_refused = issue_one(&rig, update_action()).await.err().ok_or("issued")?;
    assert!(
        matches!(release_refused, IssueError::KeyUnusable(KeyRefusal::Revoked)),
        "{release_refused}"
    );
    issue_one(&rig, policy_action()).await?;
    issue_one(&rig, IssueAction::Ping).await?;
    rig.keys.keys.get_mut(POLICY_KEY_ID).ok_or("no policy key")?.revoked = true;
    let policy_refused = issue_one(&rig, policy_action()).await.err().ok_or("issued")?;
    assert!(matches!(policy_refused, IssueError::KeyUnusable(KeyRefusal::Revoked)), "{policy_refused}");
    Ok(())
}


#[tokio::test]
async fn an_invalid_payload_is_refused_before_any_statement_with_a_fixed_text() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let update = |version: &str, sha256: &str, size: u64| IssueAction::Update {
        version: version.to_owned(),
        sha256: sha256.to_owned(),
        size,
        release_signature: [SIGNATURE_BYTE; RELEASE_SIGNATURE_BYTES],
    };
    let policy = |version: u64, text: &str| IssueAction::ChangePolicy {
        version,
        policy: text.to_owned(),
    };
    let long_policy = "a".repeat(MAX_POLICY_BYTES + 1);
    let upper = DIGEST.to_uppercase();
    let hostile = [
        update("1.2", DIGEST, UPDATE_SIZE),
        update("01.2.3", DIGEST, UPDATE_SIZE),
        update("1.2.3;id", DIGEST, UPDATE_SIZE),
        update(VERSION, "abcd", UPDATE_SIZE),
        update(VERSION, &upper, UPDATE_SIZE),
        update(VERSION, DIGEST, 0),
        update(VERSION, DIGEST, MAX_PACKAGE_BYTES + 1),
        policy(0, POLICY),
        policy(MAX_POLICY_VERSION + 1, POLICY),
        policy(1, ""),
        policy(1, "a\tb"),
        policy(1, &long_policy),
        policy(1, "key: !!binary x"),
    ];
    let (events, orders) = new_log();
    for action in hostile {
        let refused = issue_logged(&rig, action.clone(), &events, &orders).await.err().ok_or("issued")?;
        assert!(matches!(&refused, IssueError::InvalidAction(_)), "{action:?}: {refused}");
        assert_eq!(refused.to_string(), "the action payload is refused");
        assert!(Error::source(&refused).is_some());
        assert!(!format!("{refused} {refused:?}").contains(DIGEST));
    }
    assert!(drain(&mut rig.fake.statements).is_empty());
    assert!(locked(&orders).is_empty());
    Ok(())
}


#[tokio::test]
async fn an_order_over_the_size_cap_is_refused_before_the_commit() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    let mut issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    issuer.max_order_bytes = 1;
    let refused = issue_order(&issuer, &request(AGENT, policy_action())).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::OrderTooLarge), "{refused}");
    let statements = drain(&mut rig.fake.statements);
    assert_eq!((count_of(&statements, "COMMIT"), count_of(&statements, "ROLLBACK")), (0, 1));
    assert!(locked(&orders).is_empty());
    Ok(())
}


pub fn classes_bound(statements: &[String]) -> Vec<String> {
    statements
        .iter()
        .filter(|entry| entry.starts_with("PARAMS") && (entry.ends_with("routine") || entry.ends_with("sensitive")))
        .cloned()
        .collect()
}


#[tokio::test]
async fn each_class_reads_counts_and_allocates_its_own_sequence() -> Result<(), Box<dyn Error>> {
    let mut sensitive_first = rig().await?;
    issue_one(&sensitive_first, update_action()).await?;
    assert_eq!(
        classes_bound(&drain(&mut sensitive_first.fake.statements)),
        ["PARAMS acme|agent1|sensitive", "PARAMS acme|sensitive", "PARAMS acme|agent1|0|sensitive"]
    );
    let mut mixed = rig().await?;
    issue_one(&mixed, IssueAction::Ping).await?;
    issue_one(&mixed, policy_action()).await?;
    issue_one(&mixed, IssueAction::CollectStatus).await?;
    assert_eq!(
        classes_bound(&drain(&mut mixed.fake.statements)),
        [
            "PARAMS acme|agent1|routine",
            "PARAMS acme|routine",
            "PARAMS acme|agent1|0|routine",
            "PARAMS acme|agent1|sensitive",
            "PARAMS acme|agent1|0|sensitive",
            "PARAMS acme|agent1|routine",
            "PARAMS acme|agent1|0|routine"
        ]
    );
    Ok(())
}


#[test]
fn a_pair_loads_and_swaps_per_role_without_printing_the_seed() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let (release, release_key) = base_of(Role::Release);
    let keys = single(&release, release_key);
    let path = seed_file(dir.path(), "release.seed", &seed_hex(RELEASE_SEED_BYTE))?;
    let loaded = load_pair(&path, RELEASE_KEY_ID, &keys, START, Role::Release)?.pair;
    assert_eq!(loaded.public_key, release.public_key);
    let shown = format!("{loaded:?}");
    assert!(!shown.contains(&seed_hex(RELEASE_SEED_BYTE)), "{shown}");
    let wrong = load_pair(&path, RELEASE_KEY_ID, &keys, START, Role::Policy).err().ok_or("loaded")?;
    assert!(matches!(wrong, PairError::Key(KeyRefusal::WrongScope)), "{wrong}");
    assert!(chain(&wrong).contains("commands.key_id"));
    let holder = ArcSwap::from_pointee(loaded);
    let refused = swap_pair(&holder, &path, RELEASE_KEY_ID, &keys, START, Role::Routine)
        .err()
        .ok_or("swapped")?;
    assert!(matches!(refused, PairError::Key(KeyRefusal::WrongClass)), "{refused}");
    assert_eq!(holder.load().public_key, release.public_key);
    swap_pair(&holder, &path, RELEASE_KEY_ID, &keys, START, Role::Release)?;
    Ok(())
}


#[tokio::test]
async fn nothing_secret_reaches_the_log_or_an_error_when_a_sensitive_order_is_issued_or_refused() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let mut rig = rig().await?;
    issue_one(&rig, update_action()).await?;
    rig.keys.keys.get_mut(RELEASE_KEY_ID).ok_or("no release key")?.revoked = true;
    let refused = issue_one(&rig, update_action()).await.err().ok_or("issued")?;
    let text = format!("{refused} {refused:?} {:?}", rig.release.as_ref().map(|holder| holder.load_full()));
    let secrets = [RELEASE_SEED_BYTE, POLICY_SEED_BYTE, SEED_BYTE];
    secrets.iter().for_each(|byte| {
        assert!(!text.contains(&seed_hex(*byte)), "{text}");
        assert!(!logged(&buffer).contains(&seed_hex(*byte)));
    });
    Ok(())
}


#[test]
fn the_request_carries_the_action_by_value() -> Result<(), Box<dyn Error>> {
    let request = IssueRequest {
        tenant: TENANT,
        agent_id: AGENT,
        action: update_action(),
    };
    assert_eq!(request.action, update_action());
    assert_ne!(request.action, policy_action());
    Ok(())
}


#[tokio::test]
async fn issue_order_names_the_class_and_the_per_class_sequence_in_each_message_id() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let (events, orders) = new_log();
    issue_logged(&rig, IssueAction::Ping, &events, &orders).await?;
    issue_logged(&rig, update_action(), &events, &orders).await?;
    issue_logged(&rig, policy_action(), &events, &orders).await?;
    let identifiers: Vec<String> = locked(&orders).iter().map(|order| order.message_id.clone()).collect();
    assert_eq!(
        identifiers,
        [
            format!("{TENANT}:{AGENT}:routine:1"),
            format!("{TENANT}:{AGENT}:sensitive:2"),
            format!("{TENANT}:{AGENT}:sensitive:3")
        ]
    );
    Ok(())
}
