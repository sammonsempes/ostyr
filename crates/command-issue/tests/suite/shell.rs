use crate::order::new_log;
use crate::roles::{
    agent_for, assert_nothing_burnt, decoded, desktop_action, desktop_pair, issue_logged, issue_one, policy_action, shell_action, shell_pair,
    update_action, SHELL_SESSION,
};
use crate::support::{
    drain, locked, pair_of, rig, HANG_GUARD, KEY_ID, POLICY_KEY_ID, POLICY_SEED_BYTE, RELEASE_KEY_ID, RELEASE_SEED_BYTE, SEED_BYTE, SHELL_KEY_ID,
    START,
};
use agent_command::model::{Action, Command, KeyClass, MAX_SHELL_APPROVERS, MAX_SHELL_IDLE_SECONDS, MAX_SHELL_SECONDS};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::check;
use command_issue::error::IssueError;
use command_issue::issue::{action_of, IssueAction};
use command_issue::key::{class_of, lifetime_of, scope_of, Pair, Role};
use command_issue::limits::{ISSUE_LIFETIME_SECONDS, SHELL_ACTIONS};
use std::collections::BTreeSet;
use std::error::Error;
use tokio::time::timeout;


const SENSITIVE_LIFETIME: u64 = 60;


const OTHER_PAIRS: usize = 4;


const FIRST_SEQUENCE: u64 = 1;


const SECOND_SEQUENCE: u64 = 2;


const SHELL_SECONDS: u32 = 600;


const SHELL_IDLE: u32 = 120;


fn open(session_id: &str, requester: &str, approvers: &[&str], limits: (u32, u32)) -> IssueAction {
    IssueAction::OpenShell {
        session_id: session_id.to_owned(),
        asset: "srv-1".to_owned(),
        ticket: "CHG-100".to_owned(),
        requester: requester.to_owned(),
        approvers: approvers.iter().map(|name| (*name).to_owned()).collect(),
        max_seconds: limits.0,
        idle_seconds: limits.1,
    }
}


#[tokio::test]
async fn an_open_shell_order_is_signed_with_the_shell_pair_and_refused_under_every_other_key() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let order = issue_one(&rig, shell_action()).await?;
    let (envelope, command) = decoded(&order)?;
    assert_eq!(envelope.key_id, SHELL_KEY_ID);
    assert_eq!(command.key_class, KeyClass::Sensitive);
    assert_eq!(command.expires_at - command.issued_at, SENSITIVE_LIFETIME);
    assert_eq!(command.action, action_of(&shell_action()));
    assert!(
        matches!(&command.action, Action::OpenShell { session_id, max_seconds, .. } if session_id == SHELL_SESSION && *max_seconds == SHELL_SECONDS)
    );
    assert_eq!(check(&agent.verifier, &order.payload, START)?, command);
    let others: [(Pair, &str, KeyClass); OTHER_PAIRS] = [
        (pair_of(SEED_BYTE, KEY_ID), KEY_ID, KeyClass::Routine),
        (pair_of(RELEASE_SEED_BYTE, RELEASE_KEY_ID), RELEASE_KEY_ID, KeyClass::Sensitive),
        (pair_of(POLICY_SEED_BYTE, POLICY_KEY_ID), POLICY_KEY_ID, KeyClass::Sensitive),
        (desktop_pair(), "desktop-1", KeyClass::Sensitive),
    ];
    others.into_iter().try_for_each(|(pair, key_id, class)| -> Result<(), Box<dyn Error>> {
        let forged = Command {
            key_id: key_id.to_owned(),
            key_class: class,
            ..command.clone()
        };
        let bytes = sign_command(&forged, key_id, &memory_signer(pair.signing_key))?;
        assert!(check(&agent.verifier, &bytes, START).is_err(), "{key_id}");
        Ok(())
    })
}


#[test]
fn the_shell_role_is_sensitive_for_a_minute_and_scoped_to_open_shell_alone() -> Result<(), Box<dyn Error>> {
    assert_eq!(scope_of(Role::Shell), BTreeSet::from(["open_shell".to_owned()]));
    assert_eq!(SHELL_ACTIONS, ["open_shell"]);
    assert_eq!(class_of(Role::Shell), KeyClass::Sensitive);
    assert_eq!(lifetime_of(Role::Shell), ISSUE_LIFETIME_SECONDS);
    assert_eq!(Role::Shell.to_string(), "commands.shell_seed_file");
    assert_eq!(shell_pair().key_id, SHELL_KEY_ID);
    Ok(())
}


#[tokio::test]
async fn an_absent_shell_slot_refuses_open_shell_only_and_burns_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.shell = None;
    let (events, orders) = new_log();
    let refused = issue_logged(&rig, shell_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::NoKey), "{refused}");
    assert_nothing_burnt(&mut rig, &orders).await;
    issue_logged(&rig, IssueAction::Ping, &events, &orders).await?;
    issue_logged(&rig, update_action(), &events, &orders).await?;
    issue_logged(&rig, policy_action(), &events, &orders).await?;
    issue_logged(&rig, desktop_action(), &events, &orders).await?;
    assert_eq!(locked(&orders).len(), OTHER_PAIRS);
    Ok(())
}


#[tokio::test]
async fn an_invalid_shell_payload_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let too_many: Vec<String> = (0..=MAX_SHELL_APPROVERS).map(|index| format!("approver{index}")).collect();
    let crowd: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let ok = (SHELL_SECONDS, SHELL_IDLE);
    let hostile = [
        open("", "alice", &[], ok),
        open("a/b", "alice", &[], ok),
        open("-a", "alice", &[], ok),
        open(SHELL_SESSION, "-x", &[], ok),
        open(SHELL_SESSION, "", &[], ok),
        open(SHELL_SESSION, "alice", &["-bob"], ok),
        open(SHELL_SESSION, "alice", &["alice"], ok),
        open(SHELL_SESSION, "alice", &crowd, ok),
        open(SHELL_SESSION, "alice", &[], (0, SHELL_IDLE)),
        open(SHELL_SESSION, "alice", &[], (MAX_SHELL_SECONDS + 1, SHELL_IDLE)),
        open(SHELL_SESSION, "alice", &[], (SHELL_SECONDS, 0)),
        open(SHELL_SESSION, "alice", &[], (SHELL_SECONDS, MAX_SHELL_IDLE_SECONDS + 1)),
    ];
    let (events, orders) = new_log();
    for action in hostile {
        let attempt = timeout(HANG_GUARD, issue_logged(&rig, action.clone(), &events, &orders)).await?;
        let refused = attempt.err().ok_or("issued")?;
        assert!(matches!(&refused, IssueError::InvalidAction(_)), "{action:?}: {refused}");
    }
    assert!(drain(&mut rig.fake.statements).is_empty());
    assert!(locked(&orders).is_empty());
    issue_logged(&rig, open(SHELL_SESSION, "alice", &[], (1, 1)), &events, &orders).await?;
    issue_logged(
        &rig,
        open(SHELL_SESSION, "alice", &[], (MAX_SHELL_SECONDS, MAX_SHELL_IDLE_SECONDS)),
        &events,
        &orders,
    )
    .await?;
    Ok(())
}


#[tokio::test]
async fn a_reused_session_id_gets_a_new_sequence_each_time() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let first = decoded(&issue_one(&rig, shell_action()).await?)?.1.sequence;
    let second = decoded(&issue_one(&rig, shell_action()).await?)?.1.sequence;
    assert_eq!((first, second), (FIRST_SEQUENCE, SECOND_SEQUENCE));
    Ok(())
}
