use crate::key::seed_hex;
use crate::order::new_log;
use crate::roles::{
    agent_for, assert_nothing_burnt, decoded, desktop_action, issue_logged, issue_one, policy_action, update_action, DESKTOP_SESSION,
};
use crate::support::{drain, locked, pair_of, rig, DESKTOP_KEY_ID, DESKTOP_SEED_BYTE, KEY_ID, POLICY_SEED_BYTE, RELEASE_SEED_BYTE, SEED_BYTE, START};
use agent_command::model::{Action, Command, KeyClass, MAX_DESKTOP_SECONDS};
use agent_command::sign::{memory_signer, sign_command};
use agent_command::verify::check;
use command_issue::error::IssueError;
use command_issue::issue::IssueAction;
use command_issue::key::{class_of, lifetime_of, scope_of, Role};
use command_issue::limits::{DESKTOP_ACTIONS, ISSUE_LIFETIME_SECONDS};
use std::collections::BTreeSet;
use std::error::Error;


const SENSITIVE_LIFETIME: u64 = 60;


const SESSION_SECONDS: u32 = 600;


const THIRD: usize = 3;


const FIRST_SEQUENCE: u64 = 1;


const SECOND_SEQUENCE: u64 = 2;


const THIRD_SEQUENCE: u64 = 3;


fn open(session_id: &str, requester: &str, max_seconds: u32) -> IssueAction {
    IssueAction::OpenDesktop {
        session_id: session_id.to_owned(),
        requester: requester.to_owned(),
        max_seconds,
    }
}


#[tokio::test]
async fn an_open_desktop_order_is_signed_with_the_desktop_pair_only_and_the_agent_accepts_it() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let agent = agent_for(&rig.keys)?;
    let order = issue_one(&rig, desktop_action()).await?;
    let (envelope, command) = decoded(&order)?;
    assert_eq!(envelope.key_id, DESKTOP_KEY_ID);
    assert_eq!(command.key_id, DESKTOP_KEY_ID);
    assert_eq!(command.key_class, KeyClass::Sensitive);
    assert_eq!(command.expires_at - command.issued_at, SENSITIVE_LIFETIME);
    assert_eq!(command.action, command_issue::issue::action_of(&desktop_action()));
    assert!(matches!(&command.action, Action::OpenDesktop { max_seconds, .. } if *max_seconds == SESSION_SECONDS));
    assert_eq!(check(&agent.verifier, &order.payload, START)?, command);
    let routine = pair_of(SEED_BYTE, KEY_ID);
    let forged = Command {
        key_id: KEY_ID.to_owned(),
        key_class: KeyClass::Routine,
        ..command
    };
    let bytes = sign_command(&forged, KEY_ID, &memory_signer(routine.signing_key))?;
    assert!(check(&agent.verifier, &bytes, START).is_err());
    Ok(())
}


#[test]
fn the_desktop_role_is_sensitive_for_a_minute_and_scoped_to_open_desktop_alone() -> Result<(), Box<dyn Error>> {
    assert_eq!(scope_of(Role::Desktop), BTreeSet::from(["open_desktop".to_owned()]));
    assert_eq!(DESKTOP_ACTIONS, ["open_desktop"]);
    assert_eq!(class_of(Role::Desktop), KeyClass::Sensitive);
    assert_eq!(lifetime_of(Role::Desktop), SENSITIVE_LIFETIME);
    assert_eq!(lifetime_of(Role::Desktop), ISSUE_LIFETIME_SECONDS);
    assert_eq!(Role::Desktop.to_string(), "commands.desktop_seed_file");
    Ok(())
}


#[tokio::test]
async fn the_sensitive_sequence_is_shared_by_update_policy_and_desktop() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let mut numbers = Vec::new();
    for action in [update_action(), policy_action(), desktop_action()] {
        numbers.push(decoded(&issue_one(&rig, action).await?)?.1.sequence);
    }
    assert_eq!(numbers, [FIRST_SEQUENCE, SECOND_SEQUENCE, THIRD_SEQUENCE]);
    Ok(())
}


#[tokio::test]
async fn an_absent_desktop_slot_refuses_open_desktop_only() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    rig.desktop = None;
    let (events, orders) = new_log();
    let refused = issue_logged(&rig, desktop_action(), &events, &orders).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::NoKey), "{refused}");
    assert_nothing_burnt(&mut rig, &orders).await;
    issue_logged(&rig, IssueAction::Ping, &events, &orders).await?;
    issue_logged(&rig, update_action(), &events, &orders).await?;
    issue_logged(&rig, policy_action(), &events, &orders).await?;
    assert_eq!(locked(&orders).len(), THIRD);
    Ok(())
}


#[tokio::test]
async fn an_invalid_desktop_payload_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let upper = DESKTOP_SESSION.to_uppercase();
    let hostile = [
        open("", "alice", SESSION_SECONDS),
        open("abc", "alice", SESSION_SECONDS),
        open(&upper, "alice", SESSION_SECONDS),
        open(&format!("{DESKTOP_SESSION}0"), "alice", SESSION_SECONDS),
        open(DESKTOP_SESSION, "-x", SESSION_SECONDS),
        open(DESKTOP_SESSION, "", SESSION_SECONDS),
        open(DESKTOP_SESSION, "alice", 0),
        open(DESKTOP_SESSION, "alice", MAX_DESKTOP_SECONDS + 1),
    ];
    let (events, orders) = new_log();
    for action in hostile {
        let refused = issue_logged(&rig, action.clone(), &events, &orders).await.err().ok_or("issued")?;
        assert!(matches!(&refused, IssueError::InvalidAction(_)), "{action:?}: {refused}");
    }
    assert!(drain(&mut rig.fake.statements).is_empty());
    assert!(locked(&orders).is_empty());
    issue_logged(&rig, open(DESKTOP_SESSION, "alice", 1), &events, &orders).await?;
    issue_logged(&rig, open(DESKTOP_SESSION, "alice", MAX_DESKTOP_SECONDS), &events, &orders).await?;
    Ok(())
}


#[tokio::test]
async fn an_issued_desktop_record_prints_no_seed() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let (events, orders) = new_log();
    issue_logged(&rig, desktop_action(), &events, &orders).await?;
    let text = format!("{:?} {:?}", locked(&events), rig.desktop.as_ref().map(|holder| holder.load_full()));
    [DESKTOP_SEED_BYTE, RELEASE_SEED_BYTE, POLICY_SEED_BYTE, SEED_BYTE]
        .iter()
        .for_each(|byte| assert!(!text.contains(&seed_hex(*byte)), "{text}"));
    Ok(())
}
