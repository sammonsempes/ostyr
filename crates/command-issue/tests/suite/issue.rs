use crate::support::{capture, drain, locked, logged, order_issuer_with, ping, rig, AGENT, KEY_ID, START, TENANT};
use agent_command::codec::{decode_exact, signing_message};
use agent_command::model::{Action, Command, Envelope, KeyClass};
use command_issue::error::IssueError;
use command_issue::issue::{action_of, check_agent_id, issued_of, sign_envelope, IssueAction, IssueRequest};
use command_issue::limits::{Limits, LIFETIME_SECONDS};
use data_encoding::HEXLOWER;
use ed25519_dalek::Signature;
use sha2::{Digest, Sha256};
use std::error::Error;


const WIDE_AGENT: usize = 200;


#[tokio::test]
async fn a_ping_is_signed_with_the_routine_key_and_the_digest_names_the_bytes() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let pair = rig.pairs.load_full();
    let (bytes, expires_at) = sign_envelope(&pair, &ping(AGENT), START, 1)?;
    assert_eq!(expires_at, START + LIFETIME_SECONDS);
    let envelope = decode_exact::<Envelope>(&bytes)?;
    let command = decode_exact::<Command>(&envelope.command)?;
    assert_eq!((command.tenant.as_str(), command.agent_id.as_str(), command.sequence), (TENANT, AGENT, 1));
    assert_eq!(
        (command.key_class, command.action.clone(), command.issued_at),
        (KeyClass::Routine, Action::Ping, START)
    );
    assert_eq!((command.key_id.as_str(), envelope.key_id.as_str()), (KEY_ID, KEY_ID));
    let signature = Signature::from_slice(&envelope.signature)?;
    pair.public_key.verify_strict(&signing_message(&envelope.command), &signature)?;
    let record = issued_of(&ping(AGENT), &bytes, 1, START, expires_at);
    assert_eq!(record.command_id, HEXLOWER.encode(&Sha256::digest(&bytes)));
    assert_eq!(action_of(&IssueAction::CollectStatus), Action::CollectStatus);
    Ok(())
}


#[tokio::test]
async fn hostile_agent_ids_and_tenants_are_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let long = "a".repeat(WIDE_AGENT);
    let ids = [
        "",
        "a/b",
        "..",
        ".",
        "a@b",
        "a:b",
        "a\0b",
        "-x",
        ".hidden",
        "a b",
        "a\n",
        "é",
        long.as_str(),
    ];
    ids.iter().try_for_each(|agent| {
        assert!(matches!(check_agent_id(agent), Err(IssueError::InvalidAgent)), "{agent:?}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    check_agent_id("agent-1_a.b")?;
    let hook = |_issued: &command_issue::issue::Issued| Ok(());
    let publish = |_order| -> command_issue::types::PublishFuture { Box::pin(async { Ok(()) }) };
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    for agent in ids {
        let refused = command_issue::order::issue_order(&issuer, &ping(agent)).await.err().ok_or("issued")?;
        assert!(matches!(refused, IssueError::InvalidAgent), "{refused}");
    }
    let bad_tenant = IssueRequest {
        tenant: "Bad Tenant",
        agent_id: AGENT,
        action: IssueAction::Ping,
    };
    let tenant = command_issue::order::issue_order(&issuer, &bad_tenant).await;
    assert!(matches!(tenant, Err(IssueError::InvalidTenant)));
    assert!(drain(&mut rig.fake.statements).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_envelope_expiry_overflow_is_a_range_error() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let pair = rig.pairs.load_full();
    let refused = sign_envelope(&pair, &ping(AGENT), u64::MAX, 1).err().ok_or("signed")?;
    assert!(matches!(refused, IssueError::Range));
    assert_eq!(Limits::default().max_unconfirmed, command_issue::limits::MAX_UNCONFIRMED);
    Ok(())
}


#[tokio::test]
async fn a_failing_rollback_is_logged() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig().await?;
    locked(&rig.script.failing).push(("INSERT INTO agent_command_sequences", "40001"));
    locked(&rig.script.failing).push(("ROLLBACK", "40001"));
    let hook = |_issued: &command_issue::issue::Issued| Ok(());
    let publish = |_order| -> command_issue::types::PublishFuture { Box::pin(async { Ok(()) }) };
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let refused = command_issue::order::issue_order(&issuer, &ping(AGENT)).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::Pg(_)), "{refused}");
    assert!(logged(&buffer).contains("command issue rollback failed"));
    Ok(())
}
