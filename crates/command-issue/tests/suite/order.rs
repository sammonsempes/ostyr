use crate::support::{
    capture, count_of, drain, failing_hook, locked, logged, order_issuer_with, request, rig, Rig, AGENT, HANG_GUARD, SECOND, SEED_BYTE, START, TENANT,
};
use crate::types::{Events, Orders};
use agent_command::codec::decode_exact;
use agent_command::model::{Action, Command, Envelope, KeyClass};
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::issue::{IssueAction, IssueRequest, Issued};
use command_issue::limits::Limits;
use command_issue::order::{
    check_order_size, check_order_target, issue_order, order_message_id, order_subject, Order, PublishRefusal, MAX_ORDER_BYTES,
};
use command_issue::types::{HookFn, PublishFuture};
use core_pg::connect::connect;
use std::error::Error;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;
use tokio::time::timeout;


const TINY_ORDER: usize = 10;


const SMALL_GAP: u64 = 3;


const EFFECT_STEPS: usize = 3;


const SEED_REPEATS: usize = 8;


const SAMPLE_SEQUENCE: u64 = 7;


const REFUSED_ISSUES: usize = 3;


pub fn recording(event_log: &Events, order_log: &Orders, verdict: Result<(), PublishRefusal>) -> impl Fn(Order) -> PublishFuture + Send + Sync {
    let events = Arc::clone(event_log);
    let orders = Arc::clone(order_log);
    move |order: Order| {
        locked(&events).push("publish".to_owned());
        locked(&orders).push(order);
        Box::pin(async move { verdict })
    }
}


pub fn new_log() -> (Events, Orders) {
    (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())))
}


pub fn logging_hook(event_log: &Events) -> impl Fn(&Issued) -> Result<(), agent_command::types::BoxError> + Send + Sync {
    let events = Arc::clone(event_log);
    move |_issued: &Issued| {
        locked(&events).push("hook".to_owned());
        Ok(())
    }
}


pub fn log_commits(rig: &Rig, event_log: &Events) {
    let events = Arc::clone(event_log);
    *locked(&rig.script.on_commit) = Some(Arc::new(move || locked(&events).push("commit".to_owned())));
}


pub fn ping_for<'a>(tenant: &'a str, agent: &'a str) -> IssueRequest<'a> {
    IssueRequest {
        tenant,
        agent_id: agent,
        action: IssueAction::Ping,
    }
}


pub fn names(events: &Events) -> Vec<String> {
    locked(events).clone()
}


#[tokio::test]
async fn the_order_is_key_hook_commit_then_publish_and_carries_a_routine_envelope() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    log_commits(&rig, &events);
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let first = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await?;
    let second = issue_order(&issuer, &request(AGENT, IssueAction::CollectStatus)).await?;
    assert_eq!((first.sequence, second.sequence), (1, SECOND));
    assert_eq!(names(&events), ["hook", "commit", "publish", "hook", "commit", "publish"]);
    let sent = locked(&orders).clone();
    let subjects: Vec<&str> = sent.iter().map(|order| order.subject.as_str()).collect();
    let identifiers: Vec<&str> = sent.iter().map(|order| order.message_id.as_str()).collect();
    assert_eq!(subjects, ["orders.acme.agent1", "orders.acme.agent1"]);
    assert_eq!(identifiers, ["acme:agent1:routine:1", "acme:agent1:routine:2"]);
    let actions: Vec<Action> = sent
        .iter()
        .map(|order| {
            let envelope = decode_exact::<Envelope>(&order.payload)?;
            let command = decode_exact::<Command>(&envelope.command)?;
            assert_eq!(command.key_class, KeyClass::Routine);
            assert!(order.payload.len() <= MAX_ORDER_BYTES);
            Ok::<Action, Box<dyn Error>>(command.action)
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(actions, [Action::Ping, Action::CollectStatus]);
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "pg_advisory_lock"), usize::try_from(SECOND)?);
    assert_eq!(count_of(&statements, "pg_advisory_unlock"), usize::try_from(SECOND)?);
    assert_eq!(
        count_of(&statements, "pg_advisory_xact_lock(hashtextextended('command-issue/' || $1::text || '@'"),
        0
    );
    assert_eq!(count_of(&statements, "ROLLBACK"), 0);
    Ok(())
}


#[tokio::test]
async fn a_hook_error_refuses_with_no_commit_and_no_publish_and_releases_the_lock() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    log_commits(&rig, &events);
    let publish = recording(&events, &orders, Ok(()));
    let issuer = order_issuer_with(&rig, &rig.client, &failing_hook, &publish);
    let refused = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::Hook(_)), "{refused}");
    assert!(names(&events).is_empty());
    assert!(locked(&orders).is_empty());
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "ROLLBACK"), 1);
    assert_eq!(count_of(&statements, "COMMIT"), 0);
    assert_eq!(count_of(&statements, "pg_advisory_unlock"), 1);
    assert!(!*locked(&rig.script.session_held));
    Ok(())
}


#[tokio::test]
async fn a_publish_error_after_the_commit_carries_the_record_and_the_number_stays_burnt() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    log_commits(&rig, &events);
    let hook = logging_hook(&events);
    let refusals = [
        PublishRefusal::Full,
        PublishRefusal::Unavailable,
        PublishRefusal::TimedOut,
        PublishRefusal::Unconfirmed,
        PublishRefusal::Duplicate,
    ];
    for (index, refusal) in refusals.into_iter().enumerate() {
        let publish = recording(&events, &orders, Err(refusal));
        let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
        let failed = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await.err().ok_or("issued")?;
        let expected = u64::try_from(index)? + 1;
        let matched = matches!(&failed, IssueError::Publish { issued, refusal: carried }
            if issued.sequence == expected && *carried == refusal && issued.agent_id == AGENT);
        assert!(matched, "{failed}");
    }
    let publish = recording(&events, &orders, Ok(()));
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let next = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await?;
    assert_eq!(next.sequence, u64::try_from(refusals.len())? + 1);
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "ROLLBACK"), 0);
    assert_eq!(count_of(&statements, "pg_advisory_unlock"), refusals.len() + 1);
    let log = names(&events);
    assert_eq!(log.get(..EFFECT_STEPS).ok_or("short log")?, ["hook", "commit", "publish"]);
    Ok(())
}


#[tokio::test]
async fn the_publish_refusal_texts_are_fixed_and_the_error_holds_no_key_material() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Err(PublishRefusal::Unconfirmed));
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let failed = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await.err().ok_or("issued")?;
    let text = format!("{failed} {failed:?}");
    let seed = format!("{SEED_BYTE:02x}").repeat(SEED_REPEATS);
    assert!(!text.contains(&seed), "{text}");
    assert!(text.contains("may have been stored"));
    assert!(std::error::Error::source(&failed).is_some());
    Ok(())
}


#[tokio::test]
async fn a_target_that_would_build_another_subject_is_refused_before_any_statement() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    let issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    let bad = ["a.b", "*", ">", "a b", "-x", ".x", "", "a\tb", "a\nb", "a:b", "é"];
    for text in bad {
        let agent = issue_order(&issuer, &ping_for(TENANT, text)).await.err().ok_or("agent issued")?;
        assert!(matches!(agent, IssueError::InvalidAgent), "agent {text:?}: {agent}");
        assert!(check_order_target(TENANT, text).is_err());
        let tenant = issue_order(&issuer, &ping_for(text, AGENT)).await.err().ok_or("tenant issued")?;
        assert!(
            matches!(tenant, IssueError::InvalidTenant | IssueError::Pg(_)),
            "tenant {text:?}: {tenant}"
        );
        assert!(check_order_target(text, AGENT).is_err());
    }
    let dotted = check_order_target("a.b", "c").err().ok_or("dotted tenant")?;
    assert!(matches!(dotted, IssueError::InvalidTenant), "{dotted}");
    let dotted_agent = check_order_target("a", "b.c").err().ok_or("dotted agent")?;
    assert!(matches!(dotted_agent, IssueError::InvalidAgent), "{dotted_agent}");
    check_order_target("acme-1_x", "agent_1-b")?;
    assert!(locked(&orders).is_empty());
    assert!(drain(&mut rig.fake.statements).is_empty());
    assert_eq!(order_subject("acme", "agent1"), "orders.acme.agent1");
    assert_eq!(
        order_message_id("acme", "agent1", KeyClass::Routine, SAMPLE_SEQUENCE),
        "acme:agent1:routine:7"
    );
    Ok(())
}


#[tokio::test]
async fn the_size_bound_is_exact_and_refuses_before_the_hook_and_the_commit() -> Result<(), Box<dyn Error>> {
    check_order_size(&vec![0; MAX_ORDER_BYTES], MAX_ORDER_BYTES)?;
    let over = check_order_size(&vec![0; MAX_ORDER_BYTES + 1], MAX_ORDER_BYTES).err().ok_or("accepted")?;
    assert!(matches!(over, IssueError::OrderTooLarge), "{over}");
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    log_commits(&rig, &events);
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    let mut issuer = order_issuer_with(&rig, &rig.client, &hook, &publish);
    issuer.max_order_bytes = TINY_ORDER;
    let refused = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await.err().ok_or("issued")?;
    assert!(matches!(refused, IssueError::OrderTooLarge), "{refused}");
    assert!(names(&events).is_empty());
    let statements = drain(&mut rig.fake.statements);
    assert_eq!((count_of(&statements, "COMMIT"), count_of(&statements, "ROLLBACK")), (0, 1));
    Ok(())
}


#[tokio::test]
async fn refusals_before_the_allocation_burn_nothing() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    rig.keys.keys.iter_mut().for_each(|(_, key)| key.revoked = true);
    let key = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(key, IssueError::KeyUnusable(KeyRefusal::Revoked)), "{key}");
    rig.keys.keys.iter_mut().for_each(|(_, trusted)| trusted.revoked = false);
    rig.limits = Limits {
        max_unconfirmed: SMALL_GAP,
        max_agents: 1,
    };
    *locked(&rig.script.row) = Some((i64::try_from(SMALL_GAP)?, 0));
    let gap = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(gap, IssueError::SequenceGap), "{gap}");
    *locked(&rig.script.row) = None;
    rig.script.count.store(1, Ordering::SeqCst);
    let cap = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(cap, IssueError::AgentLimit), "{cap}");
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "INSERT INTO agent_command_sequences"), 0);
    assert_eq!(count_of(&statements, "pg_advisory_unlock"), REFUSED_ISSUES);
    assert!(names(&events).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_failed_commit_rolls_back_and_nothing_is_published() -> Result<(), Box<dyn Error>> {
    let mut rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    locked(&rig.script.failing).push(("COMMIT", "40001"));
    let refused = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(refused, IssueError::Pg(_)), "{refused}");
    assert!(locked(&orders).is_empty());
    let statements = drain(&mut rig.fake.statements);
    assert_eq!(count_of(&statements, "ROLLBACK"), 1);
    assert_eq!(count_of(&statements, "pg_advisory_unlock"), 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_lock_or_begin_refuses_and_a_failed_unlock_is_logged() -> Result<(), Box<dyn Error>> {
    let (dispatch, buffer) = capture();
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig().await?;
    let (events, orders) = new_log();
    let hook = logging_hook(&events);
    let publish = recording(&events, &orders, Ok(()));
    locked(&rig.script.failing).push(("pg_advisory_lock", "57014"));
    let lock = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(lock, IssueError::Pg(_)), "{lock}");
    locked(&rig.script.failing).clear();
    locked(&rig.script.failing).push(("BEGIN", "57014"));
    let begin = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping))
        .await
        .err()
        .ok_or("issued")?;
    assert!(matches!(begin, IssueError::Pg(_)), "{begin}");
    locked(&rig.script.failing).clear();
    locked(&rig.script.failing).push(("pg_advisory_unlock", "57014"));
    let issued = issue_order(&order_issuer_with(&rig, &rig.client, &hook, &publish), &request(AGENT, IssueAction::Ping)).await?;
    assert_eq!(issued.sequence, 1);
    assert!(logged(&buffer).contains("command order unlock failed"));
    assert!(locked(&orders).len() == 1);
    Ok(())
}


#[tokio::test]
async fn a_publish_that_never_answers_leaves_the_issue_pending_and_the_deadline_is_the_publishers() -> Result<(), Box<dyn Error>> {
    let rig = rig().await?;
    let entered = Arc::new(Notify::new());
    let signal = Arc::clone(&entered);
    let publish = move |_order: Order| -> PublishFuture {
        signal.notify_one();
        Box::pin(std::future::pending())
    };
    let hook: &HookFn = &|_issued: &Issued| Ok(());
    let issuer = order_issuer_with(&rig, &rig.client, hook, &publish);
    let finished = AtomicBool::new(false);
    let pending = async {
        let outcome = issue_order(&issuer, &request(AGENT, IssueAction::Ping)).await;
        finished.store(true, Ordering::SeqCst);
        outcome
    };
    let reached = tokio::select! {
        _outcome = pending => "finished",
        () = entered.notified() => "entered",
        () = tokio::time::sleep(HANG_GUARD) => "never reached",
    };
    assert_eq!(reached, "entered");
    assert!(!finished.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_lock_spans_the_publish_so_the_stream_order_is_the_sequence_order() -> Result<(), Box<dyn Error>> {
    let rig = Arc::new(rig().await?);
    let second_client = connect(&rig.settings).await?;
    let entered = Arc::new(Notify::new());
    let go = Arc::new(Notify::new());
    let sent: Orders = Arc::new(Mutex::new(Vec::new()));
    let (entered_in, go_in, sent_in) = (Arc::clone(&entered), Arc::clone(&go), Arc::clone(&sent));
    let gated = move |order: Order| -> PublishFuture {
        let (entered_now, go_now, sent_now) = (Arc::clone(&entered_in), Arc::clone(&go_in), Arc::clone(&sent_in));
        Box::pin(async move {
            let first = locked(&sent_now).is_empty();
            if first {
                entered_now.notify_one();
                go_now.notified().await;
            }
            locked(&sent_now).push(order);
            Ok(())
        })
    };
    let publish = Arc::new(gated);
    let first_rig = Arc::clone(&rig);
    let first_publish = Arc::clone(&publish);
    let first = tokio::spawn(async move {
        let hook: &HookFn = &|_issued: &Issued| Ok(());
        issue_order(
            &order_issuer_with(&first_rig, &first_rig.client, hook, first_publish.as_ref()),
            &request(AGENT, IssueAction::Ping),
        )
        .await
    });
    timeout(HANG_GUARD, entered.notified()).await?;
    let second_rig = Arc::clone(&rig);
    let second_publish = Arc::clone(&publish);
    let mut second = tokio::spawn(async move {
        let hook: &HookFn = &|_issued: &Issued| Ok(());
        issue_order(
            &order_issuer_with(&second_rig, &second_client, hook, second_publish.as_ref()),
            &request(AGENT, IssueAction::Ping),
        )
        .await
    });
    let waited = tokio::select! {
        () = rig.script.waiting.notified() => true,
        _finished = &mut second => false,
        () = tokio::time::sleep(HANG_GUARD) => false,
    };
    assert!(waited, "the second issue did not wait for the lock");
    assert!(locked(&sent).is_empty());
    go.notify_one();
    let issued_first = timeout(HANG_GUARD, first).await???;
    let issued_second = timeout(HANG_GUARD, second).await???;
    assert_eq!((issued_first.sequence, issued_second.sequence), (1, SECOND));
    let identifiers: Vec<String> = locked(&sent).iter().map(|order| order.message_id.clone()).collect();
    assert_eq!(identifiers, ["acme:agent1:routine:1", "acme:agent1:routine:2"]);
    assert_eq!(START, rig.now.load(Ordering::SeqCst));
    Ok(())
}


#[test]
fn a_routine_and_a_sensitive_order_with_one_sequence_have_distinct_message_ids() -> Result<(), Box<dyn Error>> {
    let routine = order_message_id("acme", "agent1", KeyClass::Routine, SAMPLE_SEQUENCE);
    let sensitive = order_message_id("acme", "agent1", KeyClass::Sensitive, SAMPLE_SEQUENCE);
    assert_ne!(routine, sensitive);
    assert_eq!(sensitive, "acme:agent1:sensitive:7");
    assert_eq!(routine, order_message_id("acme", "agent1", KeyClass::Routine, SAMPLE_SEQUENCE));
    assert_ne!(routine, order_message_id("acme", "agent1", KeyClass::Routine, SAMPLE_SEQUENCE + 1));
    Ok(())
}
