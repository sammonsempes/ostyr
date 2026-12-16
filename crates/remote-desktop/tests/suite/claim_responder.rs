use crate::claim_support::{
    audit_entries, build_claim, claim_for, issue_leaf, make_authority, new_env, parts, put_row, spec_for, state_of_row, Built, Env, Leaf, AGENT,
    ASSET, OTHER_AGENT, REPLY_SEED, ROW_SECONDS, SESSION_ONE, SESSION_TWO, SESSION_UNKNOWN, TENANT,
};
use crate::common::types::{Failure, TestResult};
use crate::common::{signing_key, NOW};
use crate::register_fake::execute;
use agent_command::desktop_claim::{open_grant, take_bytes, take_field, Consent, DIGEST_BYTES, ISSUED_AT_BYTES, REPLY_TAG};
use agent_command::error::{ClaimError, ReplyError, SealError};
use core_audit::error::AuditError;
use core_audit::model::Outcome;
use ed25519_dalek::Signature;
use futures_util::stream::iter;
use remote_desktop::claim_model::{
    ClaimContext, ClaimParts, ClaimPeer, Credentials, Incoming, Pair, Refusal, CLAIM_ACTION, CLAIM_REFUSED_ACTION, CLAIM_STATEMENT_SECONDS,
    MAX_CLAIMS_IN_FLIGHT,
};
use remote_desktop::claim_responder::{
    claim_consent, claim_context, claim_entry, claim_loop, claim_row, count_refusal, issue_reply, refusal_count, refusal_word, serve_claim,
    session_bytes, session_end_of,
};
use remote_desktop::credentials::{put, stored_count, take_once, wipe_at};
use remote_desktop::gate_model::MAX_SESSION_SECONDS;
use remote_desktop::model::{Envelope, RelayClaims, SESSION_SKEW_SECONDS};
use remote_desktop::register_model::{ConsentRule, ConsentWord, StoredState};
use remote_shell::store_model::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Barrier, Semaphore};


const SUBJECT: &str = "desktop.claim.acme.pc-1";


const HANG_SECONDS: u64 = 60;


const PAIR_COUNT: usize = 16;


const FAILED_FILL: fn(&mut [u8]) -> Result<(), getrandom::Error> = failing_fill;


const BAD_ASSET_ROW: usize = 2;


const SESSION_BYTES: usize = 16;


const PARALLEL: usize = 8;


const ZERO_BYTE: u8 = 0;


const UNCLAIMABLE: usize = 5;


const PAIR_PARTIES: usize = 2;


const THREE: usize = 3;


struct World {
    env: Env,
    ctx: ClaimContext,
    credentials: Arc<Credentials>,
    leaf: Leaf,
}


fn failing_fill(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn world_with(tweak: fn(&mut ClaimParts)) -> Result<World, Failure> {
    let env = new_env()?;
    let mut built = parts(&env)?;
    tweak(&mut built);
    let credentials = Arc::clone(&built.credentials);
    let leaf = issue_leaf(&env.authority, &spec_for(TENANT, AGENT))?;
    put_row(&env.fake, TENANT, SESSION_ONE, AGENT, ConsentRule::Required, StoredState::Requested)?;
    Ok(World {
        env,
        ctx: claim_context(built),
        credentials,
        leaf,
    })
}


fn untouched(_parts: &mut ClaimParts) {}


fn world() -> Result<World, Failure> {
    world_with(untouched)
}


fn claim_of(world: &World, session: &str) -> Result<Built, Failure> {
    build_claim(&claim_for(&world.leaf, session))
}


fn reasons(world: &World) -> Result<Vec<String>, Failure> {
    Ok(audit_entries(&world.env)?
        .iter()
        .filter_map(|entry| entry.parameters.get("reason").cloned())
        .collect())
}


fn all_outputs(world: &World) -> Result<String, Failure> {
    Ok(format!("{:?}", audit_entries(&world.env)?))
}


fn reply_parts(reply: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let (message, signature) = reply.split_at(reply.len() - agent_command::desktop_claim::REPLY_SIGNATURE_BYTES);
    let mut cursor = message.strip_prefix(REPLY_TAG).ok_or("tag")?;
    take_field(&mut cursor, 1, agent_command::desktop_claim::MAX_REPLY_KEY_ID_BYTES)?;
    take_bytes(&mut cursor, DIGEST_BYTES)?;
    take_field(&mut cursor, 1, agent_command::model::DESKTOP_SESSION_ID_HEX)?;
    take_bytes(&mut cursor, ISSUED_AT_BYTES)?;
    let sealed = take_field(&mut cursor, 1, agent_command::desktop_claim::MAX_SEALED_BYTES)?;
    Ok((sealed.to_vec(), [message, signature].concat()))
}


async fn expect_none(world: &World, payload: &[u8], word: &'static str) -> Result<(), Failure> {
    assert!(serve_claim(&world.ctx, SUBJECT, payload).await.is_none(), "{word}");
    assert_eq!(refusal_count(&world.ctx, word), 1, "{word}");
    assert_eq!(stored_count(&world.credentials), 0);
    Ok(())
}


#[tokio::test]
async fn a_valid_claim_gets_a_reply_the_agent_opens_and_the_store_holds_the_same_pair_once() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let reply = serve_claim(&world.ctx, SUBJECT, &built.payload).await.ok_or("no reply")?;
    let (sealed, _) = reply_parts(&reply)?;
    let grant = open_grant(&built.secret, &built.parsed, &sealed)?;
    let pair = take_once(&world.credentials, TENANT, SESSION_ONE).ok_or("no pair")?;
    assert_eq!(*pair.grant.device_token, *grant.device_token);
    assert_eq!(*pair.grant.password, *grant.password);
    assert!(take_once(&world.credentials, TENANT, SESSION_ONE).is_none());
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_ONE)?, Some(StoredState::Issued));
    let entries = audit_entries(&world.env)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries.first().map(|entry| entry.action.as_str()), Some(CLAIM_ACTION));
    assert_eq!(entries.first().map(|entry| entry.outcome), Some(Outcome::Success));
    assert!(!all_outputs(&world)?.contains(&*grant.password));
    assert!(!all_outputs(&world)?.contains(&*grant.device_token));
    Ok(())
}


#[tokio::test]
async fn the_device_token_ends_the_session_at_the_committed_row_not_at_a_caller_value() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    serve_claim(&world.ctx, SUBJECT, &built.payload).await.ok_or("no reply")?;
    let pair = take_once(&world.credentials, TENANT, SESSION_ONE).ok_or("no pair")?;
    let envelope: Envelope = postcard::from_bytes(&data_encoding::BASE64URL_NOPAD.decode(pair.grant.device_token.as_bytes())?)?;
    let signed: RelayClaims = postcard::from_bytes(&envelope.claims)?;
    let committed = {
        let rows = world.env.fake.rows.lock().map_err(|_poisoned| "poisoned")?;
        rows.iter()
            .find(|stored| stored.record.session_id == SESSION_ONE)
            .map(|stored| stored.record.live_until)
    };
    let expected = u64::try_from(committed.ok_or("no row")?)?;
    assert_eq!(signed.session_until, expected);
    assert_eq!(expected, NOW + u64::try_from(ROW_SECONDS)? + SESSION_SKEW_SECONDS);
    assert!(signed.session_until > signed.expires_at);
    Ok(())
}


#[test]
fn a_committed_session_end_outside_its_window_loses_the_session() -> TestResult {
    let latest = NOW + MAX_SESSION_SECONDS + SESSION_SKEW_SECONDS;
    assert_eq!(session_end_of(i64::try_from(NOW + 1)?, NOW)?, NOW + 1);
    assert_eq!(session_end_of(i64::try_from(latest)?, NOW)?, latest);
    [i64::try_from(NOW)?, i64::try_from(latest + 1)?, -1, 0, i64::MAX]
        .iter()
        .try_for_each(|value| {
            let refused = session_end_of(*value, NOW).err().ok_or("accepted")?;
            assert!(matches!(refused, Refusal::Register(_)));
            assert_eq!(refusal_word(&refused), "register");
            assert_eq!(refused.to_string(), "the register refused the statement");
            Ok::<(), Failure>(())
        })?;
    Ok(())
}


#[tokio::test]
async fn the_reply_is_signed_by_the_reply_key() -> TestResult {
    use ed25519_dalek::Verifier;
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let reply = serve_claim(&world.ctx, SUBJECT, &built.payload).await.ok_or("no reply")?;
    let (message, signature) = reply.split_at(reply.len() - agent_command::desktop_claim::REPLY_SIGNATURE_BYTES);
    let key = signing_key(REPLY_SEED).verifying_key();
    key.verify(message, &Signature::from_slice(signature)?)?;
    Ok(())
}


#[tokio::test]
async fn refusals_before_the_register_get_no_reply_one_count_and_one_audit_each() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let oversized = vec![ZERO_BYTE; agent_command::desktop_claim::MAX_DESKTOP_CLAIM_BYTES + 1];
    expect_none(&world, &oversized, "size").await?;
    expect_none(&world, built.payload.get(..SESSION_BYTES).ok_or("short")?, "grammar").await?;
    let other = make_authority()?;
    let stranger = issue_leaf(&other, &spec_for(TENANT, AGENT))?;
    let foreign = build_claim(&claim_for(&stranger, SESSION_ONE))?;
    expect_none(&world, &foreign.payload, "chain").await?;
    assert_eq!(reasons(&world)?, vec!["size", "grammar", "chain"]);
    assert_eq!(world.env.fake.statements.load(Ordering::SeqCst), 0);
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_ONE)?, Some(StoredState::Requested));
    let entries = audit_entries(&world.env)?;
    assert!(entries
        .iter()
        .all(|entry| entry.action == CLAIM_REFUSED_ACTION && entry.outcome == Outcome::Denied));
    assert_eq!(
        entries
            .get(THREE - 1)
            .and_then(|entry| entry.parameters.get("session_id"))
            .map(String::as_str),
        Some(SESSION_ONE)
    );
    assert!(entries.first().is_some_and(|entry| !entry.parameters.contains_key("session_id")));
    Ok(())
}


#[tokio::test]
async fn a_bad_subject_is_counted_and_not_audited() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    assert!(serve_claim(&world.ctx, "desktop.claim.acme", &built.payload).await.is_none());
    assert_eq!(refusal_count(&world.ctx, "subject"), 1);
    assert!(audit_entries(&world.env)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn rows_that_cannot_be_claimed_give_nothing() -> TestResult {
    let world = world()?;
    put_row(
        &world.env.fake,
        "globex",
        SESSION_TWO,
        AGENT,
        ConsentRule::Required,
        StoredState::Requested,
    )?;
    let missing = claim_of(&world, SESSION_UNKNOWN)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &missing.payload).await.is_none());
    let foreign_tenant = claim_of(&world, SESSION_TWO)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &foreign_tenant.payload).await.is_none());
    for (index, state) in [StoredState::Issued, StoredState::Closed, StoredState::Refused].iter().enumerate() {
        let session = format!("{:032x}", index + THREE * PARALLEL);
        put_row(&world.env.fake, TENANT, &session, AGENT, ConsentRule::Required, *state)?;
        let built = claim_of(&world, &session)?;
        assert!(serve_claim(&world.ctx, SUBJECT, &built.payload).await.is_none());
    }
    assert_eq!(refusal_count(&world.ctx, "not_claimable"), u64::try_from(UNCLAIMABLE)?);
    assert_eq!(stored_count(&world.credentials), 0);
    Ok(())
}


#[tokio::test]
async fn a_row_of_another_agent_gives_nothing() -> TestResult {
    let world = world()?;
    put_row(
        &world.env.fake,
        TENANT,
        SESSION_TWO,
        OTHER_AGENT,
        ConsentRule::Required,
        StoredState::Requested,
    )?;
    let built = claim_of(&world, SESSION_TWO)?;
    expect_none(&world, &built.payload, "not_claimable").await?;
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_TWO)?, Some(StoredState::Requested));
    Ok(())
}


#[tokio::test]
async fn consent_not_required_against_a_required_row_refuses_the_session() -> TestResult {
    let world = world()?;
    let mut spec = claim_for(&world.leaf, SESSION_ONE);
    spec.consent = Consent::NotRequired;
    let built = build_claim(&spec)?;
    expect_none(&world, &built.payload, "consent").await?;
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_ONE)?, Some(StoredState::Refused));
    Ok(())
}


#[tokio::test]
async fn consent_not_required_is_enough_for_a_not_required_row() -> TestResult {
    let world = world()?;
    put_row(
        &world.env.fake,
        TENANT,
        SESSION_TWO,
        AGENT,
        ConsentRule::NotRequired,
        StoredState::Requested,
    )?;
    let mut spec = claim_for(&world.leaf, SESSION_TWO);
    spec.consent = Consent::NotRequired;
    let built = build_claim(&spec)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built.payload).await.is_some());
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_TWO)?, Some(StoredState::Issued));
    assert_eq!(claim_consent(Consent::NotRequired), ConsentWord::Missing);
    assert_eq!(claim_consent(Consent::Granted), ConsentWord::Accepted);
    Ok(())
}


#[tokio::test]
async fn two_concurrent_claims_for_one_row_get_one_reply_and_a_replay_gets_none() -> TestResult {
    let barrier = Arc::new(Barrier::new(PAIR_PARTIES));
    let env = new_env()?;
    let mut built = parts(&env)?;
    let fake = Arc::clone(&env.fake);
    let gate = Arc::clone(&barrier);
    built.store = Box::new(move |scope, statement| {
        let (shared, wait) = (Arc::clone(&fake), Arc::clone(&gate));
        Box::pin(async move {
            wait.wait().await;
            execute(shared, scope, statement).await
        })
    });
    put_row(&env.fake, TENANT, SESSION_ONE, AGENT, ConsentRule::Required, StoredState::Requested)?;
    let leaf = issue_leaf(&env.authority, &spec_for(TENANT, AGENT))?;
    let ctx = claim_context(built);
    let first = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    let second = build_claim(&claim_for(&leaf, SESSION_ONE))?;
    let (one, two) = tokio::join!(serve_claim(&ctx, SUBJECT, &first.payload), serve_claim(&ctx, SUBJECT, &second.payload));
    assert_eq!(usize::from(one.is_some()) + usize::from(two.is_some()), 1);
    let replay = tokio::time::timeout(Duration::from_secs(HANG_SECONDS), async {
        let again = serve_claim(&ctx, SUBJECT, &first.payload);
        let release = barrier.wait();
        tokio::join!(again, release).0
    })
    .await?;
    assert!(replay.is_none());
    Ok(())
}


fn failing_store(parts: &mut ClaimParts) {
    parts.store = Box::new(|_scope, _statement| Box::pin(async { Err(remote_shell::error::StoreError::BadRow { column: "x" }) }));
}


#[tokio::test]
async fn a_failing_commit_gives_no_reply_and_no_pair() -> TestResult {
    let world = world_with(failing_store)?;
    let built = claim_of(&world, SESSION_ONE)?;
    expect_none(&world, &built.payload, "store").await?;
    Ok(())
}


fn garbage_store(rows: Vec<Vec<Cell>>) -> impl Fn(&mut ClaimParts) {
    move |parts: &mut ClaimParts| {
        let held = rows.clone();
        parts.store = Box::new(move |_scope, _statement| {
            let answer = held.clone();
            Box::pin(async move { Ok(answer) })
        });
    }
}


#[tokio::test]
async fn a_store_that_answers_garbage_never_issues() -> TestResult {
    let cases: Vec<(Vec<Vec<Cell>>, &'static str)> = vec![
        (Vec::new(), "not_claimable"),
        (vec![vec![Cell::Text("weird".to_owned()), Cell::Text(ASSET.to_owned())]], "register"),
        (
            vec![vec![Cell::Text("requested".to_owned()), Cell::Text(ASSET.to_owned())]],
            "not_claimable",
        ),
        (vec![vec![Cell::Text("closed".to_owned()), Cell::Text(ASSET.to_owned())]], "not_claimable"),
        (vec![vec![Cell::Text("issued".to_owned())]], "register"),
        (vec![vec![Cell::Text("refused".to_owned()), Cell::Text(ASSET.to_owned())]], "consent"),
    ];
    assert!(cases.len() > BAD_ASSET_ROW);
    for (rows, word) in cases {
        let env = new_env()?;
        let mut built = parts(&env)?;
        garbage_store(rows)(&mut built);
        let ctx = claim_context(built);
        let leaf = issue_leaf(&env.authority, &spec_for(TENANT, AGENT))?;
        let claim = build_claim(&claim_for(&leaf, SESSION_ONE))?;
        assert!(serve_claim(&ctx, SUBJECT, &claim.payload).await.is_none());
        assert_eq!(refusal_count(&ctx, word), 1, "{word}");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_slow_database_is_cut_at_the_statement_timeout() -> TestResult {
    let world = world_with(|parts| parts.store = Box::new(|_scope, _statement| Box::pin(std::future::pending())))?;
    let built = claim_of(&world, SESSION_ONE)?;
    let started = tokio::time::Instant::now();
    expect_none(&world, &built.payload, "timeout").await?;
    assert_eq!(started.elapsed(), Duration::from_secs(CLAIM_STATEMENT_SECONDS));
    Ok(())
}


#[tokio::test]
async fn a_reply_that_fails_to_publish_leaves_the_row_issued_and_a_second_claim_gets_nothing() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let published = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&published);
    let incoming = Incoming {
        subject: SUBJECT.to_owned(),
        payload: built.payload.clone(),
        respond: Box::new(move |_reply| {
            counter.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err("publish failed".into()) })
        }),
    };
    claim_loop(&world.ctx, iter(vec![incoming])).await;
    assert_eq!(published.load(Ordering::SeqCst), 1);
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_ONE)?, Some(StoredState::Issued));
    assert!(serve_claim(&world.ctx, SUBJECT, &built.payload).await.is_none());
    Ok(())
}


#[tokio::test]
async fn the_loop_publishes_one_reply_per_request_and_counts_bad_subjects() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&sent);
    let good = Incoming {
        subject: SUBJECT.to_owned(),
        payload: built.payload.clone(),
        respond: Box::new(move |reply| {
            if let Ok(mut held) = sink.lock() {
                held.push(reply);
            }
            Box::pin(async { Ok(()) })
        }),
    };
    let bad = Incoming {
        subject: "nope".to_owned(),
        payload: built.payload,
        respond: Box::new(|_reply| Box::pin(async { Ok(()) })),
    };
    claim_loop(&world.ctx, iter(vec![good, bad])).await;
    assert_eq!(sent.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    assert_eq!(refusal_count(&world.ctx, "subject"), 1);
    Ok(())
}


#[tokio::test]
async fn claims_over_the_cap_are_dropped_with_no_database_call_and_served_after_the_release() -> TestResult {
    let entered = Arc::new(Semaphore::new(0));
    let release = Arc::new(Semaphore::new(0));
    let env = new_env()?;
    let mut built = parts(&env)?;
    let (fake, seen, held) = (Arc::clone(&env.fake), Arc::clone(&entered), Arc::clone(&release));
    built.store = Box::new(move |scope, statement| {
        let (shared, seen_now, held_now) = (Arc::clone(&fake), Arc::clone(&seen), Arc::clone(&held));
        Box::pin(async move {
            seen_now.add_permits(1);
            held_now
                .acquire()
                .await
                .map_err(|_closed| remote_shell::error::StoreError::BadRow { column: "closed" })?
                .forget();
            execute(shared, scope, statement).await
        })
    });
    let ctx = claim_context(built);
    let sessions: Vec<String> = (0..=MAX_CLAIMS_IN_FLIGHT).map(|index| format!("{:032x}", index + 1)).collect();
    sessions.iter().try_for_each(|session| {
        put_row(
            &env.fake,
            TENANT,
            session,
            &format!("pc-{session}"),
            ConsentRule::Required,
            StoredState::Requested,
        )
    })?;
    let leaves: Vec<Leaf> = sessions
        .iter()
        .map(|session| issue_leaf(&env.authority, &spec_for(TENANT, &format!("pc-{session}"))))
        .collect::<Result<_, _>>()?;
    let incoming: Vec<Incoming> = sessions
        .iter()
        .zip(&leaves)
        .map(|(session, own)| -> Result<Incoming, Failure> {
            let mut spec = claim_for(own, session);
            spec.agent = format!("pc-{session}");
            Ok(Incoming {
                subject: format!("desktop.claim.{TENANT}.pc-{session}"),
                payload: build_claim(&spec)?.payload,
                respond: Box::new(|_reply| Box::pin(async { Ok(()) })),
            })
        })
        .collect::<Result<_, _>>()?;
    tokio::time::timeout(Duration::from_secs(HANG_SECONDS), async {
        let driver = async {
            entered.acquire_many(u32::try_from(MAX_CLAIMS_IN_FLIGHT)?).await?.forget();
            assert_eq!(refusal_count(&ctx, "cap"), 1);
            assert_eq!(entered.available_permits(), 0);
            release.add_permits(MAX_CLAIMS_IN_FLIGHT);
            Ok::<(), Failure>(())
        };
        let (_, outcome) = tokio::join!(claim_loop(&ctx, iter(incoming)), driver);
        outcome
    })
    .await??;
    assert_eq!(env.fake.statements.load(Ordering::SeqCst), MAX_CLAIMS_IN_FLIGHT);
    assert_eq!(ctx.permits.available_permits(), MAX_CLAIMS_IN_FLIGHT);
    Ok(())
}


#[tokio::test]
async fn a_missing_peer_or_a_peer_of_another_agent_gives_no_reply_and_the_row_stays_issued() -> TestResult {
    let world = world_with(|parts| parts.peers = Box::new(|_tenant, _asset| None))?;
    let built = claim_of(&world, SESSION_ONE)?;
    expect_none(&world, &built.payload, "peer").await?;
    assert_eq!(state_of_row(&world.env.fake, TENANT, SESSION_ONE)?, Some(StoredState::Issued));
    let other = world_with(|parts| {
        parts.peers = Box::new(|_tenant, _asset| {
            Some(ClaimPeer {
                agent_id: "pc-9".to_owned(),
                peer: "123456789".to_owned(),
            })
        });
    })?;
    let second = claim_of(&other, SESSION_ONE)?;
    expect_none(&other, &second.payload, "peer").await?;
    Ok(())
}


#[tokio::test]
async fn failing_dependencies_give_no_reply_and_no_pair() -> TestResult {
    let broken_fill = world_with(|parts| parts.fill = FAILED_FILL)?;
    let built = claim_of(&broken_fill, SESSION_ONE)?;
    expect_none(&broken_fill, &built.payload, "issue").await?;
    let broken_signer = world_with(|parts| parts.reply_signer = Box::new(|_message| Err("no key".into())))?;
    let signed = claim_of(&broken_signer, SESSION_ONE)?;
    expect_none(&broken_signer, &signed.payload, "reply").await?;
    let broken_audit = world_with(|parts| {
        parts.audit = Box::new(|_entry| Err(AuditError::Io(std::io::Error::other("full"))));
    })?;
    let audited = claim_of(&broken_audit, SESSION_ONE)?;
    expect_none(&broken_audit, &audited.payload, "audit").await?;
    Ok(())
}


#[tokio::test]
async fn a_claim_key_of_low_order_cannot_be_sealed() -> TestResult {
    let world = world()?;
    let mut spec = claim_for(&world.leaf, SESSION_ONE);
    spec.claim_key = Some(vec![0; agent_command::desktop_claim::CLAIM_KEY_BYTES]);
    let built = build_claim(&spec)?;
    expect_none(&world, &built.payload, "seal").await?;
    Ok(())
}


#[tokio::test]
async fn a_full_credential_store_gives_no_reply() -> TestResult {
    let world = world()?;
    (0..PAIR_COUNT).try_for_each(|index| -> Result<(), Failure> {
        let session = format!("{:032x}", index + PARALLEL * PARALLEL);
        let pair = Pair {
            grant: agent_command::desktop_claim::Grant {
                device_token: zeroize::Zeroizing::new("token".to_owned()),
                password: zeroize::Zeroizing::new("password".to_owned()),
            },
            wipe_at: wipe_at(NOW + PARALLEL as u64),
        };
        put(&world.credentials, TENANT, &session, pair, NOW)?;
        Ok(())
    })?;
    let built = claim_of(&world, SESSION_ONE)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built.payload).await.is_none());
    assert_eq!(refusal_count(&world.ctx, "full"), 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_refusal_audit_changes_nothing_else() -> TestResult {
    let world = world_with(|parts| parts.audit = Box::new(|_entry| Err(AuditError::Io(std::io::Error::other("full")))))?;
    expect_none(&world, &[0, 1], "grammar").await?;
    Ok(())
}


#[test]
fn small_helpers_are_pinned() -> TestResult {
    assert_eq!(session_bytes(SESSION_ONE)?.len(), SESSION_BYTES);
    assert!(matches!(session_bytes("zz"), Err(Refusal::Grammar(ClaimError::SessionId))));
    assert!(matches!(
        session_bytes(&"g".repeat(agent_command::model::DESKTOP_SESSION_ID_HEX)),
        Err(Refusal::Grammar(_))
    ));
    let words = [
        refusal_word(&Refusal::Seal(SealError::Seal)),
        refusal_word(&Refusal::Reply(ReplyError::Signer)),
        refusal_word(&Refusal::Full),
        refusal_word(&Refusal::Revoked),
        refusal_word(&Refusal::Identity),
        refusal_word(&Refusal::Signature),
        refusal_word(&Refusal::Window),
        refusal_word(&Refusal::SessionId("x".parse::<u8>().err().ok_or("parsed")?)),
    ];
    assert_eq!(
        words,
        ["seal", "reply", "full", "revoked", "identity", "signature", "window", "session_id"]
    );
    Ok(())
}


#[tokio::test]
async fn the_row_statement_and_the_reply_builder_are_reachable_directly() -> TestResult {
    let world = world()?;
    let built = claim_of(&world, SESSION_ONE)?;
    let checked = remote_desktop::claim_check::check_claim(
        &world.ctx.verification,
        &remote_desktop::claim_check::parse_subject(SUBJECT)?,
        &built.payload,
        NOW,
    )?;
    let claimed = claim_row(&world.ctx, &checked, NOW).await?;
    assert_eq!(claimed.asset, ASSET);
    assert!(issue_reply(&world.ctx, &checked, &claimed, NOW).is_ok());
    count_refusal(&world.ctx, "x");
    assert_eq!(refusal_count(&world.ctx, "x"), 1);
    assert_eq!(refusal_count(&world.ctx, "never"), 0);
    let entry = claim_entry(&checked.subject, None, CLAIM_ACTION, Outcome::Success, "r");
    assert_eq!(entry.target, "none");
    Ok(())
}
