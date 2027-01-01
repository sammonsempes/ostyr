use crate::fake::{set_mode, Mode};
use crate::support::{
    audit_entries, build_claim, claim_for, constant_fill, failing_fill, issue_leaf, new_env, parts, put_row, row_of, shell_keys, spec_for, Built,
    Env, Leaf, AGENT, FILL_BYTE, KEY_ID, NOW, OTHER_AGENT, OTHER_TENANT, SESSION, SESSION_TWO, TENANT,
};
use crate::types::{TestError, TestResult};
use agent_command::shell_claim::{check_shell_reply, open_secret, ShellReplyExpectation};
use agent_command::shell_frame::{open, open_channel, seal, Message, Outgoing, Role};
use core_audit::error::AuditError;
use core_audit::model::Outcome;
use futures_util::stream;
use remote_shell::claim_check::check_claim;
use remote_shell::claim_model::{
    ClaimContext, ClaimParts, Incoming, Refusal, COUNT_CLAIMS, COUNT_REFUSED, MAX_CLAIMS_IN_FLIGHT, MAX_PENDING_PER_TENANT, SECRET_TTL_SECONDS,
};
use remote_shell::claim_responder::{answer_claim, claim_context, claim_loop, claim_row, counted, key_id_of, refusal_word, serve_claim, CLAIM_SQL};
use remote_shell::error::StoreError;
use remote_shell::secret_store::{pending_count, reserve_secret, take_secret};
use remote_shell::store_model::Param;
use std::sync::{Arc, Mutex};


const SUBJECT: &str = "shell.claim.acme.pc-1";


const BAD_SUBJECT: &str = "shell.claim.-x.pc-1";


const NOT_OPEN: &str = "shell_claims_not_open";


const OTHER_KEY: &str = "shell-2";


const FRAME_AGENT: &str = "agent-1";


const FAR_FUTURE: i64 = 4_000_000_000;


const CASE_COUNT: usize = 7;


const REFUSAL_WORDS: usize = 13;


const TWO: usize = 2;


const TWO_SECRETS: usize = 2;


const FLOOD: usize = 200;


const SECRET_BYTES: usize = 32;


struct World {
    env: Env,
    ctx: ClaimContext,
    leaf: Leaf,
}


fn world_with(tweak: impl FnOnce(&mut ClaimParts)) -> Result<World, TestError> {
    let env = new_env()?;
    let mut claim_parts = parts(&env)?;
    tweak(&mut claim_parts);
    let leaf = issue_leaf(&env.authority, &spec_for(TENANT, AGENT))?;
    put_row(&env.fake, TENANT, SESSION, AGENT)?;
    Ok(World {
        ctx: claim_context(claim_parts),
        env,
        leaf,
    })
}


fn world() -> Result<World, TestError> {
    world_with(|_parts| {})
}


fn built(world: &World, session: &str) -> Result<Built, TestError> {
    build_claim(&claim_for(&world.leaf, session))
}


fn audit_fails() -> Box<core_config::types::SharedAuditFn> {
    Box::new(|_entry| Err(AuditError::Io(std::io::Error::other("full"))))
}


fn debug_audit(world: &World) -> Result<String, TestError> {
    Ok(format!("{:?}", audit_entries(&world.env)?))
}


fn refused(world: &World, word: &'static str) -> Result<(), TestError> {
    assert_eq!(counted(&world.ctx, COUNT_REFUSED), 1);
    assert_eq!(counted(&world.ctx, word), 1, "{word}");
    assert_eq!(counted(&world.ctx, COUNT_CLAIMS), 0);
    assert_eq!(pending_count(&world.env.secrets), 0);
    Ok(())
}


fn mutate_row(world: &World, change: impl FnMut(&mut crate::fake::Stored)) -> TestResult {
    let mut rows = world.env.fake.rows.lock().map_err(|_poisoned| "poisoned")?;
    rows.iter_mut().for_each(change);
    Ok(())
}


#[tokio::test]
async fn a_good_claim_is_sealed_signed_audited_and_kept_for_the_bridge() -> TestResult {
    let world = world_with(|claim_parts| claim_parts.fill = constant_fill)?;
    let claim = built(&world, SESSION)?;
    let reply = serve_claim(&world.ctx, SUBJECT, &claim.payload).await.ok_or("no reply")?;
    let expectation = ShellReplyExpectation {
        key_id: KEY_ID,
        session_id: SESSION,
        claim: &claim.parsed,
    };
    let sealed = check_shell_reply(&shell_keys(&["open_shell"]), &reply, &expectation, NOW)?;
    let opened = open_secret(&claim.secret, &claim.parsed, &sealed)?;
    let kept = take_secret(&world.env.secrets, TENANT, SESSION, NOW)?;
    let mut opened_side = open_channel(opened, Role::Agent, TENANT, FRAME_AGENT, SESSION)?;
    let mut kept_side = open_channel(kept, Role::Platform, TENANT, FRAME_AGENT, SESSION)?;
    let probe = seal(&mut opened_side.send, &Outgoing::Tick)?;
    assert!(open(&mut kept_side.receive, &probe)? == Message::Tick);
    assert!(check_shell_reply(&shell_keys(&["isolate"]), &reply, &expectation, NOW).is_err());
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, Some(i64::try_from(NOW)?));
    assert_eq!(counted(&world.ctx, COUNT_CLAIMS), 1);
    assert_eq!(counted(&world.ctx, COUNT_REFUSED), 0);
    let entries = audit_entries(&world.env)?;
    assert_eq!(entries.len(), 1);
    let entry = entries.first().ok_or("no entry")?;
    assert_eq!((entry.action.as_str(), entry.outcome), ("shell.claim", Outcome::Success));
    assert_eq!(entry.parameters.get("shell_id").map(String::as_str), Some(SESSION));
    let derived: String = probe.iter().map(|byte| format!("{byte:02x}")).collect();
    let drawn = format!("{FILL_BYTE:02x}").repeat(SECRET_BYTES);
    assert!(!debug_audit(&world)?.contains(&derived));
    assert!(!debug_audit(&world)?.contains(&drawn));
    assert!(!debug_audit(&world)?.contains(&format!("{:?}", vec![FILL_BYTE; SECRET_BYTES])));
    Ok(())
}


#[tokio::test]
async fn the_register_statement_binds_the_session_the_agent_and_the_time() -> TestResult {
    let world = world()?;
    serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload)
        .await
        .ok_or("no reply")?;
    let statements = world.env.fake.statements.lock().map_err(|_poisoned| "poisoned")?;
    let statement = statements.first().ok_or("no statement")?;
    assert_eq!(statement.sql, CLAIM_SQL);
    assert_eq!(
        statement.params,
        vec![
            Param::Text(SESSION.to_owned()),
            Param::Text(AGENT.to_owned()),
            Param::Int(i64::try_from(NOW)?)
        ]
    );
    Ok(())
}


#[test]
fn the_statement_text_holds_every_binding() -> TestResult {
    [
        "s.tenant = $1",
        "s.session_id = $2",
        "g.agent_id = $3",
        "s.closed_at IS NULL",
        "s.claimed_at IS NULL",
        "s.opened_at <= $4::bigint",
        "g.expires_at > $4::bigint",
        "g.tenant = s.tenant AND g.session_id = s.session_id",
        "RETURNING g.key_id",
    ]
    .iter()
    .for_each(|part| assert!(CLAIM_SQL.contains(part), "{part}"));
    assert_eq!(CLAIM_SQL.matches("UPDATE").count(), 1);
    Ok(())
}


#[tokio::test]
async fn a_session_that_is_not_claimable_is_one_fixed_refusal() -> TestResult {
    type Change = fn(&mut crate::fake::Stored);
    let cases: [(&str, Change); CASE_COUNT] = [
        ("closed", |row| row.closed = true),
        ("expired", |row| row.expires_at = i64::try_from(NOW).unwrap_or(FAR_FUTURE)),
        ("other agent", |row| row.agent = OTHER_AGENT.to_owned()),
        ("other tenant", |row| row.tenant = OTHER_TENANT.to_owned()),
        ("not yet opened", |row| row.opened_at = FAR_FUTURE),
        ("claimed", |row| row.claimed_at = Some(1)),
        ("unknown", |row| row.session = SESSION_TWO.to_owned()),
    ];
    let outcomes = cases.iter().map(|(name, change)| async move {
        let world = world()?;
        mutate_row(&world, change)?;
        let reply = serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await;
        assert!(reply.is_none(), "{name}");
        refused(&world, NOT_OPEN)?;
        let entries = audit_entries(&world.env)?;
        assert_eq!(entries.len(), 1, "{name}");
        assert_eq!(entries.first().map(|entry| entry.outcome), Some(Outcome::Denied), "{name}");
        assert!(
            row_of(&world.env.fake, TENANT, SESSION).map_or(true, |row| row.claimed_at != Some(i64::try_from(NOW).unwrap_or(0))),
            "{name}"
        );
        Ok::<(), TestError>(())
    });
    for outcome in outcomes.collect::<Vec<_>>() {
        outcome.await?;
    }
    Ok(())
}


#[tokio::test]
async fn another_agents_certificate_cannot_claim_this_agents_session() -> TestResult {
    let world = world()?;
    let intruder = issue_leaf(&world.env.authority, &spec_for(TENANT, OTHER_AGENT))?;
    let claim = build_claim(&claim_for(&intruder, SESSION))?;
    assert!(serve_claim(&world.ctx, SUBJECT, &claim.payload).await.is_none());
    assert!(serve_claim(&world.ctx, "shell.claim.acme.pc-2", &claim.payload).await.is_none());
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    assert_eq!(counted(&world.ctx, "shell_claims_identity"), TWO as u64);
    Ok(())
}


#[tokio::test]
async fn the_subject_tenant_must_be_the_certificate_tenant() -> TestResult {
    let world = world()?;
    assert!(serve_claim(&world.ctx, "shell.claim.globex.pc-1", &built(&world, SESSION)?.payload)
        .await
        .is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_identity"), 1);
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    Ok(())
}


#[tokio::test]
async fn a_replayed_claim_gets_no_second_reply() -> TestResult {
    let world = world()?;
    let claim = built(&world, SESSION)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &claim.payload).await.is_some());
    assert!(serve_claim(&world.ctx, SUBJECT, &claim.payload).await.is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_already_claimed"), 1);
    assert!(take_secret(&world.env.secrets, TENANT, SESSION, NOW).is_ok());
    assert!(serve_claim(&world.ctx, SUBJECT, &claim.payload).await.is_none());
    assert_eq!(counted(&world.ctx, NOT_OPEN), 1);
    Ok(())
}


#[tokio::test]
async fn two_simultaneous_claims_for_one_session_have_one_winner() -> TestResult {
    let world = world()?;
    let (first, second) = (built(&world, SESSION)?, built(&world, SESSION)?);
    let (one, two) = tokio::join!(
        serve_claim(&world.ctx, SUBJECT, &first.payload),
        serve_claim(&world.ctx, SUBJECT, &second.payload)
    );
    assert_eq!(usize::from(one.is_some()) + usize::from(two.is_some()), 1);
    assert_eq!(pending_count(&world.env.secrets), 1);
    Ok(())
}


#[tokio::test]
async fn a_revoked_certificate_and_a_foreign_authority_are_counted_apart() -> TestResult {
    let world = world()?;
    let foreign = crate::support::make_authority()?;
    let intruder = issue_leaf(&foreign, &spec_for(TENANT, AGENT))?;
    assert!(serve_claim(&world.ctx, SUBJECT, &build_claim(&claim_for(&intruder, SESSION))?.payload)
        .await
        .is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_bad_chain"), 1);
    let checked = check_claim(
        &world.ctx.verification,
        &remote_shell::claim_check::parse_subject(SUBJECT)?,
        &built(&world, SESSION)?.payload,
        NOW,
    )?;
    let serial =
        agent_channel::identity::serial_from_certificate(&rustls_pki_types::CertificateDer::from(checked.claim.fields.certificate.as_slice()))?;
    world.env.revocations.send_replace(agent_channel::model::Revocations {
        serials: [serial].into_iter().collect(),
    });
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_revoked"), 1);
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    Ok(())
}


#[tokio::test]
async fn a_bad_subject_is_counted_and_not_audited() -> TestResult {
    let world = world()?;
    assert!(serve_claim(&world.ctx, BAD_SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_subject"), 1);
    assert_eq!(counted(&world.ctx, COUNT_REFUSED), 1);
    assert!(audit_entries(&world.env)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_malformed_claim_is_audited_with_no_session() -> TestResult {
    let world = world()?;
    assert!(serve_claim(&world.ctx, SUBJECT, b"garbage").await.is_none());
    let entries = audit_entries(&world.env)?;
    assert_eq!(entries.first().map(|entry| entry.target.as_str()), Some("none"));
    assert!(entries.first().is_some_and(|entry| !entry.parameters.contains_key("shell_id")));
    Ok(())
}


#[tokio::test]
async fn the_order_key_must_be_the_reply_key() -> TestResult {
    let world = world()?;
    mutate_row(&world, |row| row.key_id = OTHER_KEY.to_owned())?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    refused(&world, "shell_claims_key_mismatch")?;
    assert!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at.is_some());
    Ok(())
}


#[tokio::test]
async fn a_store_failure_a_bad_row_and_a_timeout_each_give_the_slot_back() -> TestResult {
    let modes = [Mode::Fail, Mode::EmptyRow, Mode::IntegerKey];
    for mode in modes {
        let world = world()?;
        set_mode(&world.env.fake, mode)?;
        assert!(
            serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none(),
            "{mode:?}"
        );
        refused(&world, "shell_claims_store")?;
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_hung_register_statement_is_cut() -> TestResult {
    let world = world()?;
    set_mode(&world.env.fake, Mode::Hang)?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    refused(&world, "shell_claims_timeout")
}


#[tokio::test]
async fn a_failing_random_source_or_signer_or_audit_gives_the_slot_back() -> TestResult {
    let broken_fill = world_with(|claim_parts| claim_parts.fill = failing_fill)?;
    assert!(serve_claim(&broken_fill.ctx, SUBJECT, &built(&broken_fill, SESSION)?.payload)
        .await
        .is_none());
    refused(&broken_fill, "shell_claims_seal")?;
    let broken_signer = world_with(|claim_parts| claim_parts.reply_signer = Box::new(|_message| Err("no key".into())))?;
    assert!(serve_claim(&broken_signer.ctx, SUBJECT, &built(&broken_signer, SESSION)?.payload)
        .await
        .is_none());
    refused(&broken_signer, "shell_claims_reply")?;
    let broken_audit = world_with(|claim_parts| claim_parts.audit = audit_fails())?;
    assert!(serve_claim(&broken_audit.ctx, SUBJECT, &built(&broken_audit, SESSION)?.payload)
        .await
        .is_none());
    refused(&broken_audit, "shell_claims_audit")
}


#[tokio::test]
async fn a_failing_refusal_audit_changes_nothing_else() -> TestResult {
    let world = world_with(|claim_parts| claim_parts.audit = audit_fails())?;
    assert!(serve_claim(&world.ctx, SUBJECT, b"garbage").await.is_none());
    assert_eq!(counted(&world.ctx, COUNT_REFUSED), 1);
    Ok(())
}


#[tokio::test]
async fn a_full_store_refuses_before_the_register_is_touched() -> TestResult {
    let world = world()?;
    (0..MAX_PENDING_PER_TENANT).try_for_each(|index| reserve_secret(&world.env.secrets, TENANT, &format!("held-{index}"), NOW))?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_full"), 1);
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    assert!(world.env.fake.statements.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_kept_secret_is_gone_after_its_ttl() -> TestResult {
    let world = world()?;
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_some());
    assert!(take_secret(&world.env.secrets, TENANT, SESSION, NOW + SECRET_TTL_SECONDS).is_err());
    Ok(())
}


#[tokio::test]
async fn the_claim_statement_refuses_a_time_the_register_cannot_hold() -> TestResult {
    let world = world()?;
    let subject = remote_shell::claim_check::parse_subject(SUBJECT)?;
    let checked = check_claim(&world.ctx.verification, &subject, &built(&world, SESSION)?.payload, NOW)?;
    assert!(matches!(
        claim_row(&world.ctx, &checked, u64::MAX).await,
        Err(Refusal::Store(StoreError::OutOfRange { .. }))
    ));
    assert!(matches!(key_id_of(&[]), Err(Refusal::NotOpen)));
    Ok(())
}


#[test]
fn every_refusal_has_its_own_counter_word() -> TestResult {
    let words = [
        Refusal::Size,
        Refusal::Chain,
        Refusal::Revoked,
        Refusal::Identity,
        Refusal::Signature,
        Refusal::Window,
        Refusal::NotOpen,
        Refusal::AlreadyClaimed,
        Refusal::KeyMismatch,
        Refusal::Full,
        Refusal::Audit,
        Refusal::Subject,
        Refusal::Cap,
    ]
    .iter()
    .map(refusal_word)
    .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(words.len(), REFUSAL_WORDS);
    assert!(words.iter().all(|word| word.starts_with("shell_claims_")));
    Ok(())
}


fn incoming(payload: Vec<u8>, sink: &Arc<Mutex<Vec<Vec<u8>>>>, fail: bool) -> Incoming {
    let store = Arc::clone(sink);
    Incoming {
        subject: SUBJECT.to_owned(),
        payload,
        respond: Box::new(move |reply| {
            Box::pin(async move {
                store.lock().map_err(|_poisoned| "poisoned")?.push(reply);
                if fail {
                    Err("nats down".into())
                } else {
                    Ok(())
                }
            })
        }),
    }
}


#[tokio::test]
async fn a_request_is_taken_only_with_a_free_permit() -> TestResult {
    let world = world()?;
    let sink = Arc::new(Mutex::new(Vec::new()));
    let held = world.ctx.permits.try_acquire_many(u32::try_from(MAX_CLAIMS_IN_FLIGHT)?)?;
    answer_claim(&world.ctx, incoming(built(&world, SESSION)?.payload, &sink, false)).await;
    assert!(sink.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    assert_eq!(counted(&world.ctx, "shell_claims_cap"), 1);
    assert!(world.env.fake.statements.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    drop(held);
    answer_claim(&world.ctx, incoming(built(&world, SESSION)?.payload, &sink, false)).await;
    assert_eq!(sink.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_reply_that_cannot_be_published_is_only_logged() -> TestResult {
    let world = world()?;
    let sink = Arc::new(Mutex::new(Vec::new()));
    answer_claim(&world.ctx, incoming(built(&world, SESSION)?.payload, &sink, true)).await;
    assert_eq!(sink.lock().map_err(|_poisoned| "poisoned")?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_loop_answers_every_request_and_ends_with_the_stream() -> TestResult {
    let world = world()?;
    put_row(&world.env.fake, TENANT, SESSION_TWO, AGENT)?;
    let sink = Arc::new(Mutex::new(Vec::new()));
    let requests = vec![
        incoming(built(&world, SESSION)?.payload, &sink, false),
        incoming(built(&world, SESSION_TWO)?.payload, &sink, false),
    ];
    claim_loop(&world.ctx, stream::iter(requests)).await;
    assert_eq!(sink.lock().map_err(|_poisoned| "poisoned")?.len(), TWO);
    assert_eq!(pending_count(&world.env.secrets), TWO_SECRETS);
    Ok(())
}


#[tokio::test]
async fn a_refused_request_is_never_answered() -> TestResult {
    let world = world()?;
    let sink = Arc::new(Mutex::new(Vec::new()));
    answer_claim(&world.ctx, incoming(b"garbage".to_vec(), &sink, false)).await;
    assert!(sink.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    assert_eq!(counted(&world.ctx, COUNT_REFUSED), 1);
    Ok(())
}


#[tokio::test]
async fn a_flood_of_claims_for_random_sessions_is_refused_and_leaves_nothing() -> TestResult {
    let world = world()?;
    for index in 0..FLOOD {
        let claim = built(&world, &format!("random-{index}"))?;
        assert!(serve_claim(&world.ctx, SUBJECT, &claim.payload).await.is_none());
    }
    assert_eq!(counted(&world.ctx, NOT_OPEN), FLOOD as u64);
    assert_eq!(pending_count(&world.env.secrets), 0);
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    Ok(())
}


#[tokio::test]
async fn a_store_filled_by_real_claims_refuses_the_next_until_the_ttl_passes() -> TestResult {
    let world = world()?;
    for index in 0..MAX_PENDING_PER_TENANT {
        let session = format!("live-{index}");
        put_row(&world.env.fake, TENANT, &session, AGENT)?;
        assert!(
            serve_claim(&world.ctx, SUBJECT, &built(&world, &session)?.payload).await.is_some(),
            "{session}"
        );
    }
    assert!(serve_claim(&world.ctx, SUBJECT, &built(&world, SESSION)?.payload).await.is_none());
    assert_eq!(counted(&world.ctx, "shell_claims_full"), 1);
    assert_eq!(row_of(&world.env.fake, TENANT, SESSION)?.claimed_at, None);
    reserve_secret(&world.env.secrets, TENANT, SESSION, NOW + SECRET_TTL_SECONDS)?;
    assert_eq!(pending_count(&world.env.secrets), 1);
    Ok(())
}
