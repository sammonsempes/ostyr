//! The roles of an open session at each check (AC2S).

use super::*;
use core_api::idp_check::{lost_check, read_checked, time_left, Checked, MAX_IDP_CHECKS, REASON_IDP_ROLES};
use core_api::idp_roles::{granted_keys, note_unread, valid_project, GrantScope, RolesFault, MAX_GRANTS, MAX_ROLE_KEYS, ROLE_KEY_MAX_BYTES};
use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
use core_api::state::{remember_callback_account, roles_of};
use core_api::zitadel_login::load_zitadel;
use core_auth::oidc::{parse_oidc_config, upsert_external};
use core_auth::types::RoleSet;
use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;
use tracing::dispatcher::{set_default, with_default};
use tracing::Dispatch;


const ROLES_CONFIG: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n  soc-responders: [responder]\nadditional_audiences: [\"456\", \"notdigits\"]\norganisation_id: \"123\"\nmfa_amr: [pwd, otp]\n";


const LOGIN_FILE: &str = "base_url: https://idp.example\nlogin_base_uri: https://login.example/login\norganisation_id: \"123\"\ntenant: acme\nlogin_client_token_file: /run/token\ndecoy_user: decoy\n";


const PROJECT: &str = "456";


pub const USER: &str = "oidc:user-9";


const OTHER_SESSION_ID: &str = "918273645501234568";


pub const ANALYSTS: &str = "soc-analysts";


const RESPONDERS: &str = "soc-responders";


const MARKER: &str = "MARKER7f3a";


const MODULE_TENANT: &str = "acme";


const STATUS_REDIRECT: u16 = 302;


const STATUS_CREATED: u16 = 201;


const PRIVILEGED: &str = "/example/events";


const ORDINARY: &str = "/example/ping";


pub const ONE_FLIGHT_CALLS: usize = 2;


const TWO_SESSIONS: usize = 2;


const CLOCK_START: i64 = 2_000_000_000;


const CLASSES: usize = 3;


const PAGE_LIMIT: usize = 21;


const UNLISTED_TOTAL: &str = "3";


const PINNED_LIMITS: (i64, u64, u16) = (5, 5, 8);


const PINNED_BOUNDS: (usize, usize, usize) = (20, 64, 128);


const LONG_SECONDS: i64 = 100;


const FOUR_SECONDS: i64 = 4;


const FIVE_SECONDS: i64 = 5;


const STEP_BACK_SECONDS: i64 = -100;


const OUTAGE_REQUESTS: usize = 10;


const PROOF_SECONDS: i64 = 60;


const LAB_USER: &str = "405377525208859138";


const LAB_PROJECT: &str = "405377395101549058";


const LAB_ORGANISATION: &str = "405377393289609730";


const LAB_HEAD: &str = r#"{"pagination":{"totalResult":"1","appliedLimit":"100"},"authorizations":[{"id":"405377525326299650","creationDate":"2026-12-24T13:43:53.977912Z","changeDate":"2026-12-24T13:43:53.977912Z","project":{"id":"405377395101549058","name":"ostyr","organizationId":"405377393289609730"},"organization":{"id":"405377393289609730","name":"ostyr-default"},"user":{"id":"405377525208859138","preferredLoginName":"lab-web","displayName":"Lab lab-web","organizationId":"405377393289609730"},"#;


const LAB_ONE_ROLE: &str = r#""state":"STATE_ACTIVE","roles":[{"key":"analyst","displayName":"analyst"}]}]}"#;


const LAB_TWO_ROLES: &str =
    r#""state":"STATE_ACTIVE","roles":[{"key":"analyst","displayName":"analyst"},{"key":"responder","displayName":"responder"}]}]}"#;


const LAB_INACTIVE: &str = r#""state":"STATE_INACTIVE","roles":[{"key":"analyst","displayName":"analyst"}]}]}"#;


const LAB_ROLE_DELETED: &str = r#""state":"STATE_ACTIVE"}]}"#;


const LAB_NONE: &str = r#"{"pagination":{"appliedLimit":"100"}}"#;


const LAB_RIGHT_MISSING: &str = r#"{"pagination":{"totalResult":"1","appliedLimit":"100"}}"#;


pub fn answer_grants(grants: &Grants) -> Result<HttpResponse, io::Error> {
    match grants {
        Grants::Answer(status, body) => Response::builder()
            .status(*status)
            .body(body.clone().into_bytes())
            .map_err(io::Error::other),
        Grants::Down => Err(io::Error::from(io::ErrorKind::TimedOut)),
        Grants::Panics => {
            let zero = std::hint::black_box(u16::MIN);
            answer(STATUS_OK / zero, &json!({}))
        }
    }
}


fn grant(state: &str, keys: &[&str]) -> Value {
    let roles: Vec<Value> = keys.iter().map(|key| json!({"key": key, "displayName": key})).collect();
    json!({
        "id": "1", "state": state, "roles": roles,
        "user": {"id": SUBJECT, "displayName": "Alice"},
        "project": {"id": PROJECT, "name": "ostyr"},
        "organization": {"id": ORGANISATION, "name": "acme"},
    })
}


fn page(total: &Value, items: &[Value]) -> String {
    json!({"pagination": {"totalResult": total, "appliedLimit": "21"}, "authorizations": items}).to_string()
}


fn listed(items: &[Value]) -> String {
    page(&json!(items.len().to_string()), items)
}


pub fn holds(keys: &[&str]) -> Grants {
    Grants::Answer(STATUS_OK, listed(&[grant("STATE_ACTIVE", keys)]))
}


pub fn set_grants(zit: &Zit, grants: Grants) {
    *lock(&zit.grants) = grants;
}


fn hold_grants(zit: &Zit) {
    *lock(&zit.grants_gated) = true;
    *lock(&zit.gate.open) = false;
}


fn roles_runtime(zit: &Arc<Zit>) -> Result<OidcRuntime, TestError> {
    let mut runtime = runtime_with(Some(zit), FINGERPRINT)?;
    runtime.config = parse_oidc_config(ROLES_CONFIG, "oidc.yaml", &builtin_catalog())?;
    let zitadel = runtime.zitadel.as_mut().ok_or("no zitadel")?;
    zitadel.config.roles_project = Some(PROJECT.to_owned());
    Ok(runtime)
}


fn roles_fixture_with(zit: &Arc<Zit>, adjust: impl FnOnce(ApiState) -> Result<ApiState, TestError>) -> Result<Fixture, TestError> {
    let runtime = roles_runtime(zit)?;
    fixture_with(move |state| {
        Ok(privileged_access(adjust(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            ..state
        })?))
    })
}


pub fn roles_fixture(zit: &Arc<Zit>) -> Result<Fixture, TestError> {
    roles_fixture_with(zit, keep)
}


fn role_set(roles: &[&str]) -> RoleSet {
    roles.iter().map(|role| (*role).to_owned()).collect()
}


pub fn sign_in(state: &ApiState, session_id: &str, age_seconds: i64, roles: &[&str]) -> Result<String, TestError> {
    let now = (state.clock)();
    let mut auth = lock_auth(state);
    upsert_external(&mut auth, USER, role_set(roles));
    remember_callback_account(state, USER);
    let token = create_session(&mut auth.sessions, USER, now, os_random)?;
    let text = token.expose_secret().to_owned();
    let bound = IdpBinding {
        last_checked: now - TimeDuration::seconds(age_seconds),
        ..binding(session_id, 0)
    };
    bind_idp(&mut auth.sessions, &text, bound);
    Ok(text)
}


fn map_records(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    Ok(audit_lines(fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("authz.oidc.map")))
        .collect())
}


fn unread_counts(fx: &Fixture) -> [u64; CLASSES] {
    let counts = &fx.state.idp_roles_unread;
    [&counts.unreadable, &counts.right_missing, &counts.client_refused].map(|counter| counter.load(Ordering::SeqCst))
}


async fn roles_end(before: &[&str], after: &[&str], recorded: &str) -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, before)?;
    set_grants(&zit, holds(after));
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_UNAUTHORISED, "{after:?}");
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_ROLES]);
    let records = map_records(&fx)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(records.len(), 1);
    assert_eq!(record.get("outcome"), Some(&json!("denied")));
    assert_eq!(record.get("actor_id"), Some(&json!(USER)));
    assert_eq!(
        record.get("parameters"),
        Some(&json!({"reason": "idp_roles_changed", "roles": recorded, "revoked": "1"}))
    );
    assert!(roles_of(&fx.state, MODULE_TENANT, USER).is_empty());
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_UNAUTHORISED);
    assert_eq!(calls(&zit), ONE_FLIGHT_CALLS);
    Ok(())
}


#[tokio::test]
async fn a_removed_role_ends_the_session_at_the_next_check() -> TestResult {
    roles_end(&["analyst", "responder"], &[ANALYSTS], "analyst").await?;
    roles_end(&["analyst"], &[], "").await
}


#[tokio::test]
async fn an_added_or_replaced_role_ends_the_session_too() -> TestResult {
    roles_end(&["analyst"], &[ANALYSTS, RESPONDERS], "analyst,responder").await?;
    roles_end(&["analyst"], &[RESPONDERS], "responder").await
}


#[tokio::test]
async fn a_role_key_in_another_case_or_with_a_control_character_gives_nothing() -> TestResult {
    roles_end(&["analyst"], &["SOC-ANALYSTS", "soc-analysts\u{1}"], "").await
}


#[tokio::test]
async fn every_session_of_the_user_ends_and_nobody_elses() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let first = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let second = sign_in(&fx.state, OTHER_SESSION_ID, 1, &["analyst"])?;
    let other = mint(&fx, Some(binding(SESSION, 1)))?;
    set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
    assert_eq!(roles_of(&fx.state, MODULE_TENANT, USER), ["analyst"]);
    assert_eq!(status_of(&fx.router, "/auth/me", &first).await?, STATUS_UNAUTHORISED);
    assert!(!session_exists(&fx, &first) && !session_exists(&fx, &second));
    assert!(session_exists(&fx, &other));
    assert!(roles_of(&fx.state, MODULE_TENANT, USER).is_empty());
    let revoked = map_records(&fx)?.first().and_then(|line| line.pointer("/parameters/revoked").cloned());
    assert_eq!(revoked, Some(json!(TWO_SESSIONS.to_string())));
    assert_eq!(status_of(&fx.router, "/auth/me", &other).await?, STATUS_OK);
    Ok(())
}


#[tokio::test]
async fn no_role_ends_a_session_even_when_none_was_stored() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &[])?;
    set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
    assert_eq!(reasons(&fx)?, [REASON_IDP_ROLES]);
    Ok(())
}


#[tokio::test]
async fn the_same_mapped_roles_keep_the_session_and_move_the_check() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let before = last_checked(&fx, &token)?;
    let items = [
        grant("STATE_ACTIVE", &["unmapped", ANALYSTS]),
        grant("STATE_INACTIVE", &[RESPONDERS]),
        grant("STATE_ACTIVE", &[]),
    ];
    set_grants(&zit, Grants::Answer(STATUS_OK, listed(&items)));
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_OK);
    assert!(last_checked(&fx, &token)? > before);
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_OK);
    let seen: Vec<(String, String)> = lock(&zit.seen).iter().map(|(call, bearer, _)| (call.clone(), bearer.clone())).collect();
    assert_eq!(
        seen,
        [
            (format!("GET /v2/sessions/{SESSION}"), LOGIN_CLIENT_BEARER.to_owned()),
            (
                "POST /zitadel.authorization.v2.AuthorizationService/ListAuthorizations".to_owned(),
                LOGIN_CLIENT_BEARER.to_owned()
            ),
        ]
    );
    assert!(reasons(&fx)?.is_empty() && map_records(&fx)?.is_empty());
    assert_eq!(unread_counts(&fx), [0, 0, 0]);
    Ok(())
}


#[tokio::test]
async fn the_grant_call_filters_on_the_user_the_project_and_the_organisation() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    set_grants(&zit, holds(&[ANALYSTS]));
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    let expected = json!({
        "filters": [
            {"inUserIds": {"ids": ["user-9"]}},
            {"projectId": {"id": "456"}},
            {"organizationId": {"id": "123"}},
        ],
        "pagination": {"limit": PAGE_LIMIT},
    });
    assert_eq!(lock(&zit.bodies).clone(), [expected]);
    Ok(())
}


fn with_field(pointer: &str, value: Value) -> Result<String, TestError> {
    let mut item = grant("STATE_ACTIVE", &[ANALYSTS]);
    *item.pointer_mut(pointer).ok_or("no field")? = value;
    Ok(listed(&[item]))
}


fn unreadable_bodies() -> Result<Vec<String>, TestError> {
    let one = grant("STATE_ACTIVE", &[ANALYSTS]);
    let long = "k".repeat(ROLE_KEY_MAX_BYTES + 1);
    let many: Vec<String> = (0..=MAX_ROLE_KEYS).map(|index| format!("role-{index}")).collect();
    let many_keys: Vec<&str> = many.iter().map(String::as_str).collect();
    let full = vec![one.clone(); MAX_GRANTS + 1];
    Ok(vec![
        String::new(),
        "not json".to_owned(),
        "{}".to_owned(),
        "[]".to_owned(),
        json!([{"totalResult": "1"}, [one]]).to_string(),
        json!({"pagination": null}).to_string(),
        json!({"pagination": ["1"], "authorizations": [one]}).to_string(),
        json!({"pagination": {}, "authorizations": [one]}).to_string(),
        json!({"pagination": {}, "authorizations": null}).to_string(),
        page(&json!(1), std::slice::from_ref(&one)),
        page(&json!("-1"), std::slice::from_ref(&one)),
        page(&json!("+1"), std::slice::from_ref(&one)),
        page(&json!("1e3"), std::slice::from_ref(&one)),
        page(&json!(""), std::slice::from_ref(&one)),
        page(&json!("99999999999999999999999"), std::slice::from_ref(&one)),
        page(&json!("1"), &[one.clone(), one.clone()]),
        page(&json!("2"), std::slice::from_ref(&one)),
        listed(&full),
        page(&json!("22"), &full),
        listed(&[json!(["user-9", PROJECT, ORGANISATION, "STATE_ACTIVE"])]),
        listed(&[json!({"state": "STATE_ACTIVE"})]),
        listed(&[grant("STATE_UNSPECIFIED", &[ANALYSTS])]),
        listed(&[grant("STATE_ACTIVE ", &[ANALYSTS])]),
        listed(&[grant("STATE_ACTIVE", &[ANALYSTS, &long])]),
        listed(&[grant("STATE_ACTIVE", &many_keys)]),
        listed(&[grant("STATE_INACTIVE", &many_keys)]),
        with_field("/user/id", json!("user-1"))?,
        with_field("/project/id", json!("457"))?,
        with_field("/organization/id", json!("124"))?,
        with_field("/roles", json!([[ANALYSTS]]))?,
        with_field("/roles", json!([{"displayName": ANALYSTS}]))?,
        with_field("/roles", json!(ANALYSTS))?,
        with_field("/roles", json!(null))?,
    ])
}


async fn stays_closed(grants: Grants, counts: [u64; CLASSES]) -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let before = last_checked(&fx, &token)?;
    let shown = format!("{grants:?}");
    set_grants(&zit, grants);
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_UNAVAILABLE, "{shown}");
    assert!(session_exists(&fx, &token), "{shown}");
    assert_eq!(last_checked(&fx, &token)?, before, "{shown}");
    assert_eq!(unread_counts(&fx), counts, "{shown}");
    assert_eq!(roles_of(&fx.state, MODULE_TENANT, USER), ["analyst"]);
    assert!(reasons(&fx)?.is_empty() && map_records(&fx)?.is_empty(), "{shown}");
    set_grants(&zit, holds(&[ANALYSTS]));
    assert_eq!(status_of(&fx.router, PRIVILEGED, &token).await?, STATUS_OK, "{shown}");
    Ok(())
}


#[tokio::test]
async fn an_unreadable_answer_serves_nothing_and_ends_nothing() -> TestResult {
    let good = listed(&[grant("STATE_ACTIVE", &[ANALYSTS])]);
    let refused = [
        STATUS_CREATED,
        STATUS_REDIRECT,
        STATUS_NOT_FOUND,
        STATUS_THROTTLED,
        STATUS_ERROR,
        STATUS_UNAVAILABLE,
    ];
    for status in refused {
        stays_closed(Grants::Answer(status, good.clone()), [1, 0, 0]).await?;
    }
    for body in unreadable_bodies()? {
        stays_closed(Grants::Answer(STATUS_OK, body), [1, 0, 0]).await?;
    }
    stays_closed(Grants::Down, [1, 0, 0]).await?;
    stays_closed(Grants::Panics, [1, 0, 0]).await
}


#[tokio::test]
async fn a_missing_right_and_a_refused_client_have_their_own_class() -> TestResult {
    stays_closed(Grants::Answer(STATUS_OK, LAB_RIGHT_MISSING.to_owned()), [0, 1, 0]).await?;
    stays_closed(Grants::Answer(STATUS_OK, page(&json!(UNLISTED_TOTAL), &[])), [0, 1, 0]).await?;
    for status in [STATUS_UNAUTHORISED, STATUS_FORBIDDEN] {
        stays_closed(Grants::Answer(status, "{}".to_owned()), [0, 0, 1]).await?;
    }
    Ok(())
}


#[tokio::test]
async fn a_long_outage_of_the_grant_read_never_serves_a_request() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    for _ in 0..OUTAGE_REQUESTS {
        assert_eq!(status_of(&fx.router, ORDINARY, &token).await?, STATUS_UNAVAILABLE);
    }
    assert!(session_exists(&fx, &token));
    assert_eq!(unread_counts(&fx), [u64::try_from(OUTAGE_REQUESTS)?, 0, 0]);
    set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
    assert_eq!(status_of(&fx.router, ORDINARY, &token).await?, STATUS_UNAUTHORISED);
    Ok(())
}


#[tokio::test]
async fn a_session_that_is_not_good_makes_no_grant_call() -> TestResult {
    let cases = [
        (Mode::Gone, REASON_IDP_ENDED),
        (Mode::Down, REASON_IDP_UNREACHABLE),
        (Mode::Forbidden, REASON_IDP_CLIENT_REFUSED),
        (Mode::Panics, REASON_IDP_UNREACHABLE),
    ];
    for (mode, reason) in cases {
        let zit = new_zit();
        set_mode(&zit, mode);
        set_grants(&zit, holds(&[ANALYSTS]));
        let fx = roles_fixture(&zit)?;
        let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
        assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED, "{mode:?}");
        assert!(!session_exists(&fx, &token));
        assert_eq!(reasons(&fx)?, [reason]);
        assert_eq!(calls(&zit), 1, "{mode:?}");
        assert!(lock(&zit.bodies).is_empty());
    }
    Ok(())
}


#[test]
fn the_second_call_gets_what_the_first_left_and_is_not_sent_with_nothing_left() -> TestResult {
    let whole = Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS);
    let read = || Ok(Checked::Roles(role_set(&["analyst"])));
    let unread = || Ok(Checked::RolesUnread(RolesFault::Unreadable));
    let cases = [
        (FOUR_SECONDS, read(), vec![whole, Duration::from_secs(1)]),
        (FIVE_SECONDS, unread(), vec![whole]),
        (LONG_SECONDS, unread(), vec![whole]),
        (STEP_BACK_SECONDS, read(), vec![whole, whole]),
    ];
    for (seconds, expected, deadlines) in cases {
        let zit = new_zit();
        set_grants(&zit, holds(&[ANALYSTS]));
        *lock(&zit.session_seconds) = seconds;
        let start = OffsetDateTime::now_utc();
        let clock = || start + TimeDuration::seconds(*lock(&zit.passed));
        let outcome = read_checked(&roles_runtime(&zit)?, &binding(SESSION, 0), &clock, &AtomicBool::new(false));
        assert_eq!(outcome, expected, "{seconds}");
        assert_eq!(lock(&zit.deadlines).clone(), deadlines, "{seconds}");
    }
    Ok(())
}


#[test]
fn the_time_left_is_never_more_than_the_deadline() -> TestResult {
    let start = OffsetDateTime::from_unix_timestamp(CLOCK_START)?;
    let after = |seconds: i64| time_left(start, start + TimeDuration::seconds(seconds));
    assert_eq!(after(0), Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS));
    assert_eq!(after(FOUR_SECONDS), Duration::from_secs(1));
    assert_eq!(after(FIVE_SECONDS), Duration::ZERO);
    assert_eq!(after(LONG_SECONDS), Duration::ZERO);
    assert_eq!(after(STEP_BACK_SECONDS), Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_grant_call_held_past_the_outer_limit_is_a_503_and_the_session_lives() -> TestResult {
    let zit = new_zit();
    hold_grants(&zit);
    set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", token.clone());
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    tokio::time::advance(Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS + IDP_JOIN_GRACE_SECONDS + 1)).await;
    assert_eq!(drain(&mut set).await?, [STATUS_UNAVAILABLE]);
    assert!(session_exists(&fx, &token));
    assert_eq!(unread_counts(&fx), [1, 0, 0]);
    release(&zit);
    pool_free(&fx).await?;
    assert!(session_exists(&fx, &token) && reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_session_call_held_past_the_outer_limit_ends_the_session_as_before() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", token.clone());
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    tokio::time::advance(Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS + IDP_JOIN_GRACE_SECONDS + 1)).await;
    assert_eq!(drain(&mut set).await?, [STATUS_UNAUTHORISED]);
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_UNREACHABLE]);
    release(&zit);
    pool_free(&fx).await?;
    Ok(())
}


#[test]
fn a_lost_check_keeps_the_session_only_once_it_was_read_as_good() -> TestResult {
    assert_eq!(lost_check(&AtomicBool::new(false)), Err(ZitadelError::Unavailable));
    assert_eq!(lost_check(&AtomicBool::new(true)), Ok(Checked::RolesUnread(RolesFault::Unreadable)));
    Ok(())
}


#[tokio::test]
async fn a_reload_during_the_grant_call_applies_nothing() -> TestResult {
    let zit = new_zit();
    hold_grants(&zit);
    set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let before = last_checked(&fx, &token)?;
    let (state, replacement) = (fx.state.clone(), Arc::new(roles_runtime(&zit)?));
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", token.clone());
    spawn_release_after(&mut set, &zit, 1, Some(Box::new(move || state.oidc.store(Some(replacement)))));
    let mut statuses = drain(&mut set).await?;
    statuses.sort_unstable();
    assert_eq!(statuses, [0, STATUS_UNAVAILABLE]);
    assert_eq!(last_checked(&fx, &token)?, before);
    assert_eq!(roles_of(&fx.state, MODULE_TENANT, USER), ["analyst"]);
    assert!(reasons(&fx)?.is_empty() && map_records(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_new_login_with_other_roles_during_the_grant_call_is_untouched() -> TestResult {
    let zit = new_zit();
    hold_grants(&zit);
    set_grants(&zit, holds(&[ANALYSTS]));
    let fx = roles_fixture(&zit)?;
    let old = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let (state, fresh) = (fx.state.clone(), Arc::new(Mutex::new(Err("no login yet".to_owned()))));
    let kept = fresh.clone();
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", old.clone());
    let login = move || {
        *lock(&kept) = sign_in(&state, OTHER_SESSION_ID, 1, &["responder"]).map_err(|error| error.to_string());
    };
    spawn_release_after(&mut set, &zit, 1, Some(Box::new(login)));
    let mut statuses = drain(&mut set).await?;
    statuses.sort_unstable();
    assert_eq!(statuses, [0, STATUS_UNAVAILABLE]);
    let new = lock(&fresh).clone()?;
    assert!(!session_exists(&fx, &old) && session_exists(&fx, &new));
    assert_eq!(roles_of(&fx.state, MODULE_TENANT, USER), ["responder"]);
    assert!(reasons(&fx)?.is_empty() && map_records(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn twenty_requests_share_one_flight_of_two_calls() -> TestResult {
    let zit = new_zit();
    hold_grants(&zit);
    set_grants(&zit, holds(&[ANALYSTS]));
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    let mut set = JoinSet::new();
    for index in 0..CONCURRENT {
        spawn_get_from(&mut set, &fx.router, PRIVILEGED, (token.clone(), u8::try_from(index)?));
    }
    spawn_release_after(&mut set, &zit, 1, None);
    let statuses = drain(&mut set).await?;
    assert_eq!(statuses.iter().filter(|status| **status == STATUS_OK).count(), CONCURRENT);
    assert_eq!(calls(&zit), ONE_FLIGHT_CALLS);
    Ok(())
}


#[tokio::test]
async fn the_eight_permits_cover_both_calls_and_the_ninth_session_is_kept() -> TestResult {
    let zit = new_zit();
    hold_grants(&zit);
    set_grants(&zit, holds(&[ANALYSTS]));
    let fx = roles_fixture(&zit)?;
    let tokens = (0..=usize::from(MAX_IDP_CHECKS))
        .map(|_| sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"]))
        .collect::<Result<Vec<_>, _>>()?;
    let mut set = JoinSet::new();
    tokens.iter().for_each(|token| spawn_get(&mut set, &fx.router, "/auth/me", token.clone()));
    spawn_release_after(&mut set, &zit, usize::from(MAX_IDP_CHECKS), None);
    let statuses = drain(&mut set).await?;
    let of = |wanted: u16| statuses.iter().filter(|status| **status == wanted).count();
    assert_eq!((of(STATUS_OK), of(STATUS_UNAVAILABLE)), (usize::from(MAX_IDP_CHECKS), 1));
    assert!(tokens.iter().all(|token| session_exists(&fx, token)));
    Ok(())
}


#[tokio::test]
async fn a_sensitive_route_checks_after_five_seconds_and_an_ordinary_one_after_sixty() -> TestResult {
    let fresh = IDP_PRIVILEGED_FRESH_SECONDS;
    for (path, age, ends) in [
        (PRIVILEGED, fresh + 1, true),
        (ORDINARY, fresh + 1, false),
        (ORDINARY, DUE_SECONDS, true),
        (PRIVILEGED, 0, false),
    ] {
        let zit = new_zit();
        set_grants(&zit, Grants::Answer(STATUS_OK, LAB_NONE.to_owned()));
        let fx = roles_fixture(&zit)?;
        let token = sign_in(&fx.state, SESSION, age, &["analyst"])?;
        let expected = if ends { STATUS_UNAUTHORISED } else { STATUS_OK };
        assert_eq!(status_of(&fx.router, path, &token).await?, expected, "{path} {age}");
    }
    assert_eq!((fresh, IDP_CHECK_DEADLINE_SECONDS, MAX_IDP_CHECKS), PINNED_LIMITS);
    assert_eq!((MAX_GRANTS, MAX_ROLE_KEYS, ROLE_KEY_MAX_BYTES), PINNED_BOUNDS);
    Ok(())
}


fn lab_scope() -> GrantScope<'static> {
    GrantScope {
        user: LAB_USER,
        project: LAB_PROJECT,
        organisation: LAB_ORGANISATION,
    }
}


#[test]
fn the_replies_saved_from_zitadel_are_read_as_measured() -> TestResult {
    let read = |body: &str| granted_keys(body.as_bytes(), lab_scope());
    let keys = |names: &[&str]| -> Result<BTreeSet<String>, RolesFault> { Ok(role_set(names)) };
    assert_eq!(read(&format!("{LAB_HEAD}{LAB_ONE_ROLE}")), keys(&["analyst"]));
    assert_eq!(read(&format!("{LAB_HEAD}{LAB_TWO_ROLES}")), keys(&["analyst", "responder"]));
    assert_eq!(read(&format!("{LAB_HEAD}{LAB_INACTIVE}")), keys(&[]));
    assert_eq!(read(&format!("{LAB_HEAD}{LAB_ROLE_DELETED}")), keys(&[]));
    assert_eq!(read(LAB_NONE), keys(&[]));
    assert_eq!(read(LAB_RIGHT_MISSING), Err(RolesFault::RightMissing));
    let one: Value = serde_json::from_str(&format!("{LAB_HEAD}{LAB_ONE_ROLE}"))?;
    let item = one.pointer("/authorizations/0").ok_or("no item")?.clone();
    let pages = |total: &str, count: usize| page(&json!(total), &vec![item.clone(); count]);
    assert_eq!(read(&pages("22", MAX_GRANTS + 1)), Err(RolesFault::Unreadable));
    assert_eq!(read(&pages("20", MAX_GRANTS)), keys(&["analyst"]));
    assert_eq!(granted_keys(&[b'{', u8::MAX], lab_scope()), Err(RolesFault::Unreadable));
    Ok(())
}


#[test]
fn a_reply_at_each_bound_is_read() -> TestResult {
    let names: Vec<String> = (0..MAX_ROLE_KEYS)
        .map(|index| format!("{index:0>width$}", width = ROLE_KEY_MAX_BYTES))
        .collect();
    let keys: Vec<&str> = names.iter().map(String::as_str).collect();
    let scope = GrantScope {
        user: SUBJECT,
        project: PROJECT,
        organisation: ORGANISATION,
    };
    let found = granted_keys(listed(&[grant("STATE_ACTIVE", &keys)]).as_bytes(), scope);
    assert_eq!(found.map(|read| read.len()), Ok(MAX_ROLE_KEYS));
    Ok(())
}


struct Sink(Arc<Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn debug_dispatch() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&LOGGING);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || Sink(shared.clone()))
        .finish();
    (Dispatch::new(subscriber), buffer)
}


pub fn text_of(buffer: &Mutex<Vec<u8>>) -> String {
    String::from_utf8_lossy(&lock(buffer)).into_owned()
}


fn marked_replies() -> Result<Vec<Grants>, TestError> {
    let everywhere = json!({
        "id": MARKER, "state": "STATE_ACTIVE", "roles": [{"key": MARKER, "displayName": MARKER}],
        "user": {"id": SUBJECT, "displayName": MARKER}, "project": {"id": PROJECT, "name": MARKER},
        "organization": {"id": ORGANISATION, "name": MARKER}, "extra": MARKER,
    });
    let fields = ["/user/id", "/project/id", "/organization/id", "/state", "/roles", "/user"];
    let marked = fields
        .iter()
        .map(|pointer| with_field(pointer, json!(MARKER)))
        .collect::<Result<Vec<_>, _>>()?;
    let bodies = marked.into_iter().chain([
        listed(&[everywhere]),
        page(&json!(MARKER), &[]),
        format!("{{\"{MARKER}"),
        json!({"pagination": MARKER}).to_string(),
        json!({"pagination": {}, "authorizations": MARKER}).to_string(),
        listed(&[json!(MARKER)]),
    ]);
    let refused = Grants::Answer(STATUS_FORBIDDEN, json!({"message": MARKER}).to_string());
    Ok(bodies.map(|body| Grants::Answer(STATUS_OK, body)).chain([refused]).collect())
}


#[tokio::test]
async fn no_text_of_the_grant_reply_reaches_a_log_the_audit_or_an_error() -> TestResult {
    for grants in marked_replies()? {
        let zit = new_zit();
        let (dispatch, buffer) = debug_dispatch();
        let requests = dispatch.clone();
        let fx = roles_fixture_with(&zit, |state| Ok(ApiState { dispatch: requests, ..state }))?;
        let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
        set_grants(&zit, grants);
        let runtime = roles_runtime(&zit)?;
        let outcome = with_default(&dispatch, || {
            read_checked(&runtime, &binding(SESSION, 0), &OffsetDateTime::now_utc, &AtomicBool::new(false))
        });
        assert!(!format!("{outcome:?}").contains(MARKER));
        let guard = set_default(&dispatch);
        let reply = call(&fx.router, "GET", "/auth/me", Some(&token)).await?;
        drop(guard);
        assert_ne!(reply.status().as_u16(), STATUS_OK);
        let body = axum::body::to_bytes(reply.into_body(), usize::from(u16::MAX)).await?;
        assert!(!String::from_utf8_lossy(&body).contains(MARKER));
        let log = text_of(&buffer);
        assert!(
            log.contains("identity provider roles not read") || log.contains("roles changed at the identity provider"),
            "{log}"
        );
        assert!(!log.contains(MARKER), "{log}");
        assert!(!std::fs::read_to_string(&fx.config.audit_log)?.contains(MARKER));
    }
    Ok(())
}


#[test]
fn each_class_is_warned_by_name_at_powers_of_two() -> TestResult {
    let (dispatch, buffer) = debug_dispatch();
    let fx = fixture_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let faults = [RolesFault::Unreadable, RolesFault::RightMissing, RolesFault::ClientRefused];
    for fault in faults {
        let counts: Vec<u64> = (0..THREE_DEFERRALS).map(|_| note_unread(&fx.state, fault)).collect();
        assert_eq!(counts, (1..=THREE_DEFERRALS).collect::<Vec<u64>>());
    }
    let log = text_of(&buffer);
    for class in ["roles unreadable", "right missing", "login client refused"] {
        assert_eq!(log.matches(class).count(), TWO_CALLS, "{log}");
    }
    assert!(log.contains("WARN"));
    Ok(())
}


#[test]
fn the_project_is_digits_and_an_audience_and_its_absence_is_warned_once() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("zitadel.yaml");
    let oidc = parse_oidc_config(ROLES_CONFIG, "oidc.yaml", &builtin_catalog())?;
    let load = |text: &str| -> Result<(Option<Option<String>>, String), TestError> {
        std::fs::write(&path, text)?;
        let (dispatch, buffer) = debug_dispatch();
        let loaded = with_default(&dispatch, || load_zitadel(&path, &oidc));
        Ok((loaded.ok().map(|runtime| runtime.config.roles_project), text_of(&buffer)))
    };
    let warning = "roles_project is not set";
    let (absent, absent_log) = load(LOGIN_FILE)?;
    assert_eq!(absent, Some(None));
    assert_eq!(absent_log.matches(warning).count(), 1);
    let (present, present_log) = load(&format!("{LOGIN_FILE}roles_project: \"456\"\n"))?;
    assert_eq!(present, Some(Some(PROJECT.to_owned())));
    assert!(!present_log.contains(warning));
    for refused in ["\"457\"", "notdigits", "\"\""] {
        assert_eq!(load(&format!("{LOGIN_FILE}roles_project: {refused}\n"))?.0, None, "{refused}");
    }
    assert!(!valid_project("notdigits", &oidc.additional_audiences));
    assert!(!valid_project("457", &oidc.additional_audiences));
    Ok(())
}


fn proof(fx: &Fixture, tenant: &str, user: &str) -> TestResult {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let stored = StepUpProof {
        request_id: "r1".to_owned(),
        tenant: tenant.to_owned(),
        subject: user.to_owned(),
        verified_at: now - PROOF_SECONDS,
    };
    store_proof(
        &mut lock_tables(&fx.state),
        (tenant.to_owned(), user.to_owned(), "r1".to_owned()),
        stored,
        now,
    )?;
    Ok(())
}


fn proof_owners(fx: &Fixture) -> Vec<(String, String)> {
    lock_tables(&fx.state)
        .proofs
        .keys()
        .map(|(tenant, user, _)| (tenant.clone(), user.clone()))
        .collect()
}


#[tokio::test]
async fn a_logout_and_a_role_change_drop_the_proofs_of_that_user_only() -> TestResult {
    let others = [("acme".to_owned(), READER.to_owned()), ("globex".to_owned(), USER.to_owned())];
    for logout in [true, false] {
        let zit = new_zit();
        let fx = roles_fixture(&zit)?;
        let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
        proof(&fx, MODULE_TENANT, USER)?;
        for (tenant, user) in &others {
            proof(&fx, tenant, user)?;
        }
        set_grants(&zit, holds(&[RESPONDERS]));
        let status = if logout {
            call(&fx.router, "POST", "/auth/logout", Some(&token)).await?.status().as_u16()
        } else {
            status_of(&fx.router, "/auth/me", &token).await?
        };
        assert_eq!(status, if logout { STATUS_NO_CONTENT } else { STATUS_UNAUTHORISED });
        assert_eq!(proof_owners(&fx), others, "logout {logout}");
        pool_free(&fx).await?;
    }
    Ok(())
}


#[tokio::test]
async fn a_role_change_whose_record_fails_still_ends_the_session() -> TestResult {
    let zit = new_zit();
    set_grants(&zit, holds(&[RESPONDERS]));
    let fx = roles_fixture_with(&zit, |state| {
        Ok(ApiState {
            audit: core_audit::log::new_log(
                std::fs::File::open("/dev/null")?,
                core_audit::model::GENESIS_HASH,
                core_audit::log::sync_file,
            ),
            ..state
        })
    })?;
    let token = sign_in(&fx.state, SESSION, DUE_SECONDS, &["analyst"])?;
    assert_ne!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    assert!(!session_exists(&fx, &token));
    assert!(roles_of(&fx.state, MODULE_TENANT, USER).is_empty());
    Ok(())
}
