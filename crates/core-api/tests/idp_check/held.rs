//! The session of a request that is still open, checked again (R04T8C1).

use super::*;
use crate::roles::{debug_dispatch, holds, roles_fixture, set_grants, sign_in, text_of, ANALYSTS, ONE_FLIGHT_CALLS, USER};
use core_api::idp_check::{
    held_outcome, recheck_held, route_changes_state, Held, HeldRequest, MAX_IDP_CHECKS, REASON_HELD_REFUSED, REASON_IDP_ROLES,
    REASON_PERMISSION_LOST, REASON_ROUTE_REFUSED, REASON_SESSION_ENDED,
};
use core_api::middleware::{deny, REASON_ACCOUNTS_UNREADABLE, REASON_UNKNOWN_ROLE};
use core_api::model::{ApiError, ApiIdentity, ClientSource, Decision};
use core_api::reload::revoke_changed_roles;
use core_api::types::SharedState;
use core_auth::session::revocation_marker;
use core_auth::store::update_store_file;
use core_auth::types::RoleCatalog;
use tracing::dispatcher::set_default;


const SENSITIVE_ROUTE: &str = "GET /example/events";


const ORDINARY_ROUTE: &str = "GET /example/ping";


const CHANGE_ROUTE: &str = "POST /example/change";


const REQUEST: &str = "first-request";


const CLIENT: &str = "[::ffff:192.0.2.7]:40000";


const CLIENT_ADDRESS: &str = "192.0.2.7";


const FORWARDER: &str = "198.51.100.1";


const READ_PERMISSION: &str = "events.read";


const READER_ROLE: &str = "reader";


const PERMISSION_ROUTES: [&str; 3] = [SENSITIVE_ROUTE, ORDINARY_ROUTE, CHANGE_ROUTE];


const SIX_SECONDS: i64 = 6;


const IDLE_LIMIT: i64 = 900;


const ABSOLUTE_LIMIT: i64 = 28_800;


const CHECK_STEP: usize = 30;


const AT_ONCE: usize = 64;


const WAIT_SECONDS: u64 = 6;


const BUSY_ROUNDS: usize = 10;


const TWO_ENDS: usize = 2;


const START_SECONDS: i64 = 2_000_000_000;


const HOUR: i64 = 3_600;


const SECOND_BEARER: &str = "second";


fn frozen_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + TimeDuration::seconds(START_SECONDS)
}


/// The injected clock is a function pointer: its steps are made on the stamps of the sessions, `seconds` later or (negative) earlier.
fn pass(fx: &Fixture, seconds: i64) {
    let step = TimeDuration::seconds(seconds);
    lock_auth(&fx.state).sessions.values_mut().for_each(|session| {
        session.created_at -= step;
        session.last_seen -= step;
        session.idp.iter_mut().for_each(|bound| bound.last_checked -= step);
    });
}


fn held(route: &str, token: &str, user: &str) -> Result<HeldRequest, TestError> {
    Ok(HeldRequest {
        route: route.to_owned(),
        bearer: SecretString::from(token.to_owned()),
        source: ClientSource {
            address: CLIENT.parse()?,
            forwarded_by: Some(FORWARDER.parse()?),
        },
        request_id: REQUEST.to_owned(),
        user: user.to_owned(),
    })
}


async fn check(state: &SharedState, route: &str, token: &str) -> Result<Held, TestError> {
    let user = lock_auth(state)
        .sessions
        .get(&hash_token(token))
        .map_or_else(|| READER.to_owned(), |session| session.user.clone());
    Ok(timeout(HANG_GUARD, recheck_held(state, held(route, token, &user)?)).await?)
}


fn requests(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    Ok(audit_lines(fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("api.request")))
        .collect())
}


fn assert_one_end(fx: &Fixture, (route, user): (&str, &str), (status, reason): (u16, &str)) -> TestResult {
    let records = requests(fx)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(records.len(), 1, "{reason}");
    assert_eq!(record.get("actor_id"), Some(&json!(user)));
    assert_eq!(record.get("target"), Some(&json!(route)));
    assert_eq!(record.get("tenant"), Some(&json!("acme")));
    assert_eq!(record.get("outcome"), Some(&json!("denied")));
    assert_eq!(record.get("request_id"), Some(&json!(REQUEST)));
    assert_eq!(
        record.get("parameters"),
        Some(&json!({"source": CLIENT_ADDRESS, "forwarded_by": FORWARDER, "status": status.to_string(), "reason": reason}))
    );
    Ok(())
}


fn without_permission(catalog: &RoleCatalog) -> RoleCatalog {
    let mut reduced = catalog.clone();
    reduced.values_mut().for_each(|permissions| {
        permissions.remove(READ_PERMISSION);
    });
    reduced
}


fn plain_fixture() -> Result<Fixture, TestError> {
    LazyLock::force(&LOGGING);
    fixture_with(|state| Ok(privileged_access(state)))
}


#[tokio::test]
async fn a_good_session_is_alive_and_nothing_is_recorded() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert_eq!(calls(&zit), 1);
    assert!(audit_lines(&fx)?.is_empty());
    let plain = plain_fixture()?;
    let unbound = mint(&plain, None)?;
    assert_eq!(check(&plain.state, SENSITIVE_ROUTE, &unbound).await?, Held::Alive);
    assert!(audit_lines(&plain)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_session_revoked_past_its_end_or_without_account_ends_with_one_record_that_names_the_user() -> TestResult {
    let revoke = |fx: &Fixture| -> TestResult {
        lock_auth(&fx.state).sessions.clear();
        Ok(())
    };
    let age = |fx: &Fixture| -> TestResult {
        lock_auth(&fx.state)
            .sessions
            .values_mut()
            .for_each(|session| session.created_at -= TimeDuration::seconds(ABSOLUTE_LIMIT));
        Ok(())
    };
    let remove = |fx: &Fixture| -> TestResult {
        update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
            accounts.clear();
            Ok(())
        })?
        .saved?;
        Ok(())
    };
    let mark = |fx: &Fixture| -> TestResult {
        update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
            accounts
                .values_mut()
                .for_each(|account| account.sessions_valid_after = Some(revocation_marker(OffsetDateTime::now_utc())));
            Ok(())
        })?
        .saved?;
        Ok(())
    };
    let ends: Vec<&dyn Fn(&Fixture) -> TestResult> = vec![&revoke, &age, &remove, &mark];
    for end in ends {
        let zit = new_zit();
        let fx = zitadel_fixture(&zit)?;
        let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
        end(&fx)?;
        let ended = recheck_held(&fx.state, held(SENSITIVE_ROUTE, &token, READER)?).await;
        assert_eq!(ended, Held::Ended(REASON_SESSION_ENDED));
        assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, REASON_SESSION_ENDED))?;
        assert!(!session_exists(&fx, &token));
        assert_eq!(calls(&zit), 0);
        let again = recheck_held(&fx.state, held(SENSITIVE_ROUTE, &token, READER)?).await;
        assert_eq!(again, ended);
        assert_eq!(requests(&fx)?.len(), TWO_ENDS);
    }
    Ok(())
}


#[tokio::test]
async fn a_logout_through_the_api_ends_the_held_request() -> TestResult {
    let fx = plain_fixture()?;
    let token = mint(&fx, None)?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    let logout = call(&fx.router, "POST", "/auth/logout", Some(&token)).await?;
    assert_eq!(logout.status().as_u16(), STATUS_NO_CONTENT);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_SESSION_ENDED));
    Ok(())
}


#[tokio::test]
async fn a_reload_that_takes_the_permission_away_ends_the_session_first() -> TestResult {
    let fx = plain_fixture()?;
    let token = mint(&fx, None)?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    let next = without_permission(&builtin_catalog());
    {
        let mut auth = lock_auth(&fx.state);
        let previous = fx.state.catalog.swap(Arc::new(next.clone()));
        assert_eq!(revoke_changed_roles(&mut auth, &previous, &next), 1);
    }
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_SESSION_ENDED));
    assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, REASON_SESSION_ENDED))
}


#[tokio::test]
async fn a_permission_or_a_role_missing_from_the_catalog_in_use_ends_the_request() -> TestResult {
    let mut no_role = builtin_catalog();
    no_role.remove(READER_ROLE);
    let cases = [
        (without_permission(&builtin_catalog()), STATUS_FORBIDDEN, REASON_PERMISSION_LOST, true),
        (no_role, STATUS_UNAUTHORISED, REASON_UNKNOWN_ROLE, false),
    ];
    for (catalog, status, reason, kept) in cases {
        let fx = plain_fixture()?;
        let token = mint(&fx, None)?;
        fx.state.catalog.store(Arc::new(catalog));
        assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(reason));
        assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (status, reason))?;
        assert_eq!(session_exists(&fx, &token), kept);
    }
    Ok(())
}


#[tokio::test]
async fn a_session_ended_by_zitadel_or_an_outage_ends_the_request_and_the_session() -> TestResult {
    let cases = [
        (Mode::Gone, REASON_IDP_ENDED),
        (Mode::Down, REASON_IDP_UNREACHABLE),
        (Mode::ClientRefused, REASON_IDP_CLIENT_REFUSED),
    ];
    for (mode, reason) in cases {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
        assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(reason));
        assert!(!session_exists(&fx, &token));
        assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, reason))?;
        assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
        assert_eq!(calls(&zit), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_role_taken_away_at_zitadel_is_seen_within_the_privileged_delay() -> TestResult {
    let ended = Held::Ended(REASON_IDP_ROLES);
    let cases = [
        (SENSITIVE_ROUTE, SIX_SECONDS, ended),
        (CHANGE_ROUTE, SIX_SECONDS, ended),
        (ORDINARY_ROUTE, SIX_SECONDS, Held::Alive),
        (ORDINARY_ROUTE, DUE_SECONDS, ended),
        (SENSITIVE_ROUTE, 0, Held::Alive),
    ];
    for (route, age, expected) in cases {
        let zit = new_zit();
        set_grants(&zit, holds(&[]));
        let fx = roles_fixture(&zit)?;
        let token = sign_in(&fx.state, SESSION, age, &["analyst"])?;
        assert_eq!(check(&fx.state, route, &token).await?, expected, "{route} {age}");
        assert_eq!(session_exists(&fx, &token), expected == Held::Alive);
        if expected == ended {
            assert_one_end(&fx, (route, USER), (STATUS_UNAUTHORISED, REASON_IDP_ROLES))?;
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_role_taken_and_given_back_between_two_checks_is_not_seen() -> TestResult {
    let zit = new_zit();
    set_grants(&zit, holds(&[ANALYSTS]));
    let fx = roles_fixture(&zit)?;
    let token = sign_in(&fx.state, SESSION, SIX_SECONDS, &["analyst"])?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    set_grants(&zit, holds(&[]));
    set_grants(&zit, holds(&[ANALYSTS]));
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert_eq!(calls(&zit), ONE_FLIGHT_CALLS);
    Ok(())
}


#[tokio::test]
async fn a_full_pool_defers_and_keeps_the_session_until_a_place_is_free() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let all = fx.state.idp_pool.permits.clone().try_acquire_many_owned(u32::from(MAX_IDP_CHECKS))?;
    for _ in 0..BUSY_ROUNDS {
        assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Deferred);
    }
    assert!(session_exists(&fx, &token) && audit_lines(&fx)?.is_empty());
    assert_eq!(calls(&zit), 0);
    drop(all);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert_eq!(calls(&zit), 1);
    Ok(())
}


#[tokio::test]
async fn an_account_store_that_cannot_be_read_defers_and_the_guard_says_why() -> TestResult {
    let fx = plain_fixture()?;
    let token = mint(&fx, None)?;
    let good = std::fs::read(&fx.config.accounts_store)?;
    std::fs::write(&fx.config.accounts_store, "not json")?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Deferred);
    assert!(session_exists(&fx, &token) && audit_lines(&fx)?.is_empty());
    assert_eq!(status_of(&fx.router, "/example/events", &token).await?, STATUS_UNAUTHORISED);
    assert_eq!(reasons(&fx)?, [REASON_ACCOUNTS_UNREADABLE]);
    std::fs::write(&fx.config.accounts_store, good)?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert!(session_exists(&fx, &token));
    Ok(())
}


#[tokio::test]
async fn a_route_that_asks_for_no_permission_or_does_not_exist_ends_the_request() -> TestResult {
    let routes = [
        ("GET /open", Requirement::Public),
        ("GET /mine", Requirement::Session),
        ("POST /traces", Requirement::Sender(1)),
        ("POST /mail", Requirement::MailSender(1)),
    ];
    for route in ["GET /open", "GET /mine", "POST /traces", "POST /mail", "GET /nowhere", ""] {
        let zit = new_zit();
        let runtime = runtime_with(Some(&zit), FINGERPRINT)?;
        let rules = routes.clone();
        let fx = fixture_with(move |mut state| {
            state.oidc.store(Some(Arc::new(runtime)));
            rules.into_iter().for_each(|(key, requirement)| {
                state.access.insert(
                    key.to_owned(),
                    Rule {
                        requirement,
                        sensitive: true,
                    },
                );
            });
            Ok(state)
        })?;
        let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
        assert_eq!(check(&fx.state, route, &token).await?, Held::Ended(REASON_ROUTE_REFUSED), "{route}");
        assert_one_end(&fx, (route, READER), (STATUS_FORBIDDEN, REASON_ROUTE_REFUSED))?;
        assert!(session_exists(&fx, &token));
        assert_eq!(calls(&zit), 0);
    }
    Ok(())
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Revoked,
    PermissionGone,
    RoleGone,
    PoolFull,
    Provider(Mode),
    Unbound,
    RuntimeGone,
}


#[derive(Debug, PartialEq, Eq)]
struct Answer {
    status: u16,
    reason: Option<String>,
    kept: bool,
    calls: usize,
}


async fn answer_of(fx: &Fixture, (fault, route): (Fault, &str), by_guard: bool) -> Result<Answer, TestError> {
    let zit = new_zit();
    fx.state.oidc.store(Some(Arc::new(runtime_with(Some(&zit), FINGERPRINT)?)));
    fx.state.catalog.store(Arc::new(builtin_catalog()));
    let before = requests(fx)?.len();
    let token = mint(fx, (fault != Fault::Unbound).then(|| binding(SESSION, BETWEEN_SECONDS)))?;
    let mut no_role = builtin_catalog();
    no_role.remove(READER_ROLE);
    let mut taken = None;
    match fault {
        Fault::Revoked => lock_auth(&fx.state).sessions.clear(),
        Fault::PermissionGone => fx.state.catalog.store(Arc::new(without_permission(&builtin_catalog()))),
        Fault::RoleGone => fx.state.catalog.store(Arc::new(no_role)),
        Fault::PoolFull => taken = Some(fx.state.idp_pool.permits.clone().try_acquire_many_owned(u32::from(MAX_IDP_CHECKS))?),
        Fault::Provider(mode) => set_mode(&zit, mode),
        Fault::RuntimeGone => fx.state.oidc.store(Some(Arc::new(runtime_with(None, FINGERPRINT)?))),
        Fault::None | Fault::Unbound => {}
    }
    let (status, reason) = if by_guard {
        let (method, path) = route.split_once(' ').ok_or("no method")?;
        let status = call(&fx.router, method, path, Some(&token)).await?.status().as_u16();
        let unnamed = match status {
            STATUS_UNAUTHORISED => Some(REASON_SESSION_ENDED.to_owned()),
            STATUS_FORBIDDEN => Some(REASON_PERMISSION_LOST.to_owned()),
            _ => None,
        };
        let written = requests(fx)?.into_iter().nth(before);
        let named = written.and_then(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned));
        (status, named.or(unnamed))
    } else {
        match check(&fx.state, route, &token).await? {
            Held::Alive => (STATUS_OK, None),
            Held::Deferred => (STATUS_UNAVAILABLE, None),
            Held::Ended(reason) => {
                let recorded = requests(fx)?.get(before).and_then(|line| line.pointer("/parameters/status").cloned());
                let status = recorded.as_ref().and_then(Value::as_str).ok_or("no status")?.parse()?;
                (status, Some(reason.to_owned()))
            }
        }
    };
    drop(taken);
    Ok(Answer {
        status,
        reason,
        kept: session_exists(fx, &token),
        calls: calls(&zit),
    })
}


#[tokio::test]
async fn the_guard_and_the_new_check_give_the_same_answer() -> TestResult {
    let faults = [
        Fault::None,
        Fault::Revoked,
        Fault::PermissionGone,
        Fault::RoleGone,
        Fault::PoolFull,
        Fault::Provider(Mode::Gone),
        Fault::Provider(Mode::Down),
        Fault::Provider(Mode::Forbidden),
        Fault::Unbound,
        Fault::RuntimeGone,
    ];
    let fx = zitadel_fixture(&new_zit())?;
    let mut statuses = Vec::new();
    for fault in faults {
        for route in PERMISSION_ROUTES {
            let guard = answer_of(&fx, (fault, route), true).await?;
            assert_eq!(answer_of(&fx, (fault, route), false).await?, guard, "{fault:?} {route}");
            statuses.push(guard.status);
        }
    }
    let wanted = [STATUS_OK, STATUS_UNAUTHORISED, STATUS_FORBIDDEN, STATUS_UNAVAILABLE];
    assert!(wanted.iter().all(|status| statuses.contains(status)));
    Ok(())
}


#[tokio::test]
async fn checks_keep_a_session_past_its_idle_time_and_never_past_its_absolute_end() -> TestResult {
    LazyLock::force(&LOGGING);
    let fx = fixture_with(|state| {
        Ok(privileged_access(ApiState {
            clock: frozen_clock,
            ..state
        }))
    })?;
    let token = {
        let mut auth = lock_auth(&fx.state);
        create_session(&mut auth.sessions, READER, frozen_clock(), os_random)?
            .expose_secret()
            .to_owned()
    };
    let mut alive = Vec::new();
    for second in (0..ABSOLUTE_LIMIT).step_by(CHECK_STEP).skip(1) {
        pass(&fx, i64::try_from(CHECK_STEP)?);
        assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive, "{second}");
        alive.push(second);
    }
    assert!(alive.contains(&IDLE_LIMIT));
    assert_eq!(alive.last(), Some(&(ABSOLUTE_LIMIT - i64::try_from(CHECK_STEP)?)));
    assert!(audit_lines(&fx)?.is_empty());
    pass(&fx, i64::try_from(CHECK_STEP)?);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_SESSION_ENDED));
    Ok(())
}


#[tokio::test]
async fn a_clock_set_back_delays_the_zitadel_check_and_a_logout_still_ends_at_once() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::Gone);
    let runtime = runtime_with(Some(&zit), FINGERPRINT)?;
    let fx = fixture_with(move |state| {
        Ok(privileged_access(ApiState {
            clock: frozen_clock,
            oidc: ArcSwapOption::from_pointee(runtime),
            ..state
        }))
    })?;
    let token = {
        let mut auth = lock_auth(&fx.state);
        let created = create_session(&mut auth.sessions, READER, frozen_clock(), os_random)?;
        let bound = IdpBinding {
            last_checked: frozen_clock(),
            ..binding(SESSION, 0)
        };
        bind_idp(&mut auth.sessions, created.expose_secret(), bound);
        let copied = auth.sessions.get(&hash_token(created.expose_secret())).cloned().ok_or("no session")?;
        auth.sessions.insert(hash_token(SECOND_BEARER), copied);
        created.expose_secret().to_owned()
    };
    pass(&fx, -HOUR);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Alive);
    assert_eq!(calls(&zit), 0);
    lock_auth(&fx.state).sessions.remove(&hash_token(&token));
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_SESSION_ENDED));
    pass(&fx, HOUR + IDP_PRIVILEGED_FRESH_SECONDS);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, SECOND_BEARER).await?, Held::Ended(REASON_IDP_ENDED));
    Ok(())
}


#[tokio::test]
async fn a_new_login_with_other_roles_ends_the_held_request_of_the_old_session() -> TestResult {
    let zit = new_zit();
    let fx = roles_fixture(&zit)?;
    let old = sign_in(&fx.state, SESSION, 0, &["analyst"])?;
    let same = sign_in(&fx.state, SESSION, 0, &["analyst"])?;
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &old).await?, Held::Alive);
    sign_in(&fx.state, SESSION, 0, &["responder"])?;
    for token in [old, same] {
        let ended = recheck_held(&fx.state, held(SENSITIVE_ROUTE, &token, USER)?).await;
        assert_eq!(ended, Held::Ended(REASON_SESSION_ENDED));
    }
    assert!(requests(&fx)?.iter().all(|line| line.get("actor_id") == Some(&json!(USER))));
    Ok(())
}


fn spawn_checks(set: &mut JoinSet<Result<Held, String>>, state: &SharedState, tokens: Vec<String>) {
    tokens.into_iter().for_each(|token| {
        let shared = state.clone();
        set.spawn(async move {
            let request = held(SENSITIVE_ROUTE, &token, READER).map_err(|error| error.to_string())?;
            Ok(recheck_held(&shared, request).await)
        });
    });
}


async fn outcomes(set: &mut JoinSet<Result<Held, String>>, wanted: usize) -> Result<Vec<Held>, TestError> {
    let mut found = Vec::new();
    for _ in 0..wanted {
        found.push(timeout(HANG_GUARD, set.join_next()).await?.ok_or("no task left")???);
    }
    Ok(found)
}


#[tokio::test]
async fn sixty_four_checks_at_once_make_one_call_for_one_session_and_eight_for_many() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut one = JoinSet::new();
    spawn_checks(&mut one, &fx.state, vec![token; AT_ONCE]);
    assert!(outcomes(&mut one, AT_ONCE).await?.iter().all(|found| *found == Held::Alive));
    assert_eq!(calls(&zit), 1);
    hold(&zit);
    let tokens = (0..AT_ONCE)
        .map(|_| mint(&fx, Some(binding(SESSION, DUE_SECONDS))))
        .collect::<Result<Vec<_>, _>>()?;
    let mut many = JoinSet::new();
    spawn_checks(&mut many, &fx.state, tokens.clone());
    let places = usize::from(MAX_IDP_CHECKS);
    let refused = outcomes(&mut many, AT_ONCE - places).await?;
    assert!(refused.iter().all(|found| *found == Held::Deferred));
    release(&zit);
    assert!(outcomes(&mut many, places).await?.iter().all(|found| *found == Held::Alive));
    assert!(tokens.iter().all(|kept| session_exists(&fx, kept)));
    assert!(audit_lines(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_bearer_is_in_no_record_no_log_and_no_debug_text() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::Gone);
    let (dispatch, buffer) = debug_dispatch();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let shown = format!("{:?}", held(SENSITIVE_ROUTE, &token, READER)?);
    assert!(shown.contains(REQUEST) && !shown.contains(&token));
    let guard = set_default(&dispatch);
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_IDP_ENDED));
    assert_eq!(check(&fx.state, SENSITIVE_ROUTE, &token).await?, Held::Ended(REASON_SESSION_ENDED));
    drop(guard);
    let log = text_of(&buffer);
    let recorded = std::fs::read_to_string(&fx.config.audit_log)?;
    assert!(log.contains("identity provider check refused the session"), "{log}");
    assert!(recorded.contains(REASON_SESSION_ENDED));
    for secret in [token.clone(), hash_token(&token)] {
        assert!(!log.contains(&secret) && !recorded.contains(&secret));
    }
    Ok(())
}


#[tokio::test]
async fn a_check_dropped_while_it_waits_gives_its_place_back_and_its_end_is_told_once() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    set_mode(&zit, Mode::Gone);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut set = JoinSet::new();
    spawn_checks(&mut set, &fx.state, vec![token.clone()]);
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    assert_eq!(fx.state.idp_pool.permits.available_permits(), usize::from(MAX_IDP_CHECKS) - 1);
    set.abort_all();
    assert!(set.join_next().await.is_some_and(|joined| joined.is_err()));
    release(&zit);
    pool_free(&fx).await?;
    flights_done(&fx).await?;
    assert!(!session_exists(&fx, &token));
    assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, REASON_IDP_ENDED))
}


#[tokio::test(start_paused = true)]
async fn a_zitadel_that_never_answers_ends_the_request_after_six_seconds() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut set = JoinSet::new();
    spawn_checks(&mut set, &fx.state, vec![token.clone()]);
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    tokio::time::advance(Duration::from_secs(WAIT_SECONDS + 1)).await;
    let ended = timeout(Duration::from_secs(1), set.join_next()).await?.ok_or("no task left")???;
    assert_eq!(ended, Held::Ended(REASON_IDP_UNREACHABLE));
    assert!(!session_exists(&fx, &token));
    assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, REASON_IDP_UNREACHABLE))?;
    release(&zit);
    pool_free(&fx).await
}


#[tokio::test]
async fn the_record_carries_the_tenant_the_session_was_checked_under() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    set_mode(&zit, Mode::Gone);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut set = JoinSet::new();
    spawn_checks(&mut set, &fx.state, vec![token]);
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    let current = fx.state.identity.load_full();
    fx.state.identity.store(Arc::new(ApiIdentity {
        tenant: "globex".to_owned(),
        ..(*current).clone()
    }));
    release(&zit);
    assert_eq!(outcomes(&mut set, 1).await?, [Held::Ended(REASON_IDP_ENDED)]);
    assert_one_end(&fx, (SENSITIVE_ROUTE, READER), (STATUS_UNAUTHORISED, REASON_IDP_ENDED))
}


#[tokio::test]
async fn an_end_whose_record_cannot_be_written_is_still_an_end_with_one_error() -> TestResult {
    let (dispatch, buffer) = debug_dispatch();
    let fx = fixture_with(|state| {
        Ok(privileged_access(ApiState {
            audit: core_audit::log::new_log(
                std::fs::File::open("/dev/null")?,
                core_audit::model::GENESIS_HASH,
                core_audit::log::sync_file,
            ),
            ..state
        }))
    })?;
    let guard = set_default(&dispatch);
    let ended = check(&fx.state, SENSITIVE_ROUTE, "unknown").await?;
    drop(guard);
    assert_eq!(ended, Held::Ended(REASON_SESSION_ENDED));
    let log = text_of(&buffer);
    assert_eq!(log.matches("ERROR").count(), 1, "{log}");
    assert_eq!(log.matches("audit of a session end failed").count(), 1, "{log}");
    Ok(())
}


#[test]
fn only_what_could_not_be_known_is_deferred_and_an_unforeseen_error_ends() -> TestResult {
    let refused = |error: ApiError, reason: Option<&'static str>| {
        held_outcome(&Decision {
            reason,
            ..deny(READER, error)
        })
    };
    assert_eq!(refused(ApiError::Busy, None), Held::Deferred);
    assert_eq!(refused(ApiError::Unauthorized, Some(REASON_ACCOUNTS_UNREADABLE)), Held::Deferred);
    assert_eq!(
        refused(ApiError::Unauthorized, Some(REASON_UNKNOWN_ROLE)),
        Held::Ended(REASON_UNKNOWN_ROLE)
    );
    assert_eq!(refused(ApiError::Unauthorized, None), Held::Ended(REASON_SESSION_ENDED));
    assert_eq!(refused(ApiError::Forbidden, None), Held::Ended(REASON_PERMISSION_LOST));
    for error in [
        ApiError::Internal,
        ApiError::TooManyRequests,
        ApiError::ProviderUnavailable,
        ApiError::SenderBusy,
    ] {
        assert_eq!(refused(error, None), Held::Ended(REASON_HELD_REFUSED), "{error:?}");
    }
    Ok(())
}


#[test]
fn the_method_of_a_route_key_says_whether_it_changes_state() -> TestResult {
    for safe in ["GET /a", "HEAD /a", "OPTIONS /a"] {
        assert!(!route_changes_state(safe), "{safe}");
    }
    for changing in ["POST /a", "PUT /a", "PATCH /a", "DELETE /a", "OTHER /a", " /a", "", "get /a"] {
        assert!(route_changes_state(changing), "{changing}");
    }
    Ok(())
}
