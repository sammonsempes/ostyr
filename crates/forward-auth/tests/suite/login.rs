use crate::common::{file, service};
use crate::fixture::{cookie_for, NOW};
use crate::login_lab::{
    audit_text, body_of, build, call, cookie_value, engine_of, failing_random, header_of, json_of, lab, lab_over, lab_unloaded, lab_with_broken_keys,
    lab_with_full_audit, lab_with_pool, lab_with_random, lab_without_engines, oidc_runtime, post_json, send, set_cookies, with_header,
    without_header, Call, Endpoint, Lab, AUTH_HOST, AUTH_ORIGIN, FORWARDER, SB,
};
use crate::login_zit::{calls_of, hold_authorize, lock, wait_deletes, Patch, Read, CHALLENGE, CREDENTIAL_ID, ORGANISATION, RP_ID, RP_ORIGIN};
use crate::types::TestResult;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use core_api::middleware::PAGE_CSP;
use core_api::model::{Ceremony, OidcRuntime, Stage};
use core_api::zitadel_passkey_flow::{PASSKEY_PENDING_MAX, PASSKEY_PENDING_PER_SOURCE};
use core_auth::session::hash_token;
use core_config::reload::reload;
use data_encoding::BASE64URL_NOPAD;
use forward_auth::limits::{LOGIN_CONTEXTS_MAX, LOGIN_CONTEXTS_PER_SOURCE, MAX_SESSION_GROUPS};
use forward_auth::types::LoginContext;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;


pub const BINDING_LENGTH: usize = 43;


pub const TWO: usize = 2;


pub const TWO_MISSES: u64 = 2;


pub const THREE: usize = 3;


pub const TEN: usize = 10;


pub const SOURCE_TEXT: &str = "203.0.113.9";


pub const MAX_BODY: usize = 16_384;


pub const EXPIRED: i64 = 601;


pub const HOUR: u64 = 3_600;


pub const TWO_HOURS: u64 = 2;


pub const ELEVEN: usize = 11;


pub const WAIT_ATTEMPTS: usize = 600;


pub const POLL_MILLIS: u64 = 100;


pub const COUNTER: [u8; 4] = [0, 0, 0, 1];


pub const FLAGS_GOOD: u8 = 0x05;


pub fn assertion_with(challenge: &str, origin: &str, flags: u8, rp_id: &str) -> Value {
    let mut authenticator = Sha256::digest(rp_id.as_bytes()).to_vec();
    authenticator.push(flags);
    authenticator.extend_from_slice(&COUNTER);
    let client_data = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false});
    json!({"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": {
        "authenticatorData": BASE64URL_NOPAD.encode(&authenticator),
        "clientDataJSON": BASE64URL_NOPAD.encode(client_data.to_string().as_bytes()),
        "signature": BASE64URL_NOPAD.encode(b"signature-bytes"),
        "userHandle": "dXNlcg",
    }})
}


pub fn good_assertion() -> Value {
    assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_GOOD, RP_ID)
}


pub fn login_cookie(binding: &str) -> String {
    format!("__Host-ostyr-login={binding}")
}


pub async fn open_page(lab: &Lab, query: &str) -> Result<(String, Response), Box<dyn std::error::Error>> {
    let response = send(lab, Endpoint::Login, call(Method::GET, &format!("/login{query}"))).await?;
    let binding = cookie_value(&response, "__Host-ostyr-login").ok_or("no login cookie")?;
    Ok((binding, response))
}


pub fn start_call(binding: &str, name: &str) -> Call {
    with_header(post_json("/login/start", &json!({"username": name})), "cookie", &login_cookie(binding))
}


pub fn finish_call(binding: &str, id: &str, response: &Value) -> Call {
    with_header(
        post_json("/login/finish", &json!({"challenge_id": id, "response": response})),
        "cookie",
        &login_cookie(binding),
    )
}


pub async fn start_id(lab: &Lab, binding: &str, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let response = send(lab, Endpoint::Start, start_call(binding, name)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(json_of(response)
        .await?
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or("no challenge id")?
        .to_owned())
}


#[tokio::test]
async fn the_whole_flow_ends_in_the_auth_host_cookie() -> TestResult {
    let lab = lab()?;
    let (binding, page) = open_page(&lab, "").await?;
    assert_eq!(page.status(), StatusCode::OK);
    let id = start_id(&lab, &binding, "alice").await?;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookies(&response);
    assert_eq!(cookies.len(), TWO);
    assert!(cookies
        .iter()
        .any(|cookie| cookie.starts_with("__Host-ostyr-sso=") && cookie.contains("; Secure; HttpOnly; SameSite=Lax")));
    assert!(cookies.iter().all(|cookie| !cookie.contains("Domain")));
    assert_eq!(header_of(&response, "cache-control"), None);
    assert_eq!(json_of(response).await?, json!({"next": "/"}));
    assert!(audit_text(&lab)?.contains("user-1"));
    assert_eq!(wait_deletes(&lab.zit, 1).len(), 1);
    assert!(calls_of(&lab.zit).len() > THREE);
    assert_eq!(AUTH_HOST, "auth.example.org");
    assert!(
        body_of(send(&lab, Endpoint::Script, call(Method::GET, "/login/login.js")).await?)
            .await?
            .len()
            > TEN
    );
    Ok(())
}


pub async fn status_of(lab: &Lab, endpoint: Endpoint, asked: Call) -> Result<StatusCode, Box<dyn std::error::Error>> {
    Ok(send(lab, endpoint, asked).await?.status())
}


pub fn contexts_len(lab: &Lab) -> usize {
    lock(&lab.login.contexts).len()
}


pub fn ceremonies_len(lab: &Lab) -> usize {
    lock(&lab.login.ceremonies).len()
}


pub fn pending_len(lab: &Lab) -> Result<usize, Box<dyn std::error::Error>> {
    let runtime = lock(&lab.cell).clone();
    let count = lock(&runtime.pending).len();
    Ok(count)
}


pub fn floors_of(lab: &Lab) -> Vec<usize> {
    lock(&lab.zit.floors).clone()
}


pub async fn flow(lab: &Lab, name: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let (binding, _) = open_page(lab, "").await?;
    let id = start_id(lab, &binding, name).await?;
    Ok((binding, id))
}


pub async fn refused_finish(lab: &Lab, binding: &str, id: &str, assertion: &Value) -> TestResult {
    let response = send(lab, Endpoint::Finish, finish_call(binding, id, assertion)).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(set_cookies(&response).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_page_sets_a_host_only_lax_cookie_and_holds_nothing_of_the_request() -> TestResult {
    let lab = lab()?;
    let (binding, page) = open_page(&lab, &format!("?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2Fpath%3Fq%3D1&sb={SB}")).await?;
    assert_eq!(binding.len(), BINDING_LENGTH);
    let cookie = set_cookies(&page).pop().ok_or("no cookie")?;
    assert!(cookie.ends_with("; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"));
    assert!(!cookie.contains("Domain") && !cookie.contains("SameSite=None"));
    assert_eq!(header_of(&page, "content-security-policy").as_deref(), Some(PAGE_CSP));
    assert!(calls_of(&lab.zit).is_empty());
    let stored = lock(&lab.login.contexts).values().next().cloned().ok_or("no context")?;
    assert_eq!(
        stored.rd.as_ref().map(|found| (found.host.as_str(), found.target.as_str())),
        Some(("wiki.example.org", "/path?q=1"))
    );
    let text = String::from_utf8(body_of(page).await?)?;
    assert!(!text.contains("wiki") && text.contains("login.js"));
    Ok(())
}


#[tokio::test]
async fn a_bad_query_is_a_fixed_400_and_never_reflected() -> TestResult {
    let lab = lab()?;
    for query in [
        "?rd=https%3A%2F%2Fevil%2Eexample%2F",
        "?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2F&rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2F",
        "?other=1",
        "?rd=MARKER-7f3a9c",
    ] {
        let response = send(&lab, Endpoint::Login, call(Method::GET, &format!("/login{query}"))).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(set_cookies(&response).is_empty());
        let text = String::from_utf8(body_of(response).await?)?;
        assert!(!text.contains("MARKER") && !text.contains("evil"));
    }
    assert_eq!(contexts_len(&lab), 0);
    assert!(!audit_text(&lab)?.contains("MARKER"));
    Ok(())
}


#[tokio::test]
async fn a_new_page_replaces_the_context_of_a_valid_old_cookie() -> TestResult {
    let lab = lab()?;
    let (first, _) = open_page(&lab, "").await?;
    let again = with_header(call(Method::GET, "/login"), "cookie", &login_cookie(&first));
    let response = send(&lab, Endpoint::Login, again).await?;
    let second = cookie_value(&response, "__Host-ostyr-login").ok_or("no cookie")?;
    assert_ne!(first, second);
    assert_eq!(contexts_len(&lab), 1);
    Ok(())
}


#[tokio::test]
async fn a_replaced_context_ends_its_ceremony() -> TestResult {
    let lab = lab()?;
    let (binding, _) = flow(&lab, "alice").await?;
    assert_eq!(ceremonies_len(&lab), 1);
    let again = with_header(call(Method::GET, "/login"), "cookie", &login_cookie(&binding));
    send(&lab, Endpoint::Login, again).await?;
    assert_eq!(ceremonies_len(&lab), 0);
    assert_eq!(wait_deletes(&lab.zit, 1).len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_hosts_and_the_forwarder_are_checked_before_any_work() -> TestResult {
    let lab = lab()?;
    let other = with_header(
        without_header(call(Method::GET, "/login"), "x-forwarded-host"),
        "x-forwarded-host",
        "wiki.example.org",
    );
    assert_eq!(status_of(&lab, Endpoint::Login, other).await?, StatusCode::NOT_FOUND);
    let two = with_header(call(Method::GET, "/login"), "x-forwarded-host", AUTH_HOST);
    assert_eq!(status_of(&lab, Endpoint::Login, two).await?, StatusCode::NOT_FOUND);
    let none = without_header(call(Method::GET, "/login"), "x-forwarded-host");
    assert_eq!(status_of(&lab, Endpoint::Login, none).await?, StatusCode::NOT_FOUND);
    let untrusted = Call {
        trusted: false,
        ..call(Method::GET, "/login")
    };
    assert_eq!(status_of(&lab, Endpoint::Login, untrusted).await?, StatusCode::FORBIDDEN);
    let port = with_header(
        without_header(call(Method::GET, "/login"), "x-forwarded-host"),
        "x-forwarded-host",
        "auth.example.org:443",
    );
    assert_eq!(status_of(&lab, Endpoint::Login, port).await?, StatusCode::OK);
    assert_eq!(contexts_len(&lab), 1);
    Ok(())
}


#[tokio::test]
async fn a_request_without_a_peer_address_is_a_503() -> TestResult {
    let lab = lab()?;
    let request = axum::http::Request::builder()
        .uri("/login")
        .header("x-forwarded-host", AUTH_HOST)
        .extension(core_api::model::ForwardedBy(FORWARDER.parse()?))
        .body(axum::body::Body::empty())?;
    let response = forward_auth::login::login_endpoint(
        axum::extract::State(lab.app.clone()),
        axum::Extension(lab.runtime.clone()),
        axum::Extension(lab.login.clone()),
        request,
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[tokio::test]
async fn the_index_shows_the_state_of_the_session_and_nothing_else() -> TestResult {
    let lab = lab()?;
    let out = String::from_utf8(body_of(send(&lab, Endpoint::Index, call(Method::GET, "/")).await?).await?)?;
    assert!(out.contains("Not signed in") && !out.contains("Sign out"));
    let cookie = cookie_for(&lab.world, "alice", &["soc-analysts"], AUTH_HOST, NOW)?;
    let signed = with_header(call(Method::GET, "/"), "cookie", &format!("__Host-ostyr-sso={cookie}"));
    let response = send(&lab, Endpoint::Index, signed).await?;
    assert_eq!(header_of(&response, "content-security-policy").as_deref(), Some(PAGE_CSP));
    assert!(String::from_utf8(body_of(response).await?)?.contains("Sign out"));
    let wrong = cookie_for(&lab.world, "alice", &["soc-analysts"], "wiki.example.org", NOW)?;
    let foreign = with_header(call(Method::GET, "/"), "cookie", &format!("__Host-ostyr-sso={wrong}"));
    assert!(String::from_utf8(body_of(send(&lab, Endpoint::Index, foreign).await?).await?)?.contains("Not signed in"));
    let bytes = with_header(call(Method::GET, "/"), "cookie", "__Host-ostyr-sso=\u{e9}");
    assert_eq!(status_of(&lab, Endpoint::Index, bytes).await?, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn logout_needs_the_same_origin_and_clears_only_this_cookie() -> TestResult {
    let lab = lab()?;
    for asked in [
        with_header(call(Method::POST, "/logout"), "origin", "https://evil.example"),
        call(Method::POST, "/logout"),
        with_header(call(Method::POST, "/logout"), "sec-fetch-site", "cross-site"),
    ] {
        let response = send(&lab, Endpoint::Logout, asked).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(set_cookies(&response).is_empty());
    }
    for asked in [
        with_header(call(Method::POST, "/logout"), "origin", AUTH_ORIGIN),
        with_header(call(Method::POST, "/logout"), "sec-fetch-site", "same-origin"),
    ] {
        let response = send(&lab, Endpoint::Logout, asked).await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            set_cookies(&response),
            ["__Host-ostyr-sso=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"]
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_start_without_a_known_cookie_is_the_one_401_and_makes_no_zitadel_call() -> TestResult {
    let lab = lab()?;
    let none = post_json("/login/start", &json!({"username": "alice"}));
    assert_eq!(status_of(&lab, Endpoint::Start, none).await?, StatusCode::UNAUTHORIZED);
    let unknown = start_call(&"A".repeat(BINDING_LENGTH), "alice");
    assert_eq!(status_of(&lab, Endpoint::Start, unknown).await?, StatusCode::UNAUTHORIZED);
    let short = start_call("short", "alice");
    assert_eq!(status_of(&lab, Endpoint::Start, short).await?, StatusCode::UNAUTHORIZED);
    assert!(calls_of(&lab.zit).is_empty());
    assert!(floors_of(&lab).is_empty());
    assert!(audit_text(&lab)?.contains("no_context"));
    Ok(())
}


#[tokio::test]
async fn the_cookie_must_be_one_and_visible() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    let two = with_header(start_call(&binding, "alice"), "cookie", &login_cookie(&binding));
    assert_eq!(status_of(&lab, Endpoint::Start, two).await?, StatusCode::UNAUTHORIZED);
    let odd = with_header(
        post_json("/login/start", &json!({"username": "alice"})),
        "cookie",
        "__Host-ostyr-login=\u{e9}",
    );
    assert_eq!(status_of(&lab, Endpoint::Start, odd).await?, StatusCode::UNAUTHORIZED);
    assert!(calls_of(&lab.zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_start_checks_the_origin_the_media_type_and_the_body() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    let cross = with_header(without_header(start_call(&binding, "alice"), "origin"), "origin", "https://evil.example");
    assert_eq!(status_of(&lab, Endpoint::Start, cross).await?, StatusCode::FORBIDDEN);
    let no_origin = without_header(start_call(&binding, "alice"), "origin");
    assert_eq!(status_of(&lab, Endpoint::Start, no_origin).await?, StatusCode::FORBIDDEN);
    let text = with_header(
        without_header(start_call(&binding, "alice"), "content-type"),
        "content-type",
        "text/plain",
    );
    assert_eq!(status_of(&lab, Endpoint::Start, text).await?, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let charset = with_header(
        without_header(start_call(&binding, "alice"), "content-type"),
        "content-type",
        "Application/JSON; charset=utf-8",
    );
    assert_eq!(status_of(&lab, Endpoint::Start, charset).await?, StatusCode::OK);
    let (other, _) = open_page(&lab, "").await?;
    let mut unknown = start_call(&other, "alice");
    unknown.body = json!({"username": "alice", "extra": 1}).to_string().into_bytes();
    assert_eq!(status_of(&lab, Endpoint::Start, unknown).await?, StatusCode::BAD_REQUEST);
    let mut huge = start_call(&other, "alice");
    huge.body = vec![b'a'; MAX_BODY + 1];
    assert_eq!(status_of(&lab, Endpoint::Start, huge).await?, StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}


#[tokio::test]
async fn known_unknown_and_malformed_names_get_the_same_reply_shape() -> TestResult {
    let lab = lab()?;
    let mut shapes = Vec::new();
    for name in ["alice", "nobody", "not a name!"] {
        let (binding, _) = open_page(&lab, "").await?;
        let response = send(&lab, Endpoint::Start, start_call(&binding, name)).await?;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_of(response).await?;
        shapes.push((
            body.pointer("/options/publicKey/rpId").cloned(),
            body.pointer("/options/publicKey/challenge").cloned(),
        ));
    }
    assert!(shapes.windows(TWO).all(|pair| pair.first() == pair.get(1)));
    assert_eq!(floors_of(&lab).len(), THREE);
    Ok(())
}


#[tokio::test]
async fn the_floor_runs_after_every_zitadel_call_and_never_on_a_cap_refusal() -> TestResult {
    let lab = lab()?;
    lock(&lab.zit.flags).down = true;
    let (binding, _) = open_page(&lab, "").await?;
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(floors_of(&lab).len(), 1);
    lock(&lab.zit.flags).down = false;
    fill_ceremonies(&lab, SOURCE_TEXT, PASSKEY_PENDING_PER_SOURCE)?;
    lock(&lab.zit.floors).clear();
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(floors_of(&lab).is_empty());
    Ok(())
}


pub fn fill_ceremonies(lab: &Lab, source: &str, count: usize) -> TestResult {
    let runtime = lock(&lab.cell).clone();
    let mut map = lock(&lab.login.ceremonies);
    for index in 0..count {
        map.insert(
            format!("{source}-{index}"),
            Ceremony {
                runtime: runtime.clone(),
                source: source.to_owned(),
                expires: time::OffsetDateTime::now_utc() + Duration::from_secs(HOUR),
                stage: Stage::Reserved,
            },
        );
    }
    Ok(())
}


#[tokio::test]
async fn the_ceremony_caps_refuse_before_any_zitadel_call() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    fill_ceremonies(&lab, "198.51.100.1", PASSKEY_PENDING_MAX)?;
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(calls_of(&lab.zit).is_empty());
    lock(&lab.login.ceremonies).clear();
    fill_ceremonies(&lab, SOURCE_TEXT, PASSKEY_PENDING_PER_SOURCE)?;
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(calls_of(&lab.zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_context_caps_are_counted_429s_before_any_zitadel_call() -> TestResult {
    let lab = lab()?;
    for _ in 0..LOGIN_CONTEXTS_PER_SOURCE {
        open_page(&lab, "").await?;
    }
    let refused = send(&lab, Endpoint::Login, call(Method::GET, "/login")).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(audit_text(&lab)?.contains("login_source_full"));
    let mut other = call(Method::GET, "/login");
    other.source = "198.51.100.77".parse()?;
    assert_eq!(status_of(&lab, Endpoint::Login, other).await?, StatusCode::OK);
    {
        let mut map = lock(&lab.login.contexts);
        for index in 0..LOGIN_CONTEXTS_MAX {
            map.insert(
                format!("key-{index}"),
                LoginContext {
                    rd: None,
                    source: format!("source-{index}"),
                    created: time::OffsetDateTime::now_utc(),
                    challenge_id: None,
                },
            );
        }
    }
    let mut third = call(Method::GET, "/login");
    third.source = "198.51.100.78".parse()?;
    assert_eq!(status_of(&lab, Endpoint::Login, third).await?, StatusCode::TOO_MANY_REQUESTS);
    assert!(audit_text(&lab)?.contains("login_table_full"));
    assert!(calls_of(&lab.zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn an_expired_context_is_pruned_and_cannot_start() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    lock(&lab.login.contexts)
        .values_mut()
        .for_each(|context| context.created -= time::Duration::seconds(EXPIRED));
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::UNAUTHORIZED
    );
    open_page(&lab, "").await?;
    assert_eq!(contexts_len(&lab), 1);
    Ok(())
}


#[tokio::test]
async fn an_expired_context_ends_its_ceremony_when_pruned() -> TestResult {
    let lab = lab()?;
    flow(&lab, "alice").await?;
    lock(&lab.login.contexts)
        .values_mut()
        .for_each(|context| context.created -= time::Duration::seconds(EXPIRED));
    open_page(&lab, "").await?;
    assert_eq!(ceremonies_len(&lab), 0);
    Ok(())
}


#[tokio::test]
async fn a_finish_checks_the_binding_the_challenge_and_single_use() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    let (other, other_id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &other, &id, &good_assertion()).await?;
    assert_eq!(ceremonies_len(&lab), 1);
    let granted = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(granted.status(), StatusCode::OK);
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    let none = post_json("/login/finish", &json!({"challenge_id": other_id, "response": good_assertion()}));
    assert_eq!(status_of(&lab, Endpoint::Finish, none).await?, StatusCode::UNAUTHORIZED);
    refused_finish(&lab, &other, &other_id, &good_assertion()).await?;
    Ok(())
}


#[tokio::test]
async fn a_finish_removes_the_context_before_it_checks_anything() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &binding, "x", &json!({})).await?;
    assert_eq!(contexts_len(&lab), 0);
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    Ok(())
}


#[tokio::test]
async fn a_finish_after_the_ceremony_expired_is_refused() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    lock(&lab.login.ceremonies)
        .values_mut()
        .for_each(|entry| entry.expires -= Duration::from_secs(HOUR * TWO_HOURS));
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    assert!(audit_text(&lab)?.contains("expired"));
    Ok(())
}


#[tokio::test]
async fn a_reserved_ceremony_cannot_finish() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    fill_ceremonies(&lab, SOURCE_TEXT, 1)?;
    let entry = lock(&lab.login.ceremonies).remove(&id).ok_or("no ceremony")?;
    let reserved = Ceremony {
        stage: Stage::Reserved,
        ..entry
    };
    lock(&lab.login.ceremonies).insert(id.clone(), reserved);
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    Ok(())
}


#[tokio::test]
async fn a_login_started_before_a_reload_is_refused_reloaded() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    *lock(&lab.cell) = Arc::new(OidcRuntime {
        fingerprint: "changed".to_owned(),
        ..oidc_runtime(&lab.zit)?
    });
    reload(engine_of(&lab));
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    assert_eq!(pending_len(&lab)?, 0);
    assert!(audit_text(&lab)?.contains("reloaded"));
    Ok(())
}


#[tokio::test]
async fn a_start_sweeps_only_the_entries_of_another_runtime() -> TestResult {
    let lab = lab()?;
    let (first, first_id) = flow(&lab, "alice").await?;
    let (second, second_id) = flow(&lab, "alice").await?;
    assert_eq!(ceremonies_len(&lab), TWO);
    let ok = send(&lab, Endpoint::Finish, finish_call(&first, &first_id, &good_assertion())).await?;
    assert_eq!(ok.status(), StatusCode::OK);
    let again = send(&lab, Endpoint::Finish, finish_call(&second, &second_id, &good_assertion())).await?;
    assert_eq!(again.status(), StatusCode::OK);
    let (third, _) = flow(&lab, "alice").await?;
    let stranger = Arc::new(oidc_runtime(&lab.zit)?);
    lock(&lab.login.ceremonies).insert(
        "stranger".to_owned(),
        Ceremony {
            runtime: stranger,
            source: "198.51.100.5".to_owned(),
            expires: time::OffsetDateTime::now_utc() + Duration::from_secs(HOUR),
            stage: Stage::Reserved,
        },
    );
    start_id(&lab, &third, "alice").await?;
    assert!(!lock(&lab.login.ceremonies).contains_key("stranger"));
    Ok(())
}


#[tokio::test]
async fn a_second_start_on_a_context_ends_the_older_ceremony() -> TestResult {
    let lab = lab()?;
    let (binding, first) = flow(&lab, "alice").await?;
    let second = start_id(&lab, &binding, "alice").await?;
    assert_ne!(first, second);
    assert_eq!(ceremonies_len(&lab), 1);
    refused_finish(&lab, &binding, &first, &good_assertion()).await?;
    Ok(())
}


#[tokio::test]
async fn a_passkey_session_that_does_not_prove_the_user_gives_no_cookie() -> TestResult {
    for read in [Read::NoWebauthn, Read::NoUserVerification, Read::Stale, Read::OtherOrganisation] {
        let lab = lab()?;
        lock(&lab.zit.flags).read = read;
        let (binding, id) = flow(&lab, "alice").await?;
        refused_finish(&lab, &binding, &id, &good_assertion()).await?;
        assert_eq!(wait_deletes(&lab.zit, 1).len(), 1);
        assert_eq!(pending_len(&lab)?, 0);
    }
    Ok(())
}


#[tokio::test]
async fn a_wrong_assertion_is_refused_and_its_session_deleted() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &binding, &id, &json!({"id": "x"})).await?;
    assert_eq!(wait_deletes(&lab.zit, 1).len(), 1);
    assert_eq!(pending_len(&lab)?, 0);
    let (other, other_id) = flow(&lab, "alice").await?;
    let wrong = assertion_with("wrongchallengewrongchallengewrongchallenge1", RP_ORIGIN, FLAGS_GOOD, RP_ID);
    refused_finish(&lab, &other, &other_id, &wrong).await?;
    let (third, third_id) = flow(&lab, "alice").await?;
    let foreign = assertion_with(CHALLENGE, "https://evil.example", FLAGS_GOOD, RP_ID);
    refused_finish(&lab, &third, &third_id, &foreign).await?;
    lock(&lab.zit.flags).patch = Patch::Refused;
    let (fourth, fourth_id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &fourth, &fourth_id, &good_assertion()).await?;
    assert_eq!(pending_len(&lab)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_decoy_grant_is_refused_and_counted_and_a_missing_decoy_sends_nothing() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "nobody").await?;
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    assert_eq!(lab.app.zitadel_decoy_misses.load(std::sync::atomic::Ordering::SeqCst), 1);
    lock(&lab.zit.flags).decoy_missing = true;
    let (other, other_id) = flow(&lab, "nobody").await?;
    lock(&lab.zit.calls).clear();
    refused_finish(&lab, &other, &other_id, &good_assertion()).await?;
    assert!(calls_of(&lab.zit).is_empty());
    assert_eq!(lab.app.zitadel_decoy_misses.load(std::sync::atomic::Ordering::SeqCst), TWO_MISSES);
    Ok(())
}


#[tokio::test]
async fn a_zitadel_that_is_down_fails_closed_with_a_503_and_no_cookie() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    lock(&lab.zit.flags).patch = Patch::Down;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies(&response).is_empty());
    assert_eq!(pending_len(&lab)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_panicking_worker_is_a_500_and_leaves_no_cookie() -> TestResult {
    let lab = lab()?;
    let (binding, id) = flow(&lab, "alice").await?;
    lock(&lab.zit.flags).patch = Patch::Panics;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(set_cookies(&response).is_empty());
    let (other, _) = open_page(&lab, "").await?;
    lock(&lab.zit.flags).panic_start = true;
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&other, "alice")).await?,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    Ok(())
}


#[tokio::test]
async fn the_identity_must_belong_to_the_organisation_and_name_a_rights_group() -> TestResult {
    let cases: Vec<(&str, Vec<(String, String)>)> = vec![
        ("999", vec![("soc-analysts".to_owned(), "123".to_owned())]),
        ("123", vec![("soc-analysts".to_owned(), "999".to_owned())]),
        ("123", vec![("other-group".to_owned(), "123".to_owned())]),
        ("123", Vec::new()),
        ("123", vec![("bad group".to_owned(), "123".to_owned())]),
        ("123", vec![("-bad".to_owned(), "123".to_owned())]),
    ];
    for (owner, roles) in cases {
        let lab = lab()?;
        {
            let mut flags = lock(&lab.zit.flags);
            flags.owner = owner.to_owned();
            flags.roles = roles;
        }
        let (binding, id) = flow(&lab, "alice").await?;
        refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    }
    Ok(())
}


#[tokio::test]
async fn only_the_groups_the_rights_file_names_reach_the_cookie_and_more_than_32_is_refused() -> TestResult {
    let names: Vec<String> = (0..=MAX_SESSION_GROUPS).map(|index| format!("group-{index}")).collect();
    let services: Vec<String> = names
        .chunks(ELEVEN)
        .enumerate()
        .map(|(index, chunk)| {
            service(
                &format!("svc-{index}"),
                &[&format!("host{index}.example.org")],
                &[],
                &chunk.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        })
        .collect();
    let lab = lab_over(&file(&services))?;
    lock(&lab.zit.flags).roles = names.iter().map(|name| (name.clone(), ORGANISATION.to_owned())).collect();
    let (binding, id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    assert!(audit_text(&lab)?.contains("too_many_groups"));
    lock(&lab.zit.flags).roles = names
        .iter()
        .take(MAX_SESSION_GROUPS)
        .map(|name| (name.clone(), ORGANISATION.to_owned()))
        .collect();
    let (other, other_id) = flow(&lab, "alice").await?;
    let ok = send(&lab, Endpoint::Finish, finish_call(&other, &other_id, &good_assertion())).await?;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(audit_text(&lab)?.contains("\"count\":\"32\""));
    Ok(())
}


#[tokio::test]
async fn a_subject_outside_the_cookie_grammar_is_the_one_401() -> TestResult {
    let lab = lab()?;
    lock(&lab.zit.flags).subject = "bad subject".to_owned();
    let (binding, id) = flow(&lab, "alice").await?;
    refused_finish(&lab, &binding, &id, &good_assertion()).await?;
    assert!(audit_text(&lab)?.contains("bad_subject"));
    Ok(())
}


#[tokio::test]
async fn a_token_error_text_reaches_no_reply_and_no_audit() -> TestResult {
    let lab = lab()?;
    lock(&lab.zit.flags).token_error = true;
    let (binding, id) = flow(&lab, "alice").await?;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert!(response.status().is_client_error() || response.status().is_server_error());
    assert!(set_cookies(&response).is_empty());
    let text = String::from_utf8(body_of(response).await?)?;
    assert!(!text.contains("MARKER"));
    assert!(!audit_text(&lab)?.contains("MARKER"));
    Ok(())
}


#[tokio::test]
async fn the_pool_never_queues_and_is_served_once_released() -> TestResult {
    let lab = lab_with_pool(1)?;
    let (first, _) = open_page(&lab, "").await?;
    let mut second_call = call(Method::GET, "/login");
    second_call.source = "198.51.100.20".parse()?;
    let second = send(&lab, Endpoint::Login, second_call).await?;
    let second_binding = cookie_value(&second, "__Host-ostyr-login").ok_or("no cookie")?;
    hold_authorize(&lab.zit, true);
    let held = {
        let (app, runtime, login) = (lab.app.clone(), lab.runtime.clone(), lab.login.clone());
        let request = build(start_call(&first, "alice"))?;
        tokio::spawn(forward_auth::login_flow::start_endpoint(
            axum::extract::State(app),
            axum::Extension(runtime),
            axum::Extension(login),
            request,
        ))
    };
    wait_for_call(&lab, "GET /authorize").await?;
    let mut refused = start_call(&second_binding, "alice");
    refused.source = "198.51.100.20".parse()?;
    assert_eq!(status_of(&lab, Endpoint::Start, refused).await?, StatusCode::TOO_MANY_REQUESTS);
    hold_authorize(&lab.zit, false);
    assert_eq!(held.await?.status(), StatusCode::OK);
    let mut served = start_call(&second_binding, "alice");
    served.source = "198.51.100.20".parse()?;
    assert_eq!(status_of(&lab, Endpoint::Start, served).await?, StatusCode::OK);
    Ok(())
}


pub async fn wait_for_call(lab: &Lab, wanted: &str) -> TestResult {
    let mut seen = calls_of(&lab.zit).iter().any(|call| call == wanted);
    for _ in 0..WAIT_ATTEMPTS {
        if !seen {
            tokio::time::sleep(Duration::from_millis(POLL_MILLIS)).await;
            seen = calls_of(&lab.zit).iter().any(|call| call == wanted);
        }
    }
    if seen {
        Ok(())
    } else {
        Err("hang guard: the call never arrived".into())
    }
}


#[tokio::test]
async fn a_context_removed_during_the_start_ends_the_new_ceremony() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    hold_authorize(&lab.zit, true);
    let held = {
        let (app, runtime, login) = (lab.app.clone(), lab.runtime.clone(), lab.login.clone());
        let request = build(start_call(&binding, "alice"))?;
        tokio::spawn(forward_auth::login_flow::start_endpoint(
            axum::extract::State(app),
            axum::Extension(runtime),
            axum::Extension(login),
            request,
        ))
    };
    wait_for_call(&lab, "GET /authorize").await?;
    lock(&lab.login.contexts).clear();
    hold_authorize(&lab.zit, false);
    assert_eq!(held.await?.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(ceremonies_len(&lab), 0);
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_is_a_500_not_a_cookie() -> TestResult {
    let lab = lab_with_random(failing_random)?;
    assert_eq!(
        status_of(&lab, Endpoint::Login, call(Method::GET, "/login")).await?,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let key = hash_token(&"A".repeat(BINDING_LENGTH));
    lock(&lab.login.contexts).insert(
        key,
        LoginContext {
            rd: None,
            source: SOURCE_TEXT.to_owned(),
            created: time::OffsetDateTime::now_utc(),
            challenge_id: None,
        },
    );
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&"A".repeat(BINDING_LENGTH), "alice")).await?,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    Ok(())
}


#[tokio::test]
async fn a_cookie_our_own_crypto_cannot_mint_is_a_500() -> TestResult {
    let lab = lab_with_broken_keys()?;
    let (binding, id) = flow(&lab, "alice").await?;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(set_cookies(&response).is_empty());
    Ok(())
}


#[tokio::test]
async fn an_engine_that_never_loaded_or_a_rights_file_naming_the_auth_host_answers_503() -> TestResult {
    let lab = lab_over(&file(&[service("auth", &[AUTH_HOST], &[], &["soc-analysts"])]))?;
    assert_eq!(
        status_of(&lab, Endpoint::Login, call(Method::GET, "/login")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let unloaded = lab_unloaded()?;
    assert_eq!(
        status_of(&unloaded, Endpoint::Login, call(Method::GET, "/login")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let bare = lab_without_engines()?;
    assert_eq!(
        status_of(&bare, Endpoint::Login, call(Method::GET, "/login")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}


#[tokio::test]
async fn verify_on_the_auth_host_is_a_403_with_no_cookie() -> TestResult {
    let lab = lab()?;
    let asked = crate::endpoint::asked(&[])?;
    let request = crate::endpoint::build(crate::endpoint::Asked {
        headers: vec![
            ("x-forwarded-host".to_owned(), AUTH_HOST.to_owned()),
            ("x-forwarded-uri".to_owned(), "/".to_owned()),
            ("x-forwarded-method".to_owned(), "GET".to_owned()),
        ],
        ..asked
    })?;
    let response = forward_auth::endpoint::verify_endpoint(axum::Extension(lab.runtime.clone()), request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(set_cookies(&response).is_empty());
    Ok(())
}


#[tokio::test]
async fn an_unforwarded_call_is_a_403_on_every_login_route() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    for (endpoint, asked) in [
        (Endpoint::Index, call(Method::GET, "/")),
        (Endpoint::Script, call(Method::GET, "/login/login.js")),
        (Endpoint::Logout, call(Method::POST, "/logout")),
        (Endpoint::Start, start_call(&binding, "alice")),
        (Endpoint::Finish, finish_call(&binding, "x", &good_assertion())),
    ] {
        let untrusted = Call { trusted: false, ..asked };
        assert_eq!(status_of(&lab, endpoint, untrusted).await?, StatusCode::FORBIDDEN);
    }
    Ok(())
}


#[tokio::test]
async fn a_login_whose_audit_cannot_be_written_gives_no_cookie() -> TestResult {
    let lab = lab_with_full_audit()?;
    let (binding, _) = open_page(&lab, "").await?;
    let id = start_id(&lab, &binding, "alice").await?;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_ne!(response.status(), StatusCode::OK);
    assert!(set_cookies(&response).iter().all(|cookie| !cookie.starts_with("__Host-ostyr-sso=v1")));
    Ok(())
}


#[tokio::test]
async fn a_runtime_without_a_relying_party_id_is_a_503_at_start() -> TestResult {
    let lab = lab()?;
    let (binding, _) = open_page(&lab, "").await?;
    let mut bare = oidc_runtime(&lab.zit)?;
    bare.fingerprint = "no-rp".to_owned();
    bare.zitadel.iter_mut().for_each(|zitadel| zitadel.config.rp_id = None);
    *lock(&lab.cell) = Arc::new(bare);
    reload(engine_of(&lab));
    assert_eq!(
        status_of(&lab, Endpoint::Start, start_call(&binding, "alice")).await?,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}


#[tokio::test]
async fn a_context_taken_between_the_peek_and_the_steps_is_a_counted_refusal() -> TestResult {
    let lab = lab()?;
    let (parts, _) = build(call(Method::GET, "/login"))?.into_parts();
    let gated = forward_auth::login::gate(&lab.runtime, &lab.login, &parts).map_err(|status| format!("gate refused: {status}"))?;
    let finish = forward_auth::login_flow::FinishCall {
        challenge_id: "none".to_owned(),
        response: serde_json::value::RawValue::from_string("{}".to_owned())?,
        key: "no-such-context".to_owned(),
        source: "198.51.100.9".to_owned(),
        request_id: "race".to_owned(),
    };
    let refused = forward_auth::login_flow::finish_steps(&lab.app, &lab.login, (&lab.runtime, &gated), &finish);
    assert!(refused.is_err());
    assert!(audit_text(&lab)?.contains("no_context"));
    Ok(())
}
