use super::{csrf_of, encoded, requests_of, set_conflict, set_mode, write_form, writes_of, written, SESSION_COOKIE};
use crate::harness::{fire, get_with, harness, location_of, login_csrf, post_form, sign_in, Harness, Req};
use crate::stub::{Mode, LEAK};
use crate::types::TestResult;
use axum::http::StatusCode;
use secrecy::SecretString;
use std::net::{IpAddr, Ipv4Addr};
use web_ui::api::{post_oncall_change, ONCALL_ACKNOWLEDGE_STATES, ONCALL_RESOLVE_STATES, ONCALL_STATES};
use web_ui::error::ApiFailure;
use web_ui::model::OncallAction;


const ACKNOWLEDGE_PATH: &str = "/oncall/7/acknowledge";


const RESOLVE_PATH: &str = "/oncall/7/resolve";


const ACKNOWLEDGE_WRITE: &str = "/oncall/alerts/7/acknowledge {}";


const RESOLVE_WRITE: &str = "/oncall/alerts/7/resolve {}";


const ACKNOWLEDGE_FORM: &str = "action=\"/oncall/7/acknowledge\"";


const RESOLVE_FORM: &str = "action=\"/oncall/7/resolve\"";


const OVERSIZED_FORM_BYTES: usize = 4096;


fn set_state(rig: &Harness, state: &str) -> TestResult {
    *rig.stub.state.oncall_state.lock().map_err(|_| "poisoned")? = Some(state.to_owned());
    Ok(())
}


async fn post_token(rig: &Harness, session: &str, token: &str, path: &str) -> Result<crate::harness::Reply, crate::types::TestError> {
    fire(
        rig,
        post_form(path, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&[("csrf", token)])),
    )
    .await
}


#[tokio::test]
async fn acknowledge_then_resolve_show_the_new_state_and_send_an_empty_object() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    set_state(&rig, "open")?;
    let page = fire(&rig, get_with("/oncall/7", &session)).await?;
    assert!(page.body.contains(ACKNOWLEDGE_FORM) && page.body.contains(RESOLVE_FORM));
    let acknowledged = written(&rig, &session, ACKNOWLEDGE_PATH, &[("status", "resolved"), ("note", "x")]).await?;
    assert_eq!(acknowledged.status, StatusCode::OK);
    assert!(acknowledged.body.contains("<td>Acknowledged</td>") && acknowledged.body.contains("<td>2026-03-02T00:00:00Z</td>"));
    assert!(!acknowledged.body.contains(ACKNOWLEDGE_FORM) && acknowledged.body.contains(RESOLVE_FORM));
    let resolved = written(&rig, &session, RESOLVE_PATH, &[]).await?;
    assert_eq!(resolved.status, StatusCode::OK);
    assert!(resolved.body.contains("<td>Resolved</td>") && resolved.body.contains("<td>2026-03-03T00:00:00Z</td>"));
    assert!(!resolved.body.contains(ACKNOWLEDGE_FORM) && !resolved.body.contains(RESOLVE_FORM));
    assert_eq!(writes_of(&rig)?, vec![ACKNOWLEDGE_WRITE.to_owned(), RESOLVE_WRITE.to_owned()]);
    Ok(())
}


#[tokio::test]
async fn the_forms_appear_exactly_where_the_api_accepts_the_action() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for state in ONCALL_STATES {
        set_state(&rig, state)?;
        let page = fire(&rig, get_with("/oncall/7", &session)).await?;
        let acknowledge_shown = page.body.contains(ACKNOWLEDGE_FORM);
        let resolve_shown = page.body.contains(RESOLVE_FORM);
        assert_eq!(acknowledge_shown, ONCALL_ACKNOWLEDGE_STATES.contains(&state), "{state}");
        assert_eq!(resolve_shown, ONCALL_RESOLVE_STATES.contains(&state), "{state}");
        let acknowledge = write_form(&rig, &session, ACKNOWLEDGE_PATH, &[]).await?;
        assert_eq!(acknowledge.status == StatusCode::SEE_OTHER, acknowledge_shown, "{state}");
        set_state(&rig, state)?;
        let resolve = write_form(&rig, &session, RESOLVE_PATH, &[]).await?;
        assert_eq!(resolve.status == StatusCode::SEE_OTHER, resolve_shown, "{state}");
    }
    Ok(())
}


#[tokio::test]
async fn an_unreadable_alert_offers_no_form() -> TestResult {
    let rig = harness(Mode::Hostile).await?;
    let session = sign_in(&rig).await?;
    let page = fire(&rig, get_with("/oncall/7", &session)).await?;
    assert!(page.body.contains("Unreadable row.") && !page.body.contains("/oncall/7/"));
    Ok(())
}


#[tokio::test]
async fn a_write_without_the_session_token_is_refused_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let other = sign_in(&rig).await?;
    let foreign = csrf_of(&rig, &other).await?;
    let login_token = login_csrf(&rig).await?;
    let before = requests_of(&rig);
    let cookie = vec![format!("{SESSION_COOKIE}={session}")];
    for path in [ACKNOWLEDGE_PATH, RESOLVE_PATH] {
        for body in [
            String::new(),
            "csrf=".to_owned(),
            "csrf=wrong".to_owned(),
            format!("csrf={foreign}"),
            format!("csrf={login_token}"),
        ] {
            let reply = fire(&rig, post_form(path, cookie.clone(), &body)).await?;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {body}");
            assert!(reply.body.contains("no longer valid"));
        }
        let anonymous = fire(&rig, post_form(path, vec![], &format!("csrf={foreign}"))).await?;
        assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    }
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn a_bad_id_is_not_found_without_any_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    let before = requests_of(&rig);
    for bad in ["1%2F..%2F2", "-1", "99999999999999999999", "%00"] {
        for action in ["acknowledge", "resolve"] {
            let reply = post_token(&rig, &session, &token, &format!("/oncall/{bad}/{action}")).await?;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{bad} {action}");
        }
    }
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn a_large_form_is_refused_before_any_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    let before = requests_of(&rig);
    let padding = "x".repeat(OVERSIZED_FORM_BYTES);
    let body = encoded(&[("csrf", token.as_str()), ("pad", padding.as_str())]);
    let reply = fire(&rig, post_form(RESOLVE_PATH, vec![format!("{SESSION_COOKIE}={session}")], &body)).await?;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn api_failures_render_our_own_pages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    set_state(&rig, "open")?;
    for (mode, status) in [
        (Mode::Status(StatusCode::FORBIDDEN), StatusCode::FORBIDDEN),
        (Mode::Status(StatusCode::NOT_FOUND), StatusCode::NOT_FOUND),
        (Mode::Status(StatusCode::TOO_MANY_REQUESTS), StatusCode::TOO_MANY_REQUESTS),
        (Mode::BadId, StatusCode::BAD_GATEWAY),
    ] {
        set_mode(&rig, mode)?;
        let reply = post_token(&rig, &session, &token, ACKNOWLEDGE_PATH).await?;
        assert_eq!(reply.status, status);
        assert!(!reply.body.contains(LEAK));
    }
    set_mode(&rig, Mode::Normal)?;
    let missing = post_token(&rig, &session, &token, "/oncall/99/resolve").await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    set_conflict(&rig, Some("conflict"))?;
    let conflict = post_token(&rig, &session, &token, RESOLVE_PATH).await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert!(conflict.body.contains("The alert changed meanwhile or cannot take this action") && !conflict.body.contains(LEAK));
    assert!(conflict.body.contains("action=\"/oncall\""));
    set_conflict(&rig, None)?;
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let ended = post_token(&rig, &session, &token, RESOLVE_PATH).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn a_replayed_post_after_the_state_changed_is_the_conflict_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    set_state(&rig, "open")?;
    assert_eq!(write_form(&rig, &session, ACKNOWLEDGE_PATH, &[]).await?.status, StatusCode::SEE_OTHER);
    let replay = write_form(&rig, &session, ACKNOWLEDGE_PATH, &[]).await?;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert!(replay.body.contains("changed meanwhile"));
    Ok(())
}


#[tokio::test]
async fn the_french_pages_carry_the_french_texts() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    set_state(&rig, "open")?;
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with("/oncall/7", &session)
    };
    let page = fire(&rig, french).await?;
    assert!(page.body.contains("Prendre en compte l&#39;alerte") || page.body.contains("Prendre en compte l'alerte"));
    assert!(page.body.contains("Résoudre l"));
    let token = csrf_of(&rig, &session).await?;
    let body = encoded(&[("csrf", token.as_str())]);
    let post = Req {
        language: Some("fr".to_owned()),
        ..post_form(ACKNOWLEDGE_PATH, vec![format!("{SESSION_COOKIE}={session}")], &body)
    };
    assert_eq!(fire(&rig, post).await?.status, StatusCode::SEE_OTHER);
    let again = Req {
        language: Some("fr".to_owned()),
        ..post_form(ACKNOWLEDGE_PATH, vec![format!("{SESSION_COOKIE}={session}")], &body)
    };
    let conflict = fire(&rig, again).await?;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert!(conflict.body.contains("a changé entre-temps"));
    Ok(())
}


#[tokio::test]
async fn the_change_call_checks_the_id_first() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let client = rig.state.api.load_full();
    let token = SecretString::from("tok-x".to_owned());
    let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let refused = post_oncall_change(&client, source, &token, "../7", OncallAction::Resolve).await;
    assert!(matches!(refused, Err(ApiFailure::BadId)));
    assert_eq!(requests_of(&rig), 0);
    Ok(())
}
