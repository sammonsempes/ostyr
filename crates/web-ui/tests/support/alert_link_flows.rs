use super::{requests_of, set_mode, LOGIN_COOKIE, SESSION_COOKIE};
use crate::harness::{csrf_in, fire, get, get_with, harness, location_of, login_body, login_csrf, post_form, set_cookie_of, sign_in, Harness, Reply};
use crate::stub::{id_of, Mode};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use std::sync::atomic::Ordering;
use web_ui::model::Language;
use web_ui::pages::PASSKEY_SCRIPT;
use web_ui::routes::{redirect, refusal, signed_in, LOGIN_CSP};
use web_ui::strings::text;
use web_ui::types::Form;
use web_ui::way_out::{alert_asked, keep_alert, known_alert};


const FOUR_KIB: usize = 4096;


const MANY_SESSIONS: usize = 64;


const ARABIC_DIGIT_BYTES: usize = 2;


const PASSWORD_ROUNDS: usize = 2;


const EVIL: &str = "//evil.example";


/// Values that are not 64 lowercase hexadecimal digits, percent-encoded.
fn bad_values() -> Vec<String> {
    let good = id_of('a');
    let short: String = good.chars().skip(1).collect();
    vec![
        String::new(),
        short.clone(),
        format!("{good}a"),
        good.to_uppercase(),
        format!("{short}g"),
        "%2F%2Fevil.example".to_owned(),
        EVIL.to_owned(),
        "https:%2F%2Fevil.example%2F".to_owned(),
        "javascript:alert(1)".to_owned(),
        "%5C%5Cevil.example".to_owned(),
        "%2e%2e".to_owned(),
        format!("%2e%2e%2Falerts%2F{good}"),
        format!("{good}%0A"),
        format!("%0d%0a{good}"),
        format!("{short}%0A"),
        format!("{good}%0d%0aSet-Cookie:x=1"),
        format!("{good}%00"),
        format!("{good}%20"),
        format!("{good}%3Fnext=1"),
        format!("{short}%EF%BD%81"),
        "%D9%A1".repeat(good.len() / ARABIC_DIGIT_BYTES),
        "%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E".to_owned(),
        "a".repeat(FOUR_KIB),
    ]
}


/// A page without its random token.
fn plain(reply: &Reply) -> Result<String, TestError> {
    let token = csrf_in(&reply.body).ok_or("no token")?;
    Ok(reply.body.replace(&token, "TOKEN"))
}


async fn send_password(rig: &Harness, token: &str, password: &str, alert: &str) -> Result<Reply, TestError> {
    let body = format!("{}{alert}", login_body(token, "alice", password));
    fire(rig, post_form("/login", vec![format!("{LOGIN_COOKIE}={token}")], &body)).await
}


fn hidden_field(id: &str) -> String {
    format!("<input type=\"hidden\" name=\"alert\" value=\"{id}\">")
}


#[tokio::test]
async fn only_the_page_of_an_alert_is_kept_by_the_sign_in() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let good = id_of('a');
    let kept = format!("/login?alert={good}");
    for path in [
        format!("/alerts/{good}"),
        format!("/alerts/{good}?next={EVIL}&alert={EVIL}"),
        format!("/alerts/{good}?done=nope"),
        format!("/alerts/%61{}", good.chars().skip(1).collect::<String>()),
    ] {
        let reply = fire(&rig, get(&path)).await?;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(location_of(&reply).as_deref(), Some(kept.as_str()), "{path}");
        assert!(reply.body.is_empty() && set_cookie_of(&reply, SESSION_COOKIE).is_none());
    }
    for path in ["/alerts", "/alerts?alert=x", "/cases/1", "/oncall/7", "/risk", "/alert-groups"] {
        assert_eq!(location_of(&fire(&rig, get(path)).await?).as_deref(), Some("/login"), "{path}");
    }
    for bad in bad_values().iter().filter(|value| !value.is_empty() && !value.contains('/')) {
        let reply = fire(&rig, get(&format!("/alerts/{bad}"))).await?;
        assert_eq!(location_of(&reply).as_deref(), Some("/login"), "{bad}");
    }
    for path in [format!("/alerts/{good}/triage"), format!("/cases/{good}/comment"), "/logout".to_owned()] {
        let reply = fire(&rig, post_form(&path, vec![], &format!("csrf=x&alert={good}"))).await?;
        assert_eq!(location_of(&reply).as_deref(), Some("/login"), "{path}");
    }
    assert_eq!(requests_of(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn an_alert_that_exists_and_one_that_does_not_give_the_same_answers_and_no_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let (there, missing) = (id_of('a'), id_of('d'));
    for passkey in [false, true] {
        rig.state.passkey.store(passkey, Ordering::SeqCst);
        let first = fire(&rig, get(&format!("/alerts/{there}"))).await?;
        let second = fire(&rig, get(&format!("/alerts/{missing}"))).await?;
        assert_eq!((first.status, first.body.len()), (second.status, second.body.len()));
        let shown = fire(&rig, get(&location_of(&first).ok_or("no target")?)).await?;
        let other = fire(&rig, get(&location_of(&second).ok_or("no target")?)).await?;
        assert_eq!((shown.status, other.status), (StatusCode::OK, StatusCode::OK));
        assert_eq!(plain(&shown)?.replace(&there, "ID"), plain(&other)?.replace(&missing, "ID"));
    }
    assert_eq!(requests_of(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn a_value_outside_the_grammar_gives_the_plain_sign_in_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let (good, other) = (id_of('a'), id_of('b'));
    for passkey in [false, true] {
        rig.state.passkey.store(passkey, Ordering::SeqCst);
        let expected = plain(&fire(&rig, get("/login")).await?)?;
        assert!(!expected.contains("Already signed in") && !expected.contains("alert"), "{expected}");
        let twice = [
            format!("{good}&alert={good}"),
            format!("{good}&alert={other}"),
            format!("{EVIL}&alert={good}"),
            format!("{good}&%61lert={EVIL}"),
            format!("&alert={good}"),
        ];
        for value in bad_values().iter().chain(&twice) {
            let reply = fire(&rig, get(&format!("/login?alert={value}"))).await?;
            assert_eq!(reply.status, StatusCode::OK, "{value}");
            assert_eq!(plain(&reply)?, expected, "{value}");
        }
        for query in [format!("Alert={good}"), format!("next={good}"), format!("alert[]={good}")] {
            assert_eq!(plain(&fire(&rig, get(&format!("/login?{query}"))).await?)?, expected, "{query}");
        }
    }
    assert_eq!(requests_of(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn the_sign_in_page_offers_the_alert_and_carries_its_digits() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let good = id_of('a');
    let button = |label: &str| format!("<form method=\"get\" action=\"/alerts/{good}\" class=\"go\"><button type=\"submit\">{label}</button></form>");
    for (language, label) in [("en", "Already signed in? Open the alert"), ("fr", "Déjà connecté ? Ouvrir l'alerte")] {
        for passkey in [false, true] {
            rig.state.passkey.store(passkey, Ordering::SeqCst);
            let mut request = get(&format!("/login?alert={good}"));
            request.language = Some(language.to_owned());
            let reply = fire(&rig, request).await?;
            assert!(reply.body.contains(&button(label)), "{}", reply.body);
            assert_eq!(reply.body.contains(&format!(" data-alert=\"{good}\"")), passkey);
            assert_eq!(reply.body.contains(&hidden_field(&good)), !passkey);
            let cookie = set_cookie_of(&reply, LOGIN_COOKIE).ok_or("no cookie")?;
            let token = csrf_in(&reply.body).ok_or("no token")?;
            assert_eq!(
                cookie,
                format!("{LOGIN_COOKIE}={token}; Max-Age=600; Path=/; Secure; HttpOnly; SameSite=Strict")
            );
            assert_eq!(reply.headers.get("content-security-policy").ok_or("no policy")?, LOGIN_CSP);
            assert_eq!(reply.headers.get("cache-control").ok_or("no cache rule")?, "no-store");
        }
    }
    assert_eq!(text(Language::French, "login_open_alert"), "Déjà connecté ? Ouvrir l'alerte");
    let done = fire(&rig, get(&format!("/login?done=stored&alert={good}"))).await?;
    assert!(done.body.contains("What you sent was stored.") && done.body.contains(&button("Already signed in? Open the alert")));
    Ok(())
}


#[tokio::test]
async fn the_password_form_opens_the_alert_or_the_list() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let good = id_of('a');
    let signed = send_password(&rig, &login_csrf(&rig).await?, "secret", &format!("&alert={good}")).await?;
    assert_eq!(signed.status, StatusCode::SEE_OTHER);
    assert_eq!(location_of(&signed), Some(format!("/alerts/{good}")));
    assert!(set_cookie_of(&signed, SESSION_COOKIE).is_some() && set_cookie_of(&signed, LOGIN_COOKIE).is_some());
    let absent = send_password(&rig, &login_csrf(&rig).await?, "secret", "").await?;
    assert_eq!(location_of(&absent).as_deref(), Some("/alerts"));
    rig.state.sessions_max.store(MANY_SESSIONS, Ordering::SeqCst);
    for bad in bad_values() {
        rig.clock.fetch_add(super::WINDOW_STEP, Ordering::SeqCst);
        let short: String = bad.chars().take(super::LONG_LOGOUT).collect();
        let reply = send_password(&rig, &login_csrf(&rig).await?, "secret", &format!("&alert={short}")).await?;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{bad}");
        assert_eq!(location_of(&reply).as_deref(), Some("/alerts"), "{bad}");
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_password_keeps_the_alert_until_the_right_one() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let good = id_of('a');
    let token = login_csrf(&rig).await?;
    for _ in 0..PASSWORD_ROUNDS {
        let refused = send_password(&rig, &token, "wrong", &format!("&alert={good}")).await?;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert!(refused.body.contains(&hidden_field(&good)), "{}", refused.body);
    }
    let expired = fire(
        &rig,
        post_form(
            "/login",
            vec![format!("{LOGIN_COOKIE}={token}")],
            &format!("{}&alert={good}", login_body("old", "alice", "secret")),
        ),
    )
    .await?;
    assert_eq!(expired.status, StatusCode::FORBIDDEN);
    assert!(expired.body.contains(&hidden_field(&good)), "{}", expired.body);
    let fresh = csrf_in(&expired.body).ok_or("no token")?;
    let signed = send_password(&rig, &fresh, "secret", &format!("&alert={good}")).await?;
    assert_eq!(location_of(&signed), Some(format!("/alerts/{good}")));
    Ok(())
}


#[tokio::test]
async fn a_refused_password_never_draws_a_value_outside_the_grammar() -> TestResult {
    for bad in ["%2F%2Fevil.example", "%22%3E%3Cb%3E", "javascript:x"] {
        let rig = harness(Mode::Normal).await?;
        let token = login_csrf(&rig).await?;
        let expected = send_password(&rig, &token, "wrong", "").await?;
        let refused = send_password(&rig, &token, "wrong", &format!("&alert={bad}")).await?;
        assert_eq!((expected.status, refused.status), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
        assert_eq!(refused.body, expected.body, "{bad}");
        assert!(!refused.body.contains("alert"));
        let stale = post_form(
            "/login",
            vec![format!("{LOGIN_COOKIE}={token}")],
            &format!("{}&alert={bad}", login_body("old", "alice", "secret")),
        );
        let expired = fire(&rig, stale).await?;
        assert_eq!(expired.status, StatusCode::FORBIDDEN);
        assert!(!expired.body.contains("alert") && !expired.body.contains("evil"), "{}", expired.body);
    }
    Ok(())
}


#[tokio::test]
async fn a_session_the_platform_ended_keeps_the_alert_and_a_write_keeps_its_word() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let good = id_of('a');
    let session = sign_in(&rig).await?;
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let ended = fire(&rig, get_with(&format!("/alerts/{good}"), &session)).await?;
    assert_eq!(location_of(&ended), Some(format!("/login?alert={good}")));
    assert!(set_cookie_of(&ended, SESSION_COOKIE).ok_or("cookie kept")?.contains("Max-Age=0"));
    set_mode(&rig, Mode::Normal)?;
    for path in [format!("/alerts/{good}?done=saved"), "/alerts/short?done=saved".to_owned()] {
        let stored = fire(&rig, get(&path)).await?;
        assert_eq!(location_of(&stored).as_deref(), Some("/login?done=stored"), "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn an_alert_of_nobody_is_not_found_after_the_sign_in() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let missing = id_of('d');
    let signed = send_password(&rig, &login_csrf(&rig).await?, "secret", &format!("&alert={missing}")).await?;
    let session = crate::harness::session_value(&signed)?;
    let reply = fire(&rig, get_with(&location_of(&signed).ok_or("no target")?, &session)).await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(location_of(&reply), None);
    Ok(())
}


#[test]
fn only_the_way_to_the_sign_in_page_names_the_alert() -> TestResult {
    let (good, none) = (id_of('a'), Form::new());
    let named = keep_alert(Box::new(redirect("/login", &[])), &good, &none);
    assert_eq!(
        named.headers().get("location").ok_or("no target")?,
        format!("/login?alert={good}").as_str()
    );
    let elsewhere = keep_alert(Box::new(redirect("/alerts", &[])), &good, &none);
    assert_eq!(elsewhere.headers().get("location").ok_or("no target")?, "/alerts");
    let page = keep_alert(
        Box::new(refusal(Language::English, StatusCode::NOT_FOUND, "error_not_found")),
        &good,
        &none,
    );
    assert!(page.headers().get("location").is_none());
    Ok(())
}


#[test]
fn an_alert_is_64_digits_named_once() -> TestResult {
    let good = id_of('a');
    assert_eq!(known_alert(&good), Some(good.as_str()));
    assert!(known_alert("").is_none() && known_alert(&format!("{good}\n")).is_none());
    assert_eq!(alert_asked(&format!("x=1&alert={good}&y=2")), Some(good.clone()));
    assert!(alert_asked("").is_none() && alert_asked(&format!("alert={good}&alert=")).is_none());
    let listed = signed_in(None, &[]);
    assert_eq!(listed.headers().get("location").ok_or("no target")?, "/alerts");
    Ok(())
}


#[test]
fn the_script_checks_the_digits_it_uses() -> TestResult {
    for line in [
        "var digits = form.dataset.alert;",
        "return /^[0-9a-f]{64}$/.test(digits) ? \"/alerts/\" + digits : \"/alerts\";",
        "window.location.assign(target());",
    ] {
        assert_eq!(PASSKEY_SCRIPT.matches(line).count(), 1, "{line}");
    }
    assert_eq!(PASSKEY_SCRIPT.matches("location").count(), 1);
    assert_eq!(PASSKEY_SCRIPT.matches("dataset.alert").count(), 1);
    Ok(())
}
