use crate::orders::one_shot_api;
use crate::step_up::{
    answer_with, begun, calls, open, rig, rig_at, send, shared_with, shot, Answer, Call, Gate, Reply, Rig, Shot, ID, MARKER, TOKEN,
};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use web_ui::routes::{CSP, LOGIN_CSP};


pub const NAME: &str = "vlc-family";


pub const PAGE: &str = "/deployments/vlc-family";


const CONFIRM: &str = "/step-up/deployment";


pub const ADVANCE: &str = "/deployments/vlc-family/advance";


pub const REFRESH: &str = "/deployments/vlc-family/refresh";


const REQUESTS: &str = "/access-requests/deployment";


pub const DIGEST: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";


const OTHER_DIGEST: &str = "ff112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";


pub const HOSTILE: &str = "<script>alert(1)</script>";


pub const NOTHING: &str =
    "This request ordered nothing. If this confirmation was already sent, that earlier one may have: open the deployment to see.";


pub const UNKNOWN: &str = "The order may have been given. Open the deployment to see.";


const PARTIAL: &str = "The register of the platform is full. Some machines may have their order: open the deployment to see.";


const ABSENT_NOTE: &str = "Off, or busy with an installation. The next advance orders it once it is heard again.";


pub const REFRESH_NOTHING: &str = "The results were not all read. A refresh orders nothing.";


pub const REFRESH_UNKNOWN: &str = "It is not known whether the results were read. A refresh orders nothing. Open the deployment to see.";


const NOT_CONFIRMED: &str = "The request was not confirmed. Nothing was ordered.";


const API_TIMEOUT: u64 = 5;


const PAST_THE_REST: u64 = 2;


pub const BODY_MAX: usize = 278_528;


pub const LIST_MAX: usize = 1_024;


const WAVES_MAX: usize = 8;


const ROWS_MAX: usize = 1_056;


const PAST_CLIENT_SECONDS: u64 = 54;


pub const PAST_CALL_SECONDS: u64 = 56;


const SETTLE: u64 = 31;


const STOP_AFTER: u64 = 2;


const FIRST_SOAK: u64 = 601;


const SECOND_SOAK: u64 = 602;


const WAITING: u64 = 11;


const UNREAD: u64 = 12;


const UNREADABLE_OUTCOMES: u64 = 13;


const RACED: u64 = 14;


const CLOSED: u64 = 15;


const BAD_NAMES: usize = 4;


const BAD_FAILURES: usize = 3;


const NOTICES: usize = 2;


const REST_SECONDS: u64 = 2;


const HANG_GUARD: Duration = Duration::from_secs(120);


pub fn detail() -> Value {
    json!({
        "name": NAME, "digest": DIGEST, "manager": "winget", "package": "VideoLAN.VLC", "version": "3.0.23", "service": "vlcsvc",
        "settle_seconds": SETTLE, "stop_after_failures": STOP_AFTER, "stopped": null, "presence": "ok", "held_by": [],
        "waves": [
            {"soak_seconds": FIRST_SOAK, "devices": [{"device": "pc-one", "state": "not_issued", "reason": null}]},
            {"soak_seconds": SECOND_SOAK, "devices": [
                {"device": "pc-two", "state": "not_issued", "reason": null}, {"device": "pc-three", "state": "not_issued", "reason": null}
            ]}
        ]
    })
}


pub fn with(base: &Value, key: &str, value: Value) -> Value {
    let mut changed = base.clone();
    changed.as_object_mut().into_iter().for_each(|fields| {
        fields.insert(key.to_owned(), value.clone());
    });
    changed
}


pub fn without(base: &Value, key: &str) -> Value {
    let mut changed = base.clone();
    changed.as_object_mut().into_iter().for_each(|fields| {
        fields.remove(key);
    });
    changed
}


fn settled() -> Value {
    json!({
        "digest": DIGEST, "settled_succeeded": ["pc-won"], "settled_failed": [{"device": "pc-lost", "reason": "rolled_back"}],
        "waiting": WAITING, "unread": UNREAD, "outcome_unreadable": UNREADABLE_OUTCOMES, "raced": RACED, "closed": CLOSED
    })
}


pub fn moved() -> Value {
    let mut reply = settled();
    reply.as_object_mut().into_iter().for_each(|fields| {
        fields.insert("issued".to_owned(), json!(["pc-one"]));
        fields.insert("deferred".to_owned(), json!(["pc-two"]));
        fields.insert("absent".to_owned(), json!(["pc-off"]));
        fields.insert("failed".to_owned(), json!([{"device": "pc-three", "reason": "agent_queue_full"}]));
        fields.insert("already_taken".to_owned(), json!(["pc-four"]));
        fields.insert("stopped".to_owned(), json!(null));
        fields.insert("stopped_by".to_owned(), json!(null));
    });
    reply
}


pub fn request_reply(id: &str) -> Answer {
    Answer::Text(
        StatusCode::CREATED,
        format!("{{\"request_id\":\"{id}\",\"created_at\":\"2026-12-27T05:00:00Z\"}}"),
    )
}


pub fn ok(reply: &Value) -> Answer {
    Answer::Text(StatusCode::OK, reply.to_string())
}


pub fn refusal(status: StatusCode, code: &str) -> Answer {
    Answer::Text(status, format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{MARKER}\"}}}}"))
}


/// The platform as step 2 sees it: the detail, then the request.
pub fn both(read: Answer, request: Answer) -> Answer {
    Answer::Each(vec![(format!("GET {PAGE}"), read), (format!("POST {REQUESTS}"), request)])
}


fn body_of(csrf: &str, fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", csrf)
        .extend_pairs(fields)
        .finish()
}


pub fn french(rig: &Rig, path: &str) -> Shot {
    let mut asked = shot(rig, path);
    asked.cookies.push("__Host-ostyr_lang=fr".to_owned());
    asked
}


async fn submit(rig: &Rig, path: &str, fields: &[(&str, &str)]) -> Result<Reply, TestError> {
    send(rig, "POST", &shot(rig, path), Body::from(body_of(&rig.csrf, fields))).await
}


pub async fn confirm(rig: &Rig) -> Result<Reply, TestError> {
    submit(rig, CONFIRM, &[("name", NAME), ("digest", DIGEST)]).await
}


pub async fn advance(rig: &Rig) -> Result<Reply, TestError> {
    submit(rig, ADVANCE, &[("digest", DIGEST), ("request_id", ID)]).await
}


pub async fn refresh(rig: &Rig) -> Result<Reply, TestError> {
    submit(rig, REFRESH, &[]).await
}


pub async fn page(rig: &Rig, path: &str) -> Result<Reply, TestError> {
    send(rig, "GET", &shot(rig, path), Body::empty()).await
}


fn csp_of(reply: &Reply) -> &str {
    reply
        .headers
        .get("content-security-policy")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("none")
}


fn call(method: &str, path: &str, body: &str) -> Call {
    Call {
        method: method.to_owned(),
        path: path.to_owned(),
        authorization: Some(format!("Bearer {TOKEN}")),
        forwarded: Some("for=192.0.2.7".to_owned()),
        body: body.to_owned(),
    }
}


/// The one sentence about the orders, the link to the deployment, and nothing the platform wrote.
fn says(reply: &Reply, status: StatusCode, outcome: &str, what: &str) {
    assert_eq!(reply.status, status, "{what}: {}", reply.body);
    for text in [NOTHING, UNKNOWN, PARTIAL, REFRESH_NOTHING, REFRESH_UNKNOWN, NOT_CONFIRMED] {
        let shown = reply.body.contains(&format!("<div class=\"notice\">{text}</div>"));
        assert_eq!(shown, text == outcome, "{what}: {text}: {}", reply.body);
    }
    assert!(reply.body.contains(&format!("action=\"{PAGE}\"")), "{what}");
    assert!(!reply.body.contains(MARKER) && !reply.body.contains("<script"), "{what}");
}


#[tokio::test]
async fn a_post_without_the_session_or_its_token_calls_nothing() -> TestResult {
    let rig = rig(ok(&moved())).await?;
    let (_, other_csrf) = open(&rig.state, "bob")?;
    for path in [CONFIRM, ADVANCE, REFRESH, "/deployments/BAD/advance", "/deployments/%ff/refresh"] {
        for name in [NAME, "BAD"] {
            let fields = [("name", name), ("digest", DIGEST), ("request_id", ID)];
            let good = shot(&rig, path);
            let anonymous = Shot {
                cookies: Vec::new(),
                ..good.clone()
            };
            let reply = send(&rig, "POST", &anonymous, Body::from(body_of(&rig.csrf, &fields))).await?;
            assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
            assert_eq!(reply.headers.get("location").ok_or("no location")?, "/login");
            for token in ["", "x", other_csrf.as_str()] {
                let refused = send(&rig, "POST", &good, Body::from(body_of(token, &fields))).await?;
                assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
            }
            let bare = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(&fields).finish();
            assert_eq!(send(&rig, "POST", &good, Body::from(bare)).await?.status, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn one_bad_name_digest_or_id_is_a_400_before_any_call() -> TestResult {
    let rig = rig(ok(&moved())).await?;
    let long_name = "a".repeat(NAME.len() + LIST_MAX);
    let (short, long, upper) = (DIGEST.trim_end_matches('f').to_owned(), format!("{DIGEST}0"), DIGEST.to_ascii_uppercase());
    for name in ["../x", "A", long_name.as_str(), "", HOSTILE] {
        let reply = submit(&rig, CONFIRM, &[("name", name), ("digest", DIGEST)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name}");
    }
    for digest in [short.as_str(), long.as_str(), upper.as_str(), "", ID] {
        let asked = submit(&rig, CONFIRM, &[("name", NAME), ("digest", digest)]).await?;
        assert_eq!(asked.status, StatusCode::BAD_REQUEST, "{digest}");
        let moved_on = submit(&rig, ADVANCE, &[("digest", digest), ("request_id", ID)]).await?;
        assert_eq!(moved_on.status, StatusCode::BAD_REQUEST, "{digest}");
    }
    let long_id = format!("{ID}0");
    for id in [
        "",
        "0123456789abcdef0123456789abcde",
        long_id.as_str(),
        "0123456789ABCDEF0123456789abcdef",
    ] {
        let reply = submit(&rig, ADVANCE, &[("digest", DIGEST), ("request_id", id)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{id}");
    }
    for segment in ["A", "%2e%2e", "%ff", "a.b", long_name.as_str()] {
        for leaf in ["advance", "refresh"] {
            let path = format!("/deployments/{segment}/{leaf}");
            let reply = submit(&rig, &path, &[("digest", DIGEST), ("request_id", ID)]).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
            assert!(reply.body.contains("The request is not valid."), "{path}");
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn the_confirmation_shows_what_the_api_says_now() -> TestResult {
    let rig = rig(both(ok(&detail()), request_reply(ID))).await?;
    let extra = [
        ("name", NAME),
        ("digest", DIGEST),
        ("package", "from-the-form"),
        ("version", "from-the-form"),
    ];
    let reply = submit(&rig, CONFIRM, &extra).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let table = reply
        .body
        .split_once("<table>")
        .and_then(|(_, rest)| rest.split_once("</table>"))
        .ok_or("no table")?
        .0;
    let expected: String = [
        ("Package manager", "winget"),
        ("Package", "VideoLAN.VLC"),
        ("Version", "3.0.23"),
        ("Service", "vlcsvc"),
        ("Software deployment", NAME),
        ("Wait before the health check (seconds)", "31"),
        ("Failures allowed before the stop", "2"),
        (
            "What this confirms",
            "One confirmation orders the next wave at most, 64 machines at most. The other waves need their own.",
        ),
        ("Wave", "1"),
        ("Wait before the next wave (seconds)", "601"),
        ("Machines in this wave", "1"),
        ("Device", "pc-one"),
        ("Wave", "2"),
        ("Wait before the next wave (seconds)", "602"),
        ("Machines in this wave", "2"),
        ("Device", "pc-two"),
        ("Device", "pc-three"),
        ("Digest", DIGEST),
    ]
    .iter()
    .map(|(label, value)| format!("<tr><th>{label}</th><td>{value}</td></tr>"))
    .collect();
    assert_eq!(table, expected);
    assert!(!reply.body.contains("from-the-form"));
    let request = json!({"deployment": NAME, "digest": DIGEST}).to_string();
    assert_eq!(calls(&rig), [call("GET", PAGE, ""), call("POST", REQUESTS, &request)]);
    let no_service = with(&detail(), "service", json!(null));
    answer_with(&rig, both(ok(&no_service), request_reply(ID)));
    let bare = confirm(&rig).await?;
    assert_eq!(bare.status, StatusCode::OK);
    assert!(!bare.body.contains("<th>Service</th>"));
    Ok(())
}


#[tokio::test]
async fn the_final_form_carries_the_id_just_created_and_goes_to_this_deployment() -> TestResult {
    let rig = rig(both(ok(&detail()), request_reply(ID))).await?;
    for id in [ID, "fedcba9876543210fedcba9876543210"] {
        answer_with(&rig, both(ok(&detail()), request_reply(id)));
        let reply = confirm(&rig).await?;
        let form = format!(
            "<form method=\"post\" action=\"{ADVANCE}\" id=\"step-up-form\" hidden><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
             <input type=\"hidden\" name=\"request_id\" value=\"{id}\"><input type=\"hidden\" name=\"digest\" value=\"{DIGEST}\"></form>",
            rig.csrf
        );
        assert!(reply.body.contains(&form), "{}", reply.body);
        assert!(reply.body.contains(&format!("data-kind=\"deployment\" data-id=\"{id}\"")));
    }
    Ok(())
}


#[tokio::test]
async fn a_changed_digest_creates_no_request() -> TestResult {
    let changed = with(&detail(), "digest", json!(OTHER_DIGEST));
    let rig = rig(both(ok(&changed), request_reply(ID))).await?;
    let reply = confirm(&rig).await?;
    says(&reply, StatusCode::CONFLICT, NOT_CONFIRMED, "changed");
    assert!(reply.body.contains("The deployment changed: read it again."));
    assert_eq!(calls(&rig), [call("GET", PAGE, "")]);
    Ok(())
}


#[tokio::test]
async fn what_cannot_be_read_whole_is_never_confirmed() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let bad_machine = json!([{"soak_seconds": 1, "devices": [{"device": "a.b", "state": "not_issued", "reason": null}]}]);
    for (key, value) in [("digest", json!("short")), ("waves", bad_machine)] {
        answer_with(&rig, both(ok(&with(&detail(), key, value)), request_reply(ID)));
        says(&confirm(&rig).await?, StatusCode::BAD_GATEWAY, NOT_CONFIRMED, key);
    }
    answer_with(&rig, both(ok(&without(&detail(), "stopped")), request_reply(ID)));
    assert_eq!(confirm(&rig).await?.status, StatusCode::BAD_GATEWAY);
    assert!(calls(&rig).iter().all(|made| made.method == "GET"));
    for key in ["version", "package", "service", "manager"] {
        for text in ["3\u{202e}0", "a\nb", ""] {
            answer_with(&rig, both(ok(&with(&detail(), key, json!(text))), request_reply(ID)));
            let reply = confirm(&rig).await?;
            says(&reply, StatusCode::BAD_GATEWAY, NOT_CONFIRMED, key);
            assert!(!reply.body.contains("step-up-confirm"), "{key}");
        }
    }
    answer_with(&rig, both(ok(&with(&detail(), "version", json!(HOSTILE))), request_reply(ID)));
    assert!(!confirm(&rig).await?.body.contains(HOSTILE));
    Ok(())
}


#[tokio::test]
async fn a_refused_request_says_why_and_that_nothing_was_ordered() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for (code, status, reason) in [
        (
            "too_many",
            StatusCode::CONFLICT,
            "Too many confirmations are waiting. Wait up to 15 minutes.",
        ),
        ("too_many_requests", StatusCode::CONFLICT, "The platform is busy. Wait, then try again."),
        ("busy", StatusCode::CONFLICT, "The platform is busy. Wait, then try again."),
        (
            "identity_refused",
            StatusCode::CONFLICT,
            "The platform refused your identity for this request.",
        ),
        (
            "forbidden",
            StatusCode::FORBIDDEN,
            "Your account has no access to this page. Ask the Ostyr administrator for this right.",
        ),
        (
            "mfa_enrolment_required",
            StatusCode::FORBIDDEN,
            "Your account has no access to this page. Ask the Ostyr administrator for this right.",
        ),
    ] {
        answer_with(&rig, both(ok(&detail()), refusal(StatusCode::SERVICE_UNAVAILABLE, code)));
        let reply = confirm(&rig).await?;
        says(&reply, status, NOT_CONFIRMED, code);
        assert!(reply.body.contains(&format!("<div class=\"notice\">{reason}</div>")), "{code}");
    }
    for answer in [
        refusal(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        Answer::Text(StatusCode::CREATED, "<html>".to_owned()),
        Answer::Text(StatusCode::CREATED, "{\"request_id\":\"short\"}".to_owned()),
    ] {
        answer_with(&rig, both(ok(&detail()), answer));
        says(&confirm(&rig).await?, StatusCode::BAD_GATEWAY, NOT_CONFIRMED, "other");
    }
    answer_with(&rig, both(refusal(StatusCode::NOT_FOUND, "deployment_not_found"), request_reply(ID)));
    assert_eq!(confirm(&rig).await?.status, StatusCode::NOT_FOUND);
    Ok(())
}


#[tokio::test]
async fn the_largest_deployment_makes_exactly_the_rows_of_the_page() -> TestResult {
    let machines: Vec<Value> = (0..LIST_MAX / WAVES_MAX)
        .map(|i| json!({"device": format!("pc-{i}"), "state": "not_issued", "reason": null}))
        .collect();
    let waves = vec![json!({"soak_seconds": 1, "devices": machines}); WAVES_MAX];
    let rig = rig(both(ok(&with(&detail(), "waves", json!(waves))), request_reply(ID))).await?;
    let reply = confirm(&rig).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body.matches("<tr>").count(), ROWS_MAX + 1);
    Ok(())
}


#[tokio::test]
async fn only_the_confirmation_page_runs_a_script_and_the_proxy_behind_it_still_answers() -> TestResult {
    let rig = rig(both(ok(&detail()), request_reply(ID))).await?;
    let asked = confirm(&rig).await?;
    assert_eq!(csp_of(&asked), LOGIN_CSP);
    assert_eq!(asked.body.matches("<script src=\"/step-up.js\"></script>").count(), 1);
    assert_eq!(asked.body.matches("<script").count(), 1);
    let read = page(&rig, PAGE).await?;
    answer_with(&rig, ok(&moved()));
    let (done, settled_now) = (advance(&rig).await?, refresh(&rig).await?);
    for reply in [&read, &done, &settled_now] {
        assert_eq!((reply.status, csp_of(reply)), (StatusCode::OK, CSP));
        assert!(!reply.body.contains("<script"));
    }
    answer_with(&rig, Answer::Text(StatusCode::OK, begun()));
    let proxied = send(&rig, "POST", &shot(&rig, &format!("{CONFIRM}/{ID}/begin")), Body::empty()).await?;
    assert_eq!((proxied.status, csp_of(&proxied)), (StatusCode::OK, CSP));
    assert_eq!(
        calls(&rig).pop().ok_or("no call")?.path,
        format!("/access-requests/deployment/{ID}/step-up/begin")
    );
    Ok(())
}


#[tokio::test]
async fn the_page_offers_advance_only_for_what_can_be_confirmed_and_always_refresh() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for name in [NAME, "step-up", "requests", "advance", "refresh"] {
        let path = format!("/deployments/{name}");
        answer_with(&rig, ok(&with(&detail(), "name", json!(name))));
        let reply = page(&rig, &path).await?;
        let form = format!(
            "<form method=\"post\" action=\"{CONFIRM}\"><input type=\"hidden\" name=\"csrf\" value=\"{0}\">\
             <input type=\"hidden\" name=\"name\" value=\"{name}\"><input type=\"hidden\" name=\"digest\" value=\"{DIGEST}\">\
             <button type=\"submit\">Advance</button></form><form method=\"post\" action=\"{path}/refresh\">\
             <input type=\"hidden\" name=\"csrf\" value=\"{0}\"><button type=\"submit\">Refresh the results</button></form>",
            rig.csrf
        );
        assert!(reply.body.contains(&form), "{name}: {}", reply.body);
        assert!(reply.body.contains("proved for nullsoft installers only"));
    }
    for (key, value) in [
        ("digest", json!("short")),
        ("stopped", json!("rollback_failed")),
        ("stopped", json!("new_word")),
    ] {
        answer_with(&rig, ok(&with(&detail(), key, value)));
        let reply = page(&rig, PAGE).await?;
        assert_eq!(reply.status, StatusCode::OK);
        assert!(!reply.body.contains(CONFIRM) && reply.body.contains(REFRESH), "{key}: {}", reply.body);
    }
    Ok(())
}


#[tokio::test]
async fn the_advance_is_one_call_and_its_page_keeps_each_group_apart() -> TestResult {
    let rig = rig(ok(&moved())).await?;
    let reply = advance(&rig).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let sent = json!({"digest": DIGEST, "request_id": ID}).to_string();
    assert_eq!(calls(&rig), [call("POST", ADVANCE, &sent)]);
    let shown = reply.body.split_once("<h1>").ok_or("no title")?.1;
    let count = |label: &str, value: &str| format!("<tr><th>{label}</th><td>{value}</td></tr>");
    let counts = [
        ("Ordered", "1"),
        ("Without a confirmed order", "1"),
        ("Not ordered this time", "1"),
        ("Not heard from", "1"),
        ("Already had their order", "1"),
        ("Installed, from earlier orders", "1"),
        ("Failed, from earlier orders", "1"),
        ("Orders still without an answer", "11"),
        ("Orders not looked at this time", "12"),
        ("Answers that could not be read", "13"),
        ("Orders that another call updated first", "14"),
        ("Old orders no longer waited for", "15"),
    ];
    let table: String = counts.iter().map(|(label, value)| count(label, value)).collect();
    let group = |label: &str, device: &str, reason: &str| {
        format!(
            "<h2>{label}</h2><table><thead><tr><th>Device</th><th>Reason</th></tr></thead><tbody><tr><td>{device}</td><td>{reason}</td></tr></tbody></table>"
        )
    };
    let groups: String = [
        group("Ordered", "pc-one", "-"),
        group("Without a confirmed order", "pc-three", "agent_queue_full"),
        group("Not ordered this time", "pc-two", "-"),
        group("Not heard from", "pc-off", "-").replacen("</h2>", &format!("</h2><div>{ABSENT_NOTE}</div>"), 1),
        group("Already had their order", "pc-four", "-"),
        group("Installed, from earlier orders", "pc-won", "-"),
        group("Failed, from earlier orders", "pc-lost", "rolled_back"),
    ]
    .concat();
    assert!(
        shown.contains(&format!(
            "What this confirmation ordered: {NAME}</h1><table><tbody>{table}</tbody></table>{groups}"
        )),
        "{shown}"
    );
    assert!(shown.contains("An order that left is not an installation") && shown.contains(&format!("action=\"{PAGE}\"")));
    assert!(!shown.contains("Why nothing more"));
    Ok(())
}


#[tokio::test]
async fn each_word_of_a_result_has_its_text_and_an_unknown_one_is_not_printed() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for (word, shown) in [
        ("publish_unconfirmed", "the order may have left"),
        ("issue_unrecorded", "the order left, but the platform could not record it"),
        ("agent_unconfirmed_full", "too many orders without an answer on this machine"),
        ("no_key", "no_key"),
        ("evil_word", "unknown reason"),
        (HOSTILE, "unknown reason"),
    ] {
        let failed = json!([{"device": "pc-three", "reason": word}]);
        answer_with(&rig, ok(&with(&with(&moved(), "failed", failed), "stopped", json!(word))));
        let reply = advance(&rig).await?;
        assert!(
            reply.body.contains(&format!("<td>pc-three</td><td>{shown}</td>")),
            "{word}: {}",
            reply.body
        );
        assert!(reply.body.contains(&format!("Why nothing more was ordered: {shown}</div>")), "{word}");
        assert!(!reply.body.contains("evil_word") && !reply.body.contains(HOSTILE));
    }
    for (word, shown) in [
        ("waiting", "the machines of the last wave have not all answered"),
        ("soaking", "the wait before the next wave is not over"),
        ("complete", "there is no machine left to order"),
        ("digest_changed", "The deployment changed: read it again."),
        (
            "deployment_stopped",
            "A machine failed: this deployment starts again only once its entry in the file is changed.",
        ),
        ("permission_removed", "you lost the right to order meanwhile"),
        ("store_unavailable", "The register of the platform cannot be used now."),
        ("rollback_failed", "a rollback failed"),
        ("too_many_failures", "too many devices failed"),
    ] {
        answer_with(&rig, ok(&with(&moved(), "stopped", json!(word))));
        let reply = advance(&rig).await?;
        assert!(
            reply.body.contains(&format!("Why nothing more was ordered: {shown}</div>")),
            "{word}: {}",
            reply.body
        );
    }
    for (machine, shown) in [
        ("pc-three", "a rollback failed (pc-three)"),
        (HOSTILE, "a rollback failed (Unreadable row.)"),
    ] {
        let reply = with(&with(&moved(), "stopped", json!("rollback_failed")), "stopped_by", json!(machine));
        answer_with(&rig, ok(&reply));
        let drawn = advance(&rig).await?.body;
        assert!(drawn.contains(shown) && !drawn.contains(HOSTILE), "{machine}: {drawn}");
    }
    Ok(())
}


#[tokio::test]
async fn a_bad_machine_is_unreadable_alone_in_every_list() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for key in ["issued", "deferred", "absent", "already_taken", "settled_succeeded"] {
        answer_with(&rig, ok(&with(&moved(), key, json!([HOSTILE, "a.b", 1, null, "pc-good"]))));
        let reply = advance(&rig).await?;
        assert_eq!(reply.body.matches("Unreadable row.").count(), BAD_NAMES, "{key}");
        assert!(reply.body.contains("<td>pc-good</td>") && !reply.body.contains(HOSTILE), "{key}");
    }
    for key in ["failed", "settled_failed"] {
        let list = json!([{"device": HOSTILE, "reason": "no_key"}, {"device": "pc-x"}, "pc-y", {"device": "pc-good", "reason": "no_key"}]);
        answer_with(&rig, ok(&with(&moved(), key, list)));
        let reply = advance(&rig).await?;
        assert_eq!(reply.body.matches("Unreadable row.").count(), BAD_FAILURES, "{key}");
        assert!(
            reply.body.contains("<td>pc-good</td><td>no_key</td>") && !reply.body.contains(HOSTILE),
            "{key}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_success_of_another_shape_is_unknown() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let lists = [
        "issued",
        "deferred",
        "absent",
        "failed",
        "already_taken",
        "settled_succeeded",
        "settled_failed",
    ];
    let mut shapes: Vec<String> = lists
        .iter()
        .chain(&["digest", "stopped", "waiting", "unread", "outcome_unreadable", "raced", "closed"])
        .map(|key| without(&moved(), key).to_string())
        .collect();
    shapes.extend(lists.iter().map(|key| with(&moved(), key, json!(vec![1; LIST_MAX + 1])).to_string()));
    shapes.extend([
        with(&moved(), "digest", json!(OTHER_DIGEST)).to_string(),
        with(&moved(), "waiting", json!(-1)).to_string(),
        "<html>".to_owned(),
        String::new(),
        format!("{}{}", moved(), " ".repeat(BODY_MAX + 1 - moved().to_string().len())),
    ]);
    for shape in shapes {
        answer_with(&rig, Answer::Text(StatusCode::OK, shape.clone()));
        says(
            &advance(&rig).await?,
            StatusCode::BAD_GATEWAY,
            UNKNOWN,
            shape.get(..NAME.len()).unwrap_or("empty"),
        );
    }
    for full in [
        with(&moved(), "issued", json!(vec!["pc-one"; LIST_MAX])).to_string(),
        format!("{}{}", moved(), " ".repeat(BODY_MAX - moved().to_string().len())),
    ] {
        answer_with(&rig, Answer::Text(StatusCode::OK, full));
        assert_eq!(advance(&rig).await?.status, StatusCode::OK);
    }
    answer_with(&rig, Answer::Endless);
    says(&advance(&rig).await?, StatusCode::BAD_GATEWAY, UNKNOWN, "endless");
    Ok(())
}


/// Each code the platform gives before its first order, and the sentence of it.
const NAMED: [(&str, &str); 27] = [
    ("bad_request", "The platform refused one of the values."),
    ("payload_too_large", "The platform refused one of the values."),
    ("deployment_not_found", "The platform has no deployment of this name."),
    (
        "request_not_available",
        "This confirmation was already used, has expired or is not yours.",
    ),
    (
        "request_mismatch",
        "This confirmation was made for another deployment, or before the deployment changed.",
    ),
    ("mfa_missing", "The confirmation with the passkey is missing or too old."),
    ("mfa_not_fresh", "The confirmation with the passkey is missing or too old."),
    ("mfa_expired", "The confirmation with the passkey is missing or too old."),
    ("mfa_other_request", "The confirmation with the passkey is missing or too old."),
    ("mfa_other_tenant", "The confirmation with the passkey is missing or too old."),
    ("mfa_other_subject", "The confirmation with the passkey is missing or too old."),
    ("digest_changed", "The deployment changed: read it again."),
    (
        "deployment_stopped",
        "A machine failed: this deployment starts again only once its entry in the file is changed.",
    ),
    ("too_many_requests", "The platform is busy. Wait, then try again."),
    ("busy", "The platform is busy. Wait, then try again."),
    ("stored_value", "The register of the platform cannot be used now."),
    ("deployments_unavailable", "The register of the platform cannot be used now."),
    ("rows_over_bound", ""),
    (
        "step_up_unavailable",
        "The platform is not set up for passkeys: it cannot confirm a deployment.",
    ),
    ("deployments_not_loaded", "The platform has no valid deployment file."),
    (
        "deployment_tenant_mismatch",
        "The deployment file of the platform belongs to another tenant.",
    ),
    ("invalid_device", "The deployment names a machine that no order can reach."),
    ("no_machine_present", "No machine of this wave was heard in the last two minutes."),
    ("presence_unavailable", "The platform cannot tell which machines are there now."),
    ("advance_too_slow", "The platform took too long to read the earlier results."),
    (
        "forbidden",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "mfa_enrolment_required",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
];


#[tokio::test]
async fn a_refusal_is_read_by_its_code_and_never_by_its_status() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for upstream in [
        StatusCode::BAD_REQUEST,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::CONFLICT,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::GATEWAY_TIMEOUT,
    ] {
        for (code, reason) in NAMED {
            answer_with(&rig, refusal(upstream, code));
            let status = if ["forbidden", "mfa_enrolment_required"].contains(&code) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::CONFLICT
            };
            let (moved_on, read) = (advance(&rig).await?, refresh(&rig).await?);
            says(&moved_on, status, NOTHING, code);
            says(&read, status, REFRESH_NOTHING, code);
            for reply in [moved_on, read] {
                assert!(reply.body.contains(&format!("<div class=\"notice\">{reason}")), "{code}: {}", reply.body);
                assert_eq!(reply.body.matches("class=\"notice\"").count(), NOTICES, "{code}");
            }
        }
        answer_with(&rig, refusal(upstream, "run_rows_full"));
        says(&advance(&rig).await?, StatusCode::CONFLICT, PARTIAL, "run_rows_full");
        for code in [
            "agent_queue_full",
            "orders_timeout",
            "orders_unavailable",
            "sequence_gap",
            "agent_limit",
            "internal",
            "Digest_changed",
            "",
        ] {
            answer_with(&rig, refusal(upstream, code));
            says(&advance(&rig).await?, StatusCode::BAD_GATEWAY, UNKNOWN, code);
            says(&refresh(&rig).await?, StatusCode::BAD_GATEWAY, REFRESH_UNKNOWN, code);
        }
        for body in ["<html>digest_changed</html>", "", "{\"code\":\"digest_changed\"}"] {
            answer_with(&rig, Answer::Text(upstream, body.to_owned()));
            says(&advance(&rig).await?, StatusCode::BAD_GATEWAY, UNKNOWN, body);
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_final_form_sent_twice_never_says_that_nothing_was_ordered_alone() -> TestResult {
    let rig = rig(ok(&moved())).await?;
    assert_eq!(advance(&rig).await?.status, StatusCode::OK);
    answer_with(&rig, refusal(StatusCode::NOT_FOUND, "request_not_available"));
    says(&advance(&rig).await?, StatusCode::CONFLICT, NOTHING, "again");
    Ok(())
}


#[tokio::test]
async fn an_api_401_ends_the_session_wherever_it_comes() -> TestResult {
    let refused = || refusal(StatusCode::UNAUTHORIZED, "unauthorized");
    for (path, answer, outcome) in [
        (ADVANCE, refused(), NOTHING),
        (REFRESH, refused(), REFRESH_NOTHING),
        (CONFIRM, both(ok(&detail()), refused()), NOT_CONFIRMED),
    ] {
        let rig = rig(answer).await?;
        let reply = submit(&rig, path, &[("name", NAME), ("digest", DIGEST), ("request_id", ID)]).await?;
        says(&reply, StatusCode::UNAUTHORIZED, outcome, path);
        assert!(reply.body.contains("Your session has ended. Sign in again."));
        assert_eq!(page(&rig, PAGE).await?.status, StatusCode::SEE_OTHER, "{path}");
    }
    let rig = rig(both(refused(), request_reply(ID))).await?;
    assert_eq!(confirm(&rig).await?.status, StatusCode::SEE_OTHER);
    assert_eq!(page(&rig, PAGE).await?.status, StatusCode::SEE_OTHER);
    Ok(())
}


#[tokio::test]
async fn the_refresh_sends_nothing_and_shows_only_the_results() -> TestResult {
    let rig = rig(ok(&settled())).await?;
    let reply = submit(&rig, REFRESH, &[("digest", DIGEST), ("request_id", ID)]).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(calls(&rig), [call("POST", REFRESH, "")]);
    for part in [
        format!("What the machines reported: {NAME}</h1>"),
        "<td>pc-won</td><td>-</td>".to_owned(),
        "<td>pc-lost</td><td>rolled_back</td>".to_owned(),
        "<tr><th>Orders still without an answer</th><td>11</td></tr>".to_owned(),
    ] {
        assert!(reply.body.contains(&part), "{part}: {}", reply.body);
    }
    assert!(!reply.body.contains("step-up-confirm") && !reply.body.contains("Not ordered this time"));
    for list in ["settled_succeeded", "settled_failed"] {
        answer_with(&rig, ok(&with(&settled(), list, json!(vec![1; LIST_MAX + 1]))));
        says(&refresh(&rig).await?, StatusCode::BAD_GATEWAY, REFRESH_UNKNOWN, list);
    }
    Ok(())
}


#[tokio::test]
async fn a_call_that_never_left_ordered_nothing() -> TestResult {
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let idle = tokio::spawn(std::future::ready(()));
    let dead = rig_at(format!("http://{}/", held.local_addr()?), API_TIMEOUT, shared_with(Answer::Silent), idle).await?;
    let unreachable = advance(&dead).await?;
    says(&unreachable, StatusCode::CONFLICT, NOTHING, "refused");
    assert!(unreachable.body.contains("The platform cannot be reached."));
    let full = rig(ok(&moved())).await?;
    full.state.api.load_full().permits.close();
    says(&advance(&full).await?, StatusCode::CONFLICT, NOTHING, "no slot");
    assert_eq!(calls(&full), []);
    Ok(())
}


#[tokio::test]
async fn a_connection_lost_once_the_request_was_read_is_unknown() -> TestResult {
    for answer in [
        "",
        "HTTP/1.1 409 Conflict\r\ncontent-length: 900\r\n\r\n{\"error\":{\"code\":\"digest_changed\"}}",
        "HTTP/1.1 200 OK\r\ncontent-length: 900\r\n\r\n{",
    ] {
        let (rig, was_read) = one_shot_api(answer, false).await?;
        says(&timeout(HANG_GUARD, advance(&rig)).await??, StatusCode::BAD_GATEWAY, UNKNOWN, answer);
        timeout(HANG_GUARD, was_read).await??;
    }
    Ok(())
}


/// The answer is held until the clock has moved by `seconds`.
pub async fn held_for(seconds: u64, path: &str) -> Result<Reply, TestError> {
    let gate = Arc::new(Gate::default());
    let rig = rig(Answer::Held(gate.clone(), moved().to_string())).await?;
    let fields = [("digest", DIGEST), ("request_id", ID)];
    let clock = async {
        timeout(HANG_GUARD, gate.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
        gate.release.notify_one();
        Ok::<(), TestError>(())
    };
    let (reply, reached) = tokio::join!(submit(&rig, path, &fields), clock);
    reached?;
    reply
}


#[tokio::test]
async fn an_advance_and_a_refresh_outlive_the_client_deadline_and_no_more_than_55_seconds() -> TestResult {
    for (path, lost) in [(ADVANCE, UNKNOWN), (REFRESH, REFRESH_UNKNOWN)] {
        assert_eq!(held_for(PAST_CLIENT_SECONDS, path).await?.status, StatusCode::OK, "{path}");
        says(&held_for(PAST_CALL_SECONDS, path).await?, StatusCode::BAD_GATEWAY, lost, path);
    }
    Ok(())
}


/// The read and the request of step 2 share one deadline.
#[tokio::test]
async fn the_confirmation_keeps_one_client_deadline() -> TestResult {
    let gate = Arc::new(Gate::default());
    let slow_request = Answer::Held(gate.clone(), String::new());
    let slow_read = Answer::Held(gate.clone(), detail().to_string());
    let rig = rig(both(slow_read, slow_request)).await?;
    let clock = async {
        timeout(HANG_GUARD, gate.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(API_TIMEOUT - 1)).await;
        tokio::time::resume();
        gate.release.notify_one();
        timeout(HANG_GUARD, gate.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(REST_SECONDS)).await;
        tokio::time::resume();
        Ok::<(), TestError>(())
    };
    let (reply, reached) = tokio::join!(confirm(&rig), clock);
    reached?;
    says(&reply?, StatusCode::BAD_GATEWAY, NOT_CONFIRMED, "slow");
    Ok(())
}


#[tokio::test]
async fn a_read_past_the_client_deadline_ends_the_confirmation_without_a_request() -> TestResult {
    let gate = Arc::new(Gate::default());
    let rig = rig(both(Answer::Held(gate.clone(), detail().to_string()), request_reply(ID))).await?;
    let clock = async {
        timeout(HANG_GUARD, gate.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(API_TIMEOUT + 1)).await;
        tokio::time::resume();
        gate.release.notify_one();
        Ok::<(), TestError>(())
    };
    let (answered, reached) = tokio::join!(confirm(&rig), clock);
    reached?;
    let reply = answered?;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{}", reply.body);
    assert!(!reply.body.contains(NOT_CONFIRMED) && reply.body.contains("This part of Ostyr is not answering."));
    assert_eq!(calls(&rig), [call("GET", PAGE, "")]);
    Ok(())
}


#[tokio::test]
async fn the_read_and_the_request_share_one_deadline() -> TestResult {
    let (read, asked) = (Arc::new(Gate::default()), Arc::new(Gate::default()));
    let created = format!("{{\"request_id\":\"{ID}\",\"created_at\":\"2026-12-27T05:00:00Z\"}}");
    let rig = rig(both(
        Answer::Held(read.clone(), detail().to_string()),
        Answer::Held(asked.clone(), created),
    ))
    .await?;
    let clock = async {
        timeout(HANG_GUARD, read.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(API_TIMEOUT - 1)).await;
        tokio::time::resume();
        read.release.notify_one();
        timeout(HANG_GUARD, asked.entered.notified()).await?;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(PAST_THE_REST)).await;
        tokio::time::resume();
        asked.release.notify_one();
        Ok::<(), TestError>(())
    };
    let (answered, reached) = tokio::join!(confirm(&rig), clock);
    reached?;
    let reply = answered?;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{}", reply.body);
    assert!(reply.body.contains(NOT_CONFIRMED), "{}", reply.body);
    Ok(())
}


#[tokio::test]
async fn the_three_paths_answer_a_post_only() -> TestResult {
    let rig = rig(ok(&moved())).await?;
    for path in [CONFIRM, ADVANCE, REFRESH] {
        for method in ["GET", "HEAD", "PUT", "DELETE"] {
            let reply = send(&rig, method, &shot(&rig, path), Body::empty()).await?;
            assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn the_pages_exist_in_french() -> TestResult {
    let rig = rig(both(ok(&detail()), request_reply(ID))).await?;
    let fields = body_of(&rig.csrf, &[("name", NAME), ("digest", DIGEST), ("request_id", ID)]);
    let read = send(&rig, "GET", &french(&rig, PAGE), Body::empty()).await?;
    let asked = send(&rig, "POST", &french(&rig, CONFIRM), Body::from(fields.clone())).await?;
    answer_with(&rig, ok(&with(&moved(), "stopped", json!("soaking"))));
    let done = send(&rig, "POST", &french(&rig, ADVANCE), Body::from(fields.clone())).await?;
    answer_with(&rig, refusal(StatusCode::TOO_MANY_REQUESTS, "agent_queue_full"));
    let lost = send(&rig, "POST", &french(&rig, ADVANCE), Body::from(fields.clone())).await?;
    answer_with(&rig, refusal(StatusCode::NOT_FOUND, "request_not_available"));
    let again = send(&rig, "POST", &french(&rig, ADVANCE), Body::from(fields)).await?;
    for (reply, shown) in [
        (&read, "Avancer</button>"),
        (&asked, "Une confirmation ordonne au plus la vague suivante, 64 machines au plus."),
        (&done, "l'attente avant la vague suivante n'est pas finie"),
        (&lost, "L'ordre a peut-être été donné. Ouvrez le déploiement pour voir."),
        (&again, "Si cette confirmation avait déjà été envoyée, la première a pu le faire"),
    ] {
        assert!(reply.body.contains(shown) && !reply.body.contains("???"), "{shown}: {}", reply.body);
    }
    Ok(())
}
