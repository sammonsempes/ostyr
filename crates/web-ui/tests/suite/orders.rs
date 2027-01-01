use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::step_up::{
    answer_with, begun, calls, completed, open, rig, rig_at, send, shared_with, shot, Answer, Call, Reply, Rig, Shot, DIGEST, ID, MARKER, TOKEN,
};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::oneshot;
use tokio::time::timeout;
use web_ui::error::ApiFailure;
use web_ui::orders::valid_policy_name;
use web_ui::routes::{CSP, LOGIN_CSP};


const SHA: &str = "abababababababababababababababababababababababababababababababab";


const SIGNATURE: &str = concat!(
    "c0d1c2d3c4d5c6d7c8d9cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
    "efefefefefefefefefefefefefefefefefefefefefefefefefefefefefefefef"
);


pub const COMMAND_ID: &str = "1212121212121212121212121212121212121212121212121212121212121212";


pub const NOTHING: &str = "This request ordered nothing. If you already sent this confirmation, that earlier one may have.";


pub const UNKNOWN: &str = "The order may have been given. Look at the events of this machine before sending it again.";


pub const NOT_CONFIRMED: &str = "The request was not confirmed. Nothing was ordered.";


const BAD_REQUEST: &str = "The request is not valid.";


pub const REPLY_MAX: usize = 4_096;


pub const API_TIMEOUT: u64 = 5;


const NAME_MAX: usize = 64;


const REFERENCE_MAX: usize = 128;


const SHA_LENGTH: usize = 64;


const SIGNATURE_LENGTH: usize = 128;


const SHOWN_MAX: usize = 256;


const CONFIRMED_ROWS: usize = 5;


pub const HANG_GUARD: Duration = Duration::from_secs(120);


const READ_CHUNK: usize = 4_096;


const MAX_READS: usize = 1_000;


/// One kind of order as the browser, the page and the platform see it.
pub struct Kind {
    word: &'static str,
    confirm: &'static str,
    order: &'static str,
    request_path: &'static str,
    issue_path: &'static str,
    title: &'static str,
    fields: &'static [(&'static str, &'static str)],
    summary: &'static str,
    request_json: String,
    issue_json: String,
    bad: Vec<(&'static str, String)>,
}


fn shared_bad() -> Vec<(&'static str, String)> {
    let many = |count: usize| "a".repeat(count);
    vec![
        ("agent", String::new()),
        ("agent", "pc01.lan".to_owned()),
        ("agent", "pc 01".to_owned()),
        ("agent", many(NAME_MAX + 1)),
        ("ticket", String::new()),
        ("ticket", "-T".to_owned()),
        ("ticket", "T 1".to_owned()),
        ("ticket", many(REFERENCE_MAX + 1)),
    ]
}


pub fn update() -> Kind {
    let hex = |count: usize| "a".repeat(count);
    let mut bad = shared_bad();
    bad.extend([
        ("version", String::new()),
        ("version", "1.4".to_owned()),
        ("version", "1.4.0.1".to_owned()),
        ("version", "1.4.x".to_owned()),
        ("version", "01.4.0".to_owned()),
        ("version", "1.4.0 ".to_owned()),
        ("sha256", hex(SHA_LENGTH - 1)),
        ("sha256", hex(SHA_LENGTH + 1)),
        ("sha256", SHA.to_uppercase()),
        ("sha256", SHA.replacen('a', "g", 1)),
        ("size", String::new()),
        ("size", "-1".to_owned()),
        ("size", "+1".to_owned()),
        ("size", "1.5".to_owned()),
        ("size", "1e3".to_owned()),
        ("size", "18446744073709551616".to_owned()),
        ("release_signature", hex(SIGNATURE_LENGTH - 1)),
        ("release_signature", hex(SIGNATURE_LENGTH + 1)),
        ("release_signature", SIGNATURE.to_uppercase()),
        ("release_signature", SIGNATURE.replacen('c', "g", 1)),
    ]);
    let common = format!(
        "\"agent\":\"pc01\",\"release_signature\":\"{SIGNATURE}\",{{request}}\"sha256\":\"{SHA}\",\"size\":18446744073709551615,{{ticket}}\"version\":\"1.4.0\""
    );
    Kind {
        word: "update",
        confirm: "/step-up/update",
        order: "/orders/update",
        request_path: "/commands/update/requests",
        issue_path: "/commands/update",
        title: "Update the agent",
        fields: &[
            ("agent", "pc01"),
            ("version", "1.4.0"),
            ("sha256", SHA),
            ("size", "18446744073709551615"),
            ("release_signature", SIGNATURE),
            ("ticket", "CHG-9"),
        ],
        summary: "update version=9.9.9 sha256=from-the-platform size=77",
        request_json: request_json(&common),
        issue_json: issue_json(&common),
        bad,
    }
}


fn policy() -> Kind {
    let mut bad = shared_bad();
    bad.extend([
        ("policy_name", String::new()),
        ("policy_name", "_family".to_owned()),
        ("policy_name", "-family".to_owned()),
        ("policy_name", "Family".to_owned()),
        ("policy_name", "fam.ily".to_owned()),
        ("policy_name", "../family".to_owned()),
        ("policy_name", "a".repeat(NAME_MAX + 1)),
        ("version", String::new()),
        ("version", "-1".to_owned()),
        ("version", "+1".to_owned()),
        ("version", "1.4.0".to_owned()),
        ("version", "18446744073709551616".to_owned()),
    ]);
    let common = "\"agent\":\"pc01\",\"policy_name\":\"fam-1_y\",{request}{ticket}\"version\":7";
    Kind {
        word: "change_policy",
        confirm: "/step-up/change_policy",
        order: "/orders/change_policy",
        request_path: "/commands/change_policy/requests",
        issue_path: "/commands/change_policy",
        title: "Change the policy",
        fields: &[("agent", "pc01"), ("policy_name", "fam-1_y"), ("version", "7"), ("ticket", "CHG-9")],
        summary: "change_policy name=other version=8 digest12=0123456789ab",
        request_json: request_json(common),
        issue_json: issue_json(common),
        bad,
    }
}


fn request_json(common: &str) -> String {
    format!("{{{}}}", common.replace("{request}", "").replace("{ticket}", "\"ticket\":\"CHG-9\","))
}


fn issue_json(common: &str) -> String {
    format!(
        "{{{}}}",
        common.replace("{request}", &format!("\"request_id\":\"{ID}\",")).replace("{ticket}", "")
    )
}


fn kinds() -> Vec<Kind> {
    vec![update(), policy()]
}


fn requested(kind: &Kind) -> String {
    format!(
        "{{\"request_id\":\"{ID}\",\"created_at\":1,\"expires_at\":901,\"agent\":\"pc01\",\"action\":\"{}\",\"ticket\":\"CHG-9\",\"digest\":\"{DIGEST}\",\
         \"summary\":\"{}\"}}",
        kind.word, kind.summary
    )
}


fn issued() -> String {
    format!("{{\"command_id\":\"{COMMAND_ID}\",\"sequence\":42,\"issued_at\":1,\"expires_at\":61}}")
}


pub fn created(text: String) -> Answer {
    Answer::Text(StatusCode::CREATED, text)
}


pub fn refusal_of(status: StatusCode, code: &str) -> Answer {
    Answer::Text(status, format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{MARKER}\"}}}}"))
}


pub fn body_of(csrf: &str, fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", csrf)
        .extend_pairs(fields)
        .finish()
}


/// The fields of a kind with one value replaced, then the ones only the hidden form has.
fn filled<'a>(kind: &'a Kind, name: &str, value: &'a str, id: &'a str) -> Vec<(&'a str, &'a str)> {
    let hidden = [("request_id", id), ("digest", DIGEST)];
    kind.fields
        .iter()
        .chain(hidden.iter())
        .map(|(known, given)| (*known, if *known == name { value } else { *given }))
        .collect()
}


async fn submit(rig: &Rig, path: &str, fields: &[(&str, &str)]) -> Result<Reply, TestError> {
    send(rig, "POST", &shot(rig, path), Body::from(body_of(&rig.csrf, fields))).await
}


pub async fn confirm(rig: &Rig, kind: &Kind) -> Result<Reply, TestError> {
    submit(rig, kind.confirm, kind.fields).await
}


pub async fn order(rig: &Rig, kind: &Kind) -> Result<Reply, TestError> {
    submit(rig, kind.order, &filled(kind, "", "", ID)).await
}


fn csp_of(reply: &Reply) -> &str {
    reply
        .headers
        .get("content-security-policy")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("none")
}


fn sent(path: &str, body: &str) -> Call {
    Call {
        method: "POST".to_owned(),
        path: path.to_owned(),
        authorization: Some(format!("Bearer {TOKEN}")),
        forwarded: Some("for=192.0.2.7".to_owned()),
        body: body.to_owned(),
    }
}


#[tokio::test]
async fn a_post_without_the_session_or_its_token_calls_nothing() -> TestResult {
    let rig = rig(created(issued())).await?;
    let (_, other_csrf) = open(&rig.state, "bob")?;
    for kind in kinds() {
        for path in [kind.confirm, kind.order] {
            let fields = filled(&kind, "", "", ID);
            let good = shot(&rig, path);
            for cookies in [Vec::new(), vec!["__Host-ostyr_session=unknown".to_owned()]] {
                let anonymous = Shot { cookies, ..good.clone() };
                let reply = send(&rig, "POST", &anonymous, Body::from(body_of(&rig.csrf, &fields))).await?;
                assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
                assert_eq!(reply.headers.get("location").ok_or("no location")?, "/login");
            }
            for token in ["", "x", other_csrf.as_str()] {
                let reply = send(&rig, "POST", &good, Body::from(body_of(token, &fields))).await?;
                assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
            }
            let bare = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(&fields).finish();
            assert_eq!(send(&rig, "POST", &good, Body::from(bare)).await?.status, StatusCode::FORBIDDEN);
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn one_bad_field_is_a_400_before_any_call() -> TestResult {
    let rig = rig(created(issued())).await?;
    for kind in kinds() {
        for (name, value) in &kind.bad {
            let fields = filled(&kind, name, value, ID);
            let asked = submit(&rig, kind.confirm, &fields).await?;
            assert_eq!(asked.status, StatusCode::BAD_REQUEST, "{name} {value}");
            assert!(
                asked.body.contains(kind.title) && !asked.body.contains("step-up-confirm"),
                "{name} {value}"
            );
            let final_post = submit(&rig, kind.order, &fields).await?;
            assert_eq!(final_post.status, StatusCode::BAD_REQUEST, "{name} {value}");
            assert!(
                final_post.body.contains(BAD_REQUEST) && final_post.body.contains(NOTHING),
                "{name} {value}"
            );
        }
        let long = format!("{ID}0");
        for id in [
            "",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            long.as_str(),
            DIGEST,
        ] {
            let reply = submit(&rig, kind.order, &filled(&kind, "", "", id)).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{id}");
            assert!(reply.body.contains(NOTHING), "{id}");
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn the_confirmation_shows_the_platforms_reply() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        answer_with(&rig, created(requested(&kind)));
        let before = calls(&rig).len();
        let reply = confirm(&rig, &kind).await?;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(calls(&rig).get(before..), Some(&[sent(kind.request_path, &kind.request_json)][..]));
        for row in [
            "<tr><th>Machine</th><td>pc01</td></tr>".to_owned(),
            format!("<tr><th>Order</th><td>{}</td></tr>", kind.word),
            format!("<tr><th>What is ordered</th><td>{}</td></tr>", kind.summary),
            "<tr><th>Ticket</th><td>CHG-9</td></tr>".to_owned(),
            format!("<tr><th>Digest</th><td>{DIGEST}</td></tr>"),
        ] {
            assert!(reply.body.contains(&row), "{row}: {}", reply.body);
        }
        assert_eq!(reply.body.matches("<tr>").count(), CONFIRMED_ROWS);
    }
    Ok(())
}


#[tokio::test]
async fn the_hidden_form_carries_what_was_sent_and_the_new_request_id() -> TestResult {
    let rig = rig(created(String::new())).await?;
    let next = "fedcba9876543210fedcba9876543210";
    for kind in kinds() {
        for id in [ID, next] {
            answer_with(&rig, created(requested(&kind).replace(&format!("\"{ID}\""), &format!("\"{id}\""))));
            let reply = confirm(&rig, &kind).await?;
            let (_, form) = reply
                .body
                .split_once(&format!("<form method=\"post\" action=\"{}\" id=\"step-up-form\" hidden>", kind.order))
                .ok_or("no final form")?;
            let (inputs, _) = form.split_once("</form>").ok_or("no end")?;
            let expected: String = [("csrf", rig.csrf.as_str()), ("request_id", id), ("digest", DIGEST)]
                .iter()
                .chain(kind.fields)
                .map(|(name, value)| format!("<input type=\"hidden\" name=\"{name}\" value=\"{value}\">"))
                .collect();
            assert_eq!(inputs, expected);
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_reply_about_something_else_is_a_502_without_a_button() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        let good = requested(&kind);
        let long = "s".repeat(SHOWN_MAX + 1);
        for text in [
            good.replace("\"agent\":\"pc01\"", "\"agent\":\"pc02\""),
            good.replace(&format!("\"action\":\"{}\"", kind.word), "\"action\":\"ping\""),
            good.replace("\"ticket\":\"CHG-9\"", "\"ticket\":\"CHG-8\""),
            good.replace(kind.summary, "a\u{202e}b"),
            good.replace(kind.summary, &long),
            good.replace(kind.summary, ""),
            good.replace(ID, "short"),
            good.replace(DIGEST, "short"),
            good.replace("\"digest\"", "\"other\""),
            "<html>".to_owned(),
            format!("{good}{}", " ".repeat(REPLY_MAX + 1 - good.len())),
        ] {
            assert_ne!(text, good);
            answer_with(&rig, created(text.clone()));
            let reply = confirm(&rig, &kind).await?;
            assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{text}");
            assert!(reply.body.contains(NOT_CONFIRMED) && !reply.body.contains("step-up-confirm"), "{text}");
        }
        answer_with(&rig, created(format!("{good}{}", " ".repeat(REPLY_MAX - good.len()))));
        assert_eq!(confirm(&rig, &kind).await?.status, StatusCode::OK);
    }
    Ok(())
}


#[tokio::test]
async fn the_confirmation_page_runs_its_script_and_no_other_page_of_the_orders_does() -> TestResult {
    let rig = rig(created(String::new())).await?;
    assert!(LOGIN_CSP.contains("script-src 'self'") && !CSP.contains("script-src"));
    for kind in kinds() {
        answer_with(&rig, created(requested(&kind)));
        let page = confirm(&rig, &kind).await?;
        assert_eq!(csp_of(&page), LOGIN_CSP, "{}", kind.confirm);
        assert_eq!(page.body.matches("<script src=\"/step-up.js\"></script>").count(), 1);
        assert_eq!(page.body.matches("<script").count(), 1);
        assert!(page.body.contains(&format!("data-kind=\"{}\" data-id=\"{ID}\"", kind.word)));
        answer_with(&rig, created(issued()));
        let result = order(&rig, &kind).await?;
        assert_eq!((result.status, csp_of(&result)), (StatusCode::OK, CSP));
        assert!(!result.body.contains("<script"));
    }
    let before = calls(&rig).len();
    let forms = send(&rig, "GET", &shot(&rig, "/orders"), Body::empty()).await?;
    assert_eq!((forms.status, csp_of(&forms)), (StatusCode::OK, CSP));
    assert!(!forms.body.contains("<script"));
    assert!(forms
        .body
        .contains("leave the confirmation page open, have the request approved, then confirm (15 minutes at most)"));
    for kind in kinds() {
        assert!(forms
            .body
            .contains(&format!("<h2>{}</h2><form method=\"post\" action=\"{}\"", kind.title, kind.confirm)));
        assert!(kind
            .fields
            .iter()
            .all(|(name, _)| forms.body.contains(&format!("name=\"{name}\" required"))));
    }
    assert_eq!(calls(&rig).len(), before);
    let anonymous = Shot {
        cookies: Vec::new(),
        ..shot(&rig, "/orders")
    };
    assert_eq!(send(&rig, "GET", &anonymous, Body::empty()).await?.status, StatusCode::SEE_OTHER);
    Ok(())
}


#[tokio::test]
async fn the_proxies_reach_the_path_of_their_own_kind() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        for (part, answer) in [("begin", begun()), ("complete", completed(ID))] {
            answer_with(&rig, Answer::Text(StatusCode::OK, answer));
            let reply = send(
                &rig,
                "POST",
                &shot(&rig, &format!("/step-up/{}/{ID}/{part}", kind.word)),
                Body::from("{}"),
            )
            .await?;
            assert_eq!(reply.status, StatusCode::OK, "{part}");
            let last = calls(&rig).pop().ok_or("no call")?;
            assert_eq!(last.path, format!("/access-requests/command/{}/{ID}/step-up/{part}", kind.word));
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_order_has_exactly_the_keys_of_the_platform_and_its_page_says_only_that_it_left() -> TestResult {
    let rig = rig(created(issued())).await?;
    for kind in kinds() {
        let before = calls(&rig).len();
        let reply = order(&rig, &kind).await?;
        assert_eq!(calls(&rig).get(before..), Some(&[sent(kind.issue_path, &kind.issue_json)][..]));
        assert_eq!(reply.status, StatusCode::OK);
        for part in [
            "<h1>The order is sent</h1>".to_owned(),
            "<tr><th>Machine</th><td>pc01</td></tr>".to_owned(),
            format!("<tr><th>Order</th><td>{}</td></tr>", kind.word),
            "<tr><th>Sequence</th><td>42</td></tr>".to_owned(),
            format!("<tr><th>Command identifier</th><td>{COMMAND_ID}</td></tr>"),
            "This does not say that the machine obeyed: read the result in the events.".to_owned(),
            "action=\"/orders\"".to_owned(),
            "action=\"/events\"".to_owned(),
        ] {
            assert!(reply.body.contains(&part), "{part}: {}", reply.body);
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_success_of_another_shape_is_unknown() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        for text in [
            String::new(),
            "<html>".to_owned(),
            "{}".to_owned(),
            issued().replace(COMMAND_ID, "<b>x</b>"),
            issued().replace("42", "0"),
            issued().replace("42", "-1"),
            issued().replace("\"sequence\"", "\"other\""),
            format!("{}{}", issued(), " ".repeat(REPLY_MAX + 1 - issued().len())),
        ] {
            answer_with(&rig, created(text.clone()));
            unknown(&order(&rig, &kind).await?, &text);
        }
        answer_with(&rig, created(format!("{}{}", issued(), " ".repeat(REPLY_MAX - issued().len()))));
        assert_eq!(order(&rig, &kind).await?.status, StatusCode::OK);
    }
    Ok(())
}


fn unknown(reply: &Reply, what: &str) {
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{what}");
    assert!(reply.body.contains(UNKNOWN) && !reply.body.contains(NOTHING), "{what}: {}", reply.body);
    assert!(!reply.body.contains(MARKER), "{what}");
}


fn nothing(reply: &Reply, status: StatusCode, reason: &str) {
    assert_eq!(reply.status, status, "{reason}");
    assert!(reply.body.contains(NOTHING) && !reply.body.contains(UNKNOWN), "{reason}: {}", reply.body);
    assert!(
        reply.body.contains(&format!("<div class=\"notice\">{reason}</div>")),
        "{reason}: {}",
        reply.body
    );
    assert!(!reply.body.contains(MARKER), "{reason}");
}


/// Each code that proves that the order never left, and the start of its sentence.
const NAMED: [(&str, &str); 22] = [
    (
        "approval_required",
        "The request was used, has expired or no longer matches; or this machine is classed critical or in no class: a second administrator must \
         approve this request before you confirm.",
    ),
    ("step_up_required", "The confirmation with the passkey is missing or too old."),
    ("bad_request", "The platform refused one of the values."),
    ("invalid_request_id", "The platform refused one of the values."),
    ("invalid_payload", "The platform refused one of the values."),
    ("payload_too_large", "The platform refused one of the values."),
    ("invalid_agent", "The platform refused the name of the machine."),
    ("invalid_policy_name", "The platform refused the name of the policy."),
    ("policy_not_found", "The platform has no policy of this name."),
    ("policy_unusable", "The file of this policy cannot be used."),
    ("policies_unavailable", "The platform could not read its policies."),
    ("not_configured", "This order is not set up on the platform."),
    ("too_many_requests", "The platform is busy. Wait, then try again."),
    (
        "signing_key_unusable",
        "The key that signs this order cannot be used. Start again from the form.",
    ),
    (
        "sequence_gap",
        "The numbering of the orders of this machine is wrong. Start again from the form.",
    ),
    (
        "agent_limit",
        "The platform already gives orders to its largest number of machines. Start again from the form.",
    ),
    (
        "agent_queue_full",
        "Too many orders wait for this machine. Wait until it has read them. Start again from the form.",
    ),
    ("orders_unavailable", "The platform could not send the order. Start again from the form."),
    (
        "machine_absent",
        "This machine was not heard in the last two minutes: it is off, or busy with an installation. Nothing was ordered. Try again once it is \
         back. If every machine is shown so, check that the services of the platform run.",
    ),
    (
        "presence_unavailable",
        "The platform cannot tell whether this machine is there now. Nothing was ordered. Wait, then try again.",
    ),
    (
        "forbidden",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "mfa_enrolment_required",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
];


/// Every status the platform gives to a refusal, and one of a proxy.
pub const STATUSES: [StatusCode; 11] = [
    StatusCode::BAD_REQUEST,
    StatusCode::FORBIDDEN,
    StatusCode::NOT_FOUND,
    StatusCode::CONFLICT,
    StatusCode::PAYLOAD_TOO_LARGE,
    StatusCode::UNPROCESSABLE_ENTITY,
    StatusCode::TOO_MANY_REQUESTS,
    StatusCode::INTERNAL_SERVER_ERROR,
    StatusCode::BAD_GATEWAY,
    StatusCode::SERVICE_UNAVAILABLE,
    StatusCode::GATEWAY_TIMEOUT,
];


#[tokio::test]
async fn a_refusal_is_read_by_its_code_and_never_by_its_status() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        for upstream in STATUSES {
            for (code, reason) in NAMED {
                answer_with(&rig, refusal_of(upstream, code));
                let status = if ["forbidden", "mfa_enrolment_required"].contains(&code) {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::CONFLICT
                };
                nothing(&order(&rig, &kind).await?, status, reason);
            }
            for code in [
                "orders_timeout",
                "command_unavailable",
                "internal",
                "internal_error",
                "no_key",
                "Approval_required",
                "",
            ] {
                answer_with(&rig, refusal_of(upstream, code));
                unknown(&order(&rig, &kind).await?, code);
            }
            for text in ["<html>approval_required</html>", "", "{\"code\":\"approval_required\"}", "[]"] {
                answer_with(&rig, Answer::Text(upstream, text.to_owned()));
                unknown(&order(&rig, &kind).await?, text);
            }
        }
        let listed = "{\"error\":{\"code\":\"approval_required\"}}";
        for (length, known) in [(REPLY_MAX, true), (REPLY_MAX + 1, false)] {
            answer_with(
                &rig,
                Answer::Text(StatusCode::FORBIDDEN, format!("{listed}{}", " ".repeat(length - listed.len()))),
            );
            assert_eq!(order(&rig, &kind).await?.body.contains(NOTHING), known, "{length}");
        }
        answer_with(&rig, refusal_of(StatusCode::FOUND, "elsewhere"));
        unknown(&order(&rig, &kind).await?, "a redirect");
        answer_with(&rig, Answer::Endless);
        unknown(&order(&rig, &kind).await?, "endless");
    }
    Ok(())
}


/// The log line names the call and what became of it, and holds nothing the platform wrote.
#[tokio::test]
async fn a_failed_call_is_logged_without_the_platforms_text() -> TestResult {
    let rig = rig(created(issued())).await?;
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    for kind in kinds() {
        answer_with(&rig, refusal_of(StatusCode::FORBIDDEN, MARKER));
        order(&rig, &kind).await?;
        answer_with(&rig, refusal_of(StatusCode::CONFLICT, "too_many_pending"));
        confirm(&rig, &kind).await?;
    }
    drop(guard);
    let logged = logged_text(&buffer);
    for (line, shown) in [
        ("call=\"issue\" outcome=\"Unknown\"", kinds().len()),
        ("call=\"request\" outcome=\"Named(", kinds().len()),
    ] {
        assert_eq!(logged.matches(line).count(), shown, "{line}: {logged}");
    }
    assert!(!logged.contains(MARKER), "{logged}");
    Ok(())
}


#[tokio::test]
async fn a_second_submit_says_an_earlier_one_may_have_ordered() -> TestResult {
    let rig = rig(created(issued())).await?;
    for kind in kinds() {
        answer_with(&rig, created(issued()));
        assert_eq!(order(&rig, &kind).await?.status, StatusCode::OK);
        answer_with(&rig, refusal_of(StatusCode::FORBIDDEN, "approval_required"));
        let again = order(&rig, &kind).await?;
        assert!(again.body.contains("If you already sent this confirmation, that earlier one may have."));
        assert!(!again.body.contains("The order is sent"));
    }
    Ok(())
}


#[tokio::test]
async fn an_api_401_ends_the_session_and_ordered_nothing() -> TestResult {
    for kind in kinds() {
        let rig = rig(refusal_of(StatusCode::UNAUTHORIZED, "unauthorized")).await?;
        let refused = order(&rig, &kind).await?;
        nothing(&refused, StatusCode::UNAUTHORIZED, "Your session has ended. Sign in again.");
        let after = send(&rig, "GET", &shot(&rig, "/orders"), Body::empty()).await?;
        assert_eq!(after.status, StatusCode::SEE_OTHER);
        let (session, csrf) = open(&rig.state, "alice")?;
        let asked = Shot {
            cookies: vec![format!("__Host-ostyr_session={session}")],
            ..shot(&rig, kind.confirm)
        };
        let creation = send(&rig, "POST", &asked, Body::from(body_of(&csrf, kind.fields))).await?;
        assert_eq!(creation.status, StatusCode::SEE_OTHER);
        assert_eq!(creation.headers.get("location").ok_or("no location")?, "/login");
        let ended = send(
            &rig,
            "GET",
            &Shot {
                path: "/orders".to_owned(),
                ..asked
            },
            Body::empty(),
        )
        .await?;
        assert_eq!(ended.status, StatusCode::SEE_OTHER);
    }
    Ok(())
}


/// The sentence of each named refusal of a request; every other code has the general one alone.
const REQUEST_NAMED: [(&str, &str); 13] = [
    ("too_many_pending", "Too many confirmations are waiting. Wait up to 15 minutes."),
    ("invalid_ticket", "The platform refused the ticket."),
    ("invalid_agent", "The platform refused the name of the machine."),
    ("invalid_payload", "The platform refused one of the values."),
    ("invalid_policy_name", "The platform refused the name of the policy."),
    ("policy_not_found", "The platform has no policy of this name."),
    ("policy_unusable", "The file of this policy cannot be used."),
    ("identity_refused", "The platform refused your identity for this request."),
    ("not_configured", "This order is not set up on the platform."),
    (
        "machine_absent",
        "This machine was not heard in the last two minutes: it is off, or busy with an installation. Nothing was ordered. Try again once it is \
         back. If every machine is shown so, check that the services of the platform run.",
    ),
    (
        "presence_unavailable",
        "The platform cannot tell whether this machine is there now. Nothing was ordered. Wait, then try again.",
    ),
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
async fn a_refused_request_names_its_reason_and_gives_the_form_back() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for kind in kinds() {
        for (code, reason) in REQUEST_NAMED {
            answer_with(&rig, refusal_of(StatusCode::TOO_MANY_REQUESTS, code));
            let reply = confirm(&rig, &kind).await?;
            let forbidden = ["forbidden", "mfa_enrolment_required"].contains(&code);
            assert_eq!(
                reply.status,
                if forbidden { StatusCode::FORBIDDEN } else { StatusCode::CONFLICT },
                "{code}"
            );
            assert!(
                reply.body.contains(&format!("<div class=\"notice\">{reason}</div>")),
                "{code}: {}",
                reply.body
            );
            assert!(reply.body.contains(NOT_CONFIRMED) && !reply.body.contains(NOTHING), "{code}");
            assert!(!reply.body.contains(MARKER) && !reply.body.contains("step-up-confirm"), "{code}");
            assert!(
                kind.fields
                    .iter()
                    .all(|(name, value)| reply.body.contains(&format!("name=\"{name}\" required"))
                        && reply.body.contains(&format!("value=\"{value}\"")))
            );
        }
        for (status, code) in [
            (StatusCode::SERVICE_UNAVAILABLE, "command_unavailable"),
            (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            (StatusCode::FORBIDDEN, "approval_required"),
        ] {
            answer_with(&rig, refusal_of(status, code));
            let reply = confirm(&rig, &kind).await?;
            assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{code}");
            assert_eq!(reply.body.matches("class=\"notice\"").count(), 1, "{code}");
            assert!(reply.body.contains(NOT_CONFIRMED) && !reply.body.contains(UNKNOWN), "{code}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_page_that_is_not_switched_on_says_so_for_every_address_of_the_orders() -> TestResult {
    let rig = rig(refusal_of(StatusCode::FORBIDDEN, "forbidden")).await?;
    rig.state.absent_pages.store(std::sync::Arc::new(vec!["/orders".to_owned()]));
    for kind in kinds() {
        for reply in [confirm(&rig, &kind).await?, order(&rig, &kind).await?] {
            assert_eq!(reply.status, StatusCode::FORBIDDEN);
            assert!(reply.body.contains("This page is not switched on."));
            assert!(reply.body.contains("Back to Orders to a machine"));
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_call_that_never_left_ordered_nothing() -> TestResult {
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let idle = tokio::spawn(std::future::ready(()));
    let dead = rig_at(format!("http://{}/", held.local_addr()?), API_TIMEOUT, shared_with(Answer::Silent), idle).await?;
    let full = rig(created(issued())).await?;
    full.state.api.load_full().permits.close();
    for kind in kinds() {
        nothing(&order(&dead, &kind).await?, StatusCode::CONFLICT, "The platform cannot be reached.");
        assert!(confirm(&dead, &kind).await?.body.contains("The platform cannot be reached."));
        nothing(
            &order(&full, &kind).await?,
            StatusCode::CONFLICT,
            "Too many pages are being read at once. Wait, then try again.",
        );
    }
    assert_eq!(calls(&full), []);
    Ok(())
}


/// Reads one whole request, says so, writes `answer`, then closes or holds the connection.
pub async fn one_shot_api(answer: &'static str, hold: bool) -> Result<(Rig, oneshot::Receiver<()>), TestError> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (read, was_read) = oneshot::channel();
    let task = tokio::spawn(async move {
        let served: Result<(), TestError> = async {
            let (mut socket, _) = listener.accept().await?;
            let mut seen = Vec::new();
            let mut reads = 0;
            while !seen.ends_with(b"}") && reads < MAX_READS {
                let mut chunk = vec![0; READ_CHUNK];
                let count = socket.read(&mut chunk).await?;
                seen.extend(chunk.into_iter().take(count));
                reads += 1;
            }
            socket.write_all(answer.as_bytes()).await?;
            read.send(()).map_err(|()| "nobody waits for the read")?;
            if hold {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
        .await;
        served.unwrap_or_else(|error| tracing::error!(%error, "stand-in API failed"));
    });
    let rig = rig_at(format!("http://{address}/"), API_TIMEOUT, shared_with(Answer::Silent), task).await?;
    Ok((rig, was_read))
}


#[tokio::test]
async fn a_connection_lost_once_the_request_was_read_is_unknown() -> TestResult {
    for kind in kinds() {
        for answer in [
            "",
            "HTTP/1.1 403 Forbidden\r\ncontent-length: 900\r\n\r\n{\"error\":{\"code\":\"approval_required\"}}",
            "HTTP/1.1 201 Created\r\ncontent-length: 900\r\n\r\n{",
        ] {
            let (rig, was_read) = one_shot_api(answer, false).await?;
            unknown(&timeout(HANG_GUARD, order(&rig, &kind)).await??, answer);
            timeout(HANG_GUARD, was_read).await??;
        }
    }
    Ok(())
}


#[tokio::test]
async fn an_api_that_never_answers_is_unknown_at_the_deadline() -> TestResult {
    for kind in kinds() {
        let (rig, was_read) = one_shot_api("", true).await?;
        let answered = order(&rig, &kind);
        let deadline = async {
            timeout(HANG_GUARD, was_read).await??;
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(API_TIMEOUT + 1)).await;
            tokio::time::resume();
            Ok::<(), TestError>(())
        };
        let (reply, reached) = tokio::join!(answered, deadline);
        reached?;
        unknown(&reply?, "silent");
    }
    Ok(())
}


#[tokio::test]
async fn the_order_routes_answer_a_post_only() -> TestResult {
    let rig = rig(created(issued())).await?;
    for kind in kinds() {
        for path in [kind.confirm, kind.order] {
            for method in ["GET", "HEAD", "PUT", "DELETE"] {
                let reply = send(&rig, method, &shot(&rig, path), Body::empty()).await?;
                assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
            }
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn the_pages_exist_in_french() -> TestResult {
    let rig = rig(created(issued())).await?;
    for kind in kinds() {
        let french = |path: &str| {
            let mut asked = shot(&rig, path);
            asked.cookies.push("__Host-ostyr_lang=fr".to_owned());
            asked
        };
        let body = body_of(&rig.csrf, &filled(&kind, "", "", ID));
        let done = send(&rig, "POST", &french(kind.order), Body::from(body.clone())).await?;
        assert!(done.body.contains("L&#39;ordre est envoyé") || done.body.contains("L'ordre est envoyé"));
        answer_with(&rig, refusal_of(StatusCode::GATEWAY_TIMEOUT, "orders_timeout"));
        let lost = send(&rig, "POST", &french(kind.order), Body::from(body)).await?;
        assert!(lost
            .body
            .contains("L'ordre a peut-être été donné. Regardez les événements de cette machine avant de l'envoyer à nouveau."));
        let forms = send(&rig, "GET", &french("/orders"), Body::empty()).await?;
        for page in [&done, &lost, &forms] {
            assert!(!page.body.contains("???"));
        }
        answer_with(&rig, created(issued()));
    }
    Ok(())
}


#[test]
fn the_longest_name_of_a_policy_is_known() -> TestResult {
    assert!(valid_policy_name(&"a".repeat(NAME_MAX)) && valid_policy_name("0"));
    Ok(())
}


#[test]
fn a_call_refused_before_the_network_keeps_its_own_failure() -> TestResult {
    let failure = web_ui::api::start_failure(web_ui::api::CallStart::Early(ApiFailure::Throttled));
    assert!(matches!(failure, ApiFailure::Throttled));
    Ok(())
}
