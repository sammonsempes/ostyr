use crate::harness::{csrf_in, fire, get, get_with, harness, location_of, menu, sign_in, without_tokens, Harness, Reply, Req, CLIENT_PORT};
use crate::stub::{Mode, LEAK, TOKEN};
use crate::types::TestResult;
use agent_command::deploy::DEPLOY_FAILURE_WORDS;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use patch_rollout::limits::{MAX_DEPLOYMENTS, MAX_DEPLOYMENT_DEVICES, MAX_WAVES};
use patch_rollout::MAX_DEPLOYMENT_NAME_BYTES;
use secrecy::SecretString;
use serde_json::{json, Value};
use siem_ingest::identity::MAX_AGENT_ID_BYTES;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use tower::ServiceExt;
use web_ui::api::call_limited;
use web_ui::deployments::{is_read_path, DEPLOYMENTS_BODY_LIMIT, DEVICE_ROW_BYTES, PLATFORM_FAILURE_WORDS, REPLY_HEAD_BYTES, ROWS_OVER_BOUND_CODE};
use web_ui::model::{DeploymentCounts, DeploymentDetail, DeploymentDevice, DeploymentSummary, DeploymentWave, Language, LastSeen};
use web_ui::pages::{deployment_page, deployments_page};
use web_ui::routes::failure_class;
use web_ui::strings::{deployment_stop_key, MISSING_TEXT};


const NAME: &str = "nginx-security";


const PAGE: &str = "/deployments/nginx-security";


const DIGEST: &str = "0123456789ab0123456789abcdef0123456789abcdef0123456789abcdef0123";


const SHOWN_DIGEST: &str = "0123456789ab";


const NOT_ISSUED: u64 = 11;


const ISSUING: u64 = 22;


const ISSUED: u64 = 33;


const SUCCEEDED: u64 = 44;


const FAILED: u64 = 55;


const SOAK: u32 = 3_600;


const SETTLE: u32 = 30;


const HOSTILE_TEXT: &str = "<script>alert(1)</script>\"'&\u{1b}\u{202e}";


const HOSTILE_ROWS: usize = 13;


const HOSTILE_LINES: usize = 14;


const HOSTILE_CELLS: usize = 1;


const HALVES: usize = 2;


const REPLY_BYTES: usize = 4_194_304;


const WRITTEN_BODY_LIMIT: usize = 278_528;


const LONG_PACKAGE_CHARS: usize = 300;


const SHOWN_PACKAGE_CHARS: usize = 256;


const STOP_AFTER: u32 = 7;


const OTHER_SOURCE: u8 = 2;


const LANGUAGES: [Language; 2] = [Language::English, Language::French];


fn plant(rig: &Harness, status: StatusCode, body: &str) -> TestResult {
    *rig.stub.state.deployment_reply.lock().map_err(|_| "poisoned")? = Some((status, body.to_owned()));
    Ok(())
}


fn seen(rig: &Harness) -> Result<Vec<String>, crate::types::TestError> {
    Ok(rig.stub.state.deployment_paths.lock().map_err(|_| "poisoned")?.clone())
}


async fn page_of(path: &str, reply: &Value) -> Result<Reply, crate::types::TestError> {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::OK, &reply.to_string())?;
    fire(&rig, get_with(path, &session)).await
}


fn with(base: &Value, key: &str, value: Value) -> Value {
    let mut changed = base.clone();
    changed.as_object_mut().into_iter().for_each(|fields| {
        fields.insert(key.to_owned(), value.clone());
    });
    changed
}


fn without(base: &Value, key: &str) -> Value {
    let mut changed = base.clone();
    changed.as_object_mut().into_iter().for_each(|fields| {
        fields.remove(key);
    });
    changed
}


fn line(name: &str) -> Value {
    json!({
        "name": name, "digest": SHOWN_DIGEST, "stopped": null,
        "counts": {"not_issued": NOT_ISSUED, "issuing": ISSUING, "issued": ISSUED, "succeeded": SUCCEEDED, "failed": FAILED}
    })
}


fn list(lines: &[Value]) -> Value {
    json!({ "deployments": lines })
}


fn device(id: &str, state: &str, reason: Option<&str>) -> Value {
    json!({ "device": id, "state": state, "reason": reason })
}


fn wave(devices: &[Value]) -> Value {
    json!({ "soak_seconds": SOAK, "devices": devices })
}


fn detail(waves: &[Value]) -> Value {
    json!({
        "name": NAME, "digest": DIGEST, "manager": "apt", "package": "nginx-core", "version": "1.26.3-1~deb", "service": "nginx.service",
        "settle_seconds": SETTLE, "stop_after_failures": 1, "waves": waves, "stopped": null,
        "presence": "ok", "held_by": []
    })
}


fn every_state() -> Value {
    detail(&[
        wave(&[device("pilot-1", "succeeded", None), device("pilot-2", "failed", Some("rolled_back"))]),
        wave(&[
            device("srv-1", "issued", None),
            device("srv-2", "issuing", None),
            device("srv-3", "not_issued", None),
        ]),
    ])
}


#[tokio::test]
async fn the_list_shows_each_deployment_and_ignores_every_query_key() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let stopped = with(&with(&line("other-tool"), "stopped", json!("rollback_failed")), "counts", json!({}));
    plant(&rig, StatusCode::OK, &list(&[line(NAME), stopped]).to_string())?;
    let home = fire(&rig, get_with("/alerts", &session)).await?;
    assert!(home.body.contains("action=\"/deployments\""));
    let page = fire(&rig, get_with("/deployments?limit=9999&tenant=other&cursor=old", &session)).await?;
    assert_eq!(page.status, StatusCode::OK);
    for expected in [
        "Software deployments",
        "action=\"/deployments/nginx-security\"",
        "action=\"/deployments/other-tool\"",
        "<td>0123456789ab</td><td>11</td><td>22</td><td>33</td><td>44</td><td>55</td><td>-</td>",
        "<td>0</td><td>0</td><td>0</td><td>0</td><td>0</td><td>a rollback failed</td>",
        "<th>Not ordered</th><th>Being ordered</th><th>Ordered</th><th>Succeeded</th><th>Failed</th><th>Stopped</th>",
    ] {
        assert!(page.body.contains(expected), "{expected}: {}", page.body);
    }
    assert!(!page.body.contains("<script") && !page.body.contains("Unreadable row."));
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with("/deployments", &session)
    };
    assert!(fire(&rig, french).await?.body.contains("un retour arrière a échoué"));
    assert_eq!(seen(&rig)?, ["/deployments", "/deployments"]);
    Ok(())
}


#[tokio::test]
async fn an_empty_list_says_so() -> TestResult {
    let page = page_of("/deployments", &list(&[])).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("No deployment in the file.") && !page.body.contains("<table>"));
    Ok(())
}


#[tokio::test]
async fn a_bad_line_is_an_unreadable_row_and_the_others_still_render() -> TestResult {
    let good = line(NAME);
    let long = "a".repeat(MAX_DEPLOYMENT_NAME_BYTES + 1);
    let bad = [
        with(&good, "name", json!("../evil")),
        with(&good, "name", json!("Evil")),
        with(&good, "name", json!(HOSTILE_TEXT)),
        with(&good, "name", json!(long)),
        with(&good, "digest", json!("evil")),
        with(&good, "digest", json!(DIGEST)),
        with(&good, "digest", json!("0123456789AB")),
        with(&good, "digest", json!("0123456789xy")),
        with(&good, "stopped", json!("evil_word")),
        with(&good, "counts", json!({"evil": 1})),
        with(&good, "counts", json!({"failed": -1})),
        without(&good, "counts"),
        without(&with(&good, "name", json!("evil")), "stopped"),
        json!("evil"),
    ];
    let lines: Vec<Value> = [good.clone()].into_iter().chain(bad).chain([line("last-one")]).collect();
    let page = page_of("/deployments", &list(&lines)).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body.matches("Unreadable row.").count(), HOSTILE_LINES);
    assert!(page.body.contains("/deployments/nginx-security") && page.body.contains("/deployments/last-one"));
    let shown = without_tokens(&page.body).to_ascii_lowercase();
    assert!(!shown.contains("evil") && !shown.contains("<script") && !shown.contains(DIGEST));
    Ok(())
}


#[tokio::test]
async fn the_detail_shows_every_wave_state_and_reason_and_a_short_digest() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::OK, &every_state().to_string())?;
    let page = fire(&rig, get_with(&format!("{PAGE}?limit=1&tenant=other"), &session)).await?;
    assert_eq!(page.status, StatusCode::OK);
    for expected in [
        "Software deployment nginx-security</h1>",
        "<td>0123456789ab</td>",
        "<td>apt</td>",
        "<td>nginx-core</td>",
        "<td>1.26.3-1~deb</td>",
        "<td>nginx.service</td>",
        "<td>30</td>",
        "Wave 1</h2>",
        "Wave 2</h2>",
        "Wait before the next wave (seconds): 3600",
        "<tr><td>pilot-1</td><td>Succeeded</td><td>-</td></tr>",
        "<tr><td>pilot-2</td><td>Failed</td><td>rolled_back</td></tr>",
        "<tr><td>srv-1</td><td>Ordered</td><td>-</td></tr>",
        "<tr><td>srv-2</td><td>Being ordered</td><td>-</td></tr>",
        "<tr><td>srv-3</td><td>Not ordered</td><td>-</td></tr>",
    ] {
        assert!(page.body.contains(expected), "{expected}: {}", page.body);
    }
    assert!(page.body.contains(&format!("name=\"digest\" value=\"{DIGEST}\"")), "{}", page.body);
    assert_eq!(page.body.matches("0123456789ab0").count(), 1);
    assert!(!page.body.contains("<script") && !page.body.contains("Unreadable") && !page.body.contains("Stopped"));
    assert_eq!(seen(&rig)?, ["/deployments/nginx-security"]);
    Ok(())
}


#[tokio::test]
async fn a_stopped_deployment_names_its_reason_and_never_an_unknown_word() -> TestResult {
    for (word, expected) in [
        ("rollback_failed", "Stopped: a rollback failed"),
        ("interrupted", "Stopped: an install was interrupted"),
        ("protected_package_lost", "Stopped: a protected package was lost"),
        ("too_many_failures", "Stopped: too many devices failed"),
        ("waiting_on_failure", "Stopped: a wave waits on a failed device"),
        ("evil_word", "Stopped: unknown reason"),
    ] {
        let page = page_of(PAGE, &with(&every_state(), "stopped", json!(word))).await?;
        assert!(page.body.contains(expected), "{word}: {}", page.body);
        assert!(!page.body.contains("evil_word"));
    }
    Ok(())
}


#[tokio::test]
async fn a_digest_that_is_not_64_lowercase_hex_is_unreadable_and_the_page_stays() -> TestResult {
    let upper = DIGEST.to_ascii_uppercase();
    let long = format!("{DIGEST}0");
    for digest in [json!(null), json!(SHOWN_DIGEST), json!(upper), json!(long), json!(1), json!(HOSTILE_TEXT)] {
        let page = page_of(PAGE, &with(&every_state(), "digest", digest.clone())).await?;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains("Digest unreadable.") && page.body.contains("pilot-1"), "{digest}");
        assert!(
            !page.body.to_ascii_lowercase().contains(SHOWN_DIGEST) && !page.body.contains("<script"),
            "{digest}"
        );
    }
    let absent = page_of(PAGE, &without(&every_state(), "digest")).await?;
    assert!(absent.body.contains("Digest unreadable.") && absent.body.contains("pilot-1"));
    Ok(())
}


#[tokio::test]
async fn a_bad_device_is_an_unreadable_row_and_the_others_still_render() -> TestResult {
    let long = "d".repeat(MAX_AGENT_ID_BYTES + 1);
    let rows = [
        device("pilot-1", "succeeded", None),
        device(HOSTILE_TEXT, "issued", None),
        device("evil.corp", "issued", None),
        device("-evil", "issued", None),
        device("", "issued", None),
        device(&long, "issued", None),
        device("evil", "Issued", None),
        device("evil", HOSTILE_TEXT, None),
        device("evil", "failed", None),
        device("pc-1", "failed", Some(HOSTILE_TEXT)),
        device("pc-2", "failed", Some("no_outcome\u{1b}[31m")),
        device("pc-3", "failed", Some("no_outcome\n")),
        device("pc-4", "failed", Some("evil")),
        device("evil", "succeeded", Some("no_outcome")),
        device("evil", "issued", Some("busy")),
        json!({"device": 1, "state": "issued", "reason": null}),
        json!({"device": "evil"}),
        json!(null),
        device("srv-9", "failed", Some("outcome_conflict")),
    ];
    let page = page_of(PAGE, &detail(&[wave(&rows), wave(&[device("srv-10", "not_issued", None)])])).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body.matches("Unreadable row.").count(), HOSTILE_ROWS);
    for expected in [
        "<td>pilot-1</td>",
        "<td>pc-1</td><td>Failed</td><td>unknown reason</td>",
        "<td>pc-2</td><td>Failed</td><td>unknown reason</td>",
        "<td>pc-3</td><td>Failed</td><td>unknown reason</td>",
        "<td>pc-4</td><td>Failed</td><td>unknown reason</td>",
        "<td>srv-9</td><td>Failed</td><td>outcome_conflict</td>",
        "<td>srv-10</td>",
    ] {
        assert!(page.body.contains(expected), "{expected}");
    }
    let shown = without_tokens(&page.body);
    assert!(!shown.contains("evil") && !shown.contains("alert(1)") && !shown.contains('\u{1b}') && !shown.contains('\u{202e}'));
    Ok(())
}


/// The page prints the word itself, and says more about a silent machine.
fn shown_word(word: &str) -> String {
    if word == "no_outcome" {
        "no_outcome: the machine may have been switched off".to_owned()
    } else {
        word.to_owned()
    }
}


#[tokio::test]
async fn every_failure_word_of_the_agents_and_the_platform_is_shown() -> TestResult {
    let words: Vec<&str> = DEPLOY_FAILURE_WORDS.iter().copied().chain(PLATFORM_FAILURE_WORDS).collect();
    let rows: Vec<Value> = words.iter().map(|word| device("pc-1", "failed", Some(word))).collect();
    let page = page_of(PAGE, &detail(&[wave(&rows)])).await?;
    assert!(!page.body.contains("Unreadable row."));
    for word in words {
        let shown = shown_word(word);
        assert!(page.body.contains(&format!("<td>Failed</td><td>{shown}</td>")), "{word}");
    }
    Ok(())
}


fn hostile_view() -> DeploymentDetail {
    DeploymentDetail {
        name: HOSTILE_TEXT.to_owned(),
        digest: Some(SHOWN_DIGEST.to_owned()),
        manager: HOSTILE_TEXT.to_owned(),
        package: HOSTILE_TEXT.to_owned(),
        version: HOSTILE_TEXT.to_owned(),
        service: Some(HOSTILE_TEXT.to_owned()),
        settle_seconds: SETTLE,
        stop_after_failures: 1,
        waves: vec![DeploymentWave {
            soak_seconds: SOAK,
            devices: vec![Some(DeploymentDevice {
                device: HOSTILE_TEXT.to_owned(),
                state_key: "deployment_state_failed",
                reason: Some(HOSTILE_TEXT.to_owned()),
                last_seen: LastSeen::At(HOSTILE_TEXT.to_owned()),
            })],
        }],
        stop_key: deployment_stop_key("interrupted"),
        held_by: Some(Vec::new()),
    }
}


#[test]
fn the_pages_escape_every_text_even_past_the_checks() -> TestResult {
    let summary = DeploymentSummary {
        name: HOSTILE_TEXT.to_owned(),
        digest: HOSTILE_TEXT.to_owned(),
        counts: DeploymentCounts::default(),
        stop_key: None,
    };
    for language in LANGUAGES {
        let page = deployment_page(language, menu("token"), &hostile_view()).0;
        let row = page.split_once("<h2>").ok_or("no wave")?.1;
        let cell = "<td>&lt;script&gt;alert(1)&lt;/script&gt;&quot;'&amp;\u{fffd}\u{fffd}</td>";
        assert_eq!(row.matches(cell).count(), HOSTILE_CELLS, "{row}");
        let lines = deployments_page(language, menu("token"), &[Some(summary.clone()), None]).0;
        for markup in [&page, &lines] {
            assert!(!markup.contains("<script") && !markup.contains(MISSING_TEXT), "{markup}");
        }
        assert!(!page.contains('\u{1b}') && !page.contains('\u{202e}'));
    }
    let plain = DeploymentDetail {
        service: None,
        ..hostile_view()
    };
    assert!(deployment_page(Language::English, menu("token"), &plain).0.contains("(none)"));
    Ok(())
}


#[tokio::test]
async fn a_name_outside_the_grammar_is_a_400_with_no_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::OK, &every_state().to_string())?;
    let before = rig.stub.state.requests.load(Ordering::SeqCst);
    let long = "a".repeat(MAX_DEPLOYMENT_NAME_BYTES + 1);
    for name in [
        "..%2Fx",
        "%2e%2e",
        "Nginx",
        "nginx-Security",
        "-nginx",
        "nginx_security",
        "nginx.security",
        "nginx%20security",
        "nginx%3Flimit",
        "nginx%00",
        "caf%C3%A9",
        long.as_str(),
    ] {
        let page = fire(&rig, get_with(&format!("/deployments/{name}"), &session)).await?;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{name}");
        assert!(page.body.contains("<!DOCTYPE html>"), "{name}");
    }
    for path in ["/deployments/../x", "/deployments/", "/deployments/a/b"] {
        assert_eq!(fire(&rig, get_with(path, &session)).await?.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(rig.stub.state.requests.load(Ordering::SeqCst), before);
    let longest = "a".repeat(MAX_DEPLOYMENT_NAME_BYTES);
    plant(&rig, StatusCode::OK, &with(&every_state(), "name", json!(longest)).to_string())?;
    let page = fire(&rig, get_with(&format!("/deployments/{longest}"), &session)).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(seen(&rig)?, [format!("/deployments/{longest}")]);
    Ok(())
}


fn error_body(code: &str) -> String {
    json!({"error": {"code": code, "message": LEAK}}).to_string()
}


#[tokio::test]
async fn an_api_refusal_is_our_own_page_on_both_routes() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let padded = format!("{}{}", error_body("rows_over_bound"), " ".repeat(DEPLOYMENTS_BODY_LIMIT));
    let named = "more stored rows than its file can name";
    let plain = "This part of Ostyr is not answering.";
    for (status, body, expected, text) in [
        (StatusCode::FORBIDDEN, error_body("forbidden"), StatusCode::FORBIDDEN, "has no access"),
        (
            StatusCode::FORBIDDEN,
            error_body("rows_over_bound"),
            StatusCode::FORBIDDEN,
            "has no access",
        ),
        (StatusCode::NOT_FOUND, error_body("deployment_not_found"), StatusCode::NOT_FOUND, ""),
        (StatusCode::TOO_MANY_REQUESTS, error_body("x"), StatusCode::TOO_MANY_REQUESTS, ""),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            error_body("rows_over_bound"),
            StatusCode::SERVICE_UNAVAILABLE,
            named,
        ),
        (StatusCode::SERVICE_UNAVAILABLE, padded, StatusCode::BAD_GATEWAY, plain),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            error_body("deployments_not_loaded"),
            StatusCode::BAD_GATEWAY,
            plain,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "rows_over_bound".to_owned(),
            StatusCode::BAD_GATEWAY,
            plain,
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            error_body("rows_over_bound"),
            StatusCode::BAD_GATEWAY,
            plain,
        ),
    ] {
        plant(&rig, status, &body)?;
        for path in ["/deployments", PAGE] {
            let page = fire(&rig, get_with(path, &session)).await?;
            assert_eq!(page.status, expected, "{status} {path}");
            assert!(page.body.contains(text) && !page.body.contains(LEAK), "{status} {path}: {}", page.body);
            assert_eq!(page.body.contains(named), text == named, "{status} {path}");
        }
    }
    plant(&rig, StatusCode::UNAUTHORIZED, &error_body("x"))?;
    let ended = fire(&rig, get_with(PAGE, &session)).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    assert_eq!(
        location_of(&fire(&rig, get_with("/deployments", &session)).await?).as_deref(),
        Some("/login")
    );
    Ok(())
}


#[tokio::test]
async fn a_503_of_any_other_path_is_a_plain_status_whatever_its_body() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let client = rig.state.api.load_full();
    let token = SecretString::from(TOKEN.to_owned());
    let source = IpAddr::V4(Ipv4Addr::LOCALHOST);
    plant(&rig, StatusCode::SERVICE_UNAVAILABLE, &error_body(ROWS_OVER_BOUND_CODE))?;
    for (path, class) in [
        ("deployments/nginx-security/advance", "status"),
        ("deployments/nginx-security", "rows_over_bound"),
    ] {
        let failure = call_limited(&client, source, path, &token, DEPLOYMENTS_BODY_LIMIT)
            .await
            .err()
            .ok_or("no failure")?;
        assert_eq!(failure_class(&failure), class, "{path}");
    }
    Ok(())
}


#[test]
fn only_the_two_read_paths_read_a_503_body() -> TestResult {
    for path in ["deployments", "deployments/nginx-security"] {
        assert!(is_read_path(path), "{path}");
    }
    for path in [
        "deployments/",
        "deployments/nginx-security/advance",
        "deployment",
        "alerts",
        "deployments?x",
    ] {
        assert!(!is_read_path(path), "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn a_reply_over_a_bound_is_a_502_and_one_at_the_bound_is_shown() -> TestResult {
    let lines = |count: usize| list(&vec![line(NAME); count]);
    let waves = |count: usize| detail(&vec![wave(&[device("pc-1", "issued", None)]); count]);
    let half = MAX_DEPLOYMENT_DEVICES / HALVES;
    let devices = |last: usize| detail(&[wave(&vec![Value::Null; half]), wave(&vec![Value::Null; last])]);
    for (path, reply, status) in [
        ("/deployments", lines(MAX_DEPLOYMENTS), StatusCode::OK),
        ("/deployments", lines(MAX_DEPLOYMENTS + 1), StatusCode::BAD_GATEWAY),
        (PAGE, waves(MAX_WAVES), StatusCode::OK),
        (PAGE, waves(MAX_WAVES + 1), StatusCode::BAD_GATEWAY),
        (PAGE, devices(half), StatusCode::OK),
        (PAGE, devices(half + 1), StatusCode::BAD_GATEWAY),
    ] {
        assert_eq!(page_of(path, &reply).await?.status, status, "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn the_largest_reply_of_a_valid_file_fits_and_one_byte_over_the_limit_is_a_502() -> TestResult {
    let reason = DEPLOY_FAILURE_WORDS
        .iter()
        .copied()
        .chain(PLATFORM_FAILURE_WORDS)
        .max_by_key(|word| word.len())
        .ok_or("no word")?;
    let id = "d".repeat(MAX_AGENT_ID_BYTES);
    let rows = vec![device(&id, "failed", Some(reason)); MAX_DEPLOYMENT_DEVICES / MAX_WAVES];
    let largest = detail(&vec![wave(&rows); MAX_WAVES]).to_string();
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let room = MAX_DEPLOYMENT_DEVICES * DEVICE_ROW_BYTES + REPLY_HEAD_BYTES;
    let exact = format!("{largest}{}", " ".repeat(room - largest.len()));
    plant(&rig, StatusCode::OK, &exact)?;
    let page = fire(&rig, get_with(PAGE, &session)).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body.matches(reason).count(), MAX_DEPLOYMENT_DEVICES);
    plant(&rig, StatusCode::OK, &format!("{exact} "))?;
    assert_eq!(fire(&rig, get_with(PAGE, &session)).await?.status, StatusCode::BAD_GATEWAY);
    let summaries = list(&[line(NAME)]).to_string();
    plant(
        &rig,
        StatusCode::OK,
        &format!("{summaries}{}", " ".repeat(DEPLOYMENTS_BODY_LIMIT - summaries.len() + 1)),
    )?;
    assert_eq!(fire(&rig, get_with("/deployments", &session)).await?.status, StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test]
async fn a_malformed_reply_or_another_deployment_is_a_502_without_its_text() -> TestResult {
    let broken_wave = with(&every_state(), "waves", json!([{"soak_seconds": LEAK, "devices": []}]));
    for (path, reply) in [
        ("/deployments", json!({"deployments": LEAK})),
        ("/deployments", json!([LEAK])),
        (PAGE, with(&every_state(), "name", json!("other-tool"))),
        (PAGE, with(&every_state(), "settle_seconds", json!(LEAK))),
        (PAGE, without(&every_state(), "waves")),
        (PAGE, without(&every_state(), "stopped")),
        (PAGE, broken_wave),
    ] {
        let page = page_of(path, &reply).await?;
        assert_eq!(page.status, StatusCode::BAD_GATEWAY, "{reply}");
        assert!(!page.body.contains(LEAK) && !page.body.contains("other-tool"));
    }
    Ok(())
}


#[tokio::test]
async fn head_answers_without_a_body_and_every_other_method_is_refused_without_a_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (path, reply) in [("/deployments", list(&[line(NAME)])), (PAGE, every_state())] {
        plant(&rig, StatusCode::OK, &reply.to_string())?;
        for (method, status) in [
            ("HEAD", StatusCode::OK),
            ("POST", StatusCode::METHOD_NOT_ALLOWED),
            ("PUT", StatusCode::METHOD_NOT_ALLOWED),
            ("DELETE", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("cookie", format!("__Host-ostyr_session={session}"))
                .body(Body::empty())?;
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), CLIENT_PORT)));
            let response = rig.router.clone().oneshot(request).await?;
            assert_eq!(response.status(), status, "{method} {path}");
            assert!(to_bytes(response.into_body(), REPLY_BYTES).await?.is_empty(), "{method} {path}");
        }
        let anonymous = fire(&rig, get(path)).await?;
        assert_eq!(anonymous.status, StatusCode::SEE_OTHER);
        assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    }
    assert_eq!(seen(&rig)?, ["/deployments", "/deployments/nginx-security"]);
    Ok(())
}


#[tokio::test]
async fn each_of_the_twelve_platform_words_is_shown_as_its_own_row() -> TestResult {
    let words = [
        "no_outcome",
        "outcome_conflict",
        "interrupted_issue",
        "publish_unconfirmed",
        "no_key",
        "invalid_agent",
        "signing_key_unusable",
        "agent_queue_full",
        "orders_unavailable",
        "sequence_gap",
        "agent_limit",
        "command_unavailable",
    ];
    let rows: Vec<Value> = words
        .iter()
        .map(|word| device(&format!("pc-{word}").replace('_', "-"), "failed", Some(word)))
        .collect();
    let page = page_of(PAGE, &detail(&[wave(&rows)])).await?;
    assert!(!page.body.contains("Unreadable row."), "{}", page.body);
    for word in words {
        let id = format!("pc-{word}").replace('_', "-");
        assert!(
            page.body
                .contains(&format!("<tr><td>{id}</td><td>Failed</td><td>{}</td></tr>", shown_word(word))),
            "{word}"
        );
    }
    Ok(())
}


#[test]
fn the_reply_limit_is_278528_bytes() -> TestResult {
    assert_eq!(DEPLOYMENTS_BODY_LIMIT, WRITTEN_BODY_LIMIT);
    Ok(())
}


#[tokio::test]
async fn the_french_detail_names_every_state_and_the_unreadable_row() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let bad = device("evil.corp", "issued", None);
    plant(
        &rig,
        StatusCode::OK,
        &detail(&[
            wave(&[
                device("pilot-1", "succeeded", None),
                device("pilot-2", "failed", Some("rolled_back")),
                bad,
            ]),
            wave(&[
                device("srv-1", "issued", None),
                device("srv-2", "issuing", None),
                device("srv-3", "not_issued", None),
            ]),
        ])
        .to_string(),
    )?;
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with(PAGE, &session)
    };
    let page = fire(&rig, french).await?;
    assert_eq!(page.status, StatusCode::OK);
    for expected in [
        "<tr><td>pilot-1</td><td>Réussi</td><td>-</td></tr>",
        "<tr><td>pilot-2</td><td>Échoué</td><td>rolled_back</td></tr>",
        "<tr><td>srv-1</td><td>Ordonné</td><td>-</td></tr>",
        "<tr><td>srv-2</td><td>Ordre en cours</td><td>-</td></tr>",
        "<tr><td>srv-3</td><td>Non ordonné</td><td>-</td></tr>",
        "Ligne illisible.",
    ] {
        assert!(page.body.contains(expected), "{expected}: {}", page.body);
    }
    Ok(())
}


#[tokio::test]
async fn the_detail_labels_its_values_orders_its_columns_clips_and_links_back() -> TestResult {
    let package = "p".repeat(LONG_PACKAGE_CHARS);
    let reply = with(&with(&every_state(), "stop_after_failures", json!(STOP_AFTER)), "package", json!(package));
    let page = page_of(PAGE, &reply).await?;
    for expected in [
        "<tr><th>Failures allowed before the stop</th><td>7</td></tr>",
        "<tr><th>Wait before the health check (seconds)</th><td>30</td></tr>",
        "<tr><th>Device</th><th>State</th><th>Reason</th></tr>",
        "action=\"/deployments\" class=\"go\"><button type=\"submit\">Back to the deployments</button>",
    ] {
        assert!(page.body.contains(expected), "{expected}: {}", page.body);
    }
    assert!(page.body.contains(&"p".repeat(SHOWN_PACKAGE_CHARS)), "{}", page.body);
    assert!(!page.body.contains(&"p".repeat(SHOWN_PACKAGE_CHARS + 1)), "{}", page.body);
    Ok(())
}


#[tokio::test]
async fn both_pages_carry_the_session_token_and_forward_the_browser_address() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let other = fire(&rig, get_with("/cases/missing", &session)).await?;
    let token = csrf_in(&other.body).ok_or("no token")?;
    assert!(!token.is_empty());
    for (path, reply) in [("/deployments", list(&[line(NAME)])), (PAGE, every_state())] {
        plant(&rig, StatusCode::OK, &reply.to_string())?;
        rig.stub.state.forwarded.lock().map_err(|_| "poisoned")?.clear();
        let request = Req {
            source: OTHER_SOURCE,
            ..get_with(path, &session)
        };
        let page = fire(&rig, request).await?;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        assert_eq!(csrf_in(&page.body).as_deref(), Some(token.as_str()), "{path}");
        let forwarded = rig.stub.state.forwarded.lock().map_err(|_| "poisoned")?.clone();
        assert_eq!(forwarded, [Some("for=127.0.0.2".to_owned())], "{path}");
    }
    Ok(())
}


const REPAIR: &str = "repair_after_restart";


const ABORTED: &str = "installer_aborted";


const DEADLINE: &str = "install_deadline";


const ADVICE_WORDS: [&str; 3] = [REPAIR, ABORTED, DEADLINE];


const ALL_WAVES_NOTICES: usize = 24;


/// The digit of the wave and its dash, ahead of each long device id.
const WAVE_PREFIX_BYTES: usize = 2;


const ENGLISH_AGAIN: &str = " To order again, add 1 to soak_seconds of a wave in the deployments file, then start from the first wave. \
                             The guide deploy/agent-windows/README.md, section 6, gives each step.";


const FRENCH_AGAIN: &str = " Pour redonner l'ordre, ajoutez 1 à soak_seconds d'une vague dans le fichier des déploiements, puis repartez \
                            de la première vague. Le guide deploy/agent-windows/README.md, section 6, donne chaque étape.";


fn notice_of(language: Language, word: &str) -> String {
    let body = match (language, word) {
        (Language::English, REPAIR) => {
            "Some files of the program wait for a restart. The program may stop working after the next restart. Restart this PC (Restart, \
             not Shut down), wait 15 minutes, close the program, then order the same version again: Ostyr repairs it. Before the \
             restart, ordering again repairs nothing."
        }
        (Language::English, ABORTED) => {
            "The installer stopped by itself, most often because the program was open. Some files can be missing. Close the program \
             on this PC, then order the same version again: the installation repairs it. If that order says that all is well and \
             the program still does not work, remove it in the settings of Windows, then order it again."
        }
        (Language::English, _) => {
            "The installer did not end within 15 minutes and may have left the program incomplete. Restart this PC (Restart, not \
             Shut down), wait 15 minutes, close the program, then order the same version again."
        }
        (Language::French, REPAIR) => {
            "Des fichiers du programme attendent un redémarrage. Le programme peut ne plus marcher après le prochain \
             redémarrage. Redémarrez ce PC (Redémarrer, pas Arrêter), attendez 15 minutes, fermez le programme, puis redonnez \
             l'ordre avec la même version : Ostyr le répare. Avant le redémarrage, redonner l'ordre ne répare rien."
        }
        (Language::French, ABORTED) => {
            "L'installateur s'est arrêté tout seul, le plus souvent parce que le programme était ouvert. Des fichiers peuvent \
             manquer. Fermez le programme sur ce PC, puis redonnez l'ordre avec la même version : l'installation le répare. Si cet \
             ordre répond que tout va bien et que le programme ne marche toujours pas, désinstallez-le dans les paramètres de \
             Windows, puis redonnez l'ordre."
        }
        (Language::French, _) => {
            "L'installateur n'a pas fini en 15 minutes et a pu laisser le programme incomplet. Redémarrez ce PC (Redémarrer, pas \
             Arrêter), attendez 15 minutes, fermez le programme, puis redonnez l'ordre avec la même version."
        }
    };
    let again = match language {
        Language::English => ENGLISH_AGAIN,
        Language::French => FRENCH_AGAIN,
    };
    format!("{body}{again}")
}


fn winget(waves: &[Value]) -> Value {
    with(&detail(waves), "manager", json!("winget"))
}


fn failed_wave(words: &[&str]) -> Value {
    let devices: Vec<Value> = words
        .iter()
        .enumerate()
        .map(|(index, word)| device(&format!("pc-{index}"), "failed", Some(word)))
        .collect();
    wave(&devices)
}


/// The notices under the table of each wave, never the rest of the page.
fn notices_by_wave(body: &str) -> Vec<Vec<String>> {
    body.split("<h2>")
        .skip(1)
        .map(|section| {
            let under = section.split_once("</table>").map_or("", |(_, rest)| rest);
            under
                .split("<div class=\"notice\">")
                .skip(1)
                .filter_map(|found| found.split_once("</div>").map(|(notice, _)| notice.to_owned()))
                .collect()
        })
        .collect()
}


async fn shown(language: Language, reply: &Value) -> Result<Reply, crate::types::TestError> {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::OK, &reply.to_string())?;
    let tag = match language {
        Language::English => "en",
        Language::French => "fr",
    };
    let request = Req {
        language: Some(tag.to_owned()),
        ..get_with(PAGE, &session)
    };
    let page = fire(&rig, request).await?;
    assert_eq!(page.status, StatusCode::OK);
    Ok(page)
}


#[tokio::test]
async fn each_word_gives_its_notice_once_for_a_wave_of_three_failed_machines() -> TestResult {
    for language in LANGUAGES {
        for word in ADVICE_WORDS {
            let page = shown(language, &winget(&[failed_wave(&[word, word, word])])).await?;
            assert_eq!(notices_by_wave(&page.body), [vec![notice_of(language, word)]], "{word}");
            let cell = format!("<td>{}</td>", web_ui::deployments::reason_text(language, word));
            assert_eq!(page.body.matches(&cell).count(), ADVICE_WORDS.len(), "{word}: {}", page.body);
        }
    }
    let raw = shown(Language::English, &winget(&[failed_wave(&[DEADLINE])])).await?;
    assert!(raw.body.contains("<td>install_deadline</td>"));
    Ok(())
}


#[tokio::test]
async fn any_other_word_gives_no_notice() -> TestResult {
    let words = [
        "rolled_back",
        "no_outcome",
        "install_failed",
        "interrupted",
        "Installer_Aborted",
        "install_deadline ",
        "",
    ];
    let page = shown(Language::English, &winget(&[failed_wave(&words)])).await?;
    assert_eq!(notices_by_wave(&page.body), [Vec::<String>::new()]);
    Ok(())
}


#[tokio::test]
async fn a_notice_stands_under_the_wave_of_its_failure() -> TestResult {
    let healthy = wave(&[device("pilot-1", "succeeded", None)]);
    let page = shown(Language::English, &winget(&[healthy.clone(), failed_wave(&[ABORTED]), healthy])).await?;
    let expected = [Vec::new(), vec![notice_of(Language::English, ABORTED)], Vec::new()];
    assert_eq!(notices_by_wave(&page.body), expected);
    Ok(())
}


#[tokio::test]
async fn only_a_winget_deployment_gets_a_notice() -> TestResult {
    for manager in ["apt", "Winget", "", "winget "] {
        let reply = with(&detail(&[failed_wave(&ADVICE_WORDS)]), "manager", json!(manager));
        let page = shown(Language::English, &reply).await?;
        assert_eq!(notices_by_wave(&page.body), [Vec::<String>::new()], "{manager}");
    }
    Ok(())
}


#[tokio::test]
async fn the_largest_reply_gives_three_notices_under_each_wave() -> TestResult {
    let waves: Vec<Value> = (0..MAX_WAVES)
        .map(|number| {
            let devices: Vec<Value> = (0..MAX_DEPLOYMENT_DEVICES / MAX_WAVES)
                .zip(ADVICE_WORDS.iter().rev().cycle())
                .map(|(index, word)| {
                    let id = format!("{number}-{index:0>width$}", width = MAX_AGENT_ID_BYTES - WAVE_PREFIX_BYTES);
                    device(&id, "failed", Some(word))
                })
                .collect();
            wave(&devices)
        })
        .collect();
    let page = shown(Language::English, &winget(&waves)).await?;
    let found = notices_by_wave(&page.body);
    let expected: Vec<String> = ADVICE_WORDS.iter().map(|word| notice_of(Language::English, word)).collect();
    assert_eq!(found, vec![expected; MAX_WAVES]);
    assert_eq!(found.iter().map(Vec::len).sum::<usize>(), ALL_WAVES_NOTICES);
    Ok(())
}


#[tokio::test]
async fn a_hostile_package_and_version_stay_out_of_the_notice() -> TestResult {
    let reply = with(
        &with(&winget(&[failed_wave(&[REPAIR])]), "package", json!(HOSTILE_TEXT)),
        "version",
        json!(HOSTILE_TEXT),
    );
    let page = shown(Language::English, &reply).await?;
    assert_eq!(notices_by_wave(&page.body), [vec![notice_of(Language::English, REPAIR)]]);
    assert!(page.body.contains("&lt;script&gt;"), "{}", page.body);
    Ok(())
}
