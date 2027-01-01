use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::orders::{body_of, created, one_shot_api, refusal_of, API_TIMEOUT, COMMAND_ID, HANG_GUARD, REPLY_MAX, STATUSES, UNKNOWN};
use crate::step_up::{answer_with, calls, open, rig, rig_at, send, shared_with, shot, Answer, Call, Reply, Rig, Shot, MARKER, TOKEN};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use web_ui::routes::CSP;
use web_ui::scan::{decimal, plain_path, scan_answer, ScanOutcome, SCAN_BODY_BYTES};


const OUTCOME_SOURCE: &str = include_str!("../../../platform/src/command_outcomes.rs");


const COMMANDS_SOURCE: &str = include_str!("../../../platform/src/commands.rs");


const ORDER: &str = "/orders/av_scan";


const PAGE: &str = "/orders/av_scan/pc01/42/1700000001";


const READ: &str = "/commands/av_scan/pc01/42/1700000001";


const FILE: &str = "/srv/File One.bin";


const NOTHING: &str = "This request ordered nothing. If you had already sent this form, that earlier one may have.";


const TOO_LONG: &str = "This path is too long: the platform takes 1024 bytes for the whole order, where each \\ and each \" counts twice.";


const KEEP: &str = "If you come from the form, the order was sent; keep this address: nothing lists past orders.";


const UNREAD: &str = "You cannot read the answer; if you come from the form, the order was sent. Keep this address: nothing lists past orders.";


const SHELL_BYTES: usize = 22;


const LONGEST_ID: usize = 64;


/// The bytes of a quote or a backslash in JSON, and of an accented letter in UTF-8.
const ESCAPED: usize = 2;


const SEPARATORS: usize = 300;


const LETTERS: usize = 400;


const WORD_MAX: usize = 64;


const FORM_MAX: usize = 8_192;


const LONGEST_SHOWN: &str = "maxlength=\"1002\"";


fn issued() -> String {
    format!("{{\"command_id\":\"{COMMAND_ID}\",\"sequence\":42,\"issued_at\":1700000001,\"expires_at\":1700000061}}")
}


fn told(state: &str, reason: Option<&str>) -> Answer {
    let word = reason.map_or(String::new(), |text| format!(",\"reason\":\"{text}\""));
    Answer::Text(StatusCode::OK, format!("{{\"state\":\"{state}\",\"source\":\"agent_reported\"{word}}}"))
}


async fn scan(rig: &Rig, agent: &str, path: &str) -> Result<Reply, TestError> {
    send(
        rig,
        "POST",
        &shot(rig, ORDER),
        Body::from(body_of(&rig.csrf, &[("agent", agent), ("path", path)])),
    )
    .await
}


async fn read(rig: &Rig, path: &str) -> Result<Reply, TestError> {
    send(rig, "GET", &shot(rig, path), Body::empty()).await
}


async fn read_in_french(rig: &Rig, path: &str) -> Result<Reply, TestError> {
    let mut asked = shot(rig, path);
    asked.cookies.push("__Host-ostyr_lang=fr".to_owned());
    send(rig, "GET", &asked, Body::empty()).await
}


fn location(reply: &Reply) -> Option<&str> {
    reply.headers.get("location").and_then(|value| value.to_str().ok())
}


/// The rendered answer alone, between its own marks.
fn outcome_of(body: &str) -> Result<&str, TestError> {
    let (_, rest) = body.split_once("<div id=\"scan-outcome\">").ok_or("no outcome")?;
    let (shown, _) = rest.split_once("</div><form ").ok_or("no end")?;
    Ok(shown)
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


fn unknown(reply: &Reply, what: &str) {
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{what}");
    assert_eq!(location(reply), None, "{what}");
    assert!(reply.body.contains(UNKNOWN) && !reply.body.contains(NOTHING), "{what}: {}", reply.body);
    assert!(!reply.body.contains(MARKER) && !reply.body.contains("name=\"path\""), "{what}");
}


fn nothing(reply: &Reply, status: StatusCode, reason: &str) {
    assert_eq!(reply.status, status, "{reason}: {}", reply.body);
    for part in [reason, NOTHING] {
        assert!(
            reply.body.contains(&format!("<div class=\"notice\">{part}</div>")),
            "{part}: {}",
            reply.body
        );
    }
    assert!(!reply.body.contains(UNKNOWN) && !reply.body.contains(MARKER), "{reason}");
}


#[tokio::test]
async fn a_scan_without_the_session_or_its_token_calls_nothing() -> TestResult {
    let rig = rig(created(issued())).await?;
    let (_, other_csrf) = open(&rig.state, "bob")?;
    let fields = [("agent", "pc01"), ("path", FILE)];
    let good = shot(&rig, ORDER);
    for cookies in [Vec::new(), vec!["__Host-ostyr_session=unknown".to_owned()]] {
        for path in [ORDER, PAGE] {
            let anonymous = Shot {
                cookies: cookies.clone(),
                ..shot(&rig, path)
            };
            let method = if path == ORDER { "POST" } else { "GET" };
            let reply = send(&rig, method, &anonymous, Body::from(body_of(&rig.csrf, &fields))).await?;
            assert_eq!((reply.status, location(&reply)), (StatusCode::SEE_OTHER, Some("/login")), "{path}");
        }
    }
    for token in ["", "x", other_csrf.as_str()] {
        let reply = send(&rig, "POST", &good, Body::from(body_of(token, &fields))).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
    }
    let bare = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
    assert_eq!(send(&rig, "POST", &good, Body::from(bare)).await?.status, StatusCode::FORBIDDEN);
    let wide = body_of(&rig.csrf, &[("agent", "pc01"), ("path", &"a".repeat(FORM_MAX))]);
    assert_eq!(send(&rig, "POST", &good, Body::from(wide)).await?.status, StatusCode::PAYLOAD_TOO_LARGE);
    for method in ["GET", "PUT"] {
        assert_eq!(
            send(&rig, method, &good, Body::empty()).await?.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{method}"
        );
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn one_bad_field_is_a_400_that_names_it_before_any_call() -> TestResult {
    let rig = rig(created(issued())).await?;
    let long = "a".repeat(LONGEST_ID + 1);
    for agent in ["", "pc01.lan", "pc 01", "../x", long.as_str()] {
        let reply = scan(&rig, agent, FILE).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{agent}");
        assert!(reply.body.contains("<div class=\"notice\">Machine: 1 to 64 characters"), "{agent}");
        assert!(
            !reply.body.contains("Path: ") && reply.body.contains(&format!("value=\"{FILE}\"")),
            "{agent}"
        );
    }
    for path in ["", "/srv/a\nb", "/srv/a\u{0}", "/srv/a\u{7f}", "/srv/\u{85}"] {
        let reply = scan(&rig, "pc01", path).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path:?}");
        assert!(
            reply
                .body
                .contains("<div class=\"notice\">Path: a full path, without a line break or another control character.</div>"),
            "{path:?}"
        );
        assert!(!reply.body.contains("Machine: "), "{path:?}");
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


/// The JSON is what the platform counts: each separator of a Windows path takes two bytes of it.
#[tokio::test]
async fn the_length_is_the_one_of_the_order_and_not_of_the_path() -> TestResult {
    let rig = rig(created(issued())).await?;
    let windows = format!("C:{}{}", "\\a".repeat(SEPARATORS), "b".repeat(LETTERS));
    let quotes = "\"".repeat(SCAN_BODY_BYTES / ESCAPED);
    let room = SCAN_BODY_BYTES - SHELL_BYTES - "pc01".len();
    for path in [windows, quotes, "a".repeat(room + 1), "\u{e9}".repeat(room / ESCAPED + 1)] {
        let reply = scan(&rig, "pc01", &path).await?;
        nothing(&reply, StatusCode::BAD_REQUEST, &TOO_LONG.replace('"', "&quot;"));
        assert!(reply.body.contains("<h1>Scan for malware</h1>") && reply.body.contains("name=\"path\""));
    }
    assert_eq!(calls(&rig), []);
    assert_eq!(scan(&rig, "pc01", &"a".repeat(room)).await?.status, StatusCode::SEE_OTHER);
    let widest = SCAN_BODY_BYTES - SHELL_BYTES - 1;
    assert_eq!(scan(&rig, "a", &"a".repeat(widest)).await?.status, StatusCode::SEE_OTHER);
    assert_eq!(scan(&rig, "a", &"a".repeat(widest + 1)).await?.status, StatusCode::BAD_REQUEST);
    let lengths: Vec<usize> = calls(&rig).iter().map(|made| made.body.len()).collect();
    assert_eq!(lengths, [SCAN_BODY_BYTES, SCAN_BODY_BYTES]);
    let form = read(&rig, "/orders").await?;
    assert!(form.body.contains(&format!("name=\"path\" required {LONGEST_SHOWN}")));
    assert!(COMMANDS_SOURCE.contains("pub const BODY_LIMIT: usize = 1_024;"));
    Ok(())
}


#[tokio::test]
async fn the_order_is_one_call_with_the_two_values_and_leads_to_its_own_page() -> TestResult {
    let rig = rig(created(issued())).await?;
    for (path, json) in [
        (FILE, "/srv/File One.bin"),
        (" C:\\Users\\Public ", " C:\\\\Users\\\\Public "),
        ("/srv/a\u{202e}b<script>", "/srv/a\u{202e}b<script>"),
    ] {
        let before = calls(&rig).len();
        let reply = scan(&rig, "pc01", path).await?;
        let body = format!("{{\"agent\":\"pc01\",\"path\":\"{json}\"}}");
        assert_eq!(calls(&rig).get(before..), Some(&[call("POST", "/commands/av_scan", &body)][..]));
        assert_eq!((reply.status, location(&reply)), (StatusCode::SEE_OTHER, Some(PAGE)), "{path}");
        assert!(reply.body.is_empty());
    }
    let named = issued().replacen('{', "{\"agent\":\"pc99\",", 1);
    answer_with(&rig, created(named));
    assert_eq!(location(&scan(&rig, "pc01", FILE).await?), Some(PAGE));
    Ok(())
}


#[tokio::test]
async fn a_reload_of_the_answer_reads_again_and_only_the_form_orders_again() -> TestResult {
    let rig = rig(created(issued())).await?;
    let target = location(&scan(&rig, "pc01", FILE).await?).ok_or("no target")?.to_owned();
    answer_with(&rig, told("outcome_unknown", None));
    for _ in [1, 1] {
        assert_eq!(read(&rig, &target).await?.status, StatusCode::OK);
    }
    answer_with(&rig, created(issued()));
    scan(&rig, "pc01", FILE).await?;
    let made: Vec<(String, String)> = calls(&rig).into_iter().map(|one| (one.method, one.path)).collect();
    let order = ("POST".to_owned(), "/commands/av_scan".to_owned());
    let again = ("GET".to_owned(), READ.to_owned());
    assert_eq!(made, [order.clone(), again.clone(), again, order]);
    Ok(())
}


#[tokio::test]
async fn a_201_of_another_shape_is_unknown_and_never_a_redirect() -> TestResult {
    let rig = rig(created(String::new())).await?;
    let good = issued();
    let short = COMMAND_ID.get(1..).ok_or("short")?;
    for text in [
        String::new(),
        "<html>".to_owned(),
        "{}".to_owned(),
        good.replace(COMMAND_ID, "<b>x</b>"),
        good.replace(COMMAND_ID, short),
        good.replace(COMMAND_ID, &COMMAND_ID.replacen('1', "A", 1)),
        good.replace(":42", ":0"),
        good.replace(":42", ":-1"),
        good.replace(":42", ":\"42\""),
        good.replace(":42", ":\"../../login\""),
        good.replace(":1700000001", ":0"),
        good.replace(":1700000001", ":-5"),
        good.replace(":1700000001", ":\"soon\""),
        good.replace("\"issued_at\"", "\"other\""),
        format!("{good}{}", " ".repeat(REPLY_MAX + 1 - good.len())),
    ] {
        assert_ne!(text, good);
        answer_with(&rig, created(text.clone()));
        unknown(&scan(&rig, "pc01", FILE).await?, &text);
    }
    Ok(())
}


/// Each code that proves that the order never left, and its sentence.
const NAMED: [(&str, &str); 17] = [
    ("bad_request", "The platform refused one of the values."),
    (
        "payload_too_large",
        "This path is too long: the platform takes 1024 bytes for the whole order, where each \\ and each &quot; counts twice.",
    ),
    ("invalid_agent", "The platform refused the name of the machine."),
    (
        "invalid_payload",
        "This path is not accepted: a full path, without `..`, for example `C:\\Users\\Public` or `/srv/file.bin`.",
    ),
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
    ("too_many_requests", "The platform is busy. Wait, then try again."),
    ("busy", "The platform is busy. Wait, then try again."),
    (
        "signing_key_unusable",
        "The key that signs this order cannot be used. Start again from the form.",
    ),
    ("no_key", "The key that signs this order cannot be used. Start again from the form."),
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
        "forbidden",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "mfa_enrolment_required",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
];


#[tokio::test]
async fn a_refused_scan_is_read_by_its_code_and_never_by_its_status() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for upstream in STATUSES {
        for (code, reason) in NAMED {
            answer_with(&rig, refusal_of(upstream, code));
            let forbidden = ["forbidden", "mfa_enrolment_required"].contains(&code);
            let status = if forbidden { StatusCode::FORBIDDEN } else { StatusCode::CONFLICT };
            let reply = scan(&rig, "pc01", FILE).await?;
            nothing(&reply, status, reason);
            for kept in ["value=\"pc01\"".to_owned(), format!("value=\"{FILE}\""), format!("action=\"{ORDER}\"")] {
                assert!(reply.body.contains(&kept), "{code}: {kept}");
            }
        }
        for code in [
            "orders_timeout",
            "command_unavailable",
            "internal",
            "internal_error",
            "Invalid_payload",
            "",
        ] {
            answer_with(&rig, refusal_of(upstream, code));
            unknown(&scan(&rig, "pc01", FILE).await?, code);
        }
        for text in ["<html>invalid_payload</html>", "", "{\"code\":\"invalid_payload\"}"] {
            answer_with(&rig, Answer::Text(upstream, text.to_owned()));
            unknown(&scan(&rig, "pc01", FILE).await?, text);
        }
    }
    answer_with(&rig, Answer::Endless);
    unknown(&scan(&rig, "pc01", FILE).await?, "endless");
    Ok(())
}


#[tokio::test]
async fn a_scan_whose_connection_is_lost_is_unknown_and_one_that_never_left_ordered_nothing() -> TestResult {
    for answer in ["", "HTTP/1.1 201 Created\r\ncontent-length: 900\r\n\r\n{"] {
        let (lost, was_read) = one_shot_api(answer, false).await?;
        unknown(&timeout(HANG_GUARD, scan(&lost, "pc01", FILE)).await??, answer);
        timeout(HANG_GUARD, was_read).await??;
    }
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let idle = tokio::spawn(std::future::ready(()));
    let dead = rig_at(format!("http://{}/", held.local_addr()?), API_TIMEOUT, shared_with(Answer::Silent), idle).await?;
    nothing(&scan(&dead, "pc01", FILE).await?, StatusCode::CONFLICT, "The platform cannot be reached.");
    let gone = read(&dead, PAGE).await?;
    assert_eq!(gone.status, StatusCode::BAD_GATEWAY);
    assert!(gone.body.contains(UNREAD), "{}", gone.body);
    Ok(())
}


#[tokio::test]
async fn an_api_401_ends_the_session_on_both_pages() -> TestResult {
    let first = rig(refusal_of(StatusCode::UNAUTHORIZED, "unauthorized")).await?;
    let refused = scan(&first, "pc01", FILE).await?;
    nothing(&refused, StatusCode::UNAUTHORIZED, "Your session has ended. Sign in again.");
    assert!(!refused.body.contains("name=\"path\""));
    assert_eq!(location(&read(&first, "/orders").await?), Some("/login"));
    let second = rig(refusal_of(StatusCode::UNAUTHORIZED, "unauthorized")).await?;
    assert_eq!(location(&read(&second, PAGE).await?), Some("/login"));
    assert_eq!(location(&read(&second, "/orders").await?), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn the_log_of_a_failed_scan_holds_neither_the_path_nor_the_platforms_text() -> TestResult {
    let rig = rig(refusal_of(StatusCode::CONFLICT, MARKER)).await?;
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    scan(&rig, "pc01", "/srv/private-name").await?;
    scan(&rig, "pc01", "/srv/private-name\n").await?;
    drop(guard);
    let logged = logged_text(&buffer);
    assert_eq!(logged.matches("call=\"av_scan\" outcome=\"Unknown\"").count(), 1, "{logged}");
    assert!(!logged.contains(MARKER) && !logged.contains("private-name"), "{logged}");
    Ok(())
}


#[tokio::test]
async fn the_form_says_what_a_scan_does_before_its_button() -> TestResult {
    let rig = rig(created(issued())).await?;
    let page = read(&rig, "/orders?agent=pc-7").await?;
    let (_, section) = page.body.split_once("<h2>Scan for malware</h2>").ok_or("no section")?;
    let (said, button) = section.split_once("<button type=\"submit\">Send the scan</button>").ok_or("no button")?;
    for part in [
        "Windows: a file, a folder or a drive. Defender may quarantine or remove what it finds. Linux: one file only; nothing is removed. \
         One scan at a time per machine; up to one hour.",
        "The order leaves at once, without a confirmation. The path is written in the audit log: put no secret in it.",
        "<form method=\"post\" action=\"/orders/av_scan\">",
        "name=\"agent\" required maxlength=\"64\" value=\"pc-7\"",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!button.contains("name=\"path\""));
    let french = read_in_french(&rig, "/orders").await?;
    assert!(french.body.contains(
        "Windows : un fichier, un dossier ou un disque. Defender peut mettre en quarantaine ou supprimer ce qu'il trouve. Linux : un seul \
         fichier ; rien n'est supprimé. Une analyse à la fois par machine ; jusqu'à une heure."
    ));
    assert_eq!(calls(&rig), []);
    Ok(())
}


/// One answer of the platform and the exact element of the page, in English and in French.
struct Row {
    state: &'static str,
    reason: Option<&'static str>,
    english: &'static str,
    french: &'static str,
}


const NO_RESULT: (&str, &str) = (
    "<div>No result.</div><div>A threat may have been found: look at the malware events of the machine.</div>",
    "<div>Pas de résultat.</div><div>Une menace a pu être trouvée : regardez les événements de programme malveillant de la machine.</div>",
);


const UNREADABLE: (&str, &str) = (
    "<div>Unreadable answer: look at the malware events of the machine.</div>",
    "<div>Réponse illisible : regardez les événements de programme malveillant de la machine.</div>",
);


const NOT_STORED: (&str, &str) = (
    "<div>Threat found, its event was not stored: read the audit log of the machine.</div>",
    "<div>Menace trouvée, son événement n'a pas été enregistré : lisez le journal d'audit de la machine.</div>",
);


fn row(state: &'static str, reason: Option<&'static str>, (english, french): (&'static str, &'static str)) -> Row {
    Row {
        state,
        reason,
        english,
        french,
    }
}


fn rows() -> Vec<Row> {
    vec![
        row(
            "success",
            Some("ok"),
            (
                "<div>No threat found in what was scanned.</div>",
                "<div>Aucune menace trouvée dans ce qui a été analysé.</div>",
            ),
        ),
        row(
            "failure",
            Some("threat_found"),
            ("<div>Threat found.</div>", "<div>Menace trouvée.</div>"),
        ),
        row("failure", Some("spool_full"), NOT_STORED),
        row("failure", Some("append_failed"), NOT_STORED),
        row(
            "failure",
            Some("scan_ended"),
            (
                "<div>Ended, nothing proved: look at the malware events of the machine.</div>",
                "<div>Terminé, rien n'est prouvé : regardez les événements de programme malveillant de la machine.</div>",
            ),
        ),
        row(
            "outcome_unknown",
            None,
            (
                "<div>No answer: running, refused, lost, or the machine is offline. A scan takes up to one hour. A machine that was already \
                 scanning may also stay without answer.</div>",
                "<div>Pas de réponse : en cours, refusée, perdue, ou la machine est hors ligne. Une analyse prend jusqu'à une heure. Une machine \
                 qui faisait déjà une analyse peut aussi rester sans réponse.</div>",
            ),
        ),
        row("outcome_conflict", None, UNREADABLE),
        row("reason_invalid", None, UNREADABLE),
        row("outcome_invalid", None, UNREADABLE),
        row("success", Some("scan_ended"), UNREADABLE),
        row("success", None, UNREADABLE),
        row("failure", None, UNREADABLE),
        row("all_good", Some("ok"), UNREADABLE),
        row("Success", Some("ok"), UNREADABLE),
        row("", None, UNREADABLE),
    ]
}


#[tokio::test]
async fn each_answer_has_its_exact_text_in_both_languages() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for known in rows() {
        answer_with(&rig, told(known.state, known.reason));
        assert_eq!(
            outcome_of(&read(&rig, PAGE).await?.body)?,
            known.english,
            "{} {:?}",
            known.state,
            known.reason
        );
        assert_eq!(outcome_of(&read_in_french(&rig, PAGE).await?.body)?, known.french, "{}", known.state);
    }
    let longest = "w".repeat(WORD_MAX);
    for word in ["timeout", "failed", "av_disabled", "x9_", longest.as_str()] {
        answer_with(&rig, told("failure", Some(word)));
        let (english, french) = NO_RESULT;
        assert_eq!(
            outcome_of(&read(&rig, PAGE).await?.body)?,
            format!("{english}<div>Word given by the machine: {word}</div>")
        );
        assert_eq!(
            outcome_of(&read_in_french(&rig, PAGE).await?.body)?,
            format!("{french}<div>Mot donné par la machine : {word}</div>")
        );
    }
    answer_with(&rig, told("failure", Some("scan_busy")));
    let (english, french) = NO_RESULT;
    assert_eq!(
        outcome_of(&read(&rig, PAGE).await?.body)?,
        format!("{english}<div>This machine was already scanning.</div><div>Word given by the machine: scan_busy</div>")
    );
    assert_eq!(
        outcome_of(&read_in_french(&rig, PAGE).await?.body)?,
        format!("{french}<div>Cette machine faisait déjà une analyse.</div><div>Mot donné par la machine : scan_busy</div>")
    );
    Ok(())
}


#[tokio::test]
async fn no_page_of_a_scan_says_the_machine_is_healthy() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for known in rows() {
        answer_with(&rig, told(known.state, known.reason));
        for reply in [read(&rig, PAGE).await?, read_in_french(&rig, PAGE).await?] {
            let shown = outcome_of(&reply.body)?.to_lowercase();
            let words: Vec<&str> = shown.split(|letter: char| !letter.is_alphanumeric()).collect();
            for health in ["clean", "safe", "healthy", "sain", "saine", "propre", "sûr"] {
                assert!(!words.contains(&health), "{health}: {shown}");
            }
            assert!(!shown.contains("class="), "{shown}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_word_outside_its_grammar_is_unreadable_and_never_shown() -> TestResult {
    let rig = rig(created(String::new())).await?;
    let long = "w".repeat(WORD_MAX + 1);
    for word in ["<b>x</b>", "Timeout", "", "a-b", "a b", "\u{e9}", long.as_str()] {
        answer_with(&rig, told("failure", Some(word)));
        assert_eq!(outcome_of(&read(&rig, PAGE).await?.body)?, UNREADABLE.0, "{word}");
    }
    let odd = ScanOutcome {
        state: "outcome_unknown".to_owned(),
        reason: Some("ok".to_owned()),
    };
    let shown = scan_answer(&odd);
    assert_eq!((shown.lines, shown.word), (&["scan_no_answer"][..], None));
    Ok(())
}


#[tokio::test]
async fn the_page_of_an_answer_names_its_order_and_its_next_steps() -> TestResult {
    let rig = rig(told("outcome_unknown", None)).await?;
    let reply = read(&rig, PAGE).await?;
    assert_eq!(calls(&rig), [call("GET", READ, "")]);
    for part in [
        "<h1>Malware scan</h1>",
        "<tr><th>Machine</th><td>pc01</td></tr>",
        "<tr><th>Sequence</th><td>42</td></tr>",
        KEEP,
        "<form method=\"get\" action=\"/orders/av_scan/pc01/42/1700000001\" class=\"go\"><button type=\"submit\">Read the answer again</button>",
        "Malware events are matched by path, never by time.",
        "An empty list proves nothing.",
        "<form method=\"get\" action=\"/events\" class=\"go\"><input type=\"hidden\" name=\"window\" value=\"24h\"><input type=\"hidden\" \
         name=\"host\" value=\"pc01\"><button type=\"submit\">Events of this machine</button></form>",
    ] {
        assert!(reply.body.contains(part), "{part}: {}", reply.body);
    }
    let header = |name: &str| reply.headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("none");
    assert_eq!((header("cache-control"), header("content-security-policy")), ("no-store", CSP));
    assert_eq!(header("refresh"), "none");
    assert!(!reply.body.contains("http-equiv") && !reply.body.contains("<script"));
    let odd = read(&rig, "/orders/av_scan/_pc/42/1700000001").await?;
    assert_eq!(odd.status, StatusCode::OK);
    assert!(odd.body.contains("name=\"window\"") && !odd.body.contains("name=\"host\""));
    Ok(())
}


#[tokio::test]
async fn a_bad_part_of_the_address_is_a_400_before_any_call() -> TestResult {
    let rig = rig(told("success", Some("ok"))).await?;
    let long = "a".repeat(LONGEST_ID + 1);
    for parts in [
        "pc.01/42/1700000001".to_owned(),
        "%3Cb%3E/42/1700000001".to_owned(),
        "pc01%2F../42/1700000001".to_owned(),
        "%FF/42/1700000001".to_owned(),
        format!("{long}/42/1700000001"),
        "pc01/0/1700000001".to_owned(),
        "pc01/042/1700000001".to_owned(),
        "pc01/-1/1700000001".to_owned(),
        "pc01/+1/1700000001".to_owned(),
        "pc01/x/1700000001".to_owned(),
        "pc01/18446744073709551616/1700000001".to_owned(),
        "pc01/42/0".to_owned(),
        "pc01/42/01".to_owned(),
        "pc01/42/1x".to_owned(),
        "pc01/42/100000000000000000000".to_owned(),
    ] {
        let reply = read(&rig, &format!("{ORDER}/{parts}")).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{parts}");
        assert!(
            reply.body.contains("The request is not valid.") && !reply.body.contains("scan-outcome"),
            "{parts}"
        );
    }
    assert_eq!(calls(&rig), []);
    assert_eq!(decimal("18446744073709551615"), Some(u64::MAX));
    assert_eq!(decimal(""), None);
    assert!(plain_path("/srv/\u{202e}") && !plain_path("\t"));
    Ok(())
}


#[tokio::test]
async fn an_answer_that_cannot_be_read_says_that_the_order_may_have_left() -> TestResult {
    let rig = rig(created(String::new())).await?;
    for (upstream, status, reason) in [
        (
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            "Your account has no access to this page. Ask the Ostyr administrator for this right.",
        ),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS, ""),
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::BAD_GATEWAY, ""),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST, "The request is not valid."),
    ] {
        answer_with(&rig, refusal_of(upstream, "forbidden"));
        let reply = read(&rig, PAGE).await?;
        assert_eq!(reply.status, status);
        assert!(reply.body.contains(reason), "{reason}: {}", reply.body);
        assert!(reply.body.contains(&format!("<div class=\"notice\">{UNREAD}</div>")), "{}", reply.body);
        assert!(!reply.body.contains(MARKER) && !reply.body.contains("scan-outcome"));
    }
    let good = "{\"state\":\"success\",\"source\":\"agent_reported\",\"reason\":\"ok\"}";
    for text in [
        "<html>".to_owned(),
        "{}".to_owned(),
        "{\"state\":1}".to_owned(),
        format!("{good}{}", " ".repeat(REPLY_MAX + 1 - good.len())),
    ] {
        answer_with(&rig, Answer::Text(StatusCode::OK, text.clone()));
        let reply = read(&rig, PAGE).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{text}");
        assert!(reply.body.contains(UNREAD) && !reply.body.contains("scan-outcome"), "{text}");
    }
    answer_with(&rig, Answer::Endless);
    assert_eq!(read(&rig, PAGE).await?.status, StatusCode::BAD_GATEWAY);
    rig.state.absent_pages.store(Arc::new(vec!["/orders".to_owned()]));
    answer_with(&rig, refusal_of(StatusCode::FORBIDDEN, "forbidden"));
    for reply in [read(&rig, PAGE).await?, scan(&rig, "pc01", FILE).await?] {
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(reply.body.contains("This page is not switched on.") && reply.body.contains("Back to Orders to a machine"));
    }
    Ok(())
}


/// The texts of the platform's own document, and the shapes of its two answers.
#[test]
fn the_stand_in_and_the_texts_follow_the_platform() -> TestResult {
    for quoted in [
        "no threat found in what was scanned",
        "threat found",
        "threat found, its event was not stored: read the audit log of the machine",
        "ended, nothing proved: look at the malware events of the machine",
        "no result",
        "a threat may have been found: look at the malware events of the machine",
        "no answer: running, refused, lost, or the machine is offline",
        "unreadable answer: look at the malware events of the machine",
    ] {
        assert!(OUTCOME_SOURCE.contains(&format!("\\\"{quoted}\\\"")), "{quoted}");
        let shown = rows().iter().any(|known| known.english.to_lowercase().contains(quoted)) || NO_RESULT.0.to_lowercase().contains(quoted);
        assert!(shown, "{quoted}");
    }
    let states = [
        "outcome_unknown",
        "outcome_conflict",
        "outcome_invalid",
        "reason_invalid",
        "success",
        "failure",
    ];
    let named = OUTCOME_SOURCE
        .lines()
        .filter(|line| {
            line.starts_with("pub const STATE_") || line.starts_with("pub const OUTCOME_SUCCESS") || line.starts_with("pub const OUTCOME_FAILURE")
        })
        .count();
    assert_eq!(named, states.len());
    assert!(states.iter().all(|state| OUTCOME_SOURCE.contains(&format!("&str = \"{state}\";"))));
    assert!(OUTCOME_SOURCE.contains("    pub state: &'static str,\n    pub source: &'static str,\n"));
    for part in [
        "    pub command_id: String,\n    pub sequence: u64,\n    pub issued_at: u64,\n    pub expires_at: u64,\n",
        "    pub agent: String,\n    pub path: String,\n}",
    ] {
        assert!(COMMANDS_SOURCE.contains(part), "{part}");
    }
    Ok(())
}
