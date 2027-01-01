use super::host_flows::{answer, harness_over, login_handler, Behaviour};
use super::system_flows::{read_page, start_program};
use super::{assert_hardened, assert_no_hidden_characters};
use crate::harness::{fire, get_with, harness, location_of, sign_in, without_tokens, Harness, Reply, Req, API_TIMEOUT};
use crate::stub::{machines_list, vuln_good, vuln_item, vuln_list, Mode, LEAK, VULN_SCANNED_AT};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use axum::routing::{get as route_get, post};
use axum::Router;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::{advance, pause, resume};
use vuln_match::api::machines_view;
use vuln_match::limits::MAX_LISTED_MACHINES;
use vuln_match::model::{StoredMachine, StoredSystem, TenantMachines};
use web_ui::api::{machines_table, MAX_MACHINES};
use web_ui::error::ApiFailure;
use web_ui::model::{Language, MachinesTable};
use web_ui::pages::machines_section;


const CHECKED_MICROS: u64 = 1_699_952_400_000_000;


const OLD_MICROS: u64 = 1_696_150_800_000_000;


const FAR_MICROS: u64 = 253_402_300_800_000_000;


const LANGUAGES: [&str; 2] = ["en", "fr"];


const TITLES: [&str; 2] = ["Machines seen", "Machines vues"];


const FAILED: [&str; 2] = ["The machines cannot be read.", "Les machines ne peuvent pas être lues."];


const NONE: [&str; 2] = ["No machine seen yet.", "Aucune machine vue pour l'instant."];


const CUT: [&str; 2] = [
    "More machines exist, not shown.",
    "D'autres machines existent, elles ne sont pas affichées.",
];


const UNREADABLE: usize = 3;


const TWO: usize = 2;


/// Two reads of this length pass the deadline of the page together, one alone does not.
const TWO_THIRDS: u64 = API_TIMEOUT * 2 / 3;


fn machine(asset: &str, system: Option<(&str, &str, Option<&str>)>, scanned_micros: Option<u64>) -> StoredMachine {
    StoredMachine {
        asset: asset.to_owned(),
        system: system.map(|(platform, version, end)| StoredSystem {
            platform: platform.to_owned(),
            version: version.to_owned(),
            end_date: end.map(str::to_owned),
        }),
        scanned_micros,
    }
}


/// The answer of the real API.
fn answer_of(machines: Vec<StoredMachine>, skipped: usize, truncated: bool) -> Result<Value, TestError> {
    Ok(serde_json::to_value(machines_view(&TenantMachines {
        machines,
        skipped,
        truncated,
    }))?)
}


fn plant(rig: &Harness, status: StatusCode, reply: Value) -> TestResult {
    *rig.stub.state.machines_reply.lock().map_err(|_| "poisoned")? = Some((status, reply));
    Ok(())
}


fn machines_read(rig: &Harness) -> usize {
    rig.stub.state.machines_calls.load(Ordering::SeqCst)
}


async fn page_in(rig: &Harness, session: &str, language: &str) -> Result<Reply, TestError> {
    let request = Req {
        language: Some(language.to_owned()),
        ..get_with("/vulnerabilities", session)
    };
    fire(rig, request).await
}


fn every_kind() -> Vec<StoredMachine> {
    vec![
        machine("srv/1", Some(("debian", "12", Some("2998-06-30"))), Some(CHECKED_MICROS)),
        machine("old", Some(("debian", "11", Some("2020-08-31"))), Some(OLD_MICROS)),
        machine("new", Some(("fedora", "41", None)), None),
        machine("dated", None, Some(CHECKED_MICROS)),
    ]
}


/// The rows of `every_kind`, English then French.
const ROWS: [[&str; 4]; 2] = [
    [
        "<td><div>Debian 12, updates until 2998-06-30</div></td><td>2023-11-14T09:00:00Z</td>",
        "<td><div>Debian 11, no more updates since 2020-08-31</div></td><td>not checked since 2023-10-01T09:00:00Z</td>",
        "<td><div>Fedora 41, end of updates not known</div></td><td>no complete check known</td>",
        "<td><div>system not known</div></td><td>2023-11-14T09:00:00Z</td>",
    ],
    [
        "<td><div>Debian 12, mises à jour jusqu'au 2998-06-30</div></td><td>2023-11-14T09:00:00Z</td>",
        "<td><div>Debian 11, plus aucune mise à jour depuis le 2020-08-31</div></td><td>pas de vérification depuis le 2023-10-01T09:00:00Z</td>",
        "<td><div>Fedora 41, fin des mises à jour inconnue</div></td><td>aucune vérification complète connue</td>",
        "<td><div>système inconnu</div></td><td>2023-11-14T09:00:00Z</td>",
    ],
];


const LINKS: [&str; 4] = ["srv%2F1", "old", "new", "dated"];


fn assert_every_row(page: &str, rows: &[&str], language: &str) {
    for (link, cells) in LINKS.iter().zip(rows) {
        let name = link.replace("%2F", "/");
        let shown = format!(
            "<tr><td><form method=\"get\" action=\"/vulnerabilities/{link}\" class=\"go\"><button type=\"submit\">{name}</button></form></td>{cells}</tr>"
        );
        assert!(page.contains(&shown), "{language} {shown}: {page}");
    }
}


#[tokio::test]
async fn every_machine_has_its_link_its_system_and_its_date_in_both_languages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::OK, answer_of(every_kind(), 0, false)?)?;
    for (((language, rows), title), none) in LANGUAGES.iter().zip(ROWS).zip(TITLES).zip(NONE) {
        let page = page_in(&rig, &session, language).await?;
        assert_eq!(page.status, StatusCode::OK);
        assert_hardened(&page);
        assert_every_row(&page.body, &rows, language);
        assert!(page.body.contains(&format!("<h2>{title}</h2><table>")), "{}", page.body);
        assert!(page.body.contains("lodash") && !page.body.contains(none));
        for promise in ["never checked", "jamais vérifiée", "none open", "aucune ouverte"] {
            assert!(!page.body.contains(promise), "{promise}");
        }
    }
    assert_eq!(machines_read(&rig), LANGUAGES.len());
    Ok(())
}


#[tokio::test]
async fn a_hostile_machine_is_escaped_and_one_without_an_address_costs_its_own_row() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let script = "<script>alert(1)</script>";
    let rows = vec![
        machine(script, Some((script, "\u{202e}12", Some("<b>"))), Some(CHECKED_MICROS)),
        machine("..", Some(("debian", "12", None)), None),
        machine(".", None, Some(CHECKED_MICROS)),
        machine("a b", None, Some(CHECKED_MICROS)),
        machine("plain", Some(("debian", "12", None)), None),
    ];
    plant(&rig, StatusCode::OK, answer_of(rows, 0, false)?)?;
    let page = page_in(&rig, &session, "en").await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_no_hidden_characters(&page.body);
    let body = without_tokens(&page.body);
    assert!(!body.contains("<script>alert") && !body.contains("<b>"), "{body}");
    assert!(
        body.contains("action=\"/vulnerabilities/%3Cscript%3Ealert%281%29%3C%2Fscript%3E\""),
        "{body}"
    );
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;</button>"), "{body}");
    assert!(
        body.contains("&lt;script&gt;alert(1)&lt;/script&gt; \u{fffd}12, end of updates not known"),
        "{body}"
    );
    assert_eq!(body.matches("<tr><td colspan=\"3\">Unreadable row.</td></tr>").count(), UNREADABLE);
    assert!(body.contains("action=\"/vulnerabilities/plain\""));
    Ok(())
}


#[tokio::test]
async fn unreadable_machines_leave_the_findings_and_are_said() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let one = json!({"asset": "m"});
    for (status, reply) in [
        (StatusCode::INTERNAL_SERVER_ERROR, json!({"error": {"code": LEAK, "message": LEAK}})),
        (StatusCode::FORBIDDEN, json!({})),
        (StatusCode::NOT_FOUND, json!({})),
        (StatusCode::TOO_MANY_REQUESTS, json!({})),
        (StatusCode::OK, json!({})),
        (StatusCode::OK, json!({"items": [{"asset": 1}], "skipped": 0, "truncated": false})),
        (StatusCode::OK, machines_list(vec![one.clone(); MAX_MACHINES + 1], 0, false)),
    ] {
        plant(&rig, status, reply)?;
        for ((language, failed), none) in LANGUAGES.iter().zip(FAILED).zip(NONE) {
            let page = page_in(&rig, &session, language).await?;
            assert_eq!(page.status, StatusCode::OK, "{status}");
            assert!(page.body.contains("lodash") && !page.body.contains(LEAK), "{status}");
            assert!(
                page.body.contains(&format!("<div class=\"notice\">{failed}</div>")),
                "{status}: {}",
                page.body
            );
            assert!(!page.body.contains(none), "{status}");
            assert_eq!(page.body.matches("<table>").count(), 1, "{status}");
        }
    }
    plant(&rig, StatusCode::OK, machines_list(vec![one; MAX_MACHINES], 0, false))?;
    let full = page_in(&rig, &session, "en").await?;
    assert_eq!(full.body.matches("action=\"/vulnerabilities/m\"").count(), MAX_MACHINES);
    assert_eq!(MAX_MACHINES, MAX_LISTED_MACHINES);
    Ok(())
}


#[tokio::test]
async fn unreadable_findings_are_the_refusal_and_an_ended_session_on_either_read_is_the_login() -> TestResult {
    let rig = harness(Mode::Status(StatusCode::INTERNAL_SERVER_ERROR)).await?;
    let session = sign_in(&rig).await?;
    let refused = page_in(&rig, &session, "en").await?;
    assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
    assert!(!refused.body.contains("Machines seen"));
    assert_eq!(machines_read(&rig), 0);
    super::set_mode(&rig, Mode::Normal)?;
    plant(&rig, StatusCode::UNAUTHORIZED, json!({}))?;
    let ended = page_in(&rig, &session, "en").await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    assert_eq!(machines_read(&rig), 1);
    let after = page_in(&rig, &session, "en").await?;
    assert_eq!(location_of(&after).as_deref(), Some("/login"));
    assert_eq!(machines_read(&rig), 1);
    Ok(())
}


#[tokio::test]
async fn a_following_page_of_findings_does_not_read_the_machines() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let next = fire(&rig, get_with("/vulnerabilities?cursor=900%20host-1%20npm%20lodash%20CVE-1", &session)).await?;
    assert_eq!(next.status, StatusCode::OK);
    assert!(next.body.contains("lodash"));
    for text in [TITLES, FAILED, NONE].concat() {
        assert!(!next.body.contains(text), "{text}");
    }
    assert_eq!(machines_read(&rig), 0);
    assert_eq!(super::vuln_flows::vuln_requests(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn no_machine_is_said_only_when_none_was_skipped_or_cut() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let far = || machine("far", None, Some(FAR_MICROS));
    let some = || machine("m", None, Some(CHECKED_MICROS));
    let one_skipped = ["1 machine could not be read.", "1 machine n'a pas pu être lue."];
    let two_skipped = ["2 machines could not be read.", "2 machines n'ont pas pu être lues."];
    for (reply, skipped, cut, none) in [
        (answer_of(vec![], 0, false)?, None, false, true),
        (answer_of(vec![], TWO, false)?, Some(two_skipped), false, false),
        (answer_of(vec![far()], 0, false)?, Some(one_skipped), false, false),
        (answer_of(vec![], 0, true)?, None, true, false),
        (answer_of(vec![some(), far()], 1, true)?, Some(two_skipped), true, false),
    ] {
        plant(&rig, StatusCode::OK, reply.clone())?;
        for (index, language) in LANGUAGES.iter().enumerate() {
            let page = page_in(&rig, &session, language).await?;
            let says = |texts: [&str; TWO]| texts.get(index).is_some_and(|text| page.body.contains(&format!(">{text}</div>")));
            assert_eq!(
                (says(one_skipped), says(two_skipped)),
                (skipped == Some(one_skipped), skipped == Some(two_skipped)),
                "{reply}"
            );
            assert_eq!((says(CUT), says(NONE), says(FAILED)), (cut, none, false), "{reply}");
        }
    }
    Ok(())
}


/// Moves the clock of the calls, and lets it run on.
async fn spend(seconds: u64) {
    pause();
    advance(Duration::from_secs(seconds)).await;
    resume();
}


fn slow_api(findings_seconds: u64, machines_seconds: u64) -> Router {
    let findings = move || async move {
        spend(findings_seconds).await;
        answer(Behaviour::Raw(vuln_list(vec![vuln_item(&vuln_good("host-1"))], 0, None).to_string())).await
    };
    let machines = move || async move {
        spend(machines_seconds).await;
        answer(Behaviour::Raw(machines_list(vec![json!({"asset": "slow"})], 0, false).to_string())).await
    };
    Router::new()
        .route("/auth/login", post(login_handler))
        .route("/vulnerabilities/findings", route_get(findings))
        .route("/vulnerabilities/systems", route_get(machines))
}


#[tokio::test]
async fn both_reads_share_one_deadline_and_late_machines_leave_the_findings() -> TestResult {
    for (findings, machines, shown) in [
        (0, 0, true),
        (TWO_THIRDS, 0, true),
        (0, TWO_THIRDS, true),
        (TWO_THIRDS, TWO_THIRDS, false),
    ] {
        let rig = harness_over(slow_api(findings, machines)).await?;
        let session = sign_in(&rig).await?;
        let page = page_in(&rig, &session, "en").await?;
        assert_eq!(page.status, StatusCode::OK, "{findings} {machines}");
        assert!(page.body.contains("lodash"));
        assert_eq!(page.body.contains("action=\"/vulnerabilities/slow\""), shown, "{findings} {machines}");
        assert_eq!(page.body.contains("The machines cannot be read."), !shown, "{findings} {machines}");
    }
    Ok(())
}


#[test]
fn only_an_ended_session_is_a_failure_of_the_page() -> TestResult {
    assert!(matches!(machines_table(Err(ApiFailure::Unauthorized), 0), Err(ApiFailure::Unauthorized)));
    for failure in [ApiFailure::Forbidden, ApiFailure::Throttled, ApiFailure::NotFound, ApiFailure::TooLarge] {
        assert_eq!(machines_table(Err(failure), 0).ok(), Some(MachinesTable::Failed));
    }
    assert!(machines_section(Language::English, &MachinesTable::NotAsked).into_string().is_empty());
    Ok(())
}


/// The stub of this crate answers with the very fields of the real API.
#[test]
fn the_machines_of_the_stub_are_those_of_the_real_api() -> TestResult {
    let real = answer_of(
        vec![machine("host-1", Some(("ubuntu", "24.04", Some("2029-05-31"))), Some(CHECKED_MICROS))],
        1,
        true,
    )?;
    let system = json!({"platform": "ubuntu", "version": "24.04", "end_of_updates": "2029-05-31"});
    let item = json!({"asset": "host-1", "system": system, "scanned_at": VULN_SCANNED_AT});
    assert_eq!(machines_list(vec![item], 1, true), real);
    Ok(())
}


#[tokio::test]
async fn the_shipped_program_shows_the_machines() -> TestResult {
    let reply = answer_of(every_kind(), 0, true)?.to_string();
    let machines = move || answer(Behaviour::Raw(reply.clone()));
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .route(
            "/vulnerabilities/findings",
            route_get(|| answer(Behaviour::Raw(vuln_list(vec![], 0, None).to_string()))),
        )
        .route("/vulnerabilities/systems", route_get(machines));
    let program = start_program(router, &[]).await?;
    for (language, cut) in LANGUAGES.iter().zip(CUT) {
        let page = read_page(&program, "/vulnerabilities", language).await?;
        for link in LINKS {
            assert!(page.contains(&format!("action=\"/vulnerabilities/{link}\"")), "{language} {link}: {page}");
        }
        assert!(page.contains(cut) && page.contains("Debian 12"), "{language}: {page}");
    }
    Ok(())
}
