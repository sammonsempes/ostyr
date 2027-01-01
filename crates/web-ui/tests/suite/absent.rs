use crate::advance::{
    advance, detail, french, held_for, moved, ok, page, refresh, refusal, with, without, ADVANCE, BODY_MAX, DIGEST, HOSTILE, LIST_MAX, NOTHING, PAGE,
    PAST_CALL_SECONDS, REFRESH_NOTHING, UNKNOWN,
};
use crate::orders::{self, one_shot_api};
use crate::step_up::{answer_with, rig, send, Answer, Rig, ID};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use patch_rollout::limits::{MAX_DEPLOYMENT_DEVICES, MAX_WAVE_DEVICES};
use serde_json::{json, Value};
use siem_ingest::identity::MAX_AGENT_ID_BYTES;
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::time::timeout;
use web_ui::advance::MOVE_CODES;
use web_ui::model::Language;
use web_ui::orders::{ISSUE_CODES, REQUEST_CODES};
use web_ui::scan::SCAN_CODES;
use web_ui::strings::text;


const DEPLOYMENTS_SOURCE: &str = include_str!("../../../platform/src/deployments.rs");


const ADVANCE_SOURCE: &str = include_str!("../../../platform/src/deployments_advance.rs");


const COMMANDS_SOURCE: &str = include_str!("../../../platform/src/commands.rs");


const APPROVAL_SOURCE: &str = include_str!("../../../platform/src/command_approval.rs");


const CORE_SOURCE: &str = include_str!("../../../core-api/src/failure.rs");


const HANG_GUARD: Duration = Duration::from_secs(120);


const SEEN: &str = "2026-12-29T08:15:30Z";


const KEPT: &str = "Nothing was ordered and your confirmation was not used. A later press may ask for your passkey again.";


const KEPT_FRENCH: &str = "Rien n'a été ordonné et votre confirmation n'a pas servi. Un prochain appui peut redemander votre clé d'accès.";


const UNUSED: &str = "confirmation was not used";


const SERVICES: &str = " If every machine is shown so, check that the services of the platform run.";


const SERVICES_FRENCH: &str = " Si toutes les machines sont dans ce cas, vérifiez que les services de la plateforme tournent.";


const REST: &str = "off, or busy with an installation. The next advance orders it once it is heard again.";


const WAITS: &str = "The next wave waits for";


const PRESENCE_UNREAD: &str = "<div class=\"notice\">Presence cannot be read now</div>";


const MANY: usize = 10_000;


const STATUSES: [StatusCode; 5] = [
    StatusCode::CONFLICT,
    StatusCode::SERVICE_UNAVAILABLE,
    StatusCode::BAD_REQUEST,
    StatusCode::INTERNAL_SERVER_ERROR,
    StatusCode::GATEWAY_TIMEOUT,
];


/// The three refusals of an advance that keep the confirmation, in both languages.
fn kept() -> Vec<(&'static str, String, String)> {
    vec![
        (
            "no_machine_present",
            format!("No machine of this wave was heard in the last two minutes. {KEPT}{SERVICES}"),
            format!("Aucune machine de cette vague n'a donné signe de vie depuis deux minutes. {KEPT_FRENCH}{SERVICES_FRENCH}"),
        ),
        (
            "presence_unavailable",
            format!("The platform cannot tell which machines are there now. {KEPT}"),
            format!("La plateforme ne peut pas dire quelles machines sont là en ce moment. {KEPT_FRENCH}"),
        ),
        (
            "advance_too_slow",
            format!("The platform took too long to read the earlier results. {KEPT}"),
            format!("La plateforme a mis trop de temps à lire les résultats précédents. {KEPT_FRENCH}"),
        ),
    ]
}


fn notice(shown: &str) -> String {
    format!("<div class=\"notice\">{shown}</div>")
}


async fn french_advance(rig: &Rig) -> Result<String, TestError> {
    let fields = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("csrf", rig.csrf.as_str()), ("digest", DIGEST), ("request_id", ID)])
        .finish();
    Ok(send(rig, "POST", &french(rig, ADVANCE), Body::from(fields)).await?.body)
}


#[tokio::test]
async fn an_advance_that_found_nobody_says_what_became_of_the_confirmation_under_any_status() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    for status in STATUSES {
        for (code, english, french) in kept() {
            answer_with(&rig, refusal(status, code));
            let reply = advance(&rig).await?;
            assert_eq!(reply.status, StatusCode::CONFLICT, "{code}");
            assert!(reply.body.contains(&notice(&english)), "{code}: {}", reply.body);
            assert!(reply.body.contains(NOTHING) && !reply.body.contains(UNKNOWN), "{code}");
            let translated = french_advance(&rig).await?;
            assert!(translated.contains(&notice(&french)), "{code}: {translated}");
            assert!(refresh(&rig).await?.body.contains(REFRESH_NOTHING), "{code}");
        }
        for code in [
            "machine_absent",
            "No_machine_present",
            "no_machine_present ",
            "machine_gone",
            "run_rows_full",
        ] {
            answer_with(&rig, refusal(status, code));
            let reply = advance(&rig).await?;
            assert!(!reply.body.contains(UNUSED) && !reply.body.contains(NOTHING), "{code}: {}", reply.body);
        }
    }
    Ok(())
}


#[tokio::test]
async fn only_a_whole_reply_of_the_platform_says_that_the_confirmation_was_not_used() -> TestResult {
    let late = held_for(PAST_CALL_SECONDS, ADVANCE).await?;
    assert!(late.body.contains(UNKNOWN) && !late.body.contains(UNUSED), "{}", late.body);
    let cut = "HTTP/1.1 409 Conflict\r\ncontent-length: 900\r\n\r\n{\"error\":{\"code\":\"no_machine_present\"}}";
    let (rig, was_read) = one_shot_api(cut, false).await?;
    let lost = timeout(HANG_GUARD, advance(&rig)).await??;
    timeout(HANG_GUARD, was_read).await??;
    assert!(lost.body.contains(UNKNOWN) && !lost.body.contains(UNUSED), "{}", lost.body);
    Ok(())
}


#[tokio::test]
async fn an_absent_machine_is_refused_at_the_request_and_at_the_order_under_any_status() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let absent = format!(
        "This machine was not heard in the last two minutes: it is off, or busy with an installation. Nothing was ordered. Try again once it is back.{SERVICES}"
    );
    let unread = "The platform cannot tell whether this machine is there now. Nothing was ordered. Wait, then try again.";
    for status in STATUSES {
        for (code, shown) in [("machine_absent", absent.as_str()), ("presence_unavailable", unread)] {
            answer_with(&rig, refusal(status, code));
            let asked = orders::confirm(&rig, &orders::update()).await?;
            let ordered = orders::order(&rig, &orders::update()).await?;
            assert!(
                asked.body.contains(&notice(shown)) && asked.body.contains(orders::NOT_CONFIRMED),
                "{code}: {}",
                asked.body
            );
            assert!(
                ordered.body.contains(&notice(shown)) && ordered.body.contains(orders::NOTHING),
                "{code}: {}",
                ordered.body
            );
            assert!(!ordered.body.contains(orders::UNKNOWN), "{code}");
        }
        answer_with(&rig, refusal(status, "no_machine_present"));
        let other = orders::order(&rig, &orders::update()).await?;
        assert!(
            other.body.contains(orders::UNKNOWN) && !other.body.contains(orders::NOTHING),
            "{}",
            other.body
        );
    }
    Ok(())
}


#[test]
fn every_word_of_an_absent_machine_is_an_exact_text_in_french() -> TestResult {
    let absent = format!(
        "Cette machine n'a pas donné signe de vie depuis deux minutes : elle est éteinte, ou occupée par une installation. Rien n'a été ordonné. \
         Recommencez quand elle sera revenue.{SERVICES_FRENCH}"
    );
    for (key, french) in [
        ("order_absent", absent.as_str()),
        (
            "order_presence",
            "La plateforme ne peut pas dire si cette machine est là en ce moment. Rien n'a été ordonné. Patientez, puis recommencez.",
        ),
        ("deploy_absent", "Sans signe de vie"),
        (
            "deploy_absent_note",
            "Éteinte, ou occupée par une installation. La prochaine avance lui donnera son ordre une fois revenue.",
        ),
        ("deploy_not_heard", "sans signe de vie"),
        ("deploy_last_seen", "dernière fois :"),
        ("deploy_seen_never", "dernière fois il y a plus de 24 heures, ou jamais"),
        (
            "deploy_absent_rest",
            "éteinte, ou occupée par une installation. La prochaine avance lui donnera son ordre une fois revenue.",
        ),
        ("deploy_held_by", "La prochaine vague attend"),
        ("deploy_presence_unread", "La présence des machines est illisible en ce moment"),
        ("deployment_no_outcome", "no_outcome : la machine a peut-être été éteinte"),
    ] {
        assert_eq!(text(Language::French, key), french, "{key}");
    }
    Ok(())
}


/// The codes the platform declares, one `Refusal` each.
fn declared(source: &'static str) -> BTreeSet<&'static str> {
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix("code: \"").and_then(|rest| rest.strip_suffix("\",")))
        .collect()
}


/// The codes of a page that another source than `declared` gives must be written there.
fn given_elsewhere(sources: &[(&'static str, &[&'static str])]) -> BTreeSet<&'static str> {
    sources
        .iter()
        .flat_map(|(source, codes)| {
            codes.iter().map(move |code| {
                assert!(source.contains(&format!("\"{code}\"")), "{code}");
                *code
            })
        })
        .collect()
}


fn same_set(page: &BTreeSet<&str>, producer: &BTreeSet<&str>, unnamed: &[&str]) {
    let left_out: Vec<&str> = producer.difference(page).copied().collect();
    assert_eq!(left_out, unnamed, "codes the page does not name");
    let ahead: Vec<&str> = page.difference(producer).copied().collect();
    assert!(ahead.is_empty(), "codes the platform does not give: {ahead:?}");
}


#[test]
fn the_pages_name_the_codes_the_platform_declares_and_no_other() -> TestResult {
    let foreign = given_elsewhere(&[
        (
            ADVANCE_SOURCE,
            &[
                "mfa_missing",
                "mfa_not_fresh",
                "mfa_expired",
                "mfa_other_request",
                "mfa_other_tenant",
                "mfa_other_subject",
            ],
        ),
        (COMMANDS_SOURCE, &["payload_too_large", "too_many_requests"]),
        (CORE_SOURCE, &["busy", "forbidden", "mfa_enrolment_required"]),
    ]);
    let moves: BTreeSet<&str> = MOVE_CODES.iter().map(|(code, _)| *code).filter(|code| !foreign.contains(code)).collect();
    same_set(&moves, &declared(DEPLOYMENTS_SOURCE), &["internal"]);
    let gate = given_elsewhere(&[
        (APPROVAL_SOURCE, &["approval_required", "step_up_required", "invalid_request_id"]),
        (CORE_SOURCE, &["forbidden", "mfa_enrolment_required"]),
    ]);
    let orders: BTreeSet<&str> = ISSUE_CODES
        .iter()
        .chain(REQUEST_CODES)
        .map(|(code, _)| *code)
        .filter(|code| !gate.contains(code))
        .collect();
    let unnamed = ["command_unavailable", "deployment_route_only", "internal", "no_key", "orders_timeout"];
    same_set(&orders, &declared(COMMANDS_SOURCE), &unnamed);
    let core = given_elsewhere(&[(CORE_SOURCE, &["busy", "forbidden", "mfa_enrolment_required"])]);
    let scans: BTreeSet<&str> = SCAN_CODES.iter().map(|(code, _)| *code).filter(|code| !core.contains(code)).collect();
    let foreign_to_scans = [
        "command_unavailable",
        "deployment_route_only",
        "identity_refused",
        "internal",
        "invalid_policy_name",
        "invalid_ticket",
        "orders_timeout",
        "policies_unavailable",
        "policy_not_found",
        "policy_unusable",
        "too_many_pending",
    ];
    same_set(&scans, &declared(COMMANDS_SOURCE), &foreign_to_scans);
    Ok(())
}


#[tokio::test]
async fn an_absent_machine_is_in_no_list_and_no_count_of_failures_or_successes() -> TestResult {
    let empty = json!([]);
    let mut reply = with(&moved(), "absent", json!(["pc-off", "pc-away"]));
    for key in ["issued", "deferred", "failed", "already_taken", "settled_succeeded", "settled_failed"] {
        reply = with(&reply, key, empty.clone());
    }
    let rig = rig(ok(&reply)).await?;
    let shown = advance(&rig).await?.body;
    for (label, count) in [
        ("Ordered", "0"),
        ("Without a confirmed order", "0"),
        ("Not ordered this time", "0"),
        ("Not heard from", "2"),
        ("Already had their order", "0"),
        ("Installed, from earlier orders", "0"),
        ("Failed, from earlier orders", "0"),
    ] {
        assert!(shown.contains(&format!("<tr><th>{label}</th><td>{count}</td></tr>")), "{label}: {shown}");
    }
    assert_eq!(shown.matches("<h2>").count(), 1, "{shown}");
    let (_, group) = shown
        .split_once("<h2>Not heard from</h2><div>Off, or busy with an installation.")
        .ok_or("no group")?;
    assert!(group.contains("<td>pc-off</td>") && group.contains("<td>pc-away</td>"));
    for bad in [json!(vec!["pc-one"; LIST_MAX + 1]), json!("pc-one"), json!(null)] {
        answer_with(&rig, ok(&with(&moved(), "absent", bad)));
        assert!(advance(&rig).await?.body.contains(UNKNOWN));
    }
    Ok(())
}


/// The deployment page for a first wave of one machine without an order.
async fn page_with(rig: &Rig, last_seen: Value, presence: Value, held_by: Value) -> Result<String, TestError> {
    let machine = |device: &str, state: &str, reason: Value| json!({"device": device, "state": state, "reason": reason, "last_seen": last_seen});
    let waves = json!([{"soak_seconds": 1, "devices": [
        machine("pc-one", "not_issued", json!(null)),
        machine("pc-two", "succeeded", json!(null)),
        machine("pc-three", "failed", json!("no_outcome")),
        machine("pc-four", "not_issued", json!(null))
    ]}]);
    answer_with(
        rig,
        ok(&with(&with(&with(&detail(), "waves", waves), "presence", presence), "held_by", held_by)),
    );
    let reply = page(rig, PAGE).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    Ok(reply.body)
}


#[tokio::test]
async fn a_machine_the_next_wave_waits_for_says_when_it_was_last_seen_and_what_happens_next() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let everyone = json!(["pc-one", "pc-two", "pc-three"]);
    for (seen, shown) in [
        (json!(SEEN), "last seen 2026-12-29 08:15:30 UTC"),
        (json!(null), "last seen more than 24 hours ago, or never"),
        (json!(HOSTILE), "last seen unknown"),
        (json!(1), "last seen unknown"),
        (json!({"at": HOSTILE}), "last seen unknown"),
    ] {
        let body = page_with(&rig, seen, json!("ok"), everyone.clone()).await?;
        let row = format!("<tr><td>pc-one</td><td>Not ordered</td><td>not heard from ({shown}): {REST}</td></tr>");
        assert!(body.contains(&row), "{shown}: {body}");
        for other in [
            "<tr><td>pc-two</td><td>Succeeded</td><td>-</td></tr>",
            "<tr><td>pc-three</td><td>Failed</td><td>no_outcome: the machine may have been switched off</td></tr>",
            "<tr><td>pc-four</td><td>Not ordered</td><td>-</td></tr>",
        ] {
            assert!(body.contains(other), "{other}: {body}");
        }
        assert!(!body.contains(HOSTILE), "{body}");
    }
    let bare = page_with(&rig, json!(null), json!("ok"), json!(["pc-two"])).await?;
    assert!(!bare.contains("not heard from"), "{bare}");
    let old = json!([{"soak_seconds": 1, "devices": [{"device": "pc-one", "state": "not_issued", "reason": null}]}]);
    answer_with(&rig, ok(&with(&with(&detail(), "waves", old), "held_by", json!(["pc-one"]))));
    assert!(page(&rig, PAGE).await?.body.contains("not heard from (last seen unknown)"));
    Ok(())
}


#[tokio::test]
async fn the_page_names_whom_the_next_wave_waits_for_and_never_nobody() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let names: Vec<String> = (0..MAX_WAVE_DEVICES).map(|index| format!("pc-{index}")).collect();
    let nobody = page_with(&rig, json!(null), json!("ok"), json!([])).await?;
    assert!(!nobody.contains(WAITS) && !nobody.contains("Presence") && !nobody.to_lowercase().contains("nobody"));
    let one = page_with(&rig, json!(null), json!("ok"), json!(["pc-one"])).await?;
    assert!(one.contains(&notice(&format!("{WAITS}: pc-one"))), "{one}");
    let full = page_with(&rig, json!(null), json!("ok"), json!(names)).await?;
    assert!(full.contains(&notice(&format!("{WAITS}: {}", names.join(", ")))), "{full}");
    let bad = page_with(&rig, json!(null), json!("ok"), json!([HOSTILE, "pc-one", 1, "a.b", null])).await?;
    assert!(
        bad.contains(&notice(&format!(
            "{WAITS}: Unreadable row., pc-one, Unreadable row., Unreadable row., Unreadable row."
        ))),
        "{bad}"
    );
    assert!(!bad.contains(HOSTILE), "{bad}");
    Ok(())
}


#[tokio::test]
async fn a_presence_that_is_not_read_is_said_and_names_nobody() -> TestResult {
    let rig = rig(Answer::Silent).await?;
    let one = json!(["pc-one"]);
    for (presence, held_by) in [
        (json!("unavailable"), json!([])),
        (json!("unavailable"), one.clone()),
        (json!("OK"), one.clone()),
        (json!(HOSTILE), one.clone()),
        (json!(null), one.clone()),
        (json!(true), one.clone()),
        (json!("ok"), json!(null)),
        (json!("ok"), json!("pc-one")),
        (json!("ok"), json!(vec!["pc-one"; MAX_WAVE_DEVICES + 1])),
        (json!("ok"), json!(vec!["pc-one"; MANY])),
    ] {
        let body = page_with(&rig, json!(null), presence.clone(), held_by).await?;
        assert!(body.contains(PRESENCE_UNREAD), "{presence}: {body}");
        assert!(
            !body.contains(WAITS) && !body.contains("not heard from") && !body.contains(HOSTILE),
            "{presence}"
        );
    }
    for key in ["presence", "held_by"] {
        answer_with(&rig, ok(&without(&detail(), key)));
        let reply = page(&rig, PAGE).await?;
        assert!(reply.body.contains(PRESENCE_UNREAD), "{key}: {}", reply.body);
    }
    for key in ["presence", "held_by", "package"] {
        answer_with(&rig, ok(&with(&detail(), key, json!("x".repeat(BODY_MAX)))));
        assert_eq!(page(&rig, PAGE).await?.status, StatusCode::BAD_GATEWAY, "{key}");
    }
    Ok(())
}


/// Every machine waiting for its order with a date, and a whole wave of the longest names held.
#[tokio::test]
async fn the_largest_reply_with_its_dates_and_its_held_names_fits() -> TestResult {
    let names: Vec<String> = (0..MAX_WAVE_DEVICES).map(|index| format!("{index:d>MAX_AGENT_ID_BYTES$}")).collect();
    let devices: Vec<Value> = names
        .iter()
        .map(|name| json!({"device": name, "state": "not_issued", "reason": null, "last_seen": SEEN}))
        .collect();
    let waves = vec![json!({"soak_seconds": u32::MAX, "devices": devices}); MAX_DEPLOYMENT_DEVICES / MAX_WAVE_DEVICES];
    let largest = with(&with(&detail(), "waves", json!(waves)), "held_by", json!(names));
    let rig = rig(ok(&largest)).await?;
    let reply = page(&rig, PAGE).await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", largest.to_string().len());
    assert_eq!(reply.body.matches("not heard from (").count(), MAX_DEPLOYMENT_DEVICES);
    Ok(())
}
