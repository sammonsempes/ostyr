use crate::harness::{fire, get, get_with, harness, location_of, menu, sign_in, terminal_switched, without_tokens, Harness, Reply, Req, WALL_NOW};
use crate::stub::{id_of, vuln_asset, vuln_good, vuln_item, vuln_list, Mode, LEAK, STATE_NEXT_CURSOR, VULN_NEXT_CURSOR};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::sync::Arc;
use web_ui::api::{list_look, look_date, vuln_cell, LOOK_MAX_AGE_SECONDS, LOOK_MAX_AHEAD_SECONDS};
use web_ui::client::check_menu_pages;
use web_ui::error::{WebError, MAX_MENU_PAGES};
use web_ui::model::{Language, ListLook, LookDate, MachinesTable, VulnAssetView, VulnCell, VulnListView};
use web_ui::pages::{description_text, menu_links, text_lines, triage_cell, vuln_cell_text, vulns_page, MAX_TEXT_CHARS, MAX_TEXT_LINES, NAV};


const CHECKED: &str = "2023-11-14T09:00:00Z";


const CHECKED_AT: i64 = 1_699_952_400;


const OLD_AT: i64 = 1_696_150_800;


const OLD: &str = "2023-10-01T09:00:00Z";


const FUTURE: &str = "2024-01-01T00:00:00Z";


const MANY_LINES: usize = 10_000;


const MARKS: usize = 200;


const MACHINES: u64 = 2;


const EIGHT_DAYS: i64 = 691_200;


const ONE_DAY: i64 = 86_400;


async fn page_in(rig: &Harness, path: &str, session: &str, language: &str) -> Result<Reply, TestError> {
    let request = Req {
        language: Some(language.to_owned()),
        ..get_with(path, session)
    };
    fire(rig, request).await
}


fn plant(rig: &Harness, reply: Option<Value>) -> TestResult {
    *rig.stub.state.vuln_reply.lock().map_err(|_| "poisoned")? = reply;
    Ok(())
}


fn with(mut reply: Value, key: &str, value: Value) -> Result<Value, TestError> {
    reply.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), value);
    Ok(reply)
}


fn without(mut reply: Value, keys: &[&str]) -> Result<Value, TestError> {
    let fields = reply.as_object_mut().ok_or("not an object")?;
    keys.iter().for_each(|key| {
        fields.remove(*key);
    });
    Ok(reply)
}


fn one(asset: &str) -> Vec<Value> {
    vec![vuln_item(&vuln_good(asset))]
}


#[test]
fn a_look_date_is_believed_between_eight_days_ago_and_one_day_ahead() -> TestResult {
    let at = |seconds: i64| {
        time::OffsetDateTime::from_unix_timestamp(seconds)?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(TestError::from)
    };
    let oldest = WALL_NOW - LOOK_MAX_AGE_SECONDS;
    let latest = WALL_NOW + LOOK_MAX_AHEAD_SECONDS;
    assert_eq!((LOOK_MAX_AGE_SECONDS, LOOK_MAX_AHEAD_SECONDS), (EIGHT_DAYS, ONE_DAY));
    for (value, expected) in [
        (at(oldest)?, LookDate::Recent(oldest)),
        (at(oldest - 1)?, LookDate::Old(oldest - 1)),
        (at(latest)?, LookDate::Recent(latest)),
        (at(latest + 1)?, LookDate::Unknown),
        ("yesterday".to_owned(), LookDate::Unknown),
        ("9999-12-31T23:00:00-02:00".to_owned(), LookDate::Unknown),
        (String::new(), LookDate::Unknown),
    ] {
        assert_eq!(look_date(Some(&value), WALL_NOW), expected, "{value}");
    }
    assert_eq!(look_date(None, WALL_NOW), LookDate::Unknown);
    Ok(())
}


#[test]
fn a_cell_says_none_open_only_for_an_empty_list_with_a_good_date() -> TestResult {
    let cell = |reply: Value| -> Result<String, TestError> {
        let view: VulnAssetView = serde_json::from_value(reply)?;
        Ok(vuln_cell_text(Language::English, &vuln_cell(&view, WALL_NOW)))
    };
    let empty = || vuln_asset(vec![], 0, false);
    let found = || vuln_asset(one("a"), 0, false);
    for (reply, expected) in [
        (empty(), format!("none open (checked {CHECKED})")),
        (with(empty(), "scanned_at", json!(OLD))?, format!("not checked since {OLD}")),
        (with(empty(), "scanned_at", json!(FUTURE))?, "date not known".to_owned()),
        (without(empty(), &["scanned_at"])?, "never checked".to_owned()),
        (without(empty(), &["scanned_at", "system"])?, "date not known".to_owned()),
        (found(), "1".to_owned()),
        (with(found(), "scanned_at", json!(OLD))?, format!("1 (not checked since {OLD})")),
        (without(found(), &["scanned_at"])?, "1 (date not known)".to_owned()),
        (vuln_asset(vec![], 1, false), "0 (1 skipped)".to_owned()),
        (vuln_asset(vec![], 0, true), "0+".to_owned()),
    ] {
        assert_eq!(cell(reply)?, expected);
    }
    let french = |shown: VulnCell| vuln_cell_text(Language::French, &shown);
    assert_eq!(french(VulnCell::NeverChecked), "jamais vérifiée");
    let recent = LookDate::Recent(WALL_NOW);
    assert_eq!(french(VulnCell::Empty(recent)), "aucune ouverte (vérification du 2023-11-14T22:13:20Z)");
    assert_eq!(french(VulnCell::Empty(LookDate::Unknown)), "date inconnue");
    let words = [
        VulnCell::NeverChecked,
        VulnCell::Empty(recent),
        VulnCell::Open {
            count: MACHINES,
            truncated: false,
            skipped: 0,
            look: recent,
        },
        VulnCell::Failed("forbidden"),
        VulnCell::Failed("unavailable"),
        VulnCell::NotScanned,
    ];
    let distinct: std::collections::BTreeSet<String> = words.iter().map(|word| vuln_cell_text(Language::English, word)).collect();
    assert_eq!(distinct.len(), words.len());
    Ok(())
}


#[test]
fn the_list_is_judged_by_its_oldest_date_and_never_believes_a_contradiction() -> TestResult {
    let look = |reply: Value, first: bool| -> Result<ListLook, TestError> {
        let list: VulnListView = serde_json::from_value(reply)?;
        Ok(list_look(&list, first, WALL_NOW))
    };
    let dated = |count: Value, oldest: &str, last: &str| -> Result<Value, TestError> {
        let counted = with(vuln_list(vec![], 0, None), "scanned_assets", count)?;
        with(with(counted, "oldest_scan_at", json!(oldest))?, "last_scan_at", json!(last))
    };
    let undated = |reply: Value| without(with(reply, "scanned_assets", json!(0))?, &["oldest_scan_at", "last_scan_at"]);
    let (recent, old) = (CHECKED_AT, OLD_AT);
    assert_eq!(
        look(dated(json!(MACHINES), CHECKED, CHECKED)?, true)?,
        ListLook::Complete {
            machines: MACHINES,
            last: recent
        }
    );
    assert_eq!(
        look(dated(json!(MACHINES), OLD, CHECKED)?, true)?,
        ListLook::Partial {
            machines: MACHINES,
            last: recent,
            oldest: old
        }
    );
    assert_eq!(look(dated(json!(MACHINES), OLD, OLD)?, true)?, ListLook::Old(old));
    assert_eq!(look(undated(vuln_list(vec![], 0, None))?, true)?, ListLook::Never);
    for (reply, first) in [
        (undated(vuln_list(vec![], 0, None))?, false),
        (undated(vuln_list(one("a"), 0, None))?, true),
        (undated(vuln_list(vec![], 1, None))?, true),
        (undated(vuln_list(vec![], 0, Some(VULN_NEXT_CURSOR)))?, true),
        (dated(json!(0), CHECKED, CHECKED)?, true),
        (without(dated(json!(0), CHECKED, CHECKED)?, &["last_scan_at"])?, true),
        (without(dated(json!(0), CHECKED, CHECKED)?, &["oldest_scan_at"])?, true),
        (dated(json!(MACHINES), CHECKED, OLD)?, true),
        (dated(json!(MACHINES), CHECKED, FUTURE)?, true),
        (
            without(vuln_list(vec![], 0, None), &["scanned_assets", "oldest_scan_at", "last_scan_at"])?,
            true,
        ),
    ] {
        assert_eq!(look(reply.clone(), first)?, ListLook::Unknown, "{reply} {first}");
    }
    Ok(())
}


/// The findings page and the page of one machine for each state the API can describe.
#[tokio::test]
async fn the_vulnerability_pages_give_the_date_or_say_that_nobody_looked() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let never = with(vuln_list(vec![], 0, None), "scanned_assets", json!(0))?;
    let clean = "No open finding.";
    for (reply, shown, promised) in [
        (
            without(never, &["oldest_scan_at", "last_scan_at"])?,
            "<div>No check has run yet.</div>".to_owned(),
            false,
        ),
        (
            vuln_list(vec![], 0, None),
            format!("<div>Last check: {CHECKED}</div><div>Machines checked: 2</div>"),
            true,
        ),
        (
            with(vuln_list(vec![], 0, None), "oldest_scan_at", json!(OLD))?,
            format!("<div class=\"notice\">At least one machine has not been checked since {OLD}.</div>"),
            false,
        ),
        (
            with(
                with(vuln_list(vec![], 0, None), "oldest_scan_at", json!(OLD))?,
                "last_scan_at",
                json!(OLD),
            )?,
            format!("<div class=\"notice\">Last check: not checked since {OLD}</div>"),
            false,
        ),
        (
            without(vuln_list(vec![], 0, None), &["scanned_assets", "oldest_scan_at", "last_scan_at"])?,
            "<div class=\"notice\">Last check: date not known</div>".to_owned(),
            false,
        ),
        (
            vuln_list(vec![], 0, Some(VULN_NEXT_CURSOR)),
            "<div>No readable finding on this page.</div>".to_owned(),
            false,
        ),
    ] {
        plant(&rig, Some(reply))?;
        let page = page_in(&rig, "/vulnerabilities", &session, "en").await?;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains(&shown), "{shown}: {}", page.body);
        assert_eq!(page.body.contains(clean), promised, "{shown}");
    }
    plant(&rig, Some(vuln_list(vec![], 0, None)))?;
    let later = page_in(&rig, "/vulnerabilities?cursor=900%20host-1%20npm%20lodash%20CVE-1", &session, "en").await?;
    assert!(later.body.contains("No further finding.") && !later.body.contains(clean));
    for (reply, shown, promised) in [
        (
            vuln_asset(vec![], 0, false),
            format!("<div>Last check: {CHECKED}</div><div>{clean}</div>"),
            true,
        ),
        (
            with(vuln_asset(vec![], 0, false), "scanned_at", json!(OLD))?,
            format!("<div>Last check: not checked since {OLD}</div><form"),
            false,
        ),
        (
            without(vuln_asset(vec![], 0, false), &["scanned_at"])?,
            "<div>Last check: never checked</div><form".to_owned(),
            false,
        ),
        (
            without(vuln_asset(vec![], 0, false), &["scanned_at", "system"])?,
            "<div>Last check: date not known</div><form".to_owned(),
            false,
        ),
        (vuln_asset(vec![], 0, true), "No readable finding on this page.".to_owned(), false),
        (
            with(vuln_asset(one("host-1"), 0, false), "scanned_at", json!(OLD))?,
            format!("<div>Last check: not checked since {OLD}</div><table>"),
            false,
        ),
    ] {
        plant(&rig, Some(reply))?;
        let page = page_in(&rig, "/vulnerabilities/host-1", &session, "en").await?;
        assert!(page.body.contains(&shown), "{shown}: {}", page.body);
        assert_eq!(page.body.contains(clean), promised, "{shown}");
    }
    plant(&rig, None)?;
    for (language, shown) in [("en", "Last check: never checked"), ("fr", "Dernière vérification : jamais vérifiée")] {
        let unknown = page_in(&rig, "/vulnerabilities/elsewhere", &session, language).await?;
        assert_eq!(unknown.status, StatusCode::NOT_FOUND);
        assert!(unknown.body.contains(&format!("<div>{shown}</div>")), "{}", unknown.body);
        assert!(!unknown.body.contains(LEAK) && !unknown.body.contains(clean));
    }
    let malformed = page_in(&rig, "/vulnerabilities/-x", &session, "en").await?;
    assert_eq!(malformed.status, StatusCode::NOT_FOUND);
    assert!(!malformed.body.contains("never checked"));
    Ok(())
}


#[test]
fn an_empty_findings_page_in_french_has_its_words() -> TestResult {
    let list: VulnListView = serde_json::from_value(vuln_list(vec![], 0, None))?;
    let shown = |look: ListLook| vulns_page(Language::French, menu("t"), &list, look, true, &MachinesTable::Failed).into_string();
    assert!(shown(ListLook::Never).contains("Aucune vérification n'a encore eu lieu."));
    assert!(shown(ListLook::Old(OLD_AT)).contains(&format!("pas de vérification depuis le {OLD}")));
    assert!(shown(ListLook::Unknown).contains("date inconnue"));
    Ok(())
}


fn plant_states(rig: &Harness, verdict: &str, status: StatusCode, reply: Value) -> TestResult {
    let mut replies = rig.stub.state.state_replies.lock().map_err(|_| "poisoned")?;
    replies.insert(verdict.to_owned(), (status, reply));
    Ok(())
}


fn states(items: usize, skipped: u32, next: Option<&str>) -> Value {
    let row = json!({
        "baseline": "b", "control": "c", "asset": "a", "verdict": "pass", "first_failed": null, "last_seen": "2026-03-02T00:00:00Z"
    });
    json!({"items": vec![row; items], "skipped": skipped, "next_cursor": next})
}


const PROBE: &str = "/compliance/state?verdict=all&limit=1";


#[tokio::test]
async fn an_empty_compliance_list_says_whether_a_report_exists() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let ok = StatusCode::OK;
    let never = "No report has been made yet.";
    let clean = "No failed control.";
    let plain = "No control in this state.";
    let unknown = "It is not known whether a report exists.";
    plant_states(&rig, "fail", ok, states(0, 0, None))?;
    plant_states(&rig, "pass", ok, states(0, 0, None))?;
    for (path, status, probe, shown, asked) in [
        ("/compliance", ok, states(0, 0, None), never, true),
        ("/compliance", ok, states(1, 0, None), clean, true),
        ("/compliance", ok, states(0, 1, None), unknown, true),
        ("/compliance", ok, states(0, 0, Some(STATE_NEXT_CURSOR)), unknown, true),
        ("/compliance", ok, json!({"items": 1}), unknown, true),
        ("/compliance", StatusCode::INTERNAL_SERVER_ERROR, states(0, 0, None), unknown, true),
        ("/compliance", StatusCode::TOO_MANY_REQUESTS, states(0, 0, None), unknown, true),
        ("/compliance?verdict=pass", ok, states(1, 0, None), plain, true),
        ("/compliance?verdict=pass", ok, states(0, 0, None), never, true),
        ("/compliance?verdict=all", ok, states(0, 0, None), never, false),
        ("/compliance?baseline=base", ok, states(0, 0, None), plain, false),
        ("/compliance?cursor=626173650063746c00686f73742d31", ok, states(0, 0, None), plain, false),
    ] {
        plant_states(&rig, "all", status, probe)?;
        rig.stub.state.state_paths.lock().map_err(|_| "poisoned")?.clear();
        let page = page_in(&rig, path, &session, "en").await?;
        assert_eq!(page.status, ok);
        for sentence in [never, clean, plain, unknown] {
            assert_eq!(page.body.contains(sentence), sentence == shown, "{path} {status}: {sentence}");
        }
        let calls = rig.stub.state.state_paths.lock().map_err(|_| "poisoned")?.clone();
        assert_eq!(calls.iter().any(|call| call == PROBE), asked, "{path}: {calls:?}");
    }
    let french = page_in(&rig, "/compliance", &session, "fr").await?;
    assert!(french.body.contains("Aucun rapport n'a encore été établi."));
    plant_states(&rig, "fail", ok, states(0, 1, None))?;
    assert!(page_in(&rig, "/compliance", &session, "en")
        .await?
        .body
        .contains("No readable control on this page."));
    plant_states(&rig, "fail", ok, states(0, 0, None))?;
    plant_states(&rig, "all", StatusCode::UNAUTHORIZED, json!({}))?;
    let ended = page_in(&rig, "/compliance", &session, "en").await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn the_alert_list_shows_the_triage_state_of_each_row() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (word, language, shown) in [
        (json!("acknowledged"), "en", "Acknowledged"),
        (json!("closed"), "en", "Closed"),
        (json!("false_positive"), "en", "False positive"),
        (json!("false_positive"), "fr", "Faux positif"),
        (json!("<b>odd</b>\u{202e}"), "en", "unknown (&lt;b&gt;odd&lt;/b&gt;\u{fffd})"),
        (json!(null), "en", "New"),
        (json!(null), "fr", "Nouvelle"),
    ] {
        *rig.stub.state.folded.lock().map_err(|_| "poisoned")? = json!({ "triage_status": word });
        let page = page_in(&rig, "/alerts", &session, language).await?;
        assert_eq!(page.status, StatusCode::OK);
        let fresh = if language == "en" { "New" } else { "Nouvelle" };
        let cells: Vec<bool> = [shown, fresh]
            .iter()
            .map(|text| page.body.contains(&format!("<td>{text}</td><td>1</td></tr>")))
            .collect();
        assert_eq!(cells, [true, true], "{word}: {}", page.body);
        let rows = page.body.matches("<td>1</td></tr>").count();
        assert_eq!(page.body.matches("/alerts/").count(), rows, "{word}");
    }
    assert_eq!(triage_cell(Language::French, Some("x")), "inconnu (x)");
    Ok(())
}


#[test]
fn a_note_keeps_its_lines_and_names_what_the_cut_left_out() -> TestResult {
    let shown = |value: &str| text_lines(Language::English, value).into_string();
    assert_eq!(
        shown("one\r\n<script>x</script>\n\nfour\rfive\u{202e}\u{200f}"),
        "<div class=\"log\"><div>one<br></div><div>&lt;script&gt;x&lt;/script&gt;<br></div><div><br></div>\
         <div>four\u{fffd}five\u{fffd}\u{fffd}<br></div></div>"
    );
    let many = shown(&"x\n".repeat(MANY_LINES));
    assert_eq!(many.matches("<br>").count(), MAX_TEXT_LINES);
    let left = MANY_LINES * MACHINES as usize - MAX_TEXT_LINES * MACHINES as usize;
    assert!(
        many.ends_with(&format!("<div class=\"notice\">... [{left} characters omitted]</div>")),
        "{many}"
    );
    let wide = shown(&"y".repeat(MAX_TEXT_CHARS + MARKS));
    assert_eq!(wide.matches('y').count(), MAX_TEXT_CHARS);
    assert!(wide.contains("... [200 characters omitted]"));
    let split = shown(&format!(
        "{}\n{}",
        "y".repeat(MAX_TEXT_CHARS / MACHINES as usize),
        "y".repeat(MAX_TEXT_CHARS)
    ));
    assert_eq!(split.matches('y').count(), MAX_TEXT_CHARS - 1);
    assert!(split.contains("... [2049 characters omitted]"));
    let exact = shown(&"x\n".repeat(MAX_TEXT_LINES));
    assert!(!exact.contains("omitted") && !shown(&"y".repeat(MAX_TEXT_CHARS)).contains("omitted"));
    let french = text_lines(Language::French, &"y".repeat(MAX_TEXT_CHARS + 1)).into_string();
    assert!(french.contains("... [1 caractères omis]"));
    assert_eq!(shown(""), "<div class=\"log\"></div>");
    assert_eq!(description_text(Language::English, None).into_string(), "none");
    let marks = format!("e{}", "\u{301}".repeat(MARKS));
    assert_eq!(shown(&marks), format!("<div class=\"log\"><div>{marks}<br></div></div>"));
    Ok(())
}


#[tokio::test]
async fn the_note_of_an_alert_and_the_description_of_a_case_are_drawn_line_by_line() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    *rig.stub.state.triage.lock().map_err(|_| "poisoned")? = Some(json!({
        "status": "closed", "actor": "alice", "note": "first\n<i>second</i>", "updated_at": "2026-11-22T08:00:00Z", "version": 1
    }));
    let alert = page_in(&rig, &format!("/alerts/{}", id_of('a')), &session, "en").await?;
    assert!(
        alert.body.contains("<div>first<br></div><div>&lt;i&gt;second&lt;/i&gt;<br></div>"),
        "{}",
        alert.body
    );
    let case = page_in(&rig, "/cases/case-1", &session, "en").await?;
    assert!(
        case.body.contains("<div class=\"log\"><div>Initial description<br></div></div>"),
        "{}",
        case.body
    );
    Ok(())
}


fn pages_of(list: &[&str]) -> Vec<String> {
    list.iter().map(|page| (*page).to_owned()).collect()
}


/// The addresses of the bar in their order: the forms of the header that are neither the sign-out nor the language.
fn bar_of(body: &str) -> Vec<String> {
    body.split("</header>")
        .next()
        .unwrap_or("")
        .split("<form method=\"get\" action=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(str::to_owned)
        .collect()
}


#[tokio::test]
async fn a_hidden_link_leaves_the_bar_and_its_page_still_answers() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let every: Vec<String> = NAV.iter().map(|(path, _)| (*path).to_owned()).collect();
    let without: Vec<String> = every.iter().filter(|page| *page != "/terminal").cloned().collect();
    assert_eq!(bar_of(&page_in(&rig, "/alerts", &session, "en").await?.body), without);
    terminal_switched(&rig.state, true);
    assert_eq!(bar_of(&page_in(&rig, "/alerts", &session, "en").await?.body), every);
    rig.state.hidden_links.store(Arc::new(pages_of(&["/vulnerabilities", "/backups"])));
    let kept: Vec<String> = every
        .iter()
        .filter(|page| !["/vulnerabilities", "/backups"].contains(&page.as_str()))
        .cloned()
        .collect();
    assert_eq!(kept.len(), NAV.len() - MACHINES as usize);
    for path in ["/alerts", "/vulnerabilities", "/alerts/none", "/cases/case-1"] {
        assert_eq!(bar_of(&page_in(&rig, path, &session, "en").await?.body), kept, "{path}");
    }
    let hidden = page_in(&rig, "/vulnerabilities", &session, "en").await?;
    assert_eq!(hidden.status, StatusCode::OK);
    assert!(hidden.body.contains("lodash"));
    assert_eq!(menu_links(&[]).len(), NAV.len());
    Ok(())
}


#[tokio::test]
async fn only_a_403_on_an_absent_page_says_that_the_page_is_not_switched_on() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let (absent, forbidden) = (
        "This page is not switched on.",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    );
    let set_mode = |mode: Mode| -> TestResult {
        *rig.stub.state.mode.lock().map_err(|_| "poisoned")? = mode;
        Ok(())
    };
    rig.state.absent_pages.store(Arc::new(pages_of(&["/vulnerabilities"])));
    rig.state.hidden_links.store(Arc::new(pages_of(&["/vulnerabilities", "/compliance"])));
    set_mode(Mode::Status(StatusCode::FORBIDDEN))?;
    for (path, shown, other) in [
        ("/vulnerabilities", absent, forbidden),
        ("/vulnerabilities/host-1", absent, forbidden),
        ("/compliance", forbidden, absent),
        ("/alerts", forbidden, absent),
    ] {
        let page = page_in(&rig, path, &session, "en").await?;
        assert_eq!(page.status, StatusCode::FORBIDDEN, "{path}");
        assert!(page.body.contains(shown) && !page.body.contains(other), "{path}: {}", page.body);
    }
    let french = page_in(&rig, "/vulnerabilities", &session, "fr").await?;
    assert!(french.body.contains("Cette page n'est pas activée."));
    set_mode(Mode::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
    let broken = page_in(&rig, "/vulnerabilities", &session, "en").await?;
    assert_eq!(broken.status, StatusCode::BAD_GATEWAY);
    assert!(!broken.body.contains(absent));
    let (nobody, plain) = (fire(&rig, get("/vulnerabilities")).await?, fire(&rig, get("/alerts")).await?);
    assert_eq!(
        (nobody.status, location_of(&nobody), &nobody.body),
        (plain.status, location_of(&plain), &plain.body)
    );
    assert_eq!(location_of(&nobody).as_deref(), Some("/login"));
    Ok(())
}


#[test]
fn a_menu_setting_takes_at_most_32_known_addresses_each_once() -> TestResult {
    let check = |list: &[String]| match check_menu_pages("hidden_links", list) {
        Ok(()) => Ok("accepted"),
        Err(WebError::MenuPages("hidden_links", reason)) => Ok(reason),
        Err(other) => Err(other),
    };
    let unknown = "a page is not an address of the menu";
    let every: Vec<String> = NAV.iter().map(|(path, _)| (*path).to_owned()).collect();
    assert_eq!(check(&[])?, "accepted");
    assert_eq!(check(&every)?, "accepted");
    for bad in ["backups", "/backups/", "/Backups", "", "/nothing", "nav_backups"] {
        assert_eq!(check(&pages_of(&["/alerts", bad]))?, unknown, "{bad}");
    }
    assert_eq!(check(&pages_of(&["/alerts", "/cases", "/alerts"]))?, "a page is listed twice");
    assert_eq!(check(&vec!["/alerts".to_owned(); MAX_MENU_PAGES])?, "a page is listed twice");
    assert_eq!(check(&vec!["/alerts".to_owned(); MAX_MENU_PAGES + 1])?, "too many pages");
    Ok(())
}


#[tokio::test]
async fn hostile_text_in_a_state_a_note_and_a_name_stays_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let hostile = format!("<img src=x>{}\u{200f}", "\u{301}".repeat(MARKS));
    *rig.stub.state.folded.lock().map_err(|_| "poisoned")? = json!({ "triage_status": hostile, "host_name": hostile });
    *rig.stub.state.triage.lock().map_err(|_| "poisoned")? = Some(json!({
        "status": "closed", "actor": hostile, "note": hostile, "updated_at": hostile, "version": 1
    }));
    for path in ["/alerts".to_owned(), format!("/alerts/{}", id_of('a'))] {
        let page = page_in(&rig, &path, &session, "en").await?;
        assert_eq!(page.status, StatusCode::OK);
        let body = without_tokens(&page.body);
        assert!(
            body.contains("&lt;img src=x&gt;") && !body.contains("<img") && !body.contains('\u{200f}'),
            "{path}"
        );
    }
    Ok(())
}
