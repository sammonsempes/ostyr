use super::host_flows::{harness_at, login_handler};
use crate::harness::{fire, get, get_with, location_of, sign_in, without_tokens, Harness, Reply, Req, WALL_NOW};
use crate::stub::asset;
use crate::types::{TestError, TestResult};
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, PoisonError};
use web_ui::api::MAX_OUTCOME_BYTES;
use web_ui::api::{read_software, MAX_BODY_BYTES, MAX_SOFTWARE_PROGRAMS, MAX_SOFTWARE_UPDATES};
use web_ui::model::Language;
use web_ui::pages::{software_age, MAX_FIELD_CHARS, SOFTWARE_FAILURES, SOFTWARE_REFUSALS};
use web_ui::strings::MISSING_TEXT;


const PRODUCER: &str = include_str!("../../../platform/src/software_list.rs");


const PAGE: &str = "/machines/pc01/software";


const RUN: &str = "2026-12-28T07:05:09Z";


const RUN_SHOWN: &str = "<div>List of 2026-12-28 07:05:09 UTC.</div>";


const LATER: &str = "2026-12-29T01:02:03Z";


const NOT_SENT: &str = "<div>This machine has not sent its list yet, or not in the last 8 days.</div>";


const NOTHING: &str = "Nothing to update";


const NO_LINE: &str = "<div>No line of this list can be shown.</div>";


const UNREADABLE: &str = "Unreadable row.";


const ALTERED: &str = "(not the exact text, do not copy it)";


const UNDEPLOYED: &str = "Ostyr cannot deploy this name";


const HINT: &str =
    "On Windows, check the name with `winget show --id &lt;name&gt; --exact` before you deploy it: an installer chooses what it writes here.";


const LONGEST: usize = 256;


const LONGEST_AGENT: usize = 64;


const TWO: usize = 2;


const HOUR: u64 = 3_600;


const DAY: u64 = 86_400;


const MONTH_DAYS: u64 = 30;


const MANY_LINES: u64 = 5_001;


/// Bytes of a name with which 5 000 programs come just under the largest reply.
const WIDE_NAME: usize = 155;


/// The API of one test: one answer for the software, and every request but the sign-in written down.
struct Api {
    calls: Mutex<Vec<String>>,
    answer: Mutex<(StatusCode, String)>,
    assets: Vec<Value>,
}


struct SoftwareRig {
    harness: Harness,
    session: String,
    api: Arc<Api>,
}


async fn serve(State(api): State<Arc<Api>>, uri: Uri) -> Response {
    api.calls.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    match uri.path() {
        path if path.ends_with("/software") => api.answer.lock().unwrap_or_else(PoisonError::into_inner).clone().into_response(),
        "/assets" => json!({"items": api.assets, "next_cursor": null}).to_string().into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}


async fn rig_with(assets: Vec<Value>) -> Result<SoftwareRig, TestError> {
    let api = Arc::new(Api {
        calls: Mutex::new(Vec::new()),
        answer: Mutex::new((StatusCode::OK, String::new())),
        assets,
    });
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .fallback(serve)
        .with_state(api.clone());
    let harness = harness_at(router, WALL_NOW).await?;
    Ok(SoftwareRig {
        session: sign_in(&harness).await?,
        harness,
        api,
    })
}


async fn rig() -> Result<SoftwareRig, TestError> {
    rig_with(Vec::new()).await
}


fn plant(rig: &SoftwareRig, status: StatusCode, body: &str) {
    *rig.api.answer.lock().unwrap_or_else(PoisonError::into_inner) = (status, body.to_owned());
}


fn taken(rig: &SoftwareRig) -> Vec<String> {
    std::mem::take(&mut *rig.api.calls.lock().unwrap_or_else(PoisonError::into_inner))
}


async fn open(rig: &SoftwareRig, path: &str) -> Result<Reply, TestError> {
    fire(&rig.harness, get_with(path, &rig.session)).await
}


/// The page of one reply, its tokens taken out.
async fn shown(rig: &SoftwareRig, reply: &Value) -> Result<String, TestError> {
    plant(rig, StatusCode::OK, &reply.to_string());
    let page = open(rig, PAGE).await?;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    Ok(without_tokens(&page.body))
}


fn reply(programs: Value, updates: Value) -> Value {
    json!({"agent": "pc01", "programs": programs, "updates": updates})
}


fn program(name: &str, version: &str) -> Value {
    json!({"name": name, "architecture": "amd64", "version": version, "refused_by_deploy": false})
}


fn update(name: &str, version: &str, candidate: &str, security: Value) -> Value {
    json!({"name": name, "version": version, "candidate": candidate, "security": security, "refused_by_deploy": false})
}


fn list(items: &[Value]) -> Value {
    json!({
        "run_at": RUN, "newest_failed": null, "newest_failed_at": null,
        "skipped": 0, "truncated": 0, "missing": 0, "refused": 0, "items": items
    })
}


fn refusal(word: &str) -> Value {
    json!({"refused": word, "newest_failed": null, "newest_failed_at": null})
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


/// The part of the updates, then the part of the programs.
fn parts(page: &str) -> Result<(&str, &str), TestError> {
    let (_, both) = page.split_once("<h2>Updates offered</h2>").ok_or("no updates")?;
    Ok(both.split_once("<h2>Programs</h2>").ok_or("no programs")?)
}


#[tokio::test]
async fn both_tables_come_from_one_reply_with_the_exact_texts() -> TestResult {
    let rig = rig().await?;
    let programs = list(&[program("zlib1g", "1:1.3.dfsg-3.1ubuntu2"), program("Bash", "5.2.21-2ubuntu4")]);
    let updates = list(&[
        update("openssl", "3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", json!(true)),
        update("curl", "8.5.0-2", "8.5.0-3", json!(false)),
        update("Mozilla.Firefox", "120.0", "121.0", json!(null)),
    ]);
    let page = shown(&rig, &reply(programs, updates)).await?;
    assert_eq!(taken(&rig), ["/agents/pc01/software"]);
    let (offered, installed) = parts(&page)?;
    assert!(page.contains("<h1>Software of one machine: pc01</h1>"), "{page}");
    assert!(
        offered.contains(
            "<thead><tr><th>Name</th><th>Installed version</th><th>Offered version, the one to write in the deployments file</th>\
             <th>Security update</th></tr></thead><tbody>\
             <tr><td>curl</td><td>8.5.0-2</td><td>8.5.0-3</td><td>no</td></tr>\
             <tr><td>Mozilla.Firefox</td><td>120.0</td><td>121.0</td><td>not known by winget</td></tr>\
             <tr><td>openssl</td><td>3.0.13-0ubuntu3.4</td><td>3.0.13-0ubuntu3.5</td><td>yes</td></tr></tbody>"
        ),
        "{offered}"
    );
    assert!(
        installed.contains(
            "<thead><tr><th>Name</th><th>Version, installed already</th></tr></thead><tbody>\
             <tr><td>Bash</td><td>5.2.21-2ubuntu4</td></tr><tr><td>zlib1g</td><td>1:1.3.dfsg-3.1ubuntu2</td></tr></tbody>"
        ),
        "{installed}"
    );
    assert!(offered.contains(RUN_SHOWN) && installed.contains(RUN_SHOWN), "{page}");
    assert!(!offered.contains("winget show") && installed.contains(HINT), "{page}");
    assert!(installed.find(HINT) < installed.find("<table>"), "{installed}");
    assert!(
        !page.contains(ALTERED) && !page.contains("<script") && !page.contains("class=\"notice\""),
        "{page}"
    );
    Ok(())
}


#[tokio::test]
async fn no_run_an_empty_list_and_a_list_are_three_answers_for_each_kind() -> TestResult {
    let rig = rig().await?;
    let nobody = shown(&rig, &reply(json!(null), json!(null))).await?;
    let empty = shown(&rig, &reply(list(&[]), list(&[]))).await?;
    let (offered, installed) = parts(&nobody)?;
    assert!(offered.contains(NOT_SENT) && installed.contains(NOT_SENT), "{nobody}");
    assert!(
        !nobody.contains("<table>") && !nobody.contains(NOTHING) && !nobody.contains("List of"),
        "{nobody}"
    );
    let (no_update, no_program) = parts(&empty)?;
    assert!(
        no_update.contains(&format!("{RUN_SHOWN}<div>{NOTHING} at that date.</div>")),
        "{no_update}"
    );
    assert!(no_program.contains(NO_LINE) && !no_program.contains(NOTHING), "{no_program}");
    assert!(!empty.contains("<table>") && !empty.contains("has not sent"), "{empty}");
    let mixed = shown(&rig, &reply(list(&[program("bash", "5")]), json!(null))).await?;
    let (missing, there) = parts(&mixed)?;
    assert!(
        missing.contains(NOT_SENT) && there.contains("<td>bash</td>") && !there.contains(NOT_SENT),
        "{mixed}"
    );
    Ok(())
}


#[tokio::test]
async fn a_list_that_is_refused_says_why_and_how_many_lines_it_has() -> TestResult {
    let rig = rig().await?;
    for (word, count, line) in [
        ("too_many", json!(MANY_LINES), "This list has too many lines to be shown (5001 lines)."),
        ("too_large", json!(1), "This list is too large to be shown (1 line)."),
        ("not_read", json!(null), "This list was not read: the store holds too many events."),
        ("no_complete_run", json!(null), "No complete list came in the last 8 days."),
        ("<b>later</b>", json!(null), "This list cannot be shown, for an unknown reason."),
    ] {
        let refused = with(&refusal(word), "count", count);
        let shown_line = format!("<div class=\"notice\">{line}</div>");
        let programs = shown(&rig, &reply(refused.clone(), json!(null))).await?;
        let updates = shown(&rig, &reply(json!(null), refused)).await?;
        assert!(parts(&programs)?.1.contains(&shown_line), "{word}: {programs}");
        assert!(parts(&updates)?.0.contains(&shown_line), "{word}: {updates}");
        assert_eq!(programs.matches(NOT_SENT).count(), 1, "{word}: {programs}");
        assert!(!programs.contains("<table>") && !programs.contains("later"), "{word}: {programs}");
    }
    let plain = shown(&rig, &reply(refusal("too_many"), json!(null))).await?;
    assert!(plain.contains("This list has too many lines to be shown.<"), "{plain}");
    Ok(())
}


#[tokio::test]
async fn a_newer_run_that_is_not_shown_has_its_word_and_both_dates() -> TestResult {
    let rig = rig().await?;
    let longest = "w".repeat(MAX_OUTCOME_BYTES);
    let too_long = "w".repeat(MAX_OUTCOME_BYTES + 1);
    for (word, told) in [
        ("apt_2_failed", "apt_2_failed"),
        ("moved", "its date was refused"),
        ("empty", "it names no program at all"),
        ("other", "unknown reason"),
        ("<b>", "unknown reason"),
        ("Failed", "unknown reason"),
        ("", "unknown reason"),
        (longest.as_str(), longest.as_str()),
        (too_long.as_str(), "unknown reason"),
    ] {
        let line = format!("<div class=\"notice\">A newer list, of 2026-12-29 01:02:03 UTC, is not shown: {told}.</div>");
        let failed = |base: &Value| with(&with(base, "newest_failed", json!(word)), "newest_failed_at", json!(LATER));
        let page = shown(&rig, &reply(failed(&refusal("no_complete_run")), failed(&list(&[])))).await?;
        let (offered, installed) = parts(&page)?;
        assert!(offered.starts_with(&format!("{line}{RUN_SHOWN}")), "{word}: {offered}");
        assert!(
            installed.starts_with(&format!("{line}<div class=\"notice\">No complete list came")),
            "{word}: {installed}"
        );
    }
    let undated = with(&list(&[]), "newest_failed", json!("timeout"));
    for date in [json!(null), json!("<i>soon</i>")] {
        let page = shown(&rig, &reply(json!(null), with(&undated, "newest_failed_at", date))).await?;
        assert!(page.contains("A newer list, of unknown, is not shown: timeout."), "{page}");
        assert!(!page.contains("soon"), "{page}");
    }
    Ok(())
}


#[tokio::test]
async fn what_is_not_in_the_table_is_counted_above_it_and_takes_the_promise_away() -> TestResult {
    let rig = rig().await?;
    for (key, one, two) in [
        (
            "skipped",
            "The machine could not read 1 line of this list in full.",
            "The machine could not read 2 lines of this list in full.",
        ),
        (
            "truncated",
            "The machine left out 1 line, at its own limit.",
            "The machine left out 2 lines, at its own limit.",
        ),
        (
            "missing",
            "1 line of this list is missing: still on its way, or lost.",
            "2 lines of this list are missing: still on their way, or lost.",
        ),
        (
            "refused",
            "1 line was left out: its text is not one a package manager writes.",
            "2 lines were left out: their text is not one a package manager writes.",
        ),
    ] {
        for (count, line) in [(1, one), (TWO, two)] {
            let programs = with(&list(&[program("bash", "5")]), key, json!(count));
            let page = shown(&rig, &reply(programs, with(&list(&[]), key, json!(count)))).await?;
            let (offered, installed) = parts(&page)?;
            let notice = format!("<div class=\"notice\">{line}</div>");
            assert!(
                installed.contains(&notice) && installed.find(&notice) < installed.find("<table>"),
                "{key}: {page}"
            );
            assert!(
                offered.contains(&format!("{notice}{NO_LINE}")) && !offered.contains(NOTHING),
                "{key}: {page}"
            );
            assert_eq!(page.matches("class=\"notice\"").count(), TWO, "{key}: {page}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn the_age_of_the_package_lists_is_said_beside_nothing_to_update() -> TestResult {
    let rig = rig().await?;
    let aged = with(&list(&[]), "lists_age_seconds", json!(MONTH_DAYS * DAY));
    let page = shown(&rig, &reply(json!(null), aged)).await?;
    let line = format!("<div>The package lists of the machine were 30 days old at that date.</div><div>{NOTHING} at that date.</div>");
    assert!(page.contains(&line), "{page}");
    for (seconds, told) in [
        (HOUR - 1, "0 hours"),
        (HOUR, "1 hour"),
        (DAY + DAY - 1, "47 hours"),
        (DAY + DAY, "2 days"),
    ] {
        let shown_age = format!("The package lists of the machine were {told} old at that date.");
        assert_eq!(software_age(Language::English, seconds), shown_age);
    }
    Ok(())
}


#[tokio::test]
async fn only_a_name_that_is_refused_is_marked_and_no_name_is_called_deployable() -> TestResult {
    let rig = rig().await?;
    let refused = with(&program("ARP\\Machine\\X64\\Foo", "1.0"), "refused_by_deploy", json!(true));
    let offered = with(&update("bad name", "1", "2", json!(null)), "refused_by_deploy", json!(true));
    let page = shown(&rig, &reply(list(&[refused, program("vim", "9")]), list(&[offered]))).await?;
    let mark = format!("<div class=\"notice\">{UNDEPLOYED} in this version</div></td>");
    assert!(page.contains(&format!("<td>ARP\\Machine\\X64\\Foo{mark}<td>1.0</td>")), "{page}");
    assert!(page.contains(&format!("<td>bad name{mark}<td>1</td><td>2</td>")), "{page}");
    assert!(page.contains("<tr><td>vim</td><td>9</td></tr>"), "{page}");
    assert_eq!(page.matches(UNDEPLOYED).count(), TWO, "{page}");
    let accepted = shown(
        &rig,
        &reply(list(&[program("vim", "9")]), list(&[update("vim", "9", "10", json!(false))])),
    )
    .await?;
    for body in [&page, &accepted] {
        assert!(!body.to_lowercase().contains("deployable"), "{body}");
    }
    assert!(!accepted.contains(UNDEPLOYED), "{accepted}");
    Ok(())
}


#[tokio::test]
async fn a_text_that_is_not_shown_whole_and_plain_is_marked_as_not_exact() -> TestResult {
    let rig = rig().await?;
    let whole = "n".repeat(LONGEST);
    let cut = "n".repeat(LONGEST + 1);
    let cut_shown = format!("{whole}... [1 omitted]");
    assert_eq!(MAX_FIELD_CHARS, LONGEST);
    for (value, visible, exact) in [
        ("<b>", "&lt;b&gt;", true),
        (whole.as_str(), whole.as_str(), true),
        (cut.as_str(), cut_shown.as_str(), false),
        ("fire\u{202e}xof", "fire\u{fffd}xof", false),
        ("fire\u{3164}fox", "fire\u{fffd}fox", false),
        ("fire  fox", "fire\u{fffd}\u{fffd}fox", false),
        ("fire\u{fffd}fox", "fire\u{fffd}fox", false),
        ("fir\u{435}fox", "fir\u{435}fox", false),
    ] {
        let mark = if exact {
            String::new()
        } else {
            format!(" <span class=\"notice\">{ALTERED}</span>")
        };
        let cell = format!("<td>{visible}{mark}</td>");
        let updates = list(&[update(value, value, value, json!(true))]);
        let page = shown(&rig, &reply(list(&[program(value, value)]), updates)).await?;
        assert!(page.contains(&format!("<tr>{cell}{cell}{cell}<td>yes</td></tr>")), "{value}: {page}");
        assert!(page.contains(&format!("<tr>{cell}{cell}</tr>")), "{value}: {page}");
        assert!(
            !page.contains("<b>") && !page.contains('\u{202e}') && !page.contains('\u{3164}'),
            "{page}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn an_unreadable_line_hides_no_other_and_an_unknown_version_is_said() -> TestResult {
    let rig = rig().await?;
    let good = program("bash", "5");
    let programs = list(&[
        with(&good, "version", json!(null)),
        json!(1),
        without(&good, "version"),
        without(&good, "refused_by_deploy"),
        with(&good, "name", json!("")),
        with(&good, "version", json!("")),
        with(&good, "candidate", json!("6")),
    ]);
    let offered = update("curl", "1", "2", json!(true));
    let updates = list(&[without(&offered, "candidate"), with(&offered, "candidate", json!("")), offered.clone()]);
    let page = shown(&rig, &reply(programs, updates)).await?;
    let (new, old) = parts(&page)?;
    assert_eq!(
        old.matches(&format!("<tr><td colspan=\"2\">{UNREADABLE}</td></tr>")).count(),
        TWO + TWO + TWO,
        "{old}"
    );
    assert!(old.contains("<tr><td>bash</td><td>not known</td></tr>"), "{old}");
    assert_eq!(
        new.matches(&format!("<tr><td colspan=\"4\">{UNREADABLE}</td></tr>")).count(),
        TWO,
        "{new}"
    );
    assert!(new.contains("<tr><td>curl</td><td>1</td><td>2</td><td>yes</td></tr>"), "{new}");
    Ok(())
}


#[tokio::test]
async fn a_reply_of_another_shape_is_the_page_of_a_platform_that_does_not_answer() -> TestResult {
    let rig = rig().await?;
    let none = reply(json!(null), json!(null));
    let empty = list(&[]);
    let mut bad: Vec<Value> = ["programs", "updates", "agent"].iter().map(|key| without(&none, key)).collect();
    bad.extend([
        json!([]),
        with(&none, "agent", json!("pc02")),
        with(&none, "programs", json!("<b>marker</b>")),
    ]);
    bad.extend(
        ["run_at", "skipped", "truncated", "missing", "refused"]
            .iter()
            .map(|key| reply(without(&empty, key), json!(null))),
    );
    bad.push(reply(json!(null), with(&empty, "refused", json!("too_many"))));
    bad.push(reply(with(&refusal("too_many"), "refused", json!(1)), json!(null)));
    bad.push(reply(list(&vec![json!(0); MAX_SOFTWARE_PROGRAMS + 1]), json!(null)));
    bad.push(reply(json!(null), list(&vec![json!(0); MAX_SOFTWARE_UPDATES + 1])));
    for body in bad {
        plant(&rig, StatusCode::OK, &body.to_string());
        let page = open(&rig, PAGE).await?;
        assert_eq!(page.status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(!page.body.contains("marker"), "{}", page.body);
    }
    let most = reply(list(&vec![json!(0); MAX_SOFTWARE_PROGRAMS]), list(&vec![json!(0); MAX_SOFTWARE_UPDATES]));
    let page = shown(&rig, &most).await?;
    assert_eq!(page.matches(UNREADABLE).count(), MAX_SOFTWARE_PROGRAMS + MAX_SOFTWARE_UPDATES);
    Ok(())
}


#[tokio::test]
async fn a_refusal_of_the_platform_has_its_usual_page() -> TestResult {
    let rig = rig().await?;
    for (answered, expected) in [
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND),
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::BAD_GATEWAY),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
    ] {
        plant(&rig, answered, "{\"error\":{\"code\":\"marker\",\"message\":\"marker\"}}");
        let page = open(&rig, PAGE).await?;
        assert_eq!(page.status, expected, "{answered}");
        assert!(!page.body.contains("marker") && !page.body.contains("<h2>"), "{answered}: {}", page.body);
        assert!(page.body.contains("Home"), "{answered}: {}", page.body);
    }
    plant(&rig, StatusCode::UNAUTHORIZED, "");
    assert_eq!(location_of(&open(&rig, PAGE).await?).as_deref(), Some("/login"));
    assert_eq!(location_of(&open(&rig, PAGE).await?).as_deref(), Some("/login"));
    let anonymous = fire(&rig.harness, get(PAGE)).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn an_id_outside_the_grammar_of_the_agents_is_a_missing_page_without_a_call() -> TestResult {
    let rig = rig().await?;
    let long = "a".repeat(LONGEST_AGENT + 1);
    for id in ["pc.01", "..%2Fx", "a%20b", "%3Cb%3E", "p%C3%A9", "pc01%00", long.as_str()] {
        let page = open(&rig, &format!("/machines/{id}/software")).await?;
        assert_eq!(page.status, StatusCode::NOT_FOUND, "{id}");
    }
    assert!(taken(&rig).is_empty());
    let longest = "a".repeat(LONGEST_AGENT);
    let machine = with(&reply(json!(null), json!(null)), "agent", json!(longest));
    plant(&rig, StatusCode::OK, &machine.to_string());
    let found = open(&rig, &format!("/machines/{longest}/software?tenant=b&agent=pc02")).await?;
    assert_eq!(found.status, StatusCode::OK, "{}", found.body);
    assert_eq!(taken(&rig), [format!("/agents/{longest}/software")]);
    Ok(())
}


/// The platform answers the same for a machine nobody has and for one of another tenant: the page adds nothing.
#[tokio::test]
async fn an_unknown_machine_is_a_page_that_only_differs_by_its_id() -> TestResult {
    let rig = rig().await?;
    let mut pages = Vec::new();
    for agent in ["other-tenant", "nobody"] {
        plant(
            &rig,
            StatusCode::OK,
            &with(&reply(json!(null), json!(null)), "agent", json!(agent)).to_string(),
        );
        let page = open(&rig, &format!("/machines/{agent}/software")).await?;
        assert_eq!(page.status, StatusCode::OK, "{agent}");
        assert_eq!(page.body.matches(NOT_SENT).count(), TWO, "{}", page.body);
        pages.push(without_tokens(&page.body).replace(agent, "ID"));
    }
    assert_eq!(pages.first(), pages.last());
    Ok(())
}


#[tokio::test]
async fn the_link_of_each_row_leads_to_its_own_machine() -> TestResult {
    let agents = ["pc01", "pc02", "pc03"];
    let machines: Vec<Value> = agents
        .iter()
        .map(|agent| format!("name:agent:{agent}"))
        .chain(["serial:no-agent".to_owned(), "name:agent:a.b".to_owned()])
        .map(|id| asset(&id, "workstation"))
        .collect();
    let rig = rig_with(machines).await?;
    for path in ["/hosts", "/workstations"] {
        let page = open(&rig, path).await?.body;
        assert!(page.contains("<th>Software</th>"), "{path}: {page}");
        for agent in agents {
            let marker = format!("name%3Aagent%3A{agent}\"");
            let row = page.split("<tr>").find(|row| row.contains(&marker)).ok_or("no row")?;
            let link = format!(
                "<td><form method=\"get\" action=\"/machines/{agent}/software\" class=\"go\"><button type=\"submit\">Software</button></form></td>"
            );
            assert!(row.contains(&link), "{path} {agent}: {row}");
        }
        assert_eq!(page.matches("/software\"").count(), agents.len(), "{path}: {page}");
    }
    Ok(())
}


#[tokio::test]
async fn five_thousand_programs_with_the_longest_names_are_all_shown() -> TestResult {
    let rig = rig().await?;
    let named = |width: usize| -> Vec<Value> {
        (0..MAX_SOFTWARE_PROGRAMS)
            .map(|index| json!({"name": format!("{index:<>width$}"), "version": "1.0", "refused_by_deploy": false}))
            .collect()
    };
    let largest = reply(list(&named(WIDE_NAME)), json!(null)).to_string();
    assert!(
        (MAX_BODY_BYTES - MAX_SOFTWARE_PROGRAMS..=MAX_BODY_BYTES).contains(&largest.len()),
        "{}",
        largest.len()
    );
    plant(&rig, StatusCode::OK, &largest);
    let page = open(&rig, PAGE).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body.matches("<td>1.0</td>").count(), MAX_SOFTWARE_PROGRAMS);
    plant(&rig, StatusCode::OK, &reply(list(&named(LONGEST)), json!(null)).to_string());
    assert_eq!(open(&rig, PAGE).await?.status, StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test]
async fn every_text_of_the_page_is_in_french_too() -> TestResult {
    let rig = rig().await?;
    let counted = ["skipped", "truncated", "missing", "refused"]
        .iter()
        .fold(list(&[]), |base, key| with(&base, key, json!(TWO)));
    let late = with(&with(&counted, "newest_failed", json!("moved")), "lists_age_seconds", json!(DAY));
    let refused = with(&program("\u{202e}", "1"), "refused_by_deploy", json!(true));
    let filled = reply(
        list(&[refused, with(&program("a", "1"), "version", json!(null))]),
        list(&[update("a", "1", "2", json!(null))]),
    );
    for (body, words) in [
        (
            reply(json!(null), late),
            vec![
                "Cette machine n'a pas encore envoyé sa liste",
                "sa date a été refusée",
                "avaient 24 heures",
                "2 lignes de cette liste manquent",
                "Aucune ligne de cette liste",
            ],
        ),
        (
            filled,
            vec![
                "Logiciels d'une machine: pc01",
                "Version proposée, celle à écrire dans le fichier des déploiements",
                "winget ne le dit pas",
                "ne le copiez pas",
                "Ostyr ne peut pas déployer ce nom",
                "Sous Windows, vérifiez le nom",
                "Liste du 2026-12-28 07:05:09 UTC.",
                "inconnue",
            ],
        ),
        (
            reply(with(&refusal("too_large"), "count", json!(MANY_LINES)), list(&[])),
            vec![
                "Cette liste est trop grande pour être affichée (5001 lignes).",
                "Rien à mettre à jour à cette date.",
            ],
        ),
    ] {
        plant(&rig, StatusCode::OK, &body.to_string());
        let request = Req {
            language: Some("fr".to_owned()),
            ..get_with(PAGE, &rig.session)
        };
        let page = fire(&rig.harness, request).await?.body.replace("&#39;", "'");
        for word in words {
            assert!(page.contains(word), "{word}: {page}");
        }
        assert!(!page.contains(MISSING_TEXT), "{page}");
    }
    Ok(())
}


#[test]
fn the_double_answers_like_the_platform() -> TestResult {
    let flat: String = PRODUCER
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("///") && !line.starts_with("#["))
        .collect();
    for line in [
        "pub const SOFTWARE_LIST_PATH: &str = \"/agents/{agent}/software\";",
        "pub const MAX_PROGRAMS: usize = 5_000;",
        "pub const MAX_UPDATES: usize = 1_000;",
        "pub const MAX_OUTCOME_BYTES: usize = 64;",
        "pub const MAX_REPLY_BYTES: usize = 1_048_576;",
        "pub struct ProgramItem {pub name: String,pub architecture: Option<String>,pub version: Option<String>,pub refused_by_deploy: bool,}",
        "pub struct UpdateItem {pub name: String,pub architecture: Option<String>,pub version: Option<String>,pub candidate: String,\
         pub security: Option<bool>,pub refused_by_deploy: bool,}",
        "pub struct SoftwareList {pub source: Option<&'static str>,pub run_at: String,pub newest_failed: Option<String>,\
         pub newest_failed_at: Option<String>,pub lists_age_seconds: Option<u64>,pub skipped: u64,pub truncated: u64,pub missing: u64,\
         pub refused: usize,pub items: Vec<ListedItem>,}",
        "pub struct SoftwareRefusal {pub refused: &'static str,pub count: Option<u64>,pub newest_failed: Option<String>,\
         pub newest_failed_at: Option<String>,}",
        "pub struct SoftwareView {pub agent: String,pub programs: Option<SoftwareAnswer>,pub updates: Option<SoftwareAnswer>,}",
    ] {
        assert!(flat.contains(line), "{line}");
    }
    let words = |prefix: &str| -> Vec<&str> {
        PRODUCER
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .filter_map(|line| line.split('"').nth(1))
            .collect()
    };
    let sorted = |mut found: Vec<&'static str>| {
        found.sort_unstable();
        found
    };
    assert_eq!(
        sorted(words("pub const REFUSED_")),
        sorted(SOFTWARE_REFUSALS.map(|(word, _)| word).to_vec())
    );
    assert_eq!(
        sorted(words("pub const FAILED_")),
        sorted(SOFTWARE_FAILURES.map(|(word, _)| word).to_vec())
    );
    assert!(read_software(reply(json!(null), json!(null)).to_string().as_bytes(), "pc01").is_ok());
    Ok(())
}
