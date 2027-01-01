use super::host_flows::{api_router, doubles_of, full, harness_at, not_found, recorded, rig_with, Behaviour, Rules};
use super::workstation_flows::linux_all;
use crate::harness::{fire, get_with, login_body, menu, session_value, sign_in, without_tokens, Harness, Reply, Req, API_TIMEOUT, WALL_NOW};
use crate::stub::vuln_asset;
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::time::timeout;
use vuln_match::api::asset_view;
use vuln_match::eol::eol_findings;
use vuln_match::model::{AssetFindings, EolEntry, EolTable, FindingsPage, Package, StoredSystem};
use web_ui::api::{day_start, look_date, never_checked, system_cell, system_end};
use web_ui::client::client_tls;
use web_ui::model::{Language, SystemCell, SystemEnd, VulnAssetView};
use web_ui::pages::{platform_name, system_text, vuln_asset_page, MAX_FIELD_CHARS, PLATFORM_NAMES};


const SCANNED_MICROS: u64 = 1_699_952_400_000_000;


/// The day of the harness clock and its first second.
const TODAY: &str = "2023-11-14";


const TODAY_START: i64 = 1_699_920_000;


const DAY_SECONDS: i64 = 86_400;


const LONG: usize = 10_000;


const KNOWN_PLATFORMS: usize = 14;


const LANGUAGES: [&str; 2] = ["en", "fr"];


/// The answer of the real API for a machine without a finding.
fn answer_of(system: Option<(&str, &str, Option<&str>)>, scanned: bool) -> Result<Value, TestError> {
    let found = AssetFindings {
        scanned_micros: scanned.then_some(SCANNED_MICROS),
        system: system.map(|(platform, version, end)| StoredSystem {
            platform: platform.to_owned(),
            version: version.to_owned(),
            end_date: end.map(str::to_owned),
        }),
        page: FindingsPage {
            findings: Vec::new(),
            skipped: 0,
            next: None,
        },
    };
    Ok(serde_json::to_value(asset_view(&found).ok_or("a 404")?)?)
}


fn served(reply: Result<Value, TestError>) -> Behaviour {
    reply.map_or(Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR), |body| {
        Behaviour::Raw(body.to_string())
    })
}


fn each_case(asset: &str) -> Behaviour {
    match asset {
        "until" => served(answer_of(Some(("debian", "12", Some("2998-06-30"))), true)),
        "ended" => served(answer_of(Some(("debian", "11", Some("2020-08-31"))), true)),
        "nodate" => served(answer_of(Some(("fedora", "41", None)), true)),
        "nosystem" => served(answer_of(None, true)),
        "noscan" => served(answer_of(Some(("ubuntu", "24.04", Some("2999-05-31"))), false)),
        _ => not_found(asset),
    }
}


const CASES: [&str; 6] = ["until", "ended", "nodate", "nosystem", "noscan", "gone"];


/// The line of each case of `CASES`, English then French.
const LINES: [[&str; 6]; 2] = [
    [
        "<div>Debian 12, updates until 2998-06-30</div>",
        "<div>Debian 11, no more updates since 2020-08-31</div>",
        "<div>Fedora 41, end of updates not known</div>",
        "<div>system not known</div>",
        "<div>Ubuntu 24.04, updates until 2999-05-31</div>",
        "",
    ],
    [
        "<div>Debian 12, mises à jour jusqu'au 2998-06-30</div>",
        "<div>Debian 11, plus aucune mise à jour depuis le 2020-08-31</div>",
        "<div>Fedora 41, fin des mises à jour inconnue</div>",
        "<div>système inconnu</div>",
        "<div>Ubuntu 24.04, mises à jour jusqu'au 2999-05-31</div>",
        "",
    ],
];


const NEVER: [&str; 2] = ["never checked", "jamais vérifiée"];


const LAST: [&str; 2] = ["Last check: ", "Dernière vérification : "];


const CLEAN: [&str; 2] = ["No open finding.", "Aucune vulnérabilité ouverte."];


fn ids_of(hosts: &[&str]) -> Vec<String> {
    hosts.iter().map(|host| format!("name:agent:{host}")).collect()
}


fn rules(vulns: fn(&str) -> Behaviour) -> Rules {
    Rules {
        os: linux_all,
        vulns,
        more: false,
    }
}


/// The table row of one machine.
fn row_of<'a>(page: &'a str, host: &str) -> Result<&'a str, TestError> {
    let marker = format!("name%3Aagent%3A{host}\"");
    Ok(page.split("<tr>").find(|row| row.contains(&marker)).ok_or("no row")?)
}


async fn page_in(harness: &Harness, path: &str, session: &str, language: &str) -> Result<(StatusCode, String), TestError> {
    let request = Req {
        language: Some(language.to_owned()),
        ..get_with(path, session)
    };
    let reply = fire(harness, request).await?;
    Ok((reply.status, without_tokens(&reply.body)))
}


#[tokio::test]
async fn each_case_has_its_line_on_the_row_and_on_the_page_of_the_machine_in_both_languages() -> TestResult {
    let ids = ids_of(&CASES);
    let assets: Vec<&str> = ids.iter().map(String::as_str).collect();
    let rig = rig_with(&assets, full, &rules(each_case)).await?;
    rig.harness
        .state
        .workstations
        .store(Arc::new(CASES.iter().map(|host| (*host).to_owned()).collect()));
    let session = sign_in(&rig.harness).await?;
    for ((((language, lines), never), last), clean) in LANGUAGES.iter().zip(LINES).zip(NEVER).zip(LAST).zip(CLEAN) {
        let (status, table) = page_in(&rig.harness, "/workstations", &session, language).await?;
        assert_eq!(status, StatusCode::OK);
        for (host, line) in CASES.iter().zip(lines) {
            let row = row_of(&table, host)?;
            assert!(row.contains(&format!("<td>linux{line}</td>")), "{language} {host}: {row}");
            let unchecked = ["noscan", "gone"].contains(host);
            assert_eq!(row.contains(&format!("<td>{never}</td>")), unchecked, "{language} {host}: {row}");
            let (code, page) = page_in(&rig.harness, &format!("/vulnerabilities/{host}"), &session, language).await?;
            assert_eq!(code == StatusCode::NOT_FOUND, *host == "gone");
            assert!(page.contains(&format!("{host}</h1>{line}<div>{last}")), "{language} {host}: {page}");
            assert_eq!(
                page.contains(&format!("<div>{last}{never}</div>")),
                unchecked,
                "{language} {host}: {page}"
            );
            assert_eq!(page.contains(clean), !unchecked, "{language} {host}: {page}");
        }
    }
    let reads = recorded(&rig).iter().filter(|call| call.starts_with("vuln:")).count();
    assert_eq!(reads, CASES.len() * LANGUAGES.len() + CASES.len() * LANGUAGES.len());
    Ok(())
}


fn ends_today(_asset: &str) -> Behaviour {
    served(answer_of(Some(("debian", "11", Some(TODAY))), true))
}


#[tokio::test]
async fn the_last_day_itself_is_past_on_both_pages_by_the_day_of_the_server() -> TestResult {
    let to_come = "<div>Debian 11, updates until 2023-11-14</div>";
    let past = "<div>Debian 11, no more updates since 2023-11-14</div>";
    for (now, shown, other) in [
        (TODAY_START - DAY_SECONDS, to_come, past),
        (TODAY_START - 1, to_come, past),
        (TODAY_START, past, to_come),
        (TODAY_START + DAY_SECONDS - 1, past, to_come),
        (TODAY_START + DAY_SECONDS, past, to_come),
    ] {
        let doubles = doubles_of(&["name:agent:aaa"], full, &rules(ends_today));
        let harness = harness_at(api_router(doubles), now).await?;
        harness.state.workstations.store(Arc::new(vec!["aaa".to_owned()]));
        let session = sign_in(&harness).await?;
        for path in ["/workstations", "/vulnerabilities/aaa"] {
            let (status, page) = page_in(&harness, path, &session, "en").await?;
            assert_eq!(status, StatusCode::OK);
            assert!(page.contains(shown) && !page.contains(other), "{path} {now}: {page}");
        }
    }
    Ok(())
}


/// The page and the table of end dates of `vuln-match` say "past" on the same days.
#[test]
fn past_is_the_same_day_as_in_the_alert() -> TestResult {
    let end_date = OffsetDateTime::from_unix_timestamp(TODAY_START)?.date();
    let table = EolTable {
        checked: end_date,
        entries: vec![EolEntry {
            product: "debian".to_owned(),
            cycle: "11".to_owned(),
            end_date,
            source: "https://example.org".to_owned(),
        }],
    };
    let package = Package {
        ecosystem: "x".to_owned(),
        name: "debian".to_owned(),
        version: "11".to_owned(),
    };
    let raw = serde_json::value::to_raw_value(TODAY)?;
    for (now, past) in [
        (TODAY_START - 1, false),
        (TODAY_START, true),
        (WALL_NOW, true),
        (TODAY_START + DAY_SECONDS, true),
    ] {
        let today = OffsetDateTime::from_unix_timestamp(now)?.date();
        let told = !eol_findings(std::slice::from_ref(&package), &table, today).is_empty();
        let shown = system_end(Some(&raw), now);
        assert_eq!((told, shown == SystemEnd::Ended(TODAY.to_owned())), (past, past), "{now}");
        assert_eq!(shown == SystemEnd::Until(TODAY.to_owned()), !past, "{now}");
    }
    Ok(())
}


#[test]
fn only_a_plain_day_is_a_day() -> TestResult {
    assert_eq!(day_start(TODAY), Some(TODAY_START));
    for odd in [
        "",
        "2023-11-31",
        "2023-13-01",
        "23-11-14",
        "+2023-11-14",
        "-023-11-14",
        "10000-01-01",
        "2023-11-14 ",
        "2023-11-14T00:00:00Z",
        "2023-318",
        "2023-11-14\u{202e}",
    ] {
        assert_eq!(day_start(odd), None, "{odd}");
    }
    Ok(())
}


fn view_with(key: &str, value: Value) -> Result<VulnAssetView, TestError> {
    let mut reply = vuln_asset(vec![], 0, false);
    reply.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), value);
    Ok(serde_json::from_str(&reply.to_string())?)
}


fn line_of(system: Value) -> Result<Option<String>, TestError> {
    Ok(system_text(
        Language::English,
        &system_cell(view_with("system", system)?.system.as_deref(), WALL_NOW),
    ))
}


#[test]
fn an_odd_or_missing_field_costs_its_own_words_and_never_the_machine() -> TestResult {
    let unknown = Some("system not known".to_owned());
    for system in [
        json!(null),
        json!(1),
        json!("debian 12"),
        json!([]),
        json!({}),
        json!({"platform": "debian"}),
        json!({"version": "12"}),
        json!({"platform": 1, "version": "12"}),
        json!({"platform": "debian", "version": 1}),
        json!({"platform": "", "version": "12"}),
        json!({"platform": "debian", "version": ""}),
    ] {
        assert_eq!(line_of(system.clone())?, unknown, "{system}");
        let view = view_with("system", system.clone())?;
        let page = vuln_asset_page(
            Language::English,
            menu("t"),
            "host-1",
            &view,
            look_date(view.scanned_at.as_deref(), WALL_NOW),
            &system_cell(view.system.as_deref(), WALL_NOW),
        )
        .into_string();
        assert!(
            page.contains("host-1</h1><div>system not known</div>") && page.contains("No open finding."),
            "{page}"
        );
    }
    let no_end = Some("Debian 12, end of updates not known".to_owned());
    for end in [
        json!(null),
        json!(1),
        json!({}),
        json!("soon"),
        json!("2028-06-31"),
        json!("<b>2028-06-30</b>"),
    ] {
        let system = json!({"platform": "debian", "version": "12", "end_of_updates": end});
        assert_eq!(line_of(system)?, no_end, "{end}");
    }
    let more = json!({"platform": "debian", "version": "12", "end_of_updates": "2028-06-30", "later": [1]});
    assert_eq!(line_of(more)?.as_deref(), Some("Debian 12, updates until 2028-06-30"));
    assert_eq!(system_text(Language::English, &SystemCell::Absent), None);
    Ok(())
}


#[test]
fn never_checked_needs_a_system_no_date_and_nothing_found_skipped_or_cut() -> TestResult {
    let unscanned = |key: &str, value: Value| -> Result<bool, TestError> {
        let mut reply = answer_of(Some(("debian", "12", None)), false)?;
        reply.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), value);
        Ok(never_checked(&serde_json::from_value(reply)?))
    };
    let finding = crate::stub::vuln_item(&crate::stub::vuln_good("a"));
    assert!(unscanned("skipped", json!(0))?);
    for (key, value) in [
        ("skipped", json!(1)),
        ("truncated", json!(true)),
        ("items", json!([finding])),
        ("scanned_at", json!("odd")),
        ("system", json!(null)),
    ] {
        assert!(!unscanned(key, value)?, "{key}");
    }
    Ok(())
}


fn hostile_system(_asset: &str) -> Behaviour {
    let mut reply = vuln_asset(vec![], 0, false);
    let system = json!({"platform": "<script>alert(1)</script>\u{202e}{date}", "version": "v".repeat(LONG), "end_of_updates": "2029-05-31"});
    match reply.get_mut("system") {
        Some(place) => {
            *place = system;
            Behaviour::Raw(reply.to_string())
        }
        None => Behaviour::Status(StatusCode::INTERNAL_SERVER_ERROR),
    }
}


#[tokio::test]
async fn the_text_of_the_machine_is_escaped_and_cut_on_both_pages() -> TestResult {
    let rig = rig_with(&["name:agent:aaa"], full, &rules(hostile_system)).await?;
    rig.harness.state.workstations.store(Arc::new(vec!["aaa".to_owned()]));
    let session = sign_in(&rig.harness).await?;
    let kept = "v".repeat(MAX_FIELD_CHARS - "<script>alert(1)</script>?{date} ".len());
    let omitted = LONG - kept.len();
    let shown = format!("<div>&lt;script&gt;alert(1)&lt;/script&gt;\u{fffd}{{date}} {kept}... [{omitted} omitted], updates until 2029-05-31</div>");
    for path in ["/workstations", "/vulnerabilities/aaa"] {
        let (status, page) = page_in(&rig.harness, path, &session, "en").await?;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains(&shown), "{path}: {page}");
        assert!(!page.contains("<script>alert") && !page.contains('\u{202e}'), "{path}");
    }
    Ok(())
}


#[test]
fn a_known_platform_has_its_written_name_and_any_other_stays_as_sent() -> TestResult {
    assert_eq!(PLATFORM_NAMES.len(), KNOWN_PLATFORMS);
    for (platform, name) in [
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("fedora", "Fedora"),
        ("rocky", "Rocky Linux"),
        ("nixos", "nixos"),
        ("Ubuntu", "Ubuntu"),
        ("rock", "rock"),
    ] {
        assert_eq!(platform_name(platform), name);
    }
    Ok(())
}


/// The stub of this crate answers with the very fields of the real API.
#[test]
fn the_stub_answers_like_the_real_api() -> TestResult {
    let real = answer_of(Some(("ubuntu", "24.04", Some("2029-05-31"))), true)?;
    assert_eq!(vuln_asset(vec![], 0, false), real);
    Ok(())
}


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-web-ui");


const HANG_GUARD: Duration = Duration::from_secs(120);


/// The shipped program, killed and reaped when the test ends.
pub struct Shipped(Child);


impl Drop for Shipped {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill().and_then(|()| self.0.wait().map(drop)) {
            tracing::warn!(%error, "the test child was already gone");
        }
    }
}


/// The address in the `serving` line of the log, and the reader that keeps the log open.
fn address_in(mut log: BufReader<ChildStdout>) -> Result<(String, BufReader<ChildStdout>), String> {
    let line = log
        .by_ref()
        .lines()
        .map_while(Result::ok)
        .find(|line| line.contains("\"serving\""))
        .ok_or("the child ended before it served")?;
    let json: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
    let address = json.pointer("/fields/address").and_then(Value::as_str).ok_or("no address")?;
    Ok((address.to_owned(), log))
}


/// The shipped program over a stub API, signed in: its own process, settings file and clock.
pub struct Program {
    _child: Shipped,
    _log: BufReader<ChildStdout>,
    _dir: TempDir,
    client: reqwest::Client,
    address: String,
    session: String,
}


pub async fn start_program(router: Router, workstations: &[&str]) -> Result<Program, TestError> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let api = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, router).await });
    let dir = tempdir()?;
    let file = dir.path().join("web-ui.yaml");
    std::fs::write(
        &file,
        format!(
            "listen: 127.0.0.1:0\napi:\n  base_url: http://{api}/\n  timeout_seconds: {API_TIMEOUT}\naudit_file: {}\nworkstations: [{}]\n",
            dir.path().join("audit.log").display(),
            workstations.join(", ")
        ),
    )?;
    let mut child = Shipped(
        Command::new(PROGRAM)
            .arg(&file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    );
    let output = BufReader::new(child.0.stdout.take().ok_or("no stdout")?);
    let (address, log) = timeout(HANG_GUARD, tokio::task::spawn_blocking(move || address_in(output))).await???;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let login = client
        .post(format!("http://{address}/login"))
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(login_body("abc", "alice", "secret"))
        .send()
        .await?;
    let answer = Reply {
        status: login.status(),
        headers: login.headers().clone(),
        body: login.text().await?,
    };
    let session = format!("__Host-ostyr_session={}", session_value(&answer)?);
    Ok(Program {
        _child: child,
        _log: log,
        _dir: dir,
        client,
        address,
        session,
    })
}


pub async fn read_page(program: &Program, path: &str, language: &str) -> Result<String, TestError> {
    let reply = program
        .client
        .get(format!("http://{}{path}", program.address))
        .header("cookie", &program.session)
        .header("accept-language", language)
        .send()
        .await?;
    Ok(reply.text().await?)
}


#[tokio::test]
async fn the_shipped_program_shows_the_systems() -> TestResult {
    let ids = ids_of(&CASES);
    let assets: Vec<&str> = ids.iter().map(String::as_str).collect();
    let program = start_program(api_router(doubles_of(&assets, full, &rules(each_case))), &CASES).await?;
    for (language, lines) in LANGUAGES.iter().zip(LINES) {
        let table = read_page(&program, "/workstations", language).await?;
        for (host, line) in CASES.iter().zip(lines) {
            assert!(
                row_of(&table, host)?.contains(&format!("<td>linux{line}</td>")),
                "{language} {host}: {table}"
            );
            let page = read_page(&program, &format!("/vulnerabilities/{host}"), language).await?;
            assert!(page.contains(&format!("{host}</h1>{line}<div>")), "{language} {host}: {page}");
        }
    }
    Ok(())
}
