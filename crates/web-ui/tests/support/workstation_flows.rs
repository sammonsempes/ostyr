use super::host_flows::{cells, forbidden, full, not_found, plain_rules, recorded, rig, rig_with, Ask, Behaviour, Rig, Rules, SEEN_TEXT};
use crate::harness::{fire, get_with, location_of, menu, sign_in, WALL_NOW};
use crate::stub::{asset_detail, attribute, vuln_asset, vuln_good, vuln_item};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::time::Instant;
use web_ui::api::{
    disk_reads, os_of, series_path, vuln_cell, HOSTS_DEADLINE, HOST_WINDOWS_MOUNT, OS_ATTRIBUTE, WINDOWS_DISK_FREE_READ, WINDOWS_DISK_LIMIT_READ,
    WORKSTATION_CALLS_PER_ROW,
};
use web_ui::error::MAX_WORKSTATIONS;
use web_ui::model::{
    AssetDetailView, HostCell, HostOs, HostRow, HostSeen, HostVersion, Language, LookDate, SystemCell, VulnAssetView, VulnCell, WorkstationRow,
    WorkstationsView,
};
use web_ui::pages::{host_os_text, vuln_cell_text, workstations_page};


const TWO: usize = 2;


const LOOK: LookDate = LookDate::Recent(1_699_952_400);


/// The first cell of a Linux host whose vulnerability answer names its system.
const LINUX: &str = "linux<div>Ubuntu 24.04, updates until 2029-05-31</div>";


const SKIPPED: u64 = 3;


const FIVE: u64 = 5;


const HALF_USED: f64 = 500.0;


const FS_TOTAL: f64 = 1000.0;


const NEW_TS: u64 = 1_699_999_920;


const WINDOWS_PERCENT: &str = "50%";


const LATE: &str = "n/a (too slow)";


const THREE_ROWS: usize = 3;


const LEFT_BEHIND: &str = "n/a (access denied)";


fn detail_with(id: &str, os: Option<&str>) -> Behaviour {
    let attributes = os.iter().map(|value| attribute(OS_ATTRIBUTE, value)).collect();
    Behaviour::Raw(asset_detail(id, attributes, false).to_string())
}


pub fn os_by_name(id: &str) -> Behaviour {
    detail_with(id, Some(if id.ends_with("bbb") { "windows" } else { "linux" }))
}


pub fn os_hostile(id: &str) -> Behaviour {
    detail_with(id, Some("<script>alert(1)</script>"))
}


pub fn os_missing(id: &str) -> Behaviour {
    detail_with(id, None)
}


pub fn os_garbage(_id: &str) -> Behaviour {
    Behaviour::Raw("not json".to_owned())
}


pub fn os_wrong_id(_id: &str) -> Behaviour {
    detail_with("name:agent:other", Some("linux"))
}


pub fn os_forbidden(_id: &str) -> Behaviour {
    Behaviour::Status(StatusCode::FORBIDDEN)
}


pub fn os_unauthorised(_id: &str) -> Behaviour {
    Behaviour::Status(StatusCode::UNAUTHORIZED)
}


pub fn two_open(asset: &str) -> Behaviour {
    Behaviour::Raw(vuln_asset(vec![vuln_item(&vuln_good(asset)), vuln_item(&vuln_good(asset))], 0, false).to_string())
}


fn cut_and_skipped(asset: &str) -> Behaviour {
    Behaviour::Raw(vuln_asset(vec![vuln_item(&vuln_good(asset))], SKIPPED as u32, true).to_string())
}


fn only_skipped(_asset: &str) -> Behaviour {
    Behaviour::Raw(vuln_asset(vec![], SKIPPED as u32, false).to_string())
}


fn empty_ok(_asset: &str) -> Behaviour {
    Behaviour::Raw(vuln_asset(vec![], 0, false).to_string())
}


fn vuln_garbage(_asset: &str) -> Behaviour {
    Behaviour::Raw(json!({"items": [true], "skipped": 0, "truncated": false}).to_string())
}


fn vuln_forbidden(_asset: &str) -> Behaviour {
    Behaviour::Status(StatusCode::FORBIDDEN)
}


fn vuln_unauthorised(_asset: &str) -> Behaviour {
    Behaviour::Status(StatusCode::UNAUTHORIZED)
}


fn desk_full(ask: &Ask) -> Behaviour {
    match (ask.windows, ask.metric.as_str()) {
        (true, "system.filesystem.limit") => Behaviour::Points(vec![(NEW_TS, FS_TOTAL)]),
        (true, "system.filesystem.free") => Behaviour::Points(vec![(NEW_TS, HALF_USED)]),
        _ => full(ask),
    }
}


fn rules(os: fn(&str) -> Behaviour, vulns: fn(&str) -> Behaviour) -> Rules {
    Rules { os, vulns, more: false }
}


fn list(ids: &[&str]) -> Arc<Vec<String>> {
    Arc::new(ids.iter().map(|id| (*id).to_owned()).collect())
}


async fn page_of(rig: &Rig, path: &str, listed: &[&str]) -> Result<(StatusCode, String), TestError> {
    rig.harness.state.workstations.store(list(listed));
    let session = sign_in(&rig.harness).await?;
    let reply = fire(&rig.harness, get_with(path, &session)).await?;
    Ok((reply.status, reply.body))
}


async fn workstations_body(rig: &Rig, listed: &[&str]) -> Result<String, TestError> {
    let (status, body) = page_of(rig, "/workstations", listed).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    Ok(body)
}


fn row(os: &str, seen: &str, cpu: &str, memory: &str, disk: &str, vulns: &str) -> String {
    format!("<td>{os}</td>{}<td>{vulns}</td>", cells(seen, cpu, memory, disk))
}


#[tokio::test]
async fn only_the_listed_hosts_show_with_their_cells_and_hosts_still_lists_all() -> TestResult {
    let assets = ["name:agent:aaa", "name:agent:bbb", "name:agent:srv", "serial:abc"];
    let rig = rig_with(&assets, desk_full, &rules(os_by_name, two_open)).await?;
    let body = workstations_body(&rig, &["aaa", "bbb"]).await?;
    assert!(body.contains("action=\"/workstations\""), "{body}");
    assert!(
        body.contains("<th>System drive in use</th>") && body.contains("<th>Open vulnerabilities</th>"),
        "{body}"
    );
    assert!(body.contains(&row(LINUX, SEEN_TEXT, "30%", "75%", "0%", "2")), "{body}");
    assert!(
        body.contains(&row("windows", SEEN_TEXT, "5%", "50%", WINDOWS_PERCENT, "n/a (not scanned)")),
        "{body}"
    );
    assert!(!body.contains("name%3Aagent%3Asrv") && !body.contains("serial"), "{body}");
    let calls = recorded(&rig);
    assert_eq!(calls.len(), WORKSTATION_CALLS_PER_ROW * TWO - TWO + 1, "{calls:?}");
    assert!(calls.iter().any(|call| call.contains("label=mountpoint%3DC%3A%5C")), "{calls:?}");
    assert!(
        calls.iter().any(|call| call == "vuln:aaa") && !calls.iter().any(|call| call == "vuln:bbb"),
        "{calls:?}"
    );
    assert!(calls.iter().all(|call| !call.contains("srv")), "{calls:?}");
    let session = sign_in(&rig.harness).await?;
    let hosts = fire(&rig.harness, get_with("/hosts", &session)).await?;
    assert!(
        hosts.body.contains("name%3Aagent%3Asrv") && hosts.body.contains("name%3Aagent%3Aaaa"),
        "{}",
        hosts.body
    );
    Ok(())
}


#[tokio::test]
async fn a_full_row_costs_exactly_seven_reads_for_each_listed_linux_host() -> TestResult {
    let ids: Vec<String> = (0..MAX_WORKSTATIONS).map(|index| format!("name:agent:pc{index}")).collect();
    let borrowed: Vec<&str> = ids.iter().map(String::as_str).collect();
    let rig = rig_with(&borrowed, full, &rules(os_by_name, two_open)).await?;
    let listed: Vec<String> = (0..MAX_WORKSTATIONS).map(|index| format!("pc{index}")).collect();
    let listed_refs: Vec<&str> = listed.iter().map(String::as_str).collect();
    let body = workstations_body(&rig, &listed_refs).await?;
    assert_eq!(recorded(&rig).len(), WORKSTATION_CALLS_PER_ROW * MAX_WORKSTATIONS);
    assert_eq!(body.matches(&format!("<td>{LINUX}</td>")).count(), MAX_WORKSTATIONS);
    Ok(())
}


fn held_on_bbb(ask: &Ask) -> Behaviour {
    match ask.host.as_deref() {
        Some("bbb") => Behaviour::Hold,
        _ => full(ask),
    }
}


#[tokio::test(start_paused = true)]
async fn the_deadline_stops_every_read_including_the_vulnerability_read() -> TestResult {
    let rig = rig_with(
        &["name:agent:aaa", "name:agent:bbb", "name:agent:ccc"],
        held_on_bbb,
        &rules(linux_all, two_open),
    )
    .await?;
    rig.harness.state.workstations.store(list(&["aaa", "bbb", "ccc"]));
    let session = sign_in(&rig.harness).await?;
    let started = Instant::now();
    let reply = fire(&rig.harness, get_with("/workstations", &session)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(started.elapsed(), HOSTS_DEADLINE);
    assert!(reply.body.contains(&row(LINUX, SEEN_TEXT, "30%", "75%", "0%", "2")), "{}", reply.body);
    let late = |os: &str| row(os, SEEN_TEXT, LATE, LATE, LATE, LATE);
    assert!(reply.body.contains(&late("linux")) && reply.body.contains(&late(LATE)), "{}", reply.body);
    assert_eq!(recorded(&rig).len(), WORKSTATION_CALLS_PER_ROW + TWO, "{:?}", recorded(&rig));
    Ok(())
}


pub fn linux_all(id: &str) -> Behaviour {
    detail_with(id, Some("linux"))
}


#[tokio::test]
async fn a_403_on_the_vulnerability_read_leaves_the_metric_cells_filled() -> TestResult {
    let rig = rig_with(&["name:agent:aaa", "name:agent:ccc"], full, &rules(linux_all, vuln_forbidden)).await?;
    let body = workstations_body(&rig, &["aaa", "ccc"]).await?;
    assert!(body.contains(&row("linux", SEEN_TEXT, "30%", "75%", "0%", LEFT_BEHIND)), "{body}");
    assert!(body.contains(&row("linux", SEEN_TEXT, "5%", "50%", "75%", LEFT_BEHIND)), "{body}");
    let calls = recorded(&rig);
    assert_eq!(calls.iter().filter(|call| call.starts_with("vuln:")).count(), 1, "{calls:?}");
    assert_eq!(calls.len(), WORKSTATION_CALLS_PER_ROW + WORKSTATION_CALLS_PER_ROW - 1, "{calls:?}");
    Ok(())
}


#[tokio::test]
async fn a_403_on_the_vulnerability_read_holds_it_for_every_later_row() -> TestResult {
    let rig = rig_with(
        &["name:agent:aaa", "name:agent:bbb", "name:agent:ccc"],
        full,
        &rules(linux_all, vuln_forbidden),
    )
    .await?;
    let body = workstations_body(&rig, &["aaa", "bbb", "ccc"]).await?;
    assert_eq!(body.matches(&format!("<td>{LEFT_BEHIND}</td><td><form")).count(), THREE_ROWS, "{body}");
    let calls = recorded(&rig);
    assert_eq!(calls.iter().filter(|call| call.starts_with("vuln:")).count(), 1, "{calls:?}");
    Ok(())
}


#[tokio::test]
async fn a_403_on_the_metrics_also_stops_the_os_read_so_later_vulnerability_cells_fail_closed() -> TestResult {
    let rig = rig_with(
        &["name:agent:aaa", "name:agent:bbb", "name:agent:ccc"],
        forbidden,
        &rules(linux_all, two_open),
    )
    .await?;
    let body = workstations_body(&rig, &["aaa", "bbb", "ccc"]).await?;
    assert_eq!(body.matches("<td>2</td>").count(), 1, "{body}");
    assert_eq!(
        body.matches(&format!("<td>{LEFT_BEHIND}</td><td><form")).count(),
        THREE_ROWS - 1,
        "{body}"
    );
    let calls = recorded(&rig);
    assert_eq!(calls.iter().filter(|call| call.starts_with("vuln:")).count(), 1, "{calls:?}");
    Ok(())
}


#[tokio::test]
async fn a_403_on_the_metrics_leaves_the_vulnerability_read_alone() -> TestResult {
    let rig = rig_with(&["name:agent:aaa"], forbidden, &rules(linux_all, two_open)).await?;
    let body = workstations_body(&rig, &["aaa"]).await?;
    assert!(
        body.contains(&row(LINUX, SEEN_TEXT, LEFT_BEHIND, LEFT_BEHIND, LEFT_BEHIND, "2")),
        "{body}"
    );
    Ok(())
}


#[tokio::test]
async fn a_machine_the_api_does_not_know_is_never_checked_and_never_a_zero_or_none_open() -> TestResult {
    let rig = rig_with(&["name:agent:aaa", "name:agent:bbb"], desk_full, &rules(os_by_name, not_found)).await?;
    let body = workstations_body(&rig, &["aaa", "bbb"]).await?;
    assert!(
        body.contains("<td>never checked</td>") && !body.contains("none open") && body.contains("<td>n/a (not scanned)</td>"),
        "{body}"
    );
    assert!(!body.contains("<td>0</td>"), "{body}");
    let empty = rig_with(&["name:agent:aaa"], full, &rules(linux_all, empty_ok)).await?;
    assert!(workstations_body(&empty, &["aaa"])
        .await?
        .contains("<td>none open (checked 2023-11-14T09:00:00Z)</td>"));
    Ok(())
}


#[tokio::test]
async fn a_cut_or_skipped_vulnerability_answer_is_named() -> TestResult {
    let cut = rig_with(&["name:agent:aaa"], full, &rules(linux_all, cut_and_skipped)).await?;
    assert!(workstations_body(&cut, &["aaa"]).await?.contains("<td>1+ (3 skipped)</td>"));
    let skipped = rig_with(&["name:agent:aaa"], full, &rules(linux_all, only_skipped)).await?;
    assert!(workstations_body(&skipped, &["aaa"]).await?.contains("<td>0 (3 skipped)</td>"));
    let garbage = rig_with(&["name:agent:aaa"], full, &rules(linux_all, vuln_garbage)).await?;
    assert!(workstations_body(&garbage, &["aaa"]).await?.contains("<td>n/a (too much data)</td>"));
    Ok(())
}


#[tokio::test]
async fn a_hostile_os_attribute_is_escaped_and_reads_as_unscanned() -> TestResult {
    let rig = rig_with(&["name:agent:aaa"], full, &rules(os_hostile, two_open)).await?;
    let body = workstations_body(&rig, &["aaa"]).await?;
    assert!(!body.contains("<script>alert"), "{body}");
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{body}");
    assert!(body.contains("<td>n/a (unknown system)</td><td>n/a (not scanned)</td>"), "{body}");
    assert_eq!(recorded(&rig).len(), WORKSTATION_CALLS_PER_ROW - TWO - 1);
    Ok(())
}


#[tokio::test]
async fn an_absent_os_is_n_a_and_never_a_percentage() -> TestResult {
    let rig = rig_with(&["name:agent:aaa"], full, &rules(os_missing, two_open)).await?;
    let body = workstations_body(&rig, &["aaa"]).await?;
    assert!(
        body.contains(&row("n/a", SEEN_TEXT, "30%", "75%", "n/a (unknown system)", "n/a (not scanned)")),
        "{body}"
    );
    Ok(())
}


#[tokio::test]
async fn an_unreadable_os_reply_is_a_fixed_word_and_the_metrics_still_read() -> TestResult {
    for rule in [os_garbage as fn(&str) -> Behaviour, os_wrong_id] {
        let rig = rig_with(&["name:agent:aaa"], full, &rules(rule, two_open)).await?;
        let body = workstations_body(&rig, &["aaa"]).await?;
        assert!(
            body.contains(&row(
                "n/a (too much data)",
                SEEN_TEXT,
                "30%",
                "75%",
                "n/a (too much data)",
                "n/a (too much data)"
            )),
            "{body}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_403_on_the_os_read_stops_every_further_read() -> TestResult {
    let rig = rig_with(&["name:agent:aaa", "name:agent:ccc"], full, &rules(os_forbidden, two_open)).await?;
    let body = workstations_body(&rig, &["aaa", "ccc"]).await?;
    assert_eq!(
        body.matches(&row(LEFT_BEHIND, SEEN_TEXT, LEFT_BEHIND, LEFT_BEHIND, LEFT_BEHIND, LEFT_BEHIND))
            .count(),
        TWO,
        "{body}"
    );
    assert_eq!(recorded(&rig).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_401_on_the_os_or_the_vulnerability_read_ends_the_session() -> TestResult {
    for rules_pair in [rules(os_unauthorised, two_open), rules(linux_all, vuln_unauthorised)] {
        let rig = rig_with(&["name:agent:aaa"], full, &rules_pair).await?;
        rig.harness.state.workstations.store(list(&["aaa"]));
        let session = sign_in(&rig.harness).await?;
        let reply = fire(&rig.harness, get_with("/workstations", &session)).await?;
        assert_eq!(location_of(&reply).as_deref(), Some("/login"));
    }
    Ok(())
}


#[tokio::test]
async fn a_listed_id_that_the_vulnerability_route_refuses_makes_no_call() -> TestResult {
    let rig = rig_with(&["name:agent:-pc"], full, &rules(linux_all, two_open)).await?;
    let body = workstations_body(&rig, &["-pc"]).await?;
    assert!(body.contains("<td>n/a (too much data)</td>"), "{body}");
    assert!(recorded(&rig).iter().all(|call| !call.starts_with("vuln:")));
    Ok(())
}


#[tokio::test]
async fn an_empty_list_reads_nothing_and_a_refused_list_is_the_forbidden_page() -> TestResult {
    let rig = rig(&["name:agent:aaa"], full).await?;
    let body = workstations_body(&rig, &[]).await?;
    assert!(body.contains("No workstation among the assets read"), "{body}");
    assert!(recorded(&rig).is_empty());
    let refused = rig_with(&["refused"], full, &plain_rules()).await?;
    let (status, _) = page_of(&refused, "/workstations", &["aaa"]).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn a_second_asset_page_is_named_on_both_pages() -> TestResult {
    let more = Rules { more: true, ..plain_rules() };
    let rig = rig_with(&["name:agent:aaa"], full, &more).await?;
    for path in ["/hosts", "/workstations"] {
        let (status, body) = page_of(&rig, path, &["aaa"]).await?;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("This page does not show all your machines."), "{path} {body}");
    }
    let whole = rig_with(&["name:agent:aaa"], full, &plain_rules()).await?;
    for path in ["/hosts", "/workstations"] {
        let (_, body) = page_of(&whole, path, &["aaa"]).await?;
        assert!(!body.contains("This page does not show all your machines."), "{path} {body}");
    }
    Ok(())
}


#[tokio::test]
async fn the_nav_links_the_page_and_the_french_page_has_its_words() -> TestResult {
    let rig = rig_with(&["name:agent:aaa"], full, &rules(linux_all, two_open)).await?;
    rig.harness.state.workstations.store(list(&["aaa"]));
    let session = sign_in(&rig.harness).await?;
    let assets = fire(&rig.harness, get_with("/assets", &session)).await?;
    assert!(
        assets.body.contains("action=\"/workstations\"") && assets.body.contains("Workstations"),
        "{}",
        assets.body
    );
    let mut request = get_with("/workstations", &session);
    request.language = Some("fr".to_owned());
    let reply = fire(&rig.harness, request).await?;
    assert!(
        reply.body.contains("Postes") && reply.body.contains("Vulnérabilités ouvertes"),
        "{}",
        reply.body
    );
    Ok(())
}


#[test]
fn the_pure_rules_decide_the_os_the_drive_and_the_vulnerability_cell() -> TestResult {
    let detail = |value: Option<&str>| -> Result<AssetDetailView, TestError> {
        let attributes = value
            .iter()
            .map(|text| attribute(OS_ATTRIBUTE, text))
            .chain([attribute("other", "linux")])
            .collect();
        Ok(serde_json::from_value(asset_detail("x", attributes, false))?)
    };
    assert_eq!(os_of(&detail(Some("linux"))?), HostOs::Linux);
    assert_eq!(os_of(&detail(Some("windows"))?), HostOs::Windows);
    assert_eq!(os_of(&detail(Some("plan9"))?), HostOs::Other("plan9".to_owned()));
    assert_eq!(os_of(&detail(None)?), HostOs::Unknown);
    assert!(disk_reads(&HostOs::Linux).is_some());
    assert!(
        matches!(disk_reads(&HostOs::Windows), Some((limit, free)) if limit.mount == Some(HOST_WINDOWS_MOUNT) && free.mount == Some(HOST_WINDOWS_MOUNT))
    );
    assert!([HostOs::Other("x".to_owned()), HostOs::Unknown, HostOs::Failed("busy")]
        .iter()
        .all(|os| disk_reads(os).is_none()));
    assert_eq!(WINDOWS_DISK_LIMIT_READ.metric, "system.filesystem.limit");
    assert_eq!(WINDOWS_DISK_FREE_READ.metric, "system.filesystem.free");
    assert!(series_path(&WINDOWS_DISK_LIMIT_READ, "a", u64::from(u32::MAX)).contains("label=mountpoint%3DC%3A%5C"));
    let view = |items: usize, skipped: u32, truncated: bool| -> Result<VulnAssetView, TestError> {
        let listed: Vec<Value> = (0..items).map(|_| vuln_item(&vuln_good("a"))).collect();
        Ok(serde_json::from_value(vuln_asset(listed, skipped, truncated))?)
    };
    assert_eq!(vuln_cell(&view(0, 0, false)?, WALL_NOW), VulnCell::Empty(LOOK));
    assert_eq!(
        vuln_cell(&view(0, 0, true)?, WALL_NOW),
        VulnCell::Open {
            count: 0,
            truncated: true,
            skipped: 0,
            look: LOOK,
        }
    );
    assert_eq!(
        vuln_cell(&view(0, 1, false)?, WALL_NOW),
        VulnCell::Open {
            count: 0,
            truncated: false,
            skipped: 1,
            look: LOOK,
        }
    );
    assert_eq!(
        vuln_cell(&view(TWO, 0, false)?, WALL_NOW),
        VulnCell::Open {
            count: TWO as u64,
            truncated: false,
            skipped: 0,
            look: LOOK,
        }
    );
    Ok(())
}


#[test]
fn the_page_text_covers_every_cell_kind() -> TestResult {
    let english = Language::English;
    assert_eq!(host_os_text(english, &HostOs::Linux), "linux");
    assert_eq!(host_os_text(english, &HostOs::Windows), "windows");
    assert_eq!(host_os_text(english, &HostOs::Unknown), "n/a");
    assert_eq!(host_os_text(english, &HostOs::Failed("busy")), "n/a (busy)");
    assert!(!host_os_text(english, &HostOs::Other("a\u{202e}b".to_owned())).contains('\u{202e}'));
    assert_eq!(
        vuln_cell_text(
            english,
            &VulnCell::Open {
                count: FIVE,
                truncated: true,
                skipped: 0,
                look: LOOK,
            }
        ),
        "5+"
    );
    assert_eq!(vuln_cell_text(english, &VulnCell::NotScanned), "n/a (not scanned)");
    assert_eq!(vuln_cell_text(english, &VulnCell::Failed("busy")), "n/a (busy)");
    let unreadable = WorkstationRow {
        row: HostRow {
            id: "a\u{202e}b".to_owned(),
            seen: HostSeen::Missing,
            version: HostVersion::Missing,
            cpu: HostCell::Missing,
            memory: HostCell::Missing,
            disk: HostCell::Missing,
        },
        os: HostOs::Unknown,
        system: SystemCell::Unknown,
        vulns: VulnCell::NeverChecked,
    };
    let view = WorkstationsView {
        rows: vec![unreadable],
        more: false,
        silent: false,
        left_out: 0,
    };
    let page = workstations_page(english, menu("tok"), &view).into_string();
    assert!(page.contains("Unreadable asset.") && !page.contains("a\u{202e}b"), "{page}");
    Ok(())
}
