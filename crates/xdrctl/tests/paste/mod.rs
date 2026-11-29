use super::{alerts_stub, store_alerts_session, ASSET_COUNTS, ASSET_SERVER_PREFIX, CASE_SUMMARY, FAILURE, FIRST_PAGE, STATUS_OK, SUCCESS};
use crate::support::{invoke, offline_args, Outcome, TestError, TestResult};
use std::cell::RefCell;
use tempfile::tempdir;
use xdrctl::assets::id_segment;
use xdrctl::paste::{paste_decode, paste_form};


const PREFIX: &str = "https://example.test";


const ASCII_MAX: u8 = 0x7F;


const ALERT_HOST_COLUMN: usize = 3;


const ALERT_USER_COLUMN: usize = 4;


const LEASE_HOSTNAME_COLUMN: usize = 2;


const REFUSED_CASES: usize = 5;


const HOSTILE_VALUES: [&str; 6] = ["x';id;'", "~root", "$(id)", "`id`", "a b", "a%41"];


const NAME_VALUES: [&str; 4] = ["$(id)", "x';id;'", "~root", "a%41"];


const DECODE_REFUSED: &str = "%FF";


const FINGERPRINT_CHARS: usize = 64;


const GRC_SHOW_BODY: &str = "{\"framework\":\"iso\",\"version\":2,\"generated\":\"g\",\"counts\":{\"compliant\":1,\"partially_compliant\":2,\"non_compliant\":3,\"not_assessable\":4},\"controls\":[],\"gaps\":[],\"plan\":[]}";


const SOURCES: [(&str, &str); 19] = [
    ("alerts.rs", include_str!("../../src/alerts.rs")),
    ("assets.rs", include_str!("../../src/assets.rs")),
    ("cases.rs", include_str!("../../src/cases.rs")),
    ("certs.rs", include_str!("../../src/certs.rs")),
    ("cli.rs", include_str!("../../src/cli.rs")),
    ("commands.rs", include_str!("../../src/commands.rs")),
    ("compliance.rs", include_str!("../../src/compliance.rs")),
    ("dhcp.rs", include_str!("../../src/dhcp.rs")),
    ("groups.rs", include_str!("../../src/groups.rs")),
    ("oncall.rs", include_str!("../../src/oncall.rs")),
    ("paste.rs", include_str!("../../src/paste.rs")),
    ("posture.rs", include_str!("../../src/posture.rs")),
    ("reports.rs", include_str!("../../src/reports.rs")),
    ("risk.rs", include_str!("../../src/risk.rs")),
    ("session.rs", include_str!("../../src/session.rs")),
    ("vulns.rs", include_str!("../../src/vulns.rs")),
    ("model.rs", include_str!("../../src/model.rs")),
    ("http.rs", include_str!("../../src/http.rs")),
    ("error.rs", include_str!("../../src/error.rs")),
];


const HELPERS: [&str; 10] = [
    "printable",
    "shown",
    "shown_if",
    "optional",
    "optional_time",
    "dns_text",
    "key_text",
    "asset_text_id",
    "account_text",
    "next_cursor_line",
];


const PINNED_CALL_SITES: [(&str, &str, usize); 30] = [
    ("alerts.rs", "printable", 11),
    ("alerts.rs", "next_cursor_line", 1),
    ("assets.rs", "printable", 9),
    ("assets.rs", "next_cursor_line", 1),
    ("cases.rs", "printable", 8),
    ("cases.rs", "optional", 6),
    ("cases.rs", "next_cursor_line", 1),
    ("certs.rs", "shown", 18),
    ("certs.rs", "dns_text", 2),
    ("certs.rs", "key_text", 2),
    ("certs.rs", "next_cursor_line", 1),
    ("cli.rs", "printable", 1),
    ("commands.rs", "printable", 5),
    ("compliance.rs", "shown", 4),
    ("compliance.rs", "shown_if", 1),
    ("compliance.rs", "asset_text_id", 1),
    ("compliance.rs", "next_cursor_line", 1),
    ("dhcp.rs", "shown", 3),
    ("dhcp.rs", "shown_if", 2),
    ("groups.rs", "shown", 7),
    ("oncall.rs", "shown", 7),
    ("oncall.rs", "optional_time", 4),
    ("posture.rs", "shown", 9),
    ("posture.rs", "account_text", 1),
    ("posture.rs", "next_cursor_line", 1),
    ("reports.rs", "printable", 1),
    ("reports.rs", "shown", 8),
    ("risk.rs", "printable", 2),
    ("vulns.rs", "printable", 7),
    ("vulns.rs", "next_cursor_line", 1),
];


fn static_text(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}


fn run(words: &[&str], body: &'static str) -> Result<(Outcome, Vec<String>), TestError> {
    let dir = tempdir()?;
    store_alerts_session(dir.path())?;
    let seen = RefCell::new(Vec::new());
    let outcome = invoke(&offline_args(dir.path(), words), "", &alerts_stub(&seen, STATUS_OK, body))?;
    let urls = seen.borrow().clone();
    Ok((outcome, urls))
}


fn url(path: &str) -> String {
    format!("{PREFIX}{path} Some(\"tok\")")
}


fn cell(text: &str, row: usize, column: usize) -> Result<String, TestError> {
    Ok(text
        .lines()
        .nth(row)
        .and_then(|line| line.split('\t').nth(column))
        .ok_or("no such cell")?
        .to_owned())
}


fn inert(printed: &str) -> bool {
    !printed.is_empty() && !printed.starts_with(['-', '~']) && printed.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._%-".contains(&byte))
}


fn vuln_page(asset: &str, cursor: &str) -> &'static str {
    static_text(format!(
        "{{\"items\":[{{\"asset\":\"{asset}\",\"ecosystem\":\"npm\",\"package\":\"p\",\"record_id\":\"CVE-1\",\"installed_version\":\"1\",\
         \"fixed_version\":null,\"cvss\":1.0,\"epss\":0.1,\"kev\":false,\"priority\":1,\"first_seen\":\"a\",\"last_seen\":\"b\"}}],\
         \"skipped\":0,\"next_cursor\":{cursor}}}"
    ))
}


fn asset_page(id: &str, cursor: &str) -> &'static str {
    static_text(format!(
        "{{\"items\":[{{\"id\":\"{id}\",\"kind\":\"host\",\"lifecycle\":\"active\",\"version\":4,{ASSET_COUNTS}}}],\"next_cursor\":{cursor}}}"
    ))
}


fn risk_page(kind: &str, id: &str) -> &'static str {
    static_text(format!(
        "{{\"computed_at\":1780000000,\"alerts_read\":7,\"informational\":2,\"refused\":{{}},\"truncated\":null,\
         \"entities\":[{{\"kind\":\"{kind}\",\"id\":\"{id}\",\"value\":80,\"contributions_used\":4,\"contributions_dropped\":1}}]}}"
    ))
}


fn alert_page(id: &str, host: &str, cursor: &str) -> &'static str {
    static_text(
        FIRST_PAGE
            .replace("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", id)
            .replace("srv1", host)
            .replace("\"abc_-=\"", cursor),
    )
}


fn single_alert(page: &str) -> Result<&'static str, TestError> {
    let parsed: serde_json::Value = serde_json::from_str(page)?;
    Ok(static_text(parsed.pointer("/items/0").ok_or("no item")?.to_string()))
}


#[test]
fn the_encode_set_is_inert_for_every_ascii_byte_and_round_trips() -> TestResult {
    let samples = (0..=ASCII_MAX)
        .map(|byte| char::from(byte).to_string())
        .chain(["-x", "~root", "-", "a-b", "\u{e9}", "\u{202e}", "\u{5d0}12", "a%41", "%", "--"].map(str::to_owned));
    samples.into_iter().try_for_each(|sample| -> TestResult {
        let printed = paste_form(&sample);
        assert!(inert(&printed), "{sample:?} {printed}");
        assert_eq!(paste_decode(&printed, "x")?, sample, "{printed}");
        Ok(())
    })?;
    assert_eq!(paste_form("~root"), "%7Eroot");
    assert_eq!(paste_form("-Ab"), "%2DAb");
    assert_eq!(paste_form("a-b_c.d"), "a-b_c.d");
    assert_eq!(paste_form("a%41"), "a%2541");
    assert_eq!(paste_decode("a%2541", "x")?, "a%41");
    assert_eq!(paste_decode("a%zz%", "x")?, "a%zz%");
    assert!(paste_decode(DECODE_REFUSED, "x").is_err());
    Ok(())
}


#[test]
fn a_vulns_asset_round_trips_and_a_shown_percent_is_decoded_once() -> TestResult {
    HOSTILE_VALUES.iter().try_for_each(|asset| -> TestResult {
        let (listed, _) = run(&["vulns", "list"], vuln_page(asset, "null"))?;
        let printed = cell(&listed.out, 1, 0)?;
        assert!(inert(&printed), "{asset} {printed}");
        assert_eq!(paste_decode(&printed, "x")?, *asset);
        let (_, urls) = run(&["vulns", "show", &printed], vuln_page(asset, "null"))?;
        assert_eq!(urls, vec![url(&format!("/vulnerabilities/assets/{}", id_segment(asset)))], "{asset}");
        Ok(())
    })?;
    let (listed, _) = run(&["vulns", "list"], vuln_page("a%41", "null"))?;
    assert_eq!(cell(&listed.out, 1, 0)?, "a%2541");
    let (_, urls) = run(&["vulns", "show", "a%2541"], vuln_page("a", "null"))?;
    assert_eq!(urls, vec![url("/vulnerabilities/assets/a%2541")]);
    let (hostile, _) = run(&["vulns", "list"], vuln_page("-x", "null"))?;
    assert_eq!(cell(&hostile.out, 1, 0)?, "<unusable id>");
    Ok(())
}


#[test]
fn an_asset_id_round_trips_and_a_shown_percent_is_decoded_once() -> TestResult {
    HOSTILE_VALUES.iter().try_for_each(|id| -> TestResult {
        let (listed, _) = run(&["assets", "list"], asset_page(id, "null"))?;
        let printed = cell(&listed.out, 1, 0)?;
        assert!(inert(&printed), "{id} {printed}");
        let (shown, urls) = run(&["assets", "show", &printed], super::asset_detail_body(id, ""))?;
        assert_eq!(shown.code, SUCCESS, "{id}");
        assert_eq!(urls, vec![url(&format!("/assets/{}", id_segment(id)))], "{id}");
        Ok(())
    })?;
    let (listed, _) = run(&["assets", "list"], asset_page("a%41", "null"))?;
    assert_eq!(cell(&listed.out, 1, 0)?, "a%2541");
    let (_, urls) = run(&["assets", "show", "a%2541"], asset_page("a", "null"))?;
    assert_eq!(urls, vec![format!("{ASSET_SERVER_PREFIX}a%2541 Some(\"tok\")")]);
    let (refused, none) = run(&["assets", "show", DECODE_REFUSED], asset_page("a", "null"))?;
    assert_eq!(refused.code, FAILURE);
    assert!(none.is_empty());
    Ok(())
}


#[test]
fn a_risk_id_round_trips_and_a_shown_percent_is_decoded_once() -> TestResult {
    HOSTILE_VALUES.iter().try_for_each(|id| -> TestResult {
        let (listed, _) = run(&["risk", "list"], risk_page("host", id))?;
        let printed = cell(&listed.out, 0, 1)?;
        assert!(inert(&printed), "{id} {printed}");
        let (_, urls) = run(&["risk", "show", "host", &printed], risk_page("host", id))?;
        assert_eq!(urls, vec![url(&format!("/risk/entities/host/{}", id_segment(id)))], "{id}");
        Ok(())
    })?;
    let (listed, _) = run(&["risk", "list"], risk_page("user", "a%41"))?;
    assert_eq!(cell(&listed.out, 0, 1)?, "a%2541");
    let (_, urls) = run(&["risk", "show", "user", "a%2541"], risk_page("user", "a"))?;
    assert_eq!(urls, vec![url("/risk/entities/user/a%2541")]);
    let (refused, none) = run(&["risk", "show", "host", DECODE_REFUSED], risk_page("host", "a"))?;
    assert_eq!(refused.code, FAILURE);
    assert!(none.is_empty());
    let (odd_kind, _) = run(&["risk", "list"], risk_page("host;id", "a"))?;
    assert_eq!(cell(&odd_kind.out, 0, 0)?, "<unusable kind>");
    let (shown_odd, _) = run(
        &["risk", "show", "host", "a"],
        static_text(super::RISK_SHOW_BODY.replace("\"kind\":\"host\"", "\"kind\":\"a'b\"")),
    )?;
    assert!(shown_odd.out.contains("kind: <unusable kind>\n"));
    let (unusable, _) = run(&["risk", "list"], risk_page("host", "-x"))?;
    assert_eq!(cell(&unusable.out, 0, 1)?, "<unusable id>");
    Ok(())
}


#[test]
fn alert_host_and_user_names_print_in_paste_form_and_pass_to_risk_show() -> TestResult {
    NAME_VALUES.iter().try_for_each(|name| -> TestResult {
        let body = static_text(
            FIRST_PAGE
                .replace("srv1", name)
                .replace("\"user_name\":null", &format!("\"user_name\":\"{name}\"")),
        );
        let (listed, _) = run(&["alerts", "list"], body)?;
        let host = cell(&listed.out, 1, ALERT_HOST_COLUMN)?;
        let user = cell(&listed.out, 1, ALERT_USER_COLUMN)?;
        assert!(inert(&host) && inert(&user), "{name} {host} {user}");
        let (_, urls) = run(&["risk", "show", "host", &host], super::RISK_SHOW_BODY)?;
        assert_eq!(urls, vec![url(&format!("/risk/entities/host/{}", id_segment(name)))], "{name}");
        let (_, user_urls) = run(&["risk", "show", "user", &user], super::RISK_SHOW_BODY)?;
        assert_eq!(user_urls, vec![url(&format!("/risk/entities/user/{}", id_segment(name)))], "{name}");
        let (shown, _) = run(&["alerts", "show", super::ID], single_alert(body)?)?;
        assert!(shown.out.contains(&format!("host: {host}\nuser: {user}\n")), "{}", shown.out);
        Ok(())
    })?;
    let hidden = static_text(FIRST_PAGE.replace("srv1", "a\\u001bb"));
    let (listed, _) = run(&["alerts", "list"], hidden)?;
    assert_eq!(cell(&listed.out, 1, ALERT_HOST_COLUMN)?, "<unusable name>");
    let (shown, _) = run(&["alerts", "show", super::ID], single_alert(hidden)?)?;
    assert!(shown.out.contains("host: <unusable name>\n"));
    Ok(())
}


#[test]
fn a_dhcp_hostname_prints_in_paste_form_and_passes_to_risk_show() -> TestResult {
    NAME_VALUES.iter().try_for_each(|name| -> TestResult {
        let body = static_text(format!(
            "{{\"intervals\":[{{\"address\":\"10.0.0.5\",\"mac\":\"AA-BB-CC-DD-EE-FF\",\"hostname\":\"{name}\",\"hostname_refused\":false,\
             \"starts\":\"s\",\"ends\":\"e\",\"action\":\"commit\",\"subnet_id\":7}}],\"skipped\":0,\"truncated\":false}}"
        ));
        let (leases, _) = run(&["dhcp", "at", "10.0.0.5", "--at", "5"], body)?;
        let printed = cell(&leases.out, 1, LEASE_HOSTNAME_COLUMN)?;
        assert!(inert(&printed), "{name} {printed}");
        let (_, urls) = run(&["risk", "show", "host", &printed], super::RISK_SHOW_BODY)?;
        assert_eq!(urls, vec![url(&format!("/risk/entities/host/{}", id_segment(name)))], "{name}");
        Ok(())
    })
}


#[test]
fn cursors_print_in_paste_form_and_round_trip_for_alerts_cases_and_assets() -> TestResult {
    let alerts_cursors = [("-Ab", "%2DAb", "-Ab"), ("abc_-=", "abc_-%3D", "abc_-="), ("a=", "a%3D", "a=")];
    alerts_cursors.iter().try_for_each(|(server, printed, sent)| -> TestResult {
        let cursor = format!("\"{server}\"");
        let alerts = static_text(FIRST_PAGE.replace("\"abc_-=\"", &cursor));
        let (listed, _) = run(&["alerts", "list"], alerts)?;
        assert!(listed.out.ends_with(&format!("next cursor: {printed}\n")), "{}", listed.out);
        let (_, urls) = run(&["alerts", "list", "--cursor", printed], alerts)?;
        assert_eq!(urls, vec![url(&format!("/alerts?cursor={sent}"))]);
        let cases = static_text(format!("{{\"items\":[{{{CASE_SUMMARY}}}],\"next_cursor\":{cursor}}}"));
        let (case_list, _) = run(&["cases", "list"], cases)?;
        assert!(case_list.out.ends_with(&format!("next cursor: {printed}\n")), "{}", case_list.out);
        let (_, case_urls) = run(&["cases", "list", "--cursor", printed], cases)?;
        assert_eq!(case_urls, vec![url(&format!("/cases?cursor={sent}"))]);
        let assets = asset_page("a", &cursor);
        let (asset_list, _) = run(&["assets", "list"], assets)?;
        assert!(asset_list.out.ends_with(&format!("next cursor: {printed}\n")), "{}", asset_list.out);
        let (_, asset_urls) = run(&["assets", "list", "--cursor", printed], assets)?;
        assert_eq!(asset_urls, vec![url(&format!("/assets?cursor={sent}"))]);
        Ok(())
    })?;
    let hostile = static_text(FIRST_PAGE.replace("\"abc_-=\"", "\"x';id;'\""));
    let (listed, _) = run(&["alerts", "list"], hostile)?;
    assert!(listed.out.contains("unusable server cursor"));
    assert!(!listed.out.contains("id;"));
    Ok(())
}


#[test]
fn a_short_id_is_cut_after_the_grammar_check_never_before() -> TestResult {
    let (valid, _) = run(&["alerts", "list"], alert_page("0123456789abcdef0123456789abcdef", "h", "null"))?;
    assert_eq!(cell(&valid.out, 1, 0)?, "0123456789ab");
    let hostile_tail = format!("{}'x", "0123456789ab");
    let (hostile, _) = run(&["alerts", "list"], alert_page(&hostile_tail, "h", "null"))?;
    assert_eq!(cell(&hostile.out, 1, 0)?, "<unusable id>");
    let cases = static_text(format!(
        "{{\"items\":[{{{}}}],\"next_cursor\":null}}",
        CASE_SUMMARY.replace("INC-2026-0001-extra", "INC-2026-0001'x")
    ));
    let (case_list, _) = run(&["cases", "list"], cases)?;
    assert_eq!(cell(&case_list.out, 1, 0)?, "<unusable id>");
    let (ok_cases, _) = run(
        &["cases", "list"],
        static_text(format!("{{\"items\":[{{{CASE_SUMMARY}}}],\"next_cursor\":null}}")),
    )?;
    assert_eq!(cell(&ok_cases.out, 1, 0)?, "INC-2026-000");
    Ok(())
}


#[test]
fn a_cert_fingerprint_and_a_grc_framework_print_in_paste_form_or_a_marker() -> TestResult {
    let fingerprint = "a".repeat(FINGERPRINT_CHARS);
    let cert = |value: &str| {
        static_text(format!(
            "{{\"items\":[{{\"fingerprint\":\"{value}\",\"subject\":\"s\",\"issuer\":\"i\",\"dns_names\":[],\"not_before\":\"a\",\"not_after\":\"b\",\
             \"key_type\":\"rsa\",\"key_bits\":2048,\"self_signed\":false,\"first_seen\":\"f\",\"last_seen\":\"l\",\"expiry\":\"ok\"}}],\"skipped\":0,\"next_cursor\":null}}"
        ))
    };
    let (listed, _) = run(&["certs", "list"], cert(&fingerprint))?;
    assert_eq!(cell(&listed.out, 1, 0)?, fingerprint);
    let (hostile, _) = run(&["certs", "list"], cert("x';id;'"))?;
    assert_eq!(cell(&hostile.out, 1, 0)?, "<unusable fingerprint>");
    let grc = |value: &str| {
        static_text(format!(
            "{{\"items\":[{{\"id\":7,\"framework\":\"{value}\",\"version\":2,\"generated\":\"g\",\"digest\":\"d\",\"bytes\":10,\"stored_at\":0}}]}}"
        ))
    };
    let (framework, _) = run(&["grc", "list"], grc("iso-27001"))?;
    assert_eq!(cell(&framework.out, 1, 1)?, "iso-27001");
    let (marked, _) = run(&["grc", "list"], grc("x';id;'"))?;
    assert_eq!(cell(&marked.out, 1, 1)?, "<unusable framework>");
    let (shown, _) = run(&["grc", "show", "7"], static_text(GRC_SHOW_BODY.replace("iso", "x';id;'")))?;
    assert!(shown.out.contains("framework: <unusable framework>\n"));
    Ok(())
}


#[test]
fn a_printed_value_that_is_not_utf8_once_decoded_is_refused_without_a_request() -> TestResult {
    let cases: [&[&str]; REFUSED_CASES] = [
        &["vulns", "show", DECODE_REFUSED],
        &["alerts", "list", "--cursor", DECODE_REFUSED],
        &["cases", "list", "--cursor", DECODE_REFUSED],
        &["posture", "findings", DECODE_REFUSED],
        &["compliance", "show", DECODE_REFUSED],
    ];
    cases.iter().try_for_each(|words| -> TestResult {
        let (outcome, urls) = run(words, static_text("{}".to_owned()))?;
        assert_eq!(outcome.code, FAILURE, "{words:?}");
        assert!(urls.is_empty(), "{words:?}");
        assert!(outcome.err.contains("invalid"), "{}", outcome.err);
        Ok(())
    })?;
    Ok(())
}


#[test]
fn the_show_headers_print_the_id_in_paste_form_or_a_marker() -> TestResult {
    let (risk, _) = run(
        &["risk", "show", "host", "x"],
        static_text(super::RISK_SHOW_BODY.replace("\"id\":\"srv1\"", "\"id\":\"$(id)\"")),
    )?;
    assert!(risk.out.contains("\nid: %24%28id%29\n"), "{}", risk.out);
    let (case, _) = run(
        &["cases", "show", "x"],
        static_text(
            format!("{{{CASE_SUMMARY},\"description\":null,\"resolution\":null,\"template\":null,\"tasks\":[]}}")
                .replace("INC-2026-0001-extra", "c';id;'"),
        ),
    )?;
    assert!(case.out.starts_with("id: <unusable id>\n"), "{}", case.out);
    let (valid_case, _) = run(
        &["cases", "show", "x"],
        static_text(format!(
            "{{{CASE_SUMMARY},\"description\":null,\"resolution\":null,\"template\":null,\"tasks\":[]}}"
        )),
    )?;
    assert!(valid_case.out.starts_with("id: INC-2026-0001-extra\n"), "{}", valid_case.out);
    let (asset, _) = run(&["assets", "show", "x"], super::asset_detail_body("$(id)", ""))?;
    assert!(asset.out.starts_with("id: %24%28id%29\n"), "{}", asset.out);
    let (alert, _) = run(
        &["alerts", "show", super::ID],
        single_alert(alert_page("0123456789abcdef'", "h", "null"))?,
    )?;
    assert!(alert.out.starts_with("id: <unusable id>\n"), "{}", alert.out);
    Ok(())
}


fn word_count(source: &str, word: &str) -> usize {
    source
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("use ") && !line.starts_with("pub fn ") && !line.starts_with("///"))
        .map(|line| {
            line.match_indices(word)
                .filter(|(at, _)| {
                    let before = line.get(..*at).and_then(|head| head.chars().next_back());
                    let after = line.get(*at + word.len()..).and_then(|tail| tail.chars().next());
                    let is_word = |found: char| found.is_alphanumeric() || found == '_';
                    !before.is_some_and(is_word) && !after.is_some_and(is_word)
                })
                .count()
        })
        .sum()
}


#[test]
fn every_escaping_helper_call_site_is_pinned() -> TestResult {
    let actual: Vec<(&str, &str, usize)> = SOURCES
        .iter()
        .flat_map(|(file, source)| HELPERS.iter().map(move |helper| (*file, *helper, word_count(source, helper))))
        .filter(|(_, _, count)| *count > 0)
        .collect();
    let pinned: Vec<(&str, &str, usize)> = PINNED_CALL_SITES.to_vec();
    assert_eq!(actual, pinned);
    Ok(())
}
