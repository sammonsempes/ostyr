use super::{
    alerts_stub, store_alerts_session, FAILURE, RISK_SHOW_BODY, STATUS_ERROR, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_OK, STATUS_TOO_MANY,
    STATUS_UNAUTHORIZED, SUCCESS, USAGE_FAILURE,
};
use crate::support::{invoke, offline_args, Outcome, TestError, TestResult};
use clap::ValueEnum;
use serde_json::Value;
use std::cell::RefCell;
use tempfile::tempdir;
use time::OffsetDateTime;
use xdrctl::compliance::{valid_asset, valid_compliance_cursor, valid_id, verdict_word};
use xdrctl::dhcp::{normalise_mac, parse_time, window};
use xdrctl::error::{transport_kind, TransportKind};
use xdrctl::model::Verdict;
use xdrctl::posture::{valid_posture_cursor, valid_reference};


const STATUS_CONFLICT: u16 = 409;


const HOSTILE_ESCAPED: &str = "a\\u{1b}\\u{7}\\u{202e}\\u{3164}b";


const HOSTILE_JSON: &str = "a\\u001b\\u0007\\u202e\\u3164b";


const OVERSIZE: usize = 4096;


const FLOOD_ROWS: usize = 100_000;


const DEFAULT_ROWS: usize = 50;


const CUT_ROWS: usize = 4;


const CUT_LIMIT: usize = 3;


const CASE_COUNT: usize = 5;


const SKIPPED_COUNT: usize = 2;


const SMALL_END: i64 = 100;


const SAME_TIME: i64 = 9;


const CJK_CHARS: usize = 200;


const OVER_ASSET_ROWS: usize = 1_001;


const OVER_INTERVALS: usize = 101;


const NOW: i64 = 1_800_000_000;


const DAY: i64 = 86_400;


const WINDOW_DAYS: i64 = 400;


const PAST_WINDOW_DAYS: i64 = 401;


const SHORT_ID: usize = 49;


const LONG_ID: usize = 51;


const SHORT_ASSET: usize = 99;


const LONG_ASSET: usize = 101;


const SERVER_ID_CAP: usize = 50;


const SERVER_ASSET_CAP: usize = 100;


const REFERENCE_CAP: usize = 256;


const PAGE_CAP: usize = 500;


const HEX_LENGTH: usize = 64;


const MAX_TIME: i64 = 253_402_300_799;


const PREFIX: &str = "https://example.test";


const IDENTITY: &str = "abababababababababababababababababababababababababababababababab";


const STATE: &str = "{\"baseline\":\"cis\",\"control\":\"1.1\",\"asset\":\"web01\",\"verdict\":\"fail\",\"first_failed\":\"2026-11-01T00:00:00Z\",\
\"last_seen\":\"2026-11-02T00:00:00Z\"}";


const STATE_ROW: &str = "cis\t1.1\tweb01\tfail\t2026-11-01T00:00:00Z\t2026-11-02T00:00:00Z";


const LEASE: &str = "{\"address\":\"10.0.0.5\",\"mac\":\"AA-BB-CC-DD-EE-FF\",\"hostname\":\"laptop\",\"hostname_refused\":false,\
\"starts\":\"2026-11-01T00:00:00Z\",\"ends\":\"2026-11-02T00:00:00Z\",\"action\":\"commit\",\"subnet_id\":7}";


const LEASE_ROW: &str = "10.0.0.5\tAA-BB-CC-DD-EE-FF\tlaptop\tfalse\t2026-11-01T00:00:00Z\t2026-11-02T00:00:00Z\tcommit\t7";


const RUN: &str =
    "{\"run_id\":\"run1\",\"finished_micros\":1750000000000000,\"refused_micros\":null,\"refused_items\":2,\"items\":9,\"unparsable\":1,\
\"bad_field\":0,\"duplicate\":3,\"foreign_account\":0,\"refused_pass\":4,\"refused_muted\":5,\"refused_manual\":6,\"refused_fail\":7,\
\"store_refused\":8,\"refusal_pending\":true}";


const FINDING: &str =
    "{\"uid\":\"u1\",\"check_id\":\"s3_public\",\"status\":\"FAIL\",\"severity\":\"high\",\"provider\":\"aws\",\"account\":\"123\",\
\"region\":\"eu-west-1\",\"resource_uid\":\"arn:x\",\"resource_type\":\"bucket\",\"time_unix\":1750000000,\"title\":\"Public bucket\",\
\"title_cut\":0,\"detail\":\"d\",\"detail_cut\":0}";


const FINGERPRINT_ROW: &str = "high\tFAIL\ts3_public\taws\t123\teu-west-1\tbucket\tarn:x\t2025-06-15T15:06:40Z\tPublic bucket";


const EMPTY_STATE: &str = "{\"items\":[],\"skipped\":0,\"next_cursor\":null}";


const EMPTY_LEASES: &str = "{\"intervals\":[],\"skipped\":0,\"truncated\":false}";


fn static_text(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}


fn hex_cursor(baseline: &str, control: &str, asset: &str) -> String {
    data_encoding::HEXLOWER.encode(format!("{baseline}\0{control}\0{asset}").as_bytes())
}


fn state_list(items: &str, skipped: usize, cursor: &str) -> &'static str {
    static_text(format!("{{\"items\":[{items}],\"skipped\":{skipped},\"next_cursor\":{cursor}}}"))
}


fn lease_list(items: &str, skipped: usize, truncated: bool) -> &'static str {
    static_text(format!("{{\"intervals\":[{items}],\"skipped\":{skipped},\"truncated\":{truncated}}}"))
}


fn posture_body(run: &str, items: &str, unservable: usize, cursor: &str) -> &'static str {
    static_text(format!(
        "{{\"run\":{run},\"unservable\":{unservable},\"items\":[{items}],\"next_cursor\":{cursor}}}"
    ))
}


fn run(words: &[&str], status: u16, body: &'static str) -> Result<(Outcome, Vec<String>), TestError> {
    let dir = tempdir()?;
    store_alerts_session(dir.path())?;
    let seen = RefCell::new(Vec::new());
    let outcome = invoke(&offline_args(dir.path(), words), "", &alerts_stub(&seen, status, body))?;
    let urls = seen.borrow().clone();
    Ok((outcome, urls))
}


fn url(path: &str) -> String {
    format!("{PREFIX}{path} Some(\"tok\")")
}


#[test]
fn compliance_list_show_text_json_and_paths() -> TestResult {
    let cursor = hex_cursor("cis", "1.1", "web01");
    let next = hex_cursor("cis", "1.2", "web02");
    let list = state_list(STATE, SKIPPED_COUNT, &format!("\"{next}\""));
    let (listed, urls) = run(
        &[
            "compliance",
            "list",
            "--verdict",
            "all",
            "--baseline",
            "cis",
            "--limit",
            "5",
            "--cursor",
            &cursor,
        ],
        STATUS_OK,
        list,
    )?;
    assert_eq!(listed.code, SUCCESS);
    assert!(listed.out.starts_with("baseline\tcontrol\tasset\tverdict\tfirst_failed\tlast_seen\n"));
    assert!(listed.out.contains(STATE_ROW));
    assert!(listed.out.contains("skipped: 2 stored results the server could not show"));
    assert!(listed.out.ends_with(&format!("next cursor: {next}\n")));
    assert_eq!(
        urls,
        vec![url(&format!("/compliance/state?verdict=all&baseline=cis&limit=5&cursor={cursor}"))]
    );
    let (bare, urls_bare) = run(&["compliance", "list"], STATUS_OK, EMPTY_STATE)?;
    assert!(bare.out.ends_with("no more results\n"));
    assert_eq!(urls_bare, vec![url("/compliance/state")]);
    let null_first = static_text(STATE.replace("\"2026-11-01T00:00:00Z\"", "null"));
    let (nulled, _) = run(&["compliance", "list"], STATUS_OK, state_list(null_first, 0, "null"))?;
    assert!(nulled.out.contains("cis\t1.1\tweb01\tfail\t-\t2026-11-02T00:00:00Z"));
    let asset_body = static_text(format!("{{\"items\":[{STATE}],\"skipped\":1,\"truncated\":true}}"));
    let (shown_asset, urls_show) = run(&["compliance", "show", "host/a:b"], STATUS_OK, asset_body)?;
    assert!(shown_asset.out.contains(STATE_ROW));
    assert!(shown_asset.out.contains("skipped: 1 stored results the server could not show"));
    assert!(shown_asset.out.contains("TRUNCATED: the server cut this asset's results"));
    assert_eq!(urls_show, vec![url("/compliance/assets/host%2Fa%3Ab")]);
    let (json_out, _) = run(&["--output", "json", "compliance", "list"], STATUS_OK, list)?;
    let parsed: Value = serde_json::from_str(&json_out.out)?;
    assert_eq!(parsed.get("skipped"), Some(&Value::from(SKIPPED_COUNT)));
    for verdict in ["fail", "error", "excepted", "pass"] {
        let (single, urls_verdict) = run(&["compliance", "list", "--verdict", verdict], STATUS_OK, EMPTY_STATE)?;
        assert_eq!(single.code, SUCCESS);
        assert_eq!(urls_verdict, vec![url(&format!("/compliance/state?verdict={verdict}"))]);
    }
    Ok(())
}


#[test]
fn compliance_rows_beyond_the_limit_are_cut_and_named() -> TestResult {
    let items = [STATE; CUT_ROWS].join(",");
    let (listed, _) = run(&["compliance", "list", "--limit", "3"], STATUS_OK, state_list(&items, 0, "null"))?;
    assert_eq!(listed.out.matches(&format!("\n{STATE_ROW}")).count(), CUT_LIMIT);
    assert!(listed.out.contains("TRUNCATED: showing 3 of 4 results"));
    let flood = vec![STATE; FLOOD_ROWS].join(",");
    let (capped, _) = run(&["compliance", "list"], STATUS_OK, state_list(&flood, 0, "null"))?;
    assert_eq!(capped.out.matches(&format!("\n{STATE_ROW}")).count(), DEFAULT_ROWS);
    assert!(capped.out.contains("TRUNCATED: showing 50 of 100000 results"));
    let many = vec![STATE; OVER_ASSET_ROWS].join(",");
    let asset_body = static_text(format!("{{\"items\":[{many}],\"skipped\":0,\"truncated\":false}}"));
    let (asset, _) = run(&["compliance", "show", "web01"], STATUS_OK, asset_body)?;
    assert!(asset.out.contains("TRUNCATED: showing 1000 of 1001 results"));
    Ok(())
}


#[test]
fn dhcp_at_mac_text_json_and_paths() -> TestResult {
    let body = lease_list(LEASE, 1, true);
    let (found, urls) = run(&["dhcp", "at", "10.0.0.5", "--at", "1750000000"], STATUS_OK, body)?;
    assert_eq!(found.code, SUCCESS);
    assert!(found
        .out
        .starts_with("address\tmac\thostname\thostname_refused\tstarts\tends\taction\tsubnet\n"));
    assert!(found.out.contains(LEASE_ROW));
    assert!(found.out.contains("skipped: 1 stored leases the server could not show"));
    assert!(found.out.contains("TRUNCATED: the server cut this lookup at its limit"));
    assert_eq!(urls, vec![url("/dhcp/leases/at?address=10.0.0.5&at=1750000000")]);
    let (six, urls_six) = run(&["dhcp", "at", "::1", "--at", "0"], STATUS_OK, EMPTY_LEASES)?;
    assert_eq!(six.code, SUCCESS);
    assert_eq!(urls_six, vec![url("/dhcp/leases/at?address=%3A%3A1&at=0")]);
    let (mac, urls_mac) = run(
        &["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "1750000000", "--to", "1750100000"],
        STATUS_OK,
        body,
    )?;
    assert!(mac.out.contains(LEASE_ROW));
    assert_eq!(
        urls_mac,
        vec![url("/dhcp/leases/mac?mac=AA-BB-CC-DD-EE-FF&from=1750000000&to=1750100000")]
    );
    let refused_hostname = static_text(LEASE.replace("\"hostname\":\"laptop\"", "\"hostname\":null").replace("false", "true"));
    let (refused, _) = run(
        &["dhcp", "at", "10.0.0.5", "--at", "5"],
        STATUS_OK,
        lease_list(refused_hostname, 0, false),
    )?;
    assert!(refused.out.contains("AA-BB-CC-DD-EE-FF\t-\ttrue\t"));
    let no_mac = static_text(LEASE.replace("\"mac\":\"AA-BB-CC-DD-EE-FF\"", "\"mac\":null"));
    let (macless, _) = run(&["dhcp", "at", "10.0.0.5", "--at", "5"], STATUS_OK, lease_list(no_mac, 0, false))?;
    assert!(macless.out.contains("10.0.0.5\t-\tlaptop\t"));
    let (json_out, _) = run(&["--output", "json", "dhcp", "at", "10.0.0.5", "--at", "5"], STATUS_OK, body)?;
    let parsed: Value = serde_json::from_str(&json_out.out)?;
    assert_eq!(parsed.get("truncated"), Some(&Value::Bool(true)));
    Ok(())
}


#[test]
fn dhcp_defaults_follow_the_clock_between_two_readings() -> TestResult {
    let before = OffsetDateTime::now_utc().unix_timestamp();
    let (_, at_urls) = run(&["dhcp", "at", "10.0.0.5"], STATUS_OK, EMPTY_LEASES)?;
    let (_, mac_urls) = run(&["dhcp", "mac", "aa:bb:cc:dd:ee:ff"], STATUS_OK, EMPTY_LEASES)?;
    let after = OffsetDateTime::now_utc().unix_timestamp();
    let at_url = at_urls.first().ok_or("no at request")?;
    let at: i64 = at_url
        .strip_prefix(&format!("{PREFIX}/dhcp/leases/at?address=10.0.0.5&at="))
        .and_then(|rest| rest.split(' ').next())
        .ok_or("bad at url")?
        .parse()?;
    assert!((before..=after).contains(&at));
    let mac_url = mac_urls.first().ok_or("no mac request")?;
    let query = mac_url
        .strip_prefix(&format!("{PREFIX}/dhcp/leases/mac?mac=AA-BB-CC-DD-EE-FF&from="))
        .ok_or("bad mac url")?;
    let (from_text, rest) = query.split_once("&to=").ok_or("no to")?;
    let from: i64 = from_text.parse()?;
    let to: i64 = rest.split(' ').next().ok_or("no to value")?.parse()?;
    assert!((before..=after).contains(&to));
    assert_eq!(to - from, WINDOW_DAYS * DAY);
    Ok(())
}


#[test]
fn dhcp_window_arithmetic_is_pure() -> TestResult {
    assert_eq!(window(None, None, NOW)?, (NOW - WINDOW_DAYS * DAY, NOW));
    assert_eq!(window(None, Some("100"), NOW)?, (0, SMALL_END));
    assert!(window(Some("5"), None, NOW).is_err());
    assert_eq!(window(Some("1799999999"), None, NOW)?, (NOW - 1, NOW));
    let exact = (NOW - WINDOW_DAYS * DAY).to_string();
    assert_eq!(window(Some(&exact), None, NOW)?, (NOW - WINDOW_DAYS * DAY, NOW));
    let over = (NOW - PAST_WINDOW_DAYS * DAY).to_string();
    assert!(window(Some(&over), None, NOW).is_err());
    assert!(window(Some("10"), Some("9"), NOW).is_err());
    assert_eq!(window(Some("9"), Some("9"), NOW)?, (SAME_TIME, SAME_TIME));
    assert!(window(Some("x"), None, NOW).is_err());
    assert!(window(None, Some("x"), NOW).is_err());
    Ok(())
}


#[test]
fn dhcp_flood_is_cut_and_named() -> TestResult {
    let flood = vec![LEASE; FLOOD_ROWS].join(",");
    let (capped, _) = run(&["dhcp", "at", "10.0.0.5", "--at", "5"], STATUS_OK, lease_list(&flood, 0, false))?;
    assert_eq!(capped.out.matches(&format!("\n{LEASE_ROW}")).count(), OVER_INTERVALS - 1);
    assert!(capped.out.contains("TRUNCATED: showing 100 of 100000 lease intervals"));
    Ok(())
}


#[test]
fn posture_text_json_and_paths() -> TestResult {
    let cursor = format!("run1 1750000000000000 3 {IDENTITY}");
    let printed = format!("run1%201750000000000000%203%20{IDENTITY}");
    let body = posture_body(RUN, FINDING, SKIPPED_COUNT, &format!("\"{cursor}\""));
    let (found, urls) = run(
        &["posture", "findings", "123456789012", "--limit", "5", "--cursor", &printed],
        STATUS_OK,
        body,
    )?;
    assert_eq!(found.code, SUCCESS);
    assert!(found.out.starts_with("run: run1 finished 2025-06-15T15:06:40Z\n"));
    assert!(found
        .out
        .contains("counts: items 9 unparsable 1 bad_field 0 duplicate 3 foreign_account 0 store_refused 8\n"));
    assert!(found.out.contains("refused: items 2 pass 4 muted 5 manual 6 fail 7 at -\n"));
    assert!(found.out.contains("REFUSAL PENDING"));
    assert!(found.out.contains(&format!(
        "severity\tstatus\tcheck\tprovider\taccount\tregion\tresource_type\tresource\ttime\ttitle\n{FINGERPRINT_ROW}"
    )));
    assert!(found.out.contains("skipped: 2 stored findings the server could not show"));
    assert!(found.out.ends_with(&format!("next cursor: {printed}\n")));
    assert_eq!(
        urls,
        vec![url(&format!("/posture/accounts/123456789012/findings?limit=5&cursor={printed}"))]
    );
    let (arn, urls_arn) = run(
        &["posture", "findings", "arn:aws:iam::1:root"],
        STATUS_OK,
        posture_body("null", "", 0, "null"),
    )?;
    assert!(arn.out.starts_with("no stored run for this account\n"));
    assert!(arn.out.ends_with("no more findings\n"));
    assert_eq!(urls_arn, vec![url("/posture/accounts/arn%3Aaws%3Aiam%3A%3A1%3Aroot/findings")]);
    let (slashed, urls_slashed) = run(&["posture", "findings", "a/../b"], STATUS_OK, posture_body("null", "", 0, "null"))?;
    assert_eq!(slashed.code, SUCCESS);
    assert_eq!(urls_slashed, vec![url("/posture/accounts/a%2F..%2Fb/findings")]);
    let (dots, urls_dots) = run(&["posture", "findings", ".."], STATUS_OK, posture_body("null", "", 0, "null"))?;
    assert_eq!(dots.code, SUCCESS);
    assert_eq!(urls_dots, vec![url("/posture/accounts/%2E%2E/findings")]);
    let calm = static_text(
        RUN.replace("\"run_id\":\"run1\"", "\"run_id\":null")
            .replace("\"finished_micros\":1750000000000000", "\"finished_micros\":null")
            .replace("\"refusal_pending\":true", "\"refusal_pending\":false")
            .replace("\"refused_micros\":null", "\"refused_micros\":1750000000000000"),
    );
    let (quiet, _) = run(&["posture", "findings", "a"], STATUS_OK, posture_body(calm, "", 0, "null"))?;
    assert!(quiet.out.starts_with("run: - finished -\n"));
    assert!(quiet.out.contains("at 2025-06-15T15:06:40Z\n"));
    assert!(!quiet.out.contains("REFUSAL PENDING"));
    let (json_out, _) = run(&["--output", "json", "posture", "findings", "a"], STATUS_OK, body)?;
    let parsed: Value = serde_json::from_str(&json_out.out)?;
    assert_eq!(parsed.get("unservable"), Some(&Value::from(SKIPPED_COUNT)));
    Ok(())
}


#[test]
fn posture_rows_beyond_the_limit_are_cut_and_named() -> TestResult {
    let items = [FINDING; CUT_ROWS].join(",");
    let (listed, _) = run(
        &["posture", "findings", "a", "--limit", "3"],
        STATUS_OK,
        posture_body("null", &items, 0, "null"),
    )?;
    assert_eq!(listed.out.matches(&format!("\n{FINGERPRINT_ROW}")).count(), CUT_LIMIT);
    assert!(listed.out.contains("TRUNCATED: showing 3 of 4 findings"));
    let flood = vec![FINDING; FLOOD_ROWS].join(",");
    let (capped, _) = run(&["posture", "findings", "a"], STATUS_OK, posture_body("null", &flood, 0, "null"))?;
    assert_eq!(capped.out.matches(&format!("\n{FINGERPRINT_ROW}")).count(), DEFAULT_ROWS);
    assert!(capped.out.contains("TRUNCATED: showing 50 of 100000 findings"));
    Ok(())
}


#[test]
fn hostile_text_is_escaped_in_both_outputs() -> TestResult {
    let long = "x".repeat(OVERSIZE);
    let hostile = format!("{HOSTILE_JSON}{long}");
    let state = static_text(STATE.replace("web01", "web").replace("\"1.1\"", &format!("\"{hostile}\"")));
    let lease = static_text(LEASE.replace("laptop", &hostile));
    let finding = static_text(FINDING.replace("Public bucket", &hostile));
    let run_text = static_text(RUN.replace("run1", &hostile));
    let cases: [(&[&str], &'static str); CASE_COUNT] = [
        (&["compliance", "list"], state_list(state, 0, "null")),
        (
            &["compliance", "show", "web"],
            static_text(format!("{{\"items\":[{state}],\"skipped\":0,\"truncated\":false}}")),
        ),
        (&["dhcp", "at", "10.0.0.5", "--at", "5"], lease_list(lease, 0, false)),
        (
            &["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "1", "--to", "2"],
            lease_list(lease, 0, false),
        ),
        (&["posture", "findings", "a"], posture_body(run_text, finding, 0, "null")),
    ];
    for (words, body) in cases {
        let (text, _) = run(words, STATUS_OK, body)?;
        assert!(!text.out.contains(['\u{1b}', '\u{7}', '\u{202e}', '\u{3164}']));
        assert!(text.out.contains(HOSTILE_ESCAPED), "{}", text.out);
        assert!(text.out.len() < OVERSIZE);
        let mut json_words = vec!["--output", "json"];
        json_words.extend(words.iter());
        let (json_out, _) = run(&json_words, STATUS_OK, body)?;
        assert!(!json_out.out.contains(['\u{1b}', '\u{7}', '\u{202e}', '\u{3164}']));
        assert!(json_out.out.contains("\\u001b"));
    }
    let (cut, _) = run(&["dhcp", "at", "10.0.0.5", "--at", "5"], STATUS_OK, lease_list(lease, 0, false))?;
    assert!(cut.out.contains("...[cut]"));
    assert!(cut.out.len() < OVERSIZE);
    Ok(())
}


fn with_field(body: &str, pointer: &str, value: &str) -> Result<&'static str, TestError> {
    let mut parsed: Value = serde_json::from_str(body)?;
    let slot = parsed.pointer_mut(pointer).ok_or("no such field")?;
    *slot = Value::String(value.to_owned());
    Ok(static_text(serde_json::to_string(&parsed)?))
}


fn hostile_value() -> String {
    format!("a\u{1b}\u{7}\u{202e}\u{3164}b{}", "x".repeat(OVERSIZE))
}


const RAW_HIDDEN: [char; 4] = ['\u{1b}', '\u{7}', '\u{202e}', '\u{3164}'];


#[test]
fn every_printed_field_is_escaped_in_text_and_json() -> TestResult {
    let hostile = hostile_value();
    let state_page = static_text(format!("{{\"items\":[{STATE}],\"skipped\":0,\"next_cursor\":null}}"));
    let asset_page = static_text(format!("{{\"items\":[{STATE}],\"skipped\":0,\"truncated\":false}}"));
    let lease_page = lease_list(LEASE, 0, false);
    let posture_page = posture_body(RUN, FINDING, 0, "null");
    let mut cases: Vec<(Vec<&str>, &'static str, String, &str)> = Vec::new();
    for field in ["control", "verdict", "first_failed", "last_seen"] {
        cases.push((vec!["compliance", "list"], state_page, format!("/items/0/{field}"), field));
        cases.push((vec!["compliance", "show", "web01"], asset_page, format!("/items/0/{field}"), field));
    }
    for field in ["hostname", "action", "starts", "ends"] {
        cases.push((
            vec!["dhcp", "at", "10.0.0.5", "--at", "5"],
            lease_page,
            format!("/intervals/0/{field}"),
            field,
        ));
        cases.push((
            vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "1", "--to", "2"],
            lease_page,
            format!("/intervals/0/{field}"),
            field,
        ));
    }
    for field in [
        "title",
        "severity",
        "status",
        "check_id",
        "provider",
        "region",
        "resource_type",
        "resource_uid",
    ] {
        cases.push((vec!["posture", "findings", "a"], posture_page, format!("/items/0/{field}"), field));
    }
    cases.push((vec!["posture", "findings", "a"], posture_page, "/run/run_id".to_owned(), "run_id"));
    for (words, base, pointer, field) in cases {
        let body = with_field(base, &pointer, &hostile)?;
        let (text, _) = run(&words, STATUS_OK, body)?;
        assert_eq!(text.code, SUCCESS, "{field} {words:?}");
        assert!(!text.out.contains(RAW_HIDDEN), "{field} {words:?}");
        assert!(text.out.contains(HOSTILE_ESCAPED), "{field} {words:?} {}", text.out);
        assert!(text.out.len() < OVERSIZE, "{field}");
        let mut json_words = vec!["--output", "json"];
        json_words.extend(words.iter());
        let (json_out, _) = run(&json_words, STATUS_OK, body)?;
        assert!(!json_out.out.contains(RAW_HIDDEN), "{field}");
        assert!(json_out.out.contains("\\u001b"), "{field}");
    }
    Ok(())
}


#[test]
fn a_hostile_asset_prints_a_fixed_marker_and_a_valid_one_round_trips() -> TestResult {
    let hostile = hostile_value();
    let asset_page = static_text(format!("{{\"items\":[{STATE}],\"skipped\":0,\"truncated\":false}}"));
    let state_page = static_text(format!("{{\"items\":[{STATE}],\"skipped\":0,\"next_cursor\":null}}"));
    for asset in [hostile.as_str(), "x';id;'", "a b", "\u{5d0}12", "\u{3164}"] {
        let body = with_field(state_page, "/items/0/asset", asset)?;
        let (listed, _) = run(&["compliance", "list"], STATUS_OK, body)?;
        assert!(listed.out.contains("\t<unusable id>\t"), "{}", listed.out);
        assert!(!listed.out.contains(['\u{1b}', '\u{202e}', '\u{3164}', '\'', ';']), "{}", listed.out);
        let shown_body = with_field(asset_page, "/items/0/asset", asset)?;
        let (shown, _) = run(&["compliance", "show", "web01"], STATUS_OK, shown_body)?;
        assert!(shown.out.contains("\t<unusable id>\t"));
    }
    let tricky = "host+1:x@y/z~q^r";
    let body = with_field(state_page, "/items/0/asset", tricky)?;
    let (listed, _) = run(&["compliance", "list"], STATUS_OK, body)?;
    let printed = "host%2B1%3Ax%40y%2Fz~q%5Er";
    assert!(listed.out.contains(&format!("\t{printed}\t")), "{}", listed.out);
    let (_, urls) = run(&["compliance", "show", printed], STATUS_OK, asset_page)?;
    assert_eq!(urls, vec![url(&format!("/compliance/assets/{printed}"))]);
    let (_, raw_urls) = run(&["compliance", "show", tricky], STATUS_OK, asset_page)?;
    assert_eq!(raw_urls, urls);
    for refused in [
        "a%", "a%2", "a%zz", "a%25", "a%2541", "a%2Fb%00", "a%20b", "a%27", "a%C3%A9", "%2Da", "a%FF",
    ] {
        let (outcome, seen) = run(&["compliance", "show", refused], STATUS_OK, asset_page)?;
        assert_eq!(outcome.code, FAILURE, "{refused}");
        assert!(seen.is_empty(), "{refused}");
    }
    Ok(())
}


#[test]
fn a_shell_active_account_prints_percent_encoded_and_round_trips() -> TestResult {
    let page = posture_body(RUN, FINDING, 0, "null");
    for (account, printed) in [
        ("acct$(id)", "acct%24%28id%29"),
        ("a*b#c", "a%2Ab%23c"),
        ("arn:aws:iam::1:root", "arn%3Aaws%3Aiam%3A%3A1%3Aroot"),
        ("plain-1.2_3", "plain-1.2_3"),
    ] {
        let (listed, _) = run(&["posture", "findings", "a"], STATUS_OK, with_field(page, "/items/0/account", account)?)?;
        assert!(listed.out.contains(&format!("\t{printed}\t")), "{}", listed.out);
        assert!(!listed.out.contains(['$', '(', ')', '*', '#']), "{}", listed.out);
        let (_, urls) = run(&["posture", "findings", printed], STATUS_OK, page)?;
        assert_eq!(urls, vec![url(&format!("/posture/accounts/{printed}/findings"))]);
    }
    for refused in ["a%2524", "a%", "a%zz", "a%27", "a%20b", "%2Da"] {
        let (outcome, seen) = run(&["posture", "findings", refused], STATUS_OK, page)?;
        assert_eq!(outcome.code, FAILURE, "{refused}");
        assert!(seen.is_empty(), "{refused}");
    }
    Ok(())
}


#[test]
fn baseline_address_mac_and_account_print_only_when_valid() -> TestResult {
    let hostile = hostile_value();
    let state_page = static_text(format!("{{\"items\":[{STATE}],\"skipped\":0,\"next_cursor\":null}}"));
    let lease_page = lease_list(LEASE, 0, false);
    let posture_page = posture_body(RUN, FINDING, 0, "null");
    let state_words = vec!["compliance", "list"];
    let lease_words = vec!["dhcp", "at", "10.0.0.5", "--at", "5"];
    let posture_words = vec!["posture", "findings", "a"];
    let fields = [
        (
            &state_words,
            state_page,
            "/items/0/baseline",
            "<unusable baseline>",
            "cis",
            vec!["cis%2541", "a b"],
        ),
        (
            &lease_words,
            lease_page,
            "/intervals/0/address",
            "<unusable address>",
            "10.0.0.5",
            vec!["10.0.0.05", "x';id;'", "::ffff:1.2.3.4 ", "0:0::1", "::FFFF:1.2.3.4", "2001:DB8::1"],
        ),
        (
            &lease_words,
            lease_page,
            "/intervals/0/mac",
            "<unusable mac>",
            "AA-BB-CC-DD-EE-FF",
            vec!["aa:bb:cc:dd:ee:ff", "x';id;'"],
        ),
        (
            &posture_words,
            posture_page,
            "/items/0/account",
            "<unusable account>",
            "123",
            vec!["a b", "x';id;'", "-x"],
        ),
    ];
    for (words, base, pointer, marker, good, bad) in fields {
        let (valid, _) = run(words, STATUS_OK, with_field(base, pointer, good)?)?;
        assert!(valid.out.contains(good) && !valid.out.contains(marker), "{pointer} {}", valid.out);
        let hostile_list = [bad, vec![hostile.as_str()]].concat();
        for value in hostile_list {
            let (listed, _) = run(words, STATUS_OK, with_field(base, pointer, value)?)?;
            assert!(listed.out.contains(marker), "{pointer} {value:?} {}", listed.out);
            assert!(!listed.out.contains(['\u{1b}', '\u{202e}', '\u{3164}', '\'', ';']), "{pointer}");
        }
    }
    let (single, _) = run(
        &["compliance", "list"],
        STATUS_OK,
        with_field(state_page, "/items/0/baseline", "cis%2541")?,
    )?;
    assert!(single.out.contains("<unusable baseline>"));
    Ok(())
}


#[test]
fn hostile_server_cursors_are_never_printed_and_printed_ones_round_trip() -> TestResult {
    let hostile = ["x';id;'", "a b", "a\\nb", "`id`", "$(id)", "zz", ""];
    for cursor in hostile {
        let quoted = format!("\"{cursor}\"");
        for (words, body) in [
            (&["compliance", "list"][..], state_list("", 0, &quoted)),
            (&["posture", "findings", "a"][..], posture_body("null", "", 0, &quoted)),
        ] {
            let (listed, _) = run(words, STATUS_OK, body)?;
            assert!(
                listed.out.lines().last().is_some_and(|line| line.starts_with("unusable server cursor")),
                "{}",
                listed.out
            );
            assert!(!listed.out.contains("next cursor"));
        }
    }
    let flood = "\\u001b".repeat(FLOOD_ROWS);
    let (flooded, _) = run(&["compliance", "list"], STATUS_OK, state_list("", 0, &format!("\"{flood}\"")))?;
    assert!(flooded.out.len() < OVERSIZE);
    let hard = "run';id;'";
    let posture_hard = format!("{hard} 1750000000000000 3 {IDENTITY}");
    let (hard_listed, _) = run(
        &["posture", "findings", "a"],
        STATUS_OK,
        posture_body("null", "", 0, &format!("\"{posture_hard}\"")),
    )?;
    assert!(hard_listed.out.contains("unusable server cursor"));
    let punctuated = format!("r$(x)*,= 1750000000000000 -3 {IDENTITY}");
    let (shell_inert, _) = run(
        &["posture", "findings", "a"],
        STATUS_OK,
        posture_body("null", "", 0, &format!("\"{punctuated}\"")),
    )?;
    let printed = shell_inert
        .out
        .lines()
        .last()
        .and_then(|line| line.strip_prefix("next cursor: "))
        .ok_or("no cursor line")?;
    assert!(
        printed.chars().all(|found| found.is_ascii_alphanumeric() || "._~%-".contains(found)),
        "{printed}"
    );
    let (again, urls) = run(
        &["posture", "findings", "a", "--cursor", printed],
        STATUS_OK,
        posture_body("null", "", 0, "null"),
    )?;
    assert_eq!(again.code, SUCCESS);
    assert_eq!(urls, vec![url(&format!("/posture/accounts/a/findings?cursor={printed}"))]);
    Ok(())
}


#[test]
fn bad_arguments_make_no_request() -> TestResult {
    let long_baseline = "a".repeat(OVERSIZE * CUT_ROWS);
    let long_id = "a".repeat(LONG_ID);
    let good_cursor = hex_cursor("cis", "1.1", "web01");
    let upper_cursor = good_cursor.to_uppercase();
    let short_cursor = hex_cursor("cis", "1.1", "");
    let leading_dash = hex_cursor("-cis", "1.1", "web01");
    let over_window = (NOW - PAST_WINDOW_DAYS * DAY).to_string();
    let now_text = NOW.to_string();
    let zero_led = format!("r%2001%203%20{IDENTITY}");
    let negative = format!("r%20-1%203%20{IDENTITY}");
    let big_rank = format!("r%201%2040000%20{IDENTITY}");
    let refused: Vec<Vec<&str>> = vec![
        vec!["compliance", "list", "--baseline=-x"],
        vec!["compliance", "list", "--baseline", &long_baseline],
        vec!["compliance", "list", "--baseline", &long_id],
        vec!["compliance", "list", "--baseline", "a b"],
        vec!["compliance", "list", "--baseline", "a&tenant=b"],
        vec!["compliance", "list", "--cursor", "x';id;'"],
        vec!["compliance", "list", "--cursor", "%zz"],
        vec!["compliance", "list", "--cursor", "abc"],
        vec!["compliance", "list", "--cursor", &upper_cursor],
        vec!["compliance", "list", "--cursor", &short_cursor],
        vec!["compliance", "list", "--cursor", &leading_dash],
        vec!["compliance", "show", "a b"],
        vec!["compliance", "show", "a?tenant=b"],
        vec!["compliance", "show", "--", "-x"],
        vec!["compliance", "show", "a\u{e9}"],
        vec!["dhcp", "at", "fe80::1%eth0"],
        vec!["dhcp", "at", "1.2.3.4/../x"],
        vec!["dhcp", "at", "1.2.3"],
        vec!["dhcp", "at", ""],
        vec!["dhcp", "at", "10.0.0.5", "--at", "-1"],
        vec!["dhcp", "at", "10.0.0.5", "--at", "+1"],
        vec!["dhcp", "at", "10.0.0.5", "--at", "1 or 1"],
        vec!["dhcp", "at", "10.0.0.5", "--at", "\u{661}"],
        vec!["dhcp", "at", "10.0.0.5", "--at", "253402300800"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff:00"],
        vec!["dhcp", "mac", "aabb.ccdd.eeff"],
        vec!["dhcp", "mac", "\u{661}a:bb:cc:dd:ee:ff"],
        vec!["dhcp", "mac", "a:bb:cc:dd:ee:ff"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff&x=1"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", &over_window, "--to", &now_text],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "10", "--to", "9"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "x"],
        vec!["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--to", "-5"],
        vec!["posture", "findings", "a b"],
        vec!["posture", "findings", "a?x=1"],
        vec!["posture", "findings", "--", "-x"],
        vec!["posture", "findings", "\u{3164}"],
        vec!["posture", "findings", "a", "--cursor", "x';id;'"],
        vec!["posture", "findings", "a", "--cursor", "%zz"],
        vec!["posture", "findings", "a", "--cursor", "abc"],
        vec!["posture", "findings", "a", "--cursor", "r%201%203%20abc"],
        vec!["posture", "findings", "a", "--cursor", &zero_led],
        vec!["posture", "findings", "a", "--cursor", &negative],
        vec!["posture", "findings", "a", "--cursor", &big_rank],
    ];
    for words in refused {
        let (outcome, urls) = run(&words, STATUS_OK, "{}")?;
        assert_eq!(outcome.code, FAILURE, "{words:?}");
        assert!(outcome.err.contains("invalid"), "{words:?} {}", outcome.err);
        assert!(urls.is_empty(), "{words:?}");
    }
    let account_too_long = "a".repeat(REFERENCE_CAP + 1);
    let (long_account, urls_long) = run(&["posture", "findings", &account_too_long], STATUS_OK, "{}")?;
    assert_eq!(long_account.code, FAILURE);
    assert!(urls_long.is_empty());
    let usage: Vec<Vec<&str>> = vec![
        vec!["compliance", "list", "--verdict=-x"],
        vec!["compliance", "list", "--verdict", "FAIL"],
        vec!["compliance", "list", "--verdict", "x"],
        vec!["compliance", "list", "--limit", "0"],
        vec!["compliance", "list", "--limit", "501"],
        vec!["posture", "findings", "a", "--limit", "0"],
        vec!["posture", "findings", "a", "--limit", "501"],
    ];
    for words in usage {
        let (outcome, urls) = run(&words, STATUS_OK, "{}")?;
        assert_eq!(outcome.code, USAGE_FAILURE, "{words:?}");
        assert!(urls.is_empty());
    }
    Ok(())
}


#[test]
fn statuses_and_bad_replies() -> TestResult {
    let expected = [
        (STATUS_UNAUTHORIZED, "not valid"),
        (STATUS_FORBIDDEN, "permission denied"),
        (STATUS_NOT_FOUND, "not found"),
        (STATUS_TOO_MANY, "too many"),
    ];
    let error_body = "{\"error\":{\"code\":\"x\",\"message\":\"SECRET\"}}";
    let commands: [&[&str]; CASE_COUNT] = [
        &["compliance", "list"],
        &["compliance", "show", "web01"],
        &["dhcp", "at", "10.0.0.5", "--at", "5"],
        &["dhcp", "mac", "aa:bb:cc:dd:ee:ff", "--from", "1", "--to", "2"],
        &["posture", "findings", "a"],
    ];
    for (status, text) in expected {
        for words in commands {
            let (outcome, _) = run(words, status, error_body)?;
            assert_eq!(outcome.code, FAILURE);
            assert!(outcome.err.contains(text), "{}", outcome.err);
            assert!(!outcome.err.contains("SECRET"));
        }
    }
    let (changed, _) = run(
        &["posture", "findings", "a"],
        STATUS_CONFLICT,
        "{\"error\":{\"code\":\"run_changed\",\"message\":\"restart\"}}",
    )?;
    assert!(changed.err.contains("409") && changed.err.contains("run_changed"));
    let (other, _) = run(&["dhcp", "at", "10.0.0.5", "--at", "5"], STATUS_ERROR, error_body)?;
    assert!(other.err.contains("500"));
    let bodies = [
        "<html>",
        "{}",
        "{\"items\":[]}",
        "{\"items\":[],\"skipped\":\"x\",\"next_cursor\":null}",
        "{\"items\":[],\"skipped\":0}",
        "{\"intervals\":[],\"skipped\":0}",
        "{\"intervals\":[],\"truncated\":false}",
        "{\"run\":null,\"unservable\":0,\"items\":[]}",
        "{\"items\":[],\"unservable\":0,\"next_cursor\":null}",
    ];
    for body in bodies {
        for words in commands {
            let (outcome, _) = run(words, STATUS_OK, body)?;
            assert_eq!(outcome.code, FAILURE, "{words:?} {body}");
            assert!(outcome.err.contains("unexpected reply"), "{}", outcome.err);
        }
    }
    let missing_nullable = static_text(STATE.replace("\"first_failed\":\"2026-11-01T00:00:00Z\",", ""));
    let (missing, _) = run(&["compliance", "list"], STATUS_OK, state_list(missing_nullable, 0, "null"))?;
    assert!(missing.err.contains("unexpected reply"));
    Ok(())
}


#[test]
fn grammars_agree_with_the_servers() -> TestResult {
    let ascii = (0..=u8::MAX).map(|byte| char::from(byte).to_string());
    let prefixed = (0..=u8::MAX).map(|byte| format!("a{}", char::from(byte)));
    let lengths = [SHORT_ID, SERVER_ID_CAP, LONG_ID, SHORT_ASSET, SERVER_ASSET_CAP, LONG_ASSET].map(|count| "a".repeat(count));
    let samples = [
        "",
        "-a",
        "a-",
        "a b",
        "\u{e9}",
        "a\u{e9}",
        "\u{3164}",
        "web01",
        "host/a:b",
        "a^b~c@d+e",
        "a/../b",
    ]
    .map(str::to_owned);
    for text in ascii.chain(prefixed).chain(lengths).chain(samples) {
        assert_eq!(valid_id(&text), compliance::alerting::is_id(&text), "{text:?}");
        assert_eq!(valid_asset(&text), compliance::read::is_asset(&text), "{text:?}");
        assert_eq!(xdrctl::posture::valid_account(&text), valid_reference(&text, REFERENCE_CAP), "{text:?}");
        assert_eq!(
            valid_reference(&text, REFERENCE_CAP),
            cloud_posture::text::valid_reference(&text, REFERENCE_CAP),
            "{text:?}"
        );
    }
    let cursors = [
        hex_cursor("cis", "1.1", "web01"),
        hex_cursor("cis", "1.1", "web01").to_uppercase(),
        hex_cursor("cis", "1.1", ""),
        hex_cursor("", "1.1", "web01"),
        hex_cursor("-cis", "1.1", "web01"),
        hex_cursor("cis", "1.1", "a b"),
        hex_cursor("cis", "1.1", &"a".repeat(SERVER_ASSET_CAP)),
        hex_cursor("cis", "1.1", &"a".repeat(LONG_ASSET)),
        hex_cursor("cis", &"a".repeat(SERVER_ID_CAP), "web01"),
        hex_cursor("cis", &"a".repeat(LONG_ID), "web01"),
        data_encoding::HEXLOWER.encode(b"cis\x001.1"),
        data_encoding::HEXLOWER.encode(b"cis\x001.1\x00web01\x00x"),
        data_encoding::HEXLOWER.encode(b"cis\x001.1\x00\xff"),
        "abc".to_owned(),
        "zz".to_owned(),
        String::new(),
    ];
    for cursor in cursors {
        assert_eq!(
            valid_compliance_cursor(&cursor),
            compliance::read::decode_cursor(&cursor).is_ok(),
            "{cursor:?}"
        );
    }
    assert_eq!(xdrctl::compliance::MAX_CURSOR_HEX, compliance::read::MAX_CURSOR_HEX);
    assert_eq!(xdrctl::compliance::DEFAULT_LIMIT as usize, compliance::read::DEFAULT_LIMIT);
    assert_eq!(xdrctl::compliance::MAX_ID_CHARS, compliance::alerting::MAX_ID_CHARS);
    assert_eq!(xdrctl::compliance::MAX_ASSET_CHARS, compliance::alerting::MAX_ASSET_CHARS);
    assert_eq!(xdrctl::compliance::MAX_ASSET_ROWS, compliance::read::MAX_ASSET_RESULTS);
    let words: Vec<&str> = Verdict::value_variants().iter().map(|verdict| verdict_word(*verdict)).collect();
    assert_eq!(words.len(), compliance::read::VERDICTS.len() + 1);
    for word in words {
        assert!(compliance::api::parse_verdict(Some(word)).is_ok(), "{word}");
    }
    assert!(compliance::api::parse_verdict(Some("FAIL")).is_err());
    Ok(())
}


#[test]
fn time_mac_and_window_grammars_agree_with_the_dhcp_server() -> TestResult {
    let ascii = (0..=u8::MAX).map(|byte| format!("1{}", char::from(byte)));
    let samples = [
        "",
        "0",
        "-0",
        "-1",
        "+1",
        "1",
        "253402300799",
        "253402300800",
        "99999999999999999999",
        "999999999999999999999",
        "-9999999999999999999",
        "\u{661}",
        "1 ",
        " 1",
    ]
    .map(str::to_owned);
    for text in ascii.chain(samples) {
        assert_eq!(parse_time(&text), dhcp_kea::api::parse_time(Some(&text)).ok(), "{text:?}");
    }
    let macs = [
        "aa:bb:cc:dd:ee:ff",
        "AA-BB-CC-DD-EE-FF",
        "aa:bb-cc:dd-ee:ff",
        "aa:bb:cc:dd:ee",
        "aa:bb:cc:dd:ee:ff:00",
        "a:bb:cc:dd:ee:ff",
        "aaa:bb:cc:dd:ee:ff",
        "gg:bb:cc:dd:ee:ff",
        "\u{661}a:bb:cc:dd:ee:ff",
        "",
        "aabbccddeeff",
        "aa:bb:cc:dd:ee:ff\n",
    ];
    for mac in macs {
        assert_eq!(normalise_mac(mac), dhcp_kea::row::normalise_mac(mac), "{mac:?}");
    }
    let edge = (NOW - WINDOW_DAYS * DAY).to_string();
    let beyond = (NOW - PAST_WINDOW_DAYS * DAY).to_string();
    let now_text = NOW.to_string();
    let max_text = MAX_TIME.to_string();
    let times = [
        "0",
        "1",
        "9",
        "10",
        "-0",
        "x",
        "",
        edge.as_str(),
        beyond.as_str(),
        now_text.as_str(),
        max_text.as_str(),
    ];
    for from in times {
        for to in times {
            assert_eq!(
                window(Some(from), Some(to), NOW).ok(),
                dhcp_kea::api::parse_window(Some(from), Some(to)).ok(),
                "{from:?} {to:?}"
            );
        }
    }
    assert_eq!(xdrctl::dhcp::MAX_WINDOW_SECONDS, dhcp_kea::api::MAX_WINDOW_SECONDS);
    assert_eq!(xdrctl::dhcp::MAX_TIME_CHARS, dhcp_kea::api::MAX_TIME_CHARS);
    assert_eq!(xdrctl::dhcp::MAX_DAY_SECONDS, i64::try_from(dhcp_kea::alerting::MAX_DAY_SECONDS)?);
    Ok(())
}


#[test]
fn posture_cursor_grammar_agrees_with_the_server() -> TestResult {
    let good = format!("run1 1750000000000000 3 {IDENTITY}");
    let long_run = "r".repeat(cloud_posture::store::MAX_RUN_ID_BYTES + 1);
    let max_run = "r".repeat(cloud_posture::store::MAX_RUN_ID_BYTES);
    let cursors = [
        good.clone(),
        format!("run1 0 0 {IDENTITY}"),
        format!("run1 01 3 {IDENTITY}"),
        format!("run1 -1 3 {IDENTITY}"),
        format!("run1 1 -3 {IDENTITY}"),
        format!("run1 1 03 {IDENTITY}"),
        format!("run1 1 32767 {IDENTITY}"),
        format!("run1 1 32768 {IDENTITY}"),
        format!("run1 9223372036854775807 3 {IDENTITY}"),
        format!("run1 9223372036854775808 3 {IDENTITY}"),
        format!("{long_run} 1 3 {IDENTITY}"),
        format!("{max_run} 1 3 {IDENTITY}"),
        format!("-run 1 3 {IDENTITY}"),
        format!("r$(x)*,= 1 3 {IDENTITY}"),
        format!("run1 1 3 {}", IDENTITY.to_uppercase()),
        format!("run1 1 3 {}", IDENTITY.chars().skip(1).collect::<String>()),
        format!("{good} extra"),
        format!("run1 1750000000000000 3 {IDENTITY}{}", "0".repeat(cloud_posture::page::MAX_CURSOR_BYTES)),
        format!("run1  1 3 {IDENTITY}"),
        "run1 1 3".to_owned(),
        String::new(),
        format!("run\u{3164} 1 3 {IDENTITY}"),
    ];
    for cursor in cursors {
        assert_eq!(
            valid_posture_cursor(&cursor),
            cloud_posture::page::parse_cursor(&cursor).is_ok(),
            "{cursor:?}"
        );
    }
    assert_eq!(xdrctl::posture::MAX_ACCOUNT_BYTES, cloud_posture::text::MAX_ACCOUNT_BYTES);
    assert_eq!(xdrctl::posture::MAX_RUN_ID_BYTES, cloud_posture::store::MAX_RUN_ID_BYTES);
    assert_eq!(xdrctl::posture::MAX_CURSOR_BYTES, cloud_posture::page::MAX_CURSOR_BYTES);
    assert_eq!(xdrctl::posture::IDENTITY_HEX_CHARACTERS, HEX_LENGTH);
    assert_eq!(xdrctl::posture::DEFAULT_LIMIT as usize, cloud_posture::api::DEFAULT_PAGE_LIMIT);
    assert_eq!(PAGE_CAP, cloud_posture::page::MAX_PAGE_LIMIT);
    assert_eq!(xdrctl::posture::IDENTITY_PUNCTUATION, cloud_posture::text::IDENTITY_PUNCTUATION);
    Ok(())
}


#[test]
fn a_reply_over_the_body_cap_has_its_own_text() -> TestResult {
    let kind = transport_kind(&ureq::Error::BodyExceedsLimit(1));
    assert_eq!(kind, TransportKind::BodyTooLarge);
    assert_eq!(kind.to_string(), "the reply is larger than the limit");
    Ok(())
}


#[test]
fn a_cjk_risk_id_the_server_accepts_is_not_refused_client_side() -> TestResult {
    let cjk = "\u{540d}".repeat(CJK_CHARS);
    let (shown_risk, urls) = run(&["risk", "show", "host", &cjk], STATUS_OK, RISK_SHOW_BODY)?;
    assert_eq!(shown_risk.code, SUCCESS);
    assert_eq!(urls.len(), 1);
    let too_long = "\u{540d}".repeat(REFERENCE_CAP + 1);
    let (refused, urls_refused) = run(&["risk", "show", "host", &too_long], STATUS_OK, RISK_SHOW_BODY)?;
    assert_eq!(refused.code, FAILURE);
    assert!(urls_refused.is_empty());
    Ok(())
}
