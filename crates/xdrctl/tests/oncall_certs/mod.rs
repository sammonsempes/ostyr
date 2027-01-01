use super::{
    alerts_stub, store_alerts_session, FAILURE, STATUS_ERROR, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_OK, STATUS_TOO_MANY, STATUS_UNAUTHORIZED,
    SUCCESS, USAGE_FAILURE,
};
use crate::support::{invoke, offline_args, Outcome, TestError, TestResult};
use serde_json::Value;
use std::cell::RefCell;
use tempfile::tempdir;
use xdrctl::certs::{parse_expiring_before, valid_cert_cursor, valid_fingerprint};


mod actions;


const STATUS_UNPROCESSABLE: u16 = 422;


const FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const HOSTILE_PERCENT: &str = "a%1B%07%E2%80%AE%E3%85%A4b";


const HOSTILE_ESCAPED: &str = "a\\u{1b}\\u{7}\\u{202e}\\u{3164}b";


const HOSTILE_JSON: &str = "a\\u001b\\u0007\\u202e\\u3164b";


const OVERSIZE: usize = 4096;


const FLOOD_ROWS: usize = 100_000;


const CUT_ROWS: usize = 4;


const CUT_LIMIT: usize = 3;


const DEFAULT_ROWS: usize = 50;


const MANY_NAMES: usize = 12;


const OVER_SIGHTINGS: usize = 101;


const CASE_COUNT: usize = 4;


const HEX_LENGTH: usize = 64;


const LEVEL: usize = 2;


const ALERT: &str =
    "{\"id\":5,\"fingerprint\":\"disk full\",\"state\":\"open\",\"level\":2,\"occurrences\":3,\"opened_at\":\"2026-11-01T00:00:00Z\",\
\"acknowledged_at\":null,\"resolved_at\":\"2026-11-02T00:00:00Z\"}";


const EMPTY_CERTS: &str = "{\"items\":[],\"skipped\":0,\"next_cursor\":null}";


const SIGHTINGS_NONE: &str = ",\"sightings\":[],\"sightings_skipped\":0,\"sightings_truncated\":false}";


fn static_text(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}


fn cert_json(subject: &str, dns: &str) -> String {
    format!(
        "{{\"fingerprint\":\"{FINGERPRINT}\",\"subject\":\"{subject}\",\"issuer\":\"CN=ca\",\"dns_names\":[{dns}],\"not_before\":\"2026-01-01T00:00:00Z\",\
         \"not_after\":\"2027-01-01T00:00:00Z\",\"key_type\":\"rsa\",\"key_bits\":2048,\"self_signed\":false,\"first_seen\":\"2026-02-01T00:00:00Z\",\
         \"last_seen\":\"2026-03-01T00:00:00Z\",\"expiry\":\"ok\"}}"
    )
}


fn detail_of(cert: &str, tail: &str) -> &'static str {
    static_text(format!("{}{tail}", cert.trim_end_matches('}')))
}


fn run(words: &[&str], status: u16, body: &'static str) -> Result<(Outcome, Vec<String>), TestError> {
    let dir = tempdir()?;
    store_alerts_session(dir.path())?;
    let seen = RefCell::new(Vec::new());
    let outcome = invoke(&offline_args(dir.path(), words), "", &alerts_stub(&seen, status, body))?;
    let urls = seen.borrow().clone();
    Ok((outcome, urls))
}


#[test]
fn oncall_list_show_text_json_and_paths() -> TestResult {
    let list = static_text(format!("{{\"items\":[{ALERT}],\"skipped\":2}}"));
    let (listed, urls) = run(&["oncall", "list", "--limit", "7"], STATUS_OK, list)?;
    assert_eq!(listed.code, SUCCESS);
    assert!(listed
        .out
        .contains("5\tdisk full\topen\t2\t3\t2026-11-01T00:00:00Z\t-\t2026-11-02T00:00:00Z"));
    assert!(listed.out.contains("skipped: 2 stored alerts the server could not show"));
    assert_eq!(urls, vec!["https://example.test/oncall/alerts?limit=7 Some(\"tok\")"]);
    let (bare, urls_bare) = run(&["oncall", "list"], STATUS_OK, "{\"items\":[],\"skipped\":0}")?;
    assert!(!bare.out.contains("skipped"));
    assert_eq!(urls_bare, vec!["https://example.test/oncall/alerts Some(\"tok\")"]);
    let (shown_alert, urls_show) = run(&["oncall", "show", "5"], STATUS_OK, ALERT)?;
    assert!(shown_alert
        .out
        .contains("id: 5\nfingerprint: disk full\nstate: open\nlevel: 2\noccurrences: 3\n"));
    assert!(shown_alert.out.contains("acknowledged: -\nresolved: 2026-11-02T00:00:00Z"));
    assert_eq!(urls_show, vec!["https://example.test/oncall/alerts/5 Some(\"tok\")"]);
    let (json_out, _) = run(&["--output", "json", "oncall", "show", "5"], STATUS_OK, ALERT)?;
    let parsed: Value = serde_json::from_str(&json_out.out)?;
    assert_eq!(parsed.get("level"), Some(&Value::from(LEVEL)));
    Ok(())
}


#[test]
fn oncall_rows_beyond_the_limit_are_cut_and_named() -> TestResult {
    let items = [ALERT; CUT_ROWS].join(",");
    let list = static_text(format!("{{\"items\":[{items}],\"skipped\":0}}"));
    let (listed, _) = run(&["oncall", "list", "--limit", "3"], STATUS_OK, list)?;
    assert_eq!(listed.out.matches("\n5\tdisk full").count(), CUT_LIMIT);
    assert!(listed.out.contains("TRUNCATED: showing 3 of 4 alerts"));
    let flood = vec![ALERT; FLOOD_ROWS].join(",");
    let flooded = static_text(format!("{{\"items\":[{flood}],\"skipped\":0}}"));
    let (capped, _) = run(&["oncall", "list"], STATUS_OK, flooded)?;
    assert_eq!(capped.out.matches("\n5\tdisk full").count(), DEFAULT_ROWS);
    assert!(capped.out.contains("TRUNCATED: showing 50 of 100000 alerts"));
    Ok(())
}


#[test]
fn certs_list_show_text_json_and_paths() -> TestResult {
    let cert = cert_json("CN=a", "\"a.test\",\"b.test\"");
    let list = static_text(format!("{{\"items\":[{cert}],\"skipped\":1,\"next_cursor\":\"1:{FINGERPRINT}\"}}"));
    let cursor = format!("-5%3A{FINGERPRINT}");
    let (listed, urls) = run(
        &["certs", "list", "--expiring-before", "1800000000", "--limit", "5", "--cursor", &cursor],
        STATUS_OK,
        list,
    )?;
    assert_eq!(listed.code, SUCCESS);
    assert!(listed.out.contains(&format!(
        "{FINGERPRINT}\tCN%3Da\tCN%3Dca\ta.test,b.test\t2026-01-01T00:00:00Z\t2027-01-01T00:00:00Z\trsa 2048\tfalse\tok"
    )));
    assert!(listed.out.contains("skipped: 1 stored certificates the server could not show"));
    assert!(listed.out.contains(&format!("next cursor: 1%3A{FINGERPRINT}")));
    assert_eq!(
        urls,
        vec![format!(
            "https://example.test/certificates?expiring_before=1800000000&limit=5&cursor=-5%3A{FINGERPRINT} Some(\"tok\")"
        )]
    );
    let tail = ",\"sightings\":[{\"kind\":\"tls\",\"reference\":\"host1\",\"last_seen\":\"2026-03-01T00:00:00Z\"}],\"sightings_skipped\":1,\
                 \"sightings_truncated\":true}";
    let detail = detail_of(&cert, tail);
    let (shown_cert, urls_show) = run(&["certs", "show", FINGERPRINT], STATUS_OK, detail)?;
    assert!(shown_cert.out.contains("subject: CN%3Da\nissuer: CN%3Dca\ndns names: a.test,b.test\n"));
    assert!(shown_cert.out.contains("key: rsa 2048\nself signed: false"));
    assert!(shown_cert.out.contains("sighting: tls\thost1\t2026-03-01T00:00:00Z"));
    assert!(shown_cert.out.contains("skipped: 1 stored sightings the server could not show"));
    assert!(shown_cert.out.contains("TRUNCATED: the server cut this certificate's sightings"));
    assert_eq!(urls_show, vec![format!("https://example.test/certificates/{FINGERPRINT} Some(\"tok\")")]);
    let (json_out, _) = run(&["--output", "json", "certs", "show", FINGERPRINT], STATUS_OK, detail)?;
    assert!(json_out.out.contains("\"sightings_truncated\":true"));
    let (bare, urls_bare) = run(&["certs", "list"], STATUS_OK, EMPTY_CERTS)?;
    assert!(bare.out.contains("no more certificates"));
    assert_eq!(urls_bare, vec!["https://example.test/certificates Some(\"tok\")"]);
    Ok(())
}


#[test]
fn certs_other_shapes() -> TestResult {
    let no_names = cert_json("CN=a", "").replace("\"key_bits\":2048", "\"key_bits\":null");
    let many: Vec<String> = (0..MANY_NAMES).map(|index| format!("\"n{index}.test\"")).collect();
    let many_names = cert_json("CN=a", &many.join(","));
    let body = static_text(format!("{{\"items\":[{no_names},{many_names}],\"skipped\":0,\"next_cursor\":null}}"));
    let (listed, _) = run(&["certs", "list", "--limit", "1"], STATUS_OK, body)?;
    assert!(listed.out.contains("\t-\t2026-01-01T00:00:00Z\t2027-01-01T00:00:00Z\trsa\tfalse"));
    assert!(listed.out.contains("TRUNCATED: showing 1 of 2 certificates"));
    let (many_listed, _) = run(&["certs", "list"], STATUS_OK, body)?;
    assert!(many_listed.out.contains("n9.test,...[2 more]"));
    let sightings = vec!["{\"kind\":\"k\",\"reference\":\"r\",\"last_seen\":\"t\"}"; OVER_SIGHTINGS].join(",");
    let tail = format!(",\"sightings\":[{sightings}],\"sightings_skipped\":0,\"sightings_truncated\":false}}");
    let detail = detail_of(&cert_json("CN=a", "\"a\""), &tail);
    let (shown_cert, _) = run(&["certs", "show", FINGERPRINT], STATUS_OK, detail)?;
    assert!(shown_cert.out.contains("TRUNCATED: showing 100 of 101 sightings"));
    Ok(())
}


#[test]
fn hostile_text_is_escaped_in_both_outputs() -> TestResult {
    let long = "x".repeat(OVERSIZE);
    let hostile = format!("{HOSTILE_JSON}{long}");
    let alert = static_text(ALERT.replace("disk full", &hostile));
    let cert = cert_json(&hostile, &format!("\"{hostile}\""));
    let alert_list = static_text(format!("{{\"items\":[{alert}],\"skipped\":0}}"));
    let cert_list = static_text(format!("{{\"items\":[{cert}],\"skipped\":0,\"next_cursor\":null}}"));
    let cert_detail = detail_of(&cert, SIGHTINGS_NONE);
    let cases: [(&[&str], &'static str, &str); CASE_COUNT] = [
        (&["oncall", "list"], alert_list, HOSTILE_ESCAPED),
        (&["oncall", "show", "5"], alert, HOSTILE_ESCAPED),
        (&["certs", "list"], cert_list, HOSTILE_PERCENT),
        (&["certs", "show", FINGERPRINT], cert_detail, HOSTILE_PERCENT),
    ];
    for (words, body, expected) in cases {
        let (text, _) = run(words, STATUS_OK, body)?;
        assert!(!text.out.contains(['\u{1b}', '\u{7}', '\u{202e}', '\u{3164}']));
        assert!(text.out.contains(expected));
        let mut json_words = vec!["--output", "json"];
        json_words.extend(words.iter());
        let (json_out, _) = run(&json_words, STATUS_OK, body)?;
        assert!(!json_out.out.contains(['\u{1b}', '\u{7}', '\u{202e}', '\u{3164}']));
        assert!(json_out.out.contains("\\u001b"));
    }
    Ok(())
}


#[test]
fn hostile_cursor_is_never_printed_and_a_valid_one_round_trips() -> TestResult {
    let hostile = ["x';id;'", "a b", "a\nb", "`id`", "$(id)"];
    for cursor in hostile {
        let body = static_text(format!(
            "{{\"items\":[],\"skipped\":0,\"next_cursor\":{}}}",
            serde_json::to_string(cursor)?
        ));
        let (listed, _) = run(&["certs", "list"], STATUS_OK, body)?;
        assert!(
            listed.out.lines().last().is_some_and(|line| line.starts_with("unusable server cursor")),
            "{}",
            listed.out
        );
        assert!(!listed.out.contains("next cursor"));
        assert!(!listed.out.contains(&cursor.replace(' ', "%20")) && !listed.out.contains(cursor));
    }
    let flood = "\\u001b".repeat(FLOOD_ROWS);
    let big = static_text(format!("{{\"items\":[],\"skipped\":0,\"next_cursor\":\"{flood}\"}}"));
    let (flooded, _) = run(&["certs", "list"], STATUS_OK, big)?;
    assert!(flooded.out.len() < OVERSIZE);
    let (round, urls) = run(&["certs", "list", "--cursor", &format!("12%3A{FINGERPRINT}")], STATUS_OK, EMPTY_CERTS)?;
    assert_eq!(round.code, SUCCESS);
    assert_eq!(
        urls,
        vec![format!("https://example.test/certificates?cursor=12%3A{FINGERPRINT} Some(\"tok\")")]
    );
    Ok(())
}


#[test]
fn bad_arguments_make_no_request() -> TestResult {
    let long_fingerprint = format!("{FINGERPRINT}a");
    let upper = FINGERPRINT.to_uppercase();
    let refused: Vec<Vec<&str>> = vec![
        vec!["oncall", "show", "1 or 1"],
        vec!["oncall", "show", "9223372036854775808"],
        vec!["oncall", "show", "1/../2"],
        vec!["oncall", "show", ""],
        vec!["certs", "show", "a/b"],
        vec!["certs", "show", "%2e%2e"],
        vec!["certs", "show", &long_fingerprint],
        vec!["certs", "show", &upper],
        vec!["certs", "list", "--expiring-before", "1 or 1"],
        vec!["certs", "list", "--expiring-before", ""],
        vec!["certs", "list", "--cursor", "x';id;'"],
        vec!["certs", "list", "--cursor", "%zz"],
        vec!["certs", "list", "--cursor", "%FF"],
        vec!["certs", "list", "--cursor", "abc"],
        vec!["certs", "list", "--cursor", "01%3Aaaaa"],
    ];
    for words in refused {
        let (outcome, urls) = run(&words, STATUS_OK, "{}")?;
        assert_eq!(outcome.code, FAILURE, "{words:?}");
        assert!(outcome.err.contains("invalid"), "{words:?}");
        assert!(urls.is_empty());
    }
    let usage: Vec<Vec<&str>> = vec![
        vec!["oncall", "list", "--limit", "0"],
        vec!["oncall", "list", "--limit", "1001"],
        vec!["certs", "list", "--limit", "0"],
        vec!["certs", "list", "--limit", "501"],
        vec!["oncall", "show", "-1"],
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
        (STATUS_UNPROCESSABLE, "server cannot show"),
    ];
    let error_body = "{\"error\":{\"code\":\"x\",\"message\":\"SECRET\"}}";
    for (status, text) in expected {
        let targets: &[&[&str]] = if status == STATUS_UNPROCESSABLE {
            &[&["oncall", "show", "5"]]
        } else {
            &[&["oncall", "show", "5"], &["certs", "show", FINGERPRINT]]
        };
        for words in targets {
            let (outcome, _) = run(words, status, error_body)?;
            assert_eq!(outcome.code, FAILURE);
            assert!(outcome.err.contains(text), "{}", outcome.err);
            assert!(!outcome.err.contains("SECRET"));
        }
    }
    let (other, _) = run(&["oncall", "list"], STATUS_ERROR, error_body)?;
    assert!(other.err.contains("500"));
    for body in ["<html>", "{}", "{\"items\":[],\"skipped\":\"x\"}", "{\"items\":[]}"] {
        for words in [
            &["oncall", "list"][..],
            &["certs", "list"],
            &["oncall", "show", "5"],
            &["certs", "show", FINGERPRINT],
        ] {
            let (outcome, _) = run(words, STATUS_OK, body)?;
            assert_eq!(outcome.code, FAILURE);
            assert!(outcome.err.contains("unexpected reply"), "{}", outcome.err);
        }
    }
    Ok(())
}


#[test]
fn grammars_agree_with_the_servers() -> TestResult {
    let tail = FINGERPRINT.chars().skip(1).collect::<String>();
    let singles = (0..=u8::MAX).map(|byte| char::from(byte).to_string());
    let lengths = [HEX_LENGTH - 1, HEX_LENGTH, HEX_LENGTH + 1].map(|count| "a".repeat(count));
    let samples = [
        FINGERPRINT.to_owned(),
        FINGERPRINT.to_uppercase(),
        String::new(),
        "g".repeat(HEX_LENGTH),
        "\u{e9}".repeat(HEX_LENGTH / LEVEL),
    ];
    let suffixed = (0..=u8::MAX).map(|byte| format!("{tail}{}", char::from(byte)));
    for text in singles.chain(lengths).chain(samples).chain(suffixed) {
        assert_eq!(valid_fingerprint(&text), cert_inventory::alerting::is_fingerprint(&text), "{text:?}");
    }
    let cursors = [
        format!("5:{FINGERPRINT}"),
        format!("-5:{FINGERPRINT}"),
        format!("05:{FINGERPRINT}"),
        format!("+5:{FINGERPRINT}"),
        format!("5::{FINGERPRINT}"),
        format!("5{FINGERPRINT}"),
        format!("9223372036854775808:{FINGERPRINT}"),
        format!("9223372036854775807:{FINGERPRINT}"),
        format!("-9223372036854775808:{FINGERPRINT}"),
        "5:abc".to_owned(),
        format!("{}:{FINGERPRINT}", "1".repeat(HEX_LENGTH)),
        String::new(),
    ];
    for cursor in cursors {
        assert_eq!(
            valid_cert_cursor(&cursor),
            cert_inventory::store::decode_cursor(&cursor).is_ok(),
            "{cursor:?}"
        );
    }
    assert_eq!(xdrctl::certs::CURSOR_SEPARATOR, cert_inventory::store::CURSOR_SEPARATOR);
    assert_eq!(xdrctl::oncall::DEFAULT_LIMIT, oncall::api::DEFAULT_LIMIT);
    assert_eq!(xdrctl::certs::DEFAULT_LIMIT as usize, cert_inventory::api::DEFAULT_LIMIT);
    assert_eq!(xdrctl::certs::MAX_CURSOR_CHARS, cert_inventory::api::MAX_CURSOR_CHARS);
    for text in ["1", "-1", "0", "+1", "", "-", "1.5", "99999999999999999999"] {
        assert_eq!(
            parse_expiring_before(text).is_some(),
            text.parse::<i64>().is_ok() && !text.starts_with('+'),
            "{text:?}"
        );
    }
    for text in ["1", "01", "-1", "+1", "", "9223372036854775808", "a", "1 "] {
        assert_eq!(xdrctl::reports::parse_report_id(text), oncall::api::parse_id(text), "{text:?}");
    }
    Ok(())
}
