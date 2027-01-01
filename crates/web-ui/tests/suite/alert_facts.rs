//! What the page of an alert says in the open, and what it keeps in its closed details.

use crate::harness::menu;
use crate::types::{TestError, TestResult};
use alert_meanings::load::{load_meanings, parse_meanings};
use alert_meanings::model::Meanings;
use alerts::api::view_of;
use cert_inventory::model::{CertRecord, KeyType};
use core_pg::scope::tenant_scope;
use detection::model::AlertRecord;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use stream_correlation::level::Level;
use vuln_match::model::{AssetFinding, Criticality, Finding, ScoredFinding};
use web_ui::alert_facts::{delay_text, facts_of, listed_texts, millis_time, stored_time, warnings_of, FACTS, FIELD_LABELS, MAX_GROUP_ENTRIES};
use web_ui::model::{Alert, AlertDetailView, AlertPage, FactShape, Language};
use web_ui::pages::{alert_page, alerts_page, MAX_FIELD_CHARS};
use web_ui::strings::{text, MISSING_TEXT};


const SHIPPED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/compose/config/alert-meanings.yaml");


const TABLE: &str = "version: 1
entries:
  - rule: known.rule
    keep_title: false
    en:
      title: \"English title\"
      meaning: \"English meaning.\"
      action: \"English action.\"
    fr:
      title: \"Titre français\"
      meaning: \"Sens français.\"
      action: \"Geste français.\"
  - family: \"known.\"
    keep_title: true
    en:
      meaning: \"Family meaning.\"
      action: \"Family action.\"
    fr:
      meaning: \"Sens de famille.\"
      action: \"Geste de famille.\"
";


const DETAILS: &str = "<details>";


const AT_MICROS: u64 = 1_782_295_325_000_000;


const AT_SECONDS: i64 = 1_782_295_325;


const AT_MS: i64 = 1_782_295_325_000;


const AT_TEXT: &str = "2026-06-24 10:02:05 UTC";


const DAY_SECONDS: i64 = 86_400;


const LONG_CHARS: usize = 10_000;


const TOO_LONG_NAME: usize = 1_100;


const CUT_NAME: usize = 900;


const SEEN_AFTER: u64 = 90;


const FOLDED: u64 = 4;


const BEFORE_THE_EVENT: i64 = -7_200;


const LAST_SECOND: u64 = 59;


const MINUTE: u64 = 60;


const HOUR: u64 = 3_600;


const MINUTES: u64 = 5;


const PAIR: u64 = 2;


const DIGEST_CHARS: usize = 64;


const PAST_YEAR_9999_MS: i64 = 253_402_300_800_000;


const CVSS: f64 = 9.8;


const EPSS: f64 = 0.9;


const EXTRA_FIELDS: usize = 3;


const LISTED: usize = 18;


const HOSTILE_VALUE: &str = "</dd></details><script>x</script>\u{1b}[31m\u{202e}";


fn alert_with(rule_id: &str, summary: Value) -> Result<Alert, TestError> {
    Ok(serde_json::from_value(json!({
        "id": "a", "rule_id": rule_id, "rule_title": "Stored title", "severity": "high",
        "event_time": AT_MICROS.to_string(), "created": "2026-06-24T10:03:00.5Z", "host_name": "srv", "user_name": null,
        "event_ids": ["ev-1"], "summary": summary, "summary_truncated": false
    }))?)
}


fn page_with(language: Language, alert: Alert, meanings: &Meanings) -> String {
    alert_page(language, menu("t"), &AlertDetailView { alert, triage: None }, meanings, None).into_string()
}


/// The part in the open and the part of the closed details.
fn parts(page: &str) -> Result<(String, String), TestError> {
    let (open, rest) = page.split_once(DETAILS).ok_or("no closed details")?;
    let (inside, _) = rest.split_once("</details>").ok_or("the details do not end")?;
    assert_eq!(page.matches(DETAILS).count(), 1);
    Ok((open.to_owned(), inside.to_owned()))
}


fn drawn(language: Language, rule_id: &str, summary: Value) -> Result<(String, String), TestError> {
    parts(&page_with(language, alert_with(rule_id, summary)?, &parse_meanings(TABLE, "table")?))
}


fn line(label: &str, value: &str) -> String {
    format!("<dt>{label}</dt><dd>{value}</dd>")
}


fn lines(language: Language, summary: &Value) -> Result<Vec<(String, String)>, TestError> {
    Ok(facts_of(language, summary.as_object().ok_or("not an object")?)
        .into_iter()
        .map(|fact| (fact.label, fact.value))
        .collect())
}


/// The alert as the API of the platform answers it.
fn served(alert: &alerts::model::Alert) -> Result<Alert, TestError> {
    Ok(serde_json::from_value(serde_json::to_value(view_of(alert, None, None, None)?)?)?)
}


fn detected(rule_id: &str, group: &[(&str, &str)], subject: &[(&str, &str)]) -> Result<Alert, TestError> {
    let texts = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    };
    served(&detection::pg::alert_of(
        &AlertRecord {
            id: "r".to_owned(),
            tenant: "home".to_owned(),
            rule_id: rule_id.to_owned(),
            rule_title: "Detected title".to_owned(),
            level: Level::High,
            group: texts(group),
            first_ms: AT_MS,
            last_ms: AT_MS,
            event_ids: vec!["ev-1".to_owned()],
            dedupe: None,
            agent_id: None,
            subject: texts(subject),
        },
        AT_MICROS,
    )?)
}


#[test]
fn the_words_follow_the_entry_and_the_language() -> TestResult {
    for (language, rule, title, meaning, action, headings) in [
        (
            Language::English,
            "known.rule",
            "English title",
            "English meaning.",
            "English action.",
            ["What it means", "What to do"],
        ),
        (
            Language::French,
            "known.rule",
            "Titre français",
            "Sens français.",
            "Geste français.",
            ["Ce que cela veut dire", "Que faire"],
        ),
        (
            Language::English,
            "known.other",
            "Stored title",
            "Family meaning.",
            "Family action.",
            ["What it means", "What to do"],
        ),
        (
            Language::French,
            "known.other",
            "Stored title",
            "Sens de famille.",
            "Geste de famille.",
            ["Ce que cela veut dire", "Que faire"],
        ),
    ] {
        let (open, inside) = drawn(language, rule, json!({}))?;
        let [first, second] = headings;
        let words = format!("<h1>{title}</h1><h2>{first}</h2><div>{meaning}</div><h2>{second}</h2><div>{action}</div>");
        assert!(open.contains(&words), "{open}");
        assert!(
            inside.contains("<dd>Stored title</dd>") && inside.contains(&format!("<dd>{rule}</dd>")),
            "{inside}"
        );
    }
    Ok(())
}


#[test]
fn an_alert_without_words_is_whole() -> TestResult {
    for (language, meanings) in [
        (Language::English, parse_meanings(TABLE, "table")?),
        (Language::French, Meanings::default()),
    ] {
        let (open, inside) = parts(&page_with(language, alert_with("other", json!({"note": "kept"}))?, &meanings))?;
        assert!(open.contains("<h1>Stored title</h1>") && open.contains(AT_TEXT));
        assert!(!open.contains(text(language, "alert_meaning")) && !open.contains(text(language, "alert_action")));
        assert!(
            inside.contains("ev-1") && inside.contains("kept") && inside.contains(&format!("<summary>{}</summary>", text(language, "alert_details")))
        );
    }
    Ok(())
}


#[test]
fn each_known_key_has_its_label_and_its_type() -> TestResult {
    let cases = [
        ("package", json!("openssl"), "Software", "Logiciel", "openssl"),
        ("installed_version", json!("3.0"), "Installed version", "Version installée", "3.0"),
        ("fixed_version", json!("3.1"), "Fixed version", "Version corrigée", "3.1"),
        ("cve", json!("CVE-1"), "Flaw", "Faille", "CVE-1"),
        ("not_after", json!("2027-01-02"), "Expires on", "Expire le", "2027-01-02"),
        ("subject_cn", json!("srv.lan"), "Name of the certificate", "Nom du certificat", "srv.lan"),
        ("reason", json!("why"), "Reason", "Raison", "why"),
        ("delay_seconds", json!(SEEN_AFTER), "Seen after", "Vu après", "1 min"),
        ("first_ms", json!(AT_MS), "First event", "Premier événement", AT_TEXT),
        ("last_ms", json!(AT_MS), "Last event", "Dernier événement", AT_TEXT),
        ("events", json!(FOLDED), "Events", "Événements", "4"),
        ("services", json!(["ssh", "http"]), "Services found", "Services trouvés", "ssh, http"),
        (
            "window_start",
            json!("2026-06-24T10:02:05Z"),
            "Start of the period",
            "Début de la période",
            AT_TEXT,
        ),
    ];
    for (key, value, english, french, shown) in cases {
        for (language, label) in [(Language::English, english), (Language::French, french)] {
            let (open, inside) = drawn(language, "other", json!({ key: value }))?;
            assert!(open.contains(&line(label, shown)), "{key}: {open}");
            assert!(inside.contains(&format!("<dt>{key}</dt>")), "{key}: {inside}");
            for wrong in [json!({"in": 1}), json!(true), Value::Null, json!(""), json!([1]), json!([])] {
                assert_eq!(lines(language, &json!({ key: wrong.clone() }))?, vec![], "{key} {wrong}");
            }
            assert_eq!(lines(language, &json!({}))?, vec![]);
        }
    }
    Ok(())
}


#[test]
fn a_text_is_not_a_number_and_a_number_is_not_a_text() -> TestResult {
    for (key, _, shape) in FACTS {
        let wrong = match shape {
            FactShape::Text | FactShape::Texts | FactShape::Time => json!(1),
            FactShape::Count | FactShape::Delay | FactShape::Millis => json!("1"),
        };
        assert_eq!(lines(Language::English, &json!({ key: wrong }))?, vec![], "{key}");
    }
    Ok(())
}


#[test]
fn every_label_has_its_words() -> TestResult {
    for language in [Language::English, Language::French] {
        for key in FACTS.iter().map(|(_, key, _)| key).chain(FIELD_LABELS.iter().map(|(_, key)| key)) {
            assert_ne!(text(language, key), MISSING_TEXT, "{key}");
        }
    }
    Ok(())
}


#[test]
fn a_delay_before_the_event_stays_in_the_details() -> TestResult {
    let (open, inside) = drawn(Language::English, "other", json!({"delay_seconds": BEFORE_THE_EVENT}))?;
    assert!(!open.contains("Seen after") && !open.contains("7200"));
    assert!(inside.contains(&line("delay_seconds", "-7200")), "{inside}");
    Ok(())
}


#[test]
fn a_delay_is_read_in_its_largest_units() -> TestResult {
    for (seconds, shown) in [
        (0, "0 s"),
        (LAST_SECOND, "59 s"),
        (MINUTE, "1 min"),
        (HOUR - 1, "59 min"),
        (HOUR, "1 h 0 min"),
        (HOUR + HOUR + HOUR + MINUTE * MINUTES, "3 h 5 min"),
    ] {
        assert_eq!(delay_text(seconds), shown);
    }
    Ok(())
}


#[test]
fn the_group_comes_first_and_an_unknown_name_is_shown_as_it_is() -> TestResult {
    let summary = json!({"events": PAIR, "subject.file.path": "/etc/x", "group": {"destination.port": "22", "odd<b>": "v", "user.name": ""}});
    assert_eq!(
        lines(Language::French, &summary)?,
        vec![
            ("Port".to_owned(), "22".to_owned()),
            ("odd<b>".to_owned(), "v".to_owned()),
            ("Compte".to_owned(), "(aucun)".to_owned()),
            ("Fichier".to_owned(), "/etc/x".to_owned()),
            ("Événements".to_owned(), "2".to_owned()),
        ]
    );
    let (open, _) = drawn(Language::English, "other", summary)?;
    assert!(open.contains(&line("odd&lt;b&gt;", "v")), "{open}");
    Ok(())
}


#[test]
fn each_field_of_a_group_has_its_label() -> TestResult {
    for (field, english, french) in [
        ("source.ip", "Address that connected", "Adresse d'origine"),
        ("destination.ip", "Address reached", "Adresse visée"),
        ("destination.port", "Port", "Port"),
        ("rule.name", "Signature", "Signature"),
        ("host.name", "Machine", "Machine"),
        ("user.name", "Account", "Compte"),
        ("process.name", "Program", "Programme"),
        ("file.path", "File", "Fichier"),
        ("container.name", "Container", "Conteneur"),
        ("message", "Message", "Message"),
    ] {
        for summary in [
            json!({"group": {field: "v"}}),
            json!({"labels": {field: "v"}}),
            json!({ format!("subject.{field}"): "v" }),
        ] {
            for (language, label) in [(Language::English, english), (Language::French, french)] {
                assert_eq!(lines(language, &summary)?, vec![(label.to_owned(), "v".to_owned())], "{summary}");
            }
        }
    }
    Ok(())
}


#[test]
fn a_group_of_another_shape_stays_in_the_details() -> TestResult {
    for odd in [json!(["10.0.0.9"]), json!("10.0.0.9"), json!({"source.ip": ["10.0.0.9"], "a": "b"})] {
        let (open, inside) = drawn(Language::English, "other", json!({ "group": odd }))?;
        assert!(!open.contains("10.0.0.9") && !open.contains("Address that connected"), "{open}");
        assert!(inside.contains("<dt>group</dt>") && inside.contains("10.0.0.9"), "{inside}");
    }
    Ok(())
}


#[test]
fn a_long_group_and_a_long_list_count_what_they_leave_out() -> TestResult {
    let group = |count: usize| -> Map<String, Value> { (0..count).map(|index| (format!("k{index:02}"), json!("v"))).collect() };
    let shown = lines(Language::English, &json!({"group": group(MAX_GROUP_ENTRIES + EXTRA_FIELDS)}))?;
    assert_eq!(shown.len(), MAX_GROUP_ENTRIES + 1);
    assert_eq!(shown.last(), Some(&("Others".to_owned(), "3 omitted".to_owned())));
    assert_eq!(
        lines(Language::English, &json!({"group": group(MAX_GROUP_ENTRIES)}))?.len(),
        MAX_GROUP_ENTRIES
    );
    let listed = listed_texts(Language::French, &json!(vec!["x"; LISTED])).ok_or("no list")?;
    assert!(listed.ends_with(&format!("x [2 {}]", text(Language::French, "omitted"))), "{listed}");
    Ok(())
}


#[test]
fn the_same_line_is_written_once() -> TestResult {
    let summary = json!({"group": {"source.ip": "10.0.0.9"}, "subject.source.ip": "10.0.0.9", "labels": {"source.ip": "10.0.0.8"}});
    let label = "Address that connected".to_owned();
    assert_eq!(
        lines(Language::English, &summary)?,
        vec![(label.clone(), "10.0.0.9".to_owned()), (label, "10.0.0.8".to_owned())]
    );
    Ok(())
}


#[test]
fn an_unknown_key_is_in_the_details_only_and_escaped() -> TestResult {
    let (open, inside) = drawn(Language::English, "other", json!({"odd<key>": "odd & value"}))?;
    assert!(!open.contains("odd"), "{open}");
    assert!(inside.contains(&line("odd&lt;key&gt;", "odd &amp; value")), "{inside}");
    Ok(())
}


#[test]
fn a_cut_or_refused_name_is_told() -> TestResult {
    let cases = [
        (
            "entity_host_cut",
            json!(true),
            "The name of the machine was cut",
            "Le nom de la machine a été coupé",
        ),
        (
            "entity_user_cut",
            json!(true),
            "The name of the account was cut",
            "Le nom du compte a été coupé",
        ),
        (
            "entity_host_refused",
            json!("too_long"),
            "The name of the machine was refused",
            "Le nom de la machine a été refusé",
        ),
        (
            "entity_user_refused",
            json!("too_long"),
            "The name of the account was refused",
            "Le nom du compte a été refusé",
        ),
        (
            "host_cut",
            json!(true),
            "The name of the machine was cut",
            "Le nom de la machine a été coupé",
        ),
        (
            "host_refused",
            json!("too_long"),
            "The name of the machine was refused",
            "Le nom de la machine a été refusé",
        ),
    ];
    for (flag, value, english, french) in cases {
        for (language, told) in [(Language::English, english), (Language::French, french)] {
            let (open, inside) = drawn(language, "other", json!({ flag: value.clone() }))?;
            assert_eq!(open.matches(&format!("<div class=\"notice\">{told}</div>")).count(), 1, "{open}");
            assert!(inside.contains(&format!("<dt>{flag}</dt>")));
        }
        let quiet = if value.is_boolean() {
            [json!(false), Value::Null, json!("x")]
        } else {
            [json!(true), Value::Null, json!("")]
        };
        for other in quiet {
            let summary = json!({ flag: other });
            assert_eq!(warnings_of(summary.as_object().ok_or("not an object")?), Vec::<&str>::new(), "{flag}");
        }
    }
    let twice = json!({"entity_host_cut": true, "host_cut": true});
    assert_eq!(warnings_of(twice.as_object().ok_or("not an object")?), vec!["warn_host_cut"]);
    Ok(())
}


#[test]
fn a_real_reply_tells_a_name_that_was_cut_or_refused() -> TestResult {
    let refused = detected(
        "other",
        &[("host.name", &"h".repeat(TOO_LONG_NAME)), ("user.name", &"u".repeat(TOO_LONG_NAME))],
        &[],
    )?;
    let (open, inside) = parts(&page_with(Language::French, refused, &Meanings::default()))?;
    assert!(
        open.contains("Le nom de la machine a été refusé") && open.contains("Le nom du compte a été refusé"),
        "{open}"
    );
    assert!(
        !open.contains("a été coupé") && inside.contains(&line("entity_host_refused", "too_long")),
        "{inside}"
    );
    let cut = detected("other", &[("host.name", &"h".repeat(CUT_NAME)), ("user.name", "ann")], &[])?;
    let (cut_open, _) = parts(&page_with(Language::French, cut, &Meanings::default()))?;
    assert!(
        cut_open.contains("Le nom de la machine a été coupé") && !cut_open.contains("du compte a été"),
        "{cut_open}"
    );
    Ok(())
}


#[test]
fn a_real_canary_alert_shows_who_connected() -> TestResult {
    let shipped = load_meanings(Path::new(SHIPPED))?;
    let alert = detected(
        "canary-hit-seen",
        &[("source.ip", "192.168.1.77"), ("destination.port", "22")],
        &[("process.name", "nc")],
    )?;
    for (language, address, program) in [
        (Language::English, "Address that connected", "Program"),
        (Language::French, "Adresse d'origine", "Programme"),
    ] {
        let (open, _) = parts(&page_with(language, alert.clone(), &shipped))?;
        assert!(
            open.contains(&line(address, "192.168.1.77")) && open.contains(&line("Port", "22")),
            "{open}"
        );
        assert!(open.contains(&line(program, "nc")) && open.contains(AT_TEXT), "{open}");
        assert!(
            open.contains(text(language, "alert_action")) && !open.contains("Detected title"),
            "{open}"
        );
    }
    Ok(())
}


#[test]
fn a_real_flaw_and_a_real_certificate_show_what_to_look_for() -> TestResult {
    let shipped = load_meanings(Path::new(SHIPPED))?;
    let scope = tenant_scope("home")?;
    let finding = AssetFinding {
        asset: "srv-1".to_owned(),
        scored: ScoredFinding {
            finding: Finding {
                package: "openssl".to_owned(),
                installed_version: "3.0.1".to_owned(),
                ecosystem: "Debian:12".to_owned(),
                record_id: "DSA-1".to_owned(),
                cve_aliases: vec!["CVE-2026-1".to_owned()],
                aliases_omitted: 0,
                fixed_version: Some("3.0.2".to_owned()),
            },
            cvss: CVSS,
            epss: EPSS,
            kev: true,
            criticality: Criticality::High,
        },
    };
    let flaw = served(&vuln_match::alerting::alert_of(&scope, &finding, "CVE-2026-1", AT_MICROS).ok_or("no alert")?)?;
    let (flaw_open, _) = parts(&page_with(Language::French, flaw, &shipped))?;
    for (label, value) in [
        ("Logiciel", "openssl"),
        ("Version installée", "3.0.1"),
        ("Version corrigée", "3.0.2"),
        ("Faille", "CVE-2026-1"),
    ] {
        assert!(flaw_open.contains(&line(label, value)), "{flaw_open}");
    }
    let record = CertRecord {
        fingerprint_sha256: "a".repeat(DIGEST_CHARS),
        subject: "CN=nas.lan".to_owned(),
        issuer: "CN=home".to_owned(),
        dns_names: vec![],
        not_before: 0,
        not_after: AT_SECONDS + DAY_SECONDS,
        key_type: KeyType::Ec,
        key_bits: None,
        self_signed: false,
    };
    let expiring = served(&cert_inventory::alerting::alert_of(&scope, &record, AT_SECONDS).ok_or("no alert")?)?;
    let (cert_open, _) = parts(&page_with(Language::English, expiring, &shipped))?;
    assert!(cert_open.contains(&line("Expires on", "2026-06-25")), "{cert_open}");
    assert!(cert_open.contains(&line("Name of the certificate", "nas.lan")), "{cert_open}");
    Ok(())
}


#[test]
fn a_time_of_the_store_is_a_date_or_unknown() -> TestResult {
    let long = "9".repeat(LONG_CHARS);
    for (stored, shown) in [
        ("1782295325000000", AT_TEXT),
        ("2026-06-24T12:02:05.25+02:00", AT_TEXT),
        ("2026-06-24", "2026-06-24"),
        ("", "unknown"),
        ("yesterday<b>", "unknown"),
        (long.as_str(), "unknown"),
        ("253402300800000000", "unknown"),
        ("9223372036854775807", "unknown"),
    ] {
        assert_eq!(stored_time(Language::English, stored), shown, "{stored}");
        let alert = Alert {
            event_time: stored.to_owned(),
            created: stored.to_owned(),
            last_seen: Some(stored.to_owned()),
            ..alert_with("other", json!({}))?
        };
        let list = alerts_page(
            Language::English,
            menu("t"),
            &AlertPage {
                items: vec![alert.clone()],
                next_cursor: None,
            },
        )
        .into_string();
        assert!(list.contains(&format!("<td>{shown}</td>")), "{list}");
        let (open, inside) = parts(&page_with(Language::English, alert, &Meanings::default()))?;
        for label in ["Event time", "Raised at", "Last seen"] {
            assert!(open.contains(&line(label, shown)), "{label}: {open}");
            assert!(inside.contains(&format!("<dt>{label} (as received)</dt>")), "{label}: {inside}");
        }
        assert!(!open.contains("yesterday") && !open.contains("99999") && !list.contains("yesterday"));
    }
    assert!(page_with(
        Language::English,
        Alert {
            event_time: "yesterday<b>".to_owned(),
            ..alert_with("other", json!({}))?
        },
        &Meanings::default()
    )
    .contains("<dd>yesterday&lt;b&gt;</dd>"));
    Ok(())
}


#[test]
fn milliseconds_are_never_read_as_microseconds() -> TestResult {
    assert_eq!(millis_time(Language::English, AT_MS), AT_TEXT);
    for outside in [i64::MAX, i64::MIN, 0, PAST_YEAR_9999_MS, AT_SECONDS] {
        assert_eq!(millis_time(Language::French, outside), text(Language::French, "unknown"), "{outside}");
    }
    Ok(())
}


#[test]
fn hostile_texts_are_text_in_every_place() -> TestResult {
    let long = format!("{HOSTILE_VALUE}{}", "z".repeat(LONG_CHARS));
    let summary =
        json!({"package": long, "group": {long.as_str(): long}, "subject.file.path": long, "reason": long, "services": [long], long.as_str(): long});
    let alert = Alert {
        rule_title: long.clone(),
        host_name: Some(long.clone()),
        user_name: Some(long.clone()),
        event_time: long.clone(),
        last_seen: Some(long),
        ..alert_with("other", summary)?
    };
    let page = page_with(Language::English, alert, &Meanings::default());
    let (open, inside) = parts(&page)?;
    for part in [&open, &inside] {
        assert!(!part.contains("<script>x") && !part.contains('\u{1b}') && !part.contains('\u{202e}'));
        assert!(part.contains("&lt;/dd&gt;&lt;/details&gt;&lt;script&gt;x&lt;/script&gt;\u{fffd}[31m\u{fffd}"));
        assert!(!part.contains(&"z".repeat(MAX_FIELD_CHARS + MAX_FIELD_CHARS)) && part.contains("omitted"));
    }
    assert_eq!(page.matches("</details>").count(), 1);
    assert!(!page.contains("<a ") && !page.contains("href=\"http"));
    Ok(())
}
