#[path = "common/types.rs"]
mod types;


use core_export::ecs::to_json;
use ecs_normalise::defender_events::{normalise_defender, DEFENDER_KINDS, MAX_RAW_PATH_CHARS, MISSING_THREAT_LABEL};
use ecs_normalise::error::{DefenderEventError, SysmonError};
use ecs_normalise::sysmon_input::{MAX_EVENT_BYTES, MAX_FIELDS};
use serde_json::Value;
use std::error::Error;
use types::TestResult;


const FIXTURES: [(&str, &str); 4] = [
    ("1116", include_str!("fixtures/defender_1116.xml")),
    ("1117", include_str!("fixtures/defender_1117.xml")),
    ("1118", include_str!("fixtures/defender_1118.xml")),
    ("1119", include_str!("fixtures/defender_1119.xml")),
];


const PROVIDER: &str = "Microsoft-Windows-Windows Defender";


const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";


const SHOWN: usize = 256;


const UNMAPPED_ID: u32 = 1120;


const LONG_PATH_BYTES: usize = 7_900;


const MEDIUM_PATH_CHARS: usize = 300;


const ENTRIES: usize = 10_000;


const HUGE_EVENT_BYTES: usize = 70_000;


const FORGED_PROVIDER: &str = "Evil-Provider-Marker-4242";


fn render(provider: &str, channel: &str, id: &str, time: &str, data: &str) -> String {
    format!(
        "<Event><System><Provider Name=\"{provider}\"/><EventID>{id}</EventID>{time}<Channel>{channel}</Channel><Computer>H</Computer></System>\
         <EventData>{data}</EventData></Event>"
    )
}


fn defender(id: &str, data: &str) -> String {
    render(PROVIDER, CHANNEL, id, "<TimeCreated SystemTime=\"2026-12-21T10:00:00Z\"/>", data)
}


fn data(name: &str, value: &str) -> String {
    format!("<Data Name=\"{name}\">{value}</Data>")
}


fn json_of(text: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(&to_json(&normalise_defender(text)?)?)?)
}


fn error_of(text: &str) -> Result<DefenderEventError, Box<dyn Error>> {
    match normalise_defender(text) {
        Ok(_) => Err(format!("expected an error for {text}").into()),
        Err(error) => Ok(error),
    }
}


fn text_at(event: &Value, pointer: &str) -> Option<String> {
    event.pointer(pointer).and_then(Value::as_str).map(str::to_owned)
}


fn threat_of(value: &str) -> Result<Option<String>, Box<dyn Error>> {
    Ok(text_at(&json_of(&defender("1116", &data("Threat Name", value)))?, "/ostyr/malware/name"))
}


#[test]
fn every_id_has_a_fixture_and_the_table_matches() -> TestResult {
    let ids: Vec<String> = DEFENDER_KINDS.iter().map(|kind| kind.id.to_string()).collect();
    let fixtures: Vec<String> = FIXTURES.iter().map(|(id, _)| (*id).to_string()).collect();
    assert_eq!(ids, fixtures);
    Ok(())
}


#[test]
fn each_id_maps_its_classification_and_fields() -> TestResult {
    let expected = [
        ("1116", "alert", "info", "malware_detected"),
        ("1117", "event", "info", "malware_action_taken"),
        ("1118", "event", "error", "malware_action_failed"),
        ("1119", "event", "error", "malware_critical_failure"),
    ];
    FIXTURES
        .iter()
        .zip(expected)
        .try_for_each(|((id, text), (_, kind, kind_type, action))| -> TestResult {
            let event = json_of(text)?;
            assert_eq!(text_at(&event, "/event/code").as_deref(), Some(*id));
            assert_eq!(text_at(&event, "/event/kind").as_deref(), Some(kind));
            assert_eq!(text_at(&event, "/event/type/0").as_deref(), Some(kind_type));
            assert_eq!(text_at(&event, "/event/action").as_deref(), Some(action));
            assert_eq!(text_at(&event, "/event/category/0").as_deref(), Some("malware"));
            assert_eq!(event.pointer("/event/category").and_then(Value::as_array).map(Vec::len), Some(1));
            assert_eq!(text_at(&event, "/event/dataset").as_deref(), Some("windows.defender"));
            assert_eq!(text_at(&event, "/event/provider").as_deref(), Some(PROVIDER));
            assert_eq!(text_at(&event, "/event/module").as_deref(), Some("windows"));
            assert_eq!(text_at(&event, "/host/os/type").as_deref(), Some("windows"));
            assert_eq!(text_at(&event, "/host/name").as_deref(), Some("ws"));
            assert_eq!(text_at(&event, "/ostyr/malware/name").as_deref(), Some("Virus:DOS/EICAR_Test_File"));
            assert_eq!(text_at(&event, "/ostyr/malware/severity").as_deref(), Some("Severe"));
            assert_eq!(
                text_at(&event, "/ostyr/malware/raw_path").as_deref(),
                Some("file:_C:\\Users\\labadmin\\eicar.txt")
            );
            assert_eq!(text_at(&event, "/file/path").as_deref(), Some("C:\\Users\\labadmin\\eicar.txt"));
            assert_eq!(text_at(&event, "/user/name").as_deref(), Some("WS\\labadmin"));
            assert_eq!(
                text_at(&event, "/process/name").as_deref(),
                Some("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
            );
            Ok(())
        })
}


#[test]
fn action_and_error_code_are_read_only_for_their_ids() -> TestResult {
    let texts: Vec<Value> = FIXTURES.iter().map(|(_, text)| json_of(text)).collect::<Result<_, _>>()?;
    let actions: Vec<Option<String>> = texts.iter().map(|event| text_at(event, "/ostyr/malware/action")).collect();
    let codes: Vec<Option<String>> = texts.iter().map(|event| text_at(event, "/ostyr/malware/error_code")).collect();
    assert_eq!(actions, [None, Some("Quarantine".to_string()), Some("Quarantine".to_string()), None]);
    assert_eq!(codes, [None, None, Some("0x80508023".to_string()), Some("0x80508023".to_string())]);
    Ok(())
}


#[test]
fn an_unmapped_id_is_unknown() -> TestResult {
    let error = error_of(&defender("1120", &data("Threat Name", "x")))?;
    assert!(matches!(error, DefenderEventError::Unknown(UNMAPPED_ID)));
    assert!(error.to_string().contains(&UNMAPPED_ID.to_string()));
    Ok(())
}


#[test]
fn a_missing_or_empty_threat_name_keeps_the_event_with_a_label() -> TestResult {
    let absent = json_of(&defender("1116", &data("Severity Name", "Severe")))?;
    let empty = json_of(&defender(
        "1116",
        &format!("{}{}", data("Threat Name", ""), data("Severity Name", "Severe")),
    ))?;
    [absent, empty].iter().for_each(|event| {
        assert_eq!(event.pointer("/ostyr/malware/name"), None);
        assert_eq!(text_at(event, "/ostyr/malware/severity").as_deref(), Some("Severe"));
        assert_eq!(text_at(event, &format!("/labels/{MISSING_THREAT_LABEL}")).as_deref(), Some("true"));
    });
    let named = json_of(&defender("1116", &data("Threat Name", "Unknown")))?;
    assert_eq!(text_at(&named, "/ostyr/malware/name").as_deref(), Some("Unknown"));
    assert_eq!(named.pointer(&format!("/labels/{MISSING_THREAT_LABEL}")), None);
    Ok(())
}


#[test]
fn an_event_with_no_entry_has_no_ostyr_group() -> TestResult {
    let event = json_of(&defender("1116", ""))?;
    assert_eq!(event.pointer("/ostyr"), None);
    assert_eq!(event.pointer("/file"), None);
    assert_eq!(event.pointer("/process"), None);
    assert_eq!(event.pointer("/user"), None);
    Ok(())
}


#[test]
fn a_long_path_is_cut_visibly_and_never_becomes_file_path() -> TestResult {
    let long = "a".repeat(LONG_PATH_BYTES);
    let event = json_of(&defender("1116", &data("Path", &format!("file:_{long}"))))?;
    let raw = text_at(&event, "/ostyr/malware/raw_path").ok_or("no raw_path")?;
    assert!(raw.starts_with("file:_aaa"));
    assert!(raw.ends_with(&format!("[cut, {} chars]", LONG_PATH_BYTES + "file:_".len())));
    assert_eq!(
        raw.chars().count(),
        MAX_RAW_PATH_CHARS + format!("[cut, {} chars]", LONG_PATH_BYTES + "file:_".len()).chars().count()
    );
    assert_eq!(event.pointer("/file"), None);
    Ok(())
}


#[test]
fn a_plain_path_over_the_field_cap_has_a_raw_path_and_no_file_path() -> TestResult {
    let path = format!("file:_{}", "b".repeat(MEDIUM_PATH_CHARS));
    let event = json_of(&defender("1116", &data("Path", &path)))?;
    assert_eq!(text_at(&event, "/ostyr/malware/raw_path"), Some(path));
    assert_eq!(event.pointer("/file"), None);
    let edge = format!("file:_{}", "c".repeat(SHOWN));
    let kept = json_of(&defender("1116", &data("Path", &edge)))?;
    assert_eq!(text_at(&kept, "/file/path").map(|found| found.chars().count()), Some(SHOWN));
    Ok(())
}


#[test]
fn a_container_chain_or_odd_prefix_never_sets_file_path() -> TestResult {
    let paths = [
        "containerfile:_C:\\a.zip;file:_C:\\a.zip->(Zip)->x.exe",
        "file:_C:\\a.zip->(Zip)->x.exe",
        "file:_C:\\a;b",
        "file:_C:\\a\nb",
        "C:\\plain.exe",
        "file:_",
    ];
    paths.iter().try_for_each(|path| -> TestResult {
        let event = json_of(&defender("1116", &data("Path", path)))?;
        assert_eq!(event.pointer("/file"), None, "{path}");
        assert!(event.pointer("/ostyr/malware/raw_path").is_some());
        Ok(())
    })
}


#[test]
fn hostile_text_stays_data_and_is_cleaned() -> TestResult {
    assert_eq!(threat_of("a\nb")?.as_deref(), Some("a\u{FFFD}b"));
    assert_eq!(threat_of("x\u{202E}y\u{7F}z")?.as_deref(), Some("x\u{FFFD}y\u{FFFD}z"));
    assert_eq!(
        threat_of("&lt;script&gt;alert(1)&lt;/script&gt;")?.as_deref(),
        Some("<script>alert(1)</script>")
    );
    let long = threat_of(&"t".repeat(LONG_PATH_BYTES))?.ok_or("no name")?;
    assert!(long.ends_with(&format!("[cut, {LONG_PATH_BYTES} chars]")));
    assert_eq!(long.chars().count(), SHOWN + format!("[cut, {LONG_PATH_BYTES} chars]").chars().count());
    let path = json_of(&defender("1116", &data("Path", "file:_C:\\a\u{202E}fdp.exe")))?;
    assert_eq!(text_at(&path, "/file/path").as_deref(), Some("C:\\a\u{FFFD}fdp.exe"));
    assert_eq!(text_at(&path, "/ostyr/malware/raw_path").as_deref(), Some("file:_C:\\a\u{FFFD}fdp.exe"));
    let user = json_of(&defender("1116", &data("Detection User", "WS\\a\u{3000}")))?;
    assert_eq!(text_at(&user, "/user/name").as_deref(), Some("WS\\a\u{FFFD}"));
    Ok(())
}


#[test]
fn a_path_shaped_like_xml_cannot_forge_another_entry() -> TestResult {
    let forged = "file:_C:\\a&lt;/Data&gt;&lt;Data Name=\"Threat Name\"&gt;x";
    let event = json_of(&defender("1116", &format!("{}{}", data("Path", forged), data("Threat Name", "Real"))))?;
    assert_eq!(text_at(&event, "/ostyr/malware/name").as_deref(), Some("Real"));
    assert!(text_at(&event, "/ostyr/malware/raw_path")
        .ok_or("no raw_path")?
        .contains("</Data><Data Name="));
    assert_eq!(text_at(&event, "/file/path").as_deref(), Some("C:\\a</Data><Data Name=\"Threat Name\">x"));
    let raw = defender(
        "1116",
        &format!(
            "<Data Name=\"Path\">a</Data><Data Name=\"Threat Name\">x</Data>{}",
            data("Threat Name", "y")
        ),
    );
    assert!(matches!(error_of(&raw)?, DefenderEventError::Event(SysmonError::Duplicate(_))));
    Ok(())
}


#[test]
fn the_category_is_fixed_whatever_the_event_says() -> TestResult {
    let steer = format!(
        "{}{}{}",
        data("event.category", "process"),
        data("Category Name", "authentication"),
        data("Threat Name", "x")
    );
    let event = json_of(&defender("1116", &steer))?;
    assert_eq!(event.pointer("/event/category"), Some(&serde_json::json!(["malware"])));
    assert_eq!(event.pointer("/event/type"), Some(&serde_json::json!(["info"])));
    Ok(())
}


#[test]
fn the_provider_and_the_channel_are_both_checked() -> TestResult {
    let time = "<TimeCreated SystemTime=\"2026-12-21T10:00:00Z\"/>";
    let other = render("Microsoft-Windows-Security-Auditing", CHANNEL, "1116", time, "");
    let wrong_channel = render(PROVIDER, "Security", "1116", time, "");
    let forged = render(FORGED_PROVIDER, CHANNEL, "1116", time, "");
    assert!(matches!(error_of(&other)?, DefenderEventError::Provider));
    assert!(matches!(error_of(&wrong_channel)?, DefenderEventError::Channel));
    let forged_error = error_of(&forged)?;
    assert!(matches!(forged_error, DefenderEventError::Provider));
    assert!(!format!("{forged_error} {forged_error:?}").contains(FORGED_PROVIDER));
    let bare = "<Event><System><EventID>1116</EventID><TimeCreated SystemTime=\"2026-12-21T10:00:00Z\"/></System></Event>";
    assert!(matches!(error_of(bare)?, DefenderEventError::Provider));
    let no_channel = format!(
        "<Event><System><Provider Name=\"{PROVIDER}\"/><EventID>1116</EventID><TimeCreated SystemTime=\"2026-12-21T10:00:00Z\"/></System></Event>"
    );
    assert!(matches!(error_of(&no_channel)?, DefenderEventError::Channel));
    Ok(())
}


#[test]
fn ids_must_be_canonical() -> TestResult {
    assert!(matches!(
        error_of(&defender("01116", ""))?,
        DefenderEventError::Event(SysmonError::BadEventId(_))
    ));
    assert!(matches!(
        error_of(&defender("1116x", ""))?,
        DefenderEventError::Event(SysmonError::BadEventId(_))
    ));
    assert!(json_of(&defender(" 1116 ", ""))?.pointer("/event/code") == Some(&serde_json::json!("1116")));
    Ok(())
}


#[test]
fn size_count_and_duplicate_bounds_refuse_the_event() -> TestResult {
    let huge = defender("1116", &data("Path", &"p".repeat(HUGE_EVENT_BYTES)));
    assert!(matches!(
        error_of(&huge)?,
        DefenderEventError::Event(SysmonError::TooLong { max: MAX_EVENT_BYTES })
    ));
    let many: String = (0..ENTRIES).map(|index| data(&format!("N{index}"), "v")).collect();
    let flood = defender("1116", &many);
    assert!(matches!(
        error_of(&flood)?,
        DefenderEventError::Event(SysmonError::TooLong { max: MAX_EVENT_BYTES })
    ));
    let fields: String = (0..=MAX_FIELDS).map(|index| data(&format!("N{index}"), "v")).collect();
    assert!(matches!(
        error_of(&defender("1116", &fields))?,
        DefenderEventError::Event(SysmonError::TooManyFields { max: MAX_FIELDS })
    ));
    let twice = defender("1116", &format!("{}{}", data("Threat Name", "a"), data("Threat Name", "b")));
    assert!(matches!(error_of(&twice)?, DefenderEventError::Event(SysmonError::Duplicate(_))));
    Ok(())
}


#[test]
fn a_doctype_is_ignored_and_its_entity_is_refused() -> TestResult {
    let plain = format!("<!DOCTYPE e [<!ENTITY x \"boom\">]>{}", defender("1116", &data("Threat Name", "ok")));
    assert_eq!(text_at(&json_of(&plain)?, "/ostyr/malware/name").as_deref(), Some("ok"));
    let used = format!("<!DOCTYPE e [<!ENTITY x \"boom\">]>{}", defender("1116", &data("Threat Name", "&x;")));
    assert!(matches!(error_of(&used)?, DefenderEventError::Event(SysmonError::UnknownEntity(_))));
    Ok(())
}


#[test]
fn the_time_comes_from_the_system_element_only() -> TestResult {
    let none = render(PROVIDER, CHANNEL, "1116", "", "");
    assert!(matches!(error_of(&none)?, DefenderEventError::Event(SysmonError::MissingField(_))));
    let garbage = render(PROVIDER, CHANNEL, "1116", "<TimeCreated SystemTime=\"yesterday\"/>", "");
    assert!(matches!(error_of(&garbage)?, DefenderEventError::Event(SysmonError::BadTime(_))));
    let steer = defender("1116", &data("Detection Time", "2000-01-01T00:00:00Z"));
    assert_eq!(text_at(&json_of(&steer)?, "/@timestamp").as_deref(), Some("2026-12-21T10:00:00Z"));
    Ok(())
}
