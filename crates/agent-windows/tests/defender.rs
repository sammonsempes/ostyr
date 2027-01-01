#[path = "common/types.rs"]
mod types;


use agent_windows::defender::{
    defender_args, is_leap, is_utc_time, DEFAULT_DEFENDER_INTERVAL_SECONDS, DEFENDER_DEADLINE_SECONDS, DEFENDER_MAX_OUTPUT_BYTES, MAX_ASR_RULES,
    MIN_DEFENDER_INTERVAL_SECONDS, POWERSHELL_PATH, SCRIPT, STATUS_FIELDS,
};
use agent_windows::defender_parse::{action_name, parse_defender, refusal_reason};
use agent_windows::defender_run::{
    defender_line, defender_once, defender_refused_line, finding_text, joined_parts, parsed_reading, run_defender_rounds,
};
use agent_windows::error::{DefenderError, RunError};
use agent_windows::metrics::accept_host_name;
use agent_windows::model::{DefenderRefusal, RunEnd, RunRequest};
use serde_json::{json, Map, Value};
use siem_ingest::parse::check_message;
use std::io;
use std::sync::LazyLock;
use time::OffsetDateTime;
use types::TestResult;


static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


const GUID: &str = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84";


const MARKER: &str = "SECRETMARKER";


const COMPUTER: &str = "WIN-01";


const LONG_NAME: usize = 300;


const FIELD_COUNT: usize = 9;


const OVER_LIMIT: usize = 65;


const HOSTILE_ELEMENTS: usize = 3_000;


const RUNS: u32 = 3;


const DEEP: usize = 200;


const SMALL_INTERVAL: u64 = 299;


const SIGNATURE_AGE: u64 = 2;


const AUDIT: u64 = 2;


const NUMBER: u64 = 5;


const WARN: u64 = 6;


const UNKNOWN_ACTION: u64 = 3;


const UNKNOWN_MODE: u64 = 9;


const OVER_ACTION: u64 = 256;


const REFUSED_COUNT: u64 = 7;


const OVER_U32: u64 = 4_294_967_296;


const FRACTION: f64 = 1.5;


const DEFAULT_INTERVAL: u64 = 3_600;


const YEAR_2000: u32 = 2_000;


const YEAR_1900: u32 = 1_900;


const YEAR_2024: u32 = 2_024;


const YEAR_2023: u32 = 2_023;


const LINES: usize = 3;


const DEFENDER_SECOND: i64 = 1_766_448_123;


const DEFENDER_TIME: &str = "\"@timestamp\":\"2025-12-23T00:02:03Z\"";


const FLAGS: [(&str, &str, &str); 6] = [
    ("AMServiceEnabled", "am_service_enabled", "service"),
    ("AntivirusEnabled", "antivirus_enabled", "antivirus"),
    ("RealTimeProtectionEnabled", "real_time_protection_enabled", "real_time"),
    ("BehaviorMonitorEnabled", "behavior_monitor_enabled", "behavior_monitor"),
    ("IoavProtectionEnabled", "ioav_protection_enabled", "ioav"),
    ("IsTamperProtected", "tamper_protected", "tamper"),
];


const LINE_LIMIT: usize = 524_288;


const OUTPUT_CAP: usize = 65_536;


const DEADLINE: u64 = 60;


const LONG_MODE: usize = 41;


const REFUSED_PAIRS: u64 = 3;


const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];


const BAD_UTF8: [u8; 3] = [0xFF, 0xFE, 0x7B];


fn base() -> Value {
    json!({
        "status": {
            "AMServiceEnabled": true,
            "AntivirusEnabled": true,
            "RealTimeProtectionEnabled": false,
            "BehaviorMonitorEnabled": true,
            "IoavProtectionEnabled": true,
            "IsTamperProtected": true,
            "AntivirusSignatureLastUpdated": "2026-11-20T04:51:39.0000000Z",
            "AntivirusSignatureAge": SIGNATURE_AGE,
            "AMRunningMode": "Normal"
        },
        "preference": {
            "AttackSurfaceReductionRules_Ids": null,
            "AttackSurfaceReductionRules_Actions": null,
            "EnableControlledFolderAccess": 0
        }
    })
}


fn parsed(root: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    let map = parse_defender(root.to_string().as_bytes()).map_err(|refusal| format!("{refusal:?}"))?;
    Ok(Value::Object(map))
}


fn set(root: &mut Value, pointer: &str, value: Value) -> TestResult {
    *root.pointer_mut(pointer).ok_or("no such pointer")? = value;
    Ok(())
}


fn remove(root: &mut Value, section: &str, key: &str) -> TestResult {
    root.pointer_mut(section)
        .and_then(Value::as_object_mut)
        .ok_or("no such section")?
        .remove(key);
    Ok(())
}


fn unknown_of(defender: &Value) -> Result<Vec<(String, String)>, Box<dyn std::error::Error>> {
    let list = defender.get("unknown").and_then(Value::as_array).ok_or("no unknown list")?;
    Ok(list
        .iter()
        .map(|entry| {
            let field = entry.get("field").and_then(Value::as_str).unwrap_or("?").to_string();
            let reason = entry.get("reason").and_then(Value::as_str).unwrap_or("?").to_string();
            (field, reason)
        })
        .collect())
}


fn refusal_of(bytes: &[u8]) -> Result<DefenderRefusal, Box<dyn std::error::Error>> {
    assert!(*LOGGING);
    Ok(parse_defender(bytes).err().ok_or("expected a refusal")?)
}


fn rules_root(ids: Value, actions: Value) -> Result<Value, Box<dyn std::error::Error>> {
    let mut root = base();
    set(&mut root, "/preference/AttackSurfaceReductionRules_Ids", ids)?;
    set(&mut root, "/preference/AttackSurfaceReductionRules_Actions", actions)?;
    Ok(root)
}


#[test]
fn the_argument_vector_is_the_const_script_and_flags_only() -> TestResult {
    let expected = [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        SCRIPT,
    ];
    assert_eq!(defender_args(), expected);
    assert_eq!(POWERSHELL_PATH, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    for qualified in [
        "Defender\\Get-MpComputerStatus",
        "Defender\\Get-MpPreference",
        "Microsoft.PowerShell.Utility\\Select-Object",
        "Microsoft.PowerShell.Utility\\ConvertTo-Json -Compress -Depth 3",
    ] {
        assert!(SCRIPT.contains(qualified));
    }
    assert!(SCRIPT.starts_with("$ErrorActionPreference = 'SilentlyContinue'; $env:Path = 'C:\\Windows\\System32;C:\\Windows'; "));
    assert_eq!(
        SCRIPT.matches("Select-Object").count(),
        SCRIPT.matches("Microsoft.PowerShell.Utility\\Select-Object").count()
    );
    assert_eq!(SCRIPT.matches("Get-Mp").count(), SCRIPT.matches("Defender\\Get-Mp").count());
    assert!(SCRIPT.contains("$env:PSModulePath = $env:SystemRoot"));
    assert_eq!(DEFAULT_DEFENDER_INTERVAL_SECONDS, DEFAULT_INTERVAL);
    Ok(())
}


#[test]
fn every_field_present_gives_every_value() -> TestResult {
    let defender = parsed(&base())?;
    assert_eq!(defender.get("real_time_protection_enabled"), Some(&json!(false)));
    assert_eq!(defender.get("tamper_protected"), Some(&json!(true)));
    assert_eq!(defender.get("antivirus_signature_age"), Some(&json!(SIGNATURE_AGE)));
    assert_eq!(defender.get("am_running_mode"), Some(&json!("Normal")));
    assert_eq!(
        defender.get("antivirus_signature_last_updated"),
        Some(&json!("2026-11-20T04:51:39.0000000Z"))
    );
    assert_eq!(defender.get("controlled_folder_access_name"), Some(&json!("disabled")));
    assert_eq!(defender.get("asr_rules"), Some(&json!([])));
    assert!(unknown_of(&defender)?.is_empty());
    assert_eq!(defender.get("findings"), Some(&json!([])));
    Ok(())
}


#[test]
fn each_missing_field_is_named_absent_with_reason_missing() -> TestResult {
    assert_eq!(STATUS_FIELDS.len(), FIELD_COUNT);
    STATUS_FIELDS.iter().try_for_each(|spec| {
        let mut root = base();
        remove(&mut root, "/status", spec.source)?;
        let defender = parsed(&root)?;
        assert!(defender.get(spec.name).is_none());
        assert_eq!(unknown_of(&defender)?, vec![(spec.name.to_string(), "missing".to_string())]);
        Ok(())
    })
}


#[test]
fn a_null_value_is_missing() -> TestResult {
    let mut root = base();
    set(&mut root, "/status/AntivirusSignatureLastUpdated", Value::Null)?;
    assert_eq!(
        unknown_of(&parsed(&root)?)?,
        vec![("antivirus_signature_last_updated".to_string(), "missing".to_string())]
    );
    Ok(())
}


#[test]
fn a_wrong_typed_value_is_named_wrong_type() -> TestResult {
    let cases = [
        ("/status/AMServiceEnabled", json!("true"), "am_service_enabled"),
        ("/status/AntivirusSignatureAge", json!(true), "antivirus_signature_age"),
        ("/status/AMRunningMode", json!(1), "am_running_mode"),
        ("/status/AntivirusSignatureLastUpdated", json!(NUMBER), "antivirus_signature_last_updated"),
        ("/preference/EnableControlledFolderAccess", json!("1"), "controlled_folder_access"),
    ];
    cases.iter().try_for_each(|(pointer, value, name)| {
        let mut root = base();
        set(&mut root, pointer, value.clone())?;
        let defender = parsed(&root)?;
        assert_eq!(unknown_of(&defender)?, vec![((*name).to_string(), "wrong_type".to_string())]);
        assert!(defender.get(*name).is_none());
        Ok(())
    })
}


#[test]
fn a_refused_value_is_named_refused_and_never_echoed() -> TestResult {
    let long = "A".repeat(MAX_ASR_RULES);
    let cases = [
        ("/status/AntivirusSignatureAge", json!(OVER_U32), "antivirus_signature_age"),
        ("/status/AntivirusSignatureAge", json!(-1), "antivirus_signature_age"),
        ("/status/AntivirusSignatureAge", json!(FRACTION), "antivirus_signature_age"),
        ("/status/AMRunningMode", json!(format!("{MARKER}!")), "am_running_mode"),
        ("/status/AMRunningMode", json!(""), "am_running_mode"),
        ("/status/AMRunningMode", json!(long), "am_running_mode"),
        (
            "/status/AntivirusSignatureLastUpdated",
            json!("\\/Date(1763614299000)\\/"),
            "antivirus_signature_last_updated",
        ),
        ("/status/AntivirusSignatureLastUpdated", json!(MARKER), "antivirus_signature_last_updated"),
    ];
    cases.iter().try_for_each(|(pointer, value, name)| {
        let mut root = base();
        set(&mut root, pointer, value.clone())?;
        let defender = parsed(&root)?;
        assert_eq!(unknown_of(&defender)?, vec![((*name).to_string(), "refused".to_string())]);
        assert!(!defender.to_string().contains(MARKER));
        Ok(())
    })
}


#[test]
fn controlled_folder_access_modes_are_named() -> TestResult {
    let names = [(0, "disabled"), (1, "enabled"), (AUDIT, "audit_mode"), (UNKNOWN_MODE, "unknown")];
    names.iter().try_for_each(|(mode, name)| {
        let mut root = base();
        set(&mut root, "/preference/EnableControlledFolderAccess", json!(mode))?;
        assert_eq!(parsed(&root)?.get("controlled_folder_access_name"), Some(&json!(name)));
        Ok(())
    })
}


#[test]
fn time_text_accepts_only_the_seven_digit_utc_form() -> TestResult {
    let good = [
        "2026-11-20T04:51:39.0000000Z",
        "2024-02-29T23:59:59.9999999Z",
        "0000-01-01T00:00:00.0000000Z",
        "9999-12-31T23:59:59.1234567Z",
    ];
    let bad = [
        "2026-11-20T04:51:39Z",
        "2026-11-20T04:51:39.0000000+01:00",
        "2026-13-20T04:51:39.0000000Z",
        "2026-00-20T04:51:39.0000000Z",
        "2026-11-00T04:51:39.0000000Z",
        "2026-11-31T04:51:39.0000000Z",
        "2023-02-29T04:51:39.0000000Z",
        "1900-02-29T04:51:39.0000000Z",
        "2026-11-20T24:51:39.0000000Z",
        "2026-11-20T04:60:39.0000000Z",
        "2026-11-20T04:51:60.0000000Z",
        "2026-11-20T04:51:39.0000000Z\0",
        "2026-11-20T04:51:39.000000\u{ff10}Z",
        "2026-11-20 04:51:39.0000000Z",
        "２026-11-20T04:51:39.0000000Z",
        "",
        "2026",
    ];
    assert!(good.iter().all(|text| is_utc_time(text)));
    assert!(bad.iter().all(|text| !is_utc_time(text)));
    assert!(is_leap(YEAR_2000) && !is_leap(YEAR_1900) && is_leap(YEAR_2024) && !is_leap(YEAR_2023));
    Ok(())
}


#[test]
fn one_rule_in_audit_mode_is_a_list_of_one() -> TestResult {
    let defender = parsed(&rules_root(json!([GUID]), json!([AUDIT]))?)?;
    assert_eq!(
        defender.get("asr_rules"),
        Some(&json!([{"id": GUID, "action": AUDIT, "action_name": "audit"}]))
    );
    Ok(())
}


#[test]
fn a_guid_is_lower_cased() -> TestResult {
    let defender = parsed(&rules_root(json!([GUID.to_ascii_uppercase()]), json!([1]))?)?;
    assert_eq!(
        defender.get("asr_rules"),
        Some(&json!([{"id": GUID, "action": 1, "action_name": "block"}]))
    );
    Ok(())
}


#[test]
fn unequal_arrays_are_one_named_finding_and_no_pairing() -> TestResult {
    let defender = parsed(&rules_root(json!([GUID, GUID]), json!([1]))?)?;
    assert_eq!(defender.get("findings"), Some(&json!(["asr_arrays_mismatch"])));
    assert!(defender.get("asr_rules").is_none());
    let one_null = parsed(&rules_root(Value::Null, json!([1]))?)?;
    assert_eq!(one_null.get("findings"), Some(&json!(["asr_arrays_mismatch"])));
    Ok(())
}


#[test]
fn sixty_five_rules_are_refused_by_name_with_no_element_read() -> TestResult {
    let ids = vec![GUID; OVER_LIMIT];
    let actions = vec![1; OVER_LIMIT];
    let defender = parsed(&rules_root(json!(ids), json!(actions))?)?;
    assert!(defender.get("asr_rules").is_none());
    assert_eq!(defender.get("asr_rules_over_limit"), Some(&json!(OVER_LIMIT)));
    assert_eq!(defender.get("findings"), Some(&json!(["asr_rules_over_limit"])));
    let exact = parsed(&rules_root(json!(vec![GUID; MAX_ASR_RULES]), json!(vec![1; MAX_ASR_RULES]))?)?;
    assert_eq!(exact.get("asr_rules").and_then(Value::as_array).map(Vec::len), Some(MAX_ASR_RULES));
    Ok(())
}


#[test]
fn a_huge_array_of_hostile_elements_is_counted_not_built() -> TestResult {
    let element = "[[[[[[[[[[1]]]]]]]]]]";
    let items = vec![element; HOSTILE_ELEMENTS].join(",");
    let text = format!(
        r#"{{"status":{{"AMServiceEnabled":true}},"preference":{{"AttackSurfaceReductionRules_Ids":[{items}],"AttackSurfaceReductionRules_Actions":[]}}}}"#
    );
    let defender = parse_defender(text.as_bytes()).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(defender.get("findings"), Some(&json!(["asr_arrays_mismatch"])));
    assert!(defender.get("asr_rules").is_none());
    Ok(())
}


#[test]
fn sixty_five_deeply_nested_ids_are_counted_not_built() -> TestResult {
    let element = format!("{}1{}", "[".repeat(DEEP), "]".repeat(DEEP));
    let ids = vec![element; OVER_LIMIT].join(",");
    let actions = vec!["1"; OVER_LIMIT].join(",");
    let text = format!(
        r#"{{"status":{{"AMServiceEnabled":true}},"preference":{{"AttackSurfaceReductionRules_Ids":[{ids}],"AttackSurfaceReductionRules_Actions":[{actions}]}}}}"#
    );
    let defender = parse_defender(text.as_bytes()).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(defender.get("findings"), Some(&json!(["asr_rules_over_limit"])));
    assert_eq!(defender.get("asr_rules_over_limit"), Some(&json!(OVER_LIMIT)));
    Ok(())
}


#[test]
fn a_duplicated_status_key_is_malformed_and_a_bad_number_is_wrong_type() -> TestResult {
    assert_eq!(
        refusal_of(br#"{"status":{"AMServiceEnabled":true,"AMServiceEnabled":false}}"#)?,
        DefenderRefusal::Malformed
    );
    let mut root = base();
    set(&mut root, "/status/AntivirusSignatureAge", json!(0))?;
    let text = root.to_string().replace("\"AntivirusSignatureAge\":0", "\"AntivirusSignatureAge\":1e999");
    let defender = Value::Object(parse_defender(text.as_bytes()).map_err(|refusal| format!("{refusal:?}"))?);
    assert!(unknown_of(&defender)?.contains(&("antivirus_signature_age".to_string(), "wrong_type".to_string())));
    let nested = br#"{"status":{"AMServiceEnabled":{"a":[1]},"AntivirusEnabled":true}}"#;
    let kept = Value::Object(parse_defender(nested).map_err(|refusal| format!("{refusal:?}"))?);
    assert!(unknown_of(&kept)?.contains(&("am_service_enabled".to_string(), "wrong_type".to_string())));
    Ok(())
}


#[test]
fn an_id_element_that_cannot_be_built_refuses_its_pair() -> TestResult {
    let text =
        br#"{"status":{"AMServiceEnabled":true},"preference":{"AttackSurfaceReductionRules_Ids":[1e999],"AttackSurfaceReductionRules_Actions":[1]}}"#;
    let defender = parse_defender(text).map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(defender.get("asr_rules_refused"), Some(&json!(1)));
    assert_eq!(defender.get("findings"), Some(&json!(["asr_rules_refused"])));
    Ok(())
}


#[test]
fn an_empty_status_is_unavailable_and_a_non_object_preference_is_wrong_type() -> TestResult {
    assert_eq!(refusal_of(br#"{"status":{},"preference":{}}"#)?, DefenderRefusal::Unavailable);
    let mut root = base();
    set(&mut root, "/preference", json!("text"))?;
    let reasons = unknown_of(&parsed(&root)?)?;
    assert!(reasons.contains(&("controlled_folder_access".to_string(), "wrong_type".to_string())));
    assert!(reasons.contains(&("asr_rules".to_string(), "wrong_type".to_string())));
    Ok(())
}


#[test]
fn a_non_guid_id_or_a_bad_action_is_refused_and_counted() -> TestResult {
    let lookalike = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc8\u{0663}";
    let ids = json!([
        GUID,
        "not-a-guid",
        lookalike,
        format!("{GUID}\0"),
        "75668c1f173b5-4cf0-bb93-3ecf5cb7cc84",
        GUID,
        GUID,
        NUMBER
    ]);
    let actions = json!([1, 1, 1, 1, 1, OVER_ACTION, "1", 1]);
    let defender = parsed(&rules_root(ids, actions)?)?;
    assert_eq!(defender.get("asr_rules").and_then(Value::as_array).map(Vec::len), Some(1));
    assert_eq!(defender.get("asr_rules_refused"), Some(&json!(REFUSED_COUNT)));
    assert_eq!(defender.get("findings"), Some(&json!(["asr_rules_refused"])));
    Ok(())
}


#[test]
fn a_missing_or_bare_asr_array_is_named_unknown() -> TestResult {
    let mut no_ids = base();
    remove(&mut no_ids, "/preference", "AttackSurfaceReductionRules_Ids")?;
    assert_eq!(unknown_of(&parsed(&no_ids)?)?, vec![("asr_rules".to_string(), "missing".to_string())]);
    let mut no_actions = base();
    remove(&mut no_actions, "/preference", "AttackSurfaceReductionRules_Actions")?;
    assert_eq!(unknown_of(&parsed(&no_actions)?)?, vec![("asr_rules".to_string(), "missing".to_string())]);
    let bare = parsed(&rules_root(json!(GUID), json!([1]))?)?;
    assert_eq!(unknown_of(&bare)?, vec![("asr_rules".to_string(), "wrong_type".to_string())]);
    let bare_actions = parsed(&rules_root(json!([GUID]), json!(1))?)?;
    assert_eq!(unknown_of(&bare_actions)?, vec![("asr_rules".to_string(), "wrong_type".to_string())]);
    Ok(())
}


#[test]
fn a_missing_preference_section_names_every_preference_field() -> TestResult {
    let mut root = base();
    root.as_object_mut().ok_or("not an object")?.remove("preference");
    let reasons = unknown_of(&parsed(&root)?)?;
    assert!(reasons.contains(&("controlled_folder_access".to_string(), "missing".to_string())));
    assert!(reasons.contains(&("asr_rules".to_string(), "missing".to_string())));
    Ok(())
}


#[test]
fn a_bom_before_the_json_is_dropped() -> TestResult {
    let mut bytes = UTF8_BOM.to_vec();
    bytes.extend_from_slice(base().to_string().as_bytes());
    assert!(parse_defender(&bytes).is_ok());
    Ok(())
}


#[test]
fn empty_or_null_status_is_defender_unavailable() -> TestResult {
    assert_eq!(refusal_of(b"")?, DefenderRefusal::Unavailable);
    assert_eq!(refusal_of(b" \r\n\t ")?, DefenderRefusal::Unavailable);
    assert_eq!(refusal_of(br#"{"status":null,"preference":null}"#)?, DefenderRefusal::Unavailable);
    assert_eq!(refusal_of(br#"{"preference":{}}"#)?, DefenderRefusal::Unavailable);
    assert_eq!(refusal_reason(DefenderRefusal::Unavailable), "defender_unavailable");
    Ok(())
}


#[test]
fn undecodable_and_malformed_output_is_refused_with_fixed_reasons() -> TestResult {
    assert_eq!(refusal_of(&BAD_UTF8)?, DefenderRefusal::Undecodable);
    assert_eq!(refusal_of(format!("{{{MARKER}").as_bytes())?, DefenderRefusal::Malformed);
    assert_eq!(refusal_of(b"[1,2]")?, DefenderRefusal::Malformed);
    assert_eq!(refusal_of(br#"{"status":"x"}"#)?, DefenderRefusal::Malformed);
    let deep = format!("{}{}", "[".repeat(DEEP), "]".repeat(DEEP));
    assert_eq!(refusal_of(deep.as_bytes())?, DefenderRefusal::Malformed);
    assert_eq!(refusal_of(format!("{}{MARKER}", base()).as_bytes())?, DefenderRefusal::Malformed);
    assert_eq!(refusal_reason(DefenderRefusal::Undecodable), "undecodable");
    assert_eq!(refusal_reason(DefenderRefusal::Malformed), "malformed");
    let line = parsed_reading(format!("{{{MARKER}").as_bytes(), None, OffsetDateTime::UNIX_EPOCH).line;
    assert!(!line.contains(MARKER));
    assert!(line.contains("\"refused\":\"malformed\""));
    Ok(())
}


#[test]
fn action_names_follow_the_documented_numbers() -> TestResult {
    let names = [
        (0, "off"),
        (1, "block"),
        (AUDIT, "audit"),
        (NUMBER, "not_configured"),
        (WARN, "warn"),
        (UNKNOWN_ACTION, "unknown"),
    ];
    assert!(names.iter().all(|(number, name)| action_name(*number) == *name));
    Ok(())
}


fn no_time() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}


fn defender_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(DEFENDER_SECOND).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn refused_state(reason: &str) -> Value {
    json!({
        "service": "unknown",
        "antivirus": "unknown",
        "real_time": "unknown",
        "behavior_monitor": "unknown",
        "ioav": "unknown",
        "tamper": "unknown",
        "folder_access": "unknown",
        "refused": reason,
    })
}


fn columns_of(root: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    let line: Value = serde_json::from_str(&parsed_reading(root.to_string().as_bytes(), None, OffsetDateTime::UNIX_EPOCH).line)?;
    Ok(line.pointer("/ostyr/defender").ok_or("no defender columns")?.clone())
}


fn run_once(end: Result<RunEnd, RunError>, output: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(&run_named(end, output, Some(COMPUTER))?)?)
}


fn run_named(end: Result<RunEnd, RunError>, output: &[u8], host: Option<&str>) -> Result<String, Box<dyn std::error::Error>> {
    let mut seen: Vec<(String, Vec<String>, usize, u64)> = Vec::new();
    assert!(*LOGGING);
    let mut pending = Some(end);
    let mut runner = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| {
        seen.push((
            request.program.to_string(),
            request.args.to_vec(),
            request.max_bytes,
            request.deadline_seconds,
        ));
        sink(output);
        pending.take().unwrap_or(Err(RunError::Reader))
    };
    let line = defender_once(&mut runner, host, no_time).line;
    assert_eq!(seen.len(), 1);
    let (program, args, max_bytes, deadline) = seen.first().ok_or("no request")?;
    assert_eq!(program, POWERSHELL_PATH);
    assert_eq!(args, &defender_args());
    assert_eq!(*max_bytes, DEFENDER_MAX_OUTPUT_BYTES);
    assert_eq!(*deadline, DEFENDER_DEADLINE_SECONDS);
    Ok(line)
}


fn reason_of(line: &Value) -> Option<&str> {
    line.pointer("/ostyr/defender/refused").and_then(Value::as_str)
}


#[test]
fn a_run_gives_one_state_line() -> TestResult {
    let line = run_once(Ok(RunEnd::Done), base().to_string().as_bytes())?;
    assert_eq!(line.pointer("/event/dataset"), Some(&json!("ostyr.windows.defender")));
    assert_eq!(line.pointer("/event/kind"), Some(&json!("state")));
    assert_eq!(line.pointer("/ostyr/defender/tamper"), Some(&json!("on")));
    assert!(line.pointer("/ostyr/defender/refused").is_none());
    Ok(())
}


#[test]
fn a_failed_run_is_one_refused_line_with_a_fixed_reason_and_no_values() -> TestResult {
    let partial = base().to_string();
    let cases = [
        (Ok(RunEnd::Deadline), "timeout"),
        (Ok(RunEnd::Failed(Some(1))), "exit_nonzero"),
        (Ok(RunEnd::Failed(None)), "no_exit_code"),
        (Ok(RunEnd::Capped), "oversized"),
        (Err(RunError::Reader), "run_failed"),
    ];
    cases.into_iter().try_for_each(|(end, reason)| {
        let line = run_once(end, partial.as_bytes())?;
        assert_eq!(reason_of(&line), Some(reason));
        assert_eq!(line.pointer("/ostyr/defender"), Some(&refused_state(reason)));
        assert_eq!(
            line.pointer("/event"),
            Some(&json!({"kind": "state", "category": ["host"], "type": ["info"], "dataset": "ostyr.windows.defender"}))
        );
        assert!(line.get("agent").is_none());
        Ok(())
    })
}


/// One run of the tool: how it ends, what it prints and the reason its line must give, none for a good one.
struct Run {
    end: Result<RunEnd, RunError>,
    output: Vec<u8>,
    reason: Option<&'static str>,
}


/// Every way a run can end: the good answer, each end of the tool and each answer the parser refuses.
fn every_run() -> Vec<Run> {
    let good = || base().to_string().into_bytes();
    let run = |end: Result<RunEnd, RunError>, output: Vec<u8>, reason: Option<&'static str>| Run { end, output, reason };
    vec![
        run(Ok(RunEnd::Done), good(), None),
        run(Ok(RunEnd::Deadline), good(), Some("timeout")),
        run(Ok(RunEnd::Failed(Some(1))), good(), Some("exit_nonzero")),
        run(Ok(RunEnd::Failed(None)), good(), Some("no_exit_code")),
        run(Ok(RunEnd::Capped), good(), Some("oversized")),
        run(Err(RunError::Reader), good(), Some("run_failed")),
        run(Ok(RunEnd::Done), Vec::new(), Some("defender_unavailable")),
        run(Ok(RunEnd::Done), b"{".to_vec(), Some("malformed")),
        run(Ok(RunEnd::Done), BAD_UTF8.to_vec(), Some("undecodable")),
    ]
}


#[test]
fn the_line_of_every_run_can_be_selected_by_category_and_folded_by_host() -> TestResult {
    every_run().into_iter().try_for_each(|run| -> TestResult {
        let reason = run.reason;
        let text = run_named(run.end, &run.output, Some(COMPUTER))?;
        assert_eq!(check_message(text.as_bytes(), LINE_LIMIT)?, no_time(), "{reason:?}");
        let line: Value = serde_json::from_str(&text)?;
        assert_eq!(reason_of(&line), reason);
        assert_eq!(line.pointer("/event/category"), Some(&json!(["host"])), "{reason:?}");
        assert_eq!(line.pointer("/event/type"), Some(&json!(["info"])), "{reason:?}");
        assert_eq!(
            line.get("host"),
            Some(&json!({"name": COMPUTER, "os": {"type": "windows"}})),
            "{reason:?}"
        );
        Ok(())
    })
}


#[test]
fn a_name_that_is_no_host_label_is_an_absent_key_and_the_rest_of_the_line_is_equal() -> TestResult {
    let names = ["a\"b".to_owned(), "x".repeat(LONG_NAME), String::new()];
    names.into_iter().try_for_each(|name| -> TestResult {
        let refused = accept_host_name(name);
        every_run().into_iter().zip(every_run()).try_for_each(|(unnamed, named)| -> TestResult {
            let mut without: Value = serde_json::from_str(&run_named(unnamed.end, &unnamed.output, refused.as_deref())?)?;
            assert_eq!(without.get("host"), Some(&json!({"os": {"type": "windows"}})));
            let host = without.get_mut("host").and_then(Value::as_object_mut).ok_or("no host")?;
            host.insert("name".to_owned(), json!(COMPUTER));
            assert_eq!(without, run_once(named.end, &named.output)?);
            Ok(())
        })
    })
}


#[test]
fn an_unavailable_run_is_one_refused_line() -> TestResult {
    let line = run_once(Ok(RunEnd::Done), b"")?;
    assert_eq!(reason_of(&line), Some("defender_unavailable"));
    assert!(defender_refused_line("x", None, OffsetDateTime::UNIX_EPOCH).contains("ostyr.windows.defender"));
    Ok(())
}


#[test]
fn an_interval_below_the_floor_is_refused_before_any_run() -> TestResult {
    let mut calls = 0u32;
    let mut runner = |_: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| {
        calls += 1;
        Ok(RunEnd::Done)
    };
    let mut lines = 0u32;
    let mut sink = |_: &str| {
        lines += 1;
        Ok(())
    };
    let refused = run_defender_rounds(SMALL_INTERVAL, 1, &mut runner, None, &mut |_| (), &mut sink, no_time);
    assert!(matches!(refused, Err(DefenderError::IntervalBelowFloor)));
    assert_eq!(
        refused.err().map(|error| error.to_string()),
        Some("the interval is below the 300 second floor".to_string())
    );
    assert_eq!((calls, lines), (0, 0));
    assert_eq!(MIN_DEFENDER_INTERVAL_SECONDS, SMALL_INTERVAL + 1);
    Ok(())
}


#[test]
fn rounds_write_one_line_per_run_and_pause_between_runs_only() -> TestResult {
    let mut pauses: Vec<u64> = Vec::new();
    let mut written: Vec<String> = Vec::new();
    let mut runner = |_: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| {
        sink(base().to_string().as_bytes());
        Ok(RunEnd::Done)
    };
    let mut sink = |line: &str| {
        written.push(line.to_string());
        Ok(())
    };
    let done = run_defender_rounds(
        MIN_DEFENDER_INTERVAL_SECONDS,
        RUNS,
        &mut runner,
        Some(COMPUTER),
        &mut |seconds| pauses.push(seconds),
        &mut sink,
        defender_time,
    )?;
    assert_eq!(done, RUNS);
    assert_eq!(written.len(), LINES);
    assert!(
        written.iter().all(|line| line.contains(DEFENDER_TIME) && line.contains(COMPUTER)),
        "{written:?}"
    );
    assert_eq!(pauses, vec![MIN_DEFENDER_INTERVAL_SECONDS, MIN_DEFENDER_INTERVAL_SECONDS]);
    Ok(())
}


#[test]
fn a_failing_sink_stops_the_rounds() -> TestResult {
    let mut runner = |_: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| Ok(RunEnd::Done);
    let mut sink = |_: &str| Err(io::Error::other("sink"));
    let failed = run_defender_rounds(MIN_DEFENDER_INTERVAL_SECONDS, RUNS, &mut runner, None, &mut |_| (), &mut sink, no_time);
    assert!(matches!(failed, Err(DefenderError::Sink(_))));
    assert_eq!(
        failed.err().map(|error| error.to_string()),
        Some("writing the defender line failed".to_string())
    );
    Ok(())
}


#[test]
fn a_whole_answer_gives_exactly_these_columns() -> TestResult {
    let columns = columns_of(&rules_root(json!([GUID, GUID, "bad"]), json!([1, UNKNOWN_ACTION, 1]))?)?;
    let expected = json!({
        "service": "on",
        "antivirus": "on",
        "real_time": "off",
        "behavior_monitor": "on",
        "ioav": "on",
        "tamper": "on",
        "running_mode": "Normal",
        "signature_updated": "2026-11-20T04:51:39.0000000Z",
        "signature_age_days": SIGNATURE_AGE,
        "folder_access": "disabled",
        "asr_rules": format!("{GUID}:1:block,{GUID}:3:unknown"),
        "asr_refused": 1,
        "asr_over_limit": 0,
        "unknown": "",
    });
    assert_eq!(columns, expected);
    Ok(())
}


#[test]
fn each_flag_fills_its_own_column_both_ways_and_a_missing_one_is_unknown() -> TestResult {
    FLAGS.iter().try_for_each(|(source, field, column)| -> TestResult {
        [true, false].into_iter().try_for_each(|alone| -> TestResult {
            let mut root = base();
            FLAGS
                .iter()
                .try_for_each(|(other, _, _)| set(&mut root, &format!("/status/{other}"), json!(alone ^ (other != source))))?;
            let columns = columns_of(&root)?;
            FLAGS.iter().for_each(|(_, _, name)| {
                let word = if alone ^ (name != column) { "on" } else { "off" };
                assert_eq!(columns.get(*name), Some(&json!(word)), "{name} for {source}");
            });
            Ok(())
        })?;
        let mut missing = base();
        remove(&mut missing, "/status", source)?;
        let unread = columns_of(&missing)?;
        assert_eq!(unread.get(*column), Some(&json!("unknown")), "{source}");
        assert_eq!(unread.get("unknown"), Some(&json!(format!("{field}:missing"))), "{source}");
        Ok(())
    })
}


#[test]
fn a_value_that_was_not_read_is_absent_and_named() -> TestResult {
    let cases = [
        ("/status", "AMRunningMode", "running_mode", "am_running_mode:missing"),
        (
            "/status",
            "AntivirusSignatureLastUpdated",
            "signature_updated",
            "antivirus_signature_last_updated:missing",
        ),
        (
            "/status",
            "AntivirusSignatureAge",
            "signature_age_days",
            "antivirus_signature_age:missing",
        ),
        ("/preference", "AttackSurfaceReductionRules_Ids", "asr_refused", "asr_rules:missing"),
        ("/preference", "AttackSurfaceReductionRules_Ids", "asr_over_limit", "asr_rules:missing"),
    ];
    cases.into_iter().try_for_each(|(section, key, column, named)| -> TestResult {
        let mut root = base();
        remove(&mut root, section, key)?;
        let columns = columns_of(&root)?;
        assert!(columns.get(column).is_none(), "{key}");
        assert_eq!(columns.get("unknown"), Some(&json!(named)), "{key}");
        Ok(())
    })?;
    let mut folder = base();
    remove(&mut folder, "/preference", "EnableControlledFolderAccess")?;
    let columns = columns_of(&folder)?;
    assert_eq!(columns.get("folder_access"), Some(&json!("unknown")));
    assert_eq!(columns.get("unknown"), Some(&json!("controlled_folder_access:missing")));
    set(&mut folder, "/preference", json!({"EnableControlledFolderAccess": AUDIT}))?;
    assert_eq!(columns_of(&folder)?.get("folder_access"), Some(&json!("audit_mode")));
    Ok(())
}


#[test]
fn unread_fields_are_joined_by_commas() -> TestResult {
    let mut root = base();
    remove(&mut root, "/status", "AMServiceEnabled")?;
    set(&mut root, "/status/AMRunningMode", json!("a\"b"))?;
    let columns = columns_of(&root)?;
    assert_eq!(columns.get("unknown"), Some(&json!("am_service_enabled:missing,am_running_mode:refused")));
    Ok(())
}


#[test]
fn a_mismatch_is_named_in_unknown_and_the_two_other_findings_are_their_counters() -> TestResult {
    let mismatch = columns_of(&rules_root(json!([GUID, GUID]), json!([1]))?)?;
    assert_eq!(mismatch.get("unknown"), Some(&json!("asr_rules:arrays_mismatch")));
    assert_eq!(mismatch.get("asr_rules"), Some(&json!("")));
    let over = columns_of(&rules_root(json!(vec![GUID; OVER_LIMIT]), json!(vec![1; OVER_LIMIT]))?)?;
    assert_eq!(over.get("asr_over_limit"), Some(&json!(OVER_LIMIT)));
    assert_eq!(over.get("unknown"), Some(&json!("")));
    assert_eq!(finding_text(&json!("asr_rules_refused")), None);
    assert_eq!(finding_text(&json!("another")), Some("findings:unmapped".to_owned()));
    Ok(())
}


#[test]
fn a_parser_field_without_a_column_is_named_unmapped() -> TestResult {
    let mut fields: Map<String, Value> = parse_defender(base().to_string().as_bytes()).map_err(|refusal| format!("{refusal:?}"))?;
    fields.insert("new_shield".to_owned(), json!(true));
    let line: Value = serde_json::from_str(&defender_line(&fields, None, OffsetDateTime::UNIX_EPOCH))?;
    assert_eq!(line.pointer("/ostyr/defender/unknown"), Some(&json!("new_shield:unmapped")));
    assert!(!line.to_string().contains("\"new_shield\""));
    assert_eq!(joined_parts(&json!({"id": "x"}), &["id", "action"]), "x:missing");
    Ok(())
}


#[test]
fn a_hostile_answer_leaves_no_text_of_its_own_in_the_line() -> TestResult {
    let modes = [
        format!("{MARKER}\"}},\"event\":{{\"kind\":\"alert\"}}"),
        "M".repeat(LONG_MODE),
        format!("{MARKER}\u{1b}[31m"),
        format!("{MARKER},service:off"),
    ];
    modes.iter().try_for_each(|mode| -> TestResult {
        let mut root = base();
        set(&mut root, "/status/AMRunningMode", json!(mode))?;
        let columns = columns_of(&root)?;
        assert!(columns.get("running_mode").is_none());
        assert_eq!(columns.get("unknown"), Some(&json!("am_running_mode:refused")));
        assert!(!columns.to_string().contains(MARKER));
        Ok(())
    })?;
    let ids = json!([format!("{GUID}:9"), "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc8\u{0430}", GUID, GUID]);
    let columns = columns_of(&rules_root(ids, json!([1, 1, OVER_ACTION, 1]))?)?;
    assert_eq!(columns.get("asr_rules"), Some(&json!(format!("{GUID}:1:block"))));
    assert_eq!(columns.get("asr_refused"), Some(&json!(REFUSED_PAIRS)));
    Ok(())
}


#[test]
fn the_time_of_a_defender_line_is_read_once_the_run_ended() -> TestResult {
    let mut ended: Option<OffsetDateTime> = None;
    let mut runner = |_: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| {
        sink(base().to_string().as_bytes());
        ended = Some(OffsetDateTime::now_utc());
        Ok(RunEnd::Done)
    };
    let line = defender_once(&mut runner, None, OffsetDateTime::now_utc).line;
    let taken = check_message(line.as_bytes(), LINE_LIMIT)?;
    let run_end = ended.ok_or("no run")?;
    assert!(run_end <= taken, "{run_end} {taken}");
    Ok(())
}


#[test]
fn the_run_is_bounded_by_64_kib_and_one_minute() -> TestResult {
    assert_eq!((DEFENDER_MAX_OUTPUT_BYTES, DEFENDER_DEADLINE_SECONDS), (OUTPUT_CAP, DEADLINE));
    Ok(())
}
