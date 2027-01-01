use crate::logging;
use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind, MAX_COLLECTOR_LINE_BYTES};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use hardware_health::error::FetchError;
use hardware_health::limits::default_redfish_limits;
use hardware_health::model::{BlindReason, DeviceReport, Health, RedfishDevice, RedfishLimits, RoleCheck};
use site_collector::forward_model::MAX_AGENT_SPOOL_BYTES;
use site_collector::redfish_events::{blind_text, error_word, health_event, health_word, load_devices, redfish_cycle, role_word, spool_is_full};
use site_collector::redfish_events_model::{RedfishError, MAX_DEVICES_PER_CYCLE, MAX_NAME_BYTES, MAX_REASON_BYTES};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;


const DEVICE_TIMEOUT_MS: u64 = 1000;


const PAIR: usize = 2;


const TRIPLE: usize = 3;


const CAP: u64 = 64;


const LAST_START: usize = 63;


const TWO_CYCLES: usize = 128;


const FAR_START: usize = 7;


const NAME_CHARACTERS: usize = 300;


const REASON_COUNT: usize = 20;


const REASON_CHARACTERS: usize = 1000;


const NOW_SECONDS: i64 = 1_800_000_000;


const MANY_DEVICES: usize = 65;


const LONG_REASON: usize = 300;


const MANY_REASONS: usize = 9;


const MARK_REASON: &str = "MARKREASON";


const MARK_NAME: &str = "MARKNAME";


const MARK_PASSWORD: &str = "MARKPASSWORD";


const MARK_SOURCE: &str = "MARKSOURCE";


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn tenant() -> Result<TenantScope, PgError> {
    tenant_scope("acme")
}


fn device(name: &str, record: &Path, spool: &Path) -> RedfishDevice {
    RedfishDevice {
        name: name.to_owned(),
        base_url: spool.to_string_lossy().into_owned(),
        ca_file: None,
        insecure_skip_verify: false,
        username: "reader".to_owned(),
        password_file: record.to_string_lossy().into_owned(),
        timeout_ms: DEVICE_TIMEOUT_MS,
    }
}


fn devices(count: usize, record: &Path, spool: &Path) -> Vec<RedfishDevice> {
    (0..count).map(|index| device(&format!("d{index:02}"), record, spool)).collect()
}


fn note_call(device: &RedfishDevice) -> Result<(), FetchError> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&device.password_file)
        .map_err(|_| FetchError::InvalidDevice { index: 0, field: "record" })?;
    writeln!(file, "{}", device.name).map_err(|_| FetchError::InvalidDevice { index: 0, field: "record" })
}


fn report(device: &RedfishDevice, health: Health) -> DeviceReport {
    DeviceReport {
        device: device.name.clone(),
        tenant: "acme".to_owned(),
        health,
        unverified_tls: device.insecure_skip_verify,
        role: RoleCheck::NotAdministrator,
    }
}


fn poll_healthy(device: &RedfishDevice, _: &TenantScope, _: &RedfishLimits) -> Result<DeviceReport, FetchError> {
    note_call(device)?;
    Ok(report(device, Health::Healthy))
}


fn poll_grow(device: &RedfishDevice, _: &TenantScope, _: &RedfishLimits) -> Result<DeviceReport, FetchError> {
    note_call(device)?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&device.base_url)
        .and_then(|file| file.set_len(MAX_AGENT_SPOOL_BYTES))
        .map_err(|_| FetchError::InvalidDevice { index: 0, field: "grow" })?;
    Ok(report(device, Health::Healthy))
}


fn poll_password(_: &RedfishDevice, _: &TenantScope, _: &RedfishLimits) -> Result<DeviceReport, FetchError> {
    Err(FetchError::Password(PgError::Io {
        file: MARK_PASSWORD.to_owned(),
        source: io::Error::other(MARK_SOURCE),
    }))
}


fn poll_marked(device: &RedfishDevice, _: &TenantScope, _: &RedfishLimits) -> Result<DeviceReport, FetchError> {
    if device.name == MARK_NAME {
        Ok(report(device, Health::Degraded(vec![format!("{MARK_REASON} ok")])))
    } else {
        Err(FetchError::Password(PgError::Io {
            file: MARK_PASSWORD.to_owned(),
            source: io::Error::other(MARK_SOURCE),
        }))
    }
}


fn poll_invalid(_: &RedfishDevice, _: &TenantScope, _: &RedfishLimits) -> Result<DeviceReport, FetchError> {
    Err(FetchError::InvalidDevice { index: 0, field: "x" })
}


fn labels_of(line: &str) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    let labels = value.get("labels").ok_or("no labels")?;
    Ok(serde_json::from_value(labels.clone())?)
}


fn lines_of(spool: &Path) -> Result<Vec<String>, io::Error> {
    Ok(fs::read_to_string(spool)?.lines().map(str::to_owned).collect())
}


fn scratch() -> Result<(tempfile::TempDir, PathBuf, PathBuf), io::Error> {
    let dir = tempfile::tempdir()?;
    let record = dir.path().join("calls");
    let spool = dir.path().join("events");
    Ok((dir, record, spool))
}


fn calls(record: &Path) -> Result<Vec<String>, io::Error> {
    match fs::read_to_string(record) {
        Ok(text) => Ok(text.lines().map(str::to_owned).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}


#[test]
fn each_health_variant_gives_its_word() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let subject = device("d", &record, &spool);
    let cases = [
        (Health::Healthy, "healthy"),
        (Health::Degraded(vec![]), "degraded"),
        (Health::Failing, "failing"),
        (Health::PredictiveFailure(vec![]), "predictive_failure"),
        (Health::BlindSpot(BlindReason::NoVerdict), "blind_spot"),
    ];
    for (health, word) in cases {
        assert_eq!(health_word(&health), word);
        let line = serde_json::to_string(&health_event(&report(&subject, health), now()?))?;
        assert_eq!(labels_of(&line)?.get("redfish_health").map(String::as_str), Some(word));
    }
    Ok(())
}


#[test]
fn reasons_are_cleaned_cut_and_capped() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let subject = device("d", &record, &spool);
    let first = format!("a\u{1b}b\u{202e}{}", "x".repeat(LONG_REASON));
    let mut reasons = vec![first];
    reasons.extend((1..MANY_REASONS).map(|index| format!("r{index}")));
    let event = health_event(&report(&subject, Health::Degraded(reasons)), now()?);
    let expected_first = format!("ab{}[+174 bytes cut]", "x".repeat(MAX_REASON_BYTES - PAIR));
    assert_eq!(event.labels.get("redfish_reason_0"), Some(&expected_first));
    assert_eq!(event.labels.get("redfish_reason_7").map(String::as_str), Some("r7"));
    assert!(!event.labels.contains_key("redfish_reason_8"));
    assert_eq!(event.labels.get("redfish_reasons_omitted").map(String::as_str), Some("1"));
    Ok(())
}


#[test]
fn an_unreadable_field_is_cleaned_and_cut() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let subject = device("d", &record, &spool);
    let field = format!("a\u{1b}b\u{202e}{}", "x".repeat(LONG_REASON));
    let event = health_event(&report(&subject, Health::BlindSpot(BlindReason::UnreadableHealthField(field))), now()?);
    let expected = format!("ab{}[+174 bytes cut]", "x".repeat(MAX_REASON_BYTES - PAIR));
    assert_eq!(event.labels.get("redfish_blind"), Some(&expected));
    Ok(())
}


#[test]
fn blind_spot_roles_and_unverified_tls_labels() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let mut subject = device("d", &record, &spool);
    subject.insecure_skip_verify = true;
    let mut blind = report(
        &subject,
        Health::BlindSpot(BlindReason::UnreadableHealthField("chassis document".to_owned())),
    );
    blind.role = RoleCheck::Unknown;
    let event = health_event(&blind, now()?);
    assert_eq!(event.labels.get("redfish_blind").map(String::as_str), Some("chassis document"));
    assert_eq!(event.labels.get("redfish_role").map(String::as_str), Some("unknown"));
    assert_eq!(event.labels.get("unverified_tls").map(String::as_str), Some("true"));
    assert!(!event.labels.contains_key("redfish_error"));
    assert_eq!(role_word(RoleCheck::Administrator), "administrator");
    assert_eq!(role_word(RoleCheck::NotAdministrator), "not_administrator");
    let words = [
        (BlindReason::ExitStatusMissing, "exit_status_missing"),
        (BlindReason::CommandFailed(TRIPLE as u8), "command_failed"),
        (BlindReason::NoVerdict, "no_verdict"),
        (BlindReason::UnknownFormat, "unknown_format"),
        (BlindReason::TooManyAttributes, "too_many_attributes"),
    ];
    for (reason, word) in words {
        assert_eq!(blind_text(&reason), word);
    }
    let healthy = health_event(&report(&subject, Health::Failing), now()?);
    assert!(!healthy.labels.contains_key("redfish_blind"));
    assert_eq!(healthy.labels.get("redfish_reasons_omitted").map(String::as_str), Some("0"));
    Ok(())
}


#[test]
fn sixty_five_devices_poll_sixty_four_and_rotate() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let list = devices(MANY_DEVICES, &record, &spool);
    let first = redfish_cycle(&list, 0, &tenant()?, &default_redfish_limits(), &spool, now()?, poll_healthy)?;
    assert_eq!((first.polled, first.appended, first.deferred, first.refused_full), (CAP, CAP, 1, 0));
    assert_eq!(first.next_start, MAX_DEVICES_PER_CYCLE);
    assert_eq!(calls(&record)?.len(), MAX_DEVICES_PER_CYCLE);
    fs::remove_file(&record)?;
    let second = redfish_cycle(
        &list,
        first.next_start,
        &tenant()?,
        &default_redfish_limits(),
        &spool,
        now()?,
        poll_healthy,
    )?;
    let order = calls(&record)?;
    assert_eq!(order.first().map(String::as_str), Some("d64"));
    assert_eq!(order.get(1).map(String::as_str), Some("d00"));
    assert_eq!((second.polled, second.deferred, second.next_start), (CAP, 1, LAST_START));
    assert_eq!(lines_of(&spool)?.len(), TWO_CYCLES);
    Ok(())
}


#[test]
fn a_full_spool_polls_nothing() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    fs::File::create(&spool)?.set_len(MAX_AGENT_SPOOL_BYTES)?;
    let list = devices(TRIPLE, &record, &spool);
    let (scope, time) = (tenant()?, now()?);
    let (outcome, logs) = logging::captured(|| redfish_cycle(&list, 1, &scope, &default_redfish_limits(), &spool, time, poll_healthy));
    let cycle = outcome?;
    assert_eq!(
        (cycle.polled, cycle.appended, cycle.deferred, cycle.refused_full, cycle.next_start),
        (0, 0, TRIPLE as u64, 1, 1)
    );
    assert!(calls(&record)?.is_empty());
    assert_eq!(fs::metadata(&spool)?.len(), MAX_AGENT_SPOOL_BYTES);
    assert!(logs.contains("the agent spool is full"));
    assert!(spool_is_full(&spool)?);
    Ok(())
}


#[test]
fn the_sending_file_counts_toward_the_cap() -> TestResult {
    let (dir, _record, spool) = scratch()?;
    assert!(!spool_is_full(&spool)?);
    fs::File::create(dir.path().join("events.sending"))?.set_len(MAX_AGENT_SPOOL_BYTES)?;
    assert!(spool_is_full(&spool)?);
    Ok(())
}


#[test]
fn a_spool_filled_during_the_poll_is_not_appended() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let list = devices(PAIR, &record, &spool);
    let cycle = redfish_cycle(&list, 0, &tenant()?, &default_redfish_limits(), &spool, now()?, poll_grow)?;
    assert_eq!((cycle.polled, cycle.appended, cycle.refused_full), (PAIR as u64, 0, 1));
    assert_eq!(fs::metadata(&spool)?.len(), MAX_AGENT_SPOOL_BYTES);
    Ok(())
}


#[test]
fn an_empty_device_list_does_nothing() -> TestResult {
    let (_dir, _record, spool) = scratch()?;
    let cycle = redfish_cycle(&[], FAR_START, &tenant()?, &default_redfish_limits(), &spool, now()?, poll_healthy)?;
    assert_eq!((cycle.polled, cycle.appended, cycle.deferred, cycle.next_start), (0, 0, 0, 0));
    assert!(!spool.exists());
    Ok(())
}


#[test]
fn every_fetch_error_has_its_word() -> TestResult {
    let io_error = || PgError::Io {
        file: "f".to_owned(),
        source: io::Error::other("s"),
    };
    assert_eq!(error_word(&FetchError::InvalidDevice { index: 0, field: "x" }), "device");
    assert_eq!(error_word(&FetchError::Password(io_error())), "password");
    assert_eq!(error_word(&FetchError::CaFile(io_error())), "ca_file");
    assert_eq!(error_word(&FetchError::CaInvalid(ureq::Error::BadUri("x".to_owned()))), "ca_invalid");
    assert_eq!(error_word(&FetchError::DevicesTooLarge { limit: 1 }), "other");
    assert_eq!(error_word(&FetchError::TooManyDevices { limit: 1 }), "other");
    assert_eq!(error_word(&FetchError::Tenant(io_error())), "other");
    let parsed = load_devices("devices: [");
    assert!(matches!(parsed, Err(RedfishError::Devices(ref error)) if error_word(error) == "other"));
    Ok(())
}


#[test]
fn a_failed_poll_is_a_blind_spot_with_its_error_word_and_the_others_run() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let list = devices(PAIR, &record, &spool);
    let cycle = redfish_cycle(&list, 0, &tenant()?, &default_redfish_limits(), &spool, now()?, poll_invalid)?;
    assert_eq!((cycle.polled, cycle.appended, cycle.errors), (PAIR as u64, PAIR as u64, PAIR as u64));
    let lines = lines_of(&spool)?;
    assert_eq!(lines.len(), PAIR);
    for line in &lines {
        let labels = labels_of(line)?;
        assert_eq!(labels.get("redfish_health").map(String::as_str), Some("blind_spot"));
        assert_eq!(labels.get("redfish_error").map(String::as_str), Some("device"));
        assert_eq!(labels.get("redfish_role").map(String::as_str), Some("unknown"));
        assert!(check_collector_line(CollectorKind::RedfishHealth, line.as_bytes()).is_ok());
    }
    Ok(())
}


#[test]
fn secrets_and_device_text_never_reach_logs_or_other_events() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let list = vec![device(MARK_NAME, &record, &spool), device("other", &record, &spool)];
    let (scope, time) = (tenant()?, now()?);
    let (cycle, logs) = logging::captured(|| redfish_cycle(&list, 0, &scope, &default_redfish_limits(), &spool, time, poll_marked));
    assert_eq!(cycle?.errors, 1);
    for mark in [MARK_NAME, MARK_REASON, MARK_PASSWORD, MARK_SOURCE] {
        assert!(!logs.contains(mark), "{mark} in the log");
    }
    assert!(logs.contains("errors=1"));
    let text = fs::read_to_string(&spool)?;
    assert!(!text.contains(MARK_PASSWORD));
    assert!(!text.contains(MARK_SOURCE));
    assert_eq!(text.matches(MARK_REASON).count(), 1);
    let rest = list.get(1..).ok_or("no rest")?;
    let (failed, _) = logging::captured(|| redfish_cycle(rest, 0, &scope, &default_redfish_limits(), &spool, time, poll_password));
    assert_eq!(failed?.errors, 1);
    Ok(())
}


#[test]
fn the_worst_case_line_passes_the_agent_contract() -> TestResult {
    let (_dir, record, spool) = scratch()?;
    let subject = device(&"n".repeat(NAME_CHARACTERS), &record, &spool);
    let reasons = (0..REASON_COUNT).map(|_| "y".repeat(REASON_CHARACTERS)).collect::<Vec<_>>();
    let line = serde_json::to_string(&health_event(&report(&subject, Health::PredictiveFailure(reasons)), now()?))?;
    assert!(line.len() < MAX_COLLECTOR_LINE_BYTES);
    let accepted = check_collector_line(CollectorKind::RedfishHealth, line.as_bytes())?;
    assert_eq!(
        accepted.labels.get("redfish_device").map(String::len),
        Some(MAX_NAME_BYTES + "[+236 bytes cut]".len())
    );
    assert_eq!(accepted.labels.get("redfish_reasons_omitted").map(String::as_str), Some("12"));
    Ok(())
}


#[test]
fn a_missing_spool_directory_is_a_spool_error() -> TestResult {
    let (dir, record, _spool) = scratch()?;
    let spool = dir.path().join("missing").join("events");
    let list = devices(1, &record, &spool);
    let outcome = redfish_cycle(&list, 0, &tenant()?, &default_redfish_limits(), &spool, now()?, poll_healthy);
    assert!(matches!(outcome, Err(RedfishError::Spool(_))));
    Ok(())
}


#[test]
fn a_refused_device_file_carries_no_file_text() -> TestResult {
    let refused = load_devices("devices:\n  - name: SECRETTEXT\n");
    let error = refused.err().ok_or("accepted")?;
    assert!(!format!("{error} {error:?}").contains("SECRETTEXT"));
    assert_eq!(error.to_string(), "the redfish device file is refused");
    Ok(())
}
