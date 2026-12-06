mod common;


use common::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_config::reload::{current_config, reload, ReloadContext, ReloadOutcome};
use hunt_packs::intel_trigger::{
    add_line, check_reader_at_use, default_max_new_per_round, failure_name, indicators_via, live_indicators, network_type, validate_intel_trigger,
    value_ok, IndicatorError, IntelTrigger, IntelTriggerError, ReaderUseError, MAX_NEW_PER_ROUND_CEILING, MAX_VALUE_BYTES,
};
use hunt_packs::settings::{hunt_state, open_hunt_from, readers_of, validate_hunt, HuntSettings, HuntSettingsError};
use hunt_packs::store::MIGRATIONS;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::load::LoadError;
use intel_feeds::model::{Ioc, IocType, Source, Tags, Tlp};
use intel_feeds::read::{BadRows, Collected, ReadCaps, ReadError};
use intel_feeds::store::StoreError;
use intel_feeds::types::ElapsedFn;
use serde_json::json;
use siem_ingest::error::InsertClass;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tracing::Dispatch;


const LOADER: &str = "hunt_loader";


const DAY: u64 = 86_400;


const THIRTY_DAYS: u64 = 30 * DAY;


const TWO_DAYS: u64 = 2 * DAY;


const NINETY_DAYS: u64 = 90 * DAY;


const TWO: usize = 2;


const TWO_ROWS: u64 = 2;


const FIVE: usize = 5;


const THREE: usize = 3;


const CONFIDENCE: u8 = 50;


const TICK_SECONDS: u64 = 60;


const OVER_MAX_NEW: usize = 1_001;


const MAX_NEW: usize = 1_000;


const URL: &str = "https://127.0.0.1:8443";


const OVER_ROWS: usize = 250_001;


fn reader_at(tenant: &str, user: &str, url: &str) -> serde_json::Value {
    json!({
        "url": url,
        "user": user,
        "password_file": "/p",
        "database": "ostyr",
        "table": "iocs",
        "dictionary": "ioc_dict",
        "tenant": tenant,
    })
}


fn reader(tenant: &str, user: &str) -> serde_json::Value {
    reader_at(tenant, user, URL)
}


fn trigger_json() -> serde_json::Value {
    trigger_object(&[])
}


fn trigger_object(overrides: &[(&str, serde_json::Value)]) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("readers".to_owned(), json!([reader("a", "reader_a"), reader("b", "reader_b")]));
    map.insert("events_database".to_owned(), json!("ostyr"));
    map.insert("events_table".to_owned(), json!("events"));
    map.insert("history_seconds".to_owned(), json!(THIRTY_DAYS));
    overrides.iter().for_each(|(key, value)| {
        map.insert((*key).to_owned(), value.clone());
    });
    serde_json::Value::Object(map)
}


fn trigger_with(key: &str, value: serde_json::Value) -> Result<IntelTrigger, serde_json::Error> {
    serde_json::from_value(trigger_object(&[(key, value)]))
}


fn tenants() -> Vec<String> {
    vec!["a".to_owned(), "b".to_owned()]
}


fn checked(trigger: &IntelTrigger) -> Result<(), IntelTriggerError> {
    validate_intel_trigger(trigger, &tenants(), LOADER)
}


#[test]
fn a_valid_trigger_takes_the_retro_defaults() -> TestResult {
    let trigger: IntelTrigger = serde_json::from_value(trigger_json())?;
    assert!(checked(&trigger).is_ok());
    assert_eq!(trigger.max_new_per_round, default_max_new_per_round());
    assert_eq!(trigger.max_new_per_round, MAX_NEW_PER_ROUND_CEILING);
    assert_eq!(trigger.readers.len(), TWO);
    Ok(())
}


#[test]
fn unknown_keys_are_refused() -> TestResult {
    assert!(trigger_with("extra", json!(1)).is_err());
    let mut reader_with_extra = reader("a", "reader_a");
    if let Some(map) = reader_with_extra.as_object_mut() {
        map.insert("extra".to_owned(), json!(1));
    }
    assert!(trigger_with("readers", json!([reader_with_extra])).is_err());
    Ok(())
}


#[test]
fn the_history_and_the_round_bounds_are_checked() -> TestResult {
    for seconds in [DAY - 1, NINETY_DAYS + 1, 0] {
        assert!(matches!(
            checked(&trigger_with("history_seconds", json!(seconds))?),
            Err(IntelTriggerError::History)
        ));
    }
    for seconds in [DAY, NINETY_DAYS] {
        assert!(checked(&trigger_with("history_seconds", json!(seconds))?).is_ok());
    }
    for count in [0, OVER_MAX_NEW] {
        assert!(matches!(
            checked(&trigger_with("max_new_per_round", json!(count))?),
            Err(IntelTriggerError::MaxNew)
        ));
    }
    for count in [1, MAX_NEW] {
        assert!(checked(&trigger_with("max_new_per_round", json!(count))?).is_ok());
    }
    assert!(matches!(checked(&trigger_with("readers", json!([]))?), Err(IntelTriggerError::NoReaders)));
    assert!(matches!(
        checked(&trigger_with("max_matches", json!(0))?),
        Err(IntelTriggerError::Retro(_))
    ));
    assert!(matches!(
        checked(&trigger_with("events_table", json!("a b"))?),
        Err(IntelTriggerError::Retro(_))
    ));
    Ok(())
}


#[test]
fn a_reader_must_name_a_tenant_of_the_service_once_and_never_the_loader() -> TestResult {
    let foreign = trigger_with("readers", json!([reader("a", "reader_a"), reader("c", "reader_c")]))?;
    assert!(matches!(checked(&foreign), Err(IntelTriggerError::ReaderTenant)));
    let twice = trigger_with("readers", json!([reader("a", "reader_a"), reader("a", "reader_a2")]))?;
    assert!(matches!(checked(&twice), Err(IntelTriggerError::DuplicateReader)));
    let loader = trigger_with("readers", json!([reader("a", LOADER)]))?;
    assert!(matches!(checked(&loader), Err(IntelTriggerError::ReaderIsLoader)));
    let bad_tenant = trigger_with("readers", json!([reader("-x", "reader_a")]))?;
    let names = vec!["-x".to_owned()];
    assert!(matches!(
        validate_intel_trigger(&bad_tenant, &names, LOADER),
        Err(IntelTriggerError::Retro(_))
    ));
    Ok(())
}


#[test]
fn the_value_grammar_is_ascii_hex_digits_dot_colon_slash() -> TestResult {
    for good in [
        "1.2.3.4",
        "10.0.0.0/8",
        "2001:db8::/32",
        "::1",
        "fe80::1",
        "a",
        &"1".repeat(MAX_VALUE_BYTES),
    ] {
        assert!(value_ok(good), "{good}");
    }
    for bad in [
        "",
        "A",
        "1.2.3.4'",
        "a\\b",
        "1.2.3.4 ",
        "g",
        "1.2.3.\u{660}",
        "é",
        "1;2",
        &"1".repeat(MAX_VALUE_BYTES + 1),
    ] {
        assert!(!value_ok(bad), "{bad}");
    }
    Ok(())
}


fn ioc(ioc_type: IocType, value: &str) -> Result<String, serde_json::Error> {
    serde_json::to_string(&Ioc {
        ioc_type,
        value: value.to_owned(),
        sources: vec![Source {
            feed: "f".to_owned(),
            version: "1".to_owned(),
        }],
        first_seen: OffsetDateTime::UNIX_EPOCH,
        last_seen: OffsetDateTime::UNIX_EPOCH,
        confidence: CONFIDENCE,
        tlp: Tlp::Red,
        expires_at: None,
        tags: Tags::default(),
    })
}


#[test]
fn the_types_and_the_lines_sort_into_the_set_refused_or_counted() -> TestResult {
    assert_eq!(network_type(IocType::Ipv4), Some("ipv4"));
    assert_eq!(network_type(IocType::Ipv6), Some("ipv6"));
    assert_eq!(network_type(IocType::Cidr), Some("cidr"));
    for other in [IocType::Domain, IocType::Url, IocType::Md5, IocType::Sha1, IocType::Sha256] {
        assert_eq!(network_type(other), None);
    }
    let lines = [
        ioc(IocType::Ipv4, "1.2.3.4")?,
        ioc(IocType::Cidr, "10.0.0.0/8")?,
        ioc(IocType::Domain, "evil.example")?,
        ioc(IocType::Ipv4, "1.2.3.4'")?,
        ioc(IocType::Ipv4, "A.B")?,
        ioc(IocType::Url, "http://x")?,
        "not json".to_owned(),
    ];
    let set = lines.iter().fold(Default::default(), |set, line| add_line(set, line));
    assert_eq!(set.refused, THREE);
    assert_eq!(set.domains, 1);
    assert_eq!(set.other_types, 1);
    let kept: Vec<_> = set.values.iter().cloned().collect();
    assert_eq!(kept, vec![("cidr", "10.0.0.0/8".to_owned()), ("ipv4", "1.2.3.4".to_owned())]);
    Ok(())
}


fn clock() -> Duration {
    Duration::ZERO
}


fn config() -> Result<ClickhouseConfig, serde_json::Error> {
    serde_json::from_value(reader("a", "reader_a"))
}


fn two_ips(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    let lines = ["1.2.3.4", "9.9.9.9'", "5.6.7.8"]
        .iter()
        .map(|value| ioc(IocType::Ipv4, value).map_err(|_| ReadError::MalformedReply))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Collected {
        lines,
        bad: Default::default(),
    })
}


fn over_cap(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    Ok(Collected {
        lines: vec!["{}".to_owned(); OVER_ROWS],
        bad: Default::default(),
    })
}


fn at_cap(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    Ok(Collected {
        lines: vec!["{}".to_owned(); OVER_ROWS - 1],
        bad: Default::default(),
    })
}


fn reader_cap(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    Err(ReadError::TooManyRows(OVER_ROWS - 1))
}


fn scan_cap(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    Err(ReadError::ScanCapHit(1))
}


#[test]
fn the_set_is_read_through_the_injected_collector_with_the_cap_named() -> TestResult {
    let set = indicators_via(two_ips, &config()?, OffsetDateTime::UNIX_EPOCH, &clock)?;
    assert_eq!(set.values.len(), TWO);
    assert_eq!(set.refused, 1);
    assert_eq!(
        indicators_via(over_cap, &config()?, OffsetDateTime::UNIX_EPOCH, &clock),
        Err(IndicatorError::TooManyRows)
    );
    let at = indicators_via(at_cap, &config()?, OffsetDateTime::UNIX_EPOCH, &clock)?;
    assert_eq!((at.values.len(), at.refused), (0, OVER_ROWS - 1));
    assert_eq!(
        indicators_via(reader_cap, &config()?, OffsetDateTime::UNIX_EPOCH, &clock),
        Err(IndicatorError::TooManyRows)
    );
    assert_eq!(
        indicators_via(scan_cap, &config()?, OffsetDateTime::UNIX_EPOCH, &clock),
        Err(IndicatorError::Read("scan_cap"))
    );
    Ok(())
}


#[test]
fn a_domain_is_counted_and_left_out() -> TestResult {
    fn domains(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
        let line = ioc(IocType::Domain, "evil.example").map_err(|_| ReadError::MalformedReply)?;
        Ok(Collected {
            lines: vec![line],
            bad: Default::default(),
        })
    }
    let set = indicators_via(domains, &config()?, OffsetDateTime::UNIX_EPOCH, &clock)?;
    assert_eq!((set.values.len(), set.domains), (0, 1));
    Ok(())
}


#[test]
fn the_gap_report_of_the_shared_reader_is_carried_with_its_reasons() -> TestResult {
    fn gapped(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
        let line = ioc(IocType::Ipv4, "1.2.3.4").map_err(|_| ReadError::MalformedReply)?;
        Ok(Collected {
            lines: vec![line],
            bad: BadRows {
                not_canonical: TWO_ROWS,
                too_broad: 1,
                ..Default::default()
            },
        })
    }
    let set = indicators_via(gapped, &config()?, OffsetDateTime::UNIX_EPOCH, &clock)?;
    assert_eq!((set.gap.not_canonical, set.gap.too_broad, set.gap.unknown_type), (TWO_ROWS, 1, 0));
    assert_eq!((set.values.len(), set.refused, set.domains, set.other_types), (1, 0, 0, 0));
    Ok(())
}


#[test]
fn a_url_or_hash_is_counted_apart_from_the_refused_values() -> TestResult {
    let lines = [ioc(IocType::Url, "http://x")?, ioc(IocType::Md5, "d41d8cd98f00b204e9800998ecf8427e")?];
    let set = lines.iter().fold(Default::default(), |set, line| add_line(set, line));
    assert_eq!((set.refused, set.domains, set.other_types), (0, 0, TWO));
    Ok(())
}


#[test]
fn every_read_failure_has_a_fixed_name() -> TestResult {
    let failures = [
        (ReadError::Setup(LoadError::Statement(StoreError::Identifier("x".to_owned()))), "setup"),
        (ReadError::Statement(StoreError::Identifier("x".to_owned())), "statement"),
        (ReadError::Refused(InsertClass::Timeout), "refused"),
        (ReadError::Body(io::Error::other("secret")), "body"),
        (ReadError::TooManyRows(1), "too_many_rows"),
        (ReadError::ScanCapHit(1), "scan_cap"),
        (ReadError::TooManyBytes(1), "too_many_bytes"),
        (ReadError::ExceptionInBody, "exception_in_body"),
        (ReadError::MalformedReply, "malformed_reply"),
        (ReadError::ReaderProfileChanged(1), "reader_profile_changed"),
        (ReadError::Output(io::Error::other("secret")), "output"),
    ];
    for (error, name) in &failures {
        assert_eq!(failure_name(error), *name);
    }
    Ok(())
}


#[test]
fn the_production_read_fails_by_name_on_a_bad_reader() -> TestResult {
    let mut bad = config()?;
    bad.url = "ftp://x".to_owned();
    assert_eq!(
        live_indicators(&bad, OffsetDateTime::UNIX_EPOCH, &clock),
        Err(IndicatorError::Read("setup"))
    );
    Ok(())
}


#[test]
fn the_migration_creates_the_hunted_and_budget_tables() -> TestResult {
    let last = MIGRATIONS.last().ok_or("no migration")?;
    assert_eq!(last.version, "hunt_packs_0009");
    for needle in [
        "CREATE TABLE hunt_intel_hunted",
        "PRIMARY KEY (tenant, ioc_type, value)",
        "first_live_at bigint NOT NULL",
        "hunted_at bigint,",
        "attempts integer",
        "CREATE TABLE hunt_intel_alert_budget",
        "PRIMARY KEY (tenant, day)",
    ] {
        assert!(last.sql.contains(needle), "{needle}");
    }
    Ok(())
}


fn write_loader(dir: &Path, user: &str) -> Result<std::path::PathBuf, io::Error> {
    let file = dir.join("ch.yaml");
    fs::write(&file, format!("url: https://127.0.0.1:8443\nuser: {user}\npassword_file: /p\n"))?;
    Ok(file)
}


fn settings(clickhouse: &Path, trigger: Option<IntelTrigger>) -> HuntSettings {
    HuntSettings {
        pg_settings: "/p".into(),
        clickhouse_settings: clickhouse.to_path_buf(),
        packs_dir: "/d".into(),
        audit_file: "/a/audit.log".into(),
        tenants: tenants(),
        tick_seconds: TICK_SECONDS,
        grace_seconds: 0,
        max_runs_per_tick: 1,
        stat_hunts: Vec::new(),
        intel_trigger: trigger,
        heartbeat_file: None,
    }
}


#[test]
fn the_service_settings_read_the_loader_user_only_when_the_trigger_is_on() -> TestResult {
    let dir = tempfile::tempdir()?;
    let trigger: IntelTrigger = serde_json::from_value(trigger_json())?;
    let missing = dir.path().join("none.yaml");
    assert!(validate_hunt(&settings(&missing, None)).is_ok());
    assert!(matches!(
        validate_hunt(&settings(&missing, Some(trigger.clone()))),
        Err(HuntSettingsError::LoaderSettings(_))
    ));
    let file = write_loader(dir.path(), "hunt_loader")?;
    assert!(validate_hunt(&settings(&file, Some(trigger.clone()))).is_ok());
    let same_user = write_loader(dir.path(), "reader_b")?;
    assert!(matches!(
        validate_hunt(&settings(&same_user, Some(trigger))),
        Err(HuntSettingsError::Intel(IntelTriggerError::ReaderIsLoader))
    ));
    assert!(readers_of(&settings(&file, None)).is_empty());
    assert!(hunt_state(&settings(&file, None)).contains_key("intel_trigger"));
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


fn gapped_read(_: &ClickhouseConfig, _: OffsetDateTime, _: ReadCaps, _: &ElapsedFn) -> Result<Collected, ReadError> {
    let line = ioc(IocType::Ipv4, "1.2.3.4").map_err(|_| ReadError::MalformedReply)?;
    Ok(Collected {
        lines: vec![line],
        bad: BadRows {
            not_canonical: TWO_ROWS,
            too_broad: 1,
            ..Default::default()
        },
    })
}


#[test]
fn the_gap_warn_names_the_tenant_the_total_and_the_reasons() -> TestResult {
    LazyLock::force(&ANCHOR);
    let audit = SharedAudit::default();
    let writer = audit.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let _guard = tracing::dispatcher::set_default(&dispatch);
    indicators_via(gapped_read, &config()?, OffsetDateTime::UNIX_EPOCH, &clock)?;
    let text = String::from_utf8(audit.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("intel trigger a: 3 stored row(s) refused by the reader: BadRows"), "{text}");
    assert!(text.contains("not_canonical: 2") && text.contains("too_broad: 1"), "{text}");
    Ok(())
}


#[test]
fn a_reader_is_compared_with_the_loader_user_again_at_use() -> TestResult {
    let dir = tempfile::tempdir()?;
    let reader_config = config()?;
    let other = write_loader(dir.path(), "hunt_loader")?;
    assert!(check_reader_at_use(&reader_config, &other).is_ok());
    let same = write_loader(dir.path(), "reader_a")?;
    assert!(matches!(check_reader_at_use(&reader_config, &same), Err(ReaderUseError::SameUser)));
    let missing = dir.path().join("none.yaml");
    assert!(matches!(check_reader_at_use(&reader_config, &missing), Err(ReaderUseError::Loader(_))));
    Ok(())
}


#[derive(Clone, Default)]
struct SharedAudit(Arc<Mutex<Vec<u8>>>);


impl io::Write for SharedAudit {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("audit buffer poisoned")).map(|mut held| {
            held.extend_from_slice(data);
            data.len()
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn reload_with(first: &HuntSettings, text: &str, dir: &Path) -> Result<(ReloadOutcome, HuntSettings), Box<dyn std::error::Error>> {
    reload_audited(first, text, dir, SharedAudit::default())
}


fn reload_audited(
    first: &HuntSettings,
    text: &str,
    dir: &Path,
    audit: SharedAudit,
) -> Result<(ReloadOutcome, HuntSettings), Box<dyn std::error::Error>> {
    let file = dir.join("hunt.yaml");
    fs::write(&file, text)?;
    let log = genesis_log(audit);
    let context = ReloadContext {
        actor_id: "t".to_owned(),
        tenant: core_audit::tenant::AUDIT_TENANT.to_owned(),
        module: "t".to_owned(),
        target: "t".to_owned(),
        request_id: "t".to_owned(),
    };
    let engine = open_hunt_from(file, first.clone(), Box::new(move |entry| append(&log, entry)), context)?;
    let outcome = reload(&engine);
    Ok((outcome, (*current_config(&engine)).clone()))
}


fn hunt_yaml(clickhouse: &Path, trigger: &serde_json::Value) -> String {
    let body = json!({
        "pg_settings": "/p",
        "clickhouse_settings": clickhouse,
        "packs_dir": "/d",
        "audit_file": "/a/audit.log",
        "tenants": ["a", "b"],
        "tick_seconds": TICK_SECONDS,
        "max_runs_per_tick": 1,
        "intel_trigger": trigger,
    });
    body.to_string()
}


#[test]
fn a_reload_changes_the_budget_live_and_refuses_a_reader_change() -> TestResult {
    let dir = tempfile::tempdir()?;
    let file = write_loader(dir.path(), LOADER)?;
    let first = settings(&file, Some(serde_json::from_value(trigger_json())?));

    let live = trigger_object(&[("history_seconds", json!(TWO_DAYS)), ("max_new_per_round", json!(FIVE))]);
    let (applied, current) = reload_with(&first, &hunt_yaml(&file, &live), dir.path())?;
    assert!(matches!(applied, ReloadOutcome::Applied { .. }), "{applied:?}");
    assert_eq!(current.intel_trigger.as_ref().map(|trigger| trigger.history_seconds), Some(TWO_DAYS));

    let moved = trigger_object(&[(
        "readers",
        json!([reader_at("a", "reader_a", "https://127.0.0.2:8443"), reader("b", "reader_b")]),
    )]);
    let audit = SharedAudit::default();
    let (moved_outcome, kept) = reload_audited(&first, &hunt_yaml(&file, &moved), dir.path(), audit.clone())?;
    assert!(matches!(moved_outcome, ReloadOutcome::Refused { .. }), "{moved_outcome:?}");
    let written = String::from_utf8(audit.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(written.contains("denied"), "{written}");
    assert_eq!(kept, first);

    let swapped = trigger_object(&[("readers", json!([reader("b", "reader_a"), reader("a", "reader_b")]))]);
    let (swapped_outcome, _) = reload_with(&first, &hunt_yaml(&file, &swapped), dir.path())?;
    assert!(matches!(swapped_outcome, ReloadOutcome::Refused { .. }), "{swapped_outcome:?}");

    let (removed, _) = reload_with(&first, &hunt_yaml(&file, &serde_json::Value::Null), dir.path())?;
    assert!(matches!(removed, ReloadOutcome::Refused { .. }), "{removed:?}");
    Ok(())
}
