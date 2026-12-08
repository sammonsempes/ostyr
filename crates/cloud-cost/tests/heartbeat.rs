#![cfg(unix)]


#[path = "common/logging.rs"]
mod logging;
#[path = "common/types.rs"]
mod types;


use cloud_cost::fetch_error::{FetchError, HttpClass, Refusal};
use cloud_cost::fetch_model::{FetchReport, FetchSettings, FetchSource};
use cloud_cost::heartbeat::{
    absolute_clean, adopt_health, changed_label, check_heartbeat, check_snapshot, conclude_round, data_class, health_label, health_of, next_wait,
    prepare_heartbeat, protected_of, refusal_is_trouble, touch_if_healthy, trouble_of, Health, Heartbeat, PrepareError, Trouble, SLICES_PER_BEAT,
};
use cloud_cost::model::Budgets;
use cloud_cost::round::{Evaluation, RoundReport};
use cloud_cost::serve::{pg_class, PAUSE_SLICE};
use cloud_cost::service::{LiveConfig, ServiceSettings};
use cloud_cost::settings::CostLoadConfig;
use core_config::heartbeat::HeartbeatError;
use core_pg::error::{PgError, TlsClass};
use core_pg::settings::PgSettings;
use logging::captured;
use siem_ingest::error::InsertClass;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use tempfile::tempdir;
use types::TestResult;


const ROOT: &str = "/fx";


const INTERVAL: u64 = 3600;


const RETRY_CAP: Duration = Duration::from_secs(300);


const TIMEOUT: u64 = 2000;


const TTL_DAYS: u32 = 400;


const MAX_OBJECTS: usize = 10;


const FETCH_TIMEOUT: u64 = 1000;


const PG_TIMEOUT: u64 = 5;


const PG_PORT: u16 = 5432;


const NOT_FOUND: u16 = 404;


const PRIVATE: u32 = 0o600;


const TWICE: usize = 2;


fn at(name: &str) -> PathBuf {
    Path::new(ROOT).join(name)
}


struct Layout {
    service: PathBuf,
    settings: ServiceSettings,
    live: LiveConfig,
    pg: PgSettings,
}


fn source_with_ca(ca: Option<PathBuf>) -> FetchSource {
    FetchSource {
        id: "main".to_owned(),
        tenant: "acme".to_owned(),
        endpoint: "http://127.0.0.1:9".to_owned(),
        region: "garage".to_owned(),
        bucket: "billing".to_owned(),
        prefix: "exports/".to_owned(),
        credentials: "acme/s3.key".to_owned(),
        ca_file: ca,
        max_objects_per_run: MAX_OBJECTS,
        timeout_ms: FETCH_TIMEOUT,
    }
}


fn layout_at(root: &Path) -> Layout {
    let join = |name: &str| root.join(name);
    let settings = ServiceSettings {
        tenant: "acme".to_owned(),
        pg_settings: join("pgs/pg.yaml"),
        audit_file: join("audit/audit.log"),
        sources_file: join("src/sources.yaml"),
        budgets_file: join("bud/budgets.yaml"),
        clickhouse_settings: join("chs/clickhouse.yaml"),
        interval_seconds: INTERVAL,
        heartbeat_file: Some(join("run/hb")),
    };
    let load = CostLoadConfig {
        url: "http://127.0.0.1:9".to_owned(),
        user: "ostyr".to_owned(),
        password_file: join("chpw/pw"),
        ca_file: Some(join("chca/ca.pem")),
        database: "ostyr".to_owned(),
        table: "cloud_cost_daily".to_owned(),
        timeout_ms: TIMEOUT,
        ttl_days: TTL_DAYS,
        tenant: "acme".to_owned(),
    };
    let pg = PgSettings {
        host: "127.0.0.1".to_owned(),
        port: PG_PORT,
        database: "ostyr".to_owned(),
        user: "ostyr".to_owned(),
        password_file: join("pgpw/pw").display().to_string(),
        ca_file: join("pgca/ca.pem").display().to_string(),
        connect_timeout_secs: PG_TIMEOUT,
        statement_timeout_secs: PG_TIMEOUT,
    };
    Layout {
        service: join("svc/service.yaml"),
        live: LiveConfig {
            settings: settings.clone(),
            fetch: FetchSettings {
                secrets_dir: join("secrets"),
                sources: vec![source_with_ca(Some(join("srca/ca.pem")))],
            },
            foreign: Vec::new(),
            budgets: Budgets { budgets: Vec::new() },
            load,
        },
        settings,
        pg,
    }
}


fn layout() -> Layout {
    layout_at(Path::new(ROOT))
}


fn refusal_of(layout: &Layout, heartbeat: &Path, with_pg: bool) -> Option<&'static str> {
    let pg = with_pg.then_some(&layout.pg);
    let settings = ServiceSettings {
        heartbeat_file: Some(heartbeat.to_path_buf()),
        ..layout.settings.clone()
    };
    check_snapshot(&layout.service, &settings, &layout.live, pg).err()
}


#[test]
fn every_file_and_directory_of_the_protected_list_alone_refuses_the_heartbeat() -> TestResult {
    let base = layout();
    assert_eq!(refusal_of(&base, &at("run/hb"), true), None);
    assert_eq!(refusal_of(&base, &at("run/hb"), false), None);
    let named_files = [
        ("service file", at("svc/service.yaml")),
        ("pg_settings", at("pgs/pg.yaml")),
        ("sources_file", at("src/sources.yaml")),
        ("budgets_file", at("bud/budgets.yaml")),
        ("clickhouse_settings", at("chs/clickhouse.yaml")),
    ];
    let directories = [
        ("audit directory", at("audit/hb")),
        ("audit file", at("audit/audit.log")),
        ("secrets_dir", at("secrets/hb")),
        ("a credentials file", at("secrets/acme/s3.key")),
        ("clickhouse password directory", at("chpw/hb")),
        ("clickhouse password file", at("chpw/pw")),
        ("clickhouse ca directory", at("chca/hb")),
        ("clickhouse ca file", at("chca/ca.pem")),
        ("source ca directory", at("srca/hb")),
        ("source ca file", at("srca/ca.pem")),
    ];
    named_files.iter().chain(directories.iter()).try_for_each(|(name, path)| {
        refusal_of(&base, path, true)
            .map(drop)
            .ok_or_else(|| Box::<dyn std::error::Error>::from(format!("{name} did not refuse")))
    })?;
    let pg_only = [
        ("pg password directory", at("pgpw/hb")),
        ("pg password file", at("pgpw/pw")),
        ("pg ca directory", at("pgca/hb")),
        ("pg ca file", at("pgca/ca.pem")),
    ];
    pg_only.iter().try_for_each(|(name, path)| {
        assert_eq!(refusal_of(&base, path, false), None, "{name} at a reload");
        refusal_of(&base, path, true)
            .map(drop)
            .ok_or_else(|| Box::<dyn std::error::Error>::from(format!("{name} did not refuse at start")))
    })
}


#[test]
fn the_path_rules_of_core_config_still_apply() -> TestResult {
    let base = layout();
    assert!(refusal_of(&base, Path::new("run/hb"), true).is_some());
    assert!(refusal_of(&base, &at("run/../svc/hb"), true).is_some());
    let longest = at(&"d/".repeat(core_config::heartbeat::MAX_HEARTBEAT_PATH_BYTES));
    assert!(refusal_of(&base, &longest, true).is_some());
    Ok(())
}


#[test]
fn a_relative_or_dotted_secret_path_still_protects_its_directory() -> TestResult {
    let mut base = layout();
    let here = std::env::current_dir()?;
    base.pg.password_file = "rel/secrets/pw".to_owned();
    assert!(refusal_of(&base, &here.join("rel/secrets/hb"), true).is_some());
    assert_eq!(refusal_of(&base, &here.join("rel/hb"), true), None);
    base.live.load.password_file = at("a/b/../../chpw/pw");
    assert!(refusal_of(&base, &at("chpw/hb"), true).is_some());
    assert_eq!(absolute_clean(Path::new("/a/./b/../c"))?, PathBuf::from("/a/c"));
    assert_eq!(absolute_clean(Path::new("/.."))?, PathBuf::from("/"));
    assert_eq!(absolute_clean(Path::new("")).err(), Some("a path of the service cannot be made absolute"));
    base.settings.audit_file = PathBuf::new();
    assert!(protected_of(&base.service, &base.settings, &base.live, None).is_err());
    assert!(check_heartbeat(
        &at("run/hb"),
        Path::new(""),
        &protected_of(&layout().service, &layout().settings, &layout().live, None)?
    )
    .is_err());
    Ok(())
}


#[test]
fn a_path_that_cannot_be_made_absolute_refuses_the_heartbeat() -> TestResult {
    let mut empty_secret = layout();
    empty_secret.live.load.password_file = PathBuf::new();
    assert!(refusal_of(&empty_secret, &at("run/hb"), false).is_some());
    let mut empty_credentials = layout();
    empty_credentials.live.fetch.secrets_dir = PathBuf::new();
    assert!(refusal_of(&empty_credentials, &at("run/hb"), false).is_some());
    let mut empty_service_file = layout();
    empty_service_file.settings.pg_settings = PathBuf::new();
    assert!(refusal_of(&empty_service_file, &at("run/hb"), false).is_some());
    let mut empty_secrets_dir = layout();
    empty_secrets_dir.live.fetch.secrets_dir = PathBuf::new();
    empty_secrets_dir.live.fetch.sources.clear();
    assert!(refusal_of(&empty_secrets_dir, &at("run/hb"), false).is_some());
    Ok(())
}


#[test]
fn a_service_without_a_heartbeat_checks_nothing() -> TestResult {
    let mut base = layout();
    base.settings.heartbeat_file = None;
    base.live.load.password_file = PathBuf::new();
    assert_eq!(check_snapshot(&base.service, &base.settings, &base.live, Some(&base.pg)), Ok(()));
    Ok(())
}


fn report_with(change: impl FnOnce(&mut RoundReport)) -> RoundReport {
    let mut report = RoundReport::default();
    change(&mut report);
    report
}


#[test]
fn each_trouble_of_a_round_is_named_in_order_and_a_clean_round_is_healthy() -> TestResult {
    assert_eq!(trouble_of(&RoundReport::default()), None);
    assert_eq!(health_of(&RoundReport::default()), Health::Healthy);
    let cases: Vec<(RoundReport, Trouble)> = vec![
        (report_with(|report| report.store_unreachable = true), Trouble::StoreUnreachable),
        (report_with(|report| report.clock_refused = true), Trouble::ClockRefused),
        (
            report_with(|report| report.fetch.failed_sources.push(("main".to_owned(), FetchError::Ledger))),
            Trouble::FailedSource,
        ),
        (
            report_with(|report| report.fetch.refused.push(("digest".to_owned(), Refusal::Ledger))),
            Trouble::ObjectRefused,
        ),
        (report_with(|report| report.evaluation.unevaluated = 1), Trouble::Unevaluated),
        (report_with(|report| report.evaluation.store_failed = 1), Trouble::AlertStore),
        (report_with(|report| report.evaluation.store_unknown = 1), Trouble::AlertStore),
    ];
    cases.iter().try_for_each(|(report, trouble)| {
        assert_eq!(trouble_of(report), Some(*trouble));
        assert_eq!(health_of(report), Health::Unhealthy(*trouble));
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    let everything = RoundReport {
        fetch: FetchReport::default(),
        evaluation: Evaluation {
            unevaluated: 1,
            store_failed: 1,
            ..Evaluation::default()
        },
        clock_refused: true,
        store_unreachable: true,
    };
    assert_eq!(trouble_of(&everything), Some(Trouble::StoreUnreachable));
    let content_only = report_with(|report| report.fetch.refused.push(("digest".to_owned(), Refusal::BadGzip)));
    assert_eq!(trouble_of(&content_only), None);
    Ok(())
}


#[test]
fn only_content_refusals_and_parse_errors_leave_the_service_healthy() -> TestResult {
    let content = [
        Refusal::TooLarge,
        Refusal::BadGzip,
        Refusal::Unreadable,
        Refusal::NoCoveredDay,
        Refusal::TooManyAccounts,
        Refusal::AccountTooLong,
        Refusal::Load(Some(InsertClass::ParseError)),
    ];
    let store = [
        Refusal::Status(NOT_FOUND),
        Refusal::Transport(HttpClass::Timeout),
        Refusal::Ledger,
        Refusal::LedgerUnknown,
        Refusal::Load(None),
        Refusal::Load(Some(InsertClass::Timeout)),
        Refusal::Load(Some(InsertClass::Unavailable)),
        Refusal::Load(Some(InsertClass::TooManyParts)),
        Refusal::Load(Some(InsertClass::Unauthorized)),
        Refusal::Load(Some(InsertClass::Rejected)),
    ];
    content.iter().for_each(|refusal| assert!(!refusal_is_trouble(refusal), "{refusal:?}"));
    store.iter().for_each(|refusal| assert!(refusal_is_trouble(refusal), "{refusal:?}"));
    assert!(data_class(Some(InsertClass::ParseError)));
    assert!(!data_class(None));
    assert!(!data_class(Some(InsertClass::Rejected)));
    Ok(())
}


#[test]
fn labels_are_fixed_and_a_change_is_named_once() -> TestResult {
    let all = [
        (Health::NotReadYet, "not_read_yet"),
        (Health::Healthy, "healthy"),
        (Health::Unhealthy(Trouble::StoreUnreachable), "store_unreachable"),
        (Health::Unhealthy(Trouble::ClockRefused), "clock_refused"),
        (Health::Unhealthy(Trouble::FailedSource), "failed_source"),
        (Health::Unhealthy(Trouble::ObjectRefused), "object_refused"),
        (Health::Unhealthy(Trouble::Unevaluated), "unevaluated"),
        (Health::Unhealthy(Trouble::AlertStore), "alert_store"),
    ];
    all.iter().for_each(|(health, label)| assert_eq!(health_label(*health), *label));
    assert_eq!(Health::default(), Health::NotReadYet);
    assert_eq!(changed_label(Health::Healthy, Health::Healthy), None);
    assert_eq!(changed_label(Health::NotReadYet, Health::Healthy), Some("healthy"));
    assert_eq!(
        changed_label(Health::Unhealthy(Trouble::ClockRefused), Health::Unhealthy(Trouble::AlertStore)),
        Some("alert_store")
    );
    Ok(())
}


#[test]
fn one_log_line_per_change_of_health_or_class_and_none_for_a_repeat() -> TestResult {
    let mut heartbeat = Heartbeat::default();
    let sequence = [
        Health::Healthy,
        Health::Healthy,
        Health::Healthy,
        Health::Unhealthy(Trouble::FailedSource),
        Health::Unhealthy(Trouble::FailedSource),
        Health::Unhealthy(Trouble::AlertStore),
        Health::Healthy,
    ];
    let ((), text) = captured(|| sequence.iter().for_each(|next| adopt_health(&mut heartbeat, *next)));
    assert_eq!(text.matches("heartbeat resumed").count(), TWICE);
    assert_eq!(text.matches("heartbeat paused").count(), TWICE);
    assert!(text.contains("failed_source") && text.contains("alert_store"));
    assert_eq!(heartbeat.health, Health::Healthy);
    Ok(())
}


#[test]
fn the_wait_after_a_round_that_was_not_healthy_is_capped() -> TestResult {
    let interval = Duration::from_secs(INTERVAL);
    assert_eq!(next_wait(Health::Healthy, interval), interval);
    assert_eq!(next_wait(Health::Unhealthy(Trouble::FailedSource), interval), RETRY_CAP);
    assert_eq!(next_wait(Health::NotReadYet, interval), RETRY_CAP);
    let short = Duration::from_secs(1);
    assert_eq!(next_wait(Health::Unhealthy(Trouble::FailedSource), short), short);
    assert_eq!(
        SLICES_PER_BEAT * PAUSE_SLICE.as_millis(),
        Duration::from_secs(core_config::heartbeat::HEARTBEAT_PERIOD_SECONDS).as_millis()
    );
    Ok(())
}


#[test]
fn nothing_is_touched_before_the_first_healthy_round_or_after_an_unhealthy_one() -> TestResult {
    logging::anchor();
    let dir = tempdir()?;
    let path = dir.path().join("hb");
    let mut heartbeat = Heartbeat {
        path: Some(path.clone()),
        ..Heartbeat::default()
    };
    touch_if_healthy(&mut heartbeat);
    assert!(fs::metadata(&path).is_err());
    conclude_round(&mut heartbeat, &report_with(|report| report.store_unreachable = true));
    assert!(fs::metadata(&path).is_err());
    conclude_round(&mut heartbeat, &RoundReport::default());
    assert_eq!(fs::metadata(&path)?.len(), 0);
    fs::remove_file(&path)?;
    conclude_round(&mut heartbeat, &report_with(|report| report.clock_refused = true));
    touch_if_healthy(&mut heartbeat);
    assert!(fs::metadata(&path).is_err());
    let mut without = Heartbeat::default();
    conclude_round(&mut without, &RoundReport::default());
    assert_eq!(without.health, Health::Healthy);
    Ok(())
}


#[test]
fn a_connection_failure_is_logged_by_a_fixed_class() -> TestResult {
    let words = "forbidden words";
    let io_failure = || std::io::Error::other(words);
    assert_eq!(pg_class(&PgError::ConnectTimeout { seconds: 1 }), "connect_timeout");
    assert_eq!(pg_class(&PgError::Handshake(TlsClass::Certificate)), "tls");
    assert_eq!(
        pg_class(&PgError::Server {
            code: "28P01".to_owned(),
            class: "invalid authorization"
        }),
        "server"
    );
    assert_eq!(
        pg_class(&PgError::Io {
            file: words.to_owned(),
            source: io_failure()
        }),
        "credentials_file"
    );
    [
        PgError::NotRegular { file: words.to_owned() },
        PgError::SecretSymlink { file: words.to_owned() },
        PgError::SecretMode { file: words.to_owned() },
        PgError::SecretOwner { file: words.to_owned() },
    ]
    .iter()
    .for_each(|failure| assert_eq!(pg_class(failure), "credentials_file"));
    assert_eq!(pg_class(&PgError::DeadlineOverflow), "connect_failed");
    Ok(())
}


fn real_layout(root: &Path) -> Result<Layout, Box<dyn std::error::Error>> {
    ["run", "secrets", "secrets/acme", "chpw", "elsewhere"]
        .iter()
        .try_for_each(|name| fs::create_dir_all(root.join(name)))?;
    Ok(layout_at(root))
}


fn prepared(layout: &Layout) -> Result<(), PrepareError> {
    prepare_heartbeat(&layout.service, &layout.settings, &layout.live, &layout.pg)
}


#[test]
fn a_stale_regular_file_a_fifo_and_a_link_at_the_heartbeat_path_are_removed_and_the_secret_is_kept() -> TestResult {
    let dir = tempdir()?;
    let base = real_layout(dir.path())?;
    let heartbeat = dir.path().join("run/hb");
    let secret = dir.path().join("elsewhere/secret");
    fs::write(&secret, "s3cret")?;
    prepared(&base)?;
    fs::write(&heartbeat, "")?;
    fs::set_permissions(&heartbeat, fs::Permissions::from_mode(PRIVATE))?;
    prepared(&base)?;
    assert!(fs::symlink_metadata(&heartbeat).is_err());
    symlink(&secret, &heartbeat)?;
    prepared(&base)?;
    assert!(fs::symlink_metadata(&heartbeat).is_err());
    assert_eq!(fs::read_to_string(&secret)?, "s3cret");
    assert!(Command::new("mkfifo").arg(&heartbeat).status()?.success());
    prepared(&base)?;
    assert!(fs::symlink_metadata(&heartbeat).is_err());
    Ok(())
}


#[test]
fn a_hard_link_to_a_file_of_the_service_at_the_heartbeat_path_is_refused_and_kept() -> TestResult {
    let dir = tempdir()?;
    let base = real_layout(dir.path())?;
    let heartbeat = dir.path().join("run/hb");
    let secret = dir.path().join("chpw/pw");
    fs::write(&secret, "s3cret")?;
    fs::hard_link(&secret, &heartbeat)?;
    assert!(matches!(prepared(&base), Err(PrepareError::Stale(HeartbeatError::Shared))));
    assert_eq!(fs::read_to_string(&secret)?, "s3cret");
    assert!(fs::symlink_metadata(&heartbeat).is_ok());
    fs::remove_file(&heartbeat)?;
    fs::create_dir_all(dir.path().join("svc"))?;
    fs::write(&base.service, "tenant: acme")?;
    fs::hard_link(&base.service, &heartbeat)?;
    assert!(matches!(prepared(&base), Err(PrepareError::Stale(HeartbeatError::Shared))));
    assert_eq!(fs::read_to_string(&base.service)?, "tenant: acme");
    Ok(())
}


#[test]
fn a_heartbeat_path_that_is_a_symlinked_secret_is_refused_by_the_directory_rule_and_the_link_stays() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    let real = dir.path().join("chpw/pw");
    let link = dir.path().join("chpw/pw-link");
    fs::write(&real, "s3cret")?;
    symlink(&real, &link)?;
    base.live.load.password_file = link.clone();
    base.settings.heartbeat_file = Some(link.clone());
    assert!(matches!(prepared(&base), Err(PrepareError::Setting(_))));
    assert!(fs::symlink_metadata(&link)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&real)?, "s3cret");
    Ok(())
}


#[test]
fn a_missing_trusted_parent_is_a_named_start_error() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    base.settings.heartbeat_file = Some(dir.path().join("run/missing/hb"));
    assert!(prepared(&base).is_ok());
    base.settings.heartbeat_file = Some(dir.path().join("run/hb/leaf"));
    fs::write(dir.path().join("run/hb"), "")?;
    assert!(matches!(prepared(&base), Err(PrepareError::Stale(_))));
    assert_eq!(PrepareError::Setting("x").to_string(), "heartbeat_file x");
    Ok(())
}


#[test]
fn a_heartbeat_deeper_below_a_symlinked_protected_directory_is_refused_and_a_parent_of_it_is_accepted() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    fs::create_dir_all(dir.path().join("sreal/acme"))?;
    symlink(dir.path().join("sreal"), dir.path().join("slink"))?;
    base.live.fetch.secrets_dir = dir.path().join("slink");
    let deep = dir.path().join("sreal/acme/hb");
    let target = dir.path().join("elsewhere/target");
    fs::write(&target, "kept")?;
    symlink(&target, &deep)?;
    base.settings.heartbeat_file = Some(deep.clone());
    assert!(refusal_of(&base, &deep, true).is_some());
    assert!(matches!(prepared(&base), Err(PrepareError::Setting(_))));
    assert!(fs::symlink_metadata(&deep)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&target)?, "kept");
    assert_eq!(refusal_of(&base, &dir.path().join("hb"), true), None);
    Ok(())
}


fn variant_c(file_is_clickhouse: bool) -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    fs::create_dir_all(dir.path().join("freal"))?;
    symlink(dir.path().join("freal"), dir.path().join("flink"))?;
    let target = dir.path().join("freal/target.yaml");
    fs::write(&target, "kept")?;
    let leaf = dir.path().join("freal/sources.yaml");
    symlink(&target, &leaf)?;
    let named = dir.path().join("flink/sources.yaml");
    if file_is_clickhouse {
        base.settings.clickhouse_settings = named;
    } else {
        base.settings.sources_file = named;
    }
    base.settings.heartbeat_file = Some(leaf.clone());
    assert!(refusal_of(&base, &leaf, true).is_some());
    assert!(refusal_of(&base, &leaf, false).is_some());
    assert!(matches!(prepared(&base), Err(PrepareError::Setting(_))));
    assert!(fs::symlink_metadata(&leaf)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&target)?, "kept");
    assert_eq!(refusal_of(&base, &dir.path().join("freal/other"), true), None);
    Ok(())
}


#[test]
fn a_heartbeat_that_is_a_protected_sources_file_through_a_symlinked_directory_is_refused_and_both_kept() -> TestResult {
    variant_c(false)
}


#[test]
fn a_heartbeat_that_is_the_clickhouse_file_through_a_symlinked_directory_is_refused_and_both_kept() -> TestResult {
    variant_c(true)
}


#[test]
fn a_protected_file_without_a_real_directory_keeps_the_text_rule_only() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    base.settings.sources_file = dir.path().join("nowhere/sources.yaml");
    assert_eq!(refusal_of(&base, &dir.path().join("run/hb"), true), None);
    assert!(refusal_of(&base, &dir.path().join("nowhere/sources.yaml"), true).is_some());
    assert!(cloud_cost::heartbeat::real_place(Path::new("/")).is_none());
    Ok(())
}


#[test]
fn a_heartbeat_that_is_the_service_file_through_a_symlinked_directory_is_refused_and_both_kept() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    fs::create_dir_all(dir.path().join("sreal"))?;
    symlink(dir.path().join("sreal"), dir.path().join("slink"))?;
    let target = dir.path().join("sreal/target.yaml");
    fs::write(&target, "kept")?;
    let leaf = dir.path().join("sreal/service.yaml");
    symlink(&target, &leaf)?;
    base.service = dir.path().join("slink/service.yaml");
    base.settings.heartbeat_file = Some(leaf.clone());
    assert!(refusal_of(&base, &leaf, true).is_some());
    assert!(refusal_of(&base, &leaf, false).is_some());
    assert!(matches!(prepared(&base), Err(PrepareError::Setting(_))));
    assert!(fs::symlink_metadata(&leaf)?.file_type().is_symlink());
    assert_eq!(fs::read_to_string(&target)?, "kept");
    assert_eq!(refusal_of(&base, &dir.path().join("sreal/other"), true), None);
    Ok(())
}


#[test]
fn a_heartbeat_symlink_to_a_protected_file_is_accepted_and_only_the_link_is_removed() -> TestResult {
    let dir = tempdir()?;
    let base = real_layout(dir.path())?;
    let sources = dir.path().join("src/sources.yaml");
    fs::create_dir_all(dir.path().join("src"))?;
    fs::write(&sources, "kept")?;
    let heartbeat = dir.path().join("run/hb");
    symlink(&sources, &heartbeat)?;
    assert_eq!(refusal_of(&base, &heartbeat, true), None);
    prepared(&base)?;
    assert!(fs::symlink_metadata(&heartbeat).is_err());
    assert_eq!(fs::read_to_string(&sources)?, "kept");
    Ok(())
}


const DIRECTORY_REFUSAL: &str = "must not be inside the directory of a secret, a CA file, the audit file or secrets_dir";


#[test]
fn a_credentials_directory_behind_a_symlinked_tenant_directory_refuses_with_the_fixed_text() -> TestResult {
    let dir = tempdir()?;
    let mut base = real_layout(dir.path())?;
    fs::create_dir_all(dir.path().join("realacme"))?;
    fs::create_dir_all(dir.path().join("links"))?;
    symlink(dir.path().join("realacme"), dir.path().join("links/acme"))?;
    base.live.fetch.secrets_dir = dir.path().join("links");
    assert_eq!(refusal_of(&base, &dir.path().join("realacme/hb"), true), Some(DIRECTORY_REFUSAL));
    assert_eq!(refusal_of(&base, &dir.path().join("links/acme/hb"), true), Some(DIRECTORY_REFUSAL));
    assert_eq!(refusal_of(&base, &dir.path().join("links/./acme/hb"), true), Some(DIRECTORY_REFUSAL));
    assert_eq!(refusal_of(&base, &dir.path().join("elsewhere/hb"), true), None);
    Ok(())
}
