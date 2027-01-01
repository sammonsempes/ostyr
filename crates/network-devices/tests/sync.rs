#![cfg(unix)]


mod common;
#[path = "common/fake.rs"]
mod fake;


use alerts::error::StoreError as LeaseError;
use cmdb::store::APPLY_SQL;
use cmdb::types::RowFuture;
use common::types::TestResult;
use core_pg::error::PgError;
use core_pg::migrate::COLUMNS_SQL;
use core_pg::scope::TenantScope;
use fake::{executor, handle, init_logging, lock, seed_retired_device, seed_server, Fake};
use network_devices::error::SyncError;
use network_devices::load::load_devices;
use network_devices::model::{Device, DeviceKind, Volumes};
use network_devices::sync::{exit_of, main_exit, micros_of, open_lease, open_postgres, print_loaded, sync_command, sync_report};
use network_devices::types::OpenFuture;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self as pg, Reply};
use rcgen::SanType;
use std::future::ready;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};


const NOW: u64 = 1_800_000_000_000_000;


const SECRET_MODE: u32 = 0o600;


const PER_FILE: usize = 1_000;


const PER_SECOND_OCTET: usize = 65_536;


const OCTET_VALUES: usize = 256;


const OVER_CAP: usize = 4_001;


const AT_CAP: usize = 4_000;


const LONG_NAME_BYTES: usize = 5_000;


const MICROS_PER_SECOND: u64 = 1_000_000;


const HUGE_SECONDS: u64 = 4_000_000_000_000_000;


const FIRST_MIGRATION: usize = 1;


const SECOND_MIGRATION: usize = 2;


const FUNCTIONS_MARKER: &str = "FROM pg_catalog.pg_proc";


const OVER_LIST_CAP: usize = 101;


const DOCUMENTATION_FIRST: u8 = 192;


const DOCUMENTATION_THIRD: u8 = 2;


const SECOND_HOST: u8 = 2;


const BOTH_ASSETS: usize = 2;


const LIST_CAP: usize = 100;


const SOURCE_DECLARED: &str = "declared-network";


const HANG_GUARD: Duration = Duration::from_secs(60);


const SAMPLE: &str = "tests/fixtures/sample";


const DEVICE_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));


fn plain_device(name: String) -> Device {
    Device {
        name,
        tenant: "acme".to_owned(),
        kind: DeviceKind::Other,
        addresses: vec![DEVICE_ADDRESS],
        agent_managed: false,
        snmp: None,
        volumes: Volumes::default(),
        stale_after_seconds: 1,
    }
}


fn text_of(out: Vec<u8>) -> Result<String, std::string::FromUtf8Error> {
    String::from_utf8(out)
}


fn same_exit(left: ExitCode, right: ExitCode) -> bool {
    format!("{left:?}") == format!("{right:?}")
}


fn never_opens(_module_file: &str) -> OpenFuture<'_> {
    Box::pin(ready(Err(SyncError::Usage)))
}


fn refusing_open(_module_file: &str) -> OpenFuture<'_> {
    Box::pin(ready(Err(SyncError::Lease(LeaseError::Busy))))
}


fn arguments(directory: &str, module_file: &str) -> Vec<String> {
    vec![directory.to_owned(), module_file.to_owned()]
}


#[tokio::test]
async fn sample_directory_is_created_then_unchanged() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    let exec = executor(&fake);
    let loaded = load_devices(Path::new(SAMPLE))?;
    let mut first = Vec::new();
    let failed = sync_report(&exec, &loaded.devices, NOW, &mut first).await?;
    assert_eq!(failed, 0);
    let first_text = text_of(first)?;
    assert!(
        first_text.contains("cmdb tenant acme: created 3 updated 0 unchanged 0 refused 0 alerts 0 failed no"),
        "{first_text}"
    );
    let mut second = Vec::new();
    sync_report(&exec, &loaded.devices, NOW, &mut second).await?;
    let second_text = text_of(second)?;
    assert!(second_text.contains("created 0 updated 0 unchanged 3"), "{second_text}");
    Ok(())
}


#[tokio::test]
async fn a_refused_device_is_counted_and_printed_and_the_others_are_written() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    let exec = executor(&fake);
    let devices = vec![plain_device("ok".to_owned()), plain_device("a".repeat(LONG_NAME_BYTES))];
    let mut out = Vec::new();
    let failed = sync_report(&exec, &devices, NOW, &mut out).await?;
    assert_eq!(failed, 0);
    assert!(text_of(out)?.contains("created 1 updated 0 unchanged 0 refused 1"));
    Ok(())
}


#[tokio::test]
async fn an_agent_host_with_the_same_address_is_warned() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_server(&fake, "acme", "srv", "192.0.2.99");
    let exec = executor(&fake);
    let mut out = Vec::new();
    sync_report(&exec, &[plain_device("lobby".to_owned())], NOW, &mut out).await?;
    assert!(text_of(out)?.contains("warning: tenant acme device lobby is declared without an agent"));
    Ok(())
}


#[tokio::test]
async fn a_failed_tenant_is_counted_and_named() -> TestResult {
    init_logging()?;
    let exec = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> {
        Box::pin(ready(Err(PgError::NotRegular { file: "x".to_owned() })))
    };
    let mut out = Vec::new();
    let failed = sync_report(&exec, &[plain_device("x".to_owned())], NOW, &mut out).await?;
    assert_eq!(failed, 1);
    assert!(text_of(out)?.contains("failed database"));
    Ok(())
}


#[test]
fn the_load_prints_devices_warnings_and_the_plan() -> TestResult {
    let loaded = load_devices(Path::new(SAMPLE))?;
    let mut out = Vec::new();
    print_loaded(&loaded, &mut out)?;
    let printed = text_of(out)?;
    assert!(printed.contains("device core-sw1 tenant acme kind Switch"), "{printed}");
    assert!(printed.contains("warning: "), "{printed}");
    assert!(printed.contains("poll acme core-sw1"), "{printed}");
    Ok(())
}


#[tokio::test]
async fn a_wrong_argument_count_is_a_usage_error() -> TestResult {
    let mut out = Vec::new();
    let error = sync_command(&[SAMPLE.to_owned()], &mut out, never_opens).await.err().ok_or("accepted")?;
    assert!(matches!(error, SyncError::Usage));
    assert!(out.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_unreadable_device_file_is_a_named_failure_and_nothing_is_written() -> TestResult {
    let dir = tempfile::tempdir()?;
    let real = dir.path().join("real.yaml");
    std::fs::write(&real, "devices: []\n")?;
    std::os::unix::fs::symlink(&real, dir.path().join("link.yaml"))?;
    let mut out = Vec::new();
    let error = sync_command(&arguments(&dir.path().display().to_string(), "m.yaml"), &mut out, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Devices(_)), "{error}");
    assert!(!text_of(out)?.contains("cmdb tenant"));
    Ok(())
}


#[tokio::test]
async fn a_refused_opener_stops_before_any_write() -> TestResult {
    let mut out = Vec::new();
    let error = sync_command(&arguments(SAMPLE, "m.yaml"), &mut out, refusing_open)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Lease(_)));
    let printed = text_of(out)?;
    assert!(printed.contains("device core-sw1"));
    assert!(!printed.contains("cmdb tenant"));
    Ok(())
}


#[tokio::test]
async fn a_missing_module_file_is_a_named_error_and_nothing_is_written() -> TestResult {
    let dir = tempfile::tempdir()?;
    let mut out = Vec::new();
    let missing = dir.path().join("absent.yaml").display().to_string();
    let error = sync_command(&arguments(SAMPLE, &missing), &mut out, open_postgres)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Config(_)), "{error}");
    assert!(!text_of(out)?.contains("cmdb tenant"));
    Ok(())
}


#[tokio::test]
async fn a_module_without_a_pg_setting_is_refused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let module = dir.path().join("module.yaml");
    std::fs::write(&module, "name: cmdb\nversion: \"1\"\nsettings: {}\n")?;
    let mut out = Vec::new();
    let error = sync_command(&arguments(SAMPLE, &module.display().to_string()), &mut out, open_postgres)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Config(_)), "{error}");
    Ok(())
}


struct Served {
    module: String,
    fake: pg::Fake,
    _dir: tempfile::TempDir,
}


async fn served(handler: pg_fake::types::Handler) -> Result<Served, Box<dyn std::error::Error>> {
    served_expecting(handler, "p").await
}


async fn served_expecting(handler: pg_fake::types::Handler, expected: &str) -> Result<Served, Box<dyn std::error::Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = pg::start(pg::Mode::Tls(pki.server), expected, handler).await?;
    let dir = tempfile::tempdir()?;
    let password_file = dir.path().join("pg.pass");
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&password_file, "p")?;
    std::fs::set_permissions(&password_file, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))?;
    std::fs::write(&ca_file, &pki.ca_pem)?;
    let pg_file = dir.path().join("pg.yaml");
    std::fs::write(
        &pg_file,
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            fake.port,
            password_file.display(),
            ca_file.display()
        ),
    )?;
    let module = dir.path().join("module.yaml");
    std::fs::write(
        &module,
        format!("name: cmdb\nversion: \"1\"\nsettings:\n  pg_settings: {}\n", pg_file.display()),
    )?;
    Ok(Served {
        module: module.display().to_string(),
        fake,
        _dir: dir,
    })
}


fn accepting() -> pg_fake::types::Handler {
    Arc::new(|sql| {
        if sql == APPLY_SQL {
            Reply::Rows(vec![["true", "[]", "[]", ""].map(str::to_owned).to_vec()])
        } else {
            Reply::Done
        }
    })
}


fn failing() -> pg_fake::types::Handler {
    Arc::new(|sql| if sql == APPLY_SQL { Reply::Error("42601") } else { Reply::Done })
}


#[tokio::test]
async fn the_production_opener_migrates_then_writes_the_sample() -> TestResult {
    init_logging()?;
    let mut served = served(accepting()).await?;
    let mut out = Vec::new();
    let code = sync_command(&arguments(SAMPLE, &served.module), &mut out, open_postgres).await?;
    assert!(same_exit(code, ExitCode::SUCCESS));
    let printed = text_of(out)?;
    assert!(printed.contains("cmdb tenant acme: created 3"), "{printed}");
    let statements: Vec<String> = std::iter::repeat_with(|| served.fake.statements.try_recv())
        .take_while(Result::is_ok)
        .flatten()
        .collect();
    assert!(
        statements.iter().any(|statement| statement.contains("schema_migrations")),
        "{statements:?}"
    );
    Ok(())
}


#[tokio::test]
async fn a_failed_tenant_gives_a_failure_exit_and_a_line() -> TestResult {
    init_logging()?;
    let served = served(failing()).await?;
    let mut out = Vec::new();
    let code = sync_command(&arguments(SAMPLE, &served.module), &mut out, open_postgres).await?;
    assert!(same_exit(code, ExitCode::FAILURE));
    assert!(text_of(out)?.contains("1 tenant(s) not fully written"));
    Ok(())
}


#[test]
fn an_error_is_written_and_fails_while_a_code_passes_through() -> TestResult {
    init_logging()?;
    let mut err = Vec::new();
    assert!(same_exit(exit_of(Err(SyncError::Usage), &mut err), ExitCode::FAILURE));
    assert!(text_of(err)?.contains("usage: ostyr-netdev-sync"));
    let mut quiet = Vec::new();
    assert!(same_exit(exit_of(Ok(ExitCode::SUCCESS), &mut quiet), ExitCode::SUCCESS));
    assert!(quiet.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_binary_body_fails_on_a_missing_argument() -> TestResult {
    init_logging()?;
    assert!(same_exit(main_exit(Vec::new()).await, ExitCode::FAILURE));
    Ok(())
}


#[tokio::test]
async fn a_retired_device_that_reappears_raises_one_alert_line() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_retired_device(&fake, "acme", "netdev:lobby");
    let exec = executor(&fake);
    let mut out = Vec::new();
    sync_report(&exec, &[plain_device("lobby".to_owned())], NOW, &mut out).await?;
    assert!(text_of(out)?.contains("alerts 1"));
    Ok(())
}


fn device_files(count: usize, name_of: fn(usize) -> String) -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    (0..count.div_ceil(PER_FILE)).try_for_each(|file| {
        let text: String = (file * PER_FILE..count.min((file + 1) * PER_FILE))
            .map(|index| {
                format!(
                    "  - name: {}\n    tenant: acme\n    kind: other\n    addresses: [10.{}.{}.{}]\n    stale_after_seconds: 900\n",
                    name_of(index),
                    index / PER_SECOND_OCTET + 1,
                    index / OCTET_VALUES % OCTET_VALUES,
                    index % OCTET_VALUES
                )
            })
            .collect();
        std::fs::write(dir.path().join(format!("site-{file}.yaml")), format!("devices:\n{text}"))
    })?;
    Ok(dir)
}


fn numbered(index: usize) -> String {
    format!("dev{index}")
}


fn dashed(_index: usize) -> String {
    "-x".to_owned()
}


#[tokio::test]
async fn more_than_4000_devices_in_a_directory_are_refused_before_any_write() -> TestResult {
    let dir = device_files(OVER_CAP, numbered)?;
    let mut out = Vec::new();
    let error = sync_command(&arguments(&dir.path().display().to_string(), "m.yaml"), &mut out, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Devices(_)), "{error}");
    assert!(out.is_empty());
    Ok(())
}


#[tokio::test]
async fn exactly_4000_devices_load() -> TestResult {
    let dir = device_files(AT_CAP, numbered)?;
    let mut out = Vec::new();
    let error = sync_command(&arguments(&dir.path().display().to_string(), "m.yaml"), &mut out, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Usage));
    assert!(text_of(out)?.contains("device dev3999 "));
    Ok(())
}


#[tokio::test]
async fn a_device_named_with_a_leading_dash_is_refused() -> TestResult {
    let dir = device_files(1, dashed)?;
    let mut out = Vec::new();
    let error = sync_command(&arguments(&dir.path().display().to_string(), "m.yaml"), &mut out, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Devices(_)), "{error}");
    assert!(out.is_empty());
    Ok(())
}


struct FailOn {
    marker: &'static str,
}


impl std::io::Write for FailOn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if String::from_utf8_lossy(buf).contains(self.marker) {
            Err(std::io::Error::other("refused"))
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn failing_nth_columns_read(nth: usize) -> pg_fake::types::Handler {
    let seen = std::sync::atomic::AtomicUsize::new(0);
    Arc::new(move |sql| {
        if sql == COLUMNS_SQL && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == nth {
            Reply::Error("42601")
        } else {
            accepting()(sql)
        }
    })
}


#[test]
fn every_report_line_failing_to_write_is_an_output_error() -> TestResult {
    let loaded = load_devices(Path::new(SAMPLE))?;
    for marker in ["device ", "warning: ", "poll "] {
        let error = print_loaded(&loaded, &mut FailOn { marker }).err().ok_or("accepted")?;
        assert!(matches!(error, SyncError::Output(_)), "{marker}: {error}");
    }
    Ok(())
}


#[tokio::test]
async fn the_tenant_and_agent_host_lines_failing_to_write_are_output_errors() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_server(&fake, "acme", "srv", "192.0.2.99");
    let exec = executor(&fake);
    let devices = [plain_device("lobby".to_owned())];
    for marker in ["cmdb tenant ", "warning: tenant "] {
        let error = sync_report(&exec, &devices, NOW, &mut FailOn { marker }).await.err().ok_or("accepted")?;
        assert!(matches!(error, SyncError::Output(_)), "{marker}: {error}");
    }
    Ok(())
}


#[tokio::test]
async fn a_failing_output_stops_the_command_at_each_stage() -> TestResult {
    init_logging()?;
    let first = sync_command(&arguments(SAMPLE, "m.yaml"), &mut FailOn { marker: "device " }, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(first, SyncError::Output(_)), "{first}");
    let served_accepting = served(accepting()).await?;
    let second = sync_command(
        &arguments(SAMPLE, &served_accepting.module),
        &mut FailOn { marker: "cmdb tenant " },
        open_postgres,
    )
    .await
    .err()
    .ok_or("accepted")?;
    assert!(matches!(second, SyncError::Output(_)), "{second}");
    let served_failing = served(failing()).await?;
    let third = sync_command(
        &arguments(SAMPLE, &served_failing.module),
        &mut FailOn { marker: " tenant(s)" },
        open_postgres,
    )
    .await
    .err()
    .ok_or("accepted")?;
    assert!(matches!(third, SyncError::Output(_)), "{third}");
    Ok(())
}


#[tokio::test]
async fn a_rejected_password_is_a_lease_error_and_each_migration_failure_is_named() -> TestResult {
    init_logging()?;
    let rejected = served_expecting(accepting(), "other").await?;
    let lease_error = open_postgres(&rejected.module).await.err().ok_or("accepted")?;
    assert!(matches!(lease_error, SyncError::Lease(_)), "{lease_error}");
    for nth in [FIRST_MIGRATION, SECOND_MIGRATION] {
        let broken = served(failing_nth_columns_read(nth)).await?;
        let error = open_postgres(&broken.module).await.err().ok_or("accepted")?;
        assert!(matches!(error, SyncError::Migrate(_)), "{nth}: {error}");
    }
    Ok(())
}


fn unpinned_from(nth: usize) -> pg_fake::types::Handler {
    let seen = std::sync::atomic::AtomicUsize::new(0);
    Arc::new(move |sql| {
        if sql.contains(FUNCTIONS_MARKER) && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 >= nth {
            Reply::Rows(vec![vec!["planted()".to_owned(), String::new()]])
        } else {
            accepting()(sql)
        }
    })
}


#[tokio::test]
async fn an_unrepaired_function_ends_the_command_at_the_first_refused_read() -> TestResult {
    init_logging()?;
    for nth in [FIRST_MIGRATION, SECOND_MIGRATION] {
        let mut broken = served(unpinned_from(nth)).await?;
        let opened = tokio::time::timeout(HANG_GUARD, open_lease(&broken.module)).await?;
        let error = opened.err().ok_or("accepted")?;
        assert!(
            matches!(&error, SyncError::Migrate(PgError::FunctionSearchPath { total: 1, functions }) if functions == "planted()"),
            "{nth}: {error}"
        );
        let reads = std::iter::repeat_with(|| broken.fake.statements.try_recv())
            .take_while(Result::is_ok)
            .flatten()
            .filter(|statement| statement.contains(FUNCTIONS_MARKER))
            .count();
        assert_eq!(reads, nth);
    }
    Ok(())
}


#[test]
fn the_clock_before_the_epoch_or_past_the_range_is_refused() -> TestResult {
    assert_eq!(micros_of(UNIX_EPOCH + Duration::from_secs(1))?, MICROS_PER_SECOND);
    let before = micros_of(UNIX_EPOCH - Duration::from_secs(1)).err().ok_or("accepted")?;
    assert!(matches!(before, SyncError::Clock(_)), "{before}");
    let beyond = micros_of(UNIX_EPOCH + Duration::from_secs(HUGE_SECONDS)).err().ok_or("accepted")?;
    assert!(matches!(beyond, SyncError::ClockRange(_)), "{beyond}");
    Ok(())
}


#[test]
fn an_unwritable_error_report_still_fails() -> TestResult {
    init_logging()?;
    assert!(same_exit(
        exit_of(Err(SyncError::Usage), &mut FailOn { marker: "usage" }),
        ExitCode::FAILURE
    ));
    Ok(())
}


#[test]
fn the_shipped_binary_fails_without_arguments_and_names_its_usage() -> TestResult {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_ostyr-netdev-sync")).output()?;
    assert!(!output.status.success());
    assert!(text_of(output.stderr)?.contains("usage: ostyr-netdev-sync"));
    assert!(output.stdout.is_empty());
    Ok(())
}


fn seed_asset(fake: &Fake, tenant: &str, name_key: &str, sources: &[&str]) {
    let mut tenants = lock(&fake.tenants);
    let entry = tenants.entry(tenant.to_owned()).or_default();
    let id = format!("name:{name_key}");
    entry.assets.insert(id.clone(), ("network_device".to_owned(), 1));
    entry.keys.insert(("name".to_owned(), name_key.to_owned()), id.clone());
    for (index, source) in sources.iter().enumerate() {
        entry
            .attributes
            .insert((id.clone(), format!("seeded{index}")), ("v".to_owned(), (*source).to_owned()));
    }
}


fn tenant_device(tenant: &str, name: &str, host: u8) -> Device {
    Device {
        tenant: tenant.to_owned(),
        addresses: vec![IpAddr::V4(Ipv4Addr::new(DOCUMENTATION_FIRST, 0, DOCUMENTATION_THIRD, host))],
        ..plain_device(name.to_owned())
    }
}


async fn printed_by_sync(exec: cmdb::types::Executor<'_, '_>, devices: &[Device]) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    sync_report(exec, devices, NOW, &mut out).await?;
    Ok(text_of(out)?)
}


#[tokio::test]
async fn a_device_taken_out_of_the_files_is_named_and_stays_in_the_store() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    let statements = std::sync::Mutex::new(Vec::new());
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        lock(&statements).push(sql);
        Box::pin(ready(Ok(handle(&fake, &scope, sql, &params))))
    };
    let both = [tenant_device("acme", "kept", 1), tenant_device("acme", "gone", SECOND_HOST)];
    let first = printed_by_sync(&exec, &both).await?;
    assert!(!first.contains("no longer in the files"), "{first}");
    let second = printed_by_sync(&exec, &both[..1]).await?;
    assert!(
        second.contains("tenant acme: 1 device(s) known and no longer in the files:\n  gone\n"),
        "{second}"
    );
    assert!(!second.contains("  kept"), "{second}");
    assert!(!lock(&statements).iter().any(|statement| statement.contains("DELETE")));
    assert_eq!(lock(&fake.tenants).get("acme").map(|tenant| tenant.assets.len()), Some(BOTH_ASSETS));
    Ok(())
}


#[tokio::test]
async fn only_assets_of_the_declared_network_source_are_listed() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_asset(&fake, "acme", "netdev:imported", &["discovery"]);
    seed_asset(&fake, "acme", "netdev:merged", &["discovery", SOURCE_DECLARED]);
    seed_asset(&fake, "acme", "laptop", &[SOURCE_DECLARED]);
    let exec = executor(&fake);
    let printed = printed_by_sync(&exec, &[tenant_device("acme", "kept", 1)]).await?;
    assert!(
        printed.contains("tenant acme: 1 device(s) known and no longer in the files:\n  merged\n"),
        "{printed}"
    );
    assert!(!printed.contains("imported") && !printed.contains("laptop"), "{printed}");
    Ok(())
}


#[tokio::test]
async fn a_missing_device_is_listed_under_its_own_tenant_only() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_asset(&fake, "acme", "netdev:gone", &[SOURCE_DECLARED]);
    let exec = executor(&fake);
    let devices = [tenant_device("acme", "kept", 1), tenant_device("globex", "gone", SECOND_HOST)];
    let printed = printed_by_sync(&exec, &devices).await?;
    assert!(
        printed.contains("tenant acme: 1 device(s) known and no longer in the files:\n  gone\n"),
        "{printed}"
    );
    assert!(!printed.contains("tenant globex: 1 device(s)"), "{printed}");
    Ok(())
}


#[tokio::test]
async fn a_hundred_names_are_printed_and_the_others_counted() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    for index in 0..OVER_LIST_CAP {
        seed_asset(&fake, "acme", &format!("netdev:old{index:03}"), &[SOURCE_DECLARED]);
    }
    let exec = executor(&fake);
    let printed = printed_by_sync(&exec, &[tenant_device("acme", "kept", 1)]).await?;
    assert!(printed.contains("tenant acme: 101 device(s) known"), "{printed}");
    assert_eq!(printed.lines().filter(|line| line.starts_with("  old")).count(), LIST_CAP);
    assert!(printed.contains("  old099\n  and 1 more\n"), "{printed}");
    assert!(!printed.contains("old100"), "{printed}");
    Ok(())
}


#[tokio::test]
async fn a_stored_name_that_is_no_device_name_is_counted_and_not_printed() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_asset(&fake, "acme", "netdev:\u{1b}[31mred", &[SOURCE_DECLARED]);
    seed_asset(&fake, "acme", "netdev:plain", &[SOURCE_DECLARED]);
    let exec = executor(&fake);
    let printed = printed_by_sync(&exec, &[tenant_device("acme", "kept", 1)]).await?;
    assert!(
        printed.contains("tenant acme: 2 device(s) known and no longer in the files:\n  plain\n  1 name(s) not printable\n"),
        "{printed}"
    );
    assert!(!printed.contains('\u{1b}') && !printed.contains("red"), "{printed:?}");
    Ok(())
}


#[tokio::test]
async fn a_failed_tenant_prints_no_list() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    seed_asset(&fake, "acme", "netdev:gone", &[SOURCE_DECLARED]);
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        let rows = if sql == APPLY_SQL {
            Err(PgError::NotRegular { file: "x".to_owned() })
        } else {
            Ok(handle(&fake, &scope, sql, &params))
        };
        Box::pin(ready(rows))
    };
    let printed = printed_by_sync(&exec, &[tenant_device("acme", "kept", 1)]).await?;
    assert!(printed.contains("failed database"), "{printed}");
    assert!(!printed.contains("no longer in the files"), "{printed}");
    Ok(())
}


#[tokio::test]
async fn a_list_line_failing_to_write_is_an_output_error() -> TestResult {
    init_logging()?;
    let fake = Fake::default();
    for index in 0..OVER_LIST_CAP {
        seed_asset(&fake, "acme", &format!("netdev:old{index:03}"), &[SOURCE_DECLARED]);
    }
    seed_asset(&fake, "acme", "netdev:bad name", &[SOURCE_DECLARED]);
    let exec = executor(&fake);
    let devices = [tenant_device("acme", "kept", 1)];
    for marker in ["no longer in the files", "old000", " more", "not printable"] {
        let error = sync_report(&exec, &devices, NOW, &mut FailOn { marker }).await.err().ok_or("accepted")?;
        assert!(matches!(error, SyncError::Output(_)), "{marker}: {error}");
    }
    Ok(())
}


#[tokio::test]
async fn a_directory_with_no_device_is_named_and_fails_before_any_connection() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("site.yml.bak"), "devices: []\n")?;
    let path = dir.path().display().to_string();
    for text in [None, Some("devices: []\n")] {
        if let Some(content) = text {
            std::fs::write(dir.path().join("site.yaml"), content)?;
        }
        let mut out = Vec::new();
        let code = sync_command(&arguments(&path, "m.yaml"), &mut out, never_opens).await?;
        assert!(same_exit(code, ExitCode::FAILURE));
        assert_eq!(text_of(out)?, format!("no device in {path}: nothing written\n"));
    }
    let error = sync_command(&arguments(&path, "m.yaml"), &mut FailOn { marker: "no device" }, never_opens)
        .await
        .err()
        .ok_or("accepted")?;
    assert!(matches!(error, SyncError::Output(_)), "{error}");
    Ok(())
}
