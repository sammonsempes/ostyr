use crate::engine::{audit, context, policy_text, replace_file};
use crate::runner::{failing_runner, succeeding_runner};
use crate::service::{drive_beating, settings_engine, write_files, Rig};
use crate::types::TestResult;
use core_audit::log::{append, genesis_log};
use core_audit::model::Outcome;
use core_config::heartbeat::HEARTBEAT_PERIOD_SECONDS;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_config::types::SharedAuditFn;
use dns_rpz::error::ServiceError;
use dns_rpz::heartbeat::{conclude_round, directory_of, health_of, prepare_heartbeat, touch, wait_beating};
use dns_rpz::model::{Heartbeat, LoopEnd, RoundOutcome, ServiceSettings};
use dns_rpz::service::open_settings_engine;
use dns_rpz::service::{changed_pinned, invalid_settings, read_service_settings};
use dns_rpz::types::RunnerFn;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use tempfile::tempdir;


const INTERVAL: u64 = 60;


const ODD_INTERVAL: u64 = 121;


const DAY: u64 = 86_400;


const PRIVATE: u32 = 0o600;


const TWO_ROUNDS: u64 = 2;


const READ_BUFFER: usize = 1024;


fn beating(path: &Path, healthy: bool) -> Heartbeat {
    Heartbeat {
        path: Some(path.to_path_buf()),
        healthy,
        ..Heartbeat::default()
    }
}


fn rig_with<'a>(
    dir: &'a Path,
    spec: &'a str,
    settings: &'a core_config::reload::ReloadEngine<ServiceSettings>,
    runner: &'a RunnerFn<'a>,
    sink: &'a core_config::types::SharedAuditFn,
) -> Rig<'a> {
    Rig {
        dir,
        spec,
        settings,
        runner,
        audit_sink: sink,
    }
}


fn one_round_with(dir: &Path, spec: &str, runner: &RunnerFn, heartbeat: &mut Heartbeat) -> TestResult {
    let settings = settings_engine(dir)?;
    let sink = audit();
    let rig = rig_with(dir, spec, &settings, runner, &*sink);
    let end = drive_beating(&rig, heartbeat, &|_interval: Duration| true, 1, &mut Vec::new())?;
    assert_eq!(end, LoopEnd::Stopped);
    Ok(())
}


fn file_spec(dir: &Path) -> String {
    dir.join("iocs.jsonl").display().to_string()
}


#[test]
fn a_published_round_touches_the_file() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    assert!(!beat.exists());
    let mut heartbeat = beating(&beat, false);
    one_round_with(dir.path(), &file_spec(dir.path()), &succeeding_runner, &mut heartbeat)?;
    assert!(beat.exists());
    assert!(heartbeat.healthy);
    assert!(!heartbeat.state.failing);
    Ok(())
}


#[test]
fn a_failed_reload_leaves_the_file_stale() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    let mut heartbeat = beating(&beat, true);
    one_round_with(dir.path(), &file_spec(dir.path()), &failing_runner, &mut heartbeat)?;
    assert!(!beat.exists());
    assert!(!heartbeat.healthy);
    Ok(())
}


#[test]
fn a_failed_generation_leaves_the_file_stale() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    fs::remove_file(dir.path().join("iocs.jsonl"))?;
    one_round_with(dir.path(), &file_spec(dir.path()), &succeeding_runner, &mut beating(&beat, false))?;
    assert!(!beat.exists());
    Ok(())
}


#[test]
fn a_skipped_zone_round_leaves_the_file_stale() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    replace_file(
        &dir.path().join("policy.yaml"),
        &policy_text("unbound:\n  zonefile: /var/lib/unbound/other.zone\n"),
    )?;
    one_round_with(dir.path(), &file_spec(dir.path()), &succeeding_runner, &mut beating(&beat, false))?;
    assert!(!beat.exists());
    Ok(())
}


#[test]
fn a_refused_clickhouse_source_leaves_the_file_stale() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    let password = dir.path().join("password");
    fs::write(&password, "secret\n")?;
    fs::set_permissions(&password, fs::Permissions::from_mode(PRIVATE))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let feeds = dir.path().join("feeds.yaml");
    fs::write(
        &feeds,
        format!(
            "feeds: []\nclickhouse:\n  url: http://127.0.0.1:{}\n  user: ostyr\n  password_file: {}\n  database: ostyr\n  table: iocs\n  dictionary: ioc_trie\n  tenant: tenant-a\n",
            listener.local_addr()?.port(),
            password.display()
        ),
    )?;
    let server = thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _peer) = listener.accept()?;
        let mut buffer = vec![0; READ_BUFFER];
        let received = stream.read(&mut buffer)?;
        tracing::debug!(received, "request read");
        stream.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        Ok(())
    });
    let spec = format!("clickhouse:{}", feeds.display());
    let mut heartbeat = beating(&beat, true);
    one_round_with(dir.path(), &spec, &succeeding_runner, &mut heartbeat)?;
    assert!(server.join().is_ok());
    assert!(!beat.exists());
    assert!(!heartbeat.healthy);
    Ok(())
}


#[test]
fn a_failed_touch_never_stops_the_service() -> TestResult {
    let dir = tempdir()?;
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    let missing = dir.path().join("missing-directory").join("heartbeat");
    let mut heartbeat = beating(&missing, false);
    one_round_with(dir.path(), &file_spec(dir.path()), &succeeding_runner, &mut heartbeat)?;
    assert!(heartbeat.state.failing);
    assert_eq!(heartbeat.state.failures, 1);
    Ok(())
}


#[test]
fn no_path_touches_nothing_and_the_verdict_is_exact() -> TestResult {
    let mut heartbeat = Heartbeat::default();
    conclude_round(&mut heartbeat, RoundOutcome::Published);
    assert!(heartbeat.healthy);
    assert_eq!(heartbeat.state.failures, 0);
    conclude_round(&mut heartbeat, RoundOutcome::ReloadFailed);
    assert!(!heartbeat.healthy);
    conclude_round(&mut heartbeat, RoundOutcome::ZoneFileMismatch);
    assert!(!heartbeat.healthy);
    assert!(health_of(RoundOutcome::Published));
    for outcome in [RoundOutcome::GenerationFailed, RoundOutcome::ZoneFileMismatch, RoundOutcome::ReloadFailed] {
        assert!(!health_of(outcome));
    }
    Ok(())
}


#[test]
fn the_wait_is_cut_into_heartbeat_periods() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("heartbeat");
    for (seconds, expected) in [(INTERVAL, vec![INTERVAL]), (ODD_INTERVAL, vec![INTERVAL, INTERVAL, 1]), (0, Vec::new())] {
        let seen = Mutex::new(Vec::new());
        let stopped = wait_beating(
            &|step: Duration| {
                if let Ok(mut list) = seen.lock() {
                    list.push(step.as_secs());
                }
                false
            },
            &mut beating(&beat, false),
            seconds,
        );
        assert!(!stopped);
        assert_eq!(*seen.lock().map_err(|_| ServiceError::Changed)?, expected);
    }
    let total = Mutex::new((0, true));
    wait_beating(
        &|step: Duration| {
            if let Ok(mut sums) = total.lock() {
                sums.0 += step.as_secs();
                sums.1 = sums.1 && step.as_secs() > 0 && step.as_secs() <= HEARTBEAT_PERIOD_SECONDS;
            }
            false
        },
        &mut beating(&beat, false),
        DAY,
    );
    assert_eq!(*total.lock().map_err(|_| ServiceError::Changed)?, (DAY, true));
    Ok(())
}


#[test]
fn the_tick_touches_only_while_healthy_and_a_stop_ends_the_wait() -> TestResult {
    let dir = tempdir()?;
    let beat = dir.path().join("heartbeat");
    let seen_at_second_step = AtomicBool::new(false);
    let calls = AtomicU64::new(0);
    let healthy_wait = |_step: Duration| {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            seen_at_second_step.store(beat.exists(), Ordering::SeqCst);
        }
        false
    };
    wait_beating(&healthy_wait, &mut beating(&beat, true), ODD_INTERVAL);
    assert!(seen_at_second_step.load(Ordering::SeqCst));
    assert!(beat.exists());
    fs::remove_file(&beat)?;
    wait_beating(&|_step: Duration| false, &mut beating(&beat, false), ODD_INTERVAL);
    assert!(!beat.exists());
    let stops = AtomicU64::new(0);
    let stopped = wait_beating(
        &|_step: Duration| stops.fetch_add(1, Ordering::SeqCst) == 0,
        &mut beating(&beat, true),
        DAY,
    );
    assert!(stopped);
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    assert!(!beat.exists());
    touch(&mut beating(&beat, true));
    assert!(beat.exists());
    Ok(())
}


#[test]
fn a_round_after_an_outage_does_not_touch_and_the_tick_stays_quiet() -> TestResult {
    let dir = tempdir()?;
    let beat_dir = tempdir()?;
    let beat = beat_dir.path().join("heartbeat");
    write_files(dir.path(), "first.example.com", INTERVAL)?;
    let broken = AtomicBool::new(false);
    let runner = |program: &str, arguments: &[String], deadline: Duration| {
        if broken.load(Ordering::SeqCst) {
            failing_runner(program, arguments, deadline)
        } else {
            succeeding_runner(program, arguments, deadline)
        }
    };
    let settings = settings_engine(dir.path())?;
    let sink = audit();
    let spec = file_spec(dir.path());
    let rig = rig_with(dir.path(), &spec, &settings, &runner, &*sink);
    let calls = AtomicU64::new(0);
    let existed_before_second = AtomicBool::new(true);
    let wait = |_step: Duration| match calls.fetch_add(1, Ordering::SeqCst) {
        0 => {
            existed_before_second.store(beat.exists(), Ordering::SeqCst);
            broken.store(true, Ordering::SeqCst);
            false
        }
        1 => fs::remove_file(&beat).is_err(),
        _ => true,
    };
    let mut heartbeat = beating(&beat, false);
    let end = drive_beating(&rig, &mut heartbeat, &wait, TWO_ROUNDS + 1, &mut Vec::new())?;
    assert_eq!(end, LoopEnd::Stopped);
    assert!(existed_before_second.load(Ordering::SeqCst));
    assert!(!beat.exists());
    assert!(!heartbeat.healthy);
    Ok(())
}


struct Layout {
    dir: PathBuf,
    settings_file: PathBuf,
    secrets: PathBuf,
    beat_dir: PathBuf,
}


fn layout(root: &Path, heartbeat: Option<&Path>, spec: Option<&str>) -> Result<(Layout, ServiceSettings), Box<dyn std::error::Error>> {
    let dir = root.join("state");
    let secrets = root.join("secrets");
    let beat_dir = root.join("run");
    for made in [&dir, &secrets, &beat_dir] {
        fs::create_dir_all(made)?;
    }
    let base = dir.display();
    let source = spec.map_or_else(|| format!("{base}/iocs.jsonl"), str::to_owned);
    let beat = heartbeat.map_or_else(String::new, |path| format!("heartbeat_file: {}\n", path.display()));
    let settings_file = dir.join("service.yaml");
    fs::write(
        &settings_file,
        format!(
            "policy_file: {base}/policy.yaml\naudit_file: {base}/audit.log\nioc_source: {source}\ncounter_file: {base}/counter\nzone_file: {base}/zone.db\n\
interval_seconds: 60\n{beat}"
        ),
    )?;
    let settings = read_service_settings(&settings_file)?;
    Ok((
        Layout {
            dir,
            settings_file,
            secrets,
            beat_dir,
        },
        settings,
    ))
}


fn settings_for(root: &Path, heartbeat: Option<&Path>, spec: Option<&str>) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    layout(root, heartbeat, spec).map(|(_place, settings)| settings)
}


fn refused_text(result: Result<Heartbeat, ServiceError>) -> String {
    match result {
        Err(ServiceError::Invalid(text)) => text,
        Err(other) => format!("other error: {other}"),
        Ok(_) => "accepted".to_owned(),
    }
}


#[test]
fn a_start_without_a_path_has_no_heartbeat() -> TestResult {
    let root = tempdir()?;
    let (place, settings) = layout(root.path(), None, None)?;
    assert_eq!(prepare_heartbeat(&settings, &place.settings_file)?, Heartbeat::default());
    Ok(())
}


#[test]
fn a_path_equal_to_a_file_of_the_service_is_refused() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    for name in ["policy.yaml", "audit.log", "counter", "zone.db", "iocs.jsonl", "service.yaml"] {
        let target = place.dir.join(name);
        let settings = settings_for(root.path(), Some(&target), None)?;
        let text = refused_text(prepare_heartbeat(&settings, &place.settings_file));
        assert!(text.starts_with("heartbeat_file "), "{name}: {text}");
    }
    Ok(())
}


#[test]
fn a_path_in_the_audit_directory_or_with_a_dotdot_is_refused() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let inside = place.dir.join("heartbeat");
    let settings = settings_for(root.path(), Some(&inside), None)?;
    assert!(refused_text(prepare_heartbeat(&settings, &place.settings_file)).contains("audit log"));
    let dotted = place.beat_dir.join("..").join("run").join("heartbeat");
    let dotted_settings = settings_for(root.path(), Some(&dotted), None)?;
    assert!(refused_text(prepare_heartbeat(&dotted_settings, &place.settings_file)).contains(".."));
    Ok(())
}


#[test]
fn a_symlinked_directory_into_the_audit_directory_or_onto_a_file_is_refused() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let link = place.beat_dir.join("link");
    symlink(&place.dir, &link)?;
    let settings = settings_for(root.path(), Some(&link.join("heartbeat")), None)?;
    assert!(refused_text(prepare_heartbeat(&settings, &place.settings_file)).contains("resolve inside"));
    let elsewhere = root.path().join("elsewhere");
    fs::create_dir_all(&elsewhere)?;
    let named = place.dir.join("zone.db");
    fs::write(&named, "zone")?;
    let plain = settings_for(root.path(), Some(&place.beat_dir.join("plain")), None)?;
    assert!(prepare_heartbeat(&plain, &place.settings_file).is_ok());
    let other_link = place.beat_dir.join("zones");
    let zone_dir = root.path().join("zones-real");
    fs::create_dir_all(&zone_dir)?;
    symlink(&zone_dir, &other_link)?;
    fs::write(zone_dir.join("zone.db"), "zone")?;
    let base = place.dir.display();
    fs::write(
        &place.settings_file,
        format!(
            "policy_file: {base}/policy.yaml\naudit_file: {base}/audit.log\nioc_source: {base}/iocs.jsonl\ncounter_file: {base}/counter\n\
zone_file: {}/zone.db\ninterval_seconds: 60\nheartbeat_file: {}/zone.db\n",
            zone_dir.display(),
            other_link.display()
        ),
    )?;
    let equal = read_service_settings(&place.settings_file)?;
    assert!(refused_text(prepare_heartbeat(&equal, &place.settings_file)).contains("resolve to a file"));
    Ok(())
}


#[test]
fn the_secrets_of_the_feeds_file_and_their_directory_are_protected() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let feeds = place.secrets.join("feeds.yaml");
    let password = place.secrets.join("password");
    let ca = place.secrets.join("ca.pem");
    fs::write(
        &feeds,
        format!(
            "feeds: []\nclickhouse:\n  url: https://127.0.0.1:1\n  user: ostyr\n  password_file: {}\n  ca_file: {}\n  database: ostyr\n  table: iocs\n  dictionary: ioc_trie\n  tenant: tenant-a\n",
            password.display(),
            ca.display()
        ),
    )?;
    let spec = format!("clickhouse:{}", feeds.display());
    for target in [&feeds, &password, &ca, &place.secrets.join("heartbeat")] {
        let settings = settings_for(root.path(), Some(target), Some(&spec))?;
        assert!(
            refused_text(prepare_heartbeat(&settings, &place.settings_file)).starts_with("heartbeat_file "),
            "{}",
            target.display()
        );
    }
    let fine = settings_for(root.path(), Some(&place.beat_dir.join("heartbeat")), Some(&spec))?;
    assert!(prepare_heartbeat(&fine, &place.settings_file).is_ok());
    fs::write(&feeds, "not: [valid\n")?;
    assert!(refused_text(prepare_heartbeat(&fine, &place.settings_file)).contains("feeds file is unusable"));
    fs::write(
        &feeds,
        "feeds: []\nclickhouse:\n  url: https://127.0.0.1:1\n  user: ostyr\n  password_file: relative-password\n  database: ostyr\n  table: iocs\n  dictionary: ioc_trie\n  tenant: tenant-a\n",
    )?;
    assert!(refused_text(prepare_heartbeat(&fine, &place.settings_file)).contains("absolute"));
    assert!(directory_of(Path::new("/")).is_err());
    Ok(())
}


#[test]
fn a_stale_file_is_removed_at_start_and_a_foreign_one_is_kept() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let beat = place.beat_dir.join("heartbeat");
    fs::write(&beat, "")?;
    fs::set_permissions(&beat, fs::Permissions::from_mode(PRIVATE))?;
    let settings = settings_for(root.path(), Some(&beat), None)?;
    let prepared = prepare_heartbeat(&settings, &place.settings_file)?;
    assert_eq!(prepared.path.as_deref(), Some(beat.as_path()));
    assert!(!prepared.healthy);
    assert!(!beat.exists());
    fs::write(&beat, "not empty")?;
    fs::set_permissions(&beat, fs::Permissions::from_mode(PRIVATE))?;
    assert!(matches!(
        prepare_heartbeat(&settings, &place.settings_file),
        Err(ServiceError::Heartbeat(_))
    ));
    assert!(beat.exists());
    Ok(())
}


#[test]
fn the_heartbeat_file_is_start_only_and_must_be_absolute() -> TestResult {
    let root = tempdir()?;
    let (_place, settings) = layout(root.path(), None, None)?;
    let with = ServiceSettings {
        heartbeat_file: Some("/run/ostyr/heartbeat".to_owned()),
        ..settings.clone()
    };
    assert_eq!(changed_pinned(&settings, &with), Some("heartbeat_file"));
    assert_eq!(changed_pinned(&with, &with), None);
    let relative = ServiceSettings {
        heartbeat_file: Some("heartbeat".to_owned()),
        ..settings.clone()
    };
    assert_eq!(invalid_settings(&relative), vec!["heartbeat_file"]);
    assert!(invalid_settings(&with).is_empty());
    Ok(())
}


#[test]
fn a_reload_that_changes_the_path_is_refused_and_audited() -> TestResult {
    let root = tempdir()?;
    let (place, first) = layout(root.path(), None, None)?;
    let denied = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&denied);
    let log = genesis_log(std::io::sink());
    let sink: Box<SharedAuditFn> = Box::new(move |entry| {
        counter.fetch_add(u64::from(entry.outcome == Outcome::Denied), Ordering::SeqCst);
        append(&log, entry)
    });
    let engine = open_settings_engine(place.settings_file.clone(), &first, sink, context())?;
    let text = fs::read_to_string(&place.settings_file)?;
    replace_file(
        &place.settings_file,
        &format!("{text}heartbeat_file: {}/other\n", place.beat_dir.display()),
    )?;
    let outcome = reload(&engine);
    assert!(matches!(outcome, ReloadOutcome::Refused { .. }), "{outcome:?}");
    assert_eq!(denied.load(Ordering::SeqCst), 1);
    assert_eq!(current_config(&engine).heartbeat_file, None);
    Ok(())
}


fn feeds_text(password: &Path, ca: &Path) -> String {
    format!(
        "feeds: []\nclickhouse:\n  url: https://127.0.0.1:1\n  user: ostyr\n  password_file: {}\n  ca_file: {}\n  database: ostyr\n  table: iocs\n  dictionary: ioc_trie\n  tenant: tenant-a\n",
        password.display(),
        ca.display()
    )
}


fn private_empty(path: &Path) -> TestResult {
    fs::write(path, "")?;
    fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE))?;
    Ok(())
}


#[test]
fn a_symlinked_secret_is_protected_at_its_real_path_and_kept() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let real_dir = root.path().join("real");
    fs::create_dir_all(&real_dir)?;
    let other_dir = root.path().join("elsewhere");
    fs::create_dir_all(&other_dir)?;
    let other = other_dir.join("other");
    private_empty(&other)?;
    for secret in ["pw", "ca"] {
        let real = real_dir.join(secret);
        private_empty(&real)?;
        let link = place.secrets.join(secret);
        symlink(&real, &link)?;
        let (password, ca) = if secret == "pw" { (&link, &other) } else { (&other, &link) };
        let feeds = place.secrets.join("feeds.yaml");
        fs::write(&feeds, feeds_text(password, ca))?;
        let spec = format!("clickhouse:{}", feeds.display());
        let settings = settings_for(root.path(), Some(&real), Some(&spec))?;
        let text = refused_text(prepare_heartbeat(&settings, &place.settings_file));
        assert!(text.contains("resolve to a file"), "{secret}: {text}");
        assert!(real.exists(), "{secret}");
        fs::remove_file(&link)?;
    }
    Ok(())
}


#[test]
fn a_hard_link_of_a_protected_file_is_refused_as_shared_and_kept() -> TestResult {
    let root = tempdir()?;
    let (place, _unused) = layout(root.path(), None, None)?;
    let policy = place.dir.join("policy.yaml");
    private_empty(&policy)?;
    let alias = place.beat_dir.join("alias");
    fs::hard_link(&policy, &alias)?;
    let settings = settings_for(root.path(), Some(&alias), None)?;
    assert!(matches!(
        prepare_heartbeat(&settings, &place.settings_file),
        Err(ServiceError::Heartbeat(core_config::heartbeat::HeartbeatError::Shared))
    ));
    assert!(alias.exists());
    assert!(policy.exists());
    Ok(())
}
