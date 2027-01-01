#![cfg(target_os = "linux")]

use core_audit::tenant::AUDIT_TENANT;
use rustix::fs::{openat, Mode, OFlags, CWD};
use signal_hook::consts::{SIGHUP, SIGTERM};
use std::error::Error;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{scope, sleep};
use std::time::Duration;
use waf::apply::{
    check_settings, check_start_only, is_stage_name, open_apply_audited_guarded, remove_names, render_applied, stale_stage_names,
    stale_stage_names_capped,
};
use waf::error::ServeError;
use waf::model::{ApplySettings, CommandStatus, CrowdsecInstance, SignalFeed};
use waf::serve::{
    check_audit_directory, check_audit_distinct, check_audit_path, error_line, exit_code, forward, open_sink, parse_args, path_identity,
    reload_on_hangup, same_file, serve_with_program, serve_with_recheck, service_context, signal_batches,
};
use waf::types::RunnerFn;


const ONE_ROUTE: &str = "routes:\n  - hosts: [a.example.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const MARKER_ROUTE: &str = "routes:\n  - hosts: [marker-host.example.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const BAD_TLS_ROUTE: &str = "tls:\n  issuer: nothing\nroutes:\n  - hosts: [a.example.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const OPEN_DIRECTORY: u32 = 0o755;


const POLL_STEP: Duration = Duration::from_millis(10);


const POLL_ATTEMPTS: usize = 18_000;


const RELEASE_DELAY: Duration = Duration::from_millis(300);


const RETRY_POLLS: usize = 100;


const RETRY_ATTEMPTS: usize = 60;


const HANG_GUARD: Duration = Duration::from_secs(180);


const TWO_CALLS: usize = 2;


const FOUR_CALLS: usize = 4;


const THIRD_ROUTE: &str = "routes:\n  - hosts: [third-host.example.test]\n    backends: [\"127.0.0.1:9001\"]\n";


const DOT_ENTRIES: usize = 2;


const EIO: i32 = 5;


const OTHER_IDENTITY: (u64, u64) = (2, 2);


struct Fixture {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    program: PathBuf,
    routes: PathBuf,
}


fn settings_text(dir: &Path, audit: &str) -> String {
    format!(
        "routes_file: {0}/routes.yaml\nout_dir: {0}/out\nadmin_socket: {0}/admin/sock\naudit_file: {1}\n",
        dir.display(),
        audit
    )
}


fn fixture_with(settings_for: &dyn Fn(&Path) -> String) -> Result<Fixture, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let routes = dir.path().join("routes.yaml");
    fs::write(&routes, ONE_ROUTE)?;
    ["out", "admin", "audit"].iter().try_for_each(|name| -> io::Result<()> {
        fs::create_dir(dir.path().join(name))?;
        fs::set_permissions(dir.path().join(name), fs::Permissions::from_mode(OPEN_DIRECTORY))
    })?;
    let program = dir.path().join("fake");
    fs::write(&program, "")?;
    fs::set_permissions(&program, fs::Permissions::from_mode(OPEN_DIRECTORY))?;
    fs::write(dir.path().join("fake.mode"), "ok")?;
    let settings_file = dir.path().join("settings.yaml");
    fs::write(&settings_file, settings_for(dir.path()))?;
    Ok(Fixture {
        dir,
        settings_file,
        program,
        routes,
    })
}


fn fixture() -> Result<Fixture, Box<dyn Error>> {
    fixture_with(&|dir| settings_text(dir, &format!("{}/audit/audit.log", dir.display())))
}


fn fake(_handle: &OwnedFd, path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    let calls = format!("{}.calls", path.display());
    let before = fs::read_to_string(&calls).unwrap_or_else(|_| String::new());
    fs::write(&calls, format!("{before}{}\n", arguments.join(" ")))?;
    Ok(CommandStatus::Success)
}


fn replace(path: &Path, text: &str) -> io::Result<()> {
    let staging = path.with_extension("staging");
    fs::write(&staging, text)?;
    fs::rename(&staging, path)
}


fn polled(condition: &dyn Fn() -> bool) -> bool {
    (0..RETRY_POLLS).any(|_| {
        let done = condition();
        if !done {
            sleep(POLL_STEP);
        }
        done
    })
}


fn replace_until(path: &Path, text: &str, condition: &dyn Fn() -> bool) -> io::Result<()> {
    let rewritten = (0..RETRY_ATTEMPTS).find_map(|_| {
        let written = replace(path, text);
        let seen = written.is_ok() && polled(condition);
        (written.is_err() || seen).then_some(written)
    });
    rewritten.ok_or_else(|| io::Error::other("condition never held"))?
}


fn queue(events: &[c_int]) -> impl Fn() -> io::Result<SignalFeed> + '_ {
    move || {
        let (sender, receiver) = channel();
        events.iter().try_for_each(|event| sender.send(*event)).map_err(io::Error::other)?;
        let stopping = Arc::new(AtomicBool::new(events.iter().any(|event| *event != SIGHUP)));
        Ok(SignalFeed {
            events: receiver,
            stopping,
            on_stop: Arc::new(OnceLock::new()),
        })
    }
}


fn feed(receiver: Receiver<c_int>, registered: Option<String>) -> impl Fn() -> io::Result<SignalFeed> {
    let slot = Mutex::new(Some(receiver));
    move || {
        registered.iter().try_for_each(|marker| fs::write(marker, ""))?;
        slot.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(|events| SignalFeed {
                events,
                stopping: Arc::new(AtomicBool::new(false)),
                on_stop: Arc::new(OnceLock::new()),
            })
            .ok_or_else(|| io::Error::other("source used twice"))
    }
}


fn release_after_failure(program: &Path, body: &io::Result<()>) {
    let released = body.is_ok() || fs::write(format!("{}.release", program.display()), "").is_ok();
    tracing::debug!(released, "release for a runner held by a failed driver");
}


fn finish(sender: &Sender<c_int>, program: &Path, body: io::Result<()>) -> io::Result<()> {
    release_after_failure(program, &body);
    let delivered = sender.send(SIGTERM).is_ok();
    tracing::debug!(delivered, "extra stop for a service whose driver failed");
    body
}


fn check(condition: bool, name: &str) -> io::Result<()> {
    condition.then_some(()).ok_or_else(|| io::Error::other(format!("check failed: {name}")))
}


fn serve_driven(
    fixture: &Fixture,
    runner: RunnerFn,
    source: &dyn Fn() -> io::Result<SignalFeed>,
    sender: &Sender<c_int>,
    body: &(dyn Fn() -> io::Result<()> + Sync),
) -> Result<(), Box<dyn Error>> {
    let (done, finished) = channel::<()>();
    let (served, driven, expired) = scope(|scope| {
        let driver = scope.spawn(|| finish(sender, &fixture.program, body()));
        let stopper = sender;
        let watchdog = scope.spawn(move || {
            let expired = finished.recv_timeout(HANG_GUARD).is_err();
            let stopped = expired && stopper.send(SIGTERM).is_ok();
            tracing::debug!(stopped, "hang guard");
            expired
        });
        let served = serve_with_program(&fixture.settings_file, &fixture.program, runner, source);
        let notified = done.send(()).is_ok();
        tracing::debug!(notified, "serve returned");
        let driven = driver.join().map_err(|_| io::Error::other("driver panicked")).and_then(|result| result);
        let expired = watchdog.join().map_err(|_| io::Error::other("watchdog panicked"));
        (served, driven, expired)
    });
    check(!expired?, "the service outlived the hang guard")?;
    served?;
    Ok(driven?)
}


fn send(sender: &Sender<c_int>, event: c_int) -> io::Result<()> {
    sender.send(event).map_err(io::Error::other)
}


fn wait_until(what: &str, condition: &dyn Fn() -> bool) -> io::Result<()> {
    (0..POLL_ATTEMPTS)
        .find_map(|_| {
            let done = condition();
            if !done {
                sleep(POLL_STEP);
            }
            done.then_some(())
        })
        .ok_or_else(|| io::Error::other(format!("hang guard: never saw {what}")))
}


fn audit_lines(fixture: &Fixture) -> Vec<String> {
    fs::read_to_string(fixture.dir.path().join("audit").join("audit.log"))
        .map_or_else(|_| Vec::new(), |text| text.lines().map(str::to_owned).collect())
}


fn call_count(fixture: &Fixture) -> usize {
    fs::read_to_string(format!("{}.calls", fixture.program.display())).map_or(0, |text| text.lines().count())
}


#[test]
fn the_service_applies_follows_edits_refuses_a_bad_one_and_audits_under_all() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let before_edit = fixture.dir.path().join("out/caddy.json");
    let (sender, receiver) = channel();
    let source = feed(receiver, None);
    serve_driven(&fixture, fake, &source, &sender, &|| {
        wait_until("the first audit entry", &|| applied_count(&fixture) >= 1)?;
        wait_until("the first two runner calls", &|| call_count(&fixture) >= TWO_CALLS)?;
        replace_until(&fixture.routes, MARKER_ROUTE, &|| applied_count(&fixture) >= TWO_CALLS)?;
        let applied = fs::read_to_string(&before_edit)?;
        check(applied.contains("marker-host.example.test"), "the edited route is published")?;
        let refused_before = audit_lines(&fixture).iter().filter(|line| line.contains("refused")).count();
        replace(&fixture.routes, BAD_TLS_ROUTE)?;
        send(&sender, SIGHUP)?;
        wait_until("the refused audit entry", &|| {
            audit_lines(&fixture).iter().filter(|line| line.contains("refused")).count() > refused_before
        })?;
        check(fs::read_to_string(&before_edit)? == applied, "a refused edit keeps the old configuration")?;
        send(&sender, SIGTERM)
    })?;
    let lines = audit_lines(&fixture);
    assert!(lines.len() > TWO_CALLS);
    assert!(lines.iter().all(|line| line.contains(&format!("\"tenant\":\"{AUDIT_TENANT}\""))));
    Ok(())
}


const BACKEND_CA: &str = "tests/fixtures/ca.pem";


#[test]
fn a_change_to_a_file_beside_the_routes_file_reloads_without_a_signal() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let ca = fixture.dir.path().join("backend-ca.pem");
    let original = fs::read_to_string(BACKEND_CA)?;
    fs::write(&ca, &original)?;
    fs::write(
        &fixture.routes,
        format!(
            "routes:\n  - hosts: [a.example.test]\n    backends: [\"127.0.0.1:9001\"]\n    upstream_tls: {{ca_file: {}, server_name: backend.internal}}\n",
            ca.display()
        ),
    )?;
    let published = fixture.dir.path().join("out/caddy.json");
    let (sender, receiver) = channel();
    let source = feed(receiver, None);
    serve_driven(&fixture, fake, &source, &sender, &|| {
        wait_until("the first audit entry", &|| applied_count(&fixture) >= 1)?;
        let first = fs::read_to_string(&published)?;
        replace_until(&ca, &format!("{original}{original}"), &|| applied_count(&fixture) >= TWO_CALLS)?;
        check(fs::read_to_string(&published)? != first, "the rotated CA is published")?;
        send(&sender, SIGTERM)
    })
}


#[test]
fn a_settings_file_without_an_audit_path_is_refused_before_anything_runs() -> Result<(), Box<dyn Error>> {
    let fixture = fixture_with(&|dir| {
        format!(
            "routes_file: {0}/routes.yaml\nout_dir: {0}/out\nadmin_socket: {0}/admin/sock\n",
            dir.display()
        )
    })?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::NoAuditFile));
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


#[test]
fn an_unusable_audit_file_stops_the_start() -> Result<(), Box<dyn Error>> {
    let fixture = fixture_with(&|dir| settings_text(dir, &format!("{}/audit/missing/audit.log", dir.display())))?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::AuditDirectoryUnreadable(_)), "{failure:?}");
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


#[test]
fn an_unreadable_settings_file_is_a_settings_refusal() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let missing = fixture.dir.path().join("missing.yaml");
    let failure = serve_with_program(&missing, &fixture.program, fake, &queue(&[])).err().ok_or("started")?;
    assert!(matches!(failure, ServeError::Settings(_)));
    Ok(())
}


#[test]
fn a_failed_wait_is_reported() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &|| Err(io::Error::other("no signals")))
        .err()
        .ok_or("stopped cleanly")?;
    assert!(matches!(failure, ServeError::Signal(_)));
    Ok(())
}


#[test]
fn a_refused_first_configuration_is_audited_and_stops() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    fs::write(&fixture.routes, BAD_TLS_ROUTE)?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::Open(_)));
    assert!(audit_lines(&fixture).iter().any(|line| line.contains("denied")));
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


#[test]
fn the_audit_path_of_the_running_settings_must_be_the_opened_one() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let audit = format!("{}/audit/audit.log", fixture.dir.path().display());
    let settings = ApplySettings {
        routes_file: format!("{}/routes.yaml", fixture.dir.path().display()),
        out_dir: format!("{}/out", fixture.dir.path().display()),
        retired_caddy_program: false,
        admin_socket: format!("{}/admin/sock", fixture.dir.path().display()),
        deadline_seconds: 1,
        recheck_seconds: waf::limits::DEFAULT_RECHECK_SECONDS,
        audit_file: Some(audit.clone()),
        front_directory: None,
        refused_hosts: Vec::new(),
        open_hosts: None,
        crowdsec_instance: CrowdsecInstance::Platform,
    };
    let applied = render_applied(&settings, &fixture.program, 0)?;
    check_audit_path(&applied, &audit)?;
    assert!(matches!(check_audit_path(&applied, "/other.log"), Err(ServeError::AuditPathChanged)));
    let without = ApplySettings {
        audit_file: None,
        ..settings.clone()
    };
    assert!(matches!(
        check_audit_path(&render_applied(&without, &fixture.program, 0)?, &audit),
        Err(ServeError::AuditPathChanged)
    ));
    assert!(check_start_only(&settings, &settings).is_ok());
    let moved = ApplySettings {
        audit_file: Some("/other.log".to_owned()),
        ..settings.clone()
    };
    assert!(check_start_only(&settings, &moved).is_err());
    assert!(check_settings(moved).is_ok());
    let relative = ApplySettings {
        audit_file: Some("audit.log".to_owned()),
        ..settings
    };
    assert!(check_settings(relative).is_err());
    Ok(())
}


#[test]
fn arguments_context_sink_and_error_line() -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_args(&["s.yaml".to_owned()])?, PathBuf::from("s.yaml"));
    assert!(matches!(parse_args(&[]), Err(ServeError::Usage)));
    assert!(matches!(parse_args(&["a".to_owned(), "b".to_owned()]), Err(ServeError::Usage)));
    assert_eq!(service_context(Path::new("/s.yaml")).tenant, AUDIT_TENANT);
    assert!(open_sink("/nonexistent-directory/audit.log").is_err());
    let nested = ServeError::Signal(io::Error::other("inner cause"));
    assert_eq!(error_line(&nested), "cannot wait for signals: inner cause");
    Ok(())
}


struct BrokenPipe;


impl io::Write for BrokenPipe {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("closed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_exit_code_is_zero_after_a_stop_and_one_with_a_line_otherwise() -> Result<(), Box<dyn Error>> {
    let mut report = Vec::new();
    assert_eq!(exit_code(Ok(()), &mut report), ExitCode::SUCCESS);
    assert!(report.is_empty());
    assert_eq!(exit_code(Err(ServeError::Usage), &mut report), ExitCode::FAILURE);
    assert_eq!(String::from_utf8(report)?, "ostyr-waf: usage: ostyr-waf <settings.yaml>\n");
    assert_eq!(exit_code(Err(ServeError::NoAuditFile), &mut BrokenPipe), ExitCode::FAILURE);
    Ok(())
}


const SLEEPING: &str = ") S";


fn current_task() -> io::Result<String> {
    fs::read_link("/proc/thread-self")?
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or_else(|| io::Error::other("no thread id"))
}


fn is_sleeping(task: &str) -> bool {
    fs::read_to_string(format!("/proc/self/task/{task}/stat")).is_ok_and(|stat| stat.contains(SLEEPING))
}


fn slow_fake(handle: &OwnedFd, path: &Path, arguments: &[String], deadline: Duration) -> io::Result<CommandStatus> {
    let hold = format!("{}.hold", path.display());
    if fs::remove_file(&hold).is_ok() {
        let registered = Path::new(&format!("{}.registered", path.display())).exists();
        let staging = format!("{}.entered.tmp", path.display());
        fs::write(&staging, if registered { "registered" } else { "late" })?;
        fs::rename(&staging, format!("{}.entered", path.display()))?;
        wait_until("the release file", &|| Path::new(&format!("{}.release", path.display())).exists())?;
    }
    fake(handle, path, arguments, deadline)
}


fn applied_count(fixture: &Fixture) -> usize {
    audit_lines(fixture).iter().filter(|line| line.contains("applied")).count()
}


#[test]
fn a_reload_in_flight_when_the_wait_returns_is_audited_and_published_before_serve_returns() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let program = fixture.program.display().to_string();
    let (sender, receiver) = channel();
    let source = feed(receiver, Some(format!("{program}.registered")));
    serve_driven(&fixture, slow_fake, &source, &sender, &|| {
        wait_until("the first audit entry", &|| applied_count(&fixture) >= 1)?;
        fs::write(format!("{program}.hold"), "")?;
        replace_until(&fixture.routes, MARKER_ROUTE, &|| Path::new(&format!("{program}.entered")).exists())?;
        send(&sender, SIGTERM)?;
        sleep(RELEASE_DELAY);
        fs::write(format!("{program}.release"), "")
    })?;
    assert_eq!(applied_count(&fixture), TWO_CALLS);
    assert!(fs::read_to_string(fixture.dir.path().join("out/caddy.json"))?.contains("marker-host.example.test"));
    Ok(())
}


#[test]
fn a_stop_during_a_hangup_reload_lets_neither_the_waiting_hangup_nor_the_watcher_deliver_again() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let program = fixture.program.display().to_string();
    let (sender, receiver) = sync_channel(0);
    let (stopping, on_stop) = (Arc::new(AtomicBool::new(false)), Arc::new(OnceLock::new()));
    let slot = Mutex::new(Some(receiver));
    let service_task = OnceLock::new();
    let source = || {
        service_task.set(current_task()?).map_err(|_| io::Error::other("source used twice"))?;
        let events = slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::other("source used twice"))?;
        Ok(SignalFeed {
            events,
            stopping: Arc::clone(&stopping),
            on_stop: Arc::clone(&on_stop),
        })
    };
    let (done, finished) = channel::<()>();
    let (served, driven, expired) = scope(|scope| {
        let driver = scope.spawn(|| -> io::Result<()> {
            let body = (|| -> io::Result<()> {
                wait_until("the first audit entry", &|| applied_count(&fixture) >= 1)?;
                fs::write(format!("{program}.hold"), "")?;
                replace_until(&fixture.routes, MARKER_ROUTE, &|| Path::new(&format!("{program}.entered")).exists())?;
                sender.send(SIGHUP).map_err(io::Error::other)?;
                let task = service_task.get().ok_or_else(|| io::Error::other("service task unknown"))?;
                wait_until("the service thread to block on the gate", &|| is_sleeping(task))?;
                replace(&fixture.routes, THIRD_ROUTE)?;
                scope.spawn(|| forward(&sender, (&stopping, &on_stop), SIGTERM));
                wait_until("the stop flag", &|| stopping.load(Ordering::SeqCst))?;
                fs::write(format!("{program}.release"), "")
            })();
            release_after_failure(&fixture.program, &body);
            let stopped = forward(&sender, (&stopping, &on_stop), SIGTERM);
            tracing::debug!(stopped, "extra stop for a service whose driver failed");
            body
        });
        let (guard_sender, guard_flag, guard_action) = (&sender, &stopping, &on_stop);
        let watchdog = scope.spawn(move || {
            let expired = finished.recv_timeout(HANG_GUARD).is_err();
            let stopped = expired && forward(guard_sender, (guard_flag, guard_action), SIGTERM);
            tracing::debug!(stopped, "hang guard");
            expired
        });
        let served = serve_with_program(&fixture.settings_file, &fixture.program, slow_fake, &source);
        let notified = done.send(()).is_ok();
        tracing::debug!(notified, "serve returned");
        let driven = driver.join().map_err(|_| io::Error::other("driver panicked")).and_then(|result| result);
        let expired = watchdog.join().map_err(|_| io::Error::other("watchdog panicked"));
        (served, driven, expired)
    });
    check(!expired?, "the service outlived the hang guard")?;
    served?;
    driven?;
    assert_eq!(call_count(&fixture), FOUR_CALLS);
    assert_eq!(applied_count(&fixture), TWO_CALLS);
    let published = fs::read_to_string(fixture.dir.path().join("out/caddy.json"))?;
    assert!(published.contains("marker-host.example.test") && !published.contains("third-host.example.test"));
    Ok(())
}


#[test]
fn the_audit_file_is_never_the_settings_routes_or_published_file() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let dir = fixture.dir.path().display().to_string();
    let settings = ApplySettings {
        routes_file: format!("{dir}/routes.yaml"),
        out_dir: format!("{dir}/out"),
        retired_caddy_program: false,
        admin_socket: format!("{dir}/admin/sock"),
        deadline_seconds: 1,
        recheck_seconds: waf::limits::DEFAULT_RECHECK_SECONDS,
        audit_file: None,
        front_directory: None,
        refused_hosts: Vec::new(),
        open_hosts: None,
        crowdsec_instance: CrowdsecInstance::Platform,
    };
    fs::write(format!("{dir}/out/caddy.json"), "{}")?;
    fs::hard_link(&fixture.routes, format!("{dir}/linked.log"))?;
    [
        fixture.settings_file.display().to_string(),
        format!("{dir}/routes.yaml"),
        format!("{dir}/out/caddy.json"),
        format!("{dir}/linked.log"),
    ]
    .iter()
    .try_for_each(|audit| -> Result<(), Box<dyn Error>> {
        assert!(matches!(
            check_audit_distinct(&fixture.settings_file, &settings, audit),
            Err(ServeError::AuditPathClash)
        ));
        Ok(())
    })?;
    check_audit_distinct(&fixture.settings_file, &settings, &format!("{dir}/audit/audit.log"))?;
    assert!(matches!(
        check_audit_distinct(&fixture.settings_file, &settings, &format!("{dir}/audit.log")),
        Err(ServeError::AuditInRoutesDirectory)
    ));
    assert!(!same_file("/nonexistent-a", "/nonexistent-b"));
    Ok(())
}


#[test]
fn a_service_whose_audit_file_is_the_published_file_is_refused_before_anything_runs() -> Result<(), Box<dyn Error>> {
    let fixture = fixture_with(&|dir| settings_text(dir, &format!("{}/out/caddy.json", dir.display())))?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::AuditPathClash));
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


fn failing_reload(_handle: &OwnedFd, _path: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    Ok(if arguments.first().is_some_and(|step| step == "reload") {
        CommandStatus::Failed(Some(1))
    } else {
        CommandStatus::Success
    })
}


fn leftover_stages(fixture: &Fixture) -> io::Result<usize> {
    Ok(fixture
        .dir
        .path()
        .join("out")
        .read_dir()?
        .filter(|entry| {
            entry
                .as_ref()
                .is_ok_and(|found| found.file_name().to_string_lossy().starts_with(".apply-"))
        })
        .count())
}


#[test]
fn a_stop_and_a_hangup_during_the_first_delivery_wait_for_its_audit_and_publish() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let program = fixture.program.display().to_string();
    fs::write(format!("{program}.hold"), "")?;
    let (sender, receiver) = channel();
    let source = feed(receiver, Some(format!("{program}.registered")));
    serve_driven(&fixture, slow_fake, &source, &sender, &|| {
        wait_until("the entered file", &|| Path::new(&format!("{program}.entered")).exists())?;
        check(
            fs::read_to_string(format!("{program}.entered"))? == "registered",
            "the signal source is registered before the first delivery",
        )?;
        send(&sender, SIGHUP)?;
        send(&sender, SIGTERM)?;
        fs::write(format!("{program}.release"), "")
    })?;
    assert_eq!(applied_count(&fixture), 1);
    assert!(fs::read_to_string(fixture.dir.path().join("out/caddy.json"))?.contains("a.example.test"));
    assert_eq!(leftover_stages(&fixture)?, 0);
    Ok(())
}


#[test]
fn an_unknown_first_outcome_is_audited_before_the_start_stops() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, failing_reload, &queue(&[SIGTERM]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::Open(_)));
    let lines = audit_lines(&fixture);
    assert!(lines.iter().any(|line| line.contains("denied") && line.contains("unknown")));
    assert!(lines.iter().all(|line| line.contains(&format!("\"tenant\":\"{AUDIT_TENANT}\""))));
    Ok(())
}


#[test]
fn an_audit_file_reached_through_a_symlinked_directory_of_out_dir_is_refused() -> Result<(), Box<dyn Error>> {
    let fixture = fixture_with(&|dir| settings_text(dir, &format!("{}/alias/caddy.json", dir.display())))?;
    std::os::unix::fs::symlink(fixture.dir.path().join("out"), fixture.dir.path().join("alias"))?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[SIGTERM]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::AuditDirectoryUnreadable(_)), "{failure:?}");
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


fn refused_after_start(fixture: &Fixture, damage: &(dyn Fn(&Path) -> io::Result<()> + Sync)) -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = channel();
    let source = feed(receiver, None);
    serve_driven(fixture, fake, &source, &sender, &|| {
        wait_until("the first audit entry", &|| applied_count(fixture) >= 1)?;
        replace_until(&fixture.routes, MARKER_ROUTE, &|| applied_count(fixture) >= TWO_CALLS)?;
        let calls_before = call_count(fixture);
        damage(fixture.dir.path())?;
        replace(&fixture.routes, ONE_ROUTE)?;
        send(&sender, SIGHUP)?;
        wait_until("the denied audit entry", &|| {
            audit_lines(fixture).iter().any(|line| line.contains("denied"))
        })?;
        check(call_count(fixture) == calls_before, "a refused delivery runs nothing")?;
        check(leftover_stages(fixture)? == 0, "a refused delivery leaves no stage file")?;
        send(&sender, SIGTERM)
    })
}


#[test]
fn a_hard_link_made_after_the_start_refuses_the_next_delivery_and_keeps_the_old_configuration() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    refused_after_start(&fixture, &|dir| {
        fs::hard_link(dir.join("audit").join("audit.log"), dir.join("out/second-name"))
    })
}


#[test]
fn an_audit_file_made_the_published_file_after_the_start_refuses_the_next_delivery() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    refused_after_start(&fixture, &|dir| {
        fs::remove_file(dir.join("out/caddy.json"))?;
        fs::hard_link(dir.join("audit").join("audit.log"), dir.join("out/caddy.json"))
    })
}


#[test]
fn queued_hangups_behind_a_stop_arrive_in_one_batch_so_none_reloads() -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = channel();
    [SIGHUP, SIGHUP, SIGTERM].iter().try_for_each(|signal| sender.send(*signal))?;
    let mut batches = signal_batches(&receiver);
    assert_eq!(batches.next(), Some(vec![SIGHUP, SIGHUP, SIGTERM]));
    drop(sender);
    assert_eq!(batches.next(), None);
    Ok(())
}


fn editing_fake(handle: &OwnedFd, path: &Path, arguments: &[String], deadline: Duration) -> io::Result<CommandStatus> {
    path.parent().iter().try_for_each(|dir| replace(&dir.join("routes.yaml"), MARKER_ROUTE))?;
    fake(handle, path, arguments, deadline)
}


#[test]
fn a_service_with_queued_hangups_and_a_stop_makes_no_extra_delivery() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    serve_with_program(&fixture.settings_file, &fixture.program, editing_fake, &queue(&[SIGHUP, SIGHUP, SIGTERM]))?;
    assert_eq!(call_count(&fixture), TWO_CALLS);
    assert_eq!(applied_count(&fixture), 1);
    Ok(())
}


#[test]
fn a_hangup_alone_reloads_then_the_stop_ends_the_service() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let (sender, receiver) = channel();
    let source = feed(receiver, None);
    serve_driven(&fixture, fake, &source, &sender, &|| {
        wait_until("the first audit entry", &|| applied_count(&fixture) >= 1)?;
        replace(&fixture.routes, MARKER_ROUTE)?;
        send(&sender, SIGHUP)?;
        wait_until("the fourth runner call", &|| call_count(&fixture) >= FOUR_CALLS)?;
        send(&sender, SIGTERM)
    })
}


#[test]
fn only_the_exact_stage_name_is_a_stale_stage() -> Result<(), Box<dyn Error>> {
    assert!(is_stage_name(".apply-123.json"));
    assert!(!is_stage_name(".apply-.json"));
    assert!(!is_stage_name(".apply-12a.json"));
    assert!(!is_stage_name(".apply-123.json.bak"));
    assert!(!is_stage_name("apply-123.json"));
    assert!(!is_stage_name("caddy.json"));
    Ok(())
}


fn open_directory(path: &Path) -> Result<std::os::fd::OwnedFd, Box<dyn Error>> {
    Ok(openat(CWD, path, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?)
}


#[test]
fn stale_stages_are_listed_exactly_and_removed_and_other_names_stay() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let out = fixture.dir.path().join("out");
    ["a", ".apply-77.json", ".apply-x.json", "caddy.json"]
        .iter()
        .try_for_each(|name| fs::write(out.join(name), ""))?;
    let handle = open_directory(&out)?;
    let stale = stale_stage_names(&handle)?;
    assert_eq!(stale, vec![".apply-77.json".to_owned()]);
    remove_names(&handle, &stale)?;
    let mut left: Vec<String> = fs::read_dir(&out)?
        .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?;
    left.sort();
    assert_eq!(left, vec![".apply-x.json", "a", "caddy.json"]);
    Ok(())
}


#[test]
fn a_stale_stage_that_cannot_be_unlinked_or_a_non_directory_is_an_error() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let out = fixture.dir.path().join("out");
    fs::create_dir(out.join(".apply-5.json"))?;
    let handle = open_directory(&out)?;
    assert!(remove_names(&handle, &stale_stage_names(&handle)?).is_err());
    let file = fixture.dir.path().join("plain");
    fs::write(&file, "")?;
    let plain = openat(CWD, &file, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())?;
    assert!(stale_stage_names(&plain).is_err());
    Ok(())
}


#[test]
fn a_hangup_never_waits_for_room_and_a_stop_raises_the_flag_before_it_waits() -> Result<(), Box<dyn Error>> {
    let (sender, receiver) = sync_channel(1);
    let stopping = Arc::new(AtomicBool::new(false));
    let no_action = OnceLock::new();
    let (answers, answered) = channel();
    let hangups = [sender.clone(), sender.clone()];
    let flag = Arc::clone(&stopping);
    let action = Arc::new(no_action);
    let hangup_action = Arc::clone(&action);
    std::thread::spawn(move || {
        hangups
            .iter()
            .try_for_each(|queue| answers.send(forward(queue, (&flag, &hangup_action), SIGHUP)))
    });
    assert!(answered.recv_timeout(HANG_GUARD)?);
    assert!(answered.recv_timeout(HANG_GUARD)?);
    assert!(!stopping.load(Ordering::SeqCst));
    scope(|scope| -> Result<(), Box<dyn Error>> {
        let stop = scope.spawn(|| forward(&sender, (&stopping, &action), SIGTERM));
        wait_until("the stop flag", &|| stopping.load(Ordering::SeqCst))?;
        assert_eq!(receiver.recv_timeout(HANG_GUARD)?, SIGHUP);
        assert!(stop.join().map_err(|_| "stop thread panicked")?);
        Ok(())
    })?;
    assert_eq!(receiver.recv_timeout(HANG_GUARD)?, SIGTERM);
    drop(receiver);
    assert!(!forward(&sender, (&stopping, &action), SIGHUP));
    assert!(!forward(&sender, (&stopping, &action), SIGTERM));
    Ok(())
}


#[test]
fn a_hangup_after_a_raised_stop_starts_no_delivery_and_without_it_starts_one() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let (sink, probe) = open_sink(&format!("{}/audit/audit.log", fixture.dir.path().display()))?;
    let engine = open_apply_audited_guarded(
        &fixture.settings_file,
        (&fixture.program, fake),
        (Ok(sink), Some(probe)),
        service_context(&fixture.settings_file),
    )?;
    let before = call_count(&fixture);
    fs::write(&fixture.routes, MARKER_ROUTE)?;
    let stopping = AtomicBool::new(true);
    reload_on_hangup(&engine, &stopping);
    assert_eq!(call_count(&fixture), before);
    stopping.store(false, Ordering::SeqCst);
    reload_on_hangup(&engine, &stopping);
    assert!(call_count(&fixture) > before);
    Ok(())
}


#[test]
fn a_directory_over_the_scan_bound_is_refused_and_one_at_the_bound_is_listed() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let out = fixture.dir.path().join("out");
    ["one", "two", ".apply-9.json"]
        .iter()
        .try_for_each(|name| fs::write(out.join(name), ""))?;
    let handle = open_directory(&out)?;
    let entries = fs::read_dir(&out)?.count() + DOT_ENTRIES;
    assert_eq!(stale_stage_names_capped(&handle, entries)?, vec![".apply-9.json".to_owned()]);
    assert!(stale_stage_names_capped(&handle, entries - 1).is_err());
    assert!(stale_stage_names_capped(&handle, 0).is_err());
    Ok(())
}


fn same_directory(_path: &Path, _audit_parent: bool) -> io::Result<(u64, u64)> {
    Ok((1, 1))
}


fn failing_directory(path: &Path, audit_parent: bool) -> io::Result<(u64, u64)> {
    (!audit_parent && path.ends_with("routes.yaml"))
        .then_some((1, 1))
        .ok_or_else(|| io::Error::from_raw_os_error(EIO))
}


fn failing_routes_directory(_path: &Path, audit_parent: bool) -> io::Result<(u64, u64)> {
    audit_parent.then_some((1, 1)).ok_or_else(|| io::Error::from_raw_os_error(EIO))
}


fn distinct_until_the_audit_file_exists(path: &Path, audit_parent: bool) -> io::Result<(u64, u64)> {
    Ok(if audit_parent && !path.exists() { OTHER_IDENTITY } else { (1, 1) })
}


fn settings_for(fixture: &Fixture, audit: &str) -> ApplySettings {
    let dir = fixture.dir.path().display();
    ApplySettings {
        routes_file: format!("{dir}/routes.yaml"),
        out_dir: format!("{dir}/out"),
        retired_caddy_program: false,
        admin_socket: format!("{dir}/admin/sock"),
        deadline_seconds: 1,
        recheck_seconds: waf::limits::DEFAULT_RECHECK_SECONDS,
        audit_file: Some(audit.to_owned()),
        front_directory: None,
        refused_hosts: Vec::new(),
        open_hosts: None,
        crowdsec_instance: CrowdsecInstance::Platform,
    }
}


#[test]
fn the_audit_directory_is_compared_with_the_routes_directory_by_identity() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let dir = fixture.dir.path().display().to_string();
    let audit = format!("{dir}/audit/audit.log");
    let settings = settings_for(&fixture, &audit);
    check_audit_directory(&settings, &audit, path_identity)?;
    assert!(matches!(
        check_audit_directory(&settings, &audit, same_directory),
        Err(ServeError::AuditInRoutesDirectory)
    ));
    assert!(matches!(
        check_audit_directory(&settings, &format!("{dir}/not-yet.log"), path_identity),
        Err(ServeError::AuditInRoutesDirectory)
    ));
    assert!(matches!(
        check_audit_directory(&settings, &audit, failing_directory),
        Err(ServeError::AuditDirectoryUnreadable(_))
    ));
    assert!(matches!(
        check_audit_directory(&settings, &audit, failing_routes_directory),
        Err(ServeError::AuditDirectoryUnreadable(_))
    ));
    let missing = format!("{dir}/absent/audit.log");
    assert!(matches!(
        check_audit_directory(&settings, &missing, path_identity),
        Err(ServeError::AuditDirectoryUnreadable(_))
    ));
    let refused = check_audit_directory(&settings, &missing, path_identity).err().ok_or("accepted")?;
    let causes: Vec<String> = std::iter::successors(refused.source(), |inner: &&(dyn Error + 'static)| (*inner).source())
        .map(|inner| format!("{inner} {inner:?}"))
        .collect();
    let text = format!("{refused} {refused:?} {}", causes.join(" "));
    assert!(!causes.is_empty());
    assert!(!text.contains(&dir), "{text}");
    assert!(!text.contains("absent"), "{text}");
    Ok(())
}


#[test]
fn the_audit_directory_refusal_keeps_the_errno_of_each_read() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let dir = fixture.dir.path().display().to_string();
    let audit = format!("{dir}/audit/audit.log");
    let settings = settings_for(&fixture, &audit);
    let audit_read = check_audit_directory(&settings, &audit, failing_directory).err().ok_or("accepted")?;
    assert!(
        matches!(&audit_read, ServeError::AuditDirectoryUnreadable(cause) if cause.raw_os_error() == Some(EIO)),
        "{audit_read:?}"
    );
    let routes_read = check_audit_directory(&settings, &audit, failing_routes_directory)
        .err()
        .ok_or("accepted")?;
    assert!(
        matches!(&routes_read, ServeError::AuditDirectoryUnreadable(cause) if cause.raw_os_error() == Some(EIO)),
        "{routes_read:?}"
    );
    let missing = format!("{dir}/absent/audit.log");
    let absent = check_audit_directory(&settings, &missing, path_identity).err().ok_or("accepted")?;
    let kinds: Vec<io::ErrorKind> = std::iter::successors(absent.source(), |inner: &&(dyn Error + 'static)| (*inner).source())
        .filter_map(|inner| inner.downcast_ref::<io::Error>().map(io::Error::kind))
        .collect();
    assert!(kinds.contains(&io::ErrorKind::NotFound), "{kinds:?}");
    Ok(())
}


#[test]
fn the_audit_directory_is_judged_by_the_audit_rules_not_the_work_directory_rules() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let dir = fixture.dir.path().display().to_string();
    let plain = path_identity(Path::new(&format!("{dir}/audit/audit.log")), true)?;
    let dotted = path_identity(Path::new(&format!("{dir}/audit/../audit/audit.log")), true)?;
    assert_eq!(plain, dotted);
    Ok(())
}


#[test]
fn a_service_whose_directories_share_an_identity_is_refused_at_start_before_anything_runs() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let failure = serve_with_recheck(
        &fixture.settings_file,
        (&fixture.program, fake),
        &queue(&[SIGTERM]),
        (waf::admin::id_status, waf::recheck::wait_for_tick),
        same_directory,
    )
    .err()
    .ok_or("started")?;
    assert!(matches!(failure, ServeError::AuditInRoutesDirectory), "{failure:?}");
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


#[test]
fn the_identity_check_runs_again_on_the_engines_own_read() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let failure = serve_with_recheck(
        &fixture.settings_file,
        (&fixture.program, fake),
        &queue(&[SIGTERM]),
        (waf::admin::id_status, waf::recheck::wait_for_tick),
        distinct_until_the_audit_file_exists,
    )
    .err()
    .ok_or("started")?;
    assert!(matches!(failure, ServeError::AuditInRoutesDirectory), "{failure:?}");
    Ok(())
}


#[test]
fn an_audit_path_that_is_a_directory_stops_the_start_at_the_sink() -> Result<(), Box<dyn Error>> {
    let fixture = fixture_with(&|dir| settings_text(dir, &format!("{}/audit/sub", dir.display())))?;
    fs::create_dir(fixture.dir.path().join("audit/sub"))?;
    let failure = serve_with_program(&fixture.settings_file, &fixture.program, fake, &queue(&[]))
        .err()
        .ok_or("started")?;
    assert!(matches!(failure, ServeError::Open(_)), "{failure:?}");
    assert_eq!(call_count(&fixture), 0);
    Ok(())
}


#[test]
fn a_routes_directory_that_cannot_be_opened_is_unreadable_for_the_real_reader() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let audit = format!("{}/audit/audit.log", fixture.dir.path().display());
    let mut settings = settings_for(&fixture, &audit);
    settings.routes_file = "/nonexistent-f052/routes.yaml".to_owned();
    assert!(matches!(
        check_audit_directory(&settings, &audit, path_identity),
        Err(ServeError::AuditDirectoryUnreadable(_))
    ));
    Ok(())
}
