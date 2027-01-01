#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/loopback.rs"]
mod loopback;
#[path = "serve_support/types.rs"]
mod types;


use core_audit::log::{append, open_file_log};
use core_config::types::SharedAuditFn;
use signal_hook::consts::{SIGHUP, SIGTERM};
use signal_hook::low_level::raise;
use site_collector::error::{ForwardError, ListenError, ServeError, SpoolError};
use site_collector::forward_model::ForwardReport;
use site_collector::listen_model::ListenerKind;
use site_collector::listen_settings::start_only_change;
use site_collector::serve::{
    error_chain, exit_code, forward_due, ignored_events, log_forward, parse_args, report_failure, run_service, service_context, signal_events,
};
use site_collector::serve_model::{Hooks, ServiceEvent, FORWARD_INTERVAL_MS};
use site_collector::spool::{append as spool_append, open_spool};
use site_collector::spool_model::{Priority, SpoolConfig, MAX_FRAME_BYTES};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tracing::Dispatch;
use types::{Locked, TestResult};


const LINE: &str = "<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - hello";


const POLL: Duration = Duration::from_millis(20);


const MAX_POLLS: u32 = 3000;


const SEGMENTS: u64 = 4;


const THREE_FORWARDED: u64 = 3;


const LONG_WAIT: Duration = Duration::from_secs(30);


const SIGNAL_DEADLINE: Duration = Duration::from_secs(300);


const GROUP_WRITABLE: u32 = 0o770;


const TEMPLATES: &str = "TemplateStats { no_template_sets: 0 }";


const ONE_STOP_TWO_IGNORED: usize = 2;


const FLOOD_DATAGRAMS: u64 = 20_000;


const QUEUED_DATAGRAMS: usize = 50;


const QUEUED_COUNT: u64 = 50;


struct StopOnDrop(Arc<Mutex<Sender<ServiceEvent>>>);


impl Drop for StopOnDrop {
    fn drop(&mut self) {
        if let Err(error) = send_event(&self.0, ServiceEvent::Stop) {
            tracing::debug!(%error, "the service already ended");
        }
    }
}


struct Fixture {
    dir: TempDir,
    ip: String,
}


fn service_port(fixture: &Fixture) -> io::Result<u16> {
    loopback::bound_port(&fixture.ip)
}


fn settings_text(fixture: &Fixture, extra: &str) -> String {
    let base = fixture.dir.path().display();
    format!(
        "listen: \"{}:0\"\ntenant: acme\naudit_file: {base}/audit.log\nspool_dir: {base}/spool\nagent_spool_file: {base}/agent/agent.spool\n{extra}",
        fixture.ip
    )
}


fn fixture(extra: &str) -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let made = Fixture {
        ip: loopback::unique_ip(dir.path()),
        dir,
    };
    fs::create_dir(made.dir.path().join("spool"))?;
    fs::create_dir(made.dir.path().join("agent"))?;
    fs::write(settings_file(&made), settings_text(&made, extra))?;
    Ok(made)
}


fn settings_file(fixture: &Fixture) -> PathBuf {
    fixture.dir.path().join("settings.yaml")
}


fn replace_file(path: &Path, text: &str) -> io::Result<()> {
    let staging = path.with_extension("staging");
    fs::write(&staging, text)?;
    fs::rename(&staging, path)
}


fn args(fixture: &Fixture) -> Vec<String> {
    vec![settings_file(fixture).display().to_string()]
}


fn open_audit(path: &Path) -> Result<Box<SharedAuditFn>, ServeError> {
    let log = open_file_log(path)?;
    Ok(Box::new(move |entry| append(&log, entry)))
}


fn next_event(script: &Mutex<VecDeque<ServiceEvent>>) -> ServiceEvent {
    script
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop_front()
        .unwrap_or(ServiceEvent::Idle)
}


fn channel_event(receiver: &Mutex<Receiver<ServiceEvent>>, interval: Duration) -> ServiceEvent {
    receiver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv_timeout(interval)
        .unwrap_or(ServiceEvent::Idle)
}


fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    (0..MAX_POLLS).any(|_| {
        let done = condition();
        if !done {
            thread::sleep(POLL);
        }
        done
    })
}


fn file_contains(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.contains(needle))
}


fn notify(sender: &Mutex<Sender<()>>) {
    if let Err(error) = sender.lock().unwrap_or_else(PoisonError::into_inner).send(()) {
        tracing::debug!(%error, "nobody waits for the signal");
    }
}


fn wait_signal(receiver: &Mutex<Receiver<()>>) -> bool {
    receiver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .recv_timeout(SIGNAL_DEADLINE)
        .is_ok()
}


fn send_event(sender: &Mutex<Sender<ServiceEvent>>, event: ServiceEvent) -> TestResult {
    sender.lock().unwrap_or_else(PoisonError::into_inner).send(event)?;
    Ok(())
}


fn locked_pair<Item>() -> Locked<Item> {
    let (sender, receiver) = channel();
    (Arc::new(Mutex::new(sender)), Arc::new(Mutex::new(receiver)))
}


fn preload_spool(fixture: &Fixture) -> TestResult {
    let mut spool = open_spool(
        &fixture.dir.path().join("spool"),
        SpoolConfig {
            segment_max_bytes: MAX_FRAME_BYTES,
            total_max_bytes: MAX_FRAME_BYTES * SEGMENTS,
        },
    )?;
    spool_append(&mut spool, Priority::High, LINE.as_bytes())?;
    Ok(())
}


#[test]
fn the_arguments_are_one_settings_file() -> TestResult {
    assert!(matches!(parse_args(&[]), Err(ServeError::Usage)));
    assert!(matches!(parse_args(&["a".to_owned(), "b".to_owned()]), Err(ServeError::Usage)));
    assert_eq!(parse_args(&["a".to_owned()])?, Path::new("a"));
    Ok(())
}


#[test]
fn the_forward_is_due_at_the_first_cycle_then_every_interval() -> TestResult {
    assert!(forward_due(0, None));
    assert!(!forward_due(FORWARD_INTERVAL_MS - 1, Some(0)));
    assert!(forward_due(FORWARD_INTERVAL_MS, Some(0)));
    assert!(!forward_due(0, Some(FORWARD_INTERVAL_MS)));
    Ok(())
}


#[test]
fn a_forward_pass_logs_by_outcome_and_never_quotes_a_value() -> TestResult {
    let (_nothing, quiet) = logging::captured(|| log_forward(&Ok(ForwardReport::default()), TEMPLATES));
    assert!(quiet.is_empty(), "{quiet}");
    let sent = ForwardReport {
        forwarded: THREE_FORWARDED,
        time_substituted: 1,
        unframed: 1,
        no_receipt: THREE_FORWARDED,
        ..ForwardReport::default()
    };
    let (_sent, info) = logging::captured(|| log_forward(&Ok(sent), TEMPLATES));
    assert!(
        info.contains("forward pass")
            && info.contains("INFO")
            && info.contains("unframed=1")
            && info.contains("no_receipt=3")
            && info.contains("no_template_sets"),
        "{info}"
    );
    let skipped = ForwardReport {
        skipped_unparsable: 1,
        ..ForwardReport::default()
    };
    let (_skipped, warned) = logging::captured(|| log_forward(&Ok(skipped), TEMPLATES));
    assert!(warned.contains("WARN") && warned.contains("skipped"), "{warned}");
    let full = ForwardReport {
        refused_full: 1,
        ..ForwardReport::default()
    };
    let (_full, refused) = logging::captured(|| log_forward(&Ok(full), TEMPLATES));
    assert!(refused.contains("refused_full=1"), "{refused}");
    let (_failed, failed) = logging::captured(|| log_forward(&Err(ForwardError::Io(io::Error::other("secret-marker"))), TEMPLATES));
    assert!(failed.contains("ERROR") && failed.contains("forward failed"), "{failed}");
    assert!(!failed.contains("secret-marker"), "{failed}");
    Ok(())
}


#[test]
fn an_error_line_keeps_the_chain_and_a_failing_writer_is_logged() -> TestResult {
    let failure = ServeError::Spool(SpoolError::NotDirectory);
    assert_eq!(error_chain(&failure), "the spool cannot be opened: the spool path is not a directory");
    let mut line = Vec::new();
    report_failure(&mut line, &failure);
    assert!(String::from_utf8(line)?.starts_with("ostyr-site-collector: the spool cannot be opened"));
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("closed"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (_reported, logged) = logging::captured(|| report_failure(&mut Broken, &failure));
    assert!(logged.contains("cannot write the error line"), "{logged}");
    assert_eq!(
        format!("{:?}", exit_code(Ok(Default::default()))),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    assert_eq!(
        format!("{:?}", exit_code(Err(ServeError::Usage))),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
    Ok(())
}


#[test]
fn the_audit_context_is_the_non_customer_tenant() -> TestResult {
    let context = service_context(Path::new("/etc/settings.yaml"));
    assert_eq!(context.tenant, "all");
    assert_eq!(context.target, "/etc/settings.yaml");
    Ok(())
}


#[test]
fn events_after_the_stop_are_counted_until_the_source_is_idle() -> TestResult {
    let script = Mutex::new(VecDeque::from([ServiceEvent::Stop, ServiceEvent::Reload]));
    assert_eq!(ignored_events(&|_interval| next_event(&script)), ONE_STOP_TWO_IGNORED);
    Ok(())
}


#[test]
fn signals_become_events_and_a_closed_stream_is_a_stop() -> TestResult {
    let (events, guard) = signal_events()?;
    assert_eq!(events(Duration::from_millis(1)), ServiceEvent::Idle);
    raise(SIGHUP)?;
    assert_eq!(events(LONG_WAIT), ServiceEvent::Reload);
    raise(SIGTERM)?;
    assert_eq!(events(LONG_WAIT), ServiceEvent::Stop);
    drop(guard);
    assert_eq!(events(LONG_WAIT), ServiceEvent::Stop);
    Ok(())
}


#[test]
fn start_only_settings_are_named() -> TestResult {
    let fixture_value = fixture("")?;
    let base: site_collector::listen_model::ListenerSettings = core_config::load::load_file(&settings_file(&fixture_value))?;
    assert_eq!(base.kind, ListenerKind::Syslog);
    assert_eq!(start_only_change(&base, &base), None);
    let tenant = site_collector::listen_model::ListenerSettings {
        tenant: "other".to_owned(),
        ..base.clone()
    };
    assert_eq!(start_only_change(&base, &tenant), Some("tenant"));
    let audit = site_collector::listen_model::ListenerSettings {
        audit_file: Some("/elsewhere".to_owned()),
        ..base.clone()
    };
    assert_eq!(start_only_change(&base, &audit), Some("audit_file"));
    let spool = site_collector::listen_model::ListenerSettings {
        spool_dir: Some("/elsewhere".to_owned()),
        ..base.clone()
    };
    assert_eq!(start_only_change(&base, &spool), Some("spool_dir"));
    let agent = site_collector::listen_model::ListenerSettings {
        agent_spool_file: None,
        heartbeat_file: None,
        ..base.clone()
    };
    assert_eq!(start_only_change(&base, &agent), Some("agent_spool_file"));
    Ok(())
}


#[test]
fn start_refusals_are_named() -> TestResult {
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &nothing,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let stop = |_interval: Duration| ServiceEvent::Stop;
    assert!(matches!(run_service(&[], &stop, &hooks), Err(ServeError::Usage)));
    let missing = fixture("")?;
    let gone = vec![missing.dir.path().join("absent.yaml").display().to_string()];
    assert!(matches!(run_service(&gone, &stop, &hooks), Err(ServeError::Settings(_))));
    fs::write(settings_file(&missing), "listen: \"127.0.0.1:0\"\ntenant: acme\n")?;
    assert!(matches!(
        run_service(&args(&missing), &stop, &hooks),
        Err(ServeError::Listen(ListenError::MissingPath("audit_file")))
    ));
    let base = missing.dir.path().display();
    fs::write(
        settings_file(&missing),
        format!("listen: \"127.0.0.1:0\"\ntenant: acme\naudit_file: {base}/audit.log\n"),
    )?;
    assert!(matches!(
        run_service(&args(&missing), &stop, &hooks),
        Err(ServeError::Listen(ListenError::MissingPath("spool_dir")))
    ));
    fs::write(
        settings_file(&missing),
        format!("listen: \"127.0.0.1:0\"\ntenant: acme\naudit_file: \"\"\nspool_dir: {base}/spool\n"),
    )?;
    assert!(matches!(
        run_service(&args(&missing), &stop, &hooks),
        Err(ServeError::Listen(ListenError::MissingPath("audit_file")))
    ));
    Ok(())
}


#[test]
fn an_agent_spool_directory_others_can_write_is_refused_at_start() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let unsafe_dir = fixture("")?;
    fs::set_permissions(unsafe_dir.dir.path().join("agent"), fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &nothing,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let stop = |_interval: Duration| ServiceEvent::Stop;
    let refused = run_service(&args(&unsafe_dir), &stop, &hooks);
    assert!(matches!(refused, Err(ServeError::AgentSpool(_))), "{refused:?}");
    assert!(!unsafe_dir.dir.path().join("audit.log").exists());
    let no_directory = fixture("")?;
    fs::remove_dir(no_directory.dir.path().join("spool"))?;
    assert!(matches!(run_service(&args(&no_directory), &stop, &hooks), Err(ServeError::Spool(_))));
    let bad_audit = |_path: &Path| -> Result<Box<SharedAuditFn>, ServeError> { Err(ServeError::Usage) };
    let audit_hooks = Hooks {
        before_forward: &nothing,
        draining: &nothing,
        open_audit: &bad_audit,
        drained: &|_gate| (),
    };
    assert!(matches!(run_service(&args(&no_directory), &stop, &audit_hooks), Err(ServeError::Usage)));
    Ok(())
}


#[test]
fn a_syslog_datagram_reaches_the_agent_spool_and_a_reload_is_applied_or_refused_and_audited() -> TestResult {
    let service = fixture("")?;
    let (events_in, events_out) = locked_pair();
    let (ready_in, ready_out) = locked_pair();
    let before = || notify(&ready_in);
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &before,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let agent_spool = service.dir.path().join("agent/agent.spool");
    let audit_path = service.dir.path().join("audit.log");
    let stats = thread::scope(|scope| -> Result<_, Box<dyn std::error::Error>> {
        let served = scope.spawn(|| run_service(&args(&service), &|interval| channel_event(&events_out, interval), &hooks));
        let _stop = StopOnDrop(Arc::clone(&events_in));
        assert!(wait_signal(&ready_out));
        UdpSocket::bind("127.0.0.1:0")?.send_to(LINE.as_bytes(), format!("{}:{}", service.ip, service_port(&service)?))?;
        assert!(wait_until(|| file_contains(&agent_spool, "hello")));
        replace_file(&settings_file(&service), &settings_text(&service, "rate_per_second: 7\n"))?;
        send_event(&events_in, ServiceEvent::Reload)?;
        assert!(wait_until(|| file_contains(&audit_path, "applied")));
        replace_file(
            &settings_file(&service),
            &settings_text(&service, "").replace("tenant: acme", "tenant: other"),
        )?;
        send_event(&events_in, ServiceEvent::Reload)?;
        send_event(&events_in, ServiceEvent::Stop)?;
        Ok(served.join().map_err(|_| "the service panicked")??)
    })?;
    assert_eq!(stats.accepted, 1);
    let audit = fs::read_to_string(&audit_path)?;
    assert!(audit.contains("\"tenant\":\"all\""), "{audit}");
    assert!(audit.contains("applied"), "{audit}");
    assert!(audit.contains("tenant cannot change on reload") || audit.contains("refused"), "{audit}");
    Ok(())
}


#[test]
fn a_moved_spool_directory_is_refused_audited_and_the_old_one_stays() -> TestResult {
    let service = fixture("")?;
    let (events_in, events_out) = locked_pair();
    let (ready_in, ready_out) = locked_pair();
    let before = || notify(&ready_in);
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &before,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let moved = service.dir.path().join("moved");
    fs::create_dir(&moved)?;
    let stats = thread::scope(|scope| -> Result<_, Box<dyn std::error::Error>> {
        let served = scope.spawn(|| run_service(&args(&service), &|interval| channel_event(&events_out, interval), &hooks));
        let _stop = StopOnDrop(Arc::clone(&events_in));
        assert!(wait_signal(&ready_out));
        let text = settings_text(&service, "").replace("/spool", "/moved");
        replace_file(&settings_file(&service), &text)?;
        send_event(&events_in, ServiceEvent::Reload)?;
        UdpSocket::bind("127.0.0.1:0")?.send_to(LINE.as_bytes(), format!("{}:{}", service.ip, service_port(&service)?))?;
        assert!(wait_until(|| file_contains(&service.dir.path().join("agent/agent.spool"), "hello")));
        send_event(&events_in, ServiceEvent::Stop)?;
        Ok(served.join().map_err(|_| "the service panicked")??)
    })?;
    assert_eq!(stats.accepted, 1);
    let audit = fs::read_to_string(service.dir.path().join("audit.log"))?;
    assert!(audit.contains("spool_dir cannot change on reload"), "{audit}");
    assert!(fs::read_dir(&moved)?.next().is_none());
    assert!(fs::read_dir(service.dir.path().join("spool"))?.next().is_some());
    Ok(())
}


#[test]
fn a_stop_and_a_reload_during_the_first_round_wait_for_it_to_finish() -> TestResult {
    let service = fixture("")?;
    preload_spool(&service)?;
    let (entered_in, entered_out) = locked_pair();
    let (release_in, release_out) = locked_pair();
    let hold = || {
        notify(&entered_in);
        wait_signal(&release_out);
    };
    let drain = || notify(&release_in);
    let hooks = Hooks {
        before_forward: &hold,
        draining: &drain,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let script = Mutex::new(VecDeque::from([ServiceEvent::Reload, ServiceEvent::Stop, ServiceEvent::Stop]));
    let waited = AtomicBool::new(false);
    let events = |_interval: Duration| {
        if !waited.swap(true, Ordering::SeqCst) {
            wait_signal(&entered_out);
        }
        next_event(&script)
    };
    let (stats, logged) = logging::captured(|| run_service(&args(&service), &events, &hooks));
    let finished = stats?;
    assert_eq!(finished.received, 0);
    let forwarded = fs::read_to_string(service.dir.path().join("agent/agent.spool"))?;
    assert!(forwarded.contains("hello"), "the round in flight was cut: {forwarded}");
    assert!(logged.contains("interrupts received while stopping were ignored"), "{logged}");
    assert!(logged.contains("site collector stopped"), "{logged}");
    Ok(())
}


#[test]
fn a_reload_in_flight_at_the_stop_is_audited_before_the_service_returns() -> TestResult {
    let service = fixture("")?;
    let (entered_in, entered_out) = locked_pair();
    let (release_in, release_out) = locked_pair();
    let (events_in, events_out) = locked_pair();
    let (ready_in, ready_out) = locked_pair();
    let before = || notify(&ready_in);
    let drain = || notify(&release_in);
    let first_audit = Arc::new(AtomicBool::new(false));
    let slow_audit = |path: &Path| -> Result<Box<SharedAuditFn>, ServeError> {
        let log = open_file_log(path)?;
        let held = Arc::clone(&first_audit);
        let entered = Arc::clone(&entered_in);
        let release = Arc::clone(&release_out);
        Ok(Box::new(move |entry| {
            if !held.swap(true, Ordering::SeqCst) {
                notify(&entered);
                wait_signal(&release);
            }
            append(&log, entry)
        }))
    };
    let audit_file = service.dir.path().join("audit.log");
    let check_drained = |gate: &Mutex<()>| {
        assert!(gate.try_lock().is_err(), "the gate is not held while the service finishes");
        assert!(
            file_contains(&audit_file, "rate_per_second"),
            "the reload in flight was not audited before the drain returned"
        );
    };
    let hooks = Hooks {
        before_forward: &before,
        draining: &drain,
        open_audit: &slow_audit,
        drained: &check_drained,
    };
    thread::scope(|scope| -> TestResult {
        let served = scope.spawn(|| run_service(&args(&service), &|interval| channel_event(&events_out, interval), &hooks));
        let _stop = StopOnDrop(Arc::clone(&events_in));
        assert!(wait_signal(&ready_out));
        replace_file(&settings_file(&service), &settings_text(&service, "rate_per_second: 9\n"))?;
        assert!(wait_signal(&entered_out));
        send_event(&events_in, ServiceEvent::Stop)?;
        served.join().map_err(|_| "the service panicked")??;
        let audit = fs::read_to_string(service.dir.path().join("audit.log"))?;
        assert!(audit.contains("rate_per_second"), "the reload was not audited before the return: {audit}");
        Ok(())
    })
}


#[test]
fn a_panic_of_the_receive_thread_is_a_named_error() -> TestResult {
    let service = fixture("")?;
    let reached = AtomicBool::new(false);
    let panic_in_round = || {
        reached.store(true, Ordering::SeqCst);
        std::panic::resume_unwind(Box::new(()))
    };
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &panic_in_round,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let stop_after_round = |_interval: Duration| {
        if reached.load(Ordering::SeqCst) {
            ServiceEvent::Stop
        } else {
            ServiceEvent::Idle
        }
    };
    let outcome = run_service(&args(&service), &stop_after_round, &hooks);
    assert!(matches!(outcome, Err(ServeError::WorkerPanicked)), "{outcome:?}");
    Ok(())
}


#[test]
fn a_dead_receive_worker_ends_the_service_without_any_event() -> TestResult {
    let service = fixture("")?;
    let panic_in_round = || std::panic::resume_unwind(Box::new(()));
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &panic_in_round,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let outcome = run_service(&args(&service), &|_interval: Duration| ServiceEvent::Idle, &hooks);
    assert!(matches!(outcome, Err(ServeError::WorkerPanicked)), "{outcome:?}");
    Ok(())
}


#[test]
fn a_start_without_an_agent_spool_says_nothing_is_forwarded() -> TestResult {
    let service = fixture("")?;
    let plain = settings_text(&service, "").replace(&format!("agent_spool_file: {}/agent/agent.spool\n", service.dir.path().display()), "");
    fs::write(settings_file(&service), plain)?;
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &nothing,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let script = Mutex::new(VecDeque::from([ServiceEvent::Stop]));
    let (outcome, logged) = logging::captured(|| run_service(&args(&service), &|_interval| next_event(&script), &hooks));
    outcome?;
    assert!(
        logged.contains("no agent_spool_file: nothing is forwarded") && logged.contains("forwarding=false"),
        "{logged}"
    );
    assert!(
        logged.contains("kernel_reporting=") && logged.contains(&format!("listen=\"{}:0\"", service.ip)),
        "{logged}"
    );
    Ok(())
}


#[test]
fn a_flood_while_the_worker_is_stopping_is_named_before_the_stop_line_and_totalled() -> TestResult {
    let service = fixture("")?;
    let (entered_in, entered_out) = locked_pair();
    let (release_in, release_out) = locked_pair();
    let held = AtomicBool::new(false);
    let capture: OnceLock<Dispatch> = OnceLock::new();
    let hold = || {
        if !held.swap(true, Ordering::SeqCst) {
            if let Some(dispatch) = capture.get() {
                std::mem::forget(tracing::dispatcher::set_default(dispatch));
            }
            notify(&entered_in);
            wait_signal(&release_out);
        }
    };
    let sent = AtomicU64::new(0);
    let flood = |_gate: &Mutex<()>| {
        let prepared =
            UdpSocket::bind("127.0.0.1:0").and_then(|socket| service_port(&service).map(|port| (socket, format!("{}:{port}", service.ip))));
        let count = prepared.map_or(0, |(socket, address)| {
            (0..FLOOD_DATAGRAMS).filter(|_| socket.send_to(LINE.as_bytes(), &address).is_ok()).count()
        });
        sent.store(u64::try_from(count).unwrap_or(0), Ordering::SeqCst);
        notify(&release_in);
    };
    let nothing = || ();
    let hooks = Hooks {
        before_forward: &hold,
        draining: &nothing,
        open_audit: &open_audit,
        drained: &flood,
    };
    let stopping = AtomicBool::new(false);
    let events = |_interval: Duration| {
        if stopping.swap(true, Ordering::SeqCst) {
            ServiceEvent::Idle
        } else {
            wait_signal(&entered_out);
            ServiceEvent::Stop
        }
    };
    let (outcome, logged) = logging::captured(|| {
        capture.get_or_init(|| tracing::dispatcher::get_default(Dispatch::clone));
        run_service(&args(&service), &events, &hooks)
    });
    let stats = outcome?;
    assert_eq!(sent.load(Ordering::SeqCst), FLOOD_DATAGRAMS);
    let named = logged.find("the kernel dropped datagrams of this listener").ok_or("no kernel line")?;
    let stopped = logged.find("site collector stopped").ok_or("no stop line")?;
    assert!(named < stopped, "{logged}");
    assert!(!logged.contains("kernel_total=0"), "{logged}");
    let total = logged
        .split("kernel_total=")
        .nth(1)
        .and_then(|rest| rest.split(|character: char| !character.is_ascii_digit()).next())
        .ok_or("no kernel_total")?
        .parse::<u64>()?;
    assert_eq!(stats.received + total, FLOOD_DATAGRAMS, "{logged}");
    Ok(())
}


#[test]
fn datagrams_queued_while_the_worker_is_held_are_read_at_the_stop_not_lost() -> TestResult {
    let service = fixture("")?;
    let (entered_in, entered_out) = locked_pair();
    let (release_in, release_out) = locked_pair();
    let held = AtomicBool::new(false);
    let hold = || {
        if !held.swap(true, Ordering::SeqCst) {
            notify(&entered_in);
            wait_signal(&release_out);
        }
    };
    let drain = || notify(&release_in);
    let hooks = Hooks {
        before_forward: &hold,
        draining: &drain,
        open_audit: &open_audit,
        drained: &|_gate| (),
    };
    let queued = AtomicBool::new(false);
    let events = |_interval: Duration| {
        if queued.swap(true, Ordering::SeqCst) {
            ServiceEvent::Idle
        } else {
            wait_signal(&entered_out);
            let sent = service_port(&service).and_then(|port| {
                let sender = UdpSocket::bind("127.0.0.1:0")?;
                (0..QUEUED_DATAGRAMS).try_for_each(|_| sender.send_to(LINE.as_bytes(), format!("{}:{port}", service.ip)).map(|_| ()))
            });
            if let Err(error) = sent {
                tracing::error!(%error, "cannot queue the datagrams");
            }
            ServiceEvent::Stop
        }
    };
    let (outcome, logged) = logging::captured(|| run_service(&args(&service), &events, &hooks));
    let stats = outcome?;
    assert_eq!((stats.received, stats.accepted), (QUEUED_COUNT, QUEUED_COUNT), "{logged}");
    assert!(logged.contains("kernel_total=0") && !logged.contains("the kernel dropped"), "{logged}");
    Ok(())
}
