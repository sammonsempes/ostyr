use crate::support::{captured_logs, epoch_now, same_sink, scoped_logging, slot_freed, SLOT_POLLS, SLOT_POLL_MILLIS};
use crate::types::{QuarantineEnvChange, TestResult};
use agent_command::model::KeyClass;
use agent_linux::av_scan::{
    admit, clamav_uid, connect_clamd, cut_connection, cut_reason, dial, directory_fault, directory_refusal, end_av_scan, error_word, judge_scan_leaf,
    judge_socket, peer_uid, production_av_scan_env, refused, run_scan_order, settle_av_scan, verdict_result, watch, watch_refused, AvScanEnv,
    AvScanOrder, AV_SCAN_THREAD, AV_WATCH_THREAD, MAX_STOP_POLLS, NO_THREAT_TEXT, STOP_POLL_MILLIS, WATCH_SLICE_MILLIS,
};
use agent_linux::clamd::ScanVerdict;
use agent_linux::cursor::open_state_dir;
use agent_linux::dispatch::{kind_name, ticket_of, AdminKind, AdminOrder};
use agent_linux::error::ClamdError;
use agent_linux::model::{ClamavSettings, OutcomeSink, SourceSettings};
use agent_linux::quarantine::{default_limits, fault, pin, production_quarantine_env, Fault, QuarantineEnv, Step};
use agent_linux::types::{PeerUidFn, SpoolLock};
use arc_swap::ArcSwap;
use core_config::trusted_dir::TrustedDirError;
use core_config::types::SharedAuditFn;
use rustix::fs::{linkat, mknodat, openat, renameat, symlinkat, unlinkat, AtFlags, FileType, Mode, OFlags, CWD};
use rustix::io::{fcntl_getfd, Errno, FdFlags};
use rustix::process::geteuid;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{chown, symlink, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{Builder, TempDir};


const SOCKET_MODE: u32 = 0o660;


const WORLD_SOCKET_MODE: u32 = 0o666;


const OTHER_UID: u32 = 65_534;


const SPOOL_LIMIT: u64 = 65_536;


const HALF_SPOOL: u64 = 32_768;


/// More than the stamp of an event can change in length, less than a line.
const LINE_SLACK: u64 = 64;


const GATE_PREFIX: &str = "ostyr-av-gate-";


/// Short enough to be the whole name of a thread.
const SWAP_THREAD: &str = "av-swap-scan";


const CLOCK_STEP_MILLIS: u64 = 20;


const CONNECT_WAIT_SECONDS: u64 = 5;


const WATCH_PERIOD_MILLIS: u64 = 200;


const STOP_WAIT_MILLIS: u64 = 10_000;


const NO_THREAT_WORDING: &str = "no threat found, files skipped or read in part: 0";


/// Connects to the abstract socket named by its first word, then ends.
const CONNECT_AND_END: &str = r#"socket(my $peer, PF_UNIX, SOCK_STREAM, 0) or exit 1; connect($peer, pack_sockaddr_un("\0" . shift)) or exit 1;"#;


const PRIVATE_DIRECTORY: u32 = 0o700;


const OPEN_DIRECTORY: u32 = 0o755;


const GROUP_WRITE_DIRECTORY: u32 = 0o775;


pub const HANG_GUARD: Duration = Duration::from_secs(120);


const COMMAND_BYTES: usize = 10;


const PING_COMMAND: &[u8] = b"zPING\0";


const LENGTH_BYTES: usize = 4;


const MAX_FRAMES: usize = 100_000;


const FIRST: u64 = 1;


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const CAP: u64 = 4_194_304;


const SPARSE_BYTES: u64 = 4_294_967_296;


/// More than a socket buffers, so the scan cannot end before the peer reads.
const LARGE_FILE: usize = 3_000_001;


const DEADLINE_SECONDS: u64 = 600;


const DEADLINE_MILLIS: u64 = 600_000;


const SHORT_DEADLINE: u64 = 2 * WATCH_SLICE_MILLIS;


const SMALL_SPOOL: u64 = 4_096;


const FOREIGN_UID: u32 = 65_533;


const CLAMAV_UID: u32 = 112;


const HOST: &str = "pc-seven";


const TEST_NAME: &str = "Lab.Test-1";


pub const FOUND_REPLY: &[u8] = b"stream: Lab.Test-1 FOUND\0";


pub const OK_REPLY: &[u8] = b"stream: OK\0";


struct Rig {
    dir: TempDir,
    env: Arc<AvScanEnv>,
    ticks: Arc<AtomicU64>,
    records: Arc<parking_lot::Mutex<Vec<Value>>>,
}


pub fn files_env(proc_root: PathBuf, files: Vec<PathBuf>) -> QuarantineEnv {
    QuarantineEnv {
        pids: Vec::new(),
        proc_root,
        limits: default_limits(),
        ..production_quarantine_env(files, None, silent_audit())
    }
}


/// The accounts of a host whose clamav user is the one that runs the test.
pub fn write_accounts(directory: &Path) -> Result<PathBuf, std::io::Error> {
    let path = directory.join("passwd");
    let uid = geteuid().as_raw();
    fs::write(
        &path,
        format!("root:x:0:0:root:/root:/bin/sh\nclamav:x:{uid}:{uid}::/var/lib/clamav:/bin/false\n"),
    )?;
    Ok(path)
}


pub fn make_directory(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::create_dir(path)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}


fn silent_audit() -> Arc<SharedAuditFn> {
    Arc::new(|_| Err(core_audit::error::AuditError::LogPoisoned))
}


fn sink_below(root: &Path) -> OutcomeSink {
    OutcomeSink {
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        lock: SpoolLock::default(),
        spool: root.join("events"),
        sending: root.join("events.sending"),
        now: epoch_now,
        failed: AtomicU64::new(0),
        spawn: agent_channel::blocking::spawn_named,
    }
}


/// The scan environment as production builds it, on a state directory below `root`.
pub fn production_env(root: &Path) -> Result<AvScanEnv, Box<dyn std::error::Error>> {
    make_directory(&root.join("scan-state"), PRIVATE_DIRECTORY)?;
    Ok(production_av_scan_env(
        Arc::new(ArcSwap::from_pointee(ClamavSettings::default())),
        production_quarantine_env(vec![root.join("agent.key")], None, silent_audit()),
        open_state_dir(&root.join("scan-state/cursor"))?,
        "t1".to_owned(),
        silent_audit(),
        Arc::new(sink_below(root)),
        Some(HOST.to_owned()),
    ))
}


/// The environment of a scan below `root`, on the system clock, with the socket `run/clamd.ctl` and the protected file `agent.key`.
pub fn scan_env(root: &Path, sink: OutcomeSink, audit: Arc<SharedAuditFn>) -> Result<AvScanEnv, Box<dyn std::error::Error>> {
    make_directory(&root.join("work"), OPEN_DIRECTORY)?;
    make_directory(&root.join("run"), OPEN_DIRECTORY)?;
    make_directory(&root.join("proc"), OPEN_DIRECTORY)?;
    fs::write(root.join("agent.key"), "key")?;
    let settings = ClamavSettings {
        enabled: true,
        socket: root.join("run/clamd.ctl"),
        max_scan_bytes: CAP,
        deadline_seconds: DEADLINE_SECONDS,
        ..ClamavSettings::default()
    };
    Ok(AvScanEnv {
        settings: Arc::new(ArcSwap::from_pointee(settings)),
        files: files_env(root.join("proc"), vec![root.join("agent.key")]),
        audit,
        sink: Arc::new(sink),
        passwd: write_accounts(root)?,
        ..production_env(root)?
    })
}


fn rig_with(change: impl FnOnce(AvScanEnv, &Path) -> AvScanEnv) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = Builder::new().prefix("av-").tempdir()?;
    let sink = sink_below(dir.path());
    let records = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let kept = Arc::clone(&records);
    let audit: Arc<SharedAuditFn> = Arc::new(move |entry| {
        let row = json!({
            "action": entry.action,
            "target": entry.target,
            "tenant": entry.tenant,
            "note": entry.justification,
            "success": entry.outcome == core_audit::model::Outcome::Success,
            "parameters": entry.parameters,
        });
        kept.lock().push(row);
        Err(core_audit::error::AuditError::LogPoisoned)
    });
    let ticks = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&ticks);
    let timed = AvScanEnv {
        clock: Box::new(move || clock.load(Ordering::SeqCst)),
        ..scan_env(dir.path(), sink, audit)?
    };
    let env = Arc::new(change(timed, dir.path()));
    Ok(Rig { dir, env, ticks, records })
}


fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(|env, _root| env)
}


fn socket_of(rig: &Rig) -> PathBuf {
    rig.dir.path().join("run/clamd.ctl")
}


fn put(rig: &Rig, name: &str, bytes: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let path = rig.dir.path().join("work").join(name);
    fs::write(&path, bytes)?;
    Ok(path.to_str().ok_or("path is not UTF-8")?.to_owned())
}


/// A socket as the package makes it once closed to others.
pub fn listen(path: &Path) -> std::io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}


/// Reads the command and every chunk up to the empty one; what was streamed. The `PING` of the state round is refused at once.
pub fn read_stream(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut command = Vec::new();
    Read::by_ref(stream).take(PING_COMMAND.len() as u64).read_to_end(&mut command)?;
    if command == PING_COMMAND {
        Err(ErrorKind::Unsupported)?;
    }
    Read::by_ref(stream)
        .take((COMMAND_BYTES - command.len()) as u64)
        .read_to_end(&mut command)?;
    let mut body = Vec::new();
    let mut open = command == b"zINSTREAM\0";
    let mut frames = 0;
    while open && frames < MAX_FRAMES {
        frames += 1;
        let mut length = [0; LENGTH_BYTES];
        stream.read_exact(&mut length)?;
        let size = u64::from(u32::from_be_bytes(length));
        open = size > 0;
        Read::by_ref(stream).take(size).read_to_end(&mut body)?;
    }
    Ok(body)
}


/// Serves connections one by one, each with the same behaviour, on a thread of its own.
pub fn serve(listener: UnixListener, act: impl Fn(UnixStream) -> std::io::Result<()> + Send + 'static) {
    std::thread::spawn(move || {
        listener.incoming().for_each(|connection| {
            connection
                .and_then(&act)
                .inspect_err(|error| tracing::info!(%error, "clamd double ended"))
                .ok();
        });
    });
}


/// A clamd that reads the whole stream, hands it over and gives one reply.
pub fn replying(listener: UnixListener, reply: &'static [u8]) -> Receiver<Vec<u8>> {
    let (sender, received) = channel();
    serve(listener, move |mut stream| {
        let body = read_stream(&mut stream)?;
        sender.send(body).map_err(std::io::Error::other)?;
        stream.write_all(reply)
    });
    received
}


/// A clamd that says when it holds a whole stream, then waits for a release before its reply.
pub fn holding(listener: UnixListener) -> (Receiver<()>, Sender<()>) {
    let (entered_sender, entered) = channel();
    let (release, released) = channel::<()>();
    serve(listener, move |mut stream| {
        read_stream(&mut stream)?;
        entered_sender.send(()).map_err(std::io::Error::other)?;
        released.recv_timeout(HANG_GUARD).map_err(std::io::Error::other)?;
        stream.write_all(OK_REPLY)
    });
    (entered, release)
}


fn order(sequence: u64, path: &str) -> AvScanOrder {
    AvScanOrder {
        sequence,
        key_class: KeyClass::Sensitive,
        issued_at: SECOND,
        path: path.to_owned(),
    }
}


async fn send_scan(rig: &Rig, sequence: u64, path: &str) {
    let queued = AdminOrder {
        kind: AdminKind::AvScan { path: path.to_owned() },
        sequence,
        key_class: KeyClass::Sensitive,
        issued_at: SECOND,
    };
    assert_eq!(kind_name(&queued.kind), "av_scan");
    settle_av_scan(&rig.env, order(sequence, path), &ticket_of(&rig.env.sink, &queued)).await;
}


async fn scan_reason(rig: &Rig, path: &str) -> Result<String, Box<dyn std::error::Error>> {
    send_scan(rig, FIRST, path).await;
    assert!(slot_freed(&rig.env.slot));
    reasons(rig)?.pop().ok_or_else(|| "no outcome line".into())
}


fn spooled(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    match fs::read_to_string(&rig.env.sink.spool) {
        Ok(text) => text.lines().map(|line| Ok(serde_json::from_str(line)?)).collect(),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}


fn text_at(value: &Value, pointer: &str) -> String {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("-").to_owned()
}


/// `<outcome>/<reason>` of each outcome line.
fn reasons(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .iter()
        .filter(|line| text_at(line, "/agent/command/kind") == "av_scan")
        .map(|line| format!("{}/{}", text_at(line, "/event/outcome"), text_at(line, "/agent/command/reason")))
        .collect())
}


fn detections(rig: &Rig) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(spooled(rig)?
        .into_iter()
        .filter(|line| text_at(line, "/event/dataset") == "ostyr.clamav")
        .collect())
}


fn last_record(rig: &Rig) -> Result<Value, Box<dyn std::error::Error>> {
    rig.records.lock().last().cloned().ok_or_else(|| "no audit record".into())
}


fn with_settings(rig: &Rig, change: impl FnOnce(ClamavSettings) -> ClamavSettings) {
    let current = rig.env.settings.load().as_ref().clone();
    rig.env.settings.store(Arc::new(change(current)));
}


#[tokio::test]
async fn a_whole_scan_without_a_finding_is_the_only_success_and_is_never_called_clean() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let received = replying(listen(&socket_of(&rig))?, OK_REPLY);
    assert_eq!(scan_reason(&rig, &path).await?, "success/ok");
    assert_eq!(received.recv_timeout(HANG_GUARD)?, b"hello");
    assert!(detections(&rig)?.is_empty());
    assert_eq!(
        last_record(&rig)?,
        json!({
            "action": "command.av_scan",
            "target": "sequence 1",
            "tenant": "t1",
            "note": NO_THREAT_TEXT,
            "success": true,
            "parameters": {"result": "ok", "path": path},
        })
    );
    assert!(!NO_THREAT_TEXT.contains("clean") && !NO_THREAT_TEXT.contains("safe"));
    Ok(())
}


#[tokio::test]
async fn a_detection_is_an_error_word_and_one_event_with_the_digest_of_the_bytes_sent() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let content = b"0123456789".repeat(LARGE_FILE / COMMAND_BYTES);
    let path = put(&rig, "sample.bin", &content)?;
    let received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    assert_eq!(scan_reason(&rig, &path).await?, "failure/threat_found");
    assert!(received.recv_timeout(HANG_GUARD)? == content);
    let digest = format!("{:x}", Sha256::digest(&content));
    let found = detections(&rig)?;
    let line = found.first().ok_or("no event")?;
    let stamp = text_at(line, "/@timestamp");
    assert_eq!(
        *line,
        json!({
            "@timestamp": stamp,
            "ecs": {"version": core_audit::ecs::ECS_VERSION},
            "event": {"kind": "alert", "category": ["malware"], "type": ["info"], "action": "malware_detected", "dataset": "ostyr.clamav"},
            "file": {"path": path, "size": content.len(), "hash": {"sha256": digest}},
            "host": {"name": HOST, "hostname": HOST},
            "ostyr": {"malware": {"name": TEST_NAME}, "scan": {"engine": "clamav"}},
        })
    );
    assert_eq!(found.len(), 1);
    siem_ingest::parse::check_message(line.to_string().as_bytes(), LARGE_FILE)?;
    let record = last_record(&rig)?;
    assert_eq!(
        text_at(&record, "/note"),
        format!("threat_found signature={TEST_NAME} sha256={digest} size={}", content.len())
    );
    assert_eq!(record.pointer("/success"), Some(&json!(false)));
    Ok(())
}


#[tokio::test]
async fn replies_that_are_not_a_verdict_are_error_words_without_an_event() -> TestResult {
    let _logging = scoped_logging();
    for (reply, wanted, note) in [
        (
            b"stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0".as_slice(),
            "failure/scan_incomplete",
            "scan_incomplete limit=MaxFileSize",
        ),
        (b"stream: broken ERROR\0".as_slice(), "failure/failed", "-"),
        (b"stream: O".as_slice(), "failure/failed", "-"),
        (b"stream: CLEAN\0".as_slice(), "failure/failed", "-"),
    ] {
        let rig = rig()?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let _received = replying(listen(&socket_of(&rig))?, reply);
        assert_eq!(scan_reason(&rig, &path).await?, wanted);
        assert!(detections(&rig)?.is_empty());
        let record = last_record(&rig)?;
        assert_eq!(text_at(&record, "/note"), note);
        assert_eq!(text_at(&record, "/parameters/path"), path);
        assert_eq!(text_at(&record, "/parameters/result"), "failed");
    }
    Ok(())
}


#[tokio::test]
async fn a_second_hard_link_never_hides_a_file_from_the_scan() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "sample.bin", b"bad")?;
    let other = format!("{path}2");
    fs::hard_link(&path, &other)?;
    let _received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    assert_eq!(scan_reason(&rig, &other).await?, "failure/threat_found");
    assert_eq!(detections(&rig)?.len(), 1);
    Ok(())
}


fn refusal_cases(rig: &Rig) -> Result<Vec<(String, &'static str)>, Box<dyn std::error::Error>> {
    let root = rig.dir.path();
    let work = root.join("work");
    let plain = put(rig, "plain.txt", b"hello")?;
    symlink(&plain, work.join("link"))?;
    symlink(&work, root.join("work-link"))?;
    mknodat(CWD, work.join("fifo"), FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    fs::create_dir(work.join("folder"))?;
    File::create(work.join("sparse"))?.set_len(SPARSE_BYTES)?;
    File::create(work.join("over"))?.set_len(CAP + 1)?;
    linkat(CWD, root.join("agent.key"), CWD, work.join("key-link"), AtFlags::empty())?;
    fs::write(root.join("scan-state/inner"), "state")?;
    let under = |name: &str| root.join(name).display().to_string();
    Ok(vec![
        (under("work/link"), "path_has_symlink"),
        (under("work-link/plain.txt"), "path_has_symlink"),
        (under("work/fifo"), "not_regular"),
        (under("work/folder"), "directory_not_supported"),
        (under("work/sparse"), "too_large"),
        (under("work/over"), "too_large"),
        (under("work/absent"), "no_such_file"),
        (under("work/plain.txt/below"), "not_a_directory"),
        (under("agent.key"), "protected_path"),
        (under("work/key-link"), "protected_path"),
        (under("scan-state/inner"), "protected_path"),
        ("/proc/self/mem".to_owned(), "unsupported_filesystem"),
        ("C:\\Users\\a.exe".to_owned(), "unsupported_path_form"),
        ("relative/name".to_owned(), "unsupported_path_form"),
    ])
}


#[tokio::test]
async fn every_refused_file_has_its_word_and_never_opens_a_connection() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let listener = listen(&socket_of(&rig))?;
    listener.set_nonblocking(true)?;
    for (path, word) in refusal_cases(&rig)? {
        assert_eq!(scan_reason(&rig, &path).await?, format!("failure/{word}"), "{path}");
        let record = last_record(&rig)?;
        assert_eq!(text_at(&record, "/parameters/reason"), word);
        assert_eq!(text_at(&record, "/parameters/path"), path);
        assert_eq!(text_at(&record, "/note"), "-");
    }
    assert!(matches!(listener.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock));
    Ok(())
}


#[tokio::test]
async fn a_refusal_keeps_the_errno_and_the_filesystem_in_the_audit() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let absent = rig.dir.path().join("work/absent").display().to_string();
    scan_reason(&rig, &absent).await?;
    let code = Errno::NOENT.raw_os_error().to_string();
    assert_eq!(text_at(&last_record(&rig)?, "/parameters/errno"), code);
    scan_reason(&rig, "/proc/self/mem").await?;
    assert_eq!(text_at(&last_record(&rig)?, "/parameters/fs_type"), "proc");
    let magic = refused(&Fault {
        magic: Some(SECOND),
        ..fault("failed")
    });
    assert_eq!(magic.details, vec![("fs_magic", "2".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_file_of_exactly_the_limit_is_scanned() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    with_settings(&rig, |current| ClamavSettings {
        max_scan_bytes: b"hello".len() as u64,
        ..current
    });
    let _received = replying(listen(&socket_of(&rig))?, OK_REPLY);
    assert_eq!(scan_reason(&rig, &path).await?, "success/ok");
    Ok(())
}


#[tokio::test]
async fn a_disabled_scan_touches_no_socket_and_the_live_setting_decides_each_order() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    with_settings(&rig, |current| ClamavSettings { enabled: false, ..current });
    let received = replying(listen(&socket_of(&rig))?, OK_REPLY);
    assert_eq!(scan_reason(&rig, &path).await?, "failure/av_disabled");
    assert!(received.try_recv().is_err());
    assert_eq!(scan_reason(&rig, "relative/name").await?, "failure/av_disabled");
    with_settings(&rig, |current| ClamavSettings { enabled: true, ..current });
    assert_eq!(scan_reason(&rig, &path).await?, "success/ok");
    assert_eq!(received.recv_timeout(HANG_GUARD)?, b"hello");
    Ok(())
}


fn swap_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        unlinkat(parent, name, AtFlags::empty())
            .and_then(|()| renameat(parent, "other", parent, name))
            .inspect_err(|error| tracing::warn!(%error, "swap failed"))
            .ok();
    }
}


fn link_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        unlinkat(parent, name, AtFlags::empty())
            .and_then(|()| symlinkat("other", parent, name))
            .inspect_err(|error| tracing::warn!(%error, "swap failed"))
            .ok();
    }
}


fn grow_leaf(step: Step, parent: &OwnedFd, name: &str) {
    if step == Step::AfterPin {
        openat(parent, name, OFlags::WRONLY, Mode::empty())
            .and_then(|file| rustix::fs::ftruncate(&file, CAP + 1))
            .inspect_err(|error| tracing::warn!(%error, "growth failed"))
            .ok();
    }
}


fn no_openat2(_parent: &OwnedFd, _name: &str) -> rustix::io::Result<OwnedFd> {
    Err(Errno::NOSYS)
}


const EXPIRED_MARKER: &str = "expired";


/// Leaves a marker beside the leaf, which the clock of the rig reads as the deadline passed during the open.
fn expire_leaf(step: Step, parent: &OwnedFd, _name: &str) {
    if step == Step::AfterPin {
        openat(parent, EXPIRED_MARKER, OFlags::CREATE | OFlags::WRONLY, Mode::RUSR)
            .inspect_err(|error| tracing::warn!(%error, "marker failed"))
            .ok();
    }
}


#[tokio::test]
async fn the_total_deadline_counts_the_time_spent_before_the_stream() -> TestResult {
    let _logging = scoped_logging();
    for (spent, wanted) in [(DEADLINE_MILLIS, "failure/timeout"), (DEADLINE_MILLIS - 1, "success/ok")] {
        let rig = rig_with(|env, root| {
            let marker = root.join("work").join(EXPIRED_MARKER);
            AvScanEnv {
                clock: Box::new(move || if marker.exists() { spent } else { 0 }),
                files: QuarantineEnv {
                    step: expire_leaf,
                    ..env.files.clone()
                },
                ..env
            }
        })?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let _received = replying(listen(&socket_of(&rig))?, OK_REPLY);
        assert_eq!(scan_reason(&rig, &path).await?, wanted);
    }
    Ok(())
}


#[tokio::test]
async fn a_name_swapped_or_a_file_grown_after_the_pin_is_never_scanned() -> TestResult {
    let _logging = scoped_logging();
    let swaps: Vec<(QuarantineEnvChange, &str)> = vec![
        (|files| QuarantineEnv { step: grow_leaf, ..files }, "failure/too_large"),
        (|files| QuarantineEnv { step: swap_leaf, ..files }, "failure/changed"),
        (|files| QuarantineEnv { step: link_leaf, ..files }, "failure/path_has_symlink"),
        (
            |files| QuarantineEnv {
                open_leaf: no_openat2,
                ..files
            },
            "failure/openat2_unsupported",
        ),
    ];
    for (change, wanted) in swaps {
        let rig = rig_with(|env, _root| AvScanEnv {
            files: change(env.files.clone()),
            ..env
        })?;
        put(&rig, "other", b"other")?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let received = replying(listen(&socket_of(&rig))?, OK_REPLY);
        assert_eq!(scan_reason(&rig, &path).await?, wanted);
        assert!(received.try_recv().is_err());
    }
    Ok(())
}


#[test]
fn the_leaf_facts_refuse_another_device_a_protected_file_and_a_size_over_the_limit() -> TestResult {
    let file = tempfile::tempfile()?;
    let stat = rustix::fs::fstat(&file)?;
    let id = (stat.st_dev, stat.st_ino);
    let word = |device, protected: &[(u64, u64)]| judge_scan_leaf(&stat, device, protected, 0).map_err(|failed| failed.word);
    assert_eq!(word(stat.st_dev, &[]), Ok(0));
    assert_eq!(word(stat.st_dev + 1, &[]), Err("mount_point"));
    assert_eq!(word(stat.st_dev, &[id]), Err("protected_path"));
    file.set_len(1)?;
    let grown = rustix::fs::fstat(&file)?;
    let over = judge_scan_leaf(&grown, stat.st_dev, &[], 0).map_err(|failed| failed.word);
    assert_eq!(over, Err("too_large"));
    Ok(())
}


#[test]
fn only_a_directory_refused_as_not_regular_is_named_a_directory() -> TestResult {
    let dir = tempfile::tempdir()?;
    let folder = OwnedFd::from(File::open(dir.path())?);
    fs::write(dir.path().join("file"), "x")?;
    let file = OwnedFd::from(File::open(dir.path().join("file"))?);
    assert_eq!(directory_fault(&folder, fault("not_regular")).word, "directory_not_supported");
    assert_eq!(directory_fault(&folder, fault("mount_point")).word, "mount_point");
    assert_eq!(directory_fault(&file, fault("not_regular")).word, "not_regular");
    Ok(())
}


/// A peer that lets the scan fill its socket, changes the file, then reads on.
fn changing(listener: UnixListener, change: impl Fn() -> std::io::Result<()> + Send + 'static) {
    serve(listener, move |mut stream| {
        stream.read_exact(&mut [0; 1])?;
        change()?;
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).map(|_count| ())
    });
}


#[tokio::test]
async fn a_file_that_grows_or_shrinks_while_it_is_sent_is_changed() -> TestResult {
    let _logging = scoped_logging();
    for grows in [true, false] {
        let rig = rig()?;
        let path = put(&rig, "large.bin", &vec![b'a'; LARGE_FILE])?;
        let target = path.clone();
        changing(listen(&socket_of(&rig))?, move || {
            let mut file = OpenOptions::new().append(true).open(&target)?;
            if grows {
                file.write_all(b"more")
            } else {
                file.set_len(1)
            }
        });
        assert_eq!(scan_reason(&rig, &path).await?, "failure/changed");
        assert!(detections(&rig)?.is_empty());
    }
    Ok(())
}


fn foreign_peer(_stream: &UnixStream) -> std::io::Result<u32> {
    Ok(FOREIGN_UID)
}


fn unknown_peer(_stream: &UnixStream) -> std::io::Result<u32> {
    Err(std::io::Error::other("no credentials"))
}


/// The bytes one connection gave before it ended.
fn listening_only(listener: UnixListener) -> Receiver<Vec<u8>> {
    let (sender, received) = channel();
    serve(listener, move |mut stream| {
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes)?;
        sender.send(bytes).map_err(std::io::Error::other)
    });
    received
}


#[tokio::test]
async fn a_peer_of_another_account_receives_no_byte() -> TestResult {
    let _logging = scoped_logging();
    let peers: Vec<(PeerUidFn, &str)> = vec![
        (foreign_peer, "failure/clamd_socket_untrusted"),
        (unknown_peer, "failure/clamd_socket_untrusted"),
    ];
    for (peer, wanted) in peers {
        let rig = rig_with(|env, _root| AvScanEnv { peer, ..env })?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let received = listening_only(listen(&socket_of(&rig))?);
        assert_eq!(scan_reason(&rig, &path).await?, wanted);
        assert!(received.recv_timeout(HANG_GUARD)?.is_empty());
    }
    Ok(())
}


#[test]
fn the_production_peer_is_the_uid_the_kernel_recorded() -> TestResult {
    let (left, _right) = UnixStream::pair()?;
    assert_eq!(peer_uid(&left)?, geteuid().as_raw());
    let rig = rig()?;
    assert!(std::ptr::fn_addr_eq(rig.env.peer, peer_uid as PeerUidFn));
    Ok(())
}


#[test]
fn a_peer_under_another_account_is_read_as_that_account_and_never_as_root() -> TestResult {
    let name = format!("ostyr-av-peer-{}", std::process::id());
    let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&name)?)?;
    let ended = Command::new("/usr/bin/perl")
        .args(["-MSocket", "-e", CONNECT_AND_END, &name])
        .current_dir("/")
        .uid(OTHER_UID)
        .status()?;
    assert!(ended.success());
    let (accepted, _address) = listener.accept()?;
    assert_eq!(peer_uid(&accepted)?, OTHER_UID);
    Ok(())
}


#[tokio::test]
async fn a_socket_that_is_not_closed_to_others_or_not_a_socket_is_untrusted() -> TestResult {
    let _logging = scoped_logging();
    let changes: Vec<fn(&Path) -> std::io::Result<()>> = vec![
        |run| fs::set_permissions(run.join("clamd.ctl"), Permissions::from_mode(WORLD_SOCKET_MODE)),
        |run| fs::set_permissions(run, Permissions::from_mode(GROUP_WRITE_DIRECTORY)),
        |run| fs::rename(run.join("clamd.ctl"), run.join("real")).and_then(|()| symlink("real", run.join("clamd.ctl"))),
        |run| fs::remove_file(run.join("clamd.ctl")).and_then(|()| fs::write(run.join("clamd.ctl"), "x")),
        |run| {
            let moved = run.with_file_name("moved");
            fs::rename(run, &moved).and_then(|()| symlink(&moved, run))
        },
    ];
    for change in changes {
        let rig = rig()?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let received = replying(listen(&socket_of(&rig))?, OK_REPLY);
        change(&rig.dir.path().join("run"))?;
        assert_eq!(scan_reason(&rig, &path).await?, "failure/clamd_socket_untrusted");
        assert!(received.try_recv().is_err());
    }
    Ok(())
}


#[test]
fn a_socket_belongs_to_root_or_to_the_clamav_account() -> TestResult {
    let dir = tempfile::tempdir()?;
    let _listener = listen(&dir.path().join("s"))?;
    let stat = rustix::fs::stat(dir.path().join("s"))?;
    let owned_by = |uid: u32| {
        let mut owned = stat;
        owned.st_uid = uid;
        owned
    };
    assert!(judge_socket(&owned_by(FOREIGN_UID), FOREIGN_UID).is_ok());
    assert!(judge_socket(&owned_by(0), FOREIGN_UID).is_ok());
    let other = judge_socket(&owned_by(FOREIGN_UID), CLAMAV_UID).map_err(|failed| failed.word);
    assert_eq!(other, Err("clamd_socket_untrusted"));
    Ok(())
}


#[tokio::test]
async fn an_absent_or_silent_clamd_is_unavailable() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    assert_eq!(scan_reason(&rig, &path).await?, "failure/clamd_unavailable");
    drop(listen(&socket_of(&rig))?);
    assert_eq!(scan_reason(&rig, &path).await?, "failure/clamd_unavailable");
    let refusal = Errno::CONNREFUSED.raw_os_error().to_string();
    assert_eq!(text_at(&last_record(&rig)?, "/parameters/errno"), refusal);
    with_settings(&rig, |current| ClamavSettings {
        socket: PathBuf::from("/nonexistent-ostyr-clamav/clamd.ctl"),
        ..current
    });
    assert_eq!(scan_reason(&rig, &path).await?, "failure/clamd_unavailable");
    with_settings(&rig, |current| ClamavSettings {
        socket: PathBuf::from("/"),
        ..current
    });
    assert_eq!(scan_reason(&rig, &path).await?, "failure/clamd_socket_untrusted");
    Ok(())
}


#[test]
fn a_full_backlog_ends_the_connect() -> TestResult {
    let dir = tempfile::tempdir()?;
    let listener = listen(&dir.path().join("s"))?;
    rustix::net::listen(&listener, 0)?;
    let parent = OwnedFd::from(File::open(dir.path())?);
    let pinned = pin(&parent, "s")?;
    let queued = dial(&pinned)?;
    assert_eq!(queued.write_timeout()?, Some(Duration::from_secs(CONNECT_WAIT_SECONDS)));
    assert_eq!(dial(&pinned).map(|_stream| ()), Err(Errno::AGAIN));
    Ok(())
}


#[test]
fn a_directory_that_is_not_there_is_an_absent_clamd_and_any_other_refusal_is_not() -> TestResult {
    let word = |error| directory_refusal(error).word;
    assert_eq!(word(TrustedDirError::Io(ErrorKind::NotFound.into())), "clamd_unavailable");
    assert_eq!(word(TrustedDirError::Io(ErrorKind::PermissionDenied.into())), "clamd_socket_untrusted");
    assert_eq!(word(TrustedDirError::Refused("text")), "clamd_socket_untrusted");
    Ok(())
}


#[test]
fn the_clamav_account_comes_from_the_database_and_a_bad_one_trusts_nobody() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("passwd");
    fs::write(&path, format!("root:x:0:0::/root:/bin/sh\nclamav:x:{CLAMAV_UID}:113::/v:/bin/false\n"))?;
    assert_eq!(clamav_uid(&path).map_err(|failed| failed.word), Ok(CLAMAV_UID));
    fs::write(&path, "root:x:0:0::/root:/bin/sh\n")?;
    assert_eq!(clamav_uid(&path).map_err(|failed| failed.word), Ok(0));
    fs::write(&path, "clamav:x:-1:0::/v:/bin/false\n")?;
    let logged = captured_logs(|| {
        assert_eq!(clamav_uid(&path).map_err(|failed| failed.word), Err("clamd_socket_untrusted"));
    })?;
    assert!(logged.contains("clamd not trusted"));
    let absent = clamav_uid(&dir.path().join("absent")).map_err(|failed| failed.word);
    assert_eq!(absent, Err("clamd_socket_untrusted"));
    Ok(())
}


/// Advances the clock past the deadline, then waits for the scan to close the connection.
fn expire(ticks: &AtomicU64, stream: &mut UnixStream) -> std::io::Result<()> {
    ticks.store(DEADLINE_MILLIS, Ordering::SeqCst);
    let mut rest = Vec::new();
    stream.set_read_timeout(Some(HANG_GUARD))?;
    stream.read_to_end(&mut rest).map(|_count| ())
}


#[tokio::test]
async fn a_peer_that_drips_its_reply_ends_at_the_total_deadline() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let ticks = Arc::clone(&rig.ticks);
    serve(listen(&socket_of(&rig))?, move |mut stream| {
        read_stream(&mut stream)?;
        b"stream: ".iter().try_for_each(|byte| stream.write_all(&[*byte]))?;
        expire(&ticks, &mut stream)
    });
    assert_eq!(scan_reason(&rig, &path).await?, "failure/timeout");
    Ok(())
}


#[tokio::test]
async fn a_peer_that_stops_reading_ends_at_the_total_deadline() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "large.bin", &vec![b'a'; LARGE_FILE])?;
    let ticks = Arc::clone(&rig.ticks);
    let (held, holder) = channel::<UnixStream>();
    serve(listen(&socket_of(&rig))?, move |mut stream| {
        stream.read_exact(&mut [0; 1])?;
        ticks.store(DEADLINE_MILLIS, Ordering::SeqCst);
        held.send(stream).map_err(std::io::Error::other)
    });
    assert_eq!(scan_reason(&rig, &path).await?, "failure/timeout");
    drop(holder);
    Ok(())
}


#[tokio::test]
async fn a_stop_cuts_the_scan_in_flight_and_its_outcome_is_written() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let (entered, _release) = holding(listen(&socket_of(&rig))?);
    send_scan(&rig, FIRST, &path).await;
    entered.recv_timeout(HANG_GUARD)?;
    end_av_scan(&rig.env, true).await;
    assert!(slot_freed(&rig.env.slot));
    assert_eq!(reasons(&rig)?, ["failure/interrupted"]);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_end_of_the_agent_waits_for_a_bounded_time_and_does_not_cut_without_a_stop() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    end_av_scan(&rig.env, false).await;
    assert!(!rig.env.stop.load(Ordering::SeqCst));
    rig.env.slot.store(true, Ordering::SeqCst);
    let before = tokio::time::Instant::now();
    end_av_scan(&rig.env, true).await;
    assert!(rig.env.stop.load(Ordering::SeqCst) && rig.env.slot.load(Ordering::SeqCst));
    assert_eq!(before.elapsed(), Duration::from_millis(MAX_STOP_POLLS * STOP_POLL_MILLIS));
    Ok(())
}


#[tokio::test]
async fn one_scan_runs_at_a_time_and_the_next_order_is_busy() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let (entered, release) = holding(listen(&socket_of(&rig))?);
    send_scan(&rig, FIRST, &path).await;
    entered.recv_timeout(HANG_GUARD)?;
    send_scan(&rig, SECOND, &path).await;
    assert_eq!(reasons(&rig)?, ["failure/scan_busy"]);
    assert_eq!(text_at(&last_record(&rig)?, "/target"), "sequence 2");
    release.send(())?;
    assert!(slot_freed(&rig.env.slot));
    release.send(())?;
    send_scan(&rig, THIRD, &path).await;
    assert!(slot_freed(&rig.env.slot));
    assert_eq!(reasons(&rig)?, ["failure/scan_busy", "success/ok", "success/ok"]);
    Ok(())
}


/// Waits, with a hang guard, for the first audit record.
fn recorded(rig: &Rig) -> bool {
    (0..SLOT_POLLS).any(|_| {
        let present = !rig.records.lock().is_empty();
        if !present {
            std::thread::sleep(Duration::from_millis(SLOT_POLL_MILLIS));
        }
        present
    })
}


#[tokio::test]
async fn the_slot_is_held_until_the_outcome_is_written() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let _received = replying(listen(&socket_of(&rig))?, OK_REPLY);
    let lock = Arc::clone(&rig.env.sink.lock);
    let writer = lock.lock();
    run_held(&rig, &path)?;
    assert!(recorded(&rig));
    let settings = rig.env.settings.load_full();
    assert_eq!(admit(&rig.env, &settings, &path).map(|_guard| ()), Err("scan_busy"));
    drop(writer);
    assert!(slot_freed(&rig.env.slot));
    assert_eq!(reasons(&rig)?, ["success/ok"]);
    Ok(())
}


/// Hands one order over without holding a lock guard across an await.
fn run_held(rig: &Rig, path: &str) -> TestResult {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                runtime.block_on(send_scan(rig, FIRST, path));
                Ok::<(), std::io::Error>(())
            })
            .join()
            .map_err(|_panic| "the order was not handed over")
    })??;
    Ok(())
}


#[tokio::test]
async fn a_detection_the_spool_cannot_take_is_named_and_kept_in_the_audit() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "sample.bin", b"bad")?;
    let _received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    rig.env.sink.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: SMALL_SPOOL,
        ..SourceSettings::default()
    }));
    let filler = format!("{{\"filler\":\"{}\"}}\n", "x".repeat(usize::try_from(SMALL_SPOOL / SECOND)?));
    fs::write(&rig.env.sink.spool, filler)?;
    assert_eq!(scan_reason(&rig, &path).await?, "failure/spool_full");
    assert!(detections(&rig)?.is_empty());
    let record = last_record(&rig)?;
    assert_eq!(text_at(&record, "/parameters/reason"), "spool_full");
    assert!(text_at(&record, "/note").starts_with("threat_found signature=Lab.Test-1 sha256="));
    Ok(())
}


#[tokio::test]
async fn a_spool_that_cannot_be_written_is_named_in_the_audit_and_counted() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(|env, root| {
        let sink = OutcomeSink {
            spool: root.join("absent/events"),
            ..same_sink(&env.sink)
        };
        AvScanEnv { sink: Arc::new(sink), ..env }
    })?;
    let path = put(&rig, "sample.bin", b"bad")?;
    let _received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    send_scan(&rig, FIRST, &path).await;
    assert!(slot_freed(&rig.env.slot));
    assert_eq!(text_at(&last_record(&rig)?, "/parameters/reason"), "append_failed");
    assert_eq!(rig.env.sink.failed.load(Ordering::SeqCst), 1);
    Ok(())
}


fn refusing_scan_thread(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == AV_SCAN_THREAD {
        Err(ErrorKind::WouldBlock.into())
    } else {
        agent_channel::blocking::spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_refused_scan_thread_is_named_and_frees_the_slot() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(|env, _root| {
        let sink = OutcomeSink {
            spawn: refusing_scan_thread,
            ..same_sink(&env.sink)
        };
        AvScanEnv { sink: Arc::new(sink), ..env }
    })?;
    let path = put(&rig, "plain.txt", b"hello")?;
    assert_eq!(scan_reason(&rig, &path).await?, "failure/worker_unavailable");
    Ok(())
}


#[test]
fn the_watch_ends_on_a_stop_at_the_deadline_at_the_end_of_the_scan_and_on_a_clock_that_never_moves() -> TestResult {
    assert_eq!(cut_reason(true, 0, 1), Some("interrupted"));
    assert_eq!(cut_reason(false, 0, 1), None);
    assert_eq!(cut_reason(false, 1, 1), Some("timeout"));
    let rig = rig()?;
    let (running, done) = channel::<()>();
    assert_eq!(watch(&rig.env, 0, SHORT_DEADLINE, &done), Some("timeout"));
    drop(running);
    assert_eq!(watch(&rig.env, 0, DEADLINE_MILLIS, &done), None);
    Ok(())
}


#[test]
fn a_watch_on_a_clock_that_never_moves_looks_once_a_slice_and_then_ends() -> TestResult {
    let looks = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&looks);
    let rig = rig_with(|env, _root| AvScanEnv {
        clock: Box::new(move || {
            let earlier = counted.fetch_add(1, Ordering::SeqCst);
            if earlier > SHORT_DEADLINE / WATCH_SLICE_MILLIS {
                SHORT_DEADLINE
            } else {
                0
            }
        }),
        ..env
    })?;
    let (_running, done) = channel::<()>();
    assert_eq!(watch(&rig.env, 0, SHORT_DEADLINE, &done), Some("timeout"));
    assert_eq!(looks.load(Ordering::SeqCst), SHORT_DEADLINE / WATCH_SLICE_MILLIS + 1);
    Ok(())
}


#[test]
fn a_refused_watch_thread_and_a_connection_that_cannot_be_shut_are_named() -> TestResult {
    assert_eq!(watch_refused(ErrorKind::WouldBlock.into()).word, "worker_unavailable");
    let no_socket = UnixStream::from(OwnedFd::from(tempfile::tempfile()?));
    let logged = captured_logs(|| assert_eq!(cut_connection(&no_socket, Some("timeout")), Some("timeout")))?;
    assert!(logged.contains("clamd connection already closed"));
    let (left, mut right) = UnixStream::pair()?;
    assert_eq!(cut_connection(&left, None), None);
    (&left).write_all(b"x")?;
    left.set_read_timeout(Some(HANG_GUARD))?;
    right.set_read_timeout(Some(HANG_GUARD))?;
    assert_eq!(cut_connection(&left, Some("interrupted")), Some("interrupted"));
    assert_eq!((&left).read(&mut [0; 1])?, 0);
    let mut rest = Vec::new();
    right.read_to_end(&mut rest)?;
    assert_eq!(rest, b"x");
    Ok(())
}


#[test]
fn a_detection_stands_when_the_scan_was_cut_and_nothing_else_does() -> TestResult {
    let found = ScanVerdict::Found(TEST_NAME.to_owned());
    let failed = ScanVerdict::Error(ClamdError::Clamd);
    let cut = Some("timeout");
    assert_eq!(verdict_result(&found, None), Err("threat_found"));
    assert_eq!(verdict_result(&found, cut), Err("threat_found"));
    assert_eq!(verdict_result(&ScanVerdict::Clean, None), Ok(()));
    assert_eq!(verdict_result(&ScanVerdict::Clean, cut), Err("timeout"));
    assert_eq!(verdict_result(&ScanVerdict::Incomplete("MaxFiles"), None), Err("scan_incomplete"));
    assert_eq!(verdict_result(&ScanVerdict::Incomplete("MaxFiles"), cut), Err("timeout"));
    assert_eq!(verdict_result(&failed, None), Err("failed"));
    assert_eq!(verdict_result(&failed, cut), Err("timeout"));
    Ok(())
}


#[test]
fn every_failure_of_the_exchange_has_its_word() -> TestResult {
    let words = [
        (ClamdError::TooLarge, "too_large"),
        (ClamdError::SizeLimit, "too_large"),
        (ClamdError::SizeChanged, "changed"),
        (ClamdError::Source(ErrorKind::Other), "io_failed"),
        (ClamdError::Write(ErrorKind::WouldBlock), "timeout"),
        (ClamdError::Read(ErrorKind::TimedOut), "timeout"),
        (ClamdError::Write(ErrorKind::BrokenPipe), "failed"),
        (ClamdError::Read(ErrorKind::ConnectionReset), "failed"),
        (ClamdError::ReplyTooLong, "failed"),
        (ClamdError::ReplyCut, "failed"),
        (ClamdError::Clamd, "failed"),
        (ClamdError::Unrecognised, "failed"),
        (ClamdError::UnreadableDate, "failed"),
    ];
    assert!(words.iter().all(|(error, word)| error_word(*error) == *word));
    assert!(words.iter().all(|(_, word)| agent_channel::outcome::valid_reason(word)));
    Ok(())
}


#[test]
fn a_connection_carries_the_deadline_on_each_call() -> TestResult {
    let rig = rig()?;
    let _listener = listen(&socket_of(&rig))?;
    let stream = connect_clamd(&rig.env, &rig.env.settings.load())?;
    assert!(fcntl_getfd(&stream)?.contains(FdFlags::CLOEXEC));
    let wanted = Some(Duration::from_secs(DEADLINE_SECONDS));
    assert_eq!(stream.read_timeout()?, wanted);
    assert_eq!(stream.write_timeout()?, wanted);
    Ok(())
}


#[test]
fn neither_the_path_nor_the_signature_reaches_a_log() -> TestResult {
    let rig = rig()?;
    let path = put(&rig, "secret-name.bin", b"bad")?;
    let _received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    let settings = rig.env.settings.load_full();
    let logged = captured_logs(|| run_scan_order(&rig.env, &settings, &order(FIRST, &path)))?;
    assert!(logged.contains("av_scan settled") && logged.contains("threat_found"), "{logged}");
    assert!(!logged.contains("secret-name") && !logged.contains(TEST_NAME), "{logged}");
    Ok(())
}


#[test]
fn the_production_open_never_follows_a_link_nor_leaves_the_directory() -> TestResult {
    let rig = rig()?;
    let path = put(&rig, "plain.txt", b"hello")?;
    symlink(&path, rig.dir.path().join("work/link"))?;
    let parent = OwnedFd::from(File::open(rig.dir.path().join("work"))?);
    assert!(matches!((rig.env.files.open_leaf)(&parent, "link"), Err(Errno::LOOP)));
    assert!(matches!((rig.env.files.open_leaf)(&parent, "../agent.key"), Err(Errno::XDEV)));
    assert!(openat(&parent, "../agent.key", OFlags::RDONLY, Mode::empty()).is_ok());
    Ok(())
}


#[test]
fn an_agent_that_ends_on_a_held_slot_says_so() -> TestResult {
    let rig = rig()?;
    rig.env.slot.store(true, Ordering::SeqCst);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build()?;
    let logged = captured_logs(|| runtime.block_on(end_av_scan(&rig.env, true)))?;
    assert!(logged.contains("av_scan still running at the end of the agent"), "{logged}");
    Ok(())
}


#[test]
fn the_names_waits_and_words_of_a_scan_are_fixed() -> TestResult {
    assert_eq!((AV_SCAN_THREAD, AV_WATCH_THREAD), ("av-scan", "av-scan-watch"));
    assert_eq!(WATCH_SLICE_MILLIS, WATCH_PERIOD_MILLIS);
    assert_eq!(MAX_STOP_POLLS * STOP_POLL_MILLIS, STOP_WAIT_MILLIS);
    assert_eq!(NO_THREAT_TEXT, NO_THREAT_WORDING);
    Ok(())
}


/// Empties the spool but for one line of `bytes` bytes.
fn fill_spool(rig: &Rig, bytes: u64) -> TestResult {
    let around = "{\"filler\":\"\"}\n".len();
    let filler = "x".repeat(usize::try_from(bytes)?.saturating_sub(around));
    fs::write(&rig.env.sink.spool, format!("{{\"filler\":\"{filler}\"}}\n"))?;
    Ok(())
}


#[tokio::test]
async fn a_detection_may_fill_exactly_one_half_of_the_spool() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig()?;
    let path = put(&rig, "sample.bin", b"bad")?;
    let _received = replying(listen(&socket_of(&rig))?, FOUND_REPLY);
    rig.env.sink.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: SPOOL_LIMIT,
        ..SourceSettings::default()
    }));
    assert_eq!(scan_reason(&rig, &path).await?, "failure/threat_found");
    let text = fs::read_to_string(&rig.env.sink.spool)?;
    let line = text.lines().find(|line| line.contains("ostyr.clamav")).ok_or("no event")?;
    let taken = u64::try_from(line.len())? + 1;
    fill_spool(&rig, HALF_SPOOL - taken - LINE_SLACK)?;
    assert_eq!(scan_reason(&rig, &path).await?, "failure/threat_found");
    assert_eq!(detections(&rig)?.len(), 1);
    fill_spool(&rig, HALF_SPOOL - taken + LINE_SLACK)?;
    assert_eq!(scan_reason(&rig, &path).await?, "failure/spool_full");
    assert!(detections(&rig)?.is_empty());
    Ok(())
}


fn clamav_peer(_stream: &UnixStream) -> std::io::Result<u32> {
    Ok(CLAMAV_UID)
}


fn root_peer(_stream: &UnixStream) -> std::io::Result<u32> {
    Ok(0)
}


/// Gives the files back to root at the end, so that the temporary directory can be removed.
struct GivenAway(Vec<PathBuf>);


impl Drop for GivenAway {
    fn drop(&mut self) {
        self.0.iter().for_each(|path| {
            chown(path, Some(0), None)
                .inspect_err(|error| tracing::warn!(%error, "owner not restored"))
                .ok();
        });
    }
}


#[tokio::test]
async fn the_clamav_account_is_trusted_as_owner_and_peer_beside_root_and_no_third_one() -> TestResult {
    let _logging = scoped_logging();
    let cases: Vec<(u32, u32, PeerUidFn, &str)> = vec![
        (CLAMAV_UID, CLAMAV_UID, clamav_peer, "success/ok"),
        (CLAMAV_UID, 0, root_peer, "success/ok"),
        (0, CLAMAV_UID, root_peer, "success/ok"),
        (0, 0, clamav_peer, "success/ok"),
        (FOREIGN_UID, 0, root_peer, "failure/clamd_socket_untrusted"),
        (0, FOREIGN_UID, root_peer, "failure/clamd_socket_untrusted"),
        (0, 0, foreign_peer, "failure/clamd_socket_untrusted"),
    ];
    for (directory_owner, socket_owner, peer, wanted) in cases {
        let rig = rig_with(|env, _root| AvScanEnv { peer, ..env })?;
        fs::write(
            &rig.env.passwd,
            format!("root:x:0:0:root:/root:/bin/sh\nclamav:x:{CLAMAV_UID}:{CLAMAV_UID}::/var/lib/clamav:/bin/false\n"),
        )?;
        let path = put(&rig, "plain.txt", b"hello")?;
        let _received = replying(listen(&socket_of(&rig))?, OK_REPLY);
        let run = rig.dir.path().join("run");
        let _given = GivenAway(vec![run.clone(), socket_of(&rig)]);
        chown(socket_of(&rig), Some(socket_owner), None)?;
        chown(&run, Some(directory_owner), None)?;
        assert_eq!(
            scan_reason(&rig, &path).await?,
            wanted,
            "directory {directory_owner}, socket {socket_owner}"
        );
    }
    Ok(())
}


fn gate_path() -> PathBuf {
    std::env::temp_dir().join(format!("{GATE_PREFIX}{}", std::process::id()))
}


/// Polls, with a hang guard, until `ready` says yes.
fn waited(ready: impl Fn() -> bool) -> bool {
    (0..SLOT_POLLS).any(|_| {
        let done = ready();
        if !done {
            std::thread::sleep(Duration::from_millis(SLOT_POLL_MILLIS));
        }
        done
    })
}


/// Holds the scan thread back until the gate file exists.
fn gated_spawn(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
    if name == AV_SCAN_THREAD {
        let gated = Box::new(move || {
            let opened = waited(|| gate_path().exists());
            tracing::info!(opened, "scan thread let go");
            job();
        });
        agent_channel::blocking::spawn_named(name, gated)
    } else {
        agent_channel::blocking::spawn_named(name, job)
    }
}


#[tokio::test]
async fn a_reload_between_the_order_and_the_scan_leaves_the_orders_settings_in_force() -> TestResult {
    let _logging = scoped_logging();
    let rig = rig_with(|env, _root| {
        let sink = OutcomeSink {
            spawn: gated_spawn,
            ..same_sink(&env.sink)
        };
        AvScanEnv { sink: Arc::new(sink), ..env }
    })?;
    let path = put(&rig, "plain.txt", b"hello")?;
    let _received = replying(listen(&socket_of(&rig))?, OK_REPLY);
    send_scan(&rig, FIRST, &path).await;
    with_settings(&rig, |current| ClamavSettings {
        max_scan_bytes: 1,
        ..current
    });
    File::create(gate_path())?;
    let freed = slot_freed(&rig.env.slot);
    fs::remove_file(gate_path())?;
    assert!(freed);
    assert_eq!(reasons(&rig)?, ["success/ok"]);
    Ok(())
}


/// True once the thread called `name` sleeps in the unix socket code of the kernel.
fn blocked_in_unix(name: &str) -> bool {
    fs::read_dir("/proc/self/task").is_ok_and(|tasks| {
        tasks.filter_map(Result::ok).any(|task| {
            let is_named = fs::read_to_string(task.path().join("comm")).is_ok_and(|comm| comm.trim_end() == name);
            is_named && fs::read_to_string(task.path().join("wchan")).is_ok_and(|wchan| wchan.starts_with("unix_"))
        })
    })
}


#[test]
fn a_socket_swapped_after_its_judgement_is_never_connected_to() -> TestResult {
    let rig = rig()?;
    let original = listen(&socket_of(&rig))?;
    rustix::net::listen(&original, 0)?;
    let _queued = UnixStream::connect(socket_of(&rig))?;
    let env = Arc::clone(&rig.env);
    let scan = std::thread::Builder::new()
        .name(SWAP_THREAD.to_owned())
        .spawn(move || connect_clamd(&env, &env.settings.load()))?;
    let held = waited(|| blocked_in_unix(SWAP_THREAD));
    fs::rename(socket_of(&rig), rig.dir.path().join("run/moved"))?;
    let impostor = listen(&socket_of(&rig))?;
    let _first = original.accept()?;
    let connected = scan.join().map_err(|_panic| "the connection thread ended badly")?;
    assert!(held);
    assert!(connected.is_ok());
    original.set_nonblocking(true)?;
    impostor.set_nonblocking(true)?;
    assert!(original.accept().is_ok());
    assert!(matches!(impostor.accept(), Err(error) if error.kind() == ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn the_production_clock_moves() -> TestResult {
    let dir = tempfile::tempdir()?;
    let env = production_env(dir.path())?;
    let before = (env.clock)();
    std::thread::sleep(Duration::from_millis(CLOCK_STEP_MILLIS));
    assert!((env.clock)() > before);
    Ok(())
}
