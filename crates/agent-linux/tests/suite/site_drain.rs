use crate::support::{captured_logs, fill_lane, fill_the_others, hold_spool, scoped_logging, waiting_text};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::types::{PauseFn, PauseFuture};
use agent_linux::cursor::{open_state_dir, write_cursor};
use agent_linux::error::SourceError;
use agent_linux::exec_events::{deliver, exec_cap, Delivery, ExecSink};
use agent_linux::file_document::DocumentWindows;
use agent_linux::file_events::{deliver_file, FileDelivery, OwnProcess};
use agent_linux::file_group::FileGroups;
use agent_linux::lanes::collector_lane;
use agent_linux::model::{Cursor, SourceSettings, StateDir, MAX_SPOOL_BYTES_CEILING};
use agent_linux::site_drain::{
    account_fault, collector_budget, cursor_path, directory_fault, events_fault, kind_directory_fault, kind_order, production_site_config,
    reason_word, resolve_accounts, resume_offset, run_site_drain, settle_outbox, site_pass, tail_state, truncate_locked, SiteConfig, SiteEnv,
    SiteMemory, Stage, Tail, KINDS, MAX_COLLECTOR_LINES_PER_PASS, MAX_OUTBOX_BYTES,
};
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use core_export::collector_line::CollectorLineError;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::{ExecRecord, FileRecord, FilenameStatus};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{tempdir, TempDir};


const AGENT_UID: u32 = 4242;


const RESERVED_UID: u32 = 99_999;


const OWNER_ONLY: u32 = 0o700;


const ACCOUNT: u32 = 2;


const OTHER: u32 = 1;


const THREE_KINDS: usize = 3;


const FOUR_KINDS: usize = 4;


const FIVE_KINDS: usize = 5;


const SIX_KINDS: usize = 6;


const LINKS: u64 = 2;


const GROUP_READABLE: u32 = 0o750;


const FILE_MODE: u32 = 0o600;


const GROUP_WRITE: u32 = 0o620;


const GROUP_READABLE_FILE: u32 = 0o640;


const SMALL_OFFSET: u64 = 5;


const EVERYONE: u32 = 0o777;


const TWO_LINES: usize = 2;


const HOOK_COUNT: usize = 3;


const WORLD_READABLE: u32 = 0o755;


const GROUP_WRITABLE: u32 = 0o664;


const LINE_LIMIT: usize = 1_000_000;


const SMALL_LINE_LIMIT: usize = 100;


const LONG_LINE_BYTES: usize = 300_000;


const BIG_MESSAGE_BYTES: usize = 60_000;


const SPARSE_TERABYTE: u64 = 1 << 40;


const LABEL_COUNT: usize = 200;


const FEW_POLLS: u64 = 2;


const FLOOD_LINES: u64 = MAX_COLLECTOR_LINES_PER_PASS + 5;


const ROOMY_BUDGET: u64 = 1_000_000;


const FOREIGN_OFFSET: u64 = 999;


const COLLECTOR_DIVISOR: u64 = 32;


const TWO_PRODUCERS: u64 = 2;


const ONE_LINE_SLACK: u64 = 100;


const SIXTY_FOUR_MIB: u64 = 67_108_864;


const TWO_MIB: u64 = 2_097_152;


const ONE_MIB: u64 = 1_048_576;


const MAX_PASSES: u64 = 64;


const ROOM_LINES: u64 = 2_000;


const ROOM_FACTOR: u64 = 4;


const FLOOD_LINES_FOR_PRIORITY: u64 = 2_000;


const PRODUCER_BATCH: usize = 10;


const FIRST_PID: u32 = 100;


const OWN_PID: u32 = 1_000_000;


const SECOND_NANOS: u64 = 1_000_000_000;


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const OPEN_TO_OTHERS_DIRECTORY: u32 = 0o705;


const OTHERS_WRITABLE_FILE: u32 = 0o606;


const GROUP_WRITABLE_DIRECTORY: u32 = 0o775;


const OTHERS_WRITABLE_DIRECTORY: u32 = 0o757;


const FILLER_BYTES: u64 = 3_145_728;


pub struct Rig {
    pub dir: TempDir,
    pub env: SiteEnv,
    pub owner: u32,
}


pub fn root_of(dir: &Path) -> PathBuf {
    dir.join("site")
}


pub fn events_of(dir: &Path, kind: &str) -> PathBuf {
    root_of(dir).join(kind).join("outbox").join("events")
}


pub fn passwd_text(entries: &[(&str, u32)]) -> String {
    entries
        .iter()
        .map(|(kind, uid)| format!("ostyr-site-{kind}:x:{uid}:{uid}::/nonexistent:/usr/sbin/nologin\n"))
        .collect()
}


pub fn good(message: &str) -> String {
    format!(
        "{{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\",\"severity\":6}},\"message\":\"{message}\"}}\n"
    )
}


pub fn with_labels(count: usize) -> String {
    let labels: Vec<String> = (0..count).map(|index| format!("\"k{index}\":\"v\"")).collect();
    format!(
        "{{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\"}},\"labels\":{{{}}}}}\n",
        labels.join(",")
    )
}


pub fn no_pause() {}


pub fn rig_with(config_edit: impl FnOnce(SiteConfig) -> SiteConfig) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let root = root_of(dir.path());
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(WORLD_READABLE))?;
    let owner = fs::metadata(&root)?.uid();
    KINDS.iter().try_for_each(|site| -> io::Result<()> {
        let outbox = root.join(site.name).join("outbox");
        fs::create_dir_all(&outbox)?;
        fs::set_permissions(root.join(site.name), fs::Permissions::from_mode(OWNER_ONLY))?;
        fs::set_permissions(&outbox, fs::Permissions::from_mode(OWNER_ONLY))
    })?;
    let passwd = dir.path().join("passwd");
    fs::write(&passwd, passwd_text(&[("syslog", owner)]))?;
    let config = config_edit(SiteConfig {
        root,
        passwd,
        agent_uid: AGENT_UID,
        reserved_uid: RESERVED_UID,
        pause: no_pause,
        ..production_site_config()
    });
    let state = open_state_dir(&dir.path().join("cursor"))?;
    let env = SiteEnv {
        config,
        spool: dir.path().join("spool"),
        sending: dir.path().join("spool.sending"),
        lock: SpoolLock::default(),
        state: Arc::new(state),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        line_limit: LINE_LIMIT,
        spawn: spawn_named,
    };
    Ok(Rig { dir, env, owner })
}


pub fn rig() -> Result<Rig, Box<dyn std::error::Error>> {
    rig_with(|config| config)
}


pub fn put(rig: &Rig, kind: &str, text: &str) -> io::Result<()> {
    fs::write(events_of(rig.dir.path(), kind), text)
}


pub fn spooled(rig: &Rig) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(waiting_text(&rig.env.spool)?.lines().map(str::to_owned).collect())
}


pub fn events_len(rig: &Rig, kind: &str) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(fs::metadata(events_of(rig.dir.path(), kind))?.len())
}


pub fn pass(rig: &Rig, memory: SiteMemory) -> Result<(SiteMemory, String), Box<dyn std::error::Error>> {
    let mut outcome = None;
    let logs = captured_logs(|| outcome = Some(site_pass(&rig.env, memory)))?;
    Ok((outcome.ok_or("the pass did not run")??, logs))
}


pub fn pass_once(rig: &Rig) -> Result<String, Box<dyn std::error::Error>> {
    Ok(pass(rig, SiteMemory::default())?.1)
}


pub fn pause_fn() -> Box<PauseFn> {
    Box::new(|_| -> PauseFuture { Box::pin(async {}) })
}


#[test]
fn a_good_line_is_stamped_spooled_and_the_outbox_truncated_once_caught_up() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), 1);
    assert!(spool
        .iter()
        .all(|line| line.contains("\"ostyr_producer\":\"site-collector/syslog\"") && line.contains("hello")));
    assert_eq!(events_len(&rig, "syslog")?, 0);
    let cursor = fs::read_to_string(rig.dir.path().join("site-syslog.cursor"))?;
    assert!(cursor.contains(" 0 0"), "{cursor}");
    Ok(())
}


fn good_with_host(host: &str) -> String {
    format!(
        "{{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\",\"severity\":6}},\"message\":\"hi\",\"host\":{host}}}\n"
    )
}


#[test]
fn a_syslog_line_with_host_name_and_one_canonical_host_ip_is_accepted_and_a_mapped_one_refused() -> TestResult {
    let rig = rig()?;
    let accepted = [
        good_with_host("{\"name\":\"fw1\",\"ip\":[\"192.0.2.7\"]}"),
        good_with_host("{\"ip\":[\"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\"]}"),
    ];
    let refused = good_with_host("{\"name\":\"fw1\",\"ip\":[\"::ffff:192.0.2.7\"]}");
    put(&rig, "syslog", &format!("{}{refused}{}", accepted.join(""), good("tail")))?;
    let logs = pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), THREE_KINDS);
    assert!(spool.iter().any(|line| line.contains("\"ip\":[\"192.0.2.7\"]")));
    assert!(spool.iter().all(|line| !line.contains("::ffff:")));
    assert!(logs.contains("field_not_allowed"), "{logs}");
    Ok(())
}


#[test]
fn forged_lines_are_refused_by_reason_with_the_first_offset_and_never_logged() -> TestResult {
    let rig = rig()?;
    let first = good("one");
    let forged = [
        "{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"kind\":\"agent.fim\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\"}}\n",
        "{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"kind\":\"event\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\"},\"labels\":{\"ostyr_producer\":\"forged-marker\"}}\n",
        "{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"kind\":\"event\",\"dataset\":\"syslog.daemon\",\"module\":\"syslog\"},\"agent\":{\"fim\":\"x\"}}\n",
        "{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{\"version\":\"8.11\"},\"event\":{\"kind\":\"event\",\"dataset\":\"collector.netflow\",\"module\":\"syslog\"}}\n",
        "not json at all\n",
    ];
    let long = format!("{}\n", "x".repeat(LONG_LINE_BYTES));
    put(&rig, "syslog", &format!("{first}{}{long}{}", forged.join(""), good("two")))?;
    let logs = pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), TWO_LINES);
    assert!(spool.iter().all(|line| !line.contains("forged-marker") && !line.contains("agent.fim")));
    assert!(
        logs.contains("first_offset") && logs.contains("reserved_label") && logs.contains("too_long"),
        "{logs}"
    );
    assert!(
        logs.contains("dataset_not_allowed") && logs.contains("field_not_allowed") && logs.contains("shape"),
        "{logs}"
    );
    assert!(!logs.contains("forged-marker") && !logs.contains("not json"), "{logs}");
    assert!(logs.contains(&format!("first_offset={}", first.len())), "{logs}");
    Ok(())
}


#[test]
fn a_file_of_another_owner_is_refused_and_logged_once_per_transition() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("syslog", rig.owner + 1)]))?;
    put(&rig, "syslog", &good("hello"))?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("wrong_owner"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    let (_held, again) = pass(&rig, memory)?;
    assert!(!again.contains("wrong_owner"), "{again}");
    assert_eq!(events_len(&rig, "syslog")?, good("hello").len() as u64);
    Ok(())
}


#[test]
fn the_kind_directory_belongs_to_root_and_is_closed_to_group_and_other_writes() -> TestResult {
    assert_eq!(kind_directory_fault(ACCOUNT, WORLD_READABLE, ACCOUNT), Some("wrong_owner"));
    assert_eq!(kind_directory_fault(ACCOUNT, OWNER_ONLY, ACCOUNT), Some("wrong_owner"));
    assert_eq!(kind_directory_fault(OTHER, WORLD_READABLE, ACCOUNT), Some("wrong_owner"));
    assert_eq!(kind_directory_fault(0, GROUP_WRITABLE_DIRECTORY, ACCOUNT), Some("directory_mode"));
    assert_eq!(kind_directory_fault(0, OTHERS_WRITABLE_DIRECTORY, ACCOUNT), Some("directory_mode"));
    assert_eq!(kind_directory_fault(0, WORLD_READABLE, ACCOUNT), None);
    assert_eq!(kind_directory_fault(0, OWNER_ONLY, ACCOUNT), None);
    Ok(())
}


#[test]
fn a_kind_directory_owned_by_the_account_is_refused_wrong_owner() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let kind = root_of(rig.dir.path()).join("syslog");
    fs::set_permissions(&kind, fs::Permissions::from_mode(WORLD_READABLE))?;
    let original = fs::metadata(&kind)?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("syslog", rig.owner + 1)]))?;
    let events = events_of(rig.dir.path(), "syslog");
    let events_original = fs::metadata(&events)?;
    chown(&events, Some(rig.owner + 1), Some(events_original.gid()))?;
    let _restore_events = Restore {
        path: events,
        uid: events_original.uid(),
        gid: events_original.gid(),
    };
    let outbox = kind.join("outbox");
    let outbox_original = fs::metadata(&outbox)?;
    chown(&outbox, Some(rig.owner + 1), Some(outbox_original.gid()))?;
    let _restore_outbox = Restore {
        path: outbox,
        uid: outbox_original.uid(),
        gid: outbox_original.gid(),
    };
    chown(&kind, Some(rig.owner + 1), Some(original.gid() + 1))?;
    let _restore = Restore {
        path: kind,
        uid: original.uid(),
        gid: original.gid(),
    };
    let logs = pass_once(&rig)?;
    assert!(logs.contains("wrong_owner"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn the_ownership_rules_are_pure_functions_of_the_stat() -> TestResult {
    assert_eq!(directory_fault(OTHER, OWNER_ONLY, ACCOUNT), Some("wrong_owner"));
    assert_eq!(directory_fault(ACCOUNT, GROUP_READABLE, ACCOUNT), Some("directory_mode"));
    assert_eq!(directory_fault(ACCOUNT, OWNER_ONLY, ACCOUNT), None);
    assert_eq!(events_fault(false, ACCOUNT, 1, FILE_MODE, ACCOUNT), Some("not_regular"));
    assert_eq!(events_fault(true, OTHER, 1, FILE_MODE, ACCOUNT), Some("wrong_owner"));
    assert_eq!(events_fault(true, ACCOUNT, LINKS, FILE_MODE, ACCOUNT), Some("hard_link"));
    assert_eq!(events_fault(true, ACCOUNT, 1, GROUP_WRITE, ACCOUNT), Some("writable"));
    assert_eq!(events_fault(true, ACCOUNT, 1, GROUP_READABLE_FILE, ACCOUNT), None);
    assert_eq!(account_fault(0, 1, AGENT_UID, 0), Some("uid_reserved"));
    assert_eq!(account_fault(AGENT_UID, 1, AGENT_UID, 0), Some("uid_agent"));
    assert_eq!(account_fault(ACCOUNT, LINKS as usize, AGENT_UID, 0), Some("uid_shared"));
    assert_eq!(account_fault(ACCOUNT, 1, AGENT_UID, 0), None);
    let same = Cursor {
        dev: 1,
        ino: ACCOUNT as u64,
        offset: SMALL_OFFSET,
        skipping: false,
    };
    assert_eq!(resume_offset(same, (1, ACCOUNT as u64), SMALL_OFFSET + 1), SMALL_OFFSET);
    assert_eq!(
        resume_offset(Cursor { ino: OTHER as u64, ..same }, (1, ACCOUNT as u64), SMALL_OFFSET + 1),
        0
    );
    assert_eq!(resume_offset(same, (1, ACCOUNT as u64), SMALL_OFFSET - 1), 0);
    Ok(())
}


#[test]
fn every_refusal_of_the_line_contract_has_its_own_word() -> TestResult {
    let errors = [
        CollectorLineError::TooLong,
        CollectorLineError::NotUtf8 { valid_up_to: 0 },
        CollectorLineError::TooDeep,
        CollectorLineError::TooManyLabels,
        CollectorLineError::TooManyItems,
        CollectorLineError::DuplicateKey,
        CollectorLineError::KeyEscape,
        CollectorLineError::Shape {
            category: "syntax",
            line: 1,
            column: 1,
        },
        CollectorLineError::DatasetNotAllowed,
        CollectorLineError::FieldNotAllowed,
        CollectorLineError::LabelKey,
        CollectorLineError::ReservedLabel,
    ];
    let words: std::collections::BTreeSet<&str> = errors.iter().map(reason_word).collect();
    assert_eq!(words.len(), errors.len());
    Ok(())
}


#[test]
fn a_hard_link_to_events_is_refused() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    fs::hard_link(events_of(rig.dir.path(), "syslog"), rig.dir.path().join("second-name"))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("hard_link"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_symlink_a_fifo_a_socket_and_a_group_writable_file_at_events_are_refused() -> TestResult {
    let rig = rig()?;
    let events = events_of(rig.dir.path(), "syslog");
    let target = rig.dir.path().join("target");
    fs::write(&target, good("elsewhere"))?;
    symlink(&target, &events)?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("symlink"), "{logs}");
    fs::remove_file(&events)?;
    mknodat(CWD, &events, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    let (memory_fifo, logs_fifo) = pass(&rig, memory)?;
    assert!(logs_fifo.contains("not_regular"), "{logs_fifo}");
    fs::remove_file(&events)?;
    let outbox = File::open(events.parent().ok_or("no parent")?)?;
    let listener = UnixListener::bind(format!("/proc/self/fd/{}/events", outbox.as_raw_fd()))?;
    let (memory_socket, logs_socket) = pass(&rig, memory_fifo)?;
    assert!(logs_socket.contains("open_failed"), "{logs_socket}");
    drop(listener);
    fs::remove_file(&events)?;
    put(&rig, "syslog", &good("hello"))?;
    fs::set_permissions(&events, fs::Permissions::from_mode(GROUP_WRITABLE))?;
    let (memory_writable, logs_writable) = pass(&rig, memory_socket)?;
    assert!(logs_writable.contains("writable"), "{logs_writable}");
    fs::set_permissions(&events, fs::Permissions::from_mode(OWNER_ONLY))?;
    let (_recovered, logs_ok) = pass(&rig, memory_writable)?;
    assert!(logs_ok.contains("none"), "{logs_ok}");
    assert_eq!(spooled(&rig)?.len(), 1);
    assert_eq!(fs::read_to_string(&target)?, good("elsewhere"));
    Ok(())
}


#[test]
fn a_directory_open_to_group_or_a_symlinked_kind_is_refused() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let kind_dir = root_of(rig.dir.path()).join("syslog");
    fs::set_permissions(&kind_dir, fs::Permissions::from_mode(GROUP_WRITABLE_DIRECTORY))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("directory_mode"), "{logs}");
    fs::set_permissions(&kind_dir, fs::Permissions::from_mode(OWNER_ONLY))?;
    let aside = root_of(rig.dir.path()).join("aside");
    fs::rename(&kind_dir, &aside)?;
    symlink(&aside, &kind_dir)?;
    let (_memory, logs_link) = pass(&rig, SiteMemory::default())?;
    assert!(logs_link.contains("not_directory"), "{logs_link}");
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_sparse_terabyte_events_is_refused_by_size_without_a_read_and_dropped() -> TestResult {
    let rig = rig()?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(events_of(rig.dir.path(), "syslog"))?
        .set_len(SPARSE_TERABYTE)?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("outbox_over_cap"), "{logs}");
    assert_eq!(events_len(&rig, "syslog")?, 0);
    assert!(spooled(&rig)?.is_empty());
    OpenOptions::new()
        .write(true)
        .open(events_of(rig.dir.path(), "syslog"))?
        .set_len(MAX_OUTBOX_BYTES)?;
    let at_cap = pass_once(&rig)?;
    assert!(!at_cap.contains("outbox_over_cap"), "{at_cap}");
    Ok(())
}


#[test]
fn an_oversized_outbox_whose_lock_is_held_is_not_dropped() -> TestResult {
    let rig = rig()?;
    let events = events_of(rig.dir.path(), "syslog");
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&events)?
        .set_len(MAX_OUTBOX_BYTES + 1)?;
    let holder = OpenOptions::new().read(true).write(true).open(&events)?;
    holder.lock()?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("outbox_lock_held"), "{logs}");
    assert_eq!(events_len(&rig, "syslog")?, MAX_OUTBOX_BYTES + 1);
    assert!(memory.kinds.get("syslog").is_some_and(|kind| kind.busy));
    Ok(())
}


#[test]
fn a_lock_held_by_the_collector_stops_the_truncate_without_blocking_and_nothing_is_read_twice() -> TestResult {
    let rig = rig_with(|config| SiteConfig {
        pause: production_site_config().pause,
        ..config
    })?;
    let events = events_of(rig.dir.path(), "syslog");
    put(&rig, "syslog", &good("hello"))?;
    let holder = OpenOptions::new().read(true).write(true).open(&events)?;
    holder.lock()?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("outbox_lock_held"), "{logs}");
    assert_eq!(spooled(&rig)?.len(), 1);
    assert_eq!(events_len(&rig, "syslog")?, good("hello").len() as u64);
    let (memory_again, quiet) = pass(&rig, memory)?;
    assert!(!quiet.contains("outbox_lock_held"), "{quiet}");
    holder.unlock()?;
    let (_done, _logs) = pass(&rig, memory_again)?;
    assert_eq!(spooled(&rig)?.len(), 1);
    assert_eq!(events_len(&rig, "syslog")?, 0);
    Ok(())
}


pub fn fail_the_reset(state: &StateDir, path: &Path, cursor: Cursor) -> Result<(), SourceError> {
    if cursor.offset == 0 {
        Err(SourceError::Cursor(path.to_path_buf()))
    } else {
        write_cursor(state, path, cursor)
    }
}


#[test]
fn the_cursor_is_written_before_the_truncate_so_a_failed_write_leaves_the_outbox() -> TestResult {
    let rig = rig_with(|config| SiteConfig {
        write_cursor: fail_the_reset,
        ..config
    })?;
    put(&rig, "syslog", &good("hello"))?;
    let mut outcome = None;
    captured_logs(|| outcome = Some(site_pass(&rig.env, SiteMemory::default())))?;
    assert!(matches!(outcome, Some(Err(SourceError::Cursor(_)))));
    assert_eq!(events_len(&rig, "syslog")?, good("hello").len() as u64);
    Ok(())
}


#[test]
fn a_failing_cursor_write_ends_the_drain_task_with_the_error() -> TestResult {
    let _log = scoped_logging();
    let rig = rig_with(|config| SiteConfig {
        write_cursor: fail_the_reset,
        ..config
    })?;
    put(&rig, "syslog", &good("hello"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let pause = pause_fn();
    let ended = runtime.block_on(run_site_drain(Arc::new(rig.env), FEW_POLLS, pause.as_ref()));
    assert!(matches!(ended, Err(SourceError::Cursor(_))));
    Ok(())
}


#[test]
fn the_collectors_budget_is_a_small_share_and_the_drain_resumes_when_room_returns() -> TestResult {
    let rig = rig()?;
    hold_spool(&rig.env.sending)?;
    let size = good("hello").len() as u64;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: (size + ONE_LINE_SLACK) * COLLECTOR_DIVISOR,
        ..SourceSettings::default()
    }));
    put(&rig, "syslog", &format!("{}{}", good("hello"), good("again")))?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("spool_budget_paused"), "{logs}");
    assert_eq!(spooled(&rig)?.len(), 1);
    assert!(memory.kinds.get("syslog").is_some_and(|kind| kind.paused));
    assert!(events_len(&rig, "syslog")? > 0);
    let (held, quiet) = pass(&rig, memory)?;
    assert!(!quiet.contains("spool_budget_paused"), "{quiet}");
    assert_eq!(spooled(&rig)?.len(), 1);
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: ROOMY_BUDGET,
        ..SourceSettings::default()
    }));
    let (resumed, logs_resumed) = pass(&rig, held)?;
    assert!(logs_resumed.contains("spool_budget_paused"), "{logs_resumed}");
    assert_eq!(spooled(&rig)?.len(), TWO_LINES);
    assert!(resumed.kinds.get("syslog").is_some_and(|kind| !kind.paused));
    assert_eq!(events_len(&rig, "syslog")?, 0);
    Ok(())
}


#[test]
fn a_budget_of_zero_reads_nothing_and_pauses_the_kind() -> TestResult {
    let rig = rig()?;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: COLLECTOR_DIVISOR - 1,
        ..SourceSettings::default()
    }));
    put(&rig, "syslog", &good("hello"))?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("spool_budget_paused"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    assert!(memory.kinds.get("syslog").is_some_and(|kind| kind.paused));
    assert!(!rig.dir.path().join("site-syslog.cursor").exists());
    assert_eq!(events_len(&rig, "syslog")?, good("hello").len() as u64);
    Ok(())
}


#[test]
fn the_share_of_a_collector_kind_is_a_thirty_second_of_the_bound() -> TestResult {
    let bounds = [COLLECTOR_DIVISOR - 1, COLLECTOR_DIVISOR, SIXTY_FOUR_MIB, MAX_SPOOL_BYTES_CEILING];
    assert_eq!(bounds.map(collector_budget), [0, 1, TWO_MIB, MAX_SPOOL_BYTES_CEILING / COLLECTOR_DIVISOR]);
    Ok(())
}


pub fn pending_bytes(rig: &Rig) -> Result<u64, Box<dyn std::error::Error>> {
    match fs::metadata(&rig.env.spool) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}


pub struct Drive {
    pub memory: SiteMemory,
    pub lines: u64,
    pub passes: u64,
    pub done: bool,
}


pub fn kind_paused(memory: &SiteMemory) -> bool {
    memory.kinds.get("syslog").is_some_and(|kind| kind.paused)
}


pub fn drive(rig: &Rig, budget: u64, claim: bool) -> Result<Drive, Box<dyn std::error::Error>> {
    let start = Drive {
        memory: SiteMemory::default(),
        lines: 0,
        passes: 0,
        done: false,
    };
    (0..MAX_PASSES).try_fold(start, |state, _| -> Result<Drive, Box<dyn std::error::Error>> {
        if state.done {
            Ok(state)
        } else {
            let (memory, _logs) = pass(rig, state.memory)?;
            let size = pending_bytes(rig)?;
            assert!(size <= budget, "{size} spooled against a budget of {budget}");
            let written = spooled(rig)?.len() as u64;
            let lines = if claim { state.lines + written } else { written };
            if claim {
                fs::write(&rig.env.spool, "")?;
            }
            let done = if claim { events_len(rig, "syslog")? == 0 } else { kind_paused(&memory) };
            Ok(Drive {
                memory,
                lines,
                passes: state.passes + 1,
                done,
            })
        }
    })
}


#[test]
fn a_pass_never_writes_more_than_the_room_and_the_rest_resumes_in_the_next_passes() -> TestResult {
    let rig = rig()?;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: ONE_MIB,
        ..SourceSettings::default()
    }));
    let budget = collector_budget(ONE_MIB);
    let many: String = (0..ROOM_LINES).map(|_| good("room")).collect();
    assert!(many.len() as u64 > ROOM_FACTOR * budget);
    put(&rig, "syslog", &many)?;
    let done = drive(&rig, budget, true)?;
    assert!(done.done, "{} passes", done.passes);
    assert!(done.passes > ROOM_FACTOR, "{} passes", done.passes);
    assert_eq!(done.lines, ROOM_LINES);
    Ok(())
}


#[test]
fn a_lane_at_its_budget_means_no_room_so_refused_lines_are_neither_read_nor_counted() -> TestResult {
    let rig = rig()?;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: ONE_MIB,
        ..SourceSettings::default()
    }));
    fill_lane(&rig.env.spool, &collector_lane("syslog"), collector_budget(ONE_MIB))?;
    let refused = "not json at all\n".repeat(TWO_LINES);
    put(&rig, "syslog", &refused)?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(!logs.contains("first_offset") && !logs.contains("shape"), "{logs}");
    assert!(kind_paused(&memory));
    assert!(spooled(&rig)?.is_empty());
    assert!(!rig.dir.path().join("site-syslog.cursor").exists());
    assert_eq!(events_len(&rig, "syslog")?, refused.len() as u64);
    Ok(())
}


/// The kinds of two neighbours never share a lane, and a kind without room is counted as refused.
#[test]
fn a_kind_is_read_while_every_other_lane_is_at_its_share_and_a_paused_one_is_counted() -> TestResult {
    let max = SourceSettings::default().max_spool_bytes;
    let lane = collector_lane("syslog");
    let beside = rig()?;
    fill_the_others(&beside.env.spool, &lane, max)?;
    put(&beside, "syslog", &good("hello"))?;
    pass_once(&beside)?;
    assert_eq!(spooled(&beside)?.len(), 1);
    let refused = |rig: &Rig| rig.env.lock.lock().lanes.get("syslog").map(|state| state.refused);
    assert_eq!(refused(&beside), Some(0));
    let full = rig()?;
    fill_lane(&full.env.spool, &lane, collector_budget(max))?;
    put(&full, "syslog", &good("hello"))?;
    let (memory, _logs) = pass(&full, SiteMemory::default())?;
    pass(&full, memory)?;
    assert_eq!(refused(&full), Some(TWO_LINES as u64));
    Ok(())
}


#[test]
fn a_line_larger_than_the_whole_budget_is_refused_alone_and_the_next_line_is_spooled() -> TestResult {
    let rig = rig()?;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: ONE_MIB,
        ..SourceSettings::default()
    }));
    let big = good(&"y".repeat(BIG_MESSAGE_BYTES));
    assert!(big.len() as u64 > collector_budget(ONE_MIB));
    put(&rig, "syslog", &format!("{}{big}{}", good("before"), good("after")))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("over_budget"), "{logs}");
    assert!(logs.contains(&format!("first_offset={}", good("before").len())), "{logs}");
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), TWO_LINES);
    assert!(spool.iter().any(|line| line.contains("after")));
    assert_eq!(events_len(&rig, "syslog")?, 0);
    Ok(())
}


pub fn exec_record(pid: u32) -> ExecRecord {
    ExecRecord {
        pid,
        ppid: 1,
        uid: 0,
        gid: 0,
        monotonic_ns: SECOND_NANOS,
        comm: "true".to_owned(),
        filename_status: FilenameStatus::Unavailable,
        filename_length: 0,
        filename: String::new(),
        cgroup_id: 0,
    }
}


pub fn file_record(pid: u32) -> FileRecord {
    FileRecord {
        pid,
        uid: 0,
        flags: 0,
        mode: 0,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy: false,
        monotonic_ns: SECOND_NANOS,
        device: 1,
        inode: u64::from(pid),
        mount_namespace: 1,
        path: "/etc/watched/file".to_owned(),
    }
}


pub fn report_of_drain() -> DrainReport {
    DrainReport {
        delivered: 0,
        refused: 0,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: RecursionMisses::Unsupported,
        more_pending: false,
    }
}


pub fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


pub fn clock_zero() -> u64 {
    0
}


#[test]
fn collector_lines_never_take_the_spool_room_of_the_agents_own_exec_and_file_producers() -> TestResult {
    let rig = rig()?;
    rig.env.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: ONE_MIB,
        ..SourceSettings::default()
    }));
    let budget = collector_budget(ONE_MIB);
    let many: String = (0..FLOOD_LINES_FOR_PRIORITY).map(|_| good("flood")).collect();
    assert!(many.len() as u64 > TWO_PRODUCERS * exec_cap(ONE_MIB));
    put(&rig, "syslog", &many)?;
    let paused = drive(&rig, budget, false)?;
    assert!(paused.done, "{} passes", paused.passes);
    let longest = spooled(&rig)?.iter().map(|line| line.len() as u64 + 1).max().ok_or("no line")?;
    assert!(pending_bytes(&rig)? + longest >= budget, "{}", pending_bytes(&rig)?);
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: rig.env.spool.clone(),
        sending: rig.env.sending.clone(),
        lock: rig.env.lock.clone(),
        settings: rig.env.settings.clone(),
        offset: fixed_offset,
        monotonic: clock_zero,
        line_limit: LINE_LIMIT,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
    };
    let before = spooled(&rig)?.len();
    let file_records: Vec<FileRecord> = (FIRST_PID..).take(PRODUCER_BATCH).map(file_record).collect();
    let file_state = deliver_file(
        &sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &Drained {
            records: file_records,
            report: report_of_drain(),
        },
    )?;
    let exec_records: Vec<ExecRecord> = (FIRST_PID..).take(PRODUCER_BATCH).map(exec_record).collect();
    let exec_state = deliver(
        &sink,
        Delivery::default(),
        &Drained {
            records: exec_records,
            report: report_of_drain(),
        },
    )?;
    assert_eq!(file_state.losses.base.spool_full, 0);
    assert_eq!(exec_state.losses.spool_full, 0);
    let after = spooled(&rig)?;
    assert!(after.len() >= before + TWO_PRODUCERS as usize * PRODUCER_BATCH);
    let count = |dataset: &str| after.iter().filter(|line| line.contains(&format!("\"dataset\":\"{dataset}\""))).count();
    assert_eq!(count("ostyr.exec"), PRODUCER_BATCH);
    assert_eq!(count("ostyr.file"), PRODUCER_BATCH);
    Ok(())
}


pub struct Restore {
    pub path: PathBuf,
    pub uid: u32,
    pub gid: u32,
}


impl Drop for Restore {
    fn drop(&mut self) {
        if let Err(error) = chown(&self.path, Some(self.uid), Some(self.gid)) {
            tracing::error!(%error, "test could not restore an owner");
        }
    }
}


#[test]
fn a_kind_directory_of_another_uid_that_is_also_open_to_others_is_wrong_owner_not_directory_mode() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let kind = root_of(rig.dir.path()).join("syslog");
    fs::set_permissions(&kind, fs::Permissions::from_mode(OPEN_TO_OTHERS_DIRECTORY))?;
    let original = fs::metadata(&kind)?;
    chown(&kind, Some(rig.owner + 1), Some(original.gid() + 1))?;
    let _restore = Restore {
        path: kind,
        uid: original.uid(),
        gid: original.gid(),
    };
    let logs = pass_once(&rig)?;
    assert!(logs.contains("wrong_owner"), "{logs}");
    assert!(!logs.contains("directory_mode"), "{logs}");
    Ok(())
}


#[test]
fn an_events_file_of_another_uid_that_is_also_writable_by_others_is_wrong_owner_not_writable() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let events = events_of(rig.dir.path(), "syslog");
    fs::set_permissions(&events, fs::Permissions::from_mode(OTHERS_WRITABLE_FILE))?;
    let original = fs::metadata(&events)?;
    chown(&events, Some(rig.owner + 1), Some(original.gid() + 1))?;
    let _restore = Restore {
        path: events,
        uid: original.uid(),
        gid: original.gid(),
    };
    let logs = pass_once(&rig)?;
    assert!(logs.contains("wrong_owner"), "{logs}");
    assert!(!logs.contains("writable"), "{logs}");
    Ok(())
}


#[test]
fn production_refuses_root_as_a_collector_uid() -> TestResult {
    assert_eq!(production_site_config().reserved_uid, 0);
    Ok(())
}


pub fn first_name(order: Vec<agent_linux::types::Resolved>) -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(order.first().ok_or("no kind")?.0.name)
}


#[test]
fn the_kind_order_turns_by_one_each_round_so_a_kind_that_lost_the_room_comes_first_next_round() -> TestResult {
    let rig = rig()?;
    let accounts = || resolve_accounts(&passwd_text(&[("syslog", rig.owner)]), &rig.env.config);
    assert_eq!(first_name(kind_order(accounts(), 0))?, "syslog");
    assert_eq!(first_name(kind_order(accounts(), 1))?, "netflow");
    assert_eq!(first_name(kind_order(accounts(), TWO_LINES))?, "snmp-trap");
    assert_eq!(first_name(kind_order(accounts(), THREE_KINDS))?, "kea");
    assert_eq!(first_name(kind_order(accounts(), FOUR_KINDS))?, "redfish");
    assert_eq!(first_name(kind_order(accounts(), FIVE_KINDS))?, "canary");
    assert_eq!(first_name(kind_order(accounts(), SIX_KINDS))?, "syslog");
    Ok(())
}


#[test]
fn a_pass_drains_the_kinds_in_the_rotated_order_of_its_round() -> TestResult {
    let rig = rig()?;
    fs::write(
        &rig.env.config.passwd,
        passwd_text(&[("syslog", rig.owner + 1), ("netflow", rig.owner + TWO_LINES as u32)]),
    )?;
    let (_memory, first) = pass(&rig, SiteMemory::default())?;
    let (_next, second) = pass(
        &rig,
        SiteMemory {
            round: 1,
            ..SiteMemory::default()
        },
    )?;
    assert!(first.find("syslog").ok_or("syslog")? < first.find("netflow").ok_or("netflow")?, "{first}");
    assert!(
        second.find("netflow").ok_or("netflow")? < second.find("syslog").ok_or("syslog")?,
        "{second}"
    );
    Ok(())
}


pub fn fill_the_lane(root: &Path, stage: Stage) {
    if stage == Stage::BeforeAppend {
        report(
            root.parent()
                .map_or(Ok(()), |parent| fill_lane(&parent.join("spool"), &collector_lane("syslog"), FILLER_BYTES)),
        );
    }
}


#[test]
fn a_lane_that_filled_since_the_room_was_read_pauses_the_kind_and_keeps_cursor_and_outbox() -> TestResult {
    let rig = rig_with(|config| SiteConfig {
        hook: fill_the_lane,
        ..config
    })?;
    put(&rig, "syslog", &good("hello"))?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("spool_budget_paused"), "{logs}");
    assert!(kind_paused(&memory));
    assert!(!rig.dir.path().join("site-syslog.cursor").exists());
    assert_eq!(events_len(&rig, "syslog")?, good("hello").len() as u64);
    assert!(spooled(&rig)?.iter().all(|line| !line.contains("hello")));
    Ok(())
}


#[test]
fn a_remainder_without_a_newline_is_a_dead_tail_counted_and_dropped() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &format!("{}half a line", good("hello")))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("dead_tail"), "{logs}");
    assert_eq!(spooled(&rig)?.len(), 1);
    assert_eq!(events_len(&rig, "syslog")?, 0);
    Ok(())
}


#[test]
fn a_complete_line_that_arrived_before_the_lock_is_not_truncated_away() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &format!("{}{}", good("one"), good("two")))?;
    let file = OpenOptions::new().read(true).write(true).open(events_of(rig.dir.path(), "syslog"))?;
    let ident = (file.metadata()?.dev(), file.metadata()?.ino());
    let site = KINDS.first().ok_or("no kind")?;
    let settled = truncate_locked(&rig.env, site, &file, ident, 0, false)?;
    assert_eq!(format!("{settled:?}"), "NotCaughtUp");
    assert_eq!(events_len(&rig, "syslog")?, (good("one").len() + good("two").len()) as u64);
    assert_eq!(tail_state(&file, 0, events_len(&rig, "syslog")?, false)?, Tail::Live);
    let busy = settle_outbox(&rig.env, site, &file, ident, 0, false)?;
    assert_eq!(format!("{busy:?}"), "NotCaughtUp");
    Ok(())
}


#[test]
fn an_empty_events_file_and_missing_directories_are_skipped_silently() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", "")?;
    let logs = pass_once(&rig)?;
    assert!(!logs.contains("WARN"), "{logs}");
    fs::remove_file(events_of(rig.dir.path(), "syslog"))?;
    let missing_file = pass_once(&rig)?;
    assert!(!missing_file.contains("WARN"), "{missing_file}");
    fs::remove_dir(root_of(rig.dir.path()).join("syslog").join("outbox"))?;
    let missing_outbox = pass_once(&rig)?;
    assert!(!missing_outbox.contains("WARN"), "{missing_outbox}");
    fs::remove_dir(root_of(rig.dir.path()).join("syslog"))?;
    let missing_kind = pass_once(&rig)?;
    assert!(!missing_kind.contains("WARN"), "{missing_kind}");
    Ok(())
}


#[test]
fn a_replaced_file_or_an_offset_beyond_the_length_restarts_from_zero_with_a_log_line() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    fs::write(rig.dir.path().join("site-syslog.cursor"), format!("1 2 {FOREIGN_OFFSET} 0\n"))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("replaced or shortened"), "{logs}");
    assert_eq!(spooled(&rig)?.len(), 1);
    Ok(())
}


#[test]
fn a_corrupt_cursor_restarts_from_the_start_with_a_warning() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    fs::write(rig.dir.path().join("site-syslog.cursor"), "garbage")?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("cursor unreadable"), "{logs}");
    assert_eq!(spooled(&rig)?.len(), 1);
    assert_eq!(cursor_path(KINDS.first().ok_or("no kind")?), PathBuf::from("site-syslog.cursor"));
    Ok(())
}


#[test]
fn a_line_over_the_batch_limit_is_refused_and_a_label_flood_is_counted_before_it_is_parsed() -> TestResult {
    let mut rig = rig()?;
    rig.env.line_limit = SMALL_LINE_LIMIT;
    put(&rig, "syslog", &good("hello"))?;
    let logs = pass_once(&rig)?;
    assert!(logs.contains("line_limit"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    put(&rig, "syslog", &with_labels(LABEL_COUNT))?;
    let flood = pass_once(&rig)?;
    assert!(flood.contains("too_many_labels"), "{flood}");
    Ok(())
}


#[test]
fn a_flood_is_read_in_bounded_passes_by_lines_and_by_bytes() -> TestResult {
    let rig = rig()?;
    let many: String = (0..FLOOD_LINES).map(|_| good("flood")).collect();
    put(&rig, "syslog", &many)?;
    let (memory, _logs) = pass(&rig, SiteMemory::default())?;
    assert_eq!(spooled(&rig)?.len() as u64, MAX_COLLECTOR_LINES_PER_PASS);
    assert!(events_len(&rig, "syslog")? > 0);
    pass(&rig, memory)?;
    assert_eq!(spooled(&rig)?.len() as u64, FLOOD_LINES);
    assert_eq!(events_len(&rig, "syslog")?, 0);
    let big = good(&"y".repeat(BIG_MESSAGE_BYTES));
    let heavy: String = (0..(collector_budget(SourceSettings::default().max_spool_bytes) / big.len() as u64 + FEW_POLLS))
        .map(|_| big.clone())
        .collect();
    put(&rig, "syslog", &heavy)?;
    let before = spooled(&rig)?.len();
    pass_once(&rig)?;
    let taken = spooled(&rig)?.len() - before;
    assert!(taken > 0 && (taken as u64) < MAX_COLLECTOR_LINES_PER_PASS);
    assert!(events_len(&rig, "syslog")? > 0);
    Ok(())
}


pub fn decoy(root: &Path, kind: &Path) -> io::Result<()> {
    let outbox = root.join(kind).join("outbox");
    fs::create_dir_all(&outbox)?;
    fs::set_permissions(root.join(kind), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::set_permissions(&outbox, fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(outbox.join("events"), good("evil"))
}


pub fn report(result: io::Result<()>) {
    if let Err(error) = result {
        tracing::error!(%error, "test hook failed");
    }
}


pub fn swap_kind(root: &Path, stage: Stage) {
    if stage == Stage::AfterKind {
        report(fs::rename(root.join("syslog"), root.join("kept")).and_then(|()| decoy(root, Path::new("syslog"))));
    }
}


pub fn swap_outbox(root: &Path, stage: Stage) {
    if stage == Stage::AfterOutbox {
        let outbox = root.join("syslog").join("outbox");
        report(fs::rename(&outbox, root.join("syslog").join("kept")).and_then(|()| decoy(root, Path::new("syslog"))));
    }
}


pub fn swap_events(root: &Path, stage: Stage) {
    if stage == Stage::AfterEvents {
        let outbox = root.join("syslog").join("outbox");
        report(fs::rename(outbox.join("events"), outbox.join("kept")).and_then(|()| fs::write(outbox.join("events"), good("evil"))));
    }
}


#[test]
fn a_directory_or_file_swapped_after_its_open_changes_nothing_the_held_handles_are_judged_and_read() -> TestResult {
    let hooks: [fn(&Path, Stage); HOOK_COUNT] = [swap_kind, swap_outbox, swap_events];
    hooks.iter().try_for_each(|hook| -> TestResult {
        let rig = rig_with(|config| SiteConfig { hook: *hook, ..config })?;
        put(&rig, "syslog", &good("original"))?;
        pass_once(&rig)?;
        let spool = spooled(&rig)?;
        assert_eq!(spool.len(), 1);
        assert!(spool.iter().all(|line| line.contains("original") && !line.contains("evil")));
        Ok(())
    })
}


#[test]
fn a_uid_that_is_root_the_agent_or_shared_is_refused_once_per_transition() -> TestResult {
    let reserved = rig_with(|config| SiteConfig {
        reserved_uid: config.agent_uid + 1,
        ..config
    })?;
    fs::write(&reserved.env.config.passwd, passwd_text(&[("syslog", AGENT_UID + 1)]))?;
    put(&reserved, "syslog", &good("hello"))?;
    let (memory, logs) = pass(&reserved, SiteMemory::default())?;
    assert!(logs.contains("uid_reserved"), "{logs}");
    assert!(spooled(&reserved)?.is_empty());
    let (_held, again) = pass(&reserved, memory)?;
    assert!(!again.contains("uid_reserved"), "{again}");
    let agent = rig()?;
    fs::write(&agent.env.config.passwd, passwd_text(&[("syslog", AGENT_UID)]))?;
    assert!(pass_once(&agent)?.contains("uid_agent"));
    let shared = rig()?;
    fs::write(
        &shared.env.config.passwd,
        passwd_text(&[("syslog", shared.owner), ("netflow", shared.owner)]),
    )?;
    put(&shared, "syslog", &good("hello"))?;
    let (_memory, logs_shared) = pass(&shared, SiteMemory::default())?;
    assert_eq!(logs_shared.matches("uid_shared").count(), TWO_LINES, "{logs_shared}");
    assert!(spooled(&shared)?.is_empty());
    Ok(())
}


#[test]
fn a_missing_passwd_a_malformed_account_and_an_absent_account_drain_nothing() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    fs::write(&rig.env.config.passwd, "ostyr-site-syslog:x:not-a-number:1::/:/bin/false\n")?;
    assert!(pass_once(&rig)?.contains("account_unreadable"));
    fs::write(&rig.env.config.passwd, "root:x:0:0::/root:/bin/sh\n")?;
    assert!(!pass_once(&rig)?.contains("WARN"));
    fs::remove_file(&rig.env.config.passwd)?;
    assert!(pass_once(&rig)?.contains("passwd_unreadable"));
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn the_site_root_is_judged_like_any_trusted_directory() -> TestResult {
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let root = root_of(rig.dir.path());
    fs::set_permissions(&root, fs::Permissions::from_mode(EVERYONE))?;
    let (memory, logs) = pass(&rig, SiteMemory::default())?;
    assert!(logs.contains("root_untrusted"), "{logs}");
    assert!(spooled(&rig)?.is_empty());
    fs::set_permissions(&root, fs::Permissions::from_mode(WORLD_READABLE))?;
    pass(&rig, memory)?;
    assert_eq!(spooled(&rig)?.len(), 1);
    let broken = rig_with(|config| SiteConfig {
        root: config.passwd.join("below-a-file"),
        ..config
    })?;
    assert!(pass_once(&broken)?.contains("root_unreadable"));
    let absent = rig_with(|config| SiteConfig {
        root: config.root.join("absent"),
        ..config
    })?;
    assert!(!pass_once(&absent)?.contains("WARN"));
    Ok(())
}


pub fn refuse_spawn(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


#[test]
fn a_refused_thread_start_skips_the_round_and_the_task_keeps_going() -> TestResult {
    let _log = scoped_logging();
    let mut rig = rig()?;
    rig.env.spawn = refuse_spawn;
    put(&rig, "syslog", &good("hello"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let pause = pause_fn();
    runtime.block_on(run_site_drain(Arc::new(rig.env), FEW_POLLS, pause.as_ref()))?;
    assert!(fs::metadata(events_of(rig.dir.path(), "syslog"))?.len() > 0);
    Ok(())
}


#[test]
fn the_drain_task_runs_each_round_on_its_own_thread_and_keeps_its_memory() -> TestResult {
    let _log = scoped_logging();
    let rig = rig()?;
    put(&rig, "syslog", &good("hello"))?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let pause = pause_fn();
    runtime.block_on(run_site_drain(Arc::new(rig.env), FEW_POLLS, pause.as_ref()))?;
    assert_eq!(fs::read_to_string(rig.dir.path().join("spool"))?.lines().count(), 1);
    Ok(())
}


pub fn kea_line(extra: &str) -> String {
    format!(
        "{{\"@timestamp\":\"2026-12-11T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"category\":[\"network\"],\"type\":[\"info\"],\"action\":\"lease-assigned\",\"dataset\":\"kea.lease\",\"module\":\"kea\"}},\"host\":{{\"hostname\":\"pc01\"}},\"source\":{{\"ip\":\"10.0.0.7\",\"mac\":\"aa:bb:cc:dd:ee:ff\"}}{extra}}}\n"
    )
}


pub fn kea_rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("kea", rig.owner)]))?;
    Ok(rig)
}


#[test]
fn a_kea_lease_line_is_accepted_and_stamped_with_the_kea_producer() -> TestResult {
    let rig = kea_rig()?;
    put(&rig, "kea", &kea_line(""))?;
    pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), 1);
    assert!(spool
        .iter()
        .all(|line| line.contains("\"ostyr_producer\":\"site-collector/kea\"") && line.contains("lease-assigned")));
    assert_eq!(events_len(&rig, "kea")?, 0);
    Ok(())
}


#[test]
fn a_kea_line_with_a_destination_a_forged_producer_or_a_syslog_dataset_is_refused() -> TestResult {
    let rig = kea_rig()?;
    let refused = [
        kea_line(",\"destination\":{\"ip\":\"10.0.0.1\"}"),
        kea_line(",\"labels\":{\"ostyr_producer\":\"forged-marker\"}"),
        kea_line(",\"labels\":{\"Bad-Key\":\"x\"}"),
        good("syslog shaped"),
    ];
    put(&rig, "kea", &format!("{}{}", refused.join(""), kea_line("")))?;
    let logs = pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), 1);
    assert!(spool.iter().all(|line| !line.contains("forged-marker") && !line.contains("destination")));
    assert!(logs.contains("kind=\"kea\"") || logs.contains("kind=kea"), "{logs}");
    assert!(logs.contains("field_not_allowed") && logs.contains("reserved_label"), "{logs}");
    Ok(())
}


#[test]
fn a_syslog_line_carrying_a_source_mac_is_still_refused() -> TestResult {
    let rig = rig()?;
    let mac = good("x").replace("\"message\"", "\"source\":{\"mac\":\"aa:bb:cc:dd:ee:ff\"},\"message\"");
    put(&rig, "syslog", &mac)?;
    let logs = pass_once(&rig)?;
    assert!(spooled(&rig)?.is_empty());
    assert!(logs.contains("field_not_allowed"), "{logs}");
    Ok(())
}


#[test]
fn kea_sharing_a_uid_with_syslog_refuses_both() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("syslog", rig.owner), ("kea", rig.owner)]))?;
    put(&rig, "kea", &kea_line(""))?;
    let logs = pass_once(&rig)?;
    assert_eq!(logs.matches("uid_shared").count(), TWO_LINES, "{logs}");
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


#[test]
fn a_kea_outbox_that_is_a_symlink_a_fifo_or_a_hard_link_is_refused() -> TestResult {
    let rig = kea_rig()?;
    let events = events_of(rig.dir.path(), "kea");
    let target = rig.dir.path().join("target");
    fs::write(&target, kea_line(""))?;
    symlink(&target, &events)?;
    pass_once(&rig)?;
    assert!(spooled(&rig)?.is_empty());
    fs::remove_file(&events)?;
    fs::hard_link(&target, &events)?;
    pass_once(&rig)?;
    assert!(spooled(&rig)?.is_empty());
    fs::remove_file(&events)?;
    mknodat(CWD, &events, FileType::Fifo, Mode::from_raw_mode(OWNER_ONLY), 0)?;
    pass_once(&rig)?;
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}


pub fn redfish_line(extra: &str) -> String {
    format!(
        "{{\"@timestamp\":\"2026-12-12T10:00:00Z\",\"ecs\":{{\"version\":\"8.11\"}},\"event\":{{\"kind\":\"event\",\"dataset\":\"collector.redfish_health\",\"module\":\"collector\"}},\"labels\":{{\"redfish_health\":\"degraded\",\"redfish_device\":\"chassis_1\"}}{extra}}}\n"
    )
}


pub fn redfish_rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("redfish", rig.owner)]))?;
    Ok(rig)
}


#[test]
fn a_redfish_line_is_accepted_and_stamped_with_the_redfish_producer() -> TestResult {
    let rig = redfish_rig()?;
    put(&rig, "redfish", &redfish_line(""))?;
    pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), 1);
    assert!(spool
        .iter()
        .all(|line| line.contains("\"ostyr_producer\":\"site-collector/redfish\"") && line.contains("collector.redfish_health")));
    assert_eq!(events_len(&rig, "redfish")?, 0);
    Ok(())
}


#[test]
fn a_redfish_line_with_a_host_an_alert_kind_a_forged_producer_or_a_syslog_shape_is_refused() -> TestResult {
    let rig = redfish_rig()?;
    let alert = redfish_line("").replace("\"kind\":\"event\"", "\"kind\":\"alert\"");
    let forged = redfish_line("").replace("\"redfish_device\"", "\"ostyr_producer\":\"forged-marker\",\"redfish_device\"");
    let refused = [
        redfish_line(",\"host\":{\"name\":\"h\"}"),
        alert,
        redfish_line(",\"source\":{\"ip\":\"10.0.0.1\"}"),
        forged,
        good("syslog shaped"),
    ];
    put(&rig, "redfish", &format!("{}{}", refused.join(""), redfish_line("")))?;
    let logs = pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), 1);
    assert!(spool
        .iter()
        .all(|line| !line.contains("forged-marker") && !line.contains("\"alert\"") && !line.contains("\"host\"")));
    assert!(
        logs.contains("field_not_allowed") && logs.contains("reserved_label") && logs.contains("dataset_not_allowed"),
        "{logs}"
    );
    Ok(())
}


#[test]
fn redfish_sharing_a_uid_with_kea_refuses_both() -> TestResult {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("kea", rig.owner), ("redfish", rig.owner)]))?;
    put(&rig, "redfish", &redfish_line(""))?;
    let logs = pass_once(&rig)?;
    assert_eq!(logs.matches("uid_shared").count(), TWO_LINES, "{logs}");
    assert!(spooled(&rig)?.is_empty());
    Ok(())
}
