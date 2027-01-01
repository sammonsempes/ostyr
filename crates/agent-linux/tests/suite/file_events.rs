use crate::support::{no_programs, LEN_TWO, TWO};
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::spool::line_limit;
use agent_linux::exec_events::{status_due, timestamp_text, ExecSink, Losses, STATUS_INTERVAL_SECONDS};
use agent_linux::file_document::DocumentWindows;
use agent_linux::file_events::{
    action_of, add_file_report, add_own_kernel, decoy_lost_line, deliver_decoy_ring, deliver_file, deliver_file_or_stop, empty_file_drain, file_cap,
    file_hits, file_line, file_lines, file_own_skipped, file_pending, file_status_line, final_file_status, kernel_own_tgid, own_file_loss_text,
    own_process, state_name, take_file_drain, write_health_status, DecoyLosses, FileDelivery, FileFacts, FileHealth, FileLosses, FileState,
    OwnKernel, OwnProcess, DATASET_FILE, DATASET_FILE_STATUS, FILE_SPOOL_DIVISOR, FMODE_CREATED, FMODE_NOACCOUNT, MAX_FILE_LINE_BYTES,
};
use agent_linux::file_group::FileGroups;
use agent_linux::file_program::StartTable;
use agent_linux::kill::INIT_PID_NAMESPACE_INODE;
use agent_linux::lanes::{append_lane, lanes_root, listing_of, segment_name, waiting_bytes, FILE_LANE, SPOOL_LOW_WATER_BYTES};
use agent_linux::model::SourceSettings;
use agent_linux::mount_scan::{HostNamespaces, ScanFaults};
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use ebpf_probes::decoy::DecoyHit;
use ebpf_probes::drain::{missing_exec_drain, DrainReport, Drained, KernelDropped, ProbeDrain, ProbeDrained, RecursionMisses};
use ebpf_probes::record::{decode_file, FileRecord, FILE_HEADER_WORDS, FILE_PATH_BYTES, FILE_RECORD_BYTES, FILE_RECORD_KIND, WORD_BYTES};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::Arc;
use tempfile::tempdir;


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const FAR_FUTURE_NANOS: i128 = 400_000_000_000_000_000_000;


const SECOND_NANOS: u64 = 1_000_000_000;


const MAX_SPOOL: u64 = 16_000;


const ENVELOPE_LIMIT: usize = 1_048_576;


const FLOOD_RECORDS: u32 = 200;


const WIDE_SPOOL: u64 = 4_194_304;


const RECORDS_PER_DRAIN: u32 = 20;


const SMALL_LIMIT: usize = 100;


const SOME_PID: u32 = 4242;


const OWN_PID: u32 = 1_000_000;


const OWN: OwnProcess = OwnProcess {
    pid: OWN_PID,
    initial_namespace: true,
};


const FOREIGN_NAMESPACE: OwnProcess = OwnProcess {
    pid: OWN_PID,
    initial_namespace: false,
};


const SOME_DEVICE: u32 = 259;


const SOME_INODE: u64 = 131_077;


const SOME_FLAGS: u32 = 0o101;


const SOME_MODE: u32 = 0o140;


const SOME_NAMESPACE: u32 = 4_026_531_841;


const SOME_LIMITED: u64 = 3;


const SOME_DROPPED: u64 = 6;


const SOME_REFUSED: u64 = 2;


const LAST_STATUS: u64 = 5;


const STATUS_ALL_BITS: u32 = 7;


const IDENTITY_BYTES: usize = 1000;


const SECOND_PROBE_PID: u32 = 5;


const HIGH_BYTE: u8 = 0xff;


const SIXTEEN: u64 = 16;


const TWO_RECORDS: u64 = 2;


const EXEC_DIVISOR_TWICE: u64 = 2;


const WORD_NANOS_DIVISOR: u64 = 256;


static NULL: Value = Value::Null;


fn at<'a>(event: &'a Value, pointer: &str) -> &'a Value {
    event.pointer(pointer).unwrap_or(&NULL)
}


fn clock_zero() -> u64 {
    0
}


fn clock_sixty() -> u64 {
    STATUS_INTERVAL_SECONDS
}


fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


fn far_offset() -> i128 {
    FAR_FUTURE_NANOS
}


pub fn record(pid: u32, path: &str) -> FileRecord {
    FileRecord {
        pid,
        uid: SOME_PID,
        flags: SOME_FLAGS,
        mode: SOME_MODE,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy: false,
        monotonic_ns: SECOND_NANOS,
        device: SOME_DEVICE,
        inode: SOME_INODE,
        mount_namespace: SOME_NAMESPACE,
        path: path.to_owned(),
    }
}


fn report(limited: u64) -> DrainReport {
    DrainReport {
        delivered: 0,
        refused: 0,
        first_refused_len: None,
        limited,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: RecursionMisses::Unsupported,
        more_pending: false,
    }
}


fn drained(records: Vec<FileRecord>) -> Drained<FileRecord> {
    Drained { records, report: report(0) }
}


struct Fixture {
    dir: tempfile::TempDir,
    sink: ExecSink,
}


fn make_fixture(monotonic: fn() -> u64, line_limit: usize) -> Result<Fixture, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: dir.path().join("spool"),
        sending: dir.path().join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: MAX_SPOOL,
            ..SourceSettings::default()
        })),
        offset: fixed_offset,
        monotonic,
        line_limit,
        host: None,
        own: OWN,
    };
    Ok(Fixture { dir, sink })
}


fn spooled(path: &Path) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path)?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn datasets(path: &Path, dataset: &str) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    Ok(spooled(path)?
        .into_iter()
        .filter(|event| at(event, "/event/dataset") == dataset)
        .collect())
}


fn stamp() -> String {
    "2023-11-14T22:13:21Z".to_owned()
}


#[test]
fn a_file_record_is_one_event_with_its_identity_and_escaped_path() -> TestResult {
    let event: Value = serde_json::from_str(&file_line(&record(SOME_PID, "/tmp/a\\x22b"), &stamp(), None, &FileFacts::default()))?;
    assert_eq!(at(&event, "/event/dataset"), DATASET_FILE);
    assert_eq!(at(&event, "/event/kind"), "event");
    assert_eq!(at(&event, "/event/category/0"), "file");
    assert_eq!(at(&event, "/event/action"), "file_rewritten");
    assert_eq!(at(&event, "/event/type/0"), "change");
    assert_eq!(
        event.pointer("/event/type").and_then(Value::as_array).map(Vec::len),
        event.pointer("/event/category").and_then(Value::as_array).map(Vec::len)
    );
    assert_eq!(at(&event, "/ecs/version"), core_audit::ecs::ECS_VERSION);
    assert_eq!(at(&event, "/@timestamp"), "2023-11-14T22:13:21Z");
    assert_eq!(at(&event, "/process/pid"), SOME_PID);
    assert_eq!(at(&event, "/process/real_user/id"), SOME_PID.to_string().as_str());
    assert_eq!(at(&event, "/file/path"), "/tmp/a\\x22b");
    assert_eq!(at(&event, "/file/inode"), SOME_INODE.to_string().as_str());
    assert_eq!(at(&event, "/file/device"), SOME_DEVICE);
    assert_eq!(at(&event, "/ostyr/file/flags"), SOME_FLAGS);
    assert_eq!(at(&event, "/ostyr/file/mode"), SOME_MODE);
    assert_eq!(at(&event, "/ostyr/file/mount_namespace"), SOME_NAMESPACE);
    assert_eq!(at(&event, "/ostyr/file/unlinked"), false);
    assert!(event.get("tenant").is_none() && event.get("agent").is_none());
    Ok(())
}


#[test]
fn the_path_is_absent_when_the_kernel_could_not_name_it() -> TestResult {
    let too_long = FileRecord {
        too_long: true,
        ..record(SOME_PID, "")
    };
    let error = FileRecord {
        path_error: true,
        unlinked: true,
        decoy: false,
        ..record(SOME_PID, "")
    };
    let long: Value = serde_json::from_str(&file_line(&too_long, &stamp(), None, &FileFacts::default()))?;
    let failed: Value = serde_json::from_str(&file_line(&error, &stamp(), None, &FileFacts::default()))?;
    assert!(long.pointer("/file/path").is_none() && failed.pointer("/file/path").is_none());
    assert_eq!(at(&long, "/ostyr/file/too_long"), true);
    assert_eq!(at(&failed, "/ostyr/file/path_error"), true);
    assert_eq!(at(&failed, "/ostyr/file/unlinked"), true);
    assert_eq!(at(&long, "/file/inode"), SOME_INODE.to_string().as_str());
    Ok(())
}


fn worst_case_bytes(fill: u8) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let words = [
        FILE_RECORD_KIND,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        STATUS_ALL_BITS,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
        u32::MAX,
    ];
    assert_eq!(words.len(), FILE_HEADER_WORDS);
    let header: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let bytes: Vec<u8> = header.into_iter().chain(std::iter::repeat_n(fill, FILE_PATH_BYTES)).collect();
    assert_eq!(bytes.len(), FILE_RECORD_BYTES);
    assert_eq!(WORD_BYTES * FILE_HEADER_WORDS + FILE_PATH_BYTES, FILE_RECORD_BYTES);
    Ok(bytes)
}


fn maximal_agent_file() -> AgentFile {
    AgentFile {
        server: String::new(),
        server_name: String::new(),
        relays: Vec::new(),
        certificate: PathBuf::new(),
        key: PathBuf::new(),
        platform_ca: PathBuf::new(),
        tenant: "t".repeat(IDENTITY_BYTES),
        agent_id: "a".repeat(IDENTITY_BYTES),
        keys_file: PathBuf::new(),
        state_file: PathBuf::new(),
        audit_file: PathBuf::new(),
        spool_file: PathBuf::new(),
        sequence_file: PathBuf::new(),
        executed_file: PathBuf::new(),
    }
}


#[test]
fn the_worst_case_line_is_within_the_const_and_within_the_limit_of_a_maximal_identity() -> TestResult {
    let limit = line_limit(&maximal_agent_file());
    assert!(MAX_FILE_LINE_BYTES <= limit, "{limit}");
    let stamped = timestamp_text(OFFSET_NANOS, u64::MAX / WORD_NANOS_DIVISOR).ok_or("no stamp")?;
    let flagged = [b'\\', HIGH_BYTE]
        .into_iter()
        .map(|fill| decode_file(&worst_case_bytes(fill)?).map_err(Box::<dyn std::error::Error>::from));
    let widest: Vec<usize> = flagged
        .map(|decoded| -> Result<usize, Box<dyn std::error::Error>> {
            let all_flags = decoded?;
            let named = FileRecord {
                too_long: false,
                path_error: false,
                ..all_flags.clone()
            };
            let facts = facts_with([1]);
            let written = [0, FMODE_CREATED].map(|bit| FileRecord {
                decoy: false,
                mode: named.mode & !(FMODE_NOACCOUNT | FMODE_CREATED) | bit,
                ..named.clone()
            });
            let widths = [&all_flags, &named]
                .into_iter()
                .chain(&written)
                .map(|record| file_line(record, &stamped, None, &facts).len());
            widths.max().ok_or_else(|| "no line".into())
        })
        .collect::<Result<_, _>>()?;
    assert!(
        widest.iter().all(|bytes| *bytes <= MAX_FILE_LINE_BYTES),
        "{widest:?} against {MAX_FILE_LINE_BYTES}"
    );
    Ok(())
}


#[test]
fn a_time_outside_rfc_3339_is_counted_bad_time_and_a_line_over_the_limit_oversized() -> TestResult {
    let records = vec![record(SOME_PID, "/a"), record(SECOND_PROBE_PID, "/b")];
    let late = file_lines(
        &records,
        FAR_FUTURE_NANOS,
        ENVELOPE_LIMIT,
        &OWN,
        None,
        &FileFacts::default(),
        &no_programs(),
    );
    assert!(late.lines.is_empty());
    assert_eq!((late.bad_time, late.oversized), (records.len() as u64, 0));
    let fine = file_lines(&records, OFFSET_NANOS, ENVELOPE_LIMIT, &OWN, None, &FileFacts::default(), &no_programs());
    assert_eq!((fine.lines.len(), fine.bad_time, fine.oversized), (records.len(), 0, 0));
    let small = file_lines(&records, OFFSET_NANOS, SMALL_LIMIT, &OWN, None, &FileFacts::default(), &no_programs());
    assert!(small.lines.is_empty());
    assert_eq!((small.bad_time, small.oversized), (0, records.len() as u64));
    let one = vec![record(SOME_PID, "/a")];
    let exact = fine.lines.first().map_or(0, String::len);
    let at_limit = file_lines(&one, OFFSET_NANOS, exact, &OWN, None, &FileFacts::default(), &no_programs());
    assert_eq!((at_limit.lines.len(), at_limit.oversized), (1, 0));
    let below = file_lines(
        &one,
        OFFSET_NANOS,
        exact.saturating_sub(1),
        &OWN,
        None,
        &FileFacts::default(),
        &no_programs(),
    );
    assert_eq!((below.lines.len(), below.oversized), (0, 1));
    Ok(())
}


#[test]
fn a_record_with_the_agents_own_pid_is_counted_own_agent_and_any_other_is_kept() -> TestResult {
    let records = vec![record(OWN_PID, "/own"), record(SOME_PID, "/other"), record(OWN_PID, "/own2")];
    let batch = file_lines(&records, OFFSET_NANOS, ENVELOPE_LIMIT, &OWN, None, &FileFacts::default(), &no_programs());
    assert_eq!((batch.lines.len(), batch.own_agent, batch.pid_namespace), (1, TWO, 0));
    assert!(batch.lines.iter().all(|line| line.contains("/other")), "{:?}", batch.lines);
    let none = file_lines(
        &[record(OWN_PID, "/own")],
        FAR_FUTURE_NANOS,
        ENVELOPE_LIMIT,
        &OWN,
        None,
        &FileFacts::default(),
        &no_programs(),
    );
    assert_eq!((none.own_agent, none.bad_time), (1, 0));
    Ok(())
}


#[test]
fn outside_the_initial_pid_namespace_every_record_is_counted_pid_namespace_and_none_is_written() -> TestResult {
    let records = vec![record(OWN_PID, "/own"), record(SOME_PID, "/other")];
    let batch = file_lines(
        &records,
        OFFSET_NANOS,
        ENVELOPE_LIMIT,
        &FOREIGN_NAMESPACE,
        None,
        &FileFacts::default(),
        &no_programs(),
    );
    assert!(batch.lines.is_empty());
    assert_eq!((batch.pid_namespace, batch.own_agent, batch.bad_time), (TWO, 0, 0));
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        host: None,
        own: FOREIGN_NAMESPACE,
        ..fixture.sink.clone()
    };
    deliver_file(
        &sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(records),
    )?;
    assert!(datasets(&sink.spool, DATASET_FILE)?.is_empty());
    let status = datasets(&sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(
        status.first().map(|event| at(event, "/ostyr/file_probe/pid_namespace")),
        Some(&TWO.into())
    );
    assert!(own_file_loss_text(0, 0, 0, 1).is_some());
    Ok(())
}


fn initial_namespace() -> std::io::Result<u64> {
    Ok(INIT_PID_NAMESPACE_INODE)
}


fn other_namespace() -> std::io::Result<u64> {
    Ok(INIT_PID_NAMESPACE_INODE + 1)
}


fn unreadable_namespace() -> std::io::Result<u64> {
    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
}


#[test]
fn the_pid_namespace_is_read_once_and_only_the_initial_inode_enables_the_filter() -> TestResult {
    assert_eq!(
        own_process(initial_namespace, std::process::id()),
        OwnProcess {
            pid: std::process::id(),
            initial_namespace: true
        }
    );
    assert!(!own_process(other_namespace, std::process::id()).initial_namespace);
    assert!(!own_process(unreadable_namespace, std::process::id()).initial_namespace);
    let batch = file_lines(
        &[record(std::process::id(), "/own")],
        OFFSET_NANOS,
        ENVELOPE_LIMIT,
        &own_process(other_namespace, std::process::id()),
        None,
        &FileFacts::default(),
        &no_programs(),
    );
    assert_eq!((batch.lines.len(), batch.pid_namespace), (0, 1));
    Ok(())
}


#[test]
fn own_agent_is_written_on_every_status_and_the_final_one() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let own_only = deliver_file(
        &fixture.sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(OWN_PID, "/own")]),
    )?;
    assert_eq!((own_only.own_agent, own_only.last_status), (1, Some(0)));
    assert_eq!(own_only.losses, FileLosses::default());
    let first = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(first.first().map(|event| at(event, "/ostyr/file_probe/own_agent")), Some(&1.into()));
    assert_eq!(first.first().map(|event| at(event, "/ostyr/file_probe/limited")), Some(&0.into()));
    let lossy = deliver_file(
        &fixture.sink,
        own_only,
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &Drained {
            records: vec![record(OWN_PID, "/own")],
            report: report(1),
        },
    )?;
    assert_eq!((lossy.own_agent, lossy.last_status, lossy.losses.base.limited), (TWO, Some(0), 1));
    assert!(final_file_status(&fixture.sink, &lossy)?);
    let last = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(last.last().map(|event| at(event, "/ostyr/file_probe/own_agent")), Some(&TWO.into()));
    assert!(!own_file_loss_text(0, 0, 0, 0).is_some_and(|text| text.contains("own_agent")));
    Ok(())
}


#[test]
fn the_kernel_filter_gets_the_tgid_only_from_the_initial_namespace_snapshot_and_zero_otherwise() -> TestResult {
    assert_eq!(kernel_own_tgid(&OWN), OWN_PID);
    assert_eq!(kernel_own_tgid(&FOREIGN_NAMESPACE), 0);
    let snapshot = own_process(other_namespace, OWN_PID);
    assert_eq!(kernel_own_tgid(&snapshot), 0);
    let unreadable = own_process(unreadable_namespace, OWN_PID);
    assert_eq!(kernel_own_tgid(&unreadable), 0);
    Ok(())
}


fn exec_entry() -> ProbeDrain {
    ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(Drained {
            records: Vec::new(),
            report: report(0),
        }),
        own_skipped: Some(KernelDropped::Counted(SOME_DROPPED)),
        decoy_hits: None,
        decoy_drained: None,
    }
}


fn file_entry(own_skipped: Option<KernelDropped>) -> ProbeDrain {
    ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(drained(Vec::new())),
        own_skipped,
        decoy_hits: None,
        decoy_drained: None,
    }
}


#[test]
fn the_file_entry_alone_gives_the_kernel_skip_count() -> TestResult {
    assert_eq!(file_own_skipped(&[exec_entry()]), None);
    assert_eq!(file_own_skipped(&[]), None);
    let both = [exec_entry(), file_entry(Some(KernelDropped::Unknown))];
    assert_eq!(file_own_skipped(&both), Some(KernelDropped::Unknown));
    Ok(())
}


#[test]
fn the_kernel_skip_count_accumulates_and_an_unreadable_or_lower_counter_is_never_zero_skipped() -> TestResult {
    let counted = add_own_kernel(FileDelivery::default(), Some(KernelDropped::Counted(SOME_DROPPED)));
    let twice = add_own_kernel(counted, Some(KernelDropped::Counted(1)));
    assert_eq!(
        twice.own_kernel,
        OwnKernel {
            skipped: SOME_DROPPED + 1,
            unknown: 0,
            went_down: 0
        }
    );
    let unknown = add_own_kernel(twice, Some(KernelDropped::Unknown));
    let down = add_own_kernel(unknown, Some(KernelDropped::CounterWentDown));
    assert_eq!(
        down.own_kernel,
        OwnKernel {
            skipped: SOME_DROPPED + 1,
            unknown: 1,
            went_down: 1
        }
    );
    let unchanged = add_own_kernel(down.clone(), None);
    assert_eq!(unchanged, down);
    let saturated = add_own_kernel(
        FileDelivery {
            own_kernel: OwnKernel {
                skipped: u64::MAX,
                unknown: u64::MAX,
                went_down: u64::MAX,
            },
            ..FileDelivery::default()
        },
        Some(KernelDropped::Counted(1)),
    );
    assert_eq!(saturated.own_kernel.skipped, u64::MAX);
    let saturated_unknown = add_own_kernel(saturated, Some(KernelDropped::Unknown));
    let saturated_down = add_own_kernel(saturated_unknown, Some(KernelDropped::CounterWentDown));
    assert_eq!(
        (saturated_down.own_kernel.unknown, saturated_down.own_kernel.went_down),
        (u64::MAX, u64::MAX)
    );
    Ok(())
}


#[test]
fn the_kernel_skip_count_is_written_apart_from_the_losses_survives_a_delivery_and_makes_the_final_status() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let skipped = add_own_kernel(FileDelivery::default(), Some(KernelDropped::Counted(SOME_DROPPED)));
    let kept = deliver_file(
        &fixture.sink,
        skipped,
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a")]),
    )?;
    assert_eq!(kept.own_kernel.skipped, SOME_DROPPED);
    assert_eq!(kept.losses, FileLosses::default());
    assert!(final_file_status(&fixture.sink, &kept)?);
    let status = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    let line = status.last().ok_or("no status")?;
    assert_eq!(at(line, "/ostyr/file_probe/own_agent_kernel"), &Value::from(SOME_DROPPED));
    assert_eq!(at(line, "/ostyr/file_probe/own_agent_kernel_unknown"), &Value::from(0));
    assert_eq!(at(line, "/ostyr/file_probe/own_agent_kernel_went_down"), &Value::from(0));
    assert_eq!(at(line, "/ostyr/file_probe/limited"), &Value::from(0));
    let unknown = add_own_kernel(FileDelivery::default(), Some(KernelDropped::Unknown));
    assert!(final_file_status(&fixture.sink, &unknown)?);
    let last = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(
        last.last().map(|event| at(event, "/ostyr/file_probe/own_agent_kernel_unknown")),
        Some(&1.into())
    );
    let quiet = FileDelivery::default();
    assert!(!final_file_status(&fixture.sink, &quiet)?);
    Ok(())
}


#[test]
fn a_final_status_is_owed_for_losses_user_space_own_drops_or_kernel_skips_alone() -> TestResult {
    assert!(!file_pending(&FileDelivery::default()));
    let lost = FileDelivery {
        losses: FileLosses {
            oversized: 1,
            ..FileLosses::default()
        },
        ..FileDelivery::default()
    };
    assert!(file_pending(&lost));
    let own = FileDelivery {
        own_agent: 1,
        ..FileDelivery::default()
    };
    assert!(file_pending(&own));
    let kernel = add_own_kernel(FileDelivery::default(), Some(KernelDropped::Unknown));
    assert!(file_pending(&kernel));
    Ok(())
}


#[test]
fn the_cap_is_half_the_exec_cap() -> TestResult {
    assert_eq!(FILE_SPOOL_DIVISOR, SIXTEEN);
    assert_eq!(file_cap(MAX_SPOOL), MAX_SPOOL / FILE_SPOOL_DIVISOR);
    assert_eq!(file_cap(FILE_SPOOL_DIVISOR - 1), 0);
    assert_eq!(FILE_SPOOL_DIVISOR, EXEC_DIVISOR_TWICE * agent_linux::exec_events::EXEC_SPOOL_DIVISOR);
    Ok(())
}


/// The fixture with a spool held at the low water, so a file event waits in its lane.
fn held_fixture(bound: u64) -> Result<Fixture, Box<dyn std::error::Error>> {
    let base = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    base.sink.settings.store(Arc::new(SourceSettings {
        max_spool_bytes: bound,
        ..SourceSettings::default()
    }));
    fs::write(&base.sink.sending, vec![b'x'; usize::try_from(bound.min(SPOOL_LOW_WATER_BYTES))?])?;
    Ok(base)
}


#[test]
fn a_file_flood_stops_at_the_share_of_its_own_lane_and_counts_each_refused_record() -> TestResult {
    let fixture = held_fixture(WIDE_SPOOL)?;
    let mut groups = FileGroups::default();
    let state = (0..FLOOD_RECORDS).try_fold(FileDelivery::default(), |state, drain| {
        let records = (0..RECORDS_PER_DRAIN)
            .map(|index| FileRecord {
                uid: 0,
                ..record(index, &format!("/tmp/{drain}-{index}/flood"))
            })
            .collect();
        deliver_file(&fixture.sink, state, &mut groups, &mut DocumentWindows::default(), &drained(records))
    })?;
    let share = file_cap(WIDE_SPOOL);
    let listing = listing_of(&mut fixture.sink.lock.lock(), &fixture.sink.spool, &FILE_LANE, WIDE_SPOOL)?;
    let waiting = waiting_bytes(&listing);
    assert!(waiting <= share && waiting > share / TWO_RECORDS, "{waiting} against {share}");
    let kept = listing
        .segments
        .iter()
        .map(|segment| fs::read_to_string(lanes_root(&fixture.sink.spool).join(FILE_LANE.name).join(segment_name(segment.number))))
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .map(|text| text.lines().count() as u64)
        .sum::<u64>();
    assert!(state.losses.base.spool_full > 0);
    assert_eq!(
        kept + state.losses.base.spool_full + state.losses.grouped,
        u64::from(FLOOD_RECORDS * RECORDS_PER_DRAIN)
    );
    Ok(())
}


#[test]
fn a_spool_bound_below_the_divisor_refuses_and_counts_every_file_batch() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let tiny = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings {
            max_spool_bytes: FILE_SPOOL_DIVISOR - 1,
            ..SourceSettings::default()
        })),
        ..fixture.sink.clone()
    };
    let state = deliver_file(
        &tiny,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a"), record(SECOND_PROBE_PID, "/b")]),
    )?;
    assert_eq!(state.losses.base.spool_full, TWO_RECORDS);
    assert!(!tiny.spool.exists());
    Ok(())
}


#[test]
fn an_oversized_and_a_bad_time_line_are_counted_and_never_written() -> TestResult {
    let small = make_fixture(clock_zero, SMALL_LIMIT)?;
    let state = deliver_file(
        &small.sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a")]),
    )?;
    assert_eq!(state.losses, FileLosses::default());
    assert!(datasets(&small.sink.spool, DATASET_FILE)?.is_empty());
    let status = datasets(&small.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(status.first().map(|event| at(event, "/ostyr/file_probe/oversized")), Some(&1.into()));
    let far = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        offset: far_offset,
        ..small.sink.clone()
    };
    let timed = deliver_file(
        &far,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a")]),
    )?;
    assert_eq!(timed.losses.base.bad_time, 1);
    assert_eq!(timed.last_status, None);
    Ok(())
}


const SOME_REASON: &str = "Btf";


fn health(state: FileState, reason: Option<&'static str>) -> FileHealth {
    FileHealth { state, reason }
}


#[test]
fn the_status_carries_the_state_and_every_loss_count_and_is_due_on_a_change_or_once_a_minute() -> TestResult {
    let counted = DrainReport {
        refused: SOME_REFUSED,
        kernel_dropped: KernelDropped::Counted(SOME_DROPPED),
        recursion_misses: RecursionMisses::Counted(SOME_LIMITED),
        ..report(SOME_LIMITED)
    };
    let losses = add_file_report(FileLosses::default(), &counted);
    assert_eq!(losses.base.recursion_missed, SOME_LIMITED);
    let unconfirmed = FileHealth::default();
    let unavailable = health(FileState::Unavailable, Some(SOME_REASON));
    assert!(status_due(&unconfirmed, None, None, 0));
    assert!(status_due(&unavailable, Some(&unconfirmed), Some(1), 1));
    assert!(status_due(
        &health(FileState::Unavailable, Some("Attach")),
        Some(&unavailable),
        Some(1),
        1
    ));
    assert!(!status_due(&unavailable, Some(&unavailable), Some(1), STATUS_INTERVAL_SECONDS));
    assert!(status_due(&unavailable, Some(&unavailable), Some(1), STATUS_INTERVAL_SECONDS + 1));
    let line: Value = serde_json::from_str(&file_status_line(
        &unavailable,
        &losses,
        0,
        &OwnKernel::default(),
        &stamp(),
        None,
        &ScanFaults::default(),
    ))?;
    assert_eq!(at(&line, "/event/dataset"), DATASET_FILE_STATUS);
    assert_eq!(at(&line, "/ostyr/file_probe/state"), "unavailable");
    assert_eq!(at(&line, "/ostyr/file_probe/reason"), SOME_REASON);
    assert_eq!(at(&line, "/ostyr/file_probe/limited"), SOME_LIMITED);
    assert_eq!(at(&line, "/ostyr/file_probe/kernel_dropped"), SOME_DROPPED);
    assert_eq!(at(&line, "/ostyr/file_probe/refused"), SOME_REFUSED);
    assert_eq!(at(&line, "/ostyr/file_probe/recursion_missed"), SOME_LIMITED);
    assert_eq!(at(&line, "/ostyr/file_probe/oversized"), 0);
    let quiet: Value = serde_json::from_str(&file_status_line(
        &unconfirmed,
        &losses,
        0,
        &OwnKernel::default(),
        &stamp(),
        None,
        &ScanFaults::default(),
    ))?;
    assert_eq!(at(&quiet, "/ostyr/file_probe/state"), "unconfirmed");
    assert_eq!(at(&quiet, "/ostyr/file_probe/reason"), &NULL);
    let text = file_status_line(&unavailable, &losses, 0, &OwnKernel::default(), &stamp(), None, &ScanFaults::default());
    assert!(siem_ingest::parse::check_message(text.as_bytes(), ENVELOPE_LIMIT).is_ok());
    assert!(siem_ingest::parse::check_message(
        file_line(&record(SOME_PID, "/a"), &stamp(), None, &FileFacts::default()).as_bytes(),
        ENVELOPE_LIMIT
    )
    .is_ok());
    assert!(siem_ingest::parse::check_message(
        file_status_line(&unavailable, &losses, 0, &OwnKernel::default(), "", None, &ScanFaults::default()).as_bytes(),
        ENVELOPE_LIMIT
    )
    .is_err());
    Ok(())
}


#[test]
fn every_state_has_its_own_word_and_the_default_is_unconfirmed() -> TestResult {
    let words: Vec<&str> = [FileState::Unconfirmed, FileState::Unavailable, FileState::Disabled, FileState::NotBuilt]
        .into_iter()
        .map(state_name)
        .collect();
    assert_eq!(words, ["unconfirmed", "unavailable", "disabled", "not_built"]);
    assert_eq!(FileHealth::default().state, FileState::Unconfirmed);
    Ok(())
}


#[test]
fn an_attached_probe_reads_unconfirmed_and_a_state_change_writes_a_status_line_inside_the_interval() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let first = deliver_file(
        &fixture.sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![]),
    )?;
    assert_eq!(first.written, Some(FileHealth::default()));
    let changed = FileDelivery {
        health: health(FileState::Unavailable, Some(SOME_REASON)),
        ..first.clone()
    };
    let second = deliver_file(
        &fixture.sink,
        changed,
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![]),
    )?;
    let states: Vec<Value> = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(states.len(), LEN_TWO);
    assert_eq!(
        states.first().map(|event| at(event, "/ostyr/file_probe/state")),
        Some(&"unconfirmed".into())
    );
    assert_eq!(
        states.last().map(|event| at(event, "/ostyr/file_probe/reason")),
        Some(&SOME_REASON.into())
    );
    let quiet = deliver_file(
        &fixture.sink,
        second,
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![]),
    )?;
    assert_eq!(datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?.len(), LEN_TWO);
    assert_eq!(quiet.written, Some(health(FileState::Unavailable, Some(SOME_REASON))));
    Ok(())
}


#[test]
fn the_empty_drain_loses_nothing() -> TestResult {
    let state = add_file_report(FileLosses::default(), &empty_file_drain().report);
    assert_eq!(state, FileLosses::default());
    Ok(())
}


#[test]
fn the_status_is_held_to_the_whole_bound_and_a_refused_one_stays_pending() -> TestResult {
    let fixture = held_fixture(MAX_SPOOL)?;
    let share = file_cap(MAX_SPOOL);
    let full = ["x".repeat(usize::try_from(share)? - 1)];
    let sink = &fixture.sink;
    assert!(append_lane(&sink.lock, &sink.spool, &sink.sending, &FILE_LANE, share, &full)?);
    let state = deliver_file(
        &fixture.sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a")]),
    )?;
    assert_eq!(state.losses.base.spool_full, 1);
    assert_eq!(state.last_status, None);
    fs::write(&fixture.sink.sending, "")?;
    let recovered = deliver_file(
        &fixture.sink,
        state,
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![]),
    )?;
    let status = datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?;
    assert_eq!(status.first().map(|event| at(event, "/ostyr/file_probe/spool_full")), Some(&1.into()));
    assert_eq!(recovered.losses, FileLosses::default());
    assert_eq!(recovered.last_status, Some(0));
    let later = make_fixture(clock_sixty, ENVELOPE_LIMIT)?;
    let kept = deliver_file(
        &later.sink,
        FileDelivery {
            last_status: Some(LAST_STATUS),
            written: Some(FileHealth::default()),
            ..FileDelivery::default()
        },
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &Drained {
            records: Vec::new(),
            report: report(1),
        },
    )?;
    assert_eq!(kept.last_status, Some(LAST_STATUS));
    assert_eq!(kept.losses.base.limited, 1);
    Ok(())
}


#[test]
fn a_final_status_is_written_within_the_whole_bound_unless_it_cannot_be_stamped() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let far = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        offset: far_offset,
        ..fixture.sink.clone()
    };
    let losses = FileLosses {
        oversized: 1,
        ..FileLosses::default()
    };
    let pending = FileDelivery {
        losses,
        ..FileDelivery::default()
    };
    assert!(!final_file_status(&fixture.sink, &FileDelivery::default())?);
    assert!(!final_file_status(&far, &pending)?);
    assert!(final_file_status(&fixture.sink, &pending)?);
    assert_eq!(datasets(&fixture.sink.spool, DATASET_FILE_STATUS)?.len(), 1);
    Ok(())
}


#[test]
fn a_failing_write_stops_the_probe_and_keeps_the_report_counts() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    fs::create_dir(fixture.dir.path().join("blocked"))?;
    let broken = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: fixture.dir.path().join("blocked"),
        ..fixture.sink.clone()
    };
    let batch = Drained {
        report: report(SOME_LIMITED),
        ..drained(vec![record(SOME_PID, "/a")])
    };
    assert!(deliver_file(
        &broken,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &batch
    )
    .is_err());
    let stop = AtomicBool::new(false);
    let (sender, receiver) = channel();
    let after = deliver_file_or_stop(
        &broken,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &batch,
        &stop,
        &sender,
    );
    assert_eq!(after.losses.base.limited, SOME_LIMITED);
    assert!(stop.load(Ordering::Relaxed));
    assert_eq!(receiver.try_iter().count(), 1);
    drop(receiver);
    let orphan = AtomicBool::new(false);
    assert_eq!(
        deliver_file_or_stop(
            &broken,
            FileDelivery::default(),
            &mut FileGroups::default(),
            &mut DocumentWindows::default(),
            &batch,
            &orphan,
            &sender
        ),
        after
    );
    assert!(orphan.load(Ordering::Relaxed));
    Ok(())
}


#[test]
fn the_own_loss_text_names_the_kind_and_appears_only_with_a_loss() -> TestResult {
    assert_eq!(own_file_loss_text(0, 0, 0, 0), None);
    let text = own_file_loss_text(1, 0, 0, 0).ok_or("no text")?;
    assert!(text.starts_with("file producer lost events"), "{text}");
    assert!(own_file_loss_text(0, 1, 0, 0).is_some() && own_file_loss_text(0, 0, 1, 0).is_some());
    Ok(())
}


#[test]
fn the_file_drain_of_a_poll_is_its_file_entry_or_none() -> TestResult {
    let exec = ProbeDrain {
        name: "exec",
        drained: ProbeDrained::Exec(Drained {
            records: Vec::new(),
            report: report(0),
        }),
        own_skipped: None,
        decoy_hits: None,
        decoy_drained: None,
    };
    let file = ProbeDrain {
        name: "file",
        drained: ProbeDrained::File(drained(vec![record(SOME_PID, "/a")])),
        own_skipped: Some(KernelDropped::Counted(SOME_DROPPED)),
        decoy_hits: None,
        decoy_drained: None,
    };
    let mut only_exec = vec![exec.clone()];
    let mut polled = vec![exec, file];
    assert_eq!(take_file_drain(&mut polled).map(|found| found.records.len()), Some(1));
    assert_eq!(take_file_drain(&mut polled).map(|found| found.records.len()), Some(0));
    assert!(take_file_drain(&mut only_exec).is_none());
    assert_eq!(Losses::default(), FileLosses::default().base);
    Ok(())
}


#[test]
fn a_failure_after_the_stop_is_still_sent_once() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    fs::create_dir(fixture.dir.path().join("blocked"))?;
    let broken = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: fixture.dir.path().join("blocked"),
        ..fixture.sink.clone()
    };
    let stop = AtomicBool::new(true);
    let (sender, receiver) = channel();
    deliver_file_or_stop(
        &broken,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/a")]),
        &stop,
        &sender,
    );
    assert_eq!(receiver.try_iter().count(), 1);
    Ok(())
}


#[test]
fn a_canary_count_is_a_key_of_the_status_never_a_pending_loss_and_the_new_states_have_words() -> TestResult {
    let losses = FileLosses {
        canary: CANARY_COUNT,
        ..FileLosses::default()
    };
    let line: Value = serde_json::from_str(&file_status_line(
        &FileHealth::default(),
        &losses,
        0,
        &OwnKernel::default(),
        &stamp(),
        None,
        &ScanFaults::default(),
    ))?;
    assert_eq!(line.pointer("/ostyr/file_probe/canary").and_then(Value::as_u64), Some(CANARY_COUNT));
    let delivery = FileDelivery {
        losses,
        ..FileDelivery::default()
    };
    assert!(!file_pending(&delivery));
    assert_eq!((state_name(FileState::Attached), state_name(FileState::Stalled)), ("attached", "stalled"));
    Ok(())
}


const CANARY_COUNT: u64 = 3;


const DECOY_HIT_COUNT: u64 = 3;


#[test]
fn a_decoy_record_carries_the_decoy_column_as_one_and_any_other_record_has_none() -> TestResult {
    let plain: Value = serde_json::from_str(&file_line(&record(SOME_PID, "/a"), &stamp(), None, &FileFacts::default()))?;
    let decoy: Value = serde_json::from_str(&file_line(
        &FileRecord {
            decoy: true,
            ..record(SOME_PID, "/root/.aws/credentials")
        },
        &stamp(),
        None,
        &FileFacts::default(),
    ))?;
    assert_eq!(plain.pointer("/ostyr/file/decoy"), None);
    assert_eq!(decoy.pointer("/ostyr/file/decoy"), Some(&1.into()));
    assert_eq!(decoy.pointer("/ostyr/file/mode"), plain.pointer("/ostyr/file/mode"));
    Ok(())
}


const THREE_MORE: u64 = 3;


#[test]
fn the_status_line_names_every_decoy_counter() -> TestResult {
    let losses = FileLosses {
        decoy: DecoyLosses {
            set_changed: 1,
            refused: TWO,
            duplicates: DECOY_HIT_COUNT,
            kept: DECOY_HIT_COUNT + TWO,
            skipped_lines: DECOY_HIT_COUNT + THREE_MORE,
            lost: DECOY_HIT_COUNT + 1,
            ring_dropped: DECOY_HIT_COUNT + THREE_MORE + TWO,
        },
        ..FileLosses::default()
    };
    let line: Value = serde_json::from_str(&file_status_line(
        &FileHealth::default(),
        &losses,
        0,
        &OwnKernel::default(),
        &stamp(),
        None,
        &ScanFaults::default(),
    ))?;
    let counted: Vec<Option<u64>> = ["set_changed", "refused", "duplicates", "kept", "skipped_lines", "lost", "ring_dropped"]
        .iter()
        .map(|name| line.pointer(&format!("/ostyr/file_probe/decoy_{name}")).and_then(Value::as_u64))
        .collect();
    assert_eq!(
        counted,
        [
            Some(1),
            Some(TWO),
            Some(DECOY_HIT_COUNT),
            Some(DECOY_HIT_COUNT + TWO),
            Some(DECOY_HIT_COUNT + THREE_MORE),
            Some(DECOY_HIT_COUNT + 1),
            Some(DECOY_HIT_COUNT + THREE_MORE + TWO)
        ]
    );
    assert!(file_pending(&FileDelivery {
        losses,
        ..FileDelivery::default()
    }));
    Ok(())
}


#[test]
fn the_decoy_hits_of_a_poll_come_from_the_file_entry_only_and_the_loss_line_names_the_decoy_flag() -> TestResult {
    let hit = DecoyHit { key: [1, 1, 0, 0], hits: 1 };
    let with_hits = ProbeDrain {
        decoy_hits: Some(vec![hit]),
        ..file_entry(None)
    };
    let exec_with_hits = ProbeDrain {
        decoy_drained: None,
        name: "exec",
        drained: ProbeDrained::Exec(missing_exec_drain()),
        own_skipped: None,
        decoy_hits: Some(vec![hit]),
    };
    assert_eq!(file_hits(&[exec_with_hits, with_hits]), Some(&vec![hit]));
    assert_eq!(file_hits(&[file_entry(None)]), None);
    let line: Value = serde_json::from_str(&decoy_lost_line("decoy index 0 opened 2 times, records lost", &stamp(), None))?;
    assert_eq!(line.pointer("/ostyr/file/decoy"), Some(&1.into()));
    assert_eq!(line.pointer("/message"), Some(&"decoy index 0 opened 2 times, records lost".into()));
    assert_eq!(line.pointer("/event/dataset"), Some(&DATASET_FILE.into()));
    Ok(())
}


const HOST_NAME: &str = "lab-host-1";


const MIN_HOST_LINES: usize = 3;


#[test]
fn every_file_event_carries_the_host_name_and_none_is_absent_without_one() -> TestResult {
    let named = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let sink = ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: crate::support::no_paths(),
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        host: Some(HOST_NAME.to_owned()),
        ..named.sink.clone()
    };
    let lossy = deliver_file(
        &sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained(vec![record(SOME_PID, "/etc/passwd")]),
    )?;
    assert!(final_file_status(&sink, &FileDelivery { own_agent: 1, ..lossy })?);
    assert!(write_health_status(&sink, &FileHealth::default(), 0)?);
    let lines: Vec<Value> = std::fs::read_to_string(&sink.spool)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    assert!(lines.len() >= MIN_HOST_LINES);
    lines.iter().for_each(|event| assert_eq!(at(event, "/host/name"), HOST_NAME));
    let batch = file_lines(
        &[record(SOME_PID, "/a")],
        OFFSET_NANOS,
        ENVELOPE_LIMIT,
        &OWN,
        Some(HOST_NAME),
        &FileFacts::default(),
        &no_programs(),
    );
    assert!(batch.lines.iter().all(|line| line.contains(HOST_NAME)));
    let lost: Value = serde_json::from_str(&decoy_lost_line("decoy index 0 opened 2 times, records lost", &stamp(), Some(HOST_NAME)))?;
    assert_eq!(at(&lost, "/host/name"), HOST_NAME);
    assert_eq!(at(&lost, "/host/hostname"), HOST_NAME);
    let anonymous: Value = serde_json::from_str(&decoy_lost_line("x", &stamp(), None))?;
    assert!(anonymous.pointer("/host").is_none());
    Ok(())
}


fn facts_with(numbers: impl IntoIterator<Item = u32>) -> FileFacts {
    FileFacts {
        created_unseen: false,
        namespaces: Arc::new(HostNamespaces {
            numbers: Some(numbers.into_iter().collect::<BTreeSet<u32>>()),
            faults: ScanFaults::default(),
        }),
    }
}


fn opened(mode: u32, decoy: bool) -> FileRecord {
    FileRecord {
        mode,
        decoy,
        ..record(SOME_PID, "/a")
    }
}


/// Pairs of `mode` read on real kernels: the file of the overlay, then the one under it (6.12, 6.8 and 5.14, 6.1 and 5.15, 7.0).
const OVERLAY_PAIRS: [(u32, u32); 4] = [
    (0x0011_8002, 0x2101_8002),
    (0x0011_8002, 0x2201_8002),
    (0x0011_8002, 0x2401_8002),
    (0x0411_8002, 0x2501_8002),
];


const REWRITTEN_MODE: u32 = 0x0001_8002;


/// `mode` of a new file, as the kernel gives it.
const NEW_MODE: u32 = 0x0011_8002;


const NEIGHBOUR_MODES: [u32; 2] = [0x0021_8002, 0x0009_8002];


const HOST_NAMESPACE: u32 = 4_026_531_841;


const SERVICE_NAMESPACE: u32 = 4_026_532_298;


const CONTAINER_NAMESPACE: u32 = 4_026_532_303;


#[test]
fn a_new_file_is_created_and_an_existing_one_rewritten() -> TestResult {
    assert_eq!(action_of(&opened(NEW_MODE, false), false), ("file_created", "creation"));
    assert_eq!(action_of(&opened(REWRITTEN_MODE, false), false), ("file_rewritten", "change"));
    NEIGHBOUR_MODES
        .into_iter()
        .for_each(|neighbour| assert_eq!(action_of(&opened(neighbour, false), false).0, "file_rewritten"));
    Ok(())
}


#[test]
fn a_kernel_that_cannot_tell_and_a_decoy_leave_the_word_open() -> TestResult {
    [FMODE_CREATED, 0].into_iter().for_each(|mode| {
        assert_eq!(action_of(&opened(mode, false), true), ("open", "access"));
        assert_eq!(action_of(&opened(mode, true), false), ("open", "access"));
    });
    Ok(())
}


#[test]
fn the_second_record_of_an_overlay_is_neither_created_nor_rewritten() -> TestResult {
    OVERLAY_PAIRS.into_iter().for_each(|(asked, under)| {
        let words = [asked, asked & !FMODE_CREATED, under].map(|mode| action_of(&opened(mode, false), false).0);
        assert_eq!(words, ["file_created", "file_rewritten", "open"]);
    });
    Ok(())
}


fn seen_from(namespace: u32, facts: &FileFacts) -> Result<Value, Box<dyn std::error::Error>> {
    let from = FileRecord {
        mount_namespace: namespace,
        ..opened(REWRITTEN_MODE, false)
    };
    Ok(serde_json::from_str(&file_line(&from, &stamp(), None, facts))?)
}


#[test]
fn only_a_namespace_that_is_not_known_is_marked_as_another_mount() -> TestResult {
    let facts = facts_with([HOST_NAMESPACE, SERVICE_NAMESPACE]);
    let container = seen_from(CONTAINER_NAMESPACE, &facts)?;
    assert_eq!(at(&container, "/ostyr/file/other_mount"), 1);
    assert_eq!(at(&container, "/ostyr/file/mount_namespace"), CONTAINER_NAMESPACE);
    let no_list = FileFacts::default();
    let known = [
        (HOST_NAMESPACE, &facts),
        (SERVICE_NAMESPACE, &facts),
        (0, &facts),
        (CONTAINER_NAMESPACE, &no_list),
    ];
    let events: Vec<Value> = known
        .into_iter()
        .map(|(namespace, list)| seen_from(namespace, list))
        .collect::<Result<_, _>>()?;
    events
        .iter()
        .for_each(|event| assert!(event.pointer("/ostyr/file/other_mount").is_none(), "{event}"));
    Ok(())
}


#[test]
fn each_record_of_a_drain_gets_its_own_word_and_its_own_mount() -> TestResult {
    let wanted = [
        (FMODE_CREATED, HOST_NAMESPACE),
        (REWRITTEN_MODE, CONTAINER_NAMESPACE),
        (FMODE_NOACCOUNT, HOST_NAMESPACE),
    ];
    let records = wanted.map(|(mode, namespace)| FileRecord {
        mount_namespace: namespace,
        ..opened(mode, false)
    });
    let batch = file_lines(
        &records,
        OFFSET_NANOS,
        ENVELOPE_LIMIT,
        &OWN,
        None,
        &facts_with([HOST_NAMESPACE]),
        &no_programs(),
    );
    assert!(batch
        .lines
        .iter()
        .all(|line| siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).is_ok()));
    let events: Vec<Value> = batch.lines.iter().map(|line| serde_json::from_str(line)).collect::<Result<_, _>>()?;
    let told: Vec<(&Value, &Value, bool)> = events
        .iter()
        .map(|event| {
            let marked = event.pointer("/ostyr/file/other_mount").is_some();
            (at(event, "/event/action"), at(event, "/event/type/0"), marked)
        })
        .collect();
    assert_eq!(
        serde_json::json!(told),
        serde_json::json!([
            ["file_created", "creation", false],
            ["file_rewritten", "change", true],
            ["open", "access", false]
        ])
    );
    Ok(())
}


#[test]
fn a_drain_uses_the_live_list_and_the_release_and_each_status_line_names_what_the_scan_missed() -> TestResult {
    let fixture = make_fixture(clock_zero, ENVELOPE_LIMIT)?;
    let sink = ExecSink {
        namespaces: Arc::new(ArcSwap::from_pointee(HostNamespaces {
            numbers: Some(BTreeSet::from([HOST_NAMESPACE])),
            faults: ScanFaults {
                unreadable: false,
                processes_over: true,
                namespaces_over: true,
            },
        })),
        created_unseen: true,
        ..fixture.sink
    };
    let drained = Drained {
        records: vec![FileRecord {
            mount_namespace: CONTAINER_NAMESPACE,
            ..opened(FMODE_CREATED, false)
        }],
        ..empty_file_drain()
    };
    deliver_file(
        &sink,
        FileDelivery::default(),
        &mut FileGroups::default(),
        &mut DocumentWindows::default(),
        &drained,
    )?;
    deliver_decoy_ring(&sink, &drained, &StartTable::default(), 1)?;
    assert!(write_health_status(&sink, &FileHealth::default(), 1)?);
    let pending = FileDelivery {
        own_agent: 1,
        ..FileDelivery::default()
    };
    assert!(final_file_status(&sink, &pending)?);
    let text = fs::read_to_string(&sink.spool)?;
    let events: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let (files, others): (Vec<&Value>, Vec<&Value>) = events.iter().partition(|event| at(event, "/event/dataset") == DATASET_FILE);
    let words: Vec<(&Value, &Value)> = files
        .iter()
        .map(|event| (at(event, "/event/action"), at(event, "/ostyr/file/other_mount")))
        .collect();
    assert_eq!(serde_json::json!(words), serde_json::json!([["open", 1], ["open", 1]]));
    let states: Vec<&Value> = others
        .into_iter()
        .filter(|event| at(event, "/event/dataset") == DATASET_FILE_STATUS)
        .collect();
    assert_eq!(states.len(), LEN_TWO + 1);
    states.iter().for_each(|event| {
        assert_eq!(at(event, "/ostyr/file_probe/mount_scan_processes_over"), 1);
        assert_eq!(at(event, "/ostyr/file_probe/mount_scan_namespaces_over"), 1);
        assert_eq!(at(event, "/ostyr/file_probe/mount_scan_unreadable"), &NULL);
    });
    Ok(())
}


#[test]
fn a_status_line_names_a_scan_that_could_not_read_process_1_and_nothing_when_all_is_well() -> TestResult {
    let said = |faults: ScanFaults| -> Result<Value, serde_json::Error> {
        let line = file_status_line(
            &FileHealth::default(),
            &FileLosses::default(),
            0,
            &OwnKernel::default(),
            &stamp(),
            None,
            &faults,
        );
        serde_json::from_str(&line)
    };
    let blind = said(ScanFaults {
        unreadable: true,
        ..ScanFaults::default()
    })?;
    assert_eq!(at(&blind, "/ostyr/file_probe/mount_scan_unreadable"), 1);
    assert_eq!(at(&blind, "/ostyr/file_probe/mount_scan_processes_over"), &NULL);
    let well = said(ScanFaults::default())?;
    assert!(!well.to_string().contains("mount_scan"), "{well}");
    Ok(())
}
