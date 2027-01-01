use crate::support::LEN_TWO;
use crate::types::TestResult;
use agent_linux::exec_events::ExecSink;
use agent_linux::exec_path::{PathEnv, MAX_PATH_TEXT_BYTES, NANOS_PER_TICK, START_TOLERANCE_TICKS};
use agent_linux::file_events::{deliver_decoy_ring, file_line, DecoyRingOutcome, FileFacts, OwnProcess, MAX_FILE_LINE_BYTES};
use agent_linux::file_program::{latest_start, note_starts, StartTable};
use agent_linux::model::SourceSettings;
use agent_linux::mount_scan::HostNamespaces;
use agent_linux::types::SpoolLock;
use arc_swap::ArcSwap;
use ebpf_probes::drain::{DrainReport, Drained, KernelDropped, RecursionMisses};
use ebpf_probes::record::{ExecRecord, FileRecord, FilenameStatus, FILE_PATH_BYTES};
use rustix::process::Pid;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use tempfile::{tempdir, TempDir};


const SECOND_NANOS: u64 = 1_000_000_000;


/// The tick of an open made one second after the boot.
const OPEN_TICK: u64 = 100;


const SLEPT_TICKS: u64 = 500;


const OFFSET_NANOS: i128 = 1_700_000_000_000_000_000;


const ENVELOPE_LIMIT: usize = 1_048_576;


const OWN_PID: u32 = 1_000_000;


const CAT: u32 = 11;


const GONE: u32 = 12;


const REFUSED: u32 = 13;


const REUSED: u32 = 14;


const BORN_LATER: u32 = 15;


const NO_FILE: u32 = 16;


const LONG_NAME: u32 = 17;


const NO_NAME: u32 = 18;


const ESCAPES: u32 = 19;


const RAW_BYTES: u32 = 20;


const WIDEST: u32 = 21;


const DELETED: u32 = 22;


const BORN_AT_TOLERANCE: u32 = 23;


const LINE_FEEDS: u32 = 24;


/// The bound the table is promised to have, written out so that a changed constant fails.
const STARTS_KEPT: usize = 4_096;


const NAME_BYTES: usize = 15;


const SOME_DEVICE: u32 = 77;


const SOME_INODE: u64 = 9;


const LINE_OF_ANOTHER_FILE: &str = r#"{"@timestamp":"2023-11-14T22:13:21Z","ecs":{"version":"8.11"},"event":{"action":"file_rewritten","category":["file"],"dataset":"ostyr.file","kind":"event","type":["change"]},"file":{"device":77,"inode":"9","path":"/root/x"},"ostyr":{"file":{"flags":0,"mode":1,"mount_namespace":0,"path_error":false,"too_long":false,"unlinked":false}},"process":{"pid":11,"real_user":{"id":"0"}}}"#;


fn stat_text(start: u64) -> Vec<u8> {
    format!("7 (a) b) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 {start} 0 0").into_bytes()
}


fn missing() -> io::Result<Vec<u8>> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn refused() -> io::Result<Vec<u8>> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn name_of(pid: u32) -> io::Result<Vec<u8>> {
    match pid {
        LONG_NAME => Ok(vec![b'n'; NAME_BYTES + 1 + 1]),
        NO_NAME => refused(),
        ESCAPES => Ok(b"a\x1b[2J\"\n".to_vec()),
        LINE_FEEDS => Ok(b"a\n\n".to_vec()),
        RAW_BYTES => Ok(b"\xff\xfe\n".to_vec()),
        WIDEST => Ok([vec![HIGH_BYTE; NAME_BYTES], b"\n".to_vec()].concat()),
        _ => Ok(b"cat\n".to_vec()),
    }
}


const HIGH_BYTE: u8 = 0xff;


/// Holds a file once the name of `REUSED` was read: from then on its pid belongs to another process. One test reads that pid.
static REUSED_DIR: LazyLock<Result<TempDir, String>> = LazyLock::new(|| tempdir().map_err(|error| error.to_string()));


fn reused_mark() -> io::Result<PathBuf> {
    let dir = REUSED_DIR.as_ref().map_err(|reason| io::Error::other(reason.clone()))?;
    Ok(dir.path().join("named"))
}


fn read_file(pid: Pid, name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    let number = pid.as_raw_nonzero().get().unsigned_abs();
    match (number, name) {
        (GONE, _) => missing(),
        (REFUSED, _) => refused(),
        (REUSED, "comm") => {
            std::fs::write(reused_mark()?, "")?;
            name_of(number)
        }
        (REUSED, "stat") if reused_mark()?.exists() => Ok(stat_text(OPEN_TICK)),
        (REUSED, "stat") => Ok(stat_text(OPEN_TICK - 1)),
        (BORN_LATER, "stat") => Ok(stat_text(OPEN_TICK + START_TOLERANCE_TICKS + 1)),
        (BORN_AT_TOLERANCE, "stat") => Ok(stat_text(OPEN_TICK + START_TOLERANCE_TICKS)),
        (_, "stat") => Ok(stat_text(OPEN_TICK)),
        (OWN_PID, "comm") => Ok(b"ostyr\n".to_vec()),
        (_, "comm") => name_of(number),
        _ => missing(),
    }
}


fn read_link(pid: Pid, name: &str, _cap: usize) -> io::Result<Vec<u8>> {
    match (pid.as_raw_nonzero().get().unsigned_abs(), name) {
        (NO_FILE | GONE, "exe") => missing(),
        (REFUSED, "exe") => refused(),
        (ESCAPES, "exe") => Ok(b"/tmp/\x1b[2J\n\"".to_vec()),
        (RAW_BYTES, "exe") => Ok(b"/tmp/\xff".to_vec()),
        (WIDEST, "exe") => Ok([b"/".as_slice(), &[HIGH_BYTE; MAX_PATH_TEXT_BYTES]].concat()),
        (DELETED, "exe") => Ok(b"/tmp/x (deleted)".to_vec()),
        (OWN_PID, "exe") => Ok(b"/usr/local/bin/ostyr-agent-linux".to_vec()),
        (_, "exe") => Ok(b"/usr/bin/cat".to_vec()),
        _ => missing(),
    }
}


fn no_lead() -> u64 {
    0
}


fn slept() -> u64 {
    SLEPT_TICKS * NANOS_PER_TICK
}


fn fixed_offset() -> i128 {
    OFFSET_NANOS
}


fn sink_in(dir: &Path, line_limit: usize, boot_lead: fn() -> u64) -> ExecSink {
    ExecSink {
        read_cgroup: crate::support::no_cgroup,
        cgroup: crate::support::no_cgroup_env(),
        paths: PathEnv {
            read_file,
            read_link,
            boot_lead,
        },
        docker: Default::default(),
        namespaces: Default::default(),
        created_unseen: false,
        spool: dir.join("spool"),
        sending: dir.join("sending"),
        lock: SpoolLock::default(),
        settings: Arc::new(ArcSwap::from_pointee(SourceSettings::default())),
        offset: fixed_offset,
        monotonic: no_lead,
        line_limit,
        host: None,
        own: OwnProcess {
            pid: OWN_PID,
            initial_namespace: true,
        },
    }
}


fn opened(pid: u32, decoy: bool) -> FileRecord {
    FileRecord {
        pid,
        uid: 0,
        flags: 0,
        mode: 1,
        too_long: false,
        path_error: false,
        unlinked: false,
        decoy,
        monotonic_ns: SECOND_NANOS,
        device: SOME_DEVICE,
        inode: SOME_INODE,
        mount_namespace: 0,
        path: "/root/x".to_owned(),
    }
}


fn started(pid: u32, monotonic_ns: u64, name: &str) -> ExecRecord {
    ExecRecord {
        pid,
        ppid: 1,
        uid: 0,
        gid: 0,
        monotonic_ns,
        comm: name.to_owned(),
        filename_status: FilenameStatus::Complete,
        filename_length: 0,
        filename: format!("/usr/bin/{name}"),
        cgroup_id: 0,
    }
}


fn table_of(records: &[ExecRecord]) -> StartTable {
    let mut table = StartTable::default();
    note_starts(&mut table, records);
    table
}


/// The lines the decoy ring writes for these records, each one accepted by the store's own check.
fn written(
    line_limit: usize,
    boot_lead: fn() -> u64,
    records: Vec<FileRecord>,
    starts: &StartTable,
) -> Result<(DecoyRingOutcome, Vec<String>), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let sink = sink_in(dir.path(), line_limit, boot_lead);
    let drained = Drained {
        records,
        report: DrainReport {
            delivered: 0,
            refused: 0,
            first_refused_len: None,
            limited: 0,
            kernel_dropped: KernelDropped::Counted(0),
            recursion_misses: RecursionMisses::Unsupported,
            more_pending: false,
        },
    };
    let outcome = deliver_decoy_ring(&sink, &drained, starts, 1)?;
    let lines: Vec<String> = std::fs::read_to_string(&sink.spool)?.lines().map(str::to_owned).collect();
    lines
        .iter()
        .try_for_each(|line| siem_ingest::parse::check_message(line.as_bytes(), ENVELOPE_LIMIT).map(|_| ()))?;
    Ok((outcome, lines))
}


/// Name, executable, cut, source and mark of the lines of these decoy opens.
fn programs(pids: &[u32], starts: &StartTable) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let records = pids.iter().map(|pid| opened(*pid, true)).collect();
    let (_, lines) = written(ENVELOPE_LIMIT, no_lead, records, starts)?;
    lines.iter().map(|line| program_fields(line)).collect()
}


fn program_fields(line: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let event: Value = serde_json::from_str(line)?;
    let read = |pointer: &str| event.pointer(pointer).cloned().unwrap_or(Value::Null);
    Ok(json!([
        read("/process/name"),
        read("/process/executable"),
        read("/process/executable_cut"),
        read("/ostyr/file/program_source"),
        read("/ostyr/file/program_unread"),
    ]))
}


fn unread() -> Value {
    json!([null, null, null, null, 1])
}


#[test]
fn the_line_of_a_decoy_names_the_program_that_opened_it() -> TestResult {
    let told = programs(&[CAT, DELETED, BORN_AT_TOLERANCE], &StartTable::default())?;
    let expected = json!([
        ["cat", "/usr/bin/cat", null, "proc", null],
        ["cat", "/tmp/x (deleted)", null, "proc", null],
        ["cat", "/usr/bin/cat", null, "proc", null]
    ]);
    assert_eq!(json!(told), expected);
    Ok(())
}


#[test]
fn the_line_of_another_file_keeps_every_byte() -> TestResult {
    let starts = table_of(&[started(CAT, 1, "cat")]);
    let (outcome, lines) = written(ENVELOPE_LIMIT, no_lead, vec![opened(CAT, false)], &starts)?;
    assert_eq!(lines, [LINE_OF_ANOTHER_FILE]);
    assert_eq!(outcome.delivered.len(), 1);
    Ok(())
}


#[test]
fn a_program_nobody_can_tell_leaves_its_line_with_the_mark() -> TestResult {
    let pids = [GONE, REFUSED, REUSED, BORN_LATER, NO_FILE, LONG_NAME, NO_NAME, 0, u32::MAX];
    let told = programs(&pids, &StartTable::default())?;
    assert_eq!(told, vec![unread(); pids.len()]);
    Ok(())
}


#[test]
fn the_time_the_machine_slept_is_added_to_the_open() -> TestResult {
    let (_, lines) = written(ENVELOPE_LIMIT, slept, vec![opened(BORN_LATER, true)], &StartTable::default())?;
    let line = lines.first().ok_or("no line")?;
    assert_eq!(program_fields(line)?, json!(["cat", "/usr/bin/cat", null, "proc", null]));
    Ok(())
}


#[test]
fn a_name_is_escaped_and_loses_one_line_feed_only() -> TestResult {
    let told = programs(&[ESCAPES, RAW_BYTES, LINE_FEEDS], &StartTable::default())?;
    let expected = json!([
        ["a\\x1b[2J\"", "/tmp/\\x1b[2J\\x0a\"", null, "proc", null],
        ["\\xff\\xfe", "/tmp/\\xff", null, "proc", null],
        ["a\\x0a", "/usr/bin/cat", null, "proc", null]
    ]);
    assert_eq!(json!(told), expected);
    Ok(())
}


#[test]
fn a_program_that_ended_is_named_by_its_start_and_a_live_one_by_its_process() -> TestResult {
    let pids = [GONE, BORN_LATER, NO_FILE, LONG_NAME];
    let starts: Vec<ExecRecord> = pids.iter().chain([&CAT]).map(|pid| started(*pid, SECOND_NANOS, "python3")).collect();
    let told = programs(&pids, &table_of(&starts))?;
    assert_eq!(told, vec![json!(["python3", "/usr/bin/python3", null, "exec", null]); pids.len()]);
    let live = programs(&[CAT], &table_of(&starts))?;
    assert_eq!(live, [json!(["cat", "/usr/bin/cat", null, "proc", null])]);
    Ok(())
}


#[test]
fn the_start_is_the_latest_of_its_pid_that_is_not_after_the_open() -> TestResult {
    let around = [
        started(GONE, SECOND_NANOS - 1, "before"),
        started(GONE, 1, "oldest"),
        started(REFUSED, SECOND_NANOS, "neighbour"),
        started(GONE, SECOND_NANOS + 1, "after"),
    ];
    let table = table_of(&around);
    assert_eq!(programs(&[GONE], &table)?, [json!(["before", "/usr/bin/before", null, "exec", null])]);
    let after_only = table_of(&[started(GONE, SECOND_NANOS + 1, "after")]);
    assert_eq!(programs(&[GONE], &after_only)?, [unread()]);
    assert_eq!(latest_start(&table, GONE, 0), None);
    Ok(())
}


#[test]
fn a_start_without_a_usable_name_is_never_replaced_by_an_older_one() -> TestResult {
    [FilenameStatus::ReadError, FilenameStatus::Unavailable]
        .into_iter()
        .try_for_each(|status| {
            let nameless = ExecRecord {
                filename_status: status,
                filename: String::new(),
                ..started(GONE, SECOND_NANOS, "cat")
            };
            let table = table_of(&[started(GONE, 1, "bash"), nameless]);
            assert_eq!(programs(&[GONE], &table)?, [unread()], "{status:?}");
            Ok::<(), Box<dyn std::error::Error>>(())
        })?;
    Ok(())
}


#[test]
fn a_long_path_is_cut_and_says_so() -> TestResult {
    let group = "\\xff";
    let kept = format!("/{}", group.repeat((MAX_PATH_TEXT_BYTES - 1) / group.len()));
    let name = group.repeat(NAME_BYTES);
    let live = programs(&[WIDEST], &StartTable::default())?;
    assert_eq!(live, [json!([name, kept, 1, "proc", null])]);
    let long = ExecRecord {
        filename: format!("/{}", "l".repeat(MAX_PATH_TEXT_BYTES)),
        ..started(GONE, 1, "x")
    };
    let half = format!("/{}", "l".repeat(MAX_PATH_TEXT_BYTES - 1));
    let table = table_of(&[long]);
    assert!(table
        .starts
        .iter()
        .all(|start| start.executable.as_ref().is_some_and(|path| path.text == half)));
    assert_eq!(programs(&[GONE], &table)?, [json!(["x", half, 1, "exec", null])]);
    let cut_by_the_kernel = ExecRecord {
        filename_status: FilenameStatus::Cut,
        ..started(GONE, 1, "x")
    };
    assert_eq!(
        programs(&[GONE], &table_of(&[cut_by_the_kernel]))?,
        [json!(["x", "/usr/bin/x", 1, "exec", null])]
    );
    Ok(())
}


#[test]
fn the_table_forgets_the_oldest_start_past_its_bound() -> TestResult {
    let mut table = StartTable::default();
    let first = u32::try_from(STARTS_KEPT)?;
    let all: Vec<ExecRecord> = (1..=first).map(|pid| started(pid, u64::from(pid), "x")).collect();
    let (early, late) = all.split_at(all.len() / LEN_TWO);
    note_starts(&mut table, early);
    note_starts(&mut table, late);
    assert_eq!(table.starts.len(), STARTS_KEPT);
    assert!(latest_start(&table, 1, SECOND_NANOS).is_some());
    note_starts(&mut table, &[started(first + 1, 1, "x")]);
    assert_eq!(table.starts.len(), STARTS_KEPT);
    assert!(latest_start(&table, 1, SECOND_NANOS).is_none());
    assert!(latest_start(&table, 1 + 1, SECOND_NANOS).is_some());
    assert!(latest_start(&table, first + 1, SECOND_NANOS).is_some());
    Ok(())
}


#[test]
fn a_line_over_the_limit_loses_its_program_and_never_leaves_alone() -> TestResult {
    let decoy = || vec![opened(CAT, true)];
    let none = StartTable::default();
    let line_at = |limit: usize| -> Result<(u64, Option<String>), Box<dyn std::error::Error>> {
        let (outcome, lines) = written(limit, no_lead, decoy(), &none)?;
        Ok((outcome.batch.oversized, lines.into_iter().next()))
    };
    let named = line_at(ENVELOPE_LIMIT)?.1.ok_or("no line")?;
    assert_eq!(line_at(named.len())?, (0, Some(named.clone())));
    let marked = line_at(named.len() - 1)?.1.ok_or("the line was dropped for its program")?;
    assert_eq!(program_fields(&marked)?, unread());
    assert_eq!(line_at(marked.len())?, (0, Some(marked.clone())));
    let bare = line_at(marked.len() - 1)?.1.ok_or("the line was dropped for its mark")?;
    assert_eq!(program_fields(&bare)?, json!([null, null, null, null, null]));
    assert_eq!(line_at(bare.len())?, (0, Some(bare.clone())));
    let dir = tempdir()?;
    let sink = sink_in(dir.path(), bare.len() - 1, no_lead);
    assert_eq!(bare, file_line(&opened(CAT, true), "2023-11-14T22:13:21Z", None, &FileFacts::default()));
    let drained = Drained {
        records: decoy(),
        ..agent_linux::file_events::empty_file_drain()
    };
    assert_eq!(deliver_decoy_ring(&sink, &drained, &none, 1)?.batch.oversized, 1);
    Ok(())
}


#[test]
fn the_widest_program_on_the_widest_record_is_within_the_const() -> TestResult {
    let dir = tempdir()?;
    let sink = ExecSink {
        namespaces: Arc::new(ArcSwap::from_pointee(HostNamespaces {
            numbers: Some(BTreeSet::new()),
            ..HostNamespaces::default()
        })),
        ..sink_in(dir.path(), ENVELOPE_LIMIT, no_lead)
    };
    let widest = FileRecord {
        uid: u32::MAX,
        flags: u32::MAX,
        mode: u32::MAX,
        device: u32::MAX,
        inode: u64::MAX,
        mount_namespace: u32::MAX,
        monotonic_ns: SECOND_NANOS + 1,
        path: "\\xff".repeat(FILE_PATH_BYTES),
        ..opened(WIDEST, true)
    };
    let drained = Drained {
        records: vec![widest],
        ..agent_linux::file_events::empty_file_drain()
    };
    deliver_decoy_ring(&sink, &drained, &StartTable::default(), 1)?;
    let text = std::fs::read_to_string(&sink.spool)?;
    let widest_pid = u32::MAX.to_string().len() - WIDEST.to_string().len();
    let bytes = text.trim_end().len() + widest_pid;
    assert!(text.contains("\"executable_cut\":1") && text.contains("\"other_mount\":1"));
    assert!(bytes <= MAX_FILE_LINE_BYTES, "{bytes}");
    assert!(bytes + MAX_PATH_TEXT_BYTES > MAX_FILE_LINE_BYTES, "the const is not tight: {bytes}");
    Ok(())
}


#[test]
fn the_shipped_rule_reads_the_flag_of_a_named_line_and_nothing_of_its_program() -> TestResult {
    let (_, lines) = written(ENVELOPE_LIMIT, no_lead, vec![opened(CAT, true)], &StartTable::default())?;
    let event: Value = serde_json::from_str(lines.first().ok_or("no line")?)?;
    assert_eq!(
        (event.pointer("/event/category/0"), event.pointer("/ostyr/file/decoy")),
        (Some(&json!("file")), Some(&json!(1)))
    );
    let shipped = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/compose/config/detection-rules.yaml"))?;
    let rule = shipped
        .split("\n---\n")
        .find(|rule| rule.contains("\nid: decoy-file-opened\n"))
        .ok_or("no decoy rule")?;
    assert!(rule.contains("  category: file_event\ndetection:\n  selection:\n    Decoy: 1\n  condition: selection"));
    Ok(())
}
