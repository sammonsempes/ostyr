#![cfg(target_os = "linux")]


mod common;


use common::types::{TestError, TestResult};
use core_audit::log::{new_log, no_sync, AuditLog};
use core_audit::model::{ActorKind, Outcome, Record, GENESIS_HASH};
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use remote_shell::bridge::close_stale;
use remote_shell::bridge_model::{StaleParts, StaleSweep};
use remote_shell::error::StoreError;
use remote_shell::open::MAX_CLOCK_SKEW_SECONDS;
use remote_shell::open_store::{
    open_rows, CEILING_SECONDS, CLOSE_ABANDONED_SQL, CLOSE_UNPROVED_SQL, CLOSE_WITHOUT_RECORDING_SQL, MAX_OPEN_ROWS, OPEN_ROWS_SQL,
};
use remote_shell::recording::{
    chain_close, chain_open, chain_push, encode_frame, frame_hash, read_good_part, Direction, FramePayload, Header, Limits,
    DEFAULT_MAX_RECORDING_BYTES, MAX_FRAME_BYTES, MAX_RECORDING_BYTES_CEILING,
};
use remote_shell::recording_files::open_recording_dir;
use remote_shell::recording_files_model::{FilesError, RecordingDir};
use remote_shell::recording_read::{prove_recording, read_recording_file};
use remote_shell::recording_read_model::{HashVerdict, OpenedRecording, ReadError, ReadParts, READ_LIMITS};
use remote_shell::sign::SIGN_LIFETIME_SECONDS;
use remote_shell::store::{MIGRATIONS, SESSION_SQL};
use remote_shell::store_model::{Cell, OpenRow, OpenRows, Param, SessionRow, SignedBounds, Statement};
use remote_shell::types::{ChainHash, Row, Seconds, StoreFuture};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use rustix::io::{fcntl_getfd, FdFlags};
use seccompiler::{apply_filter, BpfProgram, SeccompAction, SeccompFilter};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::future::ready;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread;
use tempfile::TempDir;


const ID: &str = "0123456789abcdef0123456789abcdef";


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


const THIRD_ID: &str = "00000000000000000000000000000003";


const FOURTH_ID: &str = "00000000000000000000000000000004";


const FIFTH_ID: &str = "00000000000000000000000000000005";


const SIXTH_ID: &str = "00000000000000000000000000000006";


const TENANT: &str = "acme";


const OTHER_TENANT: &str = "globex";


const READER: &str = "auditor-1";


const PRIVATE: u32 = 0o700;


const OPENED: Seconds = 1_799_000_000;


const NOW: Seconds = 1_800_000_000;


const CLOSED: Seconds = OPENED + 60;


const FOUR_GIB: u64 = 4_294_967_296;


const READER_CAP: usize = 255;


const MEMORY_CHILD_ENV: &str = "R04T6C3_MEMORY_CHILD";


const MEMORY_FRAMES: usize = 1_024;


const MEMORY_GROWTH_KIB: u64 = 16_384;


/// The header's version byte: after the length, the kind, the previous hash, the sequence and the time.
const VERSION_AT: usize = 53;


/// The index of the second data frame, the last one before the trailer.
const LAST_DATA: usize = 2;


/// The sequence of the trailer, and so the number of frames before it.
const TRAILER_SEQ: u64 = 3;


/// Inside the previous hash a frame carries: after its length and its kind.
const HASH_AT: usize = 5;


const TORN_BYTES: usize = 9;


const FRAME_CAP: u64 = 2;


const BILLION: u64 = 1_000_000_000;


const SWEPT: u32 = 3;


const SPECIALS: u32 = 4;


const FOREIGN_CASES: usize = 6;


const ASKED: usize = 3;


const LINE_PARTS: usize = 3;


const HOUR: Seconds = 3_600;


const REFUSED: usize = 2;


const SIGNED_WELL: u32 = 2;


const EIGHT_HOURS: Seconds = 28_800;


const LOWERED_MAX: Seconds = 600;


const SIGNED_AFTER: Seconds = 10;


/// Written out: a changed bound fails here.
const OPEN_ROWS_BOUND: usize = 4_096;


/// The dispatcher every test registers first: a callsite is then never cached as unwanted before the capture below.
static LOGGING: LazyLock<bool> =
    LazyLock::new(|| tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish()).is_ok());


#[derive(Clone, Default)]
struct Captured {
    text: Arc<Mutex<Vec<u8>>>,
}


impl Write for Captured {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        locked(&self.text).write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[derive(Clone, Debug, PartialEq)]
struct Kept {
    tenant: String,
    row: SessionRow,
    file_bytes: Option<i64>,
}


/// One signed record: its tenant, session and the two values the sweep reads, each possibly missing.
#[derive(Clone, Debug)]
struct Signed {
    tenant: String,
    id: String,
    expires_at: Option<i64>,
    max_seconds: Option<i64>,
}


/// The register: it applies the parameters it was given.
#[derive(Default)]
struct Register {
    rows: Mutex<Vec<Kept>>,
    signed: Mutex<Vec<Signed>>,
    asked: Mutex<Vec<&'static str>>,
    failing: Mutex<Option<String>>,
}


struct Bench {
    root: TempDir,
    recordings: PathBuf,
    dir: RecordingDir,
    register: Arc<Register>,
}


/// The bytes of a recording, and the hash and length after each of its frames.
struct Written {
    bytes: Vec<u8>,
    steps: Vec<(ChainHash, usize)>,
}


fn locked<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn header(tenant: &str, id: &str) -> Header {
    Header {
        session_id: id.to_owned(),
        tenant: tenant.to_owned(),
        requester: "alice".to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        opened_at: OPENED,
    }
}


fn open_row(id: &str) -> SessionRow {
    let head = header(TENANT, id);
    SessionRow {
        session_id: head.session_id,
        requester: head.requester,
        asset: head.asset,
        ticket: head.ticket,
        opened_at: head.opened_at,
        closed_at: None,
        close_reason: None,
        recording_frames: None,
        recording_hash: None,
        recording_bytes: None,
        recording_partial_hash: None,
        recording_partial_bytes: None,
        recording_deleted_at: None,
    }
}


fn closed_row(id: &str) -> SessionRow {
    SessionRow {
        closed_at: Some(CLOSED),
        close_reason: Some("user_close".to_owned()),
        ..open_row(id)
    }
}


fn kept(tenant: &str, row: SessionRow) -> Kept {
    Kept {
        tenant: tenant.to_owned(),
        row,
        file_bytes: None,
    }
}


fn bench(rows: Vec<Kept>) -> Result<Bench, TestError> {
    assert!(*LOGGING);
    let root = TempDir::new()?;
    let recordings = root.path().join("rec");
    fs::create_dir(&recordings)?;
    fs::set_permissions(&recordings, Permissions::from_mode(PRIVATE))?;
    Ok(Bench {
        dir: open_recording_dir(&recordings)?,
        root,
        recordings,
        register: Arc::new(Register {
            rows: Mutex::new(rows),
            ..Register::default()
        }),
    })
}


fn path_of(bench: &Bench, id: &str) -> PathBuf {
    bench.recordings.join(format!("{id}.rec"))
}


/// Header, two data frames and, when asked, the trailer.
fn written(head: &Header, whole: bool) -> Result<Written, TestError> {
    let (mut chain, first) = chain_open(head, Limits::default())?;
    let mut frames = vec![first];
    frames.push(chain_push(&mut chain, Direction::In, b"secret-typed\n", OPENED + 1)?);
    frames.push(chain_push(&mut chain, Direction::Out, b"answer\r\n", OPENED + 1)?);
    if whole {
        frames.push(chain_close(&mut chain, "user_close", CLOSED)?.0);
    }
    let mut result = Written {
        bytes: Vec::new(),
        steps: Vec::new(),
    };
    for frame in frames {
        result.bytes.extend_from_slice(&frame);
        result.steps.push((frame_hash(&frame), result.bytes.len()));
    }
    Ok(result)
}


fn step(source: &Written, index: usize) -> Result<(ChainHash, usize), TestError> {
    source.steps.get(index).copied().ok_or_else(|| "no such frame".into())
}


fn last(source: &Written) -> Result<(ChainHash, usize), TestError> {
    source.steps.last().copied().ok_or_else(|| "no frame".into())
}


/// A closed row whose hash and size are the recording's own.
fn proved_row(id: &str, source: &Written) -> Result<SessionRow, TestError> {
    let (hash, bytes) = last(source)?;
    Ok(SessionRow {
        recording_frames: Some(i64::try_from(source.steps.len())?),
        recording_hash: Some(hash.to_vec()),
        recording_bytes: Some(i64::try_from(bytes)?),
        ..closed_row(id)
    })
}


fn session_cells(row: &SessionRow) -> Row {
    let int = |value: Option<i64>| value.map_or(Cell::Null, Cell::Int);
    let bytes = |value: &Option<Vec<u8>>| value.clone().map_or(Cell::Null, Cell::Bytes);
    vec![
        Cell::Text(row.session_id.clone()),
        Cell::Text(row.requester.clone()),
        Cell::Text(row.asset.clone()),
        Cell::Text(row.ticket.clone()),
        Cell::Int(row.opened_at),
        int(row.closed_at),
        row.close_reason.clone().map_or(Cell::Null, Cell::Text),
        int(row.recording_frames),
        bytes(&row.recording_hash),
        int(row.recording_bytes),
        bytes(&row.recording_partial_hash),
        int(row.recording_partial_bytes),
        int(row.recording_deleted_at),
    ]
}


fn close(register: &Register, tenant: &str, wanted: &Statement) -> Result<Vec<Row>, StoreError> {
    let [Param::Text(id), Param::Int(at), Param::Text(reason), rest @ ..] = wanted.params.as_slice() else {
        Err(StoreError::BadRow { column: "params" })?
    };
    let mut rows = locked(&register.rows);
    let found = rows
        .iter_mut()
        .find(|entry| entry.tenant == tenant && entry.row.session_id == *id && entry.row.closed_at.is_none() && entry.row.opened_at <= *at);
    found.map_or(Ok(Vec::new()), |entry| {
        apply_close(entry, wanted.sql, rest)?;
        entry.row.closed_at = Some(*at);
        entry.row.close_reason = Some(reason.clone());
        Ok(vec![vec![Cell::Text(id.clone())]])
    })
}


/// What each close statement writes beside the time and the reason.
fn apply_close(entry: &mut Kept, sql: &str, rest: &[Param]) -> Result<(), StoreError> {
    match (sql, rest) {
        (CLOSE_ABANDONED_SQL, [Param::Bytes(hash), Param::Int(bytes), Param::Int(size)]) => {
            entry.row.recording_partial_hash = Some(hash.clone());
            entry.row.recording_partial_bytes = Some(*bytes);
            entry.file_bytes = Some(*size);
            Ok(())
        }
        (CLOSE_UNPROVED_SQL, [Param::Int(size)]) => {
            entry.file_bytes = Some(*size);
            Ok(())
        }
        (CLOSE_WITHOUT_RECORDING_SQL, []) => Ok(()),
        _other => Err(StoreError::BadRow { column: "params" }),
    }
}


fn sign(bench: &Bench, tenant: &str, id: &str, max_seconds: Seconds) {
    locked(&bench.register.signed).push(Signed {
        tenant: tenant.to_owned(),
        id: id.to_owned(),
        expires_at: Some(OPENED + SIGNED_AFTER + SIGN_LIFETIME_SECONDS),
        max_seconds: Some(max_seconds),
    });
}


/// `OPEN_ROWS_SQL` over the fake's rows: open, of the tenant, oldest first, each beside its own tenant's signed record, cut at the limit.
fn list_open(register: &Register, tenant: &str, limit: i64) -> Result<Vec<Row>, StoreError> {
    let wanted = usize::try_from(limit).map_err(|_negative| StoreError::BadRow { column: "limit" })?;
    let mut open: Vec<SessionRow> = locked(&register.rows)
        .iter()
        .filter(|entry| entry.tenant == tenant && entry.row.closed_at.is_none())
        .map(|entry| entry.row.clone())
        .collect();
    open.sort_by(|left, right| (left.opened_at, &left.session_id).cmp(&(right.opened_at, &right.session_id)));
    let signed = locked(&register.signed);
    let int = |value: Option<i64>| value.map_or(Cell::Null, Cell::Int);
    Ok(open
        .iter()
        .take(wanted)
        .map(|row| {
            let record = signed.iter().find(|record| record.tenant == tenant && record.id == row.session_id);
            let mut cells = session_cells(row);
            cells.push(int(record.and_then(|found| found.expires_at)));
            cells.push(int(record.and_then(|found| found.max_seconds)));
            cells
        })
        .collect())
}


fn register_reply(register: &Register, tenant: &str, wanted: &Statement) -> Result<Vec<Row>, StoreError> {
    locked(&register.asked).push(wanted.sql);
    match (wanted.sql, wanted.params.as_slice()) {
        (OPEN_ROWS_SQL, [Param::Int(limit)]) => list_open(register, tenant, *limit),
        _other => session_reply(register, tenant, wanted),
    }
}


fn session_reply(register: &Register, tenant: &str, wanted: &Statement) -> Result<Vec<Row>, StoreError> {
    let Some(Param::Text(id)) = wanted.params.first() else {
        Err(StoreError::BadRow { column: "params" })?
    };
    if locked(&register.failing).as_ref() == Some(id) {
        Err(StoreError::BadCursor)
    } else if wanted.sql == SESSION_SQL {
        Ok(locked(&register.rows)
            .iter()
            .filter(|entry| entry.tenant == tenant && entry.row.session_id == *id)
            .map(|entry| session_cells(&entry.row))
            .collect())
    } else {
        close(register, tenant, wanted)
    }
}


fn fake_register(register: &Arc<Register>) -> impl FnMut(&TenantScope, Statement) -> StoreFuture + Send {
    let shared = Arc::clone(register);
    move |scope: &TenantScope, wanted: Statement| -> StoreFuture { Box::pin(ready(register_reply(&shared, tenant_of(scope), &wanted))) }
}


fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().build()
}


fn listed_open(bench: &Bench) -> Result<OpenRows, TestError> {
    let mut exec = fake_register(&bench.register);
    Ok(runtime()?.block_on(open_rows(&mut exec, &tenant_scope(TENANT)?))?)
}


fn stale_rows(bench: &Bench, rows: &[OpenRow], now: Seconds) -> Result<StaleSweep, TestError> {
    let mut exec = fake_register(&bench.register);
    let parts = StaleParts {
        dir: &bench.dir,
        exec: &mut exec,
    };
    Ok(runtime()?.block_on(close_stale(parts, &tenant_scope(TENANT)?, rows, now)))
}


/// The sweep over the tenant's own open rows, as the platform's tick does it.
fn stale_at(bench: &Bench, now: Seconds) -> Result<StaleSweep, TestError> {
    stale_rows(bench, &listed_open(bench)?.rows, now)
}


fn stale(bench: &Bench) -> Result<StaleSweep, TestError> {
    stale_at(bench, NOW)
}


fn found(bench: &Bench, id: &str) -> Result<Kept, TestError> {
    locked(&bench.register.rows)
        .iter()
        .find(|entry| entry.tenant == TENANT && entry.row.session_id == id)
        .cloned()
        .ok_or_else(|| "no row".into())
}


/// What an abandoned row reads after its close: the partial hash and bytes, and the size of the file.
fn abandoned(id: &str, part: Option<(ChainHash, usize)>, size: Option<u64>) -> Result<Kept, TestError> {
    Ok(Kept {
        file_bytes: size.map(i64::try_from).transpose()?,
        ..kept(
            TENANT,
            SessionRow {
                closed_at: Some(NOW),
                close_reason: Some("abandoned".to_owned()),
                recording_partial_hash: part.map(|(hash, _bytes)| hash.to_vec()),
                recording_partial_bytes: part.map(|(_hash, bytes)| i64::try_from(bytes)).transpose()?,
                ..open_row(id)
            },
        )
    })
}


fn one_closed() -> StaleSweep {
    StaleSweep {
        closed: 1,
        ..StaleSweep::default()
    }
}


#[test]
fn the_statements_are_pinned_whole() -> TestResult {
    assert_eq!(
        CLOSE_ABANDONED_SQL,
        "UPDATE remote_shell_sessions SET closed_at = $3, close_reason = $4, recording_partial_hash = $5, recording_partial_bytes = $6, \
         recording_file_bytes = $7 WHERE tenant = $1 AND session_id = $2 AND closed_at IS NULL AND opened_at <= $3 RETURNING session_id"
    );
    assert_eq!(
        SESSION_SQL,
        "SELECT session_id, requester, asset, ticket, opened_at, closed_at, close_reason, recording_frames, recording_hash, recording_bytes, \
         recording_partial_hash, recording_partial_bytes, recording_deleted_at FROM remote_shell_sessions WHERE tenant = $1 AND session_id = $2"
    );
    Ok(())
}


#[test]
fn an_abandoned_file_gives_the_hash_and_bytes_of_its_last_good_frame() -> TestResult {
    let cut = written(&header(TENANT, ID), false)?;
    let whole = written(&header(TENANT, ID), true)?;
    let (second, end) = (step(&cut, 1)?, step(&cut, LAST_DATA)?);
    let torn = cut.bytes.get(..end.1 - 1).ok_or("short")?.to_vec();
    let mut damaged = cut.bytes.clone();
    *damaged.get_mut(second.1 + HASH_AT).ok_or("short")? ^= 1;
    let mut second_header = cut.bytes.clone();
    second_header.extend(encode_frame(&end.0, TRAILER_SEQ, CLOSED, &FramePayload::Header(header(TENANT, ID)))?);
    let mut after_trailer = whole.bytes.clone();
    after_trailer.extend(encode_frame(
        &last(&whole)?.0,
        TRAILER_SEQ + 1,
        CLOSED,
        &FramePayload::Trailer { reason: "x".to_owned() },
    )?);
    let only_header = cut.bytes.get(..step(&cut, 0)?.1).ok_or("short")?.to_vec();
    let cases = [
        ("no trailer", cut.bytes.clone(), end),
        ("a torn tail", torn, second),
        ("a broken chain", damaged, second),
        ("a second header", second_header, end),
        ("a trailer", whole.bytes.clone(), last(&whole)?),
        ("a frame after the trailer", after_trailer, last(&whole)?),
        ("the header alone", only_header, step(&cut, 0)?),
    ];
    for (name, bytes, part) in cases {
        let bench = bench(vec![kept(TENANT, open_row(ID))])?;
        fs::write(path_of(&bench, ID), &bytes)?;
        assert_eq!(stale(&bench)?, one_closed(), "{name}");
        assert_eq!(found(&bench, ID)?, abandoned(ID, Some(part), Some(bytes.len() as u64))?, "{name}");
        assert_eq!(fs::read(path_of(&bench, ID))?, bytes, "{name}");
        assert_eq!(stale(&bench)?, StaleSweep::default(), "{name}");
    }
    Ok(())
}


#[test]
fn the_read_limits_are_the_widest_a_recording_may_have() -> TestResult {
    let expected = Limits {
        max_recording_bytes: FOUR_GIB,
        max_frames: BILLION,
    };
    assert_eq!(READ_LIMITS, expected);
    Ok(())
}


/// An abandoned recording of largest frames, one frame more than the default size cap admits: its header and data hash, length and frame count.
fn write_over_the_default_cap(path: PathBuf) -> Result<(ChainHash, u64, u64), TestError> {
    let (mut chain, first) = chain_open(&header(TENANT, ID), READ_LIMITS)?;
    let mut file = File::create(path)?;
    file.write_all(&first)?;
    let mut bytes = first.len() as u64;
    let mut frames = 1;
    let mut newest = first;
    let chunk = vec![b'x'; MAX_FRAME_BYTES];
    for _frame in 0..DEFAULT_MAX_RECORDING_BYTES / MAX_FRAME_BYTES as u64 {
        newest = chain_push(&mut chain, Direction::Out, &chunk, OPENED)?;
        file.write_all(&newest)?;
        bytes += newest.len() as u64;
        frames += 1;
    }
    Ok((frame_hash(&newest), bytes, frames))
}


#[test]
fn a_recording_over_the_default_cap_is_swept_and_proved_whole() -> TestResult {
    let bench = bench(vec![kept(TENANT, open_row(ID))])?;
    let (hash, bytes, frames) = write_over_the_default_cap(path_of(&bench, ID))?;
    assert!(bytes > DEFAULT_MAX_RECORDING_BYTES);
    assert_eq!(stale(&bench)?, one_closed());
    let end = (hash, usize::try_from(bytes)?);
    assert_eq!(found(&bench, ID)?, abandoned(ID, Some(end), Some(bytes))?);
    let proof = prove_recording(ask(&bench, ID)??)?;
    assert_eq!((proof.frames, proof.final_hash, proof.verdict), (frames, hash, HashVerdict::Match));
    Ok(())
}


#[test]
fn a_good_part_stops_at_the_frame_cap() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let limits = Limits {
        max_frames: FRAME_CAP,
        ..Limits::default()
    };
    let part = read_good_part(&mut source.bytes.as_slice(), &limits)?;
    assert_eq!((part.frames, (part.hash, usize::try_from(part.bytes)?)), (FRAME_CAP, step(&source, 1)?));
    Ok(())
}


#[test]
fn a_stale_session_with_no_file_or_no_header_closes_with_no_partial_hash() -> TestResult {
    let source = written(&header(TENANT, THIRD_ID), false)?;
    let mut damaged = source.bytes.clone();
    *damaged.get_mut(VERSION_AT).ok_or("short")? ^= 1;
    let bench = bench([ID, OTHER_ID, THIRD_ID].map(|id| kept(TENANT, open_row(id))).to_vec())?;
    fs::write(path_of(&bench, OTHER_ID), b"")?;
    fs::write(path_of(&bench, THIRD_ID), &damaged)?;
    let expected = StaleSweep {
        closed: SWEPT,
        abandoned_no_file: 1,
        no_header: SWEPT - 1,
        ..StaleSweep::default()
    };
    assert_eq!(stale(&bench)?, expected);
    assert_eq!(found(&bench, ID)?, abandoned(ID, None, None)?);
    assert_eq!(found(&bench, OTHER_ID)?, abandoned(OTHER_ID, None, Some(0))?);
    assert_eq!(found(&bench, THIRD_ID)?, abandoned(THIRD_ID, None, Some(damaged.len() as u64))?);
    Ok(())
}


/// The row opened under the same id, with one field of the header changed each time.
fn foreign_headers() -> [Header; FOREIGN_CASES] {
    let own = header(TENANT, ID);
    [
        header(OTHER_TENANT, ID),
        header(TENANT, OTHER_ID),
        Header {
            requester: "mallory".to_owned(),
            ..own.clone()
        },
        Header {
            asset: "host-2".to_owned(),
            ..own.clone()
        },
        Header {
            ticket: "INC-2".to_owned(),
            ..own.clone()
        },
        Header {
            opened_at: OPENED - 1,
            ..own
        },
    ]
}


#[test]
fn a_file_of_another_session_gives_the_row_neither_hash_nor_size() -> TestResult {
    for head in foreign_headers() {
        let bench = bench(vec![kept(TENANT, open_row(ID)), kept(OTHER_TENANT, open_row(ID))])?;
        fs::write(path_of(&bench, ID), written(&head, false)?.bytes)?;
        let foreign = StaleSweep { foreign: 1, ..one_closed() };
        assert_eq!(stale(&bench)?, foreign, "{head:?}");
        assert_eq!(found(&bench, ID)?, abandoned(ID, None, None)?, "{head:?}");
        let theirs = locked(&bench.register.rows).last().cloned();
        assert_eq!(theirs, Some(kept(OTHER_TENANT, open_row(ID))), "{head:?}");
    }
    Ok(())
}


/// Held open for writing as well, so a reader that did wait on the pipe would not hang the test.
fn plant_pipe(bench: &Bench, id: &str) -> Result<File, TestError> {
    let path = path_of(bench, id);
    mknodat(CWD, &path, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    Ok(OpenOptions::new().read(true).write(true).open(path)?)
}


/// A link to a perfect recording, a pipe, a socket and a directory, under four session names.
fn plant_specials(bench: &Bench) -> Result<File, TestError> {
    let real = bench.root.path().join("real.rec");
    fs::write(&real, written(&header(TENANT, ID), true)?.bytes)?;
    symlink(&real, path_of(bench, ID))?;
    mknodat(CWD, path_of(bench, THIRD_ID), FileType::Socket, Mode::RUSR | Mode::WUSR, 0)?;
    fs::create_dir(path_of(bench, FOURTH_ID))?;
    plant_pipe(bench, OTHER_ID)
}


const SPECIAL_IDS: [&str; 4] = [ID, OTHER_ID, THIRD_ID, FOURTH_ID];


#[test]
fn a_link_a_pipe_a_socket_and_a_directory_are_never_read_by_the_stale_sweep() -> TestResult {
    let bench = bench(SPECIAL_IDS.map(|id| kept(TENANT, open_row(id))).to_vec())?;
    let _pipe = plant_specials(&bench)?;
    let expected = StaleSweep {
        closed: SPECIALS,
        not_regular: SPECIALS,
        ..StaleSweep::default()
    };
    assert_eq!(stale(&bench)?, expected);
    for id in SPECIAL_IDS {
        assert_eq!(found(&bench, id)?, abandoned(id, None, None)?);
    }
    Ok(())
}


#[test]
fn an_id_no_file_can_have_is_skipped_by_the_stale_sweep_and_reads_nothing_outside() -> TestResult {
    let hostile = "a/../../victim";
    let bench = bench(vec![kept(TENANT, open_row(hostile)), kept(TENANT, open_row(ID))])?;
    fs::create_dir(bench.recordings.join("a"))?;
    let victim = bench.root.path().join("victim.rec");
    let bytes = written(&header(TENANT, hostile), true)?.bytes;
    fs::write(&victim, &bytes)?;
    let expected = StaleSweep {
        closed: 1,
        abandoned_no_file: 1,
        bad_id: 1,
        ..StaleSweep::default()
    };
    assert_eq!(stale(&bench)?, expected);
    assert_eq!(found(&bench, hostile)?, kept(TENANT, open_row(hostile)));
    assert_eq!(fs::read(&victim)?, bytes);
    Ok(())
}


#[test]
fn a_live_row_is_left_alone_and_one_failure_never_stops_the_sweep() -> TestResult {
    let live = SessionRow {
        opened_at: NOW - 1,
        ..open_row(THIRD_ID)
    };
    let listed = [open_row(ID), open_row(OTHER_ID), live.clone(), closed_row(FOURTH_ID), open_row(FIFTH_ID)].map(|row| OpenRow { row, bounds: None });
    let bench = bench(vec![
        kept(TENANT, open_row(ID)),
        kept(TENANT, closed_row(OTHER_ID)),
        kept(TENANT, live.clone()),
        kept(TENANT, open_row(FIFTH_ID)),
    ])?;
    *locked(&bench.register.failing) = Some(ID.to_owned());
    let expected = StaleSweep {
        closed: 1,
        abandoned_no_file: 1,
        already_closed: 1,
        failed: 1,
        ..StaleSweep::default()
    };
    assert_eq!(stale_rows(&bench, &listed, NOW)?, expected);
    assert_eq!(found(&bench, OTHER_ID)?, kept(TENANT, closed_row(OTHER_ID)));
    assert_eq!(found(&bench, THIRD_ID)?, kept(TENANT, live));
    assert_eq!(locked(&bench.register.asked).len(), ASKED);
    Ok(())
}


/// The deadline of a row signed `SIGNED_AFTER` its opening for `max_seconds`.
fn signed_deadline(max_seconds: Seconds) -> Seconds {
    OPENED + SIGNED_AFTER + SIGN_LIFETIME_SECONDS + max_seconds + MAX_CLOCK_SKEW_SECONDS
}


/// Two sessions signed before and after a reload of the policy: whichever of the two maxima is live, each row keeps its own.
#[test]
fn a_reload_of_the_policy_never_moves_the_deadline_of_an_open_session() -> TestResult {
    let bench = bench(vec![kept(TENANT, open_row(ID)), kept(TENANT, open_row(OTHER_ID))])?;
    sign(&bench, TENANT, ID, EIGHT_HOURS);
    sign(&bench, TENANT, OTHER_ID, LOWERED_MAX);
    assert_eq!(stale_at(&bench, signed_deadline(LOWERED_MAX))?, StaleSweep::default());
    let first = StaleSweep {
        abandoned_no_file: 1,
        ..one_closed()
    };
    assert_eq!(stale_at(&bench, signed_deadline(LOWERED_MAX) + 1)?, first);
    assert!(found(&bench, OTHER_ID)?.row.closed_at.is_some());
    assert_eq!(stale_at(&bench, OPENED + HOUR)?, StaleSweep::default());
    assert_eq!(stale_at(&bench, signed_deadline(EIGHT_HOURS))?, StaleSweep::default());
    assert_eq!(found(&bench, ID)?.row, open_row(ID));
    assert_eq!(stale_at(&bench, signed_deadline(EIGHT_HOURS) + 1)?, first);
    assert_eq!(found(&bench, ID)?.row.closed_at, Some(signed_deadline(EIGHT_HOURS) + 1));
    Ok(())
}


#[test]
fn another_tenants_signed_record_under_the_same_id_is_never_read() -> TestResult {
    let bench = bench(vec![kept(TENANT, open_row(ID)), kept(OTHER_TENANT, open_row(ID))])?;
    sign(&bench, OTHER_TENANT, ID, LOWERED_MAX);
    let bounds: Vec<Option<SignedBounds>> = listed_open(&bench)?.rows.iter().map(|open| open.bounds).collect();
    assert_eq!(bounds, vec![None]);
    let largest = OPENED + SIGN_LIFETIME_SECONDS + CEILING_SECONDS + MAX_CLOCK_SKEW_SECONDS;
    assert_eq!(stale_at(&bench, largest)?, StaleSweep::default());
    assert_eq!(stale_at(&bench, largest + 1)?.closed, 1);
    let foreign = locked(&bench.register.rows).iter().find(|entry| entry.tenant == OTHER_TENANT).cloned();
    assert_eq!(foreign, Some(kept(OTHER_TENANT, open_row(ID))));
    Ok(())
}


fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    (captured, tracing::subscriber::set_default(subscriber))
}


fn flood(count: i64) -> Vec<Kept> {
    (0..count)
        .map(|age| {
            let row = SessionRow {
                opened_at: OPENED - age,
                ..open_row(&format!("{age:032x}"))
            };
            kept(TENANT, row)
        })
        .collect()
}


#[test]
fn a_flood_of_open_rows_is_cut_at_the_bound_oldest_first_and_named() -> TestResult {
    assert_eq!(usize::try_from(MAX_OPEN_ROWS)?, OPEN_ROWS_BOUND);
    let bound = i64::from(MAX_OPEN_ROWS);
    let (captured, _capturing) = capture();
    let full = listed_open(&bench(flood(bound))?)?;
    assert_eq!((full.rows.len(), full.skipped, full.truncated), (OPEN_ROWS_BOUND, 0, false));
    assert!(locked(&captured.text).is_empty());
    let cut = listed_open(&bench(flood(bound + 1))?)?;
    assert_eq!((cut.rows.len(), cut.skipped, cut.truncated), (OPEN_ROWS_BOUND, 0, true));
    assert_eq!(cut.rows.first().map(|open| open.row.opened_at), Some(OPENED - bound));
    assert_eq!(cut.rows.last().map(|open| open.row.opened_at), Some(OPENED - 1));
    let text = String::from_utf8_lossy(&locked(&captured.text)).into_owned();
    assert!(
        text.contains("ERROR") && text.contains("max_open_rows=4096") && text.contains(TENANT),
        "{text}"
    );
    assert_eq!(text.lines().count(), 1, "{text}");
    Ok(())
}


/// A half record, a maximum outside the table's CHECK and a row outside the grammar: each is refused alone, counted, logged and never closed.
#[test]
fn a_row_or_a_signed_record_no_writer_makes_is_refused_alone_and_counted() -> TestResult {
    let expiry = Some(OPENED + SIGN_LIFETIME_SECONDS);
    let refused = [
        (expiry, None),
        (None, Some(LOWERED_MAX)),
        (expiry, Some(0)),
        (expiry, Some(CEILING_SECONDS + 1)),
    ];
    for (expires_at, max_seconds) in refused {
        let hostile = SessionRow {
            requester: "al ice".to_owned(),
            ..open_row(THIRD_ID)
        };
        let bench = bench(vec![
            kept(TENANT, open_row(ID)),
            kept(TENANT, open_row(OTHER_ID)),
            kept(TENANT, hostile),
            kept(TENANT, open_row(FOURTH_ID)),
        ])?;
        locked(&bench.register.signed).push(Signed {
            tenant: TENANT.to_owned(),
            id: ID.to_owned(),
            expires_at,
            max_seconds,
        });
        sign(&bench, TENANT, OTHER_ID, 1);
        sign(&bench, TENANT, FOURTH_ID, CEILING_SECONDS);
        let (captured, capturing) = capture();
        let open = listed_open(&bench)?;
        drop(capturing);
        let bounds: Vec<Option<i64>> = open.rows.iter().map(|kept| kept.bounds.map(|signed| signed.max_seconds)).collect();
        assert_eq!(bounds, vec![Some(CEILING_SECONDS), Some(1)], "{expires_at:?} {max_seconds:?}");
        assert_eq!((open.skipped, open.truncated), (REFUSED, false));
        let text = String::from_utf8_lossy(&locked(&captured.text)).into_owned();
        assert!(text.contains("ERROR") && text.contains("skipped=2") && !text.contains("al ice"), "{text}");
        assert_eq!(stale(&bench)?.closed, SIGNED_WELL);
        assert_eq!(found(&bench, ID)?.row, open_row(ID));
    }
    Ok(())
}


#[test]
fn a_register_that_fails_gives_no_list_of_open_rows() -> TestResult {
    let mut failing = |_scope: &TenantScope, _wanted: Statement| -> StoreFuture { Box::pin(ready(Err(StoreError::BadCursor))) };
    let listed = runtime()?.block_on(open_rows(&mut failing, &tenant_scope(TENANT)?));
    assert!(matches!(listed, Err(StoreError::BadCursor)));
    let mut wrong = |_scope: &TenantScope, _wanted: Statement| -> StoreFuture {
        let mut cells = session_cells(&open_row(ID));
        cells.push(Cell::Text("soon".to_owned()));
        cells.push(Cell::Int(1));
        let short = session_cells(&open_row(OTHER_ID));
        let mut unreadable = session_cells(&open_row(THIRD_ID));
        unreadable.push(Cell::Int(1));
        unreadable.push(Cell::Unreadable);
        Box::pin(ready(Ok(vec![cells, short, unreadable])))
    };
    let odd = runtime()?.block_on(open_rows(&mut wrong, &tenant_scope(TENANT)?))?;
    assert_eq!((odd.rows.len(), odd.skipped), (0, ASKED));
    Ok(())
}


#[test]
fn the_open_rows_statement_and_its_index_are_pinned_whole() -> TestResult {
    assert_eq!(
        OPEN_ROWS_SQL,
        "SELECT s.session_id, s.requester, s.asset, s.ticket, s.opened_at, s.closed_at, s.close_reason, s.recording_frames, s.recording_hash, \
         s.recording_bytes, s.recording_partial_hash, s.recording_partial_bytes, s.recording_deleted_at, b.expires_at, b.max_seconds \
         FROM remote_shell_sessions s LEFT JOIN LATERAL (SELECT g.expires_at, g.max_seconds FROM remote_shell_signed g \
         WHERE g.tenant = s.tenant AND g.session_id = s.session_id LIMIT 1) b ON true \
         WHERE (s.tenant || '') = $1 AND s.closed_at IS NULL ORDER BY s.opened_at, s.session_id LIMIT $2"
    );
    let migration = MIGRATIONS.last().ok_or("no migration")?;
    assert_eq!(migration.version, "rshell_0014");
    assert_eq!(
        migration.sql,
        "CREATE INDEX IF NOT EXISTS remote_shell_sessions_open ON remote_shell_sessions ((tenant || ''), opened_at, session_id) WHERE closed_at IS NULL;\n"
    );
    Ok(())
}


/// The kernel answers `EIO` to one system call, on this test's own thread only.
fn refuse_call(call: i64) -> Result<BpfProgram, TestError> {
    let refusal = SeccompAction::Errno(libc::EIO.unsigned_abs());
    let rules = [(call, Vec::new())].into_iter().collect();
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, refusal, std::env::consts::ARCH.try_into()?)?;
    Ok(filter.try_into()?)
}


fn under<Output: Send>(call: i64, work: impl FnOnce() -> Result<Output, TestError> + Send) -> Result<Output, TestError> {
    let program = refuse_call(call)?;
    let done = thread::scope(|scope| {
        scope
            .spawn(|| {
                apply_filter(&program)
                    .map_err(|error| error.to_string())
                    .and_then(|()| work().map_err(|error| error.to_string()))
            })
            .join()
    });
    Ok(done.map_err(|_panic| "the thread panicked")??)
}


#[test]
fn a_disk_that_fails_leaves_the_stale_row_open_for_the_next_sweep() -> TestResult {
    let source = written(&header(TENANT, ID), false)?;
    for call in [libc::SYS_openat, libc::SYS_read, libc::SYS_statx] {
        let bench = bench(vec![kept(TENANT, open_row(ID))])?;
        fs::write(path_of(&bench, ID), &source.bytes)?;
        let failed = StaleSweep {
            failed: 1,
            ..StaleSweep::default()
        };
        assert_eq!(under(call, || stale(&bench))?, failed, "{call}");
        assert_eq!(found(&bench, ID)?, kept(TENANT, open_row(ID)), "{call}");
        assert_eq!(stale(&bench)?, one_closed(), "{call}");
    }
    Ok(())
}


/// Serves its bytes, then fails: a disk that breaks in the middle of a file.
struct Breaks<'bytes> {
    left: &'bytes [u8],
}


impl Read for Breaks<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.left.is_empty() {
            Err(io::Error::from(ErrorKind::TimedOut))
        } else {
            self.left.read(buffer)
        }
    }
}


#[test]
fn a_read_that_fails_after_good_frames_is_an_error_and_never_a_shorter_part() -> TestResult {
    let source = written(&header(TENANT, ID), false)?;
    let mut disk = Breaks { left: &source.bytes };
    let refused = read_good_part(&mut disk, &READ_LIMITS).err().map(|error| error.to_string());
    assert_eq!(refused.as_deref(), Some("recording read failed at frame 3"));
    Ok(())
}


#[test]
fn a_four_gib_sparse_file_is_sized_whole_and_read_to_its_last_good_frame() -> TestResult {
    let source = written(&header(TENANT, ID), false)?;
    let bench = bench(vec![kept(TENANT, open_row(ID))])?;
    fs::write(path_of(&bench, ID), &source.bytes)?;
    OpenOptions::new().write(true).open(path_of(&bench, ID))?.set_len(FOUR_GIB)?;
    assert_eq!(stale(&bench)?, one_closed());
    assert_eq!(found(&bench, ID)?, abandoned(ID, Some(last(&source)?), Some(FOUR_GIB))?);
    Ok(())
}


fn peak_kib() -> Result<u64, TestError> {
    let status = fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find_map(|text| text.strip_prefix("VmHWM:")).ok_or("no VmHWM")?;
    Ok(line.trim().trim_end_matches(" kB").parse()?)
}


/// 64 MiB of real frames through the sweep: a reader that kept them would raise the peak by as much.
fn big_file_is_streamed() -> TestResult {
    let bench = bench(vec![kept(TENANT, open_row(ID))])?;
    let mut file = File::create(path_of(&bench, ID))?;
    let (mut chain, first) = chain_open(&header(TENANT, ID), Limits::default())?;
    file.write_all(&first)?;
    let chunk = vec![b'x'; MAX_FRAME_BYTES];
    for _frame in 0..MEMORY_FRAMES {
        file.write_all(&chain_push(&mut chain, Direction::Out, &chunk, OPENED)?)?;
    }
    let before = peak_kib()?;
    assert_eq!(stale(&bench)?, one_closed());
    let grown = peak_kib()?.saturating_sub(before);
    let size = file.metadata()?.len();
    assert_eq!(found(&bench, ID)?.row.recording_partial_bytes, Some(i64::try_from(size)?));
    assert!(grown < MEMORY_GROWTH_KIB, "the peak grew by {grown} KiB for {size} bytes");
    Ok(())
}


#[test]
fn memory_child_streams_a_big_file() -> TestResult {
    std::env::var(MEMORY_CHILD_ENV).map_or(Ok(()), |_marker| big_file_is_streamed())
}


#[test]
fn the_stale_sweep_holds_one_frame_in_memory() -> TestResult {
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", "memory_child_streams_a_big_file", "--test-threads=1"])
        .env(MEMORY_CHILD_ENV, "1")
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && text.contains("1 passed"), "{text}");
    Ok(())
}


#[test]
fn a_refused_file_and_a_skipped_row_are_logged_with_their_session() -> TestResult {
    let ids = [ID, OTHER_ID, SIXTH_ID, "a/../x"];
    let bench = bench(ids.map(|id| kept(TENANT, open_row(id))).to_vec())?;
    fs::write(path_of(&bench, ID), written(&header(OTHER_TENANT, ID), false)?.bytes)?;
    fs::create_dir(path_of(&bench, OTHER_ID))?;
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let _capturing = tracing::subscriber::set_default(subscriber);
    stale(&bench)?;
    let text = String::from_utf8_lossy(&locked(&captured.text)).into_owned();
    let lines = |parts: [&str; LINE_PARTS]| text.lines().filter(|line| parts.iter().all(|part| line.contains(part))).count();
    assert_eq!(lines(["ERROR", ID, "abandoned_file_refused=\"Foreign\""]), 1, "{text}");
    assert_eq!(lines(["ERROR", OTHER_ID, "abandoned_file_refused=\"NotRegular\""]), 1, "{text}");
    assert_eq!(lines(["ERROR", "a/../x", "stale_close_failed"]), 1, "{text}");
    assert!(
        !text.contains(SIXTH_ID) && !text.contains(OTHER_TENANT) && !text.contains("secret-typed"),
        "{text}"
    );
    Ok(())
}


fn audit_path(bench: &Bench) -> PathBuf {
    bench.root.path().join("audit.log")
}


fn audit_with(bench: &Bench, sync: fn(&mut File) -> io::Result<()>) -> Result<AuditLog<File>, TestError> {
    let file = OpenOptions::new().create(true).append(true).open(audit_path(bench))?;
    Ok(new_log(file, GENESIS_HASH, sync))
}


fn records(bench: &Bench) -> Result<Vec<Record>, TestError> {
    let text = fs::read_to_string(audit_path(bench))?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


fn ask_with(
    bench: &Bench,
    audit: &AuditLog<File>,
    (tenant, id, reader): (&str, &str, &str),
    now: Seconds,
) -> Result<Result<OpenedRecording, ReadError>, TestError> {
    let mut exec = fake_register(&bench.register);
    let parts = ReadParts {
        dir: &bench.dir,
        exec: &mut exec,
        audit,
    };
    Ok(runtime()?.block_on(read_recording_file(parts, &tenant_scope(tenant)?, id, reader, now)))
}


fn ask(bench: &Bench, id: &str) -> Result<Result<OpenedRecording, ReadError>, TestError> {
    ask_with(bench, &audit_with(bench, no_sync)?, (TENANT, id, READER), NOW)
}


fn refusal(bench: &Bench, id: &str) -> Result<String, TestError> {
    Ok(ask(bench, id)?.err().ok_or("the read was let through")?.to_string())
}


/// Runs once the record is written: the recording takes its place only then, so a file opened before the audit is a missing one.
fn bring_the_file(log: &mut File) -> io::Result<()> {
    let path = fs::read_link(format!("/proc/self/fd/{}", log.as_raw_fd()))?;
    let root = path.parent().ok_or(ErrorKind::NotFound)?;
    fs::rename(root.join("waiting"), root.join("rec").join(format!("{ID}.rec")))
}


#[test]
fn a_read_is_audited_before_the_file_is_opened_and_gives_the_whole_file() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let row = proved_row(ID, &source)?;
    let bench = bench(vec![kept(TENANT, row.clone())])?;
    fs::write(bench.root.path().join("waiting"), &source.bytes)?;
    let mut opened = ask_with(&bench, &audit_with(&bench, bring_the_file)?, (TENANT, ID, READER), NOW)??;
    let mut bytes = Vec::new();
    opened.file.read_to_end(&mut bytes)?;
    assert_eq!((bytes, &opened.row), (source.bytes, &row));
    assert!(fcntl_getfd(&opened.file)?.contains(FdFlags::CLOEXEC));
    let audited = records(&bench)?;
    let [only] = audited.as_slice() else { Err("not one record")? };
    let parameters: BTreeMap<String, String> = [("shell_id", ID), ("reader", READER)]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let expected = Record {
        timestamp: "2027-01-15T08:00:00Z".to_owned(),
        actor_kind: ActorKind::User,
        actor_id: READER.to_owned(),
        tenant: TENANT.to_owned(),
        module: "remote_shell.recording_read".to_owned(),
        action: "shell.recording_read".to_owned(),
        target: ID.to_owned(),
        outcome: Outcome::Success,
        request_id: "shell.recording_read".to_owned(),
        justification: None,
        parameters,
        previous_hash: GENESIS_HASH.to_owned(),
        hash: only.hash.clone(),
    };
    assert_eq!(*only, expected);
    Ok(())
}


#[test]
fn a_read_that_cannot_be_audited_is_refused() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let bench = bench(vec![kept(TENANT, proved_row(ID, &source)?)])?;
    fs::write(path_of(&bench, ID), &source.bytes)?;
    fs::write(audit_path(&bench), b"")?;
    let read_only = new_log(File::open(audit_path(&bench))?, GENESIS_HASH, no_sync);
    let refused = ask_with(&bench, &read_only, (TENANT, ID, READER), NOW)?;
    assert!(matches!(refused, Err(ReadError::Audit(_))));
    assert!(ask(&bench, ID)?.is_ok());
    Ok(())
}


#[test]
fn an_unknown_open_or_deleted_session_is_refused_with_nothing_audited() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let deleted = SessionRow {
        recording_deleted_at: Some(CLOSED + 1),
        ..proved_row(THIRD_ID, &source)?
    };
    let bench = bench(vec![
        kept(OTHER_TENANT, proved_row(ID, &source)?),
        kept(TENANT, open_row(OTHER_ID)),
        kept(TENANT, deleted),
    ])?;
    for id in [ID, OTHER_ID, THIRD_ID] {
        fs::write(path_of(&bench, id), written(&header(TENANT, id), true)?.bytes)?;
    }
    let cases = [
        (ID, "no such session for this tenant"),
        (FOURTH_ID, "no such session for this tenant"),
        (OTHER_ID, "the session is still open"),
        (THIRD_ID, "the recording was deleted"),
    ];
    for (id, text) in cases {
        assert_eq!(refusal(&bench, id)?, text, "{id}");
    }
    assert!(records(&bench)?.is_empty());
    Ok(())
}


#[test]
fn a_bad_id_reader_or_clock_is_refused_before_any_statement() -> TestResult {
    let bench = bench(vec![kept(TENANT, closed_row(ID))])?;
    let audit = audit_with(&bench, no_sync)?;
    let upper = ID.to_uppercase();
    let (short, long) = (ID.get(1..).ok_or("short")?, format!("{ID}0"));
    let bad_ids = [
        "../x",
        "a/b",
        short,
        long.as_str(),
        upper.as_str(),
        "-123456789abcdef0123456789abcdef",
        "",
        "\0",
    ];
    for id in bad_ids {
        let refused = ask_with(&bench, &audit, (TENANT, id, READER), NOW)?;
        assert!(matches!(refused, Err(ReadError::Files(FilesError::BadSessionId))), "{id:?}");
    }
    let too_long = "a".repeat(READER_CAP + 1);
    for reader in ["", "an auditor", "a\nb", "\u{3164}", too_long.as_str()] {
        assert!(
            matches!(ask_with(&bench, &audit, (TENANT, ID, reader), NOW)?, Err(ReadError::Reader)),
            "{reader:?}"
        );
    }
    for now in [i64::MIN, -1, i64::MAX] {
        assert!(
            matches!(ask_with(&bench, &audit, (TENANT, ID, READER), now)?, Err(ReadError::Clock)),
            "{now}"
        );
    }
    assert!(locked(&bench.register.asked).is_empty() && records(&bench)?.is_empty());
    Ok(())
}


#[test]
fn a_register_that_fails_refuses_the_read() -> TestResult {
    let bench = bench(vec![kept(TENANT, closed_row(ID))])?;
    *locked(&bench.register.failing) = Some(ID.to_owned());
    assert!(matches!(ask(&bench, ID)?, Err(ReadError::Store(StoreError::BadCursor))));
    assert!(records(&bench)?.is_empty());
    Ok(())
}


#[test]
fn only_a_regular_file_is_handed_to_a_reader() -> TestResult {
    let bench = bench(
        [ID, OTHER_ID, THIRD_ID, FOURTH_ID, FIFTH_ID]
            .map(|id| kept(TENANT, closed_row(id)))
            .to_vec(),
    )?;
    let _pipe = plant_specials(&bench)?;
    for id in SPECIAL_IDS {
        assert_eq!(refusal(&bench, id)?, "the entry under the session's name is not a regular file", "{id}");
    }
    assert_eq!(refusal(&bench, FIFTH_ID)?, "the session has no recording file");
    assert_eq!(records(&bench)?.len(), SPECIAL_IDS.len() + 1);
    Ok(())
}


#[test]
fn a_file_of_another_session_or_with_no_header_is_never_handed_to_a_reader() -> TestResult {
    let bench = bench(vec![kept(TENANT, closed_row(ID))])?;
    let foreign = foreign_headers()
        .iter()
        .map(|head| Ok(written(head, true)?.bytes))
        .collect::<Result<Vec<_>, TestError>>()?;
    for bytes in foreign.into_iter().chain([Vec::new(), b"not a recording".to_vec()]) {
        fs::write(path_of(&bench, ID), &bytes)?;
        assert_eq!(refusal(&bench, ID)?, "the file's header is not the one of this session");
    }
    fs::write(path_of(&bench, ID), written(&header(TENANT, ID), true)?.bytes)?;
    assert!(ask(&bench, ID)?.is_ok());
    Ok(())
}


#[test]
fn a_file_over_the_largest_recording_is_refused() -> TestResult {
    let bench = bench(vec![kept(TENANT, closed_row(ID))])?;
    fs::write(path_of(&bench, ID), written(&header(TENANT, ID), true)?.bytes)?;
    let file = OpenOptions::new().write(true).open(path_of(&bench, ID))?;
    assert_eq!(MAX_RECORDING_BYTES_CEILING, FOUR_GIB);
    file.set_len(FOUR_GIB)?;
    assert!(ask(&bench, ID)?.is_ok());
    file.set_len(FOUR_GIB + 1)?;
    assert_eq!(refusal(&bench, ID)?, "the recording file is larger than any recording can be");
    Ok(())
}


#[test]
fn a_disk_that_fails_refuses_the_read() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let bench = bench(vec![kept(TENANT, proved_row(ID, &source)?)])?;
    fs::write(path_of(&bench, ID), &source.bytes)?;
    for call in [libc::SYS_openat, libc::SYS_read, libc::SYS_statx, libc::SYS_lseek] {
        let audit = audit_with(&bench, no_sync)?;
        let text = under(call, || {
            let refused = ask_with(&bench, &audit, (TENANT, ID, READER), NOW)?;
            Ok(refused.err().map(|error| error.to_string()))
        })?;
        assert!(
            text.is_some_and(|cause| cause.starts_with("the recording file cannot be read: ")),
            "{call}"
        );
    }
    let opened = ask(&bench, ID)??;
    let unproved = under(libc::SYS_statx, || Ok(prove_recording(opened).err().map(|error| error.to_string())))?;
    assert_eq!(unproved.as_deref(), Some("recording read failed at frame 0"));
    Ok(())
}


fn verdict_of(bytes: &[u8], row: SessionRow) -> Result<(u64, ChainHash, HashVerdict), TestError> {
    let bench = bench(vec![kept(TENANT, row)])?;
    fs::write(path_of(&bench, ID), bytes)?;
    let proof = prove_recording(ask(&bench, ID)??)?;
    Ok((proof.frames, proof.final_hash, proof.verdict))
}


#[test]
fn a_whole_recording_is_proved_only_byte_for_byte() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let row = proved_row(ID, &source)?;
    let (hash, _bytes) = last(&source)?;
    let frames = source.steps.len() as u64;
    assert_eq!(verdict_of(&source.bytes, row.clone())?, (frames, hash, HashVerdict::Match));
    let mut longer = source.bytes.clone();
    longer.push(0);
    assert_eq!(verdict_of(&longer, row.clone())?.2, HashVerdict::Mismatch);
    let shorter = source.bytes.get(..source.bytes.len() - 1).ok_or("short")?;
    assert_eq!(verdict_of(shorter, row.clone())?.2, HashVerdict::Mismatch);
    let mut changed = source.bytes.clone();
    *changed.last_mut().ok_or("short")? ^= 1;
    assert_eq!(verdict_of(&changed, row)?.2, HashVerdict::Mismatch);
    assert_eq!(verdict_of(&source.bytes, closed_row(ID))?, (frames, hash, HashVerdict::Unproved));
    Ok(())
}


/// The close of the stale sweep, then the read: the row's partial hash is the one the reader finds, a torn or longer tail aside.
#[test]
fn an_abandoned_recording_is_proved_up_to_its_partial_bytes() -> TestResult {
    let source = written(&header(TENANT, ID), true)?;
    let end = step(&source, LAST_DATA)?;
    let bench = bench(vec![kept(TENANT, open_row(ID))])?;
    fs::write(path_of(&bench, ID), source.bytes.get(..end.1 + TORN_BYTES).ok_or("short")?)?;
    assert_eq!(stale(&bench)?, one_closed());
    for bytes in [source.bytes.get(..end.1 + TORN_BYTES).ok_or("short")?, source.bytes.as_slice()] {
        fs::write(path_of(&bench, ID), bytes)?;
        let proof = prove_recording(ask(&bench, ID)??)?;
        assert_eq!((proof.frames, proof.final_hash, proof.verdict), (TRAILER_SEQ, end.0, HashVerdict::Match));
    }
    let row = found(&bench, ID)?.row;
    let other = SessionRow {
        recording_partial_hash: Some(step(&source, 1)?.0.to_vec()),
        ..row
    };
    assert_eq!(verdict_of(&source.bytes, other)?.2, HashVerdict::Mismatch);
    Ok(())
}
