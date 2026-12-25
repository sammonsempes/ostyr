use crate::logging::captured;
use crate::types::TestResult;
use serde_json::Value;
use site_collector::error::{ForwardError, SpoolError};
use site_collector::forward::{forward_pass, read_cursor, write_cursor};
use site_collector::forward_model::{ForwardLimits, ForwardReport};
use site_collector::frame::encode_frame;
use site_collector::listen_model::ListenerKind;
use site_collector::spool::{append, open_segment, open_spool, read_from, read_from_with, segment_path, spool_stats, sync_range};
use site_collector::spool_model::{Priority, Record, Spool, SpoolConfig, MAX_FRAME_BYTES};
use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::rc::Rc;
use tempfile::TempDir;
use time::OffsetDateTime;


const MESSAGE_BYTES: usize = 1000;


const FRAME_BYTES: usize = 1017;


const SEGMENT_FRAMES: u64 = 4;


const RECORDS: u64 = 12;


const SEGMENTS: u64 = 3;


const LIMIT_INSIDE: usize = 3;


const LIMIT_EXACT: usize = 4;


const LIMIT_OVER: usize = 5;


const ALL: usize = 1000;


const SOUND: u64 = 7;


const LAST_SEGMENT: u64 = 8;


const INSIDE_FRAME: usize = 30;


const LAST_OF_SEGMENT: u64 = 3;


const LAST_OFFSET: usize = 3051;


const PAST_THE_FAULT: u64 = 2;


const SMALL_PAYLOAD: [u8; 10] = [b'x'; 10];


const SMALL_FRAME: usize = 27;


const MANY_FRAMES: u64 = 10_000;


const BATCH: usize = 500;


const CURSOR: u64 = 100;


const CURSOR_FRAMES: usize = 100;


const ONE_MIB: u64 = 1 << 20;


const TWO_FRAMES: u64 = 2;


const NOW_SECONDS: i64 = 1_800_000_000;


struct Fixture {
    root: TempDir,
    spool: Spool,
}


struct Counted {
    inner: Box<dyn Read>,
    bytes: Rc<Cell<usize>>,
}


impl Read for Counted {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = self.inner.read(buffer)?;
        self.bytes.set(self.bytes.get() + length);
        Ok(length)
    }
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("disk read failure"))
    }
}


fn config(segment_max_bytes: u64) -> SpoolConfig {
    SpoolConfig {
        segment_max_bytes,
        total_max_bytes: segment_max_bytes * SEGMENTS,
    }
}


fn message() -> Vec<u8> {
    let mut line = b"<34>1 2026-11-10T10:00:00Z router1 sshd - - - ".to_vec();
    line.resize(MESSAGE_BYTES, b'x');
    line
}


fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    let root = TempDir::new()?;
    fs::create_dir(root.path().join("spool"))?;
    let mut spool = open_spool(&root.path().join("spool"), config(MAX_FRAME_BYTES))?;
    (0..RECORDS).try_for_each(|_| append(&mut spool, Priority::Low, &message()).map(drop))?;
    assert_eq!(spool_stats(&spool).segments as u64, SEGMENTS);
    Ok(Fixture { root, spool })
}


fn segment(fixture: &Fixture, first: u64) -> PathBuf {
    segment_path(&fixture.root.path().join("spool"), first)
}


fn damage(fixture: &Fixture, sequence: u64) -> TestResult {
    let path = segment(fixture, sequence / SEGMENT_FRAMES * SEGMENT_FRAMES);
    let mut bytes = fs::read(&path)?;
    let index = usize::try_from(sequence % SEGMENT_FRAMES)? * FRAME_BYTES + INSIDE_FRAME;
    bytes.get_mut(index).map(|byte| *byte ^= 1).ok_or("short segment")?;
    fs::write(&path, bytes)?;
    Ok(())
}


fn sequences(records: &[Record]) -> Vec<u64> {
    records.iter().map(|record| record.sequence).collect()
}


fn pass(fixture: &mut Fixture, max_records: usize) -> Result<ForwardReport, ForwardError> {
    let limits = ForwardLimits {
        kind: ListenerKind::Syslog,
        max_records,
        agent_spool_max_bytes: ONE_MIB,
    };
    let agent_spool = fixture.root.path().join("agent.spool");
    let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW_SECONDS);
    forward_pass(&mut fixture.spool, &agent_spool, &limits, now, write_cursor, sync_range)
}


fn forwarded(fixture: &Fixture) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    fs::read_to_string(fixture.root.path().join("agent.spool"))?
        .lines()
        .map(|line| {
            let event: Value = serde_json::from_str(line)?;
            let sequence = event.pointer("/labels/collector_sequence").and_then(Value::as_str).ok_or("no sequence")?;
            Ok(sequence.parse()?)
        })
        .collect()
}


fn cursor(fixture: &Fixture) -> Result<u64, Box<dyn std::error::Error>> {
    let dir = site_collector::dirfs::open_directory(&fixture.root.path().join("spool"))?;
    Ok(read_cursor(&dir)?)
}


#[test]
fn a_segment_behind_the_limit_is_never_opened() -> TestResult {
    let fixture = fixture()?;
    let opened_for = |from: u64, limit: usize| -> Result<(usize, usize), SpoolError> {
        let opened = RefCell::new(Vec::new());
        let records = read_from_with(&fixture.spool, from, limit, &mut |dir, name| {
            opened.borrow_mut().push(name.to_owned());
            open_segment(dir, name)
        })?;
        Ok((records.len(), opened.into_inner().len()))
    };
    assert_eq!(opened_for(0, 0)?, (0, 0));
    assert_eq!(opened_for(0, LIMIT_INSIDE)?, (LIMIT_INSIDE, 1));
    assert_eq!(opened_for(0, LIMIT_EXACT)?, (LIMIT_EXACT, 1));
    assert_eq!(opened_for(0, LIMIT_OVER)?, (LIMIT_OVER, 1 + 1));
    assert_eq!(opened_for(SEGMENT_FRAMES, LIMIT_INSIDE)?, (LIMIT_INSIDE, 1));
    Ok(())
}


#[test]
fn a_batch_reads_the_frames_up_to_its_limit_and_no_more() -> TestResult {
    let root = TempDir::new()?;
    let mut spool = open_spool(root.path(), config(ONE_MIB))?;
    (0..MANY_FRAMES).try_for_each(|_| append(&mut spool, Priority::Low, &SMALL_PAYLOAD).map(drop))?;
    let bytes_for = |from: u64| -> Result<(usize, usize), SpoolError> {
        let bytes = Rc::new(Cell::new(0));
        let records = read_from_with(&spool, from, BATCH, &mut |dir, name| {
            let inner = open_segment(dir, name)?;
            Ok(Box::new(Counted {
                inner,
                bytes: Rc::clone(&bytes),
            }))
        })?;
        Ok((records.len(), bytes.get()))
    };
    assert_eq!(bytes_for(0)?, (BATCH, BATCH * SMALL_FRAME));
    assert_eq!(bytes_for(CURSOR)?, (BATCH, (BATCH + CURSOR_FRAMES) * SMALL_FRAME));
    Ok(())
}


#[test]
fn a_damaged_frame_behind_the_batch_does_not_touch_it() -> TestResult {
    let fixture = fixture()?;
    damage(&fixture, SEGMENT_FRAMES)?;
    let (records, logged) = captured(|| read_from(&fixture.spool, 0, LIMIT_EXACT));
    assert_eq!(sequences(&records?), (0..SEGMENT_FRAMES).collect::<Vec<_>>());
    assert_eq!(logged, "");
    Ok(())
}


#[test]
fn the_records_before_a_damaged_frame_leave_once_then_every_pass_fails_until_a_restart() -> TestResult {
    let mut fixture = fixture()?;
    damage(&fixture, SOUND)?;
    let (first, logged) = captured(|| pass(&mut fixture, ALL));
    assert_eq!(first?.forwarded, SOUND);
    assert_eq!(
        logged
            .matches("damaged frame at sequence 7, 7 records before it are forwarded error=a segment changed on disk: frame 7 is unreadable")
            .count(),
        1,
        "{logged}"
    );
    (0..PAST_THE_FAULT).try_for_each(|_| -> TestResult {
        assert!(matches!(pass(&mut fixture, ALL), Err(ForwardError::Spool(SpoolError::Corrupt(SOUND)))));
        assert_eq!(cursor(&fixture)?, SOUND);
        assert_eq!(forwarded(&fixture)?, (0..SOUND).collect::<Vec<_>>());
        Ok(())
    })?;
    fixture.spool = open_spool(&fixture.root.path().join("spool"), config(MAX_FRAME_BYTES))?;
    assert_eq!(spool_stats(&fixture.spool).truncated_tails, 1);
    assert_eq!(pass(&mut fixture, ALL)?.forwarded, SEGMENT_FRAMES);
    assert_eq!(forwarded(&fixture)?, (0..SOUND).chain(LAST_SEGMENT..RECORDS).collect::<Vec<_>>());
    Ok(())
}


#[test]
fn one_sound_record_before_a_damaged_frame_leaves_too() -> TestResult {
    let mut fixture = fixture()?;
    damage(&fixture, 1)?;
    let (first, logged) = captured(|| pass(&mut fixture, ALL));
    assert_eq!(first?.forwarded, 1);
    assert_eq!(
        logged.matches("damaged frame at sequence 1, 1 records before it are forwarded").count(),
        1,
        "{logged}"
    );
    assert_eq!(cursor(&fixture)?, 1);
    assert!(matches!(pass(&mut fixture, ALL), Err(ForwardError::Spool(SpoolError::Corrupt(1)))));
    assert_eq!(cursor(&fixture)?, 1);
    assert_eq!(forwarded(&fixture)?, [0]);
    Ok(())
}


#[test]
fn a_damaged_first_frame_is_the_error_at_once() -> TestResult {
    let mut fixture = fixture()?;
    damage(&fixture, 0)?;
    let (outcome, logged) = captured(|| pass(&mut fixture, ALL));
    assert!(matches!(outcome, Err(ForwardError::Spool(SpoolError::Corrupt(0)))));
    assert_eq!(logged, "");
    assert_eq!(cursor(&fixture)?, 0);
    assert!(!fixture.root.path().join("agent.spool").exists());
    Ok(())
}


#[test]
fn a_damaged_frame_in_front_of_the_cursor_in_its_segment_still_stops_the_read() -> TestResult {
    let fixture = fixture()?;
    damage(&fixture, 0)?;
    assert!(matches!(read_from(&fixture.spool, PAST_THE_FAULT, ALL), Err(SpoolError::Corrupt(0))));
    Ok(())
}


#[test]
fn a_sound_frame_that_runs_past_the_known_end_of_its_segment_is_damage() -> TestResult {
    let fixture = fixture()?;
    let path = segment(&fixture, 0);
    let mut bytes = fs::read(&path)?;
    bytes.truncate(LAST_OFFSET);
    bytes.extend(encode_frame(&Record {
        priority: Priority::Low,
        sequence: LAST_OF_SEGMENT,
        payload: vec![b'x'; MESSAGE_BYTES + 1],
    })?);
    fs::write(&path, bytes)?;
    assert!(matches!(
        read_from(&fixture.spool, LAST_OF_SEGMENT, ALL),
        Err(SpoolError::Corrupt(LAST_OF_SEGMENT))
    ));
    Ok(())
}


#[test]
fn a_missing_second_segment_lets_the_first_leave_then_fails() -> TestResult {
    let mut fixture = fixture()?;
    fs::remove_file(segment(&fixture, SEGMENT_FRAMES))?;
    let (first, logged) = captured(|| pass(&mut fixture, ALL));
    assert_eq!(first?.forwarded, SEGMENT_FRAMES);
    assert!(
        logged.contains("damaged frame at sequence 4, 4 records before it are forwarded error=spool input/output failure"),
        "{logged}"
    );
    assert!(matches!(pass(&mut fixture, ALL), Err(ForwardError::Spool(SpoolError::Io(_)))));
    assert_eq!(cursor(&fixture)?, SEGMENT_FRAMES);
    assert_eq!(forwarded(&fixture)?, (0..SEGMENT_FRAMES).collect::<Vec<_>>());
    Ok(())
}


#[test]
fn a_read_error_of_the_disk_keeps_the_records_before_it() -> TestResult {
    let fixture = fixture()?;
    let read = |from: u64| {
        read_from_with(&fixture.spool, from, ALL, &mut |dir, name| {
            let sound = open_segment(dir, name)?.take(FRAME_BYTES as u64 * TWO_FRAMES);
            Ok(Box::new(sound.chain(Broken)))
        })
    };
    let (records, logged) = captured(|| read(0));
    assert_eq!(sequences(&records?), (0..TWO_FRAMES).collect::<Vec<_>>());
    assert!(
        logged.contains("damaged frame at sequence 2, 2 records before it are forwarded"),
        "{logged}"
    );
    assert!(matches!(read(TWO_FRAMES), Err(SpoolError::Io(_))));
    Ok(())
}
