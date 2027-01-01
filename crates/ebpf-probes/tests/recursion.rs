use ebpf_probes::drain::{
    classify_read, decode_batch, drain_read, finish_drain, recursion_delta, unknown_line, unsupported_text, warning_text, DrainReport, KernelDropped,
    RecursionMisses, UnknownLog, EXEC_DECODER, REASON_RECURSION_UNKNOWN, REASON_RECURSION_UNSUPPORTED, REASON_RECURSION_WENT_DOWN,
    RECURSION_LOSS_SUFFIX, UNKNOWN_LOG_INTERVAL_NS,
};
use ebpf_probes::fdinfo::{
    parse_fdinfo, read_fdinfo, recursion_misses_from_reader, FdinfoRead, MAX_COUNTER_DIGITS, MAX_FDINFO_BYTES, PROGRAM_ID_KEY, RECURSION_KEY,
};
use ebpf_probes::limiter::{Limiter, NANOS_PER_SECOND};
use std::error::Error;
use std::io::{ErrorKind, Read};


const PROGRAM_ID: u32 = 42;


const START_NS: u64 = 5;


const TICK_TWO: u64 = 2;


const TICK_THREE: u64 = 3;


const READS_OPENED: u32 = 3;


const UNKNOWN_READS: u64 = 5;


const EXEC_NAME: &str = "exec";


const EXEC_EVENTS: &str = "exec events";


const FILE_EVENTS: &str = "file opens";


const MISSED: u64 = 7;


const NINE: u64 = 9;


const FAKE_FD: i32 = 17;


const DRAINS_SIMULATED: u64 = 130;


const LINES_EXPECTED: usize = 3;


const CAP_ONE: usize = 1;


const INVALID_UTF8_BYTE: u8 = 0xff;


const MAX_U64_TEXT: &str = "18446744073709551615";


const OVERFLOW_TEXT: &str = "18446744073709551616";


fn fdinfo(id: &str, misses: &str) -> String {
    format!("pos:\t0\nflags:\t02000002\n{PROGRAM_ID_KEY}:\t{id}\nrun_cnt:\t5\n{RECURSION_KEY}:\t{misses}\nmemlock:\t4096\n")
}


fn classified(text: &str) -> FdinfoRead {
    parse_fdinfo(text.as_bytes(), PROGRAM_ID)
}


fn parsed(text: &str) -> Option<u64> {
    match classified(text) {
        FdinfoRead::Counted(value) => Some(value),
        FdinfoRead::Unsupported | FdinfoRead::Unknown => None,
    }
}


#[test]
fn the_counter_is_read_when_the_program_id_matches() -> Result<(), Box<dyn Error>> {
    assert_eq!(parsed(&fdinfo("42", "7")), Some(MISSED));
    assert_eq!(parsed(&fdinfo("42", "0")), Some(0));
    assert_eq!(parsed(&fdinfo("42", MAX_U64_TEXT)), Some(u64::MAX));
    assert_eq!(parsed("prog_id: 42\nrecursion_misses:1\r\n"), Some(1));
    Ok(())
}


#[test]
fn a_missing_or_wrong_program_id_is_unknown() -> Result<(), Box<dyn Error>> {
    assert_eq!(parsed(&fdinfo("43", "7")), None);
    assert_eq!(parsed(&format!("{RECURSION_KEY}:\t7\n")), None);
    assert_eq!(parsed(&fdinfo("", "7")), None);
    assert_eq!(parsed(&fdinfo("4 2", "7")), None);
    assert_eq!(parsed(&fdinfo("+42", "7")), None);
    assert_eq!(parsed(&fdinfo("042 ", "7")), None);
    Ok(())
}


#[test]
fn a_missing_counter_is_unknown_never_zero() -> Result<(), Box<dyn Error>> {
    assert_eq!(parsed(&format!("{PROGRAM_ID_KEY}:\t42\nrun_cnt:\t5\n")), None);
    assert_eq!(
        parsed(&format!("{PROGRAM_ID_KEY}:\t42\nx{RECURSION_KEY}:\t5\n{RECURSION_KEY}x:\t5\n")),
        None
    );
    assert_eq!(parsed(""), None);
    Ok(())
}


#[test]
fn only_an_own_program_without_the_line_is_unsupported() -> Result<(), Box<dyn Error>> {
    assert_eq!(classified(&format!("{PROGRAM_ID_KEY}:\t42\nrun_cnt:\t5\n")), FdinfoRead::Unsupported);
    assert_eq!(
        classified(&format!("{PROGRAM_ID_KEY}:\t42\nx{RECURSION_KEY}:\t5\n{RECURSION_KEY}x:\t5\n")),
        FdinfoRead::Unsupported
    );
    assert_eq!(classified(&format!("{PROGRAM_ID_KEY}:\t43\nrun_cnt:\t5\n")), FdinfoRead::Unknown);
    assert_eq!(classified("run_cnt:\t5\n"), FdinfoRead::Unknown);
    assert_eq!(classified(""), FdinfoRead::Unknown);
    assert_eq!(classified(&fdinfo("42", "x")), FdinfoRead::Unknown);
    assert_eq!(classified(&fdinfo("42", "7")), FdinfoRead::Counted(MISSED));
    let mut bytes = format!("{PROGRAM_ID_KEY}:\t42\n").into_bytes();
    bytes.push(INVALID_UTF8_BYTE);
    assert_eq!(parse_fdinfo(&bytes, PROGRAM_ID), FdinfoRead::Unknown);
    let repeated = format!("{PROGRAM_ID_KEY}:\t42\n{PROGRAM_ID_KEY}:\t42\n");
    assert_eq!(classified(&repeated), FdinfoRead::Unknown);
    Ok(())
}


#[test]
fn a_repeated_key_is_unknown() -> Result<(), Box<dyn Error>> {
    assert_eq!(parsed(&format!("{}{PROGRAM_ID_KEY}:\t42\n", fdinfo("42", "7"))), None);
    assert_eq!(parsed(&format!("{}{RECURSION_KEY}:\t7\n", fdinfo("42", "7"))), None);
    assert_eq!(parsed(&format!("{}{RECURSION_KEY}:\t8\n", fdinfo("42", "7"))), None);
    Ok(())
}


#[test]
fn a_counter_that_is_not_one_to_twenty_ascii_digits_is_unknown() -> Result<(), Box<dyn Error>> {
    [
        "",
        "-1",
        "+1",
        "1 ",
        "1x",
        "0x10",
        "1.5",
        "\u{0661}",
        OVERFLOW_TEXT,
        "000000000000000000007",
    ]
    .iter()
    .for_each(|bad| assert_eq!(parsed(&fdinfo("42", bad)), None, "{bad:?}"));
    assert_eq!(parsed(&fdinfo("42", "00000000000000000007")), Some(MISSED));
    assert_eq!(MAX_U64_TEXT.len(), MAX_COUNTER_DIGITS);
    Ok(())
}


#[test]
fn text_over_the_cap_or_not_utf8_is_unknown() -> Result<(), Box<dyn Error>> {
    let padding = "x".repeat(MAX_FDINFO_BYTES);
    let exact = fdinfo("42", "7");
    let at_cap = format!("{exact}{}", "y".repeat(MAX_FDINFO_BYTES - exact.len()));
    assert_eq!(at_cap.len(), MAX_FDINFO_BYTES);
    assert_eq!(parsed(&at_cap), Some(MISSED));
    assert_eq!(parsed(&format!("{at_cap}\n")), None);
    assert_eq!(parsed(&format!("{padding}\n{exact}")), None);
    let mut bytes = exact.into_bytes();
    bytes.push(INVALID_UTF8_BYTE);
    assert_eq!(parse_fdinfo(&bytes, PROGRAM_ID), FdinfoRead::Unknown);
    Ok(())
}


struct Endless;


impl Read for Endless {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        buffer.fill(b'z');
        Ok(buffer.len())
    }
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("read failed"))
    }
}


#[test]
fn the_reader_is_bounded_and_a_failure_is_an_error() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        recursion_misses_from_reader(fdinfo("42", "7").as_bytes(), PROGRAM_ID)?,
        FdinfoRead::Counted(MISSED)
    );
    assert_eq!(recursion_misses_from_reader(Endless, PROGRAM_ID)?, FdinfoRead::Unknown);
    let cut = fdinfo("42", "7");
    let long = format!("{cut}{}", "y".repeat(MAX_FDINFO_BYTES));
    assert_eq!(recursion_misses_from_reader(long.as_bytes(), PROGRAM_ID)?, FdinfoRead::Unknown);
    assert!(recursion_misses_from_reader(Failing, PROGRAM_ID).is_err());
    Ok(())
}


#[test]
fn the_delta_text_and_warning_of_the_loss_are_named() -> Result<(), Box<dyn Error>> {
    let mut baseline = 0;
    let first = recursion_delta(&mut baseline, classified(&fdinfo("42", "7")));
    let unknown = recursion_delta(&mut baseline, classified(&fdinfo("43", "7")));
    let down = recursion_delta(&mut baseline, classified(&fdinfo("42", "3")));
    let unsupported = recursion_delta(&mut baseline, FdinfoRead::Unsupported);
    assert_eq!(
        (first, unknown, down, unsupported),
        (
            RecursionMisses::Counted(MISSED),
            RecursionMisses::Unknown,
            RecursionMisses::CounterWentDown,
            RecursionMisses::Unsupported
        )
    );
    let mut limiter = Limiter::default();
    let batch = decode_batch(&mut std::iter::empty(), &mut limiter, CAP_ONE, &EXEC_DECODER);
    let (drained, warning) = finish_drain("p", batch, CAP_ONE, &mut 0, Some(0), FILE_EVENTS, (&mut 0, FdinfoRead::Unknown));
    assert_eq!(drained.report.recursion_misses, RecursionMisses::Unknown);
    assert_eq!(warning, None);
    let lossy = DrainReport {
        kernel_dropped: KernelDropped::Counted(1),
        ..drained.report
    };
    let line = warning_text("p", FILE_EVENTS, &lossy, None).ok_or("no warning")?;
    assert!(
        line.contains("file opens skipped by recursion (any mode)=recursion_misses_unknown"),
        "{line}"
    );
    assert!(line.contains(REASON_RECURSION_UNKNOWN), "{line}");
    let report = DrainReport {
        recursion_misses: RecursionMisses::CounterWentDown,
        kernel_dropped: KernelDropped::Counted(0),
        ..drained.report
    };
    assert!(warning_text("p", EXEC_EVENTS, &report, None).is_some_and(|text| text.contains(REASON_RECURSION_WENT_DOWN)));
    Ok(())
}


fn quiet_report(recursion: RecursionMisses) -> DrainReport {
    DrainReport {
        delivered: 0,
        refused: 0,
        first_refused_len: None,
        limited: 0,
        kernel_dropped: KernelDropped::Counted(0),
        recursion_misses: recursion,
        more_pending: false,
    }
}


#[test]
fn an_unsupported_counter_is_never_zero_and_never_a_drain_warning() -> Result<(), Box<dyn Error>> {
    let mut limiter = Limiter::default();
    let batch = decode_batch(&mut std::iter::empty(), &mut limiter, CAP_ONE, &EXEC_DECODER);
    let (drained, warning) = finish_drain("p", batch, CAP_ONE, &mut 0, Some(0), EXEC_EVENTS, (&mut 0, FdinfoRead::Unsupported));
    assert_eq!(drained.report.recursion_misses, RecursionMisses::Unsupported);
    assert_ne!(drained.report.recursion_misses, RecursionMisses::Counted(0));
    assert_eq!(warning, None);
    assert_eq!(warning_text("p", EXEC_EVENTS, &quiet_report(RecursionMisses::Unsupported), None), None);
    assert_eq!(warning_text("p", EXEC_EVENTS, &quiet_report(RecursionMisses::Unknown), None), None);
    assert_eq!(warning_text("p", EXEC_EVENTS, &quiet_report(RecursionMisses::Counted(0)), None), None);
    let counted = warning_text("p", EXEC_EVENTS, &quiet_report(RecursionMisses::Counted(1)), None).ok_or("no line")?;
    assert!(counted.contains("exec events skipped by recursion (any mode)=1"), "{counted}");
    assert_eq!(RecursionMisses::Unsupported.to_string(), REASON_RECURSION_UNSUPPORTED);
    let lossy = DrainReport {
        limited: 1,
        ..quiet_report(RecursionMisses::Unsupported)
    };
    let line = warning_text("p", EXEC_EVENTS, &lossy, None).ok_or("no line")?;
    assert!(line.contains(REASON_RECURSION_UNSUPPORTED), "{line}");
    Ok(())
}


#[test]
fn the_label_of_the_line_follows_the_probe() -> Result<(), Box<dyn Error>> {
    let lossy = quiet_report(RecursionMisses::Counted(MISSED));
    let exec = warning_text("exec", EXEC_EVENTS, &lossy, None).ok_or("no line")?;
    let file = warning_text("file", FILE_EVENTS, &lossy, None).ok_or("no line")?;
    assert!(
        exec.contains(&format!("exec events {RECURSION_LOSS_SUFFIX}")) && !exec.contains("file opens"),
        "{exec}"
    );
    assert!(
        file.contains(&format!("file opens {RECURSION_LOSS_SUFFIX}")) && !file.contains("exec events"),
        "{file}"
    );
    let load = unsupported_text(EXEC_NAME, EXEC_EVENTS);
    assert!(
        load.contains("not reported by this kernel") && load.contains(EXEC_NAME) && !load.contains("file opens"),
        "{load}"
    );
    let file_load = unsupported_text("file", FILE_EVENTS);
    assert!(file_load.contains("file opens") && !file_load.contains("exec events"), "{file_load}");
    Ok(())
}


#[test]
fn the_drain_read_skips_the_open_when_flagged_and_names_a_vanished_line() -> Result<(), Box<dyn Error>> {
    let opened: std::cell::Cell<u32> = std::cell::Cell::default();
    let counter = |value: FdinfoRead| {
        opened.set(opened.get() + 1);
        Ok(value)
    };
    assert_eq!(
        drain_read(true, &mut || counter(FdinfoRead::Counted(MISSED))),
        (FdinfoRead::Unsupported, None)
    );
    assert_eq!(opened.get(), u32::MIN);
    assert_eq!(
        drain_read(false, &mut || counter(FdinfoRead::Counted(MISSED))),
        (FdinfoRead::Counted(MISSED), None)
    );
    assert_eq!(drain_read(false, &mut || counter(FdinfoRead::Unsupported)), (FdinfoRead::Unknown, None));
    assert_eq!(drain_read(false, &mut || counter(FdinfoRead::Unknown)), (FdinfoRead::Unknown, None));
    assert_eq!(opened.get(), READS_OPENED);
    assert_eq!(
        drain_read(false, &mut || Err(std::io::Error::from(ErrorKind::PermissionDenied))),
        (FdinfoRead::Unknown, Some(ErrorKind::PermissionDenied))
    );
    assert_eq!(classify_read(Ok(FdinfoRead::Unsupported)), (FdinfoRead::Unsupported, None));
    Ok(())
}


fn failing_open(_path: &str) -> std::io::Result<Box<dyn Read>> {
    Err(std::io::Error::from(ErrorKind::NotFound))
}


fn counted_open(path: &str) -> std::io::Result<Box<dyn Read>> {
    let wanted = format!("/proc/self/fdinfo/{FAKE_FD}");
    let text = fdinfo(&PROGRAM_ID.to_string(), "9");
    (path == wanted)
        .then(|| Box::new(std::io::Cursor::new(text.into_bytes())) as Box<dyn Read>)
        .ok_or_else(|| std::io::Error::from(ErrorKind::InvalidInput))
}


#[test]
fn an_unreadable_fdinfo_logs_one_line_a_minute_on_the_injected_clock() -> Result<(), Box<dyn Error>> {
    let mut log = UnknownLog::default();
    let lines: Vec<String> = (0..DRAINS_SIMULATED)
        .filter_map(|tick| {
            let missed = drain_read(false, &mut || read_fdinfo(FAKE_FD, PROGRAM_ID, failing_open));
            assert_eq!(missed.0, FdinfoRead::Unknown);
            unknown_line(
                &mut log,
                EXEC_NAME,
                EXEC_EVENTS,
                RecursionMisses::Unknown,
                missed.1,
                START_NS + tick * NANOS_PER_SECOND,
            )
        })
        .collect();
    assert_eq!(lines.len(), LINES_EXPECTED, "{lines:?}");
    assert!(
        lines.iter().all(|line| line.contains("NotFound") && line.contains(EXEC_NAME)),
        "{lines:?}"
    );
    assert_eq!(log.total, DRAINS_SIMULATED);
    let counted = drain_read(false, &mut || read_fdinfo(FAKE_FD, PROGRAM_ID, counted_open));
    assert_eq!(counted, (FdinfoRead::Counted(NINE), None));
    let wrong_fd = drain_read(false, &mut || read_fdinfo(FAKE_FD + 1, PROGRAM_ID, counted_open));
    assert_eq!(wrong_fd, (FdinfoRead::Unknown, Some(ErrorKind::InvalidInput)));
    Ok(())
}


#[test]
fn an_unreadable_counter_is_logged_once_a_minute_with_a_total() -> Result<(), Box<dyn Error>> {
    let mut log = UnknownLog::default();
    let probe = EXEC_NAME;
    let events = EXEC_EVENTS;
    let start = START_NS;
    let first = unknown_line(&mut log, probe, events, RecursionMisses::Unknown, None, start).ok_or("no first line")?;
    assert!(
        first.contains(probe) && first.contains(events) && first.contains(REASON_RECURSION_UNKNOWN),
        "{first}"
    );
    assert!(first.ends_with("so far 1"), "{first}");
    assert_eq!(unknown_line(&mut log, probe, events, RecursionMisses::Unknown, None, start + 1), None);
    assert_eq!(
        unknown_line(&mut log, probe, events, RecursionMisses::Counted(0), None, start + TICK_TWO),
        None
    );
    assert_eq!(
        unknown_line(&mut log, probe, events, RecursionMisses::Unsupported, None, start + TICK_THREE),
        None
    );
    assert_eq!(
        unknown_line(
            &mut log,
            probe,
            events,
            RecursionMisses::Unknown,
            None,
            start + UNKNOWN_LOG_INTERVAL_NS - 1
        ),
        None
    );
    let second = unknown_line(&mut log, probe, events, RecursionMisses::Unknown, None, start + UNKNOWN_LOG_INTERVAL_NS).ok_or("no second line")?;
    assert!(second.ends_with("so far 4"), "{second}");
    assert_eq!(unknown_line(&mut log, probe, events, RecursionMisses::Unknown, None, 0), None);
    assert_eq!(log.total, UNKNOWN_READS);
    let mut backwards = UnknownLog {
        last_ns: Some(start),
        total: 0,
    };
    assert_eq!(unknown_line(&mut backwards, probe, events, RecursionMisses::Unknown, None, 0), None);
    Ok(())
}
