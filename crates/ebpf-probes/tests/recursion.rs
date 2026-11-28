use ebpf_probes::drain::{
    decode_batch, finish_drain, recursion_delta, warning_text, DrainReport, KernelDropped, RecursionMisses, EXEC_DECODER, REASON_RECURSION_UNKNOWN,
    REASON_RECURSION_WENT_DOWN, RECURSION_LOSS_NAME,
};
use ebpf_probes::fdinfo::{
    parse_recursion_misses, recursion_misses_from_reader, MAX_COUNTER_DIGITS, MAX_FDINFO_BYTES, PROGRAM_ID_KEY, RECURSION_KEY,
};
use ebpf_probes::limiter::Limiter;
use std::error::Error;
use std::io::Read;


const PROGRAM_ID: u32 = 42;


const MISSED: u64 = 7;


const CAP_ONE: usize = 1;


const INVALID_UTF8_BYTE: u8 = 0xff;


const MAX_U64_TEXT: &str = "18446744073709551615";


const OVERFLOW_TEXT: &str = "18446744073709551616";


fn fdinfo(id: &str, misses: &str) -> String {
    format!("pos:\t0\nflags:\t02000002\n{PROGRAM_ID_KEY}:\t{id}\nrun_cnt:\t5\n{RECURSION_KEY}:\t{misses}\nmemlock:\t4096\n")
}


fn parsed(text: &str) -> Option<u64> {
    parse_recursion_misses(text.as_bytes(), PROGRAM_ID)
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
    assert_eq!(parse_recursion_misses(&bytes, PROGRAM_ID), None);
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
    assert_eq!(recursion_misses_from_reader(fdinfo("42", "7").as_bytes(), PROGRAM_ID)?, Some(MISSED));
    assert_eq!(recursion_misses_from_reader(Endless, PROGRAM_ID)?, None);
    let cut = fdinfo("42", "7");
    let long = format!("{cut}{}", "y".repeat(MAX_FDINFO_BYTES));
    assert_eq!(recursion_misses_from_reader(long.as_bytes(), PROGRAM_ID)?, None);
    assert!(recursion_misses_from_reader(Failing, PROGRAM_ID).is_err());
    Ok(())
}


#[test]
fn the_delta_text_and_warning_of_the_loss_are_named() -> Result<(), Box<dyn Error>> {
    let mut baseline = 0;
    let first = recursion_delta(&mut baseline, parsed(&fdinfo("42", "7")));
    let unknown = recursion_delta(&mut baseline, parsed(&fdinfo("43", "7")));
    let down = recursion_delta(&mut baseline, parsed(&fdinfo("42", "3")));
    assert_eq!(
        (first, unknown, down),
        (
            RecursionMisses::Counted(MISSED),
            RecursionMisses::Unknown,
            RecursionMisses::CounterWentDown
        )
    );
    let mut limiter = Limiter::default();
    let batch = decode_batch(&mut std::iter::empty(), &mut limiter, CAP_ONE, &EXEC_DECODER);
    let (drained, warning) = finish_drain("p", batch, CAP_ONE, &mut 0, Some(0), (&mut 0, None));
    assert_eq!(drained.report.recursion_misses, RecursionMisses::Unknown);
    let line = warning.ok_or("no warning")?;
    assert!(line.contains(RECURSION_LOSS_NAME) && line.contains(REASON_RECURSION_UNKNOWN), "{line}");
    let report = DrainReport {
        recursion_misses: RecursionMisses::CounterWentDown,
        kernel_dropped: KernelDropped::Counted(0),
        ..drained.report
    };
    assert!(warning_text("p", &report).is_some_and(|text| text.contains(REASON_RECURSION_WENT_DOWN)));
    Ok(())
}
