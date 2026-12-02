#[path = "common/types.rs"]
mod types;


use core_config::capped::{read_capped_bytes, CapError};
use std::io::{self, Read};
use types::TestResult;


const CAP: u64 = 4;


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("injected"))
    }
}


#[test]
fn a_reader_exactly_at_the_cap_passes() -> TestResult {
    let bytes = read_capped_bytes(&mut &b"abcd"[..], CAP)?;
    assert_eq!(bytes, b"abcd");
    Ok(())
}


#[test]
fn one_byte_over_the_cap_is_refused() -> TestResult {
    assert!(matches!(read_capped_bytes(&mut &b"abcde"[..], CAP), Err(CapError::TooLarge)));
    Ok(())
}


#[test]
fn a_cap_of_the_maximum_does_not_overflow() -> TestResult {
    let bytes = read_capped_bytes(&mut &b"abc"[..], u64::MAX)?;
    assert_eq!(bytes, b"abc");
    Ok(())
}


#[test]
fn a_read_failure_keeps_its_cause() -> TestResult {
    let failure = read_capped_bytes(&mut Failing, CAP);
    assert!(matches!(failure, Err(CapError::Io(ref source)) if source.to_string() == "injected"));
    assert_eq!(CapError::TooLarge.to_string(), "too_large");
    Ok(())
}
