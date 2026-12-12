use crate::support::JOURNAL_TEST_LINE_CAP;
use crate::types::TestResult;
use agent_linux::journal_scan::read_entry;
use agent_linux::model::JournalEntry;
use std::collections::VecDeque;
use std::io::{self, BufReader, Cursor, Read};


const CURSOR: &str = "s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=1;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1";


const FOUR_MIB_PAIRS: usize = 2_097_152;


const ONE_BYTE: usize = 1;


const LONG_VALUE_BYTES: usize = 300;


const SMALL_CAP: usize = 64;


const INVALID_BYTE: u8 = 0xff;


const TWO: usize = 2;


const FOUR: usize = 4;


struct Chunks {
    parts: VecDeque<Vec<u8>>,
}


impl Read for Chunks {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.parts.pop_front() {
            Some(part) => {
                let count = part.len().min(buffer.len());
                buffer.iter_mut().zip(part.iter()).for_each(|(slot, byte)| *slot = *byte);
                if count < part.len() {
                    self.parts.push_front(part.iter().skip(count).copied().collect());
                }
                Ok(count)
            }
            None => Ok(0),
        }
    }
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read failed"))
    }
}


fn read(text: &[u8]) -> io::Result<JournalEntry> {
    read_entry(&mut Cursor::new(text.to_vec()), JOURNAL_TEST_LINE_CAP).and_then(|found| found.ok_or_else(|| io::Error::other("no line")))
}


fn cursor_of(line: &str) -> io::Result<Option<String>> {
    read(format!("{line}\n").as_bytes()).map(|entry| entry.cursor)
}


fn good() -> Option<String> {
    Some(CURSOR.to_owned())
}


#[test]
fn the_cursor_is_found_whichever_byte_the_read_is_split_at() -> TestResult {
    let line = format!(r#"{{"MESSAGE":"x","__CURSOR":"{CURSOR}","_PID":"1"}}"#).into_bytes();
    for split in 1..line.len() {
        let (head, tail) = line.split_at(split);
        let parts = VecDeque::from([head.to_vec(), tail.to_vec(), b"\n".to_vec()]);
        let mut reader = BufReader::with_capacity(line.len() + TWO, Chunks { parts });
        let entry = read_entry(&mut reader, JOURNAL_TEST_LINE_CAP)?.ok_or("no line")?;
        assert_eq!((entry.complete, entry.cursor.clone()), (true, good()), "split at {split}");
    }
    let mut bytewise = BufReader::with_capacity(ONE_BYTE, Cursor::new([line.clone(), b"\n".to_vec()].concat()));
    assert_eq!(read_entry(&mut bytewise, JOURNAL_TEST_LINE_CAP)?.ok_or("no line")?.cursor, good());
    Ok(())
}


#[test]
fn the_format_of_systemd_239_with_spaces_is_read() -> TestResult {
    assert_eq!(
        cursor_of(&format!(r#"{{ "MESSAGE" : "x" , "__CURSOR" : "{CURSOR}" , "A" : [ 1 , 2 ] }}"#))?,
        good()
    );
    Ok(())
}


#[test]
fn an_escaped_quote_or_backslash_before_the_key_never_hides_or_forges_it() -> TestResult {
    assert_eq!(cursor_of(&format!(r#"{{"MESSAGE":"a\"b\\","__CURSOR":"{CURSOR}"}}"#))?, good());
    assert_eq!(
        cursor_of(&format!(r#"{{"MESSAGE":"\"__CURSOR\":\"s=fake\"","__CURSOR":"{CURSOR}"}}"#))?,
        good()
    );
    assert_eq!(cursor_of(&format!(r#"{{"MESSAGE":"\\","__CURSOR":"{CURSOR}"}}"#))?, good());
    Ok(())
}


#[test]
fn only_the_top_level_key_counts_whatever_the_nesting() -> TestResult {
    assert_eq!(cursor_of(&format!(r#"{{"X":{{"__CURSOR":"fake"}},"__CURSOR":"{CURSOR}"}}"#))?, good());
    assert_eq!(cursor_of(&format!(r#"{{"X":{{"__CURSOR":"{CURSOR}"}}}}"#))?, None);
    assert_eq!(
        cursor_of(&format!(
            r#"{{"X":[["__CURSOR","y"],[{{"__CURSOR":"z"}}],[[1],[2]]],"__CURSOR":"{CURSOR}"}}"#
        ))?,
        good()
    );
    assert_eq!(cursor_of(&format!(r#"{{"X":[["__CURSOR","{CURSOR}"]]}}"#))?, None);
    assert_eq!(cursor_of(&format!(r#"["__CURSOR","{CURSOR}"]"#))?, None);
    assert_eq!(cursor_of(&format!(r#"{{"A":"__CURSOR","__CURSOR":"{CURSOR}"}}"#))?, good());
    assert_eq!(cursor_of(&format!(r#"{{"A":1500,"B":true,"C":-2.5e3,"__CURSOR":"{CURSOR}"}}"#))?, good());
    assert_eq!(cursor_of(&format!(r#"{{"__CURSO":"x","__CURSORX":"y","__CURSOR":"{CURSOR}"}}"#))?, good());
    Ok(())
}


#[test]
fn two_top_level_cursor_keys_are_refused_whatever_their_values() -> TestResult {
    assert_eq!(cursor_of(&format!(r#"{{"__CURSOR":"{CURSOR}","__CURSOR":"{CURSOR}"}}"#))?, None);
    assert_eq!(cursor_of(&format!(r#"{{"__CURSOR":"{CURSOR}","A":1,"__CURSOR":"x"}}"#))?, None);
    Ok(())
}


#[test]
fn the_key_order_never_matters_a_cursor_after_a_four_mebibyte_array_is_found() -> TestResult {
    let pairs = "1,".repeat(FOUR_MIB_PAIRS);
    let line = format!(r#"{{"MESSAGE":[{pairs}1],"__CURSOR":"{CURSOR}"}}"#);
    let entry = read(format!("{line}\n").as_bytes())?;
    assert_eq!(
        (entry.too_long, entry.complete, entry.kept.len(), entry.cursor),
        (true, true, JOURNAL_TEST_LINE_CAP, good())
    );
    let first = format!(r#"{{"__CURSOR":"{CURSOR}","MESSAGE":[{pairs}1]}}"#);
    let early = read(format!("{first}\n").as_bytes())?;
    assert_eq!((early.too_long, early.cursor), (true, good()));
    Ok(())
}


#[test]
fn an_oversized_line_cut_by_the_end_of_input_gives_no_cursor_and_is_incomplete() -> TestResult {
    let pairs = "1,".repeat(FOUR_MIB_PAIRS);
    let line = format!(r#"{{"MESSAGE":[{pairs}1],"__CURSOR":"{CURSOR}"}}"#);
    let entry = read(line.as_bytes())?;
    assert_eq!((entry.too_long, entry.complete, entry.cursor), (true, false, None));
    let short = read(format!(r#"{{"__CURSOR":"{CURSOR}"}}"#).as_bytes())?;
    assert_eq!((short.complete, short.cursor, short.too_long), (false, None, false));
    Ok(())
}


#[test]
fn a_cursor_that_is_escaped_long_not_a_string_or_not_a_cursor_is_refused() -> TestResult {
    let long = "a".repeat(LONG_VALUE_BYTES);
    let refused = [
        r#"{"__CURSOR":"s=\u0061aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=1;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1"}"#.to_owned(),
        format!(r#"{{"__CURSOR":"{long}"}}"#),
        r#"{"__CURSOR":5}"#.to_owned(),
        r#"{"__CURSOR":null}"#.to_owned(),
        r#"{"__CURSOR":["x"]}"#.to_owned(),
        r#"{"__CURSOR":{"a":"b"}}"#.to_owned(),
        r#"{"__CURSOR"::"x"}"#.to_owned(),
        r#"{"__CURSOR":"not a cursor"}"#.to_owned(),
        r#"{"__CURSOR":""}"#.to_owned(),
        r#"{"\u005f_CURSOR":"s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=1;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=1;x=1"}"#.to_owned(),
        r#"{"MESSAGE":"x"}"#.to_owned(),
    ];
    for line in refused {
        assert_eq!(cursor_of(&line)?, None, "{line}");
    }
    Ok(())
}


#[test]
fn a_line_that_is_not_one_closed_object_gives_no_cursor() -> TestResult {
    let pieces = [
        format!(r#"{{"__CURSOR":"{CURSOR}"}} x"#),
        format!(r#"{{"__CURSOR":"{CURSOR}"}}}}"#),
        format!(r#"{{"__CURSOR":"{CURSOR}""#),
        format!(r#"{{"__CURSOR":"{CURSOR}"#),
        format!(r#"-- cursor: {CURSOR}"#),
        format!(r#"x{{"__CURSOR":"{CURSOR}"}}"#),
        String::new(),
    ];
    for line in pieces {
        let entry = read(format!("{line}\n").as_bytes())?;
        assert_eq!((entry.complete, entry.cursor), (true, None), "{line}");
    }
    Ok(())
}


#[test]
fn a_value_that_is_not_utf8_is_refused() -> TestResult {
    let mut line = br#"{"__CURSOR":""#.to_vec();
    line.extend_from_slice(CURSOR.as_bytes());
    line.push(INVALID_BYTE);
    line.extend_from_slice(b"\"}\n");
    assert_eq!(read(&line)?.cursor, None);
    Ok(())
}


#[test]
fn the_reader_takes_one_line_at_a_time_and_ends_with_the_input() -> TestResult {
    let text = format!("{{\"__CURSOR\":\"{CURSOR}\"}}\nsecond\n");
    let mut input = Cursor::new(text.into_bytes());
    let first = read_entry(&mut input, SMALL_CAP * TWO)?.ok_or("no first")?;
    let second = read_entry(&mut input, SMALL_CAP)?.ok_or("no second")?;
    assert_eq!((first.cursor, second.kept, second.cursor), (good(), b"second".to_vec(), None));
    assert!(read_entry(&mut input, SMALL_CAP)?.is_none());
    Ok(())
}


#[test]
fn a_read_error_is_returned_and_an_empty_input_is_no_line() -> TestResult {
    assert!(read_entry(&mut BufReader::new(Failing), SMALL_CAP).is_err());
    assert!(read_entry(&mut Cursor::new(Vec::new()), SMALL_CAP)?.is_none());
    Ok(())
}


#[test]
fn the_kept_prefix_is_the_cap_and_the_rest_is_skipped_but_scanned() -> TestResult {
    let line = format!(r#"{{"MESSAGE":"{}","__CURSOR":"{CURSOR}"}}"#, "m".repeat(SMALL_CAP * FOUR));
    let mut input = Cursor::new(format!("{line}\nnext\n").into_bytes());
    let first = read_entry(&mut input, SMALL_CAP)?.ok_or("no first")?;
    assert_eq!((first.kept.len(), first.too_long, first.cursor), (SMALL_CAP, true, good()));
    let next = read_entry(&mut input, SMALL_CAP)?.ok_or("no next")?;
    assert_eq!((next.kept, next.too_long), (b"next".to_vec(), false));
    Ok(())
}


#[test]
fn an_array_element_in_key_position_never_gives_a_cursor_at_any_depth() -> TestResult {
    assert_eq!(cursor_of(&format!(r#"{{"x":"y",["__CURSOR"]:"{CURSOR}"}}"#))?, None);
    assert_eq!(cursor_of(&format!(r#"{{"x":"y",[["__CURSOR"]]:"{CURSOR}"}}"#))?, None);
    assert_eq!(cursor_of(&format!(r#"{{"x":[1,["__CURSOR"]:"{CURSOR}"]}}"#))?, None);
    Ok(())
}
