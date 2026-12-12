use crate::model::{CursorScan, EntryRead, JournalEntry, ScanPhase};
use ecs_normalise::journald::{is_cursor, MAX_CURSOR_BYTES};
use std::io::BufRead;
use std::ops::ControlFlow;


pub const CURSOR_KEY: &[u8] = b"__CURSOR";


/// A line is read for at most this many `fill_buf` steps; each step takes at least one byte or ends the line, so the loop always ends.
pub const MAX_ENTRY_STEPS: u64 = 1_073_741_824;


const LINE_END: u8 = b'\n';


/// Handles one byte inside a string: the key being read, the `__CURSOR` value being kept, or any other text that is only skipped.
pub fn string_byte(scan: &mut CursorScan, byte: u8) {
    if scan.escaped {
        scan.escaped = false;
    } else if byte == b'\\' {
        scan.escaped = true;
        scan.key_bad |= scan.phase == ScanPhase::InKey;
        scan.value_bad |= scan.phase == ScanPhase::InCursorValue;
    } else if byte == b'"' {
        end_string(scan);
    } else if scan.phase == ScanPhase::InKey {
        keep_key_byte(scan, byte);
    } else if scan.phase == ScanPhase::InCursorValue {
        keep_value_byte(scan, byte);
    }
}


/// Keeps a key byte while the key can still be `__CURSOR`; a longer key is bad.
pub fn keep_key_byte(scan: &mut CursorScan, byte: u8) {
    if scan.key.len() >= CURSOR_KEY.len() {
        scan.key_bad = true;
    } else {
        scan.key.push(byte);
    }
}


/// Keeps a `__CURSOR` value byte up to the cursor cap; a longer value is bad and not kept.
pub fn keep_value_byte(scan: &mut CursorScan, byte: u8) {
    if scan.value.len() >= MAX_CURSOR_BYTES {
        scan.value_bad = true;
    } else {
        scan.value.push(byte);
    }
}


/// The closing quote: a key is compared with `__CURSOR`, a kept value is finished.
pub fn end_string(scan: &mut CursorScan) {
    scan.in_string = false;
    match scan.phase {
        ScanPhase::InKey => {
            scan.cursor_key = !scan.key_bad && scan.key == CURSOR_KEY;
            scan.cursor_keys += u32::from(scan.cursor_key);
            scan.phase = ScanPhase::AfterKey;
        }
        ScanPhase::InCursorValue => {
            scan.value_done = !scan.value_bad;
            scan.phase = ScanPhase::Other;
        }
        _ => {}
    }
}


/// An opening quote at the top level starts a key or a value; anywhere else it only starts a string to skip.
pub fn start_string(scan: &mut CursorScan) {
    scan.in_string = true;
    scan.escaped = false;
    match (scan.depth, scan.phase) {
        (1, ScanPhase::KeyWanted) => {
            scan.phase = ScanPhase::InKey;
            scan.key.clear();
            scan.key_bad = false;
        }
        (1, ScanPhase::ValueWanted) if scan.cursor_key => {
            scan.phase = ScanPhase::InCursorValue;
            scan.value.clear();
            scan.value_bad = false;
        }
        (1, ScanPhase::ValueWanted) => scan.phase = ScanPhase::Other,
        _ => {}
    }
}


/// A top-level value that is not a string, when it belongs to `__CURSOR`, makes the line's cursor invalid.
pub fn plain_value(scan: &mut CursorScan) {
    if scan.depth == 1 && scan.phase == ScanPhase::ValueWanted {
        scan.cursor_invalid |= scan.cursor_key;
        scan.phase = ScanPhase::Other;
    }
}


/// Handles one byte outside a string: depth, the top-level colon and comma, and the end of the object.
pub fn structure_byte(scan: &mut CursorScan, byte: u8) {
    if scan.closed || (!scan.opened && byte != b'{') {
        scan.malformed = true;
    } else {
        match byte {
            b'"' => start_string(scan),
            b'{' | b'[' => {
                plain_value(scan);
                scan.opened = true;
                scan.depth += 1;
            }
            b'}' | b']' => {
                scan.depth = scan.depth.saturating_sub(1);
                scan.closed = scan.depth == 0;
            }
            b':' if scan.depth == 1 && scan.phase == ScanPhase::AfterKey => scan.phase = ScanPhase::ValueWanted,
            b',' if scan.depth == 1 => scan.phase = ScanPhase::KeyWanted,
            _ => plain_value(scan),
        }
    }
}


/// Feeds one byte of the line to the scan.
pub fn scan_byte(scan: &mut CursorScan, byte: u8) {
    if scan.in_string {
        string_byte(scan, byte);
    } else if !byte.is_ascii_whitespace() {
        structure_byte(scan, byte);
    }
}


/// Feeds a slice of the line to the scan.
pub fn scan_bytes(scan: &mut CursorScan, bytes: &[u8]) {
    bytes.iter().for_each(|byte| scan_byte(scan, *byte));
}


/// The cursor of a finished line: the object closed at depth 0, exactly one top-level `__CURSOR` holding a string with no escape that is a cursor.
pub fn scanned_cursor(scan: &CursorScan) -> Option<String> {
    let clean = scan.opened && scan.closed && !scan.malformed && scan.cursor_keys == 1 && !scan.cursor_invalid && scan.value_done;
    String::from_utf8(scan.value.clone()).ok().filter(|text| clean && is_cursor(text))
}


/// The part of the buffer before the first newline, and whether it held one.
pub fn line_part(buffer: &[u8]) -> (&[u8], bool) {
    let end = buffer.iter().position(|byte| *byte == LINE_END);
    (buffer.get(..end.unwrap_or(buffer.len())).unwrap_or(buffer), end.is_some())
}


/// Takes one `fill_buf` slice into the entry: the scan sees every byte, the entry keeps at most `max_line` of them. Returns the bytes consumed and whether the line ended.
pub fn take_slice(entry: &mut JournalEntry, scan: &mut CursorScan, buffer: &[u8], max_line: usize) -> (usize, bool) {
    let (part, ended) = line_part(buffer);
    scan_bytes(scan, part);
    let room = max_line.saturating_sub(entry.kept.len());
    entry.kept.extend(part.iter().take(room));
    entry.too_long |= part.len() > room;
    (part.len() + usize::from(ended), ended)
}


/// One `fill_buf` step of a line: the slice goes through the scan and into the entry; the step ends the line at the newline, at the end of input or on an error.
pub fn read_one(reader: &mut dyn BufRead, max_line: usize, mut state: EntryRead) -> ControlFlow<EntryRead, EntryRead> {
    match reader.fill_buf() {
        Err(error) => {
            state.error = Some(error);
            ControlFlow::Break(state)
        }
        Ok(buffer) => {
            let empty = buffer.is_empty();
            let (taken, line_ended) = take_slice(&mut state.entry, &mut state.scan, buffer, max_line);
            reader.consume(taken);
            state.seen |= taken > 0;
            state.ended |= line_ended;
            if line_ended || empty {
                ControlFlow::Break(state)
            } else {
                ControlFlow::Continue(state)
            }
        }
    }
}


/// Reads the next line, keeping at most `max_line` of it while the scan sees every byte; a line cut by the end of input is incomplete, with no cursor.
pub fn read_entry(reader: &mut dyn BufRead, max_line: usize) -> std::io::Result<Option<JournalEntry>> {
    let (ControlFlow::Break(done) | ControlFlow::Continue(done)) =
        (0..MAX_ENTRY_STEPS).try_fold(EntryRead::default(), |state, _| read_one(reader, max_line, state));
    let EntryRead {
        mut entry,
        scan,
        seen,
        ended,
        error,
    } = done;
    match error {
        Some(failure) => Err(failure),
        None => {
            entry.complete = ended;
            entry.cursor = scanned_cursor(&scan).filter(|_| ended);
            Ok(seen.then_some(entry))
        }
    }
}
