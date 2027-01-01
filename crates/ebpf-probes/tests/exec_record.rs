use ebpf_probes::record::{
    decode_exec, escape_comm, DecodeError, ExecRecord, FilenameStatus, COMM_BYTES, EXEC_HEADER_WORDS, EXEC_PATH_BYTES, EXEC_RECORD_BYTES,
    FILENAME_CUT, FILENAME_READ_ERROR, FILENAME_UNAVAILABLE, WORD_BYTES,
};
use std::collections::HashSet;
use std::error::Error;


const PID: u32 = 4242;


const PPID: u32 = 1;


const UID: u32 = 1000;


const GID: u32 = 1001;


const MONOTONIC_NS: u64 = 0x0102_0304_0506_0708;


const ESCAPE: u8 = 0x1b;


const CARRIAGE_RETURN: u8 = b'\r';


const NEWLINE: u8 = b'\n';


const HIGH_BYTE: u8 = 0xff;


const OFFSET_COMM: usize = 24;


const OFFSET_NAME: usize = 56;


const TAIL_WORDS: usize = 4;


const CGROUP_ID: u64 = 0x1112_1314_1516_1718;


const OLD_RECORD_BYTES: usize = 40;


const OLD_EXEC_BYTES: usize = 304;


const WHOLE_RECORD_BYTES: usize = 312;


const SAMPLE_LENGTH: u32 = 13;


const BACKSLASH: u8 = 0x5c;


const CUT_LENGTH: u32 = 257;


const WRONG_LENGTH: u32 = 3;


const UNKNOWN_STATUSES: [u32; 7] = [3, 5, 6, 7, 8, 0x100, u32::MAX];


const UNKNOWN_EIGHT: u32 = 8;


const RING_BYTES: usize = 512 * 1024;


const RING_HEADER_BYTES: usize = 8;


const RING_ENTRY_BYTES: usize = 320;


const RING_RECORDS: usize = 1638;


const SHORT_BY_ONE: usize = 1;


const EXTRA_BYTES: usize = 1;


fn full_record(comm: &[u8], status: u32, length: u32, name: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    [PID, PPID, UID, GID].iter().for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&MONOTONIC_NS.to_le_bytes());
    let mut field = comm.to_vec();
    field.resize(COMM_BYTES, 0);
    bytes.extend_from_slice(&field);
    [status, length].iter().for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&CGROUP_ID.to_le_bytes());
    let mut path = name.to_vec();
    path.resize(EXEC_PATH_BYTES, 0);
    bytes.extend_from_slice(&path);
    bytes
}


fn record_bytes(comm: &[u8]) -> Vec<u8> {
    full_record(comm, 0, 1, b"")
}


fn length_of(name: &[u8]) -> Result<u32, Box<dyn Error>> {
    Ok(u32::try_from(name.len() + 1)?)
}


fn named(name: &[u8]) -> Result<ExecRecord, Box<dyn Error>> {
    Ok(decode_exec(&full_record(b"x", 0, length_of(name)?, name))?)
}


#[test]
fn layout_constants_match_the_documented_record() -> Result<(), Box<dyn Error>> {
    assert_eq!(EXEC_RECORD_BYTES, WHOLE_RECORD_BYTES);
    assert_eq!(EXEC_HEADER_WORDS * WORD_BYTES, OFFSET_NAME);
    assert_eq!(OFFSET_NAME, OFFSET_COMM + COMM_BYTES + TAIL_WORDS * WORD_BYTES);
    assert_eq!(OFFSET_NAME + EXEC_PATH_BYTES, EXEC_RECORD_BYTES);
    assert_eq!(record_bytes(b"x").len(), EXEC_RECORD_BYTES);
    Ok(())
}


#[test]
fn decodes_every_field_little_endian() -> Result<(), DecodeError> {
    let record = decode_exec(&record_bytes(b"bash"))?;
    let expected = ExecRecord {
        pid: PID,
        ppid: PPID,
        uid: UID,
        gid: GID,
        monotonic_ns: MONOTONIC_NS,
        comm: "bash".to_string(),
        filename_status: FilenameStatus::Complete,
        filename_length: 1,
        filename: String::new(),
        cgroup_id: CGROUP_ID,
    };
    assert_eq!(record, expected);
    Ok(())
}


#[test]
fn comm_is_cut_at_the_first_nul() -> Result<(), DecodeError> {
    let record = decode_exec(&record_bytes(b"ab\0cd"))?;
    assert_eq!(record.comm, "ab");
    Ok(())
}


#[test]
fn comm_without_nul_keeps_sixteen_bytes() -> Result<(), DecodeError> {
    let record = decode_exec(&record_bytes(&[b'a'; COMM_BYTES]))?;
    assert_eq!(record.comm.len(), COMM_BYTES);
    Ok(())
}


#[test]
fn comm_with_control_bytes_is_escaped_never_raw() -> Result<(), DecodeError> {
    let record = decode_exec(&record_bytes(&[b'a', ESCAPE, b'[', CARRIAGE_RETURN, NEWLINE, HIGH_BYTE, b' ', b'z']))?;
    assert_eq!(record.comm, "a\\x1b[\\x0d\\x0a\\xff z");
    assert!(record.comm.bytes().all(|byte| byte.is_ascii_graphic() || byte == b' '));
    Ok(())
}


#[test]
fn escape_comm_stops_at_nul_and_escapes() -> Result<(), Box<dyn Error>> {
    assert_eq!(escape_comm(&[ESCAPE, 0, b'x']), "\\x1b");
    Ok(())
}


#[test]
fn every_byte_value_is_escaped_as_two_hex_digits_unless_it_is_printable_and_the_first_nul_ends_the_text() -> Result<(), Box<dyn Error>> {
    let expected = |byte: u8| match byte {
        0 => String::new(),
        b'\\' => String::from("\\x5c"),
        b' '..=b'~' => char::from(byte).to_string(),
        other => format!("\\x{other:02x}"),
    };
    (0..=u8::MAX).for_each(|byte| assert_eq!(escape_comm(&[byte]), expected(byte), "byte {byte}"));
    let all: Vec<u8> = (1..=u8::MAX).chain([0, b'x']).collect();
    assert_eq!(escape_comm(&all), (1..=u8::MAX).map(expected).collect::<String>());
    assert_eq!(escape_comm(&[]), "");
    Ok(())
}


#[test]
fn comm_of_sixteen_escapes_stays_bounded_and_printable() -> Result<(), DecodeError> {
    let record = decode_exec(&record_bytes(&[ESCAPE; COMM_BYTES]))?;
    assert_eq!(record.comm, "\\x1b".repeat(COMM_BYTES));
    Ok(())
}


#[test]
fn wrong_sizes_name_only_the_length() -> Result<(), Box<dyn Error>> {
    let good = record_bytes(b"bash");
    let empty: &[u8] = &[];
    let short = good.get(..EXEC_RECORD_BYTES - SHORT_BY_ONE).unwrap_or(empty);
    let mut long = good.clone();
    long.extend_from_slice(&[ESCAPE; EXTRA_BYTES]);
    assert_eq!(decode_exec(empty), Err(DecodeError::WrongSize { got: 0 }));
    assert_eq!(
        decode_exec(short),
        Err(DecodeError::WrongSize {
            got: EXEC_RECORD_BYTES - SHORT_BY_ONE
        })
    );
    assert_eq!(
        decode_exec(&long),
        Err(DecodeError::WrongSize {
            got: EXEC_RECORD_BYTES + EXTRA_BYTES
        })
    );
    assert_eq!(DecodeError::WrongSize { got: 0 }.to_string(), "exec record has 0 bytes, expected 312");
    Ok(())
}


#[test]
fn every_prefix_shorter_than_a_record_is_refused() -> Result<(), Box<dyn Error>> {
    let good = record_bytes(b"bash");
    let refused = (0..EXEC_RECORD_BYTES).all(|length| good.get(..length).is_some_and(|prefix| decode_exec(prefix).is_err()));
    assert!(refused);
    Ok(())
}


#[test]
fn a_backslash_is_escaped_so_text_never_reads_like_an_escape() -> Result<(), Box<dyn Error>> {
    assert_eq!(escape_comm(b"\\x1b[31m"), "\\x5cx1b[31m");
    assert_ne!(escape_comm(b"\\x1b"), escape_comm(&[ESCAPE]));
    Ok(())
}


#[test]
fn two_different_raw_comms_never_decode_alike() -> Result<(), Box<dyn Error>> {
    let alphabet = [b'\\', b'x', b'1', b'b', ESCAPE, b'0', b'5', b'c'];
    let singles = (1..=u8::MAX).map(|byte| vec![byte]);
    let pairs = alphabet.iter().flat_map(|first| alphabet.iter().map(move |second| vec![*first, *second]));
    let extras = [b"\\x1b".to_vec(), b"\\\\x5c".to_vec(), b"\\x5c".to_vec()];
    let samples: HashSet<Vec<u8>> = singles.chain(pairs).chain(extras).collect();
    let decoded: HashSet<String> = samples.iter().map(|raw| escape_comm(raw)).collect();
    assert_eq!(decoded.len(), samples.len());
    Ok(())
}


#[test]
fn a_complete_name_is_kept_escaped_and_confirmed_by_the_kernel_length() -> Result<(), Box<dyn Error>> {
    let record = named(b"/tmp/t1062/x")?;
    assert_eq!(record.filename_status, FilenameStatus::Complete);
    assert_eq!(record.filename, "/tmp/t1062/x");
    assert_eq!(record.filename_length, SAMPLE_LENGTH);
    let hostile = named(&[b'/', BACKSLASH, HIGH_BYTE, ESCAPE, NEWLINE, b'"'])?;
    assert_eq!(hostile.filename, "/\\x5c\\xff\\x1b\\x0a\"");
    assert_eq!(hostile.filename_status, FilenameStatus::Complete);
    Ok(())
}


#[test]
fn the_longest_complete_name_has_255_bytes_and_one_more_is_a_cut() -> Result<(), Box<dyn Error>> {
    let longest = vec![b'a'; EXEC_PATH_BYTES - 1];
    let record = named(&longest)?;
    assert_eq!(
        (record.filename_status, record.filename.len()),
        (FilenameStatus::Complete, EXEC_PATH_BYTES - 1)
    );
    let cut = decode_exec(&full_record(b"x", FILENAME_CUT, u32::try_from(EXEC_PATH_BYTES + 1)?, &longest))?;
    assert_eq!(
        (cut.filename_status, cut.filename.len(), cut.filename_length),
        (FilenameStatus::Cut, EXEC_PATH_BYTES - 1, CUT_LENGTH)
    );
    let far = decode_exec(&full_record(b"x", FILENAME_CUT, u32::MAX, &longest))?;
    assert_eq!(far.filename_status, FilenameStatus::Cut);
    Ok(())
}


#[test]
fn a_cut_that_the_length_does_not_confirm_is_a_read_error() -> Result<(), Box<dyn Error>> {
    let longest = vec![b'a'; EXEC_PATH_BYTES - 1];
    let not_over = decode_exec(&full_record(b"x", FILENAME_CUT, u32::try_from(EXEC_PATH_BYTES)?, &longest))?;
    assert_eq!((not_over.filename_status, not_over.filename.as_str()), (FilenameStatus::ReadError, ""));
    let short_text = decode_exec(&full_record(b"x", FILENAME_CUT, u32::try_from(EXEC_PATH_BYTES + 1)?, b"/tmp/x"))?;
    assert_eq!(short_text.filename_status, FilenameStatus::ReadError);
    let full_field = decode_exec(&full_record(
        b"x",
        FILENAME_CUT,
        u32::try_from(EXEC_PATH_BYTES + 1)?,
        &[b'a'; EXEC_PATH_BYTES],
    ))?;
    assert_eq!(full_field.filename_status, FilenameStatus::ReadError);
    Ok(())
}


#[test]
fn a_complete_name_whose_text_differs_from_the_length_is_a_read_error_and_the_event_is_kept() -> Result<(), Box<dyn Error>> {
    let wrong_length = decode_exec(&full_record(b"x", 0, WRONG_LENGTH, b"/tmp/x"))?;
    assert_eq!(
        (wrong_length.filename_status, wrong_length.filename.as_str()),
        (FilenameStatus::ReadError, "")
    );
    assert_eq!((wrong_length.pid, wrong_length.comm.as_str()), (PID, "x"));
    let zero_length = decode_exec(&full_record(b"x", 0, 0, b""))?;
    assert_eq!(zero_length.filename_status, FilenameStatus::ReadError);
    let no_nul = decode_exec(&full_record(b"x", 0, u32::try_from(EXEC_PATH_BYTES)?, &[b'a'; EXEC_PATH_BYTES]))?;
    assert_eq!(no_nul.filename_status, FilenameStatus::ReadError);
    let past_u32 = decode_exec(&full_record(b"x", 0, u32::MAX, b"/tmp/x"))?;
    assert_eq!(past_u32.filename_status, FilenameStatus::ReadError);
    Ok(())
}


#[test]
fn an_error_and_an_unavailable_status_leave_no_name() -> Result<(), Box<dyn Error>> {
    let error = decode_exec(&full_record(b"x", FILENAME_READ_ERROR, 0, b""))?;
    assert_eq!((error.filename_status, error.filename.as_str()), (FilenameStatus::ReadError, ""));
    let unavailable = decode_exec(&full_record(b"x", FILENAME_UNAVAILABLE, 0, b"/tmp/x"))?;
    assert_eq!(
        (unavailable.filename_status, unavailable.filename.as_str()),
        (FilenameStatus::Unavailable, "")
    );
    Ok(())
}


#[test]
fn an_unknown_status_bit_or_two_bits_are_refused_with_the_number_only() -> Result<(), Box<dyn Error>> {
    let refused = UNKNOWN_STATUSES
        .iter()
        .all(|status| decode_exec(&full_record(b"x", *status, 1, b"")) == Err(DecodeError::ExecUnknownStatus { got: *status }));
    assert!(refused);
    assert_eq!(
        DecodeError::ExecUnknownStatus { got: UNKNOWN_EIGHT }.to_string(),
        "exec record has unknown filename status 8"
    );
    Ok(())
}


#[test]
fn a_forty_byte_record_of_the_old_layout_is_refused_by_length() -> Result<(), Box<dyn Error>> {
    let old = full_record(b"x", 0, 1, b"");
    let empty: &[u8] = &[];
    let cut = old.get(..OLD_RECORD_BYTES).unwrap_or(empty);
    assert_eq!(decode_exec(cut), Err(DecodeError::WrongSize { got: OLD_RECORD_BYTES }));
    let header_only = old.get(..OFFSET_NAME).unwrap_or(empty);
    assert_eq!(decode_exec(header_only), Err(DecodeError::WrongSize { got: OFFSET_NAME }));
    Ok(())
}


#[test]
fn the_exec_ring_holds_1638_records_of_320_bytes_below_the_drain_cap() -> Result<(), Box<dyn Error>> {
    let kernel = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ebpf/src/main.rs"))?;
    assert!(kernel.contains("const MAX_RING_BYTES: u32 = 512 * 1024;"));
    let entry_bytes = EXEC_RECORD_BYTES + RING_HEADER_BYTES;
    assert_eq!(entry_bytes, RING_ENTRY_BYTES);
    assert_eq!(RING_BYTES / entry_bytes, RING_RECORDS);
    Ok(())
}


#[test]
fn the_kernel_records_the_cgroup_id_of_the_exec_after_the_filename_words() -> Result<(), Box<dyn Error>> {
    let kernel = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ebpf/src/main.rs"))?;
    assert!(kernel.contains("const EXEC_HEADER_WORDS: usize = 14;"));
    assert!(kernel.contains("let cgroup_id = unsafe { bpf_get_current_cgroup_id() };"));
    assert!(kernel.contains("        cgroup_id as u32,\n        cgroup_id.wrapping_shr(WORD_BITS) as u32,\n    ]"));
    Ok(())
}


#[test]
fn a_record_of_the_old_304_byte_layout_is_refused_by_length() -> Result<(), Box<dyn Error>> {
    let old = full_record(b"x", 0, 1, b"");
    let cut = old.get(..OLD_EXEC_BYTES).ok_or("short")?;
    assert_eq!(decode_exec(cut), Err(DecodeError::WrongSize { got: OLD_EXEC_BYTES }));
    Ok(())
}
