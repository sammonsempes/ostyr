use ebpf_probes::drain::{decode_batch, CGROUP_DECODER, MAX_CGROUP_DRAIN_PER_POLL};
use ebpf_probes::limiter::Limiter;
use ebpf_probes::record::{
    cgroup_time, decode_cgroup, escape_comm, CgroupRecord, DecodeError, FilenameStatus, CGROUP_HEADER_WORDS, CGROUP_PATH_BYTES, CGROUP_RECORD_BYTES,
    EXEC_RECORD_BYTES, FILENAME_CUT, FILENAME_READ_ERROR, FILENAME_UNAVAILABLE, FILE_RECORD_BYTES, WORD_BYTES,
};
use std::error::Error;


const ID: u64 = 0x0102_0304_0506_0708;


const LEVEL: u32 = 2;


const RING_BYTES: usize = 64 * 1024;


const RING_HEADER_BYTES: usize = 8;


const RING_ENTRY_BYTES: usize = 288;


const RING_RECORDS: usize = 227;


const OVERFULL_FACTOR: usize = 2;


const WHOLE_RECORD_BYTES: usize = 276;


const HEADER_BYTES: usize = 20;


const UNKNOWN_STATUSES: [u32; 5] = [3, 5, 8, 0x100, u32::MAX];


const UNKNOWN_EIGHT: u32 = 8;


const CUT_LENGTH: u32 = 300;


const SHORT_BY_ONE: usize = 1;


const EXTRA_BYTES: usize = 1;


const SYSTEM_SCOPE: &[u8] = b"/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope";


fn record_of(id: u64, level: u32, status: u32, length: u32, path: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&id.to_le_bytes());
    [level, status, length]
        .iter()
        .for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    let mut field = path.to_vec();
    field.resize(CGROUP_PATH_BYTES, 0);
    bytes.extend_from_slice(&field);
    bytes
}


fn complete(path: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(record_of(ID, LEVEL, 0, u32::try_from(path.len() + 1)?, path))
}


#[test]
fn the_layout_is_five_header_words_then_a_256_byte_path() -> Result<(), Box<dyn Error>> {
    assert_eq!(CGROUP_RECORD_BYTES, WHOLE_RECORD_BYTES);
    assert_eq!(CGROUP_HEADER_WORDS * WORD_BYTES, HEADER_BYTES);
    assert_eq!(HEADER_BYTES + CGROUP_PATH_BYTES, CGROUP_RECORD_BYTES);
    assert_eq!(record_of(ID, LEVEL, 0, 1, b"").len(), CGROUP_RECORD_BYTES);
    assert_ne!(CGROUP_RECORD_BYTES, EXEC_RECORD_BYTES);
    assert_ne!(CGROUP_RECORD_BYTES, FILE_RECORD_BYTES);
    Ok(())
}


#[test]
fn every_field_is_decoded_little_endian_with_the_id_in_two_words() -> Result<(), Box<dyn Error>> {
    let record = decode_cgroup(&complete(SYSTEM_SCOPE)?)?;
    assert_eq!(
        record,
        CgroupRecord {
            id: ID,
            level: LEVEL,
            path_status: FilenameStatus::Complete,
            path_length: u32::try_from(SYSTEM_SCOPE.len() + 1)?,
            path: String::from_utf8(SYSTEM_SCOPE.to_vec())?,
        }
    );
    assert_eq!(cgroup_time(&record), 0);
    let high_only = decode_cgroup(&record_of(ID & !u64::from(u32::MAX), LEVEL, 0, 1, b""))?;
    assert_eq!(high_only.id, ID & !u64::from(u32::MAX));
    let low_only = decode_cgroup(&record_of(ID & u64::from(u32::MAX), LEVEL, 0, 1, b""))?;
    assert_eq!(low_only.id, ID & u64::from(u32::MAX));
    Ok(())
}


#[test]
fn any_other_length_is_refused_with_the_length_only() -> Result<(), Box<dyn Error>> {
    let good = complete(b"/a")?;
    let short = good.get(..CGROUP_RECORD_BYTES - SHORT_BY_ONE).ok_or("short")?;
    let mut long = good.clone();
    long.extend(std::iter::repeat_n(0u8, EXTRA_BYTES));
    assert_eq!(
        decode_cgroup(short),
        Err(DecodeError::CgroupWrongSize {
            got: CGROUP_RECORD_BYTES - SHORT_BY_ONE
        })
    );
    assert_eq!(
        decode_cgroup(&long),
        Err(DecodeError::CgroupWrongSize {
            got: CGROUP_RECORD_BYTES + EXTRA_BYTES
        })
    );
    assert_eq!(decode_cgroup(&[]), Err(DecodeError::CgroupWrongSize { got: 0 }));
    assert_eq!(
        decode_cgroup(&vec![0u8; EXEC_RECORD_BYTES]),
        Err(DecodeError::CgroupWrongSize { got: EXEC_RECORD_BYTES })
    );
    assert_eq!(
        DecodeError::CgroupWrongSize { got: 0 }.to_string(),
        "cgroup record has 0 bytes, expected 276"
    );
    let refused = (0..CGROUP_RECORD_BYTES).all(|length| good.get(..length).is_some_and(|prefix| decode_cgroup(prefix).is_err()));
    assert!(refused);
    Ok(())
}


#[test]
fn a_path_status_is_none_or_one_known_bit_and_anything_else_is_named() -> Result<(), Box<dyn Error>> {
    UNKNOWN_STATUSES.iter().try_for_each(|status| -> Result<(), Box<dyn Error>> {
        assert_eq!(
            decode_cgroup(&record_of(ID, LEVEL, *status, 1, b"")),
            Err(DecodeError::CgroupUnknownStatus { got: *status })
        );
        Ok(())
    })?;
    assert_eq!(
        DecodeError::CgroupUnknownStatus { got: UNKNOWN_EIGHT }.to_string(),
        "cgroup record has unknown path status 8"
    );
    let unavailable = decode_cgroup(&record_of(ID, LEVEL, FILENAME_UNAVAILABLE, 0, b""))?;
    assert_eq!((unavailable.path_status, unavailable.path.as_str()), (FilenameStatus::Unavailable, ""));
    let failed = decode_cgroup(&record_of(ID, LEVEL, FILENAME_READ_ERROR, 0, b"/x"))?;
    assert_eq!((failed.path_status, failed.path.as_str()), (FilenameStatus::ReadError, ""));
    Ok(())
}


#[test]
fn a_cut_path_is_flagged_only_when_the_kernel_length_confirms_it() -> Result<(), Box<dyn Error>> {
    let kept = vec![b'a'; CGROUP_PATH_BYTES - 1];
    let cut = decode_cgroup(&record_of(ID, LEVEL, FILENAME_CUT, CUT_LENGTH, &kept))?;
    assert_eq!(
        (cut.path_status, cut.path.len(), cut.path_length),
        (FilenameStatus::Cut, CGROUP_PATH_BYTES - 1, CUT_LENGTH)
    );
    let lying = decode_cgroup(&record_of(ID, LEVEL, FILENAME_CUT, 1, b"/x"))?;
    assert_eq!((lying.path_status, lying.path.as_str()), (FilenameStatus::ReadError, ""));
    let unconfirmed = decode_cgroup(&record_of(ID, LEVEL, 0, CUT_LENGTH, &kept))?;
    assert_eq!(unconfirmed.path_status, FilenameStatus::ReadError);
    let mismatch = decode_cgroup(&record_of(ID, LEVEL, 0, CUT_LENGTH, b"/short"))?;
    assert_eq!(mismatch.path_status, FilenameStatus::ReadError);
    Ok(())
}


#[test]
fn a_non_ascii_or_control_byte_of_a_path_is_escaped_never_kept_raw() -> Result<(), Box<dyn Error>> {
    let raw = b"/system.slice/\xc3\xa9\n\x1b.scope";
    let record = decode_cgroup(&complete(raw)?)?;
    assert_eq!(record.path, escape_comm(raw));
    assert!(record.path.contains("\\xc3"));
    assert!(record.path.contains("\\x0a"));
    assert!(record.path.is_ascii());
    Ok(())
}


#[test]
fn the_cgroup_decoder_reads_at_most_its_cap_refuses_by_length_and_never_limits() -> Result<(), Box<dyn Error>> {
    let mut source = std::iter::repeat_with(|| complete(b"/a"))
        .take(MAX_CGROUP_DRAIN_PER_POLL * OVERFULL_FACTOR)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let batch = decode_batch(&mut source, &mut Limiter::default(), MAX_CGROUP_DRAIN_PER_POLL, &CGROUP_DECODER);
    assert_eq!(
        (batch.read, batch.records.len(), batch.limited, batch.refused),
        (MAX_CGROUP_DRAIN_PER_POLL, MAX_CGROUP_DRAIN_PER_POLL, 0, 0)
    );
    let mut mixed = vec![vec![0u8; EXEC_RECORD_BYTES], complete(b"/a")?].into_iter();
    let refused = decode_batch(&mut mixed, &mut Limiter::default(), MAX_CGROUP_DRAIN_PER_POLL, &CGROUP_DECODER);
    assert_eq!(
        (refused.records.len(), refused.refused, refused.first_refused_len),
        (1, 1, Some(EXEC_RECORD_BYTES))
    );
    Ok(())
}


#[test]
fn the_cgroup_ring_holds_227_records_and_the_drain_cap_is_above_it() -> Result<(), Box<dyn Error>> {
    let kernel = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ebpf/src/main.rs"))?;
    assert!(kernel.contains("const CGROUP_RING_BYTES: u32 = 64 * 1024;"));
    let entry_bytes = CGROUP_RECORD_BYTES + RING_HEADER_BYTES;
    assert_eq!(entry_bytes.next_multiple_of(RING_HEADER_BYTES), RING_ENTRY_BYTES);
    assert_eq!(RING_BYTES / RING_ENTRY_BYTES, RING_RECORDS);
    assert!(std::hint::black_box(MAX_CGROUP_DRAIN_PER_POLL) > RING_RECORDS);
    Ok(())
}


#[test]
fn the_kernel_filters_to_the_default_hierarchy_and_to_uid_zero_before_it_reserves() -> Result<(), Box<dyn Error>> {
    let kernel = std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ebpf/src/main.rs"))?;
    assert!(kernel.contains("const DEFAULT_HIERARCHY_ROOT: u32 = 0;"));
    assert!(kernel.contains("const ROOT_UID: u32 = 0;"));
    assert!(kernel.contains("== Some(DEFAULT_HIERARCHY_ROOT);"));
    assert!(kernel.contains("bpf_get_current_uid_gid() as u32 == ROOT_UID;"));
    assert!(kernel.contains("if default_hierarchy && creator_is_root {"));
    assert!(kernel.contains("#[tracepoint(name = \"cgroup_mkdir\", category = \"cgroup\")]"));
    Ok(())
}
