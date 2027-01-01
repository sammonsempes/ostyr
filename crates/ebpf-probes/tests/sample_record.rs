use ebpf_probes::record::{DecodeError, COMM_BYTES};
use ebpf_probes::sample::{
    aggregate_samples, decode_sample, sample_time, Aggregate, SampleKey, SampleLimits, SampleRecord, SampleStatus, Site, MAX_KEYS_PER_TGID,
    MAX_SAMPLE_KEYS, SAMPLE_RECORD_BYTES, SAMPLE_RECORD_KIND,
};
use std::error::Error;


const OFFSET_KIND: usize = 0;


const OFFSET_TGID: usize = 4;


const OFFSET_TID: usize = 8;


const OFFSET_CPU: usize = 12;


const OFFSET_NS_LOW: usize = 16;


const OFFSET_NS_HIGH: usize = 20;


const OFFSET_STATUS: usize = 24;


const OFFSET_RESERVED: usize = 28;


const OFFSET_COMM: usize = 32;


const OFFSET_USER_IP: usize = 48;


const OFFSET_KERNEL_IP: usize = 56;


const TGID: u32 = 4242;


const TID: u32 = 4243;


const CPU: u32 = 3;


const NS_LOW: u32 = 7;


const NS_HIGH: u32 = 5;


const NS_TIME: u64 = 0x0000_0005_0000_0007;


const USER_IP: u64 = 0x0000_7fff_1234_5678;


const KERNEL_IP: u64 = 0xffff_ffff_8123_4567;


const KIND_LITERAL: u32 = 5;


const WRONG_KIND: u32 = 3;


const UNKNOWN_BIT: u32 = 4;


const BOTH_BITS: u32 = 3;


const STATUS_KERNEL: u32 = 1;


const STATUS_NO_IP: u32 = 2;


const SHORT_BYTES: usize = 63;


const LONG_BYTES: usize = 65;


const BIG_BYTES: usize = 10_000_000;


const COMM_TEXT: &[u8] = b"worker";


const MARKER_COMM: &[u8; COMM_BYTES] = b"SECRETMARKERXYZ\0";


const MARKER_TEXT: &str = "SECRET";


const IP_A: u64 = 0x10;


const IP_B: u64 = 0x20;


const IP_C: u64 = 0x30;


const IP_D: u64 = 0x40;


const SMALL_KEYS: usize = 2;


const SMALL_TGID_KEYS: usize = 3;


const MANY_IPS: u64 = 1000;


const FLOOD_IPS: u64 = 5000;


const FLOOD_TGIDS: u32 = 5000;


const OTHER_TGID: u32 = 77;


const ALL_ONES: u8 = 0xff;


const EXPECTED_THREE: u64 = 3;


const EXPECTED_TWO: u64 = 2;


const OVERFLOW_ONLY: usize = 1;


const ESCAPED: &str = "a\\x1bb\\x0ac";


#[derive(Clone, Copy)]
struct Spec {
    kind: u32,
    status: u32,
    reserved: u32,
    comm: [u8; COMM_BYTES],
    user_ip: u64,
    kernel_ip: u64,
}


fn put(buffer: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    buffer
        .get_mut(offset..offset + bytes.len())
        .ok_or("offset outside the record")?
        .copy_from_slice(bytes);
    Ok(())
}


fn comm_of(text: &[u8]) -> [u8; COMM_BYTES] {
    let mut comm = [0u8; COMM_BYTES];
    comm.iter_mut().zip(text).for_each(|(slot, byte)| *slot = *byte);
    comm
}


fn base() -> Spec {
    Spec {
        kind: KIND_LITERAL,
        status: 0,
        reserved: 0,
        comm: comm_of(COMM_TEXT),
        user_ip: USER_IP,
        kernel_ip: KERNEL_IP,
    }
}


fn build(spec: &Spec) -> Result<[u8; SAMPLE_RECORD_BYTES], Box<dyn Error>> {
    let mut record = [0u8; SAMPLE_RECORD_BYTES];
    put(&mut record, OFFSET_KIND, &spec.kind.to_le_bytes())?;
    put(&mut record, OFFSET_TGID, &TGID.to_le_bytes())?;
    put(&mut record, OFFSET_TID, &TID.to_le_bytes())?;
    put(&mut record, OFFSET_CPU, &CPU.to_le_bytes())?;
    put(&mut record, OFFSET_NS_LOW, &NS_LOW.to_le_bytes())?;
    put(&mut record, OFFSET_NS_HIGH, &NS_HIGH.to_le_bytes())?;
    put(&mut record, OFFSET_STATUS, &spec.status.to_le_bytes())?;
    put(&mut record, OFFSET_RESERVED, &spec.reserved.to_le_bytes())?;
    put(&mut record, OFFSET_COMM, &spec.comm)?;
    put(&mut record, OFFSET_USER_IP, &spec.user_ip.to_le_bytes())?;
    put(&mut record, OFFSET_KERNEL_IP, &spec.kernel_ip.to_le_bytes())?;
    Ok(record)
}


fn sample(tgid: u32, status: SampleStatus, user_ip: u64, kernel_ip: u64) -> SampleRecord {
    SampleRecord {
        tgid,
        tid: tgid,
        cpu: 0,
        monotonic_ns: 0,
        status,
        comm: String::new(),
        user_ip,
        kernel_ip,
    }
}


fn user(tgid: u32, user_ip: u64) -> SampleRecord {
    sample(tgid, SampleStatus::User, user_ip, 0)
}


fn user_key(tgid: u32, user_ip: u64) -> SampleKey {
    SampleKey {
        tgid,
        site: Site::User(user_ip),
    }
}


fn limits(max_keys: usize, max_keys_per_tgid: usize) -> SampleLimits {
    SampleLimits { max_keys, max_keys_per_tgid }
}


fn count_of(aggregate: &Aggregate, key: SampleKey) -> Option<u64> {
    aggregate.counts.get(&key).copied()
}


#[test]
fn a_valid_record_decodes_with_every_field_at_its_offset() -> Result<(), Box<dyn Error>> {
    let record = decode_sample(&build(&base())?)?;
    assert_eq!(
        record,
        SampleRecord {
            tgid: TGID,
            tid: TID,
            cpu: CPU,
            monotonic_ns: NS_TIME,
            status: SampleStatus::User,
            comm: "worker".to_string(),
            user_ip: USER_IP,
            kernel_ip: KERNEL_IP,
        }
    );
    assert_eq!(sample_time(&record), NS_TIME);
    assert_eq!(SAMPLE_RECORD_KIND, KIND_LITERAL);
    Ok(())
}


#[test]
fn each_status_bit_decodes_to_its_status() -> Result<(), Box<dyn Error>> {
    let kernel = decode_sample(&build(&Spec {
        status: STATUS_KERNEL,
        ..base()
    })?)?;
    let no_ip = decode_sample(&build(&Spec {
        status: STATUS_NO_IP,
        ..base()
    })?)?;
    assert_eq!(kernel.status, SampleStatus::KernelOnly);
    assert_eq!(no_ip.status, SampleStatus::NoUserIp);
    Ok(())
}


#[test]
fn a_short_record_is_refused_by_its_length() -> Result<(), Box<dyn Error>> {
    let record = build(&base())?;
    let short = record.get(..SHORT_BYTES).ok_or("short")?;
    assert_eq!(decode_sample(short), Err(DecodeError::SampleWrongSize { got: SHORT_BYTES }));
    Ok(())
}


#[test]
fn a_long_record_is_refused_by_its_length() -> Result<(), Box<dyn Error>> {
    let mut long = build(&base())?.to_vec();
    long.push(0);
    assert_eq!(long.len(), LONG_BYTES);
    assert_eq!(decode_sample(&long), Err(DecodeError::SampleWrongSize { got: LONG_BYTES }));
    Ok(())
}


#[test]
fn ten_megabytes_are_refused_by_length() -> Result<(), Box<dyn Error>> {
    let big = vec![0u8; BIG_BYTES];
    assert_eq!(decode_sample(&big), Err(DecodeError::SampleWrongSize { got: BIG_BYTES }));
    Ok(())
}


#[test]
fn another_kind_is_refused() -> Result<(), Box<dyn Error>> {
    let result = decode_sample(&build(&Spec { kind: WRONG_KIND, ..base() })?);
    assert_eq!(result, Err(DecodeError::SampleWrongKind { got: WRONG_KIND }));
    Ok(())
}


#[test]
fn a_set_reserved_word_is_refused() -> Result<(), Box<dyn Error>> {
    let result = decode_sample(&build(&Spec { reserved: 1, ..base() })?);
    assert_eq!(result, Err(DecodeError::SampleReservedSet { got: 1 }));
    Ok(())
}


#[test]
fn an_unknown_status_bit_is_refused() -> Result<(), Box<dyn Error>> {
    let result = decode_sample(&build(&Spec {
        status: UNKNOWN_BIT,
        ..base()
    })?);
    assert_eq!(result, Err(DecodeError::SampleUnknownStatus { got: UNKNOWN_BIT }));
    Ok(())
}


#[test]
fn both_known_status_bits_together_are_refused() -> Result<(), Box<dyn Error>> {
    let result = decode_sample(&build(&Spec { status: BOTH_BITS, ..base() })?);
    assert_eq!(result, Err(DecodeError::SampleUnknownStatus { got: BOTH_BITS }));
    Ok(())
}


#[test]
fn ips_are_decoded_as_written_whatever_the_status() -> Result<(), Box<dyn Error>> {
    let kernel_with_user_ip = decode_sample(&build(&Spec {
        status: STATUS_KERNEL,
        ..base()
    })?)?;
    let user_with_kernel_ip = decode_sample(&build(&base())?)?;
    assert_eq!((kernel_with_user_ip.user_ip, kernel_with_user_ip.kernel_ip), (USER_IP, KERNEL_IP));
    assert_eq!((user_with_kernel_ip.user_ip, user_with_kernel_ip.kernel_ip), (USER_IP, KERNEL_IP));
    Ok(())
}


#[test]
fn a_hostile_comm_is_escaped_and_cut() -> Result<(), Box<dyn Error>> {
    let escaped = decode_sample(&build(&Spec {
        comm: comm_of(b"a\x1bb\nc"),
        ..base()
    })?)?;
    let full = decode_sample(&build(&Spec {
        comm: [b'x'; COMM_BYTES],
        ..base()
    })?)?;
    assert_eq!(escaped.comm, ESCAPED);
    assert_eq!(full.comm.len(), COMM_BYTES);
    Ok(())
}


#[test]
fn no_error_text_holds_an_input_byte() -> Result<(), Box<dyn Error>> {
    let errors = [
        decode_sample(&build(&Spec {
            kind: WRONG_KIND,
            comm: *MARKER_COMM,
            ..base()
        })?),
        decode_sample(&build(&Spec {
            reserved: 1,
            comm: *MARKER_COMM,
            ..base()
        })?),
        decode_sample(&build(&Spec {
            status: UNKNOWN_BIT,
            comm: *MARKER_COMM,
            ..base()
        })?),
        decode_sample(MARKER_COMM),
    ];
    errors.iter().try_for_each(|result| -> Result<(), Box<dyn Error>> {
        let error = result.as_ref().err().ok_or("expected a refusal")?;
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains(MARKER_TEXT));
        assert!(!shown.is_empty());
        Ok(())
    })
}


#[test]
fn no_pattern_of_64_bytes_panics() -> Result<(), Box<dyn Error>> {
    let valid = build(&base())?;
    assert!(decode_sample(&[0u8; SAMPLE_RECORD_BYTES]).is_err());
    assert!(decode_sample(&[ALL_ONES; SAMPLE_RECORD_BYTES]).is_err());
    (0..SAMPLE_RECORD_BYTES).try_for_each(|offset| -> Result<(), Box<dyn Error>> {
        let mut flipped = valid;
        put(&mut flipped, offset, &[ALL_ONES])?;
        let checked = (OFFSET_KIND..OFFSET_TGID).contains(&offset) || (OFFSET_STATUS..OFFSET_COMM).contains(&offset);
        let decoded = decode_sample(&flipped);
        assert_eq!(decoded.is_err(), checked, "offset {offset}: {decoded:?}");
        Ok(())
    })
}


#[test]
fn a_new_key_beyond_the_cap_is_dropped_and_counted_and_a_known_key_still_counts() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let samples = [user(1, IP_A), user(1, IP_B), user(1, IP_C)];
    aggregate_samples(&mut aggregate, &samples, &limits(SMALL_KEYS, MAX_KEYS_PER_TGID));
    assert_eq!(aggregate.counts.len(), SMALL_KEYS);
    assert!(aggregate.cap_reached);
    assert_eq!(aggregate.dropped_samples, 1);
    aggregate_samples(&mut aggregate, &[user(1, IP_C), user(1, IP_A)], &limits(SMALL_KEYS, MAX_KEYS_PER_TGID));
    assert_eq!(aggregate.dropped_samples, EXPECTED_TWO);
    assert_eq!(count_of(&aggregate, user_key(1, IP_A)), Some(EXPECTED_TWO));
    assert_eq!(count_of(&aggregate, user_key(1, IP_B)), Some(1));
    assert_eq!(count_of(&aggregate, user_key(1, IP_C)), None);
    Ok(())
}


#[test]
fn two_new_keys_after_the_cap_give_two_dropped_samples() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let samples = [user(1, IP_A), user(1, IP_B), user(1, IP_C), user(1, IP_D)];
    aggregate_samples(&mut aggregate, &samples, &limits(SMALL_KEYS, MAX_KEYS_PER_TGID));
    assert!(aggregate.cap_reached);
    assert_eq!(aggregate.dropped_samples, EXPECTED_TWO);
    Ok(())
}


#[test]
fn an_interval_under_the_cap_reports_nothing_dropped() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    aggregate_samples(&mut aggregate, &[user(1, IP_A)], &SampleLimits::default());
    assert!(!aggregate.cap_reached);
    assert_eq!(aggregate.dropped_samples, 0);
    Ok(())
}


#[test]
fn two_calls_share_one_cap() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let small = limits(SMALL_KEYS, MAX_KEYS_PER_TGID);
    aggregate_samples(&mut aggregate, &[user(1, IP_A)], &small);
    aggregate_samples(&mut aggregate, &[user(1, IP_B), user(1, IP_C)], &small);
    assert_eq!(aggregate.counts.len(), SMALL_KEYS);
    assert_eq!(aggregate.dropped_samples, 1);
    assert_eq!(count_of(&aggregate, user_key(1, IP_C)), None);
    Ok(())
}


#[test]
fn a_count_at_the_maximum_saturates() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    aggregate.counts.insert(user_key(1, IP_A), u64::MAX);
    aggregate.dropped_samples = u64::MAX;
    aggregate_samples(&mut aggregate, &[user(1, IP_A)], &limits(1, MAX_KEYS_PER_TGID));
    aggregate_samples(&mut aggregate, &[user(1, IP_B)], &limits(1, MAX_KEYS_PER_TGID));
    assert_eq!(count_of(&aggregate, user_key(1, IP_A)), Some(u64::MAX));
    assert_eq!(aggregate.dropped_samples, u64::MAX);
    Ok(())
}


#[test]
fn a_zero_ip_sample_is_kept_and_kernel_ips_are_never_counted() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let samples = [
        user(1, 0),
        sample(1, SampleStatus::KernelOnly, 0, KERNEL_IP),
        sample(1, SampleStatus::KernelOnly, 0, KERNEL_IP + 1),
        sample(1, SampleStatus::NoUserIp, 0, 0),
    ];
    aggregate_samples(&mut aggregate, &samples, &SampleLimits::default());
    assert_eq!(count_of(&aggregate, user_key(1, 0)), Some(1));
    assert_eq!(count_of(&aggregate, SampleKey { tgid: 1, site: Site::Kernel }), Some(EXPECTED_TWO));
    assert_eq!(
        count_of(
            &aggregate,
            SampleKey {
                tgid: 1,
                site: Site::NoUserIp
            }
        ),
        Some(1)
    );
    assert_eq!(aggregate.counts.len(), EXPECTED_THREE as usize);
    Ok(())
}


#[test]
fn a_comm_is_not_part_of_the_key() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let mut first = user(1, IP_A);
    first.comm = "one".to_string();
    let mut second = user(1, IP_A);
    second.comm = "two".to_string();
    aggregate_samples(&mut aggregate, &[first, second], &SampleLimits::default());
    assert_eq!(count_of(&aggregate, user_key(1, IP_A)), Some(EXPECTED_TWO));
    Ok(())
}


#[test]
fn a_busy_process_cannot_crowd_out_a_small_one() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let busy: Vec<SampleRecord> = (0..MANY_IPS).map(|ip| user(1, ip)).collect();
    let small = [user(OTHER_TGID, IP_A), user(OTHER_TGID, IP_B), user(OTHER_TGID, IP_C)];
    aggregate_samples(&mut aggregate, &busy, &limits(MAX_SAMPLE_KEYS, SMALL_TGID_KEYS));
    aggregate_samples(&mut aggregate, &small, &limits(MAX_SAMPLE_KEYS, SMALL_TGID_KEYS));
    let overflow = SampleKey {
        tgid: 1,
        site: Site::Overflow,
    };
    assert_eq!(count_of(&aggregate, overflow), Some(MANY_IPS - EXPECTED_THREE));
    assert_eq!(count_of(&aggregate, user_key(OTHER_TGID, IP_A)), Some(1));
    assert_eq!(count_of(&aggregate, user_key(OTHER_TGID, IP_B)), Some(1));
    assert_eq!(count_of(&aggregate, user_key(OTHER_TGID, IP_C)), Some(1));
    assert_eq!(aggregate.counts.len(), SMALL_TGID_KEYS + OVERFLOW_ONLY + SMALL_TGID_KEYS);
    assert!(!aggregate.cap_reached);
    Ok(())
}


#[test]
fn a_known_site_of_a_full_tgid_still_counts_beside_its_overflow() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let per_tgid = limits(MAX_SAMPLE_KEYS, SMALL_KEYS);
    let samples = [user(1, IP_A), user(1, IP_B), user(1, IP_C), user(1, IP_A), user(1, IP_D)];
    aggregate_samples(&mut aggregate, &samples, &per_tgid);
    assert_eq!(count_of(&aggregate, user_key(1, IP_A)), Some(EXPECTED_TWO));
    assert_eq!(count_of(&aggregate, user_key(1, IP_C)), None);
    assert_eq!(
        count_of(
            &aggregate,
            SampleKey {
                tgid: 1,
                site: Site::Overflow
            }
        ),
        Some(EXPECTED_TWO)
    );
    Ok(())
}


#[test]
fn a_million_instruction_pointers_stay_inside_the_caps() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let flood: Vec<SampleRecord> = (0..FLOOD_IPS).map(|ip| user(1, ip)).collect();
    aggregate_samples(&mut aggregate, &flood, &SampleLimits::default());
    assert_eq!(aggregate.counts.len(), MAX_KEYS_PER_TGID + OVERFLOW_ONLY);
    assert!(!aggregate.cap_reached);
    Ok(())
}


#[test]
fn churning_tgids_stay_inside_the_global_cap_and_the_loss_is_reported() -> Result<(), Box<dyn Error>> {
    let mut aggregate = Aggregate::default();
    let flood: Vec<SampleRecord> = (0..FLOOD_TGIDS).map(|tgid| user(tgid, IP_A)).collect();
    aggregate_samples(&mut aggregate, &flood, &SampleLimits::default());
    assert_eq!(aggregate.counts.len(), MAX_SAMPLE_KEYS);
    assert!(aggregate.cap_reached);
    assert_eq!(aggregate.dropped_samples, u64::from(FLOOD_TGIDS) - MAX_SAMPLE_KEYS as u64);
    Ok(())
}


#[test]
fn the_default_limits_are_the_production_constants() -> Result<(), Box<dyn Error>> {
    let defaults = SampleLimits::default();
    assert_eq!((defaults.max_keys, defaults.max_keys_per_tgid), (MAX_SAMPLE_KEYS, MAX_KEYS_PER_TGID));
    Ok(())
}
