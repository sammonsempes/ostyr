use ebpf_probes::record::{
    connect_destination_ip, connect_time, decode_connect, ConnectFamily, DecodeError, AF_INET, AF_INET6, CONNECT_ADDRESS_BYTES, CONNECT_ERRNO_MAX,
    CONNECT_HEADER_WORDS, CONNECT_RECORD_BYTES, CONNECT_RECORD_KIND, STATUS_ADDR_READ_ERROR, STATUS_ADDR_SHORT,
};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};


const PID: u32 = 4242;


const UID: u32 = 1000;


const PORT: u32 = 8080;


const NS_LOW: u32 = 7;


const NS_HIGH: u32 = 5;


const NS_TIME: u64 = 0x0000_0005_0000_0007;


const NET_NAMESPACE: u32 = 4_026_531_840;


const SOCKET_TYPE: u32 = 1;


const EINPROGRESS: u32 = 115;


const ERRNO_SHIFT: u32 = 16;


const UNKNOWN_STATUS_BIT: u32 = 8;


const WRONG_KIND: u32 = 3;


const FAMILY_UNIX: u32 = 1;


const PORT_TOO_HIGH: u32 = 65_536;


const EXPECTED_BYTES: usize = 72;


const EXPECTED_WORDS: usize = 10;


const WORD: usize = 4;


const KIND_LITERAL: u32 = 4;


const KNOWN_BITS_LEFT_OUT: u32 = 2;


const AF_INET_LITERAL: u32 = 2;


const AF_INET6_LITERAL: u32 = 10;


const READ_ERROR_LITERAL: u32 = 4;


const ERRNO_MAX_LITERAL: u32 = 4095;


const IPV4_LEN: usize = 4;


const ALL_ONES: u8 = 0xff;


const MAPPED_TARGET: [u8; IPV4_LEN] = [1, 2, 3, 4];


const COMM_LEN: usize = 16;


const SHORT_BYTES: usize = 39;


const BIG_BYTES: usize = 10_000_000;


const IPV4: [u8; IPV4_LEN] = [10, 20, 30, 40];


const MARKER_OCTETS: [u8; IPV4_LEN] = *b"SECR";


const MAPPED_V6: [u8; CONNECT_ADDRESS_BYTES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4];


const REAL_V6: [u8; CONNECT_ADDRESS_BYTES] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];


const ZERO_ADDRESS: [u8; CONNECT_ADDRESS_BYTES] = [0; CONNECT_ADDRESS_BYTES];


const MARKER: &[u8; COMM_LEN] = b"SECRETMARKERXYZ\0";


#[derive(Clone, Copy)]
struct Spec {
    kind: u32,
    family: u32,
    port: u32,
    status: u32,
    address: [u8; CONNECT_ADDRESS_BYTES],
    comm: [u8; COMM_LEN],
}


fn ipv4_address(octets: [u8; IPV4_LEN]) -> [u8; CONNECT_ADDRESS_BYTES] {
    let mut address = ZERO_ADDRESS;
    address.iter_mut().zip(octets).for_each(|(slot, octet)| *slot = octet);
    address
}


fn comm_of(text: &[u8]) -> [u8; COMM_LEN] {
    let mut comm = [0u8; COMM_LEN];
    comm.iter_mut().zip(text).for_each(|(slot, byte)| *slot = *byte);
    comm
}


fn base() -> Spec {
    Spec {
        kind: CONNECT_RECORD_KIND,
        family: AF_INET,
        port: PORT,
        status: 0,
        address: ipv4_address(IPV4),
        comm: comm_of(b"curl"),
    }
}


fn unreadable(bit: u32) -> Spec {
    Spec {
        status: bit,
        port: 0,
        address: ZERO_ADDRESS,
        ..base()
    }
}


fn raw(spec: Spec) -> Vec<u8> {
    let mut bytes = Vec::new();
    [
        spec.kind,
        PID,
        UID,
        spec.family,
        spec.port,
        spec.status,
        NS_LOW,
        NS_HIGH,
        NET_NAMESPACE,
        SOCKET_TYPE,
    ]
    .iter()
    .for_each(|word| bytes.extend_from_slice(&word.to_le_bytes()));
    bytes.extend_from_slice(&spec.comm);
    bytes.extend_from_slice(&spec.address);
    bytes
}


#[test]
fn the_layout_constants_match_the_kernel_record() -> Result<(), Box<dyn Error>> {
    assert_eq!(CONNECT_HEADER_WORDS, EXPECTED_WORDS);
    assert_eq!(CONNECT_HEADER_WORDS * WORD + COMM_LEN + CONNECT_ADDRESS_BYTES, CONNECT_RECORD_BYTES);
    assert_eq!(CONNECT_RECORD_BYTES, EXPECTED_BYTES);
    assert_eq!(raw(base()).len(), CONNECT_RECORD_BYTES);
    Ok(())
}


#[test]
fn an_ipv4_record_reads_back_every_field_at_its_offset() -> Result<(), Box<dyn Error>> {
    let record = decode_connect(&raw(base()))?;
    let [first, second, third, fourth] = IPV4;
    assert_eq!(record.pid, PID);
    assert_eq!(record.uid, UID);
    assert_eq!(record.family, ConnectFamily::Inet);
    assert_eq!(
        record.destination,
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(first, second, third, fourth)),
            u16::try_from(PORT)?
        ))
    );
    assert!(!record.addr_short);
    assert!(!record.addr_read_error);
    assert_eq!(record.errno, 0);
    assert_eq!(record.monotonic_ns, NS_TIME);
    assert_eq!(connect_time(&record), NS_TIME);
    assert_eq!(record.net_namespace, NET_NAMESPACE);
    assert_eq!(record.socket_type, SOCKET_TYPE);
    assert_eq!(record.comm, "curl");
    Ok(())
}


#[test]
fn an_ipv6_record_reads_back_the_sixteen_bytes_in_network_order() -> Result<(), Box<dyn Error>> {
    let record = decode_connect(&raw(Spec {
        family: AF_INET6,
        address: REAL_V6,
        ..base()
    }))?;
    let expected = Ipv6Addr::from(REAL_V6);
    assert_eq!(record.family, ConnectFamily::Inet6);
    assert_eq!(record.destination, Some(SocketAddr::new(IpAddr::V6(expected), u16::try_from(PORT)?)));
    Ok(())
}


#[test]
fn a_mapped_address_stays_v6_in_the_field_and_is_v4_through_the_function() -> Result<(), Box<dyn Error>> {
    let record = decode_connect(&raw(Spec {
        family: AF_INET6,
        address: MAPPED_V6,
        ..base()
    }))?;
    assert!(matches!(record.destination, Some(SocketAddr::V6(_))));
    assert_eq!(connect_destination_ip(&record), Some(IpAddr::V4(Ipv4Addr::from(MAPPED_TARGET))));
    let plain = decode_connect(&raw(base()))?;
    let [first, second, third, fourth] = IPV4;
    assert_eq!(
        connect_destination_ip(&plain),
        Some(IpAddr::V4(Ipv4Addr::new(first, second, third, fourth)))
    );
    let short = decode_connect(&raw(unreadable(STATUS_ADDR_SHORT)))?;
    assert_eq!(connect_destination_ip(&short), None);
    Ok(())
}


#[test]
fn the_unspecified_addresses_are_real_values_when_no_bit_is_set() -> Result<(), Box<dyn Error>> {
    let v4 = decode_connect(&raw(Spec {
        port: 0,
        address: ZERO_ADDRESS,
        ..base()
    }))?;
    assert_eq!(v4.destination, Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)));
    let v6 = decode_connect(&raw(Spec {
        family: AF_INET6,
        address: ZERO_ADDRESS,
        ..base()
    }))?;
    assert_eq!(
        v6.destination,
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), u16::try_from(PORT)?))
    );
    Ok(())
}


#[test]
fn a_size_other_than_72_is_refused_by_length_only() -> Result<(), Box<dyn Error>> {
    let good = raw(base());
    let one_short = good.get(..CONNECT_RECORD_BYTES - 1).ok_or("slice")?;
    assert_eq!(
        decode_connect(one_short),
        Err(DecodeError::ConnectWrongSize {
            got: CONNECT_RECORD_BYTES - 1
        })
    );
    let mut one_long = good.clone();
    one_long.push(0);
    assert_eq!(
        decode_connect(&one_long),
        Err(DecodeError::ConnectWrongSize {
            got: CONNECT_RECORD_BYTES + 1
        })
    );
    let in_header = good.get(..SHORT_BYTES).ok_or("slice")?;
    assert_eq!(decode_connect(in_header), Err(DecodeError::ConnectWrongSize { got: SHORT_BYTES }));
    assert_eq!(decode_connect(&[]), Err(DecodeError::ConnectWrongSize { got: 0 }));
    let big = vec![ALL_ONES; BIG_BYTES];
    assert_eq!(decode_connect(&big), Err(DecodeError::ConnectWrongSize { got: BIG_BYTES }));
    Ok(())
}


#[test]
fn another_kind_is_refused() -> Result<(), Box<dyn Error>> {
    let refused = decode_connect(&raw(Spec { kind: WRONG_KIND, ..base() }));
    assert_eq!(refused, Err(DecodeError::ConnectWrongKind { got: WRONG_KIND }));
    Ok(())
}


#[test]
fn a_family_other_than_inet_and_inet6_is_refused() -> Result<(), Box<dyn Error>> {
    [FAMILY_UNIX, 0, u32::MAX].iter().for_each(|family| {
        assert_eq!(
            decode_connect(&raw(Spec { family: *family, ..base() })),
            Err(DecodeError::ConnectUnknownFamily { got: *family })
        );
    });
    Ok(())
}


#[test]
fn a_port_above_65535_is_refused_and_65535_is_kept() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        decode_connect(&raw(Spec {
            port: PORT_TOO_HIGH,
            ..base()
        })),
        Err(DecodeError::ConnectBadPort { got: PORT_TOO_HIGH })
    );
    let top = decode_connect(&raw(Spec {
        port: PORT_TOO_HIGH - 1,
        ..base()
    }))?;
    assert_eq!(top.destination.map(|destination| destination.port()), Some(u16::MAX));
    Ok(())
}


#[test]
fn an_unknown_status_bit_is_refused() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        decode_connect(&raw(Spec {
            status: UNKNOWN_STATUS_BIT,
            ..base()
        })),
        Err(DecodeError::ConnectUnknownStatus { got: UNKNOWN_STATUS_BIT })
    );
    Ok(())
}


#[test]
fn every_status_bit_but_the_two_known_ones_is_refused_alone() -> Result<(), Box<dyn Error>> {
    let unknown_bits = (1..u16::BITS).map(|shift| 1u32 << shift).filter(|bit| *bit != STATUS_ADDR_READ_ERROR);
    let counted = unknown_bits.clone().count();
    assert_eq!(counted, usize::try_from(u16::BITS - KNOWN_BITS_LEFT_OUT)?);
    unknown_bits.for_each(|bit| {
        assert_eq!(
            decode_connect(&raw(Spec { status: bit, ..base() })),
            Err(DecodeError::ConnectUnknownStatus { got: bit })
        );
    });
    Ok(())
}


#[test]
fn an_unknown_bit_beside_a_known_one_is_refused_with_the_whole_low_half() -> Result<(), Box<dyn Error>> {
    let status = STATUS_ADDR_SHORT | STATUS_ADDR_SHORT << 1;
    assert_eq!(
        decode_connect(&raw(Spec { status, ..base() })),
        Err(DecodeError::ConnectUnknownStatus { got: status })
    );
    Ok(())
}


#[test]
fn the_binding_literals_the_kernel_writer_must_match_are_pinned() -> Result<(), Box<dyn Error>> {
    assert_eq!(CONNECT_RECORD_KIND, KIND_LITERAL);
    assert_eq!(AF_INET, AF_INET_LITERAL);
    assert_eq!(AF_INET6, AF_INET6_LITERAL);
    assert_eq!(STATUS_ADDR_SHORT, 1);
    assert_eq!(STATUS_ADDR_READ_ERROR, READ_ERROR_LITERAL);
    assert_eq!(CONNECT_ERRNO_MAX, ERRNO_MAX_LITERAL);
    Ok(())
}


#[test]
fn the_errno_in_the_high_half_is_read_and_above_4095_is_refused() -> Result<(), Box<dyn Error>> {
    let pending = decode_connect(&raw(Spec {
        status: EINPROGRESS << ERRNO_SHIFT,
        ..base()
    }))?;
    assert_eq!(pending.errno, EINPROGRESS);
    assert!(pending.destination.is_some());
    let top = decode_connect(&raw(Spec {
        status: CONNECT_ERRNO_MAX << ERRNO_SHIFT,
        ..base()
    }))?;
    assert_eq!(top.errno, CONNECT_ERRNO_MAX);
    let refused = (CONNECT_ERRNO_MAX + 1) << ERRNO_SHIFT;
    assert_eq!(
        decode_connect(&raw(Spec { status: refused, ..base() })),
        Err(DecodeError::ConnectBadErrno { got: CONNECT_ERRNO_MAX + 1 })
    );
    Ok(())
}


#[test]
fn a_dirty_ipv4_tail_is_refused_never_trimmed() -> Result<(), Box<dyn Error>> {
    let mut first = ipv4_address(IPV4);
    first.iter_mut().skip(WORD).take(1).for_each(|byte| *byte = 1);
    assert_eq!(
        decode_connect(&raw(Spec { address: first, ..base() })),
        Err(DecodeError::ConnectDirtyAddress)
    );
    let mut last = ipv4_address(IPV4);
    last.iter_mut().skip(CONNECT_ADDRESS_BYTES - 1).for_each(|byte| *byte = 1);
    assert_eq!(
        decode_connect(&raw(Spec { address: last, ..base() })),
        Err(DecodeError::ConnectDirtyAddress)
    );
    Ok(())
}


#[test]
fn each_unreadable_address_bit_gives_no_destination_and_needs_zeroed_fields() -> Result<(), Box<dyn Error>> {
    [(STATUS_ADDR_SHORT, true), (STATUS_ADDR_READ_ERROR, false)]
        .iter()
        .try_for_each(|(bit, short)| -> Result<(), Box<dyn Error>> {
            let zeroed = unreadable(*bit);
            let record = decode_connect(&raw(zeroed))?;
            assert_eq!(record.destination, None);
            assert_eq!(record.addr_short, *short);
            assert_eq!(record.addr_read_error, !*short);
            assert_eq!(decode_connect(&raw(Spec { port: 1, ..zeroed })), Err(DecodeError::ConnectDirtyAddress));
            assert_eq!(
                decode_connect(&raw(Spec {
                    address: ipv4_address(IPV4),
                    ..zeroed
                })),
                Err(DecodeError::ConnectDirtyAddress)
            );
            assert_eq!(
                decode_connect(&raw(Spec {
                    family: AF_INET6,
                    address: MAPPED_V6,
                    ..zeroed
                })),
                Err(DecodeError::ConnectDirtyAddress)
            );
            Ok(())
        })?;
    let both = decode_connect(&raw(unreadable(STATUS_ADDR_SHORT | STATUS_ADDR_READ_ERROR)))?;
    assert!(both.addr_short && both.addr_read_error && both.destination.is_none());
    Ok(())
}


#[test]
fn a_comm_with_a_backslash_an_escape_and_invalid_utf8_is_escaped() -> Result<(), Box<dyn Error>> {
    let record = decode_connect(&raw(Spec {
        comm: comm_of(b"a\\b\x1b[2J\xff\xfe\nx"),
        ..base()
    }))?;
    assert_eq!(record.comm, "a\\x5cb\\x1b[2J\\xff\\xfe\\x0ax");
    Ok(())
}


#[test]
fn a_sixteen_byte_comm_without_nul_keeps_all_sixteen() -> Result<(), Box<dyn Error>> {
    let record = decode_connect(&raw(Spec {
        comm: [b'a'; COMM_LEN],
        ..base()
    }))?;
    assert_eq!(record.comm.len(), COMM_LEN);
    Ok(())
}


#[test]
fn no_error_text_holds_a_byte_of_the_input() -> Result<(), Box<dyn Error>> {
    let marked = Spec { comm: *MARKER, ..base() };
    let mut dirty_tail = raw(Spec {
        address: ipv4_address(MARKER_OCTETS),
        ..marked
    });
    dirty_tail.iter_mut().rev().take(1).for_each(|byte| *byte = b'E');
    let errors = [
        decode_connect(&dirty_tail),
        decode_connect(&raw(Spec { kind: WRONG_KIND, ..marked })),
        decode_connect(&raw(Spec {
            family: FAMILY_UNIX,
            ..marked
        })),
        decode_connect(&raw(Spec {
            port: PORT_TOO_HIGH,
            ..marked
        })),
        decode_connect(&raw(Spec {
            status: UNKNOWN_STATUS_BIT,
            ..marked
        })),
        decode_connect(&raw(Spec {
            status: (CONNECT_ERRNO_MAX + 1) << ERRNO_SHIFT,
            ..marked
        })),
        decode_connect(dirty_tail.get(1..).ok_or("slice")?),
    ];
    errors.iter().try_for_each(|result| -> Result<(), Box<dyn Error>> {
        let error = result.as_ref().err().ok_or("expected an error")?;
        let text = format!("{error} {error:?}");
        assert!(!text.contains("SECR") && !text.contains("MARKER") && !text.contains("ECR"));
        assert!(error.source().is_none());
        Ok(())
    })?;
    assert_eq!(errors.iter().filter(|result| result.is_err()).count(), errors.len());
    Ok(())
}


#[test]
fn the_decoder_never_panics_on_crafted_buffers() -> Result<(), Box<dyn Error>> {
    let good = raw(base());
    let mut inputs = vec![vec![ALL_ONES; CONNECT_RECORD_BYTES], vec![0u8; CONNECT_RECORD_BYTES], good.clone()];
    (0..good.len()).for_each(|flipped| {
        inputs.push(
            good.iter()
                .enumerate()
                .map(|(offset, byte)| if offset == flipped { !*byte } else { *byte })
                .collect(),
        );
    });
    let decoded: Vec<_> = inputs.iter().flat_map(|input| decode_connect(input)).collect();
    assert!(decoded
        .iter()
        .all(|record| record.comm.chars().all(|character| character.is_ascii_graphic() || character == ' ')));
    assert!(decode_connect(&[ALL_ONES; CONNECT_RECORD_BYTES]).is_err());
    assert!(decode_connect(&[0u8; CONNECT_RECORD_BYTES]).is_err());
    Ok(())
}
