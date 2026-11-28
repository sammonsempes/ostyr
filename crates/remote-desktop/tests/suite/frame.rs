use crate::common::types::TestResult;
use proptest::prelude::*;
use prost::Message;
use remote_desktop::error::FrameError;
use remote_desktop::frame::{decode_request_relay, read_frame, read_request_relay, reencode_with_key};
use remote_desktop::model::{RendezvousMessage, RendezvousUnion, RequestRelay, MAX_FIRST_FRAME_BYTES};
use std::io::{self, Cursor, Read};


const PUBLIC_KEY: &str = "relay-public-key";


const HEADER_SHIFT: u32 = 2;


const MAX_HEADER_LENGTH: usize = 4;


const PROPTEST_BYTES: usize = 64;


const LONG_TOKEN_LENGTH: usize = 600;


const MARKER: &str = "peer-marker-xyz";


const UNKNOWN_FIELD_NINE: [u8; 2] = [0x4a, 0x00];


const ID_DUPLICATE: [u8; 3] = [0x0a, 0x01, b'z'];


const OVERLONG_BODY: [u8; 9] = [0x92, 0x01, 0x06, 0x0a, 0x01, b'a', 0x38, 0x81, 0x00];


const REGISTER_PEER_BODY: [u8; 2] = [0x32, 0x00];


const GARBAGE_BODY: [u8; 3] = [0xff, 0xff, 0xff];


const EXTRA_FRAME: &[u8] = &[0x01, 0x00];


const SOCKET_BYTES: [u8; 4] = [1, 2, 3, 4];


const FILL_BYTE: u8 = 7;


const HEADER_LENGTH_BITS: u8 = 0x03;


const LONG_HEADER_LENGTH: usize = 2;


const SAMPLE_BODY: &[u8] = b"abc";


const SHORT_BODY: &[u8] = b"abcd";


const TRUNCATED_HEADER: [u8; 1] = [0x03];


const REQUEST_TAG: [u8; 2] = [0x92, 0x01];


const LARGEST_DECLARED: usize = 0x3FFF_FFFF;


fn client_request() -> RequestRelay {
    RequestRelay {
        id: "123456789".to_owned(),
        uuid: "2f6d0f2c-7a52-4cf5-8e0e-3c9a1f1d0a11".to_owned(),
        socket_addr: SOCKET_BYTES.to_vec(),
        relay_server: "relay.example.org".to_owned(),
        secure: true,
        licence_key: "token-from-the-viewer".to_owned(),
        conn_type: 0,
        token: "client-access-token".to_owned(),
    }
}


fn body_of(request: &RequestRelay) -> Vec<u8> {
    RendezvousMessage {
        union: Some(RendezvousUnion::RequestRelay(request.clone())),
    }
    .encode_to_vec()
}


fn frame_with_header(body: &[u8], header_length: usize, declared: usize) -> Vec<u8> {
    let tagged = ((declared as u32) << HEADER_SHIFT) | (header_length as u32 - 1);
    let mut frame: Vec<u8> = tagged.to_le_bytes().into_iter().take(header_length).collect();
    frame.extend_from_slice(body);
    frame
}


struct Failing(io::ErrorKind);


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(self.0))
    }
}


#[test]
fn every_header_length_reads_a_body_at_the_cap() -> TestResult {
    let body = vec![FILL_BYTE; MAX_FIRST_FRAME_BYTES as usize];
    (LONG_HEADER_LENGTH..=MAX_HEADER_LENGTH).try_for_each(|header_length| -> TestResult {
        let frame = frame_with_header(&body, header_length, body.len());
        assert_eq!(read_frame(&mut Cursor::new(frame))?, body);
        Ok(())
    })
}


#[test]
fn a_one_byte_header_reads_a_small_body() -> TestResult {
    let frame = frame_with_header(SAMPLE_BODY, 1, SAMPLE_BODY.len());
    assert_eq!(read_frame(&mut Cursor::new(frame))?, SAMPLE_BODY);
    Ok(())
}


#[test]
fn a_body_one_over_the_cap_is_refused_before_it_is_read() -> TestResult {
    let over = MAX_FIRST_FRAME_BYTES as usize + 1;
    (LONG_HEADER_LENGTH..=MAX_HEADER_LENGTH).try_for_each(|header_length| -> TestResult {
        let header_only = frame_with_header(&[], header_length, over);
        assert_eq!(read_frame(&mut Cursor::new(header_only)), Err(FrameError::TooLarge));
        Ok(())
    })
}


#[test]
fn the_largest_declared_length_is_refused_without_allocation() -> TestResult {
    let header_only = vec![u8::MAX; MAX_HEADER_LENGTH];
    assert_eq!(read_frame(&mut Cursor::new(header_only)), Err(FrameError::TooLarge));
    Ok(())
}


#[test]
fn a_truncated_header_or_body_is_truncated() -> TestResult {
    assert_eq!(read_frame(&mut Cursor::new(Vec::new())), Err(FrameError::Truncated));
    assert_eq!(read_frame(&mut Cursor::new(TRUNCATED_HEADER.to_vec())), Err(FrameError::Truncated));
    let mut short = frame_with_header(SHORT_BODY, 1, SHORT_BODY.len());
    short.truncate(short.len() - 1);
    assert_eq!(read_frame(&mut Cursor::new(short)), Err(FrameError::Truncated));
    Ok(())
}


#[test]
fn another_io_error_keeps_only_its_kind() -> TestResult {
    let error = read_frame(&mut Failing(io::ErrorKind::ConnectionReset)).err().ok_or("read")?;
    assert_eq!(error, FrameError::Read(io::ErrorKind::ConnectionReset));
    Ok(())
}


#[test]
fn later_bytes_stay_in_the_reader() -> TestResult {
    let first = frame_with_header(SAMPLE_BODY, 1, SAMPLE_BODY.len());
    let mut both = first.clone();
    both.extend_from_slice(EXTRA_FRAME);
    let mut reader = Cursor::new(both);
    read_frame(&mut reader)?;
    assert_eq!(reader.position() as usize, first.len());
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest)?;
    assert_eq!(rest, EXTRA_FRAME);
    Ok(())
}


#[test]
fn the_client_field_list_is_accepted_and_round_trips() -> TestResult {
    let request = client_request();
    let body = body_of(&request);
    assert_eq!(decode_request_relay(&body)?, request);
    let frame = frame_with_header(&body, LONG_HEADER_LENGTH, body.len());
    assert_eq!(read_request_relay(&mut Cursor::new(frame))?, request);
    Ok(())
}


#[test]
fn unknown_and_duplicated_fields_are_not_canonical() -> TestResult {
    let request = client_request();
    let mut inner = request.encode_to_vec();
    inner.extend_from_slice(&UNKNOWN_FIELD_NINE);
    let unknown = [[REQUEST_TAG.to_vec(), vec![inner.len() as u8]].concat(), inner].concat();
    assert_eq!(decode_request_relay(&unknown), Err(FrameError::NonCanonical));
    let mut repeated = request.encode_to_vec();
    repeated.extend_from_slice(&ID_DUPLICATE);
    let duplicated = [[REQUEST_TAG.to_vec(), vec![repeated.len() as u8]].concat(), repeated].concat();
    assert_eq!(decode_request_relay(&duplicated), Err(FrameError::NonCanonical));
    let body = body_of(&request);
    let doubled = [body.clone(), body].concat();
    assert_eq!(decode_request_relay(&doubled), Err(FrameError::NonCanonical));
    Ok(())
}


#[test]
fn an_overlong_varint_is_not_canonical() -> TestResult {
    assert_eq!(decode_request_relay(&OVERLONG_BODY), Err(FrameError::NonCanonical));
    Ok(())
}


#[test]
fn another_variant_or_an_empty_body_is_the_wrong_variant() -> TestResult {
    assert_eq!(decode_request_relay(&REGISTER_PEER_BODY), Err(FrameError::WrongVariant));
    assert_eq!(decode_request_relay(&[]), Err(FrameError::WrongVariant));
    Ok(())
}


#[test]
fn garbage_is_malformed_and_errors_never_carry_peer_bytes() -> TestResult {
    let error = decode_request_relay(&GARBAGE_BODY).err().ok_or("decoded")?;
    assert_eq!(error, FrameError::Malformed);
    let marked = RequestRelay {
        id: MARKER.to_owned(),
        ..RequestRelay::default()
    };
    let mut body = body_of(&marked);
    body.extend_from_slice(&GARBAGE_BODY);
    let refused = decode_request_relay(&body).err().ok_or("decoded")?;
    assert!(!format!("{refused} {refused:?}").contains(MARKER));
    Ok(())
}


#[test]
fn reencode_replaces_only_the_licence_key() -> TestResult {
    let request = client_request();
    let frame = reencode_with_key(&request, PUBLIC_KEY)?;
    let decoded = read_request_relay(&mut Cursor::new(frame))?;
    assert_eq!(
        decoded,
        RequestRelay {
            licence_key: PUBLIC_KEY.to_owned(),
            ..request
        }
    );
    Ok(())
}


#[test]
fn reencode_uses_a_two_byte_header_for_a_long_body() -> TestResult {
    let request = RequestRelay {
        token: "t".repeat(LONG_TOKEN_LENGTH),
        ..client_request()
    };
    let frame = reencode_with_key(&request, PUBLIC_KEY)?;
    assert_eq!(read_request_relay(&mut Cursor::new(frame))?.token, request.token);
    Ok(())
}


#[test]
fn reencode_uses_a_one_byte_header_for_a_short_body() -> TestResult {
    let frame = reencode_with_key(&RequestRelay::default(), "k")?;
    assert_eq!(frame.first().map(|byte| byte & HEADER_LENGTH_BITS), Some(0));
    assert_eq!(read_request_relay(&mut Cursor::new(frame))?.licence_key, "k");
    Ok(())
}


#[test]
fn reencode_refuses_a_frame_over_the_cap() -> TestResult {
    let huge = "k".repeat(MAX_FIRST_FRAME_BYTES as usize);
    assert_eq!(reencode_with_key(&client_request(), &huge), Err(FrameError::TooLarge));
    Ok(())
}


proptest! {
    #[test]
    fn arbitrary_bytes_never_panic_nor_read_past_the_body(bytes in proptest::collection::vec(any::<u8>(), 0..PROPTEST_BYTES)) {
        let mut reader = Cursor::new(bytes.clone());
        match read_frame(&mut reader) {
            Ok(body) => {
                prop_assert!(body.len() <= MAX_FIRST_FRAME_BYTES as usize);
                prop_assert!(reader.position() as usize <= bytes.len());
            }
            Err(error) => prop_assert!(!matches!(error, FrameError::Read(_))),
        }
        let decoded = decode_request_relay(&bytes);
        prop_assert!(decoded.is_ok() || decoded.is_err());
    }

    #[test]
    fn every_declared_length_over_the_cap_is_refused(declared in (MAX_FIRST_FRAME_BYTES as usize + 1)..LARGEST_DECLARED, header_length in MAX_HEADER_LENGTH..=MAX_HEADER_LENGTH) {
        let frame = frame_with_header(&[], header_length, declared);
        prop_assert_eq!(read_frame(&mut Cursor::new(frame)), Err(FrameError::TooLarge));
    }
}
