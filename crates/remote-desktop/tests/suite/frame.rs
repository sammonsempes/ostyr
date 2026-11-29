use crate::common::types::TestResult;
use proptest::prelude::*;
use prost::Message;
use remote_desktop::error::FrameError;
use remote_desktop::frame::{
    decode_request_relay, encode_gate_request, minimal_header_length, read_frame, read_frame_async, read_request_relay, read_request_relay_async,
};
use remote_desktop::model::{RendezvousMessage, RendezvousUnion, RequestRelay, MAX_FIRST_FRAME_BYTES};
use std::io::{self, Cursor, Read};


const PUBLIC_KEY: &str = "relay-public-key";


const HEADER_SHIFT: u32 = 2;


const MAX_HEADER_LENGTH: usize = 4;


const PROPTEST_BYTES: usize = 64;


const MARKER: &str = "peer-marker-xyz";


const UNKNOWN_FIELD_NINE: [u8; 2] = [0x4a, 0x00];


const ID_DUPLICATE: [u8; 3] = [0x0a, 0x01, b'z'];


const OVERLONG_BODY: [u8; 9] = [0x92, 0x01, 0x06, 0x0a, 0x01, b'a', 0x38, 0x81, 0x00];


const REGISTER_PEER_BODY: [u8; 2] = [0x32, 0x00];


const GARBAGE_BODY: [u8; 3] = [0xff, 0xff, 0xff];


const EXTRA_FRAME: &[u8] = &[0x01, 0x00];


const SOCKET_BYTES: [u8; 4] = [1, 2, 3, 4];


const FILL_BYTE: u8 = 7;


const LONG_HEADER_LENGTH: usize = 2;


const SAMPLE_BODY: &[u8] = b"abc";


const SHORT_BODY: &[u8] = b"abcd";


const TRUNCATED_HEADER: [u8; 1] = [0x03];


const REQUEST_TAG: [u8; 2] = [0x92, 0x01];


const NON_MINIMAL_BODY: usize = 100;


const BOUNDARY_ONE: u32 = 0x3F;


const BOUNDARY_TWO: u32 = 0x3FFF;


const BOUNDARY_THREE: u32 = 0x3F_FFFF;


const SHORT_KEY: usize = 20;


const MID_KEY: usize = 70;


const LONG_KEY: usize = 600;


const TWO_BYTES: usize = 2;


const THREE_BYTES: usize = 3;


const SIXTEEN: usize = 16;


const LARGEST_DECLARED: usize = 0x3FFF_FFFF;


fn client_request() -> RequestRelay {
    RequestRelay {
        id: "123456789".to_owned(),
        uuid: "2f6d0f2c-7a52-4cf5-8e0e-3c9a1f1d0a11".to_owned(),
        socket_addr: SOCKET_BYTES.to_vec(),
        relay_server: "relay.example.org".to_owned(),
        secure: true,
        licence_key: "clientKey".to_owned(),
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
fn the_minimal_header_reads_a_body_at_the_cap() -> TestResult {
    let body = vec![FILL_BYTE; MAX_FIRST_FRAME_BYTES as usize];
    let frame = frame_with_header(&body, LONG_HEADER_LENGTH, body.len());
    assert_eq!(read_frame(&mut Cursor::new(frame))?, body);
    Ok(())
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
fn a_zero_length_frame_is_refused_before_any_body_read() -> TestResult {
    (1..=MAX_HEADER_LENGTH).try_for_each(|header_length| -> TestResult {
        let frame = frame_with_header(&[], header_length, 0);
        assert_eq!(read_frame(&mut Cursor::new(frame)), Err(FrameError::EmptyBody));
        Ok(())
    })
}


#[test]
fn a_non_minimal_header_is_refused_before_any_body_read() -> TestResult {
    let long = vec![FILL_BYTE; NON_MINIMAL_BODY];
    (LONG_HEADER_LENGTH..=MAX_HEADER_LENGTH).try_for_each(|header_length| -> TestResult {
        let header_only = frame_with_header(&[], header_length, SAMPLE_BODY.len());
        assert_eq!(read_frame(&mut Cursor::new(header_only)), Err(FrameError::NonMinimalHeader));
        Ok(())
    })?;
    let three = frame_with_header(&long, MAX_HEADER_LENGTH - 1, long.len());
    assert_eq!(read_frame(&mut Cursor::new(three)), Err(FrameError::NonMinimalHeader));
    Ok(())
}


#[test]
fn the_minimal_header_length_matches_each_boundary() -> TestResult {
    let expected = [
        (1, 1),
        (BOUNDARY_ONE - 1, 1),
        (BOUNDARY_ONE, 1),
        (BOUNDARY_ONE + 1, TWO_BYTES),
        (BOUNDARY_TWO, TWO_BYTES),
        (BOUNDARY_TWO + 1, THREE_BYTES),
    ];
    expected
        .iter()
        .for_each(|(length, header)| assert_eq!(minimal_header_length(*length), *header));
    assert_eq!(minimal_header_length(BOUNDARY_THREE), MAX_HEADER_LENGTH - 1);
    assert_eq!(minimal_header_length(BOUNDARY_THREE + 1), MAX_HEADER_LENGTH);
    Ok(())
}


#[test]
fn the_gate_request_holds_only_the_gate_uuid_and_key() -> TestResult {
    let frame = encode_gate_request("gate-uuid", PUBLIC_KEY)?;
    let decoded = read_request_relay(&mut Cursor::new(frame))?;
    assert_eq!(
        decoded,
        RequestRelay {
            uuid: "gate-uuid".to_owned(),
            licence_key: PUBLIC_KEY.to_owned(),
            ..RequestRelay::default()
        }
    );
    Ok(())
}


#[test]
fn no_client_field_reaches_the_gate_request() -> TestResult {
    let client = client_request();
    let frame = encode_gate_request(&client.uuid, PUBLIC_KEY)?;
    let text = String::from_utf8_lossy(&frame).into_owned();
    assert!(!text.contains(&client.id) && !text.contains(&client.relay_server) && !text.contains(&client.token));
    let decoded = read_request_relay(&mut Cursor::new(frame))?;
    assert_eq!((decoded.id.as_str(), decoded.relay_server.as_str(), decoded.token.as_str()), ("", "", ""));
    assert!(decoded.socket_addr.is_empty() && !decoded.secure && decoded.conn_type == 0);
    Ok(())
}


#[test]
fn the_gate_request_header_is_the_minimal_one_at_every_body_size() -> TestResult {
    let sizes = [1, SHORT_KEY, MID_KEY, LONG_KEY];
    sizes.iter().try_for_each(|extra| -> TestResult {
        let key = "k".repeat(*extra);
        let frame = encode_gate_request("u", &key)?;
        let body = gate_frame_body_of(&frame)?;
        let header = frame.len() - body.len();
        assert_eq!(header, minimal_header_length(body.len() as u32));
        Ok(())
    })
}


fn gate_frame_body_of(frame: &[u8]) -> Result<Vec<u8>, FrameError> {
    read_frame(&mut Cursor::new(frame.to_vec()))
}


#[test]
fn the_gate_request_header_follows_the_body_length_not_the_shifted_one() -> TestResult {
    let probe_body_length = gate_frame_body_of(&encode_gate_request("u", "k")?)?.len();
    let cases = [(SIXTEEN, 1), (BOUNDARY_ONE as usize, 1), (BOUNDARY_ONE as usize + 1, TWO_BYTES)];
    cases.iter().try_for_each(|(body_length, header_length)| -> TestResult {
        let key = "k".repeat(body_length - probe_body_length + 1);
        let frame = encode_gate_request("u", &key)?;
        assert_eq!(gate_frame_body_of(&frame)?.len(), *body_length);
        assert_eq!(frame.len() - body_length, *header_length);
        Ok(())
    })
}


#[test]
fn the_gate_request_refuses_a_frame_over_the_cap() -> TestResult {
    let huge = "k".repeat(MAX_FIRST_FRAME_BYTES as usize);
    assert_eq!(encode_gate_request("u", &huge), Err(FrameError::TooLarge));
    Ok(())
}


struct Bounded {
    data: Vec<u8>,
    position: usize,
    end: usize,
}


impl Read for Bounded {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let available = self.end.saturating_sub(self.position).min(buffer.len());
        (available > 0 || buffer.is_empty())
            .then_some(())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let chunk = self
            .data
            .get(self.position..self.position + available)
            .ok_or(io::ErrorKind::InvalidData)?;
        buffer.get_mut(..available).ok_or(io::ErrorKind::InvalidData)?.copy_from_slice(chunk);
        self.position += available;
        Ok(available)
    }
}


proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..PROPTEST_BYTES)) {
        let result = read_frame(&mut Cursor::new(bytes.clone()));
        prop_assert!(!matches!(result, Err(FrameError::Read(_))));
        let decoded = decode_request_relay(&bytes);
        prop_assert!(!matches!(decoded, Err(FrameError::Read(_) | FrameError::Truncated | FrameError::TooLarge)));
    }

    #[test]
    fn a_frame_is_never_read_past_its_declared_end(
        body in proptest::collection::vec(any::<u8>(), 0..=MAX_FIRST_FRAME_BYTES as usize),
        header_length in 1..=MAX_HEADER_LENGTH,
        trailing in proptest::collection::vec(any::<u8>(), 0..PROPTEST_BYTES),
    ) {
        let mut data = frame_with_header(&body, header_length, body.len());
        let end = data.len();
        data.extend_from_slice(&trailing);
        let mut reader = Bounded { data, position: 0, end };
        let result = read_frame(&mut reader);
        prop_assert!(!matches!(result, Err(FrameError::Read(_) | FrameError::Truncated)));
    }

    #[test]
    fn every_declared_length_over_the_cap_is_refused(
        declared in (MAX_FIRST_FRAME_BYTES as usize + 1)..LARGEST_DECLARED,
        header_length in MAX_HEADER_LENGTH - 1..=MAX_HEADER_LENGTH,
        small in (MAX_FIRST_FRAME_BYTES as usize + 1)..BOUNDARY_TWO as usize,
    ) {
        let long = frame_with_header(&[], header_length, declared.min(BOUNDARY_THREE as usize));
        prop_assert_eq!(read_frame(&mut Cursor::new(long)), Err(FrameError::TooLarge));
        let two = frame_with_header(&[], LONG_HEADER_LENGTH, small);
        prop_assert_eq!(read_frame(&mut Cursor::new(two)), Err(FrameError::TooLarge));
    }
}


const ALL_EMPTY_FRAME: [u8; 4] = [0x0c, 0x92, 0x01, 0x00];


const TRUNCATED_BODY: [u8; 2] = [0x08, 0x01];


const OVERSIZED_HEADER: [u8; 3] = [0x02, 0xff, 0x01];


const NON_MINIMAL_FRAME: [u8; 3] = [0x05, 0x00, b'a'];


const ZERO_FRAME: [u8; 1] = [0x00];


fn frame_with(uuid: &str) -> Vec<u8> {
    crate::common::gate::frame_of(RequestRelay {
        uuid: uuid.to_owned(),
        licence_key: "k".to_owned(),
        ..RequestRelay::default()
    })
}


#[test]
fn an_empty_uuid_or_licence_key_is_refused_on_decode_and_on_encode() -> TestResult {
    let all_empty = ALL_EMPTY_FRAME;
    assert_eq!(read_request_relay(&mut Cursor::new(all_empty.to_vec())), Err(FrameError::EmptyField));
    assert_eq!(encode_gate_request("", "key"), Err(FrameError::EmptyField));
    assert_eq!(encode_gate_request("uuid", ""), Err(FrameError::EmptyField));
    assert!(read_request_relay(&mut Cursor::new(frame_with("u"))).is_ok());
    let no_key = crate::common::gate::frame_of(RequestRelay {
        uuid: "u".to_owned(),
        ..RequestRelay::default()
    });
    assert_eq!(read_request_relay(&mut Cursor::new(no_key)), Err(FrameError::EmptyField));
    Ok(())
}


#[tokio::test]
async fn the_async_reader_reads_exactly_one_frame_and_applies_the_same_refusals() -> TestResult {
    let mut stream = frame_with("u");
    stream.extend_from_slice(EXTRA_FRAME);
    let mut cursor = Cursor::new(stream);
    let request = read_request_relay_async(&mut cursor).await?;
    assert_eq!(request.uuid, "u");
    assert_eq!(cursor.position() as usize, cursor.get_ref().len() - EXTRA_FRAME.len());
    let mut truncated = Cursor::new(TRUNCATED_BODY.to_vec());
    assert_eq!(read_frame_async(&mut truncated).await, Err(FrameError::Truncated));
    let mut empty = Cursor::new(Vec::new());
    assert_eq!(read_frame_async(&mut empty).await, Err(FrameError::Truncated));
    let mut oversized = Cursor::new(OVERSIZED_HEADER.to_vec());
    assert_eq!(read_frame_async(&mut oversized).await, Err(FrameError::TooLarge));
    let mut non_minimal = Cursor::new(NON_MINIMAL_FRAME.to_vec());
    assert_eq!(read_frame_async(&mut non_minimal).await, Err(FrameError::NonMinimalHeader));
    let mut zero = Cursor::new(ZERO_FRAME.to_vec());
    assert_eq!(read_frame_async(&mut zero).await, Err(FrameError::EmptyBody));
    Ok(())
}
