use crate::error::FrameError;
use crate::model::{
    RendezvousMessage, RendezvousUnion, RequestRelay, BITS_PER_BYTE, HEADER_BODY_MAXIMA, HEADER_LENGTH_MASK, HEADER_LENGTH_SHIFT,
    MAX_FIRST_FRAME_BYTES,
};
use prost::Message;
use std::io::{self, Read};
use tokio::io::{AsyncRead, AsyncReadExt};


fn read_error(error: io::Error) -> FrameError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        kind => FrameError::Read(kind),
    }
}


fn check_cap(length: u32) -> Result<u32, FrameError> {
    (length <= MAX_FIRST_FRAME_BYTES).then_some(length).ok_or(FrameError::TooLarge)
}


fn check_minimal(body_length: u32, header_length: usize) -> Result<(), FrameError> {
    match (body_length, header_length == minimal_header_length(body_length)) {
        (0, _) => Err(FrameError::EmptyBody),
        (_, false) => Err(FrameError::NonMinimalHeader),
        (_, true) => Ok(()),
    }
}


/// Header length RustDesk `BytesCodec::encode` writes for a body of `body_length` bytes.
pub fn minimal_header_length(body_length: u32) -> usize {
    HEADER_BODY_MAXIMA
        .iter()
        .position(|maximum| body_length <= *maximum)
        .map_or(HEADER_BODY_MAXIMA.len() + 1, |position| position + 1)
}


/// Body length of a frame from its first header byte and the rest of its header: the cap and the minimal header are checked here.
pub fn body_length(first_byte: u8, rest: &[u8]) -> Result<u32, FrameError> {
    let header = rest.iter().zip(1..).fold(u32::from(first_byte), |value, (byte, index)| {
        value | (u32::from(*byte) << (BITS_PER_BYTE * index))
    });
    let length = check_cap(header >> HEADER_LENGTH_SHIFT)?;
    check_minimal(length, rest.len() + 1)?;
    Ok(length)
}


/// Reads one `BytesCodec` frame (header then exactly the body) and returns the body; nothing past the body is read.
pub fn read_frame<Source: Read>(reader: &mut Source) -> Result<Vec<u8>, FrameError> {
    let mut first = [u8::MIN; 1];
    reader.read_exact(&mut first).map_err(read_error)?;
    let first_byte = u8::from_le_bytes(first);
    let mut rest = vec![u8::MIN; usize::from(first_byte & HEADER_LENGTH_MASK)];
    reader.read_exact(&mut rest).map_err(read_error)?;
    let mut body = vec![u8::MIN; body_length(first_byte, &rest)? as usize];
    reader.read_exact(&mut body).map_err(read_error)?;
    Ok(body)
}


/// The same frame read from an async source (the gate); the checks are `body_length`'s, and nothing past the body is read.
pub async fn read_frame_async<Source: AsyncRead + Unpin>(reader: &mut Source) -> Result<Vec<u8>, FrameError> {
    let first_byte = reader.read_u8().await.map_err(read_error)?;
    let mut rest = vec![u8::MIN; usize::from(first_byte & HEADER_LENGTH_MASK)];
    reader.read_exact(&mut rest).await.map_err(read_error)?;
    let mut body = vec![u8::MIN; body_length(first_byte, &rest)? as usize];
    reader.read_exact(&mut body).await.map_err(read_error)?;
    Ok(body)
}


fn check_fields(request: RequestRelay) -> Result<RequestRelay, FrameError> {
    if request.uuid.is_empty() || request.licence_key.is_empty() {
        Err(FrameError::EmptyField)
    } else {
        Ok(request)
    }
}


/// Decodes a frame body as a canonical `RequestRelay`: any other variant, unknown or duplicated field or non minimal encoding is refused.
pub fn decode_request_relay(body: &[u8]) -> Result<RequestRelay, FrameError> {
    let message = RendezvousMessage::decode(body).map_err(|_| FrameError::Malformed)?;
    let canonical = message.encode_to_vec() == body;
    match message.union {
        Some(RendezvousUnion::RequestRelay(request)) if canonical => check_fields(request),
        Some(RendezvousUnion::RequestRelay(_)) => Err(FrameError::NonCanonical),
        None => Err(FrameError::WrongVariant),
    }
}


pub fn read_request_relay<Source: Read>(reader: &mut Source) -> Result<RequestRelay, FrameError> {
    let body = read_frame(reader)?;
    decode_request_relay(&body)
}


pub async fn read_request_relay_async<Source: AsyncRead + Unpin>(reader: &mut Source) -> Result<RequestRelay, FrameError> {
    let body = read_frame_async(reader).await?;
    decode_request_relay(&body)
}


/// Encodes the frame the gate sends to hbbr: a fresh `RequestRelay` built from the gate's own `uuid` and `licence_key`, nothing from the client.
pub fn encode_gate_request(uuid: &str, licence_key: &str) -> Result<Vec<u8>, FrameError> {
    if uuid.is_empty() || licence_key.is_empty() {
        Err(FrameError::EmptyField)
    } else {
        encode_request(uuid, licence_key)
    }
}


fn encode_request(uuid: &str, licence_key: &str) -> Result<Vec<u8>, FrameError> {
    let body = RendezvousMessage {
        union: Some(RendezvousUnion::RequestRelay(RequestRelay {
            uuid: uuid.to_owned(),
            licence_key: licence_key.to_owned(),
            ..RequestRelay::default()
        })),
    }
    .encode_to_vec();
    let body_length = check_cap(u32::try_from(body.len()).unwrap_or(u32::MAX))?;
    let header_length = minimal_header_length(body_length);
    let tagged = (body_length << HEADER_LENGTH_SHIFT) | (header_length as u32 - 1);
    let mut frame: Vec<u8> = tagged.to_le_bytes().into_iter().take(header_length).collect();
    frame.extend_from_slice(&body);
    Ok(frame)
}
