use crate::error::FrameError;
use crate::model::{
    RendezvousMessage, RendezvousUnion, RequestRelay, BITS_PER_BYTE, HEADER_LENGTH_MASK, HEADER_LENGTH_SHIFT, MAX_FIRST_FRAME_BYTES,
    ONE_BYTE_HEADER_LENGTH, ONE_BYTE_HEADER_MAX, TWO_BYTE_HEADER_LENGTH,
};
use prost::Message;
use std::io::{self, Read};


fn read_error(error: io::Error) -> FrameError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        kind => FrameError::Read(kind),
    }
}


fn check_cap(length: u32) -> Result<u32, FrameError> {
    (length <= MAX_FIRST_FRAME_BYTES).then_some(length).ok_or(FrameError::TooLarge)
}


/// Reads one `BytesCodec` frame (header then exactly the body) and returns the body; nothing past the body is read.
pub fn read_frame<Source: Read>(reader: &mut Source) -> Result<Vec<u8>, FrameError> {
    let mut first = [u8::MIN; 1];
    reader.read_exact(&mut first).map_err(read_error)?;
    let first_byte = u8::from_le_bytes(first);
    let mut rest = vec![u8::MIN; usize::from(first_byte & HEADER_LENGTH_MASK)];
    reader.read_exact(&mut rest).map_err(read_error)?;
    let header = rest.iter().zip(1..).fold(u32::from(first_byte), |value, (byte, index)| {
        value | (u32::from(*byte) << (BITS_PER_BYTE * index))
    });
    let body_length = check_cap(header >> HEADER_LENGTH_SHIFT)?;
    let mut body = vec![u8::MIN; body_length as usize];
    reader.read_exact(&mut body).map_err(read_error)?;
    Ok(body)
}


/// Decodes a frame body as a canonical `RequestRelay`: any other variant, unknown or duplicated field or non minimal encoding is refused.
pub fn decode_request_relay(body: &[u8]) -> Result<RequestRelay, FrameError> {
    let message = RendezvousMessage::decode(body).map_err(|_| FrameError::Malformed)?;
    let canonical = message.encode_to_vec() == body;
    match message.union {
        Some(RendezvousUnion::RequestRelay(request)) if canonical => Ok(request),
        Some(RendezvousUnion::RequestRelay(_)) => Err(FrameError::NonCanonical),
        None => Err(FrameError::WrongVariant),
    }
}


pub fn read_request_relay<Source: Read>(reader: &mut Source) -> Result<RequestRelay, FrameError> {
    let body = read_frame(reader)?;
    decode_request_relay(&body)
}


/// Encodes a frame (minimal header, then body) holding `request` with only `licence_key` replaced by `public_key`.
pub fn reencode_with_key(request: &RequestRelay, public_key: &str) -> Result<Vec<u8>, FrameError> {
    let replaced = RequestRelay {
        licence_key: public_key.to_owned(),
        ..request.clone()
    };
    let body = RendezvousMessage {
        union: Some(RendezvousUnion::RequestRelay(replaced)),
    }
    .encode_to_vec();
    let length = check_cap(u32::try_from(body.len()).unwrap_or(u32::MAX))? << HEADER_LENGTH_SHIFT;
    let header_length = if length <= ONE_BYTE_HEADER_MAX {
        ONE_BYTE_HEADER_LENGTH
    } else {
        TWO_BYTE_HEADER_LENGTH
    };
    let tagged = length | u32::from(header_length - 1);
    let mut frame: Vec<u8> = tagged.to_le_bytes().into_iter().take(usize::from(header_length)).collect();
    frame.extend_from_slice(&body);
    Ok(frame)
}
