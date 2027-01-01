//! Bounded client of the clamd command protocol: one command per connection, over any stream the caller opened and gave deadlines.

use crate::error::ClamdError;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use time::PrimitiveDateTime;


pub const CLAMD_CHUNK_BYTES: u64 = 65_536;


pub const CLAMD_MAX_SCAN_BYTES: u64 = 268_435_456;


/// Every full chunk of the largest file, and the read that finds its end.
pub const MAX_CHUNKS: u64 = CLAMD_MAX_SCAN_BYTES / CLAMD_CHUNK_BYTES + 1;


pub const CLAMD_MAX_REPLY_BYTES: u64 = 1_024;


pub const CLAMD_MAX_SIGNATURE_BYTES: usize = 128;


/// The bytes a signature name may hold besides ASCII letters and digits, as in ecs-normalise.
pub const SIGNATURE_BYTES: &[u8] = b"._/+!-";


pub const UNPRINTABLE_SIGNATURE: &str = "unprintable_signature";


pub const LIMIT_PREFIX: &[u8] = b"Heuristics.Limits.Exceeded.";


pub const LIMIT_WORDS: [&str; 12] = [
    "MaxFileSize",
    "MaxScanSize",
    "MaxFiles",
    "MaxRecursion",
    "MaxScanTime",
    "MaxEmbeddedPE",
    "MaxHTMLNormalize",
    "MaxScriptNormalize",
    "MaxZipTypeRcg",
    "MaxPartitions",
    "MaxIconsPE",
    "PCREMaxFileSize",
];


pub const OTHER_LIMIT: &str = "other";


const TERMINATOR: u8 = 0;


/// A chunk of length zero ends the stream.
const END_CHUNK: &[u8] = b"\0\0\0\0";


const SIZE_LIMIT_REPLY: &[u8] = b"INSTREAM size limit exceeded. ERROR";


const MAX_ENGINE_BYTES: usize = 32;


const ENGINE_BYTES: &[u8] = b".+~-";


const MAX_DATABASE_DIGITS: usize = 10;


const DATE_FORMAT_VERSION: usize = 2;


const DATE_FORMAT: &str = "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]";


#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ScanVerdict {
    Clean,
    Found(String),
    Incomplete(&'static str),
    Error(ClamdError),
}


/// What clamd says of itself; the date is clamd's local time, without a zone.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ClamdVersion {
    pub engine_version: String,
    pub database_version: String,
    pub database_date_text: String,
}


/// Asks clamd whether it answers.
pub fn ping<Stream: Read + Write>(connection: Stream) -> Result<(), ClamdError> {
    let reply = ask(connection, b"zPING\0")?;
    if reply == b"PONG" {
        Ok(())
    } else {
        Err(ClamdError::Unrecognised)
    }
}


/// Asks clamd for its engine and database versions.
pub fn version<Stream: Read + Write>(connection: Stream) -> Result<ClamdVersion, ClamdError> {
    let reply = ask(connection, b"zVERSION\0")?;
    let found = parse_version(&reply).ok_or(ClamdError::Unrecognised)?;
    if read_ctime(&found.database_date_text).is_some() {
        Ok(found)
    } else {
        Err(ClamdError::UnreadableDate)
    }
}


/// `scan_stream_noted` for a caller that does not need the bytes.
pub fn scan_stream<Stream: Read + Write, Source: Read>(connection: Stream, source: &mut Source, declared: u64) -> ScanVerdict {
    scan_stream_noted(connection, source, declared, &mut |_piece| {})
}


/// Sends the `declared` bytes of `source` to clamd and reads its verdict; `note` is given each piece once it is sent; the connection is dropped at the end.
pub fn scan_stream_noted<Stream: Read + Write, Source: Read>(
    mut connection: Stream,
    source: &mut Source,
    declared: u64,
    note: &mut dyn FnMut(&[u8]),
) -> ScanVerdict {
    if declared > CLAMD_MAX_SCAN_BYTES {
        ScanVerdict::Error(ClamdError::TooLarge)
    } else {
        match send_stream(&mut connection, source, declared, note) {
            Ok(()) => read_reply(&mut connection).map_or_else(ScanVerdict::Error, |reply| parse_verdict(&reply)),
            Err(ClamdError::Write(kind @ (ErrorKind::BrokenPipe | ErrorKind::ConnectionReset))) => {
                ScanVerdict::Error(closed_reason(&mut connection, kind))
            }
            Err(error) => ScanVerdict::Error(error),
        }
    }
}


fn ask<Stream: Read + Write>(mut connection: Stream, command: &[u8]) -> Result<Vec<u8>, ClamdError> {
    write_bytes(&mut connection, command)?;
    read_reply(&mut connection)
}


fn write_bytes<Stream: Write>(connection: &mut Stream, bytes: &[u8]) -> Result<(), ClamdError> {
    connection.write_all(bytes).map_err(|error| ClamdError::Write(error.kind()))
}


/// Sends the whole stream; the zero chunk that ends it is sent only when the source held exactly `declared` bytes.
fn send_stream<Stream: Write, Source: Read>(
    connection: &mut Stream,
    source: &mut Source,
    declared: u64,
    note: &mut dyn FnMut(&[u8]),
) -> Result<(), ClamdError> {
    write_bytes(connection, b"zINSTREAM\0")?;
    let mut bounded = source.take(declared + 1);
    let sent = (0..MAX_CHUNKS)
        .map(|_index| next_piece(&mut bounded))
        .take_while(|piece| !matches!(piece, Ok(bytes) if bytes.is_empty()))
        .try_fold(0, |sent, piece| {
            let bytes = piece?;
            let total = send_piece(connection, &bytes, sent, declared)?;
            note(&bytes);
            Ok(total)
        })?;
    if sent == declared {
        write_bytes(connection, END_CHUNK)
    } else {
        Err(ClamdError::SizeChanged)
    }
}


/// Reads the next full chunk, a shorter one only at the end of the source.
fn next_piece<Source: Read>(source: &mut Source) -> Result<Vec<u8>, ClamdError> {
    let mut piece = Vec::new();
    source
        .take(CLAMD_CHUNK_BYTES)
        .read_to_end(&mut piece)
        .map(|_count| piece)
        .map_err(|error| ClamdError::Source(error.kind()))
}


fn send_piece<Stream: Write>(connection: &mut Stream, piece: &[u8], sent: u64, declared: u64) -> Result<u64, ClamdError> {
    let total = sent + piece.len() as u64;
    if total > declared {
        Err(ClamdError::SizeChanged)
    } else {
        write_bytes(connection, &(piece.len() as u32).to_be_bytes())?;
        write_bytes(connection, piece)?;
        Ok(total)
    }
}


/// Names why clamd closed the stream early; no other reply can turn a stream that was not fully sent into a verdict.
fn closed_reason<Stream: Read>(connection: &mut Stream, kind: ErrorKind) -> ClamdError {
    match read_reply(connection) {
        Ok(reply) if reply == SIZE_LIMIT_REPLY => ClamdError::SizeLimit,
        _ => ClamdError::Write(kind),
    }
}


/// Reads one reply up to its terminator, which is removed; never more than the cap.
fn read_reply<Stream: Read>(connection: &mut Stream) -> Result<Vec<u8>, ClamdError> {
    let mut reply = Vec::new();
    BufReader::new(connection.take(CLAMD_MAX_REPLY_BYTES))
        .read_until(TERMINATOR, &mut reply)
        .map_err(|error| ClamdError::Read(error.kind()))?;
    if reply.pop_if(|last| *last == TERMINATOR).is_some() {
        Ok(reply)
    } else if reply.len() as u64 == CLAMD_MAX_REPLY_BYTES {
        Err(ClamdError::ReplyTooLong)
    } else {
        Err(ClamdError::ReplyCut)
    }
}


fn parse_verdict(reply: &[u8]) -> ScanVerdict {
    let scanned = reply.strip_prefix(b"stream: ");
    if scanned == Some(b"OK") {
        ScanVerdict::Clean
    } else if let Some(name) = scanned.and_then(|text| text.strip_suffix(b" FOUND")) {
        detection(name)
    } else if reply.ends_with(b" ERROR") {
        ScanVerdict::Error(ClamdError::Clamd)
    } else {
        ScanVerdict::Error(ClamdError::Unrecognised)
    }
}


/// A limit of clamd that stopped the scan is not a detection.
fn detection(name: &[u8]) -> ScanVerdict {
    name.strip_prefix(LIMIT_PREFIX).map_or_else(
        || ScanVerdict::Found(signature_name(name)),
        |limit| ScanVerdict::Incomplete(limit_word(limit)),
    )
}


fn limit_word(limit: &[u8]) -> &'static str {
    LIMIT_WORDS.into_iter().find(|word| word.as_bytes() == limit).unwrap_or(OTHER_LIMIT)
}


/// Keeps a name of the grammar as it is and replaces any other one whole.
fn signature_name(name: &[u8]) -> String {
    if has_extended_suffix(name) {
        tracing::warn!("clamd has ExtendedDetectionInfo on, signature names are lost");
    }
    text_of(name, CLAMD_MAX_SIGNATURE_BYTES, SIGNATURE_BYTES).unwrap_or_else(|| UNPRINTABLE_SIGNATURE.to_owned())
}


/// Tells whether the name ends with the `(<hex>:<digits>)` that `ExtendedDetectionInfo` adds.
fn has_extended_suffix(name: &[u8]) -> bool {
    std::str::from_utf8(name)
        .ok()
        .and_then(|text| text.strip_suffix(')'))
        .and_then(|text| text.rsplit_once('('))
        .and_then(|(_name, suffix)| suffix.split_once(':'))
        .is_some_and(|(digest, size)| filled_with(digest, u8::is_ascii_hexdigit) && filled_with(size, u8::is_ascii_digit))
}


fn filled_with(text: &str, allowed: fn(&u8) -> bool) -> bool {
    !text.is_empty() && text.as_bytes().iter().all(allowed)
}


/// Returns the text when it is 1 to `max` ASCII letters, digits or `extra` bytes.
fn text_of(bytes: &[u8], max: usize, extra: &[u8]) -> Option<String> {
    let allowed = bytes.iter().all(|byte| byte.is_ascii_alphanumeric() || extra.contains(byte));
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| allowed && (1..=max).contains(&text.len()))
        .map(str::to_owned)
}


/// Splits `ClamAV <engine>/<database>/<date>`, the date not judged yet; clamd without a database gives the engine alone, which is refused.
fn parse_version(reply: &[u8]) -> Option<ClamdVersion> {
    let text = std::str::from_utf8(reply).ok()?.strip_prefix("ClamAV ")?;
    let (engine, rest) = text.split_once('/')?;
    let (database, date) = rest.split_once('/')?;
    let engine_version =
        text_of(engine.as_bytes(), MAX_ENGINE_BYTES, ENGINE_BYTES).filter(|kept| kept.starts_with(|first: char| first.is_ascii_digit()))?;
    let database_version = Some(database).filter(|kept| filled_with(kept, u8::is_ascii_digit) && kept.len() <= MAX_DATABASE_DIGITS)?;
    Some(ClamdVersion {
        engine_version,
        database_version: database_version.to_owned(),
        database_date_text: date.to_owned(),
    })
}


/// Reads a date exactly as C `ctime` writes it, such as `Tue Dec  1 06:27:30 2026`; a weekday that is not that of the date is refused.
pub fn read_ctime(text: &str) -> Option<PrimitiveDateTime> {
    let format = time::format_description::parse_borrowed::<DATE_FORMAT_VERSION>(DATE_FORMAT).ok()?;
    PrimitiveDateTime::parse(text, &format)
        .ok()
        .filter(|date| date.format(&format).is_ok_and(|written| written == text))
}
