use crate::support::captured_logs;
use agent_linux::clamd::{ping, scan_stream, scan_stream_noted, version, ClamdVersion, ScanVerdict};
use agent_linux::error::ClamdError;
use std::error::Error;
use std::io::{empty, repeat, Cursor, ErrorKind, Read, Write};


const CHUNK: usize = 65_536;


const CAP: u64 = 268_435_456;


const FRAME_HEADER: usize = 4;


const COMMAND: &[u8] = b"zINSTREAM\0";


const REPLY_CAP: usize = 1_024;


const NAME_CAP: usize = 128;


const MEGABYTE: usize = 1_048_576;


const GIGABYTE: u64 = 1_073_741_824;


const MARKER: &str = "MARKER-7f3a";


const TAIL: usize = 10;


const CHUNK_AND_TAIL_WRITES: usize = 6;


/// More one-byte pieces than the 4 097 reads that `scan_stream` allows.
const STUTTER_BYTES: usize = 5_000;


const SHORT_WRITE_BYTES: usize = 3;


/// A peer that takes `writes` write calls, then fails (or takes zero bytes), and answers from `reply` or fails every read.
struct Peer<'log, Reply> {
    reply: Reply,
    sent: &'log mut Vec<u8>,
    writes: usize,
    failure: Option<ErrorKind>,
    read_failure: Option<ErrorKind>,
}


impl<Reply: Read> Read for Peer<'_, Reply> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.read_failure
            .map_or_else(|| self.reply.read(buffer), |kind| Err(std::io::Error::new(kind, MARKER)))
    }
}


impl<Reply> Write for Peer<'_, Reply> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.writes == 0 {
            self.failure.map_or(Ok(0), |kind| Err(std::io::Error::new(kind, MARKER)))
        } else {
            self.writes -= 1;
            self.sent.extend_from_slice(bytes);
            Ok(bytes.len())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


/// Counts what is written and keeps the last four bytes, for the sizes too large to keep.
struct Counter<'log> {
    written: &'log mut u64,
    last: &'log mut Vec<u8>,
}


impl Read for Counter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        b"stream: OK\0".as_slice().read(buffer)
    }
}


impl Write for Counter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        *self.written += bytes.len() as u64;
        *self.last = bytes.to_vec();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


/// A reader that fails with one kind and holds the marker in its message.
struct Failing(ErrorKind);


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(self.0, MARKER))
    }
}


/// Gives one byte, then an end of file, then one more byte, and so on, like a file cut and regrown while it is read.
struct Stutter {
    left: usize,
    pause: bool,
}


impl Read for Stutter {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.pause = !self.pause;
        if self.pause && self.left > 0 {
            self.left -= 1;
            buffer.fill(b'x');
            Ok(1)
        } else {
            Ok(0)
        }
    }
}


/// A peer that takes only the first bytes of each write call, and answers `OK`.
struct ShortWriter<'log> {
    sent: &'log mut Vec<u8>,
}


impl Read for ShortWriter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        b"stream: OK\0".as_slice().read(buffer)
    }
}


impl Write for ShortWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let kept = bytes.len().min(SHORT_WRITE_BYTES);
        self.sent.extend(bytes.iter().take(kept));
        Ok(kept)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn peer<Reply: Read>(reply: Reply, sent: &mut Vec<u8>) -> Peer<'_, Reply> {
    Peer {
        reply,
        sent,
        writes: usize::MAX,
        failure: None,
        read_failure: None,
    }
}


fn verdict(reply: &[u8]) -> ScanVerdict {
    let mut sent = Vec::new();
    scan_stream(peer(reply, &mut sent), &mut b"abc".as_slice(), "abc".len() as u64)
}


fn found(name: &str) -> ScanVerdict {
    verdict(format!("stream: {name} FOUND\0").as_bytes())
}


fn unprintable() -> ScanVerdict {
    ScanVerdict::Found("unprintable_signature".to_owned())
}


fn frame(piece: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut framed = u32::try_from(piece.len())?.to_be_bytes().to_vec();
    framed.extend_from_slice(piece);
    Ok(framed)
}


fn failing_scan(writes: usize, failure: Option<ErrorKind>, reply: impl Read) -> ScanVerdict {
    let mut sent = Vec::new();
    let content = vec![b'x'; CHUNK + TAIL];
    let connection = Peer {
        reply,
        sent: &mut sent,
        writes,
        failure,
        read_failure: None,
    };
    scan_stream(connection, &mut content.as_slice(), content.len() as u64)
}


#[test]
fn a_clean_file_is_framed_in_big_endian_chunks_and_ended_by_a_zero_chunk() -> Result<(), Box<dyn Error>> {
    let content: Vec<u8> = (0..=u8::MAX).cycle().take(CHUNK + TAIL).collect();
    let (first, second) = content.split_at(CHUNK);
    let mut sent = Vec::new();
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut content.as_slice(), content.len() as u64);
    assert_eq!(outcome, ScanVerdict::Clean);
    assert_eq!(sent, [COMMAND, &frame(first)?, &frame(second)?, &[0; FRAME_HEADER]].concat());
    Ok(())
}


#[test]
fn the_caller_is_told_every_piece_sent_and_none_that_failed() -> Result<(), Box<dyn Error>> {
    let content: Vec<u8> = (0..=u8::MAX).cycle().take(CHUNK + TAIL).collect();
    let mut sent = Vec::new();
    let mut noted = Vec::new();
    let whole = peer(b"stream: OK\0".as_slice(), &mut sent);
    let outcome = scan_stream_noted(whole, &mut content.as_slice(), content.len() as u64, &mut |piece| {
        noted.extend_from_slice(piece);
    });
    assert_eq!(outcome, ScanVerdict::Clean);
    assert!(noted == content);
    let mut refused = Vec::new();
    let mut told = Vec::new();
    let broken = Peer {
        reply: empty(),
        sent: &mut refused,
        writes: 0,
        failure: Some(ErrorKind::TimedOut),
        read_failure: None,
    };
    scan_stream_noted(broken, &mut content.as_slice(), content.len() as u64, &mut |piece| {
        told.extend_from_slice(piece);
    });
    assert!(told.is_empty());
    Ok(())
}


#[test]
fn an_empty_file_sends_the_zero_chunk_only() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut empty(), 0);
    assert_eq!(outcome, ScanVerdict::Clean);
    assert_eq!(sent, [COMMAND, &[0; FRAME_HEADER]].concat());
    Ok(())
}


#[test]
fn a_detection_carries_the_signature_name() -> Result<(), Box<dyn Error>> {
    assert_eq!(found("Eicar-Test-Signature"), ScanVerdict::Found("Eicar-Test-Signature".to_owned()));
    assert_eq!(found("Win.Trojan_A/b+c!-1"), ScanVerdict::Found("Win.Trojan_A/b+c!-1".to_owned()));
    assert_eq!(found("OK"), ScanVerdict::Found("OK".to_owned()));
    Ok(())
}


#[test]
fn a_signature_name_outside_the_grammar_is_replaced_whole() -> Result<(), Box<dyn Error>> {
    let hostile = [
        "",
        "Two Words",
        "A(b",
        "A:b",
        "A;b",
        "Caf\u{e9}",
        "Red\u{1b}[31m",
        "A\nstream: OK",
        "A\rB",
        "\u{202e}gpj",
        "Ostyr FOUND.UNOFFICIAL",
    ];
    assert!(hostile.iter().all(|name| found(name) == unprintable()));
    assert_eq!(verdict(b"stream: \xff\xfe FOUND\0"), unprintable());
    Ok(())
}


#[test]
fn a_signature_name_is_kept_up_to_128_bytes_and_never_cut() -> Result<(), Box<dyn Error>> {
    let longest = "n".repeat(NAME_CAP);
    assert_eq!(found(&longest), ScanVerdict::Found(longest.clone()));
    assert_eq!(found(&"n".repeat(NAME_CAP + 1)), unprintable());
    Ok(())
}


#[test]
fn a_limit_hit_is_incomplete_with_a_fixed_word() -> Result<(), Box<dyn Error>> {
    let limits = [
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
    assert!(limits
        .iter()
        .all(|limit| found(&format!("Heuristics.Limits.Exceeded.{limit}")) == ScanVerdict::Incomplete(limit)));
    let others = ["", "Faked.UNOFFICIAL", "MaxFileSize(d41d8cd98f00b204e9800998ecf8427e:5)", "\u{1b}[31m x"];
    assert!(others
        .iter()
        .all(|limit| found(&format!("Heuristics.Limits.Exceeded.{limit}")) == ScanVerdict::Incomplete("other")));
    assert_eq!(
        found("Heuristics.Limits.Exceeded"),
        ScanVerdict::Found("Heuristics.Limits.Exceeded".to_owned())
    );
    Ok(())
}


#[test]
fn an_extended_detection_suffix_warns_once_without_the_name() -> Result<(), Box<dyn Error>> {
    let extended = format!("{MARKER}(44d88612fea8a8f36de82e1278abb02f:68)");
    let mut outcome = None;
    let logged = captured_logs(|| outcome = Some(found(&extended)))?;
    assert_eq!(outcome, Some(unprintable()));
    assert_eq!(logged.matches("ExtendedDetectionInfo").count(), 1);
    assert!(!logged.contains(MARKER));
    Ok(())
}


#[test]
fn a_name_that_only_resembles_the_extended_suffix_does_not_warn() -> Result<(), Box<dyn Error>> {
    let names = ["A", "A(b", "Ab:1)", "A(b1)", "A(:1)", "A(b:)", "A(xyz:1)", "A(b:x)", "A(b:1"];
    let mut outcomes = Vec::new();
    let logged = captured_logs(|| outcomes = names.iter().map(|name| found(name)).collect())?;
    assert_eq!(outcomes.first(), Some(&ScanVerdict::Found("A".to_owned())));
    assert!(outcomes.iter().skip(1).all(|outcome| *outcome == unprintable()));
    assert_eq!(logged, "");
    Ok(())
}


#[test]
fn an_error_reply_is_a_fixed_error() -> Result<(), Box<dyn Error>> {
    assert_eq!(verdict(b"/etc/shadow: Access denied. ERROR\0"), ScanVerdict::Error(ClamdError::Clamd));
    assert_eq!(verdict(b"stream: x ERROR\0"), ScanVerdict::Error(ClamdError::Clamd));
    assert_eq!(verdict(b"INSTREAM size limit exceeded. ERROR\0"), ScanVerdict::Error(ClamdError::Clamd));
    Ok(())
}


#[test]
fn any_other_reply_is_unrecognised() -> Result<(), Box<dyn Error>> {
    let replies: &[&[u8]] = &[
        b"\0",
        b"stream: OK \0",
        b"stream: OK\n\0",
        b" stream: OK\0",
        b"stream: FOUND\0",
        b"other: Name FOUND\0",
        b"Stream: OK\0",
        b"ERROR\0",
        b"UNKNOWN COMMAND\0",
    ];
    assert!(replies.iter().all(|reply| verdict(reply) == ScanVerdict::Error(ClamdError::Unrecognised)));
    Ok(())
}


#[test]
fn the_first_terminator_ends_the_reply() -> Result<(), Box<dyn Error>> {
    assert_eq!(verdict(b"stream: OK\0stream: Name FOUND\0"), ScanVerdict::Clean);
    assert_eq!(verdict(b"stream: Name\0 FOUND\0"), ScanVerdict::Error(ClamdError::Unrecognised));
    Ok(())
}


#[test]
fn a_reply_at_the_cap_is_read_and_one_byte_more_is_refused() -> Result<(), Box<dyn Error>> {
    let around = "stream:  FOUND\0".len();
    assert_eq!(found(&"n".repeat(REPLY_CAP - around)), unprintable());
    assert_eq!(found(&"n".repeat(REPLY_CAP - around + 1)), ScanVerdict::Error(ClamdError::ReplyTooLong));
    assert_eq!(found(&"n".repeat(MEGABYTE)), ScanVerdict::Error(ClamdError::ReplyTooLong));
    Ok(())
}


#[test]
fn an_endless_reply_is_read_up_to_the_cap_only() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let mut endless = repeat(b'n').take(GIGABYTE);
    let outcome = scan_stream(peer(&mut endless, &mut sent), &mut empty(), 0);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::ReplyTooLong));
    assert_eq!(endless.limit(), GIGABYTE - REPLY_CAP as u64);
    Ok(())
}


#[test]
fn a_reply_cut_before_its_terminator_is_never_a_verdict() -> Result<(), Box<dyn Error>> {
    let replies: &[&[u8]] = &[b"", b"stream: OK", b"stream: Name FOUND", b"COMMAND READ TIMED OUT\n"];
    assert!(replies.iter().all(|reply| verdict(reply) == ScanVerdict::Error(ClamdError::ReplyCut)));
    Ok(())
}


#[test]
fn a_failing_read_of_the_reply_names_the_kind() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let unanswered = Peer {
        read_failure: Some(ErrorKind::WouldBlock),
        ..peer(b"stream: OK\0".as_slice(), &mut sent)
    };
    let silent = scan_stream(unanswered, &mut b"abc".as_slice(), "abc".len() as u64);
    assert_eq!(silent, ScanVerdict::Error(ClamdError::Read(ErrorKind::WouldBlock)));
    let midway = b"stream: O".as_slice().chain(Failing(ErrorKind::ConnectionReset));
    assert_eq!(
        scan_stream(peer(midway, &mut sent), &mut empty(), 0),
        ScanVerdict::Error(ClamdError::Read(ErrorKind::ConnectionReset))
    );
    Ok(())
}


#[test]
fn a_source_shorter_than_declared_sends_no_zero_chunk() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut b"abc".as_slice(), "abcd".len() as u64);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::SizeChanged));
    assert_eq!(sent, [COMMAND, &frame(b"abc")?].concat());
    Ok(())
}


#[test]
fn a_source_longer_than_declared_sends_no_zero_chunk() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let grown = vec![b'x'; CHUNK + 1];
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut grown.as_slice(), CHUNK as u64);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::SizeChanged));
    assert_eq!(sent, [COMMAND, &frame(&vec![b'x'; CHUNK])?].concat());
    Ok(())
}


#[test]
fn a_source_that_never_ends_is_read_one_byte_past_its_declared_size() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let mut endless = repeat(b'x').take(GIGABYTE);
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut endless, 0);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::SizeChanged));
    assert_eq!(endless.limit(), GIGABYTE - 1);
    Ok(())
}


#[test]
fn a_file_of_256_mib_is_sent_whole() -> Result<(), Box<dyn Error>> {
    let mut written = 0;
    let mut last = Vec::new();
    let connection = Counter {
        written: &mut written,
        last: &mut last,
    };
    assert_eq!(scan_stream(connection, &mut repeat(b'x').take(CAP), CAP), ScanVerdict::Clean);
    let headers = (CAP / CHUNK as u64 + 1) * FRAME_HEADER as u64;
    assert_eq!(written, COMMAND.len() as u64 + CAP + headers);
    assert_eq!(last, [0; FRAME_HEADER]);
    Ok(())
}


#[test]
fn a_file_grown_past_256_mib_while_streamed_is_never_ended() -> Result<(), Box<dyn Error>> {
    let mut written = 0;
    let mut last = Vec::new();
    let connection = Counter {
        written: &mut written,
        last: &mut last,
    };
    let outcome = scan_stream(connection, &mut repeat(b'x').take(CAP + 1), CAP);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::SizeChanged));
    assert_ne!(last, [0; FRAME_HEADER]);
    Ok(())
}


#[test]
fn a_source_that_ends_after_every_byte_is_stopped_by_the_chunk_bound() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let mut source = Stutter {
        left: STUTTER_BYTES,
        pause: false,
    };
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut source, STUTTER_BYTES as u64);
    let most_pieces = usize::try_from(CAP)? / CHUNK + 1;
    assert_eq!(
        (outcome, source.left),
        (ScanVerdict::Error(ClamdError::SizeChanged), STUTTER_BYTES - most_pieces)
    );
    Ok(())
}


#[test]
fn a_peer_that_takes_a_few_bytes_per_write_receives_the_whole_stream() -> Result<(), Box<dyn Error>> {
    let content = b"abcdefgh";
    let mut sent = Vec::new();
    let outcome = scan_stream(ShortWriter { sent: &mut sent }, &mut content.as_slice(), content.len() as u64);
    assert_eq!(outcome, ScanVerdict::Clean);
    assert_eq!(sent, [COMMAND, &frame(content)?, &[0; FRAME_HEADER]].concat());
    Ok(())
}


#[test]
fn a_declared_size_over_256_mib_is_refused_before_any_byte() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let mut source = b"abc".as_slice();
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut source, CAP + 1);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::TooLarge));
    assert!(sent.is_empty());
    assert_eq!(source, b"abc");
    Ok(())
}


#[test]
fn a_failing_source_names_the_kind_and_sends_no_zero_chunk() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let mut source = Cursor::new(vec![b'x'; CHUNK]).chain(Failing(ErrorKind::PermissionDenied));
    let outcome = scan_stream(peer(b"stream: OK\0".as_slice(), &mut sent), &mut source, (CHUNK + 1) as u64);
    assert_eq!(outcome, ScanVerdict::Error(ClamdError::Source(ErrorKind::PermissionDenied)));
    assert_eq!(sent, [COMMAND, &frame(&vec![b'x'; CHUNK])?].concat());
    Ok(())
}


#[test]
fn a_write_failure_at_any_point_is_an_error_even_when_the_reply_says_ok() -> Result<(), Box<dyn Error>> {
    let expected = ScanVerdict::Error(ClamdError::Write(ErrorKind::BrokenPipe));
    let replies: &[&[u8]] = &[b"stream: OK\0", b"stream: Name FOUND\0", b"other ERROR\0", b""];
    assert!(replies
        .iter()
        .all(|reply| (0..CHUNK_AND_TAIL_WRITES).all(|writes| failing_scan(writes, Some(ErrorKind::BrokenPipe), *reply) == expected)));
    assert_eq!(
        failing_scan(CHUNK_AND_TAIL_WRITES, Some(ErrorKind::BrokenPipe), b"stream: OK\0".as_slice()),
        ScanVerdict::Clean
    );
    Ok(())
}


#[test]
fn a_closed_connection_with_the_size_limit_reply_is_named() -> Result<(), Box<dyn Error>> {
    let limit = b"INSTREAM size limit exceeded. ERROR\0".as_slice();
    let kinds = [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset];
    assert!(kinds
        .iter()
        .all(|kind| failing_scan(1, Some(*kind), limit) == ScanVerdict::Error(ClamdError::SizeLimit)));
    Ok(())
}


#[test]
fn a_write_deadline_or_a_zero_write_does_not_wait_for_a_reply() -> Result<(), Box<dyn Error>> {
    let mut reply = b"INSTREAM size limit exceeded. ERROR\0".as_slice();
    let whole = reply.len();
    assert_eq!(
        failing_scan(1, Some(ErrorKind::WouldBlock), &mut reply),
        ScanVerdict::Error(ClamdError::Write(ErrorKind::WouldBlock))
    );
    assert_eq!(
        failing_scan(1, None, &mut reply),
        ScanVerdict::Error(ClamdError::Write(ErrorKind::WriteZero))
    );
    assert_eq!(reply.len(), whole);
    Ok(())
}


#[test]
fn a_ping_is_one_command_answered_by_pong() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    assert_eq!(ping(peer(b"PONG\0".as_slice(), &mut sent)), Ok(()));
    assert_eq!(sent, b"zPING\0");
    assert_eq!(ping(peer(b"PONG\n\0".as_slice(), &mut sent)), Err(ClamdError::Unrecognised));
    assert_eq!(ping(peer(b"PONG".as_slice(), &mut sent)), Err(ClamdError::ReplyCut));
    let closed = Peer {
        reply: b"PONG\0".as_slice(),
        sent: &mut sent,
        writes: 0,
        failure: Some(ErrorKind::BrokenPipe),
        read_failure: None,
    };
    assert_eq!(ping(closed), Err(ClamdError::Write(ErrorKind::BrokenPipe)));
    Ok(())
}


fn version_of(reply: &str) -> Result<ClamdVersion, ClamdError> {
    let mut sent = Vec::new();
    version(peer(format!("{reply}\0").as_bytes(), &mut sent))
}


#[test]
fn a_version_is_split_into_its_three_texts() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    let expected = ClamdVersion {
        engine_version: "1.5.5".to_owned(),
        database_version: "28219".to_owned(),
        database_date_text: "Tue Dec 22 06:27:30 2026".to_owned(),
    };
    assert_eq!(
        version(peer(b"ClamAV 1.5.5/28219/Tue Dec 22 06:27:30 2026\0".as_slice(), &mut sent)),
        Ok(expected)
    );
    assert_eq!(sent, b"zVERSION\0");
    let padded = version_of("ClamAV 1.4.3-rc2+dfsg~1/1/Tue Dec  1 23:59:59 2026");
    assert_eq!(padded.map(|parts| parts.database_date_text), Ok("Tue Dec  1 23:59:59 2026".to_owned()));
    Ok(())
}


#[test]
fn a_version_outside_the_measured_form_is_unrecognised_and_a_date_outside_it_is_unreadable() -> Result<(), Box<dyn Error>> {
    let long_engine = format!("ClamAV {}/28219/Tue Dec 22 06:27:30 2026", "1".repeat("1.5.5".len() * TAIL));
    let hostile = [
        "",
        "COMMAND UNAVAILABLE",
        "ClamAV 1.5.5",
        "ClamAV 1.5.5/28219",
        "clamav 1.5.5/28219/Tue Dec 22 06:27:30 2026",
        "ClamAV /28219/Tue Dec 22 06:27:30 2026",
        "ClamAV -1.5/28219/Tue Dec 22 06:27:30 2026",
        "ClamAV 1.5 5/28219/Tue Dec 22 06:27:30 2026",
        "ClamAV 1\u{e9}/28219/Tue Dec 22 06:27:30 2026",
        "ClamAV 1.5.5//Tue Dec 22 06:27:30 2026",
        "ClamAV 1.5.5/+5/Tue Dec 22 06:27:30 2026",
        "ClamAV 1.5.5/12345678901/Tue Dec 22 06:27:30 2026",
        "ClamAV 1.5.5/x/never",
        &long_engine,
    ];
    assert!(hostile.iter().all(|reply| version_of(reply) == Err(ClamdError::Unrecognised)));
    let undated = [
        "ClamAV 1.5.5/28219/",
        "ClamAV 1.5.5/28219/Mon Dec 22 06:27:30 2026",
        "ClamAV 1.5.5/28219/Tue Dec 22 06:27:30 2026\n",
        "ClamAV 1.5.5/28219/Tue Dec 22 06:27:30 2026/x",
        "ClamAV 1.5.5/28219/Tue Dec 22 06:27:30 +2026",
        "ClamAV 1.5.5/28219/Tue Dec 32 06:27:30 2026",
        "ClamAV 1.5.5/28219/Tue Dec 22 24:27:30 2026",
        "ClamAV 1.5.5/28219/Tue D\u{e9}c 22 6:27:30 2026",
        "ClamAV 1.5.5/28219/2026-12-22T06:27:30.000Z",
    ];
    assert!(undated.iter().all(|reply| version_of(reply) == Err(ClamdError::UnreadableDate)));
    Ok(())
}


#[test]
fn a_version_names_its_transport_errors() -> Result<(), Box<dyn Error>> {
    let mut sent = Vec::new();
    assert_eq!(
        version(peer(Failing(ErrorKind::TimedOut), &mut sent)),
        Err(ClamdError::Read(ErrorKind::TimedOut))
    );
    let endless = repeat(b'1');
    assert_eq!(version(peer(endless, &mut sent)), Err(ClamdError::ReplyTooLong));
    let not_utf8 = b"ClamAV 1.5.5/28219/\xffue Dec 22 06:27:30 2026\0".as_slice();
    assert_eq!(version(peer(not_utf8, &mut sent)), Err(ClamdError::Unrecognised));
    Ok(())
}


fn shown(error: &ClamdError) -> String {
    format!("{error} {error:?} {:?}", error.source().map(ToString::to_string))
}


#[test]
fn no_error_and_no_log_holds_text_of_the_peer() -> Result<(), Box<dyn Error>> {
    let replies = [
        format!("/home/{MARKER}: Access denied. ERROR\0"),
        format!("{MARKER}\0"),
        MARKER.to_owned(),
        format!("{}\0", MARKER.repeat(REPLY_CAP)),
        format!("stream: {MARKER} x FOUND\0"),
        format!("stream: Heuristics.Limits.Exceeded.{MARKER} FOUND\0"),
    ];
    let mut texts = Vec::new();
    let logged = captured_logs(|| {
        texts = replies.iter().map(|reply| format!("{:?}", verdict(reply.as_bytes()))).collect();
        texts.extend(replies.iter().filter_map(|reply| version_of(reply).err().map(|error| shown(&error))));
        texts.push(format!("{:?}", failing_scan(0, Some(ErrorKind::BrokenPipe), MARKER.as_bytes())));
    })?;
    let errors = [
        ClamdError::TooLarge,
        ClamdError::SizeChanged,
        ClamdError::SizeLimit,
        ClamdError::Source(ErrorKind::Other),
        ClamdError::Write(ErrorKind::Other),
        ClamdError::Read(ErrorKind::Other),
        ClamdError::ReplyTooLong,
        ClamdError::ReplyCut,
        ClamdError::Clamd,
        ClamdError::Unrecognised,
        ClamdError::UnreadableDate,
    ];
    texts.extend(errors.iter().map(shown));
    assert_eq!(texts.len(), replies.len() + replies.len() + 1 + errors.len());
    assert!(texts.iter().all(|text| !text.contains(MARKER)));
    assert!(!logged.contains(MARKER));
    Ok(())
}
