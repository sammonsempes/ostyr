use crate::clock::now;
use crate::support::feed;
use crate::types::TestResult;
use intel_feeds::config::FeedFormat;
use intel_feeds::error::FeedError;
use intel_feeds::formats::parse_feed;
use intel_feeds::model::{IocType, Tlp};
use intel_feeds::restrict::read_restrictions;
use intel_feeds::run::held_digest;
use std::hash::RandomState;
use std::io::{self, BufRead, Cursor};
use std::path::Path;


/// Written out, so that a changed `MAX_FEED_LINES` fails here.
const LINE_CAP: usize = 1_000_000;


const REASON: &str = "too_many_lines: more than 1000000 lines in the feed, none kept";


const FIRST: &str = "192.0.2.1";


const LAST: &str = "192.0.2.2";


/// A blank line, a comment and a line refused before any parser.
const USELESS: [&[u8]; 3] = [b"\n", b"#\n", b"\xff\n"];


/// One line more than the cap: `first`, useless lines of each kind, then `last`.
pub fn over_the_line_cap(first: &str, last: &str) -> Vec<u8> {
    let useless = USELESS.iter().copied().cycle().take(LINE_CAP - 1).flatten().copied();
    format!("{first}\n")
        .into_bytes()
        .into_iter()
        .chain(useless)
        .chain(format!("{last}\n").into_bytes())
        .collect()
}


#[test]
fn a_feed_of_exactly_the_line_cap_passes() -> TestResult {
    let text = "\n".repeat(LINE_CAP);
    let read = parse_feed(&feed("blank", FeedFormat::Crowdsec), &mut text.as_bytes(), now())?;
    assert_eq!((read.iocs.len(), read.summary.skipped.len()), (0, 0));
    Ok(())
}


#[test]
fn one_line_over_the_cap_fails_the_feed_whole_whatever_the_lines_hold() -> TestResult {
    let bytes = over_the_line_cap(FIRST, LAST);
    let refused = parse_feed(&feed("mixed", FeedFormat::AbuseChThreatfox), &mut bytes.as_slice(), now())
        .err()
        .ok_or("the feed over the line cap loaded")?;
    assert!(matches!(refused, FeedError::TooManyLines));
    assert_eq!(refused.to_string(), REASON);
    Ok(())
}


#[test]
fn the_restriction_read_stops_at_the_cap_with_the_same_words_and_keeps_what_came_before() -> TestResult {
    let state = RandomState::new();
    let open = |_path: &Path, _room: u64| -> io::Result<Box<dyn BufRead>> { Ok(Box::new(Cursor::new(over_the_line_cap(FIRST, LAST)))) };
    let read = read_restrictions(&feed("mixed", FeedFormat::Crowdsec), now(), &open, &state);
    assert_eq!(read.failed.as_deref(), Some(REASON));
    assert_eq!(read.digests, vec![held_digest(&state, IocType::Ipv4, FIRST, Tlp::Amber)]);
    Ok(())
}
