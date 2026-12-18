use crate::fleet::fleet_of;
use crate::types;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::dispatcher::{with_default, Dispatch};
use types::TestResult;
use vuln_match::error::FeedError;
use vuln_match::feed::{
    default_limits, ecosystem_selected, idle_probe, is_safe_name, licence_of, load_feed, load_feed_reader, load_feed_stream, parse_local,
    retained_bytes, retained_items, take_bytes,
};
use vuln_match::limits::{
    DESCRIPTOR_FLAG, DESCRIPTOR_SIGNATURE, ENCRYPTED_FLAG, ENTRY_TRANSIENT_FACTOR, EOCD_SIGNATURE, FEED_SETS_ALIVE, FLEET_SETS_ALIVE,
    LOCAL_SIGNATURE, MAX_ARCHIVE_BYTES, MAX_ARCHIVE_ENTRIES, MAX_COMPRESSION_RATIO, MAX_ENTRY_BYTES, MAX_FEED_MEMORY_BYTES, MAX_FIELD_BYTES,
    MAX_FLEET_NAMES, MAX_INFLATED_BYTES, MAX_RECORDS, MAX_RECORD_BYTES, MAX_REPORTED_BAD_ENTRIES, MAX_RETAINED_ITEMS, MAX_TOTAL_BYTES,
    METHOD_DEFLATED, METHOD_STORED, RATIO_FLOOR_BYTES, WORST_ITEM_FIXED_BYTES, WORST_PAIR_BYTES, WORST_RECORD_FIXED_BYTES, ZIP64_EOCD_SIGNATURE,
};
use vuln_match::model::{Affected, FeedLimits, FeedSettings, FleetNames, OsvRecord};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};


const REAL_DEBIAN_INFLATED_BYTES: u64 = 290_000_000;


const UNSELECTED_ENTRIES: usize = 5;


const OPEN: &str = "CC0-1.0";


const RECORD_BYTES: usize = 4096;


const LOCAL_HEADER_BYTES: usize = 30;


const SMALL_ENTRY: u64 = 10;


const SMALL_ARCHIVE: u64 = 10;


const SMALL_RATIO: u64 = 2;


const SMALL_FLOOR: u64 = 16;


const ZERO_BYTES: usize = 100_000;


const CORRUPT_BYTE: u8 = 255;


const CORRUPT_SPAN: usize = 4;


const BAD_ENTRIES: usize = 2;


const TOTAL_FACTOR: u64 = 2;


const TWO_ENTRIES_U64: u64 = 2;


const MAGIC_BYTES: usize = 4;


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected"))
    }
}


fn build_zip(entries: &[(&str, &[u8])], method: CompressionMethod) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(method);
    entries.iter().try_for_each(|(name, content)| -> Result<(), Box<dyn std::error::Error>> {
        if name.ends_with('/') {
            writer.add_directory(*name, options)?;
        } else {
            writer.start_file(*name, options)?;
            writer.write_all(content)?;
        }
        Ok(())
    })?;
    Ok(writer.finish()?.into_inner())
}


fn everyone() -> FleetNames {
    fleet_of(&[
        ("Debian", "p"),
        ("Debian:11", "p"),
        ("Debian:12", "p"),
        ("Debian:123", "p"),
        ("Ubuntu:12", "p"),
    ])
}


fn settings_for(bytes: &[u8]) -> FeedSettings {
    FeedSettings {
        sha256: format!("{:x}", Sha256::digest(bytes)),
        prefix_licences: BTreeMap::from([(String::new(), OPEN.to_string())]),
        allowed_licences: vec![OPEN.to_string()],
        ecosystems: Vec::new(),
    }
}


fn open_settings() -> FeedSettings {
    settings_for(&[])
}


fn load(bytes: &[u8], limits: &FeedLimits) -> Result<vuln_match::model::FeedReport, FeedError> {
    load_feed_reader(bytes, &settings_for(bytes), limits, &everyone())
}


fn record(id: &str) -> String {
    format!(r#"{{"id":"{id}","affected":[{{"package":{{"ecosystem":"Debian:12","name":"p"}}}}]}}"#)
}


#[test]
fn records_are_loaded_with_licences_and_bad_entries_counted() -> TestResult {
    let ghsa = record("GHSA-1");
    let dsa = record("DSA-1");
    let bytes = build_zip(
        &[
            ("dir/", b""),
            ("a.json", ghsa.as_bytes()),
            ("b.json", dsa.as_bytes()),
            ("bad.json", b"not json"),
            ("binary.json", &[CORRUPT_BYTE, CORRUPT_BYTE]),
        ],
        CompressionMethod::Deflated,
    )?;
    let mut settings = settings_for(&bytes);
    settings.prefix_licences.insert("GHSA-".into(), "CC-BY-4.0".into());
    settings.allowed_licences.push("CC-BY-4.0".into());
    let report = load_feed_reader(bytes.as_slice(), &settings, &default_limits(), &everyone())?;
    let loaded: Vec<(&str, &str)> = report
        .records
        .iter()
        .map(|loaded| (loaded.record.id.as_str(), loaded.licence.as_str()))
        .collect();
    assert_eq!(loaded, vec![("GHSA-1", "CC-BY-4.0"), ("DSA-1", OPEN)]);
    assert_eq!(report.bad_entries, BAD_ENTRIES);
    assert_eq!(report.dropped_by_licence, 0);
    Ok(())
}


#[test]
fn licence_not_allowed_or_unknown_is_dropped() -> TestResult {
    let ghsa = record("GHSA-1");
    let dsa = record("DSA-1");
    let cgr = record("CGR-1");
    let bytes = build_zip(
        &[("a.json", ghsa.as_bytes()), ("b.json", dsa.as_bytes()), ("c.json", cgr.as_bytes())],
        CompressionMethod::Stored,
    )?;
    let mut settings = settings_for(&bytes);
    settings.prefix_licences = BTreeMap::from([("GHSA-".to_string(), "CC-BY-NC-4.0".to_string()), ("DSA-".to_string(), OPEN.to_string())]);
    let report = load_feed_reader(bytes.as_slice(), &settings, &default_limits(), &everyone())?;
    let ids: Vec<&str> = report.records.iter().map(|loaded| loaded.record.id.as_str()).collect();
    assert_eq!(ids, vec!["DSA-1"]);
    assert_eq!(report.dropped_by_licence, BAD_ENTRIES);
    assert_eq!(licence_of(&settings, "CGR-1"), None);
    Ok(())
}


#[test]
fn longest_prefix_wins_whatever_the_order() -> TestResult {
    let settings = FeedSettings {
        prefix_licences: BTreeMap::from([
            ("PYSEC".to_string(), "CC-BY-4.0".to_string()),
            ("PYSEC-NC".to_string(), "CC-BY-NC-4.0".to_string()),
        ]),
        ..FeedSettings::default()
    };
    assert_eq!(licence_of(&settings, "PYSEC-NC-1").as_deref(), Some("CC-BY-NC-4.0"));
    assert_eq!(licence_of(&settings, "PYSEC-1").as_deref(), Some("CC-BY-4.0"));
    Ok(())
}


#[test]
fn empty_allowed_list_refuses_the_settings() -> TestResult {
    let bytes = build_zip(&[("a.json", record("A").as_bytes())], CompressionMethod::Stored)?;
    let mut settings = settings_for(&bytes);
    settings.allowed_licences.clear();
    let result = load_feed_reader(bytes.as_slice(), &settings, &default_limits(), &everyone());
    assert!(matches!(result, Err(FeedError::NoAllowedLicences)));
    Ok(())
}


#[test]
fn checksum_mismatch_refuses_the_file() -> TestResult {
    let bytes = build_zip(&[("a.json", record("A").as_bytes())], CompressionMethod::Stored)?;
    let mut settings = settings_for(&bytes);
    settings.sha256 = "00".into();
    let result = load_feed_reader(bytes.as_slice(), &settings, &default_limits(), &everyone());
    assert!(matches!(result, Err(FeedError::ChecksumMismatch { .. })));
    Ok(())
}


#[test]
fn checksum_is_case_insensitive() -> TestResult {
    let bytes = build_zip(&[("a.json", record("A").as_bytes())], CompressionMethod::Stored)?;
    let mut settings = settings_for(&bytes);
    settings.sha256 = format!(" {} ", settings.sha256.to_uppercase());
    assert_eq!(
        load_feed_reader(bytes.as_slice(), &settings, &default_limits(), &everyone())?
            .records
            .len(),
        1
    );
    Ok(())
}


#[test]
fn zip_bomb_by_ratio_is_refused() -> TestResult {
    let zeros = vec![u8::MIN; ZERO_BYTES];
    let bytes = build_zip(&[("a.json", &zeros)], CompressionMethod::Deflated)?;
    let limits = FeedLimits {
        max_entry_bytes: MAX_ENTRY_BYTES,
        ratio_floor_bytes: SMALL_FLOOR,
        max_ratio: SMALL_RATIO,
        ..default_limits()
    };
    assert!(matches!(load(&bytes, &limits), Err(FeedError::RatioExceeded { .. })));
    Ok(())
}


#[test]
fn ratio_below_the_floor_is_tolerated() -> TestResult {
    let padded = format!(
        r#"{{"id":"A","affected":[{{"package":{{"ecosystem":"Debian:12","name":"p"}}}}],"aliases":[{}]}}"#,
        vec![r#""x""#; RECORD_BYTES].join(",")
    );
    let bytes = build_zip(&[("a.json", padded.as_bytes())], CompressionMethod::Deflated)?;
    let limits = FeedLimits {
        max_ratio: SMALL_RATIO,
        ..default_limits()
    };
    assert_eq!(load(&bytes, &limits)?.records.len(), 1);
    Ok(())
}


fn kept_bytes(text: &str) -> Result<u64, types::TestError> {
    Ok(retained_bytes(&vuln_match::osv::parse_record(text)?))
}


const BIG_FIELD_BYTES: usize = 100_000;


const ALL_STRING_BYTES: u64 = 17;


#[test]
fn a_large_entry_with_a_small_kept_part_is_charged_its_kept_bytes() -> TestResult {
    let padding = "x".repeat(BIG_FIELD_BYTES);
    let text = format!(
        r#"{{"id":"DSA-1","summary":"{padding}","affected":[{}]}}"#,
        affected_json("Debian:12", THREE_VERSIONS)
    );
    let kept = kept_bytes(&text)?;
    assert!(kept < BIG_FIELD_BYTES as u64 && text.len() > BIG_FIELD_BYTES);
    let bytes = build_zip(&[("a.json", text.as_bytes())], CompressionMethod::Deflated)?;
    let fits = FeedLimits {
        max_total_bytes: kept,
        max_ratio: u64::MAX,
        ..default_limits()
    };
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &fits, &everyone())?;
    assert_eq!(report.records.len(), 1);
    let over = FeedLimits {
        max_total_bytes: kept - 1,
        max_ratio: u64::MAX,
        ..default_limits()
    };
    let refused = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &over, &everyone());
    assert!(matches!(refused, Err(FeedError::TotalTooLarge { .. })), "{refused:?}");
    Ok(())
}


#[test]
fn retained_bytes_counts_every_string_of_a_record() -> TestResult {
    let text = r#"{"id":"AB","aliases":["CD"],"upstream":["EF"],"affected":[{"package":{"ecosystem":"GH","name":"IJ"},"versions":["K"],
        "ranges":[{"type":"LM","events":[{"introduced":"N"},{"fixed":"O"},{"last_affected":"P"},{"limit":"Q"}]}]}]}"#;
    assert_eq!(kept_bytes(text)?, ALL_STRING_BYTES);
    assert!(kept_bytes(text)? <= text.len() as u64);
    Ok(())
}


#[test]
fn zip_bomb_by_total_size_is_refused() -> TestResult {
    let content = record("A");
    let bytes = build_zip(
        &[
            ("a.json", content.as_bytes()),
            ("b.json", content.as_bytes()),
            ("c.json", content.as_bytes()),
        ],
        CompressionMethod::Stored,
    )?;
    let limits = FeedLimits {
        max_total_bytes: kept_bytes(&content)? * TOTAL_FACTOR,
        ..default_limits()
    };
    assert!(matches!(load(&bytes, &limits), Err(FeedError::TotalTooLarge { .. })));
    Ok(())
}


#[test]
fn oversized_entry_is_refused() -> TestResult {
    let bytes = build_zip(&[("a.json", record("A-long-identifier").as_bytes())], CompressionMethod::Stored)?;
    let limits = FeedLimits {
        max_entry_bytes: SMALL_ENTRY,
        ..default_limits()
    };
    assert!(matches!(load(&bytes, &limits), Err(FeedError::EntryTooLarge { .. })));
    Ok(())
}


#[test]
fn oversized_archive_and_too_many_entries_are_refused() -> TestResult {
    let bytes = build_zip(
        &[("a.json", record("A").as_bytes()), ("b.json", record("B").as_bytes())],
        CompressionMethod::Stored,
    )?;
    let small_archive = FeedLimits {
        max_archive_bytes: SMALL_ARCHIVE,
        ..default_limits()
    };
    assert!(matches!(load(&bytes, &small_archive), Err(FeedError::ArchiveTooLarge { .. })));
    let one_entry = FeedLimits {
        max_entries: 1,
        ..default_limits()
    };
    assert!(matches!(
        load(&bytes, &one_entry),
        Err(FeedError::TooManyEntries {
            count: TWO_ENTRIES_U64,
            max: 1
        })
    ));
    Ok(())
}


#[test]
fn unsafe_entry_names_are_refused() -> TestResult {
    [
        "../evil.json",
        "/abs.json",
        "a/../b.json",
        "a\\..\\b.json",
        "\\abs.json",
        "C:evil.json",
        "nul\0.json",
        "line\nbreak.json",
        "esc\u{1b}[31m.json",
        "c1\u{85}.json",
    ]
    .iter()
    .try_for_each(|name| -> TestResult {
        let bytes = build_zip(&[(name, record("A").as_bytes())], CompressionMethod::Stored)?;
        assert!(matches!(load(&bytes, &default_limits()), Err(FeedError::UnsafeName { .. })), "{name:?}");
        Ok(())
    })?;
    assert!(is_safe_name(b"all/GHSA-1.json") && is_safe_name(b"a..b.json") && !is_safe_name(b".."));
    Ok(())
}


#[test]
fn feed_is_loaded_from_a_file() -> TestResult {
    let bytes = build_zip(&[("a.json", record("A").as_bytes())], CompressionMethod::Stored)?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("all.zip");
    std::fs::write(&path, &bytes)?;
    assert_eq!(load_feed(&path, &settings_for(&bytes), &default_limits(), &everyone())?.records.len(), 1);
    Ok(())
}


#[test]
fn default_limits_use_the_named_constants() -> TestResult {
    let limits = default_limits();
    assert_eq!(limits.max_archive_bytes, MAX_ARCHIVE_BYTES);
    assert_eq!(limits.max_entries, MAX_ARCHIVE_ENTRIES);
    assert_eq!(limits.max_entry_bytes, MAX_ENTRY_BYTES);
    assert_eq!(limits.max_total_bytes, MAX_TOTAL_BYTES);
    assert_eq!(limits.max_inflated_bytes, MAX_INFLATED_BYTES);
    assert!(limits.max_inflated_bytes > REAL_DEBIAN_INFLATED_BYTES);
    assert_eq!(limits.max_ratio, MAX_COMPRESSION_RATIO);
    assert_eq!(limits.ratio_floor_bytes, RATIO_FLOOR_BYTES);
    assert_eq!(limits.max_retained_items, MAX_RETAINED_ITEMS);
    assert!(limits.max_total_bytes <= TOTAL_CEILING);
    Ok(())
}


const CENTRAL_SIGNATURE: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];


const CENTRAL_METHOD_OFFSET: usize = 10;


const CENTRAL_COMPRESSED_OFFSET: usize = 20;


const LOCAL_COMPRESSED_OFFSET: usize = 18;


/// Offset of the uncompressed size of the first local header, signature included.
const LOCAL_UNCOMPRESSED_OFFSET: usize = 22;


const EOCD_BYTES: usize = 22;


const EOCD_COUNT_AT: usize = 8;


const EOCD_SIZE_AT: usize = 12;


const EOCD_OFFSET_AT: usize = 16;


const LYING_SIZE: u32 = 0x7fff_ffff;


const UNKNOWN_METHOD: u16 = 99;


const ZIP_VERSION: u16 = 20;


const TOTAL_CEILING: u64 = 335_544_320;


const STRING_SLOT_OVERHEAD_BYTES: u64 = 20;


const STRINGS_PER_AFFECTED: u64 = 2;


const NO_EXTRA: usize = 0;


const SHORT_EXTRA: usize = 5;


const THREE_ENTRIES: usize = 3;


const THREE_ENTRIES_U64: u64 = 3;


const DIRECTORY_BODY: usize = 3;


const DESCRIPTOR_32: usize = 12;


const DESCRIPTOR_64: usize = 20;


const PADDING_BYTES: usize = 100_000;


const HEADER_CUT: usize = 14;


const NAME_CUT: usize = 33;


const GARBAGE: [u8; MAGIC_BYTES] = [CORRUPT_BYTE; MAGIC_BYTES];


fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}


fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}


fn patch(bytes: &mut [u8], at: usize, value: &[u8]) -> TestResult {
    bytes.get_mut(at..at + value.len()).ok_or("patch out of range")?.copy_from_slice(value);
    Ok(())
}


fn central_start(bytes: &[u8]) -> Result<usize, Box<dyn std::error::Error>> {
    Ok(bytes
        .windows(CENTRAL_SIGNATURE.len())
        .position(|window| window == CENTRAL_SIGNATURE)
        .ok_or("no central entry")?)
}


fn local(name: &[u8], extra: usize, flags: u16, method: u16, compressed: u32, body: &[u8]) -> Vec<u8> {
    let mut out = LOCAL_SIGNATURE.to_vec();
    put16(&mut out, ZIP_VERSION);
    put16(&mut out, flags);
    put16(&mut out, method);
    put16(&mut out, 0);
    put16(&mut out, 0);
    put32(&mut out, 0);
    put32(&mut out, compressed);
    put32(&mut out, 0);
    put16(&mut out, name.len() as u16);
    put16(&mut out, extra as u16);
    out.extend_from_slice(name);
    out.extend(std::iter::repeat_n(u8::MIN, extra));
    out.extend_from_slice(body);
    out
}


fn stored(name: &str, content: &str) -> Vec<u8> {
    local(name.as_bytes(), NO_EXTRA, 0, METHOD_STORED, content.len() as u32, content.as_bytes())
}


fn deflated(content: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content)?;
    Ok(encoder.finish()?)
}


fn deflated_entry(name: &str, content: &[u8], padding: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let data = [deflated(content)?, vec![u8::MIN; padding]].concat();
    Ok(local(name.as_bytes(), NO_EXTRA, 0, METHOD_DEFLATED, data.len() as u32, &data))
}


fn described_entry(name: &str, content: &[u8], descriptor: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let data = [deflated(content)?, descriptor.to_vec()].concat();
    Ok(local(name.as_bytes(), NO_EXTRA, DESCRIPTOR_FLAG, METHOD_DEFLATED, 0, &data))
}


fn sequential(parts: &[Vec<u8>], terminator: [u8; MAGIC_BYTES]) -> Vec<u8> {
    [parts.concat(), terminator.to_vec()].concat()
}


#[test]
fn archive_ends_at_the_first_directory_record() -> TestResult {
    [CENTRAL_SIGNATURE, EOCD_SIGNATURE, ZIP64_EOCD_SIGNATURE]
        .iter()
        .try_for_each(|terminator| -> TestResult {
            let bytes = sequential(&[stored("a.json", &record("A"))], *terminator);
            assert_eq!(load(&bytes, &default_limits())?.records.len(), 1);
            let empty = sequential(&[], *terminator);
            assert!(load(&empty, &default_limits())?.records.is_empty());
            let trailing = [bytes, GARBAGE.to_vec()].concat();
            assert_eq!(load(&trailing, &default_limits())?.records.len(), 1);
            Ok(())
        })
}


#[test]
fn only_local_headers_are_used_when_the_central_directory_disagrees() -> TestResult {
    let mut bytes = build_zip(&[("a.json", record("A").as_bytes())], CompressionMethod::Stored)?;
    let at = central_start(&bytes)?;
    patch(&mut bytes, at + CENTRAL_COMPRESSED_OFFSET, &LYING_SIZE.to_le_bytes())?;
    patch(&mut bytes, at + CENTRAL_METHOD_OFFSET, &UNKNOWN_METHOD.to_le_bytes())?;
    let eocd = bytes.len() - EOCD_BYTES;
    patch(&mut bytes, eocd + EOCD_COUNT_AT, &[u8::MAX; MAGIC_BYTES])?;
    patch(&mut bytes, eocd + EOCD_SIZE_AT, &[u8::MAX; MAGIC_BYTES])?;
    patch(&mut bytes, eocd + EOCD_OFFSET_AT, &[u8::MAX; MAGIC_BYTES])?;
    assert_eq!(load(&bytes, &default_limits())?.records.len(), 1);
    Ok(())
}


#[test]
fn truncated_archives_are_refused() -> TestResult {
    let no_end = [stored("a.json", &record("A"))].concat();
    assert!(matches!(load(&no_end, &default_limits()), Err(FeedError::Truncated)));
    let with_extra = local(b"a.json", SHORT_EXTRA, 0, METHOD_STORED, 0, b"");
    let whole = stored("a.json", &record("A"));
    let cuts = [
        whole.get(..MAGIC_BYTES - 1).ok_or("short")?,
        whole.get(..HEADER_CUT).ok_or("short")?,
        whole.get(..NAME_CUT).ok_or("short")?,
        whole.get(..whole.len() - 1).ok_or("short")?,
        with_extra.get(..with_extra.len() - 1).ok_or("short")?,
    ];
    cuts.iter().try_for_each(|cut| -> TestResult {
        let outcome = load(cut, &default_limits());
        assert!(matches!(outcome, Err(FeedError::Truncated)), "{outcome:?}");
        Ok(())
    })?;
    assert!(matches!(parse_local(b"short"), Err(FeedError::Truncated)));
    let mut input: &[u8] = b"abc";
    assert_eq!(take_bytes(&mut input, 1)?, b"a");
    assert!(matches!(take_bytes(&mut input, MAGIC_BYTES), Err(FeedError::Truncated)));
    Ok(())
}


#[test]
fn unexpected_record_is_refused() -> TestResult {
    let first = sequential(&[], GARBAGE);
    assert!(matches!(load(&first, &default_limits()), Err(FeedError::BadHeader)));
    let later = sequential(&[stored("a.json", &record("A"))], GARBAGE);
    assert!(matches!(load(&later, &default_limits()), Err(FeedError::BadHeader)));
    Ok(())
}


#[test]
fn entries_are_counted_while_reading() -> TestResult {
    let three = sequential(
        &[
            stored("a.json", &record("A")),
            stored("b.json", &record("B")),
            stored("c.json", &record("C")),
        ],
        CENTRAL_SIGNATURE,
    );
    let capped = FeedLimits {
        max_entries: THREE_ENTRIES - 1,
        ..default_limits()
    };
    let outcome = load(&three, &capped);
    assert!(
        matches!(
            outcome,
            Err(FeedError::TooManyEntries {
                count: THREE_ENTRIES_U64,
                ..
            })
        ),
        "{outcome:?}"
    );
    let exact = FeedLimits {
        max_entries: THREE_ENTRIES,
        ..default_limits()
    };
    assert_eq!(load(&three, &exact)?.records.len(), THREE_ENTRIES);
    let none = FeedLimits {
        max_entries: 0,
        ..default_limits()
    };
    assert!(load(&sequential(&[], CENTRAL_SIGNATURE), &none)?.records.is_empty());
    let directories = sequential(&[stored("a/", ""), stored("b/", "")], CENTRAL_SIGNATURE);
    let one = FeedLimits {
        max_entries: 1,
        ..default_limits()
    };
    assert!(matches!(load(&directories, &one), Err(FeedError::TooManyEntries { .. })));
    Ok(())
}


#[test]
fn a_directory_entry_with_data_is_refused_and_an_empty_one_accepted() -> TestResult {
    let body = "x".repeat(DIRECTORY_BODY);
    let padded = sequential(&[stored("pad/", &body), stored("a.json", &record("A"))], CENTRAL_SIGNATURE);
    assert!(matches!(load(&padded, &default_limits()), Err(FeedError::DirectoryEntryWithData { name }) if name == "pad/"));
    let mut uncompressed_only = sequential(&[stored("pad/", ""), stored("a.json", &record("A"))], CENTRAL_SIGNATURE);
    patch(&mut uncompressed_only, LOCAL_UNCOMPRESSED_OFFSET, &[1, 0, 0, 0])?;
    assert!(matches!(
        load(&uncompressed_only, &default_limits()),
        Err(FeedError::DirectoryEntryWithData { .. })
    ));
    let empty = sequential(&[stored("d/", ""), stored("a.json", &record("A"))], CENTRAL_SIGNATURE);
    assert_eq!(load(&empty, &default_limits())?.records.len(), 1);
    Ok(())
}


#[test]
fn local_sizes_are_not_trusted() -> TestResult {
    let lying_stored = local(b"a.json", NO_EXTRA, 0, METHOD_STORED, LYING_SIZE, b"{}");
    assert!(matches!(
        load(&sequential(&[lying_stored], CENTRAL_SIGNATURE), &default_limits()),
        Err(FeedError::Truncated)
    ));
    let lying_deflate = local(b"a.json", NO_EXTRA, 0, METHOD_DEFLATED, LYING_SIZE, b"{}");
    assert!(matches!(
        load(&sequential(&[lying_deflate], CENTRAL_SIGNATURE), &default_limits()),
        Err(FeedError::Truncated)
    ));
    let padded = format!(
        r#"{{"id":"A","affected":[{{"package":{{"ecosystem":"Debian:12","name":"p"}}}}],"aliases":[{}]}}"#,
        vec![r#""abcdef""#; RECORD_BYTES].join(",")
    );
    let mut short = build_zip(&[("a.json", padded.as_bytes())], CompressionMethod::Deflated)?;
    patch(&mut short, LOCAL_COMPRESSED_OFFSET, &1u32.to_le_bytes())?;
    let outcome = load(&short, &default_limits());
    assert!(matches!(outcome, Err(FeedError::Io(_))), "{outcome:?}");
    let zeros = vec![b' '; ZERO_BYTES];
    let hidden = sequential(&[deflated_entry("a.json", &zeros, PADDING_BYTES)?], CENTRAL_SIGNATURE);
    let limits = FeedLimits {
        ratio_floor_bytes: SMALL_FLOOR,
        max_ratio: SMALL_RATIO,
        ..default_limits()
    };
    let ratio = load(&hidden, &limits);
    assert!(matches!(ratio, Err(FeedError::RatioExceeded { .. })), "{ratio:?}");
    Ok(())
}


#[test]
fn entry_size_is_bounded_while_inflating_and_while_copying() -> TestResult {
    let zeros = vec![b' '; ZERO_BYTES];
    let limits = FeedLimits {
        max_entry_bytes: SMALL_ENTRY,
        ..default_limits()
    };
    let inflated = sequential(&[deflated_entry("a.json", &zeros, 0)?], CENTRAL_SIGNATURE);
    assert!(matches!(load(&inflated, &limits), Err(FeedError::EntryTooLarge { .. })));
    let copied = sequential(&[stored("a.json", &record("A-long-identifier"))], CENTRAL_SIGNATURE);
    assert!(matches!(load(&copied, &limits), Err(FeedError::EntryTooLarge { .. })));
    Ok(())
}


#[test]
fn data_descriptors_are_skipped_in_every_form() -> TestResult {
    let signed_32 = [DESCRIPTOR_SIGNATURE.to_vec(), vec![u8::MIN; DESCRIPTOR_32]].concat();
    let unsigned_32 = vec![u8::MIN; DESCRIPTOR_32];
    let signed_64 = [DESCRIPTOR_SIGNATURE.to_vec(), vec![u8::MIN; DESCRIPTOR_64]].concat();
    let unsigned_64 = vec![u8::MIN; DESCRIPTOR_64];
    [signed_32, unsigned_32, signed_64, unsigned_64]
        .iter()
        .try_for_each(|descriptor| -> TestResult {
            let first = described_entry("a.json", record("A").as_bytes(), descriptor)?;
            let second = described_entry("b.json", record("B").as_bytes(), descriptor)?;
            let bytes = sequential(&[first, second, stored("c.json", &record("C"))], CENTRAL_SIGNATURE);
            let ids: Vec<String> = load(&bytes, &default_limits())?
                .records
                .into_iter()
                .map(|loaded| loaded.record.id)
                .collect();
            assert_eq!(ids, vec!["A", "B", "C"]);
            Ok(())
        })
}


#[test]
fn data_descriptor_entries_share_the_running_bounds() -> TestResult {
    let zeros = vec![b' '; ZERO_BYTES];
    let descriptor = vec![u8::MIN; DESCRIPTOR_32];
    let ratio = FeedLimits {
        ratio_floor_bytes: SMALL_FLOOR,
        max_ratio: SMALL_RATIO,
        ..default_limits()
    };
    let bomb = sequential(&[described_entry("a.json", &zeros, &descriptor)?], CENTRAL_SIGNATURE);
    assert!(matches!(load(&bomb, &ratio), Err(FeedError::RatioExceeded { .. })));
    let entry = FeedLimits {
        max_entry_bytes: SMALL_ENTRY,
        ..default_limits()
    };
    let outcome = load(&bomb, &entry);
    assert!(matches!(outcome, Err(FeedError::EntryTooLarge { .. })), "{outcome:?}");
    let content = record("A");
    let two = sequential(
        &[
            described_entry("a.json", content.as_bytes(), &descriptor)?,
            described_entry("b.json", content.as_bytes(), &descriptor)?,
        ],
        CENTRAL_SIGNATURE,
    );
    let total = FeedLimits {
        max_total_bytes: kept_bytes(&content)?,
        ..default_limits()
    };
    assert!(matches!(load(&two, &total), Err(FeedError::TotalTooLarge { .. })));
    let entries = FeedLimits {
        max_entries: 1,
        ..default_limits()
    };
    assert!(matches!(load(&two, &entries), Err(FeedError::TooManyEntries { .. })));
    Ok(())
}


#[test]
fn malformed_descriptors_are_refused() -> TestResult {
    let garbage = described_entry("a.json", record("A").as_bytes(), &[1; DESCRIPTOR_32 + 1])?;
    let outcome = load(&sequential(&[garbage], CENTRAL_SIGNATURE), &default_limits());
    assert!(matches!(outcome, Err(FeedError::BadDescriptor)), "{outcome:?}");
    let cut = described_entry("a.json", record("A").as_bytes(), &[])?;
    assert!(matches!(load(&cut, &default_limits()), Err(FeedError::BadDescriptor)));
    Ok(())
}


#[test]
fn unsupported_entries_are_refused() -> TestResult {
    let stored_with_descriptor = local(b"a.json", NO_EXTRA, DESCRIPTOR_FLAG, METHOD_STORED, 0, b"");
    let unknown = local(b"a.json", NO_EXTRA, 0, UNKNOWN_METHOD, 0, b"");
    let encrypted = local(b"a.json", NO_EXTRA, ENCRYPTED_FLAG, METHOD_STORED, 0, b"");
    [stored_with_descriptor, unknown, encrypted].iter().try_for_each(|entry| -> TestResult {
        let outcome = load(&sequential(std::slice::from_ref(entry), CENTRAL_SIGNATURE), &default_limits());
        assert!(matches!(outcome, Err(FeedError::UnsupportedMethod { .. })), "{outcome:?}");
        Ok(())
    })
}


#[test]
fn read_and_format_failures_are_reported() -> TestResult {
    assert!(matches!(
        load_feed_reader(Failing, &open_settings(), &default_limits(), &everyone()),
        Err(FeedError::Io(_))
    ));
    assert!(matches!(
        load_feed(Path::new("/nonexistent/all.zip"), &open_settings(), &default_limits(), &everyone()),
        Err(FeedError::Io(_))
    ));
    assert!(matches!(load(b"not a zip", &default_limits()), Err(FeedError::BadHeader)));
    let padded = format!(
        r#"{{"id":"A","affected":[{{"package":{{"ecosystem":"Debian:12","name":"p"}}}}],"aliases":[{}]}}"#,
        vec![r#""abcdef""#; RECORD_BYTES].join(",")
    );
    let mut data = build_zip(&[("a.json", padded.as_bytes())], CompressionMethod::Deflated)?;
    data.iter_mut()
        .skip(LOCAL_HEADER_BYTES + "a.json".len())
        .take(CORRUPT_SPAN)
        .for_each(|byte| *byte = CORRUPT_BYTE);
    let outcome = load(&data, &default_limits());
    assert!(matches!(outcome, Err(FeedError::Io(_))), "{outcome:?}");
    Ok(())
}


#[test]
fn retained_elements_are_capped() -> TestResult {
    let content = r#"{"id":"A","affected":[{"package":{"ecosystem":"Debian","name":"p"},"versions":["1","2"],
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3"}]}]}]}"#;
    let bytes = build_zip(
        &[("a.json", content.as_bytes()), ("b.json", content.as_bytes())],
        CompressionMethod::Stored,
    )?;
    let report = load(
        &bytes,
        &FeedLimits {
            max_retained_items: RETAINED_PAIR,
            ..default_limits()
        },
    )?;
    assert_eq!(report.retained_items, RETAINED_PAIR);
    assert_eq!(retained_items(&report.records.first().ok_or("no record")?.record), RETAINED_ONE);
    let outcome = load(
        &bytes,
        &FeedLimits {
            max_retained_items: RETAINED_ONE,
            ..default_limits()
        },
    );
    assert!(matches!(outcome, Err(FeedError::TooManyRetained { .. })), "{outcome:?}");
    Ok(())
}


const RETAINED_ONE: u64 = 6;


const RETAINED_PAIR: u64 = 12;


#[test]
fn aliases_and_empty_entries_count_as_retained() -> TestResult {
    let aliases = r#"{"id":"A","aliases":["a","b","c"],"affected":[{"package":{"ecosystem":"Debian","name":"p"}}]}"#;
    let empty = r#"{"id":"B","affected":[{"package":{"ecosystem":"Debian","name":"p"},"ranges":[{"type":"ECOSYSTEM"},{"type":"GIT"}]}]}"#;
    let bytes = build_zip(&[("a.json", aliases.as_bytes()), ("b.json", empty.as_bytes())], CompressionMethod::Stored)?;
    let report = load(
        &bytes,
        &FeedLimits {
            max_retained_items: ALIAS_ITEMS + EMPTY_ITEMS,
            ..default_limits()
        },
    )?;
    assert_eq!(report.retained_items, ALIAS_ITEMS + EMPTY_ITEMS);
    let outcome = load(
        &bytes,
        &FeedLimits {
            max_retained_items: ALIAS_ITEMS + EMPTY_ITEMS - 1,
            ..default_limits()
        },
    );
    assert!(matches!(outcome, Err(FeedError::TooManyRetained { .. })), "{outcome:?}");
    let only_aliases = build_zip(&[("a.json", aliases.as_bytes())], CompressionMethod::Stored)?;
    let aliased = load(
        &only_aliases,
        &FeedLimits {
            max_retained_items: ALIAS_ITEMS - 1,
            ..default_limits()
        },
    );
    assert!(matches!(aliased, Err(FeedError::TooManyRetained { .. })), "{aliased:?}");
    Ok(())
}


const ALIAS_ITEMS: u64 = 4;


const EMPTY_ITEMS: u64 = 3;


const OTHER_RELEASE_VERSIONS: usize = 50;


const ECOSYSTEM_CAP: u64 = 10;


const SELECTED_ITEMS: u64 = 8;


const SMALL_ITEMS: u64 = 2;


const FOUR_RECORDS: usize = 4;


const TWO_VERSIONS: usize = 2;


const THREE_VERSIONS: usize = 3;


const REAL_DEBIAN_11_AND_12_ITEMS: u64 = 4_011_996;


fn affected_json(ecosystem: &str, versions: usize) -> String {
    let listed: Vec<String> = (0..versions).map(|index| format!("\"1.{index}\"")).collect();
    format!(
        r#"{{"package":{{"ecosystem":"{ecosystem}","name":"p"}},"versions":[{}]}}"#,
        listed.join(",")
    )
}


fn ecosystem_record(id: &str, entries: &[(&str, usize)]) -> String {
    let affected: Vec<String> = entries.iter().map(|(ecosystem, versions)| affected_json(ecosystem, *versions)).collect();
    format!(r#"{{"id":"{id}","affected":[{}]}}"#, affected.join(","))
}


fn selecting(bytes: &[u8], ecosystems: &[&str]) -> FeedSettings {
    FeedSettings {
        ecosystems: ecosystems.iter().map(|name| (*name).to_owned()).collect(),
        ..settings_for(bytes)
    }
}


#[test]
fn only_the_selected_ecosystems_are_kept_and_the_rest_is_counted() -> TestResult {
    let twelve = ecosystem_record("DSA-12", &[("Debian:12", 1)]);
    let eleven = ecosystem_record("DSA-11", &[("Debian:11", 1)]);
    let both = ecosystem_record("DSA-BOTH", &[("Debian:11", TWO_VERSIONS), ("Debian:12", THREE_VERSIONS)]);
    let bare = ecosystem_record("DSA-BARE", &[("Debian", 1)]);
    let bytes = build_zip(
        &[
            ("a.json", twelve.as_bytes()),
            ("b.json", eleven.as_bytes()),
            ("c.json", both.as_bytes()),
            ("d.json", bare.as_bytes()),
        ],
        CompressionMethod::Deflated,
    )?;
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &default_limits(), &everyone())?;
    let ids: Vec<&str> = report.records.iter().map(|loaded| loaded.record.id.as_str()).collect();
    assert_eq!(ids, vec!["DSA-12", "DSA-BOTH", "DSA-BARE"]);
    assert_eq!(report.dropped_by_ecosystem, 1);
    let mixed = &report.records.get(1).ok_or("no mixed record")?.record;
    assert_eq!(mixed.affected.len(), 1);
    assert_eq!(mixed.affected.first().ok_or("no entry")?.package.ecosystem, "Debian:12");
    assert_eq!(report.retained_items, SELECTED_ITEMS);
    let all = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &[]), &default_limits(), &everyone())?;
    assert_eq!((all.records.len(), all.dropped_by_ecosystem), (FOUR_RECORDS, 0));
    Ok(())
}


#[test]
fn the_ecosystem_selection_applies_before_the_retained_cap() -> TestResult {
    let small = ecosystem_record("DSA-12", &[("Debian:12", 1)]);
    let big = ecosystem_record("DSA-11", &[("Debian:11", OTHER_RELEASE_VERSIONS)]);
    let bytes = build_zip(&[("a.json", small.as_bytes()), ("b.json", big.as_bytes())], CompressionMethod::Deflated)?;
    let limits = FeedLimits {
        max_retained_items: ECOSYSTEM_CAP,
        ..default_limits()
    };
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &limits, &everyone())?;
    assert_eq!(
        (report.records.len(), report.dropped_by_ecosystem, report.retained_items),
        (1, 1, SMALL_ITEMS)
    );
    let unselected = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &[]), &limits, &everyone());
    assert!(matches!(unselected, Err(FeedError::TooManyRetained { .. })), "{unselected:?}");
    let both = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12", "Debian:11"]), &limits, &everyone());
    assert!(matches!(both, Err(FeedError::TooManyRetained { .. })), "{both:?}");
    Ok(())
}


#[test]
fn a_release_names_itself_and_the_bare_family_only() -> TestResult {
    let selected = vec!["Debian:12".to_owned()];
    assert!(ecosystem_selected(&selected, "Debian:12"));
    assert!(ecosystem_selected(&selected, "Debian"));
    assert!(!ecosystem_selected(&selected, "Debian:11"));
    assert!(!ecosystem_selected(&selected, "Debian:123"));
    assert!(!ecosystem_selected(&selected, "Ubuntu:12"));
    assert!(!ecosystem_selected(&[], "Debian:12"));
    Ok(())
}


#[test]
fn the_default_retained_cap_admits_two_real_debian_releases() -> TestResult {
    assert!(default_limits().max_retained_items >= REAL_DEBIAN_11_AND_12_ITEMS);
    Ok(())
}


const SLACK_ENTRIES: usize = 5;


const SLACK_VERSIONS: usize = 50;


fn slack_record() -> String {
    let versions = (0..SLACK_VERSIONS).map(|index| format!("\"1.{index}\"")).collect::<Vec<_>>().join(",");
    let ranges = r#"[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1"},{"introduced":"2"}]},{"type":"ECOSYSTEM","events":[]},{"type":"ECOSYSTEM","events":[]}]"#;
    let entry = format!(r#"{{"package":{{"ecosystem":"Debian:12","name":"p"}},"versions":[{versions}],"ranges":{ranges}}}"#);
    let other = affected_json("Debian:11", 1);
    let entries = vec![entry; SLACK_ENTRIES].join(",");
    format!(r#"{{"id":"DSA-SLACK","aliases":["A","B","C"],"upstream":["U","V","W"],"affected":[{entries},{other},{other},{other}]}}"#)
}


#[test]
fn a_kept_record_holds_no_growth_slack() -> TestResult {
    let record = slack_record();
    let bytes = build_zip(&[("a.json", record.as_bytes())], CompressionMethod::Deflated)?;
    let loaded = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &default_limits(), &everyone())?;
    let kept = &loaded.records.first().ok_or("no record")?.record;
    assert_eq!(kept.affected.len(), SLACK_ENTRIES);
    assert_eq!(kept.affected.capacity(), kept.affected.len());
    assert_eq!(
        (kept.aliases.capacity(), kept.upstream.capacity()),
        (kept.aliases.len(), kept.upstream.len())
    );
    kept.affected.iter().for_each(|entry| {
        assert_eq!(entry.versions.capacity(), entry.versions.len());
        assert_eq!(entry.ranges.capacity(), entry.ranges.len());
        entry
            .ranges
            .iter()
            .for_each(|range| assert_eq!(range.events.capacity(), range.events.len()));
    });
    let unselected = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &[]), &default_limits(), &everyone())?;
    let whole = &unselected.records.first().ok_or("no record")?.record;
    assert_eq!(whole.affected.capacity(), whole.affected.len());
    Ok(())
}


#[test]
fn a_selected_name_that_matches_no_entry_is_reported() -> TestResult {
    let twelve = ecosystem_record("DSA-12", &[("Debian:12", 1)]);
    let bare = ecosystem_record("DSA-BARE", &[("Debian", 1)]);
    let bytes = build_zip(&[("a.json", twelve.as_bytes()), ("b.json", bare.as_bytes())], CompressionMethod::Deflated)?;
    let names = ["Debian:12", "debian:12", "Debian:12 ", "Debian:11", "Debian"];
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &names), &default_limits(), &everyone())?;
    assert_eq!(report.unmatched_ecosystems, ["debian:12", "Debian:12 ", "Debian:11"]);
    let all_found = load_feed_reader(
        bytes.as_slice(),
        &selecting(&bytes, &["Debian:12", "Debian"]),
        &default_limits(),
        &everyone(),
    )?;
    assert!(all_found.unmatched_ecosystems.is_empty());
    let nothing_selected = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &[]), &default_limits(), &everyone())?;
    assert!(nothing_selected.unmatched_ecosystems.is_empty());
    Ok(())
}


#[test]
fn the_retained_cap_fits_the_feed_memory_budget() -> TestResult {
    let limits = default_limits();
    let sets = limits.max_retained_items * WORST_ITEM_FIXED_BYTES + MAX_RECORDS as u64 * WORST_RECORD_FIXED_BYTES + limits.max_total_bytes;
    let names = FLEET_SETS_ALIVE * MAX_FLEET_NAMES as u64 * WORST_PAIR_BYTES;
    let peak = FEED_SETS_ALIVE * sets + limits.max_entry_bytes * ENTRY_TRANSIENT_FACTOR + names;
    assert!(peak <= MAX_FEED_MEMORY_BYTES, "{peak}");
    assert_eq!(limits.max_total_bytes, MAX_TOTAL_BYTES);
    assert!(limits.max_retained_items >= REAL_DEBIAN_11_AND_12_ITEMS);
    assert_eq!(limits.max_retained_items, MAX_RETAINED_ITEMS);
    Ok(())
}


#[test]
fn the_worst_pair_covers_its_two_strings_and_their_slots() -> TestResult {
    let string = std::mem::size_of::<String>() as u64;
    assert!(WORST_PAIR_BYTES >= STRINGS_PER_PAIR * (string + MAX_FIELD_BYTES as u64 + STRING_SLOT_OVERHEAD_BYTES));
    Ok(())
}


#[test]
fn the_worst_item_covers_its_struct_and_string_slots() -> TestResult {
    let affected = std::mem::size_of::<Affected>() as u64;
    assert!(WORST_ITEM_FIXED_BYTES >= affected + STRINGS_PER_AFFECTED * STRING_SLOT_OVERHEAD_BYTES);
    assert!(WORST_RECORD_FIXED_BYTES >= std::mem::size_of::<OsvRecord>() as u64 + STRING_SLOT_OVERHEAD_BYTES);
    Ok(())
}


fn unselected_beside_selected() -> Result<(Vec<u8>, u64, u64), types::TestError> {
    let selected = ecosystem_record("DSA-12", &[("Debian:12", THREE_VERSIONS)]);
    let other = ecosystem_record("DSA-11", &[("Debian:11", THREE_VERSIONS)]);
    let mut files: Vec<(String, &[u8])> = vec![("selected.json".to_owned(), selected.as_bytes())];
    files.extend((0..UNSELECTED_ENTRIES).map(|index| (format!("other{index}.json"), other.as_bytes())));
    let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(name, content)| (name.as_str(), *content)).collect();
    Ok((
        build_zip(&borrowed, CompressionMethod::Deflated)?,
        selected.len() as u64,
        other.len() as u64,
    ))
}


#[test]
fn unselected_entries_are_not_charged_to_the_retained_total() -> TestResult {
    let (bytes, selected, other) = unselected_beside_selected()?;
    let limits = FeedLimits {
        max_total_bytes: selected,
        ..default_limits()
    };
    assert!(other * UNSELECTED_ENTRIES as u64 > limits.max_total_bytes);
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &limits, &everyone())?;
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.dropped_by_ecosystem, UNSELECTED_ENTRIES);
    Ok(())
}


#[test]
fn a_selected_entry_after_unselected_ones_is_charged_only_its_own_bytes() -> TestResult {
    let selected = ecosystem_record("DSA-12", &[("Debian:12", THREE_VERSIONS)]);
    let other = ecosystem_record("DSA-11", &[("Debian:11", THREE_VERSIONS)]);
    let mut files: Vec<(String, &[u8])> = (0..UNSELECTED_ENTRIES)
        .map(|index| (format!("other{index}.json"), other.as_bytes()))
        .collect();
    files.push(("selected.json".to_owned(), selected.as_bytes()));
    let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(name, content)| (name.as_str(), *content)).collect();
    let bytes = build_zip(&borrowed, CompressionMethod::Deflated)?;
    let limits = FeedLimits {
        max_total_bytes: kept_bytes(&selected)?,
        ..default_limits()
    };
    assert!(other.len() as u64 * UNSELECTED_ENTRIES as u64 + selected.len() as u64 > limits.max_total_bytes);
    let report = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &limits, &everyone())?;
    assert_eq!(report.records.len(), 1);
    assert_eq!(report.dropped_by_ecosystem, UNSELECTED_ENTRIES);
    Ok(())
}


#[test]
fn selected_entries_over_the_retained_total_are_refused_by_name() -> TestResult {
    let (bytes, _, _) = unselected_beside_selected()?;
    let kept = kept_bytes(&ecosystem_record("DSA-12", &[("Debian:12", THREE_VERSIONS)]))?;
    let limits = FeedLimits {
        max_total_bytes: kept - 1,
        ..default_limits()
    };
    let outcome = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &limits, &everyone());
    assert!(matches!(outcome, Err(FeedError::TotalTooLarge { .. })), "{outcome:?}");
    Ok(())
}


#[test]
fn the_archive_wide_inflated_bound_is_refused_by_name() -> TestResult {
    let (bytes, selected, other) = unselected_beside_selected()?;
    let all = selected + other * UNSELECTED_ENTRIES as u64;
    let exact = FeedLimits {
        max_inflated_bytes: all,
        ..default_limits()
    };
    assert!(load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &exact, &everyone()).is_ok());
    let under = FeedLimits {
        max_inflated_bytes: all - 1,
        ..default_limits()
    };
    let outcome = load_feed_reader(bytes.as_slice(), &selecting(&bytes, &["Debian:12"]), &under, &everyone());
    assert!(matches!(outcome, Err(FeedError::InflatedTooLarge { .. })), "{outcome:?}");
    Ok(())
}


const TRAILING_BYTES: usize = 100_000;


const EIGHT_MIB: usize = 8_388_608;


const HUGE_RATIO: u64 = u64::MAX / 2;


const EXTRA_BAD_ENTRIES: usize = 2;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
struct Capture {
    bytes: Arc<Mutex<Vec<u8>>>,
}


impl Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.bytes
            .lock()
            .map_err(|_poisoned| std::io::Error::other("poisoned"))?
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


struct Counting<'a> {
    data: &'a [u8],
    read: Arc<AtomicU64>,
}


impl Read for Counting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.data.read(buffer)?;
        self.read.fetch_add(count as u64, Ordering::SeqCst);
        Ok(count)
    }
}


struct FailAfter {
    data: Vec<u8>,
    at: usize,
}


impl Read for FailAfter {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let rest = self.data.get(self.at..).ok_or_else(|| std::io::Error::other("injected"))?;
        if rest.is_empty() {
            Err(std::io::Error::other("injected"))
        } else {
            let count = rest.len().min(buffer.len());
            let head = rest.get(..count).ok_or_else(|| std::io::Error::other("short"))?;
            buffer
                .get_mut(..count)
                .ok_or_else(|| std::io::Error::other("short"))?
                .copy_from_slice(head);
            self.at += count;
            Ok(count)
        }
    }
}


fn captured_load(bytes: &[u8], settings: &FeedSettings) -> (Result<vuln_match::model::FeedReport, FeedError>, String) {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(move || writer.clone()).with_ansi(false).finish());
    let outcome = with_default(&dispatch, || load_feed_reader(bytes, settings, &default_limits(), &everyone()));
    let text = String::from_utf8_lossy(&capture.bytes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)).into_owned();
    (outcome, text)
}


fn wrong_digest(bytes: &[u8]) -> FeedSettings {
    FeedSettings {
        sha256: "0".repeat(SHA256_HEX_CHARS),
        ..settings_for(bytes)
    }
}


const SHA256_HEX_CHARS: usize = 64;


const STRINGS_PER_PAIR: u64 = 2;


const SIGNATURE_PREFIX: usize = 2;


#[test]
fn a_digest_that_differs_publishes_nothing_and_names_no_entry() -> TestResult {
    let good = record("GHSA-1");
    let bytes = sequential(&[stored("a.json", &good), stored("secret-name.json", "not json")], CENTRAL_SIGNATURE);
    let (matching, matching_log) = captured_load(&bytes, &settings_for(&bytes));
    assert_eq!(matching?.bad_entries, 1);
    assert!(matching_log.contains("secret-name.json"), "{matching_log}");
    let (mismatching, mismatching_log) = captured_load(&bytes, &wrong_digest(&bytes));
    assert!(matches!(mismatching, Err(FeedError::ChecksumMismatch { .. })), "{mismatching:?}");
    assert!(!mismatching_log.contains("secret-name.json"), "{mismatching_log}");
    Ok(())
}


#[test]
fn only_the_first_bad_entries_are_named() -> TestResult {
    let parts: Vec<Vec<u8>> = (0..MAX_REPORTED_BAD_ENTRIES + EXTRA_BAD_ENTRIES)
        .map(|index| stored(&format!("bad{index}.json"), "not json"))
        .collect();
    let bytes = sequential(&parts, CENTRAL_SIGNATURE);
    let report = load(&bytes, &default_limits())?;
    assert_eq!(report.bad_entries, MAX_REPORTED_BAD_ENTRIES + EXTRA_BAD_ENTRIES);
    assert_eq!(report.bad_entry_names.len(), MAX_REPORTED_BAD_ENTRIES);
    assert_eq!(report.bad_entry_names.first().map(String::as_str), Some("bad0.json"));
    Ok(())
}


#[test]
fn bytes_after_the_last_entry_are_part_of_the_digest() -> TestResult {
    let archive = sequential(&[stored("a.json", &record("A"))], EOCD_SIGNATURE);
    let padded = [archive.clone(), vec![b'x'; TRAILING_BYTES]].concat();
    let outcome = load_feed_reader(padded.as_slice(), &settings_for(&archive), &default_limits(), &everyone());
    assert!(matches!(outcome, Err(FeedError::ChecksumMismatch { .. })), "{outcome:?}");
    assert_eq!(load(&padded, &default_limits())?.records.len(), 1);
    Ok(())
}


#[test]
fn a_tampered_archive_reports_the_checksum_before_any_other_error() -> TestResult {
    let big = stored("a.json", &record("GHSA-LONGER-THAN-THE-LIMIT"));
    let bytes = sequential(&[big], CENTRAL_SIGNATURE);
    let tight = FeedLimits {
        max_entry_bytes: SMALL_ENTRY,
        ..default_limits()
    };
    let honest = load_feed_reader(bytes.as_slice(), &settings_for(&bytes), &tight, &everyone());
    assert!(matches!(honest, Err(FeedError::EntryTooLarge { .. })), "{honest:?}");
    let tampered = load_feed_reader(bytes.as_slice(), &wrong_digest(&bytes), &tight, &everyone());
    assert!(matches!(tampered, Err(FeedError::ChecksumMismatch { .. })), "{tampered:?}");
    let garbage = [GARBAGE.to_vec(), vec![b'z'; TRAILING_BYTES]].concat();
    let header = load_feed_reader(garbage.as_slice(), &wrong_digest(&garbage), &default_limits(), &everyone());
    assert!(matches!(header, Err(FeedError::ChecksumMismatch { .. })), "{header:?}");
    Ok(())
}


fn stored_of_size(size: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let head = r#"{"id":"A","affected":[{"package":{"ecosystem":"Debian:12","name":"p"}}],"summary":""#;
    let tail = r#""}"#;
    let filler = size.checked_sub(head.len() + tail.len()).ok_or("too small")?;
    let content = format!("{head}{}{tail}", "x".repeat(filler));
    assert_eq!(content.len(), size);
    Ok(sequential(&[stored("a.json", &content)], CENTRAL_SIGNATURE))
}


#[test]
fn an_entry_of_the_record_cap_is_read_and_one_byte_more_is_refused() -> TestResult {
    assert_eq!(MAX_RECORD_BYTES, EIGHT_MIB);
    assert_eq!(MAX_ENTRY_BYTES, MAX_RECORD_BYTES as u64);
    let at_cap = stored_of_size(MAX_RECORD_BYTES)?;
    assert_eq!(load(&at_cap, &default_limits())?.records.len(), 1);
    let over = stored_of_size(MAX_RECORD_BYTES + 1)?;
    let outcome = load(&over, &default_limits());
    assert!(
        matches!(&outcome, Err(FeedError::EntryTooLarge { name, max }) if name == "a.json" && *max == MAX_ENTRY_BYTES),
        "{outcome:?}"
    );
    let deflated_over = sequential(&[deflated_entry("a.json", &vec![b' '; MAX_RECORD_BYTES + 1], 0)?], CENTRAL_SIGNATURE);
    let wide = FeedLimits {
        max_ratio: HUGE_RATIO,
        ..default_limits()
    };
    assert!(matches!(load(&deflated_over, &wide), Err(FeedError::EntryTooLarge { .. })));
    Ok(())
}


#[test]
fn a_stop_before_an_entry_ends_the_load_without_reading() -> TestResult {
    let bytes = sequential(&[stored("a.json", &record("A"))], CENTRAL_SIGNATURE);
    let padded = [bytes.clone(), vec![b'x'; TRAILING_BYTES]].concat();
    let (sender, receiver) = tokio::sync::watch::channel(false);
    let read = Arc::new(AtomicU64::new(0));
    let mut source = Counting {
        data: &padded,
        read: read.clone(),
    };
    sender.send(true)?;
    let outcome = load_feed_stream(&mut source, &settings_for(&padded), &default_limits(), &receiver, &everyone());
    assert!(matches!(outcome, Err(FeedError::Stopped)), "{outcome:?}");
    assert_eq!(read.load(Ordering::SeqCst), 0);
    let idle = load_feed_stream(
        &mut padded.as_slice(),
        &settings_for(&padded),
        &default_limits(),
        &idle_probe(),
        &everyone(),
    )?;
    assert_eq!(idle.records.len(), 1);
    Ok(())
}


#[test]
fn a_source_that_fails_inside_a_descriptor_is_an_io_error() -> TestResult {
    let entry = described_entry("a.json", record("A").as_bytes(), &[1; DESCRIPTOR_32])?;
    let cut_at = entry.len() - DESCRIPTOR_32 + SIGNATURE_PREFIX;
    let outcome = load_feed_reader(FailAfter { data: entry, at: 0 }, &open_settings(), &default_limits(), &everyone());
    assert!(matches!(outcome, Err(FeedError::Io(_))), "{outcome:?}");
    let cut = described_entry("a.json", record("A").as_bytes(), &[1; DESCRIPTOR_32])?;
    let failing = FailAfter {
        data: cut.get(..cut_at).ok_or("cut")?.to_vec(),
        at: 0,
    };
    let after_cut = load_feed_reader(failing, &open_settings(), &default_limits(), &everyone());
    assert!(matches!(after_cut, Err(FeedError::Io(_))), "{after_cut:?}");
    Ok(())
}


#[test]
fn a_deflate_stream_cut_by_the_end_of_the_archive_is_truncated() -> TestResult {
    let content = format!(
        r#"{{"id":"A","affected":[{{"package":{{"ecosystem":"Debian:12","name":"p"}}}}],"aliases":[{}]}}"#,
        vec![r#""abcdef""#; RECORD_BYTES].join(",")
    );
    let plain = deflated_entry("a.json", content.as_bytes(), 0)?;
    let described = described_entry("a.json", content.as_bytes(), &[])?;
    [plain, described].iter().try_for_each(|entry| -> TestResult {
        let cut = entry.get(..entry.len() - 1).ok_or("cut")?;
        let outcome = load(cut, &default_limits());
        assert!(matches!(outcome, Err(FeedError::Truncated)), "{outcome:?}");
        Ok(())
    })
}
