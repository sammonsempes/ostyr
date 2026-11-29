#![cfg(target_os = "linux")]


#[path = "common/capture.rs"]
mod capture;
#[path = "common/types.rs"]
mod types;


use capture::{Capture, ANCHOR};
use chrono::{DateTime, Duration, Utc};
use core_audit::log::{append, genesis_log};
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use oncall::error::OncallError;
use oncall::limits::{MAX_PATH_LEN, MAX_SILENCES, MAX_SILENCE_SECONDS, MAX_SILENCE_TENANTS};
use oncall::model::{MatchKind, Matcher, Silence, SilenceFile};
use oncall::silence_file::{
    check_anchored, check_matcher_text, check_year, config_error, decode, load_snapshot, load_tenant, open_live_silences, open_silence_engine,
    other_identities, parse_silences, position_of_error, read_handle, read_index, refusal_reason, silence_start, silence_state, snapshot_of,
    valid_entry, valid_path, validate_listed, BAD_PATH, PATH_AT_START, SHARED_FILE,
};
use oncall::silence_open::{identity_of_path, open_silence_file, NOT_REGULAR};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{self, Cursor, Read};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock};
use tempfile::tempdir;
use tracing::Dispatch;
use types::TestResult;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const LONG_PATTERN: usize = 300;


const BIG_FILE: usize = 300_000;


const BOUND_MIN: u64 = 2;


const BOUND_MAX: u64 = 3;


const MARKER: &str = "SECRETPATTERNMARKER";


const NOW: &str = "2026-06-01T00:00:00Z";


const LATER: &str = "2026-06-02T00:00:00Z";


const FIXED_SECONDS: i64 = 1_780_272_000;


const TWO: usize = 2;


const THIRTY_DAYS: i64 = 30;


const SECONDS_PER_DAY: i64 = 86_400;


const GOOD_EQUAL: &str = "{ label: rule, kind: equal, value: web01 }";


fn now() -> Result<DateTime<Utc>, Box<dyn Error>> {
    Ok(NOW.parse()?)
}


fn fixed_now() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH + Duration::seconds(FIXED_SECONDS)
}


fn silence_text(matchers: &str, reason: &str, starts: &str, expires: &str) -> String {
    format!(
        "silences:\n  - name: work\n    matchers: [{matchers}]\n    author: alice\n    reason: {reason}\n    starts_at: {starts}\n    expires_at: {expires}\n"
    )
}


fn good_text() -> String {
    silence_text(GOOD_EQUAL, "planned", NOW, LATER)
}


fn write_index(dir: &Path, entries: &[(&str, &Path)]) -> Result<PathBuf, Box<dyn Error>> {
    let lines: String = entries.iter().map(|(tenant, file)| format!("  {tenant}: {}\n", file.display())).collect();
    let index = dir.join("index.yaml");
    fs::write(&index, format!("tenants:\n{lines}"))?;
    Ok(index)
}


fn index_in(dir: &Path, files: &[(&str, &str)]) -> Result<PathBuf, Box<dyn Error>> {
    let paths: Vec<(String, PathBuf)> = files
        .iter()
        .map(|(tenant, text)| -> Result<(String, PathBuf), Box<dyn Error>> {
            let file = dir.join(format!("{tenant}.yaml"));
            fs::write(&file, text)?;
            Ok(((*tenant).to_owned(), file))
        })
        .collect::<Result<_, _>>()?;
    let entries: Vec<(&str, &Path)> = paths.iter().map(|(tenant, file)| (tenant.as_str(), file.as_path())).collect();
    write_index(dir, &entries)
}


fn shown(error: &ConfigError) -> String {
    format!("{error} {error:?} {:?}", error.source().map(ToString::to_string))
}


fn load_acme(index: &Path) -> Result<oncall::model::SilenceSnapshot, ConfigError> {
    let start = silence_start(index, "acme")?;
    load_snapshot(index, "acme", start.path.as_ref(), fixed_now())
}


fn refused_text(text: &str) -> Result<String, Box<dyn Error>> {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", text)])?;
    let error = load_acme(&index).err().ok_or("accepted")?;
    Ok(shown(&error))
}


fn refused_at(text: &str, now_text: &str) -> Result<String, Box<dyn Error>> {
    let error = parse_silences(text, "f", now_text.parse()?).err().ok_or("accepted")?;
    Ok(shown(&error))
}


fn equal(label: &str, value: &str) -> Matcher {
    Matcher {
        label: label.to_owned(),
        kind: MatchKind::Equal,
        value: value.to_owned(),
    }
}


fn regex(label: &str, value: &str) -> Matcher {
    Matcher {
        label: label.to_owned(),
        kind: MatchKind::Regex,
        value: value.to_owned(),
    }
}


fn hand_built(matchers: Vec<Matcher>) -> Result<Silence, Box<dyn Error>> {
    Ok(Silence {
        name: "n".to_owned(),
        matchers,
        author: "a".to_owned(),
        reason: "r".to_owned(),
        starts_at: now()?,
        expires_at: now()? + Duration::days(1),
    })
}


fn logged<Out>(work: impl FnOnce() -> Out) -> Result<(Out, String), Box<dyn Error>> {
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    let output = tracing::dispatcher::with_default(&dispatch, work);
    let text = String::from_utf8(capture.0.lock().map_err(|error| error.to_string())?.clone())?;
    Ok((output, text))
}


struct Failing;


impl Read for Failing {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }
}


#[test]
fn a_snapshot_holds_only_this_tenants_file_with_the_digest_of_the_bytes_parsed() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text()), ("globex", "this is not even yaml: [")])?;
    let start = silence_start(&index, "acme")?;
    assert_eq!(start.watch.len(), TWO);
    assert_eq!(start.watch.first(), Some(&index));
    assert_eq!(start.path, Some(dir.path().join("acme.yaml").display().to_string()));
    let snapshot = load_snapshot(&index, "acme", start.path.as_ref(), fixed_now())?;
    assert_eq!(snapshot.tenant.as_deref(), Some("acme"));
    let acme = snapshot.silences.as_ref().ok_or("no acme")?;
    assert_eq!(acme.version, format!("{:x}", Sha256::digest(good_text().as_bytes())));
    assert_eq!(acme.silences.len(), 1);
    let state = silence_state(&snapshot);
    assert_eq!(state.len(), 1);
    assert!(state.get("silences").ok_or("no state")?.contains(&acme.version));
    Ok(())
}


#[test]
fn a_tenant_without_an_entry_watches_the_index_only_and_has_no_file() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("globex", &good_text())])?;
    let start = silence_start(&index, "acme")?;
    assert_eq!(start.path, None);
    assert_eq!(start.watch, vec![index.clone()]);
    let snapshot = load_snapshot(&index, "acme", None, fixed_now())?;
    assert_eq!(snapshot.silences, None);
    assert_eq!(silence_state(&snapshot).get("silences").map(String::as_str), Some("no silence file"));
    Ok(())
}


#[test]
fn the_tenant_comes_from_the_index_and_never_from_a_silence_field() -> TestResult {
    let text = format!("{}    tenant: globex\n", good_text());
    assert!(refused_text(&text)?.contains("invalid at line"));
    Ok(())
}


#[test]
fn paths_are_absolute_printable_ascii_without_dot_components_or_trailing_slash() -> TestResult {
    assert!(valid_path("/etc/ostyr/a.yaml"));
    let refused = [
        "",
        "a.yaml",
        "/",
        "/a/",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/a b",
        "/caf\u{e9}",
        "/a\u{1b}b",
        "//a",
    ];
    refused.iter().for_each(|path| assert!(!valid_path(path), "{path}"));
    assert!(valid_path(&format!("/{}", "a".repeat(MAX_PATH_LEN as usize - 1))));
    assert!(!valid_path(&format!("/{}", "a".repeat(MAX_PATH_LEN as usize))));
    assert!(valid_entry("acme", "/etc/a.yaml"));
    assert!(!valid_entry("-x", "/etc/a.yaml"));
    assert!(!valid_entry("acme", "relative.yaml"));
    Ok(())
}


#[test]
fn another_entry_failing_the_grammar_is_skipped_and_never_refuses_this_tenant() -> TestResult {
    let dir = tempdir()?;
    let acme = dir.path().join("acme.yaml");
    fs::write(&acme, good_text())?;
    let index = dir.path().join("index.yaml");
    fs::write(
        &index,
        format!(
            "tenants:\n  acme: {}\n  \"-x\": /etc/a.yaml\n  globex: relative.yaml\n  initech: /nonexistent/dir/file.yaml\n  hooli: /a/../b\n",
            acme.display()
        ),
    )?;
    let (snapshot, log) = logged(|| load_acme(&index))?;
    assert!(snapshot?.silences.is_some());
    assert!(log.contains("skipped_entries"));
    assert!(!log.contains("evil") && !log.contains("hooli") && !log.contains("initech"));
    Ok(())
}


#[test]
fn the_index_is_refused_whole_only_for_syntax_features_or_too_many_entries() -> TestResult {
    let dir = tempdir()?;
    let bad = dir.path().join("bad.yaml");
    assert!(matches!(read_index(&dir.path().join("nope.yaml")), Err(ConfigError::Io { .. })));
    fs::write(&bad, BAD_BYTES)?;
    assert!(matches!(read_index(&bad), Err(ConfigError::NotUtf8 { .. })));
    fs::write(&bad, vec![b'#'; BIG_FILE])?;
    assert!(matches!(read_index(&bad), Err(ConfigError::TooLarge { .. })));
    let forms = [
        "tenants:\n  acme: !!str /a\n",
        "tenants:\n  acme: &x /a\n  globex: *x\n",
        "tenants:\n  acme: \"/a\\u0041\"\n",
        "tenants:\n  acme: |\n    /a\n",
        "tenants:\n  <<: {x: /a}\n",
        "tenants: {acme: /a}\n",
        "tenants:\n  acme: /a\r\n  globex: /b\rx\n",
        "tenants:\n  acme: \"/\u{202e}a\"\n",
        "tenants:\n  acme: /a\nextra: 1\n",
        "tenants: [\n",
    ];
    forms.iter().try_for_each(|text| -> TestResult {
        fs::write(&bad, text)?;
        let error = read_index(&bad).err().ok_or(format!("accepted {text}"))?;
        assert!(matches!(error, ConfigError::WatchedFile { .. }), "{text}");
        Ok(())
    })?;
    let many: String = (0..=MAX_SILENCE_TENANTS)
        .map(|number| format!("  t{number}: /etc/{number}.yaml\n"))
        .collect();
    fs::write(&bad, format!("tenants:\n{many}"))?;
    assert!(shown(&read_index(&bad).err().ok_or("accepted")?).contains("out of bounds"));
    fs::write(&bad, "tenants:\n  acme: /a\n  acme: /b\n")?;
    assert!(read_index(&bad).is_err());
    Ok(())
}


#[test]
fn the_silence_file_goes_through_the_strict_reader() -> TestResult {
    let forms = [
        good_text().replace("name: work", "name: !!str work"),
        good_text().replace("name: work", "name: &n work\n    author2: *n"),
        good_text().replace("reason: planned", "reason: \"a\\u0041\""),
        good_text().replace("reason: planned", "reason: |\n      planned"),
        good_text().replace("rule", "ru\u{202e}le"),
        good_text().replace("web01", "web\u{0}01"),
        good_text().replace("reason: planned", "reason: \"\\u0000\""),
        good_text().replace("value: web01", "value: \"web\\u202e01\""),
        good_text().replace("name: work", "<<: {x: 1}\n  - name: work"),
        format!("{}\r  x: 1\n", good_text()),
    ];
    forms.iter().try_for_each(|text| -> TestResult {
        let shown_text = refused_text(text)?;
        assert!(!shown_text.contains('\u{202e}') && !shown_text.contains("web"), "{text}");
        Ok(())
    })
}


#[test]
fn the_label_and_value_grammar_is_checked_on_every_matcher() -> TestResult {
    assert!(check_matcher_text(&equal("a_b.c9", "web 01")).is_ok());
    assert!(check_matcher_text(&equal("rule", "")).is_ok());
    assert!(check_matcher_text(&regex("rule", "web.*")).is_ok());
    for label in ["-rule", "ru le", "r\u{202e}", "caf\u{e9}", "r\u{1b}"] {
        assert!(check_matcher_text(&equal(label, "x")).is_err(), "{label}");
    }
    for value in [" x", "x ", "a  b", "caf\u{e9}", "a\u{1b}b", "\u{202e}"] {
        assert!(check_matcher_text(&equal("rule", value)).is_err(), "{value}");
    }
    for value in ["caf\u{e9}", "a\u{1b}b", "a\u{0}", "\u{202e}"] {
        assert!(check_matcher_text(&regex("rule", value)).is_err(), "{value}");
    }
    assert!(validate_listed(&hand_built(vec![equal("rule", "a"), equal("-x", "b")])?, now()?).is_err());
    Ok(())
}


#[test]
fn a_silence_must_hold_an_anchor_and_never_a_tenant_wide_label() -> TestResult {
    assert!(check_anchored(&hand_built(vec![equal("rule", "a")])?).is_ok());
    assert!(check_anchored(&hand_built(vec![equal("asset", "a"), regex("host", ".*")])?).is_ok());
    assert!(check_anchored(&hand_built(vec![equal("check", "a")])?).is_ok());
    for sole in [".*", ".+", "..+", ".{2,}", "[^Z]*", "(?s).*", "[\\s\\S]+"] {
        let silence = hand_built(vec![regex("rule", sole)])?;
        assert!(check_anchored(&silence).is_err(), "{sole}");
        assert!(shown_oncall(check_anchored(&silence)).contains("silence anchor"));
    }
    assert!(check_anchored(&hand_built(vec![equal("rule", "")])?).is_err());
    assert!(check_anchored(&hand_built(vec![equal("host", "a")])?).is_err());
    assert!(check_anchored(&hand_built(vec![equal("rule", "a"), equal("Severity", "high")])?).is_err());
    for wide in ["tenant", "module", "source", "severity"] {
        let silence = hand_built(vec![equal("rule", "a"), equal(wide, "x")])?;
        assert!(shown_oncall(check_anchored(&silence)).contains("tenant-wide"), "{wide}");
    }
    let text = silence_text("{ label: host, kind: equal, value: web01 }", "x", NOW, LATER);
    assert!(refused_text(&text)?.contains("silence anchor"));
    let wide_text = silence_text(&format!("{GOOD_EQUAL}, {{ label: tenant, kind: equal, value: acme }}"), "x", NOW, LATER);
    assert!(refused_text(&wide_text)?.contains("tenant-wide"));
    Ok(())
}


fn shown_oncall(result: Result<(), OncallError>) -> String {
    result.err().map_or_else(|| "accepted".to_owned(), |error| refusal_reason(&error))
}


#[test]
fn an_equal_matcher_with_an_empty_value_next_to_an_anchor_matches_only_a_present_empty_label() -> TestResult {
    let text = silence_text(&format!("{GOOD_EQUAL}, {{ label: svc, kind: equal, value: \"\" }}"), "x", NOW, LATER);
    let dir = tempdir()?;
    let snapshot = load_acme(&index_in(dir.path(), &[("acme", &text)])?)?;
    let listed = snapshot.silences.ok_or("none")?;
    let mut present = BTreeMap::from([("rule".to_owned(), "web01".to_owned()), ("svc".to_owned(), String::new())]);
    let during = now()? + Duration::hours(1);
    assert!(oncall::silence::is_silenced(&present, &listed.silences, during));
    present.remove("svc");
    assert!(!oncall::silence::is_silenced(&present, &listed.silences, during));
    Ok(())
}


#[test]
fn durations_start_dates_text_and_years_are_bounded() -> TestResult {
    let far = silence_text(GOOD_EQUAL, "x", "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z");
    assert!(refused_text(&far)?.contains("silence start"));
    let edge = silence_text(GOOD_EQUAL, "x", "2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z");
    assert!(parse_silences(&edge, "f", now()?).is_ok());
    let thirty = silence_text(GOOD_EQUAL, "x", NOW, "2026-07-01T00:00:00Z");
    assert!(parse_silences(&thirty, "f", now()?).is_ok());
    let over = silence_text(GOOD_EQUAL, "x", NOW, "2026-07-01T00:00:01Z");
    assert!(refused_at(&over, NOW)?.contains("silence duration"));
    let centuries = silence_text(GOOD_EQUAL, "x", NOW, "2126-06-01T00:00:00Z");
    assert!(refused_at(&centuries, NOW)?.contains("silence duration"));
    assert_eq!(MAX_SILENCE_SECONDS, THIRTY_DAYS * SECONDS_PER_DAY);
    let accented = silence_text(GOOD_EQUAL, "caf\u{e9}", NOW, LATER);
    assert!(refused_text(&accented)?.contains("forbidden") || refused_text(&accented)?.contains("only printable ASCII"));
    let spaced = silence_text(GOOD_EQUAL, "\"a  b\"", NOW, LATER);
    assert!(refused_text(&spaced)?.contains("silence reason"));
    let backwards = silence_text(GOOD_EQUAL, "x", LATER, NOW);
    assert!(refused_text(&backwards)?.contains("ends before it starts"));
    let mut late = hand_built(vec![equal("rule", "a")])?;
    late.expires_at = DateTime::<Utc>::MAX_UTC;
    assert!(validate_listed(&late, now()?).is_err());
    assert!(validate_listed(&hand_built(vec![equal("rule", "a")])?, DateTime::<Utc>::MAX_UTC).is_err());
    let mut early = hand_built(vec![equal("rule", "a")])?;
    early.starts_at = DateTime::<Utc>::MIN_UTC;
    assert!(validate_listed(&early, now()?).is_err());
    assert!(check_year(DateTime::<Utc>::MIN_UTC).is_err());
    assert!(check_year(now()?).is_ok());
    let mut named = hand_built(vec![equal("rule", "a")])?;
    named.author = "a  b".to_owned();
    assert!(validate_listed(&named, now()?).is_err());
    named.author = "a".to_owned();
    named.name = "\u{3164}".to_owned();
    assert!(validate_listed(&named, now()?).is_err());
    Ok(())
}


#[test]
fn the_count_of_silences_is_bounded() -> TestResult {
    let one = "  - name: work\n    matchers: [{ label: rule, kind: equal, value: a }]\n    author: alice\n    reason: x\n    starts_at: 2026-06-01T00:00:00Z\n    expires_at: 2026-06-02T00:00:00Z\n";
    let text = format!("silences:\n{}", one.repeat(MAX_SILENCES as usize + 1));
    assert!(refused_text(&text)?.contains("is out of bounds"));
    Ok(())
}


#[test]
fn a_hostile_regex_never_reaches_the_error_text() -> TestResult {
    let invalid = silence_text(
        &format!("{GOOD_EQUAL}, {{ label: host, kind: regex, value: \"({MARKER}\" }}"),
        "x",
        NOW,
        LATER,
    );
    let shown_text = refused_text(&invalid)?;
    assert!(!shown_text.contains(MARKER) && shown_text.contains("regex is invalid"));
    let long = silence_text(
        &format!("{GOOD_EQUAL}, {{ label: host, kind: regex, value: \"{}\" }}", "a".repeat(LONG_PATTERN)),
        "x",
        NOW,
        LATER,
    );
    assert!(!refused_text(&long)?.contains("aaaa"));
    let nested = silence_text(
        &format!("{GOOD_EQUAL}, {{ label: host, kind: regex, value: \"(a+)+$\" }}"),
        "x",
        NOW,
        LATER,
    );
    assert!(parse_silences(&nested, "f", now()?).is_ok());
    let marker_value = silence_text(&format!("{{ label: rule, kind: equal, value: {MARKER}\u{e9} }}"), "x", NOW, LATER);
    assert!(!refused_text(&marker_value)?.contains(MARKER));
    let wrong_type = format!("{}    extra_{MARKER}: 1\n", good_text());
    assert!(!refused_text(&wrong_type)?.contains(MARKER));
    let bad_date = good_text().replace(NOW, MARKER);
    assert!(!refused_text(&bad_date)?.contains(MARKER));
    let bad_kind = good_text().replace("equal", MARKER);
    assert!(!refused_text(&bad_kind)?.contains(MARKER));
    Ok(())
}


#[test]
fn a_symlink_a_linked_directory_a_directory_and_a_missing_file_are_refused_by_the_open() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real.yaml");
    fs::write(&real, good_text())?;
    assert!(open_silence_file(&real).is_ok());
    let link = dir.path().join("link.yaml");
    symlink(&real, &link)?;
    assert!(matches!(open_silence_file(&link), Err(ConfigError::Io { .. })));
    let folder = dir.path().join("folder");
    fs::create_dir(&folder)?;
    fs::write(folder.join("a.yaml"), good_text())?;
    let linked = dir.path().join("linked");
    symlink(&folder, &linked)?;
    assert!(open_silence_file(&linked.join("a.yaml")).is_err());
    assert!(matches!(open_silence_file(&folder), Err(ConfigError::WatchedFile { reason, .. }) if reason == NOT_REGULAR));
    assert!(matches!(open_silence_file(&dir.path().join("nope")), Err(ConfigError::Io { .. })));
    let index = write_index(dir.path(), &[("acme", &link)])?;
    assert!(load_acme(&index).is_err());
    assert!(identity_of_path(&link).is_ok());
    assert_ne!(identity_of_path(&link)?, identity_of_path(&real)?);
    assert!(identity_of_path(&dir.path().join("nope")).is_err());
    Ok(())
}


#[test]
fn a_file_shared_with_another_entry_is_refused_by_both_sides_without_naming_a_path() -> TestResult {
    let dir = tempdir()?;
    let acme = dir.path().join("acme.yaml");
    fs::write(&acme, good_text())?;
    let globex = dir.path().join("globex.yaml");
    fs::hard_link(&acme, &globex)?;
    let index = write_index(dir.path(), &[("acme", &acme), ("globex", &globex)])?;
    let acme_error = load_snapshot(&index, "acme", Some(&acme.display().to_string()), fixed_now())
        .err()
        .ok_or("acme accepted")?;
    let globex_error = load_snapshot(&index, "globex", Some(&globex.display().to_string()), fixed_now())
        .err()
        .ok_or("globex accepted")?;
    [acme_error, globex_error].iter().for_each(|error| {
        let text = shown(error);
        assert!(text.contains(SHARED_FILE));
        assert!(!text.contains("globex") && !text.contains("acme") && !text.contains(dir.path().to_str().unwrap_or("?")));
    });
    let same_text = write_index(dir.path(), &[("acme", &acme), ("globex", &acme)])?;
    assert!(load_snapshot(&same_text, "acme", Some(&acme.display().to_string()), fixed_now()).is_err());
    let separate = tempdir()?;
    let other = separate.path().join("o.yaml");
    fs::write(&other, good_text())?;
    let apart = write_index(dir.path(), &[("acme", &acme), ("globex", &other)])?;
    assert!(load_snapshot(&apart, "acme", Some(&acme.display().to_string()), fixed_now()).is_ok());
    let (found, log) = logged(|| other_identities(&[acme.to_str().unwrap_or("/nonexistent/y"), "/nonexistent/x"]))?;
    assert_eq!(found.len(), 1);
    assert!(log.contains("unreadable"));
    assert!(!log.contains("nonexistent"));
    assert!(load_tenant(acme.to_str().ok_or("path")?, &[], now()?).is_ok());
    assert!(matches!(load_tenant("relative", &[], now()?), Err(ConfigError::WatchedFile { reason, .. }) if reason == BAD_PATH));
    Ok(())
}


#[test]
fn a_file_that_cannot_be_read_is_refused() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text())])?;
    let file = dir.path().join("acme.yaml");
    fs::write(&file, BAD_BYTES)?;
    assert!(matches!(load_acme(&index), Err(ConfigError::NotUtf8 { .. })));
    fs::write(&file, vec![b'#'; BIG_FILE])?;
    assert!(matches!(load_acme(&index), Err(ConfigError::TooLarge { .. })));
    fs::remove_file(&file)?;
    assert!(matches!(load_acme(&index), Err(ConfigError::Io { .. })));
    assert!(matches!(read_handle(&mut Failing, "f"), Err(ConfigError::Io { .. })));
    assert_eq!(read_handle(&mut Cursor::new(b"abc".to_vec()), "f")?, b"abc");
    assert!(matches!(decode(BAD_BYTES.to_vec(), "f"), Err(ConfigError::NotUtf8 { .. })));
    Ok(())
}


#[test]
fn every_refusal_has_a_fixed_reason_and_a_parse_error_keeps_its_position() -> TestResult {
    let samples = [
        (
            OncallError::OutOfBounds {
                what: "matchers",
                value: 1,
                min: BOUND_MIN,
                max: BOUND_MAX,
            },
            "matchers is out of bounds",
        ),
        (OncallError::ExpiryRange { name: MARKER.to_owned() }, "a silence ends before it starts"),
        (OncallError::InvalidSetting { field: "silence year" }, "silence year is not valid"),
        (
            OncallError::FileTooLarge {
                file: MARKER.to_owned(),
                max: 1,
            },
            "the file is refused",
        ),
        (OncallError::OverrideRange { person: MARKER.to_owned() }, "the file is refused"),
        (
            OncallError::InvalidChannel {
                channel: MARKER.to_owned(),
                reason: "x",
            },
            "the file is refused",
        ),
        (OncallError::HeaderInjection { field: "x" }, "the file is refused"),
        (
            OncallError::Config(ConfigError::TooLarge {
                file: "f".to_owned(),
                max: 1,
            }),
            "the file is refused",
        ),
    ];
    samples.into_iter().try_for_each(|(error, reason)| -> TestResult {
        assert_eq!(refusal_reason(&error), reason);
        assert!(!config_error("f.yaml", error).to_string().contains(MARKER));
        Ok(())
    })?;
    let regex_error = regex::Regex::new(&MARKER.replace(MARKER, "(")).err().ok_or("valid")?;
    let invalid = OncallError::InvalidRegex {
        pattern: MARKER.to_owned(),
        source: regex_error,
    };
    assert_eq!(refusal_reason(&invalid), "a silence regex is invalid");
    assert!(!format!("{:?}", config_error("f.yaml", invalid)).contains(MARKER));
    let kept = config_error(
        "f.yaml",
        OncallError::Config(ConfigError::TooLarge {
            file: "g".to_owned(),
            max: 1,
        }),
    );
    assert!(matches!(kept, ConfigError::TooLarge { .. }));
    let broken = shown(&parse_silences("silences: [\n", "f", now()?).err().ok_or("accepted")?);
    assert!(broken.contains("not valid YAML") && !broken.contains("silences"));
    let typed = parse_document::<SilenceFile>("silences:\n  - name: 1\n    matchers: x\n", "f")
        .err()
        .ok_or("accepted")?;
    assert_ne!(position_of_error(&typed), (0, 0));
    let fixed = shown(
        &parse_silences("silences:\n  - name: 1\n    matchers: x\n", "f", now()?)
            .err()
            .ok_or("accepted")?,
    );
    assert!(fixed.contains("invalid at line"));
    assert_eq!(
        position_of_error(&ConfigError::TooLarge {
            file: "f".to_owned(),
            max: 1
        }),
        (0, 0)
    );
    Ok(())
}


fn context(index: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "acme".to_owned(),
        module: "oncall".to_owned(),
        target: index.display().to_string(),
        request_id: "r".to_owned(),
    }
}


#[test]
fn a_reload_swaps_the_whole_snapshot_or_keeps_the_old_one_and_audits_only_this_tenant() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text()), ("globex", &good_text())])?;
    let (sender, receiver) = channel::<String>();
    let log = genesis_log(io::sink());
    let (engine, watch) = open_silence_engine(
        &index,
        "acme",
        fixed_now,
        Box::new(move |entry| {
            assert!(sender.send(format!("{entry:?}")).is_ok());
            append(&log, entry)
        }),
        context(&index),
    )?;
    assert_eq!(watch.len(), TWO);
    let first = snapshot_of(&engine);
    assert_eq!(first.silences.as_ref().map(|found| found.silences.len()), Some(1));
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(
        dir.path().join("globex.yaml"),
        silence_text(&format!("{{ label: rule, kind: equal, value: {MARKER} }}"), "x", NOW, LATER),
    )?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    fs::write(dir.path().join("globex.yaml"), "silences: nope\n")?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let changed = silence_text(GOOD_EQUAL, "changed", NOW, "2026-06-05T00:00:00Z");
    fs::write(dir.path().join("acme.yaml"), &changed)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let second = snapshot_of(&engine);
    assert_ne!(
        first.silences.as_ref().map(|found| &found.version),
        second.silences.as_ref().map(|found| &found.version)
    );
    fs::write(
        dir.path().join("acme.yaml"),
        silence_text("{ label: rule, kind: regex, value: '.*' }", "x", NOW, LATER),
    )?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine), second);
    let audited: Vec<String> = receiver.try_iter().collect();
    assert_eq!(audited.len(), TWO);
    assert!(audited.iter().all(|line| !line.contains("globex") && !line.contains(MARKER)));
    assert!(audited.iter().any(|line| line.contains("silences")));
    Ok(())
}


#[test]
fn a_changed_added_or_removed_entry_is_refused_and_audited_and_the_old_snapshot_stays() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text())])?;
    let (sender, receiver) = channel::<String>();
    let log = genesis_log(io::sink());
    let (engine, _watch) = open_silence_engine(
        &index,
        "acme",
        fixed_now,
        Box::new(move |entry| {
            assert!(sender.send(format!("{entry:?}")).is_ok());
            append(&log, entry)
        }),
        context(&index),
    )?;
    let before = snapshot_of(&engine);
    let moved = dir.path().join("moved.yaml");
    fs::write(&moved, good_text())?;
    write_index(dir.path(), &[("acme", &moved)])?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { reason } if reason.contains(PATH_AT_START)));
    write_index(dir.path(), &[("globex", &moved)])?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine), before);
    write_index(dir.path(), &[("acme", &dir.path().join("acme.yaml"))])?;
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    assert_eq!(receiver.try_iter().count(), TWO);
    Ok(())
}


#[test]
fn an_instance_whose_tenant_has_no_entry_refuses_an_entry_added_later() -> TestResult {
    let dir = tempdir()?;
    let other = dir.path().join("other.yaml");
    fs::write(&other, good_text())?;
    let index = write_index(dir.path(), &[("globex", &other)])?;
    let log = genesis_log(io::sink());
    let (engine, watch) = open_silence_engine(&index, "acme", fixed_now, Box::new(move |entry| append(&log, entry)), context(&index))?;
    assert_eq!(watch, vec![index.clone()]);
    assert_eq!(snapshot_of(&engine).silences, None);
    write_index(dir.path(), &[("globex", &other), ("acme", &other)])?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine).silences, None);
    Ok(())
}


#[test]
fn a_missing_index_refuses_every_entry_point() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("nope.yaml");
    assert!(silence_start(&missing, "acme").is_err());
    assert!(load_snapshot(&missing, "acme", None, fixed_now()).is_err());
    let log = genesis_log(io::sink());
    let opened = open_silence_engine(&missing, "acme", fixed_now, Box::new(move |entry| append(&log, entry)), context(&missing));
    assert!(opened.is_err());
    Ok(())
}


#[test]
fn an_invalid_file_at_start_refuses_the_engine() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", "silences: nope\n")])?;
    let log = genesis_log(io::sink());
    let opened = open_silence_engine(&index, "acme", fixed_now, Box::new(move |entry| append(&log, entry)), context(&index));
    assert!(opened.is_err());
    Ok(())
}


#[test]
fn the_live_engine_uses_the_system_clock() -> TestResult {
    let dir = tempdir()?;
    let current = Utc::now();
    let text = silence_text(
        GOOD_EQUAL,
        "live",
        &(current - Duration::hours(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        &(current + Duration::days(1)).format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    );
    let index = index_in(dir.path(), &[("acme", &text)])?;
    let log = genesis_log(io::sink());
    let (engine, watch) = open_live_silences(&index, "acme", Box::new(move |entry| append(&log, entry)), context(&index))?;
    assert_eq!(watch.len(), TWO);
    assert_eq!(snapshot_of(&engine).silences.as_ref().map(|found| found.silences.len()), Some(1));
    Ok(())
}
