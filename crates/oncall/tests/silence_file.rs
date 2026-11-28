#[path = "common/types.rs"]
mod types;


use chrono::{DateTime, Utc};
use core_audit::log::{append, genesis_log};
use core_config::error::ConfigError;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use oncall::error::OncallError;
use oncall::limits::{MAX_SILENCES, MAX_SILENCE_TENANTS};
use oncall::model::{MatchKind, Matcher, Silence, SilenceIndex};
use oncall::silence_file::{
    check_year, config_error, load_snapshot, matches_everything, open_silence_engine, read_index, refusal_reason, silence_state, snapshot_of,
    validate_index, validate_listed, watch_list,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use types::TestResult;


const TWO: usize = 2;


const THREE: usize = 3;


const BAD_BYTES: [u8; 2] = [0xff, 0xfe];


const LONG_PATTERN: usize = 300;


const BIG_FILE: usize = 300_000;


const BOUND_MIN: u64 = 2;


const BOUND_MAX: u64 = 3;


const MARKER: &str = "SECRETPATTERNMARKER";


const NOW: &str = "2026-06-01T00:00:00Z";


const FIXED_SECONDS: i64 = 1_780_272_000;


const GOOD_EQUAL: &str = "{ label: host, kind: equal, value: web01 }";


fn now() -> Result<DateTime<Utc>, Box<dyn Error>> {
    Ok(NOW.parse()?)
}


fn fixed_now() -> DateTime<Utc> {
    DateTime::UNIX_EPOCH + chrono::Duration::seconds(FIXED_SECONDS)
}


fn silence_text(matchers: &str, reason: &str, starts: &str, expires: &str) -> String {
    format!(
        "silences:\n  - name: work\n    matchers: [{matchers}]\n    author: alice\n    reason: {reason}\n    starts_at: {starts}\n    expires_at: {expires}\n"
    )
}


fn good_text() -> String {
    silence_text(GOOD_EQUAL, "planned", "2026-06-01T00:00:00Z", "2026-06-02T00:00:00Z")
}


fn index_in(dir: &Path, files: &[(&str, &str)]) -> Result<PathBuf, Box<dyn Error>> {
    let mut lines = String::from("tenants:\n");
    files.iter().try_for_each(|(tenant, text)| -> Result<(), Box<dyn Error>> {
        let file = dir.join(format!("{tenant}.yaml"));
        fs::write(&file, text)?;
        lines.push_str(&format!("  {tenant}: {}\n", file.display()));
        Ok(())
    })?;
    let index = dir.join("index.yaml");
    fs::write(&index, lines)?;
    Ok(index)
}


fn refused_text(text: &str) -> Result<String, Box<dyn Error>> {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", text)])?;
    let error = load_snapshot(&index, now()?).err().ok_or("accepted")?;
    Ok(format!("{error} {error:?} {:?}", error.source().map(ToString::to_string)))
}


fn equal(label: &str, value: &str) -> Matcher {
    Matcher {
        label: label.to_owned(),
        kind: MatchKind::Equal,
        value: value.to_owned(),
    }
}


fn regex(value: &str) -> Matcher {
    Matcher {
        label: "host".to_owned(),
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
        expires_at: now()? + chrono::Duration::days(1),
    })
}


#[test]
fn a_snapshot_holds_each_tenant_file_with_the_digest_of_the_bytes_parsed() -> TestResult {
    let dir = tempdir()?;
    let other = silence_text(
        &format!("{GOOD_EQUAL}, {{ label: svc, kind: equal, value: \"\" }}"),
        "other",
        NOW,
        "2026-06-03T00:00:00Z",
    );
    let index = index_in(dir.path(), &[("acme", &good_text()), ("globex", &other)])?;
    let snapshot = load_snapshot(&index, now()?)?;
    assert_eq!(snapshot.tenants.len(), TWO);
    let acme = snapshot.tenants.get("acme").ok_or("no acme")?;
    assert_eq!(acme.version, format!("{:x}", Sha256::digest(good_text().as_bytes())));
    assert_eq!(acme.silences.len(), 1);
    let globex = snapshot.tenants.get("globex").ok_or("no globex")?;
    assert_ne!(acme.version, globex.version);
    assert_eq!(globex.silences.iter().flat_map(|silence| silence.matchers.iter()).count(), TWO);
    let state = silence_state(&snapshot);
    assert_eq!(state.len(), TWO);
    assert!(state.get("silences.acme").ok_or("no state")?.contains(&acme.version));
    let files = watch_list(&index)?;
    assert_eq!(files.len(), THREE);
    assert_eq!(files.first(), Some(&index));
    Ok(())
}


#[test]
fn the_tenant_comes_from_the_index_and_never_from_a_silence_field() -> TestResult {
    let text = format!("{}    tenant: globex\n", good_text());
    assert!(refused_text(&text)?.contains("unknown field"));
    Ok(())
}


#[test]
fn the_index_is_bounded_and_every_path_is_absolute_and_distinct() -> TestResult {
    let index = |entries: &[(&str, &str)]| SilenceIndex {
        tenants: entries.iter().map(|(tenant, path)| ((*tenant).to_owned(), (*path).to_owned())).collect(),
    };
    assert!(validate_index(&index(&[("acme", "/etc/a.yaml"), ("globex", "/etc/g.yaml")])).is_ok());
    assert!(validate_index(&index(&[])).is_ok());
    assert!(validate_index(&index(&[("-x", "/etc/a.yaml")])).is_err());
    assert!(validate_index(&index(&[("acme", "relative.yaml")])).is_err());
    assert!(validate_index(&index(&[("acme", "")])).is_err());
    assert!(validate_index(&index(&[("acme", "/etc/a.yaml"), ("globex", "/etc/a.yaml")])).is_err());
    let many = SilenceIndex {
        tenants: (0..=MAX_SILENCE_TENANTS)
            .map(|number| (format!("t{number}"), format!("/etc/{number}.yaml")))
            .collect(),
    };
    assert!(validate_index(&many).is_err());
    Ok(())
}


#[test]
fn a_bad_index_file_is_refused_with_its_name() -> TestResult {
    let dir = tempdir()?;
    let missing = dir.path().join("nope.yaml");
    assert!(read_index(&missing).is_err());
    let bad = dir.path().join("bad.yaml");
    fs::write(&bad, "tenants:\n  acme: relative.yaml\n")?;
    let error = read_index(&bad).err().ok_or("accepted")?;
    assert!(error.to_string().contains("not valid"));
    fs::write(&bad, "tenants: {}\nextra: 1\n")?;
    assert!(read_index(&bad).is_err());
    fs::write(&bad, BAD_BYTES)?;
    assert!(matches!(read_index(&bad), Err(ConfigError::NotUtf8 { .. })));
    Ok(())
}


#[test]
fn a_silence_that_would_mute_everything_is_refused() -> TestResult {
    for wildcard in [".*", ".+", "(.*)", "[\\s\\S]+", "(?s).*"] {
        let text = silence_text(
            &format!("{{ label: host, kind: regex, value: '{wildcard}' }}"),
            "x",
            NOW,
            "2026-06-02T00:00:00Z",
        );
        assert!(refused_text(&text)?.contains("matches every alert"), "{wildcard}");
    }
    let mixed = silence_text(
        &format!("{{ label: host, kind: regex, value: \".*\" }}, {GOOD_EQUAL}"),
        "x",
        NOW,
        "2026-06-02T00:00:00Z",
    );
    let dir = tempdir()?;
    assert!(load_snapshot(&index_in(dir.path(), &[("acme", &mixed)])?, now()?).is_ok());
    let narrow = silence_text("{ label: host, kind: regex, value: \"web.*\" }", "x", NOW, "2026-06-02T00:00:00Z");
    assert!(load_snapshot(&index_in(dir.path(), &[("acme", &narrow)])?, now()?).is_ok());
    assert!(matches_everything(&hand_built(vec![regex(".*"), regex(".+")])?));
    assert!(!matches_everything(&hand_built(vec![regex(".*"), equal("host", "")])?));
    assert!(!matches_everything(&hand_built(vec![regex("(unclosed")])?));
    Ok(())
}


#[test]
fn an_equal_matcher_with_an_empty_value_is_accepted_and_matches_only_a_present_empty_label() -> TestResult {
    let text = silence_text("{ label: svc, kind: equal, value: \"\" }", "x", NOW, "2026-06-02T00:00:00Z");
    let dir = tempdir()?;
    let snapshot = load_snapshot(&index_in(dir.path(), &[("acme", &text)])?, now()?)?;
    let listed = snapshot.tenants.get("acme").ok_or("none")?;
    let present = BTreeMap::from([("svc".to_owned(), String::new())]);
    assert!(oncall::silence::is_silenced(
        &present,
        &listed.silences,
        now()? + chrono::Duration::hours(1)
    ));
    assert!(!oncall::silence::is_silenced(
        &BTreeMap::new(),
        &listed.silences,
        now()? + chrono::Duration::hours(1)
    ));
    Ok(())
}


#[test]
fn start_dates_text_and_years_are_bounded() -> TestResult {
    let far = silence_text(GOOD_EQUAL, "x", "2026-08-01T00:00:00Z", "2026-08-02T00:00:00Z");
    assert!(refused_text(&far)?.contains("silence start"));
    let edge = silence_text(GOOD_EQUAL, "x", "2026-07-01T00:00:00Z", "2026-07-02T00:00:00Z");
    let dir = tempdir()?;
    assert!(load_snapshot(&index_in(dir.path(), &[("acme", &edge)])?, now()?).is_ok());
    let accented = silence_text(GOOD_EQUAL, "caf\u{e9}", NOW, "2026-06-02T00:00:00Z");
    assert!(refused_text(&accented)?.contains("silence reason"));
    let escape = silence_text(GOOD_EQUAL, "\"a\\u001bb\"", NOW, "2026-06-02T00:00:00Z");
    assert!(refused_text(&escape).is_ok());
    let backwards = silence_text(GOOD_EQUAL, "x", "2026-06-02T00:00:00Z", "2026-06-01T00:00:00Z");
    assert!(refused_text(&backwards)?.contains("ends before it starts"));
    let spaced = silence_text(GOOD_EQUAL, "\"a  b\"", NOW, "2026-06-02T00:00:00Z");
    assert!(refused_text(&spaced)?.contains("silence reason"));
    let mut late = hand_built(vec![equal("host", "a")])?;
    late.expires_at = DateTime::<Utc>::MAX_UTC;
    assert!(validate_listed(&late, now()?).is_err());
    assert!(validate_listed(&hand_built(vec![equal("host", "a")])?, DateTime::<Utc>::MAX_UTC).is_err());
    assert!(check_year(DateTime::<Utc>::MIN_UTC).is_err());
    assert!(check_year(now()?).is_ok());
    Ok(())
}


#[test]
fn the_count_of_silences_is_bounded() -> TestResult {
    let one = "  - name: work\n    matchers: [{ label: host, kind: equal, value: a }]\n    author: alice\n    reason: x\n    starts_at: 2026-06-01T00:00:00Z\n    expires_at: 2026-06-02T00:00:00Z\n";
    let text = format!("silences:\n{}", one.repeat(MAX_SILENCES as usize + 1));
    assert!(refused_text(&text)?.contains("is out of bounds"));
    Ok(())
}


#[test]
fn a_hostile_regex_never_reaches_the_error_text() -> TestResult {
    let invalid = silence_text(
        &format!("{{ label: host, kind: regex, value: \"({MARKER}\" }}"),
        "x",
        NOW,
        "2026-06-02T00:00:00Z",
    );
    let shown = refused_text(&invalid)?;
    assert!(!shown.contains(MARKER) && shown.contains("regex is invalid"));
    let long = silence_text(
        &format!("{{ label: host, kind: regex, value: \"{}\" }}", "a".repeat(LONG_PATTERN)),
        "x",
        NOW,
        "2026-06-02T00:00:00Z",
    );
    assert!(!refused_text(&long)?.contains("aaaa"));
    let nested = silence_text("{ label: host, kind: regex, value: \"(a+)+$\" }", "x", NOW, "2026-06-02T00:00:00Z");
    let dir = tempdir()?;
    assert!(load_snapshot(&index_in(dir.path(), &[("acme", &nested)])?, now()?).is_ok());
    Ok(())
}


#[test]
fn a_silence_file_that_cannot_be_read_is_refused() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text())])?;
    fs::write(dir.path().join("acme.yaml"), BAD_BYTES)?;
    assert!(matches!(load_snapshot(&index, now()?), Err(ConfigError::NotUtf8 { .. })));
    fs::write(dir.path().join("acme.yaml"), vec![b'#'; BIG_FILE])?;
    assert!(matches!(load_snapshot(&index, now()?), Err(ConfigError::TooLarge { .. })));
    fs::remove_file(dir.path().join("acme.yaml"))?;
    assert!(matches!(load_snapshot(&index, now()?), Err(ConfigError::Io { .. })));
    assert!(watch_list(&index).is_ok());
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
    let broken = MARKER.replace(MARKER, "(");
    let regex_error = regex::Regex::new(&broken).err().ok_or("valid")?;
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
    Ok(())
}


#[test]
fn a_reload_swaps_the_whole_snapshot_or_keeps_the_old_one_and_audits_both() -> TestResult {
    let dir = tempdir()?;
    let index = index_in(dir.path(), &[("acme", &good_text())])?;
    let audited = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&audited);
    let log = genesis_log(io::sink());
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "acme".to_owned(),
        module: "oncall".to_owned(),
        target: index.display().to_string(),
        request_id: "r".to_owned(),
    };
    let engine = open_silence_engine(
        &index,
        fixed_now,
        Box::new(move |entry| {
            counter.fetch_add(1, Ordering::SeqCst);
            append(&log, entry)
        }),
        context,
    )?;
    let first = snapshot_of(&engine);
    assert_eq!(first.tenants.get("acme").map(|found| found.silences.len()), Some(1));
    assert_eq!(reload(&engine), ReloadOutcome::Unchanged);
    let changed = silence_text(GOOD_EQUAL, "changed", NOW, "2026-06-05T00:00:00Z");
    fs::write(dir.path().join("acme.yaml"), &changed)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let second = snapshot_of(&engine);
    assert_ne!(
        first.tenants.get("acme").map(|found| &found.version),
        second.tenants.get("acme").map(|found| &found.version)
    );
    fs::write(
        dir.path().join("acme.yaml"),
        silence_text("{ label: host, kind: regex, value: '.*' }", "x", NOW, "2026-06-02T00:00:00Z"),
    )?;
    let refused = reload(&engine);
    assert!(matches!(refused, ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine), second);
    assert_eq!(audited.load(Ordering::SeqCst), TWO);
    Ok(())
}
