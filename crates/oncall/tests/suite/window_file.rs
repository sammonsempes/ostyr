use crate::capture::{Capture, ANCHOR};
use crate::types::TestResult;
use chrono::{DateTime, Utc};
use core_audit::log::{append, genesis_log};
use core_config::error::ConfigError;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use oncall::error::OncallError;
use oncall::limits::{MAX_ASSETS, MAX_ASSET_BYTES, MAX_SILENCE_SECONDS, MAX_WINDOWS};
use oncall::model::{ParsedFile, SilenceSnapshot};
use oncall::silence_file::{load_snapshot, open_silence_engine, parse_file, parse_silences, silence_start, silence_state, snapshot_of};
use oncall::window_file::{check_window_year, count_refusal, count_window_entries, parse_message, validate_window_listed};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock};
use tempfile::tempdir;
use tracing::Dispatch;


const NOW: &str = "2026-06-01T00:00:00Z";


const START: &str = "2026-06-01T10:00:00Z";


const END: &str = "2026-06-01T12:00:00Z";


const MARKER: &str = "WINDOWMARKERTEXT";


const SILENCE: &str = "  - name: work\n    matchers: [{ label: rule, kind: equal, value: web01 }]\n    author: alice\n    reason: planned\n    starts_at: 2026-06-01T00:00:00Z\n    expires_at: 2026-06-02T00:00:00Z\n";


const TWO: usize = 2;


const FOUR: usize = 4;


const HUGE_COUNT: usize = 37_000;


const HUGE_ASSETS: usize = 10_000;


const LAST_REFUSED: usize = 13;


const THIRTY_DAYS: i64 = 30;


const DAY_SECONDS: i64 = 86_400;


const SECOND_INDEX: usize = 1;


const FIFO_MODE: u32 = 0o600;


fn now() -> Result<DateTime<Utc>, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    Ok(NOW.parse()?)
}


fn item(name: &str, assets: &str, starts: &str, ends: &str) -> String {
    format!("  - name: {name}\n    assets: {assets}\n    author: bob\n    reason: monthly\n    starts_at: {starts}\n    ends_at: {ends}\n")
}


fn good_item() -> String {
    item("patch", "[srv-1, srv-2]", START, END)
}


fn file_of(items: &str) -> String {
    format!("silences: []\nwindows:\n{items}")
}


fn parsed(text: &str) -> Result<ParsedFile, Box<dyn Error>> {
    Ok(parse_file(text, "f", now()?)?)
}


fn shown(error: &ConfigError) -> String {
    format!("{error} {error:?} {:?}", error.source().map(ToString::to_string))
}


fn refused(text: &str) -> Result<String, Box<dyn Error>> {
    let error = parse_file(text, "f", now()?).err().ok_or("accepted")?;
    Ok(shown(&error))
}


fn skipped_reasons(text: &str) -> Result<Vec<(usize, String)>, Box<dyn Error>> {
    Ok(parsed(text)?
        .refused_windows
        .into_iter()
        .map(|window| (window.index, window.reason))
        .collect())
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


fn write_index(dir: &Path, file: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let index = dir.join("index.yaml");
    fs::write(&index, format!("tenants:\n  acme: {}\n", file.display()))?;
    Ok(index)
}


fn load(index: &Path) -> Result<SilenceSnapshot, ConfigError> {
    let start = silence_start(index, "acme")?;
    load_snapshot(index, "acme", start.path.as_ref(), fixed_now())
}


fn context(index: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "acme".to_owned(),
        module: "oncall".to_owned(),
        target: index.display().to_string(),
        origin: "r".to_owned(),
    }
}


fn fixed_now() -> DateTime<Utc> {
    LazyLock::force(&ANCHOR);
    DateTime::UNIX_EPOCH + chrono::Duration::seconds(FIXED_SECONDS)
}


const FIXED_SECONDS: i64 = 1_780_272_000;


#[test]
fn a_file_may_hold_both_lists_only_silences_or_only_windows() -> TestResult {
    let both = parsed(&format!("silences:\n{SILENCE}windows:\n{}", good_item()))?;
    assert_eq!((both.silences.len(), both.windows.len(), both.refused_windows.len()), (1, 1, 0));
    let only_silences = parsed(&format!("silences:\n{SILENCE}"))?;
    assert_eq!((only_silences.silences.len(), only_silences.windows.len()), (1, 0));
    let only_windows = parsed(&file_of(&good_item()))?;
    assert_eq!((only_windows.silences.len(), only_windows.windows.len()), (0, 1));
    assert_eq!(
        parse_silences(&format!("silences:\n{SILENCE}windows:\n{}", good_item()), "f", now()?)?.len(),
        1
    );
    assert!(parse_file("", "f", now()?).is_err());
    assert!(parse_file("windows:\n", "f", now()?).is_err());
    assert!(refused("windows: []\nsilences: []\nextra: 1\n")?.contains("invalid"));
    Ok(())
}


#[test]
fn a_hidden_or_unreadable_document_refuses_the_whole_file_with_fixed_text() -> TestResult {
    let cases = [
        ("tag", file_of(&good_item()).replace("[srv-1, srv-2]", "!!seq [srv-1]")),
        ("anchor", file_of(&good_item()).replace("name: patch", "name: &n patch")),
        (
            "alias",
            file_of(&format!("{}{}", good_item(), good_item()))
                .replacen("name: patch", "name: &n patch", 1)
                .replacen("name: patch", "name: *n", 1),
        ),
        ("merge", file_of(&good_item()).replace("    author: bob\n", "    <<: {author: bob}\n")),
        ("escape", file_of(&good_item()).replace("name: patch", "name: \"pa\\x41tch\"")),
        ("block", file_of(&good_item()).replace("reason: monthly", "reason: |\n      monthly")),
        ("lone CR", file_of(&good_item()).replace("author: bob\n", "author: bob\r    x: y\n")),
        ("non-ascii", file_of(&good_item()).replace("name: patch", "name: caf\u{e9}")),
        ("year 10000", file_of(&item("patch", "[a]", START, "10000-01-01T00:00:00Z"))),
        (
            "unknown key",
            file_of(&good_item()).replace("    author: bob\n", &format!("    author: bob\n    {MARKER}: 1\n")),
        ),
        ("missing field", file_of(&good_item()).replace("    reason: monthly\n", "")),
        ("bad date", file_of(&good_item()).replace(START, "yesterday")),
        ("windows not a list", "silences: []\nwindows: nope\n".to_owned()),
        ("window not a map", "silences: []\nwindows:\n  - nope\n".to_owned()),
    ];
    cases.iter().try_for_each(|(name, text)| -> TestResult {
        let shown_text = refused(text)?;
        assert!(
            !shown_text.contains(MARKER) && !shown_text.contains("patch") && !shown_text.contains("nope"),
            "{name}: {shown_text}"
        );
        Ok(())
    })
}


#[test]
fn a_257th_window_or_a_257th_asset_refuses_the_whole_file_before_the_typed_parse() -> TestResult {
    let max_windows = MAX_WINDOWS as usize;
    let many = file_of(&good_item().repeat(max_windows + 1));
    assert!(refused(&many)?.contains(&format!("windows[{MAX_WINDOWS}]: too many windows")));
    assert_eq!(parsed(&file_of(&good_item().repeat(max_windows)))?.windows.len(), max_windows);
    let flow: Vec<String> = (0..=MAX_ASSETS).map(|number| format!("a{number}")).collect();
    let second = format!("{}{}", good_item(), item("big", &format!("[{}]", flow.join(", ")), START, END));
    assert!(refused(&file_of(&second))?.contains("windows[1].assets: too many assets"));
    let block: String = flow.iter().map(|asset| format!("      - {asset}\n")).collect();
    let blocked = file_of(&format!(
        "  - name: big\n    assets:\n{block}    author: bob\n    reason: monthly\n    starts_at: {START}\n    ends_at: {END}\n"
    ));
    assert!(refused(&blocked)?.contains("windows[0].assets: too many assets"));
    let allowed: Vec<String> = (0..MAX_ASSETS).map(|number| format!("a{number}")).collect();
    assert_eq!(
        parsed(&file_of(&item("big", &format!("[{}]", allowed.join(", ")), START, END)))?
            .windows
            .len(),
        1
    );
    let typed_failure = good_item().replace("author: bob", &format!("author: bob\n    {MARKER}: 1"));
    let before_typed = file_of(&format!("{typed_failure}{}", good_item().repeat(max_windows)));
    assert!(refused(&before_typed)?.contains("too many windows"));
    let first_asset_flow = format!("[{}]", flow.join(", "));
    let before_typed_assets = file_of(&item("big", &first_asset_flow, START, END).replace("author: bob", &format!("author: bob\n    {MARKER}: 1")));
    assert!(refused(&before_typed_assets)?.contains("windows[0].assets: too many assets"));
    let huge_file = file_of(&"  - {}\n".repeat(HUGE_COUNT));
    assert!(refused(&huge_file)?.contains("too many windows"));
    let ten_thousand: Vec<String> = (0..HUGE_ASSETS).map(|number| format!("a{number}")).collect();
    let many_assets = file_of(&item("big", &format!("[{}]", ten_thousand.join(",")), START, END));
    assert!(refused(&many_assets)?.contains("windows[0].assets: too many assets"));
    let broken_assets = file_of(&item("broken", "[a, {", START, END));
    assert!(refused(&broken_assets)?.contains("not valid YAML"));
    assert!(shown(&count_window_entries(&broken_assets, "f").err().ok_or("accepted")?).contains("not valid YAML"));
    assert!(parse_message(&ConfigError::Io {
        file: "f".to_owned(),
        source: io::Error::other("x")
    })
    .is_empty());
    assert!(shown(&count_refusal("f", "anything else")).contains("not valid YAML"));
    Ok(())
}


#[test]
fn a_window_failing_a_semantic_rule_is_skipped_alone_with_a_fixed_reason() -> TestResult {
    let long = item("long", "[a]", START, "2026-07-15T00:00:00Z");
    let far = item("far", "[a]", "2026-07-15T00:00:00Z", "2026-07-15T01:00:00Z");
    let reversed = item("reversed", "[a]", END, START);
    let equal = item("equal", "[a]", START, START);
    let carried = item("carried", "[a]", START, "9999-12-31T23:00:00-02:00");
    let leading = item("leading", "[\" a\"]", START, END);
    let doubled = item("doubled", "[\"a  b\"]", START, END);
    let repeated = item("repeated", "[a, b, a]", START, END);
    let empty_assets = item("none", "[]", START, END);
    let blank_name = item("\"\"", "[a]", START, END);
    let bad_author = good_item().replace("author: bob", "author: \"b  b\"");
    let bad_reason = good_item().replace("reason: monthly", "reason: \" monthly\"");
    let early_start = item("early", "[a]", "0000-01-01T00:00:00+01:00", "0000-01-02T00:00:00Z");
    let items = [
        good_item(),
        long,
        far,
        reversed,
        equal,
        carried,
        leading,
        doubled,
        repeated,
        empty_assets,
        blank_name,
        bad_author,
        bad_reason,
        early_start,
    ]
    .concat();
    let result = parsed(&file_of(&items))?;
    assert_eq!(result.windows.len(), 1);
    let indexes: Vec<usize> = result.refused_windows.iter().map(|window| window.index).collect();
    assert_eq!(indexes, (1..=LAST_REFUSED).collect::<Vec<usize>>());
    let reasons: Vec<&str> = result.refused_windows.iter().map(|window| window.reason.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "window duration is not valid",
            "window start is not valid",
            "window range is not valid",
            "window range is not valid",
            "window year is not valid",
            "window asset is not valid",
            "window asset is not valid",
            "window asset is not valid",
            "window assets is out of bounds",
            "window name is not valid",
            "window author is not valid",
            "window reason is not valid",
            "window year is not valid",
        ]
    );
    assert!(reasons.iter().all(|reason| !reason.contains("silence")));
    assert_eq!(skipped_reasons(&file_of(&good_item()))?, Vec::new());
    Ok(())
}


#[test]
fn one_inner_space_the_longest_asset_and_a_thirty_day_window_are_accepted() -> TestResult {
    let long_asset = "x".repeat(MAX_ASSET_BYTES as usize);
    let items = [
        item("one inner", "[\"k8s:a b\"]", START, END),
        item("long asset", &format!("[{long_asset}]"), START, END),
        item("thirty days", "[a]", START, "2026-07-01T10:00:00Z"),
        item("ahead", "[a]", "2026-07-01T00:00:00Z", "2026-07-01T01:00:00Z"),
    ]
    .concat();
    let result = parsed(&file_of(&items))?;
    assert_eq!((result.windows.len(), result.refused_windows.len()), (FOUR, 0));
    let over = format!("[{}]", "x".repeat(MAX_ASSET_BYTES as usize + 1));
    assert_eq!(skipped_reasons(&file_of(&item("over", &over, START, END)))?.len(), 1);
    assert_eq!(MAX_SILENCE_SECONDS, THIRTY_DAYS * DAY_SECONDS);
    Ok(())
}


#[test]
fn a_skipped_window_logs_a_count_and_never_a_name_an_asset_or_a_reason() -> TestResult {
    let text = file_of(&format!("{}{}", good_item(), item(MARKER, &format!("[{MARKER}, {MARKER}]"), END, START)));
    let (result, log) = logged(|| parse_file(&text, "f", fixed_now()))?;
    assert_eq!(result?.windows.len(), 1);
    assert!(log.contains("refused and skipped") && log.contains("skipped_windows=1"), "{log}");
    assert!(!log.contains(MARKER));
    Ok(())
}


#[test]
fn the_window_rules_hold_for_a_hand_built_window() -> TestResult {
    let result = parsed(&file_of(&good_item()))?;
    let window = result.windows.first().ok_or("none")?;
    assert!(validate_window_listed(window, now()?).is_ok());
    assert!(check_window_year(DateTime::<Utc>::MIN_UTC).is_err());
    assert!(check_window_year(DateTime::<Utc>::MAX_UTC).is_err());
    assert!(matches!(
        validate_window_listed(window, DateTime::<Utc>::MAX_UTC),
        Err(OncallError::InvalidSetting { field: "window start" })
    ));
    Ok(())
}


#[test]
fn the_state_names_counts_and_the_skipped_indexes_only() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("acme.yaml");
    fs::write(&file, file_of(&format!("{}{}", good_item(), item(MARKER, "[a]", END, START))))?;
    let snapshot = load(&write_index(dir.path(), &file)?)?;
    let state = silence_state(&snapshot);
    let text = state.get("silences").ok_or("no state")?;
    assert!(text.starts_with("0 silences, 1 windows, 1 windows refused, version "));
    assert_eq!(
        state.get("windows refused"),
        Some(&format!("[{SECOND_INDEX}: window range is not valid]"))
    );
    assert!(!format!("{state:?}").contains(MARKER));
    let clean = silence_state(&SilenceSnapshot::default());
    assert_eq!(clean.get("silences"), Some(&"no silence file".to_owned()));
    assert_eq!(clean.len(), 1);
    Ok(())
}


#[test]
fn a_windows_only_file_keeps_the_file_identity_rules() -> TestResult {
    let dir = tempdir()?;
    let real = dir.path().join("real.yaml");
    let text = file_of(&good_item());
    fs::write(&real, &text)?;
    let snapshot = load(&write_index(dir.path(), &real)?)?;
    let loaded = snapshot.silences.as_ref().ok_or("none")?;
    assert_eq!(loaded.version, format!("{:x}", Sha256::digest(text.as_bytes())));
    assert_eq!(loaded.windows.len(), 1);
    let link = dir.path().join("link.yaml");
    symlink(&real, &link)?;
    assert!(load(&write_index(dir.path(), &link)?).is_err());
    let fifo = dir.path().join("fifo.yaml");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(FIFO_MODE),
        0,
    )?;
    assert!(load(&write_index(dir.path(), &fifo)?).is_err());
    let globex = dir.path().join("globex.yaml");
    fs::hard_link(&real, &globex)?;
    let shared = dir.path().join("shared.yaml");
    fs::write(&shared, format!("tenants:\n  acme: {}\n  globex: {}\n", real.display(), globex.display()))?;
    let start = silence_start(&shared, "acme")?;
    assert!(load_snapshot(&shared, "acme", start.path.as_ref(), now()?).is_err());
    let index = write_index(dir.path(), &real)?;
    let swapped = dir.path().join("swapped.yaml");
    fs::write(&swapped, file_of(&item("renamed", "[b]", START, END)))?;
    let before = load(&index)?;
    fs::rename(&swapped, &real)?;
    let after = load(&index)?;
    assert_ne!(before, after);
    assert_eq!(
        after
            .silences
            .as_ref()
            .and_then(|found| found.windows.first())
            .map(|window| window.name.as_str()),
        Some("renamed")
    );
    Ok(())
}


#[test]
fn a_reload_keeps_the_old_list_on_a_whole_file_refusal_and_skips_a_bad_window_alone() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("acme.yaml");
    fs::write(&file, file_of(&good_item()))?;
    let index = write_index(dir.path(), &file)?;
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
    let first = snapshot_of(&engine);
    fs::write(&file, file_of(&good_item()).replace("[srv-1, srv-2]", &format!("!!seq [{MARKER}]")))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine), first);
    fs::write(&file, file_of(&good_item()).replace(START, "yesterday"))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert_eq!(snapshot_of(&engine), first);
    fs::write(&file, file_of(&format!("{}{}", good_item(), item(MARKER, "[a]", END, START))))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let second = snapshot_of(&engine);
    let loaded = second.silences.as_ref().ok_or("none")?;
    assert_eq!((loaded.windows.len(), loaded.refused_windows.len()), (1, 1));
    assert_ne!(loaded.version, first.silences.as_ref().ok_or("none")?.version);
    let audited: Vec<String> = receiver.try_iter().collect();
    assert_eq!(audited.len(), TWO + 1);
    assert!(audited.iter().all(|line| !line.contains(MARKER)));
    assert!(audited
        .iter()
        .any(|line| line.contains("windows refused") && line.contains("window range is not valid")));
    Ok(())
}
