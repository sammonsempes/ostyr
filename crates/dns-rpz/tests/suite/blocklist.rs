use crate::clock::now;
use crate::engine::{context, engine_for, policy_text, replace_file};
use crate::ioc::ioc;
use crate::logging::init_logging;
use crate::readback::zone_listing;
use crate::runner::succeeding_runner;
use crate::sample::sample_policy;
use crate::service::recording_audit;
use crate::types::TestResult;
use core_audit::error::AuditError;
use core_audit::model::Outcome;
use core_config::error::ConfigError;
use core_config::reload::current_config;
use core_config::reload::ReloadContext;
use core_config::types::SharedAuditFn;
use dns_rpz::blocklist::{
    audit_issues, digest_matches, issue_entry, judge_name, load_blocklists, names_of_line, never_block_names, open_list, parse_list, read_verified,
    CAPS,
};
use dns_rpz::cli::{run_round, Session};
use dns_rpz::error::{ListError, ServiceError};
use dns_rpz::heartbeat::prepare_heartbeat;
use dns_rpz::limits::{MAX_BLOCKLISTS, MAX_BLOCKLIST_FILE_BYTES, MAX_NEVER_BLOCK};
use dns_rpz::model::{Caps, Judge, ListIssue, Loaded, SkipReason};
use dns_rpz::model::{Reloader, RoundOutcome};
use dns_rpz::policy::validate_policy;
use dns_rpz::policy::{Action, Blocklist, BlocklistFormat, Policy, Rule};
use dns_rpz::run::{generate_loaded, generate_sized};
use dns_rpz::select::{compile_allow, decide, Allow};
use dns_rpz::service::read_service_settings;
use dns_rpz::types::BlocklistMemory;
use dns_rpz::types::Opened;
use intel_feeds::limits::MAX_LINE_BYTES;
use intel_feeds::model::{IocType, Tlp};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;
use time::OffsetDateTime;


const TWO: u64 = 2;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const SIX: u64 = 6;


const EIGHT: u64 = 8;


const LABEL_BYTES: usize = 60;


const LAST_LABEL_BYTES: usize = 55;


const LONG_LINE: usize = 10_000;


const CONFIDENCE: u8 = 90;


const NONE: u32 = 0;


const TWO_OPENS: u32 = 2;


const TWO_RECORDS: usize = 2;


const SMALL_CAPS: Caps = Caps {
    per_list: 2,
    total: 3,
    bytes: 1_000_000,
};


fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}


fn written(path: &Path, format: BlocklistFormat, bytes: &[u8]) -> io::Result<Blocklist> {
    fs::write(path, bytes)?;
    Ok(Blocklist {
        path: path.display().to_string(),
        format,
        sha256: Some(sha256_hex(bytes)),
        sha256_file: None,
    })
}


fn policy_of(lists: Vec<Blocklist>) -> Policy {
    Policy {
        blocklists: lists,
        ..sample_policy()
    }
}


fn loaded_with(policy: &Policy, memory: &mut BlocklistMemory, caps: &Caps) -> Result<Loaded, Box<dyn std::error::Error>> {
    init_logging();
    let allow = compile_allow(&policy.allowlist)?;
    Ok(load_blocklists(policy, &allow, memory, &open_list, caps))
}


fn loaded(policy: &Policy) -> Result<Loaded, Box<dyn std::error::Error>> {
    loaded_with(policy, &mut BlocklistMemory::new(), &CAPS)
}


fn names(loaded: &Loaded) -> Vec<&str> {
    loaded.entries.keys().map(String::as_str).collect()
}


fn skipped(loaded: &Loaded, key: &str) -> u64 {
    loaded.skipped.get(key).copied().unwrap_or(0)
}


fn long_name() -> String {
    let label = "a".repeat(LABEL_BYTES);
    format!("{label}.{label}.{label}.{}.com", "d".repeat(LAST_LABEL_BYTES))
}


fn judge() -> Judge {
    Judge {
        zone: "rpz.example.org".to_owned(),
        allowed: vec!["allowed.example.com".to_owned()],
        never_block: vec!["arpa".to_owned(), "debian.org".to_owned()],
    }
}


#[test]
fn a_domain_per_line_list_with_comments_loads() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let text = "# Title: a list\n\nads.example.com\nTracker.Example.NET.\n  spaced.example.org  \t# inline\r\n";
    let result = loaded(&policy_of(vec![written(
        &dir.path().join("a.txt"),
        BlocklistFormat::Domains,
        text.as_bytes(),
    )?]))?;
    assert_eq!(names(&result), ["ads.example.com", "spaced.example.org", "tracker.example.net"]);
    assert!(result.issues.is_empty());
    Ok(())
}


#[test]
fn a_hosts_file_loads_and_every_other_address_is_refused() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let text = "\u{feff}# hosts\r\n127.0.0.1 localhost\r\n127.0.0.1 localhost.localdomain\r\n::1 localhost\r\nfe80::1%lo0 localhost\r\n\
0.0.0.0 0.0.0.0\r\n0.0.0.0 ads.example.com tracker.example.net # two names\r\n127.0.0.1\tone.example.org\n192.168.0.1 lan.example.org\n\
0.0.0.0\n0.0.0.0 ip6-localhost broadcasthost\n";
    let result = loaded(&policy_of(vec![written(
        &dir.path().join("h.txt"),
        BlocklistFormat::Hosts,
        text.as_bytes(),
    )?]))?;
    assert_eq!(names(&result), ["ads.example.com", "one.example.org", "tracker.example.net"]);
    assert_eq!(skipped(&result, "bad_address"), THREE);
    assert_eq!(skipped(&result, "local_name"), FOUR);
    assert_eq!(skipped(&result, "numeric_name"), 1);
    assert_eq!(skipped(&result, "malformed_line"), 1);
    Ok(())
}


#[test]
fn a_byte_order_mark_is_only_dropped_on_the_first_line() -> TestResult {
    init_logging();
    let judged = |line: &str, number: u64| dns_rpz::blocklist::judged_names(line.as_bytes(), number, BlocklistFormat::Hosts, &judge());
    assert_eq!(judged("\u{feff}0.0.0.0 a.example.com", 1), [Ok("a.example.com".to_owned())]);
    assert_eq!(judged("\u{feff}0.0.0.0 a.example.com", TWO), [Err(SkipReason::BadAddress)]);
    Ok(())
}


#[test]
fn every_skipped_class_is_counted_and_never_blocked() -> TestResult {
    init_logging();
    let cases = [
        ("localhost", SkipReason::LocalName),
        ("localhost.localdomain", SkipReason::LocalName),
        ("box.localhost", SkipReason::LocalName),
        ("broadcasthost", SkipReason::LocalName),
        ("ip6-loopback", SkipReason::LocalName),
        ("ip6-anything", SkipReason::LocalName),
        ("com", SkipReason::TooBroad),
        ("co.uk", SkipReason::TooBroad),
        ("github.io", SkipReason::TooBroad),
        ("1.2.3.4", SkipReason::NumericName),
        ("0.0.0.0", SkipReason::NumericName),
        ("example.123", SkipReason::NumericName),
        ("", SkipReason::InvalidName),
        (".", SkipReason::InvalidName),
        ("a..example.com", SkipReason::InvalidName),
        ("ads.example.com..", SkipReason::InvalidName),
        ("*.ads.example.com", SkipReason::InvalidName),
        ("||ads.example.com^", SkipReason::InvalidName),
        ("under_score.example.com", SkipReason::InvalidName),
        ("x.rpz-client-ip.example.com", SkipReason::RpzLabel),
        ("rpz-ip.example.com", SkipReason::RpzLabel),
        ("host.in-addr.arpa", SkipReason::NeverBlocked),
        ("ftp.debian.org", SkipReason::NeverBlocked),
        ("debian.org", SkipReason::NeverBlocked),
        ("allowed.example.com", SkipReason::Allowlisted),
        ("deep.allowed.example.com", SkipReason::Allowlisted),
    ];
    cases
        .into_iter()
        .try_for_each(|(text, reason)| (judge_name(text, &judge()) == Err(reason)).then_some(()).ok_or(text))
        .map_err(|text| format!("{text} was not refused as expected"))?;
    assert_eq!(judge_name("ads.example.com.", &judge()), Ok("ads.example.com".to_owned()));
    assert_eq!(judge_name("XN--BCHER-KVA.example", &judge()), Ok("xn--bcher-kva.example".to_owned()));
    assert_eq!(judge_name(&long_name(), &judge()), Err(SkipReason::InvalidName));
    Ok(())
}


#[test]
fn a_parent_of_an_allowlisted_name_is_still_blocked_exactly() -> TestResult {
    init_logging();
    assert_eq!(judge_name("example.com", &judge()), Ok("example.com".to_owned()));
    Ok(())
}


#[test]
fn a_domains_line_with_several_fields_is_malformed_and_a_hosts_line_judges_each_name() -> TestResult {
    init_logging();
    assert_eq!(
        names_of_line("a.example.com b.example.com", BlocklistFormat::Domains),
        Err(SkipReason::MalformedLine)
    );
    assert_eq!(names_of_line("# only a comment", BlocklistFormat::Domains), Ok(Vec::new()));
    assert_eq!(
        names_of_line("0.0.0.0 a.example.com   b.example.com", BlocklistFormat::Hosts),
        Ok(vec!["a.example.com", "b.example.com"])
    );
    assert_eq!(names_of_line("", BlocklistFormat::Hosts), Ok(Vec::new()));
    assert_eq!(names_of_line("0.0.0.0", BlocklistFormat::Hosts), Err(SkipReason::MalformedLine));
    assert_eq!(names_of_line("::1 localhost", BlocklistFormat::Hosts), Err(SkipReason::BadAddress));
    assert_eq!(
        names_of_line("0.0.0.00 a.example.com", BlocklistFormat::Hosts),
        Err(SkipReason::BadAddress)
    );
    Ok(())
}


#[test]
fn a_refused_line_never_stops_the_rest_and_only_five_line_numbers_are_kept() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let mut text = String::new();
    (0..EIGHT).for_each(|_| text.push_str("bad_name.example.com\n"));
    text.push_str(&format!("{}\n", "x".repeat(MAX_LINE_BYTES + 1)));
    text.push_str("good.example.com\n");
    let mut bytes = text.into_bytes();
    bytes.extend_from_slice(b"\xff\xfe.example.com\nlast.example.com\n");
    let result = loaded(&policy_of(vec![written(&dir.path().join("a.txt"), BlocklistFormat::Domains, &bytes)?]))?;
    assert_eq!(names(&result), ["good.example.com", "last.example.com"]);
    assert_eq!(skipped(&result, "invalid_name"), EIGHT);
    assert_eq!(skipped(&result, "malformed_line"), TWO);
    let report = result.reports.first().ok_or("no report")?;
    assert_eq!(report.kept, TWO);
    assert_eq!(report.first_lines, [1, TWO, THREE, FOUR, FIVE]);
    Ok(())
}


#[test]
fn a_line_of_ten_thousand_characters_is_refused_alone() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let text = format!("{}\nok.example.com\n", "a".repeat(LONG_LINE));
    let result = loaded(&policy_of(vec![written(
        &dir.path().join("a.txt"),
        BlocklistFormat::Domains,
        text.as_bytes(),
    )?]))?;
    assert_eq!(names(&result), ["ok.example.com"]);
    assert_eq!(skipped(&result, "invalid_name"), 1);
    Ok(())
}


#[test]
fn the_allowlist_and_the_never_block_names_win_over_a_list() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let text = "bank.example.net\nwww.bank.example.net\nads.example.com\nrpz.example.org\nx.rpz.example.org\nsink.example.org\ndeb.debian.org\n\
mine.example.io\nhost.in-addr.arpa\n";
    let mut policy = policy_of(vec![written(&dir.path().join("a.txt"), BlocklistFormat::Domains, text.as_bytes())?]);
    policy.allowlist.domains = vec!["bank.example.net".to_owned()];
    policy.never_block = vec!["debian.org".to_owned(), "mine.example.io".to_owned()];
    policy.actions.ipv4 = Rule {
        action: Action::Cname("sink.example.org".to_owned()),
        min_confidence: 0,
    };
    policy.unbound.action_override = Some(Action::Cname("other-sink.example.org".to_owned()));
    let result = loaded(&policy)?;
    assert_eq!(names(&result), ["ads.example.com"]);
    assert_eq!(skipped(&result, "allowlisted"), TWO);
    assert_eq!(skipped(&result, "never_blocked"), SIX);
    assert_eq!(
        never_block_names(&policy),
        [
            "arpa",
            "rpz.example.org",
            "sink.example.org",
            "other-sink.example.org",
            "debian.org",
            "mine.example.io"
        ]
    );
    Ok(())
}


#[test]
fn the_name_caps_are_named_when_hit_and_checked_before_the_entry_is_built() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let first = written(
        &dir.path().join("a.txt"),
        BlocklistFormat::Domains,
        b"a1.example.com\na2.example.com\na3.example.com\n",
    )?;
    let second = written(
        &dir.path().join("b.txt"),
        BlocklistFormat::Domains,
        b"b1.example.com\nb2.example.com\nb3.example.com\n",
    )?;
    let result = loaded_with(&policy_of(vec![first, second]), &mut BlocklistMemory::new(), &SMALL_CAPS)?;
    assert_eq!(names(&result), ["a1.example.com", "a2.example.com", "b1.example.com"]);
    assert_eq!(skipped(&result, "over_list_cap"), 1);
    assert_eq!(skipped(&result, "over_total_cap"), TWO);
    Ok(())
}


#[test]
fn a_duplicate_inside_the_lists_is_counted_once_kept_once() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let first = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"a.example.com\na.example.com\n")?;
    let second = written(&dir.path().join("b.txt"), BlocklistFormat::Hosts, b"0.0.0.0 a.example.com\n")?;
    let result = loaded(&policy_of(vec![first, second]))?;
    assert_eq!(names(&result), ["a.example.com"]);
    assert_eq!(skipped(&result, "duplicate"), TWO);
    Ok(())
}


#[test]
fn every_blocklist_name_is_an_exact_nxdomain_without_a_wildcard() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let policy = policy_of(vec![written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"ads.example.com\n")?]);
    assert!(policy.wildcard);
    let result = loaded(&policy)?;
    let entry = result.entries.get("ads.example.com").ok_or("no entry")?;
    assert!(!entry.wildcard && entry.blocklist && entry.rdata == "." && entry.action == "nxdomain");
    let zone_dir = tempdir()?;
    let summary = generate_loaded(
        &policy,
        &mut Cursor::new(Vec::new()),
        None,
        now(),
        &zone_dir.path().join("counter"),
        &zone_dir.path().join("zone.db"),
        result,
    )?;
    let zone = fs::read_to_string(zone_dir.path().join("zone.db"))?;
    assert!(
        zone.contains("ads.example.com IN CNAME .\n") && !zone.contains("*.ads.example.com"),
        "{zone}"
    );
    assert_eq!(summary.records, 1);
    Ok(())
}


fn domain_line(value: &str, confidence: u8) -> Result<String, serde_json::Error> {
    serde_json::to_string(&ioc(IocType::Domain, value, confidence, Tlp::Green)).map(|line| line + "\n")
}


#[test]
fn an_intelligence_entry_wins_its_owner_and_ranks_before_every_blocklist_name() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let bytes = b"intel.example.com\nads.example.com\nzzz.example.com\ncom\n";
    let mut policy = policy_of(vec![written(&dir.path().join("a.txt"), BlocklistFormat::Domains, bytes)?]);
    policy.min_confidence = 0;
    policy.actions.domain = Rule {
        action: Action::Passthru,
        min_confidence: 0,
    };
    policy.max_records = TWO_RECORDS;
    let zone_dir = tempdir()?;
    let input = domain_line("intel.example.com", 0)? + &domain_line("x.rpz-client-ip.example.com", 0)?;
    let summary = generate_sized(
        &policy,
        &mut Cursor::new(input.into_bytes()),
        None,
        now(),
        &zone_dir.path().join("counter"),
        &zone_dir.path().join("zone.db"),
    )?;
    let zone = fs::read_to_string(zone_dir.path().join("zone.db"))?;
    assert!(
        zone.contains("intel.example.com IN CNAME rpz-passthru.") && !zone.contains("ads.example.com"),
        "{zone}"
    );
    assert_eq!(summary.dropped_by_cap, TWO);
    assert_eq!(summary.skipped.get("duplicate"), Some(&1));
    assert_eq!(summary.skipped.get("too_broad"), Some(&1));
    assert_eq!(summary.skipped.get("rpz_label"), Some(&1));
    assert_eq!(summary.records, TWO);
    Ok(())
}


#[test]
fn an_intelligence_domain_with_an_rpz_label_is_refused() -> TestResult {
    init_logging();
    let candidate = ioc(IocType::Domain, "x.rpz-client-ip.example.com", CONFIDENCE, Tlp::Green);
    assert_eq!(decide(&candidate, &sample_policy(), &Allow::default(), now()), Err(SkipReason::RpzLabel));
    Ok(())
}


#[test]
fn a_digest_mismatch_or_a_missing_file_keeps_the_previous_names_and_is_named() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let path = dir.path().join("a.txt");
    let original = written(&path, BlocklistFormat::Domains, b"old.example.com\n")?;
    let other = written(&dir.path().join("b.txt"), BlocklistFormat::Domains, b"other.example.com\n")?;
    let policy = policy_of(vec![original.clone(), other]);
    let mut memory = BlocklistMemory::new();
    let first = loaded_with(&policy, &mut memory, &CAPS)?;
    assert_eq!(names(&first), ["old.example.com", "other.example.com"]);
    fs::write(&path, b"poisoned.example.com\n")?;
    let second = loaded_with(&policy, &mut memory, &CAPS)?;
    assert_eq!(names(&second), ["old.example.com", "other.example.com"]);
    assert_eq!(second.issues.len(), 1);
    let issue = second.issues.first().ok_or("no issue")?;
    assert!(
        issue.kept_previous && issue.reason.contains("SHA-256") && issue.path == original.path,
        "{issue:?}"
    );
    fs::remove_file(&path)?;
    let third = loaded_with(&policy, &mut memory, &CAPS)?;
    assert_eq!(names(&third), ["old.example.com", "other.example.com"]);
    assert!(third.issues.first().ok_or("no issue")?.reason.contains("cannot be opened"));
    fs::write(&path, b"old.example.com\n")?;
    let fourth = loaded_with(&policy, &mut memory, &CAPS)?;
    assert!(fourth.issues.is_empty());
    Ok(())
}


#[test]
fn after_a_restart_a_list_that_fails_its_pin_loads_empty_and_is_named() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let mut list = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"old.example.com\n")?;
    list.sha256 = Some(sha256_hex(b"something else"));
    let result = loaded(&policy_of(vec![list]))?;
    assert!(result.entries.is_empty() && result.reports.is_empty());
    assert!(!result.issues.first().ok_or("no issue")?.kept_previous);
    Ok(())
}


#[test]
fn a_list_dropped_from_the_policy_is_forgotten_by_the_memory() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let mut memory = BlocklistMemory::new();
    let kept = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"old.example.com\n")?;
    loaded_with(&policy_of(vec![kept.clone()]), &mut memory, &CAPS)?;
    assert_eq!(memory.len(), 1);
    loaded_with(&policy_of(Vec::new()), &mut memory, &CAPS)?;
    assert!(memory.is_empty());
    Ok(())
}


#[test]
fn each_list_is_opened_once_and_the_same_bytes_are_hashed_and_parsed() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let first = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"a.example.com\n")?;
    let second = written(&dir.path().join("b.txt"), BlocklistFormat::Domains, b"b.example.com\n")?;
    let opens = Cell::new(NONE);
    let counting = |path: &Path, label: &str| -> Result<File, ConfigError> {
        opens.set(opens.get() + 1);
        open_list(path, label)
    };
    let policy = policy_of(vec![first, second]);
    let allow = compile_allow(&policy.allowlist)?;
    load_blocklists(&policy, &allow, &mut BlocklistMemory::new(), &counting, &CAPS);
    assert_eq!(opens.get(), TWO_OPENS);
    Ok(())
}


#[test]
fn a_file_that_swaps_content_after_the_open_cannot_pass_the_pin_with_other_bytes() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let pinned = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"good.example.com\n")?;
    let swapping = |path: &Path, label: &str| -> Result<File, ConfigError> {
        let handle = open_list(path, label)?;
        fs::remove_file(path).map_err(|source| ConfigError::Io {
            file: label.to_owned(),
            source,
        })?;
        fs::write(path, b"evil.example.com\n").map_err(|source| ConfigError::Io {
            file: label.to_owned(),
            source,
        })?;
        Ok(handle)
    };
    let verified = read_verified(&swapping, &pinned, CAPS.bytes)?;
    assert_eq!(verified, b"good.example.com\n");
    Ok(())
}


#[test]
fn the_read_failures_are_named() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let listed = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"a.example.com\n")?;
    assert!(matches!(read_verified(&open_list, &listed, 1), Err(ListError::OverBudget(1))));
    let sparse = dir.path().join("sparse");
    File::create(&sparse)?.set_len(MAX_BLOCKLIST_FILE_BYTES + 1)?;
    let huge = Blocklist {
        path: sparse.display().to_string(),
        format: BlocklistFormat::Domains,
        sha256: Some(sha256_hex(b"")),
        sha256_file: None,
    };
    assert!(matches!(read_verified(&open_list, &huge, CAPS.bytes), Err(ListError::TooLarge(_))));
    let write_only = |path: &Path, _label: &str| -> Result<File, ConfigError> {
        OpenOptions::new().write(true).open(path).map_err(|source| ConfigError::Io {
            file: "write only".to_owned(),
            source,
        })
    };
    assert!(matches!(read_verified(&write_only, &listed, CAPS.bytes), Err(ListError::Read(_))));
    let missing = Blocklist {
        path: dir.path().join("missing").display().to_string(),
        ..listed.clone()
    };
    assert!(matches!(read_verified(&open_list, &missing, CAPS.bytes), Err(ListError::Open(_))));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_file_whose_size_changed_during_the_read_is_refused() -> TestResult {
    init_logging();
    let proc_file = Blocklist {
        path: "/proc/self/cmdline".to_owned(),
        format: BlocklistFormat::Domains,
        sha256: Some(sha256_hex(b"")),
        sha256_file: None,
    };
    assert!(matches!(read_verified(&open_list, &proc_file, CAPS.bytes), Err(ListError::Changed)));
    Ok(())
}


#[test]
fn the_pin_is_compared_without_case_and_with_trimmed_blanks() -> TestResult {
    init_logging();
    let pin = sha256_hex(b"abc").to_uppercase();
    assert!(digest_matches(b"abc", &format!(" {pin}\n")));
    assert!(!digest_matches(b"abd", &pin));
    Ok(())
}


#[test]
fn a_failed_list_is_audited_with_fixed_text_and_an_audit_failure_is_survived() -> TestResult {
    init_logging();
    init_logging();
    let context = ReloadContext {
        actor_id: "dns-rpz".to_owned(),
        tenant: "example".to_owned(),
        module: "dns-rpz".to_owned(),
        target: "policy.yaml".to_owned(),
        origin: "dns-rpz-reload".to_owned(),
    };
    let issue = ListIssue {
        path: "/lists/a.txt".to_owned(),
        reason: "does not match its pinned SHA-256".to_owned(),
        kept_previous: true,
    };
    let entry = issue_entry(&context, &issue);
    assert_eq!(entry.action, "dns-rpz.blocklist_failed");
    assert_eq!(entry.target, "/lists/a.txt");
    assert_eq!(entry.outcome, Outcome::Failure);
    assert_eq!(
        entry.parameters.get("result").map(String::as_str),
        Some("does not match its pinned SHA-256; previous names kept")
    );
    let empty = issue_entry(
        &context,
        &ListIssue {
            kept_previous: false,
            ..issue.clone()
        },
    );
    assert!(empty.parameters.get("result").is_some_and(|text| text.ends_with("no names loaded")));
    let refusing: Box<SharedAuditFn> = Box::new(|_entry| Err(AuditError::LogPoisoned));
    audit_issues(&[issue], &*refusing, &context);
    Ok(())
}


#[test]
fn parse_list_reports_the_path_and_counts_per_reason() -> TestResult {
    init_logging();
    let list = Blocklist {
        path: "/lists/a.txt".to_owned(),
        format: BlocklistFormat::Domains,
        sha256: Some(String::new()),
        sha256_file: None,
    };
    let mut entries = BTreeMap::new();
    let mut taken = 0;
    let report = parse_list(b"a.example.com\ncom\n", &list, &judge(), &CAPS, &mut entries, &mut taken);
    assert_eq!((report.path.as_str(), report.kept, taken), ("/lists/a.txt", 1, 1));
    assert_eq!(report.refused.get("too_broad"), Some(&1));
    assert_eq!(report.first_lines, [TWO]);
    let rule = Allow::default();
    assert!(rule.domains.is_empty());
    Ok(())
}


fn sample_list(path: &str, sha256: &str) -> Blocklist {
    Blocklist {
        path: path.to_owned(),
        format: BlocklistFormat::Hosts,
        sha256: Some(sha256.to_owned()),
        sha256_file: None,
    }
}


const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


#[test]
fn the_blocklist_settings_are_validated() -> TestResult {
    init_logging();
    let valid = |policy: &Policy| validate_policy(policy).is_ok();
    assert!(valid(&policy_of(vec![sample_list("/lists/a.txt", PIN)])));
    assert!(!valid(&policy_of(
        (0..=MAX_BLOCKLISTS)
            .map(|index| sample_list(&format!("/lists/{index}.txt"), PIN))
            .collect()
    )));
    assert!(valid(&policy_of(
        (0..MAX_BLOCKLISTS)
            .map(|index| sample_list(&format!("/lists/{index}.txt"), PIN))
            .collect()
    )));
    assert!(!valid(&policy_of(vec![sample_list("lists/relative.txt", PIN)])));
    assert!(!valid(&policy_of(vec![sample_list("/lists/a\"b.txt", PIN)])));
    assert!(!valid(&policy_of(vec![sample_list("", PIN)])));
    assert!(!valid(&policy_of(vec![sample_list("/lists/a.txt", "abc")])));
    assert!(!valid(&policy_of(vec![sample_list("/lists/a.txt", &PIN.replace('0', "g"))])));
    assert!(!valid(&policy_of(vec![
        sample_list("/lists/a.txt", PIN),
        sample_list("/lists/a.txt", PIN)
    ])));
    let never = |names: Vec<String>| Policy {
        never_block: names,
        ..sample_policy()
    };
    assert!(valid(&never(vec!["debian.org".to_owned()])));
    assert!(!valid(&never(vec!["Debian.org".to_owned()])));
    assert!(!valid(&never(
        (0..=MAX_NEVER_BLOCK).map(|index| format!("n{index}.example.com")).collect()
    )));
    Ok(())
}


#[test]
fn the_blocklist_settings_come_from_the_policy_file() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let path = dir.path().join("policy.yaml");
    let text = format!(
        "{}blocklists:\n  - path: /lists/a.txt\n    format: hosts\n    sha256: {PIN}\n  - path: /lists/b.txt\n    format: domains\n    sha256: {PIN}\n\
never_block: [debian.org]\n",
        policy_text("")
    );
    replace_file(&path, &text)?;
    let policy = current_config(&engine_for(&path)?);
    assert_eq!(policy.blocklists.len(), TWO_RECORDS);
    assert_eq!(policy.blocklists.get(1).map(|list| list.format), Some(BlocklistFormat::Domains));
    assert_eq!(policy.never_block, ["debian.org"]);
    let defaults = current_config(&engine_for(&{
        replace_file(&path, &policy_text(""))?;
        path.clone()
    })?);
    assert!(defaults.blocklists.is_empty() && defaults.never_block.is_empty());
    Ok(())
}


#[test]
fn a_round_loads_the_lists_audits_a_failure_and_keeps_the_previous_names() -> TestResult {
    init_logging();
    init_logging();
    let dir = tempdir()?;
    let list_path = dir.path().join("list.txt");
    let pinned = written(&list_path, BlocklistFormat::Domains, b"ads.example.com\ntracker.example.net\n")?;
    let policy_file = dir.path().join("policy.yaml");
    let extra = format!(
        "blocklists:\n  - path: {}\n    format: domains\n    sha256: {}\n",
        pinned.path,
        pinned.sha256.as_deref().ok_or("no digest")?
    );
    replace_file(&policy_file, &policy_text(&extra))?;
    let engine = engine_for(&policy_file)?;
    let actions = Arc::new(Mutex::new(Vec::new()));
    let sink = recording_audit(&actions);
    let zone_context = context();
    let zone = dir.path().join("zone.db");
    let reloader = Reloader {
        runner: &succeeding_runner,
        readback: &|_: &str, _: &[String], _: Duration| zone_listing(&zone),
        now: &std::time::Instant::now,
        audit: &*sink,
        context: &zone_context,
    };
    let rejected = AtomicU64::new(0);
    let open_nothing = |_now: OffsetDateTime| -> io::Result<Opened> { Ok((Box::new(Cursor::new(Vec::new())), None)) };
    let mut report = Vec::new();
    let mut memory = BlocklistMemory::new();
    let mut session = Session {
        split: None,
        blocklists: &mut memory,
        engine: &engine,
        clock: &now,
        open: &open_nothing,
        rejected: &rejected,
        counter: &dir.path().join("counter"),
        output: &zone,
        report: &mut report,
        reloader: &reloader,
    };
    assert_eq!(run_round(&mut session)?, RoundOutcome::Published);
    assert!(fs::read_to_string(&zone)?.contains("ads.example.com IN CNAME .\n"));
    fs::write(&list_path, b"poisoned.example.com\n")?;
    assert_eq!(run_round(&mut session)?, RoundOutcome::Published);
    let after = fs::read_to_string(&zone)?;
    assert!(
        after.contains("tracker.example.net IN CNAME .\n") && !after.contains("poisoned"),
        "{after}"
    );
    let seen = actions.lock().map_err(|_| "poisoned lock")?;
    assert_eq!(seen.iter().filter(|action| action.as_str() == "dns-rpz.blocklist_failed").count(), 1);
    Ok(())
}


#[test]
fn a_blocklist_path_is_refused_as_a_heartbeat_path() -> TestResult {
    init_logging();
    let root = tempdir()?;
    let state = root.path().join("state");
    fs::create_dir_all(&state)?;
    let listed = root.path().join("run").join("list.txt");
    fs::create_dir_all(root.path().join("run"))?;
    let extra = format!("blocklists:\n  - path: {}\n    format: domains\n    sha256: {PIN}\n", listed.display());
    replace_file(&state.join("policy.yaml"), &policy_text(&extra))?;
    let base = state.display();
    let settings_file = state.join("service.yaml");
    fs::write(
        &settings_file,
        format!(
            "policy_file: {base}/policy.yaml\naudit_file: {base}/audit.log\nioc_source: {base}/iocs.jsonl\ncounter_file: {base}/counter\n\
zone_file: {base}/zone.db\ninterval_seconds: 60\nheartbeat_file: {}\n",
            listed.display()
        ),
    )?;
    let settings = read_service_settings(&settings_file)?;
    assert!(matches!(prepare_heartbeat(&settings, &settings_file), Err(ServiceError::Invalid(text)) if text.starts_with("heartbeat_file ")));
    Ok(())
}


#[cfg(not(unix))]
#[test]
fn a_pin_file_is_refused_by_name_off_unix() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let mut list = written(&dir.path().join("a.txt"), BlocklistFormat::Domains, b"ads.example.com\n")?;
    let pin = dir.path().join("a.sha256");
    fs::write(&pin, list.sha256.take().ok_or("no digest")?)?;
    list.sha256_file = Some(pin.display().to_string());
    assert!(matches!(read_verified(&open_list, &list, CAPS.bytes), Err(ListError::PinUnsupported)));
    Ok(())
}
