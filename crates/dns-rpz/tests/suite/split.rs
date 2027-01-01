use crate::engine::context;
use crate::fixtures::fixture;
use crate::logging::init_logging;
use crate::memory::LimitedWriter;
use crate::runner::succeeding_runner;
use crate::sample::sample_policy;
use crate::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::types::SharedAuditFn;
#[cfg(unix)]
use dns_rpz::limits::ZONE_FILE_MODE;
use dns_rpz::limits::{COMMAND_COUNT, MAX_SPLIT_BYTES, MAX_SPLIT_RECORDS};
use dns_rpz::model::{CommandStatus, Reloader, SplitOutcome, SplitSession};
use dns_rpz::policy::{Action, Policy};
use dns_rpz::split::{
    apply_shadow, check_links, count_flattened, expected_records, flatten, listed_records, normal_rdata, position, read_split_file, read_split_text,
    render_commands, render_include, shadow_and_flatten, split_round, validate_split, RecordKind, SplitError, SplitRecord,
};
use dns_rpz::types::{InputRunnerFn, Triggers};
use std::fs;
use std::io::{self, Cursor, Read};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::tempdir;


const OVER_RECORDS: usize = MAX_SPLIT_RECORDS + 1;


const LONG_LABEL: usize = 63;


const FIRST_COMMAND: usize = 1;


const BAD_BYTE: u8 = 0xff;


const TTL: u32 = 60;


const THREE: usize = 3;


const TWO: usize = 2;


const FIRST_HOST: usize = 10;


const NAS_SET_SIZE: u64 = 4;


const SMALL_CAP: usize = 5;


const ALIASES: usize = 999;


const LISTED_COUNT: usize = 4;


const SKIPPED_BY_SHADOW: u64 = 4;


const INTERVAL: u64 = 60;


const HANG_GUARD_SECONDS: u64 = 60;


#[cfg(unix)]
const MODE_MASK: u32 = 0o777;


const HEAD: &str = "zone: home.example.org\nrecords:\n";


fn record(name: &str, kind: &str, value: &str) -> String {
    format!("  - name: {name}\n    type: {kind}\n    value: {value}\n")
}


fn file_of(extra: &str) -> String {
    format!("{HEAD}{extra}")
}


fn refusal_of(text: &str, policy: &Policy) -> Result<String, io::Error> {
    let dir = tempdir()?;
    let path = dir.path().join("split-horizon.yaml");
    fs::write(&path, text)?;
    Ok(match read_split_file(&path).and_then(|file| validate_split(&file, policy)) {
        Ok(_file) => String::new(),
        Err(failure) => format!("{failure}"),
    })
}


fn assert_refused(text: &str, expected: &str) -> TestResult {
    let refusal = refusal_of(text, &sample_policy())?;
    assert!(refusal.contains(expected), "expected `{expected}`, got `{refusal}`");
    Ok(())
}


#[test]
fn the_fixture_renders_to_its_snapshot_twice_with_the_same_bytes() -> TestResult {
    let file = read_split_file(&fixture("split-horizon.yaml"))?;
    let valid = validate_split(&file, &sample_policy())?;
    let lines: Vec<String> = flatten(&valid.records)
        .iter()
        .map(|item| dns_rpz::split::record_line(item, valid.ttl))
        .collect();
    let first = render_include(&valid.zone, &lines);
    let again = validate_split(&read_split_file(&fixture("split-horizon.yaml"))?, &sample_policy())?;
    let again_lines: Vec<String> = flatten(&again.records)
        .iter()
        .map(|item| dns_rpz::split::record_line(item, again.ttl))
        .collect();
    assert_eq!(first, render_include(&again.zone, &again_lines));
    assert_eq!(first, fs::read_to_string(fixture("expected.split.conf"))?);
    Ok(())
}


#[test]
fn the_refusal_table_names_each_refusal() -> TestResult {
    let ok = record("nas.home.example.org", "a", "192.0.2.10");
    let table: Vec<(&str, String, &str)> = vec![
        (
            "non-ASCII byte",
            file_of(&record("n\u{e9}.home.example.org", "a", "192.0.2.10")),
            "printable ASCII",
        ),
        ("tab", file_of(&ok).replace("  - name", "\t- name"), "printable ASCII"),
        ("hash", format!("{}# note\n", file_of(&ok)), "`#`"),
        ("anchor", file_of(&ok).replace("name: nas", "name: &x nas"), "YAML tag"),
        ("tag", file_of(&ok).replace("value: 192", "value: !!str 192"), "YAML tag"),
        (
            "flow",
            format!("{HEAD}  - {{name: a.home.example.org, type: a, value: 192.0.2.1}}\n"),
            "flow collection",
        ),
        (
            "duplicate key",
            file_of(&ok).replace("type: a", "type: a\n    type: a"),
            "not valid at line",
        ),
        (
            "unknown key",
            file_of(&ok).replace("type: a", "type: a\n    extra: 1"),
            "not valid at line",
        ),
        ("missing zone", "ttl: 60\n".to_owned(), "not valid at line"),
        (
            "a record list that is not a list",
            "zone: home.example.org\nrecords: 3\n".to_owned(),
            "not valid at line",
        ),
        ("single label zone", file_of(&ok).replace("home.example.org\n", "com\n"), "single label"),
        ("arpa", "zone: arpa\n".to_owned(), "single label"),
        ("in-addr.arpa", "zone: 10.in-addr.arpa\n".to_owned(), "reserved"),
        ("ip6.arpa", "zone: x.ip6.arpa\n".to_owned(), "reserved"),
        ("mdns", "zone: lab.local\n".to_owned(), "reserved"),
        ("localhost", "zone: a.localhost\n".to_owned(), "reserved"),
        ("under the RPZ zone", "zone: x.rpz.example.org\n".to_owned(), "overlaps the RPZ"),
        ("above the RPZ zone", "zone: example.org\n".to_owned(), "overlaps the RPZ"),
        ("uppercase zone", "zone: Home.example.org\n".to_owned(), "zone is not a canonical"),
        ("trailing dot zone", "zone: home.example.org.\n".to_owned(), "zone is not a canonical"),
        (
            "outside the zone",
            file_of(&record("nas.other.example.org", "a", "192.0.2.10")),
            "outside the zone",
        ),
        (
            "uppercase name",
            file_of(&record("NAS.home.example.org", "a", "192.0.2.10")),
            "record name is not a canonical",
        ),
        (
            "trailing dot name",
            file_of(&record("nas.home.example.org.", "a", "192.0.2.10")),
            "record name is not a canonical",
        ),
        (
            "underscore name",
            file_of(&record("_acme.home.example.org", "a", "192.0.2.10")),
            "record name is not a canonical",
        ),
        (
            "wildcard name",
            file_of(&record("'*.home.example.org'", "a", "192.0.2.10")),
            "record name is not a canonical",
        ),
        (
            "254 byte name",
            file_of(&record(
                &format!("{0}.{0}.{0}.{0}.home.example.org", "a".repeat(LONG_LABEL)),
                "a",
                "192.0.2.10",
            )),
            "record name is not a canonical",
        ),
        (
            "unspecified",
            file_of(&record("nas.home.example.org", "a", "0.0.0.0")),
            "address not allowed",
        ),
        (
            "loopback",
            file_of(&record("nas.home.example.org", "a", "127.0.0.1")),
            "address not allowed",
        ),
        (
            "metadata",
            file_of(&record("nas.home.example.org", "a", "169.254.169.254")),
            "address not allowed",
        ),
        (
            "multicast",
            file_of(&record("nas.home.example.org", "a", "224.0.0.1")),
            "address not allowed",
        ),
        (
            "broadcast",
            file_of(&record("nas.home.example.org", "a", "255.255.255.255")),
            "address not allowed",
        ),
        (
            "not an address",
            file_of(&record("nas.home.example.org", "a", "nas")),
            "address not allowed",
        ),
        (
            "ipv4 in aaaa",
            file_of(&record("nas.home.example.org", "aaaa", "192.0.2.10")),
            "address not allowed",
        ),
        (
            "ipv6 in a",
            file_of(&record("nas.home.example.org", "a", "fd00::10")),
            "address not allowed",
        ),
        (
            "mapped metadata",
            file_of(&record("nas.home.example.org", "aaaa", "'::ffff:169.254.169.254'")),
            "address not allowed",
        ),
        (
            "mapped loopback",
            file_of(&record("nas.home.example.org", "aaaa", "'::ffff:127.0.0.1'")),
            "address not allowed",
        ),
        (
            "v6 unspecified",
            file_of(&record("nas.home.example.org", "aaaa", "'::'")),
            "address not allowed",
        ),
        (
            "v6 loopback",
            file_of(&record("nas.home.example.org", "aaaa", "'::1'")),
            "address not allowed",
        ),
        (
            "v6 multicast",
            file_of(&record("nas.home.example.org", "aaaa", "'ff02::1'")),
            "address not allowed",
        ),
        (
            "v6 metadata",
            file_of(&record("nas.home.example.org", "aaaa", "'fd00:ec2::254'")),
            "address not allowed",
        ),
        (
            "cname off zone",
            file_of(&record("a.home.example.org", "cname", "www.other.example.org")),
            "outside the zone",
        ),
        (
            "cname uppercase",
            file_of(&record("a.home.example.org", "cname", "NAS.home.example.org")),
            "CNAME target is not a canonical",
        ),
        (
            "cname at the apex",
            file_of(&record("home.example.org", "cname", "nas.home.example.org")),
            "CNAME at the apex",
        ),
        (
            "cname plus a",
            file_of(&format!(
                "{}{}",
                record("a.home.example.org", "cname", "nas.home.example.org"),
                record("a.home.example.org", "a", "192.0.2.10")
            )),
            "CNAME next to another",
        ),
        (
            "two cnames",
            file_of(&format!(
                "{}{}",
                record("a.home.example.org", "cname", "nas.home.example.org"),
                record("a.home.example.org", "cname", "nas2.home.example.org")
            )),
            "CNAME next to another",
        ),
        ("duplicate record", file_of(&format!("{ok}{ok}")), "duplicate record"),
        (
            "cname loop",
            file_of(&format!(
                "{}{}",
                record("a.home.example.org", "cname", "b.home.example.org"),
                record("b.home.example.org", "cname", "a.home.example.org")
            )),
            "itself a CNAME",
        ),
        (
            "cname self alias",
            file_of(&record("a.home.example.org", "cname", "a.home.example.org")),
            "itself a CNAME",
        ),
        (
            "cname chain",
            file_of(&format!(
                "{}{}{}",
                record("a.home.example.org", "cname", "b.home.example.org"),
                record("b.home.example.org", "cname", "nas.home.example.org"),
                record("nas.home.example.org", "a", "192.0.2.10")
            )),
            "itself a CNAME",
        ),
        (
            "cname to a name with no address",
            file_of(&format!(
                "{}{}",
                record("a.home.example.org", "cname", "nas.home.example.org"),
                record("other.home.example.org", "a", "192.0.2.10")
            )),
            "no address record",
        ),
        (
            "ttl zero",
            file_of(&ok).replace("zone: home.example.org\n", "zone: home.example.org\nttl: 0\n"),
            "ttl out of range",
        ),
        (
            "ttl high",
            file_of(&ok).replace("zone: home.example.org\n", "zone: home.example.org\nttl: 3601\n"),
            "ttl out of range",
        ),
    ];
    table.iter().try_for_each(|(label, text, expected)| {
        let refusal = refusal_of(text, &sample_policy())?;
        assert!(refusal.contains(expected), "{label}: expected `{expected}`, got `{refusal}`");
        Ok::<(), io::Error>(())
    })?;
    Ok(())
}


#[test]
fn an_alias_of_an_addressed_name_passes() -> TestResult {
    let alias = format!(
        "{}{}",
        record("a.home.example.org", "cname", "nas.home.example.org"),
        record("nas.home.example.org", "aaaa", "'fd00::10'")
    );
    assert_eq!(refusal_of(&file_of(&alias), &sample_policy())?, "");
    Ok(())
}


#[test]
fn legitimate_files_pass() -> TestResult {
    let two = format!(
        "{}{}",
        record("nas.home.example.org", "a", "192.0.2.10"),
        record("nas.home.example.org", "a", "192.0.2.11")
    );
    assert_eq!(refusal_of(&file_of(&two), &sample_policy())?, "");
    assert_eq!(refusal_of("zone: home.arpa\n", &sample_policy())?, "");
    assert_eq!(
        refusal_of(&file_of(&record("n.home.example.org", "aaaa", "'fd00::10'")), &sample_policy())?,
        ""
    );
    assert_eq!(
        refusal_of(&file_of(&record("n.home.example.org", "aaaa", "'::ffff:192.0.2.5'")), &sample_policy())?,
        ""
    );
    Ok(())
}


#[test]
fn the_sinkhole_host_may_not_sit_in_the_zone() -> TestResult {
    let mut policy = sample_policy();
    policy.actions.domain.action = Action::Cname("sinkhole.home.example.org".to_owned());
    assert!(refusal_of("zone: home.example.org\n", &policy)?.contains("sinkhole host"));
    let mut overridden = sample_policy();
    overridden.unbound.action_override = Some(Action::Cname("sink.home.example.org".to_owned()));
    assert!(refusal_of("zone: home.example.org\n", &overridden)?.contains("sinkhole host"));
    Ok(())
}


#[test]
fn too_many_records_and_too_large_a_file_are_refused() -> TestResult {
    let many: String = (0..OVER_RECORDS)
        .map(|index| record(&format!("h{index}.home.example.org"), "a", "192.0.2.10"))
        .collect();
    assert!(many.len() as u64 <= MAX_SPLIT_BYTES);
    assert_refused(&file_of(&many), "more than 2000 records")?;
    let limit: String = (0..MAX_SPLIT_RECORDS)
        .map(|index| record(&format!("h{index}.home.example.org"), "a", "192.0.2.10"))
        .collect();
    assert_eq!(refusal_of(&file_of(&limit), &sample_policy())?, "");
    let big = format!("{HEAD}{}", " ".repeat(usize::try_from(MAX_SPLIT_BYTES)? + 1));
    assert_refused(&big, "larger than 262144 bytes")
}


#[cfg(unix)]
#[test]
fn a_link_in_place_of_the_file_is_not_followed() -> TestResult {
    let dir = tempdir()?;
    let target = dir.path().join("target.yaml");
    fs::write(&target, "zone: home.example.org\n")?;
    let link = dir.path().join("link.yaml");
    std::os::unix::fs::symlink(&target, &link)?;
    assert!(matches!(read_split_file(&link), Err(SplitError::Open(_))));
    assert!(read_split_file(&target).is_ok());
    Ok(())
}


#[test]
fn the_reader_refuses_what_is_not_a_regular_file_or_not_text() -> TestResult {
    let dir = tempdir()?;
    assert!(matches!(read_split_file(dir.path()), Err(SplitError::NotRegular)));
    assert!(matches!(read_split_file(&dir.path().join("absent.yaml")), Err(SplitError::Open(_))));
    assert!(matches!(read_split_text(&mut Cursor::new(vec![BAD_BYTE])), Err(SplitError::NotUtf8)));
    assert!(matches!(read_split_text(&mut FailingReader), Err(SplitError::Unreadable)));
    assert_eq!(position(&ConfigError::TooLarge { file: String::new(), max: 1 }), (0, 0));
    Ok(())
}


struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("injected"))
    }
}


fn rec(name: &str, kind: RecordKind, value: &str) -> SplitRecord {
    SplitRecord {
        name: name.to_owned(),
        kind,
        value: value.to_owned(),
    }
}


#[test]
fn shadowed_names_are_skipped_alone_and_their_cnames_with_them() -> TestResult {
    init_logging();
    let records = vec![
        rec("alias.home.example.org", RecordKind::Cname, "bad.home.example.org"),
        rec("bad.home.example.org", RecordKind::Ipv4, "192.0.2.1"),
        rec("bad.home.example.org", RecordKind::Ipv6, "fd00::1"),
        rec("nas.home.example.org", RecordKind::Ipv4, "192.0.2.10"),
        rec("x.wild.home.example.org", RecordKind::Ipv4, "192.0.2.3"),
        rec("x.plain.home.example.org", RecordKind::Ipv4, "192.0.2.4"),
    ];
    let triggers: Triggers = [
        ("bad.home.example.org".to_owned(), false),
        ("wild.home.example.org".to_owned(), true),
        ("plain.home.example.org".to_owned(), false),
    ]
    .into_iter()
    .collect();
    let (kept, skipped) = apply_shadow(records, &triggers);
    let names: Vec<&str> = kept.iter().map(|item| item.name.as_str()).collect();
    assert_eq!(names, vec!["nas.home.example.org", "x.plain.home.example.org"]);
    assert_eq!(skipped, SKIPPED_BY_SHADOW);
    let (all, none) = apply_shadow(vec![rec("nas.home.example.org", RecordKind::Ipv4, "192.0.2.10")], &Triggers::new());
    assert_eq!((all.len(), none), (1, 0));
    Ok(())
}


#[test]
fn the_commands_and_the_expected_records_come_from_the_same_lines() -> TestResult {
    let lines = vec!["nas.home.example.org. 60 IN A 192.0.2.10".to_owned()];
    let commands = render_commands("home.example.org", &lines);
    let subcommands: Vec<&str> = commands.iter().map(|command| command.subcommand).collect();
    assert_eq!(subcommands, vec!["local_zones_remove", "local_zones", "local_datas"]);
    assert_eq!(commands.first().map(|command| command.input.as_str()), Some("home.example.org.\n"));
    assert_eq!(
        commands.get(FIRST_COMMAND).map(|command| command.input.as_str()),
        Some("home.example.org. transparent\n")
    );
    assert_eq!(
        commands.last().map(|command| command.input.as_str()),
        Some("nas.home.example.org. 60 IN A 192.0.2.10\n")
    );
    let listing =
        "other.example.\t60\tIN\tA\t192.0.2.1\n\nNAS.home.example.org.\t60\tIN\tA\t192.0.2.10\nshort line\nbad.home.example.org.\t60\tIN\tA\toops\n\
v.home.example.org.\t60\tIN\tAAAA\tFD00:0:0:0:0:0:0:10\nc.home.example.org.\t60\tIN\tCNAME\tNAS.home.example.org.\n";
    let listed = listed_records(listing, "home.example.org");
    assert_eq!(listed.len(), LISTED_COUNT);
    assert!(listed.contains(&("v.home.example.org".to_owned(), "AAAA".to_owned(), "fd00::10".to_owned())));
    assert!(listed.contains(&("bad.home.example.org".to_owned(), "A".to_owned(), "oops".to_owned())));
    let expected = expected_records(&[rec("c.home.example.org", RecordKind::Cname, "nas.home.example.org")]);
    assert!(expected.contains(&("c.home.example.org".to_owned(), "CNAME".to_owned(), "nas.home.example.org".to_owned())));
    assert_eq!(normal_rdata("AAAA", "nonsense"), "nonsense");
    Ok(())
}


#[test]
fn a_link_check_on_an_empty_list_passes() -> TestResult {
    assert!(check_links(&[]).is_ok());
    Ok(())
}


struct Round {
    outcome: SplitOutcome,
    report: String,
    audits: Vec<NewEntry>,
    calls: Vec<String>,
}


fn include_listing(path: &Path) -> io::Result<String> {
    let text = fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter_map(|line| line.strip_prefix("local-data: \""))
        .filter_map(|line| line.strip_suffix('"'))
        .map(|line| format!("{line}\n"))
        .collect())
}


fn run_one(
    source_text: &str,
    triggers: &Triggers,
    status: &dyn Fn(&str) -> io::Result<CommandStatus>,
    readback: &dyn Fn(&Path) -> io::Result<String>,
) -> Result<Round, io::Error> {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    fs::write(&source, source_text)?;
    run_in(&source, &output, triggers, status, readback)
}


fn run_in(
    source: &Path,
    output: &Path,
    triggers: &Triggers,
    status: &dyn Fn(&str) -> io::Result<CommandStatus>,
    readback: &dyn Fn(&Path) -> io::Result<String>,
) -> Result<Round, io::Error> {
    let audits: Arc<Mutex<Vec<NewEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let calls: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let log = genesis_log(io::sink());
    let captured = Arc::clone(&audits);
    let sink: Box<SharedAuditFn> = Box::new(move |entry| {
        captured.lock().unwrap_or_else(PoisonError::into_inner).push(entry.clone());
        append(&log, entry)
    });
    let runner = |_program: &str, arguments: &[String], input: &[u8], _deadline: Duration| {
        let word = arguments.first().map_or_else(String::new, Clone::clone);
        calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{word}:{}", String::from_utf8_lossy(input)));
        status(&word)
    };
    let reader = |_program: &str, _arguments: &[String], _deadline: Duration| readback(output);
    let zone_context = context();
    let reloader = Reloader {
        runner: &succeeding_runner,
        readback: &reader,
        now: &std::time::Instant::now,
        audit: &*sink,
        context: &zone_context,
    };
    let input_runner: &InputRunnerFn = &runner;
    let session = SplitSession {
        source,
        output,
        runner: input_runner,
    };
    let mut report = Vec::new();
    let outcome = split_round(&session, &sample_policy(), triggers, &reloader, &mut report)?;
    let taken = audits.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let seen = calls.lock().unwrap_or_else(PoisonError::into_inner).clone();
    Ok(Round {
        outcome,
        report: String::from_utf8_lossy(&report).into_owned(),
        audits: taken,
        calls: seen,
    })
}


fn succeed(_word: &str) -> io::Result<CommandStatus> {
    Ok(CommandStatus::Success)
}


fn results(round: &Round) -> Vec<String> {
    round.audits.iter().filter_map(|entry| entry.parameters.get("result").cloned()).collect()
}


#[test]
fn a_round_publishes_the_file_and_reads_the_records_back() -> TestResult {
    let text = fs::read_to_string(fixture("split-horizon.yaml"))?;
    let round = run_one(&text, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(round.outcome, SplitOutcome::Published);
    assert_eq!(round.calls.len(), COMMAND_COUNT);
    assert!(round
        .calls
        .first()
        .is_some_and(|call| call.starts_with("local_zones_remove:home.example.org.")));
    assert!(
        round.report.contains("\"records\":5") && round.report.contains("\"skipped\":{}"),
        "{}",
        round.report
    );
    assert_eq!(round.audits.len(), 1);
    assert_eq!(round.audits.first().map(|entry| entry.action.as_str()), Some("dns-rpz.split_reload"));
    assert!(
        results(&round)
            .iter()
            .all(|line| line.starts_with("applied: Unbound serves the 5 records; sha256 ")),
        "{:?}",
        results(&round)
    );
    assert_eq!(round.audits.first().map(|entry| entry.outcome), Some(Outcome::Success));
    Ok(())
}


#[test]
fn a_shadowing_name_is_skipped_counted_and_audited_with_the_count_only() -> TestResult {
    let text = fs::read_to_string(fixture("split-horizon.yaml"))?;
    let triggers: Triggers = [("nas.home.example.org".to_owned(), false)].into_iter().collect();
    let round = run_one(&text, &triggers, &succeed, &include_listing)?;
    assert_eq!(round.outcome, SplitOutcome::Published);
    assert!(
        round.report.contains("\"records\":1") && round.report.contains("\"split_shadows_blocklist\":3"),
        "{}",
        round.report
    );
    let actions: Vec<&str> = round.audits.iter().map(|entry| entry.action.as_str()).collect();
    assert_eq!(actions, vec!["dns-rpz.split_shadow", "dns-rpz.split_reload"]);
    assert_eq!(results(&round).first().map(String::as_str), Some("split_shadows_blocklist: 3"));
    Ok(())
}


#[test]
fn a_stale_or_unreadable_readback_or_a_failed_command_is_a_failed_reload() -> TestResult {
    let text = fs::read_to_string(fixture("split-horizon.yaml"))?;
    let stale = run_one(&text, &Triggers::new(), &succeed, &|_path| Ok(String::new()))?;
    assert_eq!(stale.outcome, SplitOutcome::ReloadFailed);
    assert!(results(&stale)
        .iter()
        .all(|line| line.starts_with("failed: Unbound serves 0 records, not the 5 expected")));
    let unknown = run_one(&text, &Triggers::new(), &succeed, &|_path| Err(io::Error::other("no answer")))?;
    assert_eq!(unknown.outcome, SplitOutcome::ReloadFailed);
    assert!(results(&unknown)
        .iter()
        .all(|line| line.starts_with("unknown: the served records could not be read: no answer")));
    let failed = run_one(&text, &Triggers::new(), &|_word| Ok(CommandStatus::Failed(Some(1))), &include_listing)?;
    assert_eq!(failed.calls.len(), 1);
    assert!(
        results(&failed).iter().all(|line| line.contains("failed with status Some(1)")),
        "{:?}",
        results(&failed)
    );
    let timed = run_one(&text, &Triggers::new(), &|_word| Ok(CommandStatus::TimedOut), &include_listing)?;
    assert!(results(&timed).iter().all(|line| line.contains("did not finish within 10 seconds")));
    let broken = run_one(&text, &Triggers::new(), &|_word| Err(io::Error::other("spawn")), &include_listing)?;
    assert!(results(&broken)
        .iter()
        .all(|line| line.contains("cannot run the Unbound control command")));
    Ok(())
}


#[test]
fn a_refused_file_leaves_the_previous_include_file_and_is_audited_by_reason() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    let first = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(first.outcome, SplitOutcome::Published);
    let before = fs::read(&output)?;
    let marker = format!("MARKER{}", std::process::id());
    fs::write(&source, format!("zone: home.example.org\nrecords:\n\t- name: {marker}\n"))?;
    let second = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(second.outcome, SplitOutcome::Refused);
    assert!(second.calls.is_empty());
    assert_eq!(fs::read(&output)?, before);
    let entry = second.audits.first().ok_or_else(|| io::Error::other("no audit"))?;
    assert_eq!(entry.action, "dns-rpz.round_failed");
    assert_eq!(entry.parameters.get("stage").map(String::as_str), Some("split"));
    let everything = format!("{entry:?}{}", second.report);
    assert!(!everything.contains(&marker), "{everything}");
    assert!(second.report.starts_with("failed split "));
    Ok(())
}


#[test]
fn an_unwritable_output_is_refused_and_no_command_runs() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    let round = run_in(
        &source,
        &dir.path().join("absent").join("split.conf"),
        &Triggers::new(),
        &succeed,
        &include_listing,
    )?;
    assert_eq!(round.outcome, SplitOutcome::Refused);
    assert!(round.calls.is_empty());
    assert!(round.report.contains("cannot write the split zone file"));
    Ok(())
}


#[test]
fn report_write_failures_propagate() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    let attempt = |from: &Path, to: &Path, room: usize| -> io::Result<SplitOutcome> {
        let sink: Box<SharedAuditFn> = Box::new(|_entry| Err(AuditError::LogPoisoned));
        let reader = |_p: &str, _a: &[String], _d: Duration| include_listing(to);
        let runner = |_p: &str, _a: &[String], _i: &[u8], _d: Duration| Ok(CommandStatus::Success);
        let zone_context = context();
        let reloader = Reloader {
            runner: &succeeding_runner,
            readback: &reader,
            now: &std::time::Instant::now,
            audit: &*sink,
            context: &zone_context,
        };
        let session = SplitSession {
            source: from,
            output: to,
            runner: &runner,
        };
        let mut report = LimitedWriter { remaining: room };
        split_round(&session, &sample_policy(), &Triggers::new(), &reloader, &mut report)
    };
    assert!(attempt(&source, &output, 0).is_err());
    let summary_size = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?
        .report
        .trim_end()
        .len();
    assert!(attempt(&source, &output, summary_size).is_err());
    assert!(attempt(&source, &output, summary_size + 1).is_ok());
    assert!(attempt(&dir.path().join("absent.yaml"), &output, 0).is_err());
    assert!(attempt(&source, &dir.path().join("none").join("x"), 0).is_err());
    Ok(())
}


fn settings_with(split: Option<(&str, &str)>) -> dns_rpz::model::ServiceSettings {
    dns_rpz::model::ServiceSettings {
        policy_file: "/etc/o/policy.yaml".to_owned(),
        audit_file: "/var/o/audit.log".to_owned(),
        ioc_source: "/var/o/iocs.jsonl".to_owned(),
        counter_file: "/var/o/counter".to_owned(),
        zone_file: "/var/o/zone.db".to_owned(),
        interval_seconds: INTERVAL,
        heartbeat_file: Some("/run/o/beat".to_owned()),
        split: split.map(|(source, zone)| dns_rpz::model::SplitSettings {
            source_file: source.to_owned(),
            zone_file: zone.to_owned(),
        }),
    }
}


#[test]
fn the_split_settings_are_absolute_distinct_and_start_only() -> TestResult {
    use dns_rpz::service::{changed_pinned, invalid_settings};
    let good = settings_with(Some(("/etc/o/split-horizon.yaml", "/var/o/split.conf")));
    assert!(invalid_settings(&good).is_empty());
    assert!(invalid_settings(&settings_with(None)).is_empty());
    let bad = [
        ("/etc/o/split.yaml", "split.conf"),
        ("split.yaml", "/var/o/split.conf"),
        ("/var/o/same", "/var/o/same"),
        ("/var/o/zone.db", "/var/o/split.conf"),
        ("/etc/o/split.yaml", "/var/o/counter"),
        ("/run/o/beat", "/var/o/split.conf"),
        ("/etc/o/split.yaml", "/etc/o/policy.yaml"),
    ];
    bad.iter()
        .for_each(|pair| assert_eq!(invalid_settings(&settings_with(Some(*pair))), vec!["split"], "{pair:?}"));
    assert_eq!(changed_pinned(&settings_with(None), &good), Some("split"));
    assert_eq!(changed_pinned(&good, &good), None);
    Ok(())
}


#[test]
fn the_split_files_are_protected_from_the_heartbeat_path() -> TestResult {
    let good = settings_with(Some(("/etc/o/split-horizon.yaml", "/var/o/split.conf")));
    let protected = dns_rpz::heartbeat::protected_of(&good, Path::new("/etc/o/service.yaml")).map_err(io::Error::other)?;
    assert!(protected.files.contains(&Path::new("/etc/o/split-horizon.yaml").to_path_buf()));
    assert!(protected.files.contains(&Path::new("/var/o/split.conf").to_path_buf()));
    let plain = dns_rpz::heartbeat::protected_of(&settings_with(None), Path::new("/etc/o/service.yaml")).map_err(io::Error::other)?;
    assert!(!plain.files.contains(&Path::new("/var/o/split.conf").to_path_buf()));
    Ok(())
}


#[test]
fn the_service_file_reads_the_split_block() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("service.yaml");
    fs::write(
        &file,
        "policy_file: /a/p.yaml\naudit_file: /a/audit\nioc_source: /a/i\ncounter_file: /a/c\nzone_file: /a/z\ninterval_seconds: 60\nsplit:\n  source_file: /a/s.yaml\n  zone_file: /a/s.conf\n",
    )?;
    let settings = dns_rpz::service::read_service_settings(&file)?;
    assert_eq!(settings.split.map(|split| split.zone_file), Some("/a/s.conf".to_owned()));
    Ok(())
}


#[test]
fn the_input_runner_gives_the_command_its_input_and_refuses_another_program() -> TestResult {
    use dns_rpz::unbound::{end_group, run_capture_stdin, run_with_input};
    let deadline = Duration::from_secs(HANG_GUARD_SECONDS);
    let echoed = run_capture_stdin("cat", &[], Some(b"hello"), deadline, end_group)?;
    assert_eq!((echoed.status, echoed.output.as_slice()), (CommandStatus::Success, b"hello".as_slice()));
    let empty = run_capture_stdin("cat", &[], None, deadline, end_group)?;
    assert!(empty.output.is_empty());
    assert_eq!(run_with_input("cat", &[], b"x", deadline)?, CommandStatus::Success);
    let refused = dns_rpz::service::service_input_runner("/bin/true", &[], b"", deadline);
    assert!(refused.is_err_and(|failure| failure.kind() == io::ErrorKind::InvalidInput));
    let spawned = dns_rpz::service::service_input_runner("unbound-control", &[], b"", deadline);
    match spawned {
        Ok(status) => assert_ne!(status, CommandStatus::TimedOut),
        Err(failure) => assert_eq!(failure.kind(), io::ErrorKind::NotFound),
    }
    Ok(())
}


const IOC: &str = "{\"ioc_type\":\"domain\",\"value\":\"nas.home.example.org\",\"sources\":[],\"first_seen\":\"2026-11-01T00:00:00Z\",\
\"last_seen\":\"2026-11-03T00:00:00Z\",\"confidence\":90,\"tlp\":\"amber\",\"expires_at\":null,\"tags\":{\"malware\":[],\"actor\":[],\"campaign\":[]}}\n";


fn open_iocs(_now: time::OffsetDateTime) -> io::Result<dns_rpz::types::Opened> {
    Ok((Box::new(Cursor::new(IOC.as_bytes().to_vec())), None))
}


fn open_missing(_now: time::OffsetDateTime) -> io::Result<dns_rpz::types::Opened> {
    Err(io::Error::from(io::ErrorKind::NotFound))
}


fn round_pair(
    with_split: bool,
    generation_works: bool,
    split_text: Option<&str>,
) -> Result<(dns_rpz::model::RoundOutcome, SplitOutcome, bool, String), Box<dyn std::error::Error>> {
    use crate::clock::now;
    use crate::engine::{audit, engine_for, policy_text, replace_file};
    init_logging();
    let dir = tempdir()?;
    let path = dir.path().join("policy.yaml");
    replace_file(&path, &policy_text(""))?;
    let policy = engine_for(&path)?;
    let zone = dir.path().join("zone.db");
    let source = dir.path().join("split-horizon.yaml");
    let include = dir.path().join("split.conf");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    if let Some(text) = split_text {
        fs::write(&source, text)?;
    }
    let sink = audit();
    let zone_context = context();
    let rpz_readback = |_p: &str, arguments: &[String], _d: Duration| {
        if arguments.first().is_some_and(|word| word == "list_local_data") {
            include_listing(&include)
        } else {
            crate::readback::zone_listing(&zone)
        }
    };
    let reloader = Reloader {
        runner: &succeeding_runner,
        readback: &rpz_readback,
        now: &std::time::Instant::now,
        audit: &*sink,
        context: &zone_context,
    };
    let input_runner = |_p: &str, _a: &[String], _i: &[u8], _d: Duration| Ok(CommandStatus::Success);
    let split = SplitSession {
        source: &source,
        output: &include,
        runner: &input_runner,
    };
    let rejected = std::sync::atomic::AtomicU64::new(0);
    let counter = dir.path().join("counter");
    let mut report = Vec::new();
    let mut memory = dns_rpz::types::BlocklistMemory::new();
    let mut session = dns_rpz::cli::Session {
        blocklists: &mut memory,
        split: with_split.then_some(&split),
        engine: &policy,
        clock: &now,
        open: if generation_works { &open_iocs } else { &open_missing },
        rejected: &rejected,
        counter: &counter,
        output: &zone,
        report: &mut report,
        reloader: &reloader,
    };
    let (rpz, split_outcome) = dns_rpz::cli::run_round_both(
        &mut session,
        &dns_rpz::policy::Policy {
            zone: "rpz.example.org".to_owned(),
            ..sample_policy()
        },
    )?;
    let written = include.exists().then(|| fs::read_to_string(&include)).transpose()?;
    Ok((rpz, split_outcome, written.is_some(), written.unwrap_or_else(String::new)))
}


#[test]
fn the_round_runs_both_parts_and_a_published_name_is_skipped_by_the_split_zone() -> TestResult {
    use dns_rpz::model::RoundOutcome;
    let (rpz, split, written, text) = round_pair(true, true, None)?;
    assert_eq!((rpz, split), (RoundOutcome::Published, SplitOutcome::Published));
    assert!(
        written && !text.contains("nas.home.example.org. 60 IN A") && text.contains("home.example.org. 60 IN A 192.0.2.1"),
        "{text}"
    );
    let (plain_rpz, absent, none_written, _text) = round_pair(false, true, None)?;
    assert_eq!((plain_rpz, absent, none_written), (RoundOutcome::Published, SplitOutcome::Absent, false));
    let (failed, skipped, nothing, _unused) = round_pair(true, false, None)?;
    assert_eq!((failed, skipped, nothing), (RoundOutcome::GenerationFailed, SplitOutcome::Skipped, false));
    let (failed_alone, absent_again, _unwritten, _empty) = round_pair(false, false, None)?;
    assert_eq!((failed_alone, absent_again), (RoundOutcome::GenerationFailed, SplitOutcome::Absent));
    Ok(())
}


#[test]
fn a_refused_split_file_leaves_the_rpz_zone_published() -> TestResult {
    use dns_rpz::model::RoundOutcome;
    let (rpz, split, written, _text) = round_pair(true, true, Some("zone: com\n"))?;
    assert_eq!((rpz, split, written), (RoundOutcome::Published, SplitOutcome::Refused, false));
    Ok(())
}


#[cfg(unix)]
#[test]
fn the_include_file_is_replaced_atomically_with_the_zone_mode() -> TestResult {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    fs::write(&output, "previous")?;
    let before = fs::metadata(&output)?.ino();
    let round = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(round.outcome, SplitOutcome::Published);
    let after = fs::metadata(&output)?;
    assert_ne!(before, after.ino());
    assert_eq!(after.permissions().mode() & MODE_MASK, ZONE_FILE_MODE);
    Ok(())
}


fn plain_round(
    policy: &Policy,
    report: &mut dyn std::io::Write,
    stale: bool,
) -> Result<(dns_rpz::model::RoundOutcome, SplitOutcome), Box<dyn std::error::Error>> {
    use crate::clock::now;
    use crate::engine::{audit, engine_for, policy_text, replace_file};
    init_logging();
    let dir = tempdir()?;
    let path = dir.path().join("policy.yaml");
    replace_file(&path, &policy_text(""))?;
    let engine = engine_for(&path)?;
    let zone = dir.path().join("zone.db");
    let sink = audit();
    let zone_context = context();
    let readback = |_p: &str, _a: &[String], _d: Duration| {
        if stale {
            Ok(String::new())
        } else {
            crate::readback::zone_listing(&zone)
        }
    };
    let reloader = Reloader {
        runner: &succeeding_runner,
        readback: &readback,
        now: &std::time::Instant::now,
        audit: &*sink,
        context: &zone_context,
    };
    let rejected = std::sync::atomic::AtomicU64::new(0);
    let counter = dir.path().join("counter");
    let mut memory = dns_rpz::types::BlocklistMemory::new();
    let mut session = dns_rpz::cli::Session {
        blocklists: &mut memory,
        split: None,
        engine: &engine,
        clock: &now,
        open: &open_iocs,
        rejected: &rejected,
        counter: &counter,
        output: &zone,
        report,
        reloader: &reloader,
    };
    Ok(dns_rpz::cli::run_round_both(&mut session, policy)?)
}


#[test]
fn an_invalid_allowlist_is_a_failed_generation_and_report_failures_propagate() -> TestResult {
    use dns_rpz::model::RoundOutcome;
    use dns_rpz::policy::Allowlist;
    let broken = Policy {
        allowlist: Allowlist {
            domains: Vec::new(),
            cidrs: vec!["not-a-network".to_owned()],
        },
        ..sample_policy()
    };
    let (outcome, split) = plain_round(&broken, &mut Vec::new(), false)?;
    assert_eq!((outcome, split), (RoundOutcome::GenerationFailed, SplitOutcome::Absent));
    let mut full = Vec::new();
    assert_eq!(plain_round(&sample_policy(), &mut full, false)?.0, RoundOutcome::Published);
    let summary_size = full
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| io::Error::other("no newline"))?;
    assert!(plain_round(&sample_policy(), &mut LimitedWriter { remaining: summary_size }, false).is_err());
    assert!(plain_round(&sample_policy(), &mut LimitedWriter { remaining: summary_size + 1 }, true).is_err());
    let (stale_outcome, _split) = plain_round(&sample_policy(), &mut Vec::new(), true)?;
    assert_eq!(stale_outcome, RoundOutcome::ReloadFailed);
    Ok(())
}


fn nas_set() -> Vec<SplitRecord> {
    vec![
        rec("nas.home.example.org", RecordKind::Ipv4, "192.0.2.10"),
        rec("nas.home.example.org", RecordKind::Ipv4, "192.0.2.11"),
        rec("nas.home.example.org", RecordKind::Ipv6, "fd00::10"),
        rec("files.home.example.org", RecordKind::Cname, "nas.home.example.org"),
    ]
}


#[test]
fn an_alias_is_flattened_to_the_addresses_of_its_target() -> TestResult {
    let flat = flatten(&nas_set());
    let lines: Vec<String> = flat.iter().map(|item| dns_rpz::split::record_line(item, TTL)).collect();
    assert_eq!(
        render_include("home.example.org", &lines),
        "local-zone: \"home.example.org.\" transparent\n\
local-data: \"files.home.example.org. 60 IN A 192.0.2.10\"\n\
local-data: \"files.home.example.org. 60 IN A 192.0.2.11\"\n\
local-data: \"files.home.example.org. 60 IN AAAA fd00::10\"\n\
local-data: \"nas.home.example.org. 60 IN A 192.0.2.10\"\n\
local-data: \"nas.home.example.org. 60 IN A 192.0.2.11\"\n\
local-data: \"nas.home.example.org. 60 IN AAAA fd00::10\"\n"
    );
    assert!(!lines.iter().any(|line| line.contains("CNAME")));
    let only_a = flatten(&[
        rec("nas.home.example.org", RecordKind::Ipv4, "192.0.2.10"),
        rec("files.home.example.org", RecordKind::Cname, "nas.home.example.org"),
    ]);
    assert!(only_a.iter().all(|item| item.kind == RecordKind::Ipv4));
    assert_eq!(only_a.len(), TWO);
    Ok(())
}


#[test]
fn a_blocklisted_target_drops_its_alias_before_flattening() -> TestResult {
    let triggers: Triggers = [("nas.home.example.org".to_owned(), false)].into_iter().collect();
    let (flat, skipped) = shadow_and_flatten(nas_set(), &triggers, MAX_SPLIT_RECORDS)?;
    assert!(flat.is_empty(), "{flat:?}");
    assert_eq!(skipped, NAS_SET_SIZE);
    Ok(())
}


#[test]
fn a_blocklisted_alias_name_is_skipped_alone() -> TestResult {
    let triggers: Triggers = [("files.home.example.org".to_owned(), false)].into_iter().collect();
    let (flat, skipped) = shadow_and_flatten(nas_set(), &triggers, MAX_SPLIT_RECORDS)?;
    assert_eq!(flat.len(), THREE);
    assert!(flat.iter().all(|item| item.name == "nas.home.example.org"));
    assert_eq!(skipped, 1);
    Ok(())
}


#[test]
fn the_expanded_count_is_refused_above_the_cap_and_accepted_at_it() -> TestResult {
    let records = nas_set();
    assert_eq!(count_flattened(&records, SMALL_CAP + 1)?, SMALL_CAP + 1);
    assert!(count_flattened(&records, SMALL_CAP + 1).is_ok());
    assert!(matches!(count_flattened(&records, SMALL_CAP), Err(SplitError::Invalid(_))));
    assert!(shadow_and_flatten(records, &Triggers::new(), SMALL_CAP).is_err());
    Ok(())
}


#[test]
fn three_addresses_and_many_aliases_are_refused_as_a_whole_file_at_the_real_cap() -> TestResult {
    let addresses: String = (0..THREE)
        .map(|index| record("nas.home.example.org", "a", &format!("192.0.2.{}", FIRST_HOST + index)))
        .collect();
    let aliases: String = (0..ALIASES)
        .map(|index| record(&format!("a{index}.home.example.org"), "cname", "nas.home.example.org"))
        .collect();
    let text = file_of(&format!("{addresses}{aliases}"));
    assert_eq!(refusal_of(&text, &sample_policy())?, "");
    let round = run_one(&text, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(round.outcome, SplitOutcome::Refused);
    assert!(round.calls.is_empty());
    assert!(round.report.contains("too many records once aliases are expanded"), "{}", round.report);
    Ok(())
}


#[test]
fn a_refused_chain_keeps_the_previous_zone_with_a_fixed_text() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    fs::copy(fixture("split-horizon.yaml"), &source)?;
    run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    let before = fs::read(&output)?;
    let marker = format!("chain{}", std::process::id());
    let chained = format!(
        "{}{}{}",
        record(&format!("{marker}.home.example.org"), "cname", "b.home.example.org"),
        record("b.home.example.org", "cname", "nas.home.example.org"),
        record("nas.home.example.org", "a", "192.0.2.10")
    );
    fs::write(&source, file_of(&chained))?;
    let round = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(round.outcome, SplitOutcome::Refused);
    assert!(round.calls.is_empty());
    assert_eq!(fs::read(&output)?, before);
    let everything = format!("{:?}{}", round.audits, round.report);
    assert!(!everything.contains(&marker) && everything.contains("itself a CNAME"), "{everything}");
    Ok(())
}


#[test]
fn a_changed_target_address_changes_the_alias_at_the_next_round() -> TestResult {
    init_logging();
    let dir = tempdir()?;
    let source = dir.path().join("split-horizon.yaml");
    let output = dir.path().join("split.conf");
    let body = |address: &str| {
        file_of(&format!(
            "{}{}",
            record("nas.home.example.org", "a", address),
            record("files.home.example.org", "cname", "nas.home.example.org")
        ))
    };
    fs::write(&source, body("192.0.2.10"))?;
    run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert!(fs::read_to_string(&output)?.contains("files.home.example.org. 60 IN A 192.0.2.10"));
    fs::write(&source, body("192.0.2.20"))?;
    let second = run_in(&source, &output, &Triggers::new(), &succeed, &include_listing)?;
    assert_eq!(second.outcome, SplitOutcome::Published);
    let text = fs::read_to_string(&output)?;
    assert!(
        text.contains("files.home.example.org. 60 IN A 192.0.2.20") && !text.contains("192.0.2.10"),
        "{text}"
    );
    Ok(())
}
