#[path = "health_support/types.rs"]
mod types;


use agent_windows::error::{PollError, RunError};
use agent_windows::health::parse_enabled;
use agent_windows::metrics::{computer_name, host_fields};
use agent_windows::model::{
    Channel, ChannelHealth, ChannelState, PollEnv, PollTotals, RunEnd, RunRequest, CHANNEL_NOT_FOUND_EXIT, CONFIG_OUTPUT_BYTES, DEFENDER_CHANNEL,
    MAX_EVENTS_PER_POLL, SECURITY, SYSMON, WEVTUTIL_PATH,
};
use agent_windows::poll::poll_channel;
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use serde_json::{json, Value};
use siem_ingest::parse::check_message;
use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::TempDir;
use time::OffsetDateTime;
use types::{Reply, TestResult};


/// Two registered dispatchers at least: with one alone, a parallel test caches `never` for a callsite and the capture is empty.
static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| {
    tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(std::io::sink)
            .finish(),
    )
});


/// One file per injected clock: its length is the number of ticks so far.
static CLOCKS: LazyLock<Result<TempDir, String>> = LazyLock::new(|| tempfile::tempdir().map_err(|error| error.to_string()));


const HOLE_CLOCK: &str = "hole";


const QUIET_CLOCK: &str = "quiet";


const CONFIG_CLOCK: &str = "config";


const FIRST_TICK: i64 = 1_766_448_123;


const FIRST_TICK_TEXT: &str = "2025-12-23T00:02:03Z";


const SECOND_TICK_TEXT: &str = "2025-12-23T00:02:04Z";


const BOM: [u8; 2] = [0xFF, 0xFE];


const DEFENDER_ENABLED: &[u8] = include_bytes!("fixtures/channel-defender-enabled.xml");


const DEFENDER_DISABLED: &[u8] = include_bytes!("fixtures/channel-defender-disabled.xml");


const DEFENDER_DENIED: &[u8] = include_bytes!("fixtures/channel-defender-denied.xml");


const SECURITY_ENABLED: &[u8] = include_bytes!("fixtures/channel-security-enabled.xml");


/// The real tool refuses to disable this channel (exit 87), so this answer is written by hand.
const SECURITY_DISABLED: &[u8] = br#"<channel name="Security" enabled="false" type="Admin">"#;


const SYSMON_ENABLED: &[u8] = include_bytes!("fixtures/channel-sysmon-enabled.xml");


const SYSMON_DISABLED: &[u8] = include_bytes!("fixtures/channel-sysmon-disabled.xml");


const TIME: &str = "2026-11-03T10:00:00.1234567Z";


const CREATED: &str = "2026-10-01T08:00:00.000Z";


const SKIPPED_TEXT: &str = "windows event poll skipped or refused events";


const STATE_TEXT: &str = "windows event channel state";


const LINE_LIMIT: usize = 524_288;


const LOCK_ATTEMPTS: u32 = 10;


const OUTPUT_CAP: usize = 8_388_608;


const DEADLINE: u64 = 30;


const WIDE_SPOOL: u64 = 1_073_741_824;


const TIGHT_SPOOL: u64 = 1_000;


const NEARLY_FULL: usize = 900;


const QUERY_INDEX: usize = 2;


const COUNT_INDEX: usize = 3;


const FIRST: u64 = 10;


const SECOND: u64 = 11;


const THIRD: u64 = 12;


const FAR: u64 = 50;


const HOLE_END: u64 = 14;


const DENIED_EXIT: i32 = 5;


const SERVICE_STOPPED_EXIT: i32 = 1_722;


const OTHER_EXIT: i32 = 1;


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const PARSED: usize = 12;


const EVENT_LOGON_FAILED: u32 = 4_625;


const EVENT_UNKNOWN: u32 = 5_007;


/// The log tool of one channel: each queue gives its answers in order and then repeats the last one; an empty `main` queue serves the records asked for.
struct Tool {
    newest: VecDeque<Reply>,
    main: VecDeque<Reply>,
    config: VecDeque<Reply>,
    asked: Vec<Vec<String>>,
}


struct Lab {
    dir: TempDir,
}


fn lab() -> Result<Lab, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let made = Lab { dir: tempfile::tempdir()? };
    fs::create_dir_all(made.dir.path().join("state"))?;
    fs::create_dir_all(made.dir.path().join("spool-dir"))?;
    Ok(made)
}


fn spool_path(lab: &Lab) -> PathBuf {
    lab.dir.path().join("spool-dir").join("spool")
}


fn spool_text(lab: &Lab) -> io::Result<String> {
    match fs::read_to_string(spool_path(lab)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        found => found,
    }
}


fn lines(lab: &Lab) -> Result<Vec<Value>, Box<dyn Error>> {
    spool_text(lab)?.lines().map(|line| Ok(serde_json::from_str(line)?)).collect()
}


fn word(line: &Value, pointer: &str) -> Option<String> {
    line.pointer(pointer).and_then(Value::as_str).map(str::to_owned)
}


/// State, previous state and reason of each channel state line, in the order of the spool.
fn told(lab: &Lab) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(lines(lab)?
        .iter()
        .filter(|line| line.pointer("/event/dataset") == Some(&json!("ostyr.agent.channel")))
        .map(|line| {
            ["/agent/sensor/state", "/agent/sensor/previous", "/agent/sensor/reason"]
                .into_iter()
                .filter_map(|pointer| word(line, pointer))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect())
}


fn wide(text: &str) -> Vec<u8> {
    BOM.into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect()
}


fn event(event_id: u32, record: u64, data: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/>\
         <EventID>{event_id}</EventID><TimeCreated SystemTime='{TIME}'/><EventRecordID>{record}</EventRecordID><Channel>Security</Channel>\
         <Computer>WIN-01</Computer></System><EventData>{data}</EventData></Event>"
    )
}


fn logon(record: u64) -> String {
    event(EVENT_LOGON_FAILED, record, "<Data Name='TargetUserName'>bob</Data>")
}


fn malformed(record: u64) -> String {
    event(EVENT_LOGON_FAILED, record, "<Data Name='a' Name='b'>v</Data>")
}


fn done(text: &str) -> Reply {
    (wide(text), Some(RunEnd::Done))
}


fn newest_id(record: u64) -> Reply {
    done(&logon(record))
}


fn config(bytes: &[u8]) -> Reply {
    (bytes.to_vec(), Some(RunEnd::Done))
}


fn ended(end: RunEnd) -> Reply {
    (Vec::new(), Some(end))
}


fn exit(code: i32) -> Reply {
    ended(RunEnd::Failed(Some(code)))
}


fn stopped() -> Reply {
    ended(RunEnd::Failed(None))
}


fn cannot_run() -> Reply {
    (Vec::new(), None)
}


fn tool(newest: Vec<Reply>, config: Vec<Reply>) -> Tool {
    Tool {
        newest: newest.into(),
        main: VecDeque::new(),
        config: config.into(),
        asked: Vec::new(),
    }
}


fn next(queue: &mut VecDeque<Reply>) -> Option<Reply> {
    if queue.len() > 1 {
        queue.pop_front()
    } else {
        queue.front().cloned()
    }
}


fn numbers(query: &str) -> (u64, u64) {
    let digits: Vec<u64> = query
        .split(|found: char| !found.is_ascii_digit())
        .filter_map(|part| part.parse().ok())
        .collect();
    (digits.first().copied().unwrap_or(0), digits.get(1).copied().unwrap_or(0))
}


fn records(request: &RunRequest<'_>) -> Reply {
    let query = request.args.get(QUERY_INDEX).cloned().unwrap_or_else(String::new);
    let count: u64 = request
        .args
        .get(COUNT_INDEX)
        .map_or(1, |found| found.trim_start_matches("/c:").parse().unwrap_or(1));
    let (after, upper) = numbers(&query);
    done(&(after + 1..=upper.min(after + count)).map(logon).collect::<String>())
}


/// The real tool answers for the channel it is asked, in the form it is asked: the fake refuses any other request.
fn answer(tool: &mut Tool, channel: &Channel, request: &RunRequest<'_>) -> Reply {
    assert_eq!(request.program, WEVTUTIL_PATH);
    assert_eq!(request.args.get(1).map(String::as_str), Some(channel.name));
    assert_eq!(request.deadline_seconds, DEADLINE);
    tool.asked.push(request.args.to_vec());
    let query = request.args.get(QUERY_INDEX).cloned().unwrap_or_else(String::new);
    match request.args.first().map(String::as_str) {
        Some("gl") => {
            assert_eq!(request.args, ["gl", channel.name, "/f:xml"]);
            assert_eq!(request.max_bytes, CONFIG_OUTPUT_BYTES);
            next(&mut tool.config).unwrap_or_else(|| exit(CHANNEL_NOT_FOUND_EXIT))
        }
        Some("gli") => (format!("creationTime: {CREATED}\r\n").into_bytes(), Some(RunEnd::Done)),
        _ if request.args.iter().any(|arg| arg == "/rd:true") => next(&mut tool.newest).unwrap_or_else(|| exit(CHANNEL_NOT_FOUND_EXIT)),
        _ if query.contains("EventRecordID=") => newest_id(numbers(&query).0),
        _ => next(&mut tool.main).unwrap_or_else(|| records(request)),
    }
}


struct Setting {
    channel: Channel,
    max_spool: u64,
    now: fn() -> OffsetDateTime,
}


fn first_tick() -> OffsetDateTime {
    at(FIRST_TICK)
}


fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}


fn plain(channel: Channel) -> Setting {
    Setting {
        channel,
        max_spool: WIDE_SPOOL,
        now: first_tick,
    }
}


fn poll_in(lab: &Lab, setting: &Setting, state: &mut ChannelState, tool: &mut Tool) -> Result<PollTotals, PollError> {
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        let (bytes, end) = answer(tool, &setting.channel, request);
        sink(&bytes);
        end.ok_or_else(|| RunError::Spawn(io::Error::from(io::ErrorKind::PermissionDenied)))
    };
    let mut seen = SeenIds::new();
    let state_dir = lab.dir.path().join("state");
    let spool = spool_path(lab);
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &state_dir,
        spool: &spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: OUTPUT_CAP,
        deadline_seconds: DEADLINE,
        max_spool_bytes: setting.max_spool,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: setting.now,
    };
    poll_channel(&mut env, &setting.channel, state)
}


fn polls(lab: &Lab, state: &mut ChannelState, tool: &mut Tool, count: usize) -> TestResult {
    (0..count).try_for_each(|_| -> TestResult {
        poll_in(lab, &plain(SECURITY), state, tool)?;
        Ok(())
    })
}


fn config_requests(tool: &Tool) -> usize {
    tool.asked.iter().filter(|args| args.first().is_some_and(|name| name == "gl")).count()
}


fn reported(health: ChannelHealth) -> ChannelState {
    ChannelState {
        reported: Some(health),
        ..ChannelState::default()
    }
}


fn cursor(lab: &Lab, record: u64) -> TestResult {
    Ok(fs::write(
        lab.dir.path().join("state").join(SECURITY.cursor_file),
        format!("{record} {TIME} {CREATED}\n"),
    )?)
}


#[derive(Clone, Default)]
struct Shared(Arc<Mutex<Vec<u8>>>);


impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut held = self.0.lock().map_err(|_| io::Error::other("poisoned"))?;
        held.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// What the work logged on this thread, every level.
fn logged(work: &mut dyn FnMut() -> TestResult) -> Result<String, Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let shared = Shared::default();
    let writer = shared.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, work)?;
    let bytes = shared.0.lock().map_err(|_| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


#[test]
fn each_measured_state_is_one_exact_line_with_the_time_of_the_clock() -> TestResult {
    let cases = [
        ("quiet", newest_id(FIRST), config(DEFENDER_ENABLED), "enabled", None),
        ("disabled", newest_id(FIRST), config(DEFENDER_DISABLED), "disabled", None),
        ("cleared", done(""), config(DEFENDER_ENABLED), "enabled", None),
        ("missing", exit(CHANNEL_NOT_FOUND_EXIT), exit(CHANNEL_NOT_FOUND_EXIT), "absent", None),
        ("denied", exit(DENIED_EXIT), config(DEFENDER_DENIED), "unreadable", Some("exit_5")),
        (
            "service stopped",
            exit(SERVICE_STOPPED_EXIT),
            exit(SERVICE_STOPPED_EXIT),
            "unreadable",
            Some("exit_1722"),
        ),
        (
            "no answer",
            ended(RunEnd::Capped),
            config(DEFENDER_ENABLED),
            "unreadable",
            Some("no_answer"),
        ),
    ];
    cases
        .into_iter()
        .try_for_each(|(row, newest, configured, state_word, reason)| -> TestResult {
            let made = lab()?;
            let mut tool = tool(vec![newest], vec![configured]);
            tool.main.push_back(done(""));
            poll_in(&made, &plain(DEFENDER_CHANNEL), &mut ChannelState::default(), &mut tool)?;
            let mut sensor = json!({"name": "defender", "state": state_word, "previous": "unknown"});
            if let (Some(text), Some(map)) = (reason, sensor.as_object_mut()) {
                map.insert("reason".to_owned(), json!(text));
            }
            let wanted = json!({
                "@timestamp": FIRST_TICK_TEXT,
                "ecs": {"version": "8.11"},
                "event": {
                    "kind": "agent.sensor",
                    "category": ["host"],
                    "type": ["info"],
                    "action": format!("channel_{state_word}"),
                    "dataset": "ostyr.agent.channel",
                },
                "host": host_fields(computer_name().as_deref()),
                "agent": {"sensor": sensor},
            });
            assert_eq!(lines(&made)?, vec![wanted], "{row}");
            assert_eq!(
                check_message(spool_text(&made)?.trim_end().as_bytes(), LINE_LIMIT)?,
                first_tick(),
                "{row}"
            );
            Ok(())
        })
}


#[test]
fn the_answers_of_the_real_tool_give_the_state_of_their_channel() -> TestResult {
    let answers = [
        (DEFENDER_CHANNEL, DEFENDER_ENABLED, "enabled"),
        (DEFENDER_CHANNEL, DEFENDER_DISABLED, "disabled"),
        (DEFENDER_CHANNEL, DEFENDER_DENIED, "enabled"),
        (SECURITY, SECURITY_ENABLED, "enabled"),
        (SYSMON, SYSMON_ENABLED, "enabled"),
        (SYSMON, SYSMON_DISABLED, "disabled"),
    ];
    answers.into_iter().try_for_each(|(channel, bytes, state_word)| -> TestResult {
        let text = std::str::from_utf8(bytes)?;
        assert!(text.contains("?>\r\n<channel "), "the bytes are the tool's own: {text}");
        assert!(text.contains(&format!("<channel name=\"{}\" enabled=", channel.name)), "{text}");
        let made = lab()?;
        let mut tool = tool(vec![done("")], vec![config(bytes)]);
        poll_in(&made, &plain(channel), &mut ChannelState::default(), &mut tool)?;
        assert_eq!(told(&made)?, vec![format!("{state_word} unknown")]);
        let named = lines(&made)?.first().and_then(|line| word(line, "/agent/sensor/name"));
        assert_eq!(named.as_deref(), Some(channel.key));
        Ok(())
    })
}


#[test]
fn only_an_exact_true_or_false_of_the_channel_tag_is_a_state() -> TestResult {
    let cases: [(&[u8], Option<bool>); PARSED] = [
        (br#"<channel name="a" enabled="true" type="x">"#, Some(true)),
        (br#"<channel name="a" enabled="false" type="x">"#, Some(false)),
        (br#"<channel name="a" enabled="TRUE">"#, None),
        (br#"<channel name="a" enabled="">"#, None),
        (br#"<channel name="a" enabled=" true">"#, None),
        (br#"<channel name="a" type="x">"#, None),
        (br#"<channel name="a" enabled="tr"#, None),
        (br#"<channel name="a" ena"#, None),
        (b"", None),
        (
            br#" enabled="false"<channel name="a" enabled="true" channelAccess="> enabled="false"">"#,
            Some(true),
        ),
        (br#"<channel name="a" enabled="false"><channel name="b" enabled="true">"#, Some(false)),
        (
            b"<channel name=\"a\" enabled=\"true\"><logFileName>C:\\\xE9\xFF</logFileName>",
            Some(true),
        ),
    ];
    cases.iter().for_each(|(output, wanted)| {
        assert_eq!(parse_enabled(output), *wanted, "{}", String::from_utf8_lossy(output));
    });
    Ok(())
}


#[test]
fn an_answer_that_is_not_a_state_is_unreadable_for_its_configuration() -> TestResult {
    let absent = "absent unknown";
    let refused = "unreadable unknown config";
    let cases = [
        (exit(CHANNEL_NOT_FOUND_EXIT), absent),
        (exit(DENIED_EXIT), refused),
        ((DEFENDER_ENABLED.to_vec(), Some(RunEnd::Capped)), refused),
        (config(b""), refused),
        (config(br#"<channel name="Security" enabled="TRUE">"#), refused),
    ];
    cases.into_iter().try_for_each(|(reply, wanted)| -> TestResult {
        let made = lab()?;
        let mut tool = tool(vec![newest_id(FIRST)], vec![reply]);
        tool.main.push_back(done(""));
        polls(&made, &mut ChannelState::default(), &mut tool, THREE)?;
        assert_eq!(told(&made)?, vec![wanted]);
        Ok(())
    })
}


#[test]
fn a_change_is_told_once_and_a_new_reason_is_no_change() -> TestResult {
    let made = lab()?;
    let mut state = ChannelState::default();
    let quiet = |reply: Reply| tool(vec![done("")], vec![reply]);
    let mut disabled = quiet(config(SECURITY_DISABLED));
    polls(&made, &mut state, &mut disabled, FIVE)?;
    assert_eq!(told(&made)?, vec!["disabled unknown"]);
    assert_eq!(config_requests(&disabled), FIVE);
    polls(&made, &mut state, &mut quiet(config(SECURITY_ENABLED)), TWO)?;
    polls(&made, &mut state, &mut quiet(config(SECURITY_DISABLED)), TWO)?;
    assert_eq!(told(&made)?, vec!["disabled unknown", "enabled disabled", "disabled enabled"]);
    let other = lab()?;
    let refusals = vec![exit(DENIED_EXIT), exit(SERVICE_STOPPED_EXIT)];
    polls(&other, &mut ChannelState::default(), &mut tool(refusals, Vec::new()), THREE)?;
    assert_eq!(told(&other)?, vec!["unreadable unknown exit_5"]);
    Ok(())
}


#[test]
fn the_configuration_is_asked_on_a_quiet_channel_or_one_not_known_enabled() -> TestResult {
    let made = lab()?;
    let mut state = ChannelState::default();
    let ids = vec![newest_id(FIRST), newest_id(SECOND), newest_id(THIRD), newest_id(THIRD)];
    let mut busy = tool(ids, vec![config(SECURITY_ENABLED)]);
    let asked = (0..=THREE)
        .map(|_| poll_in(&made, &plain(SECURITY), &mut state, &mut busy).map(|_| config_requests(&busy)))
        .collect::<Result<Vec<usize>, _>>()?;
    assert_eq!(asked, vec![1, 1, 1, TWO]);
    assert_eq!(state.last_newest, Some(THIRD));
    let other = lab()?;
    let mut held = reported(ChannelHealth::Disabled);
    let mut not_enabled = tool(vec![newest_id(FIRST), newest_id(SECOND)], vec![config(SECURITY_DISABLED)]);
    polls(&other, &mut held, &mut not_enabled, TWO)?;
    assert_eq!(config_requests(&not_enabled), TWO);
    assert!(told(&other)?.is_empty());
    let empty = lab()?;
    let mut cleared = tool(vec![done("")], vec![config(SECURITY_ENABLED)]);
    polls(&empty, &mut reported(ChannelHealth::Enabled), &mut cleared, TWO)?;
    assert_eq!((config_requests(&cleared), told(&empty)?.len()), (1, 0));
    Ok(())
}


#[test]
fn a_deadline_is_told_at_the_third_poll_in_a_row() -> TestResult {
    let late = || ended(RunEnd::Deadline);
    let on_config = || (vec![done("")], vec![late()]);
    let on_newest = || (vec![late()], vec![config(SECURITY_ENABLED)]);
    let cases = [(on_config(), "unreadable unknown config"), (on_newest(), "unreadable unknown no_answer")];
    cases.into_iter().try_for_each(|((newest, configured), wanted)| -> TestResult {
        let made = lab()?;
        let mut state = ChannelState::default();
        let mut slow = tool(newest, configured);
        polls(&made, &mut state, &mut slow, TWO)?;
        assert!(told(&made)?.is_empty());
        polls(&made, &mut state, &mut slow, 1)?;
        assert_eq!(told(&made)?, vec![wanted]);
        polls(&made, &mut state, &mut slow, FIVE)?;
        assert_eq!(told(&made)?.len(), 1);
        Ok(())
    })
}


#[test]
fn a_good_answer_between_two_pairs_of_deadlines_leaves_nothing_to_tell() -> TestResult {
    let late = || ended(RunEnd::Deadline);
    let good = || config(SECURITY_ENABLED);
    let on_config = tool(vec![done("")], vec![late(), late(), good(), late(), late()]);
    let on_newest = tool(vec![late(), late(), newest_id(FIRST), late(), late()], vec![good()]);
    [on_config, on_newest].into_iter().try_for_each(|mut slow| -> TestResult {
        let made = lab()?;
        let mut state = ChannelState {
            last_newest: Some(FAR),
            ..reported(ChannelHealth::Enabled)
        };
        state.last_newest = if slow.newest.len() > 1 { Some(FAR) } else { Some(0) };
        slow.main.push_back(done(""));
        polls(&made, &mut state, &mut slow, FIVE)?;
        assert!(told(&made)?.is_empty());
        assert_eq!(state.reported, Some(ChannelHealth::Enabled));
        Ok(())
    })
}


#[test]
fn a_tool_that_cannot_run_is_told_once_and_the_error_is_returned_each_time() -> TestResult {
    let good = || config(SECURITY_ENABLED);
    let mut on_main = tool(vec![newest_id(FIRST)], vec![good()]);
    on_main.main.push_back(cannot_run());
    let cases = [tool(vec![cannot_run()], vec![good()]), on_main, tool(vec![done("")], vec![cannot_run()])];
    cases.into_iter().try_for_each(|mut broken| -> TestResult {
        let made = lab()?;
        let mut state = ChannelState::default();
        (0..THREE).for_each(|_| {
            let result = poll_in(&made, &plain(SECURITY), &mut state, &mut broken);
            assert!(matches!(result, Err(PollError::Run(RunError::Spawn(_)))), "{result:?}");
        });
        assert_eq!(told(&made)?, vec!["unreadable unknown not_run"]);
        polls(&made, &mut state, &mut tool(vec![done("")], vec![good()]), 1)?;
        assert_eq!(told(&made)?, vec!["unreadable unknown not_run", "enabled unreadable"]);
        Ok(())
    })
}


#[test]
fn an_error_of_a_file_is_no_verdict_on_the_channel() -> TestResult {
    let made = lab()?;
    fs::create_dir_all(made.dir.path().join("state").join(SECURITY.cursor_file))?;
    let mut state = ChannelState::default();
    let result = poll_in(&made, &plain(SECURITY), &mut state, &mut tool(vec![newest_id(FIRST)], Vec::new()));
    assert!(matches!(result, Err(PollError::CursorRead(_))));
    assert_eq!((state.reported, told(&made)?.len()), (None, 0));
    Ok(())
}


#[test]
fn a_run_the_stop_ended_is_no_verdict() -> TestResult {
    let cases = [
        tool(vec![stopped()], vec![config(SECURITY_DISABLED)]),
        tool(vec![done("")], vec![stopped()]),
    ];
    cases.into_iter().try_for_each(|mut ending| -> TestResult {
        let made = lab()?;
        let mut state = reported(ChannelHealth::Enabled);
        state.last_newest = Some(0);
        polls(&made, &mut state, &mut ending, THREE)?;
        assert!(spool_text(&made)?.is_empty());
        assert_eq!(state.reported, Some(ChannelHealth::Enabled));
        Ok(())
    })
}


#[test]
fn the_verdict_is_that_of_the_last_newest_query_of_a_poll_done_again() -> TestResult {
    let made = lab()?;
    cursor(&made, FIRST)?;
    let gapped = done(&format!("{}{}", logon(SECOND), logon(HOLE_END)));
    let mut again = tool(vec![newest_id(FAR), exit(CHANNEL_NOT_FOUND_EXIT)], vec![config(SECURITY_ENABLED)]);
    again.main.push_back(gapped.clone());
    poll_in(&made, &plain(SECURITY), &mut ChannelState::default(), &mut again)?;
    assert_eq!(told(&made)?, vec!["absent unknown"]);
    assert_eq!(config_requests(&again), 0);
    assert_eq!(
        lines(&made)?.first().and_then(|line| word(line, "/event/dataset")).as_deref(),
        Some("ostyr.agent.event_gap")
    );
    let other = lab()?;
    cursor(&other, FIRST)?;
    let mut same = tool(vec![newest_id(FAR)], vec![config(SECURITY_ENABLED)]);
    same.main = VecDeque::from([gapped, done("")]);
    let mut state = reported(ChannelHealth::Enabled);
    state.last_newest = Some(FIRST);
    poll_in(&other, &plain(SECURITY), &mut state, &mut same)?;
    assert_eq!((config_requests(&same), state.last_newest), (0, Some(FAR)));
    Ok(())
}


#[test]
fn the_events_of_a_disabled_channel_come_before_the_line_that_says_so() -> TestResult {
    let made = lab()?;
    cursor(&made, FIRST)?;
    let mut backlog = tool(vec![newest_id(THIRD)], vec![config(SECURITY_DISABLED)]);
    polls(&made, &mut ChannelState::default(), &mut backlog, TWO)?;
    let datasets: Vec<Option<String>> = lines(&made)?.iter().map(|line| word(line, "/event/dataset")).collect();
    assert_eq!(datasets.len(), THREE);
    assert_eq!(datasets.last().cloned().flatten().as_deref(), Some("ostyr.agent.channel"));
    assert_eq!(told(&made)?, vec!["disabled unknown"]);
    let order: Vec<Option<&str>> = backlog.asked.iter().map(|args| args.first().map(String::as_str)).take(FIVE).collect();
    assert_eq!(order, vec![Some("qe"), Some("gli"), Some("qe"), Some("qe"), Some("gl")]);
    Ok(())
}


#[test]
fn a_line_without_room_is_tried_again_and_what_the_spool_holds_is_kept() -> TestResult {
    let made = lab()?;
    let held = format!("{}\n", "x".repeat(NEARLY_FULL));
    fs::write(spool_path(&made), &held)?;
    let mut state = ChannelState::default();
    let tight = Setting {
        max_spool: TIGHT_SPOOL,
        ..plain(SECURITY)
    };
    let mut disabled = tool(vec![done("")], vec![config(SECURITY_DISABLED)]);
    assert_eq!(poll_in(&made, &tight, &mut state, &mut disabled)?, PollTotals::default());
    assert_eq!((spool_text(&made)?, state.reported), (held.clone(), None));
    polls(&made, &mut state, &mut disabled, TWO)?;
    let text = spool_text(&made)?;
    let added = text.strip_prefix(&held).ok_or("the spool lost what it held")?;
    assert_eq!(added.lines().count(), 1);
    assert!(added.contains("channel_disabled"), "{added}");
    Ok(())
}


#[test]
fn a_poll_the_spool_has_no_room_for_asks_nothing_and_says_nothing_of_the_channel() -> TestResult {
    let made = lab()?;
    cursor(&made, FIRST)?;
    fs::write(spool_path(&made), "x".repeat(NEARLY_FULL))?;
    let tight = Setting {
        max_spool: TIGHT_SPOOL,
        ..plain(SECURITY)
    };
    let mut state = ChannelState::default();
    let mut backlog = tool(vec![newest_id(SECOND)], vec![config(SECURITY_DISABLED)]);
    assert_eq!(poll_in(&made, &tight, &mut state, &mut backlog)?.spool_full, 1);
    assert_eq!((config_requests(&backlog), state.reported, state.last_newest), (0, None, None));
    fs::write(spool_path(&made), "x".repeat(usize::try_from(TIGHT_SPOOL)?))?;
    let mut absent = tool(vec![exit(CHANNEL_NOT_FOUND_EXIT)], Vec::new());
    assert_eq!(poll_in(&made, &tight, &mut state, &mut absent)?.spool_full, 1);
    assert_eq!((absent.asked.len(), state.reported), (0, None));
    Ok(())
}


#[test]
fn a_line_that_cannot_be_written_is_the_error_of_the_poll_and_is_tried_again() -> TestResult {
    let made = lab()?;
    let spool_dir = made.dir.path().join("spool-dir");
    fs::remove_dir_all(&spool_dir)?;
    let mut state = ChannelState::default();
    let mut disabled = tool(vec![done("")], vec![config(SECURITY_DISABLED)]);
    assert!(matches!(
        poll_in(&made, &plain(SECURITY), &mut state, &mut disabled),
        Err(PollError::Spool(_))
    ));
    assert_eq!(state.reported, None);
    let text = logged(&mut || {
        let mut broken = tool(vec![cannot_run()], Vec::new());
        assert!(matches!(
            poll_in(&made, &plain(SECURITY), &mut state, &mut broken),
            Err(PollError::Run(_))
        ));
        Ok(())
    })?;
    assert!(
        text.contains("WARN") && text.contains("windows event channel state not written"),
        "{text}"
    );
    assert_eq!(state.reported, None);
    fs::create_dir_all(&spool_dir)?;
    polls(&made, &mut state, &mut disabled, 1)?;
    assert_eq!(told(&made)?, vec!["disabled unknown"]);
    Ok(())
}


fn clock_file(clock: &str) -> io::Result<PathBuf> {
    CLOCKS
        .as_ref()
        .map(|dir| dir.path().join(clock))
        .map_err(|error| io::Error::other(error.clone()))
}


fn tick(clock: &str) -> io::Result<()> {
    fs::OpenOptions::new().create(true).append(true).open(clock_file(clock)?)?.write_all(b".")
}


fn ticks(clock: &str) -> i64 {
    clock_file(clock)
        .and_then(fs::metadata)
        .map_or(0, |found| i64::try_from(found.len()).unwrap_or(i64::MAX))
}


/// The next second of a clock; the epoch when its file cannot be written.
fn read_clock(clock: &str) -> OffsetDateTime {
    let now = at(FIRST_TICK.saturating_add(ticks(clock)));
    tick(clock).map_or(OffsetDateTime::UNIX_EPOCH, |()| now)
}


fn hole_clock() -> OffsetDateTime {
    read_clock(HOLE_CLOCK)
}


fn quiet_clock() -> OffsetDateTime {
    read_clock(QUIET_CLOCK)
}


fn config_clock() -> OffsetDateTime {
    at(FIRST_TICK.saturating_add(ticks(CONFIG_CLOCK)))
}


#[test]
fn the_line_of_a_change_has_its_own_later_time_and_a_poll_without_one_reads_the_clock_once() -> TestResult {
    let made = lab()?;
    cursor(&made, FIRST)?;
    let mut state = ChannelState::default();
    let mut holed = tool(vec![newest_id(HOLE_END)], vec![config(SECURITY_DISABLED)]);
    holed.main.push_back(done(&malformed(HOLE_END)));
    let clocked = |now: fn() -> OffsetDateTime| Setting { now, ..plain(SECURITY) };
    poll_in(&made, &clocked(hole_clock), &mut state, &mut holed)?;
    let found: Vec<(Option<String>, Option<String>)> = lines(&made)?
        .iter()
        .map(|line| (word(line, "/event/dataset"), word(line, "/@timestamp")))
        .collect();
    let wanted = [
        ("ostyr.agent.event_gap", FIRST_TICK_TEXT),
        ("ostyr.agent.event_refused", FIRST_TICK_TEXT),
        ("ostyr.agent.channel", SECOND_TICK_TEXT),
    ];
    assert_eq!(
        found,
        wanted.map(|(dataset, time)| (Some(dataset.to_owned()), Some(time.to_owned()))).to_vec()
    );
    poll_in(&made, &clocked(quiet_clock), &mut state, &mut holed)?;
    assert_eq!(ticks(QUIET_CLOCK), 1);
    let mut empty = tool(vec![done("")], vec![config(SECURITY_DISABLED)]);
    poll_in(&made, &clocked(quiet_clock), &mut state, &mut empty)?;
    assert_eq!(ticks(QUIET_CLOCK), 1);
    Ok(())
}


#[test]
fn the_clock_is_read_after_the_configuration_was() -> TestResult {
    let made = lab()?;
    let mut run = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        if request.args.first().is_some_and(|name| name == "gl") {
            assert!(tick(CONFIG_CLOCK).is_ok());
            sink(SECURITY_DISABLED);
        }
        Ok(RunEnd::Done)
    };
    let mut seen = SeenIds::new();
    let state_dir = made.dir.path().join("state");
    let spool = spool_path(&made);
    let mut env = PollEnv {
        run: &mut run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &state_dir,
        spool: &spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: OUTPUT_CAP,
        deadline_seconds: DEADLINE,
        max_spool_bytes: WIDE_SPOOL,
        max_batch: MAX_EVENTS_PER_POLL,
        seen: &mut seen,
        now: config_clock,
    };
    poll_channel(&mut env, &SECURITY, &mut ChannelState::default())?;
    let time = lines(&made)?.first().and_then(|line| word(line, "/@timestamp"));
    assert_eq!(time.as_deref(), Some(SECOND_TICK_TEXT));
    Ok(())
}


#[test]
fn a_failing_main_query_with_a_cursor_ahead_gives_the_state_and_no_gap() -> TestResult {
    let made = lab()?;
    cursor(&made, FAR)?;
    let mut failing = tool(vec![newest_id(FIRST)], vec![config(SECURITY_DISABLED)]);
    failing.main.push_back(exit(OTHER_EXIT));
    let mut state = ChannelState::default();
    polls(&made, &mut state, &mut failing, THREE)?;
    assert_eq!(told(&made)?, vec!["disabled unknown"]);
    assert_eq!(lines(&made)?.len(), 1);
    Ok(())
}


#[test]
fn the_end_of_the_main_query_is_no_verdict() -> TestResult {
    [CHANNEL_NOT_FOUND_EXIT, DENIED_EXIT].into_iter().try_for_each(|code| -> TestResult {
        let made = lab()?;
        let mut failing = tool(vec![newest_id(FIRST)], vec![config(SECURITY_ENABLED)]);
        failing.main.push_back(exit(code));
        polls(&made, &mut ChannelState::default(), &mut failing, THREE)?;
        assert_eq!(told(&made)?, vec!["enabled unknown"], "{code}");
        Ok(())
    })
}


#[test]
fn a_change_is_logged_once_with_its_states_and_its_reason() -> TestResult {
    let made = lab()?;
    let mut state = ChannelState::default();
    let text = logged(&mut || {
        polls(&made, &mut state, &mut tool(vec![exit(DENIED_EXIT)], Vec::new()), THREE)?;
        polls(&made, &mut state, &mut tool(vec![done("")], vec![config(SECURITY_ENABLED)]), THREE)
    })?;
    let changes: Vec<&str> = text.lines().filter(|line| line.contains(STATE_TEXT)).collect();
    assert_eq!(changes.len(), TWO, "{text}");
    let refused = changes.first().ok_or("no line")?;
    let words = ["WARN", "channel=\"Security\"", "state=\"unreadable\"", "previous=\"unknown\"", "exit_5"];
    assert!(words.iter().all(|part| refused.contains(part)), "{refused}");
    let back = changes.get(1).ok_or("no line")?;
    let back_words = ["INFO", "state=\"enabled\"", "previous=\"unreadable\""];
    assert!(back_words.iter().all(|part| back.contains(part)), "{back}");
    Ok(())
}


/// Whether one poll of the state given warns about what it skipped.
fn warns(state: &ChannelState, tool: &mut Tool, max_spool: u64, held: usize) -> Result<bool, Box<dyn Error>> {
    let made = lab()?;
    fs::write(spool_path(&made), "x".repeat(held))?;
    let mut own = *state;
    let setting = Setting {
        max_spool,
        ..plain(SECURITY)
    };
    let text = logged(&mut || {
        poll_in(&made, &setting, &mut own, tool)?;
        Ok(())
    })?;
    assert!(text.contains("windows event poll"), "{text}");
    Ok(text.lines().any(|line| line.contains("WARN") && line.contains(SKIPPED_TEXT)))
}


#[test]
fn a_poll_is_quiet_only_about_what_the_platform_was_told() -> TestResult {
    let good = || vec![config(SECURITY_ENABLED)];
    let main = |reply: Reply| Tool {
        main: VecDeque::from([reply]),
        ..tool(vec![newest_id(FIRST)], vec![stopped()])
    };
    let unknown = done(&event(EVENT_UNKNOWN, FIRST, ""));
    let absent = || tool(vec![exit(CHANNEL_NOT_FOUND_EXIT)], Vec::new());
    let refused = || tool(vec![exit(DENIED_EXIT)], Vec::new());
    let of = reported;
    let fresh = ChannelState::default();
    let cases = [
        ("absent and told", fresh, absent(), WIDE_SPOOL, 0, false),
        ("absent and not told", fresh, absent(), TIGHT_SPOOL, NEARLY_FULL, true),
        (
            "absent by the main query",
            of(ChannelHealth::Absent),
            main(exit(CHANNEL_NOT_FOUND_EXIT)),
            WIDE_SPOOL,
            0,
            true,
        ),
        ("refused and told", fresh, refused(), WIDE_SPOOL, 0, false),
        ("refused and not told", fresh, refused(), TIGHT_SPOOL, NEARLY_FULL, true),
        (
            "no answer and told",
            fresh,
            tool(vec![ended(RunEnd::Capped)], good()),
            WIDE_SPOOL,
            0,
            false,
        ),
        (
            "late, first time",
            fresh,
            tool(vec![ended(RunEnd::Deadline)], good()),
            WIDE_SPOOL,
            0,
            true,
        ),
        (
            "late and told",
            of(ChannelHealth::Unreadable),
            tool(vec![ended(RunEnd::Deadline)], good()),
            WIDE_SPOOL,
            0,
            false,
        ),
        (
            "failed by the main query",
            of(ChannelHealth::Unreadable),
            main(exit(OTHER_EXIT)),
            WIDE_SPOOL,
            0,
            true,
        ),
        (
            "ended by the stop",
            of(ChannelHealth::Unreadable),
            tool(vec![stopped()], good()),
            WIDE_SPOOL,
            0,
            true,
        ),
        ("unknown events only", fresh, main(unknown), WIDE_SPOOL, 0, false),
        ("one malformed event", fresh, main(done(&malformed(FIRST))), WIDE_SPOOL, 0, true),
    ];
    cases
        .into_iter()
        .try_for_each(|(row, state, mut answers, max_spool, held, wanted)| -> TestResult {
            assert_eq!(warns(&state, &mut answers, max_spool, held)?, wanted, "{row}");
            Ok(())
        })
}


#[test]
fn every_newest_query_without_an_answer_is_counted_failed() -> TestResult {
    let ends = [exit(DENIED_EXIT), stopped(), ended(RunEnd::Deadline), ended(RunEnd::Capped)];
    ends.into_iter().try_for_each(|end| -> TestResult {
        let made = lab()?;
        let counts = poll_in(&made, &plain(SECURITY), &mut ChannelState::default(), &mut tool(vec![end], Vec::new()))?;
        assert_eq!((counts.query_failed, counts.channel_absent), (1, 0));
        Ok(())
    })
}
