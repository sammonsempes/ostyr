use crate::types;
use crate::winget::support::{Answer, Runs};
use agent_windows::error::RunError;
use agent_windows::model::{PollEnv, RunEnd, RunRequest, MAX_EVENTS_PER_POLL, WEVTUTIL_PATH};
use agent_windows::round::{run_winget_step, DefenderStep, RoundState, WingetHooks};
use agent_windows::settings::{Settings, MIN_SPOOL_BYTES};
use agent_windows::software::{
    list_arguments, skip_key, software_failure_lines, software_full_line, software_inventory_lines, software_line, software_lines,
    software_summary_line, SoftwareFacts, DATASET_SOFTWARE, DATASET_SOFTWARE_SUMMARY, LIST_ARGUMENTS,
};
use agent_windows::winget::{WingetLines, WINGET_DEADLINE_SECONDS};
use agent_windows::winget_find::{FindError, Located};
use agent_windows::winget_round::{spool_software, spool_winget};
use core_export::ecs::to_json;
use ecs_normalise::types::SeenIds;
use patch_inventory::limits::{default_limits, MAX_INPUT_BYTES, MAX_WINGET_LIST_ROWS};
use patch_inventory::model::WingetSkip;
use patch_inventory::types::WingetSkipCounts;
use patch_inventory::winget_list::{Software, SoftwareList};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::fs;
use std::path::Path;
use time::OffsetDateTime;
use types::TestResult;


const FOUR: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/winget-list-4col.bin");


const THREE: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/winget-list-3col.bin");


const HOSTILE: &[u8] = include_bytes!("../../../patch-inventory/tests/fixtures/winget-list-hostile-4col.bin");


const WINGET_PATH: &str = r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.6.10121.0_x64__8wekyb3d8bbwe\winget.exe";


const VCLIBS: &str = r"C:\Program Files\WindowsApps\Microsoft.VCLibs.140.00.UWPDesktop_14.0.33519.0_x64__8wekyb3d8bbwe";


const RUN_ID: u64 = 77;


const LINE_LIMIT: usize = 524_288;


const LOCK_ATTEMPTS: u32 = 10;


const THREE_PROGRAMS: usize = 3;


const OTHER_EXIT: i32 = 5;


const CASE_COUNT: usize = 4;


const TINY_LIMIT: usize = 10;


const ONE_HOUR: u64 = 3_600;


const POLL: u64 = 10;


const TIGHT: u64 = 700;


const FILLED: usize = 300;


const SPOOL_NAME: &str = "spool";


const ENVIRONMENT_PAIRS: usize = 2;


const RUNS_PER_STEP: usize = 2;


const MALFORMED_PAIR: u64 = 2;


const PREAMBLE: usize = 2;


const ROW_THREE: usize = 3;


const ROW_FOUR: usize = 4;


const CRLF_LEN: usize = 2;


const CONTROL_ROWS: u64 = 2;


fn located() -> Result<Located, FindError> {
    Ok(Located {
        winget: WINGET_PATH.to_owned(),
        vclibs_dir: VCLIBS.to_owned(),
    })
}


fn locate_ok() -> Result<Located, FindError> {
    located()
}


fn fixed_id() -> u64 {
    RUN_ID
}


fn hooks() -> WingetHooks {
    WingetHooks {
        locate: locate_ok,
        run_id: fixed_id,
    }
}


fn json_of(line: &str) -> Result<Value, serde_json::Error> {
    serde_json::from_str(line)
}


fn software_summary(lines: &[String]) -> Result<Value, Box<dyn std::error::Error>> {
    let last = lines.last().ok_or("no line")?;
    Ok(json_of(last)?
        .get("ostyr")
        .and_then(|ostyr| ostyr.get("software"))
        .cloned()
        .ok_or("no summary")?)
}


fn answer(output: &'static [u8], end: Result<RunEnd, RunError>) -> Answer {
    let mut pending = Some(end);
    Box::new(move |_, sink| {
        sink(output);
        pending.take().unwrap_or(Ok(RunEnd::Done))
    })
}


fn software_outcome(output: &'static [u8]) -> Result<String, Box<dyn std::error::Error>> {
    let mut runner = answer(output, Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    Ok(software_summary(&run.lines)?
        .get("outcome")
        .and_then(Value::as_str)
        .ok_or("no outcome")?
        .to_owned())
}


fn leaked(text: String) -> &'static [u8] {
    Box::leak(text.into_bytes().into_boxed_slice())
}


fn utf8(bytes: &[u8]) -> Result<&str, std::str::Utf8Error> {
    std::str::from_utf8(bytes)
}


#[test]
fn a_captured_list_gives_one_line_per_program_and_a_summary_with_the_same_count() -> TestResult {
    let mut runner = answer(FOUR, Ok(RunEnd::Done));
    let run: WingetLines = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    assert_eq!((run.updates, run.lines.len()), (THREE_PROGRAMS, THREE_PROGRAMS + 1));
    let summary = software_summary(&run.lines)?;
    assert_eq!(summary.get("count").and_then(Value::as_u64), Some(THREE_PROGRAMS as u64));
    assert_eq!(summary.get("outcome").and_then(Value::as_str), Some("ok"));
    assert_eq!(summary.get("run_id").and_then(Value::as_u64), Some(RUN_ID));
    assert_eq!(summary.get("source").and_then(Value::as_str), Some("winget"));
    assert!(summary.get("exit_code").is_none() && summary.get("truncated").is_none() && summary.get("malformed_rows").is_none());
    let first = json_of(run.lines.first().ok_or("no line")?)?;
    assert_eq!(first.pointer("/event/dataset").and_then(Value::as_str), Some(DATASET_SOFTWARE));
    assert_eq!(first.pointer("/package/name").and_then(Value::as_str), Some("Microsoft.Edge"));
    assert_eq!(first.pointer("/package/version").and_then(Value::as_str), Some("159.0.4402.55"));
    assert_eq!(first.pointer("/ostyr/software/run_id").and_then(Value::as_u64), Some(RUN_ID));
    assert_eq!(first.pointer("/ostyr/software/source").and_then(Value::as_str), Some("winget"));
    let last = json_of(run.lines.last().ok_or("no line")?)?;
    assert_eq!(last.pointer("/event/dataset").and_then(Value::as_str), Some(DATASET_SOFTWARE_SUMMARY));
    assert_ne!(DATASET_SOFTWARE, "ostyr.updates");
    assert_ne!(DATASET_SOFTWARE_SUMMARY, "ostyr.updates.summary");
    Ok(())
}


#[test]
fn the_three_column_capture_gives_the_same_count() -> TestResult {
    let mut runner = answer(THREE, Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    assert_eq!(run.updates, THREE_PROGRAMS);
    Ok(())
}


#[test]
fn a_device_written_line_break_is_one_named_summary_and_no_line() -> TestResult {
    let mut runner = answer(HOSTILE, Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    assert_eq!((run.updates, run.lines.len()), (0, 1));
    assert_eq!(
        software_summary(&run.lines)?.get("outcome").and_then(Value::as_str),
        Some("line_break_in_table")
    );
    Ok(())
}


#[test]
fn every_parser_refusal_has_its_own_outcome() -> TestResult {
    let table = utf8(FOUR)?;
    assert_eq!(software_outcome(b"No installed package found matching input criteria.\r\n")?, "no_table");
    let bare = table.get(table.find("Name ").ok_or("no header")?..).ok_or("no table")?;
    assert_eq!(software_outcome(leaked(format!("{table}{bare}")))?, "no_table");
    assert_eq!(software_outcome(leaked(table.trim_end_matches("\r\n").to_owned()))?, "unterminated");
    assert_eq!(software_outcome(leaked(format!("{table}Short\r\n")))?, "malformed_structure");
    assert_eq!(software_outcome(leaked(table.replace("Name", "Nom Id")))?, "unrecognised_layout");
    let header = table.lines().next().ok_or("no header")?;
    let rows = (0..=MAX_WINGET_LIST_ROWS)
        .map(|index| format!("{:<30}{:<39}{:<14}\r\n", "App", format!("App.Id{index}"), "1.0.0"))
        .collect::<String>();
    let dashes = "-".repeat(header.len());
    assert_eq!(software_outcome(leaked(format!("{header}\r\n{dashes}\r\n{rows}")))?, "too_many_rows");
    Ok(())
}


#[test]
fn a_table_of_malformed_rows_only_is_never_ok() -> TestResult {
    let table = utf8(FOUR)?;
    let header = table.lines().next().ok_or("no header")?;
    let dashes = "-".repeat(header.len());
    let bad = |id: &str| format!("{:<30}{:<39}{:<14}\r\n", "App", id, "1.0.0");
    let all_bad = leaked(format!("{header}\r\n{dashes}\r\n{}{}", bad("a'b"), bad("c;d")));
    let mut runner = answer(all_bad, Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    let summary = software_summary(&run.lines)?;
    assert_eq!(summary.get("outcome").and_then(Value::as_str), Some("all_rows_malformed"));
    assert_eq!(summary.pointer("/skipped/malformed").and_then(Value::as_u64), Some(MALFORMED_PAIR));
    assert_eq!(summary.get("malformed_rows").and_then(Value::as_str), Some("0,1"));
    let mixed = leaked(format!("{header}\r\n{dashes}\r\n{}{}", bad("a'b"), bad("Good.Id")));
    let mut second = answer(mixed, Ok(RunEnd::Done));
    let run_two = software_lines(&mut second, &located(), RUN_ID, LINE_LIMIT);
    assert_eq!(software_summary(&run_two.lines)?.get("outcome").and_then(Value::as_str), Some("ok"));
    let empty = leaked(format!("{header}\r\n{dashes}\r\n"));
    assert_eq!(software_outcome(empty)?, "ok");
    Ok(())
}


#[test]
fn a_non_zero_exit_passes_its_code_to_the_parser() -> TestResult {
    let mut runner = answer(FOUR, Ok(RunEnd::Failed(Some(OTHER_EXIT))));
    let summary = software_summary(&software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT).lines)?;
    assert_eq!(summary.get("outcome").and_then(Value::as_str), Some("exit_nonzero"));
    assert_eq!(summary.get("exit_code").and_then(Value::as_i64), Some(i64::from(OTHER_EXIT)));
    Ok(())
}


#[test]
fn a_run_without_an_exit_code_the_cap_the_deadline_and_a_spawn_failure_are_named_outcomes() -> TestResult {
    let cases: [(Result<RunEnd, RunError>, &str); CASE_COUNT] = [
        (Ok(RunEnd::Failed(None)), "no_exit_code"),
        (Ok(RunEnd::Capped), "output_capped"),
        (Ok(RunEnd::Deadline), "deadline"),
        (Err(RunError::Reader), "spawn_failed"),
    ];
    cases.into_iter().try_for_each(|(end, name)| -> TestResult {
        let mut runner = answer(FOUR, end);
        let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
        assert_eq!((run.updates, run.lines.len()), (0, 1));
        let summary = software_summary(&run.lines)?;
        assert_eq!(summary.get("outcome").and_then(Value::as_str), Some(name));
        assert!(summary.get("exit_code").is_none());
        Ok(())
    })
}


#[test]
fn a_missing_program_runs_nothing_and_is_named() -> TestResult {
    let runs = Cell::new(0usize);
    let mut runner = |_: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        runs.set(runs.get() + 1);
        Ok(RunEnd::Done)
    };
    let run = software_lines(&mut runner, &Err(FindError::NotFound), RUN_ID, LINE_LIMIT);
    assert_eq!(runs.get(), 0);
    assert_eq!(
        software_summary(&run.lines)?.get("outcome").and_then(Value::as_str),
        Some("winget_not_found")
    );
    Ok(())
}


#[test]
fn the_list_arguments_environment_cap_and_deadline_are_exact() -> TestResult {
    let seen: Runs = RefCell::new(Vec::new());
    let mut runner = |request: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        seen.borrow_mut().push((
            request.program.to_owned(),
            request.args.to_vec(),
            request.environment.map_or_else(Vec::new, |pairs| {
                pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
            }),
            request.max_bytes,
            request.deadline_seconds,
        ));
        Ok(RunEnd::Done)
    };
    software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    let runs = seen.borrow();
    let (program, args, environment, max_bytes, deadline) = runs.first().ok_or("no run")?;
    assert_eq!(program, WINGET_PATH);
    assert_eq!(
        args,
        &["list", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"]
            .map(str::to_owned)
            .to_vec()
    );
    assert_eq!(
        environment,
        &vec![
            ("PATH".to_owned(), VCLIBS.to_owned()),
            ("SystemRoot".to_owned(), r"C:\Windows".to_owned())
        ]
    );
    assert_eq!((*max_bytes, *deadline), (MAX_INPUT_BYTES, WINGET_DEADLINE_SECONDS));
    assert_eq!(*max_bytes, default_limits().max_bytes);
    assert_eq!(list_arguments().len(), LIST_ARGUMENTS.len());
    assert_eq!(ENVIRONMENT_PAIRS, environment.len());
    Ok(())
}


#[test]
fn a_hostile_id_reaches_the_spool_only_escaped_by_json() -> TestResult {
    let software = Software {
        id: "A.B\r\n\u{1b}[31m\"}{\"event\":1".to_owned(),
        version: None,
    };
    let line = software_line(RUN_ID, &software);
    assert!(!line.contains('\n') && !line.contains('\r') && !line.contains('\u{1b}'));
    let parsed = json_of(&line)?;
    assert_eq!(parsed.pointer("/package/name").and_then(Value::as_str), Some(software.id.as_str()));
    assert!(parsed.pointer("/package/version").is_none());
    Ok(())
}


#[test]
fn an_event_line_over_the_limit_is_skipped_and_counted() -> TestResult {
    let mut runner = answer(FOUR, Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, TINY_LIMIT);
    let summary = software_summary(&run.lines)?;
    assert_eq!((run.updates, run.lines.len()), (0, 1));
    assert_eq!(
        summary.pointer("/skipped/event_too_long").and_then(Value::as_u64),
        Some(THREE_PROGRAMS as u64)
    );
    Ok(())
}


#[test]
fn a_line_at_the_limit_with_its_envelope_is_kept_and_one_over_is_refused() -> TestResult {
    let program = Software {
        id: "A.B".to_owned(),
        version: None,
    };
    let whole = software_line(RUN_ID, &program).len();
    let list = SoftwareList {
        items: vec![program],
        skipped: WingetSkipCounts::new(),
        malformed_rows: Vec::new(),
        preamble_lines: 0,
    };
    let lines_at = |limit: usize| software_inventory_lines(RUN_ID, limit, &list).updates;
    assert_eq!((lines_at(whole), lines_at(whole - 1)), (1, 0));
    Ok(())
}


#[test]
fn the_summary_carries_each_optional_field_only_when_set() -> TestResult {
    let bare = software_summary(&software_failure_lines(RUN_ID, "x", None).lines)?;
    assert!(bare.get("truncated").is_none() && bare.get("exit_code").is_none() && bare.get("preamble_lines").is_none());
    let facts = SoftwareFacts {
        truncated: 1,
        exit_code: Some(1),
        preamble_lines: PREAMBLE,
        malformed_rows: vec![ROW_THREE, ROW_FOUR],
        ..SoftwareFacts::default()
    };
    let json = json_of(&software_summary_line(&facts))?;
    let full = json.pointer("/ostyr/software").ok_or("no details")?;
    assert_eq!(full.get("truncated").and_then(Value::as_u64), Some(1));
    assert_eq!(full.get("exit_code").and_then(Value::as_i64), Some(1));
    assert_eq!(full.get("preamble_lines").and_then(Value::as_u64), Some(PREAMBLE as u64));
    assert_eq!(full.get("malformed_rows").and_then(Value::as_str), Some("3,4"));
    let full_line = json_of(&software_full_line(RUN_ID))?;
    assert_eq!(full_line.pointer("/ostyr/software/outcome").and_then(Value::as_str), Some("spool_full"));
    Ok(())
}


#[test]
fn every_skip_reason_has_its_own_column_key() -> TestResult {
    let skips = [
        WingetSkip::Malformed,
        WingetSkip::UnknownInstalledVersion,
        WingetSkip::Duplicate,
        WingetSkip::Truncated,
        WingetSkip::LineTooLong,
        WingetSkip::ControlCharacters,
    ];
    let keys: std::collections::BTreeSet<&str> = skips.iter().map(|skip| skip_key(*skip)).collect();
    assert_eq!(keys.len(), skips.len());
    Ok(())
}


#[test]
fn the_hostile_capture_without_its_line_breaks_counts_every_skip_in_the_summary() -> TestResult {
    let text = utf8(HOSTILE)?;
    let cut = |input: String, needle: &str| -> String {
        input.find(needle).map_or_else(
            || input.clone(),
            |at| {
                let start = input.get(..at).and_then(|head| head.rfind("\r\n")).map_or(0, |found| found + CRLF_LEN);
                let end = input
                    .get(at..)
                    .and_then(|tail| tail.find("\r\n"))
                    .map_or(input.len(), |found| at + found + CRLF_LEN);
                format!("{}{}", input.get(..start).unwrap_or(""), input.get(end..).unwrap_or(""))
            },
        )
    };
    let clean = cut(cut(cut(text.to_owned(), "Forged Row"), "Evil"), "Lone\rCR");
    let marked = clean.replace(
        "r02w-comb                              3.2.1",
        "r02w-comb                              Unknown",
    );
    let mut runner = answer(leaked(marked), Ok(RunEnd::Done));
    let summary = software_summary(&software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT).lines)?;
    assert_eq!(summary.pointer("/skipped/malformed").and_then(Value::as_u64), Some(THREE_PROGRAMS as u64));
    assert_eq!(summary.pointer("/skipped/control_chars").and_then(Value::as_u64), Some(CONTROL_ROWS));
    assert_eq!(summary.pointer("/skipped/unknown_version").and_then(Value::as_u64), Some(1));
    Ok(())
}


struct Lab {
    spool: std::path::PathBuf,
    state: std::path::PathBuf,
    _directory: tempfile::TempDir,
}


fn lab() -> Result<Lab, Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    Ok(Lab {
        spool: directory.path().join(SPOOL_NAME),
        state: directory.path().to_path_buf(),
        _directory: directory,
    })
}


fn env_of<'a>(lab: &'a Lab, run: agent_windows::types::Runner<'a>, seen: &'a mut SeenIds, spool: &'a Path) -> PollEnv<'a> {
    PollEnv {
        run,
        encode: to_json,
        program: WEVTUTIL_PATH,
        state_dir: &lab.state,
        spool,
        line_limit: LINE_LIMIT,
        lock_attempts: LOCK_ATTEMPTS,
        max_output_bytes: 1,
        deadline_seconds: 1,
        max_spool_bytes: MIN_SPOOL_BYTES,
        max_batch: MAX_EVENTS_PER_POLL,
        seen,
        now: || OffsetDateTime::UNIX_EPOCH,
    }
}


#[test]
fn a_list_run_is_appended_in_its_own_write() -> TestResult {
    let lab = lab()?;
    let mut runner = answer(FOUR, Ok(RunEnd::Done));
    let mut seen = SeenIds::new();
    let mut env = env_of(&lab, &mut runner, &mut seen, &lab.spool);
    let mut blocked = true;
    assert_eq!(spool_software(&mut env, &hooks(), &mut blocked)?, DefenderStep::Appended);
    assert!(!blocked);
    assert_eq!(fs::read_to_string(&lab.spool)?.lines().count(), THREE_PROGRAMS + 1);
    Ok(())
}


#[test]
fn a_run_that_does_not_fit_is_the_software_spool_full_summary() -> TestResult {
    let lab = lab()?;
    let mut runner = answer(FOUR, Ok(RunEnd::Done));
    let mut seen = SeenIds::new();
    let mut env = env_of(&lab, &mut runner, &mut seen, &lab.spool);
    env.max_spool_bytes = TIGHT;
    fs::write(&lab.spool, vec![b'x'; FILLED])?;
    let mut blocked = false;
    assert_eq!(spool_software(&mut env, &hooks(), &mut blocked)?, DefenderStep::Appended);
    let text = fs::read_to_string(&lab.spool)?;
    assert!(text.contains("spool_full") && text.contains(DATASET_SOFTWARE_SUMMARY));
    Ok(())
}


#[test]
fn a_step_runs_the_update_command_first_and_the_list_command_second() -> TestResult {
    let lab = lab()?;
    let order: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let mut runner = |request: &RunRequest<'_>, sink: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        order.borrow_mut().push(request.args.first().cloned().ok_or(RunError::Reader)?);
        sink(if request.args.first().map(String::as_str) == Some("list") {
            FOUR
        } else {
            b"No installed package found matching input criteria.\r\n"
        });
        Ok(RunEnd::Done)
    };
    let mut seen = SeenIds::new();
    let mut env = env_of(&lab, &mut runner, &mut seen, &lab.spool);
    let settings = Settings {
        updates_interval_seconds: ONE_HOUR,
        poll_interval_seconds: POLL,
        ..Settings::default()
    };
    let mut round = RoundState {
        winget: Some(hooks()),
        ..RoundState::default()
    };
    assert!(run_winget_step(&mut env, &mut round, &settings)?);
    assert_eq!(*order.borrow(), vec!["upgrade".to_owned(), "list".to_owned()]);
    assert_eq!(RUNS_PER_STEP, order.borrow().len());
    let spooled = fs::read_to_string(&lab.spool)?;
    let datasets: Vec<&str> = ["ostyr.updates.summary", DATASET_SOFTWARE, DATASET_SOFTWARE_SUMMARY]
        .into_iter()
        .filter(|name| spooled.contains(&format!("\"dataset\":\"{name}\"")))
        .collect();
    assert_eq!(datasets.len(), THREE_PROGRAMS);
    Ok(())
}


#[test]
fn a_full_spool_runs_neither_command() -> TestResult {
    let lab = lab()?;
    let runs = Cell::new(0usize);
    let mut runner = |_: &RunRequest<'_>, _: &mut dyn FnMut(&[u8])| -> Result<RunEnd, RunError> {
        runs.set(runs.get() + 1);
        Ok(RunEnd::Done)
    };
    let mut seen = SeenIds::new();
    let mut env = env_of(&lab, &mut runner, &mut seen, &lab.spool);
    fs::write(&lab.spool, vec![b'x'; usize::try_from(MIN_SPOOL_BYTES)?])?;
    let settings = Settings::default();
    let mut round = RoundState {
        winget: Some(hooks()),
        ..RoundState::default()
    };
    assert!(!run_winget_step(&mut env, &mut round, &settings)?);
    assert_eq!(runs.get(), 0);
    let mut blocked = false;
    assert_eq!(spool_winget(&mut env, &hooks(), &mut blocked)?, DefenderStep::NoRoom);
    Ok(())
}


#[test]
fn no_byte_of_a_refused_output_reaches_the_summary() -> TestResult {
    let marked = utf8(FOUR)?.replace("Microsoft Edge", "SECRETMARK\rEdge");
    let mut runner = answer(leaked(marked), Ok(RunEnd::Done));
    let run = software_lines(&mut runner, &located(), RUN_ID, LINE_LIMIT);
    assert_eq!(run.lines.len(), 1);
    assert!(run.lines.iter().all(|line| !line.contains("SECRETMARK")));
    let mut failed = answer(leaked("SECRETMARK\r\n".to_owned()), Ok(RunEnd::Failed(Some(OTHER_EXIT))));
    let second = software_lines(&mut failed, &located(), RUN_ID, LINE_LIMIT);
    assert!(second.lines.iter().all(|line| !line.contains("SECRETMARK")));
    Ok(())
}
