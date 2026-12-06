use crate::types::TestResult;
use agent_linux::error::SensorError;
use agent_linux::model::{CommandSpec, LineCut, PackageList, PackageSkip};
use agent_linux::packages::{feed, read_package_lines, MAX_PACKAGES_STREAM_BYTES, MAX_PACKAGE_LINE_BYTES};
use agent_linux::sensor::{kill_group, run_lines_deadline, run_package_command, run_spec_lines_with};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::BufReader;


const GOOD: &str = "libssl3t64\tamd64\t3.0.13-0ubuntu3.4\tii \topenssl (3.0.13-0ubuntu3.4)\n";


const SECOND: &str = "bsdutils\tamd64\t1:2.39.3-9ubuntu6.1\tii \tutil-linux (2.39.3-9ubuntu6.1)\n";


const TWO: usize = 2;


const THREE: usize = 3;


const HUGE: usize = 9_000_000;


const ONE_GIBIBYTE: u64 = 1_073_741_824;


const ONE_MEGABYTE: usize = 1_000_000;


const UNLIMITED: u64 = 1_000_000_000;


const SMALL_BUDGET: u64 = 1_000;


const KEPT_EVENTS: usize = 20_000;


const CHUNK_SIZES: [usize; 4] = [1, 7, 513, 514];


const LINE_LENGTHS: [usize; 5] = [511, 512, 513, 514, 515];


const HANG_GUARD: Duration = Duration::from_secs(120);


const LONG_SLEEP: &str = "1000";


const SHORT_RUN: Duration = Duration::from_secs(30);


const WAIT_FOR_GONE_STEPS: usize = 200;


const WAIT_FOR_GONE_MILLIS: u64 = 25;


async fn stream(bytes: &[u8], chunk: usize, budget: u64) -> Result<PackageList, SensorError> {
    read_package_lines(&mut BufReader::with_capacity(chunk, bytes), budget, KEPT_EVENTS).await
}


fn spec(program: &str, arguments: &[&str], codes: &[i32], cap: u64) -> CommandSpec {
    CommandSpec {
        program: PathBuf::from(program),
        arguments: arguments.iter().map(OsString::from).collect(),
        environment: None,
        accepted_codes: codes.to_vec(),
        max_output: cap,
    }
}


fn skipped(list: &PackageList, reason: PackageSkip) -> usize {
    list.skipped.get(&reason).copied().unwrap_or(0)
}


#[test]
fn a_nine_megabyte_line_keeps_only_one_more_byte_than_the_cap() -> TestResult {
    let hostile = vec![b'a'; HUGE];
    let (cut, lines) = feed(LineCut::default(), &hostile);
    assert!(lines.is_empty());
    assert_eq!(cut.buffer.len(), MAX_PACKAGE_LINE_BYTES + 1);
    assert_eq!(cut.first, Some(b'a'));
    let (next, finished) = feed(cut, b"\n");
    assert_eq!(finished.len(), 1);
    assert_eq!(next, LineCut::default());
    Ok(())
}


#[tokio::test]
async fn a_nine_megabyte_source_on_the_first_package_refuses_that_line_alone() -> TestResult {
    let mut text = b"aaa-big\tamd64\t1\tii \t".to_vec();
    text.extend(vec![b'x'; HUGE]);
    text.push(b'\n');
    text.extend(GOOD.as_bytes());
    text.extend(SECOND.as_bytes());
    let list = stream(&text, ONE_MEGABYTE, UNLIMITED).await?;
    assert_eq!(list.packages.len(), TWO);
    assert_eq!(skipped(&list, PackageSkip::LineTooLong), 1);
    assert_eq!(list.skipped.len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_overlong_continuation_line_stays_part_of_its_record() -> TestResult {
    let mut text = GOOD.as_bytes().to_vec();
    text.extend(b"q\tamd64\t1\tii \tq\n ");
    text.extend(vec![b'x'; ONE_MEGABYTE]);
    text.push(b'\n');
    text.extend(SECOND.as_bytes());
    for chunk in CHUNK_SIZES {
        let list = stream(&text, chunk, UNLIMITED).await?;
        assert_eq!(list.packages.len(), TWO, "{chunk}");
        assert_eq!(skipped(&list, PackageSkip::MultiLine), 1, "{chunk}");
        assert_eq!(skipped(&list, PackageSkip::LineTooLong), 0, "{chunk}");
    }
    Ok(())
}


#[tokio::test]
async fn the_newline_at_the_cap_boundary_gives_the_same_answer_for_every_chunk_size() -> TestResult {
    for length in LINE_LENGTHS {
        let mut text = vec![b'a'; length];
        text.push(b'\n');
        text.extend(GOOD.as_bytes());
        for chunk in CHUNK_SIZES {
            let list = stream(&text, chunk, UNLIMITED).await?;
            let long = usize::from(length > MAX_PACKAGE_LINE_BYTES);
            assert_eq!(skipped(&list, PackageSkip::LineTooLong), long, "{length} {chunk}");
            assert_eq!(skipped(&list, PackageSkip::Malformed), 1 - long, "{length} {chunk}");
            assert_eq!(list.packages.len(), 1, "{length} {chunk}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_good_listing_matches_for_every_chunk_size_and_a_last_line_without_newline_counts() -> TestResult {
    let text = format!("{GOOD}{SECOND}").trim_end_matches('\n').to_owned();
    for chunk in CHUNK_SIZES {
        let list = stream(text.as_bytes(), chunk, UNLIMITED).await?;
        assert_eq!(list.packages.len(), TWO, "{chunk}");
        assert!(list.skipped.is_empty());
    }
    let empty = stream(b"", 1, UNLIMITED).await?;
    assert_eq!(empty, PackageList::default());
    Ok(())
}


#[tokio::test]
async fn the_event_cap_applies_to_the_stream() -> TestResult {
    let text = GOOD.repeat(THREE);
    let list = read_package_lines(&mut BufReader::with_capacity(ONE_MEGABYTE, text.as_bytes()), UNLIMITED, 1).await?;
    assert_eq!(list.packages.len(), 1);
    assert_eq!(list.truncated, TWO);
    Ok(())
}


#[tokio::test]
async fn the_budget_is_exact_and_one_byte_more_is_too_large() -> TestResult {
    let length = GOOD.len() as u64;
    assert_eq!(stream(GOOD.as_bytes(), 1, length).await?.packages.len(), 1);
    assert!(matches!(stream(GOOD.as_bytes(), 1, length - 1).await, Err(SensorError::TooLarge(_))));
    Ok(())
}


#[tokio::test]
async fn a_read_error_keeps_only_its_kind() -> TestResult {
    let directory = tokio::fs::File::open("/").await?;
    let outcome = read_package_lines(&mut BufReader::new(directory), UNLIMITED, KEPT_EVENTS).await;
    assert!(matches!(outcome, Err(SensorError::Io(ref error)) if error.kind() == io::ErrorKind::IsADirectory));
    Ok(())
}


#[tokio::test]
async fn the_real_runner_refuses_a_nine_megabyte_line_alone_and_reports_ok() -> TestResult {
    let program = spec("/usr/bin/head", &["-c", "9000000", "/dev/zero"], &[0], UNLIMITED);
    let list = tokio::time::timeout(HANG_GUARD, run_package_command(program, SHORT_RUN, KEPT_EVENTS)).await??;
    assert_eq!(skipped(&list, PackageSkip::LineTooLong), 1);
    assert!(list.packages.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_endless_child_is_too_large_and_its_group_is_gone() -> TestResult {
    let marker = format!("f031b-marker-{}", std::process::id());
    let program = spec("/usr/bin/yes", &[&marker], &[0], SMALL_BUDGET);
    let outcome = tokio::time::timeout(HANG_GUARD, run_spec_lines_with(program, kill_group, KEPT_EVENTS)).await?;
    assert!(matches!(outcome, Err(SensorError::TooLarge(SMALL_BUDGET))));
    let gone = tokio::time::timeout(HANG_GUARD, async {
        let mut remaining = true;
        let mut steps = 0;
        while remaining && steps < WAIT_FOR_GONE_STEPS {
            remaining = fs::read_dir("/proc")?
                .filter_map(Result::ok)
                .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
                .any(|bytes| String::from_utf8_lossy(&bytes).contains(&marker));
            steps += 1;
            tokio::time::sleep(Duration::from_millis(WAIT_FOR_GONE_MILLIS)).await;
        }
        io::Result::Ok(!remaining)
    })
    .await??;
    assert!(gone);
    Ok(())
}


#[tokio::test]
async fn a_full_valid_stream_followed_by_an_unaccepted_exit_is_an_exit_not_a_list() -> TestResult {
    let program = spec("/bin/echo", &["a"], &[1], UNLIMITED);
    let outcome = run_spec_lines_with(program, kill_group, KEPT_EVENTS).await;
    assert!(matches!(outcome, Err(SensorError::Exit(Some(0)))));
    let accepted = run_spec_lines_with(spec("/bin/echo", &["a"], &[0], UNLIMITED), kill_group, KEPT_EVENTS).await?;
    assert_eq!(skipped(&accepted, PackageSkip::Malformed), 1);
    Ok(())
}


#[tokio::test]
async fn a_program_that_cannot_start_is_an_io_error() -> TestResult {
    let outcome = run_spec_lines_with(spec("/nonexistent/program", &[], &[0], UNLIMITED), kill_group, KEPT_EVENTS).await;
    assert!(matches!(outcome, Err(SensorError::Io(_))));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_deadline_covers_the_whole_run_and_ends_in_a_timeout() -> TestResult {
    let program = spec("/bin/sleep", &[LONG_SLEEP], &[0], UNLIMITED);
    let outcome = run_lines_deadline(program, HANG_GUARD, KEPT_EVENTS).await;
    assert!(matches!(outcome, Err(SensorError::Timeout)));
    Ok(())
}


#[test]
fn the_stream_budget_is_one_gibibyte_and_holds_the_nine_megabyte_line() -> TestResult {
    assert_eq!(MAX_PACKAGES_STREAM_BYTES, ONE_GIBIBYTE);
    assert!(MAX_PACKAGES_STREAM_BYTES > HUGE as u64);
    Ok(())
}
