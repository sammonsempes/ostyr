#[path = "common/types.rs"]
mod types;


use patch_inventory::error::{InventoryError, WingetError};
use patch_inventory::limits::{default_limits, MAX_MALFORMED_NAMED, MAX_WINGET_ID_BYTES, MAX_WINGET_LIST_ROWS};
use patch_inventory::model::{Limits, WingetSkip};
use patch_inventory::types::WingetSkipCounts;
use patch_inventory::validate::is_software_id;
use patch_inventory::winget_list::{parse_winget_list, SoftwareList};
use std::io::Read;
use types::TestResult;


struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("injected failure"))
    }
}


fn limits() -> Limits {
    default_limits()
}


fn skipped_count(skipped: &WingetSkipCounts, reason: WingetSkip) -> usize {
    skipped.get(&reason).copied().unwrap_or(0)
}


const FOUR: &[u8] = include_bytes!("fixtures/winget-list-4col.bin");


const THREE: &[u8] = include_bytes!("fixtures/winget-list-3col.bin");


const HOSTILE_FOUR: &[u8] = include_bytes!("fixtures/winget-list-hostile-4col.bin");


const HOSTILE_THREE: &[u8] = include_bytes!("fixtures/winget-list-hostile-3col.bin");


const CRLF_LEN: usize = 2;


const CUT_ROOM: usize = 2;


const UNKNOWN_ROWS: usize = 2;


const EXTRA_ROWS: usize = 2;


const NAME_WIDTH: usize = 30;


const ID_WIDTH: usize = 39;


const VERSION_WIDTH: usize = 14;


const SEPARATOR_WIDTH: usize = 96;


const SHORT_SEPARATOR_WIDTH: usize = 78;


const WIDE_ID_WIDTH: usize = 140;


const LONG_NAME: usize = 35;


const TOO_MANY_ROWS: usize = MAX_WINGET_LIST_ROWS + 1;


const NAMED_ROWS: [usize; 3] = [2, 4, 7];


const EXIT_FAILURE: i32 = 5;


const TINY_BYTES: usize = 64;


const TINY_LINES: usize = 3;


const TINY_LINE_BYTES: usize = 120;


const EDGE: &str = "Microsoft.Edge";


const RUNTIME: &str = "Microsoft.WindowsAppRuntime.2";


const GUID: &str = "{ED85F19F-057A-4EE6-BC8D-F576DEACE78D}";


fn parse(bytes: &[u8]) -> Result<SoftwareList, WingetError> {
    parse_winget_list(bytes, 0, &limits())
}


fn parse_text(text: &str) -> Result<SoftwareList, WingetError> {
    parse(text.as_bytes())
}


fn ids(list: &SoftwareList) -> Vec<&str> {
    list.items.iter().map(|item| item.id.as_str()).collect()
}


fn header(id_width: usize, full: bool) -> String {
    let tail = if full {
        format!("{:<VERSION_WIDTH$}Available", "Version")
    } else {
        "Version".to_string()
    };
    format!("{:<NAME_WIDTH$}{:<id_width$}{tail}\r\n", "Name", "Id")
}


fn full_table(rows: &[String]) -> String {
    let dashes = "-".repeat(SEPARATOR_WIDTH);
    format!(
        "{}{dashes}\r\n{}",
        header(ID_WIDTH, true),
        rows.iter().map(|row| format!("{row}\r\n")).collect::<String>()
    )
}


fn short_table(rows: &[String]) -> String {
    let dashes = "-".repeat(SHORT_SEPARATOR_WIDTH);
    format!(
        "{}{dashes}\r\n{}",
        header(ID_WIDTH, false),
        rows.iter().map(|row| format!("{row}\r\n")).collect::<String>()
    )
}


fn full_row(name: &str, id: &str, version: &str, available: &str) -> String {
    format!("{name:<NAME_WIDTH$}{id:<ID_WIDTH$}{version:<VERSION_WIDTH$}{available}")
}


fn short_row(name: &str, id: &str, version: &str) -> String {
    format!("{name:<NAME_WIDTH$}{id:<ID_WIDTH$}{version}")
}


fn good_full() -> String {
    full_row("App", "App.Id", "1.0.0", "")
}


fn remove_line(text: &str, needle: &str) -> String {
    text.find(needle).map_or_else(
        || text.to_string(),
        |at| {
            let start = text.get(..at).and_then(|head| head.rfind("\r\n")).map_or(0, |found| found + CRLF_LEN);
            let end = text
                .get(at..)
                .and_then(|tail| tail.find("\r\n"))
                .map_or(text.len(), |found| at + found + CRLF_LEN);
            format!("{}{}", text.get(..start).unwrap_or(""), text.get(end..).unwrap_or(""))
        },
    )
}


fn cleaned(bytes: &[u8]) -> Result<String, std::str::Utf8Error> {
    let text = std::str::from_utf8(bytes)?;
    Ok(remove_line(&remove_line(&remove_line(text, "Forged Row"), "Evil"), "Lone\rCR"))
}


fn only_skip(text: &str, reason: WingetSkip) -> Result<bool, WingetError> {
    let list = parse_text(text)?;
    Ok(list.items.is_empty() && skipped_count(&list.skipped, reason) == 1)
}


#[test]
fn the_live_four_column_capture_lists_every_program_with_its_installed_version() -> TestResult {
    let list = parse(FOUR)?;
    assert_eq!(ids(&list), vec![EDGE, RUNTIME, GUID]);
    let versions: Vec<Option<&str>> = list.items.iter().map(|item| item.version.as_deref()).collect();
    assert_eq!(versions, vec![Some("159.0.4402.55"), Some("2.7.2.0"), Some("1.1.9.0")]);
    assert!(list.skipped.is_empty() && list.malformed_rows.is_empty());
    assert_eq!(list.preamble_lines, 0);
    Ok(())
}


#[test]
fn the_live_three_column_capture_lists_the_same_programs() -> TestResult {
    let list = parse(THREE)?;
    assert_eq!(ids(&list), vec![EDGE, RUNTIME, GUID]);
    assert!(list.skipped.is_empty());
    Ok(())
}


#[test]
fn a_device_written_line_break_in_a_name_refuses_the_whole_run_in_both_captures() -> TestResult {
    assert!(matches!(parse(HOSTILE_FOUR), Err(WingetError::LineBreakInTable)));
    assert!(matches!(parse(HOSTILE_THREE), Err(WingetError::LineBreakInTable)));
    Ok(())
}


#[test]
fn the_hostile_captures_without_their_line_breaks_skip_only_the_bad_rows() -> TestResult {
    [HOSTILE_FOUR, HOSTILE_THREE].iter().try_for_each(|bytes| -> TestResult {
        let list = parse_text(&cleaned(bytes)?)?;
        assert_eq!(ids(&list), vec![EDGE, RUNTIME, "r02w-comb", "r02w-long", GUID]);
        assert_eq!(skipped_count(&list.skipped, WingetSkip::Malformed), NAMED_ROWS.len());
        assert_eq!(skipped_count(&list.skipped, WingetSkip::ControlCharacters), NAMED_ROWS.len() - 1);
        assert_eq!(list.malformed_rows, NAMED_ROWS.to_vec());
        assert!(list.malformed_rows.len() <= MAX_MALFORMED_NAMED);
        Ok(())
    })
}


#[test]
fn a_raw_crlf_in_a_name_leaves_a_short_line_and_refuses_the_run() -> TestResult {
    let text = remove_line(std::str::from_utf8(HOSTILE_FOUR)?, "Lone\rCR").replace("Evil\r\r\n", "Evil\r\n");
    assert!(matches!(parse_text(&text), Err(WingetError::MalformedStructure)));
    Ok(())
}


#[test]
fn a_lone_line_feed_after_the_separator_refuses_the_run() -> TestResult {
    let text = std::str::from_utf8(FOUR)?.replace("Microsoft Edge", "Microsoft\nEdge");
    assert!(matches!(parse_text(&text), Err(WingetError::LineBreakInTable)));
    Ok(())
}


#[test]
fn a_row_shorter_than_the_version_column_refuses_the_run() -> TestResult {
    let text = full_table(&[good_full(), "Short".to_string()]);
    assert!(matches!(parse_text(&text), Err(WingetError::MalformedStructure)));
    let id_only = full_table(&[good_full(), format!("{:<NAME_WIDTH$}App.Id", "App")]);
    assert!(matches!(parse_text(&id_only), Err(WingetError::MalformedStructure)));
    let exact = full_table(&[full_row("App", "App.Id", "", "")]);
    assert!(parse_text(&exact).is_ok());
    Ok(())
}


#[test]
fn a_row_with_an_empty_id_cell_refuses_the_run() -> TestResult {
    let text = full_table(&[good_full(), full_row("App", "", "1.0.0", "")]);
    assert!(matches!(parse_text(&text), Err(WingetError::MalformedStructure)));
    Ok(())
}


#[test]
fn a_missing_final_line_break_or_bytes_after_the_last_row_are_unterminated() -> TestResult {
    let text = std::str::from_utf8(FOUR)?;
    let cut = text.strip_suffix("\r\n").unwrap_or(text);
    assert!(matches!(parse_text(cut), Err(WingetError::Unterminated)));
    assert!(matches!(parse_text(&format!("{text}trailing")), Err(WingetError::Unterminated)));
    assert!(matches!(parse_text(&format!("{text}\r\n")), Err(WingetError::Unterminated)));
    assert!(matches!(parse_text(&format!("{text}      \r\n")), Err(WingetError::Unterminated)));
    let separator_only = format!("{}{}", header(ID_WIDTH, true), "-".repeat(SEPARATOR_WIDTH));
    assert!(matches!(parse_text(&separator_only), Err(WingetError::Unterminated)));
    Ok(())
}


#[test]
fn a_blank_line_between_rows_is_unterminated() -> TestResult {
    let text = full_table(&[good_full(), String::new(), good_full()]);
    assert!(matches!(parse_text(&text), Err(WingetError::Unterminated)));
    Ok(())
}


#[test]
fn a_table_with_no_rows_is_an_empty_list() -> TestResult {
    let list = parse_text(&full_table(&[]))?;
    assert!(list.items.is_empty() && list.skipped.is_empty());
    Ok(())
}


#[test]
fn no_table_and_a_second_table_are_named() -> TestResult {
    assert!(matches!(
        parse_text("No installed package found matching input criteria.\r\n"),
        Err(WingetError::NoTable)
    ));
    assert!(matches!(parse(b""), Err(WingetError::NoTable)));
    let twice = format!("{}{}", full_table(&[good_full()]), full_table(&[good_full()]));
    assert!(matches!(parse_text(&twice), Err(WingetError::NoTable)));
    let forged = full_table(&[good_full(), "-".repeat(SEPARATOR_WIDTH)]);
    assert!(matches!(parse_text(&forged), Err(WingetError::NoTable)));
    Ok(())
}


#[test]
fn the_row_cap_is_its_own_constant() -> TestResult {
    let rows = |count: usize| -> Vec<String> { (0..count).map(|index| full_row("App", &format!("App.Id{index}"), "1.0.0", "")).collect() };
    assert_eq!(parse_text(&full_table(&rows(MAX_WINGET_LIST_ROWS)))?.items.len(), MAX_WINGET_LIST_ROWS);
    assert!(matches!(
        parse_text(&full_table(&rows(TOO_MANY_ROWS))),
        Err(WingetError::TooManyRows { limit: MAX_WINGET_LIST_ROWS })
    ));
    Ok(())
}


#[test]
fn a_nonzero_exit_a_bad_encoding_and_a_failing_reader_are_named() -> TestResult {
    assert!(matches!(
        parse_winget_list(FOUR, EXIT_FAILURE, &limits()),
        Err(WingetError::Exit { code: EXIT_FAILURE })
    ));
    let mut bytes = FOUR.to_vec();
    bytes.push(u8::MAX);
    assert!(matches!(parse(&bytes), Err(WingetError::Encoding)));
    assert!(matches!(parse_winget_list(FailingReader, 0, &limits()), Err(WingetError::Input(_))));
    Ok(())
}


#[test]
fn the_byte_and_line_caps_are_named() -> TestResult {
    let tight_bytes = Limits {
        max_bytes: TINY_BYTES,
        ..limits()
    };
    assert!(matches!(parse_winget_list(FOUR, 0, &tight_bytes), Err(WingetError::Input(_))));
    let tight_lines = Limits {
        max_lines: TINY_LINES,
        ..limits()
    };
    assert!(matches!(
        parse_winget_list(FOUR, 0, &tight_lines),
        Err(WingetError::Input(InventoryError::TooManyLines { limit: TINY_LINES }))
    ));
    Ok(())
}


#[test]
fn a_row_over_the_line_cap_is_counted_and_skipped() -> TestResult {
    let tight = Limits {
        max_line_bytes: TINY_LINE_BYTES,
        ..limits()
    };
    let text = full_table(&[good_full(), full_row("App", &"x".repeat(TINY_LINE_BYTES), "1.0.0", "")]);
    let list = parse_winget_list(text.as_bytes(), 0, &tight)?;
    assert_eq!(ids(&list), vec!["App.Id"]);
    assert_eq!(skipped_count(&list.skipped, WingetSkip::LineTooLong), 1);
    Ok(())
}


#[test]
fn headers_that_are_not_three_or_four_columns_are_unrecognised() -> TestResult {
    let dashes = "-".repeat(SEPARATOR_WIDTH);
    let five = format!("Name  Id  Version  Available  Source\r\n{dashes}\r\n{}\r\n", good_full());
    assert!(matches!(parse_text(&five), Err(WingetError::UnrecognisedLayout)));
    let two = format!("Name  Id\r\n{dashes}\r\n{}\r\n", good_full());
    assert!(matches!(parse_text(&two), Err(WingetError::UnrecognisedLayout)));
    let cjk = format!(
        "{}\r\n{dashes}\r\n{}\r\n",
        header(ID_WIDTH, true).replace("Name", "\u{540d}\u{524d}").trim_end(),
        good_full()
    );
    assert!(matches!(parse_text(&cjk), Err(WingetError::UnrecognisedLayout)));
    let narrow = format!("{}{}\r\n{}\r\n", header(ID_WIDTH, true), "-".repeat(NAME_WIDTH), good_full());
    assert!(matches!(parse_text(&narrow), Err(WingetError::UnrecognisedLayout)));
    let narrow_short = format!("{}{}\r\n{}\r\n", header(ID_WIDTH, false), "-".repeat(NAME_WIDTH), good_full());
    assert!(matches!(parse_text(&narrow_short), Err(WingetError::UnrecognisedLayout)));
    Ok(())
}


#[test]
fn a_preamble_line_is_counted_and_frames_are_not() -> TestResult {
    let text = format!(
        "   - \r   \\ \rFailed in attempting to update the source: winget\r\n{}",
        full_table(&[good_full()])
    );
    assert_eq!(parse_text(&text)?.preamble_lines, 1);
    Ok(())
}


#[test]
fn a_guid_id_is_kept_and_an_esc_or_dash_id_is_malformed() -> TestResult {
    let list = parse_text(&full_table(&[full_row("App", GUID, "1.0.0", "")]))?;
    assert_eq!(ids(&list), vec![GUID]);
    assert!(only_skip(
        &full_table(&[full_row("App", "a\u{1b}b", "1.0.0", "")]),
        WingetSkip::Malformed
    )?);
    assert!(only_skip(&full_table(&[full_row("App", "-x", "1.0.0", "")]), WingetSkip::Malformed)?);
    Ok(())
}


#[test]
fn every_refused_id_class_is_a_malformed_row() -> TestResult {
    [
        "a'b", "a\"b", "a\\b", "a%b", "a<b", "a>b", "a&b", "a;b", "a|b", "a$b", "a=b", "+ab", "@ab", "a@b", "a,b", "a/b", "a:b", "a*b", "a!b",
    ]
    .iter()
    .try_for_each(|id| -> TestResult {
        assert!(
            only_skip(&full_table(&[full_row("App", id, "1.0.0", "")]), WingetSkip::Malformed)?,
            "{id}"
        );
        Ok(())
    })
}


#[test]
fn the_accepted_id_characters_and_the_id_length_bound() -> TestResult {
    ["7-Zip", "Notepad++", "Foo Bar", "{a}", "a(b)", "A_b~c.d"]
        .iter()
        .for_each(|id| assert!(is_software_id(id), "{id}"));
    assert!(!is_software_id("") && !is_software_id("a "));
    assert!(is_software_id(&"a".repeat(MAX_WINGET_ID_BYTES)) && !is_software_id(&"a".repeat(MAX_WINGET_ID_BYTES + 1)));
    let wide = format!(
        "{:<NAME_WIDTH$}{:<WIDE_ID_WIDTH$}{:<VERSION_WIDTH$}Available\r\n{}\r\n{:<NAME_WIDTH$}{:<WIDE_ID_WIDTH$}{:<VERSION_WIDTH$}\r\n",
        "Name",
        "Id",
        "Version",
        "-".repeat(NAME_WIDTH + WIDE_ID_WIDTH + VERSION_WIDTH + 1),
        "App",
        "a".repeat(MAX_WINGET_ID_BYTES + 1),
        "1.0.0"
    );
    assert!(only_skip(&wide, WingetSkip::Malformed)?);
    Ok(())
}


#[test]
fn a_name_outside_ascii_and_latin_is_malformed_and_an_ellipsis_name_is_a_row() -> TestResult {
    ["\u{65e5}\u{672c}\u{8a9e}", "Smile \u{1f600}", "Cafe\u{301} App"]
        .iter()
        .try_for_each(|name| -> TestResult {
            assert!(
                only_skip(&full_table(&[full_row(name, "App.Id", "1.0.0", "")]), WingetSkip::Malformed)?,
                "{name}"
            );
            Ok(())
        })?;
    let cut = format!("{}\u{2026}", "N".repeat(NAME_WIDTH - CUT_ROOM));
    assert_eq!(ids(&parse_text(&full_table(&[full_row(&cut, "App.Id", "1.0.0", "")]))?), vec!["App.Id"]);
    let tab = full_table(&[full_row("Tab\tName", "App.Id", "1.0.0", "")]);
    assert!(only_skip(&tab, WingetSkip::ControlCharacters)?);
    Ok(())
}


#[test]
fn every_cut_boundary_must_sit_on_a_space_before_a_character() -> TestResult {
    let overflow = full_table(&[full_row(&"N".repeat(LONG_NAME), "App.Id", "1.0.0", "")]);
    assert!(only_skip(&overflow, WingetSkip::Malformed)?);
    let name_fills_cell = full_table(&[full_row(&"N".repeat(NAME_WIDTH), "App.Id", "1.0.0", "")]);
    assert!(only_skip(&name_fills_cell, WingetSkip::Malformed)?);
    let id_starts_late = full_table(&[format!(
        "{:<width$}{:<ID_WIDTH$}{:<VERSION_WIDTH$}",
        "App",
        "App.Id",
        "1.0.0",
        width = NAME_WIDTH + 1
    )]);
    assert!(only_skip(&id_starts_late, WingetSkip::Malformed)?);
    let id_fills_cell = full_table(&[format!("{:<NAME_WIDTH$}{:x<ID_WIDTH$}{:<VERSION_WIDTH$}", "App", "", "1.0.0")]);
    assert!(only_skip(&id_fills_cell, WingetSkip::Malformed)?);
    let version_starts_late = full_table(&[format!("{:<NAME_WIDTH$}{:<ID_WIDTH$} {:<VERSION_WIDTH$}", "App", "App.Id", "1.0.0")]);
    assert!(only_skip(&version_starts_late, WingetSkip::Malformed)?);
    let version_fills_cell = full_table(&[full_row("App", "App.Id", &"9".repeat(VERSION_WIDTH), "")]);
    assert!(only_skip(&version_fills_cell, WingetSkip::Malformed)?);
    let short_trailing = short_table(&[short_row("App", "App.Id", "1.0.0 ")]);
    assert!(only_skip(&short_trailing, WingetSkip::Malformed)?);
    let short_leading = short_table(&[format!("{:<NAME_WIDTH$}{:<ID_WIDTH$} 1.0.0", "App", "App.Id")]);
    assert!(only_skip(&short_leading, WingetSkip::Malformed)?);
    Ok(())
}


#[test]
fn versions_are_a_token_a_marker_or_the_counted_unknown() -> TestResult {
    let list = parse_text(&full_table(&[
        full_row("A", "A.One", "Unknown", ""),
        full_row("B", "B.Two", "< 1.2.3", ""),
        full_row("C", "C.Three", "4.5.6", "7.8.9"),
    ]))?;
    assert_eq!(skipped_count(&list.skipped, WingetSkip::UnknownInstalledVersion), UNKNOWN_ROWS);
    let versions: Vec<Option<&str>> = list.items.iter().map(|item| item.version.as_deref()).collect();
    assert_eq!(versions, vec![None, None, Some("4.5.6")]);
    assert!(only_skip(&full_table(&[full_row("A", "A.One", "1.0 beta", "")]), WingetSkip::Malformed)?);
    assert!(only_skip(&short_table(&[short_row("A", "A.One", "1.0 beta")]), WingetSkip::Malformed)?);
    assert!(only_skip(&full_table(&[full_row("A", "A.One", "> beta", "")]), WingetSkip::Malformed)?);
    assert!(only_skip(&full_table(&[full_row("A", "A.One", "beta", "")]), WingetSkip::Malformed)?);
    assert!(only_skip(&short_table(&[short_row("A", "A.One", "")]), WingetSkip::Malformed)?);
    Ok(())
}


#[test]
fn an_available_cell_is_blank_or_a_version() -> TestResult {
    let blank = parse_text(&full_table(&[full_row("A", "A.One", "1.0.0", "      ")]))?;
    assert_eq!(ids(&blank), vec!["A.One"]);
    assert!(only_skip(
        &full_table(&[full_row("A", "A.One", "1.0.0", "2.0 beta")]),
        WingetSkip::Malformed
    )?);
    assert!(only_skip(
        &full_table(&[full_row("A", "A.One", "1.0.0", "bogus!")]),
        WingetSkip::Malformed
    )?);
    Ok(())
}


#[test]
fn an_ellipsis_in_an_id_a_version_or_an_available_cell_is_truncated() -> TestResult {
    assert!(only_skip(
        &full_table(&[full_row("A", "A.On\u{2026}", "1.0.0", "")]),
        WingetSkip::Truncated
    )?);
    assert!(only_skip(
        &full_table(&[full_row("A", "A.One", "1.0\u{2026}", "")]),
        WingetSkip::Truncated
    )?);
    assert!(only_skip(
        &full_table(&[full_row("A", "A.One", "1.0.0", "2.0\u{2026}")]),
        WingetSkip::Truncated
    )?);
    Ok(())
}


#[test]
fn a_duplicate_id_is_counted_once_and_the_first_row_wins() -> TestResult {
    let list = parse_text(&full_table(&[full_row("A", "A.One", "1.0.0", ""), full_row("B", "a.one", "2.0.0", "")]))?;
    assert_eq!(skipped_count(&list.skipped, WingetSkip::Duplicate), 1);
    assert_eq!(list.items.first().and_then(|item| item.version.as_deref()), Some("1.0.0"));
    Ok(())
}


#[test]
fn only_the_first_malformed_rows_are_named_by_index() -> TestResult {
    let bad = full_row("A", "a'b", "1.0.0", "");
    let list = parse_text(&full_table(&vec![bad; MAX_MALFORMED_NAMED + EXTRA_ROWS]))?;
    assert_eq!(list.malformed_rows, vec![0, 1, EXTRA_ROWS]);
    assert_eq!(skipped_count(&list.skipped, WingetSkip::Malformed), MAX_MALFORMED_NAMED + EXTRA_ROWS);
    Ok(())
}


const HUGE_LINE: usize = 3_000_000;


const MANY_ROWS: usize = 20_000;


#[test]
fn a_three_megabyte_line_is_one_counted_skip_and_twenty_thousand_rows_are_refused() -> TestResult {
    let text = full_table(&[good_full(), full_row("App", &"x".repeat(HUGE_LINE), "1.0.0", "")]);
    let list = parse_text(&text)?;
    assert_eq!((list.items.len(), skipped_count(&list.skipped, WingetSkip::LineTooLong)), (1, 1));
    let rows: Vec<String> = (0..MANY_ROWS)
        .map(|index| full_row("App", &format!("App.Id{index}"), "1.0.0", ""))
        .collect();
    assert!(matches!(parse_text(&full_table(&rows)), Err(WingetError::TooManyRows { .. })));
    Ok(())
}


#[test]
fn a_forged_footer_or_a_footer_like_version_never_ends_the_table_or_counts() -> TestResult {
    let footer = full_table(&[good_full(), "3 package(s) installed.".to_string(), good_full()]);
    assert!(matches!(parse_text(&footer), Err(WingetError::MalformedStructure)));
    let version = full_table(&[good_full(), full_row("App", "Other.Id", "3 packages", "")]);
    let list = parse_text(&version)?;
    assert_eq!((list.items.len(), skipped_count(&list.skipped, WingetSkip::Malformed)), (1, 1));
    Ok(())
}
