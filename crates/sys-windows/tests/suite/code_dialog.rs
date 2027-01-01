use crate::types::TestResult;
use sys_windows::code_dialog::{
    answer_from_result, answer_result, build_template, check_code, check_deadline, check_text, command_result, typed_result, CANCEL_STYLE,
    CLASS_BUTTON, CLASS_EDIT, CLASS_STATIC, CODE_DIGITS, DIALOG_EXTENDED_STYLE, DIALOG_STYLE, EDIT_CAPTURE_UNITS, EDIT_STYLE, ID_CANCEL, ID_EDIT,
    ID_OK, ID_TEXT, ITEM_COUNT, MAX_TEXT_UNITS, MAX_TITLE_UNITS, OK_STYLE, RESULT_CANCEL, RESULT_DIGITS_BASE, RESULT_MISMATCH, RESULT_TIMEOUT,
    TEXT_STYLE, TIMER_ID,
};
use sys_windows::consent_plan::CONSENT_WAIT_SECONDS;
use sys_windows::types::{Answer, CodeDialogError};


const EXPECTED_DIALOG_STYLE: u32 = 0x9000_0000 | 0x00C0_0000 | 0x0008_0000 | 0x80 | 0x200 | 0x800;


const EXPECTED_EXTENDED_STYLE: u32 = 0x8;


const DS_CONTEXTHELP: u32 = 0x2000;


const WS_EX_CONTEXTHELP: u32 = 0x400;


const WS_EX_RTLREADING: u32 = 0x2000;


const WS_EX_LAYOUTRTL: u32 = 0x0040_0000;


const WS_EX_NOACTIVATE: u32 = 0x0800_0000;


const SS_NOPREFIX: u32 = 0x80;


const ES_PASSWORD: u32 = 0x20;


const WS_TABSTOP: u32 = 0x0001_0000;


const BUTTON_TYPE_MASK: u32 = 0xF;


const PUSH_BUTTON: u32 = 0;


const DEFAULT_PUSH_BUTTON: u32 = 1;


const CLASS_MARKER: u16 = 0xFFFF;


const WORD_BITS: u32 = 16;


const RECT_WORDS: usize = 4;


const ALIGN: usize = 2;


const HALF: usize = 2;


const OK_INDEX: usize = 2;


const CANCEL_INDEX: usize = 3;


const EDIT_INDEX: usize = 1;


const MIDDLE_NUMBER: isize = 12_345;


const LAST_NUMBER: isize = 999_999;


const SIX: usize = 6;


const CAPTURE_PIN: usize = 65;


const BIG: usize = 100_000;


const SHORT_CODE: usize = 5;


const MILLIS_PER_SECOND: u32 = 1_000;


const PINNED_WAIT_SECONDS: u32 = 100;


const PINNED_TIMEOUT_RESULT: isize = 3;


const CODE: &str = "123456";


const CODE_NUMBER: isize = 123_456;


const CODE_RESULT: isize = RESULT_DIGITS_BASE + CODE_NUMBER;


const FALSE_RESULTS: [isize; 7] = [-1, 0, 4, 9, RESULT_DIGITS_BASE + 1_000_000, isize::MAX, isize::MIN];


const NOT_CODES: [&str; 9] = [
    "",
    "12345",
    "1234567",
    "12345a",
    "12 456",
    "-12345",
    "\u{663}\u{663}\u{663}",
    "123456\0",
    "\u{ff11}\u{ff12}\u{ff13}\u{ff14}\u{ff15}\u{ff16}",
];


const NOT_DIGITS: [&str; 6] = ["1234567", "123456 ", "12345", "", "\u{131}\u{132}\u{133}\u{134}\u{135}\u{136}", "12345a"];


const RIGHT_TO_LEFT_OVERRIDE: char = '\u{202e}';


struct Item {
    style: u32,
    extended: u32,
    id: u16,
    class: u16,
    title: Vec<u16>,
}


struct Parsed {
    style: u32,
    extended: u32,
    count: u16,
    title: Vec<u16>,
    items: Vec<Item>,
}


fn word(words: &[u16], position: &mut usize) -> Option<u16> {
    let value = words.get(*position).copied();
    *position += 1;
    value
}


fn skip(words: &[u16], position: &mut usize, count: usize) -> Option<()> {
    let end = position.checked_add(count)?;
    words.get(*position..end)?;
    *position = end;
    Some(())
}


fn double(words: &[u16], position: &mut usize) -> Option<u32> {
    let low = word(words, position)?;
    let high = word(words, position)?;
    Some(u32::from(low) | (u32::from(high) << WORD_BITS))
}


fn string(words: &[u16], position: &mut usize) -> Option<Vec<u16>> {
    let tail = words.get(*position..)?;
    let length = tail.iter().position(|unit| *unit == 0)?;
    *position += length + 1;
    tail.get(..length).map(<[u16]>::to_vec)
}


fn parse(words: &[u16]) -> Option<Parsed> {
    let mut position = 0;
    let style = double(words, &mut position)?;
    let extended = double(words, &mut position)?;
    let count = word(words, &mut position)?;
    skip(words, &mut position, RECT_WORDS)?;
    let menu = word(words, &mut position)?;
    let class = word(words, &mut position)?;
    let title = string(words, &mut position)?;
    let items = (0..count)
        .map(|_| {
            position += position % ALIGN;
            let item_style = double(words, &mut position)?;
            let item_extended = double(words, &mut position)?;
            skip(words, &mut position, RECT_WORDS)?;
            let id = word(words, &mut position)?;
            let marker = word(words, &mut position)?;
            let item_class = word(words, &mut position)?;
            let item_title = string(words, &mut position)?;
            let extra = word(words, &mut position)?;
            (marker == CLASS_MARKER && extra == 0).then_some(Item {
                style: item_style,
                extended: item_extended,
                id,
                class: item_class,
                title: item_title,
            })
        })
        .collect::<Option<Vec<Item>>>()?;
    (menu == 0 && class == 0 && position == words.len()).then_some(Parsed {
        style,
        extended,
        count,
        title,
        items,
    })
}


fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}


#[test]
fn the_dialog_style_is_pinned_and_holds_no_help_rtl_or_noactivate_bit() -> TestResult {
    assert_eq!(DIALOG_STYLE, EXPECTED_DIALOG_STYLE);
    assert_eq!(DIALOG_EXTENDED_STYLE, EXPECTED_EXTENDED_STYLE);
    assert_eq!(DIALOG_STYLE & DS_CONTEXTHELP, 0);
    assert_eq!(
        DIALOG_EXTENDED_STYLE & (WS_EX_CONTEXTHELP | WS_EX_RTLREADING | WS_EX_LAYOUTRTL | WS_EX_NOACTIVATE),
        0
    );
    Ok(())
}


#[test]
fn the_template_holds_the_text_an_edit_ok_and_cancel_in_dword_aligned_items() -> TestResult {
    let shown = "Allow 50% & more?\nCode: 123456";
    let words = build_template("Remote screen", shown)?;
    let parsed = parse(&words).ok_or("the template does not parse")?;
    assert_eq!(parsed.style, DIALOG_STYLE);
    assert_eq!(parsed.extended, DIALOG_EXTENDED_STYLE);
    assert_eq!(parsed.count, ITEM_COUNT);
    assert_eq!(parsed.title, units("Remote screen"));
    let shape: Vec<(u32, u32, u16, u16)> = parsed.items.iter().map(|item| (item.style, item.extended, item.id, item.class)).collect();
    assert_eq!(
        shape,
        vec![
            (TEXT_STYLE, 0, ID_TEXT, CLASS_STATIC),
            (EDIT_STYLE, 0, ID_EDIT, CLASS_EDIT),
            (OK_STYLE, 0, ID_OK, CLASS_BUTTON),
            (CANCEL_STYLE, 0, ID_CANCEL, CLASS_BUTTON),
        ]
    );
    assert_eq!(parsed.items.first().ok_or("no text")?.title, units(shown));
    assert!(parsed.items.get(EDIT_INDEX).ok_or("no edit")?.title.is_empty());
    assert_eq!(parsed.items.get(OK_INDEX).ok_or("no ok")?.title, units("OK"));
    assert_eq!(parsed.items.get(CANCEL_INDEX).ok_or("no cancel")?.title, units("Cancel"));
    Ok(())
}


#[test]
fn the_text_is_never_read_for_mnemonics_and_the_edit_shows_what_is_typed() -> TestResult {
    assert_eq!(TEXT_STYLE & SS_NOPREFIX, SS_NOPREFIX);
    assert_eq!(EDIT_STYLE & ES_PASSWORD, 0);
    assert_eq!(EDIT_STYLE & WS_TABSTOP, WS_TABSTOP);
    assert_eq!(TEXT_STYLE & WS_TABSTOP, 0);
    assert_eq!(OK_STYLE & BUTTON_TYPE_MASK, DEFAULT_PUSH_BUTTON);
    assert_eq!(CANCEL_STYLE & BUTTON_TYPE_MASK, PUSH_BUTTON);
    Ok(())
}


#[test]
fn a_text_with_an_interior_nul_is_refused_by_name_and_never_cut() -> TestResult {
    let in_text = build_template("title", "before\0after").err().ok_or("accepted")?;
    assert!(matches!(in_text, CodeDialogError::EmbeddedNul { what: "text" }));
    assert!(!format!("{in_text:?} {in_text}").contains("before"));
    let in_title = build_template("ti\0tle", "text").err().ok_or("accepted")?;
    assert!(matches!(in_title, CodeDialogError::EmbeddedNul { what: "title" }));
    Ok(())
}


#[test]
fn a_text_over_the_bound_is_refused_and_the_bound_itself_is_shown_whole() -> TestResult {
    let text_error = build_template("title", &"a".repeat(BIG)).err().ok_or("accepted")?;
    assert!(matches!(
        text_error,
        CodeDialogError::TooLong {
            what: "text",
            max: MAX_TEXT_UNITS
        }
    ));
    assert!(build_template("title", &"a".repeat(MAX_TEXT_UNITS + 1)).is_err());
    let words = build_template("title", &"a".repeat(MAX_TEXT_UNITS))?;
    let parsed = parse(&words).ok_or("the template does not parse")?;
    assert_eq!(parsed.items.first().ok_or("no text")?.title.len(), MAX_TEXT_UNITS);
    let title_error = build_template(&"t".repeat(MAX_TITLE_UNITS + 1), "text").err().ok_or("accepted")?;
    assert!(matches!(
        title_error,
        CodeDialogError::TooLong {
            what: "title",
            max: MAX_TITLE_UNITS
        }
    ));
    assert!(build_template(&"t".repeat(MAX_TITLE_UNITS), "text").is_ok());
    Ok(())
}


#[test]
fn units_are_counted_not_characters_and_a_right_to_left_mark_is_left_to_the_caller() -> TestResult {
    let astral = "\u{1F600}".repeat(MAX_TEXT_UNITS / HALF + 1);
    assert!(check_text("text", &astral, MAX_TEXT_UNITS).is_err());
    let marked = format!("a{RIGHT_TO_LEFT_OVERRIDE}b");
    let words = build_template("title", &marked)?;
    let parsed = parse(&words).ok_or("the template does not parse")?;
    assert_eq!(parsed.items.first().ok_or("no text")?.title, units(&marked));
    Ok(())
}


#[test]
fn only_six_ascii_digits_are_a_code() -> TestResult {
    assert_eq!(check_code("000000")?, 0);
    assert_eq!(check_code("012345")?, MIDDLE_NUMBER);
    assert_eq!(check_code("999999")?, LAST_NUMBER);
    NOT_CODES
        .iter()
        .try_for_each(|code| check_code(code).err().map(|_| ()).ok_or(format!("accepted {code:?}")))?;
    assert_eq!(CODE_DIGITS, SIX);
    Ok(())
}


#[test]
fn only_the_exact_digits_make_a_typed_result_and_a_prefix_never_does() -> TestResult {
    assert_eq!(typed_result(&units(CODE)), CODE_RESULT);
    NOT_DIGITS.iter().try_for_each(|typed| {
        (typed_result(&units(typed)) == RESULT_MISMATCH)
            .then_some(())
            .ok_or(format!("{typed:?} gave a result"))
    })?;
    assert_eq!(typed_result(&units(CODE.get(..SHORT_CODE).ok_or("short")?)), RESULT_MISMATCH);
    assert_eq!(
        typed_result(&[units("1").first().copied().ok_or("one")?; EDIT_CAPTURE_UNITS - 1]),
        RESULT_MISMATCH
    );
    Ok(())
}


#[test]
fn the_edit_is_read_into_sixty_five_units_so_at_most_sixty_four_are_ever_taken() -> TestResult {
    assert_eq!(EDIT_CAPTURE_UNITS, CAPTURE_PIN);
    Ok(())
}


#[test]
fn a_command_ends_the_dialog_only_for_ok_and_cancel() -> TestResult {
    assert_eq!(command_result(ID_OK, &units(CODE)), Some(CODE_RESULT));
    assert_eq!(command_result(ID_OK, &[]), Some(RESULT_MISMATCH));
    assert_eq!(command_result(ID_CANCEL, &units(CODE)), Some(RESULT_CANCEL));
    assert_eq!(command_result(ID_EDIT, &units(CODE)), None);
    assert_eq!(command_result(0, &units(CODE)), None);
    Ok(())
}


#[test]
fn only_an_exact_match_is_a_match() -> TestResult {
    let expected = check_code(CODE)?;
    assert_eq!(answer_from_result(CODE_RESULT, expected), Answer::Match);
    assert_eq!(answer_from_result(CODE_RESULT + 1, expected), Answer::Mismatch);
    assert_eq!(answer_from_result(RESULT_DIGITS_BASE, expected), Answer::Mismatch);
    assert_eq!(answer_from_result(RESULT_MISMATCH, expected), Answer::Mismatch);
    assert_eq!(answer_from_result(RESULT_CANCEL, expected), Answer::Cancel);
    FALSE_RESULTS.iter().try_for_each(|result| {
        (answer_from_result(*result, expected) == Answer::Other)
            .then_some(())
            .ok_or(format!("{result} is not Other"))
    })?;
    Ok(())
}


#[test]
fn ok_alone_and_cancel_never_look_like_a_code_of_one_or_two() -> TestResult {
    assert_eq!(answer_from_result(RESULT_MISMATCH, check_code("000001")?), Answer::Mismatch);
    assert_eq!(answer_from_result(RESULT_CANCEL, check_code("000002")?), Answer::Cancel);
    assert_eq!(answer_from_result(RESULT_DIGITS_BASE, check_code("000000")?), Answer::Match);
    assert_eq!(answer_from_result(0, check_code("000000")?), Answer::Other);
    Ok(())
}


#[test]
fn the_deadline_is_one_second_to_the_consent_wait_and_never_more() -> TestResult {
    assert_eq!(check_deadline(1)?, MILLIS_PER_SECOND);
    assert_eq!(check_deadline(CONSENT_WAIT_SECONDS)?, CONSENT_WAIT_SECONDS * MILLIS_PER_SECOND);
    for refused in [0, CONSENT_WAIT_SECONDS + 1, u32::MAX] {
        assert!(matches!(
            check_deadline(refused),
            Err(CodeDialogError::BadDeadline {
                max_seconds: CONSENT_WAIT_SECONDS
            })
        ));
    }
    Ok(())
}


#[test]
fn the_consent_wait_is_one_hundred_seconds() -> TestResult {
    assert_eq!(CONSENT_WAIT_SECONDS, PINNED_WAIT_SECONDS);
    Ok(())
}


#[test]
fn a_timeout_result_is_never_a_grant_for_any_expected_code() -> TestResult {
    assert_eq!(RESULT_TIMEOUT, PINNED_TIMEOUT_RESULT);
    assert_ne!(RESULT_TIMEOUT, RESULT_CANCEL);
    assert_ne!(RESULT_TIMEOUT, RESULT_MISMATCH);
    assert_ne!(RESULT_TIMEOUT, RESULT_DIGITS_BASE);
    for code in ["000000", "000003", "999999", CODE] {
        assert_eq!(answer_from_result(RESULT_TIMEOUT, check_code(code)?), Answer::Timeout);
    }
    assert_ne!(TIMER_ID, 0);
    Ok(())
}


#[test]
fn an_answer_after_the_timer_arm_ran_never_replaces_the_timeout() -> TestResult {
    assert_eq!(answer_result(false, RESULT_DIGITS_BASE), None);
    assert_eq!(answer_result(false, RESULT_CANCEL), None);
    assert_eq!(answer_result(true, RESULT_DIGITS_BASE), Some(RESULT_DIGITS_BASE));
    assert_eq!(answer_result(true, RESULT_CANCEL), Some(RESULT_CANCEL));
    Ok(())
}


const ITEM_WORDS: [&str; 9] = [
    "fn ",
    "const fn ",
    "async fn ",
    "unsafe ",
    "extern",
    "struct ",
    "enum ",
    "type ",
    "const ",
];


const RAW_WORDS: [&str; 3] = ["HWND", "HANDLE", "LPARAM"];


const RAW_POINTERS: [&str; 2] = ["*mut", "*const"];


fn mentions_raw(signature: &str) -> bool {
    RAW_POINTERS.iter().any(|pointer| signature.contains(pointer))
        || signature
            .split(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
            .any(|token| RAW_WORDS.contains(&token))
}


fn after_visibility(line: &str) -> &str {
    let rest = line.strip_prefix("pub").unwrap_or(line);
    rest.strip_prefix('(')
        .and_then(|inner| inner.split_once(')'))
        .map_or(rest, |(_, tail)| tail)
        .trim_start()
}


fn raw_offenders(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim_start().starts_with("pub ") || line.trim_start().starts_with("pub("))
        .filter_map(|(index, line)| {
            let item = ITEM_WORDS.iter().any(|word| after_visibility(line.trim_start()).starts_with(word));
            let ends: &[char] = if item { &['{', ';'] } else { &['{', ';', ','] };
            let rest = lines.iter().skip(index).copied().collect::<Vec<_>>().join("\n").trim_start().to_string();
            let signature = rest.find(ends).and_then(|end| rest.get(..end)).unwrap_or(&rest).to_string();
            mentions_raw(&signature).then_some(signature)
        })
        .collect()
}


#[test]
fn no_public_item_of_the_crate_takes_a_window_handle_or_a_raw_pointer() -> TestResult {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(source)? {
        let path = entry?.path();
        offenders.extend(
            raw_offenders(&std::fs::read_to_string(&path)?)
                .into_iter()
                .filter(|text| !text.starts_with("pub("))
                .map(|found| format!("{}: {found}", path.display())),
        );
    }
    assert!(offenders.is_empty(), "{offenders:?}");
    Ok(())
}


#[test]
fn the_raw_pointer_pin_catches_multi_line_signatures_qualifiers_and_public_fields() -> TestResult {
    let multi_line = "pub fn show(\n    title: &str,\n    window: HWND,\n) -> u32 {\n    1\n}\n";
    assert_eq!(raw_offenders(multi_line).len(), 1);
    for qualifier in [
        "pub const fn",
        "pub async fn",
        "pub(crate) fn",
        "pub unsafe fn",
        "pub extern \"system\" fn",
    ] {
        assert_eq!(
            raw_offenders(&format!("{qualifier} f(\n    a: u8,\n    p: *mut u8,\n) {{}}\n")).len(),
            1,
            "{qualifier}"
        );
    }
    assert_eq!(
        raw_offenders("pub struct Holder {\n    pub window: HWND,\n    pub count: u32,\n}\n").len(),
        1
    );
    assert_eq!(raw_offenders("pub struct Holder(pub HWND);\n").len(), 1);
    assert_eq!(raw_offenders("pub const WINDOW: HANDLE = x;\n").len(), 1);
    assert!(raw_offenders("pub fn safe(\n    a: u8,\n) -> u32 {\n    let window: HWND = x;\n}\npub struct Plain {\n    pub n: u32,\n}\n").is_empty());
    Ok(())
}
