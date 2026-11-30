#[path = "support/types.rs"]
mod types;


use attack_surface::text::{is_hidden, shown, valid_argument, valid_hostname, valid_reference, SHOWN_BYTES};
use types::TestResult;
use unicode_general_category::{get_general_category, GeneralCategory};
use visible_text::{is_invisible, is_wide_space};


const TEXT_LIMIT: usize = 8;


const TWO_BYTE_CHARACTERS: usize = 33;


#[test]
fn shown_keeps_sixty_four_bytes_and_marks_the_cut() -> TestResult {
    let exact = "a".repeat(SHOWN_BYTES);
    assert_eq!(shown(&exact), exact);
    assert_eq!(shown(&format!("{exact}b")), format!("{exact}..."));
    let multibyte = "\u{e9}".repeat(TWO_BYTE_CHARACTERS);
    assert_eq!(shown(&multibyte), format!("{}...", "\\u{e9}".repeat(TWO_BYTE_CHARACTERS - 1)));
    assert_eq!(shown(""), "");
    Ok(())
}


#[test]
fn shown_escapes_hidden_characters() -> TestResult {
    assert_eq!(shown("a\u{202e}b\nc"), "a\\u{202e}b\\u{a}c");
    Ok(())
}


#[test]
fn shown_escapes_look_alikes_and_keeps_ascii_graphic_and_space() -> TestResult {
    assert_eq!(shown("TICKET-\u{421}1"), "TICKET-\\u{421}1");
    assert_eq!(shown("a\u{2800}b"), "a\\u{2800}b");
    assert_eq!(shown("a b~!"), "a b~!");
    Ok(())
}


#[test]
fn valid_argument_is_ascii_graphic_without_leading_dash() -> TestResult {
    assert!(valid_argument("22,80-90", TEXT_LIMIT));
    assert!(valid_argument("a-b", TEXT_LIMIT));
    [
        "",
        "123456789",
        "-x",
        "a\u{200b}b",
        "a b",
        "a\u{3164}b",
        "a\u{2800}b",
        "\u{421}1",
        "a\tb",
        "a\u{7f}",
    ]
    .iter()
    .for_each(|text| assert!(!valid_argument(text, TEXT_LIMIT), "{text:?}"));
    Ok(())
}


#[test]
fn valid_reference_is_an_ascii_allowlist() -> TestResult {
    ["TICKET-1", "CHG-1234", "dns:_ostyr.example.com", "a/b_c.d", "9"]
        .iter()
        .for_each(|text| assert!(valid_reference(text, TEXT_LIMIT * TEXT_LIMIT), "{text}"));
    [
        "",
        "-T1",
        "_x",
        "T 1",
        "a;b",
        "alice\u{3164}approved",
        "a\u{2800}b",
        "TICKET-\u{421}1",
        "a\u{200b}b",
        "\u{e9}",
    ]
    .iter()
    .for_each(|text| assert!(!valid_reference(text, TEXT_LIMIT * TEXT_LIMIT), "{text:?}"));
    assert!(valid_reference("12345678", TEXT_LIMIT));
    assert!(!valid_reference("123456789", TEXT_LIMIT));
    Ok(())
}


#[test]
fn is_hidden_covers_control_format_and_separators() -> TestResult {
    ['\u{0}', '\u{202e}', '\u{200b}', '\u{2028}', '\u{2029}']
        .iter()
        .for_each(|next| assert!(is_hidden(*next)));
    assert!(!is_hidden('a') && !is_hidden(' '));
    Ok(())
}


#[test]
fn a_hostname_is_ascii_ldh_with_two_to_eight_labels() -> TestResult {
    ["a.b", "Example.COM", "xn--bcher-kva.example", "a-b.c-d.e", "1.com", "0x1.0x2"]
        .iter()
        .for_each(|name| assert!(valid_hostname(name), "{name}"));
    [
        "",
        "a",
        "a.",
        ".a",
        "a..b",
        "-a.b",
        "a-.b",
        "a.b-",
        "a_b.c",
        "a b.c",
        "1.2",
        "1.2.3.4.5",
        "\u{e9}.com",
        "*.a.b",
        "a.b.c.d.e.f.g.h.i",
    ]
    .iter()
    .for_each(|name| assert!(!valid_hostname(name), "{name}"));
    Ok(())
}


#[test]
fn hidden_matches_the_shared_predicate_on_every_scalar() -> TestResult {
    let mismatches = (0..=char::MAX as u32)
        .filter_map(char::from_u32)
        .filter(|character| is_hidden(*character) != is_invisible(*character))
        .count();
    assert_eq!(mismatches, 0);
    Ok(())
}


#[test]
fn nothing_refused_before_is_accepted_now() -> TestResult {
    let loosened = (0..=char::MAX as u32)
        .filter_map(char::from_u32)
        .filter(|character| {
            let old = matches!(
                get_general_category(*character),
                GeneralCategory::Control | GeneralCategory::Format | GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
            );
            old && !is_hidden(*character)
        })
        .count();
    assert_eq!(loosened, 0);
    Ok(())
}


#[test]
fn newly_hidden_characters_are_named() -> TestResult {
    ['\u{3164}', '\u{e000}', '\u{378}', '\u{fe0f}', '\u{16fe4}', '\u{2800}']
        .iter()
        .for_each(|character| assert!(is_hidden(*character), "{character:?}"));
    assert!(!is_hidden('\u{3000}') && is_wide_space('\u{3000}'));
    Ok(())
}
