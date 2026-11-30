#[path = "common/types.rs"]
mod types;


use k8s_inventory::text::{
    alphanumeric_edges, is_hidden, valid_dns_label, valid_label_key, valid_label_value, valid_prefix, valid_segment, valid_subdomain, valid_text,
    valid_uid,
};
use types::TestResult;
use unicode_general_category::{get_general_category, GeneralCategory};
use visible_text::is_invisible;


const CAP: usize = 16;


const SEGMENT_MAX: usize = 63;


const OVER_SEGMENT: usize = 64;


const PARTS: usize = 30;


const LONG_NAME: usize = 70;


const SUBDOMAIN_MAX: usize = 253;


#[test]
fn hidden_characters_are_control_format_and_separators() -> TestResult {
    assert!(is_hidden('\u{202e}'));
    assert!(is_hidden('\n'));
    assert!(is_hidden('\u{200b}'));
    assert!(is_hidden('\u{2028}'));
    assert!(is_hidden('\u{2029}'));
    assert!(!is_hidden('a'));
    assert!(!is_hidden(' '));
    Ok(())
}


#[test]
fn text_is_non_empty_bounded_without_leading_dash_or_hidden() -> TestResult {
    assert!(valid_text("nginx:1.27", CAP));
    assert!(valid_text("Ubuntu 24.04 LTS", CAP));
    assert!(!valid_text("", CAP));
    assert!(!valid_text("0123456789abcdefg", CAP));
    assert!(!valid_text("-rf", CAP));
    assert!(!valid_text("a\u{202e}b", CAP));
    assert!(!valid_text("a\nb", CAP));
    Ok(())
}


#[test]
fn edges_need_alphanumerics() -> TestResult {
    assert!(alphanumeric_edges("a"));
    assert!(alphanumeric_edges("a-b"));
    assert!(!alphanumeric_edges(""));
    assert!(!alphanumeric_edges("-a"));
    assert!(!alphanumeric_edges("a-"));
    Ok(())
}


#[test]
fn segments_follow_the_kubernetes_grammar() -> TestResult {
    assert!(valid_segment("app"));
    assert!(valid_segment("a_b-c.d"));
    assert!(valid_segment(&"a".repeat(SEGMENT_MAX)));
    assert!(!valid_segment(&"a".repeat(OVER_SEGMENT)));
    assert!(!valid_segment("_a"));
    assert!(!valid_segment("a_"));
    assert!(!valid_segment("a b"));
    assert!(!valid_segment("a/b"));
    assert!(!valid_segment(""));
    Ok(())
}


#[test]
fn prefixes_are_lowercase_dns_subdomains() -> TestResult {
    assert!(valid_prefix("app.kubernetes.io"));
    assert!(valid_prefix("a"));
    assert!(valid_prefix("my-app.k8s.io"));
    assert!(!valid_prefix("App.io"));
    assert!(!valid_prefix("a..io"));
    assert!(!valid_prefix("-a.io"));
    assert!(!valid_prefix(""));
    assert!(!valid_prefix(&format!("{}.io", "a".repeat(OVER_SEGMENT))));
    assert!(!valid_prefix(&["abcdefghi"; PARTS].join(".")));
    Ok(())
}


#[test]
fn label_keys_and_values_follow_the_grammar() -> TestResult {
    assert!(valid_label_key("app"));
    assert!(valid_label_key("app.kubernetes.io/name"));
    assert!(!valid_label_key("-app"));
    assert!(!valid_label_key("a/b/c"));
    assert!(!valid_label_key("/name"));
    assert!(!valid_label_key("Bad.io/name"));
    assert!(!valid_label_key("app\u{202e}"));
    assert!(valid_label_value(""));
    assert!(valid_label_value("v1.2"));
    assert!(!valid_label_value("-v"));
    assert!(!valid_label_value("v\u{202e}"));
    assert!(!valid_label_value(&"v".repeat(OVER_SEGMENT)));
    Ok(())
}


const LIVE_UID: &str = "070d5076-c236-4f29-b589-e60176370304";


const SUBDOMAIN_LABELS: usize = 127;


#[test]
fn uids_are_lowercase_ascii_uuids() -> TestResult {
    assert!(valid_uid(LIVE_UID));
    assert!(!valid_uid(&format!("{LIVE_UID}\u{3164}")));
    assert!(!valid_uid(&LIVE_UID.to_uppercase()));
    assert!(!valid_uid(&LIVE_UID.replacen('-', "", 1)));
    assert!(!valid_uid(&format!("{LIVE_UID}a")));
    assert!(!valid_uid(&LIVE_UID.replacen('0', "g", 1)));
    assert!(!valid_uid(&LIVE_UID.replacen('-', "0", 1)));
    assert!(!valid_uid(""));
    Ok(())
}


#[test]
fn names_are_dns_subdomains_and_namespaces_dns_labels() -> TestResult {
    assert!(valid_subdomain("web-1.example"));
    assert!(!valid_subdomain("web\u{3164}"));
    assert!(!valid_subdomain("Web"));
    assert!(!valid_subdomain("-web"));
    let at_cap = vec!["a"; SUBDOMAIN_LABELS].join(".");
    assert!(valid_subdomain(&at_cap));
    assert!(!valid_subdomain(&format!("{at_cap}b")));
    assert!(valid_dns_label("kube-system"));
    assert!(!valid_dns_label("kube-system\u{200b}"));
    assert!(!valid_dns_label("a.b"));
    assert!(!valid_dns_label(&"a".repeat(OVER_SEGMENT)));
    assert!(valid_subdomain(&"a".repeat(LONG_NAME)));
    assert!(valid_subdomain(&"a".repeat(SUBDOMAIN_MAX)));
    assert!(!valid_subdomain(&"a".repeat(SUBDOMAIN_MAX + 1)));
    Ok(())
}


#[test]
fn hidden_matches_the_shared_predicate_on_every_scalar() -> TestResult {
    let every = (0..=char::MAX as u32).filter_map(char::from_u32);
    let mismatches = every
        .filter(|character| {
            let category = get_general_category(*character);
            let by_category = matches!(
                category,
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::PrivateUse
                    | GeneralCategory::Unassigned
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            );
            let by_list = matches!(
                character,
                '\u{034F}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180F}' | '\u{2800}' | '\u{3164}' | '\u{FFA0}' | '\u{13441}'
                    ..='\u{13446}' | '\u{16FE4}' | '\u{1D159}'
            );
            let by_selector = matches!(character, '\u{180B}'..='\u{180D}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}');
            let expected = by_category || by_list || by_selector;
            is_hidden(*character) != expected || is_hidden(*character) != is_invisible(*character)
        })
        .count();
    assert_eq!(mismatches, 0);
    Ok(())
}


#[test]
fn nothing_refused_before_is_accepted_now() -> TestResult {
    let every = (0..=char::MAX as u32).filter_map(char::from_u32);
    let loosened = every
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
fn newly_refused_characters_are_hidden_in_text() -> TestResult {
    ["\u{3164}", "\u{e000}", "\u{378}", "\u{fe0f}", "\u{16fe4}"].iter().for_each(|bad| {
        assert!(is_hidden(bad.chars().next().unwrap_or('a')));
        assert!(!valid_text(&format!("a{bad}b"), CAP));
    });
    Ok(())
}
