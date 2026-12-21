use crate::common::{base, rights};
use crate::types::TestResult;
use forward_auth::login_rd::{check_rd, is_unsafe_byte, judge_rd, rd_from_query};
use forward_auth::types::Rights;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use url::Url;


pub const SB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";


pub const SB_SHORT: usize = 42;


pub const LONG_RD: usize = 3_000;


pub const DELETE: u8 = 127;


pub const HIGH: u8 = 128;


pub const LONG_QUERY: usize = 7_400;


pub fn known() -> Result<Rights, Box<dyn std::error::Error>> {
    rights(&base())
}


#[test]
fn a_good_rd_is_kept_as_the_parsed_text() -> TestResult {
    let rights = known()?;
    let url = check_rd("https://WIKI.example.org/a/b?q=1", &rights)?;
    assert_eq!(url.as_str(), "https://wiki.example.org/a/b?q=1");
    assert_eq!(
        check_rd("https://wiki.example.org/x%20y", &rights)?.as_str(),
        "https://wiki.example.org/x%20y"
    );
    assert_eq!(check_rd("https://wiki.example.org:443/", &rights)?.as_str(), "https://wiki.example.org/");
    Ok(())
}


#[test]
fn every_open_redirect_form_is_refused() -> TestResult {
    let rights = known()?;
    let long = format!("https://wiki.example.org/{}", "a".repeat(LONG_RD));
    for bad in [
        "//evil.example/",
        "/\\evil.example",
        "https:evil.example",
        "https://wiki.example.org.evil.example/",
        "https://evil.example/.wiki.example.org",
        "https://a@wiki.example.org/",
        "https://a:b@wiki.example.org/",
        "https://:b@wiki.example.org/",
        "https://wiki.example.org:444/",
        "https://wiki%2eexample.org.evil/",
        "https://xn--wiki-example.org/",
        "https://wiki.example.org%40evil.example/",
        "https://evil\\@wiki.example.org/",
        "https://wiki.example.org/a%5cb",
        "https://wiki.example.org/a%2Fb",
        "https://wiki.example.org//evil.example/x",
        "https://wiki.example.org/#frag",
        "http://wiki.example.org/",
        "https://wiki.example.org/ x",
        "https://wiki.example.org/\u{e9}",
        "https://wiki.example.org/\u{1}",
        "https://[::1]/",
        "https://127.0.0.1/",
        "javascript:alert(1)",
        "",
        long.as_str(),
    ] {
        assert!(check_rd(bad, &rights).is_err(), "{bad}");
    }
    assert!(judge_rd(Url::parse("https://wiki.example.org/")?, &rights).is_ok());
    assert!(is_unsafe_byte(b'\\') && is_unsafe_byte(b' ') && is_unsafe_byte(DELETE) && is_unsafe_byte(HIGH) && !is_unsafe_byte(b'a'));
    Ok(())
}


#[test]
fn the_query_has_one_rd_and_nothing_else() -> TestResult {
    let encoded = utf8_percent_encode("https://wiki.example.org/a b", NON_ALPHANUMERIC).to_string();
    assert_eq!(
        rd_from_query(Some(&format!("rd={encoded}&sb={SB}")))?,
        Some(("https://wiki.example.org/a b".to_owned(), SB.to_owned()))
    );
    assert_eq!(
        rd_from_query(Some(&format!("sb={SB}&rd={encoded}")))?.map(|found| found.1),
        Some(SB.to_owned())
    );
    assert!(rd_from_query(Some(&format!("rd={encoded}"))).is_err());
    assert!(rd_from_query(Some(&format!("sb={SB}"))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&sb={SB}&sb={SB}"))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&rd={encoded}"))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&sb={}", "A".repeat(SB_SHORT)))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&sb={SB}x"))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&sb={}%2F", "A".repeat(SB_SHORT - 1)))).is_err());
    assert!(rd_from_query(Some(&format!("rd={encoded}&other={SB}"))).is_err());
    assert_eq!(rd_from_query(None)?, None);
    assert_eq!(rd_from_query(Some(""))?, None);
    assert!(rd_from_query(Some("rd=a&rd=b")).is_err());
    assert!(rd_from_query(Some("other=1")).is_err());
    assert!(rd_from_query(Some("rd=a&other=1")).is_err());
    assert!(rd_from_query(Some(&format!("rd={}", "a".repeat(LONG_QUERY)))).is_err());
    Ok(())
}
