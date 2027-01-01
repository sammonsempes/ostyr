use crate::types::TestResult;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::limits::{MAX_RETRO_IGNORED_NETWORKS, MAX_RETRO_URL_BYTES, MAX_RETRO_VALUES, MAX_RETRO_VALUE_BYTES};
use intel_feeds::load::agent_for;
use intel_feeds::retro::{hex_of, request_uri, send_request, server_settings, url_text, values_array, RetroError, RetroRequest};
use std::time::Duration;
use url::Url;


const HTTP_PATH_AND_QUERY_CAP: usize = 65_534;


const WORST_PATH_BYTES: usize = 2_048;


const WORST_TENANT_CHARS: usize = 64;


const SMALL_MAX: usize = 40;


const FULL_GROUPS: usize = 7;


const WORST_NETWORKS_URL_BYTES: usize = 8_192;


const OVER_THE_COUNT: usize = 1_000;


const WORST_VALUE: &str = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00/120";


const RETRO_SOURCE: &str = include_str!("../../src/retro.rs");


const TIMEOUT_MS: u64 = 120_000;


const DICTIONARY_PORT: u16 = 9440;


const EXPECTED_VALUE_CAP: usize = 500;


const BASE: &str = "http://127.0.0.1:8123";


fn request_with(values: usize, tenant: &str) -> RetroRequest {
    let hex: Vec<String> = vec![hex_of(WORST_VALUE); values];
    RetroRequest {
        statement: "SELECT 1".to_owned(),
        settings: server_settings(),
        params: vec![
            ("tenant", tenant.to_owned()),
            ("start", u32::MAX.to_string()),
            ("end", u32::MAX.to_string()),
            ("limit", u64::MAX.to_string()),
            ("values_hex", values_array(&hex)),
        ],
        remaining: Duration::from_millis(TIMEOUT_MS),
    }
}


fn worst_base() -> String {
    format!("{BASE}/{}", "p".repeat(WORST_PATH_BYTES - 1))
}


fn config(url: &str) -> ClickhouseConfig {
    ClickhouseConfig {
        url: url.to_owned(),
        user: "retro_reader".to_owned(),
        password_file: "/nonexistent/password".into(),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "iocs".to_owned(),
        dictionary: "ioc_trie".to_owned(),
        dictionary_user: "ostyr_dict".to_owned(),
        dictionary_port: DICTIONARY_PORT,
        timeout_ms: TIMEOUT_MS,
        tenant: "tenant-a".to_owned(),
    }
}


#[test]
fn the_constants_leave_room_under_the_http_cap() -> TestResult {
    assert_eq!(WORST_VALUE.len(), MAX_RETRO_VALUE_BYTES);
    assert_eq!(MAX_RETRO_VALUES, EXPECTED_VALUE_CAP);
    assert_eq!(MAX_RETRO_URL_BYTES.cmp(&HTTP_PATH_AND_QUERY_CAP), std::cmp::Ordering::Less);
    Ok(())
}


#[test]
fn the_worst_case_request_is_under_the_cap_through_the_real_builder() -> TestResult {
    let request = request_with(MAX_RETRO_VALUES, &"t".repeat(WORST_TENANT_CHARS));
    let text = url_text(&worst_base(), &request);
    assert!(text.len() < MAX_RETRO_URL_BYTES, "{}", text.len());
    let uri = request_uri(&worst_base(), &request, MAX_RETRO_URL_BYTES)?;
    assert_eq!(uri.to_string(), text);
    assert!(uri.path_and_query().ok_or("no path and query")?.as_str().len() < HTTP_PATH_AND_QUERY_CAP);
    Ok(())
}


#[test]
fn sixty_four_of_the_longest_networks_stay_under_the_url_cap() -> TestResult {
    let networks = vec![WORST_VALUE.to_owned(); MAX_RETRO_IGNORED_NETWORKS];
    let mut request = request_with(1, &"t".repeat(WORST_TENANT_CHARS));
    request.params.pop();
    request.params.push(("ignored", values_array(&networks)));
    let uri = request_uri(&worst_base(), &request, MAX_RETRO_URL_BYTES)?;
    assert!(uri
        .to_string()
        .contains(&format!("&param_ignored=%5B%27{}", "ffff%3A".repeat(FULL_GROUPS))));
    assert!(uri.to_string().len() < WORST_NETWORKS_URL_BYTES);
    Ok(())
}


#[test]
fn a_url_over_the_given_maximum_is_refused_and_the_boundary_is_exact() -> TestResult {
    let request = request_with(1, "tenant-a");
    let length = url_text(BASE, &request).len();
    assert!(request_uri(BASE, &request, length).is_ok());
    assert!(matches!(request_uri(BASE, &request, length - 1), Err(RetroError::UrlTooLong)));
    assert!(matches!(request_uri(BASE, &request, SMALL_MAX), Err(RetroError::UrlTooLong)));
    Ok(())
}


#[test]
fn a_text_that_is_not_a_uri_is_refused_as_well() -> TestResult {
    let request = request_with(1, "tenant-a");
    assert!(matches!(
        request_uri("http://bad host/", &request, MAX_RETRO_URL_BYTES),
        Err(RetroError::UrlTooLong)
    ));
    Ok(())
}


#[test]
fn a_request_without_pairs_keeps_the_bare_url() -> TestResult {
    let request = RetroRequest {
        statement: String::new(),
        settings: Vec::new(),
        params: Vec::new(),
        remaining: Duration::from_millis(TIMEOUT_MS),
    };
    assert_eq!(url_text("http://127.0.0.1:8123/", &request), "http://127.0.0.1:8123/");
    Ok(())
}


#[test]
fn the_built_query_decodes_back_to_exactly_the_pairs() -> TestResult {
    let tricky = "a'b,c[d]&e=f%20g+h";
    let request = RetroRequest {
        statement: String::new(),
        settings: server_settings(),
        params: vec![("tenant", tricky.to_owned()), ("values_hex", "['ab','cd']".to_owned())],
        remaining: Duration::from_millis(TIMEOUT_MS),
    };
    let text = url_text("http://127.0.0.1:8123/", &request);
    let parsed = Url::parse(&text)?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let mut expected: Vec<(String, String)> = server_settings().into_iter().map(|(name, value)| (name.to_owned(), value)).collect();
    expected.push(("param_tenant".to_owned(), tricky.to_owned()));
    expected.push(("param_values_hex".to_owned(), "['ab','cd']".to_owned()));
    assert_eq!(pairs, expected);
    assert_eq!(text.matches('&').count(), expected.len() - 1);
    assert_eq!(text.matches('=').count(), expected.len());
    Ok(())
}


#[test]
fn the_real_sender_refuses_a_long_request_before_any_connection() -> TestResult {
    let settings = config("http://127.0.0.1:1");
    let agent = agent_for(&settings)?;
    let over = request_with(OVER_THE_COUNT, "tenant-a");
    assert!(matches!(send_request(&agent, &settings, "secret", &over), Err(RetroError::UrlTooLong)));
    Ok(())
}


#[test]
fn the_real_sender_never_calls_the_query_builder_of_ureq() -> TestResult {
    let (_, tail) = RETRO_SOURCE.split_once("pub fn send_request").ok_or("no send_request")?;
    let (body, _) = tail.split_once("pub fn run_retro(").ok_or("no run_retro")?;
    assert!(!body.contains(".query("));
    assert!(body.contains("request_uri("));
    Ok(())
}
