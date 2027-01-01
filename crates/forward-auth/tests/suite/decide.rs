use crate::common::{base, file, names, rights, service};
use crate::types::TestResult;
use forward_auth::decide::{covers, decide, normalise_path, reason_word};
use forward_auth::limits::MAX_TEXT_BYTES;
use forward_auth::types::{Decision, Reason, Rights};


const WIKI: &str = "wiki.example.org";


fn allow(service_name: &str) -> Decision {
    Decision::Allow {
        service: service_name.to_owned(),
    }
}


fn ask(parsed: &Rights, host: &str, path: &str, groups: &[&str]) -> Decision {
    decide(parsed, host, path, &names(groups))
}


#[test]
fn it_allows_exactly_the_intended_pairs() -> TestResult {
    let parsed = rights(&base())?;
    let cases = [
        (WIKI, "/", vec!["staff"], allow("wiki")),
        (WIKI, "/page/sub", vec!["staff"], allow("wiki")),
        (WIKI, "/page", vec!["other", "staff"], allow("wiki")),
        (WIKI, "/page", vec!["admins"], Decision::Deny(Reason::NoRight)),
        (WIKI, "/admin", vec!["admins"], allow("wiki-admin")),
        (WIKI, "/admin/", vec!["admins"], allow("wiki-admin")),
        (WIKI, "/admin/x/y", vec!["admins"], allow("wiki-admin")),
        (WIKI, "/ADMIN/X", vec!["admins"], allow("wiki-admin")),
        (WIKI, "/administrator", vec!["staff"], allow("wiki")),
        (WIKI, "/administrator", vec!["admins"], Decision::Deny(Reason::NoRight)),
        ("api.example.org", "/api", vec!["dev"], allow("api")),
        ("api2.example.org", "/api/x", vec!["ops"], allow("api")),
        ("api.example.org", "/v1/", vec!["dev"], allow("api")),
        ("api.example.org", "/v1/x", vec!["dev"], allow("api")),
        ("api.example.org", "/api", vec!["staff"], Decision::Deny(Reason::NoRight)),
        ("api.example.org", "/apiv2", vec!["dev"], Decision::Deny(Reason::NoService)),
        ("api.example.org", "/other", vec!["dev"], Decision::Deny(Reason::NoService)),
        ("api.example.org", "/", vec!["dev"], Decision::Deny(Reason::NoService)),
        ("unknown.example.org", "/", vec!["staff"], Decision::Deny(Reason::NoService)),
        ("unknown.example.org", "/", vec![], Decision::Deny(Reason::NoService)),
        (WIKI, "/", vec![], Decision::Deny(Reason::NoGroup)),
        (WIKI, "/admin", vec![], Decision::Deny(Reason::NoGroup)),
        (WIKI, "/", vec!["Staff"], Decision::Deny(Reason::NoRight)),
        (WIKI, "/", vec!["st\u{430}ff"], Decision::Deny(Reason::NoRight)),
        (WIKI, "/", vec!["staff "], Decision::Deny(Reason::NoRight)),
    ];
    for (host, path, groups, expected) in cases {
        assert_eq!(ask(&parsed, host, path, &groups), expected, "{host} {path} {groups:?}");
    }
    Ok(())
}


#[test]
fn the_longest_prefix_decides_alone_whatever_the_file_order() -> TestResult {
    let reordered = rights(&file(&[
        service("wiki-admin", &[WIKI], &["/admin"], &["admins"]),
        service("wiki", &[WIKI], &[], &["staff"]),
    ]))?;
    assert_eq!(ask(&reordered, WIKI, "/admin/x", &["admins"]), allow("wiki-admin"));
    assert_eq!(ask(&reordered, WIKI, "/admin/x", &["staff"]), Decision::Deny(Reason::NoRight));
    assert_eq!(ask(&reordered, WIKI, "/x", &["staff"]), allow("wiki"));
    let nested = rights(&file(&[
        service("deep", &[WIKI], &["/a/b/c"], &["deep"]),
        service("mid", &[WIKI], &["/a/b"], &["mid"]),
        service("top", &[WIKI], &["/a"], &["top"]),
    ]))?;
    assert_eq!(ask(&nested, WIKI, "/a/b/c/d", &["deep"]), allow("deep"));
    assert_eq!(ask(&nested, WIKI, "/a/b/c/d", &["mid", "top"]), Decision::Deny(Reason::NoRight));
    assert_eq!(ask(&nested, WIKI, "/a/b/x", &["mid"]), allow("mid"));
    assert_eq!(ask(&nested, WIKI, "/a/x", &["top"]), allow("top"));
    Ok(())
}


#[test]
fn the_host_is_lowercased_and_a_port_or_a_trailing_dot_is_refused() -> TestResult {
    let parsed = rights(&base())?;
    assert_eq!(ask(&parsed, "WIKI.Example.ORG", "/", &["staff"]), allow("wiki"));
    assert_eq!(ask(&parsed, "Api.Example.Org", "/api", &["dev"]), allow("api"));
    for host in [
        "wiki.example.org:443",
        "wiki.example.org.",
        "Wiki.Example.Org.",
        "wiki.example.org%00",
        "wiki.example.org\0",
        "",
        "wiki..example.org",
        "*.example.org",
        "wiki.example.org/x",
        "w\u{456}ki.example.org",
    ] {
        assert_eq!(ask(&parsed, host, "/", &["staff"]), Decision::Deny(Reason::BadHost), "{host}");
    }
    Ok(())
}


#[test]
fn every_path_that_could_hide_a_segment_is_refused_after_one_decoding() -> TestResult {
    let parsed = rights(&base())?;
    let long_path = format!("/{}", "a".repeat(MAX_TEXT_BYTES));
    for path in [
        "/public/../admin",
        "/a/../admin",
        "/public%2f..%2fadmin",
        "/%2e%2e/admin",
        "/%2E%2E/admin",
        "/.%2e/admin",
        "/./admin",
        "/%2e/admin",
        "//admin",
        "/a//admin",
        "/admin.",
        "/admin..",
        "/admin;x",
        "/admin%3bx",
        "/admin\\x",
        "/admin%5cx",
        "/admin?x",
        "/admin%3fx",
        "/admin#x",
        "/admin%23x",
        "/admin%00",
        "/admin\0",
        "/admin%0a",
        "/admin\n",
        "/admin%zz",
        "/admin%",
        "/admin%252e",
        "/%252e%252e/admin",
        "/\u{e9}",
        "/%c3%a9",
        "/%ff",
        "/ a",
        "/a%20b",
        "admin",
        "",
        "*",
        "http://wiki.example.org/",
        long_path.as_str(),
    ] {
        assert_eq!(
            ask(&parsed, WIKI, path, &["staff", "admins"]),
            Decision::Deny(Reason::BadPath),
            "{path:?}"
        );
    }
    assert_eq!(normalise_path("/a%2fb/C"), Some("/a/b/c".to_owned()));
    assert_eq!(ask(&parsed, WIKI, "/admin%2fx", &["admins"]), allow("wiki-admin"));
    assert_eq!(ask(&parsed, WIKI, "/%61dmin", &["admins"]), allow("wiki-admin"));
    Ok(())
}


#[test]
fn a_prefix_covers_itself_and_its_children_only() -> TestResult {
    assert!(covers("", "/anything"));
    assert!(covers("/api", "/api"));
    assert!(covers("/api", "/api/x"));
    assert!(covers("/api", "/api/"));
    assert!(!covers("/api", "/apiv2"));
    assert!(!covers("/api", "/ap"));
    assert!(!covers("/api/x", "/api"));
    Ok(())
}


#[test]
fn reasons_have_fixed_words() -> TestResult {
    let words: Vec<&str> = [Reason::BadHost, Reason::BadPath, Reason::NoService, Reason::NoGroup, Reason::NoRight]
        .into_iter()
        .map(reason_word)
        .collect();
    assert_eq!(words, ["bad_host", "bad_path", "no_service", "no_group", "no_right"]);
    Ok(())
}
