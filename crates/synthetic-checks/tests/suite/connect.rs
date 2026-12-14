use crate::types::TestResult;
use core_config::parse::parse_document;
use ipnet::IpNet;
use std::cell::{Cell, RefCell};
use std::io;
use std::net::IpAddr;
use std::time::Duration;
use synthetic_checks::error::ProbeError;
use synthetic_checks::load::parse_connect;
use synthetic_checks::model::CheckFile;
use synthetic_checks::probe::{http_probe_via, probe_limits, HttpRequest, HttpResponse, HttpTransports, ProbeLimits};
use synthetic_checks::target::checked_ip;
use synthetic_checks::types::Resolve;
use url::Host;


const FILE_NAME: &str = "checks.yaml";


const LIMIT_SECONDS: u64 = 5;


const DIAL_PORT: u16 = 8443;


const MAX_REDIRECTS: usize = 3;


const OVER_LONG: usize = 2100;


const HTTPS_PORT: u16 = 443;


const TWO: usize = 2;


const CASES: usize = 8;


const OK: u16 = 200;


const FOUND: u16 = 302;


const MARKER: &str = "zz-marker";


fn parse(kind: &str, target: &str, connect: &str) -> Result<CheckFile, core_config::error::ConfigError> {
    let text = format!("checks:\n  - name: web\n    kind: {kind}\n    target: \"{target}\"\n    connect: \"{connect}\"\n    locations: [paris]\n");
    parse_document(&text, FILE_NAME)
}


fn limits() -> Result<ProbeLimits, ProbeError> {
    probe_limits(Duration::from_secs(LIMIT_SECONDS), 1, MAX_REDIRECTS)
}


fn scope(text: &str) -> Result<Vec<IpNet>, Box<dyn std::error::Error>> {
    Ok(vec![text.parse()?])
}


fn answer(status: u16, location: Option<&str>) -> HttpResponse {
    HttpResponse {
        status,
        location: location.map(str::to_owned),
        body: Vec::new(),
        certificate_chain: Vec::new(),
        certificate_verified: None,
    }
}


fn by_name(table: &'static [(&'static str, &'static str)]) -> impl Fn(&str, Duration, usize) -> io::Result<Vec<IpAddr>> {
    move |name, _, _| {
        Ok(table
            .iter()
            .filter(|(known, _)| *known == name)
            .filter_map(|(_, address)| address.parse().ok())
            .collect())
    }
}


struct Wire {
    seen: RefCell<Vec<HttpRequest>>,
    names: RefCell<Vec<String>>,
}


fn wire() -> Wire {
    Wire {
        seen: RefCell::new(Vec::new()),
        names: RefCell::new(Vec::new()),
    }
}


fn run(
    target: &str,
    connect: Option<&str>,
    scope: &[IpNet],
    table: &'static [(&'static str, &'static str)],
    replies: Vec<HttpResponse>,
) -> Result<(Result<synthetic_checks::probe::ProbeOutcome, ProbeError>, Wire), Box<dyn std::error::Error>> {
    let recorded = wire();
    let lookup = by_name(table);
    let resolve = |name: &str, left: Duration, cap: usize| {
        recorded.names.borrow_mut().push(name.to_owned());
        lookup(name, left, cap)
    };
    let next = Cell::new(0);
    let fetch = |request: &HttpRequest, _: Duration, _: _| {
        recorded.seen.borrow_mut().push(request.clone());
        let index = next.get();
        next.set(index + 1);
        replies.get(index).cloned().ok_or_else(|| io::Error::other("no more replies"))
    };
    let clock = || Duration::ZERO;
    let resolver: &Resolve = &resolve;
    let transports = HttpTransports {
        resolve: resolver,
        fetch: &fetch,
        clock: &clock,
    };
    let outcome = http_probe_via(target, connect, scope, &limits()?, &transports);
    Ok((outcome, recorded))
}


const TABLE: &[(&str, &str)] = &[
    ("waf", "10.0.0.7"),
    ("app.example", "10.0.0.9"),
    ("evil.example", "192.168.9.9"),
    ("rebind", "10.0.0.7"),
    ("rebind", "192.168.1.1"),
];


#[test]
fn the_field_loads_on_http_and_tls_checks() -> TestResult {
    [
        ("http", "https://app.example/", "waf:8443"),
        ("http", "https://app.example/", "10.0.0.5:8443"),
        ("http", "https://app.example/", "[fd00::5]:9443"),
        ("tls", "app.example", "web:9443"),
        ("tls", "app.example:8443", "web.internal_1:1"),
        ("tls", "app.example", "web:65535"),
    ]
    .iter()
    .try_for_each(|(kind, target, connect)| -> TestResult {
        let file = parse(kind, target, connect)?;
        assert_eq!(file.checks.first().ok_or("no check")?.connect.as_deref(), Some(*connect));
        Ok(())
    })
}


#[test]
fn a_check_without_the_field_has_none() -> TestResult {
    let text = "checks:\n  - name: web\n    kind: http\n    target: https://app.example/\n    locations: [paris]\n";
    let file: CheckFile = parse_document(text, FILE_NAME)?;
    assert_eq!(file.checks.first().ok_or("no check")?.connect, None);
    Ok(())
}


#[test]
fn a_bad_connect_refuses_the_file_with_a_fixed_text() -> TestResult {
    let bad = [
        "waf:0",
        "waf:65536",
        "waf:",
        "waf",
        ":8443",
        "waf:+80",
        "-waf:80",
        "::1:80",
        "[::1]80",
        "[::g]:80",
        "[::1:80",
        "a b:80",
        "waf:80:81",
        "w\u{e4}f:80",
        "waf/x:80",
        "user@waf:80",
        "example.123:80",
        "1.2.3.256:80",
    ];
    bad.iter().try_for_each(|connect| -> TestResult {
        let error = parse("http", "https://app.example/", connect).err().ok_or("expected a refusal")?;
        assert!(error.to_string().contains("`connect` must be"), "{connect}: {error}");
        Ok(())
    })?;
    let marked = parse("http", "https://app.example/", &format!("{MARKER}:0"))
        .err()
        .ok_or("expected a refusal")?;
    assert!(!format!("{marked} {marked:?}").contains(MARKER), "{marked}");
    let long = parse("http", "https://app.example/", &format!("{}:80", "a".repeat(OVER_LONG)))
        .err()
        .ok_or("expected a refusal")?;
    assert!(long.to_string().contains("`connect` must be"));
    Ok(())
}


#[test]
fn connect_is_refused_on_other_kinds_and_literal_hosts() -> TestResult {
    ["tcp", "icmp", "dns"].iter().try_for_each(|kind| -> TestResult {
        let error = parse(kind, "app.example", "waf:8443").err().ok_or("expected a refusal")?;
        assert!(error.to_string().contains("only allowed on `http` and `tls`"), "{kind}: {error}");
        Ok(())
    })?;
    [
        ("http", "http://10.0.0.1/"),
        ("http", "http://[fd00::1]:8080/"),
        ("http", "http://2852039166/"),
        ("tls", "10.0.0.1"),
        ("tls", "[::1]:443"),
        ("tls", "2852039166"),
    ]
    .iter()
    .try_for_each(|(kind, target)| -> TestResult {
        let error = parse(kind, target, "waf:8443").err().ok_or("expected a refusal")?;
        assert!(error.to_string().contains("target host is an IP address"), "{target}: {error}");
        Ok(())
    })
}


#[test]
fn the_parser_names_the_host_and_port() -> TestResult {
    assert_eq!(parse_connect("waf:8443"), Some((Host::Domain("waf".to_owned()), DIAL_PORT)));
    assert_eq!(parse_connect("10.0.0.5:1"), Some((Host::Ipv4("10.0.0.5".parse()?), 1)));
    assert_eq!(parse_connect("[fd00::5]:8443"), Some((Host::Ipv6("fd00::5".parse()?), DIAL_PORT)));
    assert_eq!(parse_connect("waf:008443"), Some((Host::Domain("waf".to_owned()), DIAL_PORT)));
    Ok(())
}


#[test]
fn the_override_is_dialled_while_the_url_host_stays_the_name() -> TestResult {
    let (outcome, wire) = run(
        "https://app.example/x?y=1",
        Some("waf:8443"),
        &scope("10.0.0.0/8")?,
        TABLE,
        vec![answer(OK, None)],
    )?;
    assert!(outcome?.succeeded);
    let seen = wire.seen.borrow();
    let request = seen.first().ok_or("no request")?;
    assert_eq!(request.host, "app.example");
    assert_eq!(request.port, HTTPS_PORT);
    assert_eq!(request.connect_port, Some(DIAL_PORT));
    assert_eq!(request.path_and_query, "/x?y=1");
    assert_eq!(checked_ip(&request.address).to_string(), "10.0.0.7");
    assert_eq!(*wire.names.borrow(), vec!["waf".to_owned()]);
    Ok(())
}


#[test]
fn without_the_override_the_url_host_is_resolved_and_dialled_as_before() -> TestResult {
    let (outcome, wire) = run("https://app.example/", None, &scope("10.0.0.0/8")?, TABLE, vec![answer(OK, None)])?;
    assert!(outcome?.succeeded);
    let seen = wire.seen.borrow();
    assert_eq!(seen.first().ok_or("no request")?.connect_port, None);
    assert_eq!(*wire.names.borrow(), vec!["app.example".to_owned()]);
    Ok(())
}


#[test]
fn a_same_origin_redirect_keeps_the_override_without_a_second_resolution() -> TestResult {
    let (outcome, wire) = run(
        "https://app.example/",
        Some("waf:8443"),
        &scope("10.0.0.0/8")?,
        TABLE,
        vec![answer(FOUND, Some("/next")), answer(OK, None)],
    )?;
    assert!(outcome?.succeeded);
    let seen = wire.seen.borrow();
    assert_eq!(seen.len(), TWO);
    assert!(seen
        .iter()
        .all(|request| request.connect_port == Some(DIAL_PORT) && checked_ip(&request.address).to_string() == "10.0.0.7"));
    assert_eq!(*wire.names.borrow(), vec!["waf".to_owned()]);
    Ok(())
}


#[test]
fn a_cross_origin_redirect_takes_the_normal_guard() -> TestResult {
    let wide = scope("10.0.0.0/8")?;
    [
        "http://169.254.169.254/latest",
        "https://169.254.169.254/",
        "http://[fd00:ec2::254]/",
        "http://evil.example/",
        "https://evil.example/",
        "http://10.0.0.9/",
    ]
    .iter()
    .try_for_each(|location| -> TestResult {
        let (outcome, wire) = run(
            "https://app.example/",
            Some("waf:8443"),
            &wide,
            TABLE,
            vec![answer(FOUND, Some(location)), answer(OK, None)],
        )?;
        let refused = matches!(outcome, Err(ProbeError::Refused(_)));
        let expect_refused = !location.contains("10.0.0.9");
        assert_eq!(refused, expect_refused, "{location}");
        assert_eq!(wire.seen.borrow().len(), if expect_refused { 1 } else { TWO }, "{location}");
        let seen = wire.seen.borrow();
        assert!(seen.get(1).is_none_or(|request| request.connect_port.is_none()), "{location}");
        Ok(())
    })
}


#[test]
fn a_redirect_to_another_port_or_scheme_of_the_same_host_is_not_dialled_through_the_override() -> TestResult {
    ["https://app.example:8444/", "http://app.example/"]
        .iter()
        .try_for_each(|location| -> TestResult {
            let (outcome, wire) = run(
                "https://app.example/",
                Some("waf:8443"),
                &scope("10.0.0.0/8")?,
                TABLE,
                vec![answer(FOUND, Some(location)), answer(OK, None)],
            )?;
            assert!(outcome?.succeeded, "{location}");
            let seen = wire.seen.borrow();
            let second = seen.get(1).ok_or("no second request")?;
            assert_eq!(second.connect_port, None, "{location}");
            assert_eq!(checked_ip(&second.address).to_string(), "10.0.0.9", "{location}");
            assert_eq!(*wire.names.borrow(), vec!["waf".to_owned(), "app.example".to_owned()], "{location}");
            Ok(())
        })
}


#[test]
fn an_override_outside_the_scope_is_refused_before_any_request() -> TestResult {
    let cases: [(&str, Vec<IpNet>); CASES] = [
        ("waf:8443", Vec::new()),
        ("rebind:8443", scope("10.0.0.0/8")?),
        ("evil.example:8443", scope("10.0.0.0/8")?),
        ("169.254.169.254:80", scope("169.254.0.0/16")?),
        ("0.0.0.0:80", Vec::new()),
        ("[::ffff:169.254.169.254]:80", scope("::ffff:0:0/96")?),
        ("[::ffff:127.0.0.1]:80", Vec::new()),
        ("[fd00:ec2::254]:80", scope("fd00::/8")?),
    ];
    cases.iter().try_for_each(|(connect, allowed)| -> TestResult {
        let (outcome, wire) = run("https://app.example/", Some(connect), allowed, TABLE, vec![answer(OK, None)])?;
        assert!(matches!(outcome, Err(ProbeError::Refused(_))), "{connect}");
        assert!(wire.seen.borrow().is_empty(), "{connect}");
        Ok(())
    })
}


#[test]
fn a_malformed_override_given_to_the_probe_is_a_fixed_bad_target() -> TestResult {
    let (outcome, wire) = run("https://app.example/", Some("waf"), &scope("10.0.0.0/8")?, TABLE, vec![answer(OK, None)])?;
    let error = outcome.err().ok_or("expected an error")?;
    assert!(matches!(error, ProbeError::BadTarget { .. }));
    assert!(!error.to_string().contains("waf"));
    assert!(wire.seen.borrow().is_empty());
    Ok(())
}


#[test]
fn an_override_that_resolves_to_nothing_or_out_of_time_never_sends() -> TestResult {
    let (empty, wire) = run(
        "https://app.example/",
        Some("nowhere:8443"),
        &scope("10.0.0.0/8")?,
        TABLE,
        vec![answer(OK, None)],
    )?;
    assert!(matches!(empty, Err(ProbeError::NoAddress)));
    assert!(wire.seen.borrow().is_empty());
    let resolve = |_: &str, _: Duration, _: usize| -> io::Result<Vec<IpAddr>> { Err(io::Error::other("must not resolve")) };
    let fetch = |_: &HttpRequest, _: Duration, _: _| -> io::Result<HttpResponse> { Err(io::Error::other("must not send")) };
    let clock = || Duration::ZERO;
    let transports = HttpTransports {
        resolve: &resolve,
        fetch: &fetch,
        clock: &clock,
    };
    let expired = probe_limits(Duration::ZERO, 1, 1)?;
    let outcome = http_probe_via("https://app.example/", Some("waf:8443"), &[], &expired, &transports);
    assert!(matches!(outcome, Err(ProbeError::Timeout { .. })));
    Ok(())
}
