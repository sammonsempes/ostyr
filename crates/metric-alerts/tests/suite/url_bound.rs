use crate::common::types::TestResult;
use crate::hold::join_guarded;
use crate::stub::{accept_guarded, answer_check, read_request, serve_check};
use core_pg::scope::tenant_scope;
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{agent_for, fetch_points, fetch_sets, send_statement, FetchError, FetchSettings, DEFAULT_TIMEOUT_MS};
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::query::MetricQuery;
use metric_alerts::round::{evaluate_round, Fetches, RoundStates};
use metric_alerts::rules::{parse_rules, validate_rule, MAX_LABELS, MAX_LABEL_LEN, MAX_METRIC_LEN};
use metric_alerts::sets::{data_sql, list_sql, MAX_EXCEPTED_VALUES};
use metric_alerts::types::Labels;
use siem_schema::metrics::MetricsRetention;
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{self, Write};
use std::net::TcpListener;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const NOW: u64 = 1_700_000_000;


const LONG: Duration = Duration::from_secs(60);


const LEVEL: f64 = 90.0;


const SHARE: f64 = 0.9;


const EXCEPT_BOUND: usize = 40_000;


const URL_BOUND: usize = 65_534;


const LONGEST_SERVER_URL: usize = 2_048;


const NAME_BYTES: usize = 64;


/// Values of 128 backslashes that leave room for one more value under the bound.
const FULL_VALUES: usize = 50;


/// The worst URL a loaded file can ask for, as measured on the wire.
const WORST_URL: usize = 64_875;


const ACCENTS: usize = 20;


const BACKSLASHES: usize = 40;


const SLASHES: usize = 25;


const LETTERS: usize = 2;


const ONE_MEBIBYTE: usize = 1_048_576;


const HOSTILE_VALUE: &str = "x&param_tenant=b+c%41#d";


const HOSTILE_TARGET: &str =
    "/?readonly=2&http_write_exception_in_output_format=0&param_tenant=a&param_label_value_0=x%26param_tenant%3Db%2Bc%2541%23d&param_to=9";


const CLOSED: &str = "Connection: close\r\n\r\n";


fn rule(id: &str, except: &[String]) -> Rule {
    Rule {
        id: id.to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(vec!["host.id".to_owned()]),
        except: BTreeMap::from([("host.id".to_owned(), except.to_vec())]),
        share_of: None,
        condition: Condition::Threshold {
            direction: Direction::Above,
            threshold: LEVEL,
            clear: None,
        },
        hold_for: 0,
        close_after: 0,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: String::new(),
    }
}


fn settings(url: String) -> FetchSettings {
    FetchSettings {
        url,
        user: "ostyr".to_owned(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        database: None,
    }
}


fn listener() -> Result<(TcpListener, String), Box<dyn Error>> {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", bound.local_addr()?);
    Ok((bound, url))
}


/// The path and query of a request as they were on the wire.
fn target(request: &str) -> Result<String, Box<dyn Error>> {
    Ok(request.split_whitespace().nth(1).ok_or("no target")?.to_owned())
}


/// Values that take exactly the bound with every kind of byte (`\`, `/`, `é`, a letter), or `more` letters over it.
fn at_the_bound(more: usize) -> Vec<String> {
    let last = format!(
        "{}{}{}{}",
        "é".repeat(ACCENTS),
        "\\".repeat(BACKSLASHES),
        "/".repeat(SLASHES),
        "a".repeat(LETTERS + more)
    );
    let full = (0..FULL_VALUES).map(|_| "\\".repeat(MAX_LABEL_LEN));
    full.chain([last]).collect()
}


fn load(values: &[String]) -> Result<RuleFile, RuleError> {
    let listed = values.iter().map(|value| format!("'{value}'")).collect::<Vec<_>>().join(", ");
    let text = format!(
        "rules:\n  - id: disk.low\n    metric: disk.used\n    severity: high\n    runbook: r\n    close_after: 60\n    condition: {{kind: threshold, direction: above, threshold: 90}}\n    for_each: [host.id]\n    except: {{host.id: [{listed}]}}\n"
    );
    parse_rules(&mut text.as_bytes(), "rules.yaml")
}


/// Serves the settings check and one empty reply; returns the target of the query.
fn one_query(bound: TcpListener) -> JoinHandle<io::Result<String>> {
    spawn(move || {
        serve_check(&bound)?;
        let mut stream = accept_guarded(&bound)?;
        let seen = read_request(&mut stream)?;
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{CLOSED}").as_bytes())?;
        Ok(seen)
    })
}


#[test]
fn an_except_of_40_000_bytes_in_the_url_loads_and_is_sent_and_one_more_is_refused() -> TestResult {
    let file = load(&at_the_bound(0))?;
    let rule = file.rules.first().ok_or("no rule")?;
    let names = rule.for_each.as_deref().ok_or("no for_each")?;
    let asked = list_sql(rule, names, &tenant_scope("a")?, NOW, &MetricsRetention::default())?;
    let (bound, url) = listener()?;
    let server = one_query(bound);
    let config = settings(url);
    fetch_sets(&agent_for(&config)?, &config, "pw", &asked, LONG)?;
    let sent = target(&server.join().map_err(|_| "server panicked")??)?;
    let excepted: usize = sent
        .split('&')
        .filter(|pair| pair.starts_with("param_except_value_"))
        .map(|pair| pair.len() + 1)
        .sum();
    assert_eq!(excepted, EXCEPT_BOUND);
    let error = load(&at_the_bound(1)).err().ok_or("accepted")?.to_string();
    assert_eq!(
        error,
        "rules.yaml: rule `disk.low`: except: 40001 bytes once written in the request URL, at most 40000 allowed"
    );
    Ok(())
}


#[test]
fn an_except_is_counted_as_it_is_written_in_the_url() -> TestResult {
    let of = |value: String| vec![value; MAX_EXCEPTED_VALUES];
    let refused = [
        (of("\\".repeat(MAX_LABEL_LEN)), "158290 bytes"),
        (of("/".repeat(MAX_LABEL_LEN)), "81490 bytes"),
        (of("é".repeat(NAME_BYTES)), "81490 bytes"),
    ];
    for (values, wanted) in &refused {
        let error = load(values).err().ok_or("accepted")?.to_string();
        assert!(error.contains("rule `disk.low`: except: ") && error.contains(wanted), "{error}");
    }
    load(&of("a".repeat(MAX_LABEL_LEN)))?;
    Ok(())
}


/// The longest text of every field that reaches the URL, in a rule the loader accepts.
fn worst_rule() -> Rule {
    let backslashes = "\\".repeat(MAX_LABEL_LEN);
    let selector: Labels = (0..MAX_LABELS)
        .map(|index| (format!("{index:@>MAX_LABEL_LEN$}"), backslashes.clone()))
        .collect();
    Rule {
        metric: "\\".repeat(MAX_METRIC_LEN),
        share_of: Some(format!("/{}", "\\".repeat(MAX_METRIC_LEN - 1))),
        condition: Condition::Threshold {
            direction: Direction::Above,
            threshold: SHARE,
            clear: None,
        },
        selector,
        for_each: Some(vec!["host.id".to_owned(), "@".repeat(MAX_LABEL_LEN)]),
        ..rule("worst", &at_the_bound(0))
    }
}


#[test]
fn the_worst_url_of_a_loaded_rule_fits_with_both_statements() -> TestResult {
    let worst = worst_rule();
    validate_rule("rules.yaml", &worst)?;
    let names = worst.for_each.as_deref().ok_or("no for_each")?;
    let (scope, retention) = (tenant_scope(&"t".repeat(NAME_BYTES))?, MetricsRetention::default());
    let queries = [
        list_sql(&worst, names, &scope, NOW, &retention)?,
        data_sql(&worst, names, &scope, NOW, &retention)?,
    ];
    let measured = queries
        .iter()
        .map(|asked| {
            let (bound, url) = listener()?;
            let server = one_query(bound);
            let config = FetchSettings {
                url: format!("{url}/{}", "p".repeat(LONGEST_SERVER_URL - url.len() - 1)),
                database: Some("d".repeat(NAME_BYTES)),
                ..settings(String::new())
            };
            fetch_sets(&agent_for(&config)?, &config, "pw", asked, LONG)?;
            Ok(url.len() + target(&server.join().map_err(|_| "server panicked")??)?.len())
        })
        .collect::<Result<Vec<usize>, Box<dyn Error>>>()?;
    assert_eq!(measured, vec![WORST_URL, WORST_URL]);
    assert!(measured.iter().all(|bytes| *bytes <= URL_BOUND));
    Ok(())
}


#[test]
fn a_statement_with_a_url_at_the_bound_is_sent_and_one_byte_more_is_not() -> TestResult {
    let send = |url: &str, value: String| -> Result<Result<(), FetchError>, Box<dyn Error>> {
        let config = settings(url.to_owned());
        let params = [("p".to_owned(), value)];
        Ok(send_statement(&agent_for(&config)?, &config, "pw", "SELECT 1", &params, LONG).map(|_| ()))
    };
    let (bound, url) = listener()?;
    let fixed = url.len() + "?readonly=2&http_write_exception_in_output_format=0&param_p=".len();
    let server = spawn(move || -> io::Result<String> {
        let mut stream = accept_guarded(&bound)?;
        answer_check(&mut stream)
    });
    send(&url, "a".repeat(URL_BOUND - fixed))??;
    let sent = target(&server.join().map_err(|_| "server panicked")??)?;
    assert_eq!(url.len() + sent.trim_start_matches('/').len(), URL_BOUND);

    let (silent, over) = listener()?;
    silent.set_nonblocking(true)?;
    let room = URL_BOUND - fixed;
    for (value, bytes) in [
        ("a".repeat(room + 1), URL_BOUND + 1),
        ("\\".repeat(room), fixed + room * "%5C%5C".len()),
        ("é".repeat(room), fixed + room * "%C3%A9".len()),
        ("/".repeat(ONE_MEBIBYTE), fixed + ONE_MEBIBYTE * "%2F".len()),
    ] {
        let error = send(&over, value)?.err().ok_or("sent")?;
        assert!(matches!(error, FetchError::UrlTooLong(found) if found == bytes), "{error}");
        assert_eq!(
            error.to_string(),
            format!("the request URL is {bytes} bytes, at most 65534 allowed, no query was sent")
        );
        assert_eq!(silent.accept().err().map(|refused| refused.kind()), Some(io::ErrorKind::WouldBlock));
    }
    Ok(())
}


#[test]
fn a_value_with_url_marks_stays_one_parameter_between_its_neighbours() -> TestResult {
    let (bound, url) = listener()?;
    let config = settings(url);
    let server = spawn(move || -> io::Result<String> {
        let mut stream = accept_guarded(&bound)?;
        answer_check(&mut stream)
    });
    let params = [("tenant", "a"), ("label_value_0", HOSTILE_VALUE), ("to", "9")].map(|(name, value)| (name.to_owned(), value.to_owned()));
    send_statement(&agent_for(&config)?, &config, "pw", "SELECT 1", &params, LONG)?;
    assert_eq!(target(&server.join().map_err(|_| "server panicked")??)?, HOSTILE_TARGET);
    Ok(())
}


/// Two checks for the first rule and its refused query, then the list and the data of the second one.
fn two_rules(bound: TcpListener) -> JoinHandle<io::Result<()>> {
    spawn(move || {
        serve_check(&bound)?;
        [format!("pc01\t{NOW}\t0\n"), format!("pc01\t{NOW}\t95\n")].iter().try_for_each(|body| {
            serve_check(&bound)?;
            let mut stream = accept_guarded(&bound)?;
            read_request(&mut stream)?;
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{CLOSED}{body}", body.len()).as_bytes())
        })
    })
}


#[test]
fn a_rule_with_a_url_too_long_is_one_failed_read_and_the_next_rule_still_runs() -> TestResult {
    let (bound, url) = listener()?;
    let server = two_rules(bound);
    let config = settings(url);
    let agent = agent_for(&config)?;
    let rules = RuleFile {
        rules: vec![rule("long", &vec!["\\".repeat(MAX_LABEL_LEN); MAX_EXCEPTED_VALUES]), rule("level", &[])],
    };
    let fetch = Fetches {
        series: &|query: &MetricQuery| fetch_points(&agent, &config, "pw", query, LONG),
        sets: &|query| fetch_sets(&agent, &config, "pw", query, LONG),
    };
    let outcome = evaluate_round(
        &rules,
        &tenant_scope("a")?,
        NOW,
        &MetricsRetention::default(),
        fetch,
        &mut RoundStates::default(),
    )?;
    join_guarded(server)?;
    assert_eq!(outcome.counts.fetch_failures, BTreeMap::from([("url_too_long", 1)]));
    assert_eq!(outcome.counts.evaluated, 1);
    let fired: Vec<&str> = outcome.firings.iter().map(|firing| firing.rule_id.as_str()).collect();
    assert_eq!(fired, vec!["level"]);
    Ok(())
}
