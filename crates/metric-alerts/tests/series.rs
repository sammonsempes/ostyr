mod common;
#[path = "common/stub.rs"]
mod stub;


use common::types::TestResult;
use metric_alerts::fetch::{agent_for, FetchError, FetchSettings, DEFAULT_TIMEOUT_MS};
use metric_alerts::query::{parse_tenant_id, MetricQuery};
use metric_alerts::series::{
    aggregate_name, aggregate_of_name, canonical_u64, check_window, failure_of, fetch_series, labels_of, pairs_of, parse_series_query, read_error,
    read_series_body, read_series_timed, series_limits, series_sql, series_table, series_value, single, NonFiniteBucket, NonFiniteKind,
    SeriesAggregate, SeriesData, SeriesError, SeriesRequest, MAX_BODY_BYTES, MAX_POINTS, MAX_QUERY_BYTES, MAX_QUERY_PAIRS,
};
use siem_ingest::error::InsertClass;
use siem_schema::metrics::{MetricsRetention, MetricsTable};
use std::error::Error;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::time::Duration;
use stub::{read_request, reply, CLEAN_NAMES};
use tempfile::tempdir;


const NOW: u64 = 1_800_000_000;


const GOOD: &str = "metric=cpu&from=1799996400&to=1800000000&step=60&agg=avg";


const OK: &str = "200 OK";


const PASSWORD: &str = "SERIESPW-3c1f";


const LONG: Duration = Duration::from_secs(60);


const SPENT: Duration = Duration::from_secs(300);


#[cfg(unix)]
const OWNER_ONLY: u32 = 0o600;


const DAY: u64 = 86_400;


const HOUR: u64 = 3_600;


const MINUTE: u64 = 60;


const MIN_STEP: u64 = 10;


const MAX_RANGE_DAYS: u64 = 31;


const SKEW: u64 = 300;


const LABEL_CAP: usize = 16;


const POINTS_AT_MIN_STEP: u64 = 1_999;


const NINE: u64 = 9;


const NINETY: u64 = 90;


const FOUR: usize = 4;


const EIGHT: usize = 8;


const FIRST_TS: u64 = 1_799_996_400;


const BYTE_FF: u8 = 0xff;


const BYTE_FE: u8 = 0xfe;


const BOUND_CODES: [u32; 5] = [158, 159, 160, 307, 396];


const PARSE_CODE: u32 = 27;


const ONE_AND_HALF: f64 = 1.5;


const TWO_F: f64 = 2.0;


const SECOND_TS: u64 = 2;


const TWO_CALLS: u32 = 2;


const ONE_F: f64 = 1.0;


const OLD_DAYS: u64 = 10;


const POINT: f64 = 2.5;


fn request() -> SeriesRequest {
    SeriesRequest {
        metric: "cpu".to_owned(),
        labels: vec![("host".to_owned(), "web'01".to_owned())],
        from: NOW - HOUR,
        to: NOW,
        step: MINUTE,
        aggregate: SeriesAggregate::Avg,
    }
}


fn query() -> Result<MetricQuery, Box<dyn Error>> {
    Ok(series_sql(&parse_tenant_id("acme")?, &request(), NOW, &MetricsRetention::default())?)
}


fn settings(port: u16) -> FetchSettings {
    FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "ostyr".to_owned(),
        password_file: "unused".into(),
        ca_file: None,
        timeout_ms: DEFAULT_TIMEOUT_MS,
        database: None,
    }
}


fn listener() -> Result<(TcpListener, u16), Box<dyn Error>> {
    let bound = TcpListener::bind("127.0.0.1:0")?;
    let port = bound.local_addr()?.port();
    Ok((bound, port))
}


fn read(port: u16, remaining: Duration) -> Result<Result<SeriesData, SeriesError>, Box<dyn Error>> {
    let config = settings(port);
    let agent = agent_for(&config)?;
    Ok(read_series_timed(&agent, &config, PASSWORD, &query()?, remaining, &|| Duration::ZERO))
}


fn refused(query: &str) -> Result<(), Box<dyn Error>> {
    assert_eq!(parse_series_query(Some(query), NOW), Err(SeriesError::BadRequest), "{query}");
    Ok(())
}


#[test]
fn a_good_query_parses_into_its_request() -> TestResult {
    let parsed = parse_series_query(Some(&format!("{GOOD}&label=host%3Dweb-01&label=env%3Da%3Db")), NOW)?;
    assert_eq!(parsed.metric, "cpu");
    assert_eq!((parsed.from, parsed.to, parsed.step), (NOW - HOUR, NOW, MINUTE));
    assert_eq!(parsed.aggregate, SeriesAggregate::Avg);
    assert_eq!(
        parsed.labels,
        vec![("host".to_owned(), "web-01".to_owned()), ("env".to_owned(), "a=b".to_owned())]
    );
    assert_eq!(
        parse_series_query(Some("metric=ostyr.self&from=0&to=60&step=10&agg=count"), NOW)?.metric,
        "ostyr.self"
    );
    Ok(())
}


#[test]
fn every_forged_or_out_of_bound_query_is_a_fixed_bad_request() -> TestResult {
    assert_eq!(parse_series_query(None, NOW), Err(SeriesError::BadRequest));
    let range = "from=1799996400&to=1800000000&step=60&agg=avg";
    [
        format!("{GOOD}&tenant=b"),
        format!("{GOOD}&metric=b"),
        format!("{GOOD}&agg=max"),
        format!("{GOOD}&from=1"),
        format!("{GOOD}&to=1"),
        format!("{GOOD}&step=1"),
        format!("{GOOD}&label=novalue"),
        format!("{GOOD}&label=host%3Da&label=host%3Db"),
        format!("{GOOD}&label=bad%20name%3Dv"),
        format!("{GOOD}&label=host%3Da%0Ab"),
        format!("{GOOD}&label=x%27%20OR%201%3D1--%3Dv"),
        format!("{GOOD}&label=-%3Dv"),
        format!("{GOOD}&label=host%3D%FF"),
        format!("{GOOD}&label=host%3D%C3%28"),
        "from=1799996400&to=1800000000&step=60&agg=avg".to_owned(),
        format!("metric=&{range}"),
        format!("metric=a%0Ab&{range}"),
        format!("metric={}&{range}", "a".repeat(usize::try_from(SKEW)?)),
        "metric=cpu&to=1800000000&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=60".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=60&agg=quantile(0.5)".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=60&agg=AVG".to_owned(),
        "metric=cpu&from=01&to=1800000000&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=abc&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=&agg=avg".to_owned(),
        "metric=cpu&from=-1&to=1800000000&step=60&agg=avg".to_owned(),
        "metric=cpu&from=%2B1&to=1800000000&step=60&agg=avg".to_owned(),
        "metric=cpu&from=&to=1800000000&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=18446744073709551616&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=18446744073709551615&step=60&agg=avg".to_owned(),
        "metric=cpu&from=0&to=4000000000&step=1&agg=avg".to_owned(),
        "metric=cpu&from=100&to=100&step=60&agg=avg".to_owned(),
        "metric=cpu&from=200&to=100&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000301&step=60&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=9&agg=avg".to_owned(),
        "metric=cpu&from=1799996400&to=1800000000&step=86401&agg=avg".to_owned(),
        "metric=cpu&from=1797000000&to=1800000000&step=10&agg=avg".to_owned(),
        "a%FF=1".to_owned(),
    ]
    .iter()
    .try_for_each(|text| refused(text))?;
    let many = format!("{GOOD}{}", "&label=a%3Db".repeat(MAX_QUERY_PAIRS));
    refused(&many)?;
    let labels = (0..=LABEL_CAP).map(|index| format!("&label=l{index}%3Dv")).collect::<String>();
    refused(&format!("{GOOD}{labels}"))?;
    refused(&format!("{GOOD}&{}", "x".repeat(MAX_QUERY_BYTES)))?;
    Ok(())
}


#[test]
fn the_window_bounds_sit_exactly_where_they_are_stated() -> TestResult {
    assert_eq!(check_window(NOW - MAX_RANGE_DAYS * DAY, NOW, DAY, NOW), Ok(()));
    assert_eq!(check_window(NOW - MAX_RANGE_DAYS * DAY - 1, NOW, DAY, NOW), Err(SeriesError::BadRequest));
    assert_eq!(check_window(NOW - 1, NOW + SKEW, MIN_STEP, NOW), Ok(()));
    assert_eq!(check_window(NOW - 1, NOW + SKEW + 1, MIN_STEP, NOW), Err(SeriesError::BadRequest));
    assert_eq!(check_window(0, MIN_STEP * POINTS_AT_MIN_STEP, MIN_STEP, NOW), Ok(()));
    assert_eq!(
        check_window(0, MIN_STEP * POINTS_AT_MIN_STEP + 1, MIN_STEP, NOW),
        Err(SeriesError::BadRequest)
    );
    assert_eq!(check_window(0, MIN_STEP, MIN_STEP, NOW), Ok(()));
    assert_eq!(check_window(0, MIN_STEP, NINE, NOW), Err(SeriesError::BadRequest));
    assert_eq!(check_window(0, DAY, DAY, NOW), Ok(()));
    assert_eq!(check_window(0, 1, DAY + 1, NOW), Err(SeriesError::BadRequest));
    assert_eq!(MAX_POINTS, usize::try_from(POINTS_AT_MIN_STEP)? + 1);
    Ok(())
}


#[test]
fn decimals_pairs_and_single_values_are_strict() -> TestResult {
    assert_eq!(canonical_u64("0"), Ok(0));
    assert_eq!(canonical_u64("18446744073709551615"), Ok(u64::MAX));
    [
        "",
        "00",
        "01",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1a",
        "١",
        "18446744073709551616",
        "000000000000000000001",
    ]
    .iter()
    .for_each(|text| assert_eq!(canonical_u64(text), Err(SeriesError::BadRequest), "{text}"));
    assert_eq!(
        pairs_of("a=1&b=2")?,
        vec![("a".to_owned(), "1".to_owned()), ("b".to_owned(), "2".to_owned())]
    );
    assert_eq!(pairs_of("a=%FF"), Err(SeriesError::BadRequest));
    let pairs = pairs_of("a=1&a=2&b=3")?;
    assert_eq!(single(&pairs, "b"), Ok("3"));
    assert_eq!(single(&pairs, "a"), Err(SeriesError::BadRequest));
    assert_eq!(single(&pairs, "c"), Err(SeriesError::BadRequest));
    assert_eq!(labels_of(&pairs_of("label=a%3D1")?)?, vec![("a".to_owned(), "1".to_owned())]);
    assert_eq!(labels_of(&pairs_of("x=1")?)?, Vec::<(String, String)>::new());
    Ok(())
}


#[test]
fn aggregates_have_one_name_and_every_expression() -> TestResult {
    let all = [
        SeriesAggregate::Avg,
        SeriesAggregate::Min,
        SeriesAggregate::Max,
        SeriesAggregate::Sum,
        SeriesAggregate::Count,
    ];
    all.iter()
        .for_each(|aggregate| assert_eq!(aggregate_of_name(aggregate_name(*aggregate)), Ok(*aggregate)));
    let raw = ["avg(`value`)", "min(`value`)", "max(`value`)", "sum(`value`)", "toFloat64(count())"];
    let rollup = [
        "sum(`value_sum`) / sum(`value_count`)",
        "min(`value_min`)",
        "max(`value_max`)",
        "sum(`value_sum`)",
        "toFloat64(sum(`value_count`))",
    ];
    all.iter()
        .zip(raw)
        .for_each(|(aggregate, expected)| assert_eq!(series_value(MetricsTable::Raw, *aggregate), expected));
    [MetricsTable::Minute, MetricsTable::Hour, MetricsTable::Day].iter().for_each(|table| {
        all.iter()
            .zip(rollup)
            .for_each(|(aggregate, expected)| assert_eq!(series_value(*table, *aggregate), expected));
    });
    Ok(())
}


#[test]
fn the_statement_buckets_by_step_filters_the_tenant_and_splices_nothing() -> TestResult {
    let built = query()?;
    assert_eq!(built.table, MetricsTable::Raw);
    assert!(
        built
            .sql
            .contains("toUnixTimestamp(toStartOfInterval(`@timestamp`, toIntervalSecond({step:UInt32}))) AS `ts`"),
        "{}",
        built.sql
    );
    assert!(built.sql.contains("WHERE `tenant` = {tenant:String}"));
    assert!(built.sql.contains("`metric` = {metric:String}"));
    assert!(built.sql.contains("`labels`[{label_name_0:String}] = {label_value_0:String}"));
    assert!(built.sql.contains("GROUP BY `ts`\nORDER BY `ts` ASC"));
    assert!(!built.sql.contains("web'01") && !built.sql.contains("acme"));
    let params: Vec<(&str, &str)> = built.params.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let from = (NOW - HOUR).to_string();
    assert_eq!(
        params,
        vec![
            ("tenant", "acme"),
            ("metric", "cpu"),
            ("from", from.as_str()),
            ("to", "1800000000"),
            ("step", "60"),
            ("label_name_0", "host"),
            ("label_value_0", "web'01"),
        ]
    );
    let unaligned = SeriesRequest {
        from: NOW - HOUR - 1,
        ..request()
    };
    let rolled = series_sql(&parse_tenant_id("acme")?, &unaligned, NOW, &MetricsRetention::default())?;
    assert!(
        rolled.params.contains(&("from".to_owned(), (NOW - HOUR - MINUTE).to_string())),
        "{:?}",
        rolled.params
    );
    assert_eq!((NOW - HOUR - MINUTE) % MINUTE, 0);
    Ok(())
}


#[test]
fn the_table_follows_the_age_of_the_range_not_its_length() -> TestResult {
    let retention = MetricsRetention::default();
    let old = SeriesRequest {
        from: NOW - OLD_DAYS * DAY,
        to: NOW - OLD_DAYS * DAY + HOUR,
        step: MINUTE,
        ..request()
    };
    assert_eq!(series_table(&old, NOW, &retention)?, MetricsTable::Minute);
    let hourly = SeriesRequest { step: HOUR, ..old.clone() };
    assert_eq!(series_table(&hourly, NOW, &retention)?, MetricsTable::Minute);
    let off = SeriesRequest { step: NINETY, ..old.clone() };
    assert_eq!(series_table(&off, NOW, &retention), Err(SeriesError::StepNotAligned));
    let fine = SeriesRequest {
        step: MIN_STEP,
        ..old.clone()
    };
    assert_eq!(series_table(&fine, NOW, &retention), Err(SeriesError::NoTable));
    let sql = series_sql(&parse_tenant_id("acme")?, &old, NOW, &retention)?;
    assert!(sql.sql.contains("FROM `metric_samples_1m`") || sql.sql.contains("1m"), "{}", sql.sql);
    assert!(sql.sql.contains("sum(`value_sum`) / sum(`value_count`)"));
    let bad_label = SeriesRequest {
        labels: vec![("bad name".to_owned(), "v".to_owned())],
        ..request()
    };
    assert_eq!(
        series_sql(&parse_tenant_id("acme")?, &bad_label, NOW, &retention).err(),
        Some(SeriesError::BadRequest)
    );
    Ok(())
}


struct Script {
    body: io::Cursor<Vec<u8>>,
    fail: bool,
}


impl Read for Script {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.fail {
            Err(io::Error::other("SECRET-MARKER"))
        } else {
            self.body.read(buffer)
        }
    }
}


fn script(bytes: impl Into<Vec<u8>>) -> Script {
    Script {
        body: io::Cursor::new(bytes.into()),
        fail: false,
    }
}


#[test]
fn the_body_is_bounded_in_bytes_and_lines_and_every_line_is_checked() -> TestResult {
    assert_eq!(
        read_series_body(script("1\t1.5\n2\t-2\n"))?.points,
        vec![(1, ONE_AND_HALF), (SECOND_TS, -TWO_F)]
    );
    assert_eq!(read_series_body(script(""))?, SeriesData::default());
    let full = "1\t1\n".repeat(MAX_POINTS);
    assert_eq!(read_series_body(script(full))?.points.len(), MAX_POINTS);
    let over = "1\t1\n".repeat(MAX_POINTS + 1);
    assert_eq!(read_series_body(script(over)), Err(SeriesError::BoundReached));
    assert_eq!(
        read_series_body(script(vec![b'1'; usize::try_from(MAX_BODY_BYTES)? + 1])),
        Err(SeriesError::Malformed)
    );
    assert_eq!(read_series_body(script(vec![b'1'; EIGHT])), Err(SeriesError::Malformed));
    ["{\"exception\":\"Code: 241\"}\n", "1\n", "1\t2\t3\n", "a\t1\n", "1\tb\n", "1\t1\n\u{0}\n"]
        .iter()
        .for_each(|text| assert_eq!(read_series_body(script(*text)), Err(SeriesError::Malformed), "{text}"));
    assert_eq!(read_series_body(script([BYTE_FF, BYTE_FE])), Err(SeriesError::Malformed));
    let broken = read_series_body(Script { fail: true, ..script("") }).err().ok_or("read")?;
    assert_eq!(broken, SeriesError::Unavailable);
    assert!(!format!("{broken:?} {broken}").contains("SECRET-MARKER"));
    Ok(())
}


#[test]
fn errors_map_to_fixed_classes() -> TestResult {
    BOUND_CODES
        .iter()
        .for_each(|code| assert_eq!(failure_of(Some(*code), InsertClass::Rejected), SeriesError::BoundReached, "{code}"));
    assert_eq!(failure_of(Some(PARSE_CODE), InsertClass::ParseError), SeriesError::Refused);
    assert_eq!(failure_of(None, InsertClass::Unavailable), SeriesError::Unavailable);
    assert_eq!(failure_of(None, InsertClass::Timeout), SeriesError::Unavailable);
    assert_eq!(failure_of(None, InsertClass::Unauthorized), SeriesError::Refused);
    assert_eq!(
        read_error(FetchError::ReaderProfileChanged(SECOND_TS as usize)),
        SeriesError::ProfileChanged
    );
    assert_eq!(read_error(FetchError::Body(io::Error::other("x"))), SeriesError::Unavailable);
    assert_eq!(read_error(FetchError::Stopped), SeriesError::Refused);
    let texts = [
        SeriesError::Setup,
        SeriesError::Busy,
        SeriesError::Join,
        SeriesError::Tenant,
        SeriesError::NoTable,
        SeriesError::StepNotAligned,
    ];
    texts.iter().for_each(|error| assert!(!error.to_string().is_empty()));
    assert_eq!(series_limits().len(), FOUR);
    Ok(())
}


#[test]
fn the_read_pins_every_bound_and_returns_the_points() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", format!("1799996400\t{POINT}\n").into_bytes());
    let points = read(port, LONG)??;
    let seen = server.join().map_err(|_| "server panicked")??;
    assert_eq!(points.points, vec![(FIRST_TS, POINT)]);
    [
        "max_result_rows = 2001",
        "max_result_bytes = ",
        "max_execution_time = ",
        "max_rows_to_read = ",
        "max_bytes_to_read = ",
        "param_tenant=acme",
        "param_step=60",
    ]
    .iter()
    .for_each(|needle| assert!(seen.contains(needle), "{needle}: {seen}"));
    assert!(seen.trim_end().ends_with("FORMAT TabSeparated"));
    Ok(())
}


#[test]
fn a_hit_pin_is_a_bound_an_exception_text_is_malformed_and_a_spent_budget_sends_nothing() -> TestResult {
    let (bound, port) = listener()?;
    let server = reply(
        bound,
        "500 Internal Server Error",
        "X-ClickHouse-Exception-Code: 396\r\n",
        b"Code: 396".to_vec(),
    );
    assert_eq!(read(port, LONG)?, Err(SeriesError::BoundReached));
    server.join().map_err(|_| "server panicked")??;
    let (second, second_port) = listener()?;
    let text = reply(second, OK, "", b"{\"exception\":\"Code: 159\"}\n".to_vec());
    assert_eq!(read(second_port, LONG)?, Err(SeriesError::Malformed));
    text.join().map_err(|_| "server panicked")??;
    let (third, third_port) = listener()?;
    let plain = reply(third, "503 Service Unavailable", "", Vec::new());
    assert_eq!(read(third_port, LONG)?, Err(SeriesError::Unavailable));
    plain.join().map_err(|_| "server panicked")??;
    let (idle, idle_port) = listener()?;
    assert_eq!(read(idle_port, Duration::ZERO)?, Err(SeriesError::Unavailable));
    idle.set_nonblocking(true)?;
    assert_eq!(idle.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
    let config = settings(idle_port);
    let agent = agent_for(&config)?;
    let late = read_series_timed(&agent, &config, PASSWORD, &query()?, LONG, &|| SPENT);
    assert_eq!(late, Err(SeriesError::Unavailable));
    Ok(())
}


#[test]
fn the_password_is_read_afresh_and_a_bad_setting_is_setup() -> TestResult {
    let dir = tempdir()?;
    let password = dir.path().join("pass");
    write_secret(&password, PASSWORD)?;
    let (bound, port) = listener()?;
    let server = reply(bound, OK, "", b"1799996400\t1\n".to_vec());
    let fetched = FetchSettings {
        password_file: password.clone(),
        ..settings(port)
    };
    assert_eq!(fetch_series(&fetched, &query()?)?.points, vec![(FIRST_TS, ONE_F)]);
    let seen = server.join().map_err(|_| "server panicked")??;
    assert!(seen.to_lowercase().contains(&format!("x-clickhouse-key: {}", PASSWORD.to_lowercase())));
    assert!(!seen.lines().next().unwrap_or("").contains(PASSWORD));
    let broken = FetchSettings {
        password_file: dir.path().join("missing"),
        ..settings(port)
    };
    assert_eq!(fetch_series(&broken, &query()?), Err(SeriesError::Setup));
    let invalid = FetchSettings {
        user: String::new(),
        ..settings(port)
    };
    assert_eq!(fetch_series(&invalid, &query()?), Err(SeriesError::Setup));
    let bad_ca = FetchSettings {
        ca_file: Some(dir.path().join("no-ca.pem")),
        password_file: password,
        ..settings(port)
    };
    assert_eq!(fetch_series(&bad_ca, &query()?), Err(SeriesError::Setup));
    Ok(())
}


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> io::Result<()> {
    fs::write(path.as_ref(), content)?;
    fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(OWNER_ONLY))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> io::Result<()> {
    fs::write(path.as_ref(), content)
}


#[test]
fn a_profile_that_changed_a_setting_is_refused_before_the_query_is_sent() -> TestResult {
    let (bound, port) = listener()?;
    let accepting = bound.try_clone()?;
    let server = std::thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = accepting.accept()?;
        read_request(&mut stream)?;
        let body = format!("{}\nmax_threads\n", CLEAN_NAMES.join("\n"));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())
    });
    assert_eq!(read(port, LONG)?, Err(SeriesError::ProfileChanged));
    server.join().map_err(|_| "server panicked")??;
    bound.set_nonblocking(true)?;
    assert_eq!(bound.accept().err().map(|error| error.kind()), Some(io::ErrorKind::WouldBlock));
    Ok(())
}


#[test]
fn a_budget_spent_between_the_check_and_the_query_and_a_lost_connection_send_nothing_more() -> TestResult {
    let (bound, port) = listener()?;
    let accepting = bound.try_clone()?;
    let server = std::thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = accepting.accept()?;
        read_request(&mut stream)?;
        let body = format!("{}\n", CLEAN_NAMES.join("\n"));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())
    });
    let config = settings(port);
    let agent = agent_for(&config)?;
    let calls = std::cell::Cell::new(0);
    let elapsed = || {
        calls.set(calls.get() + 1);
        if calls.get() > 1 {
            SPENT
        } else {
            Duration::ZERO
        }
    };
    let outcome = read_series_timed(&agent, &config, PASSWORD, &query()?, LONG, &elapsed);
    server.join().map_err(|_| "server panicked")??;
    assert_eq!(outcome, Err(SeriesError::Unavailable));
    assert_eq!(calls.get(), TWO_CALLS);
    Ok(())
}


#[test]
fn a_connection_that_dies_after_the_check_is_unavailable() -> TestResult {
    let (bound, port) = listener()?;
    let server = std::thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = bound.accept()?;
        read_request(&mut stream)?;
        let body = format!("{}\n", CLEAN_NAMES.join("\n"));
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())
    });
    let outcome = read(port, LONG)?;
    server.join().map_err(|_| "server panicked")??;
    assert_eq!(outcome, Err(SeriesError::Unavailable));
    Ok(())
}


const TS_A: u64 = 100;


const TS_B: u64 = 200;


const TS_C: u64 = 300;


const BURST: usize = 2_000;


#[test]
fn a_non_finite_bucket_is_named_and_the_rest_served() -> TestResult {
    let data = read_series_body(script("100\t1.5\n200\tinf\n300\t2\n"))?;
    assert_eq!(data.points, vec![(TS_A, ONE_AND_HALF), (TS_C, TWO_F)]);
    assert_eq!(
        data.non_finite,
        vec![NonFiniteBucket {
            ts: TS_B,
            kind: NonFiniteKind::PositiveOverflow
        }]
    );
    let undefined = read_series_body(script("100\tnan\n"))?;
    assert_eq!(undefined.non_finite.first().map(|bucket| bucket.kind), Some(NonFiniteKind::Undefined));
    assert!(undefined.points.is_empty());
    Ok(())
}


#[test]
fn negative_overflow_is_named() -> TestResult {
    let data = read_series_body(script("100\t-inf\n"))?;
    assert_eq!(
        data.non_finite,
        vec![NonFiniteBucket {
            ts: TS_A,
            kind: NonFiniteKind::NegativeOverflow
        }]
    );
    Ok(())
}


#[test]
fn infinity_spellings_stay_malformed() -> TestResult {
    [
        "100\tInfinity\n",
        "100\t+inf\n",
        "100\t-Infinity\n",
        "100\tINF\n",
        "100\tNaN\n",
        "100\t-nan\n",
        "100\t+nan\n",
        "100\tinf \n",
        "100\t infinity\n",
        "x\tinf\n",
        "-1\tinf\n",
        "\tinf\n",
        "100\tinf\t1\n",
        "100\t1e309\n",
        "100\t\n",
    ]
    .iter()
    .for_each(|text| assert_eq!(read_series_body(script(*text)), Err(SeriesError::Malformed), "{text:?}"));
    Ok(())
}


#[test]
fn a_full_series_of_non_finite_buckets_is_bounded_like_any_other() -> TestResult {
    let full = "1\tinf\n".repeat(BURST);
    assert_eq!(read_series_body(script(full))?.non_finite.len(), MAX_POINTS);
    let over = "1\t-inf\n".repeat(BURST + 1);
    assert_eq!(read_series_body(script(over)), Err(SeriesError::BoundReached));
    Ok(())
}
