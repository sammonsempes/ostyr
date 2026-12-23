use crate::types::TestResult;
use core_export::collector_line::{check_collector_line, CollectorKind, CollectorLineError};
use proptest::prelude::*;
use serde_json::error::Category;
use serde_json::{json, Value};
use site_collector::canary_line::{check_shape, hit_event_line, parse_canary_line, redis_parts, service_row, summary_event_line};
use site_collector::canary_model::{CanaryCounts, CanaryLine, CanaryRecord, RedisParts, CANARY_MAX_ELEMENTS, CANARY_MAX_LINE_BYTES};
use site_collector::canary_visible::{visible_bytes, MAX_VISIBLE_CHARS};
use site_collector::error::CanaryLineError;
use std::collections::BTreeSet;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use time::OffsetDateTime;


const SSH: &str = include_str!("../fixtures/opencanary/ssh.log");


const TELNET: &str = include_str!("../fixtures/opencanary/telnet.log");


const HTTP: &str = include_str!("../fixtures/opencanary/http.log");


const MYSQL: &str = include_str!("../fixtures/opencanary/mysql.log");


const MSSQL: &str = include_str!("../fixtures/opencanary/mssql.log");


const REDIS: &str = include_str!("../fixtures/opencanary/redis.log");


/// Real lines of commands that carry a user or a password in their arguments, and of three that do not.
const REDIS_SECRETS: &str = include_str!("../fixtures/opencanary/redis_secrets.log");


/// Real lines of one datagram of 300 OIDs, and of the most requests one datagram can hold.
const SNMP_MOST: &str = include_str!("../fixtures/opencanary/snmp_most.log");


const GIT: &str = include_str!("../fixtures/opencanary/git.log");


const SNMP: &str = include_str!("../fixtures/opencanary/snmp.log");


const RDP: &str = include_str!("../fixtures/opencanary/rdp.log");


const VNC: &str = include_str!("../fixtures/opencanary/vnc.log");


const BOOT: &str = include_str!("../fixtures/opencanary/boot.log");


const MIXED: &str = include_str!("../fixtures/opencanary/mixed.log");


const SERVICE_RANGES: usize = 11;


/// First and last logtype, service, and the `logdata` keys that may reach its event.
const SERVICES: [(i64, i64, &str, &[&str]); SERVICE_RANGES] = [
    (3000, 3003, "http", &["PASSWORD", "PATH", "USERNAME"]),
    (4000, 4002, "ssh", &["PASSWORD", "REMOTEVERSION", "USERNAME"]),
    (6001, 6002, "telnet", &["PASSWORD", "USERNAME"]),
    (8001, 8001, "mysql", &["PASSWORD", "USERNAME"]),
    (9001, 9002, "mssql", &["HostName", "UserName"]),
    (9003, 9003, "mysql", &["PASSWORD", "USERNAME"]),
    (VNC_LOGIN, VNC_LOGIN, "vnc", &["VNC Password"]),
    (SNMP_REQUEST, SNMP_REQUEST, "snmp", &["COMMUNITY_STRING", "REQUESTS"]),
    (RDP_LOGIN, RDP_LOGIN, "rdp", &["USERNAME"]),
    (16_001, 16_001, "git", &["REPO"]),
    (REDIS_COMMAND, REDIS_COMMAND, "redis", &["ARGS", "CMD"]),
];


const MIXED_HITS: usize = 35;


const MIXED_OWN_LINES: usize = 11;


const NOW_SECONDS: i64 = 1_800_000_000;


const YEAR_BEFORE_ZERO_SECONDS: i64 = -70_000_000_000;


const CANARY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);


const REPEATS: u64 = 7;


const SSH_LOGIN: i64 = 4002;


const HTTP_LOGIN: i64 = 3001;


const REDIS_COMMAND: i64 = 17_001;


const SNMP_REQUEST: i64 = 13_001;


const VNC_LOGIN: i64 = 12_001;


const RDP_LOGIN: i64 = 14_001;


const UNKNOWN_LOGTYPE: i64 = 99_999;


const LAST_LOGTYPE: i64 = 999_999;


const FIRST_OWN_LOGTYPE: i64 = 1000;


const LAST_OWN_LOGTYPE: i64 = 1006;


const PEER_PORT: i64 = 40_000;


const SSH_PORT: i64 = 22;


const LAST_PORT: i64 = 65_535;


const PAST_LAST_PORT: i64 = 65_536;


/// Six commas of the test line are not between items.
const MOST_ITEMS_OF_ONE_LINE: usize = CANARY_MAX_ELEMENTS - 5;


const LAB_REQUESTS: [usize; 2] = [300, 2_042];


const MOST_COMMAS_OF_A_DATAGRAM: usize = 2_051;


const MOST_ARRAYS_OF_ONE_LINE: usize = 29;


const HOSTILE_NESTING: usize = 200_000;


const NESTED_ARRAYS: usize = 33;


const TEN_MIB: usize = 10_485_760;


const LONG_FIELD: usize = 70_000;


const FLOOD: usize = 10_000;


const FUZZ_BYTES: usize = 400;


const KEPT_OF_129: usize = 113;


const NINE: usize = 9;


const KEPT_WITH_NINE_LEFT: usize = 114;


const KEPT_OF_THE_LONGEST: usize = 109;


const KEPT_ESCAPES: usize = 28;


const TOO_MANY_ESCAPES: usize = 33;


const HEX_DIGITS: usize = 2;


const HEX_RADIX: u32 = 16;


const TINY: usize = 3;


fn now() -> Result<OffsetDateTime, time::error::ComponentRange> {
    OffsetDateTime::from_unix_timestamp(NOW_SECONDS)
}


fn log_line(src_host: &str, src_port: i64, dst_port: i64, logtype: i64, logdata: &Value) -> String {
    json!({"dst_host": "172.17.0.2", "dst_port": dst_port, "logdata": logdata, "logtype": logtype, "node_id": "n", "src_host": src_host, "src_port": src_port})
        .to_string()
}


fn peer_line(logtype: i64, logdata: &Value) -> String {
    log_line("10.0.0.9", PEER_PORT, SSH_PORT, logtype, logdata)
}


fn record_of(line: &str) -> Result<CanaryRecord, Box<dyn Error>> {
    match parse_canary_line(line)? {
        CanaryLine::Hit(record) => Ok(record),
        CanaryLine::NotAHit => Err("not a hit".into()),
    }
}


fn event_of(line: &str) -> Result<String, Box<dyn Error>> {
    Ok(hit_event_line(&record_of(line)?, CANARY, REPEATS, now()?)?)
}


/// The whole expected line; `before` and `after` are the raw JSON of the labels that sort around the three required ones.
fn hit_text(service: &str, logtype: &str, ports: (&str, &str), before: &str, after: &str) -> String {
    let (source_port, destination_port) = ports;
    format!(
        concat!(
            r#"{{"@timestamp":"2027-01-15T08:00:00Z","ecs":{{"version":"8.11"}},"#,
            r#""event":{{"kind":"event","category":["network"],"type":["connection"],"action":"canary_hit","#,
            r#""dataset":"collector.canary_hit","module":"collector"}},"#,
            r#""source":{{"ip":"10.99.0.2","port":{}}},"destination":{{"ip":"10.0.0.5","port":{}}},"#,
            r#""labels":{{{}"canary_logtype":"{}","canary_repeats":"7","canary_service":"{}"{}}}}}"#
        ),
        source_port, destination_port, before, logtype, service, after
    )
}


fn assert_events(log: &str, expected: &[String]) -> TestResult {
    let events = log.lines().map(event_of).collect::<Result<Vec<_>, _>>()?;
    assert_eq!(events, expected);
    Ok(())
}


fn assert_refused(lines: &[String], error: &CanaryLineError) {
    lines.iter().for_each(|line| {
        assert_eq!(
            parse_canary_line(line).as_ref(),
            Err(error),
            "{}",
            line.chars().take(FUZZ_BYTES).collect::<String>()
        )
    });
}


fn decoded(visible: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut parts = visible.split("\\x");
    let first = parts.next().ok_or("no text")?.as_bytes().to_vec();
    parts.try_fold(first, |mut bytes, part| {
        let (unit, rest) = part.split_at_checked(HEX_DIGITS).ok_or("a split escape")?;
        bytes.push(u8::from_str_radix(unit, HEX_RADIX)?);
        bytes.extend_from_slice(rest.as_bytes());
        Ok(bytes)
    })
}


#[test]
fn ssh_lines_give_the_client_version_then_the_login() -> TestResult {
    let version = r#""canary_detail":"SSH-2.0-paramiko_2.12.0","#;
    assert_events(
        SSH,
        &[
            hit_text("ssh", "4000", ("48608", "22"), "", ""),
            hit_text("ssh", "4001", ("48608", "22"), version, ""),
            hit_text(
                "ssh",
                "4002",
                ("48608", "22"),
                &format!(r#""canary_credential":"S3cret-pw",{version}"#),
                r#","canary_username":"adm\\x1b[31min""#,
            ),
        ],
    )
}


#[test]
fn telnet_lines_give_the_bare_connection_then_the_login() -> TestResult {
    assert_events(
        TELNET,
        &[
            hit_text("telnet", "6002", ("59758", "23"), "", ""),
            hit_text(
                "telnet",
                "6001",
                ("59758", "23"),
                r#""canary_credential":"hunter2","#,
                r#","canary_username":"root""#,
            ),
        ],
    )
}


#[test]
fn http_lines_give_the_path_then_the_login() -> TestResult {
    let path = r#""canary_detail":"/index.html","#;
    assert_events(
        HTTP,
        &[
            hit_text("http", "3000", ("41996", "80"), path, ""),
            hit_text(
                "http",
                "3001",
                ("42002", "80"),
                &format!(r#""canary_credential":"pw\\x0aline",{path}"#),
                r#","canary_username":"ad\\x1bmin""#,
            ),
        ],
    )
}


#[test]
fn mysql_lines_give_the_bare_connection_then_the_challenge_response() -> TestResult {
    assert_events(
        MYSQL,
        &[
            hit_text("mysql", "9003", ("46074", "3306"), "", ""),
            hit_text(
                "mysql",
                "8001",
                ("46074", "3306"),
                r#""canary_credential":"07d860a0a0e9bab794a5a121116a60512d2f7524","#,
                r#","canary_username":"root""#,
            ),
        ],
    )
}


#[test]
fn an_mssql_login_gives_a_user_and_a_client_host_and_no_credential() -> TestResult {
    assert_events(
        MSSQL,
        &[hit_text(
            "mssql",
            "9001",
            ("49010", "1433"),
            r#""canary_detail":"OTtZWRlK","#,
            r#","canary_username":"sa\\x1b[0msa""#,
        )],
    )
}


#[test]
fn a_redis_auth_is_a_credential_in_either_case_and_another_command_a_detail() -> TestResult {
    assert_events(
        REDIS,
        &[
            hit_text("redis", "17001", ("53074", "6379"), r#""canary_detail":"set foo bar","#, ""),
            hit_text("redis", "17001", ("53086", "6379"), r#""canary_credential":"redispw","#, ""),
            hit_text("redis", "17001", ("53094", "6379"), r#""canary_credential":"lowerpw","#, ""),
        ],
    )
}


#[test]
fn git_snmp_and_rdp_lines_give_their_one_field() -> TestResult {
    assert_events(GIT, &[hit_text("git", "16001", ("42426", "9418"), r#""canary_detail":"repo.git","#, "")])?;
    assert_events(
        SNMP,
        &[hit_text(
            "snmp",
            "13001",
            ("54825", "161"),
            r#""canary_credential":"public","canary_detail":"1.3.6.1.2.1.1.1.0","#,
            "",
        )],
    )?;
    assert_events(
        RDP,
        &[
            hit_text("rdp", "14001", ("57984", "3389"), "", r#","canary_username":"admin""#),
            hit_text("rdp", "14001", ("57990", "3389"), "", ""),
        ],
    )
}


#[test]
fn a_vnc_line_gives_the_response_unless_the_password_was_found() -> TestResult {
    assert_events(
        VNC,
        &[
            hit_text(
                "vnc",
                "12001",
                ("54626", "5900"),
                r#""canary_credential":"11111111111111111111111111111111","#,
                "",
            ),
            hit_text("vnc", "12001", ("54634", "5900"), r#""canary_credential":"password","#, ""),
        ],
    )?;
    let without_password = record_of(&peer_line(VNC_LOGIN, &json!({"VNC Client Response": "ab"})))?;
    assert_eq!(without_password.credential.as_deref(), Some("ab"));
    Ok(())
}


#[test]
fn what_opencanary_writes_about_itself_is_not_a_hit() -> TestResult {
    BOOT.lines().try_for_each(|line| -> TestResult {
        assert_eq!(parse_canary_line(line)?, CanaryLine::NotAHit);
        Ok(())
    })?;
    (FIRST_OWN_LOGTYPE..=LAST_OWN_LOGTYPE).try_for_each(|logtype| -> TestResult {
        assert_eq!(parse_canary_line(&peer_line(logtype, &json!({})))?, CanaryLine::NotAHit);
        Ok(())
    })?;
    assert_eq!(
        parse_canary_line(&log_line("", PEER_PORT, SSH_PORT, SSH_LOGIN, &json!({})))?,
        CanaryLine::NotAHit
    );
    [FIRST_OWN_LOGTYPE - 1, LAST_OWN_LOGTYPE + 1, UNKNOWN_LOGTYPE, 1, LAST_LOGTYPE]
        .into_iter()
        .try_for_each(|logtype| -> TestResult {
            let record = record_of(&peer_line(logtype, &json!({"USERNAME": "u", "PASSWORD": "p"})))?;
            assert_eq!((record.service, i64::from(record.logtype)), ("other", logtype));
            assert_eq!((record.username, record.credential, record.detail), (None, None, None));
            Ok(())
        })
}


#[test]
fn every_line_of_the_lab_log_is_a_hit_the_contract_accepts_or_an_own_line() -> TestResult {
    let lines = MIXED.lines().map(parse_canary_line).collect::<Result<Vec<_>, _>>()?;
    let events = lines
        .iter()
        .filter_map(|line| match line {
            CanaryLine::Hit(record) => Some(record),
            CanaryLine::NotAHit => None,
        })
        .map(|record| Ok(hit_event_line(record, CANARY, 0, now()?)?))
        .collect::<Result<Vec<String>, Box<dyn Error>>>()?;
    assert_eq!((events.len(), lines.len() - events.len()), (MIXED_HITS, MIXED_OWN_LINES));
    events.iter().try_for_each(|event| -> TestResult {
        let read = check_collector_line(CollectorKind::Canary, event.as_bytes())?;
        assert_eq!(serde_json::to_value(read)?, serde_json::from_str::<Value>(event)?);
        assert!(event.bytes().all(|byte| (b' '..=b'~').contains(&byte)), "{event}");
        Ok(())
    })
}


#[test]
fn a_summary_line_carries_the_five_counters_each_under_its_own_label() -> TestResult {
    let counts = CanaryCounts {
        suppressed: 1,
        skipped: 0,
        oversize: u64::MAX,
        capped: REPEATS,
        missed: NOW_SECONDS.unsigned_abs(),
    };
    assert_eq!(
        summary_event_line(counts, CANARY, now()?)?,
        concat!(
            r#"{"@timestamp":"2027-01-15T08:00:00Z","ecs":{"version":"8.11"},"#,
            r#""event":{"kind":"event","category":["network"],"type":["info"],"action":"canary_summary","#,
            r#""dataset":"collector.canary_summary","module":"collector"},"destination":{"ip":"10.0.0.5"},"#,
            r#""labels":{"canary_capped":"7","canary_missed":"1800000000","canary_oversize":"18446744073709551615","#,
            r#""canary_skipped":"0","canary_suppressed":"1"}}"#
        )
    );
    Ok(())
}


#[test]
fn only_a_line_over_the_line_limit_is_oversize() -> TestResult {
    let empty = peer_line(SSH_LOGIN, &json!({"USERNAME": ""}));
    let longest = peer_line(SSH_LOGIN, &json!({"USERNAME": "u".repeat(CANARY_MAX_LINE_BYTES - empty.len())}));
    assert_eq!(longest.len(), CANARY_MAX_LINE_BYTES);
    let username = record_of(&longest)?.username.ok_or("no username")?;
    assert_eq!(username.len(), MAX_VISIBLE_CHARS);
    assert_refused(
        &[format!("{longest} "), "[".repeat(TEN_MIB), "u".repeat(TEN_MIB)],
        &CanaryLineError::Oversize,
    );
    Ok(())
}


#[test]
fn depth_containers_and_elements_are_refused_one_past_their_limit() -> TestResult {
    let with_items = |count: usize| peer_line(SNMP_REQUEST, &json!({"REQUESTS": vec![0; count]}));
    let with_arrays = |count: usize| peer_line(SNMP_REQUEST, &json!({"REQUESTS": vec![json!([]); count]}));
    record_of(&with_items(MOST_ITEMS_OF_ONE_LINE))?;
    record_of(&with_arrays(MOST_ARRAYS_OF_ONE_LINE))?;
    record_of(&peer_line(SNMP_REQUEST, &json!({"a": [[]], "b": [[]]})))?;
    assert_refused(
        &[
            with_items(MOST_ITEMS_OF_ONE_LINE + 1),
            with_arrays(MOST_ARRAYS_OF_ONE_LINE + 1),
            peer_line(SNMP_REQUEST, &json!({"a": [[[]]]})),
            "[".repeat(HOSTILE_NESTING),
            "[".repeat(NESTED_ARRAYS),
            "[],".repeat(NESTED_ARRAYS),
        ],
        &CanaryLineError::Shape,
    );
    Ok(())
}


#[test]
fn structure_inside_a_string_is_text_and_an_escaped_quote_does_not_end_it() -> TestResult {
    let hostile = format!("\"{}\\", "{[,".repeat(MOST_ITEMS_OF_ONE_LINE));
    let record = record_of(&peer_line(SSH_LOGIN, &json!({"USERNAME": hostile, "PASSWORD": "p"})))?;
    assert_eq!(record.credential.as_deref(), Some("p"));
    assert_eq!(check_shape(r#"{"a":"\\"}}}}"#), Ok(()));
    assert_eq!(check_shape(r#""\\"[[[[["#), Err(CanaryLineError::Shape));
    assert_eq!(check_shape(r#""\"[[[[["#), Ok(()));
    assert_eq!(check_shape(r#"\"[[[[["#), Ok(()));
    assert_eq!(check_shape("]]]][[[["), Ok(()));
    Ok(())
}


#[test]
fn a_flood_of_lines_gives_one_result_each() -> TestResult {
    let results = (0..FLOOD)
        .map(|i| event_of(&peer_line(SSH_LOGIN, &json!({"USERNAME": format!("user-{i}"), "PASSWORD": "p"}))))
        .collect::<Result<BTreeSet<_>, _>>()?;
    assert_eq!(results.len(), FLOOD);
    Ok(())
}


#[test]
fn a_login_as_long_as_the_lab_one_is_cut_to_the_visible_limit() -> TestResult {
    let line = peer_line(
        HTTP_LOGIN,
        &json!({"USERNAME": "u".repeat(LONG_FIELD), "PASSWORD": "\u{1b}".repeat(LONG_FIELD / TINY), "PATH": "/"}),
    );
    let record = record_of(&line)?;
    let username = record.username.clone().ok_or("no username")?;
    let credential = record.credential.clone().ok_or("no credential")?;
    assert_eq!(
        username,
        format!("{}[+69890 bytes cut]", "u".repeat(username.len() - "[+69890 bytes cut]".len()))
    );
    assert_eq!(username.len(), MAX_VISIBLE_CHARS);
    assert!(credential.starts_with("\\x1b\\x1b") && credential.ends_with(" bytes cut]") && credential.len() <= MAX_VISIBLE_CHARS);
    hit_event_line(&record, CANARY, u64::MAX, now()?)?;
    Ok(())
}


#[test]
fn hostile_text_reaches_the_event_in_its_visible_form_only() -> TestResult {
    let line = peer_line(
        HTTP_LOGIN,
        &json!({"USERNAME": "a\u{1b}[31m\u{0}\u{7}\r\n\u{7f}", "PASSWORD": "\\x1b\u{e9}\u{202e}\u{3164}", "PATH": "/\u{200b}\u{9b}"}),
    );
    let record = record_of(&line)?;
    assert_eq!(record.username.as_deref(), Some(r"a\x1b[31m\x00\x07\x0d\x0a\x7f"));
    assert_eq!(record.credential.as_deref(), Some(r"\x5cx1b\xc3\xa9\xe2\x80\xae\xe3\x85\xa4"));
    assert_eq!(record.detail.as_deref(), Some(r"/\xe2\x80\x8b\xc2\x9b"));
    let event = hit_event_line(&record, CANARY, 0, now()?)?;
    assert!(event.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
    Ok(())
}


#[test]
fn a_value_that_is_not_a_string_is_skipped_when_null_and_shown_as_json_otherwise() -> TestResult {
    let record = record_of(&peer_line(
        HTTP_LOGIN,
        &json!({"USERNAME": null, "PASSWORD": REPEATS, "PATH": ["\u{1b}", true]}),
    ))?;
    assert_eq!(record.username, None);
    assert_eq!(record.credential.as_deref(), Some("7"));
    assert_eq!(record.detail.as_deref(), Some(r#"["\x5cu001b",true]"#));
    [
        json!({}),
        json!({"REQUESTS": []}),
        json!({"REQUESTS": "1.3"}),
        json!({"REQUESTS": [null]}),
    ]
    .iter()
    .try_for_each(|logdata| -> TestResult {
        assert_eq!(record_of(&peer_line(SNMP_REQUEST, logdata))?.detail, None);
        Ok(())
    })
}


#[test]
fn a_redis_password_given_as_an_argument_is_a_credential_and_never_a_detail() -> TestResult {
    let expected = [
        (Some("user"), Some("password"), Some("HELLO 3 AUTH")),
        (Some("user2"), Some("password2"), Some("hello 3 auth")),
        (Some("u"), Some("p"), Some("HELLO 3 AUTH SETNAME c")),
        (Some("u"), Some("p"), Some("HELLO 3 SETNAME c AUTH")),
        (None, Some("newpass"), Some("CONFIG SET requirepass")),
        (None, Some("newpass2"), Some("config set RequirePass")),
        (None, None, Some("CONFIG GET requirepass")),
        (Some("averylongusername-01234"), None, Some("HELLO 3 AUTH")),
        (Some("u"), Some("a b"), Some("HELLO 3 AUTH")),
        (None, Some("user pw"), None),
        (None, None, Some(" ")),
        (None, None, Some("HELLO 3")),
    ];
    let read = REDIS_SECRETS.lines().map(record_of).collect::<Result<Vec<_>, _>>()?;
    let labels = read
        .iter()
        .map(|record| (record.username.as_deref(), record.credential.as_deref(), record.detail.as_deref()))
        .collect::<Vec<_>>();
    assert_eq!(labels, expected);
    Ok(())
}


#[test]
fn a_redis_command_line_is_cut_into_user_password_and_rest() -> TestResult {
    let cases = [
        (
            "HELLO 3 AUTH u  SETNAME c",
            (Some("u"), Some(""), Some("HELLO 3 AUTH"), Some("SETNAME c")),
        ),
        (
            "HELLO 3 AUTH u p SETNAME c d",
            (Some("u"), Some("p SETNAME c d"), Some("HELLO 3 AUTH"), None),
        ),
        ("HELLO 3 AUTH u p q r", (Some("u"), Some("p q r"), Some("HELLO 3 AUTH"), None)),
        (
            "HELLO 3 aUtH u p setname c",
            (Some("u"), Some("p"), Some("HELLO 3 aUtH"), Some("setname c")),
        ),
        ("HELLO 3 AUTH", (None, None, Some("HELLO 3 AUTH"), None)),
        ("HELLO 3 AUTHOR u p", (None, None, Some("HELLO 3 AUTHOR u p"), None)),
        ("HELLOS AUTH u p", (None, None, Some("HELLOS AUTH u p"), None)),
        (
            "CONFIG SET maxmemory 1 REQUIREPASS a b",
            (None, Some("a b"), Some("CONFIG SET maxmemory 1 REQUIREPASS"), None),
        ),
        ("CONFIG SET requirepass", (None, None, Some("CONFIG SET requirepass"), None)),
        ("CONFIG SET requirepass ", (None, Some(""), Some("CONFIG SET requirepass"), None)),
        ("GET requirepass x", (None, None, Some("GET requirepass x"), None)),
        ("ECHO AUTH u p", (None, None, Some("ECHO AUTH u p"), None)),
        ("\u{e9}\u{e9}\u{e9} AUTH u", (None, None, Some("\u{e9}\u{e9}\u{e9} AUTH u"), None)),
        ("AUTHX p", (None, None, Some("AUTHX p"), None)),
    ];
    cases.into_iter().for_each(|(text, (user, secret, command, client))| {
        assert_eq!(
            redis_parts(text),
            RedisParts {
                user,
                secret,
                command,
                client
            },
            "{text}"
        );
    });
    Ok(())
}


#[test]
fn one_datagram_with_every_request_it_can_hold_is_a_hit_with_its_source() -> TestResult {
    let lines = SNMP_MOST.lines().collect::<Vec<_>>();
    assert_eq!(lines.iter().map(|line| line.matches(',').count()).max(), Some(MOST_COMMAS_OF_A_DATAGRAM));
    lines.iter().zip(LAB_REQUESTS).try_for_each(|(line, requests)| -> TestResult {
        let read = serde_json::from_str::<Value>(line)?;
        assert_eq!(read.pointer("/logdata/REQUESTS").and_then(Value::as_array).map(Vec::len), Some(requests));
        let record = record_of(line)?;
        assert_eq!((record.source, record.service), ("10.99.0.2".parse::<IpAddr>()?, "snmp"));
        assert!(record.credential.is_some());
        Ok(())
    })
}


#[test]
fn a_redis_command_without_arguments_or_name_stays_a_hit() -> TestResult {
    let fields = |logdata: Value| -> Result<(Option<String>, Option<String>), Box<dyn Error>> {
        let record = record_of(&peer_line(REDIS_COMMAND, &logdata))?;
        Ok((record.credential, record.detail))
    };
    assert_eq!(fields(json!({"CMD": "PING"}))?, (None, Some("PING".to_owned())));
    assert_eq!(fields(json!({"CMD": "AUTH"}))?, (None, None));
    assert_eq!(fields(json!({"CMD": "aUtH", "ARGS": ""}))?, (Some(String::new()), None));
    assert_eq!(fields(json!({"ARGS": "x"}))?, (None, None));
    Ok(())
}


#[test]
fn a_line_that_is_not_the_log_object_is_refused_with_its_category_only() -> TestResult {
    let whole = SSH.lines().next_back().ok_or("no line")?;
    (0..whole.len()).try_for_each(|length| -> TestResult {
        let prefix = whole.get(..length).ok_or("no prefix")?;
        assert_eq!(parse_canary_line(prefix), Err(CanaryLineError::NotJson(Category::Eof)));
        Ok(())
    })?;
    assert_refused(
        &[
            r#"{"src_host":"10.0.0.9","src_port":1,"dst_port":22,"logtype":4002,"logdata":{"USERNAME":"\ud800"}}"#.to_owned(),
            "plain text".to_owned(),
            format!("{whole}{whole}"),
        ],
        &CanaryLineError::NotJson(Category::Syntax),
    );
    assert_refused(
        &[
            r#"{"src_host":"10.0.0.9","src_host":"10.0.0.1","src_port":1,"dst_port":22,"logtype":4002,"logdata":{}}"#.to_owned(),
            r#"{"src_port":1,"dst_port":22,"logtype":4002,"logdata":{"src_host":"10.0.0.1"}}"#.to_owned(),
            r#"{"src_host":null,"src_port":1,"dst_port":22,"logtype":4002,"logdata":{}}"#.to_owned(),
            r#"{"src_host":"10.0.0.9","src_port":1.5,"dst_port":22,"logtype":4002,"logdata":{}}"#.to_owned(),
            r#"{"src_host":"10.0.0.9","src_port":1,"dst_port":22,"logtype":4002,"logdata":"text"}"#.to_owned(),
            r#"{"src_host":"10.0.0.9","src_port":99999999999999999999,"dst_port":22,"logtype":4002,"logdata":{}}"#.to_owned(),
        ],
        &CanaryLineError::NotJson(Category::Data),
    );
    Ok(())
}


#[test]
fn the_peer_is_read_from_the_top_level_only() -> TestResult {
    let forged = [
        json!({"src_host": "10.0.0.1", "src_port": 1, "USERNAME": "u"}),
        json!({"USERNAME": {"src_host": "10.0.0.1"}, "a": {"src_host": "10.0.0.1"}}),
        json!({"USERNAME": "\",\"src_host\":\"10.0.0.1"}),
        json!({"USERNAME": "\\\",\"src_host\":\"10.0.0.1\",\"x\":\""}),
    ];
    forged.iter().try_for_each(|logdata| -> TestResult {
        let record = record_of(&peer_line(SSH_LOGIN, logdata))?;
        assert_eq!(record.source, "10.0.0.9".parse::<IpAddr>()?);
        assert_eq!(i64::from(record.source_port), PEER_PORT);
        Ok(())
    })
}


#[test]
fn any_address_is_a_hit_in_its_canonical_form_and_any_other_text_is_refused() -> TestResult {
    [
        ("10.0.0.5", "10.0.0.5"),
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "0.0.0.0"),
        ("::ffff:10.0.0.9", "10.0.0.9"),
        ("::1", "::1"),
        ("::10.0.0.9", "::a00:9"),
        ("2001:0DB8:0:0::1", "2001:db8::1"),
    ]
    .into_iter()
    .try_for_each(|(written, canonical)| -> TestResult {
        let event = event_of(&log_line(written, PEER_PORT, SSH_PORT, SSH_LOGIN, &json!({})))?;
        assert!(event.contains(&format!(r#""source":{{"ip":"{canonical}","port":40000}}"#)), "{event}");
        Ok(())
    })?;
    let refused = [
        "10.0.0.9 ",
        " ",
        "\u{1b}[2J",
        "fe80::1%eth0",
        "10.0.0.09",
        "10.0.0.9:22",
        "localhost",
        "\u{0}",
    ]
    .map(|text| log_line(text, PEER_PORT, SSH_PORT, SSH_LOGIN, &json!({})));
    assert_refused(&refused, &CanaryLineError::BadAddress);
    Ok(())
}


#[test]
fn a_hit_with_a_port_or_logtype_out_of_range_is_refused_and_counted() -> TestResult {
    let bad_ports = [-1, 0, PAST_LAST_PORT, i64::MIN, i64::MAX];
    let lines = bad_ports
        .into_iter()
        .flat_map(|port| {
            [
                log_line("10.0.0.9", port, SSH_PORT, SSH_LOGIN, &json!({})),
                log_line("10.0.0.9", PEER_PORT, port, SSH_LOGIN, &json!({})),
            ]
        })
        .collect::<Vec<_>>();
    assert_refused(&lines, &CanaryLineError::BadPort);
    assert_refused(
        &[0, -1, LAST_LOGTYPE + 1, i64::MIN, i64::MAX].map(|logtype| peer_line(logtype, &json!({}))),
        &CanaryLineError::BadLogtype,
    );
    let edges = record_of(&log_line("10.0.0.9", 1, LAST_PORT, SSH_LOGIN, &json!({})))?;
    assert_eq!((i64::from(edges.source_port), i64::from(edges.destination_port)), (1, LAST_PORT));
    Ok(())
}


#[test]
fn only_the_listed_keys_of_a_service_reach_its_event() -> TestResult {
    let keys = [
        "ARGS",
        "AppName",
        "CMD",
        "COMMUNITY_STRING",
        "CltIntName",
        "Database",
        "ERROR",
        "HOST",
        "HOSTNAME",
        "HostName",
        "LOCALVERSION",
        "Language",
        "PASSWORD",
        "PATH",
        "REMOTEVERSION",
        "REPO",
        "REQUESTS",
        "SESSION",
        "SKIN",
        "ServerName",
        "USERAGENT",
        "USERNAME",
        "UserName",
        "VNC Client Response",
        "VNC Password",
        "VNC Server Challenge",
        "msg",
    ];
    let all_keys = |auth: bool| -> Value {
        keys.iter()
            .map(|key| match *key {
                "REQUESTS" => ("REQUESTS".to_owned(), json!(["<REQUESTS>", "<second>"])),
                "CMD" if auth => ("CMD".to_owned(), json!("AUTH")),
                name => (name.to_owned(), json!(format!("<{name}>"))),
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    };
    let reached = |logtype: i64, auth: bool| -> Result<Vec<&str>, Box<dyn Error>> {
        let event = event_of(
            &peer_line(logtype, &all_keys(auth))
                .replace("172.17.0.2", "<dst_host>")
                .replace(r#""n""#, r#""<node_id>""#),
        )?;
        assert_eq!(event.matches('<').count(), event.matches('>').count());
        assert!(
            !event.contains("<second>") && !event.contains("<dst_host>") && !event.contains("<node_id>"),
            "{event}"
        );
        Ok(keys.into_iter().filter(|key| event.contains(&format!("<{key}>"))).collect())
    };
    SERVICES.iter().try_for_each(|(first, last, service, listed)| -> TestResult {
        (*first..=*last).try_for_each(|logtype| -> TestResult {
            assert_eq!(service_row(u32::try_from(logtype)?).service, *service);
            assert_eq!(reached(logtype, false)?, listed.to_vec(), "{logtype}");
            Ok(())
        })?;
        let outside = [first - 1, last + 1].map(|logtype| (logtype, service));
        outside.into_iter().try_for_each(|(logtype, inside)| -> TestResult {
            assert_ne!(service_row(u32::try_from(logtype)?).service, *inside);
            Ok(())
        })
    })?;
    assert_eq!(reached(REDIS_COMMAND, true)?, vec!["ARGS"]);
    assert_eq!(reached(UNKNOWN_LOGTYPE, false)?, Vec::<&str>::new());
    Ok(())
}


#[test]
fn a_record_the_contract_refuses_is_never_a_line() -> TestResult {
    let good = record_of(&peer_line(SSH_LOGIN, &json!({"USERNAME": "u"})))?;
    let mutated = [
        CanaryRecord {
            service: "gopher",
            ..good.clone()
        },
        CanaryRecord {
            source_port: 0,
            ..good.clone()
        },
        CanaryRecord {
            destination_port: 0,
            ..good.clone()
        },
        CanaryRecord {
            username: Some("\u{1b}".to_owned()),
            ..good.clone()
        },
        CanaryRecord {
            credential: Some("c".repeat(MAX_VISIBLE_CHARS + 1)),
            ..good.clone()
        },
        CanaryRecord {
            source: Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
            ..good.clone()
        },
    ];
    let at = now()?;
    mutated.iter().for_each(|record| {
        assert_eq!(
            hit_event_line(record, CANARY, 0, at),
            Err(CanaryLineError::Contract(CollectorLineError::FieldNotAllowed)),
            "{record:?}"
        );
    });
    let unwritable = OffsetDateTime::from_unix_timestamp(YEAR_BEFORE_ZERO_SECONDS)?;
    assert_eq!(hit_event_line(&good, CANARY, 0, unwritable), Err(CanaryLineError::Encode));
    assert_eq!(
        summary_event_line(CanaryCounts::default(), CANARY, unwritable),
        Err(CanaryLineError::Encode)
    );
    Ok(())
}


#[test]
fn no_refusal_repeats_a_byte_of_the_line() -> TestResult {
    let lines = [
        log_line("zqmarker", PEER_PORT, SSH_PORT, SSH_LOGIN, &json!({"zqmarker": "zqmarker"})),
        log_line("10.0.0.9", -1, SSH_PORT, SSH_LOGIN, &json!({"USERNAME": "zqmarker"})),
        log_line("10.0.0.9", PEER_PORT, SSH_PORT, 0, &json!({"USERNAME": "zqmarker"})),
        r#"{"src_host":"10.0.0.9","src_port":"zqmarker","dst_port":22,"logtype":4002,"logdata":{}}"#.to_owned(),
        r#"{"src_host":"10.0.0.9","src_host":"zqmarker"}"#.to_owned(),
        "zqmarker".to_owned(),
        format!("zqmarker{}", "[".repeat(NESTED_ARRAYS)),
        "zqmarker".repeat(CANARY_MAX_LINE_BYTES),
    ];
    let texts = lines
        .iter()
        .map(|line| parse_canary_line(line).err().ok_or("accepted"))
        .collect::<Result<Vec<_>, _>>()?;
    texts.iter().for_each(|error| {
        assert!(!format!("{error} {error:?}").contains("zqmarker"));
        assert!(error.source().is_none());
    });
    assert_eq!(
        texts.first().map(ToString::to_string).as_deref(),
        Some("the canary line holds a source that is not an address")
    );
    Ok(())
}


#[test]
fn visible_text_is_cut_on_whole_units_with_the_marker_inside_the_limit() -> TestResult {
    let visible = |bytes: &[u8]| visible_bytes(bytes, MAX_VISIBLE_CHARS);
    assert_eq!(visible(b""), "");
    assert_eq!(visible(b" ~\\\x1f\x7f\xff"), r" ~\x5c\x1f\x7f\xff");
    assert_ne!(visible(b"\\x1b"), visible(b"\x1b"));
    let limit = "a".repeat(MAX_VISIBLE_CHARS);
    assert_eq!(visible(limit.as_bytes()), limit);
    assert_eq!(
        visible(format!("{limit}a").as_bytes()),
        format!("{}[+16 bytes cut]", "a".repeat(KEPT_OF_129))
    );
    assert_eq!(
        visible(&vec![b'a'; CANARY_MAX_LINE_BYTES]),
        format!("{}[+262035 bytes cut]", "a".repeat(KEPT_OF_THE_LONGEST))
    );
    assert_eq!(visible(&[0; TOO_MANY_ESCAPES - 1]), "\\x00".repeat(TOO_MANY_ESCAPES - 1));
    assert_eq!(visible(&[0; TOO_MANY_ESCAPES]), format!("{}[+5 bytes cut]", "\\x00".repeat(KEPT_ESCAPES)));
    let one_digit_left = "a".repeat(KEPT_WITH_NINE_LEFT);
    assert_eq!(
        visible(format!("{one_digit_left}{}", "\0".repeat(NINE)).as_bytes()),
        format!("{one_digit_left}[+9 bytes cut]")
    );
    assert_eq!(visible_bytes(b"abc\x1b", TINY), "[+4");
    Ok(())
}


proptest! {
    #[test]
    fn visible_text_is_printable_bounded_and_decodes_to_the_start_of_the_input(bytes in proptest::collection::vec(any::<u8>(), 0..FUZZ_BYTES)) {
        let visible = visible_bytes(&bytes, MAX_VISIBLE_CHARS);
        prop_assert!(visible.len() <= MAX_VISIBLE_CHARS);
        prop_assert!(visible.bytes().all(|byte| (b' '..=b'~').contains(&byte)));
        let whole = decoded(&visible).ok().filter(|read| *read == bytes).is_some();
        let cut = visible
            .rsplit_once("[+")
            .and_then(|(text, marker)| Some((decoded(text).ok()?, marker.strip_suffix(" bytes cut]")?.parse::<usize>().ok()?)))
            .is_some_and(|(kept, omitted)| bytes.starts_with(&kept) && kept.len() + omitted == bytes.len());
        prop_assert!(whole || cut, "{visible}");
    }

    #[test]
    fn any_text_in_every_field_gives_a_line_the_contract_accepts(name in ".{0,200}", secret in any::<String>(), logtype in 1..LAST_LOGTYPE) {
        let logdata = json!({"USERNAME": name, "UserName": name, "PASSWORD": secret, "ARGS": secret, "CMD": name, "PATH": secret, "REPO": name});
        let accepted = match parse_canary_line(&peer_line(logtype, &logdata)) {
            Ok(CanaryLine::Hit(record)) => now().is_ok_and(|at| hit_event_line(&record, CANARY, 0, at).is_ok()),
            Ok(CanaryLine::NotAHit) => (FIRST_OWN_LOGTYPE..=LAST_OWN_LOGTYPE).contains(&logtype),
            Err(_) => false,
        };
        prop_assert!(accepted);
    }
}
