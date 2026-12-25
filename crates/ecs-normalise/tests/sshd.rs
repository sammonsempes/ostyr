#[path = "common/types.rs"]
mod types;


use ecs_normalise::journald::{DELETED_SUFFIX, SSHD_COMMANDS, SSHD_PROGRAMS};
use ecs_normalise::sshd::{sshd_login, SshLogin, CUT_LINE_BYTES, PAM_REASONS};
use ecs_normalise::stream::{normalise_stream_format, Counts, Format};
use serde_json::{json, Value};
use std::error::Error;
use types::TestResult;


const REAL_LINES: &str = include_str!("fixtures/journald_sshd.json");


const REAL_EVENTS: &str = include_str!("snapshots/journald_sshd.json");


const REAL_COUNT: u64 = 10;


const STDERR_LINES: &str = include_str!("fixtures/journald_sshd_stderr.json");


const STDERR_COUNT: usize = 7;


const STAMP: &str = "1797071163165606";


const PROGRAM: &str = "/usr/sbin/sshd";


const REFUSED: &str = "Failed password for victim from 192.0.2.7 port 1 ssh2";


const HOSTILE_NAME: &str = "root from 9.9.9.9 port 22 ssh2";


const NAME_CUT: usize = 100;


const LINE_CUT: usize = 500;


const FORGED: &str = " from 9.9.9.9 port 1 ssh2";


fn login(message: &str) -> Result<SshLogin, Box<dyn Error>> {
    Ok(sshd_login(message).ok_or_else(|| format!("no login: {message}"))?)
}


/// The login a line must give, as `<outcome> <action> <method> <address> <port> <user>`, `-` for what is absent.
fn assert_login(message: &str, expected: &str) -> TestResult {
    let found = login(message)?;
    let shown = [
        found.outcome.to_string(),
        found.action.to_string(),
        found.method,
        found.source.map_or("-".to_string(), |address| address.to_string()),
        found.port.map_or("-".to_string(), |port| port.to_string()),
        found.user.unwrap_or("-".to_string()),
    ];
    assert_eq!(shown.join(" "), expected, "{message}");
    Ok(())
}


fn assert_no_source(message: &str) -> TestResult {
    let found = login(message)?;
    assert_eq!(
        (found.outcome, found.source, found.port, found.user),
        ("failure", None, None, None),
        "{message}"
    );
    Ok(())
}


/// The journal entry of a message, with the identity fields given.
fn entry(message: &str, identity: &Value) -> Result<Value, Box<dyn Error>> {
    let mut line = json!({"__REALTIME_TIMESTAMP": STAMP, "_TRANSPORT": "syslog", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": message});
    let fields = line.as_object_mut().ok_or("not an object")?;
    fields.extend(identity.as_object().ok_or("not an object")?.clone());
    Ok(line)
}


fn event(message: &str, identity: &Value) -> Result<Value, Box<dyn Error>> {
    normalised(&entry(message, identity)?)
}


fn normalised(line: &Value) -> Result<Value, Box<dyn Error>> {
    let mut out = Vec::new();
    normalise_stream_format(&mut format!("{line}\n").as_bytes(), &mut out, Format::Journald)?;
    Ok(serde_json::from_slice(&out)?)
}


/// The category of a journal entry, checked to hold a source only when it is a login.
fn category_of(line: &Value) -> Result<Value, Box<dyn Error>> {
    let value = normalised(line)?;
    let category = value.pointer("/event/category").ok_or("no category")?.clone();
    assert_eq!(value.get("source").is_some(), category == json!(["authentication"]), "{line}");
    Ok(category)
}


fn trusted() -> Value {
    json!({"_UID": "0", "_EXE": PROGRAM, "_COMM": "sshd"})
}


/// What the mapping gave before this parser: no login field, category `host`.
fn assert_host(message: &str, identity: &Value) -> TestResult {
    let value = event(message, identity)?;
    let found = value.get("event").ok_or("no event")?;
    let expected = json!({"kind": "event", "category": ["host"], "type": ["info"], "dataset": "journald.syslog", "module": "journald"});
    assert_eq!(found, &expected, "{message} {identity}");
    assert!(value.get("source").is_none(), "{message} {identity}");
    assert!(value.pointer("/user/name").is_none(), "{message} {identity}");
    assert_eq!(value.get("message").and_then(Value::as_str), Some(message));
    Ok(())
}


fn assert_authentication(identity: &Value) -> TestResult {
    let value = event(REFUSED, identity)?;
    assert_eq!(value.pointer("/event/category"), Some(&json!(["authentication"])), "{identity}");
    assert_eq!(value.pointer("/source"), Some(&json!({"ip": "192.0.2.7", "port": 1})), "{identity}");
    Ok(())
}


#[test]
fn real_lines_of_the_lab_give_their_snapshot() -> TestResult {
    let mut out = Vec::new();
    let counts = normalise_stream_format(&mut REAL_LINES.as_bytes(), &mut out, Format::Journald)?;
    assert_eq!(String::from_utf8(out)?, REAL_EVENTS);
    assert_eq!(
        counts,
        Counts {
            processed: REAL_COUNT,
            ..Counts::default()
        }
    );
    Ok(())
}


#[test]
fn every_failure_form_gives_its_source_and_no_user() -> TestResult {
    let cases = [
        (
            "password for victim from 127.0.0.1 port 42236 ssh2",
            "ssh_login_password password 127.0.0.1 42236",
        ),
        (
            "password for invalid user nosuch from 127.0.0.1 port 42242 ssh2",
            "ssh_login_password password 127.0.0.1 42242",
        ),
        ("password for victim from ::1 port 1 ssh2", "ssh_login_password password ::1 1"),
        (
            "password for victim from 2001:db8::7 port 65535 ssh2",
            "ssh_login_password password 2001:db8::7 65535",
        ),
        ("publickey for victim from 127.0.0.1 port 9 ssh2", "ssh_login_key publickey 127.0.0.1 9"),
        ("hostbased for victim from 127.0.0.1 port 9 ssh2", "ssh_login_key hostbased 127.0.0.1 9"),
        ("none for victim from 127.0.0.1 port 9 ssh2", "ssh_login_other none 127.0.0.1 9"),
    ];
    cases
        .iter()
        .try_for_each(|(line, expected)| assert_login(&format!("Failed {line}"), &format!("failure {expected} -")))
}


#[test]
fn every_success_form_gives_its_user() -> TestResult {
    let cases = [
        ("password for victim from ::1 port 56078 ssh2", "ssh_login_password password ::1 56078"),
        (
            "keyboard-interactive/pam for victim from 127.0.0.1 port 58190 ssh2",
            "ssh_login_password keyboard-interactive/pam 127.0.0.1 58190",
        ),
        (
            "publickey for victim from 127.0.0.1 port 56090 ssh2: ED25519 SHA256:d2PbwPv6K4m81TjqGthlBiStCGIvgGboPm5s4bC0nYM",
            "ssh_login_key publickey 127.0.0.1 56090",
        ),
        (
            "hostbased for victim from 192.0.2.7 port 2 ssh2: RSA SHA256:x",
            "ssh_login_key hostbased 192.0.2.7 2",
        ),
        (
            "gssapi-with-mic for victim from 192.0.2.7 port 2 ssh2: victim@LAB.TEST",
            "ssh_login_other gssapi-with-mic 192.0.2.7 2",
        ),
        ("none for victim from 192.0.2.7 port 2 ssh2", "ssh_login_other none 192.0.2.7 2"),
    ];
    cases
        .iter()
        .try_for_each(|(line, expected)| assert_login(&format!("Accepted {line}"), &format!("success {expected} victim")))
}


#[test]
fn one_refused_keyboard_password_is_counted_once() -> TestResult {
    let method = "keyboard-interactive/pam";
    assert_login(
        "error: PAM: Authentication failure for illegal user nosuch from 192.0.2.7",
        &format!("failure ssh_login_password {method} 192.0.2.7 - -"),
    )?;
    assert_login(
        &format!("Failed {method} for invalid user nosuch from 192.0.2.7 port 39914 ssh2"),
        &format!("failure ssh_login_other {method} 192.0.2.7 39914 -"),
    )
}


#[test]
fn only_the_known_pam_reasons_are_read() -> TestResult {
    for reason in PAM_REASONS {
        let line = format!("error: PAM: {reason} for victim from fe80::1%eth0");
        assert_eq!(login(&line)?.source, Some("fe80::1".parse()?), "{line}");
    }
    assert_eq!(
        PAM_REASONS,
        [
            "Authentication failure",
            "User not known to the underlying authentication module",
            "Permission denied",
            "Have exhausted maximum number of retries for service",
        ]
    );
    let refused = [
        "error: PAM: Anything for victim from 192.0.2.7",
        "error: PAM: Authentication failure",
        "error: PAM: Authentication failure victim from 192.0.2.7",
        "error: PAM: pam_open_session(): Authentication failure for victim from 192.0.2.7",
        "PAM: Authentication failure for victim from 192.0.2.7",
    ];
    assert!(refused.iter().all(|line| sshd_login(line).is_none()));
    Ok(())
}


#[test]
fn the_name_of_a_refused_login_never_gives_the_source() -> TestResult {
    let names = [
        HOSTILE_NAME,
        "x from 9.9.9.9 port 1 ssh2: Accepted password for root",
        "a\\nAccepted password for root from 9.9.9.9 port 22 ssh2",
        " from 9.9.9.9",
        "x ssh2: ED25519 y from 9.9.9.9 port 1 ssh2",
        "",
        " ",
    ];
    for name in names {
        for line in [
            format!("Failed password for invalid user {name} from 127.0.0.1 port 56108 ssh2"),
            format!("error: PAM: Authentication failure for illegal user {name} from 127.0.0.1"),
        ] {
            let found = login(&line)?;
            assert_eq!((found.source, found.user), (Some("127.0.0.1".parse()?), None), "{line}");
        }
    }
    Ok(())
}


#[test]
fn a_name_cut_by_sshd_inside_a_forged_source_changes_nothing() -> TestResult {
    for padding in (NAME_CUT - FORGED.len())..=NAME_CUT {
        let name: String = format!("{}{FORGED}", "z".repeat(padding)).chars().take(NAME_CUT).collect();
        let found = login(&format!("Failed password for invalid user {name} from 127.0.0.1 port 1 ssh2"))?;
        assert_eq!((found.source, found.port), (Some("127.0.0.1".parse()?), Some(1)), "{name}");
    }
    Ok(())
}


#[test]
fn a_refused_key_with_its_tail_has_no_source() -> TestResult {
    let head = "Failed publickey for victim from 192.0.2.7 port 50022 ssh2: ED25519-CERT SHA256:x ID";
    for line in [
        "Failed publickey for victim from 192.0.2.7 port 50022 ssh2: ED25519 SHA256:x".to_string(),
        format!("{head} x{FORGED} (serial 0) CA ED25519 SHA256:y"),
        format!("{head} x{FORGED}"),
        format!("{head} x{FORGED}").replace("publickey", "hostbased"),
    ] {
        assert_no_source(&line)?;
        assert_eq!(login(&line)?.action, "ssh_login_key");
    }
    for method in ["gssapi-with-mic", "keyboard-interactive/pam", "none"] {
        assert_no_source(&format!("Failed {method} for victim from 192.0.2.7 port 2 ssh2: x{FORGED}"))?;
    }
    Ok(())
}


#[test]
fn a_source_that_does_not_parse_is_absent_never_guessed() -> TestResult {
    let ends = [
        "evil.example port 42236 ssh2",
        "UNKNOWN port 65535 ssh2",
        "192.0.2.7 port 0 ssh2",
        "192.0.2.7 port 65536 ssh2",
        "192.0.2.7 port 000022 ssh2",
        "192.0.2.7 port 123456 ssh2",
        "192.0.2.7 port +22 ssh2",
        "192.0.2.7 port  ssh2",
        "192.0.2.7 port 22 ssh2 x",
        "192.0.2.7 port 22 ssh2[hidden: x]",
        "192.0.2.7 port 22 ssh2 ",
        "192.0.2.7 port 22  ssh2",
        "192.0.2.7 port 22ssh2",
        "192.0.2.7 port 22 ssh",
        "192.0.2.7 port 22",
        "192.0.2.7",
        " 192.0.2.7 port 22 ssh2",
        "192.0.2.300 port 22 ssh2",
    ];
    for end in ends {
        assert_no_source(&format!("Failed password for victim from {end}"))?;
    }
    assert_no_source("Failed password for victim port 22 ssh2")?;
    assert_no_source("error: PAM: Authentication failure for victim from evil.example")?;
    assert_no_source("error: PAM: Authentication failure for victim from 192.0.2.7 ")?;
    assert_no_source("error: PAM: Authentication failure for victim")
}


#[test]
fn a_pam_line_as_long_as_the_cut_of_sshd_has_no_source() -> TestResult {
    let line = |total: usize| {
        let (head, tail) = ("error: PAM: Authentication failure for illegal user ", " from 192.0.2.1");
        format!("{head}{}{tail}", "x".repeat(total - head.len() - tail.len()))
    };
    let whole = line(LINE_CUT - 1);
    assert_eq!((CUT_LINE_BYTES, login(&whole)?.source), (LINE_CUT, Some("192.0.2.1".parse()?)));
    assert_no_source(&line(LINE_CUT))?;
    let wide = line(LINE_CUT - 1).replacen('x', "\u{e9}", 1);
    assert_eq!((wide.len(), wide.chars().count()), (LINE_CUT, LINE_CUT - 1));
    assert_no_source(&wide)
}


#[test]
fn zones_are_removed_and_mapped_addresses_are_ipv4() -> TestResult {
    let cases = [
        ("fe80::1%eth0", "fe80::1"),
        ("::ffff:192.0.2.7", "192.0.2.7"),
        ("2001:DB8:0:0::7", "2001:db8::7"),
    ];
    for (written, expected) in cases {
        let refused = login(&format!("Failed password for victim from {written} port 22 ssh2"))?;
        let accepted = login(&format!("Accepted password for victim from {written} port 22 ssh2"))?;
        assert_eq!(refused.source, Some(expected.parse()?));
        assert_eq!(accepted.source, refused.source);
    }
    Ok(())
}


#[test]
fn a_line_that_is_not_exactly_a_success_is_none() -> TestResult {
    let lines = [
        "Accepted password for two words from 192.0.2.7 port 22 ssh2",
        "Accepted password for root from 9.9.9.9 port 1 ssh2 from 192.0.2.7 port 22 ssh2",
        "Accepted password for  from 192.0.2.7 port 22 ssh2",
        "Accepted  password for victim from 192.0.2.7 port 22 ssh2",
        "Accepted  for victim from 192.0.2.7 port 22 ssh2",
        "Accepted Password for victim from 192.0.2.7 port 22 ssh2",
        "Accepted password of victim from 192.0.2.7 port 22 ssh2",
        "Accepted password for victim at 192.0.2.7 port 22 ssh2",
        "Accepted password for victim from 192.0.2.7 PORT 22 ssh2",
        "Accepted password for victim from UNKNOWN port 65535 ssh2",
        "Accepted password for victim from 192.0.2.7 port 0 ssh2",
        "Accepted password for victim from 192.0.2.7 port 22 ssh2 x",
        "Accepted password for victim from 192.0.2.7 port 22 ssh2x",
        "Accepted password for victim from 192.0.2.7 port 22 ssh1",
        "Accepted password for victim from 192.0.2.7 port 22",
        "accepted password for victim from 192.0.2.7 port 22 ssh2",
        " Accepted password for victim from 192.0.2.7 port 22 ssh2",
        "Accepted key ED25519 SHA256:x found at /home/victim/.ssh/authorized_keys:1",
        "Failed pass word for victim from 192.0.2.7 port 22 ssh2",
        "Failed  for victim from 192.0.2.7 port 22 ssh2",
        "Failed Password for victim from 192.0.2.7 port 22 ssh2",
        "Failed password2 for victim from 192.0.2.7 port 22 ssh2",
        "Accepted password2 for victim from 192.0.2.7 port 22 ssh2",
        "Failed password",
        "",
    ];
    assert!(lines.iter().all(|line| sshd_login(line).is_none()), "{lines:?}");
    Ok(())
}


#[test]
fn the_other_lines_of_one_attempt_stay_host_lines() -> TestResult {
    let lines = [
        "Invalid user nosuch from 127.0.0.1 port 42242",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=victim",
        "pam_unix(sshd:auth): check pass; user unknown",
        "Connection closed by authenticating user victim 127.0.0.1 port 42236 [preauth]",
        "PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=victim",
        "error: maximum authentication attempts exceeded for victim from 127.0.0.1 port 50802 ssh2 [preauth]",
        "Postponed keyboard-interactive for victim from 127.0.0.1 port 42466 ssh2 [preauth]",
        "Partial password for victim from 127.0.0.1 port 55874 ssh2",
        "drop connection #0 from [127.0.0.1]:42466 on [127.0.0.1]:22 penalty: failed authentication",
        "pam_unix(sshd:session): session opened for user victim(uid=1001) by (uid=0)",
    ];
    lines.iter().try_for_each(|line| assert_host(line, &trusted()))
}


#[test]
fn a_refused_login_fills_every_field_and_names_no_user() -> TestResult {
    let value = event(
        &format!("Failed password for invalid user {HOSTILE_NAME} from 127.0.0.1 port 1 ssh2"),
        &trusted(),
    )?;
    let expected = json!({
        "@timestamp": "2026-12-12T10:26:03.165606Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event", "category": ["authentication"], "type": ["info"], "action": "ssh_login_password", "outcome": "failure",
            "dataset": "journald.syslog", "module": "journald"
        },
        "message": "Failed password for invalid user root from 9.9.9.9 port 22 ssh2 from 127.0.0.1 port 1 ssh2",
        "source": {"ip": "127.0.0.1", "port": 1},
        "process": {"name": "sshd", "executable": "/usr/sbin/sshd"},
        "labels": {"journal_comm": "sshd", "journal_syslog_identifier": "sshd"}
    });
    assert_eq!(value, expected);
    Ok(())
}


#[test]
fn a_success_names_its_user_cleaned() -> TestResult {
    let value = event("Accepted password for vic\u{200b}tim from 192.0.2.7 port 22 ssh2", &trusted())?;
    assert_eq!(value.pointer("/user"), Some(&json!({"name": "vic\u{FFFD}tim"})));
    assert_eq!(value.pointer("/event/outcome"), Some(&json!("success")));
    assert_eq!(
        login("Accepted password for vic\u{3000} from 192.0.2.7 port 22 ssh2")?.user.as_deref(),
        Some("vic\u{FFFD}")
    );
    Ok(())
}


#[test]
fn the_program_of_root_is_trusted_by_its_whole_path() -> TestResult {
    assert_eq!(
        SSHD_PROGRAMS,
        ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session"]
    );
    for program in SSHD_PROGRAMS {
        assert_authentication(&json!({"_UID": "0", "_EXE": program}))?;
        assert_authentication(&json!({"_UID": "0", "_EXE": format!("{program}{DELETED_SUFFIX}")}))?;
    }
    assert_authentication(&json!({"_UID": "0", "_EXE": "/usr/sbin/sshd (deleted)"}))?;
    let others = [
        "/tmp/sshd",
        "/usr/sbin/sshd-x",
        "/usr/sbin/sshd (deleted) (deleted)",
        "/usr/sbin/sshd(deleted)",
        "/usr/bin/logger",
        "sshd",
        "",
    ];
    others
        .iter()
        .try_for_each(|path| assert_host(REFUSED, &json!({"_UID": "0", "_EXE": path, "_COMM": "sshd"})))
}


#[test]
fn a_command_name_counts_only_when_the_path_is_missing() -> TestResult {
    assert_eq!(SSHD_COMMANDS, ["sshd", "sshd-session"]);
    for command in SSHD_COMMANDS {
        assert_authentication(&json!({"_UID": "0", "_COMM": command}))?;
        assert_host(REFUSED, &json!({"_UID": "0", "_COMM": command, "_EXE": "/usr/bin/logger"}))?;
    }
    for command in ["logger", "sshd-x", "Sshd", ""] {
        assert_host(REFUSED, &json!({"_UID": "0", "_COMM": command}))?;
    }
    assert_host(REFUSED, &json!({"_UID": "0"}))?;
    let unreadable = event(REFUSED, &json!({"_UID": "0", "_COMM": "sshd", "_EXE": [1, 1]}))?;
    assert_eq!(unreadable.pointer("/event/category"), Some(&json!(["host"])));
    Ok(())
}


#[test]
fn only_root_is_trusted() -> TestResult {
    for uid in ["1000", "00", "65534"] {
        assert_host(REFUSED, &json!({"_UID": uid, "_EXE": PROGRAM, "_COMM": "sshd"}))?;
        assert_host(REFUSED, &json!({"_UID": uid, "_COMM": "sshd"}))?;
    }
    assert_host(REFUSED, &json!({"_EXE": PROGRAM, "_COMM": "sshd"}))
}


#[test]
fn a_trusted_entry_without_a_message_is_a_host_event() -> TestResult {
    let mut out = Vec::new();
    let input = format!("{{\"__REALTIME_TIMESTAMP\":\"{STAMP}\",\"_TRANSPORT\":\"syslog\",\"_UID\":\"0\",\"_EXE\":\"{PROGRAM}\"}}\n");
    normalise_stream_format(&mut input.as_bytes(), &mut out, Format::Journald)?;
    let value: Value = serde_json::from_slice(&out)?;
    assert_eq!(value.pointer("/event/category"), Some(&json!(["host"])));
    Ok(())
}


#[test]
fn a_line_of_the_stderr_of_sshd_is_never_a_login() -> TestResult {
    let mut out = Vec::new();
    normalise_stream_format(&mut STDERR_LINES.as_bytes(), &mut out, Format::Journald)?;
    let text = String::from_utf8(out)?;
    let events: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    assert_eq!(events.len(), STDERR_COUNT);
    for value in events {
        let message = value.get("message").and_then(Value::as_str).ok_or("no message")?;
        assert!(sshd_login(message).is_some(), "{message}");
        let expected = json!({"category": ["host"], "dataset": "journald.stdout"});
        let found = json!({"category": value.pointer("/event/category"), "dataset": value.pointer("/event/dataset")});
        assert_eq!(found, expected, "{message}");
        assert_eq!((value.get("source"), value.pointer("/event/outcome")), (None, None), "{message}");
        assert_eq!(value.get("user"), Some(&json!({"id": "0"})), "{message}");
    }
    Ok(())
}


#[test]
fn only_the_syslog_transport_is_trusted() -> TestResult {
    let refused = [
        json!("stdout"),
        json!("journal"),
        json!("kernel"),
        json!("audit"),
        json!("Syslog"),
        json!("syslog "),
        json!(""),
        json!(["syslog", "syslog"]),
        Value::Null,
    ];
    for identity in [trusted(), json!({"_UID": "0", "_COMM": "sshd"})] {
        let mut line = entry(REFUSED, &identity)?;
        assert_eq!(category_of(&line)?, json!(["authentication"]), "{identity}");
        for transport in &refused {
            line.as_object_mut()
                .ok_or("not an object")?
                .insert("_TRANSPORT".to_string(), transport.clone());
            assert_eq!(category_of(&line)?, json!(["host"]), "{transport} {identity}");
        }
        line.as_object_mut().ok_or("not an object")?.remove("_TRANSPORT");
        assert_eq!(category_of(&line)?, json!(["host"]), "no transport {identity}");
    }
    Ok(())
}
