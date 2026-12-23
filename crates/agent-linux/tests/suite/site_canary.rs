use crate::site_drain::{events_len, events_of, good, kea_line, pass, pass_once, passwd_text, put, redfish_line, rig, rig_with, spooled, Rig};
use crate::types::TestResult;
use agent_linux::site_drain::{SiteConfig, SiteMemory};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::symlink;


const AGENT_UID: u32 = 4242;


const FIFO_MODE: u32 = 0o600;


const TWO: usize = 2;


const LINES_PER_PASS: usize = 1_024;


const LARGEST_OUTBOX: u64 = 68_157_440;


const ONE_MIB: usize = 1_048_576;


const SOURCE_PORT: u16 = 34_490;


const SSH_PORT: u16 = 22;


pub fn hit_line() -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "@timestamp": "2026-12-22T10:00:00Z", "ecs": {"version": "8.11"},
            "event": {
                "kind": "event", "action": "canary_hit", "category": ["network"], "type": ["connection"],
                "dataset": "collector.canary_hit", "module": "collector"
            },
            "source": {"ip": "10.0.0.9", "port": SOURCE_PORT}, "destination": {"ip": "10.0.0.5", "port": SSH_PORT},
            "labels": {"canary_service": "ssh", "canary_logtype": "4002", "canary_repeats": "0", "canary_credential": "hunter2"}
        })
    )
}


pub fn summary_line() -> String {
    format!(
        "{}\n",
        serde_json::json!({
            "@timestamp": "2026-12-22T10:00:00Z", "ecs": {"version": "8.11"},
            "event": {
                "kind": "event", "action": "canary_summary", "category": ["network"], "type": ["info"],
                "dataset": "collector.canary_summary", "module": "collector"
            },
            "destination": {"ip": "10.0.0.5"},
            "labels": {
                "canary_suppressed": "3", "canary_skipped": "0", "canary_oversize": "0", "canary_capped": "0", "canary_missed": "0"
            }
        })
    )
}


/// One replacement in a good hit; an edit that changes nothing is an error, so a refusal test cannot pass on a good line.
pub fn edited(from: &str, to: &str) -> Result<String, Box<dyn std::error::Error>> {
    let line = hit_line();
    let changed = line.replacen(from, to, 1);
    if changed == line {
        Err("the edit changed nothing".into())
    } else {
        Ok(changed)
    }
}


pub fn canary_rig() -> Result<Rig, Box<dyn std::error::Error>> {
    let rig = rig()?;
    fs::write(&rig.env.config.passwd, passwd_text(&[("canary", rig.owner)]))?;
    Ok(rig)
}


#[test]
fn a_canary_hit_and_a_summary_are_spooled_with_the_canary_producer_and_nothing_else_changed() -> TestResult {
    let rig = canary_rig()?;
    put(&rig, "canary", &format!("{}{}", hit_line(), summary_line()))?;
    let logs = pass_once(&rig)?;
    let spool = spooled(&rig)?;
    assert_eq!(spool.len(), TWO);
    spool
        .iter()
        .zip([hit_line(), summary_line()])
        .try_for_each(|(line, sent)| -> TestResult {
            let mut stamped: serde_json::Value = serde_json::from_str(line)?;
            let labels = stamped.get_mut("labels").and_then(serde_json::Value::as_object_mut).ok_or("no labels")?;
            assert_eq!(labels.remove("ostyr_producer"), Some(serde_json::json!("site-collector/canary")));
            assert_eq!(stamped, serde_json::from_str::<serde_json::Value>(&sent)?);
            Ok(())
        })?;
    assert_eq!(events_len(&rig, "canary")?, 0);
    assert!(rig.dir.path().join("site-canary.cursor").exists());
    assert!(!logs.contains("refused"), "{logs}");
    Ok(())
}


#[test]
fn every_forged_canary_line_is_refused_alone_by_its_reason_and_never_logged() -> TestResult {
    let long = edited("hunter2", &"a".repeat(ONE_MIB))?;
    let cases = [
        (edited("\"kind\":\"event\"", "\"kind\":\"alert\"")?, "field_not_allowed"),
        (
            edited("\"source\":", "\"host\":{\"name\":\"forged-marker\"},\"source\":")?,
            "field_not_allowed",
        ),
        (
            edited("\"canary_service\"", "\"ostyr_producer\":\"forged-marker\",\"canary_service\"")?,
            "reserved_label",
        ),
        (edited("\"canary_service\"", "\"Forged-marker\":\"x\",\"canary_service\"")?, "label_key"),
        (edited("hunter2", "forged-marker\\u001b[2J")?, "field_not_allowed"),
        (edited("10.0.0.9", "\\u001b[2J")?, "field_not_allowed"),
        (edited("\"port\":34490", "\"port\":34490,\"bytes\":1")?, "field_not_allowed"),
        (edited("34490", "-1")?, "shape"),
        (long, "too_long"),
        (good("forged-marker"), "dataset_not_allowed"),
        (kea_line(""), "dataset_not_allowed"),
        (redfish_line(""), "dataset_not_allowed"),
    ];
    cases.iter().try_for_each(|(line, reason)| -> TestResult {
        let rig = canary_rig()?;
        put(&rig, "canary", &format!("{}{line}{}", summary_line(), hit_line()))?;
        let logs = pass_once(&rig)?;
        let expected = format!("{{\"{reason}\": 1}}");
        assert_eq!(spooled(&rig)?.len(), TWO, "{reason}");
        assert!(logs.contains(&expected) && logs.contains("canary"), "{expected} {logs}");
        assert!(logs.contains(&format!("first_offset={}", summary_line().len())), "{logs}");
        assert!(!logs.contains("orged-marker") && !logs.contains("hunter2"), "{logs}");
        Ok(())
    })
}


#[test]
fn a_canary_line_in_the_outbox_of_another_kind_is_refused() -> TestResult {
    ["syslog", "netflow", "snmp-trap", "kea", "redfish"]
        .iter()
        .try_for_each(|kind| -> TestResult {
            let rig = rig()?;
            fs::write(&rig.env.config.passwd, passwd_text(&[(kind, rig.owner)]))?;
            put(&rig, kind, &hit_line())?;
            let logs = pass_once(&rig)?;
            assert!(logs.contains("{\"dataset_not_allowed\": 1}"), "{kind} {logs}");
            assert!(spooled(&rig)?.is_empty());
            Ok(())
        })
}


#[test]
fn a_canary_account_sharing_its_uid_is_refused_with_the_other_kind_and_alone_for_root_and_the_agent() -> TestResult {
    ["syslog", "netflow", "snmp-trap", "kea", "redfish"]
        .iter()
        .try_for_each(|other| -> TestResult {
            let rig = rig()?;
            fs::write(&rig.env.config.passwd, passwd_text(&[(other, rig.owner), ("canary", rig.owner)]))?;
            put(&rig, "canary", &hit_line())?;
            let logs = pass_once(&rig)?;
            assert_eq!(logs.matches("uid_shared").count(), TWO, "{logs}");
            assert!(spooled(&rig)?.is_empty());
            Ok(())
        })?;
    let agent = rig()?;
    fs::write(&agent.env.config.passwd, passwd_text(&[("canary", AGENT_UID)]))?;
    assert!(pass_once(&agent)?.contains("uid_agent"));
    let root = rig_with(|config| SiteConfig { reserved_uid: 0, ..config })?;
    fs::write(&root.env.config.passwd, passwd_text(&[("canary", 0)]))?;
    put(&root, "canary", &hit_line())?;
    assert!(pass_once(&root)?.contains("uid_reserved"));
    assert!(spooled(&root)?.is_empty());
    Ok(())
}


#[test]
fn a_canary_outbox_that_is_a_symlink_a_hard_link_or_a_fifo_is_refused_by_its_word() -> TestResult {
    let rig = canary_rig()?;
    let events = events_of(rig.dir.path(), "canary");
    let target = rig.dir.path().join("target");
    fs::write(&target, hit_line())?;
    symlink(&target, &events)?;
    let linked = pass_once(&rig)?;
    assert!(linked.contains("fault=\"symlink\""), "{linked}");
    fs::remove_file(&events)?;
    fs::hard_link(&target, &events)?;
    let hard = pass_once(&rig)?;
    assert!(hard.contains("fault=\"hard_link\""), "{hard}");
    fs::remove_file(&events)?;
    mknodat(CWD, &events, FileType::Fifo, Mode::from_raw_mode(FIFO_MODE), 0)?;
    let fifo = pass_once(&rig)?;
    assert!(fifo.contains("fault=\"not_regular\""), "{fifo}");
    assert!(spooled(&rig)?.is_empty());
    assert_eq!(fs::read_to_string(&target)?, hit_line());
    Ok(())
}


#[test]
fn a_canary_flood_is_read_1024_lines_a_pass_and_resumes_where_it_stopped() -> TestResult {
    let rig = canary_rig()?;
    put(&rig, "canary", &hit_line().repeat(LINES_PER_PASS + 1))?;
    let (memory, _logs) = pass(&rig, SiteMemory::default())?;
    assert_eq!(spooled(&rig)?.len(), LINES_PER_PASS);
    pass(&rig, memory)?;
    assert_eq!(spooled(&rig)?.len(), LINES_PER_PASS + 1);
    assert_eq!(events_len(&rig, "canary")?, 0);
    Ok(())
}


#[test]
fn a_canary_outbox_one_byte_over_65_mebibytes_is_dropped_by_name() -> TestResult {
    let rig = canary_rig()?;
    let events = events_of(rig.dir.path(), "canary");
    let resize = |length: u64| OpenOptions::new().write(true).create(true).truncate(false).open(&events)?.set_len(length);
    resize(LARGEST_OUTBOX + 1)?;
    assert!(pass_once(&rig)?.contains("{\"outbox_over_cap\": 1}"));
    assert_eq!(events_len(&rig, "canary")?, 0);
    resize(LARGEST_OUTBOX)?;
    let at_cap = pass_once(&rig)?;
    assert!(at_cap.contains("{\"dead_tail\": 1}"), "{at_cap}");
    Ok(())
}
