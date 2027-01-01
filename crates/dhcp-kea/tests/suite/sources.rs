use crate::bus::list;
use crate::types::TestResult;
use core_audit::log::open_file_log;
use core_config::reload::{current_config, reload, ReloadOutcome};
use dhcp_kea::history::{MAX_KEA_SOURCES, MAX_SOURCES_PER_TENANT};
use dhcp_kea::serve::reload_audit;
use dhcp_kea::sources::{
    agent_holds, allowlist_state, load_allowlist, open_allowlist, parse_allowlist, parse_prefix, prefix_holds, MAX_PREFIXES_PER_SOURCE,
    MAX_SOURCE_FILE_BYTES,
};
use std::fs;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tempfile::tempdir;


const PREFIX_BITS_V4: u8 = 8;


const SECOND: usize = 2;


const WIDE: usize = 70;


const OVERSIZE: u64 = MAX_SOURCE_FILE_BYTES + 1;


fn refused(text: &str) -> bool {
    parse_allowlist(text.as_bytes(), "test").is_err()
}


#[test]
fn the_source_cap_is_the_history_cap_minus_local() -> TestResult {
    assert_eq!(MAX_SOURCES_PER_TENANT, MAX_KEA_SOURCES + 1);
    Ok(())
}


#[test]
fn a_good_file_gives_the_prefixes_of_each_agent() -> TestResult {
    let allowed = list()?;
    assert_eq!(allowed.agents.len(), SECOND);
    assert_eq!(allowed.agents.get("site2").map(Vec::len), Some(SECOND));
    assert_eq!(
        allowed.agents.get("site1").and_then(|prefixes| prefixes.first()).map(|prefix| prefix.1),
        Some(PREFIX_BITS_V4)
    );
    assert!(parse_allowlist(b"", "test")?.agents.is_empty());
    assert!(parse_allowlist(b"site1 10.0.0.0/8", "test").is_ok());
    assert_eq!(allowlist_state(&allowed).get("agent:site1").map(String::as_str), Some("10.0.0.0/8"));
    Ok(())
}


#[test]
fn bytes_that_hide_text_refuse_the_whole_file() -> TestResult {
    let cases = [
        "site1 !str 10.0.0.0/8\n",
        "site1 &anchor 10.0.0.0/8\n",
        "site1 *alias\n",
        "site1 <<: 10.0.0.0/8\n",
        "site1 10.0.0.0/8 \\x41\n",
        "site1 |\n",
        "site1 >\n",
        "site1 10.0.0.0/8\r\n",
        "site1\t10.0.0.0/8\n",
        "site1 10.0.0.0/8 # comment\n",
        "site1 10.0.0.0/8\u{e9}\n",
        "site1  10.0.0.0/8\n",
        "site1 10.0.0.0/8 \n",
        "site1 10.0.0.0/8\n\n",
        "\n",
        "site1\n",
        "site1 10.0.0.0/8\rsite2 10.0.0.0/8\n",
    ];
    assert!(cases.iter().all(|text| refused(text)));
    Ok(())
}


#[test]
fn a_line_that_is_not_an_agent_and_prefixes_refuses_the_file() -> TestResult {
    let cases = [
        "site1 10.0.0.0\n",
        "site1 10.0.0.0/33\n",
        "site1 ::/129\n",
        "site1 10.0.0.1/8\n",
        "site1 fd00::1/8\n",
        "site1 ::ffff:10.0.0.0/104\n",
        "site1 10.0.0.0/x\n",
        "site1 nonsense/8\n",
        ".local 10.0.0.0/8\n",
        "-x 10.0.0.0/8\n",
        "a.b 10.0.0.0/8\n",
        "site1 10.0.0.0/8\nsite1 10.0.0.0/8\n",
        "site1 10.0.0.0/8 10.0.0.0/8 fe80::%1/8\n",
    ];
    assert!(cases.iter().all(|text| refused(text)));
    Ok(())
}


#[test]
fn the_agent_and_prefix_counts_are_bounded() -> TestResult {
    let agents = |count: usize| (0..count).map(|number| format!("agent{number} 10.0.0.0/8\n")).collect::<String>();
    assert!(parse_allowlist(agents(MAX_KEA_SOURCES as usize).as_bytes(), "test").is_ok());
    assert!(refused(&agents(MAX_KEA_SOURCES as usize + 1)));
    let prefixes = |count: usize| format!("site1{}\n", " 10.0.0.0/8".repeat(count));
    assert!(parse_allowlist(prefixes(MAX_PREFIXES_PER_SOURCE).as_bytes(), "test").is_ok());
    assert!(refused(&prefixes(MAX_PREFIXES_PER_SOURCE + 1)));
    assert!(refused(&prefixes(WIDE)));
    Ok(())
}


#[test]
fn a_prefix_holds_only_its_own_family_and_range() -> TestResult {
    let v4 = parse_prefix("10.0.0.0/8").ok_or("v4")?;
    let v6 = parse_prefix("fd00::/8").ok_or("v6")?;
    let all = parse_prefix("0.0.0.0/0").ok_or("all")?;
    assert!(prefix_holds(&v4, IpAddr::from_str("10.255.0.1")?));
    assert!(!prefix_holds(&v4, IpAddr::from_str("11.0.0.1")?));
    assert!(!prefix_holds(&v4, IpAddr::from_str("fd00::1")?));
    assert!(prefix_holds(&v6, IpAddr::from_str("fd12::1")?));
    assert!(!prefix_holds(&v6, IpAddr::from_str("10.0.0.1")?));
    assert!(prefix_holds(&all, IpAddr::from_str("1.2.3.4")?));
    let allowed = list()?;
    assert_eq!(agent_holds(&allowed, "site1", IpAddr::from_str("10.1.2.3")?), Some(true));
    assert_eq!(agent_holds(&allowed, "site1", IpAddr::from_str("192.168.1.1")?), Some(false));
    assert_eq!(agent_holds(&allowed, "nobody", IpAddr::from_str("10.1.2.3")?), None);
    Ok(())
}


#[test]
fn a_file_is_read_once_under_its_cap_and_only_when_regular() -> TestResult {
    let dir = tempdir()?;
    let good = dir.path().join("good");
    fs::write(&good, "site1 10.0.0.0/8\n")?;
    assert_eq!(load_allowlist(&good)?.agents.len(), 1);
    let big = dir.path().join("big");
    fs::File::create(&big)?.set_len(OVERSIZE)?;
    assert!(load_allowlist(&big).is_err());
    assert!(load_allowlist(dir.path()).is_err());
    assert!(load_allowlist(&dir.path().join("absent")).is_err());
    Ok(())
}


#[test]
fn a_bad_edit_keeps_the_old_list_and_a_good_one_replaces_it() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("sources");
    fs::write(&file, "site1 10.0.0.0/8\n")?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let engine = open_allowlist(&file, reload_audit(&log, &Arc::new(AtomicBool::new(false))))?;
    let before = current_config(&engine);
    fs::write(&file, "site1 10.0.0.0/8 !tag\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert!(Arc::ptr_eq(&before, &current_config(&engine)));
    fs::write(&file, "site1 10.0.0.0/8\nsite3 172.16.0.0/12\n")?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&engine).agents.len(), SECOND);
    assert!(open_allowlist(&dir.path().join("absent"), reload_audit(&log, &Arc::new(AtomicBool::new(false)))).is_err());
    Ok(())
}
