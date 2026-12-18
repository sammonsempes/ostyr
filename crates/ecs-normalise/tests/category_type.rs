#[path = "common/types.rs"]
mod types;


use ecs_normalise::stream::{normalise_stream_format, Format};
use serde_json::Value;
use types::TestResult;


const SURICATA: &[&str] = &[
    include_str!("fixtures/suricata_alert.json"),
    include_str!("fixtures/suricata_alert_context.json"),
    include_str!("fixtures/suricata_flow.json"),
    include_str!("fixtures/suricata_dns_v2.json"),
    include_str!("fixtures/suricata_dns_v3.json"),
    include_str!("fixtures/suricata_http.json"),
    include_str!("fixtures/suricata_tls.json"),
    include_str!("fixtures/suricata_fileinfo.json"),
    include_str!("fixtures/suricata_fileinfo_nohash.json"),
    include_str!("fixtures/suricata_smb.json"),
    include_str!("fixtures/suricata_krb5.json"),
    include_str!("fixtures/suricata_krb5_error.json"),
    include_str!("fixtures/suricata_dcerpc.json"),
];


const TETRAGON: &[&str] = &[
    include_str!("fixtures/exec.json"),
    include_str!("fixtures/exit.json"),
    include_str!("fixtures/fd_install.json"),
    include_str!("fixtures/file_open.json"),
    include_str!("fixtures/tcp_connect.json"),
];


const SYSMON: &[&str] = &[
    include_str!("fixtures/sysmon_1.xml"),
    include_str!("fixtures/sysmon_3.xml"),
    include_str!("fixtures/sysmon_5.xml"),
    include_str!("fixtures/sysmon_7.xml"),
    include_str!("fixtures/sysmon_8.xml"),
    include_str!("fixtures/sysmon_10.xml"),
    include_str!("fixtures/sysmon_11.xml"),
    include_str!("fixtures/sysmon_12.xml"),
    include_str!("fixtures/sysmon_13.xml"),
    include_str!("fixtures/sysmon_14.xml"),
    include_str!("fixtures/sysmon_22.xml"),
    include_str!("fixtures/sysmon_23.xml"),
    include_str!("fixtures/sysmon_26.xml"),
    include_str!("fixtures/sysmon_27.xml"),
    include_str!("fixtures/sysmon_28.xml"),
    include_str!("fixtures/sysmon_unknown.xml"),
    include_str!("fixtures/sysmon_json.json"),
];


const WINSEC: &[&str] = &[
    include_str!("fixtures/winsec_1100.xml"),
    include_str!("fixtures/winsec_1102.xml"),
    include_str!("fixtures/winsec_4624.xml"),
    include_str!("fixtures/winsec_4625.xml"),
    include_str!("fixtures/winsec_4634.xml"),
    include_str!("fixtures/winsec_4647.xml"),
    include_str!("fixtures/winsec_4648.xml"),
    include_str!("fixtures/winsec_4672.xml"),
    include_str!("fixtures/winsec_4720.xml"),
    include_str!("fixtures/winsec_4726.xml"),
    include_str!("fixtures/winsec_4740.xml"),
    include_str!("fixtures/winsec_4768.xml"),
    include_str!("fixtures/winsec_4769.xml"),
    include_str!("fixtures/winsec_4771.xml"),
    include_str!("fixtures/winsec_4776.xml"),
    include_str!("fixtures/winsec_json.json"),
];


const CADDY: &[&str] = &[
    include_str!("fixtures/caddy_ok.json"),
    include_str!("fixtures/caddy_appsec_block.json"),
    include_str!("fixtures/caddy_bouncer_block.json"),
];


const JOURNALD: &[&str] = &[
    include_str!("fixtures/journald_ubuntu_journal.json"),
    include_str!("fixtures/journald_ubuntu_kernel.json"),
    include_str!("fixtures/journald_rocky_syslog.json"),
];


const DNS: &str = include_str!("fixtures/dns_unbound.log");


fn one_line(text: &str) -> String {
    format!("{}\n", text.lines().collect::<Vec<_>>().join(" "))
}


fn lengths(input: &str, format: Format) -> Result<Vec<(usize, usize)>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let mut reader = input.as_bytes();
    normalise_stream_format(&mut reader, &mut out, format)?;
    String::from_utf8(out)?
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line)?;
            let size = |key: &str| value.pointer(&format!("/event/{key}")).and_then(Value::as_array).map_or(0, Vec::len);
            Ok((size("category"), size("type")))
        })
        .collect()
}


fn assert_equal_sizes(fixtures: &[&str], format: Format) -> TestResult {
    let input: String = fixtures.iter().map(|fixture| one_line(fixture)).collect();
    let sizes = lengths(&input, format)?;
    assert!(!sizes.is_empty());
    assert!(sizes.iter().all(|(category, kinds)| category == kinds), "{sizes:?}");
    Ok(())
}


#[test]
fn every_suricata_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(SURICATA, Format::Suricata)
}


#[test]
fn every_tetragon_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(TETRAGON, Format::Tetragon)
}


#[test]
fn every_sysmon_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(SYSMON, Format::Sysmon)
}


#[test]
fn every_windows_security_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(WINSEC, Format::WinSecurity)
}


#[test]
fn every_caddy_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(CADDY, Format::Caddy)
}


#[test]
fn every_journald_event_has_as_many_types_as_categories() -> TestResult {
    assert_equal_sizes(JOURNALD, Format::Journald)
}


#[test]
fn every_dns_event_has_as_many_types_as_categories() -> TestResult {
    let sizes = lengths(DNS, Format::Dns)?;
    assert!(!sizes.is_empty());
    assert!(sizes.iter().all(|(category, kinds)| category == kinds), "{sizes:?}");
    Ok(())
}
