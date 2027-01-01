use crate::types::TestResult;
use net_topology::error::ParseError;
use net_topology::limits::Limits;
use net_topology::lldp::parse_lldpd_port;
use net_topology::model::{IdSubtype, Parsed};


const NOW: i64 = 1_700_000_000;


const HOST: &str = "server";


const PORT: &str = "vx0";


const HOSTILE_CONTROL_BYTES: usize = 2;


fn parse(report: &[u8]) -> Result<Parsed, ParseError> {
    parse_lldpd_port(report, HOST, PORT, NOW, &Limits::default())
}


#[test]
fn a_cdpv1_neighbour_from_lldpd_parses_as_a_local_and_ifname_link() -> TestResult {
    let parsed = parse(include_bytes!("../fixtures/lldpd-json0-cdpv1.json"))?;
    let first = parsed.observations.first().ok_or("no observation")?;
    assert_eq!(parsed.observations.len(), 1);
    assert_eq!(first.remote_chassis.subtype, IdSubtype::Local);
    assert_eq!(first.remote_chassis.value, "client");
    assert_eq!(first.remote_port.subtype, IdSubtype::IfName);
    assert_eq!(first.remote_port.value, "vx0");
    assert_eq!(first.remote_name.as_deref(), Some("client"));
    assert_eq!(parsed.skipped.bad_field + parsed.skipped.unparsable + parsed.skipped.dropped_display, 0);
    Ok(())
}


#[test]
fn a_cdpv2_neighbour_keeps_its_port_text_with_slashes() -> TestResult {
    let parsed = parse(include_bytes!("../fixtures/lldpd-json0-cdpv2.json"))?;
    let first = parsed.observations.first().ok_or("no observation")?;
    assert_eq!(parsed.observations.len(), 1);
    assert_eq!(first.remote_chassis.subtype, IdSubtype::Local);
    assert_eq!(first.remote_chassis.value, "sw-lab-1");
    assert_eq!(first.remote_port.subtype, IdSubtype::IfName);
    assert_eq!(first.remote_port.value, "GigabitEthernet0/1");
    Ok(())
}


#[test]
fn an_lldp_and_a_cdp_neighbour_on_one_port_are_two_observations() -> TestResult {
    let parsed = parse(include_bytes!("../fixtures/lldpd-json0-cdp-and-lldp.json"))?;
    let subtypes: Vec<IdSubtype> = parsed.observations.iter().map(|observation| observation.remote_chassis.subtype).collect();
    assert_eq!(subtypes, vec![IdSubtype::Mac, IdSubtype::Local]);
    Ok(())
}


#[test]
fn a_hostile_cdp_neighbour_is_counted_and_never_fails_the_report() -> TestResult {
    let parsed = parse(include_bytes!("../fixtures/lldpd-json0-cdp-hostile.json"))?;
    assert_eq!(parsed.observations.len(), 1);
    assert_eq!(parsed.skipped.bad_field, 1);
    assert_eq!(parsed.skipped.control_bytes, HOSTILE_CONTROL_BYTES);
    Ok(())
}
