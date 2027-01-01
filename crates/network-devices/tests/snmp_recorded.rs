mod common;


use common::types::TestResult;
use network_devices::model::{AuthProtocol, PrivProtocol};
use network_devices::snmp_codec::{open_unverified, open_verified, report_class, PduKind, ReportClass, VarValue};
use network_devices::snmp_error::CodecError;
use network_devices::snmp_usm::derive_keys;


const RECORDED: &str = include_str!("fixtures/snmpd_exchange.txt");


const RECORDED_UPTIME_TICKS: u32 = 2445;


const RECORDED_BOOTS: u32 = 1;


const RECORDED_TIME: u32 = 24;


#[test]
fn a_recorded_net_snmp_exchange_is_opened() -> TestResult {
    let lines = RECORDED.lines().map(hex::decode).collect::<Result<Vec<_>, _>>()?;
    let mut recorded = lines.iter();
    let discovery = recorded.next().ok_or("fixture line 1")?;
    let window = recorded.next().ok_or("fixture line 2")?;
    let response = recorded.next().ok_or("fixture line 3")?;
    let report = open_unverified(discovery)?;
    assert_eq!(report_class(&report.pdu), ReportClass::UnknownEngineId);
    let keys = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"labauthpass1",
        b"labprivpass1",
        &report.engine_id,
    );
    let not_in_window = open_verified(&keys, window)?;
    assert_eq!(
        (report_class(&not_in_window.pdu), not_in_window.encrypted),
        (ReportClass::NotInTimeWindow, false)
    );
    assert_eq!((not_in_window.engine_boots, not_in_window.engine_time), (RECORDED_BOOTS, RECORDED_TIME));
    let reading = open_verified(&keys, response)?;
    assert!(reading.encrypted);
    assert_eq!(reading.pdu.kind, PduKind::Response);
    let values: Vec<VarValue> = reading.pdu.varbinds.iter().map(|varbind| varbind.value.clone()).collect();
    assert_eq!(values.first(), Some(&VarValue::TimeTicks(RECORDED_UPTIME_TICKS)));
    assert_eq!(values.get(1), Some(&VarValue::OctetString(b"nw1a-lab".to_vec())));
    let wrong = derive_keys(
        AuthProtocol::Sha256,
        PrivProtocol::Aes128,
        b"labauthpass1",
        b"wrongprivpass",
        &report.engine_id,
    );
    assert_eq!(open_verified(&wrong, response).err(), Some(CodecError::Decryption));
    Ok(())
}
