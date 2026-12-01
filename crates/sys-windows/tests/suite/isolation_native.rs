use crate::types::TestResult;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use sys_windows::isolation_native::{isolation_status_of, release};
use sys_windows::isolation_plan::*;
use sys_windows::isolation_types::{IsolationPlan, Layer, ReleaseOutcome, Verdict};
use sys_windows::isolation_wire::*;
use windows::Win32::Foundation::ERROR_SERVICE_NOT_ACTIVE as WIN_SERVICE_NOT_ACTIVE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform as wfp;


const DOCUMENTATION_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);


const PORT: u16 = 8443;


const WIN32_RPC_SERVER_UNAVAILABLE: u32 = 1722;


const WIN32_RPC_UNKNOWN_IF: u32 = 1717;


const WIN32_EPT_NOT_REGISTERED: u32 = 1753;


fn plan() -> IsolationPlan {
    IsolationPlan {
        endpoints: vec![SocketAddr::new(IpAddr::V4(DOCUMENTATION_V4), PORT)],
    }
}


#[test]
fn the_condition_keys_are_the_platform_ones() -> TestResult {
    assert_eq!(REMOTE_ADDRESS_KEY, wfp::FWPM_CONDITION_IP_REMOTE_ADDRESS.to_u128());
    assert_eq!(REMOTE_PORT_KEY, wfp::FWPM_CONDITION_IP_REMOTE_PORT.to_u128());
    assert_eq!(LOCAL_PORT_KEY, wfp::FWPM_CONDITION_IP_LOCAL_PORT.to_u128());
    assert_eq!(PROTOCOL_KEY, wfp::FWPM_CONDITION_IP_PROTOCOL.to_u128());
    assert_eq!(FLAGS_KEY, wfp::FWPM_CONDITION_FLAGS.to_u128());
    assert_eq!(DIRECTION_KEY, wfp::FWPM_CONDITION_DIRECTION.to_u128());
    assert_eq!(ALE_USER_ID_KEY, wfp::FWPM_CONDITION_ALE_USER_ID.to_u128());
    Ok(())
}


#[test]
fn the_range_constants_are_the_platform_ones() -> TestResult {
    assert_eq!(MATCH_RANGE, wfp::FWP_MATCH_RANGE.0);
    assert_eq!(DATA_RANGE, wfp::FWP_RANGE_TYPE.0);
    assert_eq!(DATA_UINT16, wfp::FWP_UINT16.0);
    Ok(())
}


#[test]
fn the_layer_keys_are_the_platform_ones() -> TestResult {
    assert_eq!(layer_key(Layer::ConnectV4), wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V4.to_u128());
    assert_eq!(layer_key(Layer::ConnectV6), wfp::FWPM_LAYER_ALE_AUTH_CONNECT_V6.to_u128());
    assert_eq!(layer_key(Layer::RecvAcceptV4), wfp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4.to_u128());
    assert_eq!(layer_key(Layer::RecvAcceptV6), wfp::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6.to_u128());
    assert_eq!(layer_key(Layer::ForwardV4), wfp::FWPM_LAYER_IPFORWARD_V4.to_u128());
    assert_eq!(layer_key(Layer::ForwardV6), wfp::FWPM_LAYER_IPFORWARD_V6.to_u128());
    assert_eq!(layer_key(Layer::InboundTransportV4), wfp::FWPM_LAYER_INBOUND_TRANSPORT_V4.to_u128());
    assert_eq!(layer_key(Layer::InboundTransportV6), wfp::FWPM_LAYER_INBOUND_TRANSPORT_V6.to_u128());
    Ok(())
}


#[test]
fn the_numeric_constants_are_the_platform_ones() -> TestResult {
    assert_eq!(DATA_UINT8, wfp::FWP_UINT8.0);
    assert_eq!(DATA_UINT16, wfp::FWP_UINT16.0);
    assert_eq!(DATA_UINT32, wfp::FWP_UINT32.0);
    assert_eq!(DATA_UINT64, wfp::FWP_UINT64.0);
    assert_eq!(DATA_BYTE_ARRAY16, wfp::FWP_BYTE_ARRAY16_TYPE.0);
    assert_eq!(DATA_SECURITY_DESCRIPTOR, wfp::FWP_SECURITY_DESCRIPTOR_TYPE.0);
    assert_eq!(MATCH_EQUAL, wfp::FWP_MATCH_EQUAL.0);
    assert_eq!(MATCH_FLAGS_ALL_SET, wfp::FWP_MATCH_FLAGS_ALL_SET.0);
    assert_eq!(ACTION_BLOCK, wfp::FWP_ACTION_BLOCK.0);
    assert_eq!(ACTION_PERMIT, wfp::FWP_ACTION_PERMIT.0);
    assert_eq!(ACTION_CALLOUT_UNKNOWN, wfp::FWP_ACTION_CALLOUT_UNKNOWN.0);
    assert_eq!(ACTION_CALLOUT_TERMINATING, wfp::FWP_ACTION_CALLOUT_TERMINATING.0);
    assert_eq!(ACTION_CALLOUT_INSPECTION, wfp::FWP_ACTION_CALLOUT_INSPECTION.0);
    assert_eq!(DIRECTION_OUTBOUND.cast_signed(), wfp::FWP_DIRECTION_OUTBOUND.0);
    assert_eq!(DIRECTION_INBOUND.cast_signed(), wfp::FWP_DIRECTION_INBOUND.0);
    assert_eq!(FILTER_FLAG_PERSISTENT, wfp::FWPM_FILTER_FLAG_PERSISTENT.0);
    assert_eq!(FILTER_FLAG_CLEAR_ACTION_RIGHT, wfp::FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT.0);
    assert_eq!(FILTER_FLAG_INDEXED, wfp::FWPM_FILTER_FLAG_INDEXED.0);
    assert_eq!(FILTER_FLAG_DISABLED, wfp::FWPM_FILTER_FLAG_DISABLED.0);
    assert_eq!(FILTER_FLAG_INDEXED, wfp::FWPM_FILTER_FLAG_INDEXED.0);
    assert_eq!(PROVIDER_FLAG_DISABLED, wfp::FWPM_PROVIDER_FLAG_DISABLED);
    assert_eq!(CONDITION_FLAG_IS_LOOPBACK, wfp::FWP_CONDITION_FLAG_IS_LOOPBACK);
    Ok(())
}


#[test]
fn the_error_codes_are_the_platform_ones() -> TestResult {
    assert_eq!(
        FWP_E_FILTER_NOT_FOUND,
        windows::Win32::Foundation::FWP_E_FILTER_NOT_FOUND.0.cast_unsigned()
    );
    assert_eq!(
        FWP_E_PROVIDER_NOT_FOUND,
        windows::Win32::Foundation::FWP_E_PROVIDER_NOT_FOUND.0.cast_unsigned()
    );
    assert_eq!(
        FWP_E_SUBLAYER_NOT_FOUND,
        windows::Win32::Foundation::FWP_E_SUBLAYER_NOT_FOUND.0.cast_unsigned()
    );
    assert_eq!(FWP_E_TIMEOUT, windows::Win32::Foundation::FWP_E_TIMEOUT.0.cast_unsigned());
    assert_eq!(RPC_S_SERVER_UNAVAILABLE, WIN32_RPC_SERVER_UNAVAILABLE);
    assert_eq!(RPC_S_UNKNOWN_IF, WIN32_RPC_UNKNOWN_IF);
    assert_eq!(EPT_S_NOT_REGISTERED, WIN32_EPT_NOT_REGISTERED);
    assert_eq!(ERROR_SERVICE_NOT_ACTIVE, WIN_SERVICE_NOT_ACTIVE.0);
    Ok(())
}


#[test]
fn a_clean_machine_reads_absent_and_releases_nothing() -> TestResult {
    let status = isolation_status_of(&plan())?;
    assert_eq!(status.verdict, Verdict::Absent);
    assert_eq!(release()?, ReleaseOutcome::Absent);
    Ok(())
}
