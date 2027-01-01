use crate::types::TestResult;
use std::mem::{offset_of, size_of};
use std::net::{TcpListener, TcpStream};
use sys_windows::relay_native::endpoint_relay_rows;
use sys_windows::relay_table::*;
use sys_windows::types::{TableCap, TableError};
use windows::Win32::NetworkManagement::IpHelper::{
    MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS,
};


const TINY_CAP: usize = 1;


const BOTH_ENDS: usize = 2;


const PID_STEP: u32 = 4;


#[test]
fn the_row_layouts_are_the_windows_structures() -> TestResult {
    assert_eq!(LAYOUT_V4.row_bytes, size_of::<MIB_TCPROW_OWNER_PID>());
    assert_eq!(LAYOUT_V4.state, offset_of!(MIB_TCPROW_OWNER_PID, dwState));
    assert_eq!(LAYOUT_V4.local_address, offset_of!(MIB_TCPROW_OWNER_PID, dwLocalAddr));
    assert_eq!(LAYOUT_V4.local_port, offset_of!(MIB_TCPROW_OWNER_PID, dwLocalPort));
    assert_eq!(LAYOUT_V4.remote_address, offset_of!(MIB_TCPROW_OWNER_PID, dwRemoteAddr));
    assert_eq!(LAYOUT_V4.remote_port, offset_of!(MIB_TCPROW_OWNER_PID, dwRemotePort));
    assert_eq!(LAYOUT_V4.pid, offset_of!(MIB_TCPROW_OWNER_PID, dwOwningPid));
    assert_eq!(LAYOUT_V6.row_bytes, size_of::<MIB_TCP6ROW_OWNER_PID>());
    assert_eq!(LAYOUT_V6.local_address, offset_of!(MIB_TCP6ROW_OWNER_PID, ucLocalAddr));
    assert_eq!(LAYOUT_V6.local_port, offset_of!(MIB_TCP6ROW_OWNER_PID, dwLocalPort));
    assert_eq!(LAYOUT_V6.remote_address, offset_of!(MIB_TCP6ROW_OWNER_PID, ucRemoteAddr));
    assert_eq!(LAYOUT_V6.remote_port, offset_of!(MIB_TCP6ROW_OWNER_PID, dwRemotePort));
    assert_eq!(LAYOUT_V6.state, offset_of!(MIB_TCP6ROW_OWNER_PID, dwState));
    assert_eq!(LAYOUT_V6.pid, offset_of!(MIB_TCP6ROW_OWNER_PID, dwOwningPid));
    Ok(())
}


#[test]
fn the_constants_are_the_windows_values() -> TestResult {
    assert_eq!(ESTABLISHED, u32::try_from(MIB_TCP_STATE_ESTAB.0)?);
    assert_eq!(CLOSE_WAIT, u32::try_from(MIB_TCP_STATE_CLOSE_WAIT.0)?);
    assert_eq!(TABLE_CLASS_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_CONNECTIONS.0);
    assert_eq!(ERROR_INSUFFICIENT_BUFFER, windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER.0);
    assert_eq!(FAMILY_V4, u32::from(windows::Win32::Networking::WinSock::AF_INET.0));
    assert_eq!(FAMILY_V6, u32::from(windows::Win32::Networking::WinSock::AF_INET6.0));
    Ok(())
}


#[test]
fn a_connection_of_this_process_is_read_in_both_directions_and_another_pid_is_ignored() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let client = TcpStream::connect(("127.0.0.1", port))?;
    let (accepted, _peer) = listener.accept()?;
    let client_port = client.local_addr()?.port();
    let own = std::process::id();
    let to_listener = endpoint_relay_rows(&[own], port, TableCap::default())?;
    assert!(to_listener.scanned >= BOTH_ENDS);
    assert!(to_listener
        .rows
        .iter()
        .any(|row| row.pid == own && row.state == ESTABLISHED && row.local.port() == client_port));
    let from_listener = endpoint_relay_rows(&[own], client_port, TableCap::default())?;
    assert!(from_listener.rows.iter().any(|row| row.pid == own && row.local.port() == port));
    let other = endpoint_relay_rows(&[own.wrapping_add(PID_STEP)], port, TableCap::default())?;
    assert!(other.rows.iter().all(|row| row.pid != own));
    drop(accepted);
    Ok(())
}


#[test]
fn a_table_over_the_cap_is_too_large_never_a_cut_list() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let _client = TcpStream::connect(listener.local_addr()?)?;
    let result = endpoint_relay_rows(&[std::process::id()], listener.local_addr()?.port(), TableCap { max_bytes: TINY_CAP });
    assert!(matches!(result, Err(TableError::TooLarge { .. })));
    Ok(())
}
