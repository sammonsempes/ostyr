#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use site_collector::error::DropsUnavailable;
use site_collector::kernel_drops::{
    drops_in_tables, kernel_lost, log_kernel_drops, parse_drops, read_socket_drops, read_table, socket_drops, socket_inode, start_mark,
};
use site_collector::serve_model::{KernelMark, SocketDrops};
use std::error::Error;
use std::fs;
use std::io;
use std::net::UdpSocket;
use tempfile::TempDir;
use types::TestResult;


const INODE: u64 = 4242;


const DROPS: u64 = 17;


const OTHER_INODE: u64 = 4141;


const RISE: &str = "lost=16";


const OTHER_DROPS: u64 = 99;


const TABLE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
 9486: 0100007F:D601 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4141 2 ff13 99\n\
10274: 0100007F:D915 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4242 2 ff14 17\n";


fn fails(_socket: &UdpSocket) -> io::Result<u64> {
    Err(io::Error::from(io::ErrorKind::PermissionDenied))
}


fn fixed(_socket: &UdpSocket) -> io::Result<u64> {
    Ok(INODE)
}


fn socket() -> io::Result<UdpSocket> {
    UdpSocket::bind("127.0.0.1:0")
}


fn counted(drops: u64) -> SocketDrops {
    SocketDrops { inode: INODE, drops }
}


#[test]
fn the_row_of_the_inode_gives_its_own_drops() -> TestResult {
    assert_eq!(parse_drops(TABLE, INODE)?, Some(DROPS));
    assert_eq!(parse_drops(TABLE, OTHER_INODE)?, Some(OTHER_DROPS));
    assert_eq!(parse_drops(TABLE, 1)?, None);
    assert_eq!(parse_drops("", INODE)?, None);
    let header_only = "sl a b c d e f g h 4242 j k 5\n";
    assert_eq!(parse_drops(header_only, INODE)?, None);
    assert_eq!(parse_drops("h\n1 2\n", INODE)?, None);
    assert_eq!(parse_drops("h\n0 1 2 3 4 5 6 7 8 x 10 11 12\n", INODE)?, None);
    assert_eq!(parse_drops("h\n0 1 2 3 4 5 6 7 8 4242 10 11\n", INODE)?, None);
    Ok(())
}


#[test]
fn a_bad_drops_count_is_a_named_error_never_zero() -> TestResult {
    let failure = parse_drops("h\n0 1 2 3 4 5 6 7 8 4242 10 11 many\n", INODE).err().ok_or("accepted")?;
    assert!(matches!(failure, DropsUnavailable::Malformed(_)), "{failure}");
    assert!(failure.source().is_some());
    Ok(())
}


#[test]
fn a_table_is_read_bounded_and_an_unreadable_one_is_named() -> TestResult {
    let dir = TempDir::new()?;
    let file = dir.path().join("udp");
    fs::write(&file, TABLE)?;
    assert_eq!(read_table(&file, INODE)?, Some(DROPS));
    let failure = read_table(&dir.path().join("missing"), INODE).err().ok_or("read")?;
    assert!(matches!(failure, DropsUnavailable::Table(_)), "{failure}");
    assert!(failure.source().is_some());
    fs::write(&file, b"\xff\xfe")?;
    assert!(matches!(read_table(&file, INODE), Err(DropsUnavailable::Table(_))));
    Ok(())
}


#[test]
fn the_tables_are_searched_in_turn_and_a_failed_one_explains_a_missing_socket() -> TestResult {
    let dir = TempDir::new()?;
    let first = dir.path().join("udp");
    let second = dir.path().join("udp6");
    let missing = dir.path().join("none");
    fs::write(&first, "h\n")?;
    fs::write(&second, TABLE)?;
    assert_eq!(drops_in_tables(INODE, &[&first, &second])?, counted(DROPS));
    assert_eq!(drops_in_tables(INODE, &[&missing, &second])?, counted(DROPS));
    assert!(matches!(drops_in_tables(INODE, &[&first]), Err(DropsUnavailable::NotListed)));
    assert!(matches!(drops_in_tables(INODE, &[]), Err(DropsUnavailable::NotListed)));
    assert!(matches!(drops_in_tables(INODE, &[&first, &missing]), Err(DropsUnavailable::Table(_))));
    assert!(matches!(drops_in_tables(INODE, &[&missing, &missing]), Err(DropsUnavailable::Table(_))));
    Ok(())
}


#[test]
fn an_unreadable_inode_is_named() -> TestResult {
    let socket = socket()?;
    let failure = read_socket_drops(&socket, fails, &[]).err().ok_or("read")?;
    assert!(matches!(failure, DropsUnavailable::Inode(_)), "{failure}");
    let dir = TempDir::new()?;
    let table = dir.path().join("udp");
    fs::write(&table, TABLE)?;
    assert_eq!(read_socket_drops(&socket, fixed, &[table.as_path()])?, counted(DROPS));
    Ok(())
}


#[test]
fn the_real_socket_is_found_by_its_own_inode_in_the_kernel_table() -> TestResult {
    let socket = socket()?;
    assert!(socket_inode(&socket)? > 0);
    let found = socket_drops(&socket)?;
    assert_eq!(found.inode, socket_inode(&socket)?);
    let v6 = UdpSocket::bind("[::1]:0").map_err(|error| format!("this test needs the IPv6 loopback ::1 on the runner: {error}"))?;
    assert_eq!(socket_drops(&v6)?.inode, socket_inode(&v6)?);
    Ok(())
}


#[test]
fn the_start_mark_counts_or_says_why_it_cannot() -> TestResult {
    let socket = socket()?;
    let (counted_mark, quiet) = logging::captured(|| start_mark("l:1", &socket, |_| Ok(counted(1))));
    assert_eq!(counted_mark, KernelMark::Counted(counted(0)));
    assert!(quiet.is_empty(), "{quiet}");
    let (unavailable, warned) =
        logging::captured(|| start_mark("l:1", &socket, |_| Err(DropsUnavailable::Table(io::Error::from(io::ErrorKind::NotFound)))));
    assert_eq!(unavailable, KernelMark::Unavailable);
    assert!(
        warned.contains("WARN") && warned.contains("l:1") && warned.contains("unavailable"),
        "{warned}"
    );
    assert!(warned.contains("cannot be read") && warned.contains("entity not found"), "{warned}");
    Ok(())
}


#[test]
fn the_kernel_mark_logs_a_rise_of_the_same_socket_only() -> TestResult {
    let before = KernelMark::Counted(counted(1));
    let (flat, quiet) = logging::captured(|| log_kernel_drops("l", before, &Ok(counted(1))));
    assert_eq!(flat, before);
    assert!(quiet.is_empty(), "{quiet}");
    let (lower, quiet_lower) = logging::captured(|| log_kernel_drops("l", KernelMark::Counted(counted(DROPS)), &Ok(counted(1))));
    assert_eq!(lower, before);
    assert!(quiet_lower.is_empty(), "{quiet_lower}");
    let (risen, warned) = logging::captured(|| log_kernel_drops("l", before, &Ok(counted(DROPS))));
    assert_eq!(risen, KernelMark::Counted(counted(DROPS)));
    assert!(warned.contains(RISE), "{warned}");
    Ok(())
}


#[test]
fn a_socket_bound_by_this_process_counts_from_zero() -> TestResult {
    let socket = socket()?;
    let (mark, quiet) = logging::captured(|| start_mark("l:1", &socket, |_| Ok(counted(DROPS))));
    assert_eq!(mark, KernelMark::Counted(counted(0)));
    assert!(quiet.is_empty(), "{quiet}");
    let (first_pass, warned) = logging::captured(|| log_kernel_drops("l:1", mark, &Ok(counted(DROPS))));
    assert_eq!(first_pass, KernelMark::Counted(counted(DROPS)));
    assert!(
        warned.contains("lost=17") && warned.contains("kernel dropped datagrams of this listener"),
        "{warned}"
    );
    assert!(!warned.contains("receive buffer full"), "{warned}");
    Ok(())
}


#[test]
fn the_lost_count_of_a_new_socket_is_all_its_drops() -> TestResult {
    let other = SocketDrops {
        inode: OTHER_INODE,
        drops: OTHER_DROPS,
    };
    assert_eq!(kernel_lost(KernelMark::Counted(counted(1)), &Ok(counted(DROPS))), DROPS - 1);
    assert_eq!(kernel_lost(KernelMark::Counted(counted(DROPS)), &Ok(counted(1))), 0);
    assert_eq!(kernel_lost(KernelMark::Counted(counted(DROPS)), &Ok(other)), OTHER_DROPS);
    assert_eq!(kernel_lost(KernelMark::Unavailable, &Ok(counted(DROPS))), 0);
    assert_eq!(kernel_lost(KernelMark::Counted(counted(1)), &Err(DropsUnavailable::NotListed)), 0);
    assert_eq!(kernel_lost(KernelMark::Unavailable, &Err(DropsUnavailable::NotListed)), 0);
    Ok(())
}
