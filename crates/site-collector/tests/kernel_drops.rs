#![cfg(unix)]

#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwap;
use site_collector::error::{DropsUnavailable, ListenError};
use site_collector::flow_model::FlowLimits;
use site_collector::kernel_drops::{
    drops_in_tables, kernel_lost, log_kernel_drops, parse_drops, parse_rx_queue, read_socket_drops, read_socket_pending, read_table, socket_drops,
    socket_inode, socket_pending, start_mark, value_in_tables,
};
use site_collector::listen_model::{
    Bound, ListenerKind, ListenerSettings, SharedSocket, DEFAULT_BURST, DEFAULT_FORWARD_BATCH_RECORDS, DEFAULT_MAX_SOURCES, DEFAULT_RATE_PER_SECOND,
    DEFAULT_SOURCE_SHARE_PERCENT,
};
use site_collector::listen_settings::{check_bindable, rebind, rebind_with};
use site_collector::model::DEFAULT_UNKNOWN_SHARE_PERCENT;
use site_collector::serve_model::{KernelMark, SocketDrops, MAX_TABLE_READS};
use std::error::Error;
use std::fs;
use std::io;
use std::net::UdpSocket;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;
use types::TestResult;


const INODE: u64 = 4242;


const DROPS: u64 = 17;


const OTHER_INODE: u64 = 4141;


const RISE: &str = "lost=16";


const OTHER_DROPS: u64 = 99;


const QUEUE_A: u64 = 0xA2B3;


const QUEUE_B: u64 = 0xff;


const SEVEN: u64 = 7;


const EIGHT: u64 = 8;


const TWELVE: u64 = 12;


const PENDING_POLLS: usize = 1000;


const TEN_BYTES: u64 = 10;


const LISTING_ATTEMPTS: usize = 50;


const HANG_GUARD: Duration = Duration::from_secs(20);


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
    assert!(matches!(
        drops_in_tables(INODE, &[&first]),
        Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
    ));
    assert!(matches!(
        drops_in_tables(INODE, &[]),
        Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
    ));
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


fn listed(socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    let first = socket_drops(socket);
    (1..LISTING_ATTEMPTS).fold(first, |last, _attempt| match last {
        Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS }) => {
            thread::yield_now();
            socket_drops(socket)
        }
        settled => settled,
    })
}


fn pending_listed(socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    let first = socket_pending(socket);
    (1..LISTING_ATTEMPTS).fold(first, |last, _attempt| match last {
        Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS }) => {
            thread::yield_now();
            socket_pending(socket)
        }
        settled => settled,
    })
}


#[test]
fn the_real_socket_is_found_by_its_own_inode_in_the_kernel_table() -> TestResult {
    let socket = socket()?;
    assert!(socket_inode(&socket)? > 0);
    let found = listed(&socket)?;
    assert_eq!(found.inode, socket_inode(&socket)?);
    let v6 = UdpSocket::bind("[::1]:0").map_err(|error| format!("this test needs the IPv6 loopback ::1 on the runner: {error}"))?;
    assert_eq!(listed(&v6)?.inode, socket_inode(&v6)?);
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


fn bound_on(listen: &str) -> io::Result<Bound> {
    let socket = UdpSocket::bind(listen)?;
    let local = socket.local_addr()?.to_string();
    Ok(Bound {
        listen: local,
        socket,
        named: AtomicU64::new(0),
    })
}


fn shared_on(bound: Bound, kind: ListenerKind) -> SharedSocket {
    SharedSocket {
        bound: ArcSwap::from_pointee(bound),
        rebind_failures: AtomicU64::new(0),
        kind,
        swap_lost: AtomicU64::new(0),
    }
}


fn settings_on(listen: &str) -> ListenerSettings {
    ListenerSettings {
        listen: listen.to_owned(),
        kind: ListenerKind::Syslog,
        flow: FlowLimits::default(),
        tenant: "acme".to_owned(),
        rate_per_second: DEFAULT_RATE_PER_SECOND,
        burst: DEFAULT_BURST,
        source_share_percent: DEFAULT_SOURCE_SHARE_PERCENT,
        unknown_share_percent: DEFAULT_UNKNOWN_SHARE_PERCENT,
        max_sources: DEFAULT_MAX_SOURCES,
        forward_batch_records: DEFAULT_FORWARD_BATCH_RECORDS,
        drop_unknown: false,
        sources: Vec::new(),
        audit_file: None,
        spool_dir: None,
        agent_spool_file: None,
        heartbeat_file: None,
        bind_failed: Arc::default(),
    }
}


fn seven(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(counted(SEVEN))
}


fn twelve(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(counted(TWELVE))
}


fn eight(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(counted(EIGHT))
}


fn unreadable(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
}


#[test]
fn the_kernel_mark_logs_a_rise_of_the_same_socket_only() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    let before = KernelMark::Counted(counted(1));
    bound.named.store(1, Ordering::SeqCst);
    let (flat, quiet) = logging::captured(|| log_kernel_drops(&bound, before, &Ok(counted(1))));
    assert_eq!(flat, (before, 0));
    assert!(quiet.is_empty(), "{quiet}");
    let (lower, quiet_lower) = logging::captured(|| log_kernel_drops(&bound, KernelMark::Counted(counted(DROPS)), &Ok(counted(1))));
    assert_eq!(lower, (before, 0));
    assert!(quiet_lower.is_empty(), "{quiet_lower}");
    let (risen, warned) = logging::captured(|| log_kernel_drops(&bound, before, &Ok(counted(DROPS))));
    assert_eq!(risen, (KernelMark::Counted(counted(DROPS)), DROPS - 1));
    assert!(warned.contains(RISE) && warned.contains(&bound.listen), "{warned}");
    Ok(())
}


#[test]
fn a_socket_bound_by_this_process_counts_from_zero() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    let (mark, quiet) = logging::captured(|| start_mark("l:1", &bound.socket, |_| Ok(counted(DROPS))));
    assert_eq!(mark, KernelMark::Counted(counted(0)));
    assert!(quiet.is_empty(), "{quiet}");
    let (first_pass, warned) = logging::captured(|| log_kernel_drops(&bound, mark, &Ok(counted(DROPS))));
    assert_eq!(first_pass, (KernelMark::Counted(counted(DROPS)), DROPS));
    assert!(
        warned.contains("lost=17") && warned.contains("kernel dropped datagrams of this listener"),
        "{warned}"
    );
    assert!(!warned.contains("receive buffer full"), "{warned}");
    Ok(())
}


#[test]
fn the_lost_count_is_what_nothing_named_yet_and_a_read_is_never_counted_twice() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    assert_eq!(kernel_lost(KernelMark::Counted(counted(0)), &bound, &Ok(counted(DROPS))), DROPS);
    assert_eq!(kernel_lost(KernelMark::Counted(counted(0)), &bound, &Ok(counted(DROPS))), 0);
    assert_eq!(kernel_lost(KernelMark::Counted(counted(DROPS)), &bound, &Ok(counted(1))), 0);
    assert_eq!(
        kernel_lost(KernelMark::Unavailable, &bound, &Ok(counted(OTHER_DROPS))),
        OTHER_DROPS - DROPS
    );
    assert_eq!(bound.named.load(Ordering::SeqCst), OTHER_DROPS);
    assert_eq!(
        kernel_lost(
            KernelMark::Counted(counted(1)),
            &bound,
            &Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
        ),
        0
    );
    assert_eq!(
        kernel_lost(
            KernelMark::Unavailable,
            &bound,
            &Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
        ),
        0
    );
    Ok(())
}


#[test]
fn the_rx_queue_of_the_row_is_read_in_hex_and_a_bad_one_is_named() -> TestResult {
    let queue_table = TABLE.replace(
        "00000000:00000000 00:00000000 00000000     0        0 4242",
        "00000000:0000A2B3 00:00000000 00000000     0        0 4242",
    );
    assert_eq!(parse_rx_queue(&queue_table, INODE)?, Some(QUEUE_A));
    assert_eq!(parse_rx_queue(TABLE, OTHER_INODE)?, Some(0));
    assert_eq!(parse_rx_queue(TABLE, 1)?, None);
    let bad = TABLE.replace(
        "00000000:00000000 00:00000000 00000000     0        0 4242",
        "00000000:zz 00:00000000 00000000     0        0 4242",
    );
    assert!(matches!(parse_rx_queue(&bad, INODE), Err(DropsUnavailable::Malformed(_))));
    let bare = TABLE.replace(
        "00000000:00000000 00:00000000 00000000     0        0 4242",
        "ff 00:00000000 00000000     0        0 4242",
    );
    assert_eq!(parse_rx_queue(&bare, INODE)?, Some(QUEUE_B));
    Ok(())
}


#[test]
fn an_unreadable_inode_fails_the_pending_read_by_name() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    assert!(matches!(read_socket_pending(&bound.socket, fails, &[]), Err(DropsUnavailable::Inode(_))));
    Ok(())
}


#[test]
fn the_pending_bytes_of_a_real_socket_follow_what_is_queued() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    assert_eq!(pending_listed(&bound.socket)?, 0);
    let sender = UdpSocket::bind("127.0.0.1:0")?;
    sender.send_to(b"0123456789", bound.socket.local_addr()?)?;
    let queued = (0..PENDING_POLLS).find_map(|_| socket_pending(&bound.socket).ok().filter(|bytes| *bytes > 0));
    assert!(queued.is_some_and(|bytes| bytes >= TEN_BYTES), "{queued:?}");
    Ok(())
}


#[test]
fn the_swap_names_the_final_drops_of_each_outgoing_socket_under_its_own_address() -> TestResult {
    let first = bound_on("127.0.0.2:0")?;
    let first_listen = first.listen.clone();
    let shared = shared_on(first, ListenerKind::Syslog);
    let ((), to_second) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.3:0"), (seven, idle)));
    assert!(to_second.contains("lost=7") && to_second.contains(&first_listen), "{to_second}");
    let ((), to_third) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.4:0"), (twelve, idle)));
    assert!(to_third.contains("lost=12") && to_third.contains("127.0.0.3:0"), "{to_third}");
    assert_eq!(shared.swap_lost.load(Ordering::SeqCst), SEVEN + TWELVE);
    assert_eq!(shared.bound.load().listen, "127.0.0.4:0");
    Ok(())
}


#[test]
fn a_swap_names_only_what_the_pass_before_it_had_not() -> TestResult {
    let first = bound_on("127.0.0.2:0")?;
    let (_mark, passed) = logging::captured(|| log_kernel_drops(&first, KernelMark::Counted(counted(0)), &Ok(counted(SEVEN))));
    assert!(passed.contains("lost=7"), "{passed}");
    let shared = shared_on(first, ListenerKind::Syslog);
    let ((), swapped) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.3:0"), (eight, idle)));
    assert!(swapped.contains("lost=1"), "{swapped}");
    assert_eq!(shared.swap_lost.load(Ordering::SeqCst), EIGHT - SEVEN);
    let ((), quiet) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.4:0"), (zero, idle)));
    assert!(quiet.is_empty(), "{quiet}");
    Ok(())
}


#[test]
fn a_swap_that_cannot_read_the_final_count_says_so() -> TestResult {
    let shared = shared_on(bound_on("127.0.0.2:0")?, ListenerKind::Syslog);
    let ((), warned) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.3:0"), (unreadable, idle)));
    assert!(
        warned.contains("WARN") && warned.contains("replaced socket drop count is unreadable"),
        "{warned}"
    );
    assert!(warned.contains("not in the kernel UDP socket tables"), "{warned}");
    assert_eq!(shared.swap_lost.load(Ordering::SeqCst), 0);
    assert_eq!(shared.bound.load().listen, "127.0.0.3:0");
    Ok(())
}


#[test]
fn moving_to_another_address_and_back_in_one_interval_binds_again() -> TestResult {
    let first = bound_on("127.0.0.2:0")?;
    let first_listen = first.listen.clone();
    let shared = shared_on(first, ListenerKind::Syslog);
    rebind(&shared, &settings_on("127.0.0.3:0"));
    let back = settings_on(&first_listen);
    rebind(&shared, &back);
    assert_eq!(shared.rebind_failures.load(Ordering::SeqCst), 0);
    assert_eq!(shared.bound.load().listen, first_listen);
    assert!(!back.bind_failed.load(Ordering::SeqCst));
    Ok(())
}


fn zero(_socket: &UdpSocket) -> Result<SocketDrops, DropsUnavailable> {
    Ok(counted(0))
}


fn idle(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Ok(0)
}


fn queued(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Ok(QUEUE_A)
}


fn pending_unreadable(_socket: &UdpSocket) -> Result<u64, DropsUnavailable> {
    Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
}


#[test]
fn a_swap_logs_what_is_still_queued_on_the_outgoing_socket() -> TestResult {
    let shared = shared_on(bound_on("127.0.0.2:0")?, ListenerKind::Syslog);
    let ((), warned) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.3:0"), (zero, queued)));
    assert!(warned.contains("WARN") && warned.contains("pending_bytes=41651"), "{warned}");
    assert!(
        warned.contains("still queued on the replaced socket") && warned.contains("127.0.0.2:"),
        "{warned}"
    );
    let ((), unknown) = logging::captured(|| rebind_with(&shared, &settings_on("127.0.0.4:0"), (zero, pending_unreadable)));
    assert!(
        unknown.contains("pending_bytes=unknown (") && unknown.contains("not in the kernel UDP socket tables"),
        "{unknown}"
    );
    Ok(())
}


#[test]
fn moving_back_while_the_worker_still_holds_the_old_socket_is_refused_and_a_later_reload_binds() -> TestResult {
    let first = bound_on("127.0.0.2:0")?;
    let first_listen = first.listen.clone();
    first.socket.set_read_timeout(Some(HANG_GUARD))?;
    let shared = shared_on(first, ListenerKind::Syslog);
    let held = shared.bound.load_full();
    let (ready, is_ready) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut buffer = [0u8; 1];
        ready.send(()).map_err(|error| error.to_string())?;
        held.socket.recv_from(&mut buffer).map(|_received| ()).map_err(|error| error.to_string())
    });
    is_ready.recv_timeout(HANG_GUARD)?;
    rebind(&shared, &settings_on("127.0.0.3:0"));
    let back = settings_on(&first_listen);
    let (check, _quiet) = logging::captured(|| check_bindable(&shared, &back));
    assert!(matches!(check, Err(ListenError::Bind(_))), "{check:?}");
    let ((), refused) = logging::captured(|| rebind(&shared, &back));
    assert!(
        refused.contains("cannot bind the new listening address") && refused.contains("the old socket is kept"),
        "{refused}"
    );
    assert_eq!(shared.rebind_failures.load(Ordering::SeqCst), 1);
    assert!(back.bind_failed.load(Ordering::SeqCst));
    assert_eq!(shared.bound.load().listen, "127.0.0.3:0");
    UdpSocket::bind("127.0.0.1:0")?.send_to(b"x", &first_listen)?;
    worker.join().map_err(|_panic| "the worker panicked")??;
    let retried = settings_on(&first_listen);
    rebind(&shared, &retried);
    assert_eq!(shared.rebind_failures.load(Ordering::SeqCst), 1);
    assert!(!retried.bind_failed.load(Ordering::SeqCst));
    assert_eq!(shared.bound.load().listen, first_listen);
    Ok(())
}


const FIVE: u64 = 5;


const NAMED_BEFORE: u64 = 2;


const TWO_ROUNDS: usize = 2;


const FOURTH_ROUND: usize = 4;


fn reads_of(table: &Path) -> String {
    format!("{}.reads", table.display())
}


fn counted_reader(path: &Path) -> io::Result<String> {
    let log = reads_of(path);
    let mut line = if fs::exists(&log)? { fs::read_to_string(&log)? } else { String::new() };
    line.push_str("r\n");
    fs::write(&log, &line)?;
    let call = line.lines().count();
    let fails = fs::exists(format!("{}.fail", path.display()))?;
    let after = fs::read_to_string(format!("{}.after", path.display()))?
        .trim()
        .parse::<usize>()
        .map_err(io::Error::other)?;
    if fails {
        Err(io::Error::other("table unreadable"))
    } else if call >= after {
        fs::read_to_string(path)
    } else {
        Ok("h\n".to_string())
    }
}


fn staged_table(row_from_round: usize) -> Result<(TempDir, std::path::PathBuf), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let table = dir.path().join("udp");
    fs::write(&table, TABLE)?;
    fs::write(format!("{}.after", table.display()), row_from_round.to_string())?;
    Ok((dir, table))
}


fn rounds_made(table: &Path) -> Result<usize, Box<dyn Error>> {
    Ok(fs::read_to_string(reads_of(table))?.lines().count())
}


#[test]
fn a_skipped_row_is_read_again_and_the_rounds_are_bounded() -> TestResult {
    let (_dir, listed_second) = staged_table(TWO_ROUNDS)?;
    assert_eq!(value_in_tables(INODE, &[listed_second.as_path()], parse_drops, counted_reader)?, DROPS);
    assert_eq!(rounds_made(&listed_second)?, TWO_ROUNDS);
    let (_dir_never, never) = staged_table(usize::MAX)?;
    let failure = value_in_tables(INODE, &[never.as_path()], parse_drops, counted_reader)
        .err()
        .ok_or("listed")?;
    assert!(matches!(failure, DropsUnavailable::NotListed { reads: MAX_TABLE_READS }), "{failure}");
    assert!(failure.to_string().contains("after 3 reads"), "{failure}");
    assert_eq!(rounds_made(&never)?, MAX_TABLE_READS);
    let (_dir_late, late) = staged_table(FOURTH_ROUND)?;
    assert!(matches!(
        value_in_tables(INODE, &[late.as_path()], parse_drops, counted_reader),
        Err(DropsUnavailable::NotListed { reads: MAX_TABLE_READS })
    ));
    assert_eq!(rounds_made(&late)?, MAX_TABLE_READS);
    Ok(())
}


#[test]
fn a_failed_table_read_is_returned_at_once_and_never_read_again() -> TestResult {
    let (_dir, table) = staged_table(1)?;
    fs::write(format!("{}.fail", table.display()), "x")?;
    assert!(matches!(
        value_in_tables(INODE, &[table.as_path()], parse_drops, counted_reader),
        Err(DropsUnavailable::Table(_))
    ));
    assert_eq!(rounds_made(&table)?, 1);
    Ok(())
}


#[test]
fn a_malformed_row_is_returned_at_once_and_never_read_again() -> TestResult {
    let (_dir, table) = staged_table(1)?;
    fs::write(&table, TABLE.replace(" 17\n", " seventeen\n"))?;
    assert!(matches!(
        value_in_tables(INODE, &[table.as_path()], parse_drops, counted_reader),
        Err(DropsUnavailable::Malformed(_))
    ));
    assert_eq!(rounds_made(&table)?, 1);
    Ok(())
}


#[test]
fn a_return_from_unavailable_names_the_drops_since_the_last_named_count() -> TestResult {
    let bound = bound_on("127.0.0.1:0")?;
    bound.named.store(NAMED_BEFORE, Ordering::SeqCst);
    let (named, warned) = logging::captured(|| log_kernel_drops(&bound, KernelMark::Unavailable, &Ok(counted(FIVE))));
    assert_eq!(named, (KernelMark::Counted(counted(FIVE)), FIVE - NAMED_BEFORE));
    assert!(
        warned.contains("lost=3") && warned.contains("kernel dropped datagrams of this listener"),
        "{warned}"
    );
    assert!(warned.contains("available again"), "{warned}");
    let fresh = bound_on("127.0.0.1:0")?;
    assert_eq!(kernel_lost(KernelMark::Unavailable, &fresh, &Ok(counted(FIVE))), FIVE);
    let (quiet_mark, quiet) = logging::captured(|| log_kernel_drops(&fresh, KernelMark::Unavailable, &Ok(counted(FIVE))));
    assert_eq!(quiet_mark, (KernelMark::Counted(counted(FIVE)), 0));
    assert!(!quiet.contains("kernel dropped"), "{quiet}");
    Ok(())
}
