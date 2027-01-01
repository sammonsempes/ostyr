use healthcheck::model::{FileFacts, Outcome};
use healthcheck::probe::{check_file_age, check_tcp, classify_age, classify_connect, connect_real, error_kind, now_real, stat_real};
use socket2::{Domain, SockAddr, Socket, Type};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};


const FROZEN_SECONDS: u64 = 1_000_000;


const MAX_AGE_SECONDS: u64 = 100;


const SKEW_SECONDS: u64 = 60;


const LOOPBACK: [u8; 4] = [127, 0, 0, 1];


const DEADLINE: Duration = Duration::from_millis(500);


fn frozen() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(FROZEN_SECONDS)
}


fn failing(kind: ErrorKind) -> io::Result<()> {
    Err(io::Error::from(kind))
}


fn connect_ok(_: &SocketAddr, _: Duration) -> io::Result<()> {
    Ok(())
}


fn connect_refused(_: &SocketAddr, _: Duration) -> io::Result<()> {
    failing(ErrorKind::ConnectionRefused)
}


fn connect_timed_out(_: &SocketAddr, _: Duration) -> io::Result<()> {
    failing(ErrorKind::TimedOut)
}


fn connect_would_block(_: &SocketAddr, _: Duration) -> io::Result<()> {
    failing(ErrorKind::WouldBlock)
}


fn connect_unreachable(_: &SocketAddr, _: Duration) -> io::Result<()> {
    failing(ErrorKind::NetworkUnreachable)
}


fn stat_denied(_: &Path) -> io::Result<FileFacts> {
    Err(io::Error::from(ErrorKind::PermissionDenied))
}


fn stat_no_mtime(_: &Path) -> io::Result<FileFacts> {
    Ok(FileFacts {
        is_file: true,
        modified: Err(ErrorKind::Unsupported),
    })
}


fn address() -> SocketAddr {
    SocketAddr::from((LOOPBACK, 1))
}


#[test]
fn tcp_outcomes_follow_the_connect_error_kind() -> io::Result<()> {
    assert_eq!(check_tcp(&address(), DEADLINE, connect_ok), Outcome::Ok);
    assert_eq!(check_tcp(&address(), DEADLINE, connect_refused), Outcome::Refused);
    assert_eq!(check_tcp(&address(), DEADLINE, connect_timed_out), Outcome::Timeout);
    assert_eq!(check_tcp(&address(), DEADLINE, connect_would_block), Outcome::Timeout);
    assert_eq!(
        check_tcp(&address(), DEADLINE, connect_unreachable),
        Outcome::Failed(ErrorKind::NetworkUnreachable)
    );
    assert_eq!(
        classify_connect(ErrorKind::PermissionDenied),
        Outcome::Failed(ErrorKind::PermissionDenied)
    );
    Ok(())
}


#[test]
fn real_connect_reaches_a_listener() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    assert_eq!(check_tcp(&listener.local_addr()?, DEADLINE, connect_real), Outcome::Ok);
    Ok(())
}


#[test]
fn real_connect_is_refused_on_a_bound_non_listening_socket() -> io::Result<()> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SockAddr::from(SocketAddr::from((LOOPBACK, 0))))?;
    let bound = socket.local_addr()?.as_socket().ok_or_else(|| io::Error::from(ErrorKind::InvalidData))?;
    assert_eq!(check_tcp(&bound, DEADLINE, connect_real), Outcome::Refused);
    drop(socket);
    Ok(())
}


#[test]
fn age_edges() -> io::Result<()> {
    let max = Duration::from_secs(MAX_AGE_SECONDS);
    let aged = |seconds: u64| frozen() - Duration::from_secs(seconds);
    assert_eq!(classify_age(frozen(), aged(0), max), Outcome::Ok);
    assert_eq!(classify_age(frozen(), aged(MAX_AGE_SECONDS), max), Outcome::Ok);
    assert_eq!(classify_age(frozen(), aged(MAX_AGE_SECONDS + 1), max), Outcome::Stale);
    let ahead = |seconds: u64| frozen() + Duration::from_secs(seconds);
    assert_eq!(classify_age(frozen(), ahead(SKEW_SECONDS), max), Outcome::Ok);
    assert_eq!(classify_age(frozen(), ahead(SKEW_SECONDS + 1), max), Outcome::Future);
    Ok(())
}


fn frozen_now() -> SystemTime {
    frozen()
}


fn file_with_age(directory: &Path, name: &str, modified: SystemTime) -> io::Result<std::path::PathBuf> {
    let path = directory.join(name);
    File::create(&path)?.set_modified(modified)?;
    Ok(path)
}


#[test]
fn file_age_on_real_files_with_a_frozen_clock() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let max = Duration::from_secs(MAX_AGE_SECONDS);
    let check = |path: &Path| check_file_age(path, max, frozen_now, stat_real);
    let at_max = file_with_age(directory.path(), "max", frozen() - max)?;
    let past_max = file_with_age(directory.path(), "past", frozen() - max - Duration::from_secs(1))?;
    let at_skew = file_with_age(directory.path(), "skew", frozen() + Duration::from_secs(SKEW_SECONDS))?;
    let past_skew = file_with_age(directory.path(), "future", frozen() + Duration::from_secs(SKEW_SECONDS + 1))?;
    assert_eq!(check(&at_max), Outcome::Ok);
    assert_eq!(check(&past_max), Outcome::Stale);
    assert_eq!(check(&at_skew), Outcome::Ok);
    assert_eq!(check(&past_skew), Outcome::Future);
    assert_eq!(check(&directory.path().join("absent")), Outcome::Missing);
    assert_eq!(check(directory.path()), Outcome::NotRegular);
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_symlink_is_not_followed() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let target = file_with_age(directory.path(), "target", frozen())?;
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(&target, &link)?;
    let max = Duration::from_secs(MAX_AGE_SECONDS);
    assert_eq!(check_file_age(&target, max, frozen_now, stat_real), Outcome::Ok);
    assert_eq!(check_file_age(&link, max, frozen_now, stat_real), Outcome::NotRegular);
    Ok(())
}


#[test]
fn other_io_errors_are_named_by_kind() -> io::Result<()> {
    let max = Duration::from_secs(MAX_AGE_SECONDS);
    let path = Path::new("/x");
    assert_eq!(
        check_file_age(path, max, frozen_now, stat_denied),
        Outcome::Failed(ErrorKind::PermissionDenied)
    );
    assert_eq!(
        check_file_age(path, max, frozen_now, stat_no_mtime),
        Outcome::Failed(ErrorKind::Unsupported)
    );
    Ok(())
}


#[test]
fn real_clock_is_after_the_epoch() -> io::Result<()> {
    assert!(now_real() > UNIX_EPOCH);
    Ok(())
}


#[test]
fn error_kind_keeps_only_the_kind() -> io::Result<()> {
    assert_eq!(error_kind(io::Error::new(ErrorKind::Unsupported, "secret text")), ErrorKind::Unsupported);
    Ok(())
}
