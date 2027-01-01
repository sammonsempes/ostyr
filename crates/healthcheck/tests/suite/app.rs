use healthcheck::app::{exit_status, report, run};
use healthcheck::model::{FileFacts, Outcome};
use std::ffi::OsString;
use std::io::{self, ErrorKind, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};


const NOT_FOUND: u16 = 404;


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn connect_ok(_: &SocketAddr, _: Duration) -> io::Result<()> {
    Ok(())
}


fn stat_file(_: &Path) -> io::Result<FileFacts> {
    Ok(FileFacts {
        is_file: true,
        modified: Ok(UNIX_EPOCH),
    })
}


fn now() -> SystemTime {
    UNIX_EPOCH
}


fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}


#[test]
fn run_dispatches_each_mode() -> io::Result<()> {
    assert_eq!(run(&args(&["tcp", "127.0.0.1:1", "500"]), connect_ok, stat_file, now), Outcome::Ok);
    assert_eq!(run(&args(&["file-age", "/x", "5"]), connect_ok, stat_file, now), Outcome::Ok);
    let missing_ca = args(&["https", "127.0.0.1:1", "platform", "/absent-ca.pem", "/health", "500"]);
    assert_eq!(run(&missing_ca, connect_ok, stat_file, now), Outcome::Ca);
    assert_eq!(run(&args(&["nope"]), connect_ok, stat_file, now), Outcome::Usage);
    Ok(())
}


#[test]
fn every_line_is_fixed_text() -> io::Result<()> {
    let lines = [
        (Outcome::Ok, "ok"),
        (Outcome::Refused, "refused"),
        (Outcome::Timeout, "timeout"),
        (Outcome::Stale, "stale"),
        (Outcome::Missing, "missing"),
        (Outcome::NotRegular, "not a regular file"),
        (Outcome::Future, "future"),
        (Outcome::Usage, "usage"),
        (Outcome::Ca, "ca"),
        (Outcome::Tls, "tls"),
        (Outcome::BadReply, "bad reply"),
        (Outcome::Status(NOT_FOUND), "status 404"),
        (Outcome::Failed(ErrorKind::PermissionDenied), "failed PermissionDenied"),
    ];
    lines.iter().for_each(|(outcome, text)| assert_eq!(outcome.to_string(), *text));
    Ok(())
}


#[test]
fn exit_status_is_zero_or_one() -> io::Result<()> {
    assert_eq!(exit_status(&Outcome::Ok), 0);
    assert_eq!(exit_status(&Outcome::Usage), 1);
    assert_eq!(exit_status(&Outcome::Failed(ErrorKind::Other)), 1);
    Ok(())
}


#[test]
fn report_writes_one_line_and_survives_a_dead_stdout() -> io::Result<()> {
    let mut buffer = Vec::new();
    assert_eq!(report(&Outcome::Stale, &mut buffer), 1);
    assert_eq!(buffer, b"stale\n");
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(io::sink).finish())
        .map_err(|_| io::Error::from(ErrorKind::AlreadyExists))?;
    assert_eq!(report(&Outcome::Ok, &mut FailingWriter), 1);
    Ok(())
}
