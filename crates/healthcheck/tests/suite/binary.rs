use std::io;
use std::process::Command;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-healthcheck");


#[test]
fn binary_prints_usage_and_exits_one() -> io::Result<()> {
    let output = Command::new(PROGRAM).output()?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, b"usage\n");
    Ok(())
}


#[test]
fn binary_exits_zero_on_a_fresh_file_and_a_listener() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("beat");
    std::fs::write(&path, b"x")?;
    let fresh = Command::new(PROGRAM).arg("file-age").arg(&path).arg("60").output()?;
    assert_eq!(fresh.status.code(), Some(0));
    assert_eq!(fresh.stdout, b"ok\n");
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let connected = Command::new(PROGRAM)
        .arg("tcp")
        .arg(listener.local_addr()?.to_string())
        .arg("1000")
        .output()?;
    assert_eq!(connected.status.code(), Some(0));
    Ok(())
}
