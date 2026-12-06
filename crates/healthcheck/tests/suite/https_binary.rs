use super::tls::{pki, reply_with, serve};
use std::error::Error;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Output};


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-healthcheck");


const MARKER_SAN: &str = "marker-san.test";


const MARKER_REASON: &str = "MARKER-REASON";


fn run_https(address: SocketAddr, ca: &Path, name: &str) -> io::Result<Output> {
    Command::new(PROGRAM)
        .arg("https")
        .arg(address.to_string())
        .arg(name)
        .arg(ca)
        .arg("/health")
        .arg("5000")
        .output()
}


#[test]
fn https_stdout_never_holds_peer_text() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let served = pki(&[MARKER_SAN], Vec::new())?;
    let ca = directory.path().join("ca.pem");
    std::fs::write(&ca, &served.ca_pem)?;
    let wrong_name = serve(served.config.clone(), reply_with(Vec::new()))?;
    let tls = run_https(wrong_name.address, &ca, "platform")?;
    assert_eq!(tls.status.code(), Some(1));
    assert_eq!(tls.stdout, b"tls\n");
    let not_found = serve(
        served.config.clone(),
        reply_with(format!("HTTP/1.1 404 {MARKER_REASON}\r\n\r\n").into_bytes()),
    )?;
    let status = run_https(not_found.address, &ca, MARKER_SAN)?;
    assert_eq!(status.stdout, b"status 404\n");
    let healthy = serve(served.config.clone(), reply_with(b"HTTP/1.1 200 OK\r\n\r\n".to_vec()))?;
    let good = run_https(healthy.address, &ca, MARKER_SAN)?;
    assert_eq!(good.status.code(), Some(0));
    assert_eq!(good.stdout, b"ok\n");
    let everything = [tls.stdout, tls.stderr, status.stdout, status.stderr, good.stderr].concat();
    let text = String::from_utf8_lossy(&everything);
    assert!(!text.contains(MARKER_SAN) && !text.contains(MARKER_REASON));
    Ok(())
}
