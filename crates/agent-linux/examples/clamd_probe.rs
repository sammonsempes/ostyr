//! Usage: `clamd_probe <socket> [file ...]`. Pings clamd, asks its version and scans each file, one connection per command. Unix only.
#[cfg(unix)]
use agent_linux::clamd::{ping, scan_stream, version};
#[cfg(unix)]
use std::error::Error;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::{stdout, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::time::Duration;


#[cfg(unix)]
const DEADLINE_SECONDS: u64 = 60;


#[cfg(unix)]
fn open_socket(socket: &Path) -> std::io::Result<UnixStream> {
    let connection = UnixStream::connect(socket)?;
    connection.set_read_timeout(Some(Duration::from_secs(DEADLINE_SECONDS)))?;
    connection.set_write_timeout(Some(Duration::from_secs(DEADLINE_SECONDS)))?;
    Ok(connection)
}


#[cfg(unix)]
fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut arguments = std::env::args_os().skip(1);
    let socket = arguments.next().ok_or("usage: clamd_probe <socket> [file ...]")?;
    writeln!(stdout(), "ping={:?}", ping(open_socket(Path::new(&socket))?))?;
    writeln!(stdout(), "version={:?}", version(open_socket(Path::new(&socket))?))?;
    arguments.try_for_each(|path| {
        let mut file = File::open(&path)?;
        let declared = file.metadata()?.len();
        let verdict = scan_stream(open_socket(Path::new(&socket))?, &mut file, declared);
        writeln!(stdout(), "{} bytes={declared} verdict={verdict:?}", Path::new(&path).display())
    })?;
    Ok(())
}


#[cfg(not(unix))]
fn main() {}
