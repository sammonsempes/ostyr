use std::io;
use std::net::{TcpListener, TcpStream};
use std::thread::sleep;
use std::time::Duration;


const ACCEPT_ATTEMPTS: usize = 3000;


const POLL: Duration = Duration::from_millis(10);


pub const READ_GUARD: Duration = Duration::from_secs(30);


/// Accepts one connection within a bounded number of polls, so a code path that sends fewer requests than scripted fails by name.
pub fn accept_guarded(listener: &TcpListener) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let found = (0..ACCEPT_ATTEMPTS).find_map(|_| match listener.accept() {
        Ok((stream, _)) => Some(Ok(stream)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            sleep(POLL);
            None
        }
        Err(error) => Some(Err(error)),
    });
    let stream = found.unwrap_or_else(|| Err(io::Error::new(io::ErrorKind::TimedOut, "hang guard: the expected request never arrived")))?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(READ_GUARD))?;
    Ok(stream)
}
