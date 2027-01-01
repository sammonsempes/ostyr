use std::io::{self, Read};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;


const MAX_PENDING: usize = 64;


const FOREIGN_WAIT: Duration = Duration::from_millis(200);


const OWN_MARKER: &str = "x-clickhouse-user";


const CHUNK: usize = 4096;


const ZERO: u8 = 0;


/// True unless a pending connection carries the code under test's own request (its user header): a bare foreign connect never counts.
pub fn untouched(listener: &TcpListener) -> io::Result<bool> {
    listener.set_nonblocking(true)?;
    let pending = (0..MAX_PENDING)
        .map_while(|_| match listener.accept() {
            Ok((stream, _)) => Some(Ok(stream)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<io::Result<Vec<_>>>()?;
    let carried = pending.into_iter().map(carries_marker).collect::<io::Result<Vec<_>>>()?;
    Ok(!carried.contains(&true))
}


fn carries_marker(mut stream: TcpStream) -> io::Result<bool> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(FOREIGN_WAIT))?;
    let mut chunk = [ZERO; CHUNK];
    let count = match stream.read(&mut chunk) {
        Ok(count) => Ok(count),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(0)
        }
        Err(error) => Err(error),
    }?;
    Ok(String::from_utf8_lossy(chunk.get(..count).unwrap_or(&[]))
        .to_lowercase()
        .contains(OWN_MARKER))
}
