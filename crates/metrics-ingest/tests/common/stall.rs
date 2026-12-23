use crate::stub::read_checked;
use std::io;
use std::net::TcpListener;
use std::sync::mpsc::Receiver;
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const HANG_GUARD: Duration = Duration::from_secs(60);


/// Accepts one connection and stays silent until `release` fires; the flag is true when a whole request arrived, a silent release is an error.
pub fn stall(listener: TcpListener, release: Receiver<()>) -> JoinHandle<io::Result<bool>> {
    spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let (_, complete) = read_checked(&mut stream)?;
        release.recv_timeout(HANG_GUARD).map_err(io::Error::other)?;
        Ok(complete)
    })
}
