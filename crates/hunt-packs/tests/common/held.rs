use crate::stub::{accept_guarded, serve, serve_check};
use std::cell::Cell;
use std::io;
use std::net::TcpListener;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;


const HANG_GUARD: Duration = Duration::from_secs(60);


/// Far above the hang guard: only the time given to the read can end it.
const CHECK_LEFT: Duration = Duration::from_secs(600);


const READ_LEFT: Duration = Duration::from_millis(300);


pub const CHECK_AND_READ: u32 = 2;


/// The injected clock: the settings check has all the time it needs, whatever the machine, and every later request a short rest.
pub fn left_after_the_check(asked: &Cell<u32>) -> Duration {
    let before = asked.get();
    asked.set(before + 1);
    if before == 0 {
        CHECK_LEFT
    } else {
        READ_LEFT
    }
}


/// Answers the settings check, then nothing until the caller has its result; a read that outlives the hang guard gets an empty page, never the expected error.
pub fn hold_read(listener: TcpListener) -> (Sender<()>, JoinHandle<io::Result<()>>) {
    let (release, released) = channel::<()>();
    let stand_in = spawn(move || {
        serve_check(&listener)?;
        match released.recv_timeout(HANG_GUARD) {
            Err(RecvTimeoutError::Timeout) => serve(accept_guarded(&listener)?, "200 OK", "", b"").map(|_request| ()),
            Ok(()) | Err(RecvTimeoutError::Disconnected) => Ok(()),
        }
    });
    (release, stand_in)
}
