use core_config::types::ReloadBody;
use std::fs;
use std::io;
use std::thread::{sleep, Builder, JoinHandle};
use std::time::Duration;


pub const FIRST_NAME: &str = "slab7-first";


pub const SECOND_NAME: &str = "slab7-second";


pub const EAGAIN: i32 = 11;


pub const ESRCH: i32 = 3;


pub fn threads_named(name: &str) -> io::Result<usize> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .map(|read| read.and_then(|comm| comm.or_else(vanished_thread)))
        .collect::<io::Result<Vec<String>>>()?;
    Ok(names.iter().filter(|comm| comm.trim_end() == name).count())
}


fn vanished_thread(error: io::Error) -> io::Result<String> {
    if error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(ESRCH) {
        Ok(String::new())
    } else {
        Err(error)
    }
}


pub fn refuse(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Err(io::Error::from_raw_os_error(EAGAIN))
}


pub fn spawn_first(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Builder::new().name(FIRST_NAME.to_string()).spawn(body)
}


pub fn spawn_second(body: ReloadBody) -> io::Result<JoinHandle<()>> {
    Builder::new().name(SECOND_NAME.to_string()).spawn(body)
}


const NAME_POLLS: usize = 200_000;


const NAME_POLL_PAUSE: Duration = Duration::from_millis(1);


fn poll_until(wanted: usize, what: &str) -> io::Result<()> {
    let reached = (0..NAME_POLLS).try_fold(false, |seen, _| {
        if seen {
            Ok(seen)
        } else {
            sleep(NAME_POLL_PAUSE);
            threads_named(FIRST_NAME).map(|count| count == wanted)
        }
    })?;
    if reached {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the {what} thread count never reached {wanted}"),
        ))
    }
}


pub fn first_gone() -> io::Result<()> {
    poll_until(0, "first reload")
}


pub fn refuse_seeing_first(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    poll_until(1, "first reload")?;
    Err(io::Error::from(io::ErrorKind::OutOfMemory))
}
