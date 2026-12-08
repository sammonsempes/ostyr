use core_config::types::ReloadBody;
use std::fs;
use std::io;
use std::thread::{Builder, JoinHandle};


pub const FIRST_NAME: &str = "slab7-first";


pub const SECOND_NAME: &str = "slab7-second";


pub const EAGAIN: i32 = 11;


pub fn threads_named(name: &str) -> io::Result<usize> {
    let names = fs::read_dir("/proc/self/task")?
        .map(|task| task.map(|entry| fs::read_to_string(entry.path().join("comm"))))
        .map(|read| read.and_then(|comm| comm.or_else(vanished_thread)))
        .collect::<io::Result<Vec<String>>>()?;
    Ok(names.iter().filter(|comm| comm.trim_end() == name).count())
}


fn vanished_thread(error: io::Error) -> io::Result<String> {
    if error.kind() == io::ErrorKind::NotFound {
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


pub fn refuse_seeing_first(_body: ReloadBody) -> io::Result<JoinHandle<()>> {
    let seen_one = threads_named(FIRST_NAME)? == 1;
    let kind = if seen_one {
        io::ErrorKind::OutOfMemory
    } else {
        io::ErrorKind::Interrupted
    };
    Err(io::Error::from(kind))
}
