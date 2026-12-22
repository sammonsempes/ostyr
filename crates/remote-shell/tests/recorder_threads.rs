#![cfg(target_os = "linux")]


mod common;
#[path = "common/gate.rs"]
mod gate;


use common::types::TestResult;
use gate::{new_gate, open_gate, wait_gate, Gate};
use remote_shell::recorder::{recorder_finish, start_recorder};
use remote_shell::recorder_model::{FinishReport, RecorderSlots, RECORDER_THREAD_NAME};
use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;


const TINY: Duration = Duration::from_millis(50);


const POLLS: u32 = 3000;


const POLL_PAUSE: Duration = Duration::from_millis(10);


const TASKS: &str = "/proc/self/task";


struct Hung {
    gate: Arc<Gate>,
}


impl Write for Hung {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        wait_gate(&self.gate);
        Ok(())
    }
}


fn named_threads() -> Result<usize, io::Error> {
    let mut count = 0;
    for entry in fs::read_dir(TASKS)? {
        let comm = fs::read_to_string(entry?.path().join("comm"));
        count += usize::from(comm.is_ok_and(|name| name.trim() == RECORDER_THREAD_NAME));
    }
    Ok(count)
}


fn threads_reach(expected: usize) -> bool {
    (0..POLLS).any(|_attempt| {
        let reached = named_threads().is_ok_and(|count| count == expected);
        if !reached {
            thread::sleep(POLL_PAUSE);
        }
        reached
    })
}


#[test]
fn a_detached_recorder_thread_exists_until_its_disk_answers_then_it_is_gone() -> TestResult {
    let gate = new_gate();
    let slots = RecorderSlots {
        held: Arc::new(Mutex::new(0)),
        cap: 1,
    };
    let recorder = start_recorder(&slots, Box::new(Hung { gate: gate.clone() }), Box::new(|| Ok(())), 1)?;
    assert_eq!(recorder_finish(recorder, TINY), FinishReport::Detached);
    assert!(threads_reach(1));
    open_gate(&gate);
    assert!(threads_reach(0));
    Ok(())
}
