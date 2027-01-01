use crate::failing_writer::FailingWriter;
use crate::sample::entry;
use crate::types::TestResult;
use core_audit::log::{append, can_write, genesis_log, new_log, no_sync, AuditLog, LogState};
use core_audit::model::GENESIS_HASH;
use std::io::{self, Write};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;


const HANG_GUARD: Duration = Duration::from_secs(600);


fn failing_sync<Output>(_writer: &mut Output) -> io::Result<()> {
    Err(io::Error::other("injected sync failure"))
}


fn refuses_after_an_append<Output: Write>(log: &AuditLog<Output>) -> TestResult {
    assert!(can_write(log));
    assert!(append(log, entry(0)?).is_err());
    assert!(!can_write(log));
    assert!(append(log, entry(1)?).is_err());
    assert!(!can_write(log));
    Ok(())
}


#[test]
fn a_failed_write_flush_or_sync_says_that_the_log_cannot_be_written() -> TestResult {
    let sound = FailingWriter {
        fail_write: false,
        fail_flush: false,
    };
    refuses_after_an_append(&genesis_log(FailingWriter { fail_write: true, ..sound }))?;
    refuses_after_an_append(&genesis_log(FailingWriter { fail_flush: true, ..sound }))?;
    refuses_after_an_append(&new_log(sound, GENESIS_HASH, failing_sync))?;
    let log = genesis_log(sound);
    append(&log, entry(0)?)?;
    assert!(can_write(&log));
    Ok(())
}


#[test]
fn a_new_state_in_the_place_of_a_poisoned_one_says_yes_after_its_first_record() -> TestResult {
    let log = new_log(Vec::new(), GENESIS_HASH, no_sync);
    log.state.lock().map_err(|_| "poisoned")?.poisoned = true;
    assert!(append(&log, entry(0)?).is_err());
    assert!(!can_write(&log));
    *log.state.lock().map_err(|_| "poisoned")? = LogState {
        writer: Vec::new(),
        head: GENESIS_HASH.to_owned(),
        poisoned: false,
    };
    append(&log, entry(1)?)?;
    assert!(can_write(&log));
    Ok(())
}


struct PanickingWriter;


impl Write for PanickingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        assert!(buffer.is_empty(), "injected panic");
        Ok(0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_panic_in_the_writer_says_that_the_log_cannot_be_written() -> TestResult {
    let log = Arc::new(genesis_log(PanickingWriter));
    let shared = Arc::clone(&log);
    let first = entry(0)?;
    assert!(thread::spawn(move || append(&shared, first).is_ok()).join().is_err());
    assert!(!can_write(&log));
    Ok(())
}


#[test]
fn a_state_poisoned_by_another_holder_says_no_after_the_refused_append() -> TestResult {
    let log = Arc::new(genesis_log(Vec::new()));
    let shared = Arc::clone(&log);
    let holder = thread::spawn(move || {
        let held = shared.state.lock().unwrap_or_else(PoisonError::into_inner);
        assert!(held.poisoned, "injected panic");
    });
    assert!(holder.join().is_err());
    assert!(append(&log, entry(0)?).is_err());
    assert!(!can_write(&log));
    Ok(())
}


struct HeldWriter {
    entered: Sender<()>,
    release: Mutex<Receiver<()>>,
}


impl Write for HeldWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.entered.send(()).map_err(io::Error::other)?;
        self.release
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(HANG_GUARD)
            .map_err(io::Error::other)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_answer_is_given_while_an_append_is_held_inside_its_write() -> TestResult {
    let (entered, inside) = channel();
    let (go, release) = channel();
    let log = Arc::new(genesis_log(HeldWriter {
        entered,
        release: Mutex::new(release),
    }));
    let writing = Arc::clone(&log);
    let first = entry(0)?;
    let writer = thread::spawn(move || append(&writing, first).is_ok());
    inside.recv_timeout(HANG_GUARD)?;
    let (answer, answered) = channel();
    let asked = Arc::clone(&log);
    let reader = thread::spawn(move || answer.send(can_write(&asked)));
    let given = answered.recv_timeout(Duration::from_secs(ANSWER_GUARD_SECONDS));
    go.send(())?;
    assert!(given?);
    assert!(writer.join().map_err(|_| "the writer panicked")?);
    reader.join().map_err(|_| "the reader panicked")??;
    Ok(())
}


const ANSWER_GUARD_SECONDS: u64 = 60;
