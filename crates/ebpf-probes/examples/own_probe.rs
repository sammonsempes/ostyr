//! Loads and attaches both probes with the given own tgid (the pid of this process when the first argument is `self`), prints the own skip count per poll.
use ebpf_probes::drain::MAX_DRAIN_PER_POLL;
use ebpf_probes::loader::{attach_probes, poll_exec, prepare_exec_probe_from_bytes};
use ebpf_probes::object::{read_object, EXEC_OBJECT_PATH};
use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::AtomicBool;


const DEFAULT_POLLS: u32 = 40;


fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let mut arguments = std::env::args().skip(1);
    let own = arguments.next().ok_or("usage: own_probe <own tgid|self> [polls]")?;
    let own_tgid = if own == "self" { std::process::id() } else { own.parse()? };
    let polls = arguments.next().map_or(Ok(DEFAULT_POLLS), |text| text.parse())?;
    let bytes = read_object(Path::new(EXEC_OBJECT_PATH))?;
    let mut probe = prepare_exec_probe_from_bytes(&bytes, own_tgid)?;
    attach_probes(&mut probe)?;
    let mut stdout = std::io::stdout();
    writeln!(stdout, "attached own_tgid={own_tgid} pid={}", std::process::id())?;
    stdout.flush()?;
    let stop = AtomicBool::new(false);
    let done = poll_exec(&mut probe, &stop, polls, MAX_DRAIN_PER_POLL, &mut || None, &mut |drains| {
        drains.iter().for_each(|entry| {
            if let Err(error) = writeln!(std::io::stdout(), "{} own_skipped={:?}", entry.name, entry.own_skipped) {
                tracing::warn!("stdout closed: {error}");
            }
        });
    });
    writeln!(stdout, "polled {done} times")?;
    Ok(())
}
