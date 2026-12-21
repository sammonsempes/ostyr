//! Live proof tool: `av_scan_proof run <path> [stop-after-seconds]` runs one production scan; `av_scan_proof busy <path>` admits two scans.
use agent_command::model::{Action, Command, KeyClass, NONCE_LENGTH};
use agent_windows::av_scan::{admit_scan, run_scan, scan_permit, scan_queue};
use agent_windows::run::run_process;
use std::env;
use std::error::Error;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;


const SECOND: u64 = 2;


const USAGE: &str = "usage: av_scan_proof run <path> [stop-after-seconds] | busy <path>";


fn command(path: &str, sequence: u64) -> Command {
    Command {
        key_id: "lab".to_owned(),
        key_class: KeyClass::Routine,
        agent_id: "lab".to_owned(),
        tenant: "lab".to_owned(),
        issued_at: 1,
        expires_at: SECOND,
        sequence,
        nonce: [0; NONCE_LENGTH],
        action: Action::AvScan { path: path.to_owned() },
    }
}


fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let mut arguments = env::args().skip(1);
    let mode = arguments.next().ok_or(USAGE)?;
    let path = arguments.next().ok_or(USAGE)?;
    let stop_after = arguments.next().map(|text| text.parse::<u64>()).transpose()?;
    let mut out = std::io::stdout();
    if mode == "busy" {
        let permit = scan_permit();
        let (sender, _jobs) = scan_queue();
        writeln!(out, "first={:?}", admit_scan(&permit, &sender, &command(&path, 1)))?;
        writeln!(out, "second={:?}", admit_scan(&permit, &sender, &command(&path, SECOND)))?;
    } else {
        let stop = Arc::new(AtomicBool::new(false));
        if let Some(seconds) = stop_after {
            let flag = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(seconds));
                flag.store(true, Ordering::SeqCst);
            });
        }
        let permit = scan_permit();
        let (sender, mut jobs) = scan_queue();
        let admitted = admit_scan(&permit, &sender, &command(&path, 1));
        writeln!(out, "admitted={admitted:?}")?;
        if let Ok(job) = jobs.try_recv() {
            let settled = run_scan(run_process, &job.path, &stop);
            writeln!(out, "settled={settled:?}")?;
        }
    }
    Ok(())
}
