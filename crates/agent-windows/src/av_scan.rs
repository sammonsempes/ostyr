//! The `AvScan` executor: one custom scan of a path by Defender's `MpCmdRun.exe`, on a worker of its own beside the admin worker.

use crate::dispatch::{finish_order, AdminEnv, AdminKind, AdminOrder, MAX_ORDER_POLLS};
use crate::error::RunError;
use crate::isolation::joined;
use crate::model::{RunEnd, RunRequest};
use crate::serve::error_line;
use crate::types::{RunFn, Settled};
use agent_channel::blocking::start_on_thread;
use agent_channel::model::ExecuteRefusal;
use agent_channel::types::ExecuteFn;
use agent_command::action::valid_windows_scan_path;
use agent_command::model::{Action, Command};
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{error, info, warn};


/// The one program of a scan, never a setting and never searched for.
pub const MPCMDRUN_PATH: &str = r"C:\Program Files\Windows Defender\MpCmdRun.exe";


/// The fixed arguments before the path: a custom scan; no `-DisableRemediation`, so Defender applies its own action and writes its own events.
pub const SCAN_ARGUMENTS: [&str; 4] = ["-Scan", "-ScanType", "3", "-File"];


/// The child is killed and reaped at this deadline and the result is `timeout`.
pub const AV_SCAN_DEADLINE_SECONDS: u64 = 3_600;


/// The tool's text is read through this cap and discarded.
pub const AV_SCAN_MAX_OUTPUT_BYTES: usize = 65_536;


/// The queue of the scan worker holds one order.
pub const SCAN_QUEUE: usize = 1;


/// The thread name of the scan run.
pub const AV_SCAN_THREAD: &str = "av-scan";


/// Exit 0: the tool ended and nothing is proved about any file (a threat found and a file skipped both exit 0), so it is an error word.
pub const WORD_SCAN_ENDED: &str = "scan_ended";


/// Any non-zero or absent exit code: a busy or stopped Defender and a missing path share the same codes.
pub const WORD_FAILED: &str = "failed";


/// The tool is not on this host.
pub const WORD_DEFENDER_UNAVAILABLE: &str = "defender_unavailable";


/// What the log says in place of a number when the tool ended without an exit code.
pub const EXIT_CODE_ABSENT: &str = "absent";


pub const WORD_TIMEOUT: &str = "timeout";


pub const WORD_OUTPUT_CAPPED: &str = "output_capped";


/// One accepted scan: the order, the path (kept here only, never logged or audited) and the permit it holds until its audit and outcome are written.
pub struct ScanJob {
    pub order: AdminOrder,
    pub path: String,
    pub permit: OwnedSemaphorePermit,
}


/// The single scan permit.
pub fn scan_permit() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(1))
}


pub fn scan_queue() -> (Sender<ScanJob>, Receiver<ScanJob>) {
    channel(SCAN_QUEUE)
}


/// The path of a verified `AvScan` command in the Windows drive form; any other command or path is `Invalid`, logged by kind and reason only.
pub fn scan_path(command: &Command) -> Result<&str, ExecuteRefusal> {
    match &command.action {
        Action::AvScan { path } if valid_windows_scan_path(path) => Ok(path),
        _ => {
            let sequence = command.sequence;
            warn!(kind = "av_scan", reason = "unsupported_path_form", sequence, "scan refused at admission");
            Err(ExecuteRefusal::Invalid)
        }
    }
}


/// Admission: the path form, then the permit, then the queue; a held permit is `Busy`, logged `scan_busy`.
pub fn admit_scan(permit: &Arc<Semaphore>, queue: &Sender<ScanJob>, command: &Command) -> Result<(), ExecuteRefusal> {
    let path = scan_path(command)?;
    let sequence = command.sequence;
    let held = Arc::clone(permit).try_acquire_owned().map_err(|_| {
        warn!(kind = "av_scan", reason = "scan_busy", sequence, "scan command refused, command lost");
        ExecuteRefusal::Busy
    })?;
    let job = ScanJob {
        order: AdminOrder {
            kind: AdminKind::AvScan,
            key_class: command.key_class,
            sequence,
            issued_at: command.issued_at,
        },
        path: path.to_owned(),
        permit: held,
    };
    queue.try_send(job).map_err(|refused| {
        let closed = matches!(refused, TrySendError::Closed(_));
        warn!(kind = "av_scan", reason = "scan_busy", sequence, closed, "scan queue closed");
        ExecuteRefusal::Busy
    })
}


/// The executor of `AvScan`: it admits the command and returns at once.
pub fn av_scan_execute_fn(permit: Arc<Semaphore>, queue: Sender<ScanJob>) -> Box<ExecuteFn<'static>> {
    Box::new(move |command| admit_scan(&permit, &queue, &command))
}


/// The argument vector: the fixed words, then the path as one separate argument.
pub fn scan_args(path: &str) -> Vec<String> {
    SCAN_ARGUMENTS
        .iter()
        .map(|word| (*word).to_owned())
        .chain(std::iter::once(path.to_owned()))
        .collect()
}


/// The exit code as the log shows it.
pub fn exit_code_text(code: Option<i32>) -> String {
    code.map_or_else(|| EXIT_CODE_ABSENT.to_owned(), |number| number.to_string())
}


/// The word of a run that could not be made: a missing tool has its own.
pub fn run_error_word(failure: &RunError) -> &'static str {
    match failure {
        RunError::Spawn(cause) if cause.kind() == ErrorKind::NotFound => WORD_DEFENDER_UNAVAILABLE,
        _ => WORD_FAILED,
    }
}


/// The fixed word of one run, never a success; an exit code goes to the log only and the tool's text never leaves the sink.
pub fn scan_word(ended: &Result<RunEnd, RunError>) -> &'static str {
    match ended {
        Ok(RunEnd::Done) => WORD_SCAN_ENDED,
        Ok(RunEnd::Failed(code)) => {
            let number = exit_code_text(*code);
            warn!(kind = "av_scan", number, "scan tool ended without success");
            WORD_FAILED
        }
        Ok(RunEnd::Capped) => WORD_OUTPUT_CAPPED,
        Ok(RunEnd::Deadline) => WORD_TIMEOUT,
        Err(failure) => {
            let text = error_line(failure);
            error!(kind = "av_scan", failure = %text, "scan tool could not run");
            run_error_word(failure)
        }
    }
}


/// Runs the scan on the calling thread: the output is read within the cap and dropped.
pub fn run_scan(runner: RunFn, path: &str, stop: &AtomicBool) -> Settled {
    let args = scan_args(path);
    let request = RunRequest {
        program: MPCMDRUN_PATH,
        args: &args,
        max_bytes: AV_SCAN_MAX_OUTPUT_BYTES,
        deadline_seconds: AV_SCAN_DEADLINE_SECONDS,
        environment: None,
        stop: Some(stop),
    };
    (Err(scan_word(&runner(&request, &mut |_chunk| {}))), None)
}


/// Runs one scan on its own named thread; a thread that cannot start or is lost is a fixed word.
pub async fn scan_order(env: &AdminEnv, runner: RunFn, path: String, stop: &Arc<AtomicBool>) -> Settled {
    let flag = Arc::clone(stop);
    let started = start_on_thread(env.isolation.spawn, AV_SCAN_THREAD, move || run_scan(runner, &path, &flag));
    match joined(started).await {
        Ok(settled) => settled,
        Err(failure) => {
            error!(%failure, "the scan did not finish");
            (Err(crate::isolation::REASON_WORKER_UNAVAILABLE), None)
        }
    }
}


/// One job at a time, its permit held until the audit and the outcome are written; once `stopping` is set a queued job is logged lost.
pub async fn run_scan_worker(mut jobs: Receiver<ScanJob>, env: &AdminEnv, runner: RunFn, stopping: &Arc<AtomicBool>, max_polls: u64) -> u64 {
    let mut settled = 0;
    let mut polls = 0;
    let mut open = true;
    while open && polls < max_polls.min(MAX_ORDER_POLLS) {
        polls += 1;
        match jobs.recv().await {
            Some(job) if stopping.load(Ordering::SeqCst) => {
                let sequence = job.order.sequence;
                warn!(kind = "av_scan", sequence, "scan not started at stop, command lost");
            }
            Some(job) => {
                let ScanJob {
                    order,
                    path,
                    permit: _permit,
                } = job;
                let result = scan_order(env, runner, path, stopping).await;
                info!(kind = "av_scan", sequence = order.sequence, "scan settled");
                finish_order(env, order, result).await;
                settled += 1;
            }
            None => open = false,
        }
    }
    settled
}
