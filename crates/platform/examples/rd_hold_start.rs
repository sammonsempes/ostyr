//! Usage: `rd_hold_start <module.yaml>`: runs the platform in this process with the listener held shut; prints `held` once startup waits on it, releases on one stdin line.
#[cfg(unix)]
mod body {
    use core_api::server::new_listener;
    use core_api::types::SharedListener;
    use core_config::main_helpers::checked_multi_thread_runtime;
    use platform::serve::{run_on, runtime_with};
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::process::ExitCode;
    use std::sync::mpsc::{channel, Sender};
    use std::thread::{sleep, spawn};
    use std::time::Duration;


    const WAIT_POLLS: u32 = 1_200;


    const POLL: Duration = Duration::from_millis(100);


    fn hold(listener: &SharedListener, locked: &Sender<()>) -> Result<(), Box<dyn Error>> {
        let guard = listener.current.lock().map_err(|_poisoned| "the listener lock is poisoned")?;
        locked.send(())?;
        (0..WAIT_POLLS)
            .find_map(|_attempt| {
                listener.state.get().cloned().or_else(|| {
                    sleep(POLL);
                    None
                })
            })
            .ok_or("the platform never reached its listener")?;
        let mut out = stdout();
        writeln!(out, "held")?;
        out.flush()?;
        let mut line = String::new();
        stdin().lock().read_line(&mut line)?;
        drop(guard);
        Ok(())
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let listener = new_listener();
        let holding = listener.clone();
        let (locked, is_locked) = channel();
        spawn(move || {
            if let Err(error) = hold(&holding, &locked) {
                tracing::error!(%error, "the listener hold ended");
            }
        });
        match is_locked
            .recv()
            .map_err(Box::<dyn Error>::from)
            .and_then(|()| runtime_with(checked_multi_thread_runtime).map_err(Box::<dyn Error>::from))
            .and_then(|runtime| runtime.block_on(run_on(&arguments, listener)))
        {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    }
}


#[cfg(unix)]
fn main() -> std::io::Result<std::process::ExitCode> {
    body::main_exit()
}


#[cfg(not(unix))]
fn main() {}
