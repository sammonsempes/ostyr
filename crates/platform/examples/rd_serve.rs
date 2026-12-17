//! Usage: `rd_serve <module.yaml>`: runs the platform in this process; each stdin line `proof <tenant> <user> <request_id>` seeds an AC2C step-up proof in its memory.
#[cfg(unix)]
mod body {
    use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
    use core_api::server::new_listener;
    use core_api::types::SharedListener;
    use core_config::main_helpers::checked_multi_thread_runtime;
    use platform::serve::{run_on, runtime_with};
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::process::ExitCode;
    use std::thread::{sleep, spawn};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};


    const WAIT_POLLS: u32 = 1_200;


    const POLL: Duration = Duration::from_millis(100);


    const PROOF_AGE: i64 = 5;


    fn now_seconds() -> i64 {
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())).unwrap_or(0)
    }


    fn seed(listener: &SharedListener, line: &str) -> Result<String, Box<dyn Error>> {
        let words: Vec<&str> = line.split(' ').collect();
        let (tenant, user, request_id) = match words.as_slice() {
            ["proof", tenant, user, request_id] => Ok(((*tenant).to_owned(), (*user).to_owned(), (*request_id).to_owned())),
            _ => Err("usage: proof <tenant> <user> <request_id>"),
        }?;
        let state = (0..WAIT_POLLS)
            .find_map(|_attempt| {
                listener.state.get().cloned().or_else(|| {
                    sleep(POLL);
                    None
                })
            })
            .ok_or("the platform never started serving")?;
        let proof = StepUpProof {
            request_id: request_id.clone(),
            tenant: tenant.clone(),
            subject: user.clone(),
            verified_at: now_seconds() - PROOF_AGE,
        };
        store_proof(
            &mut lock_tables(&state),
            (tenant.clone(), user.clone(), request_id.clone()),
            proof,
            now_seconds(),
        )?;
        Ok(format!("seeded {tenant} {user} {request_id}"))
    }


    fn feed(listener: &SharedListener) -> Result<(), Box<dyn Error>> {
        let mut out = stdout();
        for line in stdin().lock().lines() {
            match seed(listener, &line?) {
                Ok(done) => writeln!(out, "{done}")?,
                Err(error) => writeln!(stderr(), "{error}")?,
            }
        }
        Ok(())
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let listener = new_listener();
        let feeding = listener.clone();
        spawn(move || {
            if let Err(error) = feed(&feeding) {
                tracing::error!(%error, "the proof feed ended");
            }
        });
        match runtime_with(checked_multi_thread_runtime)
            .map_err(Box::<dyn Error>::from)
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
