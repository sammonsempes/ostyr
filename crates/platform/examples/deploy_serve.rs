//! Usage: `deploy_serve account <accounts.json> <user> <role> | deploy_serve <module.yaml>`: runs the platform in this process; stdin lines `session <user> <token>` and `proof <user> <request_id> <age>` stand for the passkey login and the step-up of a provider the lab does not have.
#[cfg(unix)]
mod body {
    use core_api::mfa_step_up::{lock_tables, store_proof, StepUpProof};
    use core_api::server::new_listener;
    use core_api::state::lock_auth;
    use core_api::types::{SharedListener, SharedState};
    use core_auth::model::{Account, IdpBinding, Session};
    use core_auth::oidc::EXTERNAL_PASSWORD_HASH;
    use core_auth::random::os_random;
    use core_auth::session::hash_token;
    use core_auth::store::update_store_file;
    use core_config::main_helpers::checked_multi_thread_runtime;
    use platform::serve::{run_on, runtime_with};
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::thread::{sleep, spawn};
    use std::time::Duration;


    const WAIT_POLLS: u32 = 1_200;


    const POLL: Duration = Duration::from_millis(100);


    fn state_of(listener: &SharedListener) -> Result<SharedState, Box<dyn Error>> {
        (0..WAIT_POLLS)
            .find_map(|_attempt| {
                listener.state.get().cloned().or_else(|| {
                    sleep(POLL);
                    None
                })
            })
            .ok_or_else(|| "the platform never started serving".into())
    }


    fn plant_session(state: &SharedState, user: &str, token: &str) -> Result<String, Box<dyn Error>> {
        let runtime = state.oidc.load_full().ok_or("no provider is configured")?;
        let provider = runtime.zitadel.as_ref().ok_or("no zitadel login is configured")?;
        let now = (state.clock)();
        let session = Session {
            user: user.to_owned(),
            created_at: now,
            last_seen: now,
            idp: Some(IdpBinding {
                session_id: format!("session-{user}"),
                subject: user.trim_start_matches("oidc:").to_owned(),
                runtime_fingerprint: provider.fingerprint.clone(),
                last_checked: now,
            }),
        };
        lock_auth(state).sessions.insert(hash_token(token), session);
        Ok(format!("session {user}"))
    }


    fn plant_proof(state: &SharedState, user: &str, request_id: &str, age: i64) -> Result<String, Box<dyn Error>> {
        let now = (state.clock)().unix_timestamp();
        let tenant = state.identity.load().tenant.clone();
        let proof = StepUpProof {
            request_id: request_id.to_owned(),
            tenant: tenant.clone(),
            subject: user.to_owned(),
            verified_at: now - age,
        };
        store_proof(&mut lock_tables(state), (tenant, user.to_owned(), request_id.to_owned()), proof, now)?;
        Ok(format!("proof {user} {request_id}"))
    }


    fn act(listener: &SharedListener, line: &str) -> Result<String, Box<dyn Error>> {
        let state = state_of(listener)?;
        match line.split(' ').collect::<Vec<_>>().as_slice() {
            ["session", user, token] => plant_session(&state, user, token),
            ["proof", user, request_id, age] => plant_proof(&state, user, request_id, age.parse()?),
            _ => Err("usage: session <user> <token> | proof <user> <request_id> <age>".into()),
        }
    }


    fn feed(listener: &SharedListener) -> Result<(), Box<dyn Error>> {
        let mut out = stdout();
        for line in stdin().lock().lines() {
            match act(listener, &line?) {
                Ok(done) => writeln!(out, "{done}")?,
                Err(error) => writeln!(stderr(), "{error}")?,
            }
        }
        Ok(())
    }


    fn add_account(store: &str, user: &str, role: &str) -> Result<(), Box<dyn Error>> {
        let account = Account {
            username: user.to_owned(),
            password_hash: EXTERNAL_PASSWORD_HASH.to_owned(),
            roles: [role.to_owned()].into(),
            totp: None,
            sessions_valid_after: None,
        };
        update_store_file(Path::new(store), os_random, |stored, _credentials| {
            stored.insert(user.to_owned(), account);
            Ok(())
        })?
        .saved?;
        Ok(())
    }


    fn serve(arguments: &[String]) -> Result<(), Box<dyn Error>> {
        let listener = new_listener();
        let feeding = listener.clone();
        spawn(move || {
            if let Err(error) = feed(&feeding) {
                tracing::error!(%error, "the feed ended");
            }
        });
        runtime_with(checked_multi_thread_runtime)
            .map_err(Box::<dyn Error>::from)
            .and_then(|runtime| runtime.block_on(run_on(arguments, listener)))
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let done = match arguments.as_slice() {
            [verb, store, user, role] if verb == "account" => add_account(store, user, role),
            _ => serve(&arguments),
        };
        match done {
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
