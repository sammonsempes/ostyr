//! Usage: `deploy_serve account <accounts.json> <user> <role> | deploy_serve cases <module.yaml> | deploy_serve <module.yaml>`: `cases` runs the stop of the store function and the one of the wave decision on the same rows of the database; the last form runs the platform in this process; stdin lines `session <user> <token>` and `proof <user> <request_id> <age>` stand for the passkey login and the step-up of a provider the lab does not have.
#[cfg(unix)]
mod body {
    use agent_command::deploy::DEPLOY_FAILURE_WORDS;
    use alerts::settings::open_pg_engine;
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
    use core_pg::scope::tenant_scope;
    use patch_rollout::deploy::next_devices;
    use patch_rollout::deploy_file::parse_deployments;
    use patch_rollout::types::Decision;
    use platform::deployments::device_runs;
    use platform::deployments_store::{ask, read_run, start_run, RunKey, Start, StartCaps, STOP_WORDS};
    use platform::serve::{run_on, runtime_with};
    use remote_shell::backend::pg_store_fn;
    use remote_shell::store_model::Param;
    use std::error::Error;
    use std::io::{stderr, stdin, stdout, BufRead, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::thread::{sleep, spawn};
    use std::time::Duration;
    use time::OffsetDateTime;
    use tokio::sync::Semaphore;


    const COMMON_WORDS: [&str; 4] = ["no_outcome", "publish_unconfirmed", "no_key", "agent_limit"];


    const MOST_ALLOWED: usize = 3;


    const DEVICES: usize = 5;


    const ROOMY: StartCaps = StartCaps { rows: i64::MAX, device: 32 };


    const CLEAR_SQL: &str = "DELETE FROM deployment_runs WHERE tenant = $1 AND deployment = $2 AND digest = $3";


    const PLANT_SQL: &str =
        "INSERT INTO deployment_runs (tenant, deployment, digest, device, started_at, state, reason) VALUES ($1, $2, $3, $4, 1, 'failed', $5)";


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


    /// Every stored word alone, repeated and beside a common failure.
    fn case_words() -> Vec<Vec<&'static str>> {
        DEPLOY_FAILURE_WORDS
            .iter()
            .chain(&COMMON_WORDS)
            .chain(&STOP_WORDS)
            .flat_map(|word| {
                (1..DEVICES)
                    .map(|count| vec![*word; count])
                    .chain([vec!["install_failed", *word], vec!["busy", "install_failed", *word]])
            })
            .chain([Vec::new()])
            .collect()
    }


    /// One case: the rows, then both rules on them. True when the store halts exactly when the decision stops.
    async fn same_stop(store: &remote_shell::types::SharedStore, allowed: usize, words: &[&'static str]) -> Result<bool, Box<dyn Error>> {
        let devices: String = (0..DEVICES).map(|index| format!("          - c-{index}\n")).collect();
        let text = format!(
            "tenant: lab\ndeployments:\n  - name: halt-cases\n    manager: apt\n    package: nginx\n    version: 1.2.3\n    stop_after_failures: {allowed}\n    \
             waves:\n      - devices:\n{devices}"
        );
        let file = parse_deployments(text.as_bytes())?;
        let entry = file.deployments.first().ok_or("no entry")?;
        let key = RunKey {
            scope: tenant_scope("lab")?,
            deployment: entry.name.clone(),
            digest: entry.entry_digest.clone(),
        };
        ask(store, &key, CLEAR_SQL, Vec::new()).await?;
        for (index, word) in words.iter().enumerate() {
            let params = vec![Param::Text(format!("c-{index}")), Param::Text((*word).to_owned())];
            ask(store, &key, PLANT_SQL, params).await?;
        }
        let rows = read_run(store, &key).await?.ok_or("too many rows")?;
        let runs = device_runs(entry, &rows).map_err(|refusal| refusal.code)?;
        let decision = next_devices(entry, &runs, OffsetDateTime::UNIX_EPOCH)?;
        let last = format!("c-{}", DEVICES - 1);
        let started = start_run(store, &key, &last, 1, ROOMY, allowed).await?;
        ask(store, &key, CLEAR_SQL, Vec::new()).await?;
        let agreed = matches!(
            (&decision, started),
            (Decision::Stopped { .. }, Start::Halted) | (Decision::Issue { .. }, Start::Started)
        );
        if !agreed {
            writeln!(stdout(), "DIFFERENT {allowed} {words:?}: {decision:?} {started:?}")?;
        }
        Ok(agreed)
    }


    async fn cases(module_file: &str) -> Result<(), Box<dyn Error>> {
        let (opened, _file) = open_pg_engine(Path::new(module_file), new_listener())?;
        let store = pg_store_fn(&Arc::new(opened), &Arc::new(Semaphore::new(1)));
        let all = case_words();
        let mut different = 0;
        for allowed in 0..=MOST_ALLOWED {
            for words in &all {
                different += usize::from(!same_stop(&store, allowed, words).await?);
            }
        }
        writeln!(stdout(), "cases {} different {different}", all.len() * (MOST_ALLOWED + 1))?;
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
            [verb, module_file] if verb == "cases" => runtime_with(checked_multi_thread_runtime)
                .map_err(Box::<dyn Error>::from)
                .and_then(|runtime| runtime.block_on(cases(module_file))),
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
