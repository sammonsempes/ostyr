//! Usage: `terminal_probe confirm <nats.yaml> <iterations> <confirmed|plain> | caps | denied <nats.yaml> | giveup <nats.yaml> <seconds>`: lab proofs of the terminal bridge's confirmed subscription, caps and reconnection bound.
#[cfg(unix)]
mod body {
    use async_nats::ConnectOptions;
    use bytes::Bytes;
    use core_config::load::load_file;
    use platform::commands_nats::{connect_options, NatsSettings};
    use platform::terminal_bridge::{confirmed_subscription, connect_terminal, subscribe_confirmed};
    use platform::terminal_caps::{new_table, reserve, session_sides, CapLimits, CapRefusal, CapTable, LiveKey, Reservation, SessionTerms};
    use std::error::Error;
    use std::io::{stderr, stdout, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::{sleep, timeout};


    const USAGE: &str =
        "usage: terminal_probe confirm <nats.yaml> <iterations> <confirmed|plain> | caps | denied <nats.yaml> | giveup <nats.yaml> <seconds>";


    const CONFIRM_ARGUMENTS: usize = 3;


    const MESSAGE_WAIT_MILLIS: u64 = 2_000;


    const DENIED_LIMIT_MILLIS: u64 = 3_000;


    const SUBJECTS_PER_TENANT_PROBE: usize = 3;


    const TENANT_PROBE_SESSIONS: usize = 9;


    async fn connect(settings: &NatsSettings) -> Result<async_nats::Client, Box<dyn Error>> {
        let options: ConnectOptions = connect_options(settings, Arc::new(AtomicBool::new(false)))?;
        Ok(options.connect(settings.url.as_str()).await?)
    }


    async fn one_round(
        confirmed: bool,
        listener: &async_nats::Client,
        publisher: &async_nats::Client,
        subject: String,
    ) -> Result<bool, Box<dyn Error>> {
        let mut subscription = if confirmed {
            confirmed_subscription(listener, subject.clone())
                .await
                .map_err(|error| error.to_string())?
        } else {
            listener.subscribe(subject.clone()).await?
        };
        publisher.publish(subject, Bytes::from_static(b"x")).await?;
        publisher.flush().await?;
        let received = timeout(
            Duration::from_millis(MESSAGE_WAIT_MILLIS),
            futures_util::StreamExt::next(&mut subscription),
        )
        .await;
        Ok(matches!(received, Ok(Some(_message))))
    }


    async fn confirm(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        let [nats, iterations, mode] = <&[String; CONFIRM_ARGUMENTS]>::try_from(arguments).map_err(|_mismatch| USAGE)?;
        let settings: NatsSettings = load_file(Path::new(nats))?;
        let count: u64 = iterations.parse()?;
        let confirmed = mode == "confirmed";
        let listener = connect(&settings).await?;
        let publisher = connect(&settings).await?;
        let mut missed = u64::MIN;
        for index in 0..count {
            let subject = format!("probe.{mode}.{}.{index}", std::process::id());
            if !one_round(confirmed, &listener, &publisher, subject).await? {
                missed += 1;
            }
        }
        Ok(format!("mode={mode} iterations={count} missed={missed}"))
    }


    fn key_of(tenant: &str, subject: &str, session: usize) -> LiveKey {
        LiveKey {
            tenant: tenant.to_owned(),
            subject: subject.to_owned(),
            session: format!("{session:032x}"),
        }
    }


    fn take(table: &Arc<CapTable>, key: LiveKey) -> Result<Arc<Reservation>, CapRefusal> {
        let (_agent, client) = session_sides();
        let terms = SessionTerms {
            max_seconds: 1,
            clock: Arc::new(|| 0),
        };
        reserve(table, key, terms, client)
    }


    fn refusal_word(outcome: &Result<Arc<Reservation>, CapRefusal>) -> String {
        match outcome {
            Ok(_held) => "ok".to_owned(),
            Err(refusal) => refusal.to_string(),
        }
    }


    fn caps_report() -> String {
        let table = new_table(CapLimits::default());
        let global: Vec<Result<Arc<Reservation>, CapRefusal>> = (0..=table.limits.global)
            .map(|index| take(&table, key_of(&format!("tenant{index}"), &format!("user{index}"), index)))
            .collect();
        let global_last = global.last().map_or_else(|| "none".to_owned(), refusal_word);
        let global_ok = global.iter().filter(|outcome| outcome.is_ok()).count();
        let freed = global.into_iter().take(1).collect::<Vec<_>>();
        drop(freed);
        let after_drop = refusal_word(&take(&table, key_of("tenant-after", "user-after", usize::MAX)));

        let subject_table = new_table(CapLimits::default());
        let subject_outcomes: Vec<Result<Arc<Reservation>, CapRefusal>> = (0..SUBJECTS_PER_TENANT_PROBE)
            .map(|index| take(&subject_table, key_of("t", "same-user", index)))
            .collect();
        let subject_words: Vec<String> = subject_outcomes.iter().map(refusal_word).collect();

        let tenant_table = new_table(CapLimits::default());
        let tenant_outcomes: Vec<Result<Arc<Reservation>, CapRefusal>> = (0..TENANT_PROBE_SESSIONS)
            .map(|index| take(&tenant_table, key_of("t", &format!("user{index}"), index)))
            .collect();
        let tenant_words: Vec<String> = tenant_outcomes.iter().map(refusal_word).collect();
        format!(
            "global: accepted={global_ok} last={global_last} after_one_drop={after_drop}\nsubject: {}\ntenant: {}",
            subject_words.join(","),
            tenant_words.join(",")
        )
    }


    async fn denied(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        let [nats] = <&[String; 1]>::try_from(arguments).map_err(|_mismatch| USAGE)?;
        let settings: NatsSettings = load_file(Path::new(nats))?;
        let client = connect(&settings).await?;
        let started = std::time::Instant::now();
        let outcome = subscribe_confirmed(&client, "shell.out.t.agent.s".to_owned(), Duration::from_millis(DENIED_LIMIT_MILLIS)).await;
        let word = match &outcome {
            Ok(_subscription) => "confirmed".to_owned(),
            Err(error) => error.to_string(),
        };
        Ok(format!("result={word} elapsed_ms={}", started.elapsed().as_millis()))
    }


    /// One line a second: the connection's state, its first loss, and whether the client's task still takes a command.
    async fn giveup(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        const GIVEUP_ARGUMENTS: usize = 2;
        let [nats, seconds] = <&[String; GIVEUP_ARGUMENTS]>::try_from(arguments).map_err(|_mismatch| USAGE)?;
        let settings: NatsSettings = load_file(Path::new(nats))?;
        let (client, loss) = connect_terminal(&settings).await?;
        let count: u64 = seconds.parse()?;
        for second in 0..count {
            let taken = timeout(Duration::from_secs(1), client.publish("probe.giveup", Bytes::new())).await;
            let (state, first) = (client.connection_state(), *loss.borrow());
            writeln!(
                stdout(),
                "second={second} state={state} loss={first:?} command_taken={}",
                matches!(taken, Ok(Ok(())))
            )?;
            sleep(Duration::from_secs(1)).await;
        }
        Ok("end".to_owned())
    }


    async fn dispatch(arguments: &[String]) -> Result<String, Box<dyn Error>> {
        match arguments.split_first() {
            Some((command, rest)) if command == "confirm" => confirm(rest).await,
            Some((command, _rest)) if command == "caps" => Ok(caps_report()),
            Some((command, rest)) if command == "denied" => denied(rest).await,
            Some((command, rest)) if command == "giveup" => giveup(rest).await,
            _other => Err(USAGE.into()),
        }
    }


    pub fn main_exit() -> std::io::Result<ExitCode> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let outcome = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(Box::<dyn Error>::from)
            .and_then(|runtime| runtime.block_on(dispatch(&arguments)));
        match outcome {
            Ok(line) => writeln!(stdout(), "{line}").map(|()| ExitCode::SUCCESS),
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
