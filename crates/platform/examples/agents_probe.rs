//! Usage: `agents_probe <events-fetch.yaml> <tenant> <now-ms> <wait-ms> [<agent>...]`: one real read, the list without an agent, else `presence_of` for those named.
#[cfg(unix)]
mod body {
    use core_pg::scope::tenant_scope;
    use hunt_packs::events::{load_events_settings, FetchSettings};
    use platform::agents::{fetch_seen, heard_agents, presence_of, AgentsSource};
    use std::error::Error;
    use std::io::{stdout, Write};
    use std::path::Path;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::sync::Semaphore;


    const USAGE: &str = "usage: agents_probe <events-fetch.yaml> <tenant> <now-ms> <wait-ms> [<agent>...]";


    /// What the read answered, one line for each machine, or the whole chain of the refusal.
    async fn answer(settings: FetchSettings, tenant: &str, now_ms: i64, wait: Duration, agents: &[String]) -> Result<Vec<String>, Box<dyn Error>> {
        let source = AgentsSource {
            settings: Arc::new(move || settings.clone()),
            permits: Arc::new(Semaphore::new(1)),
            read: Arc::new(fetch_seen),
        };
        let scope = tenant_scope(tenant)?;
        if agents.is_empty() {
            let view = heard_agents(&source, scope, now_ms, wait).await?;
            Ok(view
                .agents
                .iter()
                .map(|seen| format!("{} {} {}", seen.agent, seen.last_seen, seen.version))
                .collect())
        } else {
            let found = presence_of(&source, scope, agents, now_ms, wait).await?;
            Ok(found.iter().map(|(agent, presence)| format!("{agent} {presence:?}")).collect())
        }
    }


    pub async fn run(arguments: &[String]) -> Result<ExitCode, Box<dyn Error>> {
        let mut out = stdout();
        match arguments {
            [file, tenant, now, wait, agents @ ..] => {
                let settings = load_events_settings(Path::new(file))?;
                let started = Instant::now();
                let read = answer(settings, tenant, now.parse()?, Duration::from_millis(wait.parse()?), agents).await;
                let took = started.elapsed().as_millis();
                match read {
                    Ok(lines) => {
                        lines.iter().try_for_each(|line| writeln!(out, "{line}"))?;
                        writeln!(out, "machines {} in {took} ms", lines.len())?;
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(error) => writeln!(out, "refused in {took} ms: {error}: {error:?}")
                        .map(|()| ExitCode::FAILURE)
                        .map_err(Into::into),
                }
            }
            _ => writeln!(out, "{USAGE}").map(|()| ExitCode::FAILURE).map_err(Into::into),
        }
    }
}


#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<std::process::ExitCode, Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    body::run(&arguments).await
}


#[cfg(not(unix))]
fn main() {}
