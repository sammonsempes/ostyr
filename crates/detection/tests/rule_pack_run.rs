#![cfg(unix)]

#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;
#[path = "rule_pack_support/mod.rs"]
mod support;


use nats_stub::{kill_connections, lock, start_stub, wait_until, Queued};
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use support::{pack_service, put, scratch, write_pack, TestResult, EVENT, MANIFEST, RULES};


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-detect");


const POLL_ATTEMPTS: u32 = 1200;


const TWO_ALERTS: usize = 2;


const POLL_PAUSE: Duration = Duration::from_millis(50);


struct Running(Child);


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill().and_then(|()| self.0.wait().map(drop)) {
            tracing::debug!(%error, "the child had already ended");
        }
    }
}


fn queued(subject: &str) -> Queued {
    Queued {
        subject: subject.to_owned(),
        payload: EVENT.as_bytes().to_vec(),
        extra_headers: 0,
        repeated_values: 0,
        message_ids: Vec::new(),
    }
}


fn poll(mut condition: impl FnMut() -> bool) -> TestResult {
    let reached = (0..POLL_ATTEMPTS).find_map(|_| {
        if condition() {
            Some(())
        } else {
            std::thread::sleep(POLL_PAUSE);
            None
        }
    });
    reached.ok_or_else(|| "hang guard: the condition was never reached".into())
}


fn text_of(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| error.to_string())
}


fn signal(running: &Running, name: &str) -> TestResult {
    let status = Command::new("kill").arg(name).arg(running.0.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


#[test]
fn the_service_started_on_a_pack_serves_refuses_a_failing_corpus_and_reloads_an_edit() -> TestResult {
    let base = scratch()?;
    let pack = base.path().join("pack");
    write_pack(&pack)?;
    let stub = start_stub(None, |state| state.queue.push_back(queued("events.a")))?;
    let path = pack_service(base.path(), &pack, "")?;
    let ingest = format!(
        "nats_url: \"nats://127.0.0.1:{}\"\n  nats_fetch_deadline_ms: 100\n  nats_request_timeout_ms: 2000\n  max_batch_messages: 1\n  retry_attempts: 1",
        stub.port
    );
    fs::write(&path, fs::read_to_string(&path)?.replace("nats_url: \"nats://127.0.0.1:1\"", &ingest))?;
    let child = Command::new(PROGRAM)
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let running = Running(child);
    let alerts = base.path().join("alerts.jsonl");
    let audit = base.path().join("audit.log");
    wait_until(&stub, |state| !state.acks.is_empty())?;
    poll(|| text_of(&alerts).lines().count() == 1)?;
    put(&pack, "pack.yaml", &MANIFEST.replace("count: 1", "count: 2"))?;
    signal(&running, "-HUP")?;
    poll(|| text_of(&audit).contains("count mismatch"))?;
    lock(&stub.hub).queue.push_back(queued("events.b"));
    poll(|| text_of(&alerts).lines().count() == TWO_ALERTS)?;
    put(&pack, "pack.yaml", MANIFEST)?;
    put(&pack, "rules.yml", &RULES.replace("Whoami seen", "Whoami seen again"))?;
    signal(&running, "-HUP")?;
    poll(|| text_of(&audit).contains("correlation.whoami-seen"))?;
    let letters: Vec<(usize, usize, usize)> = lock(&stub.hub)
        .published
        .iter()
        .map(|letter| (letter.subject.len(), letter.headers.len(), letter.payload.len()))
        .collect();
    assert!(letters.is_empty(), "{letters:?}");
    kill_connections(&stub);
    Ok(())
}
