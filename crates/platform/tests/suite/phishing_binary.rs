use crate::binary::{
    accepting, edit_then_reload, fake_with, metrics_otlp_lines, post_status, refused_with, run_to_end, serve_then, serve_tls_then_interrupt,
    traces_lines, write_site, CLOSED_PORT, PROGRAM,
};
use crate::types::{TestError, TestResult};
use phishing_report::isolate::{ChildRequest, CHILD_ARGUMENT, EXIT_FAILED};
use phishing_report::limits::Limits;
use phishing_report::model::ReporterPolicy;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::tempdir;


const PHISHING_TEXT: &str = "collectors:\n  - collector\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


const NO_COLLECTORS_TEXT: &str = "collectors:\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n";


const CHILD_MESSAGE: &str = "From: a@corp.test\nTo: soc@corp.test\nSubject: x\n\nsee http://evil.test/x\n";


const CHILD_POLLS: u32 = 120_000;


const POLL_PAUSE: Duration = Duration::from_millis(1);


fn phishing_lines(dir: &Path, with_tls: bool, settings_text: Option<&str>) -> Result<String, TestError> {
    let shared = metrics_otlp_lines(dir, with_tls, false)?;
    let settings = match settings_text {
        Some(text) => {
            fs::write(dir.join("phishing.yaml"), text)?;
            format!("  phishing.settings_file: {}\n", dir.join("phishing.yaml").display())
        }
        None => String::new(),
    };
    Ok(format!("{settings}{shared}"))
}


#[test]
fn phishing_without_its_settings_file_tls_or_senders_is_refused_by_name() -> TestResult {
    let dir = tempdir()?;
    let bare = write_site(dir.path(), CLOSED_PORT, "", "phishing", "")?;
    refused_with(&run_to_end(&[&bare])?, "phishing.settings_file")?;
    let no_settings = phishing_lines(dir.path(), true, None)?;
    let missing = write_site(dir.path(), CLOSED_PORT, "", "phishing", &no_settings)?;
    refused_with(&run_to_end(&[&missing])?, "phishing.settings_file")?;
    let no_tls = phishing_lines(dir.path(), false, Some(PHISHING_TEXT))?;
    let plain = write_site(dir.path(), CLOSED_PORT, "", "phishing", &no_tls)?;
    refused_with(&run_to_end(&[&plain])?, "tls_certificate")?;
    let no_senders = write_site(dir.path(), CLOSED_PORT, "", "phishing", "  phishing.settings_file: /etc/x\n")?;
    refused_with(&run_to_end(&[&no_senders])?, "otlp.senders_file")
}


#[test]
fn phishing_without_a_collector_or_with_a_bad_file_fails_the_start() -> TestResult {
    let dir = tempdir()?;
    let extra = phishing_lines(dir.path(), true, Some(NO_COLLECTORS_TEXT))?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "phishing", &extra)?;
    refused_with(&run_to_end(&[&module_file])?, "at least one collector")?;
    fs::write(dir.path().join("phishing.yaml"), "collectors: nope\n")?;
    refused_with(&run_to_end(&[&module_file])?, "phishing.yaml")
}


#[test]
fn phishing_with_an_unreachable_database_never_serves_the_route() -> TestResult {
    let dir = tempdir()?;
    let extra = phishing_lines(dir.path(), true, Some(PHISHING_TEXT))?;
    let module_file = write_site(dir.path(), CLOSED_PORT, "", "phishing", &extra)?;
    let output = run_to_end(&[&module_file])?;
    assert!(!output.status.success());
    assert!(!String::from_utf8(output.stdout)?.contains("serving"));
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_phishing_over_tls_and_exits_cleanly_on_the_interrupt() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = phishing_lines(dir.path(), true, Some(PHISHING_TEXT))?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "alerts,phishing", &extra)?;
    tokio::task::block_in_place(|| serve_tls_then_interrupt(&module_file))
}


struct Reaped(Child);


impl Drop for Reaped {
    fn drop(&mut self) {
        if let Err(error) = self.0.kill() {
            tracing::debug!(%error, "the child had already ended");
        }
        if let Err(error) = self.0.wait() {
            tracing::debug!(%error, "the child could not be reaped");
        }
    }
}


fn child_request() -> Result<String, TestError> {
    let request = ChildRequest {
        trusted: Vec::new(),
        reporters: ReporterPolicy::default(),
        limits: Limits::default(),
    };
    Ok(format!("{}\n", serde_json::to_string(&request)?))
}


fn spawn_child() -> Result<Reaped, TestError> {
    Ok(Reaped(
        Command::new(PROGRAM)
            .arg(CHILD_ARGUMENT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?,
    ))
}


#[test]
fn the_binary_run_with_the_child_argument_answers_as_the_triage_child() -> TestResult {
    let mut child = spawn_child()?;
    let mut stdin = child.0.stdin.take().ok_or("no stdin")?;
    stdin.write_all(child_request()?.as_bytes())?;
    stdin.write_all(CHILD_MESSAGE.as_bytes())?;
    drop(stdin);
    let mut answer = String::new();
    child.0.stdout.take().ok_or("no stdout")?.read_to_string(&mut answer)?;
    assert!(child.0.wait()?.success(), "{answer}");
    let record: Value = serde_json::from_str(&answer)?;
    assert!(record.is_object(), "{answer}");
    assert!(answer.contains("evil.test"), "{answer}");
    Ok(())
}


#[test]
fn a_malformed_child_request_is_the_failed_exit_code() -> TestResult {
    let mut child = spawn_child()?;
    let mut stdin = child.0.stdin.take().ok_or("no stdin")?;
    stdin.write_all(b"not json\n")?;
    drop(stdin);
    assert_eq!(child.0.wait()?.code(), Some(i32::from(EXIT_FAILED)));
    Ok(())
}


fn blocked_reading_stdin(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/syscall")).is_ok_and(|text| text.starts_with("0 0x0 "))
}


#[test]
fn the_child_dispatch_runs_before_any_runtime_thread_exists() -> TestResult {
    let mut child = spawn_child()?;
    let pid = child.0.id();
    let stdin = child.0.stdin.take().ok_or("no stdin")?;
    let blocked = (0..CHILD_POLLS).find(|_| {
        std::thread::sleep(POLL_PAUSE);
        blocked_reading_stdin(pid)
    });
    assert!(blocked.is_some(), "the child never blocked on stdin");
    let threads = fs::read_dir(format!("/proc/{pid}/task"))?.count();
    assert_eq!(threads, 1, "a runtime thread exists before the child dispatch");
    drop(stdin);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_live_tenant_change_is_refused_when_only_phishing_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = phishing_lines(dir.path(), true, Some(PHISHING_TEXT))?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "phishing", &extra)?;
    let edit = || {
        Ok(fs::write(
            &module_file,
            fs::read_to_string(&module_file)?.replace("tenant: acme", "tenant: other"),
        )?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(&module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tenant"),
        "{audit}"
    );
    Ok(())
}


/// The module file loses its two TLS lines while the binary serves: the edit is refused and audited.
fn removing_the_tls_settings_is_refused(module_file: &Path) -> TestResult {
    let edit = || {
        let text = fs::read_to_string(module_file)?;
        let kept = text
            .lines()
            .filter(|line| !line.contains("tls_certificate") && !line.contains("tls_key"))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(fs::write(module_file, format!("{kept}\n"))?)
    };
    let audit = tokio::task::block_in_place(|| edit_then_reload(module_file, &edit, "read at start only"))?;
    assert!(
        audit.contains("config.reload") && audit.contains("denied") && audit.contains("tls_"),
        "{audit}"
    );
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn removing_the_tls_settings_is_refused_when_only_phishing_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = phishing_lines(dir.path(), true, Some(PHISHING_TEXT))?;
    removing_the_tls_settings_is_refused(&write_site(dir.path(), fake.port, &ca_pem, "phishing", &extra)?)
}


#[tokio::test(flavor = "multi_thread")]
async fn removing_the_tls_settings_is_refused_when_only_traces_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = traces_lines(dir.path(), true)?;
    removing_the_tls_settings_is_refused(&write_site(dir.path(), fake.port, &ca_pem, "traces", &extra)?)
}


#[tokio::test(flavor = "multi_thread")]
async fn removing_the_tls_settings_is_refused_when_only_metrics_otlp_is_served() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = metrics_otlp_lines(dir.path(), true, true)?;
    removing_the_tls_settings_is_refused(&write_site(dir.path(), fake.port, &ca_pem, "metrics_otlp", &extra)?)
}


const LISTED_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const OTLP_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";


fn digest_of(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}


#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_refuses_a_sender_outside_the_collectors_from_the_first_request() -> TestResult {
    let dir = tempdir()?;
    let (fake, ca_pem) = fake_with(accepting()).await?;
    let extra = phishing_lines(dir.path(), true, Some(PHISHING_TEXT))?;
    let module_file = write_site(dir.path(), fake.port, &ca_pem, "phishing", &extra)?;
    fs::write(
        dir.path().join("senders.yaml"),
        format!(
            "senders:\n  - name: collector\n    token_sha256: {}\n  - name: tracer\n    token_sha256: {}\n",
            digest_of(LISTED_TOKEN),
            digest_of(OTLP_TOKEN)
        ),
    )?;
    let mail = dir.path().join("mail.eml");
    fs::write(&mail, CHILD_MESSAGE)?;
    let certificate = dir.path().join("server.pem");
    let act = |address| {
        assert_eq!(post_status(address, &certificate, "/phishing/reports", OTLP_TOKEN, &mail)?, "403");
        let listed = post_status(address, &certificate, "/phishing/reports", LISTED_TOKEN, &mail)?;
        assert!(listed != "403" && listed != "401" && listed != "000", "{listed}");
        Ok(())
    };
    tokio::task::block_in_place(|| serve_then(&module_file, &act))
}
