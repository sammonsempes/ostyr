use crate::support::{
    code_of, install_script, options, plain_mail, post, report, rows_of, script_dir, send, site, Site, CHILD_BINARY, CREATED, FORBIDDEN, HANG_GUARD,
    NINTH, SECOND, SETTINGS_TEXT, TENANT, THIRD, TOKEN, TOO_MANY, UNPROCESSABLE,
};
use crate::types::{TestError, TestResult};
use axum::body::to_bytes;
use data_encoding::BASE64_MIME;
use phishing_report::isolate::CHILD_ARGUMENT;
use phishing_report::limits::{Limits, MAX_MESSAGE_BYTES};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe;
use tokio::task::JoinHandle;
use tracing::Dispatch;


const UP_BYTES: usize = 3;


const BOMB_CHILDREN: usize = 240;


const BOMB_PAD_BYTES: usize = 17 * 1024 * 1024;


const PAD_LINE: usize = 78;


const CRLF_BYTES: usize = 2;


const BOMB_ADDRESS_SPACE: usize = 256 * 1024 * 1024;


const REPLY_LIMIT: usize = 65_536;


const MARKER: &str = "phish-marker-7f3a91c2";


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


pub struct Fifos {
    pub up: PathBuf,
    pub go: PathBuf,
}


fn held_site(production: bool) -> Result<(Site, Fifos, tempfile::TempDir), TestError> {
    let scripts = script_dir()?;
    let up = scripts.path().join("up");
    let go = scripts.path().join("go");
    let lock = scripts.path().join("lock");
    [&up, &go].iter().try_for_each(|path| -> Result<(), TestError> {
        Command::new("mkfifo")
            .arg(path)
            .status()?
            .success()
            .then_some(())
            .ok_or("mkfifo failed")?;
        Ok(())
    })?;
    let text = format!(
        "#!/bin/sh\nif mkdir {lock} 2>/dev/null; then\n  echo up > {up}\n  read answer < {go}\nfi\nexec {CHILD_BINARY} {CHILD_ARGUMENT}\n",
        lock = lock.display(),
        up = up.display(),
        go = go.display()
    );
    let program = install_script(scripts.path(), "held", &text)?;
    let mut held = options();
    held.children = 1;
    held.program = Some(program);
    held.production = production;
    Ok((site(held)?, Fifos { up, go }, scripts))
}


async fn wait_up(up: &Path) -> TestResult {
    let mut receiver = pipe::OpenOptions::new().read_write(true).open_receiver(up)?;
    let mut text = [0; UP_BYTES];
    tokio::time::timeout(HANG_GUARD, receiver.read_exact(&mut text))
        .await
        .map_err(|_| "hang guard")??;
    Ok(())
}


async fn release(go: &Path) -> Result<pipe::Sender, TestError> {
    let mut sender = pipe::OpenOptions::new().read_write(true).open_sender(go)?;
    sender.write_all(b"go\n").await?;
    Ok(sender)
}


fn request_task(site: &Site, number: usize) -> JoinHandle<Result<(u16, serde_json::Value), String>> {
    let router = site.router.clone();
    tokio::spawn(async move {
        report(&router, TOKEN, &plain_mail(number, "a@corp.test"))
            .await
            .map_err(|error| error.to_string())
    })
}


#[tokio::test]
async fn a_held_child_makes_the_next_request_busy_until_it_ends_and_one_snapshot_serves_the_held_one() -> TestResult {
    let (fixture, fifos, _scripts) = held_site(false)?;
    let first = request_task(&fixture, 1);
    wait_up(&fifos.up).await?;
    let response = send(&fixture.router, post(TOKEN, plain_mail(SECOND, "a@corp.test"))?).await?;
    assert_eq!(response.status().as_u16(), TOO_MANY);
    assert_eq!(response.headers().get("retry-after").and_then(|value| value.to_str().ok()), Some("1"));
    let body: serde_json::Value = serde_json::from_slice(&to_bytes(response.into_body(), REPLY_LIMIT).await?)?;
    assert_eq!(code_of(&body), "busy");
    std::fs::write(
        &fixture.settings_file,
        "collectors:\n  - other\ninternal_domains:\n  - corp.test\ntrusted_authserv_ids:\n  - mx.corp.test\n",
    )?;
    assert!(matches!(
        core_config::reload::reload(&fixture.engine),
        core_config::reload::ReloadOutcome::Applied { .. }
    ));
    let _release = release(&fifos.go).await?;
    let (status, _) = first.await??;
    assert_eq!(status, CREATED);
    assert_eq!(fixture.children.available_permits(), 1);
    let (denied, _) = report(&fixture.router, TOKEN, &plain_mail(THIRD, "a@corp.test")).await?;
    assert_eq!(denied, FORBIDDEN);
    assert_eq!(rows_of(&fixture.db).len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_client_that_leaves_keeps_the_child_permit_until_the_child_ends() -> TestResult {
    let (fixture, fifos, _scripts) = held_site(true)?;
    let first = request_task(&fixture, 1);
    wait_up(&fifos.up).await?;
    first.abort();
    assert!(first.await.is_err());
    assert_eq!(fixture.children.available_permits(), 0);
    let _release = release(&fifos.go).await?;
    let again = Arc::clone(&fixture.children).acquire_owned();
    let permit = tokio::time::timeout(HANG_GUARD, again).await.map_err(|_| "hang guard")??;
    drop(permit);
    let (status, _) = report(&fixture.router, TOKEN, &plain_mail(SECOND, "a@corp.test")).await?;
    assert_eq!(status, CREATED);
    Ok(())
}


fn bomb_message() -> String {
    let crlf = "\r\n";
    let small = format!("From: a@b.test{crlf}Subject: s{crlf}{crlf}x");
    let children = format!("--S{crlf}Content-Type: message/rfc822{crlf}{crlf}{small}{crlf}").repeat(BOMB_CHILDREN);
    let pad = format!("{}{crlf}", "A".repeat(PAD_LINE - CRLF_BYTES)).repeat(BOMB_PAD_BYTES / PAD_LINE);
    let body = format!("{children}--S{crlf}Content-Type: application/octet-stream{crlf}{crlf}{pad}--S--{crlf}");
    let head = [
        "From: x@evil.test",
        "Subject: s",
        "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"S\"",
    ]
    .join(crlf);
    let inner = format!("{head}{crlf}{crlf}{body}");
    let encoded = BASE64_MIME.encode(inner.as_bytes());
    let outer_head = [
        "From: employee@corp.test",
        "Subject: Fwd",
        "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"OUT\"",
    ]
    .join(crlf);
    format!(
        "{outer_head}{crlf}{crlf}--OUT{crlf}Content-Type: text/plain{crlf}{crlf}please check{crlf}--OUT{crlf}Content-Type: application/octet-stream (x){crlf}{crlf}X-Note: y\
         --OUTContent-Type: message/rfc822{crlf}Content-Transfer-Encoding: base64{crlf}{crlf}{encoded}{crlf}--OUT--{crlf}"
    )
}


#[tokio::test]
async fn a_memory_bomb_is_a_refusal_of_that_message_and_the_service_goes_on() -> TestResult {
    let mut bomb = options();
    bomb.ceiling = MAX_MESSAGE_BYTES;
    bomb.limits = Limits {
        child_address_space: BOMB_ADDRESS_SPACE,
        ..Limits::default()
    };
    let fixture = site(bomb)?;
    let (status, body) = report(&fixture.router, TOKEN, bomb_message().as_bytes()).await?;
    assert_eq!((status, code_of(&body).as_str()), (UNPROCESSABLE, "child_failed"));
    assert!(rows_of(&fixture.db).is_empty());
    let (next, _) = report(&fixture.router, TOKEN, &plain_mail(NINTH, "a@corp.test")).await?;
    assert_eq!(next, CREATED);
    Ok(())
}


#[tokio::test]
async fn the_production_entry_point_mounts_the_route_and_stores_a_row() -> TestResult {
    let mut production = options();
    production.production = true;
    let fixture = site(production)?;
    let (status, _) = report(&fixture.router, TOKEN, &plain_mail(1, "a@corp.test")).await?;
    assert_eq!(status, CREATED);
    assert_eq!(rows_of(&fixture.db).len(), 1);
    let document = phishing_report::api::phishing_document();
    assert!(document.paths.paths.contains_key("/phishing/reports"));
    assert!(SETTINGS_TEXT.contains("mailbox") && !TENANT.is_empty());
    Ok(())
}


#[derive(Clone)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn a_marker_in_every_message_field_reaches_no_log_line_and_no_reply() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let writer = captured.clone();
            move || writer.clone()
        })
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mail = format!(
        "From: {MARKER}@evil.test\nTo: soc@corp.test\nSubject: {MARKER}\nX-Marker: {MARKER}\nMIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"b1\"\n\n--b1\nContent-Type: text/plain\n\nvisit http://{MARKER}.test/{MARKER}\n--b1\n\
Content-Type: application/pdf; name=\"{MARKER}.pdf\"\nContent-Disposition: attachment; filename=\"{MARKER}.pdf\"\n\nbody\n--b1--\n"
    );
    let mut tight = options();
    tight.limits = Limits {
        message_bytes: mail.len(),
        ..Limits::default()
    };
    let fixture = site(tight)?;
    let mut replies = Vec::new();
    for (token, bytes) in [
        (TOKEN, mail.clone().into_bytes()),
        (crate::support::OTHER_TOKEN, mail.clone().into_bytes()),
        (TOKEN, [mail.clone().into_bytes(), vec![b'x']].concat()),
        (TOKEN, mail.clone().into_bytes()),
    ] {
        let response = send(&fixture.router, post(token, bytes)?).await?;
        replies.push(to_bytes(response.into_body(), REPLY_LIMIT).await?);
    }
    let log = String::from_utf8(captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert!(!log.is_empty() && log.contains("phishing report handled"), "{log}");
    assert!(!log.contains(MARKER), "{log}");
    assert!(replies.iter().all(|reply| !String::from_utf8_lossy(reply).contains(MARKER)));
    let raised = crate::support::alerts_of(&fixture.db);
    assert!(!raised.is_empty() && !format!("{raised:?}").contains(MARKER), "{raised:?}");
    Ok(())
}


#[tokio::test]
async fn a_sender_core_api_admits_but_the_collectors_omit_is_refused_by_the_module_itself() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Capture(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let writer = captured.clone();
            move || writer.clone()
        })
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let mut wide = options();
    wide.mail_admitted = &[crate::support::COLLECTOR, crate::support::OTHER_SENDER];
    let fixture = site(wide)?;
    let response = send(&fixture.router, post(crate::support::OTHER_TOKEN, b"From: a@b.test\n\nx\n".to_vec())?).await?;
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), REPLY_LIMIT).await?;
    let log = String::from_utf8(captured.0.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert_eq!(status, crate::support::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("sender_not_allowed"));
    assert!(log.contains("phishing report handled") && log.contains("sender_not_allowed"), "{log}");
    assert!(crate::support::rows_of(&fixture.db).is_empty());
    Ok(())
}
