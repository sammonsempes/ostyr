#![cfg(unix)]


#[path = "binary_support/types.rs"]
mod binary_types;
#[path = "../../siem-ingest/tests/nats_stub/mod.rs"]
mod nats_stub;


use agent_channel::client::{connect_channel, heartbeat, push_events, subscribe};
use agent_channel::error::FetchError;
use agent_channel::fetch::request_stream;
use agent_channel::model::ClientTlsPaths;
use agent_channel::proto::EventBatch;
use agent_channel::tls::client_config;
use agent_channel::types::{DialFn, SharedClientConfig};
use binary_types::{Failure, TestResult};
use futures_util::StreamExt;
use nats_stub::{kill_connections, lock, start_stub, wait_until, StoredOrder};
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tonic::Code;


const PROGRAM: &str = env!("CARGO_BIN_EXE_ostyr-event-gateway");


const SERVER_NAME: &str = "localhost";


const AGENT_URI: &str = "urn:ostyr:agent:acme:agent-1";


const SECOND_AGENT_URI: &str = "urn:ostyr:agent:acme:agent-2";


const PRIVATE_MODE: u32 = 0o600;


struct Leaf {
    certificate: PathBuf,
    key: PathBuf,
}


fn write_leaf(dir: &Path, name: &str, issuer: &Issuer<'static, KeyPair>, params: CertificateParams) -> Result<Leaf, Failure> {
    let key = KeyPair::generate()?;
    let certificate = params.signed_by(&key, issuer)?;
    let leaf = Leaf {
        certificate: dir.join(format!("{name}.crt")),
        key: dir.join(format!("{name}.key")),
    };
    fs::write(&leaf.certificate, certificate.pem())?;
    fs::write(&leaf.key, key.serialize_pem())?;
    fs::set_permissions(&leaf.key, fs::Permissions::from_mode(PRIVATE_MODE))?;
    Ok(leaf)
}


const SECOND_ORDER: u64 = 2;


const THIRD_ORDER: u64 = 3;


const SERVING_MARKER: &str = "serving";


const HANG_GUARD: Duration = Duration::from_secs(120);


const SHORT_HANG_GUARD: Duration = Duration::from_millis(300);


const ADDRESS_FIELD: &str = "address=";


struct Running {
    child: Child,
    lines: Receiver<String>,
    address: SocketAddr,
}


impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.child.kill() {
            tracing::warn!(%error, "the gateway child was already gone");
        }
    }
}


struct Site {
    server_file: PathBuf,
    gateway_file: PathBuf,
    client: ClientTlsPaths,
    second: ClientTlsPaths,
}


fn write_site(dir: &Path, nats_port: u16) -> Result<Site, Failure> {
    write_site_with(dir, nats_port, "")
}


fn write_site_with(dir: &Path, nats_port: u16, gateway_extra: &str) -> Result<Site, Failure> {
    let authority_key = KeyPair::generate()?;
    let mut authority_params = CertificateParams::new(Vec::<String>::new())?;
    authority_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority = authority_params.self_signed(&authority_key)?;
    let ca = dir.join("ca.pem");
    fs::write(&ca, authority.pem())?;
    let issuer = Issuer::new(authority_params, authority_key);
    let mut server_params = CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
    server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = write_leaf(dir, "server", &issuer, server_params)?;
    let mut agent_params = CertificateParams::new(Vec::<String>::new())?;
    agent_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    agent_params.subject_alt_names.push(SanType::URI(Ia5String::try_from(AGENT_URI)?));
    let agent = write_leaf(dir, "agent", &issuer, agent_params)?;
    let mut second_params = CertificateParams::new(Vec::<String>::new())?;
    second_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    second_params.subject_alt_names.push(SanType::URI(Ia5String::try_from(SECOND_AGENT_URI)?));
    let second = write_leaf(dir, "second", &issuer, second_params)?;
    fs::write(dir.join("revoked.yaml"), "revoked_serials: []\n")?;
    fs::write(dir.join("channel.yaml"), "{}\n")?;
    fs::write(
        dir.join("gateway.yaml"),
        format!("nats_url: \"nats://127.0.0.1:{nats_port}\"\n{gateway_extra}"),
    )?;
    let server_file = dir.join("server.yaml");
    fs::write(
        &server_file,
        format!(
            "listen: \"127.0.0.1:0\"\ncertificate: {}\nkey: {}\nagent_ca: {}\nrevocation_file: {}\nsettings_file: {}\naudit_file: {}\n\
             events_file: {}\ncommands_dir: {}\n",
            server.certificate.display(),
            server.key.display(),
            ca.display(),
            dir.join("revoked.yaml").display(),
            dir.join("channel.yaml").display(),
            dir.join("server-audit.log").display(),
            dir.join("unused-events.log").display(),
            dir.join("commands").display(),
        ),
    )?;
    let gateway_file = dir.join("gateway-file.yaml");
    fs::write(
        &gateway_file,
        format!(
            "settings_file: {}\naudit_file: {}\n",
            dir.join("gateway.yaml").display(),
            dir.join("gateway-audit.log").display()
        ),
    )?;
    Ok(Site {
        server_file,
        gateway_file,
        client: ClientTlsPaths {
            certificate: agent.certificate,
            key: agent.key,
            platform_ca: ca.clone(),
        },
        second: ClientTlsPaths {
            certificate: second.certificate,
            key: second.key,
            platform_ca: ca,
        },
    })
}


fn address_of(line: &str) -> Option<SocketAddr> {
    line.split_once(ADDRESS_FIELD)?.1.split_whitespace().next()?.parse().ok()
}


fn await_lines(lines: &Receiver<String>, marker: &str, count: usize, guard: Duration) -> Result<Vec<String>, Failure> {
    let found: Vec<String> = std::iter::repeat_with(|| lines.recv_timeout(guard))
        .map_while(Result::ok)
        .filter(|line| line.contains(marker))
        .take(count)
        .collect();
    if found.len() == count {
        Ok(found)
    } else {
        Err(format!("hang guard: {} of {count} lines containing {marker:?} within {guard:?} each", found.len()).into())
    }
}


fn start(site: &Site) -> Result<Running, Failure> {
    let mut child = Command::new(PROGRAM)
        .arg(&site.server_file)
        .arg(&site.gateway_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stderr = child.stderr.take().ok_or("no stderr")?;
    let (sender, lines) = channel();
    std::thread::spawn(move || {
        BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
            .try_for_each(|line| sender.send(line))
    });
    let line = await_lines(&lines, SERVING_MARKER, 1, HANG_GUARD)?.pop().ok_or("no serving line")?;
    let address = address_of(&line).ok_or("no address in the serving line")?;
    Ok(Running { child, lines, address })
}


fn send(running: &Running, signal: &str) -> TestResult {
    let status = Command::new("kill").arg(signal).arg(running.child.id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


fn stop_with(mut running: Running, signal: &str) -> TestResult {
    send(&running, signal)?;
    let rest: Vec<String> = std::iter::repeat_with(|| running.lines.recv_timeout(HANG_GUARD))
        .map_while(Result::ok)
        .collect();
    let status = running.child.wait()?;
    assert!(status.success(), "{status}: {rest:?}");
    Ok(())
}


fn run_to_end(arguments: &[&Path], directives: Option<&str>) -> Result<Output, Failure> {
    let mut command = Command::new(PROGRAM);
    command.args(arguments).stdin(Stdio::null());
    if let Some(text) = directives {
        command.env("RUST_LOG", text);
    }
    Ok(command.output()?)
}


fn refused_with(output: &Output, marker: &str) -> TestResult {
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!output.status.success(), "{text}");
    assert!(text.contains(marker), "{text}");
    assert_eq!(text.trim_end().lines().count(), 1, "{text}");
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_batch_is_published_and_sigint_stops_the_gateway_cleanly() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |_| {})?;
    let site = write_site(dir.path(), stub.port)?;
    let running = start(&site)?;
    let config = client_config(&site.client)?;
    let channel = connect_channel(running.address, config, SERVER_NAME).await?;
    let batch = EventBatch {
        sequence: 1,
        ecs_json: b"{\"message\":\"hello\"}".to_vec(),
        tenant: String::new(),
        agent_id: String::new(),
    };
    let acknowledged = push_events(channel, vec![batch]).await?;
    assert_eq!(acknowledged, vec![1]);
    wait_until(&stub, |state| !state.published.is_empty()).map_err(|error| error.to_string())?;
    assert_eq!(
        lock(&stub.hub).published.first().map(|message| message.subject.clone()),
        Some("events.acme".to_owned())
    );
    let first = lock(&stub.hub)
        .published
        .first()
        .map(|message| (message.headers.clone(), message.payload.clone()));
    let (headers, payload) = first.ok_or("nothing published")?;
    assert!(headers.contains("acme:agent-1:1:0"), "{headers}");
    assert!(String::from_utf8(payload)?.contains("\"tenant\":\"acme\""));
    kill_connections(&stub);
    assert!(dir.path().join("gateway-audit.log").exists());
    stop_with(running, "-INT")
}


#[tokio::test(flavor = "multi_thread")]
async fn a_subscribed_agent_receives_only_its_own_orders_through_the_binary() -> TestResult {
    let dir = tempdir()?;
    let stub = start_stub(None, |state| {
        [
            ("orders.acme.agent-1", 1, "first"),
            ("orders.acme.agent-2", SECOND_ORDER, "other"),
            ("orders.acme.agent-1", THIRD_ORDER, "second"),
        ]
        .into_iter()
        .for_each(|(subject, sequence, payload)| {
            state.orders.push(StoredOrder {
                subject: subject.to_owned(),
                sequence,
                payload: payload.as_bytes().to_vec(),
            });
        });
    })?;
    let site = write_site(dir.path(), stub.port)?;
    let running = start(&site)?;
    let channel = connect_channel(running.address, client_config(&site.client)?, SERVER_NAME).await?;
    let stream = subscribe(channel, 0).await?;
    let received = tokio::time::timeout(HANG_GUARD, stream.map(|item| item.map(|envelope| envelope.envelope)).collect::<Vec<_>>()).await?;
    let orders = received.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(orders, vec![b"first".to_vec(), b"second".to_vec()]);
    kill_connections(&stub);
    stop_with(running, "-INT")
}


#[test]
fn sigterm_stops_the_gateway_cleanly() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    stop_with(start(&site)?, "-TERM")
}


#[test]
fn a_wrong_argument_count_is_a_usage_error() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    refused_with(&run_to_end(&[], None)?, "usage")?;
    refused_with(&run_to_end(&[&site.server_file], None)?, "usage")?;
    refused_with(&run_to_end(&[&site.server_file, &site.gateway_file, &site.gateway_file], None)?, "usage")
}


#[test]
fn a_missing_or_invalid_file_names_the_file() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let missing = dir.path().join("missing.yaml");
    refused_with(&run_to_end(&[&missing, &site.gateway_file], None)?, "missing.yaml")?;
    refused_with(&run_to_end(&[&site.server_file, &missing], None)?, "missing.yaml")?;
    let no_audit = dir.path().join("no-audit.yaml");
    fs::write(&no_audit, format!("settings_file: {}\n", dir.path().join("gateway.yaml").display()))?;
    refused_with(&run_to_end(&[&site.server_file, &no_audit], None)?, "no-audit.yaml")
}


fn write_gateway_file(dir: &Path, name: &str, audit: &Path) -> Result<PathBuf, Failure> {
    let path = dir.join(name);
    fs::write(
        &path,
        format!("settings_file: {}\naudit_file: {}\n", dir.join("gateway.yaml").display(), audit.display()),
    )?;
    Ok(path)
}


fn refused_without_serving(output: &Output, marker: &str) -> TestResult {
    assert!(!String::from_utf8(output.stderr.clone())?.contains(SERVING_MARKER));
    refused_with(output, marker)
}


#[test]
fn an_unwritable_audit_path_or_a_busy_port_or_bad_log_directives_refuse_the_start() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let unwritable = write_gateway_file(dir.path(), "unwritable.yaml", &dir.path().join("none").join("audit.log"))?;
    refused_without_serving(&run_to_end(&[&site.server_file, &unwritable], None)?, "none/audit.log")?;
    let held = TcpListener::bind("127.0.0.1:0")?;
    let busy = dir.path().join("busy.yaml");
    let server_text = fs::read_to_string(&site.server_file)?.replace("127.0.0.1:0", &held.local_addr()?.to_string());
    fs::write(&busy, server_text)?;
    refused_without_serving(&run_to_end(&[&busy, &site.gateway_file], None)?, "in use")?;
    refused_with(
        &run_to_end(&[&site.server_file, &site.gateway_file], Some("info=notalevel"))?,
        "level filter",
    )
}


#[test]
fn an_unwritable_server_audit_or_a_bad_revocation_file_refuses_the_start_without_serving() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let server_text = fs::read_to_string(&site.server_file)?;
    let revocation_line = server_text
        .lines()
        .find(|line| line.starts_with("revocation_file:"))
        .ok_or("no revocation_file")?;
    let audit_line = server_text.lines().find(|line| line.starts_with("audit_file:")).ok_or("no audit_file")?;
    let bad_revocation = dir.path().join("bad-revocation.yaml");
    fs::write(
        &bad_revocation,
        server_text.replace(revocation_line, "revocation_file: /nonexistent-dir/revoked.yaml"),
    )?;
    refused_without_serving(&run_to_end(&[&bad_revocation, &site.gateway_file], None)?, "revoked.yaml")?;
    let bad_audit = dir.path().join("bad-audit.yaml");
    fs::write(
        &bad_audit,
        server_text.replace(audit_line, "audit_file: /nonexistent-dir/server-audit.log"),
    )?;
    refused_without_serving(&run_to_end(&[&bad_audit, &site.gateway_file], None)?, "server-audit.log")
}


const RELOAD_ENGINES: usize = 2;


const RELOADED_MARKER: &str = "configuration reloaded";


#[test]
fn a_sighup_right_after_serving_reloads_and_keeps_the_gateway_up() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let elsewhere = tempdir()?;
    let linked = ["gateway.yaml", "channel.yaml"].map(|name| (dir.path().join(name), elsewhere.path().join(name)));
    linked.iter().try_for_each(|(link, target)| -> TestResult {
        fs::rename(link, target)?;
        Ok(std::os::unix::fs::symlink(target, link)?)
    })?;
    let running = start(&site)?;
    let (_, gateway_target) = linked.first().ok_or("no gateway link")?;
    fs::write(gateway_target, "nats_url: \"nats://127.0.0.1:2\"\n")?;
    let (_, channel_target) = linked.last().ok_or("no channel link")?;
    fs::write(channel_target, "max_message_bytes: 2000000\n")?;
    send(&running, "-HUP")?;
    await_lines(&running.lines, RELOADED_MARKER, RELOAD_ENGINES, HANG_GUARD)?;
    assert!(fs::read_to_string(dir.path().join("gateway-audit.log"))?.contains("config.reload"));
    stop_with(running, "-TERM")
}


#[test]
fn a_wait_for_a_line_that_never_comes_fails_by_name_not_by_hang() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let running = start(&site)?;
    let error = await_lines(&running.lines, RELOADED_MARKER, 1, SHORT_HANG_GUARD)
        .err()
        .ok_or("a reload line came without a signal")?;
    assert!(error.to_string().contains("hang guard: 0 of 1 lines"), "{error}");
    stop_with(running, "-TERM")
}


#[test]
fn an_audit_path_with_escapes_is_refused_on_one_escaped_line() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let gateway_file = dir.path().join("escaped.yaml");
    fs::write(
        &gateway_file,
        format!(
            "settings_file: {}\naudit_file: \"{}/none\\e[31m\\nsecond/audit.log\"\n",
            dir.path().join("gateway.yaml").display(),
            dir.path().display()
        ),
    )?;
    let output = run_to_end(&[&site.server_file, &gateway_file], None)?;
    let text = String::from_utf8(output.stderr.clone())?;
    assert!(!text.contains('\u{1b}'), "{text:?}");
    refused_without_serving(&output, "\\u{1b}")
}


const THREE_MIB: usize = 3 * 1_048_576;


const FILL_PERIOD: usize = 251;


const GOOD_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const LINK_DIGEST: &str = "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const MISSING_DIGEST: &str = "2123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const PRIVATE_DIRECTORY_MODE: u32 = 0o700;


const RAISED_CAP: u32 = 2;


const RELOAD_ATTEMPTS: u32 = 100;


const RELOAD_POLL: Duration = Duration::from_millis(100);


fn content() -> Vec<u8> {
    (0..THREE_MIB).map(|index| u8::try_from(index % FILL_PERIOD).unwrap_or(0)).collect()
}


fn store_in(dir: &Path) -> Result<PathBuf, Failure> {
    let store = dir.join("store");
    fs::create_dir(&store)?;
    fs::set_permissions(&store, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    fs::write(store.join(GOOD_DIGEST), content())?;
    fs::write(dir.join("outside"), b"outside the store")?;
    std::os::unix::fs::symlink(dir.join("outside"), store.join(LINK_DIGEST))?;
    Ok(store)
}


fn dial_with(address: SocketAddr, config: SharedClientConfig) -> Box<DialFn> {
    Box::new(move || {
        let dial_config = Arc::clone(&config);
        Box::pin(async move { connect_channel(address, dial_config, SERVER_NAME).await })
    })
}


async fn fetched(dial: &DialFn, digest: &str) -> Result<Result<Vec<u8>, FetchError>, Failure> {
    match tokio::time::timeout(HANG_GUARD, request_stream(dial, digest)).await? {
        Err(error) => Ok(Err(error)),
        Ok(frames) => {
            let items: Vec<_> = tokio::time::timeout(HANG_GUARD, frames.collect::<Vec<_>>()).await?;
            Ok(items.into_iter().try_fold(Vec::new(), |mut kept, item| match item {
                Ok(frame) => {
                    kept.extend_from_slice(&frame.data);
                    Ok(kept)
                }
                Err(status) => Err(FetchError::Refused(status.code())),
            }))
        }
    }
}


fn refusal_code(outcome: Result<Vec<u8>, FetchError>) -> Result<Code, Failure> {
    match outcome {
        Err(FetchError::Refused(code)) => Ok(code),
        other => Err(format!("not a refusal: {:?}", other.map(|bytes| bytes.len())).into()),
    }
}


#[tokio::test(flavor = "multi_thread")]
async fn the_binary_serves_a_package_over_mtls_and_refuses_a_link_and_a_missing_name() -> TestResult {
    let dir = tempdir()?;
    let store = store_in(dir.path())?;
    let site = write_site_with(dir.path(), 1, &format!("packages_dir: {}\n", store.display()))?;
    let running = start(&site)?;
    let dial = dial_with(running.address, client_config(&site.client)?);
    let beat = tokio::time::timeout(
        HANG_GUARD,
        heartbeat(connect_channel(running.address, client_config(&site.client)?, SERVER_NAME).await?, "test"),
    )
    .await?;
    assert!(beat.is_ok());
    assert!(fetched(&dial, GOOD_DIGEST).await?? == content());
    assert_eq!(refusal_code(fetched(&dial, LINK_DIGEST).await?)?, Code::NotFound);
    assert_eq!(refusal_code(fetched(&dial, MISSING_DIGEST).await?)?, Code::NotFound);
    stop_with(running, "-INT")
}


#[tokio::test(flavor = "multi_thread")]
async fn without_a_package_directory_every_fetch_is_not_found() -> TestResult {
    let dir = tempdir()?;
    let site = write_site(dir.path(), 1)?;
    let running = start(&site)?;
    let dial = dial_with(running.address, client_config(&site.client)?);
    assert_eq!(refusal_code(fetched(&dial, GOOD_DIGEST).await?)?, Code::NotFound);
    stop_with(running, "-INT")
}


#[tokio::test(flavor = "multi_thread")]
async fn the_fetch_cap_is_a_live_setting_read_by_the_running_gateway() -> TestResult {
    let dir = tempdir()?;
    let store = store_in(dir.path())?;
    let text = |cap: u32| format!("packages_dir: {}\nmax_package_fetches: {cap}\n", store.display());
    let site = write_site_with(dir.path(), 1, &text(1))?;
    let running = start(&site)?;
    let first = dial_with(running.address, client_config(&site.client)?);
    let second = dial_with(running.address, client_config(&site.second)?);
    let mut held = tokio::time::timeout(HANG_GUARD, request_stream(&first, GOOD_DIGEST)).await??;
    assert!(tokio::time::timeout(HANG_GUARD, held.message()).await??.is_some());
    assert_eq!(refusal_code(fetched(&second, GOOD_DIGEST).await?)?, Code::ResourceExhausted);
    fs::write(
        dir.path().join("gateway.yaml"),
        format!("nats_url: \"nats://127.0.0.1:1\"\n{}", text(RAISED_CAP)),
    )?;
    send(&running, "-HUP")?;
    let mut served = None;
    let mut attempts = 0;
    while served.is_none() && attempts < RELOAD_ATTEMPTS {
        match fetched(&second, GOOD_DIGEST).await? {
            Ok(bytes) => served = Some(bytes),
            Err(_) => tokio::time::sleep(RELOAD_POLL).await,
        }
        attempts += 1;
    }
    assert!(served == Some(content()), "the raised cap never applied");
    drop(held);
    stop_with(running, "-INT")
}


const FIFO_DIGEST: &str = "3123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const DIRECTORY_DIGEST: &str = "4123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const HUGE_DIGEST: &str = "5123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const EMPTY_DIGEST: &str = "6123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const FIFO_MODE: u32 = 0o600;


fn sha256_of(bytes: &[u8]) -> Result<String, Failure> {
    let mut child = Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or("no stdin")?.write_all(bytes)?;
    let output = child.wait_with_output()?;
    Ok(String::from_utf8(output.stdout)?
        .split_whitespace()
        .next()
        .ok_or("no digest printed")?
        .to_owned())
}


#[tokio::test(flavor = "multi_thread")]
async fn hostile_names_and_files_are_refused_through_the_binary_and_a_good_fetch_matches_its_digest() -> TestResult {
    let dir = tempdir()?;
    let store = store_in(dir.path())?;
    rustix::fs::mknodat(
        rustix::fs::CWD,
        store.join(FIFO_DIGEST),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(FIFO_MODE),
        0,
    )?;
    fs::create_dir(store.join(DIRECTORY_DIGEST))?;
    fs::File::create(store.join(HUGE_DIGEST))?.set_len(agent_command::model::MAX_PACKAGE_BYTES + 1)?;
    fs::File::create(store.join(EMPTY_DIGEST))?;
    let site = write_site_with(dir.path(), 1, &format!("packages_dir: {}\n", store.display()))?;
    let running = start(&site)?;
    let dial = dial_with(running.address, client_config(&site.client)?);
    let upper = GOOD_DIGEST.to_uppercase();
    let long = format!("{GOOD_DIGEST}0");
    assert!(matches!(fetched(&dial, &long).await?, Err(FetchError::FrameTooLarge)));
    for name in ["../outside", upper.as_str(), ""] {
        assert_eq!(refusal_code(fetched(&dial, name).await?)?, Code::InvalidArgument, "{name:?}");
    }
    for name in [FIFO_DIGEST, DIRECTORY_DIGEST, HUGE_DIGEST, EMPTY_DIGEST, LINK_DIGEST, MISSING_DIGEST] {
        assert_eq!(refusal_code(fetched(&dial, name).await?)?, Code::NotFound, "{name}");
    }
    let bytes = fetched(&dial, GOOD_DIGEST).await??;
    let fetched_digest = sha256_of(&bytes)?;
    let stored_digest = sha256_of(&fs::read(store.join(GOOD_DIGEST))?)?;
    writeln!(
        std::io::stdout(),
        "fetched {} bytes, sha256 {fetched_digest}, stored sha256 {stored_digest}",
        bytes.len()
    )?;
    assert_eq!(fetched_digest, stored_digest);
    stop_with(running, "-INT")
}


#[tokio::test(flavor = "multi_thread")]
async fn a_peer_without_a_certificate_never_reaches_the_package_store() -> TestResult {
    let dir = tempdir()?;
    let store = store_in(dir.path())?;
    let site = write_site_with(dir.path(), 1, &format!("packages_dir: {}\n", store.display()))?;
    let running = start(&site)?;
    let mut bare = rustls::ClientConfig::builder_with_provider(agent_channel::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(agent_channel::tls::root_store(&site.client.platform_ca)?)
        .with_no_client_auth();
    bare.alpn_protocols.push(agent_channel::model::ALPN_H2.to_vec());
    let dial = dial_with(running.address, Arc::new(bare));
    assert!(fetched(&dial, GOOD_DIGEST).await?.is_err());
    let dial_authenticated = dial_with(running.address, client_config(&site.client)?);
    assert!(fetched(&dial_authenticated, GOOD_DIGEST).await?.is_ok());
    stop_with(running, "-INT")
}
