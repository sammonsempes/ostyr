use crate::bounds::Capture;
use crate::harness::{
    attempt, bounded, chained_agent, client_paths, empty_revocation, finish, init_logging, long_tempdir, server_paths, start_server,
    start_server_state, start_single, start_single_with, stop_server, Platform,
};
use crate::pki::{
    agent_spec, issue, issue_with_serial, make_authority, make_ended_authority, make_intermediate, make_named_authority, write_file, write_leaf,
    Authority, AGENT_URI, EXPIRED_TO_YEAR, SERVER_NAME, WORLD_READABLE_MODE,
};
use crate::revocation_support::open_revocation;
use crate::services::settings;
use crate::state::{envelope_source, make_state, new_stored, recording_sink};
use crate::types::{Log, TestResult};
use agent_channel::authority::{authorities_in_force, authorities_of, authority_of, end_of, fingerprint_of, note_agent, sighting_of};
use agent_channel::client::{connect_channel, heartbeat};
use agent_channel::error::{ChannelError, IdentityError};
use agent_channel::model::{ClientTlsPaths, Identity, ServerTlsPaths, Sighting, MAX_AGENT_AUTHORITIES};
use agent_channel::tls::{client_config, server_config, server_config_at};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use std::error::Error;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};
use tracing::subscriber::DefaultGuard;


const AUTHORITY_NAME: &str = "Ostyr Agent CA";


const SECOND_URI: &str = "urn:ostyr:agent:acme:agent-2";


const PHONE_URI: &str = "urn:ostyr:agent:acme:android-x";


const THREE: usize = 3;


/// The production bound, written here again so a change of it is seen.
const TOLD_AT_MOST: usize = 10_000;


/// The first agent and the full list.
const LINES_OF_A_FULL_LIST: usize = 2;


const SHARED_SERIAL: u64 = 0x1234_5678;


const SHARED_SERIAL_TEXT: &str = "12345678";


const ONE_MEBIBYTE: usize = 1_048_576;


const JUNK_CERTIFICATE_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";


/// Two agent authorities of the same subject name, as `init.sh` makes them twice, and a gateway that reads `agent-ca.pem`.
struct Rig {
    platform: Platform,
    second: Authority,
    paths: ServerTlsPaths,
}


fn rig_of(dir: &Path, first: Authority, second: Authority) -> Result<Rig, Box<dyn Error>> {
    let platform = Platform {
        agent_ca: first,
        platform_ca: make_authority()?,
    };
    let paths = server_paths(dir, &platform)?;
    let rig = Rig { platform, second, paths };
    trust(&rig, &[&rig.platform.agent_ca, &rig.second])?;
    Ok(rig)
}


fn rig(dir: &Path) -> Result<Rig, Box<dyn Error>> {
    rig_of(dir, make_named_authority(AUTHORITY_NAME)?, make_named_authority(AUTHORITY_NAME)?)
}


fn trust(rig: &Rig, authorities: &[&Authority]) -> TestResult {
    let bundle: String = authorities.iter().map(|authority| authority.pem.as_str()).collect();
    Ok(fs::write(&rig.paths.agent_ca, bundle)?)
}


fn agent(rig: &Rig, name: &str, authority: &Authority, uri: &str) -> Result<ClientTlsPaths, Box<dyn Error>> {
    let dir = rig.paths.agent_ca.parent().ok_or("no directory")?;
    client_paths(dir, name, &rig.platform, authority, &agent_spec(&[uri]))
}


fn der_of(authority: &Authority) -> Result<CertificateDer<'static>, Box<dyn Error>> {
    Ok(CertificateDer::from_pem_slice(authority.pem.as_bytes())?)
}


fn fingerprint(authority: &Authority) -> Result<String, Box<dyn Error>> {
    Ok(fingerprint_of(&der_of(authority)?))
}


fn capture() -> Result<(Log, DefaultGuard), Box<dyn Error>> {
    init_logging()?;
    let log = Log::default();
    let writer = Capture(Arc::clone(&log));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    Ok((log, tracing::subscriber::set_default(subscriber)))
}


fn lines_with(log: &Log, text: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let all = String::from_utf8(log.lock().map_err(|_| "poisoned")?.clone())?;
    Ok(all.lines().filter(|line| line.contains(text)).map(str::to_owned).collect())
}


fn seen_line(authority: &Authority, agent_id: &str) -> Result<String, Box<dyn Error>> {
    Ok(format!(
        "agent seen authority={} tenant=acme agent_id={agent_id}",
        fingerprint(authority)?
    ))
}


fn assert_seen(log: &Log, expected: &[String]) -> TestResult {
    let lines = lines_with(log, "agent seen")?;
    assert_eq!(lines.len(), expected.len(), "{lines:?}");
    lines
        .iter()
        .zip(expected)
        .for_each(|(line, end)| assert!(line.ends_with(end.as_str()) && line.contains(" INFO "), "{line} / {end}"));
    Ok(())
}


async fn connects(rig: &Rig, client: &ClientTlsPaths) -> Result<bool, Box<dyn Error>> {
    let server = start_server(&rig.paths).await?;
    let outcome = bounded(attempt(server.address, client)).await?;
    stop_server(server).await?;
    Ok(outcome.is_ok())
}


#[tokio::test]
async fn agents_of_both_authorities_connect_in_both_orders() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let new = agent(&rig, "new", &rig.second, SECOND_URI)?;
    assert!(connects(&rig, &old).await? && connects(&rig, &new).await?);
    trust(&rig, &[&rig.second, &rig.platform.agent_ca])?;
    assert!(connects(&rig, &old).await? && connects(&rig, &new).await?);
    Ok(())
}


#[tokio::test]
async fn an_authority_out_of_the_file_is_refused_both_ways() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let new = agent(&rig, "new", &rig.second, SECOND_URI)?;
    trust(&rig, &[&rig.platform.agent_ca])?;
    assert!(connects(&rig, &old).await? && !connects(&rig, &new).await?);
    trust(&rig, &[&rig.second])?;
    assert!(!connects(&rig, &old).await? && connects(&rig, &new).await?);
    Ok(())
}


#[tokio::test]
async fn a_leaf_of_another_authority_is_refused_in_the_handshake() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let stranger = agent(&rig, "stranger", &make_named_authority(AUTHORITY_NAME)?, AGENT_URI)?;
    let platform_leaf = agent(&rig, "compose", &rig.platform.platform_ca, AGENT_URI)?;
    for client in [stranger, platform_leaf] {
        let server = start_single(&rig.paths).await?;
        assert!(bounded(attempt(server.address, &client)).await?.is_err());
        let served = finish(server).await?;
        assert!(matches!(served, Err(ChannelError::Handshake(_))), "{served:?}");
    }
    Ok(())
}


#[test]
fn three_authorities_one_twice_or_none_are_refused_at_the_start() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let (first, second) = (&rig.platform.agent_ca, &rig.second);
    trust(&rig, &[first, second, &make_authority()?])?;
    let three = server_config(&rig.paths).err().ok_or("three accepted")?;
    assert!(
        matches!(
            three,
            ChannelError::MultipleAgentCa {
                count: THREE,
                max: MAX_AGENT_AUTHORITIES,
                ..
            }
        ),
        "{three:?}"
    );
    assert!(three.to_string().ends_with("the authority file holds 3 certificates, at most 2 accepted"));
    trust(&rig, &[first, first])?;
    assert!(matches!(server_config(&rig.paths), Err(ChannelError::RepeatedAgentCa { .. })));
    trust(&rig, &[])?;
    assert!(matches!(server_config(&rig.paths), Err(ChannelError::NoCertificate { .. })));
    trust(&rig, &[first])?;
    assert_eq!(server_config(&rig.paths)?.agents.authorities.len(), 1);
    trust(&rig, &[first, second])?;
    assert_eq!(server_config(&rig.paths)?.agents.authorities.len(), MAX_AGENT_AUTHORITIES);
    Ok(())
}


#[test]
fn a_file_of_one_mebibyte_is_refused_by_its_count() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let pem = &rig.platform.agent_ca.pem;
    let copies = ONE_MEBIBYTE / pem.len() + 1;
    fs::write(&rig.paths.agent_ca, pem.repeat(copies))?;
    assert!(matches!(server_config(&rig.paths), Err(ChannelError::MultipleAgentCa { count, .. }) if count == copies));
    fs::write(&rig.paths.agent_ca, "x".repeat(ONE_MEBIBYTE))?;
    assert!(matches!(server_config(&rig.paths), Err(ChannelError::NoCertificate { .. })));
    Ok(())
}


#[test]
fn an_authority_that_cannot_be_read_is_refused_by_name() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    fs::write(&rig.paths.agent_ca, format!("{}{JUNK_CERTIFICATE_PEM}", rig.second.pem))?;
    let refused = server_config(&rig.paths).err().ok_or("junk accepted")?;
    assert!(matches!(refused, ChannelError::UnreadableAgentCa { .. }), "{refused:?}");
    assert!(refused.source().is_some());
    let junk = CertificateDer::from_pem_slice(JUNK_CERTIFICATE_PEM.as_bytes())?;
    assert!(matches!(authorities_of(&[junk], 1), Err(ChannelError::Tls(_))));
    Ok(())
}


#[tokio::test]
async fn a_revoked_serial_is_refused_under_both_authorities_and_gives_no_line() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let (log, _guard) = capture()?;
    for (name, authority) in [("old", &rig.platform.agent_ca), ("new", &rig.second)] {
        let files = write_leaf(dir.path(), name, &issue_with_serial(authority, AGENT_URI, SHARED_SERIAL)?)?;
        let client = ClientTlsPaths {
            certificate: files.certificate,
            key: files.key,
            platform_ca: write_file(dir.path(), "platform-ca.pem", &rig.platform.platform_ca.pem, WORLD_READABLE_MODE)?,
        };
        let server = start_single_with(&rig.paths, open_revocation(dir.path(), &[SHARED_SERIAL_TEXT])?).await?;
        assert!(bounded(attempt(server.address, &client)).await?.is_err());
        let served = finish(server).await?;
        assert!(matches!(served, Err(ChannelError::Revoked { .. })), "{name}: {served:?}");
        assert_seen(&log, &[])?;
        let free = start_single_with(&rig.paths, open_revocation(dir.path(), &[])?).await?;
        bounded(attempt(free.address, &client)).await??;
        log.lock().map_err(|_| "poisoned")?.clear();
    }
    Ok(())
}


#[tokio::test]
async fn a_device_certificate_keeps_its_name_rule_and_gives_no_line() -> TestResult {
    let dir = long_tempdir()?;
    let mut rig = rig(dir.path())?;
    let device = make_named_authority("Ostyr Device CA")?;
    rig.paths.device_ca = Some(write_file(dir.path(), "device-ca.pem", &device.pem, WORLD_READABLE_MODE)?);
    let (log, _guard) = capture()?;
    let refused = start_single(&rig.paths).await?;
    assert!(bounded(attempt(refused.address, &agent(&rig, "pc", &device, AGENT_URI)?)).await?.is_err());
    let served = finish(refused).await?;
    assert!(matches!(served, Err(ChannelError::Identity(IdentityError::DeviceIdentity))), "{served:?}");
    assert!(connects(&rig, &agent(&rig, "phone", &device, PHONE_URI)?).await?);
    assert_seen(&log, &[])?;
    assert!(connects(&rig, &agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?).await?);
    assert!(connects(&rig, &agent(&rig, "new", &rig.second, SECOND_URI)?).await?);
    assert_seen(&log, &[seen_line(&rig.platform.agent_ca, "agent-1")?, seen_line(&rig.second, "agent-2")?])
}


#[tokio::test]
async fn a_session_of_the_old_authority_outlives_a_listener_built_without_it() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let client = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let first = start_server(&rig.paths).await?;
    let held = bounded(connect_channel(first.address, client_config(&client)?, SERVER_NAME)).await??;
    bounded(heartbeat(held.clone(), "test")).await??;
    trust(&rig, &[&rig.second])?;
    let second = start_server(&rig.paths).await?;
    assert!(bounded(attempt(second.address, &client)).await?.is_err());
    assert_eq!(bounded(heartbeat(held, "test")).await??.agent_id, "agent-1");
    stop_server(second).await?;
    stop_server(first).await
}


#[tokio::test]
async fn each_agent_is_told_once_under_the_authority_that_signed_it() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let (log, _guard) = capture()?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let renewed = agent(&rig, "renewed", &rig.second, AGENT_URI)?;
    let leaf_and_stranger = format!("{}{}", fs::read_to_string(&old.certificate)?, rig.second.pem);
    fs::write(&old.certificate, leaf_and_stranger)?;
    let server = start_server(&rig.paths).await?;
    for client in [&old, &old, &renewed, &renewed, &old] {
        bounded(attempt(server.address, client)).await??;
    }
    stop_server(server).await?;
    assert_seen(&log, &[seen_line(&rig.platform.agent_ca, "agent-1")?, seen_line(&rig.second, "agent-1")?])?;
    let loaded = lines_with(&log, "agent authority loaded")?;
    let expected = [fingerprint(&rig.platform.agent_ca)?, fingerprint(&rig.second)?];
    assert_eq!(loaded.len(), expected.len(), "{loaded:?}");
    loaded.iter().zip(&expected).for_each(|(line, authority)| {
        assert!(
            line.ends_with(&format!("agent authority loaded authority={authority} authorities=2")),
            "{line}"
        );
        assert!(line.contains(" INFO "), "{line}");
    });
    Ok(())
}


#[tokio::test]
async fn an_agent_behind_an_intermediate_is_told_under_the_authority_of_its_chain() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let (log, _guard) = capture()?;
    let chained = chained_agent(dir.path(), &rig.platform, &make_intermediate(&rig.second)?, &agent_spec(&[AGENT_URI]))?;
    assert!(connects(&rig, &chained.paths).await?);
    assert_seen(&log, &[seen_line(&rig.second, "agent-1")?])
}


#[tokio::test]
async fn an_agent_over_a_cap_gives_no_line() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let renewed = agent(&rig, "renewed", &rig.second, AGENT_URI)?;
    for limits in [
        settings(|base| base.max_connections_per_agent = 1),
        settings(|base| base.max_total_connections = 1),
    ] {
        let (log, _guard) = capture()?;
        let state = make_state(limits, recording_sink(new_stored()), envelope_source(Vec::new()));
        let server = start_server_state(&rig.paths, empty_revocation(&rig.paths)?, state).await?;
        let held = bounded(connect_channel(server.address, client_config(&old)?, SERVER_NAME)).await??;
        bounded(heartbeat(held.clone(), "test")).await??;
        assert!(bounded(attempt(server.address, &renewed)).await?.is_err());
        bounded(heartbeat(held, "test")).await??;
        stop_server(server).await?;
        assert_seen(&log, &[seen_line(&rig.platform.agent_ca, "agent-1")?])?;
    }
    Ok(())
}


#[test]
fn a_full_list_is_told_once_and_keeps_what_it_holds() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig(dir.path())?;
    assert_eq!(server_config(&rig.paths)?.agents.limit, TOLD_AT_MOST);
    let authority = &rig.platform.agent_ca;
    let agents = authorities_of(&[der_of(authority)?], 1)?;
    let leaf = issue(authority, &agent_spec(&[AGENT_URI]))?;
    let chain = [CertificateDer::from_pem_slice(leaf.certificate_pem.as_bytes())?];
    let named = |agent_id: &str| Identity {
        tenant: "acme".to_owned(),
        agent_id: agent_id.to_owned(),
    };
    let (log, _guard) = capture()?;
    ["agent-1", "agent-2", "agent-3", "agent-1"]
        .iter()
        .for_each(|agent_id| note_agent(&agents, Some(&chain), &named(agent_id)));
    let lines = lines_with(&log, "agent seen")?;
    assert_eq!(lines.len(), LINES_OF_A_FULL_LIST, "{lines:?}");
    let told = seen_line(authority, "agent-1")?;
    assert!(lines.first().is_some_and(|line| line.ends_with(&told)));
    assert!(lines
        .last()
        .is_some_and(|line| line.contains(" WARN ") && line.ends_with("agent seen: list full")));
    let small = authorities_of(&[der_of(authority)?], 1)?;
    let sightings: Vec<Sighting> = ["agent-1", "agent-1", "agent-2", "agent-3", "agent-1"]
        .iter()
        .map(|agent_id| sighting_of(&small, "x", &named(agent_id)))
        .collect();
    assert_eq!(
        sightings,
        [Sighting::New, Sighting::Known, Sighting::Full, Sighting::Untold, Sighting::Known]
    );
    assert!(authority_of(&agents, None).is_none() && authority_of(&agents, Some(&[])).is_none());
    Ok(())
}


#[tokio::test]
async fn an_ended_authority_beside_a_good_one_is_left_out_with_a_warning() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig_of(dir.path(), make_ended_authority(AUTHORITY_NAME)?, make_named_authority(AUTHORITY_NAME)?)?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let new = agent(&rig, "new", &rig.second, SECOND_URI)?;
    for order in [[&rig.platform.agent_ca, &rig.second], [&rig.second, &rig.platform.agent_ca]] {
        trust(&rig, &order)?;
        let (log, _guard) = capture()?;
        assert!(!connects(&rig, &old).await?);
        assert_ended(&log, &rig.platform.agent_ca, false)?;
        assert!(connects(&rig, &new).await?);
        assert!(lines_with(&log, "authority loaded")?.iter().all(|line| line.ends_with("authorities=1")));
    }
    Ok(())
}


fn assert_ended(log: &Log, authority: &Authority, kept: bool) -> TestResult {
    let lines = lines_with(log, "agent authority ended")?;
    let start = format!("agent authority ended authority={} end={EXPIRED_TO_YEAR}-01-01", fingerprint(authority)?);
    assert!(
        lines
            .iter()
            .any(|line| line.contains(" WARN ") && line.contains(&start) && line.ends_with(&format!("kept={kept}"))),
        "{lines:?}"
    );
    Ok(())
}


#[tokio::test]
async fn ended_authorities_with_no_good_one_are_loaded_with_a_warning() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig_of(dir.path(), make_ended_authority(AUTHORITY_NAME)?, make_ended_authority(AUTHORITY_NAME)?)?;
    let old = agent(&rig, "old", &rig.platform.agent_ca, AGENT_URI)?;
    let new = agent(&rig, "new", &rig.second, SECOND_URI)?;
    let (log, _guard) = capture()?;
    assert!(connects(&rig, &old).await? && connects(&rig, &new).await?);
    assert_ended(&log, &rig.platform.agent_ca, true)?;
    assert_ended(&log, &rig.second, true)?;
    trust(&rig, &[&rig.platform.agent_ca])?;
    let (alone, _alone_guard) = capture()?;
    assert!(connects(&rig, &old).await? && !connects(&rig, &new).await?);
    assert_ended(&alone, &rig.platform.agent_ca, true)
}


#[test]
fn an_authority_is_in_force_up_to_its_last_second_by_the_given_clock() -> TestResult {
    let dir = long_tempdir()?;
    let rig = rig_of(dir.path(), make_ended_authority(AUTHORITY_NAME)?, make_named_authority(AUTHORITY_NAME)?)?;
    let both = vec![der_of(&rig.platform.agent_ca)?, der_of(&rig.second)?];
    let end: OffsetDateTime = end_of(&rig.paths.agent_ca, &der_of(&rig.platform.agent_ca)?)?;
    let (log, _guard) = capture()?;
    assert_eq!(authorities_in_force(&rig.paths.agent_ca, both.clone(), end)?, both);
    assert_eq!(server_config_at(&rig.paths, end)?.agents.authorities.len(), both.len());
    assert!(lines_with(&log, "agent authority ended")?.is_empty());
    let after = end + Duration::SECOND;
    assert_eq!(
        authorities_in_force(&rig.paths.agent_ca, both.clone(), after)?,
        vec![der_of(&rig.second)?]
    );
    let last_second = end_of(&rig.paths.agent_ca, &der_of(&rig.second)?)?;
    assert_eq!(authorities_in_force(&rig.paths.agent_ca, both, last_second)?, vec![der_of(&rig.second)?]);
    assert_eq!(server_config_at(&rig.paths, after)?.agents.authorities.len(), 1);
    Ok(())
}
