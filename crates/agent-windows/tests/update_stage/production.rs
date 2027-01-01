use crate::isolation_common as isolation;
use crate::types::TestResult;
use agent_channel::agent_app::AgentFile;
use agent_channel::error::FetchError;
use agent_windows::dispatch::AGENT_WINDOWS_VERSION;
use agent_windows::update_install::open_current_image;
use agent_windows::update_stage::{
    broken_dial, open_staged_file, prepared_dial, production_stage_env, protection_missing, update_dial, wall_seconds, PROTECT_FN, RELEASE_KEYS_FILE,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::sync::oneshot;


const PRIVATE_MODE: u32 = 0o600;


const PUBLIC_MODE: u32 = 0o644;


const PRIVATE_DIRECTORY: u32 = 0o700;


const LISTED_SERVER: &str = "127.0.0.1:9";


const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";


const SIZE: u64 = 10;


fn agent_with(server: &str, certificate: &Path, key: &Path, ca: &Path) -> Result<AgentFile, Box<dyn std::error::Error>> {
    let quoted = |path: &Path| format!("{:?}", path.display().to_string());
    let text = format!(
        "server: {server}\nserver_name: localhost\ncertificate: {}\nkey: {}\nplatform_ca: {}\ntenant: lab\nagent_id: pc01\n\
         keys_file: {2}\nstate_file: {2}\naudit_file: {2}\nspool_file: {2}\nsequence_file: {2}\nexecuted_file: {2}\n",
        quoted(certificate),
        quoted(key),
        quoted(ca),
    );
    Ok(core_config::parse::parse_document::<AgentFile>(&text, "agent.yaml")?)
}


fn pki(directory: &Path) -> Result<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf), Box<dyn std::error::Error>> {
    let authority_key = KeyPair::generate()?;
    let mut authority = CertificateParams::new(Vec::<String>::new())?;
    authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority_certificate = authority.self_signed(&authority_key)?;
    let issuer = Issuer::new(authority, authority_key);
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(vec!["localhost".to_owned()])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth, ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = params.signed_by(&key, &issuer)?;
    let paths = (directory.join("agent.pem"), directory.join("agent.key"), directory.join("ca.pem"));
    fs::write(&paths.0, certificate.pem())?;
    fs::write(&paths.1, key.serialize_pem())?;
    fs::write(&paths.2, authority_certificate.pem())?;
    fs::set_permissions(&paths.0, fs::Permissions::from_mode(PUBLIC_MODE))?;
    fs::set_permissions(&paths.1, fs::Permissions::from_mode(PRIVATE_MODE))?;
    fs::set_permissions(&paths.2, fs::Permissions::from_mode(PUBLIC_MODE))?;
    Ok(paths)
}


#[tokio::test]
async fn the_dial_is_prepared_from_the_agent_files_and_a_bad_address_or_file_gives_a_failing_dial() -> TestResult {
    let root = tempfile::tempdir()?;
    let (certificate, key, ca) = pki(root.path())?;
    let good = agent_with(LISTED_SERVER, &certificate, &key, &ca)?;
    let dial = prepared_dial(&good).map_err(|error| error.to_string())?;
    assert!(dial().await.is_err());
    assert!(update_dial(&good)().await.is_err());
    let bad_address = agent_with("not an address", &certificate, &key, &ca)?;
    assert!(prepared_dial(&bad_address).is_err());
    let missing = agent_with(LISTED_SERVER, &root.path().join("none.pem"), &key, &ca)?;
    assert!(prepared_dial(&missing).is_err());
    assert!(update_dial(&missing)().await.is_err());
    assert!(broken_dial(&missing)().await.is_err());
    Ok(())
}


#[test]
fn the_production_environment_carries_the_compiled_version_the_keys_path_and_the_real_functions() -> TestResult {
    isolation::force_logging()?;
    let root = tempfile::tempdir()?;
    let agent = agent_with(LISTED_SERVER, &root.path().join("a"), &root.path().join("b"), &root.path().join("c"))?;
    let env = production_stage_env(root.path(), isolation::open_plain, update_dial(&agent), Arc::new(open_current_image()?));
    assert_eq!(env.version, AGENT_WINDOWS_VERSION);
    assert_eq!(env.keys_path, root.path().join(RELEASE_KEYS_FILE));
    assert_eq!(env.state_dir, root.path());
    let before = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let read = (env.now)();
    let after = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    assert!(before <= read && read <= after && wall_seconds() >= before);
    assert!(!env.slot.load(Ordering::SeqCst));
    assert!((PROTECT_FN)(root.path()).is_err());
    assert!(protection_missing(root.path()).is_err());
    let file = root.path().join("file");
    fs::write(&file, "x")?;
    assert!((env.open_staged)(&file).is_ok());
    assert!(open_staged_file(&root.path().join("none")).is_err());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_production_fetch_checks_the_digest_the_directory_and_the_dial_in_that_order() -> TestResult {
    isolation::force_logging()?;
    let root = tempfile::tempdir()?;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(PRIVATE_DIRECTORY))?;
    let agent = agent_with(LISTED_SERVER, &root.path().join("a"), &root.path().join("b"), &root.path().join("c"))?;
    let env = production_stage_env(root.path(), isolation::open_plain, update_dial(&agent), Arc::new(open_current_image()?));
    let runtime = Handle::current();
    let directory = root.path().to_path_buf();
    let (sender, ended) = oneshot::channel();
    let fetching = std::thread::spawn(move || {
        let bad = (env.fetch)(&runtime, "../x", SIZE, &directory);
        let missing = (env.fetch)(&runtime, DIGEST, SIZE, &directory.join("missing"));
        let dial = (env.fetch)(&runtime, DIGEST, SIZE, &directory);
        sender
            .send((
                bad.err(),
                missing.err(),
                dial.err(),
                directory.read_dir().map(|entries| entries.count()).ok(),
            ))
            .is_ok()
    });
    let outcome = ended.await?;
    assert!(fetching.join().map_err(|_panic| "the fetch thread panicked")?);
    assert!(matches!(outcome.0, Some(FetchError::BadDigest)));
    assert!(matches!(outcome.1, Some(FetchError::StagingDir(_))));
    assert!(matches!(outcome.2, Some(FetchError::Connect)), "{:?}", outcome.2);
    assert_eq!(outcome.3, Some(0));
    Ok(())
}
