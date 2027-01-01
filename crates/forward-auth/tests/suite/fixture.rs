use crate::common::{base, names};
use core_audit::log::{append_declared, open_file_log};
use core_auth::random::os_random;
use core_config::reload::RELOAD_DECLARED_KEYS;
use core_config::types::SharedAuditFn;
use forward_auth::admission::default_admission;
use forward_auth::endpoint::Runtime;
use forward_auth::keyfile::open_keys_engine;
use forward_auth::limits::VERIFY_PERMITS;
use forward_auth::load::open_rights_engine;
use forward_auth::serve::engine_context;
use forward_auth::service_settings::{key_files_of, load_service_settings, open_service_engine};
use forward_auth::session::mint_cookie;
use forward_auth::types::{MintRequest, SessionKeys, SessionSettings};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tempfile::{tempdir, TempDir};


pub const NOW: u64 = 1_800_000_000;


pub const WIKI: &str = "wiki.example.org";


pub const LOGIN: &str = "https://auth.example.org/login";


pub const SESSION_KEY: [u8; 32] = [7; 32];


pub const STORE_KEY: [u8; 32] = [5; 32];


pub const SECRET_MODE: u32 = 0o600;


pub const LIFETIME: u64 = 3_600;


pub struct World {
    pub dir: TempDir,
    pub arguments: Vec<String>,
    pub module_file: PathBuf,
    pub service_file: PathBuf,
    pub rights_file: PathBuf,
    pub key_file: PathBuf,
}


pub fn secret(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    fs::write(path, bytes)?;
    Ok(fs::set_permissions(path, fs::Permissions::from_mode(SECRET_MODE))?)
}


pub fn service_text(dir: &Path) -> String {
    format!(
        "rights_file: {}\nlogin_url: {LOGIN}\nsession_seconds: {LIFETIME}\ncurrent_key_id: cur\ncurrent_key_file: {}\n",
        dir.join("rights.yaml").display(),
        dir.join("session.key").display()
    )
}


pub fn module_text(dir: &Path, forwarders: &str) -> String {
    format!(
        "name: ostyr-forward-auth\nversion: 0.0.0\nlisten: 127.0.0.1:0\nsettings:\n  accounts_store: {0}/accounts.json\n  audit_log: {0}/audit.log\n  key_file: {0}/store.key\n  compromised_list: {0}/compromised.txt\n  trusted_forwarders: {forwarders}\n  rate_max_requests: 6000\n",
        dir.display()
    )
}


pub fn world_with(forwarders: &str) -> Result<World, Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path();
    fs::write(path.join("rights.yaml"), base())?;
    secret(&path.join("session.key"), &SESSION_KEY)?;
    secret(&path.join("store.key"), &STORE_KEY)?;
    fs::write(path.join("compromised.txt"), "passwordpassword\n")?;
    fs::write(path.join("service.yaml"), service_text(path))?;
    fs::write(path.join("module.yaml"), module_text(path, forwarders))?;
    let module_file = path.join("module.yaml");
    let service_file = path.join("service.yaml");
    Ok(World {
        arguments: vec![module_file.display().to_string(), service_file.display().to_string()],
        module_file,
        service_file,
        rights_file: path.join("rights.yaml"),
        key_file: path.join("session.key"),
        dir,
    })
}


pub fn world() -> Result<World, Box<dyn Error>> {
    world_with("127.0.0.1")
}


pub fn file_audit(dir: &Path, name: &str) -> Result<Box<SharedAuditFn>, Box<dyn Error>> {
    let log = Arc::new(open_file_log(&dir.join(name))?);
    Ok(Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS)))
}


pub fn runtime_of(world: &World) -> Result<Runtime, Box<dyn Error>> {
    let baseline = load_service_settings(&world.service_file)?;
    let files = key_files_of(&baseline);
    let service = Arc::new(open_service_engine(
        world.service_file.clone(),
        baseline,
        file_audit(world.dir.path(), "service-audit.log")?,
    )?);
    let rights = Arc::new(open_rights_engine(
        world.rights_file.clone(),
        file_audit(world.dir.path(), "rights-audit.log")?,
        engine_context(&world.rights_file, "rights"),
    )?);
    let keys = Arc::new(open_keys_engine(
        Box::new(move || Ok(files.clone())),
        file_audit(world.dir.path(), "keys-audit.log")?,
        engine_context(&world.service_file, "keys"),
    )?);
    Ok(Runtime {
        service: Some(service),
        rights: Some(rights),
        keys: Some(keys),
        admission: default_admission(VERIFY_PERMITS),
        counts: Mutex::new(BTreeMap::new()),
        clock: now,
        random: os_random,
        codes: Mutex::new(BTreeMap::new()),
    })
}


pub fn now() -> u64 {
    NOW
}


pub fn session_keys_of(world: &World) -> Result<SessionKeys, Box<dyn Error>> {
    let baseline = load_service_settings(&world.service_file)?;
    Ok(forward_auth::keyfile::load_session_keys(&key_files_of(&baseline))?)
}


pub fn cookie_for(world: &World, subject: &str, groups: &[&str], host: &str, minted_at: u64) -> Result<String, Box<dyn Error>> {
    let member_of = names(groups);
    let request = MintRequest {
        subject,
        groups: &member_of,
        host,
        sign_in_end: None,
    };
    Ok(mint_cookie(
        &session_keys_of(world)?,
        &SessionSettings { session_seconds: LIFETIME },
        &request,
        &move || minted_at,
        os_random,
    )?
    .value)
}
