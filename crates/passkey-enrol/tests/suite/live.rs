use crate::settings::shipped_in;
use crate::support::{count_of, drain, pg_file, pg_text, write_secret};
use crate::types::{Answer, Log};
use crate::zitadel::{claim_of, http_of, locked};
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log};
use core_audit::model::{NewEntry, Outcome};
use core_config::reload::{current_config, reload, reload_entry, ReloadEngine, ReloadOutcome, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_pg::settings::open_settings;
use passkey_enrol::error::ZitadelFault;
use passkey_enrol::limits::ENROL_DB_PERMITS;
use passkey_enrol::registry::{new_admission, Registry};
use passkey_enrol::serve::{
    keep_reloading, keep_signals, migrate_store, module_audit, pg_context, real_http, snapshot_target, startup_reload, take_snapshot, Runtime,
};
use passkey_enrol::settings::{load_enrol_settings, open_enrol_engine, EnrolSettings};
use passkey_enrol::zitadel::{get_user, ENROL_CALL_LIMITS};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Mode, Reply};
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::tempdir;


const WAIT: Duration = Duration::from_secs(60);


const USER: &str = "280000000000000001";


const OWNER_ONLY_NOT: u32 = 0o644;


const UNUSED_PORT: u16 = 5432;


const CALLS: usize = 2;


pub struct Rig {
    pub dir: PathBuf,
    pub enrol_file: PathBuf,
    pub pg_file: PathBuf,
    pub engine: Arc<ReloadEngine<EnrolSettings>>,
    pub entries: Receiver<NewEntry>,
}


/// An audit function that appends to a real log, then reports each entry on a channel (the event the tests wait on).
pub fn recording_audit(dir: &Path, name: &str) -> Result<(Box<SharedAuditFn>, Receiver<NewEntry>), Box<dyn Error>> {
    let log = Arc::new(open_file_log(&dir.join(format!("{name}.log")))?);
    let (raw_sender, receiver) = channel();
    let sender = Mutex::new(raw_sender);
    let audit: Box<SharedAuditFn> = Box::new(move |entry| {
        let result = append_declared(&log, entry.clone(), &RELOAD_DECLARED_KEYS);
        locked(&sender)
            .send(entry)
            .map_err(|_| AuditError::Io(std::io::Error::other("no receiver")))?;
        result
    });
    Ok((audit, receiver))
}


pub fn rig(dir: &Path) -> Result<Rig, Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let pg = pg_file(dir, UNUSED_PORT, &pki.ca_pem)?;
    let enrol_file = dir.join("enrol.yaml");
    let text = shipped_in(dir)?.replace("/etc/ostyr-passkey-enrol/pg.yaml", &pg.display().to_string());
    fs::write(&enrol_file, text)?;
    let baseline = load_enrol_settings(&enrol_file)?;
    let (audit, entries) = recording_audit(dir, "enrol-audit")?;
    let engine = Arc::new(open_enrol_engine(enrol_file.clone(), baseline, audit)?);
    Ok(Rig {
        dir: dir.to_path_buf(),
        enrol_file,
        pg_file: pg,
        engine,
        entries,
    })
}


fn rewrite(file: &Path, from: &str, to: &str) -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(file)?;
    assert!(text.contains(from), "{from}");
    Ok(fs::write(file, text.replace(from, to))?)
}


/// Replaces the file in one rename: the SIGHUP of `sighup_reloads_through_keep_signals` reaches every engine of the process and must never read a half-written file.
fn replace_atomically(file: &Path, from: &str, to: &str) -> Result<(), Box<dyn Error>> {
    let text = fs::read_to_string(file)?;
    assert!(text.contains(from), "{from}");
    let next = file.with_extension("next");
    fs::write(&next, text.replace(from, to))?;
    Ok(fs::rename(&next, file)?)
}


fn refused_reason(outcome: ReloadOutcome) -> Result<String, Box<dyn Error>> {
    match outcome {
        ReloadOutcome::Refused { reason } => Ok(reason),
        other => Err(format!("not refused: {other:?}").into()),
    }
}


/// Taking the reload gate returns only once the reload that sent the entry has ended.
fn settled(engine: &ReloadEngine<EnrolSettings>) {
    drop(locked(&engine.gate));
}


fn hangup() -> Result<(), Box<dyn Error>> {
    let status = Command::new("kill").arg("-HUP").arg(std::process::id().to_string()).status()?;
    assert!(status.success());
    Ok(())
}


#[test]
fn a_reload_applies_a_changed_setting_and_audits_it() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    assert_eq!(reload(&rig.engine), ReloadOutcome::Unchanged);
    rewrite(&rig.enrol_file, "rp_name: Ostyr", "rp_name: Ostyr Two")?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&rig.engine).rp_name, "Ostyr Two");
    let entry = rig.entries.recv_timeout(WAIT)?;
    assert_eq!(entry.action, "config.reload");
    assert_eq!(entry.target, rig.enrol_file.display().to_string());
    Ok(())
}


#[test]
fn a_changed_pg_settings_or_ca_file_is_refused_and_the_old_settings_stay() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    let before = current_config(&rig.engine);
    let moved = rig.dir.join("other-pg.yaml");
    fs::copy(&rig.pg_file, &moved)?;
    let original = rig.pg_file.display().to_string();
    rewrite(&rig.enrol_file, &original, &moved.display().to_string())?;
    let reason = refused_reason(reload(&rig.engine))?;
    assert!(reason.contains("pg_settings and ca_file are read at start only"), "{reason}");
    assert_eq!(*current_config(&rig.engine), *before);
    rewrite(&rig.enrol_file, &moved.display().to_string(), &original)?;
    rewrite(&rig.enrol_file, "zitadel-ca.pem", "other-ca.pem")?;
    assert!(refused_reason(reload(&rig.engine))?.contains("read at start only"));
    rewrite(&rig.enrol_file, "ca_file: /etc/ostyr-passkey-enrol/other-ca.pem\n", "")?;
    assert!(refused_reason(reload(&rig.engine))?.contains("read at start only"));
    assert_eq!(*current_config(&rig.engine), *before);
    Ok(())
}


#[test]
fn an_invalid_file_or_an_unusable_token_is_refused_and_the_old_settings_stay() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    let before = current_config(&rig.engine);
    rewrite(&rig.enrol_file, "280000000000000002", "280000000000000001")?;
    assert!(refused_reason(reload(&rig.engine))?.contains("share one organisation"));
    rewrite(
        &rig.enrol_file,
        "280000000000000001\"\n  - tenant: globex\n    organisation_id: \"280000000000000001",
        "280000000000000001\"\n  - tenant: globex\n    organisation_id: \"280000000000000002",
    )?;
    fs::set_permissions(rig.dir.join("token"), fs::Permissions::from_mode(OWNER_ONLY_NOT))?;
    assert!(refused_reason(reload(&rig.engine))?.contains("private regular file"));
    assert_eq!(*current_config(&rig.engine), *before);
    Ok(())
}


#[test]
fn the_file_watch_reloads_on_a_change() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    let watching = keep_reloading(&rig.engine, &rig.enrol_file)?;
    replace_atomically(&rig.enrol_file, "rp_name: Ostyr", "rp_name: Watched")?;
    rig.entries.recv_timeout(WAIT)?;
    settled(&rig.engine);
    assert_eq!(current_config(&rig.engine).rp_name, "Watched");
    drop(watching);
    Ok(())
}


#[test]
fn sighup_reloads_through_keep_signals() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    let guard = keep_signals(&rig.engine)?;
    rewrite(&rig.enrol_file, "rp_name: Ostyr", "rp_name: Hup")?;
    hangup()?;
    rig.entries.recv_timeout(WAIT)?;
    settled(&rig.engine);
    assert_eq!(current_config(&rig.engine).rp_name, "Hup");
    drop(guard);
    Ok(())
}


#[test]
fn a_startup_reload_replays_a_change_made_before_the_audit_log_opened() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    rewrite(&rig.enrol_file, "rp_name: Ostyr", "rp_name: Early")?;
    let replay = startup_reload(&rig.engine);
    assert!(matches!(replay(), ReloadOutcome::Applied { .. }));
    assert_eq!(current_config(&rig.engine).rp_name, "Early");
    Ok(())
}


pub fn runtime_for(rig: &Rig, log: &Log) -> Result<Runtime, Box<dyn Error>> {
    let (audit, _entries) = recording_audit(&rig.dir, "pg-audit")?;
    let pg = Arc::new(open_settings(rig.pg_file.clone(), audit, pg_context(&rig.pg_file))?);
    let answer: Answer = Box::new(|| Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)));
    Ok(Runtime {
        enrol: Arc::clone(&rig.engine),
        pg,
        http: http_of(answer, log),
        registry: Registry::default(),
        admission: new_admission(ENROL_DB_PERMITS),
        finish: passkey_enrol::registry::new_finish_admission(passkey_enrol::limits::ENROL_FINISH_MAX),
        selfcheck: passkey_enrol::selfcheck::new_selfcheck(crate::support::fixed_clock),
    })
}


#[test]
fn every_zitadel_path_is_built_from_the_bare_origin_of_one_snapshot() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    rewrite(&rig.enrol_file, "https://zitadel.example.test\n", "https://zitadel.example.test/\n")?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let runtime = runtime_for(&rig, &log)?;
    let snapshot = take_snapshot(&runtime)?;
    assert_eq!(snapshot.origin, "https://zitadel.example.test");
    let target = snapshot_target(&runtime, &snapshot, "acme").ok_or("no target")?;
    assert_eq!(target.organisation_id, "280000000000000001");
    assert_eq!(get_user(&target, &claim_of(USER)).err(), Some(ZitadelFault::Unavailable));
    rewrite(&rig.enrol_file, "https://zitadel.example.test/\n", "https://other.example.test\n")?;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(get_user(&target, &claim_of(USER)).err(), Some(ZitadelFault::Unavailable));
    let seen = locked(&log);
    let uris: Vec<&str> = seen.iter().map(|call| call.uri.as_str()).collect();
    let expected = format!("https://zitadel.example.test/v2/users/{USER}");
    assert_eq!(uris, vec![expected.as_str(); CALLS]);
    assert!(seen.iter().all(|call| call.authorization.as_deref() == Some("Bearer enrol-token")));
    drop(seen);
    let next = take_snapshot(&runtime)?;
    assert_eq!(next.origin, "https://other.example.test");
    assert!(snapshot_target(&runtime, &next, "unlisted").is_none());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_store_migration_runs_for_its_own_namespace_and_a_failure_is_an_error() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let mut quiet = fake::start(Mode::Tls(Arc::clone(&pki.server)), "p", Arc::new(|_sql| Reply::Done)).await?;
    let pg = pg_file(dir.path(), quiet.port, &pki.ca_pem)?;
    let (audit, _entries) = recording_audit(dir.path(), "first")?;
    let engine = open_settings(pg.clone(), audit, pg_context(&pg))?;
    migrate_store(&engine).await?;
    let statements = drain(&mut quiet.statements);
    assert!(count_of(&statements, "'passkey_enrol'") > 0, "{statements:?}");
    assert!(count_of(&statements, "'alerts'") > 0, "{statements:?}");
    let alerts_failing = fake::start(
        Mode::Tls(Arc::clone(&pki.server)),
        "p",
        Arc::new(|sql| {
            if sql.contains("alert_outbox") {
                Reply::Error("XX000")
            } else {
                Reply::Done
            }
        }),
    )
    .await?;
    write_secret(&pg, pg_text(dir.path(), alerts_failing.port, &pki.ca_pem)?.as_bytes())?;
    let (third, _third_entries) = recording_audit(dir.path(), "third")?;
    let alerts_broken = open_settings(pg.clone(), third, pg_context(&pg))?;
    assert!(migrate_store(&alerts_broken).await.is_err());
    let failing = fake::start(
        Mode::Tls(pki.server),
        "p",
        Arc::new(|sql| {
            if sql.contains("passkey_enrolment_codes") {
                Reply::Error("XX000")
            } else {
                Reply::Done
            }
        }),
    )
    .await?;
    write_secret(&pg, pg_text(dir.path(), failing.port, &pki.ca_pem)?.as_bytes())?;
    let (second, _kept) = recording_audit(dir.path(), "second")?;
    let broken = open_settings(pg.clone(), second, pg_context(&pg))?;
    assert!(migrate_store(&broken).await.is_err());
    Ok(())
}


#[test]
fn the_module_audit_refuses_before_the_log_is_open() -> Result<(), Box<dyn Error>> {
    let audit = module_audit(core_api::server::new_listener());
    let context = pg_context(Path::new("/x/pg.yaml"));
    let entry = reload_entry(&context, Outcome::Success, [("result", "applied".to_owned()), ("diff", String::new())]);
    assert!(audit(entry).is_err());
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_real_transport_reports_a_failed_tls_handshake_as_a_transport_error() -> Result<(), Box<dyn Error>> {
    let dir = tempdir()?;
    let rig = rig(dir.path())?;
    let mut settings = (*current_config(&rig.engine)).clone();
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let ca_file = dir.path().join("handshake-ca.pem");
    fs::write(&ca_file, &pki.ca_pem)?;
    settings.ca_file = Some(ca_file);
    let http = real_http(&settings)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let acceptor = tokio::spawn(async move { listener.accept().await.map(|(stream, _)| drop(stream)) });
    let request = openidconnect::http::Request::builder()
        .uri(format!("https://{address}/"))
        .body(Vec::new())?;
    let reply = tokio::task::spawn_blocking(move || http(request, ENROL_CALL_LIMITS)).await?;
    assert!(reply.is_err());
    acceptor.await??;
    Ok(())
}
