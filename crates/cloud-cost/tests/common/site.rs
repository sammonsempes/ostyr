use crate::rig_support::{at, put, rig, Rig};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use tokio::runtime::{Builder, Runtime};


pub const PG_PASSWORD: &str = "p";


const SECRET_MODE: u32 = 0o600;


pub const INTERVAL: u64 = 60;


pub struct Site {
    pub _runtime: Runtime,
    pub fake: Fake,
    pub rig: Rig,
}


pub fn handler(refusing: &'static str) -> Handler {
    Arc::new(move |sql| {
        if !refusing.is_empty() && sql.contains(refusing) {
            Reply::Error("refused")
        } else if sql.contains("cloud_cost_sync_seen") {
            Reply::Rows(vec![vec!["exports/jan.csv".to_owned(), "1".to_owned()]])
        } else if sql.contains("jsonb_to_recordset($2") {
            Reply::Rows(vec![vec!["1".to_owned()]])
        } else {
            Reply::Done
        }
    })
}


pub fn write_secret(path: &Path, text: &str) -> Result<(), Box<dyn Error>> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(SECRET_MODE))?;
    Ok(())
}


pub fn site(refusing: &'static str) -> Result<Site, Box<dyn Error>> {
    site_with(handler(refusing))
}


pub fn site_with(answer: Handler) -> Result<Site, Box<dyn Error>> {
    let runtime = Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = runtime.block_on(fake::start(Mode::Tls(pki.server), PG_PASSWORD, answer))?;
    let rig = rig("http://127.0.0.1:9", "http://127.0.0.1:9", INTERVAL)?;
    write_secret(&at(&rig, "pg.pass"), PG_PASSWORD)?;
    write_secret(&at(&rig, "secrets/acme/s3.key"), "access\nsecret\n")?;
    fs::write(at(&rig, "ca.pem"), &pki.ca_pem)?;
    put(&rig, "pg.yaml", &pg_text(&rig, fake.port))?;
    Ok(Site {
        _runtime: runtime,
        fake,
        rig,
    })
}


pub fn pg_text(rig: &Rig, port: u16) -> String {
    format!(
        "host: 127.0.0.1\nport: {port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
        at(rig, "pg.pass").display(),
        at(rig, "ca.pem").display()
    )
}


pub fn statements(site: &mut Site) -> Vec<String> {
    std::iter::from_fn(|| site.fake.statements.try_recv().ok()).collect()
}


pub fn count(all: &[String], needle: &str) -> usize {
    all.iter().filter(|text| text.contains(needle)).count()
}
