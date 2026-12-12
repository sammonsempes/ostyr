use crate::fake::{install_script, scratch};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, Fake, Mode, Reply};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::error::Error;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;


pub const TENANT: &str = "lab";


pub const INTERVAL: u64 = 3_600;


pub const DEADLINE: u64 = 600;


pub const STATEMENT: u64 = 120;


pub const FILE_MODE: u32 = 0o644;


pub const OWNER_ONLY: u32 = 0o600;


pub const DIRECTORY_MODE: u32 = 0o700;


pub const PG_PASSWORD: &str = "p";


/// Every path of one service installation, written under a private scratch directory.
pub struct Site {
    pub dir: TempDir,
    pub settings: PathBuf,
    pub declarations: PathBuf,
    pub audit: PathBuf,
    pub secrets: PathBuf,
    pub work: PathBuf,
    pub pg: PathBuf,
    pub program: PathBuf,
    pub ran: PathBuf,
}


/// Answers the run replace with one stored row and everything else (migrations, reads) with no rows.
pub fn storing() -> Handler {
    Arc::new(|sql| {
        if sql.contains("FROM posture_replace_run(") {
            Reply::Rows(vec![["stored", "0", "0"].map(str::to_owned).to_vec()])
        } else {
            Reply::Done
        }
    })
}


pub async fn fake_pg() -> Result<(Fake, String), Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), PG_PASSWORD, storing()).await?;
    Ok((fake, pki.ca_pem))
}


pub fn declarations_text(tenant: &str, names: &[&str]) -> String {
    let entries = names
        .iter()
        .map(|name| format!("  - name: \"{name}\"\n    kubeconfig_file: \"{name}.yaml\"\n    context: \"ctx-{name}\"\n"))
        .collect::<String>();
    format!("tenant: {tenant}\nclusters:\n{entries}")
}


pub fn settings_text(site: &Site, interval: u64) -> String {
    format!(
        "tenant: {TENANT}\npg_settings: {}\naudit_file: {}\nsecrets_directory: {}\nwork_directory: {}\ndeclarations_file: {}\n\
         interval_seconds: {interval}\ndeadline_seconds: {DEADLINE}\nstatement_deadline_seconds: {STATEMENT}\n",
        site.pg.display(),
        site.audit.display(),
        site.secrets.display(),
        site.work.display(),
        site.declarations.display(),
    )
}


pub fn put_file(path: &std::path::Path, text: &str) -> Result<(), Box<dyn Error>> {
    std::fs::write(path, text)?;
    std::fs::set_permissions(path, Permissions::from_mode(FILE_MODE))?;
    Ok(())
}


pub fn write_site(pg_port: u16, ca_pem: &str) -> Result<Site, Box<dyn Error>> {
    let dir = scratch()?;
    let root = dir.path().to_path_buf();
    let ran = root.join("ran");
    let program = install_script(&root, "prowler", &format!("touch {}", ran.display()))?;
    let site = Site {
        settings: root.join("posture.yaml"),
        declarations: root.join("clusters.yaml"),
        audit: root.join("audit.log"),
        secrets: root.join("secrets"),
        work: root.join("work"),
        pg: root.join("pg.yaml"),
        program,
        ran,
        dir,
    };
    std::fs::create_dir_all(site.secrets.join(TENANT))?;
    std::fs::create_dir_all(&site.work)?;
    std::fs::set_permissions(&site.work, Permissions::from_mode(DIRECTORY_MODE))?;
    std::fs::write(root.join("pg.pass"), PG_PASSWORD)?;
    std::fs::set_permissions(root.join("pg.pass"), Permissions::from_mode(OWNER_ONLY))?;
    std::fs::write(root.join("ca.pem"), ca_pem)?;
    put_file(
        &site.pg,
        &format!(
            "host: 127.0.0.1\nport: {pg_port}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            root.join("pg.pass").display(),
            root.join("ca.pem").display()
        ),
    )?;
    put_file(&site.declarations, &declarations_text(TENANT, &["a", "b"]))?;
    put_file(&site.settings, &settings_text(&site, INTERVAL))?;
    Ok(site)
}
