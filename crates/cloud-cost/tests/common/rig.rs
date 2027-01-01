use cloud_cost::service::ServiceSettings;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use tempfile::{tempdir, TempDir};


pub const TENANT: &str = "acme";


pub const SOURCE_ID: &str = "main";


pub const BUDGET: &str =
    "budgets:\n  - name: cloud\n    scope: all\n    monthly: 100\n    currency: USD\n    thresholds: [50]\n    daily_change: {factor: 2, min_amount: 0}\n";


pub struct Rig {
    pub dir: TempDir,
}


pub fn at(rig: &Rig, name: &str) -> PathBuf {
    rig.dir.path().join(name)
}


pub fn put(rig: &Rig, name: &str, text: &str) -> Result<(), Box<dyn Error>> {
    Ok(fs::write(at(rig, name), text)?)
}


pub fn source_text(endpoint: &str, id: &str, tenant: &str) -> String {
    format!(
        "  - id: {id}\n    tenant: {tenant}\n    endpoint: {endpoint}\n    region: garage\n    bucket: billing\n    prefix: exports/\n    credentials: {tenant}/s3.key\n"
    )
}


pub fn sources_text(rig: &Rig, sources: &[String], secrets: &str) -> String {
    format!("secrets_dir: {}\nsources:\n{}", at(rig, secrets).display(), sources.concat())
}


pub fn clickhouse_text(rig: &Rig, url: &str, tenant: &str) -> String {
    format!(
        "url: {url}\nuser: ostyr\npassword_file: {}\ndatabase: ostyr\ntable: cloud_cost_daily\ntenant: {tenant}\ntimeout_ms: 2000\n",
        at(rig, "ch.password").display()
    )
}


pub fn settings_of(rig: &Rig, interval: u64) -> ServiceSettings {
    ServiceSettings {
        tenant: TENANT.to_owned(),
        pg_settings: at(rig, "pg.yaml"),
        audit_file: at(rig, "audit.log"),
        sources_file: at(rig, "sources.yaml"),
        budgets_file: at(rig, "budgets.yaml"),
        clickhouse_settings: at(rig, "clickhouse.yaml"),
        interval_seconds: interval,
        heartbeat_file: None,
    }
}


pub fn service_text(settings: &ServiceSettings) -> String {
    let heartbeat = settings
        .heartbeat_file
        .as_ref()
        .map_or_else(String::new, |path| format!("heartbeat_file: {}\n", path.display()));
    format!(
        "tenant: {}\npg_settings: {}\naudit_file: {}\nsources_file: {}\nbudgets_file: {}\nclickhouse_settings: {}\ninterval_seconds: {}\n{heartbeat}",
        settings.tenant,
        settings.pg_settings.display(),
        settings.audit_file.display(),
        settings.sources_file.display(),
        settings.budgets_file.display(),
        settings.clickhouse_settings.display(),
        settings.interval_seconds
    )
}


pub fn rig(endpoint: &str, url: &str, interval: u64) -> Result<Rig, Box<dyn Error>> {
    let rig = Rig { dir: tempdir()? };
    fs::create_dir(at(&rig, "secrets"))?;
    fs::create_dir(at(&rig, "secrets/acme"))?;
    put(
        &rig,
        "sources.yaml",
        &sources_text(&rig, &[source_text(endpoint, SOURCE_ID, TENANT)], "secrets"),
    )?;
    put(&rig, "budgets.yaml", BUDGET)?;
    put(&rig, "clickhouse.yaml", &clickhouse_text(&rig, url, TENANT))?;
    put(&rig, "service.yaml", &service_text(&settings_of(&rig, interval)))?;
    Ok(rig)
}
