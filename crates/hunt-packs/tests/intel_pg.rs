#![cfg(unix)]


mod common;


use common::types::TestResult;
use core_config::load::load_file;
use core_pg::connect::connect;
use core_pg::scope::tenant_scope;
use core_pg::settings::PgSettings;
use hunt_packs::backend::execute;
use hunt_packs::intel_store::DELETE_SQL;
use hunt_packs::store::Param;
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;


const PG_PASSWORD: &str = "p";


const OWNER_ONLY: u32 = 0o600;


const TEXT_ARRAY_OID: i32 = 1009;


const HANG_GUARD: Duration = Duration::from_secs(120);


const DELETED: i64 = 3;


const DRAIN_LIMIT: usize = 200;


const ONE_TEXT_ARRAY: &str = "oid1009:00000001000000000000001900000001000000010000000178";


#[tokio::test(flavor = "multi_thread")]
async fn two_text_arrays_are_bound_as_text_array_parameters_after_the_tenant() -> TestResult {
    let dir = tempdir()?;
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let handler: Handler = Arc::new(|_sql| Reply::Typed {
        parameters: vec![TEXT_OID, TEXT_ARRAY_OID, TEXT_ARRAY_OID],
        columns: vec![INT8_OID],
        rows: vec![vec![int8_cell(DELETED)]],
    });
    let mut served = fake::start(Mode::Tls(pki.server), PG_PASSWORD, handler).await?;
    fs::write(dir.path().join("pg.pass"), PG_PASSWORD)?;
    fs::set_permissions(dir.path().join("pg.pass"), fs::Permissions::from_mode(OWNER_ONLY))?;
    fs::write(dir.path().join("ca.pem"), &pki.ca_pem)?;
    fs::write(
        dir.path().join("pg.yaml"),
        format!(
            "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\n",
            served.port,
            dir.path().join("pg.pass").display(),
            dir.path().join("ca.pem").display()
        ),
    )?;
    let settings = load_file::<PgSettings>(&dir.path().join("pg.yaml"))?;
    let client = connect(&settings).await?;
    let scope = tenant_scope("a")?;
    let params = vec![Param::TextArray(vec!["x".to_owned()]), Param::TextArray(vec!["x".to_owned()])];
    let rows = tokio::time::timeout(HANG_GUARD, execute(&client, scope, DELETE_SQL, params)).await??;
    assert_eq!(rows, vec![DELETED]);
    let seen: Vec<String> = (0..DRAIN_LIMIT).map_while(|_| served.statements.try_recv().ok()).collect();
    let bound = format!("PARAMS a|{ONE_TEXT_ARRAY}|{ONE_TEXT_ARRAY}");
    assert!(seen.contains(&bound), "{seen:?}");
    Ok(())
}
