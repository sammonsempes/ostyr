//! Live proof driver: one login through the Zitadel session API and the code exchange; `PROOF_USER`, `PROOF_PASSWORD`, `PROOF_CODE` in the environment.

use core_api::model::OidcFiles;
use core_api::oidc::{fetch, load_oidc, oidc_context};
use core_api::zitadel_login::{open_auth_request, zitadel_login, Credentials};
use core_auth::oidc::take_pending;
use core_auth::random::os_random;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use secrecy::SecretString;
use std::env;
use std::error::Error;
use std::io::{stdout, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use time::OffsetDateTime;


const SOURCE: &str = "198.51.100.7";


fn variable(name: &str) -> Result<String, Box<dyn Error>> {
    Ok(env::var(name)?)
}


fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [config, secret_file, ca_file, zitadel] = arguments.as_slice() else {
        Err("usage: zitadel_proof <oidc.yaml> <oidc secret file> <oidc ca pem> <zitadel.yaml>")?
    };
    let files = OidcFiles {
        config: PathBuf::from(config),
        ca_file: Some(PathBuf::from(ca_file)),
        secret_file: PathBuf::from(secret_file),
        zitadel_login: Some(PathBuf::from(zitadel)),
    };
    let runtime = load_oidc(&files, &builtin_catalog())?;
    let provider = runtime.zitadel.as_ref().ok_or("no zitadel_login runtime")?;
    let password = SecretString::from(variable("PROOF_PASSWORD")?);
    let code = SecretString::from(variable("PROOF_CODE")?);
    let username = variable("PROOF_USER")?;
    let credentials = Credentials {
        username: &username,
        password: &password,
        code: &code,
    };
    let context = oidc_context(&runtime);
    let mut pending = PendingMap::new();
    let started = OffsetDateTime::now_utc();
    let outcome = open_auth_request(provider, &context, &mut pending, started, (os_random, SOURCE))
        .and_then(|request| zitadel_login(provider, &runtime.config, &request, &credentials, (started, SOURCE)));
    let mut out = stdout();
    match outcome {
        Ok(granted) => {
            let callback = &granted.callback;
            let login = take_pending(&mut pending, &callback.state, OffsetDateTime::now_utc()).map_err(|denial| format!("pending: {denial:?}"))?;
            let identity = fetch(&runtime, login, &callback.code).map_err(|denial| format!("exchange: {denial:?}"))?;
            writeln!(out, "outcome=ok subject={} amr={:?}", identity.subject, identity.amr)?;
            drop(granted);
        }
        Err(error) => writeln!(out, "outcome={error:?}")?,
    }
    writeln!(out, "delete_failures={}", provider.delete_failures.load(Ordering::SeqCst))?;
    Ok(())
}
