use crate::fixture::{secret, service_text, world, World};
use crate::types::TestResult;
use forward_auth::login_config::{
    auth_host_of, build_login, files_of, keep_previous, login_loaded, login_loader, login_state, one_origin, origin_of, passkey_with_organisation,
    unloaded_login, LoginConfig,
};
use forward_auth::service_settings::{load_service_settings, ServiceSettings};
use std::fs;
use std::sync::Arc;


pub const OIDC: &str = "issuer: https://idp.example\nclient_id: fa-client\nclient_secret: vault://kv/fa\n\
redirect_url: https://auth.example.org/login/callback\ngroups_claim: urn:zitadel:iam:org:project:roles\n\
organisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map: {}\n";


pub const ZITADEL: &str = "base_url: https://idp.example\nlogin_base_uri: https://login.example/login\norganisation_id: \"123\"\ntenant: acme\n\
login_domain: acme.example\nlogin_client_token_file: /run/secrets/login-client\ndecoy_user: decoy\nrp_id: auth.example.org\n\
rp_origin: https://auth.example.org\n";


pub fn with_login(world: &World, oidc: &str, zitadel: &str) -> Result<ServiceSettings, Box<dyn std::error::Error>> {
    let dir = world.dir.path();
    fs::write(dir.join("oidc.yaml"), oidc)?;
    fs::write(dir.join("zitadel.yaml"), zitadel)?;
    secret(&dir.join("oidc.secret"), b"the-secret\n")?;
    let text = format!(
        "{}oidc_file: {}\noidc_secret_file: {}\nzitadel_file: {}\n",
        service_text(dir),
        dir.join("oidc.yaml").display(),
        dir.join("oidc.secret").display(),
        dir.join("zitadel.yaml").display()
    );
    fs::write(&world.service_file, text)?;
    Ok(load_service_settings(&world.service_file)?)
}


pub fn refusal(settings: &ServiceSettings) -> Result<String, Box<dyn std::error::Error>> {
    Ok(build_login(settings).err().ok_or("the files were accepted")?.to_string())
}


#[test]
fn good_files_build_a_runtime_for_the_auth_host() -> TestResult {
    let world = world()?;
    let settings = with_login(&world, OIDC, ZITADEL)?;
    let built = build_login(&settings)?;
    assert_eq!(built.auth_host, "auth.example.org");
    assert!(login_loaded(&built));
    let runtime = built.runtime.as_ref().ok_or("no runtime")?;
    assert!(passkey_with_organisation(runtime) && one_origin(&settings.login_url, runtime));
    assert!(!one_origin("https://other.example.org/login", runtime));
    assert!(!one_origin("not a url", runtime));
    let state = login_state(&built);
    assert_eq!(state.get("auth_host").map(String::as_str), Some("auth.example.org"));
    assert_eq!(state.get("oidc_fingerprint"), Some(&runtime.fingerprint));
    assert!(!login_loaded(&unloaded_login()));
    assert_eq!(login_state(&unloaded_login()).get("oidc_fingerprint").map(String::as_str), Some(""));
    Ok(())
}


#[test]
fn every_refusal_is_a_fixed_reason() -> TestResult {
    let world = world()?;
    let settings = with_login(&world, OIDC, ZITADEL)?;
    let bare = ServiceSettings {
        oidc_file: None,
        ..settings.clone()
    };
    assert!(files_of(&bare).is_err() && refusal(&bare)?.contains("not configured"));
    let port = ServiceSettings {
        login_url: "https://auth.example.org:8443/login".to_owned(),
        ..settings.clone()
    };
    assert!(refusal(&port)?.contains("no port"));
    let other = with_login(&world, &OIDC.replace("auth.example.org", "other.example.org"), ZITADEL)?;
    assert!(refusal(&other)?.contains("one origin"));
    let rp = with_login(
        &world,
        OIDC,
        &ZITADEL.replace("rp_origin: https://auth.example.org", "rp_origin: https://other.example.org"),
    )?;
    assert!(refusal(&rp)?.contains("refused"));
    let no_organisation = with_login(&world, &OIDC.replace("organisation_id: \"123\"\n", ""), ZITADEL)?;
    assert!(refusal(&no_organisation).is_ok());
    let garbage = with_login(&world, "issuer: [", ZITADEL)?;
    let reason = refusal(&garbage)?;
    assert!(reason.contains("refused") && !reason.contains("issuer"));
    let password = with_login(
        &world,
        OIDC,
        &ZITADEL.replace("rp_id: auth.example.org\nrp_origin: https://auth.example.org\n", ""),
    )?;
    assert!(refusal(&password)?.contains("passkey"));
    let amr = with_login(&world, &OIDC.replace("mfa_amr: [mfa]", "mfa_amr: [pwd, otp]"), ZITADEL)?;
    assert!(refusal(&amr)?.contains("passkey mode"));
    Ok(())
}


#[test]
fn an_unchanged_digest_keeps_the_runtime_and_a_changed_one_replaces_it() -> TestResult {
    let world = world()?;
    let settings = with_login(&world, OIDC, ZITADEL)?;
    let mut held = None;
    let first = keep_previous(&mut held, build_login(&settings)?);
    let second = keep_previous(&mut held, build_login(&settings)?);
    assert!(Arc::ptr_eq(first.runtime.as_ref().ok_or("none")?, second.runtime.as_ref().ok_or("none")?));
    secret(&world.dir.path().join("oidc.secret"), b"another-secret\n")?;
    let third = keep_previous(&mut held, build_login(&settings)?);
    assert!(!Arc::ptr_eq(first.runtime.as_ref().ok_or("none")?, third.runtime.as_ref().ok_or("none")?));
    let none = keep_previous(&mut held, unloaded_login());
    assert!(none.runtime.is_none());
    Ok(())
}


#[test]
fn the_loader_reads_the_service_file_on_every_call() -> TestResult {
    let world = world()?;
    with_login(&world, OIDC, ZITADEL)?;
    let loader = login_loader(world.service_file.clone());
    let first: LoginConfig = loader()?;
    let again = loader()?;
    assert!(Arc::ptr_eq(first.runtime.as_ref().ok_or("none")?, again.runtime.as_ref().ok_or("none")?));
    fs::write(&world.service_file, service_text(world.dir.path()))?;
    assert!(loader().is_err());
    assert_eq!(auth_host_of("https://Auth.Example.org/login").as_deref(), Some("auth.example.org"));
    assert_eq!(auth_host_of("http://auth.example.org/login"), None);
    assert_eq!(auth_host_of("nonsense"), None);
    assert_eq!(origin_of("nonsense"), None);
    Ok(())
}


#[test]
fn the_origin_and_mode_checks_each_name_their_own_failure() -> TestResult {
    let world = world()?;
    let settings = with_login(&world, OIDC, ZITADEL)?;
    let built = build_login(&settings)?;
    let mut runtime = Arc::try_unwrap(built.runtime.ok_or("none")?).map_err(|_| "shared")?;
    assert!(one_origin(&settings.login_url, &runtime));
    runtime
        .zitadel
        .iter_mut()
        .for_each(|zitadel| zitadel.rp_origin = Some("https://other.example.org".to_owned()));
    assert!(!one_origin(&settings.login_url, &runtime));
    runtime.zitadel.iter_mut().for_each(|zitadel| zitadel.rp_origin = None);
    assert!(!one_origin(&settings.login_url, &runtime));
    assert!(passkey_with_organisation(&runtime));
    runtime
        .zitadel
        .iter_mut()
        .for_each(|zitadel| zitadel.mode = core_api::zitadel_login::LoginMode::Password);
    assert!(!passkey_with_organisation(&runtime));
    runtime.zitadel = None;
    assert!(!passkey_with_organisation(&runtime));
    runtime.config.organisation_id = None;
    assert!(!passkey_with_organisation(&runtime));
    Ok(())
}
