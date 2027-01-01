#![cfg(target_os = "linux")]

use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use waf::apply::{load_trusted_routes, staged_json};
use waf::error::{DeliverError, WafError};
use waf::limits::{CA_FILE_OUTSIDE, CERTIFICATE_OUTSIDE, FRONT_KEY_PLACEHOLDER, KEY_OUTSIDE, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS};
use waf::model::{Applied, ApplySettings, Budget, CrowdsecInstance, HostRules};
use waf::render::render_text_in;
use waf::validate::in_directory;


const CA_PEM: &str = "tests/fixtures/ca.pem";


const RSA_CERTIFICATE: &str = "tests/fixtures/front_rsa.pem";


const RSA_KEY: &str = "tests/fixtures/front_rsa.key";


const NOW_OK: i64 = 1_893_456_000;


const PRIVATE: u32 = 0o600;


const READABLE: u32 = 0o644;


fn now_ok() -> i64 {
    NOW_OK
}


fn budget() -> Budget {
    Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    }
}


fn directory() -> Result<tempfile::TempDir, Box<dyn Error>> {
    Ok(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?)
}


fn routes_with_ca(ca_file: &str) -> String {
    json!({"routes": [
        {"hosts": ["a.test"], "backends": ["10.0.0.1:9443"], "upstream_tls": {"ca_file": ca_file, "server_name": "backend.internal"}},
        {"hosts": ["plain.test"], "backends": ["10.0.0.2:9000"]}
    ]})
    .to_string()
}


fn reasons(text: &str, directory: Option<&Path>) -> Result<Vec<&'static str>, Box<dyn Error>> {
    let rendered = render_text_in(text, &budget(), now_ok, directory)?;
    Ok(rendered.refused.iter().map(|refusal| refusal.reason).collect())
}


#[test]
fn a_backend_ca_must_sit_directly_in_the_routes_directory() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let elsewhere = directory()?;
    let inside = routes_dir.path().join("backend-ca.pem");
    let outside = elsewhere.path().join("backend-ca.pem");
    let nested = routes_dir.path().join("nested");
    fs::create_dir(&nested)?;
    let deeper = nested.join("backend-ca.pem");
    [&inside, &outside, &deeper]
        .iter()
        .try_for_each(|path| fs::copy(CA_PEM, path).map(|_| ()))?;
    let text = |path: &Path| routes_with_ca(&path.to_string_lossy());
    assert!(reasons(&text(&inside), Some(routes_dir.path()))?.is_empty());
    assert_eq!(reasons(&text(&outside), Some(routes_dir.path()))?, vec![CA_FILE_OUTSIDE]);
    assert_eq!(reasons(&text(&deeper), Some(routes_dir.path()))?, vec![CA_FILE_OUTSIDE]);
    assert!(reasons(&text(&outside), None)?.is_empty());
    Ok(())
}


#[test]
fn the_refusal_text_never_holds_the_path() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let elsewhere = directory()?;
    let outside = elsewhere.path().join("backend-ca.pem");
    fs::copy(CA_PEM, &outside)?;
    let listed = reasons(&routes_with_ca(&outside.to_string_lossy()), Some(routes_dir.path()))?;
    assert_eq!(listed.len(), 1);
    assert!(listed.iter().all(|text| !text.contains(&*elsewhere.path().to_string_lossy())));
    Ok(())
}


fn front_routes(certificate: &Path, key: &Path) -> String {
    format!(
        "tls:\n  issuer: file\n  certificate_file: {}\n  key_file: {}\nroutes:\n  - hosts: [rsa.example.test]\n    backends: [\"127.0.0.1:9001\"]\n",
        certificate.display(),
        key.display()
    )
}


fn front_files(root: &Path) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let certificate = root.join("front.crt");
    let key = root.join("front.key");
    fs::write(&certificate, fs::read_to_string(RSA_CERTIFICATE)?)?;
    fs::write(&key, fs::read_to_string(RSA_KEY)?)?;
    fs::set_permissions(&certificate, fs::Permissions::from_mode(READABLE))?;
    fs::set_permissions(&key, fs::Permissions::from_mode(PRIVATE))?;
    Ok((certificate, key))
}


fn bad_tls(text: &str, directory: Option<&Path>) -> Result<Option<&'static str>, Box<dyn Error>> {
    Ok(match render_text_in(text, &budget(), now_ok, directory) {
        Err(WafError::BadTls(reason)) => Some(reason),
        Err(other) => Err(other)?,
        Ok(_) => None,
    })
}


#[test]
fn the_front_pair_must_sit_directly_in_the_routes_directory() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let elsewhere = directory()?;
    let (inside_certificate, inside_key) = front_files(routes_dir.path())?;
    let (outside_certificate, outside_key) = front_files(elsewhere.path())?;
    let here = Some(routes_dir.path());
    assert_eq!(bad_tls(&front_routes(&inside_certificate, &inside_key), here)?, None);
    assert_eq!(
        bad_tls(&front_routes(&outside_certificate, &inside_key), here)?,
        Some(CERTIFICATE_OUTSIDE)
    );
    assert_eq!(bad_tls(&front_routes(&inside_certificate, &outside_key), here)?, Some(KEY_OUTSIDE));
    assert_eq!(bad_tls(&front_routes(&outside_certificate, &outside_key), None)?, None);
    Ok(())
}


#[test]
fn the_file_issuer_renders_no_local_ca() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let (certificate, key) = front_files(routes_dir.path())?;
    let file = render_text_in(&front_routes(&certificate, &key), &budget(), now_ok, None)?;
    assert!(serde_json::to_value(&file.config)?.pointer("/apps/pki").is_none());
    let internal = render_text_in("tls:\n  issuer: internal\nroutes: []\n", &budget(), now_ok, None)?;
    assert!(serde_json::to_value(&internal.config)?.pointer("/apps/pki").is_some());
    Ok(())
}


#[test]
fn in_directory_compares_the_parent_by_components() -> Result<(), Box<dyn Error>> {
    assert!(in_directory("/a/b/f", Some(Path::new("/a/b"))));
    assert!(in_directory("/a//b/f", Some(Path::new("/a/b"))));
    assert!(!in_directory("/a/b/c/f", Some(Path::new("/a/b"))));
    assert!(!in_directory("/a/f", Some(Path::new("/a/b"))));
    assert!(in_directory("/anywhere/f", None));
    Ok(())
}


fn applied_with(json_text: &str, key: Option<&str>) -> Applied {
    Applied {
        id: "ostyr-test".to_owned(),
        epoch: 0,
        settings: ApplySettings {
            routes_file: "/r/routes.yaml".to_owned(),
            out_dir: "/r/out".to_owned(),
            retired_caddy_program: false,
            admin_socket: "/r/sock".to_owned(),
            deadline_seconds: 1,
            recheck_seconds: waf::limits::DEFAULT_RECHECK_SECONDS,
            audit_file: None,
            front_directory: None,
            refused_hosts: Vec::new(),
            open_hosts: None,
            crowdsec_instance: CrowdsecInstance::Platform,
        },
        program: "/usr/bin/caddy".into(),
        json: json_text.to_owned(),
        ca_root: None,
        front_key: key.map(SecretString::from),
        refused: Vec::new(),
    }
}


#[test]
fn the_key_goes_to_its_slot_even_when_an_earlier_field_holds_the_placeholder_text() -> Result<(), Box<dyn Error>> {
    let quoted = format!("\"{FRONT_KEY_PLACEHOLDER}\"");
    let document = json!({
        "apps": {
            "http": {"host": FRONT_KEY_PLACEHOLDER, "path": quoted},
            "tls": {"certificates": {"load_pem": [{"certificate": "c", "key": FRONT_KEY_PLACEHOLDER}]}}
        }
    });
    let applied = applied_with(&serde_json::to_string_pretty(&document)?, Some("SECRET-KEY"));
    let staged: Value = serde_json::from_str(staged_json(&applied)?.expose_secret())?;
    assert_eq!(staged.pointer("/apps/tls/certificates/load_pem/0/key"), Some(&json!("SECRET-KEY")));
    assert_eq!(staged.pointer("/apps/http/host"), Some(&json!(FRONT_KEY_PLACEHOLDER)));
    assert_eq!(staged.pointer("/apps/http/path"), Some(&json!(quoted)));
    Ok(())
}


#[test]
fn a_document_without_the_key_slot_or_not_json_is_never_staged() -> Result<(), Box<dyn Error>> {
    let no_slot = applied_with("{\"apps\": {}}", Some("SECRET-KEY"));
    assert!(matches!(staged_json(&no_slot), Err(DeliverError::Stage)));
    let broken = applied_with("not json", Some("SECRET-KEY"));
    assert!(matches!(staged_json(&broken), Err(DeliverError::Stage)));
    let plain = applied_with("not json", None);
    assert_eq!(staged_json(&plain)?.expose_secret(), "not json");
    Ok(())
}


#[test]
fn a_placeholder_text_in_any_route_field_refuses_the_route_alone() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let ca = routes_dir.path().join("backend-ca.pem");
    fs::copy(CA_PEM, &ca)?;
    let ca_text = ca.to_string_lossy().into_owned();
    let secured =
        |name: &str, file: &str| json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9443"], "upstream_tls": {"ca_file": file, "server_name": name}});
    let fields = [
        json!({"hosts": [FRONT_KEY_PLACEHOLDER], "backends": ["10.0.0.1:9443"]}),
        json!({"hosts": ["a.test"], "paths": [FRONT_KEY_PLACEHOLDER], "backends": ["10.0.0.1:9443"]}),
        json!({"hosts": ["a.test"], "backends": [FRONT_KEY_PLACEHOLDER]}),
        json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9443"], "health": {"path": FRONT_KEY_PLACEHOLDER}}),
        secured(FRONT_KEY_PLACEHOLDER, &ca_text),
        secured("x.test", FRONT_KEY_PLACEHOLDER),
    ];
    fields.iter().try_for_each(|route| -> Result<(), Box<dyn Error>> {
        let text = json!({"routes": [route]}).to_string();
        let rendered = render_text_in(&text, &budget(), now_ok, Some(routes_dir.path()))?;
        assert_eq!(rendered.refused.len(), 1);
        assert!(!serde_json::to_string(&rendered.config)?.contains(FRONT_KEY_PLACEHOLDER));
        Ok(())
    })
}


#[test]
fn the_routes_file_loader_demands_the_files_in_its_own_directory() -> Result<(), Box<dyn Error>> {
    let routes_dir = directory()?;
    let elsewhere = directory()?;
    let inside = routes_dir.path().join("backend-ca.pem");
    let outside = elsewhere.path().join("backend-ca.pem");
    fs::copy(CA_PEM, &inside)?;
    fs::copy(CA_PEM, &outside)?;
    let routes = routes_dir.path().join("routes.yaml");
    fs::write(&routes, routes_with_ca(&inside.to_string_lossy()))?;
    assert!(load_trusted_routes(&routes, None, HostRules::default())?.refused.is_empty());
    fs::write(&routes, routes_with_ca(&outside.to_string_lossy()))?;
    assert_eq!(load_trusted_routes(&routes, None, HostRules::default())?.refused.len(), 1);
    Ok(())
}
