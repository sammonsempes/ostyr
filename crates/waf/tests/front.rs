#![cfg(target_os = "linux")]

use core_audit::log::{append, open_file_log};
use core_audit::tenant::PLATFORM_TENANT;
use core_config::reload::{reload, ReloadContext, ReloadOutcome};
use rcgen::string::Ia5String;
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CustomExtension, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    SanType, SignatureAlgorithm, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};
use rustix::fs::{mknodat, FileType, Mode, CWD};
use secrecy::ExposeSecret;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use waf::apply::{applied_state, deliver, open_apply_with_program, render_applied, staged_json};
use waf::error::WafError;
use waf::front::{
    BAD_CHAIN, BAD_EXTENSIONS, BAD_KEY, EXPIRED, KEY_MISMATCH, KEY_MODE, KEY_UNTRUSTED, NOT_A_LEAF, NOT_FOR_SERVERS, NOT_YET_VALID,
    TOO_MANY_CERTIFICATES,
};
use waf::limits::{FRONT_KEY_PLACEHOLDER, MAX_KEY_BYTES, MAX_RENDERED_BYTES, MAX_RENDERED_UPSTREAMS};
use waf::model::{ApplySettings, Budget, CommandStatus, CrowdsecInstance, Issuer as ModelIssuer, RawIssuer, RawTls, Rendered};
use waf::render::render_text_at;
use waf::tls::{check_tls, check_tls_at, FILE_FIELDS, FILE_FIELDS_MISSING, HOST_NOT_COVERED, NOT_FILE_ISSUER};


const NOW_OK: i64 = 1_893_456_000;


const NOW_BEFORE: i64 = 1_262_304_000;


const NOW_AFTER: i64 = 7_258_118_400;


const FROM_YEAR: i32 = 2020;


const TO_YEAR: i32 = 2100;


/// A year after the injected clock.
const FUTURE_FROM_YEAR: i32 = 2040;


const EXPIRED_FROM_YEAR: i32 = 2000;


const EXPIRED_TO_YEAR: i32 = 2001;


const PRIVATE: u32 = 0o600;


const GROUP_READABLE: u32 = 0o640;


const WORLD_READABLE: u32 = 0o644;


const OPEN_DIRECTORY: u32 = 0o755;


const MODE_BITS: u32 = 0o777;


const RSA_CERTIFICATE: &str = "tests/fixtures/front_rsa.pem";


const RSA_KEY: &str = "tests/fixtures/front_rsa.key";


const FILE_JSON: &str = "tests/fixtures/tls_file.json";


const WILDCARD: &str = "*.wild.example.test";


const SETTINGS_DEADLINE: u64 = 30;


const BROKEN_CONTENT: [u8; 2] = [0x05, 0x00];


const BASIC_CONSTRAINTS_OID: [u64; 4] = [2, 5, 29, 19];


const KEY_USAGE_OID: [u64; 4] = [2, 5, 29, 15];


const EXTENDED_USAGE_OID: [u64; 4] = [2, 5, 29, 37];


const INVALID_UTF8: [u8; 2] = [0xff, 0xfe];


const GROUP_WRITABLE_DIRECTORY: u32 = 0o775;


const INDEX_TWO_LEVELS_DEEP: usize = 2;


const INDEX_APEX: usize = 3;


const INDEX_OTHER: usize = 4;


const INDEX_SIBLING: usize = 5;


const INDEX_SINGLE_LABEL: usize = 6;


const SOURCE_COUNT: usize = 5;


const STAGED_ARGUMENT: usize = 2;


fn now_ok() -> i64 {
    NOW_OK
}


fn now_before() -> i64 {
    NOW_BEFORE
}


fn now_after() -> i64 {
    NOW_AFTER
}


struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}


struct Spec {
    dns: Vec<&'static str>,
    is_ca: bool,
    broken: Option<&'static [u64]>,
    key_cert_sign: bool,
    client_only: bool,
    algorithm: Option<&'static SignatureAlgorithm>,
    expired: bool,
}


struct Issued {
    certificate: String,
    key: String,
}


fn spec() -> Spec {
    Spec {
        dns: vec!["a.example.test", WILDCARD],
        is_ca: false,
        broken: None,
        key_cert_sign: false,
        client_only: false,
        algorithm: None,
        expired: false,
    }
}


fn ca_params(name: &str) -> Result<CertificateParams, Box<dyn Error>> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = date_time_ymd(FROM_YEAR, 1, 1);
    params.not_after = date_time_ymd(TO_YEAR, 1, 1);
    Ok(params)
}


fn root(name: &str) -> Result<Authority, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let params = ca_params(name)?;
    let certificate = params.self_signed(&key)?;
    Ok(Authority {
        pem: certificate.pem(),
        issuer: Issuer::new(params, key),
    })
}


fn intermediate(parent: &Authority, name: &str) -> Result<Authority, Box<dyn Error>> {
    let key = KeyPair::generate()?;
    let params = ca_params(name)?;
    let certificate = params.signed_by(&key, &parent.issuer)?;
    Ok(Authority {
        pem: certificate.pem(),
        issuer: Issuer::new(params, key),
    })
}


fn issue(authority: &Authority, wanted: &Spec) -> Result<Issued, Box<dyn Error>> {
    let key = wanted.algorithm.map_or_else(KeyPair::generate, KeyPair::generate_for)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    wanted
        .dns
        .iter()
        .try_for_each(|name| Ia5String::try_from(*name).map(|text| params.subject_alt_names.push(SanType::DnsName(text))))?;
    params.subject_alt_names.push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    wanted.broken.iter().for_each(|oid| {
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(oid, BROKEN_CONTENT.to_vec()))
    });
    params.not_before = date_time_ymd(FROM_YEAR, 1, 1);
    params.not_after = date_time_ymd(TO_YEAR, 1, 1);
    if wanted.expired {
        params.not_before = date_time_ymd(EXPIRED_FROM_YEAR, 1, 1);
        params.not_after = date_time_ymd(EXPIRED_TO_YEAR, 1, 1);
    }
    if wanted.is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    }
    if wanted.key_cert_sign {
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    }
    if wanted.client_only {
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    }
    let certificate = params.signed_by(&key, &authority.issuer)?;
    Ok(Issued {
        certificate: certificate.pem(),
        key: key.serialize_pem(),
    })
}


struct Place {
    keep: Option<tempfile::TempDir>,
    root: PathBuf,
    certificate: PathBuf,
    key: PathBuf,
}


fn put(path: &Path, text: &str, mode: u32) -> Result<(), Box<dyn Error>> {
    fs::write(path, text)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


fn place(chain: &str, key: &str, key_mode: u32) -> Result<Place, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let mut placed = place_in(dir.path(), chain, key, key_mode)?;
    placed.keep = Some(dir);
    Ok(placed)
}


fn place_in(root: &Path, chain: &str, key: &str, key_mode: u32) -> Result<Place, Box<dyn Error>> {
    let certificate = root.join("front.crt");
    let key_path = root.join("front.key");
    put(&certificate, chain, WORLD_READABLE)?;
    put(&key_path, key, key_mode)?;
    Ok(Place {
        keep: None,
        root: root.to_path_buf(),
        certificate,
        key: key_path,
    })
}


fn routes_yaml(place: &Place, hosts: &[&str]) -> String {
    let routes: String = hosts
        .iter()
        .map(|host| format!("  - hosts: [{host}]\n    backends: [\"127.0.0.1:9001\"]\n"))
        .collect();
    format!(
        "tls:\n  issuer: file\n  certificate_file: {}\n  key_file: {}\nroutes:\n{routes}",
        place.certificate.display(),
        place.key.display()
    )
}


fn budget() -> Budget {
    Budget {
        upstreams: MAX_RENDERED_UPSTREAMS,
        bytes: MAX_RENDERED_BYTES,
    }
}


fn render(yaml: &str, now: fn() -> i64) -> Result<Rendered, WafError> {
    render_text_at(yaml, &budget(), now)
}


fn reason(outcome: Result<Rendered, WafError>) -> Option<&'static str> {
    match outcome {
        Err(WafError::BadTls(text)) => Some(text),
        _ => None,
    }
}


fn standard() -> Result<(Authority, Authority, Issued), Box<dyn Error>> {
    let top = root("front root")?;
    let middle = intermediate(&top, "front intermediate")?;
    let leaf = issue(&middle, &spec())?;
    Ok((top, middle, leaf))
}


fn chain_of(leaf: &Issued, middle: &Authority) -> String {
    format!("{}{}", leaf.certificate, middle.pem)
}


fn marker_of(key_pem: &str) -> Result<String, Box<dyn Error>> {
    Ok(key_pem.lines().nth(1).ok_or("no key line")?.to_owned())
}


#[test]
fn a_matching_chain_renders_a_placeholder_and_keeps_the_key_apart() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let place = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    let rendered = render(&routes_yaml(&place, &["a.example.test"]), now_ok)?;
    let marker = marker_of(&leaf.key)?;
    let json = serde_json::to_string_pretty(&rendered.config)?;
    assert_eq!(json.matches(FRONT_KEY_PLACEHOLDER).count(), 1);
    assert!(json.contains("\"load_pem\""));
    assert!(json.contains("\"disable_certificates\": true"));
    assert!(json.contains("\"disable_redirects\": true"));
    assert!(!json.contains("\"subjects\""));
    assert!(!json.contains("\"issuers\""));
    assert!(!json.contains("acme"));
    assert!(!json.contains(&marker));
    assert!(!format!("{rendered:?}").contains(&marker));
    assert_eq!(
        rendered.front_key.as_ref().map(|key| key.expose_secret().trim_end()),
        Some(leaf.key.trim_end())
    );
    assert!(rendered.refused.is_empty());
    Ok(())
}


#[test]
fn a_certificate_file_turns_the_ocsp_stapling_off_and_no_other_issuer_does() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let place = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    let rendered = render(&routes_yaml(&place, &["a.example.test"]), now_ok)?;
    let value = serde_json::to_value(&rendered.config)?;
    let app = value.pointer("/apps/tls").and_then(serde_json::Value::as_object).ok_or("no tls app")?;
    assert_eq!(
        app.keys().map(String::as_str).collect::<BTreeSet<&str>>(),
        BTreeSet::from(["automation", "certificates", "disable_ocsp_stapling"])
    );
    assert_eq!(
        app.get("automation"),
        Some(&serde_json::json!({"policies": [{"disable_ocsp_stapling": true}]}))
    );
    assert_eq!(app.get("disable_ocsp_stapling"), Some(&serde_json::Value::Bool(true)));
    let internal = "tls:\n  issuer: internal\nroutes:\n  - hosts: [a.example.test]\n    backends: ['127.0.0.1:9001']\n";
    let other = serde_json::to_string(&render(internal, now_ok)?.config)?;
    assert!(other.contains("\"tls\""));
    assert!(!other.contains("ocsp"));
    Ok(())
}


#[test]
fn the_golden_of_a_certificate_file_matches() -> Result<(), Box<dyn Error>> {
    let rsa = place(&fs::read_to_string(RSA_CERTIFICATE)?, &fs::read_to_string(RSA_KEY)?, PRIVATE)?;
    let rendered = render(&routes_yaml(&rsa, &["rsa.example.test"]), now_ok)?;
    let expected: serde_json::Value = serde_json::from_str(&fs::read_to_string(FILE_JSON)?)?;
    assert_eq!(serde_json::to_value(&rendered.config)?, expected);
    assert!(rendered.refused.is_empty());
    Ok(())
}


#[test]
fn every_supported_key_type_matches_its_certificate() -> Result<(), Box<dyn Error>> {
    let top = root("types root")?;
    let kinds = [Some(&PKCS_ECDSA_P384_SHA384), Some(&PKCS_ED25519), None];
    kinds.iter().try_for_each(|kind| -> Result<(), Box<dyn Error>> {
        let leaf = issue(&top, &Spec { algorithm: *kind, ..spec() })?;
        let here = place(&leaf.certificate, &leaf.key, PRIVATE)?;
        render(&routes_yaml(&here, &["a.example.test"]), now_ok)?;
        Ok(())
    })?;
    let rsa = place(&fs::read_to_string(RSA_CERTIFICATE)?, &fs::read_to_string(RSA_KEY)?, PRIVATE)?;
    let rendered = render(&routes_yaml(&rsa, &["rsa.example.test"]), now_ok)?;
    assert!(rendered.front_key.is_some());
    Ok(())
}


#[test]
fn a_key_of_another_certificate_is_a_mismatch() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let other = issue(&middle, &spec())?;
    let here = place(&chain_of(&leaf, &middle), &other.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&here, &["a.example.test"]), now_ok)), Some(KEY_MISMATCH));
    Ok(())
}


#[test]
fn a_ca_a_signing_leaf_and_a_client_only_leaf_are_refused() -> Result<(), Box<dyn Error>> {
    let (_top, middle, _leaf) = standard()?;
    let cases = [
        (Spec { is_ca: true, ..spec() }, NOT_A_LEAF),
        (
            Spec {
                key_cert_sign: true,
                ..spec()
            },
            NOT_A_LEAF,
        ),
        (Spec { client_only: true, ..spec() }, NOT_FOR_SERVERS),
    ];
    cases.iter().try_for_each(|(wanted, expected)| -> Result<(), Box<dyn Error>> {
        let leaf = issue(&middle, wanted)?;
        let here = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
        assert_eq!(reason(render(&routes_yaml(&here, &["a.example.test"]), now_ok)), Some(*expected));
        Ok(())
    })
}


#[test]
fn a_leaf_with_a_malformed_extension_is_refused() -> Result<(), Box<dyn Error>> {
    let (_top, middle, _leaf) = standard()?;
    [&BASIC_CONSTRAINTS_OID, &KEY_USAGE_OID, &EXTENDED_USAGE_OID]
        .iter()
        .try_for_each(|oid| -> Result<(), Box<dyn Error>> {
            let leaf = issue(
                &middle,
                &Spec {
                    broken: Some(oid.as_slice()),
                    ..spec()
                },
            )?;
            let here = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
            assert_eq!(reason(render(&routes_yaml(&here, &["a.example.test"]), now_ok)), Some(BAD_EXTENSIONS));
            Ok(())
        })
}


#[test]
fn a_key_that_is_not_a_regular_file_or_has_no_trusted_directory_is_refused() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let chain = chain_of(&leaf, &middle);
    let fifo = place(&chain, &leaf.key, PRIVATE)?;
    fs::remove_file(&fifo.key)?;
    mknodat(CWD, &fifo.key, FileType::Fifo, Mode::from_raw_mode(PRIVATE), 0)?;
    assert_eq!(reason(render(&routes_yaml(&fifo, &["a.example.test"]), now_ok)), Some(KEY_UNTRUSTED));
    let elsewhere = place(&chain, &leaf.key, PRIVATE)?;
    let shared = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    fs::set_permissions(shared.path(), fs::Permissions::from_mode(GROUP_WRITABLE_DIRECTORY))?;
    let moved = shared.path().join("front.key");
    fs::rename(&elsewhere.key, &moved)?;
    let yaml = routes_yaml(&elsewhere, &["a.example.test"]).replace(&elsewhere.key.display().to_string(), &moved.display().to_string());
    assert_eq!(reason(render(&yaml, now_ok)), Some(KEY_UNTRUSTED));
    let rootless = routes_yaml(&elsewhere, &["a.example.test"]).replace(&elsewhere.key.display().to_string(), "/");
    assert_eq!(reason(render(&rootless, now_ok)), Some(KEY_UNTRUSTED));
    Ok(())
}


#[test]
fn dates_are_judged_against_the_injected_clock_and_the_real_one() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let here = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    let yaml = routes_yaml(&here, &["a.example.test"]);
    assert_eq!(reason(render(&yaml, now_before)), Some(NOT_YET_VALID));
    assert_eq!(reason(render(&yaml, now_after)), Some(EXPIRED));
    let old = issue(&middle, &Spec { expired: true, ..spec() })?;
    let stale = place(&chain_of(&old, &middle), &old.key, PRIVATE)?;
    let raw = RawTls {
        issuer: RawIssuer::File,
        directory: None,
        email: None,
        ca_root_file: None,
        certificate_file: Some(stale.certificate.display().to_string()),
        key_file: Some(stale.key.display().to_string()),
        hsts_max_age_seconds: None,
        hsts_include_subdomains: false,
    };
    assert!(matches!(check_tls(raw), Err(WafError::BadTls(text)) if text == NOT_YET_VALID || text == EXPIRED));
    let good = RawTls {
        issuer: RawIssuer::File,
        directory: None,
        email: None,
        ca_root_file: None,
        certificate_file: Some(here.certificate.display().to_string()),
        key_file: Some(here.key.display().to_string()),
        hsts_max_age_seconds: None,
        hsts_include_subdomains: false,
    };
    assert!(matches!(check_tls(good)?.issuer, ModelIssuer::File { .. }));
    Ok(())
}


#[test]
fn a_chain_must_be_leaf_first_and_signed_by_the_next() -> Result<(), Box<dyn Error>> {
    let (top, middle, leaf) = standard()?;
    let disordered = place(&format!("{}{}{}", leaf.certificate, top.pem, middle.pem), &leaf.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&disordered, &["a.example.test"]), now_ok)), Some(BAD_CHAIN));
    let forged_certificate = {
        let key = KeyPair::generate()?;
        ca_params("front intermediate")?.self_signed(&key)?.pem()
    };
    let wrong_signer = place(&format!("{}{forged_certificate}", leaf.certificate), &leaf.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&wrong_signer, &["a.example.test"]), now_ok)), Some(BAD_CHAIN));
    let complete = place(&format!("{}{}{}", leaf.certificate, middle.pem, top.pem), &leaf.key, PRIVATE)?;
    render(&routes_yaml(&complete, &["a.example.test"]), now_ok)?;
    Ok(())
}


#[test]
fn a_link_needs_the_issuer_name_to_match_the_next_subject() -> Result<(), Box<dyn Error>> {
    let top = root("front root")?;
    let middle_key = KeyPair::generate()?;
    let middle_params = ca_params("front intermediate")?;
    let middle = Authority {
        pem: middle_params.signed_by(&middle_key, &top.issuer)?.pem(),
        issuer: Issuer::new(middle_params, KeyPair::from_pem(&middle_key.serialize_pem())?),
    };
    let leaf = issue(&middle, &spec())?;
    let renamed = ca_params("renamed intermediate")?.signed_by(&middle_key, &top.issuer)?.pem();
    let honest = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    render(&routes_yaml(&honest, &["a.example.test"]), now_ok)?;
    let reissued = place(&format!("{}{renamed}", leaf.certificate), &leaf.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&reissued, &["a.example.test"]), now_ok)), Some(BAD_CHAIN));
    Ok(())
}


#[test]
fn the_dates_of_every_certificate_of_the_chain_are_checked() -> Result<(), Box<dyn Error>> {
    let top = root("front root")?;
    let leaf_of = |from: i32, to: i32| -> Result<(Issued, Authority), Box<dyn Error>> {
        let key = KeyPair::generate()?;
        let mut params = ca_params("front intermediate")?;
        params.not_before = date_time_ymd(from, 1, 1);
        params.not_after = date_time_ymd(to, 1, 1);
        let middle = Authority {
            pem: params.signed_by(&key, &top.issuer)?.pem(),
            issuer: Issuer::new(params, key),
        };
        Ok((issue(&middle, &spec())?, middle))
    };
    let (old_leaf, old_middle) = leaf_of(EXPIRED_FROM_YEAR, EXPIRED_TO_YEAR)?;
    let stale = place(&chain_of(&old_leaf, &old_middle), &old_leaf.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&stale, &["a.example.test"]), now_ok)), Some(EXPIRED));
    let (new_leaf, new_middle) = leaf_of(FUTURE_FROM_YEAR, TO_YEAR)?;
    let early = place(&chain_of(&new_leaf, &new_middle), &new_leaf.key, PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&early, &["a.example.test"]), now_ok)), Some(NOT_YET_VALID));
    Ok(())
}


#[test]
fn too_many_or_foreign_sections_in_the_certificate_file_are_refused() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let many = leaf.certificate.repeat(SOURCE_COUNT);
    let crowded = place(&many, &leaf.key, PRIVATE)?;
    assert_eq!(
        reason(render(&routes_yaml(&crowded, &["a.example.test"]), now_ok)),
        Some(TOO_MANY_CERTIFICATES)
    );
    let with_key = place(&format!("{}{}", chain_of(&leaf, &middle), leaf.key), &leaf.key, PRIVATE)?;
    assert!(reason(render(&routes_yaml(&with_key, &["a.example.test"]), now_ok)).is_some());
    let empty = place("", &leaf.key, PRIVATE)?;
    assert!(reason(render(&routes_yaml(&empty, &["a.example.test"]), now_ok)).is_some());
    Ok(())
}


#[test]
fn the_key_file_is_judged_before_it_is_parsed() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let chain = chain_of(&leaf, &middle);
    let open = place(&chain, &leaf.key, WORLD_READABLE)?;
    assert_eq!(reason(render(&routes_yaml(&open, &["a.example.test"]), now_ok)), Some(KEY_MODE));
    let group = place(&chain, &leaf.key, GROUP_READABLE)?;
    assert_eq!(reason(render(&routes_yaml(&group, &["a.example.test"]), now_ok)), Some(KEY_MODE));
    let linked = place(&chain, &leaf.key, PRIVATE)?;
    let target = linked.root.join("real.key");
    fs::rename(&linked.key, &target)?;
    symlink(&target, &linked.key)?;
    assert_eq!(reason(render(&routes_yaml(&linked, &["a.example.test"]), now_ok)), Some(KEY_UNTRUSTED));
    let missing = place(&chain, &leaf.key, PRIVATE)?;
    fs::remove_file(&missing.key)?;
    assert_eq!(reason(render(&routes_yaml(&missing, &["a.example.test"]), now_ok)), Some(KEY_UNTRUSTED));
    let big = place(&chain, &"A".repeat(usize::try_from(MAX_KEY_BYTES)? + 1), PRIVATE)?;
    assert_eq!(reason(render(&routes_yaml(&big, &["a.example.test"]), now_ok)), Some(KEY_UNTRUSTED));
    let binary = place(&chain, "", PRIVATE)?;
    fs::write(&binary.key, INVALID_UTF8)?;
    fs::set_permissions(&binary.key, fs::Permissions::from_mode(PRIVATE))?;
    assert_eq!(reason(render(&routes_yaml(&binary, &["a.example.test"]), now_ok)), Some(KEY_UNTRUSTED));
    let shared_directory = place(&chain, &leaf.key, PRIVATE)?;
    fs::set_permissions(&shared_directory.root, fs::Permissions::from_mode(GROUP_WRITABLE_DIRECTORY))?;
    assert!(render(&routes_yaml(&shared_directory, &["a.example.test"]), now_ok).is_err());
    Ok(())
}


#[test]
fn an_encrypted_foreign_or_garbage_key_is_refused_without_its_text() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let chain = chain_of(&leaf, &middle);
    let marker = "KEYMARKERKEYMARKERKEYMARKER";
    let body = format!("{marker}\n");
    let texts = [
        format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}-----END ENCRYPTED PRIVATE KEY-----\n"),
        format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\n"),
        format!("-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n"),
        format!("{}{}", leaf.key, leaf.key),
        format!("{}\n{body}", leaf.key),
        format!("-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\n"),
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n-----END PRIVATE KEY-----\n".to_owned(),
        body.clone(),
    ];
    texts.iter().try_for_each(|text| -> Result<(), Box<dyn Error>> {
        let here = place(&chain, text, PRIVATE)?;
        let failure = render(&routes_yaml(&here, &["a.example.test"]), now_ok).err().ok_or("accepted")?;
        assert!(matches!(failure, WafError::BadTls(BAD_KEY)));
        assert!(!format!("{failure} {failure:?}").contains(marker));
        Ok(())
    })
}


#[test]
fn a_host_outside_the_certificate_names_is_refused_alone() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let here = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    let hosts = [
        "a.example.test",
        "x.wild.example.test",
        "a.b.wild.example.test",
        "wild.example.test",
        "other.test",
        "b.example.test",
        "localhost",
    ];
    let rendered = render(&routes_yaml(&here, &hosts), now_ok)?;
    let refused: Vec<usize> = rendered.refused.iter().map(|refusal| refusal.index).collect();
    assert_eq!(
        refused,
        vec![INDEX_TWO_LEVELS_DEEP, INDEX_APEX, INDEX_OTHER, INDEX_SIBLING, INDEX_SINGLE_LABEL]
    );
    assert!(rendered.refused.iter().all(|refusal| refusal.reason == HOST_NOT_COVERED));
    let json = serde_json::to_string(&rendered.config)?;
    assert!(json.contains("x.wild.example.test"));
    assert!(!json.contains("other.test"));
    let two = render(&routes_yaml(&here, &["a.example.test"]), now_ok)?;
    assert!(two.refused.is_empty());
    Ok(())
}


fn raw_file(certificate: Option<&str>, key: Option<&str>) -> RawTls {
    RawTls {
        issuer: RawIssuer::File,
        directory: None,
        email: None,
        ca_root_file: None,
        certificate_file: certificate.map(str::to_owned),
        key_file: key.map(str::to_owned),
        hsts_max_age_seconds: None,
        hsts_include_subdomains: false,
    }
}


fn refused(raw: RawTls) -> Option<&'static str> {
    match check_tls_at(raw, now_ok) {
        Err(WafError::BadTls(text)) => Some(text),
        _ => None,
    }
}


#[test]
fn the_file_issuer_fields_are_checked() -> Result<(), Box<dyn Error>> {
    assert_eq!(refused(raw_file(None, Some("/k"))), Some(FILE_FIELDS_MISSING));
    assert_eq!(refused(raw_file(Some("/c"), None)), Some(FILE_FIELDS_MISSING));
    let with_directory = RawTls {
        directory: Some("https://acme.example.test/directory".to_owned()),
        ..raw_file(Some("/c"), Some("/k"))
    };
    assert_eq!(refused(with_directory), Some(FILE_FIELDS));
    let with_email = RawTls {
        email: Some("ops@example.test".to_owned()),
        ..raw_file(Some("/c"), Some("/k"))
    };
    assert_eq!(refused(with_email), Some(FILE_FIELDS));
    let with_root = RawTls {
        ca_root_file: Some("/ca".to_owned()),
        ..raw_file(Some("/c"), Some("/k"))
    };
    assert_eq!(refused(with_root), Some(FILE_FIELDS));
    assert_eq!(refused(raw_file(Some("relative"), Some("/k"))), Some("invalid certificate_file path"));
    assert_eq!(refused(raw_file(Some("/c"), Some("relative"))), Some("invalid key_file path"));
    let internal = RawTls {
        issuer: RawIssuer::Internal,
        ..raw_file(Some("/c"), None)
    };
    assert_eq!(refused(internal), Some(NOT_FILE_ISSUER));
    let acme = RawTls {
        issuer: RawIssuer::Acme,
        ..raw_file(None, Some("/k"))
    };
    assert_eq!(refused(acme), Some(NOT_FILE_ISSUER));
    assert!(matches!(
        check_tls_at(raw_file(Some("/nonexistent/c"), Some("/nonexistent/k")), now_ok),
        Err(WafError::FrontCertificate(_))
    ));
    Ok(())
}


#[test]
fn an_unreadable_certificate_names_the_front_certificate() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let here = place(&chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    fs::write(&here.certificate, "x".repeat(usize::try_from(waf::limits::MAX_CA_ROOT_BYTES)? + 1))?;
    let failure = render(&routes_yaml(&here, &["a.example.test"]), now_ok).err().ok_or("accepted")?;
    assert!(failure.to_string().contains("front certificate"));
    Ok(())
}


struct Running {
    dir: tempfile::TempDir,
    settings_file: PathBuf,
    out: PathBuf,
    routes: PathBuf,
    program: PathBuf,
    audit: PathBuf,
}


fn runner(_handle: &OwnedFd, _program: &Path, arguments: &[String], _deadline: Duration) -> io::Result<CommandStatus> {
    arguments.get(STAGED_ARGUMENT).map(fs::read).transpose()?;
    Ok(CommandStatus::Success)
}


fn running(yaml: &str) -> Result<Running, Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let routes = dir.path().join("routes.yaml");
    fs::write(&routes, yaml)?;
    let out = dir.path().join("out");
    let admin = dir.path().join("admin");
    [&out, &admin].iter().try_for_each(|path| -> Result<(), Box<dyn Error>> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(OPEN_DIRECTORY))?;
        Ok(())
    })?;
    let program = dir.path().join("fake");
    put(&program, "", OPEN_DIRECTORY)?;
    let settings_file = dir.path().join("settings.yaml");
    fs::write(
        &settings_file,
        format!(
            "routes_file: {}\nout_dir: {}\nadmin_socket: {}\ndeadline_seconds: {SETTINGS_DEADLINE}\n",
            routes.display(),
            out.display(),
            admin.join("sock").display()
        ),
    )?;
    let audit = dir.path().join("audit.log");
    Ok(Running {
        dir,
        settings_file,
        out,
        routes,
        program,
        audit,
    })
}


fn settings_of(started: &Running) -> ApplySettings {
    ApplySettings {
        routes_file: started.routes.display().to_string(),
        out_dir: started.out.display().to_string(),
        retired_caddy_program: false,
        admin_socket: started.dir.path().join("admin").join("sock").display().to_string(),
        deadline_seconds: SETTINGS_DEADLINE,
        recheck_seconds: waf::limits::DEFAULT_RECHECK_SECONDS,
        audit_file: None,
        front_directory: None,
        refused_hosts: Vec::new(),
        open_hosts: None,
        crowdsec_instance: CrowdsecInstance::Platform,
    }
}


#[test]
fn the_key_only_reaches_the_staged_file_and_the_published_one() -> Result<(), Box<dyn Error>> {
    let (_top, middle, leaf) = standard()?;
    let started = running("")?;
    let here = place_in(started.dir.path(), &chain_of(&leaf, &middle), &leaf.key, PRIVATE)?;
    fs::write(&started.routes, routes_yaml(&here, &["a.example.test"]))?;
    let applied = render_applied(&settings_of(&started), &started.program, 0)?;
    let marker = marker_of(&leaf.key)?;
    assert_eq!(applied.json.matches(FRONT_KEY_PLACEHOLDER).count(), 1);
    assert!(!applied.json.contains(&marker));
    assert!(!format!("{applied:?}").contains(&marker));
    assert!(!format!("{:?}", applied_state(&applied)).contains(&marker));
    let staged = staged_json(&applied)?;
    assert!(staged.expose_secret().contains(&marker));
    assert!(!staged.expose_secret().contains(FRONT_KEY_PLACEHOLDER));
    let parsed: serde_json::Value = serde_json::from_str(staged.expose_secret())?;
    let pem = parsed
        .pointer("/apps/tls/certificates/load_pem/0/key")
        .and_then(serde_json::Value::as_str);
    assert_eq!(pem.map(str::trim_end), Some(leaf.key.trim_end()));
    deliver(&applied, runner, None)?;
    let published = fs::read_to_string(started.out.join("caddy.json"))?;
    assert!(published.contains(&marker));
    assert_eq!(fs::metadata(started.out.join("caddy.json"))?.permissions().mode() & MODE_BITS, PRIVATE);
    Ok(())
}


fn context() -> ReloadContext {
    ReloadContext {
        actor_id: "test".to_owned(),
        tenant: PLATFORM_TENANT.to_owned(),
        module: "waf".to_owned(),
        target: "routes".to_owned(),
        origin: "r".to_owned(),
    }
}


#[test]
fn a_rotation_applies_and_a_half_written_one_keeps_the_old_configuration() -> Result<(), Box<dyn Error>> {
    let (_top, middle, first) = standard()?;
    let started = running("")?;
    let here = place_in(started.dir.path(), &chain_of(&first, &middle), &first.key, PRIVATE)?;
    fs::write(&started.routes, routes_yaml(&here, &["a.example.test"]))?;
    let log = Arc::new(open_file_log(&started.audit)?);
    let engine = open_apply_with_program(
        &started.settings_file,
        &started.program,
        runner,
        Box::new(move |entry| append(&log, entry)),
        context(),
    )?;
    let first_marker = marker_of(&first.key)?;
    assert!(fs::read_to_string(started.out.join("caddy.json"))?.contains(&first_marker));
    let second = issue(&middle, &spec())?;
    let second_marker = marker_of(&second.key)?;
    put(&here.certificate, &chain_of(&second, &middle), WORLD_READABLE)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert!(fs::read_to_string(started.out.join("caddy.json"))?.contains(&first_marker));
    put(&here.key, &second.key, PRIVATE)?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let published = fs::read_to_string(started.out.join("caddy.json"))?;
    assert!(published.contains(&second_marker));
    assert!(!published.contains(&first_marker));
    let audit = fs::read_to_string(&started.audit)?;
    assert!(!audit.contains(&first_marker));
    assert!(!audit.contains(&second_marker));
    assert!(audit.contains("denied"));
    Ok(())
}
