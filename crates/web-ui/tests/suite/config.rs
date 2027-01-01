use crate::types::TestResult;
use rcgen::generate_simple_self_signed;
use siem_ingest::identity::MAX_AGENT_ID_BYTES;
use std::error::Error;
use std::fs;
use std::path::Path;
use tempfile::tempdir;
use web_ui::client::{add_bundle, build_client, client_tls, MAX_CA_CERTIFICATES};
use web_ui::config::{config_state, load_web_config, tls_files, watched_files};
use web_ui::error::WebError;
use web_ui::model::{ApiSection, RawApiSection, WebConfig};
use web_ui::terminal::LoadedOrigin;


const CONNECTIONS: usize = 4;


const SET_CONNECTIONS: usize = 7;


const SET_SESSIONS: usize = 3;


const TIMEOUT: u64 = 5;


const WATCHED_WITH_TLS: usize = 4;


const PLAIN_KEYS: usize = 17;


const GOOD_COUNT: usize = 2;


const LISTED_ENTRIES: usize = 2;


const HUGE_BYTES: usize = 1_048_577;


const BASE: &str = "https://api.example.test:8443/v1";


fn yaml(extra_api: &str, tls: &str) -> String {
    format!("listen: 127.0.0.1:8443\n{tls}api:\n  base_url: {BASE}\n  timeout_seconds: 5\n{extra_api}audit_file: /var/lib/web-ui/audit.log\n")
}


fn load(text: &str) -> Result<WebConfig, Box<dyn Error>> {
    let dir = tempdir()?;
    let file = dir.path().join("web-ui.yaml");
    fs::write(&file, text)?;
    Ok(load_web_config(&file)?)
}


fn refused(base_url: &str, timeout_seconds: &str) -> bool {
    let text = format!("listen: 127.0.0.1:1\napi:\n  base_url: \"{base_url}\"\n  timeout_seconds: {timeout_seconds}\naudit_file: /a\n");
    load(&text).is_err()
}


fn bundle(dir: &Path, name: &str, count: usize) -> Result<std::path::PathBuf, Box<dyn Error>> {
    let pem: String = (0..count)
        .map(|_| generate_simple_self_signed(vec!["localhost".to_owned()]).map(|made| made.cert.pem()))
        .collect::<Result<Vec<_>, _>>()?
        .concat();
    let path = dir.join(name);
    fs::write(&path, pem)?;
    Ok(path)
}


#[test]
fn a_full_file_loads_with_a_normalised_base_url() -> TestResult {
    let config = load(&yaml("  ca: /etc/ca.pem\n", "tls:\n  certificate: /c.pem\n  key: /k.pem\n"))?;
    assert_eq!(config.api.base_url, format!("{BASE}/"));
    assert_eq!(config.api.timeout_seconds, TIMEOUT);
    assert_eq!(config.api.ca.as_deref(), Some(Path::new("/etc/ca.pem")));
    let files = tls_files(&config).ok_or("no tls")?;
    assert_eq!(files.key, Path::new("/k.pem"));
    let state = config_state(&config);
    assert_eq!(state.get("api.ca").map(String::as_str), Some("/etc/ca.pem"));
    assert_eq!(state.get("tls.key").map(String::as_str), Some("/k.pem"));
    assert_eq!(state.get("listen").map(String::as_str), Some("127.0.0.1:8443"));
    let watched = watched_files(Path::new("/s.yaml"), &config);
    assert_eq!(watched.len(), WATCHED_WITH_TLS);
    let plain = load(&yaml("", ""))?;
    assert!(tls_files(&plain).is_none());
    assert_eq!(watched_files(Path::new("/s.yaml"), &plain).len(), 1);
    assert_eq!(config_state(&plain).len(), PLAIN_KEYS);
    Ok(())
}


#[test]
fn api_section_rules() -> TestResult {
    assert!(!refused("https://api.example.test/", "5"));
    assert!(!refused("http://127.0.0.1:9/", "5"));
    assert!(!refused("http://localhost:9/x/", "60"));
    assert!(!refused("http://[::1]:9/", "1"));
    assert!(refused("http://api.example.test/", "5"));
    assert!(refused("ftp://127.0.0.1/", "5"));
    assert!(refused("not a url", "5"));
    assert!(refused("https://user:pw@api.example.test/", "5"));
    assert!(refused("https://user@api.example.test/", "5"));
    assert!(refused("https://:pw@api.example.test/", "5"));
    assert!(refused("https://api.example.test/?x=1", "5"));
    assert!(refused("https://api.example.test/#frag", "5"));
    assert!(refused("https://api.example.test/", "0"));
    assert!(refused("https://api.example.test/", "61"));
    Ok(())
}


#[test]
fn unknown_keys_are_refused() -> TestResult {
    assert!(load("listen: 127.0.0.1:1\nsurprise: 1\napi:\n  base_url: https://a.test/\n  timeout_seconds: 5\naudit_file: /a\n").is_err());
    Ok(())
}


#[test]
fn raw_section_converts() -> TestResult {
    let converted = ApiSection::try_from(RawApiSection {
        base_url: "https://a.test/v1/".to_owned(),
        ca: None,
        timeout_seconds: TIMEOUT,
        max_connections: CONNECTIONS,
    })?;
    assert_eq!(converted.base_url, "https://a.test/v1/");
    Ok(())
}


#[test]
fn ca_bundles_are_checked() -> TestResult {
    let dir = tempdir()?;
    let good = bundle(dir.path(), "good.pem", GOOD_COUNT)?;
    assert!(client_tls(Some(&good)).is_ok());
    assert!(client_tls(None).is_ok());
    let empty = dir.path().join("empty.pem");
    fs::write(&empty, "")?;
    assert!(matches!(client_tls(Some(&empty)), Err(WebError::NoCertificate { .. })));
    let many = bundle(dir.path(), "many.pem", MAX_CA_CERTIFICATES + 1)?;
    assert!(matches!(client_tls(Some(&many)), Err(WebError::TooManyCertificates { .. })));
    assert!(matches!(client_tls(Some(&dir.path().join("absent.pem"))), Err(WebError::Io(_))));
    let garbage = dir.path().join("garbage.pem");
    fs::write(&garbage, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")?;
    assert!(matches!(client_tls(Some(&garbage)), Err(WebError::Tls(_))));
    let broken = dir.path().join("broken.pem");
    fs::write(&broken, "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n")?;
    assert!(matches!(client_tls(Some(&broken)), Err(WebError::Pem(_))));
    let huge = dir.path().join("huge.pem");
    fs::write(&huge, vec![b'#'; HUGE_BYTES])?;
    assert!(matches!(client_tls(Some(&huge)), Err(WebError::Config(_))));
    let mut roots = rustls::RootCertStore::empty();
    assert!(add_bundle(&mut roots, &good).is_ok());
    assert_eq!(roots.len(), GOOD_COUNT);
    Ok(())
}


#[test]
fn clients_are_built() -> TestResult {
    let dir = tempdir()?;
    let ca = bundle(dir.path(), "ca.pem", 1)?;
    let api = ApiSection {
        base_url: "https://a.test/".to_owned(),
        ca: Some(ca),
        timeout_seconds: TIMEOUT,
        max_connections: CONNECTIONS,
    };
    assert_eq!(build_client(&api)?.base, "https://a.test/");
    Ok(())
}


#[test]
fn connection_and_session_caps_are_settings_with_ranges() -> TestResult {
    let defaults = load(&yaml("", ""))?;
    assert_eq!(defaults.api.max_connections, web_ui::model::DEFAULT_API_CONNECTIONS);
    assert_eq!(defaults.max_sessions_per_user, web_ui::model::DEFAULT_USER_SESSIONS);
    let set = load(
        &yaml(&format!("  max_connections: {SET_CONNECTIONS}\n"), "")
            .replace("audit_file", &format!("max_sessions_per_user: {SET_SESSIONS}\naudit_file")),
    )?;
    assert_eq!((set.api.max_connections, set.max_sessions_per_user), (SET_CONNECTIONS, SET_SESSIONS));
    assert!(load(&yaml("  max_connections: 0\n", "")).is_err());
    assert!(load(&yaml("  max_connections: 61\n", "")).is_err());
    assert_eq!(defaults.max_sessions, web_ui::model::DEFAULT_SESSIONS);
    let capped = load(&yaml("", "").replace("audit_file", &format!("max_sessions: {SET_SESSIONS}\naudit_file")))?;
    assert_eq!(capped.max_sessions, SET_SESSIONS);
    assert!(web_ui::client::check_sessions(1).is_ok());
    assert!(web_ui::client::check_sessions(web_ui::error::MAX_SESSIONS).is_ok());
    assert!(web_ui::client::check_sessions(0).is_err());
    assert!(web_ui::client::check_sessions(web_ui::error::MAX_SESSIONS + 1).is_err());
    let no_sessions = WebConfig {
        max_sessions: 0,
        ..defaults.clone()
    };
    assert!(web_ui::client::prepare(&no_sessions).is_err());
    assert!(web_ui::client::check_user_sessions(1).is_ok());
    assert!(web_ui::client::check_user_sessions(0).is_err());
    assert!(web_ui::client::check_user_sessions(web_ui::error::MAX_USER_SESSIONS + 1).is_err());
    let invalid = WebConfig {
        max_sessions_per_user: 0,
        ..defaults
    };
    assert!(web_ui::client::prepare(&invalid).is_err());
    Ok(())
}


#[test]
fn trusted_forwarders_are_a_setting_checked_by_prepare() -> TestResult {
    let defaults = load(&yaml("", ""))?;
    assert!(defaults.trusted_forwarders.is_empty());
    assert!(web_ui::client::prepare(&defaults)?.forwarders.is_empty());
    let listed = WebConfig {
        trusted_forwarders: "10.1.0.0/16, 192.0.2.7".to_owned(),
        ..defaults.clone()
    };
    assert_eq!(web_ui::client::prepare(&listed)?.forwarders.len(), LISTED_ENTRIES);
    assert_ne!(config_state(&listed), config_state(&defaults));
    let too_wide = WebConfig {
        trusted_forwarders: "10.0.0.0/8".to_owned(),
        ..defaults
    };
    assert!(web_ui::client::prepare(&too_wide).is_err());
    Ok(())
}


fn ids(list: &[&str]) -> Vec<String> {
    list.iter().map(|id| (*id).to_owned()).collect()
}


#[test]
fn the_table_of_the_words_is_an_absolute_path_watched_and_known_by_its_digest() -> TestResult {
    let named = load(&yaml("", "").replace("audit_file", "meanings_file: /etc/ostyr/words.yaml\naudit_file"))?;
    assert_eq!(named.meanings_file.as_deref(), Some(Path::new("/etc/ostyr/words.yaml")));
    assert!(watched_files(Path::new("/s.yaml"), &named).contains(&Path::new("/etc/ostyr/words.yaml").to_path_buf()));
    assert_eq!(
        config_state(&named).get("meanings_file").map(String::as_str),
        Some("/etc/ostyr/words.yaml")
    );
    assert_eq!(config_state(&named).get("meanings_sha256").map(String::as_str), Some(""));
    assert!(web_ui::client::prepare(&named).is_ok());
    let relative = load(&yaml("", "").replace("audit_file", "meanings_file: words.yaml\naudit_file"))?;
    let refusal = web_ui::client::prepare(&relative).err().ok_or("a relative path passed")?;
    assert_eq!(refusal.to_string(), "meanings_file must be an absolute path");
    assert!(load(&yaml("", "").replace("audit_file", "meanings: {}\naudit_file")).is_err());
    Ok(())
}


#[test]
fn the_public_origin_is_an_absolute_path_watched_and_known_by_its_value_and_digest() -> TestResult {
    let defaults = load(&yaml("", ""))?;
    assert_eq!(defaults.public_origin_file, None);
    let named = WebConfig {
        public_origin: LoadedOrigin {
            origin: Some("https://ostyr.example".to_owned()),
            sha256: "ab".to_owned(),
        },
        ..load(&yaml("", "").replace("audit_file", "public_origin_file: /etc/ostyr/origin.yaml\naudit_file"))?
    };
    assert!(watched_files(Path::new("/s.yaml"), &named).contains(&Path::new("/etc/ostyr/origin.yaml").to_path_buf()));
    let state = config_state(&named);
    for (key, value) in [
        ("public_origin_file", "/etc/ostyr/origin.yaml"),
        ("public_origin", "https://ostyr.example"),
        ("public_origin_sha256", "ab"),
    ] {
        assert_eq!(state.get(key).map(String::as_str), Some(value));
        assert_eq!(config_state(&defaults).get(key).map(String::as_str), Some(""));
    }
    let prepared = web_ui::client::prepare(&named)?;
    assert_eq!(prepared.public_origin.as_deref(), Some("https://ostyr.example"));
    let relative = load(&yaml("", "").replace("audit_file", "public_origin_file: origin.yaml\naudit_file"))?;
    let refusal = web_ui::client::prepare(&relative).err().ok_or("a relative path passed")?;
    assert_eq!(refusal.to_string(), "public_origin_file must be an absolute path");
    assert!(load(&yaml("", "").replace("audit_file", "public_origin: https://ostyr.example\naudit_file")).is_err());
    Ok(())
}


#[test]
fn the_workstations_setting_is_checked_by_prepare() -> TestResult {
    let defaults = load(&yaml("", ""))?;
    assert!(defaults.workstations.is_empty());
    assert!(web_ui::client::prepare(&defaults)?.workstations.is_empty());
    let with = |list: &[&str]| WebConfig {
        workstations: ids(list),
        ..defaults.clone()
    };
    let listed = with(&["pc-01", "PC_02", "x"]);
    assert_eq!(web_ui::client::prepare(&listed)?.workstations, ids(&["pc-01", "PC_02", "x"]));
    assert_ne!(config_state(&listed), config_state(&defaults));
    assert_eq!(config_state(&listed).get("workstations").map(String::as_str), Some("pc-01,PC_02,x"));
    ["pc.01", "", "pc 01", "pc\u{e9}", "a/b", "pc\n"]
        .iter()
        .for_each(|bad| assert!(web_ui::client::prepare(&with(&["ok", bad])).is_err(), "{bad:?}"));
    assert!(web_ui::client::prepare(&with(&["-lead"])).is_ok());
    assert!(web_ui::client::prepare(&with(&["pc-01", "pc-02", "pc-01"])).is_err());
    let at_cap = (0..web_ui::error::MAX_WORKSTATIONS).map(|i| format!("pc{i}")).collect::<Vec<_>>();
    let over_cap = (0..=web_ui::error::MAX_WORKSTATIONS).map(|i| format!("pc{i}")).collect::<Vec<_>>();
    let capped = |list: Vec<String>| WebConfig {
        workstations: list,
        ..defaults.clone()
    };
    assert!(web_ui::client::prepare(&capped(at_cap)).is_ok());
    assert!(matches!(
        web_ui::client::prepare(&capped(over_cap)),
        Err(WebError::Workstations("too many agent ids"))
    ));
    let sixty_four = "a".repeat(MAX_AGENT_ID_BYTES);
    assert!(web_ui::client::prepare(&with(&[sixty_four.as_str()])).is_ok());
    assert!(matches!(
        web_ui::client::prepare(&with(&[format!("{sixty_four}a").as_str()])),
        Err(WebError::Workstations(_))
    ));
    let from_file = load(&yaml("", "").replace("audit_file", "workstations: [pc-01, pc-02]\naudit_file"))?;
    assert_eq!(from_file.workstations.len(), GOOD_COUNT);
    Ok(())
}
