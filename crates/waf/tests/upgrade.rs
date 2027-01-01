#![cfg(unix)]
use rcgen::generate_simple_self_signed;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use waf::render::render_text;


const CA_PEM: &str = "tests/fixtures/auth_ca.pem";


const REDIRECT_SERVER: &str = "redirect80";


const APPSEC_SERVER: &str = "appsec";


const SECOND_PORT: u16 = 9090;


const LOOP_AT: usize = 0;


const UPGRADE_AT: usize = 1;


const OPEN_PROXYING: usize = 5;


const PROTECTED_PROXYING: usize = 9;


const PRIVATE: u32 = 0o600;


const HOSTS: &[&str] = &["open.test", "paths.test", "port.test", "pinned.test", "auth.test", "auth-port.test"];


struct Case {
    text: String,
    crowdsec: bool,
    protected: bool,
    secured: bool,
}


struct Files {
    ca: String,
    certificate: String,
    key: String,
}


struct Listed {
    name: String,
    routes: Vec<Value>,
}


fn expected_route() -> Value {
    json!({
        "handle": [{
            "handler": "headers",
            "request": {
                "replace": {"Upgrade": [{"search_regexp": "(?i)^(?:[ \\t]*(websocket)[ \\t]*|.*)$", "replace": "$1"}]}
            }
        }]
    })
}


fn issuers(files: &Files) -> Vec<Option<Value>> {
    vec![
        None,
        Some(json!({"issuer": "internal"})),
        Some(json!({"issuer": "file", "certificate_file": files.certificate, "key_file": files.key})),
        Some(json!({"issuer": "acme", "directory": "https://acme.example.test/directory", "email": "ops@example.test"})),
    ]
}


fn document(ca: &str, tls: Option<&Value>, (crowdsec, protected): (bool, bool)) -> Case {
    let mut routes = vec![
        json!({"hosts": ["open.test"], "backends": ["10.0.0.1:9001"]}),
        json!({"hosts": ["paths.test"], "paths": ["/a", "/b"], "backends": ["10.0.0.1:9001"]}),
        json!({"hosts": ["port.test"], "backends": ["10.0.0.1:9001"], "listen_port": SECOND_PORT}),
        json!({"hosts": ["pinned.test"], "backends": ["10.0.0.1:9001"], "upstream_tls": {"ca_file": ca, "server_name": "backend.test"}}),
    ];
    if protected {
        routes.push(json!({"hosts": ["auth.test"], "backends": ["10.0.0.1:9001"], "forward_auth": true}));
        routes.push(json!({"hosts": ["auth-port.test"], "backends": ["10.0.0.1:9001"], "listen_port": SECOND_PORT, "forward_auth": true}));
    }
    let sections = [
        Some(("crowdsec", json!({"enabled": crowdsec}))),
        Some(("routes", json!(routes))),
        protected.then(|| {
            (
                "forward_auth",
                json!({"backend": "127.0.0.1:9443", "ca_file": ca, "server_name": "auth.internal"}),
            )
        }),
        tls.map(|section| ("tls", section.clone())),
    ];
    let file: Value = sections.into_iter().flatten().collect();
    Case {
        text: file.to_string(),
        crowdsec,
        protected,
        secured: tls.is_some(),
    }
}


fn files(directory: &Path) -> Result<Files, Box<dyn Error>> {
    let ca = directory.join("auth-ca.pem");
    fs::copy(CA_PEM, &ca)?;
    let pair = generate_simple_self_signed(HOSTS.iter().map(ToString::to_string).collect::<Vec<String>>())?;
    let certificate = directory.join("front.crt");
    let key = directory.join("front.key");
    fs::write(&certificate, pair.cert.pem())?;
    fs::write(&key, pair.signing_key.serialize_pem())?;
    fs::set_permissions(&key, fs::Permissions::from_mode(PRIVATE))?;
    Ok(Files {
        ca: ca.to_string_lossy().into_owned(),
        certificate: certificate.to_string_lossy().into_owned(),
        key: key.to_string_lossy().into_owned(),
    })
}


fn cases(directory: &Path) -> Result<Vec<Case>, Box<dyn Error>> {
    let placed = files(directory)?;
    let sections = issuers(&placed);
    let both = [false, true];
    Ok(sections
        .iter()
        .flat_map(|tls| both.iter().map(move |crowdsec| (tls.as_ref(), *crowdsec)))
        .flat_map(|(tls, crowdsec)| both.iter().map(move |protected| (tls, (crowdsec, *protected))))
        .map(|(tls, options)| document(&placed.ca, tls, options))
        .collect())
}


fn servers_of(text: &str) -> Result<Vec<Listed>, Box<dyn Error>> {
    let rendered = render_text(text)?;
    assert!(rendered.refused.is_empty(), "{text}");
    let config = serde_json::to_value(&rendered.config)?;
    let servers = config.pointer("/apps/http/servers").and_then(Value::as_object).ok_or("no servers")?;
    servers
        .iter()
        .map(|(name, server)| {
            let routes = server.get("routes").and_then(Value::as_array).cloned().ok_or("no routes")?;
            Ok(Listed { name: name.clone(), routes })
        })
        .collect()
}


fn proxies(route: &Value) -> bool {
    route.to_string().contains("\"reverse_proxy\"")
}


#[test]
fn every_server_that_proxies_holds_the_whole_upgrade_route_right_after_the_loop_route() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    cases(dir.path())?.iter().try_for_each(|case| -> Result<(), Box<dyn Error>> {
        let servers = servers_of(&case.text)?;
        let names: Vec<&str> = servers.iter().map(|server| server.name.as_str()).collect();
        let expected_names: Vec<&str> = [
            case.crowdsec.then_some(APPSEC_SERVER),
            Some("main"),
            Some("port9090"),
            case.secured.then_some(REDIRECT_SERVER),
        ]
        .into_iter()
        .flatten()
        .collect();
        assert_eq!(names, expected_names, "{}", case.text);
        servers
            .iter()
            .filter(|server| ![REDIRECT_SERVER, APPSEC_SERVER].contains(&server.name.as_str()))
            .for_each(|Listed { name, routes }| {
                let marker = routes.get(LOOP_AT).and_then(|route| route.pointer("/match/0/header/X-Ostyr-Proxied/0"));
                assert_eq!(marker, Some(&json!("1")), "{name} {}", case.text);
                assert_eq!(routes.get(UPGRADE_AT), Some(&expected_route()), "{name} {}", case.text);
                assert_eq!(routes.iter().filter(|route| **route == expected_route()).count(), 1, "{name}");
            });
        Ok(())
    })
}


#[test]
fn every_proxying_route_of_every_server_comes_after_the_upgrade_route() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    cases(dir.path())?.iter().try_for_each(|case| -> Result<(), Box<dyn Error>> {
        let servers = servers_of(&case.text)?;
        let seen: usize = servers
            .iter()
            .filter(|server| server.name != APPSEC_SERVER)
            .map(|Listed { name, routes }| {
                let upgrade = routes.iter().position(|route| *route == expected_route());
                let proxying: Vec<usize> = (0..routes.len()).filter(|i| routes.get(*i).is_some_and(proxies)).collect();
                assert!(proxying.iter().all(|index| upgrade.is_some_and(|at| at < *index)), "{name} {}", case.text);
                proxying.len()
            })
            .sum();
        assert_eq!(seen, if case.protected { PROTECTED_PROXYING } else { OPEN_PROXYING }, "{}", case.text);
        Ok(())
    })
}
