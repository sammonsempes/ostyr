#![cfg(unix)]
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::Path;
use waf::render::render_text;


const CA_PEM: &str = "tests/fixtures/auth_ca.pem";


const REDIRECT_SERVER: &str = "redirect80";


const SECOND_PORT: u16 = 9090;


const LOOP_AT: usize = 0;


const UPGRADE_AT: usize = 1;


const OPEN_PROXYING: usize = 4;


const PROTECTED_PROXYING: usize = 8;


struct Case {
    text: String,
    protected: bool,
    secured: bool,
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


fn document(ca: &str, (crowdsec, secured, protected): (bool, bool, bool)) -> Case {
    let mut routes = vec![
        json!({"hosts": ["open.test"], "backends": ["10.0.0.1:9001"]}),
        json!({"hosts": ["paths.test"], "paths": ["/a", "/b"], "backends": ["10.0.0.1:9001"]}),
        json!({"hosts": ["port.test"], "backends": ["10.0.0.1:9001"], "listen_port": SECOND_PORT}),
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
        secured.then(|| ("tls", json!({"issuer": "internal"}))),
    ];
    let file: Value = sections.into_iter().flatten().collect();
    Case {
        text: file.to_string(),
        protected,
        secured,
    }
}


fn cases(directory: &Path) -> Result<Vec<Case>, Box<dyn Error>> {
    let path = directory.join("auth-ca.pem");
    fs::copy(CA_PEM, &path)?;
    let ca = path.to_string_lossy().into_owned();
    let both = [false, true];
    Ok(both
        .iter()
        .flat_map(|crowdsec| both.iter().map(move |secured| (*crowdsec, *secured)))
        .flat_map(|(crowdsec, secured)| both.iter().map(move |protected| (crowdsec, secured, *protected)))
        .map(|options| document(&ca, options))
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
        let expected_names = if case.secured {
            vec!["main", "port9090", REDIRECT_SERVER]
        } else {
            vec!["main", "port9090"]
        };
        assert_eq!(names, expected_names, "{}", case.text);
        servers
            .iter()
            .filter(|server| server.name != REDIRECT_SERVER)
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
