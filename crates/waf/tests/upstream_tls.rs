#![cfg(unix)]
use data_encoding::BASE64;
use serde_json::{json, Value};
use std::error::Error;
use std::fs;
use std::path::Path;
use waf::limits::MAX_CA_ROOT_BYTES;
use waf::model::Budget;
use waf::order::TOO_MANY_BYTES;
use waf::render::{render_text, render_text_capped};
use waf::tls::{check_der, BAD_UPSTREAM_TLS};


const CA_PEM: &str = "tests/fixtures/ca.pem";


const PROXIED_ROUTES: usize = 2;


const SERVER_NAME: &str = "backend.internal";


fn routes_text(first: &Value) -> String {
    json!({"routes": [first, {"hosts": ["plain.test"], "backends": ["10.0.0.2:9000"]}]}).to_string()
}


fn secured_route(ca_file: &str, server_name: &str) -> Value {
    json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9443"], "upstream_tls": {"ca_file": ca_file, "server_name": server_name}})
}


fn config_of(text: &str) -> Result<(Value, Vec<&'static str>), Box<dyn Error>> {
    let rendered = render_text(text)?;
    let reasons = rendered.refused.iter().map(|refusal| refusal.reason).collect();
    Ok((serde_json::to_value(&rendered.config)?, reasons))
}


const MAIN_ROUTES: &str = "/apps/http/servers/main/routes";


fn main_routes(config: &Value) -> Result<&Vec<Value>, Box<dyn Error>> {
    Ok(config.pointer(MAIN_ROUTES).and_then(Value::as_array).ok_or("no main routes")?)
}


fn handlers(config: &Value) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(main_routes(config)?
        .iter()
        .filter_map(|route| route.get("handle").and_then(Value::as_array))
        .flatten()
        .cloned()
        .collect())
}


fn served_hosts(config: &Value) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(main_routes(config)?
        .iter()
        .filter_map(|route| route.pointer("/match/0/host/0").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn ca_in(dir: &Path) -> Result<String, Box<dyn Error>> {
    let path = dir.join("backend-ca.pem");
    fs::copy(CA_PEM, &path)?;
    Ok(path.to_string_lossy().into_owned())
}


#[test]
fn a_pinned_backend_renders_a_verified_transport_and_nothing_else_changes() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = ca_in(dir.path())?;
    let (config, reasons) = config_of(&routes_text(&secured_route(&path, "Backend.Internal")))?;
    assert!(reasons.is_empty());
    let all = handlers(&config)?;
    let proxies: Vec<&Value> = all.iter().filter(|handler| handler["handler"] == "reverse_proxy").collect();
    let text = fs::read_to_string(CA_PEM)?;
    let der = check_der(&text)?.iter().map(|der| BASE64.encode(der)).collect::<Vec<_>>();
    assert_eq!(proxies.len(), PROXIED_ROUTES);
    assert_eq!(
        proxies.first().map(|proxy| &proxy["transport"]),
        Some(&json!({"protocol": "http", "tls": {"root_ca_pool": der, "server_name": SERVER_NAME}}))
    );
    assert!(proxies.get(1).is_some_and(|proxy| proxy.get("transport").is_none()));
    assert!(!config.to_string().contains("insecure_skip_verify"));
    Ok(())
}


#[test]
fn every_bad_upstream_tls_refuses_its_route_alone_with_the_fixed_text() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let good = ca_in(dir.path())?;
    let oversize = dir.path().join("big.pem");
    fs::write(&oversize, vec![b'A'; usize::try_from(MAX_CA_ROOT_BYTES)? + 1])?;
    let not_pem = dir.path().join("plain.txt");
    fs::write(&not_pem, "SECRET-MARKER not a pem")?;
    let key = dir.path().join("key.pem");
    fs::write(&key, "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n")?;
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(&good, &link)?;
    let fifo = dir.path().join("fifo.pem");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(made.success());
    let missing = dir.path().join("missing.pem");
    let odd_names = ["ca+A.pem", "ca A.pem", "caA.pem."].map(|name| dir.path().join(name));
    odd_names.iter().try_for_each(|odd| fs::copy(CA_PEM, odd).map(drop))?;
    let odd_routes = odd_names.iter().map(|odd| secured_route(&odd.to_string_lossy(), SERVER_NAME));
    let bad_routes: Vec<Value> = odd_routes
        .chain([
            secured_route(&oversize.to_string_lossy(), SERVER_NAME),
            secured_route(&not_pem.to_string_lossy(), SERVER_NAME),
            secured_route(&key.to_string_lossy(), SERVER_NAME),
            secured_route(&link.to_string_lossy(), SERVER_NAME),
            secured_route(&fifo.to_string_lossy(), SERVER_NAME),
            secured_route(&missing.to_string_lossy(), SERVER_NAME),
            secured_route("relative.pem", SERVER_NAME),
            secured_route("/a/../b.pem", SERVER_NAME),
            secured_route(&good, "bad name"),
            secured_route(&good, ""),
        ])
        .collect();
    bad_routes.iter().try_for_each(|route| -> Result<(), Box<dyn Error>> {
        let (config, reasons) = config_of(&routes_text(route))?;
        assert_eq!(reasons, vec![BAD_UPSTREAM_TLS], "{route}");
        assert_eq!(served_hosts(&config)?, vec!["plain.test".to_owned()]);
        assert!(!config.to_string().contains("SECRET-MARKER"));
        assert!(!config.to_string().contains("a.test"));
        Ok(())
    })
}


#[test]
fn a_malformed_upstream_tls_is_never_rendered_without_tls() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let good = ca_in(dir.path())?;
    let base = |tls: Value| json!({"hosts": ["a.test"], "backends": ["10.0.0.1:9443"], "upstream_tls": tls});
    let forms = [
        base(Value::Null),
        base(json!({})),
        base(json!({"ca_file": good})),
        base(json!({"server_name": SERVER_NAME})),
        base(json!({"ca_file": good, "server_name": SERVER_NAME, "insecure_skip_verify": true})),
        base(json!({"ca_file": 1, "server_name": SERVER_NAME})),
        base(json!("on")),
        base(json!([])),
    ];
    forms.iter().try_for_each(|route| -> Result<(), Box<dyn Error>> {
        let (config, reasons) = config_of(&routes_text(route))?;
        assert_eq!(reasons, vec!["malformed route"], "{route}");
        assert_eq!(served_hosts(&config)?, vec!["plain.test".to_owned()]);
        Ok(())
    })
}


#[test]
fn the_transport_is_counted_in_the_byte_budget_exactly() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = ca_in(dir.path())?;
    let text = json!({"routes": [secured_route(&path, SERVER_NAME)]}).to_string();
    let budget = |bytes: usize| Budget {
        upstreams: usize::MAX,
        bytes,
    };
    let everything = render_text_capped(&text, &budget(usize::MAX))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    let exact = render_text_capped(&text, &budget(total))?;
    let short = render_text_capped(&text, &budget(total - 1))?;
    assert!(exact.refused.is_empty());
    assert_eq!(
        short.refused.iter().map(|refusal| refusal.reason).collect::<Vec<_>>(),
        vec![TOO_MANY_BYTES]
    );
    Ok(())
}


#[test]
fn the_transport_is_counted_once_per_path_key() -> Result<(), Box<dyn Error>> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let path = ca_in(dir.path())?;
    let route = json!({"hosts": ["a.test"], "paths": ["/x", "/y"], "backends": ["10.0.0.1:9443"], "upstream_tls": {"ca_file": path, "server_name": SERVER_NAME}});
    let text = json!({"routes": [route]}).to_string();
    let rendered = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: usize::MAX,
        },
    )?;
    let total = serde_json::to_vec_pretty(&rendered.config)?.len() + 1;
    let exact = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: total,
        },
    )?;
    let short = render_text_capped(
        &text,
        &Budget {
            upstreams: usize::MAX,
            bytes: total - 1,
        },
    )?;
    assert!(exact.refused.is_empty());
    assert_eq!(short.refused.len(), 1);
    Ok(())
}
