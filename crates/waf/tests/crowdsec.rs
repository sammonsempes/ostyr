use serde_json::{json, Value};
use std::error::Error;
use waf::error::WafError;
use waf::limits::{
    API_KEY_PLACEHOLDER, APPSEC_MAX_BODY_BYTES, APPSEC_PORT, APPSEC_URL, CROWDSEC_ADDRESS, KEY_FILE, KEY_STAND_IN, LAPI_PORT, LAPI_URL,
};
use waf::model::Budget;
use waf::order::TOO_MANY_BYTES;
use waf::render::{render_text, render_text_capped};
use waf::validate::{check_backend, BAD_BACKEND};


const PROXIED_HANDLERS: [&str; 3] = ["crowdsec", "appsec", "reverse_proxy"];


const PROXIED_ROUTES: usize = 2;


const LEADING_ROUTES: usize = 2;


const UNPROXIED_ROUTES: usize = 3;


const THIRD_ROUTE: usize = 2;


const BODY_CAP: u64 = 16_384;


const CORE_API_BODY_LIMIT_BYTES: u64 = 16_384;


fn routes() -> Value {
    json!([
        {"hosts": ["a.test"], "paths": ["/api"], "backends": ["10.0.0.1:9001"]},
        {"hosts": ["b.test"], "backends": ["10.0.0.2:9002"]}
    ])
}


fn text_with(section: Option<Value>) -> String {
    match section {
        Some(value) => json!({"routes": routes(), "crowdsec": value}).to_string(),
        None => json!({"routes": routes()}).to_string(),
    }
}


fn rendered_value(text: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::to_value(&render_text(text)?.config)?)
}


fn handlers_of(route: &Value) -> Result<Vec<&str>, Box<dyn Error>> {
    let handlers = route.get("handle").and_then(Value::as_array).ok_or("no handle list")?;
    Ok(handlers
        .iter()
        .filter_map(|handler| handler.get("handler").and_then(Value::as_str))
        .collect())
}


fn all_handlers(value: &Value) -> Result<Vec<Vec<&str>>, Box<dyn Error>> {
    server_routes(value)?.iter().map(handlers_of).collect()
}


fn server_routes(value: &Value) -> Result<&Vec<Value>, Box<dyn Error>> {
    Ok(value
        .pointer("/apps/http/servers/main/routes")
        .and_then(Value::as_array)
        .ok_or("no routes")?)
}


#[test]
fn the_consts_name_the_crowdsec_address_and_the_ports_they_are_refused_for() -> Result<(), Box<dyn Error>> {
    assert_eq!(CROWDSEC_ADDRESS, "172.29.75.11");
    assert_eq!(LAPI_URL, format!("http://{CROWDSEC_ADDRESS}:{LAPI_PORT}"));
    assert_eq!(APPSEC_URL, format!("http://{CROWDSEC_ADDRESS}:{APPSEC_PORT}"));
    assert_eq!(API_KEY_PLACEHOLDER, format!("{{file.{KEY_FILE}}}"));
    Ok(())
}


#[test]
fn enabled_renders_the_bouncer_app_with_the_crowdsec_urls_fail_closed_and_the_key_placeholder_only() -> Result<(), Box<dyn Error>> {
    let value = rendered_value(&text_with(Some(json!({"enabled": true}))))?;
    let app = value.pointer("/apps/crowdsec").ok_or("no crowdsec app")?;
    assert_eq!(app.get("api_url").and_then(Value::as_str), Some(LAPI_URL));
    assert_eq!(app.get("appsec_url").and_then(Value::as_str), Some(APPSEC_URL));
    assert_eq!(app.get("api_key").and_then(Value::as_str), Some(API_KEY_PLACEHOLDER));
    assert_eq!(API_KEY_PLACEHOLDER, "{file./etc/ostyr-waf/crowdsec/bouncer.key}");
    let text = serde_json::to_string(&value)?;
    assert!(!text.contains("CROWDSEC_API_KEY") && !text.contains(KEY_STAND_IN) && !text.contains("127.0.0.1:8081"));
    assert_eq!(app.get("enable_hard_fails"), Some(&json!(false)));
    assert_eq!(app.get("appsec_fail_open"), Some(&json!(false)));
    assert_eq!(app.get("appsec_max_body_bytes"), Some(&json!(BODY_CAP)));
    assert_eq!(app.get("appsec_timeout"), Some(&json!("2s")));
    Ok(())
}


#[test]
fn proxied_routes_run_the_bouncer_then_appsec_then_the_proxy_and_the_answer_routes_never_do() -> Result<(), Box<dyn Error>> {
    let value = rendered_value(&text_with(Some(json!({"enabled": true}))))?;
    let listed = all_handlers(&value)?;
    let first = listed.first().ok_or("no routes")?;
    let last = listed.last().ok_or("no routes")?;
    assert_eq!(first, &vec!["static_response"]);
    assert_eq!(last, &vec!["static_response"]);
    assert_eq!(listed.get(1), Some(&vec!["headers"]));
    let proxied: Vec<&Vec<&str>> = listed.iter().skip(LEADING_ROUTES).take(listed.len() - UNPROXIED_ROUTES).collect();
    assert_eq!(proxied.len(), PROXIED_ROUTES);
    assert!(proxied.iter().all(|handlers| **handlers == PROXIED_HANDLERS));
    Ok(())
}


#[test]
fn disabled_or_absent_renders_no_app_and_no_guard_and_the_same_document() -> Result<(), Box<dyn Error>> {
    let absent = rendered_value(&text_with(None))?;
    let disabled = rendered_value(&text_with(Some(json!({"enabled": false}))))?;
    assert_eq!(absent, disabled);
    assert!(absent.pointer("/apps/crowdsec").is_none());
    let listed = all_handlers(&absent)?;
    assert!(listed
        .iter()
        .all(|handlers| !handlers.contains(&"crowdsec") && !handlers.contains(&"appsec")));
    Ok(())
}


#[test]
fn the_section_holds_enabled_only_and_any_other_key_refuses_the_file() -> Result<(), Box<dyn Error>> {
    let marker = "http://10.0.0.5:7422/marker-url";
    let sections = [
        json!({"enabled": true, "appsec_url": marker}),
        json!({"enabled": true, "api_url": marker}),
        json!({"enabled": true, "api_key": marker}),
        json!({"enabled": true, "api_key_file": marker}),
        json!({"enabled": true, "mode": marker}),
        json!({"appsec_url": marker}),
        json!({}),
        json!(marker),
    ];
    sections.iter().for_each(|section| {
        let outcome = render_text(&text_with(Some(section.clone())));
        assert!(matches!(outcome, Err(WafError::Config(_))), "{section} {outcome:?}");
        let text = format!("{outcome:?}");
        assert!(!text.contains("marker-url"), "{text}");
    });
    Ok(())
}


#[test]
fn a_backend_on_the_local_api_or_appsec_port_is_refused_alone_and_a_remote_one_is_not() -> Result<(), Box<dyn Error>> {
    ["127.0.0.1", "localhost", "0.0.0.0", "a.localhost", "2130706433"]
        .iter()
        .for_each(|host| {
            assert_eq!(check_backend(&format!("{host}:{LAPI_PORT}")), Err(BAD_BACKEND));
            assert_eq!(check_backend(&format!("{host}:{APPSEC_PORT}")), Err(BAD_BACKEND));
        });
    assert_eq!(check_backend(&format!("10.0.0.1:{LAPI_PORT}"))?, format!("10.0.0.1:{LAPI_PORT}"));
    assert_eq!(check_backend(&format!("a.test:{APPSEC_PORT}"))?, format!("a.test:{APPSEC_PORT}"));
    let text = json!({"routes": [
        {"hosts": ["bad.test"], "backends": [format!("127.0.0.1:{LAPI_PORT}")]},
        {"hosts": ["good.test"], "backends": ["10.0.0.1:9001"]}
    ]})
    .to_string();
    let rendered = render_text(&text)?;
    assert_eq!(rendered.refused.len(), 1);
    assert_eq!(
        rendered.refused.first().map(|refusal| (refusal.index, refusal.reason)),
        Some((0, BAD_BACKEND))
    );
    Ok(())
}


fn budget(bytes: usize) -> Budget {
    Budget {
        upstreams: usize::MAX,
        bytes,
    }
}


#[test]
fn the_byte_budget_is_exact_with_the_guard_handlers() -> Result<(), Box<dyn Error>> {
    let text = json!({"crowdsec": {"enabled": true}, "routes": [
        {"hosts": ["a.test"], "paths": ["/a", "/b"], "backends": ["10.0.0.1:9001"]},
        {"hosts": ["b.test"], "paths": ["/a", "/b"], "backends": ["10.0.0.1:9001"]},
        {"hosts": ["c.test"], "paths": ["/a", "/b"], "backends": ["10.0.0.1:9001"]}
    ]})
    .to_string();
    let everything = render_text_capped(&text, &budget(usize::MAX))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    let exact = render_text_capped(&text, &budget(total))?;
    assert!(exact.refused.is_empty());
    let short = render_text_capped(&text, &budget(total - 1))?;
    let refusals: Vec<(usize, &str)> = short.refused.iter().map(|refusal| (refusal.index, refusal.reason)).collect();
    assert_eq!(refusals, vec![(THIRD_ROUTE, TOO_MANY_BYTES)]);
    Ok(())
}


#[test]
fn the_appsec_body_cap_equals_the_core_api_body_limit_literal_pin() -> Result<(), Box<dyn Error>> {
    assert_eq!(APPSEC_MAX_BODY_BYTES, CORE_API_BODY_LIMIT_BYTES);
    Ok(())
}
