use serde_json::{json, Value};
use std::error::Error;
use waf::limits::{ACCESS_LOGGER, ACCESS_LOGGER_FULL, ACCESS_LOG_FILE, ACCESS_LOG_MODE, APPSEC_SERVER_NAME, ROLL_KEEP, ROLL_KEEP_DAYS, ROLL_SIZE_MB};
use waf::model::Budget;
use waf::order::TOO_MANY_BYTES;
use waf::render::{render_text, render_text_capped};


const EXPECTED_LOGGING: &str = r#"{
  "logs": {
    "default": {
      "exclude": ["http.log.access.ostyr"],
      "encoder": {"format": "filter", "wrap": {"format": "json"}, "fields": {
        "request>headers": {"filter": "delete"},
        "resp_headers": {"filter": "delete"},
        "request>uri": {"filter": "regexp", "regexp": "\\?.*", "value": ""}
      }}
    },
    "ostyr_access": {
      "writer": {"output": "file", "filename": "/var/log/caddy/access.log", "roll_size_mb": 8, "roll_keep": 1, "roll_keep_days": 1,
                 "roll_gzip": false, "mode": "0640"},
      "encoder": {"format": "filter", "wrap": {"format": "json"}, "fields": {
        "request>headers": {"filter": "delete"},
        "resp_headers": {"filter": "delete"},
        "request>uri": {"filter": "regexp", "regexp": "\\?.*", "value": ""}
      }},
      "level": "INFO",
      "include": ["http.log.access.ostyr"]
    }
  }
}"#;


const EXPECTED_LOGGING_OFF: &str = r#"{
  "logs": {
    "default": {
      "encoder": {"format": "filter", "wrap": {"format": "json"}, "fields": {
        "request>headers": {"filter": "delete"},
        "resp_headers": {"filter": "delete"},
        "request>uri": {"filter": "regexp", "regexp": "\\?.*", "value": ""}
      }}
    }
  }
}"#;


const WORST_CASE_MIB: u32 = 24;


const VOLUME_MIB: u32 = 40;


const SERVER_COUNT: usize = 3;


const FILTERED_FIELDS: usize = 3;


const FIRST_PORT: u16 = 9443;


const SECOND_PORT: u16 = 9444;


const EXPECTED_ROLL_MB: u32 = 8;


const LIVE_AND_ROLLING: u32 = 2;


fn text(crowdsec: Option<bool>) -> String {
    let routes = json!([
        {"hosts": ["a.test"], "paths": ["/api"], "backends": ["10.0.0.1:9001"]},
        {"hosts": ["b.test"], "backends": ["10.0.0.2:9002"], "listen_port": FIRST_PORT},
        {"hosts": ["c.test"], "backends": ["10.0.0.3:9003"], "listen_port": SECOND_PORT}
    ]);
    match crowdsec {
        Some(enabled) => json!({"routes": routes, "crowdsec": {"enabled": enabled}}).to_string(),
        None => json!({"routes": routes}).to_string(),
    }
}


fn rendered(crowdsec: Option<bool>) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::to_value(&render_text(&text(crowdsec))?.config)?)
}


fn servers(value: &Value) -> Result<&serde_json::Map<String, Value>, Box<dyn Error>> {
    Ok(value.pointer("/apps/http/servers").and_then(Value::as_object).ok_or("no servers")?)
}


#[test]
fn enabled_renders_the_whole_access_logger_exactly() -> Result<(), Box<dyn Error>> {
    let value = rendered(Some(true))?;
    let expected: Value = serde_json::from_str(EXPECTED_LOGGING)?;
    assert_eq!(value.get("logging"), Some(&expected));
    Ok(())
}


#[test]
fn the_consts_pin_the_file_the_roll_bounds_and_the_mode() -> Result<(), Box<dyn Error>> {
    assert_eq!(ACCESS_LOG_FILE, "/var/log/caddy/access.log");
    assert_eq!(ACCESS_LOGGER_FULL, format!("http.log.access.{ACCESS_LOGGER}"));
    assert_eq!((ROLL_SIZE_MB, ROLL_KEEP, ROLL_KEEP_DAYS), (EXPECTED_ROLL_MB, 1, 1));
    assert_eq!(ACCESS_LOG_MODE, "0640");
    assert_eq!(ROLL_SIZE_MB * (ROLL_KEEP + LIVE_AND_ROLLING), WORST_CASE_MIB);
    assert_eq!(WORST_CASE_MIB.min(VOLUME_MIB), WORST_CASE_MIB);
    Ok(())
}


#[test]
fn the_writer_never_compresses_and_the_default_logger_leaves_the_access_lines_out() -> Result<(), Box<dyn Error>> {
    let value = rendered(Some(true))?;
    assert_eq!(value.pointer("/logging/logs/ostyr_access/writer/roll_gzip"), Some(&json!(false)));
    assert_eq!(value.pointer("/logging/logs/default/exclude"), Some(&json!([ACCESS_LOGGER_FULL])));
    assert_eq!(value.pointer("/logging/logs/ostyr_access/include"), Some(&json!([ACCESS_LOGGER_FULL])));
    Ok(())
}


#[test]
fn header_maps_and_the_query_are_cut_and_nothing_else_is_filtered() -> Result<(), Box<dyn Error>> {
    let value = rendered(Some(true))?;
    let fields = value
        .pointer("/logging/logs/ostyr_access/encoder/fields")
        .and_then(Value::as_object)
        .ok_or("no fields")?;
    assert_eq!(fields.len(), FILTERED_FIELDS);
    assert_eq!(fields.get("request>headers"), Some(&json!({"filter": "delete"})));
    assert_eq!(fields.get("resp_headers"), Some(&json!({"filter": "delete"})));
    assert_eq!(
        fields.get("request>uri"),
        Some(&json!({"filter": "regexp", "regexp": "\\?.*", "value": ""}))
    );
    Ok(())
}


#[test]
fn every_server_logs_under_the_access_logger_catch_all_included() -> Result<(), Box<dyn Error>> {
    let value = rendered(Some(true))?;
    let mut all = servers(&value)?.clone();
    let appsec = all.remove(APPSEC_SERVER_NAME).ok_or("no appsec server")?;
    assert!(appsec.get("logs").is_none());
    assert_eq!(all.len(), SERVER_COUNT);
    assert!(all
        .values()
        .all(|server| server.get("logs") == Some(&json!({"default_logger_name": ACCESS_LOGGER}))));
    Ok(())
}


#[test]
fn the_client_address_is_the_tcp_peer_never_a_header() -> Result<(), Box<dyn Error>> {
    let mut all = servers(&rendered(Some(true))?)?.clone();
    let appsec = all.remove(APPSEC_SERVER_NAME).ok_or("no appsec server")?;
    assert!(appsec.get("trusted_proxies").is_none() && appsec.get("client_ip_headers").is_none());
    let visited = serde_json::to_string(&all)?;
    assert!(!visited.contains("trusted_proxies") && !visited.contains("client_ip_headers"));
    Ok(())
}


#[test]
fn absent_or_disabled_renders_only_the_filtered_default_logger_and_no_server_logs() -> Result<(), Box<dyn Error>> {
    let absent = rendered(None)?;
    let disabled = rendered(Some(false))?;
    assert_eq!(absent, disabled);
    let expected: Value = serde_json::from_str(EXPECTED_LOGGING_OFF)?;
    assert_eq!(absent.get("logging"), Some(&expected));
    let text = serde_json::to_string(&absent)?;
    assert!(!text.contains("default_logger_name") && !text.contains("access.log") && !text.contains("ostyr_access"));
    assert!(servers(&absent)?.values().all(|server| server.get("logs").is_none()));
    Ok(())
}


fn budget(bytes: usize) -> Budget {
    Budget {
        upstreams: usize::MAX,
        bytes,
    }
}


#[test]
fn the_log_block_and_the_server_entries_are_counted_exactly_in_the_byte_budget() -> Result<(), Box<dyn Error>> {
    let everything = render_text_capped(&text(Some(true)), &budget(usize::MAX))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    assert!(render_text_capped(&text(Some(true)), &budget(total))?.refused.is_empty());
    let short = render_text_capped(&text(Some(true)), &budget(total - 1))?;
    let refusals: Vec<&str> = short.refused.iter().map(|refusal| refusal.reason).collect();
    assert_eq!(refusals, vec![TOO_MANY_BYTES]);
    Ok(())
}


#[test]
fn the_default_logger_carries_the_same_field_map_as_the_access_logger() -> Result<(), Box<dyn Error>> {
    let value = rendered(Some(true))?;
    let default = value.pointer("/logging/logs/default/encoder").ok_or("no default encoder")?;
    assert_eq!(Some(default), value.pointer("/logging/logs/ostyr_access/encoder"));
    assert_eq!(rendered(Some(false))?.pointer("/logging/logs/default/encoder"), Some(default));
    assert_eq!(rendered(None)?.pointer("/logging/logs/default/encoder"), Some(default));
    assert_eq!(default.pointer("/fields/request>headers"), Some(&json!({"filter": "delete"})));
    assert_eq!(default.pointer("/fields/resp_headers"), Some(&json!({"filter": "delete"})));
    assert_eq!(
        default.pointer("/fields/request>uri"),
        Some(&json!({"filter": "regexp", "regexp": "\\?.*", "value": ""}))
    );
    assert_eq!(
        default.pointer("/fields").and_then(Value::as_object).map(serde_json::Map::len),
        Some(FILTERED_FIELDS)
    );
    Ok(())
}


#[test]
fn the_default_logger_block_is_counted_in_the_byte_budget_with_crowdsec_off() -> Result<(), Box<dyn Error>> {
    let everything = render_text_capped(&text(None), &budget(usize::MAX))?;
    let total = serde_json::to_vec_pretty(&everything.config)?.len() + 1;
    assert!(render_text_capped(&text(None), &budget(total))?.refused.is_empty());
    let short = render_text_capped(&text(None), &budget(total - 1))?;
    assert_eq!(short.refused.len(), 1);
    Ok(())
}
