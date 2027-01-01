use dhcp_kea::sources::{parse_allowlist, Allowlist};
use serde_json::{json, Value};
use siem_ingest::model::Delivery;
use std::error::Error;


pub const TENANT: &str = "acme";


pub const AGENT: &str = "site1";


pub const OTHER_AGENT: &str = "site2";


pub const START_SECONDS: i64 = 1_796_979_600;


pub const END_SECONDS: i64 = 1_796_983_200;


pub const STORED_NANOS: u64 = 1_796_983_230_000_000_000;


pub const LIST_TEXT: &str = "site1 10.0.0.0/8\nsite2 192.168.0.0/16 fd00::/8\n";


pub const NANOS_PER_SECOND: u64 = 1_000_000_000;


pub fn list() -> Result<Allowlist, Box<dyn Error>> {
    Ok(parse_allowlist(LIST_TEXT.as_bytes(), "test")?)
}


pub fn event(address: &str, mac: &str) -> Value {
    json!({
        "@timestamp": "2026-12-11T10:00:00Z",
        "ecs": {"version": "8.11"},
        "event": {
            "kind": "event",
            "category": ["network"],
            "type": ["info"],
            "action": "lease-assigned",
            "dataset": "kea.lease",
            "module": "kea",
            "start": "2026-12-11T09:00:00Z",
            "end": "2026-12-11T10:00:00Z"
        },
        "host": {"hostname": "pc01"},
        "source": {"ip": address, "mac": mac},
        "labels": {"subnet_id": "1", "ostyr_producer": "site-collector/kea"},
        "tenant": TENANT
    })
}


pub fn delivery_of(token: u64, agent: &str, payload: Vec<u8>) -> Delivery {
    Delivery {
        subject: format!("events.{TENANT}"),
        payload,
        token,
        message_ids: vec![format!("{TENANT}:{agent}:{token}:0")],
        stored_nanos: Some(STORED_NANOS),
        stream_sequence: Some(token),
    }
}


pub fn delivery(token: u64, agent: &str, event: &Value) -> Delivery {
    delivery_of(token, agent, event.to_string().into_bytes())
}


pub fn set(event: &mut Value, pointer: &str, value: Value) -> Result<(), Box<dyn Error>> {
    *event.pointer_mut(pointer).ok_or("no such pointer")? = value;
    Ok(())
}


pub fn put(event: &mut Value, parent: &str, key: &str, value: Value) -> Result<(), Box<dyn Error>> {
    event
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .ok_or("no such parent")?
        .insert(key.to_owned(), value);
    Ok(())
}


pub fn remove(event: &mut Value, parent: &str, key: &str) -> Result<(), Box<dyn Error>> {
    event
        .pointer_mut(parent)
        .and_then(Value::as_object_mut)
        .ok_or("no such parent")?
        .remove(key);
    Ok(())
}
