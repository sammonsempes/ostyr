use core_export::ecs::{blank_event, to_json, ContainerFields, ServiceFields};
use std::error::Error;
use time::OffsetDateTime;


const FIXED_UNIX: i64 = 1_700_000_000;


#[test]
fn container_and_service_flatten_to_the_dotted_ingest_columns() -> Result<(), Box<dyn Error>> {
    let mut event = blank_event(OffsetDateTime::from_unix_timestamp(FIXED_UNIX)?);
    event.container = Some(ContainerFields {
        id: Some("abc123".to_owned()),
        name: Some("web".to_owned()),
        runtime: Some("docker".to_owned()),
    });
    event.service = Some(ServiceFields {
        name: Some("nginx".to_owned()),
    });
    let row = siem_ingest::clickhouse::flatten_event(to_json(&event)?.as_bytes())?;
    let read = |key: &str| row.get(key).and_then(serde_json::Value::as_str).map(str::to_owned);
    assert_eq!(read("container.id").as_deref(), Some("abc123"));
    assert_eq!(read("container.name").as_deref(), Some("web"));
    assert_eq!(read("container.runtime").as_deref(), Some("docker"));
    assert_eq!(read("service.name").as_deref(), Some("nginx"));
    Ok(())
}
