use serde_json::{json, Map, Value};
use siem_ingest::dead::{class_of_reason, class_text};
use siem_ingest::model::DeadLetterClass;
use siem_ingest::parse::{check_message, range_verdict, OUT_OF_RANGE_PREFIX};
use siem_ingest::range::{first_out_of_range, schema_name, value_fits};
use siem_schema::column::ColumnType;
use std::error::Error;


const CAP: usize = 100_000;


const OVER_U16: u64 = 65_536;


const OVER_U32: u64 = 4_294_967_296;


const UNDER_I32: i64 = -2_147_483_649;


const OVER_I32: i64 = 99_999_999_999;


const INTEGRAL_FLOAT: f64 = 1.0;


fn event(extra: &str) -> String {
    format!(r#"{{"@timestamp":"2026-01-01T00:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event"}},{extra}}}"#)
}


fn verdict(extra: &str) -> Result<(), String> {
    check_message(event(extra).as_bytes(), CAP).map(|_| ())
}


fn refused(extra: &str) -> Result<String, Box<dyn Error>> {
    verdict(extra).err().ok_or_else(|| "accepted".into())
}


#[test]
fn every_hostile_port_is_refused_by_schema_name() -> Result<(), Box<dyn Error>> {
    let values = ["99999", "-1", "65536", "1.5", "80.0", "1e2", "-0.0", r#""80""#, "[80]"];
    for value in values {
        let text = format!(r#""source.port":{value}"#);
        assert_eq!(refused(&text)?, "out_of_range:source.port", "{value}");
    }
    assert_eq!(refused(r#""destination":{"port":65536}"#)?, "out_of_range:destination.port");
    Ok(())
}


#[test]
fn good_values_and_null_are_accepted() -> Result<(), Box<dyn Error>> {
    assert!(verdict(r#""source.port":80"#).is_ok());
    assert!(verdict(r#""source.port":65535"#).is_ok());
    assert!(verdict(r#""source.port":null"#).is_ok());
    assert!(verdict(r#""ostyr.update.exit_code":-2147483648"#).is_ok());
    assert!(verdict(r#""ostyr.update.exit_code":2147483647"#).is_ok());
    assert!(verdict(r#""process.pid":4294967295"#).is_ok());
    assert!(verdict(r#""event.sequence":18446744073709551615"#).is_ok());
    assert!(verdict(r#""message":12345678901234567890123"#).is_ok());
    for column in ["source.port", "process.pid", "event.sequence", "ostyr.update.exit_code"] {
        assert!(verdict(&format!(r#""{column}":true"#)).is_ok(), "{column}");
        assert!(verdict(&format!(r#""{column}":false"#)).is_ok(), "{column}");
    }
    Ok(())
}


#[test]
fn each_integer_column_type_has_its_own_bound() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        refused(&format!(r#""ostyr.update.exit_code":{OVER_I32}"#))?,
        "out_of_range:ostyr.update.exit_code"
    );
    assert_eq!(
        refused(&format!(r#""ostyr.update.exit_code":{UNDER_I32}"#))?,
        "out_of_range:ostyr.update.exit_code"
    );
    assert_eq!(refused(&format!(r#""process.pid":{OVER_U32}"#))?, "out_of_range:process.pid");
    assert_eq!(refused(r#""event.sequence":18446744073709551616"#)?, "out_of_range:event.sequence");
    assert_eq!(refused(r#""event.sequence":-1"#)?, "out_of_range:event.sequence");
    Ok(())
}


#[test]
fn the_flattened_row_decides_not_the_written_key() -> Result<(), Box<dyn Error>> {
    assert!(verdict(r#""source.port":99999,"source":{"port":80}"#).is_ok());
    assert!(verdict(r#""source":{"port":80},"source.port":99999"#).is_ok());
    assert_eq!(refused(r#""source":{"port":99999},"source.port":80"#)?, "out_of_range:source.port");
    assert_eq!(refused(r#""source":{"port":99999}"#)?, "out_of_range:source.port");
    assert_eq!(refused(r#""source.port":99999"#)?, "out_of_range:source.port");
    Ok(())
}


#[test]
fn the_first_bad_column_in_schema_order_is_named() -> Result<(), Box<dyn Error>> {
    assert_eq!(refused(r#""destination.port":99999,"source.port":99999"#)?, "out_of_range:source.port");
    Ok(())
}


#[test]
fn an_unreadable_number_in_any_field_is_a_per_event_not_ecs_refusal() -> Result<(), Box<dyn Error>> {
    assert!(refused(r#""unknown":1e309"#)?.starts_with("not an ECS document: "));
    assert!(range_verdict(b"not json")
        .err()
        .ok_or("accepted")?
        .starts_with("not an ECS document: Syntax"));
    Ok(())
}


#[test]
fn the_reason_never_carries_the_value() -> Result<(), Box<dyn Error>> {
    let reason = refused(r#""source.port":987654321"#)?;
    assert!(!reason.contains("987654321"));
    assert_eq!(reason, format!("{OUT_OF_RANGE_PREFIX}source.port"));
    Ok(())
}


#[test]
fn the_prefix_constant_ties_the_reason_to_the_class() -> Result<(), Box<dyn Error>> {
    let class = class_of_reason(&refused(r#""source.port":99999"#)?);
    assert_eq!(class, DeadLetterClass::OutOfRange("source.port"));
    assert_eq!(class_text(&class), "out_of_range:source.port");
    assert_eq!(class_of_reason("out_of_range:not.a.column"), DeadLetterClass::Other);
    assert_eq!(class_of_reason("out_of_range:"), DeadLetterClass::Other);
    Ok(())
}


#[test]
fn the_schema_name_is_the_static_one() -> Result<(), Box<dyn Error>> {
    assert_eq!(schema_name("source.port"), Some("source.port"));
    assert_eq!(schema_name("source.nothing"), None);
    Ok(())
}


#[test]
fn value_fits_covers_every_type_family() -> Result<(), Box<dyn Error>> {
    assert!(value_fits(ColumnType::UInt8, &json!(u8::MAX)));
    assert!(value_fits(ColumnType::UInt8, &Value::Null));
    assert!(value_fits(ColumnType::UInt8, &json!(true)));
    assert!(!value_fits(ColumnType::UInt8, &json!("1")));
    assert!(!value_fits(ColumnType::UInt8, &json!(u16::from(u8::MAX) + 1)));
    assert!(value_fits(ColumnType::UInt16, &json!(u16::MAX)));
    assert!(value_fits(ColumnType::UInt16, &Value::Null));
    assert!(!value_fits(ColumnType::UInt16, &json!(OVER_U16)));
    assert!(value_fits(ColumnType::UInt32, &Value::Null));
    assert!(!value_fits(ColumnType::UInt32, &json!(OVER_U32)));
    assert!(value_fits(ColumnType::UInt64, &json!(u64::MAX)));
    assert!(value_fits(ColumnType::UInt64, &Value::Null));
    assert!(!value_fits(ColumnType::UInt64, &json!(INTEGRAL_FLOAT)));
    assert!(value_fits(ColumnType::Int32, &json!(i32::MIN)));
    assert!(value_fits(ColumnType::Int32, &Value::Null));
    assert!(!value_fits(ColumnType::Int32, &json!("1")));
    assert!(value_fits(ColumnType::Text, &json!(1)));
    assert!(value_fits(ColumnType::Float64, &json!("x")));
    Ok(())
}


#[test]
fn an_empty_row_has_nothing_out_of_range() -> Result<(), Box<dyn Error>> {
    assert_eq!(first_out_of_range(&Map::new()), None);
    Ok(())
}


#[test]
fn the_executable_cut_flag_is_a_byte_and_the_container_counts_are_unsigned() -> Result<(), Box<dyn Error>> {
    assert!(verdict(r#""process":{"executable_cut":1}"#).is_ok());
    assert!(verdict(r#""process":{"executable_cut":null}"#).is_ok());
    assert_eq!(refused(r#""process":{"executable_cut":256}"#)?, "out_of_range:process.executable_cut");
    assert!(verdict(r#""ostyr":{"exec_probe":{"container_gone":3,"container_unreadable":2}}"#).is_ok());
    assert_eq!(
        refused(r#""ostyr.exec_probe.container_gone":-1"#)?,
        "out_of_range:ostyr.exec_probe.container_gone"
    );
    Ok(())
}
