use serde_json::Value;
use siem_ingest::clickhouse::{
    classify_reply, classify_transport, exception_code, failure_class, flatten_event, insert_query, join_key, read_secret, render_rows,
    EXCEPTION_CODE_HEADER, MAX_PASSWORD_BYTES,
};
use siem_ingest::error::{InsertClass, InsertError, SettingsError};
use siem_ingest::model::{ClaimCounts, Document, RepairCounts};
use siem_ingest::settings::{check_url, settings_state, validate_settings, IngestSettings, MAX_URL_BYTES};
use std::error::Error;
use std::io::{self, Read};
use std::path::PathBuf;
use time::OffsetDateTime;
use ureq::http::{HeaderMap, HeaderValue, StatusCode};


const NESTED: &str = r#"{"@timestamp":"2026-01-01T00:00:00Z","event":{"category":["process"],"kind":"event"},"tenant":"evil","tenant_tier":"gold"}"#;


const PARSE_CODE: u32 = 27;


const SIZES_CODE: u32 = 190;


const OTHER_CODE: u32 = 1;


const TWO_ROWS: usize = 2;


const BAD_BYTE: u8 = 0xff;


const BAD_HEADER_BYTE: u8 = 0xfa;


pub struct FailingReader;


impl Read for FailingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read failed"))
    }
}


fn document(text: &str) -> Document {
    Document {
        payload: text.as_bytes().to_vec(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: None,
    }
}


fn invalid_field(settings: &IngestSettings) -> Option<&'static str> {
    match validate_settings(settings) {
        Err(SettingsError::Invalid { field, .. }) | Err(SettingsError::OutOfRange { field, .. }) => Some(field),
        _ => None,
    }
}


#[test]
fn flatten_turns_nested_objects_into_dotted_keys() -> Result<(), Box<dyn Error>> {
    let flat = flatten_event(NESTED.as_bytes())?;
    assert_eq!(flat.get("event.kind"), Some(&Value::String("event".to_owned())));
    assert!(flat.get("event.category").is_some_and(Value::is_array));
    assert!(flat.contains_key("@timestamp"));
    assert_eq!(join_key("", "a"), "a");
    assert_eq!(join_key("a", "b"), "a.b");
    assert!(flatten_event(b"{").is_err());
    Ok(())
}


#[test]
fn tenant_column_comes_from_the_subject_and_tier_never_from_the_body() -> Result<(), Box<dyn Error>> {
    let (body, ignored) = render_rows("tenant-a", &[document(NESTED), document(NESTED)])?;
    assert_eq!(
        ignored,
        ClaimCounts {
            tenant: TWO_ROWS,
            tenant_tier: TWO_ROWS,
            repaired: RepairCounts {
                padded: TWO_ROWS,
                ..RepairCounts::default()
            },
            ..ClaimCounts::default()
        }
    );
    let text = String::from_utf8(body)?;
    let rows: Vec<Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    assert_eq!(rows.len(), TWO_ROWS);
    assert!(rows.iter().all(|row| row.get("tenant") == Some(&Value::String("tenant-a".to_owned()))));
    assert!(rows.iter().all(|row| row.get("tenant_tier").is_none()));
    assert!(render_rows("tenant-a", &[document("{")]).is_err());
    Ok(())
}


#[test]
fn secret_file_is_bounded_and_trimmed() -> Result<(), Box<dyn Error>> {
    assert_eq!(read_secret(&b"s3cret\r\n"[..])?, "s3cret");
    let exact = vec![b'a'; usize::try_from(MAX_PASSWORD_BYTES)?];
    assert_eq!(read_secret(&exact[..])?.len(), exact.len());
    let over = vec![b'a'; usize::try_from(MAX_PASSWORD_BYTES)? + 1];
    assert!(matches!(read_secret(&over[..]), Err(InsertError::CredentialsTooLarge)));
    assert!(matches!(read_secret(FailingReader), Err(InsertError::Credentials(_))));
    assert!(matches!(read_secret(&[BAD_BYTE][..]), Err(InsertError::Credentials(_))));
    Ok(())
}


#[test]
fn replies_map_to_fixed_classes() -> Result<(), Box<dyn Error>> {
    assert_eq!(classify_reply(StatusCode::OK, None), None);
    assert_eq!(classify_reply(StatusCode::BAD_REQUEST, Some(PARSE_CODE)), Some(InsertClass::ParseError));
    assert_eq!(
        failure_class(StatusCode::INTERNAL_SERVER_ERROR, Some(PARSE_CODE)),
        InsertClass::ParseError
    );
    assert_eq!(
        failure_class(StatusCode::INTERNAL_SERVER_ERROR, Some(OTHER_CODE)),
        InsertClass::Unavailable
    );
    assert_eq!(
        failure_class(StatusCode::INTERNAL_SERVER_ERROR, Some(SIZES_CODE)),
        InsertClass::ParseError
    );
    assert_eq!(failure_class(StatusCode::UNAUTHORIZED, None), InsertClass::Unauthorized);
    assert_eq!(failure_class(StatusCode::FORBIDDEN, None), InsertClass::Unauthorized);
    assert_eq!(failure_class(StatusCode::REQUEST_TIMEOUT, None), InsertClass::Timeout);
    assert_eq!(failure_class(StatusCode::GATEWAY_TIMEOUT, None), InsertClass::Timeout);
    assert_eq!(failure_class(StatusCode::TOO_MANY_REQUESTS, None), InsertClass::Unavailable);
    assert_eq!(failure_class(StatusCode::NOT_FOUND, None), InsertClass::Rejected);
    Ok(())
}


#[test]
fn transport_errors_map_to_timeout_or_unavailable() -> Result<(), Box<dyn Error>> {
    assert_eq!(classify_transport(&ureq::Error::Timeout(ureq::Timeout::Global)), InsertClass::Timeout);
    assert_eq!(classify_transport(&ureq::Error::ConnectionFailed), InsertClass::Unavailable);
    Ok(())
}


#[test]
fn exception_code_is_read_from_the_header_only_when_numeric() -> Result<(), Box<dyn Error>> {
    let mut headers = HeaderMap::new();
    assert_eq!(exception_code(&headers), None);
    headers.insert(EXCEPTION_CODE_HEADER, HeaderValue::from_static("27"));
    assert_eq!(exception_code(&headers), Some(PARSE_CODE));
    headers.insert(EXCEPTION_CODE_HEADER, HeaderValue::from_static("soon"));
    assert_eq!(exception_code(&headers), None);
    headers.insert(EXCEPTION_CODE_HEADER, HeaderValue::from_bytes(&[BAD_HEADER_BYTE])?);
    assert_eq!(exception_code(&headers), None);
    Ok(())
}


#[test]
fn query_names_the_validated_table() -> Result<(), Box<dyn Error>> {
    assert_eq!(insert_query(&IngestSettings::default()), "INSERT INTO `events` FORMAT JSONEachRow");
    Ok(())
}


#[test]
fn connection_settings_are_validated() -> Result<(), Box<dyn Error>> {
    assert!(validate_settings(&IngestSettings::default()).is_ok());
    let loopback = IngestSettings {
        clickhouse_url: "http://127.0.0.1:8123".to_owned(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&loopback), None);
    let localhost = IngestSettings {
        clickhouse_url: "http://localhost:8123".to_owned(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&localhost), None);
    let plain = IngestSettings {
        clickhouse_url: "http://db.example:8123".to_owned(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&plain), Some("clickhouse_url"));
    [
        "http://localhost.evil.test:8123",
        "http://127.0.0.1@evil.test:8123",
        "ftp://127.0.0.1",
        "https://user:pass@db.example:8443",
        "http://user@127.0.0.1:8123",
        "https://db.example:8443/?password=x",
        "https://db.example:8443/#fragment",
        "https://",
        "not a url",
    ]
    .into_iter()
    .try_for_each(|url| {
        let spoofed = IngestSettings {
            clickhouse_url: url.to_owned(),
            ..IngestSettings::default()
        };
        assert_eq!(invalid_field(&spoofed), Some("clickhouse_url"), "{url}");
        Ok::<(), Box<dyn Error>>(())
    })?;
    let ipv6 = IngestSettings {
        clickhouse_url: "http://[::1]:8123".to_owned(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&ipv6), None);
    let empty_ca = IngestSettings {
        clickhouse_ca_file: Some(PathBuf::new()),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&empty_ca), Some("clickhouse_ca_file"));
    let named_ca = IngestSettings {
        clickhouse_ca_file: Some(PathBuf::from("/etc/ostyr-lab/ca.pem")),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&named_ca), None);
    assert!(settings_state(&named_ca)
        .get("clickhouse_ca_file")
        .is_some_and(|value| value == "/etc/ostyr-lab/ca.pem"));
    let table = IngestSettings {
        clickhouse_table: "events; DROP".to_owned(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&table), Some("clickhouse_table"));
    let database = IngestSettings {
        clickhouse_database: String::new(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&database), Some("clickhouse_database"));
    let user = IngestSettings {
        clickhouse_user: String::new(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&user), Some("clickhouse_user"));
    let password = IngestSettings {
        clickhouse_password_file: PathBuf::new(),
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&password), Some("clickhouse_password_file"));
    let timeout = IngestSettings {
        insert_timeout_ms: 0,
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&timeout), Some("insert_timeout_ms"));
    let tenant = IngestSettings {
        max_tenant_bytes: 0,
        ..IngestSettings::default()
    };
    assert_eq!(invalid_field(&tenant), Some("max_tenant_bytes"));
    Ok(())
}


#[test]
fn credentials_are_a_path_in_the_state_never_inline() -> Result<(), Box<dyn Error>> {
    let state = settings_state(&IngestSettings::default());
    assert!(state.contains_key("clickhouse_password_file"));
    assert!(!state.contains_key("clickhouse_password"));
    Ok(())
}


#[test]
fn clickhouse_url_length_is_bounded() -> Result<(), Box<dyn Error>> {
    let prefix = "https://db.example:8443/";
    let at_cap = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
    let over_cap = format!("{at_cap}a");
    assert_eq!(at_cap.len(), MAX_URL_BYTES);
    assert!(check_url(&at_cap).is_ok());
    let refused = check_url(&over_cap).err().map(|error| error.to_string());
    assert!(refused.as_ref().is_some_and(|text| text.contains("clickhouse_url")));
    assert!(refused.is_some_and(|text| !text.contains(&over_cap)));
    Ok(())
}


#[cfg(unix)]
const LAX_MODE: u32 = 0o644;


#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;


#[cfg(unix)]
#[test]
fn a_lax_symlinked_or_fifo_password_file_is_refused() -> Result<(), Box<dyn Error>> {
    use siem_ingest::clickhouse::read_password;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir()?;
    let lax = dir.path().join("lax");
    std::fs::write(&lax, "lax-secret-644")?;
    std::fs::set_permissions(&lax, std::fs::Permissions::from_mode(LAX_MODE))?;
    let refused = read_password(&lax).err().ok_or("accepted")?;
    assert!(matches!(refused, InsertError::CredentialsFile(_)));
    let shown = format!("{refused} {:?}", std::error::Error::source(&refused));
    assert!(shown.contains(&lax.display().to_string()));
    assert!(!shown.contains("lax-secret-644"));
    let private = dir.path().join("private");
    std::fs::write(&private, "other-secret")?;
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(PRIVATE_MODE))?;
    let link = dir.path().join("link");
    symlink(&private, &link)?;
    assert!(matches!(read_password(&link), Err(InsertError::CredentialsFile(_))));
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(matches!(read_password(&fifo), Err(InsertError::CredentialsFile(_))));
    assert!(matches!(read_password(&dir.path().join("none")), Err(InsertError::Credentials(_))));
    Ok(())
}


fn rendered_rows(documents: &[Document]) -> Result<(Vec<Value>, ClaimCounts), Box<dyn Error>> {
    let (body, ignored) = render_rows("tenant-a", documents)?;
    let rows: Vec<Value> = String::from_utf8(body)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    Ok((rows, ignored))
}


fn with_agent(text: &str, agent: Option<&str>) -> Document {
    Document {
        agent_id: agent.map(str::to_owned),
        ..document(text)
    }
}


#[test]
fn agent_id_is_the_header_id_or_empty_and_a_payload_claim_is_removed_and_counted() -> Result<(), Box<dyn Error>> {
    let forms = [
        r#"{"agent.id":"victim"}"#,
        r#"{"agent":{"id":"victim"}}"#,
        r#"{"agent.id":7}"#,
        r#"{"agent.id":{"x":"victim"}}"#,
        r#"{"agent.id":"dotted","agent":{"id":"nested"}}"#,
        r#"{"agent.id":["victim"]}"#,
        r#"{"agent.id.x":"victim"}"#,
    ];
    let documents: Vec<Document> = forms.iter().map(|form| with_agent(form, Some("real"))).collect();
    let (rows, ignored) = rendered_rows(&documents)?;
    assert_eq!(ignored.agent_id, forms.len());
    assert!(
        rows.iter().all(|row| row.get("agent.id") == Some(&Value::String("real".to_owned()))),
        "{rows:?}"
    );
    assert!(rows
        .iter()
        .all(|row| row.as_object().is_some_and(|map| !map.keys().any(|key| key.starts_with("agent.id.")))));
    let (empty, none_ignored) = rendered_rows(&[with_agent(r#"{"agent.id":"victim"}"#, None), with_agent("{}", None)])?;
    assert_eq!(none_ignored.agent_id, 1);
    assert!(
        empty.iter().all(|row| row.get("agent.id") == Some(&Value::String(String::new()))),
        "{empty:?}"
    );
    let (neighbour, none) = rendered_rows(&[with_agent(r#"{"agent":{"identity":"x","idx":"y"}}"#, Some("real"))])?;
    assert_eq!(none, ClaimCounts::default());
    assert!(neighbour
        .iter()
        .all(|row| row.get("agent.identity").is_some() && row.get("agent.idx").is_some()));
    Ok(())
}
