use serde_json::Value;
use siem_ingest::clickhouse::{claim_of, render_rows, KeyClaim};
use siem_ingest::model::{ClaimCounts, Document};
use std::error::Error;
use time::OffsetDateTime;


const THREE: usize = 3;


const FOUR: usize = 4;


fn document(text: &str) -> Document {
    Document {
        payload: text.as_bytes().to_vec(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity: None,
        agent_id: Some("real".to_owned()),
    }
}


fn rendered(texts: &[&str]) -> Result<(Vec<Value>, ClaimCounts), Box<dyn Error>> {
    let documents: Vec<Document> = texts.iter().map(|text| document(text)).collect();
    let (body, counts) = render_rows("tenant-a", &documents)?;
    let rows: Vec<Value> = String::from_utf8(body)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    Ok((rows, counts))
}


fn only_authoritative(row: &Value) -> bool {
    row.get("tenant") == Some(&Value::String("tenant-a".to_owned()))
        && row.get("agent.id") == Some(&Value::String("real".to_owned()))
        && row.get("tenant_tier").is_none()
}


#[test]
fn authoritative_columns_are_claimed_in_every_ascii_case_with_or_without_the_exact_key() -> Result<(), Box<dyn Error>> {
    let (rows, counts) = rendered(&[
        r#"{"Tenant":"evil"}"#,
        r#"{"TENANT":"evil","tenant":"evil"}"#,
        r#"{"Tenant_Tier":"gold"}"#,
        r#"{"TENANT_TIER":"gold","tenant_tier":"gold"}"#,
        r#"{"Agent.Id":"victim"}"#,
        r#"{"AGENT.ID.x":"victim"}"#,
        r#"{"agent":{"ID":"victim"}}"#,
    ])?;
    assert!(rows.iter().all(only_authoritative), "{rows:?}");
    assert_eq!(
        counts,
        ClaimCounts {
            tenant: THREE,
            own_tenant: 0,
            tenant_tier: THREE,
            agent_id: THREE,
            case_variants: 0
        }
    );
    Ok(())
}


#[test]
fn a_nested_object_under_an_authoritative_name_flattens_to_an_unknown_key() -> Result<(), Box<dyn Error>> {
    let (rows, counts) = rendered(&[r#"{"Tenant":{"x":1}}"#])?;
    assert!(rows.iter().all(only_authoritative), "{rows:?}");
    assert_eq!(counts, ClaimCounts::default());
    Ok(())
}


#[test]
fn a_case_variant_of_an_ordinary_column_is_dropped_and_counted_but_the_exact_key_stays() -> Result<(), Box<dyn Error>> {
    let (rows, counts) = rendered(&[
        r#"{"host":{"name":"exact"},"Host":{"Name":"variant"}}"#,
        r#"{"Host":{"Name":"a"},"HOST":{"NAME":"b"}}"#,
        r#"{"Event":{"kind":"x"}}"#,
    ])?;
    assert_eq!(counts.case_variants, FOUR);
    assert_eq!(counts.tenant + counts.tenant_tier + counts.agent_id, 0);
    let names: Vec<Option<&Value>> = rows.iter().map(|row| row.get("host.name")).collect();
    assert_eq!(names, vec![Some(&Value::String("exact".to_owned())), None, None]);
    assert!(rows.iter().all(|row| row
        .as_object()
        .is_some_and(|map| map.keys().all(|key| key != "Host.Name" && key != "HOST.NAME" && key != "Event.kind"))));
    Ok(())
}


#[test]
fn folding_is_ascii_only_and_the_prefix_check_never_panics_on_a_multibyte_cut() -> Result<(), Box<dyn Error>> {
    let (rows, counts) = rendered(&["{\"event\":{\"\u{212A}ind\":\"kept\"},\"agent.id\u{e9}\":{\"x\":1},\"ag\u{e9}\":1}"])?;
    assert_eq!(counts, ClaimCounts::default());
    let row = rows.first().and_then(Value::as_object).ok_or("no row")?;
    assert!(row.contains_key("event.\u{212A}ind"));
    assert!(row.contains_key("agent.id\u{e9}.x"));
    assert!(row.contains_key("ag\u{e9}"));
    Ok(())
}


#[test]
fn each_claim_is_classified() -> Result<(), Box<dyn Error>> {
    assert_eq!(claim_of("TENANT"), KeyClaim::Tenant);
    assert_eq!(claim_of("Tenant_Tier"), KeyClaim::TenantTier);
    assert_eq!(claim_of("agent.id"), KeyClaim::AgentId);
    assert_eq!(claim_of("Agent.ID.x"), KeyClaim::AgentId);
    assert_eq!(claim_of("Host.Name"), KeyClaim::CaseVariant);
    assert_eq!(claim_of("host.name"), KeyClaim::Free);
    assert_eq!(claim_of("host.name.extra"), KeyClaim::Free);
    assert_eq!(claim_of("agent.idx"), KeyClaim::Free);
    Ok(())
}
