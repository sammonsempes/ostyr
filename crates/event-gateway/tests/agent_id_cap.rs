use agent_channel::model::MAX_IDENTITY_COMPONENT_LENGTH;
use siem_ingest::identity::MAX_AGENT_ID_BYTES;


#[test]
fn the_ingest_agent_id_cap_equals_the_certificate_component_cap() -> Result<(), String> {
    assert_eq!(MAX_AGENT_ID_BYTES, MAX_IDENTITY_COMPONENT_LENGTH);
    Ok(())
}
