use crate::common::reload::context;
use crate::common::types::TestResult;
use core_audit::model::Outcome;
use core_config::reload::reload_entry;


const UUID_TEXT_LENGTH: usize = 36;


#[test]
fn two_records_of_one_context_get_distinct_uuid_request_ids() -> TestResult {
    let reload_context = context();
    let first = reload_entry(
        &reload_context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "d".to_owned())],
    );
    let second = reload_entry(
        &reload_context,
        Outcome::Success,
        [("result", "applied".to_owned()), ("diff", "d".to_owned())],
    );
    assert_ne!(first.request_id, second.request_id);
    assert_eq!(first.request_id.len(), UUID_TEXT_LENGTH);
    assert_eq!(second.request_id.len(), UUID_TEXT_LENGTH);
    assert_ne!(first.request_id, reload_context.origin);
    assert_eq!(reload_context.origin, "config-reload");
    assert_eq!(first.parameters.get("origin").map(String::as_str), Some("config-reload"));
    assert_eq!(second.parameters.get("origin").map(String::as_str), Some("config-reload"));
    Ok(())
}
