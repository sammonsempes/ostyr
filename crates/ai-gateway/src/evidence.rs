use crate::limits::{
    ESCAPED_WIDTH, MAX_EVENT_IDS, MAX_EVENT_ID_BYTES, MAX_FIELD_BYTES, MAX_RELATED, MAX_RELATED_FIELD_BYTES, MAX_RULE_ID_BYTES, MAX_YEAR,
    MICROS_PER_SECOND, NANOS_PER_MICRO, REPLACEMENT,
};
use alerts::id::is_alert_id;
use alerts::model::{Alert, Severity};
use serde_json::{json, Map, Value};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};


pub const SEVERITIES: [Severity; 5] = [
    Severity::Informational,
    Severity::Low,
    Severity::Medium,
    Severity::High,
    Severity::Critical,
];


pub const SOURCE_RULE: &str = "rule";


pub const SOURCE_EVENT: &str = "event";


/// Counts of what was cut, replaced or refused: numbers only, never text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceReport {
    pub related_omitted: u64,
    pub event_ids_omitted: u64,
    pub fields_cut: u64,
    pub characters_replaced: u64,
    pub event_time_refused: u64,
    pub created_refused: u64,
    pub rule_id_refused: u64,
    pub alert_id_refused: u64,
}


#[derive(Debug)]
pub struct Evidence {
    pub document: Value,
    pub report: EvidenceReport,
}


/// No variant carries a tenant or any alert text.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("an alert of another tenant was passed with the alert")]
    MixedTenants,
    #[error("the evidence document is {bytes} bytes, over the cap of {cap}")]
    TooLarge { bytes: usize, cap: usize },
}


/// One text after the text rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub text: String,
    pub cut: bool,
    pub original_bytes: u64,
    pub replaced: u64,
}


pub fn merge_reports(left: EvidenceReport, right: EvidenceReport) -> EvidenceReport {
    EvidenceReport {
        related_omitted: left.related_omitted + right.related_omitted,
        event_ids_omitted: left.event_ids_omitted + right.event_ids_omitted,
        fields_cut: left.fields_cut + right.fields_cut,
        characters_replaced: left.characters_replaced + right.characters_replaced,
        event_time_refused: left.event_time_refused + right.event_time_refused,
        created_refused: left.created_refused + right.created_refused,
        rule_id_refused: left.rule_id_refused + right.rule_id_refused,
        alert_id_refused: left.alert_id_refused + right.alert_id_refused,
    }
}


/// Bytes one character takes once JSON-serialised inside a string (control characters are replaced before this is asked).
pub fn serialised_width(character: char) -> usize {
    if character == '"' || character == '\\' {
        ESCAPED_WIDTH
    } else {
        character.len_utf8()
    }
}


/// Source prefix on a character boundary, then invisible characters mapped to U+FFFD, then recut so the serialised text fits `max_bytes`.
pub fn bounded_text(source: &str, max_bytes: usize) -> Text {
    let prefix: String = source
        .char_indices()
        .take_while(|(offset, character)| offset + character.len_utf8() <= max_bytes)
        .map(|(_offset, character)| character)
        .collect();
    let replaced = prefix.chars().filter(|character| visible_text::is_invisible(*character)).count() as u64;
    let text: String = prefix
        .chars()
        .map(|character| if visible_text::is_invisible(character) { REPLACEMENT } else { character })
        .scan(usize::default(), |used, character| {
            *used += serialised_width(character);
            (*used <= max_bytes).then_some(character)
        })
        .collect();
    Text {
        cut: text.chars().count() < source.chars().count(),
        original_bytes: source.len() as u64,
        replaced,
        text,
    }
}


/// `prior_cut` and `prior_original` carry a cut made upstream (the stored summary).
pub fn text_entry(source: &str, writer: &str, max_bytes: usize, prior_cut: bool, prior_original: u64) -> (Value, EvidenceReport) {
    let text = bounded_text(source, max_bytes);
    let cut = text.cut || prior_cut;
    let report = EvidenceReport {
        fields_cut: u64::from(cut),
        characters_replaced: text.replaced,
        ..EvidenceReport::default()
    };
    (
        json!({"source": writer, "text": text.text, "cut": cut, "original_bytes": text.original_bytes.max(prior_original)}),
        report,
    )
}


pub fn rule_id_ok(rule_id: &str) -> bool {
    !rule_id.is_empty()
        && rule_id.len() <= MAX_RULE_ID_BYTES
        && rule_id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'_' || byte == b'-')
}


pub fn year_ok(time: OffsetDateTime) -> bool {
    (0..=MAX_YEAR).contains(&time.year())
}


/// RFC 3339 text moved to UTC with checked conversions and re-formatted; `None` when it cannot be parsed or written back.
pub fn utc_text(text: &str) -> Option<String> {
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .and_then(|parsed| parsed.checked_to_offset(UtcOffset::UTC))
        .filter(|utc| year_ok(*utc))
        .and_then(rfc3339)
}


pub fn rfc3339(time: OffsetDateTime) -> Option<String> {
    time.format(&Rfc3339).ok()
}


pub fn created_text(created_micros: u64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(created_micros) * NANOS_PER_MICRO)
        .ok()
        .filter(|created| year_ok(*created))
        .and_then(rfc3339)
}


/// The platform-computed facts of one alert and the counts of what it refused.
pub fn alert_facts(alert: &Alert, now_micros: u64) -> (Value, EvidenceReport) {
    let mut facts = Map::new();
    let mut report = EvidenceReport::default();
    if is_alert_id(&alert.id) {
        facts.insert("id".to_owned(), json!(alert.id));
    } else {
        report.alert_id_refused += 1;
    }
    if rule_id_ok(&alert.rule_id) {
        facts.insert("rule_id".to_owned(), json!(alert.rule_id));
    } else {
        report.rule_id_refused += 1;
    }
    facts.insert("severity".to_owned(), json!(alert.severity.to_string()));
    if let Some(text) = utc_text(&alert.event_time) {
        facts.insert("event_time".to_owned(), json!(text));
    } else {
        report.event_time_refused += 1;
    }
    if let Some(text) = created_text(alert.created_micros) {
        facts.insert("created".to_owned(), json!(text));
        facts.insert(
            "age_seconds".to_owned(),
            json!(now_micros.saturating_sub(alert.created_micros) / MICROS_PER_SECOND),
        );
    } else {
        report.created_refused += 1;
    }
    facts.insert("event_ids_count".to_owned(), json!(alert.event_ids.len() as u64));
    (Value::Object(facts), report)
}


/// The free-text fields of one alert, each under the text rule with its writer.
pub fn alert_untrusted(alert: &Alert, field_bytes: usize, list_event_ids: bool) -> (Value, EvidenceReport) {
    let mut entries = Map::new();
    let mut report = EvidenceReport::default();
    let mut fields: Vec<(&str, (Value, EvidenceReport))> = vec![("rule_title", text_entry(&alert.rule_title, SOURCE_RULE, field_bytes, false, 0))];
    fields.extend(
        alert
            .host_name
            .iter()
            .map(|host| ("host_name", text_entry(host, SOURCE_EVENT, field_bytes, false, 0))),
    );
    fields.extend(
        alert
            .user_name
            .iter()
            .map(|user| ("user_name", text_entry(user, SOURCE_EVENT, field_bytes, false, 0))),
    );
    fields.push((
        "summary",
        text_entry(
            &alert.summary.text,
            SOURCE_EVENT,
            field_bytes,
            alert.summary.truncated,
            alert.summary.original_bytes,
        ),
    ));
    fields.into_iter().for_each(|(name, (value, part))| {
        entries.insert(name.to_owned(), value);
        report = merge_reports(report, part);
    });
    if list_event_ids {
        let values: Vec<Value> = alert
            .event_ids
            .iter()
            .take(MAX_EVENT_IDS)
            .map(|id| {
                let (value, part) = text_entry(id, SOURCE_EVENT, MAX_EVENT_ID_BYTES, false, 0);
                report = merge_reports(report, part);
                value
            })
            .collect();
        report.event_ids_omitted += alert.event_ids.len().saturating_sub(MAX_EVENT_IDS) as u64;
        entries.insert("event_ids".to_owned(), Value::Array(values));
    }
    (Value::Object(entries), report)
}


pub fn severity_counts(related: &[Alert]) -> Value {
    Value::Object(
        SEVERITIES
            .iter()
            .map(|severity| {
                (
                    severity.to_string(),
                    json!(related.iter().filter(|alert| alert.severity == *severity).count() as u64),
                )
            })
            .collect(),
    )
}


/// One alert and its related alerts in, one bounded document out: `facts` computed by the platform, `untrusted` free text with its writer. No I/O.
pub fn alert_evidence(alert: &Alert, related: &[Alert], now_micros: u64, cap: usize) -> Result<Evidence, EvidenceError> {
    if related.iter().any(|other| other.tenant != alert.tenant) {
        Err(EvidenceError::MixedTenants)
    } else {
        let (main_facts, facts_report) = alert_facts(alert, now_micros);
        let (main_untrusted, untrusted_report) = alert_untrusted(alert, MAX_FIELD_BYTES, true);
        let taken: Vec<(Value, Value, EvidenceReport)> = related
            .iter()
            .take(MAX_RELATED)
            .map(|other| {
                let (other_facts, facts_part) = alert_facts(other, now_micros);
                let (other_untrusted, untrusted_part) = alert_untrusted(other, MAX_RELATED_FIELD_BYTES, false);
                (other_facts, other_untrusted, merge_reports(facts_part, untrusted_part))
            })
            .collect();
        let base = EvidenceReport {
            related_omitted: related.len().saturating_sub(MAX_RELATED) as u64,
            ..merge_reports(facts_report, untrusted_report)
        };
        let report = taken.iter().fold(base, |sum, (_facts, _untrusted, part)| merge_reports(sum, *part));
        let related_facts: Vec<Value> = taken.iter().map(|(other_facts, _untrusted, _part)| other_facts.clone()).collect();
        let related_untrusted: Vec<Value> = taken.iter().map(|(_facts, other_untrusted, _part)| other_untrusted.clone()).collect();
        let document = json!({
            "facts": {
                "alert": main_facts,
                "related_count": related.len() as u64,
                "related_by_severity": severity_counts(related),
                "related": related_facts,
            },
            "untrusted": {
                "alert": main_untrusted,
                "related": related_untrusted,
            },
        });
        let bytes = document.to_string().len();
        if bytes > cap {
            Err(EvidenceError::TooLarge { bytes, cap })
        } else {
            Ok(Evidence { document, report })
        }
    }
}
