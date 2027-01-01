use crate::error::StoreError;
use crate::id::{alert_id, is_alert_id};
use crate::model::{
    Alert, AlertDetail, AlertPage, AttributedAlert, Cursor, DedupeInput, DedupeReport, FeedItem, FeedRow, Fold, Page, RowExtra, RuleBudget, Severity,
    Summary, Triage, TriageChange, TriageStatus, Triaged, SEVERITY_COLUMN,
};
use crate::types::{Executor, ItemParts, Row};
use core_pg::migrate::Migration;
use core_pg::scope::{tenant_of, TenantScope};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::str::FromStr;
use unicode_general_category::{get_general_category, GeneralCategory};


pub const MIGRATION_NAMESPACE: &str = "alerts";


pub const MIGRATIONS: [Migration; 12] = [
    Migration {
        version: "001_alerts",
        sql: include_str!("../migrations/001_alerts.sql"),
    },
    Migration {
        version: "002_alert_outbox",
        sql: include_str!("../migrations/002_alert_outbox.sql"),
    },
    Migration {
        version: "003_outbox_queued_at",
        sql: include_str!("../migrations/003_outbox_queued_at.sql"),
    },
    Migration {
        version: "004_alert_triage",
        sql: include_str!("../migrations/004_alert_triage.sql"),
    },
    Migration {
        version: "005_alert_triage_false_positive",
        sql: include_str!("../migrations/005_alert_triage_false_positive.sql"),
    },
    Migration {
        version: "006_playbook_outbox",
        sql: include_str!("../migrations/006_playbook_outbox.sql"),
    },
    Migration {
        version: "007_alert_rule_cap",
        sql: include_str!("../migrations/007_alert_rule_cap.sql"),
    },
    Migration {
        version: "008_alert_cap_generic_plan",
        sql: include_str!("../migrations/008_alert_cap_generic_plan.sql"),
    },
    Migration {
        version: "009_alert_dedupe",
        sql: include_str!("../migrations/009_alert_dedupe.sql"),
    },
    Migration {
        version: "010_alert_agent_id",
        sql: include_str!("../migrations/010_alert_agent_id.sql"),
    },
    Migration {
        version: "011_alert_agent_share",
        sql: include_str!("../migrations/011_alert_agent_share.sql"),
    },
    Migration {
        version: "012_playbook_outbox_expiry",
        sql: include_str!("../migrations/012_playbook_outbox_expiry.sql"),
    },
];


/// New alerts without an agent one (tenant, rule) may store per window; the same literal is in `007_alert_rule_cap.sql` and a test pins it.
pub const MAX_NEW_ALERTS_PER_RULE_WINDOW: u64 = 1_000;


/// Length of the fixed budget window, on the database clock.
pub const ALERT_CAP_WINDOW_SECONDS: u64 = 3_600;


/// The rule id of the "cap reached" alert; a producer may not use it.
pub const CAP_RULE_ID: &str = "alerts.cap_reached";


/// New alerts one (tenant, agent, rule) may store per window; the same literal is in `011_alert_agent_share.sql` and a test pins it.
pub const MAX_STORED_PER_AGENT_WINDOW: u64 = 1_000;


/// How many of them are queued in `alert_outbox`, so can send a message; the next ones are on the page only.
pub const MAX_SENT_PER_AGENT_WINDOW: u64 = 200;


/// The rule id of the alert that says a machine met one of its two limits; a producer may not use it.
pub const SHARE_RULE_ID: &str = "alerts.share_reached";


/// `$1` tenant, `$2` rule id: the budget row of the window, as (window start, admitted, refused).
pub const RULE_BUDGET_SQL: &str =
    "SELECT window_start::text, admitted::text, refused::text FROM alert_rule_budget WHERE tenant = $1 AND rule_id = $2::text";


pub const BUDGET_WINDOW_COLUMN: usize = 0;


pub const BUDGET_ADMITTED_COLUMN: usize = 1;


pub const BUDGET_REFUSED_COLUMN: usize = 2;


/// One statement (one implicit transaction): `$1` tenant, `$2` JSON array of alerts; answers the number of rows that were new.
pub const INSERT_SQL: &str = include_str!("../migrations/insert.sql");


pub const FIRST_SQL: &str = "SELECT a.id, a.rule_id, a.rule_title, a.severity, a.event_time, a.created::text, COALESCE(a.host_name, ''), \
                             COALESCE(a.user_name, ''), a.event_ids::text, a.summary, a.summary_truncated::text, a.summary_original_bytes::text, \
                             COALESCE(f.hit_count::text, ''), COALESCE(f.last_seen_micros::text, ''), COALESCE(a.agent_id, ''), COALESCE(t.status, '') \
                             FROM (SELECT * FROM alerts WHERE tenant = $1 ORDER BY alerts.created DESC, alerts.id DESC LIMIT $2::text::bigint) a \
                             LEFT JOIN LATERAL (SELECT hit_count, last_seen_micros FROM alert_fold WHERE tenant = a.tenant AND alert_id = a.id) f ON true \
                             LEFT JOIN LATERAL (SELECT status FROM alert_triage WHERE tenant = a.tenant AND alert_id = a.id LIMIT 1) t ON true \
                             ORDER BY a.created DESC, a.id DESC";


/// As `FIRST_SQL` after the keyset: `$2` created, `$3` id, `$4` fetch size.
pub const NEXT_SQL: &str = "SELECT a.id, a.rule_id, a.rule_title, a.severity, a.event_time, a.created::text, COALESCE(a.host_name, ''), \
                            COALESCE(a.user_name, ''), a.event_ids::text, a.summary, a.summary_truncated::text, a.summary_original_bytes::text, \
                            COALESCE(f.hit_count::text, ''), COALESCE(f.last_seen_micros::text, ''), COALESCE(a.agent_id, ''), COALESCE(t.status, '') \
                            FROM (SELECT * FROM alerts WHERE tenant = $1 AND (created, id) < ($2::text::bigint, $3::text) \
                            ORDER BY alerts.created DESC, alerts.id DESC LIMIT $4::text::bigint) a \
                            LEFT JOIN LATERAL (SELECT hit_count, last_seen_micros FROM alert_fold WHERE tenant = a.tenant AND alert_id = a.id) f ON true \
                            LEFT JOIN LATERAL (SELECT status FROM alert_triage WHERE tenant = a.tenant AND alert_id = a.id LIMIT 1) t ON true \
                            ORDER BY a.created DESC, a.id DESC";


/// `$1` tenant, `$2` alert id: the fold of one alert by its whole primary key, or no row.
pub const FOLD_GET_SQL: &str = "SELECT hit_count::text, last_seen_micros::text FROM alert_fold WHERE tenant = $1 AND alert_id = $2::text";


/// Where `FIRST_SQL` and `NEXT_SQL` append the fold: after the twelve alert columns, empty text when the alert has none.
pub const FOLD_COUNT_COLUMN: usize = 12;


pub const FOLD_SEEN_COLUMN: usize = 13;


/// Where `FIRST_SQL` and `NEXT_SQL` append the agent id: after the fold, empty text when the alert has none.
pub const LIST_AGENT_COLUMN: usize = 14;


/// Where `FIRST_SQL` and `NEXT_SQL` append the triage state: last, empty text when nobody judged the alert.
pub const LIST_TRIAGE_COLUMN: usize = 15;


pub const GET_SQL: &str = "SELECT id, rule_id, rule_title, severity, event_time, created::text, COALESCE(host_name, ''), COALESCE(user_name, ''), \
                           event_ids::text, summary, summary_truncated::text, summary_original_bytes::text, COALESCE(agent_id, '') \
                           FROM alerts WHERE tenant = $1 AND id = $2::text";


/// Where `GET_SQL` appends the agent id: after the twelve alert columns, empty text when the alert has none.
pub const GET_AGENT_COLUMN: usize = 12;


/// `$1` tenant, `$2` alert id, `$3` status, `$4` actor, `$5` note (empty for none), `$6` time; answers (alert found, new version or empty, rule id of the alert).
pub const TRIAGE_INSERT_SQL: &str = include_str!("../migrations/triage_insert.sql");


/// As `TRIAGE_INSERT_SQL` plus `$7`, the version the caller read.
pub const TRIAGE_UPDATE_SQL: &str = include_str!("../migrations/triage_update.sql");


pub const TRIAGE_GET_SQL: &str = "SELECT status, actor, COALESCE(note, ''), updated_at::text, version::text FROM alert_triage WHERE tenant = $1 \
                                  AND alert_id = $2::text";


/// `$1` tenant, `$2` page size: the oldest `playbook_outbox` rows by `seq`, joined to their alert (empty columns when the alert is missing), with `seq` and the seconds since queued.
pub const PLAYBOOK_FEED_SQL: &str = "SELECT o.id, COALESCE(a.rule_id, ''), COALESCE(a.rule_title, ''), COALESCE(a.severity, ''), COALESCE(a.event_time, ''), \
                                     COALESCE(a.created::text, '0'), COALESCE(a.host_name, ''), COALESCE(a.user_name, ''), COALESCE(a.event_ids::text, '[]'), \
                                     COALESCE(a.summary, ''), COALESCE(a.summary_truncated::text, 'false'), COALESCE(a.summary_original_bytes::text, '0'), \
                                     o.seq::text, GREATEST(extract(epoch FROM now() - o.queued_at), 0)::bigint::text, o.tid \
                                     FROM (SELECT tenant, id, seq, queued_at, ctid::text AS tid FROM playbook_outbox WHERE tenant = $1 ORDER BY seq LIMIT $2::text::bigint) o \
                                     LEFT JOIN LATERAL (SELECT * FROM alerts WHERE tenant = o.tenant AND id = o.id) a ON true ORDER BY o.seq";


/// `$1` tenant, `$2` JSON array of ids, `$3` of their row positions (`tid`): a Tid Scan CTE, never a tenant and id lookup (reasons in the crate notes).
pub const PLAYBOOK_ACK_SQL: &str = "WITH cand AS MATERIALIZED (SELECT ctid AS c, tenant, id FROM playbook_outbox \
                                    WHERE ctid = ANY(ARRAY(SELECT jsonb_array_elements_text($3::text::jsonb)::tid))), \
                                    gone AS (DELETE FROM playbook_outbox AS o USING cand WHERE o.ctid = cand.c AND cand.tenant = $1 \
                                    AND cand.id = ANY(ARRAY(SELECT jsonb_array_elements_text($2::text::jsonb))) RETURNING 1) \
                                    SELECT count(*)::text FROM gone";


pub const FEED_SEQ_COLUMN: usize = 12;


pub const FEED_AGE_COLUMN: usize = 13;


pub const FEED_TID_COLUMN: usize = 14;


pub const MAX_TID_PART_DIGITS: usize = 10;


pub const MAX_NOTE_CHARS: usize = 2_048;


pub const TRIAGE_STATUS_COLUMN: usize = 0;


pub const TRIAGE_ACTOR_COLUMN: usize = 1;


pub const TRIAGE_NOTE_COLUMN: usize = 2;


pub const TRIAGE_TIME_COLUMN: usize = 3;


pub const TRIAGE_VERSION_COLUMN: usize = 4;


/// The rule id column of a triage write answer.
pub const TRIAGE_RULE_COLUMN: usize = 2;


pub const NUL: char = '\0';


pub const MAX_ALERTS_PER_INSERT: usize = 500;


pub const MAX_PAGE_SIZE: usize = 100;


/// Shortest dedupe window a producer may ask for, in milliseconds.
pub const MIN_DEDUPE_WINDOW_MS: i64 = 1_000;


/// Longest dedupe window a producer may ask for, in milliseconds.
pub const MAX_DEDUPE_WINDOW_MS: i64 = 86_400_000;


/// Open dedupe windows one tenant may hold; past it an alert is stored without a window and counted as `uncapped`.
pub const MAX_DEDUPE_ROWS_PER_TENANT: u64 = 10_000;


/// A dedupe key is a 64-character lowercase hexadecimal digest, as an alert id.
pub const DEDUPE_KEY_CHARS: usize = 64;


pub const MICROS_PER_MILLI: i64 = 1_000;


/// Longest agent id an alert may carry, in bytes; the same bound is in the table's CHECK (`010_alert_agent_id.sql`).
pub const MAX_AGENT_ID_BYTES: usize = 64;


/// One call of the plpgsql fold of `009_alert_dedupe.sql`, last replaced by `011_alert_agent_share.sql`: answers (inserted, folded, uncapped).
pub const DEDUPE_SQL: &str =
    "SELECT inserted::text, folded::text, uncapped::text FROM alerts_insert_deduped($1::text, $2::text::jsonb, $3::text::bigint)";


pub const MAX_RULE_ID_CHARS: usize = 128;


pub const MAX_TITLE_CHARS: usize = 256;


pub const MAX_ENTITY_CHARS: usize = 256;


pub const MAX_EVENT_TIME_CHARS: usize = 64;


pub const MAX_EVENT_ID_CHARS: usize = 128;


pub const MAX_EVENT_IDS: usize = 100;


pub const MAX_SUMMARY_BYTES: usize = 8_192;


pub const MAX_BIGINT: u64 = i64::MAX as u64;


pub const MAX_CREATED_MICROS: u64 = MAX_BIGINT;


pub const ID_COLUMN: usize = 0;


pub const RULE_ID_COLUMN: usize = 1;


pub const TITLE_COLUMN: usize = 2;


pub const EVENT_TIME_COLUMN: usize = 4;


pub const CREATED_COLUMN: usize = 5;


pub const HOST_COLUMN: usize = 6;


pub const USER_COLUMN: usize = 7;


pub const EVENT_IDS_COLUMN: usize = 8;


pub const SUMMARY_COLUMN: usize = 9;


pub const TRUNCATED_COLUMN: usize = 10;


pub const ORIGINAL_BYTES_COLUMN: usize = 11;


/// The summary as JSON text, cut at `MAX_SUMMARY_BYTES` on a character boundary, with a flag and the uncut size.
pub fn summarise(value: &Value) -> Summary {
    let mut text = value.to_string();
    let original_bytes = text.len() as u64;
    let limit = text.len().min(MAX_SUMMARY_BYTES);
    let cut = text
        .char_indices()
        .map(|(index, _character)| index)
        .chain(std::iter::once(text.len()))
        .take_while(|index| *index <= limit)
        .fold(0, |_previous, index| index);
    text.truncate(cut);
    Summary {
        truncated: text.len() as u64 != original_bytes,
        text,
        original_bytes,
    }
}


/// Copy of status-page's `INVISIBLE_CHARACTERS`: fillers that render blank although a letter category holds them.
pub const INVISIBLE_CHARACTERS: [char; 15] = [
    '\u{034F}',
    '\u{115F}',
    '\u{1160}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{2800}',
    '\u{180F}',
    '\u{3164}',
    '\u{FFA0}',
    '\u{13441}',
    '\u{13442}',
    '\u{13443}',
    '\u{13444}',
    '\u{13445}',
    '\u{13446}',
];


pub fn is_letter_or_number(character: char) -> bool {
    matches!(
        get_general_category(character),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}


/// A text that shows something: a letter or number by general category that is not a blank-rendering filler.
pub fn is_readable(text: &str) -> bool {
    text.chars()
        .any(|character| is_letter_or_number(character) && !INVISIBLE_CHARACTERS.contains(&character))
}


pub fn check_text(field: &'static str, value: &str, limit: usize) -> Result<(), StoreError> {
    if value.is_empty() {
        Err(StoreError::FieldEmpty { field })
    } else if value.chars().take(limit + 1).count() > limit {
        Err(StoreError::FieldTooLong { field, limit })
    } else if value.contains(NUL) {
        Err(StoreError::NulByte { field })
    } else {
        Ok(())
    }
}


pub fn check_optional(field: &'static str, value: Option<&str>, limit: usize) -> Result<(), StoreError> {
    value.map_or(Ok(()), |text| check_text(field, text, limit))
}


pub fn check_events(event_ids: &[String]) -> Result<(), StoreError> {
    if event_ids.is_empty() || event_ids.len() > MAX_EVENT_IDS {
        Err(StoreError::BadEventCount { limit: MAX_EVENT_IDS })
    } else {
        event_ids
            .iter()
            .try_for_each(|event_id| check_text("event_id", event_id, MAX_EVENT_ID_CHARS))
    }
}


pub fn check_summary(summary: &Summary) -> Result<(), StoreError> {
    if summary.text.len() > MAX_SUMMARY_BYTES {
        Err(StoreError::FieldTooLong {
            field: "summary",
            limit: MAX_SUMMARY_BYTES,
        })
    } else if summary.text.contains(NUL) {
        Err(StoreError::NulByte { field: "summary" })
    } else if summary.original_bytes > MAX_BIGINT {
        Err(StoreError::BadOriginalBytes)
    } else {
        let consistent = match summary.original_bytes.cmp(&(summary.text.len() as u64)) {
            Ordering::Less => false,
            Ordering::Equal => !summary.truncated,
            Ordering::Greater => summary.truncated,
        };
        if consistent {
            Ok(())
        } else {
            Err(StoreError::BadSummary)
        }
    }
}


/// Every bound is checked here, before any SQL is sent; the id must be the one derived from the tenant, rule and events.
pub fn check_alert(scope: &TenantScope, alert: &Alert) -> Result<(), StoreError> {
    if alert.tenant != tenant_of(scope) {
        Err(StoreError::TenantMismatch)
    } else if alert.rule_id == CAP_RULE_ID || alert.rule_id == SHARE_RULE_ID {
        Err(StoreError::ReservedRule)
    } else {
        check_text("rule_id", &alert.rule_id, MAX_RULE_ID_CHARS)?;
        check_text("rule_title", &alert.rule_title, MAX_TITLE_CHARS)?;
        check_text("event_time", &alert.event_time, MAX_EVENT_TIME_CHARS)?;
        check_optional("host_name", alert.host_name.as_deref(), MAX_ENTITY_CHARS)?;
        check_optional("user_name", alert.user_name.as_deref(), MAX_ENTITY_CHARS)?;
        check_events(&alert.event_ids)?;
        check_summary(&alert.summary)?;
        if alert.created_micros > MAX_CREATED_MICROS {
            Err(StoreError::BadCreated)
        } else if alert.id != alert_id(&alert.tenant, &alert.rule_id, &alert.event_ids) {
            Err(StoreError::IdMismatch)
        } else {
            Ok(())
        }
    }
}


pub fn alert_doc(alert: &Alert) -> Value {
    json!({
        "id": alert.id,
        "rule_id": alert.rule_id,
        "rule_title": alert.rule_title,
        "severity": alert.severity.to_string(),
        "event_time": alert.event_time,
        "created": alert.created_micros,
        "host_name": alert.host_name,
        "user_name": alert.user_name,
        "event_ids": alert.event_ids,
        "summary": alert.summary.text,
        "summary_truncated": alert.summary.truncated,
        "summary_original_bytes": alert.summary.original_bytes,
    })
}


pub fn cell(row: &Row, column: usize) -> Result<&str, StoreError> {
    row.get(column).map(String::as_str).ok_or(StoreError::BadRow { column })
}


pub fn number(row: &Row, column: usize) -> Result<u64, StoreError> {
    cell(row, column)?.parse().map_err(|source| StoreError::BadNumber { column, source })
}


pub fn flag(row: &Row, column: usize) -> Result<bool, StoreError> {
    match cell(row, column)? {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(StoreError::BadRow { column }),
    }
}


pub fn entity(row: &Row, column: usize) -> Result<Option<String>, StoreError> {
    let text = cell(row, column)?;
    Ok((!text.is_empty()).then(|| text.to_owned()))
}


/// The tenant comes from the scope the query ran under, never from a column.
pub fn alert_from_row(scope: &TenantScope, row: &Row) -> Result<Alert, StoreError> {
    Ok(Alert {
        id: cell(row, ID_COLUMN)?.to_owned(),
        tenant: tenant_of(scope).to_owned(),
        rule_id: cell(row, RULE_ID_COLUMN)?.to_owned(),
        rule_title: cell(row, TITLE_COLUMN)?.to_owned(),
        severity: cell(row, SEVERITY_COLUMN)?.parse::<Severity>()?,
        event_time: cell(row, EVENT_TIME_COLUMN)?.to_owned(),
        created_micros: number(row, CREATED_COLUMN)?,
        host_name: entity(row, HOST_COLUMN)?,
        user_name: entity(row, USER_COLUMN)?,
        event_ids: serde_json::from_str(cell(row, EVENT_IDS_COLUMN)?).map_err(StoreError::BadEvents)?,
        summary: Summary {
            text: cell(row, SUMMARY_COLUMN)?.to_owned(),
            truncated: flag(row, TRUNCATED_COLUMN)?,
            original_bytes: number(row, ORIGINAL_BYTES_COLUMN)?,
        },
    })
}


/// Empty count text means no fold; a count or a time outside the database's bigint is a bad row, never a wrapped value.
pub fn fold_from_row(row: &Row, count_column: usize, seen_column: usize) -> Result<Option<Fold>, StoreError> {
    if cell(row, count_column)?.is_empty() {
        Ok(None)
    } else {
        let hit_count = number(row, count_column)?;
        let last_seen_micros = number(row, seen_column)?;
        if hit_count > MAX_BIGINT {
            Err(StoreError::BadRow { column: count_column })
        } else if last_seen_micros > MAX_BIGINT {
            Err(StoreError::BadRow { column: seen_column })
        } else {
            Ok(Some(Fold { hit_count, last_seen_micros }))
        }
    }
}


pub fn check_id(id: &str) -> Result<(), StoreError> {
    if is_alert_id(id) {
        Ok(())
    } else {
        Err(StoreError::BadId)
    }
}


pub fn check_cursor(cursor: &Cursor) -> Result<(), StoreError> {
    check_id(&cursor.id).map_err(|_bad_id| StoreError::BadCursor)?;
    if cursor.created_micros > MAX_CREATED_MICROS {
        Err(StoreError::BadCursor)
    } else {
        Ok(())
    }
}


pub fn format_cursor(cursor: &Cursor) -> String {
    format!("{}.{}", cursor.created_micros, cursor.id)
}


/// `<created microseconds>.<alert id>`; a negative, overflowing or malformed value is refused.
pub fn parse_cursor(text: &str) -> Result<Cursor, StoreError> {
    let (created, id) = text.split_once('.').ok_or(StoreError::BadCursor)?;
    let created_micros = created
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| created.parse::<u64>().ok())
        .flatten()
        .ok_or(StoreError::BadCursor)?;
    let cursor = Cursor {
        created_micros,
        id: id.to_owned(),
    };
    check_cursor(&cursor)?;
    Ok(cursor)
}


pub fn check_page(page: &Page) -> Result<(), StoreError> {
    if page.size == 0 || page.size > MAX_PAGE_SIZE {
        Err(StoreError::BadPageSize { limit: MAX_PAGE_SIZE })
    } else {
        page.after.as_ref().map_or(Ok(()), check_cursor)
    }
}


/// Inserts the alerts under the scope's tenant, idempotently on (tenant, id), and returns how many were new.
pub async fn insert_alerts(exec: Executor<'_, '_>, scope: &TenantScope, alerts: &[Alert]) -> Result<usize, StoreError> {
    if alerts.len() > MAX_ALERTS_PER_INSERT {
        Err(StoreError::TooManyAlerts {
            limit: MAX_ALERTS_PER_INSERT,
        })
    } else {
        alerts.iter().try_for_each(|alert| check_alert(scope, alert))?;
        if alerts.is_empty() {
            Ok(0)
        } else {
            let docs: Vec<Value> = alerts.iter().map(alert_doc).collect();
            let document = serde_json::to_string(&docs).map_err(StoreError::Document)?;
            let rows = exec(scope.clone(), INSERT_SQL, vec![document]).await?;
            let answer = rows.first().ok_or(StoreError::BadRow { column: 0 })?;
            cell(answer, 0)?
                .parse::<usize>()
                .map_err(|source| StoreError::BadNumber { column: 0, source })
        }
    }
}


/// True for a dedupe key the store accepts: exactly 64 lowercase hexadecimal characters.
pub fn is_dedupe_key(key: &str) -> bool {
    key.len() == DEDUPE_KEY_CHARS && key.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


pub fn check_dedupe(input: &DedupeInput) -> Result<(), StoreError> {
    if !is_dedupe_key(&input.key) {
        Err(StoreError::BadDedupeKey)
    } else if !(MIN_DEDUPE_WINDOW_MS..=MAX_DEDUPE_WINDOW_MS).contains(&input.window_ms) {
        Err(StoreError::BadDedupeWindow {
            min_ms: MIN_DEDUPE_WINDOW_MS,
            max_ms: MAX_DEDUPE_WINDOW_MS,
        })
    } else {
        Ok(())
    }
}


/// The grammar of a certificate's agent id: 1 to `MAX_AGENT_ID_BYTES` ASCII letters, digits, `_` or `-`.
pub fn is_agent_id(text: &str) -> bool {
    (1..=MAX_AGENT_ID_BYTES).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}


/// The agent id stands beside the alert, never inside it: nothing a caller puts in the alert can name an agent.
pub fn dedupe_doc(alert: &Alert, dedupe: Option<&DedupeInput>, agent_id: Option<&str>) -> Value {
    json!({
        "agent_id": agent_id,
        "alert": alert_doc(alert),
        "dedupe_key": dedupe.map(|input| input.key.as_str()),
        "window_micros": dedupe.map(|input| input.window_ms * MICROS_PER_MILLI),
    })
}


/// As `insert_alerts_deduped_with` at `MAX_DEDUPE_ROWS_PER_TENANT`.
pub async fn insert_alerts_deduped(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    items: &[(Alert, Option<DedupeInput>)],
) -> Result<DedupeReport, StoreError> {
    insert_alerts_deduped_with(exec, scope, items, MAX_DEDUPE_ROWS_PER_TENANT).await
}


/// As `insert_attributed_with` for alerts that name no agent.
pub async fn insert_alerts_deduped_with(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    items: &[(Alert, Option<DedupeInput>)],
    max_rows: u64,
) -> Result<DedupeReport, StoreError> {
    let parts: Vec<ItemParts<'_>> = items.iter().map(|(alert, dedupe)| (alert, dedupe.as_ref(), None)).collect();
    insert_parts(exec, scope, &parts, max_rows).await
}


/// As `insert_attributed_with` at `MAX_DEDUPE_ROWS_PER_TENANT`.
pub async fn insert_attributed(exec: Executor<'_, '_>, scope: &TenantScope, items: &[AttributedAlert]) -> Result<DedupeReport, StoreError> {
    insert_attributed_with(exec, scope, items, MAX_DEDUPE_ROWS_PER_TENANT).await
}


/// Stores the alerts with the agent id of each; an id `is_agent_id` refuses is dropped and counted in `agent_refused`, its alert is stored without an agent.
pub async fn insert_attributed_with(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    items: &[AttributedAlert],
    max_rows: u64,
) -> Result<DedupeReport, StoreError> {
    let parts: Vec<ItemParts<'_>> = items
        .iter()
        .map(|item| (&item.alert, item.dedupe.as_ref(), item.agent_id.as_deref()))
        .collect();
    insert_parts(exec, scope, &parts, max_rows).await
}


/// Stores the alerts in order in ONE call under the tenant lock, folding repeats of an open window (the crate coding notes, Dedupe).
pub async fn insert_parts(exec: Executor<'_, '_>, scope: &TenantScope, items: &[ItemParts<'_>], max_rows: u64) -> Result<DedupeReport, StoreError> {
    if items.len() > MAX_ALERTS_PER_INSERT {
        Err(StoreError::TooManyAlerts {
            limit: MAX_ALERTS_PER_INSERT,
        })
    } else {
        items.iter().try_for_each(|(alert, dedupe, _agent_id)| {
            check_alert(scope, alert)?;
            dedupe.map_or(Ok(()), check_dedupe)
        })?;
        if items.is_empty() {
            Ok(DedupeReport::default())
        } else {
            let docs: Vec<Value> = items
                .iter()
                .map(|(alert, dedupe, agent_id)| dedupe_doc(alert, *dedupe, agent_id.filter(|text| is_agent_id(text))))
                .collect();
            let agent_refused = items
                .iter()
                .filter_map(|(_, _, agent_id)| *agent_id)
                .filter(|text| !is_agent_id(text))
                .count() as u64;
            let document = serde_json::to_string(&docs).map_err(StoreError::Document)?;
            let rows = exec(scope.clone(), DEDUPE_SQL, vec![document, max_rows.min(MAX_BIGINT).to_string()]).await?;
            let answer = rows.first().ok_or(StoreError::BadRow { column: 0 })?;
            Ok(DedupeReport {
                inserted: number(answer, DEDUPE_INSERTED_COLUMN)?,
                folded: number(answer, DEDUPE_FOLDED_COLUMN)?,
                uncapped: number(answer, DEDUPE_UNCAPPED_COLUMN)?,
                agent_refused,
            })
        }
    }
}


pub const DEDUPE_INSERTED_COLUMN: usize = 0;


pub const DEDUPE_FOLDED_COLUMN: usize = 1;


pub const DEDUPE_UNCAPPED_COLUMN: usize = 2;


/// The id of the "cap reached" alert of one (tenant, rule, window): `alert_id` over the rule id and the window start in microseconds.
pub fn cap_alert_id(tenant: &str, rule_id: &str, window_start_micros: u64) -> String {
    alert_id(tenant, CAP_RULE_ID, &[rule_id.to_owned(), window_start_micros.to_string()])
}


/// The id of the alert that says an agent met a limit: over the rule id and `<agent>:<window start in microseconds>:<limit>`, so two names that cross give two ids.
pub fn share_alert_id(tenant: &str, rule_id: &str, agent_id: &str, window_start_micros: u64, limit: u64) -> String {
    alert_id(
        tenant,
        SHARE_RULE_ID,
        &[rule_id.to_owned(), format!("{agent_id}:{window_start_micros}:{limit}")],
    )
}


/// The budget of one rule under the scope's tenant, `None` when the rule never stored an alert.
pub async fn rule_budget(exec: Executor<'_, '_>, scope: &TenantScope, rule_id: &str) -> Result<Option<RuleBudget>, StoreError> {
    check_text("rule_id", rule_id, MAX_RULE_ID_CHARS)?;
    let rows = exec(scope.clone(), RULE_BUDGET_SQL, vec![rule_id.to_owned()]).await?;
    rows.first()
        .map(|row| {
            Ok(RuleBudget {
                window_start_micros: number(row, BUDGET_WINDOW_COLUMN)?,
                admitted: number(row, BUDGET_ADMITTED_COLUMN)?,
                refused: number(row, BUDGET_REFUSED_COLUMN)?,
            })
        })
        .transpose()
}


/// The agent id and the triage state of a list row; a word that is no state names its column.
pub fn extra_from_row(row: &Row) -> Result<RowExtra, StoreError> {
    let agent_id = entity(row, LIST_AGENT_COLUMN)?;
    let triage_status = entity(row, LIST_TRIAGE_COLUMN)?
        .map(|text| text.parse::<TriageStatus>())
        .transpose()
        .map_err(|_unknown| StoreError::BadRow { column: LIST_TRIAGE_COLUMN })?;
    Ok(RowExtra { agent_id, triage_status })
}


/// Newest first; the keyset is (created, id) and the page holds at most `MAX_PAGE_SIZE` alerts.
pub async fn list_alerts(exec: Executor<'_, '_>, scope: &TenantScope, page: &Page) -> Result<AlertPage, StoreError> {
    check_page(page)?;
    let fetch = (page.size + 1).to_string();
    let rows = match &page.after {
        None => exec(scope.clone(), FIRST_SQL, vec![fetch]).await?,
        Some(cursor) => exec(scope.clone(), NEXT_SQL, vec![cursor.created_micros.to_string(), cursor.id.clone(), fetch]).await?,
    };
    let mut alerts = rows
        .iter()
        .map(|row| alert_from_row(scope, row))
        .collect::<Result<Vec<Alert>, StoreError>>()?;
    let mut folds = BTreeMap::new();
    let mut agents = BTreeMap::new();
    for (alert, row) in alerts.iter().zip(rows.iter()) {
        if let Some(fold) = fold_from_row(row, FOLD_COUNT_COLUMN, FOLD_SEEN_COLUMN)? {
            folds.insert(alert.id.clone(), fold);
        }
        let extra = extra_from_row(row)?;
        if extra != RowExtra::default() {
            agents.insert(alert.id.clone(), extra);
        }
    }
    let more = alerts.len() > page.size;
    alerts.truncate(page.size);
    folds.retain(|id, _fold| alerts.iter().any(|alert| alert.id == *id));
    agents.retain(|id, _extra| alerts.iter().any(|alert| alert.id == *id));
    let next = alerts.last().filter(|_last| more).map(|last| Cursor {
        created_micros: last.created_micros,
        id: last.id.clone(),
    });
    Ok(AlertPage { alerts, next, folds, agents })
}


/// The `GET_SQL` row of one alert under the scope: the alert columns, then its agent id.
pub async fn get_row(exec: Executor<'_, '_>, scope: &TenantScope, id: &str) -> Result<Option<Row>, StoreError> {
    check_id(id)?;
    let rows = exec(scope.clone(), GET_SQL, vec![id.to_owned()]).await?;
    Ok(rows.into_iter().next())
}


pub async fn get_alert(exec: Executor<'_, '_>, scope: &TenantScope, id: &str) -> Result<Option<Alert>, StoreError> {
    let found = get_row(exec, scope, id).await?;
    found.map(|row| alert_from_row(scope, &row)).transpose()
}


pub fn check_triage(alert_id: &str, change: &TriageChange) -> Result<(), StoreError> {
    check_id(alert_id)?;
    check_text("actor", &change.actor, MAX_ENTITY_CHARS)?;
    check_optional("note", change.note.as_deref(), MAX_NOTE_CHARS)?;
    if change.now > MAX_BIGINT {
        Err(StoreError::BadUpdatedAt)
    } else {
        Ok(())
    }
}


pub fn version(row: &Row, column: usize) -> Result<i64, StoreError> {
    i64::try_from(number(row, column)?).map_err(|_overflow| StoreError::BadRow { column })
}


/// `expected` `None` creates the first triage row, `Some(version)` replaces that version; a lost race is `Conflict`, another tenant's alert `NotFound`.
pub async fn set_triage(
    exec: Executor<'_, '_>,
    scope: &TenantScope,
    alert_id: &str,
    change: &TriageChange,
    expected: Option<i64>,
) -> Result<Triaged, StoreError> {
    check_triage(alert_id, change)?;
    let mut params = vec![
        alert_id.to_owned(),
        change.status.to_string(),
        change.actor.clone(),
        change.note.as_ref().map_or_else(String::new, Clone::clone),
        change.now.to_string(),
    ];
    let sql = match expected {
        None => TRIAGE_INSERT_SQL,
        Some(read) => {
            params.push(read.to_string());
            TRIAGE_UPDATE_SQL
        }
    };
    let rows = exec(scope.clone(), sql, params).await?;
    let answer = rows.first().ok_or(StoreError::BadRow { column: 0 })?;
    if number(answer, 0)? == 0 {
        Err(StoreError::NotFound)
    } else if cell(answer, 1)?.is_empty() {
        Err(StoreError::Conflict)
    } else {
        Ok(Triaged {
            triage: Triage {
                status: change.status,
                actor: change.actor.clone(),
                note: change.note.clone(),
                updated_at: change.now,
                version: version(answer, 1)?,
            },
            rule_id: cell(answer, TRIAGE_RULE_COLUMN)?.to_owned(),
        })
    }
}


pub async fn get_triage(exec: Executor<'_, '_>, scope: &TenantScope, alert_id: &str) -> Result<Option<Triage>, StoreError> {
    check_id(alert_id)?;
    let rows = exec(scope.clone(), TRIAGE_GET_SQL, vec![alert_id.to_owned()]).await?;
    rows.first()
        .map(|row| {
            Ok(Triage {
                status: cell(row, TRIAGE_STATUS_COLUMN)?.parse::<TriageStatus>()?,
                actor: cell(row, TRIAGE_ACTOR_COLUMN)?.to_owned(),
                note: entity(row, TRIAGE_NOTE_COLUMN)?,
                updated_at: number(row, TRIAGE_TIME_COLUMN)?,
                version: version(row, TRIAGE_VERSION_COLUMN)?,
            })
        })
        .transpose()
}


pub async fn get_fold(exec: Executor<'_, '_>, scope: &TenantScope, alert_id: &str) -> Result<Option<Fold>, StoreError> {
    check_id(alert_id)?;
    let rows = exec(scope.clone(), FOLD_GET_SQL, vec![alert_id.to_owned()]).await?;
    rows.first().map(|row| fold_from_row(row, 0, 1)).transpose().map(Option::flatten)
}


/// The alert, its agent id, its triage and its fold under one scope, for one lease.
pub async fn get_detail(exec: Executor<'_, '_>, scope: &TenantScope, id: &str) -> Result<Option<AlertDetail>, StoreError> {
    match get_row(exec, scope, id).await? {
        None => Ok(None),
        Some(row) => {
            let alert = alert_from_row(scope, &row)?;
            let agent_id = entity(&row, GET_AGENT_COLUMN)?;
            let triage = get_triage(exec, scope, &alert.id).await?;
            let fold = get_fold(exec, scope, &alert.id).await?;
            Ok(Some(AlertDetail {
                alert,
                triage,
                fold,
                agent_id,
            }))
        }
    }
}


/// One feed row decoded: the id must be an alert id, then the alert columns, `seq` and the age.
pub fn feed_row(scope: &TenantScope, row: &Row) -> Result<FeedRow, StoreError> {
    check_id(cell(row, ID_COLUMN)?)?;
    Ok(FeedRow {
        seq: number(row, FEED_SEQ_COLUMN)?,
        age_seconds: number(row, FEED_AGE_COLUMN)?,
        alert: alert_from_row(scope, row)?,
    })
}


/// The tenant's oldest unhandled feed rows by `seq`, at most `size` (1 to `MAX_PAGE_SIZE`); a row that does not decode stays in the page with its cause.
pub async fn read_playbook_feed(exec: Executor<'_, '_>, scope: &TenantScope, size: usize) -> Result<Vec<FeedItem>, StoreError> {
    if size == 0 || size > MAX_PAGE_SIZE {
        Err(StoreError::BadPageSize { limit: MAX_PAGE_SIZE })
    } else {
        let rows = exec(scope.clone(), PLAYBOOK_FEED_SQL, vec![size.to_string()]).await?;
        rows.iter()
            .take(size)
            .map(|row| {
                Ok(FeedItem {
                    id: cell(row, ID_COLUMN)?.to_owned(),
                    tid: tid_cell(row)?,
                    seq: number(row, FEED_SEQ_COLUMN).ok(),
                    row: feed_row(scope, row),
                })
            })
            .collect()
    }
}


/// A row position as PostgreSQL prints it, `(block,offset)`: a `u32` block and a `u16` offset in plain digits.
pub fn is_tid(text: &str) -> bool {
    text.strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(|inner| inner.split_once(','))
        .is_some_and(|(block, offset)| digits_within::<u32>(block) && digits_within::<u16>(offset))
}


pub fn digits_within<Number: FromStr>(part: &str) -> bool {
    (1..=MAX_TID_PART_DIGITS).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit()) && part.parse::<Number>().is_ok()
}


pub fn tid_cell(row: &Row) -> Result<String, StoreError> {
    let text = cell(row, FEED_TID_COLUMN)?;
    if is_tid(text) {
        Ok(text.to_owned())
    } else {
        Err(StoreError::BadRow { column: FEED_TID_COLUMN })
    }
}


/// Deletes the feed rows of `items` (at most `MAX_PAGE_SIZE`, each by the id and position it was read with) under the scope's tenant and answers how many were there.
pub async fn ack_playbook_feed(exec: Executor<'_, '_>, scope: &TenantScope, items: &[FeedItem]) -> Result<usize, StoreError> {
    if items.len() > MAX_PAGE_SIZE {
        Err(StoreError::BadPageSize { limit: MAX_PAGE_SIZE })
    } else if items.is_empty() {
        Ok(0)
    } else {
        let ids: Vec<&str> = items.iter().map(|item| item.id.as_str()).collect();
        let tids: Vec<&str> = items.iter().map(|item| item.tid.as_str()).collect();
        let documents = [&ids, &tids].map(|list| serde_json::to_string(list).map_err(StoreError::Document));
        let [ids_document, tids_document] = documents;
        let rows = exec(scope.clone(), PLAYBOOK_ACK_SQL, vec![ids_document?, tids_document?]).await?;
        let answer = rows.first().ok_or(StoreError::BadRow { column: 0 })?;
        cell(answer, 0)?
            .parse::<usize>()
            .map_err(|source| StoreError::BadNumber { column: 0, source })
    }
}
