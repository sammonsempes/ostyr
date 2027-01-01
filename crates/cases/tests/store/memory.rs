use crate::types::{IndexKey, Table};
use alerts::types::Row;
use cases::model::{Case, CaseEvent, CaseStatus, Comment, Observable, Resolution};
use cases::store::{
    APPLY_SQL, ATTACH_KEYED_SQL, ATTACH_SQL, COMMENT_SQL, DETAIL_SQL, FIRST_SUMMARY_SQL, GET_SQL, INSERT_KEYED_SQL, INSERT_SQL, LINKS_AFTER_SQL,
    LINKS_SQL, NEXT_SQL, NEXT_SUMMARY_SQL, OBSERVABLES_SQL, OBSERVABLE_SQL, SEEN_IN_SQL,
};
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use serde_json::Value;
use std::collections::btree_map::Entry as MapEntry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard, PoisonError};


pub const CAP_INDEX: usize = 2;


pub const NOW_INDEX: usize = 3;


pub const ACTOR_INDEX: usize = 4;


pub enum Forced {
    Fail,
    Rows(Vec<Row>),
}


pub struct Entry {
    pub case: Case,
    pub version: i64,
    pub closed_at: Option<i64>,
    pub ever_incident: bool,
    pub alerts: BTreeMap<String, Option<(String, i64)>>,
}


#[derive(Default)]
pub struct Db {
    pub tenants: Mutex<BTreeMap<String, Table>>,
    pub index: Mutex<BTreeSet<IndexKey>>,
    pub open_keys: Mutex<BTreeMap<(String, String), String>>,
    pub known_alerts: Mutex<BTreeMap<String, BTreeSet<String>>>,
    pub forced: Mutex<VecDeque<Forced>>,
    pub statements: Mutex<Vec<(String, &'static str)>>,
}


pub fn lock<Guarded>(mutex: &Mutex<Guarded>) -> MutexGuard<'_, Guarded> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn malformed() -> PgError {
    PgError::Server {
        code: "22P02".to_owned(),
        class: "data",
    }
}


pub fn param(params: &[String], index: usize) -> Result<&String, PgError> {
    params.get(index).ok_or_else(malformed)
}


pub fn text(value: Option<&str>) -> String {
    value.map_or_else(String::new, str::to_owned)
}


pub fn label(value: &Value) -> String {
    value.as_str().map_or_else(String::new, str::to_owned)
}


pub fn row_of(entry: &Entry) -> Result<Row, PgError> {
    let case = &entry.case;
    let json = |value: Result<Value, serde_json::Error>| value.map(|doc| doc.to_string()).map_err(|_source| malformed());
    let resolution = case.resolution.map_or(Ok(String::new()), |found| {
        serde_json::to_value(found).map(|doc| label(&doc)).map_err(|_source| malformed())
    })?;
    Ok(vec![
        case.id.clone(),
        case.title.clone(),
        text(case.description.as_deref()),
        label(&serde_json::to_value(case.severity).map_err(|_source| malformed())?),
        label(&serde_json::to_value(case.status).map_err(|_source| malformed())?),
        resolution,
        text(case.assignee.as_deref()),
        text(case.template.as_deref()),
        text(case.case_type.as_deref()),
        case.created_at.to_string(),
        case.updated_at.to_string(),
        entry.version.to_string(),
        json(serde_json::to_value(&case.tasks))?,
        json(serde_json::to_value(&case.observables))?,
        json(serde_json::to_value(&case.comments))?,
        json(serde_json::to_value(&case.history))?,
    ])
}


pub fn summary_row_of(entry: &Entry) -> Result<Row, PgError> {
    let case = &entry.case;
    Ok(vec![
        case.id.clone(),
        case.title.clone(),
        label(&serde_json::to_value(case.severity).map_err(|_source| malformed())?),
        label(&serde_json::to_value(case.status).map_err(|_source| malformed())?),
        text(case.assignee.as_deref()),
        text(case.case_type.as_deref()),
        case.created_at.to_string(),
        case.updated_at.to_string(),
        entry.version.to_string(),
        case.tasks.len().to_string(),
        case.observables.len().to_string(),
        case.comments.len().to_string(),
        case.history.len().to_string(),
        entry.alerts.len().to_string(),
    ])
}


pub fn detail_row_of(entry: &Entry) -> Result<Row, PgError> {
    let case = &entry.case;
    let resolution = case.resolution.map_or(Ok(String::new()), |found| {
        serde_json::to_value(found).map(|doc| label(&doc)).map_err(|_source| malformed())
    })?;
    let mut row = summary_row_of(entry)?;
    row.push(text(case.description.as_deref()));
    row.push(resolution);
    row.push(text(case.template.as_deref()));
    row.push(serde_json::to_value(&case.tasks).map_err(|_source| malformed())?.to_string());
    Ok(row)
}


pub fn insert(table: &mut Table, tenant: &str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let mut doc: Value = serde_json::from_str(param(params, 0)?).map_err(|_source| malformed())?;
    doc.as_object_mut()
        .ok_or_else(malformed)?
        .insert("tenant".to_owned(), Value::String(tenant.to_owned()));
    let case: Case = serde_json::from_value(doc).map_err(|_source| malformed())?;
    if table.contains_key(&case.id) {
        Ok(Vec::new())
    } else {
        let id = case.id.clone();
        table.insert(
            id.clone(),
            Entry {
                case,
                version: 1,
                closed_at: None,
                ever_incident: false,
                alerts: BTreeMap::new(),
            },
        );
        Ok(vec![vec![id]])
    }
}


pub fn insert_keyed(
    table: &mut Table,
    open_keys: &mut BTreeMap<(String, String), String>,
    tenant: &str,
    params: &[String],
) -> Result<Vec<Row>, PgError> {
    match open_keys.entry((tenant.to_owned(), param(params, 1)?.clone())) {
        MapEntry::Occupied(_) => Ok(Vec::new()),
        MapEntry::Vacant(slot) => {
            let rows = insert(table, tenant, params)?;
            let id = rows.first().and_then(|row| row.first()).cloned().ok_or_else(|| PgError::Server {
                code: "23505".to_owned(),
                class: "unique",
            })?;
            slot.insert(id);
            Ok(rows)
        }
    }
}


pub fn attach_keyed(
    table: &mut Table,
    open_keys: &BTreeMap<(String, String), String>,
    known: &BTreeSet<String>,
    tenant: &str,
    params: &[String],
) -> Result<Vec<Row>, PgError> {
    let key = (tenant.to_owned(), param(params, 0)?.clone());
    let mut by_id = params.to_vec();
    match open_keys.get(&key) {
        Some(id) => {
            by_id.splice(0..1, [id.clone()]);
            attach(table, known, &by_id)
        }
        None => Ok(vec![vec![
            "0".to_owned(),
            usize::from(known.contains(param(params, 1)?)).to_string(),
            "0".to_owned(),
            "0".to_owned(),
            "0".to_owned(),
        ]]),
    }
}


pub fn select(table: &Table, sql: &str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let limit = param(params, params.len().saturating_sub(1))?
        .parse::<usize>()
        .map_err(|_source| malformed())?;
    let cursor = if sql == NEXT_SQL || sql == NEXT_SUMMARY_SQL {
        Some((
            param(params, 0)?.parse::<i64>().map_err(|_source| malformed())?,
            param(params, 1)?.clone(),
        ))
    } else {
        None
    };
    let mut entries: Vec<&Entry> = table.values().collect();
    entries.sort_by(|left, right| (right.case.created_at, &right.case.id).cmp(&(left.case.created_at, &left.case.id)));
    entries
        .into_iter()
        .filter(|entry| {
            cursor
                .as_ref()
                .is_none_or(|position| (entry.case.created_at, entry.case.id.clone()) < *position)
        })
        .take(limit)
        .map(|entry| {
            if sql == FIRST_SUMMARY_SQL || sql == NEXT_SUMMARY_SQL {
                summary_row_of(entry)
            } else {
                row_of(entry)
            }
        })
        .collect()
}


pub fn apply(table: &mut Table, params: &[String]) -> Result<Vec<Row>, PgError> {
    let change: Value = serde_json::from_str(param(params, 1)?).map_err(|_source| malformed())?;
    let cap = param(params, CAP_INDEX)?.parse::<usize>().map_err(|_source| malformed())?;
    let version = change.get("version").and_then(Value::as_i64).ok_or_else(malformed)?;
    let prior: CaseStatus = serde_json::from_value(change.get("prior_status").cloned().ok_or_else(malformed)?).map_err(|_source| malformed())?;
    match table.get_mut(param(params, 0)?) {
        Some(entry) if entry.version == version && entry.case.status == prior && entry.case.history.len() < cap => {
            let event: CaseEvent = serde_json::from_value(change.get("event").cloned().ok_or_else(malformed)?).map_err(|_source| malformed())?;
            entry.case.status = serde_json::from_value(change.get("status").cloned().ok_or_else(malformed)?).map_err(|_source| malformed())?;
            entry.case.resolution =
                serde_json::from_value(change.get("resolution").cloned().ok_or_else(malformed)?).map_err(|_source| malformed())?;
            entry.case.updated_at = change.get("updated_at").and_then(Value::as_i64).ok_or_else(malformed)?;
            entry.closed_at = (entry.case.status == CaseStatus::Closed).then_some(entry.case.updated_at);
            entry.ever_incident = entry.ever_incident || matches!(entry.case.resolution, Some(Resolution::TruePositive | Resolution::Other));
            entry.case.history.push(event);
            entry.version += 1;
            Ok(vec![vec![entry.version.to_string()]])
        }
        _ => Ok(Vec::new()),
    }
}


pub fn answer(found: bool, added: bool, size: usize) -> Vec<Row> {
    vec![vec![usize::from(found).to_string(), usize::from(added).to_string(), size.to_string()]]
}


pub fn comment(table: &mut Table, params: &[String]) -> Result<Vec<Row>, PgError> {
    let cap = param(params, CAP_INDEX)?.parse::<usize>().map_err(|_source| malformed())?;
    let new: Comment = serde_json::from_str(param(params, 1)?).map_err(|_source| malformed())?;
    Ok(match table.get_mut(param(params, 0)?) {
        Some(entry) => {
            let size = entry.case.comments.len();
            if size < cap {
                entry.case.comments.push(new);
            }
            answer(true, size < cap, size)
        }
        None => answer(false, false, 0),
    })
}


pub fn observable(table: &mut Table, index: &mut BTreeSet<IndexKey>, tenant: &str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let cap = param(params, CAP_INDEX)?.parse::<usize>().map_err(|_source| malformed())?;
    let new: Observable = serde_json::from_str(param(params, 1)?).map_err(|_source| malformed())?;
    Ok(match table.get_mut(param(params, 0)?) {
        Some(entry) => {
            let size = entry.case.observables.len();
            let same = entry.case.observables.iter().any(|seen| seen.kind == new.kind && seen.value == new.value);
            let fresh = size < cap && !same;
            if fresh {
                index.insert((tenant.to_owned(), format!("{:?}", new.kind), new.value.clone(), entry.case.id.clone()));
                entry.case.observables.push(new);
            }
            observable_answer(true, fresh, size, same)
        }
        None => observable_answer(false, false, 0, false),
    })
}


pub fn observable_answer(found: bool, added: bool, size: usize, same: bool) -> Vec<Row> {
    vec![vec![
        usize::from(found).to_string(),
        usize::from(added).to_string(),
        size.to_string(),
        usize::from(same).to_string(),
    ]]
}


pub fn observables_text(table: &Table, params: &[String]) -> Result<Vec<Row>, PgError> {
    table
        .get(param(params, 0)?)
        .map(|entry| {
            serde_json::to_string(&entry.case.observables)
                .map(|text| vec![text])
                .map_err(|_source| malformed())
        })
        .transpose()
        .map(|row| row.into_iter().collect())
}


pub fn seen_in(table: &Table, index: &BTreeSet<IndexKey>, tenant: &str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let id = param(params, 0)?;
    let limit = param(params, 1)?.parse::<usize>().map_err(|_source| malformed())?;
    Ok(table.get(id).map_or_else(Vec::new, |entry| {
        if entry.case.observables.is_empty() {
            vec![vec![id.clone(), "0".to_owned(), String::new()]]
        } else {
            entry
                .case
                .observables
                .iter()
                .enumerate()
                .flat_map(|(position, mine)| {
                    let ordinal = (position + 1).to_string();
                    let kind = format!("{:?}", mine.kind);
                    let others: Vec<&String> = index
                        .iter()
                        .filter(|(owner, held_kind, value, case_id)| owner == tenant && *held_kind == kind && *value == mine.value && case_id != id)
                        .map(|(_owner, _kind, _value, case_id)| case_id)
                        .take(limit)
                        .collect();
                    if others.is_empty() {
                        vec![vec![id.clone(), ordinal, String::new()]]
                    } else {
                        others.into_iter().map(|other| vec![id.clone(), ordinal.clone(), other.clone()]).collect()
                    }
                })
                .collect()
        }
    }))
}


pub fn attach(table: &mut Table, known: &BTreeSet<String>, params: &[String]) -> Result<Vec<Row>, PgError> {
    let cap = param(params, CAP_INDEX)?.parse::<usize>().map_err(|_source| malformed())?;
    let now = param(params, NOW_INDEX)?.parse::<i64>().map_err(|_source| malformed())?;
    let actor = param(params, ACTOR_INDEX)?.clone();
    let alert = param(params, 1)?;
    let alert_found = known.contains(alert);
    Ok(match table.get_mut(param(params, 0)?) {
        Some(entry) => {
            let linked = entry.alerts.len();
            let same = entry.alerts.contains_key(alert);
            let added = alert_found && linked < cap && !same;
            if added {
                entry.alerts.insert(alert.clone(), Some((actor, now)));
            }
            vec![vec![
                "1".to_owned(),
                usize::from(alert_found).to_string(),
                usize::from(added).to_string(),
                linked.to_string(),
                usize::from(same).to_string(),
            ]]
        }
        None => vec![vec![
            "0".to_owned(),
            usize::from(alert_found).to_string(),
            "0".to_owned(),
            "0".to_owned(),
            "0".to_owned(),
        ]],
    })
}


pub fn links(table: &Table, sql: &str, params: &[String]) -> Result<Vec<Row>, PgError> {
    let limit = param(params, params.len().saturating_sub(1))?
        .parse::<usize>()
        .map_err(|_source| malformed())?;
    let after = if sql == LINKS_AFTER_SQL { Some(param(params, 1)?.clone()) } else { None };
    let id = param(params, 0)?;
    Ok(table.get(id).map_or_else(Vec::new, |entry| {
        let rows: Vec<Row> = entry
            .alerts
            .iter()
            .filter(|(alert, _who)| after.as_ref().is_none_or(|last| *alert > last))
            .take(limit)
            .map(|(alert, who)| {
                let (by, at) = who
                    .clone()
                    .map_or_else(|| (String::new(), String::new()), |(actor, time)| (actor, time.to_string()));
                vec![id.clone(), alert.clone(), by, at]
            })
            .collect();
        if rows.is_empty() {
            vec![vec![id.clone(), String::new(), String::new(), String::new()]]
        } else {
            rows
        }
    }))
}


pub fn handle(db: &Db, scope: &TenantScope, sql: &'static str, params: &[String]) -> Result<Vec<Row>, PgError> {
    lock(&db.statements).push((tenant_of(scope).to_owned(), sql));
    match lock(&db.forced).pop_front() {
        Some(Forced::Fail) => Err(PgError::Server {
            code: "XX000".to_owned(),
            class: "internal",
        }),
        Some(Forced::Rows(rows)) => Ok(rows),
        None => {
            let mut tenants = lock(&db.tenants);
            let mut index = lock(&db.index);
            let known = lock(&db.known_alerts).get(tenant_of(scope)).map_or_else(BTreeSet::new, Clone::clone);
            let table = tenants.entry(tenant_of(scope).to_owned()).or_default();
            if sql == INSERT_SQL {
                insert(table, tenant_of(scope), params)
            } else if sql == INSERT_KEYED_SQL {
                insert_keyed(table, &mut lock(&db.open_keys), tenant_of(scope), params)
            } else if sql == ATTACH_KEYED_SQL {
                attach_keyed(table, &lock(&db.open_keys), &known, tenant_of(scope), params)
            } else if sql == GET_SQL {
                table.get(param(params, 0)?).map(row_of).transpose().map(|row| row.into_iter().collect())
            } else if sql == DETAIL_SQL {
                table
                    .get(param(params, 0)?)
                    .map(detail_row_of)
                    .transpose()
                    .map(|row| row.into_iter().collect())
            } else if sql == APPLY_SQL {
                let applied = apply(table, params)?;
                lock(&db.open_keys).retain(|(owner, _key), id| {
                    owner != tenant_of(scope) || table.get(id.as_str()).is_none_or(|entry| entry.case.status != CaseStatus::Closed)
                });
                Ok(applied)
            } else if sql == COMMENT_SQL {
                comment(table, params)
            } else if sql == OBSERVABLE_SQL {
                observable(table, &mut index, tenant_of(scope), params)
            } else if sql == OBSERVABLES_SQL {
                observables_text(table, params)
            } else if sql == SEEN_IN_SQL {
                seen_in(table, &index, tenant_of(scope), params)
            } else if sql == ATTACH_SQL {
                attach(table, &known, params)
            } else if sql == LINKS_SQL || sql == LINKS_AFTER_SQL {
                links(table, sql, params)
            } else {
                select(table, sql, params)
            }
        }
    }
}
