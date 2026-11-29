use crate::model::EntityKind;
use crate::run::WideText;
use crate::schedule::RunWindow;
use alerts::entity::{entity_text, EntityText, ENTITY_CUT_OPEN};
use alerts::id::{absorb, alert_id};
use alerts::model::{Alert, Severity};
use alerts::store::{check_alert, summarise};
use cases::model::{Case, CaseStatus, Severity as CaseSeverity};
use core_pg::scope::TenantScope;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::warn;


/// Most entity alerts one window raises; the others are one `.more` alert holding the omitted count.
pub const MAX_FINDING_ENTITIES: usize = 50;


/// Most new entity alerts per tenant, finding id and UTC day (the budget table enforces it at commit); worst case per tenant and week is 32 hunts x this x 7 days.
pub const MAX_HUNT_ENTITY_ALERTS_PER_DAY: usize = 20;


pub const RULE_PREFIX: &str = "hunt.";


pub const MORE_RULE_SUFFIX: &str = ".more";


pub const ALERT_TITLE: &str = "Hunt finding";


pub const MORE_TITLE: &str = "Hunt finding with more entities";


pub const EVENT_PREFIX: &str = "hunt:";


pub const ALERT_SEVERITY: Severity = Severity::Low;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


pub const SECONDS_PER_DAY: i64 = 86_400;


pub const REFUSED_TOO_LONG: &str = "too_long";


pub const REFUSED_MIXED: &str = "mixed";


pub const KIND_HOST: &str = "host";


pub const KIND_USER: &str = "user";


pub const KIND_NONE: &str = "none";


pub const KIND_BOUND: &str = "bound";


pub const KIND_MORE: &str = "more";


/// The actor of every hunt case and case link.
pub const CASE_ACTOR: &str = "hunt";


pub const CASE_TITLE_PREFIX: &str = "Hunt finding: ";


pub const OVERFLOW_TITLE: &str = "Hunt findings over the daily case budget";


pub const CASE_ID_PREFIX: &str = "hunt-";


pub const KEY_ENTITY_PREFIX: &str = "hunt-entity:";


pub const KEY_PACK_PREFIX: &str = "hunt-pack:";


pub const KEY_OVERFLOW_PREFIX: &str = "hunt-overflow:";


/// Most keyed hunt cases per tenant and UTC day; the overflow case of the day comes on top (worst case 101 a day, 707 a week).
pub const MAX_HUNT_CASES_PER_DAY: u64 = 100;


/// What the finding's alerts are about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Entities(EntityKind),
    Plain,
    Bound,
}


/// One finding to publish: the store keys, the numbers of the summary and the entity candidates in alert order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub tenant: String,
    pub pack_id: String,
    pub finding_id: String,
    pub window: RunWindow,
    pub matches: u64,
    pub baseline: u64,
    pub target: Target,
    pub names: Vec<String>,
    pub wide: BTreeMap<String, WideText>,
    pub now_micros: u64,
}


#[derive(Debug, Error)]
pub enum BuildError {
    #[error("the window end is outside the supported time range")]
    Range(#[source] time::error::ComponentRange),
    #[error("a time cannot be written as RFC 3339")]
    Format(#[source] time::error::Format),
}


/// The alerts that passed `check_alert`, the count of candidates refused (empty, build or check failures, and entities refused as too long or mixed: those alerts are kept without the entity) and the entities left out by the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub alerts: Vec<Alert>,
    pub keys: Vec<String>,
    pub refused: usize,
    pub omitted: usize,
}


/// `hunt-entity:<kind>:` plus SHA-256 over the length-prefixed kind word and the raw 128-character cut entity (the bytes of the alert id).
pub fn entity_key(kind: &str, entity: &str) -> String {
    let mut hasher = Sha256::new();
    [kind, entity].into_iter().for_each(|part| absorb(&mut hasher, part));
    format!("{KEY_ENTITY_PREFIX}{kind}:{:x}", hasher.finalize())
}


pub fn pack_key(finding_id: &str) -> String {
    format!("{KEY_PACK_PREFIX}{finding_id}")
}


pub fn overflow_key(day: i64) -> String {
    format!("{KEY_OVERFLOW_PREFIX}{day}")
}


/// `hunt-` plus SHA-256 over the length-prefixed tenant, key and opening alert id: a replay writes the same id.
pub fn case_id_of(tenant: &str, key: &str, alert_id: &str) -> String {
    let mut hasher = Sha256::new();
    [tenant, key, alert_id].into_iter().for_each(|part| absorb(&mut hasher, part));
    format!("{CASE_ID_PREFIX}{:x}", hasher.finalize())
}


/// The new `low` case a keyed alert opens when none is open: fixed title with the pack id, no entity text.
pub fn case_of(tenant: &str, title: String, key: &str, alert_id: &str, now_seconds: i64) -> Case {
    Case {
        id: case_id_of(tenant, key, alert_id),
        tenant: tenant.to_owned(),
        title,
        description: None,
        severity: CaseSeverity::Low,
        status: CaseStatus::New,
        resolution: None,
        assignee: None,
        template: None,
        case_type: None,
        created_at: now_seconds,
        updated_at: now_seconds,
        tasks: Vec::new(),
        observables: Vec::new(),
        comments: Vec::new(),
        history: Vec::new(),
    }
}


/// The UTC day number of a unix second.
pub fn day_of(seconds: i64) -> i64 {
    seconds.div_euclid(SECONDS_PER_DAY)
}


/// `hunt:` plus SHA-256 over the length-prefixed tenant, finding id, kind word, 128-character cut entity (never the wide or mapped text) and UTC day of the window end.
pub fn event_id_of(tenant: &str, finding_id: &str, kind: &str, entity: &str, day: i64) -> String {
    let mut hasher = Sha256::new();
    let day_text = day.to_string();
    [tenant, finding_id, kind, entity, day_text.as_str()]
        .into_iter()
        .for_each(|part| absorb(&mut hasher, part));
    format!("{EVENT_PREFIX}{:x}", hasher.finalize())
}


pub fn rfc3339_of(seconds: i64) -> Result<String, BuildError> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(BuildError::Range)?
        .format(&Rfc3339)
        .map_err(BuildError::Format)
}


/// How many entity alerts a window may write given the day's `used` count: at most `MAX_FINDING_ENTITIES`, at most what is left of the day.
pub fn grant_for(used: u64) -> usize {
    let left = (MAX_HUNT_ENTITY_ALERTS_PER_DAY as u64).saturating_sub(used);
    usize::try_from(left).map_or(MAX_FINDING_ENTITIES, |room| room.min(MAX_FINDING_ENTITIES))
}


/// The text parts of one alert; `entity` is the 128-character cut name, empty for an entity-less alert.
pub struct Draft<'draft> {
    pub rule_id: String,
    pub title: &'static str,
    pub kind: &'static str,
    pub entity: &'draft str,
    pub omitted: Option<usize>,
}


/// The entity text and the refusal reason of one draft: the wide source of its 128-character cut through `entity_text`; a cut shared by different wide texts is `mixed`, over 1 024 characters `too_long`.
pub fn entity_outcome(publication: &Publication, draft: &Draft<'_>) -> (Option<String>, Option<&'static str>) {
    match publication.wide.get(draft.entity) {
        Some(WideText::Mixed) => (None, Some(REFUSED_MIXED)),
        Some(WideText::Text(wide)) => outcome_of_source(wide),
        None => outcome_of_source(draft.entity),
    }
}


pub fn outcome_of_source(source: &str) -> (Option<String>, Option<&'static str>) {
    match entity_text(source) {
        EntityText::Named(text) => (Some(text), None),
        EntityText::Absent => (None, None),
        EntityText::TooLong => (None, Some(REFUSED_TOO_LONG)),
    }
}


pub fn alert_of(publication: &Publication, draft: &Draft<'_>) -> Result<Alert, BuildError> {
    let (named, refused) = entity_outcome(publication, draft);
    let cut = named.as_deref().is_some_and(|text| text.contains(ENTITY_CUT_OPEN));
    let event_ids = vec![event_id_of(
        &publication.tenant,
        &publication.finding_id,
        draft.kind,
        draft.entity,
        day_of(publication.window.end),
    )];
    let end = rfc3339_of(publication.window.end)?;
    let host_kind = draft.kind == KIND_HOST;
    let user_kind = draft.kind == KIND_USER;
    let summary: Value = json!({
        "pack": publication.pack_id,
        "finding": publication.finding_id,
        "window_start": rfc3339_of(publication.window.start)?,
        "window_end": end,
        "matches": publication.matches,
        "baseline": publication.baseline,
        "entity_kind": draft.kind,
        "entity_host_cut": host_kind && cut,
        "entity_user_cut": user_kind && cut,
        "entity_host_refused": refused.filter(|_| host_kind),
        "entity_user_refused": refused.filter(|_| user_kind),
        "omitted": draft.omitted,
    });
    Ok(Alert {
        id: alert_id(&publication.tenant, &draft.rule_id, &event_ids),
        tenant: publication.tenant.clone(),
        rule_id: draft.rule_id.clone(),
        rule_title: draft.title.to_owned(),
        severity: ALERT_SEVERITY,
        event_time: end,
        created_micros: publication.now_micros,
        host_name: named.clone().filter(|_| host_kind),
        user_name: named.filter(|_| user_kind),
        event_ids,
        summary: summarise(&summary),
    })
}


pub fn kind_word(kind: EntityKind) -> &'static str {
    match kind {
        EntityKind::Host => KIND_HOST,
        EntityKind::User => KIND_USER,
    }
}


/// One alert through the build and `check_alert`: a refusal is `None` and one `warn!` with the fixed error text (never alert content).
pub fn checked(scope: &TenantScope, publication: &Publication, draft: &Draft<'_>) -> Option<Alert> {
    let built = alert_of(publication, draft).map_err(|error| error.to_string()).and_then(|alert| {
        check_alert(scope, &alert).map_err(|error| error.to_string())?;
        Ok(alert)
    });
    built
        .inspect_err(|reason| {
            let finding = &publication.finding_id;
            warn!("hunt alert refused: finding {finding}: {reason}");
        })
        .ok()
}


/// The refusal reason of one entity name, none when it is named or absent.
pub fn refusal_of(publication: &Publication, name: &str) -> Option<&'static str> {
    let draft = Draft {
        rule_id: String::new(),
        title: ALERT_TITLE,
        kind: KIND_NONE,
        entity: name,
        omitted: None,
    };
    entity_outcome(publication, &draft).1
}


/// The alerts of one window under a grant of entity alerts: entity alerts for the first `grant` non-empty names, one `.more` alert when names are left out, or the one entity-less alert of a count pack or a bound finding.
pub fn build_alerts(scope: &TenantScope, publication: &Publication, grant: usize) -> Built {
    let rule_id = format!("{RULE_PREFIX}{}", publication.finding_id);
    match publication.target {
        Target::Plain | Target::Bound => {
            let kind = if publication.target == Target::Bound { KIND_BOUND } else { KIND_NONE };
            let draft = Draft {
                rule_id,
                title: ALERT_TITLE,
                kind,
                entity: "",
                omitted: None,
            };
            let alert = checked(scope, publication, &draft);
            Built {
                refused: usize::from(alert.is_none()),
                keys: alert.iter().map(|_alert| pack_key(&publication.finding_id)).collect(),
                alerts: alert.into_iter().collect(),
                omitted: 0,
            }
        }
        Target::Entities(entity_kind) => {
            let usable: Vec<&String> = publication.names.iter().filter(|name| !name.is_empty()).collect();
            let given: Vec<&&String> = usable.iter().take(grant).collect();
            let omitted = usable.len() - given.len();
            let pairs: Vec<(Alert, String)> = given
                .iter()
                .filter_map(|name| {
                    let draft = Draft {
                        rule_id: rule_id.clone(),
                        title: ALERT_TITLE,
                        kind: kind_word(entity_kind),
                        entity: name.as_str(),
                        omitted: None,
                    };
                    checked(scope, publication, &draft).map(|alert| (alert, entity_key(kind_word(entity_kind), name)))
                })
                .collect();
            let (mut alerts, mut keys): (Vec<Alert>, Vec<String>) = pairs.into_iter().unzip();
            let entity_refused = given.iter().filter(|name| refusal_of(publication, name).is_some()).count();
            let mut refused = publication.names.len() - usable.len() + given.len() - alerts.len() + entity_refused;
            if omitted > 0 {
                let draft = Draft {
                    rule_id: format!("{rule_id}{MORE_RULE_SUFFIX}"),
                    title: MORE_TITLE,
                    kind: KIND_MORE,
                    entity: "",
                    omitted: Some(omitted),
                };
                let more = checked(scope, publication, &draft);
                refused += usize::from(more.is_none());
                keys.extend(more.iter().map(|_alert| pack_key(&publication.finding_id)));
                alerts.extend(more);
            }
            Built {
                alerts,
                keys,
                refused,
                omitted,
            }
        }
    }
}
