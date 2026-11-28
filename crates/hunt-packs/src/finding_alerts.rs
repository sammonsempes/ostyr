use crate::model::EntityKind;
use crate::schedule::RunWindow;
use alerts::id::{absorb, alert_id};
use alerts::model::{Alert, Severity};
use alerts::store::{check_alert, summarise};
use core_pg::scope::TenantScope;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tracing::warn;
use unicode_general_category::{get_general_category, GeneralCategory};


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


pub const ENTITY_ESCAPED_CHARS: usize = 256;


pub const KIND_HOST: &str = "host";


pub const KIND_USER: &str = "user";


pub const KIND_NONE: &str = "none";


pub const KIND_BOUND: &str = "bound";


pub const KIND_MORE: &str = "more";


const ESCAPED_CATEGORIES: [GeneralCategory; 6] = [
    GeneralCategory::Control,
    GeneralCategory::Format,
    GeneralCategory::LineSeparator,
    GeneralCategory::ParagraphSeparator,
    GeneralCategory::PrivateUse,
    GeneralCategory::Unassigned,
];


/// The blank-rendering letters of the status-page list, escaped like `intel-feeds` `BLANK_LETTERS` (the same fifteen characters).
pub const BLANK_LETTERS: [char; 15] = [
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
    pub now_micros: u64,
}


#[derive(Debug, Error)]
pub enum BuildError {
    #[error("the window end is outside the supported time range")]
    Range(#[source] time::error::ComponentRange),
    #[error("a time cannot be written as RFC 3339")]
    Format(#[source] time::error::Format),
}


/// The alerts that passed `check_alert`, the count of candidates refused (empty, build or check failures) and the entities left out by the grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub alerts: Vec<Alert>,
    pub refused: usize,
    pub omitted: usize,
}


/// Controls, every format, separator, private-use and unassigned character, and the backslash.
pub fn is_unsafe_char(character: char) -> bool {
    character == '\\' || ESCAPED_CATEGORIES.contains(&get_general_category(character))
}


/// Unsafe and blank-rendering characters escaped, then at most `ENTITY_ESCAPED_CHARS` characters of the result on a whole-escape boundary; the flag says a cut happened (as `intel-feeds` `escaped_host`).
pub fn escaped_entity(name: &str) -> (String, bool) {
    let pieces: Vec<String> = name
        .chars()
        .map(|character| {
            if is_unsafe_char(character) || BLANK_LETTERS.contains(&character) {
                character.escape_unicode().to_string()
            } else {
                character.to_string()
            }
        })
        .collect();
    let kept: Vec<&String> = pieces
        .iter()
        .scan(0, |used, piece| {
            *used += piece.chars().count();
            Some((*used, piece))
        })
        .take_while(|(used, _piece)| *used <= ENTITY_ESCAPED_CHARS)
        .map(|(_used, piece)| piece)
        .collect();
    (kept.iter().map(|piece| piece.as_str()).collect(), kept.len() < pieces.len())
}


/// The UTC day number of a unix second.
pub fn day_of(seconds: i64) -> i64 {
    seconds.div_euclid(SECONDS_PER_DAY)
}


/// `hunt:` plus SHA-256 over the length-prefixed tenant, finding id, kind word, raw cut entity (never the escaped text) and UTC day of the window end.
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


/// The text parts of one alert; `entity` is the raw cut name, empty for an entity-less alert.
pub struct Draft<'draft> {
    pub rule_id: String,
    pub title: &'static str,
    pub kind: &'static str,
    pub entity: &'draft str,
    pub omitted: Option<usize>,
}


pub fn alert_of(publication: &Publication, draft: &Draft<'_>) -> Result<Alert, BuildError> {
    let (shown, cut) = escaped_entity(draft.entity);
    let event_ids = vec![event_id_of(
        &publication.tenant,
        &publication.finding_id,
        draft.kind,
        draft.entity,
        day_of(publication.window.end),
    )];
    let end = rfc3339_of(publication.window.end)?;
    let named = Some(shown).filter(|text| !text.is_empty());
    let summary: Value = json!({
        "pack": publication.pack_id,
        "finding": publication.finding_id,
        "window_start": rfc3339_of(publication.window.start)?,
        "window_end": end,
        "matches": publication.matches,
        "baseline": publication.baseline,
        "entity_kind": draft.kind,
        "entity_cut": cut,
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
        host_name: named.clone().filter(|_| draft.kind == KIND_HOST),
        user_name: named.filter(|_| draft.kind == KIND_USER),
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
                alerts: alert.into_iter().collect(),
                omitted: 0,
            }
        }
        Target::Entities(entity_kind) => {
            let usable: Vec<&String> = publication.names.iter().filter(|name| !name.is_empty()).collect();
            let given: Vec<&&String> = usable.iter().take(grant).collect();
            let omitted = usable.len() - given.len();
            let mut alerts: Vec<Alert> = given
                .iter()
                .filter_map(|name| {
                    let draft = Draft {
                        rule_id: rule_id.clone(),
                        title: ALERT_TITLE,
                        kind: kind_word(entity_kind),
                        entity: name.as_str(),
                        omitted: None,
                    };
                    checked(scope, publication, &draft)
                })
                .collect();
            let mut refused = publication.names.len() - usable.len() + given.len() - alerts.len();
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
                alerts.extend(more);
            }
            Built { alerts, refused, omitted }
        }
    }
}
