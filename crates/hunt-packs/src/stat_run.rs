use crate::run::{failure_line, fetch_reply, Entities, HuntOutcome, ReadRequest, RunError, WideText};
use crate::stat_model::{stat_pack, StatHunt, Statistic};
use crate::types::{StatRow, WideRow};
use alerts::entity::MAX_ENTITY_SOURCE_CHARS;
use hunt_stats::beacon::beaconing;
use hunt_stats::model::{BeaconLimits, StackLimits};
use hunt_stats::stack::rare_keys;
use metric_alerts::fetch::{FetchSettings, FORMAT_SUFFIX};
use siem_ingest::reader_profile::pin_clause;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::{Duration, Instant};
use tracing::warn;
use ureq::Agent;


/// Longest kept entity or key in characters; a longer one is cut, so a long name still groups with itself.
pub const MAX_FIELD_CHARS: usize = 128;


/// The byte budget of one row: `read_rows` buffers at most this many bytes per allowed row.
pub const MAX_LINE_BYTES: u64 = 1_024;


/// The pack query as a subquery with a row limit one above the bound, so a reply of `max_rows + 1` rows says the bound was passed.
pub fn rows_statement(query: &str, limits: &[(&'static str, String)], max_rows: u32) -> String {
    let body = query.trim_end().trim_end_matches(';').trim_end();
    let cap = u64::from(max_rows) + 1;
    let pins = pin_clause(limits, cap);
    format!("SELECT * FROM (\n{body}\n) LIMIT {cap}{pins}{FORMAT_SUFFIX}")
}


/// The character a TabSeparated escape letter stands for, or none for a sequence ClickHouse does not write.
pub fn unescaped(letter: char) -> Option<char> {
    match letter {
        'b' => Some('\u{8}'),
        'f' => Some('\u{c}'),
        'r' => Some('\r'),
        'n' => Some('\n'),
        't' => Some('\t'),
        '0' => Some('\0'),
        '\'' => Some('\''),
        '\\' => Some('\\'),
        _ => None,
    }
}


/// Decodes exactly the escapes ClickHouse writes in TabSeparated (`\b \f \r \n \t \0 \' \\`); any other backslash sequence or a trailing lone backslash is `BadRows`.
pub fn unescape_tsv(field: &str) -> Result<String, RunError> {
    let (decoded, pending) = field.chars().try_fold((String::new(), false), |(mut text, escaped), character| {
        if escaped {
            text.push(unescaped(character).ok_or(RunError::BadRows)?);
            Ok((text, false))
        } else if character == '\\' {
            Ok((text, true))
        } else {
            text.push(character);
            Ok((text, false))
        }
    })?;
    (!pending).then_some(decoded).ok_or(RunError::BadRows)
}


/// Decoded, then cut at `MAX_FIELD_CHARS` characters (the cut is always after the decode).
pub fn field_of(raw: &str) -> Result<String, RunError> {
    unescape_tsv(raw).map(|text| text.chars().take(MAX_FIELD_CHARS).collect())
}


/// One `entity<TAB>key` line: the entity decoded, its wide text kept to `MAX_ENTITY_SOURCE_CHARS` + 1 characters and its first `MAX_FIELD_CHARS` as the row's entity; TSV escapes tabs and newlines inside a value, so more than one raw tab is not a row.
pub fn parse_line(line: &str) -> Result<WideRow, RunError> {
    let (entity, key) = line.split_once('\t').ok_or(RunError::BadRows)?;
    (!key.contains('\t')).then_some(()).ok_or(RunError::BadRows)?;
    let wide: String = unescape_tsv(entity)?.chars().take(MAX_ENTITY_SOURCE_CHARS + 1).collect();
    let cut: String = wide.chars().take(MAX_FIELD_CHARS).collect();
    Ok(((cut, field_of(key)?), wide))
}


/// Every line of the body, or `BadRows` for the first line that is not a row (an exception text is never skipped).
pub fn parse_rows(bytes: &[u8]) -> Result<Vec<WideRow>, RunError> {
    let text = std::str::from_utf8(bytes).map_err(|_| RunError::BadRows)?;
    if text.is_empty() {
        Ok(Vec::new())
    } else {
        text.strip_suffix('\n').ok_or(RunError::BadRows)?.split('\n').map(parse_line).collect()
    }
}


/// The rows of a reply, or `None` when it holds more than `max_rows` rows or more bytes than the row budget; at most one byte past the budget is ever buffered.
pub fn read_rows(reader: &mut dyn Read, max_rows: u32) -> Result<Option<Vec<WideRow>>, RunError> {
    let budget = (u64::from(max_rows) + 1) * MAX_LINE_BYTES;
    let mut bytes = Vec::new();
    reader.take(budget + 1).read_to_end(&mut bytes).map_err(RunError::Body)?;
    let lines = bytes.iter().filter(|byte| **byte == b'\n').count() as u64;
    if bytes.len() as u64 > budget || lines > u64::from(max_rows) {
        Ok(None)
    } else {
        parse_rows(&bytes).map(Some)
    }
}


/// Rows of `entity<TAB>unix seconds` grouped by entity.
pub fn timestamps_by_entity(rows: &[StatRow]) -> Result<BTreeMap<&str, Vec<i64>>, RunError> {
    rows.iter()
        .try_fold(BTreeMap::new(), |mut groups: BTreeMap<&str, Vec<i64>>, (entity, seconds)| {
            let value = seconds.parse::<i64>().map_err(|_| RunError::BadRows)?;
            groups.entry(entity.as_str()).or_default().push(value);
            Ok(groups)
        })
}


/// The match count and the matched entity names in alert order, each name once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matched {
    pub count: u64,
    pub names: Vec<String>,
}


/// Rarity: the keys' entities, rarest key first then by name; beaconing: the entities at or above the floor, by name.
pub fn count_matches(hunt: &StatHunt, rows: &[StatRow]) -> Result<Matched, RunError> {
    let capacity = hunt.max_rows as usize;
    match hunt.statistic {
        Statistic::Rarity { max_entities } => {
            let limits = StackLimits {
                max_rows: capacity,
                max_keys: capacity,
                max_examples: max_entities,
            };
            let report = rare_keys(rows, max_entities, &limits).map_err(RunError::Stats)?;
            let mut seen = BTreeSet::new();
            let names = report
                .keys
                .iter()
                .flat_map(|key| key.examples.iter())
                .filter(|name| seen.insert(name.as_str()))
                .cloned()
                .collect();
            Ok(Matched {
                count: report.keys.len() as u64,
                names,
            })
        }
        Statistic::Beaconing { min_regularity_ppm } => {
            let limits = BeaconLimits {
                max_timestamps: capacity,
                ..BeaconLimits::default()
            };
            let floor = i128::from(min_regularity_ppm);
            let names = timestamps_by_entity(rows)?
                .into_iter()
                .map(|(name, seconds)| {
                    beaconing(&seconds, &limits)
                        .map(|score| score.is_some_and(|scored| scored.regularity_ppm >= floor).then(|| name.to_owned()))
                        .map_err(RunError::Stats)
                })
                .collect::<Result<Vec<Option<String>>, RunError>>()?
                .into_iter()
                .flatten()
                .collect::<Vec<String>>();
            Ok(Matched {
                count: names.len() as u64,
                names,
            })
        }
    }
}


/// The wide text of each name: the first row's text, `Mixed` when another row with the same cut holds a different one.
pub fn wide_texts(rows: &[WideRow], names: &[String]) -> BTreeMap<String, WideText> {
    let wanted: BTreeSet<&str> = names.iter().map(String::as_str).collect();
    rows.iter()
        .filter(|((cut, _key), _wide)| wanted.contains(cut.as_str()))
        .fold(BTreeMap::new(), |mut texts, ((cut, _key), wide)| {
            texts
                .entry(cut.clone())
                .and_modify(|known| {
                    if *known != WideText::Text(wide.clone()) {
                        *known = WideText::Mixed;
                    }
                })
                .or_insert_with(|| WideText::Text(wide.clone()));
            texts
        })
}


/// The outcome of the rows read, or the bound outcome when the reply passed `max_rows`: matches `max_rows + 1`, a finding stored under the bound id.
pub fn outcome_of(hunt: &StatHunt, rows: Option<Vec<WideRow>>) -> Result<HuntOutcome, RunError> {
    match rows {
        Some(found) => {
            let cut_rows: Vec<StatRow> = found.iter().map(|(row, _wide)| row.clone()).collect();
            let found_matches = count_matches(hunt, &cut_rows)?;
            let wide = wide_texts(&found, &found_matches.names);
            Ok(HuntOutcome {
                matches: found_matches.count,
                finding: found_matches.count > hunt.max_matches,
                bound: None,
                entities: Some(Entities {
                    kind: hunt.entity_kind,
                    names: found_matches.names,
                    wide,
                }),
            })
        }
        None => Ok(HuntOutcome {
            matches: u64::from(hunt.max_rows) + 1,
            finding: true,
            bound: Some(u64::from(hunt.max_rows)),
            entities: None,
        }),
    }
}


/// The same reader path as a pack (`fetch_reply`: settings check, pins, one deadline), then the statistic over the rows.
pub fn execute_stat_timed(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    hunt: &StatHunt,
    tenant: &str,
    now: u64,
    budget: &dyn Fn() -> Duration,
) -> Result<HuntOutcome, RunError> {
    let pack = stat_pack(hunt);
    let request = ReadRequest { pack: &pack, tenant, now };
    let response = fetch_reply(agent, settings, password, &request, budget, &|limits| {
        rows_statement(&hunt.query, limits, hunt.max_rows)
    })?;
    let rows = read_rows(&mut response.into_body().into_reader(), hunt.max_rows)?;
    outcome_of(hunt, rows)
}


/// Runs one statistical hunt once for one tenant and window; one `warn!` per failed run and one `warn!` per bound hit.
pub fn run_stat(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    hunt: &StatHunt,
    tenant: &str,
    now: u64,
    remaining: Duration,
) -> Result<HuntOutcome, RunError> {
    let started = Instant::now();
    let outcome = execute_stat_timed(agent, settings, password, hunt, tenant, now, &|| {
        remaining.saturating_sub(started.elapsed())
    });
    match &outcome {
        Err(error) => {
            let line = failure_line(&stat_pack(hunt), tenant, error);
            warn!("{line}");
        }
        Ok(found) if found.bound.is_some() => {
            let id = &hunt.id;
            warn!("stat hunt {id}: more than the row bound, stored as a bound finding");
        }
        Ok(_) => (),
    }
    outcome
}
