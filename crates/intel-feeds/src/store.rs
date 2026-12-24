use crate::canon::canonicalise;
use crate::config::FeedConfig;
use crate::limits::{
    DEFAULT_TTL_SECONDS, MAX_BATCH_BYTES, MAX_IDENTIFIER_BYTES, MAX_LOGGED_FEED_NAMES, MAX_READ_ROWS, MAX_ROWS_PER_BATCH, MAX_SCAN_ROWS,
};
use crate::model::{Ioc, Source, Tlp};
use crate::types::{IocKey, TtlDefaults};
use serde_json::json;
use siem_ingest::reader_profile::{pin_clause, OVERFLOW_MODE, OVERFLOW_MODES, RESET_SETTINGS};
use std::collections::BTreeMap;
use thiserror::Error;
use time::{Duration, OffsetDateTime};
use tracing::warn;


pub const COUNT_ROWS: u64 = 2;


pub const ROW_OVERHEAD: u64 = 197;


pub const BYTES_CLAMP: u64 = u32::MAX as u64;


pub const QUOTES: u64 = 2;


pub const SHORT_ESCAPE: u64 = 2;


pub const UNICODE_ESCAPE: u64 = 6;


#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid identifier `{0}`")]
    Identifier(String),
}


/// The per-feed default TTL by feed name, and the TTL used when neither the IOC nor its feed has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreSettings {
    pub tenant: String,
    pub feed_ttl_seconds: TtlDefaults,
    pub fallback_ttl_seconds: u32,
}


/// Each batch body is JSON lines, ready for `INSERT … FORMAT JSONEachRow`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InsertPlan {
    pub batches: Vec<Batch>,
    pub rows: usize,
    pub expired: u64,
    pub unsourced: u64,
    pub oversized: u64,
    pub not_canonical: u64,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Batch {
    pub body: String,
    pub rows: usize,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowOutcome {
    Kept(String),
    Expired,
    Unsourced,
    NotCanonical,
}


pub fn settings_for(tenant: &str, feeds: &[FeedConfig]) -> StoreSettings {
    StoreSettings {
        tenant: tenant.to_owned(),
        feed_ttl_seconds: feeds
            .iter()
            .filter_map(|feed| feed.ttl_seconds.map(|ttl| (feed.name.clone(), ttl)))
            .collect(),
        fallback_ttl_seconds: DEFAULT_TTL_SECONDS,
    }
}


/// Letters, digits and underscore, not starting with a digit, at most `MAX_IDENTIFIER_BYTES`.
pub fn quote_identifier(name: &str) -> Result<String, StoreError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_IDENTIFIER_BYTES
        && name.chars().all(|character| character.is_ascii_alphanumeric() || character == '_')
        && !name.starts_with(|character: char| character.is_ascii_digit());
    if valid {
        Ok(format!("`{name}`"))
    } else {
        Err(StoreError::Identifier(name.to_owned()))
    }
}


pub fn qualified(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!("{}.{}", quote_identifier(database)?, quote_identifier(table)?))
}


/// The fixed suffix of the per-feed table: the configured name is the legacy table, never written again.
pub const TABLE_SUFFIX: &str = "_v2";


/// The per-feed table (one row per tenant, type, value and feed): every reader and the writer derive its name here.
pub fn ioc_table(database: &str, table: &str) -> Result<String, StoreError> {
    suffixed_name(database, table, TABLE_SUFFIX)
}


/// The fixed prefix of the tables the legacy rows are copied into before the rename: the per-feed table only ever appears complete.
pub const STAGING_SUFFIX: &str = "_v2_staging";


/// The length of a start's staging token: lowercase hexadecimal, one per start.
pub const TOKEN_BYTES: usize = 16;


/// What a configured table name leaves out of `MAX_IDENTIFIER_BYTES` for the staging name: the suffix, an underscore and the token.
pub const STAGING_ROOM: usize = STAGING_SUFFIX.len() + 1 + TOKEN_BYTES;


/// The most leftover staging tables one start drops; the rest go at the next start.
pub const MAX_LEFTOVERS: usize = 32;


/// The most bytes read from the leftover list: every name at its longest and a line end.
pub const LEFTOVER_REPLY_BYTES: u64 = (MAX_LEFTOVERS * (MAX_IDENTIFIER_BYTES + 1)) as u64;


/// A token is `TOKEN_BYTES` lowercase hexadecimal characters.
pub fn valid_token(token: &str) -> bool {
    token.len() == TOKEN_BYTES && token.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}


fn staging_name(table: &str, token: &str) -> Result<String, StoreError> {
    if valid_token(token) {
        Ok(format!("{table}{STAGING_SUFFIX}_{token}"))
    } else {
        Err(StoreError::Identifier(token.to_owned()))
    }
}


/// The staging table of one start; a configured name keeps room for this longer name, so both names are always valid together.
pub fn staging_table(database: &str, table: &str, token: &str) -> Result<String, StoreError> {
    quote_identifier(table)?;
    if table.len() + STAGING_ROOM > MAX_IDENTIFIER_BYTES {
        Err(StoreError::Identifier(table.to_owned()))
    } else {
        qualified(database, &staging_name(table, token)?)
    }
}


fn suffixed_name(database: &str, table: &str, suffix: &str) -> Result<String, StoreError> {
    quote_identifier(table)?;
    if table.len() + STAGING_ROOM > MAX_IDENTIFIER_BYTES {
        Err(StoreError::Identifier(table.to_owned()))
    } else {
        qualified(database, &format!("{table}{suffix}"))
    }
}


/// Orders the rows of one value: the most restrictive first (the rank of a TLP, any text outside the five known values ranking as `red`), ties by the smallest feed name.
pub const WINNER_KEY: &str = "tuple(4 - multiIf(s.tlp = 'clear', 0, s.tlp = 'green', 1, s.tlp = 'amber', 2, s.tlp = 'amber_strict', 3, 4), s.feed)";


/// One published row per value: the most restrictive TLP of every live row (`checked` or not), published only when a row is `checked`.
pub const MERGED_COLUMNS: &str =
    "argMin(s.feed, {key}) AS `feed`, argMin(s.feed_version, {key}) AS `feed_version`, max(s.confidence) AS `confidence`, \
     argMin(s.tlp, {key}) AS `tlp`, min(s.first_seen) AS `first_seen`, max(s.last_seen) AS `last_seen`, max(s.expires_at) AS `expires_at`";


pub const PUBLISHED: &str = "HAVING max(s.checked) = 1";


pub fn merged_columns() -> String {
    MERGED_COLUMNS.replace("{key}", WINNER_KEY)
}


/// The per-feed table: one row per tenant, type, value and feed, replaced by the version of the load round.
pub fn feed_table_ddl(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(feed_table_text(&ioc_table(database, table)?))
}


/// The staging table of the copy, with the per-feed table's exact columns, engine and order.
pub fn staging_table_ddl(database: &str, table: &str, token: &str) -> Result<String, StoreError> {
    Ok(feed_table_text(&staging_table(database, table, token)?))
}


fn feed_table_text(target: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {target} (\n    \
         `tenant` String,\n    \
         `ioc_type` LowCardinality(String),\n    \
         `value` String,\n    \
         `feed` String,\n    \
         `feed_version` String,\n    \
         `confidence` UInt8,\n    \
         `tlp` LowCardinality(String),\n    \
         `first_seen` DateTime('UTC'),\n    \
         `last_seen` DateTime('UTC'),\n    \
         `expires_at` DateTime('UTC'),\n    \
         `version` UInt32,\n    \
         `checked` UInt8 DEFAULT 0\n\
         )\n\
         ENGINE = ReplacingMergeTree(`version`)\n\
         ORDER BY (`tenant`, `ioc_type`, `value`, `feed`)\n\
         TTL `expires_at` DELETE"
    )
}


/// The feed name a legacy row is copied under: the prefix is refused in every feed name, so no feed write can replace such a row.
pub const LEGACY_FEED_PREFIX: &str = "legacy:";


/// The live rows (`expires_at` after the `cutoff` epoch) of the legacy table copied into the staging table under `legacy:<old feed>`, each keeping its stored merged TLP, `checked` and expiry; the legacy table is left as it is.
pub fn migrate_statement(database: &str, table: &str, token: &str, cutoff: u32) -> Result<String, StoreError> {
    Ok(format!(
        "INSERT INTO {target} (`tenant`, `ioc_type`, `value`, `feed`, `feed_version`, `confidence`, `tlp`, `first_seen`, `last_seen`, `expires_at`, \
         `version`, `checked`) SELECT `tenant`, `ioc_type`, `value`, concat('{LEGACY_FEED_PREFIX}', `feed`), `feed_version`, `confidence`, `tlp`, \
         `first_seen`, `last_seen`, `expires_at`, `version`, `checked` FROM {legacy} FINAL WHERE `expires_at` > toDateTime({cutoff})",
        target = staging_table(database, table, token)?,
        legacy = qualified(database, table)?
    ))
}


/// The live legacy rows at the same cutoff: the number the copy must have produced.
pub fn legacy_count_statement(database: &str, table: &str, cutoff: u32) -> Result<String, StoreError> {
    Ok(format!(
        "SELECT toUInt64(count()) FROM {} FINAL WHERE `expires_at` > toDateTime({cutoff}) FORMAT TabSeparated",
        qualified(database, table)?
    ))
}


/// The rows of the staging table at the same cutoff.
pub fn staging_count_statement(database: &str, table: &str, token: &str, cutoff: u32) -> Result<String, StoreError> {
    Ok(format!(
        "SELECT toUInt64(count()) FROM {} FINAL WHERE `expires_at` > toDateTime({cutoff}) FORMAT TabSeparated",
        staging_table(database, table, token)?
    ))
}


/// The one statement that makes the per-feed table appear, complete; ClickHouse refuses it when the target exists.
pub fn rename_statement(database: &str, table: &str, token: &str) -> Result<String, StoreError> {
    Ok(format!(
        "RENAME TABLE {} TO {}",
        staging_table(database, table, token)?,
        ioc_table(database, table)?
    ))
}


/// The read that decides whether the start step copies: only a start that finds no per-feed table copies the legacy rows.
pub fn exists_statement(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!("EXISTS TABLE {} FORMAT TabSeparated", ioc_table(database, table)?))
}


/// Removes the staging table of an older start (one that stopped before its rename).
pub fn drop_statement(database: &str, table: &str, token: &str) -> Result<String, StoreError> {
    Ok(format!("DROP TABLE IF EXISTS {}", staging_table(database, table, token)?))
}


fn staging_prefix(table: &str) -> String {
    format!("{table}{STAGING_SUFFIX}_")
}


/// Lists at most `MAX_LEFTOVERS` staging tables of any start, by name: the names are read back and checked by `leftover_tokens`.
pub fn leftover_statement(database: &str, table: &str) -> Result<String, StoreError> {
    quote_identifier(database)?;
    quote_identifier(table)?;
    Ok(format!(
        "SELECT name FROM system.tables WHERE database = '{database}' AND startsWith(name, '{}') ORDER BY name LIMIT {MAX_LEFTOVERS} FORMAT TabSeparated",
        staging_prefix(table)
    ))
}


/// The tokens of the staging tables an answer names; a line that is not `<table>_v2_staging_<token>` is not ours and is left alone.
pub fn leftover_tokens(table: &str, answer: &str) -> Vec<String> {
    let prefix = staging_prefix(table);
    answer
        .lines()
        .filter_map(|line| line.strip_prefix(prefix.as_str()))
        .filter(|token| valid_token(token))
        .map(str::to_owned)
        .collect()
}


/// The legacy table (one row per value, the configured name): created only so the start step can copy its live rows.
pub fn table_ddl(database: &str, table: &str) -> Result<String, StoreError> {
    let target = qualified(database, table)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {target} (\n    \
         `tenant` String,\n    \
         `ioc_type` LowCardinality(String),\n    \
         `value` String,\n    \
         `feed` String,\n    \
         `feed_version` String,\n    \
         `confidence` UInt8,\n    \
         `tlp` LowCardinality(String),\n    \
         `first_seen` DateTime('UTC'),\n    \
         `last_seen` DateTime('UTC'),\n    \
         `expires_at` DateTime('UTC'),\n    \
         `version` UInt32,\n    \
         `checked` UInt8 DEFAULT 0\n\
         )\n\
         ENGINE = ReplacingMergeTree(`version`)\n\
         ORDER BY (`tenant`, `ioc_type`, `value`)\n\
         TTL `expires_at` DELETE"
    ))
}


/// Adds the TLP column to a table created before it existed; such rows read as `red` until the next load rewrites them.
pub fn tlp_column_ddl(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!(
        "ALTER TABLE {} ADD COLUMN IF NOT EXISTS `tlp` LowCardinality(String) DEFAULT 'red'",
        qualified(database, table)?
    ))
}


/// Adds the checked flag to a table created before it existed; such rows read as 0 and stay out of the dictionary until a load rewrites them.
pub fn checked_column_ddl(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!(
        "ALTER TABLE {} ADD COLUMN IF NOT EXISTS `checked` UInt8 DEFAULT 0",
        qualified(database, table)?
    ))
}


/// The one `FROM … FINAL WHERE … GROUP BY … HAVING` of the read and of the writer's key query: one group per value, over every live row of the tenant.
pub fn read_source(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!(
        "FROM {} AS s FINAL WHERE s.`tenant` = {{tenant:String}} AND s.`ioc_type` IN ('domain', 'ipv4', 'ipv6', 'cidr') \
         AND s.`expires_at` > toDateTime({{now:UInt32}}) GROUP BY s.`ioc_type`, s.`value` {PUBLISHED}",
        ioc_table(database, table)?
    ))
}


/// The scan pins of every IOC read: rows read from the table and groups held, both `throw` through the shared overflow modes.
pub fn scan_limits(groups: u64) -> Vec<(&'static str, String)> {
    vec![(ROWS_TO_READ, MAX_SCAN_ROWS.to_string()), (ROWS_TO_GROUP_BY, groups.to_string())]
}


/// The scan pin of the keys query alone: its groups stream, so a group cap would arrive after the headers as a cut body.
pub fn keys_limits() -> Vec<(&'static str, String)> {
    vec![(ROWS_TO_READ, MAX_SCAN_ROWS.to_string())]
}


pub const ROWS_TO_READ: &str = "max_rows_to_read";


pub const ROWS_TO_GROUP_BY: &str = "max_rows_to_group_by";


/// One tenant's live network and domain values, one row each, one more than the cap so the reader can tell a truncated list from a full one; the pins are in its `SETTINGS` clause.
pub fn read_statement(database: &str, table: &str) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), MAX_READ_ROWS as u64 + 1);
    Ok(format!(
        "SELECT s.`ioc_type` AS `ioc_type`, s.`value` AS `value`, {} {} ORDER BY `ioc_type`, `value` LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        merged_columns(),
        read_source(database, table)?
    ))
}


/// The keys the read would return, on the same source, for the writer's budget.
pub fn keys_statement(database: &str, table: &str) -> Result<String, StoreError> {
    let pins = pin_clause(&keys_limits(), MAX_READ_ROWS as u64 + 1);
    Ok(format!(
        "SELECT s.`ioc_type` AS `ioc_type`, s.`value` AS `value` {} LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        read_source(database, table)?
    ))
}


/// The digest of every distinct value one feed holds, `share` + 1 at most; no `FINAL`: an unexpired version hidden by one that expires sooner is live again once the newer one is dropped, so it counts.
pub fn digest_statement(database: &str, table: &str, share: usize) -> Result<String, StoreError> {
    let pins = pin_clause(&keys_limits(), share as u64 + 1);
    Ok(format!(
        "SELECT lower(hex(SHA256(concat(`ioc_type`, ' ', `value`)))) AS `digest` FROM (SELECT DISTINCT `ioc_type`, `value` FROM {} \
         WHERE `tenant` = {{tenant:String}} AND `feed` = {{feed:String}} AND `expires_at` > toDateTime({{now:UInt32}}) \
         LIMIT {{limit:UInt64}}){pins} FORMAT JSONEachRow",
        ioc_table(database, table)?
    ))
}


/// The tenant's live rows of every type, one number.
pub fn count_statement(database: &str, table: &str) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), COUNT_ROWS);
    Ok(format!(
        "SELECT toUInt32(count()) AS `live` FROM {} FINAL WHERE `tenant` = {{tenant:String}} AND `expires_at` > toDateTime({{now:UInt32}}) \
         LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        ioc_table(database, table)?
    ))
}


/// The feeds holding the most live rows of the tenant, whatever the settings say today.
pub fn top_statement(database: &str, table: &str) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), MAX_LOGGED_FEED_NAMES as u64 + 1);
    Ok(format!(
        "SELECT `feed`, toUInt32(count()) AS `live` FROM {} FINAL WHERE `tenant` = {{tenant:String}} AND `expires_at` > toDateTime({{now:UInt32}}) \
         GROUP BY `feed` ORDER BY `live` DESC, `feed` LIMIT {MAX_LOGGED_FEED_NAMES}{pins} FORMAT JSONEachRow",
        ioc_table(database, table)?
    ))
}


/// The bytes the read reply would hold for the same values: the JSON size of the value plus the widest feed and version among its rows plus a fixed overhead per row, clamped to a `UInt32`.
pub fn bytes_statement(database: &str, table: &str) -> Result<String, StoreError> {
    let pins = pin_clause(&scan_limits(MAX_READ_ROWS as u64 + 1), COUNT_ROWS);
    Ok(format!(
        "SELECT toUInt32(least(sum(length(toJSONString(`value`)) + `feed_bytes` + `version_bytes` + {ROW_OVERHEAD}), {BYTES_CLAMP})) AS `bytes` FROM \
         (SELECT s.`value` AS `value`, max(length(toJSONString(s.`feed`))) AS `feed_bytes`, max(length(toJSONString(s.`feed_version`))) AS `version_bytes` \
         {}) LIMIT {{limit:UInt64}}{pins} FORMAT JSONEachRow",
        read_source(database, table)?
    ))
}


/// The size of a string as ClickHouse writes it in `JSONEachRow`: quotes included, `/` escaped, control characters as `\u00XX`; never below the real size.
pub fn json_len(text: &str) -> u64 {
    text.chars().fold(QUOTES, |total, character| {
        total
            + match character {
                '"' | '\\' | '/' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => SHORT_ESCAPE,
                control if control < ' ' => UNICODE_ESCAPE,
                '\u{2028}' | '\u{2029}' => UNICODE_ESCAPE,
                other => other.len_utf8() as u64,
            }
    })
}


/// The bytes of one read row, the line end included: the budget and the writer both count with it.
pub fn row_bytes(value: &str, feed: &str, version: &str) -> u64 {
    json_len(value) + json_len(feed) + json_len(version) + ROW_OVERHEAD
}


/// What replacing a row already counted can add: its feed and version, whatever the old ones were.
pub fn replacement_bytes(feed: &str, version: &str) -> u64 {
    json_len(feed) + json_len(version)
}


/// Removes the dictionary so `dictionary_ddl` creates it fresh: `CREATE OR REPLACE` builds a `_tmp_replace_*` dictionary that needs grants on that pattern.
pub fn drop_dictionary_statement(database: &str, dictionary: &str) -> Result<String, StoreError> {
    Ok(format!("DROP DICTIONARY IF EXISTS {}", qualified(database, dictionary)?))
}


/// Every overflow mode `throw` and every reset of the HTTP reads, escaped for the quoted `QUERY`: a profile never cuts or drops a value silently.
pub fn dictionary_modes() -> String {
    OVERFLOW_MODES
        .iter()
        .map(|name| format!("{name} = '{OVERFLOW_MODE}'"))
        .chain(RESET_SETTINGS.iter().map(|(name, value)| format!("{name} = {value}")))
        .map(|pin| pin.replace('\'', "\\'"))
        .collect::<Vec<String>>()
        .join(", ")
}


/// The dictionary reads the whole table as `user`, a loopback no-password identity over the secure native `port`: no credential is in the DDL text.
pub fn dictionary_ddl(database: &str, table: &str, dictionary: &str, user: &str, port: u16) -> Result<String, StoreError> {
    let source = ioc_table(database, table)?;
    quote_identifier(user)?;
    let target = qualified(database, dictionary)?;
    let merged = merged_columns().replace('\'', "\\'");
    let modes = dictionary_modes();
    Ok(format!(
        "CREATE DICTIONARY {target} (\n    \
         `prefix` String,\n    \
         `tenant` String,\n    \
         `indicator` String,\n    \
         `tlp` String,\n    \
         `feed` String,\n    \
         `feed_version` String,\n    \
         `confidence` UInt8,\n    \
         `first_seen` DateTime('UTC'),\n    \
         `last_seen` DateTime('UTC'),\n    \
         `expires_at` DateTime('UTC')\n\
         )\n\
         PRIMARY KEY `prefix`\n\
         SOURCE(CLICKHOUSE(USER '{user}' HOST '127.0.0.1' PORT {port} SECURE 1 QUERY 'SELECT s.`value` AS `prefix`, s.`tenant` AS `tenant`, s.`value` AS `indicator`, {merged} \
         FROM {source} AS s FINAL WHERE s.`ioc_type` IN (\\'ipv4\\', \\'ipv6\\', \\'cidr\\') AND s.`expires_at` > now() \
         GROUP BY s.`tenant`, s.`value` {PUBLISHED} SETTINGS {modes}'))\n\
         LAYOUT(IP_TRIE)\n\
         LIFETIME(MIN 30 MAX 300)"
    ))
}


pub fn insert_statement(database: &str, table: &str) -> Result<String, StoreError> {
    Ok(format!("INSERT INTO {} FORMAT JSONEachRow", ioc_table(database, table)?))
}


/// The IOC's own expiry, else last-seen plus the default of the feed that carries the row, else last-seen plus the fallback; seconds since the epoch.
pub fn expiry_epoch(ioc: &Ioc, feed: &str, settings: &StoreSettings) -> i64 {
    ioc.expires_at.map_or_else(
        || {
            let ttl = settings.feed_ttl_seconds.get(feed).copied().unwrap_or(settings.fallback_ttl_seconds);
            ioc.last_seen
                .checked_add(Duration::seconds(i64::from(ttl)))
                .map_or(i64::MAX, OffsetDateTime::unix_timestamp)
        },
        OffsetDateTime::unix_timestamp,
    )
}


pub fn epoch_u32(seconds: i64) -> u32 {
    seconds.clamp(0, i64::from(u32::MAX)) as u32
}


/// True when `canonicalise` gives back exactly this type and value, so `checked = 1` is true whatever the caller.
pub fn is_canonical(ioc: &Ioc) -> bool {
    canonicalise(ioc.ioc_type, &ioc.value).is_ok_and(|canonical| canonical.ioc_type == ioc.ioc_type && canonical.value == ioc.value)
}


/// One row of one feed's record: its own times, expiry, confidence and version, with the TLP the round knew for the value (never less restrictive than the record's).
pub fn row_line(ioc: &Ioc, source: &Source, tlp: Tlp, expires: i64, settings: &StoreSettings, now: OffsetDateTime) -> String {
    json!({
        "tenant": settings.tenant,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "feed": source.feed,
        "feed_version": source.version,
        "confidence": ioc.confidence,
        "tlp": tlp.max(ioc.tlp),
        "first_seen": epoch_u32(ioc.first_seen.unix_timestamp()),
        "last_seen": epoch_u32(ioc.last_seen.unix_timestamp()),
        "expires_at": epoch_u32(expires),
        "version": epoch_u32(now.unix_timestamp()),
        "checked": 1,
    })
    .to_string()
}


/// One outcome per source of the record: the rows one feed record writes, each judged by its own feed's expiry.
pub fn row_of(ioc: &Ioc, tlp: Tlp, settings: &StoreSettings, now: OffsetDateTime) -> Vec<RowOutcome> {
    if !is_canonical(ioc) {
        vec![RowOutcome::NotCanonical]
    } else if ioc.sources.is_empty() {
        vec![RowOutcome::Unsourced]
    } else {
        ioc.sources
            .iter()
            .map(|source| {
                let expires = expiry_epoch(ioc, &source.feed, settings);
                if source.feed.starts_with(LEGACY_FEED_PREFIX) {
                    RowOutcome::Unsourced
                } else if expires <= now.unix_timestamp() {
                    RowOutcome::Expired
                } else {
                    RowOutcome::Kept(row_line(ioc, source, tlp, expires, settings, now))
                }
            })
            .collect()
    }
}


/// The most restrictive TLP the round holds for each value, over every record of every feed.
pub fn round_tlps(iocs: &[Ioc]) -> BTreeMap<IocKey, Tlp> {
    iocs.iter().fold(BTreeMap::new(), |mut known, ioc| {
        let slot = known.entry((ioc.ioc_type, ioc.value.clone())).or_insert(ioc.tlp);
        *slot = (*slot).max(ioc.tlp);
        known
    })
}


/// Appends one JSON line to the last batch while both bounds hold, else opens a new batch; a line over the byte bound alone is dropped.
pub fn push_line(plan: &mut InsertPlan, line: &str) {
    let needed = line.len() + 1;
    if needed > MAX_BATCH_BYTES {
        plan.oversized += 1;
    } else {
        let fits = |batch: &Batch| batch.rows < MAX_ROWS_PER_BATCH && batch.body.len() + needed <= MAX_BATCH_BYTES;
        if let Some(batch) = plan.batches.last_mut().filter(|batch| fits(batch)) {
            batch.body.push_str(line);
            batch.body.push('\n');
            batch.rows += 1;
        } else {
            plan.batches.push(Batch {
                body: format!("{line}\n"),
                rows: 1,
            });
        }
        plan.rows += 1;
    }
}


/// `iocs` are the feed records of the round (one per feed and value): each writes one row per source, and every row carries the most restrictive TLP of its value in the round. Past expiries are dropped and logged once for the whole call.
pub fn insert_plan(iocs: &[Ioc], settings: &StoreSettings, now: OffsetDateTime) -> InsertPlan {
    let mut plan = InsertPlan::default();
    let tlps = round_tlps(iocs);
    iocs.iter().for_each(|ioc| {
        let tlp = tlps.get(&(ioc.ioc_type, ioc.value.clone())).copied().unwrap_or(ioc.tlp);
        row_of(ioc, tlp, settings, now).into_iter().for_each(|outcome| match outcome {
            RowOutcome::Kept(line) => push_line(&mut plan, &line),
            RowOutcome::Expired => plan.expired += 1,
            RowOutcome::Unsourced => plan.unsourced += 1,
            RowOutcome::NotCanonical => plan.not_canonical += 1,
        });
    });
    let left_out = (plan.expired, plan.unsourced, plan.oversized, plan.not_canonical);
    if left_out.0 + left_out.1 + left_out.2 + left_out.3 > 0 {
        warn!(?left_out, "IOCs left out: expired, unsourced, oversized, not canonical");
    }
    plan
}
