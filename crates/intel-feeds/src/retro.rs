//! Retro-match of IP indicators against stored events: one tenant, one window, match groups and a run summary; nothing is written.

use crate::canon::{canonicalise, detect_type, embedding_head};
use crate::config::{validate_clickhouse, ClickhouseConfig};
use crate::error::EntryError;
use crate::limits::{
    EMBEDDING_PREFIX, HEX_CHARS_PER_BYTE, MAX_RETRO_BYTES, MAX_RETRO_GROUPS_PER_INDICATOR_DAY, MAX_RETRO_IGNORED_NETWORKS, MAX_RETRO_MATCHES,
    MAX_RETRO_ROWS_TO_GROUP, MAX_RETRO_ROWS_TO_READ, MAX_RETRO_SCALAR_BYTES, MAX_RETRO_SECONDS, MAX_RETRO_URL_BYTES, MAX_RETRO_VALUES,
    MAX_RETRO_VALUE_BYTES, MIN_IGNORED_EMBEDDED_PREFIX, MIN_IGNORED_IPV4_PREFIX, MIN_IGNORED_IPV6_PREFIX, RETRO_HOST_CHARS,
};
use crate::lines::numbered_lines;
use crate::load::{agent_for, LoadError};
use crate::model::IocType;
use crate::store::{ioc_table, qualified, quote_identifier, StoreError};
use crate::types::{ElapsedFn, RefusalFn, RetroCallFn, RetroSendFn};
use alerts::entity::MAX_ENTITY_SOURCE_CHARS;
use core_pg::password::read_password;
use ipnet::IpNet;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use siem_ingest::clickhouse::{classify_reply, classify_transport, exception_code, KEY_HEADER, USER_HEADER};
use siem_ingest::error::InsertClass;
use siem_ingest::reader_profile::{changed_statement, pin_clause, profile_refused, read_changed_bytes, url_settings, violations};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read};
use std::net::IpAddr;
use std::time::Duration;
use thiserror::Error;
use time::macros::format_description;
use time::{Date, OffsetDateTime};
use tracing::{info, warn};
use ureq::http::{StatusCode, Uri};
use ureq::Agent;


pub const PARAM_PREFIX: &str = "param_";


/// 159 `TIMEOUT_EXCEEDED` and 160 `TOO_SLOW` (the estimate already exceeds `max_execution_time`; live on a slow view).
pub const TIMEOUT_CODES: [u32; 2] = [159, 160];


pub const ROWS_OR_GROUPS_CODES: [u32; 2] = [158, 396];


pub const BAD_ARGUMENTS_CODE: u32 = 36;


pub const SCALAR_RESULT_ROWS: u64 = 1;


pub const VALUES_PARAM: &str = "values_hex";


pub const IGNORED_PARAM: &str = "ignored";


/// Networks no indicator is alerted for, as the match key writes them (IPv4 mapped): a plain IPv4 CIDR never matches the key.
pub const BUILTIN_NETWORKS: [&str; 14] = [
    "::ffff:0.0.0.0/104",
    "::ffff:10.0.0.0/104",
    "::ffff:100.64.0.0/106",
    "::ffff:127.0.0.0/104",
    "::ffff:169.254.0.0/112",
    "::ffff:172.16.0.0/108",
    "::ffff:192.168.0.0/112",
    "::ffff:224.0.0.0/100",
    "::ffff:240.0.0.0/100",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];


/// The first group of every indicator, then the second of each; ties by a hash that changes with the window start, so other indicators show each round.
pub const ORDER_SCHEDULED: &str = "`foreign` DESC, \
     row_number() OVER (PARTITION BY `indicator`, `event_day` ORDER BY `foreign` DESC, `matched_ip`, `direction`, `host`, `host_was_cut`), \
     sipHash64({start:UInt32}, `indicator`, `event_day`), `indicator`, `event_day`, `matched_ip`, `direction`, `host`";


/// Computed over every group, before `LIMIT BY` and `LIMIT` drop any.
pub const SCHEDULED_COLUMNS: &str = ", toUInt32(count() OVER (PARTITION BY `indicator`, `event_day`)) AS `day_groups`, \
     toUInt32(uniqExact(`indicator`) OVER ()) AS `indicators_matched`";


pub const ORDER_FOR_VALUES: &str = "`foreign` DESC, `indicator`, `first_time`, `matched_ip`, `direction`, `host`";


pub const WINDOW_FILTER: &str =
    "`tenant` = {tenant:String} AND `@timestamp` >= toDateTime({start:UInt32}, 'UTC') AND `@timestamp` < toDateTime({end:UInt32}, 'UTC')";


/// The reader identity (`SELECT` on the events and IOC tables, `dictGet` on the dictionary; never the loader), the events table and the budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetroSettings {
    pub reader: ClickhouseConfig,
    pub events_database: String,
    pub events_table: String,
    pub max_matches: usize,
    pub max_execution_seconds: u32,
    pub max_rows_to_read: u64,
    pub max_rows_to_group_by: u64,
}


#[derive(Debug, Error)]
pub enum RetroError {
    #[error(transparent)]
    Setup(#[from] LoadError),
    #[error(transparent)]
    Statement(#[from] StoreError),
    #[error("retro setting out of range: {0}")]
    Settings(&'static str),
    #[error("the window is empty or outside the supported range")]
    Window,
    #[error("the read was refused: {0:?}")]
    Refused(InsertClass),
    #[error("timeout")]
    Timeout,
    #[error("too_many_rows_or_groups")]
    TooManyRowsOrGroups,
    #[error("dictionary_outdated_or_bad_query")]
    DictionaryOutdatedOrBadQuery,
    #[error("foreign_dictionary")]
    ForeignDictionary,
    #[error("the reply body could not be read: {0:?}")]
    Body(io::ErrorKind),
    #[error("reply larger than {0} bytes")]
    TooManyBytes(u64),
    #[error("more than {0} rows")]
    TooManyRows(usize),
    #[error("a count reply is not a number")]
    Malformed,
    #[error("malformed_reply")]
    MalformedReply,
    #[error("reader_profile_changed: {0} setting(s) outside the allowed list")]
    ReaderProfileChanged(usize),
    #[error("no_values")]
    NoValues,
    #[error("more than {0} values")]
    TooManyValues(usize),
    #[error("a value is not lowercase hex of at most {0} bytes")]
    ValueHex(usize),
    #[error("the request URL is invalid or longer than the cap")]
    UrlTooLong,
}


/// Why a list of ignored networks was refused: the index of the bad entry, never its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NetworksRefusal {
    #[error("ignore_networks holds more than {MAX_RETRO_IGNORED_NETWORKS} entries")]
    TooMany,
    #[error("ignore_networks[{0}] is not a canonical network of at least /16 (IPv4), /32 (IPv6) or /112 (IPv4 embedded in IPv6)")]
    Entry(usize),
}


/// One request: the statement goes in the body, server settings and `param_` values in the URL, under what is left of the deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetroRequest {
    pub statement: String,
    pub settings: Vec<(&'static str, String)>,
    pub params: Vec<(&'static str, String)>,
    pub remaining: Duration,
}


/// The status, the exception code header and the unread body.
pub struct RetroReply {
    pub status: StatusCode,
    pub code: Option<u32>,
    pub body: Box<dyn Read>,
}


/// The statements of a run, all with `tenant`, `start`, `end` (and `limit`) as `param_` values; only a scheduled run has `ignored`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statements {
    pub changed: String,
    pub foreign: String,
    pub not_an_ip: String,
    pub matches: String,
    pub ignored: Option<String>,
}


/// What a scheduled run and a hunt write differently in the match statement, and the networks condition of the `ignored` count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchParts {
    pub columns: &'static str,
    pub filter: String,
    pub order: &'static str,
    pub bound: String,
    pub ignored: Option<String>,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Source,
    Destination,
}


/// One `JSONEachRow` line of the match statement.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetroRow {
    pub indicator: String,
    pub feed: String,
    pub tlp: String,
    pub matched_ip: String,
    pub direction: Direction,
    pub host: String,
    pub host_was_cut: u8,
    pub entity_source: String,
    pub entity_mixed: u8,
    pub event_day: String,
    pub foreign: u8,
    pub matches: u32,
    pub first_time: u32,
    pub last_time: u32,
    #[serde(default)]
    pub day_groups: Option<u32>,
    #[serde(default)]
    pub indicators_matched: Option<u32>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MatchGroup {
    pub tenant: String,
    pub indicator: String,
    pub feed: String,
    pub tlp: String,
    pub matched_ip: String,
    pub direction: Direction,
    pub host: String,
    pub host_cut: bool,
    pub entity_source: String,
    pub entity_mixed: bool,
    pub event_day: Date,
    pub matches: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub first_time: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_time: OffsetDateTime,
}


/// The span between the previous successful window's end and this window's start, never searched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Gap {
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
}


/// An indicator with more groups on one UTC event day than a scheduled run keeps, and its real number of groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndicatorCut {
    pub indicator: String,
    pub event_day: Date,
    pub groups: u32,
}


/// `groups` are returned, `truncated` means more matched than were kept, and `more_than` then holds the cap: the query stops at `max_matches + 1`, so no larger count is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetroSummary {
    pub tenant: String,
    #[serde(with = "time::serde::rfc3339")]
    pub window_start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub window_end: OffsetDateTime,
    pub groups: usize,
    pub more_than: Option<usize>,
    pub truncated: bool,
    pub not_an_ip: u64,
    pub gap: Option<Gap>,
    pub cut: Vec<IndicatorCut>,
    /// Every indicator that matched, shown or not; `None` for a hunt.
    pub indicators_matched: Option<u32>,
    pub indicators_shown: usize,
    /// Events on an ignored network; `None` when the count failed.
    pub ignored: Option<u64>,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetroRun {
    pub groups: Vec<MatchGroup>,
    pub summary: RetroSummary,
}


#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Collected {
    pub groups: Vec<MatchGroup>,
    pub rows: usize,
    pub foreign: bool,
    pub uncounted: usize,
    pub indicators_matched: Option<u32>,
    pub cut: BTreeMap<(String, Date), u32>,
}


pub fn validate_retro(settings: &RetroSettings) -> Result<(), RetroError> {
    validate_clickhouse(&settings.reader).map_err(LoadError::Settings)?;
    quote_identifier(&settings.events_database)?;
    quote_identifier(&settings.events_table)?;
    if settings.max_matches == 0 || settings.max_matches > MAX_RETRO_MATCHES {
        Err(RetroError::Settings("max_matches"))
    } else if settings.max_execution_seconds == 0 || settings.max_execution_seconds > MAX_RETRO_SECONDS {
        Err(RetroError::Settings("max_execution_seconds"))
    } else if settings.max_rows_to_read == 0 || settings.max_rows_to_read > MAX_RETRO_ROWS_TO_READ {
        Err(RetroError::Settings("max_rows_to_read"))
    } else if settings.max_rows_to_group_by == 0 || settings.max_rows_to_group_by > MAX_RETRO_ROWS_TO_GROUP {
        Err(RetroError::Settings("max_rows_to_group_by"))
    } else {
        Ok(())
    }
}


/// Both ends as epoch seconds in `u32`; an empty or reversed window is refused.
pub fn window_epochs(start: OffsetDateTime, end: OffsetDateTime) -> Result<(u32, u32), RetroError> {
    let first = u32::try_from(start.unix_timestamp()).map_err(|_| RetroError::Window)?;
    let last = u32::try_from(end.unix_timestamp()).map_err(|_| RetroError::Window)?;
    if first < last {
        Ok((first, last))
    } else {
        Err(RetroError::Window)
    }
}


/// The first word of a dataset the site collector writes from a syslog line, whose sender is not authenticated.
pub const SYSLOG_DATASET_PREFIX: &str = "syslog.";


/// The end of a condition on `source.ip`: any host can write a syslog line that claims a machine and an address.
pub fn proven_source() -> String {
    format!(" AND NOT startsWith(`event.dataset`, '{SYSLOG_DATASET_PREFIX}')")
}


/// The one definition of "is an IP": `toIPv6OrNull` gives NULL for any other text (empty included), never `::` as an `OrDefault` would.
pub fn ip_or_null(column: &str) -> String {
    format!("toIPv6OrNull(`{column}`)")
}


/// One direction of the events, keyed as IPv6 (IPv4 becomes `::ffff:a.b.c.d`); a non-IP value is filtered out before the key is used.
pub fn direction_select(events: &str, direction: &str, column: &str, condition: &str) -> String {
    format!(
        "SELECT '{direction}' AS `direction`, assumeNotNull({0}) AS `key`, `host.name` AS `event_host`, `@timestamp` AS `ts` \
         FROM {events} WHERE {WINDOW_FILTER} AND isNotNull({0}){condition}",
        ip_or_null(column)
    )
}


pub fn not_an_ip_count(column: &str, condition: &str) -> String {
    format!("countIf(`{column}` != '' AND isNull({}){condition})", ip_or_null(column))
}


/// True for a key inside a built-in network or one of the `operator` networks, each indexed in the one array parameter (`arrayExists` over it is 5 to 20 times slower).
pub fn networks_condition(operator: usize) -> String {
    let builtin = BUILTIN_NETWORKS.iter().map(|network| format!("isIPAddressInRange(`key`, '{network}')"));
    let bound = (1..=operator).map(|index| format!("isIPAddressInRange(`key`, {{{IGNORED_PARAM}:Array(String)}}[{index}])"));
    let tests: Vec<String> = builtin.chain(bound).collect();
    format!("({})", tests.join(" OR "))
}


/// The scheduled statements for `operator` ignored networks; the networks themselves travel as `param_ignored`.
pub fn statements(settings: &RetroSettings, operator: usize) -> Result<Statements, StoreError> {
    let networks = networks_condition(operator);
    let parts = MatchParts {
        columns: SCHEDULED_COLUMNS,
        filter: format!(" AND NOT {networks}"),
        order: ORDER_SCHEDULED,
        bound: format!(" LIMIT {MAX_RETRO_GROUPS_PER_INDICATOR_DAY} BY `indicator`, `event_day`"),
        ignored: Some(networks),
    };
    statements_with(settings, &parts)
}


/// One operator network as the match key writes it: canonical text only, wide networks refused by the index of their entry.
pub fn mapped_network(index: usize, text: &str) -> Result<String, NetworksRefusal> {
    let refused = || NetworksRefusal::Entry(index);
    let canonical = canonical_ip_value(text).map_err(|_| refused())?;
    let network: IpNet = text.parse().map_err(|_| refused())?;
    let (minimum, mapped) = match &network {
        IpNet::V4(version4) => (
            MIN_IGNORED_IPV4_PREFIX,
            format!("::ffff:{}/{}", version4.network(), EMBEDDING_PREFIX + version4.prefix_len()),
        ),
        IpNet::V6(version6) => (
            embedding_head(version6).map_or(MIN_IGNORED_IPV6_PREFIX, |_| MIN_IGNORED_EMBEDDED_PREFIX),
            text.to_owned(),
        ),
    };
    if canonical == text && network.prefix_len() >= minimum {
        Ok(mapped)
    } else {
        Err(refused())
    }
}


/// The refusal of a run, logged with the index: `RetroError` has no variant for it, since `hunt-packs` matches every variant.
pub fn networks_refused(refusal: NetworksRefusal) -> RetroError {
    warn!(%refusal, "ignored networks refused");
    RetroError::Settings("ignore_networks")
}


/// The count is checked first; one bad entry refuses the whole list, since a skipped one would change the detection silently.
pub fn mapped_networks(networks: &[String]) -> Result<Vec<String>, NetworksRefusal> {
    if networks.len() > MAX_RETRO_IGNORED_NETWORKS {
        Err(NetworksRefusal::TooMany)
    } else {
        networks.iter().enumerate().map(|(index, text)| mapped_network(index, text)).collect()
    }
}


/// Why one value of a list was refused: a fixed category, never the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueRefusal {
    Grammar,
    NotIp,
    Canonical,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusedValue {
    pub index: usize,
    pub reason: ValueRefusal,
}


/// The accepted values as lowercase hex of their canonical bytes, and the values refused alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreparedValues {
    pub hex: Vec<String>,
    pub refused: Vec<RefusedValue>,
}


pub fn value_grammar(value: &str) -> bool {
    (1..=MAX_RETRO_VALUE_BYTES).contains(&value.len()) && value.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'.' | b':' | b'/'))
}


pub fn hex_of(text: &str) -> String {
    text.bytes().map(|byte| format!("{byte:02x}")).collect()
}


/// The canonical text of one IP or CIDR value, or the reason it is refused.
pub fn canonical_ip_value(value: &str) -> Result<String, ValueRefusal> {
    if value_grammar(value) {
        let declared = detect_type(value);
        if matches!(declared, IocType::Ipv4 | IocType::Ipv6 | IocType::Cidr) {
            canonicalise(declared, value)
                .map(|canonical| canonical.value)
                .map_err(|_| ValueRefusal::Canonical)
        } else {
            Err(ValueRefusal::NotIp)
        }
    } else {
        Err(ValueRefusal::Grammar)
    }
}


/// More than `MAX_RETRO_VALUES` values is an error before any value is read; a bad value is refused alone.
pub fn prepare_values(values: &[String]) -> Result<PreparedValues, RetroError> {
    if values.len() > MAX_RETRO_VALUES {
        Err(RetroError::TooManyValues(MAX_RETRO_VALUES))
    } else {
        Ok(values.iter().enumerate().fold(PreparedValues::default(), |mut prepared, (index, value)| {
            match canonical_ip_value(value) {
                Ok(canonical) => prepared.hex.push(hex_of(&canonical)),
                Err(reason) => prepared.refused.push(RefusedValue { index, reason }),
            }
            prepared
        }))
    }
}


pub fn hex_item_valid(item: &str) -> bool {
    let maximum = MAX_RETRO_VALUE_BYTES * HEX_CHARS_PER_BYTE;
    (1..=maximum).contains(&item.len())
        && item.len().is_multiple_of(HEX_CHARS_PER_BYTE)
        && item.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}


/// The `param_` array text of `Array(String)`: only `[0-9a-f.:/]` inside quotes (hex or canonical networks), so nothing is escaped.
pub fn values_array(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|item| format!("'{item}'")).collect();
    format!("[{}]", items.join(","))
}


/// The scheduled statements restricted to the given values (hex of the canonical bytes), ordered so a truncated run's prefix is complete.
pub fn statements_for(settings: &RetroSettings, values_hex: &[String]) -> Result<Statements, RetroError> {
    if values_hex.is_empty() {
        Err(RetroError::NoValues)
    } else if values_hex.len() > MAX_RETRO_VALUES {
        Err(RetroError::TooManyValues(MAX_RETRO_VALUES))
    } else if !values_hex.iter().all(|item| hex_item_valid(item)) {
        Err(RetroError::ValueHex(MAX_RETRO_VALUE_BYTES))
    } else {
        let dictionary = format!("{}.{}", settings.reader.database, settings.reader.dictionary);
        let filter = format!(" AND has(arrayMap(x -> unhex(x), {{{VALUES_PARAM}:Array(String)}}), dictGet('{dictionary}', 'indicator', `key`))");
        let parts = MatchParts {
            columns: "",
            filter,
            order: ORDER_FOR_VALUES,
            bound: String::new(),
            ignored: None,
        };
        Ok(statements_with(settings, &parts)?)
    }
}


pub fn statements_with(settings: &RetroSettings, parts: &MatchParts) -> Result<Statements, StoreError> {
    let MatchParts {
        columns,
        filter,
        order,
        bound,
        ignored,
    } = parts;
    let reader = &settings.reader;
    let events = qualified(&settings.events_database, &settings.events_table)?;
    let source = ioc_table(&reader.database, &reader.table)?;
    quote_identifier(&reader.dictionary)?;
    let dictionary = format!("{}.{}", reader.database, reader.dictionary);
    let scalar_pins = settings_clause(settings, SCALAR_RESULT_ROWS);
    let match_pins = settings_clause(settings, settings.max_matches as u64 + 1);
    let proven = proven_source();
    let listed = format!(
        "FROM ({} UNION ALL {}) WHERE dictHas('{dictionary}', `key`)",
        direction_select(&events, "source", "source.ip", &proven),
        direction_select(&events, "destination", "destination.ip", "")
    );
    let entity = format!("substringUTF8(toValidUTF8(`event_host`), 1, {})", MAX_ENTITY_SOURCE_CHARS + 1);
    Ok(Statements {
        changed: changed_statement(),
        foreign: format!(
            "SELECT count() FROM (SELECT 1 FROM {source} WHERE `tenant` != {{tenant:String}} AND `checked` = 1 LIMIT 1){scalar_pins} FORMAT TabSeparated"
        ),
        not_an_ip: format!(
            "SELECT {} + {} FROM {events} WHERE {WINDOW_FILTER}{scalar_pins} FORMAT TabSeparated",
            not_an_ip_count("source.ip", &proven),
            not_an_ip_count("destination.ip", "")
        ),
        matches: format!(
            "SELECT dictGet('{dictionary}', 'indicator', `key`) AS `indicator`, dictGet('{dictionary}', 'feed', `key`) AS `feed`, \
             dictGet('{dictionary}', 'tlp', `key`) AS `tlp`, IPv6NumToString(`key`) AS `matched_ip`, `direction`, \
             substringUTF8(toValidUTF8(`event_host`), 1, {RETRO_HOST_CHARS}) AS `host`, \
             toUInt8(lengthUTF8(toValidUTF8(`event_host`)) > {RETRO_HOST_CHARS}) AS `host_was_cut`, \
             min({entity}) AS `entity_source`, toUInt8(min({entity}) != max({entity})) AS `entity_mixed`, \
             toString(toDate(`ts`, 'UTC')) AS `event_day`, toUInt8(dictGet('{dictionary}', 'tenant', `key`) != {{tenant:String}}) AS `foreign`, \
             toUInt32(count()) AS `matches`, toUInt32(toUnixTimestamp(min(`ts`))) AS `first_time`, toUInt32(toUnixTimestamp(max(`ts`))) AS `last_time`{columns} \
             {listed}{filter} \
             GROUP BY `indicator`, `feed`, `tlp`, `matched_ip`, `direction`, `host`, `host_was_cut`, `event_day`, `foreign` \
             ORDER BY {order}{bound} LIMIT {{limit:UInt64}}{match_pins} FORMAT JSONEachRow"
        ),
        ignored: ignored
            .as_ref()
            .map(|networks| format!("SELECT count() {listed} AND {networks}{scalar_pins} FORMAT TabSeparated")),
    })
}


/// The reader's own limits (never `max_result_rows`, which each statement sets itself).
pub fn retro_limits(settings: &RetroSettings) -> Vec<(&'static str, String)> {
    vec![
        ("max_execution_time", settings.max_execution_seconds.to_string()),
        ("max_rows_to_read", settings.max_rows_to_read.to_string()),
        ("max_rows_to_group_by", settings.max_rows_to_group_by.to_string()),
    ]
}


/// The pins of one statement as a `SETTINGS` clause (siem-ingest `reader_profile`, shared with the other ClickHouse readers).
pub fn settings_clause(settings: &RetroSettings, result_rows: u64) -> String {
    pin_clause(&retro_limits(settings), result_rows)
}


/// The URL keeps only the settings a statement cannot carry: `readonly` (changing it in a query is refused) and the exception format.
pub fn server_settings() -> Vec<(&'static str, String)> {
    url_settings(None)
}


/// Only the status and the numeric exception code are read, never the server's text.
pub fn refusal(status: StatusCode, code: Option<u32>) -> Option<RetroError> {
    classify_reply(status, code).map(|class| match code {
        Some(found) if TIMEOUT_CODES.contains(&found) => RetroError::Timeout,
        Some(found) if ROWS_OR_GROUPS_CODES.contains(&found) => RetroError::TooManyRowsOrGroups,
        Some(BAD_ARGUMENTS_CODE) => RetroError::DictionaryOutdatedOrBadQuery,
        _ => RetroError::Refused(class),
    })
}


/// The refusal of the settings check: an error the profile caused is `ReaderProfileChanged`, never a data error.
pub fn check_refusal(status: StatusCode, code: Option<u32>) -> Option<RetroError> {
    refusal(status, code).map(|error| {
        if profile_refused(code) {
            RetroError::ReaderProfileChanged(1)
        } else {
            error
        }
    })
}


/// One request under what is left of the deadline; a spent deadline sends nothing. `refuse` maps an error reply.
pub fn fetch_with(
    send: &RetroSendFn,
    settings: &RetroSettings,
    elapsed: &ElapsedFn,
    statement: &str,
    params: Vec<(&'static str, String)>,
    refuse: RefusalFn,
) -> Result<RetroReply, RetroError> {
    let remaining = Duration::from_millis(settings.reader.timeout_ms).saturating_sub(elapsed());
    if remaining.is_zero() {
        Err(RetroError::Timeout)
    } else {
        let reply = send(&RetroRequest {
            statement: statement.to_owned(),
            settings: server_settings(),
            params,
            remaining,
        })?;
        refuse(reply.status, reply.code).map_or(Ok(reply), Err)
    }
}


pub fn fetch(
    send: &RetroSendFn,
    settings: &RetroSettings,
    elapsed: &ElapsedFn,
    statement: &str,
    params: Vec<(&'static str, String)>,
) -> Result<RetroReply, RetroError> {
    fetch_with(send, settings, elapsed, statement, params, refusal)
}


/// A read error maps to a fixed variant: the `io::Error` of a body reader may carry transport text.
pub fn body_failure(error: &io::Error) -> RetroError {
    if error.kind() == io::ErrorKind::TimedOut {
        RetroError::Timeout
    } else {
        RetroError::Body(error.kind())
    }
}


/// The reader's changed settings, one name per line: a name outside the pins, a pinned name missing (a filtered or empty `system.settings`) or a reply over the cap refuses, counted and never named.
pub fn read_changed(reply: RetroReply, settings: &RetroSettings) -> Result<(), RetroError> {
    let bytes = read_changed_bytes(reply.body).map_err(|error| body_failure(&error))?;
    let found = violations(&bytes, &retro_limits(settings), None);
    if found > 0 {
        Err(RetroError::ReaderProfileChanged(found))
    } else {
        Ok(())
    }
}


pub fn parse_scalar(bytes: &[u8]) -> Result<u64, RetroError> {
    let text = std::str::from_utf8(bytes).map_err(|_| RetroError::Malformed)?;
    let digits = text.trim_end_matches('\n');
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        Err(RetroError::Malformed)
    } else {
        digits.parse::<u64>().map_err(|_| RetroError::Malformed)
    }
}


/// At most `MAX_RETRO_SCALAR_BYTES + 1` bytes are ever buffered.
pub fn read_scalar(reply: RetroReply) -> Result<u64, RetroError> {
    let mut bytes = Vec::new();
    reply
        .body
        .take(MAX_RETRO_SCALAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| body_failure(&error))?;
    if bytes.len() as u64 > MAX_RETRO_SCALAR_BYTES {
        Err(RetroError::Malformed)
    } else {
        parse_scalar(&bytes)
    }
}


/// The unix seconds of a `u32` always fit; the saturating add never reaches its bound.
pub fn time_of(seconds: u32) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH.saturating_add(time::Duration::seconds(i64::from(seconds)))
}


pub fn group_of(row: RetroRow, tenant: &str) -> Result<MatchGroup, RetroError> {
    let event_day = Date::parse(&row.event_day, format_description!("[year]-[month]-[day]")).map_err(|_| RetroError::MalformedReply)?;
    row.matched_ip.parse::<IpAddr>().map_err(|_| RetroError::MalformedReply)?;
    Ok(MatchGroup {
        tenant: tenant.to_owned(),
        indicator: row.indicator,
        feed: row.feed,
        tlp: row.tlp,
        matched_ip: row.matched_ip,
        direction: row.direction,
        host: row.host,
        host_cut: row.host_was_cut != 0,
        entity_source: row.entity_source,
        entity_mixed: row.entity_mixed != 0,
        event_day,
        matches: row.matches,
        first_time: time_of(row.first_time),
        last_time: time_of(row.last_time),
    })
}


/// A line that does not parse is an error: the lines come from a fixed query with JSON-escaped fields, so a bad one is a server abnormality.
pub fn absorb(mut collected: Collected, text: Result<String, EntryError>, tenant: &str) -> Result<Collected, RetroError> {
    let line = text.map_err(|_| RetroError::MalformedReply)?;
    let found = serde_json::from_str::<RetroRow>(&line).map_err(|_| RetroError::MalformedReply)?;
    collected.rows += 1;
    collected.foreign = collected.foreign || found.foreign != 0;
    let counts = found.day_groups.zip(found.indicators_matched);
    let group = group_of(found, tenant)?;
    match counts {
        Some((day_groups, indicators)) => {
            collected.indicators_matched = Some(indicators);
            if day_groups > MAX_RETRO_GROUPS_PER_INDICATOR_DAY {
                collected.cut.insert((group.indicator.clone(), group.event_day), day_groups);
            }
        }
        None => collected.uncounted += 1,
    }
    collected.groups.push(group);
    Ok(collected)
}


/// Stops at the first line over `max_rows`; the query's own `LIMIT` makes that an error.
pub fn collect(reader: &mut dyn BufRead, tenant: &str, max_rows: usize) -> Result<Collected, RetroError> {
    numbered_lines(reader).try_fold(Collected::default(), |collected, line| {
        let numbered = line.map_err(|error| body_failure(&error))?;
        let next = absorb(collected, numbered.text, tenant)?;
        if next.rows > max_rows {
            Err(RetroError::TooManyRows(max_rows))
        } else {
            Ok(next)
        }
    })
}


/// The body is read through `take(MAX_RETRO_BYTES + 1)`: more bytes, or a cut reply, is an error and nothing is returned.
pub fn read_groups(reply: RetroReply, tenant: &str, max_rows: usize) -> Result<Collected, RetroError> {
    let mut reader = BufReader::new(reply.body.take(MAX_RETRO_BYTES + 1));
    let collected = collect(&mut reader, tenant, max_rows);
    let over_cap = reader.get_ref().limit() == 0;
    let found = if over_cap {
        Err(RetroError::TooManyBytes(MAX_RETRO_BYTES))
    } else {
        collected
    };
    found.and_then(|rows| if rows.foreign { Err(RetroError::ForeignDictionary) } else { Ok(rows) })
}


pub fn gap_of(previous_end: Option<OffsetDateTime>, start: OffsetDateTime) -> Option<Gap> {
    previous_end
        .filter(|previous| *previous < start)
        .map(|previous| Gap { from: previous, to: start })
}


/// Settings check, foreign check on the source table, the non-IP count, the match query, then the count of ignored events, all under the one deadline `reader.timeout_ms`.
pub fn retro_run(
    settings: &RetroSettings,
    ignored: &[String],
    start: OffsetDateTime,
    end: OffsetDateTime,
    previous_end: Option<OffsetDateTime>,
    elapsed: &ElapsedFn,
    send: &RetroSendFn,
) -> Result<RetroRun, RetroError> {
    validate_retro(settings)?;
    let networks = mapped_networks(ignored).map_err(networks_refused)?;
    let text = statements(settings, networks.len())?;
    let extra = if networks.is_empty() {
        Vec::new()
    } else {
        vec![(IGNORED_PARAM, values_array(&networks))]
    };
    run_statements(settings, &text, extra, (start, end), previous_end, elapsed, send)
}


/// The same run restricted to the values (hex, see `statements_for`); the array travels as the `values_hex` `param_` of the match query only.
pub fn retro_run_for(
    settings: &RetroSettings,
    values_hex: &[String],
    start: OffsetDateTime,
    end: OffsetDateTime,
    previous_end: Option<OffsetDateTime>,
    elapsed: &ElapsedFn,
    send: &RetroSendFn,
) -> Result<RetroRun, RetroError> {
    validate_retro(settings)?;
    let text = statements_for(settings, values_hex)?;
    let extra = vec![(VALUES_PARAM, values_array(values_hex))];
    run_statements(settings, &text, extra, (start, end), previous_end, elapsed, send)
}


/// The count of ignored events informs only: a failure is logged and `None`, never an error that would lose the groups already read.
pub fn ignored_count(counted: Result<u64, RetroError>) -> Option<u64> {
    match counted {
        Ok(events) => Some(events),
        Err(error) => {
            warn!(%error, "ignored events not counted");
            None
        }
    }
}


pub fn cuts_of(cut: BTreeMap<(String, Date), u32>) -> Vec<IndicatorCut> {
    cut.into_iter()
        .map(|((indicator, event_day), groups)| IndicatorCut {
            indicator,
            event_day,
            groups,
        })
        .collect()
}


pub fn run_statements(
    settings: &RetroSettings,
    text: &Statements,
    extra: Vec<(&'static str, String)>,
    window: (OffsetDateTime, OffsetDateTime),
    previous_end: Option<OffsetDateTime>,
    elapsed: &ElapsedFn,
    send: &RetroSendFn,
) -> Result<RetroRun, RetroError> {
    let (start, end) = window;
    let (first, last) = window_epochs(start, end)?;
    let tenant = settings.reader.tenant.as_str();
    let tenant_param = || ("tenant", tenant.to_owned());
    let window_params = || vec![tenant_param(), ("start", first.to_string()), ("end", last.to_string())];
    fetch_with(send, settings, elapsed, &text.changed, Vec::new(), check_refusal).and_then(|reply| read_changed(reply, settings))?;
    let foreign_rows = fetch(send, settings, elapsed, &text.foreign, vec![tenant_param()]).and_then(read_scalar)?;
    if foreign_rows > 0 {
        Err(RetroError::ForeignDictionary)
    } else {
        let not_an_ip = fetch(send, settings, elapsed, &text.not_an_ip, window_params()).and_then(read_scalar)?;
        let limit = settings.max_matches + 1;
        let mut match_params = window_params();
        match_params.push(("limit", limit.to_string()));
        match_params.extend(extra.iter().cloned());
        let collected = fetch(send, settings, elapsed, &text.matches, match_params).and_then(|reply| read_groups(reply, tenant, limit))?;
        if text.ignored.is_some() && collected.uncounted > 0 {
            Err(RetroError::MalformedReply)
        } else {
            let ignored = text.ignored.as_ref().map_or(Some(0), |statement| {
                let mut params = window_params();
                params.extend(extra);
                ignored_count(fetch(send, settings, elapsed, statement, params).and_then(read_scalar))
            });
            let truncated = collected.groups.len() > settings.max_matches;
            let mut groups = collected.groups;
            groups.truncate(settings.max_matches);
            let summary = RetroSummary {
                tenant: tenant.to_owned(),
                window_start: start,
                window_end: end,
                groups: groups.len(),
                more_than: truncated.then_some(settings.max_matches),
                truncated,
                not_an_ip,
                gap: gap_of(previous_end, start),
                cut: cuts_of(collected.cut),
                indicators_matched: text.ignored.as_ref().map(|_| collected.indicators_matched.unwrap_or(0)),
                indicators_shown: groups.iter().map(|group| group.indicator.as_str()).collect::<BTreeSet<&str>>().len(),
                ignored,
            };
            let (returned, cut_indicators) = (summary.groups, summary.cut.len());
            info!(returned, truncated, not_an_ip, cut_indicators, ignored, "retro match done");
            Ok(RetroRun { groups, summary })
        }
    }
}


/// Everything but the RFC 3986 unreserved characters is percent-encoded, so no `&`, `=`, `,`, `[` or quote survives in a pair.
pub const QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');


/// Every pair as `name=value`, names and values percent-encoded, joined onto the base URL with `?`.
pub fn url_text(base: &str, request: &RetroRequest) -> String {
    let encode = |text: &str| utf8_percent_encode(text, QUERY_ENCODE_SET).to_string();
    let settings = request.settings.iter().map(|(name, value)| format!("{}={}", encode(name), encode(value)));
    let params = request
        .params
        .iter()
        .map(|(name, value)| format!("{}={}", encode(&format!("{PARAM_PREFIX}{name}")), encode(value)));
    let pairs: Vec<String> = settings.chain(params).collect();
    if pairs.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", pairs.join("&"))
    }
}


/// The whole URL text is checked against `max` and parsed here, so the checked text is the URI sent and ureq never rebuilds it (its rebuild unwraps).
pub fn request_uri(base: &str, request: &RetroRequest, max: usize) -> Result<Uri, RetroError> {
    let text = url_text(base, request);
    if text.len() > max {
        Err(RetroError::UrlTooLong)
    } else {
        Uri::try_from(text).map_err(|_| RetroError::UrlTooLong)
    }
}


/// The real sender: one POST, the statement as body, no redirect, the server's text never read.
pub fn send_request(agent: &Agent, config: &ClickhouseConfig, password: &str, request: &RetroRequest) -> Result<RetroReply, RetroError> {
    let uri = request_uri(&config.url, request, MAX_RETRO_URL_BYTES)?;
    agent
        .post(uri)
        .header(USER_HEADER, &config.user)
        .header(KEY_HEADER, password)
        .config()
        .timeout_global(Some(request.remaining))
        .http_status_as_error(false)
        .build()
        .send(request.statement.as_str())
        .map(|response| RetroReply {
            status: response.status(),
            code: exception_code(response.headers()),
            body: Box::new(response.into_body().into_reader()),
        })
        .map_err(|error| RetroError::Refused(classify_transport(&error)))
}


/// The scheduled run through `send_request`; `ignored` are the operator's networks.
pub fn run_retro(
    settings: &RetroSettings,
    ignored: &[String],
    start: OffsetDateTime,
    end: OffsetDateTime,
    previous_end: Option<OffsetDateTime>,
    elapsed: &ElapsedFn,
) -> Result<RetroRun, RetroError> {
    run_sending(settings, &|send| retro_run(settings, ignored, start, end, previous_end, elapsed, send))
}


/// The run restricted to the values (hex of the canonical bytes, see `prepare_values`); a hunt ignores no network.
pub fn run_retro_for(
    settings: &RetroSettings,
    values_hex: &[String],
    start: OffsetDateTime,
    end: OffsetDateTime,
    previous_end: Option<OffsetDateTime>,
    elapsed: &ElapsedFn,
) -> Result<RetroRun, RetroError> {
    run_sending(settings, &|send| {
        retro_run_for(settings, values_hex, start, end, previous_end, elapsed, send)
    })
}


/// Settings validated first, then the password and CA are read, then the call gets the real sender.
pub fn run_sending(settings: &RetroSettings, call: &RetroCallFn) -> Result<RetroRun, RetroError> {
    validate_retro(settings)?;
    let password = read_password(&settings.reader.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(&settings.reader)?;
    let result = call(&|request: &RetroRequest| send_request(&agent, &settings.reader, key, request));
    if result.is_err() {
        warn!("retro match failed");
    }
    result
}
