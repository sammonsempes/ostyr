//! The dispatch of one round: each open on-call alert due on a listed channel is sent, and `oncall_notifications` is the ledger.

use crate::alert::{FailureReason, Outcome, Param, Statement};
use crate::alert_source::{non_empty, take_lease, SourceDetails, SourceSettings};
use crate::burst::{
    count_bound, count_notice, count_pick, forget_counts, groups_text, hour_start, keep_within, note_count, owed_of_row, CountPick, Group, OwedCount,
};
use crate::channel::parse_channel;
use crate::error::{OncallError, StoreError, TransportError, TransportKind};
use crate::event_time::notice_time;
use crate::late::{late_bound, late_notice, late_text, line_ready, note_line, note_sent, open_cut, widen_cut, LateFacts, Owed};
use crate::limits::{
    DEFAULT_SAME_PER_HOUR, MAX_ATTEMPTS_CAP, MAX_COUNTED_ALERTS, MAX_LATE_COUNT, MAX_NOTIFY_CHANNELS, MAX_PER_ROUND_CAP, MAX_SAME_PER_HOUR_CAP,
    MAX_SEND_NAMES,
};
use crate::load::read_limited;
use crate::message::alert_notice;
use crate::model::{AlertNotice, Channel, Message, NoticeTime, Raised, Wording};
use crate::notify::notify_one;
use crate::outage::{
    back_line, end_sweep, forget_alert, forget_gone, full_line, hold_alert, is_held, memory_of, newcomer_picks, note_away, note_try, ripe_pick,
    Absence, Pick, PickKind,
};
use crate::rows::{cell_int, cell_text, cell_time};
use crate::secret::open_last_component;
use crate::serve::{MILLIS_PER_SECOND, MODULE};
use crate::settings::{validate_settings, TransportSettings};
use crate::store::record_notification;
use crate::types::{AppendFn, DispatchMemory, RoundClock, Row, SendFn, Sender};
use crate::validate::check_between;
use alert_meanings::model::Language;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use chrono::{DateTime, Utc};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome as AuditOutcome};
use core_audit::types::ParameterMap;
use core_config::error::ConfigError;
use core_pg::scope::{tenant_scope, TenantScope};
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::future::Future;
use std::io::ErrorKind;
use std::ops::RangeInclusive;
use std::path::{Component, Path, PathBuf};
use time::OffsetDateTime;
use tracing::{debug, info, warn};


/// `max_per_round` is at most `MAX_PER_ROUND_CAP` and each pass that goes on spent a send, so no round has more passes than this.
pub const MAX_PASSES: usize = 100;


pub const DUE_ID: usize = 0;


pub const DUE_SEVERITY: usize = 1;


pub const DUE_TITLE: usize = 2;


pub const DUE_HOST: usize = 3;


pub const DUE_USER: usize = 4;


pub const DUE_FAILED: usize = 5;


pub const DUE_OPENED: usize = 6;


pub const DUE_EVENT: usize = 7;


pub const DUE_CREATED: usize = 8;


pub const DUE_BACK: usize = 9;


pub const DUE_SOURCE: usize = 10;


pub const DUE_RULE: usize = 11;


pub const DUE_LEVEL: usize = 12;


pub const DUE_MACHINE: usize = 13;


pub const DUE_TOLD: usize = 14;


/// A mail server asks to try again later with these codes.
pub const MAIL_TRANSIENT_CODES: RangeInclusive<u16> = 400..=499;


pub const GAVE_UP_ACTION: &str = "oncall.notify.gave_up";


pub const GAVE_UP_REQUEST: &str = "dispatch";


pub const NOTIFY_KEYS: [&str; 2] = ["channel", "alert"];


/// The details are read by their whole key: a join was planned as a scan of the tenant for each alert when the tenant came after the last ANALYZE.
macro_rules! due_tables_text {
    () => {
        "FROM oncall_alerts a CROSS JOIN LATERAL (SELECT d.severity, d.title, d.host, d.username, d.source_alert FROM oncall_alert_details d \
    WHERE d.tenant = a.tenant AND d.alert = a.id LIMIT 1) d \
    CROSS JOIN LATERAL (SELECT count(*) FILTER (WHERE n.outcome = 'failed') AS failed, count(*) FILTER (WHERE n.outcome = 'sent') AS sent, \
    count(*) FILTER (WHERE n.outcome = 'folded') AS folded FROM oncall_notifications n WHERE n.tenant = a.tenant AND n.alert = a.id AND n.channel = $3::text) l"
    };
}


/// Params: `$3` channel name, `$4` max failed attempts, `$5` JSON array of the sendable severity names. The unresolved alerts with details, no `sent` nor `folded` row and fewer failed rows than `$4` for the channel.
macro_rules! unsent_text {
    () => {
        " WHERE a.tenant = $1 AND a.state <> 'resolved' AND d.severity = ANY(ARRAY(SELECT jsonb_array_elements_text($5::text::jsonb))) \
    AND l.sent = 0 AND l.folded = 0 AND l.failed < $4::bigint"
    };
}


macro_rules! platform_actor_text {
    () => {
        "metric-alerts"
    };
}


/// The actor of `metric-alerts` when it closes an alert whose measure is back to normal; any other actor is a person.
pub const PLATFORM_ACTOR: &str = platform_actor_text!();


/// The platform closed the alert: nobody has read it.
macro_rules! platform_closed_text {
    () => {
        concat!("(t.status = 'closed' AND t.actor = '", platform_actor_text!(), "')")
    };
}


/// The unsent alerts that no person closed: the state is read by the whole key of `alert_triage`, so its plan never rests on statistics, and only for an alert without a `sent` nor a `folded` row.
macro_rules! due_conditions_text {
    () => {
        concat!(
            unsent_text!(),
            " AND COALESCE((SELECT t.status FROM alert_triage t WHERE t.tenant = a.tenant AND t.alert_id = d.source_alert AND l.sent = 0 AND l.folded = 0 \
            AND NOT ",
            platform_closed_text!(),
            "), '') NOT IN ('closed', 'false_positive')"
        )
    };
}


macro_rules! due_alerts_text {
    () => {
        concat!(due_tables_text!(), due_conditions_text!())
    };
}


/// The machine of the row `s` of `alerts`: the id of its certificate, else the host that the event claims, each behind a letter of its own so that neither passes for the other.
macro_rules! machine_text {
    () => {
        "COALESCE('a:' || s.agent_id, 'h:' || NULLIF(s.host_name, ''), '')"
    };
}


/// The groups of the channel with a row between the two times, and how many of their alerts were told one by one and counted in it. A row without its alert has no group.
macro_rules! recent_text {
    ($from:literal, $now:literal) => {
        concat!(
            "recent AS MATERIALIZED (SELECT s.rule_id AS rule, ",
            machine_text!(),
            " AS machine, s.severity AS level, count(*) FILTER (WHERE r.outcome = 'sent') AS sent, \
            count(*) FILTER (WHERE r.outcome = 'folded') AS folded FROM oncall_notifications r \
            CROSS JOIN LATERAL (SELECT d.source_alert FROM oncall_alert_details d WHERE d.tenant = r.tenant AND d.alert = r.alert LIMIT 1) d \
            CROSS JOIN LATERAL (SELECT s.rule_id, s.agent_id, s.host_name, s.severity FROM alerts s \
            WHERE s.tenant = r.tenant AND s.id = d.source_alert LIMIT 1) s \
            WHERE r.tenant = $1 AND r.channel = $3::text AND r.outcome IN ('sent', 'folded') AND r.at > ",
            $from,
            "::timestamptz AND r.at <= ",
            $now,
            "::timestamptz GROUP BY 1, 2, 3)"
        )
    };
}


/// The row of `alerts` of a due alert, all NULL when it is gone.
macro_rules! source_text {
    () => {
        " LEFT JOIN LATERAL (SELECT s.id, s.rule_id, s.severity, s.event_time, s.created, s.agent_id, s.host_name FROM alerts s \
        WHERE s.tenant = a.tenant AND s.id = d.source_alert LIMIT 1) s ON true"
    };
}


/// The group of the alert has a place left in the hour; an alert whose row of `alerts` is gone has no group.
macro_rules! has_place_text {
    ($most:literal) => {
        concat!(
            " AND ((s.rule_id, ",
            machine_text!(),
            ", s.severity) IN (SELECT g.rule, g.machine, g.level FROM recent g WHERE g.sent >= ",
            $most,
            "::bigint)) IS NOT TRUE"
        )
    };
}


/// `$2` limit; the last columns are the failed count, the opening time, the start of the text of the event's time, when the platform raised the alert, when it closed it, the id, the rule and the severity of the row of `alerts` (empty when it is gone), the machine and how many messages its group had in the hour. `$6` is a JSON array of alert ids, left out when `$7` is 0 and the only ones read when it is 1; the ids are above `$8` and at most `$9`. The hour goes from `$10` to `$11`, and an alert whose group had `$12` messages in it is left out.
macro_rules! due_page_text {
    () => {
        concat!(
            "WITH ",
            recent_text!("$10", "$11"),
            " SELECT a.id, d.severity, d.title, COALESCE(d.host, ''), COALESCE(d.username, ''), l.failed, a.opened_at, \
            left(COALESCE(s.event_time, ''), 65), COALESCE(s.created, 0), \
            COALESCE((SELECT t.updated_at FROM alert_triage t WHERE t.tenant = a.tenant AND t.alert_id = d.source_alert AND ",
            platform_closed_text!(),
            "), 0), COALESCE(s.id, ''), COALESCE(s.rule_id, ''), COALESCE(s.severity, ''), ",
            machine_text!(),
            ", COALESCE((SELECT g.sent FROM recent g WHERE g.rule = s.rule_id AND g.machine = ",
            machine_text!(),
            " AND g.level = s.severity), 0) ",
            due_tables_text!(),
            source_text!(),
            due_conditions_text!(),
            " AND (a.id = ANY(ARRAY(SELECT jsonb_array_elements_text($6::text::jsonb)::bigint))) = ($7::bigint = 1)",
            " AND a.id > $8::bigint AND a.id <= $9::bigint",
            has_place_text!("$12")
        )
    };
}


pub const DUE_SQL: &str = concat!(due_page_text!(), " ORDER BY a.id LIMIT $2::bigint");


pub const DUE_NEWEST_SQL: &str = concat!(due_page_text!(), " ORDER BY a.id DESC LIMIT $2::bigint");


/// The groups without a place left whose other alerts were not counted in the hour; those of the JSON array are left out, or are the only ones.
macro_rules! crowded_text {
    ($from:literal, $now:literal, $most:literal, $groups:literal, $only:literal) => {
        concat!(
            "WITH ",
            recent_text!($from, $now),
            ", crowded AS MATERIALIZED (SELECT g.rule, g.machine, g.level FROM recent g WHERE g.sent >= ",
            $most,
            "::bigint AND g.folded = 0 AND ((g.rule, g.machine, g.level) IN (SELECT w ->> 0, w ->> 1, w ->> 2 FROM jsonb_array_elements(",
            $groups,
            "::text::jsonb) w)) = (",
            $only,
            "::bigint = 1))"
        )
    };
}


/// Params: `$2` JSON array of groups, `$4` whether they are the only ones read, `$5` to `$6` the hour, `$7` its messages. How many groups can be owed a count: read alone first, because PostgreSQL compiles `OWED_SQL` for a second or more on a large tenant even when there is none.
pub const CROWDED_SQL: &str = concat!(crowded_text!("$5", "$6", "$7", "$2", "$4"), " SELECT count(*) FROM crowded");


/// Params: `$2` the most alerts counted, `$6` JSON array of groups, left out when `$7` is 0 and the only ones read when it is 1, `$8` the latest opening time that is old enough, `$9` to `$10` the hour, `$11` its messages. The one group owed a count, the one that waits longest: its number, its first opening time, its rule, level, certificate and host (empty unless all have the same), its machine and the ids counted.
pub const OWED_SQL: &str = concat!(
    crowded_text!("$9", "$10", "$11", "$6", "$7"),
    ", waiting AS MATERIALIZED (SELECT a.id, a.opened_at, s.rule_id AS rule, ",
    machine_text!(),
    " AS machine, s.severity AS level, s.agent_id, s.host_name ",
    due_tables_text!(),
    source_text!(),
    due_conditions_text!(),
    " AND EXISTS (SELECT 1 FROM crowded) AND ((s.rule_id, ",
    machine_text!(),
    ", s.severity) IN (SELECT g.rule, g.machine, g.level FROM crowded g)) IS TRUE), \
    owed AS (SELECT w.rule, w.machine, w.level FROM waiting w GROUP BY 1, 2, 3 \
    HAVING min(w.opened_at) <= $8::timestamptz OR min(w.opened_at) > $10::timestamptz ORDER BY min(w.opened_at), min(w.id) LIMIT 1) \
    SELECT count(*), min(c.opened_at), min(c.rule), min(c.level), COALESCE(min(c.agent_id), ''), \
    CASE WHEN count(c.host_name) = count(*) AND min(c.host_name) = max(c.host_name) THEN min(c.host_name) ELSE '' END, \
    min(c.machine), jsonb_agg(c.id ORDER BY c.id)::text \
    FROM (SELECT w.* FROM waiting w JOIN owed o ON o.rule = w.rule AND o.machine = w.machine AND o.level = w.level \
    ORDER BY w.id LIMIT $2::bigint) c HAVING count(*) > 0"
);


/// Params: `$2` JSON array of alert ids, `$3` channel, `$4` at. Those alerts were counted in a message, not told one by one.
pub const FOLD_SQL: &str = "WITH marked AS (INSERT INTO oncall_notifications (tenant, alert, channel, outcome, at) \
    SELECT $1, a.id, $3::text, 'folded', $4::timestamptz FROM (SELECT e::bigint AS id FROM jsonb_array_elements_text($2::text::jsonb) e) c \
    CROSS JOIN LATERAL (SELECT a.id FROM oncall_alerts a WHERE a.tenant = $1 AND a.id = c.id LIMIT 1) a RETURNING 1) \
    SELECT count(*) FROM marked";


/// Params: `$2` limit, `$6` the latest opening time of a late alert. The late alerts still due, held ones included, and when the oldest was opened.
pub const LATE_SQL: &str = concat!(
    "SELECT count(*), min(late.opened_at) FROM (SELECT a.opened_at ",
    due_alerts_text!(),
    " AND a.opened_at <= $6::timestamptz LIMIT $2::bigint) late"
);


/// Params: `$2` limit, `$6` microseconds. The unsent alerts that a person closed at that time or later.
pub const CLOSED_SQL: &str = concat!(
    "SELECT count(*) FROM (SELECT a.id ",
    due_tables_text!(),
    unsent_text!(),
    " AND (SELECT t.updated_at FROM alert_triage t WHERE t.tenant = a.tenant AND t.alert_id = d.source_alert AND l.sent = 0 AND l.folded = 0 \
    AND t.status IN ('closed', 'false_positive') AND NOT ",
    platform_closed_text!(),
    ") >= $6::bigint LIMIT $2::bigint) closed"
);


/// Params: `$2` is 1, `$6` to `$7` the hour, `$8` its messages. When the channel last took a message, and when its oldest due alert was opened, without those that wait for a place in the hour.
pub const START_SQL: &str = concat!(
    "WITH ",
    recent_text!("$6", "$7"),
    " SELECT (SELECT s.at FROM oncall_notifications s WHERE s.tenant = $1 AND s.channel = $3::text AND s.outcome = 'sent' \
    ORDER BY s.seq DESC LIMIT $2::bigint), (SELECT a.opened_at ",
    due_tables_text!(),
    source_text!(),
    due_conditions_text!(),
    has_place_text!("$8"),
    " ORDER BY a.id LIMIT $2::bigint)"
);


pub fn default_same_per_hour() -> usize {
    DEFAULT_SAME_PER_HOUR
}


/// `channels` are file names inside `channels_dir`; `send_names` are the mapped severity names that are sent; `max_same_per_hour` bounds the messages of one rule and level for one machine; the transport settings are the ones of the send.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySettings {
    pub enabled: bool,
    pub channels_dir: PathBuf,
    pub channels: Vec<String>,
    pub send_names: Vec<String>,
    pub max_per_round: usize,
    pub max_attempts: usize,
    #[serde(default = "default_same_per_hour")]
    pub max_same_per_hour: usize,
    pub transport: TransportSettings,
}


/// What one round of the dispatch did; `folded` are the alerts that a message counted, without one of their own.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DispatchCounts {
    pub sent: usize,
    pub failed: usize,
    pub gave_up: usize,
    pub rate_limited: usize,
    pub unreachable: usize,
    pub unanswered: usize,
    pub channel_refused: usize,
    pub unreadable: usize,
    pub folded: usize,
}


/// A channel file that was read, checked and kept.
#[derive(Clone)]
pub struct NamedChannel {
    pub file: String,
    pub channel: Channel,
    pub scope: TenantScope,
}


#[derive(Clone, Default)]
pub struct LoadedChannels {
    pub channels: Vec<NamedChannel>,
    pub refused: usize,
}


/// One alert that is due on a channel, with the failed attempts it already has, its group (none when its row of `alerts` is gone) and how many messages the group had in the hour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub alert: i64,
    pub failed: usize,
    pub opened: DateTime<Utc>,
    pub time: NoticeTime,
    pub raised: Option<Raised>,
    pub group: Option<Group>,
    pub told: usize,
    pub details: SourceDetails,
}


/// How one send ended: only `Sent` and `Failed` write a row, the others stop the channel for the rest of the round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    Sent,
    Failed(FailureReason),
    RateLimited,
    Away(Absence),
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    Refused,
    RateLimited,
    Away(Absence),
}


/// What the last send leaves to its lane for this round: every alert, the held ones only, those that are not held only, or nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneRest {
    All,
    HeldOnly,
    NewOnly,
    Nothing,
}


/// The remaining sends, whether the whole dispatch stopped, and what the last send left to its lane.
#[derive(Debug, Clone, Copy)]
pub struct RoundState {
    pub counts: DispatchCounts,
    pub budget: usize,
    pub stopped: bool,
    pub rest: LaneRest,
}


/// Everything one dispatch round reads: one settings snapshot, the sender, the clock, the memory of the past rounds, the live switch and the audit sink. `explain` when somebody reads the debug lines: the closed alerts are then counted.
#[derive(Clone, Copy)]
pub struct DispatchContext<'context> {
    pub notify: &'context NotifySettings,
    pub source: &'context SourceSettings,
    pub wording: Wording<'context>,
    pub holder: &'context str,
    pub send: SendFn,
    pub now: RoundClock<'context>,
    pub rounds: &'context Cell<usize>,
    pub memory: &'context RefCell<DispatchMemory>,
    pub still_enabled: &'context dyn Fn() -> bool,
    pub explain: bool,
    pub audit: AppendFn<'context>,
}


pub fn invalid(field: &'static str) -> OncallError {
    OncallError::InvalidSetting { field }
}


/// One normal path component: no `..`, no separator, no absolute path.
pub fn is_one_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!((parts.next(), parts.next()), (Some(Component::Normal(_)), None))
}


pub fn validate_notify(settings: &NotifySettings, source: &SourceSettings) -> Result<(), OncallError> {
    if !settings.channels_dir.is_absolute() {
        Err(invalid("notify channels_dir"))
    } else if !settings.channels.iter().all(|name| is_one_name(name)) {
        Err(invalid("notify channels"))
    } else {
        check_between("notify channels", settings.channels.len() as u64, 1, MAX_NOTIFY_CHANNELS as u64)?;
        check_between("notify send_names", settings.send_names.len() as u64, 1, MAX_SEND_NAMES)?;
        check_between("notify max_per_round", settings.max_per_round as u64, 1, MAX_PER_ROUND_CAP)?;
        check_between("notify max_attempts", settings.max_attempts as u64, 1, MAX_ATTEMPTS_CAP)?;
        check_between("notify max_same_per_hour", settings.max_same_per_hour as u64, 1, MAX_SAME_PER_HOUR_CAP)?;
        validate_settings(&settings.transport)?;
        validate_notify_names(settings, source)
    }
}


pub fn validate_notify_names(settings: &NotifySettings, source: &SourceSettings) -> Result<(), OncallError> {
    let distinct: std::collections::BTreeSet<&String> = settings.channels.iter().collect();
    let known = |name: &String| source.severity_map.values().any(|mapped| mapped == name);
    let budget = (settings.max_per_round as u64).saturating_mul(settings.transport.timeout_millis);
    if distinct.len() != settings.channels.len() {
        Err(invalid("notify channels"))
    } else if !settings.send_names.iter().all(known) {
        Err(invalid("notify send_names"))
    } else if budget > source.interval_seconds.saturating_mul(MILLIS_PER_SECOND) {
        Err(invalid("notify max_per_round x timeout_millis"))
    } else {
        Ok(())
    }
}


fn io_refusal(file: &str, source: std::io::Error) -> OncallError {
    ConfigError::Io {
        file: file.to_owned(),
        source,
    }
    .into()
}


/// Opened relative to the held directory without following a final symlink or blocking on a FIFO; only a regular file is read, at most `MAX_FILE_BYTES`.
pub fn read_channel(dir: &Dir, name: &str) -> Result<Channel, OncallError> {
    let mut file = open_last_component(dir, OsStr::new(name)).map_err(|source| io_refusal(name, source))?;
    if file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        let text = read_limited(&mut file, name)?;
        parse_channel(&text, name)
    } else {
        Err(io_refusal(name, std::io::Error::other("not a regular file")))
    }
}


pub fn name_counts(channels: &[(String, Channel)]) -> BTreeMap<String, usize> {
    channels.iter().fold(BTreeMap::new(), |mut counts, (_file, channel)| {
        *counts.entry(channel.name.clone()).or_insert(0) += 1;
        counts
    })
}


/// Kept only when its name is unique among the listed channels and its tenant is polled.
pub fn admit(file: String, channel: Channel, counts: &BTreeMap<String, usize>, tenants: &[String]) -> Option<NamedChannel> {
    let unique = counts.get(&channel.name).is_some_and(|count| *count == 1);
    let polled = tenants.contains(&channel.tenant);
    if !unique {
        warn!("channel file {file} refused: its name is used by another listed channel");
    }
    if !polled {
        warn!("channel file {file} refused: its tenant is not polled by this service");
    }
    tenant_scope(&channel.tenant)
        .ok()
        .filter(|_scope| unique && polled)
        .map(|scope| NamedChannel { file, channel, scope })
}


/// Each listed file is read on its own: a refused one is counted and the others still load.
pub fn load_channels(settings: &NotifySettings, tenants: &[String]) -> LoadedChannels {
    let listed = settings.channels.len();
    match Dir::open_ambient_dir(&settings.channels_dir, ambient_authority()) {
        Err(error) => {
            warn!("the channel directory cannot be opened: {error}");
            LoadedChannels {
                channels: Vec::new(),
                refused: listed,
            }
        }
        Ok(dir) => {
            let read: Vec<(String, Channel)> = settings
                .channels
                .iter()
                .filter_map(|name| match read_channel(&dir, name) {
                    Ok(channel) => Some((name.clone(), channel)),
                    Err(error) => {
                        warn!("channel file {name} refused: {error}");
                        None
                    }
                })
                .collect();
            let counts = name_counts(&read);
            let channels: Vec<NamedChannel> = read
                .into_iter()
                .filter_map(|(file, channel)| admit(file, channel, &counts, tenants))
                .collect();
            LoadedChannels {
                refused: listed - channels.len(),
                channels,
            }
        }
    }
}


/// `None` when the row of `alerts` is gone; a severity that is no level gives none.
pub fn raised_of_row(row: &Row) -> Result<Option<Raised>, StoreError> {
    let source = cell_text(row, DUE_SOURCE, "source_id")?;
    let rule = cell_text(row, DUE_RULE, "rule_id")?.to_owned();
    let level = cell_text(row, DUE_LEVEL, "level")?.parse().ok();
    Ok(non_empty(source).map(|id| Raised { id, rule, level }))
}


pub fn group_of_row(row: &Row, raised: Option<&Raised>) -> Result<Option<Group>, StoreError> {
    let machine = cell_text(row, DUE_MACHINE, "machine")?.to_owned();
    let level = cell_text(row, DUE_LEVEL, "level")?.to_owned();
    Ok(raised.map(|found| Group {
        rule: found.rule.clone(),
        machine,
        level,
    }))
}


pub fn due_of_row(row: &Row) -> Result<Due, StoreError> {
    let failed = usize::try_from(cell_int(row, DUE_FAILED, "failed")?).map_err(|_negative| StoreError::BadRow { column: "failed" })?;
    let told = usize::try_from(cell_int(row, DUE_TOLD, "told")?).map_err(|_negative| StoreError::BadRow { column: "told" })?;
    let raised = raised_of_row(row)?;
    Ok(Due {
        alert: cell_int(row, DUE_ID, "id")?,
        failed,
        opened: cell_time(row, DUE_OPENED, "opened_at")?.ok_or(StoreError::BadRow { column: "opened_at" })?,
        time: notice_time(
            cell_text(row, DUE_EVENT, "event_time")?,
            cell_int(row, DUE_CREATED, "created")?,
            cell_int(row, DUE_BACK, "closed_at")?,
        ),
        group: group_of_row(row, raised.as_ref())?,
        raised,
        told,
        details: SourceDetails {
            severity: cell_text(row, DUE_SEVERITY, "severity")?.to_owned(),
            title: cell_text(row, DUE_TITLE, "title")?.to_owned(),
            host: non_empty(cell_text(row, DUE_HOST, "host")?),
            user: non_empty(cell_text(row, DUE_USER, "username")?),
        },
    })
}


/// The parameters `$2` to `$5` of every read of the due alerts.
pub fn due_params(settings: &NotifySettings, channel: &str, limit: usize) -> Vec<Param> {
    vec![
        Param::Int(i64::try_from(limit).unwrap_or(i64::MAX)),
        Param::Text(channel.to_owned()),
        Param::Int(i64::try_from(settings.max_attempts).unwrap_or(i64::MAX)),
        Param::Text(serde_json::Value::from(settings.send_names.clone()).to_string()),
    ]
}


pub const HOUR_PARAMS: usize = 3;


/// The hour that ends now and its messages for one group, the last parameters of the reads that look at them.
pub fn hour_params(settings: &NotifySettings, now: DateTime<Utc>) -> [Param; HOUR_PARAMS] {
    [
        Param::Time(Some(hour_start(now))),
        Param::Time(Some(now)),
        Param::Int(i64::try_from(settings.max_same_per_hour).unwrap_or(i64::MAX)),
    ]
}


/// The due alerts of the channel's tenant that `pick` admits, at most `limit`; a row that cannot be decoded is skipped and counted.
pub async fn due_alerts<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    settings: &NotifySettings,
    channel: &str,
    limit: usize,
    picked: &Pick,
    now: DateTime<Utc>,
) -> Result<(Vec<Due>, usize), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut params = due_params(settings, channel, limit);
    params.extend([
        Param::Text(serde_json::Value::from(picked.alerts.clone()).to_string()),
        Param::Int(i64::from(picked.kind == PickKind::Held)),
        Param::Int(picked.after),
        Param::Int(picked.up_to),
    ]);
    params.extend(hour_params(settings, now));
    let sql = if picked.kind == PickKind::Newest { DUE_NEWEST_SQL } else { DUE_SQL };
    let rows = exec(scope, Statement { sql, params }).await?;
    let (shown, refused): (Vec<_>, Vec<_>) = rows.iter().map(due_of_row).partition(Result::is_ok);
    Ok((shown.into_iter().flatten().collect(), refused.len()))
}


/// Nothing was sent only when no connection was made or its certificate was refused; a kind that is not known may have been delivered.
pub fn cause_of_kind(kind: TransportKind) -> Cause {
    match kind {
        TransportKind::ConnectTimeout
        | TransportKind::Connect
        | TransportKind::Io {
            kind: ErrorKind::ConnectionRefused | ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::AddrNotAvailable,
        } => Cause::Away(Absence::Unreachable),
        TransportKind::Certificate => Cause::Away(Absence::Untrusted),
        TransportKind::Unbuilt => Cause::Refused,
        TransportKind::Timeout | TransportKind::Tls | TransportKind::Io { .. } | TransportKind::Protocol => Cause::Away(Absence::Unanswered),
    }
}


/// The one place that classes a failure. The errors of the mail dialogue come unmarked only before the text (`smtp::unconfirmed` marks the others).
pub fn cause_of(error: &TransportError) -> Cause {
    match error {
        TransportError::RateLimited => Cause::RateLimited,
        TransportError::Request(kind) => cause_of_kind(*kind),
        TransportError::Rejected { code } if MAIL_TRANSIENT_CODES.contains(code) => Cause::Away(Absence::Unanswered),
        TransportError::ServerFault | TransportError::Unconfirmed(_) => Cause::Away(Absence::Unanswered),
        TransportError::Untrusted => Cause::Away(Absence::Untrusted),
        TransportError::Io(_)
        | TransportError::NoAddress
        | TransportError::Deadline
        | TransportError::Closed
        | TransportError::Handshake
        | TransportError::ReplyTooLong
        | TransportError::ReplyFormat => Cause::Away(Absence::Unreachable),
        TransportError::Status
        | TransportError::Rejected { .. }
        | TransportError::NoStarttls
        | TransportError::NoAuth
        | TransportError::NotHttps
        | TransportError::Target
        | TransportError::ForbiddenChar
        | TransportError::NoSecretsDir
        | TransportError::SecretFile(_)
        | TransportError::SecretRefused(_)
        | TransportError::SecretTooLarge { .. }
        | TransportError::SecretFormat
        | TransportError::CaFile(_)
        | TransportError::Certificate(_)
        | TransportError::SmtpNotConfigured
        | TransportError::Address(_)
        | TransportError::MailText
        | TransportError::NoUsername
        | TransportError::Build(_)
        | TransportError::AddressForm
        | TransportError::TlsSetup(_)
        | TransportError::SmtpCertificate(_)
        | TransportError::NoCertificate
        | TransportError::InvalidHost(_) => Cause::Refused,
    }
}


/// The blocking part: renders the notice for the channel and sends it once. An absence is not a failure for `notify_one`, which would log each one.
pub fn attempt(send: SendFn, transport: &TransportSettings, channel: &Channel, notice: &AlertNotice) -> Attempt {
    let cause = Cell::new(Cause::Refused);
    let mut closure = |target: &Channel, message: &Message| {
        send(transport, target, message).or_else(|error| {
            cause.set(cause_of(&error));
            if matches!(cause.get(), Cause::Away(_)) {
                Ok(())
            } else {
                Err(error.to_string())
            }
        })
    };
    let mut sender: Sender = &mut closure;
    match (notify_one(notice, channel, &mut sender), cause.get()) {
        (_, Cause::Away(absence)) => Attempt::Away(absence),
        (_, Cause::RateLimited) => Attempt::RateLimited,
        (Some(failure), Cause::Refused) => Attempt::Failed(failure.reason),
        (None, Cause::Refused) => Attempt::Sent,
    }
}


/// Awaits the blocking send to its end, never cutting it with a shorter timer: the transport's own deadline bounds it. A panic is one failed attempt.
pub async fn run_attempt(context: &DispatchContext<'_>, channel: &Channel, notice: AlertNotice) -> Attempt {
    let send = context.send;
    let transport = context.notify.transport.clone();
    let target = channel.clone();
    tokio::task::spawn_blocking(move || attempt(send, &transport, &target, &notice))
        .await
        .unwrap_or_else(|_join| {
            warn!("a send ended without a result, counted as a failed attempt");
            Attempt::Failed(FailureReason::SenderFailed)
        })
}


pub fn gave_up_entry(tenant: &str, file: &str, alert: i64) -> NewEntry {
    let parameters: ParameterMap = [("channel", file.to_owned()), ("alert", alert.to_string())]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: MODULE.to_owned(),
        action: GAVE_UP_ACTION.to_owned(),
        target: alert.to_string(),
        outcome: AuditOutcome::Failure,
        request_id: GAVE_UP_REQUEST.to_owned(),
        justification: None,
        parameters,
    }
}


/// The alert that reached its last attempt is named once in the log and in the audit, by channel file and alert id only.
pub fn give_up(context: &DispatchContext<'_>, item: &NamedChannel, due: &Due) {
    let text = format!(
        "alert {} on channel file {} is given up after {} failed attempts",
        due.alert, item.file, context.notify.max_attempts
    );
    warn!("{text}");
    if let Err(failure) = (context.audit)(gave_up_entry(&item.channel.tenant, &item.file, due.alert)) {
        warn!("the give-up audit entry could not be written: {failure}");
    }
}


pub async fn renew_lease<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, state: &mut RoundState) -> bool
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let held = matches!(take_lease(exec, context.source, context.holder).await, Ok(true));
    if !held {
        warn!("the poller lease is not held, the dispatch stops for this round");
        state.stopped = true;
    }
    held
}


/// What the attempt says of the channel goes to the memory and, on a change, to the log: file name and fixed words only. The answer is what is left to the lane.
pub fn remember(context: &DispatchContext<'_>, item: &NamedChannel, due: &Due, attempted: Attempt) -> LaneRest {
    let now = (context.now)();
    let mut memory = context.memory.borrow_mut();
    let kept = memory_of(&mut memory, item);
    if matches!(attempted, Attempt::Sent | Attempt::Failed(_) | Attempt::Away(Absence::Unanswered)) {
        note_try(kept, due.alert);
    }
    match attempted {
        Attempt::Failed(_) => LaneRest::All,
        Attempt::Sent | Attempt::RateLimited => {
            if let Some(line) = back_line(kept, now) {
                info!("channel file {} {line}", item.file);
            }
            if attempted == Attempt::Sent {
                LaneRest::All
            } else {
                LaneRest::Nothing
            }
        }
        Attempt::Away(absence) => {
            open_cut(kept, now);
            if let Some(line) = note_away(kept, absence, now) {
                warn!("channel file {} {line}", item.file);
            }
            if absence == Absence::Unanswered {
                match (is_held(kept, due.alert), hold_alert(kept, due.alert, now)) {
                    (true, _placed) => LaneRest::NewOnly,
                    (false, true) => LaneRest::Nothing,
                    (false, false) => LaneRest::HeldOnly,
                }
            } else {
                LaneRest::Nothing
            }
        }
    }
}


/// A send without its row is due again at once, and the receiver may have the message: the alert waits like one of unknown delivery, the others go on.
pub fn hold_unrecorded(context: &DispatchContext<'_>, item: &NamedChannel, alert: i64) -> LaneRest {
    if hold_alert(memory_of(&mut context.memory.borrow_mut(), item), alert, (context.now)()) {
        LaneRest::All
    } else {
        LaneRest::HeldOnly
    }
}


pub fn forget(context: &DispatchContext<'_>, item: &NamedChannel, alert: i64) {
    forget_alert(memory_of(&mut context.memory.borrow_mut(), item), alert);
}


/// The start of a cut that this process did not see from its start, by the ledger: `None` when the channel never took a message.
pub async fn read_start<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
) -> Result<Option<DateTime<Utc>>, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut params = due_params(context.notify, &item.channel.name, 1);
    params.extend(hour_params(context.notify, (context.now)()));
    let rows = exec(&item.scope, Statement { sql: START_SQL, params }).await?;
    let row = rows.first().ok_or(StoreError::NotFound)?;
    let last = cell_time(row, 0, "last sent")?;
    let oldest = cell_time(row, 1, "oldest due")?;
    Ok(last.zip(oldest).map(|(sent, opened)| sent.max(opened)))
}


/// Before the row of the first message that this process sent on the channel: the ledger still says when the one before left.
pub async fn look_back<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: &NamedChannel)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let looked = memory_of(&mut context.memory.borrow_mut(), item).looked;
    if !looked {
        match read_start(exec, context, item).await {
            Ok(start) => {
                let mut memory = context.memory.borrow_mut();
                let kept = memory_of(&mut memory, item);
                kept.looked = true;
                start.into_iter().for_each(|since| widen_cut(kept, since));
            }
            Err(failure) => warn!("the start of a cut cannot be read: {failure}"),
        }
    }
}


/// The count of the round that an attempt adds to.
pub fn count_of(counts: &mut DispatchCounts, attempted: Attempt) -> &mut usize {
    match attempted {
        Attempt::Sent => &mut counts.sent,
        Attempt::Failed(_) => &mut counts.failed,
        Attempt::RateLimited => &mut counts.rate_limited,
        Attempt::Away(Absence::Unreachable | Absence::Untrusted) => &mut counts.unreachable,
        Attempt::Away(Absence::Unanswered) => &mut counts.unanswered,
    }
}


/// The outcome of one attempt becomes its ledger row when the receiver took or refused the message; without its row the alert waits.
pub async fn settle<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    due: &Due,
    attempted: Attempt,
    state: &mut RoundState,
) where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    state.rest = remember(context, item, due, attempted);
    let outcome = match attempted {
        Attempt::Sent => Ok(Outcome::Sent),
        Attempt::Failed(reason) => Ok(Outcome::Failed { reason }),
        Attempt::RateLimited | Attempt::Away(_) => Err(count_of(&mut state.counts, attempted)),
    };
    if attempted == Attempt::Sent {
        look_back(exec, context, item).await;
    }
    match outcome {
        Err(count) => *count += 1,
        Ok(written) => match record_notification(exec, &item.scope, due.alert, &item.channel.name, &written, (context.now)()).await {
            Ok(_seq) if written == Outcome::Sent => {
                state.counts.sent += 1;
                forget(context, item, due.alert);
                note_sent(memory_of(&mut context.memory.borrow_mut(), item), due.opened, (context.now)());
            }
            Ok(_seq) => {
                state.counts.failed += 1;
                if due.failed + 1 >= context.notify.max_attempts {
                    state.counts.gave_up += 1;
                    give_up(context, item, due);
                    forget(context, item, due.alert);
                }
            }
            Err(failure) => {
                warn!("the outcome could not be recorded, the alert waits before its next try: {failure}");
                state.rest = hold_unrecorded(context, item, due.alert);
            }
        },
    }
}


/// Whether another send may start: the dispatch is not stopped, budget is left and the service is still enabled (a channel with nothing left is skipped by `serve_pass`).
pub fn may_send(context: &DispatchContext<'_>, state: &RoundState) -> bool {
    !state.stopped && state.budget > 0 && (context.still_enabled)()
}


/// Lease renewed first, then the one blocking send with no database call in flight, then its row.
pub async fn send_due<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: &NamedChannel, due: &Due, state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    if may_send(context, state) && renew_lease(exec, context, state).await {
        state.budget = state.budget.saturating_sub(1);
        let notice = alert_notice(
            &item.channel.tenant,
            &due.details,
            due.time,
            due.raised.as_ref(),
            &context.wording,
            context.source.tenants.len() > 1,
        );
        let attempted = run_attempt(context, &item.channel, notice).await;
        settle(exec, context, item, due, attempted, state).await;
    }
}


/// The late alerts still due, at most `MAX_LATE_COUNT` (one more at least left before the line), and when the oldest was opened.
pub async fn count_late<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    owed: &Owed,
) -> Result<(usize, Option<DateTime<Utc>>), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut params = due_params(context.notify, &item.channel.name, MAX_LATE_COUNT);
    params.push(Param::Time(Some(late_bound(owed.since, owed.until))));
    let rows = exec(&item.scope, Statement { sql: LATE_SQL, params }).await?;
    let row = rows.first().ok_or(StoreError::NotFound)?;
    let count = usize::try_from(cell_int(row, 0, "late")?).map_err(|_negative| StoreError::BadRow { column: "late" })?;
    Ok((count, cell_time(row, 1, "oldest late")?))
}


/// The alerts closed since `since` that the channel never took, at most one more than `MAX_LATE_COUNT`.
pub async fn count_closed<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    since: DateTime<Utc>,
) -> Result<usize, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut params = due_params(context.notify, &item.channel.name, MAX_LATE_COUNT + 1);
    params.push(Param::Int(since.timestamp_micros()));
    let rows = exec(&item.scope, Statement { sql: CLOSED_SQL, params }).await?;
    let row = rows.first().ok_or(StoreError::NotFound)?;
    usize::try_from(cell_int(row, 0, "closed")?).map_err(|_negative| StoreError::BadRow { column: "closed" })
}


/// The numbers of the line read now.
pub async fn line_facts<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    owed: Owed,
) -> Result<LateFacts, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let (waiting, oldest) = count_late(exec, context, item, &owed).await?;
    let closed = count_closed(exec, context, item, owed.since).await?;
    Ok(LateFacts {
        owed,
        waiting,
        closed,
        oldest,
    })
}


/// What the line says, or `None` when its numbers cannot be read: the line is then still owed.
pub async fn read_line<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: &NamedChannel) -> Option<LateFacts>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let owed = memory_of(&mut context.memory.borrow_mut(), item).owed?;
    match line_facts(exec, context, item, owed).await {
        Ok(facts) => Some(facts),
        Err(failure) => {
            warn!("the late alerts cannot be counted: {failure}");
            None
        }
    }
}


/// The line about the late alerts leaves like any other send, without a row: it is not an alert. What becomes of it never changes what is left to the lane.
pub async fn send_line<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: &NamedChannel, state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    if may_send(context, state) && renew_lease(exec, context, state).await {
        if let Some(facts) = read_line(exec, context, item).await {
            state.budget = state.budget.saturating_sub(1);
            let attempted = run_attempt(
                context,
                &item.channel,
                late_notice(&item.channel.tenant, &facts, context.wording.language),
            )
            .await;
            *count_of(&mut state.counts, attempted) += 1;
            let now = (context.now)();
            let dropped = note_line(
                memory_of(&mut context.memory.borrow_mut(), item),
                attempted,
                context.notify.max_attempts,
                now,
            );
            if dropped {
                let text = late_text(&facts, Language::English);
                warn!("channel file {} did not take the line about late alerts, dropped: {text}", item.file);
            }
        }
    }
}


/// True when a group without a place left can be owed a count.
pub async fn read_crowded<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    picked: &CountPick,
) -> Result<bool, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut params = vec![
        Param::Text(groups_text(&picked.groups)),
        Param::Text(item.channel.name.clone()),
        Param::Int(i64::from(picked.only)),
    ];
    params.extend(hour_params(context.notify, (context.now)()));
    let rows = exec(&item.scope, Statement { sql: CROWDED_SQL, params }).await?;
    Ok(cell_int(rows.first().ok_or(StoreError::NotFound)?, 0, "crowded")? > 0)
}


/// The count that one group of the channel is owed, the one that waits longest.
pub async fn read_owed<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    picked: &CountPick,
) -> Result<Option<OwedCount>, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let now = (context.now)();
    let crowded = read_crowded(exec, context, item, picked).await?;
    let mut params = due_params(context.notify, &item.channel.name, MAX_COUNTED_ALERTS);
    params.extend([
        Param::Text(groups_text(&picked.groups)),
        Param::Int(i64::from(picked.only)),
        Param::Time(Some(count_bound(now))),
    ]);
    params.extend(hour_params(context.notify, now));
    let rows = if crowded {
        exec(&item.scope, Statement { sql: OWED_SQL, params }).await?
    } else {
        Vec::new()
    };
    rows.first().map(owed_of_row).transpose()
}


/// The rows of exactly the alerts that a message counted, and how many were written.
pub async fn mark_counted<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    owed: &OwedCount,
) -> Result<usize, StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let params = vec![
        Param::Text(owed.alerts.clone()),
        Param::Text(item.channel.name.clone()),
        Param::Time(Some((context.now)())),
    ];
    let rows = exec(&item.scope, Statement { sql: FOLD_SQL, params }).await?;
    usize::try_from(cell_int(rows.first().ok_or(StoreError::NotFound)?, 0, "marked")?).map_err(|_negative| StoreError::BadRow { column: "marked" })
}


/// The message that counts leaves like any other send; its alerts get their rows only after it left. What becomes of it never changes what is left to the lane.
pub async fn send_counted<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    owed: &OwedCount,
    state: &mut RoundState,
) where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    state.budget = state.budget.saturating_sub(1);
    let notice = count_notice(&item.channel.tenant, owed, &context.wording, context.source.tenants.len() > 1);
    let attempted = run_attempt(context, &item.channel, notice).await;
    *count_of(&mut state.counts, attempted) += 1;
    let mut marked = false;
    if attempted == Attempt::Sent {
        match mark_counted(exec, context, item, owed).await {
            Ok(rows) => {
                state.counts.folded += rows;
                marked = true;
            }
            Err(failure) => warn!("the counted alerts could not be recorded, their count waits before its next try: {failure}"),
        }
    }
    let now = (context.now)();
    let mut memory = context.memory.borrow_mut();
    let kept = memory_of(&mut memory, item);
    if note_count(kept, &owed.group, attempted, marked, context.notify.max_attempts, now) {
        let (file, tries) = (&item.file, context.notify.max_attempts);
        warn!("channel file {file} did not take a count of alerts after {tries} tries: they are still due and it is tried again");
    }
}


/// Looks for the group that is owed a count and tries it; when none is, the counts whose wait is over are forgotten.
pub async fn send_count<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: &NamedChannel, state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let now = (context.now)();
    let found = count_pick(memory_of(&mut context.memory.borrow_mut(), item), now);
    if let Some(picked) = found {
        if may_send(context, state) && renew_lease(exec, context, state).await {
            match read_owed(exec, context, item, &picked).await {
                Ok(Some(owed)) => send_counted(exec, context, item, &owed, state).await,
                Ok(None) => forget_counts(memory_of(&mut context.memory.borrow_mut(), item), now),
                Err(failure) => warn!("the count of the alerts without a message cannot be read: {failure}"),
            }
        }
    }
}


/// One listed channel with the due alerts read for it at the start of the round: those that are not held and the held ones take turns. `line_open` until the line about late alerts was tried in the round, `count_open` until a count was, `begun` once an alert was tried.
#[derive(Clone)]
pub struct Lane {
    pub item: NamedChannel,
    pub newcomers: VecDeque<Due>,
    pub held: VecDeque<Due>,
    pub line_open: bool,
    pub count_open: bool,
    pub begun: bool,
}


/// One page of the lane with its length, unreadable rows included, or `None` when nothing was read; a failed read stops the dispatch for the round.
pub async fn read_page<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    picked: &Pick,
    state: &mut RoundState,
) -> Option<(Vec<Due>, usize)>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let limit = if picked.kind == PickKind::Newest { 1 } else { state.budget };
    if state.stopped {
        None
    } else {
        match due_alerts(exec, &item.scope, context.notify, &item.channel.name, limit, picked, (context.now)()).await {
            Ok((due, unreadable)) => {
                state.counts.unreadable += unreadable;
                let rows = due.len() + unreadable;
                Some((due, rows))
            }
            Err(failure) => {
                warn!("the due alerts cannot be read, the dispatch stops for this round: {failure}");
                state.stopped = true;
                None
            }
        }
    }
}


/// The held alerts whose wait is over and that are still due; the others of them leave the list.
pub async fn read_held<Executor, Pending>(
    exec: &mut Executor,
    context: &DispatchContext<'_>,
    item: &NamedChannel,
    state: &mut RoundState,
) -> VecDeque<Due>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let picked = ripe_pick(memory_of(&mut context.memory.borrow_mut(), item), (context.now)());
    let mut queue = VecDeque::new();
    if !picked.alerts.is_empty() {
        if let Some((due, rows)) = read_page(exec, context, item, &picked, state).await {
            let page: Vec<i64> = due.iter().map(|shown| shown.alert).collect();
            let mut memory = context.memory.borrow_mut();
            forget_gone(memory_of(&mut memory, item), &picked.alerts, &page, rows, state.budget);
            queue.extend(due);
        }
    }
    queue
}


/// Read once per round, so an alert that failed this round is never retried in the same round, and no group has more alerts in the lane than places left in the hour.
pub async fn read_lane<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: NamedChannel, state: &mut RoundState) -> Lane
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let now = (context.now)();
    let line = full_line(memory_of(&mut context.memory.borrow_mut(), &item), now);
    if let Some(text) = line {
        warn!("channel file {} {text}", item.file);
    }
    let picks = newcomer_picks(memory_of(&mut context.memory.borrow_mut(), &item), now);
    let mut newcomers = VecDeque::new();
    for picked in picks {
        if let Some((due, rows)) = read_page(exec, context, &item, &picked, state).await {
            if picked.kind == PickKind::Older && rows == 0 {
                end_sweep(memory_of(&mut context.memory.borrow_mut(), &item), now);
            }
            newcomers.extend(due);
        }
    }
    let mut held = read_held(exec, context, &item, state).await;
    keep_within(&mut newcomers, &mut held, context.notify.max_same_per_hour);
    Lane {
        item,
        newcomers,
        held,
        line_open: true,
        count_open: true,
        begun: false,
    }
}


/// Tries the line about late alerts, once a round; true when it took the turn of the lane.
pub async fn serve_line<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lane: &mut Lane, state: &mut RoundState) -> bool
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let before = state.budget;
    let ready = line_ready(memory_of(&mut context.memory.borrow_mut(), &lane.item), (context.now)());
    if lane.line_open && ready {
        lane.line_open = false;
        send_line(exec, context, &lane.item, state).await;
    }
    state.budget < before
}


/// Tries one count, once a round, after the first alert of the lane or at once when it has none; true when it took the turn of the lane.
pub async fn serve_count<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lane: &mut Lane, state: &mut RoundState) -> bool
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let before = state.budget;
    if lane.count_open && (lane.begun || (lane.newcomers.is_empty() && lane.held.is_empty())) {
        lane.count_open = false;
        send_count(exec, context, &lane.item, state).await;
    }
    state.budget < before
}


/// One alert of the lane, held or not by the turn that the channel remembers: only a send turns it, so a lane that finds no budget keeps its turn.
pub async fn serve_alert<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lane: &mut Lane, state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let held_turn = memory_of(&mut context.memory.borrow_mut(), &lane.item).held_turn;
    let from_held = lane.newcomers.is_empty() || (held_turn && !lane.held.is_empty());
    let queue = if from_held { &mut lane.held } else { &mut lane.newcomers };
    if let Some(due) = queue.pop_front() {
        let before = state.budget;
        state.rest = LaneRest::All;
        send_due(exec, context, &lane.item, &due, state).await;
        lane.begun = true;
        lane.count_open = lane.count_open && state.rest != LaneRest::Nothing;
        if matches!(state.rest, LaneRest::HeldOnly | LaneRest::Nothing) {
            lane.newcomers.clear();
        }
        if matches!(state.rest, LaneRest::NewOnly | LaneRest::Nothing) {
            lane.held.clear();
        }
        if state.budget < before {
            memory_of(&mut context.memory.borrow_mut(), &lane.item).held_turn = !from_held && !lane.held.is_empty();
        }
    }
}


/// One pass: at most one message per lane, the line about late alerts first, then a count, then an alert.
pub async fn serve_pass<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lanes: &mut [Lane], state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    for lane in lanes {
        if !serve_line(exec, context, lane, state).await && !serve_count(exec, context, lane, state).await {
            serve_alert(exec, context, lane, state).await;
        }
    }
}


/// The lane that goes first is the service's own round counter modulo the lanes, never the clock (a round that hangs lasts several intervals).
pub fn first_lane(rounds: &Cell<usize>, lanes: usize) -> usize {
    let round = rounds.get();
    rounds.set(round.wrapping_add(1));
    round.checked_rem(lanes).unwrap_or(0)
}


pub fn counts_line(counts: &DispatchCounts) -> String {
    format!(
        "notify: sent:{} failed:{} gave_up:{} rate_limited:{} unreachable:{} unanswered:{} channel_refused:{} unreadable:{} folded:{}",
        counts.sent,
        counts.failed,
        counts.gave_up,
        counts.rate_limited,
        counts.unreachable,
        counts.unanswered,
        counts.channel_refused,
        counts.unreadable,
        counts.folded
    )
}


/// One line for the round: how many unsent alerts the listed channels leave out because they are closed.
pub async fn explain_closed<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lanes: &[Lane])
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut closed = 0;
    for lane in lanes {
        match count_closed(exec, context, &lane.item, DateTime::UNIX_EPOCH).await {
            Ok(count) => closed += count,
            Err(failure) => warn!("the closed alerts cannot be counted: {failure}"),
        }
    }
    debug!("notify: closed:{closed}");
}


/// One round: the listed channels are read from the one snapshot and served in passes of one alert per channel, up to the shared send budget, one line of counts is logged.
pub async fn dispatch_round<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>) -> DispatchCounts
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let loaded = load_channels(context.notify, &context.source.tenants);
    context.memory.borrow_mut().retain(|file, _kept| context.notify.channels.contains(file));
    let mut state = RoundState {
        counts: DispatchCounts {
            channel_refused: loaded.refused,
            ..DispatchCounts::default()
        },
        budget: context.notify.max_per_round,
        stopped: false,
        rest: LaneRest::All,
    };
    let mut listed = loaded.channels;
    let first = first_lane(context.rounds, listed.len());
    listed.rotate_left(first);
    let mut lanes = Vec::new();
    for item in listed {
        lanes.push(read_lane(exec, context, item, &mut state).await);
    }
    if context.explain {
        explain_closed(exec, context, &lanes).await;
    }
    let mut progressed = true;
    for _pass in 0..MAX_PASSES {
        if progressed && !state.stopped && state.budget > 0 {
            let before = state.budget;
            serve_pass(exec, context, &mut lanes, &mut state).await;
            progressed = state.budget < before;
        }
    }
    let line = counts_line(&state.counts);
    info!("{line}");
    state.counts
}
