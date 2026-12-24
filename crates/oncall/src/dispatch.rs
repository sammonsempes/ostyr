//! The dispatch of one round: each open on-call alert due on a listed channel is sent, and `oncall_notifications` is the ledger.

use crate::alert::{FailureReason, Outcome, Param, Statement};
use crate::alert_source::{alert_notice, non_empty, take_lease, SourceDetails, SourceSettings};
use crate::channel::parse_channel;
use crate::error::{OncallError, StoreError, TransportError, TransportKind};
use crate::limits::{MAX_ATTEMPTS_CAP, MAX_NOTIFY_CHANNELS, MAX_PER_ROUND_CAP, MAX_SEND_NAMES};
use crate::load::read_limited;
use crate::model::{AlertNotice, Channel, Message};
use crate::notify::notify_one;
use crate::outage::{back_line, forget_alert, forget_gone, hold_alert, memory_of, note_away, pick, Absence, Pick, FULL_LINE};
use crate::rows::{cell_int, cell_text};
use crate::secret::open_last_component;
use crate::serve::{MILLIS_PER_SECOND, MODULE};
use crate::settings::{validate_settings, TransportSettings};
use crate::store::record_notification;
use crate::types::{AppendFn, DispatchMemory, RoundClock, Row, SendFn, Sender};
use crate::validate::check_between;
use cap_std::ambient_authority;
use cap_std::fs::Dir;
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
use tracing::{info, warn};


/// `max_per_round` is at most `MAX_PER_ROUND_CAP` and each pass that goes on spent a send, so no round has more passes than this.
pub const MAX_PASSES: usize = 100;


pub const DUE_ID: usize = 0;


pub const DUE_SEVERITY: usize = 1;


pub const DUE_TITLE: usize = 2;


pub const DUE_HOST: usize = 3;


pub const DUE_USER: usize = 4;


pub const DUE_FAILED: usize = 5;


/// A mail server asks to try again later with these codes.
pub const MAIL_TRANSIENT_CODES: RangeInclusive<u16> = 400..=499;


pub const GAVE_UP_ACTION: &str = "oncall.notify.gave_up";


pub const GAVE_UP_REQUEST: &str = "dispatch";


pub const NOTIFY_KEYS: [&str; 2] = ["channel", "alert"];


/// Params: `$2` limit, `$3` channel name, `$4` max failed attempts, `$5` JSON array of the sendable severity names. Oldest unresolved alerts with details, no `sent` row and fewer failed rows than `$4` for the channel; the last column is the failed count. `$6` is a JSON array of alert ids, left out when `$7` is 0 and the only ones read when it is 1.
pub const DUE_SQL: &str = "SELECT a.id, d.severity, d.title, COALESCE(d.host, ''), COALESCE(d.username, ''), l.failed \
    FROM oncall_alerts a JOIN oncall_alert_details d ON d.tenant = a.tenant AND d.alert = a.id \
    CROSS JOIN LATERAL (SELECT count(*) FILTER (WHERE n.outcome = 'failed') AS failed, count(*) FILTER (WHERE n.outcome = 'sent') AS sent \
    FROM oncall_notifications n WHERE n.tenant = a.tenant AND n.alert = a.id AND n.channel = $3::text) l \
    WHERE a.tenant = $1 AND a.state <> 'resolved' AND d.severity = ANY(ARRAY(SELECT jsonb_array_elements_text($5::text::jsonb))) \
    AND (a.id = ANY(ARRAY(SELECT jsonb_array_elements_text($6::text::jsonb)::bigint))) = ($7::bigint = 1) \
    AND l.sent = 0 AND l.failed < $4::bigint ORDER BY a.id LIMIT $2::bigint";


/// `channels` are file names inside `channels_dir`; `send_names` are the mapped severity names that are sent; the transport settings are the ones of the send.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifySettings {
    pub enabled: bool,
    pub channels_dir: PathBuf,
    pub channels: Vec<String>,
    pub send_names: Vec<String>,
    pub max_per_round: usize,
    pub max_attempts: usize,
    pub transport: TransportSettings,
}


/// What one round of the dispatch did.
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


/// One alert that is due on a channel, with the failed attempts it already has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub alert: i64,
    pub failed: usize,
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


/// The remaining sends, whether the whole dispatch stopped, and whether the current channel stopped.
#[derive(Debug, Clone, Copy)]
pub struct RoundState {
    pub counts: DispatchCounts,
    pub budget: usize,
    pub stopped: bool,
    pub halted: bool,
}


/// Everything one dispatch round reads: one settings snapshot, the sender, the clock, the memory of the past rounds, the live switch and the audit sink.
#[derive(Clone, Copy)]
pub struct DispatchContext<'context> {
    pub notify: &'context NotifySettings,
    pub source: &'context SourceSettings,
    pub holder: &'context str,
    pub send: SendFn,
    pub now: RoundClock<'context>,
    pub rounds: &'context Cell<usize>,
    pub memory: &'context RefCell<DispatchMemory>,
    pub still_enabled: &'context dyn Fn() -> bool,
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


pub fn due_of_row(row: &Row) -> Result<Due, StoreError> {
    let failed = usize::try_from(cell_int(row, DUE_FAILED, "failed")?).map_err(|_negative| StoreError::BadRow { column: "failed" })?;
    Ok(Due {
        alert: cell_int(row, DUE_ID, "id")?,
        failed,
        details: SourceDetails {
            severity: cell_text(row, DUE_SEVERITY, "severity")?.to_owned(),
            title: cell_text(row, DUE_TITLE, "title")?.to_owned(),
            host: non_empty(cell_text(row, DUE_HOST, "host")?),
            user: non_empty(cell_text(row, DUE_USER, "username")?),
        },
    })
}


/// The due alerts of the channel's tenant that `pick` admits, oldest first, at most `limit`; a row that cannot be decoded is skipped and counted.
pub async fn due_alerts<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    settings: &NotifySettings,
    channel: &str,
    limit: usize,
    picked: &Pick,
) -> Result<(Vec<Due>, usize), StoreError>
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let names = serde_json::Value::from(settings.send_names.clone()).to_string();
    let params = vec![
        Param::Int(i64::try_from(limit).unwrap_or(i64::MAX)),
        Param::Text(channel.to_owned()),
        Param::Int(i64::try_from(settings.max_attempts).unwrap_or(i64::MAX)),
        Param::Text(names),
        Param::Text(serde_json::Value::from(picked.alerts.clone()).to_string()),
        Param::Int(i64::from(picked.only)),
    ];
    let rows = exec(scope, Statement { sql: DUE_SQL, params }).await?;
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


/// What the attempt says of the channel goes to the memory and, on a change, to the log: file name and fixed words only.
pub fn remember(context: &DispatchContext<'_>, item: &NamedChannel, due: &Due, attempted: Attempt) {
    let now = (context.now)();
    let mut memory = context.memory.borrow_mut();
    let kept = memory_of(&mut memory, item);
    match attempted {
        Attempt::Failed(_) => {}
        Attempt::Sent | Attempt::RateLimited => {
            if let Some(line) = back_line(kept, now) {
                info!("channel file {} {line}", item.file);
            }
        }
        Attempt::Away(absence) => {
            if let Some(line) = note_away(kept, absence, now) {
                warn!("channel file {} {line}", item.file);
            }
            if absence == Absence::Unanswered && hold_alert(kept, due.alert, now) {
                warn!("channel file {} {FULL_LINE}", item.file);
            }
        }
    }
}


pub fn forget(context: &DispatchContext<'_>, item: &NamedChannel, alert: i64) {
    forget_alert(memory_of(&mut context.memory.borrow_mut(), item), alert);
}


/// The outcome of one attempt becomes its ledger row when the receiver took or refused the message; a failed write stops the dispatch for the round.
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
    remember(context, item, due, attempted);
    let outcome = match attempted {
        Attempt::Sent => Ok(Outcome::Sent),
        Attempt::Failed(reason) => Ok(Outcome::Failed { reason }),
        Attempt::RateLimited => Err(&mut state.counts.rate_limited),
        Attempt::Away(Absence::Unreachable | Absence::Untrusted) => Err(&mut state.counts.unreachable),
        Attempt::Away(Absence::Unanswered) => Err(&mut state.counts.unanswered),
    };
    state.halted = outcome.is_err();
    match outcome {
        Err(count) => *count += 1,
        Ok(written) => match record_notification(exec, &item.scope, due.alert, &item.channel.name, &written, (context.now)()).await {
            Ok(_seq) if written == Outcome::Sent => {
                state.counts.sent += 1;
                forget(context, item, due.alert);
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
                warn!("the outcome could not be recorded, the dispatch stops for this round: {failure}");
                state.stopped = true;
            }
        },
    }
}


/// Whether another send may start: the dispatch is not stopped, budget is left and the service is still enabled (a halted channel is skipped by `serve_pass`).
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
        let notice = alert_notice(&item.channel.tenant, &due.details);
        let attempted = run_attempt(context, &item.channel, notice).await;
        settle(exec, context, item, due, attempted, state).await;
    }
}


/// One listed channel with the page of due alerts read for it at the start of the round; a halted lane sends no more this round.
#[derive(Clone)]
pub struct Lane {
    pub item: NamedChannel,
    pub queue: VecDeque<Due>,
    pub halted: bool,
}


/// What the lane may read now, from its held alerts and one reading of the clock.
pub fn pick_lane(context: &DispatchContext<'_>, item: &NamedChannel) -> Option<Pick> {
    pick(&memory_of(&mut context.memory.borrow_mut(), item).held, (context.now)())
}


/// The page is read once per round, so an alert that failed this round is never retried in the same round.
pub async fn read_lane<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, item: NamedChannel, state: &mut RoundState) -> Lane
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut queue = VecDeque::new();
    if let Some(picked) = pick_lane(context, &item).filter(|_picked| !state.stopped) {
        match due_alerts(exec, &item.scope, context.notify, &item.channel.name, state.budget, &picked).await {
            Ok((due, unreadable)) => {
                state.counts.unreadable += unreadable;
                let page: Vec<i64> = due.iter().map(|shown| shown.alert).collect();
                let rows = page.len() + unreadable;
                forget_gone(memory_of(&mut context.memory.borrow_mut(), &item), &picked, &page, rows, state.budget);
                queue.extend(due);
            }
            Err(failure) => {
                warn!("the due alerts cannot be read, the dispatch stops for this round: {failure}");
                state.stopped = true;
            }
        }
    }
    Lane { item, queue, halted: false }
}


/// One pass: at most one due alert per lane that still has one.
pub async fn serve_pass<Executor, Pending>(exec: &mut Executor, context: &DispatchContext<'_>, lanes: &mut [Lane], state: &mut RoundState)
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    for lane in lanes.iter_mut().filter(|lane| !lane.halted) {
        if let Some(due) = lane.queue.pop_front() {
            state.halted = false;
            send_due(exec, context, &lane.item, &due, state).await;
            lane.halted = state.halted;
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
        "notify: sent:{} failed:{} gave_up:{} rate_limited:{} unreachable:{} unanswered:{} channel_refused:{} unreadable:{}",
        counts.sent,
        counts.failed,
        counts.gave_up,
        counts.rate_limited,
        counts.unreachable,
        counts.unanswered,
        counts.channel_refused,
        counts.unreadable
    )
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
        halted: false,
    };
    let mut listed = loaded.channels;
    let first = first_lane(context.rounds, listed.len());
    listed.rotate_left(first);
    let mut lanes = Vec::new();
    for item in listed {
        lanes.push(read_lane(exec, context, item, &mut state).await);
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
