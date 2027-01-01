use crate::error::ListError;
use crate::limits::{
    BLOCKLIST_AUDIT_ACTION, BLOCKLIST_CONFIDENCE, BLOCKLIST_WITHDRAWN_ACTION, BUILTIN_NEVER_BLOCK, BYTE_ORDER_MARK, HOSTS_ADDRESSES, IP6_PREFIX,
    LOCALHOST_SUFFIX, LOCAL_NAMES, MAX_BLOCKLIST_FILE_BYTES, MAX_BLOCKLIST_NAMES, MAX_BLOCKLIST_TOTAL_BYTES, MAX_LOGGED_LINE_NUMBERS,
    MAX_NAMES_PER_LIST, WITHDRAWN_RESULT,
};
use crate::model::{Caps, Entry, Judge, ListIssue, ListReport, Loaded, SkipReason};
use crate::name::{check_length, has_rpz_label};
use crate::pin::pin_of;
use crate::policy::{Action, Blocklist, BlocklistFormat, Policy};
use crate::select::{action_name, domain_allowed, rdata, reason_key, Allow};
use crate::types::{BlocklistMemory, OpenListFn};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::parse::open_regular;
use core_config::reload::{fresh_request_id, ReloadContext, ORIGIN_KEY};
use core_config::types::SharedAuditFn;
use intel_feeds::canon::canonical_domain;
use intel_feeds::error::CanonError;
use intel_feeds::limits::MAX_LINE_BYTES;
use sha2::{Digest, Sha256};
use std::collections::btree_map::Entry as Slot;
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use time::OffsetDateTime;
use tracing::{error, info, warn};


/// The production caps.
pub const CAPS: Caps = Caps {
    per_list: MAX_NAMES_PER_LIST,
    total: MAX_BLOCKLIST_NAMES,
    bytes: MAX_BLOCKLIST_TOTAL_BYTES,
};


/// The production opener: a regular file only, never a FIFO or device, so a list can never hang the round.
pub fn open_list(path: &Path, label: &str) -> Result<File, ConfigError> {
    open_regular(path, label)
}


/// Every sinkhole host the actions and the unbound override redirect to.
pub fn sinkhole_hosts(policy: &Policy) -> Vec<String> {
    let actions = [&policy.actions.domain, &policy.actions.ipv4, &policy.actions.ipv6, &policy.actions.cidr];
    actions
        .into_iter()
        .map(|rule| &rule.action)
        .chain(policy.unbound.action_override.iter())
        .filter_map(|action| match action {
            Action::Cname(host) => Some(host.clone()),
            _ => None,
        })
        .collect()
}


/// The names no blocklist may block: `arpa`, the zone, every sinkhole host and the policy's own `never_block` entries.
pub fn never_block_names(policy: &Policy) -> Vec<String> {
    [BUILTIN_NEVER_BLOCK.to_owned(), policy.zone.clone()]
        .into_iter()
        .chain(sinkhole_hosts(policy))
        .chain(policy.never_block.iter().cloned())
        .collect()
}


/// The pin matches the SHA-256 of exactly these bytes.
pub fn digest_matches(bytes: &[u8], pin: &str) -> bool {
    format!("{:x}", Sha256::digest(bytes)).eq_ignore_ascii_case(pin.trim())
}


/// At most the file's own length plus one byte is read; a different length than `fstat` gave is `Changed`.
pub fn sized_read(handle: &mut File, length: u64, budget: u64) -> io::Result<Result<Vec<u8>, ListError>> {
    if length > MAX_BLOCKLIST_FILE_BYTES {
        Ok(Err(ListError::TooLarge(MAX_BLOCKLIST_FILE_BYTES)))
    } else if length > budget {
        Ok(Err(ListError::OverBudget(budget)))
    } else {
        let mut bytes = Vec::new();
        Read::take(handle, length + 1).read_to_end(&mut bytes)?;
        Ok(if bytes.len() as u64 == length {
            Ok(bytes)
        } else {
            Err(ListError::Changed)
        })
    }
}


/// The pin first, then one open and one read of the list; the same bytes are hashed against the pin and later parsed.
pub fn read_verified(open: &OpenListFn, list: &Blocklist, budget: u64) -> Result<Vec<u8>, ListError> {
    let pin = pin_of(list)?;
    let mut handle = open(Path::new(&list.path), &list.path).map_err(ListError::Open)?;
    let bytes = handle
        .metadata()
        .and_then(|meta| sized_read(&mut handle, meta.len(), budget))
        .map_err(ListError::Read)??;
    if digest_matches(&bytes, &pin) {
        Ok(bytes)
    } else {
        Err(ListError::Digest)
    }
}


/// `localhost` names, `ip6-*` host names and `broadcasthost`.
pub fn is_local_name(name: &str) -> bool {
    LOCAL_NAMES.contains(&name) || name.ends_with(LOCALHOST_SUFFIX) || (name.starts_with(IP6_PREFIX) && !name.contains('.'))
}


/// A last label of digits only is a number, never a top-level domain (`0.0.0.0`, `1.2.3.4`).
pub fn has_numeric_last_label(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
}


pub fn broad_or_invalid(error: CanonError) -> SkipReason {
    match error {
        CanonError::TooBroad => SkipReason::TooBroad,
        _ => SkipReason::InvalidName,
    }
}


/// The canonical name against the zone rules, then the never-block names and the allowlist, which win over every list.
pub fn check_canonical(canonical: String, judge: &Judge) -> Result<String, SkipReason> {
    if has_rpz_label(&canonical) {
        Err(SkipReason::RpzLabel)
    } else if check_length(&canonical, &judge.zone, false).is_err() {
        Err(SkipReason::InvalidName)
    } else if domain_allowed(&canonical, &judge.never_block, false) {
        Err(SkipReason::NeverBlocked)
    } else if domain_allowed(&canonical, &judge.allowed, false) {
        Err(SkipReason::Allowlisted)
    } else {
        Ok(canonical)
    }
}


/// One name of a list: at most one trailing dot, strict IDNA, never a single label or public suffix, a number, a local name or an `rpz-` label.
pub fn judge_name(text: &str, judge: &Judge) -> Result<String, SkipReason> {
    let bare = text.strip_suffix('.').unwrap_or(text);
    let lowered = bare.to_ascii_lowercase();
    if bare.is_empty() || bare.ends_with('.') {
        Err(SkipReason::InvalidName)
    } else if is_local_name(&lowered) {
        Err(SkipReason::LocalName)
    } else if has_numeric_last_label(&lowered) {
        Err(SkipReason::NumericName)
    } else {
        canonical_domain(bare)
            .map_err(broad_or_invalid)
            .and_then(|canonical| check_canonical(canonical.value, judge))
    }
}


/// The names a line carries, none for a blank or comment line; a `hosts` line starts with `0.0.0.0` or `127.0.0.1`.
pub fn names_of_line(line: &str, format: BlocklistFormat) -> Result<Vec<&str>, SkipReason> {
    let content = line.split('#').next().unwrap_or(line);
    let mut fields = content.split([' ', '\t']).filter(|field| !field.is_empty());
    match format {
        BlocklistFormat::Domains => match (fields.next(), fields.next()) {
            (None, _) => Ok(Vec::new()),
            (Some(name), None) => Ok(vec![name]),
            (Some(_), Some(_)) => Err(SkipReason::MalformedLine),
        },
        BlocklistFormat::Hosts => match fields.next() {
            None => Ok(Vec::new()),
            Some(address) if HOSTS_ADDRESSES.contains(&address) => {
                let names: Vec<&str> = fields.collect();
                if names.is_empty() {
                    Err(SkipReason::MalformedLine)
                } else {
                    Ok(names)
                }
            }
            Some(_) => Err(SkipReason::BadAddress),
        },
    }
}


/// Each name of one raw line judged alone; a line that is too long or not UTF-8 is one refusal.
pub fn judged_names(raw: &[u8], number: u64, format: BlocklistFormat, judge: &Judge) -> Vec<Result<String, SkipReason>> {
    match std::str::from_utf8(raw) {
        Ok(text) if raw.len() <= MAX_LINE_BYTES => {
            let content = if number == 1 { text.trim_start_matches(BYTE_ORDER_MARK) } else { text };
            names_of_line(content.trim_end_matches('\r'), format).map_or_else(
                |reason| vec![Err(reason)],
                |names| names.into_iter().map(|name| judge_name(name, judge)).collect(),
            )
        }
        _ => vec![Err(SkipReason::MalformedLine)],
    }
}


/// Every blocklist name answers NXDOMAIN, whatever the policy says for intelligence domains, and has no wildcard record.
pub fn blocklist_entry(owner: String) -> Entry {
    Entry {
        owner,
        wildcard: false,
        rdata: rdata(&Action::Nxdomain),
        action: action_name(&Action::Nxdomain),
        confidence: BLOCKLIST_CONFIDENCE,
        blocklist: true,
    }
}


/// The caps are checked before the entry is built, so a hostile list never materialises more than they allow.
pub fn admit(name: String, entries: &mut BTreeMap<String, Entry>, report: &ListReport, taken: u64, caps: &Caps) -> Result<(), SkipReason> {
    if report.kept >= caps.per_list {
        Err(SkipReason::OverListCap)
    } else if taken >= caps.total {
        Err(SkipReason::OverTotalCap)
    } else {
        match entries.entry(name) {
            Slot::Vacant(slot) => {
                let owner = slot.key().clone();
                slot.insert(blocklist_entry(owner));
                Ok(())
            }
            Slot::Occupied(_) => Err(SkipReason::Duplicate),
        }
    }
}


pub fn refuse(report: &mut ListReport, reason: SkipReason, number: u64) {
    *report.refused.entry(reason_key(reason)).or_insert(0) += 1;
    if report.first_lines.len() < MAX_LOGGED_LINE_NUMBERS {
        report.first_lines.push(number);
    }
}


/// Parses verified bytes into `entries`; a refused line is counted and the rest are loaded; `taken` is the running total over all lists.
pub fn parse_list(bytes: &[u8], list: &Blocklist, judge: &Judge, caps: &Caps, entries: &mut BTreeMap<String, Entry>, taken: &mut u64) -> ListReport {
    let mut report = ListReport {
        path: list.path.clone(),
        ..ListReport::default()
    };
    bytes.split(|byte| *byte == b'\n').zip(1..).for_each(|(raw, number)| {
        judged_names(raw, number, list.format, judge).into_iter().for_each(|judged| {
            match judged.and_then(|name| admit(name, entries, &report, *taken, caps)) {
                Ok(()) => {
                    report.kept += 1;
                    *taken += 1;
                }
                Err(reason) => refuse(&mut report, reason, number),
            }
        });
    });
    report
}


/// One line per list: names kept, refusals per reason and at most `MAX_LOGGED_LINE_NUMBERS` line numbers, never a line's text.
pub fn log_report(report: &ListReport) {
    let (path, kept) = (&report.path, report.kept);
    let refused = format!("{:?}", report.refused);
    let lines = format!("{:?}", report.first_lines);
    info!(%path, kept, %refused, %lines, "blocklist loaded");
}


/// The state of one round while the lists are read in order.
pub struct Round {
    pub loaded: Loaded,
    pub next: BlocklistMemory,
    pub bytes_left: u64,
    pub taken: u64,
}


/// The cause a fixed reason leaves out, for the log only: a category or an errno, never a byte of a file.
pub fn cause_text(failure: &ListError) -> String {
    failure.source().map_or_else(String::new, ToString::to_string)
}


/// A list whose pin file and list are both absent has no names; its previous ones are dropped and reported once.
pub fn withdraw(list: &Blocklist, memory: &mut BlocklistMemory, loaded: &mut Loaded) {
    loaded.absent += 1;
    if memory.remove(&list.path).is_some() {
        info!(path = %list.path, "blocklist withdrawn");
        loaded.withdrawn.push(list.path.clone());
    }
}


/// The previous bytes of a list that failed, none after a restart; the issue is named for the audit.
pub fn keep_previous(list: &Blocklist, failure: &ListError, memory: &mut BlocklistMemory, loaded: &mut Loaded) -> Option<Vec<u8>> {
    let previous = memory.remove(&list.path);
    let issue = ListIssue {
        path: list.path.clone(),
        reason: failure.to_string(),
        kept_previous: previous.is_some(),
    };
    let cause = cause_text(failure);
    warn!(path = %issue.path, reason = %issue.reason, cause, kept_previous = issue.kept_previous, "blocklist not loaded");
    loaded.issues.push(issue);
    previous
}


/// The bytes this round, the previous ones when the list fails, none when it is not provided.
pub fn bytes_for(open: &OpenListFn, list: &Blocklist, memory: &mut BlocklistMemory, bytes_left: u64, loaded: &mut Loaded) -> Option<Vec<u8>> {
    match read_verified(open, list, bytes_left) {
        Ok(bytes) => Some(bytes),
        Err(ListError::Absent) => {
            withdraw(list, memory, loaded);
            None
        }
        Err(failure) => keep_previous(list, &failure, memory, loaded),
    }
}


pub fn load_one(open: &OpenListFn, list: &Blocklist, judge: &Judge, caps: &Caps, memory: &mut BlocklistMemory, round: &mut Round) {
    if let Some(verified) = bytes_for(open, list, memory, round.bytes_left, &mut round.loaded) {
        round.bytes_left = round.bytes_left.saturating_sub(verified.len() as u64);
        let report = parse_list(&verified, list, judge, caps, &mut round.loaded.entries, &mut round.taken);
        log_report(&report);
        report
            .refused
            .iter()
            .for_each(|(reason, count)| *round.loaded.skipped.entry(*reason).or_insert(0) += count);
        round.loaded.reports.push(report);
        round.next.insert(list.path.clone(), verified);
    }
}


/// All lists of the policy in order, from one snapshot; `memory` afterwards holds the verified bytes of the lists still in the policy.
pub fn load_blocklists(policy: &Policy, allow: &Allow, memory: &mut BlocklistMemory, open: &OpenListFn, caps: &Caps) -> Loaded {
    let judge = Judge {
        zone: policy.zone.clone(),
        allowed: allow.domains.clone(),
        never_block: never_block_names(policy),
    };
    let mut round = Round {
        loaded: Loaded::default(),
        next: BlocklistMemory::new(),
        bytes_left: caps.bytes,
        taken: 0,
    };
    policy
        .blocklists
        .iter()
        .for_each(|list| load_one(open, list, &judge, caps, memory, &mut round));
    *memory = round.next;
    round.loaded
}


pub fn list_entry(context: &ReloadContext, action: &str, path: &str, outcome: Outcome, result: String) -> NewEntry {
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: context.actor_id.clone(),
        },
        tenant: context.tenant.clone(),
        module: context.module.clone(),
        action: action.to_owned(),
        target: path.to_owned(),
        outcome,
        request_id: fresh_request_id(),
        justification: None,
        parameters: [("result".to_owned(), result), (ORIGIN_KEY.to_owned(), context.origin.clone())]
            .into_iter()
            .collect(),
    }
}


/// The audit entry of a list that did not load: the fixed reason and whether its previous names stayed, never a line of the file.
pub fn issue_entry(context: &ReloadContext, issue: &ListIssue) -> NewEntry {
    let previous = if issue.kept_previous { "previous names kept" } else { "no names loaded" };
    let result = format!("{}; {previous}", issue.reason);
    list_entry(context, BLOCKLIST_AUDIT_ACTION, &issue.path, Outcome::Failure, result)
}


pub fn audit_or_log(audit: &SharedAuditFn, entry: NewEntry) {
    if let Err(audit_error) = audit(entry) {
        error!(%audit_error, "cannot audit the blocklist state");
    }
}


/// Audits every list that failed this round; an audit failure is logged and never stops the round.
pub fn audit_issues(issues: &[ListIssue], audit: &SharedAuditFn, context: &ReloadContext) {
    issues.iter().for_each(|issue| audit_or_log(audit, issue_entry(context, issue)));
}


/// Audits, once, every list whose names were dropped because the fetcher provides neither its pin nor its file any more.
pub fn audit_withdrawn(paths: &[String], audit: &SharedAuditFn, context: &ReloadContext) {
    paths.iter().for_each(|path| {
        let entry = list_entry(context, BLOCKLIST_WITHDRAWN_ACTION, path, Outcome::Success, WITHDRAWN_RESULT.to_owned());
        audit_or_log(audit, entry);
    });
}
