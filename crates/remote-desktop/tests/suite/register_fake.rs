use core_pg::scope::{tenant_of, TenantScope};
use remote_desktop::claim_responder::CLAIM_SQL;
use remote_desktop::register::{
    consent_word, reason_word, rule_of, rule_word, CLOSE_SQL, EXISTS_SQL, GET_SQL, ISSUE_SQL, LIST_AFTER_SQL, LIST_OWN_AFTER_SQL, LIST_OWN_SQL,
    LIST_SQL, OPEN_SQL, REFUSE_SQL,
};
use remote_desktop::register_model::{ConsentRule, ConsentWord, RefusalReason, SessionRecord, StoredState};
use remote_shell::error::StoreError;
use remote_shell::store_model::{Cell, Param, Statement};
use remote_shell::types::Row;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{Mutex as AsyncMutex, Notify};


pub const P_SESSION: usize = 0;


pub const P_REQUESTER: usize = 1;


pub const P_ASSET: usize = 2;


pub const P_AGENT: usize = 3;


pub const P_RULE: usize = 4;


pub const P_MAX: usize = 5;


pub const P_OPENED: usize = 6;


pub const P_LIVE: usize = 7;


pub const P_NOW: usize = 8;


pub const P_SKEW: usize = 9;


pub const P_CAP_TENANT: usize = 10;


pub const P_CAP_ACCOUNT: usize = 11;


pub const P_CAP_AGENT: usize = 12;


pub const P_CONSENT: usize = 1;


pub const P_ISSUE_NOW: usize = 2;


pub const P_ISSUE_SKEW: usize = 3;


pub const P_REASON: usize = 1;


pub const P_REFUSE_CONSENT: usize = 2;


pub const P_CLOSED_AT: usize = 1;


pub const P_LIST_ASSET: usize = 0;


pub const P_LIST_REQUESTER: usize = 1;


pub const P_LIST_LIMIT: usize = 2;


pub const P_AFTER_AT: usize = 3;


pub const P_AFTER_ID: usize = 4;


pub struct Stored {
    pub tenant: String,
    pub record: SessionRecord,
}


/// A memory executor that interprets the statements by their constant text; the real SQL is proven live only.
pub struct Fake {
    pub rows: Mutex<Vec<Stored>>,
    pub guard: AsyncMutex<()>,
    pub entered: Notify,
    pub release: Notify,
    pub hold: AtomicBool,
    pub statements: AtomicUsize,
}


pub fn fake() -> Arc<Fake> {
    Arc::new(Fake {
        rows: Mutex::new(Vec::new()),
        guard: AsyncMutex::new(()),
        entered: Notify::new(),
        release: Notify::new(),
        hold: AtomicBool::new(false),
        statements: AtomicUsize::new(0),
    })
}


pub fn bad(column: &'static str) -> StoreError {
    StoreError::BadRow { column }
}


pub fn lock(fake: &Fake) -> Result<MutexGuard<'_, Vec<Stored>>, StoreError> {
    fake.rows.lock().map_err(|_poisoned| bad("lock"))
}


pub fn text(params: &[Param], index: usize) -> Result<String, StoreError> {
    match params.get(index) {
        Some(Param::Text(value)) => Ok(value.clone()),
        _ => Err(bad("text")),
    }
}


pub fn int(params: &[Param], index: usize) -> Result<i64, StoreError> {
    match params.get(index) {
        Some(Param::Int(value)) => Ok(*value),
        _ => Err(bad("int")),
    }
}


pub fn state_word(state: StoredState) -> &'static str {
    match state {
        StoredState::Requested => "requested",
        StoredState::Issued => "issued",
        StoredState::Closed => "closed",
        StoredState::Refused => "refused",
    }
}


pub fn optional_int(value: Option<i64>) -> Cell {
    value.map_or(Cell::Null, Cell::Int)
}


pub fn optional_text(value: Option<&str>) -> Cell {
    value.map_or(Cell::Null, |word| Cell::Text(word.to_owned()))
}


pub fn row_of(record: &SessionRecord) -> Row {
    vec![
        Cell::Text(record.session_id.clone()),
        Cell::Text(record.requester.clone()),
        Cell::Text(record.asset.clone()),
        Cell::Text(record.agent_id.clone()),
        Cell::Text(state_word(record.state).to_owned()),
        Cell::Text(rule_word(record.consent_rule).to_owned()),
        optional_text(record.consent.map(consent_word)),
        optional_text(record.refusal.map(reason_word)),
        Cell::Int(record.max_seconds),
        Cell::Int(record.opened_at),
        Cell::Int(record.live_until),
        optional_int(record.issued_at),
        optional_int(record.closed_at),
    ]
}


pub fn is_live(stored: &Stored, tenant: &str, floor: i64) -> bool {
    stored.tenant == tenant && matches!(stored.record.state, StoredState::Requested | StoredState::Issued) && stored.record.live_until > floor
}


pub async fn open(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let _section = fake.guard.lock().await;
    if fake.hold.swap(false, Ordering::SeqCst) {
        fake.entered.notify_one();
        fake.release.notified().await;
    }
    let requester = text(params, P_REQUESTER)?;
    let agent = text(params, P_AGENT)?;
    let session = text(params, P_SESSION)?;
    let floor = int(params, P_NOW)? - int(params, P_SKEW)?;
    let mut rows = lock(fake)?;
    let live: Vec<&Stored> = rows.iter().filter(|stored| is_live(stored, tenant, floor)).collect();
    let in_tenant = i64::try_from(live.len()).map_err(|_overflow| bad("count"))?;
    let of_account = i64::try_from(live.iter().filter(|stored| stored.record.requester == requester).count()).map_err(|_overflow| bad("count"))?;
    let of_agent = i64::try_from(live.iter().filter(|stored| stored.record.agent_id == agent).count()).map_err(|_overflow| bad("count"))?;
    let duplicate = rows.iter().any(|stored| stored.tenant == tenant && stored.record.session_id == session);
    let status = if in_tenant >= int(params, P_CAP_TENANT)? {
        "TenantCap"
    } else if of_account >= int(params, P_CAP_ACCOUNT)? {
        "AccountCap"
    } else if of_agent >= int(params, P_CAP_AGENT)? {
        "DeviceBusy"
    } else if duplicate {
        "Duplicate"
    } else {
        "Opened"
    };
    if status == "Opened" {
        rows.push(Stored {
            tenant: tenant.to_owned(),
            record: SessionRecord {
                session_id: session,
                requester,
                asset: text(params, P_ASSET)?,
                agent_id: agent,
                state: StoredState::Requested,
                consent_rule: rule_of(&text(params, P_RULE)?).map_err(|_refused| bad("rule"))?,
                consent: None,
                refusal: None,
                max_seconds: int(params, P_MAX)?,
                opened_at: int(params, P_OPENED)?,
                live_until: int(params, P_LIVE)?,
                issued_at: None,
                closed_at: None,
            },
        });
    }
    Ok(vec![vec![Cell::Text(status.to_owned())]])
}


pub fn id_row(record: &SessionRecord) -> Vec<Row> {
    vec![vec![Cell::Text(record.session_id.clone())]]
}


pub fn with_row<Edit>(fake: &Fake, tenant: &str, session: &str, wanted: StoredState, edit: Edit) -> Result<Vec<Row>, StoreError>
where
    Edit: FnOnce(&mut SessionRecord) -> bool,
{
    let mut rows = lock(fake)?;
    let found = rows
        .iter_mut()
        .find(|stored| stored.tenant == tenant && stored.record.session_id == session && stored.record.state == wanted);
    let changed = found.map(|stored| (edit(&mut stored.record), stored.record.clone()));
    Ok(match changed {
        Some((true, record)) => id_row(&record),
        _ => Vec::new(),
    })
}


pub fn issue(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let consent = text(params, P_CONSENT)?;
    let now = int(params, P_ISSUE_NOW)?;
    let skew = int(params, P_ISSUE_SKEW)?;
    with_row(fake, tenant, &text(params, P_SESSION)?, StoredState::Requested, |record| {
        let allowed = record.live_until > now && (record.consent_rule == ConsentRule::NotRequired || consent == "accepted");
        if allowed {
            record.state = StoredState::Issued;
            record.consent = Some(match consent.as_str() {
                "accepted" => ConsentWord::Accepted,
                "refused" => ConsentWord::Refused,
                _ => ConsentWord::Missing,
            });
            record.issued_at = Some(now);
            record.live_until = now + record.max_seconds + skew;
        }
        allowed
    })
}


pub const P_CLAIM_SESSION: usize = 0;


pub const P_CLAIM_CONSENT: usize = 1;


pub const P_CLAIM_NOW: usize = 2;


pub const P_CLAIM_SKEW: usize = 3;


pub const P_CLAIM_AGENT: usize = 4;


/// The claim statement: one compare-and-set under the rows lock, `issued` or `refused`, with the state and the asset back.
pub fn claim(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, P_CLAIM_SESSION)?;
    let consent = text(params, P_CLAIM_CONSENT)?;
    let now = int(params, P_CLAIM_NOW)?;
    let skew = int(params, P_CLAIM_SKEW)?;
    let agent = text(params, P_CLAIM_AGENT)?;
    let mut rows = lock(fake)?;
    let found = rows.iter_mut().find(|stored| {
        stored.tenant == tenant
            && stored.record.session_id == session
            && stored.record.agent_id == agent
            && stored.record.state == StoredState::Requested
            && stored.record.live_until > now
    });
    Ok(match found {
        Some(stored) => {
            let record = &mut stored.record;
            record.consent = Some(if consent == "accepted" {
                ConsentWord::Accepted
            } else {
                ConsentWord::Missing
            });
            if record.consent_rule == ConsentRule::NotRequired || consent == "accepted" {
                record.state = StoredState::Issued;
                record.issued_at = Some(now);
                record.live_until = now + record.max_seconds + skew;
            } else {
                record.state = StoredState::Refused;
                record.refusal = Some(RefusalReason::ConsentMissing);
            }
            vec![vec![
                Cell::Text(state_word(record.state).to_owned()),
                Cell::Text(record.asset.clone()),
                Cell::Int(record.live_until),
            ]]
        }
        None => Vec::new(),
    })
}


pub fn refuse(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let reason = text(params, P_REASON)?;
    let consent = text(params, P_REFUSE_CONSENT)?;
    with_row(fake, tenant, &text(params, P_SESSION)?, StoredState::Requested, |record| {
        record.state = StoredState::Refused;
        record.refusal = Some(match reason.as_str() {
            "consent_refused" => RefusalReason::ConsentRefused,
            "consent_missing" => RefusalReason::ConsentMissing,
            _ => RefusalReason::Rejected,
        });
        record.consent = match consent.as_str() {
            "accepted" => Some(ConsentWord::Accepted),
            "refused" => Some(ConsentWord::Refused),
            "missing" => Some(ConsentWord::Missing),
            _ => None,
        };
        true
    })
}


pub fn close(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let at = int(params, P_CLOSED_AT)?;
    with_row(fake, tenant, &text(params, P_SESSION)?, StoredState::Issued, |record| {
        record.state = StoredState::Closed;
        record.closed_at = Some(at);
        true
    })
}


pub fn exists(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, P_SESSION)?;
    let rows = lock(fake)?;
    Ok(rows
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.record.session_id == session)
        .map(|stored| vec![Cell::Text(stored.record.session_id.clone())])
        .collect())
}


pub fn get(fake: &Fake, tenant: &str, params: &[Param]) -> Result<Vec<Row>, StoreError> {
    let session = text(params, P_SESSION)?;
    let rows = lock(fake)?;
    Ok(rows
        .iter()
        .filter(|stored| stored.tenant == tenant && stored.record.session_id == session)
        .map(|stored| row_of(&stored.record))
        .collect())
}


pub fn list(fake: &Fake, tenant: &str, params: &[Param], after: bool) -> Result<Vec<Row>, StoreError> {
    let asset = text(params, P_LIST_ASSET)?;
    let requester = text(params, P_LIST_REQUESTER)?;
    let limit = usize::try_from(int(params, P_LIST_LIMIT)?).map_err(|_overflow| bad("limit"))?;
    let bound = if after {
        Some((int(params, P_AFTER_AT)?, text(params, P_AFTER_ID)?))
    } else {
        None
    };
    let rows = lock(fake)?;
    let mut kept: Vec<&SessionRecord> = rows
        .iter()
        .filter(|stored| stored.tenant == tenant)
        .map(|stored| &stored.record)
        .filter(|record| asset.is_empty() || record.asset == asset)
        .filter(|record| requester.is_empty() || record.requester == requester)
        .filter(|record| {
            bound
                .as_ref()
                .is_none_or(|(at, id)| (record.opened_at, record.session_id.clone()) < (*at, id.clone()))
        })
        .collect();
    kept.sort_by(|left, right| (right.opened_at, &right.session_id).cmp(&(left.opened_at, &left.session_id)));
    Ok(kept.into_iter().take(limit).map(row_of).collect())
}


/// The own-rows statements: the requester param is required, so an empty one is a failure here, never every row.
pub fn list_own(fake: &Fake, tenant: &str, params: &[Param], after: bool) -> Result<Vec<Row>, StoreError> {
    if text(params, P_LIST_REQUESTER)?.is_empty() {
        Err(bad("requester"))
    } else {
        list(fake, tenant, params, after)
    }
}


pub async fn execute(fake: Arc<Fake>, scope: TenantScope, statement: Statement) -> Result<Vec<Row>, StoreError> {
    fake.statements.fetch_add(1, Ordering::SeqCst);
    let tenant = tenant_of(&scope).to_owned();
    let params = statement.params;
    match statement.sql {
        OPEN_SQL => open(&fake, &tenant, &params).await,
        ISSUE_SQL => issue(&fake, &tenant, &params),
        CLAIM_SQL => claim(&fake, &tenant, &params),
        REFUSE_SQL => refuse(&fake, &tenant, &params),
        CLOSE_SQL => close(&fake, &tenant, &params),
        EXISTS_SQL => exists(&fake, &tenant, &params),
        GET_SQL => get(&fake, &tenant, &params),
        LIST_SQL => list(&fake, &tenant, &params, false),
        LIST_AFTER_SQL => list(&fake, &tenant, &params, true),
        LIST_OWN_SQL => list_own(&fake, &tenant, &params, false),
        LIST_OWN_AFTER_SQL => list_own(&fake, &tenant, &params, true),
        _ => Err(bad("sql")),
    }
}
