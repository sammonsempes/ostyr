use crate::memory::{lock, Forced};
use crate::types::TestResult;
use crate::{alert, change, damaged, executor, good_row, ids, sent, Db};
use alerts::error::StoreError;
use alerts::model::{Alert, Page, RowExtra, TriageStatus};
use alerts::store::{get_triage, insert_alerts, list_alerts, set_triage, FIRST_SQL, LIST_AGENT_COLUMN, LIST_TRIAGE_COLUMN, MAX_PAGE_SIZE, NEXT_SQL};
use core_pg::scope::tenant_scope;


const HEX_LENGTH: usize = 64;


const SHARED_TIME: u64 = 7;


const STATES: [Option<TriageStatus>; 4] = [
    Some(TriageStatus::Acknowledged),
    None,
    Some(TriageStatus::Closed),
    Some(TriageStatus::FalsePositive),
];


fn page_after(after: Option<alerts::model::Cursor>, size: usize) -> Page {
    Page { after, size }
}


fn status_of(page: &alerts::model::AlertPage, id: &str) -> Option<TriageStatus> {
    page.agents.get(id).and_then(|extra| extra.triage_status)
}


#[test]
fn both_list_statements_read_the_state_last_by_the_whole_key_for_the_rows_of_the_page_only() -> TestResult {
    assert_eq!(LIST_TRIAGE_COLUMN, LIST_AGENT_COLUMN + 1);
    [FIRST_SQL, NEXT_SQL].iter().try_for_each(|sql| -> TestResult {
        let (_page, joined) = sql.split_once("::text::bigint) a ").ok_or("no page")?;
        assert_eq!(
            joined,
            "LEFT JOIN LATERAL (SELECT hit_count, last_seen_micros FROM alert_fold WHERE tenant = a.tenant AND alert_id = a.id) f ON true \
             LEFT JOIN LATERAL (SELECT status FROM alert_triage WHERE tenant = a.tenant AND alert_id = a.id LIMIT 1) t ON true \
             ORDER BY a.created DESC, a.id DESC"
        );
        let columns = sql.split_once(" FROM ").ok_or("no select list")?.0;
        assert!(columns.ends_with("COALESCE(a.agent_id, ''), COALESCE(t.status, '')"), "{sql}");
        Ok(())
    })
}


#[tokio::test]
async fn the_same_alert_id_in_two_tenants_has_the_state_of_its_own_tenant() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let (acme, globex) = (tenant_scope("acme")?, tenant_scope("globex")?);
    let mine = alert("acme", "r1", &["e1"], 1);
    insert_alerts(&exec, &acme, std::slice::from_ref(&mine)).await?;
    let row = lock(&db.tenants)
        .get("acme")
        .and_then(|table| table.get(&mine.id))
        .cloned()
        .ok_or("no row")?;
    lock(&db.tenants).entry("globex".to_owned()).or_default().insert(mine.id.clone(), row);
    let one = page_after(None, 1);
    set_triage(&exec, &globex, &mine.id, &change(TriageStatus::Closed, "bob", None), None).await?;
    assert_eq!(status_of(&list_alerts(&exec, &acme, &one).await?, &mine.id), None);
    set_triage(&exec, &acme, &mine.id, &change(TriageStatus::Acknowledged, "ana", None), None).await?;
    let (own, other) = (list_alerts(&exec, &acme, &one).await?, list_alerts(&exec, &globex, &one).await?);
    assert_eq!(status_of(&own, &mine.id), Some(TriageStatus::Acknowledged));
    assert_eq!(status_of(&other, &mine.id), Some(TriageStatus::Closed));
    Ok(())
}


#[tokio::test]
async fn a_page_of_the_largest_size_lists_each_alert_once_with_the_state_the_detail_reads() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let batch: Vec<Alert> = (0..=MAX_PAGE_SIZE)
        .map(|index| alert("acme", "r1", &[&format!("e{index}")], SHARED_TIME))
        .collect();
    insert_alerts(&exec, &scope, &batch).await?;
    let first = page_after(None, MAX_PAGE_SIZE);
    let before = list_alerts(&exec, &scope, &first).await?;
    assert!(before.agents.is_empty());
    for (one, status) in batch.iter().zip(STATES.iter().cycle()) {
        if let Some(written) = status {
            set_triage(&exec, &scope, &one.id, &change(*written, "ana", None), None).await?;
        }
    }
    let statements = sent(&db);
    let page = list_alerts(&exec, &scope, &first).await?;
    assert_eq!(sent(&db), statements + 1);
    let mut expected: Vec<String> = batch.iter().map(|one| one.id.clone()).collect();
    expected.sort_by(|left, right| right.cmp(left));
    let last = expected.pop().ok_or("empty")?;
    assert_eq!(ids(&page), expected);
    assert_eq!((&page.alerts, &page.next), (&before.alerts, &before.next));
    for id in &expected {
        let detail = get_triage(&exec, &scope, id).await?;
        assert_eq!(status_of(&page, id), detail.map(|triage| triage.status), "{id}");
    }
    let rest = list_alerts(&exec, &scope, &page_after(page.next, MAX_PAGE_SIZE)).await?;
    assert_eq!(ids(&rest), [last]);
    assert!(rest.next.is_none());
    Ok(())
}


#[tokio::test]
async fn the_state_of_the_extra_row_fetched_for_the_cursor_is_dropped() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let mut extra = damaged(LIST_TRIAGE_COLUMN, "closed");
    extra.splice(0..1, ["f".repeat(HEX_LENGTH)]);
    lock(&db.forced).push_back(Forced::Rows(vec![damaged(LIST_TRIAGE_COLUMN, "acknowledged"), extra]));
    let page = list_alerts(&exec, &scope, &page_after(None, 1)).await?;
    assert!(page.next.is_some());
    let only = RowExtra {
        agent_id: None,
        triage_status: Some(TriageStatus::Acknowledged),
    };
    assert_eq!(page.agents.into_values().collect::<Vec<_>>(), [only]);
    Ok(())
}


#[tokio::test]
async fn a_word_that_is_no_state_or_a_missing_column_is_a_typed_error_that_names_the_column() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let short = good_row().into_iter().take(LIST_TRIAGE_COLUMN).collect();
    for row in [damaged(LIST_TRIAGE_COLUMN, "new"), damaged(LIST_TRIAGE_COLUMN, "Closed"), short] {
        lock(&db.forced).push_back(Forced::Rows(vec![row]));
        assert!(matches!(
            list_alerts(&exec, &scope, &page_after(None, 1)).await,
            Err(StoreError::BadRow { column: LIST_TRIAGE_COLUMN })
        ));
    }
    Ok(())
}
