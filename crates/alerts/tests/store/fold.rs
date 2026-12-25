use crate::memory::{lock, Forced};
use crate::types::TestResult;
use crate::{damaged, executor, good_row, Db};
use alerts::error::StoreError;
use alerts::model::{Fold, Page};
use alerts::store::{get_detail, get_fold, list_alerts, FIRST_SQL, FOLD_COUNT_COLUMN, FOLD_GET_SQL, FOLD_SEEN_COLUMN, GET_SQL, MAX_BIGINT, NEXT_SQL};
use core_pg::scope::tenant_scope;


const ALERT_COLUMNS: usize = 12;


const ID_LENGTH: usize = 64;


const HITS: &str = "3";


const SEEN: &str = "1800000000000000";


const TOO_BIG: &str = "9223372036854775808";


const BIGGEST: &str = "9223372036854775807";


const SEEN_NUMBER: u64 = 1_800_000_000_000_000;


const HIT_NUMBER: u64 = 3;


#[test]
fn both_list_statements_join_the_fold_on_the_whole_key_after_the_limit() -> TestResult {
    for sql in [FIRST_SQL, NEXT_SQL] {
        assert!(sql.contains(
            "LEFT JOIN LATERAL (SELECT hit_count, last_seen_micros FROM alert_fold WHERE tenant = a.tenant AND alert_id = a.id) f ON true"
        ));
        assert!(sql.contains("ORDER BY alerts.created DESC, alerts.id DESC LIMIT"));
        assert!(sql.ends_with("ORDER BY a.created DESC, a.id DESC"));
        assert!(!sql.contains("key_digest"));
    }
    assert!(FOLD_GET_SQL.contains("WHERE tenant = $1 AND alert_id = $2::text"));
    assert_eq!((FOLD_COUNT_COLUMN, FOLD_SEEN_COLUMN), (ALERT_COLUMNS, ALERT_COLUMNS + 1));
    Ok(())
}


fn with_fold(count: &str, seen: &str) -> Vec<String> {
    let mut row = good_row();
    row.truncate(FOLD_COUNT_COLUMN);
    row.push(count.to_owned());
    row.push(seen.to_owned());
    row.extend([String::new(), String::new()]);
    row
}


#[tokio::test]
async fn a_list_row_with_a_fold_gives_a_fold_and_one_without_gives_none() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let page = Page { after: None, size: 1 };
    lock(&db.forced).push_back(Forced::Rows(vec![with_fold(HITS, SEEN)]));
    let folded = list_alerts(&exec, &scope, &page).await?;
    let id = folded.alerts.first().ok_or("empty")?.id.clone();
    assert_eq!(
        folded.folds.get(&id),
        Some(&Fold {
            hit_count: HIT_NUMBER,
            last_seen_micros: SEEN_NUMBER
        })
    );
    lock(&db.forced).push_back(Forced::Rows(vec![good_row()]));
    assert!(list_alerts(&exec, &scope, &page).await?.folds.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_fold_of_the_extra_row_fetched_for_the_cursor_is_dropped() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let mut extra = with_fold(HITS, SEEN);
    extra.splice(0..1, ["f".repeat(ID_LENGTH)]);
    lock(&db.forced).push_back(Forced::Rows(vec![good_row(), extra]));
    let page = list_alerts(&exec, &scope, &Page { after: None, size: 1 }).await?;
    assert!(page.next.is_some());
    assert!(page.folds.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_count_or_time_outside_the_bigint_or_unreadable_is_a_typed_error() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let page = Page { after: None, size: 1 };
    let cases = [
        (TOO_BIG, SEEN, FOLD_COUNT_COLUMN),
        (HITS, TOO_BIG, FOLD_SEEN_COLUMN),
        ("-1", SEEN, FOLD_COUNT_COLUMN),
        (HITS, "-1", FOLD_SEEN_COLUMN),
        ("many", SEEN, FOLD_COUNT_COLUMN),
        (HITS, "", FOLD_SEEN_COLUMN),
    ];
    for (count, seen, column) in cases {
        lock(&db.forced).push_back(Forced::Rows(vec![with_fold(count, seen)]));
        let error = list_alerts(&exec, &scope, &page).await.err().ok_or("accepted")?;
        assert!(
            matches!(error, StoreError::BadRow { column: found } | StoreError::BadNumber { column: found, .. } if found == column),
            "{error:?}"
        );
    }
    lock(&db.forced).push_back(Forced::Rows(vec![damaged(FOLD_COUNT_COLUMN - 1, "x")
        .into_iter()
        .take(FOLD_COUNT_COLUMN)
        .collect()]));
    assert!(list_alerts(&exec, &scope, &page).await.is_err());
    Ok(())
}


#[tokio::test]
async fn the_detail_reads_the_fold_by_the_alert_id_under_the_scope() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let id = good_row().first().cloned().ok_or("no id")?;
    lock(&db.forced).push_back(Forced::Rows(vec![good_row()]));
    lock(&db.forced).push_back(Forced::Rows(Vec::new()));
    lock(&db.forced).push_back(Forced::Rows(vec![vec![HITS.to_owned(), SEEN.to_owned()]]));
    let detail = get_detail(&exec, &scope, &id).await?.ok_or("none")?;
    assert_eq!(
        detail.fold,
        Some(Fold {
            hit_count: HIT_NUMBER,
            last_seen_micros: SEEN_NUMBER
        })
    );
    assert!(lock(&db.statements).iter().any(|(tenant, sql)| tenant == "acme" && *sql == GET_SQL));
    lock(&db.forced).push_back(Forced::Rows(Vec::new()));
    assert_eq!(get_fold(&exec, &scope, &id).await?, None);
    assert!(matches!(get_fold(&exec, &scope, "bad id").await, Err(StoreError::BadId)));
    lock(&db.forced).push_back(Forced::Rows(vec![vec![TOO_BIG.to_owned(), SEEN.to_owned()]]));
    assert!(matches!(get_fold(&exec, &scope, &id).await, Err(StoreError::BadRow { column: 0 })));
    Ok(())
}


#[tokio::test]
async fn the_largest_bigint_count_and_time_are_still_accepted() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let page = Page { after: None, size: 1 };
    lock(&db.forced).push_back(Forced::Rows(vec![with_fold(BIGGEST, SEEN)]));
    let count = list_alerts(&exec, &scope, &page).await?;
    assert_eq!(count.folds.values().map(|fold| fold.hit_count).collect::<Vec<u64>>(), [MAX_BIGINT]);
    lock(&db.forced).push_back(Forced::Rows(vec![with_fold(HITS, BIGGEST)]));
    let seen = list_alerts(&exec, &scope, &page).await?;
    assert_eq!(seen.folds.values().map(|fold| fold.last_seen_micros).collect::<Vec<u64>>(), [MAX_BIGINT]);
    Ok(())
}
