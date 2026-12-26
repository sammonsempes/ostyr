use crate::types::TestResult;
use alerts::store::MIGRATIONS;
use core_pg::migrate::check_embedded;


const FEED_INDEX: usize = 5;


const EXPIRY_INDEX: usize = 11;


const TRIGGER: &str = "\nCREATE TRIGGER alerts_playbook_outbox";


const PLAN_LINES: &str = "SET enable_seqscan = off
SET enable_bitmapscan = off
SET jit = off
SET plan_cache_mode = force_generic_plan
";


/// The two oldest lines are taken and locked first, their age is read after: a young head costs two rows, never a walk.
const REMOVAL: &str = "    WITH head AS MATERIALIZED (
        SELECT ctid AS place, queued_at FROM playbook_outbox
            WHERE tenant = NEW.tenant ORDER BY seq LIMIT 2 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM playbook_outbox AS o USING head
        WHERE o.ctid = head.place AND head.queued_at <= now() - interval '604800 seconds' - interval '1 second';
";


#[test]
fn the_expiry_migration_adds_the_removal_and_the_plan_and_nothing_else() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    let expiry = MIGRATIONS.get(EXPIRY_INDEX).ok_or("no expiry migration")?;
    assert_eq!(expiry.version, "012_playbook_outbox_expiry");
    assert_eq!((expiry.sql.matches(PLAN_LINES).count(), expiry.sql.matches(REMOVAL).count()), (1, 1));
    let feed = MIGRATIONS.get(FEED_INDEX).ok_or("no feed migration")?.sql;
    let start = feed.find("CREATE FUNCTION playbook_outbox_enqueue()").ok_or("no function")?;
    let end = feed.find(TRIGGER).ok_or("no trigger")?;
    let restored = expiry
        .sql
        .replacen("CREATE OR REPLACE FUNCTION", "CREATE FUNCTION", 1)
        .replacen(PLAN_LINES, "", 1)
        .replacen(REMOVAL, "", 1);
    assert_eq!(restored, feed.get(start..end).ok_or("bad cut")?);
    Ok(())
}
