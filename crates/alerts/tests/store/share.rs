use crate::memory::Db;
use crate::types::TestResult;
use crate::{alert, executor, sent};
use alerts::error::StoreError;
use alerts::id::alert_id;
use alerts::model::AttributedAlert;
use alerts::store::{
    cap_alert_id, check_alert, insert_alerts, insert_attributed, share_alert_id, ALERT_CAP_WINDOW_SECONDS, CAP_RULE_ID, MAX_AGENT_ID_BYTES,
    MAX_EVENT_ID_CHARS, MAX_NEW_ALERTS_PER_RULE_WINDOW, MAX_RULE_ID_CHARS, MAX_SENT_PER_AGENT_WINDOW, MAX_STORED_PER_AGENT_WINDOW, MAX_TITLE_CHARS,
    MIGRATIONS, SHARE_RULE_ID,
};
use core_pg::migrate::check_embedded;
use core_pg::scope::tenant_scope;


/// Computed by `alerts_alert_id` on PostgreSQL 16 for tenant `acme`, rule `cert.expiry`, agent `pc01`, limit 200.
const SHARE_ID_VECTOR: &str = "1707a7cbeaced05fd54ee3a4ec71eb5f04584f051bb9c836afc5d9b54cbd68fc";


const WINDOW: u64 = 1_700_000_000_000_000;


const STORED: u64 = 1_000;


const SENT: u64 = 200;


const PLAN_INDEX: usize = 7;


const AGENT_INDEX: usize = 9;


const SHARE_INDEX: usize = 10;


const CAP_FUNCTION: &str = "CREATE OR REPLACE FUNCTION alerts_cap_enforce()";


const INSERT_FUNCTION: &str = "CREATE OR REPLACE FUNCTION alerts_insert_deduped(";


const BLOCK_START: &str = "    IF NEW.agent_id IS NOT NULL THEN\n";


const BLOCK_END: &str = "        IF kept THEN\n            RETURN NEW;\n        END IF;\n        RETURN NULL;\n    END IF;\n";


const PAGE_ONLY: &str = ": next ones on the page only";


const NOT_STORED: &str = ": next ones not stored";


const TABLE: &str = "CREATE TABLE alert_agent_budget (
    tenant text NOT NULL,
    agent_id text NOT NULL,
    rule_id text NOT NULL,
    window_start bigint NOT NULL,
    admitted bigint NOT NULL,
    refused bigint NOT NULL,
    PRIMARY KEY (tenant, agent_id, rule_id)
);

";


/// What the insert gained: a row whose share is past the sent limit is not queued.
const QUEUED: &str = "            SELECT b.admitted INTO agent_admitted FROM alert_agent_budget AS b
                WHERE b.tenant = p_tenant AND b.agent_id = item.doc ->> 'agent_id' AND b.rule_id = item_rule;
            IF agent_admitted IS NULL OR agent_admitted <= agent_sent THEN
                INSERT INTO alert_outbox (tenant, id) VALUES (p_tenant, written_id);
            END IF;
";


fn sql(index: usize) -> Result<&'static str, Box<dyn std::error::Error>> {
    Ok(MIGRATIONS.get(index).ok_or("no migration")?.sql)
}


/// The table, the trigger function and the insert function of the migration.
fn parts() -> Result<(&'static str, &'static str, &'static str), Box<dyn std::error::Error>> {
    let (table, functions) = sql(SHARE_INDEX)?.split_once(CAP_FUNCTION).ok_or("no trigger function")?;
    let (trigger, insert) = functions.split_once(INSERT_FUNCTION).ok_or("no insert function")?;
    Ok((table, trigger, insert))
}


fn block() -> Result<&'static str, Box<dyn std::error::Error>> {
    let (_before, rest) = parts()?.1.split_once(BLOCK_START).ok_or("no share")?;
    Ok(rest.split_once(BLOCK_END).ok_or("no end of the share")?.0)
}


#[test]
fn the_share_alert_id_is_the_one_the_database_gives_and_depends_on_every_part() -> TestResult {
    let id = share_alert_id("acme", "cert.expiry", "pc01", WINDOW, SENT);
    assert_eq!(id, SHARE_ID_VECTOR);
    assert_eq!(
        id,
        alert_id("acme", SHARE_RULE_ID, &["cert.expiry".to_owned(), format!("pc01:{WINDOW}:{SENT}")])
    );
    [
        share_alert_id("globex", "cert.expiry", "pc01", WINDOW, SENT),
        share_alert_id("acme", "other", "pc01", WINDOW, SENT),
        share_alert_id("acme", "cert.expiry", "PC01", WINDOW, SENT),
        share_alert_id("acme", "cert.expiry", "pc01", WINDOW + 1, SENT),
        share_alert_id("acme", "cert.expiry", "pc01", WINDOW, STORED),
        cap_alert_id("acme", "cert.expiry", WINDOW),
    ]
    .iter()
    .for_each(|other| assert_ne!(*other, id));
    assert_ne!(
        share_alert_id("acme", "whoami-run-seen", "tmp-process-seen", WINDOW, SENT),
        share_alert_id("acme", "tmp-process-seen", "whoami-run-seen", WINDOW, SENT)
    );
    Ok(())
}


#[tokio::test]
async fn a_producer_cannot_announce_a_share_and_nothing_is_sent() -> TestResult {
    let db = Db::default();
    let exec = executor(&db);
    let scope = tenant_scope("acme")?;
    let honest = alert("acme", "r1", &["e1"], 1);
    let forged = alert("acme", SHARE_RULE_ID, &["e1"], 1);
    assert_ne!(SHARE_RULE_ID, CAP_RULE_ID);
    assert!(matches!(check_alert(&scope, &forged), Err(StoreError::ReservedRule)));
    let plain = insert_alerts(&exec, &scope, &[honest, forged.clone()]).await;
    assert!(matches!(plain, Err(StoreError::ReservedRule)));
    let attributed = AttributedAlert {
        alert: forged,
        dedupe: None,
        agent_id: Some("pc01".to_owned()),
    };
    assert!(matches!(
        insert_attributed(&exec, &scope, &[attributed]).await,
        Err(StoreError::ReservedRule)
    ));
    assert_eq!(sent(&db), 0);
    Ok(())
}


#[test]
fn the_share_migration_holds_each_rust_constant() -> TestResult {
    check_embedded(&MIGRATIONS)?;
    assert_eq!(MIGRATIONS.get(SHARE_INDEX).map(|entry| entry.version), Some("011_alert_agent_share"));
    assert_eq!((MAX_STORED_PER_AGENT_WINDOW, MAX_SENT_PER_AGENT_WINDOW), (STORED, SENT));
    let (table, trigger, insert) = parts()?;
    assert_eq!(table, TABLE);
    let sent_line = format!("agent_sent CONSTANT bigint := {MAX_SENT_PER_AGENT_WINDOW};");
    [
        format!("cap CONSTANT bigint := {MAX_NEW_ALERTS_PER_RULE_WINDOW};"),
        format!("window_seconds CONSTANT bigint := {ALERT_CAP_WINDOW_SECONDS};"),
        format!("cap_rule CONSTANT text := '{CAP_RULE_ID}';"),
        format!("agent_stored CONSTANT bigint := {MAX_STORED_PER_AGENT_WINDOW};"),
        format!("share_rule CONSTANT text := '{SHARE_RULE_ID}';"),
        sent_line.clone(),
    ]
    .iter()
    .for_each(|line| assert_eq!(trigger.matches(line.as_str()).count(), 1, "{line}"));
    assert_eq!(insert.matches(sent_line.as_str()).count(), 1);
    [trigger, insert].iter().for_each(|function| {
        [
            "SET search_path = pg_catalog, public, pg_temp\n",
            "SET enable_seqscan = off\n",
            "SET enable_bitmapscan = off\n",
            "SET jit = off\n",
            "SET plan_cache_mode = force_generic_plan\n",
        ]
        .iter()
        .for_each(|line| assert_eq!(function.matches(line).count(), 1, "{line}"));
    });
    Ok(())
}


#[test]
fn a_row_without_an_agent_meets_the_trigger_of_before_word_for_word() -> TestResult {
    let (_table, trigger, _insert) = parts()?;
    let (before, rest) = trigger.split_once(BLOCK_START).ok_or("no share")?;
    let (_share, after) = rest.split_once(BLOCK_END).ok_or("no end of the share")?;
    assert!(before.ends_with("computed_start := now_micros / (window_seconds * 1000000) * (window_seconds * 1000000);\n"));
    let restored = format!("{CAP_FUNCTION}{before}{after}")
        .replacen(
            &format!("    agent_stored CONSTANT bigint := {STORED};\n    agent_sent CONSTANT bigint := {SENT};\n    share_rule CONSTANT text := '{SHARE_RULE_ID}';\n"),
            "",
            1,
        )
        .replacen("    kept boolean;\n    reached bigint;\n    share_severity text;\n", "", 1)
        .replacen("NEW.rule_id IN (cap_rule, share_rule) THEN", "NEW.rule_id = cap_rule THEN", 1);
    assert_eq!(restored.trim_end(), sql(PLAN_INDEX)?.trim_end());
    Ok(())
}


#[test]
fn the_insert_only_gains_the_choice_of_what_is_queued() -> TestResult {
    let (_table, _trigger, insert) = parts()?;
    let published = sql(AGENT_INDEX)?;
    let function = published
        .find(INSERT_FUNCTION)
        .and_then(|start| published.get(start..))
        .ok_or("no function in 010")?;
    let restored = format!("{INSERT_FUNCTION}{insert}")
        .replacen(&format!("    agent_sent CONSTANT bigint := {SENT};\n    agent_admitted bigint;\n"), "", 1)
        .replacen(
            QUEUED,
            "            INSERT INTO alert_outbox (tenant, id) VALUES (p_tenant, written_id);\n",
            1,
        );
    assert_eq!(restored, function);
    Ok(())
}


#[test]
fn the_share_is_counted_for_the_tenant_the_agent_and_the_rule_under_both_limits() -> TestResult {
    let share = block()?;
    [
        "FROM alert_agent_budget WHERE tenant = NEW.tenant AND agent_id = NEW.agent_id AND rule_id = NEW.rule_id;",
        "IF budget_start IS NULL OR budget_start < computed_start THEN",
        "kept := budget_admitted < agent_stored;",
        "IF budget_admitted = agent_sent + 1 THEN\n                reached := agent_sent;",
        "IF budget_refused = 1 THEN\n                reached := agent_stored;",
        "ON CONFLICT (tenant, agent_id, rule_id) DO UPDATE",
        "INSERT INTO alert_outbox (tenant, id) VALUES (NEW.tenant, cap_id);",
    ]
    .iter()
    .for_each(|line| assert_eq!(share.matches(line).count(), 1, "{line}"));
    assert!(!share.contains("alert_rule_budget") && !share.contains("DELETE"));
    Ok(())
}


#[test]
fn the_first_announcement_of_an_agent_in_the_hour_is_high_and_the_next_ones_medium() -> TestResult {
    let share = block()?;
    let severity = "share_severity := 'high';
            IF reached = agent_stored OR EXISTS (
                SELECT 1 FROM alert_agent_budget
                WHERE tenant = NEW.tenant AND agent_id = NEW.agent_id AND rule_id <> NEW.rule_id
                    AND window_start = budget_start AND admitted > agent_sent
            ) THEN
                share_severity := 'medium';
            END IF;";
    assert_eq!(share.matches(severity).count(), 1);
    let event = "concat_ws(':', NEW.agent_id, budget_start, reached)";
    assert!(share.contains(&format!("alerts_alert_id(NEW.tenant, share_rule, ARRAY[NEW.rule_id, {event}])")));
    assert!(share.contains(&format!("jsonb_build_array(NEW.rule_id, {event})")));
    Ok(())
}


#[test]
fn the_longest_announcement_stays_inside_the_bounds_of_an_alert() -> TestResult {
    let share = block()?;
    assert!(share.contains("'Machine ' || NEW.agent_id || ' reached ' || reached || ' alerts of rule ' || NEW.rule_id\n"));
    assert!(share.contains(&format!("CASE reached WHEN agent_sent THEN '{PAGE_ONLY}' ELSE '{NOT_STORED}' END")));
    let agent = "a".repeat(MAX_AGENT_ID_BYTES);
    let rule = "r".repeat(MAX_RULE_ID_CHARS);
    [(SENT, PAGE_ONLY), (STORED, NOT_STORED)].iter().for_each(|(limit, next)| {
        assert!(format!("Machine {agent} reached {limit} alerts of rule {rule}{next}").len() <= MAX_TITLE_CHARS);
        assert!(format!("{agent}:{}:{limit}", i64::MAX).len() <= MAX_EVENT_ID_CHARS);
    });
    Ok(())
}
