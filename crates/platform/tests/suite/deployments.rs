use crate::commands_site::{capture, logged};
use crate::deployments_site::{
    advance_body, code_of, confirm, digest_now, example_with, held, locked, log_of, parsed, send, set_file, set_roles, site, used, user_of, ADVANCE,
    ANALYST, DEPLOYER, EXAMPLE, NAME, NOW, OTHER_DEPLOYER, READER, REFRESH, REQUEST, SECOND_REQUEST,
};
use crate::types::TestResult;
use core_auth::rbac::ROLE_ADMINISTRATOR;
use core_pg::migrate::Migration;
use core_pg::scope::tenant_scope;
use patch_rollout::types::{DeviceStatus, FailureReason};
use platform::commands::POOL_FULL;
use platform::deployments::{
    detail_flow, detail_of, failures_of, hold_of, list_flow, name_of, stop_of_counts, store_refusal, summary_of, INTERNAL, MAX_RUN_ROWS_PER_TENANT,
    MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT, STORED_VALUE, UNAVAILABLE,
};
use platform::deployments_store::{
    decode_count, decode_run, mark_failed, mark_issued, order_params, read_run, reason_of, start_run, status_of, OrderNumbers, RunKey, RunState,
    Start, StartCaps, StateCount, CLOSED_SQL, COUNTS_SQL, FAILED_SQL, INTERRUPT_SQL, ISSUED_SQL, LATE_FAILED_SQL, LATE_SQL, MAX_RUN_ROWS, MIGRATIONS,
    OLDER_SQL, OPEN_SQL, OUTCOME_FAILED_SQL, RUN_SQL, START_SQL, SUCCEEDED_SQL, UNCONFIRMED_SQL,
};
use remote_shell::error::StoreError;
use remote_shell::store_model::Cell;
use serde_json::json;
use time::OffsetDateTime;


const LIST: &str = "/deployments";


const DETAIL: &str = "/deployments/nginx-security";


const STATUS_OK: u16 = 200;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAUTHORIZED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const DIGEST_CHARS: usize = 64;


const PREFIX_CHARS: usize = 12;


const SETTLE_SECONDS: u32 = 30;


const SOAK_SECONDS: u32 = 3_600;


const TWO: u64 = 2;


const THREE: u64 = 3;


const MANY: u64 = 9;


const LOOSE_LIMIT: usize = 5;


const ABSENT_WAVE: usize = 9;


const SEQUENCE: u64 = 7;


const FILE_DEVICES: usize = 1_024;


const TENANT_ROWS: i64 = 100_000;


/// Far below the 900 sensitive orders one agent may hold for every kind.
const AGENT_ORDERS: i64 = 32;


const STORED_COUNT: i64 = 3;


fn text(value: &str) -> Cell {
    Cell::Text(value.to_owned())
}


#[tokio::test]
async fn the_list_gives_the_devices_by_state_with_one_statement_per_deployment() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![
        held("pilot-1", "succeeded", None, &digest),
        held("pilot-2", "failed", Some("install_failed"), &digest),
        held("srv-1", "failed", Some("no_key"), &digest),
        held("srv-1", "issued", None, &"0".repeat(DIGEST_CHARS)),
    ];
    let (status, body) = send(&site, "GET", LIST, Some(READER), "").await?;
    assert_eq!(status, STATUS_OK);
    let other = digest_now(&site, "7zip")?;
    assert_eq!(
        body,
        json!({"deployments": [
            {"name": NAME, "digest": digest.get(..PREFIX_CHARS), "counts": {"failed": TWO, "not_issued": TWO, "succeeded": 1}, "stopped": "too_many_failures"},
            {"name": "7zip", "digest": other.get(..PREFIX_CHARS), "counts": {"not_issued": 1}, "stopped": null},
        ]})
    );
    assert_eq!(log_of(&site), ["counts", "counts"]);
    assert_eq!(*locked(&site.world.file_reads), 1);
    Ok(())
}


#[tokio::test]
async fn the_detail_gives_every_value_of_the_digest_and_each_device_state() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![
        held("pilot-1", "succeeded", None, &digest),
        held("pilot-2", "failed", Some("install_failed"), &digest),
        held("srv-1", "issuing", None, &digest),
        held("srv-2", "issued", None, &digest),
    ];
    let (status, body) = send(&site, "GET", DETAIL, Some(DEPLOYER), "").await?;
    assert_eq!(status, STATUS_OK);
    assert_eq!(
        body,
        json!({
            "name": NAME, "digest": digest, "manager": "apt", "package": "nginx", "version": "1.26.3-3+deb13u1", "service": "nginx.service",
            "settle_seconds": SETTLE_SECONDS, "stop_after_failures": 1, "stopped": "waiting_on_failure", "stopped_by": "pilot-2",
            "presence": "ok", "held_by": [],
            "waves": [
                {"soak_seconds": SOAK_SECONDS, "devices": [
                    {"device": "pilot-1", "state": "succeeded", "reason": null, "last_seen": null},
                    {"device": "pilot-2", "state": "failed", "reason": "install_failed", "last_seen": null}]},
                {"soak_seconds": 0, "devices": [
                    {"device": "srv-1", "state": "issuing", "reason": null, "last_seen": null},
                    {"device": "srv-2", "state": "issued", "reason": null, "last_seen": null},
                    {"device": "srv-3", "state": "not_issued", "reason": null, "last_seen": "2027-01-15T08:00:00Z"}]},
            ],
        })
    );
    assert_eq!(*locked(&site.world.file_reads), 1);
    Ok(())
}


#[tokio::test]
async fn both_reads_need_their_permission_no_query_a_file_and_its_tenant() -> TestResult {
    let site = site()?;
    for path in [LIST, DETAIL] {
        assert_eq!(send(&site, "GET", path, None, "").await?.0, STATUS_UNAUTHORIZED);
        assert_eq!(send(&site, "GET", path, Some(ANALYST), "").await?.0, STATUS_FORBIDDEN);
        let (status, body) = send(&site, "GET", &format!("{path}?tenant=other"), Some(READER), "").await?;
        assert_eq!((status, code_of(&body)), (STATUS_BAD_REQUEST, "bad_request"));
    }
    for (path, status, code) in [
        ("/deployments/absent", STATUS_NOT_FOUND, "deployment_not_found"),
        ("/deployments/A", STATUS_NOT_FOUND, "deployment_not_found"),
        ("/deployments/%2e%2e", STATUS_BAD_REQUEST, "bad_request"),
        ("/deployments/%FF", STATUS_BAD_REQUEST, "bad_request"),
    ] {
        let (answered, body) = send(&site, "GET", path, Some(READER), "").await?;
        assert_eq!((answered, code_of(&body)), (status, code), "{path}");
    }
    for (file, code) in [
        (None, "deployments_not_loaded"),
        (Some(example_with("tenant: acme", "tenant: other")?), "deployment_tenant_mismatch"),
    ] {
        set_file(&site, file);
        for path in [LIST, DETAIL] {
            let (status, body) = send(&site, "GET", path, Some(READER), "").await?;
            assert_eq!((status, code_of(&body)), (STATUS_UNAVAILABLE, code));
        }
    }
    assert!(log_of(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_row_too_many_a_foreign_device_and_a_bad_value_are_refused_by_name() -> TestResult {
    let site = site()?;
    let row = |device: &str, state: &str| vec![text(device), text(state), Cell::Null, Cell::Null, Cell::Int(NOW), Cell::Null, Cell::Null];
    locked(&site.world.answers).insert("run", vec![row("pilot-1", "issuing"); MAX_RUN_ROWS + 1]);
    let (over, body) = send(&site, "GET", DETAIL, Some(READER), "").await?;
    assert_eq!((over, code_of(&body)), (STATUS_UNAVAILABLE, "rows_over_bound"));
    for rows in [vec![row("stranger", "issuing")], vec![row("pilot-1", "done")], vec![Vec::new()]] {
        locked(&site.world.answers).insert("run", rows);
        let (status, refusal) = send(&site, "GET", DETAIL, Some(READER), "").await?;
        assert_eq!((status, code_of(&refusal)), (STATUS_ERROR, "stored_value"));
    }
    locked(&site.world.answers).insert("counts", vec![vec![text("failed"), text("Bad"), Cell::Int(1)]]);
    let (counts, refusal) = send(&site, "GET", LIST, Some(READER), "").await?;
    assert_eq!((counts, code_of(&refusal)), (STATUS_ERROR, "stored_value"));
    for (step, path) in [("run", DETAIL), ("counts", LIST)] {
        *locked(&site.world.failing) = Some(step);
        let (status, unavailable) = send(&site, "GET", path, Some(READER), "").await?;
        assert_eq!((status, code_of(&unavailable)), (STATUS_UNAVAILABLE, "deployments_unavailable"));
    }
    Ok(())
}


#[tokio::test]
async fn a_read_without_a_connection_is_a_429_and_a_tenant_no_scope_takes_is_internal() -> TestResult {
    let site = site()?;
    let mut backend = site.backend.clone();
    backend.read = std::sync::Arc::new(|| Box::pin(async { Err(StoreError::Lease(alerts::error::StoreError::Busy)) }));
    let state = std::sync::Arc::clone(&site.state);
    assert_eq!(list_flow(backend.clone(), "acme".to_owned(), None).await.err(), Some(POOL_FULL));
    let detail = detail_flow(
        backend.clone(),
        std::sync::Arc::clone(&state),
        "acme".to_owned(),
        Ok(NAME.to_owned()),
        None,
    )
    .await;
    assert_eq!(detail.err(), Some(POOL_FULL));
    let mut file = parsed(EXAMPLE)?;
    file.tenant = "no tenant".to_owned();
    set_file(&site, Some(file));
    assert_eq!(list_flow(backend.clone(), "no tenant".to_owned(), None).await.err(), Some(INTERNAL));
    let refused = detail_flow(backend, state, "no tenant".to_owned(), Ok(NAME.to_owned()), None).await;
    assert_eq!(refused.err(), Some(INTERNAL));
    Ok(())
}


#[tokio::test]
async fn the_built_in_administrator_reads_and_orders_only_with_his_own_passkey_and_the_other_roles_do_neither() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    for role in ["reader", "analyst", "responder", "auditor"] {
        set_roles(&site.state, &site.dir, DEPLOYER, &[role])?;
        for (method, path) in [("GET", LIST), ("GET", DETAIL), ("POST", ADVANCE), ("POST", REFRESH)] {
            assert_eq!(send(&site, method, path, Some(DEPLOYER), "").await?.0, STATUS_FORBIDDEN, "{role} {path}");
        }
    }
    set_roles(&site.state, &site.dir, DEPLOYER, &[ROLE_ADMINISTRATOR])?;
    for (method, path) in [("GET", LIST), ("GET", DETAIL), ("POST", REFRESH)] {
        assert_eq!(send(&site, method, path, Some(DEPLOYER), "").await?.0, STATUS_OK, "{path}");
    }
    let (absent, no_request) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((absent, code_of(&no_request)), (STATUS_NOT_FOUND, "request_not_available"));
    confirm(&site, REQUEST, OTHER_DEPLOYER, NAME, &digest)?;
    locked(&site.world.requests)
        .iter_mut()
        .for_each(|cells| cells.requester = user_of(DEPLOYER));
    let (unproved, no_passkey) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((unproved, code_of(&no_passkey)), (STATUS_FORBIDDEN, "mfa_missing"));
    assert!(locked(&site.world.actions).is_empty() && !used(&site, REQUEST));
    confirm(&site, SECOND_REQUEST, DEPLOYER, NAME, &digest)?;
    let (advanced, _body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, SECOND_REQUEST)).await?;
    assert_eq!(advanced, STATUS_OK);
    assert!(!locked(&site.world.actions).is_empty() && used(&site, SECOND_REQUEST));
    Ok(())
}


#[test]
fn a_stop_is_read_from_the_counts_an_immediate_reason_first() -> TestResult {
    let group = |state: &str, reason: Option<&str>, count: u64| StateCount {
        state: state.to_owned(),
        reason: reason.map(str::to_owned),
        count,
    };
    for (counts, limit, word) in [
        (vec![group("issued", None, MANY)], 0, None),
        (vec![group("failed", Some("x"), 1)], 1, None),
        (
            vec![group("failed", Some("x"), 1), group("failed", Some("y"), 1)],
            1,
            Some("too_many_failures"),
        ),
        (
            vec![group("failed", Some("x"), TWO), group("failed", Some("interrupted"), 1)],
            1,
            Some("interrupted"),
        ),
        (vec![group("failed", Some("interrupted_issue"), 1)], LOOSE_LIMIT, Some("interrupted")),
        (vec![group("failed", Some("outcome_conflict"), 1)], LOOSE_LIMIT, Some("interrupted")),
        (vec![group("failed", Some("rollback_failed"), 1)], LOOSE_LIMIT, Some("rollback_failed")),
        (
            vec![group("failed", Some("protected_package_lost"), 1)],
            LOOSE_LIMIT,
            Some("protected_package_lost"),
        ),
    ] {
        assert_eq!(stop_of_counts(&counts, limit), word);
    }
    let file = parsed(EXAMPLE)?;
    let entry = file.deployments.first().ok_or("no entry")?;
    let summary = summary_of(entry, &[group("failed", Some("x"), 1), group("failed", Some("y"), 1)]);
    assert_eq!(summary.counts.get("failed"), Some(&TWO));
    assert_eq!(summary.counts.get("not_issued"), Some(&THREE));
    Ok(())
}


#[test]
fn every_row_of_the_table_becomes_the_status_the_wave_decision_reads() -> TestResult {
    let at = OffsetDateTime::from_unix_timestamp(NOW)?;
    for (state, status) in [
        (
            RunState::Issuing { started_at: 1 },
            DeviceStatus::Issued {
                sequence: 0,
                issued_at: OffsetDateTime::UNIX_EPOCH,
            },
        ),
        (
            RunState::Issued {
                sequence: SEQUENCE,
                issued_at: at,
            },
            DeviceStatus::Issued {
                sequence: SEQUENCE,
                issued_at: at,
            },
        ),
        (RunState::Succeeded { at }, DeviceStatus::Succeeded { at }),
        (
            RunState::Failed {
                reason: "interrupted_issue".to_owned(),
            },
            DeviceStatus::Failed {
                reason: FailureReason::Interrupted,
            },
        ),
        (
            RunState::Failed { reason: "no_key".to_owned() },
            DeviceStatus::Failed {
                reason: FailureReason::Other,
            },
        ),
    ] {
        assert_eq!(status_of(&state), status);
    }
    assert_eq!(reason_of("rollback_failed"), FailureReason::RollbackFailed);
    Ok(())
}


#[test]
fn a_stored_value_outside_its_grammar_is_refused_by_column() -> TestResult {
    let row = |state: &str, reason: Cell, sequence: Cell, issued: Cell, finished: Cell| {
        vec![text("d"), text(state), reason, sequence, Cell::Int(1), issued, finished]
    };
    for (cells, field) in [
        (row("failed", text("Bad"), Cell::Null, Cell::Null, Cell::Null), "reason"),
        (row("failed", text(""), Cell::Null, Cell::Null, Cell::Null), "reason"),
        (row("failed", text("1x"), Cell::Null, Cell::Null, Cell::Null), "reason"),
        (row("failed", text("a b"), Cell::Null, Cell::Null, Cell::Null), "reason"),
        (row("issued", Cell::Null, Cell::Int(-1), Cell::Int(1), Cell::Null), "sequence"),
        (row("issued", Cell::Null, Cell::Int(1), Cell::Int(i64::MAX), Cell::Null), "issued_at"),
        (row("paused", Cell::Null, Cell::Null, Cell::Null, Cell::Null), "state"),
    ] {
        assert!(
            matches!(decode_run(&cells), Err(StoreError::StoredValue { field: named }) if named == field),
            "{field}"
        );
    }
    assert!(decode_run(&row("failed", text("a_1"), Cell::Null, Cell::Null, Cell::Null)).is_ok());
    assert!(matches!(decode_run(&Vec::new()), Err(StoreError::BadRow { .. })));
    assert!(decode_count(&vec![text("issued"), Cell::Null, Cell::Int(STORED_COUNT)]).is_ok_and(|group| group.count == THREE));
    assert!(decode_count(&vec![text("issued"), Cell::Null, Cell::Int(-STORED_COUNT)]).is_err());
    Ok(())
}


#[tokio::test]
async fn the_store_words_and_numbers_are_a_closed_list() -> TestResult {
    let site = site()?;
    let store = crate::deployments_site::store_of(&site.world);
    let key = RunKey {
        scope: tenant_scope("acme")?,
        deployment: NAME.to_owned(),
        digest: "a".repeat(DIGEST_CHARS),
    };
    let caps = StartCaps { rows: 1, device: 1 };
    for (word, expected) in [
        ("started", Some(Start::Started)),
        ("taken", Some(Start::Taken)),
        ("halted", Some(Start::Halted)),
        ("rows_full", Some(Start::RowsFull)),
        ("device_full", Some(Start::DeviceFull)),
        ("other", None),
    ] {
        locked(&site.world.answers).insert("start", vec![vec![text(word)]]);
        assert_eq!(start_run(&store, &key, "d", 1, caps, 0).await.ok(), expected);
    }
    locked(&site.world.answers).insert("start", Vec::new());
    assert!(matches!(start_run(&store, &key, "d", 1, caps, 0).await, Err(StoreError::BadRow { .. })));
    locked(&site.world.answers).insert("run", vec![vec![]; MAX_RUN_ROWS + 1]);
    assert_eq!(read_run(&store, &key).await?, None);
    let full = vec![vec![text("d"), text("issuing"), Cell::Null, Cell::Null, Cell::Int(NOW), Cell::Null, Cell::Null]; MAX_RUN_ROWS];
    locked(&site.world.answers).insert("run", full);
    assert_eq!(read_run(&store, &key).await?.map(|rows| rows.len()), Some(MAX_RUN_ROWS));
    let numbers = OrderNumbers {
        sequence: u64::MAX,
        issued_at: 1,
        expires_at: TWO,
    };
    assert!(matches!(order_params(&numbers), Err(StoreError::OutOfRange { field: "sequence" })));
    assert!(mark_issued(&store, &key, "d", &numbers).await.is_err());
    assert!(mark_failed(&store, &key, "d", "x", Some(&numbers)).await.is_err());
    assert!(!mark_failed(&store, &key, "d", "x", None).await?);
    Ok(())
}


#[test]
fn a_store_failure_has_one_refusal_and_its_text_is_logged_without_a_value() -> TestResult {
    let (_guard, buffer) = capture();
    assert_eq!(store_refusal(&StoreError::Lease(alerts::error::StoreError::Busy)), POOL_FULL);
    assert_eq!(store_refusal(&StoreError::BadRow { column: "state" }), STORED_VALUE);
    assert_eq!(store_refusal(&StoreError::StoredValue { field: "state" }), STORED_VALUE);
    assert_eq!(store_refusal(&StoreError::BadCursor), UNAVAILABLE);
    assert!(logged(&buffer).contains("deployment register refused"));
    Ok(())
}


#[test]
fn a_repeated_device_in_the_entry_is_an_internal_refusal_of_the_detail() -> TestResult {
    let mut file = parsed(EXAMPLE)?;
    let entry = file.deployments.first_mut().ok_or("no entry")?;
    let first = entry.waves.first_mut().ok_or("no wave")?;
    first.devices.push("srv-1".to_owned());
    assert_eq!(detail_of(entry, &[], crate::deployments_site::fixed_clock(), None).err(), Some(INTERNAL));
    assert!(failures_of(&entry.waves, &[]).is_empty());
    assert_eq!(hold_of(entry, &patch_rollout::types::Decision::Waiting { wave: ABSENT_WAVE }, &[]), None);
    assert!(name_of(Ok(axum::extract::Path(String::new()))).is_err());
    Ok(())
}


/// Every statement is pinned whole: the double answers by text, a real PostgreSQL proves them in `tests/live-deployments.sh`.
#[test]
fn every_statement_names_the_tenant_first_and_rides_the_primary_key() -> TestResult {
    let prefix = "WHERE tenant = $1 AND deployment = $2 AND digest = $3";
    assert_eq!(
        RUN_SQL,
        format!(
            "SELECT device, state, reason, sequence, started_at, issued_at, finished_at FROM deployment_runs {prefix} ORDER BY device LIMIT 1025"
        )
    );
    assert_eq!(MAX_RUN_ROWS, FILE_DEVICES);
    assert_eq!(
        COUNTS_SQL,
        format!("SELECT state, reason, count(*) FROM deployment_runs {prefix} GROUP BY state, reason ORDER BY state, reason")
    );
    assert_eq!(
        START_SQL,
        "SELECT out_status FROM deployment_run_start($1, $2, $3, $4, $5, $6, $7, $8, $9)"
    );
    assert_eq!(
        ISSUED_SQL,
        format!("UPDATE deployment_runs SET state = 'issued', sequence = $5, issued_at = $6, expires_at = $7 {prefix} AND device = $4 AND state = 'issuing' RETURNING device")
    );
    assert_eq!(
        FAILED_SQL,
        format!("UPDATE deployment_runs SET state = 'failed', reason = $5 {prefix} AND device = $4 AND state = 'issuing' RETURNING device")
    );
    assert_eq!(
        UNCONFIRMED_SQL,
        format!("UPDATE deployment_runs SET state = 'failed', reason = $5, sequence = $6, issued_at = $7, expires_at = $8 {prefix} AND device = $4 AND state = 'issuing' RETURNING device")
    );
    assert_eq!(
        INTERRUPT_SQL,
        format!("UPDATE deployment_runs SET state = 'failed', reason = 'interrupted_issue' {prefix} AND state = 'issuing' AND started_at < $4 RETURNING device")
    );
    let columns = "SELECT deployment, digest, device, state, sequence, issued_at, expires_at, started_at FROM deployment_runs";
    let shown = "(state = 'failed' AND reason IN ('publish_unconfirmed', 'interrupted_issue'))";
    assert_eq!(
        OPEN_SQL,
        format!("{columns} {prefix} AND finished_at IS NULL AND (state = 'issued' OR {shown}) ORDER BY device LIMIT 1024")
    );
    assert_eq!(
        OLDER_SQL,
        format!(
            "{columns} WHERE (tenant || '') = $1 AND finished_at IS NULL AND (device IN (SELECT unnest(string_to_array($4, ',')))) IS TRUE AND (deployment, digest) <> ($2, $3) \
             AND (state IN ('issuing', 'issued') OR {shown}) AND coalesce(expires_at, started_at + $5) < $6 \
             ORDER BY coalesce(expires_at, started_at + $5), device, deployment, digest LIMIT 32"
        )
    );
    let waits = "AND device = $4 AND sequence = $5 AND (state = 'issued' OR (state = 'failed' AND reason = 'publish_unconfirmed' AND finished_at IS NULL)) RETURNING device";
    assert_eq!(
        SUCCEEDED_SQL,
        format!("UPDATE deployment_runs SET state = 'succeeded', reason = NULL, finished_at = $6 {prefix} {waits}")
    );
    assert_eq!(
        OUTCOME_FAILED_SQL,
        format!("UPDATE deployment_runs SET state = 'failed', reason = $7, finished_at = $6 {prefix} {waits}")
    );
    let silent = "state = 'failed' AND reason IN ('no_outcome', 'publish_unconfirmed') AND finished_at IS NOT NULL";
    assert_eq!(LATE_SQL, format!("{columns} {prefix} AND {silent} ORDER BY device LIMIT 1024"));
    assert_eq!(
        LATE_FAILED_SQL,
        format!("UPDATE deployment_runs SET reason = $7, finished_at = $6 {prefix} AND device = $4 AND sequence = $5 AND {silent} RETURNING device")
    );
    assert_eq!(
        CLOSED_SQL,
        format!(
            "UPDATE deployment_runs SET state = 'failed', reason = coalesce(reason, 'interrupted_issue'), finished_at = $5 {prefix} AND device = $4 \
             AND finished_at IS NULL AND (state = 'issuing' OR {shown}) RETURNING device"
        )
    );
    Ok(())
}


/// The two locks are 64-bit text keys, taken before the counts; the insert never replaces a row.
#[test]
fn the_store_function_locks_then_counts_then_inserts() -> TestResult {
    let [Migration { sql: table, version }, Migration {
        sql,
        version: second_version,
    }] = MIGRATIONS;
    assert_eq!((version, second_version), ("deployments_0001", "deployments_0002"));
    assert!(
        sql.starts_with("DROP FUNCTION deployment_run_start(text, text, text, text, bigint, bigint, bigint);\nCREATE FUNCTION deployment_run_start(")
    );
    let order: Vec<usize> = [
        "pg_advisory_xact_lock(hashtextextended('deployments/rows/' || p_tenant, 0::bigint))",
        "IF EXISTS (SELECT 1 FROM deployment_runs r WHERE r.tenant = p_tenant AND r.deployment = p_deployment AND r.digest = p_digest AND r.device = p_device) THEN\n        out_status := 'taken'",
        "ELSIF (SELECT count(*) > p_allowed_failures OR coalesce(bool_or(r.reason = ANY (string_to_array(p_stop_words, ','))), false)\n        FROM deployment_runs r WHERE r.tenant = p_tenant AND r.deployment = p_deployment AND r.digest = p_digest AND r.state = 'failed') THEN\n        out_status := 'halted'",
        "WHERE r.tenant = p_tenant LIMIT p_max_rows) held) >= p_max_rows",
        "WHERE (r.tenant || '') = p_tenant AND r.device = p_device AND r.finished_at IS NULL",
        "AND (r.state <> 'failed' OR r.sequence IS NOT NULL OR r.reason = 'interrupted_issue') LIMIT p_max_device\n    ) held) >= p_max_device THEN\n        out_status := 'device_full'",
        "INSERT INTO deployment_runs",
        "ON CONFLICT (tenant, deployment, digest, device) DO NOTHING",
    ]
    .iter()
    .map(|part| sql.find(part).ok_or_else(|| format!("missing: {part}")))
    .collect::<Result<_, _>>()?;
    assert!(order.is_sorted(), "{order:?}");
    assert!(table.contains("PRIMARY KEY (tenant, deployment, digest, device)") && !sql.contains("unnest"));
    assert_eq!(MAX_RUN_ROWS_PER_TENANT, TENANT_ROWS);
    assert_eq!(MAX_UNCONFIRMED_DEPLOYMENTS_PER_AGENT, AGENT_ORDERS);
    Ok(())
}
