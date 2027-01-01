use siem_schema::column::{Column, ColumnType};
use siem_schema::create::render_create_table;
use siem_schema::error::SchemaError;
use siem_schema::identifier::{quote_identifier, validate_identifier, MAX_IDENTIFIER_BYTES};
use siem_schema::migrate::{render_migration, render_modify_ttl, render_ttl_migration};
use siem_schema::schema::default_columns;
use siem_schema::ttl::{render_base, render_ttl, TierRetention, TtlSettings, INGESTED_CEILING, INGESTED_FLOOR, MAX_RETENTION_DAYS, MAX_TIERS};


const HOSTILE_BYTES: usize = 10_000;


const COMMAND_COLUMN_COUNT: usize = 5;


const SOFTWARE_COLUMN_COUNT: usize = 14;


const SURICATA_COLUMN_COUNT: usize = 14;


const EXEC_CONTAINER_COLUMN_COUNT: usize = 21;


const MAX_ERROR_BYTES: usize = 200;


const DEFAULT_DAYS: u32 = 30;


const OLD_COLUMN_COUNT: usize = 41;


const PRE_PROBE_COLUMN_COUNT: usize = 43;


const CODE_ADDS: &str = "ADD COLUMN `event.code` LowCardinality(String), ADD COLUMN `event.provider` LowCardinality(String)";


const AGENT_FIELDS: [(&str, &str); 128] = [
    ("agent.fim.type", "LowCardinality(String)"),
    ("agent.fim.path", "String"),
    ("agent.fim.process", "String"),
    ("agent.fim.name_match", "UInt64"),
    ("agent.fim.mount_ambiguous", "UInt64"),
    ("agent.fim.foreign_mount_ns", "UInt64"),
    ("agent.fim.dentry_path", "String"),
    ("agent.fim.existing", "String"),
    ("agent.fim.created", "String"),
    ("agent.fim.honeytoken", "UInt64"),
    ("agent.fim.created_dentry", "String"),
    ("agent.fim.source", "String"),
    ("agent.fim.target", "String"),
    ("agent.fim.source_dentry", "String"),
    ("agent.fim.target_dentry", "String"),
    ("agent.fim.policy", "String"),
    ("agent.fim.function", "String"),
    ("agent.fim.bytes", "UInt64"),
    ("agent.capabilities.mode", "LowCardinality(String)"),
    ("agent.capabilities.missing", "Array(LowCardinality(String))"),
    ("agent.capabilities.kernel", "LowCardinality(String)"),
    ("agent.capabilities.btf", "UInt64"),
    ("agent.capabilities.kprobe_override", "LowCardinality(String)"),
    ("agent.capabilities.bpf_lsm_config", "LowCardinality(String)"),
    ("agent.capabilities.bpf_lsm_active", "LowCardinality(String)"),
    ("agent.capabilities.measured_at", "UInt64"),
    ("agent.sensor.name", "LowCardinality(String)"),
    ("agent.sensor.state", "LowCardinality(String)"),
    ("agent.sensor.reason", "String"),
    ("agent.sensor.previous", "LowCardinality(String)"),
    ("agent.sensor.since", "UInt64"),
    ("agent.sensor.suppressed", "UInt64"),
    ("package.name", "String"),
    ("package.architecture", "LowCardinality(String)"),
    ("package.version", "String"),
    ("ostyr.update.run_id", "UInt64"),
    ("ostyr.update.candidate_version", "String"),
    ("ostyr.update.security", "UInt64"),
    ("ostyr.update.origin", "String"),
    ("ostyr.update.advisory", "String"),
    ("ostyr.update.severity", "LowCardinality(String)"),
    ("ostyr.update.count", "UInt64"),
    ("ostyr.update.outcome", "LowCardinality(String)"),
    ("ostyr.update.exit_code", "Int32"),
    ("ostyr.update.truncated", "UInt64"),
    ("ostyr.update.counter_reset", "UInt64"),
    ("ostyr.update.lists_age_seconds", "UInt64"),
    ("ostyr.update.skipped.malformed", "UInt64"),
    ("ostyr.update.skipped.control_characters", "UInt64"),
    ("ostyr.update.skipped.line_too_long", "UInt64"),
    ("ostyr.update.skipped.unparsable_version", "UInt64"),
    ("ostyr.update.skipped.event_too_long", "UInt64"),
    ("ostyr.package.run_id", "UInt64"),
    ("ostyr.package.count", "UInt64"),
    ("ostyr.package.source_name", "String"),
    ("ostyr.package.source_version", "String"),
    ("ostyr.package.outcome", "LowCardinality(String)"),
    ("ostyr.package.exit_code", "Int32"),
    ("ostyr.package.truncated", "UInt64"),
    ("ostyr.package.counter_reset", "UInt64"),
    ("ostyr.package.skipped.line_too_long", "UInt64"),
    ("ostyr.package.skipped.malformed", "UInt64"),
    ("ostyr.package.skipped.bad_name", "UInt64"),
    ("ostyr.package.skipped.unparsable_version", "UInt64"),
    ("ostyr.package.skipped.no_source", "UInt64"),
    ("ostyr.package.skipped.not_installed", "UInt64"),
    ("ostyr.package.skipped.config_files", "UInt64"),
    ("ostyr.package.skipped.unknown_status", "UInt64"),
    ("ostyr.package.skipped.event_too_long", "UInt64"),
    ("host.os.platform", "LowCardinality(String)"),
    ("host.os.version", "LowCardinality(String)"),
    ("agent.id", "LowCardinality(String)"),
    ("ostyr.package.skipped.bad_source", "UInt64"),
    ("ostyr.package.skipped.multi_line", "UInt64"),
    ("agent.command.kind", "LowCardinality(String)"),
    ("agent.command.key_class", "LowCardinality(String)"),
    ("agent.command.sequence", "UInt64"),
    ("agent.command.issued_at", "UInt64"),
    ("agent.command.reason", "LowCardinality(String)"),
    ("ostyr.software.run_id", "UInt64"),
    ("ostyr.software.source", "LowCardinality(String)"),
    ("ostyr.software.count", "UInt64"),
    ("ostyr.software.outcome", "LowCardinality(String)"),
    ("ostyr.software.exit_code", "Int32"),
    ("ostyr.software.truncated", "UInt64"),
    ("ostyr.software.preamble_lines", "UInt64"),
    ("ostyr.software.malformed_rows", "String"),
    ("ostyr.software.skipped.malformed", "UInt64"),
    ("ostyr.software.skipped.control_chars", "UInt64"),
    ("ostyr.software.skipped.line_too_long", "UInt64"),
    ("ostyr.software.skipped.duplicate", "UInt64"),
    ("ostyr.software.skipped.unknown_version", "UInt64"),
    ("ostyr.software.skipped.event_too_long", "UInt64"),
    ("rule.id", "String"),
    ("rule.name", "String"),
    ("rule.category", "LowCardinality(String)"),
    ("url.original", "String"),
    ("url.domain", "String"),
    ("url.path", "String"),
    ("user_agent.original", "String"),
    ("network.protocol", "LowCardinality(String)"),
    ("container.id", "String"),
    ("container.name", "String"),
    ("container.runtime", "LowCardinality(String)"),
    ("process.real_user.id", "String"),
    ("process.real_group.id", "String"),
    ("ostyr.file.decoy", "UInt64"),
    ("ostyr.exec_probe.recursion_missed", "UInt64"),
    ("ostyr.exec_probe.recursion_unknown", "UInt64"),
    ("ostyr.exec_probe.recursion_went_down", "UInt64"),
    ("ostyr.exec_probe.container_gone", "UInt64"),
    ("ostyr.exec_probe.container_unreadable", "UInt64"),
    ("process.executable_cut", "UInt8"),
    ("service.name", "String"),
    ("event.ingested", "DateTime64(3, 'UTC')"),
    ("ostyr.malware.name", "String"),
    ("ostyr.malware.severity", "LowCardinality(String)"),
    ("ostyr.malware.action", "LowCardinality(String)"),
    ("ostyr.malware.error_code", "LowCardinality(String)"),
    ("ostyr.malware.raw_path", "String"),
    ("ostyr.scan.engine", "LowCardinality(String)"),
    ("ostyr.scan.source", "LowCardinality(String)"),
    ("ostyr.clamav.findings", "Array(LowCardinality(String))"),
    ("ostyr.clamav.engine_version", "String"),
    ("ostyr.clamav.database_version", "String"),
    ("ostyr.clamav.signature_age_seconds", "UInt64"),
    ("ostyr.clamav.freshclam_state", "LowCardinality(String)"),
    ("file.hash.sha256", "String"),
];


const PROBE_ADDS: &str = "ADD COLUMN `ostyr.exec_probe.limited` UInt64, ADD COLUMN `ostyr.exec_probe.kernel_dropped` UInt64, ADD COLUMN `ostyr.exec_probe.refused` UInt64, ADD COLUMN `ostyr.exec_probe.spool_full` UInt64, ADD COLUMN `ostyr.exec_probe.bad_time` UInt64, ADD COLUMN `ostyr.exec_probe.counter_unknown` UInt64, ADD COLUMN `ostyr.exec_probe.counter_went_down` UInt64";


const PREMIUM_DAYS: u32 = 90;


fn column(name: &str, column_type: ColumnType) -> Column {
    Column {
        name: name.to_string(),
        column_type,
    }
}


const BASE: &str = "least(greatest(if(`event.ingested` = toDateTime64(0, 3, 'UTC'), `@timestamp`, `event.ingested`), toDateTime64('1970-01-01 00:00:00.001', 3, 'UTC')), toDateTime64('2096-02-09 00:00:00', 3, 'UTC'))";


const BASE_USES_WITH_MOVE: usize = 2;


fn minimal() -> Vec<Column> {
    vec![
        column("@timestamp", ColumnType::Timestamp),
        column("tenant", ColumnType::LowCardinalityText),
        column("tenant_tier", ColumnType::LowCardinalityText),
        column("event.ingested", ColumnType::Timestamp),
        column("event.category", ColumnType::ArrayLowCardinalityText),
    ]
}


fn plain_ttl() -> TtlSettings {
    TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    }
}


fn tier(name: &str, days: u32) -> TierRetention {
    TierRetention {
        tier: name.to_string(),
        hot_days: days,
        move_after_days: None,
    }
}


#[test]
fn golden_ddl() -> Result<(), SchemaError> {
    let sql = render_create_table("events", &minimal(), &plain_ttl())?;
    let expected = format!(
        "CREATE TABLE `events`
(
    `@timestamp` DateTime64(3, 'UTC'),
    `tenant` LowCardinality(String),
    `tenant_tier` LowCardinality(String),
    `event.ingested` DateTime64(3, 'UTC'),
    `event.category` Array(LowCardinality(String))
)
ENGINE = MergeTree
PARTITION BY toDate(`@timestamp`)
ORDER BY (`tenant`, `@timestamp`)
TTL toDateTime({BASE}) + toIntervalDay(30)
"
    );
    assert_eq!(sql, expected);
    Ok(())
}


#[test]
fn default_columns_render_with_arrays_and_tiers() -> Result<(), SchemaError> {
    let ttl = TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: None,
        storage_policy: None,
        cold_volume: None,
        tiers: vec![tier("premium", PREMIUM_DAYS)],
    };
    let sql = render_create_table("events", &default_columns(), &ttl)?;
    assert!(sql.contains("`event.type` Array(LowCardinality(String))"));
    assert!(sql.contains("`host.ip` Array(String)"));
    assert!(sql.contains("`process.pid` UInt32"));
    assert!(sql.contains("`source.port` UInt16"));
    assert!(sql.contains("`file.size` UInt64"));
    assert!(sql.contains("`process.executable` String"));
    assert!(sql.contains("multiIf(`tenant_tier` = 'premium', toIntervalDay(90), toIntervalDay(30))"));
    Ok(())
}


#[test]
fn create_refusals() -> Result<(), SchemaError> {
    assert!(matches!(
        render_create_table("ev;ents", &minimal(), &plain_ttl()),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    let without_tenant: Vec<Column> = minimal().into_iter().filter(|item| item.name != "tenant").collect();
    assert_eq!(
        render_create_table("events", &without_tenant, &plain_ttl()),
        Err(SchemaError::MissingColumn("tenant".to_string()))
    );
    let mut duplicated = minimal();
    duplicated.push(column("tenant", ColumnType::Text));
    assert_eq!(
        render_create_table("events", &duplicated, &plain_ttl()),
        Err(SchemaError::DuplicateColumn("tenant".to_string()))
    );
    let mut hostile = minimal();
    hostile.push(column("a`b", ColumnType::Text));
    assert!(matches!(
        render_create_table("events", &hostile, &plain_ttl()),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    let bad_ttl = TtlSettings {
        default_days: 0,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    };
    assert!(matches!(
        render_create_table("events", &minimal(), &bad_ttl),
        Err(SchemaError::InvalidDays(0, _))
    ));
    Ok(())
}


#[test]
fn ttl_validation() -> Result<(), SchemaError> {
    let too_long = TtlSettings {
        default_days: MAX_RETENTION_DAYS + 1,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    };
    assert_eq!(
        render_ttl(&too_long),
        Err(SchemaError::InvalidDays(MAX_RETENTION_DAYS + 1, MAX_RETENTION_DAYS))
    );
    let at_limit = TtlSettings {
        default_days: MAX_RETENTION_DAYS,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    };
    assert!(render_ttl(&at_limit).is_ok());
    let many = TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: None,
        storage_policy: None,
        cold_volume: None,
        tiers: (0..=MAX_TIERS).map(|index| tier(&format!("t{index}"), DEFAULT_DAYS)).collect(),
    };
    assert_eq!(render_ttl(&many), Err(SchemaError::TooManyTiers(MAX_TIERS + 1, MAX_TIERS)));
    let bad_name = TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: None,
        storage_policy: None,
        cold_volume: None,
        tiers: vec![tier("x' OR 1", DEFAULT_DAYS)],
    };
    assert!(matches!(render_ttl(&bad_name), Err(SchemaError::InvalidIdentifier(_))));
    let bad_days = TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: None,
        storage_policy: None,
        cold_volume: None,
        tiers: vec![tier("gold", 0)],
    };
    assert_eq!(render_ttl(&bad_days), Err(SchemaError::InvalidDays(0, MAX_RETENTION_DAYS)));
    Ok(())
}


#[test]
fn identifier_length_is_bounded() -> Result<(), SchemaError> {
    let longest = "a".repeat(MAX_IDENTIFIER_BYTES);
    assert_eq!(validate_identifier(&longest)?, longest);
    let too_long = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
    assert!(matches!(validate_identifier(&too_long), Err(SchemaError::InvalidIdentifier(_))));
    let hostile = "A".repeat(HOSTILE_BYTES);
    let message = validate_identifier(&hostile).err().map(|error| error.to_string());
    assert!(message.as_ref().is_some_and(|text| text.len() < MAX_ERROR_BYTES));
    assert!(message.is_some_and(|text| text.contains("… [9936 bytes omitted]")));
    Ok(())
}


#[test]
fn identifiers() -> Result<(), SchemaError> {
    assert_eq!(quote_identifier("@timestamp")?, "`@timestamp`");
    assert_eq!(validate_identifier("process.parent.pid_1")?, "process.parent.pid_1");
    ["", "Upper", "a b", "a`b", "a;b", "a-b", "é"]
        .iter()
        .for_each(|name| assert_eq!(validate_identifier(name), Err(SchemaError::InvalidIdentifier((*name).to_string()))));
    Ok(())
}


#[test]
fn migration_adds_columns() -> Result<(), SchemaError> {
    let old = minimal();
    let mut newer = minimal();
    newer.push(column("host.name", ColumnType::Text));
    newer.push(column("process.pid", ColumnType::UInt32));
    assert_eq!(
        render_migration("events", &old, &newer)?,
        "ALTER TABLE `events` ADD COLUMN `host.name` String, ADD COLUMN `process.pid` UInt32\n"
    );
    assert_eq!(render_migration("events", &old, &old)?, "");
    Ok(())
}


#[test]
fn migration_from_the_41_column_list_adds_event_code_and_provider() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer.iter().take(OLD_COLUMN_COUNT).cloned().collect();
    assert_eq!(old.len(), OLD_COLUMN_COUNT);
    assert_eq!(
        render_migration("events", &old, &newer)?,
        format!("ALTER TABLE `events` {CODE_ADDS}, {PROBE_ADDS}, {}\n", field_adds())
    );
    Ok(())
}


#[test]
fn migration_from_the_43_column_list_adds_the_exec_probe_counts() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer.iter().take(PRE_PROBE_COLUMN_COUNT).cloned().collect();
    assert_eq!(old.len(), PRE_PROBE_COLUMN_COUNT);
    assert_eq!(
        render_migration("events", &old, &newer)?,
        format!("ALTER TABLE `events` {PROBE_ADDS}, {}\n", field_adds())
    );
    Ok(())
}


#[test]
fn migration_refusals() -> Result<(), SchemaError> {
    let old = minimal();
    let removed: Vec<Column> = minimal().into_iter().filter(|item| item.name != "tenant").collect();
    assert_eq!(
        render_migration("events", &old, &removed),
        Err(SchemaError::RemovedColumn("tenant".to_string()))
    );
    let mut retyped = minimal();
    retyped.push(column("x", ColumnType::Text));
    let mut retyped_new = minimal();
    retyped_new.push(column("x", ColumnType::UInt64));
    assert_eq!(
        render_migration("events", &retyped, &retyped_new),
        Err(SchemaError::ChangedColumn("x".to_string()))
    );
    assert!(matches!(render_migration("a b", &old, &old), Err(SchemaError::InvalidIdentifier(_))));
    let mut duplicated = minimal();
    duplicated.push(column("tenant", ColumnType::Text));
    assert!(matches!(
        render_migration("events", &duplicated, &old),
        Err(SchemaError::DuplicateColumn(_))
    ));
    assert!(matches!(
        render_migration("events", &old, &duplicated),
        Err(SchemaError::DuplicateColumn(_))
    ));
    let mut hostile = minimal();
    hostile.push(column("a`b", ColumnType::Text));
    assert!(matches!(
        render_migration("events", &old, &hostile),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    Ok(())
}


const MOVE_DAYS: u32 = 7;


fn cold_ttl() -> TtlSettings {
    TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: Some(MOVE_DAYS),
        tiers: vec![TierRetention {
            tier: "premium".to_string(),
            hot_days: PREMIUM_DAYS,
            move_after_days: Some(DEFAULT_DAYS),
        }],
        storage_policy: Some("tiered".to_string()),
        cold_volume: Some("cold".to_string()),
    }
}


#[test]
fn cold_move_renders_before_delete() -> Result<(), SchemaError> {
    let expected = format!(
        "toDateTime({BASE}) + multiIf(`tenant_tier` = 'premium', toIntervalDay(30), toIntervalDay(7)) TO VOLUME 'cold', \
toDateTime({BASE}) + multiIf(`tenant_tier` = 'premium', toIntervalDay(90), toIntervalDay(30)) DELETE"
    );
    assert_eq!(render_ttl(&cold_ttl())?, expected);
    assert_eq!(BASE_USES_WITH_MOVE, expected.matches(BASE).count());
    let sql = render_create_table("events", &minimal(), &cold_ttl())?;
    assert!(sql.ends_with(&format!("TTL {expected}\nSETTINGS storage_policy = 'tiered'\n")));
    let mut no_tiers = cold_ttl();
    no_tiers.tiers = vec![];
    assert_eq!(
        render_ttl(&no_tiers)?,
        format!("toDateTime({BASE}) + toIntervalDay(7) TO VOLUME 'cold', toDateTime({BASE}) + toIntervalDay(30) DELETE")
    );
    Ok(())
}


#[test]
fn cold_move_defaults_to_retention_when_unset() -> Result<(), SchemaError> {
    let mut only_tier = cold_ttl();
    only_tier.default_move_after_days = None;
    let sql = render_ttl(&only_tier)?;
    assert!(sql.starts_with(&format!(
        "toDateTime({BASE}) + multiIf(`tenant_tier` = 'premium', toIntervalDay(30), toIntervalDay(30)) TO VOLUME"
    )));
    let mut tier_without_move = cold_ttl();
    tier_without_move.tiers = vec![tier("gold", PREMIUM_DAYS)];
    assert!(render_ttl(&tier_without_move)?.starts_with(&format!(
        "toDateTime({BASE}) + multiIf(`tenant_tier` = 'gold', toIntervalDay(90), toIntervalDay(7))"
    )));
    Ok(())
}


#[test]
fn storage_policy_alone_only_adds_settings() -> Result<(), SchemaError> {
    let mut policy_only = plain_ttl();
    policy_only.storage_policy = Some("tiered".to_string());
    let sql = render_create_table("events", &minimal(), &policy_only)?;
    assert!(sql.ends_with(&format!(
        "TTL toDateTime({BASE}) + toIntervalDay(30)\nSETTINGS storage_policy = 'tiered'\n"
    )));
    Ok(())
}


#[test]
fn cold_refusals() -> Result<(), SchemaError> {
    let mut late = cold_ttl();
    late.default_move_after_days = Some(DEFAULT_DAYS);
    assert_eq!(render_ttl(&late), Err(SchemaError::MoveNotBeforeRetention(DEFAULT_DAYS, DEFAULT_DAYS)));
    let mut tier_late = cold_ttl();
    tier_late.tiers = vec![TierRetention {
        tier: "premium".to_string(),
        hot_days: PREMIUM_DAYS,
        move_after_days: Some(PREMIUM_DAYS),
    }];
    assert_eq!(
        render_ttl(&tier_late),
        Err(SchemaError::MoveNotBeforeRetention(PREMIUM_DAYS, PREMIUM_DAYS))
    );
    let mut zero = cold_ttl();
    zero.default_move_after_days = Some(0);
    assert_eq!(render_ttl(&zero), Err(SchemaError::InvalidDays(0, MAX_RETENTION_DAYS)));
    let mut no_volume = cold_ttl();
    no_volume.cold_volume = None;
    assert_eq!(render_ttl(&no_volume), Err(SchemaError::MissingColdVolume));
    let mut bad_volume = cold_ttl();
    bad_volume.cold_volume = Some("c'old".to_string());
    assert!(matches!(render_ttl(&bad_volume), Err(SchemaError::InvalidIdentifier(_))));
    let mut bad_policy = cold_ttl();
    bad_policy.storage_policy = Some("a b".to_string());
    assert!(matches!(
        render_create_table("events", &minimal(), &bad_policy),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    Ok(())
}


#[test]
fn ttl_migration() -> Result<(), SchemaError> {
    let mut before = plain_ttl();
    before.storage_policy = Some("tiered".to_string());
    let after = cold_ttl();
    let sql = render_ttl_migration("events", &before, &after)?;
    assert!(sql.starts_with(&format!("ALTER TABLE `events` MODIFY TTL toDateTime({BASE}) + multiIf(")));
    assert!(sql.ends_with(" DELETE SETTINGS materialize_ttl_after_modify = 0\n"));
    assert_eq!(render_ttl_migration("events", &after, &after)?, "");
    assert_eq!(render_ttl_migration("events", &after, &before), Err(SchemaError::RemovedMove));
    assert_eq!(
        render_ttl_migration("events", &before, &plain_ttl()),
        Err(SchemaError::ChangedStoragePolicy)
    );
    assert!(matches!(
        render_ttl_migration("a b", &before, &after),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    Ok(())
}


const COLD_FIXTURE: &str = include_str!("../../../lab/tests/fixtures/events-cold.sql");


const LAB_MOVE_DAYS: u32 = 1;


const LAB_PREMIUM_MOVE_DAYS: u32 = 2;


#[test]
fn lab_cold_fixture_matches_the_renderer() -> Result<(), SchemaError> {
    let settings = TtlSettings {
        default_days: DEFAULT_DAYS,
        default_move_after_days: Some(LAB_MOVE_DAYS),
        tiers: vec![TierRetention {
            tier: "premium".to_string(),
            hot_days: PREMIUM_DAYS,
            move_after_days: Some(LAB_PREMIUM_MOVE_DAYS),
        }],
        storage_policy: Some("hot_cold".to_string()),
        cold_volume: Some("cold".to_string()),
    };
    let sql = render_create_table("events_cold", &default_columns(), &settings)?;
    assert_eq!(COLD_FIXTURE, sql);
    assert!(sql.contains("TO VOLUME 'cold'") && sql.contains("`tenant_tier`"));
    Ok(())
}


const E2E_FIXTURE: &str = include_str!("../../../lab/tests/fixtures/e2e-events.sql");


const E2E_DAYS: u32 = 30;


const E2E_DATABASE_PREFIX: &str = "ostyr.";


fn e2e_ttl() -> TtlSettings {
    TtlSettings {
        default_days: E2E_DAYS,
        ..plain_ttl()
    }
}


#[test]
fn e2e_fixture_matches_the_renderer() -> Result<(), SchemaError> {
    let sql = render_create_table("events", &default_columns(), &e2e_ttl())?;
    let qualified = sql.replacen(
        "CREATE TABLE `events`",
        &format!("CREATE TABLE IF NOT EXISTS {E2E_DATABASE_PREFIX}`events`"),
        1,
    );
    let prefixed = qualified.replacen(&format!("toIntervalDay({E2E_DAYS})\n"), &format!("toIntervalDay({E2E_DAYS}) DELETE\n"), 1);
    assert_eq!(E2E_FIXTURE, prefixed);
    assert!(prefixed.contains("`agent.id`") && prefixed.contains("`ostyr.package.skipped.multi_line`"));
    Ok(())
}


fn field_adds() -> String {
    AGENT_FIELDS
        .iter()
        .chain(WINDOWS_OWN_COLUMNS.iter())
        .map(|(name, sql)| format!("ADD COLUMN `{name}` {sql}"))
        .collect::<Vec<_>>()
        .join(", ")
}


#[test]
fn agent_fields_have_their_columns() -> Result<(), SchemaError> {
    let sql = render_create_table("events", &default_columns(), &plain_ttl())?;
    AGENT_FIELDS
        .iter()
        .for_each(|(name, type_sql)| assert!(sql.contains(&format!("    `{name}` {type_sql}")), "missing {name}"));
    Ok(())
}


#[test]
fn migration_from_the_50_column_list_adds_the_agent_fields() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer
        .iter()
        .take(newer.len() - AGENT_FIELDS.len() - WINDOWS_OWN_COLUMNS.len())
        .cloned()
        .collect();
    assert_eq!(
        render_migration("events", &old, &newer)?,
        format!("ALTER TABLE `events` {}\n", field_adds())
    );
    Ok(())
}


#[test]
fn migration_from_the_74_field_list_adds_the_command_outcome_and_software_columns() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer
        .iter()
        .take(
            newer.len()
                - COMMAND_COLUMN_COUNT
                - SOFTWARE_COLUMN_COUNT
                - SURICATA_COLUMN_COUNT
                - EXEC_CONTAINER_COLUMN_COUNT
                - WINDOWS_OWN_COLUMNS.len(),
        )
        .cloned()
        .collect();
    let migration = render_migration("events", &old, &newer)?;
    assert!(migration.starts_with(
        "ALTER TABLE `events` ADD COLUMN `agent.command.kind` LowCardinality(String), ADD COLUMN `agent.command.key_class` LowCardinality(String), \
         ADD COLUMN `agent.command.sequence` UInt64, ADD COLUMN `agent.command.issued_at` UInt64, \
         ADD COLUMN `agent.command.reason` LowCardinality(String), ADD COLUMN `ostyr.software.run_id` UInt64, "
    ));
    assert_eq!(
        migration.matches("ADD COLUMN").count(),
        COMMAND_COLUMN_COUNT + SOFTWARE_COLUMN_COUNT + SURICATA_COLUMN_COUNT + EXEC_CONTAINER_COLUMN_COUNT + WINDOWS_OWN_COLUMNS.len()
    );
    Ok(())
}


#[test]
fn migration_from_the_89_field_list_adds_only_the_software_columns() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer
        .iter()
        .take(newer.len() - SOFTWARE_COLUMN_COUNT - SURICATA_COLUMN_COUNT - EXEC_CONTAINER_COLUMN_COUNT - WINDOWS_OWN_COLUMNS.len())
        .cloned()
        .collect();
    let migration = render_migration("events", &old, &newer)?;
    assert_eq!(
        migration.matches("ADD COLUMN").count(),
        SOFTWARE_COLUMN_COUNT + SURICATA_COLUMN_COUNT + EXEC_CONTAINER_COLUMN_COUNT + WINDOWS_OWN_COLUMNS.len()
    );
    assert!(migration.contains("ADD COLUMN `ostyr.software.skipped.event_too_long` UInt64") && !migration.contains("agent.command"));
    Ok(())
}


#[test]
fn a_duplicate_command_column_is_refused() -> Result<(), SchemaError> {
    let mut columns = default_columns();
    columns.push(column("agent.command.kind", ColumnType::LowCardinalityText));
    assert!(render_create_table("events", &columns, &plain_ttl()).is_err());
    Ok(())
}


const MALWARE_COLUMNS: [(&str, &str); 13] = [
    ("ostyr.malware.name", "String"),
    ("ostyr.malware.severity", "LowCardinality(String)"),
    ("ostyr.malware.action", "LowCardinality(String)"),
    ("ostyr.malware.error_code", "LowCardinality(String)"),
    ("ostyr.malware.raw_path", "String"),
    ("ostyr.scan.engine", "LowCardinality(String)"),
    ("ostyr.scan.source", "LowCardinality(String)"),
    ("ostyr.clamav.findings", "Array(LowCardinality(String))"),
    ("ostyr.clamav.engine_version", "String"),
    ("ostyr.clamav.database_version", "String"),
    ("ostyr.clamav.signature_age_seconds", "UInt64"),
    ("ostyr.clamav.freshclam_state", "LowCardinality(String)"),
    ("file.hash.sha256", "String"),
];


#[test]
fn event_ingested_is_a_millisecond_timestamp_followed_by_the_malware_and_windows_columns() -> Result<(), SchemaError> {
    let columns = columns_before_the_sender_date();
    let position = columns
        .iter()
        .position(|candidate| candidate.name == "event.ingested")
        .ok_or(SchemaError::NoColumns)?;
    let found = columns.get(position).ok_or(SchemaError::NoColumns)?;
    assert_eq!(ColumnType::Timestamp, found.column_type);
    assert_eq!("DateTime64(3, 'UTC')", found.column_type.to_string());
    assert_eq!(MALWARE_COLUMNS.len() + WINDOWS_OWN_COLUMNS.len(), columns.len() - position - 1);
    assert_eq!(1, columns.iter().filter(|candidate| candidate.name == "event.ingested").count());
    Ok(())
}


#[test]
fn the_malware_columns_come_just_before_the_windows_ones_in_order_with_their_types() -> Result<(), SchemaError> {
    let columns = columns_before_the_sender_date();
    let tail: Vec<(String, String)> = columns
        .iter()
        .skip(columns.len() - WINDOWS_OWN_COLUMNS.len() - MALWARE_COLUMNS.len())
        .take(MALWARE_COLUMNS.len())
        .map(|column| (column.name.clone(), column.column_type.to_string()))
        .collect();
    let expected: Vec<(String, String)> = MALWARE_COLUMNS
        .iter()
        .map(|(name, type_sql)| (name.to_string(), type_sql.to_string()))
        .collect();
    assert_eq!(expected, tail);
    MALWARE_COLUMNS
        .iter()
        .for_each(|(name, _)| assert_eq!(1, columns.iter().filter(|candidate| candidate.name == *name).count(), "{name}"));
    Ok(())
}


#[test]
fn migration_from_before_the_malware_columns_adds_exactly_those_columns() -> Result<(), SchemaError> {
    let current = columns_before_the_sender_date();
    let newer: Vec<Column> = current.iter().take(current.len() - WINDOWS_OWN_COLUMNS.len()).cloned().collect();
    let old: Vec<Column> = newer.iter().take(newer.len() - MALWARE_COLUMNS.len()).cloned().collect();
    let migration = render_migration("events", &old, &newer)?;
    assert_eq!(MALWARE_COLUMNS.len(), migration.matches("ADD COLUMN").count());
    MALWARE_COLUMNS
        .iter()
        .for_each(|(name, type_sql)| assert!(migration.contains(&format!("ADD COLUMN `{name}` {type_sql}")), "{name}"));
    Ok(())
}


const SENT_AT: (&str, &str) = ("ostyr.sent_at", "DateTime64(3, 'UTC')");


const COLUMNS_BEFORE_THE_SENDER_DATE: usize = 220;


/// The table as it was before the sender's date was appended.
fn columns_before_the_sender_date() -> Vec<Column> {
    default_columns().into_iter().take(COLUMNS_BEFORE_THE_SENDER_DATE).collect()
}


#[test]
fn the_last_column_is_the_date_of_the_sender() -> Result<(), SchemaError> {
    let columns = default_columns();
    let last = columns.last().ok_or(SchemaError::NoColumns)?;
    assert_eq!(SENT_AT, (last.name.as_str(), last.column_type.to_string().as_str()));
    assert_eq!(ColumnType::Timestamp, last.column_type);
    assert_eq!(COLUMNS_BEFORE_THE_SENDER_DATE + 1, columns.len());
    assert_eq!(1, columns.iter().filter(|candidate| candidate.name == SENT_AT.0).count());
    Ok(())
}


#[test]
fn migration_from_the_220_column_list_adds_only_the_date_of_the_sender() -> Result<(), SchemaError> {
    let old = columns_before_the_sender_date();
    assert_eq!(Some("agent.update.sha256"), old.last().map(|column| column.name.as_str()));
    assert_eq!(
        format!("ALTER TABLE `events` ADD COLUMN `{}` {}\n", SENT_AT.0, SENT_AT.1),
        render_migration("events", &old, &default_columns())?
    );
    Ok(())
}


const WINDOWS_OWN_COLUMNS: [(&str, &str); 42] = [
    ("ostyr.update.preamble_lines", "UInt64"),
    ("ostyr.update.skipped.duplicate", "UInt64"),
    ("ostyr.update.skipped.unknown_version", "UInt64"),
    ("ostyr.update.skipped.truncated", "UInt64"),
    ("ostyr.defender.service", "LowCardinality(String)"),
    ("ostyr.defender.antivirus", "LowCardinality(String)"),
    ("ostyr.defender.real_time", "LowCardinality(String)"),
    ("ostyr.defender.behavior_monitor", "LowCardinality(String)"),
    ("ostyr.defender.ioav", "LowCardinality(String)"),
    ("ostyr.defender.tamper", "LowCardinality(String)"),
    ("ostyr.defender.running_mode", "LowCardinality(String)"),
    ("ostyr.defender.folder_access", "LowCardinality(String)"),
    ("ostyr.defender.refused", "LowCardinality(String)"),
    ("ostyr.defender.signature_updated", "String"),
    ("ostyr.defender.signature_age_days", "UInt64"),
    ("ostyr.defender.asr_refused", "UInt64"),
    ("ostyr.defender.asr_over_limit", "UInt64"),
    ("ostyr.defender.asr_rules", "String"),
    ("ostyr.defender.unknown", "String"),
    ("agent.event_gap.channel", "LowCardinality(String)"),
    ("agent.event_gap.reason", "LowCardinality(String)"),
    ("agent.event_gap.first_missing", "UInt64"),
    ("agent.event_gap.last_missing", "UInt64"),
    ("agent.event_gap.count", "UInt64"),
    ("agent.event_gap.first_id", "UInt64"),
    ("agent.event_gap.breaking_id", "UInt64"),
    ("agent.event_refused.channel", "LowCardinality(String)"),
    ("agent.event_refused.reason", "LowCardinality(String)"),
    ("agent.event_refused.record_id", "UInt64"),
    ("agent.event_refused.event_id", "UInt64"),
    ("agent.event_refused.bytes", "UInt64"),
    ("agent.event_refused.time", "String"),
    ("agent.log_lost", "UInt64"),
    ("agent.policy.state", "LowCardinality(String)"),
    ("agent.policy.reason", "LowCardinality(String)"),
    ("agent.policy.version", "UInt64"),
    ("agent.policy.sha256", "String"),
    ("agent.update.state", "LowCardinality(String)"),
    ("agent.update.reason", "LowCardinality(String)"),
    ("agent.update.detail", "LowCardinality(String)"),
    ("agent.update.version", "String"),
    ("agent.update.sha256", "String"),
];


const COLUMNS_BEFORE_THE_WINDOWS_ONES: usize = 178;


const MAX_COLUMN_NAME_BYTES: usize = 40;


const ARRAY_COLUMNS: [&str; 6] = [
    "event.category",
    "event.type",
    "host.ip",
    "process.args",
    "agent.capabilities.missing",
    "ostyr.clamav.findings",
];


#[test]
fn the_windows_own_columns_come_just_before_the_sender_date_in_order_with_their_types() -> Result<(), SchemaError> {
    let columns = columns_before_the_sender_date();
    let tail: Vec<(String, String)> = columns
        .iter()
        .skip(COLUMNS_BEFORE_THE_WINDOWS_ONES)
        .map(|column| (column.name.clone(), column.column_type.to_string()))
        .collect();
    let expected: Vec<(String, String)> = WINDOWS_OWN_COLUMNS
        .iter()
        .map(|(name, type_sql)| (name.to_string(), type_sql.to_string()))
        .collect();
    assert_eq!(expected, tail);
    WINDOWS_OWN_COLUMNS
        .iter()
        .for_each(|(name, _)| assert_eq!(1, columns.iter().filter(|candidate| candidate.name == *name).count(), "{name}"));
    Ok(())
}


#[test]
fn migration_from_the_178_column_list_adds_exactly_the_windows_own_columns() -> Result<(), SchemaError> {
    let newer = columns_before_the_sender_date();
    let old: Vec<Column> = newer.iter().take(COLUMNS_BEFORE_THE_WINDOWS_ONES).cloned().collect();
    assert_eq!(Some("file.hash.sha256"), old.last().map(|column| column.name.as_str()));
    let additions: Vec<String> = WINDOWS_OWN_COLUMNS
        .iter()
        .map(|(name, type_sql)| format!("ADD COLUMN `{name}` {type_sql}"))
        .collect();
    assert_eq!(
        format!("ALTER TABLE `events` {}\n", additions.join(", ")),
        render_migration("events", &old, &newer)?
    );
    Ok(())
}


#[test]
fn every_column_name_fits_the_flat_key_limit_of_the_ingester() -> Result<(), SchemaError> {
    default_columns()
        .iter()
        .for_each(|column| assert!(column.name.len() <= MAX_COLUMN_NAME_BYTES, "{}", column.name));
    Ok(())
}


#[test]
fn no_array_column_joins_the_existing_ones() -> Result<(), SchemaError> {
    let arrays: Vec<String> = default_columns()
        .into_iter()
        .filter(|column| column.column_type.to_string().starts_with("Array("))
        .map(|column| column.name)
        .collect();
    assert_eq!(ARRAY_COLUMNS.to_vec(), arrays);
    Ok(())
}


#[test]
fn ttl_base_is_the_clamped_receipt_time_pinned() -> Result<(), SchemaError> {
    assert_eq!(BASE, render_base()?);
    assert_eq!(format!("toDateTime({BASE}) + toIntervalDay(30)"), render_ttl(&plain_ttl())?);
    let mut tiered = plain_ttl();
    tiered.tiers = vec![tier("premium", PREMIUM_DAYS)];
    let rendered = render_ttl(&tiered)?;
    assert_eq!(rendered.matches("toDateTime(").count(), rendered.matches(BASE).count());
    assert_eq!(1, rendered.matches(BASE).count());
    assert!(rendered.starts_with(&format!("toDateTime({BASE}) + multiIf(")));
    let mut moved = cold_ttl();
    moved.tiers = vec![tier("premium", PREMIUM_DAYS)];
    let rendered_move = render_ttl(&moved)?;
    assert_eq!(BASE_USES_WITH_MOVE, rendered_move.matches(BASE).count());
    assert_eq!(rendered_move.matches("toDateTime(").count(), BASE_USES_WITH_MOVE);
    Ok(())
}


#[test]
fn base_clamps_the_timestamp_branch() -> Result<(), SchemaError> {
    let base = render_base()?;
    assert_eq!(BASE, base);
    assert_eq!(1, base.matches(INGESTED_FLOOR).count());
    assert_eq!(1, base.matches(INGESTED_CEILING).count());
    assert_eq!(1, base.matches("greatest(if(").count());
    assert_eq!(1, base.matches("`@timestamp`").count());
    Ok(())
}


#[test]
fn ttl_base_clamps_without_depending_on_overflow_settings() -> Result<(), SchemaError> {
    let base = render_base()?;
    assert!(base.starts_with("least(greatest(if(`event.ingested` = toDateTime64(0, 3, 'UTC'), `@timestamp`, `event.ingested`), "));
    assert!(base.contains("toDateTime64('1970-01-01 00:00:00.001', 3, 'UTC')"));
    assert!(base.contains("toDateTime64('2096-02-09 00:00:00', 3, 'UTC')"));
    Ok(())
}


#[test]
fn create_table_requires_the_receipt_column() -> Result<(), SchemaError> {
    let without: Vec<Column> = minimal().into_iter().filter(|candidate| candidate.name != "event.ingested").collect();
    assert_eq!(
        render_create_table("events", &without, &plain_ttl()),
        Err(SchemaError::MissingColumn("event.ingested".to_string()))
    );
    assert!(render_create_table("events", &minimal(), &plain_ttl())?.contains(&format!("TTL toDateTime({BASE}) + toIntervalDay(30)\n")));
    Ok(())
}


#[test]
fn modify_ttl_is_metadata_only_and_validated() -> Result<(), SchemaError> {
    let sql = render_modify_ttl("events", &plain_ttl())?;
    assert_eq!(
        format!("ALTER TABLE `events` MODIFY TTL toDateTime({BASE}) + toIntervalDay(30) SETTINGS materialize_ttl_after_modify = 0\n"),
        sql
    );
    assert!(matches!(render_modify_ttl("a b", &plain_ttl()), Err(SchemaError::InvalidIdentifier(_))));
    assert!(matches!(
        render_modify_ttl("events;", &plain_ttl()),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    let mut zero = plain_ttl();
    zero.default_days = 0;
    assert_eq!(render_modify_ttl("events", &zero), Err(SchemaError::InvalidDays(0, MAX_RETENTION_DAYS)));
    assert_eq!(render_ttl(&zero), Err(SchemaError::InvalidDays(0, MAX_RETENTION_DAYS)));
    let mut many = plain_ttl();
    many.tiers = (0..=MAX_TIERS).map(|index| tier(&format!("t{index}"), DEFAULT_DAYS)).collect();
    assert_eq!(
        render_modify_ttl("events", &many),
        Err(SchemaError::TooManyTiers(MAX_TIERS + 1, MAX_TIERS))
    );
    Ok(())
}
