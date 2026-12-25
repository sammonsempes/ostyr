use siem_schema::column::{Column, ColumnType};
use siem_schema::compose::{escape_literal, render_add_columns, render_column_check, render_compose_schema};
use siem_schema::error::SchemaError;
use siem_schema::schema::default_columns;


const COMPOSE_SCHEMA: &str = include_str!("../../../deploy/compose/config/clickhouse-schema.sql");


const STATEMENTS: usize = 11;


fn timestamp_and_text() -> Vec<Column> {
    vec![
        Column {
            name: "@timestamp".to_string(),
            column_type: ColumnType::Timestamp,
        },
        Column {
            name: "message".to_string(),
            column_type: ColumnType::Text,
        },
    ]
}


#[test]
fn compose_schema_file_matches_the_renderer() -> Result<(), SchemaError> {
    assert_eq!(render_compose_schema()?, COMPOSE_SCHEMA);
    assert_eq!(STATEMENTS, COMPOSE_SCHEMA.lines().filter(|line| *line == ";").count());
    Ok(())
}


#[test]
fn every_statement_ends_with_a_newline_then_a_lone_semicolon() -> Result<(), SchemaError> {
    let statements: Vec<&str> = COMPOSE_SCHEMA.split(";\n").collect();
    assert_eq!(STATEMENTS + 1, statements.len());
    assert!(statements.iter().take(STATEMENTS).all(|statement| statement.ends_with('\n')));
    assert_eq!(Some(&""), statements.last());
    Ok(())
}


#[test]
fn events_create_then_alter_then_check_then_the_rest() -> Result<(), SchemaError> {
    let create = COMPOSE_SCHEMA.find("CREATE TABLE IF NOT EXISTS `events`");
    let alter = COMPOSE_SCHEMA.find("ALTER TABLE `events`\n");
    let check = COMPOSE_SCHEMA.find("SELECT\n    throwIf(");
    let metrics = COMPOSE_SCHEMA.find("CREATE TABLE IF NOT EXISTS `metric_samples`");
    let traces = COMPOSE_SCHEMA.find("CREATE TABLE IF NOT EXISTS `trace_spans`");
    assert!(create < alter && alter < check && check < metrics && metrics < traces);
    assert!(create.is_some() && traces.is_some());
    Ok(())
}


#[test]
fn the_alter_adds_every_default_column_in_order() -> Result<(), SchemaError> {
    let columns = default_columns();
    let alter = render_add_columns("events", &columns)?;
    let lines: Vec<&str> = alter.lines().collect();
    assert_eq!(Some(&"ALTER TABLE `events`"), lines.first());
    assert_eq!(columns.len() + 1, lines.len());
    columns.iter().zip(lines.iter().skip(1)).for_each(|(column, line)| {
        let separator = if line.ends_with(',') { "," } else { "" };
        assert_eq!(
            format!("    ADD COLUMN IF NOT EXISTS `{}` {}{separator}", column.name, column.column_type),
            *line
        );
    });
    assert!(lines.iter().skip(1).take(columns.len() - 1).all(|line| line.ends_with(',')));
    assert!(alter.ends_with("\n") && !alter.contains(";"));
    Ok(())
}


#[test]
fn the_check_counts_matches_per_column_and_escapes_quotes() -> Result<(), SchemaError> {
    let check = render_column_check("events", &timestamp_and_text())?;
    let expected = concat!(
        "SELECT\n",
        "    throwIf(countIf(name = '@timestamp' AND type = 'DateTime64(3, \\'UTC\\')') != 1, ",
        "'events column @timestamp is missing or not DateTime64(3, \\'UTC\\')'),\n",
        "    throwIf(countIf(name = 'message' AND type = 'String') != 1, 'events column message is missing or not String')\n",
        "FROM system.columns WHERE database = currentDatabase() AND table = 'events' FORMAT Null\n",
    );
    assert_eq!(expected, check);
    assert!(!check.contains("!= 0") && !check.contains("type != "));
    Ok(())
}


#[test]
fn the_full_check_has_one_throw_per_column() -> Result<(), SchemaError> {
    let columns = default_columns();
    let check = render_column_check("events", &columns)?;
    assert_eq!(columns.len(), check.matches("throwIf(").count());
    assert_eq!(columns.len(), check.matches("countIf(").count());
    assert_eq!(1, check.matches("FROM system.columns").count());
    Ok(())
}


const SURICATA_AND_CONTAINER_CHECKS: [(&str, &str); 36] = [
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
    ("event.ingested", "DateTime64(3, \\'UTC\\')"),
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
    ("ostyr.sent_at", "DateTime64(3, \\'UTC\\')"),
];


#[test]
fn the_column_check_names_each_suricata_and_container_column() -> Result<(), SchemaError> {
    let check = render_column_check("events", &default_columns())?;
    SURICATA_AND_CONTAINER_CHECKS.iter().for_each(|(name, type_sql)| {
        assert!(
            check.contains(&format!("countIf(name = '{name}' AND type = '{type_sql}') != 1")),
            "missing {name}"
        );
    });
    Ok(())
}


#[test]
fn literals_escape_the_quote_and_the_backslash() -> Result<(), SchemaError> {
    assert_eq!("a\\'b\\\\c", escape_literal("a'b\\c"));
    assert_eq!("plain", escape_literal("plain"));
    Ok(())
}


#[test]
fn bad_input_is_refused() -> Result<(), SchemaError> {
    let bad_name = vec![Column {
        name: "Bad Name".to_string(),
        column_type: ColumnType::Text,
    }];
    let twice = vec![timestamp_and_text().remove(1), timestamp_and_text().remove(1)];
    assert!(matches!(render_add_columns("events", &[]), Err(SchemaError::NoColumns)));
    assert!(matches!(render_column_check("events", &[]), Err(SchemaError::NoColumns)));
    assert!(matches!(render_add_columns("events", &twice), Err(SchemaError::DuplicateColumn(_))));
    assert!(matches!(render_column_check("events", &twice), Err(SchemaError::DuplicateColumn(_))));
    assert!(matches!(render_add_columns("events", &bad_name), Err(SchemaError::InvalidIdentifier(_))));
    assert!(matches!(render_column_check("events", &bad_name), Err(SchemaError::InvalidIdentifier(_))));
    assert!(matches!(
        render_add_columns("Bad;", &timestamp_and_text()),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    assert!(matches!(
        render_column_check("Bad;", &timestamp_and_text()),
        Err(SchemaError::InvalidIdentifier(_))
    ));
    Ok(())
}


#[test]
fn a_chschema_run_never_alters_the_ttl_of_an_existing_table() -> Result<(), SchemaError> {
    assert!(!COMPOSE_SCHEMA.contains("MODIFY TTL"));
    assert!(!COMPOSE_SCHEMA.contains("materialize_ttl_after_modify"));
    assert!(COMPOSE_SCHEMA.contains("CREATE TABLE IF NOT EXISTS `events`"));
    assert_eq!(
        1,
        COMPOSE_SCHEMA
            .matches("toDateTime(least(greatest(if(`event.ingested` = toDateTime64(0, 3, 'UTC'), `@timestamp`, `event.ingested`), ")
            .count()
    );
    Ok(())
}


const COMPOSE_README: &str = include_str!("../../../deploy/compose/README.md");


const RETENTION_HEADING: &str = "### Upgrading the `events` retention\n";


#[test]
fn the_readme_gives_the_retention_upgrade_that_works() -> Result<(), Box<dyn std::error::Error>> {
    let (_, after) = COMPOSE_README
        .split_once(RETENTION_HEADING)
        .ok_or("the README lacks the retention section")?;
    let section = after.split("\n### ").next().ok_or("the retention section is empty")?;
    [
        "SHOW CREATE TABLE events",
        "--example print_modify_ttl -- --days ",
        "--move-after ",
        "--cold-volume ",
        "--tier ",
        "falls back to `--days`",
        "for line in 1 2 3 4; do sed -n \"${line}p\" ttl-upgrade.sql >\"ttl-$line.sql\"; done",
        "up -d --force-recreate --wait clickhouse",
        "--entrypoint /bin/bash",
        ":/etc/ostyr-schema/statement.sql:ro",
        "chschema -s",
        "drops the whole part when that date passes",
        "past the old retention may be deleted by a background merge",
        "`schema` can delete any event",
        "inside both retentions",
        "redo step 3 first",
        "Replace the 10 of `sleep 10` by `insert_timeout_ms`",
        "also allows `REMOVE TTL`",
        "check that its store answers",
        "do not send it again",
        "`insert_timeout_ms`",
        "at most 5 times",
        "SHOW GRANTS",
        "GRANT ALTER ADD COLUMN, ALTER SETTINGS ON ostyr.events TO schema",
        "./init.sh ",
        "even if a statement failed",
        "rm -f ttl-*.sql",
    ]
    .iter()
    .for_each(|wanted| assert!(section.contains(wanted), "the retention section lacks {wanted}"));
    [
        "ALTER MODIFY TTL",
        "even after a merge",
        "restart clickhouse",
        "SHOW GRANTS FOR",
        "SHOW CREATE USER",
        "STOP TTL MERGES",
        "inside the old retention are kept",
        "`MATERIALIZE TTL` is not needed",
        "no row is deleted before its new expiry",
    ]
    .iter()
    .for_each(|refused| assert!(!COMPOSE_README.contains(refused), "the README holds {refused}"));
    Ok(())
}


#[test]
fn the_readme_adds_and_removes_the_four_temporary_grants() -> Result<(), Box<dyn std::error::Error>> {
    let (_, after) = COMPOSE_README.split_once("\nStep 3. ").ok_or("the README lacks step 3")?;
    let (added, rest) = after.split_once("\nStep 4. ").ok_or("the README lacks step 4")?;
    let (_, last) = rest.split_once("\nStep 5. ").ok_or("the README lacks step 5")?;
    let (removed, _) = last.split_once("\nStep 6. ").ok_or("the README lacks step 6")?;
    [
        "GRANT ALTER TTL ON ostyr.events",
        "GRANT ALTER MATERIALIZE TTL ON ostyr.events",
        "GRANT SELECT ON system.parts",
        "GRANT SELECT ON system.mutations",
    ]
    .iter()
    .for_each(|grant| {
        assert_eq!(
            1,
            added.matches(&format!("\n                <query>{grant}</query>\n")).count(),
            "step 3: {grant}"
        );
        assert_eq!(
            1,
            removed.matches(&format!("-e '\\|<query>{grant}</query>|d'")).count(),
            "step 5: {grant}"
        );
    });
    Ok(())
}


#[test]
fn the_readme_runs_the_statements_in_order_and_reads_back() -> Result<(), Box<dyn std::error::Error>> {
    let (_, after) = COMPOSE_README.split_once("\nStep 4. ").ok_or("the README lacks step 4")?;
    let (step, _) = after.split_once("\nStep 5. ").ok_or("the README lacks step 5")?;
    let runs: Vec<&str> = step.lines().filter_map(|line| line.strip_prefix("run_as_schema ")).collect();
    assert_eq!(
        vec![
            "ttl-cold.sql",
            "ttl-1.sql",
            "ttl-show.sql | grep -o 'materialize_ttl_recalculate_only = 1'",
            "ttl-2.sql",
            "ttl-show.sql | grep '^TTL '",
            "ttl-3.sql",
            "ttl-undone.sql",
            "ttl-4.sql",
        ],
        runs
    );
    Ok(())
}


fn bash_blocks(step: &str) -> Result<Vec<&'static str>, Box<dyn std::error::Error>> {
    let (_, after) = COMPOSE_README
        .split_once(RETENTION_HEADING)
        .ok_or("the README lacks the retention section")?;
    let section = after.split("\n### ").next().ok_or("the retention section is empty")?;
    let (_, from_step) = section.split_once(&format!("\nStep {step}. ")).ok_or("the README lacks a step")?;
    let body = from_step.split("\nStep ").next().ok_or("the step is empty")?;
    body.split("\n```bash\n")
        .skip(1)
        .map(|block| {
            block
                .split_once("```\n")
                .map(|(code, _)| code)
                .ok_or_else(|| "unclosed bash block".into())
        })
        .collect()
}


#[test]
fn step_1_defines_the_runner_and_the_read_only_statements() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        vec![concat!(
            "run_as_schema() {\n",
            "    docker compose run --rm --no-deps -T -v \"$PWD/$1:/etc/ostyr-schema/statement.sql:ro\" --entrypoint /bin/bash chschema -s ",
            "<<'SCRIPT'\n",
            "set -euo pipefail\n",
            "umask 077\n",
            "printf 'http_user=schema\\nhttp_password=%s\\nauth_no_challenge=on\\nca_certificate=/run/secrets/pg_ca\\n' \"$(cat ",
            "/run/secrets/clickhouse_schema_password)\" >/tmp/wgetrc\n",
            "export WGETRC=/tmp/wgetrc\n",
            "wget --content-on-error --no-verbose --tries=1 --output-document=- --post-file=/etc/ostyr-schema/statement.sql ",
            "'https://clickhouse:8443/?database=ostyr'\n",
            "SCRIPT\n",
            "}\n",
            "for name in show grants undone upgrade 1 2 3 4; do install -m 0644 /dev/null \"ttl-$name.sql\"; done\n",
            "printf 'SHOW CREATE TABLE events FORMAT TSVRaw\\n' >ttl-show.sql\n",
            "printf 'SHOW GRANTS\\n' >ttl-grants.sql\n",
            "printf \"SELECT count() FROM system.mutations WHERE database = currentDatabase() AND table = 'events' AND NOT is_done\\n\" ",
            ">ttl-undone.sql\n",
            "run_as_schema ttl-show.sql | grep '^TTL '\n",
        ),],
        bash_blocks("1")?
    );
    Ok(())
}


#[test]
fn step_3_adds_exactly_the_four_grants_and_recreates_clickhouse() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        vec![concat!(
            "cat >ttl-grants.xml <<'GRANTS'\n",
            "                <query>GRANT ALTER TTL ON ostyr.events</query>\n",
            "                <query>GRANT ALTER MATERIALIZE TTL ON ostyr.events</query>\n",
            "                <query>GRANT SELECT ON system.parts</query>\n",
            "                <query>GRANT SELECT ON system.mutations</query>\n",
            "GRANTS\n",
            "sed -i '\\|<query>GRANT ALTER ADD COLUMN ON ostyr.events</query>|r ttl-grants.xml' secrets/clickhouse_users\n",
            "docker compose up -d --force-recreate --wait clickhouse\n",
        ),],
        bash_blocks("3")?
    );
    Ok(())
}


#[test]
fn step_4_checks_each_statement_and_waits_for_inserts() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        vec![
            concat!(
                "install -m 0644 /dev/null ttl-cold.sql\n",
                "printf \"SELECT max(\\`event.ingested\\`) FROM events WHERE _part IN (SELECT name FROM system.parts WHERE database = ",
                "currentDatabase() AND table = 'events' AND active AND disk_name != 'default')\\n\" >ttl-cold.sql\n",
                "run_as_schema ttl-cold.sql\n",
            ),
            concat!(
                "run_as_schema ttl-1.sql\n",
                "run_as_schema ttl-show.sql | grep -o 'materialize_ttl_recalculate_only = 1'\n",
            ),
            concat!("run_as_schema ttl-2.sql\n", "run_as_schema ttl-show.sql | grep '^TTL '\n",),
            concat!("run_as_schema ttl-3.sql\n", "run_as_schema ttl-undone.sql\n",),
            concat!("sleep 10\n", "run_as_schema ttl-4.sql\n",),
        ],
        bash_blocks("4")?
    );
    Ok(())
}


#[test]
fn step_5_removes_the_grants_and_recreates_clickhouse() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        vec![concat!(
            "sed -i -e '\\|<query>GRANT ALTER TTL ON ostyr.events</query>|d' -e '\\|<query>GRANT ALTER MATERIALIZE TTL ON ",
            "ostyr.events</query>|d' -e '\\|<query>GRANT SELECT ON system.parts</query>|d' -e '\\|<query>GRANT SELECT ON ",
            "system.mutations</query>|d' secrets/clickhouse_users\n",
            "docker compose up -d --force-recreate --wait clickhouse\n",
        ),],
        bash_blocks("5")?
    );
    Ok(())
}


#[test]
fn step_6_checks_the_grants_on_disk_and_on_the_server() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        vec![concat!(
            "./init.sh <public-host>\n",
            "run_as_schema ttl-grants.sql\n",
            "rm -f ttl-*.sql ttl-grants.xml\n",
        ),],
        bash_blocks("6")?
    );
    Ok(())
}
