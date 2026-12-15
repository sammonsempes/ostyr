use crate::column::Column;
use crate::create::{check_unique, render_create_table};
use crate::error::SchemaError;
use crate::identifier::{quote_identifier, validate_identifier};
use crate::metrics::{render_metrics_ddl, MetricsRetention};
use crate::schema::default_columns;
use crate::traces::{render_traces_ddl, TracesRetention};
use crate::ttl::TtlSettings;


/// Table whose columns the compose schema adds and checks on every start.
pub const EVENTS_TABLE: &str = "events";


/// Retention of the compose events table.
pub const EVENTS_DAYS: u32 = 90;


/// Escapes `\` and `'` for a ClickHouse string literal.
pub fn escape_literal(text: &str) -> String {
    text.replace('\\', "\\\\").replace('\'', "\\'")
}


fn check_not_empty(columns: &[Column]) -> Result<(), SchemaError> {
    if columns.is_empty() {
        Err(SchemaError::NoColumns)
    } else {
        Ok(())
    }
}


/// Renders one `ALTER TABLE` with an `ADD COLUMN IF NOT EXISTS` per column, in order, ending with a newline.
pub fn render_add_columns(table: &str, columns: &[Column]) -> Result<String, SchemaError> {
    let table_name = quote_identifier(table)?;
    check_not_empty(columns)?;
    check_unique(columns)?;
    let additions = columns
        .iter()
        .map(|column| quote_identifier(&column.name).map(|name| format!("    ADD COLUMN IF NOT EXISTS {name} {}", column.column_type)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!("ALTER TABLE {table_name}\n{}\n", additions.join(",\n")))
}


fn render_throw(table: &str, column: &Column) -> Result<String, SchemaError> {
    let name = validate_identifier(&column.name)?;
    let column_type = column.column_type.to_string();
    let message = escape_literal(&format!("{table} column {name} is missing or not {column_type}"));
    Ok(format!(
        "    throwIf(countIf(name = '{name}' AND type = '{}') != 1, '{message}')",
        escape_literal(&column_type)
    ))
}


/// Renders one `SELECT` that fails unless every column exists exactly once with its type, counting matches, ending with a newline.
pub fn render_column_check(table: &str, columns: &[Column]) -> Result<String, SchemaError> {
    let table_name = validate_identifier(table)?;
    check_not_empty(columns)?;
    check_unique(columns)?;
    let checks = columns
        .iter()
        .map(|column| render_throw(table_name, column))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!(
        "SELECT\n{}\nFROM system.columns WHERE database = currentDatabase() AND table = '{}' FORMAT Null\n",
        checks.join(",\n"),
        escape_literal(table_name)
    ))
}


fn guard(statement: &str) -> String {
    statement
        .replacen("CREATE TABLE ", "CREATE TABLE IF NOT EXISTS ", 1)
        .replacen("CREATE MATERIALIZED VIEW ", "CREATE MATERIALIZED VIEW IF NOT EXISTS ", 1)
        .replacen(" AS\nSELECT", " DEFINER = schema SQL SECURITY DEFINER AS\nSELECT", 1)
}


/// Renders the compose schema file: events, its added columns and their check, then metrics and traces, one `;` line after each statement.
pub fn render_compose_schema() -> Result<String, SchemaError> {
    let columns = default_columns();
    let settings = TtlSettings {
        default_days: EVENTS_DAYS,
        default_move_after_days: None,
        tiers: vec![],
        storage_policy: None,
        cold_volume: None,
    };
    let events = guard(&render_create_table(EVENTS_TABLE, &columns, &settings)?);
    let additions = render_add_columns(EVENTS_TABLE, &columns)?;
    let check = render_column_check(EVENTS_TABLE, &columns)?;
    let metrics = render_metrics_ddl(&MetricsRetention::default())?;
    let traces = render_traces_ddl(&TracesRetention::default())?;
    Ok([events, additions, check]
        .into_iter()
        .chain(metrics.iter().map(|statement| guard(statement)))
        .chain(std::iter::once(guard(&traces)))
        .map(|statement| format!("{statement};\n"))
        .collect())
}
