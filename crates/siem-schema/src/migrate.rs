use crate::column::Column;
use crate::create::check_unique;
use crate::error::SchemaError;
use crate::identifier::quote_identifier;
use crate::ttl::{has_move, render_delete, render_ttl, TtlSettings};


const NO_MATERIALIZE: &str = "materialize_ttl_after_modify = 0";


const RECALCULATE_ONLY: &str = "materialize_ttl_recalculate_only = 1";


const WAIT_FOR_MUTATION: &str = "mutations_sync = 1";


fn check_kept(old_column: &Column, newer: &[Column]) -> Result<(), SchemaError> {
    match newer.iter().find(|candidate| candidate.name == old_column.name) {
        None => Err(SchemaError::RemovedColumn(old_column.name.clone())),
        Some(found) if found.column_type != old_column.column_type => Err(SchemaError::ChangedColumn(old_column.name.clone())),
        Some(_) => Ok(()),
    }
}


/// Renders one `ALTER TABLE` adding the new columns; empty when nothing was added; removal and retyping are refused.
pub fn render_migration(table: &str, old: &[Column], newer: &[Column]) -> Result<String, SchemaError> {
    let table_name = quote_identifier(table)?;
    check_unique(old)?;
    check_unique(newer)?;
    old.iter().try_for_each(|old_column| check_kept(old_column, newer))?;
    let additions = newer
        .iter()
        .filter(|column| !old.iter().any(|existing| existing.name == column.name))
        .map(|column| quote_identifier(&column.name).map(|name| format!("ADD COLUMN {name} {}", column.column_type)))
        .collect::<Result<Vec<_>, _>>()?;
    if additions.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("ALTER TABLE {table_name} {}\n", additions.join(", ")))
    }
}


/// Renders the `render_modify_ttl` statement when the TTL changed; empty otherwise; removing a cold move or changing the storage policy is refused.
pub fn render_ttl_migration(table: &str, old: &TtlSettings, newer: &TtlSettings) -> Result<String, SchemaError> {
    quote_identifier(table)?;
    let old_expression = render_ttl(old)?;
    let new_expression = render_ttl(newer)?;
    if old.storage_policy != newer.storage_policy {
        Err(SchemaError::ChangedStoragePolicy)
    } else if has_move(old) && !has_move(newer) {
        Err(SchemaError::RemovedMove)
    } else if old_expression == new_expression {
        Ok(String::new())
    } else {
        render_modify_ttl(table, newer)
    }
}


/// Renders the `ALTER TABLE … MODIFY TTL` of a live table: metadata only, existing parts keep their old expiry until `render_materialize_ttl` runs.
pub fn render_modify_ttl(table: &str, settings: &TtlSettings) -> Result<String, SchemaError> {
    let table_name = quote_identifier(table)?;
    let expression = render_ttl(settings)?;
    Ok(format!("ALTER TABLE {table_name} MODIFY TTL {expression} SETTINGS {NO_MATERIALIZE}\n"))
}


/// Renders the setting that makes `render_materialize_ttl` recalculate the expiry of each part without deleting a row.
pub fn render_recalculate_only(table: &str) -> Result<String, SchemaError> {
    Ok(format!("ALTER TABLE {} MODIFY SETTING {RECALCULATE_ONLY}\n", quote_identifier(table)?))
}


/// Renders the statement that gives every existing part the expiry of the current TTL and returns once it is done.
pub fn render_materialize_ttl(table: &str) -> Result<String, SchemaError> {
    Ok(format!(
        "ALTER TABLE {} MATERIALIZE TTL SETTINGS {WAIT_FOR_MUTATION}\n",
        quote_identifier(table)?
    ))
}


/// Renders the count of active parts whose recorded delete times differ from those of their rows under `settings`: 0 once every part is upgraded.
pub fn render_ttl_readback(table: &str, settings: &TtlSettings) -> Result<String, SchemaError> {
    let table_name = quote_identifier(table)?;
    let delete = render_delete(settings)?;
    Ok(format!(
        "SELECT count() FROM system.parts p INNER JOIN (SELECT _part AS part, min({delete}) AS low, max({delete}) AS high \
         FROM {table_name} GROUP BY _part) e ON p.name = e.part WHERE p.database = currentDatabase() AND p.table = '{table}' AND p.active \
         AND (p.delete_ttl_info_min != e.low OR p.delete_ttl_info_max != e.high)\n"
    ))
}
