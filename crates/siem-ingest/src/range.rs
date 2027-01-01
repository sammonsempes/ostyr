use serde_json::{Map, Value};
use siem_schema::column::{Column, ColumnType};
use siem_schema::schema::default_columns;
use std::sync::LazyLock;


/// The columns of the events table, one copy for the range check and the repair.
pub static COLUMNS: LazyLock<Vec<Column>> = LazyLock::new(default_columns);


/// True when the JSON value is one ClickHouse stores exactly in a column of this type; `null` is the column default.
pub fn value_fits(column_type: ColumnType, value: &Value) -> bool {
    match column_type {
        ColumnType::UInt8 => value.is_null() || value.is_boolean() || value.as_u64().is_some_and(|number| u8::try_from(number).is_ok()),
        ColumnType::UInt16 => value.is_null() || value.is_boolean() || value.as_u64().is_some_and(|number| u16::try_from(number).is_ok()),
        ColumnType::UInt32 => value.is_null() || value.is_boolean() || value.as_u64().is_some_and(|number| u32::try_from(number).is_ok()),
        ColumnType::UInt64 => value.is_null() || value.is_boolean() || value.as_u64().is_some(),
        ColumnType::Int32 => value.is_null() || value.is_boolean() || value.as_i64().is_some_and(|number| i32::try_from(number).is_ok()),
        ColumnType::Text
        | ColumnType::LowCardinalityText
        | ColumnType::ArrayText
        | ColumnType::ArrayLowCardinalityText
        | ColumnType::Timestamp
        | ColumnType::Float64
        | ColumnType::MetricKind
        | ColumnType::LabelMap
        | ColumnType::MinFloat64
        | ColumnType::MaxFloat64
        | ColumnType::SumFloat64
        | ColumnType::SumUInt64
        | ColumnType::LastFloat64
        | ColumnType::TimestampNanos
        | ColumnType::Id16
        | ColumnType::Id8
        | ColumnType::TextMap => true,
    }
}


/// The name of the first schema column, in schema order, whose flattened value does not fit its type.
pub fn first_out_of_range(flat: &Map<String, Value>) -> Option<&'static str> {
    COLUMNS
        .iter()
        .find(|column| flat.get(&column.name).is_some_and(|value| !value_fits(column.column_type, value)))
        .map(|column| column.name.as_str())
}


/// The schema's own static name for a column name read back from a reason; any other text is none.
pub fn schema_name(name: &str) -> Option<&'static str> {
    COLUMNS.iter().find(|column| column.name == name).map(|column| column.name.as_str())
}
