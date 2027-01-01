use serde_json::Value;


pub type Row = (String, Value);


pub type RowKey = (i64, i64, String);


pub type Failure = Box<dyn std::error::Error>;


pub type Holder = (String, i64);


/// Start, end, address and holder of one row.
pub type Span = (i64, i64, String, Holder);


/// A lease the store took: the identity of its row, whether it opened it, whether its end was cut at the horizon.
pub type Taken = (String, bool, bool);
