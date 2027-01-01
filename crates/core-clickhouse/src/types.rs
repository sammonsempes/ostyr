/// A reader's own limits as `(setting, value)` pairs, values already written as ClickHouse literals.
pub type Limits<'a> = &'a [(&'static str, String)];
