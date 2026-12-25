use crate::logging::capture_dispatch;
use crate::types::TestError;
use serde_json::Value;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};
use tracing::dispatcher::with_default;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


pub const LOCKED_TEXT: &str = "sign-ins locked out";


pub struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


pub fn captured(action: impl FnOnce()) -> String {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let shared = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || Sink(shared.clone())));
    with_default(&dispatch, action);
    let bytes = buffer.lock().unwrap_or_else(PoisonError::into_inner);
    String::from_utf8_lossy(&bytes).into_owned()
}


pub fn locked_lines(text: &str) -> Result<Vec<(String, String, String)>, TestError> {
    let records = text.lines().map(serde_json::from_str).collect::<Result<Vec<Value>, _>>()?;
    let field = |record: &Value, name: &str| record.get(name).and_then(Value::as_str).unwrap_or("absent").to_owned();
    Ok(records
        .iter()
        .filter(|record| field(record, "message") == LOCKED_TEXT)
        .map(|record| (field(record, "level"), field(record, "scope"), field(record, "source")))
        .collect())
}


pub fn warned(scope: &str, source: &str) -> (String, String, String) {
    ("WARN".to_owned(), scope.to_owned(), source.to_owned())
}
