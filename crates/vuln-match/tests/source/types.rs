use std::collections::BTreeMap;
use vuln_match::error::SourceError;
use vuln_match::source::{Call, Scan};


pub type Fields = BTreeMap<&'static str, String>;


pub type Reply = Result<Vec<u8>, SourceError>;


pub type Seen = (Result<Scan, SourceError>, Vec<Call>);


pub type RunFn<'a> = dyn Fn(&Call) -> Reply + 'a;
