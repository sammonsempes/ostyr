use crate::search_server::{Query, Step};
use std::sync::Arc;


pub type Handler = Arc<dyn Fn(&Query) -> Vec<Step> + Send + Sync>;


pub type Attributes = Vec<(Vec<u8>, Vec<Vec<u8>>)>;
