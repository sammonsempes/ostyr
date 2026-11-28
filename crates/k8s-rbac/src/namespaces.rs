use crate::bounded::{count_of, malformed};
use crate::error::RbacError;
use crate::grammar::valid_dns_label;
use crate::limits::namespace_list_cap;
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::value::RawValue;
use std::borrow::Cow;


#[derive(Deserialize)]
pub struct NamespaceList<'a> {
    #[serde(borrow)]
    items: &'a RawValue,
    metadata: Option<NamespaceListMetadata<'a>>,
}


#[derive(Deserialize)]
pub struct NamespaceListMetadata<'a> {
    #[serde(borrow, rename = "continue")]
    next: Option<Cow<'a, str>>,
}


#[derive(Deserialize)]
pub struct NamespaceItem {
    metadata: NamespaceMetadata,
}


#[derive(Deserialize)]
pub struct NamespaceMetadata {
    name: String,
}


pub fn named(name: String) -> Result<String, RbacError> {
    if valid_dns_label(&name) {
        Ok(name)
    } else {
        Err(RbacError::Malformed { category: Category::Data })
    }
}


/// Names of one list answer of at most `max` items: a continue token or more items is `TooMany`, an invalid name is refused, empty is `NoNamespace`.
pub fn judge_namespace_list(body: &[u8], max: usize) -> Result<Vec<String>, RbacError> {
    let cap = namespace_list_cap(max);
    if body.len() as u64 > cap {
        Err(RbacError::TooLarge { max: cap })?;
    }
    let list = serde_json::from_slice::<NamespaceList>(body).map_err(malformed)?;
    if list.metadata.and_then(|metadata| metadata.next).is_some_and(|next| !next.is_empty()) {
        Err(RbacError::TooMany { what: "namespaces", max })?;
    }
    count_of(Some(list.items), "namespaces", max)?;
    let items = serde_json::from_str::<Vec<NamespaceItem>>(list.items.get()).map_err(malformed)?;
    let names = items
        .into_iter()
        .map(|item| named(item.metadata.name))
        .collect::<Result<Vec<String>, RbacError>>()?;
    if names.is_empty() {
        Err(RbacError::NoNamespace)
    } else {
        Ok(names)
    }
}
