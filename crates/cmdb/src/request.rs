use crate::error::{CmdbError, RequestError};
use crate::model::{AssetKind, IdentityKey, Observation};
use crate::observe::API_SOURCE;
use crate::reconcile::{check_observation, MAX_OBSERVATION_ATTRIBUTES};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_with::{DeserializeAs, Map, Same};
use std::collections::BTreeMap;


/// One key per `IdentityKey` kind: more pairs than kinds means a repeated kind.
pub const MAX_REQUEST_KEYS: usize = 4;


/// The body as parsed first: `keys` and `attributes` stay raw text until each is counted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRequest<'a> {
    pub kind: AssetKind,
    #[serde(borrow)]
    pub keys: &'a RawValue,
    #[serde(borrow, default)]
    pub attributes: Option<&'a RawValue>,
}


/// A JSON object read as its pairs in order, duplicates kept; any failure is `Malformed`, never the serde text.
pub fn pairs_of<Key: DeserializeOwned, Value: DeserializeOwned>(raw: &RawValue) -> Result<Vec<(Key, Value)>, RequestError> {
    let mut reader = serde_json::Deserializer::from_str(raw.get());
    Map::<Same, Same>::deserialize_as(&mut reader).map_err(|_refused| RequestError::Malformed)
}


/// `None` when a key occurs twice: last-wins is never an answer.
pub fn unique<Key: Ord, Value>(pairs: Vec<(Key, Value)>) -> Option<BTreeMap<Key, Value>> {
    let total = pairs.len();
    let map: BTreeMap<Key, Value> = pairs.into_iter().collect();
    (map.len() == total).then_some(map)
}


/// `check_observation` allows an empty key value or attribute name; an API caller gets neither.
pub fn check_not_empty(observation: &Observation) -> Result<(), CmdbError> {
    match (
        observation.keys.values().any(String::is_empty),
        observation.attributes.keys().any(String::is_empty),
    ) {
        (true, _) => Err(CmdbError::EmptyField { field: "keys" }),
        (false, true) => Err(CmdbError::EmptyField { field: "attribute name" }),
        (false, false) => Ok(()),
    }
}


/// The observation of one request body, source `API_SOURCE`; the pairs are counted before any map is built, then `check_observation` runs.
pub fn parse_observation(body: &[u8]) -> Result<Observation, RequestError> {
    let text = std::str::from_utf8(body).map_err(|_refused| RequestError::Malformed)?;
    let raw: RawRequest = serde_json::from_str(text).map_err(|_refused| RequestError::Malformed)?;
    let key_pairs: Vec<(IdentityKey, String)> = pairs_of(raw.keys)?;
    let attribute_pairs: Vec<(String, String)> = raw.attributes.map_or(Ok(Vec::new()), pairs_of)?;
    (key_pairs.len() <= MAX_REQUEST_KEYS).then_some(()).ok_or(RequestError::TooManyKeys)?;
    (attribute_pairs.len() <= MAX_OBSERVATION_ATTRIBUTES)
        .then_some(())
        .ok_or(RequestError::TooManyAttributes)?;
    let keys = unique(key_pairs).ok_or(RequestError::DuplicateKey)?;
    let attributes = unique(attribute_pairs).ok_or(RequestError::DuplicateAttribute)?;
    match (
        keys.is_empty(),
        keys.contains_key(&IdentityKey::CloudId),
        keys.contains_key(&IdentityKey::Mac),
    ) {
        (true, _, _) => Err(RequestError::NoKey),
        (false, true, _) => Err(RequestError::CloudId),
        (false, false, true) => Err(RequestError::Mac),
        (false, false, false) => {
            let observation = Observation {
                source: API_SOURCE.to_owned(),
                kind: raw.kind,
                keys,
                attributes,
            };
            check_not_empty(&observation)?;
            check_observation(&observation)?;
            Ok(observation)
        }
    }
}
